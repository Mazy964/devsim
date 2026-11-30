//! Spike t5: smoltcp TCP over a pcap capture-stream Device (single-thread design).
//!
//! Finding baked into this design: concurrent blocking pcap reads on a helper thread
//! corrupt memory on this host (Npcap 1.88, Win11) - so the production adapter must do
//! pcap rx (nonblocking) and tx (sendpacket) on the SAME thread as the smoltcp poll loop.

use pcap::{Active, Capture, Device as PcapIf};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, Ipv4Address};
use std::cell::RefCell;
use std::time::{Duration, Instant};

struct PcapDevice {
    rx: Capture<Active>,      // nonblocking capture
    tx: RefCell<Capture<Active>>, // dedicated handle for sendpacket
    mtu: usize,
}

impl PcapDevice {
    fn open(nic_name: &str, self_mac: [u8; 6]) -> Result<Self, String> {
        let all = PcapIf::list().map_err(|e| e.to_string())?;
        let dev = all
            .into_iter()
            .find(|d| d.name == nic_name || d.name.contains(nic_name))
            .ok_or_else(|| format!("nic not found: {nic_name}"))?;
        let mut rx = dev.clone().open().map_err(|e| e.to_string())?;
        let mut rx = rx.setnonblock().map_err(|e| e.to_string())?;
        rx.filter(&format!("not ether src {}", EthernetAddress(self_mac)), false)
            .map_err(|e| e.to_string())?;
        let tx = dev.open().map_err(|e| e.to_string())?;
        Ok(Self { rx, tx: RefCell::new(tx), mtu: 1500 })
    }
}

impl Device for PcapDevice {
    type RxToken<'a> = PcapRxToken;
    type TxToken<'a> = PcapTxToken<'a>;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        match self.rx.next_packet() {
            Ok(p) => Some((PcapRxToken(p.data.to_vec()), PcapTxToken { tx: &self.tx })),
            Err(pcap::Error::NoMorePackets) => None,
            Err(_) => None,
        }
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PcapTxToken { tx: &self.tx })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = None;
        caps
    }
}

struct PcapRxToken(Vec<u8>);

impl RxToken for PcapRxToken {
    fn consume<R, F>(self, f: F) -> R where F: FnOnce(&[u8]) -> R { f(&self.0) }
}

struct PcapTxToken<'a> {
    tx: &'a RefCell<Capture<Active>>,
}

impl TxToken for PcapTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R where F: FnOnce(&mut [u8]) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        if let Err(e) = self.tx.borrow_mut().sendpacket(&buf[..]) {
            eprintln!("[tx] sendpacket failed: {e}");
        }
        r
    }
}

fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = s.split(|c| c == ':' || c == '-').collect();
    let mut m = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        m[i] = u8::from_str_radix(p, 16).map_err(|e| format!("bad mac: {e}"))?;
    }
    Ok(m)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: spike_tcp <nic-name> <mac> <local-ipv4> <peer-ipv4:port>");
        std::process::exit(2);
    }
    let mac = parse_mac(&args[2]).unwrap_or_else(|e| panic!("{e}"));
    let ip = args[3].parse::<Ipv4Address>().unwrap_or_else(|e| panic!("bad ip: {e}"));
    let (peer_ip_s, peer_port_s) = args[4].split_once(':').expect("peer ip:port");
    let peer_ip = peer_ip_s.parse::<Ipv4Address>().unwrap();
    let peer_port: u16 = peer_port_s.parse().unwrap();

    // optional same-host OS listener: SPIKE_LISTEN=<ip:port> makes the kernel the peer
    if let Ok(l) = std::env::var("SPIKE_LISTEN") {
        std::thread::spawn(move || {
            let lst = std::net::TcpListener::bind(&l).expect("bind listener");
            eprintln!("[listen] OS listener on {l}");
            if let Ok((mut c, addr)) = lst.accept() {
                eprintln!("[listen] accepted from {addr}");
                use std::io::{Read, Write};
                let mut buf = [0u8; 256];
                let n = c.read(&mut buf).unwrap_or(0);
                eprintln!("[listen] recv {n} bytes");
                let _ = c.write_all(b"ECHO:");
                let _ = c.write_all(&buf[..n]);
                let _ = c.flush();
                std::thread::sleep(Duration::from_secs(2));
            }
        });
    }

    let mut device = PcapDevice::open(&args[1], mac).expect("open adapter");
    let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
    config.random_seed = 0x1234_5678;
    let mut interface = Interface::new(config, &mut device, SmolInstant::now());

    use smoltcp::wire::{IpAddress, IpCidr};
    interface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::Ipv4(ip), 24)).expect("push ip");
    });
    if let Some(gw) = args.get(5) {
        let gw = gw.parse::<Ipv4Address>().unwrap_or_else(|e| panic!("bad gateway: {e}"));
        let _ = interface.routes_mut().add_default_ipv4_route(gw);
    }

    let mut sockets = SocketSet::new(vec![]);
    let tcp = TcpSocket::new(
        SocketBuffer::new(vec![0; 4096]),
        SocketBuffer::new(vec![0; 4096]),
    );
    let tcp_handle = sockets.add(tcp);
    let cx = interface.context();
    sockets.get_mut::<TcpSocket>(tcp_handle)
        .connect(cx, (peer_ip, peer_port), 51_234)
        .expect("tcp connect");

    eprintln!("[spike] connecting to {peer_ip}:{peer_port} ...");
    let t0 = Instant::now();
    // TCP DNS query (example.com A, id 0x1234) - peer must answer with data bytes
    let payload = b"\x00\x1d\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let mut sent = false;
    let mut received: Vec<u8> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);

    loop {
        let now = SmolInstant::now();
        interface.poll(now, &mut device, &mut sockets);

        let sock = sockets.get_mut::<TcpSocket>(tcp_handle);
        match sock.state() {
            TcpState::Established => {
                if !sent {
                    let n = sock.send_slice(payload).unwrap();
                    if n == payload.len() {
                        sent = true;
                        println!("[spike] HANDSHAKE OK ({} ms), sent {n} bytes", t0.elapsed().as_millis());
                    }
                }
                let _ = sock.recv(|data| { received.extend_from_slice(data); (data.len(), ()) });
                if sent && received.len() >= 16 {
                    println!("[spike] DATA ROUNDTRIP OK: {} bytes in {} ms", received.len(), t0.elapsed().as_millis());
                    println!("[spike] first bytes: {}", String::from_utf8_lossy(&received[..received.len().min(64)]));
                    break;
                }
            }
            TcpState::Closed => {
                if t0.elapsed() > Duration::from_millis(500) {
                    panic!("[spike] connection closed unexpectedly after {} ms", t0.elapsed().as_millis());
                }
            }
            _ => {}
        }

        if Instant::now() > deadline {
            panic!("[spike] TIMEOUT: state={:?} sent={sent} rx={}", sock.state(), received.len());
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    println!("[spike] PASS: TCP handshake + data roundtrip over pcap capture-stream");
}
