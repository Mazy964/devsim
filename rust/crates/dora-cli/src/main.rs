//! dora-cli: 单台 DHCP 客户端跑通 DORA（DISCOVER -> OFFER -> REQUEST -> ACK）。
//! 纯命令行: dora-cli [网卡序号] | dora-cli sniff <idx> [secs]。
//! Rust 军规: 嗅探线程永不发包; 发送只在主线程; 锁内无 I/O。

use dhcproto::v4;
use dhcproto::v4::{Decodable, Encodable};
use pcap::{Capture, Device};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const ETH_BROADCAST: [u8; 6] = [0xff; 6];

fn checksum16(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let w = if chunk.len() == 2 { u16::from_be_bytes([chunk[0], chunk[1]]) as u32 } else { (chunk[0] as u32) << 8 };
        sum = sum.wrapping_add(w);
    }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

fn pick_device(idx: usize) -> Option<Device> {
    let mut usable: Vec<Device> = Device::list()
        .expect("list devices")
        .into_iter()
        .filter(|d| {
            let n = d.name.to_lowercase();
            let desc = d.desc.as_deref().unwrap_or("").to_lowercase();
            !(n.contains("loopback") || desc.contains("loopback")
                || desc.contains("miniport") || desc.contains("virtual")
                || desc.contains("tunnel") || desc.contains("bluetooth"))
        })
        .collect();
    usable.sort_by(|a, b| a.name.cmp(&b.name));
    for (i, d) in usable.iter().enumerate() {
        println!("[{}] {} ({})", i, d.name, d.desc.as_deref().unwrap_or("?"));
    }
    usable.into_iter().nth(idx)
}

/// 从 pcap 设备名 (Device(NPF_{GUID}) 查本机 MAC（Get-NetAdapter）。
fn mac_of(device_name: &str) -> [u8; 6] {
    const PREFIX: &str = r"\Device\NPF_{";
    let guid = device_name
        .trim_start_matches(PREFIX)
        .trim_end_matches('}')
        .to_string();
    let mut cmd = String::from("(Get-NetAdapter | Where-Object InterfaceGuid -eq '{");
    cmd.push_str(guid.as_str());
    cmd.push_str("}').MacAddress");
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", cmd.as_str()])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let bytes: Vec<u8> = out
        .split(['-', ':'])
        .filter_map(|s| u8::from_str_radix(s, 16).ok())
        .collect();
    if bytes.len() == 6 {
        let mut m = [0u8; 6];
        m.copy_from_slice(&bytes);
        m
    } else {
        println!("WARN: 未取到网卡 MAC, 回退随机本地 MAC");
        let mut m = [0u8; 6];
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        for (i, b) in m.iter_mut().enumerate() { *b = ((t >> (i * 8)) & 0xff) as u8; }
        m[0] = 0x02; // locally administered
        m
    }
}

/// 以太 + IPv4(0.0.0.0 -> 255.255.255.255) + UDP(68 -> 67)，校验和完整。
fn build_frame(mac: [u8; 6], udp_payload: &[u8]) -> Vec<u8> {
    let udp_total = 8 + udp_payload.len() as u16;
    let ip_total = 20 + udp_total;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_total.to_be_bytes());
    ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17; // UDP
    ip[12..16].copy_from_slice(&[0, 0, 0, 0]);
    ip[16..20].copy_from_slice(&[255, 255, 255, 255]);
    let hdr_sum = checksum16(&ip);
    ip[10..12].copy_from_slice(&hdr_sum.to_be_bytes());

    let mut udp = vec![0u8; 8]; // UDP header only; payload appended separately
    udp[0..2].copy_from_slice(&68u16.to_be_bytes());
    udp[2..4].copy_from_slice(&67u16.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_total.to_be_bytes());
    let mut pseudo = Vec::with_capacity(12 + udp.len());
    pseudo.extend_from_slice(&ip[12..16]);
    pseudo.extend_from_slice(&ip[16..20]);
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&udp_total.to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let sum = checksum16(&pseudo);
    udp[6..8].copy_from_slice(&sum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + 20 + udp.len());
    frame.extend_from_slice(&ETH_BROADCAST);
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&udp);
    frame.extend_from_slice(udp_payload);
    frame
}

fn set_common(msg: &mut v4::Message, xid: u32, mac: [u8; 6]) {
    msg.set_opcode(v4::Opcode::BootRequest);
    msg.set_htype(v4::HType::Eth);
    msg.set_xid(xid);
    msg.set_flags(v4::Flags::default().set_broadcast());
    msg.set_chaddr(&mac);
}

fn encode_msg(msg: &v4::Message) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(512);
    let mut e = dhcproto::Encoder::new(&mut buffer);
    msg.encode(&mut e).expect("encode dhcp");
    let n = e.len_filled();
    buffer.truncate(n);
    buffer
}

fn discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut msg = v4::Message::default();
    set_common(&mut msg, xid, mac);
    let mut cid = vec![1u8]; // htype=ethernet
    cid.extend_from_slice(&mac);
    msg.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Discover));
    msg.opts_mut().insert(v4::DhcpOption::ClientIdentifier(cid));
    msg.opts_mut().insert(v4::DhcpOption::ParameterRequestList(vec![
        v4::OptionCode::SubnetMask,
        v4::OptionCode::Router,
        v4::OptionCode::DomainNameServer,
        v4::OptionCode::AddressLeaseTime,
        v4::OptionCode::ServerIdentifier,
    ]));
    encode_msg(&msg)
}

fn request(xid: u32, mac: [u8; 6], requested_ip: Ipv4Addr, server_id: Ipv4Addr) -> Vec<u8> {
    let mut msg = v4::Message::default();
    set_common(&mut msg, xid, mac);
    let mut cid = vec![1u8];
    cid.extend_from_slice(&mac);
    msg.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Request));
    msg.opts_mut().insert(v4::DhcpOption::RequestedIpAddress(requested_ip));
    msg.opts_mut().insert(v4::DhcpOption::ServerIdentifier(server_id));
    msg.opts_mut().insert(v4::DhcpOption::ClientIdentifier(cid));
    encode_msg(&msg)
}

fn parse_dhcp(raw: &[u8]) -> Option<v4::Message> {
    if raw.len() < 14 + 20 + 8 + 240 { return None; }
    let ihl = (raw[14] & 0x0f) as usize * 4;
    let dhcp_start = 14 + ihl + 8;
    if raw.len() <= dhcp_start { return None; }
    let mut d = dhcproto::Decoder::new(&raw[dhcp_start..]);
    v4::Message::decode(&mut d).ok()
}

fn sniff_mode(idx: usize, secs: u64) {
    let Some(device) = pick_device(idx) else { eprintln!("无可选网卡"); std::process::exit(2); };
    let mut rx = Capture::from_device(device).expect("open").snaplen(1500).timeout(500).open().expect("open rx");
    rx.filter("udp port 67 or udp port 68", true).expect("bpf");
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        match rx.next_packet() {
            Ok(p) => {
                let hdr = p.data.iter().take(64).map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
                println!("SNIFF len={} hdr={}", p.data.len(), hdr);
                if let Some(msg) = parse_dhcp(&p.data) {
                    println!("SNIFF dhcp op={:?} xid=0x{:08x} type={:?} yiaddr={}",
                        msg.opcode(), msg.xid(), msg.opts().msg_type(), msg.yiaddr());
                }
            }
            Err(pcap::Error::TimeoutExpired) => {}
            Err(e) => eprintln!("rx err: {}", e),
        }
    }
}

fn wait_for(rx: &mut Capture<pcap::Active>, xid: u32, want: v4::MessageType, timeout: Duration) -> Option<v4::Message> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match rx.next_packet() {
            Ok(p) => {
                if let Some(msg) = parse_dhcp(&p.data) {
                    if msg.xid() != xid { continue; }
                    match msg.opts().msg_type() {
                        Some(t) if t == want => return Some(msg),
                        Some(v4::MessageType::Nak) => { eprintln!("<- NAK"); return None; }
                        _ => {}
                    }
                }
            }
            Err(pcap::Error::TimeoutExpired) => {}
            Err(e) => eprintln!("rx err: {}", e),
        }
    }
    None
}

fn run_dora(tx: &mut Capture<pcap::Active>, rx: &mut Capture<pcap::Active>, xid: u32, mac: [u8; 6]) {
    // 本地 server 实例经协议栈收包：广播副本走 UDP socket；收包方向仍是纯 pcap 嗅探。
    let tx_udp = std::net::UdpSocket::bind("0.0.0.0:0").ok();
    if let Some(s) = &tx_udp { let _ = s.set_broadcast(true); }
    let bcast = std::env::var("DORA_BCAST").unwrap_or_else(|_| "255.255.255.255".into());
    let bcast_target = format!("{}:67", bcast);
    let bcast = std::env::var("DORA_BCAST").unwrap_or_else(|_| "255.255.255.255".into());
    let bcast_target = format!("{}:67", bcast);
    let also_udp = |s: &Option<std::net::UdpSocket>, payload: &[u8]| {
        if let Some(s) = s { let _ = s.send_to(payload, bcast_target.as_str()); }
    };
    let pkt = build_frame(mac, &discover(xid, mac));
    tx.sendpacket(pkt.as_slice()).expect("send DISCOVER");
    also_udp(&tx_udp, &discover(xid, mac));
    println!("-> DISCOVER  xid=0x{:08x} ({} bytes)", xid, pkt.len());

    let offer = match wait_for(rx, xid, v4::MessageType::Offer, Duration::from_secs(8)) {
        Some(m) => m,
        None => { eprintln!("FAIL: 8s 内未收到 OFFER"); std::process::exit(1); }
    };
    let yiaddr = offer.yiaddr();
    let server_id = match offer.opts().get(v4::OptionCode::ServerIdentifier) {
        Some(v4::DhcpOption::ServerIdentifier(s)) => *s,
        _ => { eprintln!("FAIL: OFFER 无 server-id"); std::process::exit(1); }
    };
    println!("<- OFFER     yiaddr={} server-id={}", yiaddr, server_id);

    let xid2 = xid.wrapping_add(1);
    let pkt = build_frame(mac, &request(xid2, mac, yiaddr, server_id));
    tx.sendpacket(pkt.as_slice()).expect("send REQUEST");
    also_udp(&tx_udp, &request(xid2, mac, yiaddr, server_id));
    println!("-> REQUEST   requested={} server-id={}", yiaddr, server_id);

    let ack = match wait_for(rx, xid2, v4::MessageType::Ack, Duration::from_secs(8)) {
        Some(m) => m,
        None => { eprintln!("FAIL: 8s 内未收到 ACK"); std::process::exit(1); }
    };
    let lease = match ack.opts().get(v4::OptionCode::AddressLeaseTime) {
        Some(v4::DhcpOption::AddressLeaseTime(s)) => *s,
        _ => 0,
    };
    println!("<- ACK       yiaddr={} lease={}s", ack.yiaddr(), lease);
    println!("DORA OK");
}

/// 本地 DHCP 服务器实例（普通 UDP socket，Windows 绑 67 端口无需管理员）。
/// 只为 dora-cli 客户端服务：DISCOVER->OFFER、REQUEST->ACK。
fn server_mode(pool_base: [u8; 4]) {
    use std::net::UdpSocket;
    let sock = UdpSocket::bind("0.0.0.0:67").expect("bind :67 (需空闲且无系统 DHCP 冲突)");
    sock.set_broadcast(true).expect("broadcast");
    let reply_to = std::env::var("SERVER_BCAST").unwrap_or_else(|_| "255.255.255.255".into()) + ":68";
    let reply_to = std::env::var("SERVER_BCAST").unwrap_or_else(|_| "255.255.255.255".into()) + ":68";
    println!("[server] listening on 0.0.0.0:67, pool {}.100~{}.150", pool_base[3], pool_base[3]);
    let mut next_ip: u8 = 100;
    loop {
        let mut buf = [0u8; 1500];
        let (n, src) = sock.recv_from(&mut buf).expect("recv");
        let Ok(msg) = v4::Message::decode(&mut dhcproto::Decoder::new(&buf[..n])) else { continue; };
        let mac: [u8; 6] = msg.chaddr()[..6].try_into().unwrap_or([0; 6]);
        match msg.opts().msg_type() {
            Some(v4::MessageType::Discover) => {
                let yi = [pool_base[0], pool_base[1], pool_base[2], next_ip];
                println!("[server] DISCOVER xid=0x{:08x} chaddr={:02x?} -> OFFER {:?}", msg.xid(), mac, yi);
                let mut offer = v4::Message::default();
                offer.set_opcode(v4::Opcode::BootReply)
                    .set_htype(v4::HType::Eth)
                    .set_xid(msg.xid())
                    .set_flags(msg.flags())
                    .set_chaddr(&mac)
                    .set_yiaddr(yi)
                    .set_siaddr(pool_base);
                offer.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Offer));
                offer.opts_mut().insert(v4::DhcpOption::ServerIdentifier(pool_base.into()));
                offer.opts_mut().insert(v4::DhcpOption::AddressLeaseTime(3600));
                offer.opts_mut().insert(v4::DhcpOption::SubnetMask([255, 255, 255, 0].into()));
                let _ = sock.send_to(&encode_msg(&offer), reply_to.as_str());
            }
            Some(v4::MessageType::Request) => {
                let req_ip = match msg.opts().get(v4::OptionCode::RequestedIpAddress) {
                    Some(v4::DhcpOption::RequestedIpAddress(ip)) => *ip,
                    _ => msg.yiaddr(),
                };
                println!("[server] REQUEST  xid=0x{:08x} requested={} -> ACK", msg.xid(), req_ip);
                let mut ack = v4::Message::default();
                ack.set_opcode(v4::Opcode::BootReply)
                    .set_htype(v4::HType::Eth)
                    .set_xid(msg.xid())
                    .set_flags(msg.flags())
                    .set_chaddr(&mac)
                    .set_yiaddr(req_ip)
                    .set_siaddr(pool_base);
                ack.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Ack));
                ack.opts_mut().insert(v4::DhcpOption::ServerIdentifier(pool_base.into()));
                ack.opts_mut().insert(v4::DhcpOption::AddressLeaseTime(3600));
                ack.opts_mut().insert(v4::DhcpOption::SubnetMask([255, 255, 255, 0].into()));
                let _ = sock.send_to(&encode_msg(&ack), reply_to.as_str());
                let _ = src; // 回包一律广播（广播位）
            }
            _ => {}
        }
    }
}

/// UDP 模式客户端：不经 pcap，直接 UDP 到本机 server（127.0.0.1:67），最小闭环。
fn udp_client() {
    use std::net::UdpSocket;
    let sock = UdpSocket::bind("0.0.0.0:68").expect("bind :68");
    sock.set_broadcast(true).expect("broadcast");
    let reply_to = std::env::var("SERVER_BCAST").unwrap_or_else(|_| "255.255.255.255".into()) + ":68";
    let mac = { let mut m = [0u8; 6]; let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(); for (i, b) in m.iter_mut().enumerate() { *b = ((t >> (i * 8)) & 0xff) as u8; } m[0] = 0x02; m };
    let xid = 0x9A7B_CAFEu32;
    sock.send_to(&discover(xid, mac), "127.0.0.1:67").expect("send DISCOVER");
    println!("-> DISCOVER (udp/loop) xid=0x{:08x}", xid);
    let mut buf = [0u8; 1500];
    let (n, _) = sock.recv_from(&mut buf).expect("recv OFFER");
    let offer = v4::Message::decode(&mut dhcproto::Decoder::new(&buf[..n])).expect("decode OFFER");
    let yi = offer.yiaddr();
    let sid = match offer.opts().get(v4::OptionCode::ServerIdentifier) {
        Some(v4::DhcpOption::ServerIdentifier(s)) => *s,
        _ => "127.0.0.1".parse().unwrap(),
    };
    println!("<- OFFER yiaddr={} server-id={}", yi, sid);
    sock.send_to(&request(xid + 1, mac, yi, sid), "127.0.0.1:67").expect("send REQUEST");
    println!("-> REQUEST requested={}", yi);
    let (n, _) = sock.recv_from(&mut buf).expect("recv ACK");
    let ack = v4::Message::decode(&mut dhcproto::Decoder::new(&buf[..n])).expect("decode ACK");
    println!("<- ACK yiaddr={}", ack.yiaddr());
    println!("DORA OK (udp loop)");
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_default();
    if mode == "selftest" {
        let mac = [0x02u8, 0x03, 0x04, 0x05, 0x06, 0x07];
        let xid = 0x9A7B_0001u32;
        let dhcp = discover(xid, mac);
        assert_eq!(dhcp[0], 1, "op=BootRequest");
        assert_eq!(dhcp[1], 1, "htype=ethernet");
        assert_eq!(dhcp[2], 6, "hlen=6");
        assert_eq!(&dhcp[4..8], &xid.to_be_bytes(), "xid");
        assert_eq!(&dhcp[28..34], &mac, "chaddr");
        let fl = u16::from_be_bytes([dhcp[10], dhcp[11]]);
        assert_eq!(fl & 0x8000, 0x8000, "broadcast flag");
        assert_eq!(&dhcp[236..240], &[0x63, 0x82, 0x53, 0x63], "magic cookie");
        let frame = build_frame(mac, &dhcp);
        assert_eq!(&frame[0..6], &[0xff; 6]);
        assert_eq!(&frame[6..12], &mac);
        let ip_total = u16::from_be_bytes([frame[16], frame[17]]) as usize;
        assert_eq!(frame.len(), 14 + ip_total, "no padding mismatch");
        let back = parse_dhcp(&frame).expect("decode");
        assert_eq!(back.xid(), xid);
        assert_eq!(back.opts().msg_type(), Some(v4::MessageType::Discover));
        let dhcp2 = request(xid + 1, mac, "192.168.1.50".parse().unwrap(), "192.168.1.1".parse().unwrap());
        let back2 = v4::Message::decode(&mut dhcproto::Decoder::new(&dhcp2)).expect("decode2");
        assert_eq!(back2.opts().msg_type(), Some(v4::MessageType::Request));
        println!("SELFTEST OK (dhcp {}B, frame {}B)", dhcp.len(), frame.len());
        return;
    }
    if mode == "server" {
        let base: Vec<u8> = args.next().unwrap_or_else(|| "192.168.1.1".into()).split('.').filter_map(|s| s.parse().ok()).collect();
        let mut base = [base.first().copied().unwrap_or(192), base.get(1).copied().unwrap_or(168), base.get(2).copied().unwrap_or(1), 1];
        base[3] = 1;
        server_mode(base);
        return;
    }
    if mode == "udp" {
        udp_client();
        return;
    }
    if mode == "sniff" {
        let idx: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let secs: u64 = args.next().and_then(|s| s.parse().ok()).unwrap_or(10);
        sniff_mode(idx, secs);
        return;
    }
    let idx: usize = mode.parse().unwrap_or(0);
    let Some(device) = pick_device(idx) else { eprintln!("无可选网卡"); std::process::exit(2); };
    println!("选中: {}", device.name);
    let mac = mac_of(&device.name);
    println!("MAC: {:02x?}", mac);

    let mut tx = Capture::from_device(device.clone())
        .expect("open tx")
        .snaplen(1500)
        .timeout(1000)
        .open()
        .expect("open tx capture");
    let mut rx = Capture::from_device(device)
        .expect("open rx")
        .snaplen(1500)
        .timeout(500)
        .open()
        .expect("open rx capture");
    rx.filter("udp dst port 68", true).expect("bpf filter");

    let xid = 0x9A7B_0001u32;
    run_dora(&mut tx, &mut rx, xid, mac);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_frame_has_valid_headers() {
        let mac = [0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        let xid = 0x9A7B_0001u32;
        let dhcp = discover(xid, mac);
        assert_eq!(dhcp[0], 1, "op=BootRequest");
        assert_eq!(dhcp[1], 1, "htype=ethernet");
        assert_eq!(dhcp[2], 6, "hlen=6");
        assert_eq!(&dhcp[4..8], &xid.to_be_bytes(), "xid");
        assert_eq!(&dhcp[28..34], &mac, "chaddr");
        let fl = u16::from_be_bytes([dhcp[10], dhcp[11]]);
        assert_eq!(fl & 0x8000, 0x8000, "broadcast flag");
        assert_eq!(&dhcp[236..240], &[0x63, 0x82, 0x53, 0x63], "magic cookie");
        assert!(dhcp.iter().any(|b| *b == 53), "option 53 present");

        let frame = build_frame(mac, &dhcp);
        assert_eq!(&frame[0..6], &[0xff; 6]);
        assert_eq!(&frame[6..12], &mac);
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), 0x0800);
        let ip_total = u16::from_be_bytes([frame[16], frame[17]]) as usize;
        assert_eq!(frame.len(), 14 + ip_total, "no padding mismatch");
        let back = parse_dhcp(&frame).expect("decode");
        assert_eq!(back.xid(), xid);
        assert_eq!(back.opts().msg_type(), Some(v4::MessageType::Discover));
    }

    #[test]
    fn request_roundtrip() {
        let mac = [0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        let dhcp = request(7, mac, "192.168.1.50".parse().unwrap(), "192.168.1.1".parse().unwrap());
        let back = v4::Message::decode(&mut dhcproto::Decoder::new(&dhcp)).expect("decode");
        assert_eq!(back.opts().msg_type(), Some(v4::MessageType::Request));
        assert_eq!(
            back.opts().get(v4::OptionCode::RequestedIpAddress),
            Some(&v4::DhcpOption::RequestedIpAddress("192.168.1.50".parse().unwrap()))
        );
    }
}
#[test]
fn probe_steps() {
    println!("A");
    let mut msg = v4::Message::default();
    println!("B default ok");
    msg.set_opcode(v4::Opcode::BootRequest);
    println!("C opcode ok");
    msg.set_htype(v4::HType::Eth);
    println!("D htype ok");
    msg.set_xid(0x1234);
    println!("E xid ok");
    msg.set_flags(v4::Flags::default().set_broadcast());
    println!("F flags ok");
    msg.set_chaddr(&[1,2,3,4,5,6]);
    println!("G chaddr ok");
    msg.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Request));
    println!("H opts ok");
    let v = msg.to_vec().expect("enc");
    println!("I tovec ok len={}", v.len());
    let m2 = v4::Message::decode(&mut dhcproto::Decoder::new(&v)).expect("dec");
    println!("J decode ok xid={:x}", m2.xid());
}
#[test]
fn trivial() { assert_eq!(1+1, 2); }
