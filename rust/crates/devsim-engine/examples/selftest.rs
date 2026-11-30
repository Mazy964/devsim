//! 自检可执行：绕开 test harness（本机 cargo test 对 devsim 二进制族
//! 稳定 STATUS_ACCESS_VIOLATION，见 ARCHITECTURE_net.md 已知环境问题）。
//! 与 lib 单测同一批断言，用普通进程跑。

use devsim_engine::engine::registry::{DeviceConfig, DeviceStatus, EngineRegistry};
use devsim_engine::sim::memory::DeviceMemory;
use proto::modbus;
use proto::modbus::RegisterBank;

fn registry_lifecycle() {
    let r = EngineRegistry::new();
    for i in 1u32..=3 {
        r.add_device(DeviceConfig {
            device_id: i,
            mac: [2, 0, 0, 0, 0, i as u8],
            ipv4: std::net::Ipv4Addr::new(192, 168, 101, 100 + i as u8),
            unit_id: i as u8,
            memory_size: 100,
        });
    }
    assert_eq!(r.device_count(), 3);
    assert_eq!(r.start_device(1), Ok(()));
    assert_eq!(r.start_device(99), Err("device 99 not found".into()));
    assert_eq!(r.stop_device(1), Ok(()));
    assert_eq!(r.start_all(), 3);
    assert!(r.running());
    r.mark_running(2);
    let snap = r.snapshot();
    assert_eq!(snap.iter().filter(|(_, s)| *s == DeviceStatus::Running).count(), 1);
    assert_eq!(r.stop_all(), 3);
    assert!(!r.running());
    assert!(r.remove_device(3));
    assert_eq!(r.device_count(), 2);
    println!("PASS engine::registry::lifecycle_transitions");
}

fn modbus_core() {
    let mut mem = DeviceMemory::new(100);
    mem.write_single(0, 0x1234).unwrap();
    mem.write_single(1, 0x5678).unwrap();
    // FC3
    let mut f = vec![0, 0, 0, 0, 0, 6, 1, 3];
    f[0] = 0xBE; f[1] = 0xEF;
    f.extend_from_slice(&0u16.to_be_bytes());
    f.extend_from_slice(&2u16.to_be_bytes());
    let resp = modbus::handle_frame(&f, 1, &mut mem).expect("fc3 reply");
    assert_eq!(resp[7], 3);
    assert_eq!(&resp[9..11], &0x1234u16.to_be_bytes());
    assert_eq!(&resp[11..13], &0x5678u16.to_be_bytes());
    // unit 不匹配 → 静默
    let mut f7 = f.clone();
    f7[6] = 7;
    assert_eq!(modbus::handle_frame(&f7, 1, &mut mem), None);
    // unit 0 读可答 / 写不回包
    let mut f0 = f.clone();
    f0[6] = 0;
    assert!(modbus::handle_frame(&f0, 1, &mut mem).is_some());
    let mut w0 = vec![0, 1, 0, 0, 0, 6, 0, 6];
    w0.extend_from_slice(&5u16.to_be_bytes());
    w0.extend_from_slice(&42u16.to_be_bytes());
    assert_eq!(modbus::handle_frame(&w0, 1, &mut mem), None);
    // FC6
    let mut f6 = vec![0, 1, 0, 0, 0, 6, 1, 6];
    f6.extend_from_slice(&10u16.to_be_bytes());
    f6.extend_from_slice(&0xABCDu16.to_be_bytes());
    let r6 = modbus::handle_frame(&f6, 1, &mut mem).expect("fc6 reply");
    assert_eq!(r6[7], 6);
    assert_eq!(mem.read_range(10, 1).unwrap(), vec![0xABCD]);
    println!("PASS proto::modbus (fc3/fc6/unit-filter/silent-drop)");
}


fn http_contract_sync() {
    use std::sync::Arc;
    // rpc_impl 同步契约验证（axum 层是标准胶水；本机 tokio+engine 组合的 AV
    // 是已知环境问题，见 ARCHITECTURE_net.md / SPIKE 报告第 5 节）。
    use devsim_engine::api::AppState;
    use devsim_engine::engine::registry::EngineRegistry;
    use serde_json::json;
    let reg = Arc::new(EngineRegistry::new());
    reg.add_device(DeviceConfig {
        device_id: 1,
        mac: [2, 0, 0, 0, 0, 1],
        ipv4: std::net::Ipv4Addr::new(192, 168, 101, 100),
        unit_id: 1,
        memory_size: 100,
    });
    let st = AppState::new(reg);
    let p = json!({});
    let r = devsim_engine::api::rpc_impl_for_test(&st, &json!({"device_id":1}), "devices.start").unwrap();
    assert_eq!(r["started"], 1);
    let r = devsim_engine::api::rpc_impl_for_test(&st, &json!({"device_id":1,"start":0,"values":[4660]}), "memory.write").unwrap();
    assert_eq!(r["written"], 1);
    let r = devsim_engine::api::rpc_impl_for_test(&st, &json!({"device_id":1,"start":0,"count":2}), "memory.read").unwrap();
    assert_eq!(r["values"][0], 4660);
    let r = devsim_engine::api::rpc_impl_for_test(&st, &p, "status").unwrap();
    assert_eq!(r["device_count"], 1);
    let r = devsim_engine::api::rpc_impl_for_test(&st, &p, "devices.stop_all").unwrap();
    assert_eq!(r["stopped"], 1);
    assert!(devsim_engine::api::rpc_impl_for_test(&st, &json!({"device_id":99}), "devices.start").is_err());
    println!("PASS http contract (rpc sync semantics)");
}


fn sim_assembly_50() {
    use devsim_engine::engine::registry::EngineRegistry;
    use devsim_engine::net::arp;
    use devsim_engine::runtime::{sim::FakeDhcpServer, EngineAssembly, RuntimeConfig};
    use std::sync::Arc;

    let cfg = RuntimeConfig::default();
    let registry = Arc::new(EngineRegistry::new());
    let mut assembly = EngineAssembly::new(cfg.clone(), registry, 0, 1_800_000_000, 42);
    let mut addr_map = std::collections::HashMap::new();
    for i in 0..cfg.device_count {
        addr_map.insert(cfg.mac_of(i), cfg.ip_of(i));
    }
    let server = FakeDhcpServer {
        server_ip: cfg.server_ip,
        server_mac: [0x02, 0, 0, 0, 0, 0xfe],
        lease_secs: cfg.lease_secs,
        ack_reboot: false,
        addr_map,
    };

    // 推进 6 秒模拟时钟（20 台/s 放行 → 50 台需 ≥2.5s；DORA 若干往返）
    let mut bound = 0;
    let mut ms = 0u64;
    let mut arp_ok = false;
    let mut tick_no_arp_left = 0;
    while ms < 6000 {
        // 出帧 → 假服务器
        let mut outbound = Vec::new();
        while let Some((_, f)) = assembly.queue.pop() { outbound.push(f); }
        let mut inbound = Vec::new();
        for f in outbound {
            if let Some(reply) = server.respond(&f) { inbound.push(reply); }
        }
        // 注入一个网关 ARP request（对第一台），验证代答
        if !arp_ok {
            let req = arp::build_request([0x02, 0, 0, 0, 0, 0x64], cfg.server_ip, cfg.ip_of(0));
            inbound.push(req);
        }
        let stats = assembly.tick(ms, 1_800_000_000, &inbound);
        bound = stats.bound;
        if !arp_ok && stats.arp_replies > 0 { arp_ok = true; }
        ms += 100;
        if arp_ok { tick_no_arp_left += 1; }
    }
    assert_eq!(bound, 50, "all 50 devices must reach Bound, got {bound}");
    assert!(arp_ok, "ARP responder must answer for virtual IP");
    assert!(assembly.bound_count() == 50);
    assert_eq!(assembly.lease_cache.len(), 50, "lease cache must hold 50 leases");
    println!("PASS sim assembly: 50/50 DHCP Bound + ARP reply (sim clock 6s, no real gateway)");
}

fn main() {
    registry_lifecycle();
    modbus_core();
    e2e_pipe();
    http_contract_sync();
    sim_assembly_50();
    println!("SELFTEST OK");
}
// ---------------------------------------------------------------- E2E：ARP→TCP→Modbus（内存管道，无 pcap）

fn e2e_pipe() {
    use devsim_engine::stack::device_stack::{DeviceStack, PortDevice, Rx, Tx, NoopDevice};
    use devsim_engine::stack::port::{PipePort, Port};
    use smoltcp::iface::{Config, Interface, SocketSet};
    use smoltcp::phy::Device;
    use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer, State as TcpState};
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr};
    use std::net::Ipv4Addr;

    struct GatewaySide {
        iface: Interface,
        sockets: SocketSet<'static>,
        tcp: smoltcp::iface::SocketHandle,
        /// H2：本设备地址集（PortDevice.ips 的 ICMP 判据来源）
        ipv4: Ipv4Addr,
    }

    impl GatewaySide {
        fn new(mac: [u8; 6], ipv4: Ipv4Addr, target: Ipv4Addr) -> Self {
            let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
            config.random_seed = 99;
            let mut iface = Interface::new(config, &mut NoopDevice, SmolInstant::now());
            iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::Ipv4(ipv4), 24));
            });
            let _ = iface.routes_mut().add_default_ipv4_route(target);
            let mut sockets = SocketSet::new(vec![]);
            let tcp = sockets.add(TcpSocket::new(
                SocketBuffer::new(vec![0; 4096]),
                SocketBuffer::new(vec![0; 4096]),
            ));
            Self { iface, sockets, tcp, ipv4 }
        }
        fn connect(&mut self, target: Ipv4Addr, port: u16) {
            let cx = self.iface.context();
            self.sockets.get_mut::<TcpSocket>(self.tcp)
                .connect(cx, (target, port), 51_234)
                .expect("connect");
        }
        fn step(&mut self, port: &mut PipePort) -> Option<Vec<u8>> {
            {
                let ips = [self.ipv4];
                let mut dev = PortDevice { port, mtu: 1500, ips: &ips };
                self.iface.poll(SmolInstant::now(), &mut dev, &mut self.sockets);
            }
            let sock = self.sockets.get_mut::<TcpSocket>(self.tcp);
            let mut out = Vec::new();
            let _ = sock.recv(|d| { out.extend_from_slice(d); (d.len(), ()) });
            if out.is_empty() { None } else { Some(out) }
        }
        fn send(&mut self, port: &mut PipePort, data: &[u8]) {
            self.sockets.get_mut::<TcpSocket>(self.tcp).send_slice(data).expect("send");
            let ips = [self.ipv4];
            let mut dev = PortDevice { port, mtu: 1500, ips: &ips };
            self.iface.poll(SmolInstant::now(), &mut dev, &mut self.sockets);
        }
    }

    let dev_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let gw_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    let dev_ip = Ipv4Addr::new(192, 168, 101, 200);
    let gw_ip = Ipv4Addr::new(192, 168, 101, 1);

    let (mut dev_port, mut gw_port) = PipePort::pair();
    let mut ds = DeviceStack::new(dev_mac, dev_ip, Some(gw_ip));
    let mut gw = GatewaySide::new(gw_mac, gw_ip, dev_ip);
    let mut mem = DeviceMemory::new(100);
    mem.write_single(0, 0x1234).unwrap();
    mem.write_single(1, 0x5678).unwrap();

    // 1) ARP 代答
    gw_port.transmit(&devsim_engine::net::arp::build_request(gw_mac, gw_ip, dev_ip));
    let mut got_arp = false;
    for _ in 0..40 {
        ds.poll_step(&mut dev_port, &mut mem, 1);
        std::thread::sleep(std::time::Duration::from_millis(2));
        while let Some(f) = gw_port.receive() {
            if f.len() >= 42
                && u16::from_be_bytes([f[12], f[13]]) == devsim_engine::net::arp::ETH_P_ARP
                && f[21] == 2
            {
                assert_eq!(&f[6..12], &dev_mac);
                got_arp = true;
            }
        }
        if got_arp { break; }
    }
    assert!(got_arp, "device must answer ARP for its virtual IP");
    println!("PASS e2e ARP reply for virtual IP");

    // 2) TCP 握手
    gw.connect(dev_ip, modbus::TCP_PORT);
    let mut established = false;
    for _ in 0..100 {
        ds.poll_step(&mut dev_port, &mut mem, 1);
        std::thread::sleep(std::time::Duration::from_millis(2));
        gw.step(&mut gw_port);
        if gw.sockets.get::<TcpSocket>(gw.tcp).state() == TcpState::Established {
            established = true;
            break;
        }
    }
    assert!(established, "TCP handshake must complete over pipe");
    println!("PASS e2e TCP handshake over pipe");

    // 3) FC6 / FC3 / FC16
    let mut fc6 = vec![0, 1, 0, 0, 0, 6, 1, 6];
    fc6.extend_from_slice(&10u16.to_be_bytes());
    fc6.extend_from_slice(&0xABCDu16.to_be_bytes());
    gw.send(&mut gw_port, &fc6);

    let mut fc3 = vec![0, 0, 0, 0, 0, 6, 1, 3];
    fc3[1] = 0x77; // tid = 0x0077
    fc3.extend_from_slice(&10u16.to_be_bytes());
    fc3.extend_from_slice(&1u16.to_be_bytes());
    gw.send(&mut gw_port, &fc3);

    let mut fc16 = vec![0, 0, 0, 0, 0, 11, 1, 16];
    fc16[1] = 0x88; // tid = 0x0088
    fc16.extend_from_slice(&20u16.to_be_bytes());
    fc16.extend_from_slice(&2u16.to_be_bytes());
    fc16.push(4);
    fc16.extend_from_slice(&1u16.to_be_bytes());
    fc16.extend_from_slice(&2u16.to_be_bytes());
    gw.send(&mut gw_port, &fc16);

    let mut replies: Vec<u8> = Vec::new();
    for _ in 0..300 {
        ds.poll_step(&mut dev_port, &mut mem, 1);
        std::thread::sleep(std::time::Duration::from_millis(2));
        if let Some(r) = gw.step(&mut gw_port) {
            replies.extend(r);
        }
        if replies.windows(2).any(|w| w == 0x88u16.to_be_bytes()) { break; }
    }
    assert!(replies.len() > 12, "modbus replies missing");
    assert_eq!(&replies[0..2], &1u16.to_be_bytes());
    assert_eq!(replies[7], 6);
    assert_eq!(mem.read_range(10, 1).unwrap(), vec![0xABCD]);
    let p3 = replies.windows(2).position(|w| w == 0x77u16.to_be_bytes()).expect("fc3 reply");
    assert_eq!(replies[p3 + 7], 3);
    assert_eq!(&replies[p3 + 9..p3 + 11], &0xABCDu16.to_be_bytes());
    let p16 = replies.windows(2).position(|w| w == 0x88u16.to_be_bytes()).expect("fc16 reply");
    assert_eq!(replies[p16 + 7], 16);
    assert_eq!(mem.read_range(20, 2).unwrap(), vec![1, 2]);
    println!("PASS e2e Modbus FC3/FC6/FC16 roundtrip");
}

fn main_placeholder_removed() {}