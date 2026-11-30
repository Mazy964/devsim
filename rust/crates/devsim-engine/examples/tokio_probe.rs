use devsim_engine::engine::registry::EngineRegistry;
use devsim_engine::runtime::{sim::FakeDhcpServer, EngineAssembly, RuntimeConfig};
use std::sync::Arc;

fn main() {
    let cfg = RuntimeConfig { device_count: 2, ..Default::default() };
    let registry = Arc::new(EngineRegistry::new());
    let mut assembly = EngineAssembly::new(cfg.clone(), registry, 0, 1_800_000_000, 42);
    // 设备表 → MAC→IP 映射（FakeDhcpServer 按配置分配语义）
    let addr_map: std::collections::HashMap<[u8; 6], std::net::Ipv4Addr> =
        cfg.device_list().into_iter().map(|(_id, mac, ip, _name)| (mac, ip)).collect();
    let server = FakeDhcpServer { server_ip: cfg.server_ip, server_mac: [2,0,0,0,0,0xfe], lease_secs: 3600, ack_reboot: true, addr_map };
    let mut ms = 0u64;
    while ms < 3000 {
        let mut outbound = Vec::new();
        while let Some((_, f)) = assembly.queue.pop() { outbound.push(f); }
        let mut inbound = Vec::new();
        for f in &outbound {
            println!("ms={ms} outbound ethertype={:02x}{:02x} len={}", f[12], f[13], f.len());
            if let Some(reply) = server.respond(f) {
                println!("  server reply: len={} chaddr={:02x?}", reply.len(), &reply[6..12]);
                inbound.push(reply);
            } else {
                println!("  server: no reply");
            }
        }
        let stats = assembly.tick(ms, 1_800_000_000, &inbound);
        println!("ms={ms} stats bound={} prov={}", stats.bound, stats.provisioning);
        for (i, s) in assembly.slots.iter().enumerate() {
            println!("  dev{} state={:?} bound={} deadline={}", i, s.client.state, s.bound, s.client.deadline_ms());
        }
        ms += 100;
        if assembly.bound_count() == 2 { break; }
    }
}
