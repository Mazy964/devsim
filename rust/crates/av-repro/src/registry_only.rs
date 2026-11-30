// B: pure engine registry, no tokio
use devsim_engine::engine::registry::{DeviceConfig, EngineRegistry};

fn main() {
    let reg = EngineRegistry::new();
    reg.add_device(DeviceConfig {
        device_id: 1, mac: [2; 6], ipv4: "192.168.101.200".parse().unwrap(),
        unit_id: 1, memory_size: 1024,
    });
    reg.start_device(1).unwrap();
    let snap = reg.snapshot();
    assert_eq!(snap.len(), 1);
    println!("registry_only PASS");
}
