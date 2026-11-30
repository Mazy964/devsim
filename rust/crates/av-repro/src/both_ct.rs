// D: same as both but with a current_thread runtime (workaround candidate)
use devsim_engine::engine::registry::{DeviceConfig, EngineRegistry};
use std::sync::Arc;

fn main() {
    let reg = Arc::new(EngineRegistry::new());
    reg.add_device(DeviceConfig {
        device_id: 1, mac: [2; 6], ipv4: "192.168.101.200".parse().unwrap(),
        unit_id: 1, memory_size: 1024,
    });
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let r2 = Arc::clone(&reg);
    rt.block_on(async move {
        let h = tokio::spawn(async move { r2.start_device(1).unwrap(); });
        h.await.unwrap();
    });
    let snap = reg.snapshot();
    assert_eq!(snap.len(), 1);
    drop(rt);
    println!("both_ct PASS");
}
