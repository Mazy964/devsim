// C: tokio multi-thread runtime + engine registry in the same binary (suspected AV trigger)
use devsim_engine::engine::registry::{DeviceConfig, EngineRegistry};
use std::io::Write;
use std::sync::Arc;

macro_rules! stage { ($($a:tt)*) => { eprintln!($($a)*); let _ = std::io::stderr().flush(); } }

fn main() {
    stage!("[1] registry");
    let reg = Arc::new(EngineRegistry::new());
    reg.add_device(DeviceConfig {
        device_id: 1, mac: [2; 6], ipv4: "192.168.101.200".parse().unwrap(),
        unit_id: 1, memory_size: 1024,
    });
    stage!("[2] rt build");
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    stage!("[3] block_on");
    let r2 = Arc::clone(&reg);
    rt.block_on(async move {
        stage!("[4] spawn");
        let h = tokio::spawn(async move { r2.start_device(1).unwrap(); });
        h.await.unwrap();
    });
    stage!("[5] snapshot");
    let snap = reg.snapshot();
    assert_eq!(snap.len(), 1);
    stage!("[6] drop rt");
    drop(rt);
    stage!("[7] done");
    println!("both PASS");
}
