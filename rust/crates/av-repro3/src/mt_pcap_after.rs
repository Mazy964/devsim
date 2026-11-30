// H: multi-thread runtime, pcap list AFTER runtime dropped (ordering probe)
use std::io::Write;
macro_rules! stage { ($($a:tt)*) => { eprintln!($($a)*); let _ = std::io::stderr().flush(); } }

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    stage!("[1] rt");
    rt.block_on(async { tokio::time::sleep(std::time::Duration::from_millis(20)).await; });
    stage!("[2] block_on done");
    drop(rt);
    stage!("[3] rt dropped");
    let n = pcap::Device::list().map(|d| d.len()).unwrap_or(0);
    stage!("[4] nics={n}");
    println!("mt_pcap_after PASS");
}
