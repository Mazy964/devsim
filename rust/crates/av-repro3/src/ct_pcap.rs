// G: current_thread runtime + pcap list (workaround candidate)
use std::io::Write;
macro_rules! stage { ($($a:tt)*) => { eprintln!($($a)*); let _ = std::io::stderr().flush(); } }

fn main() {
    let n = pcap::Device::list().map(|d| d.len()).unwrap_or(0);
    stage!("[1] nics={n}");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    stage!("[2] rt");
    rt.block_on(async {
        let h = tokio::spawn(async { tokio::time::sleep(std::time::Duration::from_millis(20)).await; });
        h.await.unwrap();
    });
    stage!("[3] after block_on");
    drop(rt);
    println!("ct_pcap PASS");
}
