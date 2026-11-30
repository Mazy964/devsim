// F: multi-thread tokio + pcap crate merely LINKED (no handle opened)
use std::io::Write;
use std::sync::{Arc, Mutex};

macro_rules! stage { ($($a:tt)*) => { eprintln!($($a)*); let _ = std::io::stderr().flush(); } }

fn main() {
    // keep a pcap symbol reference alive so the import table keeps wpcap.dll
    let n = pcap::Device::list().map(|d| d.len()).unwrap_or(0);
    let state: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![format!("nics={n}")]));
    stage!("[1] listed nics={n}");
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    stage!("[2] rt");
    let s2 = Arc::clone(&state);
    rt.block_on(async move {
        let h = tokio::spawn(async move { s2.lock().unwrap().push("x".into()); });
        h.await.unwrap();
    });
    stage!("[3] after block_on len={}", state.lock().unwrap().len());
    drop(rt);
    stage!("[4] dropped");
    println!("mt_pcap PASS");
}
