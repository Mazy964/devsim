// E: multi-thread runtime + plain Arc<Mutex<HashMap>> - isolates engine lib & pcap
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

macro_rules! stage { ($($a:tt)*) => { eprintln!($($a)*); let _ = std::io::stderr().flush(); } }

fn main() {
    let state: Arc<Mutex<HashMap<u32, String>>> = Arc::new(Mutex::new(HashMap::new()));
    state.lock().unwrap().insert(1, "dev".into());
    stage!("[1] state");
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    stage!("[2] rt");
    let s2 = Arc::clone(&state);
    rt.block_on(async move {
        let h = tokio::spawn(async move { s2.lock().unwrap().insert(2, "x".into()); });
        h.await.unwrap();
    });
    stage!("[3] after block_on, len={}", state.lock().unwrap().len());
    drop(rt);
    stage!("[4] dropped");
    println!("mt_plain PASS");
}
