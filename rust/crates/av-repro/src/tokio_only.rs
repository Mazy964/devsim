// A: pure tokio multi-thread runtime, no engine lib
use std::time::Duration;

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let h = tokio::spawn(async { tokio::time::sleep(Duration::from_millis(50)).await; 7u32 });
        assert_eq!(h.await.unwrap(), 7);
    });
    drop(rt);
    println!("tokio_only PASS");
}
