//! 临时探针：CaptureStream 在 I226-V 上能否收到帧（含 DHCP OFFER）。
#[cfg(feature = "native")]
fn main() {
    use devsim_engine::net::capture::{CaptureStream, NicParams};
    let nic = NicParams {
        name: "I226-V".into(),
        mac: [0x58, 0x47, 0xCA, 0x7D, 0x43, 0x67],
        ipv4: std::net::Ipv4Addr::new(192, 168, 101, 250),
        mtu: 1500,
    };
    let mut s = CaptureStream::open(&nic).expect("open");
    let t0 = std::time::Instant::now();
    let mut total = 0usize;
    let mut dhcp = 0usize;
    let mut first: Vec<String> = Vec::new();
    while t0.elapsed().as_secs() < 15 {
        for f in s.drain() {
            total += 1;
            if f.len() >= 14 {
                let et = u16::from_be_bytes([f[12], f[13]]);
                if et == 0x0800 && f.len() > 30 && f[23] == 17 {
                    let sp = u16::from_be_bytes([f[14 + (f[14] as usize & 0xf) * 4 ..][0], f[14 + (f[14] as usize & 0xf) * 4 + 1]]);
                    if sp == 67 {
                        dhcp += 1;
                        if first.len() < 5 { first.push(format!("src={:02x?} len={}", &f[6..12], f.len())); }
                    }
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    println!("rx_probe: total={total} dhcp(67)={dhcp} first={first:?}");
}
#[cfg(not(feature = "native"))]
fn main() { println!("need native"); }
