//! 临时探针：用与 engine 相同的 codec+handle 发一个 DISCOVER，验证是否上网卡。
#[cfg(feature = "native")]
fn main() {
    use proto::dhcp::{DhcpClient, DhcpConfig, Tx};
    let nic_name = "I226-V";
    let our_mac = [0x58u8, 0x47, 0xCA, 0x7D, 0x43, 0x67];
    let dev_mac = [0x02u8, 0x00, 0x9A, 0x41, 0x00, 0x01];
    let dev = pcap::Device::list().expect("list")
        .into_iter()
        .find(|d| d.desc.as_deref().map(|s| s.contains(nic_name)).unwrap_or(false))
        .expect("nic");
    let mut tx = dev.open().expect("open tx");
    let mut client = DhcpClient::new(dev_mac, DhcpConfig::default(), None, 1_800_000_000, 99);
    let _ = client.start(0);
    let payload = client.build_packet(&Tx::Discover);
    let frame = proto::dhcp::dhcp_broadcast_frame(dev_mac, &payload);
    println!("frame len={} src={:02x?}", frame.len(), &frame[6..12]);
    for i in 0..3 {
        match tx.sendpacket(&frame[..]) {
            Ok(_) => println!("send {i}: ok"),
            Err(e) => println!("send {i}: ERR {e}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(800));
    }
}
#[cfg(not(feature = "native"))]
fn main() { println!("need native"); }