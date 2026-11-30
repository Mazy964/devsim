// single-thread nonblock read + heavy allocation
use pcap::{Active, Capture, Device as PcapIf};

fn main() {
    let name = std::env::args().nth(1).unwrap();
    let dev = PcapIf::list().unwrap().into_iter().find(|d| d.name.contains(&name)).unwrap();
    eprintln!("found {}", dev.name);
    let rx: Capture<Active> = dev.open().unwrap();
    let mut rx = rx.setnonblock().unwrap();
    eprintln!("rx open nonblock");
    let mut got = 0;
    let mut junk: Vec<Vec<u8>> = Vec::new();
    for i in 0..200_000usize {
        junk.push(vec![0u8; 64 + (i % 32)]);
        match rx.next_packet() {
            Ok(p) => got += 1,
            Err(pcap::Error::NoMorePackets) => {}
            Err(e) => { eprintln!("err {e}"); break; }
        }
        if i % 50_000 == 0 { eprintln!("iter {i} got={got}"); }
    }
    eprintln!("total got={got}");
    println!("PCAP_SINGLE_PASS");
}
