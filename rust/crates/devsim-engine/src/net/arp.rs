//! ARP 应答器 — 虚拟设备代答网关的 ARP 请求（军规2：ARP 回复为 Critical 优先级）。
//!
//! 纯逻辑：handle 只做 解析→查表→组回复帧，不发包。engine 把返回帧以
//! `Priority::Critical` 投给单发送线程（军规1）。

use std::net::Ipv4Addr;
use std::collections::HashMap;

pub const ETH_P_ARP: u16 = 0x0806;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpPacket {
    pub sha: [u8; 6], // sender hardware addr
    pub spa: Ipv4Addr, // sender protocol addr
    pub tha: [u8; 6], // target hardware addr
    pub tpa: Ipv4Addr, // target protocol addr
    pub is_request: bool,
}

/// 解析以太帧中的 ARP。
pub fn parse_arp(raw: &[u8]) -> Option<ArpPacket> {
    if raw.len() < 14 + 28 { return None; }
    if u16::from_be_bytes([raw[12], raw[13]]) != ETH_P_ARP { return None; }
    let a = &raw[14..42];
    if u16::from_be_bytes([a[0], a[1]]) != 1 { return None; } // HTYPE ethernet
    if [a[2], a[3]] != [0x08, 0x00] || a[4] != 6 || a[5] != 4 { return None; } // PTYPE IPv4 / HLEN 6 / PLEN 4
    let oper = u16::from_be_bytes([a[6], a[7]]);
    let ip = |o: usize| Ipv4Addr::new(a[o], a[o + 1], a[o + 2], a[o + 3]);
    let mut sha = [0u8; 6];
    sha.copy_from_slice(&a[8..14]);
    let mut tha = [0u8; 6];
    tha.copy_from_slice(&a[18..24]);
    Some(ArpPacket { sha, spa: ip(14), tha, tpa: ip(24), is_request: oper == 1 })
}

/// 组 ARP reply 以太帧。
pub fn build_reply(our_mac: [u8; 6], our_ip: Ipv4Addr, to_mac: [u8; 6], to_ip: Ipv4Addr) -> Vec<u8> {
    build_arp_frame(to_mac, our_mac, our_ip, to_mac, to_ip, 2)
}

/// 组 ARP request 以太帧（免费 ARP / 主动探测用，目的 MAC 广播）。
pub fn build_request(src_mac: [u8; 6], src_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    let bcast = [0xffu8; 6];
    let zero = [0u8; 6];
    build_arp_frame(bcast, src_mac, src_ip, zero, target_ip, 1)
}

fn build_arp_frame(
    eth_dst: [u8; 6],
    sha: [u8; 6],
    spa: Ipv4Addr,
    tha: [u8; 6],
    tpa: Ipv4Addr,
    oper: u16,
) -> Vec<u8> {
    let spa = spa.octets();
    let tpa = tpa.octets();
    let mut f = Vec::with_capacity(42);
    f.extend_from_slice(&eth_dst);
    f.extend_from_slice(&sha);
    f.extend_from_slice(&ETH_P_ARP.to_be_bytes());
    f.extend_from_slice(&1u16.to_be_bytes()); // HTYPE
    f.extend_from_slice(&0x0800u16.to_be_bytes()); // PTYPE
    f.push(6); // HLEN
    f.push(4); // PLEN
    f.extend_from_slice(&oper.to_be_bytes());
    f.extend_from_slice(&sha);
    f.extend_from_slice(&spa);
    f.extend_from_slice(&tha);
    f.extend_from_slice(&tpa);
    f
}

/// 虚拟设备 ARP 表：MAC → 虚拟 IP（冗余双链接：同一 MAC 可持多网关池的多个 IP）。
#[derive(Debug, Default)]
pub struct ArpResponder {
    owned: HashMap<[u8; 6], Vec<Ipv4Addr>>,
}

impl ArpResponder {
    pub fn new() -> Self { Self::default() }

    pub fn add_device(&mut self, mac: [u8; 6], ip: Ipv4Addr) {
        let v = self.owned.entry(mac).or_default();
        if !v.contains(&ip) { v.push(ip); }
    }

    pub fn remove_device(&mut self, mac: &[u8; 6]) {
        self.owned.remove(mac);
    }

    /// t13 协调项②：只移除某 MAC 的一个 IP（双租约下不能整 MAC 删）。
    /// 用于受理 set_ipv4（真实租约）时移除构造期的组态幻影 IP。
    pub fn remove_ip(&mut self, mac: &[u8; 6], ip: Ipv4Addr) {
        if let Some(v) = self.owned.get_mut(mac) {
            v.retain(|x| *x != ip);
        }
    }

    pub fn len(&self) -> usize { self.owned.len() }
    pub fn is_empty(&self) -> bool { self.owned.is_empty() }
    pub fn ip_of(&self, mac: &[u8; 6]) -> Option<Ipv4Addr> { self.owned.get(mac)?.first().copied() }

    /// 处理一帧：若是询问我们所持虚拟 IP 的 ARP request，返回代答 reply 帧。
    pub fn handle(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let p = parse_arp(frame)?;
        if !p.is_request { return None; }
        // t14：ARP 代答命中/未命中观测（只计不改）
        match self.owned.iter().find(|(_, ips)| ips.contains(&p.tpa)) {
            Some((mac, _)) => {
                crate::net::counters::ARP_HIT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Some(build_reply(*mac, p.tpa, p.sha, p.spa))
            }
            None => {
                crate::net::counters::ARP_MISS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                None
            }
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn mac() -> [u8; 6] { [0x02, 0x11, 0x22, 0x33, 0x44, 0x55] }

    #[test]
    fn reply_to_request_for_owned_ip() {
        let mut r = ArpResponder::new();
        let ip: Ipv4Addr = "172.18.1.101".parse().unwrap();
        r.add_device(mac(), ip);
        let req = build_request([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], "172.18.1.1".parse().unwrap(), ip);
        let reply = r.handle(&req).expect("应代答");
        let p = parse_arp(&reply).expect("reply decodes");
        assert!(!p.is_request);
        assert_eq!(p.spa, ip);
        assert_eq!(p.sha, mac());
        assert_eq!(p.tha, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(&reply[0..6], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], "单播回给请求者");
        assert_eq!(u16::from_be_bytes([reply[12], reply[13]]), ETH_P_ARP);
    }

    #[test]
    fn ignores_request_for_unknown_ip() {
        let mut r = ArpResponder::new();
        r.add_device(mac(), "172.18.1.101".parse().unwrap());
        let req = build_request([0xaa; 6], "172.18.1.1".parse().unwrap(), "172.18.1.200".parse().unwrap());
        assert!(r.handle(&req).is_none());
    }

    #[test]
    fn ignores_reply_and_garbage() {
        let r = ArpResponder::new();
        assert!(r.handle(&[0u8; 42]).is_none());
        assert!(r.handle(&[0u8; 10]).is_none());
        let mut m = ArpResponder::new();
        m.add_device(mac(), "10.0.0.1".parse().unwrap());
        let reply = build_reply(mac(), "10.0.0.1".parse().unwrap(), [1; 6], "10.0.0.2".parse().unwrap());
        assert!(m.handle(&reply).is_none(), "reply 不触发代答");
    }

    #[test]
    fn remove_device_stops_answering() {
        let mut r = ArpResponder::new();
        let ip: Ipv4Addr = "10.0.0.9".parse().unwrap();
        r.add_device(mac(), ip);
        assert_eq!(r.ip_of(&mac()), Some(ip));
        r.remove_device(&mac());
        assert!(r.is_empty());
        let req = build_request([0xaa; 6], "10.0.0.1".parse().unwrap(), ip);
        assert!(r.handle(&req).is_none());
    }

    #[test]
    fn many_devices_all_answer() {
        let mut r = ArpResponder::new();
        let reqs: Vec<Vec<u8>> = (0u8..50)
            .map(|i| {
                let m = [0x02, 0, 0, 0, 0, i];
                let ip: Ipv4Addr = format!("172.18.1.{}", i).parse().unwrap();
                let _ = m;
                r.add_device([0x02, 0, 0, 0, 0, i], ip);
                build_request([0xaa; 6], "172.18.1.1".parse().unwrap(), ip)
            })
            .collect();
        assert_eq!(r.len(), 50);
        for req in reqs {
            assert!(r.handle(&req).is_some(), "50 台全部应代答");
        }
    }
}