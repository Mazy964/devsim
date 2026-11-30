//! pcap capture-stream (rx) — constraint C1: opened and polled on the smoltcp thread.

use super::bpf;
use pcap::{Active, Capture, Device as PcapIf};

/// NIC binding for one capture/stream pair.
#[derive(Debug, Clone)]
pub struct NicParams {
    pub name: String,
    pub mac: [u8; 6],
    /// NON-LOCAL virtual IP (constraint C2) — never an address the OS owns.
    pub ipv4: std::net::Ipv4Addr,
    pub mtu: u16,
}

/// Sharding plan for sniffing: 军规 max(SHARDS, N/200).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShardPlan {
    /// configured lower bound (env `CM941SIM_CAPTURE_SHARDS`, default 1)
    pub configured: usize,
    /// device count served by this sniffing layer
    pub device_count: usize,
}

impl ShardPlan {
    /// 军规: shard count = max(SHARDS, N/200) — every shard serves at most 200 devices.
    pub fn shard_count(&self) -> usize {
        let by_devices = self.device_count.div_ceil(200);
        self.configured.max(by_devices)
    }

    /// MAC ranges assigned to shard `idx` (round-robin over the sorted device list
    /// gives even distribution; caller passes the device MACs already ordered).
    pub fn device_macs_for<'a, I: IntoIterator<Item = &'a [u8; 6]>>(
        &self,
        idx: usize,
        macs: I,
    ) -> Vec<[u8; 6]> {
        macs.into_iter().enumerate().filter(|(i, _)| i % self.shard_count() == idx).map(|(_, m)| *m).collect()
    }
}

/// A nonblocking capture stream. Owns the pcap handle; MUST be polled from the same
/// thread that runs the smoltcp loop (constraint C1) — do NOT move it across threads.
pub struct CaptureStream {
    rx: Capture<Active>,
    /// F5（rev-t14）：drain 错误不再静默——错误计数 + 首几条落 stderr。
    /// 此前 `Err(_) => break` 把 pcap 内部错误当"没有包"吞掉，现场表现为
    /// drained/fed 突然归零却无任何线索。
    rx_errors: u64,
    err_logged: u8,
}


/// t13 军规（Kimi 坑 6）：Device::list 只在首次调用时执行一次并缓存——
/// 反复 pcap_findalldevs 在本机已知有崩溃风险，且各处查找结果一致。
static DEVICES: std::sync::OnceLock<Vec<PcapIf>> = std::sync::OnceLock::new();

pub fn cached_devices() -> &'static [PcapIf] {
    DEVICES.get_or_init(|| PcapIf::list().unwrap_or_default())
}

pub fn find_device(name: &str) -> Option<PcapIf> {
    cached_devices()
        .iter()
        .find(|d| {
            d.name == name
                || d.name.contains(name)
                || d.desc.as_deref().map(|s| s.contains(name)).unwrap_or(false)
        })
        .cloned()
}

impl CaptureStream {
    /// Open a nonblocking capture filtered by `bpf::exclude_self` (constraint C3).
    pub fn open(nic: &NicParams) -> Result<Self, String> {
        // t13：Device::list 全进程只调一次（缓存），查找走缓存副本
        let dev = find_device(&nic.name).or_else(|| {
            cached_devices().iter().find(|d| {
                d.desc.as_deref().map(|s| s.contains(&nic.name)).unwrap_or(false)
            }).cloned()
        }).ok_or_else(|| format!("nic not found: {} (可用: {:?})", nic.name,
            cached_devices().iter().filter_map(|d| d.desc.clone()).collect::<Vec<_>>()))?;
        // 虚拟设备 MAC ≠ 网卡 MAC：非混杂模式网卡会丢弃发往虚拟 MAC 的单播帧
        // （网关单播 ARP 探测 / TCP SYN），必须开混杂（builder 阶段设置）。
        let mut rx = pcap::Capture::from_device(dev)
            .map_err(|e| e.to_string())?
            .promisc(true)
            .snaplen(512) // F5：≥DHCP 帧（BOOTP+300B pad≈342B）；256 会截断 DHCP 导致 Bound=0
            .timeout(2000)
            .buffer_size(4 * 1024 * 1024) // F5：4MB 内核缓冲
            .open()
            .map_err(|e| e.to_string())?;
        let mut rx = rx.setnonblock().map_err(|e| e.to_string())?;
        rx.filter(&bpf::exclude_self(nic.mac), false).map_err(|e| e.to_string())?;
        Ok(Self { rx, rx_errors: 0, err_logged: 0 })
    }

    /// Apply a shard-specific filter (device MAC set distribution).
    /// F5（rev-t14）：改用 `bpf::capture_filter` —— exclude_self 扩展到虚拟设备
    /// MAC 段 02:00:9A:41:xx（防 TX 回环重入）+ dst 收紧到设备 MAC 集合，且保留
    /// `ether broadcast`（DHCP OFFER/ACK 与 ARP 请求都是广播，不能被 dst 子句丢掉）。
    pub fn set_shard_filter(&mut self, nic: &NicParams, device_macs: &[[u8; 6]]) -> Result<(), String> {
        self.rx
            .filter(&bpf::capture_filter(nic.mac, device_macs), false)
            .map_err(|e| e.to_string())
    }

    /// One drain pass; returns every frame currently queued in the kernel buffer.
    pub fn drain(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            match self.rx.next_packet() {
                Ok(p) => out.push(p.data.to_vec()),
                Err(pcap::Error::NoMorePackets) | Err(pcap::Error::TimeoutExpired) => break,
                Err(e) => {
                    // F5（rev-t14）：错误不再静默吞掉——计数 + 首几条落 stderr，
                    // 现场可据此区分"没有包"与"capture 已坏"。
                    self.rx_errors += 1;
                    if self.err_logged < 3 {
                        self.err_logged += 1;
                        eprintln!("[capture] drain error #{} (last: {})", self.rx_errors, e);
                    }
                    break; // capture dead; engine-level supervision owns recovery
                }
            }
        }
        out
    }

    /// F5：drain 阶段累计的 pcap 错误次数（0 = 接收路径健康）。
    pub fn rx_errors(&self) -> u64 {
        self.rx_errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(configured: usize, devices: usize) -> ShardPlan {
        ShardPlan { configured, device_count: devices }
    }

    #[test]
    fn shard_count_is_max_of_configured_and_n_over_200() {
        assert_eq!(plan(1, 100).shard_count(), 1);
        assert_eq!(plan(1, 200).shard_count(), 1);
        assert_eq!(plan(1, 201).shard_count(), 2);
        assert_eq!(plan(1, 1000).shard_count(), 5);
        assert_eq!(plan(4, 100).shard_count(), 4); // configured dominates
        assert_eq!(plan(6, 1000).shard_count(), 6);
    }

    #[test]
    fn mac_distribution_round_robin_is_even_and_disjoint() {
        let p = plan(3, 0);
        let macs: Vec<[u8; 6]> = (0u8..9).map(|i| [i; 6]).collect();
        let s0 = p.device_macs_for(0, &macs);
        let s1 = p.device_macs_for(1, &macs);
        let s2 = p.device_macs_for(2, &macs);
        assert_eq!(s0.len(), 3);
        assert_eq!(s1.len(), 3);
        assert_eq!(s2.len(), 3);
        let mut all = [s0, s1, s2].concat();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 9); // no device lost or duplicated
    }
}