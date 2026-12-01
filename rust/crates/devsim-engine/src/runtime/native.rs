//! native 驱动（--features native）：实网段装配。
//!
//! 本机硬教训（t11 实测）：pcap 句柄跨线程（sender 线程持有 tx）→ 0xC0000005 AV，
//! 与 t5 "辅助线程 pcap 读 AV" 同族。因此本机形态 = 单线程 pcap：
//! rx(drain) + tx(sendpacket) + 栈 poll 全在引擎线程（这也是 C1 的字面要求）。
//! 军规1（单发送者）与军规2（优先级顺序）仍成立：只有引擎线程发送，且按
//! PrioQueue 的优先级顺序出队。跨线程队列仅在无 AV 机器验证后恢复。

use super::{AssemblyStats, EngineAssembly};
use crate::net::capture::{CaptureStream, NicParams};
use crate::net::prio::{Priority, PrioQueue};
use pcap::{Active, Capture};
use std::sync::Arc;

pub struct NativeLoop {
    pub assembly: EngineAssembly,
    pub stream: CaptureStream,
    tx: Capture<Active>,
    queue: Arc<PrioQueue>,
    sent_total: std::cell::Cell<u64>,
    arp_total: std::cell::Cell<u64>,
    // t13 诊断累计
    drained_total: std::cell::Cell<u64>,
    fed_total: std::cell::Cell<u64>,
    unknown_total: std::cell::Cell<u64>,
    /// t46/A：native 外部注入帧队列（RPC devices.force_renew 走这里）。
    /// tick 线程每拍 drain，按 Critical 压入出站队列，由 pcap 直接发到线上
    /// （当年 devices.force_renew 在 native 被禁用，正是因为这里没有消费者）。
    tx_inject: Option<std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>>,
}

/// wpcap.dll 已在导入表加载，直接取其 pcap_lib_version 字符串（t13 启动行证据链）。
fn pcap_lib_version_str() -> String {
    unsafe extern "C" { fn pcap_lib_version() -> *const std::os::raw::c_char; }
    unsafe {
        let p = pcap_lib_version();
        if p.is_null() { return "unknown".into(); }
        std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

/// 军规2 帧优先级：TCP SYN-ACK（握手关键路径）为 Critical，其余响应 Normal。
fn eth_frame_priority(frame: &[u8]) -> crate::net::prio::Priority {
    use crate::net::prio::Priority;
    if frame.len() >= 34 && u16::from_be_bytes([frame[12], frame[13]]) == 0x0800 {
        let tcp_off = 14 + ((frame[14] & 0x0f) as usize) * 4;
        if frame.len() >= tcp_off + 14 {
            let flags = frame[tcp_off + 13];
            if flags & 0x12 == 0x12 { return Priority::Critical; }
        }
    }
    Priority::Normal
}

impl NativeLoop {
    pub fn open(
        nic: NicParams,
        assembly: EngineAssembly,
        queue: Arc<PrioQueue>,
        queue_capacity: usize,
    ) -> Result<Self, String> {
        let _ = queue_capacity;
        let mut stream = CaptureStream::open(&nic)?;
        // F5（rev-t14）：BPF 收紧到设备 MAC 集合（+广播 +虚拟 MAC 段排除）。
        // 失败不致命：回退 exclude_self 并告警（filter 语法随 Npcap 版本差异）。
        {
            let macs: Vec<[u8; 6]> = {
                let cfg = &assembly.cfg;
                (0..cfg.device_count).map(|i| cfg.mac_of(i)).collect()
            };
            if let Err(e) = stream.set_shard_filter(&nic, &macs) {
                eprintln!("[native] WARN set_shard_filter failed (回退 exclude_self): {e}");
            }
        }
        let dev = crate::net::capture::find_device(&nic.name)
            .ok_or_else(|| format!("nic not found: {}", nic.name))?;
        let tx = dev.open().map_err(|e| e.to_string())?;
        // t13 加固：启动行打 pcap 版本与 wpcap.dll 实际路径（现场证据链）
        let wpcap_path = Self::find_wpcap_path().unwrap_or_else(|| "wpcap.dll NOT FOUND".into());
        eprintln!("[native] pcap_lib_version={} wpcap={}", pcap_lib_version_str(), wpcap_path);
        Ok(Self { assembly, stream, tx, queue, sent_total: std::cell::Cell::new(0), arp_total: std::cell::Cell::new(0), drained_total: std::cell::Cell::new(0), fed_total: std::cell::Cell::new(0), unknown_total: std::cell::Cell::new(0), tx_inject: None })
    }

    /// 沿 PATH 与 exe 目录找 wpcap.dll 实际加载路径（尽力而为）。
    fn find_wpcap_path() -> Option<String> {
        let mut dirs: Vec<std::path::PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() { if let Some(p) = exe.parent() { dirs.push(p.to_path_buf()); } }
        if let Ok(path) = std::env::var("PATH") {
            dirs.extend(std::env::split_paths(&path));
        }
        for d in dirs {
            let c = d.join("wpcap.dll");
            if c.exists() { return Some(c.to_string_lossy().into_owned()); }
        }
        None
    }

    pub fn sent_total(&self) -> u64 { self.sent_total.get() }
    pub fn drained_total(&self) -> u64 { self.drained_total.get() }
    /// F5：capture drain 错误计数（0 = 接收路径健康）。
    pub fn rx_errors(&self) -> u64 { self.stream.rx_errors() }
    /// F7：满队直丢 Normal 计数。
    pub fn dropped_normal_full(&self) -> u64 { self.queue.dropped_normal_full() }
    /// F7：为 Critical 腾位驱逐 Normal 计数。
    pub fn evicted_for_critical(&self) -> u64 { self.queue.evicted_for_critical() }
    pub fn fed_total(&self) -> u64 { self.fed_total.get() }
    pub fn add_arp(&self, n: u64) { self.arp_total.set(self.arp_total.get() + n); }
    pub fn arp_total(&self) -> u64 { self.arp_total.get() }

    pub fn queue(&self) -> Arc<PrioQueue> {
        self.queue.clone()
    }

    /// A1（fw-align/rev-t14）：优雅停机冲刷——engine 停机时对每个 Bound 槽位
    /// 发单播 DHCP RELEASE，再把队列里的帧全部 sendpacket 出去，**之后**才允许
    /// drop pcap 句柄（顺序：flag→发 RELEASE→出空队列→晚 drop；本机形态单线程，
    /// 无 breakloop/join 步骤）。调用方：HTTP stop_all 路径（run_guarded kill 无
    /// ctrlc，HTTP stop_all 是当前唯一优雅停机入口——使用文档须写明）。
    pub fn shutdown_flush(&mut self) {
        let frames = self.assembly.stop_release_frames();
        let mut queued = 0usize;
        for f in frames {
            let prio = eth_frame_priority(&f);
            self.queue.push(prio, f);
            queued += 1;
        }
        let mut sent = 0usize;
        let mut errs = 0usize;
        while let Some((_, frame)) = self.queue.pop() {
            match self.tx.sendpacket(&frame[..]) {
                Ok(_) => { sent += 1; self.sent_total.set(self.sent_total.get() + 1); }
                Err(_) => { errs += 1; }
            }
        }
        eprintln!("[native] shutdown_flush: RELEASE queued={queued} sent={sent} errs={errs} sent_total={}", self.sent_total.get());
    }

    /// t46/A：接入外部注入帧队列（main 在 NativeLoop::open 之后调用）。
    pub fn set_tx_inject(&mut self, q: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        self.tx_inject = Some(q);
    }

    /// t46/A：把挂起的注入帧搬进出站队列（Critical ⇒ 本拍/下一拍 pcap sendpacket 上导线）。
    /// 每条打一行 inject 日志（t46 定位用：dst/ip/xid/len）。
    fn drain_tx_inject(&mut self) -> usize {
        let Some(q) = self.tx_inject.clone() else { return 0 };
        let n = crate::net::inject::drain_inject_into(&self.queue, &q);
        if n > 0 {
            eprintln!("[native] inject queued={n} (累计 {})", crate::net::inject::inject_tx_total());
        }
        n
    }

    /// 单轮：drain → 分派 → 按优先级顺序把队列出空并 sendpacket（同线程）。
    pub fn tick(&mut self, now_ms: u64, now_unix: u64) -> AssemblyStats {
        // t46/A：注入帧压进出站队列（实测：帧确实上导线，mcp-ops 抓包 3 帧 BOOTP/option 9/广播）
        let _injected = self.drain_tx_inject();
        let frames = self.stream.drain();
        self.drained_total.set(self.drained_total.get() + frames.len() as u64);
        let mut core_inbound = Vec::new();
        for f in frames {
            if f.len() < 14 { continue; }
            let ethertype = u16::from_be_bytes([f[12], f[13]]);
            if ethertype == crate::net::arp::ETH_P_ARP {
                // t13：同时喂给持有 tpa 的设备栈——smoltcp 填充邻接缓存（网关 MAC 学习），
                // 否则 SYN-ACK 因 NeighborPending 发不出。
                self.assembly.feed_arp(f.clone());
                core_inbound.push(f);
                continue;
            }
            if ethertype == 0x0800 {
                // t13 F4：DHCP 一律走状态机（单播也如此——T1 续约 REQUEST 是单播，
                // 之前只分派广播导致续约 REQUEST 石沉大海）。
                if crate::proto::dhcp::parse_frame(&f).is_some() {
                    /* t46/C：native 收包侧认 DHCPFORCERENEW（option 9）并计数。
                       注意：本引擎自己注入的帧不会回环，所以这个计数只反映**外部**（网关/对端）
                       发来的 FORCERENEW；自己注入的条数看 inject_tx。 */
                    if let Some(rx) = crate::proto::dhcp::rx_from_frame(&f) {
                        if rx.msg_type == crate::proto::dhcp::RxType::ForceRenew {
                            crate::net::inject::NATIVE_RX_FORCERENEW
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    core_inbound.push(f);
                    continue;
                }
                let is_bcast = f[0] == 0xff;
                if is_bcast { core_inbound.push(f); continue; }
                // t13 修复：feed_frame 的出帧（SYN-ACK/ARP 代答/Modbus 响应）此前被整体
                // 丢弃（这是 252/1024 档『网关 SYN 全无应答』的直接根因）。现在入队：
                // SYN-ACK 为 Critical（军规2），其余响应 Normal。
                for of in self.assembly.feed_frame(f) {
                    let prio = eth_frame_priority(&of);
                    self.queue.push(prio, of);
                }
                self.fed_total.set(self.fed_total.get() + 1);
            }
        }
        let stats = self.assembly.tick(now_ms, now_unix, &core_inbound);
        let mut sent = 0usize;
        let mut errs = 0usize;
        while let Some((_, frame)) = self.queue.pop() {
            match self.tx.sendpacket(&frame[..]) {
                Ok(_) => { sent += 1; self.sent_total.set(self.sent_total.get() + 1); }
                Err(e) => {
                    errs += 1;
                    if errs <= 3 {
                        eprintln!("[native] sendpacket err #{errs}: {e}");
                    }
                }
            }
        }
        if errs > 0 {
            eprintln!("[native] tick sent={sent} errs={errs}");
        }
        stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// t46/A：native 注入消费者 —— FORCERENEW 帧必须被搬进优先队列（Critical），
    /// 且第二次 drain 为空（幂等排空）。这条单测替代不了真网卡，但能证「确实有消费者」。
    #[test]
    fn t46_inject_frames_reach_outbound_queue() {
        let queue = std::sync::Arc::new(crate::net::prio::PrioQueue::new(1024));
        let inj: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mac = [0x02u8, 0x00, 0x9a, 0x41, 0x00, 0x01];
        inj.lock().unwrap().push(crate::proto::dhcp::build_force_renew(mac, 0x1234_5678));
        assert_eq!(inj.lock().unwrap().len(), 1);

        let n = drain_inject_into(&queue, &inj);
        assert_eq!(n, 1, "应搬运 1 帧");
        assert!(inj.lock().unwrap().is_empty(), "队列必须被排空（无界增长的旧缺陷）");

        let (prio, frame) = queue.pop().expect("帧应进优先队列");
        assert!(matches!(prio, crate::net::prio::Priority::Critical), "FORCERENEW 必须走 Critical");
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), 0x0800, "应为 IPv4 帧");

        assert_eq!(drain_inject_into(&queue, &inj), 0, "第二次 drain 必须为 0（幂等）");
    }
}
