// t46：native 外部注入帧的消费者 + 计数（lib 层，**不带 native 特性门**，便于单测与 status 透出）。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// t46/B：注入帧**确实被压进出站队列**（= 上导线）的累计条数。
pub static INJECT_TX: AtomicU64 = AtomicU64::new(0);
/// t46/C：native 收包侧认出 DHCPFORCERENEW（option 9）的累计条数。
pub static NATIVE_RX_FORCERENEW: AtomicU64 = AtomicU64::new(0);

pub fn inject_tx_total() -> u64 { INJECT_TX.load(Ordering::Relaxed) }
pub fn native_rx_forcerenew_total() -> u64 { NATIVE_RX_FORCERENEW.load(Ordering::Relaxed) }

/// 把注入队列里的原始帧搬进优先队列（Critical ⇒ native tick 稍后用 pcap sendpacket 发上导线）。
/// 语义 = 「native 侧确实存在消费者」——当年 devices.force_renew 在 native 被禁用正是因为这里
/// 没有消费者（帧进 Vec 后无人取用，无界增长）。返回搬运条数（同时累加 INJECT_TX）。
pub fn drain_inject_into(queue: &Arc<crate::net::prio::PrioQueue>, inj: &Arc<Mutex<Vec<Vec<u8>>>>) -> usize {
    let frames: Vec<Vec<u8>> = { let mut g = inj.lock().unwrap(); g.drain(..).collect() };
    let n = frames.len();
    for f in frames {
        queue.push(crate::net::prio::Priority::Critical, f);
    }
    INJECT_TX.fetch_add(n as u64, Ordering::Relaxed);
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    /// t46/A：FORCERENEW 帧必须被搬进优先队列（Critical），排空后再次 drain 为 0。
    #[test]
    fn t46_inject_frames_reach_outbound_queue() {
        let queue = Arc::new(crate::net::prio::PrioQueue::new(1024));
        let inj: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let mac = [0x02u8, 0x00, 0x9a, 0x41, 0x00, 0x01];
        inj.lock().unwrap().push(crate::proto::dhcp::build_force_renew(mac, 0x1234_5678));
        assert_eq!(inj.lock().unwrap().len(), 1);

        let before = inject_tx_total();
        assert_eq!(drain_inject_into(&queue, &inj), 1, "应搬运 1 帧");
        assert!(inj.lock().unwrap().is_empty(), "队列必须被排空（旧缺陷=无界增长）");
        assert_eq!(inject_tx_total(), before + 1, "计数必须 +1（status 透出用）");

        let (prio, frame) = queue.pop().expect("帧应进优先队列");
        assert!(matches!(prio, crate::net::prio::Priority::Critical), "FORCERENEW 必须走 Critical");
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), 0x0800, "应为 IPv4 帧");
        assert_eq!(drain_inject_into(&queue, &inj), 0, "第二次 drain 必须为 0（幂等）");
    }
}
