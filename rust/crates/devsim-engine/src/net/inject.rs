// t46/A：native 外部注入帧的消费者（lib 层，**不带 native 特性门**，便于单测）。

use std::sync::{Arc, Mutex};

/// 把注入队列里的原始帧搬进优先队列（Critical，由 native tick 线程 sendpacket 直接发线上）。
/// 返回搬运条数。语义 = 「native 侧确实存在消费者」——当年 devices.force_renew 在 native
/// 被禁用正是因为这里没有消费者（帧进 Vec 后无人取用，无界增长）。
pub fn drain_inject_into(queue: &Arc<crate::net::prio::PrioQueue>, inj: &Arc<Mutex<Vec<Vec<u8>>>>) -> usize {
    let frames: Vec<Vec<u8>> = { let mut g = inj.lock().unwrap(); g.drain(..).collect() };
    let n = frames.len();
    for f in frames {
        queue.push(crate::net::prio::Priority::Critical, f);
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    /// t46/A：FORCERENEW 帧必须被搬进优先队列（Critical），且排空后再次 drain 为 0。
    #[test]
    fn t46_inject_frames_reach_outbound_queue() {
        let queue = Arc::new(crate::net::prio::PrioQueue::new(1024));
        let inj: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let mac = [0x02u8, 0x00, 0x9a, 0x41, 0x00, 0x01];
        inj.lock().unwrap().push(crate::proto::dhcp::build_force_renew(mac, 0x1234_5678));
        assert_eq!(inj.lock().unwrap().len(), 1);

        assert_eq!(drain_inject_into(&queue, &inj), 1, "应搬运 1 帧");
        assert!(inj.lock().unwrap().is_empty(), "队列必须被排空（旧缺陷=无界增长）");

        let (prio, frame) = queue.pop().expect("帧应进优先队列");
        assert!(matches!(prio, crate::net::prio::Priority::Critical), "FORCERENEW 必须走 Critical");
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), 0x0800, "应为 IPv4 帧");
        assert_eq!(drain_inject_into(&queue, &inj), 0, "第二次 drain 必须为 0（幂等）");
    }
}
