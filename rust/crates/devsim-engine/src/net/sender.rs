//! 军规1/2 的队列语义承载模块。
//!
//! 军规2: SYN-ACK / ARP-replies are CRITICAL; ordinary protocol responses are NORMAL.
//! When the queue is full, NORMAL frames are dropped, CRITICAL never (PrioQueue).
//!
//! 军规1（每 NIC 唯一发送者）现状：t11 实测 pcap 句柄跨线程 → 0xC0000005 AV，
//! native 形态 = 单线程 pcap（rx+tx+poll 全在引擎线程），发送直接在该线程
//! 按队列优先级顺序出队 sendpacket。跨线程 `spawn_sender` 旧实现已按
//! rev-t14/F7 判定死代码删除；待"无 AV 机器复验清单"（SPIKE_t10 §4）通过后
//! 如需跨线程发送再按同一语义重建。

pub use super::prio::{Priority, PrioQueue};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_frames_are_ordered_fifo() {
        let q = PrioQueue::new(8);
        assert!(q.push(Priority::Normal, vec![1]));
        assert!(q.push(Priority::Normal, vec![2]));
        assert_eq!(q.pop(), Some((Priority::Normal, vec![1])));
        assert_eq!(q.pop(), Some((Priority::Normal, vec![2])));
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn critical_jumps_ahead_of_normal() {
        let q = PrioQueue::new(8);
        q.push(Priority::Normal, vec![1]);
        q.push(Priority::Normal, vec![2]);
        q.push(Priority::Critical, vec![0xff]);
        assert_eq!(q.pop().map(|(_, f)| f), Some(vec![0xff])); // critical first
        assert_eq!(q.pop().map(|(_, f)| f), Some(vec![1]));
    }
}
