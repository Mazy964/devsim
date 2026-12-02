//! t14：native 观测计数（**只观测，不改行为**）。SYN/SYN-ACK/ARP 代答/发送队列满，
//! 用于判定"网关 SYN 无应答"到底卡在栈内（邻接 pending）还是发送侧（队列满）。

use std::sync::atomic::{AtomicU64, Ordering};

/// 设备栈收到 SYN 的累计条数（单播 IPv4 + TCP flags&0x02）。
pub static SYN_SEEN: AtomicU64 = AtomicU64::new(0);
/// 设备栈实际产出 SYN|ACK 的累计条数（出栈即计，不代表已上线）。
pub static SYNACK_QUEUED: AtomicU64 = AtomicU64::new(0);
/// 有 SYN 进来但本拍没产出 SYN-ACK 的累计次数（NeighborPending 静默丢的直接指纹）。
pub static SYN_PENDING_DROP: AtomicU64 = AtomicU64::new(0);
/// ARP request 命中自有虚拟 IP 并代答的累计条数。
pub static ARP_HIT: AtomicU64 = AtomicU64::new(0);
/// ARP request 未被代答的累计条数（含"问的不是我们的 IP"，看比例用）。
pub static ARP_MISS: AtomicU64 = AtomicU64::new(0);
/// 出站优先队列因满而丢弃 Normal 帧的累计条数（= PrioQueue::dropped_normal_full）。
pub static TX_QUEUE_FULL: AtomicU64 = AtomicU64::new(0);

pub fn syn_seen() -> u64 { SYN_SEEN.load(Ordering::Relaxed) }
pub fn synack_queued() -> u64 { SYNACK_QUEUED.load(Ordering::Relaxed) }
pub fn syn_pending_drop() -> u64 { SYN_PENDING_DROP.load(Ordering::Relaxed) }
pub fn arp_hit() -> u64 { ARP_HIT.load(Ordering::Relaxed) }
pub fn arp_miss() -> u64 { ARP_MISS.load(Ordering::Relaxed) }
pub fn tx_queue_full() -> u64 { TX_QUEUE_FULL.load(Ordering::Relaxed) }

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn counters_are_monotonic_accessors() {
        let a = syn_seen();
        SYN_SEEN.fetch_add(1, Ordering::Relaxed);
        assert_eq!(syn_seen(), a + 1);
        let b = arp_miss();
        ARP_MISS.fetch_add(2, Ordering::Relaxed);
        assert_eq!(arp_miss(), b + 2);
    }
}
