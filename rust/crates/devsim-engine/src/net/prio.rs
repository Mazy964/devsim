//! 优先级队列（军规2）——纯 Rust，无 pcap；供 sender（native）与 runtime 核心（sim/native 共用）。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    /// ordinary Modbus / protocol responses — droppable under load
    Normal = 0,
    /// SYN-ACK, ARP replies, anything whose loss stalls a peer handshake
    Critical = 1,
}

/// Bounded priority queue with drop-NORMAL-when-full semantics.
///
/// F7（rev-t14）：内部改为 critical/normal 双 VecDeque，push/pop 均为 O(1)。
/// 旧实现单 Vec + 线性扫描（push rposition / pop position），16k 帧洪峰下
/// 是 O(n²)（实测可卡死发送节奏）。语义不变：
/// - Critical 永不丢（容量满时驱逐最老 Normal 入队）；
/// - 同优先级 FIFO；pop 时 Critical 全部先于 Normal。
/// - 丢弃拆双计数器：dropped_normal_full（满队直接丢 Normal）与
///   evicted_for_critical（为 Critical 腾位驱逐 Normal），合计 = dropped_total。
pub struct PrioQueue {
    inner: Mutex<Inner>,
    capacity: usize,
    dropped_normal_full: AtomicU64,
    evicted_for_critical: AtomicU64,
}

#[derive(Default)]
struct Inner {
    critical: VecDeque<Vec<u8>>,
    normal: VecDeque<Vec<u8>>,
}

impl Inner {
    fn total(&self) -> usize {
        self.critical.len() + self.normal.len()
    }
}

impl PrioQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            capacity,
            dropped_normal_full: AtomicU64::new(0),
            evicted_for_critical: AtomicU64::new(0),
        }
    }

    /// Push a frame. Returns false when a NORMAL frame was dropped (queue full).
    /// CRITICAL frames always enter; if the queue is full the oldest queued
    /// NORMAL frame is evicted to make room.
    pub fn push(&self, prio: Priority, frame: Vec<u8>) -> bool {
        let mut q = self.inner.lock().unwrap();
        if q.total() < self.capacity {
            match prio {
                Priority::Normal => q.normal.push_back(frame),
                Priority::Critical => q.critical.push_back(frame),
            }
            return true;
        }
        match prio {
            Priority::Normal => {
                self.dropped_normal_full.fetch_add(1, Ordering::Relaxed);
                crate::net::counters::TX_QUEUE_FULL.fetch_add(1, Ordering::Relaxed);
                false
            }
            Priority::Critical => {
                // evict the oldest queued NORMAL frame to make room
                if q.normal.pop_front().is_some() {
                    self.evicted_for_critical.fetch_add(1, Ordering::Relaxed);
                }
                // queue all-critical (should not happen at sane capacities): still take it
                q.critical.push_back(frame);
                true
            }
        }
    }

    /// Pop the highest-priority, oldest frame. None when empty.
    pub fn pop(&self) -> Option<(Priority, Vec<u8>)> {
        let mut q = self.inner.lock().unwrap();
        if let Some(f) = q.critical.pop_front() {
            return Some((Priority::Critical, f));
        }
        q.normal.pop_front().map(|f| (Priority::Normal, f))
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().total()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn dropped_total(&self) -> u64 {
        self.dropped_normal_full.load(Ordering::Relaxed) + self.evicted_for_critical.load(Ordering::Relaxed)
    }

    /// F7：满队被直接丢弃的 Normal 帧数（发送端跟不上生产端）。
    pub fn dropped_normal_full(&self) -> u64 {
        self.dropped_normal_full.load(Ordering::Relaxed)
    }

    /// F7：为 Critical 腾位被驱逐的 Normal 帧数（Critical 洪峰挤占带宽）。
    pub fn evicted_for_critical(&self) -> u64 {
        self.evicted_for_critical.load(Ordering::Relaxed)
    }
}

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

    #[test]
    fn full_queue_drops_normal_but_never_critical() {
        let q = PrioQueue::new(2);
        assert!(q.push(Priority::Normal, vec![1]));
        assert!(q.push(Priority::Normal, vec![2]));
        // full: normal is dropped
        assert!(!q.push(Priority::Normal, vec![3]));
        assert_eq!(q.dropped_total(), 1);
        assert_eq!(q.dropped_normal_full(), 1); // F7: 满队直丢计数
        assert_eq!(q.evicted_for_critical(), 0);
        // full: critical evicts the oldest queued normal and enters
        assert!(q.push(Priority::Critical, vec![0xff]));
        assert_eq!(q.dropped_total(), 2);
        assert_eq!(q.evicted_for_critical(), 1); // F7: 驱逐计数
        assert_eq!(q.pop().map(|(_, f)| f), Some(vec![0xff]));
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn all_critical_queue_still_accepts_critical() {
        let q = PrioQueue::new(1);
        assert!(q.push(Priority::Critical, vec![1]));
        assert!(q.push(Priority::Critical, vec![2])); // never dropped
        assert_eq!(q.len(), 2);
        assert_eq!(q.dropped_total(), 0);
    }

    #[test]
    fn oldest_critical_served_first_when_multiple() {
        let q = PrioQueue::new(8);
        q.push(Priority::Critical, vec![10]);
        q.push(Priority::Normal, vec![20]);
        q.push(Priority::Critical, vec![30]);
        assert_eq!(q.pop().map(|(_, f)| f), Some(vec![10])); // oldest critical
        assert_eq!(q.pop().map(|(_, f)| f), Some(vec![30]));
        assert_eq!(q.pop().map(|(_, f)| f), Some(vec![20]));
    }

    /// F7：16k 帧洪峰必须 O(n) 完成（旧 Vec+线性扫描为 O(n²)，回归护栏）。
    #[test]
    fn flood_16k_completes_fast_and_counts_drops() {
        let q = PrioQueue::new(16384);
        let t0 = std::time::Instant::now();
        for i in 0..20000u32 {
            let p = if i % 100 == 0 { Priority::Critical } else { Priority::Normal };
            let _ = q.push(p, vec![i as u8]);
        }
        let push_ms = t0.elapsed().as_millis();
        let mut n = 0;
        while q.pop().is_some() {
            n += 1;
        }
        // 口径（对齐 rev-t14 复核）：20000 帧中 200 个 Critical（i%100==0）。
        // 填充期（前 16384 帧）先收 164 个 Critical；满队后余 200-164=36 个 Critical
        // 逐个驱逐一个 Normal（容量守恒）⇒ pop 总数 = capacity = 16384。
        // 19800 个 Normal 中被"满队直丢"的 = 19800 - (16384 - 164) = 3580。
        assert_eq!(n, 16384);
        assert_eq!(q.len(), 0);
        assert_eq!(q.evicted_for_critical(), 36);
        assert_eq!(q.dropped_normal_full(), 19800 - (16384 - 164));
        assert!(push_ms < 2000, "push flood took {push_ms}ms (O(n^2) regression?)");
    }
}
