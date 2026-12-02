//! net/ — pcap capture-stream adapter, sharding plan, single-sender priority queue.
//!
//! Constraints inherited from t5 spike (rust/SPIKE_smoltcp_pcap.md), MUST hold:
//! C1  pcap rx (nonblocking) and tx (sendpacket) run on the SAME thread as the smoltcp
//!     poll loop. A blocking pcap read on a helper thread corrupts memory on this host.
//! C2  Devices use NON-LOCAL virtual IPs; the OS kernel must never own the simulated
//!     addresses or it will RST peer responses.
//! C3  The capture BPF filter must exclude frames sourced by our own MAC.
//! C4  The default route must point at the real gateway IP (never 0.0.0.0).
//!
//! Military rule 1/2 (军规1/2) live in [`sender`]: one dedicated sender thread with a
//! priority queue; SYN-ACK/ARP are critical, ordinary responses are normal, and when
//! the queue is full normal frames are dropped, never critical ones.

pub mod arp;
/// t14：SYN/ARP/发送侧观测计数（只读统计，供 /status 透出）
pub mod counters;
/// t46/A：native 注入帧消费者（lib 层、无特性门，便于单测）
pub mod inject;
pub mod prio;
// t10: pcap link pulls in wpcap.dll, which conflicts with multi-threaded runtimes on
// this host (100% AV) and kills the lib test harness. Native capture code is now
// feature-gated: build with `--features native` (serve/production), lib tests run
// wpcap-free. See rust/SPIKE_t10_av_rootcause.md.
#[cfg(feature = "native")]
pub mod bpf;
#[cfg(feature = "native")]
pub mod capture;
#[cfg(feature = "native")]
pub mod sender;