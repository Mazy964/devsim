//! CM941Sim Rust engine library（阶段1-C：smoltcp TCP + Modbus + 最小 HTTP API）。
//!
//! 线程模型硬约束（t5）：pcap rx/tx 与 smoltcp poll 同线程。HTTP API（tokio）
//! 只操作 EngineRegistry 的状态快照，不触碰 Port。

pub mod api;
#[cfg(feature = "native")]
pub mod av_guard;
pub mod engine;
pub mod net;
pub mod runtime;
pub mod persist;
pub mod proto;
pub mod sim;
pub mod stack;