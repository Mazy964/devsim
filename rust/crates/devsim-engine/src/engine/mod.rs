//! 设备调度与注册表（阶段1-C：状态管理，供 HTTP API 读写）。
//!
//! 阶段1 的 loop 线程模型：所有 Port/栈操作集中在 **一个** 引擎线程
//! （t5 硬约束 C1）；本模块只维护线程无关的状态快照与配置。

pub mod registry;

pub use registry::{DeviceConfig, DeviceStatus, EngineRegistry};
