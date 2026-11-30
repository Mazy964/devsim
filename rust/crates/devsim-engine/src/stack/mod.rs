//! smoltcp 用户态 TCP 栈集成。
//!
//! - port.rs：收发口抽象（生产 = pcap 同线程口；测试 = 内存管道）
//! - device_stack.rs：单设备栈 + Modbus 服务逻辑

pub mod device_stack;
pub mod port;

pub use device_stack::DeviceStack;
#[cfg(feature = "native")]
pub use port::PcapPort;
pub use port::{PipePort, Port};