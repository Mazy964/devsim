//! 阶段1-D① 全链路装配：core_asm（I/O 无关核心）、sim（本机预验证）、
//! native（--features native 实网驱动）。

pub mod sim;

#[cfg(feature = "native")]
pub mod native;

pub(crate) mod core_asm;
pub use core_asm::*;
