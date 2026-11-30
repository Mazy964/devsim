//! CM941Sim protocol core.
//!
//! Pure protocol codecs and state machines, no I/O. Shared by the engine
//! (devsim) and offline conformance tests against the Python
//! reference implementation.

pub mod dhcp;
pub mod modbus;
