//! 每设备内存：holding registers（FC3/6/16 目标）。方案：每设备一份 Arc<RwLock>。

use proto::modbus::{ExceptionCode, RegisterBank};
use std::collections::HashMap;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// 单设备寄存器内存。地址从 0 起，size 固定上限（默认 65536 懒分配）。
#[derive(Debug)]
pub struct DeviceMemory {
    holding: HashMap<u16, u16>,
    /// 未写的寄存器读回 0（Python 版语义一致）。
    pub size: u16,
}

impl DeviceMemory {
    pub fn new(size: u16) -> Self {
        Self { holding: HashMap::new(), size }
    }

    pub fn shared(size: u16) -> MemoryHandle {
        Arc::new(RwLock::new(Self::new(size)))
    }
}

impl RegisterBank for DeviceMemory {
    fn read_range(&self, addr: u16, qty: u16) -> Option<Vec<u16>> {
        let end = addr as u32 + qty as u32;
        if end > self.size as u32 {
            return None;
        }
        Some((addr..addr + qty).map(|a| self.holding.get(&a).copied().unwrap_or(0)).collect())
    }

    fn write_single(&mut self, addr: u16, value: u16) -> Result<(), ExceptionCode> {
        if addr >= self.size {
            return Err(ExceptionCode::IllegalDataAddress);
        }
        self.holding.insert(addr, value);
        Ok(())
    }

    fn write_multi(&mut self, addr: u16, values: &[u16]) -> Result<(), ExceptionCode> {
        let end = addr as u32 + values.len() as u32;
        if end > self.size as u32 {
            return Err(ExceptionCode::IllegalDataAddress);
        }
        for (i, v) in values.iter().enumerate() {
            self.holding.insert(addr + i as u16, *v);
        }
        Ok(())
    }
}

pub type MemoryHandle = Arc<RwLock<DeviceMemory>>;

pub fn read_lock(m: &MemoryHandle) -> RwLockReadGuard<'_, DeviceMemory> {
    m.read().expect("device memory poisoned")
}

pub fn write_lock(m: &MemoryHandle) -> RwLockWriteGuard<'_, DeviceMemory> {
    m.write().expect("device memory poisoned")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwritten_registers_read_zero_and_bounds_are_explicit() {
        let m = DeviceMemory::new(100);
        assert_eq!(m.read_range(10, 3).unwrap(), vec![0, 0, 0]);
        assert_eq!(m.read_range(99, 2), None); // 越界 → exception 02 路径
        let mut m = m;
        assert!(m.write_single(99, 7).is_ok());
        assert_eq!(m.write_single(100, 7), Err(ExceptionCode::IllegalDataAddress));
    }

    #[test]
    fn shared_handle_across_threads() {
        let h = DeviceMemory::shared(100);
        let h2 = std::sync::Arc::clone(&h);
        write_lock(&h).write_single(5, 0x55AA).unwrap();
        let j = std::thread::spawn(move || read_lock(&h2).read_range(5, 1).unwrap());
        assert_eq!(j.join().unwrap(), vec![0x55AA]);
    }
}
