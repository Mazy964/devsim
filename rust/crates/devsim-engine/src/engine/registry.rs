//! 设备注册表：配置 + 运行状态快照（无全局锁热点：Mutex 仅护表结构）。

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub device_id: u32,
    pub mac: [u8; 6],
    pub ipv4: Ipv4Addr,
    pub unit_id: u8,
    pub memory_size: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    Stopped,
    Provisioning,
    Running,
}

#[derive(Default)]
struct Inner {
    devices: HashMap<u32, DeviceConfig>,
    status: HashMap<u32, DeviceStatus>,
    running: bool,
    /// 引擎层计数（阶段1-C 最小统计行）
    started_at: Option<std::time::Instant>,
    /// t32/035748：FORCERENEW 计数与最后时间（device_id -> (count, unix)）
    renew: HashMap<u32, (u32, u64)>,
    /// t62/F1：DHCPNAK 累计
    nak: HashMap<u32, u32>,
    /// t62-review m1：最后一次 NAK 的 unix 秒
    nak_unix: HashMap<u32, u64>,
}

/// 引擎注册表。
pub struct EngineRegistry {
    inner: Mutex<Inner>,
}

impl EngineRegistry {
    pub fn new() -> Self {
        Self { inner: Mutex::new(Inner::default()) }
    }

    pub fn add_device(&self, cfg: DeviceConfig) {
        let id = cfg.device_id;
        let mut g = self.inner.lock().unwrap();
        g.devices.insert(id, cfg);
        g.status.insert(id, DeviceStatus::Stopped);
    }

    pub fn remove_device(&self, device_id: u32) -> bool {
        let mut g = self.inner.lock().unwrap();
        g.status.remove(&device_id).is_some() && g.devices.remove(&device_id).is_some()
    }

    pub fn start_device(&self, device_id: u32) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        if !g.devices.contains_key(&device_id) {
            return Err(format!("device {device_id} not found"));
        }
        g.status.insert(device_id, DeviceStatus::Provisioning);
        Ok(())
    }

    pub fn stop_device(&self, device_id: u32) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        if !g.devices.contains_key(&device_id) {
            return Err(format!("device {device_id} not found"));
        }
        g.status.insert(device_id, DeviceStatus::Stopped);
        Ok(())
    }

    pub fn start_all(&self) -> usize {
        let mut g = self.inner.lock().unwrap();
        let n = g.devices.len();
        let ids: Vec<u32> = g.devices.keys().copied().collect();
        for id in ids {
            g.status.insert(id, DeviceStatus::Provisioning);
        }
        g.running = true;
        g.started_at = Some(std::time::Instant::now());
        n
    }

    pub fn stop_all(&self) -> usize {
        let mut g = self.inner.lock().unwrap();
        let n = g.devices.len();
        let ids: Vec<u32> = g.devices.keys().copied().collect();
        for id in ids {
            g.status.insert(id, DeviceStatus::Stopped);
        }
        g.running = false;
        n
    }

    /// 引擎线程在设备拿到地址后回调。
    pub fn mark_running(&self, device_id: u32) {
        let mut g = self.inner.lock().unwrap();
        g.status.insert(device_id, DeviceStatus::Running);
    }

    pub fn snapshot(&self) -> Vec<(u32, DeviceStatus)> {
        let g = self.inner.lock().unwrap();
        let mut v: Vec<_> = g.status.iter().map(|(k, s)| (*k, *s)).collect();
        v.sort();
        v
    }

    pub fn configs(&self) -> Vec<DeviceConfig> {
        let g = self.inner.lock().unwrap();
        let mut v: Vec<_> = g.devices.values().cloned().collect();
        v.sort_by_key(|c| c.device_id);
        v
    }

    pub fn running(&self) -> bool {
        self.inner.lock().unwrap().running
    }

    /// t32/035748：记录一次 FORCERENEW（core_asm 收到帧时调用）。
    pub fn note_force_renew(&self, device_id: u32, now_unix: u64) {
        let mut g = self.inner.lock().unwrap();
        let e = g.renew.entry(device_id).or_insert((0, 0));
        e.0 = e.0.saturating_add(1);
        e.1 = now_unix;
    }

    /// t32/035748：查询某设备的 FORCERENEW 统计（次数, 最后 unix 时间）。
    /// t62/F1：DHCPNAK 计数（/status 暴露 dhcp_nak_count）
    pub fn note_dhcp_nak(&self, device_id: u32) {
        let mut g = self.inner.lock().unwrap();
        let e = g.nak.entry(device_id).or_insert(0u32);
        *e = e.saturating_add(1);
    }

    /// t62-review m1：最后一次 NAK 的 unix 秒（0=从未）
    pub fn note_dhcp_nak_unix(&self, device_id: u32, now_unix: u64) {
        let mut g = self.inner.lock().unwrap();
        g.nak_unix.insert(device_id, now_unix);
    }

    pub fn dhcp_last_nak_unix(&self, device_id: u32) -> u64 {
        let g = self.inner.lock().unwrap();
        g.nak_unix.get(&device_id).copied().unwrap_or(0)
    }

    pub fn dhcp_nak_count(&self, device_id: u32) -> u32 {
        let g = self.inner.lock().unwrap();
        g.nak.get(&device_id).copied().unwrap_or(0)
    }

    pub fn force_renew_stats(&self, device_id: u32) -> (u32, u64) {
        let g = self.inner.lock().unwrap();
        g.renew.get(&device_id).copied().unwrap_or((0, 0))
    }

    pub fn device_count(&self) -> usize {
        self.inner.lock().unwrap().devices.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(id: u32) -> DeviceConfig {
        DeviceConfig {
            device_id: id,
            mac: [2, 0, 0, 0, 0, id as u8],
            ipv4: Ipv4Addr::new(192, 168, 101, 100 + id as u8),
            unit_id: id as u8,
            memory_size: 100,
        }
    }

    #[test]
    fn lifecycle_transitions() {
        let r = EngineRegistry::new();
        for i in 1..=3 {
            r.add_device(cfg(i));
        }
        assert_eq!(r.device_count(), 3);
        assert_eq!(r.start_device(1), Ok(()));
        assert_eq!(r.start_device(99), Err("device 99 not found".into()));
        assert_eq!(r.stop_device(1), Ok(()));
        assert_eq!(r.start_all(), 3);
        assert!(r.running());
        r.mark_running(2);
        let snap = r.snapshot();
        assert_eq!(snap.iter().filter(|(_, s)| *s == DeviceStatus::Running).count(), 1);
        assert_eq!(r.stop_all(), 3);
        assert!(!r.running());
        assert!(r.remove_device(3));
        assert_eq!(r.device_count(), 2);
    }
}