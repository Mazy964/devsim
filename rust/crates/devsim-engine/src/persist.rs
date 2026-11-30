//! devices.json / leases.json（与 Python 版 serde 兼容）。
//!
//! G2（t26）：`--devices-file` 的设备表导入落地于此（替代 `--devices N` 合成）。
//! 最小格式（兼容旧 Python 仿真器 device_store.py 的字段名，缺省字段可省）：
//!
//! ```json
//! [
//!   {"device_id": 1, "name": "Device0000", "mac": "02:00:9a:41:00:00", "ip": "192.168.101.102"},
//!   {"device_id": 2, "name": "Device0001", "mac": "02:00:9a:41:00:01"}
//! ]
//! ```
//!
//! - `device_id` 省略 ⇒ 按数组序 1..N；`name` 省略 ⇒ Device{idx:04}（与合成路径一致）；
//! - `ip` 省略 ⇒ 由 RuntimeConfig.subnet_base 派生（与原行为一致）；
//! - `mac` 必填，接受 aa:bb:cc:dd:ee:ff / aa-bb-... / 12 位十六进制。
//!
//! leases.json 的持久化仍在 runtime::core_asm（rust_leases.json），本模块暂只做设备表。

use crate::runtime::core_asm::DeviceSpec;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct RawDevice {
    #[serde(default)]
    device_id: Option<u32>,
    #[serde(default)]
    name: Option<String>,
    mac: String,
    #[serde(default)]
    ip: Option<String>,
}

/// 解析 MAC：02:00:9a:41:00:00 / 02-00-... / 02009A410000（12 位）。
pub fn parse_mac_str(s: &str) -> Result<[u8; 6], String> {
    let clean: String = s.chars().filter(|c| *c != ':' && *c != '-' && *c != '.').collect();
    if clean.len() != 12 {
        return Err(format!("MAC 需要 12 位十六进制，实际 {:?}（原串 {s:?}）", clean));
    }
    let mut m = [0u8; 6];
    for i in 0..6 {
        m[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("MAC 第 {} 字节解析失败: {e}（{s:?}）", i))?;
    }
    Ok(m)
}

/// 读 devices.json → 设备表。任何格式问题都返回可读错误（不静默降级）。
pub fn load_devices_file(path: &str) -> Result<Vec<DeviceSpec>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("读 {path} 失败: {e}"))?;
    let raw: Vec<RawDevice> = serde_json::from_str(&text).map_err(|e| format!("{path} JSON 解析失败: {e}"))?;
    if raw.is_empty() {
        return Err(format!("{path} 里没有任何设备"));
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = std::collections::HashSet::new();
    for (i, r) in raw.into_iter().enumerate() {
        let device_id = r.device_id.unwrap_or(i as u32 + 1);
        if device_id == 0 {
            return Err(format!("{path}: 第 {} 条 device_id=0（必须从 1 起）", i + 1));
        }
        if !seen.insert(device_id) {
            return Err(format!("{path}: device_id={device_id} 重复"));
        }
        let mac = parse_mac_str(&r.mac).map_err(|e| format!("{path}: 第 {} 条 {e}", i + 1))?;
        let ipv4 = match r.ip {
            Some(s) => Some(s.parse().map_err(|e| format!("{path}: 第 {} 条 ip={s:?} 非法: {e}", i + 1))?),
            None => None,
        };
        out.push(DeviceSpec { device_id, mac, ipv4, name: r.name });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_formats_accepted_and_bad_rejected() {
        assert_eq!(parse_mac_str("02:00:9a:41:00:00").unwrap(), [2, 0, 0x9a, 0x41, 0, 0]);
        assert_eq!(parse_mac_str("02-00-9A-41-00-00").unwrap(), [2, 0, 0x9a, 0x41, 0, 0]);
        assert_eq!(parse_mac_str("02009A410000").unwrap(), [2, 0, 0x9a, 0x41, 0, 0]);
        assert!(parse_mac_str("02:00:9a").is_err());
        assert!(parse_mac_str("zz:00:9a:41:00:00").is_err());
    }
}
