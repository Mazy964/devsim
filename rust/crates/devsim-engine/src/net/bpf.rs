//! BPF filter construction for capture streams.

use std::fmt::Write as _;

/// Filter that drops frames sourced by our own MAC (constraint C3).
/// smoltcp must never re-ingest the frames it injects itself.
pub fn exclude_self(self_mac: [u8; 6]) -> String {
    format!("not ether src {}", fmt_mac(self_mac))
}

/// F5（rev-t14）：C3 的扩展——除 NIC 自身 MAC 外，再排除整个虚拟设备 MAC 段
/// 02:00:9A:41:xx:xx（RuntimeConfig::mac_of）。引擎发出的所有帧（设备栈 SYN-ACK/
/// 响应、DHCP、ARP 代答）源 MAC 都落在该段 ⇒ 在内核过滤掉自身 TX 回环重入帧，
/// 不再依赖单 MAC 的 exclude_self。
/// BPF 写法用 ether[N] 字节偏移（libpcap 的 ether src 不支持掩码比较）。
pub fn exclude_self_virtual(self_mac: [u8; 6]) -> String {
    format!(
        "not ether src {} and not (ether[6] = 0x02 and ether[7] = 0x00 and ether[8] = 0x9a and ether[9] = 0x41)",
        fmt_mac(self_mac)
    )
}

/// F5（rev-t14）：接线 set_shard_filter 用的收紧过滤 = exclude_self_virtual +
/// ether dst 收敛到设备 MAC 集合。必须保留 `ether broadcast` 分支：DHCP OFFER/ACK
/// 与 ARP 请求都是广播帧，只按设备单播 dst 过滤会把它们全丢（Bound=0 回归）。
pub fn capture_filter(self_mac: [u8; 6], device_macs: &[[u8; 6]]) -> String {
    let mut f = exclude_self_virtual(self_mac);
    if !device_macs.is_empty() {
        let _ = write!(f, " and (ether broadcast or ether dst {}", fmt_mac(device_macs[0]));
        for m in &device_macs[1..] {
            let _ = write!(f, " or ether dst {}", fmt_mac(*m));
        }
        f.push(')');
    }
    f
}

/// Filter for one capture shard: exclude self frames and optionally restrict to
/// a set of device MACs (used when sharded sniffing distributes devices over shards).
pub fn shard(self_mac: [u8; 6], device_macs: &[[u8; 6]]) -> String {
    let mut f = exclude_self(self_mac);
    if !device_macs.is_empty() {
        let _ = write!(f, " and (ether dst {}", fmt_mac(device_macs[0]));
        for m in &device_macs[1..] {
            let _ = write!(f, " or ether dst {}", fmt_mac(*m));
        }
        f.push(')');
    }
    f
}

pub fn fmt_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclude_self_has_not_ether_src() {
        let f = exclude_self([0x14, 0xea, 0x63, 0x5b, 0xd2, 0x75]);
        assert_eq!(f, "not ether src 14:ea:63:5b:d2:75");
    }

    #[test]
    fn shard_with_devices_appends_dst_clause() {
        let f = shard(
            [1, 2, 3, 4, 5, 6],
            &[ [0xaa; 6], [0xbb; 6] ],
        );
        assert_eq!(
            f,
            "not ether src 01:02:03:04:05:06 and (ether dst aa:aa:aa:aa:aa:aa or ether dst bb:bb:bb:bb:bb:bb)"
        );
    }

    #[test]
    fn exclude_self_virtual_covers_device_prefix() {
        let f = exclude_self_virtual([0x14, 0xea, 0x63, 0x5b, 0xd2, 0x75]);
        assert!(f.contains("not ether src 14:ea:63:5b:d2:75"));
        assert!(f.contains("ether[6] = 0x02"));
        assert!(f.contains("ether[9] = 0x41"));
    }

    #[test]
    fn capture_filter_keeps_broadcast_and_device_dsts() {
        let f = capture_filter([1, 2, 3, 4, 5, 6], &[[0xaa; 6], [0xbb; 6]]);
        assert!(f.contains("ether broadcast"));
        assert!(f.contains("ether dst aa:aa:aa:aa:aa:aa"));
        assert!(f.contains("ether dst bb:bb:bb:bb:bb:bb"));
        assert!(f.starts_with("not ether src 01:02:03:04:05:06 and not (ether[6]"));
    }

    #[test]
    fn capture_filter_without_devices_is_exclude_only() {
        let f = capture_filter([9; 6], &[]);
        assert_eq!(f, exclude_self_virtual([9; 6]));
    }

    #[test]
    fn shard_without_devices_is_exclude_only() {
        let f = shard([9; 6], &[]);
        assert_eq!(f, "not ether src 09:09:09:09:09:09");
    }
}
