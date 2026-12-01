//! sim 驱动：假 DHCP 服务器 + 回环装配（本机自跑预验证，无 pcap）。
//!
//! 用途：验证 serve 启动拓扑、50 台 DHCP 状态机推进到 Bound、ARP 代答、
//! /rpc 契约。硬约束 C1 只约束 pcap；sim 用内存队列替换实网段。

use super::EngineAssembly;
use dhcproto::v4::{self, DhcpOption, MessageType, Opcode};
use std::net::Ipv4Addr;

/// 假 DHCP 服务器（纯逻辑）：DISCOVER→OFFER，REQUEST→ACK（yiaddr=requested-ip/ciaddr）。
/// ack_reboot=false 时复现真实网关"不回 INIT-REBOOT ACK"（客户端静默回退 DORA）。
pub struct FakeDhcpServer {
    pub server_ip: Ipv4Addr,
    pub server_mac: [u8; 6],
    pub lease_secs: u32,
    pub ack_reboot: bool,
    /// MAC → 应答 IP（模拟"按配置分配"语义；DISCOVER 的 OFFER 用它出 yiaddr）
    pub addr_map: std::collections::HashMap<[u8; 6], Ipv4Addr>,
}

impl FakeDhcpServer {
    pub fn respond(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let msg = proto::dhcp::parse_frame(frame)?;
        let mtype = msg.opts().msg_type()?;
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&msg.chaddr()[..6]);

        let opt50 = msg.opts().get(v4::OptionCode::RequestedIpAddress);
        let requested = match opt50 {
            Some(DhcpOption::RequestedIpAddress(ip)) => Some(*ip),
            _ => None,
        };
        let ciaddr = msg.ciaddr();
        let yiaddr = requested
            .or((ciaddr != Ipv4Addr::UNSPECIFIED).then_some(ciaddr))
            .or_else(|| self.addr_map.get(&mac).copied())?;

        let reply_type = match mtype {
            MessageType::Discover => MessageType::Offer,
            MessageType::Request => {
                if ciaddr != Ipv4Addr::UNSPECIFIED && !self.ack_reboot {
                    return None; // 真实网关行为：不 ACK INIT-REBOOT
                }
                MessageType::Ack
            }
            _ => return None,
        };

        let mut out = v4::Message::default();
        out.set_opcode(Opcode::BootReply)
            .set_htype(v4::HType::Eth)
            .set_xid(msg.xid())
            .set_flags(v4::Flags::default().set_broadcast())
            .set_chaddr(&mac)
            .set_siaddr(self.server_ip)
            .set_yiaddr(yiaddr);
        out.opts_mut().insert(DhcpOption::MessageType(reply_type));
        out.opts_mut().insert(DhcpOption::ServerIdentifier(self.server_ip));
        out.opts_mut().insert(DhcpOption::AddressLeaseTime(self.lease_secs));
        let payload = proto::dhcp::encode_msg(&out);
        let bc = [255u8, 255, 255, 255];
        Some(proto::dhcp::build_ip_udp_frame(
            self.server_mac,
            self.server_ip.octets(),
            bc,
            67,
            68,
            &payload,
        ))
    }
}

/// sim 引擎主循环：assembly.tick ⇄ 假服务器（内存队列闭环）。
pub struct SimLoop {
    pub assembly: EngineAssembly,
    pub server: FakeDhcpServer,
    pub dropped_unicast: u64,
    /// t32/035748：外部注入帧（RPC devices.force_renew 等）——每 tick 取出并入 inbound，
    /// 走与真实网络完全相同的解析/状态机路径。None = 不启用注入。
    pub inject: Option<std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>>,
}

impl SimLoop {
    pub fn tick(&mut self, now_ms: u64, now_unix: u64) -> super::AssemblyStats {
        let mut outbound = Vec::new();
        while let Some((_, f)) = self.assembly.queue.pop() {
            outbound.push(f);
        }
        let mut inbound: Vec<Vec<u8>> = Vec::new();
        /* t32：外部注入帧（FORCERENEW 等）先并入 inbound */
        if let Some(q) = &self.inject {
            let mut g = q.lock().unwrap();
            for f in g.drain(..) { inbound.push(f); }
        }
        for f in outbound {
            if let Some(reply) = self.server.respond(&f) {
                inbound.push(reply);
            }
        }
        self.assembly.tick(now_ms, now_unix, &inbound)
    }
}