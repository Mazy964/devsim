//! DHCP 客户端状态机（设备侧）— 纯逻辑，无 I/O。
//!
//! 语义对齐 t3 修好的 Python 参照实现（方案 §2.3 清单，Rust 版按正确语义直接实现）：
//! - DORA（DISCOVER→OFFER→REQUEST→ACK）；INIT-REBOOT 命中省两包、NAK/超时静默退回 DORA；
//! - 续约：T1(50% 租约) 单播 Renew，T2(87.5%) 广播 Rebind；NAK 立即弃址回 DORA；
//! - 首个 DISCOVER 等待 1.5s，退避 1s 起指数、封顶 300s、±20% 抖动防锁步；
//! - xid 随机化、广播位置 1、报文补齐 ≥300B（BOOTP padding，RFC 合法）。
//!
//! I/O 由 devsim net/ 承担：状态机只产出 "该发什么包/何时发"（[`Tx`]），
//! 军规（嗅探永不发包、单发送线程、锁内无 I/O）在 engine 侧保证。

use dhcproto::{v4, Decoder, Encoder};
use dhcproto::v4::{Decodable, Encodable};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

// ---------------------------------------------------------------- wire codec

/// 以太 + IPv4(0.0.0.0→255.255.255.255 或指定) + UDP(68↔67)，校验和完整。
pub fn checksum16(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let w = if chunk.len() == 2 { u16::from_be_bytes([chunk[0], chunk[1]]) as u32 } else { (chunk[0] as u32) << 8 };
        sum = sum.wrapping_add(w);
    }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

/// DHCP/UDP 载荷 → 以太广播帧（客户端 DISCOVER/REQUEST 用，ciaddr=0）。
pub fn dhcp_broadcast_frame(mac: [u8; 6], udp_payload: &[u8]) -> Vec<u8> {
    build_ip_udp_frame(mac, [0, 0, 0, 0], [255, 255, 255, 255], 68, 67, udp_payload)
}

/// 续约（Renew）单播帧：ciaddr→server（状态机给出地址后由 engine 组帧）。
pub fn dhcp_unicast_frame(mac: [u8; 6], ciaddr: [u8; 4], server: [u8; 4], udp_payload: &[u8]) -> Vec<u8> {
    build_ip_udp_frame(mac, ciaddr, server, 68, 67, udp_payload)
}

/// t13 A2：REBIND 广播帧——MAC 广播但 IP src=ciaddr（非 0.0.0.0），flags 由载荷控制。
pub fn dhcp_rebind_frame(mac: [u8; 6], ciaddr: [u8; 4], udp_payload: &[u8]) -> Vec<u8> {
    build_ip_udp_frame(mac, ciaddr, [255, 255, 255, 255], 68, 67, udp_payload)
}

/// (eth, ip, udp) 组帧。与 dora-cli 实测等价（含两个已修 bug：帧长精确、校验和完整）。
pub fn build_ip_udp_frame(
    mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    udp_payload: &[u8],
) -> Vec<u8> {
    let udp_total = 8 + udp_payload.len() as u16;
    let ip_total = 20 + udp_total;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_total.to_be_bytes());
    ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17; // UDP
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let hdr_sum = checksum16(&ip);
    ip[10..12].copy_from_slice(&hdr_sum.to_be_bytes());

    let mut udp = vec![0u8; 8]; // 只做头部；载荷另行 append（勿按 datagram 全长分配）
    udp[0..2].copy_from_slice(&sport.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_total.to_be_bytes());
    let mut pseudo = Vec::with_capacity(12 + udp.len());
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&udp_total.to_be_bytes());
    pseudo.extend_from_slice(&udp);
    pseudo.extend_from_slice(udp_payload);
    let sum = checksum16(&pseudo);
    udp[6..8].copy_from_slice(&sum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + 20 + 8 + udp_payload.len());
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&udp);
    frame.extend_from_slice(udp_payload);
    frame
}

/// BOOTP 最小 300B：End 选项后补零（RFC 2131 合法 padding）。
pub fn pad_min300(mut payload: Vec<u8>) -> Vec<u8> {
    if payload.len() < 300 {
        payload.resize(300, 0);
    }
    payload
}

/// 解析以太帧里的 DHCP（eth+IPv4+UDP+DHCP）。
pub fn parse_frame(raw: &[u8]) -> Option<v4::Message> {
    if raw.len() < 14 + 20 + 8 + 240 { return None; }
    let ihl = (raw[14] & 0x0f) as usize * 4;
    let dhcp_start = 14 + ihl + 8;
    if raw.len() <= dhcp_start { return None; }
    let mut d = Decoder::new(&raw[dhcp_start..]);
    v4::Message::decode(&mut d).ok()
}

/// 编码 DHCP 消息（精确长度：dhcproto 的 to_vec/buffer_filled 返回未截断缓冲，勿用）。
pub fn encode_msg(msg: &v4::Message) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(512);
    let mut e = Encoder::new(&mut buffer);
    msg.encode(&mut e).expect("encode dhcp");
    let n = e.len_filled();
    buffer.truncate(n);
    buffer
}

// ---------------------------------------------------------------- rng (无依赖 xid)

/// xid 随机化：MAC+纳秒种子的 xorshift（不用 rand，纯 std）。
pub fn xid_random(mac: [u8; 6], now_nanos: u128) -> u32 {
    // F9：MAC 项参与种子（此前 try_into [u8;8] 必失败致 MAC 项恒 0）
    let mut m8 = [0u8; 8];
    m8[..6].copy_from_slice(&mac);
    let mut s = (u64::from_be_bytes(m8) ^ (now_nanos as u64)) | 1;
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    (s as u32) | 1
}

// ---------------------------------------------------------------- lease cache

/// 一条租约（持久化到 cm941sim_leases.json 的 Rust 对应物）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub server_id: Ipv4Addr,
    pub lease_secs: u32,
    /// 取得时刻（Unix 秒）
    pub obtained_unix: u64,
    /// S441/t25：ACK option1 子网掩码（驱动 iface 前缀；serde(default) 兼容旧缓存 JSON）
    #[serde(default)]
    pub netmask: Option<Ipv4Addr>,
    /// S441/t25：ACK option3 路由器（默认路由；None 时回落 server_id）
    #[serde(default)]
    pub router: Option<Ipv4Addr>,
}

impl Default for Lease {
    /// 测试夹具用（`..Default::default()` 补 netmask/router）。Ipv4Addr 无 Default，
    /// 故手写：地址取 UNSPECIFIED、租期 0 —— 与「未提供」等价，零行为变更。
    fn default() -> Self {
        Self { ip: Ipv4Addr::UNSPECIFIED, server_id: Ipv4Addr::UNSPECIFIED, lease_secs: 0, obtained_unix: 0, netmask: None, router: None }
    }
}

impl Lease {
    /// INIT-REBOOT 可行性：租约未到期（Python 参照：expiry 前 12.5% 缓冲内仍尝试）。
    pub fn reboot_possible(&self, now_unix: u64) -> bool {
        now_unix < self.obtained_unix + self.lease_secs as u64
    }
    /// T1 续约时刻 = 取得 + 50%
    pub fn t1_unix(&self) -> u64 { self.obtained_unix + self.lease_secs as u64 / 2 }
    /// T2 重绑定时刻 = 取得 + 87.5%
    pub fn t2_unix(&self) -> u64 { self.obtained_unix + self.lease_secs as u64 * 7 / 8 }
}

/// MAC → Lease 缓存（serde_json 持久化，key 用 "aa:bb:.." 格式）。
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct LeaseCache {
    leases: std::collections::HashMap<String, Lease>,
}

pub fn mac_key(mac: &[u8; 6]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}

impl LeaseCache {
    pub fn new() -> Self { Self::default() }
    pub fn get(&self, mac: &[u8; 6]) -> Option<&Lease> { self.leases.get(&mac_key(mac)) }
    pub fn put(&mut self, mac: &[u8; 6], lease: Lease) { self.leases.insert(mac_key(mac), lease); }
    pub fn remove(&mut self, mac: &[u8; 6]) { self.leases.remove(&mac_key(mac)); }
    pub fn len(&self) -> usize { self.leases.len() }
    pub fn is_empty(&self) -> bool { self.leases.is_empty() }
    pub fn to_json(&self) -> String { serde_json::to_string(self).expect("serialize lease cache") }
    pub fn from_json(s: &str) -> Self { serde_json::from_str(s).unwrap_or_default() }
}

// ---------------------------------------------------------------- config

#[derive(Debug, Clone)]
pub struct DhcpConfig {
    /// 首个 DISCOVER 等待（Python 提速：5s→1.5s）
    pub first_discover_wait_ms: u64,
    /// 首轮退避（10s→1s）
    pub base_backoff_ms: u64,
    pub backoff_cap_ms: u64,
    /// ±抖动比例
    pub jitter: f64,
    /// REQUEST 等 ACK 超时
    pub request_timeout_ms: u64,
    /// INIT-REBOOT 等 ACK 超时（短，静默回退）
    pub reboot_timeout_ms: u64,
    /// B1 二轮双租约开关（默认开）
    pub dual_enabled: bool,
    /// primary Bound 后启动二轮的延迟
    pub dual_delay_ms: u64,
    /// opt51 请求租约时间（Python T10：请求值须在 [min_lease, config.lease] 内；0=按服务器默认）
    pub lease_time_secs: u32,
}

impl Default for DhcpConfig {
    fn default() -> Self {
        Self {
            first_discover_wait_ms: 1500,
            base_backoff_ms: 1000,
            backoff_cap_ms: 300_000,
            jitter: 0.2,
            request_timeout_ms: 4000,
            reboot_timeout_ms: 1500,
            // t13/captain：二轮双租约默认关——固件调查（fw-dhcp）确认设备设计语义=单 IP，
            // 双网关经卡间同步镜像接管轮询；双租约代码保留为缺陷注入档案候选。
            dual_enabled: false,
            dual_delay_ms: 3000,
            lease_time_secs: 14400,
        }
    }
}

// ---------------------------------------------------------------- state machine

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    Init,
    /// INIT-REBOOT：持缓存租约直接 REQUEST(ciaddr)
    InitReboot,
    Selecting,
    Requesting,
    Bound,
    Renewing,
    Rebinding,
}

/// 状态机产出的发送动作（engine 侧组帧并经发送线程投递）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tx {
    /// 广播 DISCOVER
    Discover,
    /// INIT-REBOOT REQUEST：广播、ciaddr=上次租约、无 server-id（命中不发 DISCOVER）
    RequestReboot { ciaddr: Ipv4Addr },
    /// SELECTING REQUEST：广播、server-id + requested-ip
    RequestSelecting { server_id: Ipv4Addr, requested_ip: Ipv4Addr },
    /// T1 续约：单播 ciaddr→server
    Renew { ciaddr: Ipv4Addr, server_id: Ipv4Addr },
    /// T2 重绑定：广播 ciaddr（不带 server-id）
    Rebind { ciaddr: Ipv4Addr },
    /// B1 二轮：对另一网关的 DISCOVER（独立 xid）
    SecDiscover,
    /// B1 二轮：显式选另一网关 OFFER 的 REQUEST（独立 xid）
    SecRequestSelecting { server_id: Ipv4Addr, requested_ip: Ipv4Addr },
    /// A1：RELEASE（engine stop 路径；单播 server、flags=0、ciaddr=租约 IP）
    Release { ciaddr: Ipv4Addr, server_id: Ipv4Addr },
    /// 收到 OFFER 后改租它 IP 时 DECLINE（预留）
    #[allow(dead_code)]
    Decline { server_id: Ipv4Addr, ip: Ipv4Addr },
}

impl Tx {
    /// 该动作是否广播（engine 决定组帧方式）。
    pub fn is_broadcast(&self) -> bool {
        !matches!(self, Tx::Renew { .. } | Tx::SecRequestSelecting { .. } | Tx::Release { .. })
    }
}

/// 收到报文时状态机需要的字段（engine 从 wire 解出后喂入）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RxPacket {
    pub xid: u32,
    pub msg_type: RxType,
    pub yiaddr: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub lease_secs: Option<u32>,
    /// S441/t25：option1 子网掩码 / option3 路由器（首个）
    pub netmask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxType { Offer, Ack, Nak,
    /// t32/035748：DHCPFORCERENEW（RFC 3203，message type = 9）
    ForceRenew }

impl Default for RxPacket {
    /// 仅用于测试夹具的 `..Default::default()` 补缺省（S441/t25 新增 netmask/router 后，
    /// 17 处夹具未同步）。零行为变更：默认值等价于「该 option 未提供」。
    fn default() -> Self {
        Self { xid: 0, msg_type: RxType::Offer, yiaddr: None, server_id: None, lease_secs: None, netmask: None, router: None }
    }
}

/// 从 wire 帧提取状态机输入（仅当 DHCP 类型匹配才给 Some）。
pub fn rx_from_frame(raw: &[u8]) -> Option<RxPacket> {
    let m = parse_frame(raw)?;
    let t = match m.opts().msg_type() {
        Some(v4::MessageType::Offer) => RxType::Offer,
        Some(v4::MessageType::Ack) => RxType::Ack,
        Some(v4::MessageType::Nak) => RxType::Nak,
        Some(v4::MessageType::ForceRenew) => RxType::ForceRenew,   /* t32/RFC 3203 */
        _ => return None,
    };

    let lease = match m.opts().get(v4::OptionCode::AddressLeaseTime) {
        Some(v4::DhcpOption::AddressLeaseTime(s)) => Some(*s),
        _ => None,
    };
    let yiaddr = (m.yiaddr() != Ipv4Addr::UNSPECIFIED).then_some(m.yiaddr());
    let server_id = match m.opts().get(v4::OptionCode::ServerIdentifier) {
        Some(v4::DhcpOption::ServerIdentifier(i)) => Some(*i),
        _ => None,
    };
    // S441/t25：option1/option3 提取（Router 为多值取首个）
    let netmask = match m.opts().get(v4::OptionCode::SubnetMask) {
        Some(v4::DhcpOption::SubnetMask(a)) => Some(*a),
        _ => None,
    };
    let router = match m.opts().get(v4::OptionCode::Router) {
        Some(v4::DhcpOption::Router(rs)) => rs.first().copied(),
        _ => None,
    };
    Some(RxPacket { xid: m.xid(), msg_type: t, yiaddr, server_id, lease_secs: lease, netmask, router })
}

/// t32/035748：组一个 DHCPFORCERENEW 帧（RFC 3203，message type=9）。
/// 服务器→客户端广播：op=BootReply、chaddr=目标设备 MAC、xid 由调用方给（引擎用随机值）。
pub fn build_force_renew(mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut msg = v4::Message::default();
    msg.set_opcode(v4::Opcode::BootReply)
        .set_htype(v4::HType::Eth)
        .set_xid(xid)
        .set_flags(v4::Flags::default().set_broadcast())
        .set_chaddr(&mac);
    msg.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::ForceRenew));
    let payload = encode_msg(&msg);
    dhcp_broadcast_frame(mac, &payload)
}

/// 状态机一步的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// 发这个包
    Send(Tx),
    /// 无动作
    None,
}

/// 单台设备的 DHCP 客户端状态机（纯逻辑，时钟由调用方注入 ms）。
pub struct DhcpClient {
    pub mac: [u8; 6],
    pub state: ClientState,
    pub cfg: DhcpConfig,
    /// t13 A 方案：DHCP option 12 主机名（Device%04d），网关按名字回写组态 IP
    pub hostname: String,
    xid: u32,
    attempt: u32,
    deadline_ms: u64,
    lease: Option<Lease>,
    /// B1 双网关双租约：其他网关 ACK 的租约（按 ip 去重；primary 由原状态机管）。
    pub extra_leases: Vec<Lease>,
    /// B1 二轮子状态：0=Idle 1=WaitOffer 2=Requesting 3=Done/Disabled
    sec_state: u8,
    sec_xid: u32,
    sec_deadline_ms: u64,
    sec_attempts: u32,
    /// primary Bound 起二轮的启动时刻（None=未排程）
    sec_start_ms: Option<u64>,
    /// 首轮记录的 OFFER（server_id, yiaddr, unix）——二轮目标来源
    offers_seen: Vec<(Ipv4Addr, Ipv4Addr, u64)>,
    /// 二轮独立 xid 种子
    sec_rng: u64,
    /// Python P2-2 静态绑定：DISCOVER 里 opt50 要回的旧地址（来自 B3 持久化缓存）
    cached_requested_ip: Option<Ipv4Addr>,
    /// 单播确定性来源（毫秒已够）
    rng: u64,
    /// t32/035748：收到 DHCPFORCERENEW 的次数与最后一次的 unix 时间（台架判据）
    pub forcerenew_rx: u32,
    pub last_forcerenew_unix: u64,
    /// t62/F1：收到 DHCPNAK 的累计次数（/status 暴露 dhcp_nak_count）
    pub dhcp_nak_count: u32,
    /// 连续 NAK 次数（用于 2s→4s→8s→16s→30s 退避；成功 ACK 复位）
    nak_streak: u32,
    /// t62-review m1：最后一次 NAK 的 unix 秒（判「还在不在 NAK」）
    pub last_nak_unix: u64,
}

impl DhcpClient {
    /// 创建。`cached` 有且未过期则从 INIT-REBOOT 起步（省 DISCOVER/OFFER 两包）。
    pub fn new(mac: [u8; 6], cfg: DhcpConfig, cached: Option<Lease>, now_unix: u64, now_nanos: u128) -> Self {
        Self::with_hostname(mac, cfg, cached, now_unix, now_nanos, String::new())
    }

    /// 带主机名创建（t13 A 方案：网关按 dev_cname 回写组态 IP）。
    pub fn with_hostname(mac: [u8; 6], cfg: DhcpConfig, cached: Option<Lease>, now_unix: u64, now_nanos: u128, hostname: String) -> Self {
        let rng = xid_random(mac, now_nanos) as u64;
        let reboot = cached.as_ref().map(|l| l.reboot_possible(now_unix)).unwrap_or(false);
        let cached_requested_ip = cached.as_ref().map(|l| l.ip);
        Self {
            mac,
            state: if reboot { ClientState::InitReboot } else { ClientState::Init },
            cfg,
            xid: xid_random(mac, now_nanos),
            attempt: 0,
            deadline_ms: 0,
            lease: if reboot { cached } else { None },
            extra_leases: Vec::new(),
            hostname,
            cached_requested_ip,
            sec_state: 0,
            sec_xid: 0,
            sec_deadline_ms: 0,
            sec_attempts: 0,
            sec_start_ms: None,
            offers_seen: Vec::new(),
            sec_rng: xid_random(mac, now_nanos ^ 0x5EED_1234) as u64,
            rng,
            forcerenew_rx: 0,
            last_forcerenew_unix: 0,
            dhcp_nak_count: 0,
            nak_streak: 0,
            last_nak_unix: 0,
        }
    }

    fn next_xid(&mut self) -> u32 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.xid = (self.rng as u32) | 1;
        self.xid
    }

    fn backoff_ms(&mut self) -> u64 {
        // 指数：base << attempt，封顶 cap，±20% 抖动防锁步
        let e = self.cfg.base_backoff_ms.saturating_mul(1u64 << self.attempt.min(9));
        let e = e.min(self.cfg.backoff_cap_ms);
        self.attempt = self.attempt.saturating_add(1);
        let j = ((self.rng as f64 / u64::MAX as f64) * 2.0 - 1.0) * self.cfg.jitter;
        let ms = (e as f64 * (1.0 + j)) as u64;
        ms.max(100)
    }

    fn arm(&mut self, now_ms: u64, timeout_ms: u64) { self.deadline_ms = now_ms + timeout_ms; }

    pub fn deadline_ms(&self) -> u64 { self.deadline_ms }
    pub fn lease(&self) -> Option<&Lease> { self.lease.as_ref() }

    /// 起始动作：INIT-REBOOT 则发 RequestReboot，否则 Discover（首个等待 1.5s）。
    pub fn start(&mut self, now_ms: u64) -> Step {
        self.next_xid();
        match self.state {
            ClientState::InitReboot => {
                let ciaddr = self.lease.as_ref().expect("reboot state has lease").ip;
                self.arm(now_ms, self.cfg.reboot_timeout_ms);
                Step::Send(Tx::RequestReboot { ciaddr })
            }
            _ => {
                self.state = ClientState::Selecting;
                self.arm(now_ms, self.cfg.first_discover_wait_ms);
                Step::Send(Tx::Discover)
            }
        }
    }

    /// t62/F1：收到 DHCPNAK ⇒ 弃址回 INIT，**不得再用旧 IP 发 REQUEST**。
    /// 首次 NAK 立即 DISCOVER；连续 NAK 按 2s→4s→8s→16s→30s 退避（防 NAK 风暴自激）。
    fn on_nak_restart(&mut self, now_ms: u64, now_unix: u64) -> Step {
        self.dhcp_nak_count = self.dhcp_nak_count.saturating_add(1);
        self.last_nak_unix = now_unix;
        self.nak_streak = self.nak_streak.saturating_add(1);
        self.lease = None;
        self.extra_leases.clear();
        self.cached_requested_ip = None;   /* 关键：DISCOVER 的 opt50 不得再要旧 IP */
        self.sec_state = 3;
        self.attempt = 0;
        self.state = ClientState::Init;
        if self.nak_streak <= 1 {
            self.start(now_ms)
        } else {
            let shift = (self.nak_streak - 2).min(4);
            let delay = (2000u64 << shift).min(30_000);
            self.arm(now_ms, delay);
            Step::None
        }
    }

    /// 超时驱动：INIT-REBOOT 超时静默回退 DORA；其余按退避重发。
    /// 超时驱动（now_unix 用于 A6/A7 的 unix 秒口径计算）。
    pub fn on_timeout(&mut self, now_ms: u64, now_unix: u64) -> Step {
        if now_ms < self.deadline_ms { return Step::None; }
        match self.state {
            ClientState::InitReboot => {
                // 未命中：静默退回 DORA（不发 DECLINE/NAK 处理）
                self.state = ClientState::Init;
                self.lease = None;
                self.start(now_ms)
            }
            ClientState::Selecting => {
                // A4：DISCOVER 重传复用同一 xid（Python dhcp_client.py:854-856——
                // 晚到 OFFER 按 xid 匹配依赖）；A6：重传等待固定 5s。
                let ms = 5000;
                self.arm(now_ms, ms);
                Step::Send(Tx::Discover)
            }
            ClientState::Requesting => {
                // A3：REQUEST 无 ACK（Py dhcp_client.py:870-876）→ 放弃回 DORA
                // 重新 DISCOVER（fresh xid），而非无限重发 REQUEST。
                self.attempt = 0;
                self.state = ClientState::Init;
                self.start(now_ms)
            }
            ClientState::Renewing => {
                // T1 单播失败退避：A6 对齐 Py :444-447,1061-1075 ——
                // 间隔 = max(5s, (t2-now)/8)，每次重试 ×2，封顶 3600s；到 T2 转广播 Rebind。
                let (cip, sid, t2) = { let ci = self.lease.as_ref().expect("renewing has lease"); (ci.ip, ci.server_id, ci.t2_unix()) };
                let remaining_ms = t2.saturating_sub(now_unix).saturating_mul(1000);
                let base = (remaining_ms / 8).max(5000);
                let ms = (base.saturating_mul(1u64 << self.attempt.min(12))).min(3_600_000);
                self.attempt = self.attempt.saturating_add(1);
                self.arm(now_ms, ms);
                Step::Send(Tx::Renew { ciaddr: cip, server_id: sid })
            }
            ClientState::Rebinding => {
                // A7：租约到期（now >= obtained+lease）→ 清租约回 DORA（Py :1134-1138），
                // 此前为无限 REBIND。engine 层 sync_lease_ips 会随后清理 stale IP。
                if let Some(l) = self.lease.as_ref() {
                    if now_unix >= l.obtained_unix + l.lease_secs as u64 {
                        self.lease = None;
                        self.attempt = 0;
                        self.state = ClientState::Init;
                        return self.start(now_ms);
                    }
                }
                let cip = self.lease.as_ref().expect("rebinding has lease").ip;
                let ms = self.backoff_ms();
                self.arm(now_ms, ms);
                Step::Send(Tx::Rebind { ciaddr: cip })
            }
            ClientState::Bound => Step::None,
            ClientState::Init => self.start(now_ms),
        }
    }

    /// 续约调度：Bound 且 now>=T1 时应转 Renewing（engine 每轮 tick 调用）。
    pub fn on_tick(&mut self, now_ms: u64, now_unix: u64) -> Step {
        // B1 二轮双租约驱动：primary Bound/Renewing/Rebinding 期间都可跑
        if self.cfg.dual_enabled {
            if let Some(step) = self.sec_drive(now_ms, now_unix) { return step; }
        }
        if !matches!(self.state, ClientState::Bound | ClientState::Renewing | ClientState::Rebinding) {
            return Step::None;
        }
        let l = match self.lease.clone() { Some(l) => l, None => return Step::None };
        // A7：租约到期（Rebinding 且 now>=obtained+lease）→ 清租约回 DORA（Py :1134-1138）
        if self.state == ClientState::Rebinding && now_unix >= l.obtained_unix + l.lease_secs as u64 {
            self.lease = None;
            self.attempt = 0;
            self.state = ClientState::Init;
            return self.start(now_ms);
        }
        if now_unix >= l.t2_unix() {
            self.state = ClientState::Rebinding;
            self.next_xid();
            self.arm(now_ms, self.cfg.request_timeout_ms);
            Step::Send(Tx::Rebind { ciaddr: l.ip })
        } else if now_unix >= l.t1_unix() {
            self.state = ClientState::Renewing;
            self.next_xid();
            self.arm(now_ms, self.cfg.request_timeout_ms);
            Step::Send(Tx::Renew { ciaddr: l.ip, server_id: l.server_id })
        } else {
            Step::None
        }
    }

    /// t40/G5：外部触发一次立即续约（RPC devices.renew / renew_all）。
    /// 与 on_tick 的 T1 分支同构（置 Renewing + 换 xid + 重臂超时 + 发 Renew）；
    /// 未 Bound/无租约时返回 Step::None，调用方据此记 skipped。
    pub fn force_renew(&mut self, now_ms: u64) -> Step {
        if !matches!(self.state, ClientState::Bound | ClientState::Renewing | ClientState::Rebinding) {
            return Step::None;
        }
        let Some(l) = self.lease.clone() else { return Step::None };
        self.state = ClientState::Renewing;
        self.next_xid();
        self.arm(now_ms, self.cfg.request_timeout_ms);
        Step::Send(Tx::Renew { ciaddr: l.ip, server_id: l.server_id })
    }

    /// t40/G6：运行时改设备名（DHCP hostname / option 61 指纹随之变化）。
    pub fn set_hostname(&mut self, hostname: String) { self.hostname = hostname; }

    /// 收包驱动。primary xid 走主状态机；sec_xid 走二轮子状态机（B1）。
    /// 其余 OFFER（含非本 xid 的）记入 offers_seen 作二轮目标来源（10s 时效在选目标时过滤）。
    pub fn on_packet(&mut self, now_ms: u64, now_unix: u64, rx: &RxPacket) -> Option<Step> {
        /* t32/035748：DHCPFORCERENEW（RFC 3203）—— 服务器要求客户端立即重做 DHCP。
           FORCERENEW 自带新 xid（与在建事务无关），故在 xid 过滤之前处理：
           清租约（含二轮租约与 opt50 缓存）→ 回 Init → 广播 DISCOVER 重新 DORA。
           client_id/option61 指纹在 cfg 里，全程不变。 */
        if rx.msg_type == RxType::ForceRenew {
            self.forcerenew_rx = self.forcerenew_rx.saturating_add(1);
            self.last_forcerenew_unix = now_unix;
            self.lease = None;
            self.extra_leases.clear();
            self.sec_state = 3;
            self.attempt = 0;
            self.cached_requested_ip = None;
            self.state = ClientState::Init;
            return Some(self.start(now_ms));
        }
        if rx.msg_type == RxType::Offer {
            if let (Some(sid), Some(yi)) = (rx.server_id, rx.yiaddr) {
                self.offers_seen.push((sid, yi, now_unix));
                if self.offers_seen.len() > 16 { self.offers_seen.remove(0); }
            }
        }
        if (self.sec_state == 1 || self.sec_state == 2) && rx.xid == self.sec_xid {
            return self.on_sec_packet(now_ms, now_unix, rx);
        }
        if rx.xid != self.xid { return None; }
        if rx.msg_type == RxType::Nak {
            // B2：NAK 按 server_id 只吊销对应租约（双网关下任一台 NAK 不得误清另一台）。
            // 无 server_id（旧语义）→ 视为对 primary 的 NAK，整体弃址回 DORA。
            let sid = rx.server_id;
            match sid {
                None => {
                    return Some(self.on_nak_restart(now_ms, now_unix));
                }
                Some(sid) => {
                    let primary_hit = self.lease.as_ref().map(|l| l.server_id == sid).unwrap_or(false);
                    self.extra_leases.retain(|l| l.server_id != sid);
                    // t62/F1：在建址阶段（INIT-REBOOT / SELECTING / REQUESTING）收到的 NAK，
                    // 无论 server_id 是否等于缓存租约的 server，都说明该地址无效 => 必须弃址重启；
                    // 否则客户端会拿旧 ciaddr 无限 REQUEST（现场 NAK 风暴的成因之一）。
                    let mid_acquire = matches!(self.state, ClientState::InitReboot | ClientState::Selecting | ClientState::Requesting);
                    if mid_acquire && !primary_hit {
                        return Some(self.on_nak_restart(now_ms, now_unix));
                    }
                    if primary_hit {
                        // R9 修正：dual_enabled=false 时 extra 恒空（ACK 臂已门控），
                        // primary 被 NAK 直接回 DORA；非 primary NAK 走 B2 忽略语义。
                        if !self.cfg.dual_enabled {
                            return Some(self.on_nak_restart(now_ms, now_unix));
                        }
                        // primary 被 NAK：primary 弃址回 DORA；extra 保留（engine 层随后
                        // 通过 extra → primary 迁移恢复双网关语义由调用方处理）。
                        self.lease = self.extra_leases.pop();
                        if self.lease.is_none() {
                            // B1(t62-review)：dual=true 且 extra 空 —— 与单网关同型，必须走统一
                            // 弃址路径（清 opt50 缓存 / 计数 / 退避），否则 DISCOVER 仍带死 opt50。
                            return Some(self.on_nak_restart(now_ms, now_unix));
                        }
                        // M1(t62-review)：primary 由 extra 顶替后，opt50 缓存必须指向**新** primary，
                        // 否则下一次 DISCOVER 会拿被 NAK 的旧地址去要。
                        self.cached_requested_ip = self.lease.as_ref().map(|l| l.ip);
                        return Some(Step::None);
                    }
                    return Some(Step::None);
                }
            }
        }
        match (self.state, rx.msg_type) {
            (ClientState::Selecting, RxType::Offer) => {
                let (Some(ip), Some(sid)) = (rx.yiaddr, rx.server_id) else { return Some(Step::None) };
                let lease_secs = rx.lease_secs.unwrap_or(3600);
                self.lease = Some(Lease { ip, server_id: sid, lease_secs, obtained_unix: now_unix, netmask: rx.netmask, router: rx.router });   // S441/t25
                self.state = ClientState::Requesting;
                self.arm(now_ms, self.cfg.request_timeout_ms);
                Some(Step::Send(Tx::RequestSelecting { server_id: sid, requested_ip: ip }))
            }
            (ClientState::Requesting, RxType::Ack) |
            (ClientState::InitReboot, RxType::Ack) |
            (ClientState::Renewing, RxType::Ack) |
            (ClientState::Rebinding, RxType::Ack) => {
                let ip = rx.yiaddr.or_else(|| self.lease.as_ref().map(|l| l.ip));
                let Some(ip) = ip else { return Some(Step::None) };
                let lease_secs = rx.lease_secs.unwrap_or(3600);
                let sid = rx.server_id
                    .or_else(|| self.lease.as_ref().map(|l| l.server_id))
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                self.lease = Some(Lease { ip, server_id: sid, lease_secs, obtained_unix: now_unix, netmask: rx.netmask, router: rx.router });   // S441/t25
                self.state = ClientState::Bound;
                self.attempt = 0;
                self.nak_streak = 0;   /* t62/F1: 成功 ACK 复位退避 */
                self.deadline_ms = 0;
                // B1：排程二轮双租约启动时刻
                if self.cfg.dual_enabled {
                    self.sec_start_ms = Some(now_ms.saturating_add(self.cfg.dual_delay_ms));
                }
                Some(Step::None)
            }
            (ClientState::InitReboot, RxType::Offer) => Some(Step::None), // REBOOT 期不理会 OFFER
            // B1 双网关双租约：Bound 态受理第二台网关的 ACK——不动 primary（其 T1/T2
            // 续约状态机保持独立），存入 extra_leases 按 ip 去重，供 engine 层受理。
            (ClientState::Bound, RxType::Ack) => {
                // 休眠隐患门控（reviewer）：dual_enabled=false 时镜像 ACK 不入 extra_leases，
                // 防止 primary 被 NAK 提升后设备 Bound 却零 IP（双层门控与 core_asm 一致）。
                if !self.cfg.dual_enabled { return Some(Step::None); }
                let Some(ip) = rx.yiaddr else { return Some(Step::None) };
                if self.lease.as_ref().map(|l| l.ip == ip).unwrap_or(false) {
                    return Some(Step::None);
                }
                let lease_secs = rx.lease_secs.unwrap_or(3600);
                let sid = rx.server_id.unwrap_or(Ipv4Addr::UNSPECIFIED);
                let l = Lease { ip, server_id: sid, lease_secs, obtained_unix: now_unix, netmask: rx.netmask, router: rx.router };   // S441/t25
                match self.extra_leases.iter().position(|x| x.ip == l.ip) {
                    Some(i) => self.extra_leases[i] = l,
                    None => self.extra_leases.push(l),
                }
                Some(Step::None)
            }
            _ => Some(Step::None),
        }
    }

    /// B1 二轮：选跨池 OFFER（10s 时效窗，server_id 与 ip 均须异于 primary）。
    fn pick_secondary_offer(&self, now_unix: u64) -> Option<Lease> {
        let (primary_sid, primary_ip) = self.lease.as_ref().map(|l| (l.server_id, l.ip))?;
        let mut best: Option<Lease> = None;
        for (sid, yi, t) in &self.offers_seen {
            if *sid == primary_sid || *yi == primary_ip { continue; }
            if now_unix.saturating_sub(*t) > 10 { continue; }
            let l = Lease { ip: *yi, server_id: *sid, lease_secs: 3600, obtained_unix: now_unix, netmask: None, router: None };   // S441/t25: 二轮目标来自 offers_seen 无 option 上下文, None 兜底
            best = Some(match best { Some(b) if b.obtained_unix >= l.obtained_unix => b, _ => l });
        }
        best
    }

    fn next_sec_xid(&mut self, now_ms: u64) {
        self.sec_rng = self.sec_rng.wrapping_mul(6364136223846793005).wrapping_add(now_ms as u64 ^ self.sec_rng);
        self.sec_xid = ((self.sec_rng >> 33) as u32) | 1;
    }

    fn arm_sec(&mut self, now_ms: u64, timeout_ms: u64) { self.sec_deadline_ms = now_ms + timeout_ms; }

    /// B1 二轮 xid（测试与诊断用）。
    pub fn sec_xid(&self) -> u32 { self.sec_xid }

    /// 仅测试用：直接置 primary 租约（RELEASE 帧构造断言）。
    pub fn force_lease_for_test(&mut self, l: Lease) { self.lease = Some(l); }

    /// B1 二轮驱动（每 tick 调用）：0=Idle 1=WaitOffer 2=Requesting 3=Done。
    fn sec_drive(&mut self, now_ms: u64, now_unix: u64) -> Option<Step> {
        match self.sec_state {
            0 => {
                let start = *self.sec_start_ms.get_or_insert(now_ms + self.cfg.dual_delay_ms);
                if now_ms < start { return None; }
                if let Some(l) = self.pick_secondary_offer(now_unix) {
                    self.sec_state = 2;
                    self.next_sec_xid(now_ms);
                    self.arm_sec(now_ms, self.cfg.request_timeout_ms);
                    return Some(Step::Send(Tx::SecRequestSelecting { server_id: l.server_id, requested_ip: l.ip }));
                }
                self.sec_state = 1;
                self.sec_attempts = 1;
                self.next_sec_xid(now_ms);
                self.arm_sec(now_ms, 2000);
                Some(Step::Send(Tx::SecDiscover))
            }
            1 => {
                if now_ms >= self.sec_deadline_ms {
                    if self.sec_attempts < 3 {
                        self.sec_attempts += 1;
                        self.next_sec_xid(now_ms);
                        self.arm_sec(now_ms, 2000);
                        return Some(Step::Send(Tx::SecDiscover));
                    }
                    self.sec_state = 3;
                }
                None
            }
            2 => {
                if now_ms >= self.sec_deadline_ms {
                    if let Some(l) = self.pick_secondary_offer(now_unix) {
                        self.sec_attempts += 1;
                        if self.sec_attempts <= 3 {
                            self.next_sec_xid(now_ms);
                            self.arm_sec(now_ms, self.cfg.request_timeout_ms);
                            return Some(Step::Send(Tx::SecRequestSelecting { server_id: l.server_id, requested_ip: l.ip }));
                        }
                    }
                    self.sec_state = 3;
                }
                None
            }
            _ => None,
        }
    }

    /// B1 二轮子状态机收包（sec_xid 匹配的帧）。
    fn on_sec_packet(&mut self, now_ms: u64, now_unix: u64, rx: &RxPacket) -> Option<Step> {
        if rx.msg_type == RxType::Nak {
            // 二轮 NAK：只放弃二轮（B2 语义：绝不动 primary）
            self.sec_state = 3;
            return Some(Step::None);
        }
        match (self.sec_state, rx.msg_type) {
            (1, RxType::Offer) => {
                if let Some(l) = self.pick_secondary_offer(now_unix) {
                    self.sec_state = 2;
                    self.arm_sec(now_ms, self.cfg.request_timeout_ms);
                    return Some(Step::Send(Tx::SecRequestSelecting { server_id: l.server_id, requested_ip: l.ip }));
                }
                self.sec_state = 3;
                Some(Step::None)
            }
            (2, RxType::Ack) => {
                let Some(ip) = rx.yiaddr else { self.sec_state = 3; return Some(Step::None) };
                let l = Lease {
                    ip,
                    server_id: rx.server_id.unwrap_or(Ipv4Addr::UNSPECIFIED),
                    lease_secs: rx.lease_secs.unwrap_or(3600),
                    obtained_unix: now_unix,
                    netmask: rx.netmask,   // S441/t25
                    router: rx.router,     // S441/t25
                };
                match self.extra_leases.iter().position(|x| x.ip == l.ip) {
                    Some(i) => self.extra_leases[i] = l,
                    None => self.extra_leases.push(l),
                }
                self.sec_state = 3;
                Some(Step::None)
            }
            _ => Some(Step::None),
        }
    }

    /// 组包（含广播位、xid、chaddr、300B 补齐）。engine 只管把它塞进以太帧。
    pub fn build_packet(&self, tx: &Tx) -> Vec<u8> {
        let xid = match tx {
            Tx::SecDiscover | Tx::SecRequestSelecting { .. } => self.sec_xid,
            _ => self.xid,
        };
        let mut msg = v4::Message::default();
        msg.set_opcode(v4::Opcode::BootRequest)
            .set_htype(v4::HType::Eth)
            .set_xid(xid)
            .set_flags(v4::Flags::default())
            .set_chaddr(&self.mac);
        match tx {
            Tx::Discover | Tx::SecDiscover => {
                msg.set_flags(v4::Flags::default().set_broadcast()); // A5：广播语义出口置位
                // t13 字节对照 Python dhcp_client._create_dhcp_discover（578-631）：
                // param_req_list[1,3,6,15,28,51,58,59] + opt51 lease_time +
                // opt60 NIICADevice + opt61(类型0+设备名) + opt50 静态绑定(P2-2)。
                msg.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Discover));
                msg.opts_mut().insert(v4::DhcpOption::ParameterRequestList(vec![
                    v4::OptionCode::SubnetMask,
                    v4::OptionCode::Router,
                    v4::OptionCode::DomainNameServer,
                    v4::OptionCode::DomainName,
                    v4::OptionCode::BroadcastAddr,
                    v4::OptionCode::AddressLeaseTime,
                    v4::OptionCode::Renewal,
                    v4::OptionCode::Rebinding,
                ]));
                msg.opts_mut().insert(v4::DhcpOption::AddressLeaseTime(self.cfg.lease_time_secs));
                msg.opts_mut().insert(v4::DhcpOption::ClassIdentifier("NIICADevice".into()));
                let mut cid61 = vec![0u8]; // 类型 0 + 设备名 ASCII（Python opt61 同构）
                cid61.extend_from_slice(self.hostname.as_bytes());
                msg.opts_mut().insert(v4::DhcpOption::ClientIdentifier(cid61));
                if let Some(ip) = self.cached_requested_ip {
                    msg.opts_mut().insert(v4::DhcpOption::RequestedIpAddress(ip));
                }
                if !self.hostname.is_empty() {
                    msg.opts_mut().insert(v4::DhcpOption::Hostname(self.hostname.clone()));
                }
            }
            Tx::RequestSelecting { server_id, requested_ip } | Tx::SecRequestSelecting { server_id, requested_ip } => {
                msg.set_flags(v4::Flags::default().set_broadcast()); // A5：广播语义出口置位
                // Python _create_dhcp_request（633-678）：opt50 + opt51 + server_id +
                // param_req_list + opt60 + opt61（类型0+设备名）。
                msg.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Request));
                msg.opts_mut().insert(v4::DhcpOption::RequestedIpAddress(*requested_ip));
                msg.opts_mut().insert(v4::DhcpOption::AddressLeaseTime(self.cfg.lease_time_secs));
                msg.opts_mut().insert(v4::DhcpOption::ServerIdentifier(*server_id));
                msg.opts_mut().insert(v4::DhcpOption::ParameterRequestList(vec![
                    v4::OptionCode::SubnetMask,
                    v4::OptionCode::Router,
                    v4::OptionCode::DomainNameServer,
                    v4::OptionCode::DomainName,
                    v4::OptionCode::BroadcastAddr,
                    v4::OptionCode::AddressLeaseTime,
                    v4::OptionCode::Renewal,
                    v4::OptionCode::Rebinding,
                ]));
                msg.opts_mut().insert(v4::DhcpOption::ClassIdentifier("NIICADevice".into()));
                let mut cid61 = vec![0u8];
                cid61.extend_from_slice(self.hostname.as_bytes());
                msg.opts_mut().insert(v4::DhcpOption::ClientIdentifier(cid61));
                if !self.hostname.is_empty() {
                    msg.opts_mut().insert(v4::DhcpOption::Hostname(self.hostname.clone()));
                }
            }
            Tx::RequestReboot { ciaddr } => {
                // Python INIT-REBOOT（633-678, init_reboot=True）：ciaddr=0 + opt50
                // requested_addr + opt51 + 无 server_id + opt60 + opt61。
                // R10：广播位补齐——Python init_reboot=True flags=0x8000，与广播出口同口径。
                msg.set_flags(v4::Flags::default().set_broadcast());
                let _ = *ciaddr; // Python 同口径：ciaddr 保持 0.0.0.0，用 opt50 带地址
                msg.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Request));
                msg.opts_mut().insert(v4::DhcpOption::RequestedIpAddress(*ciaddr));
                msg.opts_mut().insert(v4::DhcpOption::AddressLeaseTime(self.cfg.lease_time_secs));
                msg.opts_mut().insert(v4::DhcpOption::ParameterRequestList(vec![
                    v4::OptionCode::SubnetMask,
                    v4::OptionCode::Router,
                    v4::OptionCode::DomainNameServer,
                    v4::OptionCode::DomainName,
                    v4::OptionCode::BroadcastAddr,
                    v4::OptionCode::AddressLeaseTime,
                    v4::OptionCode::Renewal,
                    v4::OptionCode::Rebinding,
                ]));
                msg.opts_mut().insert(v4::DhcpOption::ClassIdentifier("NIICADevice".into()));
                let mut cid61 = vec![0u8];
                cid61.extend_from_slice(self.hostname.as_bytes());
                msg.opts_mut().insert(v4::DhcpOption::ClientIdentifier(cid61));
                if !self.hostname.is_empty() {
                    msg.opts_mut().insert(v4::DhcpOption::Hostname(self.hostname.clone()));
                }
            }

            Tx::Renew { ciaddr, .. } => {
                // Python _create_dhcp_renew（680-700）：msg-type + opt51 + opt60 + opt61。
                msg.set_ciaddr(*ciaddr);
                msg.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Request));
                msg.opts_mut().insert(v4::DhcpOption::AddressLeaseTime(self.cfg.lease_time_secs));
                msg.opts_mut().insert(v4::DhcpOption::ClassIdentifier("NIICADevice".into()));
                let mut cid61 = vec![0u8];
                cid61.extend_from_slice(self.hostname.as_bytes());
                msg.opts_mut().insert(v4::DhcpOption::ClientIdentifier(cid61));
                if !self.hostname.is_empty() {
                    msg.opts_mut().insert(v4::DhcpOption::Hostname(self.hostname.clone()));
                }
            }
            Tx::Rebind { ciaddr } => {
                // A2：REBIND 三修——opt61 用类型0+设备名（cid61）、补 opt60/opt51；
                // flags=0（默认不置广播位）；IP src 由 core_asm 的 dhcp_rebind_frame 带 ciaddr。
                msg.set_ciaddr(*ciaddr);
                msg.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Request));
                msg.opts_mut().insert(v4::DhcpOption::AddressLeaseTime(self.cfg.lease_time_secs));
                msg.opts_mut().insert(v4::DhcpOption::ClassIdentifier("NIICADevice".into()));
                let mut cid61 = vec![0u8];
                cid61.extend_from_slice(self.hostname.as_bytes());
                msg.opts_mut().insert(v4::DhcpOption::ClientIdentifier(cid61));
                if !self.hostname.is_empty() {
                    msg.opts_mut().insert(v4::DhcpOption::Hostname(self.hostname.clone()));
                }
                // 广播 MAC、不带 server-id
            }
            Tx::Decline { server_id, ip } => {
                msg.set_ciaddr(*ip);
                msg.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Decline));
                msg.opts_mut().insert(v4::DhcpOption::ServerIdentifier(*server_id));
                msg.opts_mut().insert(v4::DhcpOption::RequestedIpAddress(*ip));
                let mut cid61 = vec![0u8];
                cid61.extend_from_slice(self.hostname.as_bytes());
                msg.opts_mut().insert(v4::DhcpOption::ClientIdentifier(cid61));
            }
            Tx::Release { ciaddr, server_id } => {
                // A1：RELEASE——msg-type=release + server_id；flags=0（单播）；ciaddr=租约 IP。
                msg.set_ciaddr(*ciaddr);
                msg.opts_mut().insert(v4::DhcpOption::MessageType(v4::MessageType::Release));
                msg.opts_mut().insert(v4::DhcpOption::ServerIdentifier(*server_id));
                let mut cid61 = vec![0u8];
                cid61.extend_from_slice(self.hostname.as_bytes());
                msg.opts_mut().insert(v4::DhcpOption::ClientIdentifier(cid61));
            }
        }
        pad_min300(encode_msg(&msg))
    }
}

// ---------------------------------------------------------------- batch (50 台分批取址)

/// 批量取址调度：组态化速率（默认 20 台/s）放行设备进入 DHCP。
#[derive(Debug, Clone)]
pub struct BatchProvisioner {
    pub rate_per_sec: f64,
    admitted: usize,
    next_due_ms: u64,
}

impl BatchProvisioner {
    pub fn new(rate_per_sec: f64) -> Self {
        Self { rate_per_sec: rate_per_sec.max(0.1), admitted: 0, next_due_ms: 0 }
    }

    /// 本 tick 内应放行的台数（速率节流）。F10：按 tick 间隔与速率批量放行，
    /// tick 变慢时补足欠账，保证实际准入率贴合 --rate（1024 档就绪判据依赖）。
    pub fn admit_due(&mut self, now_ms: u64) -> usize {
        if now_ms < self.next_due_ms { return 0; }
        let interval_ms = (1000.0 / self.rate_per_sec) as u64;
        // 批量放行：本拍应放台数 = 1 + 自应发时刻起欠下的整拍数（上限 64 防突发尖峰）
        let elapsed = now_ms - self.next_due_ms;
        let owed = (elapsed / interval_ms.max(1)) as usize;
        let n = (1 + owed).min(64);
        self.admitted += n;
        self.next_due_ms = now_ms + interval_ms;
        n
    }

    pub fn admitted(&self) -> usize { self.admitted }
}

/// DHCP 回调按 MAC 散列分 worker（同一 MAC 恒定同 worker，分散性由 FNV 决定）。
pub fn worker_index(mac: &[u8; 6], workers: usize) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in mac {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    ((h ^ (h >> 32)) as usize) % workers.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: u64 = 1_000_000; // ms
    const UNIX: u64 = 1_800_000_000;

    fn mac() -> [u8; 6] { [0x02, 0x03, 0x04, 0x05, 0x06, 0x07] }

    fn offer(xid: u32) -> RxPacket {
        RxPacket { xid, msg_type: RxType::Offer, yiaddr: Some("10.0.0.50".parse().unwrap()), server_id: Some("10.0.0.1".parse().unwrap()), lease_secs: Some(3600) , ..Default::default()}
    }
    fn ack(xid: u32, ip: Option<Ipv4Addr>) -> RxPacket {
        RxPacket { xid, msg_type: RxType::Ack, yiaddr: ip, server_id: Some("10.0.0.1".parse().unwrap()), lease_secs: Some(3600) , ..Default::default()}
    }

    #[test]
    fn bound_accepts_second_gateway_ack_dual_lease() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 8);
        c.cfg.dual_enabled = true; // 专测二轮/双租约路径
        c.start(NOW);
        c.on_packet(NOW, UNIX, &offer(c.xid)).unwrap();
        c.on_packet(NOW + 1, UNIX, &ack(c.xid, None)).unwrap();
        assert_eq!(c.state, ClientState::Bound);
        assert_eq!(c.lease().unwrap().ip, "10.0.0.50".parse::<Ipv4Addr>().unwrap());
        // 第二台网关（另一池）对同一 REQUEST 广播的 ACK：xid 相同，Bound 态必须受理
        let ack2 = RxPacket { xid: c.xid, msg_type: RxType::Ack, yiaddr: Some("10.10.12.50".parse().unwrap()), server_id: Some("10.10.12.1".parse().unwrap()), lease_secs: Some(3600) , ..Default::default()};
        assert_eq!(c.on_packet(NOW + 2, UNIX, &ack2).unwrap(), Step::None);
        assert_eq!(c.state, ClientState::Bound);
        assert_eq!(c.lease().unwrap().ip, "10.0.0.50".parse::<Ipv4Addr>().unwrap(), "primary 不被覆写（B1）");
        assert_eq!(c.extra_leases.len(), 1);
        assert_eq!(c.extra_leases[0].ip, "10.10.12.50".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn nak_by_server_evicts_only_that_lease() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 9);
        c.cfg.dual_enabled = true; // 专测二轮/双租约路径
        c.start(NOW);
        c.on_packet(NOW, UNIX, &offer(c.xid)).unwrap();
        c.on_packet(NOW + 1, UNIX, &ack(c.xid, None)).unwrap();
        let ack2 = RxPacket { xid: c.xid, msg_type: RxType::Ack, yiaddr: Some("10.10.12.50".parse().unwrap()), server_id: Some("10.10.12.1".parse().unwrap()), lease_secs: Some(3600) , ..Default::default()};
        c.on_packet(NOW + 2, UNIX, &ack2).unwrap();
        // 第二台网关 NAK：只吊销它的租约，primary 保持
        let nak = RxPacket { xid: c.xid, msg_type: RxType::Nak, yiaddr: None, server_id: Some("10.10.12.1".parse().unwrap()), lease_secs: None , ..Default::default()};
        assert_eq!(c.on_packet(NOW + 3, UNIX, &nak).unwrap(), Step::None);
        assert_eq!(c.state, ClientState::Bound);
        assert_eq!(c.lease().unwrap().ip, "10.0.0.50".parse::<Ipv4Addr>().unwrap());
        assert!(c.extra_leases.is_empty());
    }
    #[test]
    fn dual_lease_second_round_via_recorded_offer() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 20);
        c.cfg.dual_enabled = true; // 本组用例专测二轮双租约路径
        c.start(NOW);
        let Step::Send(_) = c.on_packet(NOW, UNIX, &offer(c.xid)).unwrap() else { panic!() };
        let off_b = RxPacket { xid: 0xdead, msg_type: RxType::Offer, yiaddr: Some("10.10.12.50".parse().unwrap()), server_id: Some("10.10.12.1".parse().unwrap()), lease_secs: Some(3600) , ..Default::default()};
        c.on_packet(NOW, UNIX, &off_b);
        c.on_packet(NOW + 1, UNIX, &ack(c.xid, None)).unwrap();
        assert_eq!(c.state, ClientState::Bound);
        let Step::Send(Tx::SecRequestSelecting { server_id, requested_ip }) =
            c.on_tick(NOW + 3100, UNIX + 3) else { panic!("expect sec request") };
        assert_eq!(server_id, "10.10.12.1".parse::<Ipv4Addr>().unwrap());
        assert_eq!(requested_ip, "10.10.12.50".parse::<Ipv4Addr>().unwrap());
        let ack_b = RxPacket { xid: c.sec_xid(), msg_type: RxType::Ack, yiaddr: Some("10.10.12.50".parse().unwrap()), server_id: Some("10.10.12.1".parse().unwrap()), lease_secs: Some(3600) , ..Default::default()};
        c.on_packet(NOW + 3200, UNIX + 3, &ack_b).unwrap();
        assert_eq!(c.extra_leases.len(), 1);
        assert_eq!(c.extra_leases[0].ip, "10.10.12.50".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn dual_secondary_nak_only_abandons_secondary() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 21);
        c.cfg.dual_enabled = true; // 本组用例专测二轮双租约路径
        c.start(NOW);
        c.on_packet(NOW, UNIX, &offer(c.xid)).unwrap();
        c.on_packet(NOW + 1, UNIX, &ack(c.xid, None)).unwrap();
        let off_b = RxPacket { xid: 0xdead, msg_type: RxType::Offer, yiaddr: Some("10.10.12.50".parse().unwrap()), server_id: Some("10.10.12.1".parse().unwrap()), lease_secs: Some(3600) , ..Default::default()};
        c.on_packet(NOW, UNIX, &off_b);
        let Step::Send(Tx::SecRequestSelecting { .. }) = c.on_tick(NOW + 3100, UNIX + 3) else { panic!() };
        let nak = RxPacket { xid: c.sec_xid(), msg_type: RxType::Nak, yiaddr: None, server_id: Some("10.10.12.1".parse().unwrap()), lease_secs: None , ..Default::default()};
        c.on_packet(NOW + 3200, UNIX + 3, &nak).unwrap();
        assert_eq!(c.state, ClientState::Bound, "primary 不受二轮 NAK 影响");
        assert_eq!(c.lease().unwrap().ip, "10.0.0.50".parse::<Ipv4Addr>().unwrap());
        assert!(c.extra_leases.is_empty());
    }

    #[test]
    fn dual_secondary_timeout_keeps_primary() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 22);
        c.cfg.dual_enabled = true; // 本组用例专测二轮双租约路径
        c.start(NOW);
        c.on_packet(NOW, UNIX, &offer(c.xid)).unwrap();
        c.on_packet(NOW + 1, UNIX, &ack(c.xid, None)).unwrap();
        let Step::Send(Tx::SecDiscover) = c.on_tick(NOW + 3100, UNIX + 3) else { panic!() };
        let mut t = NOW + 3100;
        for _ in 0..3 { t += 2000; let _ = c.on_tick(t, UNIX + 3); }
        assert_eq!(c.on_tick(t + 2000, UNIX + 3), Step::None);
        assert_eq!(c.state, ClientState::Bound);
        assert_eq!(c.lease().unwrap().ip, "10.0.0.50".parse::<Ipv4Addr>().unwrap());
        assert!(c.extra_leases.is_empty());
    }

    #[test]
    fn option12_hostname_on_both_exits_format_locked() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 30);
        c.hostname = format!("Device{:04}", 7);
        assert_eq!(c.hostname.len(), 10, "Device%04d constant 10 chars");
        assert!(c.hostname.bytes().all(|b| (0x21..=0x7e).contains(&b)), "ascii legal set");
        c.start(NOW);
        let Step::Send(_) = c.on_packet(NOW, UNIX, &offer(c.xid)).unwrap() else { panic!() };
        let disc = c.build_packet(&Tx::Discover);
        let req = c.build_packet(&Tx::RequestSelecting { server_id: "10.0.0.1".parse().unwrap(), requested_ip: "10.0.0.50".parse().unwrap() });
        let reb = c.build_packet(&Tx::RequestReboot { ciaddr: "10.0.0.50".parse().unwrap() });
        let dump: String = disc[236..300].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
        assert!(frame_has_option12(&disc, c.hostname.as_bytes()), "DISCOVER missing option-12, dump={dump}");
        assert!(frame_has_option12(&req, c.hostname.as_bytes()), "REQUEST missing option-12");
        assert!(frame_has_option12(&reb, c.hostname.as_bytes()), "INIT-REBOOT missing option-12 (R6)");
        // R10: broadcast flag assertion — build_packet output is the pure BOOTP layer
        // (300B incl. pad), so flags live at BOOTP offset 10-11 = frame[10..12].
        assert!((reb[10] & 0x80) == 0x80, "INIT-REBOOT broadcast flag missing (R10), bytes={:02x?}", &reb[10..12]);
        assert!((disc[10] & 0x80) == 0x80, "DISCOVER broadcast flag (regression guard)");
    }

    /// t13 字节保真：DISCOVER/REQUEST 选项与 Python dhcp_client 完全同构
    /// （opt60 NIICADevice / opt61 类型0+设备名 / opt50 静态绑定 / opt51 租约）。
    #[test]
    fn options_match_python_dhcp_client_fingerprint() {
        let mut c = DhcpClient::with_hostname(
            mac(),
            DhcpConfig::default(),
            Some(Lease { ip: "10.10.10.122".parse().unwrap(), server_id: "10.10.10.2".parse().unwrap(), lease_secs: 3600, obtained_unix: UNIX , ..Default::default()}),
            UNIX,
            40,
            "Device0122".into(),
        );
        c.start(NOW);
        let disc = c.build_packet(&Tx::Discover);
        // opt60
        assert!(frame_has_option_bytes(&disc, 60, b"NIICADevice"), "DISCOVER 缺 opt60 NIICADevice");
        // opt61 = 类型0 + 名字
        assert!(frame_has_option_bytes(&disc, 61, &[0u8].iter().copied().chain("Device0122".as_bytes().iter().copied()).collect::<Vec<_>>()), "DISCOVER 缺 opt61 类型0+名字");
        // opt50 静态绑定（B3 缓存命中）
        assert!(frame_has_option_bytes(&disc, 50, &[10, 10, 10, 122]), "DISCOVER 缺 opt50 静态绑定");
        // opt51 租约时间 = DhcpConfig::default().lease_time_secs = 14400
        assert!(frame_has_option_bytes(&disc, 51, &[0, 0, 56, 64]), "DISCOVER 缺 opt51");
        // REQUEST 同构
        let req = c.build_packet(&Tx::RequestSelecting { server_id: "10.10.10.2".parse().unwrap(), requested_ip: "10.10.10.50".parse().unwrap() });
        assert!(frame_has_option_bytes(&req, 60, b"NIICADevice"));
        assert!(frame_has_option_bytes(&req, 50, &[10, 10, 10, 50]));
        assert!(frame_has_option_bytes(&req, 51, &[0, 0, 56, 64]));
        assert!(frame_has_option12(&req, b"Device0122"));
    }

    /// 在 wire 帧中查找任意 DHCP option（code, len, bytes）。
    fn frame_has_option_bytes(frame: &[u8], code_want: u8, want: &[u8]) -> bool {
        let mut i = 240;
        while i + 2 <= frame.len() {
            let code = frame[i];
            if code == 0xff || code == 0 { break; }
            let len = frame[i + 1] as usize;
            if code == code_want {
                return i + 2 + len <= frame.len() && &frame[i + 2..i + 2 + len] == want;
            }
            i += 2 + len;
        }
        false
    }

    #[test]
    fn dual_disabled_mirrored_ack_stays_out_of_extra() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 31);
        c.cfg.dual_enabled = false; // 休眠隐患门控用例（reviewer LOW→必做批）
        c.start(NOW);
        c.on_packet(NOW, UNIX, &offer(c.xid)).unwrap();
        c.on_packet(NOW + 1, UNIX, &ack(c.xid, None)).unwrap();
        assert_eq!(c.state, ClientState::Bound);
        // 镜像 ACK（另一网关同/异 IP）在 dual_enabled=false 时必须被拒
        let ack2 = RxPacket { xid: c.xid, msg_type: RxType::Ack, yiaddr: Some("10.10.12.50".parse().unwrap()), server_id: Some("10.10.12.1".parse().unwrap()), lease_secs: Some(3600) , ..Default::default()};
        assert_eq!(c.on_packet(NOW + 2, UNIX, &ack2).unwrap(), Step::None);
        assert!(c.extra_leases.is_empty(), "dual_enabled=false 镜像 ACK 不得入 extra_leases");
        assert_eq!(c.lease().unwrap().ip, "10.0.0.50".parse::<Ipv4Addr>().unwrap(), "primary 完好");
    }

    #[test]
    fn dual_disabled_non_primary_nak_ignored() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 32);
        c.cfg.dual_enabled = false; // R9：休眠语义下非 primary NAK 不得清 primary
        c.start(NOW);
        c.on_packet(NOW, UNIX, &offer(c.xid)).unwrap();
        c.on_packet(NOW + 1, UNIX, &ack(c.xid, None)).unwrap();
        assert_eq!(c.state, ClientState::Bound);
        let nak = RxPacket { xid: c.xid, msg_type: RxType::Nak, yiaddr: None, server_id: Some("10.10.12.1".parse().unwrap()), lease_secs: None , ..Default::default()};
        assert_eq!(c.on_packet(NOW + 2, UNIX, &nak).unwrap(), Step::None);
        assert_eq!(c.state, ClientState::Bound, "非 primary NAK 忽略，仍 Bound");
        assert_eq!(c.lease().unwrap().ip, "10.0.0.50".parse::<Ipv4Addr>().unwrap(), "primary 完好");
    }

    /// Locate DHCP option 12 (code=12, len, bytes) in a wire frame.
    fn frame_has_option12(frame: &[u8], want: &[u8]) -> bool {
        // options start: BOOTP fixed 236 + magic cookie 4 = 240（build_packet 输出为 BOOTP 层，300B 含 pad）
        let mut i = 240;
        while i + 2 <= frame.len() {
            let code = frame[i];
            if code == 0xff || code == 0 { break; }
            let len = frame[i + 1] as usize;
            if code == 12 {
                return i + 2 + len <= frame.len() && &frame[i + 2..i + 2 + len] == want;
            }
            i += 2 + len;
        }
        false
    }



    #[test]
    fn dora_happy_path() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 1);
        assert_eq!(c.state, ClientState::Init);
        let Step::Send(Tx::Discover) = c.start(NOW) else { panic!("expect discover") };
        assert!(c.deadline_ms() > NOW);
        // 收 OFFER → REQUEST
        let Step::Send(Tx::RequestSelecting { server_id, requested_ip }) = c.on_packet(NOW, UNIX, &offer(c.xid)).unwrap() else { panic!("expect request") };
        assert_eq!(c.state, ClientState::Requesting);
        assert_eq!(requested_ip, "10.0.0.50".parse::<Ipv4Addr>().unwrap());
        assert_eq!(server_id, "10.0.0.1".parse::<Ipv4Addr>().unwrap());
        // 收 ACK → Bound
        assert_eq!(c.on_packet(NOW, UNIX, &ack(c.xid, None)).unwrap(), Step::None);
        assert_eq!(c.state, ClientState::Bound);
        assert_eq!(c.lease().unwrap().ip, "10.0.0.50".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn offer_timeout_backs_off_then_recovers() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 2);
        c.start(NOW);
        let xid = c.xid;
        // A4：超时 → 重发 DISCOVER 且复用同一 xid（晚到 OFFER 匹配依赖）
        let Step::Send(Tx::Discover) = c.on_timeout(NOW + 10_000, UNIX) else { panic!() };
        assert_eq!(c.xid, xid, "A4：重发复用同一 xid");
        // 新 OFFER 照常推进
        assert!(matches!(c.on_packet(NOW + 10_001, UNIX, &offer(c.xid)).unwrap(), Step::Send(_)));
    }

    #[test]
    fn nak_discards_address_and_returns_to_dora() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 3);
        c.start(NOW);
        let o = offer(c.xid);
        c.on_packet(NOW, UNIX, &o).unwrap();
        c.on_packet(NOW + 1, UNIX, &ack(c.xid, None)).unwrap();
        assert_eq!(c.state, ClientState::Bound);
        // NAK → 立即弃址回 DORA
        let nak = RxPacket { xid: c.xid, msg_type: RxType::Nak, yiaddr: None, server_id: None, lease_secs: None , ..Default::default()};
        let Step::Send(Tx::Discover) = c.on_packet(NOW + 2, UNIX, &nak).unwrap() else { panic!("NAK 应立即回 DORA") };
        assert_eq!(c.state, ClientState::Selecting);
        assert!(c.lease().is_none());
    }

    #[test]
    fn init_reboot_hit_skips_discover() {
        let cached = Lease { ip: "10.0.0.50".parse().unwrap(), server_id: "10.0.0.1".parse().unwrap(), lease_secs: 3600, obtained_unix: UNIX , ..Default::default()};
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), Some(cached.clone()), UNIX + 100, 4);
        assert_eq!(c.state, ClientState::InitReboot);
        let Step::Send(Tx::RequestReboot { ciaddr }) = c.start(NOW) else { panic!() };
        assert_eq!(ciaddr, cached.ip);
        // ACK 命中 → Bound（未发 DISCOVER/OFFER）
        assert_eq!(c.on_packet(NOW, UNIX + 100, &ack(c.xid, None)).unwrap(), Step::None);
        assert_eq!(c.state, ClientState::Bound);
    }

    #[test]
    fn init_reboot_timeout_falls_back_to_dora() {
        let cached = Lease { ip: "10.0.0.50".parse().unwrap(), server_id: "10.0.0.1".parse().unwrap(), lease_secs: 3600, obtained_unix: UNIX , ..Default::default()};
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), Some(cached), UNIX + 100, 5);
        c.start(NOW);
        let Step::Send(Tx::Discover) = c.on_timeout(NOW + 10_000, UNIX) else { panic!("REBOOT 超时应静默退回 DORA") };
        assert_eq!(c.state, ClientState::Selecting);
        assert!(c.lease().is_none());
    }

    #[test]
    fn expired_cache_starts_dora() {
        let cached = Lease { ip: "10.0.0.50".parse().unwrap(), server_id: "10.0.0.1".parse().unwrap(), lease_secs: 3600, obtained_unix: UNIX , ..Default::default()};
        let c = DhcpClient::new(mac(), DhcpConfig::default(), Some(cached), UNIX + 7200, 6);
        assert_eq!(c.state, ClientState::Init, "过期缓存不应走 INIT-REBOOT");
    }

    #[test]
    fn renew_at_t1_unicast_then_rebind_at_t2() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 7);
        c.start(NOW);
        c.on_packet(NOW, UNIX, &offer(c.xid)).unwrap();
        c.on_packet(NOW + 1, UNIX, &ack(c.xid, None)).unwrap();
        let l = c.lease().unwrap().clone();
        // T1 之前不动
        assert_eq!(c.on_tick(NOW + 1000, UNIX + l.lease_secs as u64 / 2 - 10), Step::None);
        // T1：单播 Renew
        let Step::Send(Tx::Renew { ciaddr, server_id }) = c.on_tick(NOW + 1001, UNIX + l.lease_secs as u64 / 2) else { panic!("T1 应触发 Renew") };
        assert_eq!(ciaddr, l.ip);
        assert_eq!(server_id, l.server_id);
        assert_eq!(c.state, ClientState::Renewing);
        // 续约 ACK → Bound，租约刷新
        assert_eq!(c.on_packet(NOW + 1002, UNIX + l.lease_secs as u64 / 2, &ack(c.xid, None)).unwrap(), Step::None);
        assert_eq!(c.state, ClientState::Bound);
        assert_eq!(c.lease().unwrap().obtained_unix, UNIX + l.lease_secs as u64 / 2);
    }

    #[test]
    fn broadcast_flag_and_300b_padding() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 8);
        let Step::Send(tx) = c.start(NOW) else { panic!() };
        let p = c.build_packet(&tx);
        assert!(p.len() >= 300, "报文须 ≥300B");
        assert_eq!(p[0], 1);
        assert_eq!(p[2], 6);
        let fl = u16::from_be_bytes([p[10], p[11]]);
        assert_eq!(fl & 0x8000, 0x8000, "广播位置 1");
        assert_eq!(&p[236..240], &[0x63, 0x82, 0x53, 0x63]);
        assert_eq!(&p[28..34], &mac(), "chaddr");
        let f = dhcp_broadcast_frame(mac(), &p);
        assert_eq!(f.len(), 14 + 20 + 8 + p.len());
        assert_eq!(&f[0..6], &[0xff; 6]);
        // 回解状态机输入
        let m = parse_frame(&f).expect("self frame decodes");
        assert_eq!(m.xid(), c.xid);
        assert_eq!(m.opts().msg_type(), Some(v4::MessageType::Discover));
    }

    #[test]
    fn lease_cache_roundtrip_json() {
        let mut cache = LeaseCache::new();
        let l = Lease { ip: "10.0.0.7".parse().unwrap(), server_id: "10.0.0.1".parse().unwrap(), lease_secs: 600, obtained_unix: 42 , ..Default::default()};
        cache.put(&mac(), l);
        assert!(cache.get(&mac()).unwrap().reboot_possible(43));
        assert!(!cache.get(&mac()).unwrap().reboot_possible(10_000_043));
        let s = cache.to_json();
        let back = LeaseCache::from_json(&s);
        assert_eq!(back.get(&mac()), cache.get(&mac()));
    }

    #[test]
    fn batch_rate_admits_20_per_sec() {
        let mut b = BatchProvisioner::new(20.0);
        let mut total = 0;
        // 每 50ms 1 台 ⇒ 2s 放 40 台
        for t in 0..40 { total += b.admit_due(t * 50); }
        assert_eq!(total, 40);
        assert_eq!(b.admitted(), 40);
    }

    #[test]
    fn mac_hash_worker_is_stable_and_spread() {
        let a = worker_index(&[1u8; 6], 4);
        assert_eq!(a, worker_index(&[1u8; 6], 4), "同一 MAC 恒定同 worker");
        let distinct: std::collections::HashSet<usize> =
            (0u8..64).map(|i| worker_index(&[i; 6], 4)).collect();
        assert!(distinct.len() >= 3, "64 台散布 4 个 worker 应 ≥3 个桶, got {:?}", distinct);
    }

    #[test]
    fn xid_random_varies_with_time() {
        let a = xid_random(mac(), 1);
        let b = xid_random(mac(), 999);
        assert_ne!(a, 0);
        assert_ne!(a, b);
    }

    /// t32/035748：FORCERENEW（RFC 3203）解析 + 从站重新 DORA。
    #[test]
    fn t32_forcerenew_parses_and_restarts_dora() {
        let mac = [2u8, 0, 0x9a, 0x41, 0, 7];
        let frame = build_force_renew(mac, 0x1234_5678);
        let rx = rx_from_frame(&frame).expect("FORCERENEW 帧必须可解析");
        assert_eq!(rx.msg_type, RxType::ForceRenew);
        assert_eq!(rx.xid, 0x1234_5678);

        let mut c = DhcpClient::new(mac, DhcpConfig::default(), None, 1_800_000_000, 42);
        let step = c.on_packet(1_000, 1_800_000_000, &rx).expect("FORCERENEW 必须产出发送动作");
        match step {
            Step::Send(Tx::Discover) => {}
            other => panic!("期望重新 DISCOVER，实际 {other:?}"),
        }
        assert_eq!(c.forcerenew_rx, 1);
        assert_eq!(c.last_forcerenew_unix, 1_800_000_000);
        assert_eq!(c.state, ClientState::Selecting, "重新 DORA 时应进入 SELECTING");
        assert!(c.lease().is_none(), "FORCERENEW 必须清掉旧租约");
    }
    #[test]
    fn t62_nak_in_init_reboot_abandons_cached_ip_and_discovers() {
        let cached = Lease { ip: "10.10.10.75".parse().unwrap(), server_id: "10.10.12.1".parse().unwrap(), lease_secs: 3600, obtained_unix: UNIX, ..Default::default() };
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), Some(cached), UNIX + 100, 77);
        assert_eq!(c.state, ClientState::InitReboot);
        let Step::Send(Tx::RequestReboot { ciaddr }) = c.start(NOW) else { panic!() };
        assert_eq!(ciaddr.to_string(), "10.10.10.75");
        // NAK 的 server_id 与缓存租约不同（现场形态）——仍必须弃址回 INIT
        let nak = RxPacket { xid: c.xid, msg_type: RxType::Nak, yiaddr: None, server_id: Some("10.10.10.1".parse().unwrap()), lease_secs: None, ..Default::default() };
        let Step::Send(Tx::Discover) = c.on_packet(NOW + 2, UNIX, &nak).expect("NAK 必须触发 DISCOVER") else { panic!("NAK 后应立刻 DISCOVER") };
        assert_eq!(c.state, ClientState::Selecting);
        assert!(c.lease().is_none(), "NAK 必须清掉缓存租约");
        assert_eq!(c.cached_requested_ip, None, "DISCOVER 的 opt50 不得再要旧 IP");
        assert_eq!(c.dhcp_nak_count, 1);
    }

    #[test]
    fn t62_consecutive_naks_backoff_grows_and_caps() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 88);
        c.start(NOW);
        let nak = |xid| RxPacket { xid, msg_type: RxType::Nak, yiaddr: None, server_id: None, lease_secs: None, ..Default::default() };
        // 第 1 次：立即 DISCOVER
        let Step::Send(Tx::Discover) = c.on_packet(NOW, UNIX, &nak(c.xid)).unwrap() else { panic!() };
        // 第 2/3/4 次：不立即发，deadline 递增 2s/4s/8s
        let d0 = c.deadline_ms();
        assert_eq!(c.on_packet(NOW + 10, UNIX, &nak(c.xid)).unwrap(), Step::None);
        let d1 = c.deadline_ms();
        assert_eq!(c.on_packet(NOW + 20, UNIX, &nak(c.xid)).unwrap(), Step::None);
        let d2 = c.deadline_ms();
        assert_eq!(c.on_packet(NOW + 30, UNIX, &nak(c.xid)).unwrap(), Step::None);
        let d3 = c.deadline_ms();
        assert_eq!(d1, NOW + 10 + 2000, "第 2 次 NAK 退避 2s");
        assert_eq!(d2, NOW + 20 + 4000, "第 3 次 4s");
        assert_eq!(d3, NOW + 30 + 8000, "第 4 次 8s");
        assert_eq!(c.dhcp_nak_count, 4);
    }

    #[test]
    fn t62_ack_resets_nak_streak() {
        let mut c = DhcpClient::new(mac(), DhcpConfig::default(), None, UNIX, 99);
        c.start(NOW);
        let nak = |xid| RxPacket { xid, msg_type: RxType::Nak, yiaddr: None, server_id: None, lease_secs: None, ..Default::default() };
        c.on_packet(NOW, UNIX, &nak(c.xid)).unwrap();
        let _ = c.on_packet(NOW + 1, UNIX, &nak(c.xid));
        assert!(c.nak_streak >= 2);
        // 走到 ACK：重新 DISCOVER→OFFER→REQUEST→ACK
        let _ = c.on_timeout(NOW + 60_000, UNIX);
        let o = offer(c.xid);
        c.on_packet(NOW + 60_001, UNIX, &o).unwrap();
        c.on_packet(NOW + 60_002, UNIX, &ack(c.xid, None)).unwrap();
        assert_eq!(c.state, ClientState::Bound);
        assert_eq!(c.nak_streak, 0, "成功 ACK 必须复位连续 NAK 计数");
    }
    #[test]
    fn t62_dual_nak_with_empty_extra_restarts_and_clears_opt50() {
        // B1(t62-review)：dual=true + primary 被 NAK + extra 空 —— 必须与单网关同型弃址
        let mut cfg = DhcpConfig::default();
        cfg.dual_enabled = true;
        let cached = Lease { ip: "10.10.10.75".parse().unwrap(), server_id: "10.10.10.1".parse().unwrap(), lease_secs: 3600, obtained_unix: UNIX, ..Default::default() };
        let mut c = DhcpClient::new(mac(), cfg, Some(cached), UNIX + 100, 111);
        assert_eq!(c.state, ClientState::InitReboot);
        let _ = c.start(NOW);
        let nak = RxPacket { xid: c.xid, msg_type: RxType::Nak, yiaddr: None, server_id: Some("10.10.10.1".parse().unwrap()), lease_secs: None, ..Default::default() };
        let Step::Send(Tx::Discover) = c.on_packet(NOW + 1, UNIX + 100, &nak).expect("dual+extra 空也必须 DISCOVER") else { panic!() };
        assert!(c.lease().is_none());
        assert_eq!(c.cached_requested_ip, None, "DISCOVER 不得再带被 NAK 的旧 opt50");
        assert_eq!(c.dhcp_nak_count, 1);
        assert_eq!(c.last_nak_unix, UNIX + 100);
    }

    #[test]
    fn t62_dual_nak_promotes_extra_and_opt50_follows_new_primary() {
        // M1(t62-review)：extra 顶替 primary 后，opt50 缓存必须指向新 primary
        let mut cfg = DhcpConfig::default();
        cfg.dual_enabled = true;
        let mut c = DhcpClient::new(mac(), cfg, None, UNIX, 222);
        let extra = Lease { ip: "10.10.12.9".parse().unwrap(), server_id: "10.10.12.1".parse().unwrap(), lease_secs: 3600, obtained_unix: UNIX, ..Default::default() };
        c.extra_leases.push(extra.clone());
        let primary = Lease { ip: "10.10.10.75".parse().unwrap(), server_id: "10.10.10.1".parse().unwrap(), lease_secs: 3600, obtained_unix: UNIX, ..Default::default() };
        c.lease = Some(primary);
        c.state = ClientState::Bound;
        let nak = RxPacket { xid: c.xid, msg_type: RxType::Nak, yiaddr: None, server_id: Some("10.10.10.1".parse().unwrap()), lease_secs: None, ..Default::default() };
        assert_eq!(c.on_packet(NOW, UNIX, &nak).unwrap(), Step::None, "extra 顶替时应静默换主");
        assert_eq!(c.lease().map(|l| l.ip), Some(extra.ip));
        assert_eq!(c.cached_requested_ip, Some(extra.ip), "opt50 必须跟随新 primary");
    }
}
