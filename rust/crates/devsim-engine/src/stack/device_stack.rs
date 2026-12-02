//! 单设备 smoltcp 栈：一个虚拟 IP + 一个 Modbus(502) TCP 服务 socket。
//!
//! 硬约束（t5/t6 定案）：栈的 poll 只能在持有 Port 的线程上跑。

use crate::stack::port::Port;
use proto::modbus::{self, RegisterBank};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::net::Ipv4Addr;

/// H2（fw-align/v27）：ICMP echo 请求帧 → 应答帧（帧层直答，对齐 Python
/// virtual_net.py respond_icmp 指纹：S385 探活用 ping 判离线）。
/// 判据：IPv4 + proto=1 + dst IP ∈ 本设备地址集 + ICMP type=8(EchoRequest)。
/// 直答的理由：smoltcp 的 iface 自动应答需要先解析对端邻接（会先发 ARP 请求），
/// 网关侧 CM941 不回 ARP ⇒ 实网 ping 首包即卡死在邻接解析；帧层直答零依赖。
/// 返回 None 表示非 echo 请求（照常喂 smoltcp）。
fn icmp_echo_reply_frame(frame: &[u8], ips: &[Ipv4Addr]) -> Option<Vec<u8>> {
    if frame.len() < 38
        || u16::from_be_bytes([frame[12], frame[13]]) != 0x0800
        || frame[23] != 1            // proto = ICMP
        || frame[34] != 8            // ICMP type = EchoRequest
    {
        return None;
    }
    let dst_ip = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
    if !ips.contains(&dst_ip) {
        return None;
    }
    let ip_total = u16::from_be_bytes([frame[16], frame[17]]) as usize;
    if frame.len() < 14 + ip_total {
        return None;
    }
    let mut r = frame[..14 + ip_total].to_vec();
    // 以太 src/dst 互换
    r[0..6].copy_from_slice(&frame[6..12]);
    r[6..12].copy_from_slice(&frame[0..6]);
    // IP：src/dst 互换，ttl=64，id/flags 清零，重算头校验和
    r[26..30].copy_from_slice(&frame[30..34]);
    r[30..34].copy_from_slice(&frame[26..30]);
    r[18..20].copy_from_slice(&0u16.to_be_bytes()); // identification 清零（指纹对齐）
    r[20..22].copy_from_slice(&0u16.to_be_bytes()); // flags/frag（IP 头偏移 6..8）
    r[22] = 64; // ttl（IP 头偏移 8）
    // 校验和三步：置零 → 计算 → 回填（与同文件 icmp_echo_request helper 一致；
    // rev 复核 BLOCKER：不清旧值会把请求帧的校验和算进新和 → 应答被校验和丢包）
    r[24..26].copy_from_slice(&0u16.to_be_bytes());
    let ck = ip_checksum(&r[14..34]);
    r[24..26].copy_from_slice(&ck.to_be_bytes());
    // ICMP：type 8→0，重算校验和（ident/seq/payload 原样回显）
    r[34] = 0;
    r[36..38].copy_from_slice(&0u16.to_be_bytes());
    let ck = ip_checksum(&r[34..14 + ip_total]);
    r[36..38].copy_from_slice(&ck.to_be_bytes());
    Some(r)
}

fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 把 Port 包成 smoltcp Device（借用式）。
pub struct PortDevice<'a, P: Port> {
    pub port: &'a mut P,
    pub mtu: usize,
    /// H2：本设备地址集（ICMP echo 应答判据）。
    pub ips: &'a [Ipv4Addr],
}

impl<P: Port> Device for PortDevice<'_, P> {
    type RxToken<'x> = Rx where Self: 'x;
    type TxToken<'x> = Tx<'x, P> where Self: 'x;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let f = self.port.receive()?;
        // H2：echo 请求帧层直答（应答经 port.transmit 外发，请求不再喂 smoltcp）
        if let Some(reply) = icmp_echo_reply_frame(&f, self.ips) {
            self.port.transmit(&reply);
            return None;
        }
        Some((Rx(f), Tx { port: self.port }))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(Tx { port: self.port })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = None;
        caps
    }
}

pub struct Rx(Vec<u8>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R { f(&self.0) }
}

pub struct Tx<'a, P: Port> { port: &'a mut P }
impl<P: Port> TxToken for Tx<'_, P> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.port.transmit(&buf);
        r
    }
}

/// S436/t11：陈旧连接空闲回收阈值（ms）。业务周期 500ms/台，60s = 120 个轮询周期
/// 零收发才判死（对齐 t10 抓包：网关 OTA 硬复位无 FIN/RST，滞留连接永不自愈）。
const STALE_CONN_IDLE_MS: i64 = 60_000;

/// 单设备 TCP 栈（t13 F1：socket 池——smoltcp 单 LISTEN 只能收一条连接，
/// 双网关各一路连接需要 socket 池；Closed 后重新 LISTEN 补位）。
pub struct DeviceStack {
    pub mac: [u8; 6],
    pub ipv4: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_handles: Vec<SocketHandle>,
    accepted: bool,
    // ---- B2（fw-align/rev-t14）：response_delay / timesticky（默认 0 = 零回归）----
    /// 响应延迟（毫秒）：>0 时应答进 pending，到期才写 socket（对齐 Py server.timeout）。
    response_delay_ms: u64,
    /// 粘包合并窗口（毫秒）：>0 时窗口内就绪的应答合并进同一缓冲，到期一次发出
    /// （对齐 Py server.timesticky；优先级高于 response_delay，与 Py 相同）。
    timesticky_ms: u64,
    /// (due, 合并缓冲) 待发应答。
    pending_replies: Vec<(SmolInstant, Vec<u8>)>,
    /// H2：设备地址集（ICMP echo 直答判据；与 iface 地址集保持同步）。
    ips: Vec<Ipv4Addr>,
    /// S436/t11：每路 socket 的最近活动时刻（ms，与各自 poll 时钟同源）与上次状态。
    /// Established/SynReceived 空闲超 STALE_CONN_IDLE_MS → abort → Closed → 重挂 LISTEN。
    last_active_ms: Vec<i64>,
    last_states: Vec<TcpState>,
    /// S436/t11：陈旧连接回收累计（进 [native] 心跳 reap= 字段）。
    pub reaped_total: u64,
}

/// t14 修复：把地址前缀"放宽"到**同时包含网关**的程度。
/// 根因（smoltcp 0.12 `ipv4.rs:282-285`）：入站 ARP 应答若 `source IP` 与本接口不在同一网络，
/// 会被**直接丢弃**（日志 'arp: source IP address not in same network as us'），于是邻接永远
/// 无法解析 ⇒ SYN-ACK 永远挂 NeighborPending ⇒ 静默丢、零 RST（实测 syn_pending_drop 78%）。
/// 而设备 IP 跨 /24（`ip_of()` 每 248 台进一位）与网关很可能不同段，租约 option1 若给 /24 就踩这条。
fn prefix_covering(ip: Ipv4Addr, gw: Option<Ipv4Addr>, want: u8) -> u8 {
    match gw {
        Some(g) if g != ip => {
            let common = (u32::from(ip) ^ u32::from(g)).leading_zeros() as u8;
            want.min(common.max(1))
        }
        _ => want,
    }
}

impl DeviceStack {
    pub fn new(mac: [u8; 6], ipv4: Ipv4Addr, gateway: Option<Ipv4Addr>) -> Self {
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
        config.random_seed = 0xC0DE_9410 ^ (u64::from(mac[5]) << 40);
        let mut iface = Interface::new(config, &mut NoopDevice, SmolInstant::now());
        let pfx0 = prefix_covering(ipv4, gateway, 24);   // t14: 不许把网关挤出本接口网络
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(ipv4), pfx0));
        });
        if let Some(gw) = gateway {
            let _ = iface.routes_mut().add_default_ipv4_route(gw);
        }
        // t13：any_ip——接受 tpa=网关 IP 的 ARP 应答（网关 MAC 学习），否则 smoltcp
        // 因 target 不属于自己的 IP 而丢弃应答，邻接永远无法解析 → SYN-ACK 发不出。
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(vec![]);
        // F1: 4 路 socket = 双网关各一条连接 + 2 备用 listen 补位
        let mut tcp_handles = Vec::new();
        for _ in 0..4 {
            let mut sock = TcpSocket::new(
                SocketBuffer::new(vec![0; 4096]),
                SocketBuffer::new(vec![0; 4096]),
            );
            // t13 关键修复：构造即 LISTEN。若懒监听（首轮 poll 后才 arm），网关的第一个
            // SYN 会命中 Closed socket 被 RST，网关随即放弃重试 → 永远无 Modbus 连接。
            let _ = sock.listen(modbus::TCP_PORT);
            tcp_handles.push(sockets.add(sock));
        }
        Self { mac, ipv4, gateway, iface, sockets, tcp_handles, accepted: false, response_delay_ms: 0, timesticky_ms: 0, pending_replies: Vec::new(), ips: vec![ipv4], last_active_ms: vec![SmolInstant::now().total_millis(); 4], last_states: vec![TcpState::Listen; 4], reaped_total: 0 }
    }

    /// 带 smoltcp 时钟的 poll（测试/诊断用：推进栈内定时器触发重传与邻接过期）。
    pub fn poll_step_at<P: Port>(
        &mut self,
        port: &mut P,
        bank: &mut dyn RegisterBank,
        unit_id: u8,
        at: SmolInstant,
    ) {
        {
            let mut dev = PortDevice { port, mtu: 1500, ips: &self.ips };
            self.iface.poll(at, &mut dev, &mut self.sockets);
            self.iface.poll(at, &mut dev, &mut self.sockets);
        }
        // S436/t11：测试/诊断路径同样回收（注意：at 测试时钟与构造期实时钟混用时
        // 差值为负 ⇒ 永不误回收，属保守方向）
        self.reap_stale(at.total_millis());
        for h in &self.tcp_handles {
            let sock = self.sockets.get_mut::<TcpSocket>(*h);
            match sock.state() {
                TcpState::Closed => { let _ = sock.listen(modbus::TCP_PORT); }
                // B2：poll_step_at 也要冲刷到期的延迟应答（带时钟推进的诊断/测试路径）
                TcpState::Established => {
                    let pending = &mut self.pending_replies;
                    Self::flush_replies(sock, pending);
                }
                _ => {}
            }
        }
    }

    /// S436/t11：陈旧连接回收——网关硬复位（OTA/掉电）无 FIN/RST，旧连接永久滞留
    /// Established；网关重拨同元组 SYN 被 smoltcp catch-all 静默吞，4 路全滞留时
    /// iface 级回 seq=0 RST ⇒ 逐波耗尽 listener，PDU 渐衰至 0（t10 抓包实证）。
    /// 空闲超阈值 → abort()（顺带回 RST 给对端）→ Closed → 既有 poll_step 重挂 LISTEN。
    /// 活动判据：状态迁移（新建连/关闭）或 Established 分支有收字节。
    /// S437/t12：CloseWait（对端已 FIN/RST、本端滞留不收）**即刻**回收，不等空闲阈值——
    /// S436 实测：CloseWait 不在回收集且服务循环无臂（落 _=>{}）→ 永久占池 → 4 路耗尽
    /// → SYN-ACK 归零（假说 a 坐实）；abort 的 RST 对已关对端无害。
    fn reap_stale(&mut self, now_ms: i64) {
        for (hi, h) in self.tcp_handles.iter().enumerate() {
            let sock = self.sockets.get_mut::<TcpSocket>(*h);
            let st = sock.state();
            if st != self.last_states[hi] {
                self.last_states[hi] = st;
                self.last_active_ms[hi] = now_ms; // 状态迁移即活动
            }
            // S437/t12：CloseWait 即刻回收；Established/SynReceived 走 60s 空闲阈值
            let (reap, reason) = if matches!(st, TcpState::CloseWait) {
                (true, "closewait")
            } else if matches!(st, TcpState::Established | TcpState::SynReceived)
                && now_ms - self.last_active_ms[hi] > STALE_CONN_IDLE_MS
            {
                (true, "idle")
            } else {
                (false, "")
            };
            if reap {
                sock.abort();
                self.last_states[hi] = TcpState::Closed;
                self.last_active_ms[hi] = now_ms;
                self.reaped_total += 1;
                static REAP_N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let n = REAP_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                if n <= 20 || n % 100 == 0 {
                    eprintln!("[conn-reap] mac={:02x?} sock#{} reason={} 回收（累计 {}）", self.mac, hi, reason, n);
                }
            }
        }
    }

    /// 一轮 poll：收包入栈、驱动 TCP 服务（LISTEN 建连、Established 收帧→
    /// Modbus 处理→回帧）。MBAP 长度字段切分粘包。其他帧由 engine 侧分派。
    pub fn poll_step<P: Port>(
        &mut self,
        port: &mut P,
        bank: &mut dyn RegisterBank,
        unit_id: u8,
    ) {
        {
            let mut dev = PortDevice { port, mtu: 1500, ips: &self.ips };
            // smoltcp 0.12 对 SYN 的 SYN-ACK 响应在邻接未解析时会挂起到下一拍
            // （NeighborPending），第二次 poll 让 ARP 请求/应答出栈。每次 poll 只处理
            // 一个入帧，两拍保底。
            // t13：双拍 poll（第二拍让邻接 ARP 出栈；不推时钟——时钟推进由 poll_step_at 测试路径负责）
            self.iface.poll(SmolInstant::now(), &mut dev, &mut self.sockets);
            self.iface.poll(SmolInstant::now(), &mut dev, &mut self.sockets);
        }
        // S436/t11：先回收陈旧连接（网关硬复位滞留无 FIN/RST），再驱动服务循环
        let now_ms = SmolInstant::now().total_millis();
        self.reap_stale(now_ms);
        for (hi, h) in self.tcp_handles.iter().enumerate() {
            let sock = self.sockets.get_mut::<TcpSocket>(*h);
            match sock.state() {
                TcpState::Closed => {
                    let _ = sock.listen(modbus::TCP_PORT);
                }
                TcpState::Established => {
                    self.accepted = true;
                    // B3：分帧层校验——proto_id≠0 与 length<2 的帧按 Py 语义静默丢弃；
                    // 长度字段用 checked 减法，杜绝 0/1 下溢回绕成 65535 的巨型读取。
                    let mut replies: Vec<Vec<u8>> = Vec::new();
                    let mut consumed = 0usize;   // S436/t11：本轮收字节数（活动判据）
                    let _ = sock.recv(|data| {
                        if data.is_empty() { return (0, ()); }
                        let mut off = 0usize;
                        while data.len() - off >= modbus::MBAP_HEADER_LEN {
                            // B3：length = unit(1)+PDU，必须 ≥2；proto_id 必须 =0。
                            // 坏帧静默跳过（best-effort 剥除）后继续扫描后续帧，
                            // 不丢同一分段里跟在坏帧后面的好帧。
                            let mbap_len = u16::from_be_bytes([data[off + 4], data[off + 5]]) as usize;
                            let proto_id = u16::from_be_bytes([data[off + 2], data[off + 3]]);
                            if mbap_len < 2 {
                                // 长度字段不可信：按最小坏帧（MBAP 7 + 1B）剥除后继续扫描；
                                // 尾部不足 8B 视为截断 → break（留待后续 recv 拼帧）。
                                // 注：坏 length 帧本身就是流失步源，8B 启发式 + 好帧独立
                                // 分段到达时可完全恢复对齐（测试 b3 覆盖）。
                                if data.len() - off >= modbus::MBAP_HEADER_LEN + 1 {
                                    off += modbus::MBAP_HEADER_LEN + 1;
                                    continue;
                                }
                                break;
                            }
                            let frame_len = modbus::MBAP_HEADER_LEN + (mbap_len - 1);
                            if data.len() - off < frame_len { break; }
                            if proto_id != 0 {
                                off += frame_len;
                                continue;
                            }
                            if let Some(resp) =
                                modbus::handle_frame(&data[off..off + frame_len], unit_id, bank)
                            {
                                replies.push(resp);
                            }
                            off += frame_len;
                        }
                        consumed = off;   // S436/t11
                        (off, ())
                    });
                    // S437/t12：活动判据收紧为纯"收到字节"——应答产出必然由收请求触发
                    // （replies 非空 ⟹ 本轮 consumed>0），OR 项语义多余；收字节是活连接最硬证据，
                    // 杜绝半双工场景下把纯发送活动误判为"活"而永不回收的理论空间。
                    if consumed > 0 {
                        self.last_active_ms[hi] = now_ms;
                    }
                    // B2：按 delay/sticky 配置投递（默认 0 = 同步直发，与旧路径等价）
                    let cfg = (self.response_delay_ms, self.timesticky_ms);
                    let pending = &mut self.pending_replies;
                    Self::flush_replies(sock, pending);
                    for r in replies {
                        Self::queue_reply(sock, cfg, pending, r);
                    }
                }
                _ => {}
            }
        }
    }

    /// t13 诊断：全部 socket 状态。
    pub fn socket_state(&mut self) -> String {
        let mut parts = Vec::new();
        for h in &self.tcp_handles {
            parts.push(format!("{:?}", self.sockets.get_mut::<TcpSocket>(*h).state()));
        }
        parts.join(",")
    }

    /// t13 诊断：iface 当前地址集。
    pub fn iface_addrs(&mut self) -> Vec<String> {
        let mut v = Vec::new();
        self.iface.update_ip_addrs(|a| {
            for c in a.iter() { v.push(format!("{}", c.address())); }
        });
        v
    }

    /// S439/t23：iface 当前 IPv4 地址集（类型化；容量兜底用，iface_addrs 是 String 诊断版）。
    pub fn iface_ipv4_addrs(&mut self) -> Vec<Ipv4Addr> {
        let mut v = Vec::new();
        self.iface.update_ip_addrs(|a| {
            for c in a.iter() {
                if let IpAddress::Ipv4(ip) = c.address() { v.push(ip); }
            }
        });
        v
    }

    /// S439/t23：某 IP 是否已在 iface 地址集（容量兜底重试判据）。
    pub fn has_ipv4(&mut self, ip: Ipv4Addr) -> bool {
        let mut has = false;
        self.iface.update_ip_addrs(|a| {
            has = a.iter().any(|c| c.address() == IpAddress::Ipv4(ip));
        });
        has
    }

    /// 冗余双链接：同一设备持两网关各分配的 IP（都监听 :502）。
    pub fn add_ipv4(&mut self, ip: Ipv4Addr) {
        self.add_ipv4_cidr(ip, 24);
    }

    /// S441/t25：带前缀 add——iface 地址前缀由租约 option1 子网掩码驱动。
    /// 硬编码 /24 在池跨段（10.10.10.x ↔ 10.10.11.x）时把网关挤出设备子网：
    /// SYN-ACK 走默认路由到错误下一跳 NeighborPending 永久挂起（静默吞、零 RST）。
    pub fn add_ipv4_cidr(&mut self, ip: Ipv4Addr, mut prefix: u8) {
        prefix = prefix_covering(ip, self.gateway, prefix);   // t14
        // H2：同步直答判据地址集
        if !self.ips.contains(&ip) {
            self.ips.push(ip);
        }
        let mut err: Option<&'static str> = None;
        self.iface.update_ip_addrs(|a| {
            if a.iter().any(|c| c.address() == IpAddress::Ipv4(ip)) {
                return;
            }
            if a.push(IpCidr::new(IpAddress::Ipv4(ip), prefix)).is_err() {
                err = Some("addr storage full");
            }
        });
        if let Some(e) = err {
            eprintln!("[device_stack] add_ipv4 {ip}/{prefix} failed: {e}");
        }
    }

    /// t13 R7：移除单个 IPv4 地址（NAK 吊销租约后清理 stale IP，防 ARP 代答已弃 IP）。
    pub fn remove_ipv4(&mut self, ip: Ipv4Addr) {
        // H2：同步直答判据地址集
        self.ips.retain(|x| *x != ip);
        self.iface.update_ip_addrs(|a| {
            if let Some(pos) = a.iter().position(|c| c.address() == IpAddress::Ipv4(ip)) {
                let _ = a.remove(pos);
            }
        });
    }

    /// 实网：网关 OFFER 的 IP 可能与预配置不同（t7 历史：网关是 DHCP 服务器，
    /// 池内先到先得 ⇒ 必须以实际租约为准）。
    /// F2（rev-t14）：此前实现把 iface 里**所有**地址（含 dual-lease 已受理的
    /// 其他池 IP）整批替换且无调用点（死代码）。现语义 = 只把**预配置幻影 IP**
    /// （构造时的 self.ipv4）替换为租约 IP；其余已受理地址原样保留；
    /// 若幻影已被替换过则幂等追加（地址集去重由 caller 的 ips 保证）。
    /// 配套（core_asm 调用点，归 spike-dev 分区）：Bound 首次受理时调用
    /// `set_ipv4(l.ip)` 替换幻影，并同步 `ArpResponder::remove_ip(mac, 幻影)`
    /// （arp.rs 需按 (mac, ip) 移除的增补方案已报 captain）。
    pub fn set_ipv4(&mut self, ip: Ipv4Addr) {
        self.set_ipv4_cidr(ip, 24);
    }

    /// S441/t25：带前缀 set（幻影替换语义同 set_ipv4，前缀由租约 option1 驱动）。
    pub fn set_ipv4_cidr(&mut self, ip: Ipv4Addr, mut prefix: u8) {
        prefix = prefix_covering(ip, self.gateway, prefix);   // t14
        if ip == self.ipv4 { return; }
        let old = self.ipv4;
        self.ipv4 = ip;
        // H2：同步直答判据地址集（幻影 → 新 IP）
        for x in self.ips.iter_mut() {
            if *x == old {
                *x = ip;
            }
        }
        self.iface.update_ip_addrs(|a| {
            let mut replaced = false;
            for cidr in a.iter_mut() {
                if cidr.address() == IpAddress::Ipv4(old) {
                    *cidr = IpCidr::new(IpAddress::Ipv4(ip), prefix);
                    replaced = true;
                    break;
                }
            }
            if !replaced {
                let _ = a.push(IpCidr::new(IpAddress::Ipv4(ip), prefix));
            }
        });
    }

    /// 以 DHCP server-id 为默认网关（网关即 DHCP 服务器）。
    /// F3（rev-t14）：跨池场景下第二个网关**不再抢占**默认路由——
    /// 默认路由只在首个网关出现时设置；跨池回程由
    /// `add_ipv4_with_gateway` 的按-IP-归属 /24 路由负责（最长前缀匹配）。
    pub fn set_gateway(&mut self, gw: Ipv4Addr) {
        if self.gateway.is_none() {
            self.gateway = Some(gw);
            let _ = self.iface.routes_mut().add_default_ipv4_route(gw);
            self.widen_addrs_for_gateway();   // t14
        }
    }

    /// t14：网关确定后，把已有地址的前缀放宽到"包含该网关"，避免 ARP 应答被 smoltcp 丢弃。
    fn widen_addrs_for_gateway(&mut self) {
        let Some(gw) = self.gateway else { return };
        let gwu = u32::from(gw);
        self.iface.update_ip_addrs(|a| {
            for cidr in a.iter_mut() {
                if let IpCidr::Ipv4(v4) = *cidr {
                    let ip = v4.address();
                    if ip != gw && (u32::from(ip) ^ gwu).leading_zeros() as u8 > v4.prefix_len() {
                        *cidr = IpCidr::new(IpAddress::Ipv4(ip), (u32::from(ip) ^ gwu).leading_zeros().max(1) as u8);
                    }
                }
            }
        });
    }

    /// F3（rev-t14）：受理跨池租约时按“IP 归属”加路由——该租约的 /24 经由
    /// 分配它的网关（server-id）。双池双网关下各池回程走各自网关，互不干扰。
    /// 同池租约用 `add_ipv4` 即可（默认路由已覆盖）。
    pub fn add_ipv4_with_gateway(&mut self, ip: Ipv4Addr, gw: Ipv4Addr) {
        self.add_ipv4(ip);
        use smoltcp::iface::Route;
        self.iface.routes_mut().update(|v| {
            let cidr = IpCidr::new(IpAddress::Ipv4(ip), 24);
            if !v.iter().any(|r| r.cidr == cidr) {
                let _ = v.push(Route {
                    cidr,
                    via_router: IpAddress::Ipv4(gw),
                    preferred_until: None,
                    expires_at: None,
                });
            }
        });
        // 若尚无默认路由（构造时未给网关），该网关兼任默认
        if self.gateway.is_none() {
            self.gateway = Some(gw);
            let _ = self.iface.routes_mut().add_default_ipv4_route(gw);
        }
    }

    /// t13 诊断：当前默认网关（F3 回归判读用）。
    pub fn gateway(&self) -> Option<Ipv4Addr> {
        self.gateway
    }

    /// B2：设置响应延迟（毫秒，默认 0 = 同步直发，零回归）。
    pub fn set_response_delay_ms(&mut self, ms: u64) { self.response_delay_ms = ms; }

    /// B2：设置粘包合并窗口（毫秒，默认 0 = 关）。与 Py 一致：sticky 优先于 delay。
    pub fn set_timesticky_ms(&mut self, ms: u64) { self.timesticky_ms = ms; }

    /// B2：按 delay/sticky 配置投递一条应答（不经调度时直接写 socket）。
    fn queue_reply(sock: &mut TcpSocket, cfg: (u64, u64), pending: &mut Vec<(SmolInstant, Vec<u8>)>, reply: Vec<u8>) {
        let (delay_ms, sticky_ms) = cfg;
        if delay_ms == 0 && sticky_ms == 0 {
            let _ = sock.send_slice(&reply);
            return;
        }
        let now = SmolInstant::now();
        if sticky_ms > 0 {
            // 合并窗口：窗口内再就绪的应答追加进同一缓冲，到期一次性发出
            if let Some(last) = pending.last_mut() {
                if last.0 > now {
                    last.1.extend_from_slice(&reply);
                    last.0 = last.0.max(now + smoltcp::time::Duration::from_millis(sticky_ms));
                    return;
                }
            }
            pending.push((now + smoltcp::time::Duration::from_millis(sticky_ms), reply));
        } else {
            pending.push((now + smoltcp::time::Duration::from_millis(delay_ms), reply));
        }
    }

    /// B2：把到期的 pending 应答写 socket。
    fn flush_replies(sock: &mut TcpSocket, pending: &mut Vec<(SmolInstant, Vec<u8>)>) {
        if pending.is_empty() {
            return;
        }
        let now = SmolInstant::now();
        let mut i = 0;
        while i < pending.len() {
            if pending[i].0 <= now {
                let (_, buf) = pending.swap_remove(i);
                let _ = sock.send_slice(&buf);
            } else {
                i += 1;
            }
        }
    }

    pub fn is_accepted(&self) -> bool { self.accepted }

    pub fn is_established(&self) -> bool {
        self.tcp_handles.iter().any(|h| matches!(self.sockets.get::<TcpSocket>(*h).state(), TcpState::Established))
    }
}

/// 构造期空设备（示例/测试也用）。
pub struct NoopDevice;
impl Device for NoopDevice {
    type RxToken<'a> = Rx where Self: 'a;
    type TxToken<'a> = Tx<'a, NullPort> where Self: 'a;
    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> { None }
    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> { None }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1500;
        caps.max_burst_size = None;
        caps
    }
}
pub struct NullPort;
impl Port for NullPort {
    fn receive(&mut self) -> Option<Vec<u8>> { None }
    fn transmit(&mut self, _frame: &[u8]) {}
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::memory::DeviceMemory;
    use crate::stack::port::PipePort;

    #[test]
    fn set_ipv4_replaces_only_phantom_keeps_leases() {
        // F2：set_ipv4 只替换预配置幻影 IP，dual-lease 受理的地址必须保留
        let phantom = Ipv4Addr::new(192, 168, 102, 80);
        let lease_a = Ipv4Addr::new(10, 10, 10, 230);
        let lease_b = Ipv4Addr::new(10, 10, 20, 230);
        let mut ds = DeviceStack::new([2, 0, 0x9a, 0x41, 0, 0xe3], phantom, None);
        ds.add_ipv4(lease_a);
        ds.add_ipv4(lease_b);
        ds.set_ipv4(Ipv4Addr::new(10, 10, 30, 230)); // 幻影 → 新租约
        let addrs = ds.iface_addrs();
        assert!(!addrs.contains(&"192.168.102.80".to_string()), "phantom replaced: {addrs:?}");
        assert!(addrs.contains(&"10.10.30.230".to_string()), "new ip present: {addrs:?}");
        assert!(addrs.contains(&"10.10.10.230".to_string()), "lease kept: {addrs:?}");
        assert!(addrs.contains(&"10.10.20.230".to_string()), "second lease kept: {addrs:?}");
        assert_eq!(addrs.len(), 3);
    }

    #[test]
    fn set_gateway_first_wins_and_pool_route_helper_compiles() {
        // F3：跨池双网关——默认路由首个网关不被抢占
        let gw_a = Ipv4Addr::new(10, 10, 10, 2);
        let gw_b = Ipv4Addr::new(10, 10, 20, 2);
        let mut ds = DeviceStack::new([2, 0, 0x9a, 0x41, 0, 0xe4], Ipv4Addr::new(10, 10, 10, 230), Some(gw_a));
        ds.set_gateway(gw_b);
        assert_eq!(ds.gateway(), Some(gw_a));
        // 按 IP 归属加 /24 路由（编译与幂等即可；行为由 smoltcp 最长前缀保证）
        ds.add_ipv4_with_gateway(Ipv4Addr::new(10, 10, 20, 230), gw_b);
        ds.add_ipv4_with_gateway(Ipv4Addr::new(10, 10, 20, 230), gw_b); // 去重幂等
        assert_eq!(ds.gateway(), Some(gw_a));
    }

    #[test]
    fn add_ipv4_after_cfg_ip_makes_both_answerable() {
        let cfg_ip = Ipv4Addr::new(192, 168, 102, 80);
        let lease = Ipv4Addr::new(10, 10, 10, 230);
        let mut ds = DeviceStack::new([2, 0, 0x9a, 0x41, 0, 0xe2], cfg_ip, None);
        ds.add_ipv4(lease);
        let addrs = ds.iface_addrs();
        assert!(addrs.contains(&"192.168.102.80".to_string()), "cfg ip kept: {addrs:?}");
        assert!(addrs.contains(&"10.10.10.230".to_string()), "lease added: {addrs:?}");
    }


    #[test]
    fn live_syn_frame_from_capture_gets_synack() {
        // t13：v17 实网抓包中的真实 SYN 帧（网关 10.10.10.2 → 设备 10.10.10.122）
        let hex = "02009a410076020c8c0112ac08004500002c22dd0000ff06705f0a0a0a020a0a0a7ac5aa01f60002b8d800000000600272107d190000020405a60000";
        let frame: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i+2], 16).unwrap()).collect();
        let dev_mac = [0x02, 0x00, 0x9a, 0x41, 0x00, 0x76];
        let mut ds = DeviceStack::new(dev_mac, Ipv4Addr::new(192, 168, 101, 220), None);
        ds.add_ipv4(Ipv4Addr::new(10, 10, 10, 122));
        let gw_ip = Ipv4Addr::new(10, 10, 10, 2);
        let gw_mac = [0x02, 0x0c, 0x8c, 0x01, 0x12, 0xac];
        let mut port = crate::runtime::core_asm::OneShotPort::new(vec![frame.clone()]);
        let mut mem = DeviceMemory::new(16);
        let mut vclock = SmolInstant::now();
        let init = env_logger::try_init();
        log::set_max_level(log::LevelFilter::Trace);
        eprintln!("[repro] logger init: {:?} max=trace", init.is_ok());
        log::debug!("[repro] logger works");
        // 逐层 smoltcp 解析诊断：定位帧在哪一层被拒
        {
            use smoltcp::wire::{EthernetFrame, Ipv4Packet, TcpPacket};
            let ef = EthernetFrame::new_checked(&frame).map_err(|e| format!("eth: {e:?}")).unwrap();
            eprintln!("[repro] eth ok dst={:?} src={:?} et={:?} payload_len={}", ef.dst_addr(), ef.src_addr(), ef.ethertype(), ef.payload().len());
            let ip = Ipv4Packet::new_checked(ef.payload()).map_err(|e| format!("ip: {e:?}")).unwrap();
            eprintln!("[repro] ip ok src={:?} dst={:?} len={}", ip.src_addr(), ip.dst_addr(), ip.total_len());
            let tcp = TcpPacket::new_checked(ip.payload()).map_err(|e| format!("tcp: {e:?}")).unwrap();
            eprintln!("[repro] tcp ok sport={:?} dport={:?} seq={}", tcp.src_port(), tcp.dst_port(), tcp.seq_number());
        }
        vclock = vclock + smoltcp::time::Duration::from_millis(1100);
        ds.poll_step_at(&mut port, &mut mem, 1, vclock);
        // 栈先 ARP 问 10.10.10.2 → 注入 ARP 应答 → 再 poll 出 SYN-ACK
        let mut rounds = 0;
        loop {
            rounds += 1;
            let mut reinject = Vec::new();
            for f in port.outbox.drain(..) {
                if f.len() >= 42 && u16::from_be_bytes([f[12], f[13]]) == crate::net::arp::ETH_P_ARP && f[21] == 1 {
                    let target_ip = std::net::Ipv4Addr::new(f[38], f[39], f[40], f[41]);
                    assert_eq!(target_ip, gw_ip, "栈应问网关");
                    reinject.push(crate::net::arp::build_reply(gw_mac, target_ip, dev_mac, gw_ip));
                }
            }
            if reinject.is_empty() { break; }
            for r in reinject { port.push_inbox(r); }
            vclock = vclock + smoltcp::time::Duration::from_millis(1100);
            ds.poll_step_at(&mut port, &mut mem, 1, vclock);
            if rounds > 6 { break; }
        }
        // SYN-ACK 重传定时 ~1s 后随邻接就绪出栈：推进时钟多拍几轮
        for k in 1..=6 {
            vclock = vclock + smoltcp::time::Duration::from_millis(1100);
            ds.poll_step_at(&mut port, &mut mem, 1, vclock);
        }
        let synack = port.outbox.iter().any(|f| {
            f.len() >= 48 && u16::from_be_bytes([f[12], f[13]]) == 0x0800
                && (f[47] & 0x12) == 0x12 // eth14 + ip20 + tcp13 = 47：SYN|ACK 标志位
        });
        for (i, fr) in port.outbox.iter().enumerate() {
            eprintln!("[repro-out {i}] len={} et={:02x}{:02x} proto={:02x} tcpflags={:02x} srcip={:02x}{:02x}{:02x}{:02x} dstip={:02x}{:02x}{:02x}{:02x}",
                fr.len(), fr[12], fr[13], fr.get(23).copied().unwrap_or(0), fr.get(47).copied().unwrap_or(0),
                fr[26], fr[27], fr[28], fr[29], fr[30], fr[31], fr[32], fr[33]);
        }
        assert!(synack, "real gw SYN should get SYN-ACK, outbox={:?}", port.outbox.len());
    }

    #[test]
    fn end_to_end_arp_tcp_modbus_fc3_fc6_fc16_over_pipe() {
        let dev_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let gw_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let dev_ip = Ipv4Addr::new(192, 168, 101, 200);
        let gw_ip = Ipv4Addr::new(192, 168, 101, 1);

        let (mut dev_port, mut gw_port) = PipePort::pair();
        let mut ds = DeviceStack::new(dev_mac, dev_ip, Some(gw_ip));
        let mut gw = GatewaySide::new(gw_mac, gw_ip, dev_ip);
        let mut mem = DeviceMemory::new(100);
        mem.write_single(0, 0x1234).unwrap();
        mem.write_single(1, 0x5678).unwrap();

        // 1) ARP 代答
        gw_port.transmit(&crate::net::arp::build_request(gw_mac, gw_ip, dev_ip));
        let mut got_arp = false;
        for _ in 0..40 {
            ds.poll_step(&mut dev_port, &mut mem, 1);
            std::thread::sleep(std::time::Duration::from_millis(2));
            while let Some(f) = gw_port.receive() {
                if f.len() >= 42 && u16::from_be_bytes([f[12], f[13]]) == crate::net::arp::ETH_P_ARP && f[21] == 2 {
                    assert_eq!(&f[6..12], &dev_mac);
                    got_arp = true;
                }
            }
            if got_arp { break; }
        }
        assert!(got_arp, "device must answer ARP for its virtual IP");

        // 2) TCP 握手
        gw.connect(dev_ip, modbus::TCP_PORT);
        let mut established = false;
        for _ in 0..100 {
            ds.poll_step(&mut dev_port, &mut mem, 1);
            std::thread::sleep(std::time::Duration::from_millis(2));
            gw.step(&mut gw_port);
            if gw.sockets.get::<TcpSocket>(gw.tcp).state() == TcpState::Established {
                established = true;
                break;
            }
        }
        assert!(established, "TCP handshake must complete over pipe");

        // 3) FC6 写 10=0xABCD
        let mut fc6 = vec![0, 1, 0, 0, 0, 6, 1, 6];
        fc6.extend_from_slice(&10u16.to_be_bytes());
        fc6.extend_from_slice(&0xABCDu16.to_be_bytes());
        gw.send(&mut gw_port, &fc6);
        // 4) FC3 读 10..1（tid=0x77）
        let mut fc3 = vec![0, 0, 0, 0, 0, 6, 1, 3];
        fc3[0..2].copy_from_slice(&0x77u16.to_be_bytes());
        fc3.extend_from_slice(&10u16.to_be_bytes());
        fc3.extend_from_slice(&1u16.to_be_bytes());
        gw.send(&mut gw_port, &fc3);
        // 5) FC16 写 20..2 = [1,2]（tid=0x88）
        let mut fc16 = vec![0, 0, 0, 0, 0, 6, 1, 16];
        fc16[0..2].copy_from_slice(&0x88u16.to_be_bytes());
        fc16[4..6].copy_from_slice(&11u16.to_be_bytes());
        fc16.extend_from_slice(&20u16.to_be_bytes());
        fc16.extend_from_slice(&2u16.to_be_bytes());
        fc16.push(4);
        fc16.extend_from_slice(&1u16.to_be_bytes());
        fc16.extend_from_slice(&2u16.to_be_bytes());
        gw.send(&mut gw_port, &fc16);

        let mut replies: Vec<u8> = Vec::new();
        for _ in 0..300 {
            ds.poll_step(&mut dev_port, &mut mem, 1);
            std::thread::sleep(std::time::Duration::from_millis(2));
            if let Some(r) = gw.step(&mut gw_port) {
                replies.extend(r);
            }
            if replies.windows(2).any(|w| w == 0x88u16.to_be_bytes()) { break; }
        }
        assert!(replies.len() > 12, "modbus replies missing: {:?}", replies);

        // FC6 echo
        assert_eq!(&replies[0..2], &1u16.to_be_bytes());
        assert_eq!(replies[7], 6);
        assert_eq!(mem.read_range(10, 1).unwrap(), vec![0xABCD]);
        // FC3 应答（tid=0x77, fc=3, 值 0xABCD）
        let p3 = replies.windows(2).position(|w| w == 0x77u16.to_be_bytes()).expect("fc3 reply");
        assert_eq!(replies[p3 + 7], 3);
        assert_eq!(&replies[p3 + 9..p3 + 11], &0xABCDu16.to_be_bytes());
        // FC16 应答
        let p16 = replies.windows(2).position(|w| w == 0x88u16.to_be_bytes()).expect("fc16 reply");
        assert_eq!(replies[p16 + 7], 16);
        assert_eq!(mem.read_range(20, 2).unwrap(), vec![1, 2]);
    }

    #[test]
    fn b3_bad_proto_id_and_short_length_silently_skipped_good_frame_still_works() {
        let dev_mac = [0x02, 0, 0, 0, 0, 0x11];
        let gw_mac = [0x02, 0, 0, 0, 0, 0x12];
        let dev_ip = Ipv4Addr::new(192, 168, 101, 201);
        let gw_ip = Ipv4Addr::new(192, 168, 101, 1);
        let (mut dev_port, mut gw_port) = PipePort::pair();
        let mut ds = DeviceStack::new(dev_mac, dev_ip, Some(gw_ip));
        let mut gw = GatewaySide::new(gw_mac, gw_ip, dev_ip);
        let mut mem = DeviceMemory::new(100);
        mem.write_single(0, 0x55AA).unwrap();
        // 建连（与 e2e 相同路径）
        gw.connect(dev_ip, modbus::TCP_PORT);
        let mut established = false;
        for _ in 0..100 {
            ds.poll_step(&mut dev_port, &mut mem, 1);
            std::thread::sleep(std::time::Duration::from_millis(2));
            gw.step(&mut gw_port);
            if gw.sockets.get::<TcpSocket>(gw.tcp).state() == TcpState::Established { established = true; break; }
        }
        assert!(established);
        // 发两帧坏帧（proto_id!=0 / length<2），随后一帧好帧
        let mut bad1 = vec![0, 1, 0, 5, 0, 6, 1, 3]; // proto_id=5
        bad1.extend_from_slice(&0u16.to_be_bytes());
        bad1.extend_from_slice(&1u16.to_be_bytes());
        gw.send(&mut gw_port, &bad1);
        let bad2: Vec<u8> = vec![0, 2, 0, 0, 0, 1, 1, 3]; // length=1 <2
        gw.send(&mut gw_port, &bad2);
        let mut good = vec![0, 3, 0, 0, 0, 6, 1, 3];
        good.extend_from_slice(&0u16.to_be_bytes());
        good.extend_from_slice(&1u16.to_be_bytes());
        gw.send(&mut gw_port, &good);
        let mut replies = Vec::new();
        for _ in 0..50 {
            ds.poll_step(&mut dev_port, &mut mem, 1);
            std::thread::sleep(std::time::Duration::from_millis(2));
            if let Some(r) = gw.step(&mut gw_port) { replies.extend(r); }
            if replies.len() >= 13 { break; }
        }
        // 只回好帧（1 条 fc3 应答 = 7+1+1+2 = 11B… MBAP 7 + bytecount+2 = 11）
        assert!(!replies.is_empty(), "good frame must be answered");
        assert_eq!(replies[7], 3);
        // 坏帧不产生额外应答（总字节恰为一条应答）
        assert_eq!(replies.len(), 11, "exactly one reply expected, got {replies:?}");
    }

    #[test]
    fn b2_response_delay_defers_reply_until_due() {
        let dev_mac = [0x02, 0, 0, 0, 0, 0x21];
        let gw_mac = [0x02, 0, 0, 0, 0, 0x22];
        let dev_ip = Ipv4Addr::new(192, 168, 101, 202);
        let gw_ip = Ipv4Addr::new(192, 168, 101, 1);
        let (mut dev_port, mut gw_port) = PipePort::pair();
        let mut ds = DeviceStack::new(dev_mac, dev_ip, Some(gw_ip));
        ds.set_response_delay_ms(150);
        let mut gw = GatewaySide::new(gw_mac, gw_ip, dev_ip);
        let mut mem = DeviceMemory::new(100);
        mem.write_single(0, 0x0102).unwrap();
        gw.connect(dev_ip, modbus::TCP_PORT);
        let mut established = false;
        for _ in 0..100 {
            ds.poll_step(&mut dev_port, &mut mem, 1);
            std::thread::sleep(std::time::Duration::from_millis(2));
            gw.step(&mut gw_port);
            if gw.sockets.get::<TcpSocket>(gw.tcp).state() == TcpState::Established { established = true; break; }
        }
        assert!(established);
        let mut f = vec![0, 1, 0, 0, 0, 6, 1, 3];
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&1u16.to_be_bytes());
        gw.send(&mut gw_port, &f);
        // 到期前：不应答
        for _ in 0..10 {
            ds.poll_step(&mut dev_port, &mut mem, 1);
            std::thread::sleep(std::time::Duration::from_millis(5));
            assert!(gw.step(&mut gw_port).is_none(), "reply must not arrive before due");
        }
        // 到期后：应答
        let mut reply = None;
        for _ in 0..100 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            ds.poll_step(&mut dev_port, &mut mem, 1);
            if let Some(r) = gw.step(&mut gw_port) { reply = Some(r); break; }
        }
        let r = reply.expect("delayed reply must arrive");
        assert_eq!(r[7], 3);
        assert_eq!(&r[9..11], &0x0102u16.to_be_bytes());
    }

    // ---- H2（fw-align/v27）：ICMP echo 应答 ----
    fn ip_checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// 组 ICMPv4 Echo Request 以太帧（gw→dev）。
    fn icmp_echo_request(gw_mac: [u8; 6], dev_mac: [u8; 6], gw_ip: Ipv4Addr, dev_ip: Ipv4Addr, ident: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        let icmp_len = 8 + payload.len();
        let ip_total = 20 + icmp_len;
        let mut f = Vec::with_capacity(14 + ip_total);
        f.extend_from_slice(&dev_mac);
        f.extend_from_slice(&gw_mac);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        // IPv4 头（checksum 先置 0 计算后回填）
        f.push(0x45);
        f.push(0);
        f.extend_from_slice(&(ip_total as u16).to_be_bytes());
        f.extend_from_slice(&0x1234u16.to_be_bytes()); // id
        f.extend_from_slice(&0u16.to_be_bytes()); // flags/frag
        f.push(64);
        f.push(1); // proto ICMP
        let hdr_off = f.len();
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&gw_ip.octets());
        f.extend_from_slice(&dev_ip.octets());
        let ck = ip_checksum(&f[14..14 + 20]);
        f[hdr_off..hdr_off + 2].copy_from_slice(&ck.to_be_bytes());
        // ICMP echo request
        let icmp_off = f.len();
        f.push(8); // type
        f.push(0);
        f.extend_from_slice(&0u16.to_be_bytes()); // cksum
        f.extend_from_slice(&ident.to_be_bytes());
        f.extend_from_slice(&seq.to_be_bytes());
        f.extend_from_slice(payload);
        let ck = ip_checksum(&f[icmp_off..]);
        f[icmp_off + 2..icmp_off + 4].copy_from_slice(&ck.to_be_bytes());
        f
    }

    #[test]
    fn h2_icmp_echo_request_gets_echo_reply() {
        // v27 实测 ping 100% 丢（Python virtual_net.py respond_icmp 指纹，S385 探活依赖）。
        // 帧层直答（icmp_echo_reply_frame）——本测试锁定 PortDevice::receive 拦截全链路，
        // 实网 ping 判离线的回归护栏。
        let dev_mac = [0x02, 0, 0x9a, 0x41, 0, 0x31];
        let gw_mac = [0x02, 0x0c, 0x8c, 0x01, 0x12, 0xac];
        let cfg_ip = Ipv4Addr::new(192, 168, 101, 220);
        let dev_ip = Ipv4Addr::new(10, 10, 10, 131);
        let gw_ip = Ipv4Addr::new(10, 10, 10, 2);
        let mut ds = DeviceStack::new(dev_mac, cfg_ip, None);
        ds.add_ipv4(dev_ip);
        let frame = icmp_echo_request(gw_mac, dev_mac, gw_ip, dev_ip, 0xBEEF, 7, b"v27ping");
        let mut port = crate::runtime::core_asm::OneShotPort::new(vec![frame]);
        let mut mem = DeviceMemory::new(16);
        ds.poll_step(&mut port, &mut mem, 1); // 单拍即出应答（帧层直答，无邻接依赖）
        let reply = port.outbox.iter().find(|f| {
            f.len() >= 38 && u16::from_be_bytes([f[12], f[13]]) == 0x0800 && f[23] == 1 && f[34] == 0
        });
        for (i, fr) in port.outbox.iter().enumerate() {
            eprintln!("[h2dbg {i}] len={} et={:02x}{:02x} ip_proto={:?} icmp_type={:?}", fr.len(), fr[12], fr[13], fr.get(23), fr.get(34));
        }
        let f = reply.expect("ICMP echo request must be answered");
        assert_eq!(&f[0..6], &gw_mac, "reply dst = requester mac");
        assert_eq!(&f[6..12], &dev_mac);
        assert_eq!(u16::from_be_bytes([f[38], f[39]]), 0xBEEF, "ident echoed");
        assert_eq!(u16::from_be_bytes([f[40], f[41]]), 7, "seq echoed");
        assert_eq!(&f[42..49], b"v27ping");
        // 回包 src/dst IP 互换
        assert_eq!(std::net::Ipv4Addr::new(f[26], f[27], f[28], f[29]), dev_ip);
        assert_eq!(std::net::Ipv4Addr::new(f[30], f[31], f[32], f[33]), gw_ip);
        // rev 复核 BLOCKER：双校验和必须有效（校验和验证型 ping / S385 探活依赖）
        assert_eq!(ip_checksum(&f[14..34]), 0, "IP checksum must verify");
        let icmp_len = u16::from_be_bytes([f[16], f[17]]) as usize - 20;
        assert_eq!(ip_checksum(&f[34..34 + icmp_len]), 0, "ICMP checksum must verify");
        // identification 已清零（指纹对齐）
        assert_eq!(&f[18..20], &0u16.to_be_bytes(), "ip id must be zeroed");
    }

    // ---- 测试辅助：网关侧 smoltcp 客户端 ----
    struct GatewaySide {
        iface: Interface,
        sockets: SocketSet<'static>,
        tcp: SocketHandle,
    }

    impl GatewaySide {
        fn new(mac: [u8; 6], ipv4: Ipv4Addr, target: Ipv4Addr) -> Self {
            let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
            config.random_seed = 99;
            let mut iface = Interface::new(config, &mut NoopDevice, SmolInstant::now());
            iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::Ipv4(ipv4), 24));
            });
            let _ = iface.routes_mut().add_default_ipv4_route(target);
            let mut sockets = SocketSet::new(vec![]);
            let tcp = sockets.add(TcpSocket::new(
                SocketBuffer::new(vec![0; 4096]),
                SocketBuffer::new(vec![0; 4096]),
            ));
            Self { iface, sockets, tcp }
        }

        fn connect(&mut self, target: Ipv4Addr, port: u16) {
            let cx = self.iface.context();
            self.sockets.get_mut::<TcpSocket>(self.tcp)
                .connect(cx, (target, port), 51_234)
                .expect("connect");
        }

        fn step(&mut self, port: &mut PipePort) -> Option<Vec<u8>> {
            {
                let mut dev = PortDevice { port, mtu: 1500, ips: &[] };
                self.iface.poll(SmolInstant::now(), &mut dev, &mut self.sockets);
            }
            let sock = self.sockets.get_mut::<TcpSocket>(self.tcp);
            let mut out = Vec::new();
            let _ = sock.recv(|d| { out.extend_from_slice(d); (d.len(), ()) });
            if out.is_empty() { None } else { Some(out) }
        }

        fn send(&mut self, port: &mut PipePort, data: &[u8]) {
            self.sockets.get_mut::<TcpSocket>(self.tcp).send_slice(data).expect("send");
            let empty: Vec<Ipv4Addr> = Vec::new();
            let mut dev = PortDevice { port, mtu: 1500, ips: &empty };
            self.iface.poll(SmolInstant::now(), &mut dev, &mut self.sockets);
        }
    }
}