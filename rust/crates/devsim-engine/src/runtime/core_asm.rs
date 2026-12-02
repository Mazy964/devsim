//! 全链路装配核心（I/O 无关，可单测/可接实网）。
//!
//! 线程模型：引擎 tick 单线程（C1：native 下 CaptureStream 与之同线程）；
//! 出帧全部经 PrioQueue → 单发送线程（军规1/2）；HTTP（tokio current_thread，C5）
//! 只碰 EngineRegistry。模式：native（--features native）与 sim 共用本核心。

use crate::engine::registry::{DeviceConfig, EngineRegistry};
use crate::net::arp::{self, ArpResponder};
use crate::net::prio::{Priority, PrioQueue};
use crate::sim::memory::DeviceMemory;
use crate::stack::device_stack::DeviceStack;
use crate::stack::port::Port;
use proto::dhcp::{BatchProvisioner, ClientState, DhcpClient, DhcpConfig, Lease, LeaseCache, Tx};
use proto::modbus::RegisterBank;
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::Arc;

/// 单帧 Port：外部把属于某设备的帧排队进来，栈的出帧收集到 outbox。
pub struct OneShotPort {
    inbox: VecDeque<Vec<u8>>,
    pub outbox: Vec<Vec<u8>>,
}

impl OneShotPort {
    pub fn new(frames: Vec<Vec<u8>>) -> Self {
        Self { inbox: frames.into(), outbox: Vec::new() }
    }

    /// 再注入一帧（如合成的网关 ARP 应答），供下一次 poll 消费。
    pub fn push_inbox(&mut self, frame: Vec<u8>) {
        self.inbox.push_back(frame);
    }
}

impl Port for OneShotPort {
    fn receive(&mut self) -> Option<Vec<u8>> {
        self.inbox.pop_front()
    }
    fn transmit(&mut self, frame: &[u8]) {
        self.outbox.push(frame.to_vec());
    }
}

/// 一台设备的槽位。
pub struct DeviceSlot {
    pub cfg: DeviceConfig,
    pub client: DhcpClient,
    pub stack: DeviceStack,
    pub memory: crate::sim::memory::MemoryHandle,
    pub bound: bool,
    /// 实际租得 IP（冗余双链接：两网关各一份，可能不同池）
    pub actual_ip: Option<std::net::Ipv4Addr>,
    pub ips: Vec<std::net::Ipv4Addr>,
    /// S435/t9：宽限中的被摘 IP（ip, 到期 unix）——宽限内继续 ARP 代答 + TCP 应答，
    /// 到期才真正摘除；宽限内重新 Bound 同一 IP 即取消摘除。
    pub grace_ips: Vec<(std::net::Ipv4Addr, u64)>,
    /// t40/G3：冻结（收到帧不回，模拟挂死）；unfreeze 恢复
    pub frozen: bool,
    /// t40/G4：已注入 0x88B5 标记帧的次数
    pub marked: u32,
}

/// t40/G3~G6：运行中设备控制命令（RPC 入队 → tick 线程应用）。
#[derive(Debug, Clone)]
pub enum DeviceCmd {
    Freeze(u32),
    Unfreeze(u32),
    Mark(u32),
    /// 空 vec = 全部设备
    Renew(Vec<u32>),
    Add(Box<DeviceConfig>),
    Remove(u32),
    SetName(u32, String),
}

/// t40：设备运行态标志（tick 线程写、api status 读）。
#[derive(Debug, Clone, Default)]
pub struct DeviceFlags {
    pub frozen: bool,
    pub marked: u32,
    pub renew_req: u32,
}

pub type DeviceFlagsMap = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<u32, DeviceFlags>>>;

/// t40：一次 drain 的统计（RPC 轮询 / 单测口径）。
#[derive(Debug, Clone, Default)]
pub struct CmdReport {
    pub frozen: usize,
    pub unfrozen: usize,
    pub marked: usize,
    pub renewed: usize,
    pub skipped: usize,
    pub added: usize,
    pub removed: usize,
    pub renamed: usize,
}

/// S441/t25：租约子网掩码 → CIDR 前缀。CM941 dhcpd 的 OFFER/ACK 必带 option1
/// （dhcpd_add_common_options，dhcpd.c:755）；旧缓存租约无该字段，按现网 /16 兜底
/// （池 10.10.10.4~10.10.14.11 与网关 10.10.10.2/3 同段）。
fn lease_prefix(l: &proto::dhcp::Lease) -> u8 {
    l.netmask.map(|m| m.to_bits().count_ones() as u8).unwrap_or(16)
}

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub device_count: usize,
    pub rate_per_sec: f64,
    pub subnet_base: [u8; 4],
    pub unit_id_base: u8,
    pub memory_size: u16,
    pub dhcp: DhcpConfig,
    pub server_ip: Ipv4Addr,
    pub lease_secs: u32,
    /// t29/TC-035042 测试钩子：device_id（1 起）→ 指定 MAC（serve --mac-override 注入）。
    /// 空表 = 完全走派生 MAC，默认行为不变。改 MAC 后该设备按新 MAC 走全新 DHCP
    /// DORA/建连（租约缓存按 MAC 键控，旧 MAC 的缓存租约自然不复用）。
    pub mac_overrides: std::collections::HashMap<u32, [u8; 6]>,
    /// G2（t26）：外部设备表（serve --devices-file）。None = 按 device_count 合成（默认行为不变）。
    pub device_table: Option<Vec<DeviceSpec>>,
}

/// G2（t26）：逐台设备规格（--devices-file / devices.json 导入）。
/// name 仅用于 DHCP hostname（组态按名绑定）；ipv4 缺省时按 subnet_base 派生。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSpec {
    pub device_id: u32,
    pub mac: [u8; 6],
    pub ipv4: Option<Ipv4Addr>,
    pub name: Option<String>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            device_count: 50,
            rate_per_sec: 20.0,
            subnet_base: [192, 168, 101, 0],
            unit_id_base: 1,
            memory_size: 100,
            dhcp: DhcpConfig::default(),
            server_ip: Ipv4Addr::new(192, 168, 101, 1),
            lease_secs: 3600,
            mac_overrides: std::collections::HashMap::new(),
            device_table: None,
        }
    }
}

impl RuntimeConfig {
    /// 大规模：每 /24 用 2..249，第三字节按 (100+idx)/248 进位（1024 台也唯一）。
    /// 实网最终 IP 以网关 DHCP 分配为准（actual_ip），此值仅作预配置与请求提示。
    pub fn ip_of(&self, idx: usize) -> Ipv4Addr {
        let host = 100 + idx;
        let c = self.subnet_base[2].wrapping_add((host / 248) as u8);
        let d = 2 + (host % 248) as u8;
        Ipv4Addr::new(self.subnet_base[0], self.subnet_base[1], c, d)
    }
    pub fn mac_of(&self, idx: usize) -> [u8; 6] {
        // t29/TC-035042：--mac-override 指定 device_id（1 起）改 MAC，其余台仍派生。
        if let Some(m) = self.mac_overrides.get(&(idx as u32 + 1)) {
            return *m;
        }
        [0x02, 0x00, 0x9A, 0x41, (idx >> 8) as u8, (idx & 0xff) as u8]
    }

    /// G1/G2（t26）：统一设备表 —— (device_id, mac, ipv4, hostname)。
    /// device_table 有值时按文件顺序取；否则按 device_count 合成（与原行为逐字一致）。
    pub fn device_list(&self) -> Vec<(u32, [u8; 6], Ipv4Addr, String)> {
        match &self.device_table {
            Some(tbl) => tbl
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    (
                        s.device_id,
                        s.mac,
                        s.ipv4.unwrap_or_else(|| self.ip_of(i)),
                        s.name.clone().unwrap_or_else(|| format!("Device{:04}", i)),
                    )
                })
                .collect(),
            None => (0..self.device_count)
                .map(|i| (i as u32 + 1, self.mac_of(i), self.ip_of(i), format!("Device{:04}", i)))
                .collect(),
        }
    }
}

/// S435/t9：租约被摘后的应答宽限（秒）。覆盖 DORA 指数退避早期（1s~300s 的前几级），
/// 避免网关角色翻转/OTA 复位导致 DHCP 服务端丢表时整批设备分钟级静默。
const LEASE_IP_GRACE_SECS: u64 = 120;

pub struct AssemblyStats {
    pub bound: usize,
    pub provisioning: usize,
    pub queued_frames: usize,
    pub arp_replies: usize,
    /// S435/t9：ips 为空的设备数（租约丢失未恢复的可观测口径）
    pub noip: usize,
    /// S435/t9：宽限名单内 IP 总数（摘除被宽限延迟中的条目）
    pub grace: usize,
    /// S436/t11：陈旧连接回收累计（全部设备 reaped_total 求和）
    pub reap: usize,
    /// S439/t23：新租约 IP 顶替旧 iface 地址的累计次数
    pub rebind: usize,
}

/// 全链路装配：50 台 DhcpClient + BatchProvisioner + ArpResponder + DeviceStack + PrioQueue。
pub struct EngineAssembly {
    pub cfg: RuntimeConfig,
    pub registry: Arc<EngineRegistry>,
    pub slots: Vec<DeviceSlot>,
    pub provisioner: BatchProvisioner,
    pub arp: ArpResponder,
    pub queue: Arc<PrioQueue>,
    /// t40：RPC 控制命令队列（main 注入；None = 未启用）
    pub cmd_q: Option<std::sync::Arc<std::sync::Mutex<Vec<DeviceCmd>>>>,
    /// t40：设备运行态标志（api status 可观测 frozen/marked）
    pub dev_flags: Option<DeviceFlagsMap>,
    pub lease_cache: LeaseCache,
    /// F4：节流落盘的上次写入时刻
    last_persist_instant: std::cell::Cell<Option<std::time::Instant>>,
    started_ms: u64,
    /// 网关（含各通信核）IP→MAC 学习表：CM941 网关不回 ARP，SYN 直接发
    /// chaddr MAC；设备侧出帧的以太 dst 必须靠本表回填（否则栈卡在 ARP）。
    gw_macs: std::collections::HashMap<std::net::Ipv4Addr, [u8; 6]>,
    dbg_count: std::cell::Cell<u32>,
    /// S439/t23：池翻段时新租约 IP 顶替旧 iface 地址的次数（进 [native] 心跳 rebind= 字段）
    lease_rebind_total: u64,
    /// S492/P1-a：ALL READY 汇总行只打一次；first_tick_ms 用于 elapsed 计算。
    all_ready_printed: bool,
    first_tick_ms: u64,
}

impl EngineAssembly {
    pub fn new(
        cfg: RuntimeConfig,
        registry: Arc<EngineRegistry>,
        started_ms: u64,
        now_unix: u64,
        now_nanos: u128,
    ) -> Self {
        // B3：租约持久化（rust_leases.json）——重启后 INIT-REBOOT 用同一 IP 起步，
        // 网关设备表（跨网关重启持久）与设备租约保持一致，否则网关探活永远 offline。
        let lease_cache = match std::fs::read_to_string("runstate/rust_leases.json") {
            Ok(s) => proto::dhcp::LeaseCache::from_json(&s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => proto::dhcp::LeaseCache::default(),
            Err(e) => {
                // F4：损坏/读失败必须显式报错，不得静默当空表（会清掉网关已认可的 IP）
                eprintln!("[dhcpd-persist] ERROR reading rust_leases.json: {e} —— 按空表继续，但旧租约未恢复");
                proto::dhcp::LeaseCache::default()
            }
        };
        // G2（t26）：设备表统一由 cfg.device_list() 提供（合成 或 --devices-file 导入）。
        let dev_list = cfg.device_list();
        let mut slots = Vec::with_capacity(dev_list.len());
        let mut arp = ArpResponder::new();
        for (i, (dev_id, dev_mac, dev_ip, dev_name)) in dev_list.into_iter().enumerate() {
            let dc = DeviceConfig {
                device_id: dev_id,
                mac: dev_mac,
                ipv4: dev_ip,
                unit_id: cfg.unit_id_base + i as u8,
                memory_size: cfg.memory_size,
            };
            registry.add_device(dc.clone());
            let cached = lease_cache.get(&dc.mac).filter(|l| l.reboot_possible(now_unix)).cloned();
            // t21：命名基数对齐组态（Device0000 起，权威参照 _append_plan_s66.py:60——
            // 必须与组态同名否则网关槽位不绑定）；device_id 从 1 起，hostname 用 0 起 idx。
            let hostname = dev_name;
            let client = DhcpClient::with_hostname(dc.mac, cfg.dhcp.clone(), cached, now_unix, now_nanos + i as u128, hostname);
            let stack = DeviceStack::new(dc.mac, dc.ipv4, Some(cfg.server_ip));
            arp.add_device(dc.mac, dc.ipv4);
            slots.push(DeviceSlot {
                cfg: dc,
                client,
                stack,
                memory: DeviceMemory::shared(cfg.memory_size),
                bound: false,
                actual_ip: None,
                ips: Vec::new(),
                grace_ips: Vec::new(),
                frozen: false,
                marked: 0,
            });
        }
        let mut asm = Self {
            provisioner: BatchProvisioner::new(cfg.rate_per_sec),
            all_ready_printed: false,
            first_tick_ms: 0,
            cfg,
            registry,
            slots,
            arp,
            queue: Arc::new(PrioQueue::new(16 * 1024)), // F7：252+ 台突发容量
            cmd_q: None,
            dev_flags: None,
            lease_cache,
            last_persist_instant: std::cell::Cell::new(None),
            gw_macs: std::collections::HashMap::new(),
            dbg_count: std::cell::Cell::new(0),
            lease_rebind_total: 0,
            started_ms,
        };
        // S440/t24: 缓存装载入址——INIT-REBOOT 续用缓存租约的设备必须在启动即持有 IP
        // （iface 监听 + ARP 代答 + slot.ips）；否则对端单播 ACK 因本设备不答 ARP 无法交付，
        // Bound 受理块永不触发、ips 恒 []（S439 复测实证：[dbg-uni] dstip=11.x owned=false
        // ips=[]）。镜像 Bound 首个租约的幻影替换语义（ips 空 => set_ipv4 顶替 phantom）；
        // 非空走 S440 统一容量兜底入口。
        for idx in 0..asm.slots.len() {
            let Some(l) = asm.slots[idx].client.lease().cloned() else { continue };
            if asm.slots[idx].client.state != ClientState::InitReboot { continue; }
            if asm.slots[idx].ips.is_empty() {
                let phantom = asm.slots[idx].cfg.ipv4;
                asm.slots[idx].stack.set_ipv4_cidr(l.ip, lease_prefix(&l));   /* S441/t25: option1 前缀（跨段池同子网） */
                asm.arp.remove_ip(&asm.slots[idx].cfg.mac, phantom);
            } else {
                asm.stack_ensure_lease_ip(idx, l.ip, lease_prefix(&l));
            }
            // S441/t25：缓存装载路径同样设置默认路由（option3 路由器优先，回落 server_id）——
            // 此前仅 ACK 受理路径设置，缓存 INIT-REBOOT 设备路由悬在构造期幻影网关。
            {
                let gw441 = l.router.unwrap_or(l.server_id);
                if gw441 != Ipv4Addr::UNSPECIFIED {
                    asm.slots[idx].stack.set_gateway(gw441);
                }
            }
            asm.arp.add_device(asm.slots[idx].cfg.mac, l.ip);
            asm.slots[idx].ips.push(l.ip);
            asm.lease_rebind_total += 1;
            let n = asm.lease_rebind_total;
            eprintln!("[S440 lease-bind] mac={:02x?} 缓存租约 {} 上栈(INIT-REBOOT 入址路径, 累计 {})", asm.slots[idx].cfg.mac, l.ip, n);
        }
        asm
    }

    /// t40：注入控制命令队列（main 在构造后调用）。
    pub fn set_cmd_queue(&mut self, q: std::sync::Arc<std::sync::Mutex<Vec<DeviceCmd>>>) {
        self.cmd_q = Some(q);
    }

    /// t40：注入设备运行态标志表（api status 读取）。
    pub fn set_dev_flags(&mut self, f: DeviceFlagsMap) { self.dev_flags = Some(f); }

    fn slot_by_id(&self, id: u32) -> Option<usize> {
        self.slots.iter().position(|s| s.cfg.device_id == id)
    }

    /// t40/G6：运行时加一台设备（sim 受限版；native 由 api 层拒绝）。
    fn add_slot(&mut self, dc: DeviceConfig, now_unix: u64) -> bool {
        if self.slots.iter().any(|s| s.cfg.device_id == dc.device_id || s.cfg.mac == dc.mac) {
            return false;
        }
        self.registry.add_device(dc.clone());
        let cached = self.lease_cache.get(&dc.mac).filter(|l| l.reboot_possible(now_unix)).cloned();
        let hostname = format!("Device{:04}", dc.device_id.saturating_sub(1));
        let client = DhcpClient::with_hostname(dc.mac, self.cfg.dhcp.clone(), cached, now_unix, now_unix as u128, hostname);
        let stack = DeviceStack::new(dc.mac, dc.ipv4, Some(self.cfg.server_ip));
        self.arp.add_device(dc.mac, dc.ipv4);
        self.slots.push(DeviceSlot {
            cfg: dc,
            client,
            stack,
            memory: DeviceMemory::shared(self.cfg.memory_size),
            bound: false,
            actual_ip: None,
            ips: Vec::new(),
            grace_ips: Vec::new(),
            frozen: false,
            marked: 0,
        });
        self.all_ready_printed = false;   /* 台数变了：ALL READY 汇总需重打 */
        true
    }

    /// t40：应用全部挂起的控制命令。返回统计（单测/RPC 可观测）。
    pub fn drain_cmds(&mut self, now_ms: u64, now_unix: u64) -> CmdReport {
        let mut rep = CmdReport::default();
        let Some(q) = self.cmd_q.clone() else { return rep };
        let cmds: Vec<DeviceCmd> = { let mut g = q.lock().unwrap(); g.drain(..).collect() };
        if cmds.is_empty() { return rep; }
        for cmd in cmds {
            match cmd {
                DeviceCmd::Freeze(id) => {
                    if let Some(i) = self.slot_by_id(id) { self.slots[i].frozen = true; rep.frozen += 1; }
                }
                DeviceCmd::Unfreeze(id) => {
                    if let Some(i) = self.slot_by_id(id) { self.slots[i].frozen = false; rep.unfrozen += 1; }
                }
                DeviceCmd::Mark(id) => {
                    if let Some(i) = self.slot_by_id(id) {
                        let mac = self.slots[i].cfg.mac;
                        let mut f = vec![0xffu8; 6];
                        f.extend_from_slice(&mac);
                        f.extend_from_slice(&[0x88, 0xB5]);        /* 标记协议以太类型 */
                        f.extend_from_slice(b"CM941-MARK");
                        f.extend_from_slice(&mac);
                        self.queue.push(Priority::Normal, f);
                        self.slots[i].marked += 1;
                        rep.marked += 1;
                    }
                }
                DeviceCmd::Renew(ids) => {
                    let idxs: Vec<usize> = if ids.is_empty() {
                        (0..self.slots.len()).collect()
                    } else {
                        (0..self.slots.len()).filter(|&i| ids.contains(&self.slots[i].cfg.device_id)).collect()
                    };
                    for i in idxs {
                        if self.slots[i].frozen { rep.skipped += 1; continue; }
                        if let proto::dhcp::Step::Send(tx) = self.slots[i].client.force_renew(now_ms) {
                            let f = self.client_frame(&self.slots[i], &tx);
                            self.queue.push(Priority::Normal, f);
                            rep.renewed += 1;
                        } else {
                            rep.skipped += 1;   /* 未 Bound（无租约） */
                        }
                    }
                }
                DeviceCmd::Add(cfg) => {
                    if self.add_slot(*cfg, now_unix) { rep.added += 1; } else { rep.skipped += 1; }
                }
                DeviceCmd::Remove(id) => {
                    if let Some(i) = self.slot_by_id(id) {
                        let dc = self.slots.remove(i);
                        self.arp.remove_ip(&dc.cfg.mac, dc.cfg.ipv4);
                        self.registry.remove_device(id);
                        rep.removed += 1;
                    } else {
                        rep.skipped += 1;
                    }
                }
                DeviceCmd::SetName(id, name) => {
                    if let Some(i) = self.slot_by_id(id) {
                        self.slots[i].client.set_hostname(name);
                        rep.renamed += 1;
                    } else {
                        rep.skipped += 1;
                    }
                }
            }
        }
        // 运行态标志回写（api status 可观测）
        if let Some(fl) = &self.dev_flags {
            let mut g = fl.lock().unwrap();
            g.clear();
            for s in &self.slots {
                g.insert(s.cfg.device_id, DeviceFlags { frozen: s.frozen, marked: s.marked, renew_req: 0 });
            }
        }
        rep
    }

    fn client_frame(&self, slot: &DeviceSlot, tx: &Tx) -> Vec<u8> {
        let payload = slot.client.build_packet(tx);
        match tx {
            Tx::Renew { ciaddr, server_id } => {
                proto::dhcp::dhcp_unicast_frame(slot.cfg.mac, ciaddr.octets(), server_id.octets(), &payload)
            }
            // t13 A2：REBIND 广播 MAC 但 IP src=ciaddr；A1：RELEASE 单播 ciaddr→server。
            Tx::Rebind { ciaddr } => {
                proto::dhcp::dhcp_rebind_frame(slot.cfg.mac, ciaddr.octets(), &payload)
            }
            Tx::Release { ciaddr, server_id } => {
                // t13 v28 修复：RELEASE 单播化——Ether dst 用 server_id 对应的网关 MAC
                // （gw_macs 邻接学习表）；缺失时回退广播 + WARN 打点。
                let mut frame = proto::dhcp::dhcp_unicast_frame(
                    slot.cfg.mac, ciaddr.octets(), server_id.octets(), &payload
                );
                match self.gw_macs.get(server_id) {
                    Some(gw_mac) => frame[0..6].copy_from_slice(gw_mac),
                    None => eprintln!("[release] WARN: server_id {server_id} 无邻接 MAC，RELEASE 走广播"),
                }
                frame
            }
            _ => proto::dhcp::dhcp_broadcast_frame(slot.cfg.mac, &payload),
        }
    }

    /// S439/t23：池翻段容量兜底——smoltcp iface 地址容量 2，"旧租约(S435 宽限保留)+另一租约"
    /// 占满时 add_ipv4 静默失败 ⇒ 新租约 IP 不进 iface，TCP 监听死在旧段（池翻段 224 台失连
    /// 的引擎侧根因）。修法：新增租约 IP 先试加，未进 iface 则摘除一个"当前租约集之外"的旧
    /// iface 地址后重试（S435 宽限在 ARP/slot.ips 层保留，仅让出 TCP 监听容量；池翻段场景旧段
    /// 已死，无实际损失）。
    /// S440/t24：更名统一入口——ACK 新租约、extra 租约、缓存装载三处 IP 入址全部走本函数。
    /// S441/t25：加 prefix 参数——iface 地址前缀由租约 option1 驱动（/24 硬编码在池跨段时
    /// 把网关挤出设备子网，SYN-ACK 走默认路由到错误下一跳 NeighborPending 永久挂起）。
    fn stack_ensure_lease_ip(&mut self, idx: usize, ip: Ipv4Addr, prefix: u8) {
        self.slots[idx].stack.add_ipv4_cidr(ip, prefix);
        if self.slots[idx].stack.has_ipv4(ip) { return; }
        let mut keep: Vec<Ipv4Addr> = Vec::new();
        if let Some(l) = self.slots[idx].client.lease() { keep.push(l.ip); }
        for l in &self.slots[idx].client.extra_leases { keep.push(l.ip); }
        let stale: Vec<Ipv4Addr> = self.slots[idx].stack.iface_ipv4_addrs().into_iter()
            .filter(|a| !keep.contains(a) && *a != ip)
            .collect();
        for old in &stale {
            self.slots[idx].stack.remove_ipv4(*old);
        }
        self.slots[idx].stack.add_ipv4_cidr(ip, prefix);
        if (!stale.is_empty()) && self.slots[idx].stack.has_ipv4(ip) {
            self.lease_rebind_total += 1;
            eprintln!("[S439 lease-rebind] mac={:02x?} 新租约 {ip} 顶替旧 iface 地址 {stale:?}（累计 {}）", self.slots[idx].cfg.mac, self.lease_rebind_total);
        } else if !self.slots[idx].stack.has_ipv4(ip) {
            eprintln!("[S439 lease-rebind] WARN mac={:02x?} 新租约 {ip} 仍未能入 iface（容量满且无可摘旧地址）", self.slots[idx].cfg.mac);
        }
    }

    /// 一个 tick：入帧分派 + 定时器推进 + 批量放行。返回统计。
    pub fn tick(&mut self, now_ms: u64, now_unix: u64, inbound: &[Vec<u8>]) -> AssemblyStats {
        let mut arp_replies = 0usize;

        // 0) t40：应用外部控制命令（freeze/unfreeze/mark/renew/add/remove/set_name）
        self.drain_cmds(now_ms, now_unix);

        // 1) 批量放行（默认 20 台/s）
        let admit_n = self.provisioner.admit_due(now_ms);
        for _ in 0..admit_n {
            let Some(i) = self
                .slots
                .iter()
                .position(|s| !s.frozen && (s.client.state == ClientState::Init || s.client.state == ClientState::InitReboot) && s.client.deadline_ms() == 0)
            else { break };
            if let proto::dhcp::Step::Send(tx) = self.slots[i].client.start(now_ms) {
                let f = self.client_frame(&self.slots[i], &tx);
                self.queue.push(Priority::Normal, f);
            }
            let _ = self.registry.start_device(self.slots[i].cfg.device_id);
        }

        // 2) 入帧分派：ARP → 代答；DHCP → 按 chaddr 路由状态机
        for frame in inbound {
            if frame.len() < 14 { continue; }
            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            if ethertype == arp::ETH_P_ARP {
                if let Some(reply) = self.arp.handle(frame) {
                    self.queue.push(Priority::Critical, reply);
                    arp_replies += 1;
                }
                continue;
            }
            if ethertype != 0x0800 { continue; }
            let Some(msg) = proto::dhcp::parse_frame(frame) else { continue };
            // F1（kimi-crash）：hlen<6 的畸形帧 chaddr() 返回短切片，[..6] 会 panic
            // tick 线程成『静默半死』——丢弃畸形帧。
            if msg.hlen() < 6 { continue; }
            let mut chaddr = [0u8; 6];
            chaddr.copy_from_slice(&msg.chaddr()[..6]);
            let Some(rx) = proto::dhcp::rx_from_frame(frame) else { continue };
            let Some(idx) = self.slots.iter().position(|s| s.cfg.mac == chaddr && !s.frozen) else { continue };
            /* t32/035748：FORCERENEW 计数进注册表（/status 与 dhcp.state 可查） */
            if rx.msg_type == proto::dhcp::RxType::ForceRenew {
                self.registry.note_force_renew(self.slots[idx].cfg.device_id, now_unix);
            }
            let nak_before = self.slots[idx].client.dhcp_nak_count;
            if let Some(step) = self.slots[idx].client.on_packet(now_ms, now_unix, &rx) {
                if let proto::dhcp::Step::Send(tx) = step {
                    let f = self.client_frame(&self.slots[idx], &tx);
                    self.queue.push(Priority::Normal, f);
                }
            }
            /* t62/F1：NAK 计数进注册表（/status 暴露 dhcp_nak_count） */
            if self.slots[idx].client.dhcp_nak_count != nak_before {
                self.registry.note_dhcp_nak(self.slots[idx].cfg.device_id);
                self.registry.note_dhcp_nak_unix(self.slots[idx].cfg.device_id, now_unix);
            }
            if self.slots[idx].client.state == ClientState::Bound {
                // t13 双网关双租约：每次 Bound 都取 lease，按 ips 去重受理（军规：两通信核
                // 各按自己池轮询，设备必须持有全部池的 IP 才能全应答 who-has/SYN）。
                let first_time = !self.slots[idx].bound;
                let lease_snapshot = self.slots[idx].client.lease().cloned();
                if let Some(l) = lease_snapshot {
                    if !self.slots[idx].ips.contains(&l.ip) {
                        // t13 协调项①：首个真实租约用 set_ipv4 替换构造期组态幻影 IP
                        // （rt-fix：smoltcp 默认地址容量 2，add_ipv4 会被静默吞）；
                        // 协调项②：同步 arp.remove_ip 移除幻影（双租约下不能整 MAC 删）。
                        if self.slots[idx].ips.is_empty() {
                            let phantom = self.slots[idx].cfg.ipv4;
                            self.slots[idx].stack.set_ipv4(l.ip);
                            self.arp.remove_ip(&self.slots[idx].cfg.mac, phantom);
                        } else {
                            self.stack_ensure_lease_ip(idx, l.ip, lease_prefix(&l));   /* S439+S440+S441: 容量兜底统一入口 + option1 前缀 */
                        }
                        self.arp.add_device(self.slots[idx].cfg.mac, l.ip);
                        self.slots[idx].ips.push(l.ip);
                        // A8：免费 ARP 宣告（Py server.py:193,394-405——Bound 首受理广播）
                        self.queue.push(
                            Priority::Critical,
                            crate::net::arp::build_request(self.slots[idx].cfg.mac, l.ip, l.ip),
                        );
                        if self.slots[idx].actual_ip.is_none() {

                            self.slots[idx].actual_ip = Some(l.ip);
                        }
                        if l.server_id != Ipv4Addr::UNSPECIFIED {
                            self.slots[idx].stack.set_gateway(l.server_id);
                        }
                        self.lease_cache.put(&self.slots[idx].cfg.mac, l.clone());
                        self.persist_leases();
                    }
                }
                // B1：受理 extra_leases（其他网关 ACK 的租约），engine 层按 ips 去重。
                // F3（rev-rt）：仅 dual_enabled 开启时受理，避免单租约语义下被被动污染。
                let extras = if self.slots[idx].client.cfg.dual_enabled {
                    self.slots[idx].client.extra_leases.clone()
                } else {
                    Vec::new()
                };
                for l in extras {
                    if !self.slots[idx].ips.contains(&l.ip) {
                        self.stack_ensure_lease_ip(idx, l.ip, lease_prefix(&l));   /* S439+S440+S441: 容量兜底统一入口 + option1 前缀 */
                        self.arp.add_device(self.slots[idx].cfg.mac, l.ip);
                        self.slots[idx].ips.push(l.ip);
                        if l.server_id != Ipv4Addr::UNSPECIFIED {
                            self.slots[idx].stack.set_gateway(l.server_id);
                        }
                        self.lease_cache.put(&self.slots[idx].cfg.mac, l.clone());
                        self.persist_leases();
                    }
                }
                if first_time {
                    self.slots[idx].bound = true;
                    self.registry.mark_running(self.slots[idx].cfg.device_id);
                }
            }
        }

        // 3) 定时器（重发/退避/续约）：deadline 到 → on_timeout（A3/A4/A6 重发语义）；
        // 否则 on_tick（T1/T2 调度 + 二轮驱动 + A7 到期回 DORA）。
        for i in 0..self.slots.len() {
            if self.slots[i].frozen { continue; }   /* t40/G3：冻结设备不推进任何定时器 */
            if self.slots[i].client.deadline_ms() != 0 && now_ms >= self.slots[i].client.deadline_ms() {
                if let proto::dhcp::Step::Send(tx) = self.slots[i].client.on_timeout(now_ms, now_unix) {
                    let f = self.client_frame(&self.slots[i], &tx);
                    self.queue.push(Priority::Normal, f);
                }
            }
            if let proto::dhcp::Step::Send(tx) = self.slots[i].client.on_tick(now_ms, now_unix) {

                let f = self.client_frame(&self.slots[i], &tx);
                self.queue.push(Priority::Normal, f);
            }
        }

        self.sync_lease_ips(now_unix);
        // S492/P1-a：设备就绪窗(~19s)此前全靠猜 —— 全部设备 DHCP 绑定即打一行确定性汇总，
        // 用 elapsed 锚定判定轮起点。modbus 与 dhcp 同源：设备 bound 即其 Modbus 服务器已起（构造期创建）。
        if self.first_tick_ms == 0 { self.first_tick_ms = now_ms; }
        if !self.all_ready_printed && !self.slots.is_empty()
            && self.slots.iter().filter(|s| s.bound).count() == self.slots.len()
        {
            self.all_ready_printed = true;
            let elapsed_s = now_ms.saturating_sub(self.first_tick_ms) / 1000;
            println!("ALL READY devices={} dhcp={} modbus={} elapsed={}s", self.slots.len(), self.slots.len(), self.slots.len(), elapsed_s);
        }
        let bound = self.slots.iter().filter(|s| s.bound).count();
        AssemblyStats {
            bound,
            provisioning: self.slots.len() - bound,
            queued_frames: self.queue.len(),
            arp_replies,
            noip: self.slots.iter().filter(|s| s.ips.is_empty()).count(),
            grace: self.slots.iter().map(|s| s.grace_ips.len()).sum(),
            reap: self.slots.iter().map(|s| s.stack.reaped_total as usize).sum(),
            rebind: self.lease_rebind_total as usize,
        }
    }

    /// 把一帧（dst=某设备 MAC 的单播）喂给该设备栈。返回栈的出帧（已回填以太 dst）。
    pub fn feed_frame(&mut self, frame: Vec<u8>) -> Vec<Vec<u8>> {
        if frame.len() < 38 { return Vec::new(); }
        let dst: [u8; 6] = frame[0..6].try_into().unwrap();
        let Some(idx) = self.slots.iter().position(|s| s.cfg.mac == dst) else {
            // F6：实网杂帧（非本引擎 MAC）无上限 stderr 会淹死单线程 tick，封顶 30 条
            static UNKNOWN_N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            if UNKNOWN_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 30 {
                eprintln!("[dbg] frame for unknown mac {dst:02x?}");
            }
            return Vec::new();
        };
        // 学习网关 MAC：IPv4 帧的 (src_ip → src_mac)
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        if ethertype == 0x0800 {
            let sip = std::net::Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]);
            if !sip.is_broadcast() && !sip.is_unspecified() {
                self.gw_macs.insert(sip, frame[6..12].try_into().unwrap());
            }
        }
        // 诊断：单播 IPv4 到设备 MAC 的帧画像 + 租约匹配检查（前 30 帧打点）
        let mut dip_dbg = std::net::Ipv4Addr::UNSPECIFIED;
        if frame.len() >= 38 && u16::from_be_bytes([frame[12], frame[13]]) == 0x0800 {
            let dip = std::net::Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
            dip_dbg = dip;
            let owned = self.slots[idx].ips.contains(&dip);
            static DBGN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            if DBGN.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 30 {
                eprintln!("[dbg-uni] dev={:02x?} dstip={} owned={} ips={:?}", dst, dip, owned, self.slots[idx].ips);
            }
        }
        let dport_dbg = if frame.len() >= 38 { u16::from_be_bytes([frame[36], frame[37]]) } else { 0 };
        let hex_dbg: String = frame.iter().take(60).map(|b| format!("{b:02x}")).collect();
        let sip_dbg = if frame.len() >= 38 { std::net::Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]) } else { std::net::Ipv4Addr::UNSPECIFIED };
            // t14：SYN 观测（只计不改）——单播 IPv4 + TCP flags&0x02
    let syn_in: bool = {
        let ihl = ((frame[14] & 0x0f) as usize) * 4;
        let tcp = 14 + ihl;
        frame.len() >= tcp + 14 && frame[14] >> 4 == 4 && frame[23] == 6 && (frame[tcp + 13] & 0x02) != 0
    };
    if syn_in { crate::net::counters::SYN_SEEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed); }
let mut port = OneShotPort::new(vec![frame]);
        let unit = self.slots[idx].cfg.unit_id;
        let dev_mac = self.slots[idx].cfg.mac;
        // F1（rev-rt BLOCKER）：out 声明提前——回灌循环必须保留非 ARP 帧
        // （SYN-ACK/Modbus 响应），此前 drain 全量消费导致 feed_frame 恒零出帧。
        let mut out = Vec::new();
        // 栈的 ARP 请求（网关不回 ARP）：若目标网关 MAC 已知 → 合成网关 ARP 应答回灌栈
        {
            let mem_arc = self.slots[idx].memory.clone();
            let mut mem = crate::sim::memory::write_lock(&mem_arc);
            self.slots[idx].stack.poll_step(&mut port, &mut *mem, unit);
            for _round in 0..2 {
                let mut reinject = Vec::new();
                for f in port.outbox.drain(..) {
                    let is_arp_request = f.len() >= 42
                        && u16::from_be_bytes([f[12], f[13]]) == 0x0806
                        && f[21] == 1;
                    if is_arp_request {
                        let target_ip = std::net::Ipv4Addr::new(f[38], f[39], f[40], f[41]);
                        if let Some(gw_mac) = self.gw_macs.get(&target_ip) {
                            let sender_ip = std::net::Ipv4Addr::new(f[28], f[29], f[30], f[31]);
                            reinject.push(crate::net::arp::build_reply(*gw_mac, target_ip, dev_mac, sender_ip));
                        }
                    } else {
                        // F1：SYN-ACK / Modbus 响应等非 ARP 帧保留外发
                        out.push(f);
                    }
                }
                if reinject.is_empty() { break; }
                for r in reinject { port.push_inbox(r); }
                self.slots[idx].stack.poll_step(&mut port, &mut *mem, unit);
            }
        }
        // 循环结束后栈内残余非 ARP 出帧一并保留（ARP 请求帧丢弃：网关不回 ARP）
        for f in port.outbox.drain(..) {
            let is_arp = f.len() >= 14 && u16::from_be_bytes([f[12], f[13]]) == 0x0806;
            if !is_arp { out.push(f); }
        }
        // 回填以太 dst：栈出帧若是以太广播（栈在 ARP 网关），已知网关 MAC 且帧是
        // IPv4 → 改成单播；栈的 ARP 请求帧丢弃（网关不回 ARP）。
        // R3：判据改用 out（F1 后 port.outbox 在回灌循环里已被 drain）。
        if out.is_empty() {
            // t13：无出帧时打栈状态（socket state / iface 地址集 / SYN 端口）定位 SYN 不回问题
            // S435/t9：改滚动计数——不再封顶 50 条静默，每 10s 至多一条并带累计 total；
            // ips 空设备数另进周期统计（[native] 心跳 noip= 字段）。
            static NN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            static NN_LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = NN.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let last = NN_LAST.load(std::sync::atomic::Ordering::Relaxed);
            if now_s.saturating_sub(last) >= 10 {
                NN_LAST.store(now_s, std::sync::atomic::Ordering::Relaxed);
                let state = self.slots[idx].stack.socket_state();
                let addrs = self.slots[idx].stack.iface_addrs();
                let dport = dport_dbg;
                eprintln!("[dbg-noout] total={n} dev={dst:02x?} dstip={dip_dbg} sip={sip_dbg} dport={dport} state={state} addrs={addrs:?} ips={:?}", self.slots[idx].ips);
            }
        }

        // t14：统计本拍产出（出栈即计；是否上线看 tx_queue_full 与抓包）
        {
            let mut sa = 0u64;
            for f in &out {
                if f.len() >= 14 + 20 + 14 && f[12] == 0x08 && f[13] == 0x00 && f[23] == 6 {
                    let tcp = 14 + 20;
                    if (f[tcp + 13] & 0x12) == 0x12 { sa += 1; }
                }
            }
            if sa > 0 { crate::net::counters::SYNACK_QUEUED.fetch_add(sa, std::sync::atomic::Ordering::Relaxed); }
            if syn_in && sa == 0 { crate::net::counters::SYN_PENDING_DROP.fetch_add(1, std::sync::atomic::Ordering::Relaxed); }
        }
        out
    }

    /// B3：租约落盘（rust_leases.json，cwd）。F4：临时文件+rename 原子替换、1s 节流。
    fn persist_leases(&self) {
        const PERSIST_THROTTLE_MS: u64 = 1000;
        let now = std::time::Instant::now();
        let elapsed_ok = match self.last_persist_instant.get() {
            Some(t) => now.duration_since(t).as_millis() >= PERSIST_THROTTLE_MS as u128,
            None => true,
        };
        if !elapsed_ok { return; }
        self.last_persist_instant.set(Some(now));
        let json = self.lease_cache.to_json();
        let _ = std::fs::create_dir_all("runstate");
        let tmp = "runstate/rust_leases.json.tmp";
        if std::fs::write(tmp, &json).is_ok() {
            if std::fs::rename(tmp, "runstate/rust_leases.json").is_err() {
                // F5：rename 失败节流告警（每 10s 至多一条，防 stderr 淹没）
                static LAST_WARN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                let last = LAST_WARN.load(std::sync::atomic::Ordering::Relaxed);
                if now.saturating_sub(last) >= 10 {
                    LAST_WARN.store(now, std::sync::atomic::Ordering::Relaxed);
                    eprintln!("[dhcpd-persist] ERROR: rename rust_leases.json.tmp → rust_leases.json 失败");
                }
            }
        } else {
            static LAST_WARN2: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let last = LAST_WARN2.load(std::sync::atomic::Ordering::Relaxed);
            if now.saturating_sub(last) >= 10 {
                LAST_WARN2.store(now, std::sync::atomic::Ordering::Relaxed);
                eprintln!("[dhcpd-persist] ERROR: write rust_leases.json.tmp 失败");
            }
        }
    }

    /// t13：把网关 ARP 帧（含 who-has）喂给持有 tpa 的设备栈——smoltcp 由此填充
    /// 邻接缓存（网关 MAC 学习），否则 SYN-ACK 因 NeighborPending 无法发出。
    /// 栈自身的 ARP 应答也入队（与 ArpResponder 双保险，重复应答无害）。
    pub fn feed_arp(&mut self, frame: Vec<u8>) {
        if frame.len() < 42 { return; }
        let Some(rp) = crate::net::arp::parse_arp(&frame) else { return };
        let Some(idx) = self.slots.iter().position(|s| s.ips.contains(&rp.tpa) || s.cfg.ipv4 == rp.tpa) else { return };
        let mut port = OneShotPort::new(vec![frame]);
        let mem_arc = self.slots[idx].memory.clone();
        let mut mem = crate::sim::memory::write_lock(&mem_arc);
        let unit = self.slots[idx].cfg.unit_id;
        self.slots[idx].stack.poll_step(&mut port, &mut *mem, unit);
        self.slots[idx].stack.poll_step(&mut port, &mut *mem, unit);
        for f in port.outbox {
            if f.len() >= 42 && u16::from_be_bytes([f[12], f[13]]) == crate::net::arp::ETH_P_ARP {
                self.queue.push(Priority::Critical, f);
            }
        }
    }

    /// t13 R7：租约吊销后同步清理——slot.ips / iface / arp 里不再持有的 IP 全部移除，
    /// 防 ARP 代答已弃 IP（1024 档 NAK 概率上升的前置项）。
    /// S435/t9：摘除加宽限——stale IP 先入 per-slot grace 名单（LEASE_IP_GRACE_SECS 内
    /// 继续 ARP 代答 + TCP 应答），到期才真正摘除；宽限内重新 Bound 同一 IP 即取消摘除。
    /// 根因（t8）：网关角色翻转/OTA 复位 → DHCP 服务端丢表 → RENEW 被拒/NAK → 整批回
    /// DORA 指数退避（1s~300s），原实现立即摘 IP 导致分钟级窗口旧 IP 全静默
    /// （[dbg-noout] ips=[] 实证），网关按旧映射 ARP 无应答/SYN 无 SYN-ACK。
    /// NAK 路径（proto/dhcp.rs 弃址回 DORA）由同一宽限覆盖：被摘不静默。
    pub fn sync_lease_ips(&mut self, now_unix: u64) {
        struct Eviction { idx: usize, mac: [u8; 6], stale: Vec<Ipv4Addr> }
        let mut evictions: Vec<Eviction> = Vec::new();
        for (idx, slot) in self.slots.iter().enumerate() {
            let mut keep: Vec<Ipv4Addr> = Vec::new();
            if let Some(l) = slot.client.lease() { keep.push(l.ip); }
            for l in &slot.client.extra_leases { keep.push(l.ip); }
            let stale: Vec<Ipv4Addr> = slot.ips.iter().filter(|ip| !keep.contains(ip)).copied().collect();
            if !stale.is_empty() {
                evictions.push(Eviction { idx, mac: slot.cfg.mac, stale });
            }
        }
        for e in evictions {
            for ip in &e.stale {
                // S435/t9：不立即摘除，入宽限名单（已入名单的不重置到期时刻）
                if !self.slots[e.idx].grace_ips.iter().any(|(g, _)| g == ip) {
                    self.slots[e.idx].grace_ips.push((*ip, now_unix + LEASE_IP_GRACE_SECS));
                    static GRACE_N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let n = GRACE_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    if n <= 20 || n % 100 == 0 {
                        eprintln!("[lease-grace] dev={:02x?} ip={} 入宽限 {}s（累计 {}）", e.mac, ip, LEASE_IP_GRACE_SECS, n);
                    }
                }
            }
        }
        // S435/t9：宽限到期才真正摘除；宽限内重新 Bound 同一 IP（回到 keep）即取消
        for idx in 0..self.slots.len() {
            let mut keep: Vec<Ipv4Addr> = Vec::new();
            if let Some(l) = self.slots[idx].client.lease() { keep.push(l.ip); }
            for l in &self.slots[idx].client.extra_leases { keep.push(l.ip); }
            self.slots[idx].grace_ips.retain(|(ip, _)| !keep.contains(ip));
            let expired: Vec<Ipv4Addr> = self.slots[idx].grace_ips.iter()
                .filter(|(_, exp)| now_unix >= *exp)
                .map(|(ip, _)| *ip)
                .collect();
            if expired.is_empty() { continue; }
            let mac = self.slots[idx].cfg.mac;
            for ip in &expired {
                self.slots[idx].stack.remove_ipv4(*ip);
                self.arp.remove_ip(&mac, *ip);
            }
            self.slots[idx].ips.retain(|ip| !expired.contains(ip));
            self.slots[idx].grace_ips.retain(|(_, exp)| now_unix < *exp);
            eprintln!("[lease-grace] dev={:02x?} 宽限到期摘除 {:?}", mac, expired);
        }
    }

    /// A1：engine stop 路径——为每个 Bound+租约槽位生成 DHCP RELEASE 帧（单播 server）。
    pub fn stop_release_frames(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for slot in self.slots.iter_mut() {
            let Some(l) = slot.client.lease().cloned() else { continue };
            if !slot.bound { continue; }
            let tx = proto::dhcp::Tx::Release { ciaddr: l.ip, server_id: l.server_id };
            let f = slot.client.build_packet(&tx);
            let mut frame = proto::dhcp::dhcp_unicast_frame(
                slot.cfg.mac, l.ip.octets(), l.server_id.octets(), &f
            );
            // v28 修复：单播网关 MAC（dhcp_unicast_frame 的 eth dst 是广播）
            if let Some(gw_mac) = self.gw_macs.get(&l.server_id) {
                frame[0..6].copy_from_slice(gw_mac);
            }
            out.push(frame);
        }
        out
    }

    pub fn bound_count(&self) -> usize {
        self.slots.iter().filter(|s| s.bound).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(n: u8) -> [u8; 6] { [0x02, 0x00, 0x9a, 0x41, 0x00, n] }

    /// t40/G3：freeze/unfreeze 命令生效，且冻结点在 renrew 路径上被跳过。
    #[test]
    fn t40_freeze_unfreeze_and_renew_skip() {
        let cfg = RuntimeConfig { device_count: 2, ..RuntimeConfig::default() };
        let registry = std::sync::Arc::new(EngineRegistry::new());
        let mut asm = EngineAssembly::new(cfg, registry, 0, 1_800_000_000, 1);
        let q = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        asm.set_cmd_queue(q.clone());
        let lease = proto::dhcp::Lease { ip: std::net::Ipv4Addr::new(10, 10, 10, 11), server_id: std::net::Ipv4Addr::new(10, 10, 10, 2), lease_secs: 3600, obtained_unix: 1_800_000_000, netmask: None, router: None };
        for i in 0..2 {
            asm.slots[i].ips.push(lease.ip);
            asm.slots[i].bound = true;
            asm.slots[i].client.force_lease_for_test(lease.clone());
            asm.slots[i].client.state = ClientState::Bound;   /* force_renew 前置：已拿到租约 */
        }
        // 冻结 1 号 → renew_all 只对 2 号发 Renew，1 号计入 skipped
        q.lock().unwrap().push(DeviceCmd::Freeze(1));
        let rep = asm.drain_cmds(1000, 1_800_000_000);
        assert_eq!(rep.frozen, 1, "freeze 应生效");
        assert!(asm.slots[0].frozen);
        q.lock().unwrap().push(DeviceCmd::Renew(Vec::new()));
        let rep = asm.drain_cmds(1000, 1_800_000_000);
        assert_eq!(rep.renewed, 1, "只应给未冻结设备发 Renew");
        assert_eq!(rep.skipped, 1, "冻结设备应跳过");
        assert!(!asm.queue.is_empty(), "Renew 帧应入出站队列");
        // 解冻 → 两台都能续约
        q.lock().unwrap().push(DeviceCmd::Unfreeze(1));
        assert_eq!(asm.drain_cmds(1000, 1_800_000_000).unfrozen, 1);
        assert!(!asm.slots[0].frozen);
    }

    /// t40/G3：冻结设备不被放行（admission 过滤）。
    #[test]
    fn t40_frozen_device_not_admitted() {
        let cfg = RuntimeConfig { device_count: 1, ..RuntimeConfig::default() };
        let registry = std::sync::Arc::new(EngineRegistry::new());
        let mut asm = EngineAssembly::new(cfg, registry, 0, 1_800_000_000, 1);
        let q = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        asm.set_cmd_queue(q.clone());
        asm.slots[0].client.state = ClientState::Init;
        q.lock().unwrap().push(DeviceCmd::Freeze(1));
        asm.drain_cmds(0, 1_800_000_000);
        let _ = asm.tick(1000, 1_800_000_000, &[]);
        assert_eq!(asm.slots[0].client.state, ClientState::Init, "冻结设备不得被放行启动");
    }

    /// t40b（native 主路径同一条 tick）：冻结设备**不处理入帧**——FORCERENEW 到达时不回、
    /// 不清租约；解冻后同一帧立即生效。租约计时不受冻结影响（此处用远未到期的租约验证）。
    #[test]
    fn t40b_frozen_device_ignores_inbound_frame() {
        let cfg = RuntimeConfig { device_count: 2, ..RuntimeConfig::default() };
        let registry = std::sync::Arc::new(EngineRegistry::new());
        let mut asm = EngineAssembly::new(cfg, registry, 0, 1_800_000_000, 1);
        let q = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        asm.set_cmd_queue(q.clone());
        let lease = proto::dhcp::Lease {
            ip: std::net::Ipv4Addr::new(10, 10, 10, 11),
            server_id: std::net::Ipv4Addr::new(10, 10, 10, 2),
            lease_secs: 3600,
            obtained_unix: 1_800_000_000,
            netmask: None,
            router: None,
        };
        for i in 0..2 {
            asm.slots[i].ips.push(lease.ip);
            asm.slots[i].bound = true;
            asm.slots[i].client.force_lease_for_test(lease.clone());
            asm.slots[i].client.state = ClientState::Bound;
        }
        let mac0 = asm.slots[0].cfg.mac;
        let frame = proto::dhcp::build_force_renew(mac0, 0x1234_5678);

        // 冻结 1 号 → 同一帧不得改变其状态机（租约仍在）
        q.lock().unwrap().push(DeviceCmd::Freeze(1));
        asm.drain_cmds(0, 1_800_000_000);
        let _ = asm.tick(1000, 1_800_000_000, std::slice::from_ref(&frame));
        assert!(asm.slots[0].client.lease().is_some(), "冻结设备不得处理入帧（FORCERENEW 应被忽略）");
        assert_eq!(asm.slots[0].client.state, ClientState::Bound, "冻结设备状态机不得被推进");

        // 解冻后同一帧必须生效（FORCERENEW → 清租约回 DORA）
        q.lock().unwrap().push(DeviceCmd::Unfreeze(1));
        asm.drain_cmds(1000, 1_800_000_000);
        let _ = asm.tick(2000, 1_800_000_000, std::slice::from_ref(&frame));
        assert!(asm.slots[0].client.lease().is_none(), "解冻后 FORCERENEW 应清租约");
    }


    /// t46/B：注入帧经 inbound 抵达状态机（native 与 sim 现在走同一条路径）。
    /// 等价于 native tick 里 core_inbound.extend(injected) 之后的效果。
    #[test]
    fn t46b_injected_forcerenew_clears_lease() {
        let cfg = RuntimeConfig { device_count: 1, ..RuntimeConfig::default() };
        let registry = std::sync::Arc::new(EngineRegistry::new());
        let mut asm = EngineAssembly::new(cfg, registry, 0, 1_800_000_000, 1);
        let lease = proto::dhcp::Lease {
            ip: std::net::Ipv4Addr::new(10, 10, 10, 11),
            server_id: std::net::Ipv4Addr::new(10, 10, 10, 2),
            lease_secs: 3600,
            obtained_unix: 1_800_000_000,
            netmask: None,
            router: None,
        };
        asm.slots[0].ips.push(lease.ip);
        asm.slots[0].bound = true;
        asm.slots[0].client.force_lease_for_test(lease);
        asm.slots[0].client.state = ClientState::Bound;
        let mac = asm.slots[0].cfg.mac;
        let injected = proto::dhcp::build_force_renew(mac, 0xfeed_0001);

        let _ = asm.tick(1000, 1_800_000_000, std::slice::from_ref(&injected));
        assert!(asm.slots[0].client.lease().is_none(), "注入的 FORCERENEW 必须被客户端处理（清租约）");
    }

    /// t40/G4：mark 注入 0x88B5 帧 + 计次。
    #[test]
    fn t40_mark_injects_marker_frame() {
        let cfg = RuntimeConfig { device_count: 1, ..RuntimeConfig::default() };
        let registry = std::sync::Arc::new(EngineRegistry::new());
        let mut asm = EngineAssembly::new(cfg, registry, 0, 1_800_000_000, 1);
        let q = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        asm.set_cmd_queue(q.clone());
        q.lock().unwrap().push(DeviceCmd::Mark(1));
        let rep = asm.drain_cmds(0, 1_800_000_000);
        assert_eq!(rep.marked, 1);
        assert_eq!(asm.slots[0].marked, 1);
        let (_, f) = asm.queue.pop().expect("marker 帧应入队");
        assert_eq!(&f[0..6], &[0xff; 6], "marker 应广播");
        assert_eq!(u16::from_be_bytes([f[12], f[13]]), 0x88B5, "ethertype 必须是 0x88B5");
    }

    /// t40/G6：运行时 add/remove/set_name。
    #[test]
    fn t40_add_remove_rename_device() {
        let cfg = RuntimeConfig { device_count: 1, ..RuntimeConfig::default() };
        let registry = std::sync::Arc::new(EngineRegistry::new());
        let mut asm = EngineAssembly::new(cfg, registry, 0, 1_800_000_000, 1);
        let q = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        asm.set_cmd_queue(q.clone());
        let dc = DeviceConfig {
            device_id: 7,
            mac: [0x02, 0x00, 0x9a, 0x41, 0x00, 0x77],
            ipv4: std::net::Ipv4Addr::new(10, 10, 10, 77),
            unit_id: 1,
            memory_size: 100,
        };
        q.lock().unwrap().push(DeviceCmd::Add(Box::new(dc)));
        assert_eq!(asm.drain_cmds(0, 1_800_000_000).added, 1);
        assert_eq!(asm.slots.len(), 2);
        q.lock().unwrap().push(DeviceCmd::SetName(7, "Device9999".to_string()));
        assert_eq!(asm.drain_cmds(0, 1_800_000_000).renamed, 1);
        let idx = asm.slots.iter().position(|s| s.cfg.device_id == 7).unwrap();
        assert_eq!(asm.slots[idx].client.hostname, "Device9999");
        q.lock().unwrap().push(DeviceCmd::Remove(7));
        assert_eq!(asm.drain_cmds(0, 1_800_000_000).removed, 1);
        assert_eq!(asm.slots.len(), 1);
    }

    /// t13 v28 修复回归：RELEASE 帧 Ether dst == 网关 MAC（非广播）。
    #[test]
    fn stop_release_frames_unicast_eth_dst() {
        let cfg = RuntimeConfig { device_count: 1, ..RuntimeConfig::default() };
        let registry = std::sync::Arc::new(EngineRegistry::new());
        let mut asm = EngineAssembly::new(cfg, registry, 0, 1_800_000_000, 1);
        let gw_mac = [0x02, 0x0c, 0x8c, 0x01, 0x12, 0xac];
        asm.gw_macs.insert(std::net::Ipv4Addr::new(192, 168, 101, 1), gw_mac);
        let lease = proto::dhcp::Lease { ip: std::net::Ipv4Addr::new(192, 168, 101, 200), server_id: std::net::Ipv4Addr::new(192, 168, 101, 1), lease_secs: 3600, obtained_unix: 1, netmask: None, router: None };
        asm.slots[0].stack.set_ipv4(lease.ip);
        asm.slots[0].ips.push(lease.ip);
        asm.slots[0].bound = true;
        asm.slots[0].client.force_lease_for_test(lease);

        let frames = asm.stop_release_frames();
        assert_eq!(frames.len(), 1, "1 台 → 1 个 RELEASE 帧");
        assert_eq!(&frames[0][0..6], &gw_mac, "Ether dst 必须是网关 MAC（v28 修复）");
        assert_ne!(&frames[0][0..6], &[0xff; 6], "不得广播");
    }

    /// t29/TC-035042 回归：mac_override 命中指定 device_id，其余仍派生。
    #[test]
    fn mac_override_wins() {
        let mut cfg = RuntimeConfig { device_count: 3, ..RuntimeConfig::default() };
        let om = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        cfg.mac_overrides.insert(2, om);
        assert_eq!(cfg.mac_of(0), [0x02, 0x00, 0x9A, 0x41, 0x00, 0x00]);
        assert_eq!(cfg.mac_of(1), om, "device_id=2（idx=1）必须用 override MAC");
        assert_eq!(cfg.mac_of(2), [0x02, 0x00, 0x9A, 0x41, 0x00, 0x02]);
        let registry = std::sync::Arc::new(EngineRegistry::new());
        let asm = EngineAssembly::new(cfg, registry, 0, 1_800_000_000, 1);
        assert_eq!(asm.slots[1].cfg.mac, om, "EngineAssembly 设备配置须采用 override MAC");
        assert_eq!(asm.slots[1].client.mac, om, "DHCP client 须采用 override MAC");
    }

    /// t13 F1 回归（rev-rt BLOCKER）：feed_frame 级端到端——真实网关 SYN 进，
    /// SYN-ACK 必须出（修复前回灌循环把非 ARP 出帧吞掉，out 恒空）。
    #[test]
    fn feed_frame_real_syn_emits_synack() {
        let hex = "02009a410076020c8c0112ac08004500002c22dd0000ff06705f0a0a0a020a0a0a7ac5aa01f60002b8d800000000600272107d190000020405a60000";
        let syn: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i+2], 16).unwrap()).collect();
        let cfg = RuntimeConfig { device_count: 200, ..RuntimeConfig::default() };
        let registry = std::sync::Arc::new(EngineRegistry::new());
        let mut asm = EngineAssembly::new(cfg, registry, 0, 1_800_000_000, 1);
        // 预置网关 MAC 学习（生产中由 SYN/ARP 源学习，这里直接种子等价状态）
        asm.gw_macs.insert(std::net::Ipv4Addr::new(10, 10, 10, 2), [0x02, 0x0c, 0x8c, 0x01, 0x12, 0xac]);
        // 设备需要持有所述 IP：直接受理租约（等价 Bound 分支的最小效果）。
        // SYN 帧的 dst MAC = 02:00:9a:41:00:76 = mac_of(118)，租约 IP = 10.10.10.122。
        let lease = proto::dhcp::Lease { ip: std::net::Ipv4Addr::new(10, 10, 10, 122), server_id: std::net::Ipv4Addr::new(10, 10, 10, 2), lease_secs: 3600, obtained_unix: 1, netmask: None, router: None };
        asm.slots[118].stack.add_ipv4(lease.ip);
        asm.slots[118].ips.push(lease.ip);
        asm.arp.add_device(asm.slots[118].cfg.mac, lease.ip);

        let out = asm.feed_frame(syn);
        assert!(!out.is_empty(), "F1 回归：feed_frame 必须产出 SYN-ACK，实际 0 帧");
        assert!(
            out.iter().any(|f| f.len() >= 48 && u16::from_be_bytes([f[12], f[13]]) == 0x0800 && (f[47] & 0x12) == 0x12),
            "出帧应含 SYN-ACK 标志"
        );
        // FINDING-3：以太 dst 必须为网关 MAC（02:0c:8c:01:12:ac），防 smoltcp 行为变化时测试照绿
        assert!(
            out.iter().filter(|f| f.len() >= 48 && u16::from_be_bytes([f[12], f[13]]) == 0x0800 && (f[47] & 0x12) == 0x12)
                .all(|f| f[0..6] == [0x02, 0x0c, 0x8c, 0x01, 0x12, 0xac]),
            "SYN-ACK 以太 dst 必须是网关 MAC"
        );
    }
}