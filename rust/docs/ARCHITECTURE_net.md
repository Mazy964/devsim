# net/ 模块架构说明（阶段1-A，t6）

日期: 2026-11-25 | 执行: spike-dev | 上游: t5 spike（rust/SPIKE_smoltcp_pcap.md, GO）

## 0. 四条硬约束（来自 t5 spike，违反即崩/被杀，见 mod.rs 头注释）

| # | 约束 | 落点 |
|---|------|------|
| C1 | pcap rx(nonblock)/tx 与 smoltcp poll 同线程；禁止辅助线程阻塞读 | `capture::CaptureStream` 文档 + 设计 |
| C2 | 设备用非本机虚拟 IP（内核不得持有模拟地址） | `NicParams.ipv4` 文档注释 |
| C3 | 捕获 BPF 必须排除自身源 MAC | `bpf::exclude_self`（`CaptureStream::open` 默认应用） |
| C4 | 默认路由 = 真实网关 IP，永不 0.0.0.0 | 上层 stack 模块职责（net 层不设路由） |
| C5 | **任何与 pcap 同二进制的 tokio runtime 必须用 `current_thread`**（t10：wpcap.dll × multi_thread worker 线程 100% AV；current_thread 100% 稳定，证据 rust/SPIKE_t10_av_rootcause.md） | api.rs / serve |

## 1. 模块拓扑

```
smoltcp poll loop（每设备一个 Interface+SocketSet，单线程）
   |  ^
   rx |  | tx
   v  |
capture::CaptureStream ──drain()──> 帧分发给对应设备栈     ← C1/C3
        ^（打开时自动应用 bpf::exclude_self）
bpf::shard  <—— ShardPlan::shard_count = max(SHARDS, ceil(N/200))（军规）
sender::spawn_sender（军规1: 每 NIC 唯一发送线程，独占 pcap tx 句柄）
        ^ push(Critical|Normal)
设备协议栈: SYN-ACK/ARP → Critical；普通 Modbus 响应 → Normal   ← 军规2
队列满: 丢 Normal、永不丢 Critical（PrioQueue::push，带 dropped 计数）
```

## 2. API 速览

### net/capture.rs
```rust
pub struct NicParams { name, mac, ipv4 /* 非本机! */, mtu }
pub struct ShardPlan { configured, device_count }
impl ShardPlan {
    pub fn shard_count(&self) -> usize;                    // max(configured, ceil(N/200))
    pub fn device_macs_for(&self, idx, macs) -> Vec<[u8;6]>; // round-robin 分配，均匀无重叠
}
pub struct CaptureStream { /* 不可跨线程移动 */ }
impl CaptureStream {
    pub fn open(nic: &NicParams) -> Result<Self, String>;      // nonblock + exclude_self
    pub fn set_shard_filter(&mut self, nic, macs) -> Result<(),String>;
    pub fn drain(&mut self) -> Vec<Vec<u8>>;                   // 一次排空内核缓冲
}
```

### net/sender.rs
```rust
pub enum Priority { Normal, Critical };            // Critical = SYN-ACK/ARP
pub struct PrioQueue { /* capacity, dropped 计数 */ }
impl PrioQueue {
    pub fn new(capacity: usize) -> Self;
    pub fn push(&self, prio, frame) -> bool;       // false = Normal 被丢（军规2）
    pub fn pop(&self) -> Option<(Priority, Vec<u8>)>; // Critical 先出、同级 FIFO
    pub fn dropped_total(&self) -> u64;
}
pub fn spawn_sender(tx: Capture<Active>, capacity: usize) -> (SenderHandle, Receiver<()>);
/* 军规1: 每 NIC 唯一发送线程，独占 tx 句柄；stop() 收尾 */
```

### net/bpf.rs
```rust
pub fn exclude_self(mac: [u8;6]) -> String;                       // "not ether src .."
pub fn shard(mac: [u8;6], device_macs: &[[u8;6]]) -> String;      // + ether dst 集合
```

## 3. 设计决策记录

1. **发送走独立线程、接收走 poll 线程** —— t5 的 AV 全部出现在"辅助线程做 pcap **读**";
   pcap **写**（sendpacket）未见异常，且 t3 实测证明 NPF 发送路径全局串行、多句柄只有
   开销没有并行收益 ⇒ 单发送线程既是军规1 又是唯一正确做法。发送线程 stop() 用
   sync_channel(1) 信号 + 2ms 轮询粒度收尾，不忙等。
2. **分片（军规 max(SHARDS,N/200)）**：`ShardPlan` 目前只计算与分配 MAC；多个
   `CaptureStream` 分片线程尚未接线（属阶段1-B/压力路径）。⚠️ 接线前必须先验证
   "nonblock pcap 读放辅助线程"是否安全（t5 只证明了阻塞读危险、单线程安全）；
   若不安全则退化为单句柄 + 更大内核缓冲 + 单线程分时 drain，方案 200 台设备仍够用
   （响应发送才是瓶颈，接收侧单核 drain 上限远高于需求）。
3. **队列语义**：满时 Normal 直接丢（返回 false + dropped++）；Critical 满时驱逐一个
   已排队 Normal 入队；全 Critical 极端下不丢（容量选择合理时不可达）。pop 选择
   最老 Critical 优先，其余 FIFO。
4. **BPF 下推过滤**：分片时把设备 MAC 集合编译进 BPF（`ether dst ...`），把不该进
   用户态的帧在内核丢弃，降低单线程 drain 压力。

## 4. 验证

- `cargo test -p devsim-engine` → **10 passed / 0 failed**
  （bpf 3 项、capture 分片 2 项、sender 队列语义 5 项，含"满丢 Normal 不丢 Critical"
  与"最老 Critical 先出"）
- `cargo check --workspace` → EXIT=0

## 5. 交接（阶段1-B 单台 DORA 需要接的口子）

- `stack.rs`：每设备建 `Interface`（NicParams + 真实网关做默认路由，约束 C4）+
  `CaptureStream` drain → 帧喂 smoltcp → 栈输出帧走 `SenderHandle::queue().push()`
- ARP 应答由 smoltcp 自动生成，入队时须标 `Critical`（军规2）
- 帧到设备的 demux：以太网 dst MAC 匹配设备 MAC（对应 `ShardPlan::device_macs_for`）
## 阶段1-B 交接（t7, 2026-11-25）

- `proto::dhcp`：设备侧 DHCP 客户端状态机（纯逻辑无 I/O）。`DhcpClient`：DORA / INIT-REBOOT（命中省两包、NAK/超时静默回退 DORA）/ T1 单播 Renew / T2 广播 Rebind / NAK 立即弃址回 DORA；xid 随机化（MAC+时间 xorshift）、广播位置 1、报文 pad_min300 ≥300B。`LeaseCache`（serde_json，对应 cm941sim_leases.json）。`BatchProvisioner`（默认 20 台/s 放行）+ `worker_index`（MAC FNV-1a 64 散列分 worker）。单测 13 项。
- `net::arp`：`ArpResponder`（MAC→虚拟 IP 表，handle(request)->reply 帧或 None，50 台代答有回归）；reply 走 `Priority::Critical` 投单发送线程。单测 5 项。
- engine 接线约定：状态机产出 `Tx` → `build_packet()`（含广播位与 300B 补齐）→ `dhcp_broadcast_frame`/`dhcp_unicast_frame` 组以太帧 → SenderHandle 队列；rx 侧 CaptureStream::drain 后 `rx_from_frame` 喂回 `DhcpClient::on_packet`。帧解码修复过的两个坑（dhcproto 缓冲未截断 / UDP buffer 重复）已在 `encode_msg`/`build_ip_udp_frame` 固化。
- 已知环境风险：本机 `cargo test` 的 bin-target 测试二进制偶发 0xC0000005（连 trivial 断言也崩），clean 重建后消失——engine 已改 lib+bin 分离，测试统一跑 `cargo test -p devsim-engine --lib`；可疑为陈旧 build-dir 残留，建议单独定位。

## A1 优雅停机接线（t15, 2026-11-25）

- `NativeLoop::shutdown_flush()`（runtime/native.rs）：engine 停机路径 = 依次
  `assembly.stop_release_frames()`（spike-dev 的 A1 API，对每个 Bound 槽位生成
  单播 DHCP RELEASE）→ 全部 sendpacket 出队 → **之后才允许 drop pcap 句柄**。
  本机形态（单线程 pcap，C1）无 breakloop/join 步骤。
- ⚠️ **run_guarded kill 路径没有 ctrlc** ⇒ **HTTP stop_all 是当前唯一优雅停机入口**；
  跑测时停机必须走 HTTP stop_all（或直接 kill=非优雅，无 RELEASE）。
- api.rs 侧的 stop_all → shutdown_flush 调用点接线归 api.rs 属主（rt-fix 分区外），
  hook 已就绪。
---

## 附：fw-align 审计备案清单（不修项，2026-11-25 追加）

与 Python dhcp_client.py 逐项 diff（fw-align 审计 A1~A8/R9 批次）后，以下差异**有意保留**，非缺陷：

| # | 差异 | 理由 |
|---|------|------|
| 1 | opt61 ClientIdentifier 恒发（类型0+Device%04d）；Python 无设备名时不发 | engine 每台恒有名（Device%04d 与组态对齐），恒发等价且网关按名回写组态依赖它 |
| 2 | opt12 Hostname 兜底（Python 不发） | RFC 合法、网关 BOOTP 解析无交互风险（Kimi 复核确认）；为组态回写提供第二通道 |
| 3 | INIT-REBOOT ciaddr=0 + opt50（Python 自身 ciaddr=0.0.0.0 的实现缺陷不迁） | RFC 2131 §4.3.2 原意 ciaddr=租约 IP，但 Py 同口径已实测可用，不引入偏离 |
| 4 | ICMP 由 smoltcp 栈处理（Py 自实现） | 待实网钉死（ping/诊断响应待实测验证） |
| 5 | RELEASE graceful-stop 接线归 rust-env（native.rs shutdown_flush 钩子，run_guarded kill 路径无 ctrlc） | stop_release_frames() API 已就绪 |

相关调查文档：t13_持久化幽灵调查_TcpFdConfig与名字匹配.md（dhcpd RAM 表不落 flash、TcpFdConfig 持久化载体、名字匹配断裂）。

> t21（2026-11-26）同步：**Unit ID 过滤已对齐 Python（移除）**——原 fw-align 曾把「Unit ID 过滤纳入协议核」列为 Rust 增强项；v30 实网定责证明该过滤为有害偏离（网关对所有 DHCP 虚拟设备统一发 unit=0x01，Python 版 modbus_framing.py:136-159 无过滤、unit 原样回显），已改任意 unit 应答并回显（unit 0 广播语义保留）。详见 bench/net/rust1d/T21_SYN归因报告.md。