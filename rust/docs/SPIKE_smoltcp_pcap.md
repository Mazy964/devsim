# t5 Spike 结论:smoltcp × pcap Device 适配层 —— GO

日期: 2026-11-25  |  执行: spike-dev  |  结论: **可行 (GO)**

## 1. 验证内容

`crates/spike-pcap-device/src/spike_tcp.rs` 在真机 Wi-Fi (RZ616, Npcap 1.88) 上以虚拟 IP
192.168.101.200 (本机不占用的非本机 IP) 通过 pcap capture-stream 收发原始以太网帧,
驱动 smoltcp 0.12 TCP socket,与公网 223.5.5.5:53 完成:

- TCP 三次握手: **HANDSHAKE OK, 14 ms**
- 数据发送: TCP DNS 查询 31 字节 (2B 长度前缀 + example.com A 查询)
- 数据接收: **DATA ROUNDTRIP OK: 63 bytes in 27 ms** (含 2B 前缀的 DNS 应答,
  应答内可见 example.com 问题段与 A 记录)
- 退出码 0, 输出 `[spike] PASS`

复现命令 (PATH 需含 C:\Windows\System32\Npcap):

```
spike_tcp.exe \\Device\NPF_{D46F795F-...} 14-EA-63-5B-D2-75 192.168.101.200 223.5.5.5:53 192.168.101.254
```

## 2. 关键经验 (踩坑实录, 直接影响生产适配层设计)

1. **禁止在辅助线程做 pcap 阻塞读**: 在 spawned thread 上跑 `next_packet()` + 主线程
   并发分配内存 → 稳定 Access Violation (0xC0000005)。单线程 nonblock 轮询完全稳定。
   ⇒ 生产适配层必须与 smoltcp poll 循环同线程做 pcap rx/tx (本 spike 已按此实现)。
2. **必须用非本机 IP**: 用本机真实 IP 注入时, OS 内核无对应 socket, 会对远端响应回 RST
   杀死连接。用虚拟 IP 后内核不干预 —— 与 Python 版 CDHCPModbusServer 同一模型。
3. **捕获过滤器必须排除自身源 MAC** (`not ether src <mac>`), 否则回环重收自己注入的帧。
4. **默认路由必须给真实网关 IP**, 给 0.0.0.0 会触发 smoltcp neighbor 断言 panic
   (`protocol_addr.is_unicast()`)。
5. pcap build 需 `LIBPCAP_LIBDIR=C:\npcap-sdk\Lib\x64` + `LIBPCAP_VER=1.17.0` (三段式);
   运行需 wpcap.dll 可达。Wi-Fi 网卡 `pcap_sendpacket` 发畸形帧报 error 31 (设备无法运行),
   但正常 TCP 帧注入成功 —— 生产帧格式合法即可。
6. 同机 OS 监听做对端不可行 (内核应答走 loopback, Npcap 看不到), 必须用外部对端。

## 3. 适配层 API 草案 (生产用)

```rust
/// 单线程 pcap 适配层: 与 smoltcp poll 循环同线程, rx=nonblock capture, tx=sendpacket。
pub struct PcapDevice {
    rx: Capture<Active>,               // setnonblock + BPF "not ether src <self>"
    tx: RefCell<Capture<Active>>,      // 独立句柄 sendpacket (借用冲突解法)
    mtu: usize,
}

pub struct NicParams { pub name: String, pub mac: [u8; 6], pub ipv4: Ipv4Address, pub mtu: u16 }

impl PcapDevice {
    pub fn open(nic: &NicParams) -> Result<Self, AdapterError>;
    pub fn poll_once(&mut self, ts: Instant, iface: &mut Interface, sockets: &mut SocketSet);
    pub fn poll_delay(&self, sockets: &SocketSet) -> Option<Duration>; // smoltcp 定时器驱动
}

impl smoltcp::phy::Device for PcapDevice { /* receive/transmit/capabilities, 见 spike_tcp.rs */ }
```

多设备规模路线: 每设备一个 `PcapDevice`+`Interface`+独立虚拟 IP, 复用同一网卡捕获句柄
(BPF 按 MAC 过滤分发) 的批量分发器放到阶段 2 再验证; 单设备 DORA 里程碑直接用本结构。

## 4. Go/No-Go

**GO** —— smoltcp 挂 pcap capture-stream 完成 TCP 握手+数据收发, 栈行为正确, 性能
(握手 14ms/往返 27ms 含 1ms 轮询粒度) 对 Modbus 模拟完全够用。唯一工程约束是
"pcap I/O 与 poll 循环同线程" (经验 #1), 已在 API 草案中固化。

## 5. 附注

- proto-dev 汇报的 cargo test 全局 AV: 与本 spike 初版多线程 pcap 读 AV 现象一致, 但
  本 workspace `cargo check --workspace` EXIT=0; 未复现 cargo test AV, 该问题与 pcap
  多线程读无关的可能性存在, 建议单独定位 (可用 `cargo test -p proto` 最小复现验证)。
- spike 过程文件: rust/check.log / build.log / spike_stdout.log / pc cap_only.rs (隔离用最小复现)。