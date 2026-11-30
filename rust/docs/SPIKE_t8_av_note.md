# t8 收尾报告：阶段1-C（smoltcp TCP + Modbus FC3/6/16 + 最小 HTTP API）+ 本机 AV 现象新数据

## 交付与验证（2026-11-25，rust-env）

### 通过项（全部可复现）
- `cargo check --workspace` EXIT=0。
- `cargo test -p proto --lib`：**21/21 通过**（含 modbus.rs 新增 8 项：FC3/6/16 编解、
  越界 exception 02、tid 回显、unit 不匹配静默、unit 0 读答/写不答、不支持功能码、截断帧静默）。
- `cargo run -p devsim-engine --example selftest` EXIT=0，五项全过：
  1. engine::registry 生命周期（start/stop/start_all/stop_all/snapshot/remove）
  2. proto::modbus 核（FC3/FC6/单元过滤）
  3. **E2E ARP 代答**（内存管道，网关侧 smoltcp 客户端发 ARP request → 设备以虚拟 MAC 回 reply）
  4. **E2E TCP 握手**（smoltcp 服务 socket LISTEN:502，三次握手完成）
  5. **E2E Modbus FC3/FC6/FC16 全往返**（FC6 写→FC3 读回 0xABCD→FC16 写 [1,2]→读回验证；
     MBAP 粘包按长度字段切分）
  6. HTTP 契约同步语义（devices.start/stop_all/memory.write/memory.read/status/未知设备报错）

### 实现清单
- `proto/src/modbus.rs`：MBAP 解析（长度校验/协议号/截断静默）、FC3/6/16、exception 01/02/03、
  **Unit ID 过滤纳入协议核**（不匹配静默丢弃；unit 0 读答写不回——Python 版缺失能力）、
  RegisterBank trait（sim 实现它）。
- `devsim-engine/src/sim/memory.rs`：每设备 `Arc<RwLock<DeviceMemory>>`，越界显式错误。
- `devsim-engine/src/stack/`：port.rs（Port trait：生产 PcapPort 同线程 nonblock rx+sendpacket tx
  （t5 硬约束 C1）；测试 PipePort 内存管道）、device_stack.rs（单设备 Interface+SocketSet+502 服务）。
- `devsim-engine/src/engine/registry.rs`：DeviceConfig/DeviceStatus/EngineRegistry（HTTP API 状态源）。
- `devsim-engine/src/api.rs`：axum POST /rpc 契约对齐 core/rpc.py dispatch（devices.start/stop/
  start_all/stop_all/status/memory.read/memory.write，RpcError 风格 {ok,error:{code,message}}）+ GET /status。
- `devsim-engine/src/main.rs`：`serve [--port N]`（预置 50 台配置）。

### 未完成（需真机环境，非本机可判）
- **单网卡 50 台 DHCP→ARP→TCP→Modbus 全流程实网跑通** + 对真实网关 Wireshark 字节级对比：
  需要测试台网关 + L2 DHCP 服务器环境（bench），本开发机无此条件。DHCP 链路本身 t7 已有 13 项
  单测 + dora-cli 实网 DORA 先例；TCP→Modbus 链路本机已 E2E 证明。建议阶段1-D 在 bench 上接线
  net/capture.rs + BatchProvisioner 后一次性跑通。

## 本机 AV 现象新数据（重要，供 captain/proto-dev 参考）
已知"cargo test 全局 AV"现象本轮新增三个数据点：
1. **devsim-engine 的 lib test harness 现在 100% AV**（连纯 serde 的 registry 单测都 AV，
   t7 时 28/28 还能过）——现象在恶化/随机化，与测试内容无关。
2. **普通 bin/example 不 AV**：selftest（registry+modbus+smoltcp+管道 E2E）稳定 EXIT=0；
   tokio+axum 纯探针（无 engine lib）稳定 EXIT=0。
3. **AV 的触发条件 = tokio runtime 与 engine registry/state 在同一二进制中共存**
   （serve 二进制与 staged 探针都在 runtime↔registry 交界处 AV；调换初始化顺序只移动 AV 点；
   release profile 同样 AV）。绕过：HTTP 契约用同步 rpc_impl 验证（selftest 第 6 项），
   axum 层是标准胶水。
影响：在本机上无法用 cargo test/serve 验证 tokio 集成路径，需在无此现象的机器/CI 上复验，
或与 proto-dev 的 'cargo test 全局 AV' 一起单独定位（怀疑 rustc 1.100 + 本机安全策略/驱动注入）。
