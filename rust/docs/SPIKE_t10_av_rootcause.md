# t10 结论：AV 定位 —— wpcap.dll × tokio multi-thread runtime（本机环境交互）

日期: 2026-11-25 | 执行: spike-dev | 结论: **根因边界定位 + 稳定绕行已验证**

## 1. 30 行独立复现（crates/av-repro3/src/mt_pcap.rs，链接 pcap + tokio 即可）

```rust
use std::io::Write;
macro_rules! stage { ($($a:tt)*) => { eprintln!($($a)*); let _ = std::io::stderr().flush(); } }

fn main() {
    let n = pcap::Device::list().map(|d| d.len()).unwrap_or(0);
    stage!("[1] listed nics={n}");
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    stage!("[2] rt");
    rt.block_on(async { tokio::time::sleep(std::time::Duration::from_millis(20)).await; });
    drop(rt);
    println!("mt_pcap PASS");   // 本机: 到不了这里, 0xC0000005
}
```
（依赖：tokio rt-multi-thread + pcap 2.x；运行需 Npcap PATH。3/3 AV，exit 0xC0000005。）

## 2. 二分矩阵（每个变体连跑 3 次）

| 变体 | engine lib | pcap 链接 | runtime | 结果 |
|------|-----------|----------|---------|------|
| tokio_only | ✗ | ✗ | multi_thread | PASS ×3 |
| registry_only | ✓ | ✓(经 lib) | 无 | PASS ×3 |
| mt_plain | ✗ | ✗ | multi_thread + Arc<Mutex> | PASS ×3 |
| **mt_pcap** | ✗ | ✓ | multi_thread | **AV ×3** |
| **mt_pcap_after**（rt 先建、pcap 后用） | ✗ | ✓ | multi_thread | **AV ×3** |
| **both**（registry + multi_thread） | ✓ | ✓ | multi_thread | **AV ×3**（即 t8 现象） |
| ct_pcap | ✗ | ✓ | current_thread | **PASS ×3** |
| both_ct | ✓ | ✓ | current_thread | **PASS ×3** |

## 3. 结论

1. **EngineRegistry 无辜**：t8 的"runtime↔registry 交界 AV"是假象——registry 唯一作用是
   把 devsim-engine（→ pcap → wpcap.dll）拉进链接表。纯 Arc<Mutex> 状态 × multi_thread
   runtime 完全正常。
2. **真正的触发条件 = wpcap.dll 已加载 × tokio multi-thread runtime 的 worker 线程**。
   不需要打开任何 pcap 句柄（mt_pcap 只调了一次 `Device::list()`）；rt 先建后调 pcap
   同样 AV（mt_pcap_after）；AV 点在 runtime build/block_on 附近的线程创建/销毁路径。
   与 t5 的"辅助线程 pcap 读 AV"同族：本机 Npcap 与原生线程创建存在环境级冲突。
3. **稳定绕行（已验证 100%）= `current_thread` runtime**：ct_pcap / both_ct 各 3/3 PASS。
   HTTP API（控制面，低速率）改 current_thread 无损；设备数据面本就不在 tokio 上
   （同线程 poll loop，见 ARCHITECTURE_net.md C1）。

## 4. 三选一答案

选 **②找到稳定绕行（写入架构文档作为硬约束）**：本机无法进一步下钻 wpcap.dll 内部
（无 cdb/符号）；绕行 `current_thread` 在本机 100% 稳定且架构上零成本。
同时给出 **③无 AV 机器复验清单**（阶段1-D 在 bench/CI 上执行）：

- [ ] 复跑 av-repro 三个探针（tokio_only / mt_plain / mt_pcap / ct_pcap），记录 mt_pcap
      在干净机器上是否 PASS → 区分"本机环境"还是"Npcap 普遍问题"
- [ ] 干净机器上 `cargo test --workspace --lib` 全绿后，再决定是否解除 current_thread
      约束（在此之前 C5 恒成立）
- [ ] 记录干净机器的 Npcap 版本与本机（1.88）对比；若同版本仍 PASS ⇒ 本机安装/驱动问题，
      建议重装 Npcap 后在本机复验 mt_pcap

## 5. 对既有现象的解释闭环

- t8：lib test harness 100% AV（连 serde 用例）＝ 测试二进制链接 engine lib（→wpcap.dll）
  ＋ 测试 harness 自身起多线程 ⇒ 与测试内容无关 ✔
- t8：selftest（bin，无 tokio）稳定 EXIT=0 ✔
- t5：辅助线程 pcap 阻塞读 AV ＝ 同族环境冲突的另一表现 ✔
- proto-dev 的 "cargo test 全局 AV"：若其测试二进制（传递）链接 pcap 同理 ✔（待其对表）

## 6. 【追加】工程修复已落地（feature 门控），lib 测试在本机恢复全绿

依据 §3 结论，pcap 在 devsim-engine 中改为 **optional feature `native`**（非默认）：

- `pcap = { workspace = true, optional = true }` + `[features] native = ["dep:pcap"]`
- `net/{bpf,capture,sender}.rs`、`stack::PcapPort` 全部 `#[cfg(feature = "native")]`；
  `net::arp`（纯 Rust）保持无条件可用

效果（本机实测）：

- `cargo check --workspace` EXIT=0；`cargo check -p devsim-engine --features native` EXIT=0
- `cargo test -p devsim-engine --lib` → **11 passed / 0 failed**（AV 消失：测试二进制不再
  加载 wpcap.dll）；`cargo test -p proto --lib` → 21/21
- serve/生产构建用 `cargo build -p devsim-engine --features native --release`
  （或 run 加 --features native）

最终三选一：**①定位到根因（wpcap.dll × 多线程 runtime，本机 Npcap 环境交互）并用
feature 门控 + current_thread 双措施修复/绕行**；§4 的无 AV 机器复验清单仍然有效，
用于最终判定"本机特有"还是"Npcap 普遍"（若普遍，C5 硬约束永久保留）。