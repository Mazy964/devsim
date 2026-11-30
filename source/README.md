# CM941Sim — Modbus TCP 设备模拟器（源码）

用一台 PC 模拟最多上千台 Modbus TCP 从站设备，供网关/主站做**带载测试**：

- **静态 IP 设备**：真 socket 监听，主站按 `IP:Port` 连上来就能读；
- **DHCP 虚拟设备**：用 scapy 嗅探并伪造 ARP/DHCP/TCP，设备是"虚拟"的（不占真实 IP），可批量造上千台；
- **设备模型**：支持 NIICA XML 仪表信息模型（导入后按模型自动生成寄存器表）；
- **4 类内存**：线圈 / 离散输入 / 保持寄存器 / 输入寄存器，支持固定值、翻转、递增、递减、不变化等变化模式。

当前版本 **v1.0.26**（版本号单一来源：`src/version.py`，界面标题 / exe 属性 / 文件名三处一致）。

> **关于名字**：本工程最初由他人以 **CMDBServer** 名义提供（旧交付物为 `CMDBServer_v1.6.7 ~ v1.7.9.exe`）。
> 2026-09 起独立为 **CM941Sim**，版本从 **v1.0.0** 重新计数，与旧的 CMDBServer 交付线脱钩：
> 应用入口改为 `src/sim_gui.py`、日志器改为 `src/sim_logger.py`、打包定义改为 `scripts/CM941Sim.spec`、
> 日志文件改为 `cm941sim.log`、环境变量改为 `CM941SIM_LOG_LEVEL` / `CM941SIM_LOG_CONSOLE`。
> 文档里出现的 `CMDBServer_v1.x` / `CMDBServerNEW*.exe` 均指**旧的交付 exe**（历史形态）。

---

## 1. 目录结构

**交付根布局**（`CM941Sim\`，源码树的上一级）：

```
CM941Sim/
├── Release/                      ← 打包产物（build_release.py 固定输出到这里）
├── source/                       ← 源码树（下面这棵树）
├── .venv/                        ← 构建用虚拟环境
├── 使用说明.md  优化建议.md        ← 交付说明与优化清单
└── CMDBServer_source.zip  COMMON7/8.xml  ← 留档：他人原始源码包、XML 样例
```

源码按"谁是谁"分成四个目录，根目录只留资源和索引：

```
source/                         ← 源码树根（本文件所在处）
├── README.md                     ← 你正在看的这份
├── requirements.txt              ← 依赖清单（分运行/打包/文档三类）
├── 图标.jpg                       ← exe 图标（spec 打包时用）
│
├── src/                          ← 【应用源码】所有要 import 的代码都在这
│   ├── sim_gui.py               ← 程序入口（tkinter 界面，PyInstaller 的入口脚本）
│   ├── CDHCPModbusServer.py      ← DHCP 虚拟设备：scapy 嗅探 + ARP/DHCP/TCP 伪造
│   ├── CModbusServer.py          ← 静态 IP 设备：真 socket 从站
│   ├── modbus_framing.py         ← 两条链路共用的分帧与异常码
│   ├── virtual_net.py            ← DHCP 虚拟设备共用的嗅探分发层（1024 台只需 2 个嗅探器）
│   ├── handler.py                ← Modbus 功能码处理（读/写各内存区）
│   ├── device_store.py           ← 设备清单持久化（devices.json，原子写 + .bak）
│   ├── sim_logger.py            ← 日志（20MB×5 轮转、刷盘、UI 回调）
│   ├── global_timer.py           ← 寄存器变化模式用的全局计时器
│   ├── version.py                ← 版本号唯一来源
│   ├── core/                     ← 【后端】无 tkinter，可独立运行
│   │   ├── api.py                ← BackendAPI：前端的唯一入口（门面）
│   │   ├── rpc.py                ← 接口契约（方法表 + 分发，HTTP/Web 复用）
│   │   ├── models.py             ← 领域模型（DeviceInfo / DeviceType / MemoryType …）
│   │   ├── device_manager.py     ← 设备登记表与生命周期
│   │   ├── memory_service.py     ← 内存/寄存器/地址映射/变化模式
│   │   ├── network_service.py    ← 网卡 IP 增删
│   │   ├── xml_service.py        ← NIICA XML 结构互转
│   │   └── events.py             ← 事件总线（后端 → 前端通知）
│   └── adapters/
│       └── http_api.py           ← HTTP/JSON-RPC 适配器（可当无界面后端跑）
│
├── scripts/                      ← 【构建与工具】打包、文档、启动脚本
│   ├── build_release.py / .bat   ← 一键打包：清理 → PyInstaller → 按版本号命名 exe
│   ├── clean_build.py            ← 清理 build/ 与交付根 Release/
│   ├── CM941Sim.spec           ← PyInstaller 打包定义（含 excludes 瘦身）
│   ├── copy_manual.py            ← 把手册刷进已打包的 Release（onedir 形态，一般不需要）
│   ├── copy_to_dist.py           ← 上面的兼容入口（已废弃）
│   ├── trim_manual.py            ← 一次性：修剪手册章节（默认预览）
│   ├── convert_markdown_to_html.py ← docs/*.md → docs/*.html
│   ├── run_gui.py                ← 从源码启动 GUI（开发入口）
│   ├── check_test_env.py         ← 真机回归前环境自检（只读：Npcap/管理员/网段隔离/端口）
│   ├── bulk_static_devices.py    ← 不经 GUI 的批量静态设备通道（后端直连，无 tkinter）
│   ├── 启动GUI.bat                ← 双击启动（自动装依赖）
│   └── tools/
│       ├── exe_version_rename.py ← 按 exe 内嵌版本号规范命名
│       └── rename_exe_version.bat← 上面的双击包装（默认预览）
│
├── docs/                         ← 【文档】.md 是源，.html 由脚本生成
│   ├── 用户手册.md / .html        ← 使用说明（程序"帮助"菜单打开的就是 .html）
│   ├── 架构说明.md / .html        ← 前后端分层、边界规则、接口清单
│   ├── 源码优化说明.md / .html    ← 每轮改了什么、为什么、怎么验证
│   ├── 工作守则.md / .html        ← 需求与开发守则（冻结的规格文档）
│   └── 真机回归清单.md / .html    ← 真机回归步骤、判定阈值与记录表（需真网卡+对端）
│
├── tests/                        ← 【测试】
│   ├── test_optimizations.py     ← 离线回归测试（304 项，不需要 scapy/管理员）
│   └── test_dhcp_optimization.py ← 手工 DHCP 压测（需真网卡 + scapy + 管理员）
│
└── xml文件信息/                   ← NIICA XML 样例（文件对话框的初始目录）
    └── 附件2-XML文件示例/
```

**打包产物**（`build_release.py` 生成，**固定输出到交付根的 `Release/` 下**，不在版本库里）：onefile → `Release/CM941Sim_v<版本>.exe`（单文件）；onedir → `Release/CM941Sim/CM941Sim_v<版本>.exe` + `_internal/`。
实测体积：onefile **16.8 MB**；onedir `_internal` 25.4 MB + exe 5.8 MB = **31.3 MB**。

---

## 2. 环境准备

推荐直接用主路径下已建好的虚拟环境（依赖已装齐）：

```bat
:: 主路径 CM941Sim\ 下已有 .venv
CM941Sim\.venv\Scripts\python.exe --version

:: 从零重建：
python -m venv CM941Sim\.venv
CM941Sim\.venv\Scripts\python.exe -m pip install -r CM941Sim\source\requirements.txt
```

依赖分三类（见 `requirements.txt` 注释）：运行用 `scapy`、打包用 `pyinstaller`+`pillow`、
生成文档用 `markdown`。

> 另外需要 **Npcap**（Windows 抓包驱动）：它不在 pip 依赖里，但 scapy 抓包/发 ARP 包必须有它。
> 程序需要**管理员权限**运行（scapy 抓包 + 改网卡 IP）。

---

## 3. 常用操作

### 3.1 从源码启动界面

```bat
python scripts\run_gui.py
```

或直接双击 `scripts\启动GUI.bat`（会先检查/安装依赖）。

### 3.2 跑离线回归测试

```bat
python tests\test_optimizations.py
```

304 项，**不需要 scapy、不需要管理员权限**，约十几秒。覆盖：日志轮转、DHCP 续约退避、
Modbus 分帧/异常码、TCP 重传保护、设备清单持久化、前后端分层边界、目录结构与路径锚点、
静态名字解析（防 `NameError`）、**GUI 冷启动冒烟**（真起一次界面，无桌面环境自动跳过）、**DHCP 共享嗅探器分发**（12 台只开 2 个嗅探器、按目的 IP 精确分发）、
**延迟响应调度分片**（按连接分片、同连接保序、周期统计）等。

需要真网卡的手工压测另见 `python tests\test_dhcp_optimization.py`。

**真机回归**（需真网卡 + 管理员 + 真对端）开工前先跑环境自检：`python scripts\check_test_env.py --iface 以太网`，
逐项步骤、判定阈值与记录表见 `docs\真机回归清单.md`。

### 3.3 打包发布

```bat
:: 双击 scripts\build_release.bat，或（产物固定输出到交付根 Release\）：
python scripts\build_release.py              :: onedir（默认）：Release\CM941Sim\ 下 exe + _internal
python scripts\build_release.py --onefile    :: onefile：Release\CM941Sim_v<版本>.exe，没有 _internal
python scripts\build_release.py --no-clean   :: 增量打包
```

版本号自动来自 `src/version.py`。两种形态实测对照（同一份源码、同一台机）：

| | onedir（默认） | onefile |
|---|---|---|
| 产物 | `Release\CM941Sim\CM941Sim_v1.0.26.exe` + `_internal\` | `Release\CM941Sim_v1.0.26.exe` |
| 体积 | exe 5.8 MB + `_internal` 25.4 MB（75 文件）= **31.3 MB** | **16.8 MB**（单文件） |
| 出窗口 | **0.75 s**（热启动） | **1.04 ~ 1.42 s** |
| 分发 | exe 与 `_internal\` **必须同级同目录**，只拷 exe 跑不起来 | 拷一个文件即可 |
| 运行时 | 直接加载 `_internal\` 里的库 | 每次启动解压到 `%TEMP%\_MEIxxxx`，正常退出自动删除 |

**怎么选**：要"一个文件、不会丢"就 `--onefile`；要启动最快、且接受目录分发就用 onedir。
onefile 两个注意点：① `%TEMP%` 需约 25 MB 空间；② 进程被**强杀**（任务管理器/crash）时父进程来不及清理，
会残留一个 `_MEIxxxx` 目录（下次正常退出不会补删，需手工清）。

> `_internal\` 里装的是 **Python 解释器本体 + Tcl/Tk 运行时**（`python314.dll` 14.1 MB、
> `tcl90.dll`+`tcl9tk90.dll` 5.3 MB、标准库 `base_library.zip` 1.3 MB 等），**没有它 exe 起不来**。
> 想不要这个目录，只有 `--onefile`（把它打包进去）或要求目标机自装 Python（那就不必发 exe 了）。

### 3.4 改文档

```bat
:: 编辑 docs\*.md，然后生成 HTML（"帮助"菜单和打包用的是 HTML）
python scripts\convert_markdown_to_html.py
```

### 3.5 无界面跑后端（HTTP 接口）

```bat
set PYTHONPATH=src
python -m adapters.http_api --port 8788
:: 然后 GET /contract 看接口清单，POST /rpc 调接口
```

---

## 4. 几个必须知道的约定

| 约定 | 说明 |
|---|---|
| **前后端严格分层** | 前端（`sim_gui.py`）只能 `from core.api import ...`；不得 import 后端子模块、不得直接改 `device` 的字段、不得碰 `server_instance`。规则由 `tests/test_optimizations.py::test_layering` 自动拦截 |
| **接口互联** | 所有能力都经 `BackendAPI`（`src/core/api.py`），契约登记在 `src/core/rpc.py`；换前端（tkinter / Web / 命令行）接口不变 |
| **能复用就复用** | 分帧、日志、持久化、XML 互转都是单一实现，两条链路（静态/DHCP）共用 |
| **版本单一来源** | 只改 `src/version.py`；界面标题、exe 属性、文件名三处自动一致 |
| **路径以项目根为基准** | 所有脚本用 `ROOT = dirname(dirname(__file__))`，不许假定"我和源码同级"。`test_layout` 会验证 |
| **日志** | 写在**程序所在目录**下 cm941sim.log（打包版=exe 同目录），20MB × 5 份轮转 |
| **网卡 IP 登记表** | cm941sim_added_ips.json（与日志同目录）：只记录"后端自己加到网卡上的 IP"，重启后仍认得；删设备/退出清理只动这些 IP，用户手工配的不碰 |

---

## 5. 故障排查

| 现象 | 处理 |
|---|---|
| 启动报缺少模块 | `pip install -r requirements.txt`；确认 `src/` 完整 |
| 抓不到包 / 建不了 DHCP 设备 | 确认装了 Npcap，且**以管理员身份**运行 |
| 改了文档但界面里没变 | 跑 `python scripts\convert_markdown_to_html.py` 重新生成 HTML |
| 打包后找不到手册 | 确认 `docs\用户手册.html` 存在；spec 的 datas 从 `docs/` 取，目标平铺到包根 |
| 想让 `_internal` 更小 | `scripts/CM941Sim.spec` 的 `EXCLUDES` 已排除 numpy/matplotlib/PIL 等；改完**必须**重新打包并回归 DHCP/静态收发、XML 导入导出、帮助菜单 |

---

## 6. 相关文档

- 使用说明（面向使用者）：`docs/用户手册.md`
- 分层架构与边界规则：`docs/架构说明.md`
- 改动记录与原因：`docs/源码优化说明.md`
- 需求与开发守则：`docs/工作守则.md`
- 交付目录与已知问题清单：上层目录的 `使用说明.md` / `优化建议.md`
