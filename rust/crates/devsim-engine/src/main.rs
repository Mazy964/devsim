//! devsim 入口：HTTP API + 引擎装配（阶段1-D①）。
//!
//! 用法：
//!   devsim serve                       sim 模式：假 DHCP 服务器，内存闭环（本机预验证）
//!   devsim serve --native --nic <名> --mac <MAC>   实网段（--features native 构建）
//!
//! 硬约束 C5：tokio current_thread（wpcap.dll × multi_thread runtime = AV，见 SPIKE_t10）。
//! 数据面（引擎 tick）在独立 std 线程；HTTP 只碰 EngineRegistry。

use devsim_engine::engine::registry::EngineRegistry;
use devsim_engine::runtime::{sim::FakeDhcpServer, RuntimeConfig};
#[cfg(feature = "native")]
use std::net::Ipv4Addr;

use std::io::Write as _;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }
fn now_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }
fn now_nanos() -> u128 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0) }

fn parse_mac(s: &str) -> [u8; 6] {
    let p: Vec<&str> = s.split(|c| c == ':' || c == '-').collect();
    let mut m = [0u8; 6];
    for (i, x) in p.iter().enumerate() {
        m[i] = u8::from_str_radix(x, 16).unwrap_or_else(|e| panic!("bad mac: {e}"));
    }
    m
}

/// t29/TC-035042：解析 --mac-override 参数 "<device_id>:<MAC>"。
/// 仅按首个冒号分隔（MAC 本身含冒号）；device_id 从 1 起。
/// t29/TC-035042 + S492：--mac-override 解析（支持名字寻址与多台）。
///   · 数值（向后兼容）：`<device_id>:<MAC>`，从 1 起；
///   · 名字（S492 新增）：`Device0142:<MAC>`，与 hostname 同源（0 起 idx），内部映射 device_id = idx + 1；
///   · 多台：逗号分隔，如 `Device0142:02:00:9a:00:01:42,Device0143:02:00:9a:00:01:43`。
fn parse_mac_override(spec: &str) -> Result<Vec<(u32, [u8; 6])>, String> {
    let mut out = Vec::new();
    for item in spec.split(',') {
        let item = item.trim();
        if item.is_empty() { continue; }
        out.push(parse_one_override(item)?);
    }
    if out.is_empty() { return Err("未解析出任何 --mac-override 条目".into()); }
    Ok(out)
}

/// S492：单条 `<device_id|DeviceNNNN>:<MAC>` 解析。
fn parse_one_override(spec: &str) -> Result<(u32, [u8; 6]), String> {
    let (id_s, mac_s) = spec.split_once(':').ok_or("缺少 device_id:MAC 分隔冒号")?;
    let key = id_s.trim();
    let id: u32 = if key.len() > 6 && key[..6].eq_ignore_ascii_case("device") {
        let idx: u32 = key[6..].trim().parse().map_err(|e| format!("bad Device<idx>: {e}"))?;
        idx + 1
    } else {
        key.parse().map_err(|e| format!("bad device_id: {e}"))?
    };
    if id == 0 { return Err("device_id 从 1 起（Device0000 => device_id=1）".into()); }
    let parts: Vec<&str> = mac_s.split(|c| c == ':' || c == '-').collect();
    if parts.len() != 6 { return Err(format!("MAC 需 6 段，实际 {}", parts.len())); }
    let mut mm = [0u8; 6];
    for (i2, p) in parts.iter().enumerate() {
        mm[i2] = u8::from_str_radix(p, 16).map_err(|e| format!("bad mac byte: {e}"))?;
    }
    if mm.iter().all(|&b| b == 0) { return Err("全零 MAC 不允许".into()); }
    if (mm[0] & 1) != 0 { eprintln!("[mac-override] WARN: {} 是组播位 MAC（bit0=1）", spec); }
    Ok((id, mm))
}

/// 运行态输出目录（heartbeat.log / rust_leases.json 统一落这里，不污染 workspace 根）。
const RUNSTATE_DIR: &str = "runstate";

fn heartbeat_path() -> String {
    format!("{RUNSTATE_DIR}/heartbeat.log")
}

/// t13 加固：独立心跳线程，每秒落 heartbeat.log（seq/UTC/alive 计数）。
/// engine 被杀时心跳戛然而止即可判定死亡时刻；优雅退出（axum 返回）写 clean-exit。
static HEARTBEAT_ALIVE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// F4：tick 线程退出置位——heartbeat 线程检测到即写 clean-exit（exit(0) 前置）。
static HEARTBEAT_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// F4：优雅停机时由 tick 线程在 exit(0) 前直接补写 clean-exit 行（进程即将退出，
/// heartbeat 线程来不及轮询标志，因此同步写）。
fn write_clean_exit() {
    HEARTBEAT_STOP.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = std::fs::create_dir_all(RUNSTATE_DIR);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(heartbeat_path()) {
        let utc = now_unix();
        let _ = f.write_all(format!("utc={utc} clean-exit\n").as_bytes());
    }
}

fn spawn_heartbeat_logger(alive: &'static std::sync::atomic::AtomicU64) {
    std::thread::spawn(move || {
        let mut seq = 0u64;
        let mut last_alive = 0u64;
        loop {
            seq += 1;
            let a = alive.load(std::sync::atomic::Ordering::Relaxed);
            let utc = now_unix();
            let line = format!("seq={seq} utc={utc} alive={a}{}\n",
                if a == last_alive { " STALLED" } else { "" });
            last_alive = a;
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(heartbeat_path()) {
                let _ = f.write_all(line.as_bytes());
            }
            if seq >= 86400 || HEARTBEAT_STOP.load(std::sync::atomic::Ordering::Relaxed) { break; }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(heartbeat_path()) {
            let _ = f.write_all(format!("seq={seq} utc={} clean-exit\n", now_unix()).as_bytes());
        }
    });
}

/// native 引擎 tick 循环。收到**停机钩子**信号（S502b 起只由 system.shutdown 触发；
/// devices.stop_all 不再发该信号）时执行 shutdown_flush（发 RELEASE + 冲刷 pcap 队列）
/// 后退出循环；否则永不返回。
#[cfg(feature = "native")]
fn native_engine_loop(
    mut nl: devsim_engine::runtime::native::NativeLoop,
    t0: u64,
    dev_count: usize,
    stop_rx: std::sync::mpsc::Receiver<()>,
) {
    let mut reported = false;
    let mut last_heart = 0u64;
    loop {
        // S502b：system.shutdown 优雅停机——tick 线程内发 RELEASE + 冲刷 pcap 队列后退出
        // （shutdown_flush 全程在持有 pcap 句柄的线程上跑，C1 未破）
        if stop_rx.try_recv().is_ok() {
            nl.shutdown_flush();
            // H1（v27 实测）：flush 完成后必须**强制退出**——两条路径都会挂死：
            // no-api：main join 返回后 serve() 继续 block_on axum（永不退出）；
            // API：main 本就停在 block_on；heartbeat 线程最长跑 24h。
            // 有界等待让 NPF 驱动把 TX 缓冲落盘，然后整进程退出（进程退出 =
            // run_guarded 判定轮次结束的依据；exit 跳过析构由 OS 统一回收句柄）。
            std::thread::sleep(std::time::Duration::from_millis(200));
            write_clean_exit(); // F4：exit(0) 前补写 clean-exit
            std::process::exit(0);
        }
        let stats = nl.tick(now_ms().saturating_sub(t0), now_unix());
        HEARTBEAT_ALIVE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let el = now_ms().saturating_sub(t0);
        if stats.bound == dev_count && !reported {
            reported = true;
            println!("[native] {}/{} 台 DHCP Bound（拓扑就绪，耗时 {} ms）", stats.bound, dev_count, now_ms().saturating_sub(t0));
        }
        if el / 5000 != last_heart {
            last_heart = el / 5000;
            nl.add_arp(stats.arp_replies as u64); println!("[native] t={el}ms bound={} queued={} sent={} arp={} drained={} fed={} rx_err={} drop_normal={} evict_crit={} noip={} grace={} reap={} rebind={}", stats.bound, stats.queued_frames, nl.sent_total(), nl.arp_total(), nl.drained_total(), nl.fed_total(), nl.rx_errors(), nl.dropped_normal_full(), nl.evicted_for_critical(), stats.noip, stats.grace, stats.reap, stats.rebind);
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

fn serve(port: u16, native: Option<String>, nic_mac: Option<String>, devices: usize, no_api: bool, rate: Option<f64>, dual: Option<bool>, dual_delay: Option<u64>, mac_overrides: std::collections::HashMap<u32, [u8; 6]>, devices_file: Option<String>) {
    // G2（t26）：--devices-file 导入设备表（与 --devices 互斥，由 main 侧校验）。
    let device_table = match &devices_file {
        Some(p) => Some(devsim_engine::persist::load_devices_file(p).unwrap_or_else(|e| {
            eprintln!("[devices-file] {e}");
            std::process::exit(2);
        })),
        None => None,
    };
    let devices = match &device_table {
        Some(tbl) => tbl.len(),
        None => devices,
    };
    let mut cfg = RuntimeConfig {
        device_count: devices,
        rate_per_sec: rate.unwrap_or(20.0), // F3：1024 档用 --rate 150+，否则准入窗口 51s 就绪必超判据
        ..RuntimeConfig::default()
    };
    // t29/TC-035042 测试钩子：--mac-override <device_id>:<MAC>（可重复）。
    // 空 map = 默认派生 MAC，行为不变。设备以新 MAC 走全新 DHCP DORA/建连；
    // 旧 MAC 的缓存租约不复用（LeaseCache 按 MAC 键控），旧 IP 由网关侧
    // S436/S440 回收机制自然处理。
    cfg.mac_overrides = mac_overrides;
    cfg.device_table = device_table;
    for (id, m) in &cfg.mac_overrides {
        println!("[mac-override] device_id={id} mac={:02x?}（TC-035042 换 MAC 建连钩子）", m);
        for i in 0..cfg.device_count {
            if (i as u32 + 1) == *id { continue; }
            if cfg.mac_of(i) == *m {
                eprintln!("[mac-override] WARN: device {id} 的 MAC 与 device {} 的派生 MAC 冲突", i + 1);
            }
        }
    }
    if let Some(v) = dual { cfg.dhcp.dual_enabled = v; }
    if let Some(v) = dual_delay { cfg.dhcp.dual_delay_ms = v; }
    let registry = Arc::new(EngineRegistry::new());
    /* t32/035748：外部注入帧队列 —— RPC devices.force_renew 往这里塞 FORCERENEW，
       sim 循环每 tick 取走并喂进状态机（与真实收包同一条路径）。 */
    let inject_q: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    /* t40/G3~G6：设备控制命令队列 + 运行态标志（RPC 入队 → tick 线程应用到 Assembly） */
    let cmd_q: std::sync::Arc<std::sync::Mutex<Vec<devsim_engine::runtime::DeviceCmd>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let dev_flags: devsim_engine::runtime::DeviceFlagsMap =
        std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    /* t46/A：native 出站注入队列（devices.force_renew → NativeLoop::tick drain → pcap 发线上） */
    let tx_inject: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

    // S502b：优雅停机信号通道（**只由 HTTP system.shutdown 触发**；devices.stop_all
    // 只停设备、不发该信号）。run_guarded kill 无 ctrlc ⇒ system.shutdown 是 RELEASE
    // 优雅路径唯一入口。shutdown_flush 经 stop_rx 在 tick 线程执行，全程持有 pcap 句柄（C1 未破）。
    #[cfg(feature = "native")]
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    if let Some(ref nic_name) = native {
        #[cfg(feature = "native")]
        {
            let nic_mac = nic_mac.clone().expect("--native 需要 --mac <设备MAC>");
            let nic = devsim_engine::net::capture::NicParams {
                name: nic_name.clone(),
                mac: parse_mac(&nic_mac),
                ipv4: std::net::Ipv4Addr::new(192, 168, 101, 250),
                mtu: 1500,
            };
            let _ = &nic_name;
            /* t40b：native 也接同一条控制命令队列（freeze/unfreeze 在 native 生效） */
            let mut assembly = devsim_engine::runtime::EngineAssembly::new(cfg.clone(), registry.clone(), now_ms(), now_unix(), now_nanos());
            assembly.set_cmd_queue(cmd_q.clone());
            assembly.set_dev_flags(dev_flags.clone());
            let queue = assembly.queue.clone();
            let txi = tx_inject.clone();   /* t46/A：传给两个 spawn 分支里的 NativeLoop */
            spawn_heartbeat_logger(&HEARTBEAT_ALIVE);
            let t0 = now_ms();
            let dev_count = cfg.device_count;
            // t13 军规①：no_api 与 API 模式下 tick loop 均跑在 16MB 栈的
            // engine-tick 工作线程；no-api 时主线程只 join。
            // F8（rev-t14）如实描述线程数：no-api 全进程共 **3 线程** =
            // main(join) + engine-tick-main(16MB) + heartbeat —— 并非注释此前声称的
            // "全进程单线程"。C1 未破：pcap rx(drain)/tx(sendpacket)/栈 poll 全在
            // tick 线程（跨线程 pcap = 0xC0000005，t11）；heartbeat 只写文件。
            if no_api {
                println!("[native] no-api 模式：3 线程 = main(join) + engine-tick-main(16MB) + heartbeat；pcap rx/tx/poll 全在 tick 线程（C1）");
                let j = std::thread::Builder::new()
                    .name("engine-tick-main".into())
                    .stack_size(16 * 1024 * 1024) // F2：no-api 也走大栈
                    .spawn(move || {
                        // F6（C1 严格化）：pcap 句柄在使用线程上创建
                        let mut nl = devsim_engine::runtime::native::NativeLoop::open(nic, assembly, queue, 4096)
                            .unwrap_or_else(|e| panic!("open native failed: {e}"));
                        nl.set_tx_inject(txi.clone());   /* t46/A：FORCERENEW 出站注入 */
                        native_engine_loop(nl, t0, dev_count, stop_rx)
                    })
                    .expect("spawn engine-tick-main");
                let _ = j.join();
            } else {
                std::thread::Builder::new()
                    .name("engine-tick".into())
                    .stack_size(16 * 1024 * 1024)
                    .spawn(move || {
                        // F6（C1 严格化）：pcap 句柄在使用线程上创建（API 模式同口径）
                        let mut nl = devsim_engine::runtime::native::NativeLoop::open(nic, assembly, queue, 4096)
                            .unwrap_or_else(|e| panic!("open native failed: {e}"));
                        nl.set_tx_inject(txi.clone());   /* t46/A：FORCERENEW 出站注入 */
                        native_engine_loop(nl, t0, dev_count, stop_rx)
                    })
                    .expect("spawn engine-tick");
            }
        }
        #[cfg(not(feature = "native"))]
        {
            let _ = (nic_name, nic_mac);
            /* t62：未编入 native 时给出可读错误（原为 panic，现场只看到 backtrace） */
            eprintln!("错误：本 devsim 二进制未编入 native 能力（pcap/实网收发）。");
            eprintln!("      请用发布命令重建：cargo build --release --features native --target-dir target\\t62");
            eprintln!("      自检：devsim.exe --help 应显示 --native；或见 scripts/release_devsim.ps1");
            std::process::exit(2);
        }
    } else {
        let mut assembly = devsim_engine::runtime::EngineAssembly::new(cfg.clone(), registry.clone(), now_ms(), now_unix(), now_nanos());
        /* t40：把 RPC 控制命令队列 / 运行态标志接到本 Assembly（sim 分支） */
        assembly.set_cmd_queue(cmd_q.clone());
        assembly.set_dev_flags(dev_flags.clone());
        let mut addr_map = std::collections::HashMap::new();
        for (_id, mac, ip, _name) in cfg.device_list() {
            addr_map.insert(mac, ip);
        }
        let server = FakeDhcpServer {
            server_ip: cfg.server_ip,
            server_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0xfe],
            lease_secs: cfg.lease_secs,
            ack_reboot: true,
            addr_map,
        };
        let mut sim = devsim_engine::runtime::sim::SimLoop { assembly, server, dropped_unicast: 0, inject: Some(inject_q.clone()) };
        let dev_count = cfg.device_count;
        let t0 = now_ms();
        std::thread::spawn(move || {
            let mut reported = false;
            loop {
                let stats = sim.tick(now_ms().saturating_sub(t0), now_unix());
                if stats.bound == dev_count && !reported {
                    reported = true;
                    println!("[sim] {}/{} 台 DHCP Bound（拓扑就绪）", stats.bound, dev_count);
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
    }

    // C5：current_thread
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio ct runtime");
    let mut st = devsim_engine::api::AppState::new(registry);
    st.cmd_q = cmd_q.clone();          /* t40：与 Assembly 共享同一条队列 */
    st.dev_flags = dev_flags.clone();  /* t40：status.frozen/marked 来源 */
    st.tx_inject = tx_inject.clone();  /* t46/A：native FORCERENEW 出站注入 */
    st.set_native(native.is_some());   /* t40：native 明确拒绝 sim-only RPC */
    let state = Arc::new(st);
    state.set_inject_queue(inject_q.clone());   /* t32：RPC devices.force_renew 用 */
    // S502b：native 模式注入**优雅停机钩子**（只被 system.shutdown 调用；发信号给 tick
    // 线程执行 shutdown_flush）。sim 模式不注入（system.shutdown 如实回报 shutdown:false）。
    #[cfg(feature = "native")]
    if native.is_some() {
        state.set_shutdown_hook(Box::new(move || {
            let _ = stop_tx.send(());
        }));
    }
    let mode = if native.is_some() { "native" } else { "sim" };
    println!("devsim serve on 0.0.0.0:{port} mode={mode}");
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.expect("bind");
        axum::serve(listener, devsim_engine::api::router(state)).await.unwrap();
    });
}


fn main() {
    // F2（kimi-crash）：panic 落 panic.log——tick 线程 panic 是『静默半死』的取证缺口
    std::panic::set_hook(Box::new(|info| {
        let utc = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        let msg = format!("[panic] utc_ms={utc} {info}\n");
        let _ = std::fs::write("panic.log", &msg);
        eprint!("{msg}");
    }));
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("serve") => {
            let mut port = 8788u16;
            let mut native = None;
            let mut nic_mac = None;
            let mut devices_arg: Option<usize> = None;
            let mut devices_file: Option<String> = None;
            let mut no_api = false;
            let mut rate: Option<f64> = None;
            let mut dual: Option<bool> = None;
            let mut dual_delay: Option<u64> = None;
            let mut mac_overrides: std::collections::HashMap<u32, [u8; 6]> = std::collections::HashMap::new();
            #[cfg(feature = "native")]
            devsim_engine::av_guard::install();
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--port" => { port = args.get(i + 1).and_then(|p| p.parse().ok()).unwrap_or(8788); i += 2; }
                    "--native" => { native = Some(String::new()); i += 1; }
                    "--nic" => { native = Some(args.get(i + 1).cloned().unwrap_or_default()); i += 2; }
                    "--mac" => { nic_mac = args.get(i + 1).cloned(); i += 2; }
                    "--devices" => { devices_arg = args.get(i + 1).and_then(|p| p.parse().ok()); i += 2; }
                    // G2（t26）：--devices-file <path> 从 devices.json 导入设备表（与 --devices 互斥）
                    "--devices-file" => { devices_file = args.get(i + 1).cloned(); i += 2; }
                    "--no-api" => { no_api = true; i += 1; }
                    "--rate" => { rate = args.get(i + 1).and_then(|p| p.parse().ok()); i += 2; }
                    "--no-dual-lease" => { dual = Some(false); i += 1; }
                    "--dual-delay-ms" => { dual_delay = args.get(i + 1).and_then(|p| p.parse().ok()); i += 2; }
                    // t29/TC-035042：--mac-override <device_id>:<MAC>（可重复，device_id 从 1 起）。
                    // 仅按 <首个冒号> 分隔——MAC 本身含冒号。示例：--mac-override 5:02:11:22:33:44:55
                    "--mac-override" => {
                        let spec = args.get(i + 1).cloned().unwrap_or_default();
                        match parse_mac_override(&spec) {
                            Ok(list) => { for (id, m) in list { mac_overrides.insert(id, m); } }
                            Err(e) => { eprintln!("--mac-override 参数错误: {e}（格式 <device_id>:<MAC> 或 DeviceNNNN:<MAC>，多台逗号分隔）"); std::process::exit(2); }
                        }
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            if native.is_some() && nic_mac.is_none() {
                eprintln!("--native 需要 --mac <设备MAC>（BPF exclude_self 用）");
                std::process::exit(2);
            }
            if devices_arg.is_some() && devices_file.is_some() {
                eprintln!("--devices 与 --devices-file 互斥：二选一（台数以文件为准）");
                std::process::exit(2);
            }
            serve(port, native, nic_mac, devices_arg.unwrap_or(50), no_api, rate, dual, dual_delay, mac_overrides, devices_file);
        }
        _ => {
            println!("devsim");
            println!("  serve [--port N]                                      sim 模式（本机预验证）");
            println!("  serve --native --nic <名> --mac <MAC> [--port N] [--devices N]  实网段（--features native 构建）");
            println!("  serve ... --mac-override <device_id>:<MAC>（可重复）        t29/TC-035042：指定设备改 MAC（device_id 从 1 起）");
        }
    }
}