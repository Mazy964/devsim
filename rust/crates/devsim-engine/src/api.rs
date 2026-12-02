//! 最小 HTTP API（axum）。契约对齐 core/rpc.py dispatch 风格：
//! POST /rpc { method, params }，支持 devices.start / devices.stop /
//! devices.start_all / devices.stop_all / system.shutdown / status / memory.read / memory.write。
//! 返回 {ok:true, result} / {ok:false, error:{code,message}}（rpc.py RpcError 对应物）。

use crate::engine::registry::{DeviceConfig, EngineRegistry};
use crate::sim::memory::{self, MemoryHandle};
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub struct AppState {
    pub registry: Arc<EngineRegistry>,
    pub memories: std::sync::Mutex<HashMap<u32, MemoryHandle>>,
    /// 优雅停机钩子（**只由 system.shutdown 触发**，devices.stop_all 不再触发）。
    /// native 模式由 main.rs serve 注入（向 engine tick 线程发停机信号，tick 线程执行
    /// shutdown_flush：发 RELEASE → 冲刷 pcap 队列 → 退出 tick 循环）。sim 模式为 None。
    /// S502b 语义拆分：devices.stop_all = 只停设备；system.shutdown = 停进程（唯一入口）。
    pub shutdown_hook: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// G1（t26）：serve 启动时刻（/status.elapsed_s 的基准）。
    pub started_at: std::time::Instant,
    /// t32/035748：外部注入帧队列（sim 模式由 main 注入 SimLoop；None = 不可注入）。
    /// RPC devices.force_renew 用它把 FORCERENEW 送进引擎的收包路径。
    pub inject: std::sync::Mutex<Option<std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>>>,
    /// t40：native 模式标志（force_renew / add / remove / set_name / freeze 等在 native 明确报不支持）
    pub native: bool,
    /// t40：设备控制命令队列（sim 由 main 接到 EngineAssembly::set_cmd_queue）
    pub cmd_q: std::sync::Arc<std::sync::Mutex<Vec<crate::runtime::core_asm::DeviceCmd>>>,
    /// t40：设备运行态标志（tick 线程回写，/status 读取 frozen/marked）
    pub dev_flags: crate::runtime::core_asm::DeviceFlagsMap,
    /// t46/A：native 出站注入队列（devices.force_renew 用）。sim 模式不走这里。
    pub tx_inject: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl AppState {
    pub fn new(registry: Arc<EngineRegistry>) -> Self {
        Self {
            registry,
            memories: std::sync::Mutex::new(HashMap::new()),
            shutdown_hook: std::sync::Mutex::new(None),
            started_at: std::time::Instant::now(),
            inject: std::sync::Mutex::new(None),
            native: false,
            cmd_q: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            dev_flags: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
            tx_inject: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// t40：标记 native 模式（main 在 serve 时设置）。
    pub fn set_native(&mut self, native: bool) { self.native = native; }

    /// t40：入队一条设备控制命令（tick 线程下一拍应用）。
    /// 队列 Arc 通过 pub cmd_q 暴露 —— main 把同一份交给 EngineAssembly::set_cmd_queue。
    fn push_cmd(&self, cmd: crate::runtime::core_asm::DeviceCmd) {
        self.cmd_q.lock().unwrap().push(cmd);
    }

    /// t32：注入「外部帧队列」（sim 模式的 SimLoop 每 tick 取走并喂进状态机）。
    pub fn set_inject_queue(&self, q: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        *self.inject.lock().unwrap() = Some(q);
    }

    /// A1：native serve 注入停机钩子（幂等：后注入覆盖前者）。
    pub fn set_shutdown_hook(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.shutdown_hook.lock().unwrap() = Some(hook);
    }

    /// A1：触发 stop_all 钩子（存在则先走 RELEASE 优雅路径）。
    fn fire_shutdown_hook(&self) {
        if let Some(h) = self.shutdown_hook.lock().unwrap().take() {
            h();
        }
    }

    /// S502b：是否注入了停机钩子（native 有、sim 无），供 system.shutdown 如实回报。
    fn has_shutdown_hook(&self) -> bool { self.shutdown_hook.lock().unwrap().is_some() }

    fn mem_for(&self, cfg: &DeviceConfig) -> MemoryHandle {
        let mut g = self.memories.lock().unwrap();
        g.entry(cfg.device_id)
            .or_insert_with(|| memory::DeviceMemory::shared(cfg.memory_size))
            .clone()
    }
}

#[derive(Deserialize)]
pub struct RpcRequest {
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Serialize)]
struct RpcErr {
    ok: bool,
    error: Value,
}

async fn rpc(State(st): State<Arc<AppState>>, Json(req): Json<RpcRequest>) -> Json<Value> {
    match rpc_impl(&st, &req.params, &req.method) {
        Ok(r) => Json(json!({ "ok": true, "result": r })),
        Err(e) => err(&e),
    }
}

fn err(msg: &str) -> Json<Value> {
    Json(serde_json::to_value(RpcErr {
        ok: false,
        error: json!({ "code": 1, "message": msg }),
    })
    .unwrap())
}

/// 同步契约实现（examples/selftest 使用；HTTP handler 是它的薄包装）。
pub fn rpc_impl_for_test(st: &AppState, params: &Value, method: &str) -> Result<Value, String> {
    rpc_impl(st, params, method)
}

/// t40/G6：MAC 文本（aa:bb:cc:dd:ee:ff / aabb.ccdd.eeff）→ 6 字节。
fn parse_mac_str(s: &str) -> Result<[u8; 6], String> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return Err(format!("params.mac 非法（需 12 位十六进制）: {s}"));
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("params.mac 非法: {e}"))?;
    }
    Ok(out)
}

fn rpc_impl(st: &AppState, params: &Value, method: &str) -> Result<Value, String> {
    use proto::modbus::RegisterBank;
    let get_u32 = |k: &str| params.get(k).and_then(|v| v.as_u64()).map(|v| v as u32);
    let cfg_of = |id: u32| st.registry.configs().into_iter().find(|c| c.device_id == id);
    match method {
        "devices.start" => {
            let id = get_u32("device_id").ok_or("params.device_id required")?;
            let cfg = cfg_of(id).ok_or_else(|| format!("device {id} not found"))?;
            let mem = st.mem_for(&cfg);
            let _ = memory::write_lock(&mem).write_single(0, 0); // sanity touch
            st.registry.start_device(id)?;
            Ok(json!({ "started": id }))
        }
        "devices.stop" => {
            let id = get_u32("device_id").ok_or("params.device_id required")?;
            st.registry.stop_device(id)?;
            Ok(json!({ "stopped": id }))
        }
        "devices.start_all" => Ok(json!({ "started": st.registry.start_all() })),
        /* t40/G3：冻结 / 解冻单台设备（冻结 = 收到帧不回，模拟挂死；status.frozen 可观测） */
        /* t40b：freeze/unfreeze **native 亦可用**（台架主路径需要造"设备挂死"）——
           native 与 sim 共用 EngineAssembly::tick，冻结点在放行/入帧路由/定时器三处，
           冻结只影响"不回帧/不主动发"，**租约计时照常推进**（到期语义不变）。
           其余 sim-only RPC（mark/renew/add/set_name/remove）保持 native 明示错误。 */
        "devices.freeze" | "devices.unfreeze" => {
            let id = get_u32("device_id").ok_or("params.device_id required")?;
            if cfg_of(id).is_none() { return Err(format!("device {id} not found")); }
            if method == "devices.freeze" {
                st.push_cmd(crate::runtime::core_asm::DeviceCmd::Freeze(id));
                Ok(json!({ "frozen": true, "device_id": id, "queued": true }))
            } else {
                st.push_cmd(crate::runtime::core_asm::DeviceCmd::Unfreeze(id));
                Ok(json!({ "frozen": false, "device_id": id, "queued": true }))
            }
        }
        /* t40/G4：向该设备注入 0x88B5 标记帧（换 MAC/接管测试用；最小版 = 置计数 + 线上可见） */
        "devices.mark" => {
            if st.native {
                return Err("devices.mark 仅 sim 模式可用（native 暂不支持）".to_string());
            }
            let id = get_u32("device_id").ok_or("params.device_id required")?;
            if cfg_of(id).is_none() { return Err(format!("device {id} not found")); }
            st.push_cmd(crate::runtime::core_asm::DeviceCmd::Mark(id));
            Ok(json!({ "marked": id, "ethertype": "0x88B5", "queued": true }))
        }
        /* t40/G5：立即续约（单台 / 全部）。未 Bound 的设备由 tick 侧记 skipped */
        "devices.renew" => {
            /* t46/A：native 也支持（cmd 队列在 native 已接线 → assembly 出站队列 → pcap） */
            let id = get_u32("device_id").ok_or("params.device_id required")?;
            if cfg_of(id).is_none() { return Err(format!("device {id} not found")); }
            st.push_cmd(crate::runtime::core_asm::DeviceCmd::Renew(vec![id]));
            Ok(json!({ "renew": [id], "queued": true }))
        }
        "devices.renew_all" => {
            /* t46/A：native 同 devices.renew */
            st.push_cmd(crate::runtime::core_asm::DeviceCmd::Renew(Vec::new()));
            Ok(json!({ "renew": "all", "queued": true }))
        }
        /* t40/G6：运行时设备表编辑（sim 受限版；native 明确不支持） */
        "devices.add" => {
            if st.native {
                return Err("devices.add 仅 sim 模式可用（native 需重起引擎改设备表）".to_string());
            }
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if name.is_empty() { return Err("params.name required".to_string()); }
            let mac_s = params.get("mac").and_then(|v| v.as_str()).ok_or("params.mac required")?;
            let mac = parse_mac_str(mac_s)?;
            let id = match get_u32("device_id") {
                Some(v) => v,
                None => st.registry.configs().iter().map(|c| c.device_id).max().unwrap_or(0) + 1,
            };
            let ipv4 = match params.get("ip").and_then(|v| v.as_str()) {
                Some(s) => s.parse::<std::net::Ipv4Addr>()
                    .map_err(|e| format!("params.ip 非法: {e}"))?,
                None => std::net::Ipv4Addr::new(10, 10, 10, 10),
            };
            let cfg = DeviceConfig { device_id: id, mac, ipv4, unit_id: 1, memory_size: 100 };
            st.push_cmd(crate::runtime::core_asm::DeviceCmd::Add(Box::new(cfg)));
            Ok(json!({ "added": id, "name": name, "queued": true }))
        }
        "devices.set_name" => {
            if st.native {
                return Err("devices.set_name 仅 sim 模式可用（native 需重起引擎改设备表）".to_string());
            }
            let id = get_u32("device_id").ok_or("params.device_id required")?;
            let name = params.get("name").and_then(|v| v.as_str()).ok_or("params.name required")?.to_string();
            st.push_cmd(crate::runtime::core_asm::DeviceCmd::SetName(id, name));
            Ok(json!({ "renamed": id, "queued": true }))
        }
        "devices.remove" => {
            if st.native {
                return Err("devices.remove 仅 sim 模式可用（native 需重起引擎改设备表）".to_string());
            }
            let id = get_u32("device_id").ok_or("params.device_id required")?;
            st.push_cmd(crate::runtime::core_asm::DeviceCmd::Remove(id));
            Ok(json!({ "removed": id, "queued": true }))
        }
        /* t32/035748：向指定设备注入一个 DHCPFORCERENEW（RFC 3203）—— 台架单测用。
           正式场景应由网关发；这里只为在纯引擎环境里验证从站侧行为。 */
        "devices.force_renew" => {
            /* t46/A：native 也有消费者了 —— NativeLoop::tick 每拍 drain tx_inject 并按 Critical
               压入出站队列（pcap 直接发线上），网关收到 FORCERENEW 后重做 DHCP。
               sim 仍走原地注入队列（喂进 SimLoop 的 inbound）。 */
            let id = get_u32("device_id").ok_or("params.device_id required")?;
            /* t46/A：native → 出站注入队列（pcap 直接发线上）；sim → 原地注入队列（喂 inbound） */
            let q = if st.native {
                st.tx_inject.clone()
            } else {
                st.inject.lock().unwrap().clone()
                    .ok_or("inject queue not available (sim serve only)")?
            };
            let cfgs = st.registry.configs();
            let cfg = cfgs.into_iter().find(|c| c.device_id == id)
                .ok_or_else(|| format!("device {id} not found"))?;
            let xid = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos()).unwrap_or(1)) | 1;
            let frame = crate::proto::dhcp::build_force_renew(cfg.mac, xid);
            q.lock().unwrap().push(frame);
            Ok(json!({ "injected": true, "transport": if st.native { "tx" } else { "sim-inbound" },
                       "device_id": id, "xid": xid,
                       "mac": cfg.mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"),
                       "ip": cfg.ipv4.to_string() }))
        }
        /* t32：每台设备的 FORCERENEW 统计（次数 / 最后时间） */
        "dhcp.state" => {
            let devs: Vec<_> = st.registry.configs().into_iter().map(|c| {
                let (n, last) = st.registry.force_renew_stats(c.device_id);
                json!({ "device_id": c.device_id, "forcerenew_rx": n, "last_forcerenew_unix": last })
            }).collect();
            Ok(json!({ "devices": devs }))
        }
        /* t46：native 注入/收包计数（sim 恒 0）—— FORCERENEW 是否真的上导线 / 是否收到外部 FORCERENEW */
        "devices.inject_stats" => Ok(json!({
            "inject_tx": crate::net::inject::inject_tx_total(),
            "native_rx_forcerenew": crate::net::inject::native_rx_forcerenew_total(),
            "mode": if st.native { "native" } else { "sim" },
        })),
        // S502b：语义拆分 —— devices.stop_all **只停设备**，不再触发进程停机
        // （S498G 定案：原实现把它注入成优雅停机钩子，任何脚本误调即 engine 自杀 → RPC 10061）。
        "devices.stop_all" => Ok(json!({
            "stopped": st.registry.stop_all(),
            // S502b 治理：显式回告语义 —— 只停设备，引擎继续；停进程必须走 system.shutdown
            // （native 由 system.shutdown 触发优雅停机：发 RELEASE + 冲刷 pcap 后再 exit）
            "note": "devices only; use system.shutdown to stop engine",
        })),
        // S502b：显式停进程入口（native 由 main.rs 注入 shutdown 钩子；sim 无钩子则如实回报 false）
        "system.shutdown" => {
            let had = st.has_shutdown_hook();
            st.fire_shutdown_hook();
            Ok(json!({ "shutdown": had, "note": if had { "engine shutting down" } else { "no shutdown hook (sim mode)" } }))
        }
        "status" | "system.status" => {
            // G1（t26）：/status 增强（**向后兼容**：running/device_count/devices 原样保留，只增字段）。
            //   bound_count = 已拿到地址（registry 状态 Running，由 core_asm 在 bound 置位时回调）
            //   ready       = 设备表非空 && 台数一致 && 全部 running
            //   elapsed_s   = 自 serve 启动的秒数
            //   devices[].ip = 该设备的配置地址（DeviceConfig.ipv4）
            Ok(status_json(&st))
        }
        "memory.read" => {
            let id = get_u32("device_id").ok_or("params.device_id required")?;
            let start = params.get("start").and_then(|v| v.as_u64()).ok_or("params.start required")? as u16;
            let count = params.get("count").and_then(|v| v.as_u64()).unwrap_or(1) as u16;
            let cfg = cfg_of(id).ok_or_else(|| format!("device {id} not found"))?;
            let mem = st.mem_for(&cfg);
            let vals = memory::read_lock(&mem)
                .read_range(start, count)
                .ok_or("out of range")?;
            Ok(json!({ "values": vals }))
        }
        "memory.write" => {
            let id = get_u32("device_id").ok_or("params.device_id required")?;
            let start = params.get("start").and_then(|v| v.as_u64()).ok_or("params.start required")? as u16;
            let values: Vec<u16> = params
                .get("values")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_u64().map(|x| x as u16)).collect())
                .ok_or("params.values required")?;
            let cfg = cfg_of(id).ok_or_else(|| format!("device {id} not found"))?;
            let mem = st.mem_for(&cfg);
            let n = values.len();
            memory::write_lock(&mem).write_multi(start, &values).map_err(|e| format!("{e:?}"))?;
            Ok(json!({ "written": n }))
        }
        m => Err(format!("unknown method: {m}")),
    }
}

async fn status(State(st): State<Arc<AppState>>) -> Json<Value> {
    // G1（t26）：GET /status 与 RPC status 共用同一份快照构造，避免两处口径漂移。
    Json(status_json(&st))
}

/// G1（t26）：/status 快照（RPC status 与 GET /status 共用）。
/// 向后兼容：running / device_count / devices 原样保留；只增 bound_count / ready / elapsed_s / devices[].ip。
fn status_json(st: &AppState) -> Value {
    let cfgs: HashMap<u32, std::net::Ipv4Addr> =
        st.registry.configs().into_iter().map(|c| (c.device_id, c.ipv4)).collect();
    /* t40：运行态标志快照（frozen/marked） */
    let flags: HashMap<u32, crate::runtime::core_asm::DeviceFlags> =
        st.dev_flags.lock().unwrap().clone();
    let snap: Vec<_> = st
        .registry
        .snapshot()
        .into_iter()
        .map(|(id, s)| {
            json!({
                "device_id": id,
                "status": s,
                "ip": cfgs.get(&id).map(|ip| ip.to_string()),
                /* t32/035748：FORCERENEW 计数与最后时间（0 表示从未收到） */
                "forcerenew_rx": st.registry.force_renew_stats(id).0,
                "last_forcerenew_unix": st.registry.force_renew_stats(id).1,
                /* t62/F1：DHCPNAK 计数（>0 说明曾弃址回 INIT） */
                "dhcp_nak_count": st.registry.dhcp_nak_count(id),
                /* t62-review m1：最后一次 NAK 的 unix 秒（0=从未） */
                "last_nak_unix": st.registry.dhcp_last_nak_unix(id),
                /* t40：冻结 / 标记计数（由 tick 线程回写） */
                "frozen": flags.get(&id).map(|f| f.frozen).unwrap_or(false),
                "marked": flags.get(&id).map(|f| f.marked).unwrap_or(0),
            })
        })
        .collect();
    let device_count = st.registry.device_count();
    let bound_count = snap
        .iter()
        .filter(|d| d.get("status").and_then(|s| s.as_str()) == Some("running"))
        .count();
    let all_running = !snap.is_empty() && snap.len() == device_count && bound_count == device_count;
    json!({
        "running": st.registry.running(),
        "device_count": device_count,
        "devices": snap,
        "bound_count": bound_count,
        "ready": device_count > 0 && all_running,
        "elapsed_s": st.started_at.elapsed().as_secs(),
        /* t46：FORCERENEW 注入/收包累计（native 判读用；sim 下 inject_tx 也计） */
        "inject_tx": crate::net::inject::inject_tx_total(),
        "native_rx_forcerenew": crate::net::inject::native_rx_forcerenew_total(),
        /* t14：SYN/ARP/发送侧观测（判定"网关 SYN 无应答"卡在哪一层） */
        "syn_seen": crate::net::counters::syn_seen(),
        "synack_queued": crate::net::counters::synack_queued(),
        "syn_pending_drop": crate::net::counters::syn_pending_drop(),
        "arp_hit": crate::net::counters::arp_hit(),
        "arp_miss": crate::net::counters::arp_miss(),
        "tx_queue_full": crate::net::counters::tx_queue_full(),
    })
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/rpc", post(rpc))
        .route("/status", get(status))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn state() -> Arc<AppState> {
        let reg = Arc::new(EngineRegistry::new());
        reg.add_device(DeviceConfig {
            device_id: 1,
            mac: [2, 0, 0, 0, 0, 1],
            ipv4: "192.168.101.100".parse().unwrap(),
            unit_id: 1,
            memory_size: 100,
        });
        Arc::new(AppState::new(reg))
    }

    async fn dispatch(app: &Router, body: Value) -> Value {
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/rpc")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// t40：设备控制 RPC 全量冒烟 —— 命令入队；native 明确报不支持。
    #[tokio::test]
    async fn t40_device_control_rpcs() {
        // sim：四类命令都要入队
        let st = state();
        let app = router(st.clone());
        for (m, p) in [
            ("devices.freeze", json!({ "device_id": 1 })),
            ("devices.unfreeze", json!({ "device_id": 1 })),
            ("devices.mark", json!({ "device_id": 1 })),
            ("devices.renew", json!({ "device_id": 1 })),
            ("devices.renew_all", json!({})),
            ("devices.set_name", json!({ "device_id": 1, "name": "Device0140" })),
            ("devices.remove", json!({ "device_id": 1 })),
        ] {
            let r = dispatch(&app, json!({ "method": m, "params": p })).await;
            assert_eq!(r["ok"], true, "{m} 应成功: {r}");
            assert_eq!(r["result"]["queued"], true, "{m} 应回报 queued: {r}");
        }
        // add（自动分配 id + 缺省 ip）
        let r = dispatch(&app, json!({ "method": "devices.add",
            "params": { "name": "Device0200", "mac": "02:00:9a:41:00:c8" } })).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["result"]["added"], 2, "id 应自增到 2: {r}");
        // 参数缺失 / 非法 MAC 要报错
        let r = dispatch(&app, json!({ "method": "devices.add", "params": { "name": "x" } })).await;
        assert_eq!(r["ok"], false, "{r}");
        let r = dispatch(&app, json!({ "method": "devices.add",
            "params": { "name": "x", "mac": "zz:zz" } })).await;
        assert_eq!(r["ok"], false, "{r}");
        // 队列里应累计到 8 条命令
        assert_eq!(st.cmd_q.lock().unwrap().len(), 8, "8 条命令应全部入队");

        // native：sim-only RPC 一律如实报不支持（t40/G5 守卫）
        let mut nat = AppState::new(std::sync::Arc::new(EngineRegistry::new()));
        /* t46/A：native 注册一台设备，才能覆盖 freeze / force_renew / renew 的正向路径 */
        nat.registry.add_device(DeviceConfig {
            device_id: 1,
            mac: [2, 0, 0, 0, 0, 1],
            ipv4: "192.168.101.100".parse().unwrap(),
            unit_id: 1,
            memory_size: 100,
        });
        nat.set_native(true);
        let txi = nat.tx_inject.clone();   /* t46/A：包在 Arc 之前留一份句柄用于断言 */
        let app = router(std::sync::Arc::new(nat));
        /* t40b：freeze/unfreeze 在 native 可用（台架主路径） */
        for m in ["devices.freeze", "devices.unfreeze"] {
            let r = dispatch(&app, json!({ "method": m, "params": { "device_id": 1 } })).await;
            assert_eq!(r["ok"], true, "{m} 在 native 应可用: {r}");
        }
        for m in ["devices.mark", "devices.remove"] {
            let r = dispatch(&app, json!({ "method": m, "params": { "device_id": 1 } })).await;
            assert_eq!(r["ok"], false, "{m} 在 native 必须报不支持: {r}");
            let msg = r["error"]["message"].as_str().unwrap_or("");
            assert!(msg.contains("sim"), "{m} 错误信息应说明 sim-only: {r}");
        }
        /* t46/A：native 的 force_renew 恢复可用（NativeLoop::tick 每拍 drain tx_inject 并发线上） */
        let r = dispatch(&app, json!({ "method": "devices.force_renew", "params": { "device_id": 1 } })).await;
        assert_eq!(r["ok"], true, "native 的 force_renew 应可用（t46/A）: {r}");
        assert_eq!(r["result"]["transport"], "tx", "native 必须走 tx 注入: {r}");
        assert_eq!(txi.lock().unwrap().len(), 1, "native 的 FORCERENEW 必须落进 tx_inject 队列");
        /* t46/A：renew / renew_all 也在 native 恢复（走 cmd 队列 → assembly → 出站队列 → pcap） */
        for m in ["devices.renew", "devices.renew_all"] {
            let p = if m.ends_with("all") { json!({}) } else { json!({ "device_id": 1 }) };
            let r = dispatch(&app, json!({ "method": m, "params": p })).await;
            let msg = r["error"]["message"].as_str().unwrap_or("");
            assert!(!msg.contains("sim"), "{m} 在 native 不得再报 sim-only: {r}");
        }
    }

    #[tokio::test]
    async fn rpc_lifecycle_and_memory_contract() {
        let app = router(state());
        let r = dispatch(&app, json!({ "method": "devices.start", "params": { "device_id": 1 } })).await;
        assert_eq!(r["ok"], true, "start failed: {r}");
        assert_eq!(r["result"]["started"], 1);

        let app = router(state());
        let r = dispatch(&app, json!({ "method": "memory.write", "params": { "device_id": 1, "start": 0, "values": [65534] } })).await;
        assert_eq!(r["ok"], true, "{r}");
        let r = dispatch(&app, json!({ "method": "memory.read", "params": { "device_id": 1, "start": 0, "count": 1 } })).await;
        assert_eq!(r["result"]["values"][0], 65534);
        let r = dispatch(&app, json!({ "method": "status" })).await;
        assert_eq!(r["result"]["device_count"], 1);
        // S502b 判据：devices.stop_all 只停设备（不触发停机），并能如实报告 system.shutdown 在 sim 模式无钩子
        let r = dispatch(&app, json!({ "method": "devices.stop_all" })).await;
        assert_eq!(r["result"]["stopped"], 1);
        assert!(r["result"].get("shutdown").is_none(), "stop_all 不得回报 shutdown：{r}");
        assert_eq!(r["result"]["note"], "devices only; use system.shutdown to stop engine", "stop_all 必须回告语义：{r}");
        let r = dispatch(&app, json!({ "method": "system.shutdown" })).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["result"]["shutdown"], false, "sim 模式应如实回报无钩子：{r}");
        // G1（t26）：/status 新字段 + 向后兼容
        let r = dispatch(&app, json!({ "method": "status" })).await;
        assert!(r["result"]["running"].is_boolean(), "旧字段 running 必须在：{r}");
        assert!(r["result"]["device_count"].is_number(), "旧字段 device_count 必须在：{r}");
        assert!(r["result"]["devices"].is_array(), "旧字段 devices 必须在：{r}");
        assert!(r["result"]["bound_count"].is_number(), "G1 新字段 bound_count 缺失：{r}");
        assert!(r["result"]["ready"].is_boolean(), "G1 新字段 ready 缺失：{r}");
        assert!(r["result"]["elapsed_s"].is_number(), "G1 新字段 elapsed_s 缺失：{r}");
        let dev0 = &r["result"]["devices"][0];
        assert!(dev0.get("ip").is_some(), "G1 每台必须有 ip 字段：{r}");
        let r = dispatch(&app, json!({ "method": "devices.start", "params": { "device_id": 99 } })).await;
        assert_eq!(r["ok"], false);
    }
}