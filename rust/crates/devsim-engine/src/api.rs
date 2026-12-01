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
}

impl AppState {
    pub fn new(registry: Arc<EngineRegistry>) -> Self {
        Self {
            registry,
            memories: std::sync::Mutex::new(HashMap::new()),
            shutdown_hook: std::sync::Mutex::new(None),
            started_at: std::time::Instant::now(),
            inject: std::sync::Mutex::new(None),
        }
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
        /* t32/035748：向指定设备注入一个 DHCPFORCERENEW（RFC 3203）—— 台架单测用。
           正式场景应由网关发；这里只为在纯引擎环境里验证从站侧行为。 */
        "devices.force_renew" => {
            let id = get_u32("device_id").ok_or("params.device_id required")?;
            let q = st.inject.lock().unwrap().clone()
                .ok_or("inject queue not available (sim serve only; native 模式请由网关触发)")?;
            let cfgs = st.registry.configs();
            let cfg = cfgs.into_iter().find(|c| c.device_id == id)
                .ok_or_else(|| format!("device {id} not found"))?;
            let xid = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos()).unwrap_or(1)) | 1;
            let frame = crate::proto::dhcp::build_force_renew(cfg.mac, xid);
            q.lock().unwrap().push(frame);
            Ok(json!({ "injected": true, "device_id": id, "xid": xid,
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