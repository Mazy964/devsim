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
}

impl AppState {
    pub fn new(registry: Arc<EngineRegistry>) -> Self {
        Self { registry, memories: std::sync::Mutex::new(HashMap::new()), shutdown_hook: std::sync::Mutex::new(None) }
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
            let snap: Vec<_> = st
                .registry
                .snapshot()
                .into_iter()
                .map(|(id, s)| json!({ "device_id": id, "status": s }))
                .collect();
            Ok(json!({
                "running": st.registry.running(),
                "device_count": st.registry.device_count(),
                "devices": snap,
            }))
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
    let snap: Vec<_> = st
        .registry
        .snapshot()
        .into_iter()
        .map(|(id, s)| json!({ "device_id": id, "status": s }))
        .collect();
    Json(json!({
        "running": st.registry.running(),
        "device_count": st.registry.device_count(),
        "devices": snap,
    }))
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
        let r = dispatch(&app, json!({ "method": "system.shutdown" })).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["result"]["shutdown"], false, "sim 模式应如实回报无钩子：{r}");
        let r = dispatch(&app, json!({ "method": "devices.start", "params": { "device_id": 99 } })).await;
        assert_eq!(r["ok"], false);
    }
}        assert_eq!(r["result"]["note"], "devices only; use system.shutdown to stop engine", "stop_all 必须回告语义：{r}");
