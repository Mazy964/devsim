import sys, os, shutil
sys.stdout.reconfigure(encoding='utf-8')
R=r'C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\CM941Sim\rust'
BK=os.path.join(R,'backups','.s502b_backup'); os.makedirs(BK, exist_ok=True)
for f in ['crates/cm941-engine/src/api.rs','crates/cm941-engine/src/main.rs']:
    shutil.copyfile(os.path.join(R,f.replace('/',os.sep)), os.path.join(BK, os.path.basename(f)+'.pre_s502b'))
p=os.path.join(R,'crates','cm941-engine','src','api.rs')
s=open(p,encoding='utf-8').read()
s=s.replace('stop_all_hook','shutdown_hook').replace('set_stop_all_hook','set_shutdown_hook').replace('fire_stop_all_hook','fire_shutdown_hook')
old_body='    fn fire_shutdown_hook() {\n        if let Some(h) = self.shutdown_hook.lock().unwrap().take() {\n            h();\n        }\n    }'
new_body='    fn fire_shutdown_hook() -> bool {\n        if let Some(h) = self.shutdown_hook.lock().unwrap().take() {\n            h();\n            true\n        } else {\n            false\n        }\n    }'
assert old_body in s, 'hook body not found'
s=s.replace(old_body,new_body)
old_arm='''        "devices.stop_all" => {
            // A1：先触发停机钩子（native：tick 线程发 RELEASE + 冲刷 pcap 队列），
            // 再走原停机流程（registry.stop_all）。
            st.fire_shutdown_hook();
            Ok(json!({ "stopped": st.registry.stop_all() }))
        }'''
new_arm='''        // S502b：语义拆分 —— devices.stop_all **只停设备**，不再触发进程停机
        // （S498G 定案：原实现把它注入成优雅停机钩子，任何脚本误调即 engine 自杀 → RPC 10061）。
        "devices.stop_all" => Ok(json!({ "stopped": st.registry.stop_all() })),
        // S502b：显式停进程入口（native 由 main.rs 注入 shutdown 钩子；sim 无钩子则如实回报 false）
        "system.shutdown" => {
            let had = st.fire_shutdown_hook();
            Ok(json!({ "shutdown": had, "note": if had { "engine shutting down" } else { "no shutdown hook (sim mode)" } }))
        }'''
assert old_arm in s, 'stop_all arm not found'
s=s.replace(old_arm,new_arm)
open(p,'w',encoding='utf-8',newline='').write(s)
print('api.rs patched')
q=os.path.join(R,'crates','cm941-engine','src','main.rs')
m=open(q,encoding='utf-8').read()
m=m.replace('set_stop_all_hook','set_shutdown_hook')
m=m.replace('// A1：native 模式注入 stop_all → 优雅停机钩子（发信号给 tick 线程执行\n    // shutdown_flush）。sim 模式不注入（registry.stop_all 原路径，零回归）。','// S502b：native 模式注入 **system.shutdown** 钩子（tick 线程 shutdown_flush）。\n    // devices.stop_all 已与停机解耦，不再触发本钩子；sim 模式不注入（如实回报 false）。')
open(q,'w',encoding='utf-8',newline='').write(m)
print('main.rs patched')