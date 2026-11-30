import sys, os, shutil
sys.stdout.reconfigure(encoding='utf-8')
R=r'C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\CM941Sim\rust'
BK=os.path.join(R,'backups','.s502b_backup'); os.makedirs(BK, exist_ok=True)
p=os.path.join(R,'crates','cm941-engine','src','api.rs')
s=open(p,encoding='utf-8').read()
s=s.replace('stop_all_hook','shutdown_hook').replace('set_stop_all_hook','set_shutdown_hook').replace('fire_stop_all_hook','fire_shutdown_hook')
# 增加 has_shutdown_hook 辅助（不改 fire_* 签名）
anchor='    fn mem_for(&self, cfg: &DeviceConfig) -> MemoryHandle {'
assert anchor in s
s=s.replace(anchor, '    /// S502b：是否注入了停机钩子（native 有、sim 无），供 system.shutdown 如实回报。\n    fn has_shutdown_hook(&self) -> bool { self.shutdown_hook.lock().unwrap().is_some() }\n\n'+anchor)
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
            let had = st.has_shutdown_hook();
            st.fire_shutdown_hook();
            Ok(json!({ "shutdown": had, "note": if had { "engine shutting down" } else { "no shutdown hook (sim mode)" } }))
        }'''
assert old_arm in s, 'arm missing'
s=s.replace(old_arm,new_arm)
open(p,'w',encoding='utf-8',newline='').write(s)
print('api.rs patched')
q=os.path.join(R,'crates','cm941-engine','src','main.rs')
m=open(q,encoding='utf-8').read()
m=m.replace('set_stop_all_hook','set_shutdown_hook')
open(q,'w',encoding='utf-8',newline='').write(m)
print('main.rs patched')