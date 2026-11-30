import sys, os
sys.stdout.reconfigure(encoding='utf-8')
R=r'C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\CM941Sim\rust'
p=os.path.join(R,'crates','cm941-engine','src','api.rs')
s=open(p,encoding='utf-8').read()
s=s.replace('/// run_guarded kill 无 ctrlc ⇒ devices.stop_all 是 RELEASE 优雅路径唯一入口。','/// S502b：语义已拆分 —— devices.stop_all 只停设备；system.shutdown 才是停进程入口。')
s=s.replace('//! devices.start_all / devices.stop_all / status / memory.read / memory.write。','//! devices.start_all / devices.stop_all / system.shutdown / status / memory.read / memory.write。')
old='''        let r = dispatch(&app, json!({ "method": "devices.stop_all" })).await;
        assert_eq!(r["result"]["stopped"], 1);'''
new='''        // S502b 判据：devices.stop_all 只停设备（不触发停机），并能如实报告 system.shutdown 在 sim 模式无钩子
        let r = dispatch(&app, json!({ "method": "devices.stop_all" })).await;
        assert_eq!(r["result"]["stopped"], 1);
        assert!(r["result"].get("shutdown").is_none(), "stop_all 不得回报 shutdown：{r}");
        let r = dispatch(&app, json!({ "method": "system.shutdown" })).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["result"]["shutdown"], false, "sim 模式应如实回报无钩子：{r}");'''
assert old in s, 'test anchor missing'
s=s.replace(old,new)
open(p,'w',encoding='utf-8',newline='').write(s)
print('doc + test updated')