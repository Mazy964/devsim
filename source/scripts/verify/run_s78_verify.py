# -*- coding: utf-8 -*-
"""一键跑完 S77/S78 的台面验证（刷完 v=S78 后执行）

  1) `verify_dhcpd_probe.py` —— 033452（源端口/源 IP 校验）+ 032397(A1 单播续租) + N6（INIT-REBOOT 的 yiaddr）
  2) `verify_pool_nak.py`    —— 032823（池满回 NAK）
  3) 打印 032979（热启动组态校验）的人工清单 —— 那项要热复位，脚本做不了

用法（在本目录，用模拟器的 venv python）：
    .\\.venv\\Scripts\\python.exe source\\scripts\\verify\\run_s78_verify.py --iface 以太网
"""
import argparse
import os
import subprocess
import sys

try:                       # 子脚本输出里有 ❌/⚠️ 等字符，GBK 控制台会炸
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:          # noqa: BLE001
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable


def run(script, args):
    cmd = [PY, os.path.join(HERE, script)] + args
    print("\n" + "#" * 78)
    print("# 运行 %s %s" % (script, " ".join(args)))
    print("#" * 78)
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = p.stdout.decode("utf-8", "replace")
    print(out)
    return p.returncode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="以太网")
    ap.add_argument("--fill-max", type=int, default=300)
    a = ap.parse_args()

    print("=" * 78)
    print("S77/S78 台面验证总跑（iface=%s）" % a.iface)
    print("=" * 78)

    rc1 = run("verify_dhcpd_probe.py", ["--iface", a.iface, "--send"])
    if rc1 == 2:
        print("\n⛔ 网关不在线（探针前置闸门）⇒ 后面的 NAK 验证也不会跑。请先上电/刷机后重跑。")
        return 2

    rc2 = run("verify_pool_nak.py", ["--iface", a.iface, "--fill-max", str(a.fill_max)])

    print("\n" + "=" * 78)
    print("汇总")
    print("=" * 78)
    print("  033452 / 032397(A1) / N6（主动探针）: exit=%d（0=全 PASS；1=有 FAIL/INCONCLUSIVE）" % rc1)
    print("  032823（池满回 NAK）              : exit=%d（0=PASS；1=FAIL/未触发；2=网关不在线；3=无活性对照）"
          % rc2)
    print("""
  032979（热启动组态校验）—— 需人工，两步：
    ① 正常验证：刷 v=S78 后**热复位**（不是冷启动）⇒ status 灯亮、心跳正常、设备照常拿 IP
       （即"没有被误判为无效"）；
    ② 反证：用调试器把 `g_config_valid.check_sum` 改一个字节（或写坏 DDR 组态区）后热复位
       ⇒ 串口应出现 `cfg checksum mismatch: stored=.. now=.. -> invalid`，且组态被判无效（等上位机重新下发）。
    （冷启动路径不受影响：走 COLD_REBOOT 分支，本来就清组态。）
""")
    return 0 if (rc1 == 0 and rc2 == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
