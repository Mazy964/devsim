# -*- coding: utf-8 -*-
"""
不经 GUI 的批量静态设备通道（**后端直连，不 import tkinter**）。

为什么要它：2026-09-15 实测 GUI 在创建 30 台静态设备后发生 Tk 原生崩溃
（`tcl9tk90.dll` 访问违例，见 `docs/源码优化说明.md` §9.22）。而"批量创建 + 启动上千台
静态设备"本来就不需要界面 —— 本脚本直接用 `core.api.BackendAPI`（与 GUI 同一套后端）
把活干完，日志照常写 `cm941sim.log`，崩溃风险面里没有 Tk。

用法（在源码树根目录、**管理员**终端）：

    :: 干跑：只打印计划，不动网卡、不建设备
    .venv\\Scripts\\python.exe scripts\\bulk_static_devices.py --start 10.10.11.10 --count 100 --dry-run

    :: 真跑：加 IP → 等地址可用 → 建设备 → 全部启动 → 挂住（Ctrl+C 退出也会清理 IP）
    .venv\\Scripts\\python.exe scripts\\bulk_static_devices.py --start 10.10.11.10 --count 100 ^
        --iface 以太网 --start-all --hold

    :: 只清理"后端加到网卡上的 IP"（读 cm941sim_added_ips.json 登记表；崩溃后也能用）
    .venv\\Scripts\\python.exe scripts\\bulk_static_devices.py --cleanup

四条硬性前提：
  1. **以管理员运行**（netsh 加/删 IP 需要）；
  2. **网卡先设成静态**：在 DHCP 网卡上加 IP 会把**租约地址顶掉**（实测），删完还会变 169.254.x；
  3. **IP 选在被测网关的 DHCP 池之外**（本机测试段 DUT 池覆盖 10.10.10.x）；
  4. **关掉网卡的 DAD**（否则新加的地址会先停在 Tentative、这期间**不能 bind**，
     启动设备报 `[WinError 10049]` —— 2026-09-15 实测踩到）：
         netsh interface ipv4 set interface "<网卡>" dadtransmits=0 store=persistent
     本脚本启动时会自检，DAD≠0 就提示；加 `--dad0` 可让它自动设置。
"""
import argparse
import ipaddress
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                        # 源码树根
SRC = os.path.join(ROOT, 'src')
if SRC not in sys.path:
    sys.path.insert(0, SRC)


def plan_ips(start, count):
    """
    规划 count 个连续 IP（含起始地址）。返回字符串列表。

    :raises ValueError: 起始地址非法 / count<=0
    """
    if count <= 0:
        raise ValueError('count 必须 > 0')
    try:
        first = ipaddress.IPv4Address(start)
    except Exception as e:                          # noqa: BLE001
        raise ValueError('起始 IP 非法: %s（%s）' % (start, e))
    return [str(first + i) for i in range(count)]


def dad_transmits(iface):
    """取网卡的 DAD Transmits（0 = 已关闭）；取不到返回 None"""
    try:
        out = subprocess.run(['netsh', 'interface', 'ipv4', 'show', 'interface', iface],
                             capture_output=True, text=True, encoding='gbk',
                             errors='ignore', timeout=30).stdout or ''
    except Exception:                               # noqa: BLE001
        return None
    for line in out.splitlines():
        if 'DAD' in line.upper():
            digits = ''.join(ch for ch in line if ch.isdigit())
            if digits:
                return int(digits)
    return None


def set_dad0(iface):
    """关闭该网卡的 DAD（需管理员）；返回是否成功"""
    try:
        r = subprocess.run(['netsh', 'interface', 'ipv4', 'set', 'interface', iface,
                            'dadtransmits=0', 'store=persistent'],
                           capture_output=True, text=True, encoding='gbk',
                           errors='ignore', timeout=30)
        return r.returncode == 0
    except Exception:                               # noqa: BLE001
        return False


def states_of(iface, ips):
    """一次问出这批 IP 的地址状态（Preferred/Tentative/…）；查不出来返回 {}"""
    joined = ','.join("'%s'" % ip for ip in ips)
    ps = ("Get-NetIPAddress -InterfaceAlias '%s' -AddressFamily IPv4 | "
          "Where-Object { @(%s) -contains $_.IPAddress } | "
          "Select-Object IPAddress,AddressState | ConvertTo-Json -Compress" % (iface, joined))
    for exe in ('powershell', 'pwsh'):
        try:
            out = subprocess.run([exe, '-NoProfile', '-Command', ps],
                                 capture_output=True, text=True, encoding='utf-8',
                                 errors='ignore', timeout=60).stdout or ''
            if not out.strip():
                continue
            data = json.loads(out)
            if isinstance(data, dict):
                data = [data]
            return {d.get('IPAddress'): d.get('AddressState') for d in data if d.get('IPAddress')}
        except Exception:                           # noqa: BLE001
            continue
    return {}


def wait_all_preferred(iface, ips, timeout=20.0):
    """等这批 IP 全部 Preferred（DAD 完成）。返回 (就绪数, 未就绪列表)"""
    deadline = time.time() + max(0.0, timeout)
    pending = list(ips)
    while pending and time.time() < deadline:
        st = states_of(iface, pending)
        if not st:
            return len(ips) - len(pending), pending        # 查不出来：不阻塞
        pending = [ip for ip in pending if str(st.get(ip, '')).lower() != 'preferred']
        if pending:
            time.sleep(0.3)
    return len(ips) - len(pending), pending


def build_parser():
    ap = argparse.ArgumentParser(description='批量创建/启动静态设备（不经 GUI）')
    ap.add_argument('--start', help='起始 IP，例如 10.10.11.10')
    ap.add_argument('--count', type=int, default=100, help='设备台数，默认 100')
    ap.add_argument('--port', type=int, default=502, help='监听端口，默认 502')
    ap.add_argument('--iface', default='以太网', help='网卡名，默认 以太网')
    ap.add_argument('--mask', default='255.255.0.0', help='子网掩码，默认 255.255.0.0')
    ap.add_argument('--delay', type=float, default=0.01, help='响应延迟（秒），默认 0.01')
    ap.add_argument('--start-all', action='store_true', help='创建后立即全部启动')
    ap.add_argument('--hold', action='store_true', help='跑完挂住不退出（Ctrl+C 结束并清理）')
    ap.add_argument('--no-add-ips', action='store_true', help='不给网卡加 IP（你自己已加好）')
    ap.add_argument('--dad0', action='store_true', help='自动关闭该网卡的 DAD（dadtransmits=0）')
    ap.add_argument('--cleanup', action='store_true',
                    help='只做清理：移除"后端加到网卡上的 IP"后退出')
    ap.add_argument('--dry-run', action='store_true', help='只打印计划，不动网卡、不建设备')
    return ap


def main():
    args = build_parser().parse_args()

    from core.api import BackendAPI, default_memory_config
    from sim_logger import logger

    api = BackendAPI(interface_provider=lambda: args.iface)
    print('日志文件: %s' % getattr(logger, 'log_file', '?'), flush=True)

    if args.cleanup:
        removed = api.cleanup_added_ips()
        print('清理完成：从网卡移除 %d 个后端添加的 IP' % removed, flush=True)
        return 0

    if not args.start:
        print('缺少 --start（或用 --cleanup）', file=sys.stderr)
        return 2
    try:
        ips = plan_ips(args.start, args.count)
    except ValueError as e:
        print('参数错误: %s' % e, file=sys.stderr)
        return 2

    # ---- DAD 自检：Tentative 期间地址不可 bind，会把"启动设备"全打成失败 ----
    dad = dad_transmits(args.iface)
    if args.dad0:
        if set_dad0(args.iface):
            print('已关闭网卡 %s 的 DAD（dadtransmits=0, persistent）' % args.iface, flush=True)
            dad = 0
        else:
            print('警告：自动关闭 DAD 失败（需要管理员权限）', flush=True)
    if dad is None:
        print('提示：读不到网卡的 DAD 设置，无法预判地址是否会被判为 Tentative', flush=True)
    elif dad != 0 and not args.no_add_ips:
        print('⚠ 网卡 %s 的 DAD Transmits=%d（未关闭）：新加的地址会先进 Tentative，'
              '这期间**不能 bind**，启动设备会报 [WinError 10049]。\n'
              '  建议先执行：netsh interface ipv4 set interface "%s" dadtransmits=0 store=persistent\n'
              '  或用本脚本的 --dad0 自动设置。'
              % (args.iface, dad, args.iface), flush=True)

    print('计划：网卡 %s，%d 台，IP %s … %s，端口 %d，加 IP=%s，启动=%s'
          % (args.iface, len(ips), ips[0], ips[-1], args.port,
             not args.no_add_ips, args.start_all), flush=True)
    if args.dry_run:
        for ip in ips[:5]:
            print('  [dry-run] 会执行: netsh add %s + 建设备 %s:%d' % (ip, ip, args.port),
                  flush=True)
        if len(ips) > 5:
            print('  [dry-run] …以及其余 %d 台' % (len(ips) - 5), flush=True)
        print('dry-run 结束（未做任何改动）', flush=True)
        return 0

    added, created, started, failed = 0, 0, 0, 0
    mem = default_memory_config()
    devices = []
    added_ips = []
    try:
        # 1) 先把 IP 全部加上（加完一起等，比逐个等快得多）
        if not args.no_add_ips:
            print('1/4 给网卡添加 %d 个 IP…' % len(ips), flush=True)
            for index, ip in enumerate(ips, 1):
                if api.add_ip_to_interface(args.iface, ip, args.mask):
                    added += 1
                    added_ips.append(ip)
                else:
                    failed += 1
                    print('  [%d/%d] %s 加 IP 失败，跳过' % (index, len(ips), ip), flush=True)
                if index % 20 == 0 or index == len(ips):
                    print('    进度 %d/%d（成功 %d，失败 %d）'
                          % (index, len(ips), added, failed), flush=True)

            # 2) 等所有地址变 Preferred（DAD 完成）再启动，避免 WinError 10049
            print('2/4 等地址就绪（DAD 完成）…', flush=True)
            ready, pending = wait_all_preferred(args.iface, added_ips)
            print('    %d/%d 就绪%s' % (ready, len(added_ips),
                                        ('，仍有 %d 个未就绪: %s' % (len(pending), pending[:3]))
                                        if pending else ''), flush=True)
        else:
            print('1/4 跳过加 IP（--no-add-ips）', flush=True)
            print('2/4 跳过等待', flush=True)

        # 3) 建设备
        print('3/4 创建 %d 台设备…' % len(ips), flush=True)
        for index, ip in enumerate(ips, 1):
            if not args.no_add_ips and ip not in added_ips:
                continue                                  # 这个 IP 没加上，别建
            try:
                device = api.create_static_device(ip, args.port, name='Dev-%d' % index,
                                                  memory_config=mem, interface=args.iface,
                                                  response_delay=args.delay,
                                                  subnet_mask=args.mask)
                devices.append(device)
                created += 1
            except Exception as e:                        # noqa: BLE001
                failed += 1
                print('  [%d/%d] %s 建设备失败: %s' % (index, len(ips), ip, e), flush=True)
            if index % 20 == 0 or index == len(ips):
                print('    进度 %d/%d（建设备 %d）' % (index, len(ips), created), flush=True)

        # 4) 启动
        if args.start_all:
            print('4/4 启动设备…', flush=True)
            for index, device in enumerate(devices, 1):
                try:
                    api.start_device(device.device_id)
                    started += 1
                except Exception as e:                    # noqa: BLE001
                    failed += 1
                    print('  [%d/%d] %s 启动失败: %s'
                          % (index, len(devices), device.device_id, e), flush=True)
                if index % 20 == 0 or index == len(devices):
                    print('    进度 %d/%d（已启动 %d，失败 %d）'
                          % (index, len(devices), started, failed), flush=True)
        else:
            print('4/4 跳过启动（未加 --start-all）', flush=True)

        print('完成：加 IP %d，建设备 %d，已启动 %d，失败 %d'
              % (added, created, started, failed), flush=True)
        if args.hold:
            print('已挂住：设备在后台运行。按 Ctrl+C 退出（会清理本次加到网卡上的 IP）',
                  flush=True)
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        print('\n收到 Ctrl+C，开始清理…', flush=True)
    finally:
        try:
            if added_ips:
                removed = api.cleanup_added_ips()
                print('退出清理：从网卡移除 %d 个后端添加的 IP' % removed, flush=True)
        except Exception as e:                            # noqa: BLE001
            print('退出清理失败（可稍后执行 --cleanup）: %s' % e, flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
