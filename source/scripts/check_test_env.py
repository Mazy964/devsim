# -*- coding: utf-8 -*-
"""
真机回归前的环境自检（默认**只读**：不改网卡、不启嗅探、不发包；只有显式加 --ping 才发一次 ICMP）。

用途：在跑《真机回归清单.md》之前，先确认"这台机器现在能不能开工"。
     python scripts\\check_test_env.py                       # 自动挑第一个可用网卡
     python scripts\\check_test_env.py --iface 以太网         # 指定网卡（推荐）
     python scripts\\check_test_env.py --iface 以太网 --ping  # 顺带 ping 一次 DHCP 服务器/网关
     python scripts\\check_test_env.py --iface 以太网 --json env.json

检查项：
  1. Python / scapy / Npcap 是否就位
  2. 是否以管理员运行（改网卡 IP、抓包都要）
  3. 网卡枚举 + 所选网卡的 IP / 掩码 / 来源
  4. **发放本机地址的 DHCP 服务器是谁**（本项目测试段通常就是被测网关 CM941 自己，10.10.10.1）
  5. 同机**其它在用网卡**（办公网/无线）——提醒别选错口
  6. 监听端口是否被占用（502 等）
  7. 日志目录可写、上次遗留的清单文件与临时目录
  8. **主机负载**（2026-09-20 新增：延时池一旦饱和，本轮吞吐/延迟/响应率**都不可比**）
  9. 结论：可以开工 / 先处理（退出码 0=无致命问题，1=有 FAIL）

注意：`/16 + IP 来自 DHCP` 在本项目**属正常**（测试段自带 DHCP 服务器、办公网走无线），
脚本把它们列成"确认项"而不是故障；唯一的判断是"这个 DHCP 服务器是不是你的 CM941"。
输出只用 GBK 控制台能显示的字符（不用 emoji，避免 UnicodeEncodeError）。
"""

import argparse
import ctypes
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                       # 源码树根
SRC = os.path.join(ROOT, 'src')
if SRC not in sys.path:
    sys.path.insert(0, SRC)

PASS, WARN, FAIL, INFO = 'PASS', 'WARN', 'FAIL', 'INFO'
_results = []

# PowerShell 的 PrefixOrigin 是枚举，ConvertTo-Json 会输出数字：
#   0=Other 1=Manual 2=WellKnown 3=Dhcp
ORIGIN_MAP = {0: 'Other', 1: 'Manual', 2: 'WellKnown', 3: 'Dhcp'}

_ALL_ROWS = None            # 全机 IPv4 缓存（含 InterfaceAlias）


def _origin_text(value):
    if isinstance(value, int):
        return ORIGIN_MAP.get(value, 'Origin%d' % value)
    return str(value) if value is not None else '?'


def record(level, title, detail=''):
    _results.append({'level': level, 'title': title, 'detail': str(detail)})
    print('[%s] %s%s' % (level, title, ('  -- ' + str(detail)) if detail else ''))


# ----------------------------------------------------------------- 基础检查
def check_python_scapy():
    record(INFO, 'Python', '%s (%s)' % (sys.version.split()[0], sys.executable))
    try:
        import scapy
        record(PASS, 'scapy 可用', 'scapy %s' % getattr(scapy, '__version__', '?'))
        return True
    except Exception as e:                          # noqa: BLE001
        record(FAIL, 'scapy 不可用', '%s（先 pip install -r requirements.txt）' % e)
        return False


def check_npcap():
    npcap_dir = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'Npcap')
    found = [n for n in ('wpcap.dll', 'Packet.dll') if os.path.exists(os.path.join(npcap_dir, n))]
    if len(found) == 2:
        record(PASS, 'Npcap 已安装', npcap_dir)
        return True
    record(FAIL, 'Npcap 不完整', '%s 下只找到 %s；抓包/发 ARP 必须有 Npcap' % (npcap_dir, found or '无'))
    return False


def check_admin():
    try:
        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception as e:                          # noqa: BLE001
        record(WARN, '无法判断管理员身份', e)
        return False
    if is_admin:
        record(PASS, '以管理员身份运行')
    else:
        record(FAIL, '不是管理员', '改网卡 IP 与抓包都会失败，请"以管理员身份运行"')
    return is_admin


# ----------------------------------------------------------------- 网卡与隔离判断
def list_interfaces():
    """优先用应用自己的枚举函数（与界面下拉框一致），失败退回 scapy"""
    try:
        from CDHCPModbusServer import list_network_interfaces
        names = list_network_interfaces()
        if names:
            return names
    except Exception:                               # noqa: BLE001
        pass
    try:
        from scapy.all import get_windows_if_list
        return [i.get('name') for i in get_windows_if_list() if i.get('name')]
    except Exception:                               # noqa: BLE001
        return []


def query_ipv4():
    """
    全机 IPv4 一览（含网卡名/掩码/来源）。用 PowerShell 的 Get-NetIPAddress 拿结构化数据，
    比解析本地化的 netsh 文本可靠；PowerShell 不可用时退回 netsh（只拿得到 IP）。
    :return: [{'alias': str, 'ip': str, 'prefix': int|None, 'origin': str}]
    """
    global _ALL_ROWS
    if _ALL_ROWS is not None:
        return _ALL_ROWS

    ps = ('Get-NetIPAddress -AddressFamily IPv4 | '
          'Select-Object InterfaceAlias,IPAddress,PrefixLength,PrefixOrigin | '
          'ConvertTo-Json -Compress')
    for exe in ('powershell', 'pwsh'):
        try:
            out = subprocess.run([exe, '-NoProfile', '-Command', ps],
                                 capture_output=True, text=True, encoding='utf-8',
                                 errors='ignore', timeout=60).stdout
            if not out.strip():
                continue
            data = json.loads(out)
            if isinstance(data, dict):
                data = [data]
            _ALL_ROWS = [{'alias': str(item.get('InterfaceAlias')),
                          'ip': item.get('IPAddress'),
                          'prefix': item.get('PrefixLength'),
                          'origin': _origin_text(item.get('PrefixOrigin'))}
                         for item in data]
            return _ALL_ROWS
        except Exception:                           # noqa: BLE001
            continue

    _ALL_ROWS = []
    return _ALL_ROWS


def interface_ipv4(iface):
    """只取所选网卡的（按 InterfaceAlias 精确匹配，避免把别的网卡算进来）"""
    return [r for r in query_ipv4() if r['alias'] == iface]


def _ipconfig_blocks():
    """
    把 `ipconfig /all` 按适配器切块，产出 [(适配器别名, [行...])]。

    块头形如 "以太网适配器 以太网:" / "Ethernet adapter Ethernet 4:"，
    所以要取"适配器/adapter"后面那段做别名（不能整行子串匹配）。
    """
    try:
        out = subprocess.run(['ipconfig', '/all'], capture_output=True, text=True,
                             encoding='gbk', errors='ignore', timeout=30).stdout or ''
    except Exception:                               # noqa: BLE001
        return []
    blocks, cur_name, cur_lines = [], '', []
    for line in out.splitlines():
        if line[:1] not in (' ', '\t') and line.strip():
            if cur_lines:
                blocks.append((cur_name, cur_lines))
            cur_name, cur_lines = line.strip(), []
        else:
            cur_lines.append(line)
    if cur_lines:
        blocks.append((cur_name, cur_lines))

    result = []
    for name, lines in blocks:
        alias = name
        for sep in ('适配器', 'adapter', 'Adapter'):
            if sep in name:
                alias = name.split(sep, 1)[1]
                break
        result.append((alias.strip().rstrip(':').strip(), lines))
    return result


def _ipconfig_value(iface, keywords):
    """在所选网卡的块里，取含 keywords 且带 IPv4 的那一行的第一个地址"""
    for alias, lines in _ipconfig_blocks():
        if alias != iface:
            continue
        for line in lines:
            upper = line.upper()
            if any(k.upper() in upper for k in keywords):
                ips = [ip for ip in re.findall(r'(?:\d{1,3}\.){3}\d{1,3}', line)
                       if ip != '255.255.255.255']
                if ips:
                    return ips[0]
    return None


def dhcp_server_of(iface):
    """
    取"给这块网卡发地址的 DHCP 服务器"是谁。

    本项目测试段的 DHCP 服务器通常就是**被测网关 CM941 自己**，所以这个值要拿去和
    "你的 CM941 地址"核对：对得上 -> 链路本身已通；对不上 -> 可能接到了办公网。
    """
    return _ipconfig_value(iface, ('DHCP',))


def default_gateway_of(iface):
    """取所选网卡的默认网关（可能是一个不存在的占位地址，见 check_default_gateway）"""
    return _ipconfig_value(iface, ('GATEWAY', '网关'))


def check_default_gateway(iface, gateway):
    """
    默认网关只是提示项：本项目所有被测设备都在本机**直连网段**内（同一个 /16），
    通信不经过网关，所以网关填了个不存在的占位地址（例如 10.10.10.1）也不影响测试。
    """
    if not gateway:
        record(INFO, '默认网关', '未配置（同段测试不需要网关，属正常）')
        return
    record(INFO, '默认网关', '%s -- 同段测试不依赖网关（设备都在本机直连网段内），'
                             '即使它是个不存在的占位地址也不影响；只有被测设备在别的网段时才必须可达'
                             % gateway)


def check_isolation(iface, rows, dhcp_server=None):
    """
    隔离网判断（只看本机配置，不发包）。
    本项目测试段**常常就是 /16 + 自带 DHCP 服务器**（办公网走无线），
    所以"网段过宽""IP 来自 DHCP"只作确认项，不当致命问题。
    """
    real = [r for r in rows if r['ip'] and not r['ip'].startswith('169.254.')]
    if not real:
        record(FAIL, '所选网卡没有可用 IPv4', '%s: %s' % (iface, rows or '无'))
        return
    shown = ', '.join('%s/%s(%s)' % (r['ip'], r['prefix'] if r['prefix'] else '?', r['origin'])
                      for r in real)
    record(PASS, '所选网卡有 IPv4', '%s: %s' % (iface, shown))

    subnets = set()
    for r in real:
        prefix = r['prefix'] if isinstance(r['prefix'], int) else 24
        try:
            import ipaddress
            subnets.add(str(ipaddress.ip_network('%s/%d' % (r['ip'], prefix), strict=False)))
        except Exception:                           # noqa: BLE001
            pass
    if len(subnets) > 1:
        record(WARN, '同一网卡挂着多个网段', '%s -- 确认这些都是测试段，别把设备建到办公网段上' % sorted(subnets))
    else:
        record(PASS, '单一网段', sorted(subnets)[0] if subnets else '-')

    wide = [r for r in real if isinstance(r['prefix'], int) and r['prefix'] < 24]
    if wide:
        record(WARN, '掩码宽于 /24（例如 /16）-- 确认项',
               '%s；只要这个口是物理隔离的测试段就属正常（静态设备模式会在该网段内逐个找可用 IP）'
               % ', '.join('%s/%d' % (r['ip'], r['prefix']) for r in wide))
    elif any(isinstance(r['prefix'], int) for r in real):
        record(PASS, '掩码 >= /24')

    dhcp = [r for r in real if str(r['origin']).lower() == 'dhcp']
    if dhcp:
        if dhcp_server:
            record(INFO, 'DHCP 服务器（地址由它分配）',
                   '%s -- 请确认这就是你的**被测网关 CM941**（本项目测试段常由网关自己当 DHCP 服务器）；'
                   '若它是办公网/生产网的 DHCP，说明接错口了'
                   % dhcp_server)
        else:
            record(WARN, '网卡 IP 来自 DHCP，但没解析出服务器地址',
                   '%s -- 用 ipconfig /all 确认这个 DHCP 服务器是谁' % ', '.join(r['ip'] for r in dhcp))
    elif any(r['origin'] not in ('?', None, 'WellKnown') for r in real):
        record(PASS, '网卡 IP 不是 DHCP 下发（手工配置）')
    else:
        record(INFO, '网卡 IP 来源未确认', '只看到链路本地地址或未取到来源，请人工确认是否隔离网')


def check_other_adapters(iface):
    """同机其它"在用"网卡（有非链路本地 IP 的）——提醒别把测试跑到办公网上"""
    others = {}
    for r in query_ipv4():
        if r['alias'] == iface or not r['ip'] or r['ip'].startswith('169.254.'):
            continue
        if r['ip'].startswith('127.') or 'loopback' in r['alias'].lower():
            continue                                # 回环接口不算"在用网卡"
        others.setdefault(r['alias'], []).append('%s/%s' % (r['ip'], r['prefix'] if r['prefix'] else '?'))
    if not others:
        record(PASS, '同机没有其它在用网卡', '这台机器看起来只接了测试口')
        return
    txt = ', '.join('%s(%s)' % (alias, ' '.join(ips)) for alias, ips in sorted(others.items()))
    record(INFO, '同机其它在用网卡', '%s -- 这些通常走办公网/无线；压测请确认设备建在隔离口上' % txt)


def check_arp_leftovers(iface, rows):
    """
    上次测试残留的 ARP 记录：模拟器自己的 MAC 是 `00-00-5E-xx`（见 CDHCPModbusServer.
    generate_unique_mac），如果测试段 ARP 表里还留着一大片这类记录，说明上轮没清干净 ——
    开工前建议 `netsh interface ip delete arpcache`，让本轮从干净基线开始。
    """
    target = next((r['ip'] for r in rows if r['ip'] and not r['ip'].startswith('169.254.')), None)
    if not target:
        return
    try:
        out = subprocess.run(['arp', '-a'], capture_output=True, text=True,
                             encoding='gbk', errors='ignore', timeout=30).stdout or ''
    except Exception:                               # noqa: BLE001
        return
    total = sim_macs = 0
    in_block = False
    for line in out.splitlines():
        if line.strip().lower().startswith('interface'):
            in_block = target in line                  # "Interface: 10.10.10.102 --- 0x11"
            continue
        if not in_block:
            continue
        m = re.search(r'((?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2})', line)
        if m:
            total += 1
            if m.group(1).lower().startswith('00-00-5e-'):
                sim_macs += 1
    if sim_macs:
        record(INFO, 'ARP 表里有上轮测试的残留',
               '%d/%d 条是模拟设备 MAC（00-00-5E-xx）-- 建议开工前执行 '
               'netsh interface ip delete arpcache 清一下，从干净基线开始' % (sim_macs, total))
    elif total:
        record(PASS, 'ARP 表没有模拟设备残留', '本段当前 %d 条记录' % total)


def check_port(iface, rows, port):
    """端口占用检查：只在所选网卡的 IP 上试绑，不监听"""
    target = next((r['ip'] for r in rows if r['ip'] and not r['ip'].startswith('169.254.')), None)
    if target is None:
        record(WARN, '跳过端口检查', '所选网卡没有可用 IP')
        return
    s = socket.socket()
    try:
        s.settimeout(1)
        s.bind((target, port))
        record(PASS, '端口空闲', '%s:%d' % (target, port))
    except OSError as e:
        record(WARN, '端口已被占用', '%s:%d（%s）-- 可能已有实例在跑或旧进程没退干净' % (target, port, e))
    finally:
        s.close()


def check_ping(target):
    """可选：ping 一次 DHCP 服务器/网关，确认被测设备在线（唯一会发包的检查，需 --ping）"""
    if not target:
        record(INFO, '跳过 ping', '没有可 ping 的目标（未解析到 DHCP 服务器）')
        return
    try:
        r = subprocess.run(['ping', '-n', '1', '-w', '1500', target],
                           capture_output=True, text=True, encoding='gbk',
                           errors='ignore', timeout=15)
        if r.returncode == 0:
            record(PASS, '被测设备可达（ping 通）', target)
        else:
            record(WARN, 'ping 不通', '%s -- 确认被测网关已上电、网线接在隔离口上' % target)
    except Exception as e:                          # noqa: BLE001
        record(WARN, 'ping 失败', e)


# ----------------------------------------------------------------- 日志与遗留
def check_log_dir():
    try:
        from sim_logger import get_log_dir
        log_dir = get_log_dir()
    except Exception as e:                          # noqa: BLE001
        record(WARN, '无法确定日志目录', e)
        return
    if not os.path.isdir(log_dir):
        record(FAIL, '日志目录不存在', log_dir)
        return
    probe = os.path.join(log_dir, '.env_check_%d.tmp' % os.getpid())
    try:
        with open(probe, 'w', encoding='utf-8') as f:
            f.write('ok')
        os.remove(probe)
        record(PASS, '日志目录可写', log_dir)
    except Exception as e:                          # noqa: BLE001
        record(FAIL, '日志目录不可写', '%s（%s）' % (log_dir, e))


def check_leftovers():
    """上次的遗留：设备清单 / IP 登记表 / onefile 解压目录"""
    try:
        from sim_logger import get_log_dir
        from device_store import DEFAULT_FILENAME
        log_dir = get_log_dir()
    except Exception:                               # noqa: BLE001
        return
    dev_file = os.path.join(log_dir, DEFAULT_FILENAME)
    if os.path.exists(dev_file):
        try:
            with open(dev_file, encoding='utf-8') as f:
                data = json.load(f)
            record(INFO, '存在上次的设备清单',
                   '%s（%d 台，启动时会问是否恢复）' % (dev_file, len(data.get('devices') or [])))
        except Exception:                           # noqa: BLE001
            record(WARN, '设备清单读取失败', dev_file)
    else:
        record(PASS, '没有遗留设备清单', '本次是干净开局')

    ips_file = os.path.join(log_dir, 'cm941sim_added_ips.json')
    if os.path.exists(ips_file):
        try:
            with open(ips_file, encoding='utf-8') as f:
                items = (json.load(f) or {}).get('added_ips') or []
            record(INFO, '存在网卡 IP 登记表', '%d 条（启动对账会核对：保留/清理）' % len(items))
        except Exception:                           # noqa: BLE001
            record(WARN, 'IP 登记表读取失败', ips_file)
    else:
        record(PASS, '没有遗留的网卡 IP 登记表')

    tmp = tempfile.gettempdir()
    try:
        leftovers = [d for d in os.listdir(tmp)
                     if d.startswith('_MEI') and os.path.isdir(os.path.join(tmp, d))]
    except Exception:                               # noqa: BLE001
        leftovers = []
    if leftovers:
        record(INFO, '有 onefile 解压残留', '%d 个 _MEI*（强杀进程留下的，可手工删）' % len(leftovers))
    else:
        record(PASS, '没有 onefile 解压残留')


# ----------------------------------------------------------------- 主流程
# ---------------------------------------------------------------- 主机负载（2026-09-20 新增）
# 为什么必须有这一项：延时池一旦饱和（池内平均服务 ≥15ms、发送率贴理论容量），那一轮的
# 吞吐/延迟/响应率**全部不可比**。实测三档：
#     session27（干净）= 3.34~4.51ms ；session28 = 20.8~24.4ms ；session29 = 22.2~23.4ms。
# 阈值按实测收紧（2026-09-20 二次修订）：原来的 25%/50% 太松 —— session29 开跑时主机就是
# **23~25%**，被判 PASS，结果那一轮直接废掉。现在：<10% 通过 / 10~20% 观察 / ≥20% 先腾机器。
LOAD_SAMPLE_S = 3.0
LOAD_WARN_PCT = 10.0
LOAD_FAIL_PCT = 20.0
# 常见"吃 CPU"的常驻程序：列出来提醒（**按名字**只能抓"在跑"，抓不到"跑得凶"，
# 所以下面还有按速率排序的 top 消费者 —— session29 就是被 msedgewebview2 的 67% 拖废的）
LOAD_OFFENDERS = ('DingTalk', 'AweSun', 'syncspace_pro', 'Feishu', 'msedge', 'msedgewebview2',
                  'Code', 'java', 'eclipse', 'wps', 'UGREEN', 'OneDrive', 'Dropbox')


class _FileTime(ctypes.Structure):
    _fields_ = [('dwLowDateTime', ctypes.c_ulong), ('dwHighDateTime', ctypes.c_ulong)]


def _cpu_times():
    """(idle, kernel, user) 累计 100ns 计数；取不到返回 None"""
    idle, kern, user = _FileTime(), _FileTime(), _FileTime()
    try:
        ok = ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kern),
                                                   ctypes.byref(user))
        if not ok:
            return None
        to_int = lambda ft: (ft.dwHighDateTime << 32) | ft.dwLowDateTime      # noqa: E731
        return to_int(idle), to_int(kern), to_int(user)
    except Exception:                                    # noqa: BLE001
        return None


def _cpu_percent_between(a, b):
    if not a or not b:
        return None
    idle = b[0] - a[0]
    total = (b[1] - a[1]) + (b[2] - a[2])          # kernel 时间已包含 idle
    if total <= 0:
        return None
    return max(0.0, min(100.0, 100.0 * (total - idle) / total))


def _proc_cpu_snapshot():
    """{pid: (进程名, 累计 CPU 秒)}；取不到返回 {}（用 PowerShell，Windows 必有）"""
    try:
        out = subprocess.run(
            ['powershell', '-NoProfile', '-NonInteractive', '-Command',
             'Get-Process | ForEach-Object { "$($_.Id),$($_.ProcessName),$($_.CPU)" }'],
            capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=30).stdout or ''
    except Exception:                                    # noqa: BLE001
        return {}
    snap = {}
    for line in out.splitlines():
        parts = line.strip().split(',')
        if len(parts) == 3:
            try:
                snap[int(parts[0])] = (parts[1], float(parts[2] or 0.0))
            except ValueError:
                continue
    return snap


def running_offenders():
    """当前在跑的"吃 CPU"常驻程序（按名字，只能抓"在跑"）"""
    try:
        out = subprocess.run(['tasklist', '/fo', 'csv', '/nh'], capture_output=True,
                             text=True, encoding='gbk', errors='ignore', timeout=20).stdout or ''
    except Exception:                                    # noqa: BLE001
        return []
    return [n for n in LOAD_OFFENDERS if re.search(r'"%s(\.exe)?"' % re.escape(n), out, re.I)]


def check_host_load():
    """
    主机负载自检：跑之前确认"这台机器腾得出来"。

    一次采样窗口内同时拿两样东西：
      ① 总 CPU 占用率（判闸门）；② **按速率**排的进程 CPU 大户（累计 CPU 会骗人 ——
         长命进程永远排前面，所以必须看窗口内的增量；session29 就是 msedgewebview2 在吃 67%）。

    判据（对应"延时池饱和 ⇒ 本轮不可比"）：
      < 10%   PASS  可以开工，池内服务应是个位数 ms
      10~20%  WARN  仍可跑，但必须记下来；事后 `_simstats.txt` 若出现"接近饱和"则本轮不可比
      ≥ 20%   FAIL  先腾机器（关掉下面列出的东西）再跑
    """
    a_t, a_p = _cpu_times(), _proc_cpu_snapshot()
    time.sleep(LOAD_SAMPLE_S)
    b_t, b_p = _cpu_times(), _proc_cpu_snapshot()
    pct = _cpu_percent_between(a_t, b_t)

    # 按窗口内增量排大户（只看能在两次快照里配对的进程）
    rows = []
    for pid, (name, c1) in a_p.items():
        if pid in b_p:
            d = b_p[pid][1] - c1
            if d > 0.05:
                rows.append((100.0 * d / LOAD_SAMPLE_S, name, pid))
    rows.sort(reverse=True)
    top_txt = ', '.join('%s %.0f%%' % (n, p) for p, n, _ in rows[:5]) or '无明显大户'
    idle_names = running_offenders()

    if pct is None:
        record(WARN, '主机负载：取不到 CPU 占用率', '跳过（非 Windows 或 API 不可用）')
        return
    level = PASS if pct < LOAD_WARN_PCT else (WARN if pct < LOAD_FAIL_PCT else FAIL)
    # ⚠️ 本项应在**起模拟器之前**跑：模拟器自己常驻 ~110% 单核，跑起来之后再测必然偏高
    record(level,
           '主机负载：总 CPU 占用率 %.0f%%（<%.0f%% 通过 / <%.0f%% 观察 / 之上先腾机器）'
           % (pct, LOAD_WARN_PCT, LOAD_FAIL_PCT),
           '当前大户(按速率): ' + top_txt)
    if level != PASS:
        record(INFO, '为什么在意这一项',
               '延时池对主机负载极敏感：干净时 3.3~4.5ms，主机一忙就 21~24ms ⇒ 池饱和、发送率贴容量，'
               '该轮吞吐/延迟/响应率全部不可比（session28/29 都是这么废掉的）')
    if idle_names:
        record(INFO, '这些常驻程序在跑（建议关掉，尤其含 Edge 的 webview）', ', '.join(idle_names))


def main():
    ap = argparse.ArgumentParser(description='CM941Sim 真机回归环境自检（默认只读）')
    ap.add_argument('--iface', help='要用于测试的网卡名（如 以太网）')
    ap.add_argument('--port', type=int, default=502, help='检查是否被占用的端口，默认 502')
    ap.add_argument('--ping', action='store_true',
                    help='额外 ping 一次 DHCP 服务器/网关，确认被测设备在线（唯一会发包的检查）')
    ap.add_argument('--json', dest='json_out', help='把结果另存为 JSON')
    args = ap.parse_args()

    started = time.time()
    print('=' * 62)
    print('CM941Sim 真机回归环境自检（默认只读；仅 --ping 会发一次 ICMP）')
    print('=' * 62)

    check_python_scapy()
    check_npcap()
    check_admin()

    names = list_interfaces()
    if not names:
        record(FAIL, '未枚举到任何网卡', 'scapy 装了吗？Npcap 装了吗？')
    else:
        record(INFO, '枚举到网卡', ', '.join(names))
    iface = args.iface or (names[0] if names else None)
    rows, dhcp_server = [], None
    if iface:
        if names and iface not in names:
            record(WARN, '指定的网卡不在枚举结果里', '%s（仍继续检查，接口名要与界面下拉框一致）' % iface)
        rows = interface_ipv4(iface)
        dhcp_server = dhcp_server_of(iface)
        check_isolation(iface, rows, dhcp_server)
        check_default_gateway(iface, default_gateway_of(iface))
        check_port(iface, rows, args.port)
        check_arp_leftovers(iface, rows)
    check_other_adapters(iface)
    if args.ping:
        check_ping(dhcp_server)

    check_log_dir()
    check_leftovers()
    check_host_load()

    fails = [r for r in _results if r['level'] == FAIL]
    warns = [r for r in _results if r['level'] == WARN]
    verdict = ('[!!] 先处理上面的 FAIL 再开工' if fails
               else ('[!] 可以开工；上面的 WARN 都是确认项，逐条确认即可' if warns
                     else '[OK] 可以开工'))
    print('-' * 62)
    print('结论：%s（FAIL %d，WARN %d，用时 %.1fs）'
          % (verdict, len(fails), len(warns), time.time() - started))
    print('下一步：python tests\\test_dhcp_optimization.py 或按 docs\\真机回归清单.md 逐项执行')

    if args.json_out:
        with open(args.json_out, 'w', encoding='utf-8') as f:
            json.dump({'iface': iface, 'dhcp_server': dhcp_server, 'results': _results},
                      f, ensure_ascii=False, indent=2)
        print('结果已写入 %s' % args.json_out)
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
