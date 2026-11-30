# -*- coding: utf-8 -*-
"""S66-A3「租约生命周期」专项验收 —— **纯裸 DHCP 报文**（被测件 = v=S66）。

为什么必须是裸包（2026-09-24 round-94 的教训）
------------------------------------------------
模拟器的 DHCP 客户端**每个 DISCOVER 都带 option 50**（`requested_addr`，测试台 P2-2 的
MAC->IP 静态绑定，见 CDHCPModbusServer.py:120-134/1735）。而固件里 option 50 走的是
**优先级最高**的分支：dhcpd_send_offer() -> DHCPD_TLEASE_TYPE_REQUESTED ->
dhcpd_send_offer_callback_1() 里 `if (type == UNUSED || type == EXPIRED)` **不成立**
=> **整段池扫描 + dhcpd_check_ip_conflict() 全被跳过**，服务器"要什么给什么"。
所以用模拟器客户端**永远测不到** BUG-033368 那条闸门（round-94 的 P3 就是这么废掉的）。

实现要点（scapy 版本兼容）
--------------------------
本 venv 的 scapy `srp1()/srp()` **不接受 `lfilter`**（`TypeError: SndRcvHandler.__init__()
got an unexpected keyword argument 'lfilter'`，2026-09-24 实测），所以这里自己起
`AsyncSniffer(filter='udp and src port 67')` + 按 **(xid, chaddr)** 配对，
并且按 **message-type** 区分 OFFER(2)/ACK(5)/NAK(6)（不能用 xid 单独配对：
DISCOVER/REQUEST 共用 xid 时会把 OFFER 当成 ACK）。

判据链
------
P1 铺满地址池 : 从池首向后逐台 DORA（**不带 option 50**），名字用组态里的 `Device0000..`
                （槽位才会绑定、`stdevpara.ip_l` 才会被置起来）。连续 3 次无 OFFER = 池满。
P2 只释放 1 台: RELEASE 第 `--victim-index` 台（默认 0 = 池首那台，名字是组态名）。
P3 异名要地址 : **BUG-033368 核心判据**。新 MAC + 组态里没有的名字 `LEASE-PROBE`，
                发**不带 option 50** 的 DISCOVER：
                  - 修好(v=S66) => 有 OFFER（池满时应当正好是 P2 释放的那个地址）；
                  - 没修好      => **无 OFFER**（唯一空位被槽位 `stdevpara.ip_l` 挡死）。
                ⚠️ 只有 P1 真把池铺满，这条才是硬判据（脚本会打印）。
P4 全量释放   : 逐台 RELEASE。**只能看串口**：心跳 `cn=`(=g_gw_dhcpd_num 映射表条目数)
                必须回到 0（BUG-033259 判据；`cs=` 是检查游标，别当判据），
                且全程 `dhcpd drop:` 里 `qfail=` 保持 0。

用法（**默认只打印计划，不发包**）
----------------------------------
    <CM941Sim>\\.venv\\Scripts\\python.exe -u source\\scripts\\verify\\verify_lease_lifecycle.py --iface 以太网
    <CM941Sim>\\.venv\\Scripts\\python.exe -u source\\scripts\\verify\\verify_lease_lifecycle.py --iface 以太网 --send
需要**管理员权限**。跑之前：停掉模拟器常规设备、确认固件 `v=S66`、确认没在跑常规轮次。
"""
import argparse
import collections
import sys
import time

try:
    from scapy.all import BOOTP, DHCP, Ether, IP, UDP, AsyncSniffer, get_if_hwaddr, sendp
except ImportError:
    print('需要 scapy：请用 .venv\\Scripts\\python.exe 运行本脚本')
    raise

FAILED = []
PROBE_NAME = 'LEASE-PROBE'
PARAM_REQ = [1, 3, 6, 15, 28, 51, 58, 59]
XID_BASE = 0xA3660000
MT = {1: 'discover', 2: 'offer', 3: 'request', 4: 'decline', 5: 'ack', 6: 'nak',
      7: 'release', 8: 'inform'}

_replies = collections.defaultdict(list)     # (xid, chaddr6) -> [packet...]
_sniffer = None


def _macb(mac):
    return bytes.fromhex(mac.replace(':', ''))


def mac_of(i):
    """A3 轮专用探针 MAC（第 5 字节 A3，绝不撞测试台设备段 00:00:5E:00:00:xx）；i<65536 唯一"""
    return '00:00:5E:%02X:A3:%02X' % ((i >> 8) & 0xFF, i & 0xFF)


def _on_pkt(p):
    if p.haslayer(BOOTP):
        b = p[BOOTP]
        _replies[(b.xid, bytes(b.chaddr[:6]))].append(p)


def start_sniff(iface):
    global _sniffer
    _sniffer = AsyncSniffer(iface=iface, filter='udp and src port 67', prn=_on_pkt, store=False)
    _sniffer.start()
    time.sleep(0.4)
    print('  嗅探已启动（udp src port 67）', flush=True)


def stop_sniff():
    try:
        if _sniffer is not None:
            _sniffer.stop()
    except Exception:                                          # noqa: BLE001
        pass


def _mtype(p):
    v = None
    try:
        for o in p[DHCP].options:
            if isinstance(o, tuple) and o[0] == 'message-type':
                v = o[1]
    except Exception:                                          # noqa: BLE001
        pass
    return MT.get(v, v)


def wait_reply(xid, mac, want, timeout):
    """等 (xid, chaddr) 匹配且 message-type ∈ want 的应答；NAK 直接返回 None"""
    key = (xid, _macb(mac))
    deadline = time.time() + timeout
    while True:
        for p in list(_replies.get(key, ())):
            t = _mtype(p)
            if t in want:
                return p
            if t == 'nak':
                return None
        if time.time() >= deadline:
            return None
        time.sleep(0.03)


def _bootp(mac, xid, ciaddr='0.0.0.0'):
    return BOOTP(op=1, htype=1, hlen=6, xid=xid, secs=0, flags=0,
                 ciaddr=ciaddr, yiaddr='0.0.0.0', siaddr='0.0.0.0', giaddr='0.0.0.0',
                 chaddr=_macb(mac) + b'\x00' * 10)


def _cid(name):
    return b'\x00' + name.encode('gbk')


def discover(iface, mac, name, xid, want=None, timeout=3.0):
    """不带 option 50（want=None）的 DISCOVER；返回 OFFER 的 yiaddr 或 None"""
    opts = [('message-type', 'discover'), ('param_req_list', PARAM_REQ),
            ('vendor_class_id', 'NIICADevice'), ('client_id', _cid(name))]
    if want:
        opts.append(('requested_addr', want))
    opts.append('end')
    sendp(Ether(src=mac, dst='ff:ff:ff:ff:ff:ff') /
          IP(src='0.0.0.0', dst='255.255.255.255') /
          UDP(sport=68, dport=67) / _bootp(mac, xid) / DHCP(options=opts),
          iface=iface, verbose=False)
    p = wait_reply(xid, mac, {'offer'}, timeout)
    return str(p[BOOTP].yiaddr) if p is not None else None


def dora(iface, mac, name, xid, server='10.10.10.2', timeout=3.0):
    """完整 DORA（不带 option 50）-> 拿到的 IP 或 None。DISCOVER 用 xid，REQUEST 用 xid+1"""
    ip = discover(iface, mac, name, xid, timeout=timeout)
    if not ip or ip == '0.0.0.0':
        return None
    req = (Ether(src=mac, dst='ff:ff:ff:ff:ff:ff') /
           IP(src='0.0.0.0', dst='255.255.255.255') /
           UDP(sport=68, dport=67) / _bootp(mac, xid + 1) /
           DHCP(options=[('message-type', 'request'), ('requested_addr', ip),
                         ('server_id', server), ('param_req_list', [1, 3, 6, 15, 28]),
                         ('vendor_class_id', 'NIICADevice'), ('client_id', _cid(name)), 'end']))
    sendp(req, iface=iface, verbose=False)
    p = wait_reply(xid + 1, mac, {'ack'}, timeout)
    if p is None:
        return None
    ack = str(p[BOOTP].yiaddr)
    return ack if ack and ack != '0.0.0.0' else None


def release(iface, mac, name, ip, xid, server='10.10.10.2'):
    sendp(Ether(src=mac, dst='ff:ff:ff:ff:ff:ff') /
          IP(src=ip, dst='255.255.255.255') /          # A2 要求源 IP == ciaddr
          UDP(sport=68, dport=67) / _bootp(mac, xid, ciaddr=ip) /
          DHCP(options=[('message-type', 'release'), ('server_id', server),
                        ('client_id', _cid(name)), 'end']),
          iface=iface, verbose=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--iface', default='以太网', help='设备网网卡名')
    ap.add_argument('--fill', type=int, default=300, help='P1 最多铺多少台（池 100~252，300 足够探到满）')
    ap.add_argument('--wait', type=float, default=3.0, help='每个 DHCP 交互等应答秒数（默认 3）')
    ap.add_argument('--victim-index', type=int, default=0, help='P2 释放第几台（默认 0 = 池首那台/组态名）')
    ap.add_argument('--probe-only', action='store_true', help='跳过 P1/P2，只做 P3')
    ap.add_argument('--drain-wait', type=float, default=60.0,
                    help='P4 之后等多少秒再收工（让日志里的心跳把 cn 排干到 0 记完；默认 60）')
    ap.add_argument('--send', action='store_true', help='真的发包（默认只打印计划）')
    a = ap.parse_args()

    print('网卡=%s  P1 上限=%d 台  模式=%s' % (a.iface, a.fill, '**真发包**' if a.send else '只打印'), flush=True)
    print('计划: P1 铺满池(裸 DISCOVER,不带 option 50) -> P2 释放 1 台 -> P3 异名再要一次 -> P4 全量释放', flush=True)
    if not a.send:
        print('\n（默认不发包。真跑加 --send；跑前确认没在跑常规轮次、模拟器常规设备已停、'
              '心跳标记是你想验的那个 build）', flush=True)
        return 0

    try:
        print('  网卡 %s 源 MAC = %s' % (a.iface, get_if_hwaddr(a.iface)), flush=True)
    except Exception as exc:                                   # noqa: BLE001
        print('  [!!] 读网卡 MAC 失败（网卡名对不对？）: %s' % exc, flush=True)

    start_sniff(a.iface)

    made = []            # [(name, mac, ip)]
    victim = None
    pool_full = False
    xid = XID_BASE

    if a.probe_only:
        print('\n--- P1/P2 跳过（--probe-only）', flush=True)
    else:
        print('\n--- P1 从池首向后逐台 DORA（不带 option 50，让服务器自己扫池）', flush=True)
        miss = 0
        for i in range(a.fill):
            name = 'Device%04d' % i
            mac = mac_of(i)
            xid += 2
            ip = dora(a.iface, mac, name, xid, timeout=a.wait)
            if ip is None:
                miss += 1
                print('      第 %d 台(%s) 没拿到租约（连续 %d/3）' % (i, name, miss), flush=True)
                if miss >= 3:
                    pool_full = True
                    print('      -> 连续 3 次无应答，判定**池已铺满**', flush=True)
                    break
                if not made and i >= 4:
                    print('  [!!] 前 5 台全无应答，先排查再跑：网关在线/开了 DHCP 吗？'
                          '网卡名对吗？是不是没管理员权限（Npcap 发不出/收不到）？'
                          '是不是有别的东西占了设备网？', flush=True)
                    stop_sniff()
                    return 1
                continue
            miss = 0
            made.append((name, mac, ip))
            if (i + 1) % 20 == 0 or i < 3:
                print('      已租 %d 台，最新 %s -> %s' % (len(made), name, ip), flush=True)
        if made:
            ips = sorted({m[2] for m in made}, key=lambda s: tuple(int(x) for x in s.split('.')))
            print('  P1 结果：%d 台，地址 %s ~ %s%s'
                  % (len(made), ips[0], ips[-1], '，**池已铺满**' if pool_full else '（**没探到满**）'), flush=True)
        else:
            print('  [!!] 一台都没拿到 —— 网关没在线/没开 DHCP/网卡选错？', flush=True)
            stop_sniff()
            return 1

        victim = made[min(a.victim_index, len(made) - 1)]
        print('\n--- P2 释放 1 台：%s %s IP=%s' % (victim[0], victim[1], victim[2]), flush=True)
        xid += 2
        release(a.iface, victim[1], victim[0], victim[2], xid)
        time.sleep(2.0)
        print('      已发 RELEASE。串口期望：`cn=` 少 1', flush=True)

    # ---------------- P3 ----------------
    print('\n--- P3 异名新 MAC 要地址（不带 option 50 -> 走服务器扫池，那里才有冲突闸）', flush=True)
    pmac = '00:00:5E:FF:A3:FF'
    xid += 2
    offer = discover(a.iface, pmac, PROBE_NAME, xid, timeout=a.wait * 2)
    if pool_full:
        if offer:
            print('  [OK] P3 拿到 OFFER = %s  => 扫池路径可用（旧 IP 不再被槽位 ip_l 挡死）' % offer, flush=True)
            if victim is not None and offer == victim[2]:
                print('       而且正是 P2 释放的那个地址 %s' % offer, flush=True)
        else:
            FAILED.append('P3 无 OFFER')
            print('  [!!] P3 **无 OFFER** => 池已满、唯一空位仍被挡死：033368 没修好 / 固件不是 v=S66', flush=True)
    else:
        print('  [SKIP] P1 没探到池满，P3 不是硬判据。OFFER=%s' % offer, flush=True)

    # ---------------- P4 ----------------
    print('\n--- P4 全量释放（BUG-033259 判据在串口）', flush=True)
    for name, mac, ip in made:
        xid += 2
        release(a.iface, mac, name, ip, xid)
        time.sleep(0.02)
    print('  已发 %d 条 RELEASE。**串口判读**：' % len(made), flush=True)
    print('    1) 心跳 `cn=` 回到 0  -> 映射表条目全清（BUG-033259）', flush=True)
    print('    2) `dhcpd drop:` 里 `qfail=`（本地表队列）保持 0；'
          '`qfail-sync=`（同步给对侧卡那条队列）单卡可忽略', flush=True)
    print('    3) `dev[*] ip_skip ... name_mismatch` 不暴增', flush=True)

    # round-96 教训：P4 发完就收工的话，日志会在 cn 还没排干时被停掉（598→459→238→31 就断了），
    # 于是"到底清到 0 没有、那 1 次 qfail 是不是丢了删除事件"都判不了。这里等一段。
    if a.drain_wait > 0 and made:
        print('\n--- 等映射表排干 %.0fs（`cn` 现在应该从 %d 一路降到 0；到点前别停日志）---'
              % (a.drain_wait, len(made)), flush=True)
        t_end = time.time() + a.drain_wait
        while time.time() < t_end:
            time.sleep(5.0)
            print('      ...还剩 %.0fs' % max(0.0, t_end - time.time()), flush=True)
        print('  排干等待结束。**请再确认最后一次心跳的 `cn=` 是 0**；若不是 0，'
              '把 `dhcpd drop:` 那行（区分 qfail / qfail-sync）一起发我。', flush=True)

    stop_sniff()
    print(('\n  结论: 脚本侧通过' if not FAILED else '\n  结论: %d 项未通过' % len(FAILED)), flush=True)
    return 1 if FAILED else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    finally:
        stop_sniff()
