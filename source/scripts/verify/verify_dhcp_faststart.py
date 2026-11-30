# -*- coding: utf-8 -*-
"""验证"设备启动提速"三件套（C②-a INIT-REBOOT / C②-b 首轮退避 1s / C① 事件驱动监控）。

离线可跑、不需要管理员、不碰网卡：客户端用 `object.__new__` 绕开 __init__（照
tests/test_optimizations.py 的 make_client 套路），`_send_and_receive` 换成假实现，
只检查"发了什么包/收到什么回应之后状态对不对"。

用法（任意目录）：
    <CM941Sim>\\.venv\\Scripts\\python.exe source\\scripts\\verify\\verify_dhcp_faststart.py
"""
import io
import json
import os
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = HERE
while not os.path.isdir(os.path.join(_ROOT, 'src')) and os.path.dirname(_ROOT) != _ROOT:
    _ROOT = os.path.dirname(_ROOT)
SRC_DIR = os.path.join(_ROOT, 'src')

if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from scapy.layers.dhcp import DHCP, BOOTP          # noqa: E402
from scapy.layers.inet import IP, UDP              # noqa: E402
from scapy.layers.l2 import Ether                  # noqa: E402

import sim_logger                                   # noqa: E402
import CDHCPModbusServer as mod                     # noqa: E402
from CDHCPModbusServer import CDHCPClient           # noqa: E402

PASS, FAIL = [], []


def check(name, ok, detail=''):
    (PASS if ok else FAIL).append(name)
    show = detail if (not ok or '=' in detail) else ''
    print('%s %s%s' % ('[OK]  ' if ok else '[FAIL]', name, ('  — ' + show) if show else ''))


def opts_of(packet):
    """包里的 DHCP 选项 -> dict（同名取第一个；'end' 这类字符串跳过）"""
    out = {}
    for opt in packet[DHCP].options:
        if isinstance(opt, tuple) and len(opt) >= 2:
            out.setdefault(opt[0], opt[1])
    return out


def make_client(last_ip=None, dora_ok=True, init_reboot_reply='ack'):
    """
    造一个不碰网卡的客户端。

    :param last_ip: 预先写进租约缓存的"上次租约"（None = 没有缓存）
    :param init_reboot_reply: 'ack' 命中 / 'nak' / 'timeout' / 'other_ip'
    """
    c = object.__new__(CDHCPClient)
    c.interface = 'lo'
    c.mac_address = '00:00:5E:00:00:2A'
    c.mac_bytes = bytes.fromhex('00005E00002A')
    c.device_name = 'Device0041'
    c.renew_mode = 'protocol'
    c.lease_time = 86400
    c.t1_time = None
    c.t2_time = None
    c.assigned_ip = None
    c.server_ip = '10.10.10.2'
    c._discover_xid = None
    c._init_reboot_tried = False
    c._ever_had_ip = False
    c._stop_event = threading.Event()
    # __init__ 里建的、组包/取 xid 会用到的成员（绕过 __init__ 就得手动补）
    c._txn_lock = threading.Lock()
    c.transaction_id = 0
    c.response_event = threading.Event()
    c.response_packet = None
    c.ready = []
    c._on_ip_ready = lambda: c.ready.append(time.time())
    c.sent = []                      # [(kind, opts, timeout)]

    if last_ip:
        mod.remember_lease(c.mac_address, last_ip)

    def fake_send(packet, timeout=5):
        o = opts_of(packet)
        kind = o.get('message-type')
        c.sent.append((kind, o, timeout))
        if kind == 'request' and 'server_id' not in o:
            # INIT-REBOOT
            if init_reboot_reply == 'timeout':
                return None
            if init_reboot_reply == 'nak':
                return {'message_type': 6, 'yiaddr': '0.0.0.0', 'server_ip': '10.10.10.2'}
            yi = o.get('requested_addr') if init_reboot_reply == 'ack' else '10.10.10.99'
            return {'message_type': 5, 'yiaddr': yi, 'server_ip': '10.10.10.2',
                    'subnet_mask': '255.255.255.0', 'router': '10.10.10.1', 'dns': None,
                    'lease_time': 86400, 't1_time': None, 't2_time': None}
        if kind == 'discover':
            if not dora_ok:
                return None
            return {'message_type': 2, 'yiaddr': '10.10.10.44', 'server_ip': '10.10.10.2'}
        if kind == 'request':        # DORA 的第二步（带 server_id）
            return {'message_type': 5, 'yiaddr': '10.10.10.44', 'server_ip': '10.10.10.2',
                    'subnet_mask': '255.255.255.0', 'router': '10.10.10.1', 'dns': None,
                    'lease_time': 86400, 't1_time': None, 't2_time': None}
        return None

    c._send_and_receive = fake_send
    return c


def main():
    tmp = tempfile.mkdtemp(prefix='cm941sim_lease_')
    old_dir = getattr(sim_logger.logger, 'log_dir', None)
    sim_logger.logger.log_dir = tmp          # 租约缓存落到临时目录，不污染源码树
    try:
        # ---------------------------------------------------- 租约缓存
        mod.remember_lease('00:00:5E:00:00:99', '10.10.10.55')
        cache = mod.load_lease_cache()
        check('租约缓存可写可读（MAC 归一化为大写）',
              cache.get('00:00:5E:00:00:99') == '10.10.10.55', str(cache))
        mod.remember_lease('00:00:5E:00:00:99', '10.10.10.55', forget=True)
        check('租约缓存可删（forget=True）',
              '00:00:5E:00:00:99' not in mod.load_lease_cache(), str(mod.load_lease_cache()))
        p = mod.lease_cache_path()
        io.open(p, 'w', encoding='utf-8').write('{ this is not json')
        check('缓存文件损坏时按"没有缓存"处理，不抛异常',
              mod.load_lease_cache() == {}, '损坏文件已忽略')
        check('缓存写盘后不留 .tmp（原子写用 os.replace）',
              not os.path.exists(p + '.tmp'), p)

        # ---------------------------------------------------- C②-a INIT-REBOOT 命中
        c = make_client(last_ip='10.10.10.44', init_reboot_reply='ack')
        ok = c.request_ip()
        kinds = [k for k, _o, _t in c.sent]
        first = c.sent[0][1] if c.sent else {}
        check('INIT-REBOOT 命中：第一个包就是 REQUEST(requested_addr=上次租约)、不发 DISCOVER',
              ok and kinds[0] == 'request' and 'discover' not in kinds
              and first.get('requested_addr') == '10.10.10.44',
              'kinds=%s requested_addr=%s' % (kinds, first.get('requested_addr')))
        check('INIT-REBOOT 的 REQUEST 不带 server_id（RFC 2131 §4.3.2）',
              'server_id' not in first, 'opts=%s' % sorted(first.keys()))
        check('INIT-REBOOT 命中后租约落账 + 触发 on_ip_ready 回调',
              c.assigned_ip == '10.10.10.44' and len(c.ready) == 1,
              'assigned_ip=%s ready=%d' % (c.assigned_ip, len(c.ready)))
        check('INIT-REBOOT 命中后把租约写回缓存（下次启动还能快）',
              mod.load_lease_cache().get(c.mac_address) == '10.10.10.44',
              str(mod.load_lease_cache()))

        # ---------------------------------------------------- C②-a 未命中 -> 退回 DORA
        for reply, label in (('nak', 'NAK'), ('timeout', '超时'), ('other_ip', '回了别的地址')):
            c = make_client(last_ip='10.10.10.44', init_reboot_reply=reply)
            ok = c.request_ip()
            kinds = [k for k, _o, _t in c.sent]
            check('INIT-REBOOT %s 时静默退回完整 DISCOVER（仍能拿到地址）' % label,
                  ok and kinds[0] == 'request' and 'discover' in kinds
                  and c.assigned_ip == '10.10.10.44',
                  'kinds=%s assigned=%s' % (kinds, c.assigned_ip))
            mod.remember_lease(c.mac_address, '10.10.10.44', forget=True)

        # ---------------------------------------------------- 无缓存 = 零回归
        c = make_client(last_ip=None)
        ok = c.request_ip()
        kinds = [k for k, _o, _t in c.sent]
        check('没有租约缓存时完全走原路径（第一个包是 DISCOVER，不发 INIT-REBOOT）',
              ok and kinds[0] == 'discover',
              'kinds=%s' % kinds)

        # ---------------------------------------------------- C②-c DISCOVER 等待可配
        c = make_client(last_ip=None)
        c._init_reboot_tried = True               # 跳过 INIT-REBOOT，直接看 DORA
        c.request_ip(discover_timeout=1.5)
        to = [t for k, _o, t in c.sent if k == 'discover']
        check('首次取址可用缩短的 DISCOVER 等待（1.5s），不再固定死等 5s',
              to and to[0] == 1.5, 'timeouts=%s' % to)
        c2 = make_client(last_ip=None)
        c2._init_reboot_tried = True
        c2.request_ip()
        to2 = [t for k, _o, t in c2.sent if k == 'discover']
        check('不传 discover_timeout 时仍是原来的 5s（行为不变）',
              to2 and to2[0] == 5, 'timeouts=%s' % to2)

        # ---------------------------------------------------- C②-b 退避口径
        c = make_client(last_ip=None)
        seq = {n: c._request_retry_interval(n) for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 99)}
        base = {n: min(c.REQUEST_RETRY_MAX_S, c.REQUEST_RETRY_MIN_S * 2 ** (n - 1)) for n in seq}
        check('首轮退避 ~1s（不再 10s），随后指数增长、且**不超过**封顶 300s（抖动让封顶段落在 240~300）',
              c.REQUEST_RETRY_MIN_S == 1.0
              and all(0.8 * base[n] - 1e-3 <= v <= 1.2 * base[n] + 1e-3 for n, v in seq.items())
              and all(v <= c.REQUEST_RETRY_MAX_S for v in seq.values())
              and seq[99] >= 0.8 * c.REQUEST_RETRY_MAX_S,
              str(seq))
        many = [c._request_retry_interval(1) for _ in range(40)]
        check('首轮退避带 ±20% 抖动（上百台不会锁步同时广播）',
              len(set(many)) > 5 and min(many) >= 0.8 and max(many) <= 1.2,
              'min=%.3f max=%.3f 取值数=%d' % (min(many), max(many), len(set(many))))
        check('fail<=0 不报错且落在首轮量级',
              0.8 <= c._request_retry_interval(0) <= 1.2, '%s' % c._request_retry_interval(0))

        # ---------------------------------------------------- C① 事件驱动监控（源码口径）
        src = io.open(os.path.join(SRC_DIR, 'CDHCPModbusServer.py'), encoding='utf-8').read()
        check('C①：客户端在拿到租约时回调 on_ip_ready',
              'self._on_ip_ready()' in src and 'on_ip_ready=self._ip_event.set' in src)
        check('C①：_monitor_dhcp 用事件唤醒 + 0.5s 兜底（不再是固定 5s 盲等）',
              'self._ip_event.wait(0.5)' in src and 'self._stop_event.wait(5)' not in src)
    finally:
        if old_dir is not None:
            sim_logger.logger.log_dir = old_dir

    print('\n通过 %d 项，失败 %d 项' % (len(PASS), len(FAIL)))
    if FAIL:
        print('失败项：')
        for n in FAIL:
            print('  - %s' % n)
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
