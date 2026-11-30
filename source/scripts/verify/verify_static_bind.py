# -*- coding: utf-8 -*-
"""验证 P2-2「测试台侧 MAC->IP 静态绑定」（v1.0.37）。

离线可跑、不需要管理员、不碰网卡：客户端用 `object.__new__` 绕开 __init__（照
scripts/verify/verify_dhcp_faststart.py 的 make_client 套路），`_send_and_receive` 换成假实现，
只检查"发了什么包 / 收到什么回应之后状态对不对"。

覆盖的判据：
  1. 旋钮默认打开；`CM941SIM_STATIC_BIND=0` 时关闭（子进程重新 import 验证）；
  2. 有缓存 + 绑定开 -> 第一个包是 **DISCOVER**（不再做注定未命中的 INIT-REBOOT），
     且 **带 option 50 = 缓存地址**，且 option 50 在 "end" 之前（字节序）；
  3. 无缓存 -> 仍走原路径（DISCOVER，不带 option 50）；
  4. 绑定关 -> INIT-REBOOT 老路径原样回来（零回归）；
  5. ACK 采纳绑定 -> 无 warning、租约缓存不被改写；
  6. ACK 没采纳（给了别的地址）-> 打一行"静态绑定未生效"，并把新地址写回缓存（自愈收敛）。

用法（任意目录）：
    <CM941Sim>\\.venv\\Scripts\\python.exe source\\scripts\\verify\\verify_static_bind.py
"""
import os
import subprocess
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

import sim_logger                                   # noqa: E402
import CDHCPModbusServer as mod                     # noqa: E402
from CDHCPModbusServer import CDHCPClient           # noqa: E402

PASS, FAIL = [], []
BOUND = '10.10.10.44'
OTHER = '10.10.10.77'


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


class LogSpy:
    """替掉模块里的 logger，把 info/warning 收进列表（只用于断言，不落盘）"""

    def __init__(self):
        self.infos, self.warnings = [], []

    def info(self, msg):
        self.infos.append(str(msg))

    def warning(self, msg):
        self.warnings.append(str(msg))

    def error(self, msg):
        self.infos.append('ERROR ' + str(msg))

    def debug(self, msg):
        pass


def make_client(cached_ip=None, ack_ip=None, init_reboot_reply='ack'):
    """
    造一个不碰网卡的客户端。

    :param cached_ip: 预先写进租约缓存的"绑定地址"（None = 没有缓存）
    :param ack_ip:    DORA 的 DISCOVER/REQUEST 回什么地址（None = 回 cached_ip 或 OTHER）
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
    c._txn_lock = threading.Lock()
    c.transaction_id = 0
    c.response_event = threading.Event()
    c.response_packet = None
    c.ready = []
    c._on_ip_ready = lambda: c.ready.append(time.time())
    c.sent = []                      # [(kind, opts, timeout)]

    if cached_ip:
        mod.remember_lease(c.mac_address, cached_ip)
    else:
        mod.remember_lease(c.mac_address, '', forget=True)

    give = ack_ip or cached_ip or OTHER

    def fake_send(packet, timeout=5):
        o = opts_of(packet)
        kind = o.get('message-type')
        c.sent.append((kind, o, timeout))
        if kind == 'request' and 'server_id' not in o:
            # INIT-REBOOT（绑定关闭时才会走到这里）
            if init_reboot_reply == 'timeout':
                return None
            return {'message_type': 5, 'yiaddr': o.get('requested_addr'),
                    'server_ip': '10.10.10.2', 'subnet_mask': '255.255.255.0',
                    'router': '10.10.10.1', 'dns': None, 'lease_time': 86400,
                    't1_time': None, 't2_time': None}
        if kind == 'discover':
            return {'message_type': 2, 'yiaddr': give, 'server_ip': '10.10.10.2'}
        if kind == 'request':        # DORA 第二步（带 server_id）
            return {'message_type': 5, 'yiaddr': give, 'server_ip': '10.10.10.2',
                    'subnet_mask': '255.255.255.0', 'router': '10.10.10.1',
                    'dns': None, 'lease_time': 86400, 't1_time': None, 't2_time': None}
        return None

    c._send_and_receive = fake_send
    return c


def main():
    tmp = tempfile.mkdtemp(prefix='cm941sim_bind_')
    old_dir = getattr(sim_logger.logger, 'log_dir', None)
    old_logger = mod.logger
    sim_logger.logger.log_dir = tmp          # 租约缓存落到临时目录，不污染源码树
    spy = LogSpy()
    mod.logger = spy
    try:
        # ---------------------------------------------------- ① 旋钮
        check('旋钮默认打开（源码口径 STATIC_BIND 默认 1）', mod.STATIC_BIND is True,
              'STATIC_BIND=%s' % mod.STATIC_BIND)
        env0 = dict(os.environ, CM941SIM_STATIC_BIND='0')
        env1 = dict(os.environ, CM941SIM_STATIC_BIND='1')
        envclear = {k: v for k, v in os.environ.items() if k != 'CM941SIM_STATIC_BIND'}
        code = ('import sys; sys.path.insert(0, %r); import CDHCPModbusServer as m;'
                ' print(m.STATIC_BIND)' % SRC_DIR)
        vals = []
        for env in (envclear, env0, env1):
            r = subprocess.run([sys.executable, '-c', code], capture_output=True,
                               text=True, env=env, cwd=tmp)
            vals.append(r.stdout.strip())
        check('CM941SIM_STATIC_BIND=0 能关掉、=1/不设时打开（子进程重新 import）',
              vals == ['True', 'False', 'True'], 'vals=%s' % vals)

        # ---------------------------------------------------- ② 有缓存 + 绑定开
        mod._static_bind_announced = False
        spy.infos, spy.warnings = [], []
        c = make_client(cached_ip=BOUND)
        ok = c.request_ip()
        kinds = [k for k, _o, _t in c.sent]
        first = c.sent[0][1] if c.sent else {}
        check('有缓存时第一个包是 DISCOVER（不再白等 1.5s 做注定未命中的 INIT-REBOOT）',
              ok and kinds[0] == 'discover' and 'request' not in kinds[:1],
              'kinds=%s' % kinds)
        check('DISCOVER 带 option 50 = 缓存地址（requested_addr=%s）' % BOUND,
              first.get('requested_addr') == BOUND,
              'requested_addr=%s' % first.get('requested_addr'))
        # 字节序：option 50(0x32) 必须出现在结束符 0xff 之前
        pkt = mod.CDHCPClient._create_dhcp_discover(c, requested_ip=BOUND)
        body = bytes(pkt)
        i50, iend = body.find(b'\x32\x04'), body.rfind(b'\xff')
        check('option 50 在 "end"(0xff) 之前（否则不会进包）',
              i50 != -1 and iend != -1 and i50 < iend, '50@%d end@%d' % (i50, iend))
        check('DORA 第二步的 REQUEST 仍带 server_id（没有把 SELECTING 弄坏）',
              len(c.sent) >= 2 and c.sent[1][0] == 'request'
              and 'server_id' in c.sent[1][1], 'kinds=%s' % kinds)
        check('ACK 采纳绑定 -> assigned_ip=绑定地址，且不打"未生效"告警',
              c.assigned_ip == BOUND and not spy.warnings,
              'assigned=%s warnings=%s' % (c.assigned_ip, spy.warnings))
        check('采纳后租约缓存保持绑定地址不变（不来回抖）',
              mod.load_lease_cache().get(c.mac_address) == BOUND,
              str(mod.load_lease_cache()))
        check('每轮日志自证"静态绑定启用"（只在首次真给地址时打一行）',
              any('静态绑定启用' in m for m in spy.infos), str(spy.infos[:2]))

        # ---------------------------------------------------- ③ 无缓存
        spy.infos, spy.warnings = [], []
        c = make_client(cached_ip=None)
        ok = c.request_ip()
        kinds = [k for k, _o, _t in c.sent]
        dopt = [o for k, o, _t in c.sent if k == 'discover']
        check('没有缓存时 DISCOVER 不带 option 50（服务器按池首分配 = 改动前行为）',
              ok and kinds[0] == 'discover' and dopt and 'requested_addr' not in dopt[0],
              'kinds=%s opts=%s' % (kinds, sorted(dopt[0].keys()) if dopt else None))
        check('没有缓存时不打"静态绑定"日志',
              not any('静态绑定' in m for m in spy.infos), str(spy.infos))

        # ---------------------------------------------------- ④ 绑定关 = 零回归
        mod.STATIC_BIND = False
        spy.infos, spy.warnings = [], []
        c = make_client(cached_ip=BOUND)
        ok = c.request_ip()
        kinds = [k for k, _o, _t in c.sent]
        first = c.sent[0][1] if c.sent else {}
        check('绑定关掉后 INIT-REBOOT 老路径原样回来（第一个包是 REQUEST、不带 server_id）',
              ok and kinds[0] == 'request' and 'server_id' not in first
              and first.get('requested_addr') == BOUND,
              'kinds=%s' % kinds)
        check('绑定关掉后不打任何"静态绑定"日志（逐字等价于改动前）',
              not any('静态绑定' in m for m in spy.infos + spy.warnings),
              str(spy.infos + spy.warnings))
        mod.STATIC_BIND = True

        # ---------------------------------------------------- ⑤ 没被采纳 -> 告警 + 自愈
        spy.infos, spy.warnings = [], []
        c = make_client(cached_ip=BOUND, ack_ip=OTHER)
        ok = c.request_ip()
        check('服务器给了别的地址时打一行"静态绑定未生效"（现场线索）',
              ok and c.assigned_ip == OTHER and len(spy.warnings) == 1
              and '静态绑定未生效' in spy.warnings[0], str(spy.warnings))
        check('没被采纳时把实得地址写回缓存（下一轮改要新地址 -> 自然收敛）',
              mod.load_lease_cache().get(c.mac_address) == OTHER,
              str(mod.load_lease_cache()))

        # ---------------------------------------------------- ⑥ bound_ip_for 边界
        mod.remember_lease('AA:BB:CC:DD:EE:FF', '10.10.10.9')
        check('bound_ip_for：MAC 大小写不敏感（缓存键统一大写）',
              mod.bound_ip_for('aa:bb:cc:dd:ee:ff') == '10.10.10.9',
              str(mod.bound_ip_for('aa:bb:cc:dd:ee:ff')))
        check('bound_ip_for：没有记录的 MAC 返回 None',
              mod.bound_ip_for('11:22:33:44:55:66') is None)
        check('bound_ip_for：空 MAC 返回 None（不抛）', mod.bound_ip_for('') is None)
        mod.STATIC_BIND = False
        check('bound_ip_for：绑定关掉时恒为 None（不发 option 50）',
              mod.bound_ip_for('aa:bb:cc:dd:ee:ff') is None)
        mod.STATIC_BIND = True
    finally:
        mod.logger = old_logger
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
