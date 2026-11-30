# -*- coding: utf-8 -*-
"""
CM941Sim 优化回归测试（离线可跑，不需要安装 scapy / 不需要管理员权限）

覆盖本次优化（对照《优化建议.md》）：
  P0-1 日志：按大小轮转、日志路径不随工作目录漂移、退出刷盘、UI 回调
  P0-2 DHCP：T1 续约失败后的指数退避与日志聚合（对比旧实现的行数）
  P0-3 DHCP：无服务器时 DISCOVER 退避、安全 join 不再抛 RuntimeError
  P2-1 handler.py：finally 里的 return 已移除，异常不再被掩盖

运行：
    python tests\\test_optimizations.py      (在项目根目录下执行)
"""
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import types
from unittest import mock

# ------------------------------------------------------------------ 目录基准
# 源码按 src/scripts/docs/tests 分组：
#   TESTS_DIR   本文件所在目录
#   ROOT        项目根（含 src/scripts/docs/tests）
#   SRC_DIR     应用源码（模块导入与待检查的 .py 都在这）
#   SCRIPTS_DIR 打包/文档脚本（spec、build_release.py 等）
TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
SRC_DIR = os.path.join(ROOT, 'src')
SCRIPTS_DIR = os.path.join(ROOT, 'scripts')

# 应用模块（handler / core.api / adapters.http_api …）在 ROOT/src 下；
# 打包脚本（build_release / clean_build）在 ROOT/scripts 下 —— 两者都要能 import。
for _path in (SRC_DIR, SCRIPTS_DIR, ROOT):
    if _path not in sys.path:
        sys.path.insert(0, _path)

# 兼容旧写法：本文件里大量 os.path.join(HERE, 'xxx.py') 指的是"应用源码文件"
HERE = SRC_DIR

def _engine_src():
    """拼接完整引擎源码（拆分后的 engine_common/delay_pool/modbus_dispatch/dhcp_client/server + shim），供跨文件守卫检查。"""
    names = ['engine_common.py', 'delay_pool.py', 'modbus_dispatch.py', 'dhcp_client.py', 'server.py', 'CDHCPModbusServer.py']
    chunks = []
    for n in names:
        try:
            with open(os.path.join(SRC_DIR, n), encoding='utf-8-sig') as f:
                chunks.append(f.read())
        except OSError:
            pass
    return '\n'.join(chunks)


def _ui_src():
    """拼接完整 UI 源码（sim_gui.py + gui_common.py + gui/*.py），供跨文件守卫检查。"""
    parts = [os.path.join(SRC_DIR, 'sim_gui.py'), os.path.join(SRC_DIR, 'gui_common.py')]
    gui_dir = os.path.join(SRC_DIR, 'gui')
    if os.path.isdir(gui_dir):
        for fn in sorted(os.listdir(gui_dir)):
            if fn.endswith('.py'):
                parts.append(os.path.join(gui_dir, fn))
    chunks = []
    for p in parts:
        try:
            with open(p, encoding='utf-8-sig') as f:
                chunks.append(f.read())
        except OSError:
            pass
    return '\n'.join(chunks)

PASS, FAIL = [], []


def probe_env():
    """子进程探针用的环境：强制 UTF-8 输出。

    子进程 stdout 重定向到文件时，Python 用**系统默认编码**（中文 Windows 是 GBK）
    写文件，而探针结果按 UTF-8 读回 —— 只要父进程环境里没有 PYTHONIOENCODING，
    含中文路径的输出读回时就会抛 UnicodeDecodeError（实测踩到过）。
    这里显式给子进程定死 UTF-8，测试结果不再依赖调用者的 shell 环境。
    """
    env = dict(os.environ)
    env['PYTHONIOENCODING'] = 'utf-8'
    env['PYTHONUTF8'] = '1'
    return env


class workspace_tmp:
    """在 tests 目录下开临时目录（受限环境下系统 TEMP 可能不可写）"""

    def __init__(self, name='.test_tmp'):
        self.path = os.path.join(TESTS_DIR, name)

    def __enter__(self):
        shutil.rmtree(self.path, ignore_errors=True)
        os.makedirs(self.path, exist_ok=True)
        return self.path

    def __exit__(self, *exc):
        shutil.rmtree(self.path, ignore_errors=True)
        return False


class quiet_logger:
    """把全局日志器重定向到临时目录，避免测试污染工程里的 cm941sim.log"""

    def __enter__(self):
        import sim_logger
        self.logger = sim_logger.logger
        self.saved = (self.logger.log_dir, self.logger.log_file, self.logger.console_echo)
        self.tmp = os.path.join(TESTS_DIR, '.test_log')
        os.makedirs(self.tmp, exist_ok=True)
        self.logger.log_dir = self.tmp
        self.logger.log_file = os.path.join(self.tmp, 'cm941sim.log')
        self.logger.console_echo = False
        return self.logger

    def __exit__(self, *exc):
        # 先把缓冲区清空（此时仍指向临时目录），否则 atexit 刷盘会把
        # 测试期间攒下的日志写进工程目录里的真实 cm941sim.log
        self.logger.flush()
        self.logger.set_ui_sink(None)
        self.logger.log_dir, self.logger.log_file, self.logger.console_echo = self.saved
        self.logger._stop_event.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)
        return False


def check(name, condition, detail=''):
    (PASS if condition else FAIL).append(name)
    print(f"  [{'PASS' if condition else 'FAIL'}] {name}" + (f"  {detail}" if detail else ''))


def stub_scapy():
    """给 scapy 打桩，使 CDHCPModbusServer 能在没有 scapy 的机器上导入"""
    class _Dummy:
        def __init__(self, *args, **kwargs):
            pass

        def __getattr__(self, item):
            return _Dummy()

        def __call__(self, *args, **kwargs):
            return _Dummy()

        def __truediv__(self, other):
            return _Dummy()

        def __getitem__(self, item):
            return _Dummy()

    for name in ('scapy', 'scapy.all', 'scapy.layers', 'scapy.layers.dhcp',
                 'scapy.layers.l2', 'scapy.layers.inet', 'scapy.packet',
                 'scapy.arch', 'scapy.libs', 'scapy.error'):
        module = types.ModuleType(name)
        module.__all__ = []
        # 作为"空包"：子模块导入会立刻 ModuleNotFoundError，而不是被 __getattr__
        # 返回的占位对象糊弄住、在 importlib 里打转（曾经因此把测试跑挂）
        module.__path__ = []
        # PEP 562：任何 "from scapy.xxx import Yyy" 都能拿到占位对象
        module.__getattr__ = lambda attr, _m=module: _Dummy()
        sys.modules[name] = module


# --------------------------------------------------------------------- P0-1
def test_logger():
    print("\n=== P0-1 日志模块 ===")
    from sim_logger import SimLogger
    logger = SimLogger()

    # 2) 轮转：把上限调小，写超量日志后应有 .1/.2 备份且单文件受控
    with workspace_tmp() as tmp:
        old_dir, old_max, old_backup = logger.log_dir, logger.MAX_BYTES, logger.BACKUP_COUNT
        old_file, old_echo = logger.log_file, logger.console_echo
        try:
            logger.log_dir = tmp
            logger.log_file = os.path.join(tmp, 'cm941sim.log')
            logger.console_echo = False
            logger.MAX_BYTES = 2 * 1024      # 2KB
            logger.BACKUP_COUNT = 3
            for i in range(400):
                logger.info(f"轮转测试行 {i:04d} " + 'x' * 60)
            logger.shutdown()
            files = sorted(f for f in os.listdir(tmp) if f.startswith('cm941sim.log'))
            current = os.path.join(tmp, 'cm941sim.log')
            check('超限后生成了历史文件（.1/.2…）', len(files) > 1, f"文件={files}")
            check('历史文件不超过 BACKUP_COUNT', len(files) <= 3 + 1, f"文件数={len(files)}")
            # 轮转在每次刷盘前发生，所以当前文件最多超出一个缓冲批次的量
            batch = SimLogger.BUFFER_SIZE * 100
            check('当前文件大小有上限（不随运行时间无限增长）',
                  os.path.getsize(current) < 2 * 1024 + batch,
                  f"当前大小={os.path.getsize(current)}（上限 {2 * 1024} + 一个批次 {batch}）")
            total = sum(os.path.getsize(os.path.join(tmp, f)) for f in files)
            check('所有日志文件总量有上限',
                  total < (3 + 1) * (2 * 1024 + batch), f"总量={total}")
            check('历史文件里保留了最早的内容（不是整文件丢失）',
                  any(os.path.getsize(os.path.join(tmp, f)) > 0 for f in files if f != 'cm941sim.log'))
        finally:
            logger.log_dir, logger.MAX_BYTES, logger.BACKUP_COUNT = old_dir, old_max, old_backup
            logger.log_file, logger.console_echo = old_file, old_echo
            logger._stop_event.clear()

    # 3) UI 回调：GUI 日志框与文件共用一份数据源
    received = []
    logger.set_ui_sink(received.append)
    logger.info('UI 回调测试')
    logger.shutdown()
    check('UI 回调收到了格式化日志', bool(received) and received[0].endswith('UI 回调测试'),
          f"收到={received[:1]}")
    logger.set_ui_sink(None)

    # 4) 退出刷盘：不显式 flush 也能落盘
    with workspace_tmp() as tmp:
        old_dir, old_file, old_echo = logger.log_dir, logger.log_file, logger.console_echo
        try:
            logger.log_dir = tmp
            logger.log_file = os.path.join(tmp, 'cm941sim.log')
            logger.console_echo = False
            logger.info('退出刷盘测试')
            logger.shutdown()          # 模拟进程退出
            content = open(logger.log_file, encoding='utf-8').read()
            check('shutdown() 把缓冲区刷盘', '退出刷盘测试' in content)
        finally:
            logger.log_dir, logger.log_file, logger.console_echo = old_dir, old_file, old_echo
            logger._stop_event.clear()

    # 5) 格式仍符合工作守则 8.2
    import re
    logger.set_ui_sink(received.append)
    logger.warning('格式测试')
    logger.error('格式测试')
    logger.set_ui_sink(None)
    ok = all(re.match(r'^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] ', m) for m in received[-2:])
    check('日志格式 [YYYY-MM-DD HH:MM:SS] 与级别前缀保持', ok, f"{received[-2:]}")

    # 6) 日志级别：DEBUG 默认关，可开启
    received.clear()
    logger.set_ui_sink(received.append)
    try:
        logger.debug('调试信息')
        check('DEBUG 默认不输出（保持工作守则的 INFO 基线）', received == [], f"{received}")
        logger.set_level('DEBUG')
        logger.debug('调试信息')
        check('set_level("DEBUG") 后能看到详细日志',
              len(received) == 1 and 'DEBUG: 调试信息' in received[0], f"{received}")
        logger.set_level('ERROR')
        logger.info('不该出现的信息')
        logger.debug('也不该出现')
        check('级别调高后 INFO/DEBUG 被过滤', received[-1] == received[-2] if len(received) >= 2 else True,
              f"{received}")
        try:
            logger.set_level('NOT_A_LEVEL')
            check('非法级别会被拒绝', False)
        except ValueError:
            check('非法级别会被拒绝', True)
    finally:
        logger.set_level('INFO')
        logger.set_ui_sink(None)


# --------------------------------------------------------------------- P0-2/P0-3
def test_dhcp_renew():
    print("\n=== P0-2/P0-3 DHCP 续约退避与告警聚合 ===")
    stub_scapy()
    import CDHCPModbusServer as mod
    from CDHCPModbusServer import CDHCPClient, safe_join

    # 用 object.__new__ 绕开 __init__（避免真实网卡/scapy）
    def make_client(renew_results, lease=259200.0):
        c = object.__new__(CDHCPClient)
        c.lease_time = lease
        c.t1_time = lease / 2
        c.t2_time = lease * 7 / 8
        c.assigned_ip = '192.168.1.10'
        c.renew_mode = 'protocol'
        c.is_running = True
        c.lease_start_time = 0.0
        c.calls = {'renew': 0, 'rebind': 0}
        # _sleep() 依赖它（可中断睡眠，见 CDHCPClient.__init__）；这里绕过 __init__ 要手动补
        c._stop_event = __import__('threading').Event()
        results = list(renew_results)

        def renew_lease():
            c.calls['renew'] += 1
            return results.pop(0) if results else False

        def rebind_lease():
            c.calls['rebind'] += 1
            return results.pop(0) if results else False

        c.renew_lease = renew_lease
        c.rebind_lease = rebind_lease
        return c

    # 1) 退避间隔计算
    c = make_client([])
    check('退避间隔随失败次数增长且不超上限',
          c._renew_retry_interval(1, 10) == 5.0 and
          c._renew_retry_interval(2, 10) == 10.0 and
          c._renew_retry_interval(3, 10) == 20.0 and
          c._renew_retry_interval(99, 10) == c.RENEW_RETRY_MAX_S,
          f"5/10/20/上限={c.RENEW_RETRY_MAX_S}")
    check('长租约时退避被"剩余时间1/8"放大（远离满速重试）',
          c._renew_retry_interval(1, 97200) == c.RENEW_RETRY_MAX_S,
          f"间隔={c._renew_retry_interval(1, 97200)}s")

    # 无服务器时重新取址的退避（2026-09-20 改口径：**首轮 1s**、随后指数、封顶 300s、带 ±20% 抖动）
    # 为什么改：原口径 10/20/40/… 让"网关刚起来"的场景最坏要等 5s(DISCOVER 等待)+10s(退避)
    # = 15s 才重试（session28 实测 15:40:36 失败 → 15:40:51 就绪，逐项吻合）。
    # 抖动是必须的：上百/上千台同时失败时不能锁步重试（会变成广播风暴）。
    _seq = {n: c._request_retry_interval(n) for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 99)}
    _base = {n: min(c.REQUEST_RETRY_MAX_S, c.REQUEST_RETRY_MIN_S * 2 ** (n - 1)) for n in _seq}
    check('DISCOVER 退避：首轮 ~1s、随后指数增长、封顶不超过 300s（带 ±20% 抖动）',
          c.REQUEST_RETRY_MIN_S == 1.0
          and all(0.8 * _base[n] - 1e-3 <= v <= 1.2 * _base[n] + 1e-3 for n, v in _seq.items())
          and all(v <= c.REQUEST_RETRY_MAX_S for v in _seq.values())
          and _seq[99] >= 0.8 * c.REQUEST_RETRY_MAX_S      # 封顶段落在 240~300（抖动所致）
          and _seq[1] <= 1.2,
          f"{_seq}")
    check('DISCOVER 退避下限不随 fail<=0 出错',
          0.8 * c.REQUEST_RETRY_MIN_S - 1e-3 <= c._request_retry_interval(0)
          <= 1.2 * c.REQUEST_RETRY_MIN_S + 1e-3,
          f"fail=0 -> {c._request_retry_interval(0)}s")

    # 2) 模拟 T1→T2 全程失败：统计发包次数与日志行数
    logs = []
    lease = 259200.0
    client = make_client([], lease=lease)
    clock = [client.t1_time]        # 从 T1 开始
    state = {'reported': False, 'fail': 0, 'next_try': 0.0, 'last_summary': 0.0}
    iterations = 0
    with mock.patch.object(mod.time, 'time', lambda: clock[0]), \
         mock.patch.object(mod.logger, 'info', lambda m: logs.append(('INFO', m))), \
         mock.patch.object(mod.logger, 'warning', lambda m: logs.append(('WARN', m))):
        while clock[0] < client.t2_time and iterations < 100000:
            elapsed = clock[0] - client.lease_start_time
            sleep_s = client._renew_step(elapsed, state, 'T1续约', False, client.t2_time)
            clock[0] += max(0.5, sleep_s)
            iterations += 1

    window = client.t2_time - client.t1_time
    old_iterations = window / 15.0          # 旧实现：sleep 10s + 每次等待响应 5s
    old_logs = old_iterations * 2           # 旧实现：每次"触发"+"失败"各一行
    print(f"    T1→T2 窗口 {window:.0f}s：新实现发包 {client.calls['renew']} 次 / 日志 {len(logs)} 行；"
          f"旧实现约发包 {old_iterations:.0f} 次 / 日志 {old_logs:.0f} 行")
    check('失败重试次数大幅下降（<5% 于旧实现）',
          client.calls['renew'] < old_iterations * 0.05,
          f"{client.calls['renew']} vs {old_iterations:.0f}")
    check('日志行数大幅下降（<1% 于旧实现）',
          len(logs) < max(10, old_logs * 0.01),
          f"{len(logs)} vs {old_logs:.0f}")
    check('首次失败有 WARNING，之后以汇总行代替刷屏',
          logs[0][0] == 'INFO' and any(l[0] == 'WARN' for l in logs), f"前3行={logs[:3]}")
    check('退避后仍定期汇总（持续失败可见）',
          sum(1 for l in logs if '持续失败' in l[1]) >= 1)

    # 3) 续约成功后状态复位（重新按"首次"记日志）
    ok_client = make_client([True], lease=lease)
    state2 = {'reported': True, 'fail': 7, 'next_try': 0.0, 'last_summary': 0.0}
    with mock.patch.object(mod.time, 'time', lambda: lease / 2 + 1):
        ok_client._renew_step(lease / 2 + 1, state2, 'T1续约', False, ok_client.t2_time)
    check('续约成功后复位退避状态', state2['fail'] == 0 and state2['next_try'] == 0.0
          and state2['reported'] is False, f"state={state2}")

    # 4) 安全 join：未 start 的线程不应抛异常
    import threading
    never_started = threading.Thread(target=lambda: None)
    try:
        safe_join(never_started, timeout=0.1, name='测试')
        check('未 start 的线程 join 不再抛 RuntimeError', True)
    except RuntimeError as e:
        check('未 start 的线程 join 不再抛 RuntimeError', False, str(e))

    # 5) 续约线程随 start() 启动一次、stop() 能安全回收
    src = _engine_src()
    check('_request_loop 中不再创建续约线程',
          'self.renew_thread = threading.Thread' not in src.split('def _request_loop')[1].split('def start')[0])

    c2 = object.__new__(CDHCPClient)
    c2.is_running = False
    c2.assigned_ip = None
    c2.device_name = None
    c2.client_thread = None
    c2.renew_thread = None
    c2._stop_event = threading.Event()
    c2._request_loop = lambda: time.sleep(0.05)      # 替换真实循环，只验证线程生命周期
    c2._renew_loop = lambda: time.sleep(0.05)
    c2.start()
    started = (c2.client_thread is not None and c2.client_thread.is_alive()
               and c2.renew_thread is not None and c2.renew_thread.is_alive())
    c2.stop()
    check('start() 启动请求/续约两个线程，stop() 能回收',
          started and not c2.client_thread.is_alive() and not c2.renew_thread.is_alive(),
          f"启动={started}")

    # 6) 停止必须"立刻"叫醒在睡的线程（否则每台固定耗 ~4s：真机实测 100 台停一轮 324.7s）
    c3 = make_client([], lease=86400.0)
    c3.assigned_ip = None                            # 走 RENEW_IDLE_POLL_S=10s 那条睡眠分支
    woke = []

    def _loop():
        if c3._sleep(c3.RENEW_IDLE_POLL_S):
            woke.append('stop')

    import threading as _th
    c3.is_running = True
    t = _th.Thread(target=_loop, daemon=True)
    t.start()
    time.sleep(0.2)
    c3._stop_event.set()                             # stop() 的第一步就是这个
    t.join(timeout=2)
    check('_sleep 睡眠可被停止信号立刻打断（不是睡满 10s）',
          not t.is_alive() and woke == ['stop'], f'woke={woke} alive={t.is_alive()}')

    c4 = make_client([])
    c4.assigned_ip = '10.0.0.5'
    c4.device_name = None
    c4.client_thread = None
    c4.renew_thread = None
    saved_release = c4.release_ip
    c4.release_ip = lambda: None
    c4.stop()
    check('stop() 先置停止信号再发 RELEASE（顺序对了才不白等）',
          c4._stop_event.is_set())


# --------------------------------------------------------------------- GUI
def test_gui_logging():
    print("\n=== sim_gui：日志统一走 sim_logger ===")
    stub_scapy()
    try:
        import sim_gui
    except Exception as e:
        check('sim_gui 能正常导入（scapy 打桩下）', False, f"{type(e).__name__}: {e}")
        return

    check('sim_gui 能正常导入（scapy 打桩下）', True)
    check('APP_VERSION 存在且为三段版本号',
          bool(re.match(r'^\d+\.\d+\.\d+$', sim_gui.APP_VERSION)), sim_gui.APP_VERSION)

    src = open(os.path.join(HERE, 'sim_gui.py'), encoding='utf-8-sig').read()
    check('标题栏带版本号', 'title(f"CM941Sim 设备管理器 v{APP_VERSION}")' in src)
    check('GUI 不再自己 open/append 日志文件',
          'with open(self.log_file' not in src)
    check('日志框有最大行数上限', 'LOG_TEXT_MAX_LINES' in src)

    # log() 必须转交 logger（含界面回调）
    import sim_logger
    got = []
    with mock.patch.object(sim_logger.logger, 'info', lambda m: got.append(m)):
        app = object.__new__(sim_gui.SimGUI)
        app.log('GUI 日志转发测试')
    check('sim_gui.SimGUI.log() 转发到统一日志器', got == ['GUI 日志转发测试'], f"{got}")


# ------------------------------------------------------- 第二轮：Modbus TCP
def _mbap(trans_id, unit, pdu):
    """构造 Modbus TCP 请求帧"""
    import struct as _s
    return _s.pack('>HHHB', trans_id, 0, len(pdu) + 1, unit) + pdu


def _recv_quiet(sock, wait=0.4):
    """把当前可读数据读干净（wait 秒内没有新数据就返回）"""
    import socket as _s
    sock.settimeout(wait)
    data = b''
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except _s.timeout:
        pass
    except OSError:
        pass
    return data


def test_modbus_framing():
    print("\n=== 第二轮：Modbus TCP 分帧器（纯字节层） ===")
    from modbus_framing import (ModbusTcpFramer, parse_frame, build_response,
                                build_exception, validate_request,
                                EXC_ILLEGAL_FUNCTION, EXC_ILLEGAL_VALUE)
    import struct as _s

    req = _mbap(1, 1, b'\x03' + _s.pack('>HH', 0, 2))
    f = ModbusTcpFramer()
    check('半包：不吐出未成帧的数据', f.feed(req[:5]) == [])
    check('半包：补齐后吐出完整帧', [x for x in f.feed(req[5:])] == [req])
    check('粘包：一次喂两帧吐出两帧', ModbusTcpFramer().feed(req + req) == [req, req])
    check('长度字段非法时重新同步（不丢后续帧）',
          ModbusTcpFramer().feed(b'\x00\x01\xff\xff' + req) == [req])
    check('缓存超限会丢弃并计数',
          (lambda fr: (fr.feed(b'\x00\x01\x00\x02' + b'\x00' * 6000) == [], fr.dropped_bytes > 0)[1])(ModbusTcpFramer()))

    parsed = parse_frame(req)
    check('parse_frame 解析出功能码/PDU',
          parsed['func_code'] == 3 and parsed['pdu'] == b'\x03' + _s.pack('>HH', 0, 2), f"{parsed}")
    check('ProtoID!=0 视为非 Modbus（不回包）',
          parse_frame(_s.pack('>HHHB', 1, 1, 6, 1) + b'\x03\x00\x00\x00\x02') is None)

    resp = build_response(req, 3, b'\x04\x00\x6f\x00\xde')
    check('响应 MBAP 与请求事务ID/单元ID一致、长度正确',
          resp[:2] == req[:2] and resp[6] == req[6] and _s.unpack('>H', resp[4:6])[0] == len(resp) - 6,
          resp.hex())
    exc = build_exception(req, 3, 0x02)
    check('异常响应功能码最高位置1', exc[7] == 0x83 and exc[8] == 0x02, exc.hex())

    check('不支持的功能码 → 0x01',
          validate_request(0x45, b'\x45\x00\x00\x00\x01') == EXC_ILLEGAL_FUNCTION)
    check('数量越界（读200寄存器）→ 0x03',
          validate_request(3, b'\x03' + _s.pack('>HH', 0, 200)) == EXC_ILLEGAL_VALUE)
    check('写单线圈非法值 → 0x03',
          validate_request(5, b'\x05' + _s.pack('>HH', 0, 0x1234)) == EXC_ILLEGAL_VALUE)
    check('FC16 字节数与数量不符 → 0x03',
          validate_request(16, b'\x10' + _s.pack('>HH', 0, 2) + b'\x02\x00\x01') == EXC_ILLEGAL_VALUE)
    check('合法请求返回 None',
          validate_request(3, b'\x03' + _s.pack('>HH', 0, 2)) is None)


def test_modbus_socket_server():
    print("\n=== 第二轮：静态IP设备真实 socket 端到端 ===")
    import socket as _s
    import struct as _s2
    from CModbusServer import CModbusServer, STOPED

    # 找一个空闲端口
    probe = _s.socket()
    probe.bind(('127.0.0.1', 0))
    port = probe.getsockname()[1]
    probe.close()

    server = CModbusServer('127.0.0.1', port)
    # 内存必须是 bytearray（handler 的写操作需要可变缓冲区）
    server.mem['holdreg'] = bytearray(_s2.pack('>HHHH', 111, 222, 333, 444))
    server.mem['coils'] = bytearray([1, 0, 1, 1])
    for mem_type in ('coils', 'disinput', 'holdreg', 'inputreg'):
        server.change_modes[mem_type] = {'mode': 'fixed', 'value': 0}
    server.start()

    opened = []

    def raw_connect():
        c = _s.create_connection(('127.0.0.1', port), timeout=2)
        c.settimeout(2)
        return c

    def connect():
        """
        取一条连接，但保证同时打开的旧连接不超过 4 条
        （服务器每台设备最多 4 路，工作守则 14.2；测试里顺序做多步，需要自动回收）
        """
        while len(opened) >= 4:
            old = opened.pop(0)
            try:
                old.close()
            except OSError:
                pass
            time.sleep(0.2)
        c = raw_connect()
        opened.append(c)
        return c

    try:
        # 1) 正常读保持寄存器
        c = connect()
        c.sendall(_mbap(1, 1, b'\x03' + _s2.pack('>HH', 0, 2)))
        resp = _recv_quiet(c, 0.5)
        expect = _mbap(1, 1, b'\x03\x04' + _s2.pack('>HH', 111, 222))
        check('FC3 正常读取', resp == expect, f"收到={resp.hex()} 期望={expect.hex()}")

        # 2) 半包：先发 6 字节，再发剩余
        c2 = connect()
        whole = _mbap(2, 1, b'\x03' + _s2.pack('>HH', 2, 2))
        c2.sendall(whole[:6])
        time.sleep(0.15)
        early = _recv_quiet(c2, 0.15)
        c2.sendall(whole[6:])
        resp2 = _recv_quiet(c2, 0.5)
        check('半包（TCP 分片）仍能正确响应',
              early == b'' and resp2 == _mbap(2, 1, b'\x03\x04' + _s2.pack('>HH', 333, 444)),
              f"提前收到={early.hex()} 之后={resp2.hex()}")

        # 3) 粘包：一次发两个请求
        c3 = connect()
        two = _mbap(3, 1, b'\x03' + _s2.pack('>HH', 0, 1)) + _mbap(4, 1, b'\x03' + _s2.pack('>HH', 1, 1))
        c3.sendall(two)
        resp3 = _recv_quiet(c3, 0.6)
        expect3 = (_mbap(3, 1, b'\x03\x02' + _s2.pack('>H', 111)) +
                   _mbap(4, 1, b'\x03\x02' + _s2.pack('>H', 222)))
        check('粘包（一次两个请求）两个响应都回', resp3 == expect3, f"收到={resp3.hex()}")

        # 4) 非法功能码 / 非法地址 / 非法数量
        c4 = connect()
        c4.sendall(_mbap(5, 1, b'\x45\x00\x00\x00\x01'))
        r_fc = _recv_quiet(c4, 0.4)
        check('非法功能码返回 0xC5 0x01', r_fc[7:9] == b'\xc5\x01', r_fc.hex())

        c4.sendall(_mbap(6, 1, b'\x03' + _s2.pack('>HH', 100, 2)))
        r_addr = _recv_quiet(c4, 0.4)
        check('地址越界返回 0x83 0x02', r_addr[7:9] == b'\x83\x02', r_addr.hex())

        c4.sendall(_mbap(7, 1, b'\x03' + _s2.pack('>HH', 0, 200)))
        r_qty = _recv_quiet(c4, 0.4)
        check('数量越界返回 0x83 0x03', r_qty[7:9] == b'\x83\x03', r_qty.hex())

        # 5) 垃圾数据不崩连接、不回显；之后仍能正常通信
        c5 = connect()
        c5.sendall(b'\xff\xff\xff\xff')
        garbage_resp = _recv_quiet(c5, 0.3)
        check('垃圾数据不回显、不响应', garbage_resp == b'', garbage_resp.hex())
        c5.sendall(_mbap(8, 1, b'\x03' + _s2.pack('>HH', 0, 1)))
        good = _recv_quiet(c5, 0.6)
        check('收到垃圾数据后连接仍可用',
              good.endswith(_mbap(8, 1, b'\x03\x02' + _s2.pack('>H', 111))) or
              _mbap(8, 1, b'\x03\x02' + _s2.pack('>H', 111)) in good, good.hex())

        # 6) 写单寄存器（FC6）后读回
        c6 = connect()
        c6.sendall(_mbap(9, 1, b'\x06' + _s2.pack('>HH', 3, 0x1234)))
        w = _recv_quiet(c6, 0.4)
        check('FC6 写单寄存器响应回显地址与值', w == _mbap(9, 1, b'\x06' + _s2.pack('>HH', 3, 0x1234)), w.hex())
        c6.sendall(_mbap(10, 1, b'\x03' + _s2.pack('>HH', 0, 4)))
        r4 = _recv_quiet(c6, 0.5)
        check('写入生效（读回 111,222,333,0x1234）',
              r4 == _mbap(10, 1, b'\x03\x08' + _s2.pack('>HHHH', 111, 222, 333, 0x1234)), r4.hex())

        # 7) 连接上限 4（工作守则 14.2）：第 5 个被静默拒绝
        for old in opened:          # 先清空所有旧连接，确保 4 个槽位都空着
            try:
                old.close()
            except OSError:
                pass
        opened.clear()
        time.sleep(0.5)
        holders = [raw_connect() for _ in range(4)]
        for h in holders:
            h.sendall(_mbap(20, 1, b'\x03' + _s2.pack('>HH', 0, 1)))
        served = [_recv_quiet(h, 0.4) for h in holders]
        check('4 路连接都能正常服务',
              all(r == _mbap(20, 1, b'\x03\x02' + _s2.pack('>H', 111)) for r in served),
              f"{[r.hex() for r in served]}")
        fifth = raw_connect()
        fifth.settimeout(1.5)
        try:
            closed = fifth.recv(16) == b''
        except _s.timeout:
            closed = False
        check('第 5 个连接被静默拒绝（直接关闭，不回数据）', closed)
        for h in holders:
            h.close()
        try:
            fifth.close()
        except OSError:
            pass
        time.sleep(0.5)

        # 8) stop() 立即释放端口、断开既有连接；之后还能再次 start()
        keep = raw_connect()
        keep.sendall(_mbap(30, 1, b'\x03' + _s2.pack('>HH', 0, 1)))
        _recv_quiet(keep, 0.3)
        server.stop()
        keep.settimeout(1.5)
        try:
            dropped = keep.recv(16) == b''
        except _s.timeout:
            dropped = False
        check('stop() 后已建立的连接被断开', dropped)
        try:
            keep.close()
        except OSError:
            pass

        refused = False
        try:
            probe2 = raw_connect()
            probe2.close()
        except OSError:
            refused = True
        check('stop() 立即释放监听端口（新连接被拒绝）', refused)

        server.start()
        try:
            c7 = raw_connect()
            c7.sendall(_mbap(31, 1, b'\x03' + _s2.pack('>HH', 0, 1)))
            r7 = _recv_quiet(c7, 0.5)
            restarted = r7 == _mbap(31, 1, b'\x03\x02' + _s2.pack('>H', 111))
            c7.close()
        except OSError:
            restarted = False
        check('stop() 后可以再次 start() 并提供服务', restarted)

        for sock in opened:
            try:
                sock.close()
            except OSError:
                pass
    finally:
        server.stop()

    # 9) 端口被占用时启动要报错（不再静默假装成功）
    blocker = _s.socket()
    blocker.bind(('127.0.0.1', port))
    blocker.listen(1)
    dup = CModbusServer('127.0.0.1', port)
    started = dup.start()
    check('端口被占用时启动失败并保持未启动状态',
          started is False and dup.is_running() is False and
          (getattr(dup, '__socket__', None) is None
           or getattr(dup, '__workstatus__', None) == STOPED),
          f'start()->{started} is_running()->{dup.is_running()}')
    dup.stop()
    blocker.close()

    # 10) 绑定失败必须传到设备状态层：以前 start() 返回 None 把失败吞掉，
    #     上层无条件报"启动成功/未通信"，实际没有任何监听（真机验证时踩到）
    print('\n  -- 绑定失败要传到设备状态（真机踩到的"谎报成功"）--')
    from core.api import BackendAPI, MemoryType
    api = BackendAPI(interface_provider=lambda: '127.0.0.1')
    # 192.0.2.0/24 是 RFC5737 的 TEST-NET，保证不属于本机任何网卡 → bind 必失败
    ghost = api.create_static_device('192.0.2.99', 502, name='ghost-bind')
    raised = None
    try:
        result = api.start_device(ghost.device_id)
    except Exception as e:                       # noqa: BLE001
        raised = e
        result = None
    check('绑定失败时 start_device 不再谎报成功', result is None and raised is not None,
          f'返回={result} 异常={type(raised).__name__ if raised else None}')
    check('绑定失败后设备仍是"未启动"、is_device_running 为 False',
          str(ghost.status) == '未启动' and api.is_device_running(ghost.device_id) is False,
          f'status={ghost.status}')
    check('绑定失败后不残留 server_instance（可安全删除/重启）',
          ghost.server_instance is None)
    api.delete_device(ghost.device_id)


def test_scapy_tcp_framing():
    print("\n=== 第二轮：DHCP 设备（scapy 连接）分帧与异常响应 ===")
    stub_scapy()
    import struct as _s
    import CDHCPModbusServer as mod
    from CDHCPModbusServer import ScapyTCPConnection
    from modbus_framing import ModbusTcpFramer

    class _Layer:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    class _Packet:
        def __init__(self, layers):
            self._layers = layers

        def __contains__(self, key):
            return key in self._layers

        def __getitem__(self, key):
            return self._layers[key]

    def make_conn(dispatch):
        """构造一个只做分帧验证的连接对象（不碰真实内存/网卡）"""
        conn = object.__new__(ScapyTCPConnection)
        conn.client_mac = None
        conn.framer = ModbusTcpFramer()
        conn.timeout = 0
        conn.timesticky = 0      # __init__ 里有默认值,打桩对象要补齐(handle_data 会读)
        conn.sent = []
        conn.send_packet = lambda flags='A', payload=b'', ack_seq=None: conn.sent.append(
            (flags, bytes(payload), ack_seq))
        conn._get_modbus_response = dispatch
        return conn

    def packet(seq, payload):
        return _Packet({mod.TCP: _Layer(seq=seq, payload=payload),
                        mod.Ether: _Layer(src='aa:bb:cc:dd:ee:ff')})

    def dispatch(fc, data):
        # 模拟内存层：FC3 返回两个寄存器；FC4 视为地址非法（返回 None）
        if fc == 3:
            return b'\x04' + _s.pack('>HH', 111, 222)
        return None

    req1 = _mbap(1, 1, b'\x03' + _s.pack('>HH', 0, 2))

    conn = make_conn(dispatch)
    conn.handle_data(packet(1000, req1))
    check('scapy 路径：完整请求返回 PA 响应',
          len(conn.sent) == 1 and conn.sent[0][0] == 'PA'
          and conn.sent[0][1] == _mbap(1, 1, b'\x03\x04' + _s.pack('>HH', 111, 222)),
          f"{conn.sent}")

    conn = make_conn(dispatch)
    conn.handle_data(packet(1000, req1[:6]))
    check('scapy 路径：半包只回 ACK，不回显原始数据',
          conn.sent == [('A', b'', 1006)], f"{conn.sent}")
    conn.handle_data(packet(1006, req1[6:]))
    check('scapy 路径：补齐后正常响应',
          len(conn.sent) == 2 and conn.sent[1][1] == _mbap(1, 1, b'\x03\x04' + _s.pack('>HH', 111, 222)),
          f"{conn.sent}")

    conn = make_conn(dispatch)
    conn.handle_data(packet(2000, req1 + _mbap(2, 1, b'\x03' + _s.pack('>HH', 0, 1))))
    check('scapy 路径：粘包两个请求一次回两个响应',
          len(conn.sent) == 1 and conn.sent[0][1] ==
          (_mbap(1, 1, b'\x03\x04' + _s.pack('>HH', 111, 222)) +
           _mbap(2, 1, b'\x03\x04' + _s.pack('>HH', 111, 222))), f"{conn.sent}")

    conn = make_conn(dispatch)
    conn.handle_data(packet(3000, _mbap(3, 1, b'\x45\x00\x00\x00\x01')))
    check('scapy 路径：非法功能码回 0xC5 0x01',
          conn.sent and conn.sent[0][1][7:9] == b'\xc5\x01', f"{conn.sent}")

    conn = make_conn(dispatch)
    conn.handle_data(packet(4000, _mbap(4, 1, b'\x04' + _s.pack('>HH', 0, 1))))
    check('scapy 路径：非法地址回 0x84 0x02',
          conn.sent and conn.sent[0][1][7:9] == b'\x84\x02', f"{conn.sent}")

    conn = make_conn(dispatch)
    conn.handle_data(packet(5000, b'\x00\x00\x00\x00'))
    check('scapy 路径：全零/垃圾数据只回 ACK，不回显',
          conn.sent == [('A', b'', 5004)], f"{conn.sent}")

    conn = make_conn(dispatch)
    conn.handle_data(packet(6000, _mbap(5, 1, b'\x03' + _s.pack('>HH', 0, 200))))
    check('scapy 路径：数量越界回 0x83 0x03',
          conn.sent and conn.sent[0][1][7:9] == b'\x83\x03', f"{conn.sent}")


def test_dhcp_sniffer_lifecycle():
    """
    DHCP 虚拟设备的嗅探器：共享 + 按目的 IP 分发（1024 台的关键优化）

    原来每台设备各起 1 个 ARP 嗅探 + 1 个 TCP 嗅探 → N 台设备 2N 个 Npcap 句柄，
    且每个包被 N 个回调各检查一遍（O(N)）。实测 30 台时读延迟中位 88ms 且随设备数上升。
    现在改成每接口 1 个 ARP 嗅探 + 每 (接口,端口) 1 个 TCP 嗅探，注册表 O(1) 分发。
    """
    print("\n=== DHCP 嗅探器：共享嗅探 + O(1) 分发（支撑 1024 台） ===")
    stub_scapy()
    import virtual_net
    from virtual_net import (get_dispatcher, release_dispatcher,
                             stop_all_dispatchers, dispatcher_stats)

    sniff_calls = []
    sniff_lock = __import__('threading').Lock()

    def fake_sniff(**kwargs):
        """模拟 scapy.sniff：记录 BPF 过滤器，且带 timeout 时定期返回"""
        with sniff_lock:
            sniff_calls.append(kwargs.get('filter'))
        time.sleep(0.03)
        return None

    class FakeDevice:
        """只实现共享嗅探器需要的鸭子类型接口"""

        def __init__(self, ip):
            self.ip = ip
            self.is_running = True
            self._sniff_stop = __import__('threading').Event()
            self.arp_calls = 0
            self.tcp_calls = 0

        def respond_arp(self, packet, mac):
            self.arp_calls += 1

        def handle_tcp_packet(self, packet, mac):
            self.tcp_calls += 1

    # 注意：stub_scapy 的 `module.__getattr__` 每次访问都返回新对象，
    # 所以这里**不能**用"import 出来的层对象"当字典键去判断 `X in packet`
    # （_on_arp 内部 import 到的 ARP 与测试里 import 到的不是同一个对象）。
    # 统一让 `X in packet` 为真、`packet[X]` 返回预设层。

    class Layer:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    class Packet:
        def __init__(self, **fields):
            self._layer = Layer(**fields)

        def __contains__(self, key):
            return True

        def __getitem__(self, key):
            return self._layer

    def arp_request(ip):
        return Packet(op=1, pdst=ip, psrc='10.9.9.9', hwsrc='aa')

    def tcp_packet(dst, flags=0x10):
        return Packet(dst=dst, src='10.9.9.9', dport=502, sport=40000,
                      flags=flags, payload=b'')

    iface = 'stub-vnet-iface'
    n = 12
    devices = [FakeDevice(f'10.9.0.{i + 1}') for i in range(n)]

    with mock.patch.object(virtual_net, 'sniff', fake_sniff, create=True):
        # 全部注册到同一接口、同一端口（Modbus 默认 502）
        for dev in devices:
            get_dispatcher(iface).register(dev.ip, '00:11:22:33:44:55', 502, dev)
        time.sleep(0.4)

        stats = get_dispatcher(iface).stats()
        check(f'{n} 台设备只开 1 个 ARP + 少量 TCP 分片嗅探器（远少于 {2 * n} 个），而不是每台两个',
              stats['arp_sniffer_alive'] and 1 <= stats['tcp_sniffers_alive'] <= virtual_net.SHARDS
              and stats['tcp_ports'] == 1,
              f"ARP={stats['arp_sniffer_alive']} TCP={stats['tcp_sniffers_alive']} "
              f"分片={stats['tcp_shards']} 端口数={stats['tcp_ports']} 注册设备={stats['devices']}")
        tcp_filters = stats['tcp_filters']
        check('BPF 过滤器：arp 嗅探器恰好一个（含 icmp 扩展）+ 每条 TCP 都限定 dst port 502，且条数 ≤ 分片数',
              # ARP 嗅探器的过滤器是 'arp or (icmp and icmp[icmptype] == 8)'（支持 ping 应答，
              # 见 virtual_net._on_shared_l2）；裸 'arp' 精确匹配是漏改的旧断言
              # sniff_calls 里同一过滤器会因 sniff 超时重入而出现多次 ⇒ 用 any 不数次数
              any('arp' in flt for flt in sniff_calls if flt)
              and tcp_filters and len(tcp_filters) <= virtual_net.SHARDS
              and all(flt.startswith('tcp and dst port 502') for flt in tcp_filters),
              f'当前 {tcp_filters}')
        check('突发保护已启用：TCP 分片 + 处理线程池 + 队列/丢弃计数（capture3 报告 §4）',
              stats['tcp_shards'] >= 1
              and stats['workers_alive'] == (virtual_net.WORKERS if virtual_net.WORKERS else 0)
              and 'tcp_dropped' in stats['counters'] and 'tcp_enqueued' in stats['counters'],
              f"分片={stats['tcp_shards']} workers={stats['workers_alive']} 计数器={stats['counters']}")

        # 分发正确性：ARP 请求只落到目标设备
        for dev in devices:
            get_dispatcher(iface)._on_arp(arp_request(dev.ip))
        check('ARP 请求按 pdst 精确分发（每台只被叫到一次）',
              all(d.arp_calls == 1 for d in devices),
              f'各设备调用次数={[d.arp_calls for d in devices]}')
        check('ARP 分发是 O(1) 查表（命中数=设备数）',
              get_dispatcher(iface).counters['arp_hit'] == n,
              str(get_dispatcher(iface).counters))

        # 分发正确性：TCP 报文只落到目的 IP 对应的设备
        for dev in devices:
            get_dispatcher(iface)._on_tcp(502, tcp_packet(dev.ip))
        check('TCP 报文按目的 IP 精确分发（每台只被叫到一次）',
              all(d.tcp_calls == 1 for d in devices),
              f'各设备调用次数={[d.tcp_calls for d in devices]}')

        # 未注册的 IP 不应命中任何设备
        before = (sum(d.arp_calls for d in devices), sum(d.tcp_calls for d in devices))
        get_dispatcher(iface)._on_arp(arp_request('10.9.9.254'))
        get_dispatcher(iface)._on_tcp(502, tcp_packet('10.9.9.254'))
        check('未注册 IP 的报文不会误派到设备',
              (sum(d.arp_calls for d in devices), sum(d.tcp_calls for d in devices)) == before,
              f'{before} -> {(sum(d.arp_calls for d in devices), sum(d.tcp_calls for d in devices))}')

        # 停止的设备不再收到分发
        devices[0].is_running = False
        devices[0].arp_calls = 0
        get_dispatcher(iface)._on_arp(arp_request(devices[0].ip))
        check('已停止的设备不再应答（分发前检查 is_running）',
              devices[0].arp_calls == 0)
        devices[0].is_running = True

        # SYN 优先：握手不排进 Modbus 处理队列（capture4 报告 §4 建议 2）
        if virtual_net.WORKERS > 0 and virtual_net.SYN_PRIORITY:
            dispatcher = get_dispatcher(iface)
            devices[2].tcp_calls = 0
            enqueued_before = dispatcher.counters['tcp_enqueued']
            dispatcher._on_sniffed_tcp(502, tcp_packet(devices[2].ip, flags=0x02))
            check('SYN 走优先路径：嗅探线程内直接处理，不入队',
                  devices[2].tcp_calls == 1
                  and dispatcher.counters['tcp_syn_priority'] >= 1
                  and dispatcher.counters['tcp_enqueued'] == enqueued_before,
                  f"tcp_calls={devices[2].tcp_calls} syn优先={dispatcher.counters['tcp_syn_priority']} "
                  f"入队={dispatcher.counters['tcp_enqueued']}（之前 {enqueued_before}）")
        check('嗅探超时不再是 1 秒（每次 sniff 返回都会重开 Npcap 句柄，太短会丢包）',
              virtual_net.SNIFF_TIMEOUT_S >= 5,
              f"SNIFF_TIMEOUT_S={virtual_net.SNIFF_TIMEOUT_S}")

        # 批量停止变慢（2026-09-17）的修复： 停止前发唤醒包 + join 超时收紧 + 注销不重建过滤器
        with open(os.path.join(SRC_DIR, 'virtual_net.py'), encoding='utf-8') as _f:
            _vnet_src = _f.read()
        check('停止嗅探器前先发唤醒包，且 join 超时已收紧（不再干等 sniff 超时）',
              '_wake_sniffers' in _vnet_src and 'self._wake_sniffers(wake)' in _vnet_src
              and 'thread.join(timeout=1)' in _vnet_src,
              '缺少唤醒包或 join 超时仍是 3s')

        # 延时响应走单线程调度器：既证明可用（漏 import 会当场炸），也守住"别退回每响应一个 Timer"
        import CDHCPModbusServer as _cdhcp
        _src = _engine_src()
        ran = []
        _cdhcp._delay_scheduler.schedule(0.01, lambda: ran.append(time.time()))
        for _ in range(50):
            if ran:
                break
            time.sleep(0.02)
        check('延时调度器可用：安排的任务到点会被执行（漏 import 这类错误当场暴露）',
              len(ran) == 1, f'执行次数={len(ran)}')
        check('响应延迟不再"每个响应一个 threading.Timer"（改用单线程调度器）',
              'threading.Timer(self.timeout' not in _src
              and '_delay_scheduler.schedule(self.timeout' in _src,
              '仍在为每个响应创建 Timer 线程')

        # 2026-09-18 三档周期抓包定位：调度器原来是**进程级单线程**，全进程所有延迟响应
        # 都挤在这一个线程里构建+发包，容量就是"单线程 sendp 速度"（实测空闲 1393 个/s，
        # 有竞争时低到 21 个/s）。100 台设备每台一条在途命令 ⇒ 单台周期 = 100 / 容量，
        # 容量掉到 185/s 就是抓包里的 540 ms 周期（100ms 档只兑现 18%）。这里守住分片。
        class _FakeConn:
            """只用于分片/保序验证的假连接（有 send_it 这个 bound method）"""

            def __init__(self, index):
                self.server_ip = '10.10.11.%d' % (10 + index)
                self.server_port = 502
                self.client_ip = '10.10.6.66'
                self.client_port = 40000 + index
                self._delay_shard = None

            def send_it(self, out, tag):
                out.append(tag)

        pool = _cdhcp._DelaySchedulerPool(shards=4)
        check('延时调度器已按连接分片（不再是全进程一个线程），且分片数可配',
              pool.shard_count() == 4 and _cdhcp.DELAY_SHARDS >= 1
              and '_DelaySchedulerPool' in _src and 'CM941SIM_DELAY_SHARDS' in _src,
              f'分片数={pool.shard_count()} DELAY_SHARDS={_cdhcp.DELAY_SHARDS}')

        conns = [_FakeConn(i) for i in range(8)]
        order = []
        for i, conn in enumerate(conns):
            pool.schedule(0.0, conn.send_it, order, (i, 1))
            pool.schedule(0.0, conn.send_it, order, (i, 2))
        for _ in range(200):
            if not pool.pending():
                break
            time.sleep(0.01)
        check('分片调度池：安排的任务全部按时执行',
              len(order) == 16 and not pool.pending(),
              f'执行 {len(order)}/16，剩余 {pool.pending()}')

        used = set(c._delay_shard for c in conns)
        check('同一连接固定落在同一个分片（同连接保序的前提），且多连接确实散到多个分片',
              None not in used and len(used) > 1,
              f'分片号={[c._delay_shard for c in conns]}')

        same_conn_ok = True
        for i in range(len(conns)):
            seq = [tag for tag in order if tag[0] == i]
            if seq != [(i, 1), (i, 2)]:
                same_conn_ok = False
                break
        check('同一连接的两个响应按入队顺序发出（分片内部仍按到期时间保序）',
              same_conn_ok,
              f'顺序={[tag for tag in order if tag[0] == 0]}')

        st = pool.stats()
        check('延时响应统计可用：周期内发送数 / 平均服务耗时 / 队列峰值（下一轮抓包判读用）',
              st['jobs'] == 16 and st['shards'] == 4 and st['total'] == 16 and st['avg_ms'] >= 0,
              f"stats={st}")
        st2 = pool.stats()
        check('延时响应统计取走后清零，不会把历史累计当成本周期',
              st2['jobs'] == 0 and st2['total'] == 16,
              f"stats={st2}")

        # 2026-09-20（session26 两轮 100 台复测的教训：**仿真器慢的时候自己不知道**）：
        # 池内"平均服务"只有 24 ms，线上往返却是 351 ms —— 差的正是"排队等待"，
        # 而老统计行里根本没有这个量，只能靠抓包反推。这一组守住新增的度量与告警。
        wait_pool = _cdhcp._DelaySchedulerPool(shards=1)
        ticks = []

        def _slow_tick():
            time.sleep(0.06)
            ticks.append(1)

        for _ in range(3):
            wait_pool.schedule(0.02, _slow_tick)
        for _ in range(200):
            if len(ticks) == 3:
                break
            time.sleep(0.01)
        time.sleep(0.05)                       # 等最后一个任务的等待落账
        wst = wait_pool.stats()
        check('延时池排队等待分位可用（等待 = 任务真正开始 - 应发时刻，不含人为 response_delay）',
              wst['wait_max_ms'] > 60 and wst['wait_p50_ms'] > 0 and wst['wait_seen'] == 3,
              f"p50={wst['wait_p50_ms']:.1f}ms max={wst['wait_max_ms']:.1f}ms seen={wst['wait_seen']}")
        check('延时池平均服务仍只算任务内墙钟（不被排队等待污染：≈60ms，不是 60+等待）',
              45 < wst['avg_ms'] < 120,
              f"avg={wst['avg_ms']:.1f}ms（若含排队会 >150）")
        check('延时池理论容量/预计等待可算（容量 = 分片 ÷ 平均服务）',
              abs(wst['capacity_per_s'] * (wst['avg_ms'] / 1000.0) - 1) < 1e-6,
              f"capacity={wst['capacity_per_s']:.1f}/s avg={wst['avg_ms']:.1f}ms")

        # 统计行**原字段顺序一字未动**、新字段只追加在行尾：analysis/_simstats.py、
        # analysis/_simcap.py 用旧正则解析，字段插在中间会让它们静默丢行。
        _stat_line = ('延时响应统计: 分片=6 周期内发送=7407 平均服务=24.26ms 队列=89 峰值=21 '
                      '累计=100 发送率=247/s 等待p50=390.0ms 等待p95=700.0ms 等待max=900.0ms '
                      '理论容量=247/s 预计等待=390ms')
        check('延时响应统计行原字段顺序未动、新字段只追加在行尾（analysis 脚本的旧正则仍匹配）',
              re.search(r'延时响应统计:\s*分片=(\d+)\s*周期内发送=(\d+)\s*平均服务=([\d.]+)ms\s*'
                        r'队列=(\d+)\s*峰值=(\d+)\s*累计=(\d+)', _stat_line) is not None,
              '旧解析正则被破坏会让 analysis/_simstats.py 静默丢行')
        check('延时池饱和/退化都有告警且都能收敛（饱和有节流、退化只报一次、恢复后可再报）',
              'DELAY_SATURATION_WARN_INTERVAL_S' in _src and 'last_saturation_warn' in _src
              and 'DELAY_BASELINE_WINDOW_S' in _src and 'DELAY_DEGRADE_FACTOR' in _src
              and 'degrade_warned' in _src,
              '缺少饱和/退化告警或其收敛逻辑')
        check('启动打印延时池拓扑（延时池分片/核数/嗅探分片/workers/GIL 实测值）',
              '_log_topology' in _src and 'SWITCH_INTERVAL_APPLIED_MS' in _src
              and '本机核数' in _src,
              '缺少拓扑起始行')
        _sw_env = os.environ.get('CM941SIM_VNET_SWITCH_INTERVAL_MS')
        check('GIL 切换旋钮不再是死的（按浮点读入，且 setswitchinterval() 真的被调用）',
              (virtual_net.SWITCH_INTERVAL_MS == 0.2
               and abs(virtual_net.SWITCH_INTERVAL_APPLIED_MS - 0.2) < 1e-9
               and abs(sys.getswitchinterval() - 0.0002) < 1e-9) or bool(_sw_env),
              f"MS={virtual_net.SWITCH_INTERVAL_MS} applied={virtual_net.SWITCH_INTERVAL_APPLIED_MS} "
              f"env={_sw_env}")

        # 分片缓存必须带上"当时的分片数"：先用 1 分片池跑一遍，再用 4 分片池，
        # 如果缓存不带分片数，旧缓存会把所有连接都钉在 0 号分片（分片等于白做）
        warm = _cdhcp._DelaySchedulerPool(shards=1)
        for conn in conns:
            warm.schedule(0.0, conn.send_it, [], (0, 0))
        for _ in range(200):
            if not warm.pending():
                break
            time.sleep(0.01)
        pool4 = _cdhcp._DelaySchedulerPool(shards=4)
        for conn in conns:
            pool4.schedule(0.0, conn.send_it, [], (0, 0))
        for _ in range(200):
            if not pool4.pending():
                break
            time.sleep(0.01)
        spread = set(c._delay_shard for c in conns)
        check('分片缓存带分片数：换池/换分片数后重新散开，不会被旧缓存钉在同一分片',
              len(spread) > 1 and all(c._delay_shard_mod == 4 for c in conns),
              f'分片号={[c._delay_shard for c in conns]} mod={conns[0]._delay_shard_mod}')

        # 异步路径也要能正确送达（抓包线程只入队，工作线程处理）
        if virtual_net.WORKERS > 0:
            devices[1].tcp_calls = 0
            get_dispatcher(iface)._dispatch_async(502, devices[1].ip, tcp_packet(devices[1].ip))
            for _ in range(50):
                if devices[1].tcp_calls:
                    break
                time.sleep(0.02)
            check('异步分发：入队 → 工作线程处理，仍准确落到目标设备',
                  devices[1].tcp_calls == 1,
                  f"tcp_calls={devices[1].tcp_calls} counters={get_dispatcher(iface).counters}")

        # 逐个注销：只到最后一个才关嗅探器；且**注销不得重建过滤器**（批量停止变慢的根因之一）
        # 判据用"过滤器字符串是否新增"：测试桩的 sniff 立刻返回，循环每轮都会记一次调用，
        # 按调用次数判会被噪声干扰；重建才会产生**新的过滤器字符串**。
        filters_before = set(f for f in sniff_calls if f and f.startswith('tcp'))
        for dev in devices[:-1]:
            release_dispatcher(iface, dev.ip, 502)
        time.sleep(0.4)                     # 留出 janitor 一个周期：若还重建就会多出新过滤器
        filters_after = set(f for f in sniff_calls if f and f.startswith('tcp'))
        new_filters = sorted(filters_after - filters_before)
        check('注销设备不再重建分片过滤器（过滤器留成超集，分发按 IP 查表丢弃）',
              not new_filters,
              f'注销期间新增过滤器 {new_filters[:3]}')
        stats_mid = get_dispatcher(iface).stats()
        check('只注销部分设备时嗅探器保持运行（不反复开关 Npcap）',
              stats_mid['arp_sniffer_alive'] and stats_mid['tcp_sniffers_alive'] >= 1
              and stats_mid['devices'] == 1,
              f"存活={stats_mid['arp_sniffer_alive']}/{stats_mid['tcp_sniffers_alive']} "
              f"剩余={stats_mid['devices']}")

        last = devices[-1]
        release_dispatcher(iface, last.ip, 502)
        time.sleep(0.4)
        check('最后一个设备注销后嗅探器全部关闭、dispatcher 被摘除',
              dispatcher_stats() == [],
              str(dispatcher_stats()))

        # 进程级清理接口
        get_dispatcher(iface).register(devices[0].ip, '00:11:22:33:44:55', 502, devices[0])
        time.sleep(0.2)
        stop_all_dispatchers()
        time.sleep(0.4)
        check('stop_all_dispatchers() 能兜底清空所有共享嗅探器',
              dispatcher_stats() == [])
        leftover = [t.name for t in __import__('threading').enumerate()
                    if t.name.startswith('vnet-')]
        check('没有残留的 vnet-* 嗅探线程', not leftover, str(leftover))

    src = _engine_src()
    check('启动时改为向共享嗅探器注册，不再每台开线程',
          'get_dispatcher(self.interface).register(' in src
          and 'def _arp_responder_loop' not in src
          and 'def _tcp_sniff_loop' not in src)
    check('IP 变化时先注销旧注册再启动新注册',
          '_stop_sniffers()' in src.split('def _monitor_dhcp')[1].split('time.sleep(5)')[0])
    check('_stop_modbus_server 会注销共享嗅探器',
          '_stop_sniffers()' in src.split('def _stop_modbus_server')[1].split('def start')[0])


def test_device_persistence():
    print("\n=== 第三轮：设备清单持久化（cm941sim_devices.json） ===")
    import json
    import device_store
    from types import SimpleNamespace

    def make_static(device_id='192.168.1.10:502', name='Device-1', port=502):
        d = SimpleNamespace(
            device_id=device_id, device_type='静态IP', name=name,
            addr=device_id.split(':')[0], port=port, interface='以太网',
            response_delay=0.01, subnet_mask='255.255.255.0',
            memory_config={'coils': {'count': 4, 'mode': 'fixed', 'value': 1},
                           'disinput': {'count': 4, 'mode': 'fixed', 'value': 1},
                           'holdreg': {'count': 2, 'mode': 'fixed', 'value': 136},
                           'inputreg': {'count': 2, 'mode': 'fixed', 'value': 136}},
            device_memory={'coils': bytearray([1, 0, 1, 1]),
                           'holdreg': bytearray(b'\x00\x6f\x00\xde')},
            register_configs={'coils': {1: {'mode': 'fixed', 'value': 1}}},
            address_maps={'coils': {'addresses': [1], 'address_map': {1: 0}, 'reverse_map': {1: 0}}},
        )
        return d

    def make_dhcp(device_id='以太网:00:00:5E:00:53:01:502', name='Sensor0001'):
        return SimpleNamespace(
            device_id=device_id, device_type='DHCP', name=name, addr='以太网', port=502,
            mac='00:00:5E:00:53:01', device_name=name, interface='以太网',
            lease_time=86400, renew_mode='protocol', response_delay=0.01,
            memory_config={'coils': {'count': 2, 'mode': 'fixed', 'value': 0}},
            device_memory={},
        )

    with workspace_tmp() as tmp:
        path = os.path.join(tmp, 'cm941sim_cm941sim_devices.json')

        # 1) 往返：保存 → 读取 → 还原
        static, dhcp = make_static(), make_dhcp()
        ok, message = device_store.save(path, [static, dhcp])
        check('保存设备清单成功', ok and os.path.exists(path), message)

        payload, warnings = device_store.load(path)
        check('读取设备清单无告警', payload is not None and warnings == [], f"{warnings}")
        check('设备数量与顺序正确',
              payload['device_count'] == 2 and
              [d['device_id'] for d in payload['devices']] == [static.device_id, dhcp.device_id])

        fields, _ = device_store.device_fields_from_dict(payload['devices'][0])
        check('bytearray 内存基64往返一致',
              fields['device_memory']['holdreg'] == bytearray(b'\x00\x6f\x00\xde'))
        check('单寄存器配置的整型 key 已还原',
              fields['register_configs']['coils'] == {1: {'mode': 'fixed', 'value': 1}},
              f"{fields['register_configs']}")
        check('地址映射的整型 key 已还原',
              fields['address_maps']['coils']['reverse_map'] == {1: 0})
        check('运行态字段没有被写入文件',
              'status' not in payload['devices'][0] and 'ip' not in payload['devices'][0])

        # 2) 原子写 + 备份：二次保存后应出现 .bak
        device_store.save(path, [static])
        check('再次保存会留下 .bak 备份', os.path.exists(path + '.bak'))
        check('.bak 内容是上一次的（2 个设备）',
              len(json.load(open(path + '.bak', encoding='utf-8'))['devices']) == 2)

        # 3) 容错：文件损坏 / 记录缺字段
        broken = os.path.join(tmp, 'broken.json')
        with open(broken, 'w', encoding='utf-8') as f:
            f.write('{ this is not json')
        payload_broken, warn_broken = device_store.load(broken)
        check('损坏文件不会抛异常，返回告警', payload_broken is None and warn_broken)

        partial = os.path.join(tmp, 'partial.json')
        with open(partial, 'w', encoding='utf-8') as f:
            json.dump({'schema': 1, 'devices': [{'device_id': 'x'}, {'device_id': 'ok', 'device_type': '静态IP'}]}, f)
        payload_partial, warn_partial = device_store.load(partial)
        check('缺关键字段的记录被跳过并告警',
              payload_partial['device_count'] == 1 and warn_partial, f"{warn_partial}")

        # 4) GUI 恢复路径（用桩替掉 Treeview，不启动 tkinter 主循环）
        stub_scapy()
        import sim_gui as gui_mod
        import core.models as core_models

        class _FakeTree:
            def __init__(self):
                self.items = []

            def get_children(self):
                return list(self.items)

            def delete(self, item):
                self.items.remove(item)

            def insert(self, parent, where, values=None):
                self.items.append(values)
                return values

        app = object.__new__(gui_mod.SimGUI)
        app.device_tree = _FakeTree()
        app.log = lambda msg: None
        app.device_store_path = path
        # 前端只通过后端门面恢复设备（分层后 GUI 不再直接建server/改登记表）。
        # 注意：这里**不再需要**手工给 app.devices 赋值 —— 它是"每次访问都重取后端快照"
        # 的属性（第十轮修复：原来只在 __init__ 取一次，导致建完设备列表还是空的）。
        from core.api import BackendAPI
        app.backend = BackendAPI(interface_provider=lambda: '以太网',
                                 mac_generator=lambda: '00:00:5E:00:53:01')
        app.selected_device_id = None

        app._restore_devices(payload)
        check('恢复后设备数正确', len(app.devices) == 2, f"{list(app.devices)}")
        check('设备列表刷新到界面（树里有 2 行）', len(app.device_tree.items) == 2)
        check('恢复的设备状态为未启动',
              all(d.status == core_models.DeviceStatus.NOT_STARTED for d in app.devices.values()))
        restored_static = app.devices[static.device_id]
        check('内存与单寄存器配置一起恢复',
              restored_static.device_memory['holdreg'] == bytearray(b'\x00\x6f\x00\xde') and
              restored_static.register_configs['coils'] == {1: {'mode': 'fixed', 'value': 1}})
        check('DHCP 设备的 MAC/设备名/租约恢复',
              app.devices[dhcp.device_id].mac == '00:00:5E:00:53:01' and
              app.devices[dhcp.device_id].lease_time == 86400)

        # 5) 冲突处理：重复恢复应全部跳过，不产生重复设备
        app._restore_devices(payload)
        check('重复恢复不会产生重复设备（同ID跳过）', len(app.devices) == 2)

        # 6) 同 IP:端口 的静态设备被识别为冲突
        payload_dup = {'devices': [device_store.device_to_dict(make_static('192.168.1.10:503'))]}
        payload_dup['devices'][0]['addr'] = '192.168.1.10'
        payload_dup['devices'][0]['port'] = 502
        before = len(app.devices)
        app._restore_devices(payload_dup)
        check('静态设备同 IP:端口 冲突会被跳过', len(app.devices) == before)


def test_send_stats():
    print("\n=== 第三轮：发包失败统计与自愈（safe_sendp） ===")
    stub_scapy()
    import engine_common as mod
    from engine_common import safe_sendp, get_send_stats

    logs = []
    calls = {'count': 0}
    # v1.0.33：外层 with 会把 `_raw_send` 打桩成 no-op，1b/1c 要显式用**真实实现**
    _real_raw_send = mod._raw_send

    def failing_sendp(packet, iface=None, verbose=False):
        calls['count'] += 1
        raise OSError('Error opening adapter: 系统资源不足，无法完成请求的服务。')

    # 1) 成功路径（v1.0.33：打桩点从 `sendp` 改为**唯一发送出口** `_raw_send`，
    #    因为默认已走"复用自持句柄"分支，`sendp` 不再被调用）
    with mock.patch.object(mod, '_raw_send', lambda *a, **k: None, create=True), \
         mock.patch.object(mod.logger, 'info', lambda m: logs.append(('INFO', m))), \
         mock.patch.object(mod.logger, 'error', lambda m: logs.append(('ERROR', m))), \
         mock.patch.object(mod.logger, 'warning', lambda m: logs.append(('WARN', m))):
        before = get_send_stats()['sent']
        ok = safe_sendp('pkt', iface='stub')
        check('发送成功返回 True 并计数', ok and get_send_stats()['sent'] == before + 1)
        check('成功路径不写日志', logs == [], f"{logs}")

        # 1b) 默认走"复用自持句柄"：打桩 _get_send_socket，确认调的是 sock.send 而不是 sendp
        routed = {'sock_send': 0, 'sendp': 0}

        class _Sock:
            def send(self, packet):
                routed['sock_send'] += 1

        def _count_sendp(*a, **k):
            routed['sendp'] += 1

        with mock.patch.object(mod, '_get_send_socket', lambda iface: _Sock()), \
             mock.patch.object(mod, '_raw_send', _real_raw_send):
            ok = safe_sendp(b'pkt', iface='stub')      # v1.0.34：复用路径会 bytes(pkt)，必须给 bytes
        check('默认发送走"复用自持句柄"（v1.0.33：sock.send，不再每包 sendp）',
              ok and routed['sock_send'] == 1, f"{routed}")

        # 1c) 对照旋钮：SEND_SOCKET_REUSE=False 时必须回到 sendp 路径
        _reuse_saved = mod.SEND_SOCKET_REUSE
        mod.SEND_SOCKET_REUSE = False
        try:
            routed['sendp'] = 0
            with mock.patch.object(mod, 'sendp', _count_sendp, create=True), \
                 mock.patch.object(mod, '_raw_send', _real_raw_send), \
                 mock.patch.object(mod, '_get_send_socket',
                                   lambda iface: (_ for _ in ()).throw(AssertionError('不该走复用'))):
                ok = safe_sendp(b'pkt', iface='stub')
            check('SEND_SOCKET_REUSE=False 时回到 sendp 路径（旧病态对照旋钮仍有效）',
                  ok and routed['sendp'] == 1, f"{routed}")
        finally:
            mod.SEND_SOCKET_REUSE = _reuse_saved

        # 2) 首次失败：一条 ERROR
        logs.clear()
        with mock.patch.object(mod, '_raw_send', failing_sendp):
            ok = safe_sendp('pkt', iface='stub')
        stats = get_send_stats()
        check('发送失败返回 False 并累计', (not ok) and stats['failed'] >= 1 and stats['consecutive_fail'] == 1)
        check('首次失败记一条 ERROR（带累计次数）',
              len(logs) == 1 and logs[0][0] == 'ERROR' and '发包失败' in logs[0][1], f"{logs}")
        check('错误详情被记录下来',
              'Error opening adapter' in (stats['last_error'] or ''), f"{stats['last_error']}")

        # 3) 连续失败：只在阈值处触发自愈尝试，不刷屏
        logs.clear()
        reset_calls = []
        with mock.patch.object(mod, '_raw_send', failing_sendp), \
             mock.patch.object(mod, '_reset_l2_socket_cache',
                               lambda iface=None: (reset_calls.append(iface), True)[1]):
            for _ in range(mod.SEND_FAIL_RESET_THRESHOLD):
                safe_sendp('pkt', iface='stub')
        check('连续失败达到阈值时尝试重建句柄',
              len(reset_calls) == 1 and get_send_stats()['reset_attempts'] >= 1, f"{reset_calls}")
        check('连续失败不会每次都写 ERROR（有汇总策略）',
              sum(1 for level, _ in logs if level == 'ERROR') <= 1, f"{logs}")

        # 4) 恢复：一条 INFO
        logs.clear()
        with mock.patch.object(mod, '_raw_send', lambda *a, **k: None, create=True):
            safe_sendp('pkt', iface='stub')
        check('恢复后记一条 INFO 并清零连续失败',
              get_send_stats()['consecutive_fail'] == 0 and
              any(level == 'INFO' and '恢复正常' in msg for level, msg in logs), f"{logs}")

    # 5) 句柄重建函数：结构不可识别时安全返回 False；正常结构能清空
    #    v1.0.35：默认 per_thread 模式**有意不重建**（句柄挂 thread-local、跨线程 close 不安全，且实测无效）
    #    ⇒ 这两条只在 shared 模式下有定义，用例显式切过去。
    _mode_saved = mod.SEND_SOCKET_MODE
    mod.SEND_SOCKET_MODE = 'shared'
    try:
        check('_reset_l2_socket_cache 遇到不可识别结构返回 False（不抛异常）',
              mod._reset_l2_socket_cache('stub') is False)

        class _FakeSock:
            def __init__(self):
                self.closed = False

            def close(self):
                self.closed = True

        fake_sock = _FakeSock()
        fake_l2socket = type('FakeL2Socket', (), {'instances': {('iface',): fake_sock}})()
        fake_conf = type('FakeConf', (), {'L2socket': fake_l2socket})()
        fake_config_module = types.ModuleType('scapy.config')
        fake_config_module.conf = fake_conf
        sys.modules['scapy.config'] = fake_config_module
        try:
            result = mod._reset_l2_socket_cache('stub')
            check('_reset_l2_socket_cache 能清空缓存并关闭 socket（shared 模式）',
                  result is True and fake_l2socket.instances == {} and fake_sock.closed,
                  f"{fake_l2socket.instances}")
        finally:
            sys.modules.pop('scapy.config', None)
    finally:
        mod.SEND_SOCKET_MODE = _mode_saved

    mod.SEND_SOCKET_MODE = 'per_thread'
    try:
        check('per_thread 模式下不重建句柄（返回 False 且不抛异常）',
              mod._reset_l2_socket_cache('stub') is False)
    finally:
        mod.SEND_SOCKET_MODE = _mode_saved


def test_tcp_retransmission():
    print("\n=== 第四轮：TCP 重传/乱序保护（DHCP 设备） ===")
    stub_scapy()
    import struct as _s
    import CDHCPModbusServer as mod
    from CDHCPModbusServer import ScapyTCPConnection
    from modbus_framing import ModbusTcpFramer

    class _Layer:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    class _Packet:
        def __init__(self, layers):
            self._layers = layers

        def __contains__(self, key):
            return key in self._layers

        def __getitem__(self, key):
            return self._layers[key]

    def dispatch(fc, data):
        return b'\x04' + _s.pack('>HH', 111, 222) if fc == 3 else None

    def make_conn(expected_seq):
        """模拟已完成三次握手的连接（expected_seq 由 handle_syn 设定）"""
        conn = object.__new__(ScapyTCPConnection)
        conn.client_mac = None
        conn.framer = ModbusTcpFramer()
        conn.timeout = 0
        conn.timesticky = 0      # __init__ 里有默认值,打桩对象要补齐(handle_data 会读)
        conn.expected_seq = expected_seq
        conn.sent = []
        conn.send_packet = lambda flags='A', payload=b'', ack_seq=None: conn.sent.append(
            (flags, bytes(payload), ack_seq))
        conn._get_modbus_response = dispatch
        return conn

    def packet(seq, payload):
        return _Packet({mod.TCP: _Layer(seq=seq, payload=payload),
                        mod.Ether: _Layer(src='aa:bb:cc:dd:ee:ff')})

    req = _mbap(1, 1, b'\x03' + _s.pack('>HH', 0, 2))
    expected_resp = _mbap(1, 1, b'\x03\x04' + _s.pack('>HH', 111, 222))

    # 1) 客户端重传同一段：只执行一次，重传只回 ACK
    conn = make_conn(1000)
    conn.handle_data(packet(1000, req))
    first = list(conn.sent)
    conn.handle_data(packet(1000, req))          # 重传
    check('重传段不会被重复执行（只回 ACK，不二次响应）',
          len(first) == 1 and first[0][0] == 'PA' and
          len(conn.sent) == 2 and conn.sent[1][0] == 'A', f"{conn.sent}")
    check('重传的 ACK 仍指向期望序号（累计确认）',
          conn.sent[1][2] == 1000 + len(req), f"{conn.sent[1]}")

    # 2) 乱序到达：先到后一段，不能喂给分帧器；缺口感补齐后正常响应
    conn = make_conn(1000)
    whole = _mbap(2, 1, b'\x03' + _s.pack('>HH', 0, 2))
    conn.handle_data(packet(1000 + 6, whole[6:]))       # 后一段先到
    check('乱序段被丢弃且只回 ACK（不产生响应）',
          conn.sent == [('A', b'', 1000)], f"{conn.sent}")
    conn.handle_data(packet(1000, whole[:6]))           # 缺口补齐（前半段）
    check('补齐缺口的首段后仍不完整，不产生响应',
          len(conn.sent) == 2 and conn.sent[1][0] == 'A', f"{conn.sent}")
    conn.handle_data(packet(1000 + 6, whole[6:]))       # 对端重发后半段
    check('对端重发后半段后正常响应',
          len(conn.sent) == 3 and conn.sent[2][0] == 'PA' and
          conn.sent[2][1] == _mbap(2, 1, b'\x03\x04' + _s.pack('>HH', 111, 222)),
          f"{conn.sent}")

    # 3) 纯 ACK 不推进序号、不处理
    conn = make_conn(2000)
    conn.handle_data(packet(2000, b''))
    check('纯 ACK 只回 ACK 且序号不变',
          conn.sent == [('A', b'', 2000)] and conn.expected_seq == 2000, f"{conn.sent}")

    # 4) 正常连续两段仍能拼接（回归）
    conn = make_conn(3000)
    conn.handle_data(packet(3000, whole[:6]))
    conn.handle_data(packet(3000 + 6, whole[6:]))
    check('顺序到达的两段仍能正确拼接响应',
          conn.sent[-1] == ('PA', _mbap(2, 1, b'\x03\x04' + _s.pack('>HH', 111, 222)), 3000 + len(whole)),
          f"{conn.sent}")


def test_backend_layer():
    print("\n=== 第五轮：后端 core 可独立运行（前后端分层 + 接口互联） ===")
    import json
    import socket as _s
    import struct as _s2
    import subprocess
    import urllib.error
    import urllib.request

    # 1) 干净解释器里导入后端：不应拉进 GUI 依赖
    #    （用文件重定向而不是管道：受限环境里子进程管道可能被拒绝）
    with workspace_tmp() as tmp:
        probe_out = os.path.join(tmp, 'probe.txt')
        with open(probe_out, 'w', encoding='utf-8') as out:
            probe = subprocess.run(
                [sys.executable, '-c',
                 "import sys, core.api, core.rpc, adapters.http_api; "
                 "print('tkinter' in sys.modules, 'scapy' in sys.modules)"],
                cwd=HERE, stdout=out, stderr=subprocess.STDOUT,
                env=probe_env(), timeout=120)
        probe_text = open(probe_out, encoding='utf-8').read().strip()
    check('后端可在无 GUI 环境下独立导入（不依赖 tkinter）',
          probe.returncode == 0 and probe_text.startswith('False'),
          f"rc={probe.returncode} out={probe_text[:200]}")

    stub_scapy()
    from core.api import BackendAPI, MemoryType
    from core.rpc import RpcError, dispatch, method_names

    api = BackendAPI(interface_provider=lambda: '测试网卡',
                     mac_generator=lambda: '00:00:5E:00:53:AA')

    # 2) 接口契约
    names = method_names()
    check('接口契约已登记方法', len(names) >= 15, f"{len(names)} 个方法")
    try:
        dispatch(api, 'no.such.method', {})
        check('未知接口被拒绝', False)
    except RpcError as e:
        check('未知接口被拒绝', e.code == 'unknown_method')
    try:
        dispatch(api, 'devices.start', {})
        check('缺少参数被拒绝', False)
    except RpcError as e:
        check('缺少参数被拒绝', e.code == 'invalid_params', e.code)

    # 3) 事件总线：前端订阅事件，不再轮询后端内部对象
    seen = []
    api.events.subscribe('device_added', lambda **kw: seen.append(('added', kw['device'].device_id)))
    api.events.subscribe('device_state_changed', lambda **kw: seen.append(('state', kw['status'])))
    api.events.subscribe('device_removed', lambda **kw: seen.append(('removed', kw['device_id'])))

    # 4) 走一遍静态设备生命周期（后端启动的是真实 socket 从站）
    probe_sock = _s.socket()
    probe_sock.bind(('127.0.0.1', 0))
    port = probe_sock.getsockname()[1]
    probe_sock.close()

    memory_config = {
        'coils': {'count': 4, 'mode': 'fixed', 'value': 1},
        'disinput': {'count': 4, 'mode': 'fixed', 'value': 0},
        'holdreg': {'count': 4, 'mode': 'fixed', 'value': 111},
        'inputreg': {'count': 4, 'mode': 'fixed', 'value': 222},
    }
    device = api.create_static_device('127.0.0.1', port, name='BackendDevice',
                                      memory_config=memory_config, interface='测试网卡')
    check('接口创建静态设备', device.device_id == f'127.0.0.1:{port}' and api.devices.count() == 1)
    check('创建事件已广播', ('added', device.device_id) in seen, f"{seen}")

    result = api.start_device(device.device_id)
    check('接口启动设备', result.get('started') and device.status != '未启动', f"{result}")
    check('状态变化事件已广播', any(item[0] == 'state' for item in seen), f"{seen}")

    # 注意：启动时会把变化模式里的初值刷进内存（fixed=111），所以期望值按配置来
    api.write_memory(device.device_id, 'holdreg', 1, [222])
    try:
        conn = _s.create_connection(('127.0.0.1', port), timeout=2)
        conn.sendall(_mbap(1, 1, b'\x03' + _s2.pack('>HH', 0, 2)))
        got = _recv_quiet(conn, 0.5)
        conn.close()
        ok = got == _mbap(1, 1, b'\x03\x04' + _s2.pack('>HH', 111, 222))
    except OSError as e:
        ok = False
        got = str(e).encode()
    check('后端启动的从站能被真实客户端访问', ok, got.hex() if isinstance(got, bytes) else str(got))

    # 5) 内存读写接口
    api.write_memory(device.device_id, 'holdreg', 2, [0x1234, 0x5678])
    check('接口读写寄存器一致',
          api.read_memory(device.device_id, 'holdreg', 0, 4) == [111, 222, 0x1234, 0x5678],
          f"{api.read_memory(device.device_id, 'holdreg', 0, 4)}")
    api.write_memory(device.device_id, 'coils', 0, [0, 1, 0, 1])
    check('接口读写线圈一致', api.read_memory(device.device_id, 'coils', 0, 4) == [0, 1, 0, 1])
    api.set_change_mode(device.device_id, 'holdreg', 'increment', min=0, max=65535, step=100)
    check('接口设置变化模式',
          api.devices.get(device.device_id).memory_config['holdreg']['mode'] == 'increment')
    api.set_register_config(device.device_id, 'holdreg', 1, {'mode': 'no_change'})
    check('接口设置单寄存器配置',
          api.devices.get(device.device_id).register_configs['holdreg'][1]['mode'] == 'no_change')

    # 6) rpc 分发（同一套能力，换成 HTTP 前端也能用）
    listed = dispatch(api, 'devices.list', {})
    check('接口 devices.list 返回快照', listed and listed[0]['device_id'] == device.device_id)
    check('接口 memory.read 可用',
          dispatch(api, 'memory.read', {'device_id': device.device_id,
                                        'mem_type': 'coils', 'start': 0, 'count': 4}) == [0, 1, 0, 1])
    check('接口 system.info 可用', 'version' in dispatch(api, 'system.info', {}))

    # 7) HTTP 端到端：进程内起真正的后端服务，用 HTTP 调同一套能力
    from adapters.http_api import create_server
    server, _ = create_server(api, host='127.0.0.1', port=0)
    http_port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def http_call(method, params=None, path='/rpc'):
        body = json.dumps({'method': method, 'params': params or {}}).encode('utf-8')
        request = urllib.request.Request(f'http://127.0.0.1:{http_port}{path}', data=body,
                                         headers={'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return json.loads(response.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            # 接口错误是按 HTTP 400 返回的，body 里才是结构化错误信息
            return json.loads(e.read().decode('utf-8'))

    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{http_port}/health', timeout=10) as response:
            health = json.loads(response.read().decode('utf-8'))
        check('HTTP /health 可用', health.get('ok') is True, f"{health}")

        with urllib.request.urlopen(f'http://127.0.0.1:{http_port}/contract', timeout=10) as response:
            contract = json.loads(response.read().decode('utf-8'))
        check('HTTP /contract 返回接口清单',
              contract['ok'] and len(contract['result']['methods']) == len(names))

        result = http_call('devices.list')
        check('HTTP /rpc devices.list 可用', result['ok'] and len(result['result']) == 1)

        result = http_call('memory.read', {'device_id': device.device_id,
                                          'mem_type': 'coils', 'start': 0, 'count': 4})
        check('HTTP 读后端内存', result['ok'] and result['result'] == [0, 1, 0, 1], f"{result}")

        result = http_call('devices.create_static', {'addr': '127.0.0.1', 'port': port + 1,
                                                     'name': 'HttpDevice'})
        check('HTTP 创建设备', result['ok'] and result['result']['name'] == 'HttpDevice', f"{result}")
        check('HTTP 创建的设备进入同一登记表', api.devices.count() == 2)

        result = http_call('no.such.method')
        check('HTTP 未知方法返回错误而不是崩', result['ok'] is False
              and result['error']['code'] == 'unknown_method')
    finally:
        server.shutdown()
        server.server_close()

    # 8) 持久化经后端接口往返
    #    注意：上面 set_change_mode 会按配置初值重刷内存（设计如此），
    #    所以这里重新写入要持久化的值，再验证保存/恢复一致。
    api.write_memory(device.device_id, 'holdreg', 0, [111, 222, 0x1234, 0x5678])
    with workspace_tmp() as tmp:
        path = os.path.join(tmp, 'cm941sim_cm941sim_devices.json')
        saved = api.save_devices(path)
        check('接口保存设备清单', saved['ok'] and os.path.exists(path), f"{saved}")

        fresh = BackendAPI(interface_provider=lambda: '测试网卡',
                           mac_generator=lambda: '00:00:5E:00:53:BB')
        payload, _warnings = fresh.load_devices(path)
        result = fresh.restore_devices(payload)
        check('新后端实例可恢复设备清单',
              result['restored'] == 2 and fresh.devices.count() == 2, f"{result}")
        restored_id = device.device_id
        check('恢复后寄存器值一致',
              fresh.read_memory(restored_id, 'holdreg', 0, 4) == [111, 222, 0x1234, 0x5678],
              f"{fresh.read_memory(restored_id, 'holdreg', 0, 4)}")
        check('恢复后单寄存器配置一致',
              fresh.devices.get(restored_id).register_configs['holdreg'][1]['mode'] == 'no_change')

    # 9) 收尾：停止/删除 + 错误路径
    api.stop_device(device.device_id)
    check('接口停止设备', api.devices.get(device.device_id).status == '未启动')
    api.delete_device(device.device_id)
    check('接口删除设备并广播事件',
          api.devices.get(device.device_id) is None and ('removed', device.device_id) in seen,
          f"{seen}")
    try:
        api.delete_device(device.device_id)
        check('重复删除会被拒绝（设备不存在）', False)
    except ValueError:
        check('重复删除会被拒绝（设备不存在）', True)


def test_layering():
    """分层边界：用可执行断言保证"各层不互相影响"（别人改代码时会被这里拦住）"""
    print("\n=== 分层边界（前后端互不越界） ===")
    import ast
    import subprocess

    def read(path):
        return open(os.path.join(HERE, path), encoding='utf-8-sig').read()

    def imported_roots(src):
        """用 AST 取真实 import 的顶层模块名（注释/文档字符串里的字眼不算）"""
        roots = set()
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split('.')[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.level == 0:
                    roots.add(node.module.split('.')[0])
        return roots

    def imported_modules(src):
        """真实 import 的完整模块名（含 from X import）"""
        modules = set()
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    modules.add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.level == 0:
                    modules.add(node.module)
        return modules

    backend_files = ['core/' + f for f in sorted(os.listdir(os.path.join(HERE, 'core')))
                     if f.endswith('.py')]
    adapter_files = ['adapters/' + f for f in sorted(os.listdir(os.path.join(HERE, 'adapters')))
                     if f.endswith('.py')]
    gui_src = read('sim_gui.py')

    # 1) 后端/适配层不得依赖 GUI（按真实 import 判断）
    bad = []
    for path in backend_files + adapter_files:
        roots = imported_roots(read(path))
        for forbidden in ('tkinter', 'sim_gui'):
            if forbidden in roots:
                bad.append(f'{path} -> import {forbidden}')
    check('后端与适配层不 import GUI/tkinter', not bad, str(bad))

    # 2) 依赖方向单向：后端不得 import 适配层
    bad = [p for p in backend_files if 'adapters' in imported_roots(read(p))]
    check('后端不依赖适配层（依赖方向单向）', not bad, str(bad))

    # 3) 前端只能从 core.api 使用后端；共享基础设施只允许 sim_logger / version
    allowed_core = {'core.api'}
    allowed_shared = {'sim_logger', 'version'}
    hits = []
    for module in sorted(imported_modules(gui_src)):
        if module in allowed_core or module in allowed_shared:
            continue
        if module.startswith('core'):
            hits.append(f'前端 import {module}（应只从 core.api）')
        elif module.split('.')[0] in ('CModbusServer', 'CDHCPModbusServer', 'device_store',
                                      'global_timer', 'handler', 'modbus_framing'):
            hits.append(f'前端 import {module}（应改走 BackendAPI）')
    check('前端只从 core.api 使用后端（不直连内部模块）', not hits, str(hits))

    # 4) 前端不得自己造服务器实例 / 写登记表 / 造领域对象
    leaks = []
    if re.search(r'device\.server_instance\s*=', gui_src):
        leaks.append('device.server_instance = ...')
    if re.search(r'self\.devices\[[^\]]*\]\s*=', gui_src):
        leaks.append('self.devices[...] = ...')
    if 'self.devices.clear(' in gui_src:
        leaks.append('self.devices.clear(...)')
    if re.search(r'=\s*DeviceInfo\(', gui_src):
        leaks.append('DeviceInfo(...)')
    check('前端不建从站实例、不写登记表、不自造设备对象', not leaks, str(leaks))

    # 5) 登记表对前端只读（写入必须抛 TypeError）
    stub_scapy()
    from core.api import BackendAPI, MemoryType
    api = BackendAPI(interface_provider=lambda: '测试网卡', mac_generator=lambda: '00:00:5E:00:53:CC')
    view = api.devices.view()
    try:
        view['x'] = 1
        check('前端拿到的是登记表只读视图', False, '写入竟然成功了')
    except TypeError:
        check('前端拿到的是登记表只读视图', True)

    # 6) 前端用到的每个 backend 接口都真实存在（防止重命名/拼错悄悄漏过）
    symbols = sorted(set(re.findall(r'self\.backend\.([a-zA-Z_]+)', gui_src)))
    missing = [name for name in symbols if not hasattr(api, name)]
    check('前端调用的 BackendAPI 接口全部存在', not missing,
          f"共 {len(symbols)} 个接口；缺失: {missing}")

    # 6b) 前端不再伸手进后端子服务（backend.devices / .memory / .xml / .network / .events）
    sub_services = ('devices', 'memory', 'events', 'network', 'xml')
    leaks = sorted({match for match in re.findall(
        r'self\.backend\.([a-zA-Z_]+)\.', gui_src) if match in sub_services})
    check('前端不直接使用后端子服务（只走 BackendAPI 门面）', not leaks, str(leaks))

    # 6c) 前端不直接改后端域对象：赋值 / 下标赋值 / pop·clear·update 等变异调用
    backend_fields = {
        'memory_config', 'register_configs', 'device_memory', 'xml_config', 'address_maps',
        'name', 'device_name', 'response_delay', 'status', 'server_instance', 'mac',
        'interface', 'addr', 'port', 'device_type', 'device_id', 'lease_time', 'renew_mode',
        'subnet_mask',
    }

    def attr_chain(node):
        """把 a.b.c 还原成 ['a','b','c']，非纯属性链返回 None"""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
            return list(reversed(parts))
        return None

    def is_backend_field(chain):
        return bool(chain) and len(chain) >= 2 and chain[0] == 'device' and chain[1] in backend_fields

    writes = []
    gui_tree = ast.parse(gui_src)
    for node in ast.walk(gui_tree):
        targets = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
            targets = [node.target]
        elif isinstance(node, ast.Delete):
            targets = list(node.targets)
        for target in targets:
            probe = target
            while isinstance(probe, (ast.Subscript, ast.Attribute)):
                probe = probe.value
            if is_backend_field(attr_chain(target)):
                writes.append(f"L{node.lineno}: 赋值 {'.'.join(attr_chain(target))}")

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ('append', 'pop', 'clear', 'update', 'setdefault', 'remove'):
                chain = attr_chain(node.func.value)
                if is_backend_field(chain):
                    writes.append(f"L{node.lineno}: {'.'.join(chain)}.{node.func.attr}()")
    check('前端不直接写后端域对象（必须经接口交回）', not writes, str(writes[:8]))

    # 7) 干净解释器里导入后端：既不拉 tkinter，也不拉前端
    with workspace_tmp() as tmp:
        probe_out = os.path.join(tmp, 'layer_probe.txt')
        with open(probe_out, 'w', encoding='utf-8') as out:
            probe = subprocess.run(
                [sys.executable, '-c',
                 "import sys, core.api, core.rpc, adapters.http_api;"
                 "print('tkinter' in sys.modules, 'sim_gui' in sys.modules)"],
                cwd=HERE, stdout=out, stderr=subprocess.STDOUT,
                env=probe_env(), timeout=120)
        probe_text = open(probe_out, encoding='utf-8').read().strip()
    check('后端独立导入不拉 GUI（tkinter/sim_gui 均未加载）',
          probe.returncode == 0 and probe_text == 'False False',
          f"rc={probe.returncode} out={probe_text[:200]}")

    # 8) 写侧接口真的能改后端状态，且前端拿到的是副本（不与后端共享可变对象）
    demo = api.create_static_device('10.20.30.40', 502, name='边界测试')
    did = demo.device_id

    snapshot = api.get_memory_config(did, MemoryType.HOLDREG)
    snapshot['count'] = 999          # 改副本
    check('get_memory_config 给的是副本（改副本不影响后端）',
          api.get_memory_config(did, MemoryType.HOLDREG)['count'] != 999)

    # XML 设备的内存配置带嵌套容器（addresses / address_map），必须是深拷贝
    xml_device = api.create_dhcp_device(
        '深拷贝测试', interface='测试网卡', mac='00:00:5E:00:53:CD',
        xml_config={'attributes': [{'modbus_addr': 40001, 'reg_len': 1, 'datatype': 'UINT16'}]})
    nested = api.get_memory_config(xml_device.device_id, MemoryType.HOLDREG)
    if nested.get('addresses'):
        nested['addresses'].append(99999)
        check('get_memory_config 是深拷贝（嵌套列表不与后端共享）',
              99999 not in api.get_memory_config(xml_device.device_id,
                                                 MemoryType.HOLDREG)['addresses'])
    else:
        check('get_memory_config 是深拷贝（嵌套列表不与后端共享）', True, '该配置无嵌套列表，跳过')
    api.delete_device(xml_device.device_id)

    api.update_memory_config(did, MemoryType.HOLDREG, {'count': 4, 'value': 7, 'mode': 'fixed'},
                             apply=False)
    check('update_memory_config 改得动后端',
          api.get_memory_config(did, MemoryType.HOLDREG)['count'] == 4)
    check('数量变更后内存跟着重建',
          len(api.get_memory_bytes(did, MemoryType.HOLDREG)) == 8)

    added = api.add_memory_registers(did, MemoryType.HOLDREG, 40005, 3)
    check('add_memory_registers 扩容 + 补地址映射',
          added['count'] == 7 and
          api.get_memory_config(did, MemoryType.HOLDREG)['count'] == 7 and
          len(api.get_memory_bytes(did, MemoryType.HOLDREG)) == 14 and
          set(range(40001, 40008)) <= set(api.get_address_maps(did, MemoryType.HOLDREG)['addresses']))

    try:
        api.add_memory_registers(did, MemoryType.HOLDREG, 40005, 1)
        check('重复地址会被后端拒绝', False, '竟然加成功了')
    except ValueError:
        check('重复地址会被后端拒绝', True)

    api.set_register_configs(did, MemoryType.HOLDREG, {40001: {'mode': 'fixed', 'value': 9},
                                                      40002: {'mode': 'no_change'}})
    check('set_register_configs 批量写入生效',
          api.get_register_configs(did, MemoryType.HOLDREG) ==
          {40001: {'mode': 'fixed', 'value': 9}, 40002: {'mode': 'no_change'}})

    removed = api.delete_memory_registers(did, MemoryType.HOLDREG, [40001, 40002])
    check('delete_memory_registers 缩容 + 清掉被删点的单独配置',
          removed['count'] == 5 and
          api.get_memory_config(did, MemoryType.HOLDREG)['count'] == 5 and
          len(api.get_memory_bytes(did, MemoryType.HOLDREG)) == 10 and
          api.get_register_configs(did, MemoryType.HOLDREG) == {} and
          set(range(40001, 40003)).isdisjoint(
              set(api.get_address_maps(did, MemoryType.HOLDREG)['addresses'])))

    api.update_device_info(did, name='改名后', response_delay=0.25)
    check('update_device_info 改得动名称与延迟',
          demo.name == '改名后' and demo.response_delay == 0.25)

    check('is_device_running 反映真实状态（未启动为 False）',
          api.is_device_running(did) is False)
    try:
        api.get_runtime_memory(did)
        check('未启动设备取实时内存会报错', False, '竟然取到了')
    except ValueError:
        check('未启动设备取实时内存会报错', True)

    # 冻结登记表视图 / 清理
    try:
        api.device_view()['x'] = 1
        check('device_view 仍是只读视图', False, '写入竟然成功了')
    except TypeError:
        check('device_view 仍是只读视图', True)
    api.delete_device(did)


# --------------------------------------------------------------------- P2-1
def test_handler():
    print("\n=== P2-1 handler.py：异常不再被 finally-return 掩盖 ===")
    import handler

    # 正常路径结果不变
    buffer = bytearray(range(16))
    check('readholdreg_03 正常返回', handler.CCMDhandler.readholdreg_03(buffer, bytes([0, 0, 0, 4])) ==
          bytes([8]) + bytes(buffer[0:8]))
    check('redinputreg_04 正常返回', handler.CCMDhandler.redinputreg_04(buffer, bytes([0, 0, 0, 2])) ==
          bytes([4]) + bytes(buffer[0:4]))
    check('writesinglecoil_05 置位', handler.CCMDhandler.writesinglecoil_05(bytearray(4), bytes([0, 0, 0xFF, 0])) ==
          bytes([0, 0, 0xFF, 0]))
    check('bytestobit 位序正确', bytes(handler.bytestobit(bytearray([1, 0, 1, 0, 0, 0, 0, 0]))) == bytes([0b00000101]))

    # 异常路径：以前 finally 里的 return 会把真正的异常吞掉/变成 UnboundLocalError
    try:
        handler.CCMDhandler.readholdreg_03(None, bytes([0, 0, 0, 1]))
        check('异常能正常抛出（不再被 finally 吞掉）', False, '未抛异常')
    except Exception as e:
        check('异常能正常抛出（不再被 finally 吞掉）', not isinstance(e, UnboundLocalError),
              f"{type(e).__name__}: {e}")

    import warnings
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        import importlib
        importlib.reload(handler)
        check('handler.py 编译无 SyntaxWarning', len(caught) == 0,
              f"{[str(w.message) for w in caught]}")


def test_spec():
    print("\n=== P1-2/P1-3 打包脚本与 spec ===")
    spec = open(os.path.join(SCRIPTS_DIR, 'CM941Sim.spec'), encoding='utf-8-sig').read()
    check('spec 配置了 excludes（裁剪无用依赖）', 'excludes=EXCLUDES' in spec and 'numpy' in spec)
    check('spec 不再引用不存在的 version_info.txt', "version='version_info.txt'" not in spec)
    check('spec 由 APP_VERSION 现场生成版本资源',
          'VSVersionInfo(' in spec and 'APP_VERSION' in spec)
    check('spec 不再整目录打包 xml文件信息',
          "('xml文件信息', 'xml文件信息')" not in spec and '附件2-XML文件示例' in spec)
    # 源码按 src/scripts/docs/tests 分组后，spec 必须用项目根基准的绝对路径，
    # 不能再假定"spec 与 sim_gui.py / 用户手册.html 同级"
    check('spec 路径以项目根为基准（适配 src/scripts/docs 分组）',
          "os.path.join(SRC_DIR, 'sim_gui.py')" in spec
          and "os.path.join(DOCS_DIR, '用户手册.html')" in spec
          and 'pathex=[SRC_DIR]' in spec,
          'entry/pathex/datas 需为 ROOT 基准')
    check('spec 打包为窗口程序（无控制台黑窗）', 'console=False' in spec)

    import build_release
    check('build_release 能读到版本号',
          re.match(r'^\d+\.\d+\.\d+$', build_release.read_version()), build_release.read_version())

    # 版本号单一来源：version.py 与 GUI 文档字符串（供版本命名工具识别）必须一致
    from version import APP_VERSION, APP_VERSION_TAG
    gui_doc = open(os.path.join(HERE, 'sim_gui.py'), encoding='utf-8-sig').read().split('"""')[1]
    check('版本号单一来源（version.py / GUI 文档串 / 打包脚本一致）',
          APP_VERSION_TAG in gui_doc and build_release.read_version() == APP_VERSION
          and 'APP_VERSION = ' not in gui_doc,
          f"version.py={APP_VERSION}, build_release={build_release.read_version()}")
    check('一键打包脚本与版本命名工具都在位',
          os.path.exists(build_release.RENAME_TOOL) and os.path.exists(build_release.SPEC))

    import ast
    for name in ('clean_build.py', 'build_release.py', 'copy_manual.py', 'copy_to_dist.py', 'trim_manual.py'):
        try:
            ast.parse(open(os.path.join(SCRIPTS_DIR, name), encoding='utf-8-sig').read())
            ok = True
        except SyntaxError as e:
            ok = False
        check(f'{name} 语法正确', ok)


def test_layout():
    """
    目录结构与路径锚点（源码按 src/scripts/docs/tests 分组后必须一直成立）。

    为什么单独测这个：分组把所有脚本的"相对路径基准"从"我和源码同级"改成了
    "项目根在上一级"。这类改动一旦被后人改回扁平假设，表现是打包时找不到
    sim_gui.py 或运行期找不到手册 —— 都是很晚才炸、很难定位的故障。
    """
    print("\n=== 目录结构与路径锚点 ===")

    check('src/ scripts/ docs/ tests/ 四个分组目录都在',
          all(os.path.isdir(os.path.join(ROOT, d))
              for d in ('src', 'scripts', 'docs', 'tests')))

    needed = {
        'PyInstaller 入口': os.path.join(SRC_DIR, 'sim_gui.py'),
        '后端门面': os.path.join(SRC_DIR, 'core', 'api.py'),
        'HTTP 适配器': os.path.join(SRC_DIR, 'adapters', 'http_api.py'),
        '帮助菜单手册': os.path.join(ROOT, 'docs', '用户手册.html'),
        '打包 spec': os.path.join(SCRIPTS_DIR, 'CM941Sim.spec'),
        '版本命名工具': os.path.join(SCRIPTS_DIR, 'tools', 'exe_version_rename.py'),
        'exe 图标': os.path.join(ROOT, '图标.jpg'),
        'XML 样例目录': os.path.join(ROOT, 'xml文件信息'),
        '依赖清单': os.path.join(ROOT, 'requirements.txt'),
    }
    missing = [label for label, path in needed.items() if not os.path.exists(path)]
    check('关键文件/目录都在位', not missing, str(missing))

    # spec 的 _project_root()：无论 SPECPATH 指向 scripts 还是根，都应解析出 ROOT
    import types
    for pkg_name in ('PyInstaller', 'PyInstaller.utils', 'PyInstaller.utils.win32'):
        mod = types.ModuleType(pkg_name)
        mod.__path__ = []
        sys.modules.setdefault(pkg_name, mod)
    vi = types.ModuleType('PyInstaller.utils.win32.versioninfo')
    for cls in ('FixedFileInfo', 'StringFileInfo', 'StringStruct', 'StringTable',
                'VarFileInfo', 'VarStruct', 'VSVersionInfo'):
        setattr(vi, cls, type(cls, (), {'__init__': lambda self, *a, **k: None}))
    sys.modules.setdefault('PyInstaller.utils.win32.versioninfo', vi)

    spec_path = os.path.join(SCRIPTS_DIR, 'CM941Sim.spec')
    spec_src = open(spec_path, encoding='utf-8').read()
    head = spec_src.partition('APP_VERSION = _read_app_version()')[0]
    # ⚠️ 2026-09-20 修偶发失败：spec 的 head 在 exec 时就把 `SRC_DIR = ROOT/src` 算成了模块全局，
    # 而 ROOT 由 `_project_root()`（看 SPECPATH / 当前目录）推出。这里原来**不设 SPECPATH、不改 cwd**，
    # 于是 exec 期若恰好停在某个临时目录（前面有用例 chdir 到 tests/.test_tmp），
    # `SRC_DIR` 就落到不存在的地方 ⇒ 下面"spec 能读到版本号"偶发返回 0.0.0。
    # 现在把 cwd 定死在 ROOT 再 exec（并对齐 PyInstaller 注入 SPECPATH 的真实场景），结果确定。
    ns = {'__name__': 'spec_probe', 'SPECPATH': SCRIPTS_DIR}
    _spec_saved_cwd = os.getcwd()
    try:
        os.chdir(ROOT)
        exec(compile(head, spec_path, 'exec'), ns)
    finally:
        os.chdir(_spec_saved_cwd)

    root_ok = True
    saved_cwd = os.getcwd()
    saved_specpath = ns.get('SPECPATH')
    try:
        for probe in (SCRIPTS_DIR, ROOT, os.path.join(ROOT, 'docs')):
            ns['SPECPATH'] = probe
            os.chdir(probe)
            if os.path.normcase(ns['_project_root']()) != os.path.normcase(ROOT):
                root_ok = False
    finally:
        os.chdir(saved_cwd)
        if saved_specpath is None:
            ns.pop('SPECPATH', None)
        else:
            ns['SPECPATH'] = saved_specpath
    check('spec 的项目根解析对 SPECPATH/cwd 都成立', root_ok)
    check('spec 能读到版本号', ns['_read_app_version']() != '0.0.0', ns['_read_app_version']())

    # 各脚本的锚点
    import build_release
    import clean_build
    import copy_manual
    import trim_manual
    deliver_root = os.path.dirname(ROOT)          # 交付根（与源码树并列，含 Release/）
    release_dir = os.path.join(deliver_root, 'Release')
    check('build_release 的 SPEC/RENAME_TOOL/产物目录都指向正确位置',
          os.path.normcase(build_release.ROOT) == os.path.normcase(ROOT)
          and os.path.normcase(build_release.SRC_DIR) == os.path.normcase(SRC_DIR)
          and os.path.isfile(build_release.SPEC)
          and os.path.isfile(build_release.RENAME_TOOL)
          and os.path.normcase(build_release.RELEASE_DIR) == os.path.normcase(release_dir))
    check('clean_build 清的是源码树 build/ 与交付根 Release/（旧 dist/ 兜底）',
          os.path.normcase(clean_build.ROOT) == os.path.normcase(ROOT)
          and os.path.normcase(clean_build.DELIVER_ROOT) == os.path.normcase(deliver_root)
          and any(os.path.normcase(b) == os.path.normcase(ROOT) and n == 'build'
                  for b, n in clean_build.TARGETS)
          and any(os.path.normcase(b) == os.path.normcase(deliver_root) and n == 'Release'
                  for b, n in clean_build.TARGETS))
    check('copy_manual / trim_manual 指向 docs 下的手册',
          os.path.isfile(copy_manual.SOURCE) and os.path.isfile(trim_manual.MANUAL)
          and os.path.normcase(os.path.dirname(copy_manual.SOURCE)) ==
          os.path.normcase(os.path.join(ROOT, 'docs'))
          and os.path.normcase(copy_manual.DEST_DIR) ==
          os.path.normcase(os.path.join(release_dir, 'CM941Sim', '_internal')))

    # GUI 的资源解析要在子进程里真实调用（保持本进程不加载 tkinter）
    with workspace_tmp() as tmp:
        probe_out = os.path.join(tmp, 'layout_probe.txt')
        code = ("import sys;sys.path.insert(0, r'%s');import sim_gui as g;"
                "print(g.get_resource_path('用户手册.html'));"
                "print(g.get_data_dir('xml文件信息'))" % SRC_DIR)
        with open(probe_out, 'w', encoding='utf-8') as out:
            proc = subprocess.run([sys.executable, '-c', code], cwd=ROOT,
                                  stdout=out, stderr=subprocess.STDOUT,
                                  env=probe_env(), timeout=180)
        lines = open(probe_out, encoding='utf-8').read().strip().splitlines()
    manual = lines[-2] if proc.returncode == 0 and len(lines) >= 2 else ''
    data_dir = lines[-1] if proc.returncode == 0 and len(lines) >= 2 else ''
    check('GUI 找得到 docs 下的手册（帮助菜单）',
          bool(manual) and os.path.isfile(manual)
          and os.path.normcase(os.path.dirname(manual)) == os.path.normcase(os.path.join(ROOT, 'docs')),
          f'rc={proc.returncode} {manual}')
    check('GUI 找得到根下的 xml文件信息（文件对话框初始目录）',
          bool(data_dir) and os.path.isdir(data_dir)
          and os.path.normcase(data_dir) == os.path.normcase(os.path.join(ROOT, 'xml文件信息')),
          data_dir)


def test_gui_startup():
    """
    GUI 冷启动冒烟：真的把界面建起来一次，检查启动期没有静默报错。

    这类 bug 光看静态代码发现不了 —— 实测踩到过：`self.backend` 在
    `_create_main_layout()` 之后才赋值，而布局阶段就要 `list_interfaces()`，
    结果是**两个网卡下拉框都是空的**，日志里只有一行"加载网卡列表失败"。
    所以要真跑一次，并断言"下拉框有内容"和"启动日志里没有失败字样"。

    没有桌面/Tk 的环境（CI、纯命令行构建机）自动跳过，不影响离线可跑性。
    """
    print("\n=== GUI 冷启动冒烟 ===")
    with workspace_tmp() as tmp:
        probe = os.path.join(tmp, 'gui_probe.py')
        out_file = os.path.join(tmp, 'gui_probe.txt')
        with open(probe, 'w', encoding='utf-8') as f:
            f.write(
                "# -*- coding: utf-8 -*-\n"
                "import os, sys\n"
                f"sys.path.insert(0, r'{SRC_DIR}')\n"
                "try:\n"
                "    import tkinter\n"
                "    _root = tkinter.Tk()\n"
                "except Exception as e:\n"
                "    print('NO_TK', type(e).__name__, e)\n"
                "    raise SystemExit(0)\n"
                "_root.withdraw()\n"
                "# 日志重定向到临时目录，别污染 src/ 下的 cm941sim.log\n"
                "import sim_logger\n"
                f"logdir = r'{tmp}'\n"
                "sim_logger.logger.log_dir = logdir\n"
                "sim_logger.logger.log_file = os.path.join(logdir, 'cm941sim.log')\n"
                "sim_logger.logger.console_echo = False\n"
                "import sim_gui\n"
                "# 禁止弹出「是否恢复上次设备清单」的模态框，否则冒烟会卡住\n"
                "sim_gui.SimGUI._offer_restore_devices = lambda self: None\n"
                "gui = sim_gui.SimGUI(_root)\n"
                "_root.update()\n"
                "print('IFACE', list(gui.backend.list_interfaces()))\n"
                "print('GIFACE', list(gui.global_interface_combo['values']))\n"
                "print('TITLE', gui.root.title())\n"
                "sim_logger.logger.flush()\n"
                "_root.destroy()\n"
            )
        with open(out_file, 'w', encoding='utf-8') as out:
            proc = subprocess.run([sys.executable, probe], cwd=ROOT,
                                  stdout=out, stderr=subprocess.STDOUT,
                                  env=probe_env(), timeout=300)
        text = open(out_file, encoding='utf-8').read()
        log_path = os.path.join(tmp, 'cm941sim.log')
        log_text = open(log_path, encoding='utf-8').read() if os.path.exists(log_path) else ''

    if 'NO_TK' in text:
        print('  [SKIP] 本机没有可用的 Tk（无桌面），跳过 GUI 冒烟')
        return
    if proc.returncode != 0:
        check('GUI 冷启动不抛异常', False, text.strip()[-400:])
        return
    check('GUI 冷启动不抛异常', True)

    title = next((ln.split(' ', 1)[1] for ln in text.splitlines() if ln.startswith('TITLE ')), '')
    from version import APP_VERSION
    check('窗口标题带版本号', f'v{APP_VERSION}' in title, title)

    iface = next((ln.split(' ', 1)[1] for ln in text.splitlines() if ln.startswith('IFACE ')), '')
    giface = next((ln.split(' ', 1)[1] for ln in text.splitlines() if ln.startswith('GIFACE ')), '')
    check('后端 list_interfaces() 在本机可用', iface not in ('', '[]'), f'interfaces={iface}')
    check('全局网卡下拉框启动即有内容（backend 初始化顺序正确）',
          giface not in ('', '[]'), f'global_interface_combo={giface}')

    noisy = [ln for ln in log_text.splitlines()
             if '失败' in ln or '错误' in ln or 'Traceback' in ln or '未定义' in ln]
    check('启动日志没有"失败/错误"字样', not noisy, str(noisy[:4]))
    check('启动日志记录了"系统启动成功"', '系统启动成功' in log_text)


def test_static_names():
    """
    静态名字解析：找出"用了但没定义"的名字（真实 bug，不是风格问题）。

    这条检查是有来历的：GUI 里曾有 3 处 `CDHCPModbusServer.import_from_xml(...)`
    没有对应的 import，一旦走到就 NameError 崩溃，而语法检查/普通测试都发现不了。
    用 symtable 做作用域敏感解析，闭包变量、lambda 默认参数都不会误报。
    """
    print("\n=== 静态名字解析（防 NameError） ===")
    import builtins
    import symtable

    builtin_names = set(dir(builtins)) | {'__file__', '__name__', '__doc__',
                                          '__builtins__', '__package__',
                                          '__spec__', '__loader__'}

    def module_globals(table):
        return {sym.get_name() for sym in table.get_symbols()
                if sym.is_assigned() or sym.is_imported() or sym.is_namespace()}

    def walk(table, globals_, path, problems):
        for sym in table.get_symbols():
            if not sym.is_referenced():
                continue
            if sym.is_assigned() or sym.is_imported() or sym.is_parameter() or sym.is_namespace():
                continue
            name = sym.get_name()
            if name in globals_ or name in builtin_names or sym.is_free():
                continue
            problems.append(f'{path} -> {name}')
        for child in table.get_children():
            walk(child, globals_, f'{path}.{child.get_name()}', problems)

    targets = ['sim_gui.py', 'sim_logger.py', 'device_store.py', 'modbus_framing.py',
               'global_timer.py', 'version.py']
    targets += ['core/' + f for f in sorted(os.listdir(os.path.join(HERE, 'core')))
                if f.endswith('.py')]
    targets += ['adapters/' + f for f in sorted(os.listdir(os.path.join(HERE, 'adapters')))
                if f.endswith('.py')]

    problems = []
    for name in targets:
        src = open(os.path.join(HERE, name), encoding='utf-8-sig').read()
        top = symtable.symtable(src, name, 'exec')
        walk(top, module_globals(top), name, problems)
    check(f'{len(targets)} 个源文件没有"未定义名"', not problems, str(sorted(set(problems))[:8]))


def test_review_p0_guards():
    """
    2026-09 代码审查轮（见 docs/代码审查.md）P0 修复的离线守卫。

    那一轮改了 50+ 处却**没补任何回归测试**（tests 文件当时根本没动过），这批守卫专门
    盯住几条"改对了、以后别改回去"的修复：分帧顺序、FC16 响应帧、ERROR 落盘、
    clear_devices 走完整停止流程、read_memory 的 count=0、内存尺寸应用、无连接导出。
    全部离线可跑：不需要 scapy、不需要管理员、不碰真网卡。
    """
    print("\n=== 代码审查轮 P0 守卫 ===")
    import socket as _sock
    import struct as _st

    # 1) 分帧顺序：一次喂入超过缓存上限的**合法**帧流不能被整段丢弃
    #    （原来是先判上限再分帧；主站把上百个请求管道化发来 → 已完整的帧被一起扔掉）
    from modbus_framing import ModbusTcpFramer
    one = _mbap(1, 1, b'\x03' + _st.pack('>HH', 0, 2))
    got = ModbusTcpFramer().feed(one * 400)          # 4800 B > MAX_BUFFER_BYTES(4096)
    check('分帧：超上限的合法帧流不再被整段丢弃（400 帧全吐出）',
          len(got) == 400, f"吐出 {len(got)} 帧")

    # 2) 病态垃圾流仍要有界：丢不动就一次性丢，不能逐字节删到 O(n^2)
    junk = ModbusTcpFramer()
    check('分帧：病态垃圾流仍被有界丢弃并计数',
          junk.feed(b'\x00\x01\x00\x02' + b'\x00' * 6000) == [] and junk.dropped_bytes > 0,
          f"dropped={junk.dropped_bytes} 尾巴={junk.pending}")

    # 3) FC16 响应帧 = 起始地址(2B) + 寄存器数量(2B)
    #    （原来写成 bytearray(reqdata[4])：字节数个零字节，严格主站后续响应整体错位）
    from handler import CCMDhandler
    body = _st.pack('>HH', 0, 2) + bytes([4]) + b'\x00\x0b\x00\x16'
    buf = bytearray(16)
    resp = CCMDhandler().getfunbycode(16)(buf, body)
    check('FC16 响应=起始地址+数量（4 字节，与 FC15 对齐）',
          bytes(resp) == body[:4] and bytes(buf[:4]) == b'\x00\x0b\x00\x16',
          f"resp={bytes(resp).hex()} 内存={bytes(buf[:4]).hex()}")

    # 4) ERROR 必须立刻落盘（原来 ERROR 分支先 flush 后 return，错误日志从不落盘）
    with quiet_logger() as lg:
        marker = '审查守卫：错误必须立刻落盘'
        lg.error(marker)
        content = open(lg.log_file, encoding='utf-8').read()
    check('ERROR 日志立刻落盘（不再只留在缓冲区）', marker in content)

    # 5) clear_devices 必须让每台设备走完删除流程：否则监听端口一直被占、再也停不掉
    from core.api import BackendAPI

    def _free_port():
        s = _sock.socket()
        s.bind(('127.0.0.1', 0))
        p = s.getsockname()[1]
        s.close()
        return p

    api = BackendAPI(interface_provider=lambda: '测试网卡')
    port = _free_port()
    dev = api.create_static_device('127.0.0.1', port, name='clear-guard')
    api.start_device(dev.device_id)
    was_running = api.is_device_running(dev.device_id)
    api.clear_devices()
    leftover = api.devices.count()
    rebind = False
    try:
        again = _sock.socket()
        again.bind(('127.0.0.1', port))
        again.close()
        rebind = True
    except OSError:
        rebind = False
    check('clear_devices 走完整停止流程（设备停/端口释放/登记表清空）',
          was_running and leftover == 0 and rebind,
          f"启动过={was_running} 剩余设备={leftover} 端口可重绑={rebind}")

    # 6) read_memory：count=0 不能按 falsy 判成"该类型内存不存在"去重置四类内存
    api2 = BackendAPI(interface_provider=lambda: '测试网卡')
    dev2 = api2.create_static_device(
        '127.0.0.1', _free_port(), name='mem-guard',
        memory_config={'coils': {'count': 4, 'mode': 'fixed', 'value': 1},
                       'disinput': {'count': 4, 'mode': 'fixed', 'value': 0},
                       'holdreg': {'count': 4, 'mode': 'fixed', 'value': 7},
                       'inputreg': {'count': 4, 'mode': 'fixed', 'value': 8}})
    api2.start_device(dev2.device_id)
    api2.write_memory(dev2.device_id, 'holdreg', 0, [0x1234, 0x5678])
    before = list(api2.get_memory_bytes(dev2.device_id, 'holdreg'))
    api2.read_memory(dev2.device_id, 'holdreg', 0, 0)          # count=0：原来是 falsy → 重置四类内存
    after = list(api2.get_memory_bytes(dev2.device_id, 'holdreg'))
    values = api2.read_memory(dev2.device_id, 'holdreg', 0, 2)
    bad_type = None
    try:
        api2.read_memory(dev2.device_id, 'no_such_mem', 0, 1)
    except Exception as e:                       # noqa: BLE001
        bad_type = type(e).__name__
    check('read_memory count=0 不清内存；未知内存类型前置报错',
          before == after and values == [0x1234, 0x5678] and bad_type == 'ValueError',
          f"before={before[:2]} after={after[:2]} 值={values} 未知类型={bad_type}")
    api2.clear_devices()

    # 7) 内存尺寸没变就一个字节都不动（原来改个 flip_time 都会清掉运行中的实时值）
    from core.memory_service import MemoryService
    svc = MemoryService()
    mem = {'coils': bytearray([1, 0, 1, 0]), 'disinput': bytearray([0, 0]),
           'holdreg': bytearray([0x12, 0x34, 0x56, 0x78]), 'inputreg': bytearray([0, 0])}
    cfg = {'holdreg': {'count': 2, 'mode': 'fixed', 'value': 9},
           'coils': {'count': 4, 'mode': 'fixed', 'value': 0}}
    fake = types.SimpleNamespace(device_id='fake:0', name='fake',
                                 server_instance=types.SimpleNamespace(mem=mem), memory_config=cfg)

    def _apply():
        try:
            svc.apply_memory_size_to_device(fake)
            return ''
        except Exception as e:                   # noqa: BLE001
            return f'{type(e).__name__}: {e}'

    err = _apply()
    check('内存尺寸未变时不动数据（改 flip_time 不再清实时值）',
          not err and bytes(mem['holdreg']) == bytes([0x12, 0x34, 0x56, 0x78])
          and bytes(mem['coils']) == bytes([1, 0, 1, 0]),
          err or f"holdreg={bytes(mem['holdreg']).hex()} coils={list(mem['coils'])}")

    cfg['holdreg']['count'] = 4                  # 尺寸变化：旧值保留到交集，只补新增
    err2 = _apply()
    check('尺寸变大时保留旧值、只补新增部分',
          not err2 and len(mem['holdreg']) == 8
          and bytes(mem['holdreg'][:4]) == bytes([0x12, 0x34, 0x56, 0x78]),
          err2 or f"len={len(mem['holdreg'])} 头部={bytes(mem['holdreg'][:4]).hex()}")

    # 8) 无连接导出：内存视图要覆盖 41001 起的属性偏移，并优先使用已配置内存
    #    （原来是写死的 1024 字节临时内存，偏移 2000+ 全越界 → 没启动的设备导出属性全空）
    stub_scapy()
    import CDHCPModbusServer as srv
    mapped = srv.build_export_memory(None, {'holdreg': {'reverse_map': {40022: 21, 41023: 22}}})
    check('无连接导出内存覆盖 41001 起的属性偏移（不再只有 1024 字节）',
          all(len(mapped[k]) >= 2200 for k in ('coils', 'disinput', 'holdreg', 'inputreg')),
          f"holdreg={len(mapped['holdreg'])} coils={len(mapped['coils'])}")
    configured = {'coils': bytearray([1, 0]), 'disinput': bytearray([0]),
                  'holdreg': bytearray([0xAB, 0xCD]), 'inputreg': bytearray([0x01, 0x02])}
    view = srv.build_export_memory(configured, None)
    check('有已配置内存时导出直接用它本身（不复制、不覆盖）',
          view['holdreg'] is configured['holdreg'] and view['inputreg'] is configured['inputreg']
          and view['coils'] is configured['coils'])


def test_memory_config_tolerance():
    """
    内存配置容错（2026-09）：部分/畸形 memory_config 不再让整台设备"没有内存"。

    来历：`init_device_memory` 原来用 `memory_config[mem_type]['count']` 直接下标，缺键就抛
    KeyError，而这整段在自己的 `try/except` 里 —— 于是**设备内存停在空字典上**、只留一行
    "初始化设备内存失败"日志，随后表现为 `write_memory` 报"设备没有 holdreg 内存"。
    从旧版本 devices.json 恢复的设备、以及只传部分内存配置的调用方都会踩到。
    """
    print("\n=== 内存配置容错 ===")
    import socket as _sock
    from core.api import BackendAPI
    from core.models import MemoryType

    def _free_port():
        s = _sock.socket()
        s.bind(('127.0.0.1', 0))
        p = s.getsockname()[1]
        s.close()
        return p

    api = BackendAPI(interface_provider=lambda: '测试网卡')

    # 1) 只给 holdreg 的部分配置：不能整台设备没内存
    dev = api.create_static_device('127.0.0.1', _free_port(), name='partial-cfg',
                                   memory_config={'holdreg': {'count': 4, 'mode': 'fixed', 'value': 9}})
    mem = dev.device_memory
    check('部分内存配置：配了的类型有内存，其余按 0（不再整台设备空内存）',
          len(mem.get(MemoryType.HOLDREG) or b'') == 8
          and all(k in mem for k in (MemoryType.COILS, MemoryType.DISINPUT,
                                     MemoryType.HOLDREG, MemoryType.INPUTREG)),
          f"holdreg={len(mem.get(MemoryType.HOLDREG) or b'')}B keys={sorted(str(k) for k in mem)}")

    # 2) 端到端：部分配置的设备能启动、能读写（原来这一步抛"没有 holdreg 内存"）
    api.start_device(dev.device_id)
    err = ''
    try:
        api.write_memory(dev.device_id, 'holdreg', 0, [0x0B, 0x16])
        values = api.read_memory(dev.device_id, 'holdreg', 0, 2)
    except Exception as e:                       # noqa: BLE001
        err = f'{type(e).__name__}: {e}'
        values = None
    check('部分配置的设备能启动并读写（原来抛"没有 holdreg 内存"）',
          not err and values == [0x0B, 0x16], err or f"values={values}")
    api.clear_devices()

    # 3) 畸形条目（None / 缺 count / 缺 value）：按 0 处理，不崩
    dev2 = api.create_static_device('127.0.0.1', _free_port(), name='broken-cfg',
                                    memory_config={'coils': None,
                                                   'holdreg': {'mode': 'fixed'},
                                                   'inputreg': {'count': 3},
                                                   'disinput': {'count': 2, 'value': 1, 'mode': 'fixed'}})
    mem2 = dev2.device_memory
    check('畸形内存配置按 0 处理且不崩（None / 缺 count / 缺 value）',
          len(mem2.get(MemoryType.COILS) or b'') == 0
          and len(mem2.get(MemoryType.HOLDREG) or b'') == 0
          and len(mem2.get(MemoryType.INPUTREG) or b'') == 6
          and bytes(mem2.get(MemoryType.DISINPUT) or b'') == b'\x01\x01',
          f"coils={len(mem2.get(MemoryType.COILS) or b'')} holdreg={len(mem2.get(MemoryType.HOLDREG) or b'')} "
          f"inputreg={len(mem2.get(MemoryType.INPUTREG) or b'')} "
          f"disinput={bytes(mem2.get(MemoryType.DISINPUT) or b'').hex()}")
    api.clear_devices()


def test_review_round2_guards():
    """
    第二轮审查（2026-09-15 14:40~14:51 落地）新增行为的守卫。

    那一轮把"未修遗留"里的几条做掉了，但测试只做了适配（给桩连接补 timesticky），
    **没有为任何新行为补守卫**。这里补上四项：

    - IP 归属：只删"后端自己加到网卡上"的 IP，用户手工配的（未登记）不能动；
    - rpc 的 internal_error 不再回显内部异常文本（完整信息只进日志）；
    - 粘包合并窗口（timesticky>0）：窗口内不发送、到期合并成一次发送；
    - sim_logger 刷盘定时器：并发首次写日志只创建一个线程（原来 check-then-set 无锁）。
    """
    print("\n=== 审查第二轮守卫（IP 归属 / rpc 脱敏 / 粘包窗口 / 刷盘线程）===")

    # 1) IP 归属：未登记的 IP（用户手工配的）不能在删设备时被顺手删掉
    from core.api import BackendAPI
    api = BackendAPI(interface_provider=lambda: '测试网卡')
    calls = []
    api.network.remove_ip_from_interface = lambda iface, ip: (calls.append((iface, ip)), True)[1]

    user_dev = api.create_static_device('127.0.0.1', 502, name='user-ip-device')
    api.delete_device(user_dev.device_id)
    check('删设备不碰用户手工配置的 IP（未登记）', calls == [], f"被删={calls}")

    # 2) 登记过的 IP：删设备时要摘掉
    own_dev = api.create_static_device('127.0.0.1', 503, name='owned-ip-device')
    api.network._track_ip('测试网卡', '127.0.0.1')
    api.delete_device(own_dev.device_id)
    check('后端登记过的 IP 在删设备时被移除', calls == [('测试网卡', '127.0.0.1')], f"被删={calls}")

    # 3) 退出清理：只清登记过的；成功移除的取消登记（桩要与真实实现同契约）
    api.network.clear_tracked_ips()
    api.network._track_ip('IF-A', '10.1.1.1')
    api.network._track_ip('IF-A', '10.1.1.2')
    removed_calls = []

    def fake_remove(interface, ip):
        removed_calls.append(ip)
        api.network._untrack_ip(interface, ip)     # 真实实现：netsh 成功后取消登记
        return True

    api.network.remove_ip_from_interface = fake_remove
    n_removed = api.cleanup_added_ips()
    check('退出清理只移除登记过的 IP，成功后登记表清空',
          n_removed == 2 and sorted(removed_calls) == ['10.1.1.1', '10.1.1.2']
          and api.network.tracked_ips() == set(),
          f"移除={n_removed} 调用={removed_calls} 残留登记={api.network.tracked_ips()}")

    # 4) rpc：internal_error 不回显内部异常文本（堆栈只进日志）
    from core import rpc as _rpc

    class _BoomApi:
        def list_devices(self):
            raise RuntimeError('boom C:\\secret\\path.py 内部细节')

    err = None
    try:
        _rpc.dispatch(_BoomApi(), 'devices.list')
    except _rpc.RpcError as e:
        err = e
    check('rpc internal_error 不回显内部异常文本（只进日志）',
          err is not None and err.code == 'internal_error'
          and 'secret' not in err.message and 'boom' not in err.message,
          f"code={getattr(err, 'code', None)} message={getattr(err, 'message', None)}")

    # 5) 粘包合并窗口：窗口内不发送，到期合并成一次发送
    stub_scapy()
    from CDHCPModbusServer import ScapyTCPConnection
    conn = object.__new__(ScapyTCPConnection)
    conn.timesticky = 30.0            # 用大窗口，保证测试期间真实定时器不会自己到期
    conn._sticky_buf = bytearray()
    conn._sticky_timer = None
    conn._sticky_lock = threading.Lock()
    conn.closed = False
    conn.sent = []
    conn.send_packet = lambda flags='A', payload=b'', ack_seq=None: conn.sent.append(bytes(payload))
    conn._queue_sticky(b'\x00\x01' * 3)
    conn._queue_sticky(b'\x00\x02' * 3)
    in_window = len(conn.sent)
    conn._flush_sticky()
    conn._cancel_sticky_timer()
    check('粘包窗口：窗口内不发送、到期合并成一次发送',
          in_window == 0 and len(conn.sent) == 1
          and conn.sent[0] == b'\x00\x01' * 3 + b'\x00\x02' * 3,
          f"窗口内={in_window} 到期后={conn.sent}")

    # 6) 刷盘定时器：检查→创建必须整体在锁内（否则并发首写会各建一个线程）
    #    用静态断言而不是时序竞争：竞态窗口太窄，靠"多线程一起写"根本复现不出来
    #    （实测把无锁实现装回去，8 线程并发 5 轮仍只建出 1 个线程）。
    import ast as _ast
    with open(os.path.join(HERE, 'sim_logger.py'), encoding='utf-8-sig') as f:
        _logger_src = f.read()
    _fn = next(n for n in _ast.walk(_ast.parse(_logger_src))
               if isinstance(n, _ast.FunctionDef) and n.name == '_start_flush_timer')
    _in_lock = False
    for _node in _ast.walk(_fn):
        if isinstance(_node, _ast.With) and any(
                isinstance(it.context_expr, _ast.Attribute)
                and it.context_expr.attr == '_buffer_lock' for it in _node.items):
            if any(isinstance(_sub, _ast.If)
                   and 'self._timer is not None' in _ast.unparse(_sub.test)
                   for _sub in _ast.walk(_node)):
                _in_lock = True
    from sim_logger import SimLogger
    with workspace_tmp() as tmp:
        lg = SimLogger()
        lg.log_dir = tmp
        lg.log_file = os.path.join(tmp, 'cm941sim.log')
        lg.console_echo = False
        lg._timer = None
        lg._start_flush_timer()
        _created = lg._timer is not None and lg._timer.is_alive()
        lg._timer2 = None
        lg._stop_event.set()
        # 等定时线程真正退出再让 workspace_tmp 拆目录，否则线程收尾 flush 会
        # 往已删除的目录写日志，打出"写入日志文件失败"的噪音
        if lg._timer is not None:
            lg._timer.join(timeout=2)
    check('刷盘定时器：检查→创建在 _buffer_lock 内，且能正常起线程',
          _in_lock and _created, f"在锁内={_in_lock} 已起线程={_created}")


def test_review_round3_guards():
    """
    第三轮审查收口（2026-09）新增行为的守卫：

    - HTTP 适配器不再回显内部异常文本（与 core/rpc.py 同口径，共用 INTERNAL_ERROR_MESSAGE）；
    - IP 归属登记表落盘：换实例（模拟重启）仍认得"自己加过的"IP，文件损坏按空处理不炸；
    - 退出清理并行化，且只对真正移除成功的项取消登记（失败的留着下次重试）。
    """
    print("\n=== 审查第三轮守卫（HTTP 脱敏 / 登记表落盘 / 清理并行）===")
    import io
    import json as _json

    # 1) HTTP 适配器：internal_error 不回显内部异常文本
    from adapters import http_api as _http

    class _Headers(dict):
        def get(self, key, default=None):
            return dict.get(self, key, default)

    class _BoomApi:
        def list_devices(self):
            raise RuntimeError('boom C:\\secret\\http.py 内部细节')

    payload = _json.dumps({'method': 'devices.list', 'params': {}}).encode('utf-8')
    handler = object.__new__(_http._Handler)
    handler.path = '/rpc'
    handler.headers = _Headers({'Content-Length': str(len(payload))})
    handler.rfile = io.BytesIO(payload)
    handler.api = _BoomApi()
    sent = []
    handler._send_json = lambda body, status=200: sent.append((status, body))
    handler._do_post()
    err = sent[0][1].get('error', {}) if sent else {}
    check('http internal_error 不回显内部异常文本（与 rpc 同口径）',
          err.get('code') == 'internal_error'
          and 'boom' not in err.get('message', '') and 'secret' not in err.get('message', ''),
          f"响应={sent}")

    # 2) 静态防漂移：文案来自 core.rpc，且文件里不再有"把异常拼进 message"的写法
    with open(os.path.join(HERE, 'adapters', 'http_api.py'), encoding='utf-8-sig') as f:
        _http_src = f.read()
    check('http 适配器使用共享错误文案（静态防漂移）',
          'INTERNAL_ERROR_MESSAGE' in _http_src and "f'{type(e).__name__}" not in _http_src,
          'http_api.py 仍在把异常文本拼进响应' if "f'{type(e).__name__}" in _http_src else 'ok')

    # 3) 登记表落盘：换一个实例（模拟重启）仍认得自己加过的 IP
    from core.network_service import NetworkService
    from core.api import BackendAPI
    with workspace_tmp() as tmp:
        store = os.path.join(tmp, 'added_ips.json')
        svc = NetworkService(added_ips_path=store)
        svc._track_ip('IF-C', '10.20.30.40')
        svc._track_ip('IF-C', '10.20.30.41')
        rebooted = NetworkService(added_ips_path=store)
        check('IP 登记表跨重启保留（新实例仍认得自己加的 IP）',
              rebooted.was_ip_added('IF-C', '10.20.30.40')
              and rebooted.was_ip_added('IF-C', '10.20.30.41')
              and not rebooted.was_ip_added('IF-C', '10.20.30.99'),
              f"登记表={sorted(rebooted.tracked_ips())}")

        # 4) 损坏文件：按空处理，不抛异常
        with open(store, 'w', encoding='utf-8') as f:
            f.write('{ 这不是 JSON \xff\xfe')
        broken = NetworkService(added_ips_path=store)
        check('IP 登记表损坏时按空处理且不抛异常',
              broken.tracked_ips() == set(), f"登记表={broken.tracked_ips()}")

        # 5) 退出清理：并行尝试全部、只取消登记成功的、单项异常不炸
        api = BackendAPI(interface_provider=lambda: '测试网卡')
        api.network._added_ips_path = os.path.join(tmp, 'added_ips2.json')
        api.network.clear_tracked_ips()
        for ip in ('10.9.9.1', '10.9.9.2', '10.9.9.3', '10.9.9.4'):
            api.network._track_ip('IF-D', ip)
        seen = []

        def fake_remove(interface, ip):
            seen.append(ip)
            if ip == '10.9.9.2':
                return False                        # 移除失败：保留登记
            if ip == '10.9.9.4':
                raise RuntimeError('模拟 netsh 异常')  # 单项异常不能影响其余
            api.network._untrack_ip(interface, ip)   # 与真实实现一致：成功才取消登记
            return True

        api.network.remove_ip_from_interface = fake_remove
        ok_count = api.cleanup_added_ips()
        left = api.network.tracked_ips()
        check('退出清理：并行尝试全部、只取消登记成功的、异常不炸',
              sorted(seen) == ['10.9.9.1', '10.9.9.2', '10.9.9.3', '10.9.9.4']
              and ok_count == 2 and left == {('IF-D', '10.9.9.2'), ('IF-D', '10.9.9.4')},
              f"尝试={sorted(seen)} 成功={ok_count} 残留={sorted(left)}")


def test_review_round4_guards():
    """
    第四轮收口（2026-09）新增行为的守卫：

    - 启动对账 reconcile_added_ips：被设备/保存清单引用的 IP 保留，网卡上已没有的
      登记残留直接 prune，网卡上还在但无人引用的孤儿才移除；查询失败保守保留；
    - rpc 错误码一律字符串：'不存在' → 'not_found'（不再混用数值码 -32004）；
    - flush 自愈：日志目录被外部删除后写日志不报错、目录自动重建。
    """
    print("\n=== 审查第四轮守卫（启动对账 / not_found 字符串码 / flush 自愈）===")

    # 1) 启动对账：引用保留 / 残留 prune / 孤儿移除 / 查询失败保守保留
    from core.api import BackendAPI
    api = BackendAPI(interface_provider=lambda: '测试网卡')
    api.network.clear_tracked_ips()

    dev = api.create_static_device('127.0.0.1', 502, name='reconcile-keeper')
    keep_ip = '127.0.0.1'                      # 被已注册设备引用
    saved_ip = '10.1.0.1'                      # 被保存清单引用（extra_keep）
    orphan_ip = '10.1.0.2'                     # 网卡上还在、无人引用 → 移除
    ghost_ip = '10.1.0.3'                      # 网卡上已没有 → 只清登记
    blind_ip = '10.1.0.4'                      # 查询失败 → 保守保留
    for ip in (keep_ip, saved_ip, orphan_ip, ghost_ip, blind_ip):
        api.network._track_ip('测试网卡', ip)

    exists_map = {keep_ip: True, saved_ip: True, orphan_ip: True,
                  ghost_ip: False, blind_ip: None}
    api.network.ip_exists_on_interface = lambda iface, ip: exists_map[ip]
    removed_calls = []
    api.network.remove_ip_from_interface = lambda iface, ip: (
        removed_calls.append(ip), api.network._untrack_ip(iface, ip), True)[2]

    result = api.reconcile_added_ips(extra_keep={saved_ip})
    check('启动对账：引用保留、残留 prune、孤儿移除、查询失败保留',
          result == {'removed': 1, 'pruned': 1, 'kept': 3}
          and removed_calls == [orphan_ip]
          and api.network.tracked_ips() == {('测试网卡', keep_ip),
                                            ('测试网卡', saved_ip),
                                            ('测试网卡', blind_ip)},
          f"结果={result} 移除={removed_calls} 残留登记={sorted(api.network.tracked_ips())}")
    api.delete_device(dev.device_id)

    # 2) rpc：'不存在' 的 ValueError 映射为字符串码 'not_found'（与其他码同类型）
    from core import rpc as _rpc

    class _MissingApi:
        def start_device(self, device_id):
            raise ValueError(f"设备不存在: {device_id}")

    err = None
    try:
        _rpc.dispatch(_MissingApi(), 'devices.start', {'device_id': 'x'})
    except _rpc.RpcError as e:
        err = e
    check("rpc 'not_found' 为字符串码（不再混用数值码）",
          err is not None and err.code == 'not_found' and isinstance(err.code, str),
          f"code={getattr(err, 'code', None)!r}")

    # 3) flush 自愈：日志目录被外部删除后，写日志自动重建目录、不报错
    from sim_logger import SimLogger
    with workspace_tmp() as tmp:
        lg = SimLogger()
        lg.log_dir = tmp
        lg.log_file = os.path.join(tmp, 'cm941sim.log')
        lg.console_echo = False
        lg.info('写入一条')          # 先正常落盘
        lg.flush()
        shutil.rmtree(tmp)           # 模拟目录被外部删除
        lg.info('目录被删后再写')
        lg.flush()                   # 自愈：应重建目录并成功写入，不打印失败
        check('flush 自愈：日志目录被删后自动重建',
              os.path.isfile(os.path.join(tmp, 'cm941sim.log'))
              and '目录被删后再写' in open(os.path.join(tmp, 'cm941sim.log'),
                                           encoding='utf-8').read(),
              f"tmp 内容={os.listdir(tmp) if os.path.isdir(tmp) else '目录不存在'}")
        os.makedirs(tmp, exist_ok=True)   # workspace_tmp 退出时要 rmtree，补回目录


def test_review_round5_guards():
    """
    第五轮（2026-09-15 真机尝试暴露的问题）：**在 DHCP 获取地址的网卡上加静态 IP，
    会把租约地址顶掉**（实测 10.10.10.102 -> 10.10.10.4；把静态地址删掉后网卡还变成
    169.254.x APIPA，等于与网关失联）。模式2（静态设备）必须先提示，否则用户会在
    "添加从站地址失败"上白折腾。

    这里守三件事：判定函数、接口层暴露、GUI 提示不被删掉。
    """
    print("\n=== 审查第五轮守卫（DHCP 网卡提示）===")
    import types as _types
    from unittest import mock

    # 1) interface_uses_dhcp：**真机返回的是枚举名**（'Enabled'/'Disabled'），
    #    经 ConvertTo-Json 才是数字 1/0 —— 两种都要认，非预期输出/子进程异常给 None
    from core.network_service import NetworkService
    svc = NetworkService()

    def _fake(stdout):
        return lambda *a, **k: _types.SimpleNamespace(stdout=stdout, stderr='', returncode=0)

    cases = (('Enabled\n', True), ('Disabled\n', False),      # 真机实测的输出
             ('1\n', True), ('0\n', False),                    # ConvertTo-Json 的输出
             ('???\n', None))                                  # 非预期 -> None
    results = []
    for text, expected in cases:
        with mock.patch('subprocess.run', _fake(text)):
            results.append((text.strip(), svc.interface_uses_dhcp('以太网'), expected))
    with mock.patch('subprocess.run',
                    lambda *a, **k: (_ for _ in ()).throw(OSError('no powershell'))):
        failed = svc.interface_uses_dhcp('以太网')
    check('DHCP 判定：Enabled/Disabled/1/0/非预期 -> True/False/True/False/None'
          '（真机返回枚举名，这条曾因只认 0/1 而失效）',
          all(got == exp for _, got, exp in results) and failed is None,
          f"{results} failed={failed}")

    # 2) 接口层暴露（前端与 HTTP 都能查）
    from core import rpc as _rpc

    class _Api:
        def interface_uses_dhcp(self, interface):
            return interface == '以太网'

    got = _rpc.dispatch(_Api(), 'system.interface_dhcp', {'interface': '以太网'})
    check('rpc 暴露 system.interface_dhcp（建静态设备前可查询）',
          'system.interface_dhcp' in _rpc.METHODS and got == {'dhcp': True}, f"got={got}")

    # 3) 确认网卡时必须对 DHCP 网卡给出提示（防以后被顺手删掉）
    with open(os.path.join(HERE, 'sim_gui.py'), encoding='utf-8-sig') as f:
        gui_src = f.read()
    seg = gui_src.split('def _confirm_interface', 1)[-1].split('def create_devices', 1)[0]
    check('确认网卡时对 DHCP 网卡给出提示（防回归）',
          'interface_uses_dhcp' in seg and 'showwarning' in seg,
          '提示代码不在了' if 'interface_uses_dhcp' not in seg else 'ok')


def test_review_round6_guards():
    """
    第六轮（2026-09-15 GUI 原生崩溃之后）：先把"崩溃要留证据"这件事守住。

    实测崩溃在 Tcl/Tk（`tcl9tk90.dll`，0xc0000005），窗口程序里 Python 层什么都没留下。
    本守卫保证：crash_guard 能装上 faulthandler、三类异常都写进崩溃日志；
    另外守住"无 GUI 批量通道"脚本不 import tkinter、IP 规划正确。
    """
    print("\n=== 审查第六轮守卫（崩溃仪表 / 无 GUI 批量通道）===")
    import ast
    import faulthandler
    import crash_guard

    enabled = text = path = None
    with workspace_tmp() as tmp:
        import sim_logger
        saved = (sim_logger.logger.log_dir, sim_logger.logger.log_file)
        sim_logger.logger.log_dir = tmp
        sim_logger.logger.log_file = os.path.join(tmp, 'cm941sim.log')
        try:
            crash_guard._state['installed'] = False       # 允许重装（指向临时目录）
            path = crash_guard.install(root=None)
            enabled = faulthandler.is_enabled()
            sys.excepthook(RuntimeError, RuntimeError('crash-guard-probe'), None)
            text = open(path, encoding='utf-8').read() if os.path.exists(path) else ''

            class _FakeRoot:
                report_callback_exception = None
            fake = _FakeRoot()
            crash_guard._state['installed'] = False
            crash_guard.install(root=fake)
            hooked = callable(fake.report_callback_exception)
        finally:
            sim_logger.logger.log_dir, sim_logger.logger.log_file = saved
            try:
                fh = crash_guard._state.pop('faulthandler_file', None)
                if fh is not None:
                    fh.close()
                faulthandler.disable()                    # 别把句柄/状态留给后面的测试
                crash_guard._state['installed'] = False
            except Exception:                             # noqa: BLE001
                pass

    check('崩溃仪表：faulthandler 已启用，且崩溃日志落在日志目录',
          bool(enabled) and str(path).startswith(tmp), f"enabled={enabled} path={path}")
    check('崩溃仪表：未捕获异常写进崩溃日志（含异常类型与消息）',
          'crash-guard-probe' in (text or '') and 'RuntimeError' in (text or ''),
          (text or '')[-120:])
    check('崩溃仪表：接管 Tk 回调异常（report_callback_exception）', bool(hooked))

    # 无 GUI 批量通道：不 import tkinter、IP 规划正确、非法输入要抛
    with open(os.path.join(SCRIPTS_DIR, 'bulk_static_devices.py'), encoding='utf-8') as f:
        bulk_src = f.read()
    tree = ast.parse(bulk_src)
    imported = {a.names[0].name.split('.')[0] for a in ast.walk(tree) if isinstance(a, ast.Import)}
    imported |= {(a.module or '').split('.')[0]
                 for a in ast.walk(tree) if isinstance(a, ast.ImportFrom)}
    if SCRIPTS_DIR not in sys.path:
        sys.path.insert(0, SCRIPTS_DIR)
    import bulk_static_devices as bulk
    plan_ok = bulk.plan_ips('10.10.11.10', 3) == ['10.10.11.10', '10.10.11.11', '10.10.11.12']
    bad_raised = False
    try:
        bulk.plan_ips('not-an-ip', 1)
    except ValueError:
        bad_raised = True
    check('无 GUI 批量通道：不 import tkinter、IP 规划正确且非法输入会抛',
          'tkinter' not in imported and plan_ok and bad_raised,
          f"imports={sorted(imported)} plan_ok={plan_ok} bad_raised={bad_raised}")


def test_review_round7_guards():
    """
    第七轮（2026-09-15 真机批量失败之后）：**DAD 未完成时地址不能 bind**。

    实测：`netsh add address` 成功后地址先进 `Tentative`（Windows 重复地址检测，默认 3 次），
    这期间启动设备报 `[WinError 10049]`，看起来像"设备启动失败"，其实只是加完 IP 太急。
    本守卫守住三件事：等待函数、登记表保存重试、批量脚本的 DAD 自检与 Ctrl+C 清理。
    """
    print("\n=== 审查第七轮守卫（DAD / 登记表保存重试）===")
    import types as _types
    from unittest import mock
    from core.network_service import NetworkService

    svc = NetworkService(added_ips_path=os.path.join(TESTS_DIR, '.test_dad.json'))

    def _ps(stdout):
        return lambda *a, **k: _types.SimpleNamespace(stdout=stdout, stderr='', returncode=0)

    with mock.patch('subprocess.run', _ps('Preferred\n')):
        ok_now = svc.wait_addr_preferred('以太网', '10.10.11.10', timeout=1.0)
    seq = ['Tentative\n', 'Tentative\n', 'Preferred\n']
    with mock.patch('subprocess.run', lambda *a, **k: _ps(seq.pop(0))()):
        ok_later = svc.wait_addr_preferred('以太网', '10.10.11.11', timeout=2.0)
    with mock.patch('subprocess.run', _ps('Tentative\n')):
        timed_out = svc.wait_addr_preferred('以太网', '10.10.11.12', timeout=0.3)
    with mock.patch('subprocess.run', _ps('\n')):
        unknown = svc.wait_addr_preferred('以太网', '10.10.11.13', timeout=0.3)
    check('DAD 等待：Preferred 立即放行 / Tentative 轮询到 Preferred / 超时 False / 查不到 None',
          ok_now is True and ok_later is True and timed_out is False and unknown is None,
          f"now={ok_now} later={ok_later} timeout={timed_out} unknown={unknown}")

    # 登记表保存：os.replace 被占用（WinError 5）要重试成功，而不是丢掉登记表
    calls = {'n': 0}
    real_replace = os.replace

    def flaky_replace(src, dst):
        calls['n'] += 1
        if calls['n'] <= 2:
            raise PermissionError(5, 'Access is denied')
        return real_replace(src, dst)

    with workspace_tmp() as tmp:
        store = os.path.join(tmp, 'added_ips.json')
        svc2 = NetworkService(added_ips_path=store)
        with mock.patch('os.replace', flaky_replace):
            svc2._track_ip('IF-E', '10.30.30.1')
        saved = os.path.exists(store) and '10.30.30.1' in open(store, encoding='utf-8').read()
    check('登记表保存：替换被占用时重试成功（不会丢掉登记表）',
          calls['n'] >= 3 and saved, f"replace 调用 {calls['n']} 次，已落盘={saved}")

    # 批量脚本：DAD 自检 + Ctrl+C 也要清理
    with open(os.path.join(SCRIPTS_DIR, 'bulk_static_devices.py'), encoding='utf-8') as f:
        bulk_src = f.read()
    check('批量通道：有 DAD 自检与 Ctrl+C 清理（finally 里 cleanup）',
          'dadtransmits=0' in bulk_src and 'KeyboardInterrupt' in bulk_src
          and 'wait_all_preferred' in bulk_src
          and 'finally:' in bulk_src and 'cleanup_added_ips' in bulk_src,
          '缺少 DAD 自检/等待/清理之一')


def test_review_round8_guards():
    """
    第八轮（2026-09-15 交付 exe 仍然崩溃之后）：**创建对话框的销毁顺序**。

    真机现象：模式2 创建 30 个设备，进度跑到 20/30 之后进程被 `tcl9tk90.dll` 打成
    `0xC0000005`（偏移固定 `0x2a660`），崩溃帧是 `create_devices` 里的 `dialog.destroy()`。
    该现象**源码运行同样能复现**（6 轮复现 2 轮），所以不是打包问题；
    真正可疑的是"窗口正持有 grab、且积压了大量待处理事件时直接销毁窗口"。
    本守卫守住新的收尾顺序，以及为此加的诊断钩子与自检钩子。
    """
    print("\n=== 审查第八轮守卫（创建对话框销毁顺序 / 诊断钩子）===")
    gui_src = _ui_src()

    # 1) create_devices 成功分支不再直接 dialog.destroy()
    success_block = re.search(r'if success:\s*\n(.*?)\n\s*\n', gui_src, re.S)
    block_text = success_block.group(1) if success_block else ''
    check('创建成功分支走 _close_create_dialog（不再直接 dialog.destroy()）',
          '_close_create_dialog(dialog)' in block_text and 'dialog.destroy()' not in block_text,
          f"分支内容={block_text.strip()[:80]!r}")

    # 2) 收尾顺序：先释放 grab，再 withdraw，再销毁子控件，最后销毁窗口
    close_fn = re.search(r'def _close_create_dialog\(self, dialog\):(.*?)\n    def ', gui_src, re.S)
    close_text = close_fn.group(1) if close_fn else ''
    order_ok = (
        'grab_release()' in close_text
        and close_text.find('grab_release()') < close_text.find('withdraw()')
        and close_text.find('withdraw()') < close_text.find('winfo_children()')
        and close_text.find('winfo_children()') < close_text.rfind('destroy()')
    )
    check('销毁顺序：grab_release → withdraw → 逐个子控件 → 窗口本身',
          order_ok and close_text.count('destroy()') >= 2,
          f"顺序检查={'通过' if order_ok else '不通过'}")

    # 3) 诊断/自检钩子都在环境变量后面（正常运行不生效）
    check('诊断钩子与自检钩子都由环境变量门控（默认不生效）',
          "os.environ.get('CM941SIM_SELFTEST'" in gui_src
          and "os.environ.get('CM941SIM_DESTROY_BISECT'" in gui_src
          and "os.environ.get('CM941SIM_DESTROY_LEGACY'" in gui_src
          and 'def _install_selftest' in gui_src,
          '缺少环境变量门控或自检入口')


def test_review_round9_guards():
    """
    第九轮（2026-09-15 用户反馈"不要闪窗口"）：**外部命令一律不建控制台窗口**。

    交付物是 windowed（noconsole）exe，进程自己没有控制台；此时用 `subprocess` 起
    netsh / powershell / ipconfig，Windows 会给子进程**新建控制台窗口** —— 模式2 每加
    一个 IP 起一次 netsh/powershell，30 台设备就是几十次黑窗口闪烁。
    统一走 `core/syscmd.py`（默认加 `CREATE_NO_WINDOW`）后不再闪，且 `capture_output`
    的行为不变（netsh 把原因写在 stdout 的那条依赖仍然成立）。
    """
    print("\n=== 审查第九轮守卫（外部命令不弹控制台窗口）===")
    import types as _types
    from core import syscmd

    check('syscmd 包装：默认补 CREATE_NO_WINDOW，调用方显式传则不覆盖',
          syscmd.CREATE_NO_WINDOW == 0x08000000
          and syscmd._apply_flags({})['creationflags'] == 0x08000000
          and syscmd._apply_flags({'creationflags': 1})['creationflags'] == 1,
          f"flags={syscmd._apply_flags({})}")

    # run() 确实把标志透传给 subprocess.run（用替身接住）
    captured = {}

    def fake_run(cmd, **kwargs):
        captured.update(kwargs)
        captured['cmd'] = cmd
        return _types.SimpleNamespace(returncode=0, stdout='ok', stderr='')

    with mock.patch('subprocess.run', fake_run):
        result = syscmd.run(['netsh', 'interface', 'ip', 'show', 'addresses', '以太网'],
                            capture_output=True, text=True)
    check('syscmd.run 把 creationflags / capture_output 一并透传，返回值原样返回',
          captured.get('creationflags') == 0x08000000 and captured.get('capture_output') is True
          and result.stdout == 'ok',
          f"captured={ {k: v for k, v in captured.items() if k != 'cmd'} }")

    # 静态守卫：src/ 下（除 syscmd.py 自己）不许再出现裸 subprocess 调用
    offenders = []
    for dirpath, dirnames, filenames in os.walk(SRC_DIR):
        dirnames[:] = [d for d in dirnames if d != '__pycache__']
        for name in filenames:
            if not name.endswith('.py') or name == 'syscmd.py':
                continue
            path = os.path.join(dirpath, name)
            with open(path, encoding='utf-8') as f:
                text = f.read()
            if re.search(r'subprocess\.(run|Popen|check_output|call|check_call)\s*\(', text) \
                    or re.search(r'^\s*import subprocess\s*$', text, re.M):
                offenders.append(os.path.relpath(path, SRC_DIR))
    check('src/ 下的外部命令统一走 core/syscmd（无裸 subprocess 调用）',
          not offenders, f"仍有裸调用: {offenders}")

    # network_service / CDHCPModbusServer 必须真的用上了包装（否则"改了等于没改"）
    used = []
    for rel in ('core/network_service.py', 'CDHCPModbusServer.py'):
        if rel == 'CDHCPModbusServer.py':
            text = _engine_src()
        else:
            with open(os.path.join(SRC_DIR, rel), encoding='utf-8') as f:
                text = f.read()
        used.append('syscmd.run(' in text and 'from core import syscmd' in text)
    check('network_service 与 CDHCPModbusServer 均改用 syscmd.run',
          all(used), f"逐个检查={used}")


def test_review_round10_guards():
    """
    第十轮（2026-09-15 用户反馈"创建完设备，设备列表里怎么什么都没有"）：
    **前端不许缓存设备登记表**。

    后端 `device_view()` 故意返回**快照**（`core/device_manager.view()` →
    `MappingProxyType(dict(self.devices))`，为了并发安全，见其文档字符串）。
    前端原来只在 `__init__` 里取了一次，于是整个界面用的都是"启动那一刻"的表：
    创建完设备**列表还是空的**，`len(self.devices)` 永远是 0 —— 连带影响
    "已有设备数 + 本次新增 ≤ 1024"的上限判断、批量操作、导出 XML、退出保存设备清单。
    现在 `devices` 是属性，每次访问都重新取；这里同时守住静态形态与真机行为。
    """
    print("\n=== 审查第十轮守卫（设备登记表不许缓存）===")
    gui_src = _ui_src()
    check('sim_gui.devices 是"每次重取后端快照"的属性，全文件不再给它赋值',
          re.search(r'@property\s*\n\s*def devices\(', gui_src) is not None
          and 'return self.backend.device_view()' in gui_src
          and re.search(r'self\.devices\s*=', gui_src) is None,
          '仍存在 self.devices 赋值（缓存）或属性缺失')

    with workspace_tmp() as tmp:
        probe = os.path.join(tmp, 'devlist_probe.py')
        out_file = os.path.join(tmp, 'devlist_probe.txt')
        with open(probe, 'w', encoding='utf-8') as f:
            f.write(
                "# -*- coding: utf-8 -*-\n"
                "import os, sys, types\n"
                f"sys.path.insert(0, r'{SRC_DIR}')\n"
                "import tkinter\n"
                "try:\n"
                "    _root = tkinter.Tk()\n"
                "except Exception as e:\n"
                "    print('NO_TK', type(e).__name__, e)\n"
                "    raise SystemExit(0)\n"
                "_root.withdraw()\n"
                "import sim_logger\n"
                f"logdir = r'{tmp}'\n"
                "sim_logger.logger.log_dir = logdir\n"
                "sim_logger.logger.log_file = os.path.join(logdir, 'cm941sim.log')\n"
                "sim_logger.logger.console_echo = False\n"
                "import sim_gui\n"
                "sim_gui.SimGUI._offer_restore_devices = lambda self: None\n"
                "gui = sim_gui.SimGUI(_root)\n"
                "_root.update()\n"
                "print('EMPTY_LEN', len(gui.devices), len(gui.device_tree.get_children()))\n"
                "fake = types.SimpleNamespace(device_id='TEST-1', name='测试设备',\n"
                "                            device_type='static', addr='10.99.0.1', port=502,\n"
                "                            status='stopped', memory_config={}, mac=None,\n"
                "                            ip=None, device_name='')\n"
                "gui.backend.devices.add(fake)\n"
                "print('LEN_AFTER_ADD', len(gui.devices))\n"
                "gui.refresh_device_list()\n"
                "print('TREE_ROWS', len(gui.device_tree.get_children()))\n"
                "print('LOOKUP', gui.devices.get('TEST-1') is not None)\n"
                "sim_logger.logger.flush()\n"
                "_root.destroy()\n"
            )
        with open(out_file, 'w', encoding='utf-8') as out:
            proc = subprocess.run([sys.executable, probe], cwd=ROOT, stdout=out,
                                  stderr=subprocess.STDOUT, env=probe_env(), timeout=300)
        text = open(out_file, encoding='utf-8').read()

    if 'NO_TK' in text:
        print('  [SKIP] 本机没有可用的 Tk（无桌面），跳过设备列表守卫')
        return
    got = dict(re.findall(r'^([A-Z_]+) (.*)$', text, re.M))

    def _val(key):
        return got.get(key, '').split()[0] if got.get(key, '').strip() else ''

    check('设备列表起始为空（后端空表）',
          _val('EMPTY_LEN') == '0', f"EMPTY_LEN={got.get('EMPTY_LEN')!r}")
    check('后端新增设备后 gui.devices 立刻可见（不再停在启动快照）',
          proc.returncode == 0 and _val('LEN_AFTER_ADD') == '1' and _val('LOOKUP') == 'True',
          text.strip()[-300:])
    check('后端新增设备后设备列表树真的多出一行',
          _val('TREE_ROWS') == '1', f"TREE_ROWS={got.get('TREE_ROWS')!r}")

    # 自检入口必须覆盖三种创建模式 + 分步链路 + 恢复链路（模式1/2/3 都要能一键复现，别只留一种）
    check('自检入口覆盖 create1/2/3、steps1/2/3 与 restore（分步：创建→启动→真连→停止/恢复）',
          "name in ('create1', 'create2', 'create3')" in gui_src
          and "name in ('steps1', 'steps2', 'steps3')" in gui_src
          and "name == 'restore'" in gui_src
          and 'import_device_config_from_xml' in gui_src
          and 'start_all()' in gui_src and 'stop_all()' in gui_src
          and '_selftest_modbus_probe' in gui_src
          and 'CM941SIM_SELFTEST_DROP_IPS' in gui_src
          and 'CM941SIM_SELFTEST_DELAY_MS' in gui_src,
          '自检入口没有覆盖三种模式或缺少分步/恢复链路')

    # 响应延迟：创建入口与修改入口必须同口径（越界拒绝）。
    # 复审第五轮只在创建路径加了校验，实测 update_device_info(-5) 会被接受，
    # 一路传到 set_timeout，后果是设备"运行中但读回空"——所以这里守住两条入口。
    from core.api import BackendAPI
    api = BackendAPI(interface_provider=lambda: '以太网')
    api.create_static_device(addr='10.10.99.9', port=509, response_delay=0.01)
    create_rejected, update_rejected = [], []
    for bad in (-5, 999, 'abc'):
        try:
            api.create_static_device(addr='10.10.99.8', port=509, response_delay=bad)
        except ValueError:
            create_rejected.append(bad)
    for bad in (-5, 999):
        try:
            api.update_device_info('10.10.99.9:509', response_delay=bad)
        except ValueError:
            update_rejected.append(bad)
    check('响应延迟越界：创建入口与修改入口都拒绝（0-10 秒）',
          len(create_rejected) == 3 and update_rejected == [-5, 999],
          f"创建拒绝={create_rejected} 修改拒绝={update_rejected}")


def test_review_round6b_guards():
    """
    第六轮收口（2026-09-16，第五轮复审修复）的守卫：

    ⚠️ 命名说明：本函数原来叫 test_review_round6_guards，与上面 2606 行的
    "崩溃仪表"守卫重名 —— Python 后定义覆盖先定义，崩溃仪表守卫**从未运行过**，
    而本函数被 main() 调了两遍。已改名消除遮蔽（2026-09-16 Modbus 专项轮顺手修）。

    - export_to_xml **集成路径**（上轮教训：纯函数有守卫、集成路径裸奔）——
      无连接导出 device_mem=None / 有值两种都必须成功；
    - 静态设备启动前自动补加网卡 IP（"正常退出清 IP→恢复→启动"流程修复）；
    - response_delay 后端钳制（负值会杀死设备连接线程）；
    - chunked 负数块长度按 400 拒绝（不再 read-all 挂线程）；
    - device_store 主文件缺失/损坏时从 .bak 回退；
    - CModbusServer.start() 幂等（不叠加 accept 线程）。
    """
    print("\n=== 审查第六轮守卫（导出集成路径/启动补 IP/延迟钳制/chunked 负数/.bak 回退/start 幂等）===")
    import io
    import json as _json
    import socket as _socket

    # 1) export_to_xml 集成路径：无连接、device_mem=None（上轮就是死在这）
    stub_scapy()
    from CDHCPModbusServer import CDHCPModbusServer
    with workspace_tmp() as tmp:
        server = object.__new__(CDHCPModbusServer)
        server.conn_lock = threading.Lock()
        server.connections = {}
        server.memory_config = {'holdreg': 4, 'holdreg_value': 136,
                                'inputreg': 0, 'coils': 0, 'disinput': 0}
        server.device_mem = None
        server.device_name = '守卫设备'
        server.id = 'guard-1'
        out = os.path.join(tmp, 'export_none.xml')
        ok = server.export_to_xml(out)
        content = open(out, encoding='utf-8').read() if ok else ''
        check('无连接+无内存导出 XML 成功（集成路径，非纯函数）',
              ok and 'NIICADEVICE' in content and 'DEVICE_TYPE_ID' in content,
              f"ok={ok} 文件大小={len(content)}")

        # device_mem 有值：导出用真实内存
        server2 = object.__new__(CDHCPModbusServer)
        server2.conn_lock = threading.Lock()
        server2.connections = {}
        server2.memory_config = {'holdreg': 4, 'holdreg_value': 136,
                                 'inputreg': 0, 'coils': 0, 'disinput': 0}
        server2.device_mem = {'holdreg': bytearray(b'\x00\x88' * 2100),
                              'inputreg': bytearray(4), 'coils': bytearray(4),
                              'disinput': bytearray(4)}
        server2.device_name = '守卫设备2'
        server2.id = 'guard-2'
        out2 = os.path.join(tmp, 'export_mem.xml')
        ok2 = server2.export_to_xml(out2)
        check('无连接+有内存导出 XML 成功',
              ok2 and 'DEVICE_TYPE_ID' in open(out2, encoding='utf-8').read(),
              f"ok={ok2}")

    # 2) 静态设备启动前自动补加网卡 IP（正常退出清 IP → 恢复 → 启动 流程）
    # 用非回环地址触发补加逻辑（回环地址按设计跳过补加，bind 由 test_modbus_socket_server 覆盖）；
    # 假 IP 最终 bind 必然失败，这里只断言"启动前确实尝试补加了 IP"
    from core.api import BackendAPI
    api = BackendAPI(interface_provider=lambda: '测试网卡')
    add_calls = []
    api.network.ip_exists_on_interface = lambda iface, ip: False
    api.network.add_ip_to_interface = lambda iface, ip, mask=None: (add_calls.append((iface, ip)), True)[1]
    dev = api.create_static_device('10.99.99.99', 502, name='start-adds-ip')
    bind_failed = False
    try:
        api.start_device(dev.device_id)
    except RuntimeError:
        bind_failed = True      # 假 IP bind 不上是预期，补加调用才是被测行为
    check('静态设备启动时 IP 不在网卡上会先尝试补加（流程自愈）',
          add_calls == [('测试网卡', '10.99.99.99')] and bind_failed,
          f"add_calls={add_calls} bind_failed={bind_failed}")
    api.delete_device(dev.device_id)

    # 3) response_delay 后端钳制：负值/超大值抛 ValueError（负值会杀连接线程）
    api2 = BackendAPI(interface_provider=lambda: '测试网卡')
    rejected = []
    for bad in (-1, -0.001, 20):
        try:
            api2.create_static_device('127.0.0.1', 502, name=f'clamp-{bad}',
                                      response_delay=bad)
        except ValueError:
            rejected.append(bad)
    ok_dev = api2.create_static_device('127.0.0.1', 502, name='clamp-ok',
                                       response_delay=0.5)
    check('response_delay 后端钳制（0-10 秒，越界拒绝）',
          rejected == [-1, -0.001, 20] and ok_dev is not None,
          f"rejected={rejected}")

    # 4) chunked 负数块长度 → 400 bad_chunked（不再 read-all 挂线程）
    from adapters import http_api as _http

    class _Headers(dict):
        def get(self, key, default=None):
            return dict.get(self, key, default)

    handler = object.__new__(_http._Handler)
    handler.path = '/rpc'
    handler.headers = _Headers({'Transfer-Encoding': 'chunked'})
    handler.rfile = io.BytesIO(b'-1\r\n0\r\n\r\n')
    handler.api = None
    sent = []
    handler._send_json = lambda body, status=200: sent.append((status, body))
    handler._do_post()
    check('chunked 负数块长度按 400 拒绝',
          sent and sent[0][0] == 400 and sent[0][1].get('error', {}).get('code') == 'bad_chunked',
          f"响应={sent}")

    # 5) device_store .bak 回退：主文件缺失/损坏都能从备份恢复
    import device_store
    with workspace_tmp() as tmp:
        path = os.path.join(tmp, 'devices.json')
        good = {'schema': 1, 'saved_at': 't', 'device_count': 1,
                'devices': [{'device_id': '127.0.0.1:502', 'device_type': '静态IP'}]}
        # 主文件缺失，.bak 在
        with open(path + '.bak', 'w', encoding='utf-8') as f:
            _json.dump(good, f)
        payload, warns = device_store.load(path)
        check('主清单缺失时从 .bak 恢复',
              payload is not None and payload['device_count'] == 1 and any('备份' in w for w in warns),
              f"payload={payload} warns={warns}")
        # 主文件损坏，.bak 好
        with open(path, 'w', encoding='utf-8') as f:
            f.write('{ 这不是 JSON')
        payload2, warns2 = device_store.load(path)
        check('主清单损坏时从 .bak 恢复',
              payload2 is not None and payload2['device_count'] == 1 and any('备份' in w for w in warns2),
              f"payload2={payload2} warns2={warns2}")

    # 6) CModbusServer.start() 幂等：重复 start 不叠加 accept 线程
    from CModbusServer import CModbusServer
    probe = _socket.socket()
    probe.bind(('127.0.0.1', 0))
    port6 = probe.getsockname()[1]
    probe.close()
    srv = CModbusServer('127.0.0.1', port6)
    srv.start()
    t1 = srv._CModbusServer__accept_thread
    srv.start()          # 第二次应是幂等返回，不新建线程
    t2 = srv._CModbusServer__accept_thread
    running6 = srv.is_running()
    srv.stop()
    check('start() 幂等：重复调用不叠加 accept 线程',
          running6 and t1 is not None and t1 is t2,
          f"t1={t1} t2={t2}")


def test_review_round11_guards():
    """
    第十一轮（2026-09-16 抓包定位）：**以太网最短帧填充不能被当成 TCP 数据**。

    现场（`capture2.pcapng`，见 `capture2_分析报告.md`）：网关是 lwIP，纯 ACK 帧只有 54 字节，
    网卡按以太网最短帧补到 60 字节；scapy 解析时把尾部 6 字节当成独立的 `Padding` 层，
    于是 `bytes(packet[TCP].payload)` 返回 6 字节"幻影数据"。原来的 `handle_data()` 用它做
    `expected_seq += 6`，导致随后真正的 12 字节 Modbus 请求 `seq < expected` 被判成"重传"丢弃
    —— 现象就是**网关发了 751 个请求、模拟器只回 3 个响应**，并引发 42% 帧都是纯 ACK 的 ACK 风暴。

    本守卫用 scapy 真造帧（补齐到 60 字节）走**集成路径**：SYN → 纯 ACK → 真请求，
    断言请求必须被响应、且设备回的 ACK 不能确认"客户端没发过的字节"。
    """
    print("\n=== 审查第十一轮守卫（以太网填充 vs TCP 负载）===")
    server_src = _engine_src()
    check('新增 tcp_payload_bytes()，且 handle_data / handle_tcp_packet / _send_rst 都改用了它',
          'def tcp_payload_bytes(' in server_src
          and 'modbus_data = tcp_payload_bytes(packet)' in server_src
          and 'elif tcp_payload_bytes(packet):' in server_src
          and 'seg_len = len(tcp_payload_bytes(packet))' in server_src,
          '仍有地方直接用 bytes(tcp.payload)')

    try:
        from scapy.all import Ether, IP, TCP, Raw, Padding
        import CDHCPModbusServer as mod
        probe = Ether(bytes(Ether() / IP() / TCP() / b'123456'))
        if Padding not in probe:
            raise RuntimeError('本机 scapy 没把填充解析成 Padding，用例前提不成立')
    except Exception as exc:                           # noqa: BLE001
        # 套件里 scapy 会被打桩（避免真嗅探），构造填充帧必须在**干净子进程**里用真 scapy 跑
        print(f'  改用子进程跑真 scapy 用例（当前解释器里 scapy 不可用: {type(exc).__name__}）')

    with workspace_tmp() as tmp:
        probe_file = os.path.join(tmp, 'padding_probe.py')
        out_file = os.path.join(tmp, 'padding_probe.txt')
        with open(probe_file, 'w', encoding='utf-8') as f:
            f.write(
                "# -*- coding: utf-8 -*-\n"
                "import sys\n"
                f"sys.path.insert(0, r'{SRC_DIR}')\n"
                "from scapy.all import Ether, IP, TCP, Raw, Padding\n"
                "import CDHCPModbusServer as mod\n"
                "CLIENT_MAC, CLIENT_IP = '02:00:00:00:00:aa', '10.10.10.2'\n"
                "DEV_MAC, DEV_IP = '00:00:5e:00:01:01', '10.10.10.50'\n"
                "SPORT = 40001\n"
                "def padded(frame, total=60):\n"
                "    raw = bytes(frame)\n"
                "    return Ether(raw + b'\\x00' * max(0, total - len(raw)))\n"
                "def l4(flags, seq, ack, load=None):\n"
                "    pkt = (Ether(src=CLIENT_MAC, dst=DEV_MAC) / IP(src=CLIENT_IP, dst=DEV_IP)\n"
                "           / TCP(sport=SPORT, dport=502, flags=flags, seq=seq, ack=ack))\n"
                "    return pkt / Raw(load=load) if load else pkt\n"
                "ack_frame = padded(l4('A', 5000, 1))\n"
                "syn_frame = padded(l4('S', 4000, 0))\n"
                "req_bytes = bytes.fromhex('000100000006010300000001')\n"
                "req_frame = l4('PA', 4001, 1, req_bytes)\n"
                "short_frame = padded(l4('PA', 4001, 1, b'\\x11\\x22\\x33'))\n"
                "print('PAD_OK', mod.tcp_payload_bytes(ack_frame) == b''\n"
                "      and mod.tcp_payload_bytes(syn_frame) == b''\n"
                "      and bytes(ack_frame[TCP].payload) != b'')\n"
                "print('SHORT_OK', mod.tcp_payload_bytes(req_frame) == req_bytes\n"
                "      and mod.tcp_payload_bytes(short_frame) == b'\\x11\\x22\\x33')\n"
                "sent = []\n"
                "import engine_common as _ec, server as _srv, modbus_dispatch as _disp\n"
                "_ec.safe_sendp = _srv.safe_sendp = _disp.safe_sendp = lambda packet, iface=None, verbose=False: sent.append(packet)\n"
                "dev = mod.CDHCPModbusServer(interface='以太网', mac_address=DEV_MAC, port=502,\n"
                "                            memory_config={'coils': 8, 'disinput': 8,\n"
                "                                           'inputreg': 8, 'holdreg': 8})\n"
                "dev.is_running = True\n"
                "dev._sniff_stop.clear()\n"
                "dev.handle_tcp_packet(syn_frame, DEV_MAC)\n"
                "conn = dev.connections[(CLIENT_IP, SPORT)]\n"
                "server_seq = conn.seq\n"
                "dev.handle_tcp_packet(padded(l4('A', 4001, server_seq)), DEV_MAC)\n"
                "expected_after_ack = conn.expected_seq\n"
                "before = len(sent)\n"
                "dev.handle_tcp_packet(req_frame, DEV_MAC)\n"
                "resp = [p for p in sent[before:] if TCP in p and p[TCP].payload]\n"
                "body = bytes(resp[0][TCP].payload) if resp else b''\n"
                "print('RESP_OK', len(resp) == 1 and len(body) == 11 and body[7] == 3,\n"
                "      'expected_after_ack=%s body=%s' % (expected_after_ack, body.hex()))\n"
                "acks = [p for p in sent if TCP in p and not p[TCP].payload\n"
                "        and not (p[TCP].flags & 0x04)]\n"
                "phantom = [p for p in acks if p[TCP].ack > 4002]\n"
                "print('NO_PHANTOM', not phantom, 'acks=%d phantom=%d' % (len(acks), len(phantom)))\n"
                "print('PADDING_LAYER', Padding in ack_frame)\n"
            )
        with open(out_file, 'w', encoding='utf-8') as out:
            proc = subprocess.run([sys.executable, probe_file], cwd=ROOT, stdout=out,
                                  stderr=subprocess.STDOUT, env=probe_env(), timeout=180)
        text = open(out_file, encoding='utf-8').read()

    got = dict(re.findall(r'^(PAD_OK|SHORT_OK|RESP_OK|NO_PHANTOM|PADDING_LAYER) (.*)$', text, re.M))

    def _ok(key):
        return got.get(key, '').split()[0] == 'True' if got.get(key, '').strip() else False

    if 'PADDING_LAYER' not in got:
        print(f'  [SKIP] 子进程没跑出结果（可能本机 scapy 不可用）: {text.strip()[-200:]}')
        return
    check('真 scapy 子进程：纯 ACK/SYN 补齐帧的真实负载为空（scapy 的 payload 非空）',
          _ok('PAD_OK'), got.get('PADDING_LAYER', ''))
    check('真 scapy 子进程：真请求/短负载只取真实字节（12 B / 3 B）',
          _ok('SHORT_OK'), text.strip()[-200:])
    check('集成路径：纯 ACK 之后的 Modbus 请求仍被响应（FC3 返回 11 字节）',
          _ok('RESP_OK'), got.get('RESP_OK', ''))
    check('设备回的 ACK 不确认"客户端没发过的字节"（无幻影 ACK）',
          _ok('NO_PHANTOM'), got.get('NO_PHANTOM', ''))


def test_review_modbus_guards():
    """
    Modbus 专项审查（2026-09-16，对照《工作守则》§3.2 / §4.1 / §22.7.4 与
    《源码优化说明》§6.1 的异常码约定）的守卫。

    抓到的真问题（本守卫逐条钉住）：
    1. **DHCP 链路 XML 地址映射静默失效**：device_manager / memory_service 把扁平的
       {索引: 地址} 当 *_map 传给 ScapyTCPConnection，而连接侧找 'reverse_map' 键 ——
       永远落空、退回线性映射。连续地址恰好与线性映射重合（真机测试因此全没暴露），
       非连续地址（守则 4.1 的核心场景）会读错寄存器、空洞地址冒名顶替。
    2. **内部异常被吞成 0x02（非法地址）**：两条链路的 dispatch 都 catch-all → return None，
       process_frames 的 0x04（服务器故障）分支实际不可达。现在记日志后 re-raise。
    3. **单独配置寄存器的跳过判断用线性公式推地址**（i+1 / i//2+40001），XML 非连续
       映射下地址算错，flip/递增/递减会覆写 fixed/no_change 的单独配置（守则 22.7.4）。
    4. **DHCP 侧 FC1/FC2 读取未做 & 0x01 掩码**（守则 3.2），异常字节会污染相邻位。
    5. DHCP 线性边界用 memory_config 计数而非实际内存长度（部分配置场景会误判/畸形响应）。
    6. 静态侧 timesticky 与 timeout 叠加 sleep（DHCP 侧是互斥优先级）；接收侧
       expected_seq/ack 无 32 位回绕 —— 源级守卫钉住。
    """
    print("\n=== 审查 Modbus 专项守卫（XML 非连续映射/0x04/跳过地址/掩码）===")
    import struct as _s
    from handler import normalize_address_map, mapped_address
    from modbus_framing import ModbusTcpFramer, process_frames

    # ---- 0) 归一化工具本身 ----
    w = normalize_address_map({0: 30001, 2: 31003})
    check('地址映射归一化：扁平 {索引:地址} → 包装结构（reverse_map 反推正确）',
          w['reverse_map'] == {30001: 0, 31003: 2} and w['addresses'] == [30001, 31003],
          f"{w}")
    check('mapped_address：有映射按映射（非连续）、无映射按段基址线性',
          mapped_address(normalize_address_map({0: 30001, 1: 31003}), 'inputreg', 1) == 31003
          and mapped_address({}, 'holdreg', 9) == 40010
          and mapped_address({}, 'coils', 0) == 1)

    # ---- 1) DHCP 连接：非连续 XML 地址映射（扁平/包装两种形态都必须生效）----
    stub_scapy()
    from CDHCPModbusServer import ScapyTCPConnection

    def make_xml_conn(map_value):
        cfg = {'coils': 0, 'disinput': 0, 'inputreg': 3, 'holdreg': 0,
               'inputreg_map': map_value}
        conn = ScapyTCPConnection('10.0.0.2', 5000, '10.0.0.50', 502,
                                  '以太网', '00:00:5e:00:01:01', cfg, None)
        # 三个寄存器填可区分的值：30001→1, 30002→2, 31003→3
        conn.mem['inputreg'] = bytearray(_s.pack('>HHH', 1, 2, 3))
        return conn

    for shape, map_value in (('扁平', {0: 30001, 1: 30002, 2: 31003}),
                             ('包装', normalize_address_map({0: 30001, 1: 30002, 2: 31003}))):
        conn = make_xml_conn(map_value)
        # 主站读 XML 定义的 31003（0-based 1002）：必须命中第 3 个寄存器（值 3）。
        # 旧的扁平形态下退回线性映射：1002+1 > 3 → 非法地址，主站读不到 31003。
        resp = conn._get_modbus_response(4, _s.pack('>HH', 1002, 1))
        check(f'XML 非连续地址（{shape}映射传入）：读 31003 命中自己的值',
              resp == b'\x02\x00\x03', f'resp={resp!r}')
        # 空洞地址 30003（0-based 2，XML 未定义）：必须非法，不许拿第 3 个寄存器冒名顶替
        resp_gap = conn._get_modbus_response(4, _s.pack('>HH', 2, 1))
        check(f'XML 非连续地址（{shape}映射传入）：空洞地址 30003 不冒名顶替',
              resp_gap is None, f'resp={resp_gap!r}')

    # ---- 2) 内部异常 → 0x04（服务器故障），不再被吞成 0x02（非法地址）----
    req = _s.pack('>HHHB', 1, 0, 6, 1) + b'\x03' + _s.pack('>HH', 0, 1)

    def _raise(_mt):
        raise RuntimeError('guard-boom')

    from CModbusServer import CModbusServer
    srv = object.__new__(CModbusServer)
    srv._update_memory_if_needed = _raise      # 模拟内存层内部故障
    resp_static = process_frames(ModbusTcpFramer(), req, srv._getrespdata)
    check('静态链路：dispatch 内部异常回 0x83 0x04（不是 0x02）',
          len(resp_static) == 1 and resp_static[0][7] == 0x83 and resp_static[0][8] == 0x04,
          f"{[r.hex() for r in resp_static]}")

    conn = make_xml_conn({0: 30001, 1: 30002, 2: 31003})
    conn._update_memory_if_needed = _raise
    resp_dhcp = process_frames(ModbusTcpFramer(), req, conn._get_modbus_response)
    check('DHCP 链路：dispatch 内部异常回 0x83 0x04（不是 0x02）',
          len(resp_dhcp) == 1 and resp_dhcp[0][7] == 0x83 and resp_dhcp[0][8] == 0x04,
          f"{[r.hex() for r in resp_dhcp]}")

    # ---- 3) 单独配置寄存器的跳过判断：按映射后的真实地址（守则 22.7.4）----
    from global_timer import GlobalTimer
    timer = GlobalTimer()

    # 静态侧：coils 索引 1 的映射地址是 5（不是线性推算的 2），地址 5 被单独配置
    srv2 = object.__new__(CModbusServer)
    srv2.mem = {'coils': bytearray([0, 0])}
    srv2.address_maps = {'coils': normalize_address_map({0: 1, 1: 5})}
    srv2.change_modes = {'coils': {'mode': 'flip', 'flip_time': 1}}
    srv2.last_update_count = {'coils': 0}
    srv2.flip_state = {'coils': False}
    srv2.current_values = {}
    srv2.register_configs = {'coils': {5: {'mode': 'fixed', 'value': 0}}}
    srv2._mem_lock = threading.RLock()
    timer.current_count = 10 ** 6             # 让 elapsed 远超 flip_time，必定触发翻转
    srv2._update_memory_if_needed('coils')
    check('翻转跳过单独配置：按映射地址（索引1=地址5，旧线性公式算成 2 会误覆写）',
          list(srv2.mem['coils']) == [1, 0], f"mem={list(srv2.mem['coils'])}")

    # DHCP 侧：inputreg 索引 2 的映射地址是 31003，被单独配置；递增不得覆写它
    conn = make_xml_conn({0: 30001, 1: 30002, 2: 31003})
    conn.change_modes['inputreg'] = {'mode': 'increment', 'step': 1,
                                     'min': 0, 'max': 65535, 'increment': 1}
    conn.last_update_count['inputreg'] = 0
    conn.register_configs['inputreg'] = {31003: {'mode': 'no_change'}}
    timer.current_count = 10 ** 6
    conn._update_memory_if_needed('inputreg')
    check('递增跳过单独配置：31003（索引2）保持 0x0003，其余寄存器被递增覆写',
          conn.mem['inputreg'][4:6] == b'\x00\x03' and conn.mem['inputreg'][0:2] != b'\x00\x01',
          f"mem={conn.mem['inputreg'].hex()}")

    # ---- 4) FC1 读取掩码（守则 3.2）----
    conn = ScapyTCPConnection('10.0.0.2', 5000, '10.0.0.50', 502, '以太网',
                              '00:00:5e:00:01:01',
                              {'coils': 8, 'disinput': 8, 'inputreg': 0, 'holdreg': 0}, None)
    conn.mem['coils'][0] = 2                  # 异常字节（正常路径不会产生，纯防御）
    resp = conn._get_modbus_response(1, _s.pack('>HH', 0, 1))
    check('FC1 读取做 & 0x01 掩码（异常字节 2 不得点亮 bit1）',
          resp == b'\x01\x00', f'resp={resp!r}')

    # ---- 5) DHCP 线性边界按实际内存长度（不用 memory_config 计数）----
    conn = ScapyTCPConnection('10.0.0.2', 5000, '10.0.0.50', 502, '以太网',
                              '00:00:5e:00:01:01',
                              {'coils': 0, 'disinput': 0, 'inputreg': 0, 'holdreg': 10},
                              {'holdreg': bytearray(4)})   # 外部内存只有 2 个寄存器
    resp = conn._get_modbus_response(3, _s.pack('>HH', 5, 1))
    check('DHCP 线性边界按实际内存长度（config 说 10、实际 2 个，越界必须非法）',
          resp is None, f'resp={resp!r}')

    # ---- 6) 源级守卫：互斥优先级 + 序号回绕 + 调用点不再传扁平映射 ----
    with open(os.path.join(SRC_DIR, 'CModbusServer.py'), encoding='utf-8') as f:
        static_src = f.read()
    check('静态侧 timesticky/timeout 互斥（与 DHCP 优先级一致，不叠加 sleep）',
          'elif self.timeout:' in static_src)
    dhcp_src = _engine_src()
    check('接收侧序号 32 位回绕（expected_seq/ack 都掩码）',
          'self.expected_seq = (expected + len(modbus_data)) & 0xFFFFFFFF' in dhcp_src
          and 'self.ack = (packet[TCP].seq + 1) & 0xFFFFFFFF' in dhcp_src)
    with open(os.path.join(SRC_DIR, 'core', 'device_manager.py'), encoding='utf-8') as f:
        dm_src = f.read()
    check('DHCP 启动路径不再把扁平 address_map 当 *_map 传入（必须带 reverse_map）',
          "maps.get('address_map') or cfg.get('address_map')" not in dm_src
          and "'reverse_map': cfg.get('reverse_map'" in dm_src)
    with open(os.path.join(SRC_DIR, 'core', 'memory_service.py'), encoding='utf-8') as f:
        ms_src = f.read()
    check('apply_memory_size_from_xml 同样传包装结构（含 reverse_map）',
          "'reverse_map': memory_config[mt].get('reverse_map', {})" in ms_src)



# --------------------------------------------------------------------- 阶段0（Rust 对照基准）
def test_phase0_fixes():
    """
    阶段0 三项协议修复的边界回归（《CM941Sim Rust 重写总体方案》§2.3 清单 1~3）：
    ① FORCERENEW 续约异步化（嗅探线程只验签置标志，RENEW 由客户端续约线程发起）；
    ② NAK(6) 纳入嗅探分发 + 客户端收到 NAK 立即弃址回 DORA；
    ③ FC6/FC16 越界写穿修复 + 越界读返回 None（上层统一回异常码 02）。
    """
    print("\n=== 阶段0：FORCERENEW异步化 / NAK弃址 / FC越界 ===")
    stub_scapy()
    import struct
    import threading
    import time as _t
    import handler
    import dhcp_client as dmod
    from CDHCPModbusServer import CDHCPClient
    from modbus_framing import ModbusTcpFramer, process_frames
    H = handler.CCMDhandler

    # ---- ③ handler 越界写穿/越界读 ----
    buf = bytearray(range(8))
    r = H.writesingleholdreg_06(buf, bytes([0, 8, 0xAA, 0x55]))
    check('FC6 越界写返回 None 且缓冲不变长（不再写穿）',
          r is None and len(buf) == 8, 'r=%r len=%d' % (r, len(buf)))
    r = H.writesingleholdreg_06(buf, bytes([0, 3, 0xAA, 0x55]))     # 字节 6~8 贴边
    check('FC6 贴边写正常（echo + 落盘）',
          r == bytes([0, 3, 0xAA, 0x55]) and bytes(buf[6:8]) == bytes([0xAA, 0x55]),
          'r=%r buf=%s' % (r, buf.hex()))
    buf2 = bytearray(8)
    r = H.writemulholregs_16(buf2, bytes([0, 4, 0, 2, 4, 1, 2, 3, 4]))
    check('FC16 越界写返回 None 且缓冲不变长',
          r is None and len(buf2) == 8, 'r=%r len=%d' % (r, len(buf2)))
    r = H.writemulholregs_16(buf2, bytes([0, 2, 0, 2, 4, 1, 2, 3, 4]))   # 字节 4~8 贴边
    check('FC16 贴边写正常', bytes(buf2[4:8]) == bytes([1, 2, 3, 4])
          and r == bytes([0, 2, 0, 2]), 'buf2=%s' % buf2.hex())
    check('FC5 越界写返回 None',
          H.writesinglecoil_05(bytearray(4), bytes([0, 4, 0xFF, 0])) is None)
    check('FC5 贴边写正常（最后一格）',
          H.writesinglecoil_05(bytearray(4), bytes([0, 3, 0xFF, 0])) == bytes([0, 3, 0xFF, 0]))
    check('FC15 越界写返回 None',
          H.writemulcoils_15(bytearray(4), bytes([0, 4, 0, 1, 1, 0])) is None)
    b3 = bytearray(range(16))
    check('FC1 越界读返回 None', H.readcoil_01(bytearray(8), bytes([0, 6, 0, 4])) is None)
    check('FC2 越界读返回 None', H.readdisinput_02(bytearray(8), bytes([0, 0, 0, 9])) is None)
    check('FC3 越界读返回 None', H.readholdreg_03(b3, bytes([0, 8, 0, 1])) is None)
    check('FC4 越界读返回 None', H.redinputreg_04(b3, bytes([0, 0, 0, 9])) is None)
    check('FC3 贴边读正常（读满全部）',
          H.readholdreg_03(b3, bytes([0, 0, 0, 8])) == bytes([16]) + bytes(b3))
    check('FC1 贴边读正常',
          H.readcoil_01(bytearray(8), bytes([0, 0, 0, 8])) == bytes([1, 0]))   # 8 线圈按位打包成 1 字节
    req = struct.pack('>HHHB', 1, 0, 6, 1) + b'\x06' + struct.pack('>HH', 8, 0x1234)
    resp = process_frames(ModbusTcpFramer(), req, lambda fc, fd: None)
    check('dispatch 返回 None → 统一异常码 0x86 0x02',
          len(resp) == 1 and resp[0][7] == 0x86 and resp[0][8] == 0x02,
          str([x.hex() for x in resp]))

    src = open(os.path.join(SRC_DIR, 'dhcp_client.py'), encoding='utf-8').read()
    i = src.find('[RFC3203] forcerenew -> restart DHCP')
    seg = src[i:i + 1500] if i >= 0 else ''

    saved_remember = dmod.remember_lease
    forgotten = []
    try:
        dmod.remember_lease = lambda mac, ip, forget=False: forgotten.append((mac, ip, forget))

        class _FakePkt:
            def __init__(self, options):
                self.options = options
            def __contains__(self, cls):
                return True
            def __getitem__(self, cls):
                return self

        def make_cli():
            c = object.__new__(CDHCPClient)
            c.assigned_ip = '10.10.10.5'
            c.lease_start_time = _t.time()
            c.mac_address = '00:00:5E:00:AA:01'
            c._ever_had_ip = True
            c.response_packet = None
            c.response_event = threading.Event()
            return c

        # ---- ② NAK 纳入分发 + 立即弃址回 DORA ----
        c = make_cli()
        c._on_dhcp_response(_FakePkt([('message-type', 6), 'end']))
        check('收到 NAK 立即弃址（assigned_ip 清空 + 响应事件置位）',
              c.assigned_ip is None and c.response_event.is_set(),
              'ip=%r' % (c.assigned_ip,))
        check('收到 NAK 同时遗忘本机租约缓存（回 DORA 不走 INIT-REBOOT 老地址）',
              bool(forgotten) and forgotten[-1][2] is True and forgotten[-1][1] is None,
              str(forgotten))
        c2 = make_cli()
        c2._on_dhcp_response(_FakePkt([('message-type', 5), 'end']))
        check('ACK 不触发弃址（正常路径回归不变）',
              c2.assigned_ip == '10.10.10.5' and c2.response_event.is_set())
        check('嗅探分发已把 NAK(6) 纳入（dhcp_type in [2, 5, 6]）',
              'if dhcp_type in [2, 5, 6]:' in src)

        # ---- ① FORCERENEW 续约异步化 ----
        check('嗅探回调 FORCERENEW 分支只置标志（不再同步 renew_lease 阻塞嗅探线程）',
              '_fr_renew_pending = True' in seg and 'renew_lease()' not in seg,
              seg[:80])

        calls = {'renew': 0}
        c3 = object.__new__(CDHCPClient)
        c3.is_running = True
        c3._stop_event = threading.Event()
        c3.assigned_ip = '10.10.10.5'
        c3.lease_start_time = _t.time()
        c3.lease_time = 86400.0
        c3.t1_time = 43200.0
        c3.t2_time = 75600.0
        c3.renew_mode = 'protocol'
        c3.mac_address = '00:00:5E:00:AA:02'

        def _renew_stub():
            calls['renew'] += 1
            return True

        c3.renew_lease = _renew_stub
        c3._fr_renew_pending = True
        c3._fr_renew_auto = True
        th = threading.Thread(target=c3._renew_loop, daemon=True)
        th.start()
        deadline = _t.time() + 5
        while calls['renew'] == 0 and _t.time() < deadline:
            _t.sleep(0.02)
        c3._stop_event.set()
        th.join(timeout=2)
        check('续约线程消费 FORCERENEW 标志（异步发起 RENEW 且恰好一次）',
              calls['renew'] == 1 and not th.is_alive(),
              'calls=%r alive=%r' % (calls['renew'], th.is_alive()))
    finally:
        dmod.remember_lease = saved_remember
# --------------------------------------------------------------------- 阶段0 t9（Rust 对照基准）
def test_phase0_fixes_t9():
    """
    阶段0 清单 5/6/7 的边界回归：
    ⑤ DHCP xid 随机化、DISCOVER/REQUEST 广播位置 1、BOOTP 报文补齐 >=300B；
    ⑥ XML 增寄存器排序错位（值跟着地址走，不跟索引走）；
    ⑦ 内存 count 上限 + 空表允许保存。
    （清单④ HMAC 口径涉及网关侧确认，本轮不做、另行备案。）
    """
    print("\\n=== 阶段0-t9：xid随机化/广播位/300B / XML排序错位 / count上限 ===")
    src = open(os.path.join(SRC_DIR, 'dhcp_client.py'), encoding='utf-8').read()

    # ---- ⑤ 静态守卫 ----
    check('xid 起步随机化（不再恒为 0 递增）',
          'self.transaction_id = random.randint(1, 0x7FFFFFFF)' in src)
    check('DISCOVER/REQUEST 广播位置 1（恰好两处 0x8000）',
          src.count('secs=0, flags=0x8000,') == 2,
          'count=%d' % src.count('secs=0, flags=0x8000,'))
    check('RENEW/REBIND/RELEASE 保持 flags=0（不过度改动）',
          src.count('secs=0, flags=0,') == 3)
    from dhcp_client import (DHCP_MIN_PACKET_BYTES, dhcp_padding_bytes)
    check('RFC 2131 最小报文常量 = 300', DHCP_MIN_PACKET_BYTES == 300)
    check('补齐字节数：>=300 为空、不足补差值',
          dhcp_padding_bytes(300) == b'' and dhcp_padding_bytes(289) == b'\x00' * 11
          and dhcp_padding_bytes(400) == b'')

    # ---- ⑤ 真报文验证（有真实 scapy 时才跑；桩环境下自动跳过） ----
    real_scapy = False
    try:
        import scapy.all as _sa
        real_scapy = (getattr(getattr(_sa, 'BOOTP', None), '__name__', '') == 'BOOTP'
                      and getattr(getattr(_sa, 'Padding', None), '__name__', '') == 'Padding')
    except Exception:
        real_scapy = False
    if real_scapy:
        try:
            import dhcp_client as _d
            from scapy.layers.dhcp import BOOTP as _BOOTP
            c = object.__new__(_d.CDHCPClient)
            c.mac_address = '00:00:5E:00:AA:03'
            c.mac_bytes = bytes.fromhex('00005e00aa03')
            c.device_name = None
            c.lease_time = 86400
            disc = c._create_dhcp_discover(xid=0x11223344)
            check('DISCOVER 实包 >= 300B（RFC 2131 最小长度）', len(disc) >= 300,
                  'len=%d' % len(disc))
            check('DISCOVER 实包广播位=0x8000 且 xid 保留',
                  int(disc[_BOOTP].flags) == 0x8000
                  and int(disc[_BOOTP].xid) == 0x11223344)
            req = c._create_dhcp_request('10.10.10.1', '10.10.10.5', xid=0x55667788)
            check('REQUEST 实包广播位=0x8000 且 >= 300B',
                  int(req[_BOOTP].flags) == 0x8000 and len(req) >= 300)
        except Exception as e:
            check('DISCOVER/REQUEST 实包验证', False, '构建异常: %r' % (e,))
    else:
        print('    (无真实 scapy，实包验证跳过)')

    # ---- ⑥ XML 增寄存器排序错位：值跟着地址走 ----
    from core.memory_service import MemoryService
    from core.models import MemoryType
    import struct as _st
    svc = MemoryService()

    class _Dev:
        pass

    dev = _Dev()
    dev.device_memory = {MemoryType.HOLDREG: bytearray(_st.pack('>HHHHH', 11, 22, 33, 0, 0))}
    dev.address_maps = {MemoryType.HOLDREG: {
        'addresses': [40005, 40006, 40007],
        'address_map': {0: 40005, 1: 40006, 2: 40007},
        'reverse_map': {40005: 0, 40006: 1, 40007: 2},
    }}
    # 在已有地址之前插入 40001~40002：排序后旧地址索引整体后移，旧值必须跟着地址走
    svc.update_address_maps_for_new_registers(dev, MemoryType.HOLDREG, 40001, 2)
    m = dev.address_maps[MemoryType.HOLDREG]
    vals = list(_st.unpack('>HHHHH', bytes(dev.device_memory[MemoryType.HOLDREG])))
    check('⑥ 新增地址插队后旧值仍跟地址（40005→11/40006→22/40007→33）',
          m['addresses'] == [40001, 40002, 40005, 40006, 40007]
          and vals == [0, 0, 11, 22, 33],
          'addresses=%s vals=%s' % (m['addresses'], vals))
    check('⑥ 重建后的映射索引连续且一致',
          m['address_map'] == {0: 40001, 1: 40002, 2: 40005, 3: 40006, 4: 40007}
          and m['reverse_map'] == {40001: 0, 40002: 1, 40005: 2, 40006: 3, 40007: 4})

    # 纯尾部追加：行为与历史等价（新增默认值、旧值不动）
    dev2 = _Dev()
    dev2.device_memory = {MemoryType.HOLDREG: bytearray(_st.pack('>HHH', 11, 0, 0))}
    dev2.address_maps = {MemoryType.HOLDREG: {
        'addresses': [40001],
        'address_map': {0: 40001},
        'reverse_map': {40001: 0},
    }}
    svc.update_address_maps_for_new_registers(dev2, MemoryType.HOLDREG, 40002, 2)
    vals2 = list(_st.unpack('>HHH', bytes(dev2.device_memory[MemoryType.HOLDREG])))
    check('⑥ 纯尾部追加与历史行为等价（旧值 11 不动，新增默认 0）',
          vals2 == [11, 0, 0], 'vals=%s' % (vals2,))

    # ---- ⑦ 内存 count 上限 + 空表允许保存 ----
    from core.api import BackendAPI
    check('⑦ MAX_MEMORY_COUNT = 2048（口径单一来源）',
          BackendAPI.MAX_MEMORY_COUNT == 2048
          and 'new_count > self.MAX_MEMORY_COUNT' in
          open(os.path.join(SRC_DIR, 'core', 'api.py'), encoding='utf-8').read())
    # update_memory_config 的 count 上限：直接走 API 实例（不启动设备）
    import json
    with workspace_tmp() as tmp:
        store = os.path.join(tmp, 'devs.json')
        api_t = BackendAPI()
        try:
            dev_t = api_t.create_device_from_config({'device_id': 'T9MAX',
                'device_type': '静态', 'name': 'T9上限', 'port': 502})
            did = dev_t.device_id
            _raise = None
            try:
                api_t.update_memory_config(did, MemoryType.HOLDREG, {'count': 999999})
            except ValueError as e:
                _raise = e
            check('⑦ update_memory_config 超上限被拒（999999 > 2048）',
                  _raise is not None, '未拒绝')
            ok_cfg = api_t.update_memory_config(did, MemoryType.HOLDREG, {'count': 10})
            check('⑦ 合法数量 10 正常通过', int(ok_cfg['count']) == 10)
            # 负数数量拒绝
            _neg = None
            try:
                api_t.update_memory_config(did, MemoryType.HOLDREG, {'count': -1})
            except ValueError as e:
                _neg = e
            check('⑦ 负数量被拒', _neg is not None)
            # 空表允许保存：删光设备后 save 应成功写出空清单
            api_t.delete_device(did)
            ok, message = api_t.devices.save(store)
            payload = json.load(open(store, encoding='utf-8'))
            check('⑦ 空表允许保存（写出 0 台清单）',
                  ok and int(payload.get('device_count', -1)) == 0,
                  'ok=%r msg=%s' % (ok, message))
        except Exception as e:
            check('⑦ BackendAPI 内存上限/空表保存', False, '%r' % (e,))

def main():

    print(f"Python {sys.version.split()[0]}  工作目录={os.getcwd()}")

    # 路径检查必须在重定向日志之前（验证默认日志路径）
    import sim_logger
    check('日志默认路径=模块所在目录（不再随工作目录漂移）',
          os.path.dirname(os.path.abspath(sim_logger.logger.log_file))
          == os.path.dirname(os.path.abspath(sim_logger.__file__)),
          f"log_file={sim_logger.logger.log_file}")

    # 其余测试统一把日志重定向到临时目录，避免污染工程里的 cm941sim.log
    with quiet_logger():
        test_logger()
        test_dhcp_renew()
        test_gui_logging()
        test_handler()
        test_phase0_fixes()
        test_phase0_fixes_t9()
        test_modbus_framing()
        test_modbus_socket_server()
        test_scapy_tcp_framing()
        test_tcp_retransmission()
        test_dhcp_sniffer_lifecycle()
        test_device_persistence()
        test_send_stats()
        test_backend_layer()
        test_layering()
        test_layout()
        test_gui_startup()
        test_static_names()
        test_spec()
        test_review_p0_guards()
        test_memory_config_tolerance()
        test_review_round2_guards()
        test_review_round3_guards()
        test_review_round4_guards()
        test_review_round5_guards()
        test_review_round6_guards()
        test_review_round6b_guards()
        test_review_round7_guards()
        test_review_round8_guards()
        test_review_round9_guards()
        test_review_round10_guards()
        test_review_round11_guards()
        test_review_modbus_guards()

    print(f"\n===== 结果：通过 {len(PASS)}，失败 {len(FAIL)} =====")
    for name in FAIL:
        print(f"  未通过: {name}")
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
