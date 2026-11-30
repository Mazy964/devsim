# -*- coding: utf-8 -*-
"""
验证 2026-09-20 的四项提升（A/B/D/F）确实生效 —— 不依赖抓包、不依赖管理员权限。

背景（session25/26 两轮 100 台复测暴露）：仿真器"慢的时候自己不知道，日志里的
指标也看不见瓶颈"——池内"平均服务"只有 24 ms，线上往返却是 351 ms。四项改动：

    A  延时池加"排队等待"分位（p50/p95/max）+ 每分片队列
    B  现算理论容量与预计等待，饱和时打 WARNING；启动打印池/嗅探/worker/核数/GIL
    D  运行期性能自检：前 60 s 服务时间中位作基线，之后 >3× 打一次 WARN
    F  修死旋钮 CM941SIM_VNET_SWITCH_INTERVAL_MS（原来恒为 0，从未生效）

用法（脚本自己把 source/src 加进 sys.path，在任意目录都能跑）：

    <CM941Sim>\\.venv\\Scripts\\python.exe source\\scripts\\verify\\verify_delay_pool_metrics.py

退出码 0 = 全部通过。
"""
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = HERE
while not os.path.isdir(os.path.join(_ROOT, 'src')) and os.path.dirname(_ROOT) != _ROOT:
    _ROOT = os.path.dirname(_ROOT)
SRC_DIR = os.path.join(_ROOT, 'src')

if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

PASS = []
FAIL = []


def check(name, ok, detail=''):
    """detail 在失败时一定打印；通过时只打印像"实测值"的那种（含 = 号），避免误读"""
    (PASS if ok else FAIL).append(name)
    show = detail if (not ok or '=' in detail) else ''
    print('%s %s%s' % ('[OK]  ' if ok else '[FAIL]', name, ('  — ' + show) if show else ''))


# --------------------------------------------------------------------- A / B
import CDHCPModbusServer as cdhcp                                     # noqa: E402
import virtual_net                                                    # noqa: E402

check('A: stats() 带排队等待分位/容量/预计等待字段',
      all(k in cdhcp._DelaySchedulerPool(shards=1).stats() for k in
          ('wait_p50_ms', 'wait_p95_ms', 'wait_max_ms', 'capacity_per_s', 'expected_wait_ms')),
      '缺少新字段')
check('A+: stats() 带**服务时间**分位字段（只看均值分不清"全部慢"与"少数极慢"）',
      all(k in cdhcp._DelaySchedulerPool(shards=1).stats() for k in
          ('svc_p50_ms', 'svc_p95_ms', 'svc_max_ms')),
      '缺少服务时间分位')
_sp, _spn, _spmax = cdhcp.take_sendp_stats()
check('A+++: sendp 耗时探针可用（把"任务总耗时"一分为二：时间在 sendp 里还是在其前后）',
      isinstance(_sp, list) and isinstance(_spn, int),
      '样本类型=%s 分母=%s' % (type(_sp).__name__, _spn))
_cp, _cpn, _cpmax = cdhcp.take_send_cpu_stats()
check('A++++: 发送 CPU 走**窗口累计**口径（v1.0.32）——每包分位会被 15.625ms 节拍量化,不可用',
      (_cp is None or isinstance(_cp, int)) and isinstance(_cpn, int)
      and getattr(cdhcp, '_thread_time_ns', None) is not None,
      'thread_time_ns=%s 累计=%r 样本=%d' % (bool(getattr(cdhcp, '_thread_time_ns', None)), _cp, _cpn))
_pcpu = cdhcp.process_cpu_seconds() if callable(getattr(cdhcp, 'process_cpu_seconds', None)) else None
check('A++++: 进程 CPU 可读（GetProcessTimes 差值；与 服务合计 对照即知"在等"还是"在算"）',
      _pcpu is not None and _pcpu > 0,
      '进程CPU=%.2fs' % (_pcpu or -1))
check('A++++: 样本容量覆盖整窗（30s 窗口健康轮 ~15k 包 => 容量必须 >=60000,防求和被静默截断）',
      cdhcp.SENDP_PROBE_CAP >= 60000,
      'SENDP_PROBE_CAP=%d' % cdhcp.SENDP_PROBE_CAP)
_gil_started = cdhcp.start_gil_probe()
time.sleep(0.4)
_gs, _gsn, _gsmax = cdhcp.take_gil_stats()
check('A+++++: GIL 交接探针可启动、能取到样本（time.sleep(0) 墙钟 ≈ 重新获取 GIL 的延迟）',
      _gil_started and _gsn > 0 and isinstance(_gs, list) and _gsmax >= 0,
      '样本=%d p50=%.3fms max=%.3fms' % (_gsn, cdhcp._percentile(_gs, 50), _gsmax / 1e6))
check('A+++++: GIL 探针幂等（重复调用不会起第二个采样线程）',
      cdhcp.start_gil_probe() is False,
      '第二次调用返回值应为 False')
_vit = cdhcp.process_vitals()
check('A++: 进程体征可读（线程数/句柄数/工作集）—— 判"退化是不是累积型"',
      _vit['threads'] and _vit['threads'] > 0 and (_vit['handles'] or 0) > 0 and (_vit['ws_mb'] or 0) > 0,
      '线程=%s 句柄=%s 内存=%.1fMB' % (_vit['threads'], _vit['handles'], _vit['ws_mb'] or 0))

# 用 1 个分片 + 每个任务睡 60 ms 制造确定性的排队：第 i 个任务的等待 ≈ i × 60 ms
pool = cdhcp._DelaySchedulerPool(shards=1)
finished = []


def slow_job():
    time.sleep(0.06)
    finished.append(1)


for _ in range(4):
    pool.schedule(0.02, slow_job)

deadline = time.time() + 10
while time.time() < deadline and len(finished) < 4:
    time.sleep(0.01)
time.sleep(0.1)                      # 等最后一个任务的 _record_wait 落账
st = pool.stats()

check('A: 排队等待能量出来（4 个任务串行 → max 远大于 0，且 p50 < max）',
      st['wait_max_ms'] > 60 and 0 < st['wait_p50_ms'] < st['wait_max_ms'],
      'p50=%.1fms p95=%.1fms max=%.1fms' % (st['wait_p50_ms'], st['wait_p95_ms'], st['wait_max_ms']))
check('A: 平均服务只算任务内墙钟、不含排队（≈60 ms，而不是 60+等待）',
      45 < st['avg_ms'] < 120,
      'avg_ms=%.1f（若把排队算进去会 >150）' % st['avg_ms'])
check('A: 样本分母 = 本周期任务数（4），且统计取走后清零',
      st['wait_seen'] == 4 and pool.stats()['wait_max_ms'] == 0,
      'seen=%d 取走后max=%.3f' % (st['wait_seen'], pool.stats()['wait_max_ms']))
check('B: 理论容量 = 分片 ÷ 平均服务（1 分片 / 60 ms ≈ 8~25/s）',
      abs(st['capacity_per_s'] * (st['avg_ms'] / 1000.0) - 1) < 1e-6 and 8 < st['capacity_per_s'] < 25,
      'capacity=%.1f/s avg=%.1fms' % (st['capacity_per_s'], st['avg_ms']))
check('B: 预计等待 = (队列 ÷ 分片) × 平均服务（字段存在且非负）',
      st['expected_wait_ms'] >= 0 and st['queued'] == 0,
      'expected=%.1fms queued=%d' % (st['expected_wait_ms'], st['queued']))

# --------------------------------------------------------------------- B 日志
line = ('延时响应统计: 分片=6 周期内发送=7407 平均服务=24.26ms 队列=89 峰值=21 累计=100 '
        '发送率=247/s 等待p50=390.0ms 等待p95=700.0ms 等待max=900.0ms '
        '理论容量=247/s 预计等待=390ms')
old_rx = re.compile(r"\[(\d{4}-\d\d-\d\d [\d:]+)\]\s*延时响应统计:\s*分片=(\d+)\s*"
                    r"周期内发送=(\d+)\s*平均服务=([\d.]+)ms\s*队列=(\d+)\s*峰值=(\d+)\s*累计=(\d+)")
check('B: 新日志行仍被 analysis/_simstats.py 的旧正则匹配（字段顺序未动，新字段只追加在行尾）',
      old_rx.search('[2026-09-20 14:12:54] ' + line) is not None,
      '旧正则匹配失败会静默丢行')

# --------------------------------------------------------------------- D
check('D: 基线与退化阈值已定义（前 60 s 建基线，>3× 告警）',
      cdhcp.DELAY_BASELINE_WINDOW_S == 60.0 and cdhcp.DELAY_DEGRADE_FACTOR == 3.0
      and callable(getattr(cdhcp._DelaySchedulerPool, '_log_topology', None)),
      'BASELINE=%s FACTOR=%s' % (cdhcp.DELAY_BASELINE_WINDOW_S, cdhcp.DELAY_DEGRADE_FACTOR))

src = open(os.path.join(SRC_DIR, 'CDHCPModbusServer.py'), encoding='utf-8').read()
check('D: 退化告警只打一次、恢复后可再报（degrade_warned 收敛，不刷屏）',
      'degrade_warned' in src and "s['avg_ms'] < 1.5 * baseline_ms" in src,
      '缺少告警收敛逻辑')
check('B: 饱和告警有最小间隔（不会每 30 s 刷一行）',
      'DELAY_SATURATION_WARN_INTERVAL_S' in src and 'last_saturation_warn' in src,
      '缺少告警节流')
check('B: 启动打印拓扑（延时池分片/核数/嗅探分片/workers/GIL 实测值）',
      '_log_topology' in src and 'SWITCH_INTERVAL_APPLIED_MS' in src
      and '本机核数' in src,
      '缺少拓扑起始行')

# --------------------------------------------------- B/D 端到端（真跑 _stats_loop）
# 把周期压到 0.5 s、基线窗口压到 1 s、饱和阈值压到 5，然后"先快后慢"地压任务，
# 断言日志里真的出现了：启动拓扑行 / 带新字段的统计行 / 饱和 WARNING / 基线 + 退化 WARNING。
# 这一步不碰网卡、不需要管理员，但走的是产线同一条日志路径。
import threading                                                      # noqa: E402

captured = []


class _LogStub:
    def info(self, msg):
        captured.append(('INFO', msg))

    def warning(self, msg):
        captured.append(('WARNING', msg))

    def error(self, msg):
        captured.append(('ERROR', msg))


_origin_logger = cdhcp.logger
cdhcp.logger = _LogStub()
cdhcp.DELAY_BASELINE_WINDOW_S = 1.0
cdhcp.DELAY_QUEUE_WARN_PER_SHARD = 5
cdhcp.DELAY_SATURATION_WARN_INTERVAL_S = 0.1
try:
    live = cdhcp._DelaySchedulerPool(shards=1)
    live._log_interval = 0.5
    threading.Thread(target=live._stats_loop, daemon=True).start()

    fast = []
    slow = []

    def fast_job():
        time.sleep(0.01)
        fast.append(1)

    def slow_job2():
        time.sleep(0.12)
        slow.append(1)

    for _ in range(20):                       # 第一段：服务 ~10 ms（建基线）
        live.schedule(0.0, fast_job)
    time.sleep(1.8)
    for _ in range(20):                       # 第二段：服务 ~120 ms（12× 基线 + 饱和）
        live.schedule(0.0, slow_job2)
    deadline = time.time() + 6
    while time.time() < deadline and len(slow) < 20:
        time.sleep(0.05)
    time.sleep(1.2)
finally:
    cdhcp.logger = _origin_logger

text = '\n'.join('%-7s %s' % (lvl, msg) for lvl, msg in captured)
check('B: 端到端 —— 启动打了拓扑行（延时池分片/核数/嗅探分片/workers/GIL 实测值）',
      any('延时响应池启动:' in m and '本机核数=' in m and 'GIL切换=' in m
          for _, m in captured),
      '没有拓扑行')
newline_rx = re.compile(r"延时响应统计:.*发送率=([\d.]+)/s 等待p50=([\d.]+)ms "
                        r"等待p95=([\d.]+)ms 等待max=([\d.]+)ms 理论容量=([\d.]+)/s "
                        r"预计等待=([\d.]+)ms")
check('B: 端到端 —— 统计行带上了新字段，且同时仍匹配 _simstats.py 的旧正则',
      any(newline_rx.search(m) and old_rx.search('[2026-09-20 00:00:00] ' + m)
          for _, m in captured),
      '没有同时满足新旧两条正则的统计行')
check('B: 端到端 —— 统计行带上了 v1.0.32 的窗口累计/GIL 交接字段（旧正则仍匹配）',
      any('发送墙钟合计=' in m and '发送CPU合计=' in m and '发送等待合计=' in m
          and '服务合计=' in m and '进程CPU=' in m and 'CPU占服务=' in m
          and 'GIL交接p50=' in m and '发包失败=' in m and '窗口=' in m
          and '发送句柄数=' in m and '对象scapy=' in m
          and '组包合计=' in m and '写口合计=' in m
          and '写口max=' in m and '写口>100ms=' in m
          and old_rx.search('[2026-09-20 00:00:00] ' + m)
          for _, m in captured),
      '缺新字段或旧正则不再匹配')
check('B: 端到端 —— 池饱和时真的打了 WARNING（并说明"本轮不可比"）',
      any(lvl == 'WARNING' and '接近饱和' in m and '不可比' in m for lvl, m in captured),
      text[-600:] if not captured else '没有饱和告警')
check('D: 端到端 —— 建立了性能基线，并在服务时间暴涨时打了退化 WARNING',
      any('性能基线' in m for _, m in captured)
      and any(lvl == 'WARNING' and '服务时间退化' in m and '不可比' in m for lvl, m in captured),
      '缺基线行或缺退化告警')
check('A: 端到端 —— 饱和期的等待分位是实测出来的（不是 0）',
      any(newline_rx.search(m) and float(newline_rx.search(m).group(2)) > 0
          for _, m in captured),
      '等待p50 一直是 0')

# --------------------------------------------------------------------- F
check('F: 旋钮按浮点读（默认 0.2 ms，不再被 int() 吃成 0）',
      virtual_net.SWITCH_INTERVAL_MS == 0.2,
      'SWITCH_INTERVAL_MS=%r' % (virtual_net.SWITCH_INTERVAL_MS,))
check('F: GIL 切换间隔真的生效了（sys.getswitchinterval() == 0.0002 秒）',
      abs(sys.getswitchinterval() - 0.0002) < 1e-9,
      'getswitchinterval()=%r' % (sys.getswitchinterval(),))
check('F: 实测生效值对外可见（启动日志打的 SWITCH_INTERVAL_APPLIED_MS）',
      abs(virtual_net.SWITCH_INTERVAL_APPLIED_MS - 0.2) < 1e-9,
      'APPLIED_MS=%r' % (virtual_net.SWITCH_INTERVAL_APPLIED_MS,))

# 环境变量能被浮点读进来（同时验证 minimum 与"0 = 不改动"两条路径）
probe = subprocess.run(
    [sys.executable, '-c',
     'import sys; sys.path.insert(0, r"%s"); import virtual_net as v;'
     ' print(v.SWITCH_INTERVAL_MS, v.SWITCH_INTERVAL_APPLIED_MS, sys.getswitchinterval())'
     % SRC_DIR],
    capture_output=True, text=True, env=dict(os.environ, CM941SIM_VNET_SWITCH_INTERVAL_MS='1.5'))
out = (probe.stdout or '').strip()
check('F: 环境变量 CM941SIM_VNET_SWITCH_INTERVAL_MS=1.5 被按浮点接受并生效',
      out.startswith('1.5 1.5 0.0015'),
      'stdout=%r stderr=%r' % (out, (probe.stderr or '').strip()[-200:]))

probe0 = subprocess.run(
    [sys.executable, '-c',
     'import sys; sys.path.insert(0, r"%s"); import virtual_net as v;'
     ' print(v.SWITCH_INTERVAL_MS, v.SWITCH_INTERVAL_APPLIED_MS, sys.getswitchinterval())'
     % SRC_DIR],
    capture_output=True, text=True, env=dict(os.environ, CM941SIM_VNET_SWITCH_INTERVAL_MS='0'))
out0 = (probe0.stdout or '').strip()
check('F: 旋钮置 0 = 明确不改动 GIL（回到解释器默认 5 ms）',
      out0.startswith('0.0 0.0 0.005'),
      'stdout=%r' % (out0,))

# --------------------------------------------------------------------- H（发送句柄复用旋钮）
check('H: 发送句柄复用**默认打开**（v1.0.33：session34 的 A/B 已定案，复用关=19.0ms/280 包/s）',
      cdhcp.SEND_SOCKET_REUSE is True,
      'SEND_SOCKET_REUSE=%r' % (cdhcp.SEND_SOCKET_REUSE,))
check('H: `CM941SIM_SEND_SOCKET=0` 能故意复现旧病态（对照/回归用）',
      subprocess.run(
          [sys.executable, '-c',
           'import sys; sys.path.insert(0, r"%s"); import CDHCPModbusServer as c;'
           ' print("REUSE=%%s" %% c.SEND_SOCKET_REUSE)' % SRC_DIR],
          capture_output=True, text=True, env=dict(os.environ, CM941SIM_SEND_SOCKET='0')
      ).stdout.find('REUSE=False') >= 0,
      '置 0 时应当为 False')
check('H: 对象/句柄归属普查默认关闭、且能被 CM941SIM_OBJ_CENSUS=1 打开（它会长时间持 GIL）',
      cdhcp.OBJ_CENSUS == (os.environ.get('CM941SIM_OBJ_CENSUS', '').strip() == '1')
      and callable(getattr(cdhcp, 'object_census', None))
      and subprocess.run(
          [sys.executable, '-c',
           'import sys; sys.path.insert(0, r"%s"); import CDHCPModbusServer as c;'
           ' print("CENSUS=%%s" %% c.OBJ_CENSUS)' % SRC_DIR],
          capture_output=True, text=True, env=dict(os.environ, CM941SIM_OBJ_CENSUS='1')
      ).stdout.find('CENSUS=True') >= 0,
      'OBJ_CENSUS=%r' % (cdhcp.OBJ_CENSUS,))
_obj = cdhcp.object_census()
check('H: 对象普查能按类给出计数（scapy L2 句柄/仿真连接/Timer/裸 socket）',
      isinstance(_obj, dict) and 'scapy' in _obj and 'conn' in _obj and _obj.get('timer', 0) >= 0,
      'scapy=%s conn=%s timer=%s socket=%s' % (_obj.get('scapy'), _obj.get('conn'),
                                               _obj.get('timer'), _obj.get('socket')))
check('H: 退化自愈重开句柄旋钮默认关闭、且能被 CM941SIM_REOPEN_ON_DEGRADE=1 打开',
      cdhcp.REOPEN_ON_DEGRADE == (os.environ.get('CM941SIM_REOPEN_ON_DEGRADE', '').strip() == '1')
      and subprocess.run(
          [sys.executable, '-c',
           'import sys; sys.path.insert(0, r"%s"); import CDHCPModbusServer as c;'
           ' print("REOPEN=%%s" %% c.REOPEN_ON_DEGRADE)' % SRC_DIR],
          capture_output=True, text=True, env=dict(os.environ, CM941SIM_REOPEN_ON_DEGRADE='1')
      ).stdout.find('REOPEN=True') >= 0,
      'REOPEN_ON_DEGRADE=%r' % (cdhcp.REOPEN_ON_DEGRADE,))
_b, _w, _bmax, _wmax, _wstall = cdhcp.take_send_split_stats()
check('H: 组包/写口拆分探针可用（v1.0.34：定位 15ms 在 bytes(pkt) 还是在 pcap_sendpacket）',
      isinstance(_b, list) and isinstance(_w, list) and callable(getattr(cdhcp, '_raw_send', None)),
      '组包样本=%d 写口样本=%d' % (len(_b), len(_w)))
check('H: 写口腿有单包尖峰指纹（v1.0.38：max + >20/50/100ms 计数，把"卡写口"与"等锁"切开）',
      isinstance(_bmax, int) and isinstance(_wmax, int)
      and isinstance(_wstall, list) and len(_wstall) == len(cdhcp.SEND_STALL_MARKS_MS)
      and all(isinstance(x, int) and x >= 0 for x in _wstall),
      'max=%r/%r stalls=%r' % (_bmax, _wmax, _wstall))
check('H: CPU 亲和性旋钮默认不动（v1.0.39，与历史轮次等价）且拓扑行自描述（CPU亲和=）',
      cdhcp.CPU_AFFINITY_APPLIED is None and not os.environ.get('CM941SIM_CPU_AFFINITY')
      and any('CPU亲和=' in m for _, m in captured),
      'CPU_AFFINITY_APPLIED=%r' % (cdhcp.CPU_AFFINITY_APPLIED,))
_badmask = str(1 << (os.cpu_count() or 1))          # 必然超出本机 LP 范围
probe_a = subprocess.run(
    [sys.executable, '-c',
     'import sys; sys.path.insert(0, r"%s"); import CDHCPModbusServer as c;'
     ' print("AFF=%%s" %% c.CPU_AFFINITY_APPLIED)' % SRC_DIR],
    capture_output=True, env=dict(os.environ, CM941SIM_CPU_AFFINITY=_badmask))
# 子进程会打一条中文 WARNING;若外层设了 PYTHONIOENCODING=utf-8,子进程按 UTF-8 写、
# 而 text=True 会按本地 cp936 解码直接炸 ⇒ 这里收原始字节、忽略坏序列,只找 ASCII 的 AFF=None。
_probe_a_out = ((probe_a.stdout or b'').decode('utf-8', 'ignore')
                + (probe_a.stderr or b'').decode('utf-8', 'ignore'))
check('H: 越界亲和性掩码被确定性拒绝且不炸进程（校验在调 API 之前）',
      'AFF=None' in _probe_a_out,
      'mask=%r out=%r' % (_badmask, _probe_a_out.strip()[-160:]))
check('H: 复用模式有关闭自持句柄的"真重建"路径（scapy 2.7 没有 instances 池，旧路径是死代码）',
      callable(getattr(cdhcp, '_get_send_socket', None))
      and '_send_sockets' in src and 'instances' in src and 'scapy 2.7' in src,
      '缺 _get_send_socket 或未记录 scapy 2.7 事实')
probe_s = subprocess.run(
    [sys.executable, '-c',
     'import sys; sys.path.insert(0, r"%s"); import CDHCPModbusServer as c;'
     ' print("REUSE=%%s" %% c.SEND_SOCKET_REUSE)' % SRC_DIR],
    capture_output=True, text=True, env=dict(os.environ, CM941SIM_SEND_SOCKET='1'))
check('H: CM941SIM_SEND_SOCKET=1 时旋钮打开（单变量 A/B 用）',
      'REUSE=True' in (probe_s.stdout or ''),
      'stdout=%r stderr=%r' % ((probe_s.stdout or '').strip()[-120:], (probe_s.stderr or '').strip()[-160:]))
check('H: 启动拓扑行打出复用旋钮状态（判读一轮前先看这行）',
      any('发送句柄复用=' in m for _, m in captured),
      '拓扑行没有 发送句柄复用=')

print('\n通过 %d 项，失败 %d 项' % (len(PASS), len(FAIL)))
if FAIL:
    print('失败项：')
    for name in FAIL:
        print('  - %s' % name)
sys.exit(1 if FAIL else 0)
