# -*- coding: utf-8 -*-
import socket
import threading
import uuid
import time
import struct
import random
import xml.etree.ElementTree as ET
from datetime import datetime
from scapy.all import *
from scapy.layers.dhcp import DHCP, BOOTP
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, UDP, TCP
from copy import deepcopy as deepcopy
import platform
import collections
import ctypes
import heapq
import json
import os
import zlib
from core import syscmd
import re
from global_timer import GlobalTimer
from sim_logger import logger
from modbus_framing import ModbusTcpFramer, process_frames
from handler import normalize_address_map, mapped_address
from virtual_net import get_dispatcher, release_dispatcher, stop_all_dispatchers

from engine_common import *

DELAY_WAIT_SAMPLE_CAP = 4096        # 每周期"排队等待"样本上限（蓄水池抽样，内存有界）

DELAY_QUEUE_WARN_PER_SHARD = 10     # 每分片平均积压超过这个数，判定池在排队（饱和）

DELAY_BASELINE_WINDOW_S = 60.0      # 用启动后前 N 秒的服务时间中位数作性能基线

DELAY_DEGRADE_FACTOR = 3.0          # 服务时间超过基线这么多倍就打一次 WARN

DELAY_SATURATION_WARN_INTERVAL_S = 60.0     # 饱和 WARNING 的最小间隔（防每 30s 刷屏）

class _DelayScheduler:
    """
    单线程延时调度器 —— 替代"每个响应一个 `threading.Timer`"。

    为什么需要它（2026-09-16，对着 capture4 的长尾查出来的）：

    - 现场 `response_delay` 是 10 ms，也就是**每个响应都要等 10 ms 再发**；
      原来的实现是 `threading.Timer(0.01, ...)` = **每个响应创建一个线程**，
      100 请求/秒就是每秒上百个线程的创建与销毁，叠加 GIL 争用，
      实测握手/响应时延的 p99 出现 150~260 ms 的毛刺（网关窗口最小可选 20 ms）。
    - 现在全部延时任务进同一个堆 + 单调度线程，按到期时间顺序执行：
      不再有线程创建开销，同一连接的响应仍按到期先后发送（保序不变）。

    取消用"世代号"：连接关闭时把世代号 +1，旧任务到点后自查过期即丢弃。

    服务耗时统计（2026-09-18 三档周期查性能问题加的）：每个任务的**墙钟执行耗时**
    （scapy 构包 + sendp）累加，交给 _DelaySchedulerPool 定期打一行日志。
    现场 100ms/50ms 档"每响应 4.3 ms"就是这个数 —— 空闲时它只有 0.7~1.1 ms，
    差出来的部分是线程被抢 GIL 饿掉的时间，一眼就能分清"设备侧发送被饿死"
    还是"网关锁步/周期配置"问题。
    """

    def __init__(self):
        self._heap = []
        self._sequence = 0
        self._condition = threading.Condition()
        self._thread = None
        self._done = 0                  # 已执行任务数
        self._busy_ns = 0               # 已执行任务的墙钟耗时合计
        self._max_pending = 0           # 队列深度峰值
        # 排队等待（2026-09-20 增补）：任务"真正开始"晚于"应发时刻"的那部分时间。
        # 这是"池内平均服务"看不见的那一段 —— session26 里池内 24 ms / 线上 351 ms 的差。
        self._wait_ns = []              # 本周期等待样本（蓄水池抽样，上限 DELAY_WAIT_SAMPLE_CAP）
        self._wait_seen = 0             # 本周期进入抽样器的任务数（抽样分母）
        self._max_wait_ns = 0           # 本周期最大等待（全量，不受抽样影响）
        # 服务时间分位（2026-09-20 增补）：只看均值分不清"全部慢"与"少数极慢"。
        # session30 退化期的形态是"均值紧聚 ~21ms + 等待 p50 涨到 ~300ms" ⇒ 疑似重尾 + 队列堆积，
        # 所以要把**服务时间本身**的分位也记下来（同一套蓄水池抽样）。
        self._svc_ns = []
        self._svc_seen = 0
        self._max_svc_ns = 0

    def schedule(self, delay, func, *args):
        """安排一个延时任务（返回任务号，仅用于诊断）"""
        with self._condition:
            self._sequence += 1
            job = self._sequence
            delay = max(0.0, float(delay))
            # 第 5 个元素是 perf_counter 口径的"应发时刻"，只用于量排队等待（见 _loop）：
            # Windows 上 time.monotonic() 在部分 Python 版本只有 ~15.6 ms 分辨率
            # （GetTickCount64），量不出亚毫秒排队；perf_counter 在所有版本都是高分辨率。
            heapq.heappush(self._heap,
                           (time.monotonic() + delay, job, func, args,
                            time.perf_counter() + delay))
            if len(self._heap) > self._max_pending:
                self._max_pending = len(self._heap)
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._loop, name='cm941sim-delay',
                                                daemon=True)
                self._thread.start()
            else:
                self._condition.notify()
            return job

    def pending(self):
        with self._condition:
            return len(self._heap)

    def take_stats(self):
        """
        取走并清零统计。

        :return: (已执行数, 耗时合计秒, 队列深度峰值, 等待样本, 等待分母, 最大等待秒,
                  服务样本, 服务分母, 最大服务秒)
        """
        with self._condition:
            out = (self._done, self._busy_ns / 1e9, self._max_pending,
                   self._wait_ns, self._wait_seen, self._max_wait_ns / 1e9,
                   self._svc_ns, self._svc_seen, self._max_svc_ns / 1e9)
            self._done = 0
            self._busy_ns = 0
            self._max_pending = len(self._heap)
            self._wait_ns = []
            self._wait_seen = 0
            self._max_wait_ns = 0
            self._svc_ns = []
            self._svc_seen = 0
            self._max_svc_ns = 0
            return out

    def peek_stats(self):
        """只读快照（**不清零**）：给 GUI 状态栏用。

        与 take_stats 的区别只有一个：不重置任何计数/样本，因此 GUI 每 2s 轮询
        也不会吃掉"周期统计"日志行的口径（那行仍由 pool.stats() 每 30s 取走清零）。
        """
        with self._condition:
            return (self._done, self._busy_ns / 1e9, self._max_pending,
                    list(self._wait_ns), self._wait_seen, self._max_wait_ns / 1e9,
                    list(self._svc_ns), self._svc_seen, self._max_svc_ns / 1e9)

    def _record_wait(self, wait_ns):
        """
        记录一次排队等待（调用方需持有 `_condition`）。

        样本用蓄水池抽样（Algorithm R）保留在 `_wait_ns` 里：pool 的周期统计要对
        "本周期所有任务"算分位，但一个周期几万个任务全留会白占内存；抽样保证内存
        有界而分位估计无偏。峰值单独用全量 `_max_wait_ns`，不受抽样影响。
        """
        if wait_ns < 0:
            wait_ns = 0
        if wait_ns > self._max_wait_ns:
            self._max_wait_ns = wait_ns
        self._wait_seen += 1
        if len(self._wait_ns) < DELAY_WAIT_SAMPLE_CAP:
            self._wait_ns.append(wait_ns)
            return
        pick = random.randrange(self._wait_seen)
        if pick < DELAY_WAIT_SAMPLE_CAP:
            self._wait_ns[pick] = wait_ns

    def _record_service(self, svc_ns):
        """记录一次服务耗时（调用方需持有 `_condition`；抽样策略同 `_record_wait`）"""
        if svc_ns < 0:
            svc_ns = 0
        if svc_ns > self._max_svc_ns:
            self._max_svc_ns = svc_ns
        self._svc_seen += 1
        if len(self._svc_ns) < DELAY_WAIT_SAMPLE_CAP:
            self._svc_ns.append(svc_ns)
            return
        pick = random.randrange(self._svc_seen)
        if pick < DELAY_WAIT_SAMPLE_CAP:
            self._svc_ns[pick] = svc_ns

    def _loop(self):
        while True:
            with self._condition:
                if not self._heap:
                    self._condition.wait(1.0)
                    continue
                due, job, func, args, due_pc = self._heap[0]
                remaining = due - time.monotonic()
                if remaining > 0:
                    self._condition.wait(min(1.0, remaining))
                    continue
                heapq.heappop(self._heap)
            started = time.perf_counter()
            wait_ns = int((started - due_pc) * 1e9)     # 排队等待（>=0；正常为 0）
            try:
                func(*args)
            except Exception as e:                       # noqa: BLE001
                logger.error(f"延时任务执行失败: {type(e).__name__}: {e}")
            with self._condition:
                self._done += 1
                svc_ns = int((time.perf_counter() - started) * 1e9)
                self._busy_ns += svc_ns
                self._record_wait(wait_ns)
                self._record_service(svc_ns)

class _DelaySchedulerPool:
    """
    按连接分片的延时调度器池 —— 取代"全进程只有一个调度线程"。

    为什么需要（2026-09-18，对着三档周期抓包查出）：

    - 现场 `response_delay` 默认 10 ms（GUI 默认值），也就是**每个响应都走延时通道**；
      而 `_DelayScheduler` 是**进程级单例**，所有设备的延迟响应都由**同一个线程**
      构建 scapy 包 + `sendp` 发出 —— 全进程延迟响应的吞吐被钉死在
      "单线程构建+发包"的速度上（本机实测空闲 1393 个/s）。
    - 单线程一旦被别的线程抢 GIL 就会被饿死：实测同样的发包工作，1 个线程 1393 个/s，
      4 个竞争线程时只剩 397 个/s，24 个竞争线程时只剩 **21 个/s**
      （`_pcap_analysis/delay_sched_bench_out.md`）。现场 100 台设备的
      100ms/50ms 档实测每响应 4.3 ms（≈185 个/s），正好落在这个区间。
    - 网关对每台设备"一条命令在途"，于是单台有效周期 = 100 / 容量：
      容量 500+/s 时 200 ms 档达标（实测 p50 15 ms），容量掉到 185/s 时
      周期锁死 540 ms、100 ms 档只兑现 18 %。

    分片规则：**同一连接**的任务固定进同一个分片（分片内仍按到期时间出队），
    所以同一连接的响应保序不变（TCP 字节流顺序不变）；不同连接之间并行发送，
    全进程容量随分片数上浮。分片键取四元组，用 crc32 而不是 hash()
    （后者每进程随机，跨进程不可复现）。

    环境变量：CM941SIM_DELAY_SHARDS（默认按核数 2~6，1 = 退回单线程老行为）
    """

    def __init__(self, shards=None):
        self._shards = [_DelayScheduler() for _ in range(max(1, int(shards or DELAY_SHARDS)))]
        self._total_sent = 0
        self._stats_thread = None
        self._log_interval = _delay_stats_interval()
        self._latest_stats = None
        self._startup_info = None
        self._baseline_info = None

    def latest_stats(self):
        """最近一期的"延时响应统计"快照字符串；还没有统计过返回 None"""
        return self._latest_stats

    def startup_info(self):
        """启动拓扑快照字符串（"延时响应池启动"），未生成返回 None"""
        return self._startup_info

    def baseline_info(self):
        """性能基线快照字符串（"延时响应池性能基线"），未生成返回 None"""
        return self._baseline_info

    def __len__(self):
        return len(self._shards)

    def shard_count(self):
        return len(self._shards)

    @staticmethod
    def _connection_key(owner):
        """连接的稳定身份（四元组）；取不到返回 None（退回 0 号分片）"""
        try:
            return '%s:%s|%s:%s' % (owner.server_ip, owner.server_port,
                                    owner.client_ip, owner.client_port)
        except AttributeError:
            return None

    def _shard_for(self, func):
        """
        选分片：bound method 的 `__self__` 就是连接对象；分片号缓存在连接上，
        避免每个响应都算一次 crc32。缓存要**连同分片数**一起记：分片数变了
        （换池/改配置）就得重算，否则旧缓存会把所有连接都钉在同一个分片上。
        """
        owner = getattr(func, '__self__', None)
        if owner is None:
            return self._shards[0]
        count = len(self._shards)
        index = getattr(owner, '_delay_shard', None)
        if index is None or getattr(owner, '_delay_shard_mod', None) != count:
            key = self._connection_key(owner)
            index = zlib.crc32(key.encode('utf-8')) % count if key else 0
            try:
                owner._delay_shard = index
                owner._delay_shard_mod = count
            except Exception:                            # noqa: BLE001
                pass
        return self._shards[index % count]

    def schedule(self, delay, func, *args):
        """安排一个延时任务（同一连接保序；不同连接可并行）"""
        if self._log_interval > 0 and self._stats_thread is None:
            self._stats_thread = threading.Thread(target=self._stats_loop,
                                                  name='cm941sim-delay-stats', daemon=True)
            self._stats_thread.start()
        return self._shard_for(func).schedule(delay, func, *args)

    def pending(self):
        """所有分片里未执行的任务数（诊断/测试用）"""
        return sum(shard.pending() for shard in self._shards)

    def shards(self):
        """分片快照（诊断/测试用）"""
        return list(self._shards)

    def stats(self):
        """
        取走并汇总各分片统计（会清零周期计数）。

        :return: dict(shards, jobs, busy_s, avg_ms, queued, peak, total,
                      wait_p50_ms, wait_p95_ms, wait_max_ms, wait_samples, wait_seen,
                      capacity_per_s, expected_wait_ms)

        2026-09-20 新增的三个量（判读口径见 `_stats_loop`）：
        - `wait_p50_ms/p95_ms/max_ms`：**排队等待**分位 —— 任务真正开始 - 应发时刻，
          不含人为 `response_delay`。这是"池内平均服务"看不见的那一段。
        - `capacity_per_s`：理论容量 = 分片数 ÷ 池内平均服务时间。
        - `expected_wait_ms`：预计等待 = (队列 ÷ 分片) × 平均服务。
        """
        jobs = 0
        busy = 0.0
        peak = 0
        queued = 0
        waits = []
        wait_seen = 0
        max_wait_s = 0.0
        svcs = []
        svc_seen = 0
        max_svc_s = 0.0
        for shard in self._shards:
            (done, busy_s, shard_peak, shard_waits, shard_seen, shard_max_wait_s,
             shard_svcs, shard_svc_seen, shard_max_svc_s) = shard.take_stats()
            jobs += done
            busy += busy_s
            peak = max(peak, shard_peak)
            queued += shard.pending()
            waits.extend(shard_waits)
            wait_seen += shard_seen
            if shard_max_wait_s > max_wait_s:
                max_wait_s = shard_max_wait_s
            svcs.extend(shard_svcs)
            svc_seen += shard_svc_seen
            if shard_max_svc_s > max_svc_s:
                max_svc_s = shard_max_svc_s
        self._total_sent += jobs
        shards = len(self._shards)
        avg_ms = (busy / jobs * 1000.0) if jobs else 0.0
        # 池是**进程级共享**的（同一连接固定落一个分片，但分片数就是全进程上限），
        # 所以一饱和就是 100 台齐慢 —— 这就是 session26 里"27 ms → 351 ms"的机制。
        capacity_per_s = (shards / (avg_ms / 1000.0)) if avg_ms > 0 else 0.0
        expected_wait_ms = (queued / shards) * avg_ms if shards else 0.0
        return {
            'shards': shards,
            'jobs': jobs,
            'busy_s': busy,
            'avg_ms': avg_ms,
            'queued': queued,
            'peak': peak,
            'total': self._total_sent,
            'wait_p50_ms': _percentile(waits, 50),
            'wait_p95_ms': _percentile(waits, 95),
            'wait_max_ms': max_wait_s * 1000.0,
            'wait_samples': len(waits),
            'wait_seen': wait_seen,
            'svc_p50_ms': _percentile(svcs, 50),
            'svc_p95_ms': _percentile(svcs, 95),
            'svc_max_ms': max_svc_s * 1000.0,
            'svc_samples': len(svcs),
            'svc_seen': svc_seen,
            'capacity_per_s': capacity_per_s,
            'expected_wait_ms': expected_wait_ms,
        }

    def peek_stats(self):
        """只读汇总快照（不清零、不动 _total_sent）：GUI 状态栏轮询用。

        返回 {'shards', 'queued', 'avg_ms', 'cum_sent'}：
        - queued/avg_ms 是本周期**到目前为止**的近似（显示用，不用于判据）；
        - cum_sent = _total_sent + 各分片本周期已执行数，GUI 用相邻两次的差算发送速率。
        """
        jobs = 0
        busy = 0.0
        for shard in self._shards:
            done, busy_s, _peak, _w, _ws, _mw, _s, _ss, _ms = shard.peek_stats()
            jobs += done
            busy += busy_s
        queued = sum(shard.pending() for shard in self._shards)
        avg_ms = (busy / jobs * 1000.0) if jobs else 0.0
        return {'shards': len(self._shards), 'queued': queued, 'avg_ms': avg_ms,
                'cum_sent': self._total_sent + jobs}

    def _log_topology(self):
        """
        启动时打印一次"这台机器是怎么配的"（B 项）。

        判读任何一轮复测之前先看这行：延时池分片、嗅探分片/worker、GIL 切换间隔。
        以前这些只散在文档里，且 **GIL 切换那一项文档声称 0.2 ms 已生效、实测一直是
        默认 5 ms**（死旋钮，2026-09-20 修，见 `virtual_net._env_float` 处的注释）——
        所以这里打的是**实测生效值** `SWITCH_INTERVAL_APPLIED_MS`，不是配置值。
        """
        try:
            import virtual_net as _vnet
            vnet = ('嗅探分片=%d workers=%d 嗅探队列=%d GIL切换=%.3fms 发送句柄复用=%s 发送句柄方式=%s '
                    '退化重开=%s 对象普查=%s CPU亲和=%s'
                    % (_vnet.SHARDS, _vnet.WORKERS, _vnet.QUEUE_SIZE,
                       _vnet.SWITCH_INTERVAL_APPLIED_MS,
                       '开' if SEND_SOCKET_REUSE else '关',
                       SEND_SOCKET_MODE + ((' x%d' % SEND_SOCKET_SHARDS)
                                           if SEND_SOCKET_MODE == 'sharded' else ''),
                       '开' if REOPEN_ON_DEGRADE else '关',
                       '开' if OBJ_CENSUS else '关',
                       ('0x%X' % CPU_AFFINITY_APPLIED) if CPU_AFFINITY_APPLIED else '不动'))
        except Exception as e:                            # noqa: BLE001
            vnet = '嗅探拓扑不可用(%s)' % type(e).__name__
        try:
            cpus = os.cpu_count() or 0
        except Exception:                                 # noqa: BLE001
            cpus = 0
        self._startup_info = ('延时响应池启动: 延时池分片=%d 本机核数=%s %s'
                    % (len(self._shards), cpus, vnet))

    def _stats_loop(self):
        """
        周期打印一行"延时响应统计"（默认 30 s，CM941SIM_DELAY_STATS_LOG=0 关闭）。

        现场判读（三档周期那次就是靠这几个数定性的）：
        - 平均服务耗时 ≈ 0.7~1.1 ms：正常（就是 scapy 构包 + sendp 的耗时）；
        - 平均服务耗时 3~5 ms 且队列常年 80~100：发送线程被抢 GIL 饿掉了，
          此时"设备侧总应答能力"会掉到 ~185 个/s，100 台锁步 ⇒ 单台周期 ~540 ms；
        - 队列为 0 而速率上不去：瓶颈不在发送侧，去查嗅探/worker 或网关。

        2026-09-20 增补（session26 两轮 100 台复测的教训：**它慢的时候自己不知道**）：

        - **等待 p50/p95/max**（A）：任务真正开始 - 应发时刻 = 排队等待，不含人为
          `response_delay`。session26 里池内"平均服务"只有 24 ms、线上往返却是
          351 ms，差的就是这一段（算术：队列 87 ÷ 分片 6 × 27 ms ≈ 390 ms）。
          只有这一项能当场把"设备侧排队"和"网关慢"分开。
        - **理论容量 / 预计等待 + 饱和 WARNING**（B）：容量 = 分片 ÷ 平均服务。
          发送率贴着容量、或队列积压持续超过阈值 ⇒ 池已饱和 ⇒ **这一轮的响应率、
          零请求台数、吞吐都不可比**，必须当场说出来（否则会当成固件回归）。
        - **性能基线**（D）：用启动后前 `DELAY_BASELINE_WINDOW_S` 秒的服务时间中位数
          作基线，之后超过 `DELAY_DEGRADE_FACTOR` 倍打一次 WARN，并说明"本轮数据
          与基线轮不可比"。session26 那轮就是 100 台 + 抓包 + eclipse + 分析脚本同机，
          把池内服务从 4.4 ms 推到 24~28 ms —— 复测人员当场就该看到这个 WARN。
        """
        started = time.monotonic()
        last = started
        baseline_samples = []
        baseline_ms = None
        degrade_warned = False
        last_saturation_warn = 0.0
        _prev_proc_cpu = None            # v1.0.32：上一窗口的进程累计 CPU（算窗口增量）
        last_reopen_at = 0.0             # v1.0.34：上次"退化自愈重开句柄"的时刻
        reopen_times = 0                 # v1.0.34：本轮已重开次数（上限 REOPEN_MAX_TIMES）
        self._log_topology()
        start_gil_probe()
        while True:
            time.sleep(self._log_interval)
            try:
                s = self.stats()
            except Exception as e:                       # noqa: BLE001
                logger.error(f"延时响应统计失败: {type(e).__name__}: {e}")
                continue
            now = time.monotonic()
            period_s = max(1e-6, now - last)
            last = now
            elapsed = now - started
            if not s['jobs']:
                continue
            rate = s['jobs'] / period_s
            vit = process_vitals()
            sendp_samples, sendp_seen, sendp_max = take_sendp_stats()
            sendcpu_total_ns, sendcpu_seen, sendcpu_max = take_send_cpu_stats()
            gil_samples, gil_seen, gil_max = take_gil_stats()
            build_samples, write_samples, build_max_ns, write_max_ns, write_stalls = \
                take_send_split_stats()
            sst = get_send_stats()
            # ---- v1.0.32：发送侧 CPU/等待走**窗口累计**口径（不再用每包分位，见 take_send_cpu_stats）
            #   发送墙钟合计 = Σ 每包 sendp 墙钟（同一批样本，容量已提到 65536 ⇒ 整窗不漏）
            #   发送等待合计 = 墙钟合计 − CPU 合计   ⇒ **"在等"还是"在算"当场可判**
            #   服务合计   = 池内所有任务的服务秒数之和（stats() 的 busy_s）
            #   CPU占服务   = 发送CPU合计 ÷ 服务合计     （≈0 ⇒ 服务时间几乎全是等待）
            #   进程CPU     = 本窗口进程 CPU 增量（GetProcessTimes 差值），可与 服务合计 对照：
            #                 进程CPU ≪ 服务合计 ⇒ 池线程在等；≈ ⇒ 真在算
            _cpu_ok = _thread_time_ns is not None
            send_wall_total_s = (sum(sendp_samples) / 1e9) if sendp_samples else 0.0
            send_cpu_total_s = (sendcpu_total_ns / 1e9) if _cpu_ok else -1.0
            send_wait_total_s = (send_wall_total_s - send_cpu_total_s) if _cpu_ok else -1.0
            svc_total_s = s['busy_s']
            _proc_now = process_cpu_seconds()
            proc_cpu_s = -1.0
            if _proc_now is not None:
                if _prev_proc_cpu is not None:
                    proc_cpu_s = max(0.0, _proc_now - _prev_proc_cpu)
                _prev_proc_cpu = _proc_now
            cpu_share = (100.0 * send_cpu_total_s / svc_total_s) if (_cpu_ok and svc_total_s > 0) else -1.0
            # 原字段顺序保持不变（analysis/_simstats.py、_simcap.py 按这个顺序解析），
            # 新字段一律追加在行尾。
            self._latest_stats = ('延时响应统计: 分片=%d 周期内发送=%d 平均服务=%.2fms 队列=%d 峰值=%d 累计=%d '
                        '发送率=%.0f/s 等待p50=%.1fms 等待p95=%.1fms 等待max=%.1fms '
                        '理论容量=%.0f/s 预计等待=%.0fms '
                        '服务p50=%.1fms 服务p95=%.1fms 服务max=%.1fms '
                        '发送p50=%.1fms 发送p95=%.1fms 发送max=%.1fms 发送数=%d '
                        '线程=%d 句柄=%d 内存=%.0fMB '
                        '发送墙钟合计=%.2fs 发送CPU合计=%.2fs 发送等待合计=%.2fs 服务合计=%.2fs '
                        '进程CPU=%.2fs CPU占服务=%.0f%% '
                        'GIL交接p50=%.1fms GIL交接p95=%.1fms GIL交接max=%.1fms '
                        '发包失败=%d 连续失败=%d 重建句柄=%d 窗口=%.1fs '
                        '发送句柄数=%d 对象scapy=%d 对象连接=%d 对象定时器=%d 对象socket=%d '
                        '组包合计=%.2fs 写口合计=%.2fs '
                        '写口max=%.1fms 写口>20ms=%d 写口>50ms=%d 写口>100ms=%d'
                        % (s['shards'], s['jobs'], s['avg_ms'], s['queued'], s['peak'], s['total'],
                           rate, s['wait_p50_ms'], s['wait_p95_ms'], s['wait_max_ms'],
                           s['capacity_per_s'], s['expected_wait_ms'],
                           s['svc_p50_ms'], s['svc_p95_ms'], s['svc_max_ms'],
                           _percentile(sendp_samples, 50), _percentile(sendp_samples, 95),
                           sendp_max / 1e6, sendp_seen,
                           vit['threads'] or -1, vit['handles'] if vit['handles'] is not None else -1,
                           vit['ws_mb'] or -1.0,
                           send_wall_total_s, send_cpu_total_s, send_wait_total_s, svc_total_s,
                           proc_cpu_s, cpu_share,
                           _percentile(gil_samples, 50), _percentile(gil_samples, 95),
                           gil_max / 1e6,
                           sst.get('failed', -1), sst.get('consecutive_fail', -1),
                           sst.get('reset_attempts', -1), period_s,
                           len(_send_sockets) + _send_socket_made + _send_socket_shard_made,
                           vit.get('obj_scapy') if vit.get('obj_scapy') is not None else -1,
                           vit.get('obj_conn') if vit.get('obj_conn') is not None else -1,
                           vit.get('obj_timer') if vit.get('obj_timer') is not None else -1,
                           vit.get('obj_socket') if vit.get('obj_socket') is not None else -1,
                           (sum(build_samples) / 1e9) if SEND_SOCKET_REUSE else -1.0,
                           (sum(write_samples) / 1e9) if SEND_SOCKET_REUSE else -1.0,
                           (write_max_ns / 1e6) if SEND_SOCKET_REUSE else -1.0,
                           write_stalls[0] if SEND_SOCKET_REUSE else -1,
                           write_stalls[1] if SEND_SOCKET_REUSE else -1,
                           write_stalls[2] if SEND_SOCKET_REUSE else -1))

            # B：饱和告警（发送率贴容量，或每分片积压超阈值）
            saturated = bool(
                (s['capacity_per_s'] > 0 and rate >= 0.9 * s['capacity_per_s'])
                or (s['shards'] and s['queued'] / s['shards'] >= DELAY_QUEUE_WARN_PER_SHARD))
            if saturated and (now - last_saturation_warn) >= DELAY_SATURATION_WARN_INTERVAL_S:
                last_saturation_warn = now
                logger.warning(
                    '延时响应池接近饱和: 发送率=%.0f/s ≈ 理论容量=%.0f/s'
                    '(分片=%d ÷ 平均服务=%.2fms), 队列=%d(每分片 %.1f 个) ⇒ 预计排队等待≈%.0fms。'
                    '本轮的响应率/零请求台数/吞吐都不可比, 先排除主机负载'
                    '(关掉并行抓包/编译/分析)再复测。'
                    % (rate, s['capacity_per_s'], s['shards'], s['avg_ms'],
                       s['queued'], s['queued'] / s['shards'], s['expected_wait_ms']))

            # D：性能基线自检（前 60 s 建基线，之后 >3× 告警一次）
            if elapsed <= DELAY_BASELINE_WINDOW_S:
                if s['avg_ms'] > 0:
                    baseline_samples.append(s['avg_ms'])
                continue
            if baseline_ms is None:
                baseline_ms = _median(baseline_samples) or s['avg_ms']
                self._baseline_info = ('延时响应池性能基线: 前 %.0fs 服务时间中位=%.2fms'
                            '(之后超过 %.1f 倍会告警)'
                            % (DELAY_BASELINE_WINDOW_S, baseline_ms, DELAY_DEGRADE_FACTOR))
            if baseline_ms > 0 and s['avg_ms'] > DELAY_DEGRADE_FACTOR * baseline_ms:
                if not degrade_warned:
                    degrade_warned = True
                    logger.warning(
                        '延时响应池服务时间退化: 本周期 %.2fms = 基线 %.2fms 的 %.1f 倍'
                        '(阈值 %.1f 倍) ⇒ 主机负载变重(100 台 + 抓包 + 编译 + 分析同机),'
                        '本轮数据与基线轮不可比。'
                        % (s['avg_ms'], baseline_ms, s['avg_ms'] / baseline_ms,
                           DELAY_DEGRADE_FACTOR))
            elif degrade_warned and s['avg_ms'] < 1.5 * baseline_ms:
                degrade_warned = False                   # 恢复了，允许下次再报

            # E（v1.0.34）：退化自愈 —— 重开自持发送句柄（默认关，只在 CM941SIM_REOPEN_ON_DEGRADE=1 时）
            # 判据：**服务p50**（中位数，不受尾巴影响）超过基线 REOPEN_FACTOR 倍。
            # 重开后下一周期若回到基线附近 ⇒ 状态在"句柄/驱动实例"里；若无效 ⇒ 在适配器/驱动全局。
            if (REOPEN_ON_DEGRADE and baseline_ms > 0
                    and s['svc_p50_ms'] > REOPEN_FACTOR * baseline_ms
                    and (now - last_reopen_at) >= REOPEN_MIN_INTERVAL_S
                    and reopen_times < REOPEN_MAX_TIMES):
                last_reopen_at = now
                reopen_times += 1
                _closed = _reset_l2_socket_cache()
                logger.warning(
                    '退化自愈：重开自持发送句柄（第 %d/%d 次，%s）—— 本周期 服务p50=%.1fms(基线 %.1fms, %.1f 倍) '
                    '发送p50=%.1fms 发送率=%.0f/s。若下一周期回到基线附近 ⇒ 状态在句柄/驱动实例；'
                    '若无效 ⇒ 状态在适配器/驱动全局。'
                    % (reopen_times, REOPEN_MAX_TIMES,
                       '已关闭旧句柄' if _closed else '无自持句柄可关(非复用模式?)',
                       s['svc_p50_ms'], baseline_ms, s['svc_p50_ms'] / baseline_ms,
                       _percentile(sendp_samples, 50), rate))

def _default_delay_shards():
    """
    默认分片数：按核数 2~6。每台设备的延迟响应都被这一层串行化过，
    分片数直接决定全进程延迟响应容量的上限，所以核多就多分几片。
    """
    try:
        value = int(str(os.environ.get('CM941SIM_DELAY_SHARDS', '')).strip() or 0)
    except (TypeError, ValueError):
        value = 0
    if value > 0:
        return value
    try:
        cpus = os.cpu_count() or 4
    except Exception:                                    # noqa: BLE001
        cpus = 4
    return min(6, max(2, cpus // 3))

DELAY_SHARDS = _default_delay_shards()

def _delay_stats_interval():
    """延时响应统计日志间隔（秒，0=关闭；默认 30，与共享嗅探器统计同频）"""
    try:
        return max(0, int(str(os.environ.get('CM941SIM_DELAY_STATS_LOG', '')).strip() or 30))
    except (TypeError, ValueError):
        return 30

_delay_scheduler = _DelaySchedulerPool()

__all__ = [n for n in list(globals()) if not n.startswith('__')]
