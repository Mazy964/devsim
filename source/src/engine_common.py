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

STOPED = -1

READY = 0

RUNNING = 1

SEND_FAIL_SUMMARY_INTERVAL_S = 300.0

SEND_FAIL_RESET_THRESHOLD = 5

_send_stats = {
    'sent': 0,
    'failed': 0,
    'consecutive_fail': 0,
    'reset_attempts': 0,
    'last_error': None,
    'last_summary_at': 0.0,
}

_send_lock = threading.Lock()

SEND_SOCKET_REUSE = (str(os.environ.get('CM941SIM_SEND_SOCKET', '1')).strip() != '0')

SEND_SOCKET_MODE = str(os.environ.get('CM941SIM_SEND_SOCKET_MODE', 'shared')).strip().lower()

if SEND_SOCKET_MODE not in ('shared', 'sharded', 'per_thread', 'nolock'):
    SEND_SOCKET_MODE = 'shared'

try:
    SEND_SOCKET_SHARDS = max(1, int(str(os.environ.get('CM941SIM_SEND_SOCKET_SHARDS', '6')).strip() or 6))
except (TypeError, ValueError):
    SEND_SOCKET_SHARDS = 6

_send_sockets = {}

_send_socket_lock = threading.Lock()

_send_sockets_shard = [None] * SEND_SOCKET_SHARDS

_send_shard_locks = [threading.Lock() for _ in range(SEND_SOCKET_SHARDS)]

_send_socket_local = threading.local()      # per_thread 模式下各线程自己的句柄

_send_socket_made = 0                        # per_thread 模式下已打开过的句柄数（统计行展示用）

_send_socket_shard_made = 0                  # sharded 模式下已打开过的句柄数

OBJ_CENSUS = (str(os.environ.get('CM941SIM_OBJ_CENSUS', '')).strip() == '1')

REOPEN_ON_DEGRADE = (str(os.environ.get('CM941SIM_REOPEN_ON_DEGRADE', '')).strip() == '1')

REOPEN_FACTOR = 3.0

REOPEN_MIN_INTERVAL_S = 60.0

REOPEN_MAX_TIMES = 5

def _apply_cpu_affinity():
    raw = str(os.environ.get('CM941SIM_CPU_AFFINITY', '')).strip()
    if not raw:
        return None
    try:
        mask = int(raw, 0)
        avail = (1 << (os.cpu_count() or 1)) - 1
        if mask <= 0 or mask & ~avail:
            raise ValueError('掩码 0x%X 超出本机 LP 范围(0x%X)' % (mask, avail))
        # ⚠️ 必须显式声明原型 + use_last_error=True(2026-09-28 踩实):
        # 裸 windll.kernel32 会把伪句柄截断成 32 位导致 API 静默失败、err 恒 0。
        from ctypes import wintypes
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.SetProcessAffinityMask.argtypes = [wintypes.HANDLE, ctypes.c_size_t]
        k32.SetProcessAffinityMask.restype = wintypes.BOOL
        if not k32.SetProcessAffinityMask(wintypes.HANDLE(-1), mask):   # -1=本进程伪句柄
            raise OSError('SetProcessAffinityMask 被拒(err=%d)' % ctypes.get_last_error())
        logger.info('CPU亲和性已设置: 掩码=0x%X(CM941SIM_CPU_AFFINITY)' % mask)
        return mask
    except Exception as e:                                # noqa: BLE001
        logger.warning('CPU亲和性设置失败(忽略,按未设置运行): %r -> %s: %s'
                       % (raw, type(e).__name__, e))
        return None

CPU_AFFINITY_APPLIED = _apply_cpu_affinity()

CENSUS_PATTERNS = (
    ('scapy', ('L2pcapSocket', 'L2pcapListenSocket', 'SuperSocket')),
    ('conn', ('ScapyTCPConnection',)),
    ('timer', ('Timer',)),
    ('socket', ('socket', 'SSLSocket')),
)

STATIC_BIND = (str(os.environ.get('CM941SIM_STATIC_BIND', '1')).strip() != '0')

_static_bind_announced = False

SENDP_PROBE_CAP = 65536

_sendp_probe = collections.deque(maxlen=SENDP_PROBE_CAP)

_sendp_seen = 0

_sendp_max_ns = 0

_sendbuild_probe = collections.deque(maxlen=SENDP_PROBE_CAP)

_sendwrite_probe = collections.deque(maxlen=SENDP_PROBE_CAP)

SEND_STALL_MARKS_MS = (20.0, 50.0, 100.0)

_sendbuild_max_ns = 0

_sendwrite_max_ns = 0

_sendwrite_stall = [0, 0, 0]         # 与 SEND_STALL_MARKS_MS 对齐的"写口超阈值"窗口计数

_sendcpu_probe = collections.deque(maxlen=SENDP_PROBE_CAP)

_sendcpu_seen = 0

_sendcpu_max_ns = 0

_thread_time_ns = getattr(time, 'thread_time_ns', None)

GIL_PROBE_INTERVAL_S = 0.05

GIL_PROBE_CAP = 1024

_gil_probe = collections.deque(maxlen=GIL_PROBE_CAP)

_gil_seen = 0

_gil_max_ns = 0

_gil_probe_started = False

EXPORT_FIXED_NEED_BYTES = 2200      # 固定属性区最大字节偏移（41023+128 → 2172）留余量

DEFAULT_REGISTER_VALUE = 136        # 非 XML 设备的寄存器默认值（与设备内存初始化一致）

def _export_memory_size(address_maps=None):
    """
    导出需要覆盖的字节数：固定属性区 + 地址映射里最大的那个地址。

    线圈/离散输入在这套内存里是**1 字节 1 个**；保持/输入寄存器是 2 字节 1 个，
    因此寄存器按 (地址-40001)*2 折算成字节偏移（与 export_to_xml 的取数方式一致）。
    """
    need = EXPORT_FIXED_NEED_BYTES
    if isinstance(address_maps, dict):
        for mem_type, maps in address_maps.items():
            rmap = maps.get('reverse_map') if isinstance(maps, dict) else None
            if not isinstance(rmap, dict) or not rmap:
                continue
            try:
                top = max(int(k) for k in rmap.keys())
            except (TypeError, ValueError):
                continue
            if mem_type in ('holdreg', 'inputreg'):
                span = (top - 40001 + 1) * 2
            else:
                span = top
            need = max(need, span + 256)      # 尾巴留一个最长属性的余量
    return need

def build_export_memory(mem=None, address_maps=None):
    """
    构造 export_to_xml 用的内存视图（纯函数，不依赖 scapy，可离线测试）。

    - 服务端已有配置内存（`mem` 非空）时**直接用它**：那才是设备的真实配置值
      （运行中的设备有 `conn.mem`，没运行的设备只有这份 `self.mem`）；
    - 缺的类型按 `_export_memory_size()` 补临时内存，尺寸跟着地址映射走，
      不再是写死的 1024 字节。
    """
    size = _export_memory_size(address_maps)
    view = dict(mem) if isinstance(mem, dict) else {}
    for key in ('coils', 'disinput'):
        if not isinstance(view.get(key), (bytes, bytearray)):
            view[key] = bytearray(b'\x01') * size
    pair = struct.pack('>H', DEFAULT_REGISTER_VALUE)
    reg = bytearray(pair[0] if i % 2 == 0 else pair[1] for i in range(size))
    for key in ('holdreg', 'inputreg'):
        if not isinstance(view.get(key), (bytes, bytearray)):
            view[key] = bytearray(reg)
    return view

def get_send_stats():
    """获取发包统计（累计成功/失败/连续失败/自愈次数/最近一次错误）"""
    with _send_lock:
        return dict(_send_stats)

def _reset_l2_socket_cache(iface=None):
    """
    清掉 scapy 缓存的发送 socket，促使下次 sendp 重新打开网卡句柄。

    只处理 conf.L2socket（发送用），不动 conf.L2listen（嗅探用），避免影响正在抓包的线程。
    结构不认识/操作失败都只是跳过并返回 False，绝不抛异常。

    ⚠️ 2026-09-20 实测（scapy 2.7.0）：`conf.L2socket` **没有 `instances` 池**，而且
    `sendp(pkt, iface=…)` **每次调用都自己新开一个句柄、发完即关**（连续 5 次 = 5 次 __init__）
    ⇒ 在非复用模式下"清缓存让下次重开"本来就无事可做，本函数必然返回 False。
    真正能重建的只有复用模式（`SEND_SOCKET_REUSE=1`）下我们自持的那个句柄。
    """
    # v1.0.35：per_thread 模式下句柄挂在各线程 thread-local 上，跨线程 close 没有锁保护（可能崩），
    # 何况 session36 已实测"重开句柄无效"（服务p50 19.6→17.0→17.8ms）⇒ 该模式直接不重建。
    if SEND_SOCKET_MODE == 'per_thread':
        return False
    # 复用模式：把自持句柄关掉丢弃，下次发送会重新打开（这才是本机唯一有效的"重建"）
    if _send_sockets:
        with _send_socket_lock:
            for key in list(_send_sockets.keys()):
                try:
                    _send_sockets.pop(key).close()
                except Exception:
                    pass
        return True
    try:
        from scapy.config import conf
        socket_cls = getattr(conf, 'L2socket', None)
        instances = getattr(socket_cls, 'instances', None)
        if not isinstance(instances, dict):
            return False

        # scapy 的缓存可能是 {cls: {args: sock}} 或 {(cls, args): sock}，两种都兼容
        removed = 0
        for key in list(instances.keys()):
            entry = instances.get(key)
            if isinstance(entry, dict):
                for sub_key in list(entry.keys()):
                    sock = entry.pop(sub_key)
                    try:
                        sock.close()
                    except Exception:
                        pass
                    removed += 1
            elif entry is not None:
                instances.pop(key, None)
                try:
                    entry.close()
                except Exception:
                    pass
                removed += 1
        return removed > 0
    except Exception:
        return False

def tcp_payload_bytes(packet):
    """
    取 TCP 段的**真实负载**字节（忽略以太网最短帧补齐出来的 `Padding`）。

    为什么必须有这个函数（2026-09-16 抓包定位，见 `capture2_分析报告.md` §5）：

    - 对端（CM941 网关用 lwIP）的**纯 ACK 帧只有 54 字节**，网卡按以太网最短帧补到 60 字节；
    - scapy 解析这种帧时会把尾部 6 字节当成一个独立的 `Padding` 层，
      于是 `bytes(packet[TCP].payload)` 会返回 **6 字节"幻影数据"**；
    - 原来的 `handle_data()` 直接用它，把每个纯 ACK 都当成 6 字节数据，
      `expected_seq` 一路 +6；等真正的 12 字节 Modbus 请求（66 字节帧、无填充）到达时
      `seq < expected`，被判成"重传/乱序"丢弃 → **设备只回 ACK、永不响应**；
    - 同时设备回的 `ack = snd_nxt + 6` 确认了网关没发过的字节，lwIP 回空 ACK 挑战，
      形成 42% 帧都是纯 ACK 的"ACK 风暴"。

    取值规则：以 IP 总长为准反推 TCP 负载长度（最可靠，不依赖 scapy 的分层猜测），
    取不到 IP 层时退化为"剔除 Padding 层"。
    """
    tcp = packet[TCP]
    data = bytes(tcp.payload) if tcp.payload else b''
    if not data:
        return b''
    if IP in packet:
        try:
            true_len = int(packet[IP].len) - packet[IP].ihl * 4 - tcp.dataofs * 4
        except (AttributeError, TypeError, ValueError):
            true_len = None
        if true_len is not None:
            return data[:true_len] if true_len > 0 else b''
    # 取不到 IP 层时退化为"剔除 Padding 层"。注意：scapy.all 的 * 导入不含 Padding，
    # 所以按层名取（getlayer('Padding')），不要直接引用 Padding 这个名字。
    pad_layer = packet.getlayer('Padding') if hasattr(packet, 'getlayer') else None
    pad = bytes(pad_layer) if pad_layer is not None else b''
    if pad and data.endswith(pad):
        data = data[:-len(pad)]
    return data

class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [('cb', ctypes.c_ulong), ('PageFaultCount', ctypes.c_ulong),
                ('PeakWorkingSetSize', ctypes.c_size_t), ('WorkingSetSize', ctypes.c_size_t),
                ('QuotaPeakPagedPoolUsage', ctypes.c_size_t), ('QuotaPagedPoolUsage', ctypes.c_size_t),
                ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t), ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
                ('PagefileUsage', ctypes.c_size_t), ('PeakPagefileUsage', ctypes.c_size_t)]

class _FILETIME(ctypes.Structure):
    _fields_ = [('dwLowDateTime', ctypes.c_ulong), ('dwHighDateTime', ctypes.c_ulong)]

def process_cpu_seconds():
    """
    进程累计 CPU 秒（用户 + 内核，取自 `GetProcessTimes`）；取不到返回 None。

    v1.0.32 加。**窗口差值**口径：单点的 `GetThreadTimes` 只有 15.625ms 粒度，
    但"30s 窗口的进程 CPU 增量"足够准，用来和 `服务合计`（池内服务秒数之和）对照 ——
    若 `进程CPU ≪ 服务合计`，说明池线程大部分时间在**等**而不是在**算**；
    反过来 `进程CPU ≈ 服务合计` 就是真的在干活。
    """
    try:
        k32 = ctypes.windll.kernel32
        # ⚠️ 与 process_vitals 同理：ctypes 默认按 c_int 处理，伪句柄 (HANDLE)-1 必须声明 c_void_p
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        k32.GetProcessTimes.argtypes = [ctypes.c_void_p,
                                        ctypes.POINTER(_FILETIME), ctypes.POINTER(_FILETIME),
                                        ctypes.POINTER(_FILETIME), ctypes.POINTER(_FILETIME)]
        k32.GetProcessTimes.restype = ctypes.c_int
        creation, exit_t, kern, user = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
        if not k32.GetProcessTimes(k32.GetCurrentProcess(), ctypes.byref(creation),
                                   ctypes.byref(exit_t), ctypes.byref(kern), ctypes.byref(user)):
            return None

        def _secs(ft):
            return ((ft.dwHighDateTime << 32) | ft.dwLowDateTime) / 1e7      # 100ns 单位

        return _secs(kern) + _secs(user)
    except Exception:                                    # noqa: BLE001
        return None

def object_census():
    """
    对象/句柄**归属**普查（v1.0.33，只在 `CM941SIM_OBJ_CENSUS=1` 时调用）。

    解决什么问题：session34 里池在**启动后 ~3.2 分钟**二次退化，且跳变是一次性的 ——
    一个 30s 窗口内 `句柄 1006→1487`、`内存 152→192MB`，而日志里没有任何设备/DHCP/连接事件。
    进程总句柄数只能说明"涨了"，要定位"是哪一类对象在涨"，就得按类型数对象。

    ⚠️ 代价：`gc.get_objects()` 会遍历全堆并**长时间持有 GIL**（几十万对象 ≈ 百毫秒级），
    足以污染等待分位、甚至让网关超时。所以**默认关闭**，只在专门诊断轮打开。

    :return: dict(scapy=…, conn=…, timer=…, socket=…)；失败返回空 dict（绝不影响主流程）
    """
    try:
        import gc as _gc
        by_name = {}
        for obj in _gc.get_objects():
            try:
                name = type(obj).__name__
            except Exception:                            # noqa: BLE001
                continue
            by_name[name] = by_name.get(name, 0) + 1
        return {label: sum(cnt for nm, cnt in by_name.items()
                           if any(pat in nm for pat in pats))
                for label, pats in CENSUS_PATTERNS}
    except Exception:                                    # noqa: BLE001
        return {}

def take_sendp_stats():
    """
    取走并清零 sendp 耗时探针。

    :return: (样本列表 ns, 样本分母, 最大 ns)；注意样本是 deque，调方需 list() 后再排序
    """
    global _sendp_seen, _sendp_max_ns
    samples = list(_sendp_probe)
    seen, mx = _sendp_seen, _sendp_max_ns
    _sendp_probe.clear()
    _sendp_seen = 0
    _sendp_max_ns = 0
    return samples, seen, mx

def take_send_cpu_stats():
    """
    取走并清零"sendp 内 CPU"，返回**窗口累计值**（v1.0.32）。

    ⚠️ **为什么不用"每包 CPU 分位"**（v1.0.31 的做法已废弃）：`time.thread_time_ns()` 底层是
    `GetThreadTimes`，其记账粒度 = Windows 时钟节拍 **15.625ms**，所以单次发送的 CPU 只能是
    0 或 15.6ms 的整数倍 —— 2026-09-20 session33 实测：`发送CPU p50` 恒 **0.0ms**、
    `p95` 恒 **15.6ms**，**根本分辨不了亚节拍开销**（会把真实工作读成"零 CPU"）。
    而**窗口累计是准的**：内核按节拍把 CPU 记到线程上，多包求和即把量化误差抹平
    （最多差一个"尚未结算"的节拍，30s 窗口下可忽略）。

    :return: (CPU 合计 ns, 样本数, 最大单包 ns)；解释器无 `thread_time_ns` 时合计返回 None
    """
    global _sendcpu_seen, _sendcpu_max_ns
    samples = list(_sendcpu_probe)
    total = sum(samples) if _thread_time_ns else None
    seen, mx = _sendcpu_seen, _sendcpu_max_ns
    _sendcpu_probe.clear()
    _sendcpu_seen = 0
    _sendcpu_max_ns = 0
    return total, seen, mx

def take_send_split_stats():
    """
    取走并清零"组包 / 写口"两段探针（v1.0.34，仅复用模式有样本）。

    :return: (组包样本 ns 列表, 写口样本 ns 列表, 组包 max ns, 写口 max ns,
              写口超阈值计数 list（与 SEND_STALL_MARKS_MS 对齐，v1.0.38）)；
             非复用模式样本恒为空、max/计数恒 0
    """
    global _sendbuild_max_ns, _sendwrite_max_ns
    b = list(_sendbuild_probe)
    w = list(_sendwrite_probe)
    b_max, w_max = _sendbuild_max_ns, _sendwrite_max_ns
    stalls = list(_sendwrite_stall)
    _sendbuild_probe.clear()
    _sendwrite_probe.clear()
    _sendbuild_max_ns = 0
    _sendwrite_max_ns = 0
    _sendwrite_stall[0] = _sendwrite_stall[1] = _sendwrite_stall[2] = 0
    return b, w, b_max, w_max, stalls

def take_gil_stats():
    """
    取走并清零 GIL 交接延迟探针（v1.0.31）。

    :return: (样本列表 ns, 样本分母, 最大 ns)
    """
    global _gil_seen, _gil_max_ns
    samples = list(_gil_probe)
    seen, mx = _gil_seen, _gil_max_ns
    _gil_probe.clear()
    _gil_seen = 0
    _gil_max_ns = 0
    return samples, seen, mx

def _gil_probe_loop():
    """低频采样"重新获取 GIL 的延迟"（见 GIL_PROBE_* 注释）；异常一律静默退出，不影响主流程"""
    global _gil_seen, _gil_max_ns
    while True:
        try:
            _t = time.perf_counter()
            time.sleep(0)                      # 释放 GIL 后立刻重新获取
            _d = int((time.perf_counter() - _t) * 1e9)
        except Exception:                      # noqa: BLE001
            return
        if _d > _gil_max_ns:
            _gil_max_ns = _d
        _gil_probe.append(_d)
        _gil_seen += 1
        time.sleep(GIL_PROBE_INTERVAL_S)

def start_gil_probe():
    """启动 GIL 交接探针线程（幂等；由 _stats_loop 调用一次）"""
    global _gil_probe_started
    if _gil_probe_started:
        return False
    _gil_probe_started = True
    t = threading.Thread(target=_gil_probe_loop, name='gil-probe', daemon=True)
    t.start()
    return True

def process_vitals():
    """
    进程体征：Python 线程数 / 进程句柄数 / 工作集 MB。

    用途（2026-09-20 加，见 §9.43）：延时池退化若**随时间漂移**（服务时间一路涨、吞吐一路掉、
    队列钉在高位），那是**累积型**原因（句柄/对象泄漏或堆碎片）；这三个数在退化期**涨没涨**
    就是第一道判据。任何一项取不到都返回 None，绝不影响主流程。
    """
    out = {'threads': None, 'handles': None, 'ws_mb': None}
    try:
        out['threads'] = threading.active_count()
    except Exception:                                    # noqa: BLE001
        pass
    try:
        k32 = ctypes.windll.kernel32
        # ⚠️ 必须显式声明：ctypes 默认按 c_int 处理返回值/参数，GetCurrentProcess() 的伪句柄
        # 是 (HANDLE)-1，不声明 restype=c_void_p 就会传错，两个数都取不到（实测踩过）。
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        k32.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        k32.GetProcessHandleCount.restype = ctypes.c_int
        cnt = ctypes.c_ulong(0)
        if k32.GetProcessHandleCount(k32.GetCurrentProcess(), ctypes.byref(cnt)):
            out['handles'] = int(cnt.value)
    except Exception:                                    # noqa: BLE001
        pass
    try:
        pmc = _PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        fn = getattr(ctypes.windll.psapi, 'GetProcessMemoryInfo', None) \
            or getattr(k32, 'K32GetProcessMemoryInfo', None)
        if fn is not None:
            fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESS_MEMORY_COUNTERS), ctypes.c_ulong]
            fn.restype = ctypes.c_int
            if fn(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb) and pmc.WorkingSetSize:
                out['ws_mb'] = float(pmc.WorkingSetSize) / 1048576.0
    except Exception:                                    # noqa: BLE001
        pass
    # v1.0.33：句柄/对象归属普查（默认关闭；打开它只为找"~3.2 分钟那次 +481 句柄"的来源）
    if OBJ_CENSUS:
        census = object_census()
        for _label in ('scapy', 'conn', 'timer', 'socket'):
            out['obj_' + _label] = census.get(_label)
    return out

def _percentile(values_ns, pct):
    """样本分位（输入 ns，返回 ms）；空样本返回 0.0"""
    if not values_ns:
        return 0.0
    ordered = sorted(values_ns)
    index = int(round((pct / 100.0) * (len(ordered) - 1)))
    index = max(0, min(index, len(ordered) - 1))
    return ordered[index] / 1e6

def _median(values):
    """中位数（空列表返回 0.0）"""
    if not values:
        return 0.0
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2.0

def _get_send_socket(iface):
    """
    取（并缓存）该网卡的**发送**句柄；只在 `SEND_SOCKET_REUSE` 打开时使用。

    为什么可以缓存：scapy 2.7 的 `sendp(pkt, iface=…)` 每次调用都自己新开一个 L2pcapSocket，
    用完即关（探针实测：5 次 sendp = 5 次 __init__）。驱动侧的句柄开关是串行的，退化期
    6 个分片线程很可能就排在这上面。打开旋钮后我们自持一个句柄、只做 `send()`，
    把"开关句柄"从热路径上摘掉。失败按普通发包失败处理（由 safe_sendp 计数/告警）。

    **v1.0.35**：默认改为 `SEND_SOCKET_MODE='per_thread'` —— **每个发送线程各自持有一个句柄**。
    原因（session36 实测）：退化期约 0.3% 的 `pcap_sendpacket` 会卡 100~230ms，而 v1.0.33/34 的
    "6 个分片共用 1 个句柄 + 一把锁"会**一慢全慢**：单包 发送墙钟 17.5ms 里只有 组包 0.96ms + 写口 1.02ms，
    其余约 15ms 全在等锁（队头阻塞）。每线程一个句柄后，偶发慢写只拖慢它自己那一片。
    `SEND_SOCKET_MODE='shared'` = 回到 v1.0.33/34 的共用+加锁（复现旧行为）；
    `'nolock'` = 共用但不加锁（诊断用，看驱动内部串行的真实代价）。
    """
    key = str(iface)
    if SEND_SOCKET_MODE == 'per_thread':
        sock = getattr(_send_socket_local, key, None)
        if sock is None:
            from scapy.config import conf
            sock = conf.L2socket(iface=iface)
            setattr(_send_socket_local, key, sock)
            global _send_socket_made
            _send_socket_made += 1
        return sock
    if SEND_SOCKET_MODE == 'sharded':
        # 按线程 id 取模落到某个分片：同一线程恒定同一句柄（不必加锁保护映射表）
        idx = threading.get_ident() % SEND_SOCKET_SHARDS
        sock = _send_sockets_shard[idx]
        if sock is None:
            from scapy.config import conf
            sock = conf.L2socket(iface=iface)
            _send_sockets_shard[idx] = sock
            global _send_socket_shard_made
            _send_socket_shard_made += 1
        return sock
    sock = _send_sockets.get(key)
    if sock is None:
        from scapy.config import conf
        sock = conf.L2socket(iface=iface)
        _send_sockets[key] = sock
    return sock

def _send_and_probe(sock, packet):
    """真正写出去 + 记"组包/写口"两段耗时（v1.0.34 起；只有复用模式才有样本）"""
    global _sendbuild_max_ns, _sendwrite_max_ns
    _b0 = time.perf_counter()
    raw = bytes(packet)
    _b1 = time.perf_counter()
    sock.send(raw)
    _w1 = time.perf_counter()
    _b_ns = int((_b1 - _b0) * 1e9)
    _w_ns = int((_w1 - _b1) * 1e9)
    _sendbuild_probe.append(_b_ns)
    _sendwrite_probe.append(_w_ns)
    # v1.0.38：写口腿的单包尖峰指纹（见 SEND_STALL_MARKS_MS 处的说明）
    if _b_ns > _sendbuild_max_ns:
        _sendbuild_max_ns = _b_ns
    if _w_ns > _sendwrite_max_ns:
        _sendwrite_max_ns = _w_ns
    for _i, _m in enumerate(SEND_STALL_MARKS_MS):
        if _w_ns > _m * 1e6:
            _sendwrite_stall[_i] += 1

def _raw_send(packet, iface=None, verbose=False):
    """
    **唯一的发送出口**（v1.0.33 抽出来）：两种模式都在这里，便于统一失败处理与测试打桩。

    默认（`SEND_SOCKET_REUSE=True`，v1.0.33 起）复用自持句柄 —— scapy 2.7 的 `sendp`
    每次调用都会新开一个 `L2pcapSocket`、发完即关（驱动侧串行，session34 实测把
    服务时间从 2.8ms 顶到 20ms、吞吐 492→280/s）。`SEND_SOCKET_REUSE=False` 才走 `sendp`，
    那是**故意复现旧病态**的对照路径。
    """
    if SEND_SOCKET_REUSE:
        if SEND_SOCKET_MODE in ('shared', 'sharded'):
            # shared：1 句柄 + 1 锁；sharded：N 句柄 + N 锁（按线程 id 落到同一分片）
            if SEND_SOCKET_MODE == 'sharded':
                _sh = threading.get_ident() % SEND_SOCKET_SHARDS
                with _send_shard_locks[_sh]:
                    _send_and_probe(_get_send_socket(iface), packet)
            else:
                with _send_socket_lock:
                    _send_and_probe(_get_send_socket(iface), packet)
        elif SEND_SOCKET_MODE == 'nolock':
            # 诊断：共用 1 个句柄但不加锁 ⇒ 观察驱动内部串行的真实代价
            _send_and_probe(_get_send_socket(iface), packet)
        else:
            # per_thread（v1.0.35 实测为回归，保留只为复现）：本线程自己的句柄，无锁
            _send_and_probe(_get_send_socket(iface), packet)
    else:
        sendp(packet, iface=iface, verbose=verbose)      # 注意：这里不能再调 safe_sendp

def safe_sendp(packet, iface=None, verbose=False):
    """
    带统计与自愈的 sendp。

    :return: True=发送成功，False=失败（已计数并按策略记录日志）
    """
    global _send_stats, _sendp_seen, _sendp_max_ns, _sendcpu_seen, _sendcpu_max_ns
    _t0 = time.perf_counter()
    _c0 = _thread_time_ns() if _thread_time_ns else 0
    try:
        _raw_send(packet, iface=iface, verbose=verbose)
    except Exception as e:
        with _send_lock:
            _send_stats['failed'] += 1
            _send_stats['consecutive_fail'] += 1
            _send_stats['last_error'] = f"{type(e).__name__}: {e}"
            consecutive = _send_stats['consecutive_fail']
            need_summary = False
            if consecutive == 1:
                need_summary = True
            elif time.time() - _send_stats['last_summary_at'] >= SEND_FAIL_SUMMARY_INTERVAL_S:
                need_summary = True
            if need_summary:
                _send_stats['last_summary_at'] = time.time()
        if need_summary:
            logger.error(f"发包失败（累计{_send_stats['failed']}次，连续{consecutive}次）: {e}")
        if consecutive and consecutive % SEND_FAIL_RESET_THRESHOLD == 0:
            logger.warning(f"发包连续失败 {consecutive} 次，尝试重建网卡发送句柄…")
            if _reset_l2_socket_cache(iface):
                with _send_lock:
                    _send_stats['reset_attempts'] += 1
                logger.warning("已清除scapy发送socket缓存，下次发包会重新打开网卡句柄")
            else:
                logger.warning("未能重建网卡句柄（scapy缓存结构不识别），"
                               "建议检查Npcap是否正常或重启程序")
        return False

    # 记一次 sendp 实耗时（成功路径才记：失败路径的耗时没有可比性）
    try:
        _d = int((time.perf_counter() - _t0) * 1e9)
        if _d > _sendp_max_ns:
            _sendp_max_ns = _d
        _sendp_seen += 1
        _sendp_probe.append(_d)
        # v1.0.31/v1.0.32：同一次调用再记**本线程 CPU 时间** —— 只用于窗口求和，
        # **不要**拿单包值判读（GetThreadTimes 粒度 15.625ms，单包只能得到 0 或 15.6ms）。
        if _thread_time_ns:
            _dc = _thread_time_ns() - _c0
            if _dc < 0:                                  # 理论不会为负（时钟源不同），保险起见钳 0
                _dc = 0
            if _dc > _sendcpu_max_ns:
                _sendcpu_max_ns = _dc
            _sendcpu_seen += 1
            _sendcpu_probe.append(_dc)
    except Exception:                                    # noqa: BLE001
        pass

    with _send_lock:
        _send_stats['sent'] += 1
        recovered = _send_stats['consecutive_fail']
        _send_stats['consecutive_fail'] = 0
    if recovered:
        logger.info(f"发包已恢复正常（此前连续失败 {recovered} 次）")
    return True

def safe_join(thread, timeout=2.0, name='线程'):
    """
    安全 join 线程。

    背景：设备停止时会 join 工作线程，而线程对象是"先创建、后 start"，
    存在"已创建但还没 start"的竞态窗口，此时 join 会抛
    RuntimeError: cannot join thread before it is started
    （现场日志里累计出现过 1159 次，且会导致嗅探器重启失败、设备失联）。

    :param thread: threading.Thread 对象或 None
    :param timeout: 等待秒数
    :param name: 用于日志的线程名
    """
    if thread is None:
        return
    if thread.ident is None:
        # 从未 start（或 start 失败）：此时 join 非法，直接跳过
        return
    try:
        thread.join(timeout=timeout)
    except RuntimeError as e:
        logger.warning(f"等待{name}结束失败，已跳过: {e}")

def list_network_interfaces():
    """通过系统命令获取网络接口名称（不获取IP）"""
    import platform
    from core import syscmd
    import re

    system = platform.system()
    interfaces = []

    # 首先尝试从ipconfig获取可读的适配器名称（Windows）
    if system == "Windows":
        try:
            result = syscmd.run(['ipconfig', '/all'], capture_output=True, text=True, encoding='gbk', errors='ignore')
            output = result.stdout

            # 改进的正则表达式：匹配"以太网适配器"或"无线适配器"后面跟着名称，直到冒号
            # 例如："以太网适配器 SNetB+INetB:"
            adapter_pattern = re.compile(r'(以太网适配器|无线适配器|Ethernet adapter|Wireless adapter)\s+([^\r\n:]+)', re.IGNORECASE)
            adapter_matches = adapter_pattern.findall(output)

            friendly_names = []
            for adapter_type, name in adapter_matches:
                # 清理名称
                name = name.strip()
                name = name.strip('"\'')

                if name:  # 确保名称不为空
                    friendly_names.append(name)

            if friendly_names:
                interfaces = friendly_names
                return interfaces

        except Exception as e:
            pass

    # 如果Windows的ipconfig失败或非Windows系统，使用scapy
    try:
        scapy_interfaces = get_if_list()
        if scapy_interfaces:
            return scapy_interfaces

    except Exception as e:
        pass

    # 如果都失败了，返回空列表
    return []

__all__ = [n for n in list(globals()) if not n.startswith('__')]
