# -*- coding: utf-8 -*-
"""
虚拟网络共享嗅探器（DHCP 虚拟设备用）

## 为什么需要它

原来 `CDHCPModbusServer` **每台设备各起两个嗅探线程**：
一个 `sniff(filter="arp")` 做 ARP 应答，一个 `sniff(filter="tcp and dst port 502")`
做 Modbus TCP 拦截。这带来两个随设备数线性恶化的代价：

1. **Npcap 句柄 / 线程数 = 2 × 设备数**。1024 台设备就是 2048 个抓包句柄，
   Windows 与 Npcap 都撑不住；
2. **每个包被 N 个回调各检查一遍**（O(N)）。虚拟 IP 没绑到网卡，BPF 里不能用
   `dst host`，所以每台设备的回调都必须先收下整包、再判断 `packet[IP].dst` 是不是自己 ——
   1024 台设备时，一个 Modbus 请求要被 1024 个 Python 回调各解析一次。

实测（30 台，隔离网）：读延迟中位 88ms，且随设备数上升；线程 153 个。

## 现在怎么做（v1.0.19 起：分片 + 卸载 + 内核缓冲）

所有设备共用少量嗅探器，**注册表 + O(1) 分发**，并且针对"网关突发轮询"做了三件事
（依据 `capture3_分析报告.md` §2/§4：单线程串行解析在 300+ 帧/秒的突发下排队，
表现为"ACK 要 1 秒才发出""20% 连接没有 SYN-ACK"）：

1. **分片（sharding）**：每个 (接口, 端口) 不再只有 1 个嗅探器，而是按设备 IP
   散列到 `CM941SIM_VNET_SHARDS`（默认 8）个分片，每个分片的 BPF 只匹配自己那批
   设备（`tcp and dst port 502 and (dst host A or dst host B …)`）。
   于是解析工作真正并行到多个线程，而不是所有包挤在 1 个线程里。
   ⚠️ 虚拟 IP 现在**能**进 BPF 了 —— 因为分片是按具体 IP 建过滤器的
   （每台设备的回调 O(N) 检查是历史问题，与 BPF 无关）。
2. **卸载（worker pool）**：嗅探线程的 `prn` 只做"按目的 IP 找队列、入队"，
   真正的 `handle_tcp_packet`（含 scapy 发包）由 `CM941SIM_VNET_WORKERS`（默认 4）
   个工作线程处理；同一台设备的包固定进同一个队列 → **仍然严格保序**。
   这样回包慢也不会把抓包线程堵住（原来 `sendp` 就在抓包线程里跑）。
3. **内核缓冲**：`capture3` 报告建议的 `sniff(buffer_size=…)` 在**本机这套 scapy 上做不到** ——
   scapy 2.7 的 libpcap/Npcap 后端只暴露 `pcap_set_snaplen/promisc/timeout/rfmon`，
   没有 `pcap_setbuff`，传 `buffer_size=` 会直接 `TypeError`（实测）。
   所以突发丢包只能靠"分片 + 卸载 + 有界队列"这条路解决；真要调 Npcap 内核缓冲，
   得在 Npcap 侧或改用自建 pcap 句柄，不在本轮范围内。
4. **SYN 优先**（capture4 报告 §4 建议 2）：SYN 不进处理队列，直接在嗅探线程里应答。
   网关的连接等待窗口只有 200 ms，SYN-ACK 迟到就被 RST；SYN 量少，不排队不影响吞吐。
5. **嗅探超时不能太短**：每次 `sniff()` 返回都会**关闭并重开** Npcap 句柄，
   句柄缓冲里还没读走的包会一起丢。原来固定 `timeout=1` = 每个分片每秒开一次口子
   （8 分片 ≈ 8 次/秒），正好能解释 capture4 里"22 个请求连 ACK 都没有 / 5 次握手无 SYN-ACK"
   这类零星丢失。现在默认 `timeout=10`（`CM941SIM_VNET_SNIFF_TIMEOUT`），窗口数量降到 1/10。
6. **周期统计进日志**：每 30 秒把 `tcp_seen / 命中 / 入队 / 同步兜底 / SYN 优先 / 处理`
   与分片、worker、队列积压写一行 INFO，现场就能判断有没有丢（capture4 报告 §4 建议 1、4）。

ARP 仍然每接口 1 个嗅探器（流量小），按 `pdst` 查表分发。

环境变量（都在 `virtual_net` 导入时读取；分片/线程默认按 CPU 核数自动定档）：
    CM941SIM_VNET_SHARDS    默认 min(16,max(4,核数))   TCP 嗅探器分片数（1 = 退回单嗅探器）
    CM941SIM_VNET_WORKERS   默认 min(8,max(2,核数/2))  处理工作线程数（0 = 嗅探线程内同步处理）
    CM941SIM_VNET_QUEUE     默认 4000    每个工作队列的容量（满了退回同步处理，不丢包）
    CM941SIM_VNET_SNIFF_TIMEOUT 默认 10  单次 sniff 的时长（秒）——太短会频繁重开句柄丢包
    CM941SIM_VNET_SYN_PRIORITY  默认 1   1=SYN 在嗅探线程内直接应答（0=排进处理队列）
    CM941SIM_VNET_STATS_LOG     默认 30  周期性统计日志间隔（秒，0=关闭）
    CM941SIM_VNET_SWITCH_INTERVAL_MS 默认 0.2  GIL 切换间隔（毫秒，浮点，0=不改动；
                                       实测生效值见 SWITCH_INTERVAL_APPLIED_MS 与启动日志）

设备只负责 `register()` / `unregister()`，不再各自开嗅探器。
最后一个设备注销时对应嗅探器自动关闭，句柄与线程一并释放（保持"停止后不残留"）。

设备侧需要提供三个成员（鸭子类型，本模块不 import 设备类，避免循环依赖）：
    is_running          属性，bool
    _sniff_stop         threading.Event，IP 变化/停止时置位
    respond_arp(packet, mac)        应答 ARP 请求
    handle_tcp_packet(packet, mac)  处理 Modbus TCP 报文
"""
import os
import queue
import threading
import time
import zlib

from sim_logger import logger

try:                                    # scapy 在本模块只用于 sniff/sendp
    from scapy.all import sniff
except Exception:                       # 没有 scapy 时仍可 import（测试会打桩）
    sniff = None


def _env_int(name, default, minimum=0):
    """读环境变量里的整数（非法/为空时用默认值）"""
    try:
        value = int(str(os.environ.get(name, '')).strip() or default)
    except (TypeError, ValueError):
        return default
    return max(minimum, value)


def _env_float(name, default, minimum=0.0):
    """
    读环境变量里的浮点数（非法/为空时用默认值）。

    2026-09-20 新增：`_env_int` 不能读小数 —— `int('0.2')` 抛 ValueError → 回落默认值，
    若默认值本身是小数（0.2），`int(0.2)` 又等于 **0**。`CM941SIM_VNET_SWITCH_INTERVAL_MS`
    就是这么被读成 0 的（死旋钮，见下面 SWITCH_INTERVAL_MS 处的说明）。
    """
    try:
        value = float(str(os.environ.get(name, '')).strip() or default)
    except (TypeError, ValueError):
        return default
    return max(minimum, value)


def _cpu_count():
    try:
        return os.cpu_count() or 4
    except Exception:                       # noqa: BLE001
        return 4


# 默认按机器核数自动定档（capture4 报告 §4 建议：分片/线程数按核数上调）
_CPUS = _cpu_count()
SHARDS = _env_int('CM941SIM_VNET_SHARDS', min(16, max(4, _CPUS)), minimum=1)
WORKERS = _env_int('CM941SIM_VNET_WORKERS', min(8, max(2, _CPUS // 2)), minimum=0)
QUEUE_SIZE = _env_int('CM941SIM_VNET_QUEUE', 4000, minimum=1)
# 每次 sniff() 返回都会**关闭并重开** Npcap 句柄，句柄缓冲里还没读走的包会丢。
# 所以超时不能太短：原来固定 1 秒 = 每个分片每秒开一次口子（8 分片 × 60 次/分钟），
# 正好能解释 capture4 里"22 个请求连 ACK 都没有 / 5 次握手无 SYN-ACK"这类零星丢失。
# 10 秒把窗口数量降到 1/10；停止时线程最多多活这么久（daemon，join 只等 3 秒）。
SNIFF_TIMEOUT_S = _env_int('CM941SIM_VNET_SNIFF_TIMEOUT', 10, minimum=1)
JANITOR_INTERVAL_S = 0.25               # 分片过滤器重建的最小间隔（批量注册时合并成一次）
STATS_LOG_INTERVAL_S = _env_int('CM941SIM_VNET_STATS_LOG', 30, minimum=0)   # 0 = 不打周期统计
SYN_PRIORITY = _env_int('CM941SIM_VNET_SYN_PRIORITY', 1, minimum=0)         # 1=SYN 在嗅探线程内直接应答
# Python 默认 GIL 切换间隔 5 ms：分片+worker 一共 20+ 个线程抢一把 GIL 时，
# 一个包的处理可能要等好几个切换周期 → 实测握手 p50≈13 ms / p90≈38 ms。
# 压小切换间隔能明显收窄时延尾巴（代价是切换开销略增），默认 0.2 ms（= 200 µs）。
#
# ⚠️ 2026-09-20 修（**死旋钮**，已实测坐实）：这里原来用 `_env_int` 读，于是
#   ① 环境变量 `CM941SIM_VNET_SWITCH_INTERVAL_MS=0.2` → `int('0.2')` 抛 ValueError → 回落默认值；
#   ② 默认值 0.2 本身是 float → `int(0.2)` = **0** ⇒ `SWITCH_INTERVAL_MS` 恒为 0
#      ⇒ `_apply_switch_interval()` 第一行就 return，**从未调用过 setswitchinterval()**。
#   实测 `sys.getswitchinterval()` 一直是 0.005（= Python 默认 5 ms），
#   而 `source/docs/源码优化说明.md` §9.39 声称"默认 0.2 ms 已生效" ⇒ **文档与代码不符**。
#   现在改浮点读法，并把**实测生效值** `SWITCH_INTERVAL_APPLIED_MS` 打进启动日志
#   （"延时响应池启动: … GIL切换=…ms"），以后不会再出现"声称生效、实测没生效"。
#   ⚠️ 本项一旦真正生效会**改变收发包时序**（握手长尾/发送吞吐），必须单独复测对比。
SWITCH_INTERVAL_MS = _env_float('CM941SIM_VNET_SWITCH_INTERVAL_MS', 0.2, minimum=0.0)


def _apply_switch_interval():
    """
    应用 GIL 切换间隔（毫秒，0 = 不改动）。

    :return: (原值秒, 实测生效值秒)；未应用或失败返回 None
    """
    if not SWITCH_INTERVAL_MS:
        return None
    try:
        import sys as _sys
        previous = _sys.getswitchinterval()
        _sys.setswitchinterval(SWITCH_INTERVAL_MS / 1000.0)
        # 守卫：读回来跟设进去的比一次。就算将来某版本静默不生效，也不会再出现
        # "文档说生效、实测是默认值"这种只能靠抓包才能发现的死旋钮。
        return previous, _sys.getswitchinterval()
    except Exception:                              # noqa: BLE001
        return None


_switch_interval_result = _apply_switch_interval()
_previous_switch_interval = _switch_interval_result[0] if _switch_interval_result else None
# 实测生效的 GIL 切换间隔（毫秒）；0 = 没应用（旋钮为 0 或设置失败）。
# 启动日志会打这个数（CDHCPModbusServer._DelaySchedulerPool._log_topology）。
SWITCH_INTERVAL_APPLIED_MS = (_switch_interval_result[1] * 1000.0
                              if _switch_interval_result else 0.0)

# 备注（2026-09-16 实测，勿重复踩）：scapy 给捕获句柄硬编码 to_ms=100（Npcap 读超时），
# 曾尝试用子类把 conf.L2listen 的 to_ms 压到 1 ms——**结果 DHCP 拿不到租约（0/10）**，
# 因为 DHCP 客户端用的是同一个 L2listen；而且对照实验里 to_ms=100 与 1 ms 的
# TCP 握手时延中位都≈20 ms（那是 PC 自己 TCP 栈的粒度，不是模拟器造成的），故保持默认。


def _shard_index(key):
    """把设备 IP / 令牌稳定映射到 [0, SHARDS)；用 crc32 而不是 hash()（后者每进程随机）"""
    return zlib.crc32(str(key).encode('utf-8')) % SHARDS


class VirtualNetDispatcher:
    """
    一个网络接口上的虚拟设备共享嗅探器。

    线程安全：注册表由 `_lock` 保护；分发回调在各自的 sniff/worker 线程里执行，
    持锁时间只做一次字典查询，不持锁做收发。
    """

    def __init__(self, interface):
        self.interface = interface
        self._latest_stats = None
        self._lock = threading.RLock()

        # ip -> (mac, device)（ARP 分发）
        self._arp_table = {}
        # port -> {ip: (mac, device)}（TCP 分发，O(1)）
        self._tcp_index = {}
        # port -> {shard_id: {'ips': set(), 'thread': T, 'stop': E, 'filter': str, 'dirty': bool}}
        self._tcp_shards = {}

        self._arp_thread = None
        self._arp_stop = None

        # 过滤器重建器（批量注册时把 N 次重建合并成 1 次）
        self._janitor_thread = None
        self._janitor_stop = None

        # 处理线程池（按设备 IP 固定映射，保证同一设备严格保序）
        self._queues = []
        self._workers = []
        self._worker_stop = None

        # 只为诊断/测试用：证明分发是 O(1)（命中数 ≈ 设备数，而不是设备数²）
        self.counters = {'arp_seen': 0, 'arp_hit': 0, 'tcp_seen': 0, 'tcp_hit': 0,
                         'tcp_enqueued': 0, 'tcp_dropped': 0, 'tcp_processed': 0,
                         'tcp_syn_priority': 0,
                         # S385 离线探活（ARP + ICMP）：设备必须会回 PING，否则网关把全表判离线
                         'icmp_seen': 0, 'icmp_echo': 0}
        self._last_stats_log = time.time()

    # ------------------------------------------------------------ 注册表
    def register(self, ip, mac, port, device):
        """注册一台虚拟设备（同一 IP 重复注册按覆盖处理）"""
        with self._lock:
            self._arp_table[ip] = (mac, device)
            self._tcp_index.setdefault(port, {})[ip] = (mac, device)
            shard = self._shard_for(port, _shard_index(ip))
            shard['ips'].add(ip)
            shard['dirty'] = True
            self._ensure_arp_sniffer()
            # 分片还没在跑就立刻按当前 IP 集启动；已在跑的留给过滤器重建器合并重建
            if shard['thread'] is None or not shard['thread'].is_alive():
                self._start_shard_sniffer_locked(port, shard)
            self._ensure_workers_locked()
            self._ensure_janitor()

    def unregister(self, ip, port):
        """注销一台虚拟设备；若某类嗅探器已无人使用则就地关闭

        join 嗅探线程放在锁外做：join 最长数秒，持锁等待会把
        _on_arp/_on_tcp 分发回调全部堵住（它们需要同一把锁）。

        2026-09-17 批量停止变慢的修复（详见 docs/源码优化说明.md §9.38）：
        ① **移除 IP 不再重建过滤器**——BPF 留成超集无害（分发是 O(1) 查表，未注册 IP 的包
           直接被丢），而"移除即重建"会让 janitor 在批量停止时反复重启分片嗅探器；
        ② 分片/ARP 嗅探器要停时**先发一个唤醒包**再 join——嗅探线程只在收到包时才检查
           停止标志，分片里最后一台设备注销后它再也收不到包，只能干等 sniff 超时（10 s），
           于是 `join(timeout=…)` 每次都吃满。唤醒包按该分片 BPF 构造（dst host 用刚注销的 IP）。
        """
        to_join = []
        wake = []
        stop_arp = False
        with self._lock:
            self._arp_table.pop(ip, None)
            index = self._tcp_index.get(port)
            if index is not None:
                index.pop(ip, None)
            port_shards = self._tcp_shards.get(port)
            if port_shards is not None:
                shard = port_shards.get(_shard_index(ip))
                if shard is not None:
                    shard['ips'].discard(ip)
                    if not shard['ips']:
                        to_join.extend(self._take_shard_threads(shard))
                        wake.append((port, ip))
            if index is not None and not index:
                self._tcp_index.pop(port, None)
                for shard in (self._tcp_shards.pop(port, {}) or {}).values():
                    to_join.extend(self._take_shard_threads(shard))
                    if shard['ips']:
                        wake.append((port, sorted(shard['ips'])[0]))
                    else:
                        wake.append((port, ip))
            stop_arp = not self._arp_table
        if wake:
            self._wake_sniffers(wake)
        self._join_threads(to_join)
        if stop_arp:
            self._wake_sniffers([(None, None)])     # 唤醒 ARP 嗅探器（过滤器是 arp，见实现）
            self._stop_arp_sniffer()

    def _wake_sniffers(self, targets):
        """
        给即将停止的嗅探器发一个"符合其 BPF 的包"，让 sniff() 立刻返回。

        Npcap 的 sniff 循环只在**收到包**时才会调用 stop_filter，所以空闲嗅探器
        只能等 timeout 才退出；停机路径 join 它就会干等超时（批量停止时累积成秒级卡顿）。
        targets 里的 (port, ip)：ip 为该分片 BPF 里仍然存在的地址；port=None 表示 ARP 嗅探器。
        发包失败无所谓（最差就是退回原来的超时退出）。
        """
        if sniff is None:
            return
        try:
            from scapy.all import ARP, Ether, IP, TCP, sendp
        except Exception:                              # noqa: BLE001
            return
        for port, ip in targets:
            try:
                if port is None:                       # ARP 嗅探器：一个 ARP 请求即可
                    frame = Ether(dst='ff:ff:ff:ff:ff:ff') / ARP(op=1, pdst='0.0.0.0')
                else:                                  # TCP 分片：dst host/dst port 都命中其 BPF
                    frame = (Ether(dst='ff:ff:ff:ff:ff:ff') / IP(src=ip, dst=ip)
                             / TCP(sport=port, dport=port, flags='A'))
                sendp(frame, iface=self.interface, verbose=False)
            except Exception:                          # noqa: BLE001
                pass

    def is_empty(self):
        with self._lock:
            return not self._arp_table and not self._tcp_index

    # ------------------------------------------------------------ 分片管理
    def _shard_for(self, port, shard_id):
        return self._tcp_shards.setdefault(port, {}).setdefault(
            shard_id, {'ips': set(), 'thread': None, 'stop': None,
                       'filter': None, 'dirty': False})

    @staticmethod
    def _filter_for(port, ips):
        """分片 BPF：只匹配本分片负责的那些目的 IP（虚拟 IP 终于能进过滤器了）"""
        if not ips:
            return None
        hosts = sorted(ips)
        if len(hosts) == 1:
            return f"tcp and dst port {port} and dst host {hosts[0]}"
        return (f"tcp and dst port {port} and ("
                + ' or '.join(f"dst host {ip}" for ip in hosts) + ')')

    @staticmethod
    def _take_shard_threads(shard):
        """摘掉某分片的嗅探线程/事件（在锁内调用），返回待 join 的线程"""
        stop, thread = shard['stop'], shard['thread']
        shard['stop'], shard['thread'], shard['filter'] = None, None, None
        if stop is not None:
            stop.set()
        return [thread] if thread is not None else []

    def _start_shard_sniffer_locked(self, port, shard):
        """（锁内）按当前 IP 集启动分片嗅探线程"""
        filter_str = self._filter_for(port, shard['ips'])
        if filter_str is None:
            return
        stop = threading.Event()
        shard['stop'] = stop
        shard['filter'] = filter_str
        shard['dirty'] = False
        thread = threading.Thread(
            target=self._tcp_loop, args=(port, filter_str, stop),
            name=f'vnet-tcp{port}#{len(self._tcp_shards.get(port, {}))}({self.interface})',
            daemon=True)
        shard['thread'] = thread
        thread.start()

    def _ensure_janitor(self):
        """（锁内）启动过滤器重建器：批量注册时只重建一次，避免反复开关 Npcap"""
        if self._janitor_thread is not None and self._janitor_thread.is_alive():
            return
        self._janitor_stop = threading.Event()
        self._janitor_thread = threading.Thread(
            target=self._janitor_loop, args=(self._janitor_stop,),
            name=f'vnet-janitor({self.interface})', daemon=True)
        self._janitor_thread.start()

    def _janitor_loop(self, stop_event):
        while not stop_event.wait(JANITOR_INTERVAL_S):
            rebuild = []
            with self._lock:
                if not self._tcp_shards:
                    break
                for port, shards in self._tcp_shards.items():
                    for shard_id, shard in shards.items():
                        if not shard['ips']:
                            continue
                        # 只重建"新增了 IP"的分片（dirty 只由 register 置位）：
                        # 移除 IP 时不重建——过滤器留成超集无害，而重建要 join 嗅探线程，
                        # 批量停止时每台都重建会累积成秒级卡顿（见 unregister 的说明）。
                        if shard['dirty']:
                            rebuild.append((port, shard_id))
            for port, shard_id in rebuild:
                self._restart_shard(port, shard_id)
            self._log_stats_periodically()

    def _log_stats_periodically(self):
        """定期把抓包/队列计数写进日志：现场就能判断有没有丢（capture4 报告 §4 建议 1、4）"""
        if STATS_LOG_INTERVAL_S <= 0:
            return
        now = time.time()
        if now - self._last_stats_log < STATS_LOG_INTERVAL_S:
            return
        self._last_stats_log = now
        counters = dict(self.counters)
        if not counters['tcp_seen']:
            return
        stats = self.stats()
        self._latest_stats = (f"共享嗅探器统计({self.interface}): 设备={stats['devices']} "
                    f"分片={stats['tcp_shards']}/存活={stats['tcp_sniffers_alive']} "
                    f"workers={stats['workers_alive']} 队列={stats['queued']} "
                    f"tcp_seen={counters['tcp_seen']} 命中={counters['tcp_hit']} "
                    f"入队={counters['tcp_enqueued']} 同步兜底={counters['tcp_dropped']} "
                    f"SYN优先={counters['tcp_syn_priority']} 处理={counters['tcp_processed']}")

    def _restart_shard(self, port, shard_id):
        """按最新 IP 集重建某分片的嗅探器（锁外 join 旧线程，避免堵住分发回调）"""
        with self._lock:
            shard = self._tcp_shards.get(port, {}).get(shard_id)
            if shard is None or not shard['ips']:
                return
            old = self._take_shard_threads(shard)
            self._start_shard_sniffer_locked(port, shard)
        self._join_threads(old)

    @staticmethod
    def _join_threads(threads):
        for thread in threads:
            if thread is not None and thread.is_alive():
                # 1s 足够：停机路径已先发唤醒包（见 _wake_sniffers），正常毫秒级就退出；
                # 这里只是兜底，不再像原来那样干等 3s（批量停止时每台累积）
                thread.join(timeout=1)

    # ------------------------------------------------------------ 嗅探器生命周期
    def _ensure_arp_sniffer(self):
        if self._arp_thread is not None and self._arp_thread.is_alive():
            return
        self._arp_stop = threading.Event()
        self._arp_thread = threading.Thread(
            target=self._arp_loop, args=(self._arp_stop,),
            name=f'vnet-arp({self.interface})', daemon=True)
        self._arp_thread.start()

    def _stop_arp_sniffer(self):
        """停止 ARP 嗅探线程：锁内摘除登记并复查，锁外 join"""
        with self._lock:
            if self._arp_table:
                return      # 等待期间又有设备注册，嗅探线程继续服役
            thread, self._arp_thread = self._arp_thread, None
            stop, self._arp_stop = self._arp_stop, None
        if stop is not None:
            stop.set()
        self._join_threads([thread])

    def stop(self):
        """关掉本接口的所有共享嗅探器并清空注册表

        先在锁内清空注册表（此后分发回调全部落空），再到锁外 join 线程，
        避免持锁等待把嗅探回调线程堵住数秒。
        """
        to_join = []
        with self._lock:
            self._tcp_index.clear()
            self._arp_table.clear()
            for shards in self._tcp_shards.values():
                for shard in shards.values():
                    to_join.extend(self._take_shard_threads(shard))
            self._tcp_shards.clear()
            janitor, self._janitor_thread = self._janitor_thread, None
            janitor_stop, self._janitor_stop = self._janitor_stop, None
            workers, self._workers = self._workers, []
            queues, self._queues = self._queues, []
            worker_stop, self._worker_stop = self._worker_stop, None
        if janitor_stop is not None:
            janitor_stop.set()
        if worker_stop is not None:
            worker_stop.set()
        to_join.append(janitor)
        to_join.extend(workers)
        self._join_threads(to_join)
        for work_queue in queues:
            try:                      # 唤醒可能阻塞在 get() 上的工作线程
                work_queue.put_nowait(None)
            except queue.Full:
                pass
        self._stop_arp_sniffer()

    # ------------------------------------------------------------ 工作线程池
    def _ensure_workers_locked(self):
        """（锁内）按需启动处理线程池（WORKERS=0 表示保持同步处理）"""
        if WORKERS <= 0 or self._workers:
            return
        self._worker_stop = threading.Event()
        self._queues = [queue.Queue(maxsize=QUEUE_SIZE) for _ in range(WORKERS)]
        for index in range(WORKERS):
            thread = threading.Thread(target=self._worker_loop, args=(index, self._worker_stop),
                                      name=f'vnet-worker{index}({self.interface})', daemon=True)
            self._workers.append(thread)
            thread.start()

    def _worker_loop(self, index, stop_event):
        work_queue = self._queues[index]
        while not stop_event.is_set():
            try:
                item = work_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                break
            port, packet = item
            self._on_tcp(port, packet)

    def _dispatch_async(self, port, ip, packet):
        """（抓包线程里）只做散列 + 入队；满队列退回同步处理（宁可慢一点，也不丢）"""
        index = _shard_index(ip) % WORKERS if WORKERS else 0
        try:
            self._queues[index].put_nowait((port, packet))
            self.counters['tcp_enqueued'] += 1
        except (queue.Full, IndexError):
            self.counters['tcp_dropped'] += 1
            if self.counters['tcp_dropped'] % 200 == 1:
                logger.warning(f"TCP 处理队列已满，退回嗅探线程同步处理（累计 {self.counters['tcp_dropped']} 次）；"
                               f"可调大 CM941SIM_VNET_QUEUE / 增加 CM941SIM_VNET_WORKERS")
            self._on_tcp(port, packet)      # 兜底：不再丢弃（capture4 §6 要求"无 ACK"降到 0）

    # ------------------------------------------------------------ 嗅探循环
    def _arp_loop(self, stop_event):
        """1 个嗅探器负责本接口所有虚拟设备的 **ARP 应答 + ICMP echo 应答**（S385 判活需要）"""
        while not stop_event.is_set():
            try:
                # S385（BUG-032547）离线探活 = ARP 解析 + **ICMP echo**；设备不回 PING ⇒ 网关把全表判离线
                # （2026-10-09 台面实测：0 应答 ⇒ probe off=100 on=0）。BPF 同时收 ARP 与 echo request；
                # 原有的"发 ARP 请求唤醒嗅探器"逻辑仍然命中（filter 含 arp）。
                sniff(prn=self._on_shared_l2, filter='arp or (icmp and icmp[icmptype] == 8)',
                      iface=self.interface, store=0, timeout=SNIFF_TIMEOUT_S,
                      stop_filter=lambda _pkt: stop_event.is_set())
            except Exception as e:
                if not stop_event.is_set():
                    logger.error(f"共享ARP/ICMP嗅探异常({self.interface}): {e}")
                    time.sleep(1)

    def _on_shared_l2(self, packet):
        """共享 L2 嗅探器入口：ARP 请求 → `_on_arp`；ICMP echo 请求 → `_on_icmp`。"""
        from scapy.layers.l2 import ARP
        if ARP in packet:
            self._on_arp(packet)
            return
        self._on_icmp(packet)

    def _on_sniffed_tcp(self, port, packet):
        """
        抓包线程里的入队口：计数 → **SYN 优先** → 其余按设备散列入队。

        SYN 不排队的原因：网关的连接等待窗口只有 200 ms（capture4 报告 §2/§4），
        SYN-ACK 迟到就被 RST；而 SYN 数量很少（98 次/分钟量级），
        在嗅探线程里直接应答既不影响吞吐，又能把握手时延从"排在 Modbus 队列后面"里摘出来。
        """
        self.counters['tcp_seen'] += 1
        if WORKERS <= 0:                           # 兼容/对照模式：在抓包线程里同步处理
            self._on_tcp(port, packet)
            return
        try:
            from scapy.layers.inet import IP, TCP
            ip = packet[IP].dst
            is_syn = bool(SYN_PRIORITY) and (packet[TCP].flags & 0x02)
        except Exception:                          # 解析不出目的 IP / flags：交给同步路径兜底
            self._on_tcp(port, packet)
            return
        if is_syn:
            self.counters['tcp_syn_priority'] += 1
            self._on_tcp(port, packet)
            return
        self._dispatch_async(port, ip, packet)

    def _tcp_loop(self, port, filter_str, stop_event):
        """1 个分片嗅探器负责本分片那批设备的 Modbus TCP"""
        def on_packet(packet):
            self._on_sniffed_tcp(port, packet)

        while not stop_event.is_set():
            try:
                sniff(prn=on_packet, filter=filter_str, iface=self.interface,
                      store=0, timeout=SNIFF_TIMEOUT_S,
                      stop_filter=lambda _pkt: stop_event.is_set())
            except Exception as e:
                if not stop_event.is_set():
                    logger.error(f"共享TCP嗅探异常({self.interface}:{port}): {e}")
                    time.sleep(1)

    # ------------------------------------------------------------ 分发（O(1)）
    def _on_arp(self, packet):
        from scapy.layers.l2 import ARP
        self.counters['arp_seen'] += 1
        if ARP not in packet or packet[ARP].op != 1:      # op=1 才是请求
            return
        with self._lock:
            entry = self._arp_table.get(packet[ARP].pdst)
        if entry is None:
            return
        mac, device = entry
        if not _accepts(device):
            return
        self.counters['arp_hit'] += 1
        try:
            device.respond_arp(packet, mac)
        except Exception as e:
            logger.error(f"ARP应答失败({self.interface}): {e}")

    def _on_icmp(self, packet):
        """ICMP echo 请求 → 由目标 IP 对应的虚拟设备回 echo reply（S385 离线探活判活用）。

        ⚠ 没有这一步时，网关的 PING 探活**永远收不到应答** ⇒ 全部条目被判离线
        （2026-10-09 实测：`s385icmp: rx=0`、`s385: probe off=100 on=0`）。
        """
        from scapy.layers.inet import ICMP, IP
        self.counters['icmp_seen'] = self.counters.get('icmp_seen', 0) + 1
        if ICMP not in packet or IP not in packet or int(packet[ICMP].type) != 8:
            return
        with self._lock:
            entry = self._arp_table.get(packet[IP].dst)
        if entry is None:
            return
        mac, device = entry
        if not _accepts(device):
            return
        self.counters['icmp_echo'] = self.counters.get('icmp_echo', 0) + 1
        try:
            device.respond_icmp(packet, mac)
        except Exception as e:
            logger.error(f"ICMP应答失败({self.interface}): {e}")

    def _on_tcp(self, port, packet):
        from scapy.layers.inet import IP, TCP
        if IP not in packet or TCP not in packet:
            return
        with self._lock:
            table = self._tcp_index.get(port)
            entry = table.get(packet[IP].dst) if table else None
        if entry is None:
            return
        mac, device = entry
        if not _accepts(device):
            return
        self.counters['tcp_hit'] += 1
        try:
            device.handle_tcp_packet(packet, mac)
        except Exception as e:
            logger.error(f"TCP报文处理失败({self.interface}:{port}): {e}")
        finally:
            self.counters['tcp_processed'] += 1

    # ------------------------------------------------------------ 诊断
    def stats(self):
        with self._lock:
            alive = sum(1 for shards in self._tcp_shards.values()
                        for shard in shards.values()
                        if shard['thread'] is not None and shard['thread'].is_alive())
            shards_total = sum(len(shards) for shards in self._tcp_shards.values())
            return {
                'interface': self.interface,
                'devices': len(self._arp_table),
                'arp_sniffer_alive': bool(self._arp_thread and self._arp_thread.is_alive()),
                'tcp_ports': len(self._tcp_index),
                'tcp_sniffers_alive': alive,
                'tcp_shards': shards_total,
                'tcp_filters': sorted(shard['filter'] for shards in self._tcp_shards.values()
                                      for shard in shards.values()
                                      if shard['filter'] and shard['thread'] is not None),
                'tcp_devices': sum(len(t) for t in self._tcp_index.values()),
                'workers_alive': sum(1 for t in self._workers if t.is_alive()),
                'queued': sum(q.qsize() for q in self._queues),
                'counters': dict(self.counters),
            }


def _accepts(device):
    """设备是否还应答流量：IP 变化或设备停止时不再应答"""
    try:
        if not device.is_running:
            return False
        stop = getattr(device, '_sniff_stop', None)
        return not (stop is not None and stop.is_set())
    except Exception:
        return False


# ------------------------------------------------------------------ 进程级注册表
_dispatchers = {}
_dispatchers_lock = threading.RLock()


def latest_sniffer_stats():
    """返回每个网卡的最近一期共享嗅探器统计行 {interface: line}。"""
    out = {}
    for iface, disp in list(_dispatchers.items()):
        line = getattr(disp, '_latest_stats', None)
        if line:
            out[iface] = line
    return out


def get_dispatcher(interface):
    """取（必要时创建）某接口的共享嗅探器"""
    with _dispatchers_lock:
        dispatcher = _dispatchers.get(interface)
        if dispatcher is None:
            dispatcher = VirtualNetDispatcher(interface)
            _dispatchers[interface] = dispatcher
        return dispatcher


def release_dispatcher(interface, ip, port):
    """
    注销一台设备；接口上再无设备时把该 dispatcher 一并摘掉。

    这样"全部设备停止"之后不会残留任何嗅探线程/句柄（有测试守着）。
    """
    with _dispatchers_lock:
        dispatcher = _dispatchers.get(interface)
        if dispatcher is None:
            return None
        dispatcher.unregister(ip, port)
        if dispatcher.is_empty():
            dispatcher.stop()
            _dispatchers.pop(interface, None)
        return dispatcher


def stop_all_dispatchers():
    """关掉所有接口的共享嗅探器（进程退出/测试清理用）"""
    with _dispatchers_lock:
        for dispatcher in list(_dispatchers.values()):
            try:
                dispatcher.stop()
            except Exception as e:
                logger.error(f"关闭共享嗅探器失败({dispatcher.interface}): {e}")
        _dispatchers.clear()


def dispatcher_stats():
    """所有接口的共享嗅探器状态（诊断/测试用）"""
    with _dispatchers_lock:
        return [d.stats() for d in _dispatchers.values()]
