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
from delay_pool import _delay_scheduler

class ScapyTCPConnection:
    """基于scapy的TCP连接，用于管理单个TCP会话"""
    
    def __init__(self, client_ip, client_port, server_ip, server_port, interface, server_mac, memory_config=None, external_mem=None):
        self.client_ip = client_ip
        self.client_port = client_port
        self.server_ip = server_ip
        self.server_port = server_port
        self.interface = interface
        self.server_mac = server_mac

        # TCP状态
        self.isn = random.randint(1000, 65535)  # 初始序列号
        self.seq = self.isn + 1  # 下一个发送序列号
        self.ack = 0  # 下一个期望的接收序列号
        self.client_seq = 0
        self.client_ack = 0
        self.connected = False
        self.closed = False

        # 获取客户端MAC
        self.client_mac = None

        # Modbus TCP 分帧器（每个连接一个，支持半包/粘包，见 modbus_framing.py）
        self.framer = ModbusTcpFramer()

        # 期望收到的下一个 TCP 序号（用于识别重传/乱序，见 handle_data）
        self.expected_seq = None

        # 最近一次收到本连接报文的时间（空闲连接逐出用，见 handle_tcp_packet）
        self.last_active = time.time()
        # 握手时 SYN-ACK 使用的序号（SYN 重传时原样重发，见 resend_syn_ack）
        self._syn_ack_seq = None

        # Modbus内存配置（如果未提供，使用默认配置）
        # memory_config格式：{'coils': count, 'disinput': count, 'inputreg': count, 'holdreg': count}
        # count表示实际定义的寄存器数量（不是字节数）
        if memory_config is None:
            self.memory_config = {
                'coils': 10000,  # 最大支持到地址09999
                'disinput': 20000,  # 最大支持到地址19999
                'inputreg': 10000,  # 最大支持到地址39999
                'holdreg': 10000  # 最大支持到地址49999
            }
            # 默认情况下，使用线性映射（索引=地址-偏移）
            self.address_maps = {
                'coils': {},
                'disinput': {},
                'inputreg': {},
                'holdreg': {}
            }
        else:
            self.memory_config = memory_config
            # 检查是否包含地址映射信息
            # 统一归一化成包装结构 {'addresses','address_map','reverse_map'}：
            # 历史上调用方传的是扁平 {索引: 地址}（device_manager / memory_service），
            # 而 _modbus_addr_to_index / _check_addr_range 找的是 'reverse_map' 键 ——
            # 扁平结构永远落空，静默退回线性映射，非连续地址的 XML 设备会读错寄存器
            # （连续地址恰好与线性映射重合，所以真机测试一直没暴露）
            self.address_maps = {
                'coils': normalize_address_map(memory_config.get('coils_map', {})),
                'disinput': normalize_address_map(memory_config.get('disinput_map', {})),
                'inputreg': normalize_address_map(memory_config.get('inputreg_map', {})),
                'holdreg': normalize_address_map(memory_config.get('holdreg_map', {}))
            }

        # Modbus内存
        # 如果传入了外部内存，直接使用；否则创建新内存
        if external_mem is not None and isinstance(external_mem, dict):
            self.mem = external_mem
        else:
            self.mem = {}
            # 从memory_config中获取初始值，如果未指定则使用默认值
            coils_value = self.memory_config.get('coils_value', 1)
            disinput_value = self.memory_config.get('disinput_value', 1)
            inputreg_value = self.memory_config.get('inputreg_value', 136)
            holdreg_value = self.memory_config.get('holdreg_value', 136)

            # 只有count大于0时才初始化该类型的内存
            if self.memory_config['coils'] > 0:
                self.mem['coils'] = bytearray([coils_value & 0x01 for i in range(self.memory_config['coils'])])
            if self.memory_config['disinput'] > 0:
                self.mem['disinput'] = bytearray([disinput_value & 0x01 for i in range(self.memory_config['disinput'])])
            if self.memory_config['inputreg'] > 0:
                # 输入寄存器：使用大端序打包每个寄存器（每个寄存器2字节）
                byte_count = self.memory_config['inputreg'] * 2
                self.mem['inputreg'] = bytearray(byte_count)
                inputreg_value_bytes = struct.pack('>H', inputreg_value & 0xFFFF)
                for i in range(self.memory_config['inputreg']):
                    self.mem['inputreg'][i*2:(i+1)*2] = inputreg_value_bytes
            if self.memory_config['holdreg'] > 0:
                # 保持寄存器：使用大端序打包每个寄存器（每个寄存器2字节）
                byte_count = self.memory_config['holdreg'] * 2
                self.mem['holdreg'] = bytearray(byte_count)
                holdreg_value_bytes = struct.pack('>H', holdreg_value & 0xFFFF)
                for i in range(self.memory_config['holdreg']):
                    self.mem['holdreg'][i*2:(i+1)*2] = holdreg_value_bytes

        # 新增：变化模式配置（每种寄存器类型独立配置）
        self.change_modes = {
            'coils': {'mode': 'fixed', 'value': 1, 'flip_time': 1000},
            'disinput': {'mode': 'fixed', 'value': 1, 'flip_time': 1000},
            'holdreg': {'mode': 'fixed', 'value': 136, 'min': 0, 'max': 65535, 'step': 100},
            'inputreg': {'mode': 'fixed', 'value': 136, 'min': 0, 'max': 65535, 'step': 100}
        }

        # 记录每种寄存器上次更新时的计数值
        self.last_update_count = {
            'coils': None,
            'disinput': None,
            'holdreg': None,
            'inputreg': None
        }

        # 附加状态（用于翻转、递增等模式）
        self.flip_state = {'coils': False, 'disinput': False}
        self.current_values = {'holdreg': 0, 'inputreg': 0}

        # 单独配置的寄存器（跳过全局自动更新）
        self.register_configs = {
            'coils': {},
            'disinput': {},
            'holdreg': {},
            'inputreg': {}
        }

        # 响应延迟参数（秒）
        self.timeout = 0.0
        # 粘包合并窗口（秒）：>0 时 Modbus 响应不立即发出，先进入 _sticky_buf 合并，
        # 窗口内同连接再有响应就绪就追加，窗口到期一次性发出（模拟真实设备的粘包）。
        # 见 handle_data 的响应发送处与 _queue_sticky/_flush_sticky。
        self.timesticky = 0.0
        self._sticky_buf = bytearray()        # 粘包合并缓冲（累计的响应字节）
        self._sticky_timer = None             # 等待中的合并窗口定时器（无则 None）
        self._sticky_lock = threading.Lock()  # 缓冲/定时器引用互斥（嗅探线程 vs Timer线程）

        # 在途的延迟响应用"世代号"作废旧任务（原来每个响应一个 Timer 线程，
        # 线程创建/销毁在 100 请求/秒时是明显的开销，见 _delay_scheduler 的说明）：
        # 连接被 RST/逐出/停止/删除后把世代号 +1，旧任务到点后自己发现过期就丢弃。
        self._delay_generation = 0
        # 本连接所属的延时调度分片号（首次 schedule 时算好并缓存，见 _DelaySchedulerPool；
        # `_delay_shard_mod` 记当时的分片数，分片数变了要重算）
        self._delay_shard = None
        self._delay_shard_mod = None

        # 如果传入了外部内存，从内存中读取初始值，同步到flip_state和current_values
        if external_mem is not None and isinstance(external_mem, dict):
            self._sync_flip_state_and_current_values()

    def _sync_flip_state_and_current_values(self):
        """从外部内存同步flip_state和current_values"""
        try:
            # 同步线圈和离散输入的flip_state
            if 'coils' in self.mem and len(self.mem['coils']) > 0:
                self.flip_state['coils'] = (self.mem['coils'][0] == 1)

            if 'disinput' in self.mem and len(self.mem['disinput']) > 0:
                self.flip_state['disinput'] = (self.mem['disinput'][0] == 1)

            # 同步保持寄存器和输入寄存器的current_values
            if 'holdreg' in self.mem and len(self.mem['holdreg']) >= 2:
                self.current_values['holdreg'] = struct.unpack('>H', self.mem['holdreg'][0:2])[0]

            if 'inputreg' in self.mem and len(self.mem['inputreg']) >= 2:
                self.current_values['inputreg'] = struct.unpack('>H', self.mem['inputreg'][0:2])[0]
        except Exception as e:
            logger.error(f"同步flip_state和current_values失败: {e}")

    def send_packet(self, flags='A', payload=b'', ack_seq=None):
        """发送TCP包"""
        # 计算窗口大小等TCP头字段
        tcp_flags = 0
        if 'S' in flags:
            tcp_flags |= 0x02  # SYN
        if 'A' in flags:
            tcp_flags |= 0x10  # ACK
        if 'F' in flags:
            tcp_flags |= 0x01  # FIN
        if 'P' in flags:
            tcp_flags |= 0x08  # PSH
        if 'R' in flags:
            tcp_flags |= 0x04  # RST

        # 设置确认号
        if ack_seq is None and 'A' in flags:
            ack_seq = self.ack

        # 【关键】先保存当前seq，用于打印
        current_seq = self.seq

        # 构造TCP包
        tcp_layer = TCP(sport=self.server_port, dport=self.client_port,
                       seq=current_seq, ack=ack_seq, flags=tcp_flags,
                       window=8192)

        # 只有SYN包需要MSS选项
        if 'S' in flags:
            tcp_layer.options = [('MSS', 1460)]
        else:
            tcp_layer.options = []

        pkt = (Ether(src=self.server_mac, dst=self.client_mac if self.client_mac else 'ff:ff:ff:ff:ff:ff') /
               IP(src=self.server_ip, dst=self.client_ip) /
               tcp_layer)

        if payload:
            pkt = pkt / payload
            # 【修复】只有携带payload才增加seq；序号按32位回绕，
            # 否则长连接累计发送超过4GiB后 scapy 构造TCP头失败、连接哑掉
            self.seq = (self.seq + len(payload)) & 0xFFFFFFFF
        else:
            # 【修复】纯ACK包不增加seq
            if 'S' in flags:
                self.seq = (self.seq + 1) & 0xFFFFFFFF
            if 'F' in flags:
                self.seq = (self.seq + 1) & 0xFFFFFFFF

        safe_sendp(pkt, iface=self.interface, verbose=False)
        
    def handle_syn(self, packet):
        """处理SYN包，完成三次握手"""
        self.client_mac = packet[Ether].src
        self.client_seq = packet[TCP].seq

        # 检查SYN包是否携带payload（非标准但某些客户端可能这么做）
        # 注意：必须用 tcp_payload_bytes——60 字节的短帧（SYN 帧 54 B 补齐到 60 B）
        # 在 scapy 眼里会多出一个 2 字节 Padding 层，直接用 bytes(payload) 会误判成 TFO 数据
        syn_payload_len = 0
        syn_payload = b''
        if TCP in packet and packet[TCP].payload:
            syn_payload = tcp_payload_bytes(packet)
            syn_payload_len = len(syn_payload)
            # 【修复】即使SYN携带payload，也只确认SYN本身
            # payload将在后续的ACK包中作为普通数据处理
            self.ack = (packet[TCP].seq + 1) & 0xFFFFFFFF
        else:
            # 标准SYN，只确认SYN本身
            self.ack = (packet[TCP].seq + 1) & 0xFFFFFFFF

        self.client_ack = self.seq  # 客户端应该确认的序列号

        # SYN 占用一个序号：下一个期望收到的数据从 seq+1 开始（32 位序号空间，要回绕）
        self.expected_seq = (packet[TCP].seq + 1) & 0xFFFFFFFF

        # 发送SYN-ACK（记录其序号与活跃时间，SYN重传时原样重发，见 resend_syn_ack）
        self._syn_ack_seq = self.seq
        self.last_active = time.time()
        self.send_packet(flags='SA', ack_seq=self.ack)

        # SYN占用一个序列号（send_packet中会自动处理，seq会变成isn+1）
        self.connected = True

        # 【修复】保存SYN携带的payload，但不作为TFO处理
        # 将在收到ACK包时，检查该ACK是否包含对SYN payload的确认
        if syn_payload_len > 0:
            self.syn_payload = syn_payload
        else:
            self.syn_payload = None

    def resend_syn_ack(self):
        """
        重发 SYN-ACK（收到同一四元组的 SYN 重传时调用）。

        不重新走 handle_syn（那会重置序号/分帧状态），只用握手时的序号原样重发：
        发送前临时把 self.seq 换回 SYN-ACK 的序号，发完恢复。
        """
        self.last_active = time.time()
        syn_ack_seq = self._syn_ack_seq if self._syn_ack_seq is not None else self.seq - 1
        saved_seq = self.seq
        try:
            self.seq = syn_ack_seq
            self.send_packet(flags='SA', ack_seq=self.ack)
        finally:
            self.seq = saved_seq

    def _delayed_send(self, payload, generation):
        """延时调度器线程里的延迟响应发送（连接已关闭/世代过期则丢弃）"""
        if generation != self._delay_generation or self.closed:
            return
        # ack_seq=None：发送时取当时的 self.ack，避免延迟期间 ack 已推进还回旧值
        self.send_packet(flags='PA', payload=payload, ack_seq=None)

    def _queue_sticky(self, data):
        """
        响应字节进入粘包合并缓冲；若无等待中的定时器则启动合并窗口。
        窗口内同连接再有响应就绪就继续追加，到期由 _flush_sticky 一次性发出。
        """
        with self._sticky_lock:
            self._sticky_buf += data
            if self._sticky_timer is None:
                timer = threading.Timer(self.timesticky, self._flush_sticky)
                timer.daemon = True
                self._sticky_timer = timer
                timer.start()

    def _flush_sticky(self):
        """合并窗口到期（或连接关闭前主动调用）：把累计的响应字节一次发出"""
        with self._sticky_lock:
            if not self._sticky_buf:
                self._sticky_timer = None
                return
            payload = bytes(self._sticky_buf)
            self._sticky_buf.clear()
            self._sticky_timer = None
        if self.closed:
            return
        # ack_seq=None：发送时取最新 self.ack（同 _delayed_send）；
        # seq 由 send_packet 按 payload 累计长度递增（内部已做32位回绕）
        self.send_packet(flags='PA', payload=payload, ack_seq=None)

    def _cancel_sticky_timer(self):
        """停掉等待中的粘包合并定时器（若有）。连接关闭/被逐出时调用"""
        with self._sticky_lock:
            timer = self._sticky_timer
            self._sticky_timer = None
        if timer is not None:
            timer.cancel()

    def _cancel_delay_timers(self):
        """作废所有在途的延迟响应任务（世代号 +1；任务到点后自查过期即丢弃）"""
        self._delay_generation += 1

    def has_inflight(self):
        """
        是否有"已生成、尚未发出"的在途响应（粘包合并缓冲非空，或合并窗口定时器还在走）。

        只读、不改任何状态。server.py 在名额满逐出连接前用它兜底：连接治理约定
        "idle 超阈值 + 无在途响应"才算 stale（2026-11-20 双网关卡双链接）。
        延迟响应（response_delay 量级为毫秒）在 idle 达到逐出阈值（秒级）之前必然
        已发出或已被世代号作废，所以这里只查粘包通道。
        """
        with self._sticky_lock:
            return bool(self._sticky_buf) or self._sticky_timer is not None

    def close_connection(self, reason=''):
        """
        连接关闭的统一清理（FIN/RST/空闲逐出/IP变化/设备停止共用）。

        顺序：sticky 缓冲非空先 flush 把累计的响应发出去 → 停掉合并窗口定时器、
        作废在途延迟响应（世代号 +1）→ 置 closed。
        此前只有 FIN 路径会置 closed，RST/逐出/清表/停止路径都不置 —— 在途
        Timer 到点后 _delayed_send/_flush_sticky 拦截不住，照样向已删除的连接发包。
        """
        if self.closed:
            return
        self._flush_sticky()
        self._cancel_sticky_timer()
        self._cancel_delay_timers()
        self.closed = True
        
    def handle_data(self, packet):
        """
        处理数据包（统一分帧 + 规范异常响应 + 重传/乱序保护）

        优化点（对照《优化建议.md》第二轮）：
        1. 半包缓存、粘包多帧一起回（每个连接一个 framer）；
        2. 原来半包/非 Modbus 数据会被**原样 echo 回去**，现在只回 ACK，不回显；
        3. 异常码交给 modbus_framing 统一判定（0x01 非法功能 / 0x02 非法地址 /
           0x03 非法数据值），不再一律回 0x02；
        4. 用 expected_seq 识别重传与乱序：只有序号连续的数据段才交给分帧器，
           重传段不重复执行请求（避免写请求做两遍），乱序段丢弃并回 ACK 让对端补发。
        """
        if TCP not in packet:
            return

        self.last_active = time.time()

        # 更新客户端MAC（可能和SYN时不同）
        if Ether in packet:
            self.client_mac = packet[Ether].src

        tcp = packet[TCP]
        seq = tcp.seq
        # 只认真实负载：`bytes(tcp.payload)` 会把以太网最短帧补齐的 Padding 也算进来（见
        # tcp_payload_bytes 的说明），那样每个纯 ACK 都会被当成 6 字节数据、把 expected_seq 带偏
        modbus_data = tcp_payload_bytes(packet)

        # 期望序号：正常由 handle_syn 设置为 SYN.seq+1；直接调用时以本段为基准（兼容）
        expected = getattr(self, 'expected_seq', None)
        if expected is None:
            expected = seq
            self.expected_seq = expected

        if not modbus_data:
            # 纯 ACK：不推进序号，也不触发任何处理
            self.ack = expected
            self.send_packet(flags='A', ack_seq=self.ack)
            return

        if seq != expected:
            # 客户端重传（seq 落后）或乱序（seq 超前）：都不能把这段数据喂给分帧器
            #   - 重传：再处理一次会让写请求做两遍、读请求重复应答；
            #   - 乱序：分帧器会把错误位置的数据当成半个请求拼进去，导致后续全乱。
            # 只回一个指向期望序号的 ACK，让对端补发缺口数据。
            if seq < expected:
                logger.debug(f"忽略重传数据段: seq={seq}, expected={expected}")
            else:
                logger.debug(f"数据段乱序，等待对端重传缺口: seq={seq}, expected={expected}")
            self.ack = expected
            self.send_packet(flags='A', ack_seq=self.ack)
            return

        # 序号连续：正常处理并推进期望序号（32 位序号空间，要回绕）
        self.expected_seq = (expected + len(modbus_data)) & 0xFFFFFFFF
        self.ack = self.expected_seq

        responses = process_frames(self.framer, modbus_data, self._get_modbus_response)
        if not responses:
            # 半包 / 非 Modbus / 全零数据：只回 ACK
            self.send_packet(flags='A', ack_seq=self.ack)
            return

        # 响应发送优先级：粘包合并窗口 > 响应延迟 > 同步直发
        if self.timesticky > 0:
            # 粘包模式：响应进合并缓冲，窗口内再有响应就绪就追加，到期一次性发出
            self._queue_sticky(b''.join(responses))
        elif self.timeout > 0:
            # 响应延迟：交给**按连接分片的延时调度器**（不能在这里 sleep——本回调运行在
            # "每(接口,端口)一个"的共享嗅探线程上；也不能每个响应起一个 threading.Timer：
            # response_delay=10 ms 时那是每秒上百个线程的创建/销毁，实测是长尾的主因之一）。
            # 分片后同一连接仍固定落在同一分片（保序不变），但不再被**全进程唯一**的
            # 调度线程串行化 —— 那一层单线程是 100ms/50ms 档"周期锁死 540 ms"的直接原因。
            _delay_scheduler.schedule(self.timeout, self._delayed_send,
                                      b''.join(responses), self._delay_generation)
        else:
            self.send_packet(flags='PA', payload=b''.join(responses), ack_seq=self.ack)

    def set_change_mode(self, mem_type, mode, **params):
        """
        设置寄存器变化模式

        :param mem_type: 内存类型 ('coils', 'disinput', 'holdreg', 'inputreg')
        :param mode: 变化模式 ('fixed', 'flip', 'increment', 'decrement')
        :param params: 模式参数（如 flip_time, value, min, max, step 等）
        """
        if mem_type not in self.change_modes:
            return
        # step 是更新间隔（毫秒）：<=0 会在 _update_memory_if_needed 的整除里抛
        # ZeroDivisionError，异常被吞后该类型寄存器的读取会永远返回"非法地址"
        step = params.get('step', None)
        if step is not None and (not isinstance(step, (int, float)) or step <= 0):
            logger.warning(f"set_change_mode: 非法step参数 {step}，已忽略本次设置")
            return
        self.change_modes[mem_type].update({'mode': mode, **params})

        # 清空单独配置（批量设置会覆盖单独配置）
        if hasattr(self, 'register_configs') and mem_type in self.register_configs:
            self.register_configs[mem_type].clear()

        # 重置last_update_count，使新配置立即生效
        timer = GlobalTimer()
        self.last_update_count[mem_type] = timer.get_count()

        # 如果提供了初始值，更新内存、flip_state或current_values
        if 'value' in params:
            value = params['value']
            
            # 处理布尔量寄存器（coils, disinput）
            if mem_type in ['coils', 'disinput']:
                # 设置内存
                if mem_type in self.mem:
                    for i in range(len(self.mem[mem_type])):
                        self.mem[mem_type][i] = value & 0x01
                # flip模式：设置flip_state
                if mode == 'flip':
                    self.flip_state[mem_type] = (value == 1)
            
            # 处理数值型寄存器（holdreg, inputreg）
            elif mem_type in ['holdreg', 'inputreg']:
                # 设置内存
                value_bytes = struct.pack('>H', value & 0xFFFF)
                if mem_type in self.mem:
                    for i in range(0, len(self.mem[mem_type]), 2):
                        self.mem[mem_type][i:i+2] = value_bytes

                # 根据模式设置current_values的初始值
                if mode == 'fixed':
                    # 固定值模式：使用配置的值
                    self.current_values[mem_type] = value
                elif mode == 'increment':
                    # 递增模式：从最小值开始
                    self.current_values[mem_type] = self.change_modes[mem_type].get('min', 0)
                elif mode == 'decrement':
                    # 递减模式：从最大值开始
                    self.current_values[mem_type] = self.change_modes[mem_type].get('max', 65535)
                else:
                    # 其他模式：使用配置的值
                    self.current_values[mem_type] = value

    def _update_memory_if_needed(self, mem_type):
        """
        根据全局计时器，检查是否需要更新内存
        仅在客户端读取时调用，避免后台持续更新
        
        :param mem_type: 内存类型
        """
        config = self.change_modes[mem_type]
        mode = config['mode']

        # 固定值模式不需要更新
        if mode == 'fixed':
            return

        last_count = self.last_update_count[mem_type]
        timer = GlobalTimer()
        elapsed_ms = timer.get_elapsed_ms(last_count)  # 转换为毫秒

        # 首次读取时，立即设置last_count，开始计时
        if last_count is None:
            self.last_update_count[mem_type] = timer.get_count()
            return  # 首次返回初始值

        # 处理线圈和离散输入的翻转模式
        if mem_type in ['coils', 'disinput']:
            if mode == 'flip':
                flip_time = config.get('flip_time', 1000)
                if elapsed_ms >= flip_time:
                    # 翻转状态
                    self.flip_state[mem_type] = not self.flip_state[mem_type]
                    # 更新所有位（跳过单独配置的寄存器）
                    new_value = 1 if self.flip_state[mem_type] else 0
                    for i in range(len(self.mem[mem_type])):
                        # 索引 → 完整 Modbus 地址：有映射按映射（XML 地址可以不连续），
                        # 无映射按段基址线性推算（守则 22.7.4）
                        addr = mapped_address(self.address_maps.get(mem_type) or {}, mem_type, i)
                        if addr is not None and addr in self.register_configs[mem_type]:
                            continue  # 跳过单独配置的寄存器
                        self.mem[mem_type][i] = new_value
                    # 更新计数值
                    self.last_update_count[mem_type] = timer.get_count()

        # 处理保持寄存器和输入寄存器的递增/递减模式
        elif mem_type in ['holdreg', 'inputreg']:
            step = config.get('step', 100)  # 更新间隔（毫秒）
            increment = config.get('increment', 1)  # 变化步进（每次更新增加或减少的值）
            min_val = config.get('min', 0)
            max_val = config.get('max', 65535)

            if elapsed_ms >= step:
                # 计算需要递增/递减的次数
                times = int(elapsed_ms // step)
                current = self.current_values[mem_type]

                if mode == 'increment':
                    # 递增：到达最大值后从最小值重新开始
                    range_size = max_val - min_val + 1
                    # 总变化量 = 次数 × 步进
                    total_change = times * increment
                    # 在范围内循环
                    total_change_in_range = total_change % range_size
                    # 计算新值
                    offset = (current - min_val + total_change_in_range) % range_size
                    current = min_val + offset
                elif mode == 'decrement':
                    # 递减：到达最小值后从最大值重新开始
                    range_size = max_val - min_val + 1
                    # 总变化量 = 次数 × 步进
                    total_change = times * increment
                    # 在范围内循环
                    total_change_in_range = total_change % range_size
                    # 计算新值
                    offset = (current - min_val - total_change_in_range) % range_size
                    current = min_val + offset

                self.current_values[mem_type] = current

                # 更新所有寄存器（每个寄存器2字节，跳过单独配置的寄存器）
                value_bytes = struct.pack('>H', current & 0xFFFF)
                for i in range(0, len(self.mem[mem_type]), 2):
                    # 寄存器索引 → 完整 Modbus 地址（有映射按映射，守则 22.7.4）
                    addr = mapped_address(self.address_maps.get(mem_type) or {}, mem_type, i // 2)
                    # 跳过单独配置的寄存器
                    if addr is not None and addr in self.register_configs[mem_type]:
                        continue
                    self.mem[mem_type][i:i+2] = value_bytes

                # 更新计数值
                self.last_update_count[mem_type] = timer.get_count()

    def handle_fin(self, packet):
        """处理FIN包，关闭连接"""
        self.last_active = time.time()
        self.ack = (packet[TCP].seq + 1) & 0xFFFFFFFF
        # 关连接前：粘包缓冲里还有累计的响应要立即发出，在途延迟响应丢弃（见 close_connection）
        self.close_connection(reason='对端FIN')
        self.send_packet(flags='FA', ack_seq=self.ack)
        
    def _process_modbus_request(self, data):
        """
        处理一批 ModbusTCP 数据（兼容接口，内部走统一分帧）。

        返回本批数据产生的响应（多帧会拼接返回）；半包 / 非 Modbus 数据返回 None。
        主流程（handle_data）已直接使用 process_frames，以便区分"有响应"与"只回 ACK"。
        """
        try:
            responses = process_frames(self.framer, data, self._get_modbus_response)
        except Exception as e:
            logger.error(f"处理Modbus请求异常: {e}")
            return None
        return b''.join(responses) if responses else None
            
    def _modbus_addr_to_index(self, mem_type, modbus_addr):
        """
        将Modbus地址转换为内存索引
        :param mem_type: 内存类型（'coils', 'disinput', 'inputreg', 'holdreg'）
        :param modbus_addr: Modbus地址（0-based，来自ModbusTCP协议请求）
        :return: 内存索引，如果地址不在映射中则返回None

        地址映射说明：
        - modbus_addr 是ModbusTCP协议中的0-based地址（实际传输的地址）
        - reverse_map 的键是完整的Modbus地址（1-based）
        - 线圈（00001-09999）：reverse_map键为1-9999，需要modbus_addr + 1
        - 离散输入（10001-19999）：reverse_map键为10001-19999，需要modbus_addr + 10001
        - 输入寄存器（30001-39999）：reverse_map键为30001-39999，需要modbus_addr + 30001
        - 保持寄存器（40001-49999）：reverse_map键为40001-49999，需要modbus_addr + 40001
        """
        # 检查是否有地址映射
        reverse_map = self.address_maps.get(mem_type, {}).get('reverse_map', {})
        
        if reverse_map:
            # 使用地址映射（仅XML设备）
            # 将0-based协议地址转换为完整的Modbus地址（1-based）用于查找
            if mem_type == 'coils':
                # 线圈：0-based + 1 = 1-based (1-9999)
                lookup_addr = modbus_addr + 1
            elif mem_type == 'disinput':
                # 离散输入：0-based + 10001 = 1-based (10001-19999)
                lookup_addr = modbus_addr + 10001
            elif mem_type == 'inputreg':
                # 输入寄存器：0-based + 30001 = 1-based (30001-39999)
                lookup_addr = modbus_addr + 30001
            elif mem_type == 'holdreg':
                # 保持寄存器：0-based + 40001 = 1-based (40001-49999)
                lookup_addr = modbus_addr + 40001
            else:
                return None
            
            return reverse_map.get(lookup_addr)
        else:
            # 没有地址映射，使用线性映射（非XML设备）
            return modbus_addr

    def _check_addr_range(self, mem_type, start_addr, qty):
        """
        检查地址范围是否有效
        :param mem_type: 内存类型
        :param start_addr: 起始地址（Modbus协议中的0-based地址）
        :param qty: 数量
        :return: (是否有效, 结束地址, 起始索引)

        地址映射说明：
        - start_addr 是ModbusTCP协议中的0-based地址
        - reverse_map 的键是完整的Modbus地址（1-based）
        - 需要正确转换地址用于查找
        """
        if mem_type not in self.mem:
            return False, None, None
        
        reverse_map = self.address_maps.get(mem_type, {}).get('reverse_map', {})
        
        if reverse_map:
            # 使用地址映射（仅XML设备）
            # 将0-based协议地址转换为完整的Modbus地址（1-based）用于查找
            if mem_type == 'coils':
                start_lookup = start_addr + 1  # 线圈：0-based + 1 = 1-based
            elif mem_type == 'disinput':
                start_lookup = start_addr + 10001  # 离散输入：0-based + 10001 = 1-based
            elif mem_type == 'inputreg':
                start_lookup = start_addr + 30001  # 输入寄存器：0-based + 30001 = 1-based
            elif mem_type == 'holdreg':
                start_lookup = start_addr + 40001  # 保持寄存器：0-based + 40001 = 1-based
            else:
                return False, None, None
            
            # 检查所有地址是否都在映射中
            for i in range(qty):
                lookup_addr = start_lookup + i
                if lookup_addr not in reverse_map:
                    return False, None, None
            
            # 获取起始索引
            start_index = reverse_map[start_lookup]
            end_addr = start_addr + qty - 1
            return True, end_addr, start_index
        else:
            # 没有地址映射，使用线性映射（非XML设备）
            # 边界以实际内存长度为准（与 CModbusServer 一致），不用 memory_config 的计数——
            # 部分配置/外部内存场景下两者可能不一致，直接下标还会 KeyError
            mem_size = len(self.mem[mem_type])
            if mem_type in ['holdreg', 'inputreg']:
                mem_size = mem_size // 2
            if start_addr + qty > mem_size:
                return False, None, None
            return True, start_addr + qty - 1, start_addr

    def _get_modbus_response(self, func_code, func_data):
        """获取Modbus响应数据（支持地址映射）"""
        try:
            # 确定内存类型并更新内存
            if func_code in [1, 5, 15]:
                mem_type = 'coils'
            elif func_code in [2]:
                mem_type = 'disinput'
            elif func_code in [4]:
                mem_type = 'inputreg'
            elif func_code in [3, 6, 16]:
                mem_type = 'holdreg'
            else:
                mem_type = None

            # 根据全局计时器更新内存（延迟更新策略）
            if mem_type:
                self._update_memory_if_needed(mem_type)

            if func_code == 1:  # 读取线圈
                start_addr = struct.unpack('>H', func_data[0:2])[0]
                qty = struct.unpack('>H', func_data[2:4])[0]

                # 地址范围检查
                valid, end_addr, start_index = self._check_addr_range('coils', start_addr, qty)
                if not valid:
                    return None

                # 收集所有要读取的值（& 0x01 掩码，守则 3.2：异常字节不得污染相邻位）
                values = bytearray(qty)
                for i in range(qty):
                    index = self._modbus_addr_to_index('coils', start_addr + i)
                    if index is not None:
                        values[i] = self.mem['coils'][index] & 0x01

                byte_count = (qty + 7) // 8  # 计算需要的字节数
                result = bytearray()
                for i in range(byte_count):
                    byte_val = 0
                    for j in range(8):
                        if i * 8 + j < len(values):
                            byte_val |= (values[i * 8 + j] << j)
                    result.append(byte_val)
                return struct.pack('B', byte_count) + bytes(result)

            elif func_code == 2:  # 读取离散输入
                start_addr = struct.unpack('>H', func_data[0:2])[0]
                qty = struct.unpack('>H', func_data[2:4])[0]

                # 地址范围检查
                valid, end_addr, start_index = self._check_addr_range('disinput', start_addr, qty)
                if not valid:
                    return None

                # 收集所有要读取的值（& 0x01 掩码，守则 3.2）
                values = bytearray(qty)
                for i in range(qty):
                    index = self._modbus_addr_to_index('disinput', start_addr + i)
                    if index is not None:
                        values[i] = self.mem['disinput'][index] & 0x01

                byte_count = (qty + 7) // 8  # 计算需要的字节数
                result = bytearray()
                for i in range(byte_count):
                    byte_val = 0
                    for j in range(8):
                        if i * 8 + j < len(values):
                            byte_val |= (values[i * 8 + j] << j)
                    result.append(byte_val)
                return struct.pack('B', byte_count) + bytes(result)

            elif func_code == 3:  # 读取保持寄存器（大端，每个寄存器2字节）
                start_addr = struct.unpack('>H', func_data[0:2])[0]
                qty = struct.unpack('>H', func_data[2:4])[0]  # 寄存器数量

                # 地址范围检查
                valid, end_addr, start_index = self._check_addr_range('holdreg', start_addr, qty)
                if not valid:
                    return None

                # 收集所有要读取的值
                byte_count = qty * 2
                values = bytearray(byte_count)
                offset = 0
                for i in range(qty):
                    index = self._modbus_addr_to_index('holdreg', start_addr + i)
                    if index is not None:
                        values[offset:offset + 2] = self.mem['holdreg'][index * 2:index * 2 + 2]
                    offset += 2

                return struct.pack('B', byte_count) + bytes(values)

            elif func_code == 4:  # 读取输入寄存器（大端，每个寄存器2字节）
                start_addr = struct.unpack('>H', func_data[0:2])[0]
                qty = struct.unpack('>H', func_data[2:4])[0]  # 寄存器数量

                # 地址范围检查
                valid, end_addr, start_index = self._check_addr_range('inputreg', start_addr, qty)
                if not valid:
                    return None

                # 收集所有要读取的值
                byte_count = qty * 2
                values = bytearray(byte_count)
                offset = 0
                for i in range(qty):
                    index = self._modbus_addr_to_index('inputreg', start_addr + i)
                    if index is not None:
                        values[offset:offset + 2] = self.mem['inputreg'][index * 2:index * 2 + 2]
                    offset += 2

                return struct.pack('B', byte_count) + bytes(values)

            elif func_code == 5:  # 写单个线圈
                start_addr = struct.unpack('>H', func_data[0:2])[0]

                # 地址范围检查
                valid, end_addr, start_index = self._check_addr_range('coils', start_addr, 1)
                if not valid:
                    return None

                value = struct.unpack('>H', func_data[2:4])[0]
                # 线圈值只保存0或1，1个线圈=1bit
                index = self._modbus_addr_to_index('coils', start_addr)
                if index is not None:
                    self.mem['coils'][index] = 1 if value == 0xff00 else 0
                return func_data  # 返回原值作为响应

            elif func_code == 6:  # 写单个寄存器（大端，每个寄存器2字节）
                start_addr = struct.unpack('>H', func_data[0:2])[0]

                # 地址范围检查
                valid, end_addr, start_index = self._check_addr_range('holdreg', start_addr, 1)
                if not valid:
                    return None

                value = struct.pack('>H', struct.unpack('>H', func_data[2:4])[0])
                index = self._modbus_addr_to_index('holdreg', start_addr)
                if index is not None:
                    self.mem['holdreg'][index * 2:index * 2 + 2] = value
                return func_data  # 返回原值作为响应

            elif func_code == 15:  # 写多个线圈（1个线圈=1bit）
                start_addr = struct.unpack('>H', func_data[0:2])[0]
                qty = struct.unpack('>H', func_data[2:4])[0]

                # 地址范围检查
                valid, end_addr, start_index = self._check_addr_range('coils', start_addr, qty)
                if not valid:
                    return None

                byte_count = func_data[4]
                values = func_data[5:5 + byte_count]
                for i in range(qty):
                    index = self._modbus_addr_to_index('coils', start_addr + i)
                    if index is not None:
                        byte_idx = i // 8
                        bit_idx = i % 8
                        if byte_idx < len(values):
                            self.mem['coils'][index] = (values[byte_idx] >> bit_idx) & 0x01
                return func_data[:4]

            elif func_code == 16:  # 写多个寄存器（大端，每个寄存器2字节）
                start_addr = struct.unpack('>H', func_data[0:2])[0]
                qty = struct.unpack('>H', func_data[2:4])[0]  # 寄存器数量

                # 地址范围检查
                valid, end_addr, start_index = self._check_addr_range('holdreg', start_addr, qty)
                if not valid:
                    return None

                byte_count = func_data[4]  # 字节计数 = qty * 2
                values = func_data[5:5 + byte_count]
                offset = 0
                for i in range(qty):
                    index = self._modbus_addr_to_index('holdreg', start_addr + i)
                    if index is not None:
                        self.mem['holdreg'][index * 2:index * 2 + 2] = values[offset:offset + 2]
                    offset += 2
                return func_data[:4]

            else:
                return None

        except Exception as e:
            # 记日志后原样抛出：process_frames 会把它映射成 0x04（服务器故障）。
            # 原来吞掉返回 None，上层统一按 0x02（非法地址）回给客户端——
            # 真正的故障（索引越界/内存损坏等）被误报成"地址错了"，误导测试结论
            logger.error(f"Modbus请求处理内部异常(func={func_code}): {e}")
            raise

__all__ = [n for n in list(globals()) if not n.startswith('__')]
