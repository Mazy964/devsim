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
from modbus_dispatch import ScapyTCPConnection
from dhcp_client import CDHCPClient, _CLIENTS_BY_MAC


def _env_int(name, default, minimum=1):
    """读整型环境变量（与 virtual_net/delay_pool 同款风格）；非法值回落默认。"""
    try:
        return max(minimum, int(str(os.environ.get(name, '')).strip() or default))
    except (TypeError, ValueError):
        return default


# ---- TCP 连接治理（2026-11-20 双网关卡双链接）----
# 双卡热备时同一台从站常态占用 2 条连接（左右两张网关卡各一条），其余名额留给
# 重连残留周转。上限可用 CM941SIM_MAX_CONNECTIONS 调整；**设成 1 即"单链接从站"
# 负对照**（第二张卡的 SYN 一律被 RST，用于验收对比）。
MAX_CONNECTIONS = _env_int('CM941SIM_MAX_CONNECTIONS', 4)
# "同卡残留"的逐出阈值：只有与**新 SYN 同 client_ip（同一张网关卡）**、空闲超过它
# 且无在途响应的连接才可被逐出；另一张卡的连接永远不参与逐出 —— 备卡连接
# "合法静默"（零流量、无 keepalive）是双卡热备的常态，不能拿 idle 当死连接。
IDLE_EVICT_SECONDS = _env_int('CM941SIM_IDLE_EVICT', 120)


class CDHCPModbusServer:
    """DHCP类型的ModbusTCP从站服务器"""
    
    def __init__(self, interface, mac_address=None, port=502, lease_time=86400, device_name=None, memory_config=None, device_mem=None, renew_mode='protocol'):
        """
        初始化DHCP Modbus服务器
        :param interface: 网络接口名称
        :param mac_address: 指定MAC地址，如未指定则自动生成
        :param port: ModbusTCP端口，默认502
        :param lease_time: DHCP租约时间（秒）
        :param device_name: 设备名称（ASCII码，最长16字节），用于DHCP option 61
        :param memory_config: Modbus内存配置，格式为{'coils': count, 'disinput': count, 'inputreg': count, 'holdreg': count}
        :param device_mem: 设备内存对象（dict格式），如果传入则直接使用，不创建新的内存
        :param renew_mode: 续约模式，'protocol'=严格DHCP协议，'config'=使用GUI配置时间
        """
        self.interface = interface
        self.mac_address = mac_address
        self.port = port
        self.lease_time = lease_time
        self.device_name = device_name
        self.renew_mode = renew_mode

        # 2026-09-20：DHCP 一拿到 IP 就置位这个事件，让 _monitor_dhcp 立刻起 Modbus 服务器
        # （取代它原来固定 5s 轮询 —— 那是"设备未就绪窗口"里 0~5s 的那一段）
        self._ip_event = threading.Event()
        # 创建DHCP客户端
        self.dhcp_client = CDHCPClient(interface, mac_address, lease_time, device_name, renew_mode,
                                       on_ip_ready=self._ip_event.set)
        _CLIENTS_BY_MAC[str(mac_address).upper().replace('-', ':')] = self.dhcp_client   # S389B: 创建处注册（可续租定位）

        # Modbus服务器相关（基于scapy）
        self.connections = {}  # (client_ip, client_port) -> ScapyTCPConnection
        self.clientmap = {}  # 客户端地址到连接对象的映射，兼容静态IP设备的接口
        self.conn_lock = threading.Lock()
        self.sniff_thread = None
        self.arp_thread = None
        self.monitor_thread = None
        self._sniff_stop = threading.Event()   # 通知本设备嗅探线程退出（见 _stop_sniffers）
        self._stop_event = threading.Event()   # 设备级停止信号：让监控线程的睡眠可被立刻打断
        self._registered = None                # 在共享嗅探器里的注册 (ip, port)，见 virtual_net.py
        self._arp_mac = None
        self.is_running = False
        self.id = uuid.uuid4()
        self.timeout = 0.0    # 响应延迟时间（秒）
        self.timesticky = 0.0 # 粘包等待时间（秒）

        # 设备内存（如果传入则直接使用）
        self.device_mem = device_mem

        # Modbus内存配置（使用传入的配置或默认最大配置）
        if memory_config is None:
            self.memory_config = {
                'coils': 10000,
                'disinput': 20000,
                'inputreg': 10000,
                'holdreg': 10000
            }
        else:
            self.memory_config = memory_config

    def set_memory_config(self, memory_config):
        """设置Modbus内存配置"""
        self.memory_config = memory_config

    def set_device_mem(self, device_mem):
        """设置设备内存对象"""
        self.device_mem = device_mem
        
    def _add_ip_to_interface(self, ip, subnet_mask=None):
        """将IP地址添加到网络接口（Windows使用netsh）"""
        if platform.system() != "Windows":
            return False
        
        if subnet_mask is None:
            subnet_mask = "255.255.255.0"
        
        try:
            # 首先检查IP是否已存在
            result = syscmd.run(['netsh', 'interface', 'ip', 'show', 'addresses', self.interface],
                                  capture_output=True, text=True, encoding='gbk', errors='ignore')

            if ip in result.stdout:
                return True

            # 添加IP地址到接口
            cmd = ['netsh', 'interface', 'ip', 'add', 'address',
                   self.interface, ip, subnet_mask]
            result = syscmd.run(cmd, capture_output=True, text=True, encoding='gbk', errors='ignore')

            if result.returncode == 0:
                return True
            else:
                return False

        except Exception as e:
            return False
    
    def _remove_ip_from_interface(self, ip):
        """从网络接口移除IP地址"""
        if platform.system() != "Windows":
            return False
        
        try:
            cmd = ['netsh', 'interface', 'ip', 'delete', 'address',
                   self.interface, ip]
            result = syscmd.run(cmd, capture_output=True, text=True, encoding='gbk', errors='ignore')

            if result.returncode == 0:
                return True
            else:
                return False

        except Exception as e:
            return False

    def _start_modbus_server(self):
        """启动ModbusTCP服务器（基于scapy）"""
        ip = self.dhcp_client.get_ip()
        if not ip:
            return False

        mac = self.dhcp_client.get_mac()
        if not mac:
            return False

        # 【重要】不要将虚拟IP绑定到真实网卡
        # DHCP+ModbusTCP设备是完全虚拟的，通过scapy自组包实现通信
        # 绑定IP会导致ARP冲突，客户端会查询到真实网卡MAC而非虚拟MAC

        try:
            # 换 IP / 重复启动时先注销旧注册，避免旧 IP 还继续应答
            self._stop_sniffers()
            self._sniff_stop = threading.Event()

            # 发给 ARP 应答线程用（共享嗅探器直接回调本设备，不再各自起线程）
            self._arp_mac = mac

            # 发送免费ARP，宣告IP-MAC映射
            self._send_gratuitous_arp(ip)

            # 注册到本接口的**共享**嗅探器：ARP 与 TCP 都由它按目的 IP 分发。
            # 原来这里每台设备各起一个 ARP 嗅探 + 一个 TCP 嗅探，
            # N 台设备 = 2N 个 Npcap 句柄，且每包 O(N) 次回调（见 virtual_net.py 说明）。
            get_dispatcher(self.interface).register(ip, mac, self.port, self)
            self._registered = (ip, self.port)
            logger.info(f"ModbusTCP服务器已启动: {ip}:{self.port}, MAC: {mac}")
            return True
        except Exception as e:
            logger.error(f"启动ModbusTCP服务器失败({ip}:{self.port}): {e}")
            return False

    def _stop_sniffers(self):
        """
        注销本设备在共享嗅探器里的注册。

        优化点（历史）：原来两个循环是 `sniff(..., store=0)` 一次性阻塞到底，只在回调里
        判断 `self.is_running` 来决定"不响应"，线程本身**永远不会退出**，Npcap 句柄也不释放；
        反复停止/启动设备会堆积线程与抓包句柄，现场日志里的
        `Error opening adapter: 系统资源不足` / `句柄无效` 就属于这类资源耗尽。

        现在嗅探器是**每接口/每端口共享**的（见 virtual_net.py），本方法只把自己从
        注册表摘掉；最后一个设备注销时共享嗅探器会自行关闭并释放句柄。
        """
        if getattr(self, '_sniff_stop', None) is not None:
            self._sniff_stop.set()
        registered = getattr(self, '_registered', None)
        if registered is not None:
            self._registered = None
            try:
                release_dispatcher(self.interface, registered[0], registered[1])
            except Exception as e:
                logger.error(f"注销共享嗅探器失败({self.interface}): {e}")
        # 兼容旧字段（不再有独立线程，保持为 None 便于外部检查）
        self.arp_thread = None
        self.sniff_thread = None

    # ------------------------------------------------------------ 共享嗅探器的回调
    def respond_arp(self, packet, mac):
        """应答 ARP 请求（由共享嗅探器按目标 IP 分发调用）"""
        from scapy.layers.l2 import ARP
        arp_response = Ether(src=mac, dst=packet[Ether].src) / \
            ARP(pdst=packet[ARP].psrc, hwdst=packet[ARP].hwsrc,
                psrc=packet[ARP].pdst, hwsrc=mac, op=2)      # op=2 = ARP 响应
        safe_sendp(arp_response, iface=self.interface, verbose=False)

    def respond_icmp(self, packet, mac):
        """应答 **ICMP echo 请求**（由共享嗅探器按目标 IP 分发调用）。

        S385（BUG-032547）离线探活 = ARP 解析 + **ICMP echo**：测试环境若不回 PING，
        网关会把**全部**条目判成离线（2026-10-09 台面实测 `rx=0` ⇒ `off=100`）。
        回包格式按 RFC 792：type=0 / code=0，id/seq 原样回填，payload 原样带回。
        """
        from scapy.layers.inet import ICMP, IP
        if ICMP not in packet or IP not in packet:
            return
        payload = bytes(packet[ICMP].payload)
        reply = Ether(src=mac, dst=packet[Ether].src) / \
            IP(src=packet[IP].dst, dst=packet[IP].src, ttl=64) / \
            ICMP(type=0, code=0, id=packet[ICMP].id, seq=packet[ICMP].seq) / payload
        safe_sendp(reply, iface=self.interface, verbose=False)

    def _send_rst(self, packet, mac):
        """
        对无法投递的入站 TCP 包回规范 RST（RST+ACK），让对端协议栈立即断开，
        而不是挂到 connect/重传超时。

        要点（对照旧实现 `TCP(flags='R', seq=0)` 被现代协议栈直接丢弃的问题）：
        - Ether 必须填 src=虚拟MAC，否则 scapy 会填宿主机真实MAC，对端可能对不上；
        - 带 ACK 位，确认号 = 对端seq + 段长（SYN/FIN 各占一个序号），
          这是 RFC 793 对"非ACK段"的规范 RST 形式，对端才会认可；
        - 收到 RST 绝不回 RST（防 RST 对发）。
        """
        tcp = packet[TCP]
        if tcp.flags & 0x04:  # 不对 RST 回 RST
            return
        seg_len = len(tcp_payload_bytes(packet))   # 只算真实负载，Padding 不算（否则确认号多出几字节）
        if tcp.flags & 0x02:  # SYN 占一个序号
            seg_len += 1
        if tcp.flags & 0x01:  # FIN 占一个序号
            seg_len += 1
        rst = (Ether(src=mac, dst=packet[Ether].src) /
               IP(src=packet[IP].dst, dst=packet[IP].src) /
               TCP(sport=tcp.dport, dport=tcp.sport, flags='RA',
                   seq=0, ack=(tcp.seq + seg_len) & 0xFFFFFFFF))
        safe_sendp(rst, iface=self.interface, verbose=False)

    def handle_tcp_packet(self, packet, mac):
        """
        处理本设备虚拟 IP 上的 Modbus TCP 报文
        （由共享嗅探器按目的 IP 分发调用；逻辑与原 _tcp_sniff_loop 的回调一致）
        """
        if not self.is_running or self._sniff_stop.is_set():
            return

        tcp = packet[TCP]
        ip = packet[IP].dst
        port = self.port

        client_ip = packet[IP].src
        client_port = tcp.sport
        conn_key = (client_ip, client_port)

        # 检查是否是新的SYN连接请求（连接上限/逐出阈值见模块级 MAX_CONNECTIONS /
        # IDLE_EVICT_SECONDS，均可用环境变量覆盖；默认 4 条、120s）
        if tcp.flags & 0x02:  # SYN
            need_rst = False
            with self.conn_lock:
                existing = self.connections.get(conn_key)
                if existing is not None:
                    # 同一四元组的 SYN：要区分"SYN 重传"和"对端重开连接（四元组复用）"：
                    #   - 重传：SYN 序号与握手时相同且连接没关闭 → 原样重发 SYN-ACK；
                    #   - 复用：序号不同（或旧连接已关闭）→ 旧连接的 ack/expected_seq 已经过期，
                    #     再重发就是"确认号属于上一轮"的 SYN-ACK，lwIP 会按规范回 RST
                    #     （实测 41 次，见 capture2 分析报告 §2），必须丢掉旧连接重新握手。
                    same_attempt = (getattr(existing, 'client_seq', None) == tcp.seq
                                    and not getattr(existing, 'closed', False))
                    if same_attempt:
                        existing.resend_syn_ack()
                        return
                    logger.info(f"四元组复用，重建连接: {conn_key}"
                                f"（旧 client_seq={getattr(existing, 'client_seq', None)}"
                                f" 新 seq={tcp.seq}）")
                    stale = self.connections.pop(conn_key)
                    stale.close_connection(reason='四元组复用')
                    self.clientmap.pop(conn_key, None)
                # 连接数达上限时，只在**与新 SYN 同 client_ip（同一张网关卡）**的连接里
                # 逐出 stale 残留（对端异常断开又没发 FIN/RST 的场景），逐出几个算几个、
                # 腾出一个名额即停；**另一张卡的连接一律不逐** —— 备卡连接"合法静默"
                # （零流量）是双卡热备常态，拿 idle 当死连接会在切换前把新 master 误杀。
                if len(self.connections) >= MAX_CONNECTIONS:
                    now = time.time()
                    stale_keys = [k for k, c in self.connections.items()
                                  if k[0] == client_ip
                                  and (getattr(c, 'closed', False)
                                       or (now - c.last_active > IDLE_EVICT_SECONDS
                                           and not c.has_inflight()))]
                    for k in stale_keys:
                        if len(self.connections) < MAX_CONNECTIONS:
                            break
                        evicted = self.connections.pop(k)
                        self.clientmap.pop(k, None)
                        idle_s = now - evicted.last_active
                        # 统一清理粘包/延迟定时器并置 closed（避免 Timer 在连接死后还发包）
                        evicted.close_connection(reason='同卡残留逐出')
                        # 逐出时主动回 RST：固件下次用到这个四元组会立刻感知并重连，
                        # 而不是等到切换后的第一次输出才撞"未知四元组 RST"（每台白断 2~4s）
                        try:
                            evicted.send_packet(flags='RA')
                        except Exception:
                            pass
                        logger.info(f"连接数已满，逐出同卡({client_ip})残留连接: {k}"
                                    f"（idle={idle_s:.0f}s，已发RST）")
                if len(self.connections) >= MAX_CONNECTIONS:
                    need_rst = True
                else:
                    # 使用设备内存（如果存在），否则使用memory_config创建新内存
                    conn = ScapyTCPConnection(client_ip, client_port, ip, port,
                                              self.interface, mac,
                                              self.memory_config, self.device_mem)
                    conn.timeout = self.timeout
                    conn.timesticky = self.timesticky
                    conn.handle_syn(packet)
                    self.connections[conn_key] = conn
                    self.clientmap[conn_key] = conn  # 同步到clientmap
            if need_rst:
                # 仍然满：回规范RST（带src MAC与ACK位），让对端立即失败而不是挂到超时
                self._send_rst(packet, mac)
            return

        # 处理已建立的连接
        elif conn_key in self.connections:
            conn = self.connections[conn_key]
            # 任何来自该四元组的报文（含纯 ACK、重传）都是"对端还活着"的证据：
            # 空闲计时看"最后一次有任何迹象"的时刻，不再只看"最后一次有数据"的时刻。
            conn.last_active = time.time()

            if tcp.flags & 0x04:  # RST：对端要求立即断开，清理连接
                # 统一清理：粘包缓冲先发出，粘包/延迟定时器全部停掉并置 closed，
                # 否则在途 Timer 到点还会向这个已删除的连接发包
                conn.close_connection(reason='对端RST')
                with self.conn_lock:
                    self.connections.pop(conn_key, None)
                    self.clientmap.pop(conn_key, None)
            elif tcp.flags & 0x01:  # FIN
                conn.handle_fin(packet)
                with self.conn_lock:
                    # 上面的成员检查在锁外，期间可能被监控/停止线程清表：
                    # 用 pop 带默认值，避免 del 抛 KeyError 到嗅探线程
                    self.connections.pop(conn_key, None)
                    self.clientmap.pop(conn_key, None)
            elif tcp_payload_bytes(packet):  # 有真实数据（纯 ACK 的 Padding 不算，见 tcp_payload_bytes）
                conn.handle_data(packet)

        else:
            # 未知四元组的非SYN包（连接已关闭后的迟到包/重传等）：
            # 绝不能转给同IP的其他连接（会串会话、污染别的连接的分帧器），
            # 按RFC 793回规范RST让对端立即断开
            self._send_rst(packet, mac)

    def _send_gratuitous_arp(self, ip, offline=False):
        """发送免费ARP，主动宣告IP-MAC映射"""
        from scapy.layers.l2 import ARP
        
        try:
            # 构造免费ARP包（广播）
            gratuitous_arp = Ether(src=self.dhcp_client.get_mac(), dst='ff:ff:ff:ff:ff:ff') / \
                            ARP(pdst=ip, psrc=ip, hwsrc=self.dhcp_client.get_mac(), op=1)

            safe_sendp(gratuitous_arp, iface=self.interface, verbose=False)
        except Exception as e:
            pass

    def _monitor_dhcp(self):
        """
        监控DHCP状态，IP变化时重启Modbus服务器。

        优化点：原来 IP 变化/丢失时只清空连接表，**不停止旧 IP 的 ARP/TCP 嗅探线程**：
        - 旧线程继续用旧 IP 应答，设备会同时响应新旧两个地址；
        - 每换一次 IP 就多堆积两个线程与两个 Npcap 句柄。
        现在 IP 变化或丢失时先 `_stop_sniffers()`，置 modbus_running=False，
        等拿到新 IP 再由下面重新启动一套干净的嗅探线程。
        """
        modbus_running = False
        previous_ip = None

        while self.is_running and not self._stop_event.is_set():
            current_ip = self.dhcp_client.get_ip()

            # 检查IP是否变化
            ip_changed = False
            if current_ip != previous_ip:
                ip_changed = True
                previous_ip = current_ip

            # IP 变化或丢失：先停掉旧 IP 的嗅探，并清理连接
            if ip_changed:
                self._stop_sniffers()
                modbus_running = False
                with self.conn_lock:
                    # 清表前统一关闭各连接：否则它们的粘包/延迟定时器还会向旧IP发包
                    for conn in self.connections.values():
                        conn.close_connection(reason='IP变化')
                    self.connections.clear()
                    self.clientmap.clear()

            # 如果IP可用但Modbus服务器未运行，则启动
            if current_ip and not modbus_running:
                if self._start_modbus_server():
                    modbus_running = True

            # 可中断睡眠（2026-09-20 改）：① stop() 立刻退出；② DHCP 拿到 IP 的事件
            # 立刻唤醒（事件驱动）；③ 兜底每 0.5s 轻量复查一次。原来是固定 5s 轮询，
            # 那就是"设备未就绪窗口"里 0~5s 的那一段（session28：15:40:46~49 拿到租约，
            # Modbus 服务器却要等下一次轮询才起）。循环体只有属性读取与比较，0.5s 一次很轻。
            if self._ip_event.wait(0.5):
                self._ip_event.clear()
            
    def _stop_modbus_server(self):
        """停止ModbusTCP服务器"""
        # 获取虚拟IP用于发送下线通知
        ip = self.dhcp_client.get_ip()

        # 先停掉 ARP 响应与 TCP 嗅探线程（释放 Npcap 句柄，见 _stop_sniffers 说明）
        self._stop_sniffers()

        with self.conn_lock:
            # 关闭所有连接（统一清理：粘包缓冲先发出，粘包/延迟定时器停掉并置 closed）
            for conn in self.connections.values():
                try:
                    conn.close_connection(reason='设备停止')
                    conn.send_packet(flags='FA')
                except Exception:
                    pass
            self.connections.clear()
            self.clientmap.clear()

        # 发送免费ARP通知客户端虚拟IP已失效
        if ip:
            self._send_gratuitous_arp(ip, offline=True)
            
    def start(self):
        """启动DHCP Modbus服务器"""
        self._stop_event.clear()
        self.is_running = True

        # 启动DHCP客户端（内部启动请求线程 + 续约线程）
        self.dhcp_client.start()

        # 启动监控线程（保存引用，停止时可安全回收）
        self.monitor_thread = threading.Thread(target=self._monitor_dhcp, daemon=True)
        self.monitor_thread.start()

        logger.info(f"DHCP Modbus服务器已启动，接口: {self.interface}")

    def stop(self):
        """停止DHCP Modbus服务器"""
        # 分段计时：批量停止"越到后面越慢"要能看出是哪一段吃掉的（见 docs/源码优化说明.md §9.38）
        _t0 = time.time()
        # 先置停止信号：监控线程在可中断睡眠里，立刻退出（见 _monitor_dhcp）
        self._stop_event.set()
        self.is_running = False

        # 先停Modbus服务器：此刻 assigned_ip 还在，"下线"免费ARP发得出去
        # （原来先 dhcp_client.stop()，其内部 release_ip 把 assigned_ip 清空后，
        #  _stop_modbus_server 里永远拿不到IP，下线ARP从未发出过）
        self._stop_modbus_server()
        _t1 = time.time()

        # 停止DHCP客户端（内部安全 join 请求/续约线程，停止前发送RELEASE）
        self.dhcp_client.stop()
        _t2 = time.time()

        # 回收监控线程（原来 monitor_thread 是局部变量，无法 join，只能随 daemon 退场）
        safe_join(self.monitor_thread, timeout=6, name='DHCP状态监控')
        self.monitor_thread = None
        _t3 = time.time()

        logger.info(f"DHCP Modbus服务器已停止，接口: {self.interface}"
                    f"（耗时 {(_t3 - _t0) * 1000:.0f}ms = Modbus+嗅探 {(_t1 - _t0) * 1000:.0f}ms"
                    f" + DHCP {(_t2 - _t1) * 1000:.0f}ms + 监控join {(_t3 - _t2) * 1000:.0f}ms）")
        
    def get_modbus_server(self):
        """获取Modbus服务器实例（兼容接口，返回自身）"""
        return self
        
    def get_ip(self):
        """获取当前IP"""
        return self.dhcp_client.get_ip()
        
    def get_mac(self):
        """获取MAC地址"""
        return self.dhcp_client.get_mac()
        
    def get_device_name(self):
        """获取设备名称"""
        return self.dhcp_client.get_device_name()
        
    def set_lease_time(self, lease_time):
        """设置DHCP租约时间"""
        self.dhcp_client.set_lease_time(lease_time)
        
    def get_lease_time(self):
        """获取DHCP租约时间"""
        return self.dhcp_client.get_lease_time()
        
    def set_renew_mode(self, renew_mode):
        """设置DHCP续约模式"""
        self.renew_mode = renew_mode
        self.dhcp_client.set_renew_mode(renew_mode)
        
    def get_renew_mode(self):
        """获取DHCP续约模式"""
        return self.renew_mode
        
    def getid(self):
        """获取服务器ID"""
        return self.id
        
    # Modbus操作方法（所有连接共享内存）
    def snapshot_connections(self):
        """
        返回当前连接对象的安全快照（list 拷贝），供 core 层在锁外遍历使用。

        调用方拿到的是列表副本，遍历期间连接的增删不会影响本次遍历；
        但连接对象本身是共享引用，读写其成员需自行注意线程安全。
        """
        with self.conn_lock:
            return list(self.connections.values())

    def setmemvalue(self, **kwargs):
        """设置寄存器值"""
        blocktype = kwargs.get('blocktype', None)
        if blocktype is None:
            return
            
        with self.conn_lock:
            # 更新所有连接的内存
            for conn in self.connections.values():
                try:
                    self._set_connection_mem(conn, **kwargs)
                except ValueError as e:
                    # 越界等参数错误不能吞：记日志并向上抛，让调用方知道写入失败
                    logger.error(f"设置寄存器值失败: {e}")
                    raise
                except Exception:
                    pass
                    
    def getmemvalue(self, **kwargs):
        """获取寄存器值（从第一个连接获取）"""
        with self.conn_lock:
            if self.connections:
                conn = next(iter(self.connections.values()))
                return self._get_connection_mem(conn, **kwargs)
        return ()
        
    def _set_connection_mem(self, conn, **kwargs):
        """设置单个连接的内存"""
        blocktype = kwargs.get('blocktype', None)
        mem = conn.mem.get(blocktype, None)
        if not mem:
            return
            
        datatype = kwargs.get('datatype', None)
        startindex = kwargs.get('startindex', None)
        datanum = kwargs.get('datanum', None)
        value = kwargs.get('value', None)
        be = kwargs.get('bigend', None)
        datalenth = 0

        if None in [mem, startindex, datanum, value, datatype, be]:
            return

        startindex = int(startindex)
        datanum = int(datanum)
        be = int(be)

        if datatype == 'bool':
            # 边界检查：越界直接抛错，不要静默写到错误位置
            if startindex < 0 or datanum < 0 or startindex + datanum > len(mem):
                raise ValueError(f"写入越界: blocktype={blocktype}, startindex={startindex}, "
                                 f"datanum={datanum}, memlen={len(mem)}")
            # 【修复】线圈值只保存0或1，保持一致性
            if value in [0, 'False', 'off', 'false', 'OFF', '0']:
                mem[startindex: startindex + datanum] = bytearray([0 for i in range(datanum)])
            else:
                mem[startindex: startindex + datanum] = bytearray([1 for i in range(datanum)])
        else:
            # 非bool：startindex 是寄存器号，乘以2才是字节偏移
            # （原来没乘，与 _get_connection_mem 的读取位置差一倍，写读的不是同一个寄存器）
            startindex *= 2
            fmt = ''
            if datatype == 'int':
                value = int(value)
                fmt = 'h' * datanum
                datalenth += 2 * datanum
            elif datatype == 'uint':
                value = int(value)
                fmt = 'H' * datanum
                datalenth += 2 * datanum
            elif datatype == 'dnt':
                value = int(value)
                fmt = 'i' * datanum
                datalenth += 4 * datanum
            elif datatype == 'udint':
                value = int(value)
                fmt = 'I' * datanum
                datalenth += 4 * datanum
            elif datatype == 'float':
                value = float(value)
                fmt = 'f' * datanum
                datalenth += 4 * datanum

            if fmt == '':
                return

            # 边界检查：越界直接抛错（bytearray 切片越界赋值会静默写到错误位置）
            if startindex < 0 or startindex + datalenth > len(mem):
                raise ValueError(f"写入越界: blocktype={blocktype}, startindex={startindex}, "
                                 f"datalenth={datalenth}, memlen={len(mem)}")

            if be > 0:
                fmt = '>' + fmt
            data = struct.pack(fmt, *list([value] * datanum))
            mem[startindex:startindex + datalenth] = data
            
    def _get_connection_mem(self, conn, **kwargs):
        """获取单个连接的内存"""
        ret = ()
        blocktype = kwargs.get('blocktype', None)
        if blocktype is None:
            return ret
            
        mem = conn.mem.get(blocktype, None)
        datatype = kwargs.get('datatype', None)
        startindex = kwargs.get('startindex', None)
        datanum = kwargs.get('datanum', None)
        be = kwargs.get('bigend', None)
        
        if None in [mem, startindex, datanum, datatype, be]:
            return ret
            
        startindex = int(startindex)
        datanum = int(datanum)
        be = int(be)

        if datatype == 'bool':
            # 边界检查：越界直接抛错
            if startindex < 0 or datanum < 0 or startindex + datanum > len(mem):
                raise ValueError(f"读取越界: blocktype={blocktype}, startindex={startindex}, "
                                 f"datanum={datanum}, memlen={len(mem)}")
            ret = tuple(map(lambda x: x > 0, mem[startindex: startindex + datanum]))
            return ret

        # 非bool：寄存器号 → 字节偏移
        startindex *= 2

        fmt = ''
        datalenth = 0
        if datatype == 'int':
            fmt = 'h' * datanum
            datalenth += 2 * datanum
        elif datatype == 'uint':
            fmt = 'H' * datanum
            datalenth += 2 * datanum
        elif datatype == 'dnt':
            fmt = 'i' * datanum
            datalenth += 4 * datanum
        elif datatype == 'udint':
            fmt = 'I' * datanum
            datalenth += 4 * datanum
        elif datatype == 'float':
            fmt = 'f' * datanum
            datalenth += 4 * datanum

        if fmt == '':
            return ret

        # 边界检查：越界直接抛错（原来切片变短后 struct.unpack 抛 struct.error，难以定位）
        if startindex < 0 or startindex + datalenth > len(mem):
            raise ValueError(f"读取越界: blocktype={blocktype}, startindex={startindex}, "
                             f"datalenth={datalenth}, memlen={len(mem)}")

        if be > 0:
            fmt = '>' + fmt
        ret = struct.unpack(fmt, mem[startindex:startindex + datalenth])
        return ret
        
    def setflag(self, flag):
        """设置标志（占位符）"""
        pass
            
    def set_timeout(self, timeout):
        """设置响应延迟时间（秒），同步到所有已建立的TCP连接"""
        self.timeout = timeout
        with self.conn_lock:
            for conn in self.connections.values():
                conn.timeout = timeout
            
    def set_timesticky(self, timesticky):
        """设置粘包等待时间（秒），同步到所有已建立的TCP连接"""
        self.timesticky = timesticky
        with self.conn_lock:
            for conn in self.connections.values():
                conn.timesticky = timesticky
            
    def setdatachangemode(self, mode=0, intval=1000):
        """设置数据变化模式（占位符）"""
        pass
        
    def export_to_xml(self, filepath):
        """
        导出设备信息为XML文件
        :param filepath: 输出文件路径
        :return: 是否成功
        """
        try:
            root = ET.Element('NIICADEVICE')
            
            # 文件头
            header = ET.SubElement(root, 'NIICAFileHeader')
            ET.SubElement(header, 'version').text = '1.0'
            ET.SubElement(header, 'revison').text = '1.0'
            ET.SubElement(header, 'Creator').text = 'NIICA'
            
            # 设备类型描述
            type_desc = ET.SubElement(root, 'NIICADEVICETypeDescription')
            
            attr_id = 0
            
            # 导出设备基础信息（静态信息，从41001开始）
            with self.conn_lock:
                # 获取第一个连接的内存作为基础
                if self.connections:
                    conn = next(iter(self.connections.values()))
                    mem = conn.mem
                else:
                    # 设备没在运行（无连接）时也要导出配置属性：优先用服务端已配置的内存
                    # （XML 设备的真实配置值就在 self.device_mem 里），没有才按地址映射造临时内存。
                    # 原来这里是写死的 1024 字节临时内存，而属性偏移从 41001 起就需要 2000+
                    # 字节，越界读出来只能是空 —— 于是"没启动的设备"导出的 XML 属性全空。
                    # 注意：CDHCPModbusServer 自身没有 mem/address_maps 属性（那是
                    # ScapyTCPConnection 连接对象的），地址映射要从 memory_config 里
                    # 各 mem_type+'_map' 重建为 build_export_memory 期望的形状
                    # （{mem_type: {'reverse_map': {...}}}，见 _export_memory_size）。
                    export_maps = {}
                    if isinstance(self.memory_config, dict):
                        for mem_type in ('coils', 'disinput', 'inputreg', 'holdreg'):
                            sub_map = self.memory_config.get(f'{mem_type}_map')
                            if isinstance(sub_map, dict):
                                export_maps[mem_type] = sub_map
                    mem = build_export_memory(self.device_mem, export_maps)
                    
                # 以下属性导出对"有无连接"都执行：原来整段误写在 else 分支里，有连接时导出的XML没有任何属性
                # 设备类型ID (41001)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'DEVICE_TYPE_ID', '设备类型ID',
                                  'STRING', 'NA', 'RO', 41001, 2, 'STATIC', 
                                  self._decode_string(mem['holdreg'], (41001-40001)*2, 4, ''))
                
                # 设备类型名称 (41003)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'DEVICE_TYPE_NAME', '设备类型名称',
                                  'STRING', 'NA', 'RO', 41003, 16, 'STATIC',
                                  self._decode_string(mem['holdreg'], (41003-40001)*2, 32, 'DHCP Modbus Device'))
                
                # 设备名称 (41087)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'DEVICE_NAME', '设备名称',
                                  'STRING', 'NA', 'RO', 41087, 16, 'STATIC',
                                  self.device_name if self.device_name else '')
                
                # 制造商ID (41019)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'DEVICE_MAN_ID', '制造商ID',
                                  'STRING', 'NA', 'RO', 41019, 4, 'STATIC',
                                  self._decode_string(mem['holdreg'], (41019-40001)*2, 8, ''))
                
                # 制造商名称 (41023)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'DEVICE_MAN_NAME', '制造商名称',
                                  'STRING', 'NA', 'RO', 41023, 64, 'STATIC',
                                  self._decode_string(mem['holdreg'], (41023-40001)*2, 128, ''))
                
                # 设备型号 (41103)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'DEVICE_MODEL', '设备型号',
                                  'STRING', 'NA', 'RO', 41103, 16, 'STATIC',
                                  'CMDB-DHCP-V1.0')
                
                # 硬件版本 (41119)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'HW_REV', '硬件版本',
                                  'STRING', 'NA', 'RO', 41119, 4, 'STATIC',
                                  '1.0')
                
                # 软件版本 (41123)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'SW_REV', '软件版本',
                                  'STRING', 'NA', 'RO', 41123, 4, 'STATIC',
                                  '1.0')
                
                # 设备描述文件版本 (41127)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'DD_REV', '设备描述文件版本',
                                  'STRING', 'NA', 'RO', 41127, 4, 'STATIC',
                                  '1.0')
                
                # 设备序列号 (41131)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'SER_NUM', '设备序列号',
                                  'STRING', 'NA', 'RO', 41131, 16, 'STATIC',
                                  str(self.id))
                
                # 制造日期 (41147)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'MANU_DATE', '制造日期',
                                  'STRING', 'NA', 'RO', 41147, 5, 'STATIC',
                                  datetime.now().strftime('%y%m%d'))
                
                # 设备位号 (40001)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'TAG_NAME', '设备位号',
                                  'STRING', 'NA', 'RW', 40001, 16, 'CONFIG',
                                  self._decode_string(mem['holdreg'], 0, 32, ''))
                
                # 安装日期 (40017)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'INSTAL_DATE', '安装日期',
                                  'STRING', 'NA', 'RW', 40017, 5, 'CONFIG',
                                  datetime.now().strftime('%y%m%d'))
                
                # 功能用途 (40022)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'SERVICE', '功能用途',
                                  'STRING', 'NA', 'RW', 40022, 32, 'CONFIG',
                                  self._decode_string(mem['holdreg'], (40022-40001)*2, 64, ''))
                
                # 安装位置 (40054)
                attr_id += 1
                self._add_attribute(type_desc, attr_id, 'LOCATION', '安装位置',
                                  'STRING', 'NA', 'RW', 40054, 32, 'CONFIG',
                                  self._decode_string(mem['holdreg'], (40054-40001)*2, 64, ''))
            
            # 输出XML文件
            tree = ET.ElementTree(root)
            ET.indent(tree, space='\t')
            tree.write(filepath, encoding='utf-8', xml_declaration=True)

            return True

        except Exception as e:
            # 不能静默失败：导出路径上的任何异常（属性缺失/编码/写盘）都要留痕
            logger.error(f"导出XML配置失败({filepath}): {e}")
            return False
    
    def _add_attribute(self, parent, attr_id, tag, description, datatype, unit, access, 
                       modbus_addr, reg_len, set_info_name, data, enum_definitions=None, bit_definitions=None):
        """添加属性节点到XML"""
        attr = ET.SubElement(parent, 'NIICAAttribute')
        ET.SubElement(attr, 'AttrID').text = str(attr_id)
        ET.SubElement(attr, 'TAG').text = tag
        ET.SubElement(attr, 'AttrDescription').text = description
        ET.SubElement(attr, 'DATATYPE').text = datatype
        ET.SubElement(attr, 'UNIT').text = unit
        ET.SubElement(attr, 'ACCESS').text = access
        ET.SubElement(attr, 'MODBUS_ADDR').text = str(modbus_addr)
        ET.SubElement(attr, 'REG_LEN').text = str(reg_len)
        ET.SubElement(attr, 'SetInfoName').text = set_info_name
        ET.SubElement(attr, 'DATA').text = str(data) if data is not None else ''
        
        # 添加枚举定义（如果有）
        if enum_definitions:
            enum_def = ET.SubElement(attr, 'EnumDefinitions')
            for idx, value in enum_definitions.items():
                item = ET.SubElement(enum_def, 'Item')
                item.set('index', str(idx))
                item.text = value
        
        # 添加位定义（如果有，用于UINT16-BIT类型）
        if bit_definitions:
            bit_def = ET.SubElement(attr, 'BitDefinitions')
            for idx, value in bit_definitions.items():
                item = ET.SubElement(bit_def, 'Item')
                item.set('index', str(idx))
                item.text = value
    
    def _decode_string(self, mem, offset, length, default=''):
        """安全地解码字节数组为字符串"""
        try:
            if offset + length <= len(mem):
                data = mem[offset:offset + length]
                # 尝试解码为ASCII，忽略错误
                return data.decode('ascii', errors='ignore').rstrip('\x00')
        except Exception:
            pass
        return default
    
    @staticmethod
    @staticmethod
    def _calculate_memory_config_from_attributes(attributes):
        """
        根据属性列表计算所需的内存配置（优化版，支持地址映射）
        :param attributes: 属性列表
        :return: 内存配置字典 {memory_type: count, address_map, reverse_map}
        """
        # 收集每个内存类型实际使用的所有寄存器地址
        addresses_map = {
            'coils': [],
            'disinput': [],
            'inputreg': [],
            'holdreg': []
        }
        
        for attr in attributes:
            if 'modbus_addr' not in attr or 'reg_len' not in attr:
                continue
            
            modbus_addr = attr['modbus_addr']
            reg_len = attr['reg_len']
            
            # 根据Modbus地址范围确定内存类型
            # 00001-09999: 线圈
            if 1 <= modbus_addr <= 9999:
                for i in range(reg_len):
                    addresses_map['coils'].append(modbus_addr + i)
            
            # 10001-19999: 离散输入
            elif 10001 <= modbus_addr <= 19999:
                for i in range(reg_len):
                    addresses_map['disinput'].append(modbus_addr + i)
            
            # 30001-39999: 输入寄存器
            elif 30001 <= modbus_addr <= 39999:
                for i in range(reg_len):
                    addresses_map['inputreg'].append(modbus_addr + i)
            
            # 40001-49999: 保持寄存器
            elif 40001 <= modbus_addr <= 49999:
                for i in range(reg_len):
                    addresses_map['holdreg'].append(modbus_addr + i)
        
        # 创建地址映射
        memory_config = {
            'coils': 0, 'disinput': 0, 'holdreg': 0, 'inputreg': 0,
            'coils_map': {}, 'disinput_map': {}, 'holdreg_map': {}, 'inputreg_map': {}
        }
        
        for mem_type in ['coils', 'disinput', 'inputreg', 'holdreg']:
            addresses = addresses_map[mem_type]
            
            if addresses:
                # 去重并排序
                addresses = sorted(list(set(addresses)))
                memory_config[f'{mem_type}_map']['addresses'] = addresses
                memory_config[f'{mem_type}_map']['count'] = len(addresses)
                
                # 创建地址映射：索引 -> Modbus地址
                # 反向映射：Modbus地址 -> 索引
                memory_config[f'{mem_type}_map']['address_map'] = {i: addr for i, addr in enumerate(addresses)}
                memory_config[f'{mem_type}_map']['reverse_map'] = {addr: i for i, addr in enumerate(addresses)}
                
                # 更新count
                memory_config[mem_type] = len(addresses)
            else:
                # 没有该类型的寄存器
                memory_config[mem_type] = 0
                memory_config[f'{mem_type}_map'] = {
                    'addresses': [],
                    'count': 0,
                    'address_map': {},
                    'reverse_map': {}
                }
        
        return memory_config
    
    @staticmethod
    def import_from_xml(filepath):
        """
        从XML文件导入设备配置
        :param filepath: XML文件路径
        :return: 配置字典，包含设备基础信息和内存配置
        """
        try:
            tree = ET.parse(filepath)
            root = tree.getroot()
            
            config = {
                'device_info': {},
                'memory_config': {},
                'attributes': []
            }
            
            # 解析文件头
            header = root.find('NIICAFileHeader')
            if header is not None:
                version = header.find('version')
                if version is not None:
                    config['device_info']['version'] = version.text

                revison = header.find('revison')
                if revison is not None:
                    config['device_info']['revison'] = revison.text

                creator = header.find('Creator')
                if creator is not None:
                    config['device_info']['creator'] = creator.text
            
            # 解析属性
            type_desc = root.find('NIICADEVICETypeDescription')
            if type_desc is not None:
                for attr in type_desc.findall('NIICAAttribute'):
                    attr_info = {}
                    
                    attr_id = attr.find('AttrID')
                    if attr_id is not None:
                        attr_info['attr_id'] = attr_id.text
                    
                    tag = attr.find('TAG')
                    if tag is not None:
                        attr_info['tag'] = tag.text
                    
                    description = attr.find('AttrDescription')
                    if description is not None:
                        attr_info['description'] = description.text
                    
                    datatype = attr.find('DATATYPE')
                    if datatype is not None:
                        attr_info['datatype'] = datatype.text
                    
                    unit = attr.find('UNIT')
                    if unit is not None:
                        attr_info['unit'] = unit.text
                    
                    access = attr.find('ACCESS')
                    if access is not None:
                        attr_info['access'] = access.text
                    
                    modbus_addr = attr.find('MODBUS_ADDR')
                    if modbus_addr is not None:
                        addr = int(modbus_addr.text)
                        attr_info['modbus_addr'] = addr
                    
                    reg_len = attr.find('REG_LEN')
                    if reg_len is not None:
                        length = int(reg_len.text)
                        attr_info['reg_len'] = length
                    
                    set_info_name = attr.find('SetInfoName')
                    if set_info_name is not None:
                        attr_info['set_info_name'] = set_info_name.text
                    
                    data = attr.find('DATA')
                    if data is not None:
                        attr_info['data'] = data.text
                    
                    # 解析枚举定义
                    enum_def = attr.find('EnumDefinitions')
                    if enum_def is not None:
                        enum_dict = {}
                        for item in enum_def.findall('Item'):
                            idx = item.get('index')
                            if idx is not None:
                                enum_dict[int(idx)] = item.text
                        attr_info['enum_definitions'] = enum_dict
                    
                    # 解析位定义（UINT16-BIT类型使用）
                    bit_def = attr.find('BitDefinitions')
                    if bit_def is not None:
                        bit_dict = {}
                        for item in bit_def.findall('Item'):
                            idx = item.get('index')
                            if idx is not None:
                                bit_dict[int(idx)] = item.text
                        attr_info['bit_definitions'] = bit_dict
                    
                    config['attributes'].append(attr_info)
                    
                    # 提取关键设备信息
                    if 'tag' in attr_info:
                        tag_name = attr_info['tag']
                        if tag_name == 'DEVICE_NAME' and attr_info.get('data'):
                            config['device_info']['device_name'] = attr_info['data']
                        elif tag_name == 'DEVICE_TYPE_NAME':
                            config['device_info']['device_type_name'] = attr_info.get('data', 'Unknown')
                        elif tag_name == 'DEVICE_TYPE_ID':
                            config['device_info']['device_type_id'] = attr_info.get('data', '')
            
            # 根据属性计算内存配置
            config['memory_config'] = CDHCPModbusServer._calculate_memory_config_from_attributes(config['attributes'])

            return config

        except Exception as e:
            # 解析失败（文件损坏/字段非法）必须记日志，否则用户只知道"导入没反应"
            logger.error(f"导入XML配置失败({filepath}): {e}")
            return None
    
    def apply_xml_config(self, config):
        """
        应用XML配置到设备
        :param config: 从XML导入的配置
        :return: 是否成功
        """
        try:
            if not config or 'attributes' not in config:
                return False

            with self.conn_lock:
                # 获取第一个连接的内存（如果没有连接，不应用）
                if not self.connections:
                    return False
                
                conn = next(iter(self.connections.values()))
                mem = conn.mem
                
                # 第一步：计算需要的内存大小并扩展
                max_inputreg_addr = 0
                max_holdreg_addr = 0
                max_coils_addr = 0
                max_disinput_addr = 0
                
                for attr in config['attributes']:
                    if 'modbus_addr' not in attr or 'reg_len' not in attr:
                        continue
                    
                    modbus_addr = attr['modbus_addr']
                    reg_len = attr['reg_len']
                    last_addr = modbus_addr + reg_len - 1
                    
                    # 根据地址范围确定内存类型
                    if 1 <= modbus_addr <= 9999:  # 线圈
                        if last_addr > max_coils_addr:
                            max_coils_addr = last_addr
                    elif 10001 <= modbus_addr <= 19999:  # 离散输入
                        if last_addr > max_disinput_addr:
                            max_disinput_addr = last_addr
                    elif 30001 <= modbus_addr <= 39999:  # 输入寄存器
                        if last_addr > max_inputreg_addr:
                            max_inputreg_addr = last_addr
                    elif 40001 <= modbus_addr <= 49999:  # 保持寄存器
                        if last_addr > max_holdreg_addr:
                            max_holdreg_addr = last_addr
                
                # 计算所需的字节数
                needed_inputreg_bytes = (max_inputreg_addr - 30001 + 1) * 2 if max_inputreg_addr >= 30001 else 0
                needed_holdreg_bytes = (max_holdreg_addr - 40001 + 1) * 2 if max_holdreg_addr >= 40001 else 0
                needed_coils_bytes = max_coils_addr if max_coils_addr > 0 else 0
                needed_disinput_bytes = max_disinput_addr if max_disinput_addr > 0 else 0
                
                # 扩展内存（如果需要）
                # 寄存器扩展区用与初始化一致的大端136（字节模式 0x00,0x88）填充；
                # 原来按字节填136，扩展区寄存器值会变成 0x8888=34952
                init_reg_pattern = struct.pack('>H', 136)
                if 'inputreg' in mem and needed_inputreg_bytes > len(mem['inputreg']):
                    new_size = needed_inputreg_bytes
                    old_size = len(mem['inputreg'])
                    mem['inputreg'].extend(init_reg_pattern * ((new_size - old_size) // 2))

                if 'holdreg' in mem and needed_holdreg_bytes > len(mem['holdreg']):
                    new_size = needed_holdreg_bytes
                    old_size = len(mem['holdreg'])
                    mem['holdreg'].extend(init_reg_pattern * ((new_size - old_size) // 2))

                if 'coils' in mem and needed_coils_bytes > len(mem['coils']):
                    new_size = needed_coils_bytes
                    old_size = len(mem['coils'])
                    mem['coils'].extend([1] * (new_size - old_size))

                if 'disinput' in mem and needed_disinput_bytes > len(mem['disinput']):
                    new_size = needed_disinput_bytes
                    old_size = len(mem['disinput'])
                    mem['disinput'].extend([1] * (new_size - old_size))
                
                # 第二步：应用每个属性的配置
                for attr in config['attributes']:
                    if 'modbus_addr' not in attr or 'data' not in attr:
                        continue
                    
                    modbus_addr = attr['modbus_addr']
                    data = attr['data']
                    
                    if not data:
                        continue
                    
                    # 根据地址范围确定内存区域
                    # （边界与上面第一遍扩容量扫描保持一致：30001-39999 / 40001-49999，
                    #  原来这里写的是 30000/40000 起，addr=40000 会算出负偏移 -2，
                    #  对空切片赋值等价于在数组末尾插入字节，内存整体错位）
                    if 30001 <= modbus_addr <= 39999:  # 输入寄存器
                        if 'inputreg' not in mem:
                            continue
                        addr = (modbus_addr - 30001) * 2
                        # 内存已经在上面扩展，不再需要检查大小
                        # 如果是FLOAT32，需要特殊处理
                        if attr.get('datatype') == 'FLOAT32':
                            try:
                                float_val = float(data)
                                packed = struct.pack('>f', float_val)
                            except (ValueError, struct.error) as e:
                                # 单项失败跳过该项，不让整个 apply 半途而废
                                logger.error(f"应用XML属性失败(输入寄存器{modbus_addr}, FLOAT32, data={data!r}): {e}，已跳过该项")
                                continue
                            if addr + len(packed) <= len(mem['inputreg']):
                                mem['inputreg'][addr:addr + len(packed)] = packed
                        elif attr.get('datatype') == 'STRING':
                            # 非ASCII字符按替换处理，避免单个属性抛异常中断整个 apply
                            encoded = data.encode('ascii', errors='replace')[:attr['reg_len'] * 2]
                            if addr + len(encoded) <= len(mem['inputreg']):
                                mem['inputreg'][addr:addr + len(encoded)] = encoded
                        else:
                            try:
                                int_val = int(data)
                                packed = struct.pack('>H', int_val)
                                if addr + len(packed) <= len(mem['inputreg']):
                                    mem['inputreg'][addr:addr + len(packed)] = packed
                            except:
                                pass

                    elif 40001 <= modbus_addr <= 49999:  # 保持寄存器
                        if 'holdreg' not in mem:
                            continue
                        addr = (modbus_addr - 40001) * 2
                        # 内存已经在上面扩展，不再需要检查大小
                        if attr.get('datatype') == 'FLOAT32':
                            try:
                                float_val = float(data)
                                packed = struct.pack('>f', float_val)
                            except (ValueError, struct.error) as e:
                                # 单项失败跳过该项，不让整个 apply 半途而废
                                logger.error(f"应用XML属性失败(保持寄存器{modbus_addr}, FLOAT32, data={data!r}): {e}，已跳过该项")
                                continue
                            if addr + len(packed) <= len(mem['holdreg']):
                                mem['holdreg'][addr:addr + len(packed)] = packed
                        elif attr.get('datatype') == 'STRING':
                            # 非ASCII字符按替换处理，避免单个属性抛异常中断整个 apply
                            encoded = data.encode('ascii', errors='replace')[:attr['reg_len'] * 2]
                            if addr + len(encoded) <= len(mem['holdreg']):
                                mem['holdreg'][addr:addr + len(encoded)] = encoded
                        else:
                            try:
                                int_val = int(data)
                                packed = struct.pack('>H', int_val)
                                if addr + len(packed) <= len(mem['holdreg']):
                                    mem['holdreg'][addr:addr + len(packed)] = packed
                            except:
                                pass

            return True

        except Exception as e:
            # 不能静默失败：apply 中途出错（含第一步已扩容的不一致状态）要留痕
            logger.error(f"应用XML配置失败: {e}")
            return False

__all__ = [n for n in list(globals()) if not n.startswith('__')]
