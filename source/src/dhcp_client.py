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

_CLIENTS_BY_MAC = {}   # S389B: 归一化 MAC -> CDHCPClient（持久注册表）

_global_mac_counter = 0

_mac_lock = threading.Lock()

_used_device_names = set()

_name_lock = threading.Lock()

_dhcp_sniffer_managers = {}  # {interface: DHCPSnifferManager}

_dhcp_sniffer_lock = threading.Lock()

def get_dhcp_sniffer_manager(interface):
    """
    获取或创建指定接口的DHCP嗅探管理器（每个接口一个实例）

    :param interface: 网络接口名称
    :return: DHCPSnifferManager实例
    """
    with _dhcp_sniffer_lock:
        manager = _dhcp_sniffer_managers.get(interface)
        if manager is None:
            manager = DHCPSnifferManager(interface)
            manager.start()
            _dhcp_sniffer_managers[interface] = manager
            logger.info(f"DHCP嗅探管理器已启动: {interface}")
        return manager

def generate_unique_mac(base_mac="00:00:5E:00"):
    """生成唯一的MAC地址，使用最后两个字节，最多支持65535个唯一MAC"""
    global _global_mac_counter
    with _mac_lock:
        _global_mac_counter += 1
        if _global_mac_counter > 65535:
            logger.warning("MAC地址计数器已超过最大值65535，将产生重复MAC地址")
        byte5 = (_global_mac_counter >> 8) & 0xFF
        byte6 = _global_mac_counter & 0xFF
        return f"{base_mac}:{byte5:02X}:{byte6:02X}"

def is_device_name_available(name):
    """检查设备名称是否可用"""
    with _name_lock:
        return name not in _used_device_names

def register_device_name(name):
    """注册设备名称"""
    with _name_lock:
        if name in _used_device_names:
            return False
        _used_device_names.add(name)
        return True

def unregister_device_name(name):
    """注销设备名称"""
    with _name_lock:
        _used_device_names.discard(name)

def list_device_names():
    """列出所有已使用的设备名称"""
    with _name_lock:
        return list(_used_device_names)

class DHCPSnifferManager:
    """
    全局DHCP嗅探管理器（单例模式）
    
    负责为所有DHCP客户端提供统一的嗅探服务，避免每个客户端独立创建嗅探线程。
    核心优势：
    - 单一嗅探线程，所有DHCP客户端共享
    - 根据XID和MAC地址分发响应到对应的客户端
    - 大幅降低CPU和内存占用，支持大规模部署（1024+设备）
    """
    
    def __init__(self, interface):
        """
        初始化全局DHCP嗅探管理器
        
        :param interface: 网络接口名称
        """
        self.interface = interface
        self.clients = {}  # {(xid, mac_bytes): {'client': client, 'timeout': timestamp}}
        self.clients_lock = threading.RLock()
        self.sniff_thread = None
        self.is_running = False
        self._initialized = False
    
    def register_client(self, xid, mac_bytes, client_instance, timeout_seconds=10):
        """
        注册客户端等待特定XID的响应
        
        :param xid: DHCP事务ID
        :param mac_bytes: MAC地址（bytes格式）
        :param client_instance: CDHCPClient实例
        :param timeout_seconds: 超时时间（秒）
        """
        with self.clients_lock:
            key = (xid, mac_bytes)
            self.clients[key] = {
                'client': client_instance,
                'timeout': time.time() + timeout_seconds
            }
    
    def unregister_client(self, xid, mac_bytes):
        """
        注销客户端
        
        :param xid: DHCP事务ID
        :param mac_bytes: MAC地址（bytes格式）
        """
        with self.clients_lock:
            key = (xid, mac_bytes)
            if key in self.clients:
                del self.clients[key]
    
    def _packet_callback(self, pkt):
        """
        数据包回调函数，捕获DHCP响应并分发给对应的客户端
        
        :param pkt: scapy数据包
        """
        if not self.is_running:
            return

        # 检查报文长度，超过1500字节则丢弃
        if len(pkt) > 1500:
            logger.warning(f"丢弃超长DHCP报文，长度: {len(pkt)} 字节（最大1500字节）")
            return
            
        if BOOTP not in pkt:   # (b) relax: DHCP layer may be undissectable when option90 present
            return
        
        bootp = pkt[BOOTP]
        xid = bootp.xid
        mac_bytes = bootp.chaddr[:6]
        # S389B_AUTH_HOOK (env CM941SIM_DHCP_AUTH: 0=off default / 1=strict / 2=record-only)
        # 位置在 (xid,mac) 注册门之前：FORCERENEW 无 pending 事务，否则永远到不了分派逻辑
        try:
            import os as _os3118
            _mode3118 = _os3118.environ.get('CM941SIM_DHCP_AUTH', '0')
            if _mode3118 in ('1', '2'):
                import dhcp_auth3118 as _a3118
                _raw3118 = bytes(pkt[UDP].payload) if pkt.haslayer(UDP) else b''
                if DHCP not in pkt and _a3118.should_log_nodhcp():
                    logger.info('[AUTH] (a) DHCP-layer-ABSENT len=%d summary=%s' % (len(pkt), pkt.summary()))
                _mac3118 = ':'.join('%02X' % x for x in mac_bytes)
                _d53118 = None
                _d53118 = _a3118.msg_type_from_raw(_raw3118)
                for _o3118 in (pkt[DHCP].options if DHCP in pkt else []):
                    if isinstance(_o3118, tuple) and _o3118[0] == 'message-type':
                        _d53118 = _o3118[1]
                        break
                with self.clients_lock:
                    if not hasattr(self, '_auth_keys'):
                        self._auth_keys = {}
                        self._auth_replay = {}
                    # 非标扩展（ACK option90 分发密钥）已移除：RFC3118 未定义该语义，不可用于标准互操作
                    _key3118 = self._auth_keys.get(_mac3118)
                    _op3118 = getattr(pkt[BOOTP], 'op', None)
                    _yip3118 = str(getattr(pkt[BOOTP], 'yiaddr', '0.0.0.0') or '0.0.0.0')
                    # FORCERENEW(type=9) 的 yiaddr 也是"老 IP"，若走这段会用报文里的 mask 重新派 key
                    # （FORCERENEW 通常不带 option1 ⇒ 落到默认 255.255.255.0 ⇒ 子网错 ⇒ 假 bad-hmac）。
                    # 只对 OFFER/ACK/NAK 做"密钥派发/更新"，type=9 用已存 key 校验。
                    if _op3118 == 2 and _yip3118 != '0.0.0.0' and _d53118 != 9:   # only server->client; may overwrite stale cache
                        _mk3118 = _os3118.environ.get('CM941SIM_DHCP_MK', '')
                        if _mk3118:
                            try:
                                    _op613118 = _a3118.option61_from_raw(_raw3118)   # option61 raw self-parse (scapy names it client_id)
                                    _chaddr3118 = bytes(int(x, 16) for x in _mac3118.split(':'))
                                    _cid3118 = _a3118.client_identifier(_chaddr3118, _op613118)
                                    _cli_ip3118 = getattr(pkt[BOOTP], 'yiaddr', '0.0.0.0') or '0.0.0.0'
                                    _nm3118 = _a3118.opt_mask_from_raw(_raw3118) or _os3118.environ.get('CM941SIM_DHCP_NETMASK', '255.255.255.0')   # 口径: ACK option 1（本台面 ffff0000）
                                    logger.info('[AUTH] subnet_scope ip=%s mask=%s' % (_cli_ip3118, _nm3118))
                                    _sub3118 = _a3118.subnet_of(str(_cli_ip3118), _nm3118)
                                    _key3118 = _a3118.derive_key(bytes.fromhex(_mk3118), _cid3118, _sub3118)
                                    self._auth_keys[_mac3118] = _key3118
                                    logger.info('[AUTH] key_derived mac=%s cid=%s ip=%s subnet=%s mk_bytes=%d sid_expected=%s' % (_mac3118, _cid3118.hex(), _cli_ip3118, _sub3118.hex(), len(_mk3118) // 2, _os3118.environ.get('CM941SIM_DHCP_SID', '')))
                            except Exception as _eM3118:
                                    logger.warning('[AUTH] MK derive error: %s' % _eM3118)
                    if _d53118 in (5, 6) and _key3118:  # 分发密钥那条 ACK 必须放行(RFC3118 引导)
                        _ok3118, _why3118, _inf3118 = _a3118.verify(_key3118, _raw3118, self._auth_replay.get(_mac3118), _a3118.expected_sid_from_env())
                        logger.info('[AUTH] ack recv valid=%s reason=%s replay=%s mac=%s' % ('yes' if _ok3118 else 'no', _why3118, (_inf3118 or {}).get('replay'), _mac3118))
                        if _ok3118:
                            self._auth_replay[_mac3118] = _inf3118['replay']
                        elif _mode3118 == '1':
                            return
                    if _d53118 == 9:
                        _dst3118 = getattr(pkt[IP], 'dst', '') if pkt.haslayer(IP) else ''
                        if _a3118.is_multicast(_dst3118):
                            logger.info('[AUTH] forcerew recv MULTICAST dst=%s => silently dropped (RFC3203 2.2)' % _dst3118)
                            return
                        if _key3118:
                            _ok3118, _why3118, _inf3118 = _a3118.verify(_key3118, _raw3118, self._auth_replay.get(_mac3118), _a3118.expected_sid_from_env())
                        else:
                            _ok3118, _why3118, _inf3118 = False, 'invalid(no-key)', None
                        logger.info('[AUTH] forcerew recv xid=%s yiaddr=%s rdm=%s replay=%s valid=%s reason=%s mac=%s' % (xid, getattr(pkt[BOOTP], 'yiaddr', None), (_inf3118 or {}).get('rdm'), (_inf3118 or {}).get('replay'), 'yes' if _ok3118 else 'no', _why3118, _mac3118))
                        if _ok3118:
                            self._auth_replay[_mac3118] = _inf3118['replay']
                            _cl3118 = _CLIENTS_BY_MAC.get(_mac3118)
                            if _cl3118 is None:
                                for _ci3118 in list(self.clients.values()):
                                    _c3118 = _ci3118.get('client')
                                    if _c3118 is not None and str(getattr(_c3118, 'mac_address', '') or '').upper().replace('-', ':') == _mac3118:
                                        _cl3118 = _c3118
                                        break
                            # RFC 3203 §3.2：客户端应重启 DHCP（重新 DISCOVER）。
                            # 模式：restart=立刻重启 / auto=先 T1 续约、失败再重启 / renew=旧行为
                            _frmode3118 = (_os3118.environ.get('CM941SIM_FORCERENEW_MODE', 'auto') or 'auto').strip().lower()
                            if _cl3118 is not None and getattr(_cl3118, 'forced_restart', None):
                                if _frmode3118 == 'restart':
                                    logger.info('[RFC3203] forcerenew -> restart DHCP (DISCOVER) mac=%s mode=%s' % (_mac3118, _frmode3118))
                                    _cl3118.forced_restart()
                                elif getattr(_cl3118, 'renew_lease', None):
                                    # §2.3-1 FORCERENEW 续约异步化：嗅探回调线程只验签（上方已做）
                                    # 并置标志，RENEW 事务由客户端自己的续约线程发起。
                                    # 原来在这里同步发起 RENEW 事务（内部 _send_and_receive
                                    # 最长死等 5s），会把共享嗅探分片阻塞 5s，上千台时拖垮全部分发。
                                    _cl3118._fr_renew_pending = True
                                    _cl3118._fr_renew_auto = (_frmode3118 == 'auto')
                                    logger.info('[RFC3203] forcerenew -> async renew flag set mac=%s mode=%s' % (_mac3118, _frmode3118))
                            else:
                                logger.info('[AUTH] renew skipped reason=no-client-for-mac lookup_key=%s registered_keys=%s' % (_mac3118, sorted(_CLIENTS_BY_MAC.keys())[:4]))
                        elif _mode3118 == '1':
                            return
        except Exception as _e3118b:
            logger.error('[AUTH] HOOK EXCEPTION mode=%s: %s' % (__import__('os').environ.get('CM941SIM_DHCP_AUTH', '0'), _e3118b))
            if __import__('os').environ.get('CM941SIM_DHCP_AUTH', '0') == '1':
                return          # strict: DROP, never continue silently

        
        # 查找对应的客户端
        with self.clients_lock:
            key = (xid, mac_bytes)
            if key not in self.clients:
                return
            
            client_info = self.clients[key]
            
            # 检查超时
            if time.time() > client_info['timeout']:
                del self.clients[key]
                return
            
            # 解析消息类型
            dhcp_type = None
            for opt in (pkt[DHCP].options if DHCP in pkt else []):
                if isinstance(opt, tuple) and opt[0] == 'message-type':
                    dhcp_type = opt[1]
                    break
            
            # 处理OFFER（2）、ACK（5）和 NAK（6）
            # §2.3-2：以前 NAK 不进分发，客户端永远看不到"地址被拒"，
            # 只能等超时（白等 5s 且继续用已被拒收的地址）。现在 NAK 也分发，
            # _on_dhcp_response 里立即弃址回 DORA。
            if dhcp_type in [2, 5, 6]:
                # 调用客户端的回调函数（线程安全）
                try:
                    client_info['client']._on_dhcp_response(pkt)
                except Exception as e:
                    logger.error(f"DHCP响应回调异常: {e}")
                
                # 注销客户端
                del self.clients[key]
    
    def _cleanup_timeout_clients(self):
        """清理超时的客户端"""
        with self.clients_lock:
            current_time = time.time()
            expired_keys = [
                key for key, info in self.clients.items()
                if current_time > info['timeout']
            ]
            for key in expired_keys:
                del self.clients[key]
    
    def _sniff_loop(self):
        """嗅探循环"""
        try:
            while self.is_running:
                try:
                    # 每次嗅探30秒，然后清理超时客户端
                    sniff(
                        prn=self._packet_callback,
                        filter="udp port 67 or port 68",
                        iface=self.interface,
                        timeout=30,
                        store=0
                    )
                except Exception as e:
                    if self.is_running:
                        logger.error(f"DHCP嗅探异常: {e}")
                        time.sleep(1)
                
                # 清理超时客户端
                self._cleanup_timeout_clients()
        except Exception as e:
            logger.error(f"DHCP嗅探循环异常: {e}")
    
    def start(self):
        """启动全局嗅探线程"""
        if self.is_running:
            return
            
        self.is_running = True
        self._initialized = True
        self.sniff_thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self.sniff_thread.start()
    
    def stop(self):
        """停止嗅探"""
        self.is_running = False
        safe_join(self.sniff_thread, timeout=5, name='DHCP嗅探')
        
        # 清理所有客户端
        with self.clients_lock:
            self.clients.clear()

LEASE_CACHE_FILENAME = 'cm941sim_leases.json'

_lease_cache_lock = threading.Lock()

def lease_cache_path():
    """租约缓存路径（跟随运行期日志目录：打包版=exe 同目录，源码版=src/）"""
    try:
        base = getattr(logger, 'log_dir', None) or os.getcwd()
    except Exception:                                    # noqa: BLE001
        base = os.getcwd()
    return os.path.join(base, LEASE_CACHE_FILENAME)

def load_lease_cache():
    """读 MAC -> IP（文件缺失/损坏一律返回空表，绝不影响取址主流程）"""
    try:
        with open(lease_cache_path(), encoding='utf-8') as f:
            data = json.load(f)
        if isinstance(data, dict):
            return {str(k).upper(): str(v) for k, v in data.items()}
    except Exception:                                    # noqa: BLE001
        pass
    return {}

def bound_ip_for(mac):
    """
    P2-2：本机租约缓存里这台设备的绑定地址（绑定关闭 / 没有缓存 ⇒ None）。

    只读 cm941sim_leases.json（load_lease_cache 已做大小写归一与异常吞掉），
    不在这里做去重/合法性判断 —— 地址在不在池里、有没有被别人占，由网关的 DHCP
    服务器按它自己的规则裁决（不在池里它会退回按池首分配，见顶部 STATIC_BIND 说明）。

    第一次真的给出地址时播报一行，让每轮日志自证"本轮是带绑定跑的"。
    """
    global _static_bind_announced
    if not STATIC_BIND or not mac:
        return None
    ip = load_lease_cache().get(str(mac).upper()) or None
    if ip and not _static_bind_announced:
        _static_bind_announced = True
        logger.info('静态绑定启用（P2-2）：按 cm941sim_leases.json 请求固定地址'
                    '（CM941SIM_STATIC_BIND=0 关闭）')
    return ip

def remember_lease(mac, ip, forget=False):
    """
    记/删一条 MAC -> IP（原子写：临时文件 + os.replace，避免半截文件）。

    只在"成功拿到租约"与"正常释放"时调用，都在 DHCP 线程里，频率极低。
    """
    if not mac:
        return
    try:
        with _lease_cache_lock:
            cache = load_lease_cache()
            key = str(mac).upper()
            if forget:
                if key not in cache:
                    return
                cache.pop(key, None)
            else:
                if not ip or cache.get(key) == ip:
                    return
                cache[key] = str(ip)
            path = lease_cache_path()
            tmp = path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(cache, f, indent=0, sort_keys=True)
            os.replace(tmp, path)
    except Exception:                                    # noqa: BLE001
        pass

# §2.3-5 RFC 2131 §2：DHCP 报文（BOOTP 头 + magic cookie + options）
# 不得少于 300 字节；scapy 只编码出现的字段，短报文会被某些实现丢弃。
DHCP_MIN_PACKET_BYTES = 300


def dhcp_padding_bytes(current_len, min_len=DHCP_MIN_PACKET_BYTES):
    """算出补齐到最小 300 字节还差多少个零填充字节（纯函数，便于离线断言）"""
    return b'\x00' * max(0, min_len - int(current_len))


def pad_dhcp_packet(pkt, min_len=DHCP_MIN_PACKET_BYTES):
    """把 DHCP 报文补齐到 RFC 2131 最小 300 字节（不足时追加零填充）"""
    pad = dhcp_padding_bytes(len(pkt), min_len)
    if pad:
        pkt = pkt / Padding(load=pad)
    return pkt


class CDHCPClient:
    """DHCP客户端，负责通过scapy发送DHCP请求并获取IP"""

    # ===== 续约/重试策略（避免 DHCP 服务器不可达时刷屏与满速广播）=====
    RENEW_IDLE_POLL_S = 10.0            # 空闲/退避期间的轮询上限（秒），与旧行为一致，保证停止响应快
    RENEW_RETRY_MIN_S = 5.0             # 续约失败后的最小重试间隔
    RENEW_RETRY_MAX_S = 3600.0          # 续约失败后的最大重试间隔（上限1小时）
    RENEW_RETRY_FACTOR = 2.0            # 指数退避倍数
    RENEW_SUMMARY_INTERVAL_S = 300.0    # 持续失败时的汇总日志间隔（秒）
    REQUEST_RETRY_MIN_S = 1.0           # 无 IP 时重新取址的**首轮**间隔（2026-09-20: 10s→1s）
    REQUEST_RETRY_MAX_S = 300.0         # 无 IP 时重新取址的最大间隔（封顶）
    REQUEST_RETRY_JITTER = 0.2          # 首轮重试的 ±20% 抖动（防上百台锁步广播）
    # 2026-09-20 新增（session28：15:40:36 首次 DHCP 失败 → 15:40:51 就绪 = 5s 等待 + 10s 退避）
    DISCOVER_FIRST_TIMEOUT_S = 1.5      # 本进程**首次**取址的 DISCOVER 等待（原固定 5s）
    INIT_REBOOT_TIMEOUT_S = 1.5         # INIT-REBOOT 等 ACK 的时间（服务器在的话 <100ms）

    def __init__(self, interface, mac_address=None, lease_time=86400, device_name=None,
                 renew_mode='protocol', on_ip_ready=None):
        """
        初始化DHCP客户端
        :param interface: 网络接口名称（如 '以太网'、'Ethernet' 等）
        :param mac_address: 指定MAC地址，如未指定则自动生成
        :param lease_time: 租约时间（秒），默认86400秒（24小时）
        :param device_name: 设备名称（ASCII码，最长16字节），用于DHCP option 61
        :param renew_mode: 续约模式，'protocol'=严格DHCP协议（T1/T2），'config'=使用GUI配置时间
        :param on_ip_ready: 拿到租约时的回调（无参）。CDHCPModbusServer 用它把
                            _monitor_dhcp 从"每 5s 轮询"变成"事件驱动立刻起服务"。
        """
        self.interface = interface
        self.mac_address = mac_address if mac_address else generate_unique_mac()
        self.lease_time = lease_time
        self.device_name = device_name
        self.renew_mode = renew_mode  # 'protocol' or 'config'
        # T19：仅测试台用。protocol 模式正常会 T1 成功并重置计时，T2 永不触发；
        # 置 1 时跳过 T1，等 t2_time 直接广播 REBIND，用于端到端验证 T2 判据。
        self.force_t2_rebind = os.environ.get("CM941SIM_FORCE_T2_REBIND", "0") == "1"
        
        # RFC 2131 定义的T1/T2时间（仅protocol模式使用）
        self.t1_time = None  # 续约时间（Option 58）
        self.t2_time = None  # 重新绑定时间（Option 59）
        
        # 验证设备名称（这里只做检查；register_device_name 移到构造函数末尾，
        # 否则中途异常——如非法MAC、嗅探器启动失败——会把名字永久留在已用集合里，
        # 同名设备再也创建不出来）
        if self.device_name:
            if not self.device_name.isascii():
                raise ValueError("设备名称必须为ASCII字符")
            if len(self.device_name) > 16:
                raise ValueError("设备名称最长16字节")
            if not is_device_name_available(self.device_name):
                raise ValueError(f"设备名称 '{self.device_name}' 已被使用")
            
        # 拿到租约时通知外部（见 on_ip_ready 说明）
        self._on_ip_ready = on_ip_ready
        # INIT-REBOOT 每个进程只试一次：缓存过期时不必每次取址都白等 1.5s
        self._init_reboot_tried = False
        # 本进程是否成功拿到过 IP（决定"首次取址"用短等待还是标准 5s）
        self._ever_had_ip = False

        self.assigned_ip = None
        self.server_ip = None
        self.subnet_mask = None
        self.router = None
        self.dns_servers = None
        self.lease_start_time = None
        # §2.3-5 xid 随机化：每台设备从随机 xid 起步。原来恒从 0 递增，上千台设备
        # 的 xid 高度重合，晚到响应易按 xid 误配，报文也更易被伪造/回放。
        self.transaction_id = random.randint(1, 0x7FFFFFFF)
        self.is_running = False
        self.client_thread = None
        self.renew_thread = None
        self.mac_bytes = bytes.fromhex(self.mac_address.replace(':', ''))
        
        # 获取全局DHCP嗅探管理器
        self.sniffer_manager = get_dhcp_sniffer_manager(interface)
        
        # 响应等待机制（线程安全）
        # response_event/response_packet 是"单槽"的：靠 _txn_lock 保证任意时刻只有
        # 一个 DHCP 事务在途（DORA/RENEW 串行），单槽因此是安全的，不会互相覆盖。
        # _txn_lock 不构成死等：锁内最坏等 timeout 秒自然释放；stop() 不抢这把锁，
        # 停止路径只靠 _stop_event 打断线程睡眠。
        self.response_event = threading.Event()
        self.response_packet = None
        self._txn_lock = threading.Lock()   # DHCP事务串行化锁（见 _send_and_receive）

        # 停止信号：让请求/续约线程的睡眠可被立刻打断。
        # 原来两个循环用 time.sleep() 睡到自然醒（最长 RENEW_IDLE_POLL_S=10s），
        # stop() 里各 safe_join(timeout=2) 必然超时 → 每台设备固定耗 ~4s，
        # 100 台停一轮要 5 分钟、1024 台要一个多小时（真机实测 324.7s / 100 台）。
        self._stop_event = threading.Event()

        # DISCOVER 重传复用的事务ID（见 _create_dhcp_discover / request_ip）
        self._discover_xid = None

        # 所有可能抛异常的初始化都完成后才注册设备名（见上面"验证设备名称"处说明）
        if self.device_name:
            register_device_name(self.device_name)

    def _sleep(self, seconds):
        """
        可中断睡眠：返回 True 表示收到停止信号（调用方应立即退出循环）。

        与嗅探器那轮用 `_sniff_stop` + `sniff(timeout=1)` 的思路一致 ——
        把"睡到自然醒"换成"等一个事件，最长睡这么久"。
        """
        return self._stop_event.wait(max(0.0, seconds))

    def _on_dhcp_response(self, pkt):
        """
        收到DHCP响应的回调函数

        :param pkt: scapy DHCP响应包
        """
        # §2.3-2 收到 NAK（message-type=6）：按 RFC 2131 立即弃址、回 DORA。
        # forced_restart() 只清本地状态不发网络包，在嗅探回调线程里调用是安全的；
        # _request_loop 随即发现 assigned_ip 为空，走标准 DISCOVER 重新取址。
        try:
            if DHCP in pkt:
                _dhcp_type = None
                for _opt in pkt[DHCP].options:
                    if isinstance(_opt, tuple) and _opt[0] == 'message-type':
                        _dhcp_type = _opt[1]
                        break
                if _dhcp_type == 6:
                    try:
                        logger.warning('DHCP收到NAK: ip=%s mac=%s -> 立即弃址回DORA'
                                       % (self.assigned_ip, self.mac_address))
                    except Exception:                        # noqa: BLE001
                        pass
                    self.forced_restart()
        except Exception as e:                               # noqa: BLE001
            logger.error('NAK 处理异常: %s' % e)
        self.response_packet = pkt
        self.response_event.set()
    def _get_next_transaction_id(self):
        """获取下一个事务ID（在 _txn_lock 内自增，避免并发事务拿到相同XID）"""
        with self._txn_lock:
            self.transaction_id += 1
            return self.transaction_id
        
    def _create_dhcp_discover(self, xid=None, requested_ip=None):
        """
        创建DHCP发现报文

        :param xid: 指定事务ID；重传应复用同一个 xid（RFC 2131 §4.1）。
                    每次重试都换新 xid 会造成"晚到的 OFFER 对不上注册、被丢弃"，
                    在几百上千台同时取址时表现为个别设备**永远拿不到租约**
                    （真机实测 1024 台时固定有 1 台卡死，见 _request_loop 说明）。
        :param requested_ip: P2-2 静态绑定要要回的地址（option 50）；None = 不加这个选项，
                            服务器按池首向后找空闲（改动前的行为）。
        """
        if xid is None:
            xid = self._get_next_transaction_id()
        
        # 构建DHCP选项（使用scapy正确的选项名称）
        # 请求Option 51(租约时间), 58(T1续约时间), 59(T2重新绑定时间)
        dhcp_options = [
            ("message-type", "discover"),
            ("param_req_list", [1, 3, 6, 15, 28, 51, 58, 59]),
            # T10：把请求租约带进 DISCOVER（此前只有 param_req_list，服务器只能按
            # config.lease=14400 发 OFFER/ACK，config 模式的短租约永远不生效）
            ("lease_time", int(self.lease_time or 0)),
        ]
        
        # 添加option 60: Vendor Class Identifier
        vendor_class = "NIICADevice"
        dhcp_options.append(("vendor_class_id", vendor_class))
        
        # 添加option 61: Client Identifier (类型0 + 设备名称)
        if self.device_name:
            # 格式：长度 + 类型(0) + 名称ASCII码
            client_id = bytes([0]) + self.device_name.encode('ascii')
            dhcp_options.append(("client_id", client_id))

        # P2-2 测试台侧静态绑定：把上一轮的地址作为 option 50 交给服务器的
        # DHCPD_TLEASE_TYPE_REQUESTED 分支（见文件顶部 STATIC_BIND 说明）。
        # 必须加在 "end" 之前 —— 加在 end 之后不会进包。
        if requested_ip:
            dhcp_options.append(("requested_addr", requested_ip))

        
        dhcp_options.append("end")
        
        discover = (Ether(src=self.mac_address, dst="ff:ff:ff:ff:ff:ff") /
                   IP(src="0.0.0.0", dst="255.255.255.255") /
                   UDP(sport=68, dport=67) /
                   # §2.3-5 广播位置 1：本客户端不保证能收单播响应（嗅探分发），
                   # RFC 2131 §4.1 要求置位，让服务器统一广播应答。
                   BOOTP(op=1, htype=1, hlen=6, hops=0, xid=xid, secs=0, flags=0x8000,
                         ciaddr="0.0.0.0", yiaddr="0.0.0.0", siaddr="0.0.0.0", giaddr="0.0.0.0",
                         chaddr=self.mac_bytes + b'\x00'*10) /
                   DHCP(options=dhcp_options))
        return pad_dhcp_packet(discover)
        
    def _create_dhcp_request(self, server_ip, requested_ip, xid=None, init_reboot=False):
        """
        创建DHCP请求报文。

        :param init_reboot: True = INIT-REBOOT（RFC 2131 §4.3.2）：请求"上次用过的地址"，
                            **不带 server_id**（协议规定这个阶段客户端还不知道/不指定服务器），
                            ciaddr 仍为 0.0.0.0。服务器认得这台设备就回 ACK，否则 NAK。
        """
        # 如果没有指定XID，则使用下一个事务ID
        if xid is None:
            xid = self._get_next_transaction_id()

        # 构建DHCP选项（使用scapy正确的选项名称）
        dhcp_options = [
            ("message-type", "request"),
            ("requested_addr", requested_ip),
            # T10：REQUEST 必须带 option 51；固件 dhcpd_grant_lease() 只认
            # [min_lease, config.lease] 内的请求值，否则一律按 14400 回 ACK
            ("lease_time", int(self.lease_time or 0)),
        ]
        if not init_reboot:
            dhcp_options.append(("server_id", server_ip))
        dhcp_options.append(("param_req_list", [1, 3, 6, 15, 28, 51, 58, 59]))

        # 添加option 60: Vendor Class Identifier
        vendor_class = "NIICADevice"
        dhcp_options.append(("vendor_class_id", vendor_class))

        # 添加option 61: Client Identifier (类型0 + 设备名称)
        if self.device_name:
            # 格式：长度 + 类型(0) + 名称ASCII码
            client_id = bytes([0]) + self.device_name.encode('ascii')
            dhcp_options.append(("client_id", client_id))

        dhcp_options.append("end")

        # 使用广播地址发送REQUEST
        request = (Ether(src=self.mac_address, dst="ff:ff:ff:ff:ff:ff") /
                  IP(src="0.0.0.0", dst="255.255.255.255") /
                  UDP(sport=68, dport=67) /
                  # §2.3-5 广播位置 1（与 DISCOVER 同口径，RFC 2131 §4.1）
                  BOOTP(op=1, htype=1, hlen=6, hops=0, xid=xid, secs=0, flags=0x8000,
                        ciaddr="0.0.0.0", yiaddr="0.0.0.0", siaddr="0.0.0.0", giaddr="0.0.0.0",
                        chaddr=self.mac_bytes + b'\x00'*10) /
                  DHCP(options=dhcp_options))
        return pad_dhcp_packet(request)
        
    def _create_dhcp_renew(self, current_ip):
        """创建DHCP续约报文（单播到原DHCP服务器，RFC 2131 T1阶段）"""
        xid = self._get_next_transaction_id()
        
        # 构建DHCP选项
        dhcp_options = [
            ("message-type", "request"),
            ("lease_time", int(self.lease_time or 0)),
        ]
        
        # 添加option 60: Vendor Class Identifier
        vendor_class = "NIICADevice"
        dhcp_options.append(("vendor_class_id", vendor_class))
        
        # 添加option 61: Client Identifier (类型0 + 设备名称)
        if self.device_name:
            # 格式：长度 + 类型(0) + 名称ASCII码
            client_id = bytes([0]) + self.device_name.encode('ascii')
            dhcp_options.append(("client_id", client_id))
        
        dhcp_options.append("end")
        
        renew = (Ether(src=self.mac_address, dst=self._normalize_mac_or_broadcast(self.router)) /
                IP(src=current_ip, dst=self.server_ip) /
                UDP(sport=68, dport=67) /
                BOOTP(op=1, htype=1, hlen=6, hops=0, xid=xid, secs=0, flags=0,
                      ciaddr=current_ip, yiaddr="0.0.0.0", siaddr="0.0.0.0", giaddr="0.0.0.0",
                      chaddr=self.mac_bytes + b'\x00'*10) /
                DHCP(options=dhcp_options))
        return pad_dhcp_packet(renew)
        
    def _create_dhcp_rebind(self, current_ip):
        """创建DHCP重新绑定报文（广播，RFC 2131 T2阶段）"""
        xid = self._get_next_transaction_id()
        
        # 构建DHCP选项（广播，不携带server_id）
        dhcp_options = [
            ("message-type", "request"),
            ("lease_time", int(self.lease_time or 0)),
        ]
        
        # 添加option 60: Vendor Class Identifier
        vendor_class = "NIICADevice"
        dhcp_options.append(("vendor_class_id", vendor_class))
        
        # 添加option 61: Client Identifier (类型0 + 设备名称)
        if self.device_name:
            client_id = bytes([0]) + self.device_name.encode('ascii')
            dhcp_options.append(("client_id", client_id))
        
        dhcp_options.append("end")
        
        rebind = (Ether(src=self.mac_address, dst="ff:ff:ff:ff:ff:ff") /
                 IP(src=current_ip, dst="255.255.255.255") /
                 UDP(sport=68, dport=67) /
                 BOOTP(op=1, htype=1, hlen=6, hops=0, xid=xid, secs=0, flags=0,
                       ciaddr=current_ip, yiaddr="0.0.0.0", siaddr="0.0.0.0", giaddr="0.0.0.0",
                       chaddr=self.mac_bytes + b'\x00'*10) /
                 DHCP(options=dhcp_options))
        return pad_dhcp_packet(rebind)
        
    def _parse_dhcp_response(self, packet):
        """解析DHCP响应包"""
        if DHCP in packet:
            dhcp = packet[DHCP]
            # 手动解析选项列表，处理可能的3元组格式
            options = {}
            
            for opt in dhcp.options:
                if isinstance(opt, tuple) and len(opt) >= 2:
                    # 元组格式：键值对或3元组（键, 值, 长度）
                    options[opt[0]] = opt[1]
                elif isinstance(opt, str):
                    # 特殊情况：只有键（如'end'）
                    continue
            
            msg_type = options.get('message-type', None)
            
            # scapy使用下划线命名（server_id），需要兼容两种格式
            server_lease_time = options.get('lease_time', None)
            server_t1 = options.get('renewal_time', None)   # Option 58
            server_t2 = options.get('rebinding_time', None) # Option 59
            
            result = {
                'message_type': msg_type,
                'yiaddr': packet[BOOTP].yiaddr,
                'server_ip': options.get('server_id', None) or options.get('server-id', None),
                'subnet_mask': options.get('subnet_mask', None),
                'router': options.get('router', None),
                'dns': options.get('name_server', None),
                'lease_time': server_lease_time if server_lease_time is not None else self.lease_time,
                't1_time': server_t1,   # T1续约时间（可能为None）
                't2_time': server_t2,   # T2重新绑定时间（可能为None）
            }
            return result
        return None

    def _send_and_receive(self, packet, timeout=5):
        """
        发送包并等待响应（优化版：使用全局嗅探管理器）

        整个事务（清事件→注册→发送→等响应→注销）在 _txn_lock 内串行执行：
        response_event/response_packet 是单槽的，DORA 与 RENEW 并发会互相覆盖响应，
        串行化后单槽就是安全的。锁内最坏等 timeout 秒自然释放，不会死等。

        :param packet: 要发送的DHCP包
        :param timeout: 超时时间（秒）
        :return: DHCP响应字典，失败返回None
        """
        with self._txn_lock:
            # 获取发送包的XID用于匹配响应
            send_xid = packet[BOOTP].xid if BOOTP in packet else None

            # 清空响应事件和数据包
            self.response_event.clear()
            self.response_packet = None

            # 注册到全局嗅探管理器
            self.sniffer_manager.register_client(
                send_xid,
                self.mac_bytes,
                self,
                timeout_seconds=timeout
            )

            # 发送DHCP包
            try:
                safe_sendp(packet, iface=self.interface, verbose=False)
            except Exception as e:
                # 发送失败，注销客户端
                self.sniffer_manager.unregister_client(send_xid, self.mac_bytes)
                logger.error(f"发送DHCP包失败: {e}")
                return None

            # 等待响应（使用Event.wait，线程安全）
            success = self.response_event.wait(timeout=timeout)

            # 无论成功或失败，都注销客户端
            try:
                self.sniffer_manager.unregister_client(send_xid, self.mac_bytes)
            except Exception:
                pass

            # 处理响应
            if success and self.response_packet:
                return self._parse_dhcp_response(self.response_packet)
            return None
        
    def request_ip(self, discover_timeout=None):
        """
        请求IP地址（先试 INIT-REBOOT 快速续用，再走完整 DHCP 流程）。

        :param discover_timeout: DISCOVER 的等待秒数；None = 5s（原行为）。
                                 首次取址时传 DISCOVER_FIRST_TIMEOUT_S（1.5s）：
                                 网关还没起来时不要死等 5s（见 _request_loop 注释）。
        """
        # P2-2（2026-09-24 改）：静态绑定开着时**不做** INIT-REBOOT。
        # 原因：网关的 INIT-REBOOT 分支用 packet->ciaddr 建租约（dhcpd.c:1038），而
        # INIT-REBOOT 的 ciaddr 按 RFC 2131 恒为 0.0.0.0 ⇒ ACK 里的 yiaddr 也是
        # 0.0.0.0 ⇒ 客户端必然判"未命中"（白等 1.5s），还在网关租约表里留一条
        # yiaddr=0.0.0.0 的垃圾条目（**固件侧缺陷，另行备案，本轮不改固件**）。
        # 反正下面 DISCOVER 会用 option 50 要到**同一个地址**，直接跳过这一跳。
        # CM941SIM_STATIC_BIND=0 时 bound 恒为 None，本段与改动前**逐字等价**。
        bound = bound_ip_for(self.mac_address)
        if bound is not None:
            logger.info(f"静态绑定: {self.device_name or '-'} {self.mac_address} 请求上次租约 {bound}")
        if not self._init_reboot_tried:
            self._init_reboot_tried = True
            if bound is None and self._try_init_reboot():
                return True

        # Step 1: 发送DHCP DISCOVER
        # 重传复用同一个 xid：服务器应答晚到（上千台一起取址时很常见）时，
        # 仍能与嗅探器里的注册匹配上，不会被当成"无关的 OFFER"丢掉。
        if self._discover_xid is None:
            self._discover_xid = self._get_next_transaction_id()
        discover = self._create_dhcp_discover(xid=self._discover_xid, requested_ip=bound)
        discover_xid = discover[BOOTP].xid

        offer = self._send_and_receive(discover, timeout=discover_timeout or 5)

        if not offer:
            return False

        if offer.get('message_type') != 2:
            return False

        # Step 2: 发送DHCP REQUEST（使用相同的XID）
        request = self._create_dhcp_request(offer['server_ip'], offer['yiaddr'], xid=discover_xid)

        ack = self._send_and_receive(request, timeout=5)

        if not ack:
            return False

        if ack.get('message_type') != 5:
            return False

        # Step 3: 确认并保存配置
        self._apply_lease(ack)
        return True

    def _apply_config_mode_lease(self, ack):
        """config 模式：租约以“请求值（配置值）”为准，服务器只给更短时以服务器为准。

        背景（t5）：config 模式原先被服务器 ACK 的 14400s 覆盖，短租约失效 ⇒
        T2/ACK 增长不可测。注意服务器只接受 [min_lease, config.lease] 内的请求，
        所以 DISCOVER/REQUEST 也必须把 option 51 带出去（见 _create_dhcp_*）。
        """
        server_lease = ack.get('lease_time', None)
        try:
            server_lease = int(server_lease) if server_lease is not None else None
        except (TypeError, ValueError):
            server_lease = None
        configured = int(self.lease_time or 0)
        if configured <= 0:
            configured = server_lease or 86400
        if server_lease and server_lease > 0 and server_lease < configured:
            self.lease_time = server_lease      # 服务器只给更短 => 遵守服务器
        else:
            self.lease_time = configured        # 否则保持配置请求值
        self.t1_time = self.lease_time / 2
        self.t2_time = self.lease_time * 7 / 8

    def _apply_lease(self, ack):
        """
        把 ACK 里的租约落到本对象（INIT-REBOOT 与完整 DORA 两条路径**共用**）。

        2026-09-20 抽出来：否则 INIT-REBOOT 那条路要再抄一遍"保存配置"，
        日后改一处漏一处（server_ip 在 INIT-REBOOT 的 ACK 里也可能缺，所以用 or 兜底）。
        """
        self.assigned_ip = ack['yiaddr']
        self._discover_xid = None          # 拿到租约，下次（重新）取址用新 xid
        self.server_ip = ack.get('server_ip') or self.server_ip
        self.subnet_mask = ack.get('subnet_mask', None)
        self.router = ack.get('router', None)
        self.dns_servers = ack.get('dns', None)
        self.lease_start_time = time.time()
        self._ever_had_ip = True

        # 根据续约模式处理租约时间
        if self.renew_mode == 'protocol':
            # 严格DHCP协议模式：使用服务器返回的时间
            self.lease_time = ack.get('lease_time', self.lease_time)
            # 保存T1/T2时间（如果服务器提供了Option 58/59）
            self.t1_time = ack.get('t1_time', None)
            self.t2_time = ack.get('t2_time', None)
            # 如果服务器未提供T1/T2，按RFC 2131默认值计算
            if self.t1_time is None:
                self.t1_time = self.lease_time / 2
            if self.t2_time is None:
                self.t2_time = self.lease_time * 7 / 8
            logger.info(f"DHCP获取IP成功: {self.assigned_ip}, 租约={self.lease_time}s, T1={self.t1_time}s, T2={self.t2_time}s (协议模式)")
        else:
            # GUI配置模式：保留请求的 lease_time；服务器只给更短时才覆盖（T10）
            self._apply_config_mode_lease(ack)
            logger.info(f"DHCP获取IP成功: {self.assigned_ip}, 租约={self.lease_time}s, "
                        f"T1={self.t1_time}s, T2={self.t2_time}s (配置模式)")

        # P2-2：绑定地址没被采纳时留一行现场。必须在 remember_lease **之前**取，
        # 否则缓存已被新地址覆盖，比对永远相等（等于没检查）。
        want = bound_ip_for(self.mac_address)
        if want is not None and str(self.assigned_ip) != want:
            logger.warning(f"静态绑定未生效: {self.device_name or '-'} 想要 {want}，"
                           f"实得 {self.assigned_ip}")
        # 记到本机租约缓存：下次启动用它做 INIT-REBOOT（见 load_lease_cache）
        remember_lease(self.mac_address, self.assigned_ip)
        _CLIENTS_BY_MAC[str(getattr(self, 'mac_address', '') or '').upper().replace('-', ':')] = self
        # 通知 CDHCPModbusServer 立刻起 Modbus 服务器（取代它自己的 5s 轮询）
        if self._on_ip_ready is not None:
            try:
                self._on_ip_ready()
            except Exception:                            # noqa: BLE001
                pass

    def _try_init_reboot(self):
        """
        INIT-REBOOT 快速起步（RFC 2131 §4.3.2，2026-09-20 新增）。

        上次拿过租约的设备，重启后**先**广播一个 REQUEST（requested_addr = 上次地址、
        **不带** server_id），而不是从 DISCOVER 开始。服务器认得这台设备就回 ACK，
        一个往返（本机 <10ms）就把地址续上，省掉整个 DORA 与随之而来的监控轮询。

        - 没有缓存（第一次跑）⇒ 直接返回 False，**完全走原路径，零回归**；
        - NAK / 超时 / 回的地址不是我们要的 ⇒ 打一行 info 后退回完整 DISCOVER；
        - 网关的 DHCP 实现若不支持 INIT-REBOOT（不回 ACK）⇒ 同样退回，只是多花
          INIT_REBOOT_TIMEOUT_S（1.5s），且**每进程只试一次**。
        """
        last_ip = load_lease_cache().get(str(self.mac_address).upper())
        if not last_ip:
            return False
        try:
            request = self._create_dhcp_request(None, last_ip, init_reboot=True)
        except Exception as e:                           # noqa: BLE001
            logger.error(f"INIT-REBOOT 组包失败（退回完整 DISCOVER）: {e}")
            return False
        ack = self._send_and_receive(request, timeout=self.INIT_REBOOT_TIMEOUT_S)
        who = self.device_name or self.mac_address
        if not ack or ack.get('message_type') != 5 or ack.get('yiaddr') != last_ip:
            logger.info(f"INIT-REBOOT 未命中（上次租约 {last_ip}），退回完整 DISCOVER: {who}")
            return False
        self._apply_lease(ack)
        logger.info(f"INIT-REBOOT 命中: 直接续用上次租约 {last_ip}（跳过 DISCOVER）: {who}")
        return True
        
    def forced_restart(self):
        """RFC 3203：收到（已验签的）DHCPFORCERENEW 后**重启 DHCP**。

        做法：清掉当前 IP/租约状态，交回 `_request_loop` 走标准 DORA（DISCOVER/OFFER/
        REQUEST/ACK）重新取址 —— 池已变更时即可拿到新池地址；旧 IP 由服务端按租约回收。
        """
        try:
            if self.assigned_ip:
                logger.info('[RFC3203] restart: drop lease ip=%s mac=%s' % (self.assigned_ip, self.mac_address))
        except Exception:
            pass
        self.assigned_ip = None
        self.lease_start_time = None
        try:
            # 关键：把本机租约缓存也清掉 ⇒ request_ip() 走 DISCOVER（而不是 INIT-REBOOT 老 IP）
            remember_lease(self.mac_address, None, forget=True)
        except Exception:
            pass
        try:
            self._ever_had_ip = True   # 用标准 5s DISCOVER 超时（与"高负载漏 OFFER"一致）
        except Exception:
            pass

    def renew_lease(self):
        """续约IP地址（T1阶段：单播到原DHCP服务器）"""
        if not self.assigned_ip:
            return False

        # 发送RENEW请求
        renew = self._create_dhcp_renew(self.assigned_ip)
        ack = self._send_and_receive(renew, timeout=5)

        if ack and ack['message_type'] == 5:
            self.lease_start_time = time.time()
            if self.renew_mode == 'protocol':
                self.lease_time = ack.get('lease_time', self.lease_time)
                self.t1_time = ack.get('t1_time', None)
                self.t2_time = ack.get('t2_time', None)
                if self.t1_time is None:
                    self.t1_time = self.lease_time / 2
                if self.t2_time is None:
                    self.t2_time = self.lease_time * 7 / 8
            else:
                self._apply_config_mode_lease(ack)
            return True
        else:
            return False
            
    def rebind_lease(self):
        """重新绑定IP地址（T2阶段：广播，请求任何DHCP服务器）"""
        if not self.assigned_ip:
            return False

        # 发送REBIND请求（广播）
        rebind = self._create_dhcp_rebind(self.assigned_ip)
        ack = self._send_and_receive(rebind, timeout=5)

        if ack and ack['message_type'] == 5:
            self.lease_start_time = time.time()
            # 可能获得新的服务器IP
            self.server_ip = ack.get('server_ip', self.server_ip)
            if self.renew_mode == 'protocol':
                self.lease_time = ack.get('lease_time', self.lease_time)
                self.t1_time = ack.get('t1_time', None)
                self.t2_time = ack.get('t2_time', None)
                if self.t1_time is None:
                    self.t1_time = self.lease_time / 2
                if self.t2_time is None:
                    self.t2_time = self.lease_time * 7 / 8
            else:
                self._apply_config_mode_lease(ack)
            return True
        else:
            return False
            
    # ------------------------------------------------------------------ 续约
    def _renew_retry_interval(self, fail_count, remaining_s):
        """
        计算下次续约/重试间隔。

        取"指数退避"与"距下一节点(剩余时间的1/8)"的较大者，再限制在
        [RENEW_RETRY_MIN_S, RENEW_RETRY_MAX_S] 区间：
        - 租约很长时（如 72h，T1→T2 相隔 27h），间隔被上限收敛到 1 小时，
          而不是每十几秒发一次请求并打两条日志——这正是日志涨到 593MB /
          T1 触发 168 万行的根因；
        - 租约很短时（如 60s），退化为最小 5 秒重试，仍能及时续上。
        """
        backoff = self.RENEW_RETRY_MIN_S * (self.RENEW_RETRY_FACTOR ** max(0, fail_count - 1))
        by_remaining = max(0.0, remaining_s) / 8.0
        return max(self.RENEW_RETRY_MIN_S,
                   min(self.RENEW_RETRY_MAX_S, max(backoff, by_remaining)))

    @staticmethod
    def _reset_renew_state(st):
        """复位续约状态（成功后下次续约重新按"首次触发/首次失败"记日志）"""
        st['reported'] = False
        st['fail'] = 0
        st['next_try'] = 0.0
        st['last_summary'] = 0.0

    def _ensure_lease_timers(self):
        """兜底：T1/T2 缺失时按 RFC 2131 默认值（50% / 87.5%）补齐，避免与 None 比较抛异常"""
        if not self.lease_time or self.lease_time <= 0:
            self.lease_time = 86400
        if self.t1_time is None:
            self.t1_time = self.lease_time / 2
        if self.t2_time is None:
            self.t2_time = self.lease_time * 7 / 8

    def _renew_step(self, elapsed, st, stage, use_rebind, deadline):
        """
        续约/重新绑定阶段的一次决策，返回本次应睡眠的秒数。

        :param elapsed: 距本次租约开始已过秒数
        :param st: 续约状态字典（reported/fail/next_try/last_summary）
        :param stage: 日志中的阶段名（如 'T1续约'）
        :param use_rebind: True=广播重新绑定，False=单播续约
        :param deadline: 该阶段的下一个时间节点（T1 阶段=T2，T2 阶段=租约到期）
        """
        now = time.time()

        # 退避等待中：只睡到下次重试点，不发包也不记日志
        if st['next_try'] and now < st['next_try']:
            return min(st['next_try'] - now, self.RENEW_IDLE_POLL_S)

        if not st['reported']:
            logger.info(f"DHCP {stage}触发 (已过{elapsed:.0f}s)")
            st['reported'] = True

        ok = self.rebind_lease() if use_rebind else self.renew_lease()
        if ok:
            logger.info(f"DHCP {stage}成功: IP={self.assigned_ip}, 新租约={self.lease_time:.0f}s")
            self._reset_renew_state(st)
            return self.RENEW_IDLE_POLL_S

        # 失败：指数退避 + 告警聚合（仅首次失败与每 RENEW_SUMMARY_INTERVAL_S 汇总一次）
        st['fail'] += 1
        remaining = max(0.0, deadline - elapsed)
        interval = self._renew_retry_interval(st['fail'], remaining)
        st['next_try'] = now + interval
        if st['fail'] == 1:
            logger.warning(f"DHCP {stage}失败，转入退避重试"
                           f"（首次{interval:.0f}s，上限{self.RENEW_RETRY_MAX_S:.0f}s）")
            st['last_summary'] = now
        elif now - st['last_summary'] >= self.RENEW_SUMMARY_INTERVAL_S:
            logger.warning(f"DHCP {stage}持续失败: 已重试{st['fail']}次, "
                           f"距下一节点还有{remaining:.0f}s, 下次{interval:.0f}s后")
            st['last_summary'] = now

        # T2 阶段一直失败到租约过期：清空 IP，后续由 _request_loop 重新走 DORA
        if use_rebind and elapsed >= self.lease_time:
            logger.warning("DHCP租约已过期，重新获取IP")
            self.assigned_ip = None
            self._reset_renew_state(st)

        return min(interval, self.RENEW_IDLE_POLL_S)

    def _renew_loop(self):
        """
        续约循环线程（支持两种模式），随客户端启动一次、常驻到停止。

        优化点（对照《优化建议.md》P0-2）：
        1. 未到续约点时不发包，只按事件时间轮询；
        2. 续约/重新绑定失败后指数退避（5s→10s→…→1小时上限），
           不再每十几秒重发一次请求并写两条日志；
        3. 日志只在"首次触发 / 首次失败 / 每5分钟汇总 / 成功恢复"时输出。
        """
        st = {'reported': False, 'fail': 0, 'next_try': 0.0, 'last_summary': 0.0}
        while self.is_running:
            try:
                # §2.3-1 消费 FORCERENEW 标志：续约在本线程（客户端自己的续约线程）里
                # 真正发起，嗅探回调线程只负责置标志（见 _packet_callback 的 RFC3203 分支）。
                if getattr(self, '_fr_renew_pending', False):
                    self._fr_renew_pending = False
                    _auto = getattr(self, '_fr_renew_auto', False)
                    logger.info('[RFC3203] forcerenew -> async renew start mac=%s auto=%s'
                                % (self.mac_address, _auto))
                    _ok = False
                    try:
                        _ok = bool(self.renew_lease())
                    except Exception as e:                       # noqa: BLE001
                        logger.warning('[AUTH] async renew exc: %s' % e)
                    logger.info('[AUTH] renew result=%s new_ip=%s mac=%s (async)'
                                % (_ok, self.assigned_ip, self.mac_address))
                    if (not _ok) and _auto:
                        logger.info('[RFC3203] renew failed -> restart DHCP (DISCOVER) mac=%s'
                                    % self.mac_address)
                        self.forced_restart()

                if not self.assigned_ip:
                    # 还没拿到 IP：由 _request_loop 负责，这里只等
                    if self._sleep(self.RENEW_IDLE_POLL_S):
                        break
                    continue

                self._ensure_lease_timers()
                elapsed = time.time() - self.lease_start_time

                if self.renew_mode == 'protocol':
                    # ===== 严格DHCP协议模式（RFC 2131）：T1续约 → T2重新绑定 → 过期重来 =====
                    if self.force_t2_rebind and elapsed < self.t2_time:
                        # T19 测试开关：跳过 T1，让 t2_time 到达时走广播 REBIND
                        self._reset_renew_state(st)
                        sleep_time = min(self.RENEW_IDLE_POLL_S,
                                         max(0.5, self.t2_time - elapsed))
                    elif elapsed < self.t1_time:
                        self._reset_renew_state(st)
                        sleep_time = min(self.RENEW_IDLE_POLL_S, max(0.5, self.t1_time - elapsed))
                    elif elapsed < self.t2_time:
                        sleep_time = self._renew_step(elapsed, st, 'T1续约', False, self.t2_time)
                    else:
                        sleep_time = self._renew_step(elapsed, st, 'T2重新绑定', True, self.lease_time)
                else:
                    # ===== GUI配置模式：租约过半触发续约，失败同样退避 =====
                    half = self.lease_time / 2
                    if elapsed < half:
                        self._reset_renew_state(st)
                        sleep_time = min(self.RENEW_IDLE_POLL_S, max(0.5, half - elapsed))
                    elif elapsed >= self.lease_time:
                        logger.warning("DHCP租约已过期，重新获取IP")
                        self.assigned_ip = None
                        self._reset_renew_state(st)
                        sleep_time = self.RENEW_IDLE_POLL_S
                    else:
                        sleep_time = self._renew_step(elapsed, st, '续约(配置模式)', False, self.lease_time)
            except Exception as e:
                logger.error(f"DHCP续约循环异常: {e}")
                sleep_time = self.RENEW_IDLE_POLL_S

            if self._sleep(max(0.5, sleep_time)):
                break

    def _request_retry_interval(self, fail):
        """
        无 IP 时重新取址的退避间隔：**首轮快、随后指数**（1→2→4→8→…→300s 封顶）。

        2026-09-20 改（session28 定位"设备未就绪窗口 ~15s"的根因之一）：
        - 原来首轮就是 10s（10→20→40→…），叠加 DISCOVER 的 5s 等待 ⇒ 网关刚起来时
          设备最坏要等 **15s** 才开始取址。session28 实测：15:40:36 首次失败 →
          15:40:51 就绪，正好是 5s 等待 + 10s 退避，与观测逐项吻合。现在首轮 1s。
        - 但**不能**只把间隔压小：上百/上千台同时失败时锁步重试会形成广播风暴
          （这正是当年把"固定 10s"改成指数退避的原因）⇒ 加 ±REQUEST_RETRY_JITTER
          抖动，并把结果**封顶在 REQUEST_RETRY_MAX_S**：长期行为与原来一致。
        与 _renew_retry_interval 一样单独成方法，便于离线断言。
        """
        fail = max(1, int(fail))
        base = min(self.REQUEST_RETRY_MAX_S, self.REQUEST_RETRY_MIN_S * (2 ** (fail - 1)))
        jitter = 1.0 + random.uniform(-self.REQUEST_RETRY_JITTER, self.REQUEST_RETRY_JITTER)
        return max(0.1, min(self.REQUEST_RETRY_MAX_S, round(base * jitter, 3)))

    def _request_loop(self):
        """
        请求循环：无 IP 时按指数退避重试（10s→20s→…→300s 上限）。

        优化点（对照《优化建议.md》P0-3）：
        - 原来无 DHCP 服务器时固定每 10s 广播一次 DISCOVER，上千台设备即上百包/秒；
          现在退避重试，且只在"首次失败 / 每 10 次失败"记日志；
        - 续约线程不再由本循环反复创建，消除"线程已创建但未 start 就被 stop() join"
          的竞态（现场日志累计 1159 次 cannot join thread before it is started）。
        """
        fail = 0
        next_try = 0.0
        while self.is_running:
            # 顶层兜底：任何意外异常都不能让这个线程死掉——否则设备永远不再发
            # DISCOVER、再也拿不到IP，且daemon线程死亡时没有任何日志之外的提示
            try:
                if self.assigned_ip:
                    fail = 0
                    next_try = 0.0
                    if self._sleep(1):        # 已拿到 IP，空转检查停止信号
                        break
                    continue

                now = time.time()
                if next_try and now < next_try:
                    if self._sleep(min(self.RENEW_IDLE_POLL_S, next_try - now)):
                        break
                    continue

                # request_ip() 内部在成功时已记录"DHCP获取IP成功"。
                # 本进程还从没拿到过 IP（= 模拟器刚起、网关还没起来）时，DISCOVER 只等
                # DISCOVER_FIRST_TIMEOUT_S（1.5s）而不是 5s —— 那是 session28 那 15s 里的 5s。
                # 之后（含"高负载下漏了 OFFER"）一律回到标准 5s，行为不变。
                first = (fail == 0 and not self._ever_had_ip)
                if self.request_ip(discover_timeout=self.DISCOVER_FIRST_TIMEOUT_S if first else None):
                    fail = 0
                    next_try = 0.0
                    continue

                fail += 1
                interval = self._request_retry_interval(fail)
                next_try = time.time() + interval
                if fail == 1:
                    logger.warning(f"未获取到DHCP响应（网段内可能没有DHCP服务器），"
                                   f"转入退避重试（首次{interval:.0f}s，上限{self.REQUEST_RETRY_MAX_S:.0f}s）")
                elif fail % 10 == 0:
                    logger.warning(f"仍未获取到IP: 已重试{fail}次, 下次{interval:.0f}s后重试")
            except Exception as e:
                logger.error(f"DHCP请求循环异常（将继续重试）: {e}")
                if self._sleep(self.RENEW_IDLE_POLL_S):
                    break

    def start(self):
        """启动DHCP客户端（请求线程与续约线程各启动一次，常驻到停止）"""
        self._stop_event.clear()
        self.is_running = True
        self.client_thread = threading.Thread(target=self._request_loop, daemon=True)
        self.client_thread.start()
        self.renew_thread = threading.Thread(target=self._renew_loop, daemon=True)
        self.renew_thread.start()

    def stop(self):
        """停止DHCP客户端，释放IP"""
        # 先发停止信号：让请求/续约线程从睡眠里立刻醒来（见 _sleep 说明）
        self._stop_event.set()
        # 本机租约缓存里保留这条记录：停下再起时仍可走 INIT-REBOOT 快速续用
        # （服务器若已把地址分给别人，会回 NAK，我们自动退回 DISCOVER —— 安全）
        # 再发送DHCP RELEASE通知服务器释放IP
        if self.assigned_ip:
            try:
                self.release_ip()
                logger.info(f"DHCP客户端停止前已发送RELEASE: {self.mac_address}")
            except Exception as e:
                logger.error(f"停止DHCP客户端时发送RELEASE失败: {e}")
        self.is_running = False
        safe_join(self.client_thread, timeout=2, name='DHCP请求')
        safe_join(self.renew_thread, timeout=2, name='DHCP续约')
        # 注销设备名称
        if self.device_name:
            unregister_device_name(self.device_name)
        
    def get_ip(self):
        """获取分配的IP地址"""
        return self.assigned_ip
        
    def get_mac(self):
        """获取MAC地址"""
        return self.mac_address
        
    def get_device_name(self):
        """获取设备名称"""
        return self.device_name
        
    def set_lease_time(self, lease_time):
        """设置租约时间"""
        self.lease_time = lease_time
        
    def get_lease_time(self):
        """获取租约时间"""
        return self.lease_time
        
    def set_renew_mode(self, renew_mode):
        """设置续约模式：'protocol'或'config'"""
        self.renew_mode = renew_mode
        
    def get_renew_mode(self):
        """获取续约模式"""
        return self.renew_mode
        
    def _normalize_ip(self, ip_value):
        """标准化IP地址为点分十进制字符串，兼容Scapy多种返回类型"""
        if ip_value is None:
            return "0.0.0.0"
        # 已经是标准字符串
        if isinstance(ip_value, str) and '.' in ip_value:
            return ip_value
        # bytes 类型：如 b'\xac\x28\x64\x01'
        if isinstance(ip_value, bytes):
            import socket
            try:
                return socket.inet_ntoa(ip_value[:4])
            except Exception:
                pass
        # Scapy Net 对象或其他可转换类型
        try:
            return str(ip_value)
        except Exception:
            pass
        # 兜底返回
        return "0.0.0.0"

    def _normalize_mac_or_broadcast(self, mac_value, fallback_broadcast=True):
        """标准化MAC地址为冒号十六进制格式，非MAC地址时回退到广播地址"""
        if mac_value is None:
            return "ff:ff:ff:ff:ff:ff" if fallback_broadcast else "00:00:00:00:00:00"
        # 已经是标准MAC格式 (xx:xx:xx:xx:xx:xx)
        if isinstance(mac_value, str) and ':' in mac_value and mac_value.count(':') == 5:
            return mac_value
        # bytes 类型 (6字节MAC)
        if isinstance(mac_value, bytes) and len(mac_value) >= 6:
            try:
                return ':'.join(f'{b:02x}' for b in mac_value[:6])
            except Exception:
                pass
        # 看起来像IP地址（含点号但不含冒号）— 不能当MAC用
        if isinstance(mac_value, str) and '.' in mac_value and ':' not in mac_value:
            # IP地址被误用于MAC位置，回退到广播
            return "ff:ff:ff:ff:ff:ff" if fallback_broadcast else "00:00:00:00:00:00"
        # 尝试str转换
        try:
            s = str(mac_value)
            if ':' in s and s.count(':') == 5:
                return s
        except Exception:
            pass
        return "ff:ff:ff:ff:ff:ff" if fallback_broadcast else "00:00:00:00:00:00"

    def release_ip(self):
        """释放IP地址（发送DHCP RELEASE）"""
        if self.assigned_ip:
            # 标准化所有IP地址参数，避免Scapy解析异常
            src_ip = self._normalize_ip(self.assigned_ip)
            dst_ip = self._normalize_ip(self.server_ip)
            ciaddr_ip = self._normalize_ip(self.assigned_ip)
            server_id_ip = self._normalize_ip(self.server_ip)
            # 标准化MAC地址：self.router可能是IP地址而非有效MAC
            dst_mac = self._normalize_mac_or_broadcast(self.router)

            xid = self._get_next_transaction_id()
            release = (Ether(src=self.mac_address, dst=dst_mac) /
                     IP(src=src_ip, dst=dst_ip) /
                     UDP(sport=68, dport=67) /
                     BOOTP(op=1, htype=1, hlen=6, hops=0, xid=xid, secs=0, flags=0,
                           ciaddr=ciaddr_ip, yiaddr="0.0.0.0", siaddr="0.0.0.0", giaddr="0.0.0.0",
                           chaddr=self.mac_bytes + b'\x00'*10) /
                     DHCP(options=[("message-type", "release"),
                                  ("server_id", server_id_ip),
                                  "end"]))
            release = pad_dhcp_packet(release)      # §2.3-5 补齐 >= 300B
            safe_sendp(release, iface=self.interface, verbose=False)

            self.assigned_ip = None

__all__ = [n for n in list(globals()) if not n.startswith('__')]
