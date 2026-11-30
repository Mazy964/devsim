# -*- coding: utf-8 -*-
"""
设备管理器（后端核心，**不依赖 tkinter**）

职责：
    - 设备登记表（唯一数据源；前端只读，写操作一律走本类方法，并广播事件）
    - 设备生命周期：启动 / 停止 / 删除（含内存与变化模式装配、单独寄存器配置重放）
    - 状态刷新：DHCP 拿到的 IP、已连接客户端、状态枚举都在后端算好
    - 事件通知：device_added / device_removed / device_state_changed / devices_saved / devices_restored
    - 持久化：保存与恢复设备清单（复用 device_store，逻辑与前几轮一致）

搬迁自 sim_gui.py 的方法：_start_device / _stop_device / _delete_device /
_restore_register_configs；refresh_status 的后端部分整理为 update_device_status / refresh_statuses。
"""
import os
import struct
import threading
import ipaddress
from collections import Counter
from types import MappingProxyType

from sim_logger import logger
from core.models import DeviceInfo, DeviceStatus, DeviceType, MemoryType
import device_store


class DeviceManager:
    """设备管理器：设备生命周期与状态的唯一入口"""

    def __init__(self, memory_service, network_service, event_bus=None, interface_provider=None):
        self.devices = {}                      # 设备登记表（前端请只读）
        self.memory = memory_service
        self.network = network_service
        self.events = event_bus
        self._interface_provider = interface_provider
        self._lock = threading.RLock()

    # ------------------------------------------------------------ 基础设施
    def log(self, message):
        """原 GUI 的 self.log，搬迁过来的代码沿用这个名字"""
        logger.info(message)

    def _emit(self, topic, **payload):
        if self.events is not None:
            self.events.emit(topic, **payload)

    def set_interface_provider(self, provider):
        """前端注入"当前网卡名"的获取方式（GUI 用下拉框变量，命令行用参数）"""
        self._interface_provider = provider

    def _require_interface(self):
        interface = self._interface_provider() if self._interface_provider else None
        if not interface:
            raise ValueError("未选择网络接口")
        return interface

    def _add_ip_to_interface(self, interface, ip, subnet_mask=None):
        return self.network.add_ip_to_interface(interface, ip, subnet_mask)

    def _remove_ip_from_interface(self, interface, ip):
        return self.network.remove_ip_from_interface(interface, ip)

    # ------------------------------------------------------------ 登记表 API
    def add(self, device):
        with self._lock:
            self.devices[device.device_id] = device
        self._emit('device_added', device=device)
        return device

    def get(self, device_id):
        return self.devices.get(device_id)

    def list_devices(self):
        with self._lock:
            return list(self.devices.values())

    def list_ids(self):
        with self._lock:
            return list(self.devices.keys())

    def view(self):
        """
        登记表的**只读视图**（前端只能用这个）。

        返回 MappingProxyType 包装的字典：前端可以照常 `.get()/.values()/in/[]`，
        但任何写入都会立刻抛 TypeError —— 从机制上防止"绕过后端直接改登记表"。

        返回的是**快照**（dict(self.devices)）：另一线程并发增删设备时，
        正在迭代视图的前端不会撞上 "dictionary changed size during iteration"。
        """
        with self._lock:
            return MappingProxyType(dict(self.devices))

    def remove(self, device_id):
        with self._lock:
            device = self.devices.pop(device_id, None)
        if device is not None:
            self._emit('device_removed', device=device, device_id=device_id)
        return device

    def clear(self):
        """
        清空设备登记表。

        清表前必须先让每台设备走完删除流程（停止从站线程、释放监听端口、
        把后端加到网卡上的 IP 移除），否则运行中的从站会变成无人管理的孤儿：
        端口仍被占用，却再也无法通过接口停止。
        """
        for device in self.list_devices():
            try:
                self._delete_device(device)
            except Exception as e:
                self.log(f"清空设备时停止/删除失败: {getattr(device, 'name', '?')}, 错误: {e}")
                # 删除流程失败也要把登记表清掉，避免半残留状态反复报错
                with self._lock:
                    self.devices.pop(device.device_id, None)

    def count(self):
        return len(self.devices)

    # ------------------------------------------------------------ 状态
    def refresh_statuses(self):
        """刷新所有设备状态；返回状态发生变化的设备列表"""
        changed = []
        for device in self.list_devices():
            old_status = device.status
            self.update_device_status(device)
            if device.status != old_status:
                changed.append(device)
        for device in changed:
            self._emit('device_state_changed', device=device, status=device.status)
        return changed

    def statuses(self):
        """可序列化的状态快照（供前端/HTTP 接口展示）"""
        snapshot = []
        for device in self.list_devices():
            snapshot.append({
                'device_id': device.device_id,
                'name': device.name,
                'device_type': device.device_type,
                'addr': device.addr,
                'port': device.port,
                'status': device.status,
                'ip': device.ip,
                'mac': device.mac,
                'device_name': device.device_name,
                'lease_time': device.lease_time,
                'renew_mode': getattr(device, 'renew_mode', 'protocol'),
                'connected_clients': list(device.connected_clients or []),
            })
        return snapshot

    # ------------------------------------------------------------ 生命周期（公共入口）
    def start(self, device):
        if device is None:
            raise ValueError("设备不存在")
        if device.status != DeviceStatus.NOT_STARTED:
            return False
        ok = self._start_device(device)
        self._emit('device_state_changed', device=device, status=device.status)
        return ok

    def stop(self, device):
        if device is None:
            raise ValueError("设备不存在")
        self._stop_device(device)
        self._emit('device_state_changed', device=device, status=device.status)
        return True

    def delete(self, device):
        if device is None:
            raise ValueError("设备不存在")
        device_id = device.device_id
        self._delete_device(device)
        self._emit('device_removed', device=device, device_id=device_id)
        return True

    # ------------------------------------------------------------ 持久化（复用 device_store）
    def default_store_path(self):
        from sim_logger import get_log_dir
        return os.path.join(get_log_dir(), device_store.DEFAULT_FILENAME)

    def save(self, path=None):
        path = path or self.default_store_path()
        devices = self.list_devices()
        # §2.3-7 空表也允许保存：原来直接拒绝，用户删光设备后想固化“空配置”
        # （或备份场景）保存不了。device_store.save 对空清单本来就支持。
        if not devices:
            devices = []
        ok, message = device_store.save(path, devices)
        if ok:
            self._emit('devices_saved', path=path, count=len(devices))
        return ok, message

    def load(self, path=None):
        return device_store.load(path or self.default_store_path())

    def restore(self, payload):
        """按保存的清单重建设备（不启动）；返回 (恢复数, 跳过数, 日志行列表)"""
        restored = skipped = 0
        messages = []
        for index, data in enumerate(payload.get('devices', [])):
            try:
                fields, _ = device_store.device_fields_from_dict(data)
            except Exception as e:
                messages.append(f"恢复设备失败（第 {index + 1} 条记录解析异常）: {e}")
                skipped += 1
                continue

            device_id = fields.get('device_id')
            device_type = fields.get('device_type')
            addr = fields.get('addr')
            port = fields.get('port')

            with self._lock:
                already_exists = device_id in self.devices
            if already_exists:
                messages.append(f"恢复设备跳过（已存在同ID）: {device_id}")
                skipped += 1
                continue
            if device_type == DeviceType.STATIC_IP:
                if any(d.device_type == DeviceType.STATIC_IP and d.addr == addr and d.port == port
                       for d in self.list_devices()):
                    messages.append(f"恢复设备跳过（IP:端口已被占用）: {device_id}")
                    skipped += 1
                    continue
            else:
                if any(d.device_type == DeviceType.DHCP and
                       (d.mac == fields.get('mac') or d.device_name == fields.get('device_name'))
                       for d in self.list_devices()):
                    messages.append(f"恢复设备跳过（MAC或设备名重复）: {device_id}")
                    skipped += 1
                    continue

            device = DeviceInfo(device_id, device_type, fields.get('name') or device_id, addr, port)
            for key in ('mac', 'device_name', 'interface', 'lease_time', 'renew_mode',
                        'response_delay', 'subnet_mask', 'xml_config'):
                if fields.get(key) is not None:
                    setattr(device, key, fields[key])
            if fields.get('memory_config'):
                device.memory_config = fields['memory_config']
            if fields.get('register_configs'):
                device.register_configs = fields['register_configs']

            self.memory.init_device_memory(device)
            saved_memory = fields.get('device_memory')
            if saved_memory:
                for mem_type, data_bytes in saved_memory.items():
                    current = device.device_memory.get(mem_type)
                    if current is None or not current:
                        device.device_memory[mem_type] = bytearray(data_bytes)
                    elif len(current) == len(data_bytes):
                        device.device_memory[mem_type] = bytearray(data_bytes)
                    else:
                        messages.append(f"设备 {device_id} 的 {mem_type} 内存长度与配置不一致，已按配置初始化")
            if fields.get('address_maps'):
                # 文件里的映射可能被手工改过/已损坏：handler 按连续切片访问内存，
                # 索引不连续的映射一旦进入运行态会导致读写错位，必须拦在构建期
                maps_ok, maps_msg = self.memory.check_address_map_contiguous(fields['address_maps'])
                if maps_ok:
                    device.address_maps = fields['address_maps']
                else:
                    messages.append(f"设备 {device_id} 的地址映射索引不连续，已忽略并按配置重建: {maps_msg}")

            self.add(device)
            restored += 1

        self._emit('devices_restored', restored=restored, skipped=skipped)
        return restored, skipped, messages

    # ------------------------------------------------------------ 状态计算（原 GUI.refresh_status 的后端部分）
    def update_device_status(self, device):
        """计算单台设备的运行状态与已连接客户端（原来的 refresh_status 主体）"""
        if device is None:
            return
        try:
            if device.server_instance:
                if device.device_type == DeviceType.DHCP:
                    # DHCP设备
                    current_ip = device.server_instance.get_ip()
                    if current_ip:
                        device.ip = current_ip
                        if device.status != DeviceStatus.COMMUNICATING:
                            device.status = DeviceStatus.COMMUNICATING
                    else:
                        # 租约丢失/未拿到 IP：无论之前是"通信中"还是"未通信"都回退为
                        # "未获取IP"（原来"通信中"时 pass 会永久卡在通信中）；
                        # 已连接客户端一并清掉，避免展示历史连接
                        device.status = DeviceStatus.NO_IP
                        device.connected_clients = []
                else:
                    # 静态IP设备
                    device.status = DeviceStatus.COMMUNICATING

                # 获取已连接的客户端IP地址
                if hasattr(device.server_instance, 'clientmap'):
                    connected_ips = []
                    clientmap_snapshot = {}
                    if hasattr(device.server_instance, 'clientmap_lock'):
                        with device.server_instance.clientmap_lock:
                            clientmap_snapshot = device.server_instance.clientmap.copy()
                    else:
                        clientmap_snapshot = device.server_instance.clientmap.copy()

                    for client_addr, client_obj in list(clientmap_snapshot.items()):
                        try:
                            # 静态IP设备：client_obj是socket对象
                            if hasattr(client_obj, 'getpeername'):
                                try:
                                    peer_info = client_obj.getpeername()
                                    if isinstance(peer_info, tuple) and len(peer_info) >= 2:
                                        connected_ips.append(str(peer_info[0]))
                                except Exception:
                                    pass
                            # DHCP设备：client_addr是(client_ip, client_port)元组
                            elif isinstance(client_addr, tuple) and len(client_addr) >= 1:
                                connected_ips.append(str(client_addr[0]))
                        except Exception:
                            pass

                    ip_counter = Counter(connected_ips)
                    device.connected_clients = [f"{ip} ({count})" for ip, count in ip_counter.items()]
            else:
                # 未运行：清空已连接客户端列表，避免设备停止后仍显示历史连接
                device.connected_clients = []
        except Exception as e:
            self.log(f"刷新设备状态失败 {device.name}: {e}")
            device.status = DeviceStatus.NOT_COMMUNICATING

    # ------------------------------------------------------------ 以下为整段搬迁的启动/停止/删除逻辑
    def _start_device(self, device):
        """启动单个设备（内部方法）"""
        # 延迟导入 Modbus 从站实现：CDHCPModbusServer 会 import scapy，
        # 放在函数里可以让后端在没有 scapy 的环境下也能被导入（例如只查看接口契约）
        from CModbusServer import CModbusServer
        from CDHCPModbusServer import CDHCPModbusServer

        if device.status != DeviceStatus.NOT_STARTED:
            return False

        try:
            # self.log(f"[DEBUG] 启动设备前：device_id={device.device_id}, has memory_config={hasattr(device, 'memory_config')}, memory_config={getattr(device, 'memory_config', 'N/A')}")
            # self.log(f"正在启动设备: {device.name}")

            # 获取响应延迟配置
            response_delay = getattr(device, 'response_delay', 0.01)  # 默认10ms

            if device.device_type == DeviceType.DHCP:
                # DHCP设备启动逻辑
                interface = self._require_interface()
                if not interface:
                    raise ValueError("未选择网络接口")

                # 统一的内存配置。
                # 原来 GUI 里有两条启动路径，构造的配置不一样：单台/批量按钮那条带了
                # 地址映射（coils_map 等），而批量操作对话框走 _start_device 那条没带 ——
                # 结果同一个 XML 设备从不同入口启动，Modbus 地址映射会不一样。
                # 这里统一取"完整版"：数量 + 初值 + 地址映射。
                if hasattr(device, 'xml_config') and device.xml_config:
                    source = self.memory.calculate_memory_from_xml(device.xml_config)
                else:
                    source = device.memory_config or {}

                scapy_memory_config = {}
                for mem_type in (MemoryType.COILS, MemoryType.DISINPUT,
                                 MemoryType.INPUTREG, MemoryType.HOLDREG):
                    cfg = source.get(mem_type, {}) or {}
                    scapy_memory_config[mem_type] = cfg.get('count', 0)
                    scapy_memory_config[mem_type + '_value'] = cfg.get('value', 0)
                    # 地址映射要传"包装结构"（含 reverse_map），不能把扁平的
                    # address_map {索引: 地址} 直接塞过去——ScapyTCPConnection 的
                    # 地址查找找的是 'reverse_map' 键，扁平结构会让 XML 非连续
                    # 地址静默退回线性映射（工作守则 4.1 的核心要求失效）
                    maps = (getattr(device, 'address_maps', None) or {}).get(mem_type) or {}
                    if maps.get('reverse_map'):
                        scapy_memory_config[mem_type + '_map'] = maps
                    elif cfg.get('reverse_map'):
                        scapy_memory_config[mem_type + '_map'] = {
                            'addresses': cfg.get('addresses', []),
                            'address_map': cfg.get('address_map', {}),
                            'reverse_map': cfg.get('reverse_map', {}),
                        }
                    else:
                        scapy_memory_config[mem_type + '_map'] = {}

                # 创建DHCP服务器实例
                device.server_instance = CDHCPModbusServer(
                    interface=interface,
                    mac_address=device.mac,
                    port=device.port,
                    lease_time=device.lease_time,
                    device_name=device.device_name,
                    memory_config=scapy_memory_config,
                    device_mem=device.device_memory,
                    renew_mode=getattr(device, 'renew_mode', 'protocol')
                )
                
                device.server_instance.start()

                # 响应延迟统一为秒；服务器类只提供 set_timeout（不存在 set_response_delay），
                # 原来的 hasattr 判断永远为 False，延迟配置被静默丢弃
                if response_delay and hasattr(device.server_instance, 'set_timeout'):
                    device.server_instance.set_timeout(response_delay)

                # 设置寄存器变化模式（如果有配置）
                if hasattr(device, 'memory_config') and device.memory_config:
                    self.memory.apply_change_modes(device.server_instance, device.memory_config)
                else:
                    self.log(f"DHCP设备：没有memory_config或memory_config为空")

                # 恢复单独配置的寄存器：原来只在"配置寄存器"时同步到服务器实例，
                # 设备停止再启动后就丢了（本次一并修复）
                self._restore_register_configs(device)
            else:
                # 静态IP设备启动逻辑
                # 调试：打印external_mem的值
                if 'holdreg' in device.device_memory and len(device.device_memory['holdreg']) >= 2:
                    holdreg_val = struct.unpack('>H', device.device_memory['holdreg'][0:2])[0]
                    # self.log(f"[DEBUG] 启动前 external_mem[holdreg][0:2]={holdreg_val}")
                # 启动前确保 IP 在网卡上：正常退出时 cleanup_added_ips 会把后端加的
                # IP 摘掉，恢复清单后直接启动必然 bind 失败（WinError 10049）；
                # 崩溃残留（IP 在网卡但登记表丢失）场景同理。已存在（True）或查询
                # 失败（None，按现状继续尝试 bind）时不动；明确不存在才补加。
                # 回环地址（127.x.x.x）不在任何网卡上也不需要加，直接跳过。
                is_loopback = False
                try:
                    is_loopback = ipaddress.ip_address(device.addr).is_loopback
                except ValueError:
                    pass
                if device.interface and device.addr and not is_loopback:
                    ip_exists = self.network.ip_exists_on_interface(device.interface, device.addr)
                    if ip_exists is False:
                        if not self._add_ip_to_interface(device.interface, device.addr,
                                                         getattr(device, 'subnet_mask', None)):
                            raise RuntimeError(
                                f"向网卡 {device.interface} 添加 IP {device.addr} 失败"
                                f"（需要管理员权限，或网卡被禁用），设备未启动")
                # 创建静态IP服务器实例
                device.server_instance = CModbusServer(
                    addr=device.addr,
                    port=device.port,
                    address_maps=device.address_maps,
                    external_mem=device.device_memory
                )
                
                device.server_instance.start()

                # 绑定失败必须抛出来：否则设备会被标成"未通信"、启动接口报成功，
                # 而实际没有任何监听（用户填了不属于本机网卡的 IP、或端口被占用时
                # 很常见），现场只能靠日志里一行 ERROR 才看得出来。
                if not device.server_instance.is_running():
                    failed_instance = device.server_instance
                    device.server_instance = None
                    try:
                        failed_instance.stop()
                    except Exception:
                        pass
                    raise RuntimeError(
                        f"{device.addr}:{device.port} 绑定失败"
                        f"（该 IP 不属于本机网卡，或端口已被占用），设备未启动")

                # 响应延迟统一为秒；服务器类只提供 set_timeout（不存在 set_response_delay）
                if response_delay and hasattr(device.server_instance, 'set_timeout'):
                    device.server_instance.set_timeout(response_delay)

                # 设置寄存器变化模式（如果有配置）
                if hasattr(device, 'memory_config') and device.memory_config:
                    self.memory.apply_change_modes(device.server_instance, device.memory_config)
                else:
                    self.log(f"DHCP设备：没有memory_config或memory_config为空")

                # 恢复单独配置的寄存器：原来只在"配置寄存器"时同步到服务器实例，
                # 设备停止再启动后就丢了（本次一并修复）
                self._restore_register_configs(device)

            device.status = DeviceStatus.NOT_COMMUNICATING
            self.log(f"设备启动成功: {device.name}")
            return True

        except Exception as e:
            self.log(f"启动设备失败: {device.name}, 错误: {e}")
            raise e

    def _stop_device(self, device):
        """停止单个设备（内部方法）"""
        if device.server_instance:
            try:
                device.server_instance.stop()
                device.server_instance = None
            except Exception as e:
                self.log(f"停止设备时出错: {device.name}, 错误: {e}")
                raise e

        device.status = DeviceStatus.NOT_STARTED
        device.ip = None
        device.connected_clients = []  # 停止后不再展示历史连接

        self.log(f"设备停止成功: {device.name}")

    def _delete_device(self, device):
        """删除单个设备（内部方法）"""
        try:
            # 先停止设备
            if device.server_instance:
                self._stop_device(device)

            # 如果是静态IP设备，从网卡删除IP（需要检查其他设备是否使用该IP）
            if device.device_type == DeviceType.STATIC_IP and device.interface and device.addr:
                # 只删后端自己加的 IP：登记表里没有，说明是用户手工配置的，不能动
                if not self.network.was_ip_added(device.interface, device.addr):
                    should_remove_ip = False
                else:
                    # 检查其他设备是否使用该IP
                    other_devices_using_ip = []
                    for dev_id, dev in list(self.devices.items()):
                        if dev_id != device.device_id and dev.device_type == DeviceType.STATIC_IP and dev.addr == device.addr:
                            other_devices_using_ip.append(dev.name)
                    should_remove_ip = not other_devices_using_ip
                    # if other_devices_using_ip:
                    #     self.log(f"设备 {device.name} 的IP {device.addr} 被其他设备使用: {', '.join(other_devices_using_ip)}，不删除该IP")

                if should_remove_ip:
                    # self.log(f"删除设备IP: {device.addr}")
                    try:
                        self._remove_ip_from_interface(device.interface, device.addr)
                    except Exception as e:
                        self.log(f"从网卡删除IP失败: {device.addr}, 错误: {e}")
                        # 不阻断删除流程，仅记录错误

            # 从设备列表删除
            device_id = device.device_id
            with self._lock:
                self.devices.pop(device_id, None)

            # self.log(f"设备删除成功: {device.name}")
            
        except Exception as e:
            self.log(f"删除设备失败: {device.name}, 错误: {e}")
            raise e
    
    # ------------------------------------------------------- 设备清单持久化

    def _restore_register_configs(self, device):
        """
        把设备上"单独配置的寄存器"同步到刚启动的服务器实例。

        原来只在用户点"设置选中寄存器"时同步一次，设备停止（服务器实例销毁）后重启，
        单独配置的 fixed/no_change 就丢了。现在每次启动后统一重放一次。
        """
        register_configs = getattr(device, 'register_configs', None)
        if not register_configs:
            return
        for mem_type in (MemoryType.COILS, MemoryType.DISINPUT,
                         MemoryType.HOLDREG, MemoryType.INPUTREG):
            if register_configs.get(mem_type):
                try:
                    self.memory.sync_register_configs_to_server(device, mem_type)
                except Exception as e:
                    self.log(f"恢复单独寄存器配置失败: {device.name} {mem_type}, 错误: {e}")
