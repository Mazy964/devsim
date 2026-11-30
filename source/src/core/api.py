# -*- coding: utf-8 -*-
"""
后端统一门面 BackendAPI —— 前端的唯一入口

分层约定：
    - **前端（tkinter GUI / HTTP 客户端）只允许调用本类暴露的方法**，
      不再直接操作 CModbusServer/CDHCPModbusServer 实例、不再自己算内存配置、
      不再自己拼地址映射、不再自己读写 cm941sim_devices.json；
    - 后端（core/）**不 import tkinter**，可被命令行、HTTP 接口、未来的 Web 前端复用；
    - 事件通过 EventBus 广播（见 core/events.py），前端订阅后刷新界面。

组成：
    events   —— 事件总线
    memory   —— 内存/寄存器服务（MemoryService）
    network  —— 网卡 IP 增删（NetworkService）
    xml      —— XML 结构互转（XmlService）
    devices  —— 设备登记表与生命周期（DeviceManager，含持久化）

能复用的模块一律直接复用：
    modbus_framing.py（分帧/异常码）、sim_logger.py（日志）、CModbusServer/CDHCPModbusServer
    （从站实现）、device_store.py（设备清单序列化）。
"""
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from sim_logger import logger
from core.events import EventBus
from core.models import DeviceInfo, DeviceStatus, DeviceType, MemoryType
from core.memory_service import MemoryService
from core.network_service import NetworkService
from core.xml_service import XmlService
from core.device_manager import DeviceManager

DEFAULT_MEMORY_CONFIG = {
    MemoryType.COILS: {'count': 10, 'mode': 'fixed', 'value': 1},
    MemoryType.DISINPUT: {'count': 10, 'mode': 'fixed', 'value': 1},
    MemoryType.HOLDREG: {'count': 10, 'mode': 'fixed', 'value': 136},
    MemoryType.INPUTREG: {'count': 10, 'mode': 'fixed', 'value': 136},
}


def default_memory_config():
    """非 XML 设备的默认内存配置（与工作守则 3.x 一致）"""
    return {mem_type: dict(cfg) for mem_type, cfg in DEFAULT_MEMORY_CONFIG.items()}


def _default_mac_generator():
    """默认 MAC 生成器：延迟导入，避免 core 在没有 scapy 的环境下无法 import"""
    from CDHCPModbusServer import generate_unique_mac
    return generate_unique_mac()


def _validate_response_delay(response_delay):
    """
    响应延迟（单位：秒）合法范围 0~10，越界直接拒绝。
    契约：后端一律按秒计（GUI 侧以毫秒做 0-10000 校验，调用前自行换算）。
    """
    try:
        delay = float(response_delay)
    except (TypeError, ValueError):
        raise ValueError(f"响应延迟（单位：秒）必须是数字: {response_delay!r}")
    if not 0 <= delay <= 10:
        raise ValueError(f"响应延迟（单位：秒）超出合法范围(0-10): {response_delay}")
    return delay


# ---------------------------------------------------------------- 对外导出
# 前端（tkinter / 命令行 / Web）只需要 from core.api import ... 这一处入口：
# 门面 + 领域模型都在这里导出，避免前端去 import core 的内部模块。
__all__ = ['BackendAPI', 'DeviceInfo', 'DeviceStatus', 'DeviceType', 'MemoryType',
           'default_memory_config']


class BackendAPI:
    """后端门面：所有前端都通过它使用后端能力"""

    def __init__(self, interface_provider=None, mac_generator=None, enable_events=True):
        self.events = EventBus() if enable_events else None
        self.memory = MemoryService(self.events)
        self.network = NetworkService(self.events)
        self.xml = XmlService(self.events)
        self.devices = DeviceManager(self.memory, self.network, self.events,
                                     interface_provider=interface_provider)
        self._mac_generator = mac_generator
        self._started_at = time.time()

    # ------------------------------------------------------------ 前端注入口
    def set_interface_provider(self, provider):
        """注入"当前网卡名"的获取方式（GUI 传下拉框变量，命令行传参数）"""
        self.devices.set_interface_provider(provider)

    # ------------------------------------------------------------ 运行环境
    def start_runtime(self):
        """启动后端运行时（寄存器变化模式依赖的全局计时器）"""
        from global_timer import GlobalTimer
        GlobalTimer().start()

    def stop_runtime(self):
        """停止后端运行时（退出前调用）"""
        try:
            from global_timer import GlobalTimer
            GlobalTimer().stop()
        except Exception:
            pass
        # 关掉虚拟网络共享嗅探器（ARP/TCP），释放 Npcap 句柄与线程
        try:
            from virtual_net import stop_all_dispatchers
            stop_all_dispatchers()
        except Exception as e:
            logger.error(f"关闭共享嗅探器失败: {e}")

    def store_path(self):
        """设备清单文件路径（前端不再自己拼路径 / 不依赖 device_store）"""
        return self.devices.default_store_path()

    # ------------------------------------------------------------ 系统工具
    def list_interfaces(self):
        """列出可用网络接口（延迟导入，避免后端在无 scapy 环境下不可用）"""
        from CDHCPModbusServer import list_network_interfaces
        return list_network_interfaces()

    def is_device_name_available(self, name):
        """设备名是否可用（DHCP 设备名全局唯一）"""
        from CDHCPModbusServer import is_device_name_available as _check
        return _check(name)

    def set_mac_generator(self, generator):
        """注入 MAC 生成器（默认用 CDHCPModbusServer.generate_unique_mac）"""
        self._mac_generator = generator

    def generate_mac(self):
        if self._mac_generator is not None:
            return self._mac_generator()
        return _default_mac_generator()

    # ------------------------------------------------------------ 创建设备
    def create_static_device(self, addr, port, name=None, memory_config=None,
                             interface=None, response_delay=0.01,
                             subnet_mask='255.255.255.0'):
        """
        创建一台静态 IP 设备（只创建设置，不启动）。

        :return: DeviceInfo
        """
        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError(f"端口超出合法范围(1-65535): {port}")
        device_id = f"{addr}:{port}"
        if device_id in self.devices.devices:
            raise ValueError(f"设备已存在: {device_id}")

        device = DeviceInfo(device_id, DeviceType.STATIC_IP,
                            name or f"Device-{port}", addr, port)
        device.interface = interface or self._current_interface()
        device.response_delay = _validate_response_delay(response_delay)
        device.subnet_mask = subnet_mask
        device.memory_config = memory_config or default_memory_config()
        self.memory.init_device_memory(device)
        self.devices.add(device)
        return device

    def create_dhcp_device(self, name, interface=None, port=502, mac=None, lease_time=86400,
                           renew_mode='protocol', response_delay=0.01,
                           xml_config=None, memory_config=None):
        """
        创建一台 DHCP 虚拟设备（只创建设置，不启动）。

        :return: DeviceInfo
        """
        interface = interface or self._current_interface()
        if not interface:
            raise ValueError("未选择网络接口")
        mac = mac or self.generate_mac()
        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError(f"端口超出合法范围(1-65535): {port}")
        device_id = f"{interface}:{mac}:{port}"
        if device_id in self.devices.devices:
            raise ValueError(f"设备已存在: {device_id}")

        device = DeviceInfo(device_id, DeviceType.DHCP, name, interface, port)
        device.mac = mac
        device.interface = interface
        device.device_name = name
        device.lease_time = lease_time
        device.renew_mode = renew_mode
        device.response_delay = _validate_response_delay(response_delay)
        if xml_config:
            device.xml_config = xml_config
            device.memory_config = memory_config or self.memory.calculate_memory_from_xml(xml_config)
        else:
            device.memory_config = memory_config or default_memory_config()
        self.memory.init_device_memory(device)
        self.devices.add(device)
        return device

    def create_device_from_config(self, fields):
        """
        按"配置字典"创建设备（设备清单导入 / XML 批量导入 / 其它前端复用）。

        前端只负责把界面/文件里的字段整理成 dict，设备对象怎么建、内存怎么初始化
        全在后端，前端不再 import DeviceInfo。

        :param fields: device_id / device_type / name / addr / port 必填；
                       可选 mac、interface、device_name、lease_time、renew_mode、
                       response_delay、subnet_mask、xml_config、memory_config、
                       memory_overrides（按内存类型覆盖部分配置项，如导入文件里的 count/mode/value）
        :return: DeviceInfo
        """
        device_type = fields.get('device_type')
        device_id = fields.get('device_id')
        if not device_id or not device_type:
            raise ValueError("创建设备缺少 device_id / device_type")
        if device_id in self.devices.devices:
            raise ValueError(f"设备已存在: {device_id}")

        device = DeviceInfo(device_id, device_type, fields.get('name') or device_id,
                            fields.get('addr'), int(fields.get('port') or 502))
        for key in ('mac', 'device_name', 'interface', 'lease_time', 'renew_mode',
                    'response_delay', 'subnet_mask', 'xml_config'):
            if fields.get(key) is not None:
                setattr(device, key, fields[key])
        if fields.get('response_delay') is not None:
            device.response_delay = _validate_response_delay(fields['response_delay'])

        if fields.get('memory_config'):
            device.memory_config = {mt: dict(cfg) for mt, cfg in fields['memory_config'].items()}
        elif fields.get('xml_config'):
            device.memory_config = self.memory.calculate_memory_from_xml(fields['xml_config'])
        else:
            device.memory_config = default_memory_config()

        for mem_type, overrides in (fields.get('memory_overrides') or {}).items():
            config = device.memory_config.setdefault(mem_type, {})
            config.update(overrides)

        self.memory.init_device_memory(device)
        self.devices.add(device)
        return device

    # ------------------------------------------------------------ 生命周期
    def start_device(self, device_id):
        device = self._require_device(device_id)
        ok = self.devices.start(device)
        logger.info(f"设备启动{'成功' if ok else '跳过'}: {device.name}")
        return {'device_id': device_id, 'started': bool(ok), 'status': device.status}

    def stop_device(self, device_id, release=True):
        """停止一台设备。

        `release=False` = **硬杀**：不发 DHCP RELEASE（模拟断电/断网失联）。
        用于 S385 离线探活的严格 N 台判据（只标被硬杀的那几台、其余不受影响）——
        默认 `True` 保持原行为（优雅停止、停前发 RELEASE）。
        """
        device = self._require_device(device_id)
        if not release:
            # 在设备对象上就地屏蔽 release_ip：CDHCPClient.stop() 内部会调用它，
            # 这里不改进程外无法从外部跳过，故用一次性替换（该设备此后也不再发 RELEASE，
            # 正是"硬杀"语义）。不触碰 CDHCPModbusServer.py（该文件是混合编码，避免误伤）。
            dc = getattr(device, "dhcp_client", None)
            if dc is not None:
                try:
                    dc.release_ip = lambda *a, **k: None
                except Exception as exc:  # noqa: BLE001
                    logger.warning(f"硬杀：屏蔽 release_ip 失败({device.name}): {exc}")
        self.devices.stop(device)
        logger.info(f"设备停止成功{'（硬杀，不发RELEASE）' if not release else ''}: {device.name}")
        return {'device_id': device_id, 'status': device.status, 'release': bool(release)}

    def freeze_device(self, device_id):
        """**硬杀（冻结）单台**：停该台 Modbus 监听并让它不再应答（ARP/ICMP/TCP），
        **绝不发 DHCP RELEASE**、**不回收 IP 别名/租约** ⇒ 模拟"断电/断网失联"。

        与 `stop_device` 的区别：后者走 `devices.stop()` → `CDHCPModbusServer.stop()`
        → `dhcp_client.stop()`（**内部发 RELEASE** 并清 IP）；freeze 只做"停监听 + 不应答"。
        `virtual_net._accepts(device)` 只看 `is_running`/`_sniff_stop` ⇒ 置 `is_running=False`
        后共用分发器即不再为该 IP 应答（正是"掉电"语义）。
        """
        device = self._require_device(device_id)
        srv = getattr(device, "server_instance", None)
        if srv is None:
            return {'device_id': device_id, 'frozen': False, 'reason': 'no server_instance'}
        try:
            srv.is_running = False
            srv._stop_modbus_server()
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"freeze 失败({device.name}): {exc}")
            return {'device_id': device_id, 'frozen': False, 'reason': str(exc)}
        logger.info(f"设备已冻结（不发 RELEASE）: {device.name}")
        return {'device_id': device_id, 'frozen': True, 'release': False}

    def unfreeze_device(self, device_id):
        """解冻：恢复应答（`is_running = True` + 重启该台 Modbus 监听），**同样不发 RELEASE**。"""
        device = self._require_device(device_id)
        srv = getattr(device, "server_instance", None)
        if srv is None:
            return {'device_id': device_id, 'frozen': False, 'reason': 'no server_instance'}
        try:
            srv.is_running = True
            srv._start_modbus_server()
            if hasattr(srv, "_start_sniffers"):
                try:
                    srv._start_sniffers()
                except Exception:  # noqa: BLE001
                    pass
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"unfreeze 失败({device.name}): {exc}")
            return {'device_id': device_id, 'frozen': True, 'reason': str(exc)}
        logger.info(f"设备已解冻（不发 RELEASE）: {device.name}")
        return {'device_id': device_id, 'frozen': False, 'release': False}

    def delete_device(self, device_id):
        device = self._require_device(device_id)
        self.devices.delete(device)
        return {'device_id': device_id, 'deleted': True}

    def start_all(self):
        started = []
        for device in self.devices.list_devices():
            if device.status == DeviceStatus.NOT_STARTED:
                try:
                    if self.devices.start(device):
                        started.append(device.device_id)
                except Exception as e:
                    logger.error(f"启动设备失败: {device.name}, {e}")
        return started

    def stop_all(self):
        stopped = []
        for device in self.devices.list_devices():
            if device.status != DeviceStatus.NOT_STARTED:
                try:
                    self.devices.stop(device)
                    stopped.append(device.device_id)
                except Exception as e:
                    logger.error(f"停止设备失败: {device.name}, {e}")
        return stopped

    # ------------------------------------------------------------ 查询
    def list_devices(self):
        return self.devices.statuses()

    def get_device(self, device_id):
        device = self._require_device(device_id)
        snapshot = [d for d in self.devices.statuses() if d['device_id'] == device_id]
        return snapshot[0] if snapshot else None

    def refresh_statuses(self):
        return [d.device_id for d in self.devices.refresh_statuses()]

    def is_device_running(self, device_id):
        """设备是否已启动（前端不再去摸 device.server_instance）"""
        return self._require_device(device_id).server_instance is not None

    # ------------------------------------------------------------ 内存 / 寄存器
    def _memory_bytes(self, device, mem_type):
        data = device.device_memory.get(mem_type)
        if data is None:
            raise ValueError(f"设备 {device.device_id} 没有 {mem_type} 内存")
        return data

    def get_memory_bytes(self, device_id, mem_type=None):
        """
        读内存字节（**只读**：前端拿它显示/导出，不要就地改；
        要改值请走 write_memory，要改数量请走 add/delete_memory_registers）。
        """
        device = self._require_device(device_id)
        memory = getattr(device, 'device_memory', None) or {}
        if mem_type is None:
            return dict(memory)
        return memory.get(mem_type)

    def read_memory(self, device_id, mem_type, start=0, count=1):
        """读取内存值：布尔量返回 0/1 列表，寄存器返回 0-65535 列表"""
        import struct as _struct
        device = self._require_device(device_id)
        if mem_type not in (MemoryType.COILS, MemoryType.DISINPUT,
                            MemoryType.HOLDREG, MemoryType.INPUTREG):
            raise ValueError(f"未知内存类型: {mem_type}")
        start = int(start)
        count = int(count)
        # 负 start 必须拦：data[i] 按 Python 负索引会静默读到内存尾部
        # （write_memory 有 0 <= index 守卫，这里对齐）
        if start < 0:
            raise ValueError(f"起始地址不能为负数: {start}")
        # start 超出内存长度时 min() 收口自然返回空列表，
        # 与 write_memory 越界静默忽略的语义对齐
        # 只有"该类型内存不存在（None）"才允许重建；空的 bytearray（count=0）是
        # 合法状态——若按 falsy 判断触发 init_device_memory，会把四类内存的当前值
        # 全部重置为默认值（运行中的设备还会与从站实例的内存脱钩）
        if device.device_memory.get(mem_type) is None:
            self.memory.init_device_memory(device)
        data = self._memory_bytes(device, mem_type)
        values = []
        if mem_type in (MemoryType.COILS, MemoryType.DISINPUT):
            for i in range(start, min(start + count, len(data))):
                values.append(data[i] & 0x01)
        else:
            for i in range(start, min(start + count, len(data) // 2)):
                values.append(_struct.unpack('>H', data[i * 2:i * 2 + 2])[0])
        return values

    def write_memory(self, device_id, mem_type, start, values):
        """写内存值（同时改动 device_memory，服务器实例共享同一份内存对象）"""
        import struct as _struct
        device = self._require_device(device_id)
        data = self._memory_bytes(device, mem_type)
        if mem_type in (MemoryType.COILS, MemoryType.DISINPUT):
            for offset, value in enumerate(values):
                index = start + offset
                if 0 <= index < len(data):
                    data[index] = 1 if value else 0
        else:
            for offset, value in enumerate(values):
                index = start + offset
                if 0 <= index * 2 < len(data):
                    data[index * 2:index * 2 + 2] = _struct.pack('>H', int(value) & 0xFFFF)
        if self.events is not None:
            self.events.emit('memory_changed', device=device, mem_type=mem_type)
        return True

    def set_change_mode(self, device_id, mem_type, mode, **params):
        """修改某类寄存器的变化模式（固定值/翻转/递增/递减/不处理）"""
        device = self._require_device(device_id)
        config = device.memory_config.setdefault(mem_type, {})
        config['mode'] = mode
        config.update(params)
        if device.server_instance is not None:
            self.memory.apply_change_modes(device.server_instance, {mem_type: config})
        return config

    def set_register_config(self, device_id, mem_type, address, config):
        """设置单个寄存器的单独配置（fixed / no_change），并同步到运行中的实例"""
        device = self._require_device(device_id)
        if not hasattr(device, 'register_configs'):
            device.register_configs = {}
        device.register_configs.setdefault(mem_type, {})[int(address)] = dict(config)
        if device.server_instance is not None:
            self.memory.sync_register_configs_to_server(device, mem_type)
        return True

    # ------------------------------------------------------------ 内存配置（写侧）
    # 下面这一组是"前端允许对后端做的全部写操作"。
    # 分层规则：**前端不碰 device 的字段**——要改内存数量、删寄存器、配变化模式、
    # 改设备名，都调这里；后端的数据结构将来换成 SQLite / 远端进程，前端一行不用改。
    # 每个方法都是对 core.memory_service / core.device_manager 现有逻辑的薄封装，
    # 参数与调用顺序和原来 GUI 里那段代码完全一致，行为不变。

    def device_view(self):
        """设备登记表的**只读**视图（前端只能看；写操作必须走本类方法）"""
        return self.devices.view()

    def subscribe(self, topic, callback):
        """订阅后端事件（前端刷新界面用），见 core/events.py 的 TOPICS"""
        if self.events is not None:
            self.events.subscribe(topic, callback)

    # 各类内存的 Modbus 地址段起点（非 XML 设备的内存是按这个线性排布的）
    ADDRESS_BASE = {
        MemoryType.COILS: 1,
        MemoryType.DISINPUT: 10001,
        MemoryType.INPUTREG: 30001,
        MemoryType.HOLDREG: 40001,
    }
    # 单台设备单类内存的寄存器数量上限（与 add_memory_registers 的 2048 同一口径；
    # §2.3-7：以前 update_memory_config 改 count 没有上限，界面把数量填成几十万
    # 会直接把 device_memory 撑到数百 MB 甚至 OOM）
    MAX_MEMORY_COUNT = 2048

    def _ensure_address_map(self, device, mem_type):
        """
        保证该类内存有一张地址映射表。

        非 XML 设备创建时只有 memory_config（数量+初值），没有 addresses；
        以前只有"新增寄存器"才会顺手建一张表，于是表里只有新增的那几个地址，
        和原有寄存器的索引对不上。这里按 Modbus 段起点把映射补齐，
        使"新增 / 删除 / 界面显示 / 下发给从站"用的是同一套索引。
        """
        maps = getattr(device, 'address_maps', None)
        if maps is None:
            maps = {}
            device.address_maps = maps
        entry = maps.get(mem_type)
        if entry and entry.get('addresses'):
            return entry

        base = self.ADDRESS_BASE.get(mem_type, 1)
        count = int(((device.memory_config or {}).get(mem_type) or {}).get('count', 0))
        addresses = list(range(base, base + count))
        entry = {
            'addresses': addresses,
            'address_map': {i: addr for i, addr in enumerate(addresses)},
            'reverse_map': {addr: i for i, addr in enumerate(addresses)},
        }
        maps[mem_type] = entry
        return entry

    def _resize_device_memory(self, device, mem_type, count, default_value=None):
        """
        把 device_memory[mem_type] 的长度对齐到 count（多退少补，保留原有数据）。

        "数量"是唯一来源：config['count'] 改了内存就必须跟着改，
        否则界面显示的数量和实际内存长度会各说各话（以前前端自己扩内存就容易这样）。
        """
        import struct as _struct
        memory = getattr(device, 'device_memory', None)
        if not memory:
            return False
        old = memory.get(mem_type)
        if old is None:
            return False

        is_bool = mem_type in (MemoryType.COILS, MemoryType.DISINPUT)
        count = max(int(count or 0), 0)
        wanted = count if is_bool else count * 2
        if len(old) == wanted:
            return False

        new_mem = bytearray(wanted)
        keep = min(len(old), wanted)
        new_mem[:keep] = old[:keep]

        if wanted > len(old):
            if default_value is None:
                default_value = (device.memory_config.get(mem_type) or {}).get('value', 0)
            if is_bool:
                fill = int(default_value) & 0x01
                for i in range(len(old), wanted):
                    new_mem[i] = fill
            else:
                packed = _struct.pack('>H', int(default_value) & 0xFFFF)
                for i in range(len(old) // 2, wanted // 2):
                    new_mem[i * 2:i * 2 + 2] = packed

        memory[mem_type] = new_mem
        return True

    def update_memory_config(self, device_id, mem_type, config, apply=True):
        """
        整体替换某类内存的配置（数量 / 默认值 / 变化模式 / 步进 / 翻转时间 ...）。

        前端拿的是 `get_memory_config()` 给的**副本**，在界面里改完再整份交回来，
        因此前端与后端不共享同一个 dict；改完按需同步到运行中的从站实例。
        数量变了内存会一起对齐（见 _resize_device_memory）。

        :param config: 该类内存的完整配置字典
        :param apply: 是否立刻应用到运行中的实例
        """
        device = self._require_device(device_id)
        merged = dict((device.memory_config or {}).get(mem_type, {}))
        merged.update({k: v for k, v in dict(config).items()})
        device.memory_config[mem_type] = merged

        if 'count' in merged:
            count = int(merged['count'] or 0)
            if count < 0:
                raise ValueError(f'内存数量不能为负: {count}')
            # §2.3-7 上限闸门：add_memory_registers 有 2048 上限，这里原来没有，
            # 改配置的路径可以把内存撑爆。口径统一为 MAX_MEMORY_COUNT。
            if count > self.MAX_MEMORY_COUNT:
                raise ValueError(
                    f'内存数量{count}超过最大限制{self.MAX_MEMORY_COUNT}')
            self._resize_device_memory(device, mem_type, count)

        if apply and device.server_instance is not None:
            self.memory.apply_change_modes(device.server_instance, {mem_type: merged})
            self.memory.apply_memory_size_to_device(device)
        if self.events is not None:
            self.events.emit('memory_changed', device=device, mem_type=mem_type)
        return dict(merged)

    def get_memory_config(self, device_id, mem_type=None):
        """
        读内存配置（返回**深拷贝**，前端拿到的改动不会写回后端）。

        XML 设备的内存配置里带 addresses / address_map / reverse_map 这些嵌套容器，
        只做浅拷贝的话嵌套对象仍然后端共享，所以这里统一深拷贝。
        """
        import copy
        device = self._require_device(device_id)
        config = device.memory_config or {}
        if mem_type is None:
            return copy.deepcopy(config)
        return copy.deepcopy(config.get(mem_type, {}))

    def memory_config_from_xml(self, xml_config):
        """按设备模型 XML 计算内存配置（前端不再自己算）"""
        return self.memory.calculate_memory_from_xml(xml_config)

    def get_address_maps(self, device_id, mem_type=None):
        """读地址映射（返回副本；没有地址映射时返回按当前数量生成的默认映射）"""
        device = self._require_device(device_id)
        maps = getattr(device, 'address_maps', None) or {}
        if mem_type is None:
            return {mt: {'addresses': list(v.get('addresses', [])),
                         'address_map': dict(v.get('address_map', {})),
                         'reverse_map': dict(v.get('reverse_map', {}))}
                    for mt, v in maps.items()}
        entry = maps.get(mem_type) or {}
        return {'addresses': list(entry.get('addresses', [])),
                'address_map': dict(entry.get('address_map', {})),
                'reverse_map': dict(entry.get('reverse_map', {}))}

    def ensure_device_memory(self, device_id, memory_config=None):
        """确保设备内存已初始化（前端不再自己判断 hasattr/空判断）"""
        device = self._require_device(device_id)
        if memory_config:
            device.memory_config = {mt: dict(cfg) for mt, cfg in memory_config.items()}
        existing = getattr(device, 'device_memory', None)
        if not existing or not any(existing.values()):
            self.memory.init_device_memory(device)
        if self.events is not None:
            self.events.emit('memory_changed', device=device)
        return True

    def add_memory_registers(self, device_id, mem_type, start_addr, num):
        """
        新增寄存器：扩内存 + 改数量 + 补地址映射 + （已启动则）同步到从站实例。

        :param start_addr: 起始 Modbus 地址（1/10001/30001/40001 段）
        :param num: 新增个数
        :return: {'count': 新总数, 'addresses': 新增地址列表}
        """
        device = self._require_device(device_id)
        num = int(num)
        if num <= 0:
            raise ValueError(f"新增个数必须为正整数: {num}")
        start_addr = int(start_addr)
        # 起始地址必须落在该内存类型的 Modbus 地址段内，且整段新增不得跨界
        base = self.ADDRESS_BASE.get(mem_type)
        if base is None:
            raise ValueError(f"未知内存类型: {mem_type}")
        if not (base <= start_addr and start_addr + num - 1 <= base + 9998):
            raise ValueError(
                f"地址 {start_addr}~{start_addr + num - 1} 不在 {mem_type} 的"
                f"地址段内（{base}~{base + 9998}）")
        config = device.memory_config.setdefault(mem_type, {})
        current_count = int(config.get('count', 0))
        new_count = current_count + num
        if new_count > self.MAX_MEMORY_COUNT:
            raise ValueError(f"新增后总数{new_count}超过最大限制2048")

        # 先把现有地址映射补齐，否则新增的地址会变成"只有它自己有索引"
        self._ensure_address_map(device, mem_type)

        added = list(range(int(start_addr), int(start_addr) + int(num)))
        existing = set(self.get_address_maps(device_id, mem_type)['addresses'])
        duplicate = existing & set(added)
        if duplicate:
            raise ValueError(f"以下地址已存在: {sorted(duplicate)[:10]}")

        # 扩内存（新增部分用固定值模式的初始值）后统一对齐
        self._resize_device_memory(device, mem_type, new_count)
        config['count'] = new_count
        self.memory.update_address_maps_for_new_registers(device, mem_type, int(start_addr), int(num))
        self._sync_memory_if_running(device, mem_type)
        if self.events is not None:
            self.events.emit('memory_changed', device=device, mem_type=mem_type)
        return {'count': new_count, 'addresses': added}

    def delete_memory_registers(self, device_id, mem_type, addresses):
        """
        删除若干寄存器：压缩内存、重建地址映射、清掉这些点的单独配置与 XML 条目。

        :param addresses: 要删除的 Modbus 地址列表
        :return: {'count': 新总数, 'deleted': 实际删除个数}
        """
        device = self._require_device(device_id)
        # 去重（保序）；重复或不存在的地址会让 new_count 偏小、误删尾部合法寄存器
        addresses = list(dict.fromkeys(int(a) for a in addresses))
        # 先把现有地址映射补齐，再按映射判断哪些地址真实存在
        self._ensure_address_map(device, mem_type)
        config = device.memory_config.setdefault(mem_type, {})
        current_count = int(config.get('count', 0))
        known = set(self.get_address_maps(device_id, mem_type)['addresses'])
        if known:
            addresses = [a for a in addresses if a in known]
        else:
            # 无地址映射：按线性地址段判断存在性
            base = self.ADDRESS_BASE.get(mem_type, 1)
            addresses = [a for a in addresses if base <= a < base + current_count]
        deleted_set = set(addresses)
        new_count = max(current_count - len(addresses), 0)

        memory = getattr(device, 'device_memory', None) or {}
        old_mem = memory.get(mem_type)
        if old_mem is not None:
            addr_map = self.get_address_maps(device_id, mem_type)['address_map']
            has_address_mapping = bool(addr_map)
            if mem_type in (MemoryType.COILS, MemoryType.DISINPUT):
                new_mem = bytearray(new_count)
                new_idx = 0
                for old_reg_idx in range(len(old_mem)):
                    if has_address_mapping and old_reg_idx in addr_map:
                        addr = addr_map[old_reg_idx]
                    elif mem_type == MemoryType.DISINPUT:
                        addr = old_reg_idx + 10001
                    else:
                        addr = old_reg_idx + 1
                    if addr not in deleted_set and new_idx < new_count:
                        new_mem[new_idx] = old_mem[old_reg_idx]
                        new_idx += 1
            else:
                new_mem = bytearray(new_count * 2)
                new_idx = 0
                for old_reg_idx in range(current_count):
                    if has_address_mapping and old_reg_idx in addr_map:
                        addr = addr_map[old_reg_idx]
                    elif mem_type == MemoryType.INPUTREG:
                        addr = old_reg_idx + 30001
                    else:
                        addr = old_reg_idx + 40001
                    if addr not in deleted_set and new_idx < new_count:
                        new_mem[new_idx * 2] = old_mem[old_reg_idx * 2]
                        new_mem[new_idx * 2 + 1] = old_mem[old_reg_idx * 2 + 1]
                        new_idx += 1
            memory[mem_type] = new_mem

        config['count'] = new_count
        self._resize_device_memory(device, mem_type, new_count)
        self.memory.update_address_maps_after_delete(device, mem_type, addresses)
        self.remove_register_configs(device_id, mem_type, addresses)
        self.remove_xml_registers(device_id, addresses)
        self._sync_memory_if_running(device, mem_type)
        if self.events is not None:
            self.events.emit('memory_changed', device=device, mem_type=mem_type)
        return {'count': new_count, 'deleted': len(addresses)}

    # ------------------------------------------------------------ 寄存器单独配置
    def get_register_configs(self, device_id, mem_type=None):
        """读"单个寄存器"的单独配置（返回副本）"""
        device = self._require_device(device_id)
        configs = getattr(device, 'register_configs', None) or {}
        if mem_type is None:
            return {mt: {int(a): dict(c) for a, c in v.items()} for mt, v in configs.items()}
        return {int(a): dict(c) for a, c in configs.get(mem_type, {}).items()}

    def set_register_configs(self, device_id, mem_type, configs, sync=True):
        """
        批量设置若干寄存器的单独配置（固定值/翻转/递增/递减/不处理）。

        :param configs: {地址: 配置字典}，例如 {40001: {'mode': 'fixed', 'value': 7}}
        :param sync: 是否立刻同步到运行中的从站实例
        """
        device = self._require_device(device_id)
        if not hasattr(device, 'register_configs') or device.register_configs is None:
            device.register_configs = {}
        bucket = device.register_configs.setdefault(mem_type, {})
        for address, config in configs.items():
            bucket[int(address)] = dict(config)
        if sync and device.server_instance is not None:
            self.memory.sync_register_configs_to_server(device, mem_type)
        if self.events is not None:
            self.events.emit('register_config_changed', device=device, mem_type=mem_type)
        return {'count': len(bucket)}

    def remove_register_configs(self, device_id, mem_type, addresses, sync=True):
        """移除若干寄存器的单独配置（回到该内存类型的全局变化模式）"""
        device = self._require_device(device_id)
        bucket = (getattr(device, 'register_configs', None) or {}).get(mem_type)
        removed = 0
        if bucket:
            for address in addresses:
                if bucket.pop(int(address), None) is not None:
                    removed += 1
        if sync and removed and device.server_instance is not None:
            self.memory.sync_register_configs_to_server(device, mem_type)
        return {'removed': removed}

    def clear_register_configs(self, device_id, mem_type=None):
        """清空单独配置（某类内存 或 全部），并同步到运行中的实例"""
        device = self._require_device(device_id)
        configs = getattr(device, 'register_configs', None)
        if not configs:
            return {'cleared': 0}
        targets = list(configs) if mem_type is None else [mem_type]
        cleared = 0
        for mt in targets:
            cleared += len(configs.get(mt, {}))
            configs[mt] = {}
            if device.server_instance is not None:
                self.memory.sync_register_configs_to_server(device, mt)
        return {'cleared': cleared}

    def apply_register_config(self, device_id, mem_type, is_batch=False):
        """把当前配置推给运行中的从站实例（is_batch=True 表示整类寄存器一起设）"""
        device = self._require_device(device_id)
        config = (device.memory_config or {}).get(mem_type, {})
        return self.memory.apply_register_config(device, mem_type, config, is_batch)

    # ------------------------------------------------------------ 内存 / 地址映射同步
    def _sync_memory_if_running(self, device, mem_type):
        """设备已启动时，把内存与地址映射同步到从站实例（前端不再自己判断）"""
        if device.server_instance is None:
            return False
        self.memory.sync_memory_to_server(device, mem_type)
        self.memory.sync_address_maps_to_server(device, mem_type)
        return True

    def sync_memory_to_runtime(self, device_id, mem_type=None):
        """按需同步内存到运行中的从站实例"""
        device = self._require_device(device_id)
        if mem_type is None:
            for mt in list((device.memory_config or {}).keys()):
                self._sync_memory_if_running(device, mt)
            return True
        return self._sync_memory_if_running(device, mem_type)

    def sync_register_configs_to_runtime(self, device_id, mem_type):
        """把"单个寄存器"的单独配置同步到运行中的从站实例"""
        device = self._require_device(device_id)
        if device.server_instance is None:
            return False
        return self.memory.sync_register_configs_to_server(device, mem_type)

    def bind_runtime_memory(self, device_id):
        """
        让 device.device_memory 指向运行中从站实例的内存（同一份对象，不复制）。

        这是"运行时内存"的唯一入口：GUI 原来自己伸手进 server_instance.mem /
        connections[..].mem，现在由后端决定内存放在哪里。
        """
        device = self._require_device(device_id)
        instance = device.server_instance
        if instance is None:
            return False
        if device.device_type == DeviceType.STATIC_IP:
            if isinstance(getattr(instance, 'mem', None), dict):
                device.device_memory = instance.mem
                return True
            return False
        lock = getattr(instance, 'conn_lock', None)
        if lock is None:
            return False
        with lock:
            for conn in instance.connections.values():
                if isinstance(getattr(conn, 'mem', None), dict):
                    device.device_memory = conn.mem
                    return True
        return False

    def refresh_runtime_memory(self, device_id, mem_types=None):
        """
        让运行中的从站实例推进各内存类型的变化模式，并让 device.device_memory
        与实例内存对齐（前端刷新寄存器值界面时调一次）。

        :return: True=已对齐；False=设备未启动或实例内存不可用
        """
        device = self._require_device(device_id)
        instance = device.server_instance
        if instance is None:
            return False

        mem_types = mem_types or [MemoryType.COILS, MemoryType.DISINPUT,
                                  MemoryType.HOLDREG, MemoryType.INPUTREG]
        if device.device_type == DeviceType.STATIC_IP:
            for mem_type in mem_types:
                updater = getattr(instance, '_update_memory_if_needed', None)
                if updater is None:
                    continue
                try:
                    updater(mem_type)
                except Exception as e:
                    logger.error(f"更新内存类型 {mem_type} 失败: {e}")
            return self.bind_runtime_memory(device_id)

        lock = getattr(instance, 'conn_lock', None)
        if lock is None:
            return False
        with lock:
            if not instance.connections:
                return False
            conn = next(iter(instance.connections.values()))
            for mem_type in mem_types:
                updater = getattr(conn, '_update_memory_if_needed', None)
                if updater is None:
                    continue
                try:
                    updater(mem_type)
                except Exception as e:
                    logger.error(f"更新内存类型 {mem_type} 失败: {e}")
        return self.bind_runtime_memory(device_id)

    def get_runtime_memory(self, device_id):
        """
        取运行中从站实例的内存（**只读快照**，浅拷贝一层 dict，bytearray 仍为同一份）。

        GUI 导出实时内存 / 显示寄存器值用它，不再自己伸手进
        `server_instance.mem` 或 `connections[..].mem`。

        :return: {内存类型: bytearray}；设备未启动或没有活跃连接时抛 ValueError
        """
        device = self._require_device(device_id)
        instance = device.server_instance
        if instance is None:
            raise ValueError(f"设备未启动: {device_id}")
        if device.device_type == DeviceType.STATIC_IP:
            mem = getattr(instance, 'mem', None)
            if isinstance(mem, dict):
                return dict(mem)
            raise ValueError(f"设备没有可读内存: {device_id}")

        lock = getattr(instance, 'conn_lock', None)
        if lock is None:
            raise ValueError(f"设备没有连接锁: {device_id}")
        with lock:
            if not instance.connections:
                raise ValueError("DHCP设备暂无活跃连接")
            conn = next(iter(instance.connections.values()))
            mem = getattr(conn, 'mem', None)
            if isinstance(mem, dict):
                return dict(mem)
        raise ValueError(f"设备没有可读内存: {device_id}")

    def apply_memory_size(self, device_id):
        """把当前 memory_config 的"数量"应用到运行中的从站实例（非 XML 设备）"""
        return self.memory.apply_memory_size_to_device(self._require_device(device_id))

    def apply_memory_size_from_xml(self, device_id):
        """XML 设备：按设备模型重新装载内存"""
        return self.memory.apply_memory_size_from_xml(self._require_device(device_id))

    def fill_memory_from_xml(self, device_id):
        """把 XML 里的初始数据填进内存"""
        device = self._require_device(device_id)
        return self.memory.fill_xml_data_to_memory(device, device.memory_config)

    def initialize_registers_from_xml(self, xml_config, mem, memory_config):
        """按设备模型 XML 初始化寄存器内存（前端只负责把三样东西递进来）"""
        return self.memory.initialize_registers_from_xml(xml_config, mem, memory_config)

    def apply_change_modes(self, device_id, mem_type):
        """把某类寄存器的变化模式应用到运行中的实例"""
        device = self._require_device(device_id)
        config = (device.memory_config or {}).get(mem_type)
        if not config:
            return False
        return self.memory.apply_change_modes(device.server_instance, {mem_type: config})

    # ------------------------------------------------------------ 设备信息 / XML 条目
    def update_device_info(self, device_id, name=None, response_delay=None):
        """改设备名 / 响应延迟（前端不再直接给 device.name 赋值）"""
        device = self._require_device(device_id)
        changed = {}
        if name is not None and name != device.name:
            device.name = name
            device.device_name = name
            changed['name'] = name
        if response_delay is not None:
            # 与创建路径同口径校验（0-10 秒）：原来这里直接赋值，负值会一路传到
            # server_instance.set_timeout()，实测后果是**设备收请求后不回数据**
            # （TCP 连得上、读回空），而设备状态还显示"运行中"，很难查。
            # rpc/HTTP 的 device.update 也走这个入口，所以必须在这里挡。
            response_delay = _validate_response_delay(response_delay)
            device.response_delay = response_delay
            changed['response_delay'] = response_delay
            # 运行中的实例要一起改，否则改完还得重启设备才生效
            # 契约：response_delay 一律为秒（前端调用前自行换算），set_timeout 也收秒
            instance = device.server_instance
            if instance is not None and hasattr(instance, 'set_timeout'):
                try:
                    instance.set_timeout(response_delay)
                except Exception as e:
                    logger.error(f"更新响应延迟失败: {device_id}, {e}")
        if changed and self.events is not None:
            self.events.emit('device_state_changed', device=device, status=device.status)
        return changed

    def export_device_to_xml(self, device_id, filepath):
        """把运行中的 DHCP 设备的基础配置导出成 XML"""
        device = self._require_device(device_id)
        instance = device.server_instance
        if instance is None or not hasattr(instance, 'export_to_xml'):
            raise ValueError(f"设备不支持导出 XML 配置: {device_id}")
        return instance.export_to_xml(filepath)

    def apply_xml_config(self, device_id, config):
        """把解析好的 XML 配置应用到运行中的设备实例"""
        device = self._require_device(device_id)
        instance = device.server_instance
        if instance is None or not hasattr(instance, 'apply_xml_config'):
            raise ValueError(f"设备不支持应用 XML 配置: {device_id}")
        return instance.apply_xml_config(config)

    def import_device_config_from_xml(self, filepath):
        """解析 XML 设备配置文件（返回配置 dict，前端不再 import 从站实现）"""
        # import_from_xml 是 CDHCPModbusServer 类的静态方法，模块级没有这个名字
        from CDHCPModbusServer import CDHCPModbusServer
        return CDHCPModbusServer.import_from_xml(filepath)

    def add_xml_registers(self, device_id, mem_type, start_addr, num):
        """把新增的寄存器补进设备模型 XML（界面据此显示），已存在的不重复加"""
        device = self._require_device(device_id)
        if not getattr(device, 'xml_config', None):
            return {'added': 0}
        attributes = device.xml_config.setdefault('attributes', [])
        existing = {attr.get('modbus_addr') for attr in attributes}
        added = 0
        for addr in range(int(start_addr), int(start_addr) + int(num)):
            if addr in existing:
                continue
            attributes.append({
                'modbus_addr': addr,
                'reg_len': 1,
                'datatype': 'UINT16' if mem_type in (MemoryType.HOLDREG, MemoryType.INPUTREG) else 'BOOL',
                'tag': f'NEW_{addr}',
                'description': f'新增寄存器 {addr}',
                'access': 'RW' if mem_type == MemoryType.HOLDREG else 'RO',
                'data': '',
            })
            added += 1
        return {'added': added}

    def remove_xml_registers(self, device_id, addresses):
        """从设备模型 XML 里移除被删除的寄存器（界面刷新后不再显示）"""
        device = self._require_device(device_id)
        if not getattr(device, 'xml_config', None):
            return {'removed': 0}
        attributes = device.xml_config.get('attributes')
        if not attributes:
            return {'removed': 0}
        deleted = {int(a) for a in addresses}
        kept = [attr for attr in attributes if attr.get('modbus_addr') not in deleted]
        removed = len(attributes) - len(kept)
        device.xml_config['attributes'] = kept
        return {'removed': removed}

    def has_xml_config(self, device_id):
        """该设备的配置是否来自设备模型 XML（前端据此弹二次确认）"""
        device = self._require_device(device_id)
        xml_config = getattr(device, 'xml_config', None)
        return bool(xml_config and 'attributes' in xml_config)

    def get_xml_config(self, device_id):
        """读设备模型 XML（返回副本，前端改不到后端）"""
        import copy
        device = self._require_device(device_id)
        return copy.deepcopy(getattr(device, 'xml_config', None))

    # ------------------------------------------------------------ XML / 网卡工具
    def xml_to_dict(self, node):
        """XML 节点 -> dict（前端不再 import core.xml_service）"""
        return self.xml.xml_to_dict(node)

    def xml_dict_to_dom(self, data, parent):
        """dict -> XML 子节点"""
        return self.xml.dict_to_xml(data, parent)

    def xml_add_memory(self, parent, mem):
        """把内存数据写进 XML 父节点"""
        return self.xml.add_memory_to_xml(parent, mem)

    def add_ip_to_interface(self, interface, ip, subnet_mask='255.255.255.0'):
        """给网卡加 IP（Windows netsh）"""
        return self.network.add_ip_to_interface(interface, ip, subnet_mask)

    def remove_ip_from_interface(self, interface, ip):
        """从网卡移除 IP"""
        return self.network.remove_ip_from_interface(interface, ip)

    def interface_uses_dhcp(self, interface):
        """
        该网卡的地址是否由 DHCP 获取（True/False/None=查不出来）。

        用途：批量建静态设备前提醒用户"先把测试地址固定成静态"——在 DHCP 网卡上
        `netsh add address` 会把租约地址顶掉（实测），删到一条不剩还会变成 APIPA。
        """
        return self.network.interface_uses_dhcp(interface)

    def cleanup_added_ips(self):
        """
        移除所有由后端添加到网卡上的 IP（退出前调用）。

        - **并行移除**：每个 IP 一次 netsh（Windows 上单次数百毫秒），串行清理几百个
          静态 IP 会把退出界面卡很久，这里用有界线程池；
        - **只对真正移除成功的项取消登记**：失败的留在登记表里（并已落盘），下次退出
          或删设备时还能重试。原来无论如何都会 clear_tracked_ips()，失败项从此无人认领。

        :return: 成功移除的 IP 数量（int）
        """
        targets = self.network.tracked_ips()
        if not targets:
            return 0
        started = time.time()
        removed = 0
        failed = 0
        with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
            futures = [pool.submit(self._remove_tracked_ip, interface, ip)
                       for interface, ip in targets]
            for future in as_completed(futures):
                if future.result():
                    removed += 1
                else:
                    failed += 1
        logger.info(f"清理网卡 IP：成功 {removed}，失败 {failed}，用时 {time.time() - started:.1f}s")
        return removed

    def _remove_tracked_ip(self, interface, ip):
        """单个 IP 的移除（供线程池调用）：单个失败/异常都不影响其余项"""
        try:
            return bool(self.network.remove_ip_from_interface(interface, ip))
        except Exception as e:                       # noqa: BLE001
            logger.error(f"清理网卡 IP 失败: {interface} {ip}, {e}")
            return False

    def reconcile_added_ips(self, extra_keep=()):
        """
        启动对账：清理登记表里的"孤儿 IP"（程序被强杀等异常退出后残留）。

        登记表持久化后，异常退出时网卡上的 IP 与登记表都还在，但已没有对应设备。
        本方法按以下规则逐项处理：
        - IP 仍被**已注册设备**或在 `extra_keep` 里（如上次保存清单里待恢复的设备）
          引用 → 保留（它还有主）;
        - IP 已不在网卡上 → 只是登记残留，直接取消登记（prune）;
        - 其余（在网卡上但无人引用）→ 从网卡移除并取消登记（removed）——登记表
          证明它是后端加的，删除安全。

        :param extra_keep: 额外要保留的 IP 字符串集合/列表（无 interface 维度，按 IP 匹配）
        :return: {'removed': int, 'pruned': int, 'kept': int}
        """
        keep = set(extra_keep or ())
        for device in self.devices.list_devices():
            addr = getattr(device, 'addr', None)
            if addr:
                keep.add(addr)

        removed = pruned = kept = 0
        for interface, ip in self.network.tracked_ips():
            if ip in keep:
                kept += 1
                continue
            exists = self.network.ip_exists_on_interface(interface, ip)
            if exists is False:
                self.network._untrack_ip(interface, ip)   # 网卡上已没有，纯登记残留
                pruned += 1
                continue
            if exists is None:
                kept += 1      # 查询失败，保守保留（宁留勿删）
                continue
            if self._remove_tracked_ip(interface, ip):
                removed += 1
        if removed or pruned:
            logger.info(f"网卡 IP 启动对账：移除孤儿 {removed} 个，清理登记残留 {pruned} 个，保留 {kept} 个")
        return {'removed': removed, 'pruned': pruned, 'kept': kept}

    # ------------------------------------------------------------ 批量运维
    def clear_devices(self):
        """清空设备登记表（先逐台停止并删除：停线程、释放端口、移除网卡 IP）"""
        self.devices.clear()
        return True

    def remove_device(self, device_id):
        """按 ID 删除设备（delete_device 的别名，语义更明确）"""
        return self.delete_device(device_id)

    # ------------------------------------------------------------ 持久化
    def save_devices(self, path=None):
        ok, message = self.devices.save(path)
        logger.info(message)
        return {'ok': ok, 'message': message, 'path': path or self.devices.default_store_path()}

    def load_devices(self, path=None):
        payload, warnings = self.devices.load(path)
        for warning in warnings:
            logger.warning(f"[设备配置] {warning}")
        return payload, warnings

    def restore_devices(self, payload):
        restored, skipped, messages = self.devices.restore(payload)
        for message in messages:
            logger.info(message)
        logger.info(f"设备配置恢复完成: 成功 {restored} 个，跳过 {skipped} 个")
        return {'restored': restored, 'skipped': skipped, 'messages': messages}

    # ------------------------------------------------------------ 系统信息
    def pool_stats(self):
        """延时响应池只读快照（给 GUI 状态栏；引擎未起/导入失败返回 None）。

        用引擎的 peek（不清零），不影响"延时响应统计"周期日志行口径
        （那行由引擎每 30s 取走并清零，见 CDHCPModbusServer._DelaySchedulerPool.stats）。
        前端不许直连引擎模块（见 tests 的分层检查），所以这个口子放在后端门面这里。
        """
        try:
            import CDHCPModbusServer as _eng
            return _eng._delay_scheduler.peek_stats()
        except Exception:
            return None

    def stats_detail(self):
        """聚合所有周期统计快照，返回 [(标题, 最新行), ...]，供"统计"页签显示。"""
        out = []
        try:
            import CDHCPModbusServer as _eng
            ds = _eng._delay_scheduler
            info = ds.startup_info()
            if info:
                out.append(("延时响应池启动", info))
            info = ds.baseline_info()
            if info:
                out.append(("延时响应池性能基线", info))
            info = ds.latest_stats()
            if info:
                out.append(("延时响应统计", info))
        except Exception:
            pass
        try:
            import virtual_net as _vnet
            for iface, line in _vnet.latest_sniffer_stats().items():
                out.append(("共享嗅探器统计 (%s)" % iface, line))
        except Exception:
            pass
        return out

    def stats(self):
        return {
            'version': self._version(),
            'uptime_s': round(time.time() - self._started_at, 1),
            'device_count': self.devices.count(),
            'log_file': logger.log_file,
            'store_path': self.devices.default_store_path(),
        }

    @staticmethod
    def _version():
        try:
            from version import APP_VERSION
            return APP_VERSION
        except Exception:
            return 'unknown'

    # ------------------------------------------------------------ 内部
    def _current_interface(self):
        provider = self.devices._interface_provider
        return provider() if provider else None

    def _require_device(self, device_id):
        device = self.devices.get(device_id)
        if device is None:
            raise ValueError(f"设备不存在: {device_id}")
        return device
