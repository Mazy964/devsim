# -*- coding: utf-8 -*-
"""
设备领域模型（后端 core 的一部分，**不依赖 tkinter**）

这些类原来定义在 sim_gui.py 里，前后端都要用；现在作为后端的领域模型统一放在这里，
前端（tkinter GUI / HTTP 客户端）直接用 `from core.models import ...` 复用同一份定义。
"""


class DeviceStatus:
    NOT_STARTED = "未启动"
    NOT_COMMUNICATING = "未通信"
    NO_IP = "未获取IP"
    COMMUNICATING = "通信中"

# 设备类型枚举
class DeviceType:
    STATIC_IP = "静态IP"
    DHCP = "DHCP"

# 内存类型
class MemoryType:
    COILS = "coils"
    DISINPUT = "disinput"
    HOLDREG = "holdreg"
    INPUTREG = "inputreg"

class DeviceInfo:
    """设备信息类"""
    def __init__(self, device_id: str, device_type: str, name: str, addr: str, port: int):
        self.device_id = device_id
        self.device_type = device_type
        self.name = name
        self.addr = addr
        self.port = port
        self.mac = None
        self.ip = None
        self.device_name = None
        self.status = DeviceStatus.NOT_STARTED
        self.server_instance = None
        self.interface = None
        self.lease_time = 86400  # DHCP租约时间
        self.renew_mode = 'protocol'  # DHCP续约模式: 'protocol'=严格协议, 'config'=GUI配置
        self.memory_config = {
            MemoryType.COILS: {'count': 10, 'mode': 'fixed', 'value': 1},
            MemoryType.DISINPUT: {'count': 10, 'mode': 'fixed', 'value': 1},
            MemoryType.HOLDREG: {'count': 10, 'mode': 'fixed', 'value': 136},
            MemoryType.INPUTREG: {'count': 10, 'mode': 'fixed', 'value': 136}
        }
        self.connected_clients = []  # 已连接的客户端IP列表
        # 新增：设备内存和地址映射
        self.device_memory = {}  # 存储设备的内存数据（用于未启动设备查看寄存器）
        self.address_maps = {}  # 存储地址映射（仅XML设备使用）
