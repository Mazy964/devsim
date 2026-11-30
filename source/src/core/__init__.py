# -*- coding: utf-8 -*-
"""
CM941Sim 后端包（core）

设计原则：
    - **不 import tkinter**：可以在没有图形环境（命令行、服务、CI）下独立运行与测试；
    - 前端只通过 `core.api.BackendAPI` 与后端交互，不直接碰 CModbusServer /
      CDHCPModbusServer 实例、不自己算内存配置、不自己读写 cm941sim_devices.json；
    - 后端 -> 前端 的通知走 `core.events.EventBus`（前端订阅，不轮询内部对象）；
    - 可复用的底层模块直接复用：modbus_framing（分帧/异常码）、sim_logger（日志）、
      CModbusServer / CDHCPModbusServer（Modbus 从站实现）、device_store（清单序列化）。

目录：
    models.py            设备领域模型（DeviceInfo / DeviceStatus / DeviceType / MemoryType）
    events.py            事件总线
    memory_service.py    内存、寄存器、变化模式、单寄存器配置、地址映射
    network_service.py   网卡 IP 增删
    xml_service.py       NIICA XML 结构互转
    device_manager.py    设备登记表、生命周期、状态计算、持久化
    api.py               统一门面 BackendAPI（前端唯一入口）
    rpc.py               传输层接口契约（方法注册表 + 分发），供 HTTP/其它传输使用
"""
from version import APP_VERSION as API_VERSION

__all__ = ['API_VERSION']
