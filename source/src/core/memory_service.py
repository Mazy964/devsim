# -*- coding: utf-8 -*-
"""
内存 / 寄存器服务（后端）

负责：内存初始化、XML 内存计算与 DATA 填充、变化模式应用、单寄存器配置、地址映射维护、内存尺寸应用。

本模块代码是从 sim_gui.py **整段搬迁**过来的（逻辑未改写）。它们原本挂在 GUI 类上，
但实际只依赖设备对象与标准库，因此可以独立复用：tkinter 前端、命令行、
HTTP 接口（adapters/http_api.py）共用同一份实现。
"""
import os
import re
import struct
import time
import threading
from copy import deepcopy
from collections import Counter
import xml.etree.ElementTree as ET

from sim_logger import logger
from core.models import DeviceInfo, DeviceStatus, DeviceType, MemoryType


class MemoryService:
    """内存与寄存器服务：所有"设备内存怎么配、怎么同步到服务器实例"的逻辑"""

    # 单个 XML 属性允许的最大寄存器数（约 125 个寄存器×2 的合理上限），
    # 防止畸形/恶意 XML 用超大 reg_len 让地址列表无限膨胀、耗尽内存
    MAX_XML_REG_LEN = 250

    def __init__(self, event_bus=None):
        self.events = event_bus

    def log(self, message):
        """原 GUI 的 self.log，搬迁过来的代码沿用这个名字"""
        logger.info(message)

    @staticmethod
    def _snapshot_connections(server_instance):
        """
        安全地取 DHCP 服务器当前连接的快照。

        嗅探线程会在 conn_lock 下并发增删 connections，直接遍历
        connections.values() 可能抛 "dictionary changed size during iteration"，
        异常再被外层 broad except 吞掉，表现为变化模式静默没生效。

        优先走服务器自带的 snapshot_connections()（锁内取快照）；
        旧版服务器没有该方法时，回退为手动持 conn_lock 取快照。
        """
        snapshot = getattr(server_instance, 'snapshot_connections', None)
        if callable(snapshot):
            return list(snapshot())
        lock = getattr(server_instance, 'conn_lock', None)
        if lock is not None:
            with lock:
                return list(server_instance.connections.values())
        # 服务器既没暴露快照方法也没有连接锁，只能直接遍历（有并发修改风险）
        return list(server_instance.connections.values())

    def calculate_memory_from_xml(self, xml_config):
        """
        根据XML配置计算所需的内存配置（优化版）
        1. 如果没有该类型的寄存器，就不初始化该类型
        2. 如果寄存器地址分散，使用连续内存+地址映射的方式
        :param xml_config: XML配置字典
        :return: 内存配置字典 {memory_type: {count, mode, value, addresses, address_map}}
        """
        # 初始值规范：所有寄存器默认为0
        memory_config = {
            MemoryType.COILS: {'count': 0, 'mode': 'fixed', 'value': 0, 'addresses': [], 'address_map': {}},
            MemoryType.DISINPUT: {'count': 0, 'mode': 'fixed', 'value': 0, 'addresses': [], 'address_map': {}},
            MemoryType.HOLDREG: {'count': 0, 'mode': 'fixed', 'value': 0, 'addresses': [], 'address_map': {}},
            MemoryType.INPUTREG: {'count': 0, 'mode': 'fixed', 'value': 0, 'addresses': [], 'address_map': {}}
        }

        attributes = xml_config.get('attributes', [])
        
        # 收集每个内存类型实际使用的所有寄存器地址
        for attr in attributes:
            if 'modbus_addr' not in attr or 'reg_len' not in attr:
                continue

            modbus_addr = attr['modbus_addr']
            reg_len = attr['reg_len']

            # 防御畸形 XML：reg_len 超限截断；非正数没有意义，直接跳过
            if reg_len > self.MAX_XML_REG_LEN:
                self.log(f"XML 属性 reg_len={reg_len} 超过上限 {self.MAX_XML_REG_LEN}，"
                         f"已截断（modbus_addr={modbus_addr}）")
                reg_len = self.MAX_XML_REG_LEN
            if reg_len <= 0:
                continue

            # 根据Modbus地址范围确定内存类型
            # 00001-09999: 线圈
            if 1 <= modbus_addr <= 9999:
                memory_type = MemoryType.COILS
                seg_end = 9999
            # 10001-19999: 离散输入
            elif 10001 <= modbus_addr <= 19999:
                memory_type = MemoryType.DISINPUT
                seg_end = 19999
            # 30001-39999: 输入寄存器
            elif 30001 <= modbus_addr <= 39999:
                memory_type = MemoryType.INPUTREG
                seg_end = 39999
            # 40001-49999: 保持寄存器
            elif 40001 <= modbus_addr <= 49999:
                memory_type = MemoryType.HOLDREG
                seg_end = 49999
            else:
                self.log(f"XML 属性 modbus_addr={modbus_addr} 不在任何 Modbus 地址段内，已跳过")
                continue

            # 一串寄存器不能越过所属地址段的末尾，越界部分截断
            if modbus_addr + reg_len - 1 > seg_end:
                self.log(f"XML 属性 modbus_addr={modbus_addr} reg_len={reg_len} "
                         f"越过段尾 {seg_end}，已截断")
                reg_len = seg_end - modbus_addr + 1
            for i in range(reg_len):
                memory_config[memory_type]['addresses'].append(modbus_addr + i)

        # 对每个内存类型处理地址映射
        for mem_type in memory_config:
            addresses = memory_config[mem_type]['addresses']

            if addresses:
                # 去重并排序
                addresses = sorted(list(set(addresses)))
                memory_config[mem_type]['addresses'] = addresses

                # 计算实际定义的寄存器数量作为count
                memory_config[mem_type]['count'] = len(addresses)

                # 创建地址映射：索引 -> Modbus地址
                # 同时创建反向映射：Modbus地址 -> 索引
                # 注意：实际内存是连续分配的（从0到max_addr-1），通过映射找到对应的XML定义的地址
                memory_config[mem_type]['address_map'] = {i: addr for i, addr in enumerate(addresses)}
                # 反向映射用于快速查找：Modbus地址 -> 连续内存中的索引
                memory_config[mem_type]['reverse_map'] = {addr: i for i, addr in enumerate(addresses)}
            else:
                # 没有该类型的寄存器，清空相关配置
                memory_config[mem_type]['count'] = 0
                memory_config[mem_type]['addresses'] = []
                memory_config[mem_type]['address_map'] = {}
                memory_config[mem_type]['reverse_map'] = {}

        return memory_config
    def init_device_memory(self, device):
        """
        初始化设备内存（支持未启动设备）
        根据设备的memory_config或xml_config初始化内存和地址映射
        :param device: 设备对象

        配置容错（2026-09）：某种内存类型"配置缺失/不是字典/缺 count"时按数量 0 处理并记一条
        警告，而不是让 KeyError 被下面的 except 吞掉。原来那种写法会让整台设备的内存停在**空
        字典**上（只留一行"初始化设备内存失败"日志），后续表现为"设备没有 XX 内存"这类难定位
        的报错；从旧版本 devices.json 恢复的设备、以及只传部分内存配置的调用方都会踩到。
        """
        try:
            device.device_memory = {}
            device.address_maps = {}
            
            # 确定内存配置和地址映射
            if hasattr(device, 'xml_config') and device.xml_config:
                # XML设备：使用XML配置计算
                memory_config = self.calculate_memory_from_xml(device.xml_config)
            else:
                # 非XML设备：使用memory_config
                memory_config = device.memory_config
            
            if not isinstance(memory_config, dict):
                self.log(f"设备 {device.name} 的内存配置不是字典（{type(memory_config).__name__}），按全空处理")
                memory_config = {}

            missing = [str(t) for t in (MemoryType.COILS, MemoryType.DISINPUT,
                                        MemoryType.HOLDREG, MemoryType.INPUTREG)
                       if not isinstance(memory_config.get(t), dict)]
            if missing:
                self.log(f"设备 {device.name} 的内存配置缺少这些类型（按 0 处理）: {', '.join(missing)}")

            # 初始化每种内存类型
            for mem_type in [MemoryType.COILS, MemoryType.DISINPUT,
                             MemoryType.HOLDREG, MemoryType.INPUTREG]:
                cfg = memory_config.get(mem_type)
                if not isinstance(cfg, dict):
                    cfg = {}
                count = int(cfg.get('count', 0) or 0)
                default_value = int(cfg.get('value', 0) or 0)

                if count > 0:
                    # 创建内存
                    if mem_type in [MemoryType.COILS, MemoryType.DISINPUT]:
                        # 线圈和离散输入：1字节
                        device.device_memory[mem_type] = bytearray(count)
                        # 设置默认值
                        fill = default_value & 0x01
                        for i in range(count):
                            device.device_memory[mem_type][i] = fill
                    else:
                        # 输入寄存器和保持寄存器：2字节
                        byte_count = count * 2
                        device.device_memory[mem_type] = bytearray(byte_count)
                        # 设置默认值
                        value_bytes = struct.pack('>H', default_value & 0xFFFF)
                        for i in range(count):
                            device.device_memory[mem_type][i*2] = value_bytes[0]
                            device.device_memory[mem_type][i*2+1] = value_bytes[1]
                    
                    # 创建地址映射（仅XML设备）
                    if hasattr(device, 'xml_config') and device.xml_config:
                        addresses = cfg.get('addresses') or []
                        if addresses:
                            device.address_maps[mem_type] = {
                                'addresses': addresses,
                                'address_map': cfg.get('address_map', {}),
                                'reverse_map': cfg.get('reverse_map', {})
                            }
                        else:
                            device.address_maps[mem_type] = {
                                'addresses': [],
                                'address_map': {},
                                'reverse_map': {}
                            }
                    else:
                        # 非XML设备：不使用地址映射
                        device.address_maps[mem_type] = {
                            'addresses': [],
                            'address_map': {},
                            'reverse_map': {}
                        }
                else:
                    # 不需要该类型的内存
                    device.device_memory[mem_type] = bytearray()
                    device.address_maps[mem_type] = {
                        'addresses': [],
                        'address_map': {},
                        'reverse_map': {}
                    }
            
            # 如果是XML设备，填充XML中定义的DATA值
            if hasattr(device, 'xml_config') and device.xml_config and 'attributes' in device.xml_config:
                self.fill_xml_data_to_memory(device, memory_config)

            # 计算各内存类型的寄存器数量
            coils_count = len(device.address_maps.get(MemoryType.COILS, {}).get('addresses', []))
            disinput_count = len(device.address_maps.get(MemoryType.DISINPUT, {}).get('addresses', []))
            holdreg_count = len(device.device_memory.get(MemoryType.HOLDREG, bytearray())) // 2
            inputreg_count = len(device.device_memory.get(MemoryType.INPUTREG, bytearray())) // 2

            # self.log(f"设备 {device.name} 内存初始化成功: " +
            #         f"Coils={coils_count}, " +
            #         f"DisInput={disinput_count}, " +
            #         f"HoldReg={holdreg_count}, " +
            #         f"InputReg={inputreg_count}")
            #
        except Exception as e:
            self.log(f"初始化设备内存失败: {device.name}, 错误: {e}")
            import traceback
            self.log(traceback.format_exc())
            # 确保device_memory被正确初始化
            if not hasattr(device, 'device_memory') or not device.device_memory:
                device.device_memory = {}
            if not hasattr(device, 'address_maps') or not device.address_maps:
                device.address_maps = {}
    def fill_xml_data_to_memory(self, device, memory_config):
        """
        将XML中定义的DATA值填充到设备内存（支持地址映射）
        :param device: 设备对象
        :param memory_config: 内存配置（包含地址映射）
        """
        if not hasattr(device, 'xml_config') or not device.xml_config or 'attributes' not in device.xml_config:
            return

        for attr in device.xml_config['attributes']:
            if 'modbus_addr' not in attr or 'reg_len' not in attr:
                continue

            modbus_addr = attr['modbus_addr']
            reg_len = attr['reg_len']
            datatype = attr.get('datatype', '')
            data_value = attr.get('data', '')

            # 如果没有DATA值，跳过
            if not data_value:
                continue

            # 根据Modbus地址范围确定内存类型
            if 1 <= modbus_addr <= 9999:
                mem_type = MemoryType.COILS
            elif 10001 <= modbus_addr <= 19999:
                mem_type = MemoryType.DISINPUT
            elif 30001 <= modbus_addr <= 39999:
                mem_type = MemoryType.INPUTREG
            elif 40001 <= modbus_addr <= 49999:
                mem_type = MemoryType.HOLDREG
            else:
                continue

            # 检查内存是否已初始化
            if mem_type not in device.device_memory:
                continue

            mem = device.device_memory[mem_type]

            # 使用地址映射计算索引
            reverse_map = memory_config.get(mem_type, {}).get('reverse_map', {})
            if reverse_map and modbus_addr in reverse_map:
                # 使用地址映射
                if mem_type in [MemoryType.COILS, MemoryType.DISINPUT]:
                    start_idx = reverse_map[modbus_addr]
                else:
                    start_idx = reverse_map[modbus_addr] * 2
            else:
                # 无映射，使用线性地址
                if mem_type == MemoryType.COILS:
                    start_idx = modbus_addr - 1
                elif mem_type == MemoryType.DISINPUT:
                    start_idx = modbus_addr - 10001
                elif mem_type == MemoryType.INPUTREG:
                    start_idx = (modbus_addr - 30001) * 2
                else:  # MemoryType.HOLDREG
                    start_idx = (modbus_addr - 40001) * 2

            # 填充DATA值
            if mem_type in [MemoryType.COILS, MemoryType.DISINPUT]:
                # 布尔量（线圈/离散输入）：DATA 就是该位的 0/1，与 datatype 无关
                try:
                    bool_val = int(str(data_value).strip()) & 0x01
                except ValueError:
                    continue  # 解析失败，保持默认值0
                if 0 <= start_idx < len(mem):
                    mem[start_idx] = bool_val
                continue

            if datatype == 'STRING':
                # STRING类型：通过ASCII码转换
                encoded = data_value.encode('ascii', errors='ignore')
                # 填充字节
                for i, byte_val in enumerate(encoded):
                    if start_idx + i < len(mem):
                        mem[start_idx + i] = byte_val
            else:
                # 非STRING类型：解析数值并填入
                try:
                    if datatype == 'FLOAT32':
                        # FLOAT32：4字节
                        float_val = float(data_value)
                        float_bytes = struct.pack('>f', float_val)  # 大端

                        for i, byte_val in enumerate(float_bytes):
                            if start_idx + i < len(mem):
                                mem[start_idx + i] = byte_val

                    elif datatype == 'UINT16':
                        # UINT16：2字节无符号
                        int_val = int(data_value)
                        int_bytes = struct.pack('>H', int_val)  # 无符号大端

                        for i, byte_val in enumerate(int_bytes):
                            if start_idx + i < len(mem):
                                mem[start_idx + i] = byte_val

                    elif datatype == 'INT16':
                        # INT16：2字节有符号（负数是合法值，必须用 >h，否则 struct.error 被吞成 0）
                        int_val = int(data_value)
                        int_bytes = struct.pack('>h', int_val)  # 有符号大端

                        for i, byte_val in enumerate(int_bytes):
                            if start_idx + i < len(mem):
                                mem[start_idx + i] = byte_val

                    elif datatype == 'UINT32':
                        # UINT32：4字节无符号
                        int_val = int(data_value)
                        int_bytes = struct.pack('>I', int_val)  # 无符号大端

                        for i, byte_val in enumerate(int_bytes):
                            if start_idx + i < len(mem):
                                mem[start_idx + i] = byte_val

                    elif datatype == 'INT32':
                        # INT32：4字节有符号（同 INT16，负数必须用 >i）
                        int_val = int(data_value)
                        int_bytes = struct.pack('>i', int_val)  # 有符号大端

                        for i, byte_val in enumerate(int_bytes):
                            if start_idx + i < len(mem):
                                mem[start_idx + i] = byte_val

                except (ValueError, struct.error):
                    # 解析失败，保持默认值0
                    pass
    def initialize_registers_from_xml(self, xml_config, mem, memory_config):
        """根据XML中的DATA字段初始化寄存器值（优化版，支持地址映射和所有内存类型）"""
        try:
            attributes = xml_config.get('attributes', [])
            # self.log(f"开始根据XML初始化寄存器（使用地址映射），共{len(attributes)}个属性")
            for attr in attributes:
                if 'modbus_addr' not in attr or 'reg_len' not in attr:
                    continue

                modbus_addr = attr['modbus_addr']
                reg_len = attr['reg_len']
                data_value = attr.get('data', '')
                datatype = attr.get('datatype', '')

                # 如果没有DATA值，跳过（已使用默认值0初始化）
                if not data_value:
                    # self.log(f"寄存器 {modbus_addr}: 无DATA值，使用默认值")
                    continue

                # 确保data_str是字符串类型
                data_str = str(data_value).strip()

                # 根据Modbus地址范围确定内存类型和索引
                mem_data = None
                reverse_map = {}
                idx = 0
                is_bool = False

                if 1 <= modbus_addr <= 9999:
                    # 线圈
                    mem_data = mem.get('coils')
                    if not mem_data:
                        continue
                    reverse_map = memory_config.get(MemoryType.COILS, {}).get('reverse_map', {})
                    is_bool = True
                    if reverse_map and modbus_addr in reverse_map:
                        idx = reverse_map[modbus_addr]
                    else:
                        idx = modbus_addr - 1
                elif 10001 <= modbus_addr <= 19999:
                    # 离散输入
                    mem_data = mem.get('disinput')
                    if not mem_data:
                        continue
                    reverse_map = memory_config.get(MemoryType.DISINPUT, {}).get('reverse_map', {})
                    is_bool = True
                    if reverse_map and modbus_addr in reverse_map:
                        idx = reverse_map[modbus_addr]
                    else:
                        idx = modbus_addr - 10001
                elif 30001 <= modbus_addr <= 39999:
                    # 输入寄存器
                    mem_data = mem.get('inputreg')
                    if not mem_data:
                        continue
                    reverse_map = memory_config.get(MemoryType.INPUTREG, {}).get('reverse_map', {})
                    if reverse_map:
                        if modbus_addr not in reverse_map:
                            # self.log(f"寄存器 {modbus_addr}: 地址不在映射中，跳过")
                            continue
                        idx = reverse_map[modbus_addr] * 2
                    else:
                        addr_offset = modbus_addr - 30001
                        idx = addr_offset * 2
                elif 40001 <= modbus_addr <= 49999:
                    # 保持寄存器
                    mem_data = mem.get('holdreg')
                    if not mem_data:
                        continue
                    reverse_map = memory_config.get(MemoryType.HOLDREG, {}).get('reverse_map', {})
                    if reverse_map:
                        if modbus_addr not in reverse_map:
                            # self.log(f"寄存器 {modbus_addr}: 地址不在映射中，跳过")
                            continue
                        idx = reverse_map[modbus_addr] * 2
                    else:
                        addr_offset = modbus_addr - 40001
                        idx = addr_offset * 2
                else:
                    continue

                # 布尔类型的特殊处理
                if is_bool:
                    # 线圈和离散输入：布尔值
                    try:
                        bool_val = int(data_str) & 0x01
                        if idx < len(mem_data):
                            mem_data[idx] = bool_val
                            # self.log(f"初始化寄存器 {modbus_addr}: {bool_val} (BOOL)")
                        else:
                            self.log(f"初始化寄存器 {modbus_addr} 失败: 索引超出范围")
                    except ValueError:
                        self.log(f"初始化寄存器 {modbus_addr} 失败: 无法解析布尔值 '{data_str}'")
                    continue

                # 根据DATATYPE解析DATA值
                try:
                    if datatype == 'FLOAT32' and reg_len == 2:
                        # 浮点数（4字节，2个寄存器）
                        value = float(data_str)
                        value_bytes = struct.pack('>f', value)  # 大端序浮点数
                        if idx + 4 <= len(mem_data):
                            mem_data[idx:idx + 4] = value_bytes
                            # self.log(f"初始化寄存器 {modbus_addr}-{modbus_addr + 1}: {value} (FLOAT32)")
                        else:
                            self.log(f"初始化寄存器 {modbus_addr} 失败: 内存不足 (需要4字节，可用{len(mem_data) - idx}字节)")

                    elif datatype == 'UINT16' and reg_len == 1:
                        # 16位无符号整数（2字节，1个寄存器）
                        value = int(data_str)
                        value_bytes = struct.pack('>H', value)  # 大端序16位
                        if idx + 2 <= len(mem_data):
                            mem_data[idx:idx + 2] = value_bytes
                            # self.log(f"初始化寄存器 {modbus_addr}: {value} (UINT16)")
                        else:
                            self.log(f"初始化寄存器 {modbus_addr} 失败: 内存不足 (需要2字节，可用{len(mem_data) - idx}字节)")

                    elif datatype == 'INT16' and reg_len == 1:
                        # 16位有符号整数（2字节，1个寄存器）
                        value = int(data_str)
                        value_bytes = struct.pack('>h', value)  # 大端序16位
                        if idx + 2 <= len(mem_data):
                            mem_data[idx:idx + 2] = value_bytes
                            # self.log(f"初始化寄存器 {modbus_addr}: {value} (INT16)")
                        else:
                            self.log(f"初始化寄存器 {modbus_addr} 失败: 内存不足 (需要2字节，可用{len(mem_data) - idx}字节)")

                    elif datatype == 'UINT32' and reg_len == 2:
                        # 32位无符号整数（4字节，2个寄存器）
                        value = int(data_str)
                        value_bytes = struct.pack('>I', value)  # 大端序32位
                        if idx + 4 <= len(mem_data):
                            mem_data[idx:idx + 4] = value_bytes
                            # self.log(f"初始化寄存器 {modbus_addr}-{modbus_addr + 1}: {value} (UINT32)")
                        else:
                            self.log(f"初始化寄存器 {modbus_addr} 失败: 内存不足 (需要4字节，可用{len(mem_data) - idx}字节)")

                    elif datatype == 'INT32' and reg_len == 2:
                        # 32位有符号整数（4字节，2个寄存器）
                        value = int(data_str)
                        value_bytes = struct.pack('>i', value)  # 大端序32位
                        if idx + 4 <= len(mem_data):
                            mem_data[idx:idx + 4] = value_bytes
                            # self.log(f"初始化寄存器 {modbus_addr}-{modbus_addr + 1}: {value} (INT32)")
                        else:
                            self.log(f"初始化寄存器 {modbus_addr} 失败: 内存不足 (需要4字节，可用{len(mem_data) - idx}字节)")

                    elif datatype == 'STRING' and reg_len > 0:
                        # 字符串（每个字符1字节）
                        # 将字符串转换为字节数组（使用ASCII编码，避免UTF-8的多字节问题）
                        try:
                            string_bytes = data_str.encode('ascii', errors='ignore')[:reg_len * 2]  # 最多占用reg_len * 2字节
                        except (AttributeError, UnicodeEncodeError):
                            # 如果无法编码，使用空字符串
                            string_bytes = b''
                        # 填充到寄存器
                        if idx + len(string_bytes) <= len(mem_data):
                            mem_data[idx:idx + len(string_bytes)] = string_bytes
                            # self.log(f"初始化寄存器 {modbus_addr}-{modbus_addr + reg_len - 1}: '{data_str}' (STRING, {len(string_bytes)}字节)")
                        else:
                            self.log(f"初始化寄存器 {modbus_addr} 失败: 内存不足 (需要{len(string_bytes)}字节，可用{len(mem_data) - idx}字节)")

                except (ValueError, struct.error) as e:
                    self.log(f"初始化寄存器 {modbus_addr} 失败: {datatype}, DATA='{data_str}', 错误: {e}")
                    continue

        except Exception as e:
            self.log(f"初始化寄存器失败: {e}")
            import traceback
            self.log(traceback.format_exc())
    def apply_change_modes(self, server_instance, memory_config):
        """
        应用寄存器变化模式配置到服务器实例

        :param server_instance: 服务器实例（CModbusServer 或 CDHCPModbusServer）
        :param memory_config: 内存配置字典
        """
        try:
            # 应用线圈变化模式
            if MemoryType.COILS in memory_config:
                coils_config = memory_config[MemoryType.COILS]
                mode = coils_config.get('mode', 'fixed')
                params = {}
                if mode == 'fixed':
                    params['value'] = coils_config.get('value', 1)
                elif mode == 'flip':
                    params['value'] = coils_config.get('value', 1)
                    params['flip_time'] = coils_config.get('flip_time', 1000)

                # 同步内存到配置
                if hasattr(server_instance, 'set_change_mode'):
                    self.sync_memory_to_config(server_instance, 'coils', mode, coils_config)
                    server_instance.set_change_mode('coils', mode, **params)
                    # 同步flip_state和current_values
                    if hasattr(server_instance, '_sync_flip_state_and_current_values'):
                        server_instance._sync_flip_state_and_current_values()
                # 如果是DHCP设备，需要设置所有连接
                elif hasattr(server_instance, 'connections'):
                    for conn in self._snapshot_connections(server_instance):
                        self.sync_memory_to_config(conn, 'coils', mode, coils_config)
                        conn.set_change_mode('coils', mode, **params)
                        # 同步flip_state和current_values
                        if hasattr(conn, '_sync_flip_state_and_current_values'):
                            conn._sync_flip_state_and_current_values()

            # 应用离散输入变化模式
            if MemoryType.DISINPUT in memory_config:
                disinput_config = memory_config[MemoryType.DISINPUT]
                mode = disinput_config.get('mode', 'fixed')
                params = {}
                if mode == 'fixed':
                    params['value'] = disinput_config.get('value', 1)
                elif mode == 'flip':
                    params['value'] = disinput_config.get('value', 1)
                    params['flip_time'] = disinput_config.get('flip_time', 1000)

                if hasattr(server_instance, 'set_change_mode'):
                    self.sync_memory_to_config(server_instance, 'disinput', mode, disinput_config)
                    server_instance.set_change_mode('disinput', mode, **params)
                    # 同步flip_state和current_values
                    if hasattr(server_instance, '_sync_flip_state_and_current_values'):
                        server_instance._sync_flip_state_and_current_values()
                elif hasattr(server_instance, 'connections'):
                    for conn in self._snapshot_connections(server_instance):
                        self.sync_memory_to_config(conn, 'disinput', mode, disinput_config)
                        conn.set_change_mode('disinput', mode, **params)
                        # 同步flip_state和current_values
                        if hasattr(conn, '_sync_flip_state_and_current_values'):
                            conn._sync_flip_state_and_current_values()

            # 应用保持寄存器变化模式
            if MemoryType.HOLDREG in memory_config:
                holdreg_config = memory_config[MemoryType.HOLDREG]
                mode = holdreg_config.get('mode', 'fixed')
                params = {}
                if mode == 'fixed':
                    params['value'] = holdreg_config.get('value', 136)
                elif mode in ['increment', 'decrement']:
                    params['min'] = holdreg_config.get('min', 0)
                    params['max'] = holdreg_config.get('max', 65535)
                    params['step'] = holdreg_config.get('step', 100)  # 变化间隔（毫秒）
                    params['increment'] = holdreg_config.get('increment', 1)  # 变化步进
                    # 添加初始值
                    if 'value' in holdreg_config:
                        params['value'] = holdreg_config['value']

                if hasattr(server_instance, 'set_change_mode'):
                    self.sync_memory_to_config(server_instance, 'holdreg', mode, holdreg_config)
                    server_instance.set_change_mode('holdreg', mode, **params)
                    # 同步flip_state和current_values
                    if hasattr(server_instance, '_sync_flip_state_and_current_values'):
                        server_instance._sync_flip_state_and_current_values()
                elif hasattr(server_instance, 'connections'):
                    for conn in self._snapshot_connections(server_instance):
                        self.sync_memory_to_config(conn, 'holdreg', mode, holdreg_config)
                        conn.set_change_mode('holdreg', mode, **params)
                        # 同步flip_state和current_values
                        if hasattr(conn, '_sync_flip_state_and_current_values'):
                            conn._sync_flip_state_and_current_values()

            # 应用输入寄存器变化模式
            if MemoryType.INPUTREG in memory_config:
                inputreg_config = memory_config[MemoryType.INPUTREG]
                mode = inputreg_config.get('mode', 'fixed')
                params = {}
                if mode == 'fixed':
                    params['value'] = inputreg_config.get('value', 136)
                elif mode in ['increment', 'decrement']:
                    params['min'] = inputreg_config.get('min', 0)
                    params['max'] = inputreg_config.get('max', 65535)
                    params['step'] = inputreg_config.get('step', 100)  # 变化间隔（毫秒）
                    params['increment'] = inputreg_config.get('increment', 1)  # 变化步进
                    # 添加初始值
                    if 'value' in inputreg_config:
                        params['value'] = inputreg_config['value']

                if hasattr(server_instance, 'set_change_mode'):
                    self.sync_memory_to_config(server_instance, 'inputreg', mode, inputreg_config)
                    server_instance.set_change_mode('inputreg', mode, **params)
                    # 同步flip_state和current_values
                    if hasattr(server_instance, '_sync_flip_state_and_current_values'):
                        server_instance._sync_flip_state_and_current_values()
                elif hasattr(server_instance, 'connections'):
                    for conn in self._snapshot_connections(server_instance):
                        self.sync_memory_to_config(conn, 'inputreg', mode, inputreg_config)
                        conn.set_change_mode('inputreg', mode, **params)
                        # 同步flip_state和current_values
                        if hasattr(conn, '_sync_flip_state_and_current_values'):
                            conn._sync_flip_state_and_current_values()

        except Exception as e:
            import traceback
            error_detail = traceback.format_exc()
            self.log(f"应用变化模式失败: {e}")
            self.log(f"错误堆栈:\n{error_detail}")
    def sync_memory_to_config(self, server_instance, mem_type, mode, config):
        """
        同步内存到配置（仅在首次启动时调用一次）
        
        :param server_instance: 服务器实例
        :param mem_type: 内存类型
        :param mode: 变化模式
        :param config: 内存配置
        """
        try:
            # 获取初始值
            value = config.get('value', 1)

            # 处理布尔量寄存器（coils, disinput）
            if mem_type in ['coils', 'disinput']:
                if 'mem' in server_instance.__dict__ and mem_type in server_instance.mem:
                    for i in range(len(server_instance.mem[mem_type])):
                        server_instance.mem[mem_type][i] = value & 0x01

            # 处理数值型寄存器（holdreg, inputreg）
            elif mem_type in ['holdreg', 'inputreg']:
                value_bytes = struct.pack('>H', value & 0xFFFF)
                if 'mem' in server_instance.__dict__ and mem_type in server_instance.mem:
                    for i in range(0, len(server_instance.mem[mem_type]), 2):
                        server_instance.mem[mem_type][i:i+2] = value_bytes

        except Exception as e:
            import traceback
            error_detail = traceback.format_exc()
            self.log(f"同步内存失败 ({mem_type}): {e}")
            self.log(f"错误堆栈:\n{error_detail}")
    def apply_register_config(self, device, mem_type, config, is_batch=False):
        """应用寄存器配置到设备

        Args:
            device: 设备对象
            mem_type: 内存类型
            config: 配置字典
            is_batch: 是否为批量设置（True:批量设置所有寄存器, False:设置选中的寄存器）
        """
        if not device.server_instance:
            return

        try:
            # 将内存类型转换为CModbusServer使用的类型名称
            mem_type_name = None
            if mem_type == MemoryType.COILS:
                mem_type_name = 'coils'
            elif mem_type == MemoryType.DISINPUT:
                mem_type_name = 'disinput'
            elif mem_type == MemoryType.HOLDREG:
                mem_type_name = 'holdreg'
            elif mem_type == MemoryType.INPUTREG:
                mem_type_name = 'inputreg'

            if not mem_type_name:
                return

            # 批量设置：使用set_change_mode方法设置全局配置
            if is_batch:
                # 准备参数
                params = {'value': config['value']}

                if config['mode'] == 'flip':
                    params['flip_time'] = config.get('flip_time', 1000)
                elif config['mode'] in ['increment', 'decrement']:
                    params['step'] = config.get('step', 100)
                    params['increment'] = config.get('increment', 1)
                    params['min'] = config.get('min', 0)
                    params['max'] = config.get('max', 65535)

                # 调用set_change_mode方法
                if device.device_type == DeviceType.DHCP:
                    # set_change_mode/register_configs 是每连接各自持有的状态，
                    # 只下发第一个连接会让同一台设备对不同客户端行为不一致，必须遍历所有连接
                    for conn in self._snapshot_connections(device.server_instance):
                        conn.set_change_mode(mem_type_name, config['mode'], **params)
                        # 清空服务器的单独配置
                        if hasattr(conn, 'register_configs') and mem_type_name in conn.register_configs:
                            conn.register_configs[mem_type_name].clear()
                else:
                    device.server_instance.set_change_mode(mem_type_name, config['mode'], **params)
                    # 清空服务器的单独配置
                    if hasattr(device.server_instance, 'register_configs') and mem_type_name in device.server_instance.register_configs:
                        device.server_instance.register_configs[mem_type_name].clear()

                # 清空GUI层的单独配置（因为现在是批量设置）
                if hasattr(device, 'register_configs') and mem_type in device.register_configs:
                    device.register_configs[mem_type].clear()

            # 单独设置：应用register_configs到设备内存
            elif hasattr(device, 'register_configs') and mem_type in device.register_configs:
                # 根据设备类型获取内存对象
                mem = None
                server_objs = []
                if device.device_type == DeviceType.DHCP:
                    conns = self._snapshot_connections(device.server_instance)
                    if conns:
                        mem = conns[0].mem      # 各连接共享同一份设备内存
                        server_objs = conns     # register_configs 是每连接状态，要全部下发
                else:
                    if hasattr(device.server_instance, 'mem'):
                        mem = device.server_instance.mem
                        server_objs = [device.server_instance]

                if not mem:
                    return

                # 同步register_configs到服务器对象（DHCP 多连接：逐连接下发；
                # mem_type_name 在函数开头已经换算过，这里不再重复转换）
                for server_obj in server_objs:
                    if hasattr(server_obj, 'register_configs'):
                        # 复制配置到服务器
                        server_obj.register_configs.setdefault(mem_type_name, {})
                        server_obj.register_configs[mem_type_name].clear()
                        for addr, config in device.register_configs[mem_type].items():
                            server_obj.register_configs[mem_type_name][addr] = config

                # 根据内存类型获取对应的内存区域
                if mem_type == MemoryType.COILS:
                    mem_data = mem['coils']
                elif mem_type == MemoryType.DISINPUT:
                    mem_data = mem['disinput']
                elif mem_type == MemoryType.HOLDREG:
                    mem_data = mem['holdreg']
                else:
                    mem_data = mem['inputreg']

                # 应用单独配置
                for addr, reg_config in device.register_configs[mem_type].items():
                    reg_mode = reg_config.get('mode', 'fixed')

                    # 不处理模式：跳过该寄存器，保持当前值不变
                    if reg_mode == 'no_change':
                        continue

                    # 计算内存索引（使用地址映射）
                    address_maps = getattr(device, 'address_maps', {})
                    reverse_map = address_maps.get(mem_type, {}).get('reverse_map', {})
                    has_mapping = bool(reverse_map)

                    if has_mapping and addr in reverse_map:
                        map_idx = reverse_map[addr]
                        if mem_type in [MemoryType.COILS, MemoryType.DISINPUT]:
                            idx = map_idx
                        else:
                            idx = map_idx * 2
                    elif mem_type == MemoryType.COILS:
                        idx = addr - 1
                    elif mem_type == MemoryType.DISINPUT:
                        idx = addr - 10001
                    elif mem_type == MemoryType.INPUTREG:
                        idx = (addr - 30001) * 2
                    else:  # HOLDREG
                        idx = (addr - 40001) * 2

                    # 根据模式应用值（索引必须双向校验：负下标在 Python 里不是越界，
                    # 而是静默写到内存尾部，会造成"配置了 A 寄存器却改了最后一个寄存器"）
                    if reg_mode == 'fixed':
                        # 固定值模式：写入指定值
                        if mem_type in [MemoryType.COILS, MemoryType.DISINPUT]:
                            if 0 <= idx < len(mem_data):
                                mem_data[idx] = reg_config['value'] & 0x01
                            else:
                                self.log(f"寄存器配置越界，已跳过: 地址{addr} 索引{idx}")
                        else:
                            if 0 <= idx and idx + 1 < len(mem_data):
                                reg_value = reg_config['value'] & 0xFFFF
                                mem_data[idx] = (reg_value >> 8) & 0xFF
                                mem_data[idx + 1] = reg_value & 0xFF
                            else:
                                self.log(f"寄存器配置越界，已跳过: 地址{addr} 索引{idx}")
                    elif reg_mode == 'flip':
                        # 翻转值模式：初始化为默认值，后续由全局计时器驱动时该寄存器被跳过
                        if mem_type in [MemoryType.COILS, MemoryType.DISINPUT]:
                            if 0 <= idx < len(mem_data):
                                mem_data[idx] = 1  # 翻转初始值
                            else:
                                self.log(f"寄存器配置越界，已跳过: 地址{addr} 索引{idx}")
                        else:
                            pass  # 数值型不支持翻转
                    elif reg_mode in ['increment', 'decrement']:
                        # 递增/递减模式：初始化为最小值，后续由全局计时器驱动时该寄存器被跳过
                        if mem_type in [MemoryType.HOLDREG, MemoryType.INPUTREG]:
                            if 0 <= idx and idx + 1 < len(mem_data):
                                min_val = reg_config.get('min', 0)
                                reg_value = min_val & 0xFFFF
                                mem_data[idx] = (reg_value >> 8) & 0xFF
                                mem_data[idx + 1] = reg_value & 0xFF
                            else:
                                self.log(f"寄存器配置越界，已跳过: 地址{addr} 索引{idx}")

        except Exception as e:
            # 窗口模式下 print 无处可看，改走日志（GUI 日志框 + 文件）
            logger.error(f"应用寄存器配置时出错: {e}")
    def sync_register_configs_to_server(self, device, mem_type):
        """同步register_configs（单独配置）到服务器实例"""
        if not device.server_instance:
            return
        if not hasattr(device, 'register_configs') or mem_type not in device.register_configs:
            return

        try:
            gui_register_configs = device.register_configs.get(mem_type, {})

            if device.device_type == DeviceType.DHCP:
                # DHCP设备：同步到所有连接
                if hasattr(device.server_instance, 'conn_lock'):
                    with device.server_instance.conn_lock:
                        for conn in device.server_instance.connections.values():
                            if hasattr(conn, 'register_configs'):
                                if mem_type not in conn.register_configs:
                                    conn.register_configs[mem_type] = {}
                                conn.register_configs[mem_type].clear()
                                for addr, config in gui_register_configs.items():
                                    conn.register_configs[mem_type][addr] = config.copy()
            else:
                # 静态IP设备：直接同步
                if hasattr(device.server_instance, 'register_configs'):
                    if mem_type not in device.server_instance.register_configs:
                        device.server_instance.register_configs[mem_type] = {}
                    device.server_instance.register_configs[mem_type].clear()
                    for addr, config in gui_register_configs.items():
                        device.server_instance.register_configs[mem_type][addr] = config.copy()
        except Exception as e:
            self.log(f"同步register_configs到服务器失败: {e}")
    def sync_memory_to_server(self, device, mem_type):
        """同步内存到服务器实例"""
        if not device.server_instance or not hasattr(device, 'device_memory'):
            return

        try:
            mem_data = device.device_memory.get(mem_type)
            if mem_data is None:
                return

            if device.device_type == DeviceType.DHCP:
                # DHCP设备：同步到所有连接
                if hasattr(device.server_instance, 'conn_lock'):
                    with device.server_instance.conn_lock:
                        for conn in device.server_instance.connections.values():
                            if hasattr(conn, 'mem'):
                                conn.mem[mem_type] = bytearray(mem_data)
            else:
                # 静态IP设备：直接同步
                if hasattr(device.server_instance, 'mem'):
                    device.server_instance.mem[mem_type] = bytearray(mem_data)
        except Exception as e:
            self.log(f"同步内存到服务器失败: {e}")
    def sync_address_maps_to_server(self, device, mem_type):
        """同步地址映射到服务器实例"""
        if not device.server_instance or not hasattr(device, 'address_maps'):
            return
        
        try:
            address_maps = device.address_maps.get(mem_type, {})
            
            if device.device_type == DeviceType.DHCP:
                # DHCP设备：同步到所有连接
                if hasattr(device.server_instance, 'conn_lock'):
                    with device.server_instance.conn_lock:
                        for conn in device.server_instance.connections.values():
                            if hasattr(conn, 'address_maps'):
                                conn.address_maps[mem_type] = address_maps.copy()
            else:
                # 静态IP设备：直接同步
                if hasattr(device.server_instance, 'address_maps'):
                    device.server_instance.address_maps[mem_type] = address_maps.copy()
        except Exception as e:
            self.log(f"同步地址映射到服务器失败: {e}")
    @staticmethod
    def check_address_map_contiguous(address_maps):
        """
        校验地址映射不变量：同一 mem_type 的 address_map 索引必须连续
        （排序后与 range(len) 完全相等）。

        为什么必须连续：handler.py 按"连续切片"访问内存（起始索引+长度），
        而 XML 导入的映射是"索引 -> Modbus地址"；一旦索引出现空洞，
        读切片就会错位到别的寄存器上。

        本模块内的所有构建路径（calculate_memory_from_xml /
        update_address_maps_for_new_registers / update_address_maps_after_delete）
        都是排序后用 enumerate 重建索引，天然满足该不变量；需要校验的是
        从外部进入的映射（设备清单文件恢复，可能被手工改过或已损坏）。

        :return: (是否合法, 不合法时的说明)
        """
        for mem_type, mapping in (address_maps or {}).items():
            idxs = sorted((mapping or {}).get('address_map', {}).keys())
            if idxs != list(range(len(idxs))):
                return False, f"{mem_type} 的 address_map 索引不连续: {idxs[:10]}"
        return True, ''

    def update_address_maps_for_new_registers(self, device, mem_type, start_addr, num):
        """更新地址映射以支持新增的寄存器"""
        if not hasattr(device, 'address_maps'):
            device.address_maps = {}
        
        if mem_type not in device.address_maps:
            device.address_maps[mem_type] = {
                'addresses': [],
                'address_map': {},
                'reverse_map': {}
            }
        
        addresses = device.address_maps[mem_type].get('addresses', [])
        # §2.3-6 记录旧地址序（不变量：升序、索引连续），供排序后把内存值搬回正确槽位
        old_addresses = sorted(addresses)
        address_map = device.address_maps[mem_type].get('address_map', {})
        reverse_map = device.address_maps[mem_type].get('reverse_map', {})
        
        # 添加新地址
        for i in range(num):
            addr = start_addr + i
            if addr not in reverse_map:
                idx = len(addresses)
                addresses.append(addr)
                address_map[idx] = addr
                reverse_map[addr] = idx
        
        # 排序地址并重建映射（不变量：索引必须连续 0..n-1，
        # 见 check_address_map_contiguous 的说明）
        addresses.sort()
        address_map.clear()
        reverse_map.clear()
        for idx, addr in enumerate(addresses):
            address_map[idx] = addr
            reverse_map[addr] = idx
        
        device.address_maps[mem_type]['addresses'] = addresses
        device.address_maps[mem_type]['address_map'] = address_map
        device.address_maps[mem_type]['reverse_map'] = reverse_map
        # §2.3-6 修“XML 增寄存器排序错位”：新增地址若插在已有地址之前，排序后已有
        # 地址的索引整体后移，而内存数据仍按旧索引存放 ⇒ 旧寄存器的值会被读到别的
        # 地址上。按“地址→旧索引”把值搬回新索引（值跟着地址走，不跟索引走）。
        self._realign_memory_after_remap(device, mem_type, old_addresses, addresses)

    def _realign_memory_after_remap(self, device, mem_type, old_addresses, new_addresses):
        """地址映射重建后，把 device_memory 里的数据按地址重新对齐（值跟着地址走）。

        纯尾部追加（新地址全部大于已有地址）时新旧索引一致，与历史行为等价；
        只有新增地址插在前面时才真正搬动数据。
        """
        old_count = len(old_addresses)
        if old_count == 0:
            return False
        memory = getattr(device, 'device_memory', None)
        if not isinstance(memory, dict):
            return False
        buf = memory.get(mem_type)
        if buf is None:
            return False
        width = 1 if mem_type in (MemoryType.COILS, MemoryType.DISINPUT) else 2
        old_bytes = bytes(buf)
        wanted = len(new_addresses) * width
        if len(old_bytes) < wanted:
            # 防御：调用方还没扩容时先补零，保证每个地址都有槽位可搬
            old_bytes = old_bytes + b'\x00' * (wanted - len(old_bytes))
        old_index = {addr: i for i, addr in enumerate(old_addresses)}
        appended_base = old_count * width      # 扩容追加的默认值槽（按新增顺序排列）
        pos = 0
        out = bytearray(len(old_bytes))
        for j, addr in enumerate(new_addresses):
            i = old_index.get(addr)
            if i is not None:
                out[j*width:(j+1)*width] = old_bytes[i*width:(i+1)*width]
            else:
                sslot = appended_base + pos * width
                out[j*width:(j+1)*width] = old_bytes[sslot:sslot+width]
                pos += 1
        memory[mem_type] = out
        return True

    def update_address_maps_after_delete(self, device, mem_type, deleted_addrs):
        """更新地址映射以移除已删除的寄存器地址"""
        if not hasattr(device, 'address_maps'):
            return
        
        if mem_type not in device.address_maps:
            return
        
        addresses = device.address_maps[mem_type].get('addresses', [])
        address_map = device.address_maps[mem_type].get('address_map', {})
        reverse_map = device.address_maps[mem_type].get('reverse_map', {})
        
        deleted_set = set(deleted_addrs)
        
        # 移除被删除的地址
        new_addresses = [addr for addr in addresses if addr not in deleted_set]
        
        # 重建映射（不变量：索引必须连续 0..n-1，见 check_address_map_contiguous）
        address_map.clear()
        reverse_map.clear()
        for idx, addr in enumerate(new_addresses):
            address_map[idx] = addr
            reverse_map[addr] = idx
        
        device.address_maps[mem_type]['addresses'] = new_addresses
        device.address_maps[mem_type]['address_map'] = address_map
        device.address_maps[mem_type]['reverse_map'] = reverse_map
    def apply_memory_size_to_device(self, device):
        """
        将内存配置应用到设备实例（尺寸对齐）。

        原则：尺寸没变的类型一个字节都不动（原来无条件用默认值覆写全部寄存器，
        改个 flip_time 都会把运行中的实时值清掉）；尺寸变化的，旧值保留到
        新旧尺寸的交集，只有新增的部分填配置默认值。
        """
        try:
            if not device.server_instance:
                return
            mem = getattr(device.server_instance, 'mem', None)
            if not isinstance(mem, dict):
                return

            for mem_type, key in ((MemoryType.COILS, 'coils'),
                                  (MemoryType.DISINPUT, 'disinput'),
                                  (MemoryType.HOLDREG, 'holdreg'),
                                  (MemoryType.INPUTREG, 'inputreg')):
                cfg = (device.memory_config or {}).get(mem_type) or {}
                count = int(cfg.get('count', 0) or 0)
                if count <= 0:
                    continue
                is_bool = mem_type in (MemoryType.COILS, MemoryType.DISINPUT)
                wanted = count if is_bool else count * 2  # 寄存器每个2字节

                old = mem.get(key)
                if old is not None and len(old) == wanted:
                    continue  # 尺寸未变：完全不动，保留运行中的实时值

                new_mem = bytearray(wanted)
                start = 0
                if old is not None:
                    keep = min(len(old), wanted)
                    new_mem[:keep] = old[:keep]  # 旧值保留到交集
                    start = keep

                # 只对新增部分填默认值
                default_value = int(cfg.get('value', 0) or 0)
                if is_bool:
                    fill = default_value & 0x01
                    for i in range(start, wanted):
                        new_mem[i] = fill
                else:
                    value_bytes = struct.pack('>H', default_value & 0xFFFF)  # 大端序
                    for i in range(start // 2, wanted // 2):
                        new_mem[i * 2:i * 2 + 2] = value_bytes

                mem[key] = new_mem

                # self.log(f"内存大小已应用: {device.name}")

        except Exception as e:
            self.log(f"应用内存大小失败: {device.name}, 错误: {e}")
            import traceback
            self.log(traceback.format_exc())

    def apply_memory_size_from_xml(self, device):
        """将XML配置的内存大小应用到设备实例（优化版）"""
        try:
            if not device.server_instance or not hasattr(device, 'xml_config') or not device.xml_config:
                return

            # 计算内存配置（包含地址映射）
            memory_config = self.calculate_memory_from_xml(device.xml_config)

            # 对于DHCP设备，设置server_instance的memory_config（包含地址映射和初始值）
            if device.device_type == DeviceType.DHCP and hasattr(device.server_instance, 'set_memory_config'):
                # 将memory_config转换为ScapyTCPConnection需要的格式（包含地址映射和初始值）
                # 注意：*_map 必须传"包装结构"（含 reverse_map），不能只传扁平的
                # address_map——连接侧按 'reverse_map' 键查找，扁平结构会让
                # XML 非连续地址静默退回线性映射
                def _map_wrapper(mt):
                    return {
                        'addresses': memory_config[mt].get('addresses', []),
                        'address_map': memory_config[mt].get('address_map', {}),
                        'reverse_map': memory_config[mt].get('reverse_map', {}),
                    }
                scapy_memory_config = {
                    'coils': memory_config[MemoryType.COILS]['count'],
                    'disinput': memory_config[MemoryType.DISINPUT]['count'],
                    'inputreg': memory_config[MemoryType.INPUTREG]['count'],
                    'holdreg': memory_config[MemoryType.HOLDREG]['count'],
                    'coils_value': memory_config[MemoryType.COILS]['value'],
                    'disinput_value': memory_config[MemoryType.DISINPUT]['value'],
                    'inputreg_value': memory_config[MemoryType.INPUTREG]['value'],
                    'holdreg_value': memory_config[MemoryType.HOLDREG]['value'],
                    'coils_map': _map_wrapper(MemoryType.COILS),
                    'disinput_map': _map_wrapper(MemoryType.DISINPUT),
                    'inputreg_map': _map_wrapper(MemoryType.INPUTREG),
                    'holdreg_map': _map_wrapper(MemoryType.HOLDREG)
                }
                device.server_instance.set_memory_config(scapy_memory_config)
                # self.log(f"DHCP设备内存配置已设置（含地址映射和初始值）: {scapy_memory_config}")

            # 获取内存对象
            mem = None
            if device.device_type == DeviceType.DHCP:
                with device.server_instance.conn_lock:
                    if device.server_instance.connections:
                        conn = next(iter(device.server_instance.connections.values()))
                        mem = conn.mem
            else:
                mem = device.server_instance.mem

            if not mem:
                return

            # 应用线圈大小（如果count为0，则不初始化）
            coils_count = memory_config[MemoryType.COILS]['count']
            if coils_count > 0:
                if 'coils' not in mem or len(mem['coils']) != coils_count:
                    mem['coils'] = bytearray(coils_count)
                # 设置默认值为0
                for i in range(len(mem['coils'])):
                    mem['coils'][i] = 0
                # self.log(f"线圈大小设置为: {len(mem['coils'])} (使用地址映射)")

            # 应用离散输入大小（如果count为0，则不初始化）
            disinput_count = memory_config[MemoryType.DISINPUT]['count']
            if disinput_count > 0:
                if 'disinput' not in mem or len(mem['disinput']) != disinput_count:
                    mem['disinput'] = bytearray(disinput_count)
                # 设置默认值为0
                for i in range(len(mem['disinput'])):
                    mem['disinput'][i] = 0
                # self.log(f"离散输入大小设置为: {len(mem['disinput'])} (使用地址映射)")

            # 应用保持寄存器大小（如果count为0，则不初始化）
            holdreg_count = memory_config[MemoryType.HOLDREG]['count']
            if holdreg_count > 0:
                byte_count = holdreg_count * 2  # 每个寄存器2字节
                if 'holdreg' not in mem or len(mem['holdreg']) != byte_count:
                    mem['holdreg'] = bytearray(byte_count)
                # 设置默认值为0
                for i in range(holdreg_count):
                    value_bytes = struct.pack('>H', 0)  # 大端序，值为0
                    mem['holdreg'][i * 2] = value_bytes[0]
                    mem['holdreg'][i * 2 + 1] = value_bytes[1]
                # self.log(f"保持寄存器大小设置为: {len(mem['holdreg']) // 2} 个寄存器 (使用地址映射)")

            # 应用输入寄存器大小（如果count为0，则不初始化）
            inputreg_count = memory_config[MemoryType.INPUTREG]['count']
            if inputreg_count > 0:
                byte_count = inputreg_count * 2  # 每个寄存器2字节
                if 'inputreg' not in mem or len(mem['inputreg']) != byte_count:
                    mem['inputreg'] = bytearray(byte_count)
                # 设置默认值为0
                for i in range(inputreg_count):
                    value_bytes = struct.pack('>H', 0)  # 大端序，值为0
                    mem['inputreg'][i * 2] = value_bytes[0]
                    mem['inputreg'][i * 2 + 1] = value_bytes[1]
                # self.log(f"输入寄存器大小设置为: {len(mem['inputreg']) // 2} 个寄存器 (使用地址映射)")

            # 初始化寄存器值（使用地址映射）
            self.initialize_registers_from_xml(device.xml_config, mem, memory_config)

            # self.log(f"XML配置的内存大小已应用: {device.name}")

        except Exception as e:
            self.log(f"应用XML内存大小失败: {device.name}, 错误: {e}")
            import traceback
            self.log(traceback.format_exc())

    def _unused(self):
        pass
