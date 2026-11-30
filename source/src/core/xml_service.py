# -*- coding: utf-8 -*-
"""
XML 配置服务（后端）

负责：NIICA 设备 XML 的节点<->字典互转、把内存数据写入导出用的 XML 结构。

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


class XmlService:
    """XML 配置服务：纯数据结构转换（文件对话框与提示留在前端）"""

    def __init__(self, event_bus=None):
        self.events = event_bus

    def log(self, message):
        """原 GUI 的 self.log，搬迁过来的代码沿用这个名字"""
        logger.info(message)

    def xml_to_dict(self, node):
        """将XML节点转换为字典（同名兄弟标签聚合为 list，不静默覆盖）"""
        result = {}
        for child in node:
            # 移除val_前缀（如果存在）
            tag = child.tag
            if tag.startswith('val_'):
                tag = tag[4:]  # 去掉val_前缀

            if len(child) > 0:
                # 如果有子节点，递归转换
                value = self.xml_to_dict(child)
            else:
                # 叶子节点，存储值
                value = child.text

            if tag in result:
                # 同名标签：聚合为列表。本函数自身不会产出 list，
                # 所以 result 里的 list 一定是重名聚合出来的
                if not isinstance(result[tag], list):
                    result[tag] = [result[tag]]
                result[tag].append(value)
            else:
                result[tag] = value
        return result
    def dict_to_xml(self, data, parent):
        """将字典转换为XML节点"""
        if isinstance(data, dict):
            for key, value in data.items():
                # 确保key是字符串类型
                key_str = str(key) if not isinstance(key, str) else key
                # 清理key，只保留字母、数字、下划线和连字符
                key_str = ''.join(c if c.isalnum() or c in '_-' else '_' for c in key_str)
                # 确保标签名不以数字开头
                if key_str and key_str[0].isdigit():
                    key_str = 'val_' + key_str
                child = ET.SubElement(parent, key_str)
                if isinstance(value, (dict, list)):
                    self.dict_to_xml(value, child)
                else:
                    child.text = str(value) if value is not None else ''
        elif isinstance(data, list):
            for i, item in enumerate(data):
                child = ET.SubElement(parent, f'item_{i}')
                if isinstance(item, (dict, list)):
                    self.dict_to_xml(item, child)
                else:
                    child.text = str(item) if item is not None else ''
    def add_memory_to_xml(self, parent, mem):
        """添加内存数据到XML节点"""
        # 导出线圈 (coils)
        coils_node = ET.SubElement(parent, 'Coils')
        ET.SubElement(coils_node, 'description').text = '线圈状态 (0或1)'
        coils_data = ET.SubElement(coils_node, 'Data')
        
        # 显示前100个，避免文件过大
        display_count = min(len(mem['coils']), 100)
        for i in range(display_count):
            addr_node = ET.SubElement(coils_data, 'Address')
            addr_node.set('index', str(i))
            addr_node.set('modbus_addr', str(1 + i))
            addr_node.text = str(mem['coils'][i] & 0x01)
        
        if len(mem['coils']) > 100:
            ET.SubElement(coils_data, 'truncated').text = f"显示前100个，总共{len(mem['coils'])}个"
        
        # 导出离散输入 (disinput)
        disinput_node = ET.SubElement(parent, 'DiscreteInputs')
        ET.SubElement(disinput_node, 'description').text = '离散输入状态 (0或1)'
        disinput_data = ET.SubElement(disinput_node, 'Data')
        
        display_count = min(len(mem['disinput']), 100)
        for i in range(display_count):
            addr_node = ET.SubElement(disinput_data, 'Address')
            addr_node.set('index', str(i))
            addr_node.set('modbus_addr', str(10001 + i))
            addr_node.text = str(mem['disinput'][i] & 0x01)
        
        if len(mem['disinput']) > 100:
            ET.SubElement(disinput_data, 'truncated').text = f"显示前100个，总共{len(mem['disinput'])}个"
        
        # 导出保持寄存器 (holdreg)
        holdreg_node = ET.SubElement(parent, 'HoldingRegisters')
        ET.SubElement(holdreg_node, 'description').text = '保持寄存器 (每个寄存器2字节)'
        holdreg_data = ET.SubElement(holdreg_node, 'Data')
        
        # 每2个字节为一个寄存器
        reg_count = len(mem['holdreg']) // 2
        display_count = min(reg_count, 50)
        
        for i in range(display_count):
            addr_node = ET.SubElement(holdreg_data, 'Address')
            addr_node.set('index', str(i))
            addr_node.set('modbus_addr', str(40001 + i))
            addr_node.set('byte_offset', str(i * 2))
            
            # 读取2字节值（大端）
            value = (mem['holdreg'][i * 2] << 8) | mem['holdreg'][i * 2 + 1]
            addr_node.text = str(value)
            
            # 同时保存原始字节数据
            byte_data = ET.SubElement(addr_node, 'Bytes')
            byte_data.text = f"{mem['holdreg'][i * 2]:02X} {mem['holdreg'][i * 2 + 1]:02X}"
        
        if reg_count > 50:
            ET.SubElement(holdreg_data, 'truncated').text = f"显示前50个寄存器，总共{reg_count}个"
        
        # 导出输入寄存器 (inputreg)
        inputreg_node = ET.SubElement(parent, 'InputRegisters')
        ET.SubElement(inputreg_node, 'description').text = '输入寄存器 (每个寄存器2字节)'
        inputreg_data = ET.SubElement(inputreg_node, 'Data')
        
        reg_count = len(mem['inputreg']) // 2
        display_count = min(reg_count, 50)
        
        for i in range(display_count):
            addr_node = ET.SubElement(inputreg_data, 'Address')
            addr_node.set('index', str(i))
            addr_node.set('modbus_addr', str(30001 + i))
            addr_node.set('byte_offset', str(i * 2))
            
            # 读取2字节值（大端）
            value = (mem['inputreg'][i * 2] << 8) | mem['inputreg'][i * 2 + 1]
            addr_node.text = str(value)
            
            # 同时保存原始字节数据
            byte_data = ET.SubElement(addr_node, 'Bytes')
            byte_data.text = f"{mem['inputreg'][i * 2]:02X} {mem['inputreg'][i * 2 + 1]:02X}"
        
        if reg_count > 50:
            ET.SubElement(inputreg_data, 'truncated').text = f"显示前50个寄存器，总共{reg_count}个"

    def _unused(self):
        pass
