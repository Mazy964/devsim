# -*- coding: utf-8 -*-
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext
import threading
import datetime
import os
import re
import xml.etree.ElementTree as ET
from typing import Dict, Optional
import sys
import time
import queue
import webbrowser
from sim_logger import logger
from core.api import BackendAPI, DeviceInfo, DeviceStatus, DeviceType, MemoryType
from version import APP_VERSION
from gui_common import LiveConfig, _resource_bases, get_resource_path, get_data_dir, contains_chinese, to_ascii_device_name

class ConfigIOMixin:

    def export_selected_config(self):
        """导出选中设备的实时内存配置"""
        if not self.selected_device_id:
            messagebox.showwarning("警告", "请先选择设备")
            return
        
        device = self.devices.get(self.selected_device_id)
        if not device:
            messagebox.showerror("错误", "设备不存在")
            return
        
        if not self.backend.is_device_running(device.device_id):
            messagebox.showwarning("警告", "设备未启动，无法导出实时内存")
            return
        
        # 询问导出选项
        export_option = messagebox.askyesnocancel(
            "导出选项",
            "请选择导出方式：\n\n"
            "是：导出设备基础配置（仅设备信息）\n"
            "否：导出实时内存值（包含当前寄存器数据）\n"
            "取消：取消操作"
        )
        
        if export_option is None:
            return
        
        if export_option:
            # 导出基础配置
            self._export_base_config(device)
        else:
            # 导出实时内存值
            self._export_realtime_memory(device)

    def _export_base_config(self, device):
        """导出设备基础配置"""
        try:
            filepath = filedialog.asksaveasfilename(
                defaultextension=".xml",
                filetypes=[("XML文件", "*.xml"), ("所有文件", "*.*")],
                initialfile=f"{device.name}_config.xml"
            )
            
            if not filepath:
                return
            
            if device.device_type == DeviceType.DHCP and self.backend.is_device_running(device.device_id):
                if self.backend.export_device_to_xml(device.device_id, filepath):
                    self.log(f"设备基础配置导出成功: {filepath}")
                    messagebox.showinfo("成功", "配置导出成功")
                else:
                    messagebox.showerror("错误", "配置导出失败")
            else:
                messagebox.showwarning("警告", "当前仅支持DHCP设备导出XML配置")
        except Exception as e:
            self.log(f"导出配置失败: {e}")
            messagebox.showerror("错误", f"导出配置失败: {e}")

    def _export_realtime_memory(self, device):
        """导出实时内存值"""
        try:
            filepath = filedialog.asksaveasfilename(
                defaultextension=".xml",
                filetypes=[("XML文件", "*.xml"), ("所有文件", "*.*")],
                initialfile=f"{device.name}_memory_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.xml"
            )
            
            if not filepath:
                return
            
            # 创建XML根节点
            root = ET.Element('RealtimeMemory')
            ET.SubElement(root, 'exportTime').text = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
            # 设备信息
            device_info = ET.SubElement(root, 'DeviceInfo')
            ET.SubElement(device_info, 'device_id').text = device.device_id
            ET.SubElement(device_info, 'name').text = device.name
            ET.SubElement(device_info, 'type').text = device.device_type
            ET.SubElement(device_info, 'addr').text = device.addr
            ET.SubElement(device_info, 'port').text = str(device.port)
            if device.mac:
                ET.SubElement(device_info, 'mac').text = device.mac
            if device.ip:
                ET.SubElement(device_info, 'ip').text = device.ip
            
            # 获取实时内存值
            memory_node = ET.SubElement(root, 'MemoryBlocks')
            
            # 从后端取实时内存（前端不再伸手进 server_instance.mem / connections）
            try:
                mem = self.backend.get_runtime_memory(device.device_id)
            except ValueError as e:
                messagebox.showwarning("警告", f"无法读取实时内存：{e}")
                return
            self._add_memory_to_xml(memory_node, mem)
            
            # 写入文件
            tree = ET.ElementTree(root)
            ET.indent(tree, space='\t')
            tree.write(filepath, encoding='utf-8', xml_declaration=True)
            
            self.log(f"实时内存导出成功: {filepath}")
            messagebox.showinfo("成功", f"实时内存已导出到:\n{filepath}")
            
        except Exception as e:
            self.log(f"导出实时内存失败: {e}")
            import traceback
            self.log(traceback.format_exc())
            messagebox.showerror("错误", f"导出实时内存失败: {e}")

    def _add_memory_to_xml(self, parent, mem):
        """委托给后端 core.xml_service（逻辑已搬迁，见 core/ 对应模块）"""
        return self.backend.xml_add_memory(parent, mem)

    def export_all_config(self):
        """导出所有设备配置"""
        if not self.devices:
            messagebox.showwarning("警告", "没有设备可导出")
            return

        filepath = filedialog.asksaveasfilename(
            defaultextension=".xml",
            filetypes=[("XML文件", "*.xml"), ("所有文件", "*.*")],
            initialfile=f"all_devices_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.xml"
        )

        if not filepath:
            return

        try:
            # 创建XML根节点
            root = ET.Element('CMDBDeviceCollection')
            ET.SubElement(root, 'version').text = '1.0'
            ET.SubElement(root, 'exportTime').text = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            ET.SubElement(root, 'deviceCount').text = str(len(self.devices))

            # 设备列表节点
            devices_node = ET.SubElement(root, 'Devices')

            # 导出每个设备
            for device_id, device in list(self.devices.items()):
                device_node = ET.SubElement(devices_node, 'Device')
                ET.SubElement(device_node, 'device_id').text = device.device_id
                ET.SubElement(device_node, 'device_type').text = device.device_type
                ET.SubElement(device_node, 'name').text = device.name
                ET.SubElement(device_node, 'addr').text = device.addr
                ET.SubElement(device_node, 'port').text = str(device.port)

                # DHCP设备特有属性
                if device.device_type == DeviceType.DHCP:
                    ET.SubElement(device_node, 'mac').text = device.mac or ''
                    ET.SubElement(device_node, 'interface').text = device.interface or ''
                    ET.SubElement(device_node, 'device_name').text = device.device_name or ''
                    ET.SubElement(device_node, 'lease_time').text = str(device.lease_time)
                    ET.SubElement(device_node, 'renew_mode').text = getattr(device, 'renew_mode', 'protocol')

                    # 导出XML配置（如果有）
                    if hasattr(device, 'xml_config') and device.xml_config:
                        xml_config_node = ET.SubElement(device_node, 'xml_config')
                        # 将字典转换为XML节点
                        self._dict_to_xml(device.xml_config, xml_config_node)

                # 内存配置
                memory_node = ET.SubElement(device_node, 'memory_config')
                for mem_type, config in device.memory_config.items():
                    mem_node = ET.SubElement(memory_node, mem_type)
                    ET.SubElement(mem_node, 'count').text = str(config['count'])
                    ET.SubElement(mem_node, 'mode').text = config['mode']
                    ET.SubElement(mem_node, 'value').text = str(config['value'])

            # 写入文件
            tree = ET.ElementTree(root)
            ET.indent(tree, space='\t')
            tree.write(filepath, encoding='utf-8', xml_declaration=True)

            self.log(f"批量导出成功: {filepath}, {len(self.devices)}个设备")
            messagebox.showinfo("成功", f"成功导出{len(self.devices)}个设备配置到:\n{filepath}")

        except Exception as e:
            self.log(f"批量导出失败: {e}")
            import traceback
            self.log(traceback.format_exc())
            messagebox.showerror("错误", f"批量导出失败: {e}")

    def _dict_to_xml(self, data, parent):
        """委托给后端 core.xml_service（逻辑已搬迁，见 core/ 对应模块）"""
        return self.backend.xml_dict_to_dom(data, parent)

    def import_config(self):
        """导入设备配置"""
        # 检查是否已确认绑定网卡
        if not getattr(self, 'interface_confirmed', False):
            messagebox.showwarning("提示", "请先确认网卡绑定后再导入设备配置")
            return

        filepath = filedialog.askopenfilename(
            filetypes=[("XML文件", "*.xml"), ("所有文件", "*.*")]
        )

        if not filepath:
            return

        try:
            # 尝试解析XML,判断是批量导出文件还是单个设备文件
            tree = ET.parse(filepath)
            root = tree.getroot()

            # 判断是批量设备文件还是单个设备文件
            if root.tag == 'CMDBDeviceCollection':
                # 批量设备文件
                self._import_batch_devices(filepath, tree, root)
            elif root.tag == 'NIICADEVICE':
                # 单个DHCP设备文件
                self._import_single_device_config(filepath)
            else:
                messagebox.showerror("错误", "不支持的XML文件格式")

        except ET.ParseError as e:
            self.log(f"XML解析失败: {e}")
            messagebox.showerror("错误", f"XML文件格式错误: {e}")
        except Exception as e:
            self.log(f"导入配置失败: {e}")
            import traceback
            self.log(traceback.format_exc())
            messagebox.showerror("错误", f"导入配置失败: {e}")

    def _import_batch_devices(self, filepath, tree, root):
        """从批量导出文件导入设备"""
        try:
            # 检查是否是批量设备集合文件
            devices_node = root.find('Devices')
            if devices_node is None:
                messagebox.showerror("错误", "无效的批量设备文件")
                return

            # 获取设备数量
            device_count = int(root.find('deviceCount').text)
            self.log(f"准备导入 {device_count} 个设备")

            # 询问导入方式
            import_mode = messagebox.askyesnocancel(
                "导入设备",
                f"检测到批量设备文件，包含{device_count}个设备\n\n"
                "导入方式:\n\n"
                "是: 追加导入（不删除现有设备）\n"
                "否: 覆盖导入（删除现有设备后导入）\n"
                "取消: 取消操作"
            )

            if import_mode is None:  # 取消
                return

            # 如果选择覆盖导入，先清空现有设备
            if not import_mode:
                if not self._confirm_action(f"确定要删除所有现有设备并导入新设备吗？\n现有设备: {len(self.devices)}个"):
                    return

                # 停止并删除所有现有设备
                # clear_devices 会逐台走完整删除流程（含把后端加的静态 IP 从网卡移除），GUI 无需单独处理
                for device_id, device in list(self.devices.items()):
                    try:
                        if self.backend.is_device_running(device_id):
                            self.backend.stop_device(device_id)
                    except Exception as e:
                        self.log(f"停止设备失败: {device_id}, 错误: {e}")
                self.backend.clear_devices()
                # 清空残留的设备界面句柄
                self._memory_trees.clear()
                self._register_trees.clear()
                self.selected_device_id = None

            # 导入设备
            success_count = 0
            error_count = 0
            error_messages = []

            for device_node in devices_node.findall('Device'):
                try:
                    device_id = device_node.find('device_id').text
                    device_type = device_node.find('device_type').text
                    name = device_node.find('name').text
                    addr = device_node.find('addr').text
                    port = int(device_node.find('port').text)
                    if not (1 <= port <= 65535):
                        raise ValueError(f"端口号{port}超出范围(1-65535)")

                    # 检查设备是否已存在
                    if device_id in self.devices:
                        self.log(f"设备已存在，跳过: {device_id}")
                        error_count += 1
                        continue

                    # 组装配置字典，设备对象与内存初始化都交给后端
                    fields = {'device_id': device_id, 'device_type': device_type,
                              'name': name, 'addr': addr, 'port': port}
                    if device_type == DeviceType.DHCP:
                        # DHCP设备
                        fields['mac'] = device_node.find('mac').text if device_node.find('mac') is not None else None
                        fields['interface'] = device_node.find('interface').text if device_node.find('interface') is not None else None
                        fields['device_name'] = device_node.find('device_name').text if device_node.find('device_name') is not None else None
                        fields['lease_time'] = int(device_node.find('lease_time').text) if device_node.find('lease_time') is not None else 86400
                        fields['renew_mode'] = device_node.find('renew_mode').text if device_node.find('renew_mode') is not None else 'protocol'

                        # 导入XML配置
                        xml_config_node = device_node.find('xml_config')
                        if xml_config_node is not None:
                            fields['xml_config'] = self.backend.xml_to_dict(xml_config_node)

                    # 导入内存配置（作为覆盖项交给后端）
                    memory_node = device_node.find('memory_config')
                    if memory_node is not None:
                        overrides = {}
                        for mem_type in [MemoryType.COILS, MemoryType.DISINPUT,
                                         MemoryType.HOLDREG, MemoryType.INPUTREG]:
                            mem_node = memory_node.find(mem_type)
                            if mem_node is not None:
                                overrides[mem_type] = {
                                    'count': int(mem_node.find('count').text),
                                    'mode': mem_node.find('mode').text,
                                    'value': int(mem_node.find('value').text),
                                }
                        fields['memory_overrides'] = overrides

                    self.backend.create_device_from_config(fields)
                    success_count += 1
                    self.log(f"导入设备成功: {device_id}")

                except Exception as e:
                    error_count += 1
                    error_msg = f"设备 {device_node.find('device_id').text if device_node.find('device_id') is not None else 'Unknown'} 导入失败: {str(e)}"
                    error_messages.append(error_msg)
                    self.log(error_msg)

            # 刷新显示
            self.refresh_device_list()

            # 显示导入结果
            result_message = f"批量导入完成:\n成功: {success_count}个\n失败: {error_count}个"
            if error_messages:
                result_message += "\n\n错误信息:\n" + "\n".join(error_messages[:5])  # 只显示前5个错误
                if len(error_messages) > 5:
                    result_message += f"\n... 还有{len(error_messages) - 5}个错误"

            self.log(f"批量导入完成: 成功{success_count}, 失败{error_count}")
            messagebox.showinfo("导入完成", result_message)

        except Exception as e:
            self.log(f"批量导入失败: {e}")
            raise

    def _import_single_device_config(self, filepath):
        """导入单个设备配置"""
        # 询问导入方式
        import_mode = messagebox.askyesnocancel(
            "导入配置",
            "导入方式:\n\n是: 从XML创建新设备\n否: 导入到选中设备\n取消: 取消操作"
        )

        if import_mode is None:  # 取消
            return

        if import_mode:  # 创建新设备（仅支持DHCP设备）
            try:
                config = self.backend.import_device_config_from_xml(filepath)
                if not config:
                    messagebox.showerror("错误", "配置解析失败")
                    return

                # 创建导入对话框
                dialog = tk.Toplevel(self.root)
                dialog.title("从XML创建设备")
                dialog.geometry("500x400")
                dialog.transient(self.root)
                dialog.grab_set()

                ttk.Label(dialog, text="设备名称:").grid(row=0, column=0, sticky=tk.W, padx=10, pady=5)
                device_name_entry = ttk.Entry(dialog, width=30)
                device_name_entry.grid(row=0, column=1, sticky=tk.W, padx=10, pady=5)

                # 从XML中获取设备名称作为默认值
                device_info = config.get('device_info', {})
                default_name = device_info.get('device_name', 'NewDevice')
                # 转换为ASCII
                ascii_name = to_ascii_device_name(default_name)
                device_name_entry.insert(0, ascii_name)

                ttk.Label(dialog, text="网卡接口:").grid(row=1, column=0, sticky=tk.W, padx=10, pady=5)
                interface_var = tk.StringVar()
                interface_combo = ttk.Combobox(dialog, textvariable=interface_var, state="readonly", width=27)
                interface_combo.grid(row=1, column=1, sticky=tk.W, padx=10, pady=5)

                # 加载网卡列表
                try:
                    interfaces = self.backend.list_interfaces()
                    if interfaces:
                        interface_combo['values'] = interfaces
                        interface_combo.current(0)
                except Exception as e:
                    self.log(f"加载网卡列表失败: {e}")

                ttk.Label(dialog, text="端口:").grid(row=2, column=0, sticky=tk.W, padx=10, pady=5)
                port_entry = ttk.Entry(dialog, width=30)
                port_entry.insert(0, "502")
                port_entry.grid(row=2, column=1, sticky=tk.W, padx=10, pady=5)

                ttk.Label(dialog, text="租约时间(秒):").grid(row=3, column=0, sticky=tk.W, padx=10, pady=5)
                lease_time_entry = ttk.Entry(dialog, width=30)
                lease_time_entry.insert(0, "86400")
                lease_time_entry.grid(row=3, column=1, sticky=tk.W, padx=10, pady=5)

                ttk.Label(dialog, text="续约模式:").grid(row=4, column=0, sticky=tk.W, padx=10, pady=5)
                renew_mode_combo = ttk.Combobox(dialog, width=27, state="readonly",
                                                 values=["协议模式(RFC 2131)", "配置模式(GUI时间)"])
                renew_mode_combo.current(0)
                renew_mode_combo.grid(row=4, column=1, sticky=tk.W, padx=10, pady=5)

                def create_device():
                    try:
                        name = device_name_entry.get().strip()
                        interface = interface_var.get().strip()
                        port = int(port_entry.get())
                        if not (1 <= port <= 65535):
                            messagebox.showerror("错误", "端口号必须在1-65535之间")
                            return
                        lease_time = int(lease_time_entry.get())
                        renew_mode = 'protocol' if renew_mode_combo.current() == 0 else 'config'

                        if not name or not interface:
                            messagebox.showerror("错误", "设备名称和网卡接口不能为空")
                            return

                        # 生成MAC地址
                        mac = self.backend.generate_mac()

                        device_id = f"{interface}:{mac}:{port}"

                        if device_id in self.devices:
                            messagebox.showerror("错误", "设备已存在")
                            return

                        # 设备对象由后端按接口创建（含 XML 内存计算与初始化）
                        self.backend.create_dhcp_device(
                            name=name, interface=interface, port=port, mac=mac,
                            lease_time=lease_time, renew_mode=renew_mode, xml_config=config)
                        self.refresh_device_list()

                        # self.log(f"从XML创建设备成功: {device_id}")
                        messagebox.showinfo("成功", "设备创建成功")
                        dialog.destroy()

                    except ValueError as e:
                        messagebox.showerror("错误", f"参数错误: {e}")
                    except Exception as e:
                        self.log(f"创建设备失败: {e}")
                        messagebox.showerror("错误", f"创建设备失败: {e}")

                ttk.Button(dialog, text="创建", command=create_device).grid(row=5, column=0, columnspan=2, pady=20)
                ttk.Button(dialog, text="取消", command=dialog.destroy).grid(row=6, column=0, columnspan=2, pady=5)

            except Exception as e:
                self.log(f"从XML创建设备失败: {e}")
                messagebox.showerror("错误", f"从XML创建设备失败: {e}")

        else:  # 导入到选中设备
            if not self.selected_device_id:
                messagebox.showwarning("警告", "请先选择要导入配置的设备")
                return

            device = self.devices.get(self.selected_device_id)
            if not device:
                messagebox.showerror("错误", "设备不存在")
                return

            if device.device_type == DeviceType.DHCP and self.backend.is_device_running(device.device_id):
                config = self.backend.import_device_config_from_xml(filepath)
                if config:
                    if self.backend.apply_xml_config(device.device_id, config):
                        self.log(f"配置导入成功: {filepath}")
                        messagebox.showinfo("成功", "配置导入成功")
                    else:
                        messagebox.showerror("错误", "配置应用失败")
                else:
                    messagebox.showerror("错误", "配置解析失败")
            else:
                messagebox.showwarning("警告", "当前仅支持DHCP设备导入XML配置")
