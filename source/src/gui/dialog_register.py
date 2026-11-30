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

class RegisterDialogMixin:

    def _batch_set_registers(self, device, mem_type, config):
        """批量设置所有寄存器的配置"""
        dialog = tk.Toplevel(self.root)
        dialog.title("批量设置全部寄存器")
        dialog.geometry("400x350")
        dialog.transient(self.root)
        dialog.grab_set()

        ttk.Label(dialog, text="变化模式:").pack(padx=10, pady=5)
        # 将模式转换为中文显示
        mode_display = self._get_mode_display(config['mode'])
        mode_var = tk.StringVar(value=mode_display)

        # 根据内存类型设置可用的模式选项
        if mem_type in [MemoryType.COILS, MemoryType.DISINPUT]:
            mode_values = ['固定值', '翻转值']
        else:  # HOLDREG, INPUTREG
            mode_values = ['固定值', '递增', '递减']
        mode_combobox = ttk.Combobox(dialog, textvariable=mode_var, values=mode_values, state="readonly", width=18)
        mode_combobox.pack(padx=10, pady=5)

        # 初始值
        value_frame = ttk.Frame(dialog)
        value_frame.pack(fill=tk.X, pady=5)
        ttk.Label(value_frame, text="初始值:").pack(side=tk.LEFT, padx=10)
        value_entry = ttk.Entry(value_frame, width=20)
        value_entry.insert(0, str(config.get('value', 0)))
        value_entry.pack(side=tk.LEFT)

        # 变化间隔和步进（递增/递减模式）
        step_frame = ttk.Frame(dialog)
        step_frame.pack(fill=tk.X, pady=5)
        ttk.Label(step_frame, text="变化间隔:").pack(side=tk.LEFT, padx=10)
        step_entry = ttk.Entry(step_frame, width=15)
        step_entry.insert(0, str(config.get('step', 100)))
        step_entry.pack(side=tk.LEFT)
        ttk.Label(step_frame, text="ms").pack(side=tk.LEFT, padx=2)

        increment_frame = ttk.Frame(dialog)
        increment_frame.pack(fill=tk.X, pady=5)
        ttk.Label(increment_frame, text="变化步进:").pack(side=tk.LEFT, padx=10)
        increment_entry = ttk.Entry(increment_frame, width=15)
        increment_entry.insert(0, str(config.get('increment', 1)))
        increment_entry.pack(side=tk.LEFT)

        # 翻转时间（仅翻转值模式）
        flip_time_frame = ttk.Frame(dialog)
        flip_time_frame.pack(fill=tk.X, pady=5)
        ttk.Label(flip_time_frame, text="翻转时间:").pack(side=tk.LEFT, padx=10)
        flip_time_entry = ttk.Entry(flip_time_frame, width=15)
        flip_time_entry.insert(0, str(config.get('flip_time', 1000)))
        flip_time_entry.pack(side=tk.LEFT)
        ttk.Label(flip_time_frame, text="ms").pack(side=tk.LEFT, padx=2)

        # 范围设置（递增/递减模式）
        range_frame = ttk.Frame(dialog)
        range_frame.pack(fill=tk.X, pady=5)
        ttk.Label(range_frame, text="最小值:").pack(side=tk.LEFT, padx=10)
        min_entry = ttk.Entry(range_frame, width=10)
        min_entry.insert(0, str(config.get('min', 0)))
        min_entry.pack(side=tk.LEFT)
        ttk.Label(range_frame, text="最大值:").pack(side=tk.LEFT, padx=5)
        max_entry = ttk.Entry(range_frame, width=10)
        max_entry.insert(0, str(config.get('max', 65535)))
        max_entry.pack(side=tk.LEFT)

        def on_mode_change(event):
            mode = mode_var.get()
            if mode == "固定值":
                value_entry.config(state="normal")
                flip_time_entry.config(state="disabled")
                step_entry.config(state="disabled")
                increment_entry.config(state="disabled")
                min_entry.config(state="disabled")
                max_entry.config(state="disabled")
            elif mode == "翻转值":
                value_entry.config(state="disabled")
                flip_time_entry.config(state="normal")
                step_entry.config(state="disabled")
                increment_entry.config(state="disabled")
                min_entry.config(state="disabled")
                max_entry.config(state="disabled")
            elif mode in ["递增", "递减"]:
                value_entry.config(state="disabled")
                flip_time_entry.config(state="disabled")
                step_entry.config(state="normal")
                increment_entry.config(state="normal")
                min_entry.config(state="normal")
                max_entry.config(state="normal")

        mode_combobox.bind("<<ComboboxSelected>>", on_mode_change)
        on_mode_change(None)

        def apply():
            try:
                new_mode_display = mode_var.get()
                new_mode = self._get_mode_value(new_mode_display)
                new_value = int(value_entry.get())

                # 更新配置
                config['mode'] = new_mode
                config['value'] = new_value

                if new_mode == 'flip':
                    config['flip_time'] = int(flip_time_entry.get())
                elif new_mode in ['increment', 'decrement']:
                    config['step'] = int(step_entry.get())
                    config['increment'] = int(increment_entry.get())
                    config['min'] = int(min_entry.get())
                    config['max'] = int(max_entry.get())

                # 警告：批量设置会清除单独设置
                if (hasattr(device, 'register_configs') and
                    mem_type in device.register_configs and
                    device.register_configs[mem_type]):
                    if not messagebox.askyesno("警告",
                        "批量设置将清除该内存类型的所有单独设置寄存器配置，是否继续？"):
                        return

                # 刷新显示
                if mem_type in self._memory_trees.get(device.device_id, {}):
                    tree = self._memory_trees[device.device_id][mem_type]
                    self._fill_memory_data(tree, device, mem_type, config['count'])

                # 应用到设备（批量设置）
                self._apply_register_config(device, mem_type, config, is_batch=True)

                dialog.destroy()
                messagebox.showinfo("成功", "批量设置已应用")
            except ValueError:
                messagebox.showerror("错误", "请输入有效的数值")

        ttk.Button(dialog, text="应用", command=apply).pack(pady=10)
        ttk.Button(dialog, text="取消", command=dialog.destroy).pack(pady=5)

    def _set_selected_registers(self, device, mem_type, config, tree):
        """设置选中的寄存器配置"""
        selected_items = tree.selection()
        if not selected_items:
            messagebox.showwarning("警告", "请先选择要设置的寄存器")
            return

        # 获取选中寄存器的地址
        selected_addrs = []
        for item in selected_items:
            values = tree.item(item, 'values')
            if values and values[0]:  # values[0]是地址
                selected_addrs.append(int(values[0]))

        if not selected_addrs:
            messagebox.showwarning("警告", "未选中有效的寄存器")
            return

        dialog = tk.Toplevel(self.root)
        dialog.title(f"设置选中寄存器 ({len(selected_addrs)}个)")
        dialog.geometry("420x400")
        dialog.transient(self.root)
        dialog.grab_set()

        ttk.Label(dialog, text=f"已选中 {len(selected_addrs)} 个寄存器").pack(padx=10, pady=5)

        # 模式选择（与创建设备界面一致）
        ttk.Label(dialog, text="设置模式:").pack(padx=10, pady=5)
        mode_var = tk.StringVar(value="固定值")

        # 根据内存类型设置可用的模式选项（与创建静态IP设备界面一致）
        is_bool = mem_type in [MemoryType.COILS, MemoryType.DISINPUT]
        if is_bool:
            mode_values = ['固定值', '翻转值', '不处理']
        else:
            mode_values = ['固定值', '递增', '递减', '不处理']

        mode_combobox = ttk.Combobox(dialog, textvariable=mode_var, values=mode_values, state="readonly", width=18)
        mode_combobox.pack(padx=10, pady=5)

        # 固定值输入框
        value_frame = ttk.Frame(dialog)
        ttk.Label(value_frame, text="初始值:").pack(side=tk.LEFT, padx=10)
        default_value = 1 if is_bool else 136
        value_entry = ttk.Entry(value_frame, width=20)
        value_entry.insert(0, str(config.get('value', default_value)))
        value_entry.pack(side=tk.LEFT)
        if is_bool:
            ttk.Label(value_frame, text="(0或1)", foreground="gray").pack(side=tk.LEFT, padx=2)

        # 翻转时间（仅布尔量的翻转值模式）
        flip_time_frame = ttk.Frame(dialog)
        ttk.Label(flip_time_frame, text="翻转时间(ms):").pack(side=tk.LEFT, padx=10)
        flip_time_entry = ttk.Entry(flip_time_frame, width=15)
        flip_time_entry.insert(0, str(config.get('flip_time', 1000)))
        flip_time_entry.pack(side=tk.LEFT)
        ttk.Label(flip_time_frame, text="(仅翻转值模式)", foreground="gray").pack(side=tk.LEFT, padx=2)

        # 变化间隔和步进（仅数值型的递增/递减模式）
        step_frame = ttk.Frame(dialog)
        ttk.Label(step_frame, text="变化间隔(ms):").pack(side=tk.LEFT, padx=10)
        step_entry = ttk.Entry(step_frame, width=12)
        step_entry.insert(0, str(config.get('step', 100)))
        step_entry.pack(side=tk.LEFT)
        ttk.Label(step_frame, text="变化步进:").pack(side=tk.LEFT, padx=3)
        increment_entry = ttk.Entry(step_frame, width=8)
        increment_entry.insert(0, str(config.get('increment', 1)))
        increment_entry.pack(side=tk.LEFT)

        # 范围设置（仅数值型的递增/递减模式）
        range_frame = ttk.Frame(dialog)
        ttk.Label(range_frame, text="最小值:").pack(side=tk.LEFT, padx=10)
        min_entry = ttk.Entry(range_frame, width=10)
        min_entry.insert(0, str(config.get('min', 0)))
        min_entry.pack(side=tk.LEFT)
        ttk.Label(range_frame, text="最大值:").pack(side=tk.LEFT, padx=3)
        max_entry = ttk.Entry(range_frame, width=10)
        max_entry.insert(0, str(config.get('max', 65535)))
        max_entry.pack(side=tk.LEFT)

        def on_mode_change(event=None):
            mode = mode_var.get()
            if mode == "固定值":
                value_frame.pack(fill=tk.X, pady=5)
                flip_time_frame.pack_forget()
                step_frame.pack_forget()
                range_frame.pack_forget()
            elif mode == "翻转值":
                value_frame.pack_forget()
                flip_time_frame.pack(fill=tk.X, pady=5)
                step_frame.pack_forget()
                range_frame.pack_forget()
            elif mode in ["递增", "递减"]:
                value_frame.pack_forget()
                flip_time_frame.pack_forget()
                step_frame.pack(fill=tk.X, pady=5)
                range_frame.pack(fill=tk.X, pady=5)
            else:  # 不处理
                value_frame.pack_forget()
                flip_time_frame.pack_forget()
                step_frame.pack_forget()
                range_frame.pack_forget()

        mode_combobox.bind("<<ComboboxSelected>>", on_mode_change)
        on_mode_change(None)

        def apply():
            try:
                mode_display = mode_var.get()

                # 为选中的寄存器创建单独配置（组装成字典后整体交回后端）
                pending_configs = {}

                for addr in selected_addrs:
                    if mode_display == "固定值":
                        new_value = int(value_entry.get())

                        # 验证布尔量寄存器的值
                        if is_bool and new_value not in [0, 1]:
                            messagebox.showerror("错误", "布尔量寄存器的值只能是0或1")
                            return

                        pending_configs[addr] = {
                            'mode': 'fixed',
                            'value': new_value
                        }
                    elif mode_display == "翻转值":
                        pending_configs[addr] = {
                            'mode': 'flip',
                            'flip_time': int(flip_time_entry.get())
                        }
                    elif mode_display in ["递增", "递减"]:
                        pending_configs[addr] = {
                            'mode': 'increment' if mode_display == "递增" else 'decrement',
                            'step': int(step_entry.get()),
                            'increment': int(increment_entry.get()),
                            'min': int(min_entry.get()),
                            'max': int(max_entry.get())
                        }
                    else:  # 不处理
                        pending_configs[addr] = {
                            'mode': 'no_change'
                        }

                self.backend.set_register_configs(device.device_id, mem_type, pending_configs)

                # 刷新显示
                self._fill_memory_data(tree, device, mem_type, config['count'])

                # 应用到设备（单独设置）
                self._apply_register_config(device, mem_type, config, is_batch=False)

                mode_text_map = {"固定值": "固定值模式", "翻转值": "翻转值模式", "递增": "递增模式", "递减": "递减模式", "不处理": "不处理模式"}
                dialog.destroy()
                messagebox.showinfo("成功", f"已设置 {len(selected_addrs)} 个寄存器为{mode_text_map.get(mode_display, mode_display)}")
            except ValueError:
                messagebox.showerror("错误", "请输入有效的数值")

        ttk.Button(dialog, text="应用", command=apply).pack(pady=10)
        ttk.Button(dialog, text="取消", command=dialog.destroy).pack(pady=5)

    def _add_registers_dialog(self, device, mem_type, config, tree, count_var):
        """新增寄存器对话框"""
        # 检查是否为XML设备，需要二次确认
        has_xml_config = self.backend.has_xml_config(device.device_id)
        if has_xml_config:
            if not messagebox.askyesno("警告", 
                "此设备是由XML文件生成的设备！\n\n"
                "手动新增寄存器将修改XML定义的配置，可能导致与原XML文件不一致。\n\n"
                "确定要继续新增寄存器吗？"):
                return

        dialog = tk.Toplevel(self.root)
        dialog.title("新增寄存器")
        dialog.geometry("400x250")
        dialog.transient(self.root)
        dialog.grab_set()

        ttk.Label(dialog, text="新增寄存器", font=('', 10, 'bold')).pack(padx=10, pady=10)

        # 起始地址输入
        addr_frame = ttk.Frame(dialog)
        addr_frame.pack(fill=tk.X, padx=10, pady=5)
        ttk.Label(addr_frame, text="起始地址:").pack(side=tk.LEFT)
        
        # 根据内存类型设置默认地址
        if mem_type == MemoryType.COILS:
            default_addr = 1
            addr_range = "00001-09999"
        elif mem_type == MemoryType.DISINPUT:
            default_addr = 10001
            addr_range = "10001-19999"
        elif mem_type == MemoryType.INPUTREG:
            default_addr = 30001
            addr_range = "30001-39999"
        else:
            default_addr = 40001
            addr_range = "40001-49999"
        
        addr_entry = ttk.Entry(addr_frame, width=15)
        addr_entry.insert(0, str(default_addr))
        addr_entry.pack(side=tk.LEFT, padx=5)
        ttk.Label(addr_frame, text=f"({addr_range})").pack(side=tk.LEFT)

        # 数量输入
        num_frame = ttk.Frame(dialog)
        num_frame.pack(fill=tk.X, padx=10, pady=5)
        ttk.Label(num_frame, text="新增数量:").pack(side=tk.LEFT)
        num_entry = ttk.Entry(num_frame, width=15)
        num_entry.insert(0, "1")
        num_entry.pack(side=tk.LEFT, padx=5)

        # 当前数量显示
        current_count = config['count']
        ttk.Label(dialog, text=f"当前寄存器数量: {current_count}", foreground="gray").pack(pady=5)

        def add_registers():
            try:
                start_addr = int(addr_entry.get())
                num = int(num_entry.get())

                # 验证地址范围
                if mem_type == MemoryType.COILS and not (1 <= start_addr <= 9999):
                    messagebox.showerror("错误", "线圈地址必须在00001-09999范围内")
                    return
                elif mem_type == MemoryType.DISINPUT and not (10001 <= start_addr <= 19999):
                    messagebox.showerror("错误", "离散输入地址必须在10001-19999范围内")
                    return
                elif mem_type == MemoryType.INPUTREG and not (30001 <= start_addr <= 39999):
                    messagebox.showerror("错误", "输入寄存器地址必须在30001-39999范围内")
                    return
                elif mem_type == MemoryType.HOLDREG and not (40001 <= start_addr <= 49999):
                    messagebox.showerror("错误", "保持寄存器地址必须在40001-49999范围内")
                    return

                if num <= 0:
                    messagebox.showerror("错误", "新增数量必须大于0")
                    return

                if num > 2048:
                    messagebox.showerror("错误", "单次新增数量不能超过2048")
                    return

                # 检查是否超过最大限制
                new_count = current_count + num
                if new_count > 2048:
                    messagebox.showerror("错误", f"新增后总数{new_count}超过最大限制2048")
                    return

                # 检查地址是否重复（对于非连续地址）
                existing_addrs = set(self.backend.get_address_maps(
                    device.device_id, mem_type)['addresses'])

                new_addrs = set(range(start_addr, start_addr + num))
                duplicate_addrs = existing_addrs & new_addrs
                
                if duplicate_addrs:
                    messagebox.showerror("错误", f"以下地址已存在，请修改起始地址:\n{sorted(duplicate_addrs)[:10]}{'...' if len(duplicate_addrs) > 10 else ''}")
                    return

                # 确认操作
                if not messagebox.askyesno("确认", f"确定要新增 {num} 个寄存器吗？\n起始地址: {start_addr}\n新增后总数: {new_count}"):
                    return

                # 扩内存 + 改数量 + 补地址映射 + 已启动则同步，全部在后端一处完成
                result = self.backend.add_memory_registers(device.device_id, mem_type,
                                                           start_addr, num)
                new_count = result['count']

                # 如果是XML设备，把新增寄存器补进设备模型（界面刷新后能看到）
                if has_xml_config:
                    self.backend.add_xml_registers(device.device_id, mem_type, start_addr, num)

                # 更新显示
                count_var.set(str(new_count))
                self._fill_memory_data(tree, device, mem_type, new_count)

                dialog.destroy()
                self.log(f"新增寄存器成功: {device.name} {mem_type} 新增{num}个, 起始地址={start_addr}")
                messagebox.showinfo("成功", f"已新增 {num} 个寄存器")

            except ValueError as e:
                messagebox.showerror("错误", f"请输入有效的数值\n{e}")

        ttk.Button(dialog, text="确定", command=add_registers).pack(pady=10)
        ttk.Button(dialog, text="取消", command=dialog.destroy).pack(pady=5)

    def _delete_selected_registers(self, device, mem_type, config, tree, count_var):
        """删除选中的寄存器"""
        # 检查是否为XML设备，需要二次确认
        has_xml_config = self.backend.has_xml_config(device.device_id)
        if has_xml_config:
            if not messagebox.askyesno("警告", 
                "此设备是由XML文件生成的设备！\n\n"
                "手动删除寄存器将修改XML定义的配置，可能导致与原XML文件不一致。\n\n"
                "确定要继续删除寄存器吗？"):
                return

        selected_items = tree.selection()
        if not selected_items:
            messagebox.showwarning("警告", "请先选择要删除的寄存器")
            return

        # 获取选中寄存器的地址
        selected_addrs = []
        for item in selected_items:
            values = tree.item(item, 'values')
            if values and values[0]:
                try:
                    selected_addrs.append(int(values[0]))
                except ValueError:
                    continue

        if not selected_addrs:
            messagebox.showwarning("警告", "未选中有效的寄存器")
            return

        # 确认删除
        if not messagebox.askyesno("确认删除", f"确定要删除选中的 {len(selected_addrs)} 个寄存器吗？\n此操作不可撤销！"):
            return

        current_count = config['count']
        new_count = current_count - len(selected_addrs)

        if new_count < 0:
            new_count = 0

        # 压缩内存 + 改数量 + 重建地址映射 + 清掉这些点的单独配置与 XML 条目
        # （已启动时后端会一并同步到从站实例）——全部在后端一处完成
        result = self.backend.delete_memory_registers(device.device_id, mem_type, selected_addrs)
        new_count = result['count']

        # 更新显示
        count_var.set(str(new_count))
        self._fill_memory_data(tree, device, mem_type, new_count)

        self.log(f"删除寄存器成功: {device.name} {mem_type} 删除{len(selected_addrs)}个")
        messagebox.showinfo("成功", f"已删除 {len(selected_addrs)} 个寄存器")
