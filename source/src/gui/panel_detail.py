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

class DetailPanelMixin:

    def _create_right_panel(self, parent):
        """右侧面板（S3：日志固定右下，详情/内存配置/寄存器在右上页签）"""
        # 右侧用垂直 PanedWindow 分割：上半=页签(详情/内存/寄存器)，下半=日志
        vpaned = ttk.PanedWindow(parent, orient=tk.VERTICAL)
        vpaned.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # 上半：页签（详情/内存配置/寄存器）
        self.right_nb = ttk.Notebook(vpaned)
        vpaned.add(self.right_nb, weight=1)

        # 页签1：详情
        detail_tab = ttk.Frame(self.right_nb)
        self.right_nb.add(detail_tab, text="详情")
        info_frame = ttk.Frame(detail_tab, padding=5)
        info_frame.pack(fill=tk.BOTH, expand=True)
        self.info_text = scrolledtext.ScrolledText(info_frame, wrap=tk.WORD, state='disabled')
        self.info_text.pack(fill=tk.BOTH, expand=True)

        # 页签2：内存配置（内容随选中设备重建，见 show_memory_config/_rebuild_memory_tab）
        self.mem_tab = ttk.Frame(self.right_nb)
        self.right_nb.add(self.mem_tab, text="内存配置")

        # 页签3：寄存器（实时值，见 show_register_values/_rebuild_register_tab）
        self.reg_tab = ttk.Frame(self.right_nb)
        self.right_nb.add(self.reg_tab, text="寄存器")

        # 页签4：统计（延时响应统计快照，不再刷日志）
        self.stats_tab = ttk.Frame(self.right_nb)
        self.right_nb.add(self.stats_tab, text="统计")
        self.stats_text = scrolledtext.ScrolledText(self.stats_tab, wrap=tk.WORD, state='disabled')
        self.stats_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # 下半：日志（固定显示，级别/关键字过滤 + 暂停 + 着色）
        log_panel = ttk.Frame(vpaned)
        vpaned.add(log_panel, weight=1)

        log_control = ttk.Frame(log_panel)
        log_control.pack(fill=tk.X, pady=2, padx=2)
        ttk.Label(log_control, text="级别:").pack(side=tk.LEFT)
        self._log_level_var = tk.StringVar(value="全部")
        level_combo = ttk.Combobox(log_control, textvariable=self._log_level_var, width=10,
                                    state="readonly", values=("全部", "INFO+", "WARNING+", "仅 ERROR"))
        level_combo.pack(side=tk.LEFT, padx=4)
        level_combo.bind("<<ComboboxSelected>>", lambda e: self._rerender_log())
        ttk.Label(log_control, text="关键字:").pack(side=tk.LEFT, padx=(8, 0))
        self._log_kw_var = tk.StringVar()
        kw_entry = ttk.Entry(log_control, textvariable=self._log_kw_var, width=18)
        kw_entry.pack(side=tk.LEFT, padx=4)
        self._log_kw_var.trace_add("write", lambda *a: self._rerender_log())
        self._log_paused = False
        self._log_pause_btn = ttk.Button(log_control, text="⏸ 暂停滚动", width=10,
                                          command=self._toggle_log_pause)
        self._log_pause_btn.pack(side=tk.LEFT, padx=4)
        ttk.Button(log_control, text="清空", command=self.clear_log).pack(side=tk.LEFT, padx=2)
        ttk.Button(log_control, text="导出…", command=self.export_log).pack(side=tk.LEFT, padx=2)

        self.log_text = scrolledtext.ScrolledText(log_panel, wrap=tk.WORD)
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        self.log_text.tag_configure('w', foreground='#b58900')
        self.log_text.tag_configure('e', foreground='#dc322f')
        from collections import deque
        self._log_lines = deque(maxlen=self.LOG_TEXT_MAX_LINES)   # (level, message)

        # 日志可直接复制：右键菜单（复制选中 / 复制全部）+ Ctrl+C / Ctrl+A
        self._log_menu = tk.Menu(self.root, tearoff=0)
        self._log_menu.add_command(label="复制", command=self._copy_log_selection)
        self._log_menu.add_command(label="复制全部", command=self._copy_log_all)
        self.log_text.bind("<Button-3>", self._show_log_menu)
        self.log_text.bind("<Control-c>", lambda e: self._copy_log_selection())
        self.log_text.bind("<Control-a>", lambda e: self._log_select_all())

        # 选中设备变化时，若当前在内存/寄存器页签则跟着重建
        self.right_nb.bind("<<NotebookTabChanged>>", self._on_right_tab_changed)
        self._mem_tab_device_id = None
        self._reg_tab_device_id = None
        # 寄存器页签独立快刷（250ms），跟上外部写命令的翻转节奏
        self.root.after(250, self._register_refresh_loop)

    def _refresh_stats_tab(self):
        """刷新"统计"页签：显示各周期统计快照（内容变化才重绘）"""
        try:
            items = self.backend.stats_detail() or []
        except Exception:
            return
        key = repr(items)
        if key == getattr(self, '_last_stats_key', None):
            return
        self._last_stats_key = key
        try:
            self.stats_text.config(state='normal')
            self.stats_text.delete(1.0, tk.END)
            if not items:
                self.stats_text.insert(tk.END, "暂无统计（等待第一周期，约 30s）")
            else:
                for i, (label, line) in enumerate(items):
                    if i:
                        self.stats_text.insert(tk.END, "\n\n")
                    self.stats_text.insert(tk.END, "【%s】\n" % label)
                    self.stats_text.insert(tk.END, (line or "").replace(' ', '\n'))
            self.stats_text.config(state='disabled')
        except Exception:
            pass

    def _display_device_info(self, device: DeviceInfo):
        """显示设备信息"""
        info = f"""
设备名称: {device.name}
设备类型: {device.device_type}
设备ID: {device.device_id}
地址: {device.addr}
端口: {device.port}
状态: {device.status}
"""
        if device.mac:
            info += f"MAC地址: {device.mac}\n"
        if device.ip:
            info += f"IP地址: {device.ip}\n"
        if device.device_name:
            info += f"设备名称: {device.device_name}\n"

        # 显示已连接的客户端IP
        if hasattr(device, 'connected_clients') and device.connected_clients:
            info += f"\n已连接的客户端IP:\n"
            for client_ip in device.connected_clients:
                info += f"  {client_ip}\n"
        elif device.status == DeviceStatus.COMMUNICATING:
            info += f"\n已连接的客户端IP: 无\n"

        info += f"\n内存配置:\n"
        for mem_type, config in device.memory_config.items():
            # 将模式转换为中文显示
            mode_display = self._get_mode_display(config['mode'])
            config_str = f"  {mem_type}: 数量={config['count']}, 模式={mode_display}"

            # 根据模式添加不同的配置信息
            if config['mode'] == 'fixed':
                config_str += f", 初始值={config['value']}"
            elif config['mode'] == 'flip':
                config_str += f", 翻转时间={config.get('flip_time', 1000)}ms"
            elif config['mode'] in ['increment', 'decrement']:
                config_str += f", 范围={config.get('min', 0)}-{config.get('max', 65535)}"

            info += config_str + "\n"

        self.info_text.config(state='normal')
        self.info_text.delete(1.0, tk.END)
        self.info_text.insert(tk.END, info)
        self.info_text.config(state='disabled')

    def _on_right_tab_changed(self, event=None):
        """右侧页签切换：内存/寄存器页签被选中时按当前设备（重）建内容"""
        try:
            current = self.right_nb.index(self.right_nb.select())
        except Exception:
            return
        mem_idx = self.right_nb.index(self.mem_tab)
        reg_idx = self.right_nb.index(self.reg_tab)
        if current == mem_idx:
            self._rebuild_memory_tab()
        elif current == reg_idx:
            self._rebuild_register_tab()

    def _clear_tab(self, tab, trees_attr, did):
        """清空页签内容并摘掉对应设备的 tree 引用（避免悬挂到已销毁控件）"""
        if did:
            getattr(self, trees_attr).pop(did, None)
        for child in tab.winfo_children():
            child.destroy()

    def _rebuild_memory_tab(self):
        """内存配置页签内容（S2：替代原模态对话框；多选时显示第一台 + 可批量应用）"""
        self._clear_tab(self.mem_tab, "_memory_trees", self._mem_tab_device_id)
        ids = self._selected_ids()
        if not ids:
            ttk.Label(self.mem_tab, text="先在左侧选择设备（多选时显示第一台）",
                      foreground="#888888", padding=20).pack()
            self._mem_tab_device_id = None
            return
        did = ids[0]
        device = self.devices.get(did)
        if not device:
            return
        self._mem_tab_device_id = did

        head = ttk.Frame(self.mem_tab, padding=(8, 6))
        head.pack(fill=tk.X)
        ttk.Label(head, text=f"设备内存配置 - {device.name}",
                  font=("", 11, "bold")).pack(side=tk.LEFT)
        if len(ids) > 1:
            ttk.Label(head, text=f"（选中 {len(ids)} 台，编辑第一台；「应用到选中」会套到全部选中台）",
                      foreground="#0078d4").pack(side=tk.LEFT, padx=10)
        ttk.Button(head, text="应用到选中" if len(ids) > 1 else "应用配置",
                   command=lambda: self._apply_memory_config_to_selection(ids)).pack(side=tk.RIGHT)

        notebook = ttk.Notebook(self.mem_tab)
        notebook.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))
        for mem_type in [MemoryType.COILS, MemoryType.DISINPUT, MemoryType.HOLDREG, MemoryType.INPUTREG]:
            frame = ttk.Frame(notebook)
            notebook.add(frame, text=mem_type)
            self._create_memory_page(frame, device, mem_type)

    def _apply_memory_config_to_selection(self, ids):
        """内存配置应用：单台=原对话框语义；多选=把第一台的四类配置套到所有选中台"""
        did = ids[0]
        device = self.devices.get(did)
        if not device:
            return
        if len(ids) == 1:
            messagebox.showinfo("提示", "内存配置界面已更新，配置已生效")
            return
        # 多选批量：取第一台的配置模板套给其余选中台（与批量内存配置对话框同语义）
        ok_cnt, fail_cnt = 0, 0
        for other in ids[1:]:
            try:
                for mem_type in [MemoryType.COILS, MemoryType.DISINPUT,
                                 MemoryType.HOLDREG, MemoryType.INPUTREG]:
                    cfg = self.backend.get_memory_config(did, mem_type)
                    self.backend.update_memory_config(other, mem_type, dict(cfg), apply=True)
                ok_cnt += 1
            except Exception as e:
                fail_cnt += 1
                self.log(f"内存配置套用失败: {other}, 错误: {e}")
        self.log(f"内存配置批量应用完成: 成功 {ok_cnt} / 失败 {fail_cnt}")
        messagebox.showinfo("批量应用", f"已把 {device.name} 的配置套用到 {ok_cnt} 台"
                            + (f"（{fail_cnt} 台失败，见日志）" if fail_cnt else ""))

    def show_memory_config(self):
        """显示内存配置（S2：改为右侧页签，不再弹模态对话框）"""
        if not self.selected_device_id:
            messagebox.showwarning("警告", "请先选择设备")
            return
        device = self.devices.get(self.selected_device_id)
        if not device:
            messagebox.showerror("错误", "设备不存在")
            return
        self.right_nb.select(self.mem_tab)
        self._rebuild_memory_tab()

    def _create_memory_page(self, parent, device, mem_type):
        """创建内存配置页面（Treeview显示，支持单独和批量配置）"""
        # 前端本地副本：界面改动经 LiveConfig 自动交回后端，两端不共享同一个 dict
        config = LiveConfig(self.backend, device.device_id, mem_type,
                            self.backend.get_memory_config(device.device_id, mem_type))

        # 上半部分：Treeview显示寄存器
        data_frame = ttk.Frame(parent)
        data_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # 使用Treeview显示寄存器配置
        columns = ['address', 'mode', 'step', 'increment', 'remark']
        tree = ttk.Treeview(data_frame, columns=columns, show='headings')

        tree.heading('address', text='地址')
        tree.heading('mode', text='变化模式')
        tree.heading('step', text='变化间隔')
        tree.heading('increment', text='变化步进')
        tree.heading('remark', text='备注')

        tree.column('address', width=100)
        tree.column('mode', width=100)
        tree.column('step', width=100)
        tree.column('increment', width=100)
        tree.column('remark', width=200)

        # 滚动条
        scrollbar_v = ttk.Scrollbar(data_frame, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=scrollbar_v.set)

        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar_v.pack(side=tk.RIGHT, fill=tk.Y)

        # 填充数据
        self._fill_memory_data(tree, device, mem_type, config['count'])

        # 保存tree引用（前端自己的界面句柄）
        self._memory_trees.setdefault(device.device_id, {})[mem_type] = tree

        # 下半部分：批量配置按钮和数量显示
        button_frame = ttk.Frame(parent)
        button_frame.pack(fill=tk.X, padx=5, pady=10)

        # 数量显示和修改
        count_label_frame = ttk.Frame(button_frame)
        count_label_frame.pack(side=tk.LEFT, padx=5)
        ttk.Label(count_label_frame, text="当前数量:").pack(side=tk.LEFT)
        count_var = tk.StringVar(value=str(config['count']))
        count_label = ttk.Label(count_label_frame, textvariable=count_var, font=('', 10, 'bold'))
        count_label.pack(side=tk.LEFT, padx=5)

        # 第一行按钮
        btn_row1 = ttk.Frame(button_frame)
        btn_row1.pack(side=tk.LEFT, padx=10)

        # 批量设置按钮
        ttk.Button(btn_row1, text="批量设置全部",
                   command=lambda: self._batch_set_registers(device, mem_type, config)).pack(side=tk.LEFT, padx=2)

        # 单独设置按钮
        ttk.Button(btn_row1, text="设置选中寄存器",
                   command=lambda: self._set_selected_registers(device, mem_type, config, tree)).pack(side=tk.LEFT, padx=2)

        # 第二行按钮：新增和删除
        btn_row2 = ttk.Frame(button_frame)
        btn_row2.pack(side=tk.LEFT, padx=10)

        # 新增寄存器按钮
        ttk.Button(btn_row2, text="新增寄存器",
                   command=lambda: self._add_registers_dialog(device, mem_type, config, tree, count_var)).pack(side=tk.LEFT, padx=2)

        # 删除寄存器按钮
        ttk.Button(btn_row2, text="删除选中寄存器",
                   command=lambda: self._delete_selected_registers(device, mem_type, config, tree, count_var)).pack(side=tk.LEFT, padx=2)

    def _fill_memory_data(self, tree, device, mem_type, count):
        """填充内存数据到Treeview"""
        # 清空现有数据
        for item in tree.get_children():
            tree.delete(item)

        # 前端只读快照：设备模型与单独配置都通过接口取副本，不直接读后端字段
        xml_config = self.backend.get_xml_config(device.device_id)
        reg_configs = self.backend.get_register_configs(device.device_id, mem_type)

        # 检查设备是否有XML配置
        has_xml_config = self.backend.has_xml_config(device.device_id)

        # 如果有XML配置，获取寄存器信息
        xml_registers = {}
        if has_xml_config and xml_config:
            for attr in xml_config.get('attributes', []):
                if 'modbus_addr' not in attr or 'reg_len' not in attr:
                    continue

                modbus_addr = attr['modbus_addr']
                reg_len = attr['reg_len']
                datatype = attr.get('datatype', '')

                # 判断该属性是否属于当前内存类型
                if mem_type == MemoryType.COILS and 1 <= modbus_addr <= 9999:
                    for i in range(reg_len):
                        addr = modbus_addr + i
                        if addr not in xml_registers:
                            # 使用AttrDescription作为备注
                            remark = attr.get('description', '')
                            if not remark:
                                remark = attr.get('tag', '')
                            xml_registers[addr] = {'remark': remark, 'datatype': datatype, 'reg_len': reg_len, 'start_addr': modbus_addr}
                elif mem_type == MemoryType.DISINPUT and 10001 <= modbus_addr <= 19999:
                    for i in range(reg_len):
                        addr = modbus_addr + i
                        if addr not in xml_registers:
                            remark = attr.get('description', '')
                            if not remark:
                                remark = attr.get('tag', '')
                            xml_registers[addr] = {'remark': remark, 'datatype': datatype, 'reg_len': reg_len, 'start_addr': modbus_addr}
                elif mem_type == MemoryType.INPUTREG and 30001 <= modbus_addr <= 39999:
                    for i in range(reg_len):
                        addr = modbus_addr + i
                        if addr not in xml_registers:
                            remark = attr.get('description', '')
                            if not remark:
                                remark = attr.get('tag', '')
                            xml_registers[addr] = {'remark': remark, 'datatype': datatype, 'reg_len': reg_len, 'start_addr': modbus_addr}
                elif mem_type == MemoryType.HOLDREG and 40001 <= modbus_addr <= 49999:
                    for i in range(reg_len):
                        addr = modbus_addr + i
                        if addr not in xml_registers:
                            remark = attr.get('description', '')
                            if not remark:
                                remark = attr.get('tag', '')
                            xml_registers[addr] = {'remark': remark, 'datatype': datatype, 'reg_len': reg_len, 'start_addr': modbus_addr}

        # 如果有XML配置，只显示XML中定义的寄存器
        # 如果该类型没有定义任何寄存器，显示为空
        if has_xml_config:
            if xml_registers:
                # 获取内存对象（优先使用device_memory，支持未启动设备）
                mem_data = None
                if hasattr(device, 'device_memory') and device.device_memory and mem_type in device.device_memory:
                    # 使用device_memory（支持未启动设备）
                    mem_data = device.device_memory[mem_type]
                elif self.backend.is_device_running(device.device_id):
                    # 设备已启动：通过后端取实例内存，前端不伸手进 server_instance
                    try:
                        mem_data = self.backend.get_runtime_memory(device.device_id).get(mem_type)
                    except ValueError:
                        mem_data = None

                # 按地址排序显示
                sorted_addrs = sorted(xml_registers.keys())
                config = self.backend.get_memory_config(device.device_id, mem_type)

                # 获取地址映射（用于正确计算索引）
                address_maps = self.backend.get_address_maps(device.device_id)
                reverse_map = address_maps.get(mem_type, {}).get('reverse_map', {})

                for addr in sorted_addrs:
                    # 使用地址映射计算索引
                    if reverse_map and addr in reverse_map:
                        if mem_type in [MemoryType.COILS, MemoryType.DISINPUT]:
                            idx = reverse_map[addr]
                        else:
                            idx = reverse_map[addr] * 2
                    else:
                        # 无映射，使用线性地址
                        if mem_type == MemoryType.COILS:
                            idx = addr - 1
                        elif mem_type == MemoryType.DISINPUT:
                            idx = addr - 10001
                        elif mem_type == MemoryType.INPUTREG:
                            idx = (addr - 30001) * 2
                        else:  # HOLDREG
                            idx = (addr - 40001) * 2

                    # 读取内存值
                    if mem_data and idx < len(mem_data):
                        if mem_type in [MemoryType.COILS, MemoryType.DISINPUT]:
                            value = str(mem_data[idx] & 0x01)
                        else:
                            if idx + 1 < len(mem_data):
                                reg_value = (mem_data[idx] << 8) | mem_data[idx + 1]
                                value = str(reg_value)
                            else:
                                value = str(config['value'])
                    else:
                        value = str(config['value'])

                    # 检查是否有单独配置
                    if addr in reg_configs:
                        reg_config = reg_configs[addr]
                        # 将模式转换为中文显示
                        mode_display = self._get_mode_display(reg_config.get('mode', 'fixed'))
                        step = "-"
                        increment = "-"
                    else:
                        # 将模式转换为中文显示
                        mode_display = self._get_mode_display(config['mode'])
                        # 获取变化间隔和步进
                        step = config.get('step', 100)
                        increment = config.get('increment', 1)

                    # 获取备注：xml_registers[addr] 是 dict，备注在 'remark' 键里
                    # （与 _fill_register_data 的写法对齐），缺键时显示空
                    remark = xml_registers[addr].get('remark', '')
                    tree.insert('', 'end', values=(str(addr).zfill(5), mode_display, str(step), str(increment), remark))
            else:
                # 有XML配置但该类型没有定义任何寄存器
                tree.insert('', 'end', values=("", "无定义寄存器", "", ""))
        else:
            # 没有XML配置，显示连续地址
            # 根据内存类型确定地址前缀
            if mem_type == MemoryType.COILS:
                addr_prefix = "00001"
            elif mem_type == MemoryType.DISINPUT:
                addr_prefix = "10001"
            elif mem_type == MemoryType.HOLDREG:
                addr_prefix = "40001"
            else:
                addr_prefix = "30001"

            # 填充数据（显示前100个，避免界面卡顿）
            display_count = min(count, 100)
            config = self.backend.get_memory_config(device.device_id, mem_type)

            for i in range(display_count):
                addr_int = int(addr_prefix) + i
                addr = str(addr_int).zfill(5)

                # 检查是否有单独配置
                if addr_int in reg_configs:
                    reg_config = reg_configs[addr_int]
                    # 将模式转换为中文显示
                    mode_display = self._get_mode_display(reg_config.get('mode', 'fixed'))
                    step = "-"
                    increment = "-"
                else:
                    # 将模式转换为中文显示
                    mode_display = self._get_mode_display(config['mode'])
                    # 获取变化间隔和步进
                    step = config.get('step', 100)
                    increment = config.get('increment', 1)

                tree.insert('', 'end', values=(addr, mode_display, str(step), str(increment), ""))

            if count > 100:
                tree.insert('', 'end', values=("", "... 更多数据 ...", "", "", ""))

    def _apply_register_config(self, device, mem_type, config, is_batch=False):
        """委托给后端 core.memory_service（逻辑已搬迁，见 core/ 对应模块）"""
        return self.backend.apply_register_config(device.device_id, mem_type, is_batch)

    def _set_all_values(self, mem_type, config, parent, device, mem_type_param):
        """设置所有寄存器的值"""
        dialog = tk.Toplevel(self.root)
        dialog.title("设置全部寄存器")
        dialog.geometry("400x350")
        dialog.transient(self.root)
        dialog.grab_set()

        ttk.Label(dialog, text="设置值:").pack(padx=10, pady=5)
        value_entry = ttk.Entry(dialog, width=20)
        value_entry.insert(0, str(config['value']))
        value_entry.pack(padx=10, pady=5)

        ttk.Label(dialog, text="模式:").pack(padx=10, pady=5)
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
        mode_combobox.bind("<<ComboboxSelected>>", lambda e: self._on_memory_mode_change(dialog, mem_type, mode_var.get()))

        # 变化间隔和步进（仅递增/递减模式）
        if mem_type in [MemoryType.HOLDREG, MemoryType.INPUTREG]:
            ttk.Label(dialog, text="变化间隔(ms):").pack(padx=10, pady=5)
            step_entry = ttk.Entry(dialog, width=20)
            step_entry.insert(0, str(config.get('step', 100)))
            step_entry.pack(padx=10, pady=5)

            ttk.Label(dialog, text="变化步进:").pack(padx=10, pady=5)
            increment_entry = ttk.Entry(dialog, width=20)
            increment_entry.insert(0, str(config.get('increment', 1)))
            increment_entry.pack(padx=10, pady=5)

            # 范围设置
            ttk.Label(dialog, text="最小值:").pack(padx=10, pady=5)
            min_entry = ttk.Entry(dialog, width=20)
            min_entry.insert(0, str(config.get('min', 0)))
            min_entry.pack(padx=10, pady=5)

            ttk.Label(dialog, text="最大值:").pack(padx=10, pady=5)
            max_entry = ttk.Entry(dialog, width=20)
            max_entry.insert(0, str(config.get('max', 65535)))
            max_entry.pack(padx=10, pady=5)

            def apply():
                try:
                    new_value = int(value_entry.get())
                    new_mode_display = mode_var.get()
                    # 将中文模式转换为英文
                    new_mode = self._get_mode_value(new_mode_display)

                    config['value'] = new_value
                    config['mode'] = new_mode

                    # 递增/递减模式：保存额外参数
                    if new_mode in ['increment', 'decrement']:
                        config['step'] = int(step_entry.get())
                        config['increment'] = int(increment_entry.get())
                        config['min'] = int(min_entry.get())
                        config['max'] = int(max_entry.get())

                    # 刷新显示
                    if mem_type_param in self._memory_trees.get(device.device_id, {}):
                        tree = self._memory_trees[device.device_id][mem_type_param]
                        self._fill_memory_data(tree, device, mem_type_param, config['count'])

                    dialog.destroy()
                    messagebox.showinfo("成功", "设置已应用")

                except ValueError:
                    messagebox.showerror("错误", "请输入有效的数值")
        else:
            # 翻转时间（仅翻转值模式）
            ttk.Label(dialog, text="翻转时间(ms):").pack(padx=10, pady=5)
            flip_time_entry = ttk.Entry(dialog, width=20)
            flip_time_entry.insert(0, str(config.get('flip_time', 1000)))
            flip_time_entry.pack(padx=10, pady=5)

            def apply():
                try:
                    new_value = int(value_entry.get())
                    new_mode_display = mode_var.get()
                    # 将中文模式转换为英文
                    new_mode = self._get_mode_value(new_mode_display)

                    config['value'] = new_value
                    config['mode'] = new_mode

                    # 翻转模式：保存翻转时间
                    if new_mode == 'flip':
                        config['flip_time'] = int(flip_time_entry.get())

                    # 刷新显示
                    if mem_type_param in self._memory_trees.get(device.device_id, {}):
                        tree = self._memory_trees[device.device_id][mem_type_param]
                        self._fill_memory_data(tree, device, mem_type_param, config['count'])

                    dialog.destroy()
                    messagebox.showinfo("成功", "设置已应用")

                except ValueError:
                    messagebox.showerror("错误", "请输入有效的数值")

        ttk.Button(dialog, text="应用", command=apply).pack(pady=10)

    def _apply_memory_config(self, device, dialog):
        """应用内存配置（Treeview方式，无需额外应用逻辑）"""
        # 配置已经通过Treeview的单独设置和批量设置功能完成
        messagebox.showinfo("提示", "内存配置界面已更新，配置已生效")
        dialog.destroy()

    def _rebuild_register_tab(self):
        """寄存器页签内容（S2：替代原模态对话框；多选时显示第一台）"""
        self._clear_tab(self.reg_tab, "_register_trees", self._reg_tab_device_id)
        ids = self._selected_ids()
        if not ids:
            ttk.Label(self.reg_tab, text="先在左侧选择设备（多选时显示第一台）",
                      foreground="#888888", padding=20).pack()
            self._reg_tab_device_id = None
            return
        did = ids[0]
        device = self.devices.get(did)
        if not device:
            return
        try:
            # 如果设备未初始化内存，先初始化
            if not hasattr(device, 'device_memory') or not device.device_memory:
                self._init_device_memory(device)
            if not device.device_memory:
                ttk.Label(self.reg_tab, text="设备内存未初始化",
                          foreground="#d13438", padding=20).pack()
                return
            # 设备已启动时，让 device.device_memory 指向运行中从站实例的内存
            self.backend.refresh_runtime_memory(did)
            self._reg_tab_device_id = did

            head = ttk.Frame(self.reg_tab, padding=(8, 6))
            head.pack(fill=tk.X)
            ttk.Label(head, text=f"寄存器值 - {device.name}",
                      font=("", 11, "bold")).pack(side=tk.LEFT)
            if len(ids) > 1:
                ttk.Label(head, text=f"（选中 {len(ids)} 台，显示第一台）",
                          foreground="#0078d4").pack(side=tk.LEFT, padx=10)
            ttk.Button(head, text="刷新",
                       command=self._rebuild_register_tab).pack(side=tk.RIGHT)

            notebook = ttk.Notebook(self.reg_tab)
            notebook.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))
            for mem_type in [MemoryType.COILS, MemoryType.DISINPUT,
                             MemoryType.HOLDREG, MemoryType.INPUTREG]:
                if mem_type not in device.device_memory or device.device_memory[mem_type] is None:
                    continue
                frame = ttk.Frame(notebook)
                notebook.add(frame, text=mem_type)
                self._create_register_view_page(frame, device, device.device_memory, mem_type)
        except Exception as e:
            self.log(f"显示寄存器值失败: {e}")
            messagebox.showerror("错误", f"显示寄存器值失败: {e}")

    def show_register_values(self):
        """显示设备的实时寄存器值（S2：改为右侧页签，不再弹模态对话框）"""
        if not self.selected_device_id:
            messagebox.showwarning("警告", "请先选择设备")
            return
        device = self.devices.get(self.selected_device_id)
        if not device:
            messagebox.showerror("错误", "设备不存在")
            return
        self.right_nb.select(self.reg_tab)
        self._rebuild_register_tab()

    def _create_register_view_page(self, parent, device, mem, mem_type):
        """创建寄存器查看页面"""
        # 控制栏
        control_frame = ttk.Frame(parent)
        control_frame.pack(fill=tk.X, padx=5, pady=5)

        # 寄存器数量显示
        count = 0
        if mem and mem_type in mem:
            if mem_type in [MemoryType.COILS, MemoryType.DISINPUT]:
                count = len(mem[mem_type])
            else:
                count = len(mem[mem_type]) // 2  # 寄存器是2字节为一个

        ttk.Label(control_frame, text=f"总数: {count}").pack(side=tk.LEFT, padx=5)

        # 数据显示
        data_frame = ttk.LabelFrame(parent, text="寄存器值", padding=5)
        data_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # 使用Treeview显示寄存器值
        columns = ['address', 'value', 'remark']
        tree = ttk.Treeview(data_frame, columns=columns, show='headings')

        tree.heading('address', text='地址')
        tree.heading('value', text='值')
        tree.heading('remark', text='备注')

        tree.column('address', width=120)
        tree.column('value', width=250)
        tree.column('remark', width=200)

        # 滚动条
        scrollbar_v = ttk.Scrollbar(data_frame, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=scrollbar_v.set)

        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar_v.pack(side=tk.RIGHT, fill=tk.Y)

        # 填充数据
        self._fill_register_data(tree, device, mem, mem_type)

        # 保存tree引用
        self._register_trees.setdefault(device.device_id, {})[mem_type] = tree

    def _fill_register_data(self, tree, device, mem, mem_type):
        """填充寄存器数据到Treeview"""
        # 清空现有数据
        for item in tree.get_children():
            tree.delete(item)

        if not mem or not isinstance(mem, dict):
            return

        # 检查设备是否有XML配置
        has_xml_config = self.backend.has_xml_config(device.device_id)

        # 如果有XML配置，获取寄存器信息（经后端接口取副本，不直接读 device 字段）
        xml_config = self.backend.get_xml_config(device.device_id) if has_xml_config else None
        xml_registers = {}
        if has_xml_config and xml_config:
            for attr in xml_config.get('attributes', []):
                if 'modbus_addr' not in attr or 'reg_len' not in attr:
                    continue

                modbus_addr = attr['modbus_addr']
                reg_len = attr['reg_len']
                datatype = attr.get('datatype', '')

                # 判断该属性是否属于当前内存类型
                if mem_type == MemoryType.COILS and 1 <= modbus_addr <= 9999:
                    for i in range(reg_len):
                        addr = modbus_addr + i
                        if addr not in xml_registers:
                            # 使用AttrDescription作为备注
                            remark = attr.get('description', '')
                            if not remark:
                                remark = attr.get('tag', '')
                            xml_registers[addr] = {'remark': remark, 'datatype': datatype, 'reg_len': reg_len, 'start_addr': modbus_addr}
                elif mem_type == MemoryType.DISINPUT and 10001 <= modbus_addr <= 19999:
                    for i in range(reg_len):
                        addr = modbus_addr + i
                        if addr not in xml_registers:
                            remark = attr.get('description', '')
                            if not remark:
                                remark = attr.get('tag', '')
                            xml_registers[addr] = {'remark': remark, 'datatype': datatype, 'reg_len': reg_len, 'start_addr': modbus_addr}
                elif mem_type == MemoryType.INPUTREG and 30001 <= modbus_addr <= 39999:
                    for i in range(reg_len):
                        addr = modbus_addr + i
                        if addr not in xml_registers:
                            remark = attr.get('description', '')
                            if not remark:
                                remark = attr.get('tag', '')
                            xml_registers[addr] = {'remark': remark, 'datatype': datatype, 'reg_len': reg_len, 'start_addr': modbus_addr}
                elif mem_type == MemoryType.HOLDREG and 40001 <= modbus_addr <= 49999:
                    for i in range(reg_len):
                        addr = modbus_addr + i
                        if addr not in xml_registers:
                            remark = attr.get('description', '')
                            if not remark:
                                remark = attr.get('tag', '')
                            xml_registers[addr] = {'remark': remark, 'datatype': datatype, 'reg_len': reg_len, 'start_addr': modbus_addr}

        # 如果有XML配置，只显示XML中定义的寄存器
        # 如果该类型没有定义任何寄存器，显示为空
        if has_xml_config:
            if xml_registers:
                # 根据内存类型确定地址前缀和数据
                if mem_type == MemoryType.COILS:
                    data = mem.get('coils')
                    is_bool = True
                elif mem_type == MemoryType.DISINPUT:
                    data = mem.get('disinput')
                    is_bool = True
                elif mem_type == MemoryType.HOLDREG:
                    data = mem.get('holdreg')
                    is_bool = False
                else:
                    data = mem.get('inputreg')
                    is_bool = False

                # 按地址排序显示
                sorted_addrs = sorted(xml_registers.keys())

                # XML设备内存是"连续内存+地址映射"布局：索引必须经 reverse_map
                # （地址->索引）换算，与 _fill_memory_data 的做法对齐；直接用线性
                # 地址当索引，地址不从段起点连续时会读错寄存器
                address_maps = self.backend.get_address_maps(device.device_id)
                reverse_map = address_maps.get(mem_type, {}).get('reverse_map', {})

                for addr in sorted_addrs:
                    if reverse_map and addr in reverse_map:
                        idx = reverse_map[addr] if is_bool else reverse_map[addr] * 2
                    else:
                        # 无地址映射时按线性地址回退
                        if mem_type == MemoryType.COILS:
                            idx = addr - 1
                        elif mem_type == MemoryType.DISINPUT:
                            idx = addr - 10001
                        elif mem_type == MemoryType.INPUTREG:
                            idx = (addr - 30001) * 2
                        else:  # HOLDREG
                            idx = (addr - 40001) * 2

                    if is_bool:
                        # 布尔类型
                        if data is not None and idx < len(data):
                            value = str(data[idx] & 0x01)
                        else:
                            value = "0"
                    else:
                        # 寄存器类型
                        if data is not None and idx + 1 < len(data):
                            # 读取2字节值（大端）
                            reg_value = (data[idx] << 8) | data[idx + 1]
                            hex_value = f"{data[idx]:02X} {data[idx + 1]:02X}"
                            value = f"{reg_value} (0x{hex_value})"
                        else:
                            value = "0"

                    # 获取备注
                    reg_info = xml_registers[addr]
                    remark = reg_info['remark']

                    try:
                        # 确保所有值都是字符串类型
                        addr_str = str(addr).zfill(5)
                        value_str = str(value) if value is not None else ""
                        remark_str = str(remark) if remark is not None else ""

                        tree.insert('', 'end', values=(addr_str, value_str, remark_str))
                    except Exception as e:
                        import traceback
                        self.log(traceback.format_exc())
            else:
                # 有XML配置但该类型没有定义任何寄存器
                tree.insert('', 'end', values=("", "无定义寄存器", ""))
        else:
            # 没有XML配置，显示连续地址
            # 根据内存类型确定地址前缀
            if mem_type == MemoryType.COILS:
                addr_prefix = "00001"
                data = mem.get('coils')
                is_bool = True
            elif mem_type == MemoryType.DISINPUT:
                addr_prefix = "10001"
                data = mem.get('disinput')
                is_bool = True
            elif mem_type == MemoryType.HOLDREG:
                addr_prefix = "40001"
                data = mem.get('holdreg')
                is_bool = False
            else:
                addr_prefix = "30001"
                data = mem.get('inputreg')
                is_bool = False

            # 填充数据（显示前100个，避免界面卡顿）
            if is_bool:
                display_count = min(len(data), 100)
                for i in range(display_count):
                    addr = str(int(addr_prefix) + i).zfill(5)
                    value = str(data[i] & 0x01)
                    try:
                        tree.insert('', 'end', values=(addr, value, ""))
                    except Exception as e:
                        import traceback
                        self.log(traceback.format_exc())

                if len(data) > 100:
                    tree.insert('', 'end', values=("", "... 更多数据 ...", ""))
            else:
                reg_count = len(data) // 2
                display_count = min(reg_count, 50)

                for i in range(display_count):
                    addr = str(int(addr_prefix) + i).zfill(5)
                    # 读取2字节值（大端）
                    idx = i * 2
                    if idx + 1 < len(data):
                        value = (data[idx] << 8) | data[idx + 1]
                        hex_value = f"{data[idx]:02X} {data[idx + 1]:02X}"
                        try:
                            tree.insert('', 'end', values=(addr, f"{value} (0x{hex_value})", ""))
                        except Exception as e:
                            import traceback
                            self.log(traceback.format_exc())
                    else:
                        break

                if reg_count > 50:
                    tree.insert('', 'end', values=("", "... 更多数据 ...", ""))

    def _refresh_register_view(self, dialog, device):
        """刷新寄存器视图（只更新Treeview数据，不重新创建页面）"""
        try:
            # 检查dialog是否还存在
            if not dialog or not dialog.winfo_exists():
                self.log("对话框已关闭，取消刷新")
                return

            # 设备已启动：让后端推进变化模式并让 device.device_memory 与实例内存对齐
            if self.backend.is_device_running(device.device_id):
                if not self.backend.refresh_runtime_memory(device.device_id):
                    if device.device_type == DeviceType.DHCP:
                        messagebox.showwarning("警告", "DHCP设备暂无活跃连接")
                        return

            # 清理无效的tree引用（前端自己的界面句柄）
            register_trees = self._register_trees.get(device.device_id, {})
            if register_trees:
                invalid_types = []
                for mem_type, tree in register_trees.items():
                    try:
                        # 检查tree是否仍然有效
                        if not tree or not tree.winfo_exists():
                            invalid_types.append(mem_type)
                    except Exception:
                        invalid_types.append(mem_type)

                # 删除无效的tree引用
                for mem_type in invalid_types:
                    del register_trees[mem_type]

            # 刷新所有有效的Treeview的数据
            for mem_type, tree in list(register_trees.items()):
                try:
                    if tree and tree.winfo_exists():
                        self._fill_register_data(tree, device, device.device_memory, mem_type)
                except Exception as e:
                    self.log(f"刷新寄存器类型 {mem_type} 失败: {e}")

        except Exception as e:
            self.log(f"刷新寄存器值失败: {e}")
            import traceback
            self.log(traceback.format_exc())

    def _register_refresh_loop(self):
        """寄存器页签的快速刷新循环（250ms）；窗口销毁即静默停止"""
        try:
            self._refresh_register_tab_values()
            self.root.after(250, self._register_refresh_loop)
        except Exception:
            pass

    def _refresh_register_tab_values(self):
        """寄存器页签可见时周期刷新数值（不重建页签，保留子页签选中）"""
        try:
            if self.right_nb.index(self.right_nb.select()) != self.right_nb.index(self.reg_tab):
                return
        except Exception:
            return
        did = self._reg_tab_device_id
        if not did:
            return
        device = self.devices.get(did)
        if not device:
            return
        try:
            if not self.backend.is_device_running(did):
                return
            if not self.backend.refresh_runtime_memory(did):
                return
            for mem_type, tree in list(self._register_trees.get(did, {}).items()):
                try:
                    if tree and tree.winfo_exists():
                        self._fill_register_data(tree, device, device.device_memory, mem_type)
                except Exception:
                    pass
        except Exception:
            pass
