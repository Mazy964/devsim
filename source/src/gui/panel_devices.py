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

class DevicePanelMixin:

    def _create_left_panel(self, parent):
        """创建左侧面板"""
        # 标题
        title_frame = ttk.LabelFrame(parent, text="设备管理", padding=10)
        title_frame.pack(fill=tk.X, padx=5, pady=5)
        
        # 全局配置
        global_frame = ttk.LabelFrame(title_frame, text="全局配置", padding=10)
        global_frame.pack(fill=tk.X, pady=5)
        
        # 网卡选择
        ttk.Label(global_frame, text="网卡选择:").grid(row=0, column=0, sticky=tk.W, pady=2)
        self.global_interface_var = tk.StringVar()
        self.global_interface_combo = ttk.Combobox(global_frame, textvariable=self.global_interface_var, state="readonly", width=15)
        self.global_interface_combo.grid(row=0, column=1, sticky=tk.W, pady=2, padx=2)

        # 网卡确认按钮
        ttk.Button(global_frame, text="确认网卡", command=self._confirm_interface).grid(row=0, column=2, padx=5, pady=2)

        # 加载网卡列表
        self._load_global_network_interfaces()

        # 批量创建按钮
        create_frame = ttk.Frame(title_frame)
        create_frame.pack(fill=tk.X, pady=5)
        
        ttk.Button(create_frame, text="批量创建设备", command=self.show_create_dialog).pack(fill=tk.X, pady=2)
        
        # 设备列表（S2：筛选/排序/着色/多选，批量操作=多选后直接点按钮，不再弹二级窗口）
        list_frame = ttk.LabelFrame(parent, text="设备列表", padding=10)
        list_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # 筛选行（痛点④）
        filter_frame = ttk.Frame(list_frame)
        filter_frame.pack(fill=tk.X, pady=(0, 5))
        self._filter_var = tk.StringVar()
        filter_entry = ttk.Entry(filter_frame, textvariable=self._filter_var)
        filter_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        filter_entry.insert(0, "")
        self._filter_var.trace_add("write", lambda *a: self._schedule_filter_refresh())
        self._only_abnormal_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(filter_frame, text="仅异常", variable=self._only_abnormal_var,
                        command=self.refresh_device_list).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(filter_frame, text="全选", width=5,
                   command=lambda: self.device_tree.selection_set(
                       self.device_tree.get_children())).pack(side=tk.LEFT, padx=(6, 0))
        self._filter_after_id = None
        self._sort_col = None                # 当前排序列（None=按名称）
        self._sort_rev = False

        # 创建Treeview（extended=Ctrl/Shift 多选）
        columns = ('device_id', 'name', 'type', 'addr', 'port', 'status')
        self.device_tree = ttk.Treeview(list_frame, columns=columns, show='headings', selectmode='extended')

        self.device_tree.heading('device_id', text='')
        for col, text in (('name', '设备名称'), ('type', '类型'), ('addr', '地址'),
                          ('port', '端口'), ('status', '状态')):
            self.device_tree.heading(col, text=text,
                                     command=lambda c=col: self._sort_by_column(c))

        self.device_tree.column('device_id', width=0, stretch=False)
        self.device_tree.column('name', width=100)
        self.device_tree.column('type', width=60)
        self.device_tree.column('addr', width=100)
        self.device_tree.column('port', width=50)
        self.device_tree.column('status', width=80)

        # 状态着色（痛点④：一眼分出运行/停止/异常）
        self.device_tree.tag_configure('run', foreground='#107c10')
        self.device_tree.tag_configure('stop', foreground='#888888')
        self.device_tree.tag_configure('warn', foreground='#ca5010')
        self.device_tree.tag_configure('err', foreground='#d13438')

        # 滚动条
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.device_tree.yview)
        self.device_tree.configure(yscrollcommand=scrollbar.set)

        self.device_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # 绑定选择事件
        self.device_tree.bind('<<TreeviewSelect>>', self._on_device_select)

        # 对选中设备的操作（S2：选中多台即批量执行，不再有"批量操作"二级弹窗）
        action_frame = ttk.LabelFrame(parent, text="对选中设备（Ctrl/Shift 多选）", padding=10)
        action_frame.pack(fill=tk.X, padx=5, pady=5)

        self._sel_count_var = tk.StringVar(value="未选中")
        ttk.Label(action_frame, textvariable=self._sel_count_var,
                  foreground="#0078d4").pack(anchor=tk.W, pady=(0, 4))

        btn_frame = ttk.Frame(action_frame)
        btn_frame.pack(fill=tk.X)

        ttk.Button(btn_frame, text="启动", command=self.start_selected_device).grid(row=0, column=0, padx=2, pady=2, sticky='ew')
        ttk.Button(btn_frame, text="停止", command=self.stop_selected_device).grid(row=0, column=1, padx=2, pady=2, sticky='ew')
        ttk.Button(btn_frame, text="删除", command=self.delete_selected_device).grid(row=0, column=2, padx=2, pady=2, sticky='ew')
        ttk.Button(btn_frame, text="内存配置", command=self.show_memory_config).grid(row=1, column=0, padx=2, pady=2, sticky='ew')
        ttk.Button(btn_frame, text="寄存器", command=self.show_register_values).grid(row=1, column=1, padx=2, pady=2, sticky='ew')
        ttk.Button(btn_frame, text="修改配置", command=self.show_modify_params_dialog).grid(row=1, column=2, padx=2, pady=2, sticky='ew')

        btn_frame.columnconfigure(0, weight=1)
        btn_frame.columnconfigure(1, weight=1)
        btn_frame.columnconfigure(2, weight=1)

    def _load_global_network_interfaces(self):
        """加载全局网络接口列表到下拉框"""
        try:
            interfaces = self.backend.list_interfaces()
            if interfaces:
                self.global_interface_combo['values'] = interfaces
                if interfaces:
                    self.global_interface_combo.current(0)
            else:
                self.global_interface_combo['values'] = []
                self.global_interface_var.set('')
        except Exception as e:
            self.log(f"加载网卡列表失败: {e}")
            self.global_interface_combo['values'] = []
            self.global_interface_var.set('')

    @staticmethod
    def _status_tag(status):
        if status == DeviceStatus.COMMUNICATING:
            return 'run'
        if status == DeviceStatus.NO_IP:
            return 'err'
        if status == DeviceStatus.NOT_COMMUNICATING:
            return 'warn'
        return 'stop'

    @staticmethod
    def _status_is_abnormal(status):
        """"仅异常"过滤口径：DHCP 没拿到地址 / 起来了但没通信"""
        return status in (DeviceStatus.NO_IP, DeviceStatus.NOT_COMMUNICATING)

    def _schedule_filter_refresh(self):
        """筛选输入去抖（300ms 合一次重绘）"""
        if self._filter_after_id is not None:
            try:
                self.root.after_cancel(self._filter_after_id)
            except Exception:
                pass
        self._filter_after_id = self.root.after(300, self.refresh_device_list)

    def _sort_by_column(self, col):
        """点表头排序（再点反向）"""
        if self._sort_col == col:
            self._sort_rev = not self._sort_rev
        else:
            self._sort_col, self._sort_rev = col, False
        self.refresh_device_list()

    def _selected_ids(self):
        """当前选中的 device_id 列表（多选）。

        防御：测试桩（object.__new__ 出来的裸 SimGUI）的 device_tree 没有
        selection/item 方法，此时按"无选中"处理。
        """
        ids = []
        try:
            selection = self.device_tree.selection()
        except Exception:
            return ids
        for item in selection:
            try:
                values = self.device_tree.item(item, 'values')
            except Exception:
                continue
            if values:
                ids.append(values[0])
        return ids

    def refresh_device_list(self):
        """刷新设备列表（S2：筛选 + 仅异常 + 排序 + 状态着色 + 保留选中）"""
        prev_selection = set(self._selected_ids())
        # 清空当前列表
        for item in self.device_tree.get_children():
            self.device_tree.delete(item)

        filter_var = getattr(self, '_filter_var', None)
        only_var = getattr(self, '_only_abnormal_var', None)
        kw = (filter_var.get() or "").strip().lower() if filter_var else ""
        only_abn = bool(only_var.get()) if only_var else False

        rows = []
        for device_id, device in list(self.devices.items()):
            if only_abn and not self._status_is_abnormal(device.status):
                continue
            if kw:
                hay = " ".join(str(x or "") for x in
                               (device.name, device.addr, device.ip, device.mac,
                                device.device_type, device.status)).lower()
                if kw not in hay:
                    continue
            rows.append((device_id, device))

        # 排序（默认按名称）
        col = getattr(self, '_sort_col', None) or 'name'
        key_funcs = {
            'name': lambda d: (d.name or "").lower(),
            'type': lambda d: str(d.device_type),
            'addr': lambda d: [int(p) if p.isdigit() else 0 for p in str(d.addr or "").split(".")],
            'port': lambda d: d.port or 0,
            'status': lambda d: str(d.status),
        }
        try:
            rows.sort(key=lambda kv: key_funcs.get(col, key_funcs['name'])(kv[1]),
                      reverse=getattr(self, '_sort_rev', False))
        except Exception:
            rows.sort(key=lambda kv: (kv[1].name or "").lower())

        # 重新填充（测试桩的 insert 没有 tags 形参，退化为不带 tag）
        for device_id, device in rows:
            values = (
                device_id,  # 存储完整的device_id在第一列（隐藏）
                device.name,
                device.device_type,
                device.addr,
                device.port,
                device.status
            )
            try:
                self.device_tree.insert('', 'end', values=values,
                                        tags=(self._status_tag(device.status),))
            except TypeError:
                self.device_tree.insert('', 'end', values=values)

        # 恢复选中（id 还在可见列表里的才恢复；桩没有 item/selection_add 时跳过）
        try:
            for item in self.device_tree.get_children():
                values = self.device_tree.item(item, 'values')
                if values and values[0] in prev_selection:
                    self.device_tree.selection_add(item)
        except Exception:
            pass

    def _on_device_select(self, event):
        """设备选择事件处理（S2：多选；主显示取第一台；更新选中计数与页签）"""
        ids = self._selected_ids()
        n = len(ids)
        self._sel_count_var.set(f"已选 {n} 台" if n else "未选中")
        if ids:
            new_id = ids[0]
            changed = (new_id != self.selected_device_id)
            self.selected_device_id = new_id
            device = self.devices.get(new_id)
            if device:
                self._display_device_info(device)
            # 只有主显示设备真的变了才重建内存/寄存器页签；否则 5s 状态刷新
            # （refresh_device_list 重选同一设备会再触发本回调）会把子页签打回 coils。
            if changed:
                if self._mem_tab_device_id and self._mem_tab_device_id not in ids:
                    self._mem_tab_device_id = None
                if self._reg_tab_device_id and self._reg_tab_device_id not in ids:
                    self._reg_tab_device_id = None
                self._on_right_tab_changed()

    def _require_interface_selected(self):
        """启动设备前校验：未确认网卡则弹窗提示并返回 False"""
        if not getattr(self, 'interface_confirmed', False):
            messagebox.showwarning("警告", "请先确认网卡，再启动设备")
            return False
        return True

    def start_selected_device(self):
        """启动选中的设备（S2：多选=逐台启动；实现统一在后端 DeviceManager.start）"""
        if not self._require_interface_selected():
            return
        ids = self._selected_ids()
        if not ids:
            messagebox.showwarning("警告", "请先选择设备")
            return

        devices = [self.devices.get(i) for i in ids]
        todo = [d for d in devices if d and d.status == DeviceStatus.NOT_STARTED]
        if not todo:
            messagebox.showinfo("提示", "选中的设备都已启动")
            return

        ok_cnt, fail_cnt = 0, 0
        for device in todo:
            try:
                self.backend.start_device(device.device_id)
                ok_cnt += 1
            except Exception as e:
                fail_cnt += 1
                self.log(f"启动设备失败: {device.name}, 错误: {e}")
        if len(todo) > 1:
            self.log(f"批量启动完成: 成功 {ok_cnt} / 失败 {fail_cnt}（共 {len(todo)} 台）")
        self.refresh_device_list()

    def stop_selected_device(self):
        """停止选中的设备（S2：多选=逐台停止；实现统一在后端 DeviceManager.stop）"""
        ids = self._selected_ids()
        if not ids:
            messagebox.showwarning("警告", "请先选择设备")
            return

        devices = [self.devices.get(i) for i in ids]
        todo = [d for d in devices if d and d.status != DeviceStatus.NOT_STARTED]
        if not todo:
            messagebox.showinfo("提示", "选中的设备都未启动")
            return

        if not self._confirm_action(f"确定要停止 {len(todo)} 台设备吗？"):
            return

        ok_cnt, fail_cnt = 0, 0
        for device in todo:
            try:
                self.backend.stop_device(device.device_id)
                ok_cnt += 1
            except Exception as e:
                fail_cnt += 1
                self.log(f"停止设备失败: {device.name}, 错误: {e}")
        if len(todo) > 1:
            self.log(f"批量停止完成: 成功 {ok_cnt} / 失败 {fail_cnt}（共 {len(todo)} 台）")
        self.refresh_device_list()

    def delete_selected_device(self):
        """删除选中的设备（S2：多选=逐台删除；保留"静态 IP 仍被其他设备占用就不删 IP"的口径）"""
        ids = self._selected_ids()
        if not ids:
            messagebox.showwarning("警告", "请先选择设备")
            return

        if not self._confirm_action(f"确定要删除 {len(ids)} 台设备吗？\n此操作不可撤销！"):
            return

        for did in ids:
            device = self.devices.get(did)
            if not device:
                continue
            try:
                # 先停止设备（命令一样走接口）
                if self.backend.is_device_running(device.device_id):
                    self.backend.stop_device(device.device_id)

                # 如果是静态IP设备，从网卡删除IP（需要检查其他设备是否使用该IP）
                if device.device_type == DeviceType.STATIC_IP and device.interface and device.addr:
                    other_devices_using_ip = []
                    for dev_id, dev in list(self.devices.items()):
                        if dev_id != did and dev_id not in ids and \
                           dev.device_type == DeviceType.STATIC_IP and dev.addr == device.addr:
                            other_devices_using_ip.append(dev.name)

                    if not other_devices_using_ip:
                        self._remove_ip_from_interface(device.interface, device.addr)

                # 删除设备
                self.backend.remove_device(did)
                # 清掉该设备残留的界面句柄
                self._memory_trees.pop(did, None)
                self._register_trees.pop(did, None)
                self.log(f"设备已删除: {device.name}")
            except Exception as e:
                self.log(f"删除设备失败: {device.name}, 错误: {e}")
                messagebox.showerror("错误", f"删除设备 {device.name} 失败: {e}")

        self.selected_device_id = None
        self.refresh_device_list()

        # 清空设备详情
        self.info_text.config(state='normal')
        self.info_text.delete(1.0, tk.END)
        self.info_text.config(state='disabled')

    def _start_device(self, device):
        """委托给后端 DeviceManager（见 core/device_manager.py）"""
        return self.backend.start_device(device.device_id)['started']

    def _stop_device(self, device):
        """委托给后端 DeviceManager（见 core/device_manager.py）"""
        return self.backend.stop_device(device.device_id)

    def _delete_device(self, device):
        """委托给后端 DeviceManager（见 core/device_manager.py）"""
        result = self.backend.delete_device(device.device_id)
        # 清掉该设备残留的界面句柄
        self._memory_trees.pop(device.device_id, None)
        self._register_trees.pop(device.device_id, None)
        return result
