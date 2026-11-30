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

class BatchDialogMixin:

    def batch_start_devices(self):
        """批量启动设备（实际启动逻辑复用后端 DeviceManager.start）"""
        if not self._require_interface_selected():
            return
        not_started_devices = [d for d in self.devices.values()
                               if d.status == DeviceStatus.NOT_STARTED]
        if not not_started_devices:
            messagebox.showinfo("提示", "没有可启动的设备（所有设备已启动或未创建）")
            return

        if not self._confirm_action(f"确定要启动 {len(not_started_devices)} 个设备吗？"):
            return

        success_count = 0
        fail_count = 0
        for device in not_started_devices:
            try:
                if self.backend.start_device(device.device_id)['started']:
                    success_count += 1
                else:
                    fail_count += 1
            except Exception as e:
                self.log(f"启动设备失败: {device.name}, 错误: {e}")
                fail_count += 1

        self.refresh_device_list()
        messagebox.showinfo("批量启动完成", f"成功: {success_count}个\n失败: {fail_count}个")

    def batch_stop_devices(self):
        """批量停止设备（实际停止逻辑复用后端 DeviceManager.stop）"""
        running_devices = [d for d in self.devices.values()
                           if d.status != DeviceStatus.NOT_STARTED]
        if not running_devices:
            messagebox.showinfo("提示", "没有可停止的设备（所有设备已停止）")
            return

        if not self._confirm_action(f"确定要停止 {len(running_devices)} 个设备吗？"):
            return

        success_count = 0
        fail_count = 0
        for device in running_devices:
            try:
                self.backend.stop_device(device.device_id)
                success_count += 1
            except Exception as e:
                self.log(f"停止设备失败: {device.name}, 错误: {e}")
                fail_count += 1

        self.refresh_device_list()
        messagebox.showinfo("批量停止完成", f"成功: {success_count}个\n失败: {fail_count}个")

    def batch_memory_config(self):
        """批量配置内存"""
        if not self.devices:
            messagebox.showwarning("警告", "没有可配置的设备")
            return

        # 创建批量配置对话框
        dialog = tk.Toplevel(self.root)
        dialog.title("批量内存配置")
        dialog.geometry("600x400")
        dialog.transient(self.root)
        dialog.grab_set()

        # 设备选择
        select_frame = ttk.LabelFrame(dialog, text="选择设备", padding=10)
        select_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        # 创建复选框列表
        device_checkboxes = {}
        device_frame = ttk.Frame(select_frame)
        device_frame.pack(fill=tk.BOTH, expand=True)

        scrollbar = ttk.Scrollbar(device_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        device_list = tk.Listbox(device_frame, selectmode=tk.MULTIPLE, yscrollcommand=scrollbar.set)
        device_list.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.config(command=device_list.yview)

        for device_id, device in list(self.devices.items()):
            device_list.insert(tk.END, f"{device.name} ({device.device_type})")
            device_checkboxes[device_list.size() - 1] = device_id

        # 配置选项
        config_frame = ttk.LabelFrame(dialog, text="配置选项", padding=10)
        config_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Label(config_frame, text="配置模式:").grid(row=0, column=0, padx=5, pady=5)
        mode_var = tk.StringVar(value="全部设置为固定值")
        mode_combo = ttk.Combobox(config_frame, textvariable=mode_var, state="readonly")
        mode_combo['values'] = ["全部设置为固定值", "全部设置为递增", "全部设置为随机"]
        mode_combo.grid(row=0, column=1, padx=5, pady=5)

        ttk.Label(config_frame, text="设置值:").grid(row=1, column=0, padx=5, pady=5)
        value_var = tk.StringVar(value="0")
        value_entry = ttk.Entry(config_frame, textvariable=value_var)
        value_entry.grid(row=1, column=1, padx=5, pady=5)

        ttk.Label(config_frame, text="内存类型:").grid(row=2, column=0, padx=5, pady=5)
        mem_type_var = tk.StringVar(value="holdreg")
        mem_type_combo = ttk.Combobox(config_frame, textvariable=mem_type_var, state="readonly")
        mem_type_combo['values'] = [MemoryType.COILS, MemoryType.DISINPUT, MemoryType.HOLDREG, MemoryType.INPUTREG]
        mem_type_combo.grid(row=2, column=1, padx=5, pady=5)

        # 底部按钮
        btn_frame = ttk.Frame(dialog)
        btn_frame.pack(fill=tk.X, padx=10, pady=10)

        def apply_batch_config():
            selected_indices = device_list.curselection()
            if not selected_indices:
                messagebox.showwarning("警告", "请选择至少一个设备")
                return

            mem_type = mem_type_var.get()
            mode = mode_var.get()
            value_str = value_var.get()

            # 转换模式值
            mode_map = {
                "全部设置为固定值": 'fixed',
                "全部设置为递增": 'increment',
                "全部设置为随机": 'random'
            }
            mode_value = mode_map[mode]

            # 验证数值（固定值最终要打包进寄存器，必须落在 0-65535）
            try:
                value = int(value_str)
            except ValueError:
                messagebox.showerror("错误", "请输入有效的数值")
                return
            if not (0 <= value <= 65535):
                messagebox.showerror("错误", "设置值必须在0-65535之间")
                return

            success_count = 0
            fail_count = 0

            for idx in selected_indices:
                device_id = device_checkboxes[idx]
                device = self.devices.get(device_id)

                if device:
                    try:
                        # 更新内存配置（改的是前端副本，交回后端才生效）
                        config = self.backend.get_memory_config(device_id, mem_type)
                        config['mode'] = mode_value
                        config['value'] = value
                        self.backend.update_memory_config(
                            device_id, mem_type, config,
                            apply=self.backend.is_device_running(device_id) and
                            device.status != DeviceStatus.NOT_STARTED)

                        success_count += 1
                        # self.log(f"批量配置成功: {device.name}, {mem_type}={value}, mode={mode_value}")

                    except Exception as e:
                        self.log(f"批量配置失败: {device.name}, 错误: {e}")
                        fail_count += 1

            self.refresh_device_list()
            messagebox.showinfo("批量配置完成", f"成功: {success_count}个\n失败: {fail_count}个")
            dialog.destroy()

        ttk.Button(btn_frame, text="应用配置", command=apply_batch_config).pack(side=tk.RIGHT, padx=5)
        ttk.Button(btn_frame, text="取消", command=dialog.destroy).pack(side=tk.RIGHT, padx=5)

    def show_modify_params_dialog(self):
        """显示修改配置对话框（修改设备名称和响应延迟）"""
        if not self.selected_device_id:
            messagebox.showwarning("警告", "请先选择设备")
            return

        device = self.devices.get(self.selected_device_id)
        if not device:
            messagebox.showerror("错误", "设备不存在")
            return

        dialog = tk.Toplevel(self.root)
        dialog.title(f"修改配置 - {device.name}")
        dialog.geometry("400x250")
        dialog.transient(self.root)
        dialog.grab_set()

        # 设备名称
        name_frame = ttk.Frame(dialog)
        name_frame.pack(fill=tk.X, padx=10, pady=10)
        ttk.Label(name_frame, text="设备名称:").pack(side=tk.LEFT, padx=5)
        name_var = tk.StringVar(value=device.name)
        ttk.Entry(name_frame, textvariable=name_var, width=25).pack(side=tk.LEFT)

        # 响应延迟
        # 后端契约：device.response_delay 一律存秒，界面按毫秒显示/输入
        delay_frame = ttk.Frame(dialog)
        delay_frame.pack(fill=tk.X, padx=10, pady=10)
        ttk.Label(delay_frame, text="响应延迟(ms):").pack(side=tk.LEFT, padx=5)
        delay_ms = int(round(getattr(device, 'response_delay', 0.01) * 1000))
        delay_var = tk.StringVar(value=str(delay_ms))
        ttk.Entry(delay_frame, textvariable=delay_var, width=25).pack(side=tk.LEFT)

        # 进度条（本对话框局部使用，不复用创建对话框的实例属性 self.create_progress_*）
        progress_frame = ttk.LabelFrame(dialog, text="创建进度", padding=5)
        progress_frame.pack(fill=tk.X, padx=10, pady=5)

        progress_var = tk.DoubleVar(value=0)
        progress_bar = ttk.Progressbar(progress_frame, variable=progress_var, maximum=100, mode='determinate')
        progress_bar.pack(fill=tk.X, padx=5, pady=2)

        progress_label = ttk.Label(progress_frame, text="就绪")
        progress_label.pack(anchor=tk.W, padx=5)

        # 让变量随对话框存活，避免被 GC 后 Progressbar 悬空引用
        dialog._progress_var = progress_var

        # 按钮
        btn_frame = ttk.Frame(dialog)
        btn_frame.pack(fill=tk.X, padx=10, pady=10)

        def on_confirm():
            new_name = name_var.get().strip()
            new_delay = delay_var.get().strip()

            # 验证设备名称
            if not new_name:
                messagebox.showwarning("警告", "设备名称不能为空")
                return

            # 验证响应延迟
            try:
                new_delay_int = int(new_delay)
                if new_delay_int < 0 or new_delay_int > 10000:
                    messagebox.showwarning("警告", "响应延迟必须在0-10000ms之间")
                    return
            except ValueError:
                messagebox.showwarning("警告", "响应延迟必须是整数")
                return

            # 更新设备配置（改的是后端域对象，必须走接口）
            old_name = device.name
            # 后端契约：response_delay 一律存秒；界面输入是毫秒，这里换算后再传。
            # 响应延迟同时推给运行中的从站实例（由后端负责，前端不碰实例）
            try:
                self.backend.update_device_info(device.device_id, name=new_name,
                                                response_delay=new_delay_int / 1000.0)
            except Exception as e:
                self.log(f"修改设备配置失败: {device.name}, 错误: {e}")
                messagebox.showerror("错误", f"修改设备配置失败: {e}")
                return

            self.log(f"设备配置已修改: {old_name} -> {new_name}, 响应延迟: {new_delay}ms")
            self.refresh_device_list()
            self._display_device_info(device)
            dialog.destroy()

        ttk.Button(btn_frame, text="确定", command=on_confirm).pack(side=tk.RIGHT, padx=5)
        ttk.Button(btn_frame, text="取消", command=dialog.destroy).pack(side=tk.RIGHT, padx=5)

    def show_batch_operation_dialog(self):
        """显示批量操作对话框

        支持批量启动、停止、删除设备：
        - 批量启动：仅对"未启动"状态的设备
        - 批量停止：仅对已启动的设备（未通信/未获取IP/通信中）
        - 批量删除：仅对"未启动"状态的设备，静态IP设备会检查IP是否被其他设备使用
        """
        if not self.devices:
            messagebox.showwarning("警告", "没有可操作的设备")
            return

        dialog = tk.Toplevel(self.root)
        dialog.title("批量操作")
        dialog.geometry("800x500")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)

        # ========== 操作选择区域 ==========
        action_frame = ttk.LabelFrame(dialog, text="选择操作", padding=10)
        action_frame.pack(fill=tk.X, padx=10, pady=5)

        action_var = tk.StringVar(value="start")
        action_desc_var = tk.StringVar(value="仅显示未启动状态的设备")

        action_row = ttk.Frame(action_frame)
        action_row.pack(fill=tk.X)

        def on_action_change():
            action = action_var.get()
            if action == "start":
                action_desc_var.set("仅显示未启动状态的设备")
            elif action == "stop":
                action_desc_var.set("仅显示已启动（运行中）的设备")
            elif action == "delete":
                action_desc_var.set("仅显示未启动状态的设备")
            self._filter_batch_device_list(device_list, action_var.get(), device_map,
                                           filtered_label, select_all_btn_text)

        ttk.Radiobutton(action_row, text="启动设备", variable=action_var,
                        value="start", command=on_action_change).pack(side=tk.LEFT, padx=15)
        ttk.Radiobutton(action_row, text="停止设备", variable=action_var,
                        value="stop", command=on_action_change).pack(side=tk.LEFT, padx=15)
        ttk.Radiobutton(action_row, text="删除设备", variable=action_var,
                        value="delete", command=on_action_change).pack(side=tk.LEFT, padx=15)

        desc_label = ttk.Label(action_frame, textvariable=action_desc_var, foreground="gray")
        desc_label.pack(anchor=tk.W, pady=(5, 0))

        # ========== 设备选择区域 ==========
        select_frame = ttk.LabelFrame(dialog, text="选择设备", padding=10)
        select_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        # 设备列表Treeview
        list_frame = ttk.Frame(select_frame)
        list_frame.pack(fill=tk.BOTH, expand=True)

        scrollbar_y = ttk.Scrollbar(list_frame, orient=tk.VERTICAL)
        scrollbar_x = ttk.Scrollbar(list_frame, orient=tk.HORIZONTAL)

        columns = ('name', 'type', 'addr', 'port', 'status')
        device_list = ttk.Treeview(list_frame, columns=columns, show='headings',
                                   selectmode='extended', yscrollcommand=scrollbar_y.set,
                                   xscrollcommand=scrollbar_x.set)

        device_list.heading('name', text='设备名称')
        device_list.heading('type', text='类型')
        device_list.heading('addr', text='地址')
        device_list.heading('port', text='端口')
        device_list.heading('status', text='状态')

        device_list.column('name', width=150)
        device_list.column('type', width=80)
        device_list.column('addr', width=120)
        device_list.column('port', width=60)
        device_list.column('status', width=100)

        scrollbar_y.config(command=device_list.yview)
        scrollbar_x.config(command=device_list.xview)

        device_list.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar_y.pack(side=tk.RIGHT, fill=tk.Y)
        scrollbar_x.pack(side=tk.BOTTOM, fill=tk.X)

        # 设备映射：{tree_id: device}
        device_map = {}

        # ========== 统计信息栏 ==========
        stats_frame = ttk.Frame(select_frame)
        stats_frame.pack(fill=tk.X, pady=5)

        total_label = ttk.Label(stats_frame, text=f"总设备数: {len(self.devices)}")
        total_label.pack(side=tk.LEFT, padx=5)

        filtered_label = ttk.Label(stats_frame, text="可操作设备: 0", foreground="blue")
        filtered_label.pack(side=tk.LEFT, padx=5)

        selected_label = ttk.Label(stats_frame, text="已选择: 0", foreground="green")
        selected_label.pack(side=tk.LEFT, padx=5)

        # 全选/取消全选
        select_btn_frame = ttk.Frame(stats_frame)
        select_btn_frame.pack(side=tk.RIGHT)

        select_all_btn_text = tk.StringVar(value="全选")

        def update_selection_info():
            selected_count = len(device_list.selection())
            selectable_count = len(device_list.get_children())
            selected_label.config(text=f"已选择: {selected_count}")
            if selected_count == selectable_count and selectable_count > 0:
                select_all_btn_text.set(f"已全选({selectable_count})")
            else:
                select_all_btn_text.set("全选")

        def select_all():
            for item in device_list.get_children():
                device_list.selection_add(item)
            update_selection_info()

        def deselect_all():
            device_list.selection_remove(*device_list.selection())
            update_selection_info()

        select_all_btn = ttk.Button(select_btn_frame, textvariable=select_all_btn_text,
                                    command=select_all, width=12)
        select_all_btn.pack(side=tk.LEFT, padx=5, pady=2)

        deselect_all_btn = ttk.Button(select_btn_frame, text="取消全选",
                                      command=deselect_all, width=12)
        deselect_all_btn.pack(side=tk.LEFT, padx=5, pady=2)

        device_list.bind('<<TreeviewSelect>>', lambda event: update_selection_info())

        # ========== 按钮栏 ==========
        btn_frame = ttk.Frame(dialog)
        btn_frame.pack(fill=tk.X, padx=10, pady=10)

        # 进度条（执行时显示）
        progress_var = tk.DoubleVar(value=0)
        progress_bar = ttk.Progressbar(btn_frame, variable=progress_var, maximum=100)
        progress_label = ttk.Label(btn_frame, text="")
        progress_bar.pack(fill=tk.X, padx=5, pady=(0, 5))

        executing = [False]  # 防止重复点击
        dialog_closed = [False]  # 对话框已被关闭（后台线程回调据此放弃UI操作）

        def on_dialog_close():
            # 执行期间忽略关闭请求：后台线程的 after 回调还要操作本对话框的控件，
            # 此时销毁窗口会让回调打到已销毁的控件上（TclError）
            if executing[0]:
                return
            dialog_closed[0] = True
            dialog.destroy()

        dialog.protocol("WM_DELETE_WINDOW", on_dialog_close)

        def on_execute():
            selection = device_list.selection()
            if not selection:
                messagebox.showwarning("警告", "请选择至少一个设备")
                return

            if executing[0]:
                return

            action = action_var.get()
            if action == "start" and not self._require_interface_selected():
                return
            selected_devices = [device_map[tree_id] for tree_id in selection]

            # 二次确认
            action_name_map = {"start": "启动", "stop": "停止", "delete": "删除"}
            action_name = action_name_map[action]

            confirm_msg = f"确定要{action_name} {len(selected_devices)} 个设备吗？"
            if action == "delete":
                confirm_msg += "\n\n此操作不可撤销！"
            if not self._confirm_action(confirm_msg):
                return

            # 禁用按钮，显示进度
            executing[0] = True
            execute_btn.config(state='disabled')
            cancel_btn.config(state='disabled')
            progress_bar.pack(fill=tk.X, padx=5, pady=(0, 5))
            progress_label.pack(fill=tk.X, padx=5)
            progress_var.set(0)
            progress_label.config(text=f"正在执行{action_name}... 0/{len(selected_devices)}")

            def batch_worker():
                success_count = 0
                fail_count = 0
                skip_count = 0
                total = len(selected_devices)

                for i, device in enumerate(selected_devices):
                    try:
                        if action == "start":
                            if device.status == DeviceStatus.NOT_STARTED:
                                self._start_device(device)
                                success_count += 1
                            else:
                                self.log(f"跳过启动: {device.name}（状态: {device.status}）")
                                skip_count += 1
                        elif action == "stop":
                            if device.status != DeviceStatus.NOT_STARTED:
                                self._stop_device(device)
                                success_count += 1
                            else:
                                self.log(f"跳过停止: {device.name}（设备未启动）")
                                skip_count += 1
                        elif action == "delete":
                            if device.status != DeviceStatus.NOT_STARTED:
                                self.log(f"跳过删除: {device.name}（设备正在运行，请先停止）")
                                skip_count += 1
                            else:
                                self._delete_device(device)
                                success_count += 1
                    except Exception as e:
                        self.log(f"操作失败: {device.name}, 错误: {e}")
                        fail_count += 1

                    # 更新进度
                    progress = int((i + 1) / total * 100)

                    def _update_progress(p=progress, c=i + 1, t=total):
                        try:
                            if dialog_closed[0] or not dialog.winfo_exists():
                                return
                            progress_var.set(p)
                            progress_label.config(text=f"正在执行{action_name}... {c}/{t}")
                        except Exception:
                            pass  # 对话框已销毁时忽略

                    self._ui_post(_update_progress)

                # 操作完成，回到主线程更新UI
                def on_done():
                    executing[0] = False
                    try:
                        if not dialog_closed[0] and dialog.winfo_exists():
                            progress_label.config(text="")
                            progress_bar.pack_forget()
                            execute_btn.config(state='normal')
                            cancel_btn.config(state='normal')
                            # 刷新批量操作界面设备列表
                            self._filter_batch_device_list(device_list, action_var.get(), device_map,
                                                           filtered_label, select_all_btn_text)
                    except Exception:
                        pass  # 对话框已销毁时忽略
                    self.refresh_device_list()
                    messagebox.showinfo("批量操作完成",
                                        f"成功: {success_count}个\n失败: {fail_count}个\n跳过: {skip_count}个")

                self._ui_post(on_done)

            threading.Thread(target=batch_worker, daemon=True).start()

        execute_btn = ttk.Button(btn_frame, text="执行", command=on_execute)
        execute_btn.pack(side=tk.RIGHT, padx=5)
        cancel_btn = ttk.Button(btn_frame, text="取消", command=on_dialog_close)
        cancel_btn.pack(side=tk.RIGHT, padx=5)

        # 初始隐藏进度条
        progress_bar.pack_forget()
        progress_label.pack_forget()

        # 初始化：默认显示"启动"操作的可选设备
        self._filter_batch_device_list(device_list, action_var.get(), device_map,
                                       filtered_label, select_all_btn_text)

    def _filter_batch_device_list(self, device_list, action, device_map,
                                  filtered_label, select_all_btn_text):
        """根据操作类型过滤批量操作对话框中的设备列表

        - 启动：仅显示 NOT_STARTED 状态的设备
        - 停止：仅显示非 NOT_STARTED 状态的设备（未通信/未获取IP/通信中）
        - 删除：仅显示 NOT_STARTED 状态的设备
        """
        device_list.selection_remove(*device_list.selection())

        for item in device_list.get_children():
            device_list.delete(item)

        device_map.clear()

        for device_id, device in list(self.devices.items()):
            if action == "start":
                can_operate = (device.status == DeviceStatus.NOT_STARTED)
            elif action == "stop":
                can_operate = (device.status != DeviceStatus.NOT_STARTED)
            elif action == "delete":
                can_operate = (device.status == DeviceStatus.NOT_STARTED)
            else:
                can_operate = False

            if can_operate:
                tree_id = device_list.insert('', tk.END, values=(
                    device.name,
                    device.device_type,
                    device.addr,
                    str(device.port),
                    device.status
                ))
                device_map[tree_id] = device

        filtered_label.config(text=f"可操作设备: {len(device_list.get_children())}")
        select_all_btn_text.set("全选")
