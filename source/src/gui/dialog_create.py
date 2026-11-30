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

class CreateDialogMixin:

    def show_create_dialog(self):
        """显示创建设备对话框"""
        dialog = tk.Toplevel(self.root)
        dialog.title("批量创建设备")
        dialog.geometry("800x800")
        dialog.transient(self.root)
        dialog.grab_set()
        
        # 创建模式选择
        mode_frame = ttk.LabelFrame(dialog, text="创建模式", padding=10)
        mode_frame.pack(fill=tk.X, padx=10, pady=5)
        
        self.create_mode = tk.StringVar(value="1")

        ttk.Radiobutton(mode_frame, text="模式1: 同IP连续端口号", variable=self.create_mode, value="1", command=self._on_create_mode_change).pack(anchor=tk.W, pady=2)
        ttk.Radiobutton(mode_frame, text="模式2: 连续IP地址", variable=self.create_mode, value="2", command=self._on_create_mode_change).pack(anchor=tk.W, pady=2)
        ttk.Radiobutton(mode_frame, text="模式3: xml模版从站创建", variable=self.create_mode, value="3", command=self._on_create_mode_change).pack(anchor=tk.W, pady=2)
        
        # 基础配置
        base_frame = ttk.LabelFrame(dialog, text="基础配置", padding=10)
        base_frame.pack(fill=tk.X, padx=10, pady=5)
        
        # 设备数量
        ttk.Label(base_frame, text="设备数量:").grid(row=0, column=0, sticky=tk.W, pady=2)
        self.device_count = ttk.Entry(base_frame, width=20)
        self.device_count.insert(0, "5")
        self.device_count.grid(row=0, column=1, sticky=tk.W, pady=2)
        
        # 性能配置（响应延迟）
        ttk.Label(base_frame, text="响应延迟(ms):").grid(row=0, column=2, sticky=tk.W, pady=2, padx=(10, 0))
        self.response_delay = ttk.Entry(base_frame, width=20)
        self.response_delay.insert(0, "10")
        self.response_delay.grid(row=0, column=3, sticky=tk.W, pady=2)
        
        # 模式1参数
        self.mode1_frame = ttk.Frame(base_frame)
        self.mode1_frame.grid(row=1, column=0, columnspan=4, sticky=tk.W, pady=5)
        
        ttk.Label(self.mode1_frame, text="起始IP地址:").grid(row=0, column=0, sticky=tk.W, pady=2)
        self.start_ip = ttk.Entry(self.mode1_frame, width=20)
        self.start_ip.insert(0, "192.168.1.100")
        self.start_ip.grid(row=0, column=1, sticky=tk.W, pady=2)
        
        ttk.Label(self.mode1_frame, text="子网掩码:").grid(row=0, column=2, sticky=tk.W, pady=2, padx=(10, 0))
        self.subnet_mask_1 = ttk.Entry(self.mode1_frame, width=20)
        self.subnet_mask_1.insert(0, "255.255.255.0")
        self.subnet_mask_1.grid(row=0, column=3, sticky=tk.W, pady=2)
        
        ttk.Label(self.mode1_frame, text="起始端口号:").grid(row=1, column=0, sticky=tk.W, pady=2)
        self.start_port = ttk.Entry(self.mode1_frame, width=20)
        self.start_port.insert(0, "502")
        self.start_port.grid(row=1, column=1, sticky=tk.W, pady=2)
        
        # 模式2参数
        self.mode2_frame = ttk.Frame(base_frame)
        self.mode2_frame.grid(row=1, column=0, columnspan=4, sticky=tk.W, pady=5)  # 初始布局
        
        ttk.Label(self.mode2_frame, text="起始IP地址:").grid(row=0, column=0, sticky=tk.W, pady=2)
        self.start_ip_2 = ttk.Entry(self.mode2_frame, width=20)
        self.start_ip_2.insert(0, "192.168.1.2")
        self.start_ip_2.grid(row=0, column=1, sticky=tk.W, pady=2)
        
        ttk.Label(self.mode2_frame, text="子网掩码:").grid(row=0, column=2, sticky=tk.W, pady=2, padx=(10, 0))
        self.subnet_mask_2 = ttk.Entry(self.mode2_frame, width=20)
        self.subnet_mask_2.insert(0, "255.255.255.0")
        self.subnet_mask_2.grid(row=0, column=3, sticky=tk.W, pady=2)
        
        ttk.Label(self.mode2_frame, text="端口方式:").grid(row=1, column=0, sticky=tk.W, pady=2)
        self.port_mode = tk.StringVar(value="1")
        ttk.Radiobutton(self.mode2_frame, text="端口=50000+设备序号", variable=self.port_mode, value="1").grid(row=1, column=1, sticky=tk.W)
        ttk.Radiobutton(self.mode2_frame, text="固定端口", variable=self.port_mode, value="2").grid(row=2, column=1, sticky=tk.W)
        
        self.fixed_port = ttk.Entry(self.mode2_frame, width=20)
        self.fixed_port.insert(0, "502")
        self.fixed_port.grid(row=3, column=1, sticky=tk.W, pady=2)

        # 模式3参数（XML模板批量创建）
        self.mode3_frame = ttk.Frame(base_frame)
        self.mode3_frame.grid(row=1, column=0, columnspan=4, sticky=tk.W, pady=5)  # 初始布局

        # XML文件选择
        ttk.Label(self.mode3_frame, text="XML模板文件:").grid(row=0, column=0, sticky=tk.W, pady=2)
        self.xml_template_file = ttk.Entry(self.mode3_frame, width=25)
        self.xml_template_file.grid(row=0, column=1, sticky=tk.W, pady=2, padx=2)
        ttk.Button(self.mode3_frame, text="浏览", command=self._browse_xml_template).grid(row=0, column=2, sticky=tk.W, pady=2)

        # XML信息显示
        self.xml_info_label = ttk.Label(self.mode3_frame, text="未选择XML文件", foreground="gray")
        self.xml_info_label.grid(row=1, column=0, columnspan=4, sticky=tk.W, pady=5)

        # 设备名称前缀（从XML读取）
        ttk.Label(self.mode3_frame, text="设备名称前缀:").grid(row=2, column=0, sticky=tk.W, pady=2)
        self.device_name_prefix = ttk.Entry(self.mode3_frame, width=20)
        self.device_name_prefix.insert(0, "Device")
        self.device_name_prefix.grid(row=2, column=1, sticky=tk.W, pady=2)

        # 默认端口（固定502，不可修改）
        ttk.Label(self.mode3_frame, text="默认端口:").grid(row=3, column=0, sticky=tk.W, pady=2)
        self.default_port_3 = ttk.Entry(self.mode3_frame, width=20)
        self.default_port_3.insert(0, "502")
        self.default_port_3.config(state="disabled")
        self.default_port_3.grid(row=3, column=1, sticky=tk.W, pady=2)

        # 租约时间
        ttk.Label(self.mode3_frame, text="租约时间(秒):").grid(row=4, column=0, sticky=tk.W, pady=2)
        self.lease_time_3 = ttk.Entry(self.mode3_frame, width=20)
        self.lease_time_3.insert(0, "86400")
        self.lease_time_3.grid(row=4, column=1, sticky=tk.W, pady=2)

        # 续约模式
        ttk.Label(self.mode3_frame, text="续约模式:").grid(row=5, column=0, sticky=tk.W, pady=2)
        self.renew_mode_3 = ttk.Combobox(self.mode3_frame, width=18, state="readonly",
                                          values=["协议模式(RFC 2131)", "配置模式(GUI时间)"])
        self.renew_mode_3.current(0)
        self.renew_mode_3.grid(row=5, column=1, sticky=tk.W, pady=2)

        # 内存配置（仅模式1、2显示）
        self.mem_config_frame = ttk.LabelFrame(dialog, text="内存配置", padding=10)
        self.mem_config_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        # 创建Notebook分页
        self.mem_notebook = ttk.Notebook(self.mem_config_frame)
        self.mem_notebook.pack(fill=tk.BOTH, expand=True)

        # 创建4个标签页：线圈、离散输入、输入寄存器、保持寄存器
        self._create_coils_tab()
        self._create_disinput_tab()
        self._create_inputreg_tab()
        self._create_holdreg_tab()

        # 恢复默认值按钮
        ttk.Button(self.mem_config_frame, text="恢复默认值", command=self._restore_default_memory_config).pack(pady=5)
        
        # 进度条
        progress_frame = ttk.LabelFrame(dialog, text="创建进度", padding=5)
        progress_frame.pack(fill=tk.X, padx=10, pady=5)

        self.create_progress_var = tk.DoubleVar(value=0)
        self.create_progress_bar = ttk.Progressbar(progress_frame, variable=self.create_progress_var, maximum=100, mode='determinate')
        self.create_progress_bar.pack(fill=tk.X, padx=5, pady=2)

        self.create_progress_label = ttk.Label(progress_frame, text="就绪")
        self.create_progress_label.pack(anchor=tk.W, padx=5)

        # 按钮
        btn_frame = ttk.Frame(dialog)
        btn_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ttk.Button(btn_frame, text="创建", command=lambda: self.create_devices(dialog)).pack(side=tk.RIGHT, padx=5)
        ttk.Button(btn_frame, text="取消", command=dialog.destroy).pack(side=tk.RIGHT, padx=5)
        
        # 初始化显示
        self._on_create_mode_change()

    def _create_coils_tab(self):
        """创建线圈配置标签页"""
        frame = ttk.Frame(self.mem_notebook)
        self.mem_notebook.add(frame, text="线圈")

        ttk.Label(frame, text="线圈（地址00001-09999）", font=('', 10, 'bold')).pack(pady=(10, 5))

        # 数量
        count_frame = ttk.Frame(frame)
        count_frame.pack(fill=tk.X, pady=2)
        ttk.Label(count_frame, text="数量:").pack(side=tk.LEFT, padx=5)
        self.coils_count = ttk.Entry(count_frame, width=15)
        self.coils_count.insert(0, "10")
        self.coils_count.pack(side=tk.LEFT)

        # 变化模式
        mode_frame = ttk.Frame(frame)
        mode_frame.pack(fill=tk.X, pady=2)
        ttk.Label(mode_frame, text="变化模式:").pack(side=tk.LEFT, padx=5)
        self.coils_mode = ttk.Combobox(mode_frame, values=["固定值", "翻转值"], width=12, state="readonly")
        self.coils_mode.current(0)
        self.coils_mode.pack(side=tk.LEFT)
        self.coils_mode.bind("<<ComboboxSelected>>", lambda e: self._on_coil_mode_change())

        # 初始值
        value_frame = ttk.Frame(frame)
        value_frame.pack(fill=tk.X, pady=2)
        ttk.Label(value_frame, text="初始值:").pack(side=tk.LEFT, padx=5)
        self.coils_value = ttk.Entry(value_frame, width=15)
        self.coils_value.insert(0, "1")
        self.coils_value.pack(side=tk.LEFT)
        ttk.Label(value_frame, text="(仅固定值模式，0或1)", foreground="gray").pack(side=tk.LEFT, padx=5)

        # 翻转时间（仅翻转值模式）
        flip_time_frame = ttk.Frame(frame)
        flip_time_frame.pack(fill=tk.X, pady=2)
        ttk.Label(flip_time_frame, text="翻转时间(ms):").pack(side=tk.LEFT, padx=5)
        self.coils_flip_time = ttk.Entry(flip_time_frame, width=15)
        self.coils_flip_time.insert(0, "1000")
        self.coils_flip_time.pack(side=tk.LEFT)
        ttk.Label(flip_time_frame, text="(仅翻转值模式)", foreground="gray").pack(side=tk.LEFT, padx=5)

        # 初始化显示
        self._on_coil_mode_change()

    def _create_disinput_tab(self):
        """创建离散输入配置标签页"""
        frame = ttk.Frame(self.mem_notebook)
        self.mem_notebook.add(frame, text="离散输入")

        ttk.Label(frame, text="离散输入（地址10001-19999）", font=('', 10, 'bold')).pack(pady=(10, 5))

        # 数量
        count_frame = ttk.Frame(frame)
        count_frame.pack(fill=tk.X, pady=2)
        ttk.Label(count_frame, text="数量:").pack(side=tk.LEFT, padx=5)
        self.disinput_count = ttk.Entry(count_frame, width=15)
        self.disinput_count.insert(0, "10")
        self.disinput_count.pack(side=tk.LEFT)

        # 变化模式
        mode_frame = ttk.Frame(frame)
        mode_frame.pack(fill=tk.X, pady=2)
        ttk.Label(mode_frame, text="变化模式:").pack(side=tk.LEFT, padx=5)
        self.disinput_mode = ttk.Combobox(mode_frame, values=["固定值", "翻转值"], width=12, state="readonly")
        self.disinput_mode.current(0)
        self.disinput_mode.pack(side=tk.LEFT)
        self.disinput_mode.bind("<<ComboboxSelected>>", lambda e: self._on_disinput_mode_change())

        # 初始值
        value_frame = ttk.Frame(frame)
        value_frame.pack(fill=tk.X, pady=2)
        ttk.Label(value_frame, text="初始值:").pack(side=tk.LEFT, padx=5)
        self.disinput_value = ttk.Entry(value_frame, width=15)
        self.disinput_value.insert(0, "1")
        self.disinput_value.pack(side=tk.LEFT)
        ttk.Label(value_frame, text="(仅固定值模式，0或1)", foreground="gray").pack(side=tk.LEFT, padx=5)

        # 翻转时间（仅翻转值模式）
        flip_time_frame = ttk.Frame(frame)
        flip_time_frame.pack(fill=tk.X, pady=2)
        ttk.Label(flip_time_frame, text="翻转时间(ms):").pack(side=tk.LEFT, padx=5)
        self.disinput_flip_time = ttk.Entry(flip_time_frame, width=15)
        self.disinput_flip_time.insert(0, "1000")
        self.disinput_flip_time.pack(side=tk.LEFT)
        ttk.Label(flip_time_frame, text="(仅翻转值模式)", foreground="gray").pack(side=tk.LEFT, padx=5)

        # 初始化显示
        self._on_disinput_mode_change()

    def _create_inputreg_tab(self):
        """创建输入寄存器配置标签页"""
        frame = ttk.Frame(self.mem_notebook)
        self.mem_notebook.add(frame, text="输入寄存器")

        ttk.Label(frame, text="输入寄存器（地址30001-39999）", font=('', 10, 'bold')).pack(pady=(10, 5))

        # 数量
        count_frame = ttk.Frame(frame)
        count_frame.pack(fill=tk.X, pady=2)
        ttk.Label(count_frame, text="数量:").pack(side=tk.LEFT, padx=5)
        self.inputreg_count = ttk.Entry(count_frame, width=15)
        self.inputreg_count.insert(0, "10")
        self.inputreg_count.pack(side=tk.LEFT)

        # 变化模式
        mode_frame = ttk.Frame(frame)
        mode_frame.pack(fill=tk.X, pady=2)
        ttk.Label(mode_frame, text="变化模式:").pack(side=tk.LEFT, padx=5)
        self.inputreg_mode = ttk.Combobox(mode_frame, values=["固定值", "递增", "递减"], width=12, state="readonly")
        self.inputreg_mode.current(0)
        self.inputreg_mode.pack(side=tk.LEFT)
        self.inputreg_mode.bind("<<ComboboxSelected>>", lambda e: self._on_reg_mode_change())

        # 初始值
        value_frame = ttk.Frame(frame)
        value_frame.pack(fill=tk.X, pady=2)
        ttk.Label(value_frame, text="初始值:").pack(side=tk.LEFT, padx=5)
        self.inputreg_value = ttk.Entry(value_frame, width=15)
        self.inputreg_value.insert(0, "136")
        self.inputreg_value.pack(side=tk.LEFT)
        ttk.Label(value_frame, text="(固定值或递减模式，0-65535)", foreground="gray").pack(side=tk.LEFT, padx=5)

        # 范围设置（递增/递减模式）
        range_frame = ttk.Frame(frame)
        range_frame.pack(fill=tk.X, pady=2)
        ttk.Label(range_frame, text="最小值:").pack(side=tk.LEFT, padx=5)
        self.inputreg_min = ttk.Entry(range_frame, width=10)
        self.inputreg_min.insert(0, "0")
        self.inputreg_min.pack(side=tk.LEFT)
        ttk.Label(range_frame, text="最大值:").pack(side=tk.LEFT, padx=5)
        self.inputreg_max = ttk.Entry(range_frame, width=10)
        self.inputreg_max.insert(0, "65535")
        self.inputreg_max.pack(side=tk.LEFT)
        ttk.Label(range_frame, text="(递增/递减模式)", foreground="gray").pack(side=tk.LEFT, padx=5)

        # 变化间隔和步进（递增/递减模式）
        step_frame = ttk.Frame(frame)
        step_frame.pack(fill=tk.X, pady=2)
        ttk.Label(step_frame, text="变化间隔(ms):").pack(side=tk.LEFT, padx=5)
        self.inputreg_step = ttk.Entry(step_frame, width=10)
        self.inputreg_step.insert(0, "100")
        self.inputreg_step.pack(side=tk.LEFT)
        ttk.Label(step_frame, text="变化步进:").pack(side=tk.LEFT, padx=5)
        self.inputreg_increment = ttk.Entry(step_frame, width=10)
        self.inputreg_increment.insert(0, "1")
        self.inputreg_increment.pack(side=tk.LEFT)
        ttk.Label(step_frame, text="(递增/递减模式)", foreground="gray").pack(side=tk.LEFT, padx=5)

        # 初始化显示
        self._on_reg_mode_change()

    def _create_holdreg_tab(self):
        """创建保持寄存器配置标签页"""
        frame = ttk.Frame(self.mem_notebook)
        self.mem_notebook.add(frame, text="保持寄存器")

        ttk.Label(frame, text="保持寄存器（地址40001-49999）", font=('', 10, 'bold')).pack(pady=(10, 5))

        # 数量
        count_frame = ttk.Frame(frame)
        count_frame.pack(fill=tk.X, pady=2)
        ttk.Label(count_frame, text="数量:").pack(side=tk.LEFT, padx=5)
        self.holdreg_count = ttk.Entry(count_frame, width=15)
        self.holdreg_count.insert(0, "10")
        self.holdreg_count.pack(side=tk.LEFT)

        # 变化模式
        mode_frame = ttk.Frame(frame)
        mode_frame.pack(fill=tk.X, pady=2)
        ttk.Label(mode_frame, text="变化模式:").pack(side=tk.LEFT, padx=5)
        self.holdreg_mode = ttk.Combobox(mode_frame, values=["固定值", "递增", "递减"], width=12, state="readonly")
        self.holdreg_mode.current(0)
        self.holdreg_mode.pack(side=tk.LEFT)
        self.holdreg_mode.bind("<<ComboboxSelected>>", lambda e: self._on_holdreg_mode_change())

        # 初始值
        value_frame = ttk.Frame(frame)
        value_frame.pack(fill=tk.X, pady=2)
        ttk.Label(value_frame, text="初始值:").pack(side=tk.LEFT, padx=5)
        self.holdreg_value = ttk.Entry(value_frame, width=15)
        self.holdreg_value.insert(0, "136")
        self.holdreg_value.pack(side=tk.LEFT)
        ttk.Label(value_frame, text="(固定值或递减模式，0-65535)", foreground="gray").pack(side=tk.LEFT, padx=5)

        # 范围设置（递增/递减模式）
        range_frame = ttk.Frame(frame)
        range_frame.pack(fill=tk.X, pady=2)
        ttk.Label(range_frame, text="最小值:").pack(side=tk.LEFT, padx=5)
        self.holdreg_min = ttk.Entry(range_frame, width=10)
        self.holdreg_min.insert(0, "0")
        self.holdreg_min.pack(side=tk.LEFT)
        ttk.Label(range_frame, text="最大值:").pack(side=tk.LEFT, padx=5)
        self.holdreg_max = ttk.Entry(range_frame, width=10)
        self.holdreg_max.insert(0, "65535")
        self.holdreg_max.pack(side=tk.LEFT)
        ttk.Label(range_frame, text="(递增/递减模式)", foreground="gray").pack(side=tk.LEFT, padx=5)

        # 变化间隔和步进（递增/递减模式）
        step_frame = ttk.Frame(frame)
        step_frame.pack(fill=tk.X, pady=2)
        ttk.Label(step_frame, text="变化间隔(ms):").pack(side=tk.LEFT, padx=5)
        self.holdreg_step = ttk.Entry(step_frame, width=10)
        self.holdreg_step.insert(0, "100")
        self.holdreg_step.pack(side=tk.LEFT)
        ttk.Label(step_frame, text="变化步进:").pack(side=tk.LEFT, padx=5)
        self.holdreg_increment = ttk.Entry(step_frame, width=10)
        self.holdreg_increment.insert(0, "1")
        self.holdreg_increment.pack(side=tk.LEFT)
        ttk.Label(step_frame, text="(递增/递减模式)", foreground="gray").pack(side=tk.LEFT, padx=5)

        # 初始化显示
        self._on_holdreg_mode_change()

    def _on_coil_mode_change(self):
        """线圈变化模式改变时的处理"""
        mode = self.coils_mode.get()
        if mode == "固定值":
            self.coils_value.config(state="normal")
            self.coils_flip_time.config(state="disabled")
        elif mode == "翻转值":
            self.coils_value.config(state="disabled")
            self.coils_flip_time.config(state="normal")

    def _on_disinput_mode_change(self):
        """离散输入变化模式改变时的处理"""
        mode = self.disinput_mode.get()
        if mode == "固定值":
            self.disinput_value.config(state="normal")
            self.disinput_flip_time.config(state="disabled")
        elif mode == "翻转值":
            self.disinput_value.config(state="disabled")
            self.disinput_flip_time.config(state="normal")

    def _on_reg_mode_change(self):
        """输入寄存器变化模式改变时的处理"""
        mode = self.inputreg_mode.get()
        if mode == "固定值":
            self.inputreg_value.config(state="normal")
            self.inputreg_min.config(state="disabled")
            self.inputreg_max.config(state="disabled")
            self.inputreg_step.config(state="disabled")
            self.inputreg_increment.config(state="disabled")
        elif mode in ["递增", "递减"]:
            self.inputreg_value.config(state="disabled")
            self.inputreg_min.config(state="normal")
            self.inputreg_max.config(state="normal")
            self.inputreg_step.config(state="normal")
            self.inputreg_increment.config(state="normal")

    def _on_holdreg_mode_change(self):
        """保持寄存器变化模式改变时的处理"""
        mode = self.holdreg_mode.get()
        if mode == "固定值":
            self.holdreg_value.config(state="normal")
            self.holdreg_min.config(state="disabled")
            self.holdreg_max.config(state="disabled")
            self.holdreg_step.config(state="disabled")
            self.holdreg_increment.config(state="disabled")
        elif mode in ["递增", "递减"]:
            self.holdreg_value.config(state="disabled")
            self.holdreg_min.config(state="normal")
            self.holdreg_max.config(state="normal")
            self.holdreg_step.config(state="normal")
            self.holdreg_increment.config(state="normal")

    def _on_value_mode_change(self, value_entry, mode_text):
        """变化模式改变时的处理（兼容旧代码）"""
        if mode_text == "固定值":
            value_entry.config(state="normal")
        else:
            value_entry.config(state="disabled")

    def _restore_default_memory_config(self):
        """恢复内存配置为默认值"""
        # 恢复线圈
        self.coils_count.delete(0, tk.END)
        self.coils_count.insert(0, "10")
        self.coils_mode.current(0)
        self.coils_value.delete(0, tk.END)
        self.coils_value.insert(0, "1")
        self.coils_flip_time.delete(0, tk.END)
        self.coils_flip_time.insert(0, "1000")
        self._on_coil_mode_change()

        # 恢复离散输入
        self.disinput_count.delete(0, tk.END)
        self.disinput_count.insert(0, "10")
        self.disinput_mode.current(0)
        self.disinput_value.delete(0, tk.END)
        self.disinput_value.insert(0, "1")
        self.disinput_flip_time.delete(0, tk.END)
        self.disinput_flip_time.insert(0, "1000")
        self._on_disinput_mode_change()

        # 恢复输入寄存器
        self.inputreg_count.delete(0, tk.END)
        self.inputreg_count.insert(0, "10")
        self.inputreg_mode.current(0)
        self.inputreg_value.delete(0, tk.END)
        self.inputreg_value.insert(0, "136")
        self.inputreg_min.delete(0, tk.END)
        self.inputreg_min.insert(0, "0")
        self.inputreg_max.delete(0, tk.END)
        self.inputreg_max.insert(0, "65535")
        self._on_reg_mode_change()

        # 恢复保持寄存器
        self.holdreg_count.delete(0, tk.END)
        self.holdreg_count.insert(0, "10")
        self.holdreg_mode.current(0)
        self.holdreg_value.delete(0, tk.END)
        self.holdreg_value.insert(0, "136")
        self.holdreg_min.delete(0, tk.END)
        self.holdreg_min.insert(0, "0")
        self.holdreg_max.delete(0, tk.END)
        self.holdreg_max.insert(0, "65535")
        self._on_holdreg_mode_change()

    def _on_create_mode_change(self):
        """创建模式改变时的处理"""
        mode = self.create_mode.get()

        # 隐藏所有模式框
        self.mode1_frame.grid_forget()
        self.mode2_frame.grid_forget()
        self.mode3_frame.grid_forget()

        # 显示对应模式框
        if mode == "1":
            self.mode1_frame.grid(row=1, column=0, columnspan=4, sticky=tk.W, pady=5)
            # 模式1显示内存配置
            self.mem_config_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        elif mode == "2":
            self.mode2_frame.grid(row=1, column=0, columnspan=4, sticky=tk.W, pady=5)
            # 模式2显示内存配置
            self.mem_config_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        elif mode == "3":
            self.mode3_frame.grid(row=1, column=0, columnspan=4, sticky=tk.W, pady=5)
            # 模式3不显示内存配置（从XML创建）
            self.mem_config_frame.pack_forget()

    def _find_create_dialog(self):
        """找出当前打开的创建对话框（Toplevel）"""
        for widget in self.root.winfo_children():
            if isinstance(widget, tk.Toplevel):
                return widget
        return None

    def _close_create_dialog(self, dialog):
        """
        关闭创建对话框。

        背景：实测在创建 30 个设备后直接 `dialog.destroy()` 会间歇性触发
        tcl9tk90.dll 内的 0xC0000005（崩溃点在 tkinter destroy 帧里，源码运行也能复现）。
        这里的收尾顺序是刻意设计的：先释放 grab、再隐藏，最后逐个销毁子控件、
        再销毁窗口本身，每一步都留日志，便于把崩溃定位到具体控件。
        """
        try:
            dialog.grab_release()
        except Exception:                            # noqa: BLE001
            pass
        if os.environ.get('CM941SIM_DESTROY_LEGACY', '').strip():
            # 诊断对照：还原成原来的“直接 destroy”，用于测量崩溃率
            self._say("[销毁诊断] 走原始路径 dialog.destroy()")
            dialog.destroy()
            self._say("[销毁诊断] 原始 destroy 已返回")
            return
        try:
            dialog.withdraw()
        except Exception:                            # noqa: BLE001
            pass
        if os.environ.get('CM941SIM_DESTROY_BISECT', '').strip():
            # 诊断：逐个销毁子控件，崩溃时最后一条日志就是肇事控件
            for child in list(dialog.winfo_children()):
                self._say(f"[销毁诊断] 开始销毁子控件 {child} ({child.winfo_class()})")
                try:
                    child.destroy()
                except Exception as e:               # noqa: BLE001
                    self._say(f"[销毁诊断] 子控件销毁异常 {child}: {e}")
                self._say(f"[销毁诊断] 子控件已销毁 {child}")
        self._say("[销毁诊断] 开始销毁对话框")
        dialog.destroy()
        self._say("[销毁诊断] 对话框已销毁")

    def _get_memory_config(self):
        """获取并验证内存配置"""
        try:
            # 读取并验证线圈配置
            coils_count = int(self.coils_count.get())
            coils_mode = self._get_mode_value(self.coils_mode.get())
            coils_value = int(self.coils_value.get()) if coils_mode == 'fixed' else 0
            coils_flip_time = int(self.coils_flip_time.get()) if coils_mode == 'flip' else 1000

            if not (1 <= coils_count <= 2048):
                messagebox.showerror("错误", "线圈数量必须在1-2048之间")
                return None

            if coils_mode == 'fixed' and coils_value not in [0, 1]:
                messagebox.showerror("错误", "线圈初始值只能是0或1")
                return None

            if coils_mode == 'flip' and coils_flip_time <= 0:
                messagebox.showerror("错误", "线圈翻转时间必须大于0")
                return None

            # 读取并验证离散输入配置
            disinput_count = int(self.disinput_count.get())
            disinput_mode = self._get_mode_value(self.disinput_mode.get())
            disinput_value = int(self.disinput_value.get()) if disinput_mode == 'fixed' else 0
            disinput_flip_time = int(self.disinput_flip_time.get()) if disinput_mode == 'flip' else 1000

            if not (1 <= disinput_count <= 2048):
                messagebox.showerror("错误", "离散输入数量必须在1-2048之间")
                return None

            if disinput_mode == 'fixed' and disinput_value not in [0, 1]:
                messagebox.showerror("错误", "离散输入初始值只能是0或1")
                return None

            if disinput_mode == 'flip' and disinput_flip_time <= 0:
                messagebox.showerror("错误", "离散输入翻转时间必须大于0")
                return None

            # 读取并验证保持寄存器配置
            holdreg_count = int(self.holdreg_count.get())
            holdreg_mode = self._get_mode_value(self.holdreg_mode.get())
            holdreg_value = int(self.holdreg_value.get()) if holdreg_mode == 'fixed' else 0
            holdreg_min = int(self.holdreg_min.get()) if holdreg_mode in ['increment', 'decrement'] else 0
            holdreg_max = int(self.holdreg_max.get()) if holdreg_mode in ['increment', 'decrement'] else 65535
            holdreg_step = int(self.holdreg_step.get()) if holdreg_mode in ['increment', 'decrement'] else 100
            holdreg_increment = int(self.holdreg_increment.get()) if holdreg_mode in ['increment', 'decrement'] else 1

            if not (1 <= holdreg_count <= 2048):
                messagebox.showerror("错误", "保持寄存器数量必须在1-2048之间")
                return None

            if holdreg_mode == 'fixed' and not (0 <= holdreg_value <= 65535):
                messagebox.showerror("错误", "保持寄存器初始值必须在0-65535之间")
                return None

            if holdreg_mode in ['increment', 'decrement']:
                if holdreg_min >= holdreg_max:
                    messagebox.showerror("错误", "保持寄存器最小值必须小于最大值")
                    return None
                if not (0 <= holdreg_min < 65536 and 0 <= holdreg_max < 65536):
                    messagebox.showerror("错误", "保持寄存器范围必须在0-65535之间")
                    return None
                if holdreg_step <= 0:
                    messagebox.showerror("错误", "保持寄存器变化间隔必须大于0")
                    return None
                if holdreg_increment <= 0:
                    messagebox.showerror("错误", "保持寄存器变化步进必须大于0")
                    return None

            # 读取并验证输入寄存器配置
            inputreg_count = int(self.inputreg_count.get())
            inputreg_mode = self._get_mode_value(self.inputreg_mode.get())
            inputreg_value = int(self.inputreg_value.get()) if inputreg_mode == 'fixed' else 0
            inputreg_min = int(self.inputreg_min.get()) if inputreg_mode in ['increment', 'decrement'] else 0
            inputreg_max = int(self.inputreg_max.get()) if inputreg_mode in ['increment', 'decrement'] else 65535
            inputreg_step = int(self.inputreg_step.get()) if inputreg_mode in ['increment', 'decrement'] else 100
            inputreg_increment = int(self.inputreg_increment.get()) if inputreg_mode in ['increment', 'decrement'] else 1

            if not (1 <= inputreg_count <= 2048):
                messagebox.showerror("错误", "输入寄存器数量必须在1-2048之间")
                return None

            if inputreg_mode == 'fixed' and not (0 <= inputreg_value <= 65535):
                messagebox.showerror("错误", "输入寄存器初始值必须在0-65535之间")
                return None

            if inputreg_mode in ['increment', 'decrement']:
                if inputreg_min >= inputreg_max:
                    messagebox.showerror("错误", "输入寄存器最小值必须小于最大值")
                    return None
                if not (0 <= inputreg_min < 65536 and 0 <= inputreg_max < 65536):
                    messagebox.showerror("错误", "输入寄存器范围必须在0-65535之间")
                    return None
                if inputreg_step <= 0:
                    messagebox.showerror("错误", "输入寄存器变化间隔必须大于0")
                    return None
                if inputreg_increment <= 0:
                    messagebox.showerror("错误", "输入寄存器变化步进必须大于0")
                    return None

            # 返回内存配置
            return {
                MemoryType.COILS: {'count': coils_count, 'mode': coils_mode, 'value': coils_value, 'flip_time': coils_flip_time},
                MemoryType.DISINPUT: {'count': disinput_count, 'mode': disinput_mode, 'value': disinput_value, 'flip_time': disinput_flip_time},
                MemoryType.HOLDREG: {'count': holdreg_count, 'mode': holdreg_mode, 'value': holdreg_value, 'min': holdreg_min, 'max': holdreg_max, 'step': holdreg_step, 'increment': holdreg_increment},
                MemoryType.INPUTREG: {'count': inputreg_count, 'mode': inputreg_mode, 'value': inputreg_value, 'min': inputreg_min, 'max': inputreg_max, 'step': inputreg_step, 'increment': inputreg_increment}
            }
        except ValueError as e:
            messagebox.showerror("错误", f"内存配置参数错误: {e}")
            return None

    def _create_mode1_devices(self, num, response_delay, subnet_mask, memory_config):
        """创建模式1设备（同IP连续端口）"""
        # 获取全局网卡配置
        interface = self.global_interface_var.get().strip()
        if not interface:
            messagebox.showerror("错误", "请先在全局配置中选择网卡")
            return False

        addr = self.start_ip.get()
        start_port = int(self.start_port.get())

        # 端口范围校验：单端口 1-65535，批量连续端口整体不得越界
        if not (1 <= start_port <= 65535):
            messagebox.showerror("错误", "起始端口号必须在1-65535之间")
            return False
        if start_port + num - 1 > 65535:
            messagebox.showerror("错误", f"端口范围 {start_port}-{start_port + num - 1} 超出上限65535，请减小起始端口或设备数量")
            return False

        # 构建确认信息
        config_info = f"IP地址: {addr}\n子网掩码: {subnet_mask}\n端口范围: {start_port}-{start_port+num-1}"
        config_info += f"\n\n内存配置:\n"

        # 线圈配置
        coils_config = memory_config[MemoryType.COILS]
        coils_mode_display = self._get_mode_display(coils_config['mode'])
        coils_info = f"线圈: {coils_config['count']}个 ({coils_mode_display}"
        if coils_config['mode'] == 'fixed':
            coils_info += f", 初始值={coils_config['value']}"
        elif coils_config['mode'] == 'flip':
            coils_info += f", 翻转时间={coils_config['flip_time']}ms"
        coils_info += ")\n"
        config_info += coils_info

        # 离散输入配置
        disinput_config = memory_config[MemoryType.DISINPUT]
        disinput_mode_display = self._get_mode_display(disinput_config['mode'])
        disinput_info = f"离散输入: {disinput_config['count']}个 ({disinput_mode_display}"
        if disinput_config['mode'] == 'fixed':
            disinput_info += f", 初始值={disinput_config['value']}"
        elif disinput_config['mode'] == 'flip':
            disinput_info += f", 翻转时间={disinput_config['flip_time']}ms"
        disinput_info += ")\n"
        config_info += disinput_info

        # 保持寄存器配置
        holdreg_config = memory_config[MemoryType.HOLDREG]
        holdreg_mode_display = self._get_mode_display(holdreg_config['mode'])
        holdreg_info = f"保持寄存器: {holdreg_config['count']}个 ({holdreg_mode_display}"
        if holdreg_config['mode'] == 'fixed':
            holdreg_info += f", 初始值={holdreg_config['value']}"
        elif holdreg_config['mode'] in ['increment', 'decrement']:
            holdreg_info += f", 范围={holdreg_config['min']}-{holdreg_config['max']}, 间隔={holdreg_config['step']}ms, 步进={holdreg_config['increment']}"
        holdreg_info += ")\n"
        config_info += holdreg_info

        # 输入寄存器配置
        inputreg_config = memory_config[MemoryType.INPUTREG]
        inputreg_mode_display = self._get_mode_display(inputreg_config['mode'])
        inputreg_info = f"输入寄存器: {inputreg_config['count']}个 ({inputreg_mode_display}"
        if inputreg_config['mode'] == 'fixed':
            inputreg_info += f", 初始值={inputreg_config['value']}"
        elif inputreg_config['mode'] in ['increment', 'decrement']:
            inputreg_info += f", 范围={inputreg_config['min']}-{inputreg_config['max']}, 间隔={inputreg_config['step']}ms, 步进={inputreg_config['increment']}"
        inputreg_info += ")"
        config_info += inputreg_info

        if not self._confirm_action(f"确定要创建 {num} 个设备吗？\n{config_info}"):
            return False

        # 检查并添加IP到网卡
        if not self._add_ip_to_interface(interface, addr, subnet_mask):
            messagebox.showerror("错误", f"无法将IP地址 {addr} 添加到网卡 {interface}")
            return False

        self.create_progress_label.config(text=f"正在创建模式1设备...")

        success_count = 0
        for i in range(num):
            port = start_port + i
            device_id = f"{addr}:{port}"

            if device_id in self.devices:
                self.log(f"设备已存在: {device_id}")
                continue

            # 设备对象由后端按接口创建（含内存初始化），前端不再自己 new
            self.backend.create_static_device(
                addr=addr, port=port, name=f"Device-{i+1}", memory_config=memory_config,
                interface=interface, response_delay=response_delay, subnet_mask=subnet_mask)
            # self.log(f"创建设备: {device_id} (静态IP, 响应延迟={response_delay*1000}ms)")
            success_count += 1

            # 更新进度条
            progress = (i + 1) / num * 100
            self.create_progress_var.set(progress)
            self.create_progress_label.config(text=f"正在创建模式1设备... ({success_count}/{num})")
            self.create_progress_bar.update_idletasks()

        self.create_progress_var.set(100)
        if success_count == 0:
            # 一台都没建成（通常是 IP:端口 已全部存在）：留窗提示（return False），
            # 不静默关窗让用户误以为创建成功
            self.create_progress_label.config(text=f"模式1创建失败: 0/{num} 个设备（IP:端口可能已全部存在）")
            return False
        self.create_progress_label.config(text=f"模式1创建完成: {success_count}/{num} 个设备")

        return True

    def _create_mode2_devices(self, num, response_delay, subnet_mask, memory_config):
        """创建模式2设备（连续IP，基于子网掩码跨字节递增）"""
        import ipaddress
        # 获取全局网卡配置
        interface = self.global_interface_var.get().strip()
        if not interface:
            messagebox.showerror("错误", "请先在全局配置中选择网卡")
            return False

        # 模式2 会往网卡加 IP：若这网卡还是 DHCP 获取地址，先明确警告一句
        # （确认网卡时已弹过提示，这里再记一条日志，便于事后对时间线）
        try:
            if self.backend.interface_uses_dhcp(interface):
                self.log(f"警告: 网卡 {interface} 仍是 DHCP 获取地址 —— "
                         f"添加静态 IP 会把当前租约地址顶掉，建议先固定为静态再建静态设备")
        except Exception as e:                       # noqa: BLE001
            self.log(f"查询网卡是否 DHCP 失败: {e}")

        start_ip = self.start_ip_2.get()

        # 使用ipaddress模块解析子网，正确计算可用IP范围
        try:
            network = ipaddress.IPv4Network(f"{start_ip}/{subnet_mask}", strict=False)
        except ValueError:
            messagebox.showerror("错误", "IP地址或子网掩码格式错误")
            return False

        start_ip_obj = ipaddress.IPv4Address(start_ip)
        start_int = int(start_ip_obj)
        network_int = int(network.network_address)
        broadcast_int = int(network.broadcast_address)

        # 起始IP不能是网络地址或广播地址
        if start_int <= network_int or start_int >= broadcast_int:
            messagebox.showerror("错误", f"起始IP {start_ip} 不能是网络地址({network.network_address})或广播地址({network.broadcast_address})")
            return False

        # 基于子网掩码和起始IP计算实际可用数量
        max_by_subnet = broadcast_int - start_int  # broadcast地址本身不可用
        MAX_DEVICES = 1024
        max_available = min(max_by_subnet, MAX_DEVICES)

        if num > max_available:
            messagebox.showerror("错误", f"当前子网掩码({subnet_mask})和起始IP({start_ip})下最多可创建{max_available}个设备")
            return False

        if self.port_mode.get() == "1":
            port_mode = "dynamic"
            fixed_port = None
        else:
            port_mode = "fixed"
            fixed_port = int(self.fixed_port.get())
            if not (1 <= fixed_port <= 65535):
                messagebox.showerror("错误", "固定端口号必须在1-65535之间")
                return False

        # 计算结束IP用于显示
        end_ip = str(ipaddress.IPv4Address(start_int + num - 1))

        # 构建确认信息
        config_info = f"IP范围: {start_ip} - {end_ip}\n子网掩码: {subnet_mask} (子网: {network})"
        if port_mode == "dynamic":
            config_info += f"\n端口模式: 动态（端口=50000+序号）"
        else:
            config_info += f"\n端口模式: 固定（端口={fixed_port}）"
        config_info += f"\n\n内存配置:\n"

        # 线圈配置
        coils_config = memory_config[MemoryType.COILS]
        coils_mode_display = self._get_mode_display(coils_config['mode'])
        coils_info = f"线圈: {coils_config['count']}个 ({coils_mode_display}"
        if coils_config['mode'] == 'fixed':
            coils_info += f", 初始值={coils_config['value']}"
        elif coils_config['mode'] == 'flip':
            coils_info += f", 翻转时间={coils_config['flip_time']}ms"
        coils_info += ")\n"
        config_info += coils_info

        # 离散输入配置
        disinput_config = memory_config[MemoryType.DISINPUT]
        disinput_mode_display = self._get_mode_display(disinput_config['mode'])
        disinput_info = f"离散输入: {disinput_config['count']}个 ({disinput_mode_display}"
        if disinput_config['mode'] == 'fixed':
            disinput_info += f", 初始值={disinput_config['value']}"
        elif disinput_config['mode'] == 'flip':
            disinput_info += f", 翻转时间={disinput_config['flip_time']}ms"
        disinput_info += ")\n"
        config_info += disinput_info

        # 保持寄存器配置
        holdreg_config = memory_config[MemoryType.HOLDREG]
        holdreg_mode_display = self._get_mode_display(holdreg_config['mode'])
        holdreg_info = f"保持寄存器: {holdreg_config['count']}个 ({holdreg_mode_display}"
        if holdreg_config['mode'] == 'fixed':
            holdreg_info += f", 初始值={holdreg_config['value']}"
        elif holdreg_config['mode'] in ['increment', 'decrement']:
            holdreg_info += f", 范围={holdreg_config['min']}-{holdreg_config['max']}, 间隔={holdreg_config['step']}ms, 步进={holdreg_config['increment']}"
        holdreg_info += ")\n"
        config_info += holdreg_info

        # 输入寄存器配置
        inputreg_config = memory_config[MemoryType.INPUTREG]
        inputreg_mode_display = self._get_mode_display(inputreg_config['mode'])
        inputreg_info = f"输入寄存器: {inputreg_config['count']}个 ({inputreg_mode_display}"
        if inputreg_config['mode'] == 'fixed':
            inputreg_info += f", 初始值={inputreg_config['value']}"
        elif inputreg_config['mode'] in ['increment', 'decrement']:
            inputreg_info += f", 范围={inputreg_config['min']}-{inputreg_config['max']}, 间隔={inputreg_config['step']}ms, 步进={inputreg_config['increment']}"
        inputreg_info += ")"
        config_info += inputreg_info

        if not self._confirm_action(f"确定要创建 {num} 个设备吗？\n{config_info}"):
            return False

        self.create_progress_label.config(text=f"正在创建模式2设备...")

        success_count = 0
        skipped_count = 0
        offset = 0
        # 连续失败上限：_add_ip_to_interface 失败通常不是"这个地址不行"，而是整条链路不行
        # （最典型是没有管理员权限）。没有这个上限时循环会一路推进到子网广播地址才退出，
        # 大子网（如 /8）下要迭代上千万次、写同样多行日志，界面直接卡死（审查发现12）。
        max_fail_streak = 5
        fail_streak = 0
        aborted = False
        while success_count < num:
            ip_int = start_int + offset
            # 超出子网广播地址则停止
            if ip_int >= broadcast_int:
                break
            addr = str(ipaddress.IPv4Address(ip_int))

            # 跳过主机号为.1（网关）和.255（广播）的IP
            last_octet = ip_int & 0xFF
            if last_octet == 1 or last_octet == 255:
                skipped_count += 1
                offset += 1
                continue

            if port_mode == "dynamic":
                port = 50000 + offset
                # 动态端口越界：截断创建并提示（正常子网规模下不会触发）
                if port > 65535:
                    self.log(f"动态端口超过65535，停止创建（已创建{success_count}个）")
                    break
            else:
                port = fixed_port

            device_id = f"{addr}:{port}"

            if device_id in self.devices:
                self.log(f"设备已存在: {device_id}")
                offset += 1
                continue

            # 进度面包屑：崩溃/卡死时能从日志看出走到第几台（每 10 台记一条，不刷屏）
            if success_count and success_count % 10 == 0:
                self.log(f"模式2创建进度: 已成功 {success_count}/{num}（当前 {addr}）")

            # 检查并添加IP到网卡
            if not self._add_ip_to_interface(interface, addr, subnet_mask):
                fail_streak += 1
                self.log(f"无法将IP地址 {addr} 添加到网卡 {interface}（连续失败 {fail_streak} 次）")
                offset += 1
                if fail_streak >= max_fail_streak:
                    aborted = True
                    self.log(f"连续 {max_fail_streak} 次添加 IP 失败，已停止创建"
                             f"（成功 {success_count}/{num}）—— 请确认程序以管理员身份运行后重试")
                    break
                continue
            fail_streak = 0

            # 设备对象由后端按接口创建（含内存初始化），前端不再自己 new
            self.backend.create_static_device(
                addr=addr, port=port, name=f"Device-{success_count+1}", memory_config=memory_config,
                interface=interface, response_delay=response_delay, subnet_mask=subnet_mask)
            # self.log(f"创建设备: {device_id} (静态IP, 响应延迟={response_delay*1000}ms)")
            success_count += 1
            offset += 1

            # 更新进度条
            progress = success_count / num * 100
            self.create_progress_var.set(progress)
            self.create_progress_label.config(text=f"正在创建模式2设备... ({success_count}/{num})")
            self.create_progress_bar.update_idletasks()

        self.create_progress_var.set(100)
        skip_info = f"，跳过{skipped_count}个（主机号.1/.255）" if skipped_count else ""
        if aborted:
            # 中止属于失败：留窗（return False）让用户能看到中止原因，
            # 与模式1加 IP 失败的行为一致，不能静默关窗
            self.create_progress_label.config(
                text=f"模式2创建中止: {success_count}/{num} 个设备（添加 IP 连续失败）{skip_info}")
            return False
        if success_count == 0:
            # 一台都没建成（地址已全部存在等）：同样留窗提示，不静默关窗
            self.create_progress_label.config(text=f"模式2创建失败: 0/{num} 个设备（地址可能已全部存在）{skip_info}")
            return False
        self.create_progress_label.config(text=f"模式2创建完成: {success_count}/{num} 个设备{skip_info}")

        return True

    def _browse_xml_template(self):
        """浏览XML模板文件"""
        filepath = filedialog.askopenfilename(
            filetypes=[("XML文件", "*.xml"), ("所有文件", "*.*")],
            initialdir=get_data_dir("xml文件信息")
        )

        if not filepath:
            return

        self.xml_template_file.delete(0, tk.END)
        self.xml_template_file.insert(0, filepath)

        # 尝试解析XML并显示信息
        try:
            # self.log(f"正在解析XML文件: {filepath}")
            config = self.backend.import_device_config_from_xml(filepath)

            if config and 'device_info' in config:
                device_info = config['device_info']
                attr_count = len(config.get('attributes', []))

                # 显示NIICAFileHeader字段
                version = device_info.get('version', 'N/A')
                revison = device_info.get('revison', 'N/A')
                creator = device_info.get('creator', 'N/A')

                self.xml_info_label.config(
                    text=f"Version: {version}\nRevison: {revison}\nCreator: {creator}",
                    foreground="black"
                )

                # 如果XML中有设备名称，自动填充设备名称前缀
                if 'device_name' in device_info and device_info['device_name']:
                    device_name = device_info['device_name']
                    # 将设备名称转换为纯ASCII字符
                    name_prefix = to_ascii_device_name(device_name)
                    self.device_name_prefix.delete(0, tk.END)
                    self.device_name_prefix.insert(0, name_prefix)
                    self.log(f"设备名称已转换为ASCII格式: {name_prefix}")

                self.xml_config = config  # 保存XML配置
                # self.log(f"XML解析成功: {attr_count}个属性")
            else:
                self.xml_info_label.config(text="XML解析失败或格式不正确", foreground="red")
                self.log(f"XML解析失败: 缺少device_info")
                self.xml_config = None
        except FileNotFoundError as e:
            self.xml_info_label.config(text=f"文件未找到: {str(e)}", foreground="red")
            self.log(f"XML导入失败: 文件未找到 - {e}")
            self.xml_config = None
        except Exception as e:
            self.xml_info_label.config(text=f"XML解析错误: {str(e)}", foreground="red")
            self.log(f"XML导入失败: {e}")
            import traceback
            self.log(traceback.format_exc())
            self.xml_config = None

    def _calculate_memory_from_xml(self, xml_config):
        """委托给后端 core.memory_service（逻辑已搬迁，见 core/ 对应模块）"""
        return self.backend.memory_config_from_xml(xml_config)

    def _init_device_memory(self, device):
        """委托给后端 core.memory_service（逻辑已搬迁，见 core/ 对应模块）"""
        return self.backend.ensure_device_memory(device.device_id)

    def _create_mode3_from_xml_devices(self, num, response_delay):
        """创建模式3设备（从XML模板批量创建DHCP设备）"""
        # 获取全局网卡配置
        interface = self.global_interface_var.get().strip()
        if not interface:
            messagebox.showerror("错误", "请先在全局配置中选择网卡")
            return False

        xml_file = self.xml_template_file.get().strip()
        device_name_prefix = self.device_name_prefix.get().strip()
        default_port = 502  # DHCP设备的ModbusTCP通信端口固定为502
        # 租约时间校验：0/负数会原样写进 DHCP offer，没有意义，拒绝创建
        try:
            lease_time = int(self.lease_time_3.get())
        except ValueError:
            messagebox.showerror("错误", "租约时间必须是整数")
            return False
        if lease_time < 1:
            messagebox.showerror("错误", "租约时间必须大于等于1秒")
            return False
        # 解析续约模式
        renew_mode = 'protocol' if self.renew_mode_3.current() == 0 else 'config'

        # 检查是否选择了XML文件
        if not xml_file:
            messagebox.showerror("错误", "请先选择XML模板文件")
            return False

        # 检查XML配置是否已加载
        if not hasattr(self, 'xml_config') or not self.xml_config:
            messagebox.showerror("错误", "XML配置未加载，请重新选择文件")
            return False

        # 从XML配置计算内存需求
        memory_config = self._calculate_memory_from_xml(self.xml_config)

        if not self._confirm_action(f"确定要创建 {num} 个DHCP设备吗？\nXML模板: {xml_file}\n接口: {interface}\n名称前缀: {device_name_prefix}\n默认端口: {default_port}\n续约模式: {'协议模式' if renew_mode == 'protocol' else '配置模式'}\n响应延迟: {response_delay*1000}ms"):
            return False

        # 获取XML配置中的设备信息
        device_info = self.xml_config.get('device_info', {})
        device_type_name = device_info.get('device_type_name', 'Unknown')

        # self.log(f"开始批量创建DHCP设备，类型: {device_type_name}")

        self.create_progress_label.config(text=f"正在创建模式3 DHCP设备...")

        success_count = 0
        for i in range(num):
            # 自动生成MAC地址
            mac = self.backend.generate_mac()
            # 所有DHCP设备都使用502端口进行ModbusTCP通信
            port = default_port

            # 生成设备名称（前缀 + 4位数字）
            # 注意：device_name_prefix已经在XML导入时转换为ASCII格式
            if device_name_prefix:
                # device_name_prefix已经是ASCII格式，直接使用
                base_name = device_name_prefix[:12]  # 确保前缀不超过12个字符
                name = f"{base_name}{i:04d}"
            else:
                name = f"Device{i:04d}"

            # 确保设备名称不超过16个字符
            if len(name) > 16:
                name = name[:16]

            device_id = f"{interface}:{mac}:{port}"

            if device_id in self.devices:
                self.log(f"设备已存在: {device_id}")
                continue

            # 设备对象由后端按接口创建（含 XML 内存计算与初始化）
            self.backend.create_dhcp_device(
                name=name, interface=interface, port=port, mac=mac,
                lease_time=lease_time, renew_mode=renew_mode,
                response_delay=response_delay, xml_config=self.xml_config,
                memory_config=memory_config)
            # self.log(f"创建设备: {device_id} (DHCP, 类型={device_type_name}, MAC={mac}, 租约={lease_time}秒, 续约={'协议' if renew_mode == 'protocol' else '配置'}, 响应延迟={response_delay*1000}ms)")
            success_count += 1

            # 更新进度条
            progress = (i + 1) / num * 100
            self.create_progress_var.set(progress)
            self.create_progress_label.config(text=f"正在创建模式3 DHCP设备... ({success_count}/{num})")
            self.create_progress_bar.update_idletasks()

        self.create_progress_var.set(100)
        self.create_progress_label.config(text=f"模式3创建完成: {success_count}/{num} 个设备")

        self.log(f"批量创建完成: 成功创建 {success_count}/{num} 个设备")

        return True
