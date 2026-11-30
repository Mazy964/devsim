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

class LogViewMixin:

    def _init_logging(self):
        """
        初始化日志

        优化点（对照《优化建议.md》P0-1）：
        1. 界面日志框不再自己 open/append 日志文件，统一交给 sim_logger：
           单一数据源、按大小轮转、退出时刷盘（原来每写一行日志就 open/close 一次文件，
           且和 sim_logger 各写各自的 cm941sim.log）；
        2. 日志框限制最大行数，避免长时间运行把界面拖死。
        """
        try:
            logger.set_ui_sink(self._append_log_text)
        except Exception as e:
            logger.error(f"注册日志界面回调失败: {e}")

    def _append_log_text(self, log_message):
        """把一行日志追加到界面日志框（由 sim_logger 回调，可能来自任意线程）"""
        try:
            # 先切回主线程再碰控件：Tk 调用只允许在主线程执行
            self._ui_post(self._append_log_text_in_main, log_message)
        except Exception:
            pass  # 窗口已关闭时忽略

    @staticmethod
    def _log_level_of(message):
        if 'ERROR' in message or '错误:' in message or '失败:' in message:
            return 'e'
        if 'WARNING' in message or '警告' in message:
            return 'w'
        return 'i'

    def _log_passes_filter(self, level, message):
        lv = self._log_level_var.get()
        if lv == "WARNING+" and level == 'i':
            return False
        if lv == "仅 ERROR" and level != 'e':
            return False
        kw = (self._log_kw_var.get() or "").strip().lower()
        if kw and kw not in message.lower():
            return False
        return True

    def _toggle_log_pause(self):
        self._log_paused = not self._log_paused
        self._log_pause_btn.config(text="▶ 继续滚动" if self._log_paused else "⏸ 暂停滚动")
        if not self._log_paused:
            self.log_text.see(tk.END)

    def _rerender_log(self):
        """按当前级别/关键字过滤重绘日志框（缓冲是唯一的全量数据源）"""
        try:
            self.log_text.delete(1.0, tk.END)
            for level, msg in self._log_lines:
                if self._log_passes_filter(level, msg):
                    self.log_text.insert(tk.END, msg + "\n", level if level != 'i' else ())
            self.log_text.see(tk.END)
        except Exception:
            pass

    def _append_log_text_in_main(self, log_message):
        """_append_log_text 的主线程部分（S2：缓冲+过滤+着色+暂停）"""
        try:
            level = self._log_level_of(log_message)
            self._log_lines.append((level, log_message))
            if self._log_paused or not self._log_passes_filter(level, log_message):
                return
            self.log_text.insert(tk.END, log_message + "\n", level if level != 'i' else ())
            # 超过上限时丢弃最早的行（缓冲由 deque 自行限长，双向一致）
            line_count = int(self.log_text.index('end-1c').split('.')[0])
            if line_count > self.LOG_TEXT_MAX_LINES:
                self.log_text.delete('1.0', f'{line_count - self.LOG_TEXT_MAX_LINES}.0')
            self.log_text.see(tk.END)
        except Exception:
            pass  # 窗口已关闭时忽略

    def log(self, message):
        """记录日志（线程安全）：统一走 sim_logger（同时落文件 + 界面日志框）"""
        logger.info(message)

    def clear_log(self):
        """清空日志（界面缓冲与日志框一起清）"""
        self._log_lines.clear()
        self.log_text.delete(1.0, tk.END)
        self.log("日志已清空")

    def export_log(self):
        """导出日志"""
        filepath = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("日志文件", "*.log"), ("文本文件", "*.txt"), ("所有文件", "*.*")],
            initialfile=f"cm941sim_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        )
        
        if not filepath:
            return
        
        try:
            log_content = self.log_text.get(1.0, tk.END)
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(log_content)
            
            self.log(f"日志已导出: {filepath}")
            messagebox.showinfo("成功", "日志导出成功")
        
        except Exception as e:
            self.log(f"导出日志失败: {e}")
            messagebox.showerror("错误", f"导出日志失败: {e}")

    def _copy_log_selection(self):
        """复制日志选中内容到剪贴板（无选中时不动）"""
        try:
            sel = self.log_text.get('sel.first', 'sel.last')
        except tk.TclError:
            return "break"
        self.root.clipboard_clear()
        self.root.clipboard_append(sel)
        return "break"

    def _copy_log_all(self):
        """复制全部日志到剪贴板"""
        self.root.clipboard_clear()
        self.root.clipboard_append(self.log_text.get(1.0, tk.END))

    def _log_select_all(self):
        """全选日志文本"""
        self.log_text.tag_add(tk.SEL, '1.0', tk.END)
        self.log_text.mark_set(tk.INSERT, '1.0')
        self.log_text.see(tk.INSERT)
        return "break"

    def _show_log_menu(self, event):
        """弹出日志右键菜单"""
        try:
            self._log_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._log_menu.grab_release()

