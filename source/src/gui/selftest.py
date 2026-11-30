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

class SelfTestMixin:

    def _install_selftest(self):
        """
        由环境变量 CM941SIM_SELFTEST 驱动的最小自检，用于复现“创建对话框销毁时崩溃”。

        取值示例（正常运行不设该变量，则完全不生效）：
            dialog:20    连续 打开/销毁 创建对话框 20 次（不动网卡、不建设备）
            create1:30   自动跑一遍模式1批量创建（同一静态 IP + 递增端口，需管理员）
            create2:30   自动跑一遍模式2批量创建（按起始 IP 连续分配，需管理员）
            create3:30   自动跑一遍模式3批量创建（XML 模板 + DHCP 虚拟设备）
            steps1:30    分步跑：创建 → 启动全部 → **真连一次 Modbus TCP 读** → 停止全部
            steps2:30    同上（模式2）
            steps3:30    同上（模式3；虚拟设备没有真实 IP，改为核对运行态 + 内存可读）
            restore:1    读回上次保存的设备清单 → 恢复 → 启动全部 → 真连 → 停止
                         配 CM941SIM_SELFTEST_SAVE=1 与 CM941SIM_SELFTEST_DROP_IPS=1
                         可以完整复现"保存 → 退出摘 IP → 恢复 → 启动（自动补 IP）"这条链路
        跑完都会打印：对话框是否关闭、当前设备数、设备列表行数。
        """
        spec = os.environ.get('CM941SIM_SELFTEST', '').strip()
        if not spec:
            return False
        self._selftest_spec = spec
        self._say(f"[自检] 启用: {spec}")
        self.root.after(800, self._run_selftest)
        return True

    def _say(self, message):
        """自检输出：控制台（源码运行）+ 日志文件双写，不依赖任何 Tk 控件"""
        try:
            print(message, flush=True)
        except Exception:                            # noqa: BLE001
            pass
        try:
            logger.info(message)
        except Exception:                            # noqa: BLE001
            pass

    def _selftest_fill(self, widget, value):
        """自检：给控件填值（Entry/Combobox 用 insert，Variable 用 set）"""
        if widget is None:
            return
        try:
            if isinstance(widget, tk.Entry):          # ttk.Entry 也是 tk.Entry 子类
                widget.delete(0, tk.END)
                widget.insert(0, value)
            else:
                widget.set(value)
        except Exception as e:                       # noqa: BLE001
            self._say(f"[自检] 填值失败 {widget}: {e}")

    def _selftest_report(self, dialog, mode_label):
        """自检：创建流程跑完后统一报告（对话框是否关闭 / 设备数 / 列表行数）"""
        self._say(f"[自检] 模式{mode_label}创建调用已返回")
        try:
            exists = bool(dialog.winfo_exists())
        except Exception:                            # noqa: BLE001
            exists = None
        self._say(f"[自检] 对话框是否仍存在: {exists}（False 表示已执行 dialog.destroy()）")
        self._say(f"[自检] 当前设备数: {len(self.devices)}")
        try:
            rows = len(self.device_tree.get_children())
        except Exception as e:                       # noqa: BLE001
            rows = f'取不到({e})'
        self._say(f"[自检] 设备列表行数: {rows}")

    def _selftest_prepare(self, mode):
        """自检：把界面调成"可以直接点创建"的状态（网卡已确认、确认框自动放行）"""
        iface = os.environ.get('CM941SIM_SELFTEST_IFACE', '以太网').strip()
        self._selftest_fill(getattr(self, 'global_interface_var', None), iface)
        self.interface_confirmed = True
        self._confirm_action = lambda message: True   # 自检：确认框一律自动"是"
        # 提示类弹框一律改成记日志：模态框会把自动化跑挂住（走校验失败分支时尤其容易踩）
        for func_name in ('showerror', 'showwarning', 'showinfo'):
            setattr(messagebox, func_name,
                    lambda title, message='', _n=func_name, **kw:
                    self._say(f"[自检] 弹框 {_n}({title}): {message}"))
        self.show_create_dialog()
        dialog = self._find_create_dialog()
        self.create_mode.set(mode)
        return dialog

    def _selftest_ip_on_nic(self, addr):
        """网卡上是否真有这个地址：绑一个临时 socket 试探（绑不上就是 10049 那类情况）"""
        import socket
        if not addr:
            return None
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind((addr, 0))
            return True
        except OSError:
            return False
        finally:
            sock.close()

    def _selftest_drop_ips(self):
        """模拟"正常退出时摘掉后端加的 IP"（对应 device_manager._start_device 的启动补 IP 修复）"""
        devices = self.backend.list_devices()
        addr = devices[0].get('addr') if devices else None
        before = self._selftest_ip_on_nic(addr)
        removed = self.backend.cleanup_added_ips()
        after = self._selftest_ip_on_nic(addr)
        self._say(f"[分步1.5] 摘掉网卡 IP: 移除登记 {removed} 个；{addr} "
                  f"摘前在网卡={before}，摘后={after}（应为 False）")
        return after

    def _selftest_create(self, mode, count):
        """自检：按模式把创建对话框填好并真的点一次"创建"（返回对话框）"""
        dialog = self._selftest_prepare(mode)
        self._selftest_fill(getattr(self, 'device_count', None), str(count))
        delay_ms = os.environ.get('CM941SIM_SELFTEST_DELAY_MS', '').strip()
        if delay_ms:     # 用于验证"响应延迟 0-10000ms"这条 GUI 校验（越界应弹错并留在对话框）
            self._selftest_fill(getattr(self, 'response_delay', None), delay_ms)
            self._say(f"[自检] 响应延迟覆盖为 {delay_ms} ms（用于触发校验失败）")
        if mode == '1':
            # 模式1：一个静态 IP + 端口从 502 递增
            self._selftest_fill(getattr(self, 'start_ip', None), '10.10.12.10')
            self._selftest_fill(getattr(self, 'start_port', None), '502')
            mask = os.environ.get('CM941SIM_SELFTEST_MASK', '').strip()
            if mask:      # 故意给个非法掩码，用来验证"零成功时对话框不关"（netsh 会拒绝）
                self._selftest_fill(getattr(self, 'subnet_mask_1', None), mask)
                self._say(f"[自检] 子网掩码覆盖为 {mask}（用于触发添加 IP 失败）")
        elif mode == '2':
            # 模式2：起始 IP 连续分配
            self._selftest_fill(getattr(self, 'start_ip_2', None), '10.10.11.10')
        widget_name = 'start_ip' if mode == '1' else 'start_ip_2'
        start_ip = os.environ.get('CM941SIM_SELFTEST_START_IP', '').strip()
        if start_ip and mode in ('1', '2'):
            # 覆盖起始 IP：填 127.x 这类 netsh 必拒的地址，可稳定触发"连续失败后中止"分支
            self._selftest_fill(getattr(self, widget_name, None), start_ip)
            self._say(f"[自检] 起始 IP 覆盖为 {start_ip}")
        if mode == '3':
            # 模式3要一份已解析的 XML 模板：路径用与界面同一个数据目录解析，
            # 源码/打包两种运行方式都能找到（打包后在 _MEI 里）
            xml_path = os.path.join(get_data_dir('xml文件信息'),
                                    '附件2-XML文件示例', 'SAMPLE-1.xml')
            self._selftest_fill(getattr(self, 'xml_template_file', None), xml_path)
            try:
                self.xml_config = self.backend.import_device_config_from_xml(xml_path)
            except Exception as e:                   # noqa: BLE001
                self.xml_config = None
                self._say(f"[自检] XML 载入失败: {type(e).__name__}: {e}")
            self._say(f"[自检] XML 模板: {xml_path}")
            self._say(f"[自检] XML 配置: {'已载入' if self.xml_config else '空'}")
        self._say(f"[自检] 开始模式{mode}批量创建（{count} 台）")
        self.create_devices(dialog)
        return dialog

    def _selftest_running(self):
        """当前"已启动"（server_instance 存在）的台数；出错返回 -1"""
        try:
            return sum(1 for d in self.backend.list_devices()
                       if self.backend.is_device_running(d['device_id']))
        except Exception as e:                       # noqa: BLE001
            self._say(f"[分步] 统计运行台数失败: {type(e).__name__}: {e}")
            return -1

    def _selftest_modbus_probe(self, addr, port, unit=1):
        """真连一次设备：FC3 读保持寄存器 0（1 个），返回 (是否成功, 说明)"""
        import socket
        import struct
        if not addr:
            return False, '该设备没有真实 IP（虚拟设备）'
        try:
            request = struct.pack('>HHHBBHH', 1, 0, 6, unit, 3, 0, 1)
            with socket.create_connection((addr, int(port)), timeout=3.0) as sock:
                sock.sendall(request)
                response = sock.recv(256)
        except Exception as e:                       # noqa: BLE001
            return False, f'{type(e).__name__}: {e}'
        if len(response) >= 11 and response[7] == 3:
            value = struct.unpack('>H', response[9:11])[0]
            return True, f'收到 {len(response)} 字节，保持寄存器0={value}'
        return False, f'响应不符合 Modbus（{response.hex() if response else "空"}）'

    def _run_selftest_steps(self, mode, count):
        """
        分步自检：创建 → (可选)摘掉网卡 IP → 启动全部 → 真链路抽查 → 停止全部 → (可选)保存清单

        环境变量：
            CM941SIM_SELFTEST_DROP_IPS=1  启动前把后端加的 IP 从网卡摘掉，
                                          用来验证"启动路径会自动补加 IP"（保存→退出→恢复→启动）
            CM941SIM_SELFTEST_SAVE=1      停止后清掉网卡 IP 并保存设备清单（供下一轮 restore 用）
        """
        dialog = self._selftest_create(mode, count)
        self._selftest_report(dialog, mode)

        created = len(self.devices)
        self._say(f"[分步1] 创建设备: {'OK' if created == count else '不OK'}（{created}/{count} 台）")

        dropped_ok = True
        if os.environ.get('CM941SIM_SELFTEST_DROP_IPS', '').strip() == '1':
            dropped_ok = self._selftest_drop_ips() is False

        started = self.backend.start_all()
        self.backend.refresh_statuses()
        running = self._selftest_running()
        note = '' if dropped_ok else '（IP 没摘干净，本轮没验证到补加逻辑）'
        self._say(f"[分步2] 启动全部: {'OK' if running == count else '不OK'}"
                  f"（start_all 返回 {len(started)}，运行中 {running}/{count}）{note}")

        devices = self.backend.list_devices()
        target = devices[0] if devices else {}
        if mode == '3':
            # 虚拟 DHCP 设备没有真实 IP，TCP 连不上：改核对"运行态 + 内存可读"
            try:
                data = self.backend.read_memory(target.get('device_id'), 'holdreg', 0, 1)
                mem_ok, mem_note = bool(data), f'读内存={list(data)[:4]}'
            except Exception as e:                   # noqa: BLE001
                mem_ok, mem_note = False, f'读内存失败 {type(e).__name__}: {e}'
            self._say(f"[分步3] 虚拟设备运行态: {'OK' if running == count and mem_ok else '不OK'}"
                      f"（运行 {running}/{count}，{mem_note}）")
        else:
            ok, detail = self._selftest_modbus_probe(target.get('addr'), target.get('port'))
            self._say(f"[分步3] 真实 Modbus TCP 读 {target.get('addr')}:{target.get('port')}:"
                      f" {'OK' if ok else '不OK'}（{detail}）")

        self.backend.stop_all()
        self.backend.refresh_statuses()
        left = self._selftest_running()
        self._say(f"[分步4] 停止全部: {'OK' if left == 0 else '不OK'}（运行中 {left} 台）")

        if os.environ.get('CM941SIM_SELFTEST_SAVE', '').strip() == '1':
            # 模拟"正常退出"：先摘掉后端加的 IP，再保存设备清单（供 restore 那轮复现启动补 IP）
            self._selftest_drop_ips()
            try:
                self._save_devices(silent=True)
                self._say(f"[分步5] 保存设备清单: OK（{len(self.devices)} 台 → {self.device_store_path}）")
            except Exception as e:                   # noqa: BLE001
                self._say(f"[分步5] 保存设备清单: 不OK（{type(e).__name__}: {e}）")

    def _run_selftest_restore(self, mode, count):
        """分步自检（第二轮）：恢复上一轮保存的清单 → 启动全部 → 真链路抽查 → 停止全部"""
        iface = os.environ.get('CM941SIM_SELFTEST_IFACE', '以太网').strip()
        self._selftest_fill(getattr(self, 'global_interface_var', None), iface)
        self.interface_confirmed = True
        for func_name in ('showerror', 'showwarning', 'showinfo'):
            setattr(messagebox, func_name,
                    lambda title, message='', _n=func_name, **kw:
                    self._say(f"[自检] 弹框 {_n}({title}): {message}"))
        payload = None
        try:
            payload, warnings = self.backend.load_devices(self.device_store_path)
            for warning in warnings or []:
                self._say(f"[恢复1] 清单告警: {warning}")
        except Exception as e:                       # noqa: BLE001
            self._say(f"[恢复1] 读取设备清单失败: {type(e).__name__}: {e}")
        devices = []
        if isinstance(payload, dict):
            devices = payload.get('devices') or []
        self._say(f"[恢复1] 读取设备清单: {'OK' if devices else '不OK'}"
                  f"（{len(devices)} 台 ← {self.device_store_path}）")
        if not devices:
            return

        self.backend.restore_devices(payload)
        self.backend.refresh_statuses()
        self.refresh_device_list()
        restored = len(self.devices)
        try:
            rows = len(self.device_tree.get_children())
        except Exception as e:                       # noqa: BLE001
            rows = f'取不到({e})'
        self._say(f"[恢复2] 恢复设备: {'OK' if restored == len(devices) else '不OK'}"
                  f"（设备数 {restored}/{len(devices)}，列表行数 {rows}）")

        target = self.backend.list_devices()[0]
        addr = target.get('addr')
        self._say(f"[恢复3] 恢复后 {addr} 在网卡上={self._selftest_ip_on_nic(addr)}（应为 False，才是真复现）")

        started = self.backend.start_all()
        self.backend.refresh_statuses()
        running = self._selftest_running()
        self._say(f"[恢复4] 启动全部: {'OK' if running == restored else '不OK'}"
                  f"（start_all 返回 {len(started)}，运行中 {running}/{restored}）")
        self._say(f"[恢复5] 启动后 {addr} 在网卡上={self._selftest_ip_on_nic(addr)}（应为 True）")

        ok, detail = self._selftest_modbus_probe(addr, target.get('port'))
        self._say(f"[恢复6] 真实 Modbus TCP 读 {addr}:{target.get('port')}:"
                  f" {'OK' if ok else '不OK'}（{detail}）")

        self.backend.stop_all()
        self.backend.refresh_statuses()
        left = self._selftest_running()
        self._say(f"[恢复7] 停止全部: {'OK' if left == 0 else '不OK'}（运行中 {left} 台）")

    def _run_selftest(self):
        spec = self._selftest_spec
        name, _, arg = spec.partition(':')
        count = int(arg) if arg.strip().isdigit() else 1
        try:
            if name == 'dialog':
                for index in range(count):
                    self._say(f"[自检] {index + 1}/{count} 打开创建对话框")
                    self.show_create_dialog()
                    dialog = self._find_create_dialog()
                    self._say(f"[自检] {index + 1}/{count} 已打开 {dialog}，准备销毁")
                    dialog.destroy()
                    self._say(f"[自检] {index + 1}/{count} 销毁成功")
            elif name in ('create1', 'create2', 'create3'):
                mode = name[-1]
                dialog = self._selftest_create(mode, count)
                self._selftest_report(dialog, mode)
            elif name in ('steps1', 'steps2', 'steps3'):
                self._run_selftest_steps(name[-1], count)
            elif name == 'restore':
                self._run_selftest_restore(None, count)
            else:
                self._say(f"[自检] 未知自检项: {name}")
        except Exception as e:                       # noqa: BLE001
            import traceback
            self._say(f"[自检] 异常: {type(e).__name__}: {e}")
            self._say("[自检] " + traceback.format_exc().replace("\n", " | "))
        self.root.after(1500, self._selftest_finish)

    def _selftest_finish(self):
        self._say("[自检] 结束，关闭窗口")
        self._ui_closing = True
        try:
            self.root.destroy()
        except Exception:                            # noqa: BLE001
            pass
