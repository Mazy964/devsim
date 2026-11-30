# -*- coding: utf-8 -*-
"""
CM941Sim GUI 主界面 — 版本 v1.0.40
支持ModbusTCP设备的批量创建、管理和监控
"""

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
# 跨层共享的基础设施（日志）：不属于某一层
from sim_logger import logger
# 后端唯一入口：门面 + 领域模型。
# 前端不再 import core 的内部模块、Modbus 从站实现、持久化模块或计时器，
# 这些一律通过 BackendAPI 暴露的能力使用（见 架构说明.md 的"边界规则"）。
from core.api import BackendAPI, DeviceInfo, DeviceStatus, DeviceType, MemoryType

# 版本号唯一来源：version.py（前端标题、后端 system.info、exe 文件属性、打包命名共用）。
# 模块文档字符串里保留版本号（见本文件第 3 行，随 version.py 同步改），供 tools/exe_version_rename.py 从 exe 中识别版本；改版本号时两处必须一起改。
from version import APP_VERSION

from gui_common import LiveConfig, _resource_bases, get_resource_path, get_data_dir, contains_chinese, to_ascii_device_name
from gui.logview import LogViewMixin
from gui.selftest import SelfTestMixin
from gui.panel_devices import DevicePanelMixin
from gui.panel_detail import DetailPanelMixin
from gui.dialog_create import CreateDialogMixin
from gui.dialog_register import RegisterDialogMixin
from gui.config_io import ConfigIOMixin
from gui.dialog_batch import BatchDialogMixin


class SimGUI(LogViewMixin, SelfTestMixin, DevicePanelMixin, DetailPanelMixin, CreateDialogMixin, RegisterDialogMixin, ConfigIOMixin, BatchDialogMixin):
    """CM941Sim GUI主类"""

    @staticmethod
    def _get_mode_display(mode):
        """将模式英文转换为中文显示"""
        mode_map = {
            'fixed': '固定值',
            'flip': '翻转值',
            'increment': '递增',
            'decrement': '递减',
            'random': '随机',
            'no_change': '不处理'
        }
        return mode_map.get(mode, mode)

    @staticmethod
    def _get_mode_value(mode_display):
        """将模式中文转换为英文值"""
        mode_map = {
            '固定值': 'fixed',
            '翻转值': 'flip',
            '递增': 'increment',
            '递减': 'decrement',
            '随机': 'random',
            '不处理': 'no_change'
        }
        return mode_map.get(mode_display, mode_display)

    def __init__(self, root):
        self.root = root
        self.root.title(f"CM941Sim 设备管理器 v{APP_VERSION}")
        self.root.geometry("1400x900")
        self.root.minsize(1200, 800)

        # 崩溃仪表：窗口程序（console=False）没人接 stderr，Tk 回调异常与工作线程异常
        # 原本完全看不见、原生崩溃（实测 Tcl/Tk 访问违例）更是啥都不留。
        # 这里装上 faulthandler + 异常钩子，把证据写进 <日志目录>\cm941sim_crash.log。
        try:
            from crash_guard import install as _install_crash_guard
            _install_crash_guard(self.root)
        except Exception as e:                       # noqa: BLE001
            try:
                print('崩溃仪表启用失败: %s' % e, file=sys.stderr)
            except Exception:
                pass

        
        # 跨线程界面更新队列（见 _ui_post/_drain_ui_queue）
        # Tkinter/Tcl **不是线程安全**：工作线程直接调 root.after() 会与主线程的控件操作
        # （实测是 create_devices 里的 dialog.destroy()）并发进入 Tcl 解释器，把进程打成
        # 0xc0000005（崩在 tcl9tk90.dll，见 docs/源码优化说明.md §9.24）。
        # 这里只由主线程 after 一次，之后工作线程只往 queue 里放，不碰 Tcl。
        self._ui_queue = queue.Queue()
        self._ui_closing = False
        self.root.after(50, self._drain_ui_queue)

        # 设备列表：**不缓存**，见下面的 devices 属性
        self.selected_device_id: Optional[str] = None
        
        # 日志文件路径：与 sim_logger 保持同一份数据源（打包后=exe 所在目录，
        # 不再随"当前工作目录"漂移，也不会再出现两份 cm941sim.log）
        self.log_file = logger.log_file

        # 设备清单路径由后端提供（与日志同目录：打包后=exe 目录）

        # 后端门面：前端只通过它与后端交互（见 core/api.py）。
        # 设备的创建/启停/删除/内存/持久化全在后端，界面不再直接操作服务器实例。
        #
        # ⚠️ 必须在 _create_main_layout() 之前建好：布局阶段要拉网卡列表
        # （self.backend.list_interfaces()）。放在布局之后会让两个网卡下拉框
        # 启动时都是空的，并在日志里留下
        # "加载网卡列表失败: 'sim_gui' object has no attribute 'backend'"。
        self.backend = BackendAPI(
            interface_provider=lambda: self.global_interface_var.get().strip())
        self.backend.set_interface_provider(
            lambda: self.global_interface_var.get().strip())
        self.device_store_path = self.backend.store_path()

        # 创建界面
        self._create_menu()
        self._create_main_layout()
        
        # 启动日志记录
        self._init_logging()

        # 设备登记表以后端为唯一数据源。前端**不缓存**它（见下面的 devices 属性）：
        # 后端 view() 返回的是快照，缓存下来就会永远停在"启动那一刻"。
        self._pending_status_refresh = False
        # 后端事件 -> 界面刷新（去抖，避免一次批量操作触发大量重绘）
        self.backend.subscribe('device_state_changed', self._on_device_state_changed)
        self.backend.subscribe('device_added', self._on_device_state_changed)
        self.backend.subscribe('device_removed', self._on_device_state_changed)
        # 前端自己的界面句柄（原来挂在后端 device 对象上，属于把 UI 状态塞进后端模型）。
        # 只保留有读取点的 tree 引用；对话框销毁 / 设备删除时主动 pop，避免悬挂引用
        self._memory_trees = {}
        self._register_trees = {}

        # 网卡确认状态
        self.interface_confirmed = False

        # 启动全局计时器（用于寄存器变化模式）
        try:
            self.backend.start_runtime()
        except Exception as e:
            self.log(f"启动全局计时器失败: {e}")

        # 启动状态更新定时器
        self._start_status_update()

        self.log("系统启动成功")

        # 自检钩子：设了 CM941SIM_SELFTEST 才生效（正常运行完全不触发）
        if self._install_selftest():
            return

        # 上次退出时保存的设备清单：询问是否恢复（不自动恢复，避免影响本次操作）
        self._offer_restore_devices()

    def _create_menu(self):
        """创建菜单栏"""
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)
        
        # 文件菜单
        file_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="文件", menu=file_menu)
        file_menu.add_command(label="恢复上次的设备配置", command=self.restore_saved_devices)
        file_menu.add_command(label="保存当前设备配置", command=self.save_current_devices)
        file_menu.add_separator()
        file_menu.add_command(label="导出设备配置", command=self.export_all_config)
        file_menu.add_command(label="导入设备配置", command=self.import_config)
        file_menu.add_separator()
        file_menu.add_command(label="退出", command=self._on_close)
        
        # 帮助菜单
        help_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="帮助", menu=help_menu)
        help_menu.add_command(label="使用说明", command=self._show_help)
        help_menu.add_command(label="关于", command=self._show_about)

    def _create_main_layout(self):
        """创建主布局"""
        # 顶部状态总览栏（S2 新增，痛点①：一眼看清整体状态）
        self._create_status_bar(self.root)

        # 使用PanedWindow分割窗口
        paned = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # 左侧面板：设备列表和操作
        left_panel = ttk.Frame(paned, width=400)
        paned.add(left_panel, weight=1)
        
        # 右侧面板：设备详情和日志
        right_panel = ttk.Frame(paned, width=900)
        paned.add(right_panel, weight=3)
        
        self._create_left_panel(left_panel)
        self._create_right_panel(right_panel)

    def _create_status_bar(self, parent):
        """顶部状态总览栏：运行/就绪/发送速率/延时池/DHCP 异常/网卡/运行时长。

        数据源：设备表（backend.device_view）+ 引擎延时池的只读 peek_stats
        （不清零，不影响"延时响应统计"周期日志口径，见 CDHCPModbusServer.peek_stats）。
        """
        bar = ttk.Frame(parent, padding=(10, 4))
        bar.pack(fill=tk.X, side=tk.TOP)
        ttk.Separator(bar, orient=tk.HORIZONTAL).pack(side=tk.BOTTOM, fill=tk.X)

        self._sb = {}
        first = None
        for key, label in (("run", "运行"), ("ready", "DHCP就绪"), ("rate", "发送"),
                           ("pool", "延时池"), ("noip", "未获IP"), ("iface", "网卡"),
                           ("uptime", "运行时长")):
            lb = ttk.Label(bar, text=label + ":", foreground="#666666")
            lb.pack(side=tk.LEFT, padx=(14, 2))
            if first is None:
                first = lb
            v = ttk.Label(bar, text="—", font=("", 10, "bold"))
            v.pack(side=tk.LEFT)
            self._sb[key] = v
        self._sb_run_icon = ttk.Label(bar, text="●", foreground="#107c10")
        self._sb_run_icon.pack(side=tk.LEFT, before=first)   # ● 放"运行:"前面
        self._pool_prev = None          # (cum_sent, ts) 速率计算用
        self.root.after(1000, self._update_status_bar)

    def _update_status_bar(self):
        """每 2s 刷新状态栏（主线程 after 循环；窗口销毁即静默停止）"""
        try:
            devices = list(self.devices.values())
            total = len(devices)
            running = sum(1 for d in devices if d.status != DeviceStatus.NOT_STARTED)
            ready = sum(1 for d in devices if d.device_type == DeviceType.DHCP and d.ip)
            noip = sum(1 for d in devices if d.status == DeviceStatus.NO_IP)
            self._sb["run"].config(text=f"{running}/{total}")
            self._sb_run_icon.config(foreground="#107c10" if running else "#888888")
            self._sb["ready"].config(text=str(ready))
            self._sb["noip"].config(text=str(noip),
                                    foreground="#d13438" if noip else "#107c10")
            self._sb["iface"].config(text=self.global_interface_var.get() or "—")
            try:
                up = self.backend.stats().get("uptime_s", 0)
                self._sb["uptime"].config(text=f"{int(up // 3600)}:{int(up % 3600 // 60):02d}:{int(up % 60):02d}")
            except Exception:
                pass
            # 延时池 + 发送速率（走后端门面 pool_stats；引擎没起时静默 —）
            try:
                ps = self.backend.pool_stats()
                if ps is None:
                    raise RuntimeError("引擎未起")
                now = time.time()
                rate_txt = "—"
                if self._pool_prev is not None:
                    dt = now - self._pool_prev[1]
                    if dt > 0:
                        rate_txt = "%d/s" % round((ps["cum_sent"] - self._pool_prev[0]) / dt)
                self._pool_prev = (ps["cum_sent"], now)
                self._sb["rate"].config(text=rate_txt)
                q = ps["queued"]
                self._sb["pool"].config(
                    text=f"队列{q} 服务{ps['avg_ms']:.1f}ms",
                    foreground="#d13438" if q > 50 else ("#ca5010" if q > 10 else "#1a1a1a"))
            except Exception:
                self._sb["rate"].config(text="—")
                self._sb["pool"].config(text="—")
            self._refresh_stats_tab()
            self.root.after(2000, self._update_status_bar)
        except Exception:
            pass                            # 窗口已销毁：after 不再排，循环自然结束

    def _ui_post(self, func, *args, **kwargs):
        """把一次界面更新排到主线程执行（**可从任意线程调用**，不碰 Tcl）"""
        delay = float(kwargs.get('delay', 0.0))
        try:
            self._ui_queue.put((time.time() + delay, func, args))
        except Exception:                            # noqa: BLE001
            pass

    def _drain_ui_queue(self):
        """主线程消费队列（本方法只在主线程跑）；跑完重新排下一次"""
        if getattr(self, '_ui_closing', False):
            return
        pending = []
        for _ in range(200):                         # 一批最多 200 条，别长时间霸占主循环
            try:
                due, func, args = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            if due > time.time():
                pending.append((due, func, args))    # 还没到点的留着
                continue
            try:
                func(*args)
            except Exception as e:                   # noqa: BLE001
                try:
                    self.log(f"界面更新回调异常: {type(e).__name__}: {e}")
                except Exception:
                    pass
        for item in pending:
            self._ui_queue.put(item)
        try:
            self.root.after(50, self._drain_ui_queue)   # 主线程内调 after 是安全的
        except Exception:                            # noqa: BLE001
            pass

    def _confirm_interface(self):
        """确认网卡选择"""
        interface = self.global_interface_var.get().strip()
        if not interface:
            messagebox.showwarning("警告", "请先选择网卡")
            return

        if not self._confirm_action(f"确定要使用网卡: {interface}？\n确认后将无法修改网卡设置！"):
            return

        self.interface_confirmed = True
        self.global_interface_combo.config(state="disabled")  # 置灰下拉框
        self.log(f"网卡已确认: {interface}")

        # 该网卡是 DHCP 获取地址吗？——实测在 DHCP 网卡上加静态 IP 会把租约地址顶掉
        # （网卡被切成静态），删到一条不剩还会变成 169.254.x（APIPA，与网关失联）。
        # 静态设备模式（模式2）要往网卡加 IP，所以必须在这里先把话说清楚。
        dhcp = None
        try:
            dhcp = self.backend.interface_uses_dhcp(interface)
        except Exception as e:                       # noqa: BLE001
            self.log(f"查询网卡是否 DHCP 失败: {e}")
        if dhcp:
            self.log(f"提示: 网卡 {interface} 的地址来自 DHCP —— 建静态设备前建议先固定为静态")
            messagebox.showwarning(
                "提示：该网卡是 DHCP 获取地址",
                f"网卡「{interface}」的 IP 是 DHCP 分配的。\n\n"
                "批量创建静态设备（模式2）会往网卡添加 IP：实测会把当前租约地址顶掉"
                "（网卡被切成静态），删掉最后一条静态地址后还会变成 169.254.x（与网关失联）。\n\n"
                "建议先把测试地址固定成静态，再做静态设备，例如：\n"
                f'    netsh interface ip set address name="{interface}" static <IP> <掩码> <网关>\n'
                "并且静态设备的 IP 要避开被测网关的 DHCP 池。\n\n"
                "（DHCP 虚拟设备：模式 1/3 不受影响）")

    def create_devices(self, dialog):
        """创建设备"""
        try:
            # 检查网卡是否已确认
            if not self.interface_confirmed:
                messagebox.showwarning("警告", "请先确认网卡设置后再创建设备！")
                return

            mode = self.create_mode.get()
            num = int(self.device_count.get())

            # 响应延迟校验（与修改配置对话框同口径：0-10000ms 的整数）。
            # 负值绝不能放行：负延迟会经 set_timeout 传到从站连接线程的
            # time.sleep()，直接抛 ValueError 把线程打死，设备不再响应。
            try:
                response_delay_ms = int(self.response_delay.get())
            except ValueError:
                messagebox.showerror("错误", "响应延迟必须是整数")
                return
            if not (0 <= response_delay_ms <= 10000):
                messagebox.showerror("错误", "响应延迟必须在0-10000ms之间")
                return
            response_delay = response_delay_ms / 1000.0  # 转换为秒

            if num <= 0:
                messagebox.showerror("错误", "设备数量必须大于0")
                return

            MAX_DEVICES = 1024
            if num > MAX_DEVICES:
                messagebox.showerror("错误", f"单次批量创建设备数量不能超过{MAX_DEVICES}个")
                return

            # 检查已有设备总数 + 本次新增是否超过上限
            existing_count = len(self.devices)
            if existing_count + num > MAX_DEVICES:
                messagebox.showerror("错误", f"已有设备{existing_count}个，本次新增{num}个，总计{existing_count + num}个超过上限{MAX_DEVICES}个，最多还能创建{MAX_DEVICES - existing_count}个")
                return

            # 重置进度条
            self.create_progress_var.set(0)
            self.create_progress_label.config(text=f"准备创建 {num} 个设备...")

            # 执行创建设备的方法，这些方法内部会显示确认对话框
            # 如果用户取消或出错，这些方法会return False或None
            success = False
            if mode == "1":
                # 模式1：获取内存配置
                memory_config = self._get_memory_config()
                if not memory_config:
                    self.create_progress_label.config(text="创建失败：内存配置无效")
                    return
                subnet_mask = self.subnet_mask_1.get()
                success = self._create_mode1_devices(num, response_delay, subnet_mask, memory_config)
            elif mode == "2":
                # 模式2：获取内存配置
                memory_config = self._get_memory_config()
                if not memory_config:
                    self.create_progress_label.config(text="创建失败：内存配置无效")
                    return
                subnet_mask = self.subnet_mask_2.get()
                success = self._create_mode2_devices(num, response_delay, subnet_mask, memory_config)
            elif mode == "3":
                # 模式3：不需要内存配置，从XML获取
                success = self._create_mode3_from_xml_devices(num, response_delay)

            # 只有成功创建设备后才关闭对话框
            if success:
                self._close_create_dialog(dialog)
                self.refresh_device_list()

        except ValueError as e:
            messagebox.showerror("错误", f"输入参数错误: {e}")
        except Exception as e:
            messagebox.showerror("错误", f"创建设备失败: {e}")

    def _confirm_action(self, message):
        """确认对话框"""
        return messagebox.askyesno("确认操作", message)

    def _add_ip_to_interface(self, interface, ip, subnet_mask):
        """委托给后端 core.network_service（逻辑已搬迁，见 core/ 对应模块）"""
        return self.backend.add_ip_to_interface(interface, ip, subnet_mask)

    def _remove_ip_from_interface(self, interface, ip):
        """委托给后端 core.network_service（逻辑已搬迁，见 core/ 对应模块）"""
        return self.backend.remove_ip_from_interface(interface, ip)

    @property
    def devices(self) -> Dict[str, DeviceInfo]:
        """
        设备登记表的只读视图 —— **每次访问都重新向后端取一份快照**。

        背景：后端的 `device_view()` 故意返回**快照**（`MappingProxyType(dict(...))`，
        见 `core/device_manager.view()`）。好处是并发增删设备时，前端正在迭代的视图
        不会撞上 "dictionary changed size during iteration"；代价是前端**必须自己重新取**。

        这里原先只在 `__init__` 里取了一次，于是整个界面用的都是"启动那一刻"的表：
        创建完设备**列表还是空的**，`len(self.devices)` 永远是 0，连带影响
        "已有设备数 + 本次新增 ≤ 1024"的上限判断、批量操作、导出 XML、退出保存设备清单。
        做成属性后，`self.devices` 不可能再变陈旧（也无处可写，语义与原来的只读视图一致）。
        """
        return self.backend.device_view()

    def refresh_status(self):
        """
        刷新设备状态。

        分层说明：状态计算（DHCP 拿到的 IP、连接数、状态枚举）在 core.device_manager 里，
        这里只负责把结果画到界面上。
        """
        self.backend.refresh_statuses()
        self.refresh_device_list()
        if self.selected_device_id:
            device = self.devices.get(self.selected_device_id)
            if device:
                self._display_device_info(device)

    def _on_device_state_changed(self, device=None, status=None, **kwargs):
        """后端事件回调（可能来自任意线程）：先切回主线程，去抖后刷新界面"""
        try:
            # 事件 emit 是同步的，批量操作等工作线程调后端接口时本回调就跑在
            # 工作线程里；Tk 调用只允许在主线程执行，先 after(0) 切回去
            self._ui_post(self._on_device_state_changed_in_main)
        except Exception:
            pass  # 窗口已销毁时忽略

    def _on_device_state_changed_in_main(self):
        """_on_device_state_changed 的主线程部分（去抖标志也只在这里读写）"""
        try:
            if self._pending_status_refresh:
                return
            self._pending_status_refresh = True
            self._ui_post(self._do_status_refresh, delay=0.2)
        except Exception:
            pass

    def _do_status_refresh(self):
        self._pending_status_refresh = False
        try:
            self.refresh_device_list()
        except Exception:
            pass

    def _start_status_update(self):
        """
        启动状态更新定时器。

        优化点：原来这个循环在**工作线程里直接调用 Tk**（`self.root.winfo_exists()`），
        窗口销毁后还会继续调用（抛 TclError，变成线程里的 traceback）。
        现在线程只负责定时，Tk 调用一律经 `root.after` 排队到主线程，并用 Event 优雅退出。
        """
        self._status_stop_event = threading.Event()

        def update():
            while not self._status_stop_event.wait(5):
                try:
                    self._ui_post(self.refresh_status)
                except Exception:
                    break      # 窗口已销毁：after 会抛，直接收工

        thread = threading.Thread(target=update, daemon=True)
        thread.start()

    LOG_TEXT_MAX_LINES = 2000

    def _show_help(self):
        """显示帮助窗口 - 在浏览器中打开用户手册"""
        try:
            # 获取用户手册HTML文件的路径
            manual_path = get_resource_path("用户手册.html")
            
            # 检查文件是否存在
            if not os.path.exists(manual_path):
                messagebox.showerror("错误", 
                    f"找不到用户手册文件\n文件路径：{manual_path}")
                return
            
            # 使用默认浏览器打开HTML文件
            webbrowser.open(f'file:///{os.path.abspath(manual_path)}')
            
            self.log(f"已打开用户手册：{manual_path}")
            
        except Exception as e:
            error_msg = f"打开用户手册失败：{str(e)}"
            self.log(error_msg)
            messagebox.showerror("错误", error_msg)

    def _show_about(self):
        """显示关于"""
        about_text = """
CM941Sim 设备管理器 v1.5

用于管理和监控ModbusTCP设备
支持静态IP和DHCP两种设备类型

功能特性:
- 批量创建设备
- 实时监控设备状态
- 内存配置管理
- XML配置导入导出
- 操作日志记录

软件归属：
杭州康吉森自动化科技有限公司
"""
        messagebox.showinfo("关于", about_text)

    def save_current_devices(self):
        """菜单：保存当前设备配置（手动）"""
        if not self.devices:
            messagebox.showinfo("保存设备配置", "当前没有设备可保存")
            return
        if not self._save_devices():
            messagebox.showerror("保存设备配置", "保存失败，详情见日志")
            return
        messagebox.showinfo("保存设备配置",
                            f"已保存 {len(self.devices)} 个设备配置\n"
                            f"文件：{self.device_store_path}")

    def restore_saved_devices(self):
        """菜单：恢复上次的设备配置（手动，不询问覆盖）"""
        payload, warnings = self.backend.load_devices(self.device_store_path)
        for warning in warnings:
            self.log(f"[设备配置] {warning}")
        if not payload or not payload.get('devices'):
            messagebox.showinfo("恢复设备配置",
                                f"没有可恢复的设备配置\n（文件：{self.device_store_path}）")
            return
        self._restore_devices(payload)

    def _save_devices(self, silent=False):
        """保存设备清单（实际写文件由后端 core.device_manager + device_store 完成）"""
        devices = list(self.devices.values())
        if not devices and not silent:
            self.log("设备清单为空，将保存空设备配置")
        try:
            result = self.backend.save_devices(self.device_store_path)
        except Exception as e:
            self.log(f"保存设备配置异常: {e}")
            return False
        if not result.get('ok'):
            self.log(f"保存设备配置失败: {result.get('message')}")
        return bool(result.get('ok'))

    def _offer_restore_devices(self):
        """启动时若存在上次保存的设备清单，询问是否恢复"""
        payload = None
        try:
            payload, warnings = self.backend.load_devices(self.device_store_path)
        except Exception as e:
            self.log(f"读取设备配置失败: {e}")
        else:
            for warning in warnings:
                self.log(f"[设备配置] {warning}")
            if payload and payload.get('devices'):
                self._ask_and_restore(payload)
        # 启动对账：无论是否恢复，都清掉登记表里的孤儿 IP（强杀等异常退出的残留）。
        # 保存清单里的设备 IP 作为 extra_keep 保留——用户稍后还可能从菜单恢复它们。
        try:
            saved_ips = {d.get('addr') for d in (payload or {}).get('devices', []) if d.get('addr')}
            result = self.backend.reconcile_added_ips(extra_keep=saved_ips)
            if result['removed'] or result['pruned']:
                self.log(f"网卡 IP 对账：移除孤儿 {result['removed']} 个，清理登记残留 {result['pruned']} 个")
        except Exception as e:
            self.log(f"网卡 IP 对账失败: {e}")

    def _ask_and_restore(self, payload):
        """弹窗询问并按选择恢复设备清单"""
        count = len(payload['devices'])
        saved_at = payload.get('saved_at', '未知时间')
        try:
            restore = messagebox.askyesno(
                "恢复设备配置",
                f"发现上次退出时保存的设备清单：\n\n"
                f"    设备数量：{count}\n"
                f"    保存时间：{saved_at}\n\n"
                f"是否恢复？（恢复后设备为“未启动”状态，需手动启动）")
        except Exception:
            restore = False
        if not restore:
            self.log(f"已跳过设备配置恢复（{count} 个设备）")
            return
        self._restore_devices(payload)

    def _restore_devices(self, payload):
        """恢复设备清单（重建设备的细节在后端 DeviceManager.restore）

        必须自己兜住异常：启动路径里本方法在 __init__ 链条上被调用，
        异常冒出去会让整个程序起不来；菜单路径也一样，失败记日志+弹提示。
        """
        try:
            result = self.backend.restore_devices(payload)
        except Exception as e:
            self.log(f"恢复设备配置失败: {e}")
            messagebox.showerror("错误", f"恢复设备配置失败: {e}")
            return None
        self.refresh_device_list()
        return result

    def _on_close(self):
        """关闭窗口时的处理"""
        if self._confirm_action("确定要退出程序吗？\n所有运行中的设备将被停止。"):
            self._ui_closing = True   # 停掉 UI 队列轮询：teardown 期间不再进 Tcl
            # 停止所有设备
            for device_id, device in list(self.devices.items()):
                try:
                    if self.backend.is_device_running(device_id):
                        self.backend.stop_device(device_id)
                except Exception as e:
                    self.log(f"停止设备失败: {device_id}, 错误: {e}")

            # 把后端添加到网卡上的静态 IP 清理干净（用户手工配的 IP 不在登记表内，不会被动）
            try:
                removed = self.backend.cleanup_added_ips()
                if removed:
                    self.log(f"已从网卡移除 {removed} 个后端添加的 IP")
            except Exception as e:
                self.log(f"清理网卡 IP 失败: {e}")

            self.log("程序已退出")

            # 退出前保存设备清单（下次启动可一键恢复）
            try:
                self._save_devices(silent=True)
            except Exception as e:
                self.log(f"保存设备配置失败: {e}")

            # 停止状态刷新线程（它只做定时，Tk 调用都排在主线程）
            try:
                if getattr(self, '_status_stop_event', None) is not None:
                    self._status_stop_event.set()
            except Exception:
                pass

            # 停止全局计时器，并把日志缓冲区刷盘
            # （原来直接 destroy，缓冲区里最多 BUFFER_SIZE 条日志会随进程退出丢失）
            try:
                self.backend.stop_runtime()
            except Exception:
                pass
            try:
                logger.shutdown()
            except Exception:
                pass

            self.root.destroy()


def main():
    """主函数"""
    root = tk.Tk()
    app = SimGUI(root)
    root.protocol("WM_DELETE_WINDOW", app._on_close)
    try:
        root.mainloop()
    finally:
        logger.shutdown()      # 兜底刷盘

if __name__ == "__main__":
    main()
