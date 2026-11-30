# -*- coding: utf-8 -*-
"""
网络接口服务（后端）

负责：把虚拟 IP 加到网卡 / 从网卡移除（Windows 走 netsh），静态 IP 设备使用。

本模块代码是从 sim_gui.py **整段搬迁**过来的（逻辑未改写）。它们原本挂在 GUI 类上，
但实际只依赖设备对象与标准库，因此可以独立复用：tkinter 前端、命令行、
HTTP 接口（adapters/http_api.py）共用同一份实现。
"""
import os
import re
import json
import threading

from sim_logger import get_log_dir, logger

# 后端加到网卡上的 IP 登记表落盘文件名：与设备清单/日志同目录（见 sim_logger.get_log_dir）。
# 必须持久化——登记表只在内存里的话，重启后上次会话 netsh 加过的 IP 就"无人认领"了：
# 删设备与退出清理都不会再摘它（怕误删用户手工配的），只能永远留在网卡上。
ADDED_IPS_FILENAME = 'cm941sim_added_ips.json'

# interface/ip 白名单：这两个值要拼进 PowerShell -Command 字符串（单引号包裹），
# 不校验的话一个单引号即可逃逸成命令注入（interface 经 rpc system.interface_dhcp
# 可由 HTTP 客户端任意传入）。netsh 调用走 list 参数，无此问题。
_INTERFACE_NAME_RE = re.compile(r'[\w一-鿿 \-]+')
_IPV4_RE = re.compile(r'(?:\d{1,3}\.){3}\d{1,3}')


def _is_safe_interface_name(name):
    """网卡名只允许中文/字母/数字/空格/下划线/连字符，其余一律视为不可拼进命令"""
    return isinstance(name, str) and bool(_INTERFACE_NAME_RE.fullmatch(name))


def _is_valid_ipv4(ip):
    """精确 IPv4 格式校验（含 0-255 段值检查）"""
    if not isinstance(ip, str) or not _IPV4_RE.fullmatch(ip):
        return False
    return all(0 <= int(part) <= 255 for part in ip.split('.'))


def default_added_ips_path():
    """登记表默认路径：跟随日志目录（打包版=exe 同目录，源码版=src/）"""
    base = getattr(logger, 'log_dir', None) or get_log_dir()
    return os.path.join(base, ADDED_IPS_FILENAME)


class NetworkService:
    """网络接口服务：网卡 IP 增删（无界面，可被任何前端复用）"""

    def __init__(self, event_bus=None, added_ips_path=None):
        self.events = event_bus
        # 后端添加到网卡上的 IP 登记表：{(interface, ip)}。
        # 用途："只删自己加的"——删除设备/退出清理时，登记表里没有的 IP
        # 一律不动（可能是用户手工配的）。多线程访问，必须持锁。
        # 登记表会落盘（见 ADDED_IPS_FILENAME），重启后仍认得自己加过的 IP。
        self._added_ips_path = added_ips_path or default_added_ips_path()
        self._added_ips = set()
        self._added_ips_lock = threading.Lock()
        self._load_added_ips()

    def log(self, message):
        """原 GUI 的 self.log，搬迁过来的代码沿用这个名字"""
        logger.info(message)

    # ------------------------------------------------------------ 登记表
    def _track_ip(self, interface, ip):
        with self._added_ips_lock:
            self._added_ips.add((interface, ip))
            self._save_added_ips_locked()

    def _untrack_ip(self, interface, ip):
        with self._added_ips_lock:
            self._added_ips.discard((interface, ip))
            self._save_added_ips_locked()

    def _load_added_ips(self):
        """读登记表：文件缺失/损坏都按"空"处理并记一条日志，绝不抛异常"""
        path = self._added_ips_path
        try:
            if not os.path.exists(path):
                return
            with open(path, encoding='utf-8') as f:
                data = json.load(f)
            items = data.get('added_ips') if isinstance(data, dict) else None
            if not isinstance(items, list):
                raise ValueError(f"格式不符（{type(data).__name__}）")
            restored = set()
            for item in items:
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    restored.add((str(item[0]), str(item[1])))
            with self._added_ips_lock:
                self._added_ips.update(restored)
            if restored:
                self.log(f"已恢复后端添加的网卡 IP 登记表: {len(restored)} 个")
        except Exception as e:                       # noqa: BLE001
            self.log(f"读取网卡 IP 登记表失败（按空处理）: {e}")
            with self._added_ips_lock:
                self._added_ips.clear()

    def _save_added_ips_locked(self):
        """
        原子写登记表（调用方需持有 _added_ips_lock）；失败只记日志，不影响主流程。

        ⚠ 真机实测：连加快 40 个 IP 时 `os.replace` 会偶发
        `[WinError 5] Access is denied`（杀软/索引器短暂占用）—— 登记表一旦丢，
        以后 `--cleanup` 就清不准。所以这里**重试若干次，仍失败就退化成直写**。
        """
        import time

        path = self._added_ips_path
        try:
            payload = {'added_ips': sorted([list(x) for x in self._added_ips])}
            tmp = path + '.tmp'
            text = json.dumps(payload, ensure_ascii=False, indent=2)
            os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
            with open(tmp, 'w', encoding='utf-8') as f:
                f.write(text)
            last_error = None
            for attempt in range(5):
                try:
                    os.replace(tmp, path)
                    return
                except OSError as e:                 # WinError 5/32：被占用，等一会儿再试
                    last_error = e
                    time.sleep(0.05 * (attempt + 1))
            # 重试仍失败：退化成直写（不再是原子的，但比"丢掉登记表"好）
            with open(path, 'w', encoding='utf-8') as f:
                f.write(text)
            self.log(f"登记表原子替换失败（已退化为直写）: {last_error}")
        except Exception as e:                       # noqa: BLE001
            self.log(f"保存网卡 IP 登记表失败: {e}")

    def was_ip_added(self, interface, ip):
        """该 (interface, ip) 是否是后端加到网卡上的"""
        with self._added_ips_lock:
            return (interface, ip) in self._added_ips

    def tracked_ips(self):
        """登记表快照（遍历登记表前请先取快照）"""
        with self._added_ips_lock:
            return set(self._added_ips)

    def clear_tracked_ips(self):
        with self._added_ips_lock:
            self._added_ips.clear()
            self._save_added_ips_locked()

    def ip_exists_on_interface(self, interface, ip):
        """精确判断 IP 是否已在网卡上（只从含 "IP" 的行提取地址再比对，
        不能子串匹配——"10.0.0.1" 会误中已存在的 "10.0.0.15"）。
        查询异常时返回 None（无法判断），调用方按保守策略处理。"""
        import platform
        from core import syscmd

        if platform.system() != "Windows":
            return None
        try:
            result = syscmd.run(['netsh', 'interface', 'ip', 'show', 'addresses', interface],
                                    capture_output=True, text=True, encoding='gbk', errors='ignore',
                                    timeout=30)
        except Exception as e:
            self.log(f"查询网卡 IP 失败: {e}")
            return None
        existing_ips = []
        for line in (result.stdout or '').splitlines():
            if 'IP' in line.upper():
                existing_ips.extend(re.findall(r'(?:\d{1,3}\.){3}\d{1,3}', line))
        return ip in existing_ips

    def interface_uses_dhcp(self, interface):
        """
        该网卡的 IPv4 是否由 DHCP 获取（True/False；查不出来时返回 None）。

        为什么要它：**实测**（2026-09-15）在 DHCP 获取地址的网卡上执行
        `netsh interface ip add address` 会把**租约地址顶掉**（网卡被切成静态），
        删掉最后一条静态地址后还会变成 169.254.x（APIPA，与网关失联）。
        所以"批量建静态设备"之前必须先提醒用户把测试地址固定成静态。
        """
        import platform
        from core import syscmd

        if platform.system() != "Windows":
            return None
        if not _is_safe_interface_name(interface):
            self.log(f"查询网卡是否 DHCP 被拒绝: 非法网卡名 {interface!r}")
            return None
        try:
            out = syscmd.run(
                ['powershell', '-NoProfile', '-Command',
                 "(Get-NetIPInterface -InterfaceAlias '%s' -AddressFamily IPv4).Dhcp" % interface],
                capture_output=True, text=True, encoding='utf-8', errors='ignore',
                timeout=30).stdout or ''
            # ⚠ 真机实测：直接取属性输出的是**枚举名字** 'Enabled'/'Disabled'；
            #    而经 ConvertTo-Json 输出的是数字 1/0（当初就是这么探错的，导致这条
            #    提示在真机上一直失效）。两种写法都要认。
            value = out.strip().lower()
            if value in ('1', 'enabled', 'true'):
                return True
            if value in ('0', 'disabled', 'false'):
                return False
            self.log(f"查询网卡是否 DHCP 失败: 非预期输出 {out.strip()!r}")
        except Exception as e:                       # noqa: BLE001
            self.log(f"查询网卡是否 DHCP 异常: {e}")
        return None

    def addr_state(self, interface, ip):
        """取地址状态（Preferred / Tentative / Duplicate …）；查不出来返回 None"""
        import platform
        from core import syscmd

        if platform.system() != "Windows":
            return None
        if not _is_safe_interface_name(interface) or not _is_valid_ipv4(ip):
            self.log(f"查询地址状态被拒绝: 非法参数 {interface!r} {ip!r}")
            return None
        try:
            out = syscmd.run(
                ['powershell', '-NoProfile', '-Command',
                 "(Get-NetIPAddress -InterfaceAlias '%s' -IPAddress '%s' "
                 "-ErrorAction SilentlyContinue).AddressState" % (interface, ip)],
                capture_output=True, text=True, encoding='utf-8', errors='ignore',
                timeout=30).stdout or ''
            return out.strip() or None
        except Exception:                            # noqa: BLE001
            return None

    def wait_addr_preferred(self, interface, ip, timeout=5.0):
        """
        等地址从 Tentative 变 Preferred（Windows DAD 完成）。

        为什么必须等（2026-09-15 实测）：`netsh add address` 成功后地址会先进
        **Tentative**（默认 3 次重复地址检测），这期间**不能 bind** —— 立刻启动设备
        会报 `[WinError 10049] The requested address is not valid in its context`，
        看起来像"设备启动失败"，其实只是加完 IP 太急。
        一劳永逸的办法是关掉测试网卡的 DAD：
            netsh interface ipv4 set interface "<网卡>" dadtransmits=0 store=persistent

        :return: True=已 Preferred；False=超时（地址还在探测，已记提示）；None=查不出来（不阻塞）
        """
        import time

        deadline = time.time() + max(0.0, timeout)
        while True:
            state = self.addr_state(interface, ip)
            if state is None:
                return None                          # 非 Windows / 无 PowerShell：不阻塞
            if state.lower() == 'preferred':
                return True
            if time.time() >= deadline:
                self.log(f"提示: {ip} 仍是 {state}（DAD 未完成），启动设备可能绑定失败；"
                         f"建议执行 netsh interface ipv4 set interface \"{interface}\" "
                         f"dadtransmits=0 store=persistent 关掉 DAD")
                return False
            time.sleep(0.2)

    def add_ip_to_interface(self, interface, ip, subnet_mask):
        """将IP地址添加到网络接口（Windows使用netsh）"""
        import platform
        from core import syscmd

        if platform.system() != "Windows":
            return True  # 非Windows系统暂不支持

        if not subnet_mask:
            subnet_mask = "255.255.255.0"

        try:
            # 首先检查IP是否已存在
            if self.ip_exists_on_interface(interface, ip):
                # 已存在：无法证明是后端加的，不登记（否则删除设备时会误删
                # 用户手工配置的 IP）
                # self.log(f"IP地址 {ip} 已存在于网卡 {interface}")
                return True

            # 添加IP地址到接口
            cmd = ['netsh', 'interface', 'ip', 'add', 'address',
                   interface, ip, subnet_mask]
            result = syscmd.run(cmd, capture_output=True, text=True, encoding='gbk', errors='ignore',
                                    timeout=30)

            if result.returncode == 0:
                # self.log(f"成功添加IP地址 {ip}/{subnet_mask} 到网卡 {interface}")
                self._track_ip(interface, ip)  # 登记：这是后端加的
                # 等 DAD 完成再返回：Tentative 期间地址不可 bind（见 wait_addr_preferred）
                self.wait_addr_preferred(interface, ip)
                return True

            # add 失败的兜底：若是并发下"别人刚好先加上了"（本后端另一线程或用户），
            # IP 现在已存在，对调用方而言结果等价于成功，不报错
            if self.ip_exists_on_interface(interface, ip):
                return True
            self.log(f"添加IP地址失败: rc={result.returncode} "
                     f"out={(result.stdout or '').strip()!r} err={(result.stderr or '').strip()!r}")
            return False

        except Exception as e:
            self.log(f"添加IP地址异常: {e}")
            return False
    def remove_ip_from_interface(self, interface, ip):
        """从网络接口移除IP地址"""
        import platform
        from core import syscmd

        if platform.system() != "Windows":
            return True  # 非Windows系统暂不支持

        try:
            cmd = ['netsh', 'interface', 'ip', 'delete', 'address',
                   interface, ip]
            result = syscmd.run(cmd, capture_output=True, text=True, encoding='gbk', errors='ignore',
                                    timeout=30)

            if result.returncode == 0:
                # self.log(f"成功从网卡 {interface} 删除IP地址 {ip}")
                self._untrack_ip(interface, ip)  # 移除登记
                return True
            else:
                # 同 add：netsh 的原因可能只在 stdout，两个流都记才查得动
                self.log(f"删除IP地址失败: rc={result.returncode} "
                         f"out={(result.stdout or '').strip()!r} err={(result.stderr or '').strip()!r}")
                return False

        except Exception as e:
            self.log(f"删除IP地址异常: {e}")
            return False
