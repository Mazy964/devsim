# -*- coding: utf-8 -*-
"""
外部命令统一入口（netsh / powershell / ipconfig / ping 都走这里）。

**为什么必须单独一层**：交付物是 **windowed（noconsole）** exe —— 进程自己没有控制台。
这种进程再用 `subprocess` 起一个控制台程序时，Windows 会给子进程**新建一个控制台窗口**，
现场表现就是"批量创建设备时黑窗口一个接一个地闪"（模式2 每加一个 IP 要起一次 netsh /
powershell，30 台设备就是几十次闪烁）。

加 `creationflags=CREATE_NO_WINDOW`（0x08000000）后：子进程照常执行、**不建窗口**，
`capture_output=True` 依旧能拿到 stdout/stderr —— 也就是说旧代码里"netsh 把原因写在
stdout"这类依赖（见《源码优化说明》§9.22 添加 IP 失败排查）完全不受影响。

Windows 之外该常量不存在，取 0 即"不加标志"，行为与 `subprocess` 原生一致。
"""
import subprocess

# Windows: 0x08000000（CREATE_NO_WINDOW）；其它平台取 0
CREATE_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)


def _apply_flags(kwargs):
    """给 subprocess 参数补上"不建控制台窗口"；调用方显式传了就不覆盖"""
    if CREATE_NO_WINDOW and 'creationflags' not in kwargs:
        kwargs['creationflags'] = CREATE_NO_WINDOW
    return kwargs


def run(cmd, **kwargs):
    """`subprocess.run` 的包装：默认不弹控制台窗口"""
    return subprocess.run(cmd, **_apply_flags(kwargs))


def check_output(cmd, **kwargs):
    """`subprocess.check_output` 的包装：默认不弹控制台窗口"""
    return subprocess.check_output(cmd, **_apply_flags(kwargs))


def popen(cmd, **kwargs):
    """`subprocess.Popen` 的包装：默认不弹控制台窗口"""
    return subprocess.Popen(cmd, **_apply_flags(kwargs))
