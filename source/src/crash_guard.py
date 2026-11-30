# -*- coding: utf-8 -*-
"""
崩溃仪表：让"看不到原因"的崩溃留下证据。

背景（2026-09-15 实测）：打包成窗口程序（console=False）后，Python 的 stderr 没人接，
于是
  - Tk 回调里的 Python 异常（`report_callback_exception`）**完全看不见**；
  - 工作线程里的未捕获异常（`threading.excepthook`）也看不见；
  - 原生库（如 Tcl/Tk）访问违例直接把进程带走，Python 层**什么都没留下**
    （实测崩在 tcl9tk90.dll，应用日志只有启动那两行）。

本模块把这三类都落到 `<日志目录>/cm941sim_crash.log`：
  - `faulthandler`：原生崩溃时**转储所有线程的 Python 栈**（谁在什么位置进的 Tk）；
  - `sys.excepthook` / `threading.excepthook`：主线程与工作线程的未捕获异常；
  - `report_callback_exception`：Tk 事件回调里的异常（挂到 Tk root 上）。

用法（GUI 启动早期调一次）：
    from crash_guard import install
    install(root)          # 没有 Tk root 时传 None（如纯后端进程）

全部是"尽力而为"：任何异常都不允许影响主流程。
"""

import faulthandler
import os
import sys
import threading
import time
import traceback

CRASH_LOG_NAME = 'cm941sim_crash.log'
_state = {'installed': False, 'path': None}


def crash_log_path():
    """
    崩溃日志路径：跟随**运行期日志目录**（打包版=exe 同目录，源码版=src/）。

    优先取 `logger.log_dir`（测试/临时重定向会改它），取不到再退回 `get_log_dir()`。
    """
    base = None
    try:
        from sim_logger import logger
        base = getattr(logger, 'log_dir', None)
    except Exception:                               # noqa: BLE001
        base = None
    if not base:
        try:
            from sim_logger import get_log_dir
            base = get_log_dir()
        except Exception:                           # noqa: BLE001
            base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, CRASH_LOG_NAME)


def _write(text):
    """崩溃日志一律"写进去就不管"：出错也绝不抛"""
    path = _state.get('path') or crash_log_path()
    try:
        with open(path, 'a', encoding='utf-8') as f:
            f.write(text if text.endswith('\n') else text + '\n')
            f.flush()
    except Exception:                               # noqa: BLE001
        pass


def _stamp(kind):
    return '\n===== %s %s =====\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), kind)


def _excepthook(exc_type, exc, tb):
    _write(_stamp('未捕获异常（主线程）')
           + ''.join(traceback.format_exception(exc_type, exc, tb)))
    try:                                            # 仍按默认行为打到 stderr（有人在看时）
        sys.__excepthook__(exc_type, exc, tb)
    except Exception:                               # noqa: BLE001
        pass


def _thread_excepthook(args):
    _write(_stamp('未捕获异常（线程 %s）' % getattr(args.thread, 'name', '?'))
           + ''.join(traceback.format_exception(args.exc_type, args.exc_value,
                                                args.exc_traceback)))


def _tk_callback_exception(exc_type, exc, tb):
    """Tk 事件回调里的异常：窗口程序里原来完全看不到，现在落盘 + 记一条日志"""
    text = ''.join(traceback.format_exception(exc_type, exc, tb))
    _write(_stamp('Tk 回调异常') + text)
    try:
        from sim_logger import logger
        logger.error('Tk 回调异常: %s: %s' % (getattr(exc_type, '__name__', exc_type), exc))
    except Exception:                               # noqa: BLE001
        pass


def install(root=None):
    """
    装好三类兜底。重复调用安全（只装一次）。
    :param root: Tk root（可选）。给了就接管它的 report_callback_exception。
    :return: 崩溃日志路径（失败也返回路径，便于打日志）
    """
    path = crash_log_path()
    _state['path'] = path
    try:
        os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    except Exception:                               # noqa: BLE001
        pass
    if _state['installed']:
        return path
    try:
        # 原生崩溃（如 Tcl/Tk 访问违例）时转储所有线程的 Python 栈
        fh = open(path, 'a', encoding='utf-8')
        faulthandler.enable(file=fh, all_threads=True)
        _state['faulthandler_file'] = fh            # 必须持有引用，否则被 GC 关掉
    except Exception as e:                          # noqa: BLE001
        _write('faulthandler 启用失败: %s' % e)
    try:
        sys.excepthook = _excepthook
    except Exception:                               # noqa: BLE001
        pass
    try:
        if hasattr(threading, 'excepthook'):
            threading.excepthook = _thread_excepthook
    except Exception:                               # noqa: BLE001
        pass
    if root is not None:
        try:
            root.report_callback_exception = _tk_callback_exception
        except Exception as e:                      # noqa: BLE001
            _write('接管 Tk report_callback_exception 失败: %s' % e)
    _state['installed'] = True
    _write(_stamp('崩溃仪表已启用（faulthandler + excepthook + Tk 回调）'))
    return path


def dump_all_threads(reason='手动转储'):
    """主动转储一次所有线程栈（排查卡死时用）"""
    _write(_stamp(reason))
    try:
        faulthandler.dump_traceback(file=open(_state.get('path') or crash_log_path(), 'a',
                                              encoding='utf-8'), all_threads=True)
    except Exception:                               # noqa: BLE001
        pass
