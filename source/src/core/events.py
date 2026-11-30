# -*- coding: utf-8 -*-
"""
事件总线（后端 -> 前端 的通知通道）

前后端分层后，前端不再去"轮询后端对象内部状态"，而是订阅事件：

    bus.subscribe('device_state_changed', lambda **kw: ...)

约定：
    - 回调**可能在任何线程被调用**（例如设备状态是后台线程刷新的），
      tkinter 前端必须在回调里用 `root.after(0, ...)` 切回主线程；
    - 单个回调抛异常不会影响其它回调，也不会影响后端主流程（记一条 ERROR 日志）；
    - emit 返回实际成功调用的回调数量，便于测试与排查。
"""
import threading

from sim_logger import logger

# 事件主题（前端可订阅的契约，新增主题请同步 core/rpc.py 的契约说明）
TOPICS = (
    'device_added',          # payload: device
    'device_removed',        # payload: device, device_id
    'device_state_changed',  # payload: device, status
    'devices_saved',         # payload: path, count
    'devices_restored',      # payload: restored, skipped
    'memory_changed',        # payload: device, mem_type
    'register_config_changed',  # payload: device, mem_type（单个寄存器的单独配置被改）
)


class EventBus:
    """极简同步事件总线（线程安全、回调隔离）"""

    def __init__(self):
        self._callbacks = {topic: [] for topic in TOPICS}
        self._lock = threading.RLock()

    def subscribe(self, topic, callback):
        """
        订阅事件；返回一个"取消订阅"的可调用对象（便于前端在窗口关闭时清理）
        """
        if topic not in self._callbacks:
            raise ValueError(f"未知事件主题: {topic}（可用: {', '.join(TOPICS)}）")
        with self._lock:
            self._callbacks[topic].append(callback)

        def unsubscribe():
            self.unsubscribe(topic, callback)

        return unsubscribe

    def unsubscribe(self, topic, callback):
        with self._lock:
            if topic in self._callbacks and callback in self._callbacks[topic]:
                self._callbacks[topic].remove(callback)

    def emit(self, topic, **payload):
        """广播事件；返回成功执行的回调数"""
        with self._lock:
            callbacks = list(self._callbacks.get(topic, ()))
        ok = 0
        for callback in callbacks:
            try:
                callback(**payload)
                ok += 1
            except Exception as e:
                logger.error(f"事件回调执行失败（{topic}）: {e}")
        return ok

    def subscriber_count(self, topic=None):
        with self._lock:
            if topic is None:
                return {t: len(cbs) for t, cbs in self._callbacks.items()}
            return len(self._callbacks.get(topic, ()))

    def clear(self):
        with self._lock:
            for topic in self._callbacks:
                self._callbacks[topic].clear()
