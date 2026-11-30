"""
全局计时器模块
提供高精度的全局时间计数服务，用于同步所有设备的寄存器更新
"""
import threading
import time


class GlobalTimer:
    """
    全局计时器（单例模式）
    提供统一的时间计数服务，所有设备共享同一个计时器
    """
    _instance = None
    _lock = threading.Lock()
    
    def __new__(cls):
        """单例模式实现"""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance
    
    def __init__(self, precision_ms=10):
        """
        初始化全局计时器
        
        :param precision_ms: 计时精度（毫秒），默认10ms
        """
        if self._initialized:
            return
            
        self.precision_ms = precision_ms
        self.current_count = 0
        self.lock = threading.RLock()
        self.running = False
        self.timer_thread = None
        self._initialized = True
        
        # 启动计时器线程
        self.start()
    
    def _timer_loop(self):
        """计时器线程循环"""
        while self.running:
            time.sleep(self.precision_ms / 1000.0)
            with self.lock:
                self.current_count += 1
    
    def start(self):
        """启动计时器"""
        if self.running:
            return
        # 上次 stop() 的旧线程可能还没退出（join 只有 1 秒超时）：
        # 直接再开新线程会出现两个线程同时自增 current_count，全局时间双倍速流逝。
        # 所以先确认旧线程真正死掉；等不到就放弃本次启动，宁可不启动也不双跑。
        old = self.timer_thread
        if old is not None and old.is_alive():
            self.running = False        # 确保旧线程的循环条件为 False
            old.join(timeout=2)
            if old.is_alive():
                return
        self.running = True
        self.timer_thread = threading.Thread(target=self._timer_loop, daemon=True)
        self.timer_thread.start()

    def stop(self):
        """停止计时器"""
        self.running = False
        # ident 为 None 说明线程还没真正 start，此时 join 会抛
        # RuntimeError: cannot join thread before it is started
        if self.timer_thread is not None and self.timer_thread.ident is not None:
            self.timer_thread.join(timeout=1)
    
    def get_count(self):
        """
        获取当前计数值（线程安全）
        :return: 当前计数值（计数单位）
        """
        with self.lock:
            return self.current_count
    
    def get_elapsed(self, last_count):
        """
        计算时间差（计数单位）
        :param last_count: 上次计数值，如果是None则返回0
        :return: 时间差（计数单位）
        """
        current = self.get_count()
        if last_count is None:
            return 0
        # 64位整数，无需处理溢出（10ms精度可持续运行584年）
        return current - last_count
    
    def get_elapsed_ms(self, last_count):
        """
        计算时间差（毫秒）
        :param last_count: 上次计数值
        :return: 时间差（毫秒）
        """
        elapsed = self.get_elapsed(last_count)
        return elapsed * self.precision_ms
