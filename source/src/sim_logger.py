"""
CM941Sim 日志模块
按照工作守则第8章的日志记录规范实现

------------------------------------------------------------
本次优化（对照《优化建议.md》P0-1）：
1. 日志路径不再依赖"当前工作目录"：
   打包运行 = exe 所在目录，源码运行 = 本文件所在目录（即工作守则 8.3 的"项目根目录"）。
   以前用裸文件名 'cm941sim.log'，换一种启动方式（快捷方式/脚本改起始位置）日志就落到
   别的地方，现场出现过"根目录一份 593MB + _internal 里还有一份 30MB"的怪现象。
2. 增加按大小轮转：单文件默认 20MB，保留 5 份历史（cm941sim.log.1 … .5），
   磁盘占用有上限；实测原来 4 个月涨到 593MB / 673 万行，且永不清理。
3. 退出时自动刷盘（atexit + shutdown()）：缓冲区里最多 BUFFER_SIZE 条日志不会再随
   进程退出丢失。
4. 控制台回显可开关：源码运行默认开（方便调试），打包运行默认关
   （GUI 已有日志框，黑窗口刷屏既占 I/O 又是噪音）；可用环境变量
   CM941SIM_LOG_CONSOLE=1/0 强制覆盖。
5. 新增 UI 回调 set_ui_sink()：GUI 日志框与文件日志共用同一份数据源，
   避免"GUI 自己 open/append 文件、DHCP 模块又用 logger 写另一个文件"的双写问题。

日志格式与级别前缀保持原样（工作守则 8.2/8.1）：
    [YYYY-MM-DD HH:MM:SS] 操作内容
    [YYYY-MM-DD HH:MM:SS] WARNING: 警告内容
    [YYYY-MM-DD HH:MM:SS] ERROR: 错误内容
"""
import atexit
import datetime
import os
import sys
import threading


def get_log_dir():
    """
    日志目录：打包后=exe 所在目录；源码运行=本文件所在目录。

    不再使用 os.getcwd()，避免日志位置随启动方式漂移。
    """
    if getattr(sys, 'frozen', False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


class SimLogger:
    """CM941Sim 统一日志记录器（带缓冲、按大小轮转、线程安全）"""

    _instance = None
    _lock = threading.Lock()

    # 缓冲配置
    FLUSH_INTERVAL = 5.0   # 定时刷盘间隔（秒）
    BUFFER_SIZE = 100      # 缓冲区达到该条数时立即刷盘
    FLUSH_ON_ERROR = True  # 错误级别日志立即刷盘

    # 轮转配置（0 表示不限制）
    MAX_BYTES = 20 * 1024 * 1024   # 单个日志文件上限 20MB
    BACKUP_COUNT = 5               # 保留的历史文件个数（.1 ~ .5）

    LOG_FILENAME = 'cm941sim.log'

    # 日志级别（默认 INFO：工作守则要求的关键操作、状态变化都记录）
    LEVELS = {'DEBUG': 10, 'INFO': 20, 'WARNING': 30, 'ERROR': 40}
    DEFAULT_LEVEL = 'INFO'

    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._initialized = True

        self.log_dir = get_log_dir()
        self.log_file = os.path.join(self.log_dir, self.LOG_FILENAME)

        self._buffer = []
        self._buffer_lock = threading.Lock()
        self._file_lock = threading.Lock()      # 轮转/写文件互斥
        self._stop_event = threading.Event()
        self._timer = None
        self._ui_sink = None
        self._ui_sink_lock = threading.Lock()

        # 控制台回显：源码运行默认开，打包运行默认关
        self.console_echo = not getattr(sys, 'frozen', False)
        env_echo = os.environ.get('CM941SIM_LOG_CONSOLE')
        if env_echo is not None:
            self.console_echo = env_echo.strip() not in ('0', '', 'false', 'False')

        # 日志级别：默认 INFO；排查问题时可用环境变量 CM941SIM_LOG_LEVEL=DEBUG 打开详细日志
        self.level = self.LEVELS[self.DEFAULT_LEVEL]
        env_level = os.environ.get('CM941SIM_LOG_LEVEL')
        if env_level and env_level.strip().upper() in self.LEVELS:
            self.level = self.LEVELS[env_level.strip().upper()]

        # 进程退出时兜底刷盘（daemon 线程会被直接杀掉，缓冲区内容靠这里落盘）
        atexit.register(self.shutdown)

    # ------------------------------------------------------------------ 配置
    def set_ui_sink(self, callback):
        """
        注册日志界面回调（例如 GUI 的日志框）。

        :param callback: 接收一行已格式化日志的函数；传 None 取消注册
        """
        with self._ui_sink_lock:
            self._ui_sink = callback

    def set_console_echo(self, enabled):
        """开关控制台回显"""
        self.console_echo = bool(enabled)

    # ------------------------------------------------------------------ 内部
    def _start_flush_timer(self):
        """启动定时刷盘线程（全局只应有一个）

        "检查 None → 创建 → 赋值"必须整体持锁：两个线程同时首次写日志时，
        无锁的 check-then-set 会各自建出一个 flush 线程。
        复用 _buffer_lock：调用点（_emit）在锁外调用本方法，且新线程启动后
        先在 _stop_event.wait 上睡 FLUSH_INTERVAL 秒才会碰 _buffer_lock，
        锁内 start 不会自死锁。
        """
        with self._buffer_lock:
            if self._timer is not None:
                return
            self._timer = threading.Thread(target=self._flush_loop, daemon=True)
            self._timer.start()

    def _flush_loop(self):
        """定时刷盘循环"""
        while not self._stop_event.wait(self.FLUSH_INTERVAL):
            self.flush()

    def _format_message(self, message):
        """格式化日志消息：[YYYY-MM-DD HH:MM:SS] 操作内容"""
        timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        return f"[{timestamp}] {message}"

    def _enabled(self, level_name):
        """当前级别是否会输出该级别日志"""
        return self.LEVELS.get(level_name, 20) >= self.level

    def _emit(self, formatted, level_error=False):
        """统一出口：控制台/UI/缓冲区"""
        if self.console_echo:
            try:
                print(formatted)
            except Exception:
                pass

        with self._ui_sink_lock:
            sink = self._ui_sink
        if sink is not None:
            try:
                sink(formatted)
            except Exception:
                pass        # 界面已关闭等情况忽略，不能因为 UI 影响写日志

        with self._buffer_lock:
            self._buffer.append(formatted)
            need_flush = len(self._buffer) >= self.BUFFER_SIZE
        # ERROR 立即刷盘：必须先 append 再 flush，否则这条错误消息本身丢失、
        # 只落盘了缓冲区里的旧消息（以前就是这个问题导致错误日志不进文件）
        if level_error and self.FLUSH_ON_ERROR:
            self.flush()
            return
        if need_flush:
            self.flush()
        else:
            self._start_flush_timer()

    def _rotate_if_needed(self):
        """按大小轮转：cm941sim.log -> .1 -> .2 … 超过 BACKUP_COUNT 的删除。调用方需持有 _file_lock"""
        if not self.MAX_BYTES:
            return
        try:
            if not os.path.exists(self.log_file):
                return
            if os.path.getsize(self.log_file) < self.MAX_BYTES:
                return
        except OSError:
            return

        try:
            if self.BACKUP_COUNT <= 0:
                os.remove(self.log_file)
                return
            oldest = f"{self.log_file}.{self.BACKUP_COUNT}"
            if os.path.exists(oldest):
                os.remove(oldest)
            for index in range(self.BACKUP_COUNT - 1, 0, -1):
                src = f"{self.log_file}.{index}"
                if os.path.exists(src):
                    os.replace(src, f"{self.log_file}.{index + 1}")
            os.replace(self.log_file, f"{self.log_file}.1")
        except OSError as e:
            self._console_fallback(f"[日志] 轮转日志文件失败: {e}")

    def _console_fallback(self, text):
        """日志系统自身出错时的兜底输出"""
        try:
            print(text)
        except Exception:
            pass

    # ------------------------------------------------------------------ 对外
    def set_level(self, level):
        """
        设置日志级别：'DEBUG' / 'INFO' / 'WARNING' / 'ERROR'（或对应数值）。

        默认 INFO（工作守则 8.1 要求的关键操作、状态变化照常记录）；
        现场排查问题时可以调成 DEBUG 打开详细日志，不必改代码：
            setx CM941SIM_LOG_LEVEL DEBUG      :: 然后重启程序
        """
        if isinstance(level, str):
            name = level.strip().upper()
            if name not in self.LEVELS:
                raise ValueError(f"未知日志级别: {level}（可选 {'/'.join(self.LEVELS)}）")
            self.level = self.LEVELS[name]
        else:
            self.level = int(level)

    def debug(self, message):
        """记录调试级别日志（默认不输出，set_level('DEBUG') 或环境变量打开）"""
        if self._enabled('DEBUG'):
            self._emit(self._format_message(f"DEBUG: {message}"))

    def info(self, message):
        """记录信息级别日志（关键操作、状态变化）"""
        if self._enabled('INFO'):
            self._emit(self._format_message(message))

    def warning(self, message):
        """记录警告级别日志（参数错误、配置问题）"""
        if self._enabled('WARNING'):
            self._emit(self._format_message(f"WARNING: {message}"))

    def error(self, message):
        """记录错误级别日志（异常、错误）"""
        if self._enabled('ERROR'):
            self._emit(self._format_message(f"ERROR: {message}"), level_error=True)

    def flush(self):
        """将缓冲区内容写入文件（必要时先轮转）"""
        with self._buffer_lock:
            if not self._buffer:
                return
            messages = self._buffer[:]
            self._buffer.clear()
        try:
            with self._file_lock:
                # 日志目录可能被外部删掉（测试拆临时目录、用户误删），写前自愈重建，
                # 否则之后的每条日志都会刷一条"写入日志文件失败"
                os.makedirs(os.path.dirname(self.log_file) or '.', exist_ok=True)
                self._rotate_if_needed()
                with open(self.log_file, 'a', encoding='utf-8') as f:
                    f.writelines(m + '\n' for m in messages)
        except Exception as e:
            self._console_fallback(f"[日志] 写入日志文件失败: {e}")

    def shutdown(self):
        """停止定时线程并刷盘（进程退出前调用，可重复调用）"""
        self._stop_event.set()
        self.flush()


# 全局日志实例
logger = SimLogger()


# 兼容性函数，方便直接调用
def log(message):
    """记录日志（信息级别）"""
    logger.info(message)


def log_error(message):
    """记录错误日志"""
    logger.error(message)


def log_warning(message):
    """记录警告日志"""
    logger.warning(message)


if __name__ == "__main__":
    # 测试日志功能
    log("测试日志")
    log_error("测试错误日志")
    log_warning("测试警告日志")
    logger.shutdown()
    print(f"日志文件: {logger.log_file}")
