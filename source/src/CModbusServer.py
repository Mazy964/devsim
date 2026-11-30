import os
import socket
import threading
import uuid
import time
import struct
from handler import *
from copy import deepcopy as deepcopy
from global_timer import GlobalTimer
from sim_logger import logger
from modbus_framing import ModbusTcpFramer, process_frames

STOPED = -1
READY = 0
RUNNING = 1

def _env_int(name, default, minimum=1):
    """读整型环境变量；非法值回落默认（与 server.py 同款）。"""
    try:
        return max(minimum, int(str(os.environ.get(name, '')).strip() or default))
    except (TypeError, ValueError):
        return default

# TCP 连接上限（工作守则 14.2：静态IP设备每台默认 4 路，连接满时静默拒绝、不记日志）。
# 双网关卡热备时两张卡各占一条；CM941SIM_MAX_CONNECTIONS 可调，
# 设成 1 即"单链接从站"负对照（2026-11-20 双链接治理，与 server.py 对齐）。
MAX_CONNECTIONS = _env_int('CM941SIM_MAX_CONNECTIONS', 4)
# 监听/收发 socket 的轮询超时：让 accept()/recv() 定期返回，stop() 才能及时生效
SOCKET_POLL_TIMEOUT = 0.5


class CModbusServer(threading.Thread):
    MAX_CONNECTIONS = MAX_CONNECTIONS

    def __init__(self, addr, port, address_maps=None, external_mem=None):
        threading.Thread.__init__(self)
        self.__addr__ = addr
        self.__port__ = port
        self.mem = {}
        self.__socket__ = None
        self.clientmap = {}
        self.clientmap_lock = threading.Lock()  # 添加线程锁
        # 内存/配置互斥锁：保护 mem 的写入（setmemvalue/set_change_mode/
        # _update_memory_if_needed）不被多客户端收发线程并发交叉。
        # 注意：持锁期间不要调用会回调外部（如 UI、网络发送）的函数，避免死锁。
        self._mem_lock = threading.RLock()
        # 如果传入了外部内存，直接使用；否则创建新内存
        if external_mem is not None and isinstance(external_mem, dict):
            self.mem = external_mem
        else:
            self.__initmem__()
        self._initsocket(self.__addr__, self.__port__)
        self.__workstatus__ = 0
        self.id = uuid.uuid4()
        self.__updateinterval = 1000  # 数据更新间隔，单位 毫秒
        self.__mode__ = 0
        self.__flag__ = 0
        self.__funchandler = CCMDhandler()
        self.__accept_thread = None       # 监听线程（stop() 时回收）
        self.__client_threads = []        # 每个连接一个收发线程（仅用于回收统计）
        self.timeout = 0.01
        self.timesticky = 0.0
        self.retra_flag = False
        self.retra_data = None
        self.__cnt = 0

        # 新增：地址映射（仅XML设备使用）
        # 统一归一化成包装结构 {'addresses','address_map','reverse_map'}——
        # 历史上有人把扁平 {索引: 地址} 直接传进来，找 'reverse_map' 永远落空，
        # 静默退回线性映射（非连续地址的 XML 设备会读错寄存器）
        self.address_maps = {mt: normalize_address_map(raw)
                             for mt, raw in (address_maps or {}).items()}

        # 新增：变化模式配置（每种寄存器类型独立配置）
        self.change_modes = {
            'coils': {'mode': 'fixed', 'value': 1, 'flip_time': 1000},
            'disinput': {'mode': 'fixed', 'value': 1, 'flip_time': 1000},
            'holdreg': {'mode': 'fixed', 'value': 136, 'min': 0, 'max': 65535, 'step': 100},
            'inputreg': {'mode': 'fixed', 'value': 136, 'min': 0, 'max': 65535, 'step': 100}
        }

        # 记录每种寄存器上次更新时的计数值
        self.last_update_count = {
            'coils': None,
            'disinput': None,
            'holdreg': None,
            'inputreg': None
        }

        # 附加状态（用于翻转、递增等模式）
        self.flip_state = {'coils': False, 'disinput': False}
        self.current_values = {'holdreg': 0, 'inputreg': 0}

        # 单独配置的寄存器（跳过全局自动更新）
        self.register_configs = {
            'coils': {},
            'disinput': {},
            'holdreg': {},
            'inputreg': {}
        }

        # 如果传入了外部内存，从内存中读取初始值，同步到flip_state和current_values
        if external_mem is not None and isinstance(external_mem, dict):
            self._sync_flip_state_and_current_values()

    def _sync_flip_state_and_current_values(self):
        """从外部内存同步flip_state和current_values"""
        try:
            # 同步线圈和离散输入的flip_state
            if 'coils' in self.mem and len(self.mem['coils']) > 0:
                self.flip_state['coils'] = (self.mem['coils'][0] == 1)

            if 'disinput' in self.mem and len(self.mem['disinput']) > 0:
                self.flip_state['disinput'] = (self.mem['disinput'][0] == 1)

            # 同步保持寄存器和输入寄存器的current_values
            if 'holdreg' in self.mem and len(self.mem['holdreg']) >= 2:
                self.current_values['holdreg'] = struct.unpack('>H', self.mem['holdreg'][0:2])[0]

            if 'inputreg' in self.mem and len(self.mem['inputreg']) >= 2:
                self.current_values['inputreg'] = struct.unpack('>H', self.mem['inputreg'][0:2])[0]
        except Exception as e:
            logger.error(f"同步flip_state和current_values失败: {e}")

    def __del__(self):
        try:
            self.__socket__.close()
        except:
            pass

    def __initmem__(self):
        # 初始值规范（非XML设备）：布尔量寄存器默认为1，保持寄存器和输入寄存器默认为136
        # XML设备：所有寄存器默认为0（通过_apply_memory_size_from_xml方法应用）
        # 注意：这里只是初始化一个最小的内存块，实际大小会在启动时根据配置调整
        # 这样可以避免预先分配大量不必要的内存
        #
        # 必须用 bytearray：handler 的写操作是 buffer[offset:offset+2] = value，
        # 而 struct.pack 返回不可变的 bytes，一旦写寄存器就会 TypeError
        # （异常会沿 _getrespdata 抛给 process_frames，回 0x04 服务器故障）。
        self.mem['inputreg'] = bytearray(struct.pack('>H', 136))
        self.mem['holdreg'] = bytearray(struct.pack('>H', 136))
        self.mem['coils'] = bytearray([1 for i in range(1)])  # 至少1个线圈
        self.mem['disinput'] = bytearray([1 for i in range(1)])  # 至少1个离散输入

    def _modbus_addr_to_index(self, mem_type, modbus_addr):
        """
        将Modbus地址转换为内存索引
        :param mem_type: 内存类型（'coils', 'disinput', 'inputreg', 'holdreg'）
        :param modbus_addr: Modbus地址（0-based，来自ModbusTCP协议请求）
        :return: 内存索引，如果地址不在映射中则返回None

        地址映射说明：
        - modbus_addr 是ModbusTCP协议中的0-based地址（实际传输的地址）
        - reverse_map 的键是完整的Modbus地址（1-based）
        - 线圈（00001-09999）：reverse_map键为1-9999，需要modbus_addr + 1
        - 离散输入（10001-19999）：reverse_map键为10001-19999，需要modbus_addr + 10001
        - 输入寄存器（30001-39999）：reverse_map键为30001-39999，需要modbus_addr + 30001
        - 保持寄存器（40001-49999）：reverse_map键为40001-49999，需要modbus_addr + 40001
        """
        reverse_map = self.address_maps.get(mem_type, {}).get('reverse_map', {})

        if reverse_map:
            # 使用地址映射（仅XML设备）
            # 将0-based协议地址转换为完整的Modbus地址（1-based）用于查找
            if mem_type == 'coils':
                # 线圈：0-based + 1 = 1-based (1-9999)
                lookup_addr = modbus_addr + 1
            elif mem_type == 'disinput':
                # 离散输入：0-based + 10001 = 1-based (10001-19999)
                lookup_addr = modbus_addr + 10001
            elif mem_type == 'inputreg':
                # 输入寄存器：0-based + 30001 = 1-based (30001-39999)
                lookup_addr = modbus_addr + 30001
            elif mem_type == 'holdreg':
                # 保持寄存器：0-based + 40001 = 1-based (40001-49999)
                lookup_addr = modbus_addr + 40001
            else:
                return None

            return reverse_map.get(lookup_addr)
        else:
            # 没有地址映射，使用线性映射（非XML设备）
            return modbus_addr

    def _check_addr_range(self, mem_type, start_addr, qty):
        """
        检查地址范围是否有效
        :param mem_type: 内存类型
        :param start_addr: 起始地址（Modbus协议中的0-based地址）
        :param qty: 数量
        :return: (是否有效, 结束地址, 起始索引)

        地址映射说明：
        - start_addr 是ModbusTCP协议中的0-based地址
        - reverse_map 的键是完整的Modbus地址（1-based）
        - 需要正确转换地址用于查找
        """
        if mem_type not in self.mem:
            return False, None, None

        reverse_map = self.address_maps.get(mem_type, {}).get('reverse_map', {})

        if reverse_map:
            # 使用地址映射（仅XML设备）
            # 将0-based协议地址转换为完整的Modbus地址（1-based）用于查找
            if mem_type == 'coils':
                start_lookup = start_addr + 1  # 线圈：0-based + 1 = 1-based
            elif mem_type == 'disinput':
                start_lookup = start_addr + 10001  # 离散输入：0-based + 10001 = 1-based
            elif mem_type == 'inputreg':
                start_lookup = start_addr + 30001  # 输入寄存器：0-based + 30001 = 1-based
            elif mem_type == 'holdreg':
                start_lookup = start_addr + 40001  # 保持寄存器：0-based + 40001 = 1-based
            else:
                return False, None, None

            # 检查所有地址是否都在映射中
            for i in range(qty):
                lookup_addr = start_lookup + i
                if lookup_addr not in reverse_map:
                    return False, None, None

            start_index = reverse_map[start_lookup]
            end_addr = start_addr + qty - 1
            return True, end_addr, start_index
        else:
            # 没有地址映射，使用线性映射（非XML设备）
            mem_size = len(self.mem[mem_type])
            if mem_type in ['holdreg', 'inputreg']:
                mem_size = mem_size // 2
            if start_addr + qty > mem_size:
                return False, None, None
            return True, start_addr + qty - 1, start_addr

    def set_change_mode(self, mem_type, mode, **params):
        """
        设置寄存器变化模式

        :param mem_type: 内存类型 ('coils', 'disinput', 'holdreg', 'inputreg')
        :param mode: 变化模式 ('fixed', 'flip', 'increment', 'decrement')
        :param params: 模式参数（如 flip_time, value, min, max, step, increment 等）
        """
        # 与客户端收发线程互斥：配置/内存整体改完之前不允许读到"改了一半"的状态
        with self._mem_lock:
            self._set_change_mode_locked(mem_type, mode, **params)

    def _set_change_mode_locked(self, mem_type, mode, **params):
        """set_change_mode 的实际实现，调用方须已持有 self._mem_lock"""
        if mem_type not in self.change_modes:
            logger.warning(f"无效的内存类型: {mem_type}")
            return
        self.change_modes[mem_type].update({'mode': mode, **params})

        # 清空单独配置（批量设置会覆盖单独配置）
        if hasattr(self, 'register_configs') and mem_type in self.register_configs:
            self.register_configs[mem_type].clear()

        # 重置last_update_count，使新配置立即生效
        timer = GlobalTimer()
        self.last_update_count[mem_type] = timer.get_count()

        # 如果提供了初始值，更新内存、flip_state或current_values
        if 'value' in params:
            value = params['value']

            # 处理布尔量寄存器（coils, disinput）
            if mem_type in ['coils', 'disinput']:
                # 设置内存
                if mem_type in self.mem:
                    for i in range(len(self.mem[mem_type])):
                        self.mem[mem_type][i] = value & 0x01
                # flip模式：设置flip_state
                if mode == 'flip':
                    self.flip_state[mem_type] = (value == 1)

            # 处理数值型寄存器（holdreg, inputreg）
            elif mem_type in ['holdreg', 'inputreg']:
                # 设置内存
                value_bytes = struct.pack('>H', value & 0xFFFF)
                if mem_type in self.mem:
                    for i in range(0, len(self.mem[mem_type]), 2):
                        self.mem[mem_type][i:i+2] = value_bytes

                # 根据模式设置current_values的初始值
                if mode == 'fixed':
                    # 固定值模式：使用配置的值
                    self.current_values[mem_type] = value
                elif mode == 'increment':
                    # 递增模式：从最小值开始
                    self.current_values[mem_type] = self.change_modes[mem_type].get('min', 0)
                elif mode == 'decrement':
                    # 递减模式：从最大值开始
                    self.current_values[mem_type] = self.change_modes[mem_type].get('max', 65535)
                else:
                    # 其他模式：使用配置的值
                    self.current_values[mem_type] = value

    def _update_memory_if_needed(self, mem_type):
        """
        根据全局计时器，检查是否需要更新内存
        仅在客户端读取时调用，避免后台持续更新

        :param mem_type: 内存类型
        """
        # 多客户端线程会同时走到这里，"读 last_update_count → 算 times →
        # 写回 current_values/last_update_count/mem"必须整体互斥，
        # 否则递增模式会一次跳多格、两个线程交替覆盖状态
        with self._mem_lock:
            self._update_memory_if_needed_locked(mem_type)

    def _update_memory_if_needed_locked(self, mem_type):
        """_update_memory_if_needed 的实际实现，调用方须已持有 self._mem_lock"""
        config = self.change_modes[mem_type]
        mode = config['mode']

        # 固定值模式不需要更新
        if mode == 'fixed':
            return

        last_count = self.last_update_count[mem_type]
        timer = GlobalTimer()
        elapsed_ms = timer.get_elapsed_ms(last_count)  # 转换为毫秒

        # 首次读取时，立即设置last_count，开始计时
        if last_count is None:
            self.last_update_count[mem_type] = timer.get_count()
            return  # 首次返回初始值

        # 处理线圈和离散输入的翻转模式
        if mem_type in ['coils', 'disinput']:
            if mode == 'flip':
                flip_time = config.get('flip_time', 1000)
                if elapsed_ms >= flip_time:
                    # 翻转状态
                    self.flip_state[mem_type] = not self.flip_state[mem_type]
                    # 更新所有位（跳过单独配置的寄存器）
                    new_value = 1 if self.flip_state[mem_type] else 0
                    for i in range(len(self.mem[mem_type])):
                        # 索引 → 完整 Modbus 地址：有映射按映射（XML 地址可以不连续），
                        # 无映射按段基址线性推算（守则 22.7.4）
                        addr = mapped_address(self.address_maps.get(mem_type) or {}, mem_type, i)
                        if addr is not None and addr in self.register_configs[mem_type]:
                            continue  # 跳过单独配置的寄存器
                        self.mem[mem_type][i] = new_value
                    # 更新计数值
                    self.last_update_count[mem_type] = timer.get_count()

        # 处理保持寄存器和输入寄存器的递增/递减模式
        elif mem_type in ['holdreg', 'inputreg']:
            step = config.get('step', 100)  # 更新间隔（毫秒）
            increment = config.get('increment', 1)  # 变化步进（每次更新增加或减少的值）
            min_val = config.get('min', 0)
            max_val = config.get('max', 65535)

            if elapsed_ms >= step:
                # 计算需要递增/递减的次数
                times = int(elapsed_ms // step)
                current = self.current_values[mem_type]

                if mode == 'increment':
                    # 递增：到达最大值后从最小值重新开始
                    range_size = max_val - min_val + 1
                    # 总变化量 = 次数 × 步进
                    total_change = times * increment
                    # 在范围内循环
                    total_change_in_range = total_change % range_size
                    # 计算新值
                    offset = (current - min_val + total_change_in_range) % range_size
                    current = min_val + offset
                elif mode == 'decrement':
                    # 递减：到达最小值后从最大值重新开始
                    range_size = max_val - min_val + 1
                    # 总变化量 = 次数 × 步进
                    total_change = times * increment
                    # 在范围内循环
                    total_change_in_range = total_change % range_size
                    # 计算新值
                    offset = (current - min_val - total_change_in_range) % range_size
                    current = min_val + offset

                self.current_values[mem_type] = current

                # 更新所有寄存器（每个寄存器2字节，跳过单独配置的寄存器）
                value_bytes = struct.pack('>H', current & 0xFFFF)
                for i in range(0, len(self.mem[mem_type]), 2):
                    # 寄存器索引 → 完整 Modbus 地址（有映射按映射，守则 22.7.4）
                    addr = mapped_address(self.address_maps.get(mem_type) or {}, mem_type, i // 2)
                    # 跳过单独配置的寄存器
                    if addr is not None and addr in self.register_configs[mem_type]:
                        continue
                    self.mem[mem_type][i:i+2] = value_bytes

                # 更新计数值
                self.last_update_count[mem_type] = timer.get_count()

    def setflag(self, flag: int):
        self.__flag__ = flag

    # 初始化socket，建立侦听
    def _initsocket(self, addr='', port=0) -> bool:
        """
        创建监听 socket。

        优化点：原来 bind 失败时只是把 self.__socket__ 置 None（静默），
        设备看起来"启动成功"但根本没在监听，现场表现为"连不上却查不出原因"。
        现在失败会记录一条 ERROR 日志（端口被占用/IP 不属于本机），并返回 False。
        """
        if addr == '':
            addr = self.__addr__
        if port == 0:
            port = self.__port__

        if self.__socket__ is not None:
            try:
                self.__socket__.close()
            except Exception:
                pass
            self.__socket__ = None

        try:
            self.__socket__ = socket.socket(family=socket.AF_INET,
                                            type=socket.SOCK_STREAM,
                                            proto=socket.IPPROTO_IP)
            self.__socket__.bind((addr, port))
            self.__socket__.listen(MAX_CONNECTIONS * 4)
            # 轮询超时，保证 stop() 能及时打断 accept()
            self.__socket__.settimeout(SOCKET_POLL_TIMEOUT)
            return True
        except Exception as err:
            logger.error(f"设备启动失败: {addr}:{port} 绑定端口失败"
                         f"（端口被占用或该IP不属于本机）: {err}")
            try:
                if self.__socket__ is not None:
                    self.__socket__.close()
            except Exception:
                pass
            self.__socket__ = None
            return False

    def _getrespdata(self, funcode, funcdata):
        """获取Modbus响应数据（支持地址映射和错误码）"""
        try:
            # 解析请求数据
            if funcode in [1, 5, 15]:
                mem_type = 'coils'
            elif funcode in [2]:
                mem_type = 'disinput'
            elif funcode in [4]:
                mem_type = 'inputreg'
            elif funcode in [3, 6, 16]:
                mem_type = 'holdreg'
            else:
                return None

            # 根据全局计时器更新内存（延迟更新策略）
            self._update_memory_if_needed(mem_type)

            mem = self.mem.get(mem_type, None)
            if mem is None:
                return None

            # 检查地址范围（不同功能码的qty含义不同）
            if len(funcdata) >= 4:
                start_addr = struct.unpack('>H', funcdata[0:2])[0]
                if funcode in [5, 6]:
                    # 写单个线圈/寄存器：qty固定为1，funcdata[2:4]是写入值而非数量
                    qty = 1
                else:
                    qty = struct.unpack('>H', funcdata[2:4])[0]

                valid, end_addr, start_index = self._check_addr_range(mem_type, start_addr, qty)
                if not valid:
                    # 返回 None：由 modbus_framing 统一转成异常码 0x02（非法数据地址）
                    return None

            # 调用功能码处理函数
            func = self.__funchandler.getfunbycode(funcode)
            if func is None:
                return None

            # 功能码处理里含写内存操作（FC5/6/15/16），与 setmemvalue/
            # set_change_mode 用同一把锁互斥；handler 不会回调外部，无死锁风险
            with self._mem_lock:
                # 如果有地址映射，需要转换请求地址
                if self.address_maps.get(mem_type, {}).get('reverse_map'):
                    # 转换funcdata中的地址
                    offset_bytes = funcdata[0:2]
                    offset = struct.unpack('>H', offset_bytes)[0]

                    # 创建新的funcdata，使用线性地址
                    new_offset = self._modbus_addr_to_index(mem_type, offset)
                    if new_offset is None:
                        return None

                    new_funcdata = struct.pack('>H', new_offset) + funcdata[2:]
                    respdata = func(mem, new_funcdata)
                else:
                    # 没有地址映射，直接使用原始funcdata
                    respdata = func(mem, funcdata)

            return respdata

        except Exception as e:
            # 记日志后原样抛出：process_frames 会把它映射成 0x04（服务器故障）。
            # 原来吞掉返回 None，上层统一按 0x02（非法地址）回给主站——
            # 内部故障被误报成"地址错了"，会误导测试结论
            logger.error(f"处理Modbus请求错误: {e}")
            raise

    # 接收tcp数据，管理客户端连接
    def socketrecv(self, socketinstance: socket.socket, clientaddr=None):
        """
        单连接收发循环。

        优化点（对照《优化建议.md》第二轮）：
        1. 分帧交给 ModbusTcpFramer（**每个连接一个实例**）—— 半包缓存、粘包多帧一起回；
           原来半包时 `respkg += self._reqhandle(...)` 会拿到 None，直接
           `TypeError: can't concat NoneType to bytes` 把连接线程打崩；
        2. 原来的 `__unhandlebuffer__` 是整台服务器共用的，多客户端会互相串包，
           而且一旦写入就再也不会被消费（连接永久失效），现在缓冲随连接隔离；
        3. 畸形/非 Modbus 数据只丢弃、不回显，连接保持可用；
        4. 收发循环整体捕获异常，任何解析问题都不会再让线程带 traceback 死掉；
        5. socket 设了轮询超时，stop() 关闭 socket 后能立刻退出。
        """
        framer = ModbusTcpFramer()
        socketinstance.settimeout(SOCKET_POLL_TIMEOUT)
        try:
            while self.__workstatus__ != STOPED:
                try:
                    recvdata = socketinstance.recv(1024)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not recvdata:
                    break

                responses = process_frames(framer, recvdata, self._getrespdata)
                if not responses:
                    continue
                respkg = b''.join(responses)

                # 与 DHCP 链路对齐：粘包合并窗口与响应延迟是互斥优先级（sticky > delay），
                # 不叠加（原来两个都 sleep，实际延迟是两者之和）
                if self.timesticky:
                    time.sleep(self.timesticky)
                elif self.timeout:
                    time.sleep(self.timeout)
                try:
                    socketinstance.sendall(respkg)
                except OSError:
                    break
        except Exception as e:
            logger.error(f"客户端连接处理异常: {e}")
        finally:
            try:
                peer = clientaddr if clientaddr is not None else socketinstance.getpeername()
            except OSError:
                peer = clientaddr
            with self.clientmap_lock:
                if peer in self.clientmap:
                    del self.clientmap[peer]
            try:
                socketinstance.close()
            except OSError:
                pass
            if peer:
                logger.info(f"客户端断开连接: {peer[0]}:{peer[1]}")

    # 接收客户端连接请求（TCP连接上限见 MAX_CONNECTIONS / 工作守则 14.2）
    def acceptclient(self):
        listen_socket = self.__socket__
        if listen_socket is None:
            return
        while self.__workstatus__ != STOPED:
            try:
                clientsocket, clientaddr = listen_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break        # 监听 socket 已被 stop() 关闭（或连接被对端中断）

            with self.clientmap_lock:
                if len(self.clientmap) >= MAX_CONNECTIONS:
                    # 工作守则 14.2：连接满时静默拒绝（直接关闭 socket），不记录日志
                    try:
                        clientsocket.close()
                    except OSError:
                        pass
                    continue
                self.clientmap[clientaddr] = clientsocket

            thread = threading.Thread(target=self.socketrecv,
                                      args=(clientsocket, clientaddr), daemon=True)
            thread.start()
            # append 前顺手清理已退出的收发线程，否则列表只增不减，
            # 客户端频繁重连时死线程对象无限堆积
            self.__client_threads = [t for t in self.__client_threads if t.is_alive()]
            self.__client_threads.append(thread)
            logger.info(f"客户端建立连接: {clientaddr[0]}:{clientaddr[1]}")

        try:
            listen_socket.close()
        except OSError:
            pass

    # 停止服务器
    def stop(self):
        """
        停止服务器（幂等）。

        优化点：原来只把 __workstatus__ 置 STOPED，accept() 仍阻塞在监听 socket 上，
        监听端口要等到"下一个客户端连进来"才关闭 —— 表现为
        "停止设备后立刻用同一 IP:端口重启会失败、旧连接一直挂着"。
        现在主动关闭监听 socket 与所有客户端 socket（关闭会让阻塞中的 accept/recv
        立刻以 OSError 退出），并回收监听线程。
        """
        already_stopped = (self.__workstatus__ == STOPED and self.__socket__ is None)
        self.__workstatus__ = STOPED

        if not already_stopped:
            sock, self.__socket__ = self.__socket__, None
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

            with self.clientmap_lock:
                clients = list(self.clientmap.values())
                self.clientmap.clear()
            for clientsocket in clients:
                try:
                    clientsocket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    clientsocket.close()
                except OSError:
                    pass

            thread, self.__accept_thread = self.__accept_thread, None
            if thread is not None and thread.ident is not None:
                thread.join(timeout=2)
            logger.info(f"设备停止: {self.__addr__}:{self.__port__}")

    # 启动服务器
    def start(self) -> bool:
        """
        启动监听（stop() 关掉 socket 后允许再次启动同一 IP:端口）

        :return: True = 已在监听；False = 绑定失败（_initsocket 已记 ERROR）。
                 调用方**必须**检查返回值：以前这里返回 None 并把失败吞掉，
                 上层于是无条件报"启动成功"，设备状态显示"未通信"而实际没有任何监听，
                 现场只能靠日志里一行 ERROR 才发现（真机验证时踩到）。
        """
        # 幂等重入保护：socket 还在且 accept 线程活着，说明已在监听，直接返回；
        # 否则上层未 stop() 就重复 start() 时，会在同一监听 socket 上叠加多个
        # accept 线程——旧线程永不回收，stop() 只 join 最后一个，表现为"停了还连着"。
        # stop() 会把 __socket__ 和 __accept_thread 都置 None，不影响 stop→start 循环。
        if (self.__socket__ is not None
                and self.__accept_thread is not None
                and self.__accept_thread.is_alive()):
            return True
        if self.__socket__ is None and not self._initsocket():
            # 绑定失败：_initsocket 已记录 ERROR，这里保持"未启动"状态
            self.__workstatus__ = STOPED
            return False
        logger.info(f"设备启动: {self.__addr__}:{self.__port__}")
        self.__workstatus__ = RUNNING
        self.__accept_thread = threading.Thread(target=self.acceptclient, daemon=True)
        self.__accept_thread.start()
        return True

    def is_running(self) -> bool:
        """是否真的在监听（有 socket 且在 RUNNING）"""
        return self.__workstatus__ == RUNNING and self.__socket__ is not None

    def snapshot_connections(self):
        """当前客户端连接快照（锁内复制），与 CDHCPModbusServer 同名对齐，
        供 core 侧统一查询连接状态；返回的是各连接的 socket 对象列表"""
        with self.clientmap_lock:
            return list(self.clientmap.values())

    # 获取内存值，类型，偏移，长度
    # 'inputreg'
    # 'holdreg'
    # 'coils'
    # 'disinput'
    def getmemvalue(self, **kwargs) -> tuple:
        ret = ()
        blocktype = kwargs.get('blocktype', None)
        if blocktype is None:
            return ret
        mem = self.mem.get(blocktype, None)
        datatype = kwargs.get('datatype', None)
        startindex = kwargs.get('startindex', None)
        datanum = kwargs.get('datanum', None)
        be = kwargs.get('bigend', None)
        # todo

        datalenth = 0
        if None in [mem, startindex, datanum, datatype, be]:
            return ret
        startindex = int(startindex)
        datanum = int(datanum)
        be = int(be)
        if datatype == 'bool':
            # 线圈/离散量每字节 1 个，索引即地址，不做 ×2
            ret = tuple(map(lambda x: x > 0, mem[startindex: startindex + datanum]))
            return ret

        # 数值型寄存器每个占 2 字节：寄存器号 → 字节偏移
        startindex *= 2

        fmt = ''
        if datatype == 'int':
            fmt = 'h' * datanum
            datalenth += 2 * datanum
        elif datatype == 'uint':
            fmt = 'H' * datanum
            datalenth += 2 * datanum
        elif datatype == 'dnt':
            fmt = 'i' * datanum
            datalenth += 4 * datanum
        elif datatype == 'udint':
            fmt = 'I' * datanum
            datalenth += 4 * datanum
        elif datatype == 'float':
            fmt = 'f' * datanum
            datalenth += 4 * datanum
        if fmt == '':
            return ()    # 未知 datatype：与函数开头一致返回空元组，而不是 None
        if be > 0:
            fmt = '>' + fmt
        ret = struct.unpack(fmt, mem[startindex:startindex + datalenth])
        return ret

    # self.__mem__['inputreg'] = bytearray(1024)
    # self.__mem__['holdreg'] = bytearray(1024)
    # self.__mem__['coils'] = bytearray(1024)
    # self.__mem__['disinput'] = bytearray(1024)
    def setmemvalue(self, **kwargs):
        # 与客户端收发线程互斥，避免"写了一半"的值被 Modbus 读走
        with self._mem_lock:
            self._setmemvalue_locked(**kwargs)

    def _setmemvalue_locked(self, **kwargs):
        """setmemvalue 的实际实现，调用方须已持有 self._mem_lock"""
        blocktype = kwargs.get('blocktype', None)
        if blocktype is None:
            return
        mem = self.mem.get(blocktype, None)
        datatype = kwargs.get('datatype', None)
        startindex = kwargs.get('startindex', None)
        datanum = kwargs.get('datanum', None)
        value = kwargs.get('value', None)
        be = kwargs.get('bigend', None)
        datalenth = 0

        if None in [mem, startindex, datanum, value, datatype, be]:
            return

        startindex = int(startindex)
        datanum = int(datanum)
        be = int(be)

        if datatype == 'bool':
            # 线圈/离散量每字节 1 个，索引即地址，不做 ×2
            if value in [0, 'False', 'off', 'false', 'OFF', '0']:
                mem[startindex: startindex + datanum] = bytearray([0x0 for i in range(datanum)])
            else:
                mem[startindex: startindex + datanum] = bytearray([0xff for i in range(datanum)])
            return

        # 数值型寄存器每个占 2 字节：寄存器号 → 字节偏移（与 getmemvalue 对齐，
        # 原来漏了 ×2，写入位置是读取位置的一半，且跨寄存器错位）
        startindex *= 2

        fmt = ''
        if datatype == 'int':
            value = int(value)
            fmt = 'h' * datanum
            datalenth += 2 * datanum
        elif datatype == 'uint':
            value = int(value)
            fmt = 'H' * datanum
            datalenth += 2 * datanum
        elif datatype == 'dnt':
            value = int(value)
            fmt = 'i' * datanum
            datalenth += 4 * datanum
        elif datatype == 'udint':
            value = int(value)
            fmt = 'I' * datanum
            datalenth += 4 * datanum
        elif datatype == 'float':
            value = float(value)
            fmt = 'f' * datanum
            datalenth += 4 * datanum
        if fmt == '':
            return
        if be > 0:
            fmt = '>' + fmt
        data = struct.pack(fmt, *list([value] * datanum))
        mem[startindex:startindex + datalenth] = data

    def __dataupdate(self):
        # todo ,按模式进行缓冲区数据更新，累加，翻转，正弦，锯齿等，
        # 设置更新周期
        
        pass

    def setdatachangemode(self, mode=0, intval=1000):
        self.__mode__ = mode
        self.__updateinterval = intval
        
    def set_timeout(self,timeuser=0.0):
        self.timeout = timeuser
        
    def set_timesticky(self,timeuser=0.0):
        self.timesticky = timeuser    
        
    # def retransmission(self):
    #     self.retra_flag = True


    def getid(self):
        return self.id
