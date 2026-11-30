# -*- coding: utf-8 -*-
"""
Modbus TCP 分帧与异常响应（静态IP设备与 DHCP 设备两条链路共用）

为什么需要它（对照《优化建议.md》第二轮的实测问题）：

1. **半包/粘包**：TCP 是字节流，一次 recv 可能只收到半个 Modbus 请求，也可能一次收到
   两个请求。原实现把"一次 recv 的数据"当成"一个完整请求"：
   - `CModbusServer.socketrecv()` 里 `respkg += self._reqhandle(...)`，而 `_reqhandle()`
     在半包时返回 `None` → `bytes + None` 直接抛 TypeError，**该连接线程当场崩掉**；
   - 缓冲区 `__unhandlebuffer__` 是"整台服务器共用一个"，多客户端同时来包会互相串包，
     而且一旦被写入就不会再被消费（连接永久失效）；
   - DHCP 侧的 `ScapyTCPConnection.handle_data()` 同样把 payload 当单帧，多帧只处理第一帧，
     地址/数量字段与实际长度不符时还会按截断后的数据当合法请求处理。
2. **异常响应不规范**：不支持的功能码原实现或"不回包"或回 0x02（非法地址），
   而 Modbus 规范要求 0x01（非法功能）；数量越界（如一次读 200 个寄存器）也没有 0x03。
   对"用网关/主站来测"的场景，异常码对不对直接影响测试结论。
3. **畸形报文**：长度字段非法、超短报文、非 Modbus 数据（ProtoID≠0）以前会导致
   崩线程或把原始数据**回显**给客户端（DHCP 路径），现在统一丢弃或回规范异常。

本模块只做纯字节处理，不依赖 scapy / socket，便于单元测试。
"""
import struct

# ---------------------------------------------------------------- 协议常量
MBAP_HEADER_LEN = 7              # 事务ID(2)+协议ID(2)+长度(2)+单元ID(1)
MAX_MBAP_LENGTH = 254            # 长度字段上限 = 单元ID(1) + PDU(253)
MAX_BUFFER_BYTES = 4096          # 单连接未成帧数据上限（防御性，避免被撑爆内存）
MAX_FRAME_BYTES = MBAP_HEADER_LEN + MAX_MBAP_LENGTH   # 任何合法帧都不会超过 261 字节

EXC_ILLEGAL_FUNCTION = 0x01      # 非法功能码
EXC_ILLEGAL_ADDRESS = 0x02       # 非法数据地址
EXC_ILLEGAL_VALUE = 0x03         # 非法数据值（数量/字节数/写入值不合法）
EXC_SERVER_FAILURE = 0x04        # 服务器故障（内部异常）

SUPPORTED_FUNCTIONS = (1, 2, 3, 4, 5, 6, 15, 16)

# Modbus 规范的数量上限（超过即 0x03），与内存容量无关
MAX_READ_BITS = 2000             # FC1/FC2
MAX_READ_REGISTERS = 125         # FC3/FC4
MAX_WRITE_BITS = 1968            # FC15
MAX_WRITE_REGISTERS = 123        # FC16

_COIL_VALUE_ON = 0xFF00
_COIL_VALUE_OFF = 0x0000


class ModbusTcpFramer:
    """
    Modbus TCP 字节流分帧器：**每个连接一个实例**。

    用法：
        framer = ModbusTcpFramer()
        for frame in framer.feed(recv_bytes):
            ...处理完整帧...

    特性：
    - 支持半包（先缓存，等下一批数据拼齐再吐出整帧）
    - 支持粘包（一次 feed 吐出多帧）
    - 长度字段非法（<2 或 >MAX_MBAP_LENGTH）时逐字节重新同步，不丢后续正常请求
    - **先分帧、再判上限**：一次喂入超过 max_buffer 时，已成帧的合法帧照样吐出，
      只把"怎么同步都同步不出帧头"的病态尾巴按预算丢弃并计数（见 feed 注释）
    """

    __slots__ = ('_buf', 'max_buffer', 'dropped_bytes', 'resync_count')

    def __init__(self, max_buffer=MAX_BUFFER_BYTES):
        self._buf = bytearray()
        self.max_buffer = max_buffer
        self.dropped_bytes = 0      # 因缓存超限丢弃的字节数（可观测）
        self.resync_count = 0       # 重新同步次数（长度字段非法）

    @property
    def pending(self):
        """尚未成帧的字节数"""
        return len(self._buf)

    def reset(self):
        self._buf.clear()

    def feed(self, data):
        """
        追加新收到的字节，返回其中**完整**的 Modbus 帧列表（bytes 的 list）。

        顺序很关键：**先分帧、再判上限**。原来先判上限再分帧，一次喂入超过 max_buffer
        时（主站把上百个请求管道化一次发来就会这样）会把缓冲区里**已成帧的合法请求一起
        扔掉**，主站侧表现为成批超时。现在合法帧一律先吐出来，只有"怎么同步都同步不出
        帧头"的病态尾巴才会被丢弃并计数。
        """
        if data:
            self._buf += data

        frames = []
        resync_budget = self.max_buffer      # 单次 feed 内逐字节重同步的预算
        while True:
            if len(self._buf) < 6:
                break
            length = struct.unpack('>H', bytes(self._buf[4:6]))[0]
            if (length < 2 or length > MAX_MBAP_LENGTH
                    or self._buf[2:4] != b'\x00\x00'):
                # 长度字段非法，或协议ID非 0（Modbus TCP 规定必须为 0，说明这一字节
                # 不是帧头）：只丢一个字节继续找帧头，这样前面混入垃圾字节后，
                # 后面的正常请求仍然能被识别出来（不会整段丢掉）
                if resync_budget <= 0:
                    # 预算用尽：对端在持续发同步不出帧头的垃圾流。一次性丢掉前面，
                    # 只留可能构成一帧的尾巴 —— 避免逐字节删除把 CPU 拖成 O(n^2)
                    keep = min(len(self._buf), MAX_FRAME_BYTES)
                    dropped = len(self._buf) - keep
                    del self._buf[:dropped]
                    self.dropped_bytes += dropped
                    self.resync_count += 1
                    break
                del self._buf[0]
                resync_budget -= 1
                self.resync_count += 1
                continue
            total = 6 + length
            if len(self._buf) < total:
                break
            frames.append(bytes(self._buf[:total]))
            del self._buf[:total]

        # 兜底保险：正常出口的尾巴必然 < 一帧上限，这里防止将来改动引入无界缓存
        if len(self._buf) > self.max_buffer:
            dropped = len(self._buf) - MAX_FRAME_BYTES
            del self._buf[:dropped]
            self.dropped_bytes += dropped

        return frames


def parse_frame(frame):
    """
    解析完整 MBAP 帧。

    :return: dict(trans_id, proto_id, unit_id, func_code, pdu) 或 None（非 Modbus 数据）
    """
    if len(frame) < MBAP_HEADER_LEN + 1:
        return None
    trans_id, proto_id, length, unit_id = struct.unpack('>HHHB', frame[:MBAP_HEADER_LEN])
    if proto_id != 0:
        return None                      # 协议ID 非 0：不是 Modbus
    if length < 2 or length != len(frame) - 6:
        return None                      # 与分帧结果不一致，防御性丢弃
    return {
        'trans_id': trans_id,
        'proto_id': proto_id,
        'unit_id': unit_id,
        'func_code': frame[7],
        'pdu': frame[7:],                # 功能码 + 数据
    }


def build_response(frame, func_code, resp_body):
    """按请求的 MBAP 头构造正常响应（事务ID/单元ID 原样返回，协议ID 固定 0）"""
    trans_id = frame[0:2]
    unit_id = frame[6:7]
    pdu = struct.pack('B', func_code) + bytes(resp_body)
    return trans_id + b'\x00\x00' + struct.pack('>H', len(pdu) + 1) + unit_id + pdu


def build_exception(frame, func_code, code):
    """构造异常响应（功能码最高位置 1，后跟异常码）"""
    return build_response(frame, func_code | 0x80, struct.pack('B', code))


def validate_request(func_code, pdu):
    """
    请求合法性校验（在看内存之前做）。

    :param func_code: 功能码
    :param pdu: 功能码 + 数据（parse_frame 的 'pdu'）
    :return: 需要返回的异常码，合法则返回 None
    """
    if func_code not in SUPPORTED_FUNCTIONS:
        return EXC_ILLEGAL_FUNCTION

    data = pdu[1:]

    # ---- 长度检查 ----
    if func_code in (1, 2, 3, 4, 5, 6):
        if len(data) != 4:
            return EXC_ILLEGAL_VALUE
    else:  # 15 / 16
        if len(data) < 5:
            return EXC_ILLEGAL_VALUE

    start_addr, quantity = struct.unpack('>HH', data[0:4])

    # ---- 数量检查 ----
    if func_code in (1, 2):
        if quantity < 1 or quantity > MAX_READ_BITS:
            return EXC_ILLEGAL_VALUE
    elif func_code in (3, 4):
        if quantity < 1 or quantity > MAX_READ_REGISTERS:
            return EXC_ILLEGAL_VALUE
    elif func_code == 5:
        value = struct.unpack('>H', data[2:4])[0]
        if value not in (_COIL_VALUE_ON, _COIL_VALUE_OFF):
            return EXC_ILLEGAL_VALUE       # 规范：写单线圈只允许 0xFF00 / 0x0000
    elif func_code == 6:
        pass                               # 任意 16 位值都合法
    elif func_code == 15:
        if quantity < 1 or quantity > MAX_WRITE_BITS:
            return EXC_ILLEGAL_VALUE
        byte_count = data[4]
        if byte_count != (quantity + 7) // 8 or len(data) != 5 + byte_count:
            return EXC_ILLEGAL_VALUE
    elif func_code == 16:
        if quantity < 1 or quantity > MAX_WRITE_REGISTERS:
            return EXC_ILLEGAL_VALUE
        byte_count = data[4]
        if byte_count != quantity * 2 or len(data) != 5 + byte_count:
            return EXC_ILLEGAL_VALUE

    return None


def process_frames(framer, data, dispatch):
    """
    统一入口：喂数据 → 逐帧校验 → 分发 → 生成响应字节。

    :param framer: 该连接的 ModbusTcpFramer
    :param data: 本次 recv 到的字节（可为 b''）
    :param dispatch: callable(func_code, func_data) -> bytes | None
                     None 表示地址/映射不合法（回 0x02）
    :return: 需要回给客户端的响应字节列表（顺序与请求一致）
    """
    responses = []
    for frame in framer.feed(data):
        parsed = parse_frame(frame)
        if parsed is None:
            continue                        # 非 Modbus/畸形帧：静默丢弃，不回显
        func_code = parsed['func_code']
        pdu = parsed['pdu']

        code = validate_request(func_code, pdu)
        if code is not None:
            responses.append(build_exception(frame, func_code, code))
            continue

        try:
            body = dispatch(func_code, pdu[1:])
        except Exception:
            responses.append(build_exception(frame, func_code, EXC_SERVER_FAILURE))
            continue

        if body is None:
            responses.append(build_exception(frame, func_code, EXC_ILLEGAL_ADDRESS))
        else:
            responses.append(build_response(frame, func_code, body))

    return responses


if __name__ == '__main__':
    # 自测：半包 + 粘包
    f = ModbusTcpFramer()
    req = bytes.fromhex('000100000006011000010002')
    print('半包:', f.feed(req[:5]), '完整:', [x.hex() for x in f.feed(req[5:])])
    print('粘包:', [x.hex() for x in f.feed(req + req)])
