import struct
from copy import deepcopy
from sim_logger import logger


class CMdbusreq:
    def __init__(self, data: bytes):
        self.cmdindex = struct.unpack('>H', data[:2])[0]
        self.reqlen = struct.unpack('>H', data[4:6])[0]
        self.unitid = data[6]


class CCMDhandler:
    def __init__(self):
        self.__cmdmap__ = {1: CCMDhandler.readcoil_01,
                           2: CCMDhandler.readdisinput_02,
                           3: CCMDhandler.readholdreg_03,
                           4: CCMDhandler.redinputreg_04,
                           5: CCMDhandler.writesinglecoil_05,
                           6: CCMDhandler.writesingleholdreg_06,
                           15: CCMDhandler.writemulcoils_15,
                           16: CCMDhandler.writemulholregs_16
                           }

    def getfunbycode(self, funcode):
        return self.__cmdmap__.get(funcode, None)

    @staticmethod
    def readcoil_01(buffer, reqdata):
        offset = struct.unpack('>H', reqdata[:2])[0]
        readnum = struct.unpack('>H', reqdata[2:4])[0]
        # §2.3-3 越界读：以前超范围时静默截断返回短数据（字节数与请求不符，主站解析错位），
        # 现在返回 None 由 modbus_framing 统一回异常码 0x02（非法数据地址）。
        if offset + readnum > len(buffer):
            return None
        ret = buffer[offset:offset + readnum]
        bitdata = bytestobit(ret)
        respdata = struct.pack('B', len(bitdata)) + bitdata
        return respdata

    @staticmethod
    def readdisinput_02(buffer, reqdata):
        offset = struct.unpack('>H', reqdata[:2])[0]
        readnum = struct.unpack('>H', reqdata[2:4])[0]
        if offset + readnum > len(buffer):      # 越界读 → None → 异常码 0x02
            return None
        ret = buffer[offset:offset + readnum]
        bitdata = bytestobit(ret)
        respdata = struct.pack('B', len(bitdata)) + bitdata
        return respdata


    @staticmethod
    def readholdreg_03(buffer, reqdata):
        offset = 2 * struct.unpack('>H', reqdata[:2])[0]
        readnum = struct.unpack('>H', reqdata[2:4])[0] * 2
        if offset + readnum > len(buffer):      # 越界读 → None → 异常码 0x02
            return None
        # 原来写成 try/finally: return，一旦 deepcopy 抛异常，
        # respdata 未定义会再抛 UnboundLocalError 把真正的错误掩盖掉
        ret = deepcopy(buffer[offset:offset + readnum])
        respdata = struct.pack('B', len(ret)) + ret
        return respdata


    @staticmethod
    def redinputreg_04(buffer, reqdata):
        offset = 2 * struct.unpack('>H', reqdata[:2])[0]
        readnum = struct.unpack('>H', reqdata[2:4])[0] * 2
        if offset + readnum > len(buffer):      # 越界读 → None → 异常码 0x02
            return None
        # 同上：去掉 finally 里的 return
        ret = deepcopy(buffer[offset:offset + readnum])
        respdata = struct.pack('B', len(ret)) + ret
        return respdata

    @staticmethod
    def writesinglecoil_05(buffer, reqdata):
        offset = struct.unpack('>H', reqdata[:2])[0]
        # Modbus协议：0xFF00 = ON(1), 0x0000 = OFF(0)
        value = struct.unpack('>H', reqdata[2:4])[0]
        if offset >= len(buffer):               # 越界写 → None → 异常码 0x02（防写穿）
            return None
        buffer[offset] = 1 if value == 0xff00 else 0
        respdata = reqdata[:4]
        return respdata

    # 写单个寄存器
    @staticmethod
    def writesingleholdreg_06(buffer, reqdata):
        offset = struct.unpack('>H', reqdata[:2])[0]
        offset = offset * 2
        value = reqdata[2:4]
        # §2.3-3 越界写穿修复：bytearray 切片赋值在 offset 超过缓冲长度时会“写穿”，
        # 把设备内存撑大且主站拿不到任何异常。现在越界返回 None，
        # 由 modbus_framing 统一回异常码 0x02（非法数据地址）。
        if offset + 2 > len(buffer):
            return None
        buffer[offset:offset + 2] = value
        respdata = reqdata[:4]
        return respdata

    @staticmethod
    def writemulcoils_15(buffer, reqdata):
        offset = struct.unpack('>H', reqdata[:2])[0]
        coil_count = struct.unpack('>H', reqdata[2:4])[0]  # 要写入的线圈数量
        byte_count = reqdata[4]  # 数据字节数
        if offset + coil_count > len(buffer):   # 越界写 → None → 异常码 0x02（防写穿）
            return None
        data = reqdata[5:5 + byte_count]  # 位打包数据
        # 将位数据展开为字节，每个线圈存入0或1
        for i in range(coil_count):
            byte_idx = i // 8
            bit_idx = i % 8
            if byte_idx < len(data):
                buffer[offset + i] = (data[byte_idx] >> bit_idx) & 0x01
        respdata = reqdata[:4]
        return respdata

    @staticmethod
    def writemulholregs_16(buffer, reqdata):
        offset = struct.unpack('>H', reqdata[:2])[0]
        offset = offset * 2
        byte_count = reqdata[4]  # 字节计数（= 寄存器数量 × 2，不是寄存器数量）
        # §2.3-3 越界写穿修复：与 FC6 同口径 —— 越界返回 None → 异常码 0x02，
        # 绝不允许 bytearray 切片赋值把缓冲区撑大写穿。
        if offset + byte_count > len(buffer):
            return None
        data = reqdata[5:]
        buffer[offset:offset+byte_count] = deepcopy(data)
        # 响应 = 起始地址(2B) + 寄存器数量(2B)，与 FC15 对齐；
        # 原来写成 bytearray(reqdata[4]) 会生成"字节计数"个零字节，
        # 响应长度和数量字段全错，主站解析后续响应会整体错位
        respdata = reqdata[:4]
        return respdata


# ---------------------------------------------------------------- 地址映射工具
# 两条链路（CModbusServer / ScapyTCPConnection）共用。
# 历史上有两种映射形态在流动：
#   包装结构  {'addresses': [...], 'address_map': {索引: 地址}, 'reverse_map': {地址: 索引}}
#   扁平结构  {索引: 地址}            （device_manager / memory_service 曾把它直接当 *_map 传入，
#                                     导致 DHCP 侧找 'reverse_map' 永远落空、静默退回线性映射）
# 这里统一归一化，调用方拿到的一定是包装结构（或 {}）。

# 各内存类型的 Modbus 段基址（线性映射时用：索引 0 对应的完整地址）
_SEGMENT_BASE = {'coils': 1, 'disinput': 10001, 'inputreg': 30001, 'holdreg': 40001}


def normalize_address_map(raw):
    """
    把任意形态的地址映射归一化成包装结构 {'addresses','address_map','reverse_map'}。

    :param raw: 包装结构 / 扁平 {索引: 地址} / None / 其它（后两者返回 {}）
    :return: 包装结构 dict；无映射时返回 {}（调用方应回落到线性映射）
    """
    if not isinstance(raw, dict) or not raw:
        return {}
    if 'reverse_map' in raw:
        # 已是包装结构（允许缺 addresses/address_map，取值侧有 .get 兜底）
        return raw
    # 扁平 {索引: 地址}：反推出 reverse_map
    try:
        pairs = [(int(idx), int(addr)) for idx, addr in raw.items()]
    except (TypeError, ValueError):
        return {}
    pairs.sort()
    address_map = {idx: addr for idx, addr in pairs}
    return {
        'addresses': [addr for _, addr in pairs],
        'address_map': address_map,
        'reverse_map': {addr: idx for idx, addr in pairs},
    }


def mapped_address(map_entry, mem_type, index):
    """
    内存索引 → 完整 Modbus 地址（1-based，如 40001）。

    用于"单独配置寄存器"的跳过判断（守则 22.7.4：全局更新需正确计算地址）：
    有映射时按映射取真实地址（XML 设备地址可以不连续，线性公式 i+1/i//2+40001 是错的）；
    无映射时按段基址线性推算。

    :param map_entry: normalize_address_map 的产物（或 {}）
    :param index: 内存索引（寄存器号/线圈号，0-based）
    :return: 完整 Modbus 地址；映射里查不到该索引时返回 None
    """
    if map_entry:
        addresses = map_entry.get('addresses')
        if addresses is not None:
            if 0 <= index < len(addresses):
                return addresses[index]
            return None
        address_map = map_entry.get('address_map')
        if address_map is not None:
            return address_map.get(index)
        return None
    base = _SEGMENT_BASE.get(mem_type)
    if base is None:
        return None
    return index + base


# 将字节表示的bool值转化为按位表示的bool值，用于网络数据转发
# src 为bytes类型，一个字节代表8个bit变量，8个字节转化后为1个字节，1字节对齐，高位补全
# 后续可将该方法提取到handler中
def bytestobit(src) -> bytearray:
    ret = bytearray(0)      # 先初始化：异常时返回已转换的部分
    try:
        src_copy = deepcopy(src)
        while len(src_copy) > 0:
            data = 0
            temp = src_copy[:8]
            for i, v in enumerate(temp):
                data = data | (v & 0x01) << i
            ret += bytearray([data])
            src_copy = src_copy[8:]
    except Exception as err:
        logger.error(f"字节到位转换失败: {err}")
    return ret      # 原来写在 finally 里，异常路径下 ret 可能还没定义


# 将按位表示的数据内容转化为按字节表示的值，1对应1，0对应0
# src 为bytes类型，一个字节代表8个bit变量，转化后为8个字节，1字节对齐
def bittobytes(src) -> bytearray:
    ret = bytearray(0)
    for bitvalue in src:
        for offset in range(8):
            ret.append(1 if (bitvalue & (0x01 << offset)) else 0)
    return ret

if __name__ == "__main__":
    pass
