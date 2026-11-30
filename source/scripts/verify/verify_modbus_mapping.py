"""独立验证第六轮（v1.0.23）两个头号修复（离线，不碰网卡）。

每个请求走**一条新连接**（SYN → ACK → 一个 FC3 → 读响应），绕开序号状态机，
只验证地址映射与异常码这两件事：

① DHCP 链路 XML 非连续地址映射（原 P0）：映射地址要读到"自己那个索引"的值，空洞地址回 0x02。
   扁平 {索引:地址} 与包装 {address_map,reverse_map} 两种形态都必须对。
② 内部异常要回 0x04（服务器故障），不是 0x02、也不是不回包。

用法：.venv\\Scripts\\python.exe -u scripts\\verify\\verify_modbus_mapping.py
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
while not os.path.isdir(os.path.join(ROOT, 'src')) and os.path.dirname(ROOT) != ROOT:
    ROOT = os.path.dirname(ROOT)   # source/ 【S1 整理：脚本已搬进 verify/ diag/ 子目录】
sys.path.insert(0, os.path.join(ROOT, 'src'))

from scapy.all import Ether, IP, TCP, Raw             # noqa: E402
import CDHCPModbusServer as mod                        # noqa: E402

CLIENT_MAC, CLIENT_IP = '02:00:00:00:00:ab', '10.10.10.2'
DEV_MAC, DEV_IP = '00:00:5e:00:09:01', '10.10.10.99'

# 非连续映射：索引 0/1/2 → 40001 / 40003 / 40010（40002 是空洞）
FLAT = {0: 40001, 1: 40003, 2: 40010, 3: 40011}
WRAPPED = {'addresses': [40001, 40003, 40010], 'address_map': dict(FLAT),
           'reverse_map': {addr: idx for idx, addr in FLAT.items()}}
SENT = []


def pkt(flags, seq, ack, load=None, sport=41000):
    frame = (Ether(src=CLIENT_MAC, dst=DEV_MAC) / IP(src=CLIENT_IP, dst=DEV_IP)
             / TCP(sport=sport, dport=502, flags=flags, seq=seq, ack=ack))
    return frame / Raw(load=load) if load else frame


def make_server(holdreg_map, mem=None):
    server = mod.CDHCPModbusServer(
        interface='以太网', mac_address=DEV_MAC, port=502,
        memory_config={'coils': 0, 'disinput': 0, 'inputreg': 0, 'holdreg': 4,
                       'holdreg_map': holdreg_map},
        device_mem=mem if mem is not None else {'holdreg': bytearray(struct.pack('>HHHH', 1111, 2222, 3333, 4444))})
    server.is_running = True
    server._sniff_stop.clear()
    return server


def fc3(addr, qty=1):
    return struct.pack('>BHH', 3, addr - 40001, qty)


def fc6(addr, value):
    return struct.pack('>BHH', 6, addr - 40001, value)


def fc16(addr, values):
    payload = struct.pack('>HH', addr - 40001, len(values))
    payload += struct.pack('>B', len(values) * 2)
    payload += b''.join(struct.pack('>H', v) for v in values)
    return struct.pack('>B', 16) + payload


def pdu_once(server, pdu, sport, isn=1000, raise_hook=None):
    """新连接 + 一个请求 → (功能码, 功能码之后的字节)；异常响应返回 (0x8x, b'\\x0N')"""
    server.handle_tcp_packet(pkt('S', isn, 0, sport=sport), DEV_MAC)
    conn = server.connections.get((CLIENT_IP, sport))
    if conn is None:
        return None, None
    server.handle_tcp_packet(pkt('A', isn + 1, conn.seq, sport=sport), DEV_MAC)
    if raise_hook is not None:
        raise_hook(conn)
    before = len(SENT)
    frame_pdu = struct.pack('>HHHB', 1, 0, len(pdu) + 1, 1) + pdu
    server.handle_tcp_packet(pkt('PA', isn + 1, conn.seq, frame_pdu, sport=sport), DEV_MAC)
    bodies = [bytes(p[TCP].payload) for p in SENT[before:] if TCP in p and p[TCP].payload]
    if not bodies:
        return None, None
    body = bodies[0]
    return body[7], body[8:]          # body[7]=功能码，其后是 PDU 余下部分


def main():
    failed = []

    def check(ok, text):
        if not ok:
            failed.append(text)
        print(('  [OK] ' if ok else '  [!!] ') + text, flush=True)

    original = mod.safe_sendp
    mod.safe_sendp = lambda packet, iface=None, verbose=False: SENT.append(packet)
    try:
        for label, holdreg_map in (('扁平形态（旧调用点写法）', dict(FLAT)),
                                   ('包装形态（修复后写法）', dict(WRAPPED))):
            server = make_server(holdreg_map)
            for offset, (addr, expect) in enumerate(((40001, 1111), (40003, 2222), (40010, 3333))):
                func, payload = pdu_once(server, fc3(addr), 42000 + offset)
                value = struct.unpack('>H', payload[1:3])[0] if func == 3 else None
                check(func == 3 and value == expect,
                      f'{label}：读 {addr} → 功能码 {func}/值 {value}（应 3/{expect}）')
            func, payload = pdu_once(server, fc3(40002), 42100)
            check(func == 0x83 and payload == b'\x02',
                  f'{label}：读空洞 40002 → {func}/异常码 {payload!r}（应 131(0x83)/b\'\\x02\'）')

        # ---- 写路径（capture5 报告 §4.2：本轮全是写 0，证明不了内存真被写）----
        server = make_server(dict(WRAPPED))

        # FC6 写非零值到映射地址 40003（索引 1）→ 回显一致、内存真的变、读回一致
        func, payload = pdu_once(server, fc6(40003, 0x1234), 42300)
        conn = server.connections.get((CLIENT_IP, 42300))
        mem_now = bytes(conn.mem['holdreg'])
        func2, payload2 = pdu_once(server, fc3(40003), 42301)
        value = struct.unpack('>H', payload2[1:3])[0] if func2 == 3 else None
        check(func == 6 and payload == struct.pack('>HH', 2, 0x1234),
              f'FC6 写 40003=0x1234 → 回显 {func}/{payload.hex()}（应 6/00021234）')
        check(value == 0x1234, f'FC6 之后读回 40003 = {value!r}（应 0x1234）')

        # FC16 写两个寄存器：起始地址 40003 → 按映射落到索引 1 与 2（中间隔着空洞 40002）
        func, payload = pdu_once(server, fc16(40010, [0xAAAA, 0xBBBB]), 42400)
        reads = {}
        for offset, addr in enumerate((40003, 40010)):
            func2, payload2 = pdu_once(server, fc3(addr), 42410 + offset)
            reads[addr] = struct.unpack('>H', payload2[1:3])[0] if func2 == 3 else None
        mem_after = bytes(server.connections[(CLIENT_IP, 42410)].mem['holdreg'])
        check(func == 16 and reads.get(40010) == 0xAAAA and reads.get(40011) == 0xBBBB,
              f'FC16 写 [0xAAAA,0xBBBB] @40003 → 功能码 {func}，读回 40003={reads.get(40003)!r} '
              f'40010={reads.get(40010)!r}（应各自落在映射索引上：AAAA / BBBB）')
        check(mem_after[4:6] == b'\xaa\xaa' and mem_after[6:8] == b'\xbb\xbb',
              f'写值落进内存（holdreg={mem_after.hex()}；索引2=aaaa、索引3=bbbb）')

        def boom(conn):
            conn._update_memory_if_needed = lambda _mt: (_ for _ in ()).throw(RuntimeError('模拟内部故障'))
        server = make_server(dict(WRAPPED))
        func, payload = pdu_once(server, fc3(40001), 42500, raise_hook=boom)
        check(func == 0x83 and payload == b'\x04',
              f'内部异常 → {func}/异常码 {payload!r}（应 131(0x83)/b\'\\x04\' 服务器故障）')
    finally:
        mod.safe_sendp = original

    print(('  结论: 全部通过' if not failed else f'  结论: {len(failed)} 项未通过'), flush=True)
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
