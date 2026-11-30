# -*- coding: utf-8 -*-
"""
双链接（双网关卡）连接治理的离线单元测试 —— 不需要 Npcap / 真实网卡 / 网关 / 252 台。

原理：打桩 safe_sendp 把所有"发到线上"的包捕获到内存列表，用 scapy 在内存里
构造 SYN / 数据 / 纯 ACK 报文直接喂给 CDHCPModbusServer.handle_tcp_packet，
逐条断言 2026-11-20 双链接治理语义：

 1. 两条不同 client_ip（左右两张网关卡）的连接并存，各自完成一次 Modbus 请求；
 2. 两条连接共享同一份设备内存（卡A FC6 写、卡B FC3 读到同值 —— "同一台设备"语义）；
 3. 名额满：新 SYN 只逐出**同一张卡**的 stale 残留，且对被逐四元组主动发 RST；
 4. 名额满且同卡无 stale：**绝不逐另一张卡的连接**（备卡"合法静默"零流量是常态），
    新 SYN 收 RST；
 5. 纯 ACK 也算"对端还活着"的证据（last_active 刷新，不再只看"有数据"）；
 6. 负对照 CM941SIM_MAX_CONNECTIONS=1：第二张卡的 SYN 一律 RST（单链接从站复现）。

用法（必须在 CM941Sim 的 venv 里跑，scapy 只在 venv 里）：
    cd embededsoftware/code/CM941Sim/source/src
    ../../../.venv/Scripts/python.exe test_dual_link.py
"""
import importlib
import os
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, TCP

import server
import modbus_dispatch

DEV_IP = '10.10.10.99'
DEV_MAC = '02:00:00:00:00:99'
CARD_A_IP, CARD_A_MAC = '10.10.10.2', '02:00:00:00:00:02'
CARD_B_IP, CARD_B_MAC = '10.10.10.3', '02:00:00:00:00:03'

SENT = []          # 所有被"发到线上"的包（bytes），打桩捕获


def _fake_sendp(packet, iface=None, verbose=False):
    SENT.append(bytes(packet))
    return True


server.safe_sendp = _fake_sendp            # _send_rst / 逐出RST 走这里
modbus_dispatch.safe_sendp = _fake_sendp   # ScapyTCPConnection.send_packet 走这里


def mk(cip, cmac, sport, flags, seq, ack=0, payload=b''):
    """构造一条入站报文；bytes() 一遍再解析，让 IP.len/TCP.dataofs 落实
    （server 侧 tcp_payload_bytes 依赖这些字段剔除以太网补齐）。"""
    p = (Ether(src=cmac, dst=DEV_MAC) /
         IP(src=cip, dst=DEV_IP) /
         TCP(sport=sport, dport=502, flags=flags, seq=seq, ack=ack))
    if payload:
        p = p / payload
    return Ether(bytes(p))


def fc3(tid, addr, qty):
    """读保持寄存器请求（MBAP + PDU）"""
    return struct.pack('>HHHB', tid, 0, 6, 1) + struct.pack('>BHH', 3, addr, qty)


def fc6(tid, addr, val):
    """写单个保持寄存器请求"""
    return struct.pack('>HHHB', tid, 0, 6, 1) + struct.pack('>BHH', 6, addr, val)


def last_payload_to(dport):
    """最近一条发给该客户端端口、且带真实负载的包（按 IP.len 截断，剔除补齐）"""
    for raw in reversed(SENT):
        p = Ether(raw)
        if TCP not in p or p[TCP].dport != dport or not p[TCP].payload:
            continue
        plen = p[IP].len - p[IP].ihl * 4 - p[TCP].dataofs * 4
        if plen > 0:
            return bytes(p[TCP].payload)[:plen]
    return None


def rst_to(dport):
    """是否对指定客户端端口发出过 RST"""
    for raw in SENT:
        p = Ether(raw)
        if TCP in p and p[TCP].dport == dport and (int(p[TCP].flags) & 0x04):
            return True
    return False


def make_server():
    """不走 DHCP/嗅探，直接造一个内存态 CDHCPModbusServer（只装填 handle_tcp_packet
    所需的属性；device_mem 显式共享，与 device_manager 的生产路径一致）。"""
    srv = server.CDHCPModbusServer.__new__(server.CDHCPModbusServer)
    srv.interface = 'test-if0'
    srv.port = 502
    srv.connections = {}
    srv.clientmap = {}
    srv.conn_lock = threading.Lock()
    srv._sniff_stop = threading.Event()
    srv.is_running = True
    srv.timeout = 0.0
    srv.timesticky = 0.0
    srv.memory_config = {'coils': 10, 'disinput': 10, 'inputreg': 10, 'holdreg': 10}
    srv.device_mem = {'coils': bytearray(10), 'disinput': bytearray(10),
                      'inputreg': bytearray(20), 'holdreg': bytearray(20)}
    return srv


def syn(srv, cip, cmac, sport, seq0=1000):
    """发一次 SYN；返回新建的连接对象（被拒则为 None）"""
    srv.handle_tcp_packet(mk(cip, cmac, sport, 'S', seq0), DEV_MAC)
    return srv.connections.get((cip, sport))


def data(srv, cip, cmac, sport, seq, payload):
    srv.handle_tcp_packet(mk(cip, cmac, sport, 'PA', seq, payload=payload), DEV_MAC)


def test_dual_basic():
    srv = make_server()
    ca = syn(srv, CARD_A_IP, CARD_A_MAC, 40001)
    cb = syn(srv, CARD_B_IP, CARD_B_MAC, 50002)
    assert ca is not None and cb is not None and ca is not cb, "双链接未并存"
    data(srv, CARD_A_IP, CARD_A_MAC, 40001, 1001, fc3(0x0001, 0, 1))
    r1 = last_payload_to(40001)
    assert r1 is not None and r1[7] == 3, f"卡A未收到FC3响应: {r1!r}"
    data(srv, CARD_B_IP, CARD_B_MAC, 50002, 1001, fc3(0x0002, 0, 1))
    r2 = last_payload_to(50002)
    assert r2 is not None and r2[7] == 3, f"卡B未收到FC3响应: {r2!r}"
    print("  PASS 1 双链接并存，两张卡各自完成一次 Modbus 请求并校验响应")


def test_shared_memory():
    srv = make_server()
    syn(srv, CARD_A_IP, CARD_A_MAC, 40001)
    syn(srv, CARD_B_IP, CARD_B_MAC, 50002)
    data(srv, CARD_A_IP, CARD_A_MAC, 40001, 1001, fc6(0x0010, 0, 0x1234))
    w = last_payload_to(40001)
    assert w is not None and w[7] == 6, f"卡A写响应异常: {w!r}"
    data(srv, CARD_B_IP, CARD_B_MAC, 50002, 1001, fc3(0x0011, 0, 1))
    r = last_payload_to(50002)
    val = struct.unpack('>H', r[9:11])[0]
    assert val == 0x1234, f"卡B读到 {val:#x}，两条连接没有共享设备内存"
    print("  PASS 2 两条连接共享设备内存（卡A FC6 写 0x1234，卡B FC3 读回 0x1234）")


def test_same_card_eviction():
    os.environ.pop('CM941SIM_MAX_CONNECTIONS', None)
    importlib.reload(server)
    server.safe_sendp = _fake_sendp
    srv = make_server()
    syn(srv, CARD_A_IP, CARD_A_MAC, 40001)   # 卡A 活跃连接（正在被轮询）
    res1 = syn(srv, CARD_A_IP, CARD_A_MAC, 40002)
    res2 = syn(srv, CARD_A_IP, CARD_A_MAC, 40003)
    sb = syn(srv, CARD_B_IP, CARD_B_MAC, 50002)   # 卡B（备卡，合法静默）
    assert len(srv.connections) == 4
    now = time.time()
    res1.last_active = now - 200             # 卡A churn 残留（对端早没了）
    res2.last_active = now - 300
    sb.last_active = now - 1000              # 备卡零流量再久也不能被逐
    SENT.clear()
    newc = syn(srv, CARD_A_IP, CARD_A_MAC, 40004)   # 卡A 新一轮重连
    assert newc is not None, "同卡有 stale 可逐，新 SYN 不应被拒"
    assert (CARD_B_IP, 50002) in srv.connections, "另一张卡的连接被误逐出！"
    assert (CARD_A_IP, 40001) in srv.connections, "活跃连接被误逐出！"
    evicted = [k for k in [(CARD_A_IP, 40002), (CARD_A_IP, 40003)]
               if k not in srv.connections]
    assert len(evicted) == 1, f"应恰好逐出 1 条同卡残留，实际 {evicted}"
    assert rst_to(evicted[0][1]), "逐出时未对旧四元组发 RST"
    print(f"  PASS 3 同卡残留 {evicted[0]} 被逐出并收到 RST；"
          f"另一张卡与活跃连接均保留")


def test_never_evict_other_card():
    srv = make_server()
    syn(srv, CARD_A_IP, CARD_A_MAC, 40001)
    syn(srv, CARD_A_IP, CARD_A_MAC, 40002)
    syn(srv, CARD_A_IP, CARD_A_MAC, 40003)   # 卡A 三条都还"新鲜"（churn 早期 <120s）
    sb = syn(srv, CARD_B_IP, CARD_B_MAC, 50002)
    sb.last_active = time.time() - 1000      # 备卡合法静默
    SENT.clear()
    newc = syn(srv, CARD_A_IP, CARD_A_MAC, 40004)
    assert newc is None, "同卡无 stale 可逐时应拒新 SYN，不得逐另一张卡"
    assert (CARD_B_IP, 50002) in srv.connections, "另一张卡的连接被误逐出！"
    assert rst_to(40004), "名额满拒绝新 SYN 时未回 RST"
    print("  PASS 4 名额满且同卡无 stale：新 SYN 收 RST，另一张卡连接原样保留")


def test_pure_ack_refreshes():
    srv = make_server()
    c = syn(srv, CARD_A_IP, CARD_A_MAC, 40001)
    c.last_active = time.time() - 100
    srv.handle_tcp_packet(mk(CARD_A_IP, CARD_A_MAC, 40001, 'A', 1001), DEV_MAC)
    assert time.time() - c.last_active < 5, "纯 ACK 未刷新 last_active"
    print("  PASS 5 纯 ACK 也算存活证据（last_active 已刷新）")


def test_negative_control_max1():
    os.environ['CM941SIM_MAX_CONNECTIONS'] = '1'
    importlib.reload(server)
    server.safe_sendp = _fake_sendp
    try:
        assert server.MAX_CONNECTIONS == 1, "环境变量未生效"
        srv = make_server()
        syn(srv, CARD_A_IP, CARD_A_MAC, 40001)
        SENT.clear()
        cb = syn(srv, CARD_B_IP, CARD_B_MAC, 50002)
        assert cb is None and (CARD_B_IP, 50002) not in srv.connections, \
            "max_connections=1 时第二张卡不应能建立连接"
        assert rst_to(50002), "拒绝第二张卡的 SYN 时未回 RST"
        print("  PASS 6 负对照 max_connections=1：第二张卡 SYN 被 RST"
              "（单链接从站行为复现）")
    finally:
        os.environ.pop('CM941SIM_MAX_CONNECTIONS', None)
        importlib.reload(server)
        server.safe_sendp = _fake_sendp


if __name__ == '__main__':
    test_dual_basic()
    test_shared_memory()
    test_same_card_eviction()
    test_never_evict_other_card()
    test_pure_ack_refreshes()
    test_negative_control_max1()
    print("全部通过")
