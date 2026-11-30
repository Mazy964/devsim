# -*- coding: utf-8 -*-
"""判别：网关是"池满"还是"合法 DISCOVER 被丢"。
只发 DISCOVER（不 REQUEST/不 ACK），因此不会真的占用地址（OFFER 是 tentative，60s 过期）。
  期望 A：带回 option50=10.10.10.4（上一轮某台设备的地址）也能拿到 OFFER
          => 收包/分发路径正常，之前无 OFFER 是**池满**（100 台租约还占着，4h 未过期）
  期望 B：连 .4 也不给 => 合法 DISCOVER 被丢，要查 dhcpd_recv 的 DISCOVER 分支
"""
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

from scapy.all import BOOTP, DHCP, Ether, IP, UDP, sendp, sniff   # noqa: E402

IFACE = '以太网'
MAC = '00:00:5E:00:99:01'
GW = '10.10.10.2'


def discover(xid, want):
    macb = bytes.fromhex(MAC.replace(':', ''))
    opts = [('client_id', bytes([0]) + b'A2PROBE01'), ('message-type', 'discover'),
            ('param_req_list', [1, 3, 6]), ('vendor_class_id', 'NIICADevice'),
            ('requested_addr', want), 'end']
    return (Ether(src=MAC, dst='ff:ff:ff:ff:ff:ff') / IP(src='0.0.0.0', dst='255.255.255.255') /
            UDP(sport=68, dport=67) /
            BOOTP(op=1, htype=1, hlen=6, xid=xid, ciaddr='0.0.0.0', yiaddr='0.0.0.0',
                  siaddr='0.0.0.0', giaddr='0.0.0.0', chaddr=macb + b'\x00' * 10) /
            DHCP(options=opts))


pkts = []
stop = threading.Event()


def run_sniff():
    sniff(iface=IFACE, prn=pkts.append, store=False, timeout=0.3,
          lfilter=lambda p: p.haslayer(DHCP) and p.haslayer(UDP) and p[UDP].sport == 67,
          stop_filter=lambda _p: stop.is_set())


th = threading.Thread(target=run_sniff, daemon=True)
th.start()
time.sleep(0.3)

for label, want in (('a) option50=10.10.10.4 (上一轮被占)', '10.10.10.4'),
                    ('b) option50=10.10.10.60 (上一轮被占)', '10.10.10.60'),
                    ('c) 不带 option50（走池扫描）', None)):
    xid = 0xA3000000 + abs(hash(want or 'none')) % 1000
    sendp(discover(xid, want), iface=IFACE, verbose=False)
    time.sleep(2.0)
    hit = [p for p in pkts if p[BOOTP].xid == xid]
    pkts[:] = [p for p in pkts if p[BOOTP].xid != xid]
    if hit:
        p = hit[0]
        print('%s -> 收到应答: %s yiaddr=%s' % (label, p[DHCP].options[0][1] if p[DHCP].options else '?', p[BOOTP].yiaddr))
    else:
        print('%s -> 无应答' % label)

stop.set()
th.join(timeout=1)
