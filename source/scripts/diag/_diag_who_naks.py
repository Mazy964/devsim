# -*- coding: utf-8 -*-
"""查清"源 IP 不匹配 ciaddr 的 REQUEST"到底被谁应答了：
   连发 5 个同样的包，打印**每个**应答的 Ether.src / IP.src / xid / message-type。
   - 若应答源 MAC == 网关 02:0c:59:00:00:53 => A2 源 IP 校验没生效（真问题）
   - 若源 MAC 是别的 => 网段里还有另一个 DHCP 服务器（测试环境问题，不是固件）
"""
import sys
import time

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
from scapy.all import AsyncSniffer, BOOTP, DHCP, Ether, IP, UDP, sendp   # noqa: E402

IFACE, NAME, MAC = '以太网', 'Device0000', '00:00:5e:00:00:01'
GW_MAC = '02:0c:59:00:00:53'
seen = []
sn = AsyncSniffer(iface=IFACE, store=False, prn=seen.append,
                  lfilter=lambda p: p.haslayer(UDP) and p.haslayer(BOOTP) and
                                    (p[UDP].sport == 67 or p[UDP].dport == 67))
sn.start()
time.sleep(0.5)

macb = bytes.fromhex(MAC.replace(':', ''))
for i in range(5):
    xid = 0xC7000100 + i
    pkt = (Ether(src=MAC, dst='ff:ff:ff:ff:ff:ff') /
           IP(src='10.10.10.200', dst='255.255.255.255') / UDP(sport=68, dport=67) /
           BOOTP(op=1, htype=1, hlen=6, xid=xid, ciaddr='0.0.0.0', chaddr=macb + b'\x00' * 10) /
           DHCP(options=[('client_id', bytes([0]) + NAME.encode()), ('message-type', 'request'),
                         ('vendor_class_id', b'NIICADevice'), ('requested_addr', '10.10.10.6'), 'end']))
    n0 = len(seen)
    sendp(pkt, iface=IFACE, verbose=False)
    time.sleep(1.5)
    got = seen[n0:]
    print('第 %d 发(xid=%s) -> %d 个应答' % (i + 1, hex(xid), len(got)))
    for p in got:
        mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == 'message-type']
        src_mac = p[Ether].src
        tag = '★网关' if src_mac.lower() == GW_MAC else '??其他主机'
        print('    %s  Ether.src=%s  IP %s -> %s  xid=%s  mt=%s  yiaddr=%s'
              % (tag, src_mac, p[IP].src, p[IP].dst, hex(p[BOOTP].xid), mt, p[BOOTP].yiaddr))
time.sleep(0.5)
sn.stop()
print('总收包 %d' % len(seen))
