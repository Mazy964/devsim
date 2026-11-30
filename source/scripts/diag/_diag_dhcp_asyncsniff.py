# -*- coding: utf-8 -*-
"""修正嗅探后的决定性测试（AsyncSniffer 全程收包，不再用"timeout=0.3"的单次 sniff）。

依次发：
  1) capture114 里 Device0000 的 DISCOVER 原帧（字节级重放）
  2) capture114 里 Device0099 的 DISCOVER 原帧
  3) 自己构造的 DISCOVER，client_id=00+"Device0000"（组态内名字）
  4) DHCPINFORM
并打印**收到的所有** DHCP 报文（不预筛 chaddr），用来判：是"我没收到"还是"网关真没回"。
"""
import sys
import time

sys.path.insert(0, 'analysis')
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
from _wirepass import _Reader                                  # noqa: E402
from scapy.all import (AsyncSniffer, BOOTP, DHCP, Ether, IP,   # noqa: E402
                       UDP, sendp)

IFACE = '以太网'


def grab(dev):
    """取 capture114 里该设备(chaddr 00:00:5e:00:00:(dev+1))的 DISCOVER 原始帧与 requested_addr"""
    mac = '00:00:5e:00:00:%02x' % (dev + 1)
    for ts, fr in _Reader(r'net capture\capture114.pcapng'):
        if len(fr) < 42 or fr[12:14] != b'\x08\x00':
            continue
        p = Ether(fr)
        if not (p.haslayer(UDP) and p.haslayer(BOOTP) and p.haslayer(DHCP)):
            continue
        mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == 'message-type']
        if mt and mt[0] == 1 and p[Ether].src.lower() == mac:
            req = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == 'requested_addr']
            return fr, mac, (req[0] if req else None)
    return None, mac, None


views = []
sn = AsyncSniffer(iface=IFACE, store=False,
                  prn=lambda p: views.append(p),
                  lfilter=lambda p: p.haslayer(UDP) and p.haslayer(BOOTP) and
                                    (p[UDP].sport in (67, 68) or p[UDP].dport in (67, 68)))
sn.start()
time.sleep(0.5)
print('嗅探已启动(AsyncSniffer，全程有效)')

# 1) 2) 原帧重放
for dev in (0, 99):
    raw, mac, req = grab(dev)
    if raw is None:
        print('dev%d: capture114 里找不到 DISCOVER' % dev)
        continue
    n0 = len(views)
    sendp(raw, iface=IFACE, verbose=False)
    time.sleep(2.0)
    got = views[n0:]
    print('重放 dev%d (%s, requested=%s) -> 收到 %d 个包' % (dev, mac, req, len(got)))
    for p in got[:3]:
        mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == 'message-type']
        print('    %s %s -> %s  yiaddr=%s' % (mt, p[IP].src if p.haslayer(IP) else '?',
                                              p[IP].dst if p.haslayer(IP) else '?', p[BOOTP].yiaddr))

# 3) 自构造 DISCOVER（组态内名字 Device0000）
macb = bytes.fromhex('00005e000001')
pkt = (Ether(src='00:00:5e:00:00:01', dst='ff:ff:ff:ff:ff:ff') /
       IP(src='0.0.0.0', dst='255.255.255.255') / UDP(sport=68, dport=67) /
       BOOTP(op=1, htype=1, hlen=6, xid=0xB7000001, chaddr=macb + b'\x00' * 10) /
       DHCP(options=[('client_id', bytes([0]) + b'Device0000'), ('message-type', 'discover'),
                     ('param_req_list', [1, 3, 6, 15, 28, 51, 58, 59]),
                     ('vendor_class_id', b'NIICADevice'), ('requested_addr', '10.10.10.6'), 'end']))
n0 = len(views)
sendp(pkt, iface=IFACE, verbose=False)
time.sleep(2.0)
print('自构造 DISCOVER(Device0000) -> 收到 %d 个包' % len(views[n0:]))
for p in views[n0:][:3]:
    mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == 'message-type']
    print('    %s yiaddr=%s' % (mt, p[BOOTP].yiaddr))

# 4) INFORM
pkt2 = (Ether(src='00:00:5e:00:00:01', dst='ff:ff:ff:ff:ff:ff') /
        IP(src='10.10.10.6', dst='255.255.255.255') / UDP(sport=68, dport=67) /
        BOOTP(op=1, htype=1, hlen=6, xid=0xB7000002, ciaddr='10.10.10.6', chaddr=macb + b'\x00' * 10) /
        DHCP(options=[('client_id', bytes([0]) + b'Device0000'), ('message-type', 'inform'),
                      ('param_req_list', [1, 3, 6]), 'end']))
n0 = len(views)
sendp(pkt2, iface=IFACE, verbose=False)
time.sleep(2.0)
print('INFORM -> 收到 %d 个包' % len(views[n0:]))

time.sleep(0.5)
sn.stop()
print('总收包 %d 个（含双方 DHCP 报文）' % len(views))
for p in views[:6]:
    print('   %s  sport=%s dport=%s' % (p.summary()[:80], p[UDP].sport, p[UDP].dport))
