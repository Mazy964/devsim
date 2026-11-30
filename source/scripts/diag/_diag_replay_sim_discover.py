# -*- coding: utf-8 -*-
"""原样重放 capture114 里模拟器设备 0 的 DISCOVER（身份=组态内设备 Device0000）。
判别：网关是"只服务组态里的设备"（=> 有 OFFER）还是"DHCP 根本没在跑"（=> 无应答）。
只发 DISCOVER，不 REQUEST/不 ACK，所以不会真占地址（OFFER 是 tentative，60s 过期）。
"""
import sys
import threading
import time

sys.path.insert(0, 'analysis')
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
from _wirepass import _Reader                       # noqa: E402
from scapy.all import Ether, BOOTP, DHCP, UDP, sniff, sendp   # noqa: E402

IFACE = '以太网'
DEV = 0
TARGET_MAC = '00:00:5e:00:00:%02x' % (DEV + 1)

# 1) 从 capture114 取该设备的 DISCOVER 原始帧
raw = None
for ts, fr in _Reader(r'net capture\capture114.pcapng'):
    if len(fr) < 42 or fr[12:14] != b'\x08\x00':
        continue
    p = Ether(fr)
    if not (p.haslayer(UDP) and p.haslayer(BOOTP) and p.haslayer(DHCP)):
        continue
    mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == 'message-type']
    if mt and mt[0] == 1 and p[Ether].src.lower() == TARGET_MAC:
        raw = fr
        break
if raw is None:
    raise SystemExit('capture114 里找不到 %s 的 DISCOVER' % TARGET_MAC)
print('取到 DISCOVER 原始帧 %d 字节（%s, xid=%s, requested=%s）'
      % (len(raw), TARGET_MAC, hex(Ether(raw)[BOOTP].xid),
         [o[1] for o in Ether(raw)[DHCP].options if isinstance(o, tuple) and o[0] == 'requested_addr']))

# 2) 嗅探 + 原样重放
pkts = []
stop = threading.Event()
threading.Thread(target=lambda: sniff(iface=IFACE, prn=pkts.append, store=False, timeout=0.3,
                                      lfilter=lambda p: p.haslayer(DHCP) and p[UDP].sport == 67,
                                      stop_filter=lambda _p: stop.is_set()), daemon=True).start()
time.sleep(0.3)
sendp(raw, iface=IFACE, verbose=False)
time.sleep(3.0)

hits = [p for p in pkts if p[BOOTP].chaddr[:6] == bytes.fromhex(TARGET_MAC.replace(':', ''))]
if hits:
    p = hits[0]
    mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == 'message-type']
    print('★ 收到应答: message-type=%s yiaddr=%s  src=%s -> dst=%s'
          % (mt, p[BOOTP].yiaddr, p[IP].src if p.haslayer('IP') else '?', p[Ether].dst))
    print('=> 网关 DHCP **在跑**，且服务组态内的设备名 => 我的探针必须用"组态内身份"（或同款报文）才有效')
else:
    print('无应答（连组态内设备的原样 DISCOVER 都不答）')
    print('=> 网关 DHCP 服务确实没在服务任何客户端 => 要串口日志看组态/DHCP 启动状态')
stop.set()
time.sleep(0.3)
