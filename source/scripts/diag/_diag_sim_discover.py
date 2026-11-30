# -*- coding: utf-8 -*-
"""从 capture114 里取模拟器真实发过的 DISCOVER，逐字段打印（与我的探针包对照用）。"""
import sys

sys.path.insert(0, 'analysis')
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
from _wirepass import _Reader          # noqa: E402
from scapy.all import Ether, BOOTP, DHCP, UDP, IP   # noqa: E402

n = 0
for ts, fr in _Reader(r'net capture\capture114.pcapng'):
    if len(fr) < 42 or fr[12:14] != b'\x08\x00':
        continue
    p = Ether(fr)
    if not (p.haslayer(UDP) and p.haslayer(BOOTP) and p.haslayer(DHCP)):
        continue
    mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == 'message-type']
    if not mt or mt[0] != 1:
        continue
    print('--- sim DISCOVER #%d  t=%.3f  frame=%dB ---' % (n + 1, ts, len(fr)))
    print('  Ether src=%s dst=%s' % (p[Ether].src, p[Ether].dst))
    print('  IP %s -> %s   UDP %d->%d len=%d cksum=%s'
          % (p[IP].src, p[IP].dst, p[UDP].sport, p[UDP].dport, p[UDP].len, hex(p[UDP].chksum or 0)))
    b = p[BOOTP]
    print('  BOOTP op=%d htype=%d hlen=%d hops=%d xid=%s secs=%d flags=%s'
          % (b.op, b.htype, b.hlen, b.hops, hex(b.xid), b.secs, b.flags))
    print('  ciaddr=%s yiaddr=%s siaddr=%s giaddr=%s' % (b.ciaddr, b.yiaddr, b.siaddr, b.giaddr))
    print('  chaddr=%s' % b.chaddr.hex())
    opts = []
    for o in p[DHCP].options:
        if isinstance(o, tuple) and o[0] == 'client_id':
            opts.append(('client_id', o[1].hex()))
        else:
            opts.append(o)
    print('  options: %s' % (opts,))
    print('  frame hex(0..96): %s' % fr[:96].hex())
    n += 1
    if n >= 3:
        break
print('共打印 %d 个 DISCOVER' % n)
