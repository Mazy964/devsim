# -*- coding: utf-8 -*-
# 抓 Python sim 的 DHCP REQUEST，打印完整选项
from scapy.all import sniff, BOOTP, DHCP
pkts = sniff(iface=r"\Device\NPF_{CFF44952-FCB5-4262-A68D-2579E043A7BE}", timeout=90,
             lfilter=lambda p: BOOTP in p and p[BOOTP].op == 1)
for p in pkts[:6]:
    opts = [(o[0], o[1] if not isinstance(o[1], bytes) else o[1].hex()) for o in p[DHCP].options if isinstance(o, tuple)]
    print("mt", opts[:1], "ciaddr", p[BOOTP].ciaddr, "chaddr", p[BOOTP].chaddr[:6].hex())
    print("   opts:", opts[1:])
    print("   flags", p[BOOTP].flags, "secs", p[BOOTP].secs, "len", len(bytes(p)))
