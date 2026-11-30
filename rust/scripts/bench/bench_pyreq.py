# -*- coding: utf-8 -*-
from scapy.all import rdpcap, BOOTP, DHCP
pkts = rdpcap(r"C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\bench\net\rust1d\capture_python_dora.pcap")
shown = 0
for p in pkts:
    if BOOTP in p and p[BOOTP].op == 1 and DHCP in p:
        mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == "message-type"]
        if mt and mt[0] in (3,):
            opts = [(o[0], o[1] if not isinstance(o[1], bytes) else o[1].hex()) for o in p[DHCP].options if isinstance(o, tuple)]
            print("REQUEST chaddr", p[BOOTP].chaddr[:6].hex(), "ciaddr", p[BOOTP].ciaddr, "flags", p[BOOTP].flags)
            print("  opts:", opts[1:])
            shown += 1
            if shown >= 3: break
if shown == 0:
    disc = [p for p in pkts if BOOTP in p and p[BOOTP].op == 1 and DHCP in p]
    print("no REQUEST captured; DISCOVER count:", len(disc))
    for p in disc[:2]:
        opts = [(o[0], o[1] if not isinstance(o[1], bytes) else o[1].hex()) for o in p[DHCP].options if isinstance(o, tuple)]
        print("DISCOVER chaddr", p[BOOTP].chaddr[:6].hex(), "opts:", opts[1:])
