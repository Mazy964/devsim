# -*- coding: utf-8 -*-
import sys
from collections import Counter
from scapy.all import rdpcap, Ether, ARP, IP

pkts = rdpcap(sys.argv[1])
srcs = Counter(p[Ether].src for p in pkts)
print("src MAC top:", srcs.most_common(12))
ours = [p for p in pkts if p[Ether].src.startswith("02:00:9a:41")]
print("frames FROM our virtual devices:", len(ours))
for p in ours[:10]:
    t = "ARP-reply " + str(p[ARP].psrc) if ARP in p else ("IP " + str(p[IP].src) + "->" + str(p[IP].dst) + (" TCP" if TCP in p else ""))
    print("  ", t)
# who-has 10.10.12.x 是否有来自 02:00:9a 的应答
replies_ours = [p for p in pkts if ARP in p and p[ARP].op == 2 and p[Ether].src.startswith("02:00:9a")]
print("our ARP replies:", len(replies_ours))
