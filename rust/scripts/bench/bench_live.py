# -*- coding: utf-8 -*-
from scapy.all import sniff, Ether, IP, ARP, TCP
from collections import Counter
pkts = sniff(iface=r"\Device\NPF_{CFF44952-FCB5-4262-A68D-2579E043A7BE}", timeout=12)
c = Counter()
ex = []
for p in pkts:
    if ARP in p:
        c[("ARP", p[ARP].op, str(p[ARP].pdst))] += 1
    elif TCP in p:
        key = ("TCP", str(p[IP].src), str(p[IP].dst), int(p[TCP].sport), int(p[TCP].dport), str(p[TCP].flags))
        c[key] += 1
        if len(ex) < 10 and p[TCP].dport == 502:
            ex.append((str(p[IP].src), str(p[IP].dst), str(p[TCP].flags)))
print(c.most_common(15))
print("syn-to-502 sample:", ex)
