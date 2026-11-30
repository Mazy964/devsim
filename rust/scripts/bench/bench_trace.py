# -*- coding: utf-8 -*-
# 全链路时序追踪：DORA -> 网关 ARP -> 我们应答 -> 网关 SYN -> SYN-ACK
import sys
from scapy.all import sniff, Ether, ARP, BOOTP, DHCP, TCP, IP

iface = r"\Device\NPF_{CFF44952-FCB5-4262-A68D-2579E043A7BE}"
pkts = sniff(iface=iface, timeout=40)
leases = {}
for p in pkts:
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0":
        leases[p[BOOTP].chaddr[:6].hex()] = str(p[BOOTP].yiaddr)
print("leases:", dict(list(leases.items())[:5]), "total", len(leases))
seq = []
for i, p in enumerate(pkts):
    ts = float(p.time)
    if BOOTP in p and DHCP in p:
        mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == "message-type"]
        if mt and mt[0] in (1, 2, 3, 5):
            seq.append((i, ts, "DHCP", mt[0], p[Ether].src, p[BOOTP].chaddr[:6].hex(), str(p[BOOTP].yiaddr)))
    elif ARP in p:
        tgt = str(p[ARP].pdst)
        if tgt in leases.values() or p[Ether].dst.startswith("02:00:9a"):
            seq.append((i, ts, "ARP", p[ARP].op, p[Ether].src, tgt, "-"))
    elif TCP in p and (p[TCP].dport == 502 or p[TCP].sport == 502):
        seq.append((i, ts, "TCP502", str(p[TCP].flags), str(p[IP].src), str(p[IP].dst), int(p[TCP].sport)))
for s in seq[:60]:
    print(s)
print("total traced:", len(seq))
