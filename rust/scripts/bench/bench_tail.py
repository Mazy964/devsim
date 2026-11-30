# -*- coding: utf-8 -*-
# 30s 追踪：网关对租约 IP 的 ARP/SYN 与我们的应答
from collections import Counter
from scapy.all import sniff, Ether, ARP, TCP, IP

iface = r"\Device\NPF_{CFF44952-FCB5-4262-A68D-2579E043A7BE}"
# 当前 engine 在线租约：从 DHCP 已知段 10.10.10.54+ （100 台）
pkts = sniff(iface=iface, timeout=30)
who = Counter(); rep = 0; syn = 0; synack = 0; other_tcp = Counter()
for p in pkts:
    if ARP in p and p[ARP].op == 1 and str(p[ARP].pdst).startswith("10.10.10."):
        who[(p[Ether].src, str(p[ARP].pdst))] += 1
    if ARP in p and p[ARP].op == 2 and p[Ether].src.startswith("02:00:9a"):
        rep += 1
    if TCP in p and p[TCP].dport == 502:
        syn += 1
        other_tcp[(str(p[IP].dst), p[TCP].flags)] += 1
    if TCP in p and p[TCP].sport == 502:
        synack += 1
print("gateway who-has (src, target):", who.most_common(10), "uniq targets", len(who))
print("our ARP replies:", rep)
print("SYN to 502:", syn, " detail:", other_tcp.most_common(5))
print("frames sport=502 (SYN-ACK etc):", synack)
