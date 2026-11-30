# -*- coding: utf-8 -*-
from scapy.all import sniff, Ether, ARP, TCP, IP, BOOTP, Raw
from collections import Counter
pkts = sniff(iface=r"\Device\NPF_{CFF44952-FCB5-4262-A68D-2579E043A7BE}", timeout=240)
who10 = Counter(); ourreply = 0; syntous = Counter(); synack = 0; mb = Counter(); acks = 0
for p in pkts:
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0": acks += 1
    if ARP in p and p[ARP].op == 1:
        if str(p[ARP].pdst).startswith("10.10.10."): who10[(str(p[ARP].pdst))] += 1
    if ARP in p and p[ARP].op == 2 and p[Ether].src.startswith("02:00:9a"): ourreply += 1
    if TCP in p and p[TCP].dport == 502:
        syntous[(str(p[IP].dst), str(p[TCP].flags))] += 1
    if TCP in p and p[TCP].sport == 502: synack += 1
    if TCP in p and Raw in p and len(bytes(p[Raw].load)) >= 8:
        mb[(p[Ether].src, bytes(p[Raw].load)[7])] += 1
print("dhcp-ack:", acks)
print("who-has 10.10.10.x:", who10.most_common(8), "uniq:", len(who10))
print("our ARP replies:", ourreply)
print("SYN to 502 (dstIP, flags):", syntous.most_common(6), "total:", sum(syntous.values()))
print("frames sport=502:", synack)
print("modbus data (src,fc):", mb.most_common(8), "total:", sum(mb.values()))