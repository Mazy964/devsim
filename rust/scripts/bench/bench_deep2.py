# -*- coding: utf-8 -*-
import sys
from collections import Counter
from scapy.all import rdpcap, Ether, IP, ARP, TCP, BOOTP, DHCP, Raw

pkts = rdpcap(sys.argv[1])
et = Counter(); syn = []; arpreply = Counter(); arpreq = Counter(); acks = []
modbus = Counter()
for p in pkts:
    et[p[Ether].type] += 1
    if ARP in p:
        (arpreply if p[ARP].op == 2 else arpreq).update([(p[Ether].src if p[ARP].op == 2 else p[ARP].psrc, p[ARP].pdst)])
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0":
        acks.append((p[Ether].src, p[BOOTP].yiaddr))
    if TCP in p and Raw in p and len(bytes(p[Raw].load)) >= 8:
        raw = bytes(p[Raw].load)
        modbus[(p[TCP].sport, p[TCP].dport)] += 1
    if TCP in p and p[TCP].flags == 2:
        syn.append((str(p[IP].dst), p[Ether].dst, p[TCP].dport))
print("ethertype:", dict(et))
print("dhcp ACK/OFFER yiaddr:", acks[:10], "total", len(acks))
print("syn (dstIP, dstMAC, dport):", syn[:10], "total", len(syn))
print("arp replies by mac:", arpreply.most_common(6))
print("arp requests:", arpreq.most_common(6))
print("modbus-bearing tcp (sport,dport):", modbus.most_common(6))