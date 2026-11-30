# -*- coding: utf-8 -*-
import sys
from collections import Counter
from scapy.all import rdpcap, Ether, IP, ARP, TCP, UDP, BOOTP

pcap = sys.argv[1]
pkts = rdpcap(pcap)
et = Counter()
ips = Counter()
tcpflags = Counter()
ports = Counter()
arp_pairs = Counter()
udp67 = 0
for p in pkts:
    et[p[Ether].type] += 1
    if IP in p:
        ips[p[IP].src] += 1
        if TCP in p:
            ports[(p[TCP].sport, p[TCP].dport)] += 1
            tcpflags[p[TCP].flags] += 1
    if ARP in p:
        arp_pairs[(p[Ether].src, p[ARP].pdst)] += 1
    if UDP in p and (p[UDP].sport in (67, 68) or p[UDP].dport in (67, 68)):
        udp67 += 1
print("ethertype:", dict(et))
print("top IP src:", ips.most_common(8))
print("tcp sport,dport:", ports.most_common(8))
print("tcp flags:", dict(tcpflags))
print("udp67/68 frames:", udp67)
print("arp who-has (src -> target):", arp_pairs.most_common(8))
