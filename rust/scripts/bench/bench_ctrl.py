# -*- coding: utf-8 -*-
# 对照组：Python sim 在网时 60s 流量画像
from scapy.all import sniff, Ether, ARP, TCP, IP, BOOTP, Raw
from collections import Counter
pkts = sniff(iface=r"\Device\NPF_{CFF44952-FCB5-4262-A68D-2579E043A7BE}", timeout=60)
who = Counter(); syn = Counter(); mb = Counter(); acks = 0; arp_rep = Counter()
for p in pkts:
    if ARP in p and p[ARP].op == 1 and str(p[ARP].pdst).startswith("10.10.10."):
        who[str(p[ARP].pdst)] += 1
    if ARP in p and p[ARP].op == 2:
        arp_rep[p[Ether].src[:8]] += 1
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0": acks += 1
    if TCP in p and p[TCP].dport == 502 and p[TCP].flags == 2:
        syn[(str(p[IP].dst), p[Ether].dst)] += 1
    if TCP in p and Raw in p and len(bytes(p[Raw].load)) >= 8:
        mb[(p[Ether].src[:8], bytes(p[Raw].load)[7])] += 1
print("dhcp ack:", acks)
print("who-has 10.10.10.x uniq:", len(who), "top:", who.most_common(5))
print("arp replies by mac-prefix:", arp_rep.most_common(5))
print("SYN to 502:", syn.most_common(6), "total:", sum(syn.values()))
print("modbus data frames:", sum(mb.values()), "by src/fc:", mb.most_common(8))
