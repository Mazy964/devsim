# -*- coding: utf-8 -*-
import sys
from collections import Counter
from scapy.all import rdpcap, Ether, BOOTP, DHCP, ARP, TCP, IP, Raw

pkts = rdpcap(sys.argv[1])
acks = Counter(); our_mac_ip = {}
syn = Counter(); syn_tcp = 0; arpreq = Counter(); arpre = 0
modbus = Counter(); our_replies_arp = Counter()
for p in pkts:
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0":
        ch = p[BOOTP].chaddr[:6].hex()
        acks[str(p[BOOTP].yiaddr)] += 1
        our_mac_ip[ch] = str(p[BOOTP].yiaddr)
    if ARP in p and p[ARP].op == 1:
        arpreq[str(p[ARP].pdst)] += 1
    if ARP in p and p[ARP].op == 2:
        arpre += 1
        if p[Ether].src.startswith("02:00:9a"):
            our_replies_arp[str(p[ARP].psrc)] += 1
    if TCP in p and p[TCP].flags == 2:
        syn[(str(p[IP].dst), p[Ether].dst)] += 1
        syn_tcp += 1
    if TCP in p and Raw in p and len(bytes(p[Raw].load)) >= 8:
        modbus[(p[Ether].src, bytes(p[Raw].load)[7])] += 1
print("DHCP ACK yiaddr 分布:", sorted(acks)[:8], "... total", sum(acks.values()))
print("我们的 ARP 应答(按租约 IP):", our_replies_arp.most_common(6), "total", sum(our_replies_arp.values()))
print("ARP 请求 top:", arpreq.most_common(6))
print("SYN dst IP/MAC:", syn.most_common(6), "total", syn_tcp)
print("Modbus 数据:", modbus.most_common(6), "total", sum(modbus.values()))
