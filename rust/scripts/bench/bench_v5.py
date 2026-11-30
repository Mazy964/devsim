# -*- coding: utf-8 -*-
import sys
from collections import Counter
from scapy.all import rdpcap, Ether, BOOTP, DHCP, ARP, TCP, IP, Raw

pkts = rdpcap(r"C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\bench\net\rust1d\capture_rust100_v6.pcap")
leases = {}
who_lease = Counter(); our_rep = Counter(); syn_lease = []; syn_all = Counter()
sport502 = 0; modbus = 0; acks = Counter()
for p in pkts:
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0":
        leases[p[BOOTP].chaddr[:6].hex()] = str(p[BOOTP].yiaddr)
        acks[(p[Ether].src, str(p[BOOTP].yiaddr)[:8])] += 1
    if ARP in p and p[ARP].op == 1:
        t = str(p[ARP].pdst)
        if t in leases.values(): who_lease[t] += 1
    if ARP in p and p[ARP].op == 2 and p[Ether].src.startswith("02:00:9a"):
        our_rep[str(p[ARP].psrc)] += 1
    if TCP in p and p[TCP].flags == 2:
        d = str(p[IP].dst)
        syn_all[d[:8]] += 1
        if d in leases.values(): syn_lease.append((d, p[Ether].dst, p[TCP].dport))
    if TCP in p and p[TCP].sport == 502:
        sport502 += 1
    if TCP in p and Raw in p and len(bytes(p[Raw].load)) >= 8:
        modbus += 1
print("ACK (src, pool):", acks.most_common())
print("租约数:", len(leases))
print("网关 who-has 我们租约 IP:", who_lease.most_common(8), "uniq:", len(who_lease))
print("我们 ARP 应答的 IP:", our_rep.most_common(8), "uniq:", len(our_rep), "total:", sum(our_rep.values()))
print("SYN 到我们租约 IP:", syn_lease[:8], "total:", len(syn_lease))
print("SYN dst /8 前缀:", syn_all.most_common())
print("sport=502 帧数:", sport502, " Modbus 帧:", modbus)