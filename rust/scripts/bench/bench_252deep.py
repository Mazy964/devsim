# -*- coding: utf-8 -*-
import sys
from collections import Counter, defaultdict
from scapy.all import rdpcap, Ether, BOOTP, DHCP, ARP, TCP, IP, Raw

pkts = rdpcap(r"C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\bench\net\rust1d\capture_rust252.pcap")
leases = defaultdict(set)
ack_by = Counter()
who = Counter()
replies = Counter()
syn = Counter()
synack = 0
pending = defaultdict(int); matched = 0; req_total = 0; resp_total = 0
mbap_bad = 0
for p in pkts:
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0":
        ch = "".join("%02x" % b for b in p[BOOTP].chaddr[:6])
        leases[ch].add(str(p[BOOTP].yiaddr))
        ack_by[(p[Ether].src, str(p[BOOTP].yiaddr)[:8])] += 1
    if ARP in p and p[ARP].op == 1:
        who[(p[Ether].src, str(p[ARP].pdst))] += 1
    if ARP in p and p[ARP].op == 2 and p[Ether].src.startswith("02:00:9a"):
        replies[(p[Ether].src, str(p[ARP].psrc))] += 1
    if TCP in p and p[TCP].flags == 2 and p[TCP].dport == 502:
        syn[(str(p[IP].dst), p[Ether].dst)] += 1
    if TCP in p and p[TCP].sport == 502:
        synack += 1
    if TCP not in p or Raw not in p: continue
    raw = bytes(p[Raw].load)
    if len(raw) < 8: continue
    tid = int.from_bytes(raw[0:2], "big"); pid = int.from_bytes(raw[2:4], "big")
    unit = raw[6]; fc = raw[7]
    key = (tid, unit, fc & 0x7f)
    if pid != 0: mbap_bad += 1
    if p[TCP].sport == 502:
        resp_total += 1
        if pending.get(key, 0) > 0: pending[key] -= 1; matched += 1
    elif p[TCP].dport == 502:
        req_total += 1; pending[key] += 1

print("ACK 来源/池:", ack_by.most_common())
print("多租约设备（>1 IP）:", sum(1 for s in leases.values() if len(s) > 1), "/ 设备数", len(leases))
print("租约池分布:", Counter(ip[:8] for s in leases.values() for ip in s).most_common())
print("网关 who-has uniq:", len(who), "total", sum(who.values()), "top:", who.most_common(5))
print("我们 ARP 应答 uniq:", len(replies), "total", sum(replies.values()))
rep_targets = set(t for (_, t) in replies.keys())
unans = [(k, v) for k, v in who.items() if k[1] not in rep_targets]
print("未应答 who-has:", unans[:8], "total", sum(v for _, v in unans))
print("SYN uniq dst:", len(syn), "total", sum(syn.values()), "top:", syn.most_common(5))
print("sport=502 帧:", synack, " Modbus req:", req_total, " resp:", resp_total, " FIFO matched:", matched, " %.2f%%" % (matched/req_total*100 if req_total else 0), " MBAP bad:", mbap_bad)
