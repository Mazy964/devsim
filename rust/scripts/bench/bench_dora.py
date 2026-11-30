# -*- coding: utf-8 -*-
# DORA 全流程时序分析：谁 OFFER/ACK、设备 REQUEST 选择的 server、后续 ARP/SYN
import sys
from collections import Counter, defaultdict
from scapy.all import rdpcap, Ether, BOOTP, DHCP, ARP, TCP, IP

pkts = rdpcap(sys.argv[1])
events = []
mac_ip = {}
for i, p in enumerate(pkts):
    if BOOTP in p and DHCP in p:
        mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == "message-type"]
        mt = mt[0] if mt else None
        ch = p[BOOTP].chaddr[:6].hex()
        sid = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == "server-identifier"]
        events.append((i, p[Ether].src, mt, ch, str(p[BOOTP].yiaddr), str(sid[0]) if sid else "-"))
        if p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0":
            mac_ip[ch] = str(p[BOOTP].yiaddr)
print("DHCP 事件流（前 25 条）: idx src mt chaddr yiaddr server-id")
for e in events[:25]:
    print("  ", e)
print("server-id 分布:", Counter(e[5] for e in events).most_common())
print("按 ACK 后的设备 IP 段分布:", Counter(ip.rsplit(".", 1)[0] for ip in mac_ip.values()).most_common())
# ACK 之后：网关 ARP who-has 10.10.10.x 的目标是否命中我们的 mac_ip
targets = Counter()
answered = 0
for p in pkts:
    if ARP in p and p[ARP].op == 1:
        tgt = p[ARP].pdst
        targets[tgt] += 1
print("ARP who-has 目标 top:", targets.most_common(10))
hit = [t for t in targets if t in set(mac_ip.values())]
print("who-has 目标中属于我们租约的:", hit[:10], "共", len(hit))
# SYN
syn = [(str(p[IP].dst), str(p[IP].src)) for p in pkts if TCP in p and p[TCP].flags == 2]
print("SYN:", syn[:10], "total", len(syn))
ours_syn = [s for s in syn if s[0] in set(mac_ip.values())]
print("SYN to our leased IPs:", ours_syn[:10], "total", len(ours_syn))
sa = [p for p in pkts if TCP in p and p[TCP].sport == 502]
print("frames from port 502:", len(sa))
mb = [p for p in pkts if TCP in p and Raw in p and len(bytes(p[Raw].load)) >= 8]
print("Modbus 数据帧:", len(mb))