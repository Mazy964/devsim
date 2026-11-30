# -*- coding: utf-8 -*-
from scapy.all import rdpcap, Ether, BOOTP, Counter
pkts = rdpcap(r"C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\bench\net\rust1d\capture_rust100_v4.pcap")
c = Counter(); yi = Counter()
for p in pkts:
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0":
        c[p[Ether].src] += 1
        yi[str(p[BOOTP].yiaddr)[:8]] += 1
print("ACK 来源 MAC:", c.most_common())
print("yiaddr 前缀:", yi.most_common())
# 我们设备发出的 REQUEST 的 server-id / requested addr（REQUEST 里 req 就是 yiaddr？）
req_sid = Counter(); req_ra = Counter()
for p in pkts:
    if BOOTP in p and p[BOOTP].op == 1 and DHCP in p:
        mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == "message-type"]
        if mt and mt[0] == 3:
            for o in p[DHCP].options:
                if isinstance(o, tuple) and o[0] == "server_id": req_sid[str(o[1])] += 1
                if isinstance(o, tuple) and o[0] == "requested_addr": req_ra[str(o[1])][:1]
            req_ra[str(p[BOOTP].ciaddr)] += 0
print("REQUEST server_id 分布:", req_sid.most_common())
