# -*- coding: utf-8 -*-
# 按源 IP 拆分 sport=502 帧：10.10.12.x = Rust 租约, 10.10.10.x = Python 租约
from scapy.all import rdpcap, TCP, IP, Raw
from collections import Counter
pkts = rdpcap(r"C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\bench\net\rust1d\capture_rust100_v6.pcap")
r502 = Counter(); data502 = Counter(); syn12 = Counter()
for p in pkts:
    if TCP in p and p[TCP].sport == 502:
        src = str(p[IP].src)
        pre = ".".join(src.split(".")[:3])
        r502[pre] += 1
        if Raw in p and len(bytes(p[Raw].load)) >= 8: data502[pre] += 1
    if TCP in p and p[TCP].dport == 502 and p[TCP].flags == 2:
        dst = str(p[IP].dst)
        syn12[".".join(dst.split(".")[:3])] += 1
print("sport=502 帧按源网段:", r502.most_common())
print("其中含 Modbus 数据:", data502.most_common())
print("SYN(网关->502) 按目的网段:", syn12.most_common())
