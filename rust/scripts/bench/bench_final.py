# -*- coding: utf-8 -*-
# 最终判据统计：100 档
import sys
from collections import defaultdict, Counter
from scapy.all import rdpcap, Ether, BOOTP, TCP, Raw

pkts = rdpcap(r"C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\bench\net\rust1d\capture_rust100_v6.pcap")
leases = {}
for p in pkts:
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0":
        leases["".join("%02x" % b for b in p[BOOTP].chaddr[:6])] = str(p[BOOTP].yiaddr)

dev_resp = Counter()   # 设备 MAC -> 应答帧数
link_req = Counter()   # 网关链路 MAC -> 请求帧数
resp_per_link = Counter()
pending = defaultdict(int)
matched = 0; total_req = 0
dev_tids = defaultdict(set)
for p in pkts:
    if TCP not in p or Raw not in p: continue
    raw = bytes(p[Raw].load)
    if len(raw) < 8: continue
    tid = int.from_bytes(raw[0:2], "big"); unit = raw[6]; fc = raw[7]
    key = (tid, unit, fc & 0x7f)
    if p[TCP].sport == 502:
        smac = str(p[Ether].src)
        dev_resp[smac] += 1
        if pending.get(key, 0) > 0:
            pending[key] -= 1; matched += 1
    elif p[TCP].dport == 502:
        pending[key] += 1; total_req += 1
        link_req[str(p[Ether].src)] += 1

polled_devices = [m for m in leases if dev_resp.get(m, 0) > 0]
zero = [m for m in leases if dev_resp.get(m, 0) == 0]
resp_total = sum(dev_resp.values())
print("=== 100 档最终判据 ===")
print("租约台数:", len(leases))
print("网关侧请求帧(链路):", total_req, " 链路数:", len(link_req))
print("设备应答帧:", resp_total)
print("tid+fc FIFO 配对率: %.2f%%" % (matched / total_req * 100 if total_req else 0),
      "  (注：两网关并发轮询 tid 空间重叠，配对率低估；应答/请求帧比 = %.2f)" % (resp_total / total_req if total_req else 0))
print("被轮询且有应答的台数:", len(polled_devices), "/", len(leases))
print("无应答台:", zero[:10], "count", len(zero))
devs = sorted(dev_resp.items(), key=lambda x: -x[1])
print("逐台 top5:", devs[:5])
print("逐台 bottom5:", devs[-5:])
