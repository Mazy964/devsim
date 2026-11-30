# -*- coding: utf-8 -*-
# Rust engine 抓包分析（UTF-8 口径）。
# 用法: python bench_analyze.py <pcap> <标签>
import sys
from collections import defaultdict
from scapy.all import rdpcap, Ether, BOOTP, DHCP, TCP, Raw

pcap, tag = sys.argv[1], sys.argv[2]
pkts = rdpcap(pcap)

mac2ip = {}
dhcp = defaultdict(int)
offers_acks = []
for p in pkts:
    if BOOTP in p:
        ch = p[BOOTP].chaddr[:6]
        mt = [o[1] for o in (p[DHCP].options if DHCP in p else []) if isinstance(o, tuple) and o[0] == "message-type"]
        dhcp[(mt[0] if mt else "?")] += 1
        if p[BOOTP].yiaddr != "0.0.0.0":
            mac2ip["".join("%02x" % b for b in ch)] = str(p[BOOTP].yiaddr)
        if mt and mt[0] in (2, 5):
            offers_acks.append((p[Ether].src, mt[0], str(p[BOOTP].yiaddr), hex(p[BOOTP].xid)))

req, resp = defaultdict(int), defaultdict(int)
dev_req, dev_resp = defaultdict(int), defaultdict(int)
mbap_bad = 0
samples = []
for p in pkts:
    if TCP not in p or Raw not in p:
        continue
    raw = bytes(p[Raw].load)
    if len(raw) < 8:
        continue
    tid = int.from_bytes(raw[0:2], "big")
    pid = int.from_bytes(raw[2:4], "big")
    unit = raw[6]
    fc = raw[7]
    if pid != 0:
        mbap_bad += 1
    dmac = str(p[Ether].dst)
    smac = str(p[Ether].src)
    if p[TCP].sport == 502 and fc < 0x80:
        resp[(tid, unit, fc)] += 1
        dev_resp[dmac] += 1
        if len(samples) < 5:
            samples.append(raw[:min(len(raw), 16)].hex())
    elif p[TCP].dport == 502:
        req[(tid, unit, fc)] += 1
        dev_req[smac] += 1

matched = sum(min(v, resp.get(k, 0)) for k, v in req.items())
total_req = sum(req.values())
rate = matched / total_req * 100 if total_req else 0.0
covered = sum(1 for m in dev_req if dev_resp.get(m, 0) > 0)
zero_req = [m for m in set(list(dev_req.keys()) + list(mac2ip.keys())) if dev_req.get(m, 0) == 0]

ip_list = sorted(set(mac2ip.values()))
print("=== [" + tag + "] 抓包分析 ===")
print("总帧数:", len(pkts))
print("DHCP:", dict(dhcp))
print("DHCP 服务器(src MAC 去重):", sorted(set(o[0] for o in offers_acks)))
print("租约 IP:", ip_list[:6], "..." if len(ip_list) > 6 else "", "共", len(ip_list), "台")
print("Modbus 请求:", total_req, "应答:", sum(resp.values()), "tid+fc 匹配率: %.2f%%" % rate)
print("MBAP 协议号非 0 帧:", mbap_bad)
print("有请求有应答台数:", covered, "/", len(dev_req), "(零请求", len(zero_req), "台)")
if zero_req:
    print("零请求 MAC:", zero_req[:10])
print("MBAP 样本(前16B):", samples)
lines = []
for m in sorted(set(list(dev_req.keys()) + list(dev_resp.keys()))):
    q, rr = dev_req.get(m, 0), dev_resp.get(m, 0)
    rate_m = rr / q * 100 if q else 0
    lines.append("%s ip=%s req=%d resp=%d rate=%.1f%%" % (m, mac2ip.get(m, "?"), q, rr, rate_m))
with open(pcap + "." + tag + "_perdev.txt", "w", encoding="utf-8") as f:
    f.write(chr(10).join(lines))
print("逐台明细 ->", pcap + "." + tag + "_perdev.txt", "(", len(lines), "台 )")