# -*- coding: utf-8 -*-
# 100 档正式判据（Rust 10.10.12.x 租约子集）
from scapy.all import rdpcap, Ether, IP, TCP, BOOTP, Raw
from collections import defaultdict, Counter

pkts = rdpcap(r"C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\bench\net\rust1d\capture_rust100_v6.pcap")
req = 0; resp = 0
per_ip_resp = Counter(); per_ip_req = Counter()
pending = defaultdict(int); matched = 0
mbap_bad = 0; syn = 0
devs = set()
for p in pkts:
    if TCP not in p: continue
    src = str(p[IP].src); dst = str(p[IP].dst)
    rust_resp = src.startswith("10.10.12.")
    rust_req = dst.startswith("10.10.12.") and p[TCP].dport == 502
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr.startswith("10.10.12."):
        devs.add(str(p[BOOTP].chaddr[:6]))
    if p[TCP].dport == 502 and p[TCP].flags == 2 and dst.startswith("10.10.12."):
        syn += 1
    if Raw not in p: continue
    raw = bytes(p[Raw].load)
    if len(raw) < 8: continue
    tid = int.from_bytes(raw[0:2], "big"); pid = int.from_bytes(raw[2:4], "big")
    unit = raw[6]; fc = raw[7]
    key = (tid, unit, fc & 0x7f)
    if pid != 0: mbap_bad += 1
    if rust_resp and p[TCP].sport == 502:
        resp += 1; per_ip_resp[src] += 1
        if pending.get(key, 0) > 0: pending[key] -= 1; matched += 1
    elif rust_req and Raw in p:
        req += 1; per_ip_req[dst] += 1
        pending[key] += 1
print("网关 SYN(Rust 池):", syn)
print("Modbus 请求(网关→Rust):", req, " 应答(Rust→网关):", resp)
print("tid+fc 配对率: %.2f%%" % (matched / req * 100 if req else 0))
print("MBAP 协议号非 0:", mbap_bad)
print("被轮询且应答的设备 MAC 数:", len(devs))
top = per_ip_resp.most_common(5); bot = per_ip_resp.most_common()[-3:]
print("逐 IP 应答 top5:", top, " bottom3:", bot)
