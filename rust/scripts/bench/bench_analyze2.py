# -*- coding: utf-8 -*-
# v2 分析：按 TCP 流（src ip:port <-> dev:502）配对 tid；设备侧 = dst MAC
import sys
from collections import defaultdict, Counter
from scapy.all import rdpcap, Ether, BOOTP, DHCP, TCP, Raw

pcap, tag = sys.argv[1], sys.argv[2]
pkts = rdpcap(pcap)
mac2ip = {}
for p in pkts:
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0":
        mac2ip["".join("%02x" % b for b in p[BOOTP].chaddr[:6])] = str(p[BOOTP].yiaddr)

dev_req = Counter(); dev_resp = Counter()
pending = defaultdict(int)   # (devmac, tid, unit, fc) -> outstanding
matched = 0; total_req = 0; mbap_bad = 0; dup_resp = 0
resp_per = Counter()
for p in pkts:
    if TCP not in p or Raw not in p: continue
    raw = bytes(p[Raw].load)
    if len(raw) < 8: continue
    tid = int.from_bytes(raw[0:2], "big"); pid = int.from_bytes(raw[2:4], "big")
    unit = raw[6]; fc = raw[7]
    if pid != 0: mbap_bad += 1
    dmac = str(p[Ether].dst); smac = str(p[Ether].src)
    if p[TCP].sport == 502:
        key = (tid, unit, fc & 0x7f)
        if fc >= 0x80:
            if pending.get(key, 0) > 0:
                pending[key] -= 1; matched += 1; dev_resp[dmac] += 1
            else: dup_resp += 1
        else:
            if pending.get(key, 0) > 0:
                pending[key] -= 1; matched += 1; dev_resp[dmac] += 1
            else: dup_resp += 1
    elif p[TCP].dport == 502:
        key = (tid, unit, fc)
        pending[key] += 1; total_req += 1; dev_req[smac] += 1

rate = matched / total_req * 100 if total_req else 0.0
covered = sum(1 for m in dev_req if dev_resp.get(m, 0) > 0)
print("=== [" + tag + "] ===")
print("总帧数:", len(pkts))
print("租约台数:", len(mac2ip))
print("Modbus 请求:", total_req, " 应答:", matched + dup_resp, " tid+fc 配对率: %.2f%%" % rate, " 重复/孤儿应答:", dup_resp)
print("MBAP 协议号非 0:", mbap_bad)
print("有请求有应答台数:", covered, "/", len(dev_req))
zero = [m for m in dev_req if dev_resp.get(m, 0) == 0]
print("零应答台:", len(zero), zero[:6])
lines = []
for m in sorted(dev_req):
    ip = mac2ip.get(m, "?")
    q, r = dev_req[m], dev_resp.get(m, 0)
    lines.append("%s ip=%s req=%d resp=%d rate=%.1f%%" % (m, ip, q, r, (r / q * 100 if q else 0)))
with open(pcap + "." + tag + "_perdev.txt", "w", encoding="utf-8") as f:
    f.write(chr(10).join(lines))
print("逐台明细 ->", pcap + "." + tag + "_perdev.txt")