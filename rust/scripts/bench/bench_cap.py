# -*- coding: utf-8 -*-
# 流式抓包：边抓边写盘（1024 档 30 分钟也不爆内存）。
# 用法: python bench_cap.py <iface_guid> <秒> <输出.pcap>
import sys
from scapy.all import sniff, PcapWriter, conf
conf.use_pcap = True

iface = sys.argv[1]
seconds = float(sys.argv[2])
out = sys.argv[3]

w = PcapWriter(out, append=False, sync=True)
cnt = 0
def prn(p):
    global cnt
    w.write(p)
    cnt += 1

try:
    sniff(iface=iface, timeout=seconds, prn=prn, store=False)
finally:
    w.close()
    print(f"captured {cnt} packets -> {out}")
