# -*- coding: utf-8 -*-
"""只观测：1100 包突发之后，网关是"复位重启回来了"还是"挂死"。
   做法：AsyncSniffer 收 ARP（含 gratuitous ARP = 重启标志），每 3s 用 sendp 发一次 ARP 请求，
   完全不碰 DHCP。共观测 75s。
"""
import sys
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from scapy.all import ARP, AsyncSniffer, Ether, sendp   # noqa: E402

IFACE, GW, GWMAC = "以太网", "10.10.10.2", "02:0c:59:00:00:53"
events = []
sn = AsyncSniffer(iface=IFACE, store=False,
                  prn=lambda p: events.append((time.time(), p)),
                  lfilter=lambda p: p.haslayer(ARP))
sn.start()
time.sleep(0.4)
t0 = time.time()
print("开始 75s 观测（只看 ARP）...")
for i in range(25):
    sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=GW), iface=IFACE, verbose=False)
    time.sleep(3)
sn.stop()

alive = []
for t, p in events:
    a = p[ARP]
    if a.psrc == GW or a.pdst == GW:
        tag = "GRATUITOUS(重启)" if a.psrc == a.pdst else ("reply" if a.op == 2 else "request")
        alive.append((round(t - t0, 1), tag, p[Ether].src))
if not alive:
    print("75s 内**没有任何**网关 ARP ⇒ 挂死/断电（不是短暂重启）")
else:
    print("观测到 %d 个 ARP 事件：" % len(alive))
    for e in alive[:20]:
        print("   +%5.1fs %-16s src=%s" % e)
