# -*- coding: utf-8 -*-
"""突发灌池之后，网关是否还正常？
   1) ARP/ping（lwIP 是否活着）——**在启动嗅探之前**做
   2) 发 3 个全新合成身份的 DISCOVER（带 option50 指向池外/池内未知地址），看是否还有应答
   3) 打印结果，用于判断"1100 包突发之后 DHCP 服务是否停摆"
"""
import sys
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from scapy.all import (ARP, AsyncSniffer, BOOTP, DHCP, Ether, IP,  # noqa: E402
                       UDP, srp1, sendp)

IFACE, GW = "以太网", "10.10.10.2"

# 1) 先 ARP（必须在起嗅探之前，否则 Npcap 抓包冲突 -> 拿不到应答）
r = srp1(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=GW), iface=IFACE, timeout=3, verbose=False)
print("ARP %s -> %s" % (GW, r[Ether].src if r is not None else "**无应答**"))
print("ping:", __import__("subprocess").run(["ping", "-n", "1", "-w", "2000", GW],
                                            capture_output=True).returncode == 0)

# 2) 再起嗅探，发 3 个新身份 DISCOVER
seen = []
sn = AsyncSniffer(iface=IFACE, store=False, prn=seen.append,
                  lfilter=lambda p: p.haslayer(UDP) and p.haslayer(BOOTP) and
                                    p[UDP].sport == 67 and p[BOOTP].op == 2)
sn.start()
time.sleep(0.4)
for k in range(3):
    xid = 0xF5000000 + k
    mac = "00:00:5e:00:99:%02x" % (0x80 + k)
    opts = [("client_id", bytes([0]) + ("CHK%04d" % k).encode()), ("message-type", "discover"),
            ("param_req_list", [1, 3, 6, 15, 28, 51, 58, 59]), ("vendor_class_id", b"NIICADevice"), "end"]
    sendp(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255") /
          UDP(sport=68, dport=67) /
          BOOTP(op=1, htype=1, hlen=6, xid=xid, chaddr=bytes.fromhex(mac.replace(":", "")) + b"\x00" * 10) /
          DHCP(options=opts), iface=IFACE, verbose=False)
    time.sleep(1.0)
hits = [(p[BOOTP].xid, [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == "message-type"],
         p[BOOTP].yiaddr) for p in seen if 0xF5000000 <= p[BOOTP].xid <= 0xF5000002]
print("3 个新身份 DISCOVER 收到应答：%s" % (hits if hits else "**一个都没有**"))
sn.stop()
