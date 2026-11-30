# -*- coding: utf-8 -*-
"""诊断 032397(A1) 的 RENEW：grant 到的地址"是不是该身份的静态绑定地址"会不会影响续租 ACK？
   A) DORA 带 option50 = 绑定地址(.6) -> RENEW(ciaddr=granted)     => 期望 ACK 单播
   B) DORA 不带 option50（拿池里第一个空闲，可能是 .4）-> RENEW     => 与 A 对比
每组各跑 2 次，打印每次的 OFFER/ACK/NAK/无应答 与 目的地址。
"""
import sys
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from scapy.all import (ARP, AsyncSniffer, BOOTP, DHCP, Ether, IP,  # noqa: E402
                       UDP, srp1, sendp)

IFACE, NAME, MAC, GW = "以太网", "Device0000", "00:00:5e:00:00:01", "10.10.10.2"
BOUND = "10.10.10.6"                     # 该身份的静态绑定（capture114 里 Device0000 请求的就是它）


def pkt(kind, xid, ciaddr=None, want=None, dst=GW, dstmac=None):
    opts = [("client_id", bytes([0]) + NAME.encode()), ("message-type", kind),
            ("param_req_list", [1, 3, 6, 15, 28, 51, 58, 59]), ("vendor_class_id", b"NIICADevice")]
    if want:
        opts.append(("requested_addr", want))
    opts.append("end")
    return (Ether(src=MAC, dst=dstmac or "ff:ff:ff:ff:ff:ff") /
            IP(src=ciaddr or "0.0.0.0", dst=dst) / UDP(sport=68, dport=67) /
            BOOTP(op=1, htype=1, hlen=6, xid=xid, ciaddr=ciaddr or "0.0.0.0",
                  chaddr=bytes.fromhex(MAC.replace(":", "")) + b"\x00" * 10) /
            DHCP(options=opts))


seen = []
sn = AsyncSniffer(iface=IFACE, store=False, prn=seen.append,
                  lfilter=lambda p: p.haslayer(UDP) and p.haslayer(BOOTP) and
                                    p[UDP].sport == 67 and p[BOOTP].op == 2)
sn.start()
time.sleep(0.4)
gwmac = (lambda r: r[Ether].src if r else "ff:ff:ff:ff:ff:ff")(
    srp1(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=GW), iface=IFACE, timeout=2, verbose=False))
print("网关 MAC =", gwmac)


def grab(xid, secs=1.5):
    t0 = time.time()
    while time.time() - t0 < secs:
        for p in list(seen):
            if p[BOOTP].xid == xid:
                mt = [o[1] for o in p[DHCP].options
                      if isinstance(o, tuple) and o[0] == "message-type"]
                seen.remove(p)
                return (mt[0] if mt else None), p
        time.sleep(0.02)
    return None, None


for tag, want in (("A 带 option50=绑定地址 .6", BOUND), ("B 不带 option50", None)):
    print("\n=== %s ===" % tag)
    for t in range(2):
        x = 0xF0000000 + (0 if want else 0x100) + t
        sendp(pkt("discover", x, want=want), iface=IFACE, verbose=False)
        mt, p = grab(x)
        if p is None:
            print("  #%d DISCOVER -> 无应答（池满？）" % t)
            continue
        got = p[BOOTP].yiaddr
        print("  #%d DISCOVER -> %s yiaddr=%s" % (t, {2: "OFFER", 6: "NAK"}.get(mt, mt), got))
        if mt != 2:
            continue
        # 先 ACK 把租约坐实（INIT-REBOOT 形态）
        x2 = x + 0x50
        sendp(pkt("request", x2, want=got), iface=IFACE, verbose=False)
        mt2, p2 = grab(x2)
        print("      REQUEST(option50) -> %s yiaddr=%s"
              % ({5: "ACK", 6: "NAK"}.get(mt2, mt2), p2[BOOTP].yiaddr if p2 else "-"))
        # 再 RENEW：单播、ciaddr=granted、广播位 0
        x3 = x + 0xA0
        sendp(pkt("request", x3, ciaddr=got, dst=GW, dstmac=gwmac), iface=IFACE, verbose=False)
        mt3, p3 = grab(x3, 2.0)
        if p3 is None:
            print("      RENEW(ciaddr=%s) -> **无应答**" % got)
        else:
            print("      RENEW(ciaddr=%s) -> %s  dst_ip=%s dst_mac=%s"
                  % (got, {5: "ACK", 6: "NAK"}.get(mt3, mt3), p3[IP].dst, p3[Ether].dst))
        time.sleep(0.3)

sn.stop()
