# -*- coding: utf-8 -*-
# 活体探针：先看当前 ACK 租约，再对一台已 Bound 设备发 ARP+SYN，看 SYN-ACK
from scapy.all import sniff, sendp, Ether, ARP, BOOTP, DHCP, TCP, IP, conf
conf.verb = 0
iface = r"\Device\NPF_{CFF44952-FCB5-4262-A68D-2579E043A7BE}"
pkts = sniff(iface=iface, timeout=12)
leases = {}
for p in pkts:
    if BOOTP in p and p[BOOTP].op == 2 and p[BOOTP].yiaddr != "0.0.0.0":
        leases[p[BOOTP].chaddr[:6].hex()] = (str(p[BOOTP].yiaddr), p[Ether].src)
print("live leases seen:", dict(list(leases.items())[:5]), "total", len(leases))
if not leases:
    print("no ACK in window — 设备已 Bound，ACK 只在新租约时出现")
    # 直接取一个 10.10.10.x 候选，用 ARP 试探
    cand = "10.10.10.5"
else:
    cand = list(leases.values())[0][0]
for cand in ([list(leases.values())[0][0]] if leases else ["10.10.10.5", "10.10.10.6", "10.10.10.7"]):
    r1 = sniff(iface=iface, timeout=4, filter="arp")
    sendp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(op=1, pdst=cand), iface=iface, count=2, inter=1)
    r2 = sniff(iface=iface, timeout=4, filter="arp")
    reply = [p for p in r2 if ARP in p and p[ARP].op == 2 and p[ARP].psrc == cand]
    if not reply:
        print(cand, "NO ARP REPLY")
        continue
    mac = reply[0][Ether].src
    print(cand, "ARP ->", mac)
    sniff(iface=iface, timeout=2)
    sendp(Ether(src="02:0c:8c:01:12:ac", dst=mac)/IP(src="10.10.10.2", dst=cand)/TCP(sport=40001, dport=502, flags="S", seq=1000), iface=iface, count=3, inter=1)
    resp = sniff(iface=iface, timeout=6, filter="tcp port 502")
    out = [p for p in resp if TCP in p and p[TCP].sport == 502]
    print(cand, "SYN sent; SYN-ACK/data:", len(out), [(p[Ether].src, str(p[IP].src), str(p[IP].dst), p[TCP].flags) for p in out[:3]])
    break
