# -*- coding: utf-8 -*-
from scapy.all import sendp, sniff, Ether, ARP, IP, TCP, BOOTP, conf
conf.verb = 0
iface = r"\Device\NPF_{CFF44952-FCB5-4262-A68D-2579E043A7BE}"
target_ip = "10.10.12.40"

# 1) ARP who-has
rep = sniff(iface=iface, timeout=5, filter="arp")
sendp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(op=1, pdst=target_ip), iface=iface, count=2, inter=1)
rep = sniff(iface=iface, timeout=5, filter="arp")
reply = [p for p in rep if ARP in p and p[ARP].op == 2 and p[ARP].psrc == target_ip]
if not reply:
    print("NO ARP REPLY for", target_ip)
    sys_exit = None
else:
    dev_mac = reply[0][Ether].src
    print("ARP reply:", dev_mac, "for", target_ip)
    # 2) SYN
    syns = sniff(iface=iface, timeout=6, filter="tcp port 502")
    sendp(Ether(src="02:0c:8c:01:12:ac", dst=dev_mac)/IP(src="10.10.10.2", dst=target_ip)/TCP(sport=40000, dport=502, flags="S", seq=100), iface=iface, count=3, inter=1)
    syns2 = sniff(iface=iface, timeout=6, filter="tcp port 502")
    out = [p for p in syns2 if TCP in p and p[TCP].sport == 502]
    print("SYN sent to", dev_mac, target_ip)
    print("SYN-ACK seen:", len(out))
    for p in out[:3]:
        print("  ", p[Ether].src, p[IP].src, "->", p[IP].dst, p[TCP].flags)
