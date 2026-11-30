# -*- coding: utf-8 -*-
from scapy.all import sniff, sendp, Ether, ARP, TCP, IP, conf
conf.verb = 0
iface = r"\Device\NPF_{CFF44952-FCB5-4262-A68D-2579E043A7BE}"
for cand in ["10.10.10.5", "10.10.10.6", "10.10.10.7"]:
    rep = sniff(iface=iface, timeout=4, filter="arp")
    sendp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(op=1, pdst=cand), iface=iface, count=2, inter=1)
    rep2 = sniff(iface=iface, timeout=4, filter="arp")
    hit = [p for p in rep2 if ARP in p and p[ARP].op == 2 and p[ARP].psrc == cand]
    if not hit:
        print(cand, "NO REPLY"); continue
    mac = hit[0][Ether].src
    print(cand, "ARP ->", mac)
    resp = sniff(iface=iface, timeout=6, filter="tcp port 502")
    sendp(Ether(src="02:0c:8c:01:12:ac", dst=mac)/IP(src="10.10.10.2", dst=cand)/TCP(sport=40002, dport=502, flags="S", seq=1000), iface=iface, count=3, inter=1)
    resp = sniff(iface=iface, timeout=6, filter="tcp port 502")
    out = [p for p in resp if TCP in p and p[TCP].sport == 502]
    print("  SYN ->", len(out), "responses:", [(p[Ether].src, str(p[IP].src), str(p[IP].dst), p[TCP].flags) for p in out[:3]])
    break
