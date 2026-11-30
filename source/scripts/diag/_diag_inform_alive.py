# -*- coding: utf-8 -*-
"""判别 DHCP 服务是否活着：发一个 DHCPINFORM（网关据此回 ACK，且**不分配地址**）。
  - 有 ACK  => 服务在跑、收包路径正常 => 之前 DISCOVER 无 OFFER 是"没有可用池地址/池未配置"
  - 无 ACK  => 服务没跑（组态未下发/被冷启动清掉）或包被更前面的校验丢了
"""
import sys
import threading
import time

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
from scapy.all import BOOTP, DHCP, Ether, IP, UDP, sendp, sniff   # noqa: E402

IFACE = '以太网'
MAC = '00:00:5E:00:99:02'
GW = '10.10.10.2'
FAKE_IP = '10.10.10.250'

pkts = []
stop = threading.Event()
threading.Thread(target=lambda: sniff(iface=IFACE, prn=pkts.append, store=False, timeout=0.3,
                                      lfilter=lambda p: p.haslayer(DHCP) and p[UDP].sport == 67,
                                      stop_filter=lambda _p: stop.is_set()), daemon=True).start()
time.sleep(0.3)

macb = bytes.fromhex(MAC.replace(':', ''))
opts = [('client_id', bytes([0]) + b'A2PROBE02'), ('message-type', 'inform'),
        ('param_req_list', [1, 3, 6]), ('vendor_class_id', 'NIICADevice'), 'end']
pkt = (Ether(src=MAC, dst='ff:ff:ff:ff:ff:ff') / IP(src=FAKE_IP, dst='255.255.255.255') /
       UDP(sport=68, dport=67) /
       BOOTP(op=1, htype=1, hlen=6, xid=0xA4000001, ciaddr=FAKE_IP, yiaddr='0.0.0.0',
             siaddr='0.0.0.0', giaddr='0.0.0.0', chaddr=macb + b'\x00' * 10) /
       DHCP(options=opts))
sendp(pkt, iface=IFACE, verbose=False)
time.sleep(3.0)

hit = [p for p in pkts if p[BOOTP].xid == 0xA4000001]
if hit:
    p = hit[0]
    mt = [o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == 'message-type']
    print('DHCPINFORM -> 收到应答: message-type=%s  yiaddr=%s  src=%s' % (mt, p[BOOTP].yiaddr, p[IP].src))
    print('=> DHCP 服务**在跑**（收包/分发路径正常）')
else:
    print('DHCPINFORM -> 无应答')
    print('=> 服务没跑（组态未下发/被冷启动清掉）或这条路径被丢；下一步问板子状态')
stop.set()
time.sleep(0.3)
