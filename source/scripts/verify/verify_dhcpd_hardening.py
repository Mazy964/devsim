# -*- coding: utf-8 -*-
"""A2/A1 主动探针：往网关的 DHCP 服务端口手工发"合法/非法"报文，看它应不应答。

为什么需要它：`dhcpd.c` 的校验路径（A2 源端口 / 源 IP）与单播路径（A1）在**常规 100 台轮次里走不到**
（测试台设备都用 68 端口、都带 cname、租期 4H 也走不到 T1），只能主动构造报文来验。

**默认只打印不发包**（--dry-run 是默认值）。真要发必须显式加 `--send`：
    <python> verify_dhcpd_hardening.py --iface 以太网 --mac 00:00:5E:00:99:01            # 只打印
    <python> verify_dhcpd_hardening.py --iface 以太网 --mac 00:00:5E:00:99:01 --send     # 真发

用例（每条都标了"期望"）：
  1. bad-port : DISCOVER 用 sport=**1068**（非 68/67）      -> 期望**无应答**（A2 丢弃，串口 `dhcpd drop: port=N`）
  2. bad-srcip: REQUEST(INIT-REBOOT) 源 IP=10.10.10.200 而 ciaddr=0.0.0.0 -> 期望**无应答**（A2，`srcip=N`）
  3. ok-discover: 正常 DISCOVER（sport=68、源 0.0.0.0）    -> 期望**有 OFFER**（对照组，证明校验没误杀）
  4. ok-renew  : REQUEST 单播、源 IP 与 ciaddr 相同=T1 续租 -> 期望**有 ACK 且目的地址是单播**（A1）

⚠️ 纪律
  - 发之前先确认**没有在跑测试轮次**，否则这些包会进抓包、污染那一轮；
  - 用**独立的 MAC**（默认 00:00:5E:00:99:xx，落在测试台 100 台之外的段），别用设备段的 MAC；
  - 用例 1/2 会消耗网关的"限流日志额度"（1 行/5s），不影响设备。
"""
import argparse
import sys

try:
    from scapy.all import Ether, IP, UDP, BOOTP, DHCP, sendp, get_if_hwaddr, conf
except ImportError:
    print('需要 scapy：请用 .venv\\Scripts\\python.exe 运行本脚本')
    raise

# 用例 3 的对照 DISCOVER 要的地址：故意选池尾部，避免和在线设备抢（池是 10.10.10.4~.103）
WANT_IP = '10.10.10.250'


def build(case, mac, gw='10.10.10.2'):
    """返回 (报文, 期望说明)"""
    macb = bytes.fromhex(mac.replace(':', ''))
    chaddr = macb + b'\x00' * 10
    cid = bytes([0]) + b'A2PROBE01'          # option 61：名字只用于日志，不占测试台设备名

    if case == 'bad-port':                   # 1) 非 68/67 端口
        opts = [('message-type', 'discover'), ('param_req_list', [1, 3, 6]),
                ('vendor_class_id', 'NIICADevice'), ('client_id', cid), 'end']
        return (Ether(src=mac, dst='ff:ff:ff:ff:ff:ff') /
                IP(src='0.0.0.0', dst='255.255.255.255') /
                UDP(sport=1068, dport=67) /
                BOOTP(op=1, htype=1, hlen=6, xid=0xA2000001, ciaddr='0.0.0.0',
                      yiaddr='0.0.0.0', siaddr='0.0.0.0', giaddr='0.0.0.0', chaddr=chaddr) /
                DHCP(options=opts)), '期望无应答（A2 源端口校验丢弃）'

    if case == 'bad-srcip':                  # 2) 源 IP 非 0 但 ciaddr=0
        opts = [('message-type', 'request'), ('requested_addr', '10.10.10.251'),
                ('vendor_class_id', 'NIICADevice'), ('client_id', cid), 'end']
        return (Ether(src=mac, dst='ff:ff:ff:ff:ff:ff') /
                IP(src='10.10.10.200', dst='255.255.255.255') /
                UDP(sport=68, dport=67) /
                BOOTP(op=1, htype=1, hlen=6, xid=0xA2000002, ciaddr='0.0.0.0',
                      yiaddr='0.0.0.0', siaddr='0.0.0.0', giaddr='0.0.0.0', chaddr=chaddr) /
                DHCP(options=opts)), '期望无应答（A2 源 IP/ciaddr 校验丢弃）'

    if case == 'ok-discover':                # 3) 对照组：完全合法
        opts = [('message-type', 'discover'), ('param_req_list', [1, 3, 6]),
                ('vendor_class_id', 'NIICADevice'), ('client_id', cid),
                ('requested_addr', WANT_IP), 'end']
        return (Ether(src=mac, dst='ff:ff:ff:ff:ff:ff') /
                IP(src='0.0.0.0', dst='255.255.255.255') /
                UDP(sport=68, dport=67) /
                BOOTP(op=1, htype=1, hlen=6, xid=0xA2000003, ciaddr='0.0.0.0',
                      yiaddr='0.0.0.0', siaddr='0.0.0.0', giaddr='0.0.0.0', chaddr=chaddr) /
                DHCP(options=opts)), '期望有 OFFER（证明 A2 没误杀合法客户端）'

    if case == 'ok-renew':                   # 4) T1 续租：源 IP == ciaddr
        opts = [('message-type', 'request'), ('lease-time', 14400),
                ('vendor_class_id', 'NIICADevice'), ('client_id', cid), 'end']
        return (Ether(src=mac, dst='ff:ff:ff:ff:ff:ff') /
                IP(src='10.10.10.250', dst=gw) /
                UDP(sport=68, dport=67) /
                BOOTP(op=1, htype=1, hlen=6, xid=0xA2000004, ciaddr='10.10.10.250',
                      yiaddr='0.0.0.0', siaddr='0.0.0.0', giaddr='0.0.0.0', chaddr=chaddr) /
                DHCP(options=opts)), '期望有 ACK；若在 T1 且广播位为 0，A1 应**单播到 10.10.10.250**'

    raise SystemExit('未知用例 %s' % case)


CASES = ['bad-port', 'bad-srcip', 'ok-discover', 'ok-renew']


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--iface', default='以太网', help='设备网网卡名（默认 以太网）')
    ap.add_argument('--mac', default='00:00:5E:00:99:01', help='探针自己的 MAC（别用测试台设备段的）')
    ap.add_argument('--gw', default='10.10.10.2', help='网关 IP（TCP 网）')
    ap.add_argument('--case', default='all', help='all 或 %s' % '/'.join(CASES))
    ap.add_argument('--send', action='store_true', help='真的发包（默认只打印！）')
    a = ap.parse_args()

    cases = CASES if a.case == 'all' else [a.case]
    print('网卡=%s  探针 MAC=%s  网关=%s  模式=%s'
          % (a.iface, a.mac, a.gw, '**真发**' if a.send else '只打印（加 --send 才发）'))
    for c in cases:
        pkt, expect = build(c, a.mac, a.gw)
        print('\n--- [%s] %s' % (c, expect))
        print(pkt.summary())
        if a.send:
            sendp(pkt, iface=a.iface, verbose=False)
            print('    已发送')
    if not a.send:
        print('\n（默认不发包。要真发：加 --send；发之前先确认没在跑测试轮次）')
    print('\n判读：\n'
          '  - 用例 1/2 若**收到应答** => A2 没生效（检查是否跑的是 v=S62 之前的 build）；\n'
          '  - 用例 1/2 也应让串口出现 `dhcpd drop: port=N srcip=N ...`（限流 1 行/5s，见 A5）；\n'
          '  - 用例 3/4 必须**有应答**，否则说明校验误杀了合法客户端；\n'
          '  - 用例 4 的 ACK 目的地址在抓包/`tcpdump` 里应为单播 10.10.10.250（A1）。')
    return 0


if __name__ == '__main__':
    sys.exit(main())
