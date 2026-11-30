# -*- coding: utf-8 -*-
"""CM941 DHCP 主动探针（**有状态 + 自判读**）—— 一次跑完收口 3 个现场 RDM 项

⚠️ 两个前提（2026-10-03 实测踩过坑，务必遵守）
  1) **收包必须用 AsyncSniffer**：`sniff(timeout=X)` 的 X 是**总时长**，写在后台线程里会让线程
     0.3s 后就退出、之后一个包都收不到 —— 会得到一整串**假阴性**（"网关无应答"）。
  2) **网关按组态里的设备名分配地址**：client_id(option 61) 必须是 `Devicexxxx`（组态里的名字），
     随便起的名字（如 A2PROBE01）**不会**有 OFFER。所以默认用设备 0 的身份
     （name=`Device0000`、MAC=`00:00:5e:00:00:01`，如需别的设备用 `--name/--mac` 成对改）。

覆盖的现场 RDM 项：
  | 步骤 | 判据 | 对应 |
  |---|---|---|
  | 1 bad-port  | 组态内身份 + DISCOVER 源端口 1068（非 68/67）⇒ **不应答** | **033452**（A2 源端口校验） |
  | 2 bad-srcip | 同身份 + REQUEST 源 IP≠0 而 ciaddr=0 ⇒ **不应答** | 033459/P0-7 的"源 IP↔ciaddr"那半 |
  | 3 DORA      | 完整 DISCOVER→OFFER→REQUEST→ACK ⇒ **必须应答** | 活性对照（反证 1/2 没误杀），同时给出租约 |
  | 4 RENEW     | 单播 REQUEST（ciaddr=租约、广播位=0）⇒ ACK，且 **ACK 目的=单播到租约地址** | **032397**（A1 T1 续租应单播） |
  | 5 INIT-REBOOT | REQUEST(**ciaddr=0** + option 50=租约地址，无 server_id) ⇒ ACK 且 **yiaddr=租约地址** | **N6**（原来 ACK 带 yiaddr=0.0.0.0 ⇒ 上位机看到 IP=0 条目） |
  | 6 RELEASE   | 释放探针租约，别把设备槽位留在"探针占用"状态 | 卫生 |

用法（**默认只打印不发包**，加 `--send` 才真发）：
    <python> verify_dhcpd_probe.py --iface 以太网 --send
    <python> verify_dhcpd_probe.py --iface 以太网 --name Device0012 --mac 00:00:5e:00:00:0d --send

⚠️ 纪律
  - 发之前确认**没有在跑测试轮次**（这些包会进抓包/串口）；
  - 用完的设备槽位会被 RELEASE 归还（步骤 6）；`--keep-lease` 可跳过。
"""
import argparse
import sys
import time

try:                                                 # 控制台是 GBK：输出含 ⇒ 等字符
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:                                    # noqa: BLE001
    pass

try:
    from scapy.all import (AsyncSniffer, BOOTP, DHCP, Ether, IP,   # noqa: E402
                           UDP, sendp)
except ImportError:
    print('需要 scapy：请用 .venv\\Scripts\\python.exe 运行本脚本')
    raise


def _chaddr(mac):
    return bytes.fromhex(mac.replace(':', '')) + b'\x00' * 10


def build_discover(mac, name, xid, want_ip=None, sport=68, src='0.0.0.0',
                   dst='255.255.255.255', dstmac='ff:ff:ff:ff:ff:ff'):
    extra = [('message-type', 'discover'), ('param_req_list', [1, 3, 6, 15, 28, 51, 58, 59]),
             ('vendor_class_id', b'NIICADevice')]
    if want_ip:
        extra.append(('requested_addr', want_ip))
    opts = [('client_id', bytes([0]) + name.encode())] + extra + ['end']
    return (Ether(src=mac, dst=dstmac) / IP(src=src, dst=dst) / UDP(sport=sport, dport=67) /
            BOOTP(op=1, htype=1, hlen=6, xid=xid, chaddr=_chaddr(mac)) / DHCP(options=opts))


def build_request(mac, name, xid, ciaddr=None, requested=None, sport=68, src=None,
                  dst='255.255.255.255', dstmac='ff:ff:ff:ff:ff:ff'):
    extra = [('message-type', 'request'), ('vendor_class_id', b'NIICADevice')]
    if requested:
        extra.append(('requested_addr', requested))
    opts = [('client_id', bytes([0]) + name.encode())] + extra + ['end']
    return (Ether(src=mac, dst=dstmac) / IP(src=src or ciaddr or '0.0.0.0', dst=dst) /
            UDP(sport=sport, dport=67) /
            BOOTP(op=1, htype=1, hlen=6, xid=xid, ciaddr=ciaddr or '0.0.0.0',
                  chaddr=_chaddr(mac)) / DHCP(options=opts))


def build_release(mac, name, xid, ciaddr):
    opts = [('client_id', bytes([0]) + name.encode()), ('message-type', 'release'),
            ('server_id', '10.10.10.2'), 'end']
    return (Ether(src=mac, dst='ff:ff:ff:ff:ff:ff') / IP(src=ciaddr, dst='10.10.10.2') /
            UDP(sport=68, dport=67) /
            BOOTP(op=1, htype=1, hlen=6, xid=xid, ciaddr=ciaddr, chaddr=_chaddr(mac)) /
            DHCP(options=opts))


def main():
    ap = argparse.ArgumentParser(description='CM941 DHCP 主动探针（有状态 + 自判读）')
    ap.add_argument('--iface', default='以太网')
    ap.add_argument('--name', default='Device0000', help='组态内的设备名（option 61 用它，否则不给分配）')
    ap.add_argument('--mac', default='00:00:5e:00:00:01', help='与该设备名配套的 MAC')
    ap.add_argument('--gw', default='10.10.10.2')
    ap.add_argument('--timeout', type=float, default=2.5, help='每步等应答秒数')
    ap.add_argument('--send', action='store_true', help='真发包（默认只打印）')
    ap.add_argument('--keep-lease', action='store_true', help='跳过最后一步 RELEASE')
    a = ap.parse_args()

    print('=' * 78)
    print('CM941 DHCP 探针  网卡=%s  身份=%s / %s  网关=%s  模式=%s'
          % (a.iface, a.name, a.mac, a.gw, '**真发+自判读**' if a.send else '只打印'))
    print('=' * 78)

    results = []

    def rec(step, judge, expect, got, ok):
        results.append((step, judge, expect, got, ok))
        print('\n[%s] %s\n   期望: %s\n   实测: %s\n   => %s' % (step, judge, expect, got, ok))

    if not a.send:
        for nm, pkt in (('1 bad-port', build_discover(a.mac, a.name, 0xA2000011, sport=1068)),
                        ('2 bad-srcip', build_request(a.mac, a.name, 0xA2000012, requested='10.10.10.6',
                                                      src='10.10.10.200')),
                        ('3 DORA', build_discover(a.mac, a.name, 0xA2000013)),
                        ('4 RENEW', build_request(a.mac, a.name, 0xA2000014, ciaddr='10.10.10.6')),
                        ('5 INIT-REBOOT', build_request(a.mac, a.name, 0xA2000015, requested='10.10.10.6')),
                        ('6 RELEASE', build_release(a.mac, a.name, 0xA2000016, '10.10.10.6'))):
            print('\n--- %s ---' % nm)
            print('   ' + pkt.summary())
        print('\n（默认不发包。要真跑：加 --send）')
        return 0

    # ★ 收包：AsyncSniffer（全程有效）—— 两个坑都踩过，别再犯：
    #   ① 后台线程里的 `sniff(timeout=0.3)` 会在 0.3s 后退出 => 之后全是假阴性；
    #   ② filter 里带 `dport==67` 会把**我们自己发的上行包**也收进来，被当成"网关的应答"
    #      （曾把自发 DHCPREQUEST(type 3) 误读成 NAK）。所以只认 sport==67 且 op==2(BOOTREPLY)。
    seen = []
    sn = AsyncSniffer(iface=a.iface, store=False, prn=seen.append,
                      lfilter=lambda p: p.haslayer(UDP) and p.haslayer(BOOTP) and
                                        p[UDP].sport == 67 and p[BOOTP].op == 2)
    sn.start()
    time.sleep(0.5)

    def wait_for(xid, mtype, secs):
        """等一个匹配 xid（可选 message-type）的应答"""
        t0 = time.time()
        while time.time() - t0 < secs:
            for p in list(seen):
                if p[BOOTP].xid != xid:
                    continue
                mt = [o[1] for o in p[DHCP].options
                      if isinstance(o, tuple) and o[0] == 'message-type']
                if mtype is not None and (not mt or mt[0] != mtype):
                    continue
                seen.remove(p)
                return p, (mt[0] if mt else None)
            time.sleep(0.05)
        return None, None

    # ★ 前置闸门：板子不在线时"无应答"什么也证明不了（今天因此误判过一次）
    try:
        from scapy.all import ARP, srp1
        _r = srp1(Ether(dst='ff:ff:ff:ff:ff:ff') / ARP(pdst=a.gw), iface=a.iface,
                  timeout=2.5, verbose=False)
        gw_mac = _r[Ether].src if _r is not None else None
    except Exception:                                # noqa: BLE001
        gw_mac = None
    if gw_mac is None:
        print('\n[0] ❌ **网关不在线**（ARP %s 无应答）⇒ 不产生任何 PASS/FAIL，请先确认供电/网线/是否在刷机。' % a.gw)
        return 2
    print('\n[0] 网关在线：ARP %s -> %s' % (a.gw, gw_mac))

    try:
        # 1) bad-port
        xid = 0xA2000011
        sendp(build_discover(a.mac, a.name, xid, sport=1068), iface=a.iface, verbose=False)
        p, mt = wait_for(xid, None, a.timeout)
        rec('1 bad-port', '033452：组态内身份 + DISCOVER 源端口=1068', '无应答（A2 丢弃）',
            '无应答 ✅' if p is None else '收到 message-type=%s ⇒ A2 未生效' % mt,
            'PASS' if p is None else 'FAIL')

        # 2) bad-srcip
        xid = 0xA2000012
        sendp(build_request(a.mac, a.name, xid, requested='10.10.10.6', src='10.10.10.200'),
              iface=a.iface, verbose=False)
        p, mt = wait_for(xid, None, a.timeout)
        rec('2 bad-srcip', '源 IP=10.10.10.200 而 ciaddr=0.0.0.0', '无应答（源 IP/ciaddr 校验丢弃）',
            '无应答 ✅' if p is None else '收到 message-type=%s ⇒ 校验未生效' % mt,
            'PASS' if p is None else 'FAIL')

        # 3) DORA
        granted = None
        xid = 0xA2000013
        sendp(build_discover(a.mac, a.name, xid), iface=a.iface, verbose=False)
        off, mt = wait_for(xid, 2, a.timeout)
        if off is None:
            rec('3 DORA', '组态内身份的合法 DISCOVER ⇒ OFFER', '有 OFFER', '无 OFFER', 'FAIL')
        else:
            granted = off[BOOTP].yiaddr
            print('\n[3 DORA] OFFER yiaddr=%s' % granted)
            xid = 0xA2000014
            sendp(build_request(a.mac, a.name, xid, requested=granted), iface=a.iface, verbose=False)
            ack, mt = wait_for(xid, 5, a.timeout)
            rec('3 DORA', '合法 REQUEST ⇒ ACK（活性对照，反证 1/2 没误杀）',
                '有 ACK，yiaddr=%s' % granted,
                ('无 ACK' if ack is None else 'ACK yiaddr=%s' % ack[BOOTP].yiaddr),
                'PASS' if (ack is not None and ack[BOOTP].yiaddr == granted) else 'FAIL')

        # 4) RENEW（单播）
        if granted:
            xid = 0xA2000015
            sendp(build_request(a.mac, a.name, xid, ciaddr=granted, dst=a.gw,
                                dstmac=get_gw_mac()), iface=a.iface, verbose=False)
            ack, mt = wait_for(xid, 5, a.timeout)
            if ack is None:
                rec('4 RENEW', '032397：T1 续租（ciaddr=%s，广播位=0）' % granted,
                    'ACK 且目的=单播 %s' % granted, '无 ACK', 'FAIL')
            else:
                dip, dmac = ack[IP].dst, ack[Ether].dst
                uni = (dip == granted) and (dmac.lower() == a.mac.lower())
                rec('4 RENEW', '032397：T1 续租（ciaddr=%s，广播位=0）' % granted,
                    'ACK 目的=单播 %s / %s' % (granted, a.mac),
                    'ACK dst_ip=%s dst_mac=%s' % (dip, dmac),
                    'PASS' if uni else 'FAIL（仍广播 ⇒ A1 未生效）')
        else:
            rec('4 RENEW', '032397', 'ACK 且单播', '无租约（DORA 未成功）', 'SKIP')

        # 5) INIT-REBOOT（N6）
        if granted:
            xid = 0xA2000016
            sendp(build_request(a.mac, a.name, xid, requested=granted), iface=a.iface, verbose=False)
            ack, mt = wait_for(xid, 5, a.timeout)
            if ack is None:
                rec('5 INIT-REBOOT', 'N6：REQUEST ciaddr=0 + option50=%s（无 server_id）' % granted,
                    'ACK 且 yiaddr=%s' % granted, '无 ACK', 'FAIL')
            else:
                yi = ack[BOOTP].yiaddr
                rec('5 INIT-REBOOT', 'N6：REQUEST ciaddr=0 + option50=%s（无 server_id）' % granted,
                    'ACK 且 yiaddr=%s（不是 0.0.0.0）' % granted, 'ACK yiaddr=%s' % yi,
                    'PASS' if yi == granted else 'FAIL（yiaddr 不对 ⇒ N6 未修好/未入编）')
        else:
            rec('5 INIT-REBOOT', 'N6', 'ACK 且 yiaddr=租约', '无租约（DORA 未成功）', 'SKIP')

        # 6) RELEASE
        if granted and not a.keep_lease:
            sendp(build_release(a.mac, a.name, 0xA2000017, granted), iface=a.iface, verbose=False)
            time.sleep(0.5)
            print('\n[6 RELEASE] 已发送 RELEASE（%s）' % granted)
        elif granted:
            print('\n[6 RELEASE] 按 --keep-lease 跳过（租约 %s 会留下）' % granted)

        # 活性对照纪律
        if granted is None:
            for i in (0, 1):
                st, j, ex, go, _ok = results[i]
                results[i] = (st, j, ex, go + '（**无活性对照**：DORA 也没拿到 OFFER）', 'INCONCLUSIVE')
            print('\n' + '!' * 78)
            print('!! DORA 未成功 ⇒ 步骤 1/2 的"无应答"不能当证据（先确认身份名在组态里）。')
            print('!' * 78)
    finally:
        time.sleep(0.3)
        sn.stop()

    print('\n' + '=' * 78)
    print('%-16s %-44s %s' % ('步骤', '判据（对应 BUG）', '结果'))
    for step, judge, _e, _g, ok in results:
        print('%-16s %-44s %s' % (step, judge[:44], ok))
    bad = [r for r in results if r[4] == 'FAIL']
    inc = [r for r in results if r[4] == 'INCONCLUSIVE']
    okc = [r for r in results if r[4] == 'PASS']
    print('=' * 78)
    print('PASS=%d  FAIL=%d  INCONCLUSIVE=%d  SKIP=%d'
          % (len(okc), len(bad), len(inc), len([r for r in results if r[4] == 'SKIP'])))
    if bad:
        print('!! FAIL：%s' % ', '.join(r[0] for r in bad))
    if inc:
        print('!! INCONCLUSIVE：%s（先让 DORA 成功再谈）' % ', '.join(r[0] for r in inc))
    if not bad and not inc and not [r for r in results if r[4] == 'SKIP']:
        print('全部 PASS ⇒ 033452 / 032397(A1) / N6 三项本轮**有实测证据**，可据此收口。')
    return 1 if (bad or inc) else 0


def get_gw_mac():
    """RENEW 用单播：目的 MAC 走 ARP 查网关（查不到就退回广播）"""
    try:
        from scapy.all import ARP, srp1
        r = srp1(Ether(dst='ff:ff:ff:ff:ff:ff') / ARP(pdst='10.10.10.2'), iface='以太网',
                 timeout=2, verbose=False)
        if r is not None:
            return r[Ether].src
    except Exception:                                # noqa: BLE001
        pass
    return 'ff:ff:ff:ff:ff:ff'


if __name__ == '__main__':
    sys.exit(main())
