# -*- coding: utf-8 -*-
def patch(path, pairs):
    s = open(path, encoding='utf-8').read()
    for old, new in pairs:
        assert s.count(old) == 1, '%s: count=%d for %r' % (path, s.count(old), old[:60])
        s = s.replace(old, new)
    open(path, 'w', encoding='utf-8', newline='').write(s)

DC = 'src/dhcp_client.py'
udp19 = '                   UDP(sport=68, dport=67) /'
udp18 = '                  UDP(sport=68, dport=67)'
bootp = 'BOOTP(op=1, htype=1, hlen=6, hops=0, xid=xid, secs=0, flags=0,'
patch(DC, [
    ('        self.transaction_id = 0',
     '        # §2.3-5 xid 随机化：每台设备从随机 xid 起步。原来恒从 0 递增，上千台设备\n'
     '        # 的 xid 高度重合，晚到响应易按 xid 误配，报文也更易被伪造/回放。\n'
     '        self.transaction_id = random.randint(1, 0x7FFFFFFF)'),
    (udp19 + chr(10) + '                   ' + bootp,
      udp19 + '\n'
      '                   # §2.3-5 广播位置 1：本客户端不保证能收单播响应（嗅探分发），\n'
      '                   # RFC 2131 §4.1 要求置位，让服务器统一广播应答。\n'
      '                   BOOTP(op=1, htype=1, hlen=6, hops=0, xid=xid, secs=0, flags=0x8000,'),
    (udp18 + chr(10) + '                  ' + bootp,
      udp18 + '\n'
      '                  # §2.3-5 广播位置 1（与 DISCOVER 同口径，RFC 2131 §4.1）\n'
      '                  BOOTP(op=1, htype=1, hlen=6, hops=0, xid=xid, secs=0, flags=0x8000,'),
    ('class CDHCPClient:',
     '# §2.3-5 RFC 2131 §2：DHCP 报文（BOOTP 头 + magic cookie + options）\n'
     '# 不得少于 300 字节；scapy 只编码出现的字段，短报文会被某些实现丢弃。\n'
     'DHCP_MIN_PACKET_BYTES = 300\n'
     '\n'
     '\n'
     'def dhcp_padding_bytes(current_len, min_len=DHCP_MIN_PACKET_BYTES):\n'
     '    """算出补齐到最小 300 字节还差多少个零填充字节（纯函数，便于离线断言）"""\n'
     '    return b\x27\x5cx00\x27 * max(0, min_len - int(current_len))\n'
     '\n'
     '\n'
     'def pad_dhcp_packet(pkt, min_len=DHCP_MIN_PACKET_BYTES):\n'
     '    """把 DHCP 报文补齐到 RFC 2131 最小 300 字节（不足时追加零填充）"""\n'
     '    pad = dhcp_padding_bytes(len(pkt), min_len)\n'
     '    if pad:\n'
     '        pkt = pkt / Padding(load=pad)\n'
     '    return pkt\n'
     '\n'
     '\n'
     'class CDHCPClient:'),
    ('        return discover', '        return pad_dhcp_packet(discover)'),
    ('        return request', '        return pad_dhcp_packet(request)'),
    ('        return renew', '        return pad_dhcp_packet(renew)'),
    ('        return rebind', '        return pad_dhcp_packet(rebind)'),
    ('            safe_sendp(release, iface=self.interface, verbose=False)',
     '            release = pad_dhcp_packet(release)      # §2.3-5 补齐 >= 300B\n'
     '            safe_sendp(release, iface=self.interface, verbose=False)'),
])
print('dhcp_client patched')
