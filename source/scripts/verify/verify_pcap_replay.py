"""用真实抓包回放验证 Modbus 响应链路（针对 capture2.pcapng 的"只 ACK 不响应"）。

做法：把 pcap 里的 TCP 帧按目的 IP 喂给 `CDHCPModbusServer.handle_tcp_packet`
（发送路径用替身接住，不出网卡），统计：
  - 请求帧 / 设备发出的响应帧（应基本相等）
  - 设备纯 ACK 数，以及**确认了客户端从未发送过的字节**的"幻影 ACK"数（ACK 风暴根源）
  - 设备发出的 RST / FIN

用法：.venv\\Scripts\\python.exe -u scripts\\verify\\verify_pcap_replay.py [pcap路径] [网卡名]
"""
import collections
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
while not os.path.isdir(os.path.join(ROOT, 'src')) and os.path.dirname(ROOT) != ROOT:
    ROOT = os.path.dirname(ROOT)   # source/ 【S1 整理：脚本已搬进 verify/ diag/ 子目录】
DELIVER = os.path.dirname(ROOT)                        # CM941Sim/
sys.path.insert(0, os.path.join(ROOT, 'src'))

from scapy.all import Ether, IP, TCP, rdpcap          # noqa: E402
import CDHCPModbusServer as mod                        # noqa: E402


def real_payload_bytes(pkt):
    """真实 TCP 负载（忽略以太网最短帧补齐出来的 Padding）"""
    tcp = pkt[TCP]
    data = bytes(tcp.payload) if tcp.payload else b''
    if not data or IP not in pkt:
        return b''
    true_len = int(pkt[IP].len) - pkt[IP].ihl * 4 - tcp.dataofs * 4
    if true_len <= 0:
        return b''
    return data[:true_len]


def main():
    pcap = sys.argv[1] if len(sys.argv) > 1 else os.path.join(DELIVER, 'capture2.pcapng')
    iface = sys.argv[2] if len(sys.argv) > 2 else '以太网'
    if not os.path.exists(pcap):
        print('  找不到抓包: ' + pcap)
        return 2

    sent = []
    mod.safe_sendp = lambda packet, iface=None, verbose=False: sent.append(packet)

    packets = rdpcap(pcap)
    devices = {}
    stats = collections.Counter()
    client_end = {}          # (ip, sport) -> 客户端已发送到的最大序号
    syn_seq_by_key = {}      # (ip, sport) -> 最近一次 SYN 的序号（校验 SYN-ACK 的确认号是否合法）
    unique_req = set()       # (client_ip, sport, seq) 去重：同一段的重传不该重复应答（TCP 语义）
    req_per_conn = collections.Counter()
    resp_per_conn = collections.Counter()
    reason_by_seq = {}
    answered_seqs = set()
    phantom_ack = 0

    for pkt in packets:
        if IP not in pkt or TCP not in pkt or pkt[TCP].dport != 502:
            continue
        src_key = (pkt[IP].src, pkt[TCP].sport)
        payload = real_payload_bytes(pkt)
        seg_len = len(payload) + (1 if pkt[TCP].flags & 0x03 else 0)  # SYN/FIN 各占 1
        client_end[src_key] = max(client_end.get(src_key, -1), pkt[TCP].seq + seg_len)

        dst = pkt[IP].dst
        dev = devices.get(dst)
        if dev is None:
            dev = mod.CDHCPModbusServer(
                interface=iface, mac_address=pkt[Ether].dst, port=502,
                memory_config={'coils': 100, 'disinput': 100, 'inputreg': 100, 'holdreg': 100})
            dev.is_running = True
            dev._sniff_stop.clear()
            devices[dst] = dev

        if pkt[TCP].flags & 0x02:
            stats['syn'] += 1
            syn_seq_by_key[(pkt[IP].src, pkt[TCP].sport)] = pkt[TCP].seq
        elif payload:
            stats['req'] += 1
            unique_req.add((pkt[IP].src, pkt[TCP].sport, pkt[TCP].seq))
            req_per_conn[src_key] += 1
        else:
            stats['client_ack'] += 1

        before = len(sent)
        # 诊断：记录这次调用前该连接的状态，用于给"没响应的数据段"归类
        conn_now = None
        dev_now = devices.get(dst)
        if dev_now is not None:
            conn_now = dev_now.connections.get((pkt[IP].src, pkt[TCP].sport))
        seg_state = ('conn_missing' if conn_now is None else
                     ('conn_closed' if getattr(conn_now, 'closed', False) else
                      ('seq_mismatch' if getattr(conn_now, 'expected_seq', pkt[TCP].seq) != pkt[TCP].seq
                       else 'ok')))
        try:
            dev.handle_tcp_packet(pkt, pkt[Ether].dst)
        except Exception as exc:                       # noqa: BLE001
            stats['handler_error'] += 1
            print(f'  [!!] 处理帧异常({dst}): {type(exc).__name__}: {exc}', flush=True)

        produced = 0
        for out in sent[before:]:
            if TCP not in out:
                continue
            if out[TCP].flags & 0x02:            # SYN-ACK：确认号必须是"该 SYN 的 seq + 1"
                syn_seq = syn_seq_by_key.get((out[IP].dst, out[TCP].dport))
                if syn_seq is not None and out[TCP].ack == syn_seq + 1:
                    stats['synack_ok'] += 1
                else:
                    stats['synack_stale'] += 1
                    if stats['synack_stale'] <= 3:
                        print(f'  [!!] 过期 SYN-ACK: ack={out[TCP].ack} 但 SYN.seq={syn_seq}')
            if out[TCP].payload:
                stats['resp'] += 1
                produced += 1
                resp_per_conn[(out[IP].dst, out[TCP].dport)] += 1
            elif out[TCP].flags & 0x04:
                stats['rst'] += 1
            else:
                stats['dev_ack'] += 1
                ack = out[TCP].ack
                # 设备只应确认客户端已经发过的字节；确认了"未来的字节"就是幻影 ACK
                if ack > client_end.get((out[IP].dst, out[TCP].dport), 0) + 1:
                    phantom_ack += 1
        if payload and produced == 0:
            reason_by_seq.setdefault((pkt[IP].src, pkt[TCP].sport, pkt[TCP].seq), seg_state)
        elif payload:
            answered_seqs.add((pkt[IP].src, pkt[TCP].sport, pkt[TCP].seq))

    answered = len(unique_req - {k for k in unique_req if resp_per_conn.get((k[0], k[1]), 0) == 0})
    silent = [k for k in req_per_conn if resp_per_conn.get(k, 0) == 0]
    unanswered = unique_req - answered_seqs
    reasons = collections.Counter(reason_by_seq.get(k, 'unknown') for k in unanswered)
    capture_artifacts = {'conn_missing', 'conn_closed'}
    real_gaps = {k: v for k, v in reasons.items() if v and k not in capture_artifacts}
    print(f'  抓包: {os.path.basename(pcap)}  帧数 {len(packets)}')
    print(f'  SYN {stats["syn"]} / 客户端纯 ACK {stats["client_ack"]} / '
          f'请求帧 {stats["req"]}（去重后 {len(unique_req)} 个数据段）')
    print(f'  设备侧: **响应 {stats["resp"]}** / 纯 ACK {stats["dev_ack"]} / RST {stats["rst"]}'
          f' / 处理异常 {stats["handler_error"]}')
    print(f'  **幻影 ACK（确认了客户端没发过的字节）= {phantom_ack}**')
    print(f'  SYN-ACK：合法（ack = SYN.seq+1）{stats["synack_ok"]} 个 /'
          f' **过期（沿用旧连接序号）{stats["synack_stale"]} 个**')
    print(f'  静默连接（有请求但一个响应都没有）= {len(silent)}'
          + (f'，例如 {silent[:3]}' if silent else ''))
    if unanswered:
        print(f'  未响应的数据段 {len(unanswered)} 个，归类: {dict(reasons)}'
              '（conn_missing/conn_closed = 抓包窗口内没有该连接的握手或连接已关，属抓包artifact；'
              'seq_mismatch = 序号不连续，按 TCP 语义丢弃重传）')
    if unique_req:
        print(f'  数据段响应率 = {len(answered_seqs) / len(unique_req) * 100:.1f}%')
    ok = (len(unique_req) > 0 and phantom_ack == 0 and not silent
          and not real_gaps and stats['synack_stale'] == 0
          and len(answered_seqs) >= len(unique_req) * 0.95)
    print(('  结论: 通过（数据段基本都有响应、无幻影 ACK、无静默连接）' if ok else
           '  结论: 不通过（请求被丢弃 / 存在幻影 ACK / 有静默连接）'), flush=True)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
