"""查 capture5 两件事（离线，只读 pcap）：
① 10.10.10.8 在 16:00:55~16:01:02 的逐帧时序（为什么会抖、为什么两个请求只回空 ACK）
② 10.10.10.20 在整份抓包里到底有没有出现（含 ARP），判断网关是不是连 L2 都没发

用法：.venv\\Scripts\\python.exe -u scripts\\verify\\verify_capture5_anomaly.py [pcap路径]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
while not os.path.isdir(os.path.join(ROOT, 'src')) and os.path.dirname(ROOT) != ROOT:
    ROOT = os.path.dirname(ROOT)   # source/ 【S1 整理：脚本已搬进 verify/ diag/ 子目录】
DELIVER = os.path.dirname(ROOT)
sys.path.insert(0, os.path.join(ROOT, 'src'))

from scapy.all import ARP, Ether, IP, TCP, rdpcap        # noqa: E402

PCAP = sys.argv[1] if len(sys.argv) > 1 else os.path.join(DELIVER, 'net capture', 'capture5.pcapng')
DEVS = ('10.10.10.8', '10.10.10.20')
WINDOW = (sys.argv[2], sys.argv[3]) if len(sys.argv) > 3 else None   # 'HH:MM:SS' ~ 'HH:MM:SS'
FLAG_NAMES = {0x01: 'F', 0x02: 'S', 0x04: 'R', 0x08: 'P', 0x10: 'A'}


def clock(pkt):
    import time as _t
    return _t.strftime('%H:%M:%S', _t.localtime(float(pkt.time))) + \
        ('.%03d' % int((float(pkt.time) % 1) * 1000))


def flags(value):
    return ''.join(name for bit, name in sorted(FLAG_NAMES.items()) if value & bit) or '-'


def main():
    packets = rdpcap(PCAP)
    print(f'  抓包 {os.path.basename(PCAP)}，帧数 {len(packets)}')

    # ---------- ② .20 全量检索 ----------
    for target in DEVS:
        tcp_frames = arp_frames = 0
        for pkt in packets:
            if ARP in pkt and target in (getattr(pkt[ARP], 'pdst', ''), getattr(pkt[ARP], 'psrc', '')):
                arp_frames += 1
            if IP in pkt and TCP in pkt and target in (pkt[IP].src, pkt[IP].dst):
                tcp_frames += 1
        print(f'  {target}: TCP 帧 {tcp_frames}，相关 ARP 帧 {arp_frames}')

    # ---------- ① .8 时序 ----------
    target = '10.10.10.8'
    scope = f'（窗口 {WINDOW[0]}~{WINDOW[1]}）' if WINDOW else ''
    print(f'\n  === {target} 的 TCP 帧{scope} ===')
    base = None
    rows = 0
    for pkt in packets:
        if IP not in pkt or TCP not in pkt:
            continue
        if target not in (pkt[IP].src, pkt[IP].dst):
            continue
        stamp = clock(pkt)
        if WINDOW and not (WINDOW[0] <= stamp[:8] <= WINDOW[1]):
            continue
        tcp = pkt[TCP]
        if base is None:
            base = float(pkt.time)
        payload = bytes(tcp.payload)
        # 打印 Modbus 事务号（MBAP 前 2 字节）便于和报告对应
        txn = ''
        if len(payload) >= 12 and payload[2:4] == b'\x00\x06':
            txn = f" txn={int.from_bytes(payload[:2], 'big'):#06x} fc={payload[7]}"
        elif len(payload) == 6:
            txn = ' (6B: 帧补齐的 Padding，非真实负载)'
        direction = 'gw->dev' if pkt[IP].src == '10.10.10.2' else 'dev->gw'
        rows += 1
        if rows <= 80:
            print(f'  {stamp} {direction:8s} {flags(tcp.flags):5s}'
                  f' seq={tcp.seq:<10} ack={tcp.ack:<10} len={len(payload):<3}'
                  f' win={tcp.window}{txn}')
    print(f'  合计 {rows} 帧')
    return 0


if __name__ == '__main__':
    sys.exit(main())
