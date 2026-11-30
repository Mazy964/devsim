"""握手时延专项测量：网关的连接等待窗口可选 20/50/100/200/500/1000 ms，
所以 SYN→(SYN-ACK+ACK) 必须做进 20 ms 才谈得上"任何档位都能连上"。

做法：建 N 台 DHCP 虚拟设备 → 拿租约 → 暖 ARP → 起若干后台线程持续打 Modbus（制造处理负载）
      → 然后反复 `socket.create_connection()` 测握手耗时（正是网关侧 select 看到的那一段）。

用法：
    .venv\\Scripts\\python.exe -u scripts\\verify\\verify_handshake_latency.py [设备数] [轮数] [网卡名]

对照实验：
    set CM941SIM_VNET_SYN_PRIORITY=0     # SYN 排进处理队列（v1.0.19 行为）
    set CM941SIM_VNET_SNIFF_TIMEOUT=1    # 每秒重开一次 Npcap 句柄
需要管理员 + 网卡 + 网段内 DHCP 服务器。
"""
import os
import socket
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
while not os.path.isdir(os.path.join(ROOT, 'src')) and os.path.dirname(ROOT) != ROOT:
    ROOT = os.path.dirname(ROOT)   # source/ 【S1 整理：脚本已搬进 verify/ diag/ 子目录】
sys.path.insert(0, os.path.join(ROOT, 'src'))

from core.api import BackendAPI          # noqa: E402
from virtual_net import SHARDS, SNIFF_TIMEOUT_S, SYN_PRIORITY, WORKERS   # noqa: E402

N_DEVICES = int(sys.argv[1]) if len(sys.argv) > 1 else 10
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 20
IFACE = sys.argv[3] if len(sys.argv) > 3 else '以太网'
LOAD_THREADS = 4


def percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(pct / 100.0 * (len(ordered) - 1))))
    return ordered[index] * 1000.0


def raw_syn_probe(leases, rounds=10):
    """发原始 SYN、只等 SYN-ACK：量的就是网关 select() 窗口里计时的"模拟器这一段"。
    每个探测都是一次性连接（PC 内核会给迟到的 SYN-ACK 回 RST，设备侧自动清理）。"""
    try:
        from scapy.all import IP, TCP, sr1, conf
        conf.verb = 0
    except Exception:                                  # noqa: BLE001
        return []
    samples = []
    port = 40000
    for _ in range(rounds):
        for ip in leases:
            port = 40000 + (port - 40000 + 1) % 20000
            started = time.perf_counter()
            try:
                answer = sr1(IP(dst=ip) / TCP(sport=port, dport=502, flags='S'),
                             timeout=1.0, verbose=0)
            except Exception:                          # noqa: BLE001
                continue
            if answer is not None and answer.haslayer(TCP) and (answer[TCP].flags & 0x12) == 0x12:
                samples.append(time.perf_counter() - started)
    return samples


def main():
    print(f'  配置: SHARDS={SHARDS} WORKERS={WORKERS} SYN_PRIORITY={SYN_PRIORITY} '
          f'SNIFF_TIMEOUT={SNIFF_TIMEOUT_S}s', flush=True)
    api = BackendAPI(interface_provider=lambda: IFACE)
    api.set_interface_provider(lambda: IFACE)
    cfg = api.import_device_config_from_xml(
        os.path.join(ROOT, 'xml文件信息', '附件2-XML文件示例', 'SAMPLE-1.xml'))

    ids = []
    for index in range(N_DEVICES):
        dev = api.create_dhcp_device(name=f'HS{index:03d}', interface=IFACE, port=502,
                                     mac='00:00:5E:00:7%d:%02X' % (index // 256, index % 256),
                                     lease_time=3600, xml_config=cfg)
        ids.append(dev['device_id'] if isinstance(dev, dict) else dev.device_id)
    api.start_all()

    leases = []
    deadline = time.time() + 90
    while time.time() < deadline and len(leases) < len(ids):
        api.refresh_statuses()
        leases = [s['ip'] for s in api.list_devices() if s.get('ip')]
        time.sleep(1.0)
    print(f'  租约 {len(leases)}/{len(ids)}', flush=True)
    if len(leases) < 2:
        print('  [SKIP] 租约不足', flush=True)
        api.stop_all()
        return 0

    for ip in leases:
        subprocess.run(['ping', '-n', '1', '-w', '300', ip], capture_output=True)
    time.sleep(0.5)

    # 后台负载：持续对已建立的连接打 Modbus，制造"worker 队列有活"的真实条件
    stop_load = threading.Event()
    load_sockets = []
    for ip in leases:
        try:
            sock = socket.create_connection((ip, 502), timeout=5.0)
            sock.settimeout(1.0)
            load_sockets.append(sock)
        except Exception:                              # noqa: BLE001
            pass
    request = struct.pack('>HHHBBHH', 1, 0, 6, 1, 3, 0, 1)

    def load_worker(chunk):
        while not stop_load.is_set():
            for sock in chunk:
                try:
                    sock.sendall(request)
                    sock.recv(256)
                except Exception:                      # noqa: BLE001
                    pass

    workers = []
    if load_sockets:
        chunks = [load_sockets[i::LOAD_THREADS] for i in range(LOAD_THREADS)]
        for chunk in chunks:
            thread = threading.Thread(target=load_worker, args=(chunk,), daemon=True)
            thread.start()
            workers.append(thread)
    time.sleep(1.0)                                    # 让负载先跑起来

    latencies, failures = [], 0
    for _round in range(ROUNDS):
        for ip in leases:
            started = time.perf_counter()
            try:
                conn = socket.create_connection((ip, 502), timeout=3.0)
                latencies.append(time.perf_counter() - started)
                conn.close()
            except Exception:                          # noqa: BLE001
                failures += 1
    stop_load.set()
    for sock in load_sockets:
        try:
            sock.close()
        except Exception:                              # noqa: BLE001
            pass

    print(f'  握手样本 {len(latencies)}  失败 {failures}')
    print(f'  握手时延（客户端完整三次握手，含 PC 自己 TCP 栈的粒度）: '
          f'min={percentile(latencies, 0):.1f}ms p50={percentile(latencies, 50):.1f}ms '
          f'p90={percentile(latencies, 90):.1f}ms p99={percentile(latencies, 99):.1f}ms '
          f'max={percentile(latencies, 100):.1f}ms', flush=True)
    for window, name in ((20, '20ms'), (50, '50ms'), (100, '100ms'), (200, '200ms')):
        over = sum(1 for value in latencies if value * 1000 > window)
        print(f'    超过网关窗口 {name}: {over}/{len(latencies)}'
              f'（{over / max(1, len(latencies)) * 100:.1f}%）', flush=True)

    # 只测"模拟器侧":发原始 SYN、等 SYN-ACK（不含 PC 自己 TCP 栈的 ACK/建连开销），
    # 这才是网关 select() 窗口里真正被计时的那一段
    raw = raw_syn_probe(leases, rounds=ROUNDS)
    if raw:
        print(f'  模拟器侧 SYN→SYN-ACK（原始帧探测，{len(raw)} 个样本）: '
              f'min={percentile(raw, 0):.1f}ms p50={percentile(raw, 50):.1f}ms '
              f'p90={percentile(raw, 90):.1f}ms p99={percentile(raw, 99):.1f}ms '
              f'max={percentile(raw, 100):.1f}ms', flush=True)
        for window, name in ((20, '20ms'), (50, '50ms')):
            over = sum(1 for value in raw if value * 1000 > window)
            print(f'    超过网关窗口 {name}: {over}/{len(raw)}'
                  f'（{over / max(1, len(raw)) * 100:.1f}%）', flush=True)

    api.stop_all()
    api.cleanup_added_ips()
    api.stop_runtime()
    return 0


if __name__ == '__main__':
    sys.exit(main())
