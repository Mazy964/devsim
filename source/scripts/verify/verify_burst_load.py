"""突发负载验证：30 台 DHCP 虚拟设备 + 周期性突发请求（复现 capture3 的负载画像）。

用法：
    .venv\\Scripts\\python.exe -u scripts\\verify\\verify_burst_load.py [设备数] [轮数] [轮间隔ms] [网卡名]

对照实验（同一个脚本，改环境变量即可复现"修复前"的单嗅探器/同步处理路径）：
    set CM941SIM_VNET_SHARDS=1 & set CM941SIM_VNET_WORKERS=0     # 旧路径
    （不设这两个变量就是新路径：分片 + 工作线程池）

输出：请求数 / 响应数 / 响应率 / 延迟分位 / 抓包侧计数（tcp_seen、命中、入队、丢弃）。
需要管理员 + 网卡 + 网段内的 DHCP 服务器（模拟器自己的虚拟设备要从它拿租约）。
"""
import os
import select
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
while not os.path.isdir(os.path.join(ROOT, 'src')) and os.path.dirname(ROOT) != ROOT:
    ROOT = os.path.dirname(ROOT)   # source/ 【S1 整理：脚本已搬进 verify/ diag/ 子目录】
sys.path.insert(0, os.path.join(ROOT, 'src'))

from core.api import BackendAPI          # noqa: E402
from virtual_net import dispatcher_stats, SHARDS, WORKERS   # noqa: E402

IFACE = sys.argv[4] if len(sys.argv) > 4 else '以太网'
N_DEVICES = int(sys.argv[1]) if len(sys.argv) > 1 else 30
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 50
ROUND_GAP_MS = int(sys.argv[3]) if len(sys.argv) > 3 else 400
REPLY_TIMEOUT_S = 2.0


def modbus_request(txn=1):
    return struct.pack('>HHHBBHH', txn, 0, 6, 1, 3, 0, 1)


def percentile(values, pct):
    """输入是**秒**，输出毫秒"""
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(pct / 100.0 * (len(ordered) - 1))))
    return ordered[index] * 1000.0


def main():
    print(f'  模式: SHARDS={SHARDS} WORKERS={WORKERS}（1/0 即旧路径）  '
          f'设备={N_DEVICES} 轮数={ROUNDS} 轮间隔={ROUND_GAP_MS}ms', flush=True)
    api = BackendAPI(interface_provider=lambda: IFACE)
    api.set_interface_provider(lambda: IFACE)
    cfg = api.import_device_config_from_xml(
        os.path.join(ROOT, 'xml文件信息', '附件2-XML文件示例', 'SAMPLE-1.xml'))

    created = []
    for index in range(N_DEVICES):
        mac = '00:00:5E:00:6%d:%02X' % (index // 256, index % 256)
        dev = api.create_dhcp_device(name=f'Burst{index:03d}', interface=IFACE, port=502,
                                     mac=mac, lease_time=3600, xml_config=cfg)
        created.append(dev['device_id'] if isinstance(dev, dict) else dev.device_id)
    print(f'  已建 {len(created)} 台，启动并等租约…', flush=True)
    api.start_all()

    lease_ips = {}
    deadline = time.time() + 90
    while time.time() < deadline and len(lease_ips) < len(created):
        api.refresh_statuses()
        for device_id in created:
            if device_id in lease_ips:
                continue
            snapshot = api.get_device(device_id) or {}
            if snapshot.get('ip'):
                lease_ips[device_id] = snapshot['ip']
        time.sleep(1.0)
    print(f'  拿到租约 {len(lease_ips)}/{len(created)} 台', flush=True)
    if len(lease_ips) < 2:
        print('  [SKIP] 租约太少，跳过突发测试', flush=True)
        api.stop_all()
        return 0

    # 热 ARP：刚拿到租约时 ARP 未热，直接连会超时（见 verify_dhcp_live 的实测）
    targets = [(device_id, ip) for device_id, ip in sorted(lease_ips.items())]
    for _device_id, ip in targets:
        subprocess.run(['ping', '-n', '1', '-w', '300', ip], capture_output=True)
    time.sleep(0.5)

    sockets = {}
    for device_id, ip in targets:
        try:
            sock = socket.create_connection((ip, 502), timeout=5.0)
            sock.setblocking(False)
            sockets[device_id] = (sock, ip)
        except Exception as exc:                       # noqa: BLE001
            print(f'  [!!] 连接 {ip}:502 失败: {type(exc).__name__}: {exc}', flush=True)
    print(f'  已建立 {len(sockets)} 条连接，开始 {ROUNDS} 轮突发…', flush=True)
    if not sockets:
        api.stop_all()
        return 1

    sent = received = 0
    latencies = []
    spread_ms = []
    buffers = {device_id: b'' for device_id in sockets}
    send_times = {}
    try:
        for round_index in range(ROUNDS):
            burst_start = time.time()
            pending = set(sockets)
            for device_id, (sock, _ip) in sockets.items():
                try:
                    sock.sendall(modbus_request((round_index % 60000) + 1))
                    send_times[device_id] = time.time()
                    sent += 1
                except Exception:                      # noqa: BLE001
                    pending.discard(device_id)
            spread_ms.append(time.time() - burst_start)

            deadline = time.time() + REPLY_TIMEOUT_S
            while pending and time.time() < deadline:
                readable, _, _ = select.select([sockets[d][0] for d in pending], [], [], 0.05)
                for sock in readable:
                    device_id = next(d for d in pending if sockets[d][0] is sock)
                    try:
                        chunk = sock.recv(4096)
                    except (BlockingIOError, InterruptedError):
                        continue
                    except Exception:                  # noqa: BLE001
                        pending.discard(device_id)
                        continue
                    if not chunk:
                        pending.discard(device_id)
                        continue
                    buffers[device_id] += chunk
                    while len(buffers[device_id]) >= 11:
                        buffers[device_id] = buffers[device_id][11:]
                        received += 1
                        latencies.append(time.time() - send_times.get(device_id, time.time()))
                        pending.discard(device_id)
            time.sleep(max(0.0, ROUND_GAP_MS / 1000.0 - (time.time() - burst_start)))
    finally:
        for sock, _ip in sockets.values():
            sock.close()

    stats = dispatcher_stats()
    counters = stats[0]['counters'] if stats else {}
    print(f'  请求 {sent} / 响应 {received}（{received / sent * 100:.1f}%）'
          f'  发送突发宽度 p50={percentile(spread_ms, 50):.0f}ms max={percentile(spread_ms, 100):.0f}ms',
          flush=True)
    print(f'  响应延迟 p50={percentile(latencies, 50):.0f}ms p90={percentile(latencies, 90):.0f}ms'
          f' p99={percentile(latencies, 99):.0f}ms max={percentile(latencies, 100):.0f}ms', flush=True)
    print(f'  抓包侧: tcp_seen={counters.get("tcp_seen")} 命中={counters.get("tcp_hit")}'
          f' 入队={counters.get("tcp_enqueued")} 丢弃={counters.get("tcp_dropped")}'
          f' 处理={counters.get("tcp_processed")}', flush=True)
    if stats:
        print(f'  嗅探器: 分片={stats[0]["tcp_shards"]} 存活={stats[0]["tcp_sniffers_alive"]}'
              f' workers={stats[0]["workers_alive"]} 队列积压={stats[0]["queued"]}', flush=True)

    api.stop_all()
    api.cleanup_added_ips()
    api.stop_runtime()
    return 0


if __name__ == '__main__':
    sys.exit(main())
