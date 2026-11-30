"""分发吞吐微基准：证明"分片 + 工作线程池"把串行处理变成了并行（离线、不碰网卡）。

背景（`capture3_分析报告.md` §2/§4）：原来每个 (接口, 端口) 只有 1 个嗅探线程，
它既解析包、又在同一个线程里 `handle_tcp_packet`（含 scapy 发包），
所以突发时排队——表现为"ACK 要 1 秒才发出""20% 连接没有 SYN-ACK"。

本脚本用一个固定成本的假设备（`handle_tcp_packet` 睡 0.5 ms，模拟解析+发包开销），
灌 3000 个包，对比：
    legacy  单嗅探器 + 同步处理（CM941SIM_VNET_SHARDS=1 CM941SIM_VNET_WORKERS=0）
    sharded 8 分片 + 4 工作线程（默认）

输出：总耗时、吞吐、队列丢弃、处理完成数。父进程带 `--child` 起两个子进程，互不干扰。
用法：.venv\\Scripts\\python.exe -u scripts\\verify\\verify_dispatch_throughput.py [包数] [每包成本ms]
"""
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
while not os.path.isdir(os.path.join(ROOT, 'src')) and os.path.dirname(ROOT) != ROOT:
    ROOT = os.path.dirname(ROOT)   # source/ 【S1 整理：脚本已搬进 verify/ diag/ 子目录】
sys.path.insert(0, os.path.join(ROOT, 'src'))

def _args():
    """返回 (packets, cost_ms)；--child 模式下参数后移两位"""
    base = 3 if (len(sys.argv) > 1 and sys.argv[1] == '--child') else 1
    packets = int(sys.argv[base]) if len(sys.argv) > base else 3000
    cost = float(sys.argv[base + 1]) if len(sys.argv) > base + 1 else 0.5
    return packets, cost


PACKETS, COST_MS = _args()


class FakeDevice:
    """固定成本设备：每次处理睡 COST_MS（模拟 scapy 解析 + 伪造回包的开销）"""

    def __init__(self, ip):
        self.ip = ip
        self.is_running = True
        self._sniff_stop = threading.Event()
        self.processed = 0

    def respond_arp(self, packet, mac):
        pass

    def handle_tcp_packet(self, packet, mac):
        time.sleep(COST_MS / 1000.0)
        self.processed += 1


class FakePacket:
    """只要能被 `IP in packet` 判定、并能取出 dst（分发用）"""

    def __init__(self, dst):
        self._dst = dst

    def __contains__(self, layer):
        return True

    def __getitem__(self, layer):
        return type('Layer', (), {'dst': self._dst})()


def child(mode):
    if mode == 'legacy':
        os.environ['CM941SIM_VNET_SHARDS'] = '1'
        os.environ['CM941SIM_VNET_WORKERS'] = '0'
    import virtual_net
    # 打桩 sniff：注册后不真抓包（本基准只测分发/处理路径）
    virtual_net.sniff = lambda *a, **kw: time.sleep(0.05)

    from virtual_net import get_dispatcher, release_dispatcher
    iface = f'bench-{mode}'
    devices = [FakeDevice(f'10.20.0.{i + 1}') for i in range(30)]
    dispatcher = get_dispatcher(iface)
    for dev in devices:
        dispatcher.register(dev.ip, '00:11:22:33:44:55', 502, dev)
    time.sleep(0.4)                                  # 等嗅探器/工作线程起来

    packets = [FakePacket(devices[i % len(devices)].ip) for i in range(PACKETS)]
    started = time.time()
    if virtual_net.WORKERS > 0:
        for packet in packets:
            dispatcher._dispatch_async(502, packet._dst, packet)
        deadline = time.time() + 60
        while time.time() < deadline:
            done = sum(d.processed for d in devices)
            if done >= PACKETS and dispatcher.counters['tcp_processed'] >= PACKETS:
                break
            time.sleep(0.02)
    else:
        for packet in packets:
            dispatcher._on_tcp(502, packet)
    elapsed = time.time() - started
    counters = dict(dispatcher.counters)
    print(f'{mode}\t{elapsed:.3f}\t{PACKETS / elapsed:.0f}\t'
          f'{counters["tcp_processed"]}\t{counters["tcp_dropped"]}\t'
          f'{virtual_net.SHARDS}\t{virtual_net.WORKERS}')
    for dev in devices:
        release_dispatcher(iface, dev.ip, 502)
    return 0


def main():
    print(f'  包数={PACKETS}  每包成本={COST_MS} ms  '
          f'（串行理论下界 {PACKETS * COST_MS / 1000:.2f} s）', flush=True)
    print('  模式\t耗时(s)\t吞吐(包/s)\t已处理\t丢弃\t分片\t线程', flush=True)
    for mode in ('legacy', 'sharded'):
        env = dict(os.environ)
        env['PYTHONIOENCODING'] = 'utf-8'
        proc = subprocess.run([sys.executable, '-u', os.path.abspath(__file__),
                               '--child', mode, str(PACKETS), str(COST_MS)],
                              capture_output=True, text=True, errors='replace',
                              env=env, cwd=ROOT, timeout=300)
        line = ''
        for candidate in (proc.stdout or '').splitlines():
            if candidate.startswith(mode + '\t'):
                line = candidate
        print('  ' + (line.replace('\t', '\t') if line else f'{mode}\t失败: '
                      + (proc.stdout or proc.stderr or '')[-200:]), flush=True)
    return 0


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--child':
        sys.exit(child(sys.argv[2]))
    sys.exit(main())
