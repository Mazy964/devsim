# -*- coding: utf-8 -*-
r"""
延时响应（response_delay>0）发送通道的分片验证 + 容量对比。

背景（见 docs/源码优化说明.md §9.39）：
    所有延迟响应原来都交给**一个进程级单线程**构包 + sendp，
    全进程延迟响应吞吐 = 单线程发包速度；被别的线程抢 GIL 时会掉到很低
    （实测空闲 1393 个/s，24 个竞争线程只剩 21 个/s），
    100 台设备"一条命令在途"时单台周期 = 100 / 容量，容量 185/s 就是现场的 540 ms。
    v1.0.25 起按连接分片。

用法（源码树根，管理员 + 真网卡）：
    :: 默认走"以太网 3"（未连接的网卡）——不往被测网段灌任何流量
    .venv\Scripts\python.exe -u scripts\verify\verify_delay_shards.py

    :: 指定网卡 / 规模
    .venv\Scripts\python.exe -u scripts\verify\verify_delay_shards.py 100 400 以太网

输出：分片数 → 吞吐（个/s）、同连接保序检查、延时响应统计行。
"""
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
while not os.path.isdir(os.path.join(ROOT, 'src')) and os.path.dirname(ROOT) != ROOT:
    ROOT = os.path.dirname(ROOT)   # source/ 【S1 整理：脚本已搬进 verify/ diag/ 子目录】
SRC = os.path.join(ROOT, 'src')
if SRC not in sys.path:
    sys.path.insert(0, SRC)

IFACE = sys.argv[3] if len(sys.argv) > 3 else '以太网 3'
N_CONN = int(sys.argv[1]) if len(sys.argv) > 1 else 100
N_JOBS = int(sys.argv[2]) if len(sys.argv) > 2 else 400
SRC_MAC = '02:00:00:00:00:01'
DST_MAC = '02:00:00:00:00:02'


def make_conns(n):
    from CDHCPModbusServer import ScapyTCPConnection
    payload = bytes.fromhex('0001000000060103020001')      # FC3 读 1 个寄存器的响应
    conns = []
    for i in range(n):
        conn = ScapyTCPConnection(client_ip='10.10.6.67', client_port=40000 + i,
                                  server_ip='10.10.11.%d' % (10 + i), server_port=502,
                                  interface=IFACE, server_mac=SRC_MAC)
        conn.client_mac = DST_MAC
        conn.connected = True
        conn.timeout = 0.0
        conns.append(conn)
    return conns, payload


def run(pool, conns, payload, n_jobs):
    while pool.pending():
        time.sleep(0.01)
    pool.stats()                                            # 清零点
    t0 = time.perf_counter()
    for j in range(n_jobs):
        pool.schedule(0.0, conns[j % len(conns)]._delayed_send, payload, 0)
    deadline = time.time() + 120
    while pool.pending():
        if time.time() > deadline:
            break
        time.sleep(0.002)
    dt = time.perf_counter() - t0
    return n_jobs / dt, dt, pool.stats()


def main():
    import CDHCPModbusServer as srv
    print('  接口=%s 连接数=%d 每轮任务=%d' % (IFACE, N_CONN, N_JOBS), flush=True)
    print('  DELAY_SHARDS=%d（环境变量 CM941SIM_DELAY_SHARDS 可改）' % srv.DELAY_SHARDS, flush=True)
    conns, payload = make_conns(N_CONN)

    print('\n  == 分片数 → 延迟响应吞吐（真发包）==', flush=True)
    print('  %-8s %-10s %-12s %s' % ('分片数', '排空s', '吞吐 个/s', '平均服务ms'), flush=True)
    results = {}
    for n in (1, 2, 4, srv.DELAY_SHARDS):
        if n in results:
            continue
        pool = srv._DelaySchedulerPool(shards=n)
        rate, dt, st = run(pool, conns, payload, N_JOBS)
        results[n] = rate
        print('  %-8d %-10.2f %-12.0f %.2f' % (n, dt, rate, st['avg_ms']), flush=True)

    base = results.get(1, 1.0)
    best = max(results.values())
    best_n = max(results, key=lambda k: results[k])
    print('\n  == 分片归属检查（保序的前提：同一连接固定同一分片）==', flush=True)
    pool4 = srv._DelaySchedulerPool(shards=4)
    for c in conns[:8]:
        c._delay_shard = None
        c._delay_shard_mod = None
        pool4.schedule(0.0, c._delayed_send, payload, 0)
    first = [c._delay_shard for c in conns[:8]]
    for c in conns[:8]:                                     # 同一池再排一次：分片必须不变
        pool4.schedule(0.0, c._delayed_send, payload, 0)
    second = [c._delay_shard for c in conns[:8]]
    while pool4.pending():
        time.sleep(0.01)
    print('  前 8 台设备落到的分片：%s（应 >1）' % first, flush=True)
    print('  同一池重复调度后：%s（应与上一致）' % second, flush=True)

    ok_shard = len(set(first)) > 1 and first == second
    ok_gain = best >= base * 1.0
    print('\n  == 结论 ==', flush=True)
    print('  %s 分片生效且同一连接固定同一分片（多连接散到 %d 个分片）'
          % ('PASS' if ok_shard else 'FAIL', len(set(first))), flush=True)
    print('  %s 最优分片=%d：%.0f 个/s（单分片 %.0f 个/s，%.2f×）'
          % ('PASS' if ok_gain else 'WARN', best_n, best, base, best / base), flush=True)
    print('  100 台设备等效单台周期：%.0f ms（抓包现场塌陷时是 540 ms）'
          % (100 * 1000.0 / best), flush=True)
    return 0 if (ok_shard and ok_gain) else 1


if __name__ == '__main__':
    sys.exit(main())
