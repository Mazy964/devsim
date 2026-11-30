# -*- coding: utf-8 -*-
"""
复测时"盯延时池"——只读模拟器日志的**尾部**,CPU 开销可忽略(不解析抓包、不起 scapy)。

为什么需要它：延时池一旦饱和，"发送率 ≈ 理论容量"，那一轮的吞吐/延迟/响应率**全部不可比**
（session28 实测池内服务 21~24ms，而 session27 只有 3.3~4.5ms；B 项 WARNING 当场报了 2 次）。
所以每轮开跑后**先看 60 秒**：平均服务是个位数 ms 才值得继续跑完。

用法（跑复测的机器上，另开一个窗口）：
    <CM941Sim>\\.venv\\Scripts\\python.exe source\\scripts\\diag\\watch_sim_pool.py          # 每 5s 一行
    ... watch_sim_pool.py 10                                                          # 每 10s
    ... watch_sim_pool.py 5 --log "D:\\其他\\cm941sim.log"
退出：Ctrl+C（只打印，不动任何东西；全程只读日志尾部 64KB）
"""
import argparse
import io
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
while not os.path.isdir(os.path.join(ROOT, 'src')) and os.path.dirname(ROOT) != ROOT:
    ROOT = os.path.dirname(ROOT)   # source/ 【S1 整理：脚本已搬进 verify/ diag/ 子目录】
DEFAULT_LOG = os.path.join(os.path.dirname(ROOT), 'Release', 'cm941sim.log')

TAIL_BYTES = 64 * 1024
RX_STAT = re.compile(r"\[([\d\-: ]+)\]\s*延时响应统计:.*?"
                     r"平均服务=([\d.]+)ms.*?发送率=([\d.]+)/s.*?"
                     r"理论容量=([\d.]+)/s")
RX_WARN = re.compile(r"\[([\d\-: ]+)\]\s*WARNING: (延时响应池.*)")
VERDICT = ((8.0, 'OK   可比'), (15.0, '注意 偏高'), (1e9, '不可比 先查主机负载'))


def tail_text(path):
    """只读文件尾部 64KB（日志可能很大；不整个读进来）"""
    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as f:
            if size > TAIL_BYTES:
                f.seek(size - TAIL_BYTES)
            return f.read().decode('utf-8', 'replace')
    except OSError as e:
        return '' if not os.path.exists(path) else '[读取失败: %s]' % e


def parse(text):
    stat = None
    for m in RX_STAT.finditer(text):
        stat = (m.group(1), float(m.group(2)), float(m.group(3)), float(m.group(4)))
    warns = [m.group(0) for m in RX_WARN.finditer(text)]
    return stat, warns


def main():
    ap = argparse.ArgumentParser(description='盯 CM941Sim 延时池（只读日志尾部）')
    ap.add_argument('interval', nargs='?', type=float, default=5.0, help='打印间隔秒，默认 5')
    ap.add_argument('--log', default=DEFAULT_LOG, help='模拟器日志路径，默认 Release\\cm941sim.log')
    args = ap.parse_args()

    # 行缓冲：这是"边跑边看"的工具，输出被缓冲就失去意义（管道/重定向下尤其明显）
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except Exception:                                    # noqa: BLE001
        pass

    print('盯: %s（每 %.0fs 一行；Ctrl+C 退出）' % (args.log, args.interval))
    print('判据: 平均服务 <8ms 可比 / 8~15ms 注意 / >=15ms 不可比（发送率贴理论容量也是不可比）')
    seen_warn = set()
    last_key = None
    try:
        while True:
            stat, warns = parse(tail_text(args.log))
            if stat is None:
                print('[%s] 还没有"延时响应统计"行（模拟器没起 / 设备还没应答）'
                      % time.strftime('%H:%M:%S'))
            else:
                ts, svc, rate, cap = stat
                if svc < VERDICT[0][0]:
                    verdict = VERDICT[0][1]
                elif svc < VERDICT[1][0]:
                    verdict = VERDICT[1][1]
                else:
                    verdict = VERDICT[2][1]
                util = (100.0 * rate / cap) if cap else 0.0
                if util >= 90.0:
                    verdict += '（发送率已贴容量 %.0f%%）' % util
                key = (ts, svc)
                if key != last_key:                 # 只在出现新统计行时打印，避免刷屏
                    last_key = key
                    print('[%s] 统计行 %s | 平均服务 %.2fms | 发送率 %.0f/s | 理论容量 %.0f/s (%.0f%%)'
                          ' => %s' % (time.strftime('%H:%M:%S'), ts.strip(), svc, rate, cap, util, verdict))
                for w in warns:
                    if w not in seen_warn:
                        seen_warn.add(w)
                        print('  !! ' + w[:150])
            time.sleep(max(0.5, args.interval))
    except KeyboardInterrupt:
        print('\n退出（共看到 %d 条延时池 WARNING）' % len(seen_warn))
    return 0


if __name__ == '__main__':
    sys.exit(main())
