# -*- coding: utf-8 -*-
"""032823 验证：**池满时是否回 NAK**（S78 新增行为）

流程
  0) 前置闸门：ARP 探网关。**不在线就直接退出**（避免把"板子没上电"错判成"NAK 没生效"）。
  1) 名字门控探测：4 个组合（组态名/乱起名字 × 带不带 option 50）⇒ 得出"哪种身份能拿到 OFFER"，
     并据此自动选择填池方式。
  2) 填池：
       · 若**乱起名字**也能拿地址 ⇒ 用合成身份 + option 50 依次申请池内地址（最多 `--fill-max` 个）
         —— 不用改组态就能把池填满；
       · 若是**名字门控**（只有组态名可用）⇒ 用 `Device0000..` 逐个 DISCOVER（受组态设备数限制）。
     只发 DISCOVER（不 REQUEST）⇒ 占用 offer_time=60s，自动失效、无需清理，也不进网关映射表。
  3) 判定：对拿不到 OFFER 的身份**重发 3 次**，看回应
       · DHCPNAK(type 6) ⇒ **PASS**（S78 生效）
       · 无回应        ⇒ 需要区分"池满但静默"（FAIL）与"名字不在组态"（须先修前置条件）
  4) 若始终没触发池满 ⇒ 打印"未触发"及触发办法（把组态 DHCP 池改小）。

⚠️ 收包纪律（今天踩过两次，别再犯）
  · 必须 `AsyncSniffer`；后台线程里 `sniff(timeout=X)` 的 X 是**总时长**，短超时会让线程提前退出 ⇒ 假阴性。
  · lfilter 只认 `sport==67 && BOOTP.op==2`，否则**自己发的上行包**会被当成网关应答
    （自发 DHCPREQUEST(type 3) 曾被误读成 NAK）。

用法：
    <python> verify_pool_nak.py --iface 以太网                 # 默认最多填 300 个
    <python> verify_pool_nak.py --iface 以太网 --fill-max 40   # 只填 40 个（快速冒烟）
"""
import argparse
import sys
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from scapy.all import (ARP, AsyncSniffer, BOOTP, DHCP, Ether, IP,  # noqa: E402
                       UDP, srp1, sendp)


def dev_mac(i):
    """capture114 实证：device i -> 00:00:5e:00:00:(i+1)"""
    return "00:00:5e:00:00:%02x" % (i + 1)


def synth_mac(k):
    """合成身份用（避开设备段 00:00:5e:00:00:xx）"""
    return "00:00:5e:00:99:%02x" % (k & 0xFF) if k < 256 else \
           "00:00:5e:00:%02x:%02x" % ((k >> 8) & 0xFF, k & 0xFF)


def inc_ip(ip, k):
    p = [int(x) for x in ip.split(".")]
    v = (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]
    v = (v + k) & 0xFFFFFFFF
    return "%d.%d.%d.%d" % ((v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)


# ⚠️ 突发灌池的**硬上限**（安全阀）
#   2026-10-03：用 1100 个并发 DISCOVER 灌池，跑完约 2 分钟后整块板子掉线（ARP/ping 全无应答、
#   75s 内也没有 gratuitous ARP ⇒ 一直没回来）。1100 个并发 DISCOVER 会让网关对每个候选地址做
#   冲突检测（mem_malloc + ARP 请求 + 挂进 dhcpd_ip_status 链表，100ms 定时器再整条遍历），
#   这正是 033523「大流量后卡死」的同族场景。
#   ⇒ 默认上限压到 150；要验 1024 池的池满回 NAK，请**把组态里的池改小**（例如 5 个地址），
#     用几十个包就能触发，不需要再冒这个险。
BURST_HARD_CAP = 150


def discover(mac, name, xid, want=None):
    opts = [("client_id", bytes([0]) + name.encode()), ("message-type", "discover"),
            ("param_req_list", [1, 3, 6, 15, 28, 51, 58, 59]),
            ("vendor_class_id", b"NIICADevice")]
    if want:
        opts.append(("requested_addr", want))
    opts.append("end")
    return (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") /
            IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67) /
            BOOTP(op=1, htype=1, hlen=6, xid=xid,
                  chaddr=bytes.fromhex(mac.replace(":", "")) + b"\x00" * 10) /
            DHCP(options=opts))


def gw_alive(iface, gw="10.10.10.2"):
    r = srp1(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=gw), iface=iface, timeout=2.5, verbose=False)
    return r[Ether].src if r is not None else None


class Cap(object):
    def __init__(self, iface):
        self.pkts = []
        self.sn = AsyncSniffer(iface=iface, store=False, prn=self.pkts.append,
                               lfilter=lambda p: p.haslayer(UDP) and p.haslayer(BOOTP) and
                                                 p[UDP].sport == 67 and p[BOOTP].op == 2)

    def start(self):
        self.sn.start()
        time.sleep(0.4)

    def stop(self):
        time.sleep(0.2)
        self.sn.stop()

    def clear(self):
        self.pkts[:] = []

    def find(self, xid, secs, mtype=None):
        t0 = time.time()
        while time.time() - t0 < secs:
            for p in list(self.pkts):
                if p[BOOTP].xid != xid:
                    continue
                mt = [o[1] for o in p[DHCP].options
                      if isinstance(o, tuple) and o[0] == "message-type"]
                mt = mt[0] if mt else None
                if mtype is not None and mt != mtype:
                    continue
                self.pkts.remove(p)
                return p, mt
            time.sleep(0.02)
        return None, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="以太网")
    ap.add_argument("--gw", default="10.10.10.2")
    ap.add_argument("--fill-max", type=int, default=300, help="最多填多少个地址")
    ap.add_argument("--burst", type=int, default=0,
                    help="突发灌池模式：一次灌 N 个 DISCOVER（不等应答），再集中收；"
                         "用于池子很大（如 1024）时赶在 tentative 60s 失效前把池填满。"
                         "⚠️ 硬上限 %d，且必须同时给 --i-know-the-risk" % BURST_HARD_CAP)
    ap.add_argument("--i-know-the-risk", action="store_true",
                    help="确认知道风险：突发灌池会给网关制造 1024 量级的并发冲突检测"
                         "（2026-10-03 实测把板子打挂过一次），过程中会每 100 包做一次健康检查")
    a = ap.parse_args()

    if a.burst and not a.i_know_the_risk:
        print("⛔ --burst 需要同时给 --i-know-the-risk：\n"
              "   2026-10-03 用 1100 个并发 DISCOVER 灌池，约 2 分钟后**整块板子掉线**\n"
              "   （ARP/ping 全无应答、75s 内无 gratuitous ARP ⇒ 一直没回来）。\n"
              "   建议先用小值验证（如 --burst 60），并在串口盯心跳。")
        return 4
    if a.burst > BURST_HARD_CAP:
        print("⛔ --burst %d 超过硬上限 %d（防再次打挂板子）" % (a.burst, BURST_HARD_CAP))
        return 4

    print("=" * 78)
    print("032823 验证：池满是否回 NAK（S78）  网卡=%s  网关=%s" % (a.iface, a.gw))
    print("=" * 78)

    # ---------------- 0) 前置闸门 ----------------
    mac_gw = gw_alive(a.iface, a.gw)
    if mac_gw is None:
        print("\n[0] ❌ **网关不在线**（ARP %s 无应答）⇒ 无法验证。" % a.gw)
        print("    请确认板子已上电、网线接好（若正在刷 v=S78，等上电后重跑）。")
        print("    ⚠️ 判读纪律：**板子不在线时，『无应答』什么也证明不了**（今天已因此误判过一次）。")
        return 2
    print("\n[0] 网关在线：ARP %s -> %s" % (a.gw, mac_gw))

    cap = Cap(a.iface)
    cap.start()
    try:
        # ---------------- 1) 名字门控探测 ----------------
        print("\n[1] 名字门控探测（决定填池方式）")
        variants = [("组态名 Device0000 + option50=10.10.10.6", dev_mac(0), "Device0000", "10.10.10.6"),
                    ("组态名 Device0000 不带 option50", dev_mac(0), "Device0000", None),
                    ("合成名 A2PROBE01 + option50=10.10.10.6", synth_mac(0), "A2PROBE01", "10.10.10.6"),
                    ("合成名 A2PROBE01 不带 option50", synth_mac(0), "A2PROBE01", None)]
        res = {}
        for k, (label, mac, nm, want) in enumerate(variants):
            cap.clear()
            xid = 0xB8000000 + k
            sendp(discover(mac, nm, xid, want), iface=a.iface, verbose=False)
            p, mt = cap.find(xid, 1.2)
            res[label] = p
            print("    %-38s -> %s" % (label, ("OFFER %s" % p[BOOTP].yiaddr) if p else "无应答"))

        cfg_ok = res[variants[0][0]] is not None or res[variants[1][0]] is not None
        synth_ok = res[variants[2][0]] is not None or res[variants[3][0]] is not None
        if not cfg_ok and not synth_ok:
            print("\n    ❌ 连组态名的合法 DISCOVER 都没 OFFER ⇒ **没有活性对照**，无法继续：")
            print("       要么板子上的 DHCP 服务没起（组态未下发），要么 DHCP 池为空。")
            return 3
        mode = "synth" if synth_ok else "cfg"
        print("    ⇒ 填池方式：%s（%s）"
              % ("合成身份 + option50（不必改组态）" if mode == "synth" else "组态身份 Device0000..",
                 "合成身份也能拿地址" if mode == "synth" else "**名字门控**：只有组态名可用"))

        # ---------------- 2) 填池 ----------------
        print("\n[2] 填池（只 DISCOVER，不 REQUEST ⇒ 60s 自动失效，不进映射表）")
        leased, failed_at = [], None
        if a.burst:
            # 突发模式：批次发送（每批 50 个 + 20ms 让出），最后集中收应答。
            # 用途：池子可能是 1024，顺序等应答会超过 tentative 的 60s 寿命。
            print("    突发模式：灌 %d 个 DISCOVER（批次 50 + 20ms 间隔）" % a.burst)
            base = res[variants[2][0]][BOOTP].yiaddr if res[variants[2][0]] is not None else \
                   (res[variants[3][0]][BOOTP].yiaddr if res[variants[3][0]] is not None else "10.10.10.4")
            print("    从 %s 起顺序申请（合成身份 + option50）" % base)
            sent = []
            last_reply_k = 0                      # 最近一次收到应答时的包序号（健康检查用）
            for k in range(a.burst):
                xid = 0xE0000000 + k
                mac, nm = synth_mac(k), "B%04d" % k
                want = inc_ip(base, k)
                sendp(discover(mac, nm, xid, want), iface=a.iface, verbose=False)
                sent.append((k, nm, mac, want, xid))
                if (k + 1) % 50 == 0:
                    time.sleep(0.02)
                    # ★ 在带内做健康检查：连着两批（100 包）一个应答都没有 ⇒ 网关很可能已被打挂，立刻停手。
                    #   （不能用 srp1 做 ARP：AsyncSniffer 已占用抓包通道，会拿不到应答）
                    if any(0xE0000000 <= p[BOOTP].xid < 0xE0000000 + k for p in cap.pkts):
                        last_reply_k = k
                    if (k + 1) >= 150 and (k - last_reply_k) >= 100:
                        print("\n    ⛔ **健康检查失败**：已发 %d 个，最近 100 个一个应答都没有 ⇒ 停止灌池！"
                              % (k + 1))
                        print("       这通常是板子已被打挂（2026-10-03 就是这么打挂的）。请立刻查串口/断电重启。")
                        return 5
            print("    已全部发出，集中收应答 8s ...")
            got = {}
            t0 = time.time()
            while time.time() - t0 < 8.0:
                for p in list(cap.pkts):
                    x = p[BOOTP].xid
                    if 0xE0000000 <= x < 0xE0000000 + a.burst and x not in got:
                        mt = [o[1] for o in p[DHCP].options
                              if isinstance(o, tuple) and o[0] == "message-type"]
                        got[x] = (mt[0] if mt else None, p[BOOTP].yiaddr)
                        cap.pkts.remove(p)
                time.sleep(0.05)
            n_off = sum(1 for v in got.values() if v[0] == 2)
            n_nak = sum(1 for v in got.values() if v[0] == 6)
            miss = [s for s in sent if s[4] not in got]
            print("    收到 OFFER %d 个，NAK %d 个，无应答 %d 个" % (n_off, n_nak, len(miss)))
            leased = [(s[1], s[2], got.get(s[4], (None, None))[1]) for s in sent if s[4] in got
                      and got[s[4]][0] == 2]
            if n_nak > 0:
                print("    ✅ 出现 NAK（第一个 xid=%s want=%s）⇒ 池满回 NAK 生效"
                      % (hex([k for k, v in got.items() if v[0] == 6][0]),
                         next((s[3] for s in sent if s[4] == [k for k, v in got.items() if v[0] == 6][0]), "?")))
                verdict = "PASS"
                print("\n[3] 判定\n    ✅ **PASS**：池满时回 DHCPNAK(type 6)")
                print("=" * 78)
                print("结论：%s" % verdict)
                return 0
            if miss:
                k, nm, mac, want, xid = miss[0]
                failed_at = (k, nm, mac, want)
                print("    第一个无应答：xid=%s want=%s（%s）" % (hex(xid), want, nm))
            else:
                print("    ⚠️ 全部 %d 个都拿到了应答 ⇒ 池还没满，请加大 --burst（如 1500）" % len(sent))
        elif mode == "synth":
            base = None
            for k in range(a.fill_max):
                mac = synth_mac(k)
                nm = "A2PROBE%04d" % k
                want = None if base is None else inc_ip(base, k)
                cap.clear()
                xid = 0xC0000000 + k
                sendp(discover(mac, nm, xid, want), iface=a.iface, verbose=False)
                p, mt = cap.find(xid, 1.0)
                if p is None:
                    failed_at = (k, nm, mac, want)
                    print("    #%d %-12s %s want=%s -> **无 OFFER**" % (k, nm, mac, want))
                    break
                if base is None:
                    base = p[BOOTP].yiaddr
                    print("    首个 OFFER = %s ⇒ 从该地址顺序申请" % base)
                leased.append((nm, mac, p[BOOTP].yiaddr))
                if (k + 1) % 25 == 0:
                    print("    已占用 %d 个（最新 %s）" % (len(leased), p[BOOTP].yiaddr))
        else:
            for i in range(a.fill_max):
                mac, nm = dev_mac(i), "Device%04d" % i
                cap.clear()
                xid = 0xC1000000 + i
                sendp(discover(mac, nm, xid), iface=a.iface, verbose=False)
                p, mt = cap.find(xid, 1.0)
                if p is None:
                    failed_at = (i, nm, mac, None)
                    print("    #%d %-12s -> **无 OFFER**" % (i, nm))
                    break
                leased.append((nm, mac, p[BOOTP].yiaddr))
                if (i + 1) % 25 == 0:
                    print("    已占用 %d 个" % len(leased))
        print("    合计拿到 OFFER：%d 个" % len(leased))

        # ---------------- 3) 判定 ----------------
        print("\n[3] 判定")
        if failed_at is None:
            print("    ⚠️ **没触发池满**（%d 个都给了 OFFER）⇒ 无法验证 NAK。" % len(leased))
            print("       触发办法：把组态里的 DHCP 池改小到比设备数少（例如只留 5 个地址）后重跑本脚本。")
            verdict = "SKIP(池未满)"
        else:
            k, nm, mac, want = failed_at
            hits = []
            for t in range(3):
                cap.clear()
                xid = 0xD0000000 + k * 4 + t
                sendp(discover(mac, nm, xid, want), iface=a.iface, verbose=False)
                p, mt = cap.find(xid, 1.5)
                hits.append(mt)
            print("    失败身份 #%d %s / %s 重发 3 次，回应 message-type = %s" % (k, nm, mac, hits))
            if any(h == 6 for h in hits):
                print("    ✅ **PASS**：收到 DHCPNAK(type 6) ⇒ S78「池满回 NAK」已入编生效")
                verdict = "PASS"
            elif all(h is None for h in hits):
                print("    ❌ **FAIL**：仍然完全静默。两种可能，请配合串口区分：")
                print("       ① 板子上不是 v=S78（心跳 v= 不是 S78）；")
                print("       ② 是『名字不在组态』，不是池满（看串口有没有 offer-poolfull / offer-noaddr）。")
                verdict = "FAIL"
            else:
                print("    ⚠️ 回应不稳定（%s）⇒ 看串口 + 抓包再定" % hits)
                verdict = "UNCLEAR"

        print("\n[4] 本次占用 %d 个 tentatives（未 REQUEST ⇒ 60s 后自动失效，无需清理）" % len(leased))
        print("=" * 78)
        print("结论：%s" % verdict)
        return 0 if verdict == "PASS" else 1
    finally:
        cap.stop()


if __name__ == "__main__":
    sys.exit(main())
