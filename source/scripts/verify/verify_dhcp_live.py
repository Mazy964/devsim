"""第五轮复审 #2/#5/#6 的真机验证：DHCP 虚拟设备拿到真实租约后的整条链路。

链路：XML 模板 → 建 1 台 DHCP 虚拟设备 → 启动 → **从被测网关(CM941)取到真实租约** →
      TCP 连上去读 Modbus → **带连接导出 XML**（#2 的另一半分支）→ 粘包合并窗口（#5，顺手量）→
      RST 断开后连接是否被清理 → 停止/删除。

需要：管理员 + `以太网`（10.10.6.66/8，网段内有 CM941 DHCP 服务器 10.10.10.2）。
取不到租约时打印 SKIP 并以 0 退出（不误报失败）。
用法：.venv\\Scripts\\python.exe -u scripts\\verify\\verify_dhcp_live.py [网卡名]
"""
import os
import socket
import struct
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
while not os.path.isdir(os.path.join(ROOT, 'src')) and os.path.dirname(ROOT) != ROOT:
    ROOT = os.path.dirname(ROOT)   # source/ 【S1 整理：脚本已搬进 verify/ diag/ 子目录】
sys.path.insert(0, os.path.join(ROOT, 'src'))

from core.api import BackendAPI          # noqa: E402

FAILED = []
IFACE = sys.argv[1] if len(sys.argv) > 1 else '以太网'


def check(ok, text):
    if not ok:
        FAILED.append(text)
    print(('  [OK] ' if ok else '  [!!] ') + text, flush=True)


def modbus_request(txn=1, fc=3, start=0, count=1):
    return struct.pack('>HHHBBHH', txn, 0, 6, 1, fc, start, count)


def main():
    tmp = tempfile.mkdtemp(prefix='cm941_dhcplive_')
    api = BackendAPI(interface_provider=lambda: IFACE)
    api.set_interface_provider(lambda: IFACE)
    xml_in = os.path.join(ROOT, 'xml文件信息', '附件2-XML文件示例', 'SAMPLE-1.xml')
    cfg = api.import_device_config_from_xml(xml_in)
    mac = '00:00:5E:00:53:%02X' % (int(time.time()) % 200 + 20)

    created = api.create_dhcp_device(name='LiveDHCP', interface=IFACE, port=502,
                                     mac=mac, lease_time=3600, xml_config=cfg)
    dev_id = created['device_id'] if isinstance(created, dict) else created.device_id
    print(f'  已建设备 {dev_id}', flush=True)

    try:
        api.start_device(dev_id)
        lease_ip = None
        deadline = time.time() + 45
        while time.time() < deadline:
            api.refresh_statuses()
            snapshot = api.get_device(dev_id) or {}
            lease_ip = snapshot.get('ip')
            if lease_ip:
                break
            time.sleep(1.0)
        if not lease_ip:
            print('  [SKIP] 45 秒内没取到 DHCP 租约（被测网关没在线/池满？）——跳过后续验证', flush=True)
            return 0
        print(f'  租约 IP = {lease_ip}（来自网段内的 DHCP 服务器）', flush=True)

        # 刚拿到租约时 ARP 还没热，直接连会超时：先 ping 一次把 ARP 表填上再连
        # （实测：ping 后 connect 0.07s 通；不 ping 直接连会 timeout）
        import subprocess
        subprocess.run(['ping', '-n', '2', lease_ip], capture_output=True)
        time.sleep(0.5)
        arp = subprocess.run(['arp', '-a', lease_ip], capture_output=True, text=True,
                             encoding='gbk', errors='ignore').stdout
        arp_line = next((l.strip() for l in arp.splitlines() if lease_ip in l), '(无 ARP 条目)')
        print(f'  ARP: {arp_line} / 设备 MAC {mac}', flush=True)

        # --- 真连一次 Modbus（虚拟设备的 TCP 由 scapy 伪造；ARP 通了才连得上）---
        try:
            with socket.create_connection((lease_ip, 502), timeout=6.0) as sock:
                sock.sendall(modbus_request(1))
                first = sock.recv(256)
            ok = len(first) >= 11 and first[7] == 3
            check(ok, f'虚拟设备真连读 Modbus：{lease_ip}:502 → {len(first)} 字节'
                      f'（FC3 值={struct.unpack(">H", first[9:11])[0] if ok else "N/A"}）')
        except Exception as exc:                     # noqa: BLE001
            check(False, f'虚拟设备真连失败: {type(exc).__name__}: {exc}')

        # --- #2 带连接导出 XML（与"无连接"是两条分支） --------------------------
        sock = socket.create_connection((lease_ip, 502), timeout=5.0)
        try:
            sock.sendall(modbus_request(1))
            sock.recv(256)                            # 确保设备已建立这条连接
            time.sleep(0.5)
            api.refresh_statuses()                    # 不刷新的话 connected_clients 还是旧的
            snapshot = api.get_device(dev_id) or {}
            conns = snapshot.get('connected_clients') or []
            xml_out = os.path.join(tmp, 'live.xml')
            api.export_device_to_xml(dev_id, xml_out)
            with open(xml_out, encoding='utf-8') as fh:
                text = fh.read()
            attrs = text.count('<NIICAAttribute')
            check(len(conns) > 0 and attrs > 0,
                  f'#2 带 {len(conns)} 个连接导出 XML：{len(text)} 字节、'
                  f'{attrs} 个 <NIICAAttribute>（空壳会是 0）')

            # --- #5 粘包合并窗口（顺手量，非专项验收；无 GUI/rpc 入口，只能直接设）---
            try:
                instance = api._require_device(dev_id).server_instance
                instance.set_timesticky(0.4)
                sock.sendall(modbus_request(11) + modbus_request(12))
                time.sleep(0.6)
                merged = sock.recv(4096)
                both = b'\x00\x0b' in merged and b'\x00\x0c' in merged
                check(both and len(merged) >= 22,
                      f'#5 粘包窗口 0.4s：一次 recv 收到 {len(merged)} 字节，'
                      f'两个请求(事务号 11/12)的响应{"都在同一包内" if both else "未合并"}')
                instance.set_timesticky(0.0)
            except Exception as exc:                 # noqa: BLE001
                check(False, f'#5 粘包验证异常: {type(exc).__name__}: {exc}')
        finally:
            # --- RST 断开：设备应把这条连接清掉，不留死连接 -------------------
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                struct.pack('ii', 1, 0))   # 0 秒 linger → 发 RST
            except OSError:
                pass
            sock.close()
        time.sleep(2.0)
        api.refresh_statuses()
        left = (api.get_device(dev_id) or {}).get('connected_clients') or []
        check(len(left) == 0, f'RST 断开后残留连接数 = {len(left)}（应为 0）')
    finally:
        try:
            api.stop_device(dev_id)
            api.delete_device(dev_id)
            api.cleanup_added_ips()
            api.stop_runtime()
        except Exception:                            # noqa: BLE001
            pass

    print(('  结论: 全部通过' if not FAILED else f'  结论: {len(FAILED)} 项未通过'), flush=True)
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
