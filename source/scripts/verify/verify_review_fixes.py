"""Claude 第五轮复审修复项的"活路径"验证（修正版）。

覆盖：启动路径补 IP、#2 无连接导出 XML、#3 响应延迟（创建/修改两条入口 + 运行时）、
      #4 注入拒绝、#11 read_memory 负地址、#12 device_store .bak 回退（走真实保存/读取）。
需要管理员 + 网卡（只用 10.10.12.x 静态段与虚拟 DHCP 设备）。
"""
import os
import socket
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
while not os.path.isdir(os.path.join(ROOT, 'src')) and os.path.dirname(ROOT) != ROOT:
    ROOT = os.path.dirname(ROOT)   # source/ 【S1 整理：脚本已搬进 verify/ diag/ 子目录】
SRC = os.path.join(ROOT, 'src')
sys.path.insert(0, SRC)

from core.api import BackendAPI          # noqa: E402

FAILED = []


def line(ok, text):
    if not ok:
        FAILED.append(text)
    print(('  [OK] ' if ok else '  [!!] ') + text, flush=True)


def modbus_read(addr, port, timeout=3.0):
    request = struct.pack('>HHHBBHH', 1, 0, 6, 1, 3, 0, 1)
    with socket.create_connection((addr, port), timeout=timeout) as sock:
        sock.sendall(request)
        return sock.recv(256)


def main():
    tmp = tempfile.mkdtemp(prefix='cm941_verify_')
    api = BackendAPI(interface_provider=lambda: '以太网')
    api.set_interface_provider(lambda: '以太网')
    xml_in = os.path.join(ROOT, 'xml文件信息', '附件2-XML文件示例', 'SAMPLE-1.xml')

    # --- #12 device_store：走真实"保存两次 → 主文件损坏 → 读回" -----------------
    store = os.path.join(tmp, 'devices.json')
    api.create_static_device(addr='10.10.12.10', port=505, name='PersistA', interface='以太网')
    api.save_devices(store)
    api.save_devices(store)                     # 第二次：主文件轮转成 .bak
    with open(store, 'w', encoding='utf-8') as fh:
        fh.write('{ 坏文件')
    payload, warnings = api.load_devices(store)
    got = len((payload or {}).get('devices') or [])
    line(os.path.exists(store + '.bak') and got == 1,
         f'#12 主文件损坏后从 .bak 回退读到 {got} 台；告警: ' + '; '.join(w[:70] for w in warnings))

    # --- #2 export_to_xml：设备**在运行但没有客户端连接**时导出（无连接路径）----
    xml_out = os.path.join(tmp, 'out.xml')
    try:
        cfg = api.import_device_config_from_xml(xml_in)
        created = api.create_dhcp_device(name='VerifyDHCP', interface='以太网', port=502,
                                         mac='00:00:5E:00:53:99', xml_config=cfg)
        dev_id = created['device_id'] if isinstance(created, dict) else created.device_id
        api.start_device(dev_id)                # 虚拟设备：不占真实 IP
        instance = api.get_device(dev_id)
        conns = (instance or {}).get('connected_clients') or []
        api.export_device_to_xml(dev_id, xml_out)
        with open(xml_out, encoding='utf-8') as fh:
            text = fh.read()
        attrs = text.count('<NIICAAttribute')      # 注意：标签名是 NIICAAttribute（区分大小写）
        line(not conns and len(text) > 1500 and attrs > 0,
             f'#2 运行中且无客户端连接({len(conns)} 个)导出 XML：{len(text)} 字节，'
             f'<NIICAAttribute> 节点 {attrs} 个（修好前是空壳）')
        api.stop_device(dev_id)
        api.delete_device(dev_id)
    except Exception as exc:                     # noqa: BLE001
        line(False, f'#2 导出路径异常: {type(exc).__name__}: {exc}')

    # --- #11 read_memory 负地址 / #4 注入 --------------------------------------
    dev_id = api.list_devices()[0]['device_id']
    try:
        api.read_memory(dev_id, 'holdreg', -1, 1)
        line(False, '#11 read_memory(start=-1) 没报错（应 ValueError）')
    except ValueError as exc:
        line(True, f'#11 read_memory(start=-1) → ValueError: {exc}')

    r1 = api.interface_uses_dhcp("以太网'; calc; '")
    line(r1 is None, f'#4 interface_uses_dhcp(注入名) → {r1!r}（None=拒绝）')
    r2 = api.add_ip_to_interface('以太网', "10.0.0.1'; calc; '", '255.255.0.0')
    line(r2 is False, f'#4 add_ip_to_interface(注入 IP) → {r2!r}（False=拒绝）')

    # --- #3 响应延迟：创建入口必须拒绝越界 ------------------------------------
    for bad in (-5, 999, 'abc'):
        try:
            api.create_static_device(addr='10.10.99.9', port=509, response_delay=bad)
            line(False, f'#3 create_static_device(response_delay={bad!r}) 没报错')
        except ValueError as exc:
            line(True, f'#3 创建入口拒绝 {bad!r}: {exc}')

    # --- #3 修改入口（rpc device.update 走这条）必须同样拒绝 -------------------
    addr, port = '10.10.12.10', 502
    api.create_static_device(addr=addr, port=port, name='VerifyStatic',
                             interface='以太网', response_delay=0.01)
    dev_id = f'{addr}:{port}'
    for bad in (-5, 999):
        try:
            api.update_device_info(dev_id, response_delay=bad)
            line(False, f'#3 update_device_info({bad}) 没报错（应 ValueError）')
        except ValueError as exc:
            line(True, f'#3 修改入口拒绝 {bad}: {exc}')

    # --- #3 运行时：正的延迟要真的生效（读回延迟 ≥ 设定值） --------------------
    api.update_device_info(dev_id, response_delay=1.0)
    api.start_device(dev_id)
    import time
    begin = time.time()
    try:
        resp = modbus_read(addr, port, timeout=5.0)
        elapsed = time.time() - begin
        ok = len(resp) >= 11 and resp[7] == 3 and elapsed >= 0.8
        line(ok, f'#3 运行中设 1.0s 延迟：读回 {"OK" if resp else "空"}，'
                 f'耗时 {elapsed:.2f}s（应 ≥1s）')
    except Exception as exc:                     # noqa: BLE001
        line(False, f'#3 带延迟读取异常: {type(exc).__name__}: {exc}')
    running = api.is_device_running(dev_id)
    api.stop_device(dev_id)
    api.delete_device(dev_id)
    line(running, f'#3 带延迟的设备状态正常: 运行中={running}')

    try:
        api.stop_runtime()
    except Exception:                            # noqa: BLE001
        pass
    print(('  结论: 全部通过' if not FAILED else f'  结论: {len(FAILED)} 项未通过'), flush=True)
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
