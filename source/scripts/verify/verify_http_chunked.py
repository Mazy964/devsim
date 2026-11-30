"""第五轮复审 #7 的端到端验证：HTTP 适配器的 chunked 处理（真实起服务、真实发字节）。

覆盖：
  - 正常 Content-Length POST /rpc              → 应 200 且 ok
  - 正常 chunked POST                          → 应 200（第二轮的 chunked 支持）
  - **负数块长度**（`-ff`，int('-ff',16) 合法）→ 应 400 且 code=bad_chunked（修好前会 read(负数) 挂线程）
  - 顶层不是对象的 JSON body                   → 应 invalid_params
  - GET /contract                              → 应 200
  - GET 不存在的路径                           → 应 404

不需要网卡、不需要管理员。退出码即结论。
用法：.venv\\Scripts\\python.exe -u scripts\\verify\\verify_http_chunked.py
"""
import json
import os
import socket
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
while not os.path.isdir(os.path.join(ROOT, 'src')) and os.path.dirname(ROOT) != ROOT:
    ROOT = os.path.dirname(ROOT)   # source/ 【S1 整理：脚本已搬进 verify/ diag/ 子目录】
sys.path.insert(0, os.path.join(ROOT, 'src'))

FAILED = []


def check(ok, text):
    if not ok:
        FAILED.append(text)
    print(('  [OK] ' if ok else '  [!!] ') + text, flush=True)


def read_response(sock):
    """读一个完整 HTTP 响应：按 Content-Length 收全，返回 (状态码, 正文文本)"""
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, body = data.partition(b'\r\n\r\n')
    try:
        status = int(head.split(b' ')[1])
    except (IndexError, ValueError):
        return 0, data.decode('utf-8', 'replace')
    length = None
    for line in head.split(b'\r\n'):
        if line.lower().startswith(b'content-length:'):
            length = int(line.split(b':')[1].strip())
    if length is not None:
        while len(body) < length:
            chunk = sock.recv(4096)
            if not chunk:
                break
            body += chunk
    return status, body.decode('utf-8', 'replace')


def request(port, raw, timeout=5.0):
    with socket.create_connection(('127.0.0.1', port), timeout=timeout) as sock:
        sock.sendall(raw)
        return read_response(sock)


def post_body(obj):
    body = json.dumps(obj).encode('utf-8')
    return (b'POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n'
            b'Content-Type: application/json\r\n'
            b'Content-Length: ' + str(len(body)).encode() + b'\r\n'
            b'Connection: close\r\n\r\n' + body)


def post_chunked(body_bytes, chunk_header=b'%x'):
    size = (chunk_header % len(body_bytes)) if isinstance(chunk_header, bytes) else chunk_header
    return (b'POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n'
            b'Content-Type: application/json\r\n'
            b'Transfer-Encoding: chunked\r\n'
            b'Connection: close\r\n\r\n' + size + b'\r\n' + body_bytes + b'\r\n0\r\n\r\n')


def main():
    from adapters.http_api import create_server

    port = 18788
    server, _api = create_server(host='127.0.0.1', port=port)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f'  HTTP 适配器已起在 127.0.0.1:{port}', flush=True)
    body = json.dumps({'method': 'system.info', 'params': {}}).encode('utf-8')

    try:
        status, text = request(port, post_body({'method': 'system.info', 'params': {}}))
        check(status == 200 and '"ok": true' in text.replace('"ok":true', '"ok": true'),
              f'Content-Length POST /rpc → {status}（{text[:80]}）')

        status, text = request(port, post_chunked(body))
        check(status == 200 and '"ok"' in text,
              f'chunked POST /rpc → {status}（支持分块）')

        weird = (b'POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                 b'Content-Type: application/json\r\n'
                 b'Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n'
                 b'-ff\r\n' + body + b'\r\n0\r\n\r\n')
        status, text = request(port, weird)
        check(status == 400 and 'bad_chunked' in text,
              f'负数块长度(-ff) → {status}（{text[:90]}）')

        status, text = request(port, post_body([1, 2, 3]))
        check('invalid_params' in text or status == 400,
              f'顶层非对象的 body → {status}（{text[:90]}）')

        status, text = request(port, b'GET /contract HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
        check(status == 200 and 'method' in text, f'GET /contract → {status}')

        status, text = request(port, b'GET /nope HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
        check(status == 404, f'GET /nope → {status}（应 404）')
    finally:
        server.shutdown()
        server.server_close()

    print(('  结论: 全部通过' if not FAILED else f'  结论: {len(FAILED)} 项未通过'), flush=True)
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
