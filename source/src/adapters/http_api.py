# -*- coding: utf-8 -*-
"""
HTTP/JSON 适配器：把后端（core.BackendAPI）以本机 HTTP 接口暴露出来。

用途（进程内分层之外的"传输层预留"）：
    - 无界面运行：`python -m adapters.http_api --port 8788` 起一个纯后端服务，
      用 curl/Postman/浏览器就能建设备、启停、读写寄存器、保存恢复清单；
    - 将来要换 Web 前端或做远程操作时，前端直接调这套接口，后端一行不用改；
    - 自动化测试/脚本集成：不用拉起 tkinter 也能驱动设备。

接口：
    GET  /health              -> {"ok": true, ...}
    GET  /contract            -> 接口清单（方法、参数、事件主题）
    POST /rpc                 -> {"method": "devices.list", "params": {...}}
                                 成功: {"ok": true, "result": ...}
                                 失败: {"ok": false, "error": {"code":..., "message":...}}

注意：
    - 默认只监听 127.0.0.1（本机），不对外暴露；如需远程访问请自行加鉴权与防火墙策略；
    - 依赖标准库 http.server，不引入新依赖。
"""
import argparse
import json
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sim_logger import logger
from core.api import BackendAPI
from core.rpc import (INTERNAL_ERROR_MESSAGE, RpcError, describe, dispatch,
                      method_names)

MAX_BODY_BYTES = 4 * 1024 * 1024


def _read_chunked_body(rfile, max_bytes):
    """
    按 RFC 9112 逐块读取 Transfer-Encoding: chunked 请求体。

    curl -T、部分 HTTP 库默认用 chunked（不带 Content-Length），
    不支持的话这些客户端的合法请求会被误判为"空体"。

    :param max_bytes: 解压后总字节上限，超过抛 OverflowError
    :return: 拼接后的完整请求体 bytes
    :raises ValueError: 长度行非法、块后缺 CRLF、连接中途断开
    :raises OverflowError: 总长度超限
    """
    chunks = []
    total = 0
    while True:
        # 块长度行：十六进制数字，可带 ";扩展"，正常不会超过几十字节
        size_line = rfile.readline(256)
        if not size_line:
            raise ValueError('连接在块长度行处中断')
        size_text = size_line.strip().split(b';', 1)[0]
        try:
            size = int(size_text, 16)
        except ValueError:
            raise ValueError(f'块长度行解析失败: {size_line!r}')
        # int('-ff', 16) 能解析出负数：不拦这一手，下面的 total 检查会被绕过
        # （total 反而减小），且 rfile.read(负数) 等价于 read-all，会阻塞到对端
        # 断连，handler 线程被挂住
        if size < 0:
            raise ValueError(f'块长度为负: {size_line!r}')

        if size == 0:
            # 最后一块：读掉可选的 trailer，直到空行
            while True:
                line = rfile.readline(8192)
                if line in (b'\r\n', b'\n', b''):
                    break
            break

        total += size
        if total > max_bytes:
            raise OverflowError('chunked 请求体超过上限')
        chunk = rfile.read(size)
        if len(chunk) != size:
            raise ValueError('连接在块数据处中断')
        chunks.append(chunk)
        # 每块数据后必须跟 CRLF
        if rfile.read(2) != b'\r\n':
            raise ValueError('块数据后缺少 CRLF')

    return b''.join(chunks)


class _Handler(BaseHTTPRequestHandler):
    server_version = 'CM941Sim-Backend/1.0'
    api = None                      # 由 create_server 注入

    # ---------------------------------------------------------- 基础
    def log_message(self, fmt, *args):
        """默认会打到 stderr，这里改走统一日志（级别调 DEBUG 才输出，避免刷屏）"""
        logger.debug("HTTP %s - %s" % (self.address_string(), fmt % args))

    def _send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ---------------------------------------------------------- 路由
    def do_GET(self):
        # 与 do_POST 同口径兜底：后端在启停竞态中抛异常时，不能让 handler 线程
        # 抛栈崩掉（客户端只会看到连接被掐断，探活会误判服务挂掉），统一回 500
        try:
            self._do_get()
        except (BrokenPipeError, ConnectionResetError):
            pass        # 客户端中途断开，响应已无处可发
        except Exception as e:
            logger.error(f"HTTP 传输层异常: {type(e).__name__}: {e}\n{traceback.format_exc()}")
            try:
                self._send_json({'ok': False, 'error': {'code': 'internal_error',
                                                        'message': INTERNAL_ERROR_MESSAGE}}, 500)
            except Exception:
                pass

    def _do_get(self):
        path = self.path.split('?')[0].rstrip('/') or '/'
        if path in ('/', '/health'):
            stats = self.api.stats()
            self._send_json({'ok': True, 'service': 'CM941Sim backend',
                             'version': stats.get('version'), 'device_count': stats.get('device_count')})
        elif path == '/contract':
            self._send_json({'ok': True, 'result': describe(self.api)})
        elif path == '/devices':
            self._send_json({'ok': True, 'result': self.api.list_devices()})
        else:
            self._send_json({'ok': False, 'error': {'code': 'not_found',
                                                    'message': f'未知路径: {path}'}}, 404)

    def do_POST(self):
        # 整体兜底：传输层任何意外都不应让 handler 线程抛栈崩掉
        # （客户端只会看到连接被掐断），统一回 internal_error
        try:
            self._do_post()
        except (BrokenPipeError, ConnectionResetError):
            pass        # 客户端中途断开，响应已无处可发
        except Exception as e:
            # 与 core/rpc.py 同口径：响应里不回显内部异常文本（防信息泄漏），
            # 完整的类型/文本/堆栈只进日志
            logger.error(f"HTTP 传输层异常: {type(e).__name__}: {e}\n{traceback.format_exc()}")
            try:
                self._send_json({'ok': False, 'error': {'code': 'internal_error',
                                                        'message': INTERNAL_ERROR_MESSAGE}}, 500)
            except Exception:
                pass

    def _do_post(self):
        path = self.path.split('?')[0].rstrip('/') or '/'
        if path not in ('/rpc', '/'):
            self._send_json({'ok': False, 'error': {'code': 'not_found',
                                                    'message': f'未知路径: {path}'}}, 404)
            return

        # 两种请求体形式：chunked（curl -T 等）或 Content-Length
        transfer_encoding = (self.headers.get('Transfer-Encoding') or '').lower()
        if 'chunked' in transfer_encoding:
            try:
                body = _read_chunked_body(self.rfile, MAX_BODY_BYTES)
            except OverflowError:
                self._send_json({'ok': False, 'error': {'code': 'body_too_large',
                                                        'message': '请求体过大'}}, 413)
                return
            except ValueError as e:
                self._send_json({'ok': False, 'error': {'code': 'bad_chunked',
                                                        'message': f'chunked 编码解析失败: {e}'}}, 400)
                return
        else:
            try:
                length = int(self.headers.get('Content-Length') or 0)
            except ValueError:
                length = 0
            if length <= 0:
                self._send_json({'ok': False, 'error': {'code': 'empty_body',
                                                        'message': '请求体为空，应为 {"method": ..., "params": {...}}'}}, 400)
                return
            if length > MAX_BODY_BYTES:
                self._send_json({'ok': False, 'error': {'code': 'body_too_large',
                                                        'message': '请求体过大'}}, 413)
                return
            body = self.rfile.read(length)

        if not body:
            self._send_json({'ok': False, 'error': {'code': 'empty_body',
                                                    'message': '请求体为空，应为 {"method": ..., "params": {...}}'}}, 400)
            return

        try:
            request = json.loads(body.decode('utf-8'))
        except (ValueError, UnicodeDecodeError) as e:
            self._send_json({'ok': False, 'error': {'code': 'bad_json',
                                                    'message': f'JSON 解析失败: {e}'}}, 400)
            return

        # json.loads 对 [1,2]、"abc"、123 也能成功，但后面要按 dict 取字段，
        # 不拦这一手就会在 request.get 处抛 AttributeError 把 handler 线程打崩
        if not isinstance(request, dict):
            self._send_json({'ok': False, 'error': {'code': 'invalid_params',
                                                    'message': '请求体应为 JSON 对象: {"method": ..., "params": {...}}'}}, 400)
            return

        method = request.get('method')
        params = request.get('params') or {}
        if not isinstance(params, dict):
            self._send_json({'ok': False, 'error': {'code': 'invalid_params',
                                                    'message': 'params 字段应为 JSON 对象'}}, 400)
            return
        if not method:
            self._send_json({'ok': False, 'error': {'code': 'invalid_params',
                                                    'message': '缺少 method 字段'}}, 400)
            return

        try:
            result = dispatch(self.api, method, params)
        except RpcError as e:
            self._send_json({'ok': False, 'error': e.to_dict()}, 400)
            return
        except Exception as e:      # 兜底：传输层不应把后端异常直接抛出
            logger.error(f"接口调用内部错误（{method}）: {type(e).__name__}: {e}\n"
                         f"{traceback.format_exc()}")
            self._send_json({'ok': False, 'error': {'code': 'internal_error',
                                                    'message': INTERNAL_ERROR_MESSAGE}}, 500)
            return

        self._send_json({'ok': True, 'result': result})


def create_server(api=None, host='127.0.0.1', port=8788):
    """
    创建（但不启动）HTTP 服务；测试可直接用返回的 server 做端到端调用。

    :return: (server, api)
    """
    api = api or BackendAPI()

    handler = type('BoundHandler', (_Handler,), {'api': api})
    server = ThreadingHTTPServer((host, port), handler)
    return server, api


def serve_forever(api=None, host='127.0.0.1', port=8788):
    server, api = create_server(api, host, port)
    logger.info(f"后端 HTTP 接口已启动: http://{host}:{port}（POST /rpc，GET /contract）")
    print(f"CM941Sim 后端接口: http://{host}:{port}")
    print(f"接口清单:            http://{host}:{port}/contract")
    print(f"可用方法:            {', '.join(method_names())}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        logger.info("后端 HTTP 接口已停止")


def main(argv=None):
    parser = argparse.ArgumentParser(description='CM941Sim 后端 HTTP 接口（无界面运行）')
    parser.add_argument('--host', default='127.0.0.1', help='监听地址，默认仅本机')
    parser.add_argument('--port', type=int, default=8788, help='监听端口，默认 8788')
    args = parser.parse_args(argv)
    serve_forever(host=args.host, port=args.port)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
