# -*- coding: utf-8 -*-
"""
传输层接口契约（前端 <-> 后端 的"接口"定义）

前后端分层的关键：**前端可以换（tkinter / Web / 命令行），接口不变**。
本模块把 BackendAPI 的能力登记成一张"方法表"，任何传输方式（进程内调用、
HTTP/JSON、将来的 WebSocket）都只是把 {方法名, 参数} 送进来、把结果送回去：

    from core.api import BackendAPI
    from core.rpc import dispatch, describe

    api = BackendAPI(...)
    dispatch(api, 'devices.create_static', {'addr': '192.168.1.10', 'port': 502})
    dispatch(api, 'devices.list', {})

约定：
    - 参数与返回值必须是 **JSON 可序列化**的（不传 DeviceInfo 对象，只传 device_id）；
    - 方法名用 `域.动作` 形式；未知方法 / 参数缺失 / 业务异常都会抛出 RpcError，
      由传输层翻译成错误响应，不会把后端内部异常直接抛给前端；
    - `describe()` 返回机器可读的接口清单，HTTP 的 GET /contract 直接输出它，
      也可以用来生成文档或给前端做能力探测。

错误码约定（一律字符串码，客户端只需按一种类型处理）：
    - 'unknown_method' / 'invalid_params' / 'internal_error'；
    - 'not_found' 表示"资源不存在"，由消息里含"不存在"的 ValueError 映射而来；
    - 'no_saved_config' 表示"没有可恢复的设备配置"（persistence.restore 专用）；
    - internal_error 不回显内部异常文本（防信息泄漏），完整堆栈只写日志。
"""
import traceback

from sim_logger import logger


# 内部错误的统一对外文案：core/rpc.py 与 adapters/http_api.py 共用同一份，
# 避免两个传输层各写一句导致口径漂移；真正的异常类型/文本/堆栈只进日志。
INTERNAL_ERROR_MESSAGE = '内部错误，详见日志'


class RpcError(Exception):
    """接口层统一异常（传输层据此返回错误信息）"""

    def __init__(self, code, message, detail=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail

    def to_dict(self):
        data = {'code': self.code, 'message': self.message}
        if self.detail:
            data['detail'] = self.detail
        return data


# --------------------------------------------------------------------- 方法表
def _devices_create_static(api, params):
    device = api.create_static_device(
        addr=_require(params, 'addr'),
        port=_require(params, 'port'),
        name=params.get('name'),
        memory_config=params.get('memory_config'),
        interface=params.get('interface'),
        response_delay=params.get('response_delay', 0.01),
        subnet_mask=params.get('subnet_mask', '255.255.255.0'),
    )
    return api.get_device(device.device_id)


def _devices_create_dhcp(api, params):
    device = api.create_dhcp_device(
        name=_require(params, 'name'),
        interface=params.get('interface'),
        port=params.get('port', 502),
        mac=params.get('mac'),
        lease_time=params.get('lease_time', 86400),
        renew_mode=params.get('renew_mode', 'protocol'),
        response_delay=params.get('response_delay', 0.01),
        xml_config=params.get('xml_config'),
        memory_config=params.get('memory_config'),
    )
    return api.get_device(device.device_id)


def _memory_read(api, params):
    return api.read_memory(_require(params, 'device_id'), _require(params, 'mem_type'),
                           params.get('start', 0), params.get('count', 1))


def _memory_write(api, params):
    api.write_memory(_require(params, 'device_id'), _require(params, 'mem_type'),
                     _require(params, 'start'), _require(params, 'values'))
    return {'ok': True}


def _memory_set_change_mode(api, params):
    params = dict(params)
    device_id = _require(params, 'device_id')
    mem_type = _require(params, 'mem_type')
    mode = _require(params, 'mode')
    extra = {k: v for k, v in params.items() if k not in ('device_id', 'mem_type', 'mode')}
    api.set_change_mode(device_id, mem_type, mode, **extra)
    return api.get_device(device_id)


def _memory_set_register_config(api, params):
    api.set_register_config(_require(params, 'device_id'), _require(params, 'mem_type'),
                            _require(params, 'address'), _require(params, 'config'))
    return {'ok': True}


def _memory_update_config(api, params):
    return api.update_memory_config(_require(params, 'device_id'), _require(params, 'mem_type'),
                                    _require(params, 'config'),
                                    apply=params.get('apply', True))


def _memory_set_register_configs(api, params):
    return api.set_register_configs(_require(params, 'device_id'), _require(params, 'mem_type'),
                                    _require(params, 'configs'))


def _memory_add_registers(api, params):
    return api.add_memory_registers(_require(params, 'device_id'), _require(params, 'mem_type'),
                                    _require(params, 'start_addr'), _require(params, 'num'))


def _memory_delete_registers(api, params):
    return api.delete_memory_registers(_require(params, 'device_id'), _require(params, 'mem_type'),
                                       _require(params, 'addresses'))


def _memory_get_config(api, params):
    device_id = _require(params, 'device_id')
    return {'mem_type': params.get('mem_type'),
            'config': api.get_memory_config(device_id, params.get('mem_type')),
            'register_configs': api.get_register_configs(device_id, params.get('mem_type')),
            'address_maps': api.get_address_maps(device_id, params.get('mem_type'))}


def _persistence_restore(api, params):
    if 'payload' in params and params['payload'] is not None:
        payload = params['payload']
    else:
        payload, _warnings = api.load_devices(params.get('path'))
        if not payload:
            raise RpcError('no_saved_config', '没有可恢复的设备配置')
    return api.restore_devices(payload)


# 方法名 -> (实现, 说明, 参数说明)
METHODS = {
    'system.info': (lambda api, params: api.stats(), '后端版本、运行时长、设备数、日志/配置路径', {}),
    'system.contract': (lambda api, params: describe(api), '返回本接口清单', {}),
    'system.refresh': (lambda api, params: {'changed': api.refresh_statuses()},
                       '刷新所有设备状态，返回状态发生变化的设备 ID', {}),
    'system.cleanup_ips': (lambda api, params: {'removed': api.cleanup_added_ips()},
                           '移除所有由后端添加到网卡上的 IP（退出前调用），返回移除数量', {}),
    'system.interface_dhcp': (lambda api, params: {
        'dhcp': api.interface_uses_dhcp(_require(params, 'interface'))},
        '该网卡的地址是否由 DHCP 获取（静态设备模式前必须提醒：加 IP 会把租约地址顶掉）',
        {'interface': 'str'}),

    'devices.list': (lambda api, params: api.list_devices(), '列出所有设备及其状态快照', {}),
    'devices.get': (lambda api, params: api.get_device(_require(params, 'device_id')),
                    '查询单台设备', {'device_id': 'str'}),
    'devices.create_static': (_devices_create_static, '创建静态IP设备（不启动）',
                              {'addr': 'str', 'port': 'int', 'name?': 'str',
                               'memory_config?': 'dict', 'subnet_mask?': 'str'}),
    'devices.create_dhcp': (_devices_create_dhcp, '创建DHCP设备（不启动）',
                            {'name': 'str', 'port?': 'int', 'mac?': 'str', 'lease_time?': 'int',
                             'renew_mode?': "'protocol'|'config'", 'xml_config?': 'dict'}),
    'devices.start': (lambda api, params: api.start_device(_require(params, 'device_id')),
                      '启动设备', {'device_id': 'str'}),
    'devices.stop': (lambda api, params: api.stop_device(_require(params, 'device_id')),
                     '停止设备', {'device_id': 'str'}),
    'devices.delete': (lambda api, params: api.delete_device(_require(params, 'device_id')),
                       '删除设备', {'device_id': 'str'}),
    'devices.start_all': (lambda api, params: {'started': api.start_all()}, '启动全部未启动设备', {}),
    'devices.stop_all': (lambda api, params: {'stopped': api.stop_all()}, '停止全部已启动设备', {}),

    'memory.read': (_memory_read, '读内存（布尔量返回 0/1，寄存器返回 0-65535）',
                    {'device_id': 'str', 'mem_type': 'coils|disinput|holdreg|inputreg',
                     'start?': 'int', 'count?': 'int'}),
    'memory.write': (_memory_write, '写内存',
                     {'device_id': 'str', 'mem_type': 'str', 'start': 'int', 'values': 'list'}),
    'memory.set_change_mode': (_memory_set_change_mode, '设置某类寄存器的变化模式',
                               {'device_id': 'str', 'mem_type': 'str',
                                'mode': 'fixed|flip|increment|decrement|no_change'}),
    'memory.set_register_config': (_memory_set_register_config, '设置单个寄存器的单独配置',
                                   {'device_id': 'str', 'mem_type': 'str', 'address': 'int',
                                    'config': "{'mode': 'fixed'|'no_change', 'value'?: int}"}),
    'memory.get_config': (_memory_get_config, '读内存配置 / 单独配置 / 地址映射（返回副本）',
                          {'device_id': 'str', 'mem_type?': 'str'}),
    'memory.update_config': (_memory_update_config, '整体替换某类内存的配置并（按需）应用',
                             {'device_id': 'str', 'mem_type': 'str', 'config': 'dict',
                              'apply?': 'bool'}),
    'memory.set_register_configs': (_memory_set_register_configs, '批量设置若干寄存器的单独配置',
                                    {'device_id': 'str', 'mem_type': 'str',
                                     'configs': '{地址: 配置字典}'}),
    'memory.add_registers': (_memory_add_registers, '新增寄存器（扩内存+补地址映射）',
                             {'device_id': 'str', 'mem_type': 'str',
                              'start_addr': 'int', 'num': 'int'}),
    'memory.delete_registers': (_memory_delete_registers, '删除寄存器（压缩内存+重建映射）',
                                {'device_id': 'str', 'mem_type': 'str', 'addresses': 'list'}),

    'devices.update': (lambda api, params: api.update_device_info(
        _require(params, 'device_id'), name=params.get('name'),
        response_delay=params.get('response_delay')), '改设备名 / 响应延迟',
        {'device_id': 'str', 'name?': 'str', 'response_delay?': 'int'}),
    'devices.clear': (lambda api, params: {'ok': api.clear_devices()}, '清空设备登记表', {}),

    'persistence.save': (lambda api, params: api.save_devices(params.get('path')),
                         '保存设备清单到 cm941sim_devices.json', {'path?': 'str'}),
    'persistence.load': (lambda api, params: _load_payload(api, params),
                         '读取设备清单（不恢复）', {'path?': 'str'}),
    'persistence.restore': (_persistence_restore, '恢复设备清单（可传 payload 或从文件读）',
                            {'path?': 'str', 'payload?': 'dict'}),
}


def _load_payload(api, params):
    payload, warnings = api.load_devices(params.get('path'))
    if payload is None:
        return {'devices': [], 'warnings': warnings}
    return {'device_count': payload.get('device_count', 0),
            'saved_at': payload.get('saved_at'),
            'devices': payload.get('devices', []),
            'warnings': warnings}


def _require(params, key):
    if not isinstance(params, dict) or params.get(key) in (None, ''):
        raise RpcError('invalid_params', f"缺少参数: {key}")
    return params[key]


# --------------------------------------------------------------------- 对外
def method_names():
    return sorted(METHODS)


def describe(api=None):
    """接口清单（供前端能力探测 / 生成文档 / GET /contract）"""
    return {
        'version': _version(api),
        'events': list(__import__('core.events', fromlist=['TOPICS']).TOPICS),
        'methods': [
            {'method': name, 'description': METHODS[name][1], 'params': METHODS[name][2]}
            for name in method_names()
        ],
    }


def _version(api):
    try:
        if api is not None:
            return api.stats().get('version', 'unknown')
    except Exception:
        pass
    try:
        from version import APP_VERSION
        return APP_VERSION
    except Exception:
        return 'unknown'


def dispatch(api, method, params=None):
    """
    执行一次接口调用。

    :param api: BackendAPI 实例
    :param method: 方法名（见 METHODS）
    :param params: 参数字典
    :return: JSON 可序列化的结果
    :raises RpcError: 未知方法 / 参数不合法 / 业务异常
    """
    params = params or {}
    if method not in METHODS:
        raise RpcError('unknown_method', f"未知接口: {method}（可用: {', '.join(method_names())}）")
    handler = METHODS[method][0]
    try:
        return handler(api, params)
    except RpcError:
        raise
    except ValueError as e:
        # 细分：消息含"不存在"的视为资源缺失（'not_found'），
        # 其余 ValueError 仍按参数错误处理
        if '不存在' in str(e):
            raise RpcError('not_found', str(e))
        raise RpcError('invalid_params', str(e))
    except Exception as e:
        # 完整异常与堆栈只进日志；回给调用方的信息不含内部细节（防信息泄漏）
        logger.error(f"接口调用内部错误（{method}）: {type(e).__name__}: {e}\n"
                     f"{traceback.format_exc()}")
        raise RpcError('internal_error', INTERNAL_ERROR_MESSAGE)
