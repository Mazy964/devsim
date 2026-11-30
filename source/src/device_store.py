# -*- coding: utf-8 -*-
"""
设备列表持久化（退出时保存、启动时可选恢复）

背景与目的：
    原来设备列表只存在内存里，程序一关就没了。做长时间/大批量测试（几十上百台设备、
    每台还要单独配寄存器）时，每次重启都要靠"导出 XML → 手工导入"绕一圈，非常费事。
    本模块把设备清单落到 DEFAULT_FILENAME（见下，历史遗留的双前缀文件名），退出时自动保存，下次启动可以一键恢复。

设计要点：
    1. **纯数据模块**：不 import tkinter / 不依赖 GUI，便于单独测试；
    2. **只存配置，不存运行态**：设备状态一律恢复成"未启动"，IP（DHCP 拿到的）不保存，
       因为下次启动后由 DHCP 重新分配；
    3. **内存可往返**：device_memory（寄存器当前值）用 base64 保存，恢复后与保存前一致；
       地址映射/单寄存器配置里的整型 key 在 JSON 里转成字符串，读回时还原为 int；
    4. **原子写入 + 备份**：先写 `.tmp` 再替换，替换前把旧文件留一份 `.bak`，
       避免写一半掉电/被杀进程把配置写坏；
    5. **容错读取**：文件损坏、schema 版本不符、个别设备字段非法都不影响程序启动，
       返回 warning 列表给界面提示。

JSON 结构：
    {
      "schema": 1,
      "saved_at": "2026-09-14 11:00:00",
      "device_count": 3,
      "devices": [ {...}, ... ]
    }
"""
import base64
import datetime
import json
import os

SCHEMA_VERSION = 1
# 注意：文件名带双前缀是历史遗留（最初模块名前缀重复），已被测试与旧配置文件固化，勿改
DEFAULT_FILENAME = 'cm941sim_cm941sim_devices.json'

# 需要原样保存的设备属性（其余如 server_instance/status/ip 属于运行态，不保存）
_SIMPLE_FIELDS = (
    'device_id', 'device_type', 'name', 'addr', 'port', 'mac', 'device_name',
    'interface', 'lease_time', 'renew_mode', 'response_delay', 'subnet_mask',
)
_MEM_TYPES = ('coils', 'disinput', 'holdreg', 'inputreg')


# --------------------------------------------------------------------- 编码
def _encode_memory(device_memory):
    """{mem_type: bytearray} -> {mem_type: base64 字符串}"""
    out = {}
    for mem_type, data in (device_memory or {}).items():
        if data is None:
            continue
        out[mem_type] = base64.b64encode(bytes(data)).decode('ascii')
    return out


def _decode_memory(encoded):
    out = {}
    for mem_type, text in (encoded or {}).items():
        try:
            out[mem_type] = bytearray(base64.b64decode(text))
        except Exception:
            out[mem_type] = bytearray()
    return out


def _encode_int_keys(mapping):
    """{int: value} -> {str(int): value}（JSON 的 key 只能是字符串）"""
    return {str(k): v for k, v in (mapping or {}).items()}


def _decode_int_keys(mapping, value_decoder=None):
    """{str(int): value} -> {int: value}"""
    out = {}
    for key, value in (mapping or {}).items():
        try:
            int_key = int(key)
        except (TypeError, ValueError):
            continue
        out[int_key] = value_decoder(value) if value_decoder else value
    return out


# --------------------------------------------------------------------- 导出
def device_to_dict(device):
    """把 DeviceInfo 转成可 JSON 化的 dict"""
    data = {}
    for field in _SIMPLE_FIELDS:
        value = getattr(device, field, None)
        if value is not None:
            data[field] = value

    memory_config = getattr(device, 'memory_config', None)
    if memory_config:
        data['memory_config'] = {mt: dict(cfg) for mt, cfg in memory_config.items() if isinstance(cfg, dict)}

    register_configs = getattr(device, 'register_configs', None)
    if register_configs:
        data['register_configs'] = {
            mt: _encode_int_keys(cfgs) for mt, cfgs in register_configs.items() if cfgs
        }

    device_memory = getattr(device, 'device_memory', None)
    if device_memory:
        data['device_memory'] = _encode_memory(device_memory)

    address_maps = getattr(device, 'address_maps', None)
    if address_maps:
        encoded_maps = {}
        for mem_type, mapping in address_maps.items():
            if not isinstance(mapping, dict):
                continue
            encoded_maps[mem_type] = {
                'addresses': list(mapping.get('addresses', [])),
                'address_map': _encode_int_keys(mapping.get('address_map', {})),
                'reverse_map': _encode_int_keys(mapping.get('reverse_map', {})),
            }
        if encoded_maps:
            data['address_maps'] = encoded_maps

    xml_config = getattr(device, 'xml_config', None)
    if xml_config:
        data['xml_config'] = xml_config

    return data


def collect(devices):
    """把设备集合打包成待保存的 payload"""
    items = [device_to_dict(device) for device in devices]
    return {
        'schema': SCHEMA_VERSION,
        'saved_at': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'device_count': len(items),
        'devices': items,
    }


# --------------------------------------------------------------------- 读写
def save(path, devices):
    """
    保存设备清单（原子写 + 旧文件备份）。

    :return: (是否成功, 说明文字)
    """
    try:
        payload = collect(devices)
        text = json.dumps(payload, ensure_ascii=False, indent=2)
    except (TypeError, ValueError) as e:
        return False, f"设备配置无法序列化: {e}"

    tmp_path = path + '.tmp'
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    except OSError:
        pass

    try:
        with open(tmp_path, 'w', encoding='utf-8') as f:
            f.write(text)
        if os.path.exists(path):
            try:
                os.replace(path, path + '.bak')     # 先留一份上一次的
            except OSError:
                pass
        os.replace(tmp_path, path)
    except OSError as e:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        return False, f"写入设备配置失败: {e}"

    return True, f"已保存 {payload['device_count']} 个设备配置到 {os.path.basename(path)}"


def _read_payload(path):
    """读取并解析一个配置 JSON 文件；失败抛 OSError/ValueError，由调用方决定回退策略"""
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def load(path):
    """
    读取设备清单。

    回退策略（save() 是"先备份 .bak 再替换"的原子写）：
    - 主文件不存在但 .bak 存在：从 .bak 恢复（比如上次保存时替换失败只留下 .bak），
      并在 warnings 里注明；
    - 主文件损坏（解析失败）时也尝试 .bak，成功同样注明；
    - .bak 也不可用才按原来的行为返回 None。

    :return: (payload 或 None, warnings 列表)
    """
    warnings = []
    backup_path = path + '.bak'

    if os.path.exists(path):
        try:
            payload = _read_payload(path)
        except (OSError, ValueError) as e:
            # 主文件损坏：先试备份，备份也救不回来才放弃
            payload = None
            if os.path.exists(backup_path):
                try:
                    payload = _read_payload(backup_path)
                    warnings.append(
                        f"主设备配置读取失败（{e}），已从备份 {os.path.basename(backup_path)} 恢复")
                except (OSError, ValueError):
                    pass
            if payload is None:
                return None, [f"设备配置读取失败（文件可能损坏）: {e}"]
    elif os.path.exists(backup_path):
        # 主文件缺失（例如上次保存时 .bak 已生成但替换主文件失败）：从备份恢复
        try:
            payload = _read_payload(backup_path)
            warnings.append(f"主设备配置缺失，已从备份 {os.path.basename(backup_path)} 恢复")
        except (OSError, ValueError):
            return None, warnings
    else:
        return None, warnings

    if not isinstance(payload, dict):
        return None, ["设备配置格式不正确（顶层不是对象）"]

    schema = payload.get('schema')
    if schema != SCHEMA_VERSION:
        warnings.append(f"设备配置版本不匹配（文件 schema={schema}，当前支持 {SCHEMA_VERSION}），将尝试按当前版本解析，个别字段可能被丢弃")

    devices = payload.get('devices')
    if not isinstance(devices, list):
        return None, warnings + ["设备配置里没有有效的设备列表"]

    valid = []
    for index, item in enumerate(devices):
        if not isinstance(item, dict):
            warnings.append(f"第 {index + 1} 条设备记录格式不正确，已跳过")
            continue
        if not item.get('device_id') or not item.get('device_type'):
            warnings.append(f"第 {index + 1} 条设备记录缺少关键字段（device_id/device_type），已跳过")
            continue
        valid.append(item)

    payload['devices'] = valid
    payload['device_count'] = len(valid)
    return payload, warnings


# --------------------------------------------------------------------- 导入
def device_fields_from_dict(data):
    """
    把一条保存记录还原成"设备属性字典"（供 GUI 构造 DeviceInfo）。

    :return: (fields, warnings)；fields 里 memory_config / register_configs /
             device_memory / address_maps / xml_config 已转回运行时类型
    """
    warnings = []
    fields = {field: data.get(field) for field in _SIMPLE_FIELDS if data.get(field) is not None}

    memory_config = data.get('memory_config')
    if isinstance(memory_config, dict):
        fields['memory_config'] = {
            mt: dict(cfg) for mt, cfg in memory_config.items() if isinstance(cfg, dict)
        }

    register_configs = data.get('register_configs')
    if isinstance(register_configs, dict):
        fields['register_configs'] = {
            mt: _decode_int_keys(cfgs) for mt, cfgs in register_configs.items()
            if isinstance(cfgs, dict)
        }

    device_memory = data.get('device_memory')
    if isinstance(device_memory, dict):
        fields['device_memory'] = _decode_memory(device_memory)

    address_maps = data.get('address_maps')
    if isinstance(address_maps, dict):
        restored = {}
        for mem_type, mapping in address_maps.items():
            if not isinstance(mapping, dict):
                continue
            restored[mem_type] = {
                'addresses': list(mapping.get('addresses', [])),
                'address_map': _decode_int_keys(mapping.get('address_map', {})),
                'reverse_map': _decode_int_keys(mapping.get('reverse_map', {})),
            }
        if restored:
            fields['address_maps'] = restored

    xml_config = data.get('xml_config')
    if isinstance(xml_config, dict):
        fields['xml_config'] = xml_config

    return fields, warnings


if __name__ == '__main__':
    # 自测：构造一个假设备，保存 → 读取 → 还原
    class _FakeDevice:
        pass

    d = _FakeDevice()
    d.device_id, d.device_type, d.name, d.addr, d.port = '192.168.1.10:502', '静态IP', 'Device-1', '192.168.1.10', 502
    d.interface, d.response_delay, d.subnet_mask = '以太网', 0.01, '255.255.255.0'
    d.memory_config = {'coils': {'count': 4, 'mode': 'fixed', 'value': 1}}
    d.device_memory = {'coils': bytearray([1, 0, 1, 1])}
    d.register_configs = {'coils': {1: {'mode': 'fixed', 'value': 1}}}
    d.address_maps = {'coils': {'addresses': [1], 'address_map': {1: 0}, 'reverse_map': {1: 0}}}

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.devices_selftest.json')
    ok, message = save(path, [d])
    print('save:', ok, message)
    payload, warns = load(path)
    print('load warnings:', warns)
    fields, _ = device_fields_from_dict(payload['devices'][0])
    print('device_id:', fields['device_id'], '| memory:', fields['device_memory'])
    print('register_configs:', fields['register_configs'], '| reverse_map:', fields['address_maps']['coils']['reverse_map'])
    os.remove(path)
    if os.path.exists(path + '.bak'):
        os.remove(path + '.bak')
