# -*- coding: utf-8 -*-
"""RFC 3118（DHCP Authentication）/ RFC 3203（FORCERENEW）校验 —— **独立实现（按 RFC 原文口径）**。

⚠ 口径（2026-10-10 由 Lead 依 RFC 原文更正，**旧 27/29 B 口径作废**）：
  * **认证 option（option 90）数据 31 B ⇒ 选项总长 33 B**（RFC 3118 §5.2）：
    `protocol(1)=1 | algorithm(1)=1 | RDM(1) | Replay(8) | Secret ID(4) | HMAC-MD5(16)`
    偏移：proto@0 algo@1 rdm@2 replay@3..10 secret_id@11..14 hmac@15..30
  * **HMAC 输入 = 整条 DHCP 报文**，计算前把 **①HMAC 字段 ②`giaddr` ③`hops`** 置零
    （RFC 3118 §3 / §5.3；旧口径只置零 HMAC ⇒ 已补 `giaddr`/`hops`）
  * **密钥 = 标准派生**（§5.4 + Appendix A）：`K = HMAC-MD5(MK, client-identifier ‖ subnet)`；
    **不再从 ACK 的 option 90 取密钥**（非标准厂商扩展；固件侧默认关）。兼容读取保留但默认关。
  * **RFC 3203 §6**：认证失败 / 应认证而无认证 ⇒ **静默丢弃**；**§2.2**：**多播 FORCERENEW ⇒ 静默丢弃**。
  * **RDM（§2/§6）：只定义 RDM=0 = 单调计数器（8 B 恒在，所有协议 MUST 支持）；RDM=1 未分配**⇒ verify 只接受 RDM=0；我方发出的也一律 RDM=0。

开关 `CM941SIM_DHCP_AUTH`：`0`=关（默认）/`1`=严格丢弃/`2`=仅记录。
自证：`python dhcp_auth3118.py --selftest [--out x.json]`
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys

OPT_AUTH = 90
AUTH_DATA_LEN = 31
OPT_TOTAL_LEN = 33
OFF_PROTO, OFF_ALGO, OFF_RDM, OFF_REPLAY, OFF_SECRET, OFF_HMAC = 0, 1, 2, 3, 11, 15
MAGIC = b'\x63\x82\x53\x63'
BOOTP_FIXED = 236
OFF_HOPS = 3
OFF_GIADDR = 24


def auth_mode() -> int:
    try:
        return int(os.environ.get('CM941SIM_DHCP_AUTH', '0') or '0')
    except Exception:  # noqa: BLE001
        return 0


def _iter_options(raw: bytes):
    if len(raw) < BOOTP_FIXED + 4:
        return
    i = BOOTP_FIXED + 4
    while i < len(raw):
        code = raw[i]
        if code == 255:
            return
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(raw):
            return
        yield code, raw[i + 1], i + 2, raw[i + 1]
        i += 2 + raw[i + 1]


def find_auth_opt(raw: bytes):
    for code, ln, doff, _ in _iter_options(raw):
        if code == OPT_AUTH:
            return doff - 2, doff, ln
    return None


def parse_auth(raw: bytes):
    hit = find_auth_opt(raw)
    if not hit:
        return None
    _, doff, ln = hit
    if ln < AUTH_DATA_LEN or doff + AUTH_DATA_LEN > len(raw):
        return {'malformed': True, 'len': ln}
    d = raw[doff:doff + AUTH_DATA_LEN]
    return {
        'protocol': d[OFF_PROTO], 'algorithm': d[OFF_ALGO], 'rdm': d[OFF_RDM],
        'replay': int.from_bytes(d[OFF_REPLAY:OFF_REPLAY + 8], 'big'),
        'secret_id': d[OFF_SECRET:OFF_SECRET + 4],
        'secret_id_int': int.from_bytes(d[OFF_SECRET:OFF_SECRET + 4], 'big'),
        'hmac': d[OFF_HMAC:OFF_HMAC + 16], 'hmac_hex': d[OFF_HMAC:OFF_HMAC + 16].hex(),
        'data_len': ln, 'opt_total': ln + 2, 'data_off': doff, 'opt_off': hit[0],
    }


def strip_opt82(raw: bytes) -> bytes:
    """RFC 3118 sec3: HMAC computation MUST exclude option 82 (Relay Agent Information)."""
    i = BOOTP_FIXED + 4
    if len(raw) < i:
        return bytes(raw)
    out = bytearray(raw[:i])
    while i < len(raw):
        code = raw[i]
        if code == 255:
            out += raw[i:]; break
        if code == 0:
            out.append(0); i += 1; continue
        if i + 1 >= len(raw):
            out += raw[i:]; break
        ln = raw[i + 1]
        if code != 82:
            out += raw[i:i + 2 + ln]
        i += 2 + ln
    return bytes(out)


def zero_for_hmac(raw: bytes) -> bytes:
    """RFC 3118 §3/§5.3：置零 **HMAC + giaddr + hops** 后的报文副本。"""
    b = bytearray(strip_opt82(raw))   # strip option82 first, then zero HMAC/giaddr/hops
    if len(b) > OFF_HOPS:
        b[OFF_HOPS] = 0
    for k in range(4):
        if OFF_GIADDR + k < len(b):
            b[OFF_GIADDR + k] = 0
    hit = find_auth_opt(raw)
    if hit:
        _, doff, _ln = hit
        for k in range(16):
            if doff + OFF_HMAC + k < len(b):
                b[doff + OFF_HMAC + k] = 0
    return bytes(b)


def hmac_md5(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.md5).digest()


def client_identifier(chaddr6: bytes, option61: bytes | None = None) -> bytes:
    """RFC 3118 Appendix A 的 client identifier：**优先 option 61 原样字节**；
    无 option 61 时回退 `chaddr`(6 B)。（现场设备 option 61 = 0x00 + Device00xx）"""
    if option61:
        return bytes(option61)
    return bytes(chaddr6)[:6]


def subnet_of(ip: str, netmask: str) -> bytes:
    """subnet = ip & netmask，4 B **网络序**。"""
    a = [int(x) & 0xFF for x in ip.split('.')]
    mm = [int(x) & 0xFF for x in netmask.split('.')]
    return bytes([a[i] & mm[i] for i in range(4)])


def derive_key(mk: bytes, client_identifier: bytes, subnet: bytes) -> bytes:
    """RFC 3118 §5.4 + Appendix A：`K = HMAC-MD5(MK, client_identifier ‖ subnet)`（取 16 B）。

    `client_identifier` 取值见 `client_identifier()`：**option 61 原样字节优先**，无则 `chaddr(6B)`。
    `subnet` = `ip & netmask`，4 B 网络序（见 `subnet_of()`）。拼接 = 简单拼接，MK 16 B。"""
    return hmac_md5(mk, bytes(client_identifier) + bytes(subnet))[:16]


def verify(key: bytes, raw: bytes, last_replay: int | None, expected_secret_id: bytes | None = None):
    """⇒ (ok, reason, info)；reason: no-auth/malformed/bad-proto/bad-algo/rdm-not-auth/
    bad-secret-id/bad-hmac/replay-not-increasing/ok。"""
    info = parse_auth(raw)
    if info is None:
        return False, 'no-auth', None
    if info.get('malformed'):
        return False, 'malformed', info
    if info['protocol'] != 1:
        return False, 'bad-proto', info
    if info['algorithm'] != 1:
        return False, 'bad-algo', info
    if info['rdm'] != 0:          # RFC3118 2/6: only RDM=0 defined; RDM=1 is unassigned
        return False, 'bad-rdm', info
    if expected_secret_id is not None and info['secret_id'] != bytes(expected_secret_id):
        return False, 'bad-secret-id', info
    calc = hmac_md5(key, zero_for_hmac(raw))
    if not hmac.compare_digest(calc, info['hmac']):
        return False, 'bad-hmac', info
    if last_replay is not None and info['replay'] <= last_replay:
        return False, 'replay-not-increasing', info
    return True, 'ok', info


def expected_sid_from_env() -> bytes | None:
    """期望 Secret ID：支持**十进制**（'1' ⇒ 00000001）与**偶数长度 hex**；空 ⇒ None。
    解析失败 ⇒ **显式抛错**（不静默返回 None，否则 SID 校验被跳过 ⇒ 负例假通过）。"""
    v = (os.environ.get('CM941SIM_DHCP_SID', '') or '').strip()
    if not v:
        return None
    if all(c in '0123456789' for c in v):
        return int(v).to_bytes(4, 'big')
    if len(v) % 2 == 0 and all(c in '0123456789abcdefABCDEF' for c in v):
        return bytes.fromhex(v)
    raise ValueError('CM941SIM_DHCP_SID must be decimal or even-length hex, got %r' % v)


def is_multicast(dst_ip: str) -> bool:
    """RFC 3203 §2.2：多播目的地址（224.0.0.0/4）⇒ 必须静默丢弃。"""
    try:
        return (int(dst_ip.split('.')[0]) & 0xF0) == 0xE0
    except Exception:  # noqa: BLE001
        return False


# （已移除）extract_key_ackext / ackext_mode：非标 ACK option90 分发路径，RFC3118 未定义该语义，
#           不可用于标准互操作，且 hook 已无调用者。


def build_dhcp(msg_type: int = 9, xid: int = 0x12345678, yiaddr: str = '10.10.11.122',
               key: bytes | None = None, rdm: int = 0, replay: int = 1,
               secret_id: bytes = b'\x00\x00\x00\x01', giaddr: str = '0.0.0.0', hops: int = 0,
               include_auth: bool = True, proto: int = 1, algo: int = 1,
               tamper_other: int = -1, bad_hmac: bool = False, bad_secret: bool = False,
               secret_id_override: bytes | None = None, hmac_override: bytes | None = None) -> bytes:
    """构造最小 DHCP 报文；`key` 非 None ⇒ 按 RFC 3118 正确签名（先置零 HMAC/giaddr/hops 再算）。"""
    ip = bytes(int(x) & 0xFF for x in yiaddr.split('.'))
    gi = bytes(int(x) & 0xFF for x in giaddr.split('.'))
    body = bytearray(BOOTP_FIXED)
    body[0] = 2
    body[1] = 1
    body[2] = 6
    body[OFF_HOPS] = hops
    body[4:8] = xid.to_bytes(4, 'big')
    body[16:20] = ip
    body[OFF_GIADDR:OFF_GIADDR + 4] = gi
    raw = bytes(body) + MAGIC + bytes([53, 1, msg_type])
    if not include_auth:
        return raw + bytes([255])
    sid = b'\x00\x00\x00\x09' if bad_secret else (secret_id_override or bytes(secret_id))
    raw += bytes([OPT_AUTH, AUTH_DATA_LEN, proto, algo, rdm]) + replay.to_bytes(8, 'big') + sid + b'\x00' * 16
    raw += bytes([255])                     # 先补齐终止符，再对**完整报文**签名（RFC3118 §3）
    if hmac_override is not None:
        calc = bytes(hmac_override)
    elif key is not None:
        calc = hmac_md5(key, zero_for_hmac(raw))
        if bad_hmac:
            calc = bytes([calc[0] ^ 0x01]) + calc[1:]
    else:
        calc = b'\x00' * 16
    i = raw.index(bytes([OPT_AUTH, AUTH_DATA_LEN]))
    raw = raw[:i + 2 + OFF_HMAC] + calc + raw[i + 2 + OFF_HMAC + 16:]
    if tamper_other >= 0:
        b = bytearray(raw)
        b[tamper_other] ^= 0x01
        raw = bytes(b)
    return raw


def opt_mask_from_raw(raw: bytes) -> str | None:
    """自解析 option 1（子网掩码）⇒ 点分字符串；无则 None。用于 subnet = 客户端地址 & 掩码。"""
    for code, ln, doff, _d in _iter_options(raw):
        if code == 1 and ln == 4 and doff + 4 <= len(raw):
            return '.'.join(str(x) for x in raw[doff:doff + 4])
    return None


def option61_from_raw(raw: bytes):
    """按原始字节自解析 option 61（client identifier，原样返回）；无则 None。
    不依赖 scapy 的选项命名（scapy 把 61 命名为 'client_id'，数字匹配会漏）。"""
    for code, ln, doff, _d in _iter_options(raw):
        if code == 61 and ln >= 1 and doff + ln <= len(raw):
            return bytes(raw[doff:doff + ln])
    return None


def msg_type_from_raw(raw: bytes):
    """自行解析 BOOTP 报文里的 option 53（message-type）；找不到 ⇒ None。不依赖 scapy 的 DHCP 层。"""
    for code, ln, doff, _d in _iter_options(raw):
        if code == 53 and ln >= 1 and doff < len(raw):
            return raw[doff]
    return None


_NODHCP_LOGGED = [False]


def should_log_nodhcp() -> bool:
    """一次性开关：首条'DHCP 层缺失'的留证日志。"""
    if _NODHCP_LOGGED[0]:
        return False
    _NODHCP_LOGGED[0] = True
    return True


def auth_opt_hex(raw: bytes) -> str:
    """整条 option 90 TLV（code+len+data）的十六进制，供日志取证。"""
    hit = find_auth_opt(raw)
    if not hit:
        return ''
    off, doff, ln = hit
    return raw[off:doff + ln].hex()


def insert_opt82(raw: bytes, payload: bytes) -> bytes:
    """测试用：在终止符 0xff 前插入 option 82（RFC 3046）；HMAC 计算会剔除它（RFC3118 §3）。"""
    tlv = bytes([82, len(payload)]) + bytes(payload)
    if raw.endswith(b'\xff'):
        return raw[:-1] + tlv + b'\xff'
    return raw + tlv


def selftest(out_json: str | None = None) -> int:
    rows, fails = [], 0

    def chk(name, got, want):
        nonlocal fails
        ok = got == want
        if not ok:
            fails += 1
        rows.append({'case': name, 'ok': ok,
                     'got': got.hex() if isinstance(got, bytes) else got,
                     'want': want.hex() if isinstance(want, bytes) else want})
        print('  [%s] %-62s got=%s' % ('PASS' if ok else 'FAIL', name,
              got.hex() if isinstance(got, bytes) else got))

    chk('RFC2202 #1 key=0x0b*16 "Hi There"',
        hmac_md5(b'\x0b' * 16, b'Hi There'), bytes.fromhex('9294727a3638bb1c13f48ef8158bfc9d'))
    chk('RFC2202 #2 key="Jefe" "what do ya want..."',
        hmac_md5(b'Jefe', b'what do ya want for nothing?'),
        bytes.fromhex('750c783e6ab0b503eaa86e310a5db738'))
    chk('RFC2202 #7 key=0xaa*80 (long)',
        hmac_md5(b'\xaa' * 80, b'Test Using Larger Than Block-Size Key - Hash Key First'),
        bytes.fromhex('6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd'))

    key = bytes(range(16))
    sid = b'\x11\x22\x33\x44'
    good = build_dhcp(msg_type=9, key=key, rdm=0, replay=7, secret_id=sid)
    info = parse_auth(good)
    chk('布局(RFC3118 §5.2): data=31 / opt_total=33 / proto=1 algo=1 rdm=0 replay=7 sid=11223344',
        (info['data_len'], info['opt_total'], info['protocol'], info['algorithm'], info['rdm'],
         info['replay'], info['secret_id'].hex()), (31, 33, 1, 1, 0, 7, '11223344'))

    chk('正例: 正确 HMAC + SecretID 匹配 + replay>last ⇒ ok',
        verify(key, good, 6, sid)[:2], (True, 'ok'))

    b = bytearray(good)
    b[info['data_off'] + OFF_HMAC] ^= 0x01
    chk('负例① 篡改 HMAC 1B ⇒ bad-hmac', verify(key, bytes(b), 6, sid)[:2], (False, 'bad-hmac'))

    chk('负例② Secret ID 不匹配 ⇒ bad-secret-id',
        verify(key, good, 6, b'\x00\x00\x00\x07')[:2], (False, 'bad-secret-id'))

    g = bytearray(good)
    g[OFF_GIADDR] = 10
    chk('正例③ 篡改 giaddr ⇒ 仍 ok（RFC3118 §3：HMAC 前 giaddr 置零 ⇒ 允许中继改）',
        verify(key, bytes(g), 6, sid)[:2], (True, 'ok'))
    signed_gi = build_dhcp(msg_type=9, key=key, rdm=0, replay=8, secret_id=sid, giaddr='10.0.0.1')
    chk('正例③b giaddr 非零但签名一致 ⇒ ok（giaddr 已纳入 HMAC 输入）',
        verify(key, signed_gi, 7, sid)[:2], (True, 'ok'))

    h = bytearray(good)
    h[OFF_HOPS] = 1
    chk('正例④ 篡改 hops ⇒ 仍 ok（RFC3118 §3：HMAC 前 hops 置零）',
        verify(key, bytes(h), 6, sid)[:2], (True, 'ok'))

    t = build_dhcp(msg_type=9, key=key, rdm=0, replay=7, secret_id=sid, tamper_other=4)
    chk('负例⑤ 篡改 xid ⇒ bad-hmac', verify(key, t, 6, sid)[:2], (False, 'bad-hmac'))

    chk('负例⑥ replay 未严格递增 ⇒ replay-not-increasing',
        verify(key, good, 7, sid)[:2], (False, 'replay-not-increasing'))
    chk('负例⑦ 无 option90 ⇒ no-auth',
        verify(key, build_dhcp(msg_type=9, include_auth=False), None, sid)[:2], (False, 'no-auth'))

    chk('RDM=1 未分配 ⇒ bad-rdm',
        verify(key, build_dhcp(msg_type=9, key=key, rdm=1, replay=7, secret_id=sid), 6, sid)[:2],
        (False, 'bad-rdm'))
    chk('option82 剔除(RFC3118 §3): 带 option82 的报文（签名与校验都剔除）⇒ ok',
        verify(key, insert_opt82(good, b'\x01\x04abcd'), 6, sid)[:2],
        (True, 'ok'))
    chk('多播判定(RFC3203 §2.2) 224.0.0.1 / 10.10.11.122',
        (is_multicast('224.0.0.1'), is_multicast('10.10.11.122')), (True, False))

    mk = bytes(range(32))
    cid = b'\x01' + bytes(int(x, 16) for x in '00:00:5E:00:00:02'.split(':'))
    k1 = derive_key(mk, cid, b'\x0a\x0a\x0b\x00')
    chk('派生密钥 16B 且可复现（§5.4/App.A）', (len(k1), k1 == derive_key(mk, cid, b'\x0a\x0a\x0b\x00')), (16, True))
    chk('用派生密钥签名 ⇒ ok',
        verify(k1, build_dhcp(msg_type=9, key=k1, rdm=0, replay=1, secret_id=sid), None, sid)[:2],
        (True, 'ok'))


    print('\n  === %s：%d 项，%d 失败 ===' % ('SELFTEST PASS' if fails == 0 else 'SELFTEST FAIL',
          len(rows), fails))
    if out_json:
        with open(out_json, 'w', encoding='utf-8') as fp:
            json.dump({'mode_env': auth_mode(), 'ackext': 'removed',
                       'layout': 'RFC3118 §5.2: data=31 / opt_total=33 (含 Secret ID 4B)',
                       'hmac_input': 'whole msg, zero HMAC+giaddr+hops',
                       'key': 'K = HMAC-MD5(MK, client-id || subnet)',
                       'cases': rows, 'fails': fails}, fp, ensure_ascii=False, indent=1)
        print('  → %s' % out_json)
    return 0 if fails == 0 else 1


if __name__ == '__main__':
    if '--selftest' in sys.argv:
        out = sys.argv[sys.argv.index('--out') + 1] if '--out' in sys.argv else None
        sys.exit(selftest(out))
    print(__doc__)
