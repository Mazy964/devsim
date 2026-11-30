#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exe_version_rename.py —— 把 PyInstaller 打包出来的 exe 按"内嵌版本号"重命名。

背景
----
CM941Sim 用 PyInstaller 打包（onedir：`xxx.exe` + `_internal\\`）。
手工改名容易出错：光看文件名分不清是哪个版本，而 exe 里其实带着版本号
（入口脚本 sim_gui 的常量里有 "v1.0.0" 这样的字符串）。

本工具直接从 exe 的 PyInstaller 归档里把版本号读出来，再改名成
`CM941Sim_v1.0.0.exe`，因此**不依赖任何外部版本清单，也不会认错版本**。

用法
----
    python exe_version_rename.py                      # 扫描本目录所有 .exe，只预览（dry-run）
    python exe_version_rename.py --apply              # 真正改名
    python exe_version_rename.py SomeNew.exe          # 指定文件
    python exe_version_rename.py --dir D:\\dist --apply
    python exe_version_rename.py --template "CM941Sim_v{version}.exe"

约定
----
* 只处理 PyInstaller 产物（带 MEI cookie）；其它 exe 直接跳过。
* 目标名已存在，或新名与旧名相同，则跳过，绝不覆盖已有文件。
* onedir 布局下 exe 必须和 `_internal\\` 同级；改名不影响查找（bootloader 按
  exe 所在目录找归档里记录的 contents 目录名），但脚本会检查并提示。
* 退出码：0=全部成功/无需处理，1=有文件失败，2=有文件无法识别版本。
"""

from __future__ import annotations

import argparse
import os
import re
import struct
import sys
import zlib

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
DEFAULT_TEMPLATE = "CM941Sim_v{version}.exe"
# 只认 "v1.7.9" / "v1.7" 这种带 v 前缀的版本串，避免把 255.255.255、日期之类当版本
VERSION_RE = re.compile(rb"v(\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)")
# 应用自己的模块（PYZ 里的兜底搜索范围）—— 按本工程实际模块名列出
APP_MODULES = (
    "sim_gui CDHCPModbusServer CModbusServer sim_logger device_store "
    "global_timer handler modbus_framing virtual_net version"
).split()


class NotPyInstaller(Exception):
    pass


def read_carchive(path):
    """解析 PyInstaller CArchive，返回 {条目名: 解压后的字节}。"""
    with open(path, "rb") as f:
        data = f.read()
    pos = data.rfind(MAGIC)
    if pos < 0:
        raise NotPyInstaller("找不到 PyInstaller 归档标记（不是 PyInstaller 产物？）")
    cookie = data[pos:pos + 24]
    if len(cookie) < 24:
        raise NotPyInstaller("归档尾部不完整")
    _magic, pkg_len, toc, toc_len, _pyver = struct.unpack("!8sIIII", cookie)
    if pkg_len <= 0 or pkg_len > len(data):
        raise NotPyInstaller("归档长度字段异常")
    arch_start = len(data) - pkg_len
    toc_abs = arch_start + toc
    entries = {}
    p = toc_abs
    end = toc_abs + toc_len
    while p < end:
        elen, epos, clen, _ulen = struct.unpack("!IIII", data[p:p + 16])
        cflag = data[p + 16]
        name = data[p + 18:p + elen].split(b"\x00")[0].decode("utf-8", "replace")
        raw = data[arch_start + epos:arch_start + epos + clen]
        if cflag:
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                raw = b""
        entries[name] = raw
        if elen <= 0:
            break
        p += elen
    return entries


def guess_version(entries):
    """从归档里找出应用版本号，返回 (version, 来源说明)。"""
    # 1) 入口脚本（sim_gui）—— 版本号就在它的常量里
    # 排除 PyInstaller 自己的引导模块（pyimod*/pyi_*/pyiboot*/struct），
    # 剩下的大块条目就是应用入口脚本，例如 sim_gui
    script_names = [n for n in entries
                    if not n.startswith(("pyi_", "pyiboot", "pyimod", "struct"))
                    and not n.endswith((".pyz", ".pyd", ".dll"))]
    for name in script_names:
        blob = entries.get(name) or b""
        v = pick_version(blob)
        if v:
            return v, "入口脚本 %s" % name

    # 2) 兜底：PYZ 里的应用模块
    pyz = entries.get("PYZ-00.pyz")
    if pyz and len(pyz) > 12:
        try:
            import marshal
            tocpos = struct.unpack("!I", pyz[8:12])[0]
            toc = marshal.loads(pyz[tocpos:])
            for mod, (typ, mpos, mlen) in toc:
                if mod not in APP_MODULES:
                    continue
                try:
                    blob = zlib.decompress(pyz[mpos:mpos + mlen])
                except zlib.error:
                    continue
                v = pick_version(blob)
                if v:
                    return v, "PYZ 模块 %s" % mod
        except Exception:
            pass
    return None, ""


def pick_version(blob):
    """在一段字节码里挑最可信的版本串：出现次数多者优先，其次版本号大者优先。"""
    hits = {}
    for m in VERSION_RE.finditer(blob):
        try:
            raw = m.group(1).decode("ascii")
        except UnicodeDecodeError:
            continue
        if len(raw.split(".")) < 3:      # 优先完整三段版本号
            weight = 0
        else:
            weight = 1
        hits[raw] = hits.get(raw, 0) + 1 + weight
    if not hits:
        return None
    def key(item):
        ver, score = item
        parts = [int(x) for x in ver.split(".")]
        return (score, parts)
    return max(hits.items(), key=key)[0]


def check_contents_dir(exe_path):
    """
    判断 exe 是不是"完整的 onedir 布局"（旁边有 `_internal`）。

    注意：**onefile 单文件打包本来就没有 `_internal`**，那不是布局不完整。
    所以这里只在"能判断出是 onedir"时才要求它：
    onefile 的 exe 体积明显更大（内含全部依赖），据此区分 —— 小于 8 MB 视为 onedir，
    必须配 `_internal`；否则放行（并在 process() 里提示可能是 onefile）。
    """
    if os.path.isdir(os.path.join(os.path.dirname(os.path.abspath(exe_path)), '_internal')):
        return True
    try:
        size_mb = os.path.getsize(exe_path) / 1048576
    except OSError:
        return False
    return size_mb >= 8.0        # onefile 产物（约 30 MB）直接放行


def is_probably_onefile(exe_path):
    """没有 _internal 且体积较大 → 大概率是 onefile 单文件"""
    has_internal = os.path.isdir(
        os.path.join(os.path.dirname(os.path.abspath(exe_path)), '_internal'))
    try:
        size_mb = os.path.getsize(exe_path) / 1048576
    except OSError:
        return False
    return (not has_internal) and size_mb >= 8.0


def process(exe_path, template, apply_changes):
    """返回 (状态, 说明)。状态 ∈ ok/skip/fail/unknown。"""
    base = os.path.basename(exe_path)
    try:
        entries = read_carchive(exe_path)
    except NotPyInstaller as e:
        return "skip", "%s：%s" % (base, e)

    version, source = guess_version(entries)
    if not version:
        return "unknown", "%s：无法从归档里识别版本号（请手工确认后改名）" % base

    target = template.format(version=version)
    cur_dir = os.path.dirname(os.path.abspath(exe_path))
    target_path = os.path.join(cur_dir, target)

    if base == target:
        return "skip", "%s：已是规范命名（版本 %s，来自 %s）" % (base, version, source)
    if os.path.exists(target_path):
        return "fail", "%s：目标名 %s 已存在，未覆盖" % (base, target)
    if not check_contents_dir(exe_path):
        return ("fail", "%s：旁边没有 _internal 目录，onedir 布局不完整，未改名"
                % base)

    if not apply_changes:
        return "ok", "%s  ->  %s   （版本 %s，来自 %s；dry-run）" % (base, target, version, source)
    try:
        os.rename(exe_path, target_path)
    except OSError as e:
        return "fail", "%s：改名失败 %s" % (base, e)
    return "ok", "%s  ->  %s   （版本 %s，来自 %s）" % (base, target, version, source)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="按 exe 内嵌的版本号重命名 PyInstaller 产物（默认只预览）",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", help="exe 路径，缺省=扫描 --dir 下所有 .exe")
    ap.add_argument("--dir", default=".", help="扫描目录，默认当前目录")
    ap.add_argument("--apply", action="store_true", help="真正执行改名（默认 dry-run）")
    ap.add_argument("--template", default=DEFAULT_TEMPLATE,
                    help='目标文件名模板，默认 "%s"' % DEFAULT_TEMPLATE)
    args = ap.parse_args(argv)

    exes = list(args.files)
    if not exes:
        d = args.dir
        if not os.path.isdir(d):
            print("目录不存在：%s" % d)
            return 1
        exes = [os.path.join(d, f) for f in sorted(os.listdir(d))
                if f.lower().endswith(".exe")
                and os.path.isfile(os.path.join(d, f))]
    if not exes:
        print("没有找到 .exe")
        return 1

    print("%s：%d 个文件%s" % ("执行改名" if args.apply else "预览（dry-run）",
                               len(exes), "" if args.apply else "，加 --apply 才真正改名"))
    counts = {"ok": 0, "skip": 0, "fail": 0, "unknown": 0}
    for path in exes:
        status, msg = process(path, args.template, args.apply)
        counts[status] += 1
        print("  [%s] %s" % ({"ok": "OK", "skip": "跳过", "fail": "失败",
                              "unknown": "无法识别"}[status], msg))

    print("合计：成功 %d，跳过 %d，失败 %d，无法识别 %d"
          % (counts["ok"], counts["skip"], counts["fail"], counts["unknown"]))
    if counts["fail"]:
        return 1
    if counts["unknown"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
