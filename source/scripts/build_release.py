# -*- coding: utf-8 -*-
"""
CM941Sim 一键打包发布：清理 -> PyInstaller 打包 -> 按内嵌版本号规范命名 exe

用法：
    python scripts\\build_release.py               # 完整打包（清 build/ 与缓存；Release/ 只清产物）
    python scripts\\build_release.py --onefile     # 打成单个 exe（推荐交付形态）
    python scripts\\build_release.py --no-clean    # 保留 build/ 增量打包（同名产物会被替换）

产物（**固定输出到交付根的 Release/ 下**，不再散落在源码树里）：
    onefile：<交付根>/Release/CM941Sim_v<版本>.exe
    onedir ：<交付根>/Release/CM941Sim/CM941Sim_v<版本>.exe + _internal/
    onefile 只有一个文件，拷走即可用；onedir 的 exe 与 _internal 必须同级。

版本号来源：
    src/version.py 的 APP_VERSION —— 同一处同时决定
      1) 界面标题栏（CM941Sim 设备管理器 v1.0.0）
      2) exe 文件属性里的版本资源（scripts/CM941Sim.spec 读取同一个常量）
      3) 打包后的文件名（本脚本调用 scripts/tools/exe_version_rename.py）
    因此不会再出现"文件名看不出是哪个版本"的问题。

目录约定（源码按 src/scripts/docs/tests 分组，产物集中到 Release/）：
    DELIVER_ROOT = 交付根，即 CM941Sim\\  —— 与源码树并列，含 Release/ 与 .venv/
    ROOT         = 源码树根 = DELIVER_ROOT\\source  （本文件所在 scripts/ 的上一级）
    ROOT/src       应用源码（PyInstaller 入口 src/sim_gui.py）
    ROOT/scripts   打包与文档工具（本文件、spec、tools/）
    ROOT/docs      手册与说明
    ROOT/tests     离线测试
    ROOT/build     PyInstaller 中间产物（临时，可随时删）
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys

from clean_build import clean

HERE = os.path.dirname(os.path.abspath(__file__))       # scripts/
ROOT = os.path.dirname(HERE)                            # 源码树根 source/
DELIVER_ROOT = os.path.dirname(ROOT)                    # 交付根 CM941Sim/
SRC_DIR = os.path.join(ROOT, 'src')
SPEC = os.path.join(HERE, 'CM941Sim.spec')
RELEASE_DIR = os.path.join(DELIVER_ROOT, 'Release')     # 固定产物目录
DIST_APP = os.path.join(RELEASE_DIR, 'CM941Sim')        # onedir 形态的产物子目录
RENAME_TOOL = os.path.join(HERE, 'tools', 'exe_version_rename.py')
RAW_EXE_NAME = 'CM941Sim.exe'                           # PyInstaller 的原始产物名


def read_version():
    """读取版本号（单一来源 src/version.py，缺失时回退到 src/sim_gui.py）"""
    for filename in ('version.py', 'sim_gui.py'):
        path = os.path.join(SRC_DIR, filename)
        if not os.path.exists(path):
            continue
        with open(path, encoding='utf-8-sig') as f:
            found = re.search(r'APP_VERSION\s*=\s*["\']([^"\']+)["\']', f.read())
        if found:
            return found.group(1)
    return '0.0.0'


def run_pyinstaller(out_dir, onefile=False):
    env = dict(os.environ)
    if onefile:
        # spec 读到这个变量就产出单文件（没有 _internal）
        env['CM941SIM_ONEFILE'] = '1'
    os.makedirs(out_dir, exist_ok=True)
    cmd = [sys.executable, '-m', 'PyInstaller', SPEC,
           '--noconfirm', '--distpath', out_dir, '--workpath', os.path.join(ROOT, 'build')]
    print('[打包] ' + ' '.join(cmd) + ('   [onefile]' if onefile else '   [onedir]'))
    # cwd 用源码树根：spec 里的相对资源路径都以 ROOT 为基准解析
    return subprocess.call(cmd, cwd=ROOT, env=env)


def rename_exe(scan_dir):
    if not os.path.exists(RENAME_TOOL):
        print(f'[警告] 未找到版本命名工具 {RENAME_TOOL}，跳过改名（exe 仍为 {RAW_EXE_NAME}）')
        return 0
    cmd = [sys.executable, RENAME_TOOL, '--dir', scan_dir, '--apply']
    print('[命名] ' + ' '.join(cmd))
    return subprocess.call(cmd, cwd=ROOT)


def drop_stale(target):
    """重建同一版本时，先删掉 Release 下的同名旧产物（否则改名工具会拒绝覆盖）"""
    if os.path.basename(target) == RAW_EXE_NAME:
        return
    if os.path.exists(target):
        os.remove(target)
        print(f'[替换] 已删除同名旧产物 {target}')


# ---- 构建后自检：关键原生依赖必须与本机 Python 自带的一模一样 ----------------
# 2026-09-15 实测事故：exe 里捆了 tcl9tk90.dll 9.0.2.4，而本机（_tkinter.pyd 3.14.7 依赖的）
# 是 9.0.4 —— 版本/ABI 错配让打包版**每次 destroy 都崩**在同一偏移（0xc0000005），
# 源码跑却完全正常。这类"只在打包版复现"的问题必须在这里挡住：
# 逐字节比对（PyInstaller 对二进制是原样拷贝，内容应当完全相同）。
NATIVE_CHECK_NAMES = ('_tkinter.pyd', 'tcl9tk90.dll')


def _sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fp:
        for chunk in iter(lambda: fp.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def _local_native_path(name):
    """本机 Python 自带的同名文件（python3xx.dll 在 base_prefix 根，其余在 DLLs 下）"""
    for cand in (os.path.join(sys.base_prefix, 'DLLs', name),
                 os.path.join(sys.base_prefix, name)):
        if os.path.exists(cand):
            return cand
    return None


def _exe_member_sha256(exe_path, name):
    """从 onefile 的 exe 归档里取出某个成员并算 sha256；取不到返回 None"""
    try:
        from PyInstaller.archive.readers import CArchiveReader
        reader = CArchiveReader(exe_path)
        for key in reader.toc:
            if os.path.basename(str(key)) == name:
                data = reader.extract(key)
                if isinstance(data, (bytes, bytearray)):
                    return hashlib.sha256(bytes(data)).hexdigest()
    except Exception as e:                           # noqa: BLE001
        print(f'[自检] 读取 exe 归档失败（{type(e).__name__}: {e}）')
    return None


def verify_native_deps(scan_dir, onefile, work_dir, exe_path=None):
    """
    比对产物里的关键原生依赖与本机 Python 自带的是否**逐字节一致**。

    onefile：直接从 exe 归档里取成员（PyInstaller 对二进制是原样拷贝）；
    onedir ：比对 _internal 下的同名文件。
    :return: (problems, notes)；problems 非空表示这份产物**不能交付**
    """
    py_dll = 'python%d%d.dll' % (sys.version_info.major, sys.version_info.minor)
    problems, notes = [], []
    for name in NATIVE_CHECK_NAMES + (py_dll,):
        src = _local_native_path(name)
        if src is None:
            notes.append('%s: 本机 Python 下没有，跳过' % name)
            continue
        if onefile:
            if exe_path is None:
                notes.append('%s: 没有 exe 路径，跳过' % name)
                continue
            got = _exe_member_sha256(exe_path, name)
            if got is None:
                notes.append('%s: exe 归档里没找到该成员，跳过（可手工启动 exe 后到 '
                             '%%TEMP%%\\_MEI* 下核对）' % name)
                continue
        else:
            cand = os.path.join(scan_dir, '_internal', name)
            if not os.path.exists(cand):
                notes.append('%s: 产物里没找到（%s），跳过' % (name, cand))
                continue
            got = _sha256(cand)
        if got != _sha256(src):
            problems.append('%s: 产物里的副本与本机 %s 不一致 —— 版本错配会让打包版崩溃'
                            % (name, src))
        else:
            notes.append('%s: 与本机一致 OK' % name)
    return problems, notes
    """
    比对产物里的关键原生依赖与本机 Python 自带的是否一致。

    :return: (problems, notes)；problems 非空表示这份产物**不能交付**
    """
    py_dll = 'python%d%d.dll' % (sys.version_info.major, sys.version_info.minor)
    base = os.path.join(sys.base_prefix, 'DLLs')
    problems, notes = [], []
    for name in NATIVE_CHECK_NAMES + (py_dll,):
        src = os.path.join(base, name)
        if not os.path.exists(src):
            notes.append('%s: 本机 %s 下没有，跳过' % (name, base))
            continue
        cand = (os.path.join(work_dir, name) if onefile
                else os.path.join(scan_dir, '_internal', name))
        if not os.path.exists(cand):
            notes.append('%s: 产物里没找到（%s），跳过' % (name, cand))
            continue
        if _sha256(src) != _sha256(cand):
            problems.append('%s: 产物里的副本与本机 %s 不一致 —— 版本错配会让打包版崩溃'
                            % (name, src))
        else:
            notes.append('%s: 一致 OK' % name)
    return problems, notes


def dir_size_mb(path):
    if os.path.isfile(path):
        return os.path.getsize(path) / 1024 / 1024
    total = sum(os.path.getsize(os.path.join(root, f))
                for root, _, files in os.walk(path) for f in files)
    return total / 1024 / 1024


def main():
    ap = argparse.ArgumentParser(description='CM941Sim 一键打包（产物固定到交付根 Release/）')
    ap.add_argument('--no-clean', action='store_true', help='不清理 build/ 与 Release/')
    ap.add_argument('--purge-release', action='store_true',
                    help='危险：整目录删除 Release/（连日志/组态/启动器/旧 exe 一起删）'
                         '；默认只清打包产物，2026-09-20 事故后加的开关')
    ap.add_argument('--onefile', action='store_true',
                    help='打成单个 exe（不生成 _internal 目录）；启动慢 1~3 秒')
    ap.add_argument('--outdir', default=RELEASE_DIR,
                    help=f'产物输出目录，默认（也是交付用的固定值）{RELEASE_DIR}')
    args = ap.parse_args()
    onefile = args.onefile
    out_dir = os.path.abspath(args.outdir)

    version = read_version()
    print(f'CM941Sim 打包：版本 {version}  形态：{"onefile 单文件" if onefile else "onedir 目录"}')
    print(f'[输出] {out_dir}')

    if not args.no_clean:
        removed = clean(purge_release=args.purge_release)
        if removed:
            print('[清理] 已删除 ' + ', '.join(f'{p}/' for p in removed))
        else:
            print('[清理] 无需清理（Release/ 下的日志/组态/启动器/旧 exe 一律保留）')

    if run_pyinstaller(out_dir, onefile) != 0:
        print('[失败] PyInstaller 打包失败，请检查上面的输出')
        return 1

    # onefile：exe 直接落在 Release/ 下；onedir：落在 Release/CM941Sim/ 下
    scan_dir = out_dir if onefile else os.path.join(out_dir, 'CM941Sim')
    target = os.path.join(scan_dir, f'CM941Sim_v{version}.exe')
    drop_stale(target)
    if rename_exe(scan_dir) != 0:
        print(f'[失败] 版本化命名失败；exe 仍在 {scan_dir} 下，'
              f'可手工执行 python scripts/tools/exe_version_rename.py --dir {scan_dir} --apply')
        return 1

    if not os.path.exists(target):
        print(f'[失败] 未找到预期产物 {target}')
        return 1

    problems, notes = verify_native_deps(scan_dir, onefile,
                                         os.path.join(ROOT, 'build', 'CM941Sim'),
                                         exe_path=target)
    for line in notes:
        print(f'[自检] {line}')
    if problems:
        print('[自检失败] 关键原生依赖与打包环境不一致，这份产物不要交付：')
        for line in problems:
            print(f'   X {line}')
        print('[自检失败] 处理：清 build/ 与 Release/ 后重新打包一次再验'
              '（根因见 docs/源码优化说明.md §9.24）')
        return 1
    print('[自检] 关键原生依赖与本机 Python 一致')

    print(f'[完成] {target}')
    print(f'[完成] 体积 {dir_size_mb(target):.1f} MB' +
          ('' if onefile else f'（含 _internal 共 {dir_size_mb(scan_dir):.1f} MB）'))
    if onefile:
        print('[提示] onefile：每次启动会先解压到 %TEMP%\\_MEIxxxx（约 1~3 秒），'
              '所以启动比 onedir 慢；好处是只有一个文件、不会丢 _internal。')
    print('[自检] 双击该 exe 应能出界面；日志写在 exe 同目录 cm941sim.log（按 20MB×5 轮转）')
    return 0


if __name__ == '__main__':
    sys.exit(main())
