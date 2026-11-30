# -*- coding: utf-8 -*-
"""
清理 PyInstaller 打包产物（源码树 build/ 与交付根 Release/）

优化点：原来把工程路径写死成 r'D:\\测试\\CM941Sim'，换台机器/换目录就静默清不掉，
现在统一以**源码树根 / 交付根**为基准（本文件在 scripts/ 下，源码树根是它的上一级，
交付根再上一级）。

清理范围：
    <源码树根>/build        PyInstaller 中间产物（--workpath）
    <源码树根>/dist         旧版产物目录（产物改到 Release/ 之前的遗留，见到就清）
    <交付根>/Release        **只清打包产物**（onedir 的 CM941Sim/ 目录），
                            日志/组态 json/启动器 cmd/历次 A/B 用的旧 exe 一律保留

⚠️ 2026-09-20 事故：原来这里是 `rmtree(Release)` 整目录删除，一次 v1.0.31 打包把
`cm941sim.log`（4.5MB 运行日志）、`cm941sim_cm941sim_devices.json`（100 台组态）、
`启动复测_旋钮关.cmd`、历次 `CM941Sim_v1.0.2x~30.exe` 全部删掉；而整个 `CM941Sim/`
在 `.gitignore` 里（第 28 行），git 与回收站都救不回来。故改为"只清产物"；
确需整目录清空时用 `--purge-release`（build_release.py 同名开关）。

可被 build_release.py 复用，也可直接运行：
    python scripts\\clean_build.py
    python scripts\\clean_build.py --purge-release    # 危险：整目录清 Release/
"""
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                  # 源码树根 source/
DELIVER_ROOT = os.path.dirname(ROOT)          # 交付根（与源码树并列，含 Release/）

# Release/ 下**永远不删**的扩展名（数据与工具，不是打包产物）
RELEASE_KEEP_SUFFIX = ('.log', '.json', '.cmd', '.bat', '.md', '.txt', '.ini', '.xml', '.pcapng')

# (基准目录, 目录名)
# PyInstaller 的二进制缓存（位置随版本/环境而变，全清掉）：2026-09-15 的 Tcl/Tk 版本错配
# 就属于"收集到了不该收集的旧二进制"这一类，清缓存能让下次构建重新收集。
CACHE_DIRS = tuple(
    p for p in (os.path.join(os.environ.get('LOCALAPPDATA', ''), 'pyinstaller'),
                os.path.join(os.environ.get('APPDATA', ''), 'pyinstaller'),
                os.path.join(os.environ.get('TEMP', ''), 'pyinstaller'),
                os.path.join(os.environ.get('TMP', ''), 'pyinstaller'))
    if p and os.path.basename(os.path.dirname(p))
)

TARGETS = (
    (ROOT, 'build'),
    (ROOT, 'dist'),
    (DELIVER_ROOT, 'Release'),
)


def clean_release_products(release_dir):
    """
    只清 Release/ 里的**打包产物**：onedir 的 `CM941Sim/` 目录。

    保留：日志(`*.log`)、组态(`*.json`)、启动器(`*.cmd`)、说明(`*.md/*.txt`)、
    **所有旧 exe**(版本 A/B 要用 —— 历次交付都靠它做对照)。返回是否有删除动作。
    """
    if not os.path.isdir(release_dir):
        return False
    removed_any = False
    for name in os.listdir(release_dir):
        path = os.path.join(release_dir, name)
        if os.path.isdir(path):
            if name.lower().startswith('cm941sim'):        # onedir 产物目录
                shutil.rmtree(path, ignore_errors=True)
                removed_any = True
            continue
        # 非目录：日志/组态/启动器/旧 exe 全部保留（exe 由 PyInstaller --noconfirm 覆盖）
        if name.lower().endswith(RELEASE_KEEP_SUFFIX):
            continue
    return removed_any


def clean(targets=TARGETS, purge_release=False):
    """
    删除产物目录 + PyInstaller 二进制缓存，返回实际删除的项。

    `Release/` 默认**只清产物**（见 `clean_release_products`）；`purge_release=True`
    才恢复旧的整目录删除行为（2026-09-20 事故之后加的开关）。
    """
    removed = []
    for cache in CACHE_DIRS:
        if cache and os.path.isdir(cache):
            shutil.rmtree(cache, ignore_errors=True)
            removed.append('pyinstaller-cache:' + cache)
    for base, name in targets:
        path = os.path.join(base, name)
        if not os.path.exists(path):
            continue
        rel = os.path.relpath(path, DELIVER_ROOT).replace('\\', '/')
        if name == 'Release' and not purge_release:
            if clean_release_products(path):
                removed.append(rel + '(仅打包产物)')
            continue
        shutil.rmtree(path, ignore_errors=True)
        removed.append(rel)
    return removed


if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser(description='清理打包产物（默认保留 Release/ 下的日志/组态/启动器/旧 exe）')
    ap.add_argument('--purge-release', action='store_true',
                    help='危险：整目录删除 Release/（连日志、组态、启动器、旧 exe 一起删）')
    _args = ap.parse_args()
    _removed = clean(purge_release=_args.purge_release)
    for name in _removed:
        print(f'[OK] 已删除 {name}')
    if not _removed:
        print('无需清理')
    print('done')
