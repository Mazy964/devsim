# -*- coding: utf-8 -*-
"""
把最新的 用户手册.html 刷进已打包的 onedir 产物（打包后临时改了手册时才需要）

说明：
- 正常情况下不需要本脚本：scripts/CM941Sim.spec 的 datas 已经会把 docs/用户手册.html
  一起打进 Release/CM941Sim/_internal/。
- 优化点：原来路径写死成 r'D:\\测试\\CM941Sim'，换机器/换目录就会失败。
- 源码按 src/scripts/docs/tests 分组、产物固定到交付根 Release/ 后：
  手册在 ROOT/docs 下，onedir 产物在 <交付根>/Release/CM941Sim/_internal 下。
- onefile 形态没有 _internal 目录，本脚本不适用（改手册直接重打包）。

用法：
    python scripts\\copy_manual.py
"""
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))     # scripts/
ROOT = os.path.dirname(HERE)                          # 源码树根 source/
DELIVER_ROOT = os.path.dirname(ROOT)                  # 交付根（含 Release/）
SOURCE = os.path.join(ROOT, 'docs', '用户手册.html')
DEST_DIR = os.path.join(DELIVER_ROOT, 'Release', 'CM941Sim', '_internal')


def main():
    dest = os.path.join(DEST_DIR, '用户手册.html')
    if not os.path.exists(SOURCE):
        print(f'[失败] 找不到源文件: {SOURCE}')
        return 1
    if not os.path.isdir(DEST_DIR):
        print(f'[失败] 找不到打包目录: {DEST_DIR}（先执行 python scripts/build_release.py）')
        return 1
    shutil.copy(SOURCE, dest)
    print(f'[OK] 已复制: {SOURCE} -> {dest}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
