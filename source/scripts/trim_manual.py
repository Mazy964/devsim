# -*- coding: utf-8 -*-
"""
[文档维护一次性脚本] 修剪 docs/用户手册.md：删除第 12 章及之后的内容

优化点：
1. 原来输入/输出都指向写死的 r'D:\\测试\\CM941Sim\\用户手册.md'，换机器就跑不了；
   现在以**项目根**为基准（本文件在 scripts/ 下，手册在 ROOT/docs 下）。
2. 原来是原地覆盖，误跑一次文档就残缺了；现在默认只预览，加 --apply 才写入，
   且写入前先备份成 用户手册.md.bak。

用法：
    python scripts\\trim_manual.py            # 预览（不改文件）
    python scripts\\trim_manual.py --apply    # 真正修剪（自动备份原文件）
"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))     # scripts/
ROOT = os.path.dirname(HERE)                          # 项目根
MANUAL = os.path.join(ROOT, 'docs', '用户手册.md')


def main():
    apply_changes = '--apply' in sys.argv[1:]

    if not os.path.exists(MANUAL):
        print(f'[失败] 找不到 {MANUAL}')
        return 1

    with open(MANUAL, 'r', encoding='utf-8') as f:
        lines = f.readlines()

    chapter_12_start = None
    for i, line in enumerate(lines):
        if line.startswith('## 12. '):
            chapter_12_start = i
            print(f'第12章开始于第 {i + 1} 行')
            break

    if chapter_12_start is None:
        print('未找到第12章，无需修剪')
        return 0

    while chapter_12_start > 0 and lines[chapter_12_start - 1].strip() == '':
        chapter_12_start -= 1

    remain = ''.join(lines[:chapter_12_start])
    print(f'将保留 {chapter_12_start} 行（原 {len(lines)} 行），删除第12章起的内容')

    if not apply_changes:
        print('（预览模式，未修改文件；加 --apply 才写入）')
        return 0

    shutil.copy(MANUAL, MANUAL + '.bak')
    with open(MANUAL, 'w', encoding='utf-8') as f:
        f.write(remain)
    print(f'[OK] 已修剪并备份为 {os.path.basename(MANUAL)}.bak')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
