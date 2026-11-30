# -*- coding: utf-8 -*-
"""
[已废弃] 与 copy_manual.py 功能重复，保留仅为兼容旧习惯，内部直接调用 copy_manual。

新流程用 scripts/build_release.py 打包即可（spec 会自动带上 docs/用户手册.html）。
"""
from copy_manual import main

if __name__ == '__main__':
    raise SystemExit(main())
