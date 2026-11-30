# -*- coding: utf-8 -*-
"""
从源码直接启动 GUI（开发用入口，等价于双击 scripts\\启动GUI.bat）

源码按 src/scripts/docs/tests 分组后，应用源码在 ROOT/src 下，
所以这里先把 ROOT/src 加进 sys.path，再 import sim_gui。
"""

import sys
import os

# 本文件在 scripts/ 下；项目根是上一级，应用源码在 ROOT/src
scripts_dir = os.path.dirname(os.path.abspath(__file__))
root_dir = os.path.dirname(scripts_dir)
src_dir = os.path.join(root_dir, 'src')
if src_dir not in sys.path:
    sys.path.insert(0, src_dir)

try:
    from sim_logger import logger

    logger.info("正在启动CM941Sim GUI")
    logger.info("=" * 60)

    from sim_gui import main

    logger.info("GUI模块加载成功")
    logger.info("=" * 60)

    main()

except ImportError as e:
    print(f"导入错误: {e}")
    print("\n请确保:")
    print(f"1. 应用源码完整（应有 {os.path.join(src_dir, 'sim_gui.py')}）")
    print("2. 已安装必要的依赖包: pip install -r requirements.txt")
    input("\n按Enter键退出...")
    sys.exit(1)

except Exception as e:
    print(f"启动失败: {e}")
    import traceback
    traceback.print_exc()
    input("\n按Enter键退出...")
    sys.exit(1)
