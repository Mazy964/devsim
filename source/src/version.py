# -*- coding: utf-8 -*-
"""
版本号唯一来源。

前后端分层后，GUI（sim_gui.py）、后端（core/）、打包脚本（CM941Sim.spec /
build_release.py）都要能拿到同一个版本号，所以集中放在这里：

    APP_VERSION      "1.0.40"       —— 用于标题栏、exe 文件属性、cm941sim_devices.json 之外的一切
    APP_VERSION_TAG  "v1.0.40"      —— 用于文件名/工具识别（tools/exe_version_rename.py）

改版本号只改这一个文件；sim_gui.py 的模块文档字符串里也保留了 "版本 v1.0.40"，
是为了让"从 exe 内嵌字节码里读版本号"的命名工具仍然有效（见 tools/exe_version_rename.py）。
两处必须同步改，否则打包脚本按 APP_VERSION 找的文件名会和命名工具产出的名字对不上。
"""

APP_VERSION = "1.0.40"
APP_VERSION_TAG = "v" + APP_VERSION
