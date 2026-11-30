# -*- mode: python ; coding: utf-8 -*-
"""
CM941Sim 打包脚本（PyInstaller）

优化说明（对照《优化建议.md》P1-2 / P1-3）：

1. excludes —— 裁剪无用依赖
   本工程应用代码只用到 scapy + tkinter + 标准库；numpy / matplotlib / PIL /
   tornado / jinja2 / pyreadline3 / psutil 等是由 scapy 的绘图层
   （scapy.libs.matplot，内部对 matplotlib 有 try/except ImportError 兜底）和
   numpy.testing 间接带进来的。实测原来 _internal 有 227MB，其中
   numpy 41MB + 重复的 libopenblas 36MB + matplotlib 11MB + PIL 3MB 等纯属浪费。
   ⚠️ 改 excludes 后必须回归：DHCP 设备启动/收发、静态设备收发、XML 导入导出、帮助菜单。

2. console=False —— 打包为窗口程序
   日志已由 GUI 日志框 + 日志文件承担（工作守则 8.3 的双日志机制）。
   需要控制台看详细日志时：把 console 改回 True，并设环境变量 CM941SIM_LOG_CONSOLE=1。

3. datas —— 只打包真正需要的资源
   原来整目录打包 xml文件信息，结果参考资料（第三方测试工具、标准 PDF、临时导出
   文件）全被塞进 _internal（现场出现过 75MB 的 NTEST_1.2.3.exe）。现在只带 XML 样例。

4. 版本资源 —— 单一样本来源
   从 src/version.py 的 APP_VERSION 生成 exe 属性里的版本信息，不再依赖外部
   version_info.txt（该文件在本目录并不存在，原 spec 引用它会让打包直接失败）。
   这样"界面标题 / exe 属性 / 文件名"三处版本天然一致，
   scripts/tools/exe_version_rename.py 也能据此规范命名。

5. 路径基准 —— 源码按 src/scripts/docs/tests 分组后的适配
   本 spec 在 scripts/ 下，项目根是它的上一级。所有路径都由 _project_root() 算成
   绝对路径，不再依赖"spec 与源码同级"这个旧假设：
       入口 script   ROOT/src/sim_gui.py
       pathex        ROOT/src（core/、adapters/ 和各模块都在这）
       datas         ROOT/docs/用户手册.html、ROOT/图标.jpg、ROOT/xml文件信息/...
   datas 的**目标**仍是 '.'，因此打包后手册/图标平铺在包根，
   sim_gui.get_resource_path() 靠 sys._MEIPASS 就能找到 —— 运行时布局不变。
"""
import os
import re

from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo,
    VarStruct, VSVersionInfo,
)

APP_NAME = 'CM941Sim'
APP_COMPANY = '杭州康吉森自动化科技有限公司'
APP_DESC = 'CM941Sim ModbusTCP 设备模拟器'


def _project_root():
    """
    项目根目录（含 src/、scripts/、docs/、tests/ 的那一级）。

    PyInstaller 会把 spec 所在目录注入为 SPECPATH。本 spec 在 ROOT/scripts 下，
    所以根是 SPECPATH 的上一级；同时兼容"SPECPATH 恰好就是根"以及从别处运行的情况。
    """
    candidates = []
    spec_path = globals().get('SPECPATH')
    if spec_path:
        candidates.append(os.path.abspath(spec_path))
    candidates.append(os.getcwd())
    for base in candidates:
        for probe in (base, os.path.dirname(base)):
            if probe and os.path.isdir(os.path.join(probe, 'src')):
                return probe
    here = os.path.dirname(os.path.abspath(globals().get('__file__', os.getcwd())))
    return os.path.dirname(here)


ROOT = _project_root()
SRC_DIR = os.path.join(ROOT, 'src')
DOCS_DIR = os.path.join(ROOT, 'docs')


def _read_app_version():
    """读取版本号：单一来源 src/version.py（前后端与打包脚本共用），缺失时回退 src/sim_gui.py"""
    for filename in ('version.py', 'sim_gui.py'):
        path = os.path.join(SRC_DIR, filename)
        if os.path.exists(path):
            with open(path, encoding='utf-8-sig') as f:
                found = re.search(r'APP_VERSION\s*=\s*["\']([^"\']+)["\']', f.read())
            if found:
                return found.group(1)
    return '0.0.0'


APP_VERSION = _read_app_version()
_version_parts = tuple(int(x) for x in (APP_VERSION.split('.') + ['0', '0', '0', '0'])[:4])

version_info = VSVersionInfo(
    ffi=FixedFileInfo(
        filevers=_version_parts,
        prodvers=_version_parts,
        mask=0x3f,
        flags=0x0,
        OS=0x40004,          # VOS_NT_WINDOWS32
        fileType=0x1,        # VFT_APP
        subtype=0x0,
        date=(0, 0),
    ),
    kids=[
        StringFileInfo([
            StringTable('080404B0', [     # 0804=简体中文, 04B0=Unicode
                StringStruct('CompanyName', APP_COMPANY),
                StringStruct('FileDescription', APP_DESC),
                StringStruct('FileVersion', APP_VERSION),
                StringStruct('InternalName', APP_NAME),
                StringStruct('OriginalFilename', APP_NAME + '.exe'),
                StringStruct('ProductName', APP_NAME),
                StringStruct('ProductVersion', APP_VERSION),
            ])
        ]),
        VarFileInfo([VarStruct('Translation', [2052, 1200])]),
    ],
)

# 只排除确认无用的重型依赖，宁少勿多；每加一项都要回归（见文件头说明）
EXCLUDES = [
    'matplotlib', 'mpl_toolkits', 'numpy', 'PIL', 'contourpy', 'kiwisolver',
    'tornado', 'jinja2', 'pyreadline3', 'psutil',
    'defusedxml', 'xml.dom', 'xml.sax', 'xmlrpc',
    'unittest', 'doctest', 'pydoc_data', 'pyparsing',
]

block_cipher = None

a = Analysis(
    [os.path.join(SRC_DIR, 'sim_gui.py')],
    pathex=[SRC_DIR],            # core/、adapters/ 与各模块都在 src 下
    binaries=[],
    datas=[
        # 源路径用绝对路径；目标保持 '.'，打包后资源平铺在包根（运行时布局不变）
        (os.path.join(DOCS_DIR, '用户手册.html'), '.'),
        (os.path.join(ROOT, '图标.jpg'), '.'),
        # 只带 XML 样例（文件对话框的初始目录就是 xml文件信息）
        (os.path.join(ROOT, 'xml文件信息', '附件2-XML文件示例'),
         os.path.join('xml文件信息', '附件2-XML文件示例')),
    ],
    hiddenimports=[
        'scapy.all',
        'scapy.layers.dhcp',
        'scapy.layers.l2',
        'scapy.layers.inet',
        'scapy.packet',
        'tkinter',
        'tkinter.ttk',
        'tkinter.scrolledtext',
        'tkinter.filedialog',
        'tkinter.messagebox',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
)
pyz = PYZ(a.pure)

# ---- 两种打包形态（用环境变量切换，默认 onedir）--------------------------------
#   产物目录由 build_release.py 用 `--distpath <交付根>/Release` 固定指定
#   （直接手工跑 PyInstaller 时才会落到 ./dist）：
#   onedir（默认）：产出 `Release/CM941Sim/CM941Sim_v<版本>.exe` + `_internal\`
#                   启动快（不用解压），但要保住整个目录，exe 不能单独拷走。
#   onefile：      产出单个 `Release/CM941Sim_v<版本>.exe`（约 17 MB），**没有 _internal**
#                   代价：每次启动把内容解压到 %TEMP%\_MEIxxxx，启动慢 1~3 秒。
#   build_release.py --onefile 会设置这个环境变量。
ONEFILE = os.environ.get('CM941SIM_ONEFILE', '') == '1'

if ONEFILE:
    # 单文件：binaries / datas 全部塞进 exe，不生成 COLLECT（也就没有 _internal）
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name=APP_NAME,
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        upx_exclude=[],
        runtime_tmpdir=None,
        console=False,           # 窗口程序；调试时可改 True 并设 CM941SIM_LOG_CONSOLE=1
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=os.path.join(ROOT, '图标.jpg'),
        version=version_info,    # 由 APP_VERSION 生成，不再依赖外部 version_info.txt
    )
else:
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name=APP_NAME,
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=False,           # 窗口程序；调试时可改 True 并设 CM941SIM_LOG_CONSOLE=1
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=os.path.join(ROOT, '图标.jpg'),
        version=version_info,    # 由 APP_VERSION 生成，不再依赖外部 version_info.txt
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.zipfiles,
        a.datas,
        strip=False,
        upx=False,
        upx_exclude=[],
        name=APP_NAME,
    )
