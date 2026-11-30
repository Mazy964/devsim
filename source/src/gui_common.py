# -*- coding: utf-8 -*-
"""sim_gui 前端共享基础设施（LiveConfig + 资源路径 + 设备名工具）。
从 sim_gui.py 拆出，供 gui/ 各 mixin 与 sim_gui.py 共同引用，避免循环 import。"""
import os
import re
import sys
from sim_logger import logger

class LiveConfig(dict):
    """
    前端侧的"内存配置工作副本"。

    分层规则要求前端**不与后端共享可变对象**：以前界面直接拿着
    `device.memory_config[mem_type]` 这个后端 dict 改，改的是后端内部状态。
    现在界面拿到的是这个副本 —— 用法和普通 dict 完全一样（弹出框里的
    config['count'] = ... / config['value'] = ... 一行都不用改），
    每次写回都自动经 BackendAPI 交回后端，前后端各持一份。

    apply=False 表示只落配置、不立刻推给运行中的从站实例：运行时应用仍然由
    调用方显式触发的那些接口完成，保持原来的生效时机不变。
    """

    def __init__(self, backend, device_id, mem_type, data=None):
        super().__init__(data or {})
        self._backend = backend
        self._device_id = device_id
        self._mem_type = mem_type

    def _flush(self):
        try:
            self._backend.update_memory_config(self._device_id, self._mem_type,
                                               dict(self), apply=False)
        except Exception as exc:  # 后端拒绝（设备已删除等）不应打断界面
            logger.error(f"内存配置写回后端失败: {exc}")

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        self._flush()

    def __delitem__(self, key):
        super().__delitem__(key)
        self._flush()

    def update(self, *args, **kwargs):
        super().update(*args, **kwargs)
        self._flush()

    def pop(self, *args):
        result = super().pop(*args)
        self._flush()
        return result

    def clear(self):
        super().clear()
        self._flush()

    def setdefault(self, key, default=None):
        existed = key in self
        result = super().setdefault(key, default)
        if not existed:
            self._flush()
        return result

def _resource_bases():
    """
    资源查找的候选根目录，按优先级排列：

    1. 打包后：`sys._MEIPASS`（spec 的 datas 把手册/图标/XML 样例平铺在包根）
    2. 开发时：本文件所在目录 `src\\`
    3. 开发时：项目根目录（`src\\` 的上一级）
    4. 开发时：项目根下的 `docs\\`（源码整理后手册放这里）

    源码按 src/scripts/docs/tests 分组后，资源不再和 sim_gui.py 同级，
    所以这里做多候选查找，而不是假定"资源就在本文件旁边"。
    """
    bases = []
    meipass = getattr(sys, '_MEIPASS', None)
    if meipass:
        bases.append(meipass)
    src_dir = os.path.dirname(os.path.abspath(__file__))
    root_dir = os.path.dirname(src_dir)
    for candidate in (src_dir, root_dir, os.path.join(root_dir, 'docs')):
        if candidate not in bases:
            bases.append(candidate)
    return bases


def get_resource_path(relative_path):
    """
    获取资源文件的绝对路径（兼容开发环境、打包后环境与分组后的目录结构）

    Args:
        relative_path: 相对路径，如 "用户手册.html"

    Returns:
        资源文件的绝对路径；都没找到时返回第一候选下的路径（便于报错信息显示预期位置）
    """
    bases = _resource_bases()
    for base_path in bases:
        candidate = os.path.join(base_path, relative_path)
        if os.path.exists(candidate):
            return candidate
    return os.path.join(bases[0], relative_path)


def get_data_dir(relative_path):
    """
    获取样例数据目录（如 "xml文件信息"）—— 找不到时返回第一候选下的路径。

    与 get_resource_path 的区别：这里要的是一个**目录**，且允许它不存在
    （tkinter 的 initialdir 指向不存在的目录时会自动回退，不会崩）。
    """
    bases = _resource_bases()
    for base_path in bases:
        candidate = os.path.join(base_path, relative_path)
        if os.path.isdir(candidate):
            return candidate
    return os.path.join(bases[0], relative_path)

# 设备状态枚举
# 设备领域模型统一由后端提供（前后端共用同一份定义，见 core/models.py）
# 原来这些类定义在这里，已搬到 core，GUI 只做复用。
def contains_chinese(text: str) -> bool:
    """检查字符串是否包含中文字符"""
    return bool(re.search(r'[\u4e00-\u9fff]', text))

def to_ascii_device_name(name: str) -> str:
    """
    将设备名称转换为纯ASCII字符
    如果包含中文，返回默认英文名称前缀
    """
    if contains_chinese(name):
        # 如果包含中文，使用默认英文名称
        return "Device"
    
    # 移除非ASCII字符（只保留字母、数字、连字符和下划线）
    ascii_name = re.sub(r'[^\x00-\x7F]+', '', name)  # 移除非ASCII字符
    ascii_name = re.sub(r'[^a-zA-Z0-9_-]', '_', ascii_name)  # 将其他字符替换为下划线
    
    # 如果结果为空，返回默认名称
    if not ascii_name:
        return "Device"
    
    return ascii_name[:12]  # 限制长度为12个字符
