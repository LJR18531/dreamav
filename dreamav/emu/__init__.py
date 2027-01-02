"""Enzyme 第 3 层（VM/壳内存脱壳）与 Receptor 行为模拟的公共基础设施。

核心是 :mod:`dreamav.emu.core` 里的最小 PE 指令级模拟器：它用 unicorn 在
**本进程内**解释执行 PE 的入口点，绝不调用 CreateProcess、绝不写盘、绝不联网。
所有 Win32 API 都由 Python 桩模拟，参数与返回值语义按真实 API 尽量对齐。
"""

from .core import (
    Budget,
    Dump,
    EmulationResult,
    Emulator,
    rebuild_file_image,
    valid_pe_blob,
)

__all__ = ["Budget", "Dump", "EmulationResult", "Emulator", "rebuild_file_image", "valid_pe_blob"]
