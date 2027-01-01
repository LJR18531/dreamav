"""只收集 LightGBM 自身的原生库。

PyInstaller 自带 hook-lightgbm 会顺带 collect_dynamic_libs('scipy'/'sklearn')，
即使这两个训练期依赖已进入 excludes，也会把 19MB+ 的 OpenBLAS 等 DLL 塞进发布包。
"""

from PyInstaller.utils.hooks import collect_dynamic_libs

binaries = collect_dynamic_libs("lightgbm")