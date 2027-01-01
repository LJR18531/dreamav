# -*- mode: python ; coding: utf-8 -*-
"""DreamAV 合作加载器 onedir 发布包（CLI，控制台程序）。

用法：
    .venv\\Scripts\\pyinstaller.exe --noconfirm --clean packaging\\partner_loader.spec

输出：
    dist\\DreamAVPartnerLoader\\DreamAVPartnerLoader.exe + _internal\\
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent

hiddenimports = [
    "dreamav.partner.loader",
    "dreamav.partner.client",
    "dreamav.partner.console",
    "dreamav.partner.wesp_runtime",
    "dreamav.onboarding",
    "dreamav.r0.client",
    "dreamav.r0.filter_client",
    "dreamav.network.wfp_client",
    "dreamav.network_control",
    "dreamav.guard.driver_client",
    "dreamav.guard.rules",
    "dreamav.wesp.api",
    "dreamav.wesp.worker",
    "dreamav.wesp.monitor",
    "dreamav.wesp.probe",
    "dreamav.wesp.defense",
    "dreamav.wesp.tagging",
]

a = Analysis(
    [str(ROOT / "packaging" / "partner_loader_launcher.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[
        # MIT + NO CLAUDE（MITNC-1.1，正式名 MIT + No Claude License；仅排除 Claude，其余 AI 允许）要求所有副本附带完整许可；
        # onedir 布局下落到 _internal/LICENSE。
        (str(ROOT / "dreamav" / "partner" / "LICENSE"), "."),
    ],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "torch", "torchvision", "torchaudio", "numpy", "pandas", "sklearn",
        "matplotlib", "onnxruntime", "PyQt5", "PIL", "cv2", "scipy",
        "tkinter", "pytest", "IPython", "jupyter", "notebook",
    ],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="DreamAVPartnerLoader",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="DreamAVPartnerLoader",
)