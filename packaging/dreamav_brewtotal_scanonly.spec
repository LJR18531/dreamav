# -*- mode: python ; coding: utf-8 -*-
"""Headless BrewTotal scan-only onedir package.

Included: local scan engines, models, YARA/PEiD, unpack tools, hash lists.
Excluded: active defense (guard/WESP/R0/driver), URL feed/browser extension,
CloudMirror / CloudMirror Pro / sandbox, GUI/webhost.
"""

import os
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_dynamic_libs

ROOT = Path(SPECPATH).resolve().parent
DATA = ROOT / "data"
MODELS = DATA / "models"

MODEL_FILES = [
    "tree_v20_hdr.txt",
    "tree_v20_hdr.meta.json",
    "tree_v28.txt",
    "tree_v28.meta.json",
    "stack_v2.json",
    "retrain_20261211_gbdt.txt",
    "retrain_20261211_extra.txt",
    "retrain_20261211_gbdt_deep.txt",
    "retrain_20261211_dart.txt",
    "retrain_20261211_gbdt_full191k.txt",
    "ecsa_v2_20261211.onnx",
    "ecsa_v2_4x64_20261211.onnx",
    "ecsa_v3_4x64_20261212.onnx",
    "malconv.onnx",
    "malconv.onnx.meta.json",
    "malconv.onnx.json",
    "malconv.meta.json",
    "vision/bitremal.onnx",
    "vision/bitremal.meta.json",
    "knn/index.npz",
    "knn/index.meta.json",
    "knn/families.json",
    "knn/sha.json",
    "openset/prod/meta.json",
    "openset/prod/prototypes.npz",
    "openset/prod/encoder.onnx",
]

datas = []
for rel in MODEL_FILES:
    src = MODELS / rel
    if src.exists():
        datas.append((str(src), str(Path("data/models") / Path(rel).parent)))

# ECSA ONNX tokenizer: native TriplePrism decoder + MINT license notices.
TRIPLEPRISM = ROOT / "data" / "external" / "TriplePrism-master"
for name in ("tripleprism.dll", "LICENSE-MINT", "LICENSE-MINT-CODE", "LICENSE-MINT-DATA"):
    src = TRIPLEPRISM / name
    if src.exists():
        datas.append((str(src), "data/external/TriplePrism-master"))

# Local YARA rules + the built-in PEiD database. Do NOT copy the URL blacklist.
rules_dir = DATA / "rules"
if rules_dir.exists():
    for rule in sorted(rules_dir.glob("*.yar")):
        datas.append((str(rule), "data/rules"))
    peid = rules_dir / "peid"
    if peid.exists():
        datas.append((str(peid), "data/rules/peid"))

external_rules = Path(r"E:\le\rules")
if external_rules.exists():
    datas.append((str(external_rules), "data/rules_external"))

# File-hash allow/deny lists (not malicious-URL interception).
for name in ("hash_blacklist.txt", "hash_whitelist.txt"):
    src = MODELS / name
    if src.exists():
        datas.append((str(src), "data/models"))

# Unpack/UPX tools needed for complete scanning.
for rel in ("tools/unpack_tools", "tools/upx"):
    src = ROOT / rel
    if src.exists():
        datas.append((str(src), rel.replace("\\", "/")))

hiddenimports = [
    "dreamav.protocol.brewtotal",
    "dreamav.scan.engine",
    "dreamav.scan.modern",
    "dreamav.scan.fpguard",
    "dreamav.scan.scripts",
    "dreamav.scan.receptor",
    "dreamav.scan.receptor_worker",
    "dreamav.scan.openset",
    "dreamav.scan.neighbors",
    "dreamav.scan.heuristics",
    "dreamav.scan.downloader",
    "dreamav.scan.explain",
    "dreamav.scan.trusted_signers",
    "dreamav.scan.verdict",
    "dreamav.scan.categories",
    "dreamav.scan.exclusions",
    "dreamav.scan.file_meta",
    "dreamav.scan.pe_lite",
    "dreamav.scan.static_intel",
    "dreamav.scan.macro",
    "dreamav.scan.formats",
    "dreamav.scan.pyscan",
    "dreamav.scan.fingerprint",
    "dreamav.scan.fingerprint_temporal",
    "dreamav.authstream",
    "dreamav.report.security_log",
    "dreamav.engines",
    "dreamav.features.pe_features",
    "dreamav.models.tree",
    "dreamav.models.cnn",
    "dreamav.models.fusion",
    "dreamav.models.stack_fusion",
    "dreamav.models.ecsa_onnx",
    "dreamav.features.tripleprism_features",
    "dreamav.vision.bitremal",
    "dreamav.rules.yara_engine",
    "dreamav.rules.hashes",
    "dreamav.packers.emu_worker",
    "dreamav.packers.enzyme",
    "dreamav.packers.vmunpack",
    "dreamav.packers.installer",
    "dreamav.packers.peid",
    "dreamav.packers.catalog",
    "dreamav.packers.generic",
    "dreamav.packers.nspack",
    "dreamav.packers.asar",
    "dreamav.emu.core",
    "dreamav.trust.store",
]

binaries = []
_ONNX_DROP = ("onnxruntime/quantization", "onnxruntime/tools", "onnxruntime/transformers",
              "onnxruntime/backend", "onnxruntime/datasets")


def _keep_asset(pkg, entry):
    if Path(entry[0]).suffix.lower() in (".lib", ".h", ".hpp", ".pdb"):
        return False
    if pkg == "onnxruntime":
        dest = str(entry[1] if len(entry) > 1 else entry[0]).replace("\\", "/").lstrip("/").rstrip("/")
        if any(dest == prefix or dest.startswith(prefix + "/") for prefix in _ONNX_DROP):
            return False
    return True


for pkg in ("lightgbm", "onnxruntime", "yara", "capstone", "unicorn",
            "py7zr", "pefile", "pyzipper"):
    try:
        pkg_datas, pkg_binaries, pkg_hidden = collect_all(pkg)
        if pkg == "onnxruntime":
            pkg_hidden = [name for name in pkg_hidden if not name.startswith(
                tuple(prefix.replace("/", ".") for prefix in _ONNX_DROP))]
        # 编译头文件/静态库/PDB 不属于运行时；在进入 Analysis 前就过滤，
        # 避免 collect_all 把 .lib/.h 打进发布包后再靠脚本删除。
        datas += [entry for entry in pkg_datas if _keep_asset(pkg, entry)]
        binaries += [entry for entry in pkg_binaries if _keep_asset(pkg, entry)]
        hiddenimports += pkg_hidden
    except Exception as exc:  # pragma: no cover - build-time fallback
        print(f"[spec] collect_all({pkg}) skipped: {exc}")

try:
    binaries += collect_dynamic_libs("lightgbm")
except Exception:
    pass

excludes = [
    "torch", "torchvision", "torchaudio",
    "PyQt5", "PyQt6", "PySide2", "PySide6",
    "pandas", "sklearn", "matplotlib", "IPython", "notebook", "jupyter",
    "tkinter", "webview", "gevent", "pythonnet", "clr_loader", "clr", "PIL", "pytest", "_pytest",
    # 推理只需要 scipy.sparse；排除其它子模块和 onnx 导出/训练工具。
    "onnx",
    "scipy.cluster", "scipy.constants", "scipy.datasets", "scipy.differentiate",
    "scipy.fft", "scipy.fftpack", "scipy.integrate", "scipy.interpolate",
    "scipy.io", "scipy.linalg", "scipy.ndimage", "scipy.odr", "scipy.optimize",
    "scipy.signal", "scipy.special", "scipy.spatial", "scipy.stats",
    "scipy.sparse.linalg", "scipy.sparse.csgraph", "scipy.sparse.tests",
    # Active defense / network policy / kernel / GUI.
    "dreamav.guard", "dreamav.wesp", "dreamav.r0", "dreamav.network",
    "dreamav.gui", "dreamav.gui_web", "dreamav.cli", "dreamav.crypto",
    "dreamav.shell", "dreamav.cloudmirror", "dreamav.scan.sandbox",
    # URL feed / browser extension and unrelated side modules.
    "dreamav.scan.url_feeds", "dreamav.scan.url_library",
    "dreamav.scan.removable", "dreamav.scan.schedule", "dreamav.scan.startup",
    "dreamav.scan.process_actions", "dreamav.scan.quarantine",
    "dreamav.scan.index", "dreamav.scan.history", "dreamav.scan.netmon",
]

a = Analysis(
    [str(ROOT / "packaging" / "brewtotal_launcher.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="DreamAV.BrewTotal",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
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
    upx=False,
    name="DreamAV",
)
