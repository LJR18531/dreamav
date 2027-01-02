# -*- mode: python ; coding: utf-8 -*-
"""Headless BrewTotal scan-only onedir package (all local engines, v0.37.5+).

Included: all 13 local scan engines (tree/CNN/YARA/烛鉴 hashes/PEiD/Enzyme/
KNN/openset/modern/scripts/fpguard/烛龙 cobra/vision), models, YARA/PEiD,
unpack tools, hash lists, and DreamAV Intel SQLite (烛鉴 Fingerprint Pack).
Excluded: 云镜 Receptor, 云镜 Pro CloudMirror / external sandbox, network
cloud calls, active defense (guard/WESP/R0/driver), URL feed, GUI/webhost.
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
    "leakfree_v1_tree.txt",
    "leakfree_v1_tree.meta.json",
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
    "installer_inner_platt.json",
    "installer_inner_platt_fast.json",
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
    # 第三方开源 YARA 规则包（MIT / BSD-2 / BSD-3 / Apache-2.0，由 tools/sync_open_source_yara.py 同步到 data/rules/oss）
    oss_rules = rules_dir / "oss"
    if oss_rules.exists():
        datas.append((str(oss_rules), "data/rules/oss"))

external_rules = Path(r"E:\le\rules")
if external_rules.exists():
    datas.append((str(external_rules), "data/rules_external"))

# File-hash allow/deny lists (not malicious-URL interception).
for name in ("hash_blacklist.txt", "hash_whitelist.txt"):
    src = MODELS / name
    if src.exists():
        datas.append((str(src), "data/models"))

# DreamAV 自有情报库（烛鉴 hashes 引擎的 Fingerprint Pack / 风险库等运行期数据）。
# 只带运行期 SQLite + manifest；不把 TSV 导出和任何个人路径打进发布包。
for name in ("dreamav_intel.sqlite3", "dreamav_intel_manifest.json"):
    src = DATA / "intel" / name
    if src.exists():
        datas.append((str(src), "data/intel"))

# 烛龙 DNA 家族库（tools/build_cobra_dna.py + tools/import_online_yara_dna.py 生成）。
cobra_dna = DATA / "cobra" / "dna.json"
if cobra_dna.exists():
    datas.append((str(cobra_dna), "data/cobra"))
# 在线规则派生种子的第三方声明与许可证文本
cobra_notices = DATA / "cobra" / "THIRD_PARTY_NOTICES.md"
if cobra_notices.exists():
    datas.append((str(cobra_notices), "data/cobra"))
cobra_licenses = DATA / "cobra" / "licenses"
if cobra_licenses.is_dir():
    datas.append((str(cobra_licenses), "data/cobra/licenses"))

# Unpack/UPX tools needed for complete scanning.
for rel in ("tools/unpack_tools", "tools/upx"):
    src = ROOT / rel
    if src.exists():
        datas.append((str(src), rel.replace("\\", "/")))

# Anvil-SAMS native masked-matching backend for PEiD (optional, but the BrewTotal
# package ships it): DLLs + upstream MINT/MINT-CODE license notices.  Missing DLL
# only degrades to the pyahocorasick path; redistribution requires the notices.
sams_dir = ROOT / "tools" / "anvil-sams"
if sams_dir.exists():
    datas.append((str(sams_dir), "tools/anvil-sams"))
anvil_notices = ROOT / "third_party" / "anvil-sams"
if anvil_notices.exists():
    for name in ("LICENSE-MINT", "LICENSE-MINT-CODE", "MINT-COMPONENTS.toml", "README.md"):
        notice = anvil_notices / name
        if notice.exists():
            datas.append((str(notice), "third_party/anvil-sams"))

# DreamAV Rust 核心 DLL：加速扫描前缀读取/整文件哈希；缺失时自动回退 Python。
core_dll = ROOT / "rust" / "dreamav-core" / "target" / "release" / (
    "dreamav_core.dll" if os.name == "nt" else "libdreamav_core.so")
if core_dll.exists():
    datas.append((str(core_dll), "rust/dreamav-core"))
    for cli_name in ("dreamav-core-cli.exe", "dreamav-core-cli") if os.name == "nt" else ("dreamav-core-cli",):
        core_cli = ROOT / "rust" / "dreamav-core" / "target" / "release" / cli_name
        if core_cli.exists():
            datas.append((str(core_cli), "rust/dreamav-core"))
            break
    for name in ("README.md", "THIRD_PARTY_NOTICES.md"):
        notice = ROOT / "rust" / "dreamav-core" / name
        if notice.exists():
            datas.append((str(notice), "rust/dreamav-core"))

hiddenimports = [
    "dreamav.protocol.brewtotal",
    "dreamav.rust_core",
    "dreamav.crypto.pq",
    "dreamav.scan.engine",
    "dreamav.scan.modern",
    "dreamav.scan.fpguard",
    "dreamav.scan.scripts",
    "dreamav.scan.script_intent",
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
    "dreamav.intel.store",
    "dreamav.cobra",
    "dreamav.cobra.cleaner",
    "dreamav.cobra.dispatcher",
    "dreamav.cobra.dna",
    "dreamav.cobra.hvm",
    "dreamav.cobra.object_id",
    "dreamav.cobra.pe_infection",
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
# 与主 spec 一致：原生库交给 hooks/定向收集，过滤静态 .lib，避免把
# scipy/onnx 等训练期依赖带入扫描包（BrewTotal 的引擎不需要它们）。
for pkg in ("yara", "unicorn", "py7zr", "pefile", "pyzipper"):
    try:
        pkg_datas, pkg_binaries, pkg_hidden = collect_all(pkg)
        datas += [item for item in pkg_datas if not str(item[0]).lower().endswith((".lib", ".a"))]
        binaries += [item for item in pkg_binaries if not str(item[0]).lower().endswith((".lib", ".a"))]
        hiddenimports += pkg_hidden
    except Exception as exc:  # pragma: no cover - build-time fallback
        print(f"[spec] collect_all({pkg}) skipped: {exc}")

for pkg in ("onnxruntime", "lightgbm", "capstone"):
    try:
        binaries += [
            item for item in collect_dynamic_libs(pkg)
            if not str(item[0]).lower().endswith((".lib", ".a"))
        ]
    except Exception as exc:
        print(f"[spec] collect_dynamic_libs({pkg}) skipped: {exc}")

excludes = [
    "torch", "torchvision", "torchaudio",
    "PyQt5", "PyQt6", "PySide2", "PySide6",
    "pandas", "sklearn", "scipy", "matplotlib", "IPython", "notebook", "jupyter",
    "onnx", "ml_dtypes", "sympy",
    "tkinter", "webview", "gevent", "pythonnet", "PIL",
    # Active defense / network policy / kernel / GUI.
    "dreamav.guard", "dreamav.wesp", "dreamav.r0", "dreamav.network",
    "dreamav.gui", "dreamav.gui_web", "dreamav.cli", "dreamav.crypto",
    "dreamav.shell", "dreamav.cloudmirror", "dreamav.scan.sandbox",
    # 云镜（Receptor 行为模拟）：BrewTotal 平台版只保留扫描能力，不带行为模拟。
    "dreamav.scan.receptor", "dreamav.scan.receptor_worker", "dreamav.scan.deep",
    # 扫描缓存：平台版不用缓存（cache.enabled=false 时引擎不会导入它），连模块都不打包。
    "dreamav.scan.cache",
    # URL feed / browser extension and unrelated side modules.
    "dreamav.scan.url_feeds", "dreamav.scan.url_library",
    "dreamav.scan.removable", "dreamav.scan.schedule", "dreamav.scan.startup",
    "dreamav.scan.process_actions", "dreamav.scan.quarantine",
    "dreamav.scan.index", "dreamav.scan.history", "dreamav.scan.netmon",
]

_SLIM_BLOCKED_PARTS = {
    "scipy", "scipy.libs", "sklearn", "onnx", "onnx.libs", "ml_dtypes", "sympy",
}


def _slim_toc(items):
    out = []
    for item in items:
        text = " ".join(str(part) for part in item[:2]).replace("\\", "/").lower()
        parts = {part for part in text.split("/") if part}
        if parts & _SLIM_BLOCKED_PARTS:
            continue
        if text.endswith((".lib", ".a", ".pdb")):
            continue
        out.append(item)
    return out


a = Analysis(
    [str(ROOT / "packaging" / "brewtotal_launcher.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[str(ROOT / "packaging" / "pyi_hooks")],
    hooksconfig={},
    runtime_hooks=[str(ROOT / "packaging" / "pyi_hooks" / "rthook_scipy_shim.py")],
    excludes=excludes,
    noarchive=False,
)
a.binaries = _slim_toc(a.binaries)
a.datas = _slim_toc(a.datas)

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
