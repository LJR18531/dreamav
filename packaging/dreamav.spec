# -*- mode: python ; coding: utf-8 -*-
"""DreamAV 发布包（PyInstaller onedir）。

目标：双击 ``DreamAV.exe`` 打开本地 Web 界面，或 ``DreamAV.exe scan <路径>`` 走 CLI。
刻意不打包的东西及原因：
- torch（513MB）：CNN 推理已导出成 ``malconv.onnx``，由 onnxruntime 跑，实测快 1.9×、
  与 torch 最大误差 1.2e-07；
- PyQt5（142MB）：界面走 Web（本地 HTTP + 默认浏览器），不需要 Qt；
- pandas / sklearn / matplotlib：训练、评测和源码版研究工具依赖，扫描运行时用不到。
"""

import os
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_dynamic_libs

ROOT = Path(SPECPATH).resolve().parent
DATA = ROOT / "data"
MODELS = DATA / "models"

# ---------------------------------------------------------------- 运行时资产
# 只带生产用到的那几个模型，data/models 下还有 300MB+ 的调参与容量扫描产物
MODEL_FILES = [
    "tree_lgbm.txt",
    "tree_lgbm.meta.json",
    # V11 高召回档（可选）：默认不加载；在 exe 旁的 config.json 里显式指定
    # models.tree / models.tree_meta 才会用，见“使用说明.txt”。
    "tree_v11_12b.txt",
    "tree_v11_12b.meta.json",
    # 新样本辅助树（2026-11-21）：高召回档可配 models.tree_aux 与 0.85 阈值，
    # 与 v11_12b 取 max；只加载不默认参与。
    "tree_v12b_1to1.txt",
    "tree_v12b_1to1.meta.json",
    # 2026-08/09/10 新鲜样本辅助树（v13）：高召回档可配 models.tree_aux。
    "tree_v13_1to1.txt",
    "tree_v13_1to1.meta.json",
    # 2026-03~10 全量新鲜样本辅助树（v14）：高召回档可配 models.tree_aux。
    "tree_v14_1to1.txt",
    "tree_v14_1to1.meta.json",
    # 全量数据 + 对抗增强辅助树（v19）：当前高召回档推荐 models.tree_aux。
    "tree_v19_all.txt",
    "tree_v19_all.meta.json",
    # PE 头元数据加固版（v20）：与 v19 同数据 + 3,000 条头字段伪造增强，
    # 对“伪造 is_dll/checksum/PDB/debug/签名目录”的廉价规避更稳，默认辅助树。
    "tree_v20_hdr.txt",
    "tree_v20_hdr.meta.json",
    "malconv.onnx",
    "malconv.onnx.meta.json",
    "malconv.onnx.json",
    "vision/bitremal.onnx",
    "vision/bitremal.meta.json",
    "knn/index.npz",
    "knn/index.meta.json",
    "knn/families.json",
    "knn/sha.json",
    # 开集门控（两阶段第二级）：ONNX 推理，不需要 torch
    "openset/prod/meta.json",
    "openset/prod/prototypes.npz",
    "openset/prod/encoder.onnx",
]

datas = []
missing = []
for rel in MODEL_FILES:
    src = MODELS / rel
    if src.exists():
        datas.append((str(src), str(Path("data/models") / Path(rel).parent)))
    else:
        missing.append(rel)

# 规则：内置 PEiD 库 + 用户 YARA 规则（随包复制到 data/rules_external）
if (DATA / "rules").exists():
    datas.append((str(DATA / "rules"), "data/rules"))
external_rules = Path(r"E:\le\rules")
if external_rules.exists():
    datas.append((str(external_rules), "data/rules_external"))

# UPX 去壳（Enzyme 第 1 层用；缺了只是不能给 UPX 脱壳，不阻塞扫描）
upx_exe = ROOT / "tools" / "upx" / "upx-5.3.0-win64" / "upx.exe"
if upx_exe.exists():
    datas.append((str(upx_exe), "tools/upx/upx-5.3.0-win64"))

# 解包工具（V14）：Inno Setup 安装包要 innoextract，SFX/7z 容器要 7z。
# 2026-11-21 的发布包没带这两个工具：扫到 Inno 安装包只能回一条
# "未找到 innoextract.exe" 的失败说明，等于把安装包这条最大的传播渠道
# 降级成只看外壳；补上后内层载荷能真正落盘再扫。缺工具不影响其他引擎。
unpack_tools_dir = ROOT / "tools" / "unpack_tools"
if unpack_tools_dir.exists():
    for tool_name in ("innoextract", "7z"):
        tool_dir = unpack_tools_dir / tool_name
        if tool_dir.exists():
            datas.append((str(tool_dir), f"tools/unpack_tools/{tool_name}"))
    tool_manifest = unpack_tools_dir / "manifest.json"
    if tool_manifest.exists():
        datas.append((str(tool_manifest), "tools/unpack_tools"))

# Anvil-SAMS 原生多模式掩码后端（可选）：DLL + 上游许可证/NOTICE。
# 缺 DLL 时扫描自动退回 pyahocorasick，不阻塞；分发该二进制必须带 MINT 许可。
sams_dir = ROOT / "tools" / "anvil-sams"
if sams_dir.exists():
    datas.append((str(sams_dir), "tools/anvil-sams"))
anvil_notices = ROOT / "third_party" / "anvil-sams"
if anvil_notices.exists():
    for name in ("LICENSE-MINT", "LICENSE-MINT-CODE", "MINT-COMPONENTS.toml", "README.md"):
        notice = anvil_notices / name
        if notice.exists():
            datas.append((str(notice), "third_party/anvil-sams"))

# Web 界面静态资源
webui = ROOT / "dreamav" / "gui_web" / "webui"
if webui.exists():
    datas.append((str(webui), "dreamav/gui_web/webui"))

# 实时 ETW sidecar（可选）：Guard 在管理员且该文件存在时才尝试启用，
# 失败自动回退 psutil 轮询。二进制与 ferrisetw 许可证一起随包。
etw_exe = ROOT / "rust" / "dreamav-etw" / "target" / "release" / "dreamav-etw.exe"
if etw_exe.exists():
    datas.append((str(etw_exe), "rust/dreamav-etw"))
    for name in ("THIRD_PARTY_NOTICES.md", "README.md"):
        notice = ROOT / "rust" / "dreamav-etw" / name
        if notice.exists():
            datas.append((str(notice), "rust/dreamav-etw"))
    ferrisetw_license = ROOT / "rust" / "dreamav-etw" / "vendor" / "ferrisetw" / "License.md"
    if ferrisetw_license.exists():
        datas.append((str(ferrisetw_license), "rust/dreamav-etw/vendor/ferrisetw"))

# 用户保险库 Rust 后端（独立口令加密；缺失时核心会明确报错，不静默回退明文）。
vault_exe = ROOT / "rust" / "dreamav-vaultctl" / "target" / "release" / "dreamav-vaultctl.exe"
if vault_exe.exists():
    datas.append((str(vault_exe), "rust/dreamav-vaultctl"))

hiddenimports = [
    "dreamav.cli.__main__",
    "dreamav.gui_web.api",
    "dreamav.gui_web.server",
    "dreamav.scan.engine",
    "dreamav.scan.modern",
    "dreamav.packers.emu_worker",
    "dreamav.packers.enzyme",
    "dreamav.packers.vmunpack",
    "dreamav.models.cnn",
    "dreamav.vision.bitremal",
    "dreamav.scan.deep",
    "dreamav.guard",
    "dreamav.guard.core",
    "dreamav.guard.winapi",
    "dreamav.guard.watchers",
    "dreamav.guard.rules",
    "dreamav.guard.memory_protect",
    "dreamav.scan.memory",
    "dreamav.guard.protect",
    "dreamav.guard.scanner",
    "dreamav.guard.prompts",
    "dreamav.guard.audit",
    "dreamav.r0",
    "dreamav.r0.client",
    "dreamav.r0.bridge",
    "dreamav.r0.__main__",
    "dreamav.r0.filter_client",
    "dreamav.r0.file_broker",
    "dreamav.trust",
    "dreamav.trust.store",
    "dreamav.wesp",
    "dreamav.wesp.api",
    "dreamav.wesp.probe",
    "dreamav.wesp.monitor",
    "dreamav.wesp.worker",
    "psutil",
]

binaries = []
# 只保留运行时需要的二进制/资源：collect_all 会把 .lib、.h、.hpp、.pdb 等
# 编译/调试产物一并带入包，其中 unicorn.lib 单项约 50 MB。过滤规则只影响
# 打包清单，不改变运行库；不要删除 .dll/.pyd/.so/.dylib/数据文件。
_BUNDLE_DROP_SUFFIXES = (".lib", ".h", ".hpp", ".pdb")


def _runtime_asset(entry):
    try:
        source = Path(entry[0])
    except (TypeError, IndexError):
        return True
    return source.suffix.lower() not in _BUNDLE_DROP_SUFFIXES


# onnxruntime 的推理只需要 capi 与顶层包；量化/转换/工具/训练辅助脚本
# 不会被扫描运行时导入，却被 collect_all 当作数据文件和 hiddenimports 带入。
# 保留 capi 的 pyd/DLL 和顶层 API，过滤纯 Python 工具目录。
_ONNX_DROP_PREFIXES = (
    "onnxruntime/quantization/", "onnxruntime/tools/", "onnxruntime/transformers/",
    "onnxruntime/backend/", "onnxruntime/datasets/",
)
_ONNX_DROP_MODULES = (
    "onnxruntime.quantization", "onnxruntime.tools", "onnxruntime.transformers",
    "onnxruntime.backend", "onnxruntime.datasets",
)


def _package_asset(pkg, entry):
    if not _runtime_asset(entry):
        return False
    if pkg == "onnxruntime":
        destination = str(entry[1] if len(entry) > 1 else entry[0]).replace("\\", "/").lstrip("/").rstrip("/")
        if any(destination == prefix.rstrip("/") or destination.startswith(prefix)
               for prefix in _ONNX_DROP_PREFIXES):
            return False
    return True


for pkg in ("lightgbm", "onnxruntime", "yara", "capstone", "unicorn", "py7zr", "pefile"):
    try:
        pkg_datas, pkg_binaries, pkg_hidden = collect_all(pkg)
        if pkg == "onnxruntime":
            pkg_hidden = [name for name in pkg_hidden
                          if not name.startswith(_ONNX_DROP_MODULES)]
        datas += [entry for entry in pkg_datas if _package_asset(pkg, entry)]
        binaries += [entry for entry in pkg_binaries if _package_asset(pkg, entry)]
        hiddenimports += pkg_hidden
    except Exception as exc:  # 某个包没有 hook 就只退化成普通 import
        print(f"[spec] collect_all({pkg}) 跳过: {exc}")

# LightGBM 的 lib_lightgbm.dll 在包目录下，显式收一下更稳
try:
    binaries += collect_dynamic_libs("lightgbm")
except Exception:
    pass

excludes = [
    "torch", "torchvision", "torchaudio",
    "PyQt5", "PyQt6", "PySide2", "PySide6",
    "pandas", "sklearn", "matplotlib", "IPython", "notebook", "jupyter",
    "dreamav.cli.etf_signal", "third_party.etf_dual_momentum_core",
    "tkinter",
    # 当前 WebView2 宿主由 C# 提供；pywebview/gevent/pythonnet 不属于运行时，
    # PIL/pytest 也不是 DreamAV 运行依赖（只在可选图片处理或测试中使用）。
    "webview", "gevent", "pythonnet", "clr_loader", "clr", "PIL", "pytest", "_pytest",
    # LightGBM 只需要 scipy.sparse；其它 scipy 子模块（统计/FFT/插值/优化等）
    # 及 onnx 训练/导出工具不属于推理运行时。逐子模块排除，避免误删整个 scipy。
    "onnx",
    "scipy.cluster", "scipy.constants", "scipy.datasets", "scipy.differentiate",
    "scipy.fft", "scipy.fftpack", "scipy.integrate", "scipy.interpolate",
    "scipy.io", "scipy.linalg", "scipy.ndimage", "scipy.odr", "scipy.optimize",
    "scipy.signal", "scipy.special", "scipy.spatial", "scipy.stats",
    "scipy.sparse.linalg", "scipy.sparse.csgraph", "scipy.sparse.tests",
]

a = Analysis(
    [str(ROOT / "packaging" / "dreamav_launcher.py")],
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
    name="DreamAV",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    # GUI 默认无控制台黑窗；CLI 启动器会 AttachConsole 到父终端。
    console=False,
    disable_windowed_traceback=False,
    icon=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="DreamAV",
)

if missing:
    print("[spec] 警告：以下模型文件缺失，发布包会退化为部分能力: " + ", ".join(missing))
