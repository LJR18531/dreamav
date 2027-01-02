# -*- mode: python ; coding: utf-8 -*-
"""DreamAV 发布包（PyInstaller onedir）。

目标：双击 ``DreamAV.exe`` 打开本地 Web 界面，或 ``DreamAV.exe scan <路径>`` 走 CLI。
刻意不打包的东西及原因：
- torch（513MB）：CNN 推理已导出成 ``malconv.onnx``，由 onnxruntime 跑，实测快 1.9×、
  与 torch 最大误差 1.2e-07；
- PyQt5（142MB）：界面走 Web（本地 HTTP + 默认浏览器），不需要 Qt；
- pandas / sklearn / matplotlib：训练、评测和源码版研究工具依赖，扫描运行时用不到。
"""

import importlib.util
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
    # 2026-12-19 生产候选 A 主树（无泄漏重训单树）+ 内层 Platt 校准（非 fast 参数 + fast 回滚备份）
    "leakfree_v1_tree.txt",
    "leakfree_v1_tree.meta.json",
    "installer_inner_platt.json",
    "installer_inner_platt_fast.json",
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

# Only the distributable DNA database and attribution, never cleaned copies.
for name in ("dna.json", "THIRD_PARTY_NOTICES.md"):
    datas.append((str(DATA / "cobra" / name), "data/cobra"))
for notice in sorted((DATA / "cobra" / "licenses").glob("*.txt")):
    datas.append((str(notice), "data/cobra/licenses"))

# 规则：内置 PEiD 库 + 用户 YARA 规则（随包复制到 data/rules_external）
if (DATA / "rules").exists():
    datas.append((str(DATA / "rules"), "data/rules"))
# DreamAV 自有情报库：烛鉴指纹/风险库运行期 SQLite + manifest（不含 TSV 导出）。
for intel_name in ("dreamav_intel.sqlite3", "dreamav_intel_manifest.json"):
    intel_src = DATA / "intel" / intel_name
    if intel_src.exists():
        datas.append((str(intel_src), "data/intel"))
external_rules = Path(r"E:\le\rules")
if external_rules.exists():
    for rule in sorted(external_rules.glob("*.yar")):
        datas.append((str(rule), "data/rules_external"))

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
    for dll in sorted(sams_dir.glob("anvil-sams*.dll")):
        datas.append((str(dll), "tools/anvil-sams"))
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

# Do not redistribute the legacy experimental self-PPL sidecar. Ordinary
# process monitoring retains its user-mode fallback.

# DreamAV Rust 核心（后量子密码 + 扫描加速）：DLL 随包，Python 通过 ctypes 进程内加载；
# CLI 一并带上便于诊断与离线证书/哈希操作。缺 DLL 时后量子与扫描自动回退 Python。
core_dir = ROOT / "rust" / "dreamav-core"
core_release = Path(os.environ.get("DREAMAV_CORE_RELEASE_DIR") or core_dir / "target" / "release")
core_dll = core_release / ("dreamav_core.dll" if os.name == "nt" else "libdreamav_core.so")
if core_dll.exists():
    datas.append((str(core_dll), "rust/dreamav-core"))
    for cli_name in ("dreamav-core-cli.exe", "dreamav-core-cli") if os.name == "nt" else ("dreamav-core-cli",):
        core_cli = core_release / cli_name
        if core_cli.exists():
            datas.append((str(core_cli), "rust/dreamav-core"))
            break
    realtime_name = "dreamav-realtime.exe" if os.name == "nt" else "dreamav-realtime"
    realtime_exe = core_release / realtime_name
    if realtime_exe.exists():
        datas.append((str(realtime_exe), "rust/dreamav-core"))
    for name in ("README.md", "THIRD_PARTY_NOTICES.md"):
        notice = core_dir / name
        if notice.exists():
            datas.append((str(notice), "rust/dreamav-core"))

hiddenimports = [
    "dreamav.cobra",
    "dreamav.gui_web.app",
    "dreamav.gui_web.instance",
    "dreamav.cli.__main__",
    "dreamav.gui_web.api",
    "dreamav.gui_web.server",
    "dreamav.rust_core",
    "dreamav.crypto.pq",
    "dreamav.crypto.pq_cert",
    "dreamav.scan.engine",
    "dreamav.guard.advanced_defense",
    "dreamav.guard.network_privacy",
    "dreamav.guard.protection_policies",
    "dreamav.guard.privacy_tools",
    "dreamav.guard.kernel_bridge",
    "dreamav.guard.windows_toast",
    "dreamav.network",
    "dreamav.network.tls_proxy",
    "dreamav.models.acceleration",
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
    "dreamav.guard.rust_watcher",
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
    "dreamav.r0.defense",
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
# onnxruntime / lightgbm / capstone 由 PyInstaller hooks 收集原生库；不再用
# collect_all，避免把 onnxruntime.transformers/quantization 及 scipy/onnx 等
# 训练期依赖带进发布包。unicorn 没有官方 hook，需要手动收集其 ctypes DLL，
# 但静态导入库 unicorn.lib 运行期不需要，统一过滤掉。
for pkg in ("unicorn", "yara", "py7zr", "pefile"):
    try:
        pkg_datas, pkg_binaries, pkg_hidden = collect_all(pkg)
        datas += [item for item in pkg_datas if not str(item[0]).lower().endswith((".lib", ".a"))]
        binaries += [item for item in pkg_binaries if not str(item[0]).lower().endswith((".lib", ".a"))]
        hiddenimports += pkg_hidden
    except Exception as exc:  # 某个包没有 hook 就只退化成普通 import
        print(f"[spec] collect_all({pkg}) 跳过: {exc}")

for pkg in ("onnxruntime", "lightgbm", "capstone"):
    try:
        binaries += [
            item for item in collect_dynamic_libs(pkg)
            if not str(item[0]).lower().endswith((".lib", ".a"))
        ]
    except Exception as exc:
        print(f"[spec] collect_dynamic_libs({pkg}) 跳过: {exc}")

# Intel NPU 最小 OpenVINO 运行时（6 个 DLL，未压缩约 23.5 MB）。
# 运行期 dreamav.models.acceleration 会从 sys._MEIPASS/openvino_npu/libs
# 加入 Windows DLL 搜索路径并做真实 NPU 自检；缺失时自动回退 CPU。
_OPENVINO_NPU_DLLS = (
    "openvino.dll",
    "openvino_intel_npu_plugin.dll",
    "openvino_onnx_frontend.dll",
    "tbb12.dll",
    "tbbbind_2_5.dll",
    "tbbmalloc.dll",
)
_ov_libs = None
try:
    _ov_spec = importlib.util.find_spec("openvino")
    if _ov_spec and _ov_spec.origin:
        _ov_libs = Path(_ov_spec.origin).resolve().parent / "libs"
except Exception as exc:
    print(f"[spec] 定位 OpenVINO 运行库失败: {exc}")
if _ov_libs is None or not _ov_libs.is_dir():
    _fallback = ROOT / ".venv" / "Lib" / "site-packages" / "openvino" / "libs"
    if _fallback.is_dir():
        _ov_libs = _fallback
if _ov_libs and _ov_libs.is_dir():
    for _dll in _OPENVINO_NPU_DLLS:
        _src = _ov_libs / _dll
        if _src.is_file():
            datas.append((str(_src), "openvino_npu/libs"))
        else:
            print(f"[spec] 警告: 缺少 OpenVINO NPU 运行库 {_dll}")
else:
    print("[spec] 警告: 未找到 OpenVINO 运行库，发布包将仅使用 CPU 推理")
_npu_notices = ROOT / "third_party" / "openvino-npu"
if _npu_notices.is_dir():
    for _name in ("LICENSE-APACHE-2.0.txt", "LICENSE-ONNXRUNTIME-MIT.txt", "README.md"):
        _notice = _npu_notices / _name
        if _notice.is_file():
            datas.append((str(_notice), "third_party/openvino-npu"))

excludes = [
    "torch", "torchvision", "torchaudio",
    "PyQt5", "PyQt6", "PySide2", "PySide6",
    "pandas", "sklearn", "scipy", "matplotlib", "IPython", "notebook", "jupyter",
    "onnx", "ml_dtypes", "sympy",
    "dreamav.cli.etf_signal", "third_party.etf_dual_momentum_core",
    "tkinter",
]

_SLIM_BLOCKED_PARTS = {
    "scipy", "scipy.libs", "sklearn", "onnx", "onnx.libs", "ml_dtypes", "sympy",
}


def _slim_toc(items):
    """去掉训练/转换期依赖与静态链接库等运行期不需要的条目。"""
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
    [str(ROOT / "packaging" / "dreamav_launcher.py")],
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
