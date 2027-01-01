"""静态情报：导入表 API 组合与框架指纹。

为什么需要它：DreamAV 的「行为组合」此前只存在于**动态模拟**（`scan/receptor.py`），
而无法模拟的样本——.NET、加壳、安装器、驱动、损坏 PE——就只剩下「单个高危 API
命中计数」。单个 API 几乎不具备区分度（`VirtualAllocEx` 在调试器、注入工具、
备份软件、反作弊里都常见），**组合**才有意义。

这里实现两条纯函数，不读文件、不联网、不做 I/O：

1. :func:`analyze_imports_pairs` —— 把导入表 `(dll, func)` 集合映射到行为标签
   （注入 / 键盘记录 / 下载器 / 勒索 / 服务安装 / 提权 / 反分析 / 反射加载），
   并给出 0~1 的证据分。**只给证据，不直接定罪**：``strong`` 组合才会进入
   升级判定的分子，且调用方还要求「≥2 个强组合 + 未签名 + 非系统目录」。
2. :func:`framework_fingerprint` —— 识别易语言（EPL）、.NET、PyInstaller、
   Electron/Node、Qt、Delphi、LabVIEW。指纹只用于**路由与命名**，本身不定罪：
   国内大量正常软件是易语言写的。

误报基线（tools/audit_import_combos.py，500 个真实良性 PE）：anti_debug 58%、
priv_esc 9.2%、ransomware 5.0%、service_install 3.8%、keylogger 1.2%、
reflective_load 0.8%、downloader 0.2%、injection 0.2%。所以 anti_debug /
priv_esc / service_install 只能是弱标签（只解释、不升级），强组合也只允许在
≥2 个同时成立时把「安全」抬到「可疑」，绝不判恶意。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

__all__ = [
    "ImportCombo",
    "IMPORT_COMBOS",
    "IMPORT_COMBO_SCHEMA",
    "analyze_imports_pairs",
    "analyze_import_names",
    "analyze_import_combo_matches",
    "framework_fingerprint",
    "FRAMEWORK_LABELS",
]

# 与 rust/dreamav-core/src/peimports.rs::IMPORT_COMBO_SCHEMA 保持一致；修改组合表
# 或证据格式时必须同时递增，旧版 Rust DLL 的预计算会被安全回退到 Python 计算。
IMPORT_COMBO_SCHEMA = 1


@dataclass(frozen=True)
class ImportCombo:
    """一组「必须同时出现」的 API 能力组合。

    ``strong=True`` 的组合能参与升级判定；其余只作解释标签。
    ``groups`` 之间必须**不重叠**，否则一个万能 API 就能同时满足两组。
    """

    id: str
    label: str
    weight: float
    groups: tuple[frozenset[str], ...] = field(default_factory=tuple)
    strong: bool = False

    def match(self, funcs: frozenset[str]) -> list[str]:
        """返回命中的证据 API（每组取前 3 个）；任一组不命中返回空。"""
        evidence: list[str] = []
        for group in self.groups:
            hit = sorted(group & funcs)
            if not hit:
                return []
            evidence.extend(hit[:3])
        return evidence


# 成员一律小写（导入名去前导下划线后比较）。
IMPORT_COMBOS: tuple[ImportCombo, ...] = (
    ImportCombo(
        "injection", "远程注入", 0.24,
        (
            frozenset({"virtualallocex", "ntallocatevirtualmemory", "zwallocatevirtualmemory"}),
            frozenset({"writeprocessmemory", "ntwritevirtualmemory"}),
            frozenset({
                "createremotethread", "ntcreatethreadex", "queueuserapc",
                "rtlcreateuserthread", "setthreadcontext",
            }),
        ),
        strong=True,
    ),
    ImportCombo(
        "keylogger", "键盘记录", 0.20,
        (
            frozenset({"setwindowshookexa", "setwindowshookexw", "registerhotkey",
                       "getasynckeystate"}),
            frozenset({"getmessagea", "getmessagew", "peekmessagea", "peekmessagew"}),
        ),
        strong=True,
    ),
    ImportCombo(
        "downloader", "网络下载并执行", 0.22,
        (
            frozenset({
                "urldownloadtofilea", "urldownloadtofilew", "internetopenurla",
                "internetopenurlw", "urlcacheentry", "urltofile", "winhttpopen",
                "httpopenrequesta", "httpopenrequestw",
            }),
            frozenset({
                "createprocessa", "createprocessw", "shellexecutea", "shellexecutew",
                "winexec", "createprocessasuserw", "createprocesswithlogonw",
            }),
        ),
        strong=True,
    ),
    ImportCombo(
        "ransomware", "加密并改动大量文件", 0.20,
        (
            frozenset({"cryptencrypt", "bcryptencrypt", "cryptgenkey",
                       "bcryptgeneratesymmetrickey", "cryptacquirecontextw",
                       "cryptacquirecontexta"}),
            frozenset({"findfirstfilea", "findfirstfilew", "findnextfilea",
                       "findnextfilew", "movefileexa", "movefileexw", "deletefilea",
                       "deletefilew", "findfirstfileexw"}),
        ),
        strong=True,
    ),
    ImportCombo(
        "reflective_load", "手工加载/反射加载", 0.20,
        (
            frozenset({"ldrloaddll", "ldrgetprocedureaddress", "ntmapviewofsection"}),
            frozenset({"virtualalloc", "virtualprotect", "ntallocatevirtualmemory"}),
            frozenset({"getprocaddress", "loadlibrarya", "loadlibraryw"}),
        ),
        strong=True,
    ),
    ImportCombo(
        "anti_debug", "反调试/反分析", 0.12,
        # 两组不重叠：显式调试器检查 + 一种隐蔽反分析手段。
        # 旧版本两组都含 OutputDebugString，导致 58% 的良性文件命中。
        (
            frozenset({"isdebuggerpresent", "checkremotedebuggerpresent"}),
            frozenset({"ntqueryinformationprocess", "ntsetinformationthread",
                       "settoolhelpssnapshot"}),
        ),
    ),
    ImportCombo(
        "priv_esc", "令牌提权", 0.12,
        (
            frozenset({"openprocesstoken", "duplicatetokenex", "duplicatetoken"}),
            frozenset({"adjusttokenprivileges", "lookupprivilegevaluea",
                       "lookupprivilegevaluew", "settokeninformation"}),
        ),
    ),
    ImportCombo(
        "service_install", "安装系统服务", 0.12,
        (
            frozenset({"createservicea", "createservicew", "openscmanagera",
                       "openscmanagerw"}),
            frozenset({"regsetvalueexa", "regsetvalueexw", "regcreatekeyexa",
                       "regcreatekeyexw"}),
        ),
    ),
)

_BY_ID = {combo.id: combo for combo in IMPORT_COMBOS}


def _normalize_pairs(pairs: Iterable[tuple[str, str]]) -> tuple[frozenset[str], frozenset[str]]:
    funcs: set[str] = set()
    dlls: set[str] = set()
    for dll, func in pairs:
        if dll:
            dlls.add(str(dll).strip().lower())
        name = str(func or "").strip().lower()
        if not name:
            continue
        # 只剥 stdcall 的前导下划线，保留 A/W 后缀（组合表里两种都列了）
        if name.startswith("_"):
            name = name[1:]
        funcs.add(name)
    return frozenset(funcs), frozenset(dlls)


def analyze_imports_pairs(pairs: Iterable[tuple[str, str]]) -> dict[str, Any]:
    """把导入表对映射成行为标签与证据分。

    返回 ``{"tags": [...], "score": float, "ids": [...], "strong_ids": [...]}``。
    ``score`` 按命中组合权重求和并截断到 0.6，**不代表最终判定**。
    """
    funcs, dlls = _normalize_pairs(pairs)
    return _analyze(funcs, dlls)


def _normalize_name(name: str) -> str:
    text = str(name or "").strip().lower()
    if text.startswith("_"):
        text = text[1:]
    return text


def analyze_import_names(
    func_names: Iterable[str], dll_names: Iterable[str] | None = None
) -> dict[str, Any]:
    """同 :func:`analyze_imports_pairs`，但输入已经是拆好的函数名 / DLL 名。"""
    funcs = frozenset(name for name in (_normalize_name(n) for n in func_names) if name)
    dlls = frozenset(name for name in (_normalize_name(n) for n in (dll_names or ())) if name)
    return _analyze(funcs, dlls)


def _analysis_from_tags(tags: list[dict[str, Any]]) -> dict[str, Any]:
    score = min(0.6, round(sum(float(tag["weight"]) for tag in tags), 4))
    strong_ids = [tag["id"] for tag in tags if tag["strong"]]
    return {
        "tags": tags,
        "score": score,
        "ids": [tag["id"] for tag in tags],
        "strong_ids": strong_ids,
        "strong_score": min(0.6, round(sum(
            float(tag["weight"]) for tag in tags if tag["strong"]), 4)),
    }


def _tag_from_combo(combo: ImportCombo, evidence: list[str]) -> dict[str, Any]:
    return {
        "id": combo.id,
        "label": combo.label,
        "weight": combo.weight,
        "strong": combo.strong,
        "evidence": evidence,
        "note": f"{combo.label}（{', '.join(evidence[:6])}）",
    }


def _analyze(funcs: frozenset[str], _dlls: frozenset[str]) -> dict[str, Any]:
    tags: list[dict[str, Any]] = []
    for combo in IMPORT_COMBOS:
        if not funcs:
            break
        evidence = combo.match(funcs)
        if not evidence:
            continue
        tags.append(_tag_from_combo(combo, evidence))
    return _analysis_from_tags(tags)


def analyze_import_combo_matches(matches: Any) -> dict[str, Any] | None:
    """用 Rust 预计算的组合证据生成与 :func:`_analyze` 完全相同的结果。

    仅接受 ``[{"id": "...", "evidence": ["api", ...]}]`` 结构；任何缺失、重复或
    未知条目都返回 ``None``，由调用方回退到 Python 的 :func:`analyze_import_names`，
    避免旧/新 DLL 与组合表版本不一致时静默漏报。
    """
    if not isinstance(matches, list):
        return None
    by_id: dict[str, list[str]] = {}
    for row in matches:
        if not isinstance(row, dict):
            return None
        combo_id = row.get("id")
        evidence = row.get("evidence")
        if not isinstance(combo_id, str) or combo_id not in _BY_ID or combo_id in by_id:
            return None
        if (not isinstance(evidence, list) or not evidence
                or not all(isinstance(item, str) and item for item in evidence)):
            return None
        by_id[combo_id] = list(evidence)
    tags: list[dict[str, Any]] = []
    for combo in IMPORT_COMBOS:
        evidence = by_id.get(combo.id)
        if evidence is not None:
            tags.append(_tag_from_combo(combo, evidence))
    return _analysis_from_tags(tags)


@dataclass(frozen=True)
class Framework:
    id: str
    label: str
    evidence: str


FRAMEWORK_LABELS: dict[str, str] = {
    "epl": "易语言（EPL）",
    "dotnet": ".NET",
    "pyinstaller": "PyInstaller",
    "electron": "Electron/Node.js",
    "qt": "Qt",
    "delphi": "Delphi/VCL",
    "labview": "LabVIEW",
}

_EPL_DLLS = ("krnln.fnr", "eplcore.dll", "elangcore.dll", "epl.fnr", "epl.dll",
             "dp1.fne", "dp2.fne", "spec.fne", "regex.fnr")
_EPL_SECTION_MARKERS = (".epl", "krnln", "epl")
_DOTNET_DLLS = ("mscoree.dll",)
_PYI_DLLS = ("python3.dll", "python312.dll", "python313.dll", "python311.dll",
             "python310.dll", "python39.dll", "python38.dll")
_ELECTRON_DLLS = ("node.dll", "libnode.dll")
_QT_DLL_PREFIXES = ("qt5", "qt6", "qt4")
_DELPHI_DLLS = ("borlndmm.dll", "rtl150.bpl", "rtl160.bpl", "rtl170.bpl",
                "vcl150.bpl", "vcl160.bpl", "vcl170.bpl")
_LABVIEW_DLLS = ("lvrt.dll", "ni_logos.dll", "labviewvilib.dll")


def framework_fingerprint(
    dll_names: Iterable[str] | None,
    section_names: Iterable[str] | None = None,
    version_info: dict[str, Any] | None = None,
    *,
    is_dotnet: bool = False,
) -> Framework | None:
    """按导入 DLL / 节区名 / 版本信息识别开发框架。识别结果**不定罪**。"""
    dlls = {str(name).strip().lower() for name in (dll_names or ()) if name}
    sections = {str(name).strip().lower() for name in (section_names or ()) if name}
    version = {str(k).lower(): str(v) for k, v in (version_info or {}).items() if v}

    for name in _EPL_DLLS:
        if name in dlls:
            return Framework("epl", FRAMEWORK_LABELS["epl"], f"导入 {name}")
    for name in sorted(sections):
        if any(marker in name for marker in _EPL_SECTION_MARKERS):
            return Framework("epl", FRAMEWORK_LABELS["epl"], f"节区 {name}")

    if is_dotnet or any(name in dlls for name in _DOTNET_DLLS):
        return Framework("dotnet", FRAMEWORK_LABELS["dotnet"],
                         "CLR 头" if is_dotnet else "导入 mscoree.dll")

    if any(name in dlls for name in _PYI_DLLS):
        return Framework("pyinstaller", FRAMEWORK_LABELS["pyinstaller"], "嵌入 Python 运行时")

    if any(name in dlls for name in _ELECTRON_DLLS):
        return Framework("electron", FRAMEWORK_LABELS["electron"], "导入 node.dll")

    for name in sorted(dlls):
        if name.startswith(_QT_DLL_PREFIXES):
            return Framework("qt", FRAMEWORK_LABELS["qt"], f"导入 {name}")

    if any(name in dlls for name in _DELPHI_DLLS):
        return Framework("delphi", FRAMEWORK_LABELS["delphi"], "Borland/VCL 运行时")

    if any(name in dlls for name in _LABVIEW_DLLS):
        return Framework("labview", FRAMEWORK_LABELS["labview"], "LabVIEW 运行时")

    if version.get("companyname", "").lower().startswith("national instruments"):
        return Framework("labview", FRAMEWORK_LABELS["labview"], "版本信息 National Instruments")

    return None
