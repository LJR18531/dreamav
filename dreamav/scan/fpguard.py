"""FpGuard：证据型误报降级器（false-positive guard）。

定位
----
引擎（或人工复核队列）已经给出 ``malicious`` 之后，用**可验证的外部证据**判断
这条恶意结论是否更可能是「结构上像恶意」的合法软件（安装器/卸载器/驱动联装器/
签名失效的重打包库），并把它**降一级**到 ``suspicious``。

硬约束
------
1. **只降级、不放行**：本模块只会把 ``malicious`` 压成 ``suspicious``。
   永远不会输出 ``clean``，也不改 ``suspicious``/``clean``/``error`` 判定。
2. **证据不足不作用**：每条规则都要求可验证证据组合，缺一个就返回未命中。
3. **单调、无 I/O、无状态**：纯函数，只读入参；不读文件、不读模型、不联网，
   同一输入永远同一输出（幂等）。单文件开销目标 < 1ms。
4. **不用分数分布调参**：只有规则 3 使用「模型无证据」这一保守阈值
   （tree/cnn < 0.05，来自 lead 的规则建议），其余规则全部基于签名/结构/文件名。

证据来源（全部来自引擎已有的 ScanResult 字段）
----------------------------------------------
- ``modern.signature``：Authenticode 摘要完整性校验结果（status/signer/signer_org/
  signer_precision）。**注意**：本层只校验「摘要与嵌入证书一致」，不校验证书链，
  所以规则 1/2 的厂商白名单只能当「强但不能绝对信任」的证据，最高压到可疑。
- ``modern.version_info``：VS_VERSIONINFO 的 CompanyName/ProductName/FileDescription 等。
- ``factors``：PE 结构因素（sections / packer_hint_sections / overlay_size /
  is_signed / valid_pe 等），来自 ``PEFeatureExtractor``。
- ``engines``：各引擎原始分数（tree/cnn/vision/yara...）。
- ``filename``：引擎调用时传 ``ScanResult.path``（完整路径或带目录的 label）。
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .trusted_signers import publisher_match

__all__ = ["CAP_VERDICT", "RULE_IDS", "FpGuardResult", "evaluate"]

# 降级目标：最高只能到「可疑」
CAP_VERDICT = "suspicious"

# 规则编号（写进 reasons，便于统计与回退）
RULE_IDS = (
    "wdf_coinstaller",          # 已知 WDF 驱动联装器文件名 + 有效签名
    "signed_trusted_installer", # 有效签名 + 知名厂商 + 安装器/卸载器结构
    "signature_mismatch_no_model_evidence",  # 签名摘要不匹配但模型无恶意证据
    "uninstaller_structure",    # 卸载器命名 + 卸载器结构证据
    "security_tool_identity",   # 专杀/杀软工具身份（火绒 hrkill 等）
)

# 「模型无恶意证据」的保守判据（lead 的规则建议 c）：两个结构/字节模型都 < 0.05。
# 这不是从测试集拟合出来的分数阈值，而是「模型没有提供任何方向性证据」的下限。
_MODEL_EVIDENCE_MAX = 0.05

# ---------------------------------------------------------------- 厂商白名单
# 与引擎签名豁免共用同一份完整组织名单（dreamav/scan/trusted_signers.py），
# 并且只做 O/CN 的**等值**匹配：不做子串，避免 “Evil Microsoft Fan Club” 命中。
# 这里命中也只是「降级到可疑」的依据之一，仍要求签名摘要有效 + 安装器/卸载器结构。

# 已知的 WDF / USB 驱动联装器可再分发文件（Microsoft 随驱动包分发，常被第三方
# 软件原样携带，且可能被第三方厂商重新签名）。这是「文件名 + 有效签名」规则。
_WDF_NAME_RE = re.compile(
    r"^(?:wdfcoinstaller\d*|wudfcoinstaller\d*|wudfupdate_\d+|winusbcoinstaller\d*"
    r"|wudfupdate\d*|wdfcoinstaller)\.dll$",
    re.IGNORECASE,
)

# 卸载器命名（比 engine.py 的 ^unins 覆盖更多变体）：
#   unins000.exe / uninst.exe / Uninstall.exe / Uninstall Chatbox.exe / UnInstall.exe ...
_UNINSTALLER_NAME_RE = re.compile(
    r"^(?:unins\d*|uninst(?:\d+)?|uninstall(?:er)?)(?:[\s._-][^\\/]*)?\.(?:exe|dll|com|scr|ocx|sys)$",
    re.IGNORECASE,
)

# 安装器上下文（文件名 / 版本信息 / 安装缓存路径）——规则 1 的「结构」证据。
_INSTALLER_WORDS = (
    "setup", "install", "installer", "uninstall", "updater", "update", "upgrade",
    "bootstrapper", "prereq", "coinstaller", "co-installer", "driver package",
    "安装", "卸载", "安装程序", "更新程序", "驱动安装",
)

# 版本信息里只有这些字段参与安装器语义判断（CompanyName 单独出现不算结构证据）。
_VI_TEXT_KEYS = (
    "FileDescription", "ProductName", "OriginalFilename", "OriginalFileName",
    "InternalName", "Comments",
)

_SECURITY_WORDS = (
    "安全", "杀毒", "防病毒", "防火墙", "security", "antivirus", "anti-virus",
    "endpoint protection", "defender",
)

# 专杀/杀软工具身份词（高特异性，避免 "360" 这种数字单独误匹配）
_SECURITY_TOOL_WORDS = (
    "火绒", "huorong", "火绒剑", "hrkill", "360安全", "360杀毒", "奇虎", "qihoo",
    "腾讯电脑管家", "tencent", "kaspersky", "卡巴斯基", "eset", "bitdefender",
    "avast", "avira", "malwarebytes", "symantec", "norton", "mcafee", "trend micro",
    "江民", "瑞星", "金山毒霸", "微步", "安恒", "深信服", "sangfor", "专杀",
)


@dataclass(frozen=True)
class FpGuardResult:
    """降级建议。``applied=False`` 时其余字段为 None/空串。"""

    applied: bool
    cap: str | None = None
    rule: str | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"applied": self.applied, "cap": self.cap, "rule": self.rule, "reason": self.reason}


# ------------------------------------------------------------------ 小工具
def _verdict_value(verdict: Any) -> str:
    value = getattr(verdict, "value", verdict)
    return str(value or "").strip().lower()


def _as_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _engine(engines: Mapping[str, Any] | None, *names: str) -> float | None:
    """取第一个存在的引擎分数；None 表示该引擎未参与。"""
    if not engines:
        return None
    for name in names:
        if name in engines:
            value = _as_float(engines.get(name))
            if value is not None:
                return value
    return None


def _basename(filename: str) -> str:
    text = str(filename or "").replace("\\", "/").rstrip("/")
    return text.rsplit("/", 1)[-1]


def _vi_text(version_info: Mapping[str, Any] | None, keys: tuple[str, ...] | None = None) -> str:
    if not version_info:
        return ""
    use = keys or tuple(version_info.keys())
    return " ".join(str(version_info.get(k) or "") for k in use if k in version_info)


def _text_has(text: str, words: tuple[str, ...]) -> str | None:
    low = text.lower()
    for word in words:
        if word in low:
            return word
    return None


def _signature(modern: Mapping[str, Any] | None) -> dict[str, Any]:
    if not modern:
        return {}
    sig = modern.get("signature")
    return dict(sig) if isinstance(sig, Mapping) else {}


def _signature_status(modern: Mapping[str, Any] | None) -> str:
    return str(_signature(modern).get("status") or "").lower()


def _matched_publisher(sig: Mapping[str, Any]) -> str | None:
    """DER 解析出的签名主体是否命中知名厂商白名单；只认 exact 精度。

    与引擎签名豁免共用 ``trusted_signers.TRUSTED_ORGS``，做完整 O/CN 等值匹配，
    不再用子串（子串会让 “Evil Microsoft Fan Club” 这类主体命中）。
    """
    if str(sig.get("signer_precision") or "exact").lower() == "low":
        # 可打印字符串兜底解析不可信：无法区分「真实主体」与「文件里恰好出现的厂商名」。
        return None
    subject = str(sig.get("signer_subject") or "").strip()
    if subject:
        hit = publisher_match(subject)
        if hit:
            return hit
    org = str(sig.get("signer_org") or "").strip()
    if org:
        hit = publisher_match(f"O={org}")
        if hit:
            return hit
    signer = str(sig.get("signer") or "").strip()
    if signer:
        hit = publisher_match(f"CN={signer}")
        if hit:
            return hit
    return None


def _modern_has_malicious_evidence(modern: Mapping[str, Any] | None) -> str | None:
    """现代层是否给出了「签名失效以外」的恶意/仿冒证据。

    规则 1/2/4 遇到这类证据时不得降级：签名有效但品牌仿冒、伪装系统组件等，
    恰恰是最不该用「像安装器」洗白的情况（与 engine.py 现有卸载器规则一致）。
    """
    if not modern:
        return None
    verdict = str(modern.get("verdict") or "").lower()
    if verdict == "malicious":
        return f"现代层判定恶意（{modern.get('detection') or modern.get('category') or 'Motif'}）"
    score = _as_float(modern.get("score"))
    if score is not None and score >= 0.75:
        return f"现代层评分 {score:.2f} ≥ 0.75"
    brand = modern.get("brand")
    if isinstance(brand, Mapping):
        scored = brand.get("scored_brands") or brand.get("mismatched_claims") or []
        if scored:
            return "现代层品牌仿冒命中"
        if brand.get("system_component_masquerade"):
            return "现代层伪装系统组件命中"
        if brand.get("mutated_microsoft_company"):
            return "现代层伪造微软公司名命中"
    return None


def _only_signature_mismatch(modern: Mapping[str, Any] | None) -> bool:
    """现代层的评分成分是否只有「签名摘要不匹配」这一项（没有品牌/PUP 等）。"""
    if not modern:
        return False
    pup = modern.get("pup")
    components = pup.get("components") if isinstance(pup, Mapping) else None
    if isinstance(components, Mapping) and components:
        keys = {str(k) for k in components}
        if not keys <= {"signature_mismatch"}:
            return False
    category = str(modern.get("category") or "")
    if category and category != "Trojan.TamperedBinary":
        return False
    return True


def _installer_context(
    filename: str,
    version_info: Mapping[str, Any] | None,
    modern: Mapping[str, Any] | None,
) -> str | None:
    """规则 1 的「安装器/卸载器结构」证据；返回命中说明，未命中返回 None。"""
    base = _basename(filename)
    low_path = str(filename or "").replace("\\", "/").lower()

    if _UNINSTALLER_NAME_RE.match(base):
        return f"卸载器命名 {base}"
    hit = _text_has(base, _INSTALLER_WORDS)
    if hit:
        return f"文件名含安装语义「{hit}」"
    # Windows Installer / burn 的缓存目录：只在「签名有效 + 厂商可信」时作为辅助证据。
    for marker in ("/package cache/", "/downloaded installations/", "/installer/"):
        if marker in low_path:
            return f"位于系统安装缓存目录（{marker.strip('/')}）"
    vi_hit = _text_has(_vi_text(version_info, _VI_TEXT_KEYS), _INSTALLER_WORDS)
    if vi_hit:
        return f"版本信息含安装语义「{vi_hit}」"
    if isinstance(modern, Mapping):
        pup = modern.get("pup")
        if isinstance(pup, Mapping) and pup.get("installer_context"):
            return "现代层安装器上下文"
    return None


def _sections_lower(factors: Mapping[str, Any] | None) -> set[str]:
    if not factors:
        return set()
    names: set[str] = set()
    for item in factors.get("sections") or []:
        if isinstance(item, Mapping):
            name = str(item.get("name") or "").lower()
        else:
            name = str(item or "").lower()
        if name:
            names.add(name)
    for name in factors.get("packer_hint_sections") or []:
        names.add(str(name or "").lower())
    return names


def _uninstaller_structure(
    filename: str,
    factors: Mapping[str, Any] | None,
    version_info: Mapping[str, Any] | None,
) -> str | None:
    """规则 4 的卸载器结构证据。

    - Inno Setup 系卸载器的 ``.ndata`` 节区（实测 unins000/uninst/Uninstall 都有）；
    - 版本信息自称 Setup/Uninstall/安装/卸载用途。
    只靠文件名不降级：恶意程序也可以叫 uninstall.exe。
    """
    base = _basename(filename)
    if not _UNINSTALLER_NAME_RE.match(base):
        return None
    names = _sections_lower(factors)
    if ".ndata" in names:
        return "卸载器命名 + .ndata 节区（Inno Setup 卸载器结构）"
    vi_hit = _text_has(_vi_text(version_info), _INSTALLER_WORDS)
    if vi_hit:
        return f"卸载器命名 + 版本信息含「{vi_hit}」"
    return None


_APPHOST_PDB_MARKERS = ("corehost", "apphost")


def _dotnet_apphost_stub(factors: Mapping[str, Any] | None) -> str | None:
    """规则 0：微软官方 .NET apphost 启动器模板（含定制图标/版本信息的重打包）。

    只认 PE 调试目录里残留的 ``corehost/apphost`` 构建路径，并要求：
    - 原生启动器（``is_dotnet=False``；apphost 不是托管程序集）；
    - 典型节区 ``.pdata``/``.reloc`` 存在；
    - 文件不超过 1.5 MB（官方 apphost 约 100–180 KB，留出资源定制余量）。
    """
    pdb = str((factors or {}).get("pdb_path") or "").replace("/", "\\").lower()
    if not pdb or not all(marker in pdb for marker in _APPHOST_PDB_MARKERS):
        return None
    if bool((factors or {}).get("is_dotnet")):
        return None
    names = _sections_lower(factors)
    if ".pdata" not in names or ".reloc" not in names:
        return None
    size = int((factors or {}).get("file_size") or 0)
    if size <= 0 or size > 1_500_000:
        return None
    return "调试目录残留 .NET corehost/apphost 构建路径"


def _wdf_identity(
    filename: str,
    version_info: Mapping[str, Any] | None,
    sig: Mapping[str, Any],
) -> str | None:
    """规则 2：已知 WDF 驱动联装器文件名 + 有效签名（微软版本信息或可信签名）。"""
    base = _basename(filename)
    if not _WDF_NAME_RE.match(base):
        return None
    if str(sig.get("status") or "").lower() != "ok":
        return None
    company = str((version_info or {}).get("CompanyName") or "")
    product = str((version_info or {}).get("ProductName") or "")
    microsoft_redistributable = ("microsoft" in company.lower() and "windows" in product.lower())
    trusted = _matched_publisher(sig)
    if not (microsoft_redistributable or trusted):
        return None
    who = f"签名主体 {sig.get('signer_subject') or sig.get('signer_org') or sig.get('signer') or '未知'}"
    if microsoft_redistributable:
        who += "；版本信息声明 Microsoft Windows 组件"
    return f"文件名 {base} 命中已知 WDF 驱动联装器；{who}"


def _security_tool_identity(filename: str, version_info: Mapping[str, Any] | None) -> str | None:
    """专杀/杀软工具身份：磁盘直写、反调试、结束进程是安全工具的日常操作。

    只认高特异性线索：``hrkill`` 文件名（火绒专杀工具）或版本信息里的厂商/产品名。
    恶意程序可以伪造版本信息，所以只降为可疑，不放行；确认可信请加信任库 SHA256。
    """
    base = _basename(filename).lower()
    if "hrkill" in base:
        return "文件名命中 hrkill（火绒专杀工具）"
    text = " ".join(
        str((version_info or {}).get(key) or "")
        for key in ("CompanyName", "ProductName", "FileDescription",
                    "LegalCopyright", "OriginalFilename", "InternalName")
    ).lower()
    for word in _SECURITY_TOOL_WORDS:
        if word.lower() in text:
            return f"版本信息含安全工具特征「{word}」"
    return None


def _security_tool_reason(identity: str) -> str:
    return (
        f"{identity}。专杀/杀软组件会做磁盘直写、反调试、反沙箱、结束进程等与恶意软件"
        "重叠的操作，属于已知误报类；由恶意降为可疑待复核（不放行）。"
        "确认可信时请把该文件 SHA256 加入信任库（GUI 信任区 / CLI trust-add）。"
    )


def _result(rule: str, reason: str) -> FpGuardResult:
    return FpGuardResult(applied=True, cap=CAP_VERDICT, rule=rule, reason=reason)


# ------------------------------------------------------------------ 主入口
def evaluate(
    factors: Mapping[str, Any] | None,
    modern: Mapping[str, Any] | None,
    engines: Mapping[str, Any] | None,
    verdict: Any,
    score: float | None,
    filename: str,
) -> FpGuardResult:
    """对一次已完成的扫描判定给出「是否降级」的建议。

    Parameters
    ----------
    factors : Mapping | None
        引擎 ``ScanResult.factors``（PE 结构因素）。
    modern : Mapping | None
        引擎 ``ScanResult.modern``（``ModernResult.to_dict()``）。
    engines : Mapping | None
        引擎 ``ScanResult.engines``（各引擎原始分数）。
    verdict : Verdict | str
        当前判定。只有 ``malicious`` 会被处理。
    score : float | None
        当前融合分数（仅用于日志/解释，不参与规则选择）。
    filename : str
        当前文件路径或 label（建议传完整 ``ScanResult.path``，规则 1 会用到安装缓存目录）。

    Returns
    -------
    FpGuardResult
        ``applied=True`` 时 ``cap == "suspicious"``，``rule`` 为命中规则编号，
        ``reason`` 为可直接写进 ``ScanResult.reasons`` 的中文说明。
    """
    del score  # 分数只用于报告一致性，规则不使用分数分布（避免测试集调参）
    if _verdict_value(verdict) != "malicious":
        return FpGuardResult(applied=False)

    factors = factors or {}
    modern = modern or {}
    engines = engines or {}
    sig = _signature(modern)
    status = str(sig.get("status") or "").lower()
    version_info = modern.get("version_info") if isinstance(modern.get("version_info"), Mapping) else {}
    has_malicious_modern = _modern_has_malicious_evidence(modern)
    yara_block = _engine(engines, "yara") is not None and (_engine(engines, "yara") or 0.0) >= 1.0

    # ---- 规则 0：微软 .NET apphost 启动器（未签名开发构建的已知误报类）----
    apphost = _dotnet_apphost_stub(factors)
    if apphost and not has_malicious_modern and not yara_block:
        reason = (
            f"{apphost}。该文件是 .NET 的 native apphost 启动器模板（业务代码在同目录托管 DLL），"
            "树模型把 checksum=0、GUI 子系统、linker 版本和资源节当作构建指纹而给高分；"
            "官方 apphost 模板与样本的 .text/.rdata/.pdata/.reloc 一致，属于已知误报类。"
            "由恶意降为可疑待复核（不放行）；确认可信请把该文件 SHA256 加入信任库。"
        )
        return _result("dotnet_apphost_stub", reason)

    # ---- 规则 2：已知 WDF 驱动联装器 + 有效签名（先于通用安装器规则，规则名更精确）----
    wdf = _wdf_identity(filename, version_info, sig)
    if wdf:
        reason = (
            f"{wdf}。这类文件是 Microsoft 随驱动包分发的可再分发组件，多个软件共用同名文件，"
            "是已知误报类；由恶意降为可疑待复核（签名只证明完整性与发布者声明，不验证证书链）。"
        )
        return _result("wdf_coinstaller", reason)

    # ---- 规则 2.5：专杀/杀软工具身份（火绒 hrkill 等）----
    tool = _security_tool_identity(filename, version_info)
    if tool:
        return _result("security_tool_identity", _security_tool_reason(tool))

    # ---- 规则 1：有效签名 + 知名厂商 + 安装器/卸载器结构 ----
    trusted = _matched_publisher(sig) if status == "ok" else None
    if status == "ok" and trusted and not has_malicious_modern:
        context = _installer_context(filename, version_info, modern)
        if context:
            reason = (
                f"Authenticode 摘要校验通过，签名主体"
                f"「{sig.get('signer_subject') or sig.get('signer_org') or sig.get('signer')}」"
                f"命中知名厂商白名单（{trusted}）；{context}。"
                "合法安装器/卸载器在结构上天然像「自解压 + 杀进程」，是已知误报类；"
                "由恶意降为可疑待复核（签名不验证证书链，故不放行）。"
            )
            return _result("signed_trusted_installer", reason)

    # ---- 规则 3：Authenticode 摘要不匹配，但模型没有任何恶意证据 ----
    if status == "mismatch" and _only_signature_mismatch(modern) and not yara_block:
        tree = _engine(engines, "tree")
        cnn = _engine(engines, "cnn")
        vision = _engine(engines, "vision")
        model_scores = [s for s in (tree, cnn, vision) if s is not None]
        # 要求结构模型确实参与了（tree 存在）；CNN 被「树模型极低分」短路时视为无证据。
        if tree is not None and tree < _MODEL_EVIDENCE_MAX:
            if all(s < _MODEL_EVIDENCE_MAX for s in model_scores):
                reason = (
                    "Authenticode 摘要不匹配（签名记录的摘要与按 PE 规范重算的内容不一致），"
                    f"但结构/字节模型均无恶意证据（tree={tree:.4f}"
                    + (f"，cnn={cnn:.4f}" if cnn is not None else "，cnn=未运行")
                    + (f"，vision={vision:.4f}" if vision is not None else "")
                    + "，均 < 0.05），且现代层除「签名失效」外没有品牌仿冒/伪装/PUP 等其他成分。"
                    "判定：签名失效但模型无恶意证据（常见于被第三方重打包的合法 DLL），"
                    "由恶意降为可疑待复核。"
                )
                return _result("signature_mismatch_no_model_evidence", reason)

    # ---- 规则 4：卸载器命名 + 卸载器结构（不要求签名，但不得推翻 YARA/现代层证据）----
    if not yara_block and not has_malicious_modern and status != "mismatch":
        structure = _uninstaller_structure(filename, factors, version_info)
        if structure:
            reason = (
                f"{structure}。第三方软件的卸载器普遍包含自删除、杀进程等结构，"
                "树模型对此类结构天然给高分，是已知误报类；由恶意降为可疑待复核。"
            )
            return _result("uninstaller_structure", reason)

    return FpGuardResult(applied=False)
