"""脚本检测链：纯静态、可解释、证据组合的规则引擎。

背景（V8 审计）
----------------
引擎对非 PE 文件只剩下一个用 **PE 字节训练**的 CNN；实测非 PE 场景只有在
CNN ≥0.90 时才采信，且最高只判「可疑」。结果 40 个 ``Trojan.Script.ServiceRestart``
BAT 服务看门狗全部拿到 0.34 分（= suspicious_threshold - 0.01）判 clean，
wave6 的旧式 VBS/JS/HTA 邮件蠕虫也基本漏检。树模型的特征全部来自 PE 结构，
对脚本天然不可用，所以脚本需要一条**独立的证据链**。

设计原则
--------
1. **只升不降、不越界**：本模块返回的分数区间是 ``[0, 0.74]``。恶意阈值是
   0.75，所以脚本链**永远不会**单独判 malicious；接入时用 ``score = max(score, script_score)``
   合并，脚本证据不会把引擎已经判出的可疑/恶意降成安全。
2. **证据组合，不做单关键词判定**：每条规则只给一个较小的权重，最终分由
   多条证据按 ``1 - Π(1-w)`` 组合。唯一能在**单条**证据下达到 suspicious 的
   是结构性证据（Base64 解出 PE、删除系统目录等），它们不是关键词而是数据本身。
3. **支持信号（support）只有在至少一条主信号（primary）成立时才计入**，
   避免 `-nop`、隐藏窗口这类弱特征在普通安装脚本里累积成误报。
4. 全部理由是给人看的：命中哪些规则、为什么可疑，直接进报告，不做黑盒打分。

支持的格式：``.bat .cmd .ps1 .vbs .vbe .js .jse .wsf .hta``。
编码：UTF-8（含 BOM）、UTF-16LE/BE（含/不含 BOM）、CP936/GBK，最后才退回
latin-1；解码后仍不像文本、或本身是 PE/ELF/ZIP 等二进制则 ``applicable=False``，
由引擎原来的分支处理。

成本：典型脚本（<10KB）几十微秒；160 字节的 BAT 在 0.1ms 量级；带超大
Base64 的 374KB JS 也在几毫秒内（Base64 解码有数量/长度上限）。

本模块不依赖任何模型、不联网、不执行脚本。
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Any

# 与 dreamav/config.py 的 verdict 阈值保持一致。脚本链只负责把 clean 抬到
# suspicious，因此最终分数被硬性截断在恶意阈值之下（留 0.01 余量）。
SUSPICIOUS_THRESHOLD = 0.35
MALICIOUS_THRESHOLD = 0.75
SCORE_CAP = 0.74

SCRIPT_EXTENSIONS: frozenset[str] = frozenset({
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
})

_EXT_KIND = {
    ".bat": "bat",
    ".cmd": "bat",
    ".ps1": "ps1",
    ".vbs": "vbs",
    ".vbe": "vbs",
    ".js": "js",
    ".jse": "js",
    ".wsf": "wsf",
    ".hta": "hta",
}

# 单文件分析文本上限（防止 2MB 级脚本在极端情况下拖慢扫描）。真正的恶意
# 脚本几乎都远小于此；被截断时会在 reasons 里明确说明。
_MAX_TEXT_CHARS = 4 * 1024 * 1024
_MAX_BASE64_BLOBS = 8
_MAX_BASE64_DECODE_BYTES = 256 * 1024


# ---------------------------------------------------------------------------
# 信号目录（按需加载 scripts_signals）
# ---------------------------------------------------------------------------

def _load_signal_meta():
    from . import scripts_signals

    return scripts_signals


# 公开只读元数据：高频路径无需这些派生映射，首次访问时再由模块
# __getattr__ 生成并缓存，避免导入 scripts 时多分配三份字典。
_SIGNAL_MAP_FIELDS = {
    "SIGNAL_WEIGHTS": "weight",
    "SIGNAL_FAMILIES": "family",
    "SIGNAL_ROLES": "role",
}


# ---------------------------------------------------------------------------
# 结果结构
# ---------------------------------------------------------------------------

class ScriptResult:
    """脚本静态分析的输出。

    score:       0.0~0.74。>=0.35 即可疑，永远 <0.75（不会单独判恶意）。
    signals:     命中的规则 ID（按权重降序），可直接做统计/白名单。
    reasons:     与 signals 一一对应的中文可读理由。
    kind:        脚本格式（bat/ps1/vbs/js/wsf/hta），或 pe/binary/other。
    applicable:  False 表示不是本模块能处理的脚本（PE、二进制、未知扩展名），
                 接入时应当忽略本结果而不是按 clean 处理。
    evidence:    结构化证据（id/weight/family/role/reason/decoded），供评估与
                 报告使用；与 signals 一一对应。
    """

    __slots__ = ("applicable", "evidence", "intent", "kind", "reasons", "score", "signals")

    def __init__(
        self,
        score: float,
        signals: list[str],
        reasons: list[str],
        kind: str,
        applicable: bool,
        evidence: list[dict[str, Any]] | None = None,
        intent: dict[str, Any] | None = None,
    ) -> None:
        self.score = score
        self.signals = signals
        self.reasons = reasons
        self.kind = kind
        self.applicable = applicable
        self.evidence = [] if evidence is None else evidence
        self.intent = intent

    def __repr__(self) -> str:
        return (
            f"ScriptResult(score={self.score!r}, signals={self.signals!r}, "
            f"reasons={self.reasons!r}, kind={self.kind!r}, "
            f"applicable={self.applicable!r}, evidence={self.evidence!r}, "
            f"intent={self.intent!r})"
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ScriptResult):
            return NotImplemented
        return (
            self.score, self.signals, self.reasons,
            self.kind, self.applicable, self.evidence, self.intent,
        ) == (
            other.score, other.signals, other.reasons,
            other.kind, other.applicable, other.evidence, other.intent,
        )


# ---------------------------------------------------------------------------
# 解码
# ---------------------------------------------------------------------------

def _looks_like_pe(data: bytes) -> bool:
    """MZ + e_lfanew -> PE\0\0。不看扩展名（VanToM-Rat.bat 就是 PE）。"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    try:
        offset = int.from_bytes(data[0x3C:0x40], "little")
    except Exception:
        return False
    if offset <= 0 or offset + 4 > len(data):
        return False
    return data[offset:offset + 4] == b"PE\x00\x00"


def _looks_like_binary_magic(data: bytes) -> str:
    head = data[:16]
    if _looks_like_pe(data):
        return "pe"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"Rar!"):
        return "rar"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return "ole"
    return ""


# ---------------------------------------------------------------------------
# 打分
# ---------------------------------------------------------------------------

def combine_evidence(evidence: Sequence[dict[str, Any]]) -> float:
    """把证据组合成 0~0.74 的分。

    主证据先按 ``1 - Π(1-w)`` 组合；support 证据只有在主证据已经成立
    （组合分 ≥0.15）时才计入，避免弱特征单独累积成误报。
    """
    primary = [item for item in evidence if item["role"] == "primary"]
    support = [item for item in evidence if item["role"] == "support"]
    if not primary:
        return 0.0
    score = 1.0
    for item in primary:
        score *= 1.0 - float(item["weight"])
    score = 1.0 - score
    if score >= 0.15:
        rest = 1.0 - score
        for item in support:
            rest *= 1.0 - float(item["weight"])
        score = 1.0 - rest
    return round(min(SCORE_CAP, max(0.0, score)), 4)


# ---------------------------------------------------------------------------
# 懒加载的 Python 回退实现
# ---------------------------------------------------------------------------

def _load_fallback():
    from . import scripts_fallback

    return scripts_fallback


def __getattr__(name: str):
    """按需加载信号目录与回退模块，正常 Rust 路径不构造元数据或正则。"""
    if name in ("_SIGNALS", "_SignalDef"):
        value = getattr(_load_signal_meta(), name)
        globals()[name] = value
        return value
    field = _SIGNAL_MAP_FIELDS.get(name)
    if field is not None:
        value = {
            sid: getattr(definition, field)
            for sid, definition in _load_signal_meta()._SIGNALS.items()
        }
        globals()[name] = value
        return value
    if name in {
        "__all__", "__path__", "__spec__", "__loader__", "__package__",
        "__file__", "__cached__",
    }:
        raise AttributeError(name)
    fallback = _load_fallback()
    try:
        return getattr(fallback, name)
    except AttributeError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None


# ---------------------------------------------------------------------------
# 对外接口
# ---------------------------------------------------------------------------

def _not_applicable(reason: str, kind: str) -> ScriptResult:
    return ScriptResult(score=0.0, signals=[], reasons=[reason], kind=kind, applicable=False)


def _signal(sid: str, detail: str = "") -> dict[str, Any]:
    definition = _load_signal_meta()._SIGNALS[sid]
    reason = definition.reason
    if detail:
        reason = f"{reason}（{detail}）"
    return {
        "id": sid,
        "weight": definition.weight,
        "family": definition.family,
        "role": definition.role,
        "reason": reason,
        "decoded": False,
    }


def _script_result_from_evidence(
    evidence: Sequence[dict[str, Any]],
    kind: str,
    *,
    truncated: bool = False,
) -> ScriptResult:
    if not evidence:
        # 零命中热路径：跳过去重集合、排序与证据组合列表分配。
        reasons = ["脚本超过 4MB 文本上限，仅分析前 4MB"] if truncated else []
        return ScriptResult(0.0, [], reasons, kind, True)
    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in evidence:
        if item["id"] in seen:
            continue
        seen.add(item["id"])
        deduped.append(item)
    deduped.sort(key=lambda item: (-item["weight"], item["id"]))
    score = combine_evidence(deduped)
    reasons = [item["reason"] for item in deduped]
    if truncated:
        reasons.append("脚本超过 4MB 文本上限，仅分析前 4MB")
    return ScriptResult(
        score=score,
        signals=[item["id"] for item in deduped],
        reasons=reasons,
        kind=kind,
        applicable=True,
        evidence=deduped,
    )


def _rust_signal_evidence(raw: Any) -> list[dict[str, Any]] | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("signals"), list):
        return None
    items = raw["signals"]
    if not items:
        # 干净脚本零命中：不导入信号目录，保持 Rust 快路径的 Python 占用最低。
        return []
    table = _load_signal_meta()._SIGNALS
    evidence: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            return None  # 不把部分损坏的原生结果误报为零命中
        sid = item.get("id")
        if not isinstance(sid, str) or sid not in table:
            return None
        detail = str(item.get("detail") or "")
        ev = _signal(sid, detail)
        if item.get("decoded"):
            ev["decoded"] = True
            ev["reason"] += "（来自解码后的内嵌载荷）"
        evidence.append(ev)
    return evidence


def _analyze_with_rust(text: str, kind: str, *, truncated: bool = False) -> ScriptResult | None:
    """调用 Rust 规则引擎；共享库不可用/版本过旧/返回异常时返回 None 回退。"""
    try:
        from .. import rust_core

        if not rust_core.available():
            return None
        raw = rust_core.script_scan(text, kind)
    except Exception:  # noqa: BLE001
        return None
    evidence = _rust_signal_evidence(raw)
    if evidence is None:
        return None
    return _script_result_from_evidence(evidence, kind, truncated=truncated)


# ---------------------------------------------------------------------------
# 自研脚本意图图谱叠加层（与 Rust/Python 基础规则对称，保持双后端同分）
# ---------------------------------------------------------------------------

def _intent_summary(intent: Any, findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "verdict": str(getattr(intent, "verdict", "clean") or "clean"),
        "score": round(float(getattr(intent, "score", 0.0) or 0.0), 4),
        "families": list(getattr(intent, "families", []) or []),
        "findings": findings[:12],
        "commands_analyzed": int(getattr(intent, "commands_analyzed", 0) or 0),
        "benign_bootstrap": bool(getattr(intent, "benign_bootstrap", False)),
    }


# 文档化交互安装引导脚本中属于“正常安装动作”的基础规则信号集合；
# 仅当基础证据完全落在该集合内时，才按意图层的上下文结论降权，避免掩盖
# 编码命令、持久化、防御规避等独立风险。
_BENIGN_BOOTSTRAP_BASE_IDS = frozenset({
    "ps_download", "ps_iex", "ps_hidden", "elevation_request",
})


def _merge_script_intent(result: ScriptResult, intent: Any) -> ScriptResult:
    """把破坏行为意图引擎的证据并入 ScriptResult（分数仍封顶 0.74）。"""
    try:
        if (result.applicable and getattr(intent, "benign_bootstrap", False)
                and result.score >= SUSPICIOUS_THRESHOLD and result.evidence):
            base_ids = {str(item.get("id") or "") for item in result.evidence}
            if base_ids <= _BENIGN_BOOTSTRAP_BASE_IDS:
                capped = min(float(result.score), 0.30)
                messages = list(result.reasons)
                note = (
                    "脚本为带交互确认与说明文本的文档化安装引导，"
                    "下载执行相关基础信号按可信安装上下文降权"
                )
                if note not in messages:
                    messages.append(note)
                findings = [
                    f.to_dict() for f in (getattr(intent, "findings", []) or [])
                    if hasattr(f, "to_dict")
                ]
                return ScriptResult(
                    capped, list(result.signals), messages, result.kind, True,
                    list(result.evidence), _intent_summary(intent, findings),
                )
        verdict = str(getattr(intent, "verdict", "clean") or "clean")
        score = float(getattr(intent, "score", 0.0))
        if (not result.applicable or verdict not in {"suspicious", "malicious"}
                or not SUSPICIOUS_THRESHOLD <= score <= 1.0):
            return result
        unique: dict[str, dict[str, Any]] = {}
        for finding in intent.findings:
            row = finding.to_dict()
            fid = row.get("id")
            if (not fid or row.get("role") not in {"primary", "support"}
                    or not 0 < float(row["weight"]) <= 1.0):
                return result
            if fid not in unique or row["weight"] > unique[fid]["weight"]:
                unique[fid] = row
        if not any(row["role"] == "primary" for row in unique.values()):
            return result
        evidence = list(result.evidence)
        seen = {str(item.get("id")) for item in evidence}
        reasons = set(result.reasons)
        for fid, row in unique.items():
            reason = str(row.get("reason") or "")
            if fid in seen or reason in reasons:
                continue
            reasons.add(reason)
            if row.get("decoded") and "解码" not in reason:
                reason += "（来自解码后的内嵌载荷）"
            evidence.append({
                "id": fid,
                "weight": float(row["weight"]),
                "family": str(row.get("family") or "Trojan"),
                "role": row["role"],
                "reason": reason,
                "decoded": bool(row.get("decoded")),
            })
        # 两个检测器可能描述同一动作；不可跨通道激活辅助证据或重复累加。
        evidence.sort(key=lambda item: (-item["weight"], item["id"]))
        messages = [item["reason"] for item in evidence]
        messages.extend(reason for reason in result.reasons if reason not in messages)
        return ScriptResult(max(result.score, min(SCORE_CAP, score)),
                            [item["id"] for item in evidence], messages, result.kind, True,
                            evidence, _intent_summary(intent, list(unique.values())))
    except Exception:  # 意图层异常不能破坏既有脚本链结论
        return result


def _intent_for_bytes(data: bytes, filename: str, kind: str) -> Any | None:
    try:
        from .script_intent import analyze_bytes as _intent_analyze_bytes
        return _intent_analyze_bytes(data, filename=filename, kind=kind if kind in _EXT_KIND.values() else None)
    except Exception:  # noqa: BLE001
        return None


def _intent_for_text(text: str, kind: str, filename: str = "") -> Any | None:
    try:
        from .script_intent import analyze_text as _intent_analyze_text
        return _intent_analyze_text(text, filename=filename, kind=kind if kind in _EXT_KIND.values() else None)
    except Exception:  # noqa: BLE001
        return None


def _analyze_bytes_with_rust(data: bytes, suffix: str) -> ScriptResult | None:
    """Rust 字节级直通分析：解码/闸门/截断/规则扫描都在核心内完成。

    返回 None 表示符号不可用、异常、旧版核心或需要 cp936/latin-1 等
    Python 专属解码的输入，由 ``analyze`` 走原有 Python 解码回退链。
    """
    try:
        from .. import rust_core

        if not rust_core.available():
            return None
        raw = rust_core.script_analyze(data, suffix)
    except Exception:  # noqa: BLE001
        return None
    if (not isinstance(raw, dict) or raw.get("handled") is not True
            or not isinstance(raw.get("applicable"), bool)):
        return None
    if not raw.get("applicable"):
        return _not_applicable(
            str(raw.get("reason") or "脚本链不适用"),
            str(raw.get("kind") or "other"),
        )
    evidence = _rust_signal_evidence(raw)
    if evidence is None:
        return None
    kind = raw.get("kind")
    if not isinstance(kind, str) or not kind:
        kind = "script"
    return _script_result_from_evidence(
        evidence, kind, truncated=bool(raw.get("truncated"))
    )


def analyze(data: bytes, filename: str = "") -> ScriptResult:
    """分析一个脚本文件的字节内容。

    参数：
        data:     文件字节（调用方已读取；本函数不读磁盘）。
        filename: 文件名或完整路径（用扩展名判断格式，大小写不敏感）。

    返回：``ScriptResult``。``applicable=False`` 表示内容/扩展名不归脚本链处理。
    """
    try:
        suffix = os.path.splitext(str(filename))[1].lower() if filename else ""
        if suffix == ".":
            suffix = ""
        if suffix and suffix not in SCRIPT_EXTENSIONS:
            from .formats import KNOWN_NON_SCRIPT_SUFFIXES

            if suffix in KNOWN_NON_SCRIPT_SUFFIXES:
                return _not_applicable(
                    f"非脚本扩展名（{suffix}），脚本链不适用", suffix.lstrip(".") or "other"
                )
        if not data:
            return _not_applicable("空文件，脚本链不适用", "other")
        rust_result = _analyze_bytes_with_rust(data, suffix)
        if rust_result is not None:
            if rust_result.applicable:
                intent = _intent_for_bytes(data, str(filename), rust_result.kind)
                if intent is not None:
                    rust_result = _merge_script_intent(rust_result, intent)
            return rust_result
        fb = _load_fallback()
        magic = _looks_like_binary_magic(data)
        if magic:
            return _not_applicable(
                f"内容是 {magic.upper()} 二进制（不是脚本文本），脚本链不适用", magic
            )
        text, encoding = fb.decode_script_bytes(data)
        if text is None:
            return _not_applicable("内容无法解码为文本（二进制/损坏），脚本链不适用", "binary")
        # 未知/伪造后缀（.gen-<hash>、.a-<hash>）必须过内容闸门；已知脚本
        # 扩展名（.ps1/.vbs/...）直接分析。这样既覆盖“改后缀”，又不会把
        # .py/.txt/.jar 这类真实文本/容器按 BAT 看门狗规则误判。
        if suffix not in SCRIPT_EXTENSIONS and not fb._looks_like_script_text(text):
            return _not_applicable(
                "无脚本扩展名且内容不像脚本（无 shebang/BAT/WSH/HTML 标记），脚本链不适用",
                "other",
            )
        if suffix == ".js" and fb._looks_like_markup(text):
            return _not_applicable("内容为 CSS/HTML/SVG 标记（扩展名是 .js），脚本链不适用", "markup")

        truncated = False
        if len(text) > _MAX_TEXT_CHARS:
            text = text[:_MAX_TEXT_CHARS]
            truncated = True
        kind = fb.guess_kind(text, suffix)
        rust_result = _analyze_with_rust(text, kind, truncated=truncated)
        if rust_result is not None:
            intent = _intent_for_text(text, kind, str(filename))
            if intent is not None:
                rust_result = _merge_script_intent(rust_result, intent)
            return rust_result
        return fb._analyze_python_text(text, kind, truncated=truncated, filename=str(filename))
    except Exception as exc:  # pragma: no cover - 防御性兜底
        return _not_applicable(
            f"脚本分析异常（{type(exc).__name__}: {exc}），交由其他分支处理", "error"
        )


def analyze_file(path: str | os.PathLike[str]) -> ScriptResult:
    """便捷入口：读取文件并分析（评估/CLI 用）。"""
    path_str = os.fspath(path)
    try:
        with open(path_str, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        return _not_applicable(f"读取失败：{exc}", "error")
    return analyze(data, path_str)


__all__ = [
    "MALICIOUS_THRESHOLD",
    "SCORE_CAP",
    "SCRIPT_EXTENSIONS",
    "SIGNAL_FAMILIES",
    "SIGNAL_ROLES",
    "SIGNAL_WEIGHTS",
    "SUSPICIOUS_THRESHOLD",
    "ScriptResult",
    "analyze",
    "analyze_file",
    "combine_evidence",
    "decode_script_bytes",
    "guess_kind",
]
