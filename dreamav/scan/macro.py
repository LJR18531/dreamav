"""宏病毒静态检测：OLE/OOXML/RTF 中的 VBA/Excel4.0 宏 + 自动执行/高危 API。

用 oletools 的 VBA_Parser 解码 MS-OVBA（不启动 Office、不执行宏），
只读字节；扫描失败不影响主扫描。仅作组合证据：
* 有宏 + 自动执行入口 + 高危 API → malicious；
* 只有宏（无自动执行/高危串）→ suspicious；
* 无宏 → clean（不参与判定）。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

__all__ = ["MacroScanResult", "looks_like_macro_container", "scan_macro_bytes"]

_AUTO = (
    "autoopen", "document_open", "workbook_open", "autoexec", "auto_close",
    "document_close", "workbook_activate", "auto_open", "autoexit",
    "document_beforeclose", "workbook_beforeclose",
)
_RISK = (
    "shell", "wscript", "createobject", "urldownloadtofile", "powershell",
    "-enc", "adodb.stream", "msxml2.xmlhttp", "environ(", "getobject",
    "open ", "write ", "kill ", "filecopy", "base64", "strreverse",
    "chr(", "declare function", "vbhide", "windowstate", "vbnormal",
    "application.startupPath", "wscript.shell", "cmd.exe", "reg add",
)


@dataclass
class MacroScanResult:
    attempted: bool = False
    kind: str = ""
    verdict: str = "skip"
    score: float = 0.0
    has_macro: bool = False
    has_xlm: bool = False
    autoexec: list[str] = field(default_factory=list)
    risk: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"attempted": self.attempted, "kind": self.kind, "verdict": self.verdict,
                "score": round(self.score, 4), "has_macro": self.has_macro,
                "has_xlm": self.has_xlm, "autoexec": self.autoexec[:6],
                "risk": self.risk[:8], "reasons": self.reasons[:4]}


def looks_like_macro_container(data: bytes, name: str = "") -> bool:
    if data.startswith(b"\xd0\xcf\x11\xe0"):  # OLE/CFB
        return True
    if data.startswith(b"PK\x03\x04") and (name.lower().endswith((".docm", ".xlsm", ".pptm", ".doc", ".xls", ".ppt")) or b"vbaProject.bin" in data[: 4 << 20]):
        return True
    if data.startswith(b"{\\rtf"):
        return True
    return False


def _score_macros(texts: list[str]) -> tuple[list[str], list[str]]:
    low = "\n".join(texts).lower()
    auto = [k for k in _AUTO if k in low]
    risk = [k for k in _RISK if k in low]
    return auto, risk


def scan_macro_bytes(data: bytes, name: str = "") -> MacroScanResult:
    res = MacroScanResult()
    if not data or not looks_like_macro_container(data, name):
        return res
    res.attempted = True
    try:
        from oletools.olevba import VBA_Parser
    except Exception as exc:  # 没装 oletools 时明确 skip，不假装扫过
        res.kind = "unavailable"
        res.reasons.append(f"宏解析器不可用: {type(exc).__name__}")
        return res
    try:
        vp = VBA_Parser(name or "sample.bin", data=data)
    except Exception as exc:  # noqa: BLE001
        res.kind = "parse_error"
        res.reasons.append(f"宏容器解析失败: {type(exc).__name__}")
        return res
    try:
        res.has_macro = bool(vp.detect_vba_macros())
        res.has_xlm = bool(vp.detect_xlm_macros())
        if not res.has_macro and not res.has_xlm:
            if data.startswith(b"{\\rtf") and (b"objupdate" in data.lower() or b"word.document" in data.lower()):
                res.kind = "rtf-embedded"
                res.verdict = "suspicious"
                res.score = 0.5
                res.reasons.append("RTF 内嵌 Word.Document/objupdate，可能携带宏对象")
                return res
            res.kind = "ole_no_macro"
            res.verdict = "clean"
            return res
        texts: list[str] = []
        try:
            for (_fn, _stream, _vba, code) in vp.extract_macros():
                if code:
                    texts.append(code.decode("latin1", "ignore"))
        except Exception:
            pass
        res.autoexec, res.risk = _score_macros(texts)
        score = len(res.autoexec) * 3 + len(res.risk)
        res.score = float(score)
        if res.autoexec and len(res.risk) >= 1:
            res.verdict = "malicious"
            res.score = max(res.score, 0.9)
        elif res.has_xlm or (res.autoexec and res.risk):
            res.verdict = "suspicious"
            res.score = max(res.score, 0.55)
        elif res.has_macro:
            res.verdict = "suspicious"
            res.score = max(res.score, 0.45)
        else:
            res.verdict = "clean"
        res.kind = "vba" if res.has_macro else ("xlm" if res.has_xlm else "macro")
        if res.autoexec:
            res.reasons.append("自动执行入口: " + ", ".join(res.autoexec[:5]))
        if res.risk:
            res.reasons.append("高危宏 API: " + ", ".join(res.risk[:6]))
        return res
    finally:
        try:
            vp.close()
        except Exception:
            pass
