"""非 PE 结构化格式检测：LNK / RTF / HTML(HTA) / OLE 容器 / Base64 编码的 PE。

背景
----
BrewTotal 的非 PE 冷门集里，脚本、快捷方式、RTF/OLE 漏洞文档和“改后缀”的
PE 是主要漏检来源。这些格式的共同点是：**内容不是 PE，但能直接拉起执行链**。
树/CNN 对它们天然不可用，宏链又只覆盖 VBA/XLM，因此这里补一条独立的
“格式证据链”。

设计原则
--------
1. 只做静态、可解释的规则；不执行任何内容。
2. 只有明确的执行链才判 malicious（LNK 隐藏 PowerShell 下载、OLE 内嵌 PE、
   RTF Equation 漏洞对象、Base64 解出 PE 等）；其余最多 suspicious。
3. 结构证据优先于关键词：例如 LNK 必须同时出现 shell 解释器 + 隐藏/下载参数，
   正常应用快捷方式不会命中。
4. 解析失败一律返回 None（交给原引擎），绝不影响主判定。

该模块不依赖 oletools（宏链已单独处理）；OLE 只用 olefile 读流。
"""
from __future__ import annotations

import base64
import binascii
import io
import json
import posixpath
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "FormatFinding",
    "analyze",
    "find_embedded_pe",
    "looks_like_html",
    "looks_like_lnk",
    "looks_like_rtf",
]

# 这些后缀明确是“文本/源码/文档/容器”，不属于“改后缀的脚本”场景。
# 未知后缀（Brew 的 .gen-<hash>、.a-<hash> 等）才走内容嗅探。
KNOWN_NON_SCRIPT_SUFFIXES = frozenset({
    ".py", ".pyc", ".pyo", ".java", ".class", ".jar", ".c", ".h", ".cpp", ".hpp",
    ".cs", ".go", ".rs", ".rb", ".php", ".pl", ".lua", ".pas", ".asm",
    ".txt", ".md", ".markdown", ".rst", ".log", ".json", ".xml", ".yaml", ".yml",
    ".ini", ".cfg", ".conf", ".csv", ".tsv", ".sql", ".pdf", ".chm", ".hlp",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".odt", ".ods",
    ".zip", ".7z", ".rar", ".cab", ".tar", ".gz", ".bz2", ".xz", ".iso",
    ".exe", ".dll", ".sys", ".msi", ".msix", ".appx", ".apk", ".dex",
    ".lnk", ".url", ".website", ".scr", ".cpl", ".pif", ".msp",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp",
    ".mp3", ".mp4", ".avi", ".mkv", ".wav", ".flac", ".woff", ".woff2", ".ttf",
    ".pdb", ".map", ".lock", ".dat", ".bin",
})
_KNOWN_NON_SCRIPT_SUFFIXES = KNOWN_NON_SCRIPT_SUFFIXES


@dataclass
class FormatFinding:
    kind: str
    verdict: str  # "malicious" | "suspicious"
    score: float
    reasons: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "verdict": self.verdict,
            "score": round(float(self.score), 4),
            "signals": list(self.signals[:8]),
            "reasons": list(self.reasons[:4]),
        }


# ---------------------------------------------------------------------------
# 通用：PE 定位 / 合法性
# ---------------------------------------------------------------------------

def _valid_pe_at(data: bytes, offset: int) -> bool:
    """检查 offset 处是否是一个结构上可解析的 PE（MZ + e_lfanew + PE + 节表）。"""
    if offset < 0 or offset + 0x40 > len(data):
        return False
    if data[offset : offset + 2] != b"MZ":
        return False
    try:
        e_lfanew = struct.unpack_from("<I", data, offset + 0x3C)[0]
    except struct.error:
        return False
    if not (0x40 <= e_lfanew <= 0x10000):
        return False
    pe = offset + e_lfanew
    if pe + 24 > len(data) or data[pe : pe + 4] != b"PE\x00\x00":
        return False
    try:
        machine, nsections = struct.unpack_from("<HH", data, pe + 4)
        opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    except struct.error:
        return False
    if machine not in (0x14C, 0x8664, 0xAA64, 0x1C0, 0x1C4, 0x200, 0x266, 0x366):
        return False
    if not (1 <= nsections <= 96):
        return False
    if opt_size < 0x60 or pe + 24 + opt_size + nsections * 40 > len(data):
        return False
    try:
        magic = struct.unpack_from("<H", data, pe + 24)[0]
    except struct.error:
        return False
    return magic in (0x10B, 0x20B, 0x107)


def find_embedded_pe(data: bytes, *, limit: int = 4 * 1024 * 1024,
                     max_hits: int = 32) -> int | None:
    """在一段非 PE 字节里找“内嵌/偏移 PE”的起始偏移。

    只接受 offset > 0 的完整 PE（MZ + 合法 PE 头 + 节表），并且要求它前面
    的数据不是另一个可执行文件。用于识别“32KB 零前缀 / 外壳数据 + 内嵌 PE”
    这类改后缀/加垫绕过。
    """
    if not data or data[:2] == b"MZ":
        return None
    end = min(len(data), max(int(limit), 0))
    pos = 0
    hits = 0
    while pos < end and hits < max_hits:
        off = data.find(b"MZ", pos, end)
        if off < 0:
            break
        hits += 1
        if off > 0 and _valid_pe_at(data, off):
            return off
        pos = off + 2
    return None


def _repair_pe_header(data: bytes) -> tuple[bytes, int] | None:
    """把“只有 PE 头、MZ 被抹掉/被垫在别处”的样本补成可解析 PE。

    返回 (修复后的字节, PE 头偏移)。仅在 PE 头前至少有 0x40 字节可写空间、
    且这段空间几乎全是 0 时使用，避免把随机数据误认成 PE。
    """
    pos = 0
    while True:
        pe = data.find(b"PE\x00\x00", pos, min(len(data), 4 * 1024 * 1024))
        if pe < 0:
            return None
        # PE 头通常位于偏移 >= 0x80；要求它前面有足够空间放 DOS 头，且
        # 前 0x40 字节是零（可安全写入 MZ / e_lfanew）。
        if pe >= 0x80 and all(b == 0 for b in data[:0x40]):
            buf = bytearray(data)
            buf[0:2] = b"MZ"
            struct.pack_into("<I", buf, 0x3C, pe)
            if _valid_pe_at(bytes(buf), 0):
                return bytes(buf), pe
        pos = pe + 1


# ---------------------------------------------------------------------------
# LNK 快捷方式
# ---------------------------------------------------------------------------

_LNK_MAGIC = b"\x4c\x00\x00\x00"
_URL_RE = re.compile(r"https?://[^\s\"'<>]{4,300}", re.IGNORECASE)


def looks_like_lnk(data: bytes) -> bool:
    return len(data) >= 0x4C and data.startswith(_LNK_MAGIC)


def _lnk_strings(data: bytes) -> str:
    """从 LNK 里抽取 ASCII/UTF-16LE 字符串，拼成可读命令文本。

    LNK 的 LinkInfo/CommandLine/EnvironmentVariable 等字段位置不固定，
    直接按字符串抽取比完整解析 ShellLink 头更稳，也足够覆盖恶意命令。
    """
    parts: list[str] = []
    # ASCII 可打印片段
    for match in re.findall(rb"[\x20-\x7e]{4,}", data):
        parts.append(match.decode("latin-1", "ignore"))
    # UTF-16LE 片段（LNK 的很多字段是宽字符）
    for match in re.findall(rb"(?:[\x20-\x7e]\x00){4,}", data):
        try:
            parts.append(match.decode("utf-16-le", "ignore"))
        except UnicodeDecodeError:
            continue
    text = "\n".join(parts)
    # 去掉 NUL 和多余控制字符；cmd 的 ^ 转义（ms^hT^a）也要还原，
    # 否则 LNK 里常见的 `cmd /c ms^hT^a "javascript:..."` 会绕过关键词。
    text = text.replace("\x00", "")
    text = text.replace("^", "")
    return text


def _scan_lnk(data: bytes, label: str) -> FormatFinding | None:
    if not looks_like_lnk(data):
        return None
    text = _lnk_strings(data)
    low = text.lower()
    if not low.strip():
        return None

    reasons: list[str] = []
    signals: list[str] = []

    shell = bool(re.search(r"\b(?:powershell|pwsh)(?:\.exe)?\b", low))
    hidden = bool(re.search(
        r"(?:-w(?:indowstyle)?\s+hidden|-nop\b|-noprofile\b|-noninteractive\b|"
        r"-exec(?:utionpolicy)?\s+bypass|-ep\s+bypass|-enc(?:odedcommand)?\b)",
        low,
    ))
    download = bool(re.search(
        r"(?:downloadstring|downloadfile|downloaddata|invoke-webrequest|"
        r"invoke-restmethod|net\.webclient|start-bitstransfer|urlcache|bitsadmin)",
        low,
    ))
    url = bool(_URL_RE.search(low))
    mshta = "mshta" in low
    mshta_script = mshta and bool(re.search(r"javascript:|vbscript:|https?://", low))
    cmd = bool(re.search(r"\bcmd(?:\.exe)?\b", low))
    cmd_payload = cmd and bool(re.search(
        r"/c\s+[^\n]{0,240}?(?:powershell|mshta|wscript|cscript|certutil|bitsadmin|"
        r"curl|wget|finger|regsvr32|rundll32|\|)",
        low,
    ))
    script_host = bool(re.search(r"\b(?:wscript|cscript)(?:\.exe)?\b", low))
    script_payload = script_host and bool(re.search(r"\.(?:vbs|vbe|js|jse|wsf|hta)\b|https?://", low))
    persistence = bool(re.search(
        r"(?:schtasks(?:\.exe)?\s+/create|reg(?:\.exe)?\s+add[^\n]{0,200}currentversion\\+run|"
        r"startup\\|shell:startup)", low,
    ))
    lolbin = bool(re.search(r"\b(?:rundll32|regsvr32|certutil|bitsadmin|mshta)\b", low))

    if shell and (hidden or download) and (url or download or persistence):
        score = 0.92
        reasons.append(
            "LNK 指向隐藏窗口/绕过策略的 PowerShell"
            + ("，并带下载原语" if download else "")
            + ("，且包含远程 URL" if url else "")
        )
        signals.extend(["lnk_powershell_hidden", "lnk_remote_payload"])
        return FormatFinding("lnk", "malicious", score, reasons, signals)

    if mshta_script:
        reasons.append("LNK 通过 mshta 执行 scriptlet/javascript/vbscript")
        signals.append("lnk_mshta")
        return FormatFinding("lnk", "malicious", 0.9, reasons, signals)

    if cmd_payload and (shell or mshta or url or persistence or "finger" in low):
        reasons.append("LNK 通过 cmd /c 串联 PowerShell/mshta/下载器或管道命令")
        signals.append("lnk_cmd_chain")
        return FormatFinding("lnk", "malicious", 0.86, reasons, signals)

    if script_host and script_payload and (url or download):
        reasons.append("LNK 通过 wscript/cscript 执行远程脚本")
        signals.append("lnk_script_host")
        return FormatFinding("lnk", "malicious", 0.84, reasons, signals)

    if lolbin and url:
        reasons.append(f"LNK 使用 LOLBin（{('mshta' if mshta else 'rundll32/regsvr32/certutil')}）访问远程 URL")
        signals.append("lnk_lolbin_url")
        return FormatFinding("lnk", "suspicious", 0.62, reasons, signals)

    if shell and hidden:
        reasons.append("LNK 使用 PowerShell 隐藏窗口/绕过执行策略参数")
        signals.append("lnk_powershell_hidden")
        return FormatFinding("lnk", "suspicious", 0.55, reasons, signals)

    if cmd_payload:
        reasons.append("LNK 使用 cmd /c 串联脚本宿主/下载器")
        signals.append("lnk_cmd_chain")
        return FormatFinding("lnk", "suspicious", 0.55, reasons, signals)

    return None


# ---------------------------------------------------------------------------
# RTF 漏洞文档
# ---------------------------------------------------------------------------

_RTF_OBJ_RE = re.compile(
    r"\\(?:objdata|objupdate|objautolink|objclass|objemb|objlink|object)\b", re.IGNORECASE
)
_RTF_EQ_RE = re.compile(r"(?:equation\.3|equation\s+native|mathtype|word\.document|"
                        r"package|ole\s+object)", re.IGNORECASE)
_HEX_BLOB_RE = re.compile(rb"\\'?([0-9a-fA-F]{40,})")


def looks_like_rtf(data: bytes) -> bool:
    return data[:5].lower() == b"{\\rtf"


def _rtf_embedded_pe(data: bytes) -> bool:
    """检查 RTF 的 \\objdata 十六进制块里是否藏着 PE。"""
    for match in _HEX_BLOB_RE.finditer(data):
        blob = match.group(1)
        if len(blob) > 4 * 1024 * 1024:
            blob = blob[: 4 * 1024 * 1024]
        if len(blob) % 2:
            blob = blob[:-1]
        try:
            raw = binascii.unhexlify(blob)
        except (binascii.Error, ValueError):
            continue
        if raw.startswith(b"MZ") and _valid_pe_at(raw, 0):
            return True
        if find_embedded_pe(raw, limit=min(len(raw), 2 * 1024 * 1024)) is not None:
            return True
    return False


def _scan_rtf(data: bytes, label: str) -> FormatFinding | None:
    if not looks_like_rtf(data):
        return None
    text = data.decode("latin-1", "ignore")
    low = text.lower()
    has_objdata = "\\objdata" in low
    has_objupdate = "\\objupdate" in low
    has_objautolink = "\\objautolink" in low
    has_eq = bool(_RTF_EQ_RE.search(text))
    has_pe = has_objdata and _rtf_embedded_pe(data)
    obj_count = len(_RTF_OBJ_RE.findall(text))

    if has_pe:
        return FormatFinding(
            "rtf", "malicious", 0.9,
            ["RTF 的 \\objdata 中解出 PE 载荷"], ["rtf_objdata_pe"],
        )
    if has_objdata and (has_objupdate or has_objautolink):
        reasons = [
            "RTF 含 \\objdata 且带 \\objupdate/\\objautolink（会自动激活内嵌对象，"
            "常见于 Equation/Word 漏洞文档）"
        ]
        signals = ["rtf_objdata_activate"]
        if has_eq:
            reasons.append(f"内嵌对象类型命中高危关键字（{_RTF_EQ_RE.search(text).group(0)}）")
            signals.append("rtf_equation_object")
        return FormatFinding("rtf", "suspicious", 0.68 if has_eq else 0.6, reasons, signals)
    if has_objdata and obj_count >= 2:
        return FormatFinding(
            "rtf", "suspicious", 0.5,
            ["RTF 含多个内嵌对象（\\objdata），需人工确认对象类型"],
            ["rtf_embedded_object"],
        )
    return None


# ---------------------------------------------------------------------------
# HTML / HTA
# ---------------------------------------------------------------------------

_HTML_MAGIC_RE = re.compile(rb"^\s*(?:<!doctype\s+html|<html|<head|<body|<script|<meta|<iframe)", re.IGNORECASE)
_HTML_SCRIPT_RE = re.compile(rb"<script[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
_HTML_UNESCAPE_RE = re.compile(
    rb"(?:document\.write\s*\(\s*unescape|unescape\s*\(\s*%3[cC]|<script[^>]*>[^<]{0,200}unescape)",
    re.IGNORECASE,
)


def looks_like_html(data: bytes) -> bool:
    head = data.lstrip(b"\xef\xbb\xbf \t\r\n")
    return bool(head) and (head.startswith(b"<") or bool(_HTML_MAGIC_RE.match(data)))


def _decode_html_obfuscation(text: str, depth: int = 0) -> str:
    """递归解开 document.write(unescape("%3Cscript...")) 这类套娃。"""
    if depth > 3:
        return text
    out = text
    # 常见两层：document.write(unescape("...")) / eval(unescape("..."))
    for match in re.finditer(
        r"(?:document\.write|eval)\s*\(\s*unescape\s*\(\s*[\"']([^\"']{20,200000})[\"']\s*\)",
        text,
        re.IGNORECASE,
    ):
        payload = match.group(1)
        try:
            from urllib.parse import unquote

            decoded = unquote(payload)
        except Exception:
            continue
        if decoded and decoded != payload:
            out += "\n" + decoded
            out = _decode_html_obfuscation(out, depth + 1)
    return out


_HTML_SCRIPT_BLOCK_RE = re.compile(r"<script([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)
_HTML_EVENT_ATTR_RE = re.compile(
    r"""(?is)\bon[a-z]{3,20}\s*=\s*(?:"([^"]{12,})"|'([^']{12,})'|([^\s>]{15,}))"""
)
_HTML_URL_SCHEME_RE = re.compile(
    r"""(?is)\b(?:href|src|action|formaction|xlink:href)\s*=\s*"""
    r"""(?:"\s*(javascript|vbscript):([^"]+)"|'\s*(javascript|vbscript):([^']+)'|"""
    r"""(javascript|vbscript):([^\s>]+))"""
)


def _html_embedded_script_candidates(text: str) -> list[tuple[str, str, str]]:
    """提取 HTML/HTA 中的可执行脚本片段（script 块、事件属性、javascript:/vbscript: 链接）。"""
    import html as _html_lib

    candidates: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for match in list(_HTML_SCRIPT_BLOCK_RE.finditer(text))[:8]:
        attrs = (match.group(1) or "").lower()
        body = match.group(2) or ""
        if len(body.strip()) < 20:
            continue
        if re.search(r"\bsrc\s*=", attrs):
            continue
        if re.search(
            r"type\s*=\s*[\"']?(?:application/(?:ld\+)?json|text/template|text/x-template)",
            attrs,
        ):
            continue
        is_vbs = "vbscript" in attrs or (
            "language=\"vbs" in attrs or "language='vbs" in attrs
        )
        key = body.strip()
        if key in seen:
            continue
        seen.add(key)
        candidates.append(("vbs" if is_vbs else "js", body, "script"))
    event_count = 0
    for match in _HTML_EVENT_ATTR_RE.finditer(text):
        raw = next((g for g in match.groups() if g), "")
        code = _html_lib.unescape(raw or "").strip()
        if len(code) < 12 or code in seen:
            continue
        if re.match(r"(?i)^(?:return\s+(?:false|true)|void\s*\(?\s*0\s*\)?)\s*;?$", code):
            continue
        seen.add(code)
        candidates.append(("js", code, "event"))
        event_count += 1
        if event_count >= 8:
            break
    url_count = 0
    for match in _HTML_URL_SCHEME_RE.finditer(text):
        if match.group(1):
            scheme, raw = match.group(1), match.group(2)
        elif match.group(3):
            scheme, raw = match.group(3), match.group(4)
        else:
            scheme, raw = match.group(5), match.group(6)
        code = _html_lib.unescape(raw or "").strip()
        if scheme.lower() == "javascript":
            try:
                from urllib.parse import unquote

                if re.search(r"(?i)%[0-9a-f]{2}", code):
                    code = unquote(code)
            except Exception:
                pass
        if len(code) < 8 or code in seen:
            continue
        seen.add(code)
        candidates.append(
            ("vbs" if scheme.lower() == "vbscript" else "js", code, "url")
        )
        url_count += 1
        if url_count >= 4:
            break
    return candidates


def _scan_html_embedded_script(text: str) -> FormatFinding | None:
    """把 HTML/HTA 内嵌 JS/VBScript 交给脚本意图引擎做去混淆与行为判定。"""
    try:
        from .script_intent import analyze_text as _script_intent_analyze
    except Exception:
        return None
    try:
        candidates = _html_embedded_script_candidates(text)
    except Exception:
        return None
    for kind, body, origin in candidates:
        try:
            result = _script_intent_analyze(
                body, filename=f"embedded.{kind}", kind=kind
            )
        except Exception:
            continue
        if result.verdict not in ("suspicious", "malicious"):
            continue
        score = float(getattr(result, "score", 0.0) or 0.0)
        if score < 0.35:
            continue
        verdict = "malicious" if result.verdict == "malicious" else "suspicious"
        mapped = 0.86 if verdict == "malicious" else max(0.45, min(0.8, score))
        reasons = list(getattr(result, "reasons", []) or [])
        detail = reasons[0] if reasons else "内嵌脚本行为链可疑"
        signals = ["html_embedded_script_intent"]
        if origin == "event":
            signals.append("html_inline_event_intent")
        elif origin == "url":
            signals.append("html_inline_url_intent")
        signals.extend(
            s for s in list(getattr(result, "signals", []) or [])[:4]
            if s not in signals
        )
        prefix = (
            "HTML/HTA 事件属性/脚本链接"
            if origin in ("event", "url")
            else "HTML/HTA 内嵌脚本"
        )
        return FormatFinding(
            "html", verdict, round(mapped, 4),
            [f"{prefix}命中脚本意图检测：{detail}"],
            signals,
        )
    return None


def _scan_html(data: bytes, label: str) -> FormatFinding | None:
    if not looks_like_html(data):
        return None
    try:
        text = data.decode("utf-8", "ignore")
    except Exception:
        return None
    low = text.lower()
    # 解开 unescape 套娃后再找执行原语
    decoded = _decode_html_obfuscation(text)
    dec_low = decoded.lower()

    has_unescape_chain = bool(re.search(
        r"document\.write\s*\(\s*unescape|unescape\s*\(\s*%3c|<script[^>]*>[^<]{0,200}unescape",
        low,
    ))
    has_activex = "activexobject" in dec_low
    has_shell = bool(re.search(r"wscript\.shell|shell\.application|wscript\.network", dec_low))
    has_mshta = "mshta" in dec_low
    has_url = bool(re.search(r"https?://", dec_low))
    has_exec = bool(re.search(r"\b(?:powershell|cmd(?:\.exe)?|certutil|bitsadmin|regsvr32|rundll32)\b", dec_low))
    has_eval = "eval(" in dec_low or "executeglobal" in dec_low
    # HTML smuggling：页面把 Base64 还原成 Blob 再触发下载，常见于“发票/合同”钓鱼。
    has_smuggle = (
        ("createobjecturl" in dec_low or "mssaveoropenblob" in dec_low or "msSaveOrOpenBlob" in text)
        and ("atob(" in dec_low or "base64" in dec_low)
        and ("download" in dec_low or "blob" in dec_low)
    )
    # obfuscator.io / javascript-obfuscator 的字符串表 + 控制流平坦化特征。
    obf_identifiers = len(re.findall(r"_0x[0-9a-fA-F]{4,}", text))
    obfuscator_io = obf_identifiers >= 20 and (
        "while(!![])" in low or "while (!![])" in low or "parseint(" in low
    )

    if has_smuggle:
        return FormatFinding(
            "html", "suspicious", 0.62,
            ["HTML 把内嵌 Base64 还原成 Blob 并触发下载（HTML smuggling 钓鱼落盘）"],
            ["html_base64_smuggle"],
        )
    if obfuscator_io:
        return FormatFinding(
            "html", "suspicious", 0.6,
            ["HTML 内嵌 javascript-obfuscator 字符串表/控制流平坦化代码（隐藏真实行为）"],
            ["html_obfuscator_io"],
        )
    if (has_mshta and re.search(r"javascript:|vbscript:|https?://", dec_low)) or (
        has_activex and has_url and has_exec
    ):
        return FormatFinding(
            "html", "malicious", 0.86,
            ["HTML/HTA 脚本通过 ActiveX/mshta 执行远程命令"],
            ["html_activex_remote"],
        )
    if has_unescape_chain and (has_activex or has_shell or has_exec or has_mshta):
        return FormatFinding(
            "html", "malicious", 0.84,
            ["HTML 使用 document.write(unescape(...)) 套娃解码并落出可执行脚本"],
            ["html_unescape_chain"],
        )
    if has_unescape_chain:
        return FormatFinding(
            "html", "suspicious", 0.6,
            ["HTML 使用 document.write(unescape(...)) 多层编码隐藏脚本"],
            ["html_unescape_chain"],
        )
    if has_eval and (has_activex or has_shell) and has_url:
        return FormatFinding(
            "html", "suspicious", 0.58,
            ["HTML 脚本 eval + ActiveX/Shell + 远程 URL（动态加载执行）"],
            ["html_eval_activex"],
        )
    # 兜底：常规规则未命中时，把内联 JS/VBScript 交给脚本意图引擎做重度混淆还原
    embedded = _scan_html_embedded_script(decoded)
    if embedded is not None:
        return embedded
    return None


# ---------------------------------------------------------------------------
# OLE 容器（与 macro.py 的 VBA/XLM 链互补）
# ---------------------------------------------------------------------------

_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_STANDARD_OLE_STREAMS = {
    "worddocument", "workbook", "book", "powerpoint document", "1table", "0table",
    "data", "encryptioninfo", "encryptedpackage",
}


def _scan_ole_structure(data: bytes, label: str) -> FormatFinding | None:
    if not data.startswith(_OLE_MAGIC):
        return None
    try:
        import olefile
    except Exception:
        return None
    try:
        ole = olefile.OleFileIO(data)
    except Exception:
        return None
    try:
        # Windows Installer 的根存储 CLSID 固定；正常 MSI 的 SummaryInformation
        # 标题是 “Installation Database”。标题被改写/缺失的 MSI 往往是伪装容器
        # （实测恶意样本 title=Runtime Service、author=MSDN），继续走结构检查。
        try:
            if str(getattr(ole.root, "clsid", "") or "").upper().startswith("000C1084"):
                meta = ole.get_metadata()
                title = str(getattr(meta, "title", "") or "").lower()
                if "installation database" in title:
                    return None
        except Exception:
            pass
        entries = list(ole.listdir())
        names = ["/".join(entry) for entry in entries]
        low_names = [name.lower() for name in names]
        # 只有 Root Entry、没有任何流的空 CFB 是合法占位容器：Office/Delphi 等
        # 程序会在 Temp 生成 1.5KB/16KB 的 ~DF*.TMP（仅 512B 头 + 空目录）。
        # 这类文件没有任何可执行内容，不能因为“没有 SummaryInformation”报可疑。
        if not entries:
            return None
        # Windows Installer (MSI/MSP) 也是 CFB：`!_StringData`/`!_Tables` 等
        # 是安装数据库，里面出现 MZ 流是正常的嵌入载荷。不能按“漏洞文档”处理。
        msi_markers = {"_stringdata", "_tables", "_columns", "_stringpool", "_streams"}
        if any(
            name.startswith("!") or low in msi_markers
            for name, low in zip(names, low_names)
        ):
            return None
        if "encryptioninfo" in low_names and "encryptedpackage" in low_names:
            return FormatFinding(
                "ole", "suspicious", 0.5,
                ["Office 加密容器（EncryptionInfo + EncryptedPackage）：内容无法静态检查，需人工确认"],
                ["ole_encrypted"],
            )

        # 1) 内嵌 OLE 对象 / Package 流里是否藏着 PE 或脚本
        for entry, name in zip(entries, names):
            low = name.lower()
            if not ("ole10native" in low or low.endswith("/package") or low == "package"):
                continue
            try:
                raw = ole.openstream(entry).read(16 * 1024 * 1024)
            except Exception:
                continue
            off = 0 if raw.startswith(b"MZ") else find_embedded_pe(raw, limit=2 * 1024 * 1024)
            if off is not None and (off == 0 or _valid_pe_at(raw, off)):
                return FormatFinding(
                    "ole", "malicious", 0.9,
                    [f"OLE 流 {name} 内嵌 PE（可能是释放器/漏洞载荷）"],
                    ["ole_native_pe"],
                )
            if raw.startswith(b"PK\x03\x04") or raw.startswith(b"\xd0\xcf\x11\xe0"):
                return FormatFinding(
                    "ole", "suspicious", 0.55,
                    [f"OLE 流 {name} 内嵌压缩包/复合文档（需人工确认）"],
                    ["ole_native_container"],
                )

        # 2) 顶层非标准流里直接是 PE（常见于“乱码流名”的漏洞/释放器文档）
        for entry in entries:
            if len(entry) != 1:
                continue
            name = entry[0]
            if name.startswith("\x05") or name.lower() in _STANDARD_OLE_STREAMS:
                continue
            try:
                raw = ole.openstream(entry).read(8 * 1024 * 1024)
            except Exception:
                continue
            if raw.startswith(b"MZ") and _valid_pe_at(raw, 0):
                return FormatFinding(
                    "ole", "malicious", 0.9,
                    [f"OLE 顶层流 {name[:32]!r} 是 PE（释放器/漏洞载荷）"],
                    ["ole_stream_pe"],
                )

        # 3) 只有非标准流、且流名是乱码/无 Word/Workbook 结构：典型漏洞文档
        standard = any(
            any(low == std or low.endswith("/" + std) for std in _STANDARD_OLE_STREAMS)
            for low in low_names
        )
        gibberish = sum(
            1 for name in names
            if name and any(ord(ch) > 0x7F for ch in name)
        )
        if not standard and (gibberish >= 2 or not any(
            "summaryinformation" in low for low in low_names
        )):
            return FormatFinding(
                "ole", "suspicious", 0.62,
                ["OLE 复合文档只有非标准/乱码流名，没有 Word/Workbook 结构（疑似漏洞对象）"],
                ["ole_gibberish_streams"],
            )

        # 3) Equation 对象（CVE-2017-11882 / CVE-2018-0802 类）
        if any("equation native" in low or "equation.3" in low for low in low_names):
            return FormatFinding(
                "ole", "malicious", 0.86,
                ["OLE 含 Equation Native 对象（公式编辑器漏洞利用链）"],
                ["ole_equation_object"],
            )
    finally:
        try:
            ole.close()
        except Exception:
            pass
    return None


# ---------------------------------------------------------------------------
# OOXML（docx/xlsx/pptx 等 ZIP 容器）内的活动关系 / VBA / 嵌入 OLE
# ---------------------------------------------------------------------------

_OOXML_ACTIVE_REL_TYPES = frozenset({
    "attachedtemplate", "subdocument", "afchunk", "vbaproject",
})
_OOXML_MAX_MEMBER = 32 * 1024 * 1024
_OOXML_READ_BUDGET = 64 * 1024 * 1024


def _scan_ooxml_structure(data: bytes, label: str = "") -> FormatFinding | None:
    """检查 OOXML ZIP 关系/嵌入对象。

    非容器拆解链默认跳过 OOXML（避免把正常 Office 文档当普通压缩包大量拆包），
    但这也让“Excel 内嵌恶意 OLE 对象”“Word 远程模板（attachedTemplate）”
    “随机文件名的 vbaProject”整类漏报。这里只读 ZIP 中与执行链相关的条目：
    - 关系类型为 vbaProject 且实际含宏 → 可疑/恶意；
    - 嵌入对象（*/embeddings/*）是 OLE 且结构异常/内嵌 PE → 可疑/恶意；
    - attachedTemplate/subDocument/aFChunk 等主动关系指向远程 URL → 可疑。

    正常文档的相对关系、普通外部超链接、正常 Word/Workbook 嵌入对象不报。
    """
    if not data.startswith(b"PK\x03\x04") or len(data) > 256 * 1024 * 1024:
        return None
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError):
        return None
    try:
        names = zf.namelist()
        lower_names = {name.lower(): name for name in names if not name.endswith("/")}
        if "[content_types].xml" not in lower_names:
            return None
        if not any(name in lower_names for name in (
            "word/document.xml", "xl/workbook.xml", "ppt/presentation.xml",
            "word/globals/document.xml", "xl/workbook.bin", "word/document.bin",
        )):
            return None

        remaining = _OOXML_READ_BUDGET
        findings: list[FormatFinding] = []

        def read_member(member: str, max_size: int = _OOXML_MAX_MEMBER) -> bytes | None:
            nonlocal remaining
            actual = lower_names.get(member.lower())
            if actual is None:
                return None
            try:
                info = zf.getinfo(actual)
            except KeyError:
                return None
            if info.is_dir() or info.file_size <= 0 or info.file_size > max_size:
                return None
            if info.file_size > remaining:
                return None
            try:
                raw = zf.read(actual)
            except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
                return None
            remaining -= len(raw)
            return raw

        def resolve_target(owner: str, target: str) -> str:
            text = str(target or "").replace("\\", "/").strip()
            if not text or text.startswith("/") or re.match(r"^[a-z][a-z0-9+.-]*:", text, re.IGNORECASE):
                return ""
            joined = posixpath.normpath(posixpath.join(owner, text))
            if joined.startswith("../") or joined == "..":
                return ""
            return joined.lstrip("/")

        try:
            from xml.etree import ElementTree as ET
        except Exception:
            ET = None

        for rel_name in names:
            low_rel = rel_name.lower()
            if not low_rel.endswith(".rels") or ET is None:
                continue
            raw_rel = read_member(rel_name, 2 * 1024 * 1024)
            if raw_rel is None:
                continue
            try:
                root = ET.fromstring(raw_rel)
            except Exception:
                continue
            rel_dir = posixpath.dirname(rel_name)
            owner = (posixpath.dirname(rel_dir)
                     if posixpath.basename(rel_dir).lower() == "_rels" else rel_dir)
            for element in root.iter():
                if str(getattr(element, "tag", "")).rsplit("}", 1)[-1] != "Relationship":
                    continue
                rel_type = str(element.attrib.get("Type") or "")
                tail = rel_type.rstrip("/").rsplit("/", 1)[-1].lower()
                target = str(element.attrib.get("Target") or "").strip()
                mode = str(element.attrib.get("TargetMode") or "").strip().lower()
                external = mode == "external" or bool(
                    re.match(r"^(?:https?:|file:|\\\\|//)", target, re.IGNORECASE))
                if tail == "vbaproject":
                    if external:
                        findings.append(FormatFinding(
                            "ooxml", "suspicious", 0.8,
                            [f"OOXML 关系 {rel_name} 的 VBA 工程指向外部地址（{target[:160]}）"],
                            ["ooxml_external_vba"],
                        ))
                        continue
                    member = resolve_target(owner, target)
                    raw_vba = read_member(member) if member else None
                    macro = None
                    if raw_vba:
                        try:
                            from .macro import scan_macro_bytes
                            macro = scan_macro_bytes(raw_vba, "vbaProject.bin")
                        except Exception:
                            macro = None
                    if macro is not None and macro.verdict == "malicious":
                        findings.append(FormatFinding(
                            "ooxml", "malicious", 0.9,
                            ["OOXML 内嵌 VBA 工程含自动执行入口 + 高危宏 API"
                             + (f"（{', '.join(macro.autoexec[:2])}）" if macro.autoexec else "")],
                            ["ooxml_vba_project", "ooxml_vba_malicious"],
                        ))
                    elif macro is not None and (macro.has_macro or macro.verdict == "suspicious"):
                        findings.append(FormatFinding(
                            "ooxml", "suspicious", 0.68,
                            [f"OOXML 引用 VBA 宏工程（{member or target}）"
                             + ("；宏解析器不可用" if macro.kind == "unavailable" else "")],
                            ["ooxml_vba_project", "ooxml_vba_macro"],
                        ))
                    elif raw_vba and raw_vba.startswith(_OLE_MAGIC):
                        findings.append(FormatFinding(
                            "ooxml", "suspicious", 0.62,
                            [f"OOXML 声明 VBA 工程 {member or target}，但宏解析未得到明确结论"],
                            ["ooxml_vba_project", "ooxml_vba_project_unparsed"],
                        ))
                elif external and tail in _OOXML_ACTIVE_REL_TYPES and re.match(
                        r"^(?:https?://|\\\\|//)", target, re.IGNORECASE):
                    findings.append(FormatFinding(
                        "ooxml", "suspicious", 0.78,
                        [f"OOXML 主动关系 {tail} 指向远程地址：{target[:180]}"],
                        [f"ooxml_external_{tail}"],
                    ))

        for name in names:
            low = name.lower()
            if "/embeddings/" not in "/" + low or low.endswith("/"):
                continue
            raw_embed = read_member(name)
            if not raw_embed or not raw_embed.startswith(_OLE_MAGIC):
                continue
            try:
                embedded = analyze(raw_embed, posixpath.basename(name))
            except Exception:
                embedded = None
            if embedded is None or embedded.verdict not in ("suspicious", "malicious"):
                continue
            base_reason = embedded.reasons[0] if embedded.reasons else "嵌入 OLE 结构异常"
            if embedded.verdict == "malicious":
                findings.append(FormatFinding(
                    "ooxml", "malicious", 0.9,
                    [f"OOXML 嵌入 OLE 对象 {posixpath.basename(name)}：{base_reason}"],
                    ["ooxml_embedded_ole", *embedded.signals[:3]],
                ))
            else:
                findings.append(FormatFinding(
                    "ooxml", "suspicious", max(0.66, min(0.76, float(embedded.score))),
                    [f"OOXML 嵌入 OLE 对象 {posixpath.basename(name)}：{base_reason}"],
                    ["ooxml_embedded_ole", *embedded.signals[:3]],
                ))
        if not findings:
            return None
        return max(findings, key=lambda item: (item.verdict == "malicious", item.score))
    finally:
        try:
            zf.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# MSIX / PSF（Microsoft PsfRuntime 脚本宿主）包内的释放执行链
# ---------------------------------------------------------------------------


def _scan_msix_psf_structure(data: bytes, label: str = "") -> FormatFinding | None:
    """识别 MSIX/PSF 包：配置里的启动脚本把归档解压到用户可写目录再启动 exe。

    MSIX/PSF 本身是正常打包技术；只有“包内脚本 + 解包(尤其带密码) + 从
    C:\\Users\\Public/AppData/Temp 等可写位置 Start-Process”组合才告警。
    """
    if not data.startswith(b"PK\x03\x04") or len(data) > 256 * 1024 * 1024:
        return None
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError):
        return None
    try:
        names = zf.namelist()
        lower_names = {name.lower(): name for name in names if not name.endswith("/")}
        if "appxmanifest.xml" not in lower_names or "config.json" not in lower_names:
            return None

        def read_member(member: str, cap: int) -> bytes | None:
            actual = lower_names.get(member.lower())
            if actual is None:
                return None
            try:
                info = zf.getinfo(actual)
            except KeyError:
                return None
            if info.is_dir() or info.file_size <= 0 or info.file_size > cap:
                return None
            try:
                return zf.read(actual)
            except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
                return None

        raw_cfg = read_member("config.json", 2 * 1024 * 1024)
        if not raw_cfg:
            return None
        try:
            cfg = json.loads(raw_cfg.decode("utf-8-sig", "replace"))
        except (ValueError, TypeError):
            return None
        scripts: list[str] = []
        hidden = False

        def walk(node: Any) -> None:
            nonlocal hidden
            if isinstance(node, dict):
                if isinstance(node.get("scriptPath"), str) and node["scriptPath"].strip():
                    scripts.append(node["scriptPath"].strip())
                for key, value in node.items():
                    if str(key).lower() == "showwindow" and value is False:
                        hidden = True
                    walk(value)
            elif isinstance(node, list):
                for item in node:
                    walk(item)

        walk(cfg)
        if not scripts:
            return None
        try:
            from .scripts import analyze as script_analyze
        except Exception:
            script_analyze = None
        for script_path in scripts[:8]:
            member = posixpath.normpath(str(script_path).replace("\\", "/")).lstrip("/")
            if member.startswith("../") or member == "..":
                continue
            raw_script = read_member(member, 4 * 1024 * 1024)
            if not raw_script:
                continue
            text = raw_script.decode("utf-8-sig", "replace")
            low = text.lower()
            has_start = bool(re.search(
                r"\bstart-process\b|wscript\.shell|\.\s*run\s*\(|"
                r"\bcmd(?:\.exe)?\s+/c\b[^\n]*\.(?:exe|bat|cmd|ps1)\b", low))
            user_exe = bool(re.search(
                r"(?:users[\\/]+public|appdata|programdata|"
                r"\$env:(?:temp|tmp|public|appdata|programdata|localappdata)|"
                r"[\\/]temp[\\/])[^\n\"']*\.(?:exe|scr|com|dll|bat|cmd|ps1|vbs|js|hta)\b",
                low))
            archive_extract = bool(re.search(
                r"\b(?:7z(?:a(?:\.exe)?|\.exe)?|7za\.exe|unzip|winrar|expand(?:\.exe)?|tar)\b"
                r"[^\n]*(?:\s(?:e|x)\s|\bextract\b|\s-x\b)[^\n]*", low)) and bool(
                    re.search(r"\s-p\S+|users[\\/]+public|appdata|programdata|[\\/]temp[\\/]", low))
            script_score = 0.0
            if script_analyze is not None:
                try:
                    result = script_analyze(raw_script, str(script_path))
                    script_score = float(getattr(result, "score", 0.0) or 0.0)
                except Exception:
                    script_score = 0.0
            if has_start and user_exe and (archive_extract or script_score >= 0.35):
                signals = ["msix_psf_script_drop", "msix_psf_user_writable_exec"]
                if archive_extract:
                    signals.append("msix_psf_archive_extract")
                if hidden:
                    signals.append("msix_psf_hidden_script")
                return FormatFinding(
                    "msix", "suspicious", 0.82,
                    [f"MSIX/PSF 包内嵌脚本 {script_path} 在"
                     f"{'隐藏窗口' if hidden else '脚本宿主'}中解包/释放并从用户可写目录启动可执行文件"],
                    signals,
                )
        return None
    finally:
        try:
            zf.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Linux ELF（Mirai/Gafgyt 等 IoT 僵尸网络）
# ---------------------------------------------------------------------------

_ELF_MACHINES = {
    2: "SPARC", 3: "x86", 4: "m68k", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64",
    40: "ARM", 42: "SuperH", 43: "SPARCv9", 50: "IA-64", 62: "x86-64",
    93: "AArch64", 183: "AArch64", 243: "RISC-V",
}
_ELF_STRONG = (
    b"mirai", b"gafgyt", b"tsunami", b"kaiten", b"bashlite", b"qbot", b"mozi",
    b"hajime", b"echhi", b"httpflood", b"udpflood", b"tcpflood", b"stratum+tcp",
    b"xmrig", b"cryptonight",
    # Mirai/Gafgyt 家族在 x86/x64 变种里的高区分度行为字符串（不是通用网络库文本）
    b"[http flood]", b"[attack] killing all ongoing attacks",
    b"http_conn_queue_restart", b"[huawei] scanner process initiated",
    b"post /ctrlt/deviceupgrade_1", b"$(/bin/busybox wget",
    b"wanpppconnection", b"snquery: 127.0.0.1:aaaaaa:xsvr",
)
_ELF_LOADER = (b"/bin/busybox", b"busybox", b"watchdog", b"wget ", b"chmod ", b"telnet")
_ELF_MARKERS = _ELF_STRONG + _ELF_LOADER
_ELF_SAMS_CAPACITY = 512
_ELF_SAMS_RETRY_CAP = 65536


def _elf_marker_hits(low: bytes) -> tuple[list[bytes], int] | None:
    """Anvil-SAMS 一次扫完强特征与 loader 特征；返回 (strong_hits, loader_count)。

    None 表示后端不可用/被容量截断，调用方回退旧的逐条 ``in``。与旧实现相比
    只改变匹配方式，命中列表顺序仍按 ``_ELF_STRONG`` 原顺序。
    """
    try:
        from . import sams as sams_mod

        matcher = sams_mod.cached_literal_matcher(_ELF_MARKERS)
        if matcher is None:
            return None
        matches, total = matcher.search(low, capacity=_ELF_SAMS_CAPACITY)
        if total > len(matches):
            if total > _ELF_SAMS_RETRY_CAP:
                return None
            matches, total = matcher.search(low, capacity=total)
            if total > len(matches):
                return None
        hit_ids: set[int] = set()
        for pid, _pos in matches:
            if not 0 <= pid < len(_ELF_MARKERS):
                return None
            hit_ids.add(pid)
        strong = [marker for idx, marker in enumerate(_ELF_STRONG) if idx in hit_ids]
        offset = len(_ELF_STRONG)
        loader = sum(1 for idx in range(len(_ELF_LOADER)) if offset + idx in hit_ids)
        return strong, loader
    except Exception:  # noqa: BLE001 - 原生后端异常回退旧路径
        return None


def _elf_header(data: bytes) -> tuple[int, int, int, int, int] | None:
    """返回 (bits, e_type, e_machine, e_shoff, e_shnum)。"""
    if len(data) < 64 or not data.startswith(b"\x7fELF"):
        return None
    cls, endian = data[4], data[5]
    if cls not in (1, 2) or endian not in (1, 2):
        return None
    fmt = "<" if endian == 1 else ">"
    try:
        e_type, e_machine = struct.unpack_from(fmt + "HH", data, 16)
        if cls == 1:
            e_shoff = struct.unpack_from(fmt + "I", data, 0x20)[0]
            e_shnum = struct.unpack_from(fmt + "H", data, 0x30)[0]
            return 32, e_type, e_machine, e_shoff, e_shnum
        e_shoff = struct.unpack_from(fmt + "Q", data, 0x28)[0]
        e_shnum = struct.unpack_from(fmt + "H", data, 0x3C)[0]
        return 64, e_type, e_machine, e_shoff, e_shnum
    except struct.error:
        return None


def _elf_section_names(data: bytes) -> list[str]:
    """尽力读取 ELF 节名；只用于 x86 小型样本的结构判断，失败返回空。"""
    if len(data) < 64 or not data.startswith(b"\x7fELF"):
        return []
    cls, endian = data[4], data[5]
    if cls not in (1, 2) or endian not in (1, 2):
        return []
    fmt = "<" if endian == 1 else ">"
    try:
        if cls == 1:
            e_shoff = struct.unpack_from(fmt + "I", data, 0x20)[0]
            e_shentsize = struct.unpack_from(fmt + "H", data, 0x2E)[0]
            e_shnum = struct.unpack_from(fmt + "H", data, 0x30)[0]
            e_shstrndx = struct.unpack_from(fmt + "H", data, 0x32)[0]
            if not e_shoff or not e_shnum or e_shstrndx >= e_shnum:
                return []
            headers = [struct.unpack_from(fmt + "IIIIIIIIII", data, e_shoff + i * e_shentsize)
                       for i in range(e_shnum)]
            name_index, str_offset_index, str_size_index = 0, 4, 5
        else:
            e_shoff = struct.unpack_from(fmt + "Q", data, 0x28)[0]
            e_shentsize = struct.unpack_from(fmt + "H", data, 0x3A)[0]
            e_shnum = struct.unpack_from(fmt + "H", data, 0x3C)[0]
            e_shstrndx = struct.unpack_from(fmt + "H", data, 0x3E)[0]
            if not e_shoff or not e_shnum or e_shstrndx >= e_shnum:
                return []
            headers = [struct.unpack_from(fmt + "IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
                       for i in range(e_shnum)]
            name_index, str_offset_index, str_size_index = 0, 4, 5
        string_header = headers[e_shstrndx]
        str_offset = string_header[str_offset_index]
        str_size = string_header[str_size_index]
        table = data[str_offset:str_offset + str_size]
        names: list[str] = []
        for header in headers:
            name_offset = header[name_index]
            if name_offset >= len(table):
                names.append("")
                continue
            end = table.find(b"\0", name_offset)
            names.append(table[name_offset:end if end >= 0 else len(table)].decode("latin1", "ignore"))
        return names
    except (struct.error, ValueError, IndexError):
        return []


def _elf_is_pie_executable(data: bytes) -> bool:
    """ET_DYN 只有在带 PT_INTERP 时才按 PIE 可执行文件处理，不碰共享库。"""
    if len(data) < 64 or not data.startswith(b"\x7fELF"):
        return False
    cls, endian = data[4], data[5]
    if cls not in (1, 2) or endian not in (1, 2):
        return False
    fmt = "<" if endian == 1 else ">"
    try:
        if cls == 1:
            phoff = struct.unpack_from(fmt + "I", data, 0x1C)[0]
            phentsize = struct.unpack_from(fmt + "H", data, 0x2A)[0]
            phnum = struct.unpack_from(fmt + "H", data, 0x2C)[0]
            if not phoff or not phnum or phentsize < 32:
                return False
            types = [struct.unpack_from(fmt + "IIIIIIII", data, phoff + i * phentsize)[0]
                     for i in range(min(phnum, 128))]
        else:
            phoff = struct.unpack_from(fmt + "Q", data, 0x20)[0]
            phentsize = struct.unpack_from(fmt + "H", data, 0x36)[0]
            phnum = struct.unpack_from(fmt + "H", data, 0x38)[0]
            if not phoff or not phnum or phentsize < 56:
                return False
            types = [struct.unpack_from(fmt + "IIQQQQQQ", data, phoff + i * phentsize)[0]
                     for i in range(min(phnum, 128))]
        return 3 in types  # PT_INTERP
    except struct.error:
        return False


def _scan_elf(data: bytes, label: str) -> FormatFinding | None:
    header = _elf_header(data)
    if header is None:
        return None
    bits, e_type, machine, e_shoff, e_shnum = header
    # 处理 ET_EXEC 与“带 PT_INTERP 的 ET_DYN PIE 可执行文件”；共享库（ET_DYN
    # 无解释器）是正常的跨平台依赖，不能作为恶意证据。
    if e_type == 3:
        if not _elf_is_pie_executable(data):
            return None
    elif e_type != 2:
        return None
    arch = _ELF_MACHINES.get(machine, f"machine-{machine}")
    low = data[: 4 * 1024 * 1024].lower()
    marker_hits = _elf_marker_hits(low)
    if marker_hits is None:
        markers = [m.decode() for m in _ELF_STRONG if m in low]
        loader = sum(1 for m in _ELF_LOADER if m in low)
    else:
        raw_markers, loader = marker_hits
        markers = [m.decode() for m in raw_markers]
    stripped = int(e_shoff) == 0 or int(e_shnum) == 0
    combo_markers: list[str] = []
    if b"/tmp/encoder" in low and b"/proc/%d/exe" in low and b"/proc/%d/stat" in low:
        combo_markers.append("mirai_proc_encoder")
    if (b"your files are encrypted" in low and b"torproject.org" in low
            and (b"rsa_public_encrypt" in low or b"encrypting [%s]" in low)):
        combo_markers.append("ransomware_note_encryptor")
    if (b"wget http://" in low and b"chmod 777" in low
            and (b"tftp1.sh" in low or b"bins.sh" in low) and b"ftpget" in low):
        combo_markers.append("gafgyt_wget_tftp_loader")
    if b"/usr/bin/lsbexec" in low and b"/bin/lsbexec" in low:
        combo_markers.append("linux_agent_lsbexec")

    if machine not in (3, 62):
        # 非 x86 ELF（ARM/MIPS/SPARC/machine-190 等）：Windows 主机没有对应模型，
        # 但跨平台组件/工具链产物（实测 NVIDIA cuDNN 内层 fatbin 的 ARM64 ELF）也会
        # 出现在 Windows 软件的容器载荷里 ——「无可用引擎/无模型」不是恶意证据。
        # 只有命中僵尸网络/勒索等高置信行为特征串才判恶意；否则只给低置信可疑提示。
        if markers or combo_markers:
            kinds = ([f"字符串: {', '.join(markers[:4])}"] if markers else []) + list(combo_markers[:3])
            return FormatFinding(
                "elf", "malicious", 0.88,
                [f"非 x86 Linux/IoT ELF 可执行文件（{bits} 位 {arch}）命中高置信行为特征："
                 + "；".join(kinds)],
                ["elf_iot_exec", f"elf_{arch.lower()}"],
            )
        return FormatFinding(
            "elf", "suspicious", 0.5,
            [f"非 x86 Linux/IoT ELF 可执行文件（{bits} 位 {arch}）：Windows 主机无可用引擎/模型，"
             "无法用 Windows 模型判定；去壳产物或跨平台组件（如 cuDNN/工具链）都可能包含，"
             "仅低置信提示，不判恶意"],
            ["elf_non_x86_low_confidence"],
        )
    if markers:
        return FormatFinding(
            "elf", "malicious", 0.88,
            [f"Linux ELF 可执行文件含僵尸网络/挖矿特征字符串：{', '.join(markers[:4])}"],
            ["elf_botnet_strings"],
        )
    if combo_markers:
        descriptions = {
            "mirai_proc_encoder": "Mirai 进程保护/编码器路径组合",
            "ransomware_note_encryptor": "勒索信文案 + TOR 恢复指引 + 加密 API",
            "gafgyt_wget_tftp_loader": "Gafgyt 常见 wget/tftp/chmod 下载器脚本组合",
            "linux_agent_lsbexec": "Linux Agent 的 /usr/bin/lsbexec 与 /bin/lsbexec 持久化路径组合",
        }
        return FormatFinding(
            "elf", "malicious", 0.88,
            ["Linux ELF 可执行文件含高置信恶意家族行为组合："
             + "；".join(descriptions[item] for item in combo_markers[:3])],
            [f"elf_{item}" for item in combo_markers[:4]],
        )
    # 小型 x86/x64 ET_EXEC 只有极小节表（无 .dynamic/.interp/.symtab），却内嵌
    # HTTP 攻击/回连模板：典型的手工链接 Mirai 变种。普通静态/动态链接程序的
    # 节表远多于此，或至少包含 .interp/.dynamic/.symtab 之一。
    section_names = {name.lower() for name in _elf_section_names(data) if name}
    minimal_sections = (
        int(e_shnum) <= 10 and len(data) < 128 * 1024
        and ".text" in section_names and ".rodata" in section_names
        and not any(name in section_names for name in (
            ".dynamic", ".interp", ".symtab", ".note", ".plt", ".got", ".note.gnu.build-id",
        ))
    )
    http_templates = (
        b"http/1.1" in low and sum(1 for item in (
            b"user-agent:", b"cookie:", b"post /", b"m-search * http/1.1")
            if item in low) >= 2
    )
    if minimal_sections and http_templates and (
            b"/dev/null" in low or b"user-agent:" in low):
        return FormatFinding(
            "elf", "suspicious", 0.7,
            [f"小型 {arch} ELF 只有极简节表（无动态链接/符号表），却内嵌 HTTP 请求模板"
             "（疑似 Mirai 类僵尸网络变种，需复核）"],
            ["elf_minimal_http_templates"],
        )
    if stripped and loader >= 2:
        return FormatFinding(
            "elf", "suspicious", 0.72,
            ["Linux ELF 可执行文件已被剥离节表，且含 busybox/watchdog/wget 等载荷下载特征"],
            ["elf_stripped_loader"],
        )
    if stripped and len(data) < 512 * 1024:
        return FormatFinding(
            "elf", "suspicious", 0.55,
            [f"剥离节表的 Linux ELF 可执行文件（{arch}，{len(data)} 字节），需确认来源"],
            ["elf_stripped_exec"],
        )
    return None


# ---------------------------------------------------------------------------
# Base64 编码的 PE
# ---------------------------------------------------------------------------

_B64_BLOB_RE = re.compile(rb"(?:[A-Za-z0-9+/]{160,}={0,2})")


def _scan_base64_pe(data: bytes, label: str) -> FormatFinding | None:
    """文本里出现超长 Base64，且解出 PE 头：判恶意。"""
    if len(data) < 256 or len(data) > 16 * 1024 * 1024:
        return None
    # 只对“看起来像文本”的内容做，避免二进制里随机 Base64 片段。
    probe = data[:4096]
    printable = sum(1 for b in probe if 9 <= b <= 13 or 32 <= b <= 126)
    if printable / len(probe) < 0.85:
        return None
    for match in _B64_BLOB_RE.finditer(data):
        blob = match.group(0)
        if len(blob) > 12 * 1024 * 1024:
            blob = blob[: 12 * 1024 * 1024]
        try:
            raw = base64.b64decode(blob, validate=False)
        except (binascii.Error, ValueError):
            continue
        if raw.startswith(b"MZ") and _valid_pe_at(raw, 0):
            return FormatFinding(
                "base64", "malicious", 0.9,
                ["文本中的超长 Base64 解码后是完整 PE（编码载荷落地）"],
                ["base64_pe"],
            )
        off = find_embedded_pe(raw, limit=2 * 1024 * 1024)
        if off is not None:
            return FormatFinding(
                "base64", "malicious", 0.9,
                [f"文本中的超长 Base64 解码后含偏移 PE（0x{off:x}）"],
                ["base64_embedded_pe"],
            )
    return None


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------

def analyze(data: bytes, label: str = "", *, allow_elf: bool = True) -> FormatFinding | None:
    """按内容识别 LNK/RTF/HTML/OLE/ELF/Base64-PE，返回最强的一条证据。"""
    if not data:
        return None
    suffix = Path(str(label)).suffix.lower() if label else ""
    findings: list[FormatFinding] = []
    try:
        if allow_elf and data.startswith(b"\x7fELF"):
            finding = _scan_elf(data, label)
            if finding:
                findings.append(finding)
        if looks_like_lnk(data) and (
            suffix in ("", ".lnk") or suffix not in _KNOWN_NON_SCRIPT_SUFFIXES
        ):
            finding = _scan_lnk(data, label)
            if finding:
                findings.append(finding)
        if looks_like_rtf(data):
            finding = _scan_rtf(data, label)
            if finding:
                findings.append(finding)
        if looks_like_html(data) and suffix not in (".txt", ".md", ".xml", ".json", ".py", ".js", ".css"):
            finding = _scan_html(data, label)
            if finding:
                findings.append(finding)
        if data.startswith(_OLE_MAGIC):
            finding = _scan_ole_structure(data, label)
            if finding:
                findings.append(finding)
        if data.startswith(b"PK\x03\x04"):
            finding = _scan_ooxml_structure(data, label)
            if finding:
                findings.append(finding)
            finding = _scan_msix_psf_structure(data, label)
            if finding:
                findings.append(finding)
        # 编码载荷与后缀无关，但只对文本做
        if suffix not in (".jar", ".zip", ".7z", ".rar", ".cab", ".docx", ".xlsx", ".pptx"):
            finding = _scan_base64_pe(data, label)
            if finding:
                findings.append(finding)
    except Exception:
        return None
    if not findings:
        return None
    findings.sort(key=lambda f: (f.verdict == "malicious", f.score), reverse=True)
    return findings[0]
