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
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "FormatFinding",
    "analyze",
    "find_embedded_pe",
    "looks_like_lnk",
    "looks_like_rtf",
    "looks_like_html",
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
    r"\\(?:objdata|objupdate|objautolink|objclass|objemb|objlink|object)\b", re.I
)
_RTF_EQ_RE = re.compile(r"(?:equation\.3|equation\s+native|mathtype|word\.document|"
                        r"package|ole\s+object)", re.I)
_HEX_BLOB_RE = re.compile(rb"\\'?([0-9a-fA-F]{40,})")


def looks_like_rtf(data: bytes) -> bool:
    return data[:5].lower() == b"{\\rtf"


def _rtf_embedded_pe(data: bytes) -> bool:
    """检查 RTF 的 \\objdata 十六进制块里是否藏着 PE。"""
    low = data.lower()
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

_HTML_MAGIC_RE = re.compile(rb"^\s*(?:<!doctype\s+html|<html|<head|<body|<script|<meta|<iframe)", re.I)
_HTML_SCRIPT_RE = re.compile(rb"<script[^>]*>(.*?)</script>", re.I | re.S)
_HTML_UNESCAPE_RE = re.compile(
    rb"(?:document\.write\s*\(\s*unescape|unescape\s*\(\s*%3[cC]|<script[^>]*>[^<]{0,200}unescape)",
    re.I,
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
        re.I,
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
)
_ELF_LOADER = (b"/bin/busybox", b"busybox", b"watchdog", b"wget ", b"chmod ", b"telnet")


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


def _scan_elf(data: bytes, label: str) -> FormatFinding | None:
    header = _elf_header(data)
    if header is None:
        return None
    bits, e_type, machine, e_shoff, e_shnum = header
    # 只处理 ET_EXEC；共享库（ET_DYN）是正常的跨平台依赖，不能作为恶意证据。
    if e_type != 2:
        return None
    arch = _ELF_MACHINES.get(machine, f"machine-{machine}")
    low = data[: 4 * 1024 * 1024].lower()
    markers = [m.decode() for m in _ELF_STRONG if m in low]
    stripped = int(e_shoff) == 0 or int(e_shnum) == 0
    loader = sum(1 for m in _ELF_LOADER if m in low)

    if machine not in (3, 62):
        # Windows 主机上出现 ARM/MIPS/SPARC/SuperH/PowerPC 的 Linux 可执行文件，
        # 这是 Mirai/Gafgyt 样本的典型形态（正常应用几乎不会带这些架构的 ET_EXEC）。
        return FormatFinding(
            "elf", "malicious", 0.9,
            [f"非 x86 Linux/IoT ELF 可执行文件（{bits} 位 {arch}）："
             "Windows 主机通常不会运行，符合 Mirai/Gafgyt 类僵尸网络样本特征"],
            ["elf_iot_exec", f"elf_{arch.lower()}"],
        )
    if markers:
        return FormatFinding(
            "elf", "malicious", 0.88,
            [f"Linux ELF 可执行文件含僵尸网络/挖矿特征字符串：{', '.join(markers[:4])}"],
            ["elf_botnet_strings"],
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
