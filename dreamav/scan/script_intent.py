"""脚本破坏行为分析引擎（DreamAV 自研，意图图谱 / Script Intent Graph）。

设计目标
--------
专注识别恶意脚本中的**破坏性意图**：引导破坏、卷影/备份删除、注册表蜂群删除、
系统目录清空、磁盘格式化、安全软件解除、账户后门与下载执行链。与平面正则特征表
不同，本引擎采用「解析 → 归一化/去混淆 → 行为原语 → 风险组合」四段式流程：

1. **内容优先识别**：按内容解码（UTF-8/UTF-16/GBK）并解析命令语法，不依赖扩展名；
   改名成 ``.infected``、``.tmp`` 或没有扩展名的批处理仍会被识别。
2. **执行语义过滤**：区分「真正执行的命令」与 ``echo``/``rem``/``::``/注释/帮助/查询
   输出，避免把文档、示例、备份脚本中的命令文本当成恶意行为。
3. **轻量去混淆**：批处理 ``^`` 转义、``set`` 静态变量、``%v:~a,b%`` 子串、
   顺序 ``&`` 拼接、PowerShell ``-EncodedCommand`` / ``FromBase64String`` 解码后
   再进入同一套行为分析；只有还原出真实危险行为时才加分。
4. **行为组合判定**：单个不可逆破坏原语只判「可疑」；三类及以上相互独立的严重
   破坏原语（或两类严重破坏 + 后门/下载执行等独立主证据）才判「恶意」，显著压低
   单条管理命令的误报。

本模块不执行脚本、不联网、不依赖模型。对外提供 ``ScriptIntentScanner`` /
``analyze_bytes`` / ``analyze_text`` / ``analyze_file`` 与命令行入口::

    python -m dreamav.scan.script_intent C:\\path\\to\\file.bat -v
    python -m dreamav.scan.script_intent D:\\Downloads --json

已接入主扫描链路（``dreamav/scan/engine.py`` 脚本检测链）：意图链判 malicious 时
直接接管最终判定，检测名用品牌 token ``Intent@muyuer:Trojan.<家族>``；
suspicious 时按脚本链策略抬到可疑。
"""

from __future__ import annotations

import argparse
import base64
import binascii
import html
import json
import os
import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

if __package__:
    from ..command_context import ps_display_or_preview
else:
    from dreamav.command_context import ps_display_or_preview

MAX_SCRIPT_BYTES = 4 * 1024 * 1024
MAX_TEXT_CHARS = 512 * 1024
_MAX_PS_VAR_CHARS = 16 * 1024

_SCRIPT_SUFFIX_KIND = {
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

_FAMILY_BY_CATEGORY = {
    "boot_sabotage": "KillWin",
    "shadow_wipe": "Ransom",
    "backup_wipe": "Ransom",
    "registry_wipe": "KillWin",
    "system_wipe": "KillWin",
    "disk_wipe": "KillWin",
    "policy_sabotage": "KillWin",
    "av_disarm": "AVKiller",
    "critical_process_kill": "KillWin",
    "defense_disrupt": "AVKiller",
    "association_hijack": "KillWin",
    "ifeo_hijack": "KillWin",
    "volume_unmount": "KillWin",
    "ransom_behavior": "Ransom",
    "account_add": "UserManag",
    "account_elevate": "UserManag",
    "account_tamper": "UserManag",
    "account_bruteforce": "UserManag",
    "credential_access": "Stealer",
    "credential_dump": "Stealer",
    "persistence": "Backdoor",
    "download": "Downloader",
    "download_exec": "Downloader",
    "exec_user_path": "Downloader",
    "obfuscated": "Obfuscated",
    "generated_payload": "Dropper",
    "wrapper_exec": "Dropper",
    "disruptive": "Trojan",
}

_CRITICAL_CATEGORIES = frozenset({
    "boot_sabotage",
    "shadow_wipe",
    "backup_wipe",
    "registry_wipe",
    "system_wipe",
    "disk_wipe",
    "av_disarm",
    "critical_process_kill",
    "association_hijack",
    "ifeo_hijack",
    "volume_unmount",
    "credential_access",
    "credential_dump",
})

# 快速预筛：没有任何相关词时直接返回 clean，避免在正常脚本/大 JS 上做完整解析。
_PREFILTER_TOKENS = (
    "bcdedit", "vssadmin", "wbadmin", "shadowcopy", "win32_shadowcopy",
    "diskpart", "format ", "format.com", "format-volume", "clear-disk",
    "remove-partition", "cipher ", "reg delete", "regdelete", "reg add",
    "remove-item", "rmdir", "del /", "erase ", "rd /", "rd/", "sc config",
    "sc stop", "sc delete", "net stop", "taskkill", "tskill", "stop-process",
    "net user", "net1 user", "net localgroup", "new-localuser",
    "add-localgroupmember", "disable-localuser", "enable-localuser",
    "certutil", "bitsadmin", "downloadstring", "downloadfile", "webclient",
    "invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "iwr ",
    "mshta", "regsvr32", "rundll32", "msiexec", "wscript.shell",
    "shell.application", "createobject", "encodedcommand", "frombase64string",
    "remove-ciminstance", "remove-wmiobject", "clear-eventlog", "reagentc",
    "powercfg", "schtasks", "sc create", "icacls", "attrib ", "takeown",
    "deletefolder", "deletefile", ".run", ".exec", "stop-service",
    "set-service", "set-mppreference", "clear-disk", "format-volume",
    "netsh", "wevtutil", "manage-bde", "fsutil", "esentutl", "procdump",
    "comsvcs", "minidump", "reg save", "reg export", "firewall",
    "disable-bitlocker", "suspend-bitlocker", "fromcharcode", "chrw(",
    "iwr ", "irm ", "curl ", "wget ", "for /f", "debugger", "winlogon",
    "appinit_dlls", "userinit", "exclusions", "disableantispyware",
    "recoveryenabled", "ignoreallfailures", "remove-partition",
    "io.directory", "io.file", "directoryinfo", "fileinfo", "set-itemproperty",
    "new-itemproperty", "shellexecute", "win32_process", "getfolder(",
    "diskshadow", "delete shadows", "start-transcript", "forfiles",
    "amsiinitfailed", "amsiutils", "amsiscanbuffer", "etweventwrite",
    "register-scheduledtask", "new-scheduledtaskaction", "new-service",
    "assembly]::load", "reflection.assembly", "wscript ", "cscript ",
    "ntdsutil", "procdump64", "fromcharcode.apply", "atob(",
    "unescape(", "decodeuricomponent", "strreverse(", "-join",
    "scriptblock", "invoke-command", "-split", "-bxor",
    # 关联劫持 / 卷卸载 / 删杀软定义 / IFEO / 隐藏属性
    "assoc ", "mountvol", "mpcmdrun", "image file execution",
    "/deny everyone", "+h +s", "removedefinitions",
)

_SECURITY_PROCESS_MARKERS = (
    "msmpeng", "mpdefendercoreservice", "mssense", "senseir",
    "sensecncproxy", "senseservice", "sensesampleuploader", "securityhealth",
    "windefend", "avpui", "kavfs", "avguard", "avgnt", "avcenter", "bdagent",
    "vsserv", "mbam", "mcshield", "mcafee", "norton", "nortonsecurity",
    "360tray", "360safe", "360sd", "360rp", "zhudongfangyu", "qihoo",
    "qqpctray", "qqpcmgr", "qqpcrtp", "qqpcthelper", "huorong", "hipsmain",
    "hipstray", "sysdiag", "hrsword", "rsmgr", "ravmon", "ravtask", "kavmain",
    "kavtray", "kvmon", "kvsrvxp", "lbclient", "lbservice", "hwsecagent",
    "hwsecservice", "sentinelagent", "csfalconservice", "csagent", "cylancesvc",
    "eset", "ekrn", "egui", "sophos", "savservice", "bitdefender",
    "secompservice", "drweb", "tmbmsrv", "pccntmon", "nod32", "xagt", "mfemms",
    "avant", "gdata", "f-secure", "fsdev", "trendmicro", "tmccsf",
    "ntrtscan", "hwsensor", "hwwatchdog", "defender",
    "antimalware", "windowssecurity", "securityhealthagent",
    "microsoftsecurity", "sgrmbroker",
)

# 很短的厂商缩写只做精确名称匹配，避免把 avplayer.exe、sensor.exe 等普通进程当杀软。
_SECURITY_PROCESS_EXACT = frozenset({
    "avp", "k7", "sense", "senseir", "sensecncproxy", "senseservice",
})

_SECURITY_SERVICE_MARKERS = (
    "windefend", "securityhealthservice", "wdnissvc", "wscsvc",
    "mpssvc", "securityhealth", "sysdiag", "huorong", "qqpc",
    "avguard", "avgnt", "bdagent", "vsserv", "mbam",
    "mcshield", "mcafee", "norton", "sentinel", "csfalcon", "cylance",
    "ekrn", "savservice", "tmbmsrv", "tmccsf", "ntrtscan", "kavfs",
    "rising", "rsmgr", "kingsoft", "avast", "drweb",
    "defender", "antimalware", "windowssecurity", "microsoftsecurity",
    "sgrmbroker", "360rp", "360sd", "360safe", "360tray", "360service",
)

_SECURITY_SERVICE_EXACT = frozenset({
    "sense", "avp", "avg", "kav", "hips", "360",
})

_CRITICAL_PROCESS_MARKERS = (
    "lsass", "csrss", "winlogon", "wininit", "smss", "services",
)

_DISRUPTIVE_PROCESS_MARKERS = ("explorer",)

_WINDOWS_SCRIPT_TARGETS = (
    r"c:\windows",
    r"c:\windows\system32",
    r"c:\windows\syswow64",
    r"c:\windows\system32\drivers",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
    r"c:\users",
)

# 这些子目录一旦被递归清空，系统/安全能力会直接失效；只做精确目录/父目录匹配，
# 不扩大到 System32 下普通软件目录，避免卸载脚本清理自身目录时误报。
_CRITICAL_SYSTEM_SUBDIRS = (
    r"c:\boot", r"c:\efi", r"c:\windows\boot",
    r"c:\windows\system32\config", r"c:\windows\system32\winevt",
    r"c:\windows\system32\wbem", r"c:\windows\system32\boot",
    r"c:\windows\system32\drivers", r"c:\windows\syswow64\config",
    r"c:\windows\winsxs", r"c:\programdata\microsoft\windows defender",
    r"c:\programdata\microsoft\windows\systemdata",
)

_SECURITY_DIRECTORY_TOKENS = (
    "\\windows defender", "\\microsoft\\security", "\\microsoft\\windows defender",
    "\\360", "\\huorong", "\\kingsoft", "\\avast", "\\avg", "\\kaspersky",
    "\\mcafee", "\\norton", "\\bitdefender", "\\drweb", "\\eset", "\\sophos",
)

_SECURITY_VENDOR_NAMES = (
    "360", "huorong", "kingsoft", "avast", "avg", "kaspersky", "mcafee",
    "norton", "bitdefender", "drweb", "eset", "sophos",
)

# 单个关键文件被删除也足以破坏系统/凭据存储；普通 System32 文件不在列。
_CRITICAL_SYSTEM_FILES = frozenset({
    r"c:\windows\system32\config\sam",
    r"c:\windows\system32\config\system",
    r"c:\windows\system32\config\security",
    r"c:\windows\system32\config\default",
    r"c:\windows\system32\config\bcd",
    r"c:\windows\system32\ntoskrnl.exe",
    r"c:\windows\system32\hal.dll",
    r"c:\windows\system32\ci.dll",
    r"c:\windows\system32\bootvid.dll",
    r"c:\windows\system32\lsass.exe",
    r"c:\windows\system32\csrss.exe",
    r"c:\windows\system32\winlogon.exe",
    r"c:\windows\system32\wininit.exe",
    r"c:\windows\system32\smss.exe",
    r"c:\windows\system32\services.exe",
})

_BOOT_TARGET_FRAGMENTS = (
    "\\boot\\bcd", "\\boot\\bootsect", "bootmgr", "bootnxt", "\\efi\\",
    "\\recovery\\windowsre", "\\windows\\system32\\winload",
)

_PATH_TOKEN_RE = re.compile(r"""(?:"([^"]+)"|'([^']+)'|([^\s"']+))""")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_ENCODED_PS_RE = re.compile(
    r"(?i)(?:-\s*(?:e|ec|enc|encodedcommand|encoded|en)\b)\s*[:\s]\s*[\"']?([A-Za-z0-9+/=\s]{16,})"
)
_FROMB64_RE = re.compile(
    r"(?i)frombase64string\s*\(\s*[\"']([A-Za-z0-9+/=]{16,})[\"']"
)
_URL_RE = re.compile(
    r"""(?i)(?:https?|ftp|hxxps?)://|hxxps?\[:\]//|https?\[:\]//""",
)
_DOWNLOAD_PATTERNS = (
    "downloadstring", "downloadfile", "downloaddata", "invoke-webrequest",
    "invoke-restmethod", "start-bitstransfer", "webclient", "xmlhttp",
    "winhttp", "msxml2.serverxmlhttp",
)
_INLINE_EXEC_MARKERS = ("invoke-expression", "iex ", "iex(", "iex (", "| iex", "|iex")
_DOWNLOAD_ALIAS_RE = re.compile(
    r"(?i)(?:^|[\s(;'\"|&])(?:iwr|irm|curl|wget|start-bitstransfer|bitsadmin|certutil)\b"
)
_PS_VAR_ASSIGN_RE = re.compile(
    r"^\s*(?:\[[A-Za-z0-9_.\[\],\s]+\]\s*)?"
    r"\$(?:\{([A-Za-z_][\w:]*)\}|([A-Za-z_][\w:]*))\s*(\+=|=)\s*(.+)$",
    re.S,
)
_PS_HEREDOC_RE = re.compile(r"@(['\"])\s*$")

_MAX_DEPTH = 5
_MAX_DECODE_PAYLOADS = 6

# 静态去混淆序列化标记：数组/脚本块/字节数组/Base64 文本在求值时用控制字符前缀
# 区分类型，不执行任何被分析脚本；分发前统一剥离标记。
_PS_ARRAY_MARK = "\ue000PSARRAY\ue001"
_PS_SCRIPTBLOCK_MARK = "\ue000PSBLOCK\ue001"
_PS_BYTES_MARK = "\ue000PSBYTES\ue001"
_B64_DECODED_MARK = "\ue000PSB64TEXT\ue001"
_HOST_ARRAY_MARK = "\ue000HOSTARRAY\ue001"
_PS_ARRAY_SEP = "\ue002"


@dataclass
class IntentFinding:
    id: str
    category: str
    family: str
    role: str  # primary | support
    weight: float
    reason: str
    command: str = ""
    line: int = 0
    decoded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "family": self.family,
            "role": self.role,
            "weight": self.weight,
            "reason": self.reason,
            "command": self.command,
            "line": self.line,
            "decoded": self.decoded,
        }


@dataclass
class IntentResult:
    verdict: str = "clean"  # clean | suspicious | malicious
    score: float = 0.0
    kind: str = "other"
    families: list[str] = field(default_factory=list)
    findings: list[IntentFinding] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    commands_analyzed: int = 0
    benign_bootstrap: bool = False

    @property
    def signals(self) -> list[str]:
        return [f.id for f in self.findings]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "score": self.score,
            "kind": self.kind,
            "families": list(self.families),
            "signals": self.signals,
            "reasons": list(self.reasons),
            "findings": [f.to_dict() for f in self.findings],
            "commands_analyzed": self.commands_analyzed,
            "benign_bootstrap": self.benign_bootstrap,
        }


def _sanitize_excerpt(text: str, limit: int = 110) -> str:
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


def _combine_findings(findings: Iterable[IntentFinding]) -> float:
    findings = tuple(findings)
    primary = [f for f in findings if f.role == "primary"]
    support = [f for f in findings if f.role == "support"]
    if not primary:
        return 0.0
    rest = 1.0
    for f in primary:
        rest *= 1.0 - max(0.0, min(1.0, float(f.weight)))
    score = 1.0 - rest
    if score >= 0.15:
        for f in support:
            rest *= 1.0 - max(0.0, min(1.0, float(f.weight)))
        score = 1.0 - rest
    return round(max(0.0, min(0.95, score)), 4)


class _State:
    def __init__(self) -> None:
        self.findings: dict[str, IntentFinding] = {}
        self.vars: dict[str, str] = {}
        self.delayed = False
        self.disk_selected = False
        self.disk_selected_number: int | None = None
        self.disk_selected_kind = "disk"
        self.expansion_left = MAX_TEXT_CHARS
        self.policy_values: set[str] = set()
        self.commands = 0
        self.depth = 0
        self.decode_count = 0
        self.obfuscated = False
        self.deobfuscated = False
        self.obfuscation_tactics: set[str] = set()
        self.has_download = False
        self.has_inline_exec = False
        self.has_exec_user_path = False
        self.hidden_invocation = False
        self.ps_vars: dict[str, str] = {}
        self.ps_com_shell: set[str] = set()
        self.ps_com_shellapp: set[str] = set()
        self.eventlog_clears = 0
        # 由脚本自身 echo 生成到本地的辅助脚本（目标归一化路径 -> 原始行）；
        # 只有内容本身无高风险证据时才不按“执行用户目录脚本”计分。
        self.generated_scripts: dict[str, list[str]] = {}

    def add(
        self,
        fid: str,
        category: str,
        weight: float,
        reason: str,
        *,
        role: str = "primary",
        command: str = "",
        line: int = 0,
        decoded: bool = False,
    ) -> None:
        existing = self.findings.get(fid)
        if existing is not None and existing.weight >= weight:
            return
        self.findings[fid] = IntentFinding(
            id=fid,
            category=category,
            family=_FAMILY_BY_CATEGORY.get(category, "Trojan"),
            role=role,
            weight=round(float(weight), 4),
            reason=reason,
            command=_sanitize_excerpt(command),
            line=int(line or 0),
            decoded=bool(decoded),
        )


# ---------------------------------------------------------------------------
# 解码与类型识别
# ---------------------------------------------------------------------------

def _binary_magic(data: bytes) -> str:
    if len(data) >= 2 and data[:2] == b"MZ":
        return "PE"
    if data.startswith(b"\x7fELF"):
        return "ELF"
    if data.startswith((b"PK\x03\x04", b"\x1f\x8b", b"Rar!", b"7z\xbc\xaf\x27\x1c")):
        return "archive"
    if data.startswith(b"\xd0\xcf\x11\xe0"):
        return "OLE"
    if data.startswith(b"%PDF-"):
        return "PDF"
    return ""


def decode_script_bytes(data: bytes) -> tuple[str | None, str]:
    """把脚本字节解码成文本；二进制或不可读内容返回 (None, "binary")。"""
    if not data:
        return None, "empty"
    if len(data) > MAX_SCRIPT_BYTES:
        data = data[:MAX_SCRIPT_BYTES]
    magic = _binary_magic(data)
    if magic:
        return None, "binary"
    sample = data[:8192]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        enc = "utf-16" if sample.startswith(b"\xff\xfe") else "utf-16"
        try:
            return data.decode(enc, errors="replace"), "utf-16"
        except Exception:
            pass
    # 无 BOM 的 UTF-16 脚本（恶意脚本常见）
    if len(sample) >= 8:
        even_nul = sample[0::2].count(0)
        odd_nul = sample[1::2].count(0)
        pair = max(1, len(sample) // 2)
        if odd_nul / pair >= 0.20 and odd_nul >= even_nul * 3:
            return data.decode("utf-16-le", errors="replace"), "utf-16-le"
        if even_nul / pair >= 0.20 and even_nul >= odd_nul * 3:
            return data.decode("utf-16-be", errors="replace"), "utf-16-be"
    for enc in ("utf-8-sig", "utf-8", "gb18030", "cp936"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = data.decode("latin-1", errors="replace")
    sample_text = text[:65536]
    if not sample_text.strip():
        return None, "binary"
    control = sum(1 for ch in sample_text if (ord(ch) < 32 and ch not in "\r\n\t\f"))
    if control / max(1, len(sample_text)) > 0.02:
        return None, "binary"
    return text, "text"


def _command_tokens_in_line(line: str) -> list[str]:
    s = line.strip().lstrip("@").strip()
    if not s or s.startswith("::") or s.startswith(":"):
        return []
    low = s.lower()
    if re.match(r"rem(?:\s|$|\.)", low):
        return []
    # 去掉常见的 if/for/start/call 前缀后取第一个词
    for _ in range(3):
        m = re.match(r"(?is)^(?:@)?(?:if\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+\S+|defined\s+\S+|errorlevel\s+\d+|\S+\s*==\s*\S+)\s+|for\b.*?\bdo\s+|call\s+|start\s+(?:(?:\"[^\"]*\"\s+)?(?:/[a-z]+\s+)*))(?P<rest>.+)$", s)
        if not m:
            break
        s = m.group("rest").strip()
    if not s:
        return []
    first = s.split(None, 1)[0].strip("\"'")
    first = re.sub(r"(?i)\.(?:exe|com|bat|cmd)$", "", first)
    first = first.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
    return [first] if first else []


def _looks_like_batch_commands(text: str) -> bool:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    known = 0
    for ln in lines[:80]:
        toks = _command_tokens_in_line(ln)
        if toks and toks[0] in {
            "bcdedit", "vssadmin", "wbadmin", "wmic", "diskpart", "format",
            "reg", "sc", "net", "net1", "taskkill", "tskill", "del", "erase",
            "rd", "rmdir", "cipher", "reagentc", "powercfg", "certutil",
            "bitsadmin", "mshta", "regsvr32", "rundll32", "msiexec", "schtasks",
            "icacls", "attrib", "takeown", "cmd", "powershell", "pwsh",
        }:
            known += 1
            if known >= 2 or len(lines) <= 2:
                return True
    return known >= 1 and len(lines) <= 4


def _guess_kind(text: str, filename: str = "") -> str:
    suffix = Path(filename).suffix.lower() if filename else ""
    if suffix in _SCRIPT_SUFFIX_KIND:
        return _SCRIPT_SUFFIX_KIND[suffix]
    head = text.lstrip("\ufeff \t\r\n")[:4096].lower()
    if "<html" in head or "<script" in head or "<hta" in head:
        return "hta"
    if re.search(r"(?m)^[ \t]*(?:clear|remove|format|stop|set|disable|enable|start|write|add|new)-[a-z][\w-]*(?=\s|$)", head):
        return "ps1"
    if "$env:" in head or "param(" in head or "get-" in head or "invoke-" in head or "powershell" in head:
        return "ps1"
    if "createobject(" in head or "wscript." in head or "on error resume next" in head or "dim " in head:
        return "vbs"
    if "@echo" in head or "setlocal" in head or "goto " in head or "::" in head or _looks_like_batch_commands(text):
        return "bat"
    if head.startswith("#!"):
        return "script"
    return "script"


# ---------------------------------------------------------------------------
# 通用解析工具
# ---------------------------------------------------------------------------

def _split_args(text: str) -> list[str]:
    """按 Windows 风格拆参数（保留反斜杠，去外层引号，不把引号内空格拆开）。"""
    args: list[str] = []
    cur: list[str] = []
    quote = ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == quote:
                quote = ""
            else:
                cur.append(ch)
        elif ch in "\"'":
            quote = ch
        elif ch.isspace():
            if cur:
                args.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
        i += 1
    if cur:
        args.append("".join(cur))
    return args


def _split_outside_quotes(text: str, separators: str) -> list[tuple[str, str]]:
    """按 separators 里的单字符分隔（支持双字符 && ||），引号内不拆。

    返回 [(片段, 片段前分隔符)]，首片段分隔符为空字符串。
    """
    out: list[tuple[str, str]] = []
    buf: list[str] = []
    quote = ""
    sep = ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in separators:
            if buf:
                out.append(("".join(buf).strip(), sep))
                buf = []
            if ch in "&|" and i + 1 < len(text) and text[i + 1] == ch:
                sep = ch * 2
                i += 2
            else:
                sep = ch
                i += 1
            continue
        buf.append(ch)
        i += 1
    if buf or not out:
        out.append(("".join(buf).strip(), sep))
    return out


def _basename_command(token: str) -> str:
    t = token.strip().strip("\"'").lower()
    t = t.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    t = re.sub(r"\.(?:exe|com|bat|cmd)$", "", t)
    if t == "net1":
        t = "net"
    return t


_ENV_PATH_MAP = {
    "systemroot": r"c:\windows",
    "windir": r"c:\windows",
    "systemdrive": "c:",
    "userprofile": r"c:\users",
    "homepath": r"c:\users",
    "homedrive": "c:",
    "allusersprofile": r"c:\programdata",
    "programdata": r"c:\programdata",
    "public": r"c:\users\public",
    "programfiles": r"c:\program files",
    "programfiles(x86)": r"c:\program files (x86)",
    "appdata": r"c:\users\appdata\roaming",
    "localappdata": r"c:\users\appdata\local",
    "temp": r"c:\users\temp",
    "tmp": r"c:\users\temp",
}

_ENV_PATH_RE = re.compile(
    r"\$\{env:([a-z0-9_()]+)\}|\$env:([a-z0-9_()]+)|%([a-z0-9_()]+)%",
    re.I,
)


def _normalize_target(path: str) -> str:
    raw = path.strip().strip("\"'").strip().lower().replace("/", "\\")
    if not raw:
        return ""
    # \\?\C:\Windows、\\.\C:\Windows、\??\C:\Windows 这类设备/长路径前缀
    for prefix in ("\\\\?\\", "\\\\.\\", "\\??\\"):
        if raw.startswith(prefix):
            raw = raw[4:]
            break
    p = _ENV_PATH_RE.sub(
        lambda m: _ENV_PATH_MAP.get(
            (m.group(1) or m.group(2) or m.group(3) or "").lower(),
            m.group(0),
        ),
        raw,
    )
    # 合并重复分隔符，保留 UNC 前缀；再折叠 . / .. 路径段，避免绕过关键目录判断
    unc = p.startswith("\\\\")
    body = p[2:] if unc else p
    body = re.sub(r"\\+", r"\\", body)
    drive = ""
    m_drive = re.match(r"^([a-z]:)(?:\\|$)(.*)$", body)
    if m_drive and not unc:
        drive = m_drive.group(1)
        body = m_drive.group(2)
    segments: list[str] = []
    for part in body.split("\\"):
        if part in ("", "."):
            continue
        if part == "..":
            if segments:
                segments.pop()
            continue
        segments.append(part)
    # 末尾通配符组件（\*、\*.*、\*.dll）不改变父目录的危险级别
    while segments and any(ch in segments[-1] for ch in "*?"):
        segments.pop()
    if unc:
        p = "\\\\" + "\\".join(segments)
    elif drive:
        p = drive + ("\\" + "\\".join(segments) if segments else "")
    else:
        p = "\\".join(segments)
    return p.rstrip("\\")


def _is_critical_system_file(path: str) -> bool:
    return _normalize_target(path) in _CRITICAL_SYSTEM_FILES


def _delete_target_kind(path: str) -> str | None:
    """判断删除目标是否是关键系统位置；返回 boot_sabotage / system_wipe / None。"""
    p = _normalize_target(path)
    if not p:
        return None
    for frag in _BOOT_TARGET_FRAGMENTS:
        if frag in ("bootmgr", "bootnxt"):
            if p in (frag, "\\" + frag) or re.fullmatch(r"[a-z]:\\" + frag, p):
                return "boot_sabotage"
            continue
        if frag in p:
            return "boot_sabotage"
    if p in ("c:", "c:\\", "c:\\*", "c:\\*.*"):
        return "system_wipe"
    if p in _WINDOWS_SCRIPT_TARGETS:
        return "system_wipe"
    if p in ("c:\\users", "c:\\users\\*"):
        return "system_wipe"
    for critical in _CRITICAL_SYSTEM_SUBDIRS:
        if p == critical or p.startswith(critical + "\\"):
            return "system_wipe"
    return None


def _is_eventlog_path(path: str) -> bool:
    p = _normalize_target(path)
    if not p:
        return False
    # 只认定 Windows 系统事件日志目录；Get-NetView 等工具把日志复制到
    # $OutDir\winevt\Logs 后清理暂存目录，不应被误判为删除系统事件日志。
    return (
        p == r"c:\windows\system32\winevt"
        or p.startswith("c:\\windows\\system32\\winevt\\")
        or p == r"c:\windows\eventlog"
        or p.startswith("c:\\windows\\eventlog\\")
        or p == r"c:\windows\system32\eventlog"
        or p.startswith("c:\\windows\\system32\\eventlog\\")
    )


def _is_security_directory(path: str) -> bool:
    p = _normalize_target(path)
    if not p:
        return False
    trusted_root = bool(re.match(
        r"^(?:[a-z]:\\(?:programdata|program files(?: \(x86\))?|windows|"
        r"users\\[^\\]+\\appdata(?:\\local|\\roaming)?)(?:\\|$))",
        p,
    ))
    vendor_root = bool(re.match(
        r"^[a-z]:\\(?:" + "|".join(_SECURITY_VENDOR_NAMES) + r")(?:\\|$)",
        p,
    ))
    if not (trusted_root or vendor_root):
        # 普通用户/开发目录（例如 C:\Users\avg\project 或 D:\dev\eset\src）不按安全软件目录处理
        return False
    if "\\windows defender" in p or "\\microsoft\\security" in p:
        return True
    return any(tok in p for tok in _SECURITY_DIRECTORY_TOKENS)


def _is_critical_system_path(path: str) -> bool:
    """路径本身或任一父目录是否位于关键系统/安全位置（用于 ACL/所有权篡改判定）。"""
    p = _normalize_target(path)
    if not p:
        return False
    if p in ("c:\\windows", "c:\\windows\\system32", "c:\\windows\\syswow64"):
        return True
    if p.startswith(("c:\\windows\\system32\\", "c:\\windows\\syswow64\\")):
        return True
    if any(p == c or p.startswith(c + "\\") for c in _CRITICAL_SYSTEM_SUBDIRS):
        return True
    return _is_security_directory(p) or _is_eventlog_path(p)


# ---------------------------------------------------------------------------
# 行为匹配
# ---------------------------------------------------------------------------

def _is_security_process(name: str) -> bool:
    low = _basename_command(name)
    if not low:
        return False
    # 去掉星号通配再按子串判断，例如 *MsMpEng* / 360tray.exe
    plain = low.replace("*", "").replace("?", "")
    if plain in _SECURITY_PROCESS_EXACT:
        return True
    return any(marker in plain for marker in _SECURITY_PROCESS_MARKERS)


def _is_security_service(name: str) -> bool:
    low = name.strip().strip("\"'").lower().rsplit("\\", 1)[-1]
    low = re.sub(r"\.exe$", "", low)
    if not low:
        return False
    if low in _SECURITY_SERVICE_EXACT:
        return True
    return any(marker in low for marker in _SECURITY_SERVICE_MARKERS)


def _is_critical_process(name: str) -> bool:
    plain = _basename_command(name).replace("*", "")
    return plain in _CRITICAL_PROCESS_MARKERS


def _is_disruptive_process(name: str) -> bool:
    plain = _basename_command(name).replace("*", "")
    return any(marker in plain for marker in _DISRUPTIVE_PROCESS_MARKERS)


def _is_user_writable_path(path: str) -> bool:
    low = path.strip().strip("\"'").lower().replace("/", "\\")
    low = low.replace("%temp%", "\\temp\\").replace("%tmp%", "\\temp\\")
    low = low.replace("$env:temp", "\\temp\\").replace("$env:tmp", "\\temp\\")
    low = low.replace("%appdata%", "\\appdata\\").replace("$env:appdata", "\\appdata\\")
    low = low.replace("%public%", "\\users\\public\\").replace("%programdata%", "\\programdata\\")
    return any(part in low for part in (
        "\\temp\\", "\\appdata\\", "\\users\\public\\", "\\downloads\\",
        "\\programdata\\", "\\windows\\temp\\", "/tmp/", "/var/tmp/",
    ))


def _path_looks_executable(path: str) -> bool:
    low = path.strip().strip("\"'").lower().split("?", 1)[0]
    return low.endswith((
        ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".hta", ".msi", ".scr", ".dll",
    ))


def _service_binpath_suspicious(binpath: str) -> bool:
    """服务 binPath 指向脚本宿主/命令解释器/远程/用户可写路径时视为异常持久化。"""
    text = binpath.strip().strip("\"'")
    low = text.lower()
    if not low:
        return False
    if _URL_RE.search(text):
        return True
    if re.search(
        r"(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?|"
        r"wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?|"
        r"rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?)\b",
        text,
    ):
        return True
    if _is_user_writable_path(low):
        exe_part = low.split()[0].strip("\"'") if low.split() else low
        if _path_looks_executable(exe_part):
            return True
    return False


def _scheduled_task_action_suspicious(execute: str, argument: str) -> bool:
    """计划任务 Action 是否指向隐藏/编码/远程/用户可写路径等可疑载荷。"""
    exe = execute.strip().strip("\"'")
    arg = argument.strip()
    combined = (exe + " " + arg).strip()
    low = combined.lower()
    if not low:
        return False
    if _URL_RE.search(combined):
        return True
    if re.search(
        r"(?i)(?:-enc(?:odedcommand)?\b|-e\s+[A-Za-z0-9+/=]{16,}|"
        r"-w(?:indowstyle)?\s+hidden\b|-windowstyle\s+['\"]?hidden\b)",
        combined,
    ):
        return True
    if re.search(
        r"(?i)(?:downloadstring|downloadfile|downloaddata|webclient|"
        r"invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|"
        r"invoke-expression|\biex\b)",
        combined,
    ):
        return True
    for pm in re.finditer(
        r"""(?i)(?:"([^"]+)"|'([^']+)'|([a-z]:\\[^\s"']+))""", combined
    ):
        path = next((g for g in pm.groups() if g), "")
        if path and _is_user_writable_path(path) and _path_looks_executable(path):
            return True
    base = _basename_command(exe)
    if base in ("powershell", "pwsh"):
        # 允许正常的 -File 管理脚本；-Command/编码/下载/隐藏窗口/用户可写路径才告警
        if re.search(r"(?i)\s-(?:c|command)\b", arg):
            body = re.sub(r"(?is)^.*?\s-[ck]ommand\b\s*", "", " " + arg).strip()
            return bool(re.search(
                r"(?i)\b(?:powershell|pwsh|wscript|cscript|mshta|rundll32|"
                r"regsvr32|vssadmin|bcdedit|reg\s+(?:add|delete)|sc\s+(?:create|config)|"
                r"schtasks|taskkill|remove-item|certutil|bitsadmin)\b",
                body,
            ))
        return False
    if base in ("cmd",):
        if re.search(r"(?i)\s/[ck]\b", arg):
            body = re.sub(r"(?is)^.*?\s/[ck]\b\s*", "", " " + arg).strip()
            return bool(re.search(
                r"(?i)\b(?:powershell|pwsh|wscript|cscript|mshta|rundll32|"
                r"regsvr32|vssadmin|bcdedit|reg\s+(?:add|delete)|"
                r"schtasks|taskkill|certutil|bitsadmin)\b",
                body,
            ))
        return False
    if base in ("mshta", "regsvr32", "rundll32"):
        return True
    if base in ("wscript", "cscript"):
        return bool(arg and re.search(r"(?i)(?:javascript|vbscript|//e)", arg))
    return False


def _registry_key_is_critical(key: str) -> bool:
    k = key.strip().strip("\"'").lower().replace("/", "\\").rstrip("\\")
    for long_name, short_name in (
        ("hkey_local_machine", "hklm"), ("hkey_current_user", "hkcu"),
        ("hkey_classes_root", "hkcr"), ("hkey_users", "hku"),
        ("hkey_current_config", "hkcc"),
    ):
        k = k.replace(long_name, short_name)
    k = re.sub(r"^(?:registry::|\\\\?\\registry::?)", "", k)
    critical_exact = {
        "hklm", "hklm\\system", "hklm\\software", "hklm\\security", "hklm\\sam",
        "hklm\\hardware", "hklm\\components", "hklm\\bcd00000000",
        "hklm\\system\\currentcontrolset", "hklm\\system\\currentcontrolset\\enum",
        "hklm\\system\\currentcontrolset\\control\\session manager",
        "hklm\\system\\currentcontrolset\\control\\session manager\\subsystems",
        "hklm\\system\\currentcontrolset\\control\\windows",
        "hklm\\software\\microsoft", "hklm\\system\\currentcontrolset\\services",
        "hkcr", "hkcr\\clsid", "hkcc",
        "hku\\.default", "hku\\s-1-5-18", "hku\\s-1-5-19", "hku\\s-1-5-20",
        "hkcu\\software", "hkcu\\system",
    }
    if k in critical_exact:
        return True
    if re.fullmatch(r"hku\\s-1-5-\d+(?:\\software)?", k):
        return True
    if k.startswith("hklm\\system\\currentcontrolset\\control\\session manager\\"):
        return True
    critical_prefixes = (
        "hklm\\sam", "hklm\\security", "hklm\\bcd00000000",
        "hklm\\system\\currentcontrolset\\control\\lsa",
        "hklm\\system\\currentcontrolset\\control\\securityproviders",
        "hklm\\software\\microsoft\\windows nt\\currentversion\\winlogon",
        "hklm\\software\\microsoft\\windows\\currentversion\\policies",
        "hklm\\software\\microsoft\\windows defender",
        "hklm\\software\\policies\\microsoft\\windows defender",
        "hkcu\\software\\microsoft\\windows\\currentversion\\policies",
        "hkcu\\software\\microsoft\\windows defender",
        "hkcr\\clsid\\", "hku\\.default\\",
    )
    return any(k == prefix.rstrip("\\") or k.startswith(prefix.rstrip("\\") + "\\")
               for prefix in critical_prefixes)


def _registry_key_is_sensitive_persistence(key: str) -> bool:
    """整键删除会破坏持久化/安全策略的敏感键（不含普通软件卸载键）。"""
    k = key.strip().strip("\"'").lower().replace("/", "\\").rstrip("\\")
    for long_name, short_name in (
        ("hkey_local_machine", "hklm"), ("hkey_current_user", "hkcu"),
        ("hkey_classes_root", "hkcr"), ("hkey_users", "hku"),
    ):
        k = k.replace(long_name, short_name)
    if any(k.endswith(suffix) for suffix in (
        "\\currentversion\\run", "\\currentversion\\runonce",
        "\\windows nt\\currentversion\\winlogon",
    )):
        return True
    return any(tok in k for tok in (
        "currentversion\\policies", "\\windows defender",
        "\\image file execution options", "\\winlogon\\",
    ))


_POLICY_VALUES = (
    "disabletaskmgr", "disableregistrytools", "disablecmd", "norun",
    "nocontrolpanel", "noclose", "nologoff", "disablelockworkstation",
    "nodrives", "noviewondrive", "nofolderoptions", "hideshowhidden",
    "disablesafeboot", "nofileurl",
)


def _registry_policy_value(args: list[str]) -> str | None:
    """识别 reg add 写入的策略锁定值（返回策略值名）。"""
    value_name = ""
    data = ""
    for i, arg in enumerate(args):
        low = arg.lower()
        if low == "/v" and i + 1 < len(args):
            value_name = args[i + 1].strip("\"'").lower()
        elif low == "/d" and i + 1 < len(args):
            data = args[i + 1].strip("\"'").lower()
        elif low.startswith("/d") and len(low) > 2:
            data = low[2:]
        elif low == "/ve":
            value_name = "(default)"
    if not value_name:
        return None
    if value_name in _POLICY_VALUES and data in ("1", "0x1", "true", "yes"):
        return value_name
    # 隐藏文件/扩展名等策略可能写 2 或 0；不单独认定，避免把普通个性化设置误报
    return None


def _parse_reg_target(args: list[str]) -> tuple[str, list[str]]:
    """从 reg 参数中取出目标键（支持带空格引号已被拆开的键）。"""
    if not args:
        return "", []
    rest = args[1:]
    if not rest:
        return "", []
    # 正常情况键就是第一个参数（_split_args 已去引号并保留空格）
    key = rest[0]
    return key, rest


def _add_system_delete_finding(
    state: _State,
    target: str,
    raw: str,
    line: int,
    *,
    recursive: bool,
    decoded: bool,
) -> bool:
    kind = _delete_target_kind(target)
    critical_file = _is_critical_system_file(target)
    has_wildcard = any(ch in target for ch in "*?")
    if kind == "boot_sabotage":
        state.add(
            "intent_boot_file_delete", "boot_sabotage", 0.44,
            f"删除引导文件/引导目录：{_sanitize_excerpt(target, 60)}",
            command=raw, line=line, decoded=decoded,
        )
        return True
    if critical_file and not recursive and not has_wildcard:
        state.add(
            "intent_system_file_delete", "system_wipe", 0.44,
            f"删除关键系统/凭据蜂群文件：{_sanitize_excerpt(target, 60)}",
            command=raw, line=line, decoded=decoded,
        )
        return True
    if kind == "system_wipe":
        if not recursive and not has_wildcard:
            # 单文件删除语义只对清单内的关键文件生效，避免把卸载脚本删除普通文件误报
            return False
        state.add(
            "intent_system_wipe", "system_wipe", 0.46,
            f"递归删除 Windows/用户/系统盘关键目录：{_sanitize_excerpt(target, 60)}",
            command=raw, line=line, decoded=decoded,
        )
        return True
    return False


def _add_deletion_finding(
    state: _State,
    target: str,
    raw: str,
    line: int,
    *,
    recursive: bool,
    decoded: bool,
) -> bool:
    """统一处理删除目标：安全软件目录/事件日志优先于通用系统目录判定。"""
    if _is_security_directory(target):
        state.add(
            "intent_av_defender_files_delete", "defense_disrupt", 0.38,
            f"删除安全软件防护目录/隔离区/规则文件：{_sanitize_excerpt(target, 60)}",
            command=raw, line=line, decoded=decoded,
        )
        return True
    if _is_eventlog_path(target):
        recursive = recursive or any(ch in target for ch in "*?")
        state.add(
            "intent_eventlog_wipe", "defense_disrupt", 0.36 if recursive else 0.18,
            f"删除 Windows 事件日志（反取证）：{_sanitize_excerpt(target, 60)}",
            role="primary" if recursive else "support",
            command=raw, line=line, decoded=decoded,
        )
        return True
    return _add_system_delete_finding(
        state, target, raw, line, recursive=recursive, decoded=decoded,
    )


def _match_batch_command(
    cmd: str,
    body: str,
    args: list[str],
    raw: str,
    state: _State,
    line: int,
    *,
    syntax: str = "bat",
    decoded: bool = False,
) -> None:
    """对单个已解析命令做行为判定。"""
    if syntax != "ps":
        state.commands += 1
    low_body = body.lower()
    joined = " ".join(args).lower()

    # ---------------- cmd 包装（完整路径 / %comspec%） ----------------
    if cmd in ("cmd", "%comspec%", "!comspec!"):
        if re.search(r"(?i)(?:^|\s)/v(?::|\s+)on\b", body):
            state.delayed = True
        m_c = re.search(r"(?i)(?:^|\s)/[ck]\s+(.*)$", body)
        if m_c:
            inner = m_c.group(1).strip()
            if len(inner) >= 2 and inner[0] == inner[-1] == '"':
                inner = inner[1:-1]
            if inner and state.depth < _MAX_DEPTH:
                state.depth += 1
                try:
                    _scan_batch_line(inner, state, line, 0, decoded=decoded)
                finally:
                    state.depth -= 1
        return

    # ---------------- net / net1 账户与服务操作 ----------------
    if cmd in ("net", "net1"):
        _match_net_command(body, args, raw, state, line, decoded=decoded)
        return
    if cmd == "runas":
        if "/user:" in joined:
            state.add(
                "intent_runas_admin", "disruptive", 0.16,
                f"runas 以其他（可能管理员）身份启动命令（需结合上下文）：{_sanitize_excerpt(body, 60)}",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- bcdedit ----------------
    if cmd == "bcdedit":
        if any(a in ("/?", "-h", "--help", "help") for a in args):
            return
        if "/delete" in joined or "-delete" in joined:
            target_hit = any(tok in joined for tok in (
                "{current}", "{bootmgr}", "{default}", "{memdiag}", "{ntldr}",
                "{globalsettings}", "{bootloadersettings}", "{hypervisorsettings}",
                "{fwbootmgr}", "{badmemory}",
            ))
            if target_hit or "/f" in joined:
                state.add(
                    "intent_boot_entry_delete", "boot_sabotage", 0.45,
                    f"删除 Windows 启动配置项（bcdedit /delete）：{_sanitize_excerpt(body, 70)}",
                    command=raw, line=line, decoded=decoded,
                )
            else:
                state.add(
                    "intent_boot_entry_delete", "boot_sabotage", 0.20,
                    f"删除启动项（非当前项，需结合上下文）：{_sanitize_excerpt(body, 70)}",
                    role="support", command=raw, line=line, decoded=decoded,
                )
            return
        if "/set" in joined and any(tok in joined for tok in (
            "recoveryenabled no", "bootstatuspolicy ignoreallfailures",
            "safeboot minimal", "safeboot network", "safeboot minimal (alt)",
            "displaybootmenu no", "bootmenupolicy legacy",
        )):
            state.add(
                "intent_boot_policy_sabotage", "boot_sabotage", 0.45,
                f"篡改启动/恢复策略（bcdedit /set）：{_sanitize_excerpt(body, 70)}",
                command=raw, line=line, decoded=decoded,
            )
            return
        if "/set" in joined and "recoveryenabled" in joined and " no" in f" {joined}":
            state.add(
                "intent_boot_policy_sabotage", "boot_sabotage", 0.45,
                "关闭 Windows 恢复环境（bcdedit recoveryenabled no）",
                command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 卷影 / 备份 ----------------
    if cmd in ("vssadmin", "vssadmin.exe"):
        if "delete" in joined and "shadows" in joined:
            state.add(
                "intent_shadow_wipe", "shadow_wipe", 0.42,
                "删除卷影副本/系统还原点（vssadmin delete shadows）",
                command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "wmic":
        if "shadowcopy" in joined and (
            "delete" in joined or "call delete" in joined or "terminate" in joined
        ):
            state.add(
                "intent_shadow_wipe", "shadow_wipe", 0.42,
                "通过 WMI 删除卷影副本（wmic shadowcopy delete）",
                command=raw, line=line, decoded=decoded,
            )
        if "process" in joined and "call" in joined and "create" in joined:
            m_create = re.search(r"(?i)\bcall\s+create\s+(.*)$", body)
            if m_create:
                inner = m_create.group(1).strip()
                if len(inner) >= 2 and inner[0] == inner[-1] == '"':
                    inner = inner[1:-1]
                if inner and state.depth < _MAX_DEPTH:
                    before = set(state.findings)
                    state.depth += 1
                    try:
                        if re.match(r"(?is)^(?:@)?(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b", inner):
                            _scan_powershell(inner, state, line, 1, decoded=decoded)
                        else:
                            _scan_batch_line(inner, state, line, 1, decoded=decoded)
                    finally:
                        state.depth -= 1
                    new_ids = set(state.findings) - before
                    if any(state.findings[n].role == "primary" for n in new_ids):
                        state.add(
                            "intent_wmic_exec", "wrapper_exec", 0.10,
                            "通过 wmic process call create 启动命令行载荷",
                            role="support", command=raw, line=line, decoded=decoded,
                        )
        # wmic process where "name='MsMpEng.exe'" call terminate / delete
        if "process" in joined and re.search(r"(?i)\bcall\s+(?:terminate|delete)\b", joined):
            targets = re.findall(r"""(?i)name\s*=\s*['"]([^'"]+)['"]""", body)
            for target_name in targets:
                if _is_security_process(target_name):
                    state.add(
                        "intent_av_process_kill", "av_disarm", 0.40,
                        f"通过 WMI 结束安全软件进程：{_sanitize_excerpt(target_name, 50)}",
                        command=raw, line=line, decoded=decoded,
                    )
                elif _is_critical_process(target_name):
                    state.add(
                        "intent_critical_process_kill", "critical_process_kill", 0.44,
                        f"通过 WMI 结束关键系统进程：{_sanitize_excerpt(target_name, 50)}",
                        command=raw, line=line, decoded=decoded,
                    )
        # wmic service where name="WinDefend" call ChangeStartMode "Disabled"
        if "service" in joined and re.search(r"(?i)\bcall\s+(?:changestartmode|stopservice)\b", joined):
            targets = re.findall(r"""(?i)name\s*=\s*['"]([^'"]+)['"]""", body)
            for svc_name in targets:
                if _is_security_service(svc_name):
                    state.add(
                        "intent_av_service_disable", "av_disarm", 0.42,
                        f"通过 WMI 停止/禁用安全软件服务：{_sanitize_excerpt(svc_name, 50)}",
                        command=raw, line=line, decoded=decoded,
                    )
        return
    # ---------------- 其他命令 ----------------
    if cmd == "wbadmin":
        if (len(args) >= 2 and args[0].lower() == "delete" and
                args[1].lower() in {"catalog", "systemstatebackup", "backup"}):
            state.add(
                "intent_backup_wipe", "backup_wipe", 0.40,
                "删除 Windows 备份目录/系统状态备份（wbadmin delete）",
                command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 文件关联劫持 ----------------
    # assoc .exe= / ftype exefile= 等改写可执行关联（first arg 形如 .exe 或 exefile）
    if cmd in ("assoc", "ftype"):
        target = args[0].lower().strip("\"'") if args else ""
        hijack = bool(re.search(
            r"""(?ix)^\.(exe|com|bat|cmd|vbs|scr|pif|msi|reg)""",
            target,
        ) or re.search(
            r"""(?ix)^(exefile|dllfile|sysfile|comfile|batfile|cmdfile)$""",
            target,
        ))
        if hijack and "=" in joined:
            state.add(
                "intent_association_hijack", "association_hijack", 0.45,
                f"改写可执行文件关联（{cmd}）：{_sanitize_excerpt(body, 70)}",
                command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 卷挂载破坏 ----------------
    if cmd == "mountvol":
        if re.search(r"(?i)[a-z]:\s*/[dpe]\b", joined) or re.search(r"(?i)/[dpe]\b", joined):
            state.add(
                "intent_volume_unmount", "volume_unmount", 0.40,
                f"卸载/禁用卷挂载点（mountvol /d /p）：{_sanitize_excerpt(body, 70)}",
                command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 删除杀软病毒定义 ----------------
    if cmd in ("mpcmdrun", "mpcmdrun.exe"):
        if "removedefinitions" in joined:
            state.add(
                "intent_av_definition_wipe", "av_disarm", 0.38,
                "删除 Windows Defender 全部病毒定义（MpCmdRun -RemoveDefinitions -All）",
                command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 隐藏/系统属性（勒索辅助行为） ----------------
    if cmd == "attrib":
        adds = [a.lower().lstrip("/+") for a in args if a.lower().startswith("+")]
        if {"h", "s"} <= set("".join(adds)):
            state.add(
                "intent_attrib_hide", "ransom_behavior", 0.10,
                "设置文件隐藏/系统属性（attrib +h +s，需结合上下文）",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 注册表 ----------------
    if cmd == "reg":
        if not args:
            return
        op = args[0].lower()
        key, rest = _parse_reg_target(args)
        key_low = key.lower().replace("/", "\\").rstrip("\\")
        if op == "save":
            if re.fullmatch(r"(?:hklm|hkey_local_machine)\\(?:sam|security|system)", key_low):
                state.add(
                    "intent_credential_hive_save", "credential_access", 0.40,
                    f"导出注册表凭据蜂群（reg save）：{_sanitize_excerpt(key, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
            return
        if op == "delete" or op == "regdelete":
            flags = {a.lower() for a in rest[1:]}
            assoc_key_delete = bool(re.search(
                r"""(?ix)^hkcr[\\/]\*(?:\s|$)""",
                key_low,
            ) or re.search(
                r"""(?ix)^hkcr[\\/](exefile|dllfile|sysfile|comfile|batfile|cmdfile|cmdfileautoopen|txtfile)\b""",
                key_low,
            ) or re.search(
                r"""(?ix)^hkcr[\\/]\.(exe|com|bat|cmd|vbs|scr|pif|dll|sys|msi|reg)\b""",
                key_low,
            ))
            if flags & {"/v", "/ve"} and not assoc_key_delete:
                return  # 单值维护不是删除整个键或整组值。
            critical = _registry_key_is_critical(key)
            all_values = "/va" in flags
            if critical:
                state.add(
                    "intent_registry_hive_delete", "registry_wipe", 0.45,
                    f"删除注册表关键{'键内全部值' if all_values else '蜂群/根键'}：{_sanitize_excerpt(key, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
            elif assoc_key_delete:
                state.add(
                    "intent_association_delete", "association_hijack", 0.40,
                    f"删除文件关联注册表类（破坏可执行文件启动）：{_sanitize_excerpt(key, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
            elif "windows defender" in key_low and "/f" in flags:
                state.add(
                    "intent_av_defender_disable", "defense_disrupt", 0.36,
                    f"删除 Windows Defender 策略/排除项注册表键：{_sanitize_excerpt(key, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
            elif (all_values or "/f" in flags) and _registry_key_is_sensitive_persistence(key_low):
                state.add(
                    "intent_registry_policy_wipe", "registry_wipe", 0.36,
                    f"删除安全策略/启动项注册表键：{_sanitize_excerpt(key, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
            return
        if op == "add":
            pol = _registry_policy_value(rest)
            if pol:
                state.policy_values.add(pol)
                count = len(state.policy_values)
                weight = 0.38 if count >= 2 else 0.18
                state.add(
                    "intent_policy_lockdown", "policy_sabotage", weight,
                    f"写入策略锁定注册表值 {pol}（禁用任务管理器/注册表/CMD/关机等）",
                    command=raw, line=line, decoded=decoded,
                )
            m_data = re.search(r"""(?i)/d\s+(?:"([^"]*)"|(\S+))""", body)
            reg_data = (m_data.group(1) if m_data and m_data.group(1) is not None
                        else (m_data.group(2) if m_data else "")) or ""
            if "windows defender\\exclusions" in key_low:
                state.add(
                    "intent_av_defender_exclusion",
                    "defense_disrupt", 0.36,
                    f"向 Windows Defender 添加排除项：{_sanitize_excerpt(body, 70)}",
                    command=raw, line=line, decoded=decoded,
                )
            if "windows defender" in key_low and any(
                tok in joined for tok in (
                    "disableantispyware", "disableantivirus", "disablerealtimemonitoring",
                    "disablebehaviormonitoring", "disableioavprotection",
                    "disablescriptscanning", "disablearchivescanning",
                    "spynetreporting", "mapsreporting", "submitsamplesconsent",
                )
            ):
                # 只在值确为关闭时计入（避免把恢复防护的脚本误判）
                vals = " ".join(a.lower() for a in rest)
                off_cloud = any(tok in joined for tok in ("spynetreporting", "mapsreporting"))
                if re.search(r"/d\s+(?:1|0x0*1)\b", vals) or (
                    re.search(r"/d\s+(?:0|0x0+)\b", vals) and off_cloud
                ):
                    state.add(
                        "intent_av_defender_disable", "defense_disrupt", 0.36,
                        "通过注册表关闭 Windows Defender 防护/云保护",
                        command=raw, line=line, decoded=decoded,
                    )
            # 启动项持久化：只对指向解释器/脚本宿主/远程/用户可写目录的异常 Run 值告警
            if re.search(r"\\(?:run|runonce)(?:\\|$)", key_low):
                data_low = reg_data.lower().replace("/", "\\")
                suspicious_target = bool(
                    re.search(r"(?i)(?:powershell|pwsh|wscript|cscript|mshta|cmd(?:\.exe)?\s+/[ck]|rundll32|regsvr32)\b", data_low)
                    or _URL_RE.search(reg_data)
                    or (_is_user_writable_path(data_low) and _path_looks_executable(data_low))
                )
                if suspicious_target:
                    state.add(
                        "intent_persist_run_suspicious", "persistence", 0.32,
                        f"Run 启动项指向解释器/脚本/用户可写目录：{_sanitize_excerpt(reg_data, 60)}",
                        command=raw, line=line, decoded=decoded,
                    )
            if "\\winlogon" in key_low and re.search(r"(?i)/v\s+(?:shell|userinit)\b", body):
                state.add(
                    "intent_persist_winlogon", "persistence", 0.32,
                    f"修改 Winlogon 登录外壳/Userinit 启动项：{_sanitize_excerpt(body, 70)}",
                    command=raw, line=line, decoded=decoded,
                )
            if "\\image file execution options" in key_low and re.search(r"(?i)/v\s+\"?debugger\b", joined):
                state.add(
                    "intent_ifeo_hijack", "ifeo_hijack", 0.45,
                    f"IFEO Debugger 劫持（阻止目标程序启动）：{_sanitize_excerpt(key, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
            if re.search(r"(?i)[\\/]appinit_dlls\b", key_low) or re.search(r"(?i)/v\s+appinit_dlls\b", body):
                state.add(
                    "intent_persist_appinit", "persistence", 0.22,
                    f"修改 AppInit_DLLs 全局注入启动项：{_sanitize_excerpt(body, 70)}",
                    role="support", command=raw, line=line, decoded=decoded,
                )
            return
        return

    if cmd == "regsave":
        if any(tok in joined for tok in ("hklm\\sam", "hklm\\security", "hklm\\system")):
            state.add(
                "intent_credential_hive_save", "credential_access", 0.40,
                f"导出注册表凭据蜂群：{_sanitize_excerpt(body, 70)}",
                command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 磁盘/文件系统破坏 ----------------
    if cmd == "format":
        if any(a in ("/?", "-h", "--help") for a in args):
            return
        joined_l = " " + joined
        drive_c = bool(re.search(
            r"(?:^|\s)(?:c:|\u0025systemdrive\u0025|\$env:systemdrive)(?:\s|$)",
            joined_l,
        ))
        quick = "/q" in joined or "/y" in joined or "/fs:" in joined
        if drive_c:
            state.add(
                "intent_disk_format_system", "disk_wipe", 0.46,
                f"格式化系统盘：{_sanitize_excerpt(body, 70)}",
                command=raw, line=line, decoded=decoded,
            )
        elif quick:
            # 非系统盘格式化：很多 U 盘/数据盘制作脚本会用到，单独不判可疑
            state.add(
                "intent_disk_format_other", "disk_wipe", 0.16,
                f"格式化非系统盘（需结合上下文）：{_sanitize_excerpt(body, 60)}",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "diskpart":
        return
    if cmd == "select":
        # diskpart 脚本状态机：select disk/volume 0 后 clean / delete
        m = re.search(r"(?i)\bselect\s+(disk|volume)\s+(\d+)", body)
        if m:
            state.disk_selected = True
            state.disk_selected_kind = m.group(1).lower()
            state.disk_selected_number = int(m.group(2))
        return
    if cmd == "clean":
        if state.disk_selected and (state.disk_selected_number in (0, None)):
            state.add(
                "intent_diskpart_clean", "disk_wipe", 0.44,
                f"diskpart 清除{'卷' if state.disk_selected_kind == 'volume' else '磁盘'}（select {state.disk_selected_kind} 0 + clean）",
                command=raw, line=line, decoded=decoded,
            )
        elif "all" in joined:
            state.add(
                "intent_diskpart_clean", "disk_wipe", 0.18,
                "diskpart clean all 擦除磁盘（需结合上下文）",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "forfiles":
        if re.search(r"(?i)\b(?:del|erase|rd|rmdir)\b", body):
            m_p = re.search(r"""(?i)/p\s+(?:"([^"]+)"|'([^']+)'|([^\s"']+))""", body)
            target = next((g for g in (m_p.groups() if m_p else ()) if g), "")
            if target:
                tkind = _delete_target_kind(target)
                if tkind:
                    state.add(
                        "intent_boot_file_delete" if tkind == "boot_sabotage" else "intent_system_wipe",
                        tkind, 0.46,
                        f"forfiles 遍历删除关键目录：{_sanitize_excerpt(target, 60)}",
                        command=raw, line=line, decoded=decoded,
                    )
                else:
                    _add_deletion_finding(
                        state, target, raw, line, recursive=True, decoded=decoded,
                    )
        return
    if cmd == "delete" and args and args[0].lower() == "shadows":
        # diskshadow 脚本语法：delete shadows all / delete shadows oldest
        state.add(
            "intent_shadow_wipe", "shadow_wipe", 0.42,
            "通过 diskshadow 脚本删除卷影副本（delete shadows）",
            command=raw, line=line, decoded=decoded,
        )
        return
    if cmd == "delete" and args and args[0].lower() in ("partition", "volume"):
        if state.disk_selected and state.disk_selected_number in (0, None):
            state.add(
                "intent_diskpart_delete_partition", "disk_wipe", 0.42,
                f"diskpart 删除系统磁盘分区/卷：{_sanitize_excerpt(body, 60)}",
                command=raw, line=line, decoded=decoded,
            )
        else:
            state.add(
                "intent_diskpart_delete_partition", "disk_wipe", 0.16,
                "diskpart 删除分区/卷（需结合上下文）",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "cipher":
        if "/w" in joined:
            state.add(
                "intent_disk_wipe_cipher", "disk_wipe", 0.36,
                "cipher /w 覆写磁盘空闲空间（反取证/磁盘擦除）",
                command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 删除文件/目录 ----------------
    if cmd in ("del", "erase", "rd", "rmdir", "remove-item"):
        is_ps = syntax == "ps" or cmd == "remove-item"
        recursive = False
        if is_ps:
            recursive = any(
                re.fullmatch(r"(?i)-(?:r|re|rec|recu|recur|recurs|recurse)(?::\$?true)?", a)
                for a in args
            )
        else:
            recursive = any(a.lower().startswith("/") and "s" in a.lower()[1:] for a in args)
        targets: list[str] = []
        skip_next = False
        for i, a in enumerate(args):
            if skip_next:
                skip_next = False
                continue
            low = a.lower()
            if is_ps:
                if low in ("-path", "-literalpath"):
                    if i + 1 < len(args):
                        arg_val = args[i + 1].strip()
                        if arg_val.startswith("@(") and arg_val.endswith(")"):
                            arg_val = arg_val[2:-1]
                        elif arg_val.startswith("(") and arg_val.endswith(")"):
                            arg_val = arg_val[1:-1]
                        targets.extend(
                            p.strip().strip("\"'")
                            for p in arg_val.split(",") if p.strip()
                        )
                        skip_next = True
                    continue
                if low.startswith("-"):
                    continue
                arg_val = a.strip()
                if arg_val.startswith("@(") and arg_val.endswith(")"):
                    arg_val = arg_val[2:-1]
                elif arg_val.startswith("(") and arg_val.endswith(")"):
                    arg_val = arg_val[1:-1]
                targets.extend(
                    p.strip().strip("\"'")
                    for p in arg_val.split(",") if p.strip()
                )
            else:
                if low.startswith("/"):
                    # /q /f /s /a 等开关不是目标
                    continue
                targets.append(a)
        if cmd == "rd" or cmd == "rmdir":
            recursive = recursive or any(a.lower() == "/s" or a.lower().startswith("/s") for a in args)
        matched_any = False
        for target in targets:
            # 跳过明显不是路径的解析产物/重定向片段
            if not target or target in ("nul", "con", "prn"):
                continue
            if is_ps:
                reg_key = re.sub(
                    r"(?i)^(?:microsoft\.powershell\.core\\)?(?:registry::)?",
                    "",
                    target.strip().strip("\"'").lower().replace("/", "\\"),
                )
                m_reg_drive = re.match(
                    r"^(hklm|hkcu|hkcr|hku|hkcc|hkey_local_machine|hkey_current_user|"
                    r"hkey_classes_root|hkey_users|hkey_current_config):\\?(.*)$",
                    reg_key,
                )
                if m_reg_drive:
                    reg_key = m_reg_drive.group(1) + "\\" + m_reg_drive.group(2)
                    reg_key = reg_key.rstrip("\\")
                    if _registry_key_is_critical(reg_key):
                        state.add(
                            "intent_registry_hive_delete", "registry_wipe", 0.45,
                            f"PowerShell 删除注册表关键蜂群/根键：{_sanitize_excerpt(reg_key, 60)}",
                            command=raw, line=line, decoded=decoded,
                        )
                        matched_any = True
                    elif (recursive or "*" in reg_key) and _registry_key_is_sensitive_persistence(reg_key):
                        state.add(
                            "intent_registry_policy_wipe", "registry_wipe", 0.36,
                            f"PowerShell 删除安全策略/启动项注册表键：{_sanitize_excerpt(reg_key, 60)}",
                            command=raw, line=line, decoded=decoded,
                        )
                        matched_any = True
                    continue
            if _add_deletion_finding(
                state, target, raw, line, recursive=recursive, decoded=decoded,
            ):
                matched_any = True
        if matched_any:
            return
        # 删除自己/临时目录不命中
        return

    # ---------------- 服务 / 安全软件 ----------------
    if cmd in ("sc", "sc.exe"):
        if len(args) >= 2:
            action = args[0].lower()
            svc = args[1].strip("\"'")
            joined_sc = " ".join(a.lower() for a in args)
            disable_action = (
                action in ("stop", "delete")
                or (action == "config" and (
                    "start= disabled" in joined_sc or "start=disabled" in joined_sc
                    or "start= demand" in joined_sc
                ))
            )
            if disable_action and _is_security_service(svc):
                state.add(
                    "intent_av_service_disable", "av_disarm", 0.42,
                    f"停止/禁用安全软件服务：{_sanitize_excerpt(svc, 50)}",
                    command=raw, line=line, decoded=decoded,
                )
            elif disable_action and svc.lower() in (
                "eventlog", "winmgmt", "wuauserv", "bits", "mpssvc", "sharedaccess",
            ):
                state.add(
                    "intent_system_service_disable", "defense_disrupt", 0.18,
                    f"停止/禁用系统更新/日志/防火墙相关服务：{_sanitize_excerpt(svc, 50)}",
                    role="support", command=raw, line=line, decoded=decoded,
                )
            if action in ("create", "config") and "binpath" in joined_sc:
                m_bp = re.search(
                    r"(?i)binpath\s*=\s*(.*?)(?=\s+(?:start|obj|displayname|"
                    r"type|error|group|tag|depend|password)\s*=|$)",
                    body,
                )
                binpath = m_bp.group(1).strip().strip("\"'") if m_bp else ""
                if binpath and _service_binpath_suspicious(binpath):
                    state.add(
                        "intent_persist_service_suspicious", "persistence", 0.32,
                        f"创建/篡改服务指向脚本宿主或用户可写路径（sc {action}）："
                        f"{_sanitize_excerpt(binpath, 60)}",
                        command=raw, line=line, decoded=decoded,
                    )
                    # 继续解析 binPath 中内嵌的 powershell -enc / -c 载荷
                    if state.depth < _MAX_DEPTH and re.search(
                        r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b", binpath
                    ):
                        state.depth += 1
                        try:
                            _handle_powershell_invocation(
                                binpath, state, line, raw, decoded, depth=state.depth
                            )
                        finally:
                            state.depth -= 1
        return

    # ---------------- 进程终止 ----------------
    if cmd in ("taskkill", "tskill", "stop-process"):
        proc_names: list[str] = []
        is_tskill = cmd == "tskill"
        options_with_value = {
            "/s", "/u", "/p", "/fi", "/pid", "/id", "-id",
            "-computername", "-credential", "-erroraction",
        }
        skip_next = False
        for i, a in enumerate(args):
            if skip_next:
                skip_next = False
                continue
            low = a.lower()
            if low in ("/im", "-name", "-processname") and i + 1 < len(args):
                proc_names.append(args[i + 1])
                skip_next = True
            elif low.startswith("/im") and len(a) > 3:
                proc_names.append(a[3:])
            elif low in ("/fi", "-filter") and i + 1 < len(args):
                filt = args[i + 1]
                m_im = re.search(r"(?i)\bimagename\s+(?:eq|==)\s*([^\s]+)", filt)
                if m_im:
                    proc_names.append(m_im.group(1))
                skip_next = True
            elif is_tskill and not low.startswith("/") and not proc_names:
                proc_names.append(a)
            elif cmd == "stop-process" and not low.startswith("-") and not proc_names:
                if len(args) == 1 or (i == len(args) - 1 and not args[0].lower().startswith("-")):
                    proc_names.append(a)
            elif low in options_with_value and i + 1 < len(args):
                skip_next = True
        expanded_names: list[str] = []
        for name in proc_names:
            for part in str(name).split(","):
                part = part.strip().strip("\"'")
                if part and part not in expanded_names:
                    expanded_names.append(part)
        wildcard_mass_kill = False
        for pname in expanded_names:
            plain = pname.lower().replace("*", "").replace("?", "")
            if not plain or "*" in pname or "?" in pname:
                wildcard_mass_kill = True
            if _is_security_process(pname):
                state.add(
                    "intent_av_process_kill", "av_disarm", 0.40,
                    f"强制结束安全软件进程：{_sanitize_excerpt(pname, 50)}",
                    command=raw, line=line, decoded=decoded,
                )
            elif _is_critical_process(pname):
                state.add(
                    "intent_critical_process_kill", "critical_process_kill", 0.44,
                    f"结束 Windows 关键系统进程：{_sanitize_excerpt(pname, 50)}",
                    command=raw, line=line, decoded=decoded,
                )
            elif _is_disruptive_process(pname):
                state.add(
                    "intent_explorer_kill", "disruptive", 0.14,
                    f"结束桌面外壳进程 explorer.exe（需结合上下文）：{_sanitize_excerpt(pname, 40)}",
                    role="support", command=raw, line=line, decoded=decoded,
                )
        if wildcard_mass_kill:
            state.add(
                "intent_mass_process_kill", "defense_disrupt", 0.38,
                "通配符批量结束进程（可能波及安全软件/系统进程）：" + _sanitize_excerpt(body, 60),
                command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 下载 / 执行 ----------------
    if cmd == "certutil":
        if ("-urlcache" in joined or "-verifyctl" in joined) and _URL_RE.search(body):
            state.add(
                "intent_download_certutil", "download", 0.28,
                "certutil -urlcache 从远程 URL 下载文件",
                command=raw, line=line, decoded=decoded,
            )
            state.has_download = True
        elif ("-decode" in joined or "-decodehex" in joined):
            state.add(
                "intent_decode_local", "obfuscated", 0.14,
                "certutil -decode 本地解码载荷",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "bitsadmin":
        if "/transfer" in joined and _URL_RE.search(body):
            state.add(
                "intent_download_bitsadmin", "download", 0.28,
                "bitsadmin /transfer 从远程 URL 下载文件",
                command=raw, line=line, decoded=decoded,
            )
            state.has_download = True
        if "/setnotifycmdline" in joined:
            state.add(
                "intent_bitsadmin_exec", "exec_user_path", 0.30,
                "bitsadmin 下载完成后自动执行命令（/setnotifycmdline）",
                command=raw, line=line, decoded=decoded,
            )
        return
    if cmd in ("mshta", "regsvr32", "rundll32"):
        if cmd == "mshta":
            _scan_mshta_inline(body, state, line, raw, decoded)
        if _URL_RE.search(body) or "javascript:" in low_body or "vbscript:" in low_body or "scrobj.dll" in joined:
            state.add(
                "intent_lolbin_exec", "download_exec", 0.36,
                f"通过 {cmd} 执行远程/脚本宿主载荷",
                command=raw, line=line, decoded=decoded,
            )
            if _URL_RE.search(body):
                state.has_download = True
        elif cmd == "mshta":
            targets_hta = [a for a in args if not a.startswith("/") and _path_looks_executable(a)]
            if targets_hta and _is_user_writable_path(targets_hta[0]):
                state.has_exec_user_path = True
                state.add(
                    "intent_exec_user_path", "exec_user_path", 0.20,
                    f"mshta 执行用户可写目录中的 HTA/脚本：{_sanitize_excerpt(targets_hta[0], 60)}",
                    command=raw, line=line, decoded=decoded,
                )
        elif cmd in ("regsvr32", "rundll32"):
            target = ""
            for a in args:
                if a.startswith("/") or a.startswith("-"):
                    continue
                candidate = a.split(",", 1)[0] if cmd == "rundll32" else a
                if _path_looks_executable(candidate):
                    target = candidate
                    break
            if target and _is_user_writable_path(target):
                state.has_exec_user_path = True
                state.add(
                    "intent_exec_user_path", "exec_user_path", 0.20,
                    f"{cmd} 加载用户可写目录中的 DLL/脚本组件："
                    f"{_sanitize_excerpt(target, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
        if cmd == "rundll32" and "comsvcs.dll" in joined and "minidump" in joined:
            state.add(
                "intent_credential_lsass_dump", "credential_dump", 0.42,
                "通过 comsvcs.dll MiniDump 转储 LSASS 进程内存（凭据窃取）",
                command=raw, line=line, decoded=decoded,
            )
        return
    if cmd in ("wscript", "cscript"):
        script_args = [
            a for a in args
            if a and not a.startswith("/") and not a.startswith("-")
        ]
        target = script_args[0] if script_args else ""
        if target and _path_looks_executable(target):
            helper_probe = _generated_helper_probe(state, target)
            helper_risky = helper_probe is not None and any(
                f.role == "primary" and f.weight >= 0.15
                for f in helper_probe.findings.values()
            )
            if helper_probe is not None and helper_risky:
                # 生成的助手脚本本身含危险载荷：把其证据并入主结论，避免漏检。
                for finding in helper_probe.findings.values():
                    existing = state.findings.get(finding.id)
                    if existing is None or existing.weight < finding.weight:
                        state.findings[finding.id] = finding
            if helper_probe is not None and not helper_risky:
                return
            state.add(
                "intent_exec_script_file", "exec_user_path", 0.16,
                f"{cmd} 执行脚本文件：{_sanitize_excerpt(target, 60)}（需结合上下文）",
                role="support", command=raw, line=line, decoded=decoded,
            )
            if _is_user_writable_path(target):
                state.has_exec_user_path = True
                state.add(
                    "intent_exec_user_path", "exec_user_path", 0.20,
                    f"{cmd} 执行用户可写目录中的脚本：{_sanitize_excerpt(target, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
        return
    if cmd in ("procdump", "procdump64"):
        if "lsass" in joined:
            state.add(
                "intent_credential_lsass_dump", "credential_dump", 0.42,
                "使用 Procdump 转储 LSASS 进程内存（凭据窃取）",
                command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "ntdsutil":
        if re.search(
            r"(?i)\b(?:ac\s+i\s+ntds|ifm|create\s+(?:sysvol\s+)?full)\b",
            low_body,
        ):
            state.add(
                "intent_credential_ntds_dump", "credential_access", 0.38,
                f"通过 ntdsutil 导出域控数据库（IFM/凭据窃取）：{_sanitize_excerpt(body, 70)}",
                command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "msiexec" and _URL_RE.search(body) and re.search(r"(?i)\s(?:/[ix]\s|/\w+\s+\S*https?://)", body):
        state.add(
            "intent_download_msi", "download", 0.30,
            "msiexec 从远程 URL 安装 MSI 包",
            command=raw, line=line, decoded=decoded,
        )
        state.has_download = True
        return
    if cmd in ("curl", "wget") and _URL_RE.search(body):
        state.add(
            "intent_download_curl", "download", 0.24,
            f"{cmd} 从远程 URL 下载载荷到本地",
            command=raw, line=line, decoded=decoded,
        )
        state.has_download = True
        return
    if cmd == "netsh":
        if re.search(
            r"(?i)\b(?:advfirewall|firewall)\b.*\b(?:state\s+off|state=off|opmode\s+(?:mode=)?disable|opmode\s+disable)\b",
            low_body,
        ) or re.search(r"(?i)\bset\s+opmode\s+(?:mode=)?disable\b", low_body):
            state.add(
                "intent_firewall_disable", "defense_disrupt", 0.38,
                f"通过 netsh 关闭 Windows 防火墙：{_sanitize_excerpt(body, 70)}",
                command=raw, line=line, decoded=decoded,
            )
        return
    if cmd in ("wevtutil", "wevtutil.exe"):
        if (args and args[0].lower() in ("cl", "clear-log")) or "clear-log" in joined:
            state.eventlog_clears += 1
            weight = 0.42 if state.eventlog_clears >= 2 else 0.36
            state.add(
                "intent_eventlog_wipe", "defense_disrupt", weight,
                f"清除 Windows 事件日志（wevtutil {_sanitize_excerpt(' '.join(args[:2]), 40)}）",
                command=raw, line=line, decoded=decoded,
            )
        return
    if cmd in ("manage-bde", "manage-bde.exe"):
        if re.search(r"(?i)(?:^|\s)-(?:off|disable|o)\b", joined):
            state.add(
                "intent_bitlocker_disable", "defense_disrupt", 0.38,
                f"关闭/解密 BitLocker 磁盘加密：{_sanitize_excerpt(body, 70)}",
                command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "fsutil":
        if "deletejournal" in joined or "setzerodata" in joined:
            state.add(
                "intent_fsutil_forensics_wipe", "defense_disrupt", 0.36,
                f"fsutil 删除 USN 日志/清零文件数据（反取证）：{_sanitize_excerpt(body, 60)}",
                command=raw, line=line, decoded=decoded,
            )
        return
    if cmd in ("icacls", "takeown"):
        targets = [
            a for a in args
            if not a.startswith(("/", "-")) and not re.match(r"(?i)^\*?s-1-\d+", a)
        ]
        critical_targets = [t for t in targets if _is_critical_system_path(t)]
        if critical_targets:
            if cmd == "takeown":
                state.add(
                    "intent_acl_system_tamper", "defense_disrupt", 0.36,
                    f"takeown 接管关键系统/安全目录所有权：{_sanitize_excerpt(critical_targets[0], 60)}",
                    command=raw, line=line, decoded=decoded,
                )
            elif re.search(
                r"(?i)/(?:grant|setowner)\b|\b(?:everyone|\*?s-1-1-0|"
                r"authenticated users|builtin\\users)\b",
                " ".join(args),
            ):
                state.add(
                    "intent_acl_system_tamper", "defense_disrupt", 0.36,
                    f"icacls 放宽关键系统/安全目录 ACL 权限：{_sanitize_excerpt(body, 70)}",
                    command=raw, line=line, decoded=decoded,
                )
            else:
                state.add(
                    "intent_acl_system_query", "persistence", 0.12,
                    f"icacls 修改关键系统目录 ACL（需结合上下文）：{_sanitize_excerpt(body, 60)}",
                    role="support", command=raw, line=line, decoded=decoded,
                )
        elif cmd == "icacls" and re.search(r"(?i)/deny\s+everyone\b", joined):
            state.add(
                "intent_acl_deny_everyone", "ransom_behavior", 0.16,
                "拒绝 Everyone 访问权限（icacls /deny，勒索/破坏常见前置）",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "schtasks":
        task_action = args[0].lower() if args else ""
        tr_value = ""
        for i, a in enumerate(args):
            if a.lower() in ("/tr", "-tr") and i + 1 < len(args):
                tr_value = args[i + 1]
                break
        security_task = any(tok in joined for tok in (
            "defender", "antimalware", "securityhealth", "sense",
            "mpcmdrun", "windows update", "wuauserv", "windefend",
        ))
        if task_action in ("/delete", "-delete", "/change", "-change") and security_task:
            if "/delete" in joined or "/disable" in joined or "disabled" in joined or "-delete" in joined:
                state.add(
                    "intent_schtasks_security_disable", "defense_disrupt", 0.38,
                    f"删除/禁用安全或更新相关计划任务：{_sanitize_excerpt(body, 70)}",
                    command=raw, line=line, decoded=decoded,
                )
            return
        if task_action in ("/create", "-create"):
            tr_low = tr_value.lower()
            tr_parts = _split_args(tr_value) if tr_value else []
            tr_exe = tr_parts[0] if tr_parts else ""
            tr_arg = " ".join(tr_parts[1:]) if len(tr_parts) > 1 else ""
            suspicious_payload = bool(
                tr_value and _scheduled_task_action_suspicious(tr_exe, tr_arg)
            ) or bool(
                re.search(r"(?i)(?:^|\s)-(?:enc|encodedcommand|e)\s+\S", tr_low)
                or re.search(r"(?i)-windowstyle\s+hidden\b|\s-w\s+hidden\b", tr_low)
            )
            if suspicious_payload:
                state.add(
                    "intent_persist_schtasks_payload", "persistence", 0.32,
                    f"创建指向可疑命令载荷的计划任务持久化：{_sanitize_excerpt(tr_value or body, 70)}",
                    command=raw, line=line, decoded=decoded,
                )
            elif security_task:
                state.add(
                    "intent_persist_schtasks_security", "persistence", 0.20,
                    f"创建安全/更新相关计划任务（需结合上下文）：{_sanitize_excerpt(body, 70)}",
                    role="support", command=raw, line=line, decoded=decoded,
                )
            elif re.search(r"(?i)/sc\s+(onlogon|onstart|onidle)\b", joined):
                writes_system = re.search(
                    r"(?i)(\\windows\\|%systemdrive%|%windir%|\\system32\\)", joined,
                )
                state.add(
                    "intent_persist_schtasks", "persistence",
                    0.30 if writes_system else 0.20,
                    f"创建登录/开机自启计划任务：{_sanitize_excerpt(body, 70)}",
                    command=raw, line=line, decoded=decoded,
                )
            # 计划任务 /tr 里携带 powershell -enc / cmd /c 载荷时继续解析内层命令
            if (
                tr_value
                and suspicious_payload
                and state.depth < _MAX_DEPTH
                and re.search(r"(?i)\b(?:powershell|pwsh|cmd(?:\.exe)?)\b", tr_value)
            ):
                before = set(state.findings)
                state.depth += 1
                try:
                    if re.search(r"(?i)\b(?:powershell|pwsh)\b", tr_value):
                        _handle_powershell_invocation(tr_value, state, line, raw, decoded)
                    else:
                        _scan_batch_line(tr_value, state, line, 1, decoded=decoded)
                finally:
                    state.depth -= 1
                new_ids = set(state.findings) - before
                if any(state.findings[n].role == "primary" for n in new_ids):
                    state.add(
                        "intent_schtasks_payload_exec", "persistence", 0.12,
                        "计划任务命令载荷内命中危险脚本行为",
                        role="support", command=raw, line=line, decoded=decoded,
                    )
        return
    if cmd in ("powershell", "pwsh"):
        # 命令主体已在调用方处理；这里兜底处理直接写成命令的 powershell
        _handle_powershell_invocation(body, state, line, raw, decoded)
        return

    # ---------------- 恢复 / 电源策略 ----------------
    if cmd == "reagentc":
        if "/disable" in joined:
            state.add(
                "intent_recovery_disable", "system_wipe", 0.16,
                "禁用 Windows 恢复环境（reagentc /disable）",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "powercfg":
        if "-delete" in joined or "/delete" in joined:
            state.add(
                "intent_power_scheme_delete", "disruptive", 0.10,
                "删除电源方案（需结合上下文）",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return


def _match_net_command(
    body: str,
    args: list[str],
    raw: str,
    state: _State,
    line: int,
    *,
    decoded: bool,
) -> None:
    if not args:
        return
    sub = args[0].lower()
    joined = " ".join(args).lower()
    if sub == "stop":
        svc = args[1] if len(args) > 1 else ""
        if svc and _is_security_service(svc):
            state.add(
                "intent_av_service_disable", "av_disarm", 0.42,
                f"停止安全软件服务：{_sanitize_excerpt(svc, 50)}（net stop）",
                command=raw, line=line, decoded=decoded,
            )
        elif svc.lower() in ("eventlog", "winmgmt", "wuauserv", "bits", "mpssvc", "sharedaccess"):
            state.add(
                "intent_system_service_disable", "defense_disrupt", 0.18,
                f"停止系统更新/日志/防火墙相关服务：{_sanitize_excerpt(svc, 50)}",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return
    if sub == "user":
        # net user                 -> 列出用户
        # net user name            -> 查看用户
        # net user name pass [/add] [/active:yes|no] [/domain]
        if len(args) <= 1:
            return
        name = args[1].strip("\"'").lower()
        rest = args[2:]
        low_rest = [a.lower() for a in rest]
        if "/add" in low_rest:
            state.add(
                "intent_account_add", "account_add", 0.14,
                f"创建本地账户：{_sanitize_excerpt(args[1], 40)}（net user /add）",
                command=raw, line=line, decoded=decoded,
            )
            return
        if "/active:yes" in low_rest or "/active:yes" in joined:
            weight = 0.22 if name == "guest" else 0.16
            state.add(
                "intent_account_enable", "account_tamper", weight,
                f"启用本地账户：{_sanitize_excerpt(args[1], 40)}（net user /active:yes）",
                command=raw, line=line, decoded=decoded,
            )
            return
        if "/active:no" in low_rest or "/active:no" in joined:
            weight = 0.20 if name in ("administrator", "admin") else 0.10
            if name in ("administrator", "admin"):
                state.add(
                    "intent_account_disable_admin", "account_tamper", weight,
                    "禁用内置管理员账户（net user Administrator /active:no）",
                    command=raw, line=line, decoded=decoded,
                )
            return
        if len(rest) >= 1 and not rest[0].startswith("/"):
            # net user name password -> 修改密码（普通运维常见，仅弱支持）
            state.add(
                "intent_account_password", "account_tamper", 0.08,
                "修改本地账户密码（需结合上下文）：" + _sanitize_excerpt(args[1], 40),
                role="support", command=raw, line=line, decoded=decoded,
            )
        return
    if sub == "localgroup":
        if len(args) < 2:
            return
        group = args[1].strip("\"'").lower()
        if "/add" in [a.lower() for a in args[2:]] and group in (
            "administrators", "administradores", "administrator", "admin",
        ):
            member = args[2] if len(args) > 2 else ""
            state.add(
                "intent_account_elevate", "account_elevate", 0.30,
                f"将账户加入管理员组：{_sanitize_excerpt(member, 40)}（net localgroup administrators /add）",
                command=raw, line=line, decoded=decoded,
            )
        return


def _handle_echo_segment(
    body: str,
    state: _State,
    line: int,
    depth: int,
    *,
    decoded: bool = False,
) -> bool:
    """处理 echo：只分析重定向到脚本文件或管道给 cmd 的情况，普通回显返回 True 跳过。"""
    m = re.match(r"(?is)^@?echo(?:\s+|\.|:)?(.*)$", body)
    if not m:
        return False
    rest = m.group(1)
    # 找未加引号的重定向 > / >>
    redirect_target = ""
    echo_text = rest
    q = False
    for i, ch in enumerate(rest):
        if ch == '"':
            q = not q
        elif ch == ">" and not q:
            j = i + 1
            if j < len(rest) and rest[j] == ">":
                j += 1
            target = rest[j:].strip().strip('"')
            redirect_target = target
            echo_text = rest[:i].rstrip()
            break
    if redirect_target:
        low_t = redirect_target.lower()
        if re.search(r"\.(?:bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|reg)$", low_t):
            before = set(state.findings)
            inner = echo_text.strip()
            if inner:
                if depth < _MAX_DEPTH:
                    if _guess_kind(inner) in ("ps1", "hta"):
                        _scan_powershell(inner, state, line, depth + 1, decoded=decoded)
                    else:
                        _scan_batch_line(inner, state, line, depth + 1, decoded=decoded)
            new_ids = set(state.findings) - before
            if any(state.findings[n].role == "primary" for n in new_ids):
                state.add(
                    "intent_generated_payload", "generated_payload", 0.10,
                    f"通过 echo 重定向生成脚本载荷：{_sanitize_excerpt(redirect_target, 50)}",
                    role="support", command=body, line=line,
                )
            if re.search(r"\.(?:bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta)$", low_t) and inner:
                expanded_target = _expand_batch_vars(
                    redirect_target.strip().strip("\"'"), state
                )
                norm_target = _normalize_target(expanded_target)
                if norm_target:
                    lines = state.generated_scripts.setdefault(norm_target, [])
                    if len(lines) < 80 and len(inner) <= 4096:
                        lines.append(_expand_batch_vars(inner, state))
        return True
    return True


def _generated_helper_probe(state: _State, target: str) -> _State | None:
    """按真实脚本类型重新分析 echo 生成的辅助脚本；无记录返回 None。"""
    norm = _normalize_target(target)
    lines = state.generated_scripts.get(norm)
    if not lines:
        return None
    text = "\n".join(lines)
    if not text.strip() or len(text) > 64 * 1024:
        return None
    probe = _State()
    try:
        low = norm.lower()
        if low.endswith((".vbs", ".vbe", ".js", ".jse")):
            _scan_vbs(text, probe)
        elif low.endswith(".ps1"):
            _scan_powershell(text, probe)
        elif low.endswith((".wsf", ".hta")):
            _scan_vbs(text, probe)
            _scan_powershell(text, probe)
        else:
            _scan_batch(text, probe)
    except Exception:  # noqa: BLE001 - 辅助脚本复核失败时按不可信处理
        return None
    return probe


# ---------------------------------------------------------------------------
# 批处理解析
# ---------------------------------------------------------------------------

def _bounded_expand(pattern: re.Pattern[str], repl, text: str, state: _State) -> str:
    """Limit work before joining substitutions, not after allocating the result."""
    if state.expansion_left <= 0:
        return text
    left = min(state.expansion_left, max(0, _MAX_PS_VAR_CHARS * 4 - len(text)))

    def bounded(match: re.Match[str]) -> str:
        nonlocal left
        if left <= 0:
            return match.group(0)
        value = repl(match)
        if value == match.group(0):
            return value
        cost = max(1, len(value))
        if cost > left:
            left = 0
            return match.group(0)
        left -= cost
        state.expansion_left -= cost
        return value

    return pattern.sub(bounded, text) if left else text


_PERCENT_VAR = re.compile(r"%([^%]+)%")
_BANG_VAR = re.compile(r"!([A-Za-z_][A-Za-z0-9_]*)!")


def _expand_batch_vars(text: str, state: _State) -> str:
    if "%" not in text and "!" not in text:
        return text

    def repl_percent(m: re.Match[str]) -> str:
        inner = m.group(1)
        # %var:~start[,len]%
        sub = re.match(r"^([^:]+):~(-?\d+)(?:,(-?\d+))?$", inner)
        if sub:
            name, start_s, len_s = sub.group(1).lower(), sub.group(2), sub.group(3)
            val = state.vars.get(name)
            if val is None:
                return m.group(0)
            try:
                start = int(start_s)
                if start < 0:
                    start = max(len(val) + start, 0)
                if len_s is None:
                    return val[start:]
                length = int(len_s)
                if length < 0:
                    end = len(val) + length
                    return val[start:end] if end > start else ""
                return val[start:start + length]
            except Exception:
                return m.group(0)
        # %var:old=new%
        sub2 = re.match(r"^([^:]+):([^=]+)=(.*)$", inner, flags=re.S)
        if sub2:
            name, old, new = sub2.group(1).lower(), sub2.group(2), sub2.group(3)
            val = state.vars.get(name)
            if val is None:
                return m.group(0)
            if len(val) + val.count(old) * (len(new) - len(old)) > _MAX_PS_VAR_CHARS:
                return m.group(0)
            return val.replace(old, new)
        name = inner.lower()
        val = state.vars.get(name)
        if val is not None:
            return val
        return m.group(0)

    def repl_bang(m: re.Match[str]) -> str:
        name = m.group(1).lower()
        val = state.vars.get(name)
        if val is not None:
            return val
        return m.group(0)

    out = text
    for _ in range(3):
        nxt = _bounded_expand(_PERCENT_VAR, repl_percent, out, state)
        nxt = _bounded_expand(_BANG_VAR, repl_bang, nxt, state)
        if nxt == out:
            break
        out = nxt
    return out


def _has_unquoted_separator(text: str) -> bool:
    quote = ""
    for ch in text:
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch in "&|":
            return True
    return False


def _scan_for_command_substitutions(
    loop_expr: str,
    state: _State,
    line: int,
    depth: int,
    *,
    decoded: bool = False,
) -> None:
    """for /f 的 in ('cmd') / in (`cmd`) 会执行命令；递归分析内嵌命令。"""
    if depth >= _MAX_DEPTH:
        return
    for m in re.finditer(r"`([^`\r\n]+)`|'([^'\r\n]+)'", loop_expr):
        inner = (m.group(1) or m.group(2) or "").strip()
        if not inner:
            continue
        low_inner = inner.lower()
        if re.match(r"^(?:@)?(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b", low_inner):
            _handle_powershell_invocation(inner, state, line, inner, decoded)
        elif re.match(r"^(?:@)?(?:cmd(?:\.exe)?)\s+/[ck]\b", low_inner):
            _scan_batch_line(inner, state, line, depth + 1, decoded=decoded)
        else:
            _scan_batch_line(inner, state, line, depth + 1, decoded=decoded)


def _substitute_for_literal(
    loop_expr: str, loop_targets: list[str], inner_cmd: str
) -> str:
    """for /f %%a in ("command") do %%a：把字面量集合代入循环变量后再扫描。"""
    stripped = loop_expr.strip()
    if len(loop_targets) != 1 or not (
        len(stripped) >= 2 and stripped[0] == stripped[-1] == '"'
    ):
        return inner_cmd
    m_var = re.search(r"%%([A-Za-z])", inner_cmd)
    if not m_var:
        return inner_cmd
    lit = loop_targets[0]
    return re.sub(
        re.escape("%%" + m_var.group(1)),
        lambda _m: lit,
        inner_cmd,
        flags=re.I,
    )


_BATCH_HARMLESS_BUILTINS = frozenset({
    "echo", "echo.", "set", "setlocal", "endlocal", "call", "goto", "if", "for",
    "title", "color", "pause", "exit", "rem", "shift", "pushd", "popd",
})


def _batch_variable_command_tactic(command_token: str, expanded_token: str) -> str | None:
    """判定变量构造的“命令词”是否属于混淆，而不是正常的参数/路径变量。

    仅当变量实际承担命令词且出现以下情况才算混淆：延迟展开 !var!、子串截取
    %var:~a,b%、多变量相邻拼接 %a%%b%、或单变量展开后包含空白/分隔符/整条命令；
    单纯 %EXE_PATH% 这种路径或单 token 可执行名不计。
    """
    raw = command_token.strip().strip("\"'")
    if not raw or ("%" not in raw and "!" not in raw):
        return None
    expanded = expanded_token.strip().strip("\"'")
    first = expanded.split(None, 1)[0] if expanded else ""
    base = _basename_command(first.lower()) if first else ""
    literal = re.sub(r"%[^%]+%|![^!]+!|%~?[a-z]+", "", raw.lower()).strip("\"'")
    if base in _BATCH_HARMLESS_BUILTINS or literal in _BATCH_HARMLESS_BUILTINS:
        return None
    if re.search(r"[\\/]", raw):
        return None
    if "!" in raw:
        return "delayed_expansion"
    if ":~" in raw or re.search(r"%[^%]+:[^=]+=", raw):
        return "batch_substring"
    refs = re.findall(r"%[^%]+%", raw)
    if not refs:
        return None
    if len(refs) > 1:
        return "variable_built_command"
    if re.search(r"[\s&|<>]", expanded):
        return "variable_built_command"
    if raw != refs[0]:
        return "variable_built_command"
    return None


def _process_batch_segment(
    body: str,
    state: _State,
    line: int,
    depth: int,
    *,
    decoded: bool = False,
) -> None:
    body = body.strip()
    if not body:
        return
    body = body.lstrip("@").strip()
    if not body:
        return
    low = body.lower()
    if body.startswith("::") or low.startswith("rem ") or low == "rem" or low.startswith("rem\t") or low.startswith("rem."):
        return
    if body.startswith(":"):
        return
    # echo 必须在变量展开前判断（未定义变量会被 echo 原样输出）
    if re.match(r"(?is)^@?echo(?:\s|\.|:|$)", body):
        _handle_echo_segment(body, state, line, depth, decoded=decoded)
        return
    if re.match(r"(?is)^@?setlocal\b", body):
        if "enabledelayedexpansion" in low:
            state.delayed = True
        return
    if re.match(r"(?is)^@?endlocal\b", body):
        return
    # set 赋值（顺序执行，供同行后续段展开）
    m_set = re.match(r"""(?is)^@?set\s+(?:"([^"=\r\n]+)=(.*?)"|([^=\s"&|]+)=(.*))$""", body)
    if m_set:
        name = (m_set.group(1) or m_set.group(3) or "").strip().lower()
        value = (m_set.group(2) if m_set.group(1) is not None else m_set.group(4)) or ""
        value = value.rstrip("\r\n").strip()
        if value.endswith('"') and m_set.group(1) is None:
            value = value[:-1]
        if name and (name in state.vars or len(state.vars) < 256):
            expanded = _expand_batch_vars(value, state)
            if expanded and len(expanded) <= _MAX_PS_VAR_CHARS:
                state.vars[name] = expanded
            else:
                state.vars.pop(name, None)
        return
    if re.match(r"(?is)^@?set\s+/p\b", body):
        return
    if re.match(r"(?is)^@?set\b", body):
        return
    if re.match(r"(?is)^@?(?:title|color|cls|pause|exit|ver|vol|mode)\b", body):
        return
    # 变量展开
    before_expand = body
    body = _expand_batch_vars(body, state).strip()
    if body != before_expand and state.vars:
        # 命令词由变量拼出：只有命令本身确实由变量构造才算混淆；
        # 仅参数展开（如 WSCRIPT.EXE %TMPFILE%、!version! 比较）及普通路径变量
        # 属于正常批处理用法，不标记混淆。
        before_tokens = before_expand.lstrip("@").strip().split(None, 2)
        command_token = before_tokens[0] if before_tokens else ""
        if command_token.lower() == "call" and len(before_tokens) > 1:
            command_token = before_tokens[1]
        if command_token and ("%" in command_token or "!" in command_token):
            expanded_token = _expand_batch_vars(command_token, state).strip()
            tactic = _batch_variable_command_tactic(command_token, expanded_token)
            if tactic:
                state.obfuscated = True
                state.obfuscation_tactics.add(tactic)
        # 变量值中若展开出 & / |，继续按批处理命令拆分（深度受限）
        if _has_unquoted_separator(body) and depth < _MAX_DEPTH:
            _scan_batch_line(body, state, line, depth + 1, decoded=decoded)
            return
    body = body.lstrip("@").strip()
    if not body:
        return
    low = body.lower()
    # 剥离常见壳层
    for _ in range(4):
        # for /d %%i in (C:\Windows\*) do rd /s /q "%%i"：循环目标直接是关键目录
        m_for = re.match(r"(?is)^for\b.*?\bin\s*\(([^)]*)\)\s*do\s+(.*)$", body)
        if m_for:
            loop_expr = m_for.group(1)
            loop_targets = _split_args(loop_expr)
            inner_cmd = m_for.group(2).strip()
            orig_inner_cmd = inner_cmd
            inner_cmd = _substitute_for_literal(loop_expr, loop_targets, inner_cmd)
            _scan_for_command_substitutions(loop_expr, state, line, depth, decoded=decoded)
            if re.search(r"(?i)\b(?:rd|rmdir|del|erase|remove-item|format|diskpart)\b", inner_cmd):
                for target in loop_targets:
                    tkind = _delete_target_kind(target)
                    if tkind:
                        state.add(
                            "intent_boot_file_delete" if tkind == "boot_sabotage" else "intent_system_wipe",
                            tkind, 0.46,
                            f"通过 for 循环递归删除关键目录：{_sanitize_excerpt(target, 60)}",
                            command=body, line=line, decoded=decoded,
                        )
            if inner_cmd:
                body = inner_cmd.lstrip("@")
                low = body.lower()
                continue
        m = re.match(r"(?is)^if\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+\S+|defined\s+\S+|errorlevel\s+-\d+|errorlevel\s+\d+|(?:\"[^\"]*\"|[^\s=]+)\s*==\s*(?:\"[^\"]*\"|[^\s]+))\s+(.*)$", body)
        if m and m.group(1).strip():
            body = m.group(1).strip().lstrip("@")
            continue
        m = re.match(r"(?is)^for\b.*?\bdo\s+(.*)$", body)
        if m and m.group(1).strip():
            body = m.group(1).strip().lstrip("@")
            continue
        m = re.match(r"(?is)^call\s+(.*)$", body)
        if m:
            inner = m.group(1).strip()
            if inner.startswith(":"):
                return
            body = inner.lstrip("@")
            continue
        break
    if not body:
        return
    low = body.lower()
    # start 前缀
    if re.match(r"(?is)^start\b", body):
        rest = body[5:].strip()
        # 选项与窗口标题可能以任意顺序出现；最多剥 4 层
        for _ in range(4):
            if rest.startswith("/"):
                parts = rest.split(None, 1)
                rest = parts[1].strip() if len(parts) > 1 else ""
                continue
            if rest.startswith('""'):
                rest = rest[2:].strip()
                continue
            if rest.startswith('"'):
                end = rest.find('"', 1)
                if end != -1:
                    first_quoted = rest[1:end]
                    after = rest[end + 1:].strip()
                    # 只有后面还有命令且首引号不像可执行路径时才当窗口标题
                    if after and not _path_looks_executable(first_quoted):
                        rest = after
                        continue
            break
        if not rest:
            return
        if re.match(r"(?is)^(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)\b", rest):
            if depth < _MAX_DEPTH:
                _process_batch_segment(rest, state, line, depth + 1, decoded=decoded)
            return
        # start 直接启动可执行文件：跟踪用户可写路径
        first = _split_args(rest)[0] if rest else ""
        if first and _is_user_writable_path(first) and _path_looks_executable(first):
            state.has_exec_user_path = True
            state.add(
                "intent_exec_user_path", "exec_user_path", 0.20,
                f"从用户可写目录启动可执行文件/脚本：{_sanitize_excerpt(first, 60)}",
                command=body, line=line,
            )
        body = rest
        low = body.lower()
    # 普通命令
    parts = body.split(None, 1)
    if not parts:
        return
    cmd = _basename_command(parts[0])
    rest = parts[1] if len(parts) > 1 else ""
    # cmd /c 递归（含 full path / %comspec%）
    if cmd in ("cmd", "%comspec%", "!comspec!"):
        m_c = re.search(r"(?i)(?:^|\s)/[ck]\s+(.*)$", rest)
        if m_c and depth < _MAX_DEPTH:
            inner = m_c.group(1).strip()
            if len(inner) >= 2 and inner[0] == inner[-1] == '"':
                inner = inner[1:-1]
            _scan_batch_line(inner, state, line, depth + 1, decoded=decoded)
        return
    # powershell 调用（含 full path）
    if cmd in ("powershell", "pwsh"):
        _handle_powershell_invocation(body, state, line, body, decoded, depth=depth)
        return
    args = _split_args(rest)
    _match_batch_command(cmd, body, args, body, state, line, syntax="bat", decoded=decoded)


def _batch_segment_downloads(seg: str) -> bool:
    """判断批处理管道左段是否从远程下载内容（用于识别 curl URL | powershell）。"""
    if not _URL_RE.search(seg):
        return False
    return bool(re.search(
        r"(?i)\b(?:curl|wget|certutil|bitsadmin|iwr|irm|invoke-webrequest|"
        r"invoke-restmethod|start-bitstransfer|downloadstring|downloadfile)\b",
        seg,
    ))


def _scan_mshta_inline(
    body: str,
    state: _State,
    line_no: int,
    raw: str,
    decoded: bool,
) -> None:
    """解析 mshta vbscript:/javascript: 内联脚本并送入宿主脚本意图分析。"""
    m = re.search(r"(?i)\b(vbscript|javascript|jscript)\s*:\s*(.*)$", body, re.S)
    if not m:
        return
    if state.depth >= _MAX_DEPTH:
        return
    scheme = m.group(1).lower()
    is_js = scheme in ("javascript", "jscript")
    script = m.group(2).strip()
    if len(script) >= 2 and script[0] == script[-1] and script[0] in "\"'":
        script = script[1:-1]
    script = html.unescape(_host_pct_decode(script))
    if not script.strip():
        return
    candidates = [script]
    m_ex = re.match(
        r"(?is)^(?:call\s+)?(?:execute|executeglobal)\s*\((.*)\)\s*;?$", script.strip()
    )
    if m_ex:
        inner = _eval_host_expr(m_ex.group(1), {}, is_js=is_js)
        if inner and inner.strip() and inner != script:
            candidates.append(inner)
    before = set(state.findings)
    state.depth += 1
    try:
        for cand in candidates:
            _scan_vbs(cand, state, line_no, state.depth)
    finally:
        state.depth -= 1
    new_ids = set(state.findings) - before
    if any(state.findings[n].role == "primary" for n in new_ids):
        state.has_inline_exec = True
        state.obfuscated = True
        state.obfuscation_tactics.add("mshta_inline")
        state.add(
            "intent_inline_exec", "obfuscated", 0.18,
            "通过 mshta 内联脚本实时执行重建后的命令",
            command=raw, line=line_no, decoded=decoded,
        )


def _scan_batch_line(
    line: str, state: _State, line_no: int, depth: int, *, decoded: bool = False
) -> None:
    if not line.strip():
        return
    if "^" in line:
        if re.search(r"\^[A-Za-z]", line):
            state.obfuscated = True
            state.obfuscation_tactics.add("caret_escape")
        line = line.replace("^", "")
        if not line.strip():
            return
    # for 循环必须在按括号拆分之前识别，否则 in (C:\Windows\*) 会被拆碎
    m_for = re.match(r"(?is)^\s*@?for\b.*?\bin\s*\(([^)]*)\)\s*do\s+(.*)$", line)
    if m_for and depth < _MAX_DEPTH:
        loop_expr = m_for.group(1)
        loop_targets = _split_args(loop_expr)
        inner_cmd = m_for.group(2).strip()
        orig_inner_cmd = inner_cmd
        inner_cmd = _substitute_for_literal(loop_expr, loop_targets, inner_cmd)
        literal_substituted = inner_cmd != orig_inner_cmd
        _scan_for_command_substitutions(loop_expr, state, line_no, depth, decoded=decoded)
        if re.search(r"(?i)\b(?:rd|rmdir|del|erase|remove-item|format|diskpart)\b", inner_cmd):
            for target in loop_targets:
                tkind = _delete_target_kind(target)
                if tkind:
                    state.add(
                        "intent_boot_file_delete" if tkind == "boot_sabotage" else "intent_system_wipe",
                        tkind, 0.46,
                        f"通过 for 循环递归删除关键目录：{_sanitize_excerpt(target, 60)}",
                        command=line, line=line_no, decoded=decoded,
                    )
        if inner_cmd:
            before_inner = set(state.findings)
            _scan_batch_line(inner_cmd, state, line_no, depth + 1, decoded=decoded)
            # for 字面量代入本身是常见版本号/字符串解析；只有代入后确实产生
            # 高风险主证据时才作为混淆加分，避免正常 for /f 版本比较误报。
            if literal_substituted and any(
                state.findings[n].role == "primary" and state.findings[n].weight >= 0.15
                for n in set(state.findings) - before_inner
            ):
                state.obfuscated = True
                state.obfuscation_tactics.add("batch_for_literal")
        return
    # mshta 的 vbscript:/javascript: 内联参数常含括号、引号，必须在按括号拆命令前先解析
    if depth < _MAX_DEPTH and re.search(
        r"(?i)\bmshta(?:\.exe)?\b.*?\b(?:vbscript|javascript|jscript)\s*:", line
    ):
        _scan_mshta_inline(line, state, line_no, line, decoded)
    # 纯 echo 行（含重定向生成脚本）里的 CreateObject("...") 等括号不是命令分组，
    # 必须在按括号拆分前整体处理，否则生成脚本的首行会被拆碎漏记。
    stripped_echo = line.strip()
    if (re.match(r"(?is)^@?echo(?:\s|\.|:|$)", stripped_echo)
            and not _has_unquoted_separator(stripped_echo)):
        _handle_echo_segment(stripped_echo, state, line_no, depth, decoded=decoded)
        return
    # 拆分 & && || | ( )，记录前导分隔符
    segments = _split_outside_quotes(line, "&|()")
    pending_echo: str | None = None
    prev_seg = ""
    for seg, sep in segments:
        seg = seg.strip()
        if not seg:
            continue
        if sep == "|" and pending_echo is not None:
            # echo <text> | cmd / powershell -> 把左值当命令执行
            first = _split_args(seg)[0] if seg else ""
            first_cmd = _basename_command(first) if first else ""
            if first_cmd in ("cmd", "powershell", "pwsh"):
                if depth < _MAX_DEPTH:
                    if first_cmd == "cmd":
                        _scan_batch_line(pending_echo, state, line_no, depth + 1, decoded=decoded)
                    else:
                        _scan_powershell(pending_echo, state, line_no, depth + 1, decoded=decoded)
        elif sep == "|" and _batch_segment_downloads(prev_seg):
            # curl/wget URL | powershell - / cmd：下载内容直接管道执行
            first = _split_args(seg)[0] if seg else ""
            first_cmd = _basename_command(first) if first else ""
            if first_cmd in ("powershell", "pwsh", "cmd", "iex", "invoke-expression"):
                state.has_inline_exec = True
                state.obfuscated = True
                state.obfuscation_tactics.add("pipe_to_shell")
                state.add(
                    "intent_inline_exec", "obfuscated", 0.18,
                    "管道将远程下载内容交给命令解释器执行（下载执行链）",
                    command=line, line=line_no, decoded=decoded,
                )
        pending_echo = None
        _process_batch_segment(seg, state, line_no, depth, decoded=decoded)
        # 记录 echo 文本用于管道给 cmd 的情况
        m = re.match(r"(?is)^@?echo(?:\s+|\.)?(.*)$", seg)
        if m:
            pending_echo = m.group(1).strip()
        prev_seg = seg
    # 管道给 cmd 时右段已在上面处理；普通管道忽略


def _scan_batch(
    text: str, state: _State, base_line: int = 0, depth: int = 0, *, decoded: bool = False
) -> None:
    if depth > _MAX_DEPTH:
        return
    # 续行符 ^ + 换行合并
    text = re.sub(r"\^\r?\n", "", text)
    # 去掉 ^ 转义（保留记录用于混淆加分）
    if "^" in text:
        if re.search(r"\^[A-Za-z]", text):
            state.obfuscated = True
            state.obfuscation_tactics.add("caret_escape")
        text = text.replace("^", "")
    if "<#" in text and "#>" in text:
        text = re.sub(r"<#.*?#>", "", text, flags=re.S)
    for idx, line in enumerate(text.splitlines()):
        if not line.strip():
            continue
        _scan_batch_line(line, state, base_line + idx + 1, depth, decoded=decoded)


# ---------------------------------------------------------------------------
# PowerShell 解析
# ---------------------------------------------------------------------------

_PS_ALIASES = {
    "ri": "remove-item", "rm": "remove-item", "del": "remove-item",
    "erase": "remove-item", "rd": "remove-item", "rmdir": "remove-item",
    "iwr": "invoke-webrequest", "wget": "invoke-webrequest",
    "irm": "invoke-webrequest",
    "curl": "invoke-webrequest", "invoke-restmethod": "invoke-webrequest",
    "iex": "invoke-expression",
    "icm": "invoke-command",
    "spps": "stop-process",
    "spsv": "stop-service",
    "new-localuser": "new-localuser",
    "add-localgroupmember": "add-localgroupmember",
    "remove-localuser": "remove-localuser",
    "disable-localuser": "disable-localuser",
    "enable-localuser": "enable-localuser",
    "clear-disk": "clear-disk", "format-volume": "format-volume",
    "remove-partition": "remove-partition",
    "clear-eventlog": "clear-eventlog", "remove-eventlog": "clear-eventlog",
    "remove-ciminstance": "remove-ciminstance",
    "remove-wmiobject": "remove-wmiobject",
    "stop-service": "stop-service", "set-service": "set-service",
    "set-mppreference": "set-mppreference",
    "start-bitstransfer": "start-bitstransfer",
    "add-mppreference": "add-mppreference",
    "kill": "stop-process",
    "set-itemproperty": "set-itemproperty",
    "new-itemproperty": "new-itemproperty",
}


def _strip_ps_comment(line: str) -> str:
    quote = ""
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "#":
            return line[:i]
        i += 1
    return line


def _split_ps_statements(line: str) -> list[tuple[str, str]]:
    """按顶层分号/管道符拆分 PowerShell 语句；括号/花括号内（如字符流管道）不拆。"""
    out: list[tuple[str, str]] = []
    buf: list[str] = []
    quote = ""
    depth = 0
    sep = ""
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                if i + 1 < len(line) and line[i + 1] == quote:
                    buf.append(line[i + 1])
                    i += 2
                    continue
                quote = ""
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in "([{":
            depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
            i += 1
            continue
        if depth == 0 and ch in ";|":
            if buf:
                out.append(("".join(buf).strip(), sep))
                buf = []
            sep = ch
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf or not out:
        out.append(("".join(buf).strip(), sep))
    return out


def _has_download_indicator(text: str) -> bool:
    low = text.lower()
    if any(tok in low for tok in _DOWNLOAD_PATTERNS):
        return True
    return bool(_DOWNLOAD_ALIAS_RE.search(text))


_PS_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][\w:]*)\}|\$([A-Za-z_][\w:]*)")
_PS_CHAR_RE = re.compile(r"(?i)\[(?:system\.)?char\]\s*\(?\s*(0x[0-9a-f]+|\d+)\s*\)?")
_PS_CHAR_ARRAY_RE = re.compile(
    r"(?i)\[(?:system\.)?char\[\]\]\s*(?:@\s*)?\(\s*([0-9xXa-fA-F,\s]+)\s*\)"
)


def _expand_ps_vars(text: str, state: _State) -> str:
    if "$" not in text or not state.ps_vars:
        return text

    def repl(m: re.Match[str]) -> str:
        name = (m.group(1) or m.group(2) or "").lower()
        if ":" in name:
            return m.group(0)
        val = state.ps_vars.get(name)
        if val is None or val.startswith(("\ue000",)):
            return m.group(0)
        return val

    return _bounded_expand(_PS_VAR_REF_RE, repl, text, state)


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        quote = ""
        balanced = True
        for i, ch in enumerate(s):
            if quote:
                if ch == quote:
                    quote = ""
                continue
            if ch in "\"'":
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i != len(s) - 1:
                    balanced = False
                    break
        if not balanced or depth != 0:
            break
        s = s[1:-1].strip()
    return s


def _split_top_level(expr: str, sep: str) -> list[str]:
    out: list[str] = []
    buf: list[str] = []
    quote = ""
    depth = 0
    i = 0
    while i < len(expr):
        ch = expr[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == sep and depth == 0:
            out.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    out.append("".join(buf).strip())
    return out


def _ps_string_literal(expr: str, state: _State) -> str | None:
    s = expr.strip()
    if len(s) >= 2 and s[0] == s[-1] == "'":
        inner = s[1:-1]
        if "'" in inner.replace("''", ""):
            return None
        return inner.replace("''", "'")
    if len(s) >= 2 and s[0] == s[-1] == '"':
        inner = s[1:-1]
        if '"' in inner.replace('""', ""):
            return None
        return _expand_ps_vars(inner.replace('""', '"'), state)
    return None


def _decode_base64_text(blob: str, *, max_out: int = 128 * 1024) -> str:
    blob = blob.strip().replace("-", "+").replace("_", "/")
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
    except (binascii.Error, ValueError):
        return ""
    # 压缩载荷（gzip/deflate/raw deflate）先有限解压，防止解码炸弹
    try:
        if raw.startswith(b"\x1f\x8b"):
            raw = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, max_out + 1)
        elif raw[:1] == b"\x78":
            raw = zlib.decompressobj().decompress(raw, max_out + 1)
        elif len(raw) >= 4 and raw[0] & 0x06 and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            # PowerShell 中 DeflateStream 产生的原始 deflate 数据没有 zlib 头
            try:
                raw = zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw, max_out + 1)
            except Exception:
                pass
    except Exception:
        pass
    if not raw or len(raw) > max_out:
        return ""
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    sample = raw[:200]
    looks_utf16 = (
        raw.startswith((b"\xff\xfe", b"\xfe\xff"))
        or (len(sample) >= 4 and (
            sample[1::2].count(0) >= max(1, len(sample) // 8)
            or sample[0::2].count(0) >= max(1, len(sample) // 8)
        ))
    )
    encodings = (
        ("utf-16", "utf-16-le", "utf-8", "gb18030") if looks_utf16
        else ("utf-8", "gb18030", "utf-16", "utf-16-le")
    )
    for enc in encodings:
        try:
            cand = raw.decode(enc)
        except Exception:
            continue
        head = cand[:200]
        if cand and sum(ch.isprintable() or ch in "\r\n\t" for ch in head) / max(1, len(head)) > 0.85:
            return cand.lstrip("\ufeff")
    return ""


def _find_top_level_token(text: str, token: str) -> int:
    """返回顶层（引号/括号外）token 的起始位置，找不到返回 -1。"""
    quote = ""
    depth = 0
    i = 0
    low = text.lower()
    needle = token.lower()
    while i <= len(text) - len(token):
        ch = text[i]
        if quote:
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and low.startswith(needle, i):
            return i
        i += 1
    return -1


def _split_ps_method_call(expr: str) -> tuple[str, str, str] | None:
    """拆分顶层尾部的 .Method(args) 调用，返回 (receiver, method, args)。"""
    s = expr.strip().rstrip(";").strip()
    if not s.endswith(")"):
        return None
    quote = ""
    depth = 0
    i = 0
    while i < len(s):
        ch = s[i]
        if quote:
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "." and depth == 0:
            m_meth = re.match(r"\.\s*([A-Za-z_][\w]*)\s*\(", s[i:])
            if m_meth:
                open_idx = i + m_meth.end() - 1
                # 找到该调用的配对右括号，必须正好是表达式结尾
                local_depth = 0
                q2 = ""
                j = open_idx
                while j < len(s):
                    c2 = s[j]
                    if q2:
                        if c2 == q2:
                            q2 = ""
                    elif c2 in "\"'":
                        q2 = c2
                    elif c2 == "(":
                        local_depth += 1
                    elif c2 == ")":
                        local_depth -= 1
                        if local_depth == 0:
                            break
                    j += 1
                if j == len(s) - 1:
                    return s[:i].strip(), m_meth.group(1).lower(), s[open_idx + 1:-1]
        i += 1
    return None


def _find_matching_paren(text: str, open_idx: int) -> int:
    """从 text[open_idx] == '(' 开始找配对右括号，忽略引号内括号；找不到返回 -1。"""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "(":
        return -1
    depth = 0
    quote = ""
    i = open_idx
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == quote:
                if i + 1 < len(text) and text[i + 1] == quote:
                    i += 2
                    continue
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _extract_first_brace_block(text: str) -> str:
    """提取顶层第一个 { ... } 代码块内容（忽略引号内花括号）。"""
    start = text.find("{")
    if start < 0:
        return ""
    depth = 0
    quote = ""
    i = start
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == quote:
                if i + 1 < len(text) and text[i + 1] == quote:
                    i += 2
                    continue
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
        i += 1
    return ""


def _split_ps_top_level_semicolons(text: str) -> list[str]:
    """按顶层分号拆分 PowerShell 行，尊重引号与花括号/圆括号嵌套。"""
    parts: list[str] = []
    quote = ""
    brace = 0
    paren = 0
    start = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == quote:
                if i + 1 < len(text) and text[i + 1] == quote:
                    i += 2
                    continue
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == ";" and brace == 0 and paren == 0:
            parts.append(text[start:i])
            start = i + 1
        i += 1
    parts.append(text[start:])
    return parts


_PS_INT_TOKEN_RE = re.compile(
    r"\s*(?:(0[xX][0-9a-fA-F]+|\d+)|(-[A-Za-z]+)|([()+\-*/%]))"
)


def _eval_ps_int_expr(expr: str) -> int | None:
    """安全求值 PowerShell 整数运算（用于 [char] 算术、-bxor 等去混淆）。"""
    s = expr.strip()
    if not s or len(s) > 160:
        return None
    tokens: list[str] = []
    pos = 0
    while pos < len(s):
        m = _PS_INT_TOKEN_RE.match(s, pos)
        if not m:
            if s[pos:].strip() == "":
                break
            return None
        if m.group(1) is not None:
            tokens.append(m.group(1))
        elif m.group(2) is not None:
            tokens.append(m.group(2).lower())
        else:
            tokens.append(m.group(3))
        pos = m.end()
    if not tokens:
        return None
    idx = 0

    def peek() -> str | None:
        return tokens[idx] if idx < len(tokens) else None

    def take() -> str | None:
        nonlocal idx
        if idx >= len(tokens):
            return None
        tok = tokens[idx]
        idx += 1
        return tok

    def parse_bor() -> int:
        left = parse_bxor()
        while peek() == "-bor":
            take()
            left |= parse_bxor()
        return left

    def parse_bxor() -> int:
        left = parse_band()
        while peek() == "-bxor":
            take()
            left ^= parse_band()
        return left

    def parse_band() -> int:
        left = parse_shift()
        while peek() == "-band":
            take()
            left &= parse_shift()
        return left

    def parse_shift() -> int:
        left = parse_add()
        while peek() in ("-shl", "-shr"):
            op = take()
            right = parse_add()
            if right < 0 or right > 63:
                raise ValueError
            left = left << right if op == "-shl" else left >> right
        return left

    def parse_add() -> int:
        left = parse_mul()
        while peek() in ("+", "-"):
            op = take()
            right = parse_mul()
            left = left + right if op == "+" else left - right
        return left

    def parse_mul() -> int:
        left = parse_unary()
        while peek() in ("*", "/", "%"):
            op = take()
            right = parse_unary()
            if op == "*":
                left *= right
            elif right == 0:
                raise ZeroDivisionError
            elif op == "/":
                left = int(left / right)
            else:
                left %= right
        return left

    def parse_unary() -> int:
        tok = peek()
        if tok in ("+", "-", "-bnot"):
            take()
            val = parse_unary()
            if tok == "+":
                return val
            if tok == "-":
                return -val
            return ~val
        return parse_primary()

    def parse_primary() -> int:
        tok = take()
        if tok is None:
            raise ValueError
        if tok == "(":
            val = parse_bor()
            if take() != ")":
                raise ValueError
            return val
        if tok in ("+", "-", "*", "/", "%", ")"):
            raise ValueError
        if tok.startswith("-"):
            raise ValueError
        return int(tok, 0)

    try:
        result = parse_bor()
        if idx != len(tokens):
            return None
        return result
    except Exception:
        return None


def _replace_ps_char_casts(text: str, state: _State, depth: int) -> str:
    """把 [char](算术表达式) / [Convert]::ToChar(...) 静态替换为字符字面量。"""
    s = text
    pattern = re.compile(
        r"(?i)\[(?:system\.)?char\]\s*\(|\[(?:system\.)?convert\]::tochar\s*\("
    )
    search_from = 0
    for _ in range(64):
        m = pattern.search(s, search_from)
        if not m:
            break
        open_idx = m.end() - 1
        close_idx = _find_matching_paren(s, open_idx)
        if close_idx < 0:
            break
        inner = s[open_idx + 1:close_idx]
        ival = _eval_ps_int_expr(inner)
        if ival is None and inner.strip().startswith("$"):
            iv_text = _eval_ps_expr(inner.strip(), state, depth + 1)
            if iv_text is not None and re.fullmatch(r"-?(?:0[xX][0-9a-fA-F]+|\d+)", iv_text.strip()):
                ival = int(iv_text.strip(), 0)
        if ival is None or not 0 <= ival <= 0x10FFFF:
            search_from = close_idx + 1
            continue
        repl = "'" + chr(ival).replace("'", "''") + "'"
        s = s[:m.start()] + repl + s[close_idx + 1:]
        search_from = m.start() + len(repl)
    return s


def _eval_ps_byte_array(expr: str, state: _State, depth: int) -> bytes | None:
    s = _strip_outer_parens(expr.strip())
    m = re.match(r"(?is)^\[(?:system\.)?byte\[\]\]\s*(?:@\s*)?\((.*)\)$", s)
    if not m:
        return None
    out = bytearray()
    for part in _split_top_level(m.group(1), ","):
        part = part.strip()
        if not part:
            continue
        ival = _eval_ps_int_expr(part)
        if ival is None:
            vtxt = _eval_ps_expr(part, state, depth + 1)
            if vtxt is not None and re.fullmatch(r"-?(?:0[xX][0-9a-fA-F]+|\d+)", vtxt.strip()):
                ival = int(vtxt.strip(), 0)
        if ival is None or not 0 <= ival <= 255:
            return None
        out.append(ival)
    return bytes(out)


def _eval_ps_int_value(expr: str, state: _State, depth: int = 0) -> int | None:
    """求值索引/长度表达式：支持 $var.Length/$var.Count 与简单变量替换。"""
    s = _strip_outer_parens(expr.strip())
    if not s or len(s) > 200:
        return None
    if re.search(r"(?i)\$[A-Za-z_]\w*\s*\.\s*(?:length|count)\b", s):
        def _repl_len(m: re.Match[str]) -> str:
            val = state.ps_vars.get(m.group(1).lower())
            if val is None:
                return m.group(0)
            if val.startswith(_PS_ARRAY_MARK):
                payload = val[len(_PS_ARRAY_MARK):]
                n = len(payload.split(_PS_ARRAY_SEP)) if payload else 0
            else:
                n = len(val)
            return str(n)
        s = re.sub(
            r"(?i)\$([A-Za-z_]\w*)\s*\.\s*(?:length|count)\b", _repl_len, s
        )

    def _repl_num_var(m: re.Match[str]) -> str:
        val = state.ps_vars.get(m.group(1).lower())
        if val is not None and re.fullmatch(
            r"-?(?:0[xX][0-9a-fA-F]+|\d+)", val.strip()
        ):
            try:
                return str(int(val.strip(), 0))
            except ValueError:
                return m.group(0)
        return m.group(0)

    s = re.sub(r"\$([A-Za-z_]\w*)\b", _repl_num_var, s)
    if re.fullmatch(r"-?(?:0[xX][0-9a-fA-F]+|\d+)", s):
        try:
            return int(s, 0)
        except ValueError:
            return None
    iv = _eval_ps_int_expr(s)
    if iv is not None:
        return iv
    val = _eval_ps_expr(s, state, depth + 1)
    if val is not None and re.fullmatch(r"-?(?:0[xX][0-9a-fA-F]+|\d+)", val.strip()):
        try:
            return int(val.strip(), 0)
        except ValueError:
            return None
    return None


def _split_ps_index_suffix(expr: str) -> tuple[str, str] | None:
    """拆分尾部索引后缀（如 $a[0..2]、'abc'[1]），返回 (基表达式, 索引表达式)。"""
    s = expr.strip()
    if not s.endswith("]"):
        return None
    quote = ""
    stack: list[int] = []
    i = 0
    while i < len(s):
        ch = s[i]
        if quote:
            if ch == quote:
                if i + 1 < len(s) and s[i + 1] == quote:
                    i += 2
                    continue
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "[":
            stack.append(i)
        elif ch == "]":
            if not stack:
                return None
            st = stack.pop()
            if i == len(s) - 1 and not stack and st > 0:
                left = s[:st].strip()
                if left:
                    return left, s[st + 1:-1]
                return None
        i += 1
    return None


def _split_ps_dotdot(expr: str) -> tuple[str, str] | None:
    quote = ""
    depth = 0
    i = 0
    while i < len(expr) - 1:
        ch = expr[i]
        if quote:
            if ch == quote:
                if i + 1 < len(expr) and expr[i + 1] == quote:
                    i += 2
                    continue
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and expr.startswith("..", i):
            return expr[:i], expr[i + 2:]
        i += 1
    return None


def _eval_ps_indices(
    idx_expr: str, length: int, state: _State, depth: int
) -> list[int] | None:
    s = _strip_outer_parens(idx_expr.strip())
    if not s:
        return None
    out: list[int] = []
    parts = _split_top_level(s, ",")
    for part in parts:
        part = part.strip()
        if not part:
            continue
        dd = _split_ps_dotdot(part)
        if dd:
            start = _eval_ps_int_value(dd[0], state, depth)
            end = _eval_ps_int_value(dd[1], state, depth)
            if start is None or end is None:
                return None
            if abs(end - start) > 4096:
                return None
            step = 1 if end >= start else -1
            rng = range(start, end + step, step)
            for v in rng:
                idx = v if v >= 0 else length + v
                if 0 <= idx < length:
                    out.append(idx)
        else:
            v = _eval_ps_int_value(part, state, depth)
            if v is None:
                return None
            idx = v if v >= 0 else length + v
            if 0 <= idx < length:
                out.append(idx)
    return out


def _eval_ps_stream_source(expr: str, state: _State) -> str | None:
    """识别 IO.MemoryStream/GZipStream/StreamReader 构造，返回其源变量内容。"""
    if not re.search(
        r"(?i)\b(?:memorystream|gzipstream|deflatestream|bufferedstream|"
        r"streamreader|binaryreader)\b",
        expr,
    ):
        return None
    for m in re.finditer(r"\$([A-Za-z_]\w*)", expr):
        name = m.group(1).lower()
        if name in state.ps_vars:
            val = state.ps_vars[name]
            if val:
                return val
        if name in getattr(state, "ps_stream_vars", {}):
            val = state.ps_stream_vars[name]
            if val:
                return val
    return None


def _eval_ps_char_stream(s: str, state: _State, depth: int) -> str | None:
    """还原 `$s.ToCharArray() | ForEach-Object { [char]($_ -bxor k) }` 字符流变换。"""
    if depth > 8:
        return None
    m_pipe = re.search(
        r"(?is)\$([A-Za-z_]\w*)\s*\.\s*tochararray\s*\(\s*\)\s*"
        r"(?:\|\s*(?:foreach-object|%)\s*\{([^{}]*)\}"
        r"|\.\s*foreach\s*\(\s*\{([^{}]*)\}\s*\))",
        s,
    )
    if not m_pipe:
        return None
    base_val = state.ps_vars.get(m_pipe.group(1).lower())
    if base_val is None or not base_val:
        return None
    body = m_pipe.group(2) if m_pipe.group(2) is not None else m_pipe.group(3)
    m_cast = re.search(r"(?is)\[(?:system\.)?char\]", body)
    if not m_cast:
        return None
    transform = body[m_cast.start():].strip()
    for _ in range(4):
        stripped_t = _strip_outer_parens(transform).strip()
        if stripped_t == transform:
            break
        transform = stripped_t
    transform = re.sub(
        r"(?is)^\[(?:system\.)?char\]\s*", "", transform
    ).strip()
    for _ in range(4):
        stripped_t = _strip_outer_parens(transform).strip()
        if stripped_t == transform:
            break
        transform = stripped_t
    m_op = re.match(
        r"(?is)^\(?\s*(?:\[(?:system\.)?(?:int|byte|long|char)\]\s*)?"
        r"\(?\s*\$_?\s*\)?\s*"
        r"(-(?:bxor|band|bor|shl|shr)|[+\-*])\s*(.+?)\s*\)*$",
        transform,
    )
    if not m_op:
        return None
    op = m_op.group(1).lower()
    key_expr = m_op.group(2).strip().strip("()")
    key_val: int | None = None
    key_lit = _eval_ps_expr(key_expr, state, depth + 1)
    if key_lit is not None:
        key_val = _eval_ps_int_expr(key_lit)
    if key_val is None:
        key_val = _eval_ps_int_expr(key_expr)
    if key_val is None:
        return None
    if base_val.startswith(_B64_DECODED_MARK):
        base_val = base_val[len(_B64_DECODED_MARK):]
    if base_val.startswith(_PS_ARRAY_MARK):
        payload = base_val[len(_PS_ARRAY_MARK):]
        chars = payload.split(_PS_ARRAY_SEP) if payload else []
    else:
        chars = list(base_val)
    out: list[str] = []
    for ch in chars:
        if len(ch) != 1:
            return None
        code = ord(ch)
        if op == "-bxor" or op == "^":
            code ^= key_val
        elif op == "-band" or op == "&":
            code &= key_val
        elif op == "-bor" or op == "|":
            code |= key_val
        elif op == "-shl" or op == "<<":
            code <<= key_val
        elif op == "-shr" or op == ">>":
            code >>= key_val
        elif op == "+":
            code += key_val
        elif op == "-":
            code -= key_val
        elif op == "*":
            code *= key_val
        else:
            return None
        if not 0 <= code <= 0x10FFFF:
            return None
        out.append(chr(code))
    decoded = "".join(out)
    state.obfuscated = True
    state.obfuscation_tactics.add("ps_xor_stream")
    patched = (
        s[:m_pipe.start()]
        + "'" + decoded.replace("'", "''") + "'"
        + s[m_pipe.end():]
    )
    if patched != s:
        return _eval_ps_expr(patched, state, depth + 1)
    return decoded


def _eval_ps_expr(expr: str, state: _State, depth: int = 0) -> str | None:
    """静态求值简单的 PowerShell 字符串表达式（不做任意代码执行）。"""
    if depth > 8:
        return None
    s = expr.strip().rstrip(";").strip()
    if not s or len(s) > _MAX_PS_VAR_CHARS:
        return None
    for _ in range(4):
        s = _strip_outer_parens(s)
        if (
            len(s) >= 3
            and s.startswith("$(")
            and s.endswith(")")
            and _find_matching_paren(s, 1) == len(s) - 1
        ):
            s = _strip_outer_parens(s[2:-1].strip())
            continue
        break
    if not s:
        return None
    lit = _ps_string_literal(s, state)
    if lit is not None:
        return lit
    if re.fullmatch(r"-?(?:0[xX][0-9a-fA-F]+|\d+)", s):
        return s
    # 纯整数算术表达式（[char] 内、-bxor 混淆等）
    if re.search(r"(?i)(?:-bxor|-band|-bor|-bnot|-shl|-shr)\b", s) and not any(
        ch in s for ch in "\"'$"
    ):
        ival = _eval_ps_int_expr(s)
        if ival is not None:
            return str(ival)
    # 字符流 XOR/算术变换：$s.ToCharArray() | ForEach-Object { [char]($_ -bxor k) }
    char_stream_val = _eval_ps_char_stream(s, state, depth)
    if char_stream_val is not None:
        return char_stream_val
    # 压缩流/读取器构造：New-Object IO.MemoryStream(,$b) / IO.GZipStream($ms,..) / StreamReader($gz)
    if "$" in s and re.search(
        r"(?i)\b(?:memorystream|gzipstream|deflatestream|bufferedstream|"
        r"streamreader|binaryreader)\b",
        s,
    ):
        stream_val = _eval_ps_stream_source(s, state)
        if stream_val is not None:
            return stream_val
    # 一元 -join 必须在索引后缀之前处理：-join $a[($a.Length-1)..0]
    # 否则会被误当作「先 -join $a 再索引」，结果仍是数组而非拼接后的字符串
    m_ujoin = re.match(r"(?is)^-join\s+(.+)$", s)
    if m_ujoin:
        uj = _eval_ps_join(m_ujoin.group(1).strip(), "", state, depth)
        if uj is not None:
            return uj
    # 字符串/数组索引与反向区间：$a[0..2]、($a.Length-1)..0、$a[-1]
    idx_suffix = _split_ps_index_suffix(s)
    if idx_suffix is not None:
        base_expr, idx_expr = idx_suffix
        base_val = _eval_ps_expr(base_expr, state, depth + 1)
        if base_val is not None:
            items: list[str] | None = None
            if base_val.startswith(_PS_ARRAY_MARK):
                payload = base_val[len(_PS_ARRAY_MARK):]
                items = payload.split(_PS_ARRAY_SEP) if payload else []
            elif not base_val.startswith(
                (_PS_SCRIPTBLOCK_MARK, _PS_BYTES_MARK, _B64_DECODED_MARK)
            ):
                items = list(base_val)
            if items is not None:
                idxs = _eval_ps_indices(idx_expr, len(items), state, depth)
                if idxs is not None:
                    if len(idxs) == 1:
                        return items[idxs[0]]
                    if not idxs:
                        return _PS_ARRAY_MARK
                    return _PS_ARRAY_MARK + _PS_ARRAY_SEP.join(
                        items[i] for i in idxs
                    )
    m_var = re.fullmatch(r"\$\{([A-Za-z_][\w:]*)\}|\$([A-Za-z_][\w:]*)", s)
    if m_var:
        name = (m_var.group(1) or m_var.group(2) or "").lower()
        if name in ("true", "false"):
            return name
        if name in ("null", "none"):
            return ""
        if name.startswith("env:"):
            return _ENV_PATH_MAP.get(name[4:])
        return state.ps_vars.get(name)
    # 数组字面量 @('v','s',...) -> 带标记数组
    m_at = re.match(r"(?is)^@\s*\((.*)\)$", s)
    if m_at:
        inner = m_at.group(1).strip()
        if not inner:
            return _PS_ARRAY_MARK
        parts = _split_top_level(inner, ",")
        vals = [_eval_ps_expr(p, state, depth + 1) for p in parts]
        if vals and all(v is not None for v in vals):
            return _PS_ARRAY_MARK + _PS_ARRAY_SEP.join(v for v in vals if v is not None)
    # 字符串格式化：'{0}{1}' -f 'vss','admin'
    idx_f = _find_top_level_token(s, " -f ")
    if idx_f >= 0:
        fmt_text = _eval_ps_expr(s[:idx_f], state, depth + 1)
        right = s[idx_f + 4:].strip()
        if fmt_text is not None and right:
            if right.startswith("@(") and right.endswith(")"):
                right = right[2:-1]
            elif right.startswith("(") and right.endswith(")"):
                right = right[1:-1]
            vals = [_eval_ps_expr(p, state, depth + 1) for p in _split_top_level(right, ",")]
            if vals and all(v is not None for v in vals):
                flat_vals: list[str] = []
                for v in vals:
                    if v is not None and v.startswith(_PS_ARRAY_MARK):
                        payload = v[len(_PS_ARRAY_MARK):]
                        flat_vals.extend(payload.split(_PS_ARRAY_SEP) if payload else [])
                    elif v is not None:
                        flat_vals.append(v)
                vals = flat_vals

                def _fmt_repl(m: re.Match[str]) -> str:
                    idx = int(m.group(1))
                    return vals[idx] if 0 <= idx < len(vals) else m.group(0)
                if re.search(r"\{(\d+)\}", fmt_text):
                    return re.sub(r"\{(\d+)\}", _fmt_repl, fmt_text)
    # 正则替换运算符：支持链式 -replace / -creplace（左结合逐层应用）
    replace_positions: list[tuple[int, int, int]] = []
    low_r = s.lower()
    quote_r = ""
    depth_r = 0
    i_r = 0
    while i_r < len(s):
        ch_r = s[i_r]
        if quote_r:
            if ch_r == quote_r:
                if i_r + 1 < len(s) and s[i_r + 1] == quote_r:
                    i_r += 2
                    continue
                quote_r = ""
            i_r += 1
            continue
        if ch_r in "\"'":
            quote_r = ch_r
        elif ch_r in "([{":
            depth_r += 1
        elif ch_r in ")]}":
            depth_r = max(0, depth_r - 1)
        elif depth_r == 0:
            if low_r.startswith(" -creplace ", i_r):
                replace_positions.append((i_r, len(" -creplace "), 0))
                i_r += len(" -creplace ")
                continue
            if low_r.startswith(" -replace ", i_r):
                replace_positions.append((i_r, len(" -replace "), re.I))
                i_r += len(" -replace ")
                continue
        i_r += 1
    if replace_positions:
        base_text = _eval_ps_expr(
            s[:replace_positions[0][0]], state, depth + 1
        )
        if base_text is not None:
            chain_ok = True
            for rp_idx, (rp_pos, rp_len, rp_flags) in enumerate(replace_positions):
                seg_end = (
                    replace_positions[rp_idx + 1][0]
                    if rp_idx + 1 < len(replace_positions)
                    else len(s)
                )
                rparts = _split_top_level(s[rp_pos + rp_len:seg_end], ",")
                if len(rparts) < 2:
                    chain_ok = False
                    break
                pat = _eval_ps_expr(rparts[0], state, depth + 1)
                rep = _eval_ps_expr(",".join(rparts[1:]), state, depth + 1)
                if pat is None or rep is None:
                    chain_ok = False
                    break
                try:
                    base_text = re.sub(pat, rep, base_text, flags=rp_flags)
                except re.error:
                    base_text = base_text.replace(pat, rep)
            if chain_ok:
                return base_text
    # 正则拆分运算符：'v s s' -split ' ' -> 数组标记
    for op_txt, re_flags in ((" -split ", re.I), (" -csplit ", 0)):
        idx_s = _find_top_level_token(s, op_txt)
        if idx_s < 0:
            continue
        base_text = _eval_ps_expr(s[:idx_s], state, depth + 1)
        sparts = _split_top_level(s[idx_s + len(op_txt):], ",")
        if base_text is not None and len(sparts) >= 1:
            pat = _eval_ps_expr(sparts[0], state, depth + 1)
            if pat is not None:
                try:
                    pieces = re.split(pat, base_text, flags=re_flags)
                    return _PS_ARRAY_MARK + _PS_ARRAY_SEP.join(pieces)
                except re.error:
                    pass
        break
    # 方法链：.Replace() / .Trim() / .Substring() / .Split() / .ToCharArray()
    method = _split_ps_method_call(s)
    if method:
        receiver, name, margs = method
        base = _eval_ps_expr(receiver, state, depth + 1)
        if base is not None:
            if name == "invoke" and not margs.strip() and base.startswith(_PS_SCRIPTBLOCK_MARK):
                return base
            if base.startswith((_PS_ARRAY_MARK, _PS_SCRIPTBLOCK_MARK, _PS_BYTES_MARK)):
                base = None
            elif name in ("readtoend", "readalltext"):
                return base
            elif name == "replace":
                parts = _split_top_level(margs, ",")
                if len(parts) == 2:
                    old = _eval_ps_expr(parts[0], state, depth + 1)
                    new = _eval_ps_expr(parts[1], state, depth + 1)
                    if old is not None and new is not None:
                        return base.replace(old, new)
            elif name in ("tolower", "tolowerinvariant"):
                return base.lower()
            elif name in ("toupper", "toupperinvariant"):
                return base.upper()
            elif name == "trim":
                if margs.strip():
                    chars = _eval_ps_expr(margs, state, depth + 1)
                    return base.strip(chars) if chars else base.strip()
                return base.strip()
            elif name == "trimstart":
                if margs.strip():
                    chars = _eval_ps_expr(margs, state, depth + 1)
                    return base.lstrip(chars) if chars else base.lstrip()
                return base.lstrip()
            elif name == "trimend":
                if margs.strip():
                    chars = _eval_ps_expr(margs, state, depth + 1)
                    return base.rstrip(chars) if chars else base.rstrip()
                return base.rstrip()
            elif name == "substring":
                parts = _split_top_level(margs, ",")
                if len(parts) in (1, 2):
                    start_s = _eval_ps_expr(parts[0], state, depth + 1)
                    start_i = _eval_ps_int_expr(start_s or parts[0])
                    if start_i is not None and 0 <= start_i <= len(base):
                        if len(parts) == 1:
                            return base[start_i:]
                        len_s = _eval_ps_expr(parts[1], state, depth + 1)
                        len_i = _eval_ps_int_expr(len_s or parts[1])
                        if len_i is not None and len_i >= 0:
                            return base[start_i:start_i + len_i]
            elif name == "split":
                parts = _split_top_level(margs, ",")
                sep_val = ""
                if parts:
                    sep_text = _eval_ps_expr(parts[0], state, depth + 1)
                    if sep_text is not None:
                        sep_val = sep_text
                if sep_val:
                    pieces = base.split(sep_val)
                else:
                    pieces = list(base)
                return _PS_ARRAY_MARK + _PS_ARRAY_SEP.join(pieces)
            elif name == "tochararray":
                return _PS_ARRAY_MARK + _PS_ARRAY_SEP.join(list(base))
            elif name == "chars":
                parts = _split_top_level(margs, ",")
                if parts:
                    start_i = _eval_ps_int_value(parts[0], state, depth)
                    if start_i is None:
                        start_s = _eval_ps_expr(parts[0], state, depth + 1)
                        start_i = _eval_ps_int_expr(start_s or parts[0])
                    if start_i is not None and 0 <= start_i <= len(base):
                        if len(parts) == 1:
                            return base[start_i:]
                        len_i = _eval_ps_int_value(parts[1], state, depth)
                        if len_i is None:
                            len_s = _eval_ps_expr(parts[1], state, depth + 1)
                            len_i = _eval_ps_int_expr(len_s or parts[1])
                        if len_i is not None and len_i >= 0:
                            return base[start_i:start_i + len_i]
            elif name == "remove":
                parts = _split_top_level(margs, ",")
                if len(parts) == 2:
                    start_i = _eval_ps_int_value(parts[0], state, depth)
                    if start_i is None:
                        start_s = _eval_ps_expr(parts[0], state, depth + 1)
                        start_i = _eval_ps_int_expr(start_s or parts[0])
                    count_i = _eval_ps_int_value(parts[1], state, depth)
                    if count_i is None:
                        count_s = _eval_ps_expr(parts[1], state, depth + 1)
                        count_i = _eval_ps_int_expr(count_s or parts[1])
                    if (
                        start_i is not None and count_i is not None
                        and 0 <= start_i <= len(base) and count_i >= 0
                    ):
                        return base[:start_i] + base[start_i + count_i:]
            elif name == "insert":
                parts = _split_top_level(margs, ",")
                if len(parts) == 2:
                    start_i = _eval_ps_int_value(parts[0], state, depth)
                    if start_i is None:
                        start_s = _eval_ps_expr(parts[0], state, depth + 1)
                        start_i = _eval_ps_int_expr(start_s or parts[0])
                    ins_val = _eval_ps_expr(parts[1], state, depth + 1)
                    if (
                        start_i is not None and ins_val is not None
                        and 0 <= start_i <= len(base)
                    ):
                        return base[:start_i] + ins_val + base[start_i:]
    # [ScriptBlock]::Create(...) 生成带标记脚本块，后续 .Invoke()/& $sb 分发内容
    m_scb = re.match(
        r"(?is)^\[(?:system\.management\.automation\.)?scriptblock\]::create\((.*)\)$",
        s,
    )
    if m_scb:
        inner = _eval_ps_expr(m_scb.group(1), state, depth + 1)
        if inner is None:
            inner = _ps_string_literal(m_scb.group(1), state)
        if inner is not None:
            if inner.startswith(_B64_DECODED_MARK):
                inner = inner[len(_B64_DECODED_MARK):]
            return _PS_SCRIPTBLOCK_MARK + inner
        return None
    # [Convert]::FromBase64String(...) 返回带标记的解码文本，供 GetString($bytes) 继续消费
    m_fb = re.match(r"(?is)^\[(?:system\.)?convert\]::frombase64string\((.*)\)$", s)
    if m_fb:
        arg = _eval_ps_expr(m_fb.group(1), state, depth + 1)
        if arg is None:
            arg = _ps_string_literal(m_fb.group(1), state)
        if arg:
            if arg.startswith(_B64_DECODED_MARK):
                return arg
            decoded = _decode_base64_text(re.sub(r"\s+", "", arg))
            if decoded:
                return _B64_DECODED_MARK + decoded
        return None
    # [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(...)) / GetString($bytes)
    m_get = re.match(
        r"(?is)^\[(?:system\.)?text\.encoding\]::"
        r"(utf-?8|unicode|ascii|default|bigendianunicode)\.getstring\((.*)\)$",
        s,
    )
    if m_get:
        enc_name = m_get.group(1).lower()
        arg_val = _eval_ps_expr(m_get.group(2), state, depth + 1)
        if arg_val is None:
            arg_val = _ps_string_literal(m_get.group(2), state)
        if arg_val is not None:
            if arg_val.startswith(_B64_DECODED_MARK):
                return arg_val[len(_B64_DECODED_MARK):]
            if arg_val.startswith(_PS_BYTES_MARK):
                try:
                    raw = bytes.fromhex(arg_val[len(_PS_BYTES_MARK):])
                    py_enc = {
                        "utf-8": "utf-8", "utf8": "utf-8", "unicode": "utf-16-le",
                        "bigendianunicode": "utf-16-be", "ascii": "ascii", "default": "gb18030",
                    }.get(enc_name, "utf-8")
                    return raw.decode(py_enc, errors="replace")
                except Exception:
                    return None
            return arg_val
        raw_bytes = _eval_ps_byte_array(m_get.group(2), state, depth)
        if raw_bytes is not None:
            py_enc = {
                "utf-8": "utf-8", "utf8": "utf-8", "unicode": "utf-16-le",
                "bigendianunicode": "utf-16-be", "ascii": "ascii", "default": "gb18030",
            }.get(enc_name, "utf-8")
            return raw_bytes.decode(py_enc, errors="replace")
        return None
    # [byte[]](118,115,...) 字节数组
    if re.search(r"(?i)\[(?:system\.)?byte\[\]\]", s):
        raw_bytes = _eval_ps_byte_array(s, state, depth)
        if raw_bytes is not None:
            return _PS_BYTES_MARK + raw_bytes.hex()
    # [char[]](118,115,...) / [char]118 + [char]115 / [Convert]::ToChar(118)
    if re.search(r"(?i)\[(?:system\.)?char", s):
        m_arr = _PS_CHAR_ARRAY_RE.search(s)
        if m_arr:
            nums = [n.strip() for n in m_arr.group(1).split(",") if n.strip()]
            try:
                chars = "".join(chr(int(n, 0)) for n in nums if 0 <= int(n, 0) <= 0x10FFFF)
                if m_arr.start() == 0 and m_arr.end() >= len(s) - 1:
                    return chars
            except (ValueError, OverflowError):
                pass
        s_char = _replace_ps_char_casts(s, state, depth)
        s_char = _PS_CHAR_RE.sub(
            lambda m: "'" + chr(int(m.group(1), 0)).replace("'", "''") + "'"
            if 0 <= int(m.group(1), 0) <= 0x10FFFF else m.group(0),
            s_char,
        )
        s_char = re.sub(
            r"(?i)\[(?:system\.)?convert\]::tochar\s*\(\s*(0x[0-9a-f]+|\d+)\s*\)",
            lambda m: "'" + chr(int(m.group(1), 0)).replace("'", "''") + "'"
            if 0 <= int(m.group(1), 0) <= 0x10FFFF else m.group(0),
            s_char,
        )
        if s_char != s:
            s = s_char
            lit2 = _ps_string_literal(s, state)
            if lit2 is not None:
                return lit2
        m_arrcast = re.match(r"(?is)^\[(?:system\.)?(?:char|string)\[\]\]\s*(.+)$", s)
        if m_arrcast:
            inner_arr = _eval_ps_expr(m_arrcast.group(1), state, depth + 1)
            if inner_arr is not None:
                if inner_arr.startswith(_PS_ARRAY_MARK):
                    return inner_arr
                return _PS_ARRAY_MARK + _PS_ARRAY_SEP.join(list(inner_arr))
    # -join / [string]::Join(...)；支持中缀二元运算符：$a -join ''、($a) -join ' '
    quote_j = ""
    depth_j = 0
    i_j = 0
    low_j = s.lower()
    while i_j < len(low_j) - 4:
        ch_j = s[i_j]
        if quote_j:
            if ch_j == quote_j:
                quote_j = ""
            i_j += 1
            continue
        if ch_j in "\"'":
            quote_j = ch_j
        elif ch_j in "([{":
            depth_j += 1
        elif ch_j in ")]}":
            depth_j = max(0, depth_j - 1)
        elif (
            depth_j == 0
            and low_j.startswith("-join", i_j)
            and i_j > 0
            and (s[i_j - 1].isspace() or s[i_j - 1] in ")]}")
            and (i_j + 5 >= len(s) or not (low_j[i_j + 5].isalnum() or low_j[i_j + 5] == "_"))
        ):
            left_expr = s[:i_j].strip()
            right_expr = s[i_j + 5:].strip()
            left_val = _eval_ps_expr(left_expr, state, depth + 1)
            sep_val = _eval_ps_expr(right_expr, state, depth + 1) if right_expr else ""
            if left_val is not None:
                sep_text = sep_val if sep_val is not None else ""
                if left_val.startswith(_PS_ARRAY_MARK):
                    payload = left_val[len(_PS_ARRAY_MARK):]
                    return sep_text.join(payload.split(_PS_ARRAY_SEP) if payload else [])
                return left_val
        i_j += 1
    m_join = re.match(r"(?is)^-join\s+(.+)$", s)
    if m_join:
        return _eval_ps_join(m_join.group(1).strip(), "", state, depth)
    m_sjoin = re.match(
        r"(?is)^\[(?:system\.)?string\]::join\s*\((.*)\)$", s
    )
    if m_sjoin:
        parts = _split_top_level(m_sjoin.group(1), ",")
        if len(parts) >= 2:
            sep = _eval_ps_expr(parts[0], state, depth + 1) or ""
            return _eval_ps_join(",".join(parts[1:]), sep, state, depth)
    m_sconcat = re.match(
        r"(?is)^\[(?:system\.)?string\]::concat\s*\((.*)\)$", s
    )
    if m_sconcat:
        cparts = _split_top_level(m_sconcat.group(1), ",")
        cvals = [_eval_ps_expr(p, state, depth + 1) for p in cparts]
        if cvals and all(v is not None for v in cvals):
            return "".join(v for v in cvals if v is not None)
    m_rregex = re.match(
        r"(?is)^\[(?:system\.text\.regular_expressions\.)?regex\]::replace\s*\((.*)\)$",
        s,
    )
    if m_rregex:
        rparts = _split_top_level(m_rregex.group(1), ",")
        if len(rparts) >= 3:
            rtxt = _eval_ps_expr(rparts[0], state, depth + 1)
            rpat = _eval_ps_expr(rparts[1], state, depth + 1)
            rrep = _eval_ps_expr(rparts[2], state, depth + 1)
            if rtxt is not None and rpat is not None and rrep is not None:
                rflags = 0
                if len(rparts) >= 4:
                    ropt = (_eval_ps_expr(rparts[3], state, depth + 1) or "").lower()
                    if "ignorecase" in ropt:
                        rflags |= re.I
                try:
                    return re.sub(rpat, rrep, rtxt, flags=rflags)
                except re.error:
                    return rtxt.replace(rpat, rrep)
    # 字符串拼接 a + b + c（数组相加时保持数组标记）
    if "+" in s:
        parts = _split_top_level(s, "+")
        if len(parts) > 1:
            vals = [_eval_ps_expr(p, state, depth + 1) for p in parts]
            if all(v is not None for v in vals):
                if any(v.startswith(_PS_ARRAY_MARK) for v in vals if v is not None):
                    items: list[str] = []
                    for v in vals:
                        if v is None:
                            continue
                        if v.startswith(_PS_ARRAY_MARK):
                            payload = v[len(_PS_ARRAY_MARK):]
                            items.extend(payload.split(_PS_ARRAY_SEP) if payload else [])
                        else:
                            items.extend(list(v))
                    return _PS_ARRAY_MARK + _PS_ARRAY_SEP.join(items)
                return "".join(v for v in vals if v is not None)
    # 顶层逗号数组：$a = 'v','s','s'
    if "," in s:
        comma_parts = _split_top_level(s, ",")
        if len(comma_parts) > 1:
            cvals = [_eval_ps_expr(p, state, depth + 1) for p in comma_parts]
            if all(v is not None for v in cvals):
                return _PS_ARRAY_MARK + _PS_ARRAY_SEP.join(v for v in cvals if v is not None)
    # [IO.DirectoryInfo]::new('path') / [IO.DirectoryInfo]'path' -> 取出路径文本
    m_io_new = re.match(
        r"(?is)^\[(?:system\.)?io\.(?:directoryinfo|fileinfo|directory|file)\]"
        r"(?:::\s*new)?\s*\((.*)\)$",
        s,
    )
    if m_io_new:
        return _eval_ps_expr(m_io_new.group(1), state, depth + 1)
    m_io_cast = re.match(
        r"(?is)^\[(?:system\.)?io\.(?:directoryinfo|fileinfo|directory|file)\]\s*(.+)$",
        s,
    )
    if m_io_cast:
        return _eval_ps_expr(m_io_cast.group(1), state, depth + 1)
    return None


def _eval_ps_join(arg: str, sep: str, state: _State, depth: int) -> str | None:
    s = _strip_outer_parens(arg.strip())
    s = re.sub(r"^@\s*", "", s).strip()
    s = _strip_outer_parens(s)
    # -join "abc" / -join $var / -join @('v','s')
    single = _eval_ps_expr(s, state, depth + 1)
    if single is not None:
        if single.startswith(_PS_ARRAY_MARK):
            payload = single[len(_PS_ARRAY_MARK):]
            return sep.join(payload.split(_PS_ARRAY_SEP) if payload else [])
        return sep.join(single) if sep else single
    if "," in s:
        parts = _split_top_level(s, ",")
        vals = [_eval_ps_expr(p, state, depth + 1) for p in parts]
        if all(v is not None for v in vals):
            flat: list[str] = []
            for v in vals:
                if v is not None and v.startswith(_PS_ARRAY_MARK):
                    payload = v[len(_PS_ARRAY_MARK):]
                    flat.extend(payload.split(_PS_ARRAY_SEP) if payload else [])
                elif v is not None:
                    flat.append(v)
            return sep.join(flat)
    # 形如 [char[]](118,115) 的数组
    s2 = re.sub(r"^@?\s*\(?\s*", "", s)
    s2 = re.sub(r"\)?\s*$", "", s2)
    if "," in s2:
        vals = [_eval_ps_expr(p, state, depth + 1) for p in _split_top_level(s2, ",")]
        if all(v is not None for v in vals):
            flat2: list[str] = []
            for v in vals:
                if v is not None and v.startswith(_PS_ARRAY_MARK):
                    payload = v[len(_PS_ARRAY_MARK):]
                    flat2.extend(payload.split(_PS_ARRAY_SEP) if payload else [])
                elif v is not None:
                    flat2.append(v)
            return sep.join(flat2)
    return None


def _dispatch_reconstructed_payload(
    payload: str,
    state: _State,
    line_no: int,
    depth: int,
    *,
    decoded: bool = False,
) -> bool:
    """分析静态还原出的 PowerShell/批处理载荷；返回是否产生新的主证据。"""
    text = str(payload or "").strip()
    if text.startswith(_B64_DECODED_MARK):
        text = text[len(_B64_DECODED_MARK):].strip()
    elif text.startswith(_PS_SCRIPTBLOCK_MARK):
        text = text[len(_PS_SCRIPTBLOCK_MARK):].strip()
    elif text.startswith(_PS_ARRAY_MARK):
        payload_part = text[len(_PS_ARRAY_MARK):]
        arr_items = payload_part.split(_PS_ARRAY_SEP) if payload_part else []
        # 字符数组（如 $a[-1..-40] 反转字符串）按 PowerShell 语义拼接成单字符串
        if arr_items and all(len(x) == 1 for x in arr_items):
            text = "".join(arr_items).strip()
        else:
            text = " ".join(arr_items).strip()
    if text.startswith((_B64_DECODED_MARK, _PS_SCRIPTBLOCK_MARK)):
        text = re.sub(r"^\ue000PS(?:B64TEXT|BLOCK)\ue001", "", text).strip()
    if not text or depth >= _MAX_DEPTH or len(text) > MAX_TEXT_CHARS:
        return False
    before = set(state.findings)
    kind_hint = _guess_kind(text)
    if (
        kind_hint in ("ps1", "hta")
        or ";" in text
        or re.search(
            r"(?im)^\s*(?:&\s*)?(?:invoke-expression|iex|remove-item|stop-service|"
            r"set-service|set-mppreference|clear-eventlog|get-|new-localuser|"
            r"add-localgroupmember|start-process|stop-process)\b",
            text,
        )
    ):
        _scan_powershell(text, state, line_no, depth + 1, decoded=decoded)
    else:
        _scan_batch(text, state, line_no, depth + 1, decoded=decoded)
    new_ids = set(state.findings) - before
    return any(state.findings[n].role == "primary" for n in new_ids)


def _scan_ps_tamper_patterns(text: str, state: _State, base_line: int) -> None:
    """跨行识别 AMSI/ETW 绕过与反射加载等高危脚本伪装原语。"""
    low = text.lower()
    if not any(tok in low for tok in (
        "amsi", "etweventwrite", "reflection.assembly", "assembly]::load",
    )):
        return
    line_no = base_line + 1
    if "amsi" in low:
        if re.search(r"(?is)\bamsiinitfailed\b", text):
            state.add(
                "intent_amsi_bypass", "defense_disrupt", 0.38,
                "设置 AMSI 绕过标记 amsiInitFailed，禁用脚本反恶意软件扫描",
                command="AmsiInitFailed", decoded=True,
            )
        elif re.search(r"(?is)\b(?:amsiutils|amsiscanbuffer)\b", text) and re.search(
            r"(?i)(?:getfield|setvalue|nonpublic|gettype|virtualprotect|"
            r"writeprocessmemory|marshal\.copy|memset|patch|0x[0-9a-f]{2})",
            text,
        ):
            state.add(
                "intent_amsi_bypass", "defense_disrupt", 0.38,
                "通过反射/内存修改绕过 AMSI 脚本扫描（AmsiUtils/AmsiScanBuffer）",
                command="AMSI bypass pattern", decoded=True,
            )
    if "etweventwrite" in low and re.search(
        r"(?i)(?:virtualprotect|writeprocessmemory|marshal\.copy|patch|"
        r"getprocaddress|ntdll|memoryprotection)",
        text,
    ):
        state.add(
            "intent_etw_bypass", "defense_disrupt", 0.36,
            "篡改 ETW EventWrite 事件追踪（反监控/反取证）",
            command="EtwEventWrite", decoded=True,
        )
    if re.search(
        r"(?is)\[(?:system\.)?reflection\.assembly\]\s*::\s*load\w*\b",
        text,
    ) and re.search(
        r"(?i)(?:frombase64string|\[byte\[\]\]|downloadstring|downloaddata|"
        r"webclient|invoke-webrequest|https?://)",
        text,
    ):
        state.add(
            "intent_reflective_load", "obfuscated", 0.38,
            "通过反射从 Base64/字节数组/远程内容加载程序集（无文件执行）",
            command="Reflection.Assembly.Load", decoded=True,
        )


def _track_ps_com_objects(line: str, state: _State) -> None:
    """跟踪 PowerShell 通过 New-Object -ComObject / Activator 创建的 COM 宿主对象。"""
    low = line.lower()
    if "wscript.shell" not in low and "shell.application" not in low:
        return
    for m in re.finditer(
        r"""(?i)\$([A-Za-z_]\w*)\s*=\s*(?:new-object\s+(?:-com(?:object)?\s+)?|"""
        r"""\[activator\]::createinstance\s*\(\s*\[type\]::gettypefromprogid\s*\(\s*)"""
        r"""["']?(wscript\.shell|shell\.application)""",
        line,
    ):
        var = m.group(1).lower()
        prog = m.group(2).lower()
        if len(state.ps_com_shell) + len(state.ps_com_shellapp) >= 64:
            return
        if prog == "wscript.shell":
            state.ps_com_shell.add(var)
        elif prog == "shell.application":
            state.ps_com_shellapp.add(var)


def _scan_ps_com_calls(
    line: str,
    state: _State,
    line_no: int,
    depth: int,
    decoded: bool,
) -> None:
    """分发 PowerShell COM WScript.Shell.Run/Exec 与 Shell.Application.ShellExecute 载荷。"""
    if not (
        state.ps_com_shell
        or state.ps_com_shellapp
        or re.search(r"(?i)new-object\s+-com(?:object)?\s+(?:wscript\.shell|shell\.application)", line)
    ):
        return

    def _eval_arg(arg_expr: str) -> str | None:
        if not arg_expr or not arg_expr.strip():
            return None
        val = _eval_ps_expr(arg_expr, state)
        if val is None:
            val = _ps_string_literal(arg_expr, state)
        return val

    def _dispatch_cmd(cmd_val: str | None, method_label: str) -> None:
        if not cmd_val or not cmd_val.strip() or depth >= _MAX_DEPTH:
            return
        before = set(state.findings)
        _dispatch_reconstructed_payload(
            cmd_val.strip(), state, line_no, depth, decoded=decoded
        )
        new_ids = set(state.findings) - before
        if any(state.findings[n].role == "primary" for n in new_ids):
            state.has_inline_exec = True
            state.add(
                "intent_ps_com_exec", "wrapper_exec", 0.10,
                f"通过 PowerShell COM {method_label} 启动命令行载荷",
                role="support", command=line, line=line_no, decoded=decoded,
            )

    # 已跟踪变量：$sh.Run(...) / $sh.Exec(...)
    for m in re.finditer(r"(?is)\$([A-Za-z_]\w*)\s*\.\s*(run|exec)\s*\(", line):
        if m.group(1).lower() not in state.ps_com_shell:
            continue
        arg_expr = _first_call_arg(line[m.end():])
        _dispatch_cmd(_eval_arg(arg_expr), f"WScript.Shell.{m.group(2).lower()}()")

    # 内联：(New-Object -ComObject WScript.Shell).Run(...)
    for m in re.finditer(
        r"(?is)new-object\s+(?:-com(?:object)?\s+)?wscript\.shell\s*\)\s*\.\s*(run|exec)\s*\(",
        line,
    ):
        arg_expr = _first_call_arg(line[m.end():])
        _dispatch_cmd(_eval_arg(arg_expr), f"WScript.Shell.{m.group(1).lower()}()")

    # 已跟踪 Shell.Application：$app.ShellExecute(file, args, ...)
    def _handle_shellexec(call_tail: str) -> None:
        call_args = _host_call_arguments(call_tail)
        if not call_args:
            return
        file_val = _eval_arg(call_args[0])
        if not file_val:
            return
        inner = file_val.strip()
        if len(call_args) > 1 and call_args[1].strip():
            params_val = _eval_arg(call_args[1])
            if params_val:
                inner = inner + " " + params_val.strip()
        _dispatch_cmd(inner, "Shell.Application.ShellExecute()")

    for m in re.finditer(r"(?is)\$([A-Za-z_]\w*)\s*\.\s*ShellExecute\s*\(", line):
        if m.group(1).lower() in state.ps_com_shellapp:
            _handle_shellexec("(" + line[m.end():])
    for m in re.finditer(
        r"(?is)new-object\s+(?:-com(?:object)?\s+)?shell\.application\s*\)\s*\.\s*ShellExecute\s*\(",
        line,
    ):
        _handle_shellexec("(" + line[m.end():])


def _scan_powershell(
    text: str,
    state: _State,
    base_line: int = 0,
    depth: int = 0,
    *,
    decoded: bool = False,
) -> None:
    if depth > _MAX_DEPTH:
        return
    if "<#" in text and "#>" in text:
        text = re.sub(r"<#.*?#>", "", text, flags=re.S)
    text = text.replace("`", "")  # PowerShell 反引号转义归一化
    # 先对去注释后的全文做跨行伪装检测（AMSI/ETW 绕过常拆成多行反射调用）
    cleaned_for_patterns = "\n".join(
        "" if ps_display_or_preview(ln) else ln
        for ln in map(_strip_ps_comment, text.splitlines())
    )
    _scan_ps_tamper_patterns(cleaned_for_patterns, state, base_line)
    lines = text.splitlines()
    idx = 0
    pending_shadow = False
    while idx < len(lines):
        raw_line = lines[idx]
        line_no = base_line + idx + 1
        # here-string 是数据块，不能按命令逐行执行；只有被 IEX/脚本块执行时才分析内容
        m_hd = _PS_HEREDOC_RE.search(raw_line)
        if m_hd:
            quote_char = m_hd.group(1)
            closing = quote_char + "@"
            prefix = raw_line[:m_hd.start()].rstrip()
            body_lines: list[str] = []
            j = idx + 1
            while j < len(lines) and lines[j].strip() != closing:
                body_lines.append(lines[j])
                j += 1
            body_text = "\n".join(body_lines)
            m_hs_assign = re.match(
                r"^\s*\$(?:\{([A-Za-z_][\w:]*)\}|([A-Za-z_][\w:]*))\s*(\+=|=)\s*$",
                prefix,
            )
            if m_hs_assign:
                name = (m_hs_assign.group(1) or m_hs_assign.group(2) or "").lower()
                if ":" not in name:
                    val = body_text if quote_char == "'" else _expand_ps_vars(body_text, state)
                    if m_hs_assign.group(3) == "+=":
                        val = state.ps_vars.get(name, "") + val
                    if len(val) <= _MAX_PS_VAR_CHARS:
                        if len(state.ps_vars) >= 128 and name not in state.ps_vars:
                            state.ps_vars.pop(next(iter(state.ps_vars)), None)
                        state.ps_vars[name] = val
            elif re.search(
                r"(?i)\b(?:iex|invoke-expression|scriptblock::create|cmd(?:\.exe)?\s+/[ck]|powershell|pwsh)\b",
                prefix,
            ) and depth < _MAX_DEPTH:
                before = set(state.findings)
                _scan_powershell(body_text, state, line_no, depth + 1, decoded=decoded)
                new_ids = set(state.findings) - before
                if any(state.findings[n].role == "primary" for n in new_ids):
                    state.deobfuscated = True
                    state.obfuscation_tactics.add("herestring_exec")
            idx = j + 1
            continue

        line = _strip_ps_comment(raw_line)
        if not line.strip():
            idx += 1
            continue
        continued_shadow, pending_shadow = pending_shadow, False
        # 单行多语句（$a=...; $b=...; iex ...）按顶层分号逐句处理，保证变量赋值跟踪顺序正确；
        # 花括号/圆括号内部的分号不拆分（Invoke-Command { cmd1; cmd2 } 留给脚本块展开）
        if ";" in line and depth < _MAX_DEPTH:
            semi_parts = _split_ps_top_level_semicolons(line)
            if len(semi_parts) > 1:
                for part_text in semi_parts:
                    if part_text.strip():
                        _scan_powershell(
                            part_text, state, line_no - 1, depth + 1, decoded=decoded
                        )
                idx += 1
                continue
        if ps_display_or_preview(line):
            idx += 1
            continue
        _track_ps_com_objects(line, state)
        _scan_ps_com_calls(line, state, line_no, depth, decoded)

        # [array]::Reverse($a) 静态反转数组变量（倒序拼接混淆）
        for m_rev in re.finditer(
            r"(?i)\[array\]::reverse\s*\(\s*\$([A-Za-z_]\w*)\s*\)", line
        ):
            rev_name = m_rev.group(1).lower()
            rev_val = state.ps_vars.get(rev_name, "")
            if rev_val.startswith(_PS_ARRAY_MARK):
                rev_payload = rev_val[len(_PS_ARRAY_MARK):]
                rev_items = rev_payload.split(_PS_ARRAY_SEP) if rev_payload else []
                rev_items.reverse()
                state.ps_vars[rev_name] = _PS_ARRAY_MARK + _PS_ARRAY_SEP.join(rev_items)
                state.obfuscated = True
                state.obfuscation_tactics.add("ps_array_join")

        # Set-Variable / New-Variable -Name x -Value expr 静态赋值跟踪
        m_setvar = re.match(r"(?is)^(?:set|new)-variable\b(.*)$", line)
        if m_setvar and depth < _MAX_DEPTH:
            sv_args = _split_args(m_setvar.group(1))
            sv_name = ""
            sv_value_expr = ""
            si = 0
            while si < len(sv_args):
                al = sv_args[si].lower()
                if al == "-name" and si + 1 < len(sv_args):
                    sv_name = sv_args[si + 1].strip().strip("\"'").lower()
                    si += 2
                    continue
                if al in ("-value", "-val") and si + 1 < len(sv_args):
                    sv_value_expr = sv_args[si + 1]
                    si += 2
                    continue
                si += 1
            if sv_name and sv_value_expr:
                sv_val = _eval_ps_expr(sv_value_expr, state)
                if sv_val is not None and len(sv_val) <= _MAX_PS_VAR_CHARS:
                    if len(state.ps_vars) >= 128 and sv_name not in state.ps_vars:
                        state.ps_vars.pop(next(iter(state.ps_vars)), None)
                    state.ps_vars[sv_name] = sv_val
                    idx += 1
                    continue

        # 静态跟踪简单字符串赋值，供后续 IEX / 动态命令还原；纯赋值数据不直接扫描
        m_assign = _PS_VAR_ASSIGN_RE.match(line)
        if m_assign:
            name = (m_assign.group(1) or m_assign.group(2) or "").lower()
            op = m_assign.group(3)
            rhs = m_assign.group(4).strip()
            if ":" not in name:
                val = _eval_ps_expr(rhs, state)
                if val is not None:
                    if re.search(
                        r"(?i)\b(?:memorystream|gzipstream|deflatestream|"
                        r"bufferedstream|streamreader|binaryreader)\b",
                        rhs,
                    ):
                        state.obfuscated = True
                        state.obfuscation_tactics.add("ps_compressed_payload")
                    if op == "+=":
                        old_val = state.ps_vars.get(name, "")
                        if old_val.startswith(_PS_ARRAY_MARK) or val.startswith(_PS_ARRAY_MARK):
                            def _arr_items(v: str) -> list[str]:
                                if v.startswith(_PS_ARRAY_MARK):
                                    payload = v[len(_PS_ARRAY_MARK):]
                                    return payload.split(_PS_ARRAY_SEP) if payload else []
                                return list(v)
                            val = _PS_ARRAY_MARK + _PS_ARRAY_SEP.join(
                                _arr_items(old_val) + _arr_items(val)
                            )
                        else:
                            val = old_val + val
                    if len(val) <= _MAX_PS_VAR_CHARS:
                        if len(state.ps_vars) >= 128 and name not in state.ps_vars:
                            state.ps_vars.pop(next(iter(state.ps_vars)), None)
                        state.ps_vars[name] = val
                        # 裸 Base64 变量：解码检查是否内嵌 PE
                        if len(val) >= 64 and re.fullmatch(r"[A-Za-z0-9+/=]+", val):
                            try:
                                _raw = base64.b64decode(val + "=" * (-len(val) % 4), validate=False)
                            except (binascii.Error, ValueError):
                                _raw = b""
                            if _raw[:2] == b"MZ":
                                state.add(
                                    "intent_b64_pe_payload", "generated_payload", 0.36,
                                    "脚本内嵌 Base64 编码的 PE 载荷（解码出 MZ 头）",
                                    command=raw_line, line=line_no, decoded=decoded,
                                )
                    idx += 1
                    continue
                rhs_clean = rhs.strip()
                if (
                    rhs_clean
                    and not re.match(
                        r"(?is)^(?:['\"@(\[]|\d+\b|(?:get-|write-|echo\b|read-host))",
                        rhs_clean,
                    )
                    and re.search(
                        r"(?i)\b(?:remove-item|invoke-|start-|stop-|set-|clear-|new-|add-|"
                        r"cmd|powershell|pwsh|iex|bcdedit|vssadmin|reg|sc|net|taskkill|"
                        r"certutil|bitsadmin|mshta|rundll32|regsvr32|del|rd|format|"
                        r"diskpart|wmic)\b",
                        rhs_clean,
                    )
                    and depth < _MAX_DEPTH
                ):
                    _scan_powershell(rhs_clean, state, line_no - 1, depth + 1, decoded=decoded)
                    idx += 1
                    continue

        raw_low = line.lower()
        expanded_line = _expand_ps_vars(line, state) if "$" in line else line

        # 卷影副本：支持 Remove-CimInstance / Remove-WmiObject / .Delete() / Invoke-CimMethod
        shadow_delete_re = re.compile(
            r"(?i)(?:\.delete\s*\(|remove-(?:ciminstance|wmiobject)|"
            r"invoke-cimmethod.*delet|methodname\s+['\"]?delete)"
        )
        if continued_shadow or "win32_shadowcopy" in raw_low:
            if shadow_delete_re.search(line):
                state.add(
                    "intent_shadow_wipe", "shadow_wipe", 0.42,
                    "通过 CIM/WMI 删除卷影副本（Win32_ShadowCopy）",
                    command=line, line=line_no, decoded=decoded,
                )
            elif line.rstrip().endswith("|"):
                pending_shadow = True

        # Get-ChildItem / Get-Item <关键目录> | Remove-Item / .Delete() 一类管道删除
        source, pipe_sep, sink = expanded_line.partition("|")
        pipeline_delete = (
            pipe_sep and re.search(r"(?i)\b(?:get-childitem|gci|get-item|gi|dir|ls)\b", source)
            and re.search(
                r"(?i)(?:\b(?:remove-item|\bri\b|\brm\b|\bdel\b|\berase\b|\brd\b|\brmdir\b)\b|"
                r"::delete\s*\(|\.delete\s*\()",
                sink,
            )
        )
        if pipeline_delete:
            for pm in re.finditer(
                r"""(?i)(?:"([a-z]:\\[^"]+)"|'([a-z]:\\[^']+)'|([a-z]:\\[^\s|;"']+)|\$env:\w+\\[^\s|;"']*)""",
                source,
            ):
                path = next((g for g in pm.groups() if g), "") or pm.group(0)
                if path:
                    _add_deletion_finding(
                        state, path, line, line_no, recursive=True, decoded=decoded,
                    )
            m_gci = re.search(
                r"(?i)\b(?:get-childitem|gci|get-item|gi)\b(.*?)(?:\||$)", expanded_line
            )
            if m_gci:
                for gidx, garg in enumerate(_split_args(m_gci.group(1))):
                    if garg.startswith("-"):
                        continue
                    if gidx == 0 or _delete_target_kind(garg):
                        _add_deletion_finding(
                            state, garg, line, line_no, recursive=True, decoded=decoded,
                        )

        # Get-Process MsMpEng | Stop-Process（含别名 gps / spps / kill）管道终止
        if pipe_sep and re.search(r"(?i)\b(?:get-process|gps)\b", source) and re.search(
            r"(?i)\b(?:stop-process|spps|kill)\b", sink
        ):
            m_gp = re.search(r"(?i)\b(?:get-process|gps)\b(.*?)(?:\||$)", expanded_line)
            gp_names: list[str] = []
            if m_gp:
                skip_gp = False
                for garg in _split_args(m_gp.group(1)):
                    if skip_gp:
                        skip_gp = False
                        continue
                    gl = garg.lower()
                    if gl in ("-name", "-processname"):
                        continue
                    if gl.startswith("-"):
                        if gl in ("-id", "-computername", "-module", "-fileversioninfo", "-includeusername"):
                            skip_gp = True
                        continue
                    gp_names.extend(p.strip() for p in garg.split(",") if p.strip())
            for pname in gp_names:
                if _is_security_process(pname):
                    state.add(
                        "intent_av_process_kill", "av_disarm", 0.40,
                        f"通过 PowerShell 管道结束安全软件进程：{_sanitize_excerpt(pname, 50)}",
                        command=line, line=line_no, decoded=decoded,
                    )
                elif _is_critical_process(pname):
                    state.add(
                        "intent_critical_process_kill", "critical_process_kill", 0.44,
                        f"通过 PowerShell 管道结束关键系统进程：{_sanitize_excerpt(pname, 50)}",
                        command=line, line=line_no, decoded=decoded,
                    )
                elif "*" in pname or "?" in pname:
                    state.add(
                        "intent_mass_process_kill", "defense_disrupt", 0.38,
                        "通过 PowerShell 管道通配符批量结束进程（可能波及安全软件）："
                        + _sanitize_excerpt(pname, 40),
                        command=line, line=line_no, decoded=decoded,
                    )

        # Invoke-Command / Start-Job / & { ... } / 控制流脚本块静态展开分析
        if (
            depth < _MAX_DEPTH
            and "{" in line
            and (
                re.search(
                    r"(?i)\b(?:invoke-command|icm|start-job|start-threadjob)\b", line
                )
                or re.match(r"^\s*&\s*\{", line)
                or re.match(
                    r"(?i)^\s*(?:if|elseif|else|foreach|for|while|do|try|catch|finally)\b.*\{",
                    line,
                )
            )
        ):
            block = _extract_first_brace_block(line)
            if block.strip():
                before_block = set(state.findings)
                _scan_powershell(block, state, line_no, depth + 1, decoded=decoded)
                new_block_ids = set(state.findings) - before_block
                if any(
                    state.findings[n].role == "primary" for n in new_block_ids
                ):
                    state.has_inline_exec = True
                    state.deobfuscated = True
                    state.obfuscation_tactics.add("ps_scriptblock")
                    state.add(
                        "intent_inline_exec", "obfuscated", 0.18,
                        "通过 Invoke-Command/Start-Job 脚本块执行内嵌命令",
                        command=line, line=line_no, decoded=decoded,
                    )

        for stmt, sep in _split_ps_statements(line):
            stmt = stmt.strip()
            if not stmt:
                continue
            low_orig = stmt.lower()
            if re.match(
                r"^(?:write-host|write-output|write-verbose|write-debug|write-information|out-host)\b",
                low_orig,
            ):
                continue
            if stmt.startswith(("'", '"')):
                continue
            # [System.IO.Directory]::Delete(path, recurse) / [System.IO.File]::Delete(path)
            m_io_del = re.match(
                r"(?is)^\[(?:system\.)?io\.(directory|file)\]::delete\s*\((.*)\)\s*$",
                stmt,
            )
            if m_io_del:
                io_kind = m_io_del.group(1).lower()
                io_args = _split_top_level(m_io_del.group(2), ",")
                io_path = _eval_ps_expr(io_args[0], state) if io_args else None
                io_recursive = False
                if io_kind == "directory" and len(io_args) > 1:
                    bval = _eval_ps_expr(io_args[1], state)
                    io_recursive = bool(bval and bval.lower() in ("true", "1"))
                if io_path:
                    _add_deletion_finding(
                        state, io_path, line, line_no,
                        recursive=io_recursive, decoded=decoded,
                    )
                continue
            # 动态对象方法删除：$d.Delete($true)（$d 来自 [IO.DirectoryInfo] 静态路径）
            if stmt.startswith("$"):
                m_obj_del = re.match(
                    r"(?is)^\$([A-Za-z_]\w*)\s*\.\s*delete\s*\((.*)\)\s*$", stmt
                )
                if m_obj_del:
                    obj_path = state.ps_vars.get(m_obj_del.group(1).lower(), "")
                    if obj_path:
                        barg = _eval_ps_expr(m_obj_del.group(2), state)
                        brec = bool(barg and barg.lower() in ("true", "1"))
                        _add_deletion_finding(
                            state, obj_path, line, line_no,
                            recursive=brec, decoded=decoded,
                        )
                    continue
            # 裸变量表达式（如 $note）只是输出数据，不是命令执行；只有 & $var / . $var /
            # 对象方法调用（$wc.DownloadString(...)）才继续分析
            if (
                stmt.startswith("$")
                and not re.match(r"(?i)^\$env:comspec\b", stmt)
                and not re.match(r"^[&.]\s+", stmt)
                and not re.match(r"^\$[\w:]+\s*\.", stmt)
            ):
                continue

            stmt_exec = _expand_ps_vars(stmt, state) if "$" in stmt else stmt
            low = stmt_exec.lower()
            _scan_embedded_base64(stmt, state, line_no, depth, decoded=decoded)

            work = stmt_exec.strip()
            work = re.sub(r"^(?:&\s*)?\{\s*", "", work)
            work = re.sub(r"\s*\}\s*$", "", work)
            work = re.sub(r"^(?:&|\.)\s+", "", work).strip()
            work = re.sub(r"(?i)^\$env:comspec\b", "cmd", work)
            if not work:
                continue
            # 未展开变量的原始语句，用于 IEX/动态脚本块的静态求值
            orig_work = stmt.strip()
            orig_work = re.sub(r"^(?:&\s*)?\{\s*", "", orig_work)
            orig_work = re.sub(r"\s*\}\s*$", "", orig_work)
            orig_work = re.sub(r"^(?:&|\.)\s+", "", orig_work).strip()
            orig_work = re.sub(r"(?i)^\$env:comspec\b", "cmd", orig_work)
            orig_parts = orig_work.split(None, 1) if orig_work else []
            orig_rest = orig_parts[1] if len(orig_parts) > 1 else ""

            # 动态脚本块 / 变量命令：& $cmd、& ([ScriptBlock]::Create($x))
            low_w = orig_work.lower()
            if low_w.startswith("$") or "[scriptblock]::create" in low_w:
                cand = orig_work
                for _ in range(4):
                    stripped_cand = _strip_outer_parens(cand).strip()
                    if stripped_cand == cand:
                        break
                    cand = stripped_cand
                expr = cand
                payload = _eval_ps_expr(cand, state)
                if payload is None:
                    m_sc = re.search(
                        r"(?is)\[(?:system\.management\.automation\.)?scriptblock\]::create\s*\(",
                        cand,
                    )
                    if m_sc:
                        open_sc = m_sc.end() - 1
                        close_sc = _find_matching_paren(cand, open_sc)
                        if close_sc >= 0:
                            expr = cand[open_sc + 1:close_sc]
                            payload = _eval_ps_expr(expr, state)
                if payload:
                    tactic = (
                        "ps_scriptblock"
                        if payload.startswith(_PS_SCRIPTBLOCK_MARK)
                        else (
                            "ps_array_join"
                            if payload.startswith(_PS_ARRAY_MARK)
                            else "ps_string_build"
                        )
                    )
                    state.has_inline_exec = True
                    state.deobfuscated = True
                    state.obfuscation_tactics.add(tactic)
                    state.add(
                        "intent_inline_exec", "obfuscated", 0.18,
                        "通过变量/动态脚本块执行内嵌命令（需结合载荷证据）",
                        command=stmt, line=line_no, decoded=decoded,
                    )
                    if depth < _MAX_DEPTH:
                        _dispatch_reconstructed_payload(payload, state, line_no, depth, decoded=decoded)
                    continue

            parts = work.split(None, 1)
            if not parts:
                continue
            cmd_raw = parts[0].strip("\"'")
            state.commands += 1
            cmd_base = _basename_command(cmd_raw)
            cmd = _PS_ALIASES.get(cmd_raw.lower(), _PS_ALIASES.get(cmd_base, cmd_base))
            rest = parts[1] if len(parts) > 1 else ""
            args = _split_args(rest)
            line_raw = line

            if cmd == "remove-item":
                _match_batch_command(
                    "remove-item", work, args, line_raw, state, line_no,
                    syntax="ps", decoded=decoded,
                )
                continue
            if cmd == "invoke-expression":
                state.has_inline_exec = True
                if _has_download_indicator(stmt_exec) and _URL_RE.search(stmt_exec):
                    state.add(
                        "intent_download_ps", "download", 0.28,
                        "PowerShell 下载原语与 IEX 同时出现（下载执行摇篮）",
                        command=stmt, line=line_no, decoded=decoded,
                    )
                    state.has_download = True
                state.add(
                    "intent_inline_exec", "obfuscated", 0.18,
                    "使用 Invoke-Expression/IEX 动态执行（需结合下载/解码证据）",
                    command=work, line=line_no, decoded=decoded,
                )
                payload = _eval_ps_expr(orig_rest, state)
                if payload is None:
                    m_str = re.search(r"['\"]([^'\"]{6,})['\"]", orig_rest)
                    if m_str:
                        payload = m_str.group(1)
                if (
                    payload
                    and depth < _MAX_DEPTH
                    and not _URL_RE.fullmatch(payload.strip())
                ):
                    if payload.startswith(_PS_SCRIPTBLOCK_MARK):
                        tactic = "ps_scriptblock"
                    elif payload.startswith(_PS_ARRAY_MARK) or re.search(
                        r"(?i)-join|\.tochararray\s*\(|\.split\s*\(|\[char\[\]\]|@\s*\(",
                        orig_rest,
                    ):
                        tactic = "ps_array_join"
                    elif re.search(r"(?i)\[char|fromcharcode", rest):
                        tactic = "ps_char_encoded"
                    else:
                        tactic = "ps_string_build"
                    if _dispatch_reconstructed_payload(
                        payload, state, line_no, depth, decoded=decoded
                    ):
                        state.deobfuscated = True
                        state.obfuscation_tactics.add(tactic)
                continue
            if cmd == "invoke-command":
                continue
            if cmd == "cmd":
                m_c = re.search(r"(?i)(?:^|\s)/[ck]\s+(.*)$", rest)
                if m_c and depth < _MAX_DEPTH:
                    inner = m_c.group(1).strip()
                    if len(inner) >= 2 and inner[0] == inner[-1] == '"':
                        inner = inner[1:-1]
                    _scan_batch_line(inner, state, line_no, depth + 1, decoded=decoded)
                continue
            if cmd in ("powershell", "pwsh"):
                _handle_powershell_invocation(
                    work, state, line_no, line_raw, decoded, depth=depth
                )
                continue
            if cmd in ("invoke-webrequest", "start-bitstransfer"):
                if _URL_RE.search(work) or cmd == "start-bitstransfer":
                    state.add(
                        "intent_download_ps", "download", 0.28,
                        f"PowerShell 下载文件（{cmd}）",
                        command=work, line=line_no, decoded=decoded,
                    )
                    state.has_download = True
                continue
            if cmd == "start-process":
                target = ""
                for i, a in enumerate(args):
                    if a.lower() in ("-filepath", "-path") and i + 1 < len(args):
                        target = args[i + 1]
                        break
                if not target and args and not args[0].startswith("-"):
                    target = args[0]
                if target and _is_user_writable_path(target) and _path_looks_executable(target):
                    state.has_exec_user_path = True
                    state.add(
                        "intent_exec_user_path", "exec_user_path", 0.20,
                        f"从用户可写目录启动可执行文件/脚本：{_sanitize_excerpt(target, 60)}",
                        command=work, line=line_no, decoded=decoded,
                    )
                target_base = _basename_command(target) if target else ""
                arg_value = ""
                for i, a in enumerate(args):
                    if a.lower() in ("-argumentlist", "-args") and i + 1 < len(args):
                        arg_value = args[i + 1]
                        break
                if target_base in ("powershell", "pwsh") and arg_value:
                    _handle_powershell_invocation(
                        "powershell " + arg_value, state, line_no, work, decoded,
                        depth=depth,
                    )
                elif target_base == "cmd" and arg_value and depth < _MAX_DEPTH:
                    _scan_batch_line(arg_value, state, line_no, depth + 1, decoded=decoded)
                continue
            if cmd == "new-service":
                binpath = ""
                svc_name = ""
                for i, a in enumerate(args):
                    al = a.lower()
                    if al in ("-binarypathname", "-path") and i + 1 < len(args):
                        binpath = args[i + 1]
                    elif al in ("-name", "-displayname") and i + 1 < len(args) and not svc_name:
                        svc_name = args[i + 1]
                if binpath and _service_binpath_suspicious(binpath):
                    state.add(
                        "intent_persist_service_suspicious", "persistence", 0.32,
                        f"创建指向脚本宿主/用户可写路径的异常服务（New-Service）："
                        f"{_sanitize_excerpt(svc_name or work, 50)}",
                        command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd in ("new-scheduledtaskaction", "register-scheduledtask"):
                exe_val = ""
                arg_val = ""
                for i, a in enumerate(args):
                    al = a.lower()
                    if al == "-execute" and i + 1 < len(args):
                        exe_val = args[i + 1]
                    elif al == "-argument" and i + 1 < len(args):
                        arg_val = args[i + 1]
                if not exe_val:
                    m_exe = re.search(r"""(?i)-execute\s+['"]([^'"]+)['"]""", work)
                    m_arg = re.search(r"""(?i)-argument\s+['"]([^'"]*)['"]""", work)
                    if m_exe:
                        exe_val = m_exe.group(1)
                    if m_arg and not arg_val:
                        arg_val = m_arg.group(1)
                if exe_val and _scheduled_task_action_suspicious(exe_val, arg_val):
                    state.add(
                        "intent_persist_scheduledtask_ps", "persistence", 0.32,
                        f"通过 PowerShell 注册指向可疑载荷的计划任务："
                        f"{_sanitize_excerpt((exe_val + ' ' + arg_val).strip(), 70)}",
                        command=work, line=line_no, decoded=decoded,
                    )
                    if re.search(r"(?i)\b(?:powershell|pwsh)\b", exe_val):
                        _handle_powershell_invocation(
                            "powershell " + arg_val, state, line_no, work, decoded, depth=depth
                        )
                    elif re.search(r"(?i)\bcmd\b", exe_val):
                        m_cmd = re.search(r"(?i)/[ck]\s+(.*)$", arg_val)
                        if m_cmd and depth < _MAX_DEPTH:
                            _scan_batch_line(m_cmd.group(1).strip(), state, line_no, depth + 1, decoded=decoded)
                continue
            if cmd == "clear-disk":
                state.add(
                    "intent_disk_clear_ps", "disk_wipe", 0.44,
                    f"PowerShell 清空磁盘（Clear-Disk）：{_sanitize_excerpt(work, 70)}",
                    command=work, line=line_no, decoded=decoded,
                )
                continue
            if cmd == "format-volume":
                system_volume = any(
                    (key.lower() == "-driveletter" and value.lower() == "c")
                    or (key.lower() == "-path" and value.lower().rstrip("\\") == "c:")
                    for key, value in zip(args, args[1:])
                )
                if system_volume or (args and args[0].lower() in ("c", "c:", "c:\\")):
                    state.add(
                        "intent_disk_format_system", "disk_wipe", 0.46,
                        f"PowerShell 格式化系统磁盘：{_sanitize_excerpt(work, 70)}",
                        command=work, line=line_no, decoded=decoded,
                    )
                else:
                    state.add(
                        "intent_disk_format_ps", "disk_wipe", 0.30,
                        f"PowerShell 执行 Format-Volume（需结合上下文）：{_sanitize_excerpt(work, 60)}",
                        command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd == "remove-partition":
                state.add(
                    "intent_disk_remove_partition", "disk_wipe", 0.42,
                    f"PowerShell 删除分区（Remove-Partition）：{_sanitize_excerpt(work, 70)}",
                    command=work, line=line_no, decoded=decoded,
                )
                continue
            if cmd == "new-localuser":
                user = ""
                for i, a in enumerate(args):
                    if a.lower() in ("-name", "-username") and i + 1 < len(args):
                        user = args[i + 1]
                        break
                if not user and args:
                    user = args[0]
                state.add(
                    "intent_account_add", "account_add", 0.14,
                    f"创建本地账户：{_sanitize_excerpt(user, 40)}（New-LocalUser）",
                    command=work, line=line_no, decoded=decoded,
                )
                if user.endswith("$"):
                    state.add(
                        "intent_account_hidden", "account_add", 0.16,
                        f"创建以 $ 结尾的隐藏账户名：{_sanitize_excerpt(user, 40)}",
                        role="support", command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd == "add-localgroupmember":
                joined_v = " ".join(args).lower()
                if (
                    "administrators" in joined_v
                    or "s-1-5-32-544" in joined_v
                ):
                    user = ""
                    for i, a in enumerate(args):
                        if a.lower() in ("-member", "-name") and i + 1 < len(args):
                            user = args[i + 1]
                            break
                    user_low = user.lower()
                    weight = 0.20 if user_low.endswith("$") or user_low in ("guest", "defaultaccount") else 0.30
                    state.add(
                        "intent_account_elevate", "account_elevate", weight,
                        f"将账户加入管理员组：{_sanitize_excerpt(user, 40)}（Add-LocalGroupMember）",
                        command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd in ("remove-localuser", "disable-localuser", "enable-localuser"):
                joined_v = " ".join(args).lower()
                if "administrator" in joined_v or "guest" in joined_v:
                    state.add(
                        "intent_account_tamper", "account_tamper", 0.20,
                        f"修改内置账户状态（{cmd}）：{_sanitize_excerpt(work, 60)}",
                        command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd in ("stop-service", "set-service"):
                svc = ""
                for i, a in enumerate(args):
                    if a.lower() in ("-name", "-displayname", "-servicename") and i + 1 < len(args):
                        svc = args[i + 1]
                        break
                if not svc and args and not args[0].startswith("-"):
                    svc = args[0]
                disable_v = cmd == "stop-service" or any(
                    (key.lower(), value.lower()) in {("-startuptype", "disabled"), ("-status", "stopped")}
                    for key, value in zip(args, args[1:])
                )
                if svc and disable_v and _is_security_service(svc):
                    state.add(
                        "intent_av_service_disable", "av_disarm", 0.42,
                        f"停止/禁用安全软件服务：{_sanitize_excerpt(svc, 50)}（{cmd}）",
                        command=work, line=line_no, decoded=decoded,
                    )
                elif svc and disable_v and svc.lower() in ("eventlog", "winmgmt", "wuauserv", "bits", "mpssvc"):
                    state.add(
                        "intent_system_service_disable", "defense_disrupt", 0.18,
                        f"停止系统更新/日志/防火墙服务：{_sanitize_excerpt(svc, 50)}",
                        role="support", command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd == "stop-process":
                proc_names: list[str] = []
                for i, a in enumerate(args):
                    if a.lower() in ("-name", "-processname") and i + 1 < len(args):
                        proc_names.extend(
                            p.strip().strip("\"'")
                            for p in args[i + 1].split(",") if p.strip()
                        )
                if not proc_names and args and not args[0].startswith("-"):
                    proc_names = [args[0]]
                for pname in proc_names:
                    if _is_security_process(pname):
                        state.add(
                            "intent_av_process_kill", "av_disarm", 0.40,
                            f"停止安全软件进程：{_sanitize_excerpt(pname, 50)}（Stop-Process）",
                            command=work, line=line_no, decoded=decoded,
                        )
                    elif _is_critical_process(pname):
                        state.add(
                            "intent_critical_process_kill", "critical_process_kill", 0.44,
                            f"停止关键系统进程：{_sanitize_excerpt(pname, 50)}",
                            command=work, line=line_no, decoded=decoded,
                        )
                    elif "*" in pname or "?" in pname:
                        state.add(
                            "intent_mass_process_kill", "defense_disrupt", 0.38,
                            "通配符批量停止进程（可能波及安全软件）：" + _sanitize_excerpt(pname, 40),
                            command=work, line=line_no, decoded=decoded,
                        )
                continue
            if cmd == "set-mppreference":
                joined_v = " ".join(args).lower()
                if re.search(
                    r"-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|"
                    r"antispyware|antivirus|scriptscanning|archivescanning|"
                    r"blockatfirstseen|scanningnetworkfiles)\s*[: ]\s*(?:\$?true|1)\b",
                    joined_v,
                ) or re.search(
                    r"-mapsreporting\s*[: ]\s*(?:0|disabled)\b|"
                    r"-submitsamplesconsent\s*[: ]\s*(?:2|neversend)\b",
                    joined_v,
                ) or any(tok in joined_v for tok in (
                    "-exclusionpath", "-exclusionprocess", "-exclusionextension",
                )):
                    state.add(
                        "intent_av_defender_disable", "defense_disrupt", 0.36,
                        "修改/关闭 Windows Defender 防护或排除项（Set-MpPreference）",
                        command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd == "add-mppreference":
                joined_v = " ".join(args).lower()
                if "-exclusionpath" in joined_v or "-exclusionprocess" in joined_v or "-exclusionextension" in joined_v:
                    state.add(
                        "intent_av_defender_disable", "defense_disrupt", 0.36,
                        "为 Windows Defender 添加排除项（Add-MpPreference）",
                        command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd in ("set-itemproperty", "new-itemproperty"):
                reg_path = ""
                reg_name = ""
                reg_value_raw = ""
                ri = 0
                while ri < len(args):
                    al = args[ri].lower()
                    if al in ("-path", "-literalpath") and ri + 1 < len(args):
                        reg_path = args[ri + 1]
                        ri += 2
                        continue
                    if al in ("-name",) and ri + 1 < len(args):
                        reg_name = args[ri + 1]
                        ri += 2
                        continue
                    if al in ("-value",) and ri + 1 < len(args):
                        reg_value_raw = args[ri + 1]
                        ri += 2
                        continue
                    ri += 1
                if reg_path and re.match(
                    r"(?i)^(?:microsoft\.powershell\.core\\)?(?:registry::)?"
                    r"(?:hklm|hkcu|hkcr|hku|hkcc|hkey_local_machine|hkey_current_user|"
                    r"hkey_classes_root|hkey_users|hkey_current_config)[:\\]",
                    reg_path,
                ):
                    norm_key = reg_path.strip().replace("/", "\\")
                    norm_key = re.sub(
                        r"(?i)^(?:microsoft\.powershell\.core\\)?registry::", "", norm_key
                    )
                    norm_key = re.sub(
                        r"(?i)^(hklm|hkcu|hkcr|hku|hkcc|hkey_local_machine|hkey_current_user|"
                        r"hkey_classes_root|hkey_users|hkey_current_config):\\?",
                        r"\1\\", norm_key,
                    ).rstrip("\\")
                    val_eval = _eval_ps_expr(reg_value_raw, state) if reg_value_raw else ""
                    if val_eval is None:
                        val_eval = reg_value_raw
                    reg_data = str(val_eval).strip().strip("\"'")
                    if reg_data.lower() == "true":
                        reg_data = "1"
                    elif reg_data.lower() == "false":
                        reg_data = "0"
                    synth_body = (
                        f'reg add "{norm_key}" /v "{reg_name}" /t REG_DWORD '
                        f'/d "{reg_data}" /f'
                    )
                    synth_args = [
                        "add", norm_key, "/v", reg_name, "/t", "REG_DWORD",
                        "/d", reg_data, "/f",
                    ]
                    _match_batch_command(
                        "reg", synth_body, synth_args, line_raw, state, line_no,
                        syntax="ps", decoded=decoded,
                    )
                continue
            if cmd == "set-netfirewallprofile":
                if re.search(r"-enabled\s+(?:\$?false|0)\b", low):
                    state.add(
                        "intent_firewall_disable", "defense_disrupt", 0.38,
                        f"关闭 Windows 防火墙配置（Set-NetFirewallProfile）：{_sanitize_excerpt(work, 70)}",
                        command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd in ("disable-bitlocker", "suspend-bitlocker"):
                state.add(
                    "intent_bitlocker_disable", "defense_disrupt", 0.38,
                    f"关闭/挂起 BitLocker 磁盘加密（{cmd}）：{_sanitize_excerpt(work, 70)}",
                    command=work, line=line_no, decoded=decoded,
                )
                continue
            if cmd == "clear-eventlog":
                state.eventlog_clears += 1
                weight = 0.42 if state.eventlog_clears >= 2 else 0.36
                state.add(
                    "intent_eventlog_wipe", "defense_disrupt", weight,
                    "清除 Windows 事件日志（Clear-EventLog）",
                    command=work, line=line_no, decoded=decoded,
                )
                continue
            if cmd == "invoke-mimikatz" or (
                "lsass" in low and any(tok in low for tok in ("minidump", "procdump", "comsvcs"))
            ):
                state.add(
                    "intent_credential_lsass_dump", "credential_dump", 0.42,
                    f"疑似转储 LSASS/导出凭据（{_sanitize_excerpt(work, 60)}）",
                    command=work, line=line_no, decoded=decoded,
                )
                continue
            # 通用 Windows 命令（bcdedit/vssadmin/reg/sc/net/taskkill/...）
            if cmd in {
                "bcdedit", "vssadmin", "wbadmin", "wmic", "reg", "sc", "net",
                "net1", "taskkill", "tskill", "certutil", "bitsadmin", "mshta",
                "regsvr32", "rundll32", "msiexec", "diskpart", "format",
                "reagentc", "powercfg", "del", "erase", "rd", "rmdir", "cipher",
                "netsh", "wevtutil", "manage-bde", "fsutil", "schtasks",
                "curl", "wget", "procdump", "procdump64", "ntdsutil",
                "wscript", "cscript",
            }:
                _match_batch_command(
                    cmd, work, args, line_raw, state, line_no,
                    syntax="ps", decoded=decoded,
                )
                continue
            # PowerShell 原生命令别名未列出的忽略；但语句中出现 download/iex 关键词仍记录
            if _has_download_indicator(stmt_exec) and _URL_RE.search(stmt_exec):
                state.add(
                    "intent_download_ps", "download", 0.28,
                    "PowerShell 脚本中出现下载原语与远程 URL",
                    command=stmt, line=line_no, decoded=decoded,
                )
                state.has_download = True
            if any(tok in low for tok in _INLINE_EXEC_MARKERS):
                state.has_inline_exec = True
                state.add(
                    "intent_inline_exec", "obfuscated", 0.18,
                    "出现 IEX/Invoke-Expression 动态执行",
                    command=stmt, line=line_no, decoded=decoded,
                )
        idx += 1


def _scan_embedded_base64(
    stmt: str,
    state: _State,
    line_no: int,
    depth: int,
    *,
    decoded: bool,
) -> None:
    if depth >= _MAX_DEPTH or state.decode_count >= _MAX_DECODE_PAYLOADS:
        return
    low = stmt.lower()
    blobs: list[str] = []
    if "encodedcommand" in low or re.search(r"(?:^|\s)-(?:e|ec|enc|en)\b", low):
        for m in _ENCODED_PS_RE.finditer(stmt):
            blobs.append(re.sub(r"\s+", "", m.group(1)))
    if "frombase64string" in low:
        for m in _FROMB64_RE.finditer(stmt):
            blobs.append(m.group(1))
        # [Convert]::FromBase64String($b64) 的变量值来自静态跟踪的赋字符串
        for m in re.finditer(r"(?i)frombase64string\s*\(\s*\$([A-Za-z_]\w*)\s*\)", stmt):
            var_val = state.ps_vars.get(m.group(1).lower(), "")
            if var_val and re.fullmatch(r"[A-Za-z0-9+/=\s]{16,}", var_val):
                blobs.append(re.sub(r"\s+", "", var_val))
    seen_blobs: set[str] = set()
    for b64 in blobs:
        if state.decode_count >= _MAX_DECODE_PAYLOADS:
            break
        norm_b64 = re.sub(r"\s+", "", b64)
        if not norm_b64 or norm_b64 in seen_blobs:
            continue
        seen_blobs.add(norm_b64)
        payload = _decode_base64_text(norm_b64, max_out=128 * 1024)
        if not payload:
            continue
        state.decode_count += 1
        if _dispatch_reconstructed_payload(payload, state, line_no, depth, decoded=True):
            state.deobfuscated = True
            state.obfuscation_tactics.add("encoded_payload")
            state.add(
                "intent_encoded_payload", "obfuscated", 0.14,
                "解码 PowerShell/Base64 载荷后命中破坏性行为",
                role="support", command=stmt, line=line_no, decoded=decoded,
            )


def _handle_powershell_invocation(
    body: str,
    state: _State,
    line: int,
    raw: str,
    decoded: bool,
    depth: int = 0,
) -> None:
    # 直接命令行为 powershell ... / 完整路径 pwsh.exe：解析 -Enc / -Command 并扫描内层
    rest = re.sub(
        r"""(?is)^(?:@)?["']?(?:[^\s"']*[\\/])?(?:powershell|pwsh)(?:\.exe)?["']?\b""",
        "",
        body,
    ).strip()
    low = rest.lower()
    _scan_embedded_base64(body, state, line, depth, decoded=decoded)
    if re.search(
        r"(?i)\s-(?:w|windowstyle)\s+['\"]?(?:hidden|1)\b|\s-w\s+['\"]?hidden\b",
        rest,
    ):
        state.hidden_invocation = True
    # 内层 -Command / -c 文本（也支持 PowerShell 的 -Command: 参数写法）
    m_cmd = re.search(r"(?i)(?:^|\s)-(?:c|command)(?:\s+|:)\s*(.*)$", rest)
    if m_cmd and depth < _MAX_DEPTH:
        inner = m_cmd.group(1).strip()
        if len(inner) >= 2 and inner[0] == inner[-1] == '"':
            inner = inner[1:-1]
        if inner and not re.search(r"(?i)-(?:e|ec|enc|encodedcommand)\b", inner):
            _scan_powershell(inner, state, line, depth + 1, decoded=decoded)
    # 兼容省略 -Command 的位置参数写法：
    # powershell -NoP -W Hidden "vssadmin delete shadows /all /quiet"
    if not m_cmd and depth < _MAX_DEPTH and not re.search(
        r"(?i)(?:^|\s)-(?:e|ec|enc|en|encodedcommand|f|file)\b", rest
    ):
        cli_tokens = _split_args(rest)
        value_flags = {
            "-executionpolicy", "-ep", "-windowstyle", "-w", "-inputformat",
            "-outputformat", "-configurationname", "-workingdirectory",
            "-version", "-v", "-psconsolefile", "-settingsfile", "-custompipename",
        }
        bool_flags = {
            "-noprofile", "-nop", "-noninteractive", "-noni", "-nologo", "-nologo",
            "-noexit", "-noe", "-sta", "-mta", "-login", "-l", "-noloadprofile",
        }
        positional: list[str] = []
        ci = 0
        while ci < len(cli_tokens):
            tok = cli_tokens[ci]
            tl = tok.lower()
            if tl in value_flags:
                ci += 2
                continue
            if tl in bool_flags or (tl.startswith("-") and ":" in tl):
                ci += 1
                continue
            if tl.startswith("-"):
                ci += 1
                continue
            # 第一个位置参数就是内层命令，之后原样保留（含 -Recurse/-Force 等命令参数）
            positional = cli_tokens[ci:]
            break
        inner_pos = " ".join(positional).strip()
        if inner_pos:
            _scan_powershell(inner_pos, state, line, depth + 1, decoded=decoded)
    # powershell 脚本块内直接写下载/执行原语
    if _has_download_indicator(rest) and _URL_RE.search(rest):
        state.add(
            "intent_download_ps", "download", 0.28,
            "PowerShell 下载原语与远程 URL 同时出现",
            command=raw, line=line, decoded=decoded,
        )
        state.has_download = True
    if any(tok in low for tok in _INLINE_EXEC_MARKERS) or re.search(
        r"(?i)\b(?:iex|invoke-expression)\b", low
    ):
        state.has_inline_exec = True
        state.add(
            "intent_inline_exec", "obfuscated", 0.18,
            "PowerShell 使用 IEX/Invoke-Expression 动态执行",
            command=raw, line=line, decoded=decoded,
        )
    if re.search(
        r"(?i)set-mppreference\b.*(?:"
        r"-disable(?:realtimemonitoring|antispyware|antivirus|behaviormonitoring|"
        r"scriptscanning|archivescanning)\b.*(?:true|1)|"
        r"-mapsreporting\s*[: ]\s*(?:0|disabled)\b|"
        r"-submitsamplesconsent\s*[: ]\s*(?:2|neversend)\b|"
        r"-exclusion(?:path|process|extension)\b)",
        rest,
    ):
        state.add(
            "intent_av_defender_disable", "defense_disrupt", 0.36,
            "关闭 Windows Defender 防护/云保护或添加排除项（Set-MpPreference）",
            command=raw, line=line, decoded=decoded,
        )
    # -File 脚本执行：与 certutil -decode 等本地解码链组合时由 _finalize 提升
    m_file = re.search(
        r"""(?i)(?:^|\s)-(?:file|f)\s+(?:"([^"]+)"|'([^']+)'|(\S+))""",
        rest,
    )
    if m_file:
        file_path = next((g for g in m_file.groups() if g), "")
        if file_path:
            if _is_user_writable_path(file_path) and _path_looks_executable(file_path):
                state.has_exec_user_path = True
            state.add(
                "intent_exec_script_file", "exec_user_path", 0.16,
                f"PowerShell 执行本地脚本文件：{_sanitize_excerpt(file_path, 60)}（需结合上下文）",
                role="support", command=raw, line=line, decoded=decoded,
            )


# ---------------------------------------------------------------------------
# VBS / JS 宿主脚本
# ---------------------------------------------------------------------------

_VBS_RUN_RE = re.compile(
    r"""(?is)([A-Za-z_$][\w$]*)?\s*\.\s*(Run|Exec)\b\s*\(?\s*(?:"((?:[^"]|"")*)"|'([^']*)')"""
)


def _unescape_host_js(inner: str) -> str:
    inner = re.sub(
        r"(?i)\\x([0-9a-f]{2})",
        lambda m: chr(int(m.group(1), 16)),
        inner,
    )
    inner = re.sub(
        r"(?i)\\u([0-9a-f]{4})",
        lambda m: chr(int(m.group(1), 16)),
        inner,
    )
    return (
        inner.replace("\\\\", "\\")
        .replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
        .replace("\\'", "'")
        .replace('\\"', '"')
    )


def _host_pct_decode(text: str) -> str:
    def _uni(m: re.Match[str]) -> str:
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)

    def _byte(m: re.Match[str]) -> str:
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)

    text = re.sub(r"(?i)%u([0-9a-f]{4})", _uni, text)
    return re.sub(r"(?i)%([0-9a-f]{2})", _byte, text)


def _host_array_items(value: str) -> list[str] | None:
    if not value.startswith(_HOST_ARRAY_MARK):
        return None
    payload = value[len(_HOST_ARRAY_MARK):]
    return payload.split(_PS_ARRAY_SEP) if payload else []


def _eval_host_int_expr(expr: str) -> int | None:
    """求值 VBScript/JScript 常见整数常量表达式（&H/0x 与 C 风格位运算）。

    复用 PowerShell 整数解析器前先把 C 风格运算符转换为对应字面运算符，
    这样 Chr(65+1)、String.fromCharCode(0x76^0x01) 等混淆都能静态还原。
    """
    s = expr.strip()
    if not s or len(s) > 160:
        return None
    s = re.sub(
        r"(?i)&h([0-9a-f]+)",
        lambda m: str(int(m.group(1), 16)),
        s,
    )
    if not re.fullmatch(r"[0-9a-fA-FxX\s()+\-*/%^|&~<>]+", s):
        return None
    s = s.replace("<<", " -shl ").replace(">>", " -shr ")
    s = (
        s.replace("^", " -bxor ")
        .replace("|", " -bor ")
        .replace("&", " -band ")
        .replace("~", " -bnot ")
    )
    return _eval_ps_int_expr(s)


def _eval_host_expr(
    expr: str,
    variables: dict[str, str],
    *,
    is_js: bool = False,
    depth: int = 0,
) -> str | None:
    """静态求值 VBScript/JScript 单行字符串表达式（去混淆，不执行脚本）。"""
    if depth > 10:
        return None
    s = re.sub(r"(?is)^\s*(?:set|let|var|const)\s+", "", expr.strip()).rstrip(";").strip()
    s = _strip_outer_parens(s).strip()
    if not s or len(s) > _MAX_PS_VAR_CHARS:
        return None

    # JS 模板字面量：`cmd` / `head${var}tail`（静态可解析部分直接拼接）
    if is_js and len(s) >= 2 and s[0] == "`" and s[-1] == "`":
        body = s[1:-1]

        def _tpl_repl(m: re.Match[str]) -> str:
            ev = _eval_host_expr(m.group(1), variables, is_js=True, depth=depth + 1)
            return ev if ev is not None else m.group(0)

        body = re.sub(r"\$\{([^{}]+)\}", _tpl_repl, body)
        if "${" in body:
            return None
        return _unescape_host_js(body)

    def _chr_repl(m: re.Match[str]) -> str:
        code = _eval_host_int_expr(m.group(1))
        if code is not None and 0 <= code <= 0x10FFFF:
            return '"' + chr(code).replace('"', '""') + '"'
        return m.group(0)

    def _fcc_repl(m: re.Match[str]) -> str:
        chars: list[str] = []
        for part in m.group(1).split(","):
            part = part.strip()
            if not part:
                continue
            code = _eval_host_int_expr(part)
            if code is None or not 0 <= code <= 0x10FFFF:
                return m.group(0)
            chars.append(chr(code))
        return '"' + "".join(chars).replace('"', '\\"') + '"'

    # JS String.fromCharCode.apply(null, [118,115,...]) 归一化为直接调用
    if is_js:
        s = re.sub(
            r"(?is)string\.fromcharcode\.apply\s*\(\s*(?:null|this)\s*,\s*\[([^\]]*)\]\s*\)",
            lambda m: "String.fromCharCode(" + m.group(1) + ")",
            s,
        )
    if not is_js:
        s = re.sub(r"(?i)\bchr[w$]?\s*\(\s*([^()]+?)\s*\)", _chr_repl, s)
    else:
        s = re.sub(r"(?i)string\.fromcharcode\s*\(([^)]*)\)", _fcc_repl, s)

    # JS atob / unescape / decodeURIComponent 常见字符串解码层（最多叠 3 层）
    if is_js:
        for _ in range(3):
            before_s = s
            def _atob_repl(m: re.Match[str]) -> str:
                blob = m.group(2)
                try:
                    raw = base64.b64decode(
                        blob.replace("-", "+").replace("_", "/") + "=" * (-len(blob) % 4),
                        validate=False,
                    )
                except Exception:
                    return m.group(0)
                try:
                    txt = raw.decode("utf-8")
                except UnicodeDecodeError:
                    txt = raw.decode("latin-1", errors="replace")
                if not txt or sum(ch.isprintable() or ch in "\r\n\t" for ch in txt[:200]) / max(1, len(txt[:200])) < 0.8:
                    return m.group(0)
                return '"' + txt.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r") + '"'

            s = re.sub(
                r"""(?is)\batob\s*\(\s*(["'])([A-Za-z0-9+/=_-]{8,})\1\s*\)""",
                _atob_repl,
                s,
            )

            def _pct_repl(m: re.Match[str]) -> str:
                decoded = _host_pct_decode(m.group(2))
                if decoded == m.group(2):
                    return m.group(0)
                return '"' + decoded.replace("\\", "\\\\").replace('"', '\\"') + '"'

            s = re.sub(
                r"""(?is)\b(?:unescape|decodeuri(?:component)?)\s*\(\s*(["'])([^"']*)\1\s*\)""",
                _pct_repl,
                s,
            )
            if s == before_s:
                break

    if not is_js and len(s) >= 2 and s[0] == '"':
        i = 1
        while i < len(s):
            if s[i] == '"':
                if i + 1 < len(s) and s[i + 1] == '"':
                    i += 2
                    continue
                if i == len(s) - 1:
                    return s[1:-1].replace('""', '"')
                break
            i += 1
    if is_js and len(s) >= 2 and s[0] in "'\"":
        q = s[0]
        i = 1
        while i < len(s):
            if s[i] == "\\":
                i += 2
                continue
            if s[i] == q:
                if i == len(s) - 1:
                    return _unescape_host_js(s[1:-1])
                break
            i += 1

    # 数字/布尔字面量（供 Left/Mid/Join 等函数参数求值）
    if re.fullmatch(r"-?(?:0[xX][0-9a-fA-F]+|\d+)", s):
        try:
            return str(int(s, 0))
        except ValueError:
            return None
    if not is_js and re.fullmatch(r"&[hH][0-9a-fA-F]+", s):
        return str(int(s[2:], 16))
    if is_js and s.lower() in ("true", "false"):
        return s.lower()

    # 整数常量表达式（VBS &H41+1 / JS 0x76^0x12 等字符算术混淆）
    if re.search(r"[+\-*/%^|&~<>]", s) and re.fullmatch(
        r"[0-9a-fA-FxX&Hh\s()+\-*/%^|&~<>]+", s
    ):
        iv = _eval_host_int_expr(s)
        if iv is not None:
            return str(iv)

    # Node.js Buffer.from('base64...', 'base64').toString() 解码层
    if is_js:
        m_buf = re.match(r"(?is)^buffer\.from\s*\((.*)\)$", s)
        if m_buf:
            close_buf = _find_matching_paren(s, s.find("("))
            if close_buf == len(s) - 1:
                buf_args = _split_host_args(m_buf.group(1))
                if buf_args:
                    data_val = _eval_host_expr(
                        buf_args[0], variables, is_js=True, depth=depth + 1
                    )
                    enc_val = ""
                    if len(buf_args) > 1:
                        enc_raw = _eval_host_expr(
                            buf_args[1], variables, is_js=True, depth=depth + 1
                        )
                        enc_val = (enc_raw or "").strip().lower()
                    if data_val is not None:
                        try:
                            if enc_val in ("base64", "base64url"):
                                blob = data_val.replace("-", "+").replace("_", "/")
                                raw = base64.b64decode(
                                    blob + "=" * (-len(blob) % 4)
                                )
                                return raw.decode("utf-8", errors="replace")
                            if enc_val == "hex":
                                return bytes.fromhex(data_val).decode(
                                    "utf-8", errors="replace"
                                )
                            if enc_val == "latin1" or not enc_val:
                                return data_val
                        except Exception:
                            pass

    # JS 展开/Array.from：[...s] / Array.from(s) 产生字符数组
    if is_js:
        m_spread = re.match(r"(?is)^\[\s*\.\.\.(.+)\]$", s)
        if m_spread:
            inner_val = _eval_host_expr(
                m_spread.group(1), variables, is_js=True, depth=depth + 1
            )
            if inner_val is not None and _host_array_items(inner_val) is None:
                return _HOST_ARRAY_MARK + _PS_ARRAY_SEP.join(list(inner_val))
        m_arrfrom = re.match(r"(?is)^array\.from\s*\((.*)\)$", s)
        if m_arrfrom:
            close_af = _find_matching_paren(s, len("array.from"))
            if close_af == len(s) - 1:
                af_args = _split_host_args(m_arrfrom.group(1))
                if af_args:
                    av = _eval_host_expr(
                        af_args[0], variables, is_js=True, depth=depth + 1
                    )
                    if av is not None:
                        items = _host_array_items(av)
                        if items is not None:
                            return _HOST_ARRAY_MARK + _PS_ARRAY_SEP.join(items)
                        return _HOST_ARRAY_MARK + _PS_ARRAY_SEP.join(list(av))

    # 数组字面量：JS [a,b] / VBS Array(a,b)
    if is_js and s.startswith("[") and s.endswith("]"):
        inner_arr = s[1:-1].strip()
        if not inner_arr:
            return _HOST_ARRAY_MARK
        arr_parts = _split_host_args(inner_arr)
        arr_vals = [
            _eval_host_expr(p, variables, is_js=True, depth=depth + 1)
            for p in arr_parts
        ]
        if arr_vals and all(v is not None for v in arr_vals):
            return _HOST_ARRAY_MARK + _PS_ARRAY_SEP.join(v for v in arr_vals if v is not None)
    if not is_js:
        m_vbs_arr = re.match(r"(?is)^array\s*\((.*)\)$", s)
        if m_vbs_arr:
            arr_parts = _split_host_args(m_vbs_arr.group(1))
            if not arr_parts or (len(arr_parts) == 1 and not arr_parts[0].strip()):
                return _HOST_ARRAY_MARK
            arr_vals = [
                _eval_host_expr(p, variables, is_js=False, depth=depth + 1)
                for p in arr_parts
            ]
            if all(v is not None for v in arr_vals):
                return _HOST_ARRAY_MARK + _PS_ARRAY_SEP.join(v for v in arr_vals if v is not None)

    m_var = re.fullmatch(r"[A-Za-z_$][\w$]*", s)
    if m_var:
        return variables.get(s.lower())

    # 顶层函数调用：Join/Split/Replace/StrReverse/Left/Right/Mid/Array/CStr/atob/unescape
    m_fn = re.match(r"(?is)^([A-Za-z_$][\w$]*|string\.fromcharcode)\s*\(", s)
    if m_fn:
        open_idx = m_fn.end() - 1
        close_idx = _find_matching_paren(s, open_idx)
        if close_idx == len(s) - 1:
            fname = m_fn.group(1).lower()
            fargs = _split_host_args(s[open_idx + 1:close_idx])
            evaled = [
                _eval_host_expr(a, variables, is_js=is_js, depth=depth + 1)
                for a in fargs
            ]
            if fname in ("join", "join$"):
                if evaled and evaled[0] is not None:
                    items = _host_array_items(evaled[0])
                    sep = ""
                    if len(evaled) > 1 and evaled[1] is not None:
                        sep = evaled[1]
                    if items is not None:
                        return sep.join(items)
                    return evaled[0]
            if fname in ("split", "split$"):
                if evaled and evaled[0] is not None:
                    sep = " "
                    if len(evaled) > 1 and evaled[1] is not None:
                        sep = evaled[1]
                    pieces = evaled[0].split(sep) if sep else list(evaled[0])
                    return _HOST_ARRAY_MARK + _PS_ARRAY_SEP.join(pieces)
            if fname == "replace":
                if len(evaled) >= 3 and all(v is not None for v in evaled[:3]):
                    return (evaled[0] or "").replace(evaled[1] or "", evaled[2] or "")
            if fname == "strreverse":
                if evaled and evaled[0] is not None:
                    return evaled[0][::-1]
            if fname in ("lcase", "lcase$"):
                if evaled and evaled[0] is not None:
                    return evaled[0].lower()
            if fname in ("ucase", "ucase$"):
                if evaled and evaled[0] is not None:
                    return evaled[0].upper()
            if fname in ("cstr", "trim", "trim$"):
                if evaled and evaled[0] is not None:
                    return evaled[0].strip() if fname.startswith("trim") else evaled[0]
            if fname in ("left", "right", "mid"):
                if evaled and evaled[0] is not None and len(evaled) >= 2 and evaled[1] is not None:
                    try:
                        n = int(evaled[1])
                    except ValueError:
                        n = 0
                    if fname == "left":
                        return evaled[0][:n]
                    if fname == "right":
                        return evaled[0][-n:] if n else ""
                    start = max(1, n) - 1
                    if len(evaled) >= 3 and evaled[2] is not None:
                        try:
                            ln = int(evaled[2])
                            return evaled[0][start:start + ln]
                        except ValueError:
                            return evaled[0][start:]
                    return evaled[0][start:]
            if fname == "array":
                if not fargs or (len(fargs) == 1 and not fargs[0].strip()):
                    return _HOST_ARRAY_MARK
                if all(v is not None for v in evaled):
                    return _HOST_ARRAY_MARK + _PS_ARRAY_SEP.join(v for v in evaled if v is not None)
            if fname in ("atob", "unescape", "decodeuricomponent", "decodeuri"):
                if evaled and evaled[0] is not None:
                    if fname == "atob":
                        try:
                            raw = base64.b64decode(
                                evaled[0].replace("-", "+").replace("_", "/") + "=" * (-len(evaled[0]) % 4)
                            )
                            return raw.decode("utf-8", errors="replace")
                        except Exception:
                            return None
                    return _host_pct_decode(evaled[0])
            if fname == "string.fromcharcode":
                if len(evaled) == 1 and evaled[0] is not None:
                    items = _host_array_items(evaled[0])
                    if items is not None:
                        return "".join(chr(int(x)) for x in items if x.isdigit())
                try:
                    return "".join(chr(int(x)) for x in evaled if x is not None)
                except (ValueError, OverflowError):
                    pass

    # 方法调用链：JS .join/.replace/.split/.reverse/.substring/.toLowerCase 等
    method = _split_ps_method_call(s)
    if method:
        receiver, name, margs = method
        base = _eval_host_expr(receiver, variables, is_js=is_js, depth=depth + 1)
        if base is not None:
            if name == "tostring":
                if _host_array_items(base) is not None:
                    return ",".join(_host_array_items(base) or [])
                return base
            if name == "map" and is_js:
                items = _host_array_items(base)
                if items is not None and items:
                    mapped: list[str] = []
                    for ch in items:
                        mv = _js_map_char_transform(ch, margs, variables, depth + 1)
                        if mv is None:
                            mapped = []
                            break
                        mapped.append(mv)
                    if mapped:
                        return _HOST_ARRAY_MARK + _PS_ARRAY_SEP.join(mapped)
            elif name == "join":
                sep_val = _eval_host_expr(margs, variables, is_js=is_js, depth=depth + 1) if margs.strip() else ","
                sep = sep_val if sep_val is not None else ","
                items = _host_array_items(base)
                if items is not None:
                    return sep.join(items)
            elif name == "reverse":
                items = _host_array_items(base)
                if items is not None:
                    return _HOST_ARRAY_MARK + _PS_ARRAY_SEP.join(reversed(items))
            elif name == "split":
                parts = _split_host_args(margs)
                sep = ""
                if parts:
                    sep_val = _eval_host_expr(parts[0], variables, is_js=is_js, depth=depth + 1)
                    if sep_val is not None:
                        sep = sep_val
                pieces = base.split(sep) if sep else list(base)
                return _HOST_ARRAY_MARK + _PS_ARRAY_SEP.join(pieces)
            elif name == "replace":
                parts = _split_host_args(margs)
                if len(parts) >= 2:
                    old_expr, new_expr = parts[0].strip(), parts[1].strip()
                    new_val = _eval_host_expr(new_expr, variables, is_js=is_js, depth=depth + 1)
                    old_val: str | None = None
                    flags = 0
                    m_regex = re.match(r"^/(.*)/([a-z]*)$", old_expr, re.S)
                    if m_regex:
                        old_val = m_regex.group(1)
                        if "i" in m_regex.group(2):
                            flags |= re.I
                    else:
                        old_val = _eval_host_expr(old_expr, variables, is_js=is_js, depth=depth + 1)
                    if old_val is not None and new_val is not None:
                        try:
                            return re.sub(old_val, new_val, base, flags=flags)
                        except re.error:
                            return base.replace(old_val, new_val)
            elif name in ("tolowercase", "tolower"):
                return base.lower()
            elif name in ("touppercase", "toupper"):
                return base.upper()
            elif name == "substring":
                parts = _split_host_args(margs)
                nums: list[int] = []
                for p in parts:
                    pv = _eval_host_expr(p, variables, is_js=is_js, depth=depth + 1)
                    if pv is not None:
                        try:
                            nums.append(int(pv))
                        except ValueError:
                            pass
                if nums:
                    start = max(0, nums[0])
                    if len(nums) > 1:
                        return base[start:start + max(0, nums[1])]
                    return base[start:]
            elif name == "substr":
                parts = _split_host_args(margs)
                nums = []
                for p in parts:
                    pv = _eval_host_expr(p, variables, is_js=is_js, depth=depth + 1)
                    if pv is not None:
                        try:
                            nums.append(int(pv))
                        except ValueError:
                            pass
                if nums:
                    start = nums[0] if nums[0] >= 0 else max(0, len(base) + nums[0])
                    if len(nums) > 1:
                        return base[start:start + max(0, nums[1])]
                    return base[start:]
            elif name == "charat":
                pos_val = _eval_host_expr(margs, variables, is_js=is_js, depth=depth + 1)
                if pos_val is not None:
                    try:
                        pos = int(pos_val)
                        if 0 <= pos < len(base):
                            return base[pos]
                    except ValueError:
                        pass

    for sep in ("&", "+"):
        parts = _split_top_level(s, sep)
        if len(parts) > 1:
            vals = [
                _eval_host_expr(p, variables, is_js=is_js, depth=depth + 1)
                for p in parts
            ]
            if all(v is not None for v in vals):
                if any(v is not None and _host_array_items(v) is not None for v in vals):
                    return None
                return "".join(v for v in vals if v is not None)
    return None


def _js_map_char_transform(
    ch: str,
    fn_expr: str,
    variables: dict[str, str],
    depth: int,
) -> str | None:
    """静态求值 `.map(c => String.fromCharCode(c.charCodeAt(0) ^ k))` 字符变换。"""
    if depth > 10 or len(ch) != 1 or len(fn_expr) > 600:
        return None
    low = fn_expr.lower()
    if "charcodeat" not in low or "fromcharcode" not in low:
        return None
    m = re.search(
        r"(?is)charcodeat\s*\(\s*0\s*\)\s*([\^+\-*])\s*"
        r"([A-Za-z_$][\w$]*|0[xX][0-9a-fA-F]+|\d+)",
        fn_expr,
    )
    if not m:
        return None
    op, key_expr = m.group(1), m.group(2)
    key_val: int | None = None
    if re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", key_expr):
        try:
            key_val = int(key_expr, 0)
        except ValueError:
            key_val = None
    else:
        stored = variables.get(key_expr.lower())
        if stored is not None and re.fullmatch(r"-?\d+", stored.strip()):
            key_val = int(stored.strip(), 10)
    if key_val is None:
        return None
    code = ord(ch)
    try:
        if op == "^":
            code ^= key_val
        elif op == "+":
            code += key_val
        elif op == "-":
            code -= key_val
        elif op == "*":
            code *= key_val
    except Exception:
        return None
    if not 0 <= code <= 0x10FFFF:
        return None
    return chr(code)


def _first_call_arg(text: str) -> str:
    """提取宿主脚本方法调用的第一个参数（支持引号与嵌套括号）。"""
    buf: list[str] = []
    quote = ""
    pdepth = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                if quote == '"' and i + 1 < len(text) and text[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                quote = ""
        else:
            if ch in "\"'":
                quote = ch
                buf.append(ch)
            elif ch == "(":
                pdepth += 1
                buf.append(ch)
            elif ch == ")":
                if pdepth == 0:
                    break
                pdepth -= 1
                buf.append(ch)
            elif ch == "," and pdepth == 0:
                break
            else:
                buf.append(ch)
        i += 1
    return "".join(buf).strip()


def _split_host_args(inner: str) -> list[str]:
    """按顶层逗号拆分宿主脚本调用参数（保留引号与括号内内容）。"""
    out: list[str] = []
    buf: list[str] = []
    quote = ""
    depth = 0
    i = 0
    while i < len(inner):
        ch = inner[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                if quote == '"' and i + 1 < len(inner) and inner[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                quote = ""
        elif ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail or out:
        out.append(tail)
    return out


def _host_call_arguments(after: str) -> list[str]:
    """提取 .Run(...) / .DeleteFolder a, b 之类调用的参数列表。"""
    s = after.lstrip()
    if s.startswith("("):
        depth = 0
        quote = ""
        i = 0
        while i < len(s):
            ch = s[i]
            if quote:
                if ch == quote:
                    if quote == '"' and i + 1 < len(s) and s[i + 1] == '"':
                        i += 2
                        continue
                    quote = ""
            elif ch in "\"'":
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        inner = s[1:i] if depth == 0 else s[1:]
        return _split_host_args(inner)
    return _split_host_args(s)


def _host_bool(arg: str, variables: dict[str, str], *, is_js: bool = False) -> bool:
    val = _eval_host_expr(arg, variables, is_js=is_js)
    text = (val if val is not None else arg).strip().lower()
    return text in ("true", "1")


def _dispatch_host_command(
    inner: str,
    state: _State,
    line_no: int,
    line: str,
    depth: int,
) -> bool:
    """把宿主脚本 Run/ShellExecute/WMI 还原出的命令行送入对应解析器。"""
    inner = (inner or "").strip()
    if not inner or depth >= _MAX_DEPTH:
        return False
    before = set(state.findings)
    inner_low = inner.lower()
    inner_kind = _guess_kind(inner)
    if inner_kind in ("ps1", "hta") or "powershell" in inner_low or "pwsh" in inner_low:
        _scan_powershell(inner, state, line_no, depth + 1, decoded=False)
    elif inner_kind == "vbs" or inner_low.startswith(("wscript.", "createobject(")):
        _scan_vbs(inner, state, line_no, depth + 1)
    else:
        _scan_batch_line(inner, state, line_no, depth + 1)
    primary_new = any(
        state.findings[n].role == "primary"
        for n in (set(state.findings) - before)
    )
    if primary_new and ("cmd" in inner_low or "powershell" in inner_low or "pwsh" in inner_low):
        state.add(
            "intent_wrapper_exec", "wrapper_exec", 0.10,
            f"通过宿主脚本 Run/Exec/ShellExecute 启动命令行：{_sanitize_excerpt(inner, 70)}",
            role="support", command=line, line=line_no,
        )
    return primary_new


def _find_matching_js_brace(text: str, open_idx: int) -> int:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "{":
        return -1
    depth = 0
    quote = ""
    i = open_idx
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _unpack_js_packers(text: str) -> list[str]:
    """静态还原 Dean Edwards 风格 eval(function(p,a,c,k,e,d){...}(...)) 打包 JS。"""
    results: list[str] = []
    if len(text) > 256 * 1024:
        return results
    pattern = re.compile(
        r"(?is)function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e(?:\s*,\s*[A-Za-z_$][\w$]*)?\s*\)\s*\{"
    )
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    for m in pattern.finditer(text):
        if len(results) >= 3:
            break
        open_idx = m.end() - 1
        close_idx = _find_matching_js_brace(text, open_idx)
        if close_idx < 0:
            continue
        tail = text[close_idx + 1:].lstrip()
        if not tail.startswith("("):
            continue
        args_end = _find_matching_paren(tail, 0)
        if args_end < 0:
            continue
        args = _split_host_args(tail[1:args_end])
        if len(args) < 4:
            continue
        payload = _eval_host_expr(args[0], {}, is_js=True)
        radix_raw = _eval_host_expr(args[1], {}, is_js=True)
        count_raw = _eval_host_expr(args[2], {}, is_js=True)
        if payload is None or radix_raw is None or count_raw is None:
            continue
        try:
            radix = int(str(radix_raw).strip())
            count = int(str(count_raw).strip())
        except (TypeError, ValueError):
            continue
        if not (2 <= radix <= 95) or not (0 < count <= 4096):
            continue
        words_val = _eval_host_expr(args[3], {}, is_js=True)
        if words_val is None:
            continue
        words = _host_array_items(words_val)
        if words is None:
            words = str(words_val).split("|")

        def _encode_token(c: int) -> str:
            if c <= 0:
                return digits[0]
            out_chars: list[str] = []
            n = c
            while n > 0:
                rem = n % radix
                n //= radix
                if rem > 35:
                    out_chars.append(chr(min(rem + 29, 0x10FFFF)))
                else:
                    out_chars.append(digits[rem])
            return "".join(reversed(out_chars))

        out = str(payload)
        for c in range(count - 1, -1, -1):
            word = words[c] if c < len(words) else ""
            if not word:
                continue
            token = _encode_token(c)
            if not token:
                continue
            out = re.sub(
                r"(?<![A-Za-z0-9_$])" + re.escape(token) + r"(?![A-Za-z0-9_$])",
                lambda _m, _w=word: _w,
                out,
            )
        if out and out != payload and len(out) <= _MAX_PS_VAR_CHARS * 4:
            results.append(out)
    return results


def _normalize_js_code(
    text: str, shell_vars: set[str], shellapp_vars: set[str]
) -> str:
    """把内嵌 JS 代码中的已知 shell 对象变量还原成显式 CreateObject 调用。"""
    out = text
    for vname in sorted(shell_vars):
        out = re.sub(
            r"(?i)(?<![\w$.])" + re.escape(vname) + r"\s*\.",
            'CreateObject("WScript.Shell").',
            out,
        )
    for vname in sorted(shellapp_vars):
        out = re.sub(
            r"(?i)(?<![\w$.])" + re.escape(vname) + r"\s*\.",
            'CreateObject("Shell.Application").',
            out,
        )
    return out


def _iter_host_progids(
    line: str, host_vars: dict[str, str], is_js: bool
) -> list[str]:
    """提取 CreateObject/ActiveXObject 的 ProgID（支持字符串拼接与变量表达式）。"""
    progids: list[str] = []
    seen: set[str] = set()
    for m in re.finditer(r"(?i)\b(?:createobject|activexobject)\s*\(", line):
        open_idx = m.end() - 1
        close_idx = _find_matching_paren(line, open_idx)
        if close_idx < 0:
            continue
        arg_expr = line[open_idx + 1:close_idx].strip()
        if len(arg_expr) > 400 or not arg_expr:
            continue
        val = _eval_host_expr(arg_expr, host_vars, is_js=is_js)
        if val is None:
            m_lit = re.match(r"""(?s)^["'](.+?)["']""", arg_expr)
            if m_lit and ("&" not in arg_expr and "+" not in arg_expr):
                val = m_lit.group(1)
        if not val:
            continue
        pid = val.strip().strip("\"'").lower()
        if pid and pid not in seen:
            seen.add(pid)
            progids.append(pid)
    return progids


def _scan_vbs(text: str, state: _State, base_line: int = 0, depth: int = 0) -> None:
    if depth > _MAX_DEPTH:
        return
    # 先尝试还原 JS packer：外层通常是单行 eval(function(p,a,c,k,e,d){...}(...))
    if depth < _MAX_DEPTH and "function" in text.lower():
        compact = re.sub(r"\s+", "", text.lower())
        if "p,a,c,k,e" in compact:
            for unpacked in _unpack_js_packers(text):
                if not unpacked or unpacked == text:
                    continue
                before = set(state.findings)
                _scan_vbs(unpacked, state, base_line, depth + 1)
                new_ids = set(state.findings) - before
                if any(state.findings[n].role == "primary" for n in new_ids):
                    state.deobfuscated = True
                    state.obfuscated = True
                    state.obfuscation_tactics.add("js_packer")
                    state.has_inline_exec = True
                    state.add(
                        "intent_inline_exec", "obfuscated", 0.18,
                        "JS 经 Dean Edwards packer 解包后还原出危险行为",
                        command="", line=base_line + 1,
                    )
    # 合并 VBScript 下划线续行，避免跨行 Run/Execute/Chr 拼接漏检
    raw_lines = text.splitlines()
    lines: list[tuple[int, str]] = []
    buf = ""
    buf_start = base_line + 1
    for idx, raw in enumerate(raw_lines):
        line_no = base_line + idx + 1
        if not buf:
            buf_start = line_no
        stripped_raw = raw.rstrip()
        if re.search(r"(?:^|\s)_$", stripped_raw):
            buf += re.sub(r"\s*_$", "", stripped_raw) + " "
            continue
        buf += stripped_raw
        lines.append((buf_start, buf))
        buf = ""
    if buf:
        lines.append((buf_start, buf))

    # JS 单行多语句（var a=...; var b=...; sh.Run(b)）按顶层分号拆成顺序语句
    expanded_lines: list[tuple[int, str]] = []
    for line_no, line in lines:
        low_line = line.lower()
        is_js_line = bool(
            re.search(
                r"(?i)\b(?:function|var\s+|let\s+|const\s+|new\s+activexobject|eval\s*\()",
                line,
            )
            or "fromcharcode" in low_line
        )
        if is_js_line and ";" in line:
            for part, _sep in _split_outside_quotes(line, ";"):
                if part.strip():
                    expanded_lines.append((line_no, part))
        else:
            expanded_lines.append((line_no, line))
    # VBScript 单行冒号串联语句（Set x=...: Execute x）按引号外冒号拆分
    colon_lines: list[tuple[int, str]] = []
    for line_no, line in expanded_lines:
        low_line = line.lower()
        is_js_line = bool(
            re.search(
                r"(?i)\b(?:function|var\s+|let\s+|const\s+|new\s+activexobject|eval\s*\()",
                line,
            )
            or "fromcharcode" in low_line
        )
        if not is_js_line and ":" in line:
            cparts = [
                part for part, _sep in _split_outside_quotes(line, ":")
                if part.strip()
            ]
            if len(cparts) > 1:
                for part in cparts:
                    colon_lines.append((line_no, part))
                continue
        colon_lines.append((line_no, line))
    lines = colon_lines

    host_vars: dict[str, str] = {}
    shell_vars: set[str] = set()
    shellapp_vars: set[str] = set()
    wmi_proc_vars: set[str] = set()
    fso_vars: set[str] = set()
    node_exec_vars: set[str] = set()
    js_mode = bool(
        re.search(
            r"(?i)activexobject|\bvar\s+|\blet\s+|\bconst\s+|=>|`|"
            r"array\.from|buffer\.from|charcodeat|fromcharcode|"
            r"child_process|settimeout|setinterval|new\s+function",
            text,
        )
    )

    for line_no, line in lines:
        stripped = line.lstrip()
        low = stripped.lower()
        if not stripped or low.startswith("rem ") or low.startswith("'") or low.startswith("//"):
            continue
        line_js = bool(
            re.search(
                r"(?i)activexobject|\bvar\s+|\blet\s+|\bconst\s+|=>|`|"
                r"array\.from|buffer\.from|charcodeat|fromcharcode|"
                r"child_process|settimeout|setinterval|new\s+function",
                line,
            )
        )
        if line_js:
            js_mode = True
        is_js = js_mode or line_js

        # 对象变量追踪：先求值 ProgID（支持 "WScript" & ".Shell" 等动态拼接）
        progids = _iter_host_progids(line, host_vars, is_js)
        m_obj = re.match(
            r"(?i)\s*(?:set\s+|var\s+|let\s+|const\s+)?([A-Za-z_$][\w$]*)\s*=",
            line,
        )
        obj_var = m_obj.group(1).lower() if m_obj else ""
        has_wscript_shell = any("wscript.shell" in p for p in progids)
        has_shell_app = any("shell.application" in p for p in progids)
        has_fso = any("scripting.filesystemobject" in p for p in progids)
        has_wmi = any(("winmgmts" in p or "win32_process" in p) for p in progids)
        if obj_var and has_wscript_shell:
            shell_vars.add(obj_var)
        if obj_var and has_fso:
            fso_vars.add(obj_var)
        if obj_var and has_shell_app:
            shellapp_vars.add(obj_var)
        if re.search(r"(?i)win32_process", line) and obj_var:
            wmi_proc_vars.add(obj_var)
        if has_wmi and obj_var and "win32_process" not in low and "get(" not in low:
            wmi_proc_vars.add(obj_var)

        # Node.js 解构 require('child_process') 后的 exec/execSync 变量
        if is_js:
            m_cp = re.search(
                r"""(?is)\{([^}]*)\}\s*=\s*require\s*\(\s*["']child_process["']\s*\)""",
                line,
            )
            if m_cp:
                for part in m_cp.group(1).split(","):
                    name_part = part.strip().split(":", 1)[-1].strip().lower()
                    if re.fullmatch(r"[a-z_$][\w$]*", name_part):
                        node_exec_vars.add(name_part)

        # JS 多变量声明：var a='v', b='s', c=String.fromCharCode(...);
        if is_js:
            m_decl = re.match(r"(?is)^\s*(?:var|let|const)\s+(.+?);?\s*$", stripped)
            if m_decl:
                decl_text = m_decl.group(1).strip().rstrip(";")
                for decl in _split_host_args(decl_text):
                    m_one = re.match(
                        r"(?is)^\s*([A-Za-z_$][\w$]*)\s*=\s*(.+)$", decl.strip()
                    )
                    if not m_one:
                        continue
                    decl_val = _eval_host_expr(m_one.group(2), host_vars, is_js=True)
                    if decl_val is not None and len(decl_val) <= _MAX_PS_VAR_CHARS:
                        host_vars[m_one.group(1).lower()] = decl_val

        # 字符串变量跟踪（供 Run/Execute/Delete 参数静态还原）
        m_assign = re.match(
            r"(?i)^\s*(?:(?:set|var|let|const)\s+)?([A-Za-z_$][\w$]*)\s*=\s*(.+?);?\s*$",
            stripped,
        )
        if m_assign and not re.match(r"(?i)^\s*(?:if|for|while|do|select|case)\b", stripped):
            value = _eval_host_expr(m_assign.group(2), host_vars, is_js=is_js)
            if value is not None and len(value) <= _MAX_PS_VAR_CHARS:
                host_vars[m_assign.group(1).lower()] = value

        # 只有 shell 对象变量或内联 WScript.Shell/Shell.Application 的 .Run/.Exec 才视为命令执行
        inline_shell = bool(
            has_wscript_shell
            or has_shell_app
            or re.search(r"(?i)wscript\.shell|shell\.application", line)
        )
        for m in re.finditer(r"(?is)([A-Za-z_$][\w$]*)?\s*\.\s*(Run|Exec)\b", line):
            receiver = (m.group(1) or "").lower()
            if receiver and receiver not in shell_vars:
                # foo.Run(...) 普通对象方法：若同一行没有内联 WScript.Shell 构造则跳过
                if not inline_shell:
                    continue
            elif not receiver and not inline_shell:
                continue
            after = line[m.end():].lstrip()
            if after.startswith("("):
                after = after[1:].lstrip()
            arg_expr = _first_call_arg(after)
            if not arg_expr:
                continue
            inner = _eval_host_expr(arg_expr, host_vars, is_js=is_js)
            if inner is None:
                m_str = re.match(r"""(?s)^["'](.*?)["']""", arg_expr)
                if m_str:
                    inner = m_str.group(1).replace('""', '"')
            if not inner:
                continue
            _dispatch_host_command(inner.strip(), state, line_no, line, depth)

        # Shell.Application.ShellExecute file, args, ...（VBS/JS 常见启动方式）
        inline_shellapp = bool(
            has_shell_app
            or re.search(
                r"(?i)(?:createobject|new\s+activexobject)\s*\(\s*[\"']shell\.application[\"']",
                line,
            )
        )
        for m in re.finditer(r"(?is)([A-Za-z_$][\w$]*)?\s*\.\s*ShellExecute\b", line):
            receiver = (m.group(1) or "").lower()
            if receiver:
                if receiver not in shellapp_vars and not inline_shellapp:
                    continue
            elif not inline_shellapp:
                continue
            call_args = _host_call_arguments(line[m.end():])
            if not call_args:
                continue
            file_val = _eval_host_expr(call_args[0], host_vars, is_js=is_js)
            if file_val is None:
                m_str = re.match(r"""(?s)^["'](.*?)["']""", call_args[0])
                file_val = m_str.group(1).replace('""', '"') if m_str else None
            if not file_val:
                continue
            inner = file_val.strip()
            if len(call_args) > 1 and call_args[1].strip():
                params_val = _eval_host_expr(call_args[1], host_vars, is_js=is_js)
                if params_val is None:
                    m_str = re.match(r"""(?s)^["'](.*?)["']""", call_args[1])
                    params_val = m_str.group(1).replace('""', '"') if m_str else ""
                if params_val:
                    inner = inner + " " + params_val.strip()
            _dispatch_host_command(inner, state, line_no, line, depth)

        # WMI Win32_Process.Create 启动进程（VBS 木马常用）
        wmi_inline = "win32_process" in low or has_wmi
        for m in re.finditer(r"(?is)([A-Za-z_$][\w$]*)?\s*\.\s*Create\b", line):
            receiver = (m.group(1) or "").lower()
            if receiver:
                if receiver not in wmi_proc_vars and not wmi_inline:
                    continue
            elif not wmi_inline:
                continue
            call_args = _host_call_arguments(line[m.end():])
            if not call_args:
                continue
            cmd_val = _eval_host_expr(call_args[0], host_vars, is_js=is_js)
            if cmd_val is None:
                m_str = re.match(r"""(?s)^["'](.*?)["']""", call_args[0])
                cmd_val = m_str.group(1).replace('""', '"') if m_str else None
            if not cmd_val:
                continue
            before = set(state.findings)
            if _dispatch_host_command(cmd_val.strip(), state, line_no, line, depth):
                if any(
                    state.findings[n].role == "primary"
                    for n in (set(state.findings) - before)
                ):
                    state.add(
                        "intent_wmi_exec", "wrapper_exec", 0.10,
                        "通过 WMI Win32_Process.Create 启动命令行载荷",
                        role="support", command=line, line=line_no,
                    )

        # VBS Execute/ExecuteGlobal 与 JS eval：静态还原字符串后分析内嵌载荷
        m_exec = re.match(
            r"(?is)^\s*(?:Call\s+)?(?:Execute|ExecuteGlobal)\s+(.+)$", stripped
        ) or re.match(r"(?is)^\s*(?:eval|window\.eval)\s*\((.*)\)\s*;?\s*$", stripped)
        if not m_exec and not is_js:
            m_exec = re.match(
                r"(?is)^\s*(?:Execute|ExecuteGlobal)\s*\((.*)\)\s*$", stripped
            )
        if m_exec and depth < _MAX_DEPTH:
            exec_expr = m_exec.group(1)
            payload = _eval_host_expr(exec_expr, host_vars, is_js=is_js)
            if payload and len(payload) >= 4:
                tactic = "js_string_decode" if is_js else "vbs_chr_decode"
                expr_low = exec_expr.lower()
                if "atob(" in expr_low or "buffer.from" in expr_low:
                    tactic = "js_atob"
                elif "unescape(" in expr_low or "decodeuricomponent" in expr_low:
                    tactic = "js_unescape"
                elif "join(" in expr_low:
                    tactic = "host_array_join"
                elif not is_js and "replace(" in expr_low:
                    tactic = "vbs_replace"
                before_eval = set(state.findings)
                if _dispatch_reconstructed_payload(
                    payload, state, line_no, depth, decoded=False
                ):
                    state.deobfuscated = True
                    state.obfuscation_tactics.add(tactic)
                if is_js and depth + 1 <= _MAX_DEPTH:
                    normalized = _normalize_js_code(
                        payload, shell_vars, shellapp_vars
                    )
                    before_js = set(state.findings)
                    if normalized != payload:
                        _scan_vbs(normalized, state, line_no, depth + 1)
                    _scan_vbs(payload, state, line_no, depth + 1)
                    new_js = set(state.findings) - before_js
                    if any(state.findings[n].role == "primary" for n in new_js):
                        state.deobfuscated = True
                        state.obfuscation_tactics.add(tactic)

        # JS new Function("...")：函数构造器字符串载荷
        if is_js and depth < _MAX_DEPTH:
            for m_fn in re.finditer(r"(?<![.\w$])Function\s*\(", line):
                open_idx = m_fn.end() - 1
                close_idx = _find_matching_paren(line, open_idx)
                if close_idx < 0:
                    continue
                fn_args = _split_host_args(line[open_idx + 1:close_idx])
                if not fn_args:
                    continue
                fn_payload = _eval_host_expr(fn_args[-1], host_vars, is_js=True)
                if not fn_payload or len(fn_payload) < 4:
                    continue
                normalized = _normalize_js_code(
                    fn_payload, shell_vars, shellapp_vars
                )
                before_fn = set(state.findings)
                _scan_vbs(normalized, state, line_no, depth + 1)
                if normalized != fn_payload:
                    _dispatch_reconstructed_payload(
                        fn_payload, state, line_no, depth, decoded=False
                    )
                new_fn = set(state.findings) - before_fn
                if any(state.findings[n].role == "primary" for n in new_fn):
                    state.deobfuscated = True
                    state.obfuscation_tactics.add("js_function")

            # setTimeout/setInterval("代码字符串", delay) 定时器载荷
            for m_timer in re.finditer(
                r"(?i)\b(?:settimeout|setinterval)\s*\(", line
            ):
                open_idx = m_timer.end() - 1
                close_idx = _find_matching_paren(line, open_idx)
                if close_idx < 0:
                    continue
                timer_args = _split_host_args(line[open_idx + 1:close_idx])
                if not timer_args:
                    continue
                timer_payload = _eval_host_expr(timer_args[0], host_vars, is_js=True)
                if not timer_payload or len(timer_payload) < 4:
                    continue
                normalized_timer = _normalize_js_code(
                    timer_payload, shell_vars, shellapp_vars
                )
                before_t = set(state.findings)
                _scan_vbs(normalized_timer, state, line_no, depth + 1)
                new_t = set(state.findings) - before_t
                if any(state.findings[n].role == "primary" for n in new_t):
                    state.deobfuscated = True
                    state.obfuscation_tactics.add("js_timer_string")

            # Node.js child_process.exec/execSync/execFile 载荷
            node_patterns: list[tuple[str, int]] = []
            for m_np in re.finditer(
                r"""(?is)(?:require\s*\(\s*["']child_process["']\s*\)|child_process)\s*\.\s*(execSync|execFileSync|execFile|exec|spawnSync|spawn)\b""",
                line,
            ):
                node_patterns.append((m_np.group(1).lower(), m_np.end()))
            for nname in node_exec_vars:
                for m_nv in re.finditer(
                    r"(?i)(?<![\w$.])" + re.escape(nname) + r"\s*\(", line
                ):
                    node_patterns.append((nname, m_nv.end() - 1))
            for nname, next_pos in node_patterns:
                call_args = _host_call_arguments(line[next_pos:])
                if not call_args:
                    continue
                cmd_expr = call_args[0]
                if nname in ("spawn", "spawnsync", "execfile", "execfilesync"):
                    cmd_val = _eval_host_expr(cmd_expr, host_vars, is_js=True)
                    if cmd_val is None:
                        m_lit = re.match(r"""(?s)^["'](.*?)["']""", cmd_expr)
                        cmd_val = m_lit.group(1) if m_lit else None
                    if cmd_val and len(call_args) > 1:
                        extra_expr = call_args[1].strip()
                        m_arr = re.match(r"^\[(.*)\]$", extra_expr, re.S)
                        if m_arr:
                            extra_vals: list[str] = []
                            for part in _split_host_args(m_arr.group(1)):
                                ev = _eval_host_expr(part, host_vars, is_js=True)
                                if ev is not None:
                                    extra_vals.append(ev)
                            if extra_vals:
                                cmd_val = cmd_val + " " + " ".join(extra_vals)
                    cmd = cmd_val
                else:
                    cmd = _eval_host_expr(cmd_expr, host_vars, is_js=True)
                    if cmd is None:
                        m_lit = re.match(r"""(?s)^["'](.*?)["']""", cmd_expr)
                        cmd = m_lit.group(1) if m_lit else None
                if not cmd:
                    continue
                before_node = set(state.findings)
                if _dispatch_host_command(cmd.strip(), state, line_no, line, depth):
                    if any(
                        state.findings[n].role == "primary"
                        for n in (set(state.findings) - before_node)
                    ):
                        state.add(
                            "intent_node_exec", "wrapper_exec", 0.08,
                            "通过 Node.js child_process 执行命令行载荷",
                            role="support", command=line, line=line_no,
                        )

        # FSO 删除关键目录/文件（DeleteFolder/DeleteFile/GetFolder(...).Delete True）
        fso_context = any(v in low for v in fso_vars) or "scripting.filesystemobject" in low
        m_del = re.search(r"(?i)\.\s*(DeleteFolder|DeleteFile|Delete)\b", line)
        if m_del and (
            m_del.group(1).lower() in ("deletefolder", "deletefile") or fso_context
        ):
            method = m_del.group(1).lower()
            call_args = _host_call_arguments(line[m_del.end():])
            paths: list[str] = []
            recursive = method == "deletefolder"
            target_expr = call_args[0] if call_args else ""
            if method == "delete":
                first_val = _eval_host_expr(target_expr, host_vars, is_js=is_js) if target_expr else None
                first_text = (first_val if first_val is not None else target_expr).strip().lower()
                if first_text in ("true", "false", "1", "0"):
                    recursive = first_text in ("true", "1")
                    m_selfolder = re.search(
                        r"(?is)\bGet(?:Folder|File)\s*\(([^)]*)\)", line[:m_del.start()]
                    )
                    if m_selfolder:
                        path_val = _eval_host_expr(
                            m_selfolder.group(1), host_vars, is_js=is_js
                        )
                        if path_val:
                            paths.append(path_val)
                else:
                    if first_val:
                        paths.append(first_val)
                    if len(call_args) > 1 and call_args[1].strip():
                        recursive = _host_bool(call_args[1], host_vars, is_js=is_js)
            else:
                target_val = _eval_host_expr(target_expr, host_vars, is_js=is_js) if target_expr else None
                if target_val:
                    paths.append(target_val)
            if not paths:
                for pm in _PATH_TOKEN_RE.finditer(line):
                    tok = pm.group(1) or pm.group(2) or pm.group(3) or ""
                    tok = tok.strip("\"'")
                    if not tok or tok.lower() in ("true", "false", "nothing"):
                        continue
                    if tok.startswith(".") or "/" in tok and "\\" not in tok and ":" not in tok:
                        continue
                    if tok.lower() in ("set", "createobject", "getfolder", "getfile"):
                        continue
                    evaluated = host_vars.get(tok.lower())
                    if evaluated:
                        tok = evaluated
                    if _delete_target_kind(tok) or re.search(r"[A-Za-z]:\\|\\\\", tok):
                        paths.append(tok)
            for path in paths:
                _add_deletion_finding(
                    state, path, line, line_no, recursive=recursive, decoded=False,
                )

# ---------------------------------------------------------------------------
# 最终判定
# ---------------------------------------------------------------------------

_PREFILTER_SAMS_MIN_CHARS = 32 * 1024
_PREFILTER_TOKENS_B = tuple(tok.encode("utf-8") for tok in _PREFILTER_TOKENS)
_PREFILTER_EXTRA_TOKENS = ("shadows", "delete ", "select disk", "select volume")


def _prefilter_sams_hit(low: str) -> bool | None:
    """Anvil-SAMS 一次扫描预筛词表；不可用/异常返回 None 回退旧循环。"""
    try:
        from . import sams as sams_mod

        matcher = sams_mod.cached_literal_matcher(_PREFILTER_TOKENS_B)
        if matcher is None:
            return None
        matches, total = matcher.search(low.encode("utf-8", "surrogatepass"), capacity=1)
        return bool(matches) or total > 0
    except Exception:  # noqa: BLE001 - 原生后端失败不影响旧路径
        return None


def _prefilter_hit(text: str) -> bool:
    low = text.lower()
    # 大脚本上逐 token 的 Python `in` 会重复扫描 100+ 次文本（512KB 实测约 25ms）；
    # 超过阈值时交给 SAMS 一次多模式扫描，结果与原 any(tok in low) 严格等价。
    if len(low) >= _PREFILTER_SAMS_MIN_CHARS:
        hit = _prefilter_sams_hit(low)
        if hit is not None:
            if hit:
                return True
            if "^" in low:
                plain = low.replace("^", "")
                plain_hit = _prefilter_sams_hit(plain)
                if plain_hit is None:
                    if any(tok in plain for tok in _PREFILTER_TOKENS):
                        return True
                elif plain_hit:
                    return True
            return any(tok in low for tok in _PREFILTER_EXTRA_TOKENS)
    if any(tok in low for tok in _PREFILTER_TOKENS):
        return True
    # 批处理 ^ 转义写的命令在移除 ^ 后应能参与预筛；变量拼接脚本保留关键字（shadows/delete）
    if "^" in low:
        plain = low.replace("^", "")
        if any(tok in plain for tok in _PREFILTER_TOKENS):
            return True
    return any(tok in low for tok in _PREFILTER_EXTRA_TOKENS)


def _looks_like_documented_interactive_bootstrap(
    text: str, state: _State, kind: str
) -> bool:
    """判断是否为带交互确认/说明文本的文档化安装引导脚本。

    正常软件安装脚本常用 PowerShell 下载官方引导脚本并 IEX 执行（如包管理器
    引导）。这类脚本若同时具备完整的说明文本、交互确认、HTTPS 官方域名在说明
    中与下载地址一致，且无隐藏窗口、混淆、落地用户目录执行等风险行为，则不应
    按通用下载执行链判为可疑；真正的下载摇篮通常没有交互确认且会隐藏/混淆。
    """
    if kind not in ("bat", "ps1") or not text:
        return False
    if state.obfuscated or state.obfuscation_tactics:
        return False
    if state.hidden_invocation or state.has_exec_user_path:
        return False
    low = text.lower()
    echo_lines = len(re.findall(r"(?im)^\s*@?echo(?:\s|\.|:)", text))
    if echo_lines < 4:
        return False
    if not re.search(
        r"(?im)^\s*@?(?:pause\b|read-host\b)|press any key|hit enter|type enter",
        text,
    ):
        return False
    urls = re.findall(r"(?i)https://[^\s'\"`<>)]+", text)
    if not urls:
        return False
    documented = False
    for url in urls:
        match = re.match(r"(?i)https://([^/:?#]+)", url)
        if not match:
            continue
        host = match.group(1).lower().strip()
        if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", host):
            continue
        if low.count(host) >= 2:
            documented = True
            break
    if not documented:
        return False
    allowed_categories = {"download", "download_exec", "obfuscated"}
    for finding in state.findings.values():
        if finding.role == "primary" and finding.category not in allowed_categories:
            return False
    return True


def _finalize(state: _State, kind: str, text: str = "") -> IntentResult:
    benign_bootstrap = _looks_like_documented_interactive_bootstrap(text, state, kind)
    # 去混淆加分只挂在已有主证据上，避免正常的变量化脚本被误报
    has_primary = any(f.role == "primary" and f.weight >= 0.15 for f in state.findings.values())
    obf_tactics = {
        "caret_escape", "batch_substring", "variable_built_command",
        "delayed_expansion", "ps_string_build", "ps_char_encoded",
        "herestring_exec", "js_string_decode", "vbs_chr_decode",
        "ps_array_join", "ps_scriptblock", "host_array_join",
        "js_atob", "js_unescape", "vbs_replace", "pipe_to_shell",
        "batch_for_literal", "multi_layer_decode", "js_packer",
        "mshta_inline", "js_function", "js_timer_string",
        "ps_xor_stream", "ps_compressed_payload",
    }
    if has_primary and (state.obfuscated or state.obfuscation_tactics & obf_tactics):
        state.add(
            "intent_obfuscated_command", "obfuscated", 0.12,
            "命令经编码/字符串拼接/子串构造还原（去混淆后命中危险行为）",
            role="support", command="",
        )
    if has_primary and state.hidden_invocation:
        state.add(
            "intent_hidden_invocation", "obfuscated", 0.10,
            "使用隐藏窗口方式执行 PowerShell 命令（-WindowStyle Hidden）",
            role="support", command="",
        )
    # 下载 + 动态执行/落地执行组合：单独下载/单独 IEX 都不足为奇，组合起来提升。
    # 同一命令已被 intent_download_ps（下载原语 + IEX 同时出现）覆盖时，
    # 不再重复叠加 intent_download_exec，避免单一动作被三重计分。
    if (
        state.has_download
        and (state.has_inline_exec or state.has_exec_user_path)
        and "intent_download_ps" not in state.findings
    ):
        state.add(
            "intent_download_exec", "download_exec", 0.22,
            "远程下载与动态执行/本地落地执行组合（下载执行链）",
            command="",
        )
    # 本地解码（certutil -decode 等）后执行脚本文件：经典解码落地执行链
    has_decode_local = any(
        f.id == "intent_decode_local" for f in state.findings.values()
    )
    has_exec_script_file = any(
        f.id == "intent_exec_script_file" for f in state.findings.values()
    )
    if has_decode_local and has_exec_script_file:
        state.add(
            "intent_decode_exec", "download_exec", 0.26,
            "本地解码载荷后使用 PowerShell -File 执行（解码落地执行链）",
            command="",
        )
    if benign_bootstrap:
        # 文档化交互安装引导：将下载/动态执行链降为低权重辅助证据，
        # 保留可解释发现但不触发可疑判定；叠加层会在 scripts.py 同步对
        # 基础规则中同语义的下载执行信号按上下文降权。
        for fid in (
            "intent_download_ps", "intent_download_exec",
            "intent_inline_exec", "intent_obfuscated_command",
        ):
            finding = state.findings.get(fid)
            if finding is not None and finding.role == "primary":
                finding.role = "support"
                finding.weight = min(float(finding.weight), 0.10)
    findings = sorted(
        state.findings.values(),
        key=lambda f: (-f.weight, f.id),
    )
    score = _combine_findings(findings)
    critical_cats = {
        f.category for f in findings
        if f.role == "primary" and f.weight >= 0.36 and f.category in _CRITICAL_CATEGORIES
    }
    distinct_primary = {f.category for f in findings if f.role == "primary" and f.weight >= 0.15}
    if len(critical_cats) >= 2 or (score >= 0.82 and len(distinct_primary) >= 2):
        verdict = "malicious"
    elif score >= 0.35:
        verdict = "suspicious"
    else:
        verdict = "clean"
    families: list[str] = []
    if verdict != "clean":
        for f in findings:
            if f.family not in families:
                families.append(f.family)
    reasons = [f.reason for f in findings if f.role == "primary" or verdict != "clean"]
    return IntentResult(
        verdict=verdict,
        score=score,
        kind=kind,
        families=families,
        findings=findings,
        reasons=reasons[:12],
        commands_analyzed=state.commands,
        benign_bootstrap=benign_bootstrap,
    )


# ---------------------------------------------------------------------------
# 对外接口
# ---------------------------------------------------------------------------

class ScriptIntentScanner:
    """恶意脚本破坏行为扫描器（类似轻量静态沙箱意图分析）。"""

    def scan_bytes(self, data: bytes, filename: str = "", kind: str | None = None) -> IntentResult:
        text, enc = decode_script_bytes(data)
        if text is None:
            return IntentResult(kind=("binary" if enc == "binary" else "other"))
        return self.scan_text(text, filename=filename, kind=kind)

    def scan_text(self, text: str, filename: str = "", kind: str | None = None) -> IntentResult:
        if not text:
            return IntentResult()
        if len(text) > MAX_TEXT_CHARS:
            text = text[:MAX_TEXT_CHARS]
        if not text.strip():
            return IntentResult()
        # 归一化不可见字符
        text = text.lstrip("\ufeff").replace("\u200b", "").replace("\ufeff", "").replace("\u00ad", "")
        k = kind or _guess_kind(text, filename)
        if k == "js":
            head = text[:65536]
            head_low = head.lower()
            has_packer = bool(
                re.search(
                    r"(?is)function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e",
                    head,
                )
            )
            if not has_packer and not any(m in head_low for m in (
                "wscript", "activexobject", "shell.application", "cmd.exe",
                "cmd /c", "powershell", "createobject", "rundll32", "regsvr32",
                "mshta", "wscript.shell", "child_process", "buffer.from(",
                "new function(", "new function (",
            )):
                return IntentResult(kind="js")
        # 已知脚本类型且体量可控时总是做语义解析，避免变量拼接/纯 diskpart 片段被预筛漏掉
        known_script_kind = k in ("bat", "ps1", "vbs", "hta", "wsf")
        if not (known_script_kind and len(text) <= 256 * 1024) and not _prefilter_hit(text):
            return IntentResult(kind=k)
        state = _State()
        if k == "ps1":
            _scan_powershell(text, state)
        elif k in ("vbs", "js"):
            _scan_vbs(text, state)
        elif k in ("hta", "wsf"):
            # 只分析 <script> 标签内部，避免 HTA/WSF 标记文本噪声；没有标签时回退全文分析
            script_regions = re.findall(
                r"(?is)<script\b([^>]*)>(.*?)</script>", text
            )
            if script_regions:
                for attrs, code in script_regions:
                    if not code.strip():
                        continue
                    attr_low = attrs.lower()
                    if "powershell" in attr_low:
                        _scan_powershell(code, state)
                    elif "vbscript" in attr_low or "javascript" in attr_low or "jscript" in attr_low:
                        _scan_vbs(code, state)
                    else:
                        _scan_vbs(code, state)
                        _scan_powershell(code, state)
            else:
                _scan_vbs(text, state)
                _scan_powershell(text, state)
                _scan_batch(text, state)
        elif k == "bat":
            _scan_batch(text, state)
        else:
            # 未知类型：根据内容在批处理与 PowerShell/VBS 间择一，再兜底另一种
            if any(m in text[:4096].lower() for m in ("wscript.", "createobject(", "on error resume next")):
                _scan_vbs(text, state)
            elif "$" in text[:4096] or "get-" in text[:4096].lower() or "invoke-" in text[:4096].lower():
                _scan_powershell(text, state)
            else:
                _scan_batch(text, state)
        return _finalize(state, k, text)

    def scan_file(self, path: str | os.PathLike[str]) -> IntentResult:
        p = Path(path)
        try:
            with p.open("rb") as stream:
                data = stream.read(MAX_SCRIPT_BYTES)
        except OSError:
            return IntentResult(kind="error")
        return self.scan_bytes(data, filename=str(p))

    def scan_directory(
        self,
        directory: str | os.PathLike[str],
        *,
        recursive: bool = True,
        include_clean: bool = False,
    ) -> list[tuple[str, IntentResult]]:
        root = Path(directory)
        out: list[tuple[str, IntentResult]] = []
        if not root.is_dir():
            return out
        iterator = root.rglob("*") if recursive else root.glob("*")
        for path in iterator:
            if not path.is_file():
                continue
            try:
                if path.stat().st_size > MAX_SCRIPT_BYTES:
                    continue
            except OSError:
                continue
            res = self.scan_file(path)
            if include_clean or res.verdict != "clean":
                out.append((str(path), res))
        return out


def analyze_bytes(data: bytes, filename: str = "", kind: str | None = None) -> IntentResult:
    return ScriptIntentScanner().scan_bytes(data, filename=filename, kind=kind)


def analyze_text(text: str, filename: str = "", kind: str | None = None) -> IntentResult:
    return ScriptIntentScanner().scan_text(text, filename=filename, kind=kind)


def analyze_file(path: str | os.PathLike[str]) -> IntentResult:
    return ScriptIntentScanner().scan_file(path)


# ---------------------------------------------------------------------------
# 命令行入口
# ---------------------------------------------------------------------------

def _print_result(path: str, res: IntentResult, verbose: bool) -> None:
    if res.verdict == "clean":
        if verbose:
            print(f"[安全] {path}")
            for f in res.findings:
                print(f"  - [{f.family}/{f.weight:.2f}] {f.reason}")
        return
    label = "恶意" if res.verdict == "malicious" else "可疑"
    print(f"[{label}] {path}  score={res.score:.4f}  families={'/'.join(res.families) or '-'}")
    for f in res.findings:
        if not verbose and f.role != "primary":
            continue
        mark = "*" if f.role == "primary" else "-"
        print(f"  {mark} [{f.family}] {f.reason}")
        if verbose and f.command:
            print(f"      命令: {f.command}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DreamAV 脚本破坏行为分析引擎")
    parser.add_argument("target", help="文件或目录路径")
    parser.add_argument("-v", "--verbose", action="store_true", help="显示全部命中与命令片段")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args(argv)
    target = args.target
    scanner = ScriptIntentScanner()
    if Path(target).is_dir():
        results = scanner.scan_directory(target)
        if args.json:
            payload = [{"path": p, **r.to_dict()} for p, r in results]
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            for p, r in results:
                _print_result(p, r, args.verbose)
            print(f"扫描完成：发现 {len(results)} 个可疑/恶意文件")
        return 1 if results else 0
    res = scanner.scan_file(target)
    if args.json:
        print(json.dumps({"path": target, **res.to_dict()}, ensure_ascii=False, indent=2))
    else:
        _print_result(target, res, args.verbose)
    return 0 if res.verdict == "clean" else 1


if __name__ == "__main__":
    raise SystemExit(main())
