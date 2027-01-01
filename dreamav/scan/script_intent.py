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

已接入主扫描链路（``dreamav/scan/engine.py`` 6.9a 段）：非 PE 与 PE 一律扫描
（二进制由魔数快速放行）；其他引擎已有检出时跳过；意图链判 malicious 时直接
接管最终判定（score 抬到 0.9），suspicious 时按脚本链策略抬到可疑。
"""

from __future__ import annotations

import argparse
import base64
import binascii
import gzip
import json
import os
import re
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

MAX_SCRIPT_BYTES = 4 * 1024 * 1024
MAX_TEXT_CHARS = 512 * 1024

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
    "association_hijack": "KillWin",
    "ifeo_hijack": "KillWin",
    "volume_unmount": "KillWin",
    "persistence": "Dropper",
    "ransom_behavior": "Ransom",
    "defense_disrupt": "AVKiller",
    "account_add": "UserManag",
    "account_elevate": "UserManag",
    "account_tamper": "UserManag",
    "account_bruteforce": "UserManag",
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
    "assoc ", "mountvol", "mpcmdrun", "image file execution",
    "debugger", "/deny everyone", "+h +s", "removedefinitions",
)

_SECURITY_PROCESS_MARKERS = (
    "msmpeng", "mpdefendercoreservice", "mssense", "sense", "securityhealth",
    "windefend", "avp", "kavfs", "avguard", "avgnt", "avcenter", "bdagent",
    "vsserv", "mbam", "mcshield", "mcafee", "norton", "nortonsecurity",
    "360tray", "360safe", "360sd", "360rp", "zhudongfangyu", "qihoo",
    "qqpctray", "qqpcmgr", "qqpcrtp", "qqpcthelper", "huorong", "hipsmain",
    "hipstray", "sysdiag", "hrsword", "rsmgr", "ravmon", "ravtask", "kavmain",
    "kavtray", "kvmon", "kvsrvxp", "lbclient", "lbservice", "hwsecagent",
    "hwsecservice", "sentinelagent", "csfalconservice", "csagent", "cylancesvc",
    "eset", "ekrn", "egui", "sophos", "savservice", "bitdefender",
    "secompservice", "drweb", "tmbmsrv", "pccntmon", "nod32", "xagt", "mfemms",
    "avant", "gdata", "f-secure", "fsdev", "k7", "trendmicro", "tmccsf",
    "ntrtscan", "zhudongfangyu", "hwsensor", "hwwatchdog",
)

_SECURITY_SERVICE_MARKERS = (
    "windefend", "securityhealthservice", "sense", "wdnissvc", "wscsvc",
    "mpssvc", "securityhealth", "sysdiag", "huorong", "hips", "360",
    "qqpc", "avp", "avguard", "avgnt", "bdagent", "vsserv", "mbam",
    "mcshield", "mcafee", "norton", "sentinel", "csfalcon", "cylance",
    "ekrn", "savservice", "tmbmsrv", "tmccsf", "ntrtscan", "kavfs",
    "rising", "rsmgr", "kingsoft", "kav", "avast", "avg", "drweb",
)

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

_BOOT_TARGET_FRAGMENTS = (
    "\\boot\\bcd", "\\boot\\bootsect", "bootmgr", "bootnxt", "\\efi\\",
    "\\recovery\\windowsre", "\\windows\\system32\\winload",
)

# 关键系统文件单删清单（融合自 integrated_scanner：mscoree/mscorlib 等破坏规则）
_CRITICAL_SYSTEM_FILES = frozenset({
    "mscoree.dll", "mscorlib.dll", "kernel32.dll", "ntdll.dll", "user32.dll",
    "gdi32.dll", "advapi32.dll", "hal.dll", "ci.dll", "clfs.sys", "win32k.sys",
    "explorer.exe", "winload.exe", "smss.exe", "services.exe",
})

_PATH_TOKEN_RE = re.compile(r"""(?:"([^"]+)"|'([^']+)'|([^\s"']+))""")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_ENCODED_PS_RE = re.compile(
    r"(?i)(?:-\s*(?:e|ec|enc|encodedcommand|encoded|en)\b)\s+[\"']?([A-Za-z0-9+/=\s]{16,})"
)
_FROMB64_RE = re.compile(
    r"(?i)frombase64string\s*\(\s*[\"']([A-Za-z0-9+/=]{16,})[\"']"
)
_URL_RE = re.compile(r"""(?i)\b(?:https?|ftp)://|hxxps?://""")
_DOWNLOAD_PATTERNS = (
    "downloadstring", "downloadfile", "downloaddata", "invoke-webrequest",
    "invoke-restmethod", "start-bitstransfer", "webclient", "xmlhttp",
    "winhttp", "msxml2.serverxmlhttp",
)
_INLINE_EXEC_MARKERS = ("invoke-expression", "iex ", "iex(", "iex (", "| iex", "|iex")

_MAX_DEPTH = 3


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
        }


def _sanitize_excerpt(text: str, limit: int = 110) -> str:
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


def _combine_findings(findings: Iterable[IntentFinding]) -> float:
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
        self.pending_shadow = False
        self.policy_values: set[str] = set()
        self.commands = 0
        self.depth = 0
        self.decode_count = 0
        self.obfuscated = False
        self.deobfuscated = False
        self.obfuscation_tactics: set[str] = set()
        self.has_download = False
        self.has_inline_exec = False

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


def _normalize_target(path: str) -> str:
    p = path.strip().strip("\"'").strip().lower().replace("/", "\\")
    p = re.sub(r"\\(?:\.|\*\.\*|\*)$", "", p)
    repl = {
        "%systemroot%": r"c:\windows",
        "%windir%": r"c:\windows",
        "$env:systemroot": r"c:\windows",
        "$env:windir": r"c:\windows",
        "%systemdrive%": r"c:",
        "$env:systemdrive": r"c:",
        "${env:systemdrive}": r"c:",
        "%userprofile%": r"c:\users",
        "$env:userprofile": r"c:\users",
        "${env:userprofile}": r"c:\users",
        "$env:programfiles": r"c:\program files",
        "${env:programfiles}": r"c:\program files",
        "$env:programfiles(x86)": r"c:\program files (x86)",
        "$env:programdata": r"c:\programdata",
    }
    for key, value in repl.items():
        p = p.replace(key, value)
    p = p.replace("${env:", "$env:").rstrip("\\")
    return p


def _delete_target_kind(path: str) -> str | None:
    """判断删除目标是否是关键系统位置；返回 boot_sabotage / system_wipe / None。"""
    raw = path.strip().strip("\"'").lower().replace("/", "\\")
    p = _normalize_target(path)
    if not p:
        return None
    for frag in _BOOT_TARGET_FRAGMENTS:
        if frag in p:
            return "boot_sabotage"
    # 盘符根目录 / 通配全部（C:\、C:\*、C:\*.*、C:\Windows、C:\Windows\System32 等）
    if re.fullmatch(r"[a-z]:(?:\\.*)?", p) and p in ("c:", "c:\\", "c:\\*", "c:\\*.*"):
        return "system_wipe"
    if p in _WINDOWS_SCRIPT_TARGETS:
        return "system_wipe"
    # 盘符根本身带通配（如 d:\* 不算系统盘；c:\* 算）
    if re.fullmatch(r"c:\\(?:\*|\*\.\*)?", p):
        return "system_wipe"
    # 用户目录根 / 所有用户目录
    if p in ("c:\\users", "c:\\users\\*"):
        return "system_wipe"
    # 环境变量形式 %SystemRoot%\* / %SystemDrive%\Windows 之类未展开
    if raw in ("%systemroot%", "%systemroot%\\*", "%windir%", "%windir%\\*",
               "%systemdrive%", "%systemdrive%\\", "%systemdrive%\\*"):
        return "system_wipe"
    # 系统目录子树（融合自 integrated_scanner：rd /s /q ...System32\ 等）
    if re.match(r"c:\\windows\\(?:system32|syswow64)(?:\\|$)", p):
        return "system_wipe"
    # 关键系统文件单删（mscoree / mscorlib / 内核组件等）
    fname = p.rsplit("\\", 1)[-1]
    if p.startswith("c:\\windows") and fname in _CRITICAL_SYSTEM_FILES:
        return "system_wipe"
    return None


# ---------------------------------------------------------------------------
# 行为匹配
# ---------------------------------------------------------------------------

def _is_security_process(name: str) -> bool:
    low = _basename_command(name)
    if not low:
        return False
    # 去掉星号通配再按子串判断，例如 *MsMpEng* / 360tray.exe
    plain = low.replace("*", "")
    return any(marker in plain for marker in _SECURITY_PROCESS_MARKERS)


def _is_security_service(name: str) -> bool:
    low = name.strip().strip("\"'").lower().rsplit("\\", 1)[-1]
    if not low:
        return False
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


def _registry_key_is_critical(key: str) -> bool:
    k = key.strip().strip("\"'").lower().replace("/", "\\").rstrip("\\")
    k = k.replace("hkey_local_machine", "hklm").replace("hkey_current_user", "hkcu")
    k = k.replace("hkey_classes_root", "hkcr").replace("hkey_users", "hku")
    k = k.replace("hkey_current_config", "hkcc")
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
    if k.startswith("hklm\\bcd00000000"):
        return True
    return False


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
    flag = ""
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
        elif low.startswith("/"):
            flag = low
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
    op = args[0].lower()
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
    if not recursive:
        # 单文件删除语义：普通单文件要求递归/通配才计；
        # 关键系统文件（mscoree 等）即使非递归单删也计（C++ 引擎规则）
        if not any(ch in target for ch in "*?"):
            low_t = target.strip().strip("\"'").lower().replace("/", "\\")
            if low_t.rsplit("\\", 1)[-1] not in _CRITICAL_SYSTEM_FILES:
                return False
    kind = _delete_target_kind(target)
    if kind == "boot_sabotage":
        state.add(
            "intent_boot_file_delete", "boot_sabotage", 0.44,
            f"删除引导文件/引导目录：{_sanitize_excerpt(target, 60)}",
            command=raw, line=line, decoded=decoded,
        )
        return True
    if kind == "system_wipe":
        state.add(
            "intent_system_wipe", "system_wipe", 0.46,
            f"递归删除 Windows/用户/系统盘关键目录：{_sanitize_excerpt(target, 60)}",
            command=raw, line=line, decoded=decoded,
        )
        return True
    return False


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
    state.commands += 1
    low_body = body.lower()
    joined = " ".join(args).lower()

    # ---------------- cmd 包装（完整路径 / %comspec%） ----------------
    if cmd in ("cmd", "%comspec%", "!comspec!"):
        m_c = re.search(r"(?i)(?:^|\s)/[ck]\s+(.*)$", body)
        if m_c:
            inner = m_c.group(1).strip()
            if len(inner) >= 2 and inner[0] == inner[-1] == '"':
                inner = inner[1:-1]
            if inner and state.depth < _MAX_DEPTH:
                state.depth += 1
                try:
                    _scan_batch_line(inner, state, line, 0)
                finally:
                    state.depth -= 1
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
        if "delete" in args and "shadows" in joined:
            state.add(
                "intent_shadow_wipe", "shadow_wipe", 0.42,
                "删除卷影副本/系统还原点（vssadmin delete shadows）",
                command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "wmic":
        if "shadowcopy" in joined and "delete" in joined:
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
                        if "powershell" in inner.lower():
                            _scan_powershell(inner, state, line, 0, decoded=decoded)
                        else:
                            _scan_batch_line(inner, state, line, 1)
                    finally:
                        state.depth -= 1
                    new_ids = set(state.findings) - before
                    if any(state.findings[n].role == "primary" for n in new_ids):
                        state.add(
                            "intent_wmic_exec", "wrapper_exec", 0.10,
                            "通过 wmic process call create 启动命令行载荷",
                            role="support", command=raw, line=line, decoded=decoded,
                        )
        return
    # ---------------- 其他命令 ----------------
    if cmd == "wbadmin":
        if "delete" in args and any(tok in joined for tok in ("catalog", "systemstate", "backup")):
            state.add(
                "intent_backup_wipe", "backup_wipe", 0.40,
                "删除 Windows 备份目录/系统状态备份（wbadmin delete）",
                command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 注册表 ----------------
    if cmd == "reg":
        if not args:
            return
        op = args[0].lower()
        key, rest = _parse_reg_target(args)
        key_low = key.lower()
        if op == "delete" or op == "regdelete":
            flags = " ".join(a.lower() for a in rest[1:])
            critical = _registry_key_is_critical(key)
            all_values = "/va" in flags or "/ve" in flags
            if critical:
                state.add(
                    "intent_registry_hive_delete", "registry_wipe", 0.45,
                    f"删除注册表关键蜂群/根键：{_sanitize_excerpt(key, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
            elif all_values and any(tok in key_low for tok in (
                "currentversion\\policies", "\\windows defender", "\\winlogon",
                "\\currentversion\\run", "\\image file execution options",
            )):
                state.add(
                    "intent_registry_policy_wipe", "registry_wipe", 0.36,
                    f"递归删除安全策略/启动项注册表值（/va）：{_sanitize_excerpt(key, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
            elif key_low in ("hklm\\software\\microsoft\\windows\\currentversion\\policies\\system",
                             "hklm\\system\\currentcontrolset\\services") and "/f" in flags:
                state.add(
                    "intent_registry_policy_wipe", "registry_wipe", 0.36,
                    f"删除系统策略/服务根键：{_sanitize_excerpt(key, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
            elif re.search(
                r"""(?ix)^hkcr[\\/]\*(?:\s|$)""",
                key_low,
            ) or re.search(
                r"""(?ix)^hkcr[\\/](exefile|dllfile|sysfile|comfile|batfile|cmdfile|cmdfileautoopen|txtfile)\b""",
                key_low,
            ) or re.search(
                r"""(?ix)^hkcr[\\/]\.(exe|com|bat|cmd|vbs|scr|pif|dll|sys|msi|reg)\b""",
                key_low,
            ):
                state.add(
                    "intent_association_delete", "association_hijack", 0.40,
                    f"删除文件关联注册表类（破坏可执行文件启动）：{_sanitize_excerpt(key, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
            return
        if op == "add":
            # IFEO Debugger 劫持：往 Image File Execution Options\<exe> 写 Debugger 值，
            # 阻止对应程序启动（持久化/反调试/破坏系统，C++ 引擎单点高置信）
            if (
                "image file execution options" in key_low
                and re.search(r"(?i)/v\s+\"?debugger", joined)
            ):
                state.add(
                    "intent_ifeo_hijack", "ifeo_hijack", 0.45,
                    f"IFEO Debugger 劫持（阻止目标程序启动）：{_sanitize_excerpt(key, 60)}",
                    command=raw, line=line, decoded=decoded,
                )
                return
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
            if "windows defender" in key_low and any(
                tok in joined for tok in (
                    "disableantispyware", "disableantivirus", "disablerealtimemonitoring",
                    "disablebehaviormonitoring", "disableioavprotection",
                    "disablescriptscanning", "disablearchivescanning",
                    "spynetreporting", "mapsreporting", "submitsamplesconsent",
                )
            ):
                # 只在值确为关闭/0 时计入（避免把恢复防护的脚本误判）
                vals = " ".join(a.lower() for a in rest)
                if re.search(r"/d\s+(?:1|0x0*1)\b", vals) or re.search(
                    r"/d\s+(?:0|0x0+)\b", vals
                ) and any(tok in joined for tok in ("spynetreporting", "mapsreporting")):
                    state.add(
                        "intent_av_defender_disable", "defense_disrupt", 0.30,
                        "通过注册表关闭 Windows Defender 防护/云保护",
                        command=raw, line=line, decoded=decoded,
                    )
            return
        return

    # ---------------- 磁盘/文件系统破坏 ----------------
    if cmd == "format":
        if any(a in ("/?", "-h", "--help") for a in args):
            return
        joined_l = " " + joined
        drive_c = bool(re.search(r"(?:^|\s)(?:c:|\u0025systemdrive\u0025)(?:\s|$)", joined_l))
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
        # diskpart 脚本状态机：select disk 0 后 clean / create primary 前的删除
        m = re.search(r"(?i)\bselect\s+(disk|volume)\s+(\d+)", body)
        if m:
            state.disk_selected = True
            state.disk_selected_number = int(m.group(2))
        return
    if cmd == "clean":
        if state.disk_selected and (state.disk_selected_number in (0, None)):
            state.add(
                "intent_diskpart_clean", "disk_wipe", 0.44,
                "diskpart 清除磁盘/卷（select disk 0 + clean）",
                command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "cipher":
        if "/w" in joined:
            state.add(
                "intent_disk_wipe_cipher", "disk_wipe", 0.18,
                "cipher /w 覆写磁盘空闲空间（需结合上下文）",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 删除文件/目录 ----------------
    if cmd in ("del", "erase", "rd", "rmdir", "remove-item"):
        is_ps = syntax == "ps" or cmd == "remove-item"
        recursive = False
        if is_ps:
            recursive = any(
                a.lower() in ("-recurse", "-r", "-rec", "-recur") or a.lower().startswith("-rec")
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
                        targets.append(args[i + 1])
                        skip_next = True
                    continue
                if low.startswith("-"):
                    continue
                targets.append(a)
            else:
                if low.startswith("/"):
                    # /q /f /s /a 等开关不是目标
                    continue
                targets.append(a)
        if cmd == "rd" or cmd == "rmdir":
            recursive = recursive or any(a.lower() == "/s" or a.lower().startswith("/s") for a in args)
        if is_ps:
            recursive = recursive or any("recurse" in a.lower() for a in args)
        matched_any = False
        for target in targets:
            # 跳过明显不是路径的解析产物/重定向片段
            if not target or target in ("nul", "con", "prn"):
                continue
            if _add_system_delete_finding(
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
        return
    if cmd == "net":
        return _match_net_command(body, args, raw, state, line, decoded=decoded)

    # ---------------- 进程终止 ----------------
    if cmd in ("taskkill", "tskill", "stop-process"):
        proc_names: list[str] = []
        is_tskill = cmd == "tskill"
        for i, a in enumerate(args):
            low = a.lower()
            if low in ("/im", "-name", "-processname", "-name") and i + 1 < len(args):
                proc_names.append(args[i + 1])
            elif low.startswith("/im") and len(a) > 3:
                proc_names.append(a[3:])
            elif is_tskill and not low.startswith("/") and not proc_names:
                proc_names.append(a)
            elif cmd == "stop-process" and not low.startswith("-") and not proc_names:
                # Stop-Process 位置参数
                if len(args) == 1 or (i == len(args) - 1 and not args[0].lower().startswith("-")):
                    proc_names.append(a)
            elif low in ("-id", "/pid") and i + 1 < len(args):
                pass
        # PowerShell: Stop-Process -Name foo1,foo2 / -Name "foo"; 上面只拿到第一个，再补逗号拆分
        expanded_names: list[str] = []
        for name in proc_names:
            for part in str(name).split(","):
                part = part.strip().strip("\"'")
                if part:
                    expanded_names.append(part)
        # 对 `taskkill /f /im a.exe /im b.exe` args 循环已覆盖；对 `-name a,b` 已拆
        # 补：Stop-Process -Name x 时 -name 后面可能带逗号；也识别带通配符的进程名
        for i, a in enumerate(args):
            if a.lower() == "-name" and i + 1 < len(args) and "," in args[i + 1]:
                for part in args[i + 1].split(","):
                    part = part.strip().strip("\"'")
                    if part and part not in expanded_names:
                        expanded_names.append(part)
        for pname in expanded_names:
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
        return

    # ---------------- 账户管理 ----------------
    if cmd in ("net", "net1"):
        return _match_net_command(body, args, raw, state, line, decoded=decoded)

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
                "intent_decode_local", "obfuscated", 0.10,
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
        if _URL_RE.search(body) or "javascript:" in low_body or "vbscript:" in low_body or "scrobj.dll" in joined:
            state.add(
                "intent_lolbin_exec", "download_exec", 0.36,
                f"通过 {cmd} 执行远程/脚本宿主载荷",
                command=raw, line=line, decoded=decoded,
            )
            if _URL_RE.search(body):
                state.has_download = True
        return
    if cmd in ("powershell", "pwsh"):
        # 命令主体已在调用方处理；这里兜底处理直接写成命令的 powershell
        _handle_powershell_invocation(body, state, line, raw, decoded)
        return

    # ---------------- 文件关联劫持（融合自 integrated_scanner） ----------------
    if cmd in ("assoc", "ftype"):
        if any(a in ("/?", "-h", "--help") for a in args):
            return
        # assoc .exe= / ftype exefile= 等改写可执行关联（first arg 形如 .exe 或 exefile）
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

    # ---------------- 夺取系统目录所有权（配合 rd/del 的前置步骤） ----------------
    if cmd == "takeown":
        if re.search(r"(?i)(system32|syswow64|systemresources|\\windows\\)", joined):
            state.add(
                "intent_takeown_system", "disruptive", 0.15,
                f"夺取系统目录所有权：{_sanitize_excerpt(body, 70)}",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 删除杀毒定义 ----------------
    if cmd in ("mpcmdrun", "mpcmdrun.exe"):
        if "removedefinitions" in joined:
            state.add(
                "intent_av_definition_wipe", "av_disarm", 0.38,
                "删除 Windows Defender 全部病毒定义（MpCmdRun -RemoveDefinitions -All）",
                command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 持久化计划任务 ----------------
    if cmd == "schtasks":
        if "/create" in joined and re.search(r"(?i)/sc\s+(onlogon|onstart|onidle)\b", joined):
            # 登录/开机自启的持久化任务：配合系统目录目标才升级权重
            writes_system = re.search(
                r"(?i)(\\windows\\|%systemdrive%|%windir%|\\system32\\)", joined,
            )
            state.add(
                "intent_persist_schtasks", "persistence",
                0.30 if writes_system else 0.20,
                f"创建登录/开机自启计划任务：{_sanitize_excerpt(body, 70)}",
                command=raw, line=line, decoded=decoded,
            )
        return

    # ---------------- 勒索辅助行为（权限封禁 / 文件隐匿） ----------------
    if cmd == "icacls":
        if re.search(r"(?i)/deny\s+everyone", joined):
            state.add(
                "intent_acl_deny_everyone", "ransom_behavior", 0.16,
                "拒绝 Everyone 访问权限（icacls /deny，勒索/破坏常见前置）",
                role="support", command=raw, line=line, decoded=decoded,
            )
        return
    if cmd == "attrib":
        # +h +s +r 组合隐藏系统属性（勒索软件标记文件/隐藏载荷的常见手法）
        adds = [a.lower().lstrip("/") for a in args if a.lower().startswith("+")]
        if {"h", "s"} <= set("".join(adds)):
            state.add(
                "intent_attrib_hide", "ransom_behavior", 0.10,
                "设置文件隐藏/系统属性（attrib +h +s，需结合上下文）",
                role="support", command=raw, line=line, decoded=decoded,
            )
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
                        _scan_powershell(inner, state, line, depth + 1, decoded=False)
                    else:
                        _scan_batch_line(inner, state, line, depth + 1)
            new_ids = set(state.findings) - before
            if any(state.findings[n].role == "primary" for n in new_ids):
                state.add(
                    "intent_generated_payload", "generated_payload", 0.10,
                    f"通过 echo 重定向生成脚本载荷：{_sanitize_excerpt(redirect_target, 50)}",
                    role="support", command=body, line=line,
                )
        return True
    return True


# ---------------------------------------------------------------------------
# 批处理解析
# ---------------------------------------------------------------------------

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
            state.obfuscated = True
            state.obfuscation_tactics.add("batch_substring")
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
            state.obfuscated = True
            state.obfuscation_tactics.add("batch_substring")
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
            state.obfuscated = True
            state.obfuscation_tactics.add("delayed_expansion")
            return val
        return m.group(0)

    out = text
    for _ in range(3):
        nxt = re.sub(r"%([^%]+)%", repl_percent, out)
        nxt = re.sub(r"!([A-Za-z_][A-Za-z0-9_]*)!", repl_bang, nxt)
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


def _process_batch_segment(
    body: str,
    state: _State,
    line: int,
    depth: int,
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
        _handle_echo_segment(body, state, line, depth)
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
        if name and len(state.vars) < 256:
            state.vars[name] = _expand_batch_vars(value, state)
            if len(value) <= 16 and value and value != value.strip():
                pass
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
        # 命令词由变量拼出
        if re.match(r"(?is)^[%!]?[\w.-]+", body) and any(
            marker in before_expand[:32] for marker in ("%", "!")
        ):
            state.obfuscated = True
            state.obfuscation_tactics.add("variable_built_command")
        # 变量值中若展开出 & / |，继续按批处理命令拆分（深度受限）
        if _has_unquoted_separator(body) and depth < _MAX_DEPTH:
            _scan_batch_line(body, state, line, depth + 1)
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
            loop_targets = _split_args(m_for.group(1))
            inner_cmd = m_for.group(2).strip()
            if re.search(r"(?i)\b(?:rd|rmdir|del|erase|remove-item)\b", inner_cmd):
                for target in loop_targets:
                    tkind = _delete_target_kind(target)
                    if tkind:
                        state.add(
                            "intent_boot_file_delete" if tkind == "boot_sabotage" else "intent_system_wipe",
                            tkind, 0.46,
                            f"通过 for 循环递归删除关键目录：{_sanitize_excerpt(target, 60)}",
                            command=body, line=line,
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
            _process_batch_segment(rest, state, line, depth + 1)
            return
        # start 直接启动可执行文件：跟踪用户可写路径
        first = _split_args(rest)[0] if rest else ""
        if first and _is_user_writable_path(first) and _path_looks_executable(first):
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
            _scan_batch_line(inner, state, line, depth + 1)
        return
    # powershell 调用（含 full path）
    if cmd in ("powershell", "pwsh"):
        _handle_powershell_invocation(body, state, line, body, False)
        return
    args = _split_args(rest)
    _match_batch_command(cmd, body, args, body, state, line, syntax="bat")


def _scan_batch_line(line: str, state: _State, line_no: int, depth: int) -> None:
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
        loop_targets = _split_args(m_for.group(1))
        inner_cmd = m_for.group(2).strip()
        if re.search(r"(?i)\b(?:rd|rmdir|del|erase|remove-item)\b", inner_cmd):
            for target in loop_targets:
                tkind = _delete_target_kind(target)
                if tkind:
                    state.add(
                        "intent_boot_file_delete" if tkind == "boot_sabotage" else "intent_system_wipe",
                        tkind, 0.46,
                        f"通过 for 循环递归删除关键目录：{_sanitize_excerpt(target, 60)}",
                        command=line, line=line_no,
                    )
        if inner_cmd:
            _scan_batch_line(inner_cmd, state, line_no, depth + 1)
        return
    # 拆分 & && || | ( )，记录前导分隔符
    segments = _split_outside_quotes(line, "&|()")
    pending_echo: str | None = None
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
                        _scan_batch_line(pending_echo, state, line_no, depth + 1)
                    else:
                        _scan_powershell(pending_echo, state, line_no, depth + 1)
        pending_echo = None
        _process_batch_segment(seg, state, line_no, depth)
        # 记录 echo 文本用于管道给 cmd 的情况
        m = re.match(r"(?is)^@?echo(?:\s+|\.)?(.*)$", seg)
        if m:
            pending_echo = m.group(1).strip()
    # 管道给 cmd 时右段已在上面处理；普通管道忽略


def _scan_batch(text: str, state: _State, base_line: int = 0, depth: int = 0) -> None:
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
        _scan_batch_line(line, state, base_line + idx + 1, depth)


# ---------------------------------------------------------------------------
# PowerShell 解析
# ---------------------------------------------------------------------------

_PS_ALIASES = {
    "ri": "remove-item", "rm": "remove-item", "del": "remove-item",
    "erase": "remove-item", "rd": "remove-item", "rmdir": "remove-item",
    "iwr": "invoke-webrequest", "wget": "invoke-webrequest",
    "curl": "invoke-webrequest", "invoke-restmethod": "invoke-webrequest",
    "iex": "invoke-expression",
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
    # 分号、管道符分隔语句；引号内不拆
    return _split_outside_quotes(line, ";|")


_PS_ASSIGN_RE = re.compile(r"^\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", re.S)
_PS_VAR_TOKEN_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


def _ps_string_chain(rhs: str) -> tuple[str, bool] | None:
    """RHS 为字符串字面量（可用 + 连接）时返回 (拼接值, 是否多段)；否则 None。

    融合自 integrated_scanner 的 merge_string_concats：识别
    ``$cmd = "bcd" + "edit /delete {current} /f"`` 这类变量拼命令。
    """
    rhs = rhs.strip()
    if not rhs:
        return None
    parts: list[str] = []
    pos = 0
    n = len(rhs)
    while pos < n:
        while pos < n and rhs[pos] in " \t":
            pos += 1
        if pos >= n:
            break
        if rhs[pos] not in "\"'":
            return None
        q = rhs[pos]
        end = pos + 1
        buf: list[str] = []
        closed = False
        while end < n:
            ch = rhs[end]
            if q == '"' and ch == '"' and end + 1 < n and rhs[end + 1] == '"':
                buf.append('"')
                end += 2
                continue
            if ch == q:
                closed = True
                break
            buf.append(ch)
            end += 1
        if not closed:
            return None
        parts.append("".join(buf))
        pos = end + 1
        while pos < n and rhs[pos] in " \t":
            pos += 1
        if pos < n and rhs[pos] == "+":
            pos += 1
            continue
        if pos < n:
            return None
    if not parts:
        return None
    return "".join(parts), len(parts) > 1


def _ps_expand_vars(text: str, state: _State) -> str:
    """把文本里的 $var 替换成已记录的字符串字面量值（未记录的原样保留）。"""
    if not state.vars:
        return text

    def _sub(m: re.Match) -> str:
        v = state.vars.get("$" + m.group(1).lower())
        return v if v is not None else m.group(0)

    return _PS_VAR_TOKEN_RE.sub(_sub, text)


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
    # 记录多行 here-string 里的命令不直接执行；但总体按行处理已能覆盖大部分脚本
    for idx, raw_line in enumerate(text.splitlines()):
        line = _strip_ps_comment(raw_line)
        if not line.strip():
            continue
        line_no = base_line + idx + 1
        # Get-ChildItem <关键目录> -Recurse | Remove-Item 一类管道删除
        if re.search(r"(?i)\b(?:get-childitem|gci|dir|ls)\b", line) and re.search(
            r"(?i)\b(?:remove-item|\bri\b|\brm\b|\bdel\b)\b", line
        ):
            for pm in re.finditer(
                r"""(?i)(?:"([a-z]:\\[^"]+)"|'([a-z]:\\[^']+)'|([a-z]:\\[^\s|;"']+)|\$env:\w+\\[^\s|;"']*)""",
                line,
            ):
                path = next((g for g in pm.groups() if g), "") or pm.group(0)
                if path:
                    _add_system_delete_finding(
                        state, path, line, line_no, recursive=True, decoded=decoded,
                    )
        for stmt, sep in _split_ps_statements(line):
            stmt = stmt.strip()
            if not stmt:
                continue
            low = stmt.lower()
            # PS 变量赋值：$name = '字面量' 或 "a" + "b" 拼接（供后续 IEX/-enc 解引用）
            m_assign = _PS_ASSIGN_RE.match(stmt)
            if m_assign:
                val = _ps_string_chain(m_assign.group(2))
                if val is not None:
                    name = "$" + m_assign.group(1).lower()
                    if len(state.vars) < 256:
                        state.vars[name] = val[0]
                        # 裸 Base64 变量：解码检查是否内嵌 PE（融合自 integrated_scanner obf_base64_pe）
                        v = val[0]
                        if len(v) >= 64 and re.fullmatch(r"[A-Za-z0-9+/=]+", v):
                            try:
                                raw = base64.b64decode(v + "=" * (-len(v) % 4), validate=False)
                            except (binascii.Error, ValueError):
                                raw = b""
                            if raw[:2] == b"MZ":
                                state.add(
                                    "intent_b64_pe_payload", "generated_payload", 0.36,
                                    "脚本内嵌 Base64 编码的 PE 载荷（解码出 MZ 头）",
                                    command=stmt, line=line_no, decoded=decoded,
                                )
                    if val[1]:
                        state.obfuscated = True
                        state.obfuscation_tactics.add("variable_built_command")
                    continue
            if re.match(r"^(?:write-host|write-output|write-verbose|write-debug|write-information|out-host)\b", low):
                continue
            if stmt.startswith(("'", '"')):
                # 裸字符串拼接语句："bcd" + "edit /delete {current} /f"（融合自 integrated_scanner）
                merged = _ps_string_chain(stmt)
                if merged and merged[1] and depth < _MAX_DEPTH:
                    inner = merged[0]
                    state.obfuscated = True
                    state.obfuscation_tactics.add("variable_built_command")
                    if _guess_kind(inner) in ("ps1", "hta") or ";" in inner:
                        _scan_powershell(inner, state, line_no, depth + 1, decoded=True)
                    else:
                        _scan_batch(inner, state, line_no, depth + 1)
                continue
            # 管道下游 ShadowCopy 清理
            if "win32_shadowcopy" in low:
                state.pending_shadow = True
            if state.pending_shadow and re.search(r"\bremove-(?:ciminstance|wmiobject)\b", low):
                state.add(
                    "intent_shadow_wipe", "shadow_wipe", 0.42,
                    "通过 CIM/WMI 管道删除卷影副本（Win32_ShadowCopy | Remove-*）",
                    command=stmt, line=line_no, decoded=decoded,
                )
                state.pending_shadow = False
                continue
            if state.pending_shadow and "win32_shadowcopy" not in low and not low.startswith(("get-", "gwmi", "gcim")):
                # 后续无关语句，清除 pending
                pass
            # 语句内嵌管道/分号被拆开，恢复 ShadowCopy | Remove
            if "win32_shadowcopy" in low and re.search(r"remove-(?:ciminstance|wmiobject)", low):
                state.add(
                    "intent_shadow_wipe", "shadow_wipe", 0.42,
                    "通过 CIM/WMI 删除卷影副本（Win32_ShadowCopy）",
                    command=stmt, line=line_no, decoded=decoded,
                )
                continue
            # PowerShell 编码/Base64 载荷
            _scan_embedded_base64(stmt, state, line_no, depth, decoded=decoded)
            # 命令 token 解析（支持 `& 'cmd'` / `& { ... }` 脚本块）
            work = stmt.strip()
            work = re.sub(r"^(?:&\s*)?\{\s*", "", work)
            work = re.sub(r"\s*\}\s*$", "", work)
            work = re.sub(r"^(?:&|\.)\s+", "", work).strip()
            if not work:
                continue
            parts = work.split(None, 1)
            if not parts:
                continue
            cmd_raw = parts[0].strip("\"'")
            cmd = cmd_raw.lower()
            cmd = _PS_ALIASES.get(cmd, cmd)
            rest = parts[1] if len(parts) > 1 else ""
            args = _split_args(rest)
            line_raw = line
            # PowerShell 专有命令
            if cmd == "remove-item":
                _match_batch_command(
                    "remove-item", work, args, line_raw, state, line_no,
                    syntax="ps", decoded=decoded,
                )
                continue
            if cmd == "invoke-expression":
                state.has_inline_exec = True
                if any(tok in low for tok in _DOWNLOAD_PATTERNS) and _URL_RE.search(stmt):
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
                # 对 IEX 的参数中引号字符串尝试扫一次
                m_str = re.search(r"['\"]([^'\"]{6,})['\"]", rest)
                if m_str and depth < _MAX_DEPTH and _prefilter_hit(m_str.group(1)):
                    inner = m_str.group(1)
                    if _guess_kind(inner) in ("ps1", "hta"):
                        _scan_powershell(inner, state, line_no, depth + 1, decoded=decoded)
                    else:
                        _scan_batch(inner, state, line_no, depth + 1)
                # IEX $var：展开已记录的字符串变量后再扫（融合自 integrated_scanner）
                if depth < _MAX_DEPTH and "$" in rest:
                    inner_var = _ps_expand_vars(rest, state).strip()
                    if inner_var and "$" not in inner_var:
                        state.deobfuscated = True
                        state.obfuscation_tactics.add("variable_built_command")
                        if _guess_kind(inner_var) in ("ps1", "hta") or ";" in inner_var:
                            _scan_powershell(inner_var, state, line_no, depth + 1, decoded=True)
                        else:
                            _scan_batch(inner_var, state, line_no, depth + 1)
                continue
            if cmd in ("cmd", "cmd.exe"):
                m_c = re.search(r"(?i)(?:^|\s)/[ck]\s+(.*)$", rest)
                if m_c and depth < _MAX_DEPTH:
                    inner = m_c.group(1).strip()
                    if len(inner) >= 2 and inner[0] == inner[-1] == '"':
                        inner = inner[1:-1]
                    _scan_batch_line(inner, state, line_no, depth + 1)
                continue
            if cmd in ("powershell", "pwsh", "powershell.exe"):
                _handle_powershell_invocation(work, state, line_no, line_raw, decoded)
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
                    state.add(
                        "intent_exec_user_path", "exec_user_path", 0.20,
                        f"从用户可写目录启动可执行文件/脚本：{_sanitize_excerpt(target, 60)}",
                        command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd == "clear-disk":
                state.add(
                    "intent_disk_clear_ps", "disk_wipe", 0.44,
                    f"PowerShell 清空磁盘（Clear-Disk）：{_sanitize_excerpt(work, 70)}",
                    command=work, line=line_no, decoded=decoded,
                )
                continue
            if cmd == "format-volume":
                joined_v = " ".join(args).lower()
                if re.search(r"(?:-driveletter\s+)?c\b|(?:-path\s+)?c:", joined_v):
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
                continue
            if cmd == "add-localgroupmember":
                joined_v = " ".join(args).lower()
                if "administrators" in joined_v or "-sid" in joined_v and "s-1-5-32-544" in joined_v or "s-1-5-32-544" in joined_v:
                    user = ""
                    for i, a in enumerate(args):
                        if a.lower() in ("-member", "-name") and i + 1 < len(args):
                            user = args[i + 1]
                            break
                    state.add(
                        "intent_account_elevate", "account_elevate", 0.30,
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
                joined_v = " ".join(args).lower()
                disable_v = cmd == "stop-service" or "disabled" in joined_v or "stopped" in joined_v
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
                proc_names = []
                for i, a in enumerate(args):
                    if a.lower() in ("-name", "-processname") and i + 1 < len(args):
                        proc_names.extend(p.strip().strip("\"'") for p in args[i + 1].split(",") if p.strip())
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
                continue
            if cmd == "set-mppreference":
                joined_v = " ".join(args).lower()
                if re.search(r"-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|antispyware|antivirus)\s+\$?true", joined_v):
                    state.add(
                        "intent_av_defender_disable", "defense_disrupt", 0.30,
                        "关闭 Windows Defender 实时防护（Set-MpPreference）",
                        command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd == "add-mppreference":
                joined_v = " ".join(args).lower()
                if "-exclusionpath" in joined_v or "-exclusionprocess" in joined_v or "-exclusionextension" in joined_v:
                    state.add(
                        "intent_av_defender_disable", "defense_disrupt", 0.26,
                        "为 Windows Defender 添加排除项（Add-MpPreference）",
                        command=work, line=line_no, decoded=decoded,
                    )
                continue
            if cmd == "clear-eventlog":
                state.add(
                    "intent_eventlog_clear", "defense_disrupt", 0.22,
                    "清除 Windows 事件日志（Clear-EventLog）",
                    command=work, line=line_no, decoded=decoded,
                )
                continue
            # 通用 Windows 命令（bcdedit/vssadmin/reg/sc/net/taskkill/...）
            if cmd in {
                "bcdedit", "vssadmin", "wbadmin", "wmic", "reg", "sc", "net",
                "net1", "taskkill", "tskill", "certutil", "bitsadmin", "mshta",
                "regsvr32", "rundll32", "msiexec", "diskpart", "format",
                "reagentc", "powercfg", "del", "erase", "rd", "rmdir", "cipher",
                "assoc", "ftype", "mountvol", "takeown", "mpcmdrun",
                "schtasks", "icacls", "attrib",
            }:
                _match_batch_command(
                    cmd, work, args, line_raw, state, line_no,
                    syntax="ps", decoded=decoded,
                )
                continue
            # PowerShell 原生命令别名未列出的忽略；但语句中出现 download/iex 关键词仍记录
            if any(tok in low for tok in _DOWNLOAD_PATTERNS) and _URL_RE.search(stmt):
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


def _scan_embedded_base64(
    stmt: str,
    state: _State,
    line_no: int,
    depth: int,
    *,
    decoded: bool,
) -> None:
    if depth >= _MAX_DEPTH or state.decode_count >= 3:
        return
    low = stmt.lower()
    blobs: list[str] = []
    if "encodedcommand" in low or re.search(r"(?:^|\s)-(?:e|ec|enc|en)\b", low):
        for m in _ENCODED_PS_RE.finditer(stmt):
            blobs.append(re.sub(r"\s+", "", m.group(1)))
        # -EncodedCommand $var：解析已记录的 Base64 字符串变量（融合自 integrated_scanner）
        if state.vars:
            for m in _PS_VAR_TOKEN_RE.finditer(stmt):
                v = state.vars.get("$" + m.group(1).lower())
                if v and len(v) >= 16:
                    blobs.append(re.sub(r"\s+", "", v))
    if "frombase64string" in low:
        for m in _FROMB64_RE.finditer(stmt):
            blobs.append(m.group(1))
        if state.vars:
            for m in _PS_VAR_TOKEN_RE.finditer(stmt):
                v = state.vars.get("$" + m.group(1).lower())
                if v and len(v) >= 16:
                    blobs.append(re.sub(r"\s+", "", v))
    for b64 in blobs[:2]:
        if state.decode_count >= 3:
            break
        try:
            raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
        except (binascii.Error, ValueError):
            continue
        # 压缩载荷（gzip/deflate）先有限解压，防止解码炸弹
        try:
            if raw.startswith(b"\x1f\x8b"):
                obj = zlib.decompressobj(16 + zlib.MAX_WBITS)
                raw = obj.decompress(raw, 256 * 1024)
            elif raw[:1] == b"\x78":
                obj = zlib.decompressobj()
                raw = obj.decompress(raw, 256 * 1024)
        except Exception:
            pass
        if len(raw) > 128 * 1024 or not raw:
            continue
        state.decode_count += 1
        payload = ""
        # UTF-16LE 的 ASCII 文本带大量 NUL；否则优先 UTF-8/GBK，避免把 UTF-8 误按 UTF-16LE 解成乱码
        sample = raw[:200]
        looks_utf16 = (
            raw.startswith((b"\xff\xfe", b"\xfe\xff"))
            or (len(sample) >= 4 and (
                sample[1::2].count(0) >= max(1, len(sample) // 8)
                or sample[0::2].count(0) >= max(1, len(sample) // 8)
            ))
        )
        encodings = ("utf-16", "utf-16-le", "utf-8", "gb18030") if looks_utf16 else ("utf-8", "gb18030", "utf-16", "utf-16-le")
        for enc in encodings:
            try:
                cand = raw.decode(enc)
                head = cand[:200]
                if cand and sum(ch.isprintable() or ch in "\r\n\t" for ch in head) / max(1, len(head)) > 0.85:
                    payload = cand
                    break
            except Exception:
                continue
        if not payload:
            continue
        before = set(state.findings)
        inner_kind = _guess_kind(payload)
        if inner_kind in ("ps1", "hta") or ";" in payload:
            _scan_powershell(payload, state, 0, depth + 1, decoded=True)
        else:
            _scan_batch(payload, state, 0, depth + 1)
        new_ids = set(state.findings) - before
        if any(state.findings[n].role == "primary" for n in new_ids):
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
) -> None:
    # 直接命令行为 powershell ...：解析 -Enc / -Command 并扫描内层
    rest = re.sub(r"(?is)^(?:@)?(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b", "", body).strip()
    rest = rest.lstrip("-").strip() if False else rest
    low = rest.lower()
    _scan_embedded_base64(body, state, line, 0, decoded=decoded)
    # 内层 -Command / -c 文本
    m_cmd = re.search(r"(?i)(?:^|\s)-(?:c|command)\s+(.*)$", rest)
    if m_cmd:
        inner = m_cmd.group(1).strip()
        if len(inner) >= 2 and inner[0] == inner[-1] == '"':
            inner = inner[1:-1]
        if inner and not re.search(r"(?i)-(?:e|ec|enc|encodedcommand)\b", inner):
            _scan_powershell(inner, state, line, 1, decoded=decoded)
    # powershell 脚本块内直接写下载/执行原语
    if any(tok in low for tok in _DOWNLOAD_PATTERNS) and _URL_RE.search(rest):
        state.add(
            "intent_download_ps", "download", 0.28,
            "PowerShell 下载原语与远程 URL 同时出现",
            command=raw, line=line, decoded=decoded,
        )
        state.has_download = True
    if any(tok in low for tok in _INLINE_EXEC_MARKERS):
        state.has_inline_exec = True
        state.add(
            "intent_inline_exec", "obfuscated", 0.18,
            "PowerShell 使用 IEX/Invoke-Expression 动态执行",
            command=raw, line=line, decoded=decoded,
        )
    if re.search(r"(?i)set-mppreference\b.*-disable(?:realtimemonitoring|antispyware|antivirus|behaviormonitoring)\b.*\$?true", rest):
        state.add(
            "intent_av_defender_disable", "defense_disrupt", 0.30,
            "关闭 Windows Defender 实时防护（Set-MpPreference）",
            command=raw, line=line, decoded=decoded,
        )


# ---------------------------------------------------------------------------
# VBS / JS 宿主脚本
# ---------------------------------------------------------------------------

_VBS_RUN_RE = re.compile(
    r"""(?is)\.(?:Run|Exec)\s*\(?\s*(?:"((?:[^"]|"")*)"|'([^']*)')"""
)


def _scan_vbs(text: str, state: _State, base_line: int = 0, depth: int = 0) -> None:
    if depth > _MAX_DEPTH:
        return
    for idx, line in enumerate(text.splitlines()):
        line_no = base_line + idx + 1
        stripped = line.lstrip()
        low = stripped.lower()
        if not stripped or low.startswith("rem ") or low.startswith("'") or low.startswith("//"):
            continue
        for m in _VBS_RUN_RE.finditer(line):
            inner = (m.group(1) if m.group(1) is not None else m.group(2)) or ""
            inner = inner.replace('""', '"').strip()
            if not inner or depth >= _MAX_DEPTH:
                continue
            before = set(state.findings)
            inner_kind = _guess_kind(inner)
            if inner_kind in ("ps1", "hta") or "powershell" in inner.lower():
                _scan_powershell(inner, state, line_no, depth + 1, decoded=False)
            else:
                # 处理 cmd /c 包装
                _scan_batch_line(inner, state, line_no, depth + 1)
            if "cmd" in inner.lower() or "powershell" in inner.lower():
                if set(state.findings) - before:
                    state.add(
                        "intent_wrapper_exec", "wrapper_exec", 0.10,
                        f"通过宿主脚本 Run/Exec 启动命令行：{_sanitize_excerpt(inner, 70)}",
                        role="support", command=line, line=line_no,
                    )
        # FSO 删除关键目录
        if re.search(r"(?i)\.(?:DeleteFolder|DeleteFile)\b", line):
            for pm in _PATH_TOKEN_RE.finditer(line):
                path = pm.group(1) or pm.group(2) or pm.group(3) or ""
                if not path or path.lower() in ("true", "false"):
                    continue
                recursive = bool(re.search(r"(?i)\.(?:DeleteFolder)\b[^,\n]*,\s*true", line))
                _add_system_delete_finding(
                    state, path, line, line_no, recursive=recursive, decoded=False,
                )


# ---------------------------------------------------------------------------
# 最终判定
# ---------------------------------------------------------------------------

def _prefilter_hit(text: str) -> bool:
    low = text.lower()
    if any(tok in low for tok in _PREFILTER_TOKENS):
        return True
    # 批处理 ^ 转义写的命令在移除 ^ 后应能参与预筛；变量拼接脚本保留关键字（shadows/delete）
    if "^" in low:
        plain = low.replace("^", "")
        if any(tok in plain for tok in _PREFILTER_TOKENS):
            return True
    return any(tok in low for tok in ("shadows", "delete ", "select disk", "select volume"))


def _finalize(state: _State, kind: str) -> IntentResult:
    # 去混淆加分只挂在已有主证据上，避免正常的变量化脚本被误报
    has_primary = any(f.role == "primary" and f.weight >= 0.15 for f in state.findings.values())
    if has_primary and (state.obfuscated or state.obfuscation_tactics):
        if state.obfuscation_tactics & {"caret_escape", "batch_substring", "variable_built_command", "delayed_expansion"}:
            state.add(
                "intent_obfuscated_command", "obfuscated", 0.12,
                "命令经 ^ 转义/变量拼接/子串构造还原（去混淆后命中危险行为）",
                role="support", command="",
            )
    findings = sorted(
        state.findings.values(),
        key=lambda f: (-f.weight, f.id),
    )
    # 下载 + 动态执行组合：单独下载/单独 IEX 都不足为奇，组合起来提升
    if state.has_download and state.has_inline_exec:
        state.add(
            "intent_download_exec", "download_exec", 0.22,
            "远程下载与 IEX/Invoke-Expression 组合执行（下载执行链）",
            command="",
        )
        findings = sorted(state.findings.values(), key=lambda f: (-f.weight, f.id))
    score = _combine_findings(findings)
    critical_cats = {
        f.category for f in findings
        if f.role == "primary" and f.weight >= 0.36 and f.category in _CRITICAL_CATEGORIES
    }
    other_strong_primary = any(
        f.role == "primary" and f.weight >= 0.28 and f.category not in _CRITICAL_CATEGORIES
        for f in findings
    )
    if len(critical_cats) >= 2 or score >= 0.82:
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
        if not text or not text.strip():
            return IntentResult()
        if len(text) > MAX_TEXT_CHARS:
            text = text[:MAX_TEXT_CHARS]
        # 归一化不可见字符
        text = text.lstrip("\ufeff").replace("\u200b", "").replace("\ufeff", "").replace("\u00ad", "")
        k = kind or _guess_kind(text, filename)
        if k == "js":
            head = text[:65536].lower()
            if not any(m in head for m in ("wscript", "activexobject", "shell.application", "cmd.exe", "cmd /c", "powershell", "createobject", "run(")):
                return IntentResult(kind="js")
        # 已知脚本类型且体量可控时总是做语义解析，避免变量拼接/纯 diskpart 片段被预筛漏掉
        known_script_kind = k in ("bat", "ps1", "vbs", "hta", "wsf")
        if not (known_script_kind and len(text) <= 256 * 1024) and not _prefilter_hit(text):
            return IntentResult(kind=k)
        state = _State()
        if k == "ps1":
            _scan_powershell(text, state, 1, 0)
        elif k in ("vbs", "js"):
            _scan_vbs(text, state, 1, 0)
        elif k in ("hta", "wsf"):
            _scan_vbs(text, state, 1, 0)
            _scan_powershell(text, state, 1, 0)
            _scan_batch(text, state, 1, 0)
        elif k == "bat":
            _scan_batch(text, state, 1, 0)
        else:
            # 未知类型：根据内容在批处理与 PowerShell/VBS 间择一，再兜底另一种
            if any(m in text[:4096].lower() for m in ("wscript.", "createobject(", "on error resume next")):
                _scan_vbs(text, state, 1, 0)
            elif "$" in text[:4096] or "get-" in text[:4096].lower() or "invoke-" in text[:4096].lower():
                _scan_powershell(text, state, 1, 0)
            else:
                _scan_batch(text, state, 1, 0)
        return _finalize(state, k)

    def scan_file(self, path: str | os.PathLike[str]) -> IntentResult:
        p = Path(path)
        try:
            data = p.read_bytes()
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
