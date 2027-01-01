"""目标上下文评估：路径风险、MOTW、签名与命令行可疑度。

用途：让规则判断“文件/服务/自启动/任务落在哪里、是否签名、是否刚下载、命令是否
像脚本/下载器”参与严重度，而不是一有变化就同等告警。它是**证据**，不是放行白名单：

- 签名只代表“系统/厂商签名可验证”，不保证文件一定安全；
- 嵌入式签名失败时继续做 Windows Catalog 校验（CryptCATAdmin + WinVerifyTrust，
  离线缓存策略），系统目录文件仅作为 Catalog 不可用时的降级证据；
- 用户可写目录 + 未签名/脚本/命令行可疑 → 高风险。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_SIGNATURE_BYTES = 64 * 1024 * 1024
MAX_CACHE = 4096
_USER_WRITABLE_ENV = (
    "TEMP", "TMP", "LOCALAPPDATA", "APPDATA", "PUBLIC", "ProgramData",
    "USERPROFILE",
)
_USER_SUBDIRS = ("Downloads", "Desktop", "Documents", "AppData", "Temp", "OneDrive")
_SCRIPT_EXT = {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
               ".wsh", ".hta", ".msi", ".scr", ".lnk"}
_SUSPICIOUS_TOKENS = (
    "powershell", "pwsh", "mshta", "rundll32", "regsvr32", "wscript", "cscript",
    "certutil", "bitsadmin", "curl ", "wget ", "invoke-expression", "iex ",
    "-enc", "-encodedcommand", "frombase64string", "downloadstring",
    "\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\",
    "http://", "https://", "\\..\\",
)

_SIGNATURE_CACHE: dict[tuple[str, int, int], dict[str, Any]] = {}
_VERSION_CACHE: dict[tuple[str, int, int], str] = {}
_CACHE_LOCK = threading.Lock()


# ---------------------------------------------------------------- WinVerifyTrust
class _GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]


class _WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.POINTER(_GUID))]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


_wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
_wintrust.WinVerifyTrust.restype = ctypes.c_long
_wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.c_void_p]
_GENERIC_VERIFY_V2 = _GUID(
    0x00AAC56B, 0xCD44, 0x11D0,
    (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
)

TRUST_E_NOSIGNATURE = 0x800B0100
TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003
TRUST_E_BAD_DIGEST = 0x80096010


def verify_embedded(path: str) -> int:
    """WinVerifyTrust 校验嵌入式签名；返回 HRESULT（0=通过）。

    注意：Windows 系统目录大量文件是 **catalog 签名**（PE 里没有证书表），
    WinVerifyTrust 的文件模式不覆盖 catalog；调用方应结合路径/版本信息判断，
    不能把返回值非 0 直接当成“恶意”。
    """
    text = os.path.abspath(str(path))
    fi = _WINTRUST_FILE_INFO(ctypes.sizeof(_WINTRUST_FILE_INFO), text, None, None)
    data = _WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
    data.dwUIChoice = 2                 # WTD_UI_NONE
    data.fdwRevocationChecks = 0        # WTD_REVOKE_NONE
    data.dwUnionChoice = 1              # WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(fi)
    data.dwStateAction = 1              # WTD_STATEACTION_VERIFY
    data.dwProvFlags = 0x00001000       # WTD_CACHE_ONLY_URL_RETRIEVAL：不联网
    try:
        rc = _wintrust.WinVerifyTrust(None, ctypes.byref(_GENERIC_VERIFY_V2),
                                      ctypes.byref(data))
        return int(rc) & 0xFFFFFFFF
    finally:
        data.dwStateAction = 2          # WTD_STATEACTION_CLOSE
        try:
            _wintrust.WinVerifyTrust(None, ctypes.byref(_GENERIC_VERIFY_V2),
                                     ctypes.byref(data))
        except OSError:
            pass


# ---------------------------------------------------------------- 路径
def _norm(path: str | Path) -> str:
    return os.path.abspath(os.path.normpath(str(path))).rstrip("\\/").lower()


def _prefixes() -> list[str]:
    out: list[str] = []
    for name in _USER_WRITABLE_ENV:
        value = os.environ.get(name)
        if value:
            out.append(_norm(value))
    home = os.environ.get("USERPROFILE")
    if home:
        for sub in _USER_SUBDIRS:
            out.append(_norm(os.path.join(home, sub)))
    out += [_norm(r"C:\Users\Public"), _norm(r"C:\ProgramData"),
            _norm(r"C:\Windows\Temp"), _norm(r"C:\Windows\Tasks")]
    return list(dict.fromkeys(p for p in out if p))


_USER_PREFIXES = _prefixes()
_SYSTEM_ROOT = _norm(os.environ.get("SystemRoot") or r"C:\Windows")
_PROGRAM_FILES = [
    _norm(os.environ.get("ProgramFiles") or r"C:\Program Files"),
    _norm(os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)"),
]


def is_user_writable(path: str | Path) -> bool:
    norm = _norm(path)
    if norm.startswith("\\\\?\\"):
        norm = norm[4:]
    return any(norm == prefix or norm.startswith(prefix + "\\") for prefix in _USER_PREFIXES)


def is_system_path(path: str | Path) -> bool:
    norm = _norm(path)
    if norm.startswith(_SYSTEM_ROOT + "\\"):
        return True
    return any(norm.startswith(root + "\\") for root in _PROGRAM_FILES)


def is_script(path: str | Path) -> bool:
    return os.path.splitext(str(path))[1].lower() in _SCRIPT_EXT


def motw_zone(path: str | Path) -> int:
    """读取 Mark-of-the-Web 的 ZoneId；没有/读不到返回 0。"""
    try:
        with open(f"{path}:Zone.Identifier", "r", encoding="utf-8", errors="ignore") as fh:
            text = fh.read(4096)
    except OSError:
        return 0
    for line in text.splitlines():
        if line.lower().startswith("zoneid="):
            try:
                return int(line.split("=", 1)[1].strip())
            except ValueError:
                return 0
    return 0


# ---------------------------------------------------------------- 版本/签名
def _version_company(path: str) -> str:
    try:
        stat = os.stat(path)
    except OSError:
        return ""
    key = (os.path.abspath(str(path)), int(stat.st_size),
           int(getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1e9))))
    with _CACHE_LOCK:
        if key in _VERSION_CACHE:
            return _VERSION_CACHE[key]
    company = ""
    try:
        if stat.st_size <= MAX_SIGNATURE_BYTES:
            from ..scan.modern import extract_version_info, parse_pe_layout

            data = Path(path).read_bytes()
            layout = parse_pe_layout(data)
            if layout is not None:
                company = str(extract_version_info(data, layout).get("CompanyName") or "")
    except Exception:
        company = ""
    with _CACHE_LOCK:
        if len(_VERSION_CACHE) > MAX_CACHE:
            _VERSION_CACHE.clear()
        _VERSION_CACHE[key] = company
    return company


@dataclass
class TargetRisk:
    path: str
    exists: bool = False
    user_writable: bool = False
    system_path: bool = False
    script: bool = False
    signed: str = "unknown"       # trusted|system|unsigned|invalid|unknown
    signature_rc: int = 0
    signature_kind: str = ""      # embedded|catalog
    catalog_path: str = ""
    company: str = ""
    motw_zone: int = 0
    risk: int = 0
    severity: str = "medium"
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path, "exists": self.exists,
            "user_writable": self.user_writable, "system_path": self.system_path,
            "script": self.script, "signed": self.signed,
            "signature_rc": self.signature_rc,
            "signature_kind": self.signature_kind,
            "catalog_path": self.catalog_path,
            "company": self.company,
            "motw_zone": self.motw_zone, "risk": self.risk,
            "severity": self.severity, "reasons": list(self.reasons),
        }


def assess(path: str | Path, command: str = "", *, signature: bool = True) -> TargetRisk:
    text = os.path.abspath(os.path.expandvars(str(path or "")))
    risk = TargetRisk(path=text, exists=os.path.isfile(text))
    if not text:
        risk.reasons.append("路径为空")
        risk.risk = 8
        risk.severity = "critical"
        return risk
    risk.user_writable = is_user_writable(text)
    risk.system_path = is_system_path(text)
    risk.script = is_script(text)
    if not risk.exists:
        risk.reasons.append("目标文件不存在")
        risk.risk += 2
    else:
        try:
            stat = os.stat(text)
            key = (text, int(stat.st_size), int(getattr(stat, "st_mtime_ns", 0)))
            cached: dict[str, Any] | None = None
            with _CACHE_LOCK:
                cached = _SIGNATURE_CACHE.get(key)
            if cached is None:
                rc = verify_embedded(text) if signature else TRUST_E_NOSIGNATURE
                company = _version_company(text) if (risk.system_path or risk.script) else ""
                signature_kind = ""
                catalog_path = ""
                catalog_rc = 0
                signed = "unsigned"
                if rc == 0:
                    signed = "trusted"
                    signature_kind = "embedded"
                    risk.reasons.append("嵌入式签名可验证")
                else:
                    if signature:
                        try:
                            from ..trust.catalog import verify_catalog
                            cat = verify_catalog(text)
                        except Exception:  # noqa: BLE001 - catalog 校验异常按未签名/降级处理
                            cat = {}
                        if cat.get("verified"):
                            signed = "trusted"
                            signature_kind = "catalog"
                            catalog_path = str(cat.get("catalog") or "")
                            rc = 0
                            risk.reasons.append("Catalog 签名可验证")
                        else:
                            catalog_rc = int(cat.get("hr") or 0)
                    if signed != "trusted":
                        if risk.system_path and "microsoft" in company.lower():
                            signed = "system"
                            risk.reasons.append(
                                "Windows 系统目录 + Microsoft 版本信息（Catalog 校验未通过，降级信任）")
                        elif rc == TRUST_E_NOSIGNATURE or rc == TRUST_E_SUBJECT_FORM_UNKNOWN:
                            signed = "unsigned"
                        else:
                            signed = "invalid"
                            risk.reasons.append(f"签名校验异常 0x{rc:08X}")
                    if catalog_rc and catalog_rc != rc:
                        risk.reasons.append(f"Catalog 校验 HRESULT 0x{catalog_rc:08X}")
                cached = {"signed": signed, "rc": rc, "company": company,
                          "signature_kind": signature_kind,
                          "catalog_path": catalog_path}
                with _CACHE_LOCK:
                    if len(_SIGNATURE_CACHE) > MAX_CACHE:
                        _SIGNATURE_CACHE.clear()
                    _SIGNATURE_CACHE[key] = cached
            risk.signed = str(cached.get("signed") or "unknown")
            risk.signature_rc = int(cached.get("rc") or 0)
            risk.signature_kind = str(cached.get("signature_kind") or "")
            risk.catalog_path = str(cached.get("catalog_path") or "")
            risk.company = str(cached.get("company") or "")
            if risk.signed == "trusted":
                risk.risk -= 1
            elif risk.signed == "system":
                risk.risk -= 2
            elif risk.signed == "invalid":
                risk.risk += 3
                risk.reasons.append("签名损坏/不受信任")
            else:
                risk.risk += 2
                risk.reasons.append("未签名")
        except OSError:
            risk.reasons.append("无法读取目标")
            risk.risk += 2
    if risk.user_writable:
        risk.risk += 2
        risk.reasons.append("用户可写目录")
    elif risk.system_path:
        if risk.signed in ("system", "trusted"):
            risk.risk -= 2
            risk.reasons.append("系统目录 + 可验证签名")
        else:
            risk.risk += 2
            risk.reasons.append("系统目录但无有效签名/厂商信任")
    if risk.script:
        risk.risk += 2
        risk.reasons.append("脚本/快捷方式")
    zone = motw_zone(text) if risk.exists else 0
    risk.motw_zone = zone
    if zone in (3, 4):
        risk.risk += 2
        risk.reasons.append(f"MOTW ZoneId={zone}（来自网络）")
    low_command = str(command or "").lower()
    hits = [token for token in _SUSPICIOUS_TOKENS if token in low_command]
    if hits:
        risk.risk += 2
        risk.reasons.append("命令行可疑: " + ", ".join(hits[:3]))
    risk.risk = max(0, min(10, risk.risk))
    if risk.risk >= 6:
        risk.severity = "critical"
    elif risk.risk >= 4:
        risk.severity = "high"
    elif risk.risk >= 2:
        risk.severity = "medium"
    else:
        risk.severity = "low"
    return risk
