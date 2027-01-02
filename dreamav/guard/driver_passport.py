"""驱动准入护照（原创）。

对 .sys 加载只按文件名/路径放行会被「改名复制到可写目录」绕过。本模块
基于**文件身份**签发短期准入护照：卷序列、文件索引、大小、修改时间、
可选签名者与信任级别共同构成护照指纹，并缓存 ``allow`` / ``audit`` /
``block`` 结论和有效期。文件被替换（大小/时间/文件 ID 变化）时指纹变化，
旧护照自动失效。

默认使用系统信任评估器（只读证书校验），也允许注入评估器做离线单测。
"""
from __future__ import annotations

import hashlib
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .decision_lease import DecisionLeaseCache

__all__ = ["DriverPassport", "PassportPolicy", "file_identity"]


@dataclass(frozen=True)
class PassportPolicy:
    ttl_s: float = 300.0
    max_entries: int = 1024
    allow_blocked_names: bool = False
    allow_publisher_outside_system: bool = False


def _norm(path: str) -> str:
    try:
        return os.path.normcase(os.path.abspath(os.path.expandvars(str(path or ""))))
    except Exception:  # noqa: BLE001
        return str(path or "").strip().lower()


def _windows_file_id(path: str) -> tuple[int, int]:
    """返回 (卷序列, 文件索引)；非 Windows 或失败时返回 (0, 0)。"""
    if os.name != "nt" or not path:
        return 0, 0
    try:
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.windll.kernel32
        GENERIC_READ = 0x80000000
        FILE_SHARE_READ = 0x1
        FILE_SHARE_WRITE = 0x2
        FILE_SHARE_DELETE = 0x4
        OPEN_EXISTING = 3
        FILE_FLAG_BACKUP_SEMANTICS = 0x02000000

        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        handle = kernel32.CreateFileW(
            str(path), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, None)
        if not handle or handle == wintypes.HANDLE(-1).value:
            return 0, 0
        try:
            class BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("dwFileAttributes", wintypes.DWORD),
                    ("ftCreationTime", wintypes.FILETIME),
                    ("ftLastAccessTime", wintypes.FILETIME),
                    ("ftLastWriteTime", wintypes.FILETIME),
                    ("dwVolumeSerialNumber", wintypes.DWORD),
                    ("nFileSizeHigh", wintypes.DWORD),
                    ("nFileSizeLow", wintypes.DWORD),
                    ("nNumberOfLinks", wintypes.DWORD),
                    ("nFileIndexHigh", wintypes.DWORD),
                    ("nFileIndexLow", wintypes.DWORD),
                ]
            info = BY_HANDLE_FILE_INFORMATION()
            ok = kernel32.GetFileInformationByHandle(handle, ctypes.byref(info))
            if not ok:
                return 0, 0
            file_id = (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow)
            return int(info.dwVolumeSerialNumber), int(file_id)
        finally:
            kernel32.CloseHandle(handle)
    except Exception:  # noqa: BLE001
        return 0, 0


def file_identity(path: str, *, signer: str = "", trust_level: str = "") -> dict[str, Any]:
    norm = _norm(path)
    result: dict[str, Any] = {
        "path": norm, "exists": False, "size": 0, "mtime": 0.0,
        "volume_serial": 0, "file_index": 0, "signer": signer,
        "trust_level": trust_level,
    }
    try:
        st = os.stat(norm)
    except OSError:
        return result
    volume, index = _windows_file_id(norm)
    result.update({
        "exists": True,
        "size": int(getattr(st, "st_size", 0) or 0),
        "mtime": round(float(getattr(st, "st_mtime", 0.0) or 0.0), 3),
        "volume_serial": int(volume or getattr(st, "st_dev", 0) or 0),
        "file_index": int(index or getattr(st, "st_ino", 0) or 0),
    })
    return result


def _identity_hash(identity: dict[str, Any]) -> str:
    raw = "|".join([
        str(identity.get("path", "")), str(identity.get("size", 0)),
        str(identity.get("mtime", 0.0)), str(identity.get("volume_serial", 0)),
        str(identity.get("file_index", 0)), str(identity.get("signer", "")),
        str(identity.get("trust_level", "")),
    ])
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:24]


def _sha256_file(path: str, max_bytes: int = 128 * 1024 * 1024) -> str:
    try:
        digest = hashlib.sha256()
        read = 0
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                read += len(chunk)
                if read > max_bytes:
                    return ""
                digest.update(chunk)
        return digest.hexdigest().lower()
    except OSError:
        return ""


class DriverPassport:
    """Thread-safe file-identity passport cache for driver image loads."""

    def __init__(self, *, policy: PassportPolicy | None = None,
                 trust_evaluator: Callable[[str], Any] | None = None,
                 blocked_names: set[str] | None = None,
                 allowed_names: set[str] | None = None,
                 blocked_hashes: set[str] | None = None,
                 clock=time.monotonic) -> None:
        self.policy = policy or PassportPolicy()
        self._trust_evaluator = trust_evaluator
        self._clock = clock
        self._lock = threading.RLock()
        self._lease = DecisionLeaseCache(ttl_s=self.policy.ttl_s, max_entries=self.policy.max_entries,
                                         clock=clock)
        self.blocked_names = {str(x).lower() for x in (blocked_names or set())}
        self.allowed_names = {str(x).lower() for x in (allowed_names or set())}
        self.blocked_hashes = {str(x).lower() for x in (blocked_hashes or set())}
        self._cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.checks = 0
        self.hits = 0
        self.allow = 0
        self.audit = 0
        self.block = 0
        self.last_error = ""

    def set_lists(self, *, blocked_names: set[str] | None = None,
                  allowed_names: set[str] | None = None,
                  blocked_hashes: set[str] | None = None) -> None:
        with self._lock:
            if blocked_names is not None:
                self.blocked_names = {str(x).lower() for x in blocked_names}
            if allowed_names is not None:
                self.allowed_names = {str(x).lower() for x in allowed_names}
            if blocked_hashes is not None:
                self.blocked_hashes = {str(x).lower() for x in blocked_hashes}
            self._cache.clear()
            self._lease.invalidate_all()

    def _trust(self, path: str) -> tuple[str, str]:
        evaluator = self._trust_evaluator
        if evaluator is None:
            try:
                from .trust import evaluate as evaluator
            except Exception as exc:  # noqa: BLE001
                self.last_error = f"trust_unavailable: {type(exc).__name__}: {exc}"
                return "unknown", ""
        try:
            trust = evaluator(path)
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"trust_evaluate: {type(exc).__name__}: {exc}"
            return "unknown", ""
        if isinstance(trust, dict):
            return str(trust.get("level") or "unknown").lower(), str(trust.get("reason") or "")
        return str(getattr(trust, "level", "unknown") or "unknown").lower(), \
            str(getattr(trust, "reason", "") or "")

    def check(self, path: str, *, context: str = "driver",
              now: float | None = None, force: bool = False) -> dict[str, Any]:
        current = float(self._clock() if now is None else now)
        norm = _norm(path)
        base = os.path.basename(norm).lower()
        with self._lock:
            self.checks += 1
        if not norm or not base:
            decision = self._result(norm, {}, "audit", ["驱动路径为空"], cached=False, now=current)
            return decision
        quick_ident = file_identity(norm)
        with self._lock:
            cached = self._cache.get(norm)
            if not force and cached is not None and current < float(cached.get("expires_at") or 0.0):
                cached_ident = cached.get("file_identity") or {}
                same = (
                    bool(cached_ident.get("exists")) == bool(quick_ident.get("exists"))
                    and int(cached_ident.get("size") or 0) == int(quick_ident.get("size") or 0)
                    and float(cached_ident.get("mtime") or 0.0) == float(quick_ident.get("mtime") or 0.0)
                    and int(cached_ident.get("volume_serial") or 0) == int(quick_ident.get("volume_serial") or 0)
                    and int(cached_ident.get("file_index") or 0) == int(quick_ident.get("file_index") or 0)
                )
                if same:
                    self._cache.move_to_end(norm)
                    self.hits += 1
                    result = dict(cached)
                    result["cached"] = True
                    return result
        trust_level, trust_reason = self._trust(norm)
        ident = file_identity(norm, signer="", trust_level=trust_level)
        ident_hash = _identity_hash(ident)
        reasons: list[str] = []
        sha256 = ""
        if ident.get("exists") and self.blocked_hashes:
            sha256 = _sha256_file(norm)
        if not ident.get("exists"):
            verdict = "audit"
            reasons.append("驱动文件不存在或无法读取身份")
        elif sha256 and sha256 in self.blocked_hashes:
            verdict = "block"
            reasons.append("命中禁止驱动 SHA-256 指纹")
        elif base in self.blocked_names and not self.policy.allow_blocked_names:
            verdict = "block"
            reasons.append("命中禁止驱动名单（按文件名）")
        elif base in self.allowed_names:
            verdict = "allow"
            reasons.append("命中显式允许名单")
        elif trust_level == "system":
            verdict = "allow"
            reasons.append("系统目录内签名有效映像")
        elif trust_level == "publisher":
            under_system = norm.startswith(os.path.normcase(os.environ.get("SystemRoot") or r"C:\Windows"))
            if under_system or self.policy.allow_publisher_outside_system:
                verdict = "allow"
                reasons.append("已签名第三方驱动，路径受控")
            else:
                verdict = "audit"
                reasons.append("已签名第三方驱动位于系统目录之外，需审计")
        elif trust_level == "untrusted":
            lowered = norm.replace("/", "\\")
            if "\\system32\\drivers\\" not in lowered and "\\syswow64\\drivers\\" not in lowered:
                verdict = "block"
                reasons.append("未签名/不可信驱动位于非系统驱动目录")
            else:
                verdict = "audit"
                reasons.append("系统驱动目录内存在不可信驱动，需人工确认")
        else:
            verdict = "audit"
            reasons.append("签名信任状态未知")
            if trust_reason:
                reasons.append(trust_reason[:120])
        with self._lock:
            if verdict == "allow":
                self.allow += 1
            elif verdict == "block":
                self.block += 1
            else:
                self.audit += 1
        decision = self._result(norm, ident, verdict, reasons, cached=False, now=current,
                                identity_hash=ident_hash, trust_level=trust_level,
                                trust_reason=trust_reason)
        if sha256:
            decision["sha256"] = sha256
        encoded = __import__("json").dumps(decision, ensure_ascii=False, separators=(",", ":"))
        self._lease.issue(norm, ident_hash, "driver_passport", verdict,
                          snapshot_hash=ident_hash, ttl_s=self.policy.ttl_s,
                          evidence=encoded, now=current)
        with self._lock:
            self._cache[norm] = dict(decision)
            while len(self._cache) > self.policy.max_entries:
                self._cache.popitem(last=False)
        return decision

    def _result(self, path: str, ident: dict[str, Any], verdict: str,
                reasons: list[str], *, cached: bool, now: float,
                identity_hash: str = "", trust_level: str = "",
                trust_reason: str = "") -> dict[str, Any]:
        return {
            "path": path,
            "verdict": verdict,
            "action": {"allow": "allow", "block": "block", "audit": "audit"}.get(verdict, "audit"),
            "reasons": reasons[:8],
            "file_identity": {
                "exists": bool(ident.get("exists")),
                "size": int(ident.get("size") or 0),
                "mtime": float(ident.get("mtime") or 0.0),
                "volume_serial": int(ident.get("volume_serial") or 0),
                "file_index": int(ident.get("file_index") or 0),
            },
            "identity_hash": identity_hash,
            "trust_level": trust_level or ident.get("trust_level", ""),
            "trust_reason": trust_reason[:160],
            "cached": cached,
            "issued_at": round(float(now), 3),
            "expires_at": round(float(now) + float(self.policy.ttl_s), 3),
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "ttl_s": self.policy.ttl_s,
                "checks": self.checks,
                "cache": len(self._cache),
                "hits": self.hits,
                "allow": self.allow,
                "audit": self.audit,
                "block": self.block,
                "blocked_names": len(self.blocked_names),
                "allowed_names": len(self.allowed_names),
                "blocked_hashes": len(self.blocked_hashes),
                "last_error": self.last_error,
                "lease": self._lease.status(),
            }