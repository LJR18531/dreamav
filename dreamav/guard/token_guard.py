"""进程令牌基线守卫：检测 Ring3 令牌盲化（清空特权/降低完整性级别）。

背景：攻击者可以打开安全软件进程令牌，调用 ``AdjustTokenPrivileges`` 关闭
全部特权，或 ``SetTokenInformation(TokenIntegrityLevel)`` 降低完整性级别，
使依赖高权限的安全组件“失明”。预防层依赖 DreamAVKernel 的自保护对象回调
（对受保护进程剥离 PROCESS_QUERY_LIMITED_INFORMATION 等查询权限）；本模块
提供第二层可验证的运行时基线：定期读取自身令牌的完整性级别与启用特权，
一旦发现被清空/降级立即产出高置信告警。

仅使用 WinAPI 只读查询（OpenProcessToken / GetTokenInformation），不修改
任何令牌；在非 Windows 平台安全降级为空实现。
"""

from __future__ import annotations

import ctypes
import os
import time
from typing import Any, Callable, Iterable

TOKEN_QUERY = 0x0008
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_INTEGRITY_LEVEL = 25
_TOKEN_ELEVATION = 20
_TOKEN_PRIVILEGES = 3
_SE_PRIVILEGE_ENABLED = 0x00000002

INTEGRITY_NAMES: dict[int, str] = {
    0x0000: "Untrusted",
    0x1000: "Low",
    0x2000: "Medium",
    0x2100: "MediumPlus",
    0x3000: "High",
    0x4000: "System",
    0x5000: "Protected",
}

# 安全软件/系统管理进程最依赖的高价值特权；被批量关闭或移除高度可疑。
CRITICAL_PRIVILEGES: frozenset[str] = frozenset({
    "sedebugprivilege",
    "sebackupprivilege",
    "serestoreprivilege",
    "setakeownershipprivilege",
    "seloaddriverprivilege",
    "seimpersonateprivilege",
    "setcbprivilege",
    "seassignprimarytokenprivilege",
    "sesecurityprivilege",
    "setcb",
    "semanagevolumeprivilege",
    "secreatepagefileprivilege",
    "seprofileprivilege",
})

_DISCOVERY_PREFIX = "dreamav"


class _LUID(ctypes.Structure):
    _fields_ = [("LowPart", ctypes.c_uint32), ("HighPart", ctypes.c_int32)]


class _LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", _LUID), ("Attributes", ctypes.c_uint32)]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", ctypes.c_uint32)]


class _TOKEN_MANDATORY_LABEL(ctypes.Structure):
    _fields_ = [("Label", _SID_AND_ATTRIBUTES)]


_API: Any = None


def _winapi() -> Any:
    global _API
    if _API is not None:
        return _API
    if os.name != "nt":
        return None
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi.OpenProcessToken.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    advapi.OpenProcessToken.restype = ctypes.c_int
    advapi.GetTokenInformation.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32)]
    advapi.GetTokenInformation.restype = ctypes.c_int
    advapi.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
    advapi.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
    advapi.GetSidSubAuthority.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    advapi.GetSidSubAuthority.restype = ctypes.POINTER(ctypes.c_uint32)
    advapi.LookupPrivilegeNameW.argtypes = [
        ctypes.c_wchar_p, ctypes.POINTER(_LUID), ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_uint32)]
    advapi.LookupPrivilegeNameW.restype = ctypes.c_int
    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel.CloseHandle.restype = ctypes.c_int
    _API = (advapi, kernel)
    return _API


def _integrity_from_sid(advapi: Any, sid_ptr: int) -> int:
    if not sid_ptr:
        return 0x2000
    count_ptr = advapi.GetSidSubAuthorityCount(sid_ptr)
    if not count_ptr:
        return 0x2000
    count = int(count_ptr.contents.value)
    if count <= 0:
        return 0x2000
    rid_ptr = advapi.GetSidSubAuthority(sid_ptr, count - 1)
    return int(rid_ptr.contents.value) if rid_ptr else 0x2000


def _privilege_name(advapi: Any, luid: _LUID) -> str:
    size = ctypes.c_uint32(0)
    advapi.LookupPrivilegeNameW(None, ctypes.byref(luid), None, ctypes.byref(size))
    if size.value == 0:
        return f"luid-{luid.HighPart & 0xFFFFFFFF:08x}-{luid.LowPart:08x}"
    buf = ctypes.create_unicode_buffer(max(2, int(size.value) + 1))
    if not advapi.LookupPrivilegeNameW(None, ctypes.byref(luid), buf,
                                       ctypes.byref(size)):
        return f"luid-{luid.HighPart & 0xFFFFFFFF:08x}-{luid.LowPart:08x}"
    return buf.value.lower()


def _query_token_info(advapi: Any, handle: int, info_class: int) -> bytes | None:
    needed = ctypes.c_uint32(0)
    advapi.GetTokenInformation(handle, info_class, None, 0, ctypes.byref(needed))
    size = int(needed.value)
    if size <= 0 or size > 1024 * 1024:
        return None
    buf = ctypes.create_string_buffer(size)
    if not advapi.GetTokenInformation(handle, info_class, buf, size,
                                      ctypes.byref(needed)):
        return None
    return buf.raw


def read_token_snapshot(pid: int | None = None) -> dict[str, Any]:
    """Read integrity level/elevation/privileges of a process token (read-only)."""
    target_pid = os.getpid() if pid is None else int(pid)
    if os.name != "nt":
        return {"ok": False, "pid": target_pid, "error": "unsupported-platform"}
    api = _winapi()
    if api is None:
        return {"ok": False, "pid": target_pid, "error": "winapi-unavailable"}
    advapi, kernel = api
    process_handle = None
    close_process = False
    token_handle = ctypes.c_void_p()
    try:
        if target_pid == os.getpid():
            process_handle = kernel.GetCurrentProcess()
            pseudo = True
        else:
            process_handle = kernel.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, 0, target_pid)
            pseudo = False
            close_process = bool(process_handle)
            if not process_handle:
                return {"ok": False, "pid": target_pid,
                        "error": f"OpenProcess failed: {ctypes.get_last_error()}"}
        if not advapi.OpenProcessToken(process_handle, TOKEN_QUERY,
                                       ctypes.byref(token_handle)):
            return {"ok": False, "pid": target_pid,
                    "error": f"OpenProcessToken failed: {ctypes.get_last_error()}"}
        try:
            # TokenElevation (20)
            elevated = False
            raw = _query_token_info(advapi, token_handle.value, _TOKEN_ELEVATION)
            if raw and len(raw) >= 4:
                elevated = bool(ctypes.c_uint32.from_buffer_copy(raw[:4]).value)
            # TokenIntegrityLevel (25)
            raw = _query_token_info(advapi, token_handle.value, _TOKEN_INTEGRITY_LEVEL)
            integrity_rid = 0x2000
            if raw and len(raw) >= ctypes.sizeof(_TOKEN_MANDATORY_LABEL):
                label = _TOKEN_MANDATORY_LABEL.from_buffer_copy(
                    raw[:ctypes.sizeof(_TOKEN_MANDATORY_LABEL)])
                integrity_rid = _integrity_from_sid(advapi, int(label.Label.Sid or 0))
            # TokenPrivileges (3)
            raw = _query_token_info(advapi, token_handle.value, _TOKEN_PRIVILEGES)
            privileges: set[str] = set()
            enabled: set[str] = set()
            if raw and len(raw) >= 4:
                count = int(ctypes.c_uint32.from_buffer_copy(raw[:4]).value)
                offset = 4
                item_size = ctypes.sizeof(_LUID_AND_ATTRIBUTES)
                for index in range(min(count, 256)):
                    start = offset + index * item_size
                    if start + item_size > len(raw):
                        break
                    item = _LUID_AND_ATTRIBUTES.from_buffer_copy(
                        raw[start:start + item_size])
                    name = _privilege_name(advapi, item.Luid)
                    privileges.add(name)
                    if int(item.Attributes) & _SE_PRIVILEGE_ENABLED:
                        enabled.add(name)
            return {
                "ok": True,
                "pid": target_pid,
                "integrity_rid": int(integrity_rid),
                "integrity": INTEGRITY_NAMES.get(
                    int(integrity_rid), f"0x{int(integrity_rid):X}"),
                "elevated": bool(elevated),
                "privileges": sorted(privileges),
                "enabled": sorted(enabled),
                "privilege_count": len(privileges),
                "enabled_count": len(enabled),
                "error": "",
            }
        finally:
            if token_handle.value:
                kernel.CloseHandle(token_handle)
    finally:
        if close_process and process_handle:
            kernel.CloseHandle(process_handle)


def compare_token_snapshots(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any] | None:
    """Compare token snapshots; return a critical finding on downgrade/stripping."""
    if not before or not after or not before.get("ok") or not after.get("ok"):
        return None
    reasons: list[str] = []
    before_rid = int(before.get("integrity_rid") or 0)
    after_rid = int(after.get("integrity_rid") or 0)
    if after_rid < before_rid:
        reasons.append(
            f"令牌完整性级别被降低：{INTEGRITY_NAMES.get(before_rid, before_rid)} → "
            f"{INTEGRITY_NAMES.get(after_rid, after_rid)}")
    before_enabled = {str(x).lower() for x in before.get("enabled") or []}
    after_enabled = {str(x).lower() for x in after.get("enabled") or []}
    before_priv = {str(x).lower() for x in before.get("privileges") or []}
    after_priv = {str(x).lower() for x in after.get("privileges") or []}
    lost_enabled = before_enabled - after_enabled
    lost_priv = before_priv - after_priv
    if before_enabled and not after_enabled and before_rid >= 0x2000 and (
            len(before_enabled) >= 3 or bool(before_enabled & CRITICAL_PRIVILEGES)):
        reasons.append(
            f"全部启用特权被清空（原启用 {len(before_enabled)} 项，现为 0）")
    else:
        critical_lost = (lost_enabled | lost_priv) & CRITICAL_PRIVILEGES
        if critical_lost:
            reasons.append("关键特权被关闭或移除：" + ", ".join(sorted(critical_lost)))
        elif len(lost_enabled) >= max(3, len(before_enabled)):
            reasons.append(
                f"启用特权被批量关闭（{len(lost_enabled)} 项）")
    if lost_priv and "关键特权被关闭或移除" not in " ".join(reasons):
        critical_removed = lost_priv & CRITICAL_PRIVILEGES
        if critical_removed:
            reasons.append("令牌特权被移除：" + ", ".join(sorted(critical_removed)))
    if before.get("elevated") and after.get("elevated") is False:
        reasons.append("令牌已从提升状态降为非提升状态")
    if not reasons:
        return None
    return {
        "type": "token_tamper",
        "severity": "critical",
        "score": 97,
        "pid": int(after.get("pid") or before.get("pid") or 0),
        "title": "进程令牌被降级或特权被清空",
        "reason": "；".join(reasons),
        "before": {
            "integrity": before.get("integrity"), "integrity_rid": before_rid,
            "enabled_count": before.get("enabled_count", len(before_enabled)),
            "privilege_count": before.get("privilege_count", len(before_priv)),
            "elevated": bool(before.get("elevated")),
        },
        "after": {
            "integrity": after.get("integrity"), "integrity_rid": after_rid,
            "enabled_count": after.get("enabled_count", len(after_enabled)),
            "privilege_count": after.get("privilege_count", len(after_priv)),
            "elevated": bool(after.get("elevated")),
        },
    }


def discover_security_processes(
    *,
    include_self: bool = True,
    process_iter: Callable[..., Iterable[Any]] | None = None,
) -> list[dict[str, Any]]:
    """Find DreamAV-family processes (by executable basename prefix)."""
    found: list[dict[str, Any]] = []
    seen: set[int] = set()
    if include_self:
        pid = os.getpid()
        seen.add(pid)
        found.append({"pid": pid, "name": "self"})
    if process_iter is None:
        try:
            import psutil  # type: ignore[import-untyped]
            process_iter = psutil.process_iter
        except Exception:
            return found
    try:
        rows = process_iter(["pid", "name"])
    except Exception:
        return found
    for row in rows:
        try:
            info = row.info if hasattr(row, "info") else row
            pid = int(info.get("pid") or 0)
            name = str(info.get("name") or "").strip().lower()
        except Exception:
            continue
        if pid <= 0 or pid in seen:
            continue
        if name.startswith(_DISCOVERY_PREFIX):
            seen.add(pid)
            found.append({"pid": pid, "name": name})
    return found


class TokenBaselineGuard:
    """Periodic token baseline comparison for DreamAV processes."""

    def __init__(
        self,
        pids: Iterable[int] | None = None,
        *,
        include_self: bool = True,
        discover_names: bool = True,
        max_processes: int = 32,
        reader: Callable[[int | None], dict[str, Any]] | None = None,
        process_iter: Callable[..., Iterable[Any]] | None = None,
        interval_s: float = 2.0,
    ) -> None:
        self._fixed_pids = [int(pid) for pid in (pids or []) if int(pid) > 0]
        self._include_self = bool(include_self)
        self._discover_names = bool(discover_names)
        self._max_processes = max(1, int(max_processes))
        self._reader = reader or read_token_snapshot
        self._process_iter = process_iter
        self._interval = max(0.05, float(interval_s))
        self._baselines: dict[int, dict[str, Any]] = {}
        self._last_check = 0.0
        self._checks = 0
        self._findings = 0
        self._errors = 0
        self._last_error = ""

    def _targets(self) -> list[dict[str, Any]]:
        targets: dict[int, dict[str, Any]] = {}
        if self._include_self:
            targets[os.getpid()] = {"pid": os.getpid(), "name": "self"}
        if self._discover_names:
            for item in discover_security_processes(
                    include_self=False, process_iter=self._process_iter):
                targets.setdefault(int(item["pid"]), item)
        for pid in self._fixed_pids:
            targets.setdefault(pid, {"pid": pid, "name": f"pid-{pid}"})
        return list(targets.values())[: self._max_processes]

    def capture_baseline(self, *, force: bool = False) -> int:
        captured = 0
        for item in self._targets():
            pid = int(item["pid"])
            if not force and pid in self._baselines:
                continue
            snap = self._reader(pid)
            if snap.get("ok"):
                self._baselines[pid] = {"snapshot": snap, "name": item.get("name", "")}
                captured += 1
            else:
                self._errors += 1
                self._last_error = str(snap.get("error") or "read failed")
        return captured

    def check_once(self) -> list[dict[str, Any]]:
        self._checks += 1
        self._last_check = time.time()
        # Lazily fill baselines for targets discovered after start-up.
        for item in self._targets():
            pid = int(item["pid"])
            if pid in self._baselines:
                continue
            snap = self._reader(pid)
            if snap.get("ok"):
                self._baselines[pid] = {"snapshot": snap, "name": item.get("name", "")}
            else:
                self._errors += 1
                self._last_error = str(snap.get("error") or "read failed")
        findings: list[dict[str, Any]] = []
        for pid, entry in list(self._baselines.items()):
            current = self._reader(pid)
            if not current.get("ok"):
                self._errors += 1
                self._last_error = str(current.get("error") or "read failed")
                continue
            finding = compare_token_snapshots(entry["snapshot"], current)
            if finding is not None:
                finding["pid"] = pid
                finding["name"] = entry.get("name", "")
                self._findings += 1
                findings.append(finding)
        return findings

    def status(self) -> dict[str, Any]:
        return {
            "supported": os.name == "nt",
            "tracked": len(self._baselines),
            "checks": self._checks,
            "findings": self._findings,
            "errors": self._errors,
            "last_check": self._last_check,
            "interval_s": self._interval,
            "last_error": self._last_error,
        }
