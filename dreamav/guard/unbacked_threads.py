"""R3 thread-start correlation for unbacked / header-erased executable memory.

The kernel scanner catches mapped PE images by their MZ/PE header while the
header still exists.  A loader can erase the first ``SizeOfHeaders`` bytes a
few seconds after mapping (or jump straight into a headerless image), after
which header-only scanners see only anonymous executable pages.

This module adds a complementary, metadata-only signal: every live thread's
Win32 start address is read with ``NtQueryInformationThread`` and correlated
with the process's memory map using ``VirtualQueryEx``.  A thread whose start
address sits in a private executable region has no image/file backing; this is
typical for reflective/manual PE mapping and shellcode loaders, and remains
observable after the PE header is wiped.  No target memory is read here.
"""

from __future__ import annotations

import ctypes
import os
import threading
import time
from collections.abc import Iterable
from ctypes import wintypes
from typing import Any

try:
    import psutil  # type: ignore[import-untyped]
except Exception:  # pragma: no cover - psutil is a product dependency
    psutil = None  # type: ignore[assignment]

TH32CS_SNAPTHREAD = 0x00000004
THREAD_QUERY_INFORMATION = 0x0040
THREAD_QUERY_LIMITED_INFORMATION = 0x0800
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
_EXEC_PROTECTS = frozenset({0x10, 0x20, 0x40, 0x80})
_RWX = 0x40

HIGH_MIN_REGION_BYTES = 64 * 1024
UNBACKED_THREAD_SIGNATURE = "unbacked private executable thread start"
UNBACKED_MAPPED_SIGNATURE = "unbacked mapped RWX thread start"
CONF_PRIVATE_HIGH = 92
CONF_PRIVATE_MEDIUM = 76
CONF_MAPPED_MEDIUM = 74

_PROTECT_LABELS = {
    0x01: "NOACCESS",
    0x02: "R",
    0x04: "RW",
    0x08: "WC",
    0x10: "X",
    0x20: "RX",
    0x40: "RWX",
    0x80: "XWC",
}

_API_LOCK = threading.Lock()
_API: _WinApi | None = None
_CACHE_LOCK = threading.Lock()
_THREAD_CACHE: dict[tuple[int, float, int], float] = {}
_CANDIDATE_CACHE: dict[tuple[int, float], tuple[float, bool]] = {}
_CACHE_TTL_S = 300.0
_CANDIDATE_NEGATIVE_TTL_S = 10.0
_CACHE_MAX = 4096


def _row_create_key(pid: int) -> float:
    if psutil is None:
        return 0.0
    try:
        return float(psutil.Process(pid).create_time())
    except Exception:  # noqa: BLE001
        return 0.0


def _cache_prune_locked(table: dict[Any, Any], now: float) -> None:
    if len(table) <= _CACHE_MAX:
        return
    cutoff = now - _CACHE_TTL_S * 2.0
    for key in list(table):
        entry = table[key]
        stamp = entry[0] if isinstance(entry, tuple) else entry
        if isinstance(stamp, (int, float)) and stamp < cutoff:
            table.pop(key, None)
    if len(table) > _CACHE_MAX:
        for key in list(table)[: len(table) - _CACHE_MAX]:
            table.pop(key, None)


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", wintypes.LONG),
        ("tpDeltaPri", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
    ]


class _MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("PartitionId", wintypes.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


class _WinApi:
    """Lazy ctypes binding so importing this module works on non-Windows."""

    def __init__(self) -> None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        ntdll = ctypes.WinDLL("ntdll")
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
        k32.Thread32First.restype = wintypes.BOOL
        k32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
        k32.Thread32Next.restype = wintypes.BOOL
        k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenThread.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.VirtualQueryEx.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p,
            ctypes.POINTER(_MEMORY_BASIC_INFORMATION), ctypes.c_size_t,
        ]
        k32.VirtualQueryEx.restype = ctypes.c_size_t
        ntdll.NtQueryInformationThread.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
            wintypes.ULONG, ctypes.POINTER(wintypes.ULONG),
        ]
        ntdll.NtQueryInformationThread.restype = ctypes.c_long
        self.k32 = k32
        self.ntdll = ntdll


def _get_api() -> _WinApi | None:
    global _API
    if os.name != "nt":
        return None
    if _API is not None:
        return _API
    with _API_LOCK:
        if _API is None:
            try:
                _API = _WinApi()
            except Exception:  # noqa: BLE001 - unsupported systems degrade gracefully
                _API = None
    return _API


def protection_label(protect: int) -> str:
    raw = int(protect)
    base = raw & 0xFF
    label = _PROTECT_LABELS.get(base, f"0x{base:02X}")
    if raw & PAGE_GUARD:
        label += "+GUARD"
    if raw & 0x200:
        label += "+NOCACHE"
    if raw & 0x400:
        label += "+WRITECOMBINE"
    return label


def classify_thread_region(*, region_base: int, region_size: int,
                           protect: int, mem_type: int,
                           state: int = MEM_COMMIT,
                           thread_start: int = 0) -> dict[str, Any] | None:
    """Pure classification used by tests and production correlation.

    Returns a finding skeleton for executable regions without module/file
    backing, or ``None`` for ordinary image-backed/non-executable regions.
    """
    if state != MEM_COMMIT:
        return None
    raw = int(protect)
    base_protect = raw & 0xFF
    if raw & (PAGE_GUARD | PAGE_NOACCESS):
        return None
    if base_protect not in _EXEC_PROTECTS:
        return None
    size = int(region_size)
    if size <= 0:
        return None
    base = int(region_base)
    signature = ""
    confidence = "medium"
    score = 0
    if int(mem_type) == MEM_PRIVATE:
        signature = UNBACKED_THREAD_SIGNATURE
        # Large private RX/RWX regions with a live thread entry are almost
        # never ordinary runtime threads (JIT runtime threads start inside the
        # runtime DLL, not in JIT code pages).  Small trampolines stay medium
        # so only clear manual mappings qualify for automatic action.
        if size >= HIGH_MIN_REGION_BYTES and base_protect in (0x10, 0x20, 0x40):
            confidence = "high"
            score = CONF_PRIVATE_HIGH
        else:
            score = CONF_PRIVATE_MEDIUM
    elif int(mem_type) == MEM_MAPPED and base_protect == _RWX:
        # A thread executing directly from an RWX file/memory mapping is a
        # strong clue but can also be seen in emulators and old JITs; keep it
        # as a medium-confidence record-only clue.
        signature = UNBACKED_MAPPED_SIGNATURE
        score = CONF_MAPPED_MEDIUM
    else:
        return None
    label = protection_label(raw)
    if score >= 90:
        note = (
            f"线程起始地址位于无映像/文件背书的私有可执行内存区"
            f"（区域 0x{base:X}，大小 {size} 字节，保护 {label}）；"
            "常见于反射加载或手工映射 PE，即使 PE 头已被清零仍会暴露执行意图；"
            "高置信线索，按内存处置策略处理"
        )
    elif signature == UNBACKED_MAPPED_SIGNATURE:
        note = (
            f"线程起始地址位于可写可执行的映射内存区"
            f"（区域 0x{base:X}，大小 {size} 字节，保护 {label}）；"
            "可能是手工映射载荷或旧 JIT/模拟器；中等置信，仅记录不自动结束"
        )
    else:
        note = (
            f"线程起始地址位于较小的私有可执行区"
            f"（区域 0x{base:X}，大小 {size} 字节，保护 {label}）；"
            "可能是 JIT 跳板或壳代码；中等置信，仅记录不自动结束"
        )
    return {
        "address": base,
        "size": size,
        "protection": label,
        "mem_type": int(mem_type),
        "signature": signature,
        "confidence": confidence,
        "confidence_score": score,
        "note": note,
        "thread_start": int(thread_start or 0),
    }


def _enumerate_threads(api: _WinApi) -> dict[int, list[int]]:
    result: dict[int, list[int]] = {}
    handle = api.k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if not handle or int(handle) == int(ctypes.c_void_p(-1).value or -1):
        return result
    try:
        entry = _THREADENTRY32()
        entry.dwSize = ctypes.sizeof(entry)
        if not api.k32.Thread32First(handle, ctypes.byref(entry)):
            return result
        # Hard cap protects against a broken snapshot iterator.
        for _ in range(200_000):
            pid = int(entry.th32OwnerProcessID)
            tid = int(entry.th32ThreadID)
            if pid > 0 and tid > 0:
                result.setdefault(pid, []).append(tid)
            if not api.k32.Thread32Next(handle, ctypes.byref(entry)):
                break
    finally:
        try:
            api.k32.CloseHandle(handle)
        except Exception:  # noqa: BLE001
            pass
    return result


def _query_thread_start(api: _WinApi, tid: int) -> int:
    handle = api.k32.OpenThread(
        THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION, False, int(tid))
    if not handle:
        return 0
    try:
        value = ctypes.c_void_p()
        returned = wintypes.ULONG(0)
        # ThreadQuerySetWin32StartAddress (9) returns the Win32 start address.
        status = api.ntdll.NtQueryInformationThread(
            handle, 9, ctypes.byref(value), ctypes.sizeof(value),
            ctypes.byref(returned),
        )
        if int(status) != 0:
            return 0
        return int(value.value or 0)
    except Exception:  # noqa: BLE001
        return 0
    finally:
        try:
            api.k32.CloseHandle(handle)
        except Exception:  # noqa: BLE001
            pass


def _query_region(api: _WinApi, process_handle: Any, address: int) -> dict[str, int] | None:
    mbi = _MEMORY_BASIC_INFORMATION()
    try:
        got = api.k32.VirtualQueryEx(
            process_handle, ctypes.c_void_p(int(address)),
            ctypes.byref(mbi), ctypes.sizeof(mbi),
        )
    except Exception:  # noqa: BLE001
        return None
    if not got:
        return None
    return {
        "base": int(mbi.BaseAddress or 0),
        "size": int(mbi.RegionSize or 0),
        "state": int(mbi.State),
        "protect": int(mbi.Protect),
        "mem_type": int(mbi.Type),
    }


def _region_has_private_exec(api: _WinApi, process_handle: Any) -> bool:
    address = 0
    for _ in range(8192):
        mbi = _MEMORY_BASIC_INFORMATION()
        try:
            got = api.k32.VirtualQueryEx(
                process_handle, ctypes.c_void_p(address),
                ctypes.byref(mbi), ctypes.sizeof(mbi),
            )
        except Exception:  # noqa: BLE001
            return False
        if not got:
            return False
        size = int(mbi.RegionSize or 0)
        base = int(mbi.BaseAddress or 0)
        if size <= 0:
            return False
        raw_protect = int(mbi.Protect)
        if (int(mbi.State) == MEM_COMMIT
                and int(mbi.Type) == MEM_PRIVATE
                and (raw_protect & 0xFF) in _EXEC_PROTECTS
                and not (raw_protect & (PAGE_GUARD | PAGE_NOACCESS))):
            return True
        next_address = base + size
        if next_address <= address:
            return False
        address = next_address
    return False


def filter_candidate_rows(
    rows: Iterable[Any],
    *,
    include_system: bool = False,
    max_processes: int = 0,
    use_cache: bool = True,
) -> list[Any]:
    """Keep processes that own at least one private executable region.

    Thread-correlation is expensive on machines with thousands of threads;
    only processes with private executable pages can produce a finding here.
    Region enumeration uses VirtualQueryEx metadata and never reads memory.
    Results are cached briefly per PID + process create time so periodic
    background scans do not re-walk every region.
    """
    api = _get_api()
    if api is None:
        return []
    result: list[Any] = []
    limit = int(max_processes or 0)
    own_pid = os.getpid()
    now = time.monotonic()
    for row in rows:
        if limit > 0 and len(result) >= limit:
            break
        pid, name = _row_identity(row)
        if pid <= 0 or pid == own_pid or pid == 4:
            continue
        if not include_system and name.lower() in (
                "system", "registry", "secure system", "memory compression", "idle",
                "system idle process"):
            continue
        create_key = _row_create_key(pid)
        cache_key = (pid, create_key)
        if use_cache:
            with _CACHE_LOCK:
                cached = _CANDIDATE_CACHE.get(cache_key)
            if cached is not None:
                age = now - cached[0]
                ttl = _CACHE_TTL_S if cached[1] else _CANDIDATE_NEGATIVE_TTL_S
                if age < ttl:
                    if cached[1]:
                        result.append(row)
                    continue
        process_handle = api.k32.OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not process_handle:
            continue
        try:
            has_private = _region_has_private_exec(api, process_handle)
        finally:
            try:
                api.k32.CloseHandle(process_handle)
            except Exception:  # noqa: BLE001
                pass
        if use_cache:
            with _CACHE_LOCK:
                _CANDIDATE_CACHE[cache_key] = (now, bool(has_private))
                _cache_prune_locked(_CANDIDATE_CACHE, now)
        if has_private:
            result.append(row)
    return result


def _row_identity(row: Any) -> tuple[int, str]:
    if isinstance(row, dict):
        info = row.get("info")
        if isinstance(info, dict):
            try:
                pid = int(info.get("pid") or 0)
                if pid > 0:
                    return pid, str(info.get("name") or "")
            except (TypeError, ValueError):
                pass
        try:
            return int(row.get("pid") or 0), str(row.get("name") or "")
        except (TypeError, ValueError):
            return 0, ""
    info = getattr(row, "info", None)
    if isinstance(info, dict):
        try:
            pid = int(info.get("pid") or 0)
            name = str(info.get("name") or "")
            if pid > 0:
                return pid, name
        except (TypeError, ValueError):
            pass
    if isinstance(row, int):
        pid = int(row)
        name = ""
        if psutil is not None:
            try:
                name = str(psutil.Process(pid).name() or "")
            except Exception:  # noqa: BLE001
                name = ""
        return pid, name
    try:
        pid = int(getattr(row, "pid", 0) or 0)
    except (TypeError, ValueError):
        pid = 0
    name = ""
    try:
        name = str(row.name() or "")
    except Exception:  # noqa: BLE001
        pass
    return pid, name


def collect_unbacked_thread_findings(
    rows: Iterable[Any] | None = None,
    *,
    include_system: bool = False,
    max_processes: int = 0,
    max_findings: int = 64,
    use_cache: bool = True,
    cache_ttl_s: float = _CACHE_TTL_S,
) -> dict[str, Any]:
    """Correlate live threads with unbacked executable memory regions.

    ``rows`` accepts psutil-like process rows with ``info`` (or an iterable of
    PIDs).  The function never reads target memory and never raises for one
    inaccessible process.  Callers merge returned findings into their scan
    result; ``backend`` is intentionally left for the caller to set.

    A short per-PID/create-time cache avoids re-querying thousands of threads
    on every periodic scan.  Event-driven target scans are for new PIDs and
    miss the cache naturally.
    """
    base_result: dict[str, Any] = {
        "supported": False,
        "findings": [],
        "checked_processes": 0,
        "checked_threads": 0,
        "unqueried_threads": 0,
        "cached_processes": 0,
    }
    api = _get_api()
    if api is None:
        return base_result
    threads_by_pid = _enumerate_threads(api)
    if not threads_by_pid:
        return {**base_result, "supported": True}
    if rows is None:
        if psutil is None:
            return {**base_result, "supported": True}
        try:
            rows = list(psutil.process_iter(["pid", "name"]))
        except Exception:  # noqa: BLE001
            rows = []
    own_pid = os.getpid()
    checked_processes = 0
    checked_threads = 0
    unqueried = 0
    cached_processes = 0
    limit = int(max_processes or 0)
    ttl = max(1.0, float(cache_ttl_s))
    now = time.monotonic()
    findings: list[dict[str, Any]] = []
    for row in rows:
        pid, name = _row_identity(row)
        if pid <= 0 or pid == own_pid or pid == 4:
            continue
        if not include_system and name.lower() in (
                "system", "registry", "secure system", "memory compression", "idle",
                "system idle process"):
            continue
        if limit > 0 and checked_processes >= limit:
            break
        tids = threads_by_pid.get(pid)
        if not tids:
            continue
        create_key = _row_create_key(pid)
        # Include the live thread count: a new thread invalidates the cache so
        # long-lived processes that map and execute new code are re-checked.
        cache_key = (pid, create_key, len(tids))
        if use_cache:
            with _CACHE_LOCK:
                seen_at = _THREAD_CACHE.get(cache_key)
            if seen_at is not None and now - seen_at < ttl:
                cached_processes += 1
                continue
        process_handle = api.k32.OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
            False, int(pid),
        )
        if not process_handle:
            unqueried += len(tids)
            continue
        checked_processes += 1
        try:
            grouped: dict[tuple[int, str], dict[str, Any]] = {}
            for tid in tids:
                checked_threads += 1
                start = _query_thread_start(api, tid)
                if not start:
                    unqueried += 1
                    continue
                region = _query_region(api, process_handle, start)
                if region is None:
                    continue
                classified = classify_thread_region(
                    region_base=region["base"],
                    region_size=region["size"],
                    protect=region["protect"],
                    mem_type=region["mem_type"],
                    state=region["state"],
                    thread_start=start,
                )
                if classified is None:
                    continue
                key = (classified["address"], str(classified["signature"]))
                bucket = grouped.get(key)
                if bucket is None:
                    bucket = {
                        **classified,
                        "pid": pid,
                        "name": name,
                        "thread_ids": [],
                        "thread_starts": [],
                    }
                    grouped[key] = bucket
                if tid not in bucket["thread_ids"]:
                    bucket["thread_ids"].append(int(tid))
                if start not in bucket["thread_starts"]:
                    bucket["thread_starts"].append(int(start))
        finally:
            try:
                api.k32.CloseHandle(process_handle)
            except Exception:  # noqa: BLE001
                pass
            if use_cache:
                with _CACHE_LOCK:
                    _THREAD_CACHE[cache_key] = now
                    _cache_prune_locked(_THREAD_CACHE, now)
        for bucket in grouped.values():
            bucket["thread_count"] = len(bucket["thread_ids"])
            bucket["thread_ids"] = sorted(bucket["thread_ids"])[:16]
            bucket["thread_starts"] = sorted(bucket["thread_starts"])[:16]
            bucket["origin"] = "r3_thread_correlation"
            findings.append(bucket)
    findings.sort(key=lambda item: (item.get("confidence") != "high",
                                    -int(item.get("size") or 0)))
    if int(max_findings) > 0:
        findings = findings[: int(max_findings)]
    return {
        "supported": True,
        "findings": findings,
        "checked_processes": checked_processes,
        "checked_threads": checked_threads,
        "unqueried_threads": unqueried,
        "cached_processes": cached_processes,
    }
