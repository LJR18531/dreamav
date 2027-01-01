"""Kernel-backed memory protection backend.

The DreamAVKernel driver performs process memory enumeration and reads with
kernel handles, so this module never calls OpenProcess/ReadProcessMemory for
the scan. User mode only schedules the scan, enriches findings with image/name
metadata and applies the configured record/prompt/terminate policy.

If the driver is absent, old, or opened read-only, callers can fall back to the
existing R3 scanner explicitly. That fallback is reported in every result so
the UI never presents R3 access as kernel protection.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any

try:
    import psutil  # type: ignore[import-untyped]
except Exception:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

from ..r0.client import R0Client, R0Error, probe as r0_probe
from ..scan.memory import SKIP_DYNAMIC_PROCESSES

_CACHE_SECONDS = 3.0
_status_lock = threading.Lock()
_status_cache: dict[str, Any] = {}
_guard_lock = threading.Lock()
_guard_cache: dict[str, Any] = {}
_guard_checked_at = 0.0
# Pure kernel pseudo-processes have no user address space worth attaching to.
# Critical user-mode system processes (lsass/winlogon/services/svchost) are
# deliberately NOT skipped by the kernel backend: access is attempted in R0
# and PPL/protected processes simply count as denied.
_SKIP_KERNEL_PSEUDO_PROCESSES = frozenset({
    "system", "registry", "secure system", "memory compression", "idle",
    "system idle process",
})


def _driver_unavailable(error: str, **extra: Any) -> dict[str, Any]:
    return {
        "available": False,
        "driver_present": False,
        "read_only": False,
        "memory_scanner": False,
        "memory_guard": False,
        "error": error,
        **extra,
    }


def kernel_status(*, refresh: bool = False) -> dict[str, Any]:
    """Probe the driver memory scanner, cached briefly to avoid IOCTL churn."""
    now = time.monotonic()
    with _status_lock:
        cached = dict(_status_cache)
        if (not refresh and cached and
                now - float(cached.get("_checked_at") or 0.0) < _CACHE_SECONDS):
            cached.pop("_checked_at", None)
            return cached
    try:
        probe = r0_probe()
    except Exception as exc:  # noqa: BLE001 - probe must never break Guard
        probe = {"available": False, "error": f"{type(exc).__name__}: {exc}"}
    info: dict[str, Any]
    if not probe.get("available"):
        info = _driver_unavailable(
            str(probe.get("error") or "DreamAVKernel 控制设备不可用"),
            driver_present=False,
        )
    elif probe.get("read_only"):
        info = _driver_unavailable(
            "DreamAVKernel 以只读方式打开；内核内存扫描需要管理员权限",
            driver_present=True,
            read_only=True,
            admin_error=str(probe.get("admin_error") or ""),
            driver_version=int(probe.get("driver_version") or 0),
            driver_version_text=str(probe.get("driver_version_text") or ""),
        )
    elif not probe.get("memory_scanner"):
        info = _driver_unavailable(
            "DreamAVKernel 版本过旧，不包含内核内存扫描 IOCTL；请更新驱动",
            driver_present=True,
            driver_version=int(probe.get("driver_version") or 0),
            driver_version_text=str(probe.get("driver_version_text") or ""),
        )
    else:
        try:
            with R0Client() as client:
                memory = client.memory_status()
        except Exception as exc:  # noqa: BLE001
            info = _driver_unavailable(
                f"内核内存状态 IOCTL 失败: {type(exc).__name__}: {exc}",
                driver_present=True,
                driver_version=int(probe.get("driver_version") or 0),
                driver_version_text=str(probe.get("driver_version_text") or ""),
            )
        else:
            info = {
                **probe,
                **memory,
                "available": bool(memory.get("available")),
                "driver_present": True,
                "read_only": False,
                "memory_scanner": True,
                "checked_at": time.time(),
            }
    info["_checked_at"] = time.monotonic()
    with _status_lock:
        _status_cache.clear()
        _status_cache.update(info)
    info = dict(info)
    info.pop("_checked_at", None)
    return info


def _process_rows(include_system: bool, max_processes: int
                  ) -> tuple[list[Any], int]:
    if psutil is None:
        return [], 0
    try:
        rows = list(psutil.process_iter(["pid", "name"]))
    except Exception:  # noqa: BLE001
        return [], 0
    result: list[Any] = []
    skipped = 0
    attempted = 0
    limit = int(max_processes or 0)
    for process in rows:
        try:
            pid = int(process.info.get("pid") or 0)
            name = str(process.info.get("name") or "")
        except Exception:  # noqa: BLE001
            continue
        if pid <= 0 or pid == os.getpid() or pid == 4:
            continue
        name_l = name.lower()
        if not include_system:
            if name_l in _SKIP_KERNEL_PSEUDO_PROCESSES or name_l in SKIP_DYNAMIC_PROCESSES:
                skipped += 1
                continue
        result.append(process)
        attempted += 1
        if limit > 0 and attempted >= limit:
            break
    return result, skipped


def _process_meta(pid: int) -> tuple[str, str]:
    if psutil is None:
        return "", ""
    try:
        process = psutil.Process(pid)
        return str(process.name() or ""), str(process.exe() or "")
    except Exception:  # noqa: BLE001
        return "", ""


def _filetime_from_unix(value: float) -> int:
    try:
        return int((float(value) + 11644473600.0) * 10_000_000.0)
    except (TypeError, ValueError, OverflowError):
        return 0


def _meta_fallback(pid: int) -> tuple[str, str, int]:
    if psutil is None:
        return "", "", 0
    try:
        process = psutil.Process(pid)
        name = str(process.name() or "")
        try:
            path = str(process.exe() or "")
        except Exception:  # noqa: BLE001
            path = ""
        try:
            created = _filetime_from_unix(process.create_time())
        except Exception:  # noqa: BLE001
            created = 0
        return name, path, created
    except Exception:  # noqa: BLE001
        return "", "", 0


def kernel_scan(*, deep: bool = False, max_processes: int = 0,
                include_system: bool = False, include_mapped: bool = False,
                model: bool = True, **_unused: Any) -> dict[str, Any]:
    """Scan processes through the kernel driver. Never raises for one target."""
    started = time.perf_counter()
    status = kernel_status()
    if not status.get("available"):
        return {
            "ok": False,
            "available": False,
            "backend": "kernel",
            "kernel": status,
            "error": str(status.get("error") or "内核内存扫描不可用"),
            "findings": [],
            "scanned_processes": 0,
            "denied": 0,
            "skipped_reserved": 0,
            "model": False,
            "note": "内核驱动不可用；未执行内存扫描。",
        }

    findings: list[dict[str, Any]] = []
    scanned = 0
    denied = 0
    partial = 0
    skipped = 0
    rows, skipped = _process_rows(bool(include_system), int(max_processes))
    if not rows:
        return {
            "ok": True,
            "available": True,
            "backend": "kernel",
            "kernel": status,
            "findings": [],
            "finding_count": 0,
            "scanned_processes": 0,
            "denied": 0,
            "partial": 0,
            "skipped_reserved": skipped,
            "deep": bool(deep),
            "model": False,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
            "note": "没有需要扫描的目标进程（关键系统进程/JIT 宿主已跳过）。",
        }
    try:
        with R0Client() as client:
            for process in rows:
                try:
                    pid = int(process.info.get("pid") or 0)
                    name = str(process.info.get("name") or "")
                except Exception:  # noqa: BLE001
                    continue
                if pid <= 0:
                    continue
                try:
                    result = client.scan_process_memory(
                        pid, deep=bool(deep), include_mapped=bool(include_mapped),
                        max_regions=4096, max_findings=16,
                    )
                except R0Error as exc:
                    denied += 1
                    continue
                except Exception:  # noqa: BLE001 - one target must not stop all
                    denied += 1
                    continue
                if result.get("denied"):
                    denied += 1
                    continue
                scanned += 1
                if result.get("partial"):
                    partial += 1
                path = ""
                if result.get("findings"):
                    try:
                        path = str(process.exe() or "")
                    except Exception:  # noqa: BLE001
                        path = ""
                for finding in result.get("findings") or []:
                    if not isinstance(finding, dict):
                        continue
                    item = dict(finding)
                    item["name"] = name
                    item["path"] = path
                    item["backend"] = "kernel"
                    if not item.get("create_time"):
                        _, _, created = _meta_fallback(pid)
                        item["create_time"] = created
                    findings.append(item)
                    if len(findings) >= 200:
                        break
                if len(findings) >= 200:
                    break
    except R0Error as exc:
        return {
            "ok": False,
            "available": False,
            "backend": "kernel",
            "kernel": status,
            "error": f"打开 DreamAVKernel 失败: {exc}",
            "findings": [],
            "scanned_processes": scanned,
            "denied": denied,
            "skipped_reserved": skipped,
            "model": False,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "available": False,
            "backend": "kernel",
            "kernel": status,
            "error": f"内核内存扫描失败: {type(exc).__name__}: {exc}",
            "findings": [],
            "scanned_processes": scanned,
            "denied": denied,
            "skipped_reserved": skipped,
            "model": False,
        }

    findings.sort(key=lambda item: (item.get("confidence") != "high",
                                    -int(item.get("size") or 0)))
    kst = kernel_status()
    return {
        "ok": True,
        "available": True,
        "backend": "kernel",
        "kernel": kst,
        "findings": findings[:200],
        "finding_count": len(findings),
        "scanned_processes": scanned,
        "denied": denied,
        "partial": partial,
        "skipped_reserved": skipped,
        "deep": bool(deep),
        "model": False,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
        "note": "内核驱动扫描（扫描器 v3）：枚举私有可执行内存区，普通模式读取区首部 64KiB，"
                "深度模式对大区域最多按 4×64KiB 分散采样（首段、两段等距中段与末段）；"
                "严格校验 PE 头结构，检测起始 MZ/有效 PE、非起始偏移嵌入 PE（中等置信、"
                "不自动结束）、整块 shellcode/注入 API 标记串、PEB/FS/GS 遍历指令、"
                "NOP/INT3 sled 与高多样性 RWX；仅 MZ 无有效 PE 时为中等置信，不会触发"
                "自动结束。内存读取和进程结束由 DreamAVKernel 执行，不是 R3 "
                "ReadProcessMemory。无 PE 头的加密载荷仍可能漏报，PPL/受保护进程会被拒绝；"
                "内核扫描不运行 CNN。",
    }


def kernel_terminate(pid: int, *, create_time: int = 0) -> dict[str, Any]:
    """Terminate one process via the kernel driver, pinning create time."""
    status = kernel_status()
    if not status.get("available"):
        return {
            "ok": False,
            "available": False,
            "backend": "kernel",
            "error": str(status.get("error") or "内核驱动不可用"),
            "kernel": status,
        }
    try:
        with R0Client() as client:
            result = client.terminate_process(int(pid), create_time=int(create_time or 0))
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "available": True,
            "backend": "kernel",
            "error": f"内核终止进程失败: {type(exc).__name__}: {exc}",
            "kernel": status,
        }
    result["backend"] = "kernel"
    result["available"] = True
    result["kernel"] = status
    return result


def memory_guard_status(*, refresh: bool = False) -> dict[str, Any]:
    """Read the kernel memory write guard; cached briefly to avoid IOCTL churn."""
    global _guard_checked_at
    now = time.monotonic()
    with _guard_lock:
        cached = dict(_guard_cache)
        if (not refresh and cached and
                now - _guard_checked_at < _CACHE_SECONDS):
            cached.pop("_checked_at", None)
            return cached
    status = kernel_status()
    base: dict[str, Any] = {
        "ok": False,
        "available": bool(status.get("available")),
        "supported": bool(status.get("memory_guard")),
        "mode": "disabled",
        "mode_id": 0,
        "enabled": False,
        "active": False,
        "observed": 0,
        "reduced": 0,
        "enable_pid": 0,
        "error": "",
    }
    if not status.get("available"):
        base["error"] = str(status.get("error") or "DreamAVKernel 控制设备不可用")
    elif not status.get("memory_guard"):
        base["error"] = (
            "DreamAVKernel 版本过旧，不支持内核内存写入防护 IOCTL；请更新驱动")
    else:
        try:
            with R0Client() as client:
                data = client.memory_guard_status()
        except Exception as exc:  # noqa: BLE001 - status must never break Guard
            base["error"] = f"内核内存写入防护状态 IOCTL 失败: {type(exc).__name__}: {exc}"
        else:
            base.update(data)
            base["ok"] = True
            base["available"] = True
            base["supported"] = True
    with _guard_lock:
        _guard_cache.clear()
        _guard_cache.update(base)
        _guard_checked_at = time.monotonic()
    with _guard_lock:
        result = dict(_guard_cache)
    result.pop("_checked_at", None)
    return result


def set_memory_guard(mode: str = "monitor") -> dict[str, Any]:
    """Apply the kernel memory-write guard mode and return verified state."""
    global _guard_checked_at
    normalized = str(mode).strip().lower()
    if normalized == "off":
        normalized = "disabled"
    if normalized not in ("disabled", "monitor", "block"):
        return {
            "ok": False, "available": False, "supported": False,
            "mode": "disabled", "enabled": False, "active": False,
            "observed": 0, "reduced": 0, "enable_pid": 0,
            "error": f"不支持的内存写入防护模式: {mode}",
        }
    status = kernel_status()
    if not status.get("available"):
        return {
            "ok": False, "available": False, "supported": False,
            "mode": "disabled", "enabled": False, "active": False,
            "observed": 0, "reduced": 0, "enable_pid": 0,
            "error": str(status.get("error") or "DreamAVKernel 控制设备不可用"),
        }
    if not status.get("memory_guard"):
        return {
            "ok": False, "available": True, "supported": False,
            "mode": "disabled", "enabled": False, "active": False,
            "observed": 0, "reduced": 0, "enable_pid": 0,
            "error": "DreamAVKernel 版本过旧，不支持内核内存写入防护 IOCTL；请更新驱动",
        }
    try:
        with R0Client() as client:
            result = client.set_memory_guard(normalized)
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False, "available": True, "supported": True,
            "mode": "disabled", "enabled": False, "active": False,
            "observed": 0, "reduced": 0, "enable_pid": 0,
            "error": f"设置内核内存写入防护失败: {type(exc).__name__}: {exc}",
        }
    result = dict(result)
    result.setdefault("available", True)
    result["supported"] = True
    if not result.get("ok"):
        result.setdefault("error", "内核内存写入防护状态校验失败")
        return result
    result["error"] = ""
    with _guard_lock:
        _guard_cache.clear()
        _guard_cache.update(result)
        _guard_checked_at = time.monotonic()
    return result


def scan_with_fallback(**kwargs: Any) -> dict[str, Any]:
    """Kernel scan first; explicit R3 fallback only when the driver is unusable."""
    status = kernel_status()
    if status.get("available"):
        try:
            result = kernel_scan(**kwargs)
        except Exception as exc:  # noqa: BLE001 - fallback must still work
            result = {
                "ok": False,
                "backend": "kernel",
                "available": False,
                "kernel": status,
                "error": f"{type(exc).__name__}: {exc}",
                "findings": [],
            }
        if result.get("ok"):
            return result
        fallback_reason = str(result.get("error") or "内核内存扫描失败")
    else:
        fallback_reason = str(status.get("error") or "内核内存扫描不可用")

    from ..scan.memory import scan as user_scan

    result = user_scan(**kwargs)
    result["backend"] = "user"
    result["kernel"] = status
    result["fallback_reason"] = fallback_reason
    return result
