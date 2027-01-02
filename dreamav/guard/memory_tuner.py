"""DreamAV 自适应内存优化器。

按 Windows 版本与物理内存容量预分级，再按实时系统负载与自身工作集动态调整：
- 缓存预算、扫描并发上限、工作集回收阈值都不是固定值，会随负载压力缩放；
- 仅在自身工作集超过动态阈值时回收 *本进程* 工作集，不触碰其他进程；
- 支持冷却时间、持久化配置与采样历史，所有探测/回收都接受注入，便于测试。

默认实现完全运行在用户态：Windows 使用 GlobalMemoryStatusEx / GetProcessMemoryInfo /
SetProcessWorkingSetSize；其他系统只读取可用内存，不伪造回收结果。
"""

from __future__ import annotations

import ctypes
import gc
import json
import os
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

_GIB = 1024 ** 3
_MIB = 1024 ** 2
_MAX_HISTORY = 60
_VALID_TIERS = ("auto", "heavy", "medium", "light")
_FORCE_TIERS = ("heavy", "medium", "light")

# (heavy_max_gb, light_min_gb)；中间区间为 medium。
_THRESHOLD_GB: dict[str, tuple[float, float]] = {
    "win11": (12.0, 48.0),
    "win10": (8.0, 24.0),
    "legacy": (6.0, 12.0),
}
_FAMILY_LABEL = {
    "win11": "Windows 11",
    "win10": "Windows 10",
    "legacy": "Windows 8 / 7 / Vista",
}
_BASE: dict[str, dict[str, Any]] = {
    "heavy": {
        "profile": "swap_relief",
        "profile_label": "深度内存守护",
        "tier_label": "重度依赖 swap 分级",
        "cache_mb": 24,
        "workers": 2,
        "trim_mb": 96,
    },
    "medium": {
        "profile": "balanced",
        "profile_label": "动态均衡",
        "tier_label": "中度依赖 swap 分级",
        "cache_mb": 48,
        "workers": 3,
        "trim_mb": 160,
    },
    "light": {
        "profile": "performance_first",
        "profile_label": "性能优先",
        "tier_label": "轻度依赖 swap 分级",
        "cache_mb": 96,
        "workers": 4,
        "trim_mb": 256,
    },
}
_DEFAULT_CONFIG: dict[str, Any] = {
    "enabled": True,
    "auto_trim": True,
    "gc_on_trim": True,
    "force_tier": "auto",
    "min_interval_s": 60.0,
}


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_uint32),
        ("dwMemoryLoad", ctypes.c_uint32),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def windows_family() -> str:
    """返回 win11 / win10 / legacy；非 Windows 暂按 win10 阈值评估。"""
    if os.name != "nt":
        return "win10"
    try:
        build = int(sys.getwindowsversion().build)
    except Exception:  # noqa: BLE001
        return "win10"
    if build >= 22000:
        return "win11"
    if build >= 10240:
        return "win10"
    return "legacy"


def classify_tier(total_bytes: float, family: str | None = None,
                  *, override: str = "auto") -> str:
    """按系统版本与物理内存容量分级；容量未知时保守返回 medium。"""
    if override in _FORCE_TIERS:
        return override
    total_gb = max(0.0, float(total_bytes or 0.0)) / _GIB
    if total_gb <= 0:
        return "medium"
    fam = family if family in _THRESHOLD_GB else "win10"
    heavy_max, light_min = _THRESHOLD_GB[fam]
    if total_gb <= heavy_max:
        return "heavy"
    if total_gb >= light_min:
        return "light"
    return "medium"


def _windows_process_info() -> dict[str, int]:
    info = {"working_set_bytes": 0, "private_bytes": 0}
    if os.name != "nt":
        return info
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        handle = kernel32.GetCurrentProcess()
        counters = _PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        psapi.GetProcessMemoryInfo.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_PROCESS_MEMORY_COUNTERS), ctypes.c_uint32,
        ]
        psapi.GetProcessMemoryInfo.restype = ctypes.c_int
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            info["working_set_bytes"] = int(counters.WorkingSetSize)
            info["private_bytes"] = int(counters.PagefileUsage)
    except Exception:  # noqa: BLE001
        pass
    return info


def default_system_probe() -> dict[str, Any]:
    """读取系统物理内存容量、可用量与负载百分比。"""
    result: dict[str, Any] = {"total_bytes": 0, "available_bytes": 0, "load_percent": 0.0}
    if os.name == "nt":
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(stat)
            kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(_MEMORYSTATUSEX)]
            kernel32.GlobalMemoryStatusEx.restype = ctypes.c_int
            if kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                result["total_bytes"] = int(stat.ullTotalPhys)
                result["available_bytes"] = int(stat.ullAvailPhys)
                result["load_percent"] = float(stat.dwMemoryLoad)
                return result
        except Exception:  # noqa: BLE001
            pass
    try:
        values: dict[str, int] = {}
        with open("/proc/meminfo", "r", encoding="ascii", errors="ignore") as fh:
            for line in fh:
                key, _, rest = line.partition(":")
                parts = rest.strip().split()
                if parts:
                    values[key] = int(parts[0]) * 1024
        total = values.get("MemTotal", 0)
        available = values.get("MemAvailable", values.get("MemFree", 0))
        if total:
            result["total_bytes"] = total
            result["available_bytes"] = available
            result["load_percent"] = max(0.0, min(100.0, (1.0 - available / total) * 100.0))
    except Exception:  # noqa: BLE001
        pass
    return result


def default_process_probe() -> dict[str, Any]:
    """读取当前进程工作集与提交内存。"""
    info = _windows_process_info()
    if info["working_set_bytes"] <= 0 and os.name != "nt":
        try:
            with open("/proc/self/status", "r", encoding="ascii", errors="ignore") as fh:
                for line in fh:
                    if line.startswith("VmRSS:"):
                        info["working_set_bytes"] = int(line.split()[1]) * 1024
                    elif line.startswith("VmData:"):
                        info["private_bytes"] = int(line.split()[1]) * 1024
        except Exception:  # noqa: BLE001
            pass
    return info


def default_trim_own_working_set() -> dict[str, Any]:
    """回收当前进程工作集；仅影响本进程，失败时明确返回未回收。"""
    if os.name != "nt":
        return {"trimmed": False, "method": "unsupported", "reason": "仅 Windows 支持工作集回收"}
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        handle = kernel32.GetCurrentProcess()
        kernel32.SetProcessWorkingSetSize.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t,
        ]
        kernel32.SetProcessWorkingSetSize.restype = ctypes.c_int
        ok = bool(kernel32.SetProcessWorkingSetSize(handle, ctypes.c_size_t(-1), ctypes.c_size_t(-1)))
        return {"trimmed": ok, "method": "SetProcessWorkingSetSize",
                "error": "" if ok else f"Win32 错误 {ctypes.get_last_error()}"}
    except Exception as exc:  # noqa: BLE001
        return {"trimmed": False, "method": "SetProcessWorkingSetSize",
                "error": f"{type(exc).__name__}: {exc}"}


def _as_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value or "").strip().lower()
    if text in ("1", "true", "yes", "on", "是", "开启"):
        return True
    if text in ("0", "false", "no", "off", "否", "关闭"):
        return False
    return default


def _iso(ts: float) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except Exception:  # noqa: BLE001
        return ""


class AdaptiveMemoryOptimizer:
    """用户态自适应内存优化：分级 + 实时负载 + 动态预算 + 自身工作集回收。"""

    def __init__(
        self,
        state_path: str | os.PathLike[str],
        *,
        clock: Callable[[], float] | None = None,
        system_probe: Callable[[], dict[str, Any]] | None = None,
        process_probe: Callable[[], dict[str, Any]] | None = None,
        trimmer: Callable[[], Any] | None = None,
        gc_collect: Callable[[], Any] | None = None,
        family_probe: Callable[[], str] | None = None,
    ) -> None:
        self.state_path = Path(state_path)
        self.clock = clock or time.time
        self.system_probe = system_probe or default_system_probe
        self.process_probe = process_probe or default_process_probe
        self.trimmer = trimmer or default_trim_own_working_set
        self.gc_collect = gc_collect or (lambda: gc.collect(0))
        self.family_probe = family_probe or windows_family
        self._lock = threading.RLock()
        self._config: dict[str, Any] = dict(_DEFAULT_CONFIG)
        self._stats: dict[str, Any] = {
            "samples": 0,
            "trims": 0,
            "trimmed_bytes": 0,
            "last_sample": 0.0,
            "last_tick": 0.0,
            "last_trim": 0.0,
        }
        self._history: list[dict[str, Any]] = []
        self._last_trim: dict[str, Any] = {}
        self._load()

    # ------------------------------------------------------------ 持久化
    def _load(self) -> None:
        try:
            if not self.state_path.exists():
                return
            doc = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return
        if not isinstance(doc, dict):
            return
        cfg = doc.get("config")
        if isinstance(cfg, dict):
            self._apply_config_into(self._config, cfg)
        stats = doc.get("stats")
        if isinstance(stats, dict):
            for key in self._stats:
                if key in stats:
                    try:
                        self._stats[key] = float(stats[key]) if key in (
                            "last_sample", "last_tick", "last_trim") else int(stats[key])
                    except (TypeError, ValueError):
                        pass
        hist = doc.get("history")
        if isinstance(hist, list):
            self._history = [x for x in hist if isinstance(x, dict)][-_MAX_HISTORY:]
        last_trim = doc.get("last_trim")
        if isinstance(last_trim, dict):
            self._last_trim = last_trim

    def _save_locked(self) -> None:
        doc = {
            "version": 1,
            "config": dict(self._config),
            "stats": dict(self._stats),
            "history": list(self._history[-_MAX_HISTORY:]),
            "last_trim": dict(self._last_trim),
        }
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_name(self.state_path.name + ".tmp")
            tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, self.state_path)
        except Exception:  # noqa: BLE001
            pass

    def _apply_config_into(self, target: dict[str, Any], patch: dict[str, Any]) -> str:
        if "enabled" in patch:
            target["enabled"] = _as_bool(patch["enabled"], bool(target["enabled"]))
        if "auto_trim" in patch:
            target["auto_trim"] = _as_bool(patch["auto_trim"], bool(target["auto_trim"]))
        if "gc_on_trim" in patch:
            target["gc_on_trim"] = _as_bool(patch["gc_on_trim"], bool(target["gc_on_trim"]))
        if "force_tier" in patch:
            tier = str(patch["force_tier"] or "auto").strip().lower()
            if tier not in _VALID_TIERS:
                return "force_tier 只能是 auto / heavy / medium / light"
            target["force_tier"] = tier
        if "min_interval_s" in patch:
            try:
                interval = float(patch["min_interval_s"])
            except (TypeError, ValueError):
                return "min_interval_s 必须是数字"
            if not (5.0 <= interval <= 3600.0):
                return "min_interval_s 需在 5~3600 秒之间"
            target["min_interval_s"] = interval
        return ""

    # ------------------------------------------------------------ 探测与计划
    def _probe_system(self) -> dict[str, float]:
        raw: dict[str, Any] = {}
        try:
            value = self.system_probe()
            if isinstance(value, dict):
                raw = value
        except Exception:  # noqa: BLE001
            raw = {}
        try:
            total = max(0.0, float(raw.get("total_bytes") or 0.0))
        except (TypeError, ValueError):
            total = 0.0
        try:
            available = max(0.0, float(raw.get("available_bytes") or 0.0))
        except (TypeError, ValueError):
            available = 0.0
        if available > total > 0:
            available = total
        try:
            load = float(raw.get("load_percent"))
        except (TypeError, ValueError):
            load = (1.0 - available / total) * 100.0 if total > 0 else 0.0
        return {
            "total_bytes": total,
            "available_bytes": available,
            "load_percent": max(0.0, min(100.0, load)),
        }

    def _probe_process(self) -> dict[str, float]:
        raw: dict[str, Any] = {}
        try:
            value = self.process_probe()
            if isinstance(value, dict):
                raw = value
        except Exception:  # noqa: BLE001
            raw = {}
        try:
            ws = max(0.0, float(raw.get("working_set_bytes") or 0.0))
        except (TypeError, ValueError):
            ws = 0.0
        try:
            private = max(0.0, float(raw.get("private_bytes") or 0.0))
        except (TypeError, ValueError):
            private = 0.0
        return {"working_set_bytes": ws, "private_bytes": private}

    def _build_plan(self, system: dict[str, float], process: dict[str, float],
                    now: float) -> dict[str, Any]:
        family = "win10"
        try:
            value = str(self.family_probe() or "").strip().lower()
            if value in _THRESHOLD_GB:
                family = value
        except Exception:  # noqa: BLE001
            family = "win10"
        force_tier = str(self._config.get("force_tier") or "auto")
        tier = classify_tier(system["total_bytes"], family, override=force_tier)
        base = _BASE[tier]
        total = system["total_bytes"]
        available = system["available_bytes"]
        load = system["load_percent"]
        own_mb = process["working_set_bytes"] / _MIB
        private_mb = process["private_bytes"] / _MIB

        avail_ratio = (available / total) if total > 0 else 1.0
        if load >= 80.0 or (total > 0 and avail_ratio <= 0.10):
            pressure = "high"
            cache_factor, trim_factor, worker_delta = 0.50, 0.70, -1
        elif load >= 60.0 or (total > 0 and avail_ratio <= 0.20):
            pressure = "elevated"
            cache_factor, trim_factor, worker_delta = 0.75, 0.85, -1
        else:
            pressure = "normal"
            cache_factor, trim_factor, worker_delta = 1.0, 1.0, 0

        cache_budget_mb = max(8, int(round(base["cache_mb"] * cache_factor)))
        trim_threshold_mb = max(32, int(round(base["trim_mb"] * trim_factor)))
        scan_workers = max(1, int(base["workers"]) + worker_delta)
        if pressure == "high":
            scan_workers = 1
        should_trim = bool(own_mb > 0 and own_mb >= trim_threshold_mb)
        family_key = family
        heavy_max, light_min = _THRESHOLD_GB[family_key]
        return {
            "tier": tier,
            "tier_label": base["tier_label"],
            "forced": force_tier in _FORCE_TIERS,
            "family": family_key,
            "family_label": _FAMILY_LABEL.get(family_key, family_key),
            "thresholds_gb": {"heavy_max": heavy_max, "light_min": light_min},
            "total_gb": round(total / _GIB, 1),
            "available_gb": round(available / _GIB, 1),
            "load_percent": round(load, 1),
            "own_working_set_mb": round(own_mb, 1),
            "own_private_mb": round(private_mb, 1),
            "pressure": pressure,
            "profile": base["profile"],
            "profile_label": base["profile_label"],
            "cache_budget_mb": cache_budget_mb,
            "scan_workers": scan_workers,
            "trim_threshold_mb": trim_threshold_mb,
            "should_trim": should_trim,
            "sample_ts": now,
            "sample_time": _iso(now),
        }

    def _history_row(self, effective: dict[str, Any]) -> dict[str, Any]:
        return {
            "ts": effective["sample_ts"],
            "time": effective["sample_time"],
            "tier": effective["tier"],
            "profile": effective["profile"],
            "pressure": effective["pressure"],
            "load_percent": effective["load_percent"],
            "own_working_set_mb": effective["own_working_set_mb"],
            "cache_budget_mb": effective["cache_budget_mb"],
            "scan_workers": effective["scan_workers"],
        }

    # ------------------------------------------------------------ 公共接口
    def tiers(self) -> dict[str, Any]:
        return {
            "ok": True,
            "rules": {
                "win11": {"heavy_max_gb": 12, "light_min_gb": 48, "gap": "12~48GB 为 medium"},
                "win10": {"heavy_max_gb": 8, "light_min_gb": 24, "gap": "8~24GB 为 medium"},
                "legacy": {"heavy_max_gb": 6, "light_min_gb": 12,
                           "gap": "Windows 8 / 7 / Vista，6~12GB 为 medium"},
            },
            "base_budgets": {
                key: {
                    "tier_label": row["tier_label"],
                    "profile": row["profile"],
                    "cache_mb": row["cache_mb"],
                    "workers": row["workers"],
                    "trim_mb": row["trim_mb"],
                }
                for key, row in _BASE.items()
            },
            "pressure_scale": {
                "normal": {"cache": 1.0, "trim": 1.0, "workers_delta": 0},
                "elevated": {"cache": 0.75, "trim": 0.85, "workers_delta": -1,
                             "trigger": "内存负载 ≥60% 或可用 ≤20%"},
                "high": {"cache": 0.5, "trim": 0.7, "workers": 1,
                         "trigger": "内存负载 ≥80% 或可用 ≤10%"},
            },
            "note": "预算随实时负载动态缩放，不维持固定值；仅回收 DreamAV 自身工作集。",
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            now = float(self.clock())
            system = self._probe_system()
            process = self._probe_process()
            effective = self._build_plan(system, process, now)
            stats = dict(self._stats)
            last_trim = dict(self._last_trim)
            config = dict(self._config)
            history = list(self._history[-20:])
        return {
            "ok": True,
            "config": config,
            "effective": effective,
            "stats": stats,
            "last_trim": last_trim,
            "history": history,
        }

    def configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        data = dict(patch or {})
        if isinstance(data.get("patch"), dict):
            data = dict(data["patch"])
        with self._lock:
            candidate = dict(self._config)
            error = self._apply_config_into(candidate, data)
            if error:
                return {"ok": False, "error": error, "config": dict(self._config)}
            self._config = candidate
            self._save_locked()
        result = self.status()
        result["updated"] = sorted(k for k in data if k in _DEFAULT_CONFIG)
        return result

    def sample(self, *, apply: bool = False, ignore_cooldown: bool = False,
               _tick: bool = False) -> dict[str, Any]:
        """采样并计算动态计划；``apply=True`` 时在满足条件时回收自身工作集。"""
        with self._lock:
            now = float(self.clock())
            system = self._probe_system()
            process = self._probe_process()
            effective = self._build_plan(system, process, now)
            self._stats["samples"] = int(self._stats.get("samples") or 0) + 1
            self._stats["last_sample"] = now
            if _tick:
                self._stats["last_tick"] = now
            self._history.append(self._history_row(effective))
            self._history = self._history[-_MAX_HISTORY:]
            action: dict[str, Any] = {"attempted": False, "trimmed": False, "reason": ""}
            if not apply:
                action["reason"] = "sample_only"
            elif not self._config["enabled"]:
                action["reason"] = "disabled"
            elif not self._config["auto_trim"]:
                action["reason"] = "auto_trim_disabled"
            elif not effective["should_trim"]:
                action["reason"] = "within_budget"
            else:
                cooldown = float(self._config.get("min_interval_s") or 60.0)
                last_trim_ts = float(self._stats.get("last_trim") or 0.0)
                if not ignore_cooldown and last_trim_ts > 0 and (now - last_trim_ts) < cooldown:
                    action["reason"] = "cooldown"
                    action["retry_after_s"] = round(cooldown - (now - last_trim_ts), 1)
                else:
                    action["attempted"] = True
                    before_bytes = int(process["working_set_bytes"])
                    trim_result: Any
                    try:
                        trim_result = self.trimmer()
                    except Exception as exc:  # noqa: BLE001
                        trim_result = {"trimmed": False, "error": f"{type(exc).__name__}: {exc}"}
                    if isinstance(trim_result, dict):
                        trimmed = bool(trim_result.get("trimmed"))
                        method = str(trim_result.get("method") or "injected")
                        trim_error = str(trim_result.get("error") or "")
                    else:
                        trimmed = bool(trim_result)
                        method = "injected"
                        trim_error = ""
                    gc_ran = False
                    if trimmed and self._config.get("gc_on_trim", True):
                        try:
                            self.gc_collect()
                            gc_ran = True
                        except Exception:  # noqa: BLE001
                            gc_ran = False
                    after_bytes = before_bytes
                    if trimmed:
                        try:
                            after_process = self._probe_process()
                            after_bytes = int(after_process["working_set_bytes"] or 0)
                        except Exception:  # noqa: BLE001
                            after_bytes = 0
                    freed = max(0, before_bytes - after_bytes) if trimmed and after_bytes > 0 else 0
                    action.update({
                        "trimmed": trimmed,
                        "method": method,
                        "gc_ran": gc_ran,
                        "before_bytes": before_bytes,
                        "after_bytes": after_bytes,
                        "freed_bytes": freed,
                        "reason": "trimmed" if trimmed else (trim_error or "trimmer_failed"),
                    })
                    if trimmed:
                        self._stats["trims"] = int(self._stats.get("trims") or 0) + 1
                        self._stats["trimmed_bytes"] = int(self._stats.get("trimmed_bytes") or 0) + freed
                        self._stats["last_trim"] = now
                        self._last_trim = {
                            "ts": now, "time": _iso(now), "tier": effective["tier"],
                            "before_mb": round(before_bytes / _MIB, 1),
                            "after_mb": round(after_bytes / _MIB, 1),
                            "freed_mb": round(freed / _MIB, 1),
                            "method": method,
                        }
            self._save_locked()
            stats = dict(self._stats)
            last_trim = dict(self._last_trim)
            config = dict(self._config)
            history = list(self._history[-20:])
        return {
            "ok": True,
            "config": config,
            "effective": effective,
            "action": action,
            "stats": stats,
            "last_trim": last_trim,
            "history": history,
        }

    def tick(self) -> dict[str, Any]:
        """Guard 周期调度入口：按 min_interval_s 采样并在需要时自动回收自身工作集。"""
        with self._lock:
            now = float(self.clock())
            interval = float(self._config.get("min_interval_s") or 60.0)
            last_tick = float(self._stats.get("last_tick") or 0.0)
            if last_tick > 0 and (now - last_tick) < interval:
                return {"ok": True, "skipped": True, "reason": "interval",
                        "retry_after_s": round(interval - (now - last_tick), 1)}
            if not self._config.get("enabled"):
                self._stats["last_tick"] = now
                self._save_locked()
                return {"ok": True, "skipped": True, "reason": "disabled"}
        return self.sample(apply=True, ignore_cooldown=False, _tick=True)