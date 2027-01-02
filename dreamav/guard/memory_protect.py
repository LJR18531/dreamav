"""病毒防御 · 内存防护的周期扫描与策略。

生产路径优先使用 DreamAVKernel 内核扫描后端：内存枚举、读取和结束进程都在
R0 驱动完成，R3 只负责调度、展示和用户询问。驱动不可用时显式回退到 R3
只读扫描，并在状态中标注 ``backend=user``，不把 R3 冒充成内核保护。
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

try:
    import psutil  # type: ignore[import-untyped]
except Exception:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

from .hvm_recheck import DualViewHvmRechecker, HvmRecheckPolicy

SENSITIVITIES = ("low", "medium", "high")
ACTIONS = ("record", "prompt", "auto")
GUARD_MODES = ("disabled", "monitor", "block")

# 灵敏度只调整扫描深度/进程数/周期，不改变“命中 MZ/PE 头才算 high confidence”的
# 判定口径，避免高灵敏度把 JIT 噪声直接当成病毒自动结束。
_SENSITIVITY = {
    "low": {
        "interval": 180.0,
        "deep": False,
        "max_processes": 64,
        "include_system": False,
    },
    "medium": {
        "interval": 90.0,
        "deep": False,
        "max_processes": 256,
        "include_system": False,
    },
    "high": {
        "interval": 45.0,
        "deep": True,
        "max_processes": 0,
        "include_system": False,
    },
}


def _as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on", "enabled")


def _pid_snapshot() -> set[int]:
    """Cheap PID snapshot used by the event-driven new-process fast lane."""
    if psutil is None:
        return set()
    try:
        result: set[int] = set()
        for process in psutil.process_iter(["pid"]):
            try:
                pid = int(process.info.get("pid") or 0)
            except Exception:  # noqa: BLE001
                continue
            if pid > 0:
                result.add(pid)
        return result
    except Exception:  # noqa: BLE001
        return set()


@dataclass(frozen=True)
class MemoryPolicy:
    enabled: bool = False
    sensitivity: str = "medium"
    action: str = "record"
    quarantine_backup: bool = True
    hvm_recheck: bool = True
    hvm_user_read: bool = True
    guard_mode: str = "disabled"
    event_driven: bool = True

    @classmethod
    def from_settings(cls, settings: dict[str, Any] | None) -> MemoryPolicy:
        cfg = dict(settings or {})
        sensitivity = str(cfg.get("memory_sensitivity") or "medium").lower()
        if sensitivity not in SENSITIVITIES:
            sensitivity = "medium"
        action = str(cfg.get("memory_action") or "record").lower()
        if action not in ACTIONS:
            action = "record"
        guard_mode = str(cfg.get("memory_guard_mode", cfg.get("guard_mode"))
                         or "disabled").strip().lower()
        if guard_mode == "off":
            guard_mode = "disabled"
        if guard_mode not in GUARD_MODES:
            guard_mode = "disabled"
        return cls(
            enabled=_as_bool(cfg.get("memory_protection"), False),
            sensitivity=sensitivity,
            action=action,
            quarantine_backup=_as_bool(cfg.get("memory_quarantine"), True),
            hvm_recheck=_as_bool(cfg.get("memory_hvm_recheck", cfg.get("hvm_recheck")), True),
            hvm_user_read=_as_bool(cfg.get("memory_hvm_user_read"), True),
            guard_mode=guard_mode,
            event_driven=_as_bool(cfg.get("memory_event_driven"), True),
        )

    @property
    def interval(self) -> float:
        return float(_SENSITIVITY[self.sensitivity]["interval"])

    @property
    def deep(self) -> bool:
        return bool(_SENSITIVITY[self.sensitivity]["deep"])

    @property
    def max_processes(self) -> int:
        return int(_SENSITIVITY[self.sensitivity]["max_processes"])

    @property
    def include_system(self) -> bool:
        return bool(_SENSITIVITY[self.sensitivity]["include_system"])

    def scan_kwargs(self) -> dict[str, Any]:
        return {
            "deep": self.deep,
            "max_processes": self.max_processes,
            "include_system": self.include_system,
            # 周期防护默认不加载 CNN：它只对已命中的内存区首部打分，加载成本高；
            # 手动“深度线索”仍可显式使用模型。
            "model": False,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "sensitivity": self.sensitivity,
            "action": self.action,
            "quarantine_backup": self.quarantine_backup,
            "hvm_recheck_enabled": self.hvm_recheck,
            "hvm_user_read": self.hvm_user_read,
            "guard_mode": self.guard_mode,
            "interval_s": self.interval,
            "deep": self.deep,
            "event_driven": self.event_driven,
        }


class MemoryProtectionMonitor:
    """不阻塞 Guard 启停的周期内存扫描器。

    ``scan_fn`` 可注入，测试不依赖真实 Windows 进程内存；生产路径注入
    ``kernel_memory.scan_with_fallback``，优先走 DreamAVKernel 内核扫描，
    驱动不可用时才回退到 ``dreamav.scan.memory.scan`` 并标注 backend。
    """

    def __init__(
        self,
        policy: MemoryPolicy,
        on_finding: Callable[[dict[str, Any], dict[str, Any]], None],
        stop_event: threading.Event,
        *,
        scan_fn: Callable[..., dict[str, Any]] | None = None,
        on_error: Callable[[str], None] | None = None,
        max_seen: int = 2000,
        hvm_rechecker: DualViewHvmRechecker | None = None,
        event_interval: float = 0.5,
        event_max_pids: int = 4,
    ) -> None:
        self.policy = policy
        self._on_finding = on_finding
        self._stop = stop_event
        self._scan_fn = scan_fn
        self._on_error = on_error
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._event_thread: threading.Thread | None = None
        self._event_interval = max(0.05, float(event_interval))
        self._event_max_pids = max(1, int(event_max_pids))
        self._fast_scans = 0
        self._lock = threading.Lock()
        self._seen: dict[tuple[int, int, str, int], float] = {}
        self._max_seen = max(64, int(max_seen))
        self._scans = 0
        self._findings = 0
        self._last_findings = 0
        self._last_scan_at = 0.0
        self._last_elapsed_ms = 0.0
        self._error = ""
        self.backend = "unknown"
        self._kernel_info: dict[str, Any] = {}
        self._fallback_reason = ""
        self._hvm_rechecker: DualViewHvmRechecker | None = hvm_rechecker
        if self._hvm_rechecker is None and policy.hvm_recheck:
            self._hvm_rechecker = DualViewHvmRechecker(HvmRecheckPolicy(
                enabled=True, allow_user_read=policy.hvm_user_read))
        self._last_hvm_summary: dict[str, Any] = {}
        self._hvm_checked = 0
        self._hvm_errors = 0

    def start(self) -> MemoryProtectionMonitor:
        if not self.policy.enabled or self._thread is not None:
            return self
        self._wake.clear()
        # Start the event fast lane before the periodic thread: the initial
        # full scan can take seconds, and new processes must not wait behind it.
        if self.policy.event_driven and self._event_thread is None:
            self._event_thread = threading.Thread(
                target=self._event_run, name="guard-memory-events", daemon=True)
            self._event_thread.start()
        self._thread = threading.Thread(
            target=self._run, name="guard-memory-protect", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop.is_set() and not self._wake.is_set():
            self.scan_once()
            if self._wake.wait(self.policy.interval):
                break

    def _event_run(self) -> None:
        """Fast lane: immediately deep-scan processes that appear after start.

        The baseline snapshot is taken at thread start, then polled at a short
        interval.  New PIDs are scanned in small batches through the same
        scan_fn with ``target_pids`` (deep mode), catching PE headers before a
        loader's delayed header-wipe timer fires.
        """
        known = _pid_snapshot()
        own_pid = os.getpid()
        while not self._stop.is_set() and not self._wake.is_set():
            if self._wake.wait(self._event_interval):
                break
            current = _pid_snapshot()
            new_pids = sorted(pid for pid in current - known
                              if pid > 4 and pid != own_pid)
            known = current
            if not new_pids:
                continue
            for offset in range(0, len(new_pids), self._event_max_pids):
                if self._stop.is_set() or self._wake.is_set():
                    break
                batch = new_pids[offset:offset + self._event_max_pids]
                kwargs = dict(self.policy.scan_kwargs())
                kwargs.update({
                    "deep": True,
                    "max_processes": len(batch),
                    "target_pids": batch,
                })
                # Deliberately do not wait for the periodic full scan: the
                # fast lane must finish before a loader's delayed header-wipe
                # timer fires.  scan_fn implementations keep their own IOCTL
                # handles/state thread-safe; dedupe is protected by _lock.
                self._run_scan(kwargs, event=True)

    def scan_once(self) -> dict[str, Any]:
        return self._run_scan(self.policy.scan_kwargs(), event=False)

    def _run_scan(self, kwargs: dict[str, Any], *, event: bool) -> dict[str, Any]:
        started = time.perf_counter()
        self._scans += 1
        if event:
            self._fast_scans += 1
        fn = self._scan_fn
        if fn is None:
            from ..scan.memory import scan as fn
        try:
            result = fn(**kwargs)
        except Exception as exc:  # noqa: BLE001 - 周期扫描失败不能让 Guard 线程崩
            self._error = f"{type(exc).__name__}: {exc}"
            if self._on_error is not None:
                try:
                    self._on_error(self._error)
                except Exception:  # noqa: BLE001
                    pass
            self._last_elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
            return {"ok": False, "error": self._error, "findings": []}
        self._last_scan_at = time.time()
        findings = result.get("findings") if isinstance(result, dict) else None
        if not isinstance(findings, list):
            findings = []
        if isinstance(result, dict):
            backend = str(result.get("backend") or "").strip()
            if backend:
                self.backend = backend
            kernel = result.get("kernel")
            if isinstance(kernel, dict):
                self._kernel_info = dict(kernel)
            fallback = str(result.get("fallback_reason") or "").strip()
            if fallback:
                self._fallback_reason = fallback
            elif result.get("ok", True):
                self._fallback_reason = ""
        if not isinstance(result, dict) or not result.get("ok", True):
            self._error = str(result.get("error") or "内存扫描失败") if isinstance(result, dict) else "内存扫描返回无效结果"
            if self._on_error is not None:
                try:
                    self._on_error(self._error)
                except Exception:  # noqa: BLE001
                    pass
            findings = []
        else:
            self._error = ""
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            fresh: list[dict[str, Any]] = []
            for item in findings:
                if not isinstance(item, dict):
                    continue
                try:
                    pid = int(item.get("pid") or 0)
                    address = int(item.get("address") or 0)
                    create_time = int(item.get("create_time") or 0)
                except (TypeError, ValueError):
                    continue
                # Include process create_time so PID reuse cannot suppress a new
                # process's finding at the same virtual address.
                key = (pid, address, str(item.get("signature") or ""), create_time)
                if key in self._seen:
                    continue
                self._seen[key] = now
                self._findings += 1
                fresh.append(item)
            self._last_findings = len(fresh)
        if fresh and self._hvm_rechecker is not None:
            try:
                batch = self._hvm_rechecker.recheck_batch(fresh)
                fresh = list(batch.get("findings") or fresh)
                self._last_hvm_summary = dict(batch.get("summary") or {})
                self._hvm_checked += int(self._last_hvm_summary.get("checked") or 0)
            except Exception as exc:  # noqa: BLE001 - 复核异常保留内核原判
                self._hvm_errors += 1
                self._last_hvm_summary = {
                    "enabled": True, "checked": 0, "verdict": "error",
                    "error": f"{type(exc).__name__}: {exc}",
                }
        for item in fresh:
            try:
                self._on_finding(item, result)
            except Exception as exc:  # noqa: BLE001 - 单条处置失败记录后继续
                self._error = f"内存命中处置失败: {type(exc).__name__}: {exc}"
                if self._on_error is not None:
                    try:
                        self._on_error(self._error)
                    except Exception:  # noqa: BLE001
                        pass
        self._last_elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        return {"ok": not bool(self._error), "error": self._error,
                "findings": fresh, "elapsed_ms": self._last_elapsed_ms}

    def _prune_locked(self, now: float) -> None:
        if len(self._seen) <= self._max_seen:
            return
        cutoff = now - 3600.0
        self._seen = {key: ts for key, ts in self._seen.items() if ts >= cutoff}
        if len(self._seen) > self._max_seen:
            for key in list(self._seen)[: len(self._seen) - self._max_seen]:
                self._seen.pop(key, None)

    def stop(self, timeout: float = 3.0) -> None:
        self._wake.set()
        for attr in ("_thread", "_event_thread"):
            thread = getattr(self, attr)
            if thread is not None and thread.ident is not None:
                thread.join(timeout=max(0.1, float(timeout)))
                if not thread.is_alive():
                    setattr(self, attr, None)

    def join(self, timeout: float = 3.0) -> None:
        for attr in ("_thread", "_event_thread"):
            thread = getattr(self, attr)
            if thread is not None and thread.ident is not None:
                thread.join(timeout=max(0.1, float(timeout)))

    def alive(self) -> bool:
        return bool(
            (self._thread and self._thread.is_alive())
            or (self._event_thread and self._event_thread.is_alive())
        )

    def hvm_status(self) -> dict[str, Any]:
        rechecker = self._hvm_rechecker
        return {
            "enabled": bool(self.policy.hvm_recheck and rechecker is not None),
            "checked": self._hvm_checked,
            "errors": self._hvm_errors,
            "last_summary": dict(self._last_hvm_summary),
            "rechecker": rechecker.status() if rechecker is not None else {},
        }

    def status(self) -> dict[str, Any]:
        return {
            **self.policy.to_dict(),
            "running": self.alive(),
            "scans": self._scans,
            "findings": self._findings,
            "last_findings": self._last_findings,
            "last_scan_at": self._last_scan_at,
            "last_elapsed_ms": self._last_elapsed_ms,
            "error": self._error,
            "fast_scans": self._fast_scans,
            "event_interval_s": self._event_interval,
            "event_thread": bool(self._event_thread and self._event_thread.is_alive()),
            "backend": self.backend,
            "kernel": dict(self._kernel_info),
            "fallback_reason": self._fallback_reason,
            "hvm_recheck": self.hvm_status(),
        }
