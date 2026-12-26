"""DreamAV 主程序侧 API 级主动防御（ETW-TI + 主程序直连内核驱动 + 行为链）。

与 ``dreamav.api_guard`` 的分工：

* ``ApiBehaviorGuard`` 提供无策略倾向的 API 行为链状态机；
* 本模块为 DreamAV 主程序提供内置检测策略、默认监控模式、ETW-TI 消费者托管、
  主程序直连 ``DreamAVApiGuard`` 系统租户（owner 0）的内核 API 拦截，以及
  ``dreamav.event.v1`` 审计事件输出。

真实拦截边界：ETW-TI 事件在 API 调用完成后到达，只能告警/事后处置；
``DreamAVApiGuard`` 的内核事件在 block 模式下由驱动在 API 生效前剥离访问权限/
拒绝注册表写/拒绝进程创建；``synchronous=True`` 的 API 钩子可在调用前读取
``decision.action``。本模块不会假装 ETW-TI 能做到调用前阻断。
"""
from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

from ..api_guard import (
    API_CALL_EVENT,
    API_CALL_SCHEMA,
    DETECTORS,
    ApiBehaviorGuard,
)
from .kernel_api_guard import (
    KernelApiGuardService,
    kernel_event_audit,
    kernel_event_to_api_call,
)
from .threat_intel import ThreatIntelWatcher

_KERNEL_POLICY_KEYS = (
    "kernel_guard_enabled", "kernel_guard_mode", "kernel_guard_anchor",
    "kernel_guard_builtin_rules", "kernel_guard_poll_interval",
)

DEFAULT_API_DEFENSE_POLICY: dict[str, Any] = {
    "enabled": True,
    "mode": "monitor",
    "window_s": 15.0,
    "cooldown_s": 60.0,
    "auto_terminate": False,
    "allow_images": [],
    "allow_pids": [],
    "credential_targets": ["lsass.exe"],
    "privileged_targets": ["lsass.exe", "winlogon.exe", "services.exe", "wininit.exe"],
    "detectors": list(DETECTORS),
    "allow_kernel_callers": False,
    # 主程序直连 DreamAVApiGuard 系统租户（owner 0）；不会触碰合作租户 owner 1。
    "kernel_guard_enabled": True,
    "kernel_guard_mode": "auto",  # auto: 行为链 monitor->驱动 monitor, protect->驱动 block
    "kernel_guard_anchor": True,
    "kernel_guard_builtin_rules": True,
    "kernel_guard_poll_interval": 0.2,
}
_ENABLED_KEY = "enabled"


class ApiDefenseManager:
    """主程序 API 主动防御管理器（可独立实例化并接入 Guard/Web API）。"""

    def __init__(self, policy: dict[str, Any] | None = None,
                 on_event: Callable[[dict[str, Any]], None] | None = None,
                 *, kernel_client_factory: Callable[[], Any] | None = None) -> None:
        self._lock = threading.RLock()
        self._guard = ApiBehaviorGuard()
        self._enabled = True
        self._on_event = on_event
        self._watcher: ThreatIntelWatcher | None = None
        self._kernel = KernelApiGuardService(client_factory=kernel_client_factory)
        self._kernel_enabled = True
        self._kernel_mode = "auto"
        self._kernel_anchor = True
        self._kernel_builtin_rules = True
        self._kernel_poll_interval = 0.2
        self._stats: dict[str, int] = {
            "events": 0, "ignored": 0, "invalid": 0, "findings": 0,
            "events_emitted": 0, "watcher_hits": 0, "callback_errors": 0,
            "kernel_events": 0, "kernel_invalid": 0, "kernel_findings": 0,
            "kernel_audit_events": 0,
        }
        self.configure(policy or {})

    # --------------------------------------------------------------- policy
    def configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        if patch is None:
            patch = {}
        if not isinstance(patch, dict):
            raise ValueError("API defense policy must be an object")
        guard_patch = {
            key: value for key, value in patch.items()
            if key != _ENABLED_KEY and key not in _KERNEL_POLICY_KEYS
        }
        unknown = sorted(set(guard_patch) - set(DEFAULT_API_DEFENSE_POLICY) - set(
            (self._guard.policy() or {}).keys()))
        if unknown:
            raise ValueError(f"unknown API defense policy keys: {unknown}")
        if _ENABLED_KEY in patch and not isinstance(patch[_ENABLED_KEY], bool):
            raise ValueError("enabled must be a boolean")
        for key in ("kernel_guard_enabled", "kernel_guard_anchor",
                    "kernel_guard_builtin_rules"):
            if key in patch and not isinstance(patch[key], bool):
                raise ValueError(f"{key} must be a boolean")
        kernel_mode = self._kernel_mode
        if "kernel_guard_mode" in patch:
            if not isinstance(patch["kernel_guard_mode"], str):
                raise ValueError("kernel_guard_mode must be auto, monitor or block")
            kernel_mode = patch["kernel_guard_mode"].strip().lower()
            if kernel_mode not in ("auto", "monitor", "block"):
                raise ValueError("kernel_guard_mode must be auto, monitor or block")
        kernel_interval = self._kernel_poll_interval
        if "kernel_guard_poll_interval" in patch:
            raw = patch["kernel_guard_poll_interval"]
            if isinstance(raw, bool) or not isinstance(raw, (int, float)):
                raise ValueError("kernel_guard_poll_interval must be a number")
            kernel_interval = float(raw)
            if not 0.05 <= kernel_interval <= 5.0:
                raise ValueError("kernel_guard_poll_interval must be in 0.05..5.0")
        # Validate atomically: ApiBehaviorGuard.configure validates before applying.
        builtin_toggled = "kernel_guard_builtin_rules" in patch
        self._guard.configure(guard_patch)
        with self._lock:
            if _ENABLED_KEY in patch:
                self._enabled = bool(patch[_ENABLED_KEY])
            if "kernel_guard_enabled" in patch:
                self._kernel_enabled = bool(patch["kernel_guard_enabled"])
            if "kernel_guard_anchor" in patch:
                self._kernel_anchor = bool(patch["kernel_guard_anchor"])
            if "kernel_guard_builtin_rules" in patch:
                self._kernel_builtin_rules = bool(patch["kernel_guard_builtin_rules"])
            self._kernel_mode = kernel_mode
            self._kernel_poll_interval = kernel_interval
            enabled = self._enabled and self._kernel_enabled
            use_builtin = bool(self._kernel_builtin_rules)
        self._sync_kernel_runtime(should_run=enabled)
        if builtin_toggled and enabled and (self._kernel.status().get("owned")
                                            or self._kernel.status().get("running")):
            self._kernel.set_use_builtin(use_builtin)
        return self.status()

    def _effective_kernel_mode(self) -> str:
        mode = self._kernel_mode
        if mode == "auto":
            guard_mode = str((self._guard.policy() or {}).get("mode") or "monitor")
            return "block" if guard_mode == "protect" else "monitor"
        return mode

    def _sync_kernel_runtime(self, *, should_run: bool) -> None:
        kernel_status = self._kernel.status()
        running = bool(kernel_status.get("running") or kernel_status.get("owned"))
        if not should_run:
            if running:
                self._kernel.stop()
            return
        if not running:
            return
        self._kernel.apply_mode(self._effective_kernel_mode())

    def refresh_kernel_rules(self, rules: list[dict[str, Any]] | None = None, *,
                             use_builtin: bool | None = None) -> dict[str, Any]:
        """Replace system-tenant (owner 0) rules only; partner tenant untouched."""
        with self._lock:
            if use_builtin is not None:
                self._kernel_builtin_rules = bool(use_builtin)
                effective_builtin = bool(use_builtin)
            elif rules is not None:
                self._kernel_builtin_rules = False
                effective_builtin = False
            else:
                effective_builtin = None
        return self._kernel.refresh_rules(rules, use_builtin=effective_builtin)

    def status(self) -> dict[str, Any]:
        with self._lock:
            watcher = self._watcher
            stats = dict(self._stats)
            enabled = self._enabled
            kernel_policy = {
                "enabled": bool(self._kernel_enabled),
                "mode": self._kernel_mode,
                "effective_mode": self._effective_kernel_mode(),
                "anchor": bool(self._kernel_anchor),
                "builtin_rules": bool(self._kernel_builtin_rules),
                "poll_interval": float(self._kernel_poll_interval),
            }
        return {
            "enabled": enabled,
            "schema": API_CALL_SCHEMA,
            "event": API_CALL_EVENT,
            "guard": self._guard.status(),
            "watcher": watcher.status() if watcher is not None else {"running": False},
            "kernel_guard": self._kernel.status(),
            "kernel_policy": kernel_policy,
            "stats": stats,
        }

    def reset(self) -> None:
        self._guard.reset()
        with self._lock:
            kernel_stats = {key: int(value) for key, value in self._stats.items()
                            if key.startswith("kernel_")}
            self._stats = {key: 0 for key in self._stats}
            self._stats.update(kernel_stats)

    # ------------------------------------------------------- kernel guard (direct)
    def start_kernel_guard(self) -> dict[str, Any]:
        """主程序直接启动 DreamAVApiGuard 系统租户（owner 0）。"""
        with self._lock:
            if not self._enabled or not self._kernel_enabled:
                return self._kernel.status()
            mode = self._effective_kernel_mode()
            anchor = bool(self._kernel_anchor)
            use_builtin = bool(self._kernel_builtin_rules)
            interval = float(self._kernel_poll_interval)
        self._kernel.start(
            mode=mode, anchor=anchor, use_builtin_rules=use_builtin,
            rules=None, poll_interval=interval, on_events=self._on_kernel_events,
            start_thread=True,
        )
        return self._kernel.status()

    def stop_kernel_guard(self) -> dict[str, Any]:
        return self._kernel.stop()

    def kernel_guard_status(self) -> dict[str, Any]:
        return self._kernel.status()

    def set_kernel_guard_mode(self, mode: str) -> dict[str, Any]:
        """Set explicit kernel driver mode (monitor/block) and persist in policy."""
        value = str(mode or "").strip().lower()
        if value not in ("auto", "monitor", "block"):
            raise ValueError("kernel_guard_mode must be auto, monitor or block")
        return self.configure({"kernel_guard_mode": value})

    def _on_kernel_events(self, events: list[dict[str, Any]]) -> None:
        for raw in events:
            self.ingest_kernel_event(raw)

    def ingest_kernel_event(self, raw: Any, *, now: float | None = None) -> dict[str, Any]:
        """Ingest one decoded DreamAVApiGuard event into behavior chain + audit log."""
        if not isinstance(raw, dict):
            with self._lock:
                self._stats["kernel_invalid"] += 1
            return {"ok": False, "error": "kernel API guard event must be an object",
                    "events": [], "audit": None, "assessment": None}
        with self._lock:
            self._stats["kernel_events"] += 1
            enabled = self._enabled
        if not enabled:
            with self._lock:
                self._stats["ignored"] += 1
            return {"ok": True, "enabled": False, "ignored": True,
                    "events": [], "audit": None, "assessment": None}
        api_raw = kernel_event_to_api_call(raw)
        if api_raw is None:
            with self._lock:
                self._stats["kernel_invalid"] += 1
            return {"ok": False, "error": "unsupported kernel API guard event type",
                    "events": [], "audit": None, "assessment": None}
        result = self.ingest_event(api_raw, now=now)
        audit = kernel_event_audit(raw)
        with self._lock:
            self._stats["kernel_findings"] += len(result.get("events") or [])
            self._stats["kernel_audit_events"] += 1
        self._emit(audit)
        return {"ok": bool(result.get("ok", True)), "audit": audit,
                "assessment": result.get("assessment"), "event": result.get("event"),
                "events": result.get("events") or [], "decision": result.get("decision") or {}}

    # ----------------------------------------------------------- ingestion
    def ingest_event(self, raw: Any, *, now: float | None = None) -> dict[str, Any]:
        """评估一条 ETW-TI / API 钩子事件并生成审计事件（不抛出输入异常）。"""
        with self._lock:
            self._stats["events"] += 1
            enabled = self._enabled
        if not enabled:
            with self._lock:
                self._stats["ignored"] += 1
            return {"ok": True, "enabled": False, "ignored": True,
                    "assessment": None, "event": None, "events": [],
                    "decision": {"action": "allow", "block": False,
                                 "terminate": False, "matched": False}}
        assessment = self._guard.ingest(raw, now=now)
        if not assessment.get("ok"):
            with self._lock:
                self._stats["invalid"] += 1
            return {"ok": False, "enabled": True, "ignored": False,
                    "error": str(assessment.get("error") or "invalid API event"),
                    "assessment": assessment, "event": None, "events": [],
                    "decision": assessment.get("decision")}
        findings = list(assessment.get("findings") or [])
        events: list[dict[str, Any]] = []
        for finding in findings:
            event = self._guard.event_for(assessment, finding)
            if event is not None:
                events.append(event)
        with self._lock:
            self._stats["findings"] += len(findings)
            self._stats["events_emitted"] += len(events)
        if findings:
            for event in events:
                self._emit(event)
        return {
            "ok": True,
            "enabled": True,
            "ignored": False,
            "assessment": assessment,
            "event": events[0] if events else None,
            "events": events,
            "decision": assessment.get("decision") or {},
        }

    # 语义别名：调用前同步 API 钩子应传 synchronous=True 并读取 decision.block。
    def handle_api_call(self, raw: Any, *, now: float | None = None) -> dict[str, Any]:
        if isinstance(raw, dict) and "synchronous" not in raw:
            raw = {**raw, "synchronous": True}
        return self.ingest_event(raw, now=now)

    def _emit(self, event: dict[str, Any]) -> None:
        callback = self._on_event
        if callback is None:
            return
        try:
            callback(event)
        except Exception:  # noqa: BLE001 - 单条审计回调失败不能中断检测
            with self._lock:
                self._stats["callback_errors"] += 1

    # ------------------------------------------------------ ETW-TI watcher
    def start_watcher(self, *, sidecar_factory: Callable[..., Any] | None = None
                      ) -> bool:
        """启动 ETW-TI 常驻消费者；旧系统/无 sidecar 时返回 False 并暴露错误。"""
        with self._lock:
            watcher = self._watcher
            if watcher is None:
                watcher = ThreatIntelWatcher(
                    self._on_watcher_hit,
                    sidecar_factory=sidecar_factory,
                )
                self._watcher = watcher
        return watcher.start()

    def stop_watcher(self, timeout: float = 3.0) -> None:
        with self._lock:
            watcher = self._watcher
            self._watcher = None
        if watcher is not None:
            watcher.stop(timeout=timeout)

    def _on_watcher_hit(self, hit: dict[str, Any]) -> None:
        with self._lock:
            self._stats["watcher_hits"] += 1
        self.ingest_event(hit)


__all__ = ["ApiDefenseManager", "DEFAULT_API_DEFENSE_POLICY"]