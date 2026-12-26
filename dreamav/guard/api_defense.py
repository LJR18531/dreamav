"""DreamAV 主程序侧 API 级主动防御（ETW-TI 行为链 + 可选 API 钩子上报）。

与 ``dreamav.api_guard`` 的分工：

* ``ApiBehaviorGuard`` 提供无策略倾向的 API 行为链状态机；
* 本模块为 DreamAV 主程序提供内置检测策略、默认监控模式、ETW-TI 消费者托管
  与 ``dreamav.event.v1`` 审计事件输出。

真实拦截边界：ETW-TI 事件在 API 调用完成后到达，只能告警/事后处置；只有
``synchronous=True`` 的 API 钩子/合作方监控在调用前拿到 ``decision.action``
后才能拒绝调用。本模块不会假装 ETW-TI 能做到调用前阻断。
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
from .threat_intel import ThreatIntelWatcher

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
}
_ENABLED_KEY = "enabled"


class ApiDefenseManager:
    """主程序 API 主动防御管理器（可独立实例化并接入 Guard/Web API）。"""

    def __init__(self, policy: dict[str, Any] | None = None,
                 on_event: Callable[[dict[str, Any]], None] | None = None) -> None:
        self._lock = threading.RLock()
        self._guard = ApiBehaviorGuard()
        self._enabled = True
        self._on_event = on_event
        self._watcher: ThreatIntelWatcher | None = None
        self._stats: dict[str, int] = {
            "events": 0, "ignored": 0, "invalid": 0, "findings": 0,
            "events_emitted": 0, "watcher_hits": 0, "callback_errors": 0,
        }
        self.configure(policy or {})

    # --------------------------------------------------------------- policy
    def configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        if patch is None:
            patch = {}
        if not isinstance(patch, dict):
            raise ValueError("API defense policy must be an object")
        guard_patch = {key: value for key, value in patch.items() if key != _ENABLED_KEY}
        unknown = sorted(set(guard_patch) - set(DEFAULT_API_DEFENSE_POLICY) - set(
            (self._guard.policy() or {}).keys()))
        if unknown:
            raise ValueError(f"unknown API defense policy keys: {unknown}")
        if _ENABLED_KEY in patch and not isinstance(patch[_ENABLED_KEY], bool):
            raise ValueError("enabled must be a boolean")
        # Validate atomically: ApiBehaviorGuard.configure validates before applying.
        self._guard.configure(guard_patch)
        if _ENABLED_KEY in patch:
            with self._lock:
                self._enabled = bool(patch[_ENABLED_KEY])
        return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            watcher = self._watcher
            stats = dict(self._stats)
            enabled = self._enabled
        return {
            "enabled": enabled,
            "schema": API_CALL_SCHEMA,
            "event": API_CALL_EVENT,
            "guard": self._guard.status(),
            "watcher": watcher.status() if watcher is not None else {"running": False},
            "stats": stats,
        }

    def reset(self) -> None:
        self._guard.reset()
        with self._lock:
            self._stats = {key: 0 for key in self._stats}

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