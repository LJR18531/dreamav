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

import fnmatch
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from ..api_guard import (
    API_CALL_EVENT,
    API_CALL_SCHEMA,
    DETECTORS,
    ApiBehaviorGuard,
)
from . import api_rulepack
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
_LOCAL_POLICY_KEYS = ("builtin_api_rules",)
_RULE_COOLDOWN_MAX_ENTRIES = 8192
_RULE_EVALUABLE_OPERATIONS = frozenset({
    "hook", "process_create", "registry_set", "service", "token_use",
    "pipe_open", "pipe_create", "registry_delete", "driver_load",
    "file_delete", "file_move", "device_open", "device_control",
    "network_download", "network_connect", "module_load",
    "defense_evasion", "driver_unload", "dpapi_decrypt", "section",
})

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
    # 主程序侧内置 API 行为规则包（dreamav.api.*），默认开启；不进入合作加载器。
    "builtin_api_rules": True,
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
        self._builtin_rules = True
        self._rule_last_alert: OrderedDict[tuple[int, int, int, str], float] = OrderedDict()
        self._rule_counts: dict[str, int] = {}
        self._stats: dict[str, int] = {
            "events": 0, "ignored": 0, "invalid": 0, "findings": 0,
            "events_emitted": 0, "watcher_hits": 0, "callback_errors": 0,
            "kernel_events": 0, "kernel_invalid": 0, "kernel_findings": 0,
            "kernel_audit_events": 0,
            "rule_matches": 0, "rule_findings": 0, "rule_suppressed_cooldown": 0,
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
            and key not in _LOCAL_POLICY_KEYS
        }
        unknown = sorted(set(guard_patch) - set(DEFAULT_API_DEFENSE_POLICY) - set(
            (self._guard.policy() or {}).keys()))
        if unknown:
            raise ValueError(f"unknown API defense policy keys: {unknown}")
        if _ENABLED_KEY in patch and not isinstance(patch[_ENABLED_KEY], bool):
            raise ValueError("enabled must be a boolean")
        if "builtin_api_rules" in patch and not isinstance(patch["builtin_api_rules"], bool):
            raise ValueError("builtin_api_rules must be a boolean")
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
            if "builtin_api_rules" in patch:
                self._builtin_rules = bool(patch["builtin_api_rules"])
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
            builtin_rules = bool(self._builtin_rules)
            rule_counts = dict(self._rule_counts)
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
            "builtin_api_rules": builtin_rules,
            "api_rules": {
                "enabled": builtin_rules,
                "version": api_rulepack.API_RULEPACK_VERSION,
                "namespace": api_rulepack.API_RULEPACK_NAMESPACE,
                "count": len(api_rulepack.BUILTIN_API_RULES),
                "stats": {
                    "matches": int(stats.get("rule_matches") or 0),
                    "findings": int(stats.get("rule_findings") or 0),
                    "suppressed_cooldown": int(stats.get("rule_suppressed_cooldown") or 0),
                    "rule_counts": rule_counts,
                },
            },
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
            self._rule_last_alert.clear()
            self._rule_counts.clear()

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
    @staticmethod
    def _rule_in_scope(context: dict[str, Any], policy: dict[str, Any]) -> bool:
        api = context.get("api") if isinstance(context.get("api"), dict) else {}
        obj = context.get("object") if isinstance(context.get("object"), dict) else {}
        subject = context.get("subject") if isinstance(context.get("subject"), dict) else {}
        operation = str(api.get("operation") or "")
        if operation == "local":
            return False
        if not obj.get("remote") and operation not in _RULE_EVALUABLE_OPERATIONS:
            return False
        try:
            pid = int(subject.get("pid") or 0)
        except (TypeError, ValueError):
            pid = 0
        allow_pids: set[int] = set()
        for item in policy.get("allow_pids") or []:
            try:
                allow_pids.add(int(item))
            except (TypeError, ValueError):
                continue
        if pid in allow_pids:
            return False
        if subject.get("kernel_caller") and not policy.get("allow_kernel_callers"):
            return False
        image = str(subject.get("image") or "").strip().replace("/", "\\").lower()
        # 调用方镜像未知的 ETW-TI 事件仅由行为链检测器处理，规则层不重复告警。
        if not image:
            return False
        for pattern in policy.get("allow_images") or []:
            normalized = str(pattern).replace("/", "\\").lower()
            if fnmatch.fnmatchcase(image, normalized):
                return False
        return True

    def _collect_rule_findings(self, context: dict[str, Any], current: float,
                               policy: dict[str, Any]) -> list[dict[str, Any]]:
        matches = api_rulepack.evaluate_builtin_api_rules(context)
        if not matches:
            return []
        with self._lock:
            self._stats["rule_matches"] += len(matches)
        subject = context.get("subject") if isinstance(context.get("subject"), dict) else {}
        obj = context.get("object") if isinstance(context.get("object"), dict) else {}
        try:
            actor_pid = int(subject.get("pid") or 0)
            create_time = int(subject.get("create_time") or 0)
            target_pid = int(obj.get("target_pid") or 0)
        except (TypeError, ValueError):
            actor_pid, create_time, target_pid = 0, 0, 0
        cooldown = float(policy.get("cooldown_s") or 0.0)
        findings: list[dict[str, Any]] = []
        for match in matches:
            rule_id = str(match.get("rule_id") or "")
            if not rule_id:
                continue
            key = (actor_pid, create_time, target_pid, rule_id)
            with self._lock:
                last = self._rule_last_alert.get(key)
                if last is not None and cooldown > 0 and current - last < cooldown:
                    self._stats["rule_suppressed_cooldown"] += 1
                    continue
                self._rule_last_alert[key] = current
                self._rule_last_alert.move_to_end(key)
                while len(self._rule_last_alert) > _RULE_COOLDOWN_MAX_ENTRIES:
                    self._rule_last_alert.popitem(last=False)
            title = str(match.get("title") or rule_id)
            description = str(match.get("description") or "")
            findings.append({
                "detector": rule_id,
                "severity": str(match.get("severity") or "high"),
                "score": float(match.get("score") or 0.0),
                "title": title,
                "reason": f"[{rule_id}] {title}：{description}" if description else
                          f"[{rule_id}] {title}",
                "rule_id": rule_id,
                "rule_title": title,
                "enforcement": str(match.get("enforcement") or "alert"),
                "category": str(match.get("category") or ""),
                "mitre": list(match.get("mitre") or []),
                "source": "builtin_api_rules",
            })
        return findings

    @staticmethod
    def _rule_decision(rule_findings: list[dict[str, Any]], context: dict[str, Any],
                       policy: dict[str, Any]) -> dict[str, Any]:
        top = rule_findings[0]
        acting = top
        mode = str(policy.get("mode") or "monitor")
        auto_terminate = bool(policy.get("auto_terminate"))
        obj = context.get("object") if isinstance(context.get("object"), dict) else {}
        synchronous = bool(obj.get("synchronous"))
        action = "alert"
        if mode == "protect":
            blockable = [row for row in rule_findings
                         if str(row.get("enforcement") or "") in ("block", "terminate")]
            if synchronous and blockable:
                action = "block"
                acting = blockable[0]
            elif not synchronous and auto_terminate:
                critical_blockable = [row for row in blockable
                                      if str(row.get("severity") or "") == "critical"]
                if critical_blockable:
                    action = "terminate"
                    acting = critical_blockable[0]
        return {
            "action": action,
            "detector": str(acting.get("detector") or ""),
            "severity": str(acting.get("severity") or "high"),
            "reason": str(acting.get("reason") or ""),
            "block": action == "block",
            "terminate": action == "terminate",
            "enforce": mode == "protect",
            "matched": True,
            "rule_id": str(acting.get("rule_id") or ""),
            "rule_enforcement": str(acting.get("enforcement") or "alert"),
        }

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
        current = time.monotonic() if now is None else float(now)
        assessment = self._guard.ingest(raw, now=current)
        if not assessment.get("ok"):
            with self._lock:
                self._stats["invalid"] += 1
            return {"ok": False, "enabled": True, "ignored": False,
                    "error": str(assessment.get("error") or "invalid API event"),
                    "assessment": assessment, "event": None, "events": [],
                    "decision": assessment.get("decision")}
        findings = list(assessment.get("findings") or [])
        context = assessment.get("event")
        with self._lock:
            builtin_rules = self._builtin_rules
        policy: dict[str, Any] | None = None
        if (builtin_rules and not findings and not assessment.get("deduplicated")
                and isinstance(context, dict)):
            policy = self._guard.policy()
            if self._rule_in_scope(context, policy):
                rule_findings = self._collect_rule_findings(context, current, policy)
                if rule_findings:
                    findings = findings + rule_findings
                    decision = self._rule_decision(rule_findings, context, policy)
                    assessment = {**assessment, "findings": findings, "decision": decision}
        events: list[dict[str, Any]] = []
        for finding in findings:
            event = self._guard.event_for(assessment, finding)
            if event is None:
                continue
            if finding.get("source") == "builtin_api_rules":
                obj = event.setdefault("object", {})
                obj["rule_id"] = str(finding.get("rule_id") or "")
                obj["rule_title"] = str(finding.get("rule_title") or "")
                obj["rule_category"] = str(finding.get("category") or "")
                obj["rule_enforcement"] = str(finding.get("enforcement") or "alert")
                obj["rule_score"] = float(finding.get("score") or 0.0)
                obj["rule_mitre"] = list(finding.get("mitre") or [])
                labels = list(event.get("labels") or [])
                labels.append(("rule:" + str(finding.get("rule_id") or ""))[:64])
                labels.append("dreamav-api-rulepack")
                event["labels"] = labels[:32]
            events.append(event)
        rule_emitted = [row for row in findings
                        if row.get("source") == "builtin_api_rules"]
        with self._lock:
            self._stats["findings"] += len(findings)
            self._stats["events_emitted"] += len(events)
            if rule_emitted:
                self._stats["rule_findings"] += len(rule_emitted)
                for row in rule_emitted:
                    rule_id = str(row.get("rule_id") or "")
                    if rule_id:
                        self._rule_counts[rule_id] = self._rule_counts.get(rule_id, 0) + 1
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