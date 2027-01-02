"""Privileged request handler behind the DreamAV Partner Loader pipe."""
from __future__ import annotations

import copy
import json
import math
import os
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..api_guard import ApiEventError, normalize_api_call
from ..ipc import protocol as p
from .api_guard import PartnerApiGuard
from .backend import (BackendError, MockBackend, normalize_api_guard_event,
                      normalize_arp_event, normalize_boot_guard_event)
from .config import Peer, PeerRegistry
from .drivers import MockDriverGateway, RealDriverGateway
from .engine import (ENFORCEMENT_STRENGTH, RESERVED_RULE_PREFIX, VelocityEngine,
                     evaluate_rule, evaluate_rule_detail, extract_kernel_block_hints,
                     rule_enforcement, rule_enabled, rule_priority,
                     strongest_enforcement, validate_event_context,
                     validate_rule_for_loader)
from .features import (FileProtectManager, MockFileProtectAdapter, MockNetworkAdapter,
                       NetworkPolicyManager, RealFileProtectAdapter, RealNetworkAdapter)
from .protect import MAX_PROTECTED_PROCESSES, ProcessProtectionManager
from .rules import RuleStore, RuleStoreError
from .templates import TEMPLATE_SCHEMA, instantiate_template, list_templates
from .wesp_runtime import wesp_os_warning, wesp_platform_summary

LOADER_VERSION = "1.6.0"
ALERT_QUEUE_LIMIT = 512
MAX_EVENT_CATEGORIES = set(p.EVENT_CATEGORIES)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _severity_rank(value: str) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(value, 0)


_ALERT_RESERVED_OBJECT_KEYS = {
    "matched_rules", "enforcement", "action_result", "source_event", "event_data",
}


def _sanitize_event_data(raw: Any) -> dict[str, Any]:
    """Keep small scalar/list details from the source event in partner alerts."""
    if not isinstance(raw, dict):
        return {}
    data: dict[str, Any] = {}
    for key, value in list(raw.items())[:32]:
        if not isinstance(key, str) or len(key) > 64 or key in _ALERT_RESERVED_OBJECT_KEYS:
            continue
        if isinstance(value, bool) or value is None:
            data[key] = value
        elif isinstance(value, int):
            data[key] = value
        elif isinstance(value, float):
            if math.isfinite(value):
                data[key] = value
        elif isinstance(value, str):
            data[key] = value[:512]
        elif isinstance(value, list) and len(value) <= 32 \
                and all(isinstance(item, str) for item in value):
            data[key] = [item[:128] for item in value]
    return data


def _parse_int(value: Any, name: str, *, minimum: int = 0, maximum: int = 0xFFFFFFFF) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              f"{name} must be an integer in {minimum}..{maximum}")
    return value


class LoaderService:
    """Process-wide loader state; safe for concurrent pipe connections."""

    def __init__(self, registry: PeerRegistry, rule_store: RuleStore, backend: Any,
                 *, audit_path: str | os.PathLike[str] | None = None,
                 alert_queue_limit: int = ALERT_QUEUE_LIMIT,
                 feature_dir: str | os.PathLike[str] | None = None,
                 builtin_policy_path: str | os.PathLike[str] | None = None,
                 builtin_policy: dict[str, Any] | None = None,
                 file_adapter: Any = None, network_adapter: Any = None,
                 protection_manager: Any = None, driver_gateway: Any = None) -> None:
        if builtin_policy not in (None, False) or builtin_policy_path not in (None, ""):
            raise ValueError("built-in policies are not supported; author partner rules instead")
        self.registry = registry
        self.rules = rule_store
        self.backend = backend
        self.alert_queue_limit = int(alert_queue_limit)
        self._lock = threading.RLock()
        self._audit_path = Path(audit_path) if audit_path else None
        self._audit_lock = threading.Lock()
        self._audit_dir_ready = False
        self._events: dict[str, deque[tuple[int, dict[str, Any]]]] = {}
        self._next_seq: dict[str, int] = {}
        self._acked: dict[str, int] = {}
        self._applied_process: set[str] = set()
        self._applied_registry: set[tuple[str, bool]] = set()
        self._published_ids: deque[str] = deque(maxlen=2048)
        self._published_set: set[str] = set()
        self._api_guard = PartnerApiGuard()
        self._last_poll: dict[str, Any] = {"ok": None, "processed": 0, "error": ""}
        self._last_guard_poll: dict[str, Any] = {
            "ok": None, "processed": 0, "error": "", "boot_guard": {}, "arp": {},
        }
        self._background_thread: threading.Thread | None = None
        self._background_stop = threading.Event()
        self._background_interval = 0.05
        self._background_last: dict[str, Any] = {"ok": None, "processed": 0, "error": ""}
        self._shutdown_event = threading.Event()
        self._shutdown_response_sent = threading.Event()
        self._shutdown_request: dict[str, Any] | None = None
        # The partner loader ships zero built-in rules.  All event rules come
        # from peer-owned rule stores; the reserved namespace is only a guard.
        self._builtin_rules: tuple[dict[str, Any], ...] = ()
        self._builtin_enabled_rules: tuple[dict[str, Any], ...] = ()
        self._builtin_rules_by_event: dict[str, tuple[dict[str, Any], ...]] = {}
        self._velocity = VelocityEngine()
        self._self_protection_activated = False
        self._loader_self_pid: int | None = None
        self._loader_self_ppl = False
        self._closed = False

        self.feature_dir = Path(feature_dir) if feature_dir is not None else \
            (Path(rule_store.directory).parent / "features")
        # No implicit on-disk builtin_policy.json is read anymore.  Partners
        # declare file/network/per-process policies explicitly through the
        # feature APIs, so there is no hidden built-in policy layer.
        self.builtin_policy_document = {
            "schema": "dreamav.partner.builtin.v1", "enabled": False,
            "file_protect": {"enabled": False, "items": []},
            "network": {"enabled": False, "policy": None},
            "protected_processes": [],
        }
        self._builtin_protection_specs: list[dict[str, Any]] = []
        is_mock = isinstance(backend, MockBackend)
        self._wesp_summary = wesp_platform_summary(mock=is_mock)
        _wesp_warning = wesp_os_warning(self._wesp_summary)
        self._wesp_warnings = [_wesp_warning] if _wesp_warning else []
        self.protection = protection_manager or ProcessProtectionManager(
            backend, self.feature_dir / "protection.json")
        self.file_protect = FileProtectManager(
            self.feature_dir,
            file_adapter if file_adapter is not None else (
                MockFileProtectAdapter() if is_mock else RealFileProtectAdapter()),
            builtin_section=None)
        self.network = NetworkPolicyManager(
            self.feature_dir,
            network_adapter if network_adapter is not None else (
                MockNetworkAdapter() if is_mock else RealNetworkAdapter(
                    self.feature_dir / "network_control.json")),
            builtin_section=None)
        self.drivers = driver_gateway or (
            MockDriverGateway(backend) if is_mock else RealDriverGateway(backend))
        attach = getattr(self.drivers, "attach_service", None)
        if callable(attach):
            attach(self)

    # ------------------------------------------------------------- shutdown
    @property
    def shutdown_event(self) -> threading.Event:
        """Set when an authorized peer has accepted a ``system.shutdown`` request."""
        return self._shutdown_event

    @property
    def shutdown_requested(self) -> bool:
        return self._shutdown_event.is_set()

    @property
    def shutdown_request(self) -> dict[str, Any] | None:
        request = self._shutdown_request
        return copy.deepcopy(request) if request is not None else None

    def note_shutdown_response_sent(self) -> None:
        """Called by the session loop after the shutdown response was flushed."""
        self._shutdown_response_sent.set()

    def wait_shutdown_response(self, timeout: float = 0.5) -> bool:
        return self._shutdown_response_sent.wait(timeout=max(0.0, float(timeout)))

    # ------------------------------------------------------------------ audit
    def _audit(self, peer_id: str, method: str, outcome: str, **details: Any) -> None:
        if self._audit_path is None:
            return
        row = {"ts": _utc_now(), "peer_id": peer_id, "method": method,
               "outcome": outcome, **details}
        try:
            line = json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
            payload = line.encode("utf-8")
            with self._audit_lock:
                if not self._audit_dir_ready:
                    self._audit_path.parent.mkdir(parents=True, exist_ok=True)
                    self._audit_dir_ready = True
                fd = os.open(self._audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                             0o600)
                try:
                    os.write(fd, payload)
                finally:
                    os.close(fd)
        except OSError:
            # Directory may have been removed externally; retry mkdir next time.
            self._audit_dir_ready = False

    # ------------------------------------------------------------- permissions
    def _require_permission(self, peer: Peer, permission: str) -> None:
        if not peer.enabled:
            raise p.ProtocolError(p.ERR_FORBIDDEN, "peer is disabled")
        if permission and not peer.has(permission):
            raise p.ProtocolError(p.ERR_FORBIDDEN, f"missing permission: {permission}",
                                  details={"required_permission": permission})

    @staticmethod
    def _check_rule_write_permission(peer: Peer, rule: dict[str, Any]) -> None:
        enforcement = rule_enforcement(rule)
        if enforcement in ("block", "terminate") and not peer.has("response.request"):
            raise p.ProtocolError(
                p.ERR_FORBIDDEN,
                "active enforcement requires response.request permission",
                details={"required_permission": "response.request",
                         "enforcement": enforcement})

    # ------------------------------------------------------------- event queue
    def _queue_event_locked(self, peer_id: str, event: dict[str, Any]) -> int:
        seq = self._next_seq.get(peer_id, 1)
        self._next_seq[peer_id] = seq + 1
        queue = self._events.get(peer_id)
        if queue is None:
            queue = deque(maxlen=max(1, self.alert_queue_limit))
            self._events[peer_id] = queue
        p.validate_event(event)
        queue.append((seq, event))
        return seq

    def _make_alert_event(self, peer: Peer, context: dict[str, Any],
                          matches: list[dict[str, Any]], enforcement: str,
                          action: str, action_result: dict[str, Any]) -> dict[str, Any]:
        severity = max((str(rule.get("severity") or "medium") for rule in matches),
                       key=_severity_rank, default="medium")
        verdict = {"critical": "malicious", "high": "suspicious",
                   "medium": "suspicious", "low": "info", "info": "info"}.get(severity, "suspicious")
        category = str(context.get("category") or "system")
        if category not in MAX_EVENT_CATEGORIES:
            category = "system"
        top_rule = sorted(matches, key=lambda item: (
            ENFORCEMENT_STRENGTH.get(rule_enforcement(item), 0),
            _severity_rank(str(item.get("severity") or "medium")),
            rule_priority(item)), reverse=True)[0]
        labels = [str(item) for item in (context.get("labels") or [])
                  if isinstance(item, str)][:24]
        labels.extend([f"partner:{peer.peer_id}", f"rule:{top_rule.get('id', '')}",
                       f"enforcement:{enforcement}", "dreamav-partner-loader"])
        if str(context.get("source") or "").lower() == "wesp":
            labels.append("source:wesp")
        subject = dict(context.get("subject") or {})
        obj = dict(context.get("object") or {})
        event_data = _sanitize_event_data(context.get("object"))
        if event_data:
            obj["event_data"] = event_data
        obj["matched_rules"] = [str(rule.get("id") or "") for rule in matches]
        obj["enforcement"] = enforcement
        obj["action_result"] = action_result
        obj["source_event"] = str(context.get("event") or "")
        event = {
            "schema": "dreamav.event.v1",
            "event_id": f"loader:{uuid.uuid4()}",
            "ts": _utc_now(),
            "source": f"dreamav-partner-loader/{peer.peer_id}",
            "category": category,
            "action": action,
            "severity": severity if severity in p.SEVERITIES else "medium",
            "verdict": verdict if verdict in p.VERDICTS else "suspicious",
            "subject": subject,
            "object": obj,
            "labels": labels[:32],
        }
        return p.validate_event(event)

    def _terminate_refusal_reason(self, pid: int) -> str:
        """Return why an active response must not terminate ``pid`` (empty = allowed)."""
        if pid <= 4 or pid in (os.getpid(), self._loader_self_pid):
            return "refusing to terminate protected/system pid"
        for entry in self.protection.snapshot():
            if not isinstance(entry, dict):
                continue
            try:
                protected_pid = int(entry.get("process_id", 0))
            except (TypeError, ValueError):
                continue
            if protected_pid == pid:
                owner = entry.get("owner_kind") or entry.get("owner") or ""
                return f"refusing to terminate a declared protected process ({owner})"
        return ""

    def _decide_action_locked(self, context: dict[str, Any], enforcement: str,
                              response_cache: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        if enforcement not in ("block", "terminate"):
            return ("recorded" if enforcement == "record" else "alerted"), {}
        cached = response_cache.get("decision")
        if cached is not None:
            return cached[0], dict(cached[1])
        current_action = str(context.get("action") or "").lower()
        if current_action == "blocked":
            result = ("blocked", {"ok": True, "blocked": True,
                                  "enforced_by": "kernel_driver"})
        elif context.get("event") == "api_call":
            obj = context.get("object") or {}
            subject = context.get("subject") or {}
            synchronous = bool(obj.get("synchronous"))
            if self._api_guard.mode != "protect":
                result = ("alerted", {"ok": False, "reason": "api_guard_monitor_mode",
                                      "requested_enforcement": enforcement})
            elif enforcement == "block":
                if synchronous:
                    result = ("block_requested", {
                        "ok": True, "block": True, "enforced_by": "api_guard_caller",
                        "note": "synchronous API hook must fail the call when block=true"})
                else:
                    result = ("alerted", {
                        "ok": False, "block": False,
                        "reason": "post_call_event_cannot_block",
                        "note": "API guard post-call telemetry cannot undo a completed call"})
            else:  # terminate the API caller (never the victim target)
                pid = int(subject.get("pid") or 0)
                refusal = self._terminate_refusal_reason(pid)
                if refusal:
                    result = ("action_failed", {"ok": False, "terminated": False,
                                                "process_id": pid, "error": refusal})
                else:
                    create_time = int(subject.get("create_time") or 0)
                    try:
                        output = self.backend.terminate_process(pid, create_time=create_time)
                    except BackendError as exc:
                        output = {"ok": False, "terminated": False, "error": str(exc)}
                    action_result = dict(output) if isinstance(output, dict) else {}
                    action_result.setdefault("process_id", pid)
                    action = "terminated" if action_result.get("terminated") else "action_failed"
                    result = (action, action_result)
        elif context.get("category") == "process" \
                and context.get("event") == "process_create":
            pid = int((context.get("subject") or {}).get("pid") or 0)
            refusal = self._terminate_refusal_reason(pid)
            if not refusal:
                create_time = int((context.get("subject") or {}).get("create_time") or 0)
                try:
                    output = self.backend.terminate_process(pid, create_time=create_time)
                except BackendError as exc:
                    output = {"ok": False, "terminated": False, "error": str(exc)}
                action_result = dict(output)
                action = "terminated" if output.get("terminated") else "action_failed"
            else:
                action_result = {"ok": False, "terminated": False,
                                 "process_id": pid, "error": refusal}
                action = "action_failed"
            result = (action, action_result)
        elif context.get("category") == "registry":
            result = ("block_requested", {
                "ok": True, "note": "registry rule synced to driver list; "
                                    "observed write cannot be rolled back by loader"})
        else:
            result = ("alerted", {"ok": False,
                                  "note": "no active response primitive for event"})
        response_cache["decision"] = (result[0], copy.deepcopy(result[1]))
        return result[0], dict(result[1])

    def _process_context_locked(self, context: dict[str, Any],
                                response_cache: dict[str, Any] | None = None) -> None:
        if not isinstance(context, dict) or not isinstance(context.get("event"), str):
            return
        cache = response_cache if response_cache is not None else {}
        event_name = str(context.get("event") or "")
        now = time.monotonic()
        enabled_peers = [peer for peer in self.registry.all() if peer.enabled]
        if not enabled_peers:
            return
        for peer in enabled_peers:
            try:
                rules = self.rules.enabled_rules_by_event(peer.peer_id).get(event_name, ())
            except RuleStoreError:
                rules = ()
            own_matches = [rule for rule in rules
                           if evaluate_rule(rule, context, velocity=self._velocity,
                                            scope=peer.peer_id, now=now)]
            own_eff = strongest_enforcement(own_matches) if own_matches else None
            if own_eff in ("block", "terminate") and not peer.has("response.request"):
                # A revoked response.request permission must immediately stop
                # active enforcement even though the rule file still exists.
                own_eff = "alert"
            if not own_matches:
                continue
            enforcement = own_eff or "record"
            action, action_result = self._decide_action_locked(context, enforcement, cache)
            event = self._make_alert_event(peer, context, own_matches, enforcement,
                                           action, action_result)
            self._queue_event_locked(peer.peer_id, event)
            self._audit(peer.peer_id, "event.matched", "ok",
                        rule_ids=[rule.get("id") for rule in own_matches],
                        action=action, enforcement=enforcement)

    def _evaluate_guard_payload_locked(self, payload: Any, normalizer: Any) -> int:
        """Normalize driver guard events and route them through partner rules."""
        events = payload.get("events") if isinstance(payload, dict) else None
        if not isinstance(events, list):
            return 0
        evaluated = 0
        for raw_event in events:
            context = normalizer(raw_event)
            if context is not None:
                self._process_context_locked(context, response_cache={})
                evaluated += 1
        return evaluated

    def _poll_guard_events_locked(self, limit: int = 128) -> dict[str, Any]:
        """Drain BootGuard, DreamAVArp and DreamAVApiGuard event rings in the background poller.

        Missing/unavailable drivers are reported in the returned status but never
        abort legacy kernel event polling or kill the background thread.  An
        absent optional DreamAVApiGuard driver is reported as ``available=false``
        instead of failing the whole poll.
        """
        window = max(1, min(int(limit), 128))
        report: dict[str, Any] = {"ok": True, "processed": 0, "error": "",
                                  "boot_guard": {}, "arp": {}, "api_guard": {}}
        for key, driver, action, normalizer in (
            ("boot_guard", "kernel", "boot_guard_events", normalize_boot_guard_event),
            ("arp", "arp", "events", normalize_arp_event),
            ("api_guard", "api_guard", "events", normalize_api_guard_event),
        ):
            try:
                # DreamAVApiGuard 1.2.0 exposes 64-event rings per tenant; the
                # partner gateway rejects limits >64 as invalid params.
                request_limit = min(window, 64) if key == "api_guard" else window
                wrapper = self.drivers.invoke(driver, action, {"limit": request_limit}, peer=None)
            except p.ProtocolError as exc:
                if key == "api_guard" and exc.code == p.ERR_BACKEND_UNAVAILABLE:
                    report[key] = {"ok": True, "processed": 0, "available": False,
                                   "error": ""}
                    continue
                message = exc.message[:240]
                report[key] = {"ok": False, "processed": 0, "error": message}
                report["ok"] = False
                if not report["error"]:
                    report["error"] = f"{key}: {message}"
                continue
            except Exception as exc:  # noqa: BLE001 - optional driver guard poll
                message = f"{type(exc).__name__}: {exc}"[:240]
                report[key] = {"ok": False, "processed": 0, "error": message}
                report["ok"] = False
                if not report["error"]:
                    report["error"] = f"{key}: {message}"
                continue
            payload = wrapper.get("result") if isinstance(wrapper, dict) else None
            if not isinstance(payload, dict) or payload.get("ok") is False:
                error = ""
                if isinstance(payload, dict):
                    error = str(payload.get("error") or "")[:240]
                report[key] = {"ok": False, "processed": 0,
                               "error": error or "driver returned no payload"}
                report["ok"] = False
                if not report["error"]:
                    report["error"] = f"{key}: {report[key]['error']}"
                continue
            evaluated = self._evaluate_guard_payload_locked(payload, normalizer)
            report[key] = {"ok": True, "processed": evaluated, "error": ""}
            if key == "api_guard":
                report[key]["available"] = True
            report["processed"] += evaluated
        return report

    def _poll_backend_locked(self, limit: int = 256) -> dict[str, Any]:
        try:
            raw_events = self.backend.drain_events(int(limit))
        except BackendError as exc:
            self._last_poll = {"ok": False, "processed": 0, "error": str(exc)}
            return dict(self._last_poll)
        legacy_processed = 0
        for context in raw_events or []:
            if isinstance(context, dict):
                self._process_context_locked(context, response_cache={})
                legacy_processed += 1
        self._last_guard_poll = self._poll_guard_events_locked(128)
        self._last_poll = {"ok": True, "processed": legacy_processed, "error": ""}
        return dict(self._last_poll)

    # --------------------------------------------------------------- backend sync
    def _sync_backend_locked(self) -> dict[str, Any]:
        report: dict[str, Any] = {
            "applied": [], "already_applied": [], "skipped": [], "errors": [],
            "note": "kernel block lists are additive; deleting a rule does not "
                    "remove earlier driver entries (restart the driver or clear "
                    "lists administratively to rebuild from scratch)",
        }
        for peer in self.registry.all():
            if not peer.enabled:
                continue
            try:
                rules = self.rules.enabled_rules(peer.peer_id)
            except RuleStoreError as exc:
                report["errors"].append({"peer_id": peer.peer_id, "error": str(exc)})
                continue
            for rule in rules:
                enforcement = rule_enforcement(rule)
                if enforcement not in ("block", "terminate"):
                    continue
                hints = extract_kernel_block_hints(rule)
                if not hints:
                    report["skipped"].append({
                        "peer_id": peer.peer_id, "rule_id": rule.get("id"),
                        "reason": "no deterministic kernel primitive; rule runs in user mode",
                    })
                    continue
                for hint in hints:
                    try:
                        if hint["type"] == "process":
                            path = os.path.abspath(os.path.expandvars(str(hint["path"])))
                            if path in self._applied_process:
                                report["already_applied"].append({
                                    "peer_id": peer.peer_id, "rule_id": rule.get("id"),
                                    "type": "process", "path": path})
                                continue
                            result = self.backend.ensure_process_block(path)
                            if result.get("ok"):
                                self._applied_process.add(path)
                                report["applied"].append({
                                    "peer_id": peer.peer_id, "rule_id": rule.get("id"),
                                    "type": "process", "path": path})
                            else:
                                report["errors"].append({
                                    "peer_id": peer.peer_id, "rule_id": rule.get("id"),
                                    "type": "process", "path": path,
                                    "error": str(result.get("error") or "backend rejected")})
                        else:
                            key = (str(hint["path"]), bool(hint.get("subtree", False)))
                            if key in self._applied_registry:
                                report["already_applied"].append({
                                    "peer_id": peer.peer_id, "rule_id": rule.get("id"),
                                    "type": "registry", "path": key[0],
                                    "subtree": key[1]})
                                continue
                            result = self.backend.ensure_registry_block(key[0], subtree=key[1])
                            if result.get("ok"):
                                self._applied_registry.add(key)
                                report["applied"].append({
                                    "peer_id": peer.peer_id, "rule_id": rule.get("id"),
                                    "type": "registry", "path": key[0],
                                    "subtree": key[1]})
                            else:
                                report["errors"].append({
                                    "peer_id": peer.peer_id, "rule_id": rule.get("id"),
                                    "type": "registry", "path": key[0],
                                    "error": str(result.get("error") or "backend rejected")})
                    except Exception as exc:  # noqa: BLE001 - report per rule
                        report["errors"].append({
                            "peer_id": peer.peer_id, "rule_id": rule.get("id"),
                            "error": f"{type(exc).__name__}: {exc}"})
        return report

    # ------------------------------------------------------- feature lifecycle
    def declare_loader_self(self, process_id: int,
                            *, ppl: str | None = None) -> dict[str, Any]:
        with self._lock:
            return self.protection.add_builtin(
                int(process_id), label="DreamAV Partner Loader", owner="loader", ppl=ppl)

    def start_features(self, *, loader_pid: int | None = None, self_protect: bool = False,
                       self_protect_ppl: bool = False,
                       background_poll_interval: float | None = None) -> dict[str, Any]:
        """Restore persisted declarations/policies and optionally start polling."""
        report: dict[str, Any] = {"ok": True, "builtin_protection": [], "errors": [],
                                  "loader_protection": None,
                                  "loader_self_protection": None,
                                  "builtin_rules": 0}
        with self._lock:
            loader_stages_ok = True
            if self_protect and loader_pid is not None:
                self._loader_self_pid = int(loader_pid)
                self._loader_self_ppl = bool(self_protect_ppl)
                try:
                    info = self.backend.info() if hasattr(self.backend, "info") else {}
                    if isinstance(info, dict) and info.get("self_protection"):
                        anchor = {"ok": True, "active": True,
                                  "backend": info.get("backend", "unknown"),
                                  "already_active": True}
                    else:
                        anchor = self.backend.enable_self_protection()
                    report["loader_self_protection"] = anchor
                    if not isinstance(anchor, dict) or not anchor.get("ok"):
                        error = anchor.get("error") if isinstance(anchor, dict) \
                            else "invalid backend response"
                        raise BackendError(str(error or "kernel self-protection activation failed"))
                    self._self_protection_activated = True
                except Exception as exc:  # noqa: BLE001 - reported and fail-closed by loader
                    loader_stages_ok = False
                    report["loader_self_protection"] = {
                        "ok": False, "active": False,
                        "error": f"{type(exc).__name__}: {exc}"}
                    report["errors"].append({"stage": "loader_self_protection",
                                             "error": f"{type(exc).__name__}: {exc}"})
                if loader_stages_ok:
                    try:
                        protection = self.declare_loader_self(
                            loader_pid, ppl="antimalware" if self_protect_ppl else None)
                        report["loader_protection"] = protection
                        if protection.get("ppl_error"):
                            loader_stages_ok = False
                            report["errors"].append({
                                "stage": "loader_ppl",
                                "error": protection.get("ppl_error")})
                    except p.ProtocolError as exc:
                        loader_stages_ok = False
                        report["errors"].append({"stage": "loader_protection",
                                                 "error": exc.message})
            report["protection_restore"] = self.protection.restore()
            report["file_protect"] = self.file_protect.reapply()
            report["network"] = self.network.reapply()
        if background_poll_interval is not None and float(background_poll_interval) > 0:
            report["background_poll_started"] = self.start_background_poll(
                float(background_poll_interval))
        report["ok"] = not report["errors"] and bool(
            report["protection_restore"].get("ok", False))
        return report

    def _background_loop(self) -> None:
        while not self._background_stop.is_set():
            # Poll immediately on start and catch up in bursts while the queue
            # still returns full batches, so bursts of malicious events are
            # evaluated before the next malicious action completes.
            bursts = 0
            while not self._background_stop.is_set():
                with self._lock:
                    if self._closed:
                        return
                    result = self._poll_backend_locked(256)
                    self._background_last = dict(result)
                    guard_processed = int(self._last_guard_poll.get("processed", 0) or 0)
                bursts += 1
                if not result.get("ok") or int(result.get("processed", 0)) + guard_processed < 256 \
                        or bursts >= 8:
                    break
            if self._background_stop.wait(self._background_interval):
                break

    def start_background_poll(self, interval: float = 0.05) -> bool:
        with self._lock:
            if self._background_thread is not None and self._background_thread.is_alive():
                return False
            self._background_interval = max(0.01, float(interval))
            self._background_stop.clear()
            thread = threading.Thread(target=self._background_loop,
                                      name="dreamav-partner-poller", daemon=True)
            self._background_thread = thread
            thread.start()
            return True

    def stop_background_poll(self, timeout: float = 2.0) -> None:
        with self._lock:
            thread = self._background_thread
            self._background_stop.set()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        with self._lock:
            if self._background_thread is thread and (thread is None or not thread.is_alive()):
                self._background_thread = None

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        # Stop polling before tearing managers down so the poller cannot touch
        # closed feature adapters.
        self.stop_background_poll()
        with self._lock:
            loader_pid = self._loader_self_pid
            self._loader_self_pid = None
            self._loader_self_ppl = False
            if loader_pid is not None:
                try:
                    self.protection.unprotect("loader", loader_pid)
                except Exception:  # noqa: BLE001 - best effort cleanup on shutdown
                    pass
            if self._self_protection_activated:
                self._self_protection_activated = False
                disable = getattr(self.backend, "disable_self_protection", None)
                if callable(disable):
                    try:
                        disable()
                    except Exception:  # noqa: BLE001
                        pass
            managers = (self.drivers, self.file_protect, self.network)
            backend = self.backend
        # Release connections outside ``self._lock`` so a WESP monitor reader
        # thread delivering an event can finish cleanly (it sees _closed and
        # returns immediately instead of deadlocking with close()).
        for manager in managers:
            try:
                manager.close()
            except Exception:  # noqa: BLE001
                pass
        if hasattr(backend, "close"):
            try:
                backend.close()
            except Exception:  # noqa: BLE001
                pass

    def ingest_wesp_event(self, context: dict[str, Any]) -> None:
        """Feed a normalized WESP event through partner-authored rules."""
        with self._lock:
            if self._closed:
                return
            self._process_context_locked(context, response_cache={})

    # ---------------------------------------------------- driver gateway bridge
    def driver_drain_events(self, action: str, limit: int) -> dict[str, Any]:
        if action == "drain_events":
            try:
                raw_events = self.backend.drain_events(int(limit))
            except BackendError as exc:
                raise p.ProtocolError(p.ERR_BACKEND_UNAVAILABLE, str(exc),
                                      retryable=True) from exc
            events = raw_events if isinstance(raw_events, list) else []
            for context in events:
                if isinstance(context, dict):
                    self._process_context_locked(context, response_cache={})
            return {"ok": True, "events": events, "count": len(events),
                    "evaluated": len(events)}
        try:
            result = self.backend.kernel_drain_image_events(int(limit))
        except BackendError as exc:
            raise p.ProtocolError(p.ERR_BACKEND_UNAVAILABLE, str(exc),
                                  retryable=True) from exc
        if not isinstance(result, dict):
            result = {"ok": True, "events": result if isinstance(result, list) else []}
        events = result.get("events") if isinstance(result.get("events"), list) else []
        for context in events:
            if isinstance(context, dict):
                self._process_context_locked(context, response_cache={})
        payload = dict(result)
        payload.setdefault("ok", True)
        payload["events"] = events
        payload["count"] = len(events)
        payload["evaluated"] = len(events)
        return payload

    def driver_protection_action(self, action: str, params: dict[str, Any],
                                 peer: Peer) -> dict[str, Any]:
        if action == "protect_process":
            result = self.protection.protect(
                peer.peer_id, params.get("process_id"), image=params.get("image"),
                create_time=params.get("create_time"), label=params.get("label", ""))
            result["protection"] = self.protection.status(peer.peer_id)
            return result
        if action == "unprotect_process":
            return self.protection.unprotect(peer.peer_id, params.get("process_id"))
        if action == "ppl_status":
            return self.protection.ppl_status(peer.peer_id)
        if action == "set_ppl":
            return self.protection.set_ppl(
                peer.peer_id, params.get("process_id"),
                level=params.get("level", "antimalware"),
                image=params.get("image"),
                create_time=params.get("create_time"),
                label=params.get("label", ""))
        if action == "clear_ppl":
            return self.protection.clear_ppl(peer.peer_id, params.get("process_id"))
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown protection action")

    def driver_kernel_terminate(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        pid = int(params.get("process_id", 0))
        refusal = self._terminate_refusal_reason(pid)
        if refusal:
            code = (p.ERR_FORBIDDEN if "declared protected process" in refusal
                    else p.ERR_INVALID_PARAMS)
            raise p.ProtocolError(
                code, refusal,
                details={"reason": "protected_process" if code == p.ERR_FORBIDDEN
                         else "protected_system_pid", "process_id": pid})
        try:
            if action == "terminate_process":
                result = self.backend.kernel_terminate_process(
                    pid, create_time=int(params.get("create_time", 0)))
            else:
                result = self.backend.kernel_terminate_thread(
                    pid, int(params.get("thread_id", 0)),
                    process_create_time=int(params.get("process_create_time", 0)),
                    thread_create_time=int(params.get("thread_create_time", 0)))
        except BackendError as exc:
            return {"ok": False, "terminated": False, "process_id": pid,
                    "error": str(exc)}
        payload = dict(result) if isinstance(result, dict) else {"ok": True, "value": result}
        if "ok" not in payload:
            payload["ok"] = bool(payload.get("terminated", True))
        payload.setdefault("backend", "unknown")
        return payload

    def driver_filter_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "access_status":
            status = self.file_protect.adapter.status()
            return {"ok": True, **(status if isinstance(status, dict) else {})}
        if action == "access_reapply":
            return self.file_protect.reapply()
        if action == "access_clear":
            effective = self.file_protect.compile_effective()
            if effective:
                raise p.ProtocolError(
                    p.ERR_CONFLICT,
                    "file-protection rules are active; remove them before clearing "
                    "driver access rules",
                    details={"reason": "file_protect_rules_active",
                             "rule_count": len(effective)})
            clear = getattr(self.file_protect.adapter, "clear", None)
            if not callable(clear):
                raise p.ProtocolError(p.ERR_BACKEND_UNAVAILABLE,
                                      "file-protection adapter cannot clear access rules")
            result = clear()
            if not isinstance(result, dict) or not result.get("ok"):
                payload = dict(result) if isinstance(result, dict) else {}
                payload.update({"ok": False,
                                "error": str(payload.get("error") or "clear failed")})
                return payload
            try:
                self.file_protect._save_runtime(False, "", 0)
            except Exception:  # noqa: BLE001 - runtime marker is best effort here
                pass
            return {"ok": True, "applied": False, "cleared": True, "rule_count": 0,
                    "driver": result}

    # ------------------------------------------------------- API-level guard
    def _handle_api_guard_locked(self, peer: Peer, method: str,
                                 params: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """API 调用级主动防御网关。

        加载器本身内置零规则：``api_guard.evaluate`` 只做事件归一化、合作方
        ``event='api_call'`` 规则匹配与可选主动响应。``block`` 仅在调用方声明
        ``synchronous=true``（调用前钩子）时返回 ``block=true``，由钩子拒绝本次
        API 调用；ETW-TI 等调用后遥测不能回滚已完成的调用，只告警或按规则
        在 ``protect`` 模式下终止调用方进程。
        """
        if method == "api_guard.status":
            self._require_permission(peer, "protection.read")
            return self._api_guard.status(), "ok"
        if method == "api_guard.set_policy":
            self._require_permission(peer, "protection.write")
            status = self._api_guard.set_policy(
                mode=params.get("mode"), enabled=params.get("enabled"),
                confirm=params.get("confirm"))
            self._audit(peer.peer_id, "api_guard.set_policy", "ok",
                        mode=status.get("mode"), enabled=status.get("enabled"))
            return status, "ok"
        if method != "api_guard.evaluate":
            raise p.ProtocolError(p.ERR_METHOD_NOT_FOUND, f"unknown method: {method}")
        self._require_permission(peer, "events.publish")
        raw = params.get("event")
        if not isinstance(raw, dict):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "event must be an object")
        try:
            context = normalize_api_call(raw)
        except ApiEventError as exc:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"invalid API event: {exc}") from exc
        if "synchronous" in params:
            if not isinstance(params["synchronous"], bool):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "synchronous must be a boolean")
            context["object"]["synchronous"] = params["synchronous"]
        synchronous = bool(context["object"].get("synchronous"))
        if not self._api_guard.enabled:
            self._api_guard.note_disabled()
            return {
                "enabled": False,
                "mode": self._api_guard.mode,
                "synchronous": synchronous,
                "event": context,
                "matched": False,
                "rules": [],
                "decision": {
                    "action": "allow", "block": False, "terminate": False,
                    "enforcement": "none", "matched_rules": [],
                    "action_result": {}, "reason": "api_guard_disabled",
                },
            }, "ok"

        now = time.monotonic()
        gateway_mode = self._api_guard.mode
        peer_results: list[dict[str, Any]] = []
        effective_rows: list[dict[str, Any]] = []
        caller_details: dict[str, Any] | None = None
        alerts_queued = 0
        block_requested = False
        terminate_cache: dict[int, dict[str, Any]] = {}
        rule_matches = 0
        for candidate in [row for row in self.registry.all() if row.enabled]:
            try:
                rules = self.rules.enabled_rules_by_event(candidate.peer_id).get(
                    context["event"], ())
            except RuleStoreError:
                rules = ()
            if not rules:
                continue
            matches = [rule for rule in rules
                       if evaluate_rule(rule, context, velocity=self._velocity,
                                        scope=candidate.peer_id, now=now)]
            if not matches:
                continue
            rule_matches += 1
            configured = strongest_enforcement(matches) or "record"
            effective = configured
            if effective in ("block", "terminate") and not candidate.has("response.request"):
                effective = "alert"
            effective = self._effective_api_enforcement(effective, gateway_mode)
            action, action_result = self._api_enforcement_result(
                context, effective, configured, synchronous, gateway_mode,
                terminate_cache)
            if action == "block_requested":
                block_requested = True
            alert_event = self._make_alert_event(
                candidate, context, matches, effective, action, action_result)
            self._queue_event_locked(candidate.peer_id, alert_event)
            alerts_queued += 1
            rule_ids = [str(rule.get("id") or "") for rule in matches]
            self._audit(candidate.peer_id, "event.matched", "ok",
                        rule_ids=rule_ids, action=action, enforcement=effective,
                        event=context["event"])
            row = {
                "peer_id": candidate.peer_id,
                "rule_ids": rule_ids,
                "enforcement": effective,
                "configured_enforcement": configured,
                "action": action,
                "action_result": action_result,
            }
            effective_rows.append(row)
            if candidate.peer_id == peer.peer_id:
                caller_details = row
        caller_ids = list((caller_details or {}).get("rule_ids") or [])
        # Strongest effective enforcement across all partner rules drives the
        # caller-facing decision, but other peers' rule ids are never exposed.
        strength = {"record": 1, "alert": 2, "block": 3, "terminate": 4}
        strongest = max((row["enforcement"] for row in effective_rows),
                        key=lambda value: strength.get(value, 0), default=None)
        decision_action = "allow"
        decision_block = False
        decision_result: dict[str, Any] = {}
        decision_reason = ""
        terminate_used = False
        if strongest == "terminate":
            decision_action = "terminate"
            terminate_used = True
            for row in effective_rows:
                if row["enforcement"] == "terminate":
                    decision_result = dict(row["action_result"])
                    if row["action"] == "terminated":
                        break
            if block_requested:
                # A synchronous block rule must still fail the call even when a
                # stronger terminate rule also matched (including when the
                # terminate was refused for a protected process).
                decision_block = True
                decision_result = {**decision_result, "block": True,
                                   "block_enforced_by": "api_guard_caller"}
        elif strongest == "block":
            if block_requested:
                decision_action = "block"
                decision_block = True
                decision_result = {"ok": True, "block": True,
                                   "enforced_by": "api_guard_caller"}
            else:
                decision_action = "alert"
                decision_reason = "post_call_event_cannot_block"
                decision_result = {"ok": False, "block": False,
                                   "reason": decision_reason}
        elif strongest == "alert":
            decision_action = "alert"
            if any(row.get("configured_enforcement") in ("block", "terminate")
                   for row in effective_rows):
                decision_reason = "monitor_mode_or_permission_downgraded"
        elif strongest == "record":
            decision_action = "record"
        self._api_guard.record(
            peer_id=peer.peer_id, event=context, decision_action=decision_action,
            matched=bool(effective_rows), block=decision_block,
            synchronous=synchronous, action_result=decision_result,
            rule_ids=caller_ids)
        decision = {
            "action": decision_action,
            "block": decision_block,
            "terminate": terminate_used,
            "enforcement": strongest or "none",
            "matched_rules": caller_ids,
            "action_result": decision_result,
            "reason": decision_reason,
        }
        return {
            "enabled": True,
            "mode": gateway_mode,
            "synchronous": synchronous,
            "event": context,
            "matched": bool(effective_rows),
            "rules": [row for row in effective_rows if row["peer_id"] == peer.peer_id],
            "alerts_queued": alerts_queued,
            "matched_rule_sets": rule_matches,
            "decision": decision,
        }, "ok"

    @staticmethod
    def _effective_api_enforcement(configured: str, gateway_mode: str) -> str:
        if configured in ("block", "terminate") and gateway_mode != "protect":
            return "alert"
        return configured

    def _api_enforcement_result(self, context: dict[str, Any], effective: str,
                                configured: str, synchronous: bool, gateway_mode: str,
                                terminate_cache: dict[int, dict[str, Any]]
                                ) -> tuple[str, dict[str, Any]]:
        if effective == "block":
            if synchronous:
                return "block_requested", {
                    "ok": True, "block": True, "enforced_by": "api_guard_caller",
                    "note": "synchronous API hook must fail the call when block=true"}
            return "alerted", {
                "ok": False, "block": False, "reason": "post_call_event_cannot_block",
                "note": "API guard post-call telemetry cannot undo a completed call"}
        if effective == "terminate":
            subject = context.get("subject") or {}
            pid = int(subject.get("pid") or 0)
            cached = terminate_cache.get(pid)
            if cached is None:
                create_time = int(subject.get("create_time") or 0)
                refusal = self._terminate_refusal_reason(pid)
                if refusal:
                    cached = {"ok": False, "terminated": False,
                              "process_id": pid, "error": refusal}
                else:
                    try:
                        output = self.backend.terminate_process(
                            pid, create_time=create_time)
                    except BackendError as exc:
                        output = {"ok": False, "terminated": False, "error": str(exc)}
                    cached = dict(output) if isinstance(output, dict) else {}
                    cached.setdefault("process_id", pid)
                terminate_cache[pid] = cached
            action = "terminated" if cached.get("terminated") else "action_failed"
            return action, dict(cached)
        if effective == "record":
            return "recorded", {}
        result: dict[str, Any] = {}
        if configured in ("block", "terminate") and gateway_mode != "protect":
            result = {"ok": False, "reason": "api_guard_monitor_mode",
                      "requested_enforcement": configured}
        return "alerted", result

    # --------------------------------------------------------------- request API
    def handle_request(self, peer: Peer, method: str, params: dict[str, Any]) -> dict[str, Any]:
        """Execute one authenticated request.  Raises ``ProtocolError`` on failure."""
        if not isinstance(params, dict):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "params must be an object")
        with self._lock:
            if self._closed:
                raise p.ProtocolError(p.ERR_BACKEND_UNAVAILABLE,
                                      "loader is shutting down", retryable=True)
            try:
                result, outcome = self._dispatch_locked(peer, method, params)
            except p.ProtocolError as exc:
                self._audit(peer.peer_id, method, "error", code=exc.code,
                            message=exc.message)
                raise
            except RuleStoreError as exc:
                self._audit(peer.peer_id, method, "error", message=str(exc))
                raise p.ProtocolError(p.ERR_INTERNAL, str(exc)) from exc
            except Exception as exc:  # noqa: BLE001 - never leak stack traces to peers
                self._audit(peer.peer_id, method, "error", message=f"{type(exc).__name__}: {exc}")
                raise p.ProtocolError(p.ERR_INTERNAL, f"internal loader error: {type(exc).__name__}") from exc
            if method not in ("system.info", "driver.status", "drivers.status", "events.poll", "alerts.list"):
                self._audit(peer.peer_id, method, outcome or "ok")
            return result

    def _dispatch_locked(self, peer: Peer, method: str,
                         params: dict[str, Any]) -> tuple[dict[str, Any], str]:
        if method in ("session.ping", "session.bye"):
            return {"pong": True, "ts": _utc_now(), "peer_id": peer.peer_id}, "ok"

        if method == "system.shutdown":
            self._require_permission(peer, "system.shutdown")
            if params.get("confirm") is not True:
                raise p.ProtocolError(
                    p.ERR_INVALID_PARAMS,
                    "system.shutdown requires confirm=true",
                    details={"confirm": True})
            reason = params.get("reason", "")
            if reason is None:
                reason = ""
            if not isinstance(reason, str) or len(reason) > 256:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "reason must be a string of at most 256 characters")
            reason = reason.strip()
            if self._shutdown_event.is_set():
                return {
                    "accepted": True,
                    "shutting_down": True,
                    "already_requested": True,
                    "loader_version": LOADER_VERSION,
                    "request": copy.deepcopy(self._shutdown_request),
                }, "ok"
            request = {"peer_id": peer.peer_id, "reason": reason,
                       "requested_at": _utc_now()}
            self._shutdown_request = request
            self._shutdown_event.set()
            return {
                "accepted": True,
                "shutting_down": True,
                "already_requested": False,
                "loader_version": LOADER_VERSION,
                "request": copy.deepcopy(request),
            }, "ok"

        if method in ("system.info", "loader.info"):
            self._require_permission(peer, "system.read")
            info = {
                "name": "DreamAV Partner Loader",
                "loader_version": LOADER_VERSION,
                "protocol_version": p.PROTOCOL_VERSION,
                "protocol_supported": list(p.SUPPORTED_VERSIONS),
                "peer": peer.public_dict(),
                "backend": self.backend.info(),
                "builtin_rule_count": 0,
                "builtin_rules_enabled": False,
                "reserved_rule_prefix": RESERVED_RULE_PREFIX,
                "wesp": copy.deepcopy(self._wesp_summary),
                "warnings": copy.deepcopy(self._wesp_warnings),
            }
            return info, "ok"

        if method == "system.capabilities":
            self._require_permission(peer, "system.read")
            return {
                "methods": [
                    "session.ping", "session.bye", "system.info", "system.capabilities",
                    "system.shutdown",
                    "driver.status", "rules.list", "rules.get", "rules.validate",
                    "rules.templates", "rules.instantiate", "rules.velocity_stats",
                    "rules.simulate", "rules.evaluate", "rules.create", "rules.update",
                    "rules.delete", "rules.set_enabled", "events.poll", "events.ack",
                    "events.publish", "alerts.list", "response.request",
                    "protection.status", "protection.list",
                    "protection.protect_process", "protection.unprotect_process",
                    "protection.ppl_status", "protection.set_ppl",
                    "protection.clear_ppl",
                    "api_guard.status", "api_guard.set_policy", "api_guard.evaluate",
                    "drivers.catalog", "drivers.status", "drivers.invoke",
                    "file_protect.status", "file_protect.add_path",
                    "file_protect.remove_path", "file_protect.grant",
                    "file_protect.revoke", "file_protect.set_enabled",
                    "file_protect.reapply", "network.status", "network.preview",
                    "network.set_policy", "network.set_enabled", "network.clear",
                    "network.reapply",
                ],
                "rule_schema": "dreamav.rule.v1",
                "template_schema": TEMPLATE_SCHEMA,
                "rule_enforcements": ["record", "alert", "block", "terminate"],
                "rule_limits": {"max_rules": peer.max_rules,
                                "max_condition_nodes": p.MAX_RULE_NODES,
                                "max_rule_bytes": p.MAX_RULE_BYTES},
                "rule_extensions": {
                    "operators": ["path_match"],
                    "path_match_variables": [f"$({name})" for name in p.RULE_PATH_ENV_VARS],
                    "path_match_wildcards": {"*": "any chars", "?": "one char",
                                             ">": "directory or descendants",
                                             "<": "single path component"},
                    "velocity_modes": sorted(p.RULE_VELOCITY_MODES),
                    "velocity_max_window_s": p.RULE_VELOCITY_MAX_WINDOW_S,
                    "priority_limit": p.RULE_PRIORITY_LIMIT,
                },
                "rule_templates": {"schema": TEMPLATE_SCHEMA,
                                   "count": len(list_templates()),
                                   "method": "rules.templates",
                                   "instantiate_method": "rules.instantiate"},
                "builtin_rules": {"enabled": False, "count": 0,
                                  "prefix": RESERVED_RULE_PREFIX,
                                  "note": "loader ships no built-in rules; all rules are partner-authored"},
                "conflict_policy": {
                    "rule_id_namespace": "builtin. is reserved for future DreamAV use; "
                                         "the loader ships zero built-in rules",
                    "event_enforcement": "strongest partner rule wins "
                                         "(terminate > block > alert > record)",
                    "file_protect": "partner-authored protected paths and grants only; "
                                    "no built-in layer is loaded",
                    "network": "partner-authored policy only; differing non-normal "
                               "default-deny modes are rejected with ERR_CONFLICT; "
                               "block lists always win over allow lists",
                    "ppl_like": "experimental EPROCESS approximation (not Microsoft "
                                "PPL/ELAM); partner declarations are reference-counted, "
                                "builtin/loader declarations are immutable, system-critical "
                                "or already-protected processes are refused, max 16 PIDs",
                    "drivers": "loader is the sole caller of kernel/filter/wfp/arp/guard/wesp/api_guard "
                               "drivers; Filter writes use file_protect.*, WFP writes use network.*, "
                               "BootGuard/ARP guard events are drained by the background "
                               "poller and evaluated against partner rules; Guard policy "
                               "is loader-connection-bound and resets on exit; DreamAVApiGuard "
                               "has zero built-in rules, uses documented kernel callbacks "
                               "(ObRegisterCallbacks/CmRegisterCallbackEx/PsSetCreateProcessNotifyRoutineEx) "
                               "and only enforces block actions while global mode is block",
                },
                "event_categories": sorted(MAX_EVENT_CATEGORIES),
                "permissions": sorted(peer.permissions),
                "kernel_sync": "additive block list sync for simple exact process/registry leaves",
                "features": {
                    "builtin_rules": False,
                    "builtin_plus_custom_rules": False,
                    "rule_templates": True,
                    "velocity_rules": True,
                    "path_match": True,
                    "self_protection_declarations": True,
                    "file_protection": True,
                    "network_control": True,
                    "ppl_like_protection": isinstance(self.backend, MockBackend),
                    "all_drivers_callable": True,
                    "drivers": ["kernel", "filter", "wfp", "arp", "guard", "api_guard"],
                    "boot_guard": isinstance(self.backend, MockBackend),
                    "arp_guard": True,
                    "guard_event_rules": True,
                    "guard_event_background_poll": True,
                    "api_guard": True,
                    "api_guard_rules": True,
                    "api_guard_synchronous_block": True,
                    "api_guard_terminate": True,
                    "kernel_api_guard": True,
                    "kernel_api_guard_rules": True,
                    "kernel_api_guard_events_in_rules": True,
                    "kernel_api_guard_background_poll": True,
                    "kernel_api_guard_callbacks": [
                        "process_handle", "thread_handle", "registry", "process_create",
                        "image_load", "thread_create"],
                    "background_poll": bool(
                        self._background_thread is not None
                        and self._background_thread.is_alive()),
                    "authenticated_shutdown": True,
                    "console_control_events_ignored": True,
                },
                "backend": self.backend.info(),
                "warnings": copy.deepcopy(self._wesp_warnings),
            }, "ok"

        if method == "driver.status":
            self._require_permission(peer, "system.read")
            result = {"backend": self.backend.status(), "last_poll": dict(self._last_poll),
                      "last_guard_poll": dict(self._last_guard_poll),
                      "background_poll": {
                          "running": bool(self._background_thread is not None
                                          and self._background_thread.is_alive()),
                          "interval_seconds": self._background_interval,
                          "last_poll": dict(self._background_last),
                          "last_guard_poll": dict(self._last_guard_poll)}}
            return result, "ok"

        if method == "rules.list":
            self._require_permission(peer, "rules.read")
            rules = self.rules.list_rules(peer.peer_id)
            enabled_filter = params.get("enabled")
            if enabled_filter is not None:
                if not isinstance(enabled_filter, bool):
                    raise p.ProtocolError(p.ERR_INVALID_PARAMS, "enabled filter must be boolean")
                rules = [rule for rule in rules if rule_enabled(rule) is enabled_filter]
            return {"peer_id": peer.peer_id, "count": len(rules), "rules": rules,
                    "quota": {"used": len(self.rules.list_rules(peer.peer_id)),
                              "max": peer.max_rules}}, "ok"

        if method == "rules.builtins":
            self._require_permission(peer, "rules.read")
            return {"source": "builtin", "immutable": True, "count": 0,
                    "reserved_prefix": RESERVED_RULE_PREFIX, "rules": [],
                    "deprecated": True,
                    "note": "loader ships no built-in rules; author rules with rules.create"}, "ok"

        if method == "rules.get":
            self._require_permission(peer, "rules.read")
            rule_id = self._require_rule_id(params)
            if rule_id.startswith(RESERVED_RULE_PREFIX):
                raise p.ProtocolError(
                    p.ERR_FORBIDDEN,
                    "builtin. is a reserved rule-id prefix; the loader ships no built-in rules",
                    details={"reserved_prefix": RESERVED_RULE_PREFIX})
            rule = self.rules.get_rule(peer.peer_id, rule_id)
            if rule is None:
                raise p.ProtocolError(p.ERR_NOT_FOUND, f"rule not found: {rule_id}",
                                      details={"rule_id": rule_id})
            return {"rule": rule}, "ok"

        if method == "rules.validate":
            self._require_permission(peer, "rules.simulate")
            validated = validate_rule_for_loader(params.get("rule"))
            return {"valid": True, "rule": validated,
                    "enforcement": rule_enforcement(validated)}, "ok"

        if method == "rules.templates":
            self._require_permission(peer, "rules.read")
            template_id = params.get("template_id")
            rows = list_templates()
            if template_id is None:
                return {"schema": TEMPLATE_SCHEMA, "count": len(rows),
                        "templates": rows}, "ok"
            if not isinstance(template_id, str) or not template_id:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "template_id must be a non-empty string")
            match = next((row for row in rows if row.get("id") == template_id), None)
            if match is None:
                raise p.ProtocolError(p.ERR_NOT_FOUND,
                                      f"rule template not found: {template_id!r}",
                                      details={"available": [row["id"] for row in rows]})
            return {"schema": TEMPLATE_SCHEMA, "template": match}, "ok"

        if method == "rules.velocity_stats":
            self._require_permission(peer, "rules.read")
            return {"velocity": self._velocity.stats()}, "ok"

        if method == "rules.instantiate":
            template_id = params.get("template")
            if not isinstance(template_id, str) or not template_id:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "template must be a non-empty string")
            create = params.get("create", False)
            if not isinstance(create, bool):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "create must be a boolean")
            self._require_permission(peer, "rules.write" if create else "rules.read")
            rule = instantiate_template(
                template_id, params.get("params"), groups=params.get("groups"),
                rule_id=params.get("rule_id"), title=params.get("title"),
                severity=params.get("severity"), enforcement=params.get("enforcement"),
                enabled=params.get("enabled"), description=params.get("description"),
                action_hint=params.get("action_hint"), priority=params.get("priority"))
            if not create:
                return {"template": template_id, "created": False, "rule": rule}, "ok"
            self._check_rule_write_permission(peer, rule)
            created = self.rules.create_rule(peer.peer_id, rule, max_rules=peer.max_rules)
            self._velocity.reset(scope=peer.peer_id)
            sync = self._sync_backend_locked()
            return {"template": template_id, "created": True, "rule": created,
                    "sync": sync}, "ok"

        if method in ("rules.simulate", "rules.evaluate"):
            self._require_permission(peer, "rules.simulate")
            return self._handle_evaluate(peer, params, single=(method == "rules.simulate")), "ok"

        if method == "rules.create":
            self._require_permission(peer, "rules.write")
            rule = validate_rule_for_loader(params.get("rule"))
            self._check_rule_write_permission(peer, rule)
            created = self.rules.create_rule(peer.peer_id, rule, max_rules=peer.max_rules)
            self._velocity.reset(scope=peer.peer_id)
            sync = self._sync_backend_locked()
            return {"rule": created, "sync": sync}, "ok"

        if method == "rules.update":
            self._require_permission(peer, "rules.write")
            rule_id = self._require_rule_id(params)
            if rule_id.startswith(RESERVED_RULE_PREFIX):
                raise p.ProtocolError(p.ERR_FORBIDDEN,
                                      "builtin. is a reserved rule-id prefix; there are no built-in rules to update")
            rule = validate_rule_for_loader(params.get("rule"))
            if rule["id"] != rule_id:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "rule.id must match the rule_id being updated")
            self._check_rule_write_permission(peer, rule)
            updated = self.rules.update_rule(peer.peer_id, rule_id, rule,
                                             max_rules=peer.max_rules)
            self._velocity.reset(scope=peer.peer_id)
            sync = self._sync_backend_locked()
            return {"rule": updated, "sync": sync}, "ok"

        if method == "rules.delete":
            self._require_permission(peer, "rules.write")
            rule_id = self._require_rule_id(params)
            if rule_id.startswith(RESERVED_RULE_PREFIX):
                raise p.ProtocolError(p.ERR_FORBIDDEN,
                                      "builtin. is a reserved rule-id prefix; there are no built-in rules to delete")
            deleted = self.rules.delete_rule(peer.peer_id, rule_id)
            self._velocity.reset(scope=peer.peer_id)
            sync = self._sync_backend_locked()
            return {**deleted, "sync": sync}, "ok"

        if method == "rules.set_enabled":
            self._require_permission(peer, "rules.write")
            rule_id = self._require_rule_id(params)
            if rule_id.startswith(RESERVED_RULE_PREFIX):
                raise p.ProtocolError(p.ERR_FORBIDDEN,
                                      "builtin. is a reserved rule-id prefix; there are no built-in rules")
            enabled = params.get("enabled")
            if not isinstance(enabled, bool):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "enabled must be a boolean")
            existing = self.rules.get_rule(peer.peer_id, rule_id)
            if existing is None:
                raise p.ProtocolError(p.ERR_NOT_FOUND, f"rule not found: {rule_id}",
                                      details={"rule_id": rule_id})
            if enabled:
                self._check_rule_write_permission(peer, existing)
            updated = self.rules.set_enabled(peer.peer_id, rule_id, enabled)
            self._velocity.reset(scope=peer.peer_id)
            sync = self._sync_backend_locked()
            return {"rule": updated, "sync": sync}, "ok"

        if method in ("events.poll", "alerts.list"):
            self._require_permission(peer, "events.read")
            since_seq = params.get("since_seq", 0)
            if isinstance(since_seq, bool) or not isinstance(since_seq, int) or since_seq < 0:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "since_seq must be int >= 0")
            max_events = params.get("max_events", 128)
            if isinstance(max_events, bool) or not isinstance(max_events, int) \
                    or not 1 <= max_events <= 512:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "max_events must be 1..512")
            poll_result = self._poll_backend_locked(max_events) if method == "events.poll" else None
            queue = self._events.get(peer.peer_id) or deque()
            rows = [{"seq": seq, "event": event} for seq, event in queue if seq > since_seq]
            rows = rows[:max_events]
            latest = self._next_seq.get(peer.peer_id, 1) - 1
            next_seq = max([since_seq] + [row["seq"] for row in rows])
            result = {"peer_id": peer.peer_id, "events": rows, "next_seq": next_seq,
                      "latest_seq": latest, "acked_seq": self._acked.get(peer.peer_id, 0)}
            if poll_result is not None:
                result["backend_poll"] = poll_result
                result["guard_poll"] = dict(self._last_guard_poll)
            return result, "ok"

        if method == "events.ack":
            self._require_permission(peer, "events.read")
            event_seq = _parse_int(params.get("event_seq"), "event_seq", minimum=0)
            self._acked[peer.peer_id] = max(self._acked.get(peer.peer_id, 0), event_seq)
            return {"acked_seq": self._acked[peer.peer_id]}, "ok"

        if method == "events.publish":
            self._require_permission(peer, "events.publish")
            event = params.get("event")
            validated = p.validate_event(event)
            event_id = str(validated.get("event_id") or "")
            duplicate = event_id in self._published_set
            if not duplicate:
                if len(self._published_ids) == self._published_ids.maxlen:
                    oldest = self._published_ids[0]
                    self._published_set.discard(oldest)
                self._published_ids.append(event_id)
                self._published_set.add(event_id)
            result = {"accepted": True, "duplicate": duplicate, "event_id": event_id,
                      "peer_id": peer.peer_id}
            return result, "ok"

        if method == "protection.status":
            self._require_permission(peer, "protection.read")
            return self.protection.status(peer.peer_id), "ok"

        if method == "protection.list":
            self._require_permission(peer, "protection.read")
            entries = self.protection.list_for_peer(peer.peer_id)
            return {"peer_id": peer.peer_id, "count": len(entries), "entries": entries,
                    "max_protected_processes": MAX_PROTECTED_PROCESSES}, "ok"

        if method == "protection.protect_process":
            self._require_permission(peer, "protection.write")
            result = self.protection.protect(
                peer.peer_id, params.get("process_id"), image=params.get("image"),
                create_time=params.get("create_time"), label=params.get("label", ""))
            result["protection"] = self.protection.status(peer.peer_id)
            return result, "ok"

        if method == "protection.unprotect_process":
            self._require_permission(peer, "protection.write")
            return self.protection.unprotect(peer.peer_id, params.get("process_id")), "ok"

        if method == "protection.ppl_status":
            self._require_permission(peer, "ppl.read")
            return self.protection.ppl_status(peer.peer_id), "ok"

        if method == "protection.set_ppl":
            self._require_permission(peer, "ppl.write")
            result = self.protection.set_ppl(
                peer.peer_id, params.get("process_id"),
                level=params.get("level", "antimalware"),
                image=params.get("image"),
                create_time=params.get("create_time"),
                label=params.get("label", ""))
            return result, "ok"

        if method == "protection.clear_ppl":
            self._require_permission(peer, "ppl.write")
            return self.protection.clear_ppl(
                peer.peer_id, params.get("process_id")), "ok"

        if method in ("api_guard.status", "api_guard.set_policy", "api_guard.evaluate"):
            return self._handle_api_guard_locked(peer, method, params)

        if method == "drivers.catalog":
            self._require_permission(peer, "driver.read")
            return self.drivers.catalog(), "ok"

        if method == "drivers.status":
            self._require_permission(peer, "driver.read")
            return self.drivers.status(), "ok"

        if method == "drivers.invoke":
            driver = params.get("driver")
            action = params.get("action")
            permission = self.drivers.action_permission(driver, action)
            self._require_permission(peer, permission)
            result = self.drivers.invoke(
                driver, action, params.get("params", {}), peer=peer)
            driver_id = driver.strip().lower() if isinstance(driver, str) else ""
            action_id = action.strip().lower() if isinstance(action, str) else ""
            payload = result.get("result") if isinstance(result, dict) else None
            events = payload.get("events") if isinstance(payload, dict) else None
            normalizer = None
            if isinstance(events, list):
                if driver_id == "kernel" and action_id == "boot_guard_events":
                    normalizer = normalize_boot_guard_event
                elif driver_id == "arp" and action_id == "events":
                    normalizer = normalize_arp_event
                elif driver_id == "api_guard" and action_id == "events":
                    normalizer = normalize_api_guard_event
            if normalizer is not None:
                evaluated = self._evaluate_guard_payload_locked(payload, normalizer)
                payload = dict(payload)
                payload["evaluated"] = evaluated
                result = dict(result)
                result["result"] = payload
            return result, "ok"

        if method == "file_protect.status":
            self._require_permission(peer, "file_protect.read")
            return self.file_protect.status(peer.peer_id), "ok"

        if method == "file_protect.add_path":
            self._require_permission(peer, "file_protect.write")
            return self.file_protect.add_path(
                peer.peer_id, params.get("path"), params.get("kind"),
                params.get("label", "")), "ok"

        if method == "file_protect.remove_path":
            self._require_permission(peer, "file_protect.write")
            return self.file_protect.remove_path(peer.peer_id, params.get("item_id")), "ok"

        if method == "file_protect.grant":
            self._require_permission(peer, "file_protect.write")
            return self.file_protect.grant(
                peer.peer_id, params.get("item_id"), params.get("process_path"),
                params.get("permissions")), "ok"

        if method == "file_protect.revoke":
            self._require_permission(peer, "file_protect.write")
            return self.file_protect.revoke(
                peer.peer_id, params.get("item_id"), params.get("process_path")), "ok"

        if method == "file_protect.set_enabled":
            self._require_permission(peer, "file_protect.write")
            return self.file_protect.set_enabled(peer.peer_id, params.get("enabled")), "ok"

        if method == "file_protect.reapply":
            self._require_permission(peer, "file_protect.write")
            return self.file_protect.reapply(), "ok"

        if method == "network.status":
            self._require_permission(peer, "network.read")
            return self.network.status(peer.peer_id), "ok"

        if method == "network.preview":
            self._require_permission(peer, "network.read")
            policy = params.get("policy") if "policy" in params else None
            if policy is not None and not isinstance(policy, dict):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "policy must be an object")
            return self.network.preview(peer.peer_id, policy), "ok"

        if method == "network.set_policy":
            self._require_permission(peer, "network.write")
            policy = params.get("policy")
            if not isinstance(policy, dict):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "policy must be an object")
            enabled = params.get("enabled", True)
            return self.network.set_policy(peer.peer_id, policy, enabled), "ok"

        if method == "network.set_enabled":
            self._require_permission(peer, "network.write")
            return self.network.set_enabled(peer.peer_id, params.get("enabled")), "ok"

        if method == "network.clear":
            self._require_permission(peer, "network.write")
            return self.network.clear_policy(peer.peer_id), "ok"

        if method == "network.reapply":
            self._require_permission(peer, "network.write")
            return self.network.reapply(), "ok"

        if method == "response.request":
            self._require_permission(peer, "response.request")
            return self._handle_response(peer, params), "ok"

        raise p.ProtocolError(p.ERR_METHOD_NOT_FOUND, f"unknown method: {method}")

    @staticmethod
    def _require_rule_id(params: dict[str, Any]) -> str:
        rule_id = params.get("rule_id")
        if not isinstance(rule_id, str) or not 1 <= len(rule_id) <= 128 \
                or any(ch not in p.RULE_ID_CHARS for ch in rule_id):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "rule_id must match [A-Za-z0-9._:-]{1,128}")
        return rule_id

    def _handle_evaluate(self, peer: Peer, params: dict[str, Any], *,
                         single: bool) -> dict[str, Any]:
        include_builtin = params.get("include_builtin", False)
        if not isinstance(include_builtin, bool):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "include_builtin must be a boolean")
        # Kept as an accepted no-op for wire compatibility; no built-ins exist.
        if "rule" in params:
            rule = validate_rule_for_loader(params.get("rule"))
            rules = [rule]
        elif "rule_id" in params:
            rule_id = self._require_rule_id(params)
            if rule_id.startswith(RESERVED_RULE_PREFIX):
                raise p.ProtocolError(p.ERR_NOT_FOUND, f"built-in rule not found: {rule_id}",
                                      details={"reason": "no_builtin_rules"})
            rule = self.rules.get_rule(peer.peer_id, rule_id)
            if rule is None:
                raise p.ProtocolError(p.ERR_NOT_FOUND, f"rule not found: {rule_id}",
                                      details={"rule_id": rule_id})
            rules = [rule]
        else:
            rules = list(self.rules.enabled_rules(peer.peer_id))

        if "events" in params:
            if single:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "rules.simulate accepts a single event object")
            raw_events = params.get("events")
            if not isinstance(raw_events, list) or len(raw_events) > 256:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "events must be a list of <=256 objects")
            events = [validate_event_context(item) for item in raw_events]
        else:
            events = [validate_event_context(params.get("event"))]
        rule_index: dict[str, list[dict[str, Any]]] = {}
        for rule in rules:
            for event_name in rule.get("events") or []:
                if isinstance(event_name, str) and event_name:
                    rule_index.setdefault(event_name, []).append(rule)
        for event_name in rule_index:
            rule_index[event_name].sort(
                key=lambda item: (-rule_priority(item), str(item.get("id") or "")))
        sim_velocity = VelocityEngine()

        def _simulate_one(context: dict[str, Any]) -> dict[str, Any]:
            event_name = str(context.get("event") or "")
            matches: list[dict[str, Any]] = []
            matched_rules: list[dict[str, Any]] = []
            for rule in rule_index.get(event_name, ()):
                ok, velocity_detail = evaluate_rule_detail(
                    rule, context, velocity=sim_velocity, scope="simulate")
                if not ok:
                    continue
                matched_rules.append(rule)
                row = {"rule_id": rule.get("id"),
                       "enforcement": rule_enforcement(rule),
                       "severity": rule.get("severity")}
                if velocity_detail is not None:
                    row["velocity"] = velocity_detail
                matches.append(row)
            return {
                "event": context.get("event"),
                "matched": bool(matches),
                "matches": matches,
                "enforcement": strongest_enforcement(matched_rules) if matched_rules else None,
            }

        if single:
            result = _simulate_one(events[0])
            result.pop("event", None)
            return result
        return {"results": [_simulate_one(context) for context in events]}

    def _handle_response(self, peer: Peer, params: dict[str, Any]) -> dict[str, Any]:
        action = params.get("action")
        if action != "terminate_process":
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "supported response action: terminate_process")
        pid = _parse_int(params.get("process_id"), "process_id", minimum=1)
        refusal = self._terminate_refusal_reason(pid)
        if refusal:
            code = (p.ERR_FORBIDDEN if "declared protected process" in refusal
                    else p.ERR_INVALID_PARAMS)
            raise p.ProtocolError(
                code, refusal,
                details={"reason": "protected_process" if code == p.ERR_FORBIDDEN
                         else "protected_system_pid", "process_id": pid})
        create_time = params.get("create_time", 0)
        if isinstance(create_time, bool) or not isinstance(create_time, int) or create_time < 0:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "create_time must be int >= 0")
        reason = params.get("reason", "")
        if not isinstance(reason, str) or len(reason) > 512:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "reason must be a string <=512")
        try:
            result = self.backend.terminate_process(pid, create_time=create_time)
        except BackendError as exc:
            raise p.ProtocolError(p.ERR_BACKEND_UNAVAILABLE, str(exc),
                                  retryable=True) from exc
        ok = bool(result.get("terminated") or result.get("ok"))
        return {"action": action, "process_id": pid,
                "status": "completed" if ok else "failed", "result": result,
                "reason": reason}
