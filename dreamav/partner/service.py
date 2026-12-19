"""Privileged request handler behind the DreamAV Partner Loader pipe."""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..ipc import protocol as p
from .backend import BackendError
from .config import Peer, PeerRegistry
from .engine import (ENFORCEMENT_STRENGTH, evaluate_rule, extract_kernel_block_hints,
                     rule_enforcement, rule_enabled, strongest_enforcement,
                     validate_event_context, validate_rule_for_loader)
from .rules import RuleStore, RuleStoreError

LOADER_VERSION = "1.0.0"
ALERT_QUEUE_LIMIT = 512
MAX_EVENT_CATEGORIES = set(p.EVENT_CATEGORIES)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _severity_rank(value: str) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(value, 0)


def _parse_int(value: Any, name: str, *, minimum: int = 0, maximum: int = 0xFFFFFFFF) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              f"{name} must be an integer in {minimum}..{maximum}")
    return value


class LoaderService:
    """Process-wide loader state; safe for concurrent pipe connections."""

    def __init__(self, registry: PeerRegistry, rule_store: RuleStore, backend: Any,
                 *, audit_path: str | os.PathLike[str] | None = None,
                 alert_queue_limit: int = ALERT_QUEUE_LIMIT) -> None:
        self.registry = registry
        self.rules = rule_store
        self.backend = backend
        self.alert_queue_limit = int(alert_queue_limit)
        self._lock = threading.RLock()
        self._audit_path = Path(audit_path) if audit_path else None
        self._audit_lock = threading.Lock()
        self._events: dict[str, deque[tuple[int, dict[str, Any]]]] = {}
        self._next_seq: dict[str, int] = {}
        self._acked: dict[str, int] = {}
        self._applied_process: set[str] = set()
        self._applied_registry: set[tuple[str, bool]] = set()
        self._published_ids: deque[str] = deque(maxlen=2048)
        self._published_set: set[str] = set()
        self._last_poll: dict[str, Any] = {"ok": None, "processed": 0, "error": ""}

    # ------------------------------------------------------------------ audit
    def _audit(self, peer_id: str, method: str, outcome: str, **details: Any) -> None:
        if self._audit_path is None:
            return
        row = {"ts": _utc_now(), "peer_id": peer_id, "method": method,
               "outcome": outcome, **details}
        try:
            line = json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
            with self._audit_lock:
                self._audit_path.parent.mkdir(parents=True, exist_ok=True)
                with self._audit_path.open("a", encoding="utf-8") as handle:
                    handle.write(line)
        except OSError:
            pass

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
            _severity_rank(str(item.get("severity") or "medium"))), reverse=True)[0]
        labels = [str(item) for item in (context.get("labels") or [])
                  if isinstance(item, str)][:24]
        labels.extend([f"partner:{peer.peer_id}", f"rule:{top_rule.get('id', '')}",
                       f"enforcement:{enforcement}", "dreamav-partner-loader"])
        subject = dict(context.get("subject") or {})
        obj = dict(context.get("object") or {})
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

    def _process_context_locked(self, context: dict[str, Any]) -> None:
        if not isinstance(context, dict) or not isinstance(context.get("event"), str):
            return
        for peer in self.registry.all():
            if not peer.enabled:
                continue
            try:
                rules = self.rules.list_rules(peer.peer_id)
            except RuleStoreError:
                continue
            matches = [rule for rule in rules if rule_enabled(rule) and evaluate_rule(rule, context)]
            if not matches:
                continue
            enforcement = strongest_enforcement(matches)
            if enforcement in ("block", "terminate") and not peer.has("response.request"):
                # A revoked response.request permission must immediately stop
                # active enforcement even though the rule file still exists.
                enforcement = "alert"
            action = "recorded" if enforcement == "record" else "alerted"
            action_result: dict[str, Any] = {}
            if enforcement in ("block", "terminate"):
                current_action = str(context.get("action") or "").lower()
                if current_action == "blocked":
                    action = "blocked"
                    action_result = {"ok": True, "blocked": True,
                                     "enforced_by": "kernel_driver"}
                elif context.get("category") == "process" \
                        and context.get("event") == "process_create":
                    pid = int((context.get("subject") or {}).get("pid") or 0)
                    if pid > 4 and pid != os.getpid():
                        create_time = int((context.get("subject") or {}).get("create_time") or 0)
                        try:
                            result = self.backend.terminate_process(pid, create_time=create_time)
                        except BackendError as exc:
                            result = {"ok": False, "terminated": False, "error": str(exc)}
                        action_result = dict(result)
                        action = "terminated" if result.get("terminated") else "action_failed"
                    else:
                        action_result = {"ok": False, "error": "invalid target pid"}
                        action = "action_failed"
                elif context.get("category") == "registry":
                    action = "block_requested"
                    action_result = {"ok": True, "note": "registry rule synced to driver list; "
                                                           "observed write cannot be rolled back by loader"}
                else:
                    action = "alerted"
                    action_result = {"ok": False, "note": "no active response primitive for event"}
            event = self._make_alert_event(peer, context, matches, enforcement, action,
                                           action_result)
            self._queue_event_locked(peer.peer_id, event)
            self._audit(peer.peer_id, "event.matched", "ok", rule_ids=[
                rule.get("id") for rule in matches], action=action, enforcement=enforcement)

    def _poll_backend_locked(self, limit: int = 256) -> dict[str, Any]:
        try:
            raw_events = self.backend.drain_events(int(limit))
        except BackendError as exc:
            self._last_poll = {"ok": False, "processed": 0, "error": str(exc)}
            return dict(self._last_poll)
        processed = 0
        for context in raw_events or []:
            if isinstance(context, dict):
                self._process_context_locked(context)
                processed += 1
        self._last_poll = {"ok": True, "processed": processed, "error": ""}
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
                rules = self.rules.list_rules(peer.peer_id)
            except RuleStoreError as exc:
                report["errors"].append({"peer_id": peer.peer_id, "error": str(exc)})
                continue
            for rule in rules:
                if not rule_enabled(rule):
                    continue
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

    # --------------------------------------------------------------- request API
    def handle_request(self, peer: Peer, method: str, params: dict[str, Any]) -> dict[str, Any]:
        """Execute one authenticated request.  Raises ``ProtocolError`` on failure."""
        if not isinstance(params, dict):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "params must be an object")
        with self._lock:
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
            if method not in ("system.info", "driver.status", "events.poll", "alerts.list"):
                self._audit(peer.peer_id, method, outcome or "ok")
            return result

    def _dispatch_locked(self, peer: Peer, method: str,
                         params: dict[str, Any]) -> tuple[dict[str, Any], str]:
        if method in ("session.ping", "session.bye"):
            return {"pong": True, "ts": _utc_now(), "peer_id": peer.peer_id}, "ok"

        if method in ("system.info", "loader.info"):
            self._require_permission(peer, "system.read")
            info = {
                "name": "DreamAV Partner Loader",
                "loader_version": LOADER_VERSION,
                "protocol_version": p.PROTOCOL_VERSION,
                "protocol_supported": list(p.SUPPORTED_VERSIONS),
                "peer": peer.public_dict(),
                "backend": self.backend.info(),
            }
            return info, "ok"

        if method == "system.capabilities":
            self._require_permission(peer, "system.read")
            return {
                "methods": [
                    "session.ping", "session.bye", "system.info", "system.capabilities",
                    "driver.status", "rules.list", "rules.get", "rules.validate",
                    "rules.simulate", "rules.evaluate", "rules.create", "rules.update",
                    "rules.delete", "rules.set_enabled", "events.poll", "events.ack",
                    "events.publish", "alerts.list", "response.request",
                ],
                "rule_schema": "dreamav.rule.v1",
                "rule_enforcements": ["record", "alert", "block", "terminate"],
                "rule_limits": {"max_rules": peer.max_rules,
                                "max_condition_nodes": p.MAX_RULE_NODES,
                                "max_rule_bytes": p.MAX_RULE_BYTES},
                "event_categories": sorted(MAX_EVENT_CATEGORIES),
                "permissions": sorted(peer.permissions),
                "kernel_sync": "additive block list sync for simple exact process/registry leaves",
                "backend": self.backend.info(),
            }, "ok"

        if method == "driver.status":
            self._require_permission(peer, "system.read")
            result = {"backend": self.backend.status(), "last_poll": dict(self._last_poll)}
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

        if method == "rules.get":
            self._require_permission(peer, "rules.read")
            rule_id = self._require_rule_id(params)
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

        if method in ("rules.simulate", "rules.evaluate"):
            self._require_permission(peer, "rules.simulate")
            return self._handle_evaluate(peer, params, single=(method == "rules.simulate")), "ok"

        if method == "rules.create":
            self._require_permission(peer, "rules.write")
            rule = validate_rule_for_loader(params.get("rule"))
            self._check_rule_write_permission(peer, rule)
            created = self.rules.create_rule(peer.peer_id, rule, max_rules=peer.max_rules)
            sync = self._sync_backend_locked()
            return {"rule": created, "sync": sync}, "ok"

        if method == "rules.update":
            self._require_permission(peer, "rules.write")
            rule_id = self._require_rule_id(params)
            rule = validate_rule_for_loader(params.get("rule"))
            if rule["id"] != rule_id:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "rule.id must match the rule_id being updated")
            self._check_rule_write_permission(peer, rule)
            updated = self.rules.update_rule(peer.peer_id, rule_id, rule,
                                             max_rules=peer.max_rules)
            sync = self._sync_backend_locked()
            return {"rule": updated, "sync": sync}, "ok"

        if method == "rules.delete":
            self._require_permission(peer, "rules.write")
            rule_id = self._require_rule_id(params)
            deleted = self.rules.delete_rule(peer.peer_id, rule_id)
            sync = self._sync_backend_locked()
            return {**deleted, "sync": sync}, "ok"

        if method == "rules.set_enabled":
            self._require_permission(peer, "rules.write")
            rule_id = self._require_rule_id(params)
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
        if "rule" in params:
            rule = validate_rule_for_loader(params.get("rule"))
            rules = [rule]
        elif "rule_id" in params:
            rule_id = self._require_rule_id(params)
            rule = self.rules.get_rule(peer.peer_id, rule_id)
            if rule is None:
                raise p.ProtocolError(p.ERR_NOT_FOUND, f"rule not found: {rule_id}",
                                      details={"rule_id": rule_id})
            rules = [rule]
        else:
            rules = [rule for rule in self.rules.list_rules(peer.peer_id) if rule_enabled(rule)]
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
        if single:
            matches = [rule for rule in rules if evaluate_rule(rule, events[0])]
            return {
                "matched": bool(matches),
                "matches": [{"rule_id": rule.get("id"),
                             "enforcement": rule_enforcement(rule),
                             "severity": rule.get("severity")} for rule in matches],
                "enforcement": strongest_enforcement(matches) if matches else None,
            }
        results = []
        for context in events:
            matches = [rule for rule in rules if evaluate_rule(rule, context)]
            results.append({
                "event": context.get("event"),
                "matched": bool(matches),
                "matches": [{"rule_id": rule.get("id"),
                             "enforcement": rule_enforcement(rule),
                             "severity": rule.get("severity")} for rule in matches],
                "enforcement": strongest_enforcement(matches) if matches else None,
            })
        return {"results": results}

    def _handle_response(self, peer: Peer, params: dict[str, Any]) -> dict[str, Any]:
        action = params.get("action")
        if action != "terminate_process":
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "supported response action: terminate_process")
        pid = _parse_int(params.get("process_id"), "process_id", minimum=1)
        if pid in (4, os.getpid()):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "refusing to terminate protected/system pid")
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