"""WESP (Windows Endpoint Security Platform) support for the partner loader.

WESP is a Windows user-mode endpoint security framework (``espclient.dll`` +
``wesp.sys``).  The partner loader owns the single WESP monitor/worker and
exposes its probe, active-defense rule catalog/evaluation, native block rule
catalog, lifecycle and event stream through ``drivers.invoke(driver="wesp")``.
WESP events are normalized and fed through the same partner rule engine as
DreamAV driver events, so built-in and partner ``dreamav.rule.v1`` rules can
match, alert and respond to WESP telemetry.
"""
from __future__ import annotations

import copy
import json
import threading
import time
from collections import deque
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..ipc import protocol as p

WESP_EVENT_BUFFER_MAX = 5000
WESP_SCAN_STRENGTHS = ("fast", "balanced", "deep", "all")
WESP_ACTIONS = ("status", "probe", "exports", "tagging_status", "rules",
                "native_rules", "rules_evaluate", "start", "stop", "events",
                "clear_events", "metrics")


def _invalid(message: str) -> p.ProtocolError:
    return p.ProtocolError(p.ERR_INVALID_PARAMS, message)


def _wesp_unavailable(action: str, message: str, *,
                      reason: str = "wesp_unavailable", retryable: bool = False,
                      code: int | None = None) -> p.ProtocolError:
    return p.ProtocolError(
        code if code is not None else p.ERR_BACKEND_UNAVAILABLE, message,
        retryable=retryable,
        details={"driver": "wesp", "action": action, "reason": reason})


def _bool_param(params: dict[str, Any], name: str, default: bool) -> bool:
    value = params.get(name, default)
    if not isinstance(value, bool):
        raise _invalid(f"{name} must be a boolean")
    return value


def _number_param(params: dict[str, Any], name: str, default: float,
                  minimum: float, maximum: float) -> float:
    value = params.get(name, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not minimum <= float(value) <= maximum:
        raise _invalid(f"{name} must be a number in {minimum}..{maximum}")
    return float(value)


def _int_param(params: dict[str, Any], name: str, default: int | None,
               minimum: int, maximum: int) -> int | None:
    if name not in params or params[name] is None:
        return default
    value = params[name]
    if isinstance(value, bool) or not isinstance(value, int) \
            or not minimum <= value <= maximum:
        raise _invalid(f"{name} must be an integer in {minimum}..{maximum}")
    return int(value)


@lru_cache(maxsize=1)
def _defense_catalog() -> dict[str, Any]:
    from ..wesp import defense
    rows = []
    for rule in defense.RULES:
        rows.append({
            "id": rule.id,
            "label": rule.label,
            "events": list(rule.events),
            "severity": rule.severity,
            "verdict": rule.verdict or defense.VERDICT_BY_SEVERITY.get(rule.severity, ""),
            "description": rule.description,
            "mitre": list(rule.mitre),
            "action_hint": rule.action_hint,
        })
    return {"rules": rows, "summary": defense.catalog_summary()}


@lru_cache(maxsize=1)
def _native_rules_catalog() -> tuple[dict[str, Any], ...]:
    from ..wesp import defense
    return tuple({
        "id": rule.id,
        "event_type": rule.event_type,
        "property_id": rule.property_id,
        "pattern": rule.pattern,
        "reason": rule.reason,
        "case_sensitive": rule.case_sensitive,
        "order_group": rule.order_group,
        "description": rule.description,
    } for rule in defense.NATIVE_BLOCK_RULES)


def wesp_event_context(item: dict[str, Any]) -> dict[str, Any]:
    """Normalize a decoded WESP event into a partner rule context."""
    from ..wesp import constants
    name = str(item.get("event") or "").strip() or "unknown"
    code = item.get("event_type")
    category = ""
    if isinstance(code, int) and not isinstance(code, bool):
        category = constants.EVENT_CATEGORY.get(code, "")
    if not category:
        if name.startswith("process"):
            category = "process"
        elif name.startswith("thread"):
            category = "thread"
        elif name.startswith("reg_"):
            category = "registry"
        elif name.startswith("file_"):
            category = "file_object"
        elif name.startswith("fs_"):
            category = "file_system"
        elif name.startswith("volume_"):
            category = "volume"
        elif name.startswith("pipe"):
            category = "pipe"
        elif name.startswith("mailslot"):
            category = "mailslot"
        elif name.startswith("ob_"):
            category = "object_manager"
        else:
            category = "wesp"

    pid = item.get("pid", item.get("process_id", 0))
    if not isinstance(pid, int) or isinstance(pid, bool):
        try:
            pid = int(pid or 0)
        except (TypeError, ValueError):
            pid = 0
    parent_pid = item.get("parent_pid", item.get("ppid", 0))
    if not isinstance(parent_pid, int) or isinstance(parent_pid, bool):
        try:
            parent_pid = int(parent_pid or 0)
        except (TypeError, ValueError):
            parent_pid = 0

    image = str(item.get("image") or item.get("image_path") or "")
    command_line = str(item.get("command_line") or item.get("command") or "")
    path = str(item.get("path") or item.get("file_path") or "")
    subject: dict[str, Any] = {
        "pid": pid,
        "parent_pid": parent_pid,
        "image": image,
        "command_line": command_line,
        "user": str(item.get("user") or item.get("user_sid") or ""),
        "sha256": str(item.get("sha256") or ""),
        "signer": str(item.get("signer") or ""),
    }
    if item.get("parent_image"):
        subject["parent_image"] = str(item["parent_image"])
    obj: dict[str, Any] = {"type": category, "path": path}
    if category == "registry":
        obj["registry_path"] = path
    mapping = {
        "value_name": "value_name",
        "target_pid": "target_pid",
        "target_image": "target_image",
        "desired_access": "desired_access",
        "remote": "remote",
        "flags": "flags",
        "device_type": "device_type",
        "pipe_name": "pipe_name",
        "service_name": "service_name",
    }
    for source, target in mapping.items():
        if source in item and item[source] is not None:
            obj[target] = item[source]
    return {
        "event": name,
        "source": "wesp",
        "category": category,
        "action": "observed",
        "subject": subject,
        "object": obj,
        "raw": copy.deepcopy(item),
    }


class WespRuntime:
    """Loader-owned WESP monitor/probe/rule surface (real or deterministic mock)."""

    def __init__(self, service: Any, *, mock: bool = False):
        self.service = service
        self.mock = bool(mock)
        self._lock = threading.RLock()
        self._monitor: Any | None = None
        self._events: deque[dict[str, Any]] = deque(maxlen=WESP_EVENT_BUFFER_MAX)
        self._seq = 0
        self._dropped = 0
        self._callback_errors = 0
        self._callback_error = ""
        self._started_at = 0.0
        self._mock_running = False
        self._mock_state = "stopped"
        self._mock_options: dict[str, Any] = {}

    # ------------------------------------------------------------- internals
    def _probe_document(self, check_registry: bool = False) -> dict[str, Any]:
        if self.mock:
            return {
                "ok": True, "mock": True, "installed": True, "loadable": True,
                "preview_build_supported": True, "admin": True, "test_mode": False,
                "dll": "mock://espclient.dll", "driver": "mock://wesp.sys",
                "windows": "mock-windows", "build": "26300.9818",
                "registered_clients": [], "error": "",
                "exports": {"required": [], "available": [], "missing": []},
                "debug_tagging": {
                    "mock": True, "ready": True, "integrity_check": True,
                    "token_claim_found": True, "effective_debug_permission": True,
                },
            }
        try:
            from ..wesp.probe import probe
            return probe(check_registry)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "installed": False, "loadable": False,
                    "error": f"{type(exc).__name__}: {exc}"}

    def _callback_state(self) -> dict[str, Any]:
        monitor = self._monitor
        if monitor is not None and not self.mock:
            try:
                status = monitor.status()
                return {"metrics": status.get("metrics", {}),
                        "subscriptions": status.get("subscriptions", []),
                        "callback_errors": status.get("callback_errors", 0),
                        "callback_error": status.get("callback_error", ""),
                        "policy": status.get("policy", {}),
                        "defense": status.get("defense", {})}
            except Exception:  # noqa: BLE001
                pass
        return {"metrics": {}, "subscriptions": [],
                "callback_errors": self._callback_errors,
                "callback_error": self._callback_error,
                "policy": {}, "defense": {}}

    def _on_event(self, item: Any) -> None:
        if not isinstance(item, dict):
            return
        event = copy.deepcopy(item)
        context = wesp_event_context(event)
        with self._lock:
            if len(self._events) >= WESP_EVENT_BUFFER_MAX:
                self._dropped += 1
            self._seq += 1
            self._events.append({
                "seq": self._seq,
                "received_at": time.time(),
                "event": event,
            })
        try:
            ingest = getattr(self.service, "ingest_wesp_event", None)
            if callable(ingest):
                ingest(context)
        except Exception as exc:  # noqa: BLE001 - never kill the WESP reader thread
            with self._lock:
                self._callback_errors += 1
                self._callback_error = f"{type(exc).__name__}: {exc}"[:1000]

    def inject_event(self, item: dict[str, Any]) -> int:
        """Internal/test hook: publish a decoded WESP event through the buffer/rule hook."""
        if not isinstance(item, dict):
            raise _invalid("event must be an object")
        self._on_event(item)
        return self._seq

    def _ensure_monitor(self) -> Any:
        if self._monitor is not None:
            return self._monitor
        from ..config import PROJECT_ROOT
        from ..guard.rules import RuleSet
        from ..wesp.monitor import WespMonitor
        feature_dir = Path(getattr(self.service, "feature_dir", Path.home() / ".dreamav"))
        rules = RuleSet(None, PROJECT_ROOT, feature_dir)
        self._monitor = WespMonitor(rules)
        return self._monitor

    # --------------------------------------------------------------- actions
    def driver_status(self) -> dict[str, Any]:
        status = self.status()
        if self.mock:
            status["available"] = True
            return status
        available = bool(status.get("loadable"))
        status["available"] = available
        if not available:
            status.setdefault("reason", "wesp_unavailable")
            if not status.get("error"):
                status["error"] = "WESP 不可用（需要 Windows 11 25H2/26H2 预览版与 espclient.dll/wesp.sys）"
        return status

    def status(self) -> dict[str, Any]:
        if self.mock:
            with self._lock:
                running = self._mock_running
                state = "monitoring" if running else "stopped"
                base = self._probe_document()
                return {
                    "ok": True, "backend": "dreamav-wesp", "mock": True,
                    **base,
                    "state": state, "running": running,
                    "started_at": self._started_at,
                    "events": len(self._events),
                    "buffer_events": len(self._events),
                    "buffer_dropped": self._dropped,
                    "last_event": copy.deepcopy(self._events[-1]) if self._events else None,
                    "subscriptions": [], "metrics": dict(self._mock_options),
                    "callback_errors": self._callback_errors,
                    "callback_error": self._callback_error,
                    "error": "", "defense": _defense_catalog()["summary"],
                    "options": dict(self._mock_options),
                }
        with self._lock:
            monitor = self._monitor
            base: dict[str, Any]
            if monitor is None:
                probe_doc = self._probe_document(True)
                base = {**probe_doc, "state": "stopped", "running": False,
                        "subscriptions": [], "metrics": {},
                        "error": probe_doc.get("error", "")}
            else:
                try:
                    base = monitor.status()
                except Exception as exc:  # noqa: BLE001
                    base = {**self._probe_document(False), "state": "error",
                            "running": False, "error": f"{type(exc).__name__}: {exc}"}
            state = str(base.get("state") or "stopped")
            running = bool(base.get("running"))
            return {
                "ok": True, "backend": "dreamav-wesp", **base,
                "state": state, "running": running,
                "started_at": self._started_at,
                "buffer_events": len(self._events),
                "buffer_dropped": self._dropped,
                "last_event": copy.deepcopy(self._events[-1]) if self._events else None,
                "callback_errors": self._callback_errors,
                "callback_error": self._callback_error,
            }

    def probe(self) -> dict[str, Any]:
        doc = self._probe_document(False)
        return {"ok": bool(doc.get("ok", True)), "backend": "dreamav-wesp", **doc}

    def exports(self) -> dict[str, Any]:
        if self.mock:
            return {"ok": True, "backend": "dreamav-wesp", "mock": True,
                    "required": [], "available": [], "missing": []}
        try:
            from ..wesp.api import WespApi
            coverage = WespApi().export_coverage()
            return {"ok": True, "backend": "dreamav-wesp", **coverage}
        except Exception as exc:  # noqa: BLE001
            raise _wesp_unavailable("exports", f"WESP API exports unavailable: {exc}") from exc

    def tagging_status(self, params: dict[str, Any]) -> dict[str, Any]:
        image_path = params.get("image_path")
        if image_path is not None:
            if not isinstance(image_path, str) or not image_path.strip() \
                    or len(image_path) > 1024 or "\x00" in image_path:
                raise _invalid("image_path must be a non-empty string <=1024 without NUL")
            image_path = image_path.strip()
        if self.mock:
            return {"ok": True, "backend": "dreamav-wesp", "mock": True,
                    "ready": True, "integrity_check": True, "token_claim_found": True,
                    "effective_debug_permission": True, "image_path": image_path or ""}
        try:
            from ..wesp.tagging import debug_tagging_status
            result = debug_tagging_status(image_path)
            return {"ok": True, "backend": "dreamav-wesp", **dict(result)}
        except Exception as exc:  # noqa: BLE001
            raise _wesp_unavailable("tagging_status",
                                    f"WESP debug tagging status failed: {exc}") from exc

    def rules(self) -> dict[str, Any]:
        catalog = _defense_catalog()
        return {"ok": True, "backend": "dreamav-wesp",
                "rule_count": catalog["summary"]["rule_count"],
                "summary": copy.deepcopy(catalog["summary"]),
                "rules": copy.deepcopy(catalog["rules"])}

    def native_rules(self, params: dict[str, Any]) -> dict[str, Any]:
        event_type = _int_param(params, "event_type", None, 1, 100000)
        rows = list(_native_rules_catalog())
        if event_type is not None:
            rows = [row for row in rows if row["event_type"] == event_type]
        return {"ok": True, "backend": "dreamav-wesp",
                "event_type": event_type, "count": len(rows),
                "rules": copy.deepcopy(rows)}

    def rules_evaluate(self, params: dict[str, Any]) -> dict[str, Any]:
        event = params.get("event")
        if not isinstance(event, dict):
            raise _invalid("event must be an object")
        name = event.get("event")
        if not isinstance(name, str) or not 1 <= len(name) <= 128:
            raise _invalid("event.event must be a non-empty string <=128")
        try:
            encoded = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise _invalid(f"event is not JSON-serializable: {exc}") from exc
        if len(encoded.encode("utf-8")) > 65536:
            raise _invalid("event exceeds 64 KiB")
        try:
            from ..wesp.defense import evaluate_event
            matches = evaluate_event(copy.deepcopy(event))
        except Exception as exc:  # noqa: BLE001
            raise _invalid(f"invalid WESP event: {type(exc).__name__}: {exc}") from exc
        return {"ok": True, "backend": "dreamav-wesp",
                "event": name, "count": len(matches), "matches": matches,
                "primary_match": matches[0] if matches else None}

    def start(self, params: dict[str, Any]) -> dict[str, Any]:
        duration = _number_param(params, "duration", 0.0, 0.0, 86400.0)
        defense_rules = _bool_param(params, "defense_rules", True)
        active_block = _bool_param(params, "active_block", False)
        file_events = _bool_param(params, "file_events", False)
        all_events = _bool_param(params, "all_events", True)
        dedupe_seconds = _number_param(params, "dedupe_seconds", 2.0, 0.0, 60.0)
        scan_strength = params.get("scan_strength", "deep")
        if not isinstance(scan_strength, str) or scan_strength not in WESP_SCAN_STRENGTHS:
            raise _invalid("scan_strength must be one of: " + ", ".join(WESP_SCAN_STRENGTHS))
        options = {"defense_rules": defense_rules, "active_block": active_block,
                   "file_events": file_events, "all_events": all_events,
                   "dedupe_seconds": dedupe_seconds, "scan_strength": scan_strength}
        if self.mock:
            with self._lock:
                already = self._mock_running
                if not already:
                    self._events.clear()
                    self._seq = 0
                    self._dropped = 0
                    self._callback_errors = 0
                    self._callback_error = ""
                    self._started_at = time.time()
                self._mock_running = True
                self._mock_state = "monitoring"
                self._mock_options = {**options, "duration": duration}
                return {"ok": True, "backend": "dreamav-wesp", "mock": True,
                        "state": "monitoring", "running": True,
                        "already_running": already, "client": "mock-wesp-client",
                        "options": dict(self._mock_options)}
        with self._lock:
            monitor = self._ensure_monitor()
            try:
                before = monitor.status().get("state")
            except Exception:  # noqa: BLE001
                before = "unknown"
            result = monitor.start(
                duration, event_callback=self._on_event,
                defense_rules=defense_rules, active_block=active_block,
                file_events=file_events, all_events=all_events,
                dedupe_seconds=dedupe_seconds, scan_strength=scan_strength)
            if not result.get("ok"):
                message = str(result.get("error") or "WESP start failed")
                if "管理员" in message:
                    raise _wesp_unavailable("start", message,
                                            reason="wesp_requires_admin",
                                            code=p.ERR_FORBIDDEN)
                raise _wesp_unavailable("start", message, retryable=True)
            already = bool(result.get("already_running")) or before in ("starting", "monitoring", "degraded")
            if not already or result.get("state") == "starting":
                # A fresh worker start resets the event stream.
                if not already:
                    with self._lock:
                        self._events.clear()
                        self._seq = 0
                        self._dropped = 0
                        self._callback_errors = 0
                        self._callback_error = ""
                    self._started_at = time.time()
            return {"ok": True, "backend": "dreamav-wesp",
                    "started_at": self._started_at, **result}

    def stop(self) -> dict[str, Any]:
        if self.mock:
            with self._lock:
                was_running = self._mock_running
                self._mock_running = False
                self._mock_state = "stopped"
                return {"ok": True, "backend": "dreamav-wesp", "mock": True,
                        "state": "stopped", "stopped": was_running}
        with self._lock:
            monitor = self._monitor
            if monitor is None:
                return {"ok": True, "backend": "dreamav-wesp", "state": "stopped",
                        "already_stopped": True}
            result = monitor.stop()
            return {"backend": "dreamav-wesp", **result}

    def events(self, params: dict[str, Any]) -> dict[str, Any]:
        limit = _int_param(params, "limit", 100, 1, 1000) or 100
        drain = _bool_param(params, "drain", False)
        with self._lock:
            if drain:
                records = []
                for _ in range(min(limit, len(self._events))):
                    records.append(copy.deepcopy(self._events.popleft()))
            else:
                snapshot = list(self._events)
                records = copy.deepcopy(snapshot[-limit:])
            remaining = len(self._events)
        return {"ok": True, "backend": "dreamav-wesp",
                "events": records, "count": len(records),
                "remaining": remaining, "drained": drain,
                "dropped": self._dropped}

    def clear_events(self, params: dict[str, Any]) -> dict[str, Any]:
        if params.get("confirm") is not True:
            raise _invalid("confirm=true is required for clear_events")
        with self._lock:
            cleared = len(self._events)
            self._events.clear()
        return {"ok": True, "backend": "dreamav-wesp",
                "cleared": cleared, "remaining": 0}

    def metrics(self) -> dict[str, Any]:
        state = self._callback_state()
        with self._lock:
            return {"ok": True, "backend": "dreamav-wesp",
                    "events": len(self._events), "dropped": self._dropped,
                    **state}

    def close(self) -> None:
        try:
            if self.mock:
                with self._lock:
                    self._mock_running = False
                    self._mock_state = "stopped"
            else:
                with self._lock:
                    monitor = self._monitor
                if monitor is not None:
                    try:
                        monitor.stop()
                    except Exception:  # noqa: BLE001 - best effort cleanup
                        pass
        finally:
            with self._lock:
                self._events.clear()