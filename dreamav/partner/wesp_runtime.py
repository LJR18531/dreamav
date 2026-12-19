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
import queue
import threading
import time
from collections import deque
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..ipc import protocol as p

WESP_EVENT_BUFFER_MAX = 5000
WESP_INGEST_QUEUE_MAX = 4096
WESP_SCAN_STRENGTHS = ("fast", "balanced", "deep", "all")
WESP_ACTIONS = ("status", "probe", "exports", "tagging_status", "rules",
                "native_rules", "rules_evaluate", "schema", "start", "stop",
                "events", "clear_events", "metrics")


def _invalid(message: str) -> p.ProtocolError:
    return p.ProtocolError(p.ERR_INVALID_PARAMS, message)


def _wesp_unavailable(action: str, message: str, *,
                      reason: str = "wesp_unavailable", retryable: bool = False,
                      code: int | None = None) -> p.ProtocolError:
    return p.ProtocolError(
        code if code is not None else p.ERR_BACKEND_UNAVAILABLE, message,
        retryable=retryable,
        details={"driver": "wesp", "action": action, "reason": reason})


WESP_OS_BELOW_WINDOWS_11_MESSAGE = (
    "当前系统低于 Windows 11，WESP 不可用：WESP 仅支持 Windows 11 25H2/26H2 预览版"
    "（26200.9818 / 26300.9818 及以上构建）"
)


def wesp_platform_summary(mock: bool = False) -> dict[str, Any]:
    """Return the loader-facing WESP platform summary for the current host."""
    try:
        from ..wesp.probe import probe
        doc = probe(False)
        if not isinstance(doc, dict):
            raise TypeError("probe returned a non-object result")
    except Exception as exc:  # noqa: BLE001 - startup notice must never block loader
        doc = {"ok": False, "installed": False, "loadable": False,
               "error": f"{type(exc).__name__}: {exc}"}
    below = bool(doc.get("os_below_windows_11")) or \
        str(doc.get("reason") or "") == "wesp_requires_windows_11"
    os_supported = bool(doc.get("os_supported", not below)) and not below
    installed = bool(doc.get("installed"))
    loadable = bool(doc.get("loadable"))
    reason = str(doc.get("reason") or "")
    error = str(doc.get("error") or "")
    if below:
        reason = "wesp_requires_windows_11"
        if not error:
            error = WESP_OS_BELOW_WINDOWS_11_MESSAGE
    return {
        "ok": bool(doc.get("ok", True)),
        "backend": "dreamav-wesp",
        "mock": bool(mock),
        "available": bool(mock or loadable),
        "installed": installed,
        "loadable": loadable,
        "os_supported": os_supported,
        "os_below_windows_11": below,
        "requires_windows_11": True,
        "preview_build_supported": bool(doc.get("preview_build_supported")),
        "admin": bool(doc.get("admin")),
        "test_mode": bool(doc.get("test_mode")),
        "windows": str(doc.get("windows") or ""),
        "build": str(doc.get("build") or ""),
        "reason": reason,
        "error": error,
    }


def wesp_os_warning(info: dict[str, Any] | None = None, *,
                    mock: bool | None = None) -> dict[str, Any] | None:
    """Build a structured warning when WESP is unavailable due to Windows < 11."""
    if not isinstance(info, dict):
        info = wesp_platform_summary(mock=bool(mock))
    if mock is None:
        mock = bool(info.get("mock"))
    below = bool(info.get("os_below_windows_11")) or \
        str(info.get("reason") or "") == "wesp_requires_windows_11"
    if not below:
        return None
    message = str(info.get("error") or "").strip() or WESP_OS_BELOW_WINDOWS_11_MESSAGE
    hint = (
        "当前加载器使用 Mock 后端（仅用于离线联调），真实 WESP 不可用；"
        "请改用自研驱动（DreamAVKernel R0）或 R3 用户态监控。"
        if mock else
        "WESP 仅支持 Windows 11 25H2/26H2 预览版；"
        "请改用自研驱动（DreamAVKernel R0）或 R3 用户态监控。"
    )
    return {
        "code": "wesp_requires_windows_11",
        "severity": "warning",
        "driver": "wesp",
        "reason": "wesp_requires_windows_11",
        "os_below_windows_11": True,
        "os_supported": False,
        "requires_windows_11": True,
        "message": message,
        "hint": hint,
    }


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
def _schema_document() -> dict[str, Any]:
    from ..wesp import constants, defense
    rules_by_event: dict[str, list[str]] = {}
    for rule in defense.RULES:
        for event_name in rule.events:
            rules_by_event.setdefault(event_name, []).append(rule.id)
    native_event_types = sorted({rule.event_type for rule in defense.NATIVE_BLOCK_RULES})
    events = []
    for code in sorted(constants.EVENT_TYPES):
        name = constants.EVENT_TYPES[code]
        events.append({
            "code": code,
            "name": name,
            "category": constants.EVENT_CATEGORY.get(code, "wesp"),
            "covered_by": sorted(rules_by_event.get(name, ())),
            "telemetry_only": name in defense.TELEMETRY_ONLY_EVENTS,
            "native_block_supported": code in native_event_types,
        })
    capabilities = [{"bit": bit, "name": name}
                    for bit, name in sorted(constants.EVENT_CAPABILITY_NAMES.items())]
    return {
        "schema_version": 1,
        "event_count": len(events),
        "events": events,
        "capabilities": capabilities,
        "scan_strengths": list(WESP_SCAN_STRENGTHS),
        "native_block_event_types": native_event_types,
        "rule_count": len(defense.RULES),
        "native_rule_count": len(defense.NATIVE_BLOCK_RULES),
        "limits": {
            "event_buffer_max": WESP_EVENT_BUFFER_MAX,
            "ingest_queue_max": WESP_INGEST_QUEUE_MAX,
            "events_limit": [1, 1000],
            "rules_evaluate_max_bytes": 65536,
        },
        "normalization": {
            "subject": ["pid", "parent_pid", "image", "command_line", "user", "sha256",
                        "signer", "parent_image"],
            "object": ["type", "path", "registry_path", "value_name", "target_pid",
                       "target_image", "desired_access", "remote", "flags", "device_type",
                       "pipe_name", "service_name", "thread_id"],
        },
    }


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
        "thread_id": "thread_id",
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
        self._lifecycle_lock = threading.Lock()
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
        self._active_options: dict[str, Any] = {}
        self._generation = 0
        self._closed = False
        self._ingest_queue: queue.Queue[tuple[int, int, dict[str, Any]] | None] = queue.Queue(
            maxsize=WESP_INGEST_QUEUE_MAX)
        self._ingest_thread: threading.Thread | None = None
        self._ingest_cond = threading.Condition(self._lock)
        self._ingest_done: dict[int, int] = {}
        self._ingest_processed = 0
        self._ingest_dropped = 0
        self._ingest_errors = 0
        self._ingest_last_error = ""

    # ------------------------------------------------------------- internals
    def _probe_document(self, check_registry: bool = False) -> dict[str, Any]:
        if self.mock:
            return {
                "ok": True, "mock": True, "installed": True, "loadable": True,
                "preview_build_supported": True, "admin": True, "test_mode": False,
                "os_supported": True, "os_below_windows_11": False,
                "requires_windows_11": True, "reason": "",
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

    def _ingest_stats_locked(self) -> dict[str, Any]:
        thread = self._ingest_thread
        return {
            "ingest_queue": self._ingest_queue.qsize(),
            "ingest_processed": self._ingest_processed,
            "ingest_dropped": self._ingest_dropped,
            "ingest_errors": self._ingest_errors,
            "ingest_last_error": self._ingest_last_error,
            "ingest_worker_alive": bool(thread is not None and thread.is_alive()),
        }

    def _reset_session_locked(self) -> None:
        self._events.clear()
        self._seq = 0
        self._dropped = 0
        self._callback_errors = 0
        self._callback_error = ""
        self._started_at = time.time()
        self._generation += 1
        self._ingest_done.clear()
        self._ingest_processed = 0
        self._ingest_dropped = 0
        self._ingest_errors = 0
        self._ingest_last_error = ""

    def _mark_ingest_done_locked(self, generation: int, seq: int,
                                 error: str = "") -> None:
        if error:
            self._ingest_errors += 1
            self._ingest_last_error = error[:1000]
        previous = self._ingest_done.get(generation, 0)
        if seq > previous:
            self._ingest_done[generation] = seq
        self._ingest_cond.notify_all()

    def _ensure_ingest_thread_locked(self) -> None:
        if self._closed:
            return
        thread = self._ingest_thread
        if thread is None or not thread.is_alive():
            thread = threading.Thread(target=self._ingest_loop, name="wesp-ingest", daemon=True)
            self._ingest_thread = thread
            thread.start()

    def _ingest_loop(self) -> None:
        while True:
            item = self._ingest_queue.get()
            try:
                if item is None:
                    return
                generation, seq, context = item
                with self._lock:
                    if self._closed:
                        return
                    active = generation == self._generation
                if active:
                    error = ""
                    try:
                        ingest = getattr(self.service, "ingest_wesp_event", None)
                        if callable(ingest):
                            ingest(context)
                    except Exception as exc:  # noqa: BLE001 - ingest must never kill the worker
                        error = f"{type(exc).__name__}: {exc}"
                    with self._lock:
                        self._ingest_processed += 1
                        self._mark_ingest_done_locked(generation, seq, error)
                else:
                    with self._lock:
                        self._ingest_processed += 1
                        self._mark_ingest_done_locked(generation, seq)
            finally:
                self._ingest_queue.task_done()

    def _on_event(self, item: Any, *, wait: bool = False,
                  timeout: float = 2.0) -> int:
        if not isinstance(item, dict):
            return 0
        event = copy.deepcopy(item)
        context = wesp_event_context(event)
        with self._lock:
            if self._closed:
                return 0
            if len(self._events) >= WESP_EVENT_BUFFER_MAX:
                self._dropped += 1
            self._seq += 1
            seq = self._seq
            generation = self._generation
            self._events.append({
                "seq": seq,
                "received_at": time.time(),
                "event": event,
                "category": str(context.get("category") or "wesp"),
                "matched": bool(event.get("rule") or event.get("defense_matches")
                                or event.get("blocked")),
            })
            self._ensure_ingest_thread_locked()
            try:
                self._ingest_queue.put_nowait((generation, seq, context))
            except queue.Full:
                self._ingest_dropped += 1
                self._mark_ingest_done_locked(generation, seq, "ingest queue full")
        if wait:
            deadline = time.monotonic() + max(0.0, float(timeout))
            with self._ingest_cond:
                while not self._closed and self._ingest_done.get(generation, 0) < seq:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self._ingest_cond.wait(remaining)
        return seq

    def inject_event(self, item: dict[str, Any], *, wait: bool = True,
                     timeout: float = 2.0) -> int:
        """Internal/test hook: publish a decoded WESP event through the buffer/rule hook."""
        if not isinstance(item, dict):
            raise _invalid("event must be an object")
        return self._on_event(item, wait=wait, timeout=timeout)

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
                    **self._ingest_stats_locked(),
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
                "options": copy.deepcopy(self._active_options),
                **self._ingest_stats_locked(),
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

    def schema(self) -> dict[str, Any]:
        document = _schema_document()
        return {"ok": True, "backend": "dreamav-wesp",
                **copy.deepcopy(document)}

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
                    self._reset_session_locked()
                self._mock_running = True
                self._mock_state = "monitoring"
                self._mock_options = {**options, "duration": duration}
                return {"ok": True, "backend": "dreamav-wesp", "mock": True,
                        "state": "monitoring", "running": True,
                        "already_running": already, "client": "mock-wesp-client",
                        "options": dict(self._mock_options),
                        "restarted": False}
        requested = {**options, "duration": duration}
        with self._lifecycle_lock:
            with self._lock:
                monitor = self._ensure_monitor()
                active = dict(self._active_options)
            try:
                before = monitor.status().get("state")
            except Exception:  # noqa: BLE001
                before = "unknown"
            running_states = ("starting", "monitoring", "degraded")
            restarted = False
            if before in running_states and active and active != requested:
                stopped = monitor.stop()
                if not stopped.get("ok"):
                    raise _wesp_unavailable(
                        "start",
                        "WESP 以新选项重启前停止旧实例失败: "
                        + str(stopped.get("error") or stopped.get("state") or "unknown"),
                        reason="wesp_stop_incomplete", retryable=True)
                before = "stopped"
                restarted = True
            result = monitor.start(
                duration, event_callback=self._on_event,
                defense_rules=defense_rules, active_block=active_block,
                file_events=file_events, all_events=all_events,
                dedupe_seconds=dedupe_seconds, scan_strength=scan_strength)
            if not result.get("ok"):
                message = str(result.get("error") or "WESP start failed")
                failure_reason = str(result.get("reason") or "")
                if failure_reason == "wesp_requires_windows_11":
                    raise _wesp_unavailable("start", message,
                                            reason="wesp_requires_windows_11",
                                            retryable=False)
                if failure_reason in ("wesp_runtime_missing", "wesp_preview_build_required"):
                    raise _wesp_unavailable("start", message, reason=failure_reason,
                                            retryable=False)
                if "管理员" in message:
                    raise _wesp_unavailable("start", message,
                                            reason="wesp_requires_admin",
                                            code=p.ERR_FORBIDDEN)
                raise _wesp_unavailable("start", message, retryable=True)
            already = bool(result.get("already_running")) or (
                before in running_states and not restarted)
            with self._lock:
                if not already:
                    # A fresh worker start resets the event stream and generation.
                    self._reset_session_locked()
                self._active_options = requested
                started_at = self._started_at
            return {"ok": True, "backend": "dreamav-wesp",
                    "started_at": started_at, **result, "restarted": restarted}

    def stop(self) -> dict[str, Any]:
        if self.mock:
            with self._lock:
                was_running = self._mock_running
                self._mock_running = False
                self._mock_state = "stopped"
                return {"ok": True, "backend": "dreamav-wesp", "mock": True,
                        "state": "stopped", "stopped": was_running}
        with self._lifecycle_lock:
            with self._lock:
                monitor = self._monitor
            if monitor is None:
                return {"ok": True, "backend": "dreamav-wesp", "state": "stopped",
                        "already_stopped": True}
            result = monitor.stop()
            if result.get("ok"):
                with self._lock:
                    self._active_options = {}
            return {"backend": "dreamav-wesp", **result}

    def events(self, params: dict[str, Any]) -> dict[str, Any]:
        limit = _int_param(params, "limit", 100, 1, 1000) or 100
        drain = _bool_param(params, "drain", False)
        since_seq = _int_param(params, "since_seq", 0, 0, 2**63 - 1) or 0
        event_name = params.get("event")
        if event_name is not None:
            if not isinstance(event_name, str) or not 1 <= len(event_name) <= 128:
                raise _invalid("event must be a non-empty string <=128")
        category = params.get("category")
        if category is not None:
            if not isinstance(category, str) or not 1 <= len(category) <= 64:
                raise _invalid("category must be a non-empty string <=64")
        matched_only = _bool_param(params, "matched_only", False)

        def _matches(record: dict[str, Any]) -> bool:
            if int(record.get("seq") or 0) <= since_seq:
                return False
            item = record.get("event") or {}
            if event_name is not None and str(item.get("event") or "") != event_name:
                return False
            if category is not None and str(record.get("category") or "") != category:
                return False
            if matched_only and not bool(record.get("matched")):
                return False
            return True

        with self._lock:
            snapshot = list(self._events)
            selected = [record for record in snapshot if _matches(record)]
            if drain:
                consumed = selected[:limit]
                consumed_ids = {id(record) for record in consumed}
                self._events = deque((record for record in snapshot
                                      if id(record) not in consumed_ids),
                                     maxlen=WESP_EVENT_BUFFER_MAX)
                records = copy.deepcopy(consumed)
            else:
                records = copy.deepcopy(selected[-limit:])
            remaining = len(self._events)
            dropped = self._dropped
        return {"ok": True, "backend": "dreamav-wesp",
                "events": records, "count": len(records),
                "remaining": remaining, "drained": drain,
                "dropped": dropped,
                "filters": {"since_seq": since_seq, "event": event_name,
                            "category": category, "matched_only": matched_only}}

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
                    "events": len(self._events),
                    "buffer_events": len(self._events),
                    "dropped": self._dropped,
                    "buffer_dropped": self._dropped,
                    **state, **self._ingest_stats_locked()}

    def close(self) -> None:
        with self._lifecycle_lock:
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
                    self._closed = True
                    self._generation += 1
                    thread = self._ingest_thread
                    self._ingest_cond.notify_all()
                if thread is not None and thread.is_alive():
                    try:
                        self._ingest_queue.put_nowait(None)
                    except queue.Full:
                        try:
                            self._ingest_queue.get_nowait()
                            self._ingest_queue.task_done()
                        except queue.Empty:
                            pass
                        try:
                            self._ingest_queue.put_nowait(None)
                        except queue.Full:
                            pass
                    thread.join(timeout=2.0)
                with self._lock:
                    self._events.clear()
                    self._ingest_thread = None
                    self._active_options = {}