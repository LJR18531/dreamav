"""Isolated WESP notification consumer."""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import signal
import struct
import sys
import threading
import time
import uuid
from collections import Counter
from queue import Empty, Full, Queue
from typing import Any

from ..config import PROJECT_ROOT
from .api import (
    BOOT_CAPTURE_FIELDS, BOOT_LOAD_DRIVER, CALLBACK, EVENT_CAPABILITY_MONITOR, EVENT_TYPES,
    FILE_SYSTEM_PATH_EVENTS, NOTIFICATION_VERSION, VOLUME_EVENTS, VOLUME_PATH_FIELDS,
    EventQueueDescriptor, FO_CLEANUP, FO_CREATE, FO_OPEN, FO_READ, FO_WRITE, GUID,
    PROCESS_COMMAND_LINE, PROCESS_CREATE, PROCESS_ID, PROCESS_IMAGE_NT_PATH, PROCESS_LOAD_IMAGE,
    PROCESS_TERMINATE, ProcessConfig, ProcessCreateConfig, ProcessLoadImageConfig, PublishedRule,
    REG_CREATE_KEY, REG_DELETE_VALUE_KEY, REG_SET_VALUE_KEY,
    RULE_ACTION_NOTIFY, RULE_LIFETIME_CLIENT_SESSION, RULE_UPDATE_ADD, RULE_UPDATE_REMOVE,
    RuleDescriptor, RuleUpdate, WespApi, WespError, capture_properties,
    decode_event, monitored_event_config,
)

_FILE_TYPES = (FO_CREATE, FO_OPEN, FO_READ, FO_WRITE, FO_CLEANUP)
_FILE_LEVELS = {
    "fast": {FO_CREATE},
    "balanced": {FO_CREATE, FO_WRITE},
    "deep": {FO_CREATE, FO_WRITE, FO_CLEANUP},
    "all": set(_FILE_TYPES),
}
_FIELD_CONFIG_EVENTS = (*VOLUME_EVENTS, BOOT_LOAD_DRIVER)
_PATH_EVENTS = (*FILE_SYSTEM_PATH_EVENTS, *_FIELD_CONFIG_EVENTS)
_FIELD_CONFIG_REJECTION = {0x80070032, 0x80070057}  # ERROR_NOT_SUPPORTED, E_INVALIDARG
_INTERESTING_FILE_EXT = (
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".msi", ".msix",
    ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta",
    ".jar", ".lnk", ".iso", ".img", ".zip", ".rar", ".7z", ".cab", ".url", ".reg",
)
_SUPPRESS_FILE_ROOTS = (
    "\\.venv\\", "\\site-packages\\", "\\node_modules\\", "\\pytest-of-",
    "\\data\\cache\\", "\\tools\\unpack_tools\\", "\\appdata\\local\\programs\\python\\",
    "\\appdata\\local\\programs\\deepseek harness\\",
)


def _file_event_policy(path: str) -> tuple[bool, str]:
    lower = path.lower().replace("/", "\\")
    project = str(PROJECT_ROOT).lower().rstrip("\\")
    if not lower or lower.startswith(project + "\\") or any(token in lower for token in _SUPPRESS_FILE_ROOTS):
        return False, ""
    roots = ("\\temp\\", "\\downloads\\", "\\startup\\", "\\desktop\\", "\\public\\", "\\appdata\\")
    name = lower.rsplit("\\", 1)[-1]
    clean_name = name.rstrip(" .")
    if not any(token in lower for token in roots) or not clean_name.endswith(_INTERESTING_FILE_EXT):
        return False, ""
    if name != clean_name:
        return True, "尾部空格/点伪装文件落地"
    if any(token in name for token in (".pdf.exe", ".jpg.exe", ".jpeg.exe", ".png.exe",
                                       ".doc.exe", ".docx.exe", ".xls.exe", ".txt.exe", ".zip.exe")):
        return True, "双扩展名伪装文件落地"
    if name in ("svchost.exe", "winlogon.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe"):
        return True, "系统进程名伪装文件落地"
    if "\\startup\\" in lower:
        return True, "启动目录文件落地"
    if "\\temp\\" in lower or "\\downloads\\" in lower:
        return True, "临时/下载目录可执行文件落地"
    if "\\appdata\\" in lower:
        return True, "AppData 用户可写目录可执行文件落地"
    return True, "用户可写目录可执行文件落地"


def _interesting_file(path: str) -> bool:
    return _file_event_policy(path)[0]


def _interesting_registry(path: str) -> bool:
    return any(token in path.lower() for token in (
        "\\currentversion\\run", "\\runonce", "\\winlogon", "image file execution options",
        "appinit_dlls", "\\policies\\explorer\\run", "\\currentversion\\policies\\run",
    ))


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False), flush=True)


class ProcessCreateMonitor:
    def __init__(self, client_id: str, name: str, altitude: str,
                 duration: float = 0.0, dedupe_seconds: float = 2.0,
                 file_events: bool = False, scan_strength: str = "deep",
                 all_events: bool = True) -> None:
        self.client_id = str(uuid.UUID(client_id))
        self.name = name
        self.altitude = altitude
        self.duration = max(0.0, duration)
        self.dedupe_seconds = max(0.0, dedupe_seconds)
        self.file_types = _FILE_LEVELS[scan_strength] if file_events else set()
        self.all_events = all_events
        self.api: WespApi | None = None
        self.client = ctypes.c_void_p()
        self.queue = ctypes.c_void_p()
        self.queue_id = GUID.from_uuid(uuid.uuid4())
        self.notification: int | None = None
        self.callback_ref = None
        self.connected_queue = False
        self.stop = threading.Event()
        self._callback_lock = threading.Lock()
        self._notification_in_use = False
        self._queue_disconnected = False
        self._callback_error = ""
        self._pending: Queue = Queue(maxsize=512)
        self._seen: dict[tuple, float] = {}
        self._rules: list[tuple[ctypes.c_void_p, tuple]] = []
        self._unconfirmed_rule_refs: list[tuple] = []
        self._published: dict[bytes, PublishedRule] = {}
        self._subscriptions: dict[int, dict] = {}
        self._counts: dict[int, Counter] = {}
        self._field_counts: dict[int, dict[str, Counter]] = {}
        self._field_errors: dict[int, dict[str, int]] = {}
        self._dropped = 0
        self._decode_errors = 0

    def _callback(self, notification: int, _context: int) -> None:
        with self._callback_lock:
            if self._queue_disconnected:
                return
            if not self._notification_in_use or not notification or notification != self.notification:
                self._callback_error = "WESP 返回了不在接收状态的通知对象"
                self.stop.set()
                return
            self._deliver(notification)

    def _deliver(self, notification: int) -> None:
        event = None
        try:
            if not self.stop.is_set():
                event = decode_event(notification, self.queue_id, self._published)
                if event is None:
                    self._decode_errors += 1
                else:
                    kind = event["event_type"]
                    counts = self._counts.setdefault(kind, Counter())
                    counts["received"] += 1
                    counts[event.get("field_status", "metadata")] += 1
                    if "field_states" in event:
                        fields = self._field_counts.setdefault(kind, {})
                        for field, state in event["field_states"].items():
                            fields.setdefault(field, Counter())[state] += 1
                    if "field_errors" in event:
                        self._field_errors.setdefault(kind, {}).update(event["field_errors"])
        except (ValueError, OSError):
            self._decode_errors += 1
        except Exception as exc:
            self._callback_error = f"WESP 通知解码失败: {type(exc).__name__}: {exc}"
            self.stop.set()
        finally:
            try:
                self.api._hresult("EspCompleteEventNotification", ctypes.c_void_p(notification))
            except WespError as exc:
                self._callback_error = str(exc)
                self.stop.set()
            else:
                self._notification_in_use = False
                if event is not None:
                    try:
                        self._pending.put_nowait(event)
                    except Full:
                        self._dropped += 1

    def _arm_if_idle(self) -> None:
        notification = ctypes.c_void_p(self.notification)
        with self._callback_lock:
            if self.stop.is_set() or self._notification_in_use:
                return
            self._notification_in_use = True
        self.api._hresult("EspArmEventNotification", self.queue, notification)

    def _consume(self, event: dict) -> None:
        event_type = event["event_type"]
        for field in ("path", "image"):
            raw = event.get(field, "")
            if raw.lower().startswith("\\device\\") and event_type not in VOLUME_EVENTS:
                from ..r0.filter_client import FilterError, native_to_dos_path

                try:
                    event[field] = native_to_dos_path(raw)
                    event[field + "_raw"] = raw
                except FilterError:
                    pass
        if event_type in _FILE_TYPES:
            ok, reason = _file_event_policy(event.get("path", ""))
            if not ok:
                return
            event.update(risk_reason=reason, risk_score=0.7 if "伪装" in reason else 0.55)
        elif 7000 <= event_type <= 7014 and not _interesting_registry(event.get("path", "")):
            return
        elif event_type in (PROCESS_LOAD_IMAGE, PROCESS_TERMINATE) and not _interesting_file(event.get("image", "")):
            return
        if self.dedupe_seconds and event_type != PROCESS_CREATE:
            key = (event_type, event.get("pid"), event.get("image"), event.get("path"),
                   event.get("control_code"))
            now = time.monotonic()
            last = self._seen.get(key)
            if last is not None and now - last < self.dedupe_seconds:
                return
            if len(self._seen) >= 2048:
                self._seen.clear()
            self._seen[key] = now
        _emit({"type": "event", **event})

    def _subscription(self, event_type: int, **fields: Any) -> None:
        row = self._subscriptions.setdefault(event_type, {"event_type": event_type,
                                                          "event": EVENT_TYPES[event_type]})
        row.update(fields)
        _emit({"type": "subscription", **row})

    def _config(self, event_type: int, fields: tuple[str, ...] | None) -> tuple[ctypes.Structure | ctypes.Array, tuple]:
        if fields is not None:
            return monitored_event_config(event_type, fields)
        if event_type == PROCESS_CREATE:
            config = ProcessCreateConfig()
            refs = capture_properties(config.process.process, (PROCESS_ID, PROCESS_IMAGE_NT_PATH,
                                                               PROCESS_COMMAND_LINE))
            config.original_command_line.include = 1
            return config, (refs,)
        if event_type == PROCESS_TERMINATE:
            config = ProcessConfig()
            return config, (capture_properties(config.process, (PROCESS_ID, PROCESS_IMAGE_NT_PATH)),)
        if event_type == PROCESS_LOAD_IMAGE:
            config = ProcessLoadImageConfig()
            return config, (capture_properties(config.process.process, (PROCESS_ID,)),
                            capture_properties(config.image_file.file, (2, 8)))

        slots = ()
        if event_type in _FILE_TYPES or event_type in FILE_SYSTEM_PATH_EVENTS:
            slots = ((960, (2, 8)),)
        elif event_type == REG_CREATE_KEY:
            slots = ((32, (2, 1)),)
        elif event_type in (REG_SET_VALUE_KEY, REG_DELETE_VALUE_KEY):
            slots = ((96, (2, 1)),)
        elif event_type in (5000, 6000):
            slots = ((1416, (1, 2)),)
        blob = (ctypes.c_ubyte * 2048)()
        refs = []
        for offset, ids in slots:
            values = (ctypes.c_uint32 * len(ids))(*ids)
            struct.pack_into("<I", blob, offset, 1)
            struct.pack_into("<I", blob, offset + 16, len(ids))
            struct.pack_into("<Q", blob, offset + 24, ctypes.addressof(values))
            refs.append(values)
        return blob, tuple(refs)

    def _field_profiles(self, event_type: int) -> tuple[tuple[str, ...], ...]:
        if event_type == BOOT_LOAD_DRIVER:
            return BOOT_CAPTURE_FIELDS, ("path", "registry_path"), ("path",), ("registry_path",), ()
        support = {}
        for field, prop in VOLUME_PATH_FIELDS.items():
            if self.stop.is_set():
                break
            try:
                supported = self.api.volume_property_supported(self.client, prop)
                support[field] = {"state": "supported" if supported else "unsupported"}
            except WespError as exc:
                support[field] = {"state": "unknown", "error": str(exc), "hresult": exc.hresult}
        self._subscriptions[event_type]["property_support"] = support
        fields = tuple(field for field, row in support.items() if row["state"] != "unsupported")
        return tuple(dict.fromkeys((fields, *((field,) for field in fields), ())))

    def _subscribe(self, event_type: int) -> bool:
        attempts: list[dict[str, Any]] = []
        self._subscription(event_type, state="preparing", stage="capabilities", created=False,
                           published=False, error="", hresult=None, attempts=attempts,
                           lifetime="client_session")
        profiles: tuple[tuple[str, ...] | None, ...] = (None,)
        if event_type in _FIELD_CONFIG_EVENTS:
            try:
                capabilities = self.api.event_capabilities(self.client, event_type)
            except WespError as exc:
                self._subscription(event_type, state="failed", error=str(exc), hresult=exc.hresult)
                return False
            self._subscriptions[event_type]["capabilities"] = capabilities
            if not capabilities & EVENT_CAPABILITY_MONITOR:
                self._subscription(event_type, state="unsupported", error="当前客户端没有 MONITOR 能力")
                return False
            profiles = self._field_profiles(event_type)
        for fields in profiles:
            if self.stop.is_set():
                return False
            self._subscription(event_type, state="preparing", stage="property_config",
                               requested_fields=fields, metadata_only=fields == (),
                               created=False, error="", hresult=None)
            config, refs = self._config(event_type, fields)
            rule_id = GUID.from_uuid(uuid.uuid4())
            rule = ctypes.c_void_p()
            desc = RuleDescriptor(id=rule_id, order_group=100, lifetime=RULE_LIFETIME_CLIENT_SESSION,
                                  event_type=event_type, event_config=ctypes.addressof(config),
                                  action=RULE_ACTION_NOTIFY, action_object=self.queue)
            stage = "create"
            try:
                self.api._hresult("EspCreateRule", ctypes.byref(desc), ctypes.byref(rule))
                if not rule:
                    raise WespError("EspCreateRule 返回空规则句柄")
                stage = "update"
                update = RuleUpdate(operation=RULE_UPDATE_ADD, rule=rule)
                self.api._hresult("EspUpdateRules", self.client, 0, 1, ctypes.byref(update))
            except WespError as exc:
                failure = {"stage": stage, "error": str(exc), "hresult": exc.hresult,
                           "requested_fields": fields, "created": stage == "update", "published": False}
                cleanup = {}
                if stage == "update":
                    try:
                        self.api._hresult("EspCloseRule", rule)
                    except WespError as close_error:
                        cleanup = {"cleanup_error": str(close_error), "cleanup_hresult": close_error.hresult}
                elif rule:
                    cleanup = {"cleanup_error": "创建失败但返回非空句柄，所有权未确认"}
                if cleanup:
                    self._unconfirmed_rule_refs.append((rule, desc, config, refs))
                attempts.append({**failure, **cleanup})
                self._subscription(event_type, state="failed", **failure, **cleanup)
                if cleanup or not fields or exc.hresult not in _FIELD_CONFIG_REJECTION:
                    return False
                continue
            self._rules.append((rule, (desc, config, refs)))
            self._published[bytes(rule_id)] = (event_type, fields)
            attempts.append({"stage": stage, "requested_fields": fields, "created": True, "published": True})
            full_fields = BOOT_CAPTURE_FIELDS if event_type == BOOT_LOAD_DRIVER else tuple(VOLUME_PATH_FIELDS)
            self._subscription(event_type, state="subscribed", stage=stage, rule=str(rule_id),
                               created=True, published=True,
                               reduced_fields=fields is not None and fields != full_fields)
            return True
        return False

    def _metrics(self) -> dict:
        with self._callback_lock:
            return {"type": "metrics", "counts": {kind: dict(counts) for kind, counts in self._counts.items()},
                    "fields": {kind: {field: dict(counts) for field, counts in fields.items()}
                               for kind, fields in self._field_counts.items()},
                    "field_errors": {kind: dict(errors) for kind, errors in self._field_errors.items()},
                    "dropped": self._dropped, "decode_errors": self._decode_errors}

    def start(self) -> None:
        if self.stop.is_set():
            return
        self.api = WespApi()
        if self.client_id not in self.api.enumerate_clients():
            self.api.register(self.client_id, self.name, self.altitude)
        self.client = self.api.connect(self.client_id)
        _emit({"type": "status", "state": "connected", "client": self.client_id})
        queue_desc = EventQueueDescriptor(self.queue_id, 1, 1, 4 * 1024 * 1024, NOTIFICATION_VERSION)
        self.api._hresult("EspCreateEventQueue", self.client, ctypes.byref(queue_desc), ctypes.byref(self.queue))
        self.callback_ref = CALLBACK(self._callback)
        self.api._hresult("EspConnectEventQueueWithCallback", self.queue, 1, self.callback_ref, None)
        self.connected_queue = True
        self.notification = self.api.allocate_notification()
        if not self.notification:
            raise WespError("EspAllocateEventNotification 返回空指针")
        requested = [PROCESS_CREATE, REG_CREATE_KEY, PROCESS_TERMINATE, PROCESS_LOAD_IMAGE,
                     REG_SET_VALUE_KEY, REG_DELETE_VALUE_KEY, *sorted(self.file_types)]
        if self.all_events:
            requested.extend((1, 2, 3, *_PATH_EVENTS, 3010, 3011, 5000, 6000, 8000, 8001))
        successes = 0
        for event_type in requested:
            if self.stop.is_set():
                break
            successes += self._subscribe(event_type)
            if self._unconfirmed_rule_refs:
                raise WespError("WESP 规则引用的释放未获确认，未启动通知接收")
        if not self.stop.is_set():
            if not successes:
                raise WespError("所有 WESP 订阅均未生效；请查看各事件状态")
            self._arm_if_idle()
            partial = successes != len(requested) or any(
                row.get("reduced_fields") for row in self._subscriptions.values())
            if not self.stop.is_set():
                _emit({"type": "status", "state": "degraded" if partial else "monitoring"})
        deadline = time.monotonic() + self.duration if self.duration else float("inf")
        next_metrics = time.monotonic() + 1
        while not self.stop.is_set() and time.monotonic() < deadline:
            self._arm_if_idle()
            now = time.monotonic()
            if now >= next_metrics:
                _emit(self._metrics())
                next_metrics = now + 1
            try:
                event = self._pending.get(timeout=min(0.2, max(0, deadline - now)))
            except Empty:
                continue
            self._consume(event)

    @property
    def notification_failed(self) -> bool:
        with self._callback_lock:
            return bool(self._callback_error)

    def close(self) -> bool:
        self.stop.set()
        if self.api is None:
            return True

        def cleanup(name: str, *args: Any) -> bool:
            try:
                self.api._hresult(name, *args)
                return True
            except WespError as exc:
                _emit({"type": "error", "error": str(exc), "stage": "cleanup", "hresult": exc.hresult})
                return False

        ok = not self._unconfirmed_rule_refs
        if not ok:
            _emit({"type": "error", "stage": "cleanup", "error": "有 WESP 规则引用的释放未获确认"})
        if self._published:
            updates = (RuleUpdate * len(self._published))(*(
                RuleUpdate(operation=RULE_UPDATE_REMOVE, rule_id=GUID.from_buffer_copy(raw))
                for raw in self._published
            ))
            ok = cleanup("EspUpdateRules", self.client, 0, len(updates), updates) and ok
        detached = not self.connected_queue
        if self.connected_queue:
            detached = cleanup("EspDisconnectEventQueue", self.queue)
            ok = detached and ok
        for rule, _ in self._rules:
            ok = cleanup("EspCloseRule", rule) and ok
        if self.queue:
            closed = cleanup("EspCloseEventQueue", self.queue)
            detached = detached or closed
            ok = closed and ok
        if self.client:
            ok = cleanup("EspDisconnectClient", self.client) and ok
        with self._callback_lock:
            self.connected_queue = not detached
            self._queue_disconnected = detached
            # The older client does not confirm return of an idle armed notification.
            deferred = bool(self.notification and (not detached or self._notification_in_use))
            if self.notification and not deferred:
                self.api.free_notification(ctypes.c_void_p(self.notification))
                self.notification = None
        _emit({**self._metrics(), "notification_release_deferred": deferred})
        if self._callback_error:
            _emit({"type": "error", "error": self._callback_error, "stage": "notification"})
        return ok


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser()
    parser.add_argument("--client-guid", required=True)
    parser.add_argument("--name", default="DreamAV WESP Client")
    parser.add_argument("--altitude", default="385000.12345")
    parser.add_argument("--duration", type=float, default=0)
    parser.add_argument("--dedupe-seconds", type=float, default=2.0)
    parser.add_argument("--file-events", action="store_true")
    parser.add_argument("--scan-strength", default="deep", choices=tuple(_FILE_LEVELS))
    parser.add_argument("--all-events", action="store_true")
    parser.add_argument("--control-stdin", action="store_true")
    args = parser.parse_args(argv)
    monitor = ProcessCreateMonitor(args.client_guid, args.name, args.altitude, args.duration,
                                   args.dedupe_seconds, args.file_events, args.scan_strength, args.all_events)

    def stop(_signum=None, _frame=None):
        monitor.stop.set()

    def wait_for_parent():
        try:
            os.read(sys.stdin.fileno(), 1)
        finally:
            stop()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    if args.control_stdin:
        threading.Thread(target=wait_for_parent, name="wesp-control", daemon=True).start()
    ok = False
    try:
        monitor.start()
        ok = True
    except (WespError, OSError, ValueError) as exc:
        _emit({"type": "error", "error": f"{type(exc).__name__}: {exc}"})
    finally:
        cleaned = monitor.close()
    if cleaned:
        _emit({"type": "status", "state": "stopped"})
    return 0 if ok and cleaned and not monitor.notification_failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
