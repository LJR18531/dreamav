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
    BOOT_CAPTURE_FIELDS,
    BOOT_LOAD_DRIVER,
    CALLBACK,
    COMPARISON_TYPE_STRING,
    EVENT_CAPABILITY_BLOCK,
    EVENT_CAPABILITY_MONITOR,
    EVENT_TYPES,
    FILE_SYSTEM_PATH_EVENTS,
    FO_CLEANUP,
    FO_CREATE,
    FO_OPEN,
    FO_READ,
    FO_WRITE,
    GUID,
    NOTIFICATION_VERSION,
    PROCESS_COMMAND_LINE,
    PROCESS_CREATE,
    PROCESS_ID,
    PROCESS_IMAGE_DOS_PATH,
    PROCESS_IMAGE_NT_PATH,
    PROCESS_LOAD_IMAGE,
    PROCESS_TERMINATE,
    REG_CREATE_KEY,
    REG_DELETE_VALUE_KEY,
    REG_SET_VALUE_KEY,
    RULE_ACTION_BLOCK,
    RULE_ACTION_NOTIFY,
    RULE_LIFETIME_CLIENT_SESSION,
    RULE_UPDATE_ADD,
    RULE_UPDATE_REMOVE,
    VOLUME_EVENTS,
    VOLUME_PATH_FIELDS,
    EventQueueDescriptor,
    ObCreateHandleConfig,
    ObDuplicateHandleConfig,
    ProcessConfig,
    ProcessCreateConfig,
    ProcessLoadImageConfig,
    PublishedRule,
    RuleDescriptor,
    RuleUpdate,
    ThreadCreateConfig,
    WespApi,
    WespError,
    capture_properties,
    decode_event,
    make_pattern_comparison,
    monitored_event_config,
)
from .defense import NATIVE_BLOCK_RULES, evaluate_event

THREAD_CREATE = 1
OB_CREATE_HANDLE = 8000
OB_DUPLICATE_HANDLE = 8001
_FILE_TYPES = (FO_CREATE, FO_OPEN, FO_READ, FO_WRITE, FO_CLEANUP)
_HIGH_VOLUME_DROP_EVENTS = (3,)  # thread_terminate: telemetry only, no alert rule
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
    lower = (path or "").replace("/", "\\").lower()
    return any(token in lower for token in (
        "\\currentversion\\run", "\\runonce", "\\winlogon", "image file execution options",
        "appinit_dlls", "\\policies\\explorer\\run", "\\currentversion\\policies\\run",
        "\\currentversion\\windows\\load", "\\currentversion\\windows\\run",
        "\\userinitmprlogonscript", "\\windows defender", "\\policies\\microsoft\\windows defender",
        "\\policies\\system\\enablelua", "\\policies\\system\\consentpromptbehavioradmin",
        "\\lsa\\", "\\security providers\\", "\\sharedaccess\\parameters\\firewallpolicy",
        "\\windowsfirewall\\",
    ))


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False), flush=True)


class ProcessCreateMonitor:
    def __init__(self, client_id: str, name: str, altitude: str,
                 duration: float = 0.0, dedupe_seconds: float = 2.0,
                 file_events: bool = False, scan_strength: str = "deep",
                 all_events: bool = True, defense_rules: bool = True,
                 active_block: bool = False) -> None:
        self.client_id = str(uuid.UUID(client_id))
        self.name = name
        self.altitude = altitude
        self.duration = max(0.0, duration)
        self.dedupe_seconds = max(0.0, dedupe_seconds)
        self.file_types = _FILE_LEVELS[scan_strength] if file_events else set()
        self.all_events = all_events
        self.defense_rules = bool(defense_rules)
        self.active_block = bool(active_block)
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
        self._block_rules: list[tuple[ctypes.c_void_p, tuple]] = []
        self._block_published: dict[bytes, tuple] = {}
        self._block_filters: list[ctypes.c_void_p] = []
        self._queue_state = "none"
        self._queue_state_callback_ref = None
        self._capabilities: dict[int, int] = {}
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
                event = decode_event(notification, self.queue_id, self._all_published())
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
        matches = evaluate_event(event) if self.defense_rules else []
        if event_type in _FILE_TYPES:
            ok, reason = _file_event_policy(event.get("path", ""))
            if not ok and not matches:
                return
            if ok:
                event.update(risk_reason=reason, risk_score=0.7 if "伪装" in reason else 0.55)
        elif 7000 <= event_type <= 7014 and not _interesting_registry(event.get("path", "")) and not matches or event_type in (PROCESS_LOAD_IMAGE, PROCESS_TERMINATE) and not _interesting_file(event.get("image", "")) and not matches:
            return
        elif event_type in (2, THREAD_CREATE, *range(3000, 3010), 5000, 6000, OB_CREATE_HANDLE, OB_DUPLICATE_HANDLE):
            # 高频对象/文件系统/线程事件仅在命中主动防御规则时上报，避免日志与 IPC 噪声。
            if not matches:
                return
        elif event_type in _HIGH_VOLUME_DROP_EVENTS:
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
        if event_type == THREAD_CREATE:
            config = ThreadCreateConfig()
            refs = (capture_properties(config.thread.owner.process, (PROCESS_ID, PROCESS_IMAGE_DOS_PATH,
                                                                   PROCESS_IMAGE_NT_PATH)),
                    capture_properties(config.thread.thread, (1, 6, 8, 11)))
            return config, refs
        if event_type == OB_CREATE_HANDLE:
            config = ObCreateHandleConfig()
            config.target_object_type = 2  # ESP_EVENT_OBJECT_TYPE_PROCESS
            refs = (capture_properties(config.target.process.process,
                                       (PROCESS_ID, PROCESS_IMAGE_DOS_PATH, PROCESS_IMAGE_NT_PATH)),)
            return config, refs
        if event_type == OB_DUPLICATE_HANDLE:
            config = ObDuplicateHandleConfig()
            config.target_object_type = 2
            refs = (capture_properties(config.target.process.process,
                                       (PROCESS_ID, PROCESS_IMAGE_DOS_PATH, PROCESS_IMAGE_NT_PATH)),
                    capture_properties(config.target_process.process,
                                       (PROCESS_ID, PROCESS_IMAGE_DOS_PATH, PROCESS_IMAGE_NT_PATH)))
            return config, refs

        slots = ()
        if event_type in _FILE_TYPES:
            slots = ((960, (2, 8)),)
        elif event_type in FILE_SYSTEM_PATH_EVENTS:
            # ESP_IO_OPERATION_CONFIG: file_object @0x3a0 (include at +0x20, count at +0x30,
            # pointer at +0x38) and process @0x218 (include at +0x20 = 568).
            slots = ((960, (2, 8)), (568, (6, 20, 21)))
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

    def _all_published(self) -> dict[bytes, PublishedRule]:
        if not self._block_published:
            return self._published
        return {**self._published, **self._block_published}

    def _on_queue_state(self, new_state: int, _context: int, _reserved: int) -> None:
        try:
            from .constants import QUEUE_STATE_NAMES
            name = QUEUE_STATE_NAMES.get(int(new_state), str(int(new_state)))
        except Exception:  # noqa: BLE001
            name = str(int(new_state))
        self._queue_state = name
        _emit({"type": "queue_state", "state": name})

    def _publish_native_blocks(self) -> None:
        """Publish opt-in WESP BLOCK rules for events reporting the BLOCK capability."""
        if not self.active_block:
            return
        assert self.api is not None
        for spec in NATIVE_BLOCK_RULES:
            if self.stop.is_set():
                return
            caps = self._capabilities.get(spec.event_type)
            if caps is None:
                try:
                    caps = int(self.api.event_capabilities(self.client, spec.event_type))
                except WespError as exc:
                    _emit({"type": "block_rule", "id": spec.id, "state": "failed",
                           "error": str(exc), "hresult": exc.hresult})
                    continue
                self._capabilities[spec.event_type] = caps
            if not caps & EVENT_CAPABILITY_BLOCK:
                _emit({"type": "block_rule", "id": spec.id, "state": "unsupported",
                       "reason": "当前事件不具备 BLOCK 能力"})
                continue
            filter_handle = None
            try:
                comparison, _cmp_refs = make_pattern_comparison(
                    spec.pattern, case_sensitive=spec.case_sensitive)
                filter_handle = self.api.create_process_filter(
                    spec.property_id, COMPARISON_TYPE_STRING, comparison)
                config = ProcessCreateConfig()
                refs = (capture_properties(config.process.process,
                                           (PROCESS_ID, PROCESS_IMAGE_NT_PATH, PROCESS_COMMAND_LINE)),
                        comparison, _cmp_refs)
                rule_id = GUID.from_uuid(uuid.uuid4())
                desc = RuleDescriptor(id=rule_id, order_group=spec.order_group,
                                      lifetime=RULE_LIFETIME_CLIENT_SESSION,
                                      event_type=spec.event_type,
                                      event_config=ctypes.addressof(config),
                                      action=RULE_ACTION_BLOCK)
                desc.set_event_filter(filter_handle)
                desc.set_block(self.queue, spec.reason)
                rule = ctypes.c_void_p()
                self.api._hresult("EspCreateRule", ctypes.byref(desc), ctypes.byref(rule))
                if not rule:
                    raise WespError("EspCreateRule 返回空 BLOCK 规则句柄")
                update = RuleUpdate(operation=RULE_UPDATE_ADD, rule=rule)
                self.api._hresult("EspUpdateRules", self.client, 0, 1, ctypes.byref(update))
            except (WespError, OSError, ValueError) as exc:
                hresult = getattr(exc, "hresult", None)
                if filter_handle is not None:
                    try:
                        self.api.close_filter(filter_handle)
                    except (WespError, AttributeError):
                        pass
                _emit({"type": "block_rule", "id": spec.id, "state": "failed",
                       "error": str(exc), **({"hresult": hresult} if hresult else {})})
                continue
            self._block_rules.append((rule, (desc, config, refs)))
            self._block_filters.append(filter_handle)
            self._block_published[bytes(rule_id)] = (spec.event_type, None)
            _emit({"type": "block_rule", "id": spec.id, "state": "published",
                   "rule": str(rule_id), "pattern": spec.pattern,
                   "description": spec.description})

    def _metrics(self) -> dict:
        with self._callback_lock:
            return {"type": "metrics", "counts": {kind: dict(counts) for kind, counts in self._counts.items()},
                    "fields": {kind: {field: dict(counts) for field, counts in fields.items()}
                               for kind, fields in self._field_counts.items()},
                    "field_errors": {kind: dict(errors) for kind, errors in self._field_errors.items()},
                    "dropped": self._dropped, "decode_errors": self._decode_errors,
                    "queue_state": self._queue_state,
                    "block_rules": len(self._block_published),
                    "defense_rules": self.defense_rules, "active_block": self.active_block}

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
        if hasattr(self.api, "set_queue_state_callback"):
            try:
                from .api import QUEUE_STATE_CALLBACK
                self._queue_state_callback_ref = QUEUE_STATE_CALLBACK(self._on_queue_state)
                self.api.set_queue_state_callback(self.queue, self._queue_state_callback_ref)
            except (WespError, OSError, AttributeError) as exc:
                _emit({"type": "warning", "stage": "queue_state_callback",
                       "error": f"{type(exc).__name__}: {exc}"})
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
        if self.active_block and not self.stop.is_set():
            self._publish_native_blocks()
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
        if self._published or self._block_published:
            published_ids = [*self._published, *self._block_published]
            updates = (RuleUpdate * len(published_ids))(*(
                RuleUpdate(operation=RULE_UPDATE_REMOVE, rule_id=GUID.from_buffer_copy(raw))
                for raw in published_ids
            ))
            ok = cleanup("EspUpdateRules", self.client, 0, len(updates), updates) and ok
        if self._queue_state_callback_ref is not None and self.queue:
            if cleanup("EspRemoveEventQueueStateChangeCallback", self.queue):
                self._queue_state_callback_ref = None
            else:
                ok = False
        detached = not self.connected_queue
        if self.connected_queue:
            detached = cleanup("EspDisconnectEventQueue", self.queue)
            ok = detached and ok
        for rule, _ in self._rules:
            ok = cleanup("EspCloseRule", rule) and ok
        for rule, _ in self._block_rules:
            ok = cleanup("EspCloseRule", rule) and ok
        for filter_handle in self._block_filters:
            ok = cleanup("EspCloseFilter", filter_handle) and ok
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
    parser.add_argument("--no-defense-rules", action="store_true")
    parser.add_argument("--active-block", action="store_true")
    parser.add_argument("--register-client", action="store_true")
    parser.add_argument("--unregister-client", action="store_true")
    args = parser.parse_args(argv)
    if args.register_client or args.unregister_client:
        if args.register_client and args.unregister_client:
            _emit({"type": "error", "stage": "client_lifecycle", "error": "不能同时注册和注销客户端"})
            return 2
        try:
            api = WespApi()
            if args.register_client:
                if args.client_guid not in api.enumerate_clients():
                    api.register(args.client_guid, args.name, args.altitude)
                _emit({"type": "client", "action": "register", "client": args.client_guid})
            else:
                api.unregister(args.client_guid)
                _emit({"type": "client", "action": "unregister", "client": args.client_guid})
            return 0
        except (WespError, OSError, ValueError) as exc:
            _emit({"type": "error", "stage": "client_lifecycle",
                   "error": f"{type(exc).__name__}: {exc}"})
            return 1
    monitor = ProcessCreateMonitor(args.client_guid, args.name, args.altitude, args.duration,
                                   args.dedupe_seconds, args.file_events, args.scan_strength, args.all_events,
                                   defense_rules=not args.no_defense_rules, active_block=args.active_block)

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
