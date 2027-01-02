"""Driver backends used by the Partner Loader.

The loader owns the only handle to ``\\\\.\\DreamAVKernel``; partner processes
talk to the loader over the internal protocol.  ``R0Backend`` is the real
driver adapter, while ``MockBackend`` keeps unit tests and offline evaluation
deterministic without loading a kernel driver.
"""
from __future__ import annotations

import os
import threading
from typing import Any


class BackendError(RuntimeError):
    pass


def normalize_raw_event(raw: Any) -> dict[str, Any] | None:
    """Convert an ``R0Client`` event dict into the rule-evaluation context."""
    if not isinstance(raw, dict):
        return None
    kind = str(raw.get("type") or "").lower()
    action = str(raw.get("action") or "observed").lower()
    pid = int(raw.get("process_id") or 0)
    ppid = int(raw.get("parent_process_id") or 0)
    image = str(raw.get("process_path") or "")
    parent_image = str(raw.get("parent_image") or raw.get("parent_path") or "")
    def _process_subject() -> dict[str, Any]:
        subject: dict[str, Any] = {"pid": pid, "parent_pid": ppid, "image": image}
        if parent_image:
            subject["parent_image"] = parent_image
        command_line = raw.get("command_line")
        if isinstance(command_line, str) and command_line:
            subject["command_line"] = command_line
        return subject
    if kind == "process":
        return {
            "event": "process_create", "source": "r0", "category": "process",
            "action": action,
            "subject": _process_subject(),
            "object": {}, "time": int(raw.get("time") or 0),
            "time_iso": str(raw.get("time_iso") or ""),
        }
    if kind == "process_exit":
        return {
            "event": "process_terminate", "source": "r0", "category": "process",
            "action": action,
            "subject": _process_subject(),
            "object": {}, "time": int(raw.get("time") or 0),
            "time_iso": str(raw.get("time_iso") or ""),
        }
    if kind == "registry":
        key_path = str(raw.get("key_path") or "")
        value_name = str(raw.get("value_name") or "")
        event_name = "reg_set_value" if value_name else "reg_create_key"
        return {
            "event": event_name, "source": "r0", "category": "registry",
            "action": action,
            "subject": {"pid": pid, "image": image},
            "object": {"path": key_path, "registry_path": key_path,
                       "value_name": value_name},
            "time": int(raw.get("time") or 0),
            "time_iso": str(raw.get("time_iso") or ""),
        }
    if kind in ("thread", "thread_created"):
        return {
            "event": "thread_create", "source": "r0", "category": "thread",
            "action": action,
            "subject": {"pid": pid, "image": image},
            "object": {"thread_id": int(raw.get("thread_id") or 0)},
            "time": int(raw.get("time") or 0),
        }
    return None


def normalize_image_event(raw: Any, process_id: int = 0) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    image = str(raw.get("image_path") or raw.get("image") or "")
    if not image:
        return None
    return {
        "event": "process_load_image", "source": "r0", "category": "image",
        "action": "observed",
        "subject": {"pid": int(process_id or 0), "image": image},
        "object": {"path": image},
        "time": int(raw.get("time") or 0),
    }


_BOOT_EVENT_NAMES = {
    1: "boot_raw_write",
    2: "boot_partition_table",
    3: "boot_scsi_passthrough",
}

_ARP_REASON_FLAGS = (
    ("gateway_mismatch", 0x1),
    ("static_mismatch", 0x2),
    ("duplicate_claim", 0x4),
    ("invalid_sender", 0x8),
)
_API_GUARD_PROC_OPS = {0x1: "create", 0x2: "duplicate"}
_API_GUARD_REG_OPS = {
    0x1: "set_value", 0x2: "delete_value", 0x4: "create_key", 0x8: "delete_key",
    0x10: "rename_key", 0x20: "set_security", 0x40: "restore",
    0x80: "load_key", 0x100: "unload_key", 0x200: "replace_key",
    0x400: "save_key", 0x800: "query_key", 0x1000: "query_value",
    0x2000: "enumerate_key", 0x4000: "enumerate_value",
    0x8000: "open_key", 0x10000: "set_information_key", 0x20000: "query_security",
}
_API_GUARD_IMAGE_OPS = {0x1: "load"}
_API_GUARD_THREAD_OPS = {0x1: "create"}


def _api_guard_operation_names(type_name: str, operation: int) -> list[str]:
    if type_name == "process_access":
        return [name for bit, name in _API_GUARD_PROC_OPS.items() if operation & bit]
    if type_name == "registry":
        return [name for bit, name in _API_GUARD_REG_OPS.items() if operation & bit]
    if type_name == "kernel_image":
        return [name for bit, name in _API_GUARD_IMAGE_OPS.items() if operation & bit]
    if type_name == "thread_create":
        return [name for bit, name in _API_GUARD_THREAD_OPS.items() if operation & bit]
    return []


def _safe_int(value: Any) -> int:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def normalize_boot_guard_event(raw: Any) -> dict[str, Any] | None:
    """Convert a ``DreamAVKernel`` BootGuard event row into a rule context."""
    if not isinstance(raw, dict):
        return None
    if not any(key in raw for key in ("operation", "disk_index", "process_id")):
        return None
    operation = _safe_int(raw.get("operation"))
    blocked = bool(raw.get("blocked"))
    return {
        "event": _BOOT_EVENT_NAMES.get(operation, "boot_guard_event"),
        "source": "dreamav-kernel",
        "category": "volume",
        "action": "blocked" if blocked else "observed",
        "subject": {"pid": _safe_int(raw.get("process_id"))},
        "object": {
            "disk_index": _safe_int(raw.get("disk_index")),
            "operation": operation,
            "operation_name": str(raw.get("operation_name") or ""),
            "offset": _safe_int(raw.get("offset")),
            "length": _safe_int(raw.get("length")),
            "data_length": _safe_int(raw.get("data_length")),
            "blocked": blocked,
        },
        "time": _safe_int(raw.get("time")),
        "labels": ["source:dreamav-kernel", "guard:boot_guard"],
    }


def normalize_arp_event(raw: Any) -> dict[str, Any] | None:
    """Convert a ``DreamAVArp`` event row into a rule context."""
    if not isinstance(raw, dict):
        return None
    if not any(key in raw for key in ("reasons", "sender_mac", "sender_ip", "blocked")):
        return None
    reasons = _safe_int(raw.get("reasons"))
    raw_names = raw.get("reason_names")
    if isinstance(raw_names, list):
        reason_names = [str(name) for name in raw_names if isinstance(name, str)]
    else:
        reason_names = [name for name, bit in _ARP_REASON_FLAGS if reasons & bit]
    blocked = bool(raw.get("blocked"))
    sender_mac = str(raw.get("sender_mac") or "")
    sender_ip = str(raw.get("sender_ip") or "")
    target_mac = str(raw.get("target_mac") or "")
    target_ip = str(raw.get("target_ip") or "")
    interface_index = _safe_int(raw.get("interface_index"))
    obj: dict[str, Any] = {
        "interface_index": interface_index,
        "direction": str(raw.get("direction") or ""),
        "operation": str(raw.get("operation") or ""),
        "reasons": reasons,
        "reason_names": reason_names,
        "blocked": blocked,
        "sender_mac": sender_mac,
        "sender_ip": sender_ip,
        "target_mac": target_mac,
        "target_ip": target_ip,
    }
    for name, bit in _ARP_REASON_FLAGS:
        obj[name] = bool(reasons & bit)
    return {
        "event": "arp_guard_event",
        "source": "dreamav-arp",
        "category": "network",
        "action": "blocked" if blocked else "observed",
        "subject": {"ip": sender_ip, "mac": sender_mac,
                    "interface_index": interface_index},
        "object": obj,
        "time": _safe_int(raw.get("time")),
        "labels": ["source:dreamav-arp", "guard:arp_guard"],
    }


def normalize_api_guard_event(raw: Any) -> dict[str, Any] | None:
    """Convert a ``DreamAVApiGuard`` kernel event row into a rule context."""
    if not isinstance(raw, dict):
        return None
    if not any(key in raw for key in ("type_code", "caller_pid", "flag_names")):
        return None
    type_code = _safe_int(raw.get("type_code"))
    type_name = str(raw.get("type") or {
        1: "process_access", 2: "registry", 3: "process_create",
        4: "kernel_image", 5: "thread_create",
    }.get(type_code, ""))
    if type_name not in ("process_access", "registry", "process_create",
                         "kernel_image", "thread_create"):
        return None
    operation = _safe_int(raw.get("operation"))
    operation_names = raw.get("operation_names")
    if isinstance(operation_names, list) and all(
            isinstance(item, str) for item in operation_names):
        op_names = list(operation_names)
    else:
        op_names = _api_guard_operation_names(type_name, operation)
    flags = _safe_int(raw.get("flags"))
    flag_names = raw.get("flag_names")
    if isinstance(flag_names, list) and all(
            isinstance(item, str) for item in flag_names):
        clean_flags = list(flag_names)
    else:
        clean_flags = []
        if flags & 0x1:
            clean_flags.append("would_block")
        if flags & 0x2:
            clean_flags.append("thread_target")
        if flags & 0x4:
            clean_flags.append("duplicate")
    would_block = bool(flags & 0x1) or "would_block" in clean_flags
    raw_action = raw.get("action")
    # Old API Guard drivers could report the shared registry denial status for
    # a monitor-only owner. Never turn its WOULD_BLOCK flag into a block here.
    blocked = (bool(raw.get("blocked")) and raw_action in (None, "", "block")
               and not would_block)
    thread_target = bool(flags & 0x2) or "thread_target" in clean_flags
    duplicate = bool(flags & 0x4) or "duplicate" in clean_flags
    caller_pid = _safe_int(raw.get("caller_pid"))
    target_pid = _safe_int(raw.get("target_pid"))
    caller = str(raw.get("caller") or "")
    target = str(raw.get("target") or "")
    extra = str(raw.get("extra") or "")
    result_status = _safe_int(raw.get("result_status"))
    rule_action = str(raw.get("action") or "monitor")
    owner_id = _safe_int(raw.get("owner_id")) if "owner_id" in raw else ((flags >> 8) & 0xFF)
    owner = str(raw.get("owner") or {
        0: "system", 1: "partner",
    }.get(owner_id, f"owner{owner_id}"))
    obj: dict[str, Any] = {
        "type": type_name,
        "owner_id": owner_id,
        "owner": owner,
        "path": target,
        "target_path": target,
        "target_pid": target_pid,
        "target_image": target if type_name != "registry" else "",
        "operation": operation,
        "operation_name": op_names[0] if op_names else "",
        "operation_names": op_names,
        "rule_index": _safe_int(raw.get("rule_index")),
        "rule_action": rule_action,
        "original_access": _safe_int(raw.get("original_access")),
        "applied_access": _safe_int(raw.get("applied_access")),
        "result_status": result_status,
        "result_status_hex": str(raw.get("result_status_hex")
                                 or f"0x{result_status & 0xFFFFFFFF:08X}"),
        "blocked": blocked,
        "would_block": would_block,
        "thread_target": thread_target,
        "duplicate": duplicate,
        "flags": flags,
        "flag_names": clean_flags,
        "caller_native": str(raw.get("caller_native") or ""),
        "target_native": str(raw.get("target_native") or ""),
    }
    if type_name == "registry":
        obj["registry_path"] = target
        obj["value_name"] = extra
        op_name = op_names[0] if op_names else ""
        if op_name in ("load_key", "unload_key", "replace_key", "restore", "save_key"):
            obj["hive_file"] = extra
        elif op_name == "rename_key":
            obj["new_name"] = extra
    elif type_name == "process_create":
        obj["command_line"] = extra
    elif type_name == "kernel_image":
        obj["driver_path"] = target
        obj["image_kind"] = extra
        obj["driver_service"] = ""
    elif type_name == "thread_create":
        try:
            obj["thread_id"] = int(extra)
        except (TypeError, ValueError):
            obj["thread_id"] = 0
    action = "blocked" if blocked else ("would_block" if would_block else "observed")
    labels = ["source:dreamav-api-guard-kernel", "guard:api_guard",
              f"guard:api_guard:{owner}", f"owner:{owner}",
              f"api_guard_type:{type_name}"]
    if op_names:
        labels.append(f"api_guard_op:{op_names[0]}"[:64])
    return {
        "event": "api_guard_event",
        "source": "dreamav-api-guard-kernel",
        "category": (
            "registry" if type_name == "registry"
            else "driver" if type_name == "kernel_image" else "process"
        ),
        "action": action,
        "subject": {"pid": caller_pid, "image": caller},
        "object": obj,
        "time": _safe_int(raw.get("unix_ms") or raw.get("timestamp")),
        "labels": labels,
    }


class MockBackend:
    """In-memory backend for tests and deterministic demos."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.events: list[dict[str, Any]] = []
        self.applied_process_blocks: list[str] = []
        self.applied_registry_blocks: list[tuple[str, bool]] = []
        self.terminated: list[dict[str, Any]] = []
        self.self_protection = False
        self.protected_pids: list[int] = []
        self.protection_mode = "disabled"
        self.max_protected_processes = 64
        self.fail_protect = False
        self.fail_terminate = False
        self.ppl_supported = True
        self.fail_ppl = False
        self.max_ppl_processes = 16
        self.ppl_entries: dict[int, dict[str, Any]] = {}
        self.mock_thread_events: list[dict[str, Any]] = []
        self.mock_image_events: list[dict[str, Any]] = []
        self.mock_handle_events: list[dict[str, Any]] = []
        self.mock_thread_guard = False
        self.mock_handle_total_reduced = 0
        self.mock_remote_threads_observed = 0
        self.mock_cross_process_handle_reduced = 0
        self.mock_thread_handles_reduced = 0
        self.mode = "monitor"
        self.self_protection_anchor: int | None = None
        self.legacy_self_protection = False
        self.allow_processes: list[str] = []
        self.mock_keys: list[tuple[str, bool, str | None]] = []
        self.driver_policy_block: list[str] = []
        self.driver_policy_allow: list[str] = []
        self.driver_policy_enabled = True
        self.driver_hashes: list[bytes] = []
        self.available = True
        self.info_calls = 0
        self.boot_guard: dict[str, Any] = {
            "mode": "off", "protected_bytes": 1024 * 1024,
            "allow_pids": [], "enable_pid": 0,
            "observed": 0, "blocked": 0, "dropped_events": 0,
        }
        self.mock_boot_events: list[dict[str, Any]] = []

    def info(self) -> dict[str, Any]:
        with self._lock:
            self.info_calls += 1
            return {"available": self.available, "backend": "mock", "device": "",
                    "driver_version_text": "mock", "protocol_version": 1,
                    "mode": self.mode,
                    "self_protection": self.self_protection,
                    "ppl_supported": bool(self.ppl_supported),
                    "note": "MockBackend does not touch a kernel driver."}

    def status(self) -> dict[str, Any]:
        return self.info()

    def push_event(self, event: dict[str, Any]) -> None:
        with self._lock:
            self.events.append(event)

    def drain_events(self, limit: int = 256) -> list[dict[str, Any]]:
        with self._lock:
            if not self.available:
                raise BackendError("mock backend unavailable")
            count = max(0, min(int(limit), 4096))
            events = self.events[:count]
            del self.events[:count]
            return events

    def ensure_process_block(self, path: str) -> dict[str, Any]:
        with self._lock:
            if path not in self.applied_process_blocks:
                self.applied_process_blocks.append(path)
            return {"ok": True, "backend": "mock", "path": path, "added": True}

    def ensure_registry_block(self, key: str, subtree: bool = False) -> dict[str, Any]:
        with self._lock:
            item = (key, bool(subtree))
            if item not in self.applied_registry_blocks:
                self.applied_registry_blocks.append(item)
            return {"ok": True, "backend": "mock", "key": key, "subtree": bool(subtree),
                    "added": True}

    def terminate_process(self, process_id: int, create_time: int = 0) -> dict[str, Any]:
        with self._lock:
            if not self.available:
                raise BackendError("mock backend unavailable")
            if self.fail_terminate:
                return {"ok": False, "terminated": False, "process_id": int(process_id),
                        "error": "mock terminate failure"}
            self.terminated.append({"process_id": int(process_id),
                                    "create_time": int(create_time or 0)})
            return {"ok": True, "terminated": True, "process_id": int(process_id),
                    "ntstatus": 0, "error": ""}

    def enable_self_protection(self) -> dict[str, Any]:
        with self._lock:
            if not self.available:
                return {"ok": False, "active": False, "backend": "mock",
                        "error": "mock backend unavailable"}
            self.self_protection = True
            self.protection_mode = "enabled"
            current = os.getpid()
            self.self_protection_anchor = current
            if current not in self.protected_pids:
                self.protected_pids.append(current)
        return {"ok": True, "active": True, "backend": "mock"}

    def disable_self_protection(self) -> dict[str, Any]:
        with self._lock:
            self.self_protection = False
            anchor = self.self_protection_anchor
            self.self_protection_anchor = None
            if anchor is not None and anchor in self.protected_pids:
                self.protected_pids.remove(anchor)
            if not self.protected_pids:
                self.protection_mode = "disabled"
            return {"ok": True, "active": False, "backend": "mock"}

    def protect_process(self, process_id: int) -> dict[str, Any]:
        with self._lock:
            if not self.available:
                raise BackendError("mock backend unavailable")
            if self.fail_protect:
                return {"ok": False, "process_id": int(process_id),
                        "error": "mock protect failure"}
            pid = int(process_id)
            if pid not in self.protected_pids:
                if len(self.protected_pids) >= self.max_protected_processes:
                    return {"ok": False, "process_id": pid,
                            "error": "protected process limit reached (64)"}
                self.protected_pids.append(pid)
                created = True
            else:
                created = False
            self.protection_mode = "enabled"
            return {"ok": True, "backend": "mock", "process_id": pid,
                    "created": created, "protection_mode": self.protection_mode}

    def unprotect_process(self, process_id: int) -> dict[str, Any]:
        with self._lock:
            if not self.available:
                raise BackendError("mock backend unavailable")
            pid = int(process_id)
            removed = pid in self.protected_pids
            if removed:
                self.protected_pids.remove(pid)
            if not self.protected_pids:
                self.protection_mode = "disabled"
            return {"ok": True, "backend": "mock", "process_id": pid,
                    "removed": removed, "protection_mode": self.protection_mode}

    def protection_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "available": bool(self.available),
                "backend": "mock",
                "enabled": self.protection_mode == "enabled",
                "protected_processes": len(self.protected_pids),
                "max_protected_processes": self.max_protected_processes,
                "protected_pids": list(self.protected_pids),
                "handle_access_reduced": 0,
                "callback_status": 0,
                "self_protection": self.self_protection,
                "error": "",
            }

    def ppl_capability(self) -> dict[str, Any]:
        with self._lock:
            return {
                "available": bool(self.available),
                "backend": "mock",
                "supported": bool(self.ppl_supported and self.available),
                "driver_version": 0,
                "driver_version_text": "mock",
                "max_ppl_processes": self.max_ppl_processes,
                "note": "MockBackend PPL-like state is in memory only.",
                "error": "" if self.ppl_supported else "mock PPL unsupported",
            }

    def _mock_ppl_result(self, pid: int, *, applied: bool, tracked: bool = False,
                         already_present: bool = False) -> dict[str, Any]:
        entry = self.ppl_entries.get(pid)
        if entry is not None:
            protection = 0x31 if entry["level"] == "antimalware" else 0
            signature = 7 if entry["level"] == "antimalware" else 0
            section = signature
            original = (0, 0, 0)
        elif applied:
            protection, signature, section = 0x31, 7, 7
            original = (0, 0, 0)
        else:
            protection = signature = section = 0
            original = (0, 0, 0)
        return {
            "ok": True, "backend": "mock", "process_id": pid,
            "supported": True, "applied": bool(applied), "tracked": bool(tracked),
            "already_present": bool(already_present),
            "protection": protection, "protection_hex": f"0x{protection:02X}",
            "signature_level": signature, "section_signature_level": section,
            "original_protection": original[0],
            "original_signature_level": original[1],
            "original_section_signature_level": original[2],
            "ntstatus": 0, "reason_code": 0, "reason": "none", "error": "",
        }

    def set_process_ppl(self, process_id: int, level: str = "antimalware",
                        confirmed: bool = True) -> dict[str, Any]:
        pid = int(process_id)
        with self._lock:
            if not self.available:
                return {"ok": False, "backend": "mock", "process_id": pid,
                        "supported": False, "applied": False, "tracked": False,
                        "ntstatus": 0xC000009A, "reason_code": 0,
                        "reason": "unavailable", "error": "mock backend unavailable"}
            if not self.ppl_supported:
                return {"ok": False, "backend": "mock", "process_id": pid,
                        "supported": False, "applied": False, "tracked": False,
                        "ntstatus": 0xC000007A, "reason_code": 1,
                        "reason": "unsupported", "error": "mock PPL unsupported"}
            if not confirmed:
                return {"ok": False, "backend": "mock", "process_id": pid,
                        "supported": True, "applied": False, "tracked": False,
                        "ntstatus": 0xC000000D, "reason_code": 2,
                        "reason": "invalid", "error": "PPL confirmation required"}
            if level != "antimalware":
                return {"ok": False, "backend": "mock", "process_id": pid,
                        "supported": True, "applied": False, "tracked": False,
                        "ntstatus": 0xC000000D, "reason_code": 2,
                        "reason": "invalid", "error": "unsupported PPL level"}
            if self.fail_ppl:
                return {"ok": False, "backend": "mock", "process_id": pid,
                        "supported": True, "applied": False, "tracked": False,
                        "ntstatus": 0xC0000001, "reason_code": 6,
                        "reason": "busy", "error": "mock PPL failure"}
            if pid in self.ppl_entries:
                result = self._mock_ppl_result(pid, applied=True, tracked=True,
                                               already_present=True)
                return result
            if len(self.ppl_entries) >= self.max_ppl_processes:
                return {"ok": False, "backend": "mock", "process_id": pid,
                        "supported": True, "applied": False, "tracked": False,
                        "ntstatus": 0xC000009A, "reason_code": 5,
                        "reason": "quota", "error": "PPL process quota reached"}
            self.ppl_entries[pid] = {"level": level}
            return self._mock_ppl_result(pid, applied=True, tracked=True)

    def clear_process_ppl(self, process_id: int) -> dict[str, Any]:
        pid = int(process_id)
        with self._lock:
            if not self.available:
                return {"ok": False, "backend": "mock", "process_id": pid,
                        "supported": False, "applied": False, "tracked": False,
                        "ntstatus": 0xC000009A, "reason_code": 0,
                        "reason": "unavailable", "error": "mock backend unavailable"}
            if not self.ppl_supported:
                return {"ok": False, "backend": "mock", "process_id": pid,
                        "supported": False, "applied": False, "tracked": False,
                        "ntstatus": 0xC000007A, "reason_code": 1,
                        "reason": "unsupported", "error": "mock PPL unsupported"}
            if pid in self.ppl_entries:
                self.ppl_entries.pop(pid, None)
                return self._mock_ppl_result(pid, applied=False, tracked=False)
            result = self._mock_ppl_result(pid, applied=False, tracked=False)
            result["already_clear"] = True
            return result

    def get_process_ppl(self, process_id: int) -> dict[str, Any]:
        pid = int(process_id)
        with self._lock:
            if not self.available:
                return {"ok": False, "backend": "mock", "process_id": pid,
                        "supported": False, "applied": False, "tracked": False,
                        "ntstatus": 0xC000009A, "reason_code": 0,
                        "reason": "unavailable", "error": "mock backend unavailable"}
            if not self.ppl_supported:
                return {"ok": False, "backend": "mock", "process_id": pid,
                        "supported": False, "applied": False, "tracked": False,
                        "ntstatus": 0xC000007A, "reason_code": 1,
                        "reason": "unsupported", "error": "mock PPL unsupported"}
            tracked = pid in self.ppl_entries
            result = self._mock_ppl_result(pid, applied=tracked, tracked=tracked)
            result["already_present"] = tracked
            return result

    # -- direct DreamAVKernel introspection/scanning actions (DriverGateway) --
    def kernel_driver_policy(self) -> dict[str, Any]:
        with self._lock:
            return {"ok": True, "backend": "mock", "enabled": bool(self.driver_policy_enabled),
                    "block_count": len(self.driver_policy_block),
                    "allow_count": len(self.driver_policy_allow), "blocked_loads": 0,
                    "max_rules": 64, "hash_count": len(self.driver_hashes),
                    "hash_blocked": 0, "max_hashes": 1024}

    def kernel_memory_status(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        return {"ok": True, "backend": "mock", "available": True, "scanner_version": 1,
                "max_regions": 8192, "max_read_bytes": 65536,
                "scanned_processes": 0, "total_findings": 0, "denied_processes": 0,
                "last_scan_status": 0, "last_scan_process_id": 0,
                "last_scan_regions": 0, "last_scan_findings": 0,
                "last_scan_elapsed_ms": 0}

    def kernel_scan_memory(self, process_id: int, *, deep: bool = False,
                           include_mapped: bool = False, max_regions: int = 8192,
                           max_findings: int = 16) -> dict[str, Any]:
        pid = int(process_id)
        if not self.available:
            return {"ok": False, "backend": "mock", "process_id": pid,
                    "error": "mock backend unavailable"}
        return {"ok": True, "backend": "mock", "process_id": pid, "create_time": 0,
                "scanned_regions": 0, "suspicious_regions": 0, "findings": [],
                "flags": 0, "truncated": False, "denied": False, "partial": False,
                "private_executable_regions": 0, "read_failures": 0,
                "last_base_address": 0, "last_region_size": 0, "commit_regions": 0,
                "private_regions": 0, "executable_regions": 0, "ntstatus": 0,
                "deep": bool(deep), "include_mapped": bool(include_mapped),
                "max_regions": int(max_regions), "max_findings": int(max_findings),
                "error": ""}

    def kernel_image_audit_status(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        return {"ok": True, "backend": "mock", "callback_registered": True,
                "callback_status": 0, "queued_events": 0, "dropped_events": 0,
                "max_events": 64}

    def kernel_thread_audit_status(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        return {"ok": True, "backend": "mock", "callback_registered": True,
                "callback_status": 0, "queued_events": len(self.mock_thread_events),
                "dropped_events": 0, "max_events": 64}

    def kernel_thread_events(self, limit: int = 256) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "events": [], "count": 0,
                    "error": "mock backend unavailable"}
        count = max(0, min(int(limit), 64))
        with self._lock:
            events = self.mock_thread_events[:count]
            del self.mock_thread_events[:len(events)]
        return {"ok": True, "backend": "mock", "events": events,
                "count": len(events), "error": ""}

    def kernel_handle_audit_status(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            return {"ok": True, "backend": "mock", "callback_registered": True,
                    "callback_status": 0, "queued_events": len(self.mock_handle_events),
                    "dropped_events": 0, "max_events": 256,
                    "total_reduced": self.mock_handle_total_reduced}

    def kernel_handle_events(self, limit: int = 64) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "events": [], "count": 0,
                    "error": "mock backend unavailable"}
        count = max(0, min(int(limit), 256))
        with self._lock:
            events = self.mock_handle_events[:count]
            del self.mock_handle_events[:len(events)]
        return {"ok": True, "backend": "mock", "events": events,
                "count": len(events), "error": ""}

    def kernel_clear_handle_events(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            self.mock_handle_events.clear()
        return {"ok": True, "backend": "mock", "error": ""}

    def kernel_thread_guard_status(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            return {"ok": True, "backend": "mock", "enabled": bool(self.mock_thread_guard),
                    "remote_threads_observed": self.mock_remote_threads_observed,
                    "cross_process_handle_reduced": self.mock_cross_process_handle_reduced,
                    "thread_handles_reduced": self.mock_thread_handles_reduced,
                    "callback_status": 0, "error": ""}

    def kernel_set_thread_guard(self, enabled: bool) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            self.mock_thread_guard = bool(enabled)
            return {"ok": True, "backend": "mock", "enabled": self.mock_thread_guard}

    def kernel_self_protection_status(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        active = bool(self.self_protection)
        return {"ok": True, "backend": "mock", "active": active, "process_id": 0,
                "self_protected": active, "protection_mode": 1 if active else 0,
                "protection_enabled": active, "control_locked": active,
                "unload_locked": active, "control_rejected": 0, "enable_rejected": 0,
                "handle_access_reduced": 0, "callback_status": 0,
                "protected_processes": len(self.protected_pids), "ntstatus": 0,
                "error": ""}

    # -- full DreamAVKernel action surface (DriverGateway) --
    def kernel_version(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        return {"ok": True, "backend": "mock", "driver_version": 0,
                "driver_version_text": "mock", "protocol_version": 1,
                "process_ppl": True, "kernel_self_protection": True,
                "max_process_rules": 1024, "max_protected_processes": 64,
                "max_driver_rules": 64, "error": ""}

    def kernel_driver_status(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            return {"ok": True, "backend": "mock", "mode": self.mode,
                    "queued_events": len(self.events) + len(self.mock_image_events),
                    "process_rules": len(self.applied_process_blocks),
                    "protected_keys": len(self.mock_keys),
                    "allow_processes": len(self.allow_processes),
                    "dropped_events": 0, "blocked_events": 0,
                    "image_events": len(self.mock_image_events),
                    "thread_events": len(self.mock_thread_events), "error": ""}

    def kernel_legacy_self_protection_status(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        return {"ok": True, "backend": "mock", "applied": bool(self.legacy_self_protection),
                "process_id": os.getpid(), "protection": 0,
                "protection_hex": "0x00", "signature_level": 0,
                "section_signature_level": 0, "ntstatus": 0, "error": ""}

    def kernel_set_legacy_self_protection(self, enabled: bool) -> dict[str, Any]:
        # Mirrors DreamAVKernel >= 0.13.15: legacy self-PPL IOCTL is ABI-only.
        return {"ok": False, "backend": "mock", "applied": False,
                "ntstatus": 0xC00000BB, "error": "STATUS_NOT_SUPPORTED"}

    def kernel_get_process_ppl(self, process_id: int) -> dict[str, Any]:
        return self.get_process_ppl(process_id)

    def kernel_drain_image_events(self, limit: int = 64) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "events": [], "count": 0,
                    "error": "mock backend unavailable"}
        with self._lock:
            count = max(0, min(int(limit), 256))
            events = self.mock_image_events[:count]
            del self.mock_image_events[:len(events)]
        return {"ok": True, "backend": "mock", "events": events,
                "count": len(events), "error": ""}

    def kernel_clear_events(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            cleared = len(self.events)
            self.events.clear()
        return {"ok": True, "backend": "mock", "cleared": cleared, "error": ""}

    def kernel_add_process(self, image_path: str) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            if image_path not in self.applied_process_blocks:
                self.applied_process_blocks.append(image_path)
        return {"ok": True, "backend": "mock", "added": True, "path": image_path,
                "error": ""}

    def kernel_clear_processes(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            removed = len(self.applied_process_blocks)
            self.applied_process_blocks.clear()
        return {"ok": True, "backend": "mock", "removed": removed, "error": ""}

    def kernel_add_key(self, key: str, subtree: bool = True,
                       value: str | None = None) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            if (key, bool(subtree), value) not in self.mock_keys:
                self.mock_keys.append((key, bool(subtree), value))
        return {"ok": True, "backend": "mock", "added": True, "key": key,
                "subtree": bool(subtree), "value": value, "error": ""}

    def kernel_clear_keys(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            removed = len(self.mock_keys)
            self.mock_keys.clear()
        return {"ok": True, "backend": "mock", "removed": removed, "error": ""}

    def kernel_add_allow_process(self, image_path: str) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            if image_path not in self.allow_processes:
                self.allow_processes.append(image_path)
        return {"ok": True, "backend": "mock", "added": True, "path": image_path,
                "error": ""}

    def kernel_clear_allow_processes(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            removed = len(self.allow_processes)
            self.allow_processes.clear()
        return {"ok": True, "backend": "mock", "removed": removed, "error": ""}

    def kernel_set_mode(self, mode: str) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            self.mode = mode
        return {"ok": True, "backend": "mock", "mode": mode, "error": ""}

    def kernel_set_protection_mode(self, mode: str) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            self.protection_mode = mode
            if mode == "disabled":
                self.protected_pids.clear()
        return {"ok": True, "backend": "mock", "mode": mode, "error": ""}

    def kernel_set_driver_policy(self, block_names: list[str],
                                 allow_names: list[str],
                                 enabled: bool = True) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            self.driver_policy_block = list(block_names)
            self.driver_policy_allow = list(allow_names)
            self.driver_policy_enabled = bool(enabled)
        return self.kernel_driver_policy()

    def kernel_set_driver_hashes(self, hashes: list[bytes]) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            self.driver_hashes = list(hashes)
        return self.kernel_driver_policy()

    def kernel_clear_driver_hashes(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            self.driver_hashes.clear()
        return self.kernel_driver_policy()

    # -- DreamAVKernel 0.16.0 boot-sector guard (Mock parity) ----------------
    def _mock_boot_status(self) -> dict[str, Any]:
        state = self.boot_guard
        return {
            "ok": True, "available": True, "backend": "mock",
            "version": 0x00001000, "mode": state["mode"],
            "active": state["mode"] != "off",
            "protected_bytes": int(state["protected_bytes"]),
            "attached_disks": 1 if state["mode"] != "off" else 0,
            "max_disks": 16, "allow_count": len(state["allow_pids"]),
            "queued_events": len(self.mock_boot_events),
            "dropped_events": int(state["dropped_events"]),
            "observed": int(state["observed"]), "blocked": int(state["blocked"]),
            "last_error": 0, "enable_pid": int(state["enable_pid"]),
            "allow_pids": list(state["allow_pids"]), "error": "",
        }

    def kernel_boot_guard_status(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            return self._mock_boot_status()

    def kernel_set_boot_guard(self, mode: str, protected_bytes: int = 0,
                              allow_pids: Any = ()) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        mode_name = str(mode).strip().lower()
        if mode_name not in ("off", "monitor", "block"):
            return {"ok": False, "backend": "mock", "error": "invalid boot guard mode"}
        if protected_bytes == 0:
            protected_bytes = 1024 * 1024
        try:
            protected_bytes = (int(protected_bytes) + 511) // 512 * 512
        except (TypeError, ValueError):
            return {"ok": False, "backend": "mock", "error": "invalid protected_bytes"}
        if not 512 <= protected_bytes <= 16 * 1024 * 1024:
            return {"ok": False, "backend": "mock", "error": "invalid protected_bytes"}
        pids: list[int] = []
        try:
            for raw_pid in (allow_pids or ()):
                pid = int(raw_pid)
                if pid <= 0 or pid == 0xFFFFFFFF:
                    return {"ok": False, "backend": "mock", "error": "invalid allow_pids entry"}
                if pid not in pids:
                    pids.append(pid)
        except (TypeError, ValueError):
            return {"ok": False, "backend": "mock", "error": "invalid allow_pids entry"}
        if len(pids) > 8:
            return {"ok": False, "backend": "mock", "error": "too many allow_pids"}
        with self._lock:
            if mode_name == "off":
                self.boot_guard.update({
                    "mode": "off", "protected_bytes": 1024 * 1024, "allow_pids": [],
                })
            else:
                self.boot_guard.update({
                    "mode": mode_name, "protected_bytes": protected_bytes,
                    "allow_pids": pids,
                })
            return self._mock_boot_status()

    def kernel_clear_boot_guard(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            self.boot_guard.update({"mode": "off", "protected_bytes": 1024 * 1024,
                                    "allow_pids": []})
            return self._mock_boot_status()

    def kernel_boot_guard_events(self, limit: int = 128) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            count = max(0, min(int(limit), 128))
            rows = self.mock_boot_events[:count]
            del self.mock_boot_events[:len(rows)]
            return {"ok": True, "backend": "mock", "events": rows,
                    "count": len(rows), "error": ""}

    def kernel_clear_boot_events(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "backend": "mock", "error": "mock backend unavailable"}
        with self._lock:
            self.mock_boot_events.clear()
            return {"ok": True, "backend": "mock", "error": ""}

    def kernel_terminate_process(self, process_id: int,
                                 create_time: int = 0) -> dict[str, Any]:
        try:
            result = self.terminate_process(int(process_id), create_time=int(create_time))
        except BackendError as exc:
            return {"ok": False, "terminated": False, "process_id": int(process_id),
                    "error": str(exc)}
        result.setdefault("backend", "mock")
        return result

    def kernel_terminate_thread(self, process_id: int, thread_id: int, *,
                                process_create_time: int = 0,
                                thread_create_time: int = 0) -> dict[str, Any]:
        # Mirrors DreamAVKernel >= 0.13.15: thread termination is not supported.
        return {"ok": False, "terminated": False, "backend": "mock",
                "process_id": int(process_id), "thread_id": int(thread_id),
                "ntstatus": 0xC00000BB, "error": "STATUS_NOT_SUPPORTED"}


class R0Backend:
    """Real ``DreamAVKernel`` adapter using the existing ``R0Client`` ABI."""

    def __init__(self, device: str | None = None) -> None:
        self.device = device
        self._client: Any | None = None
        self._last_error = ""
        self._lock = threading.Lock()

    def _ensure_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            from ..r0.client import DEFAULT_DEVICE, R0Client
            client = R0Client(self.device or DEFAULT_DEVICE)
            client.open()
            self._client = client
            self._last_error = ""
            return client
        except Exception as exc:  # noqa: BLE001 - backend unavailability is reported
            self._last_error = f"{type(exc).__name__}: {exc}"
            raise BackendError(self._last_error) from exc

    def close(self) -> None:
        with self._lock:
            if self._client is not None:
                try:
                    self._client.close()
                except Exception:  # noqa: BLE001
                    pass
                self._client = None

    def _call(self, method: str, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            for attempt in (1, 2):
                try:
                    client = self._ensure_client()
                    return getattr(client, method)(*args, **kwargs)
                except BackendError:
                    if attempt == 2:
                        raise
                except Exception as exc:  # noqa: BLE001
                    self._last_error = f"{type(exc).__name__}: {exc}"
                    # A stopped/reloaded driver invalidates the old handle.
                    if self._client is not None:
                        try:
                            self._client.close()
                        except Exception:  # noqa: BLE001
                            pass
                        self._client = None
                    if attempt == 2:
                        raise BackendError(self._last_error) from exc
            raise BackendError(self._last_error or "backend call failed")

    def _info_and_detail(self) -> tuple[dict[str, Any], dict[str, Any]]:
        try:
            with self._lock:
                client = self._ensure_client()
                version = client.version()
                status = client.status()
                self_info: dict[str, Any] = {}
                try:
                    self_info = client.kernel_self_protection_status()
                except Exception:  # noqa: BLE001 - older driver ABI
                    self_info = {}
                info = {
                    "available": True,
                    "backend": "r0",
                    "device": getattr(client, "device", self.device or ""),
                    "driver_version": int(version.get("driver_version", 0)),
                    "driver_version_text": str(version.get("driver_version_text", "")),
                    "protocol_version": int(version.get("protocol_version", 0)),
                    "mode": str(status.get("mode", "monitor")),
                    "queued_events": int(status.get("queued_events", 0)),
                    "process_rules": int(status.get("process_rules", 0)),
                    "protected_keys": int(status.get("protected_keys", 0)),
                    "self_protection": bool(self_info.get("active", False)),
                    "ppl_supported": bool(version.get("process_ppl", False)),
                    "error": "",
                }
                return info, self_info
        except BackendError as exc:
            return ({"available": False, "backend": "r0",
                     "device": self.device or r"\\.\DreamAVKernel",
                     "driver_version_text": "", "error": str(exc)}, {})

    def info(self) -> dict[str, Any]:
        info, _detail = self._info_and_detail()
        return info

    def status(self) -> dict[str, Any]:
        info, detail = self._info_and_detail()
        info["self_protection_detail"] = detail
        return info

    def drain_events(self, limit: int = 256) -> list[dict[str, Any]]:
        raw_events = self._call("drain_events", int(limit))
        result: list[dict[str, Any]] = []
        for raw in raw_events or []:
            normalized = normalize_raw_event(raw)
            if normalized is not None:
                result.append(normalized)
        remaining = max(0, int(limit) - len(result))
        if remaining:
            try:
                image_events = self._call("drain_image_events", remaining)
            except BackendError:
                image_events = []
            for raw in image_events or []:
                normalized = normalize_image_event(raw)
                if normalized is not None:
                    result.append(normalized)
        return result[:int(limit)]

    def ensure_process_block(self, path: str) -> dict[str, Any]:
        try:
            self._call("add_process", path)
            return {"ok": True, "backend": "r0", "path": path, "added": True}
        except BackendError as exc:
            return {"ok": False, "backend": "r0", "path": path, "added": False,
                    "error": str(exc)}

    def ensure_registry_block(self, key: str, subtree: bool = False) -> dict[str, Any]:
        try:
            self._call("add_key", key, subtree=bool(subtree))
            return {"ok": True, "backend": "r0", "key": key,
                    "subtree": bool(subtree), "added": True}
        except BackendError as exc:
            return {"ok": False, "backend": "r0", "key": key,
                    "subtree": bool(subtree), "added": False, "error": str(exc)}

    def terminate_process(self, process_id: int, create_time: int = 0) -> dict[str, Any]:
        try:
            return self._call("terminate_process", int(process_id),
                              create_time=int(create_time or 0))
        except BackendError as exc:
            return {"ok": False, "terminated": False, "process_id": int(process_id),
                    "error": str(exc)}

    def enable_self_protection(self) -> dict[str, Any]:
        try:
            result = self._call("set_kernel_self_protection", True, confirmed=True)
            return dict(result)
        except BackendError as exc:
            return {"ok": False, "active": False, "error": str(exc)}

    def disable_self_protection(self) -> dict[str, Any]:
        try:
            result = self._call("set_kernel_self_protection", False, confirmed=True)
            return dict(result) if isinstance(result, dict) else {"ok": True, "active": False}
        except BackendError as exc:
            return {"ok": False, "active": True, "error": str(exc)}

    def protect_process(self, process_id: int) -> dict[str, Any]:
        pid = int(process_id)
        try:
            status = self._call("protection_status")
            if not status.get("enabled"):
                self._call("set_protection_mode", "enabled")
            self._call("add_protected_process", pid)
            after = self._call("protection_status")
            return {"ok": True, "backend": "r0", "process_id": pid,
                    "created": True, "protection_mode": "enabled",
                    "protected_processes": int(after.get("protected_processes", 0)),
                    "max_protected_processes": int(after.get("max_protected_processes", 64))}
        except BackendError as exc:
            return {"ok": False, "backend": "r0", "process_id": pid, "error": str(exc)}

    def unprotect_process(self, process_id: int) -> dict[str, Any]:
        pid = int(process_id)
        try:
            self._call("remove_protected_process", pid)
            return {"ok": True, "backend": "r0", "process_id": pid, "removed": True}
        except BackendError as exc:
            text = str(exc).lower()
            cause = getattr(exc, "__cause__", None)
            winerror = getattr(cause, "winerror", None)
            missing = winerror in (2, 1168, 0xC0000034, 0xC000003A) or any(
                marker in text for marker in ("not found", "找不到", "不存在"))
            if missing:
                return {"ok": True, "backend": "r0", "process_id": pid,
                        "removed": False, "note": "process was not in the driver list"}
            return {"ok": False, "backend": "r0", "process_id": pid, "error": str(exc)}

    def ppl_capability(self) -> dict[str, Any]:
        try:
            with self._lock:
                client = self._ensure_client()
                version = client.version()
            supported = bool(version.get("process_ppl", False))
            return {
                "available": True, "backend": "r0", "supported": supported,
                "driver_version": int(version.get("driver_version", 0)),
                "driver_version_text": str(version.get("driver_version_text", "")),
                "max_ppl_processes": 16,
                "note": "PPL-like is an experimental EPROCESS approximation, "
                        "not a Microsoft PPL/ELAM grant.",
                "error": "" if supported else
                         "driver does not expose process PPL IOCTL (requires 0.13.18+)",
            }
        except BackendError as exc:
            return {"available": False, "backend": "r0", "supported": False,
                    "driver_version": 0, "driver_version_text": "",
                    "max_ppl_processes": 16, "error": str(exc)}

    def set_process_ppl(self, process_id: int, level: str = "antimalware",
                        confirmed: bool = True) -> dict[str, Any]:
        pid = int(process_id)
        try:
            result = dict(self._call("set_process_ppl", pid, True, level=level,
                                     confirmed=bool(confirmed)))
            result.setdefault("backend", "r0")
            return result
        except BackendError as exc:
            return {"ok": False, "backend": "r0", "process_id": pid,
                    "supported": False, "applied": False, "tracked": False,
                    "ntstatus": 0xC000009A, "reason_code": 0,
                    "reason": "unavailable", "error": str(exc)}

    def clear_process_ppl(self, process_id: int) -> dict[str, Any]:
        pid = int(process_id)
        try:
            result = dict(self._call("set_process_ppl", pid, False,
                                     level="antimalware", confirmed=True))
            result.setdefault("backend", "r0")
            return result
        except BackendError as exc:
            return {"ok": False, "backend": "r0", "process_id": pid,
                    "supported": False, "applied": False, "tracked": False,
                    "ntstatus": 0xC000009A, "reason_code": 0,
                    "reason": "unavailable", "error": str(exc)}

    def get_process_ppl(self, process_id: int) -> dict[str, Any]:
        pid = int(process_id)
        try:
            result = dict(self._call("get_process_ppl", pid))
            result.setdefault("backend", "r0")
            return result
        except BackendError as exc:
            return {"ok": False, "backend": "r0", "process_id": pid,
                    "supported": False, "applied": False, "tracked": False,
                    "ntstatus": 0xC000009A, "reason_code": 0,
                    "reason": "unavailable", "error": str(exc)}

    def protection_status(self) -> dict[str, Any]:
        try:
            status = dict(self._call("protection_status"))
            status.setdefault("backend", "r0")
            try:
                status["self_protection_detail"] = self._call("kernel_self_protection_status")
            except BackendError:
                status["self_protection_detail"] = {}
            return status
        except BackendError as exc:
            return {"available": False, "enabled": False, "backend": "r0",
                    "protected_processes": 0, "max_protected_processes": 64,
                    "error": str(exc)}

    # -- direct DreamAVKernel introspection/scanning actions (DriverGateway) --
    def _kernel_result(self, method: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            result = self._call(method, *args, **kwargs)
            if isinstance(result, dict):
                payload = {"ok": True, "backend": "r0", **result}
            elif isinstance(result, list):
                payload = {"ok": True, "backend": "r0", "events": result,
                           "count": len(result), "error": ""}
            else:
                payload = {"ok": True, "backend": "r0", "value": result, "error": ""}
            payload.setdefault("error", "")
            return payload
        except BackendError as exc:
            return {"ok": False, "backend": "r0", "error": str(exc)}

    def kernel_driver_policy(self) -> dict[str, Any]:
        return self._kernel_result("driver_policy")

    def kernel_memory_status(self) -> dict[str, Any]:
        return self._kernel_result("memory_status")

    def kernel_scan_memory(self, process_id: int, *, deep: bool = False,
                           include_mapped: bool = False, max_regions: int = 8192,
                           max_findings: int = 16) -> dict[str, Any]:
        return self._kernel_result("scan_process_memory", int(process_id),
                                   deep=bool(deep), include_mapped=bool(include_mapped),
                                   max_regions=int(max_regions),
                                   max_findings=int(max_findings))

    def kernel_image_audit_status(self) -> dict[str, Any]:
        return self._kernel_result("image_audit_status")

    def kernel_thread_audit_status(self) -> dict[str, Any]:
        return self._kernel_result("thread_audit_status")

    def kernel_thread_events(self, limit: int = 256) -> dict[str, Any]:
        return self._kernel_result("drain_thread_events", int(limit))

    def kernel_handle_audit_status(self) -> dict[str, Any]:
        return self._kernel_result("handle_audit_status")

    def kernel_handle_events(self, limit: int = 64) -> dict[str, Any]:
        return self._kernel_result("drain_handle_events", int(limit))

    def kernel_clear_handle_events(self) -> dict[str, Any]:
        return self._kernel_void("clear_handle_events")

    def kernel_thread_guard_status(self) -> dict[str, Any]:
        return self._kernel_result("thread_guard_status")

    def kernel_set_thread_guard(self, enabled: bool) -> dict[str, Any]:
        try:
            result = self._call("set_thread_guard", bool(enabled))
            if isinstance(result, dict):
                return {"ok": bool(result.get("ok", True)), "backend": "r0", **result}
            return {"ok": True, "backend": "r0", "enabled": bool(enabled), "error": ""}
        except BackendError as exc:
            return {"ok": False, "backend": "r0", "error": str(exc)}

    def kernel_self_protection_status(self) -> dict[str, Any]:
        return self._kernel_result("kernel_self_protection_status")

    # -- DreamAVKernel 0.16.0 boot-sector guard (MBR/GPT/boot range) --------
    def kernel_boot_guard_status(self) -> dict[str, Any]:
        return self._kernel_result("boot_guard_status")

    def kernel_set_boot_guard(self, mode: str, protected_bytes: int = 0,
                              allow_pids: Any = ()) -> dict[str, Any]:
        try:
            result = self._call("set_boot_guard", str(mode),
                                protected_bytes=int(protected_bytes),
                                allow_pids=list(allow_pids or ()))
            return {"ok": True, "backend": "r0", **result}
        except BackendError as exc:
            return {"ok": False, "backend": "r0", "error": str(exc)}

    def kernel_clear_boot_guard(self) -> dict[str, Any]:
        return self._kernel_result("clear_boot_guard")

    def kernel_boot_guard_events(self, limit: int = 128) -> dict[str, Any]:
        return self._kernel_result("drain_boot_events", int(limit))

    def kernel_clear_boot_events(self) -> dict[str, Any]:
        return self._kernel_void("clear_boot_events")

    def _kernel_void(self, method: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            self._call(method, *args, **kwargs)
            return {"ok": True, "backend": "r0", "error": ""}
        except BackendError as exc:
            return {"ok": False, "backend": "r0", "error": str(exc)}

    def kernel_version(self) -> dict[str, Any]:
        return self._kernel_result("version")

    def kernel_driver_status(self) -> dict[str, Any]:
        return self._kernel_result("status")

    def kernel_legacy_self_protection_status(self) -> dict[str, Any]:
        return self._kernel_result("self_protection_status")

    def kernel_set_legacy_self_protection(self, enabled: bool) -> dict[str, Any]:
        return self._kernel_result("set_self_protection", bool(enabled), confirmed=True)

    def kernel_get_process_ppl(self, process_id: int) -> dict[str, Any]:
        return self._kernel_result("get_process_ppl", int(process_id))

    def kernel_drain_image_events(self, limit: int = 64) -> dict[str, Any]:
        return self._kernel_result("drain_image_events", int(limit))

    def kernel_clear_events(self) -> dict[str, Any]:
        return self._kernel_void("clear_events")

    def kernel_add_process(self, image_path: str) -> dict[str, Any]:
        return self._kernel_void("add_process", image_path)

    def kernel_clear_processes(self) -> dict[str, Any]:
        return self._kernel_void("clear_processes")

    def kernel_add_key(self, key: str, subtree: bool = True,
                       value: str | None = None) -> dict[str, Any]:
        kwargs: dict[str, Any] = {"subtree": bool(subtree)}
        if value is not None:
            kwargs["value"] = value
        return self._kernel_void("add_key", key, **kwargs)

    def kernel_clear_keys(self) -> dict[str, Any]:
        return self._kernel_void("clear_keys")

    def kernel_add_allow_process(self, image_path: str) -> dict[str, Any]:
        return self._kernel_void("add_allow_process", image_path)

    def kernel_clear_allow_processes(self) -> dict[str, Any]:
        return self._kernel_void("clear_allow_processes")

    def kernel_set_mode(self, mode: str) -> dict[str, Any]:
        result = self._kernel_void("set_mode", mode)
        if result.get("ok"):
            result["mode"] = mode
        return result

    def kernel_set_protection_mode(self, mode: str) -> dict[str, Any]:
        result = self._kernel_void("set_protection_mode", mode)
        if result.get("ok"):
            result["mode"] = mode
        return result

    def kernel_set_driver_policy(self, block_names: list[str],
                                 allow_names: list[str],
                                 enabled: bool = True) -> dict[str, Any]:
        return self._kernel_result("set_driver_policy", block_names, allow_names,
                                   bool(enabled))

    def kernel_set_driver_hashes(self, hashes: list[bytes]) -> dict[str, Any]:
        return self._kernel_result("set_driver_hashes", hashes)

    def kernel_clear_driver_hashes(self) -> dict[str, Any]:
        return self._kernel_result("clear_driver_hashes")

    def kernel_terminate_process(self, process_id: int,
                                 create_time: int = 0) -> dict[str, Any]:
        return self._kernel_result("terminate_process", int(process_id),
                                   create_time=int(create_time))

    def kernel_terminate_thread(self, process_id: int, thread_id: int, *,
                                process_create_time: int = 0,
                                thread_create_time: int = 0) -> dict[str, Any]:
        return self._kernel_result(
            "terminate_thread", int(process_id), int(thread_id),
            process_create_time=int(process_create_time),
            thread_create_time=int(thread_create_time))
