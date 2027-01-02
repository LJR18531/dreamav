"""DreamAV 主程序直连 DreamAVApiGuard 的系统租户（owner 0）客户端。

主程序自己直接打开 ``\\\\.\\DreamAVApiGuard`` 设备，拥有系统租户的规则、模式、
事件环与锚点；合作加载器只使用合作租户（owner 1），两者在驱动内由 1.2.0+ 多租户
协议隔离，互不清空规则、事件、模式或锚点。

主程序内置的系统规则只由本模块上传（驱动本身不内置规则）。``mode="monitor"``
时 block 规则只产生 would_block 事件；``mode="block"`` 时由内核在 API 生效前
真正拦截。事件会被映射为通用 ``api_call`` 输入，送入主程序 ``ApiBehaviorGuard``
行为链做跨层关联，同时保留一条内核审计事件。
"""
from __future__ import annotations

import copy
import datetime as _dt
import os
import threading
import time
from collections.abc import Callable
from typing import Any

from ..r0 import api_guard_client as ag
from .apiguard_rulepack import BUILTIN_SYSTEM_RULES as _BUILTIN_SYSTEM_RULES_SOURCE

KERNEL_GUARD_TENANT = "system"
KERNEL_GUARD_OWNER_ID = ag.OWNER_SYSTEM
POLL_BATCH_ROUNDS = 4

# DreamAV 主程序内置的内核 API 拦截规则（仅上传到系统租户 owner 0）。
# 实际数量由规则包计算，不在此复制易过期的统计。共享池 512 槽，单租户上限
# 480 条，至少为另一租户保留 32 槽。
# 驱动本身不内置任何规则，由主程序启动时上传到 owner 0；set_rules 池满时
# 驱动返回资源不足且不会驱逐对方规则。
_BUILTIN_SYSTEM_RULES = _BUILTIN_SYSTEM_RULES_SOURCE

# 1.5.0–1.7.0 registry hook operations -> generic API guard API names.
_REGISTRY_OP_API = {
    "set_value": "NtSetValueKey",
    "delete_value": "NtDeleteValueKey",
    "create_key": "NtCreateKey",
    "delete_key": "NtDeleteKey",
    "rename_key": "NtRenameKey",
    "set_security": "NtSetKeySecurity",
    "restore": "NtRestoreKey",
    "load_key": "NtLoadKey",
    "unload_key": "NtUnloadKey",
    "replace_key": "NtReplaceKey",
    "save_key": "NtSaveKey",
    "query_key": "NtQueryKey",
    "query_value": "NtQueryValueKey",
    "enumerate_key": "NtEnumerateKey",
    "enumerate_value": "NtEnumerateValueKey",
    "open_key": "NtOpenKey",
    "set_information_key": "NtSetInformationKey",
    "query_security": "NtQuerySecurityObject",
}
_REGISTRY_VALUE_OPS = frozenset({"set_value", "delete_value", "query_value"})
_REGISTRY_HIVE_OPS = frozenset({"load_key", "replace_key", "save_key", "restore"})


def builtin_system_rules() -> list[dict[str, Any]]:
    """Return a defensive copy of DreamAV's own built-in system rules."""
    return copy.deepcopy(_BUILTIN_SYSTEM_RULES)


_BUILTIN_RULE_COUNT = len(_BUILTIN_SYSTEM_RULES)
_BUILTIN_RULE_SUMMARY_TEMPLATE = tuple(
    (row.get("type"), row.get("action"), row.get("target"), row.get("value", ""),
     tuple(row.get("operations") or ()))
    for row in _BUILTIN_SYSTEM_RULES
)


def builtin_rule_count() -> int:
    """O(1) built-in rule count without copying the 354-rule pack."""
    return _BUILTIN_RULE_COUNT


def builtin_rule_summaries() -> list[dict[str, Any]]:
    return [
        {"type": rule_type, "action": action, "target": target, "value": value,
         "operations": list(operations)}
        for rule_type, action, target, value, operations in _BUILTIN_RULE_SUMMARY_TEMPLATE
    ]


def _normalize_mode(mode: Any) -> str:
    text = str(mode or "monitor").strip().lower()
    if text not in ("monitor", "block"):
        raise ValueError("kernel guard mode must be monitor or block")
    return text


def _owner_would_block(event: dict[str, Any]) -> bool:
    """Read monitor-only state from both current flags and legacy flag names."""
    names = event.get("flag_names") or ()
    try:
        flags = int(event.get("flags") or 0)
    except (TypeError, ValueError, OverflowError):
        flags = 0
    return bool(flags & ag.EVENT_FLAG_WOULD_BLOCK) or "would_block" in names


def _owner_blocked(event: dict[str, Any]) -> bool:
    """兼容旧驱动共享的拒绝状态和已解码的历史事件。"""
    return (bool(event.get("blocked")) and event.get("action") in (None, "", "block")
            and not _owner_would_block(event))


def kernel_event_to_api_call(event: dict[str, Any]) -> dict[str, Any] | None:
    """Map a decoded DreamAVApiGuard event to the generic ``api_call`` input.

    The returned dict is accepted by both the Python normalizer and (after JSON
    serialization) the Rust API guard core, enabling kernel events to participate
    in the same behavior-chain detectors as ETW-TI and user-mode hooks.
    """
    if not isinstance(event, dict):
        return None
    etype = str(event.get("type") or "")
    caller = str(event.get("caller") or "")
    extra = str(event.get("extra") or "")
    caller_pid = int(event.get("caller_pid") or 0)
    target_pid = int(event.get("target_pid") or 0)
    owner = str(event.get("owner") or "system")
    common_object = {
        "kernel_guard_owner": owner,
        "kernel_guard_owner_id": int(event.get("owner_id") or 0),
        "kernel_guard_rule_index": int(event.get("rule_index") or 0),
        "kernel_guard_rule_action": str(event.get("action") or ""),
        "kernel_guard_operation": str(event.get("operation") or ""),
        "kernel_guard_operation_names": list(event.get("operation_names") or []),
        "kernel_guard_blocked": _owner_blocked(event),
        "kernel_guard_would_block": _owner_would_block(event),
        "kernel_guard_result_status": int(event.get("result_status") or 0),
    }
    if etype == "process_access":
        original = int(event.get("original_access") or 0)
        applied = int(event.get("applied_access") or 0)
        flags = event.get("flag_names") or ()
        duplicate = "duplicate" in flags or "duplicate" in (event.get("operation_names") or ())
        thread = "thread_target" in flags
        return {
            "source": "dreamav-api-guard-kernel",
            "api": "NtDuplicateObject" if duplicate else "NtOpenThread" if thread else "NtOpenProcess",
            "pid": caller_pid,
            "image": caller,
            "target_pid": target_pid,
            "target_image": str(event.get("target") or ""),
            "desired_access": original,
            "remote": bool(target_pid and caller_pid and target_pid != caller_pid),
            "synchronous": False,
            "blocked": common_object["kernel_guard_blocked"],
            "object": {
                **common_object,
                "thread_target": thread,
                "duplicate": duplicate,
                "applied_access": applied,
            },
        }
    if etype == "registry":
        op_names = list(event.get("operation_names") or [])
        if len(op_names) > 1:
            return None
        op_name = op_names[0] if op_names else ""
        if op_name not in _REGISTRY_OP_API:
            op_name = ag.REG_OP_NAMES.get(event.get("operation"))
            if op_name not in _REGISTRY_OP_API:
                return None  # 未知操作仅留原始审计，不虚构写入。
            op_names = [op_name]
            common_object["kernel_guard_operation_names"] = op_names
        registry_target = str(event.get("target") or "")
        value_name = extra if op_name in _REGISTRY_VALUE_OPS else ""
        hive_file = extra if op_name in _REGISTRY_HIVE_OPS else ""
        new_name = extra if op_name == "rename_key" else ""
        object_info: dict[str, Any] = {
            **common_object,
            "registry_path": registry_target,
            "value_name": value_name,
            "operation_names": op_names,
        }
        if op_name == "open_key":
            object_info["desired_access"] = int(event.get("original_access") or 0)
            object_info["applied_access"] = int(event.get("applied_access") or 0)
        if hive_file:
            object_info["hive_file"] = hive_file
        if new_name:
            object_info["new_name"] = new_name
        return {
            "source": "dreamav-api-guard-kernel",
            "api": _REGISTRY_OP_API[op_name],
            "pid": caller_pid,
            "image": caller,
            "registry_path": registry_target,
            "value_name": value_name,
            "synchronous": False,
            "blocked": common_object["kernel_guard_blocked"],
            "object": object_info,
        }
    if etype == "process_create":
        return {
            "source": "dreamav-api-guard-kernel",
            "api": "NtCreateUserProcess",
            "pid": caller_pid,
            "image": caller,
            "parent_pid": caller_pid,
            "target_pid": target_pid,
            "target_image": str(event.get("target") or ""),
            "command_line": extra,
            "remote": False,
            "synchronous": False,
            "blocked": common_object["kernel_guard_blocked"],
            "object": {**common_object, "command_line": extra},
        }
    if etype == "kernel_image":
        target = str(event.get("target") or "")
        return {
            "source": "dreamav-api-guard-kernel",
            "api": "NtLoadDriver" if extra == "kernel" else "LdrLoadDll",
            "pid": caller_pid,
            "image": caller,
            "target_pid": target_pid,
            "target_image": target,
            "driver_path": target,
            "driver_service": "",
            "module": target,
            "remote": False,
            "synchronous": False,
            "blocked": False,
            "object": {
                **common_object,
                "driver_path": target,
                "driver_service": "",
                "module": target,
                "image_kind": extra,
            },
        }
    if etype == "thread_create":
        try:
            thread_id = int(extra) if extra.isdigit() else 0
        except ValueError:
            thread_id = 0
        target = str(event.get("target") or "")
        return {
            "source": "dreamav-api-guard-kernel",
            "api": "NtCreateThreadEx",
            "pid": caller_pid,
            "image": caller,
            "target_pid": target_pid,
            "target_image": target,
            "thread_id": thread_id,
            "remote": bool(caller_pid and target_pid and caller_pid != target_pid),
            "synchronous": False,
            "blocked": False,
            "object": {**common_object, "thread_id": thread_id},
        }
    return None


def kernel_event_audit(event: dict[str, Any]) -> dict[str, Any]:
    """Build a ``dreamav.event.v1``-shaped audit event for one kernel guard event."""
    blocked = _owner_blocked(event)
    would_block = _owner_would_block(event)
    if blocked:
        action = "kernel_api_guard_blocked"
        severity = "high"
        verdict = "malicious"
    elif would_block:
        action = "kernel_api_guard_would_block"
        severity = "medium"
        verdict = "suspicious"
    else:
        action = "kernel_api_guard_observed"
        severity = "info"
        verdict = "info"
    ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    owner = str(event.get("owner") or "system")
    owner_id = int(event.get("owner_id") or 0)
    etype = str(event.get("type") or "")
    operation = str(event.get("operation") or "")
    target = str(event.get("target") or "")
    extra = str(event.get("extra") or "")
    target_pid = int(event.get("target_pid") or 0)
    caller_pid = int(event.get("caller_pid") or 0)
    raw_flag_names = event.get("flag_names")
    flags = ([name for name in raw_flag_names if isinstance(name, str)]
             if isinstance(raw_flag_names, (list, tuple)) else [])
    if would_block and "would_block" not in flags:
        flags.append("would_block")
    target_text = target
    op_names_for_text = list(event.get("operation_names") or [])
    op_name_for_text = op_names_for_text[0] if op_names_for_text else ""
    if etype == "registry" and extra:
        if op_name_for_text in _REGISTRY_VALUE_OPS or not op_name_for_text:
            target_text = f"{target}\\{extra}"
        elif op_name_for_text in _REGISTRY_HIVE_OPS:
            target_text = f"{target} ({extra})"
        elif op_name_for_text == "rename_key":
            target_text = f"{target} -> {extra}"
        else:
            target_text = f"{target}\\{extra}"
    labels = [
        "source:dreamav-api-guard-kernel",
        f"guard:kernel_api_guard:{owner}",
        f"api_guard_type:{etype}",
        f"api_guard_operation:{operation}",
        f"api_guard_action:{event.get('action') or ''}",
        *[f"api_guard_flag:{name}" for name in flags if isinstance(name, str)],
    ]
    return {
        "schema": "dreamav.event.v1",
        "event_id": (
            f"kernel-api-guard:{owner_id}:{int(event.get('rule_index') or 0)}:"
            f"{int(event.get('unix_ms') or 0)}:{caller_pid}:{target_pid}"
        ),
        "ts": ts,
        "time": str(event.get("time") or ""),
        "unix_ms": int(event.get("unix_ms") or 0),
        "source": "dreamav-api-guard-kernel",
        "event": "kernel_api_guard_event",
        "category": (
            "process" if etype in ("process_access", "process_create", "thread_create")
            else "driver" if etype == "kernel_image" else "registry"
        ),
        "action": action,
        "severity": severity,
        "verdict": verdict,
        "subject": {"pid": caller_pid, "image": str(event.get("caller") or "")},
        "object": {
            "type": etype,
            "owner_id": owner_id,
            "owner": owner,
            "operation": operation,
            "operation_names": list(event.get("operation_names") or []),
            "rule_index": int(event.get("rule_index") or 0),
            "rule_action": str(event.get("action") or ""),
            "target": target,
            "target_display": target_text,
            "target_pid": target_pid,
            "extra": extra,
            "hive_file": (extra if etype == "registry" and
                          op_name_for_text in _REGISTRY_HIVE_OPS else ""),
            "new_name": (extra if etype == "registry" and
                         op_name_for_text == "rename_key" else ""),
            "original_access": int(event.get("original_access") or 0),
            "applied_access": int(event.get("applied_access") or 0),
            "result_status": int(event.get("result_status") or 0),
            "blocked": blocked,
            "would_block": would_block,
            "flags": int(event.get("flags") or 0),
            "flag_names": list(flags),
            "caller_native": str(event.get("caller_native") or ""),
            "target_native": str(event.get("target_native") or ""),
        },
        "labels": labels[:32],
    }


class KernelApiGuardService:
    """Direct owner of DreamAVApiGuard tenant 0 (system) used by the main app."""

    def __init__(self, *, client_factory: Callable[[], Any] | None = None,
                 current_pid: int | None = None) -> None:
        self._client_factory = client_factory or (
            lambda: ag.ApiGuardClient(owner_id=KERNEL_GUARD_OWNER_ID))
        self._pid = int(current_pid if current_pid is not None else os.getpid())
        self._lock = threading.RLock()
        self._client: Any | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._on_events: Callable[[list[dict[str, Any]]], None] | None = None
        self._rules: list[dict[str, Any]] = []
        self._use_builtin = True
        self._poll_interval = 0.2
        self._desired_mode = "monitor"
        self._anchor_enabled = True
        self._available = False
        self._compatible = False
        self._owned = False
        self._conflict = ""
        self._last_error = ""
        self._driver_version = ""
        self._max_rules = 0
        self._max_owners = 0
        self._events_per_owner = 0
        self._version: dict[str, Any] = {}
        self._expected_anchor = 0
        self._claimed_anchor = False
        self._driver_status: dict[str, Any] = {}
        self._stats: dict[str, Any] = {
            "polls": 0, "events": 0, "dropped": 0, "errors": 0,
            "last_poll_ts": 0.0, "last_event_ts": 0.0,
        }

    # ------------------------------------------------------------- helpers
    def _rules_for_upload(self) -> list[dict[str, Any]]:
        if self._use_builtin:
            return builtin_system_rules()
        return copy.deepcopy(self._rules)

    def _check_tenant(self, status: dict[str, Any], *, check_anchor: bool = True) -> None:
        error = ag.readiness_error(self._version, status) if isinstance(status, dict) else "missing status"
        if error:
            # Never present a previous healthy mask or somebody else's rules
            # as the current tenant after the live snapshot failed validation.
            self._driver_status = {}
            self._compatible = False
            self._conflict = "driver_not_ready"
            raise ag.ApiGuardError(error)
        anchor = status.get("anchor_pid")
        owner = status.get("owner_id")
        if (status.get("scope") != "tenant" or type(owner) is not int
                or owner != KERNEL_GUARD_OWNER_ID or type(anchor) is not int
                or not 0 <= anchor <= 0xFFFFFFFF
                or (check_anchor and anchor != self._expected_anchor)):
            self._driver_status = {}
            raise ag.ApiGuardError("unexpected system tenant or anchor", ag.ERROR_ACCESS_DENIED)

    def _sync_from_driver_status(self, status: dict[str, Any]) -> None:
        self._check_tenant(status)
        self._driver_status = dict(status)
        expected = builtin_rule_count() if self._use_builtin else len(self._rules)
        if status["mode"] != self._desired_mode or status["rule_count"] != expected:
            self._conflict = "driver_policy_mismatch"
            raise ag.ApiGuardError("system tenant mode or rule count differs from requested policy")
        self._available = True

    def _close_locked(self) -> None:
        client = self._client
        self._client = None
        self._owned = False
        self._claimed_anchor = False
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

    def _record_error_locked(self, message: str, *, conflict: str = "") -> None:
        self._stats["errors"] = int(self._stats.get("errors") or 0) + 1
        self._last_error = message
        if conflict:
            self._conflict = conflict

    def _rollback_own_tenant_locked(self, client: Any, *, rules_written: bool) -> None:
        """Do not clear a pre-existing policy on a failed open, claim or upload."""
        if not rules_written and not self._claimed_anchor:
            return
        try:
            current = client.status()
            self._check_tenant(current)
            if rules_written:
                # Without an anchor, the generation is the only indication that
                # another writer might have replaced the snapshot since upload.
                if not self._expected_anchor and (
                        type(current.get("rule_generation")) is not int
                        or current["rule_generation"] != self._driver_status.get("rule_generation")):
                    raise ag.ApiGuardError("unanchored policy generation changed; cleanup skipped")
                client.set_mode("monitor")
                client.clear_rules()
                client.clear_events()
            if self._claimed_anchor:
                client.set_anchor(0)
        except Exception as exc:  # noqa: BLE001 - never clear unverified ownership
            self._record_error_locked(f"tenant cleanup: {type(exc).__name__}: {exc}")

    # ------------------------------------------------------------ lifecycle
    def start(self, *, mode: str = "monitor", anchor: bool = True,
              use_builtin_rules: bool | None = None,
              rules: list[dict[str, Any]] | None = None,
              poll_interval: float = 0.2,
              on_events: Callable[[list[dict[str, Any]]], None] | None = None,
              start_thread: bool = True) -> dict[str, Any]:
        """Open the driver, claim system tenant and start kernel API defense."""
        try:
            desired = _normalize_mode(mode)
            interval = float(poll_interval)
        except (TypeError, ValueError) as exc:
            with self._lock:
                self._last_error = str(exc)
            return self.status()
        if interval < 0.05 or interval > 5.0:
            with self._lock:
                self._last_error = "poll_interval must be in 0.05..5.0 seconds"
            return self.status()
        self.stop()
        with self._lock:
            self._stop = threading.Event()
            self._available = False
            self._compatible = False
            self._owned = False
            self._conflict = ""
            self._last_error = ""
            self._version = {}
            self._driver_version = ""
            self._max_rules = self._max_owners = self._events_per_owner = 0
            self._expected_anchor = 0
            self._claimed_anchor = False
            self._driver_status = {}
            self._desired_mode = desired
            self._anchor_enabled = bool(anchor)
            if rules is not None:
                self._rules = copy.deepcopy(rules)
                self._use_builtin = False if use_builtin_rules is None else bool(use_builtin_rules)
            else:
                self._use_builtin = True if use_builtin_rules is None else bool(use_builtin_rules)
            self._poll_interval = interval
            self._on_events = on_events
            try:
                client = self._client_factory()
            except Exception as exc:  # noqa: BLE001
                self._record_error_locked(f"client init failed: {type(exc).__name__}: {exc}")
                return self.status()
            try:
                client.open(fallback_read_only=False)
            except Exception as exc:  # noqa: BLE001
                try:
                    client.close()
                except Exception:  # noqa: BLE001
                    pass
                winerror = getattr(exc, "winerror", None)
                self._record_error_locked(
                    f"DreamAVApiGuard open failed: {type(exc).__name__}: {exc}")
                if winerror == ag.ERROR_ACCESS_DENIED:
                    self._conflict = "driver_not_available_or_not_admin"
                return self.status()
            rules_written = False
            try:
                self._available = True
                version = client.version()
                self._version = dict(version)
                self._driver_version = str(version.get("driver_version") or "")
                self._max_rules = int(version.get("max_rules") or 0)
                self._max_owners = int(version.get("max_owners") or 0)
                self._events_per_owner = int(version.get("events_per_owner") or 0)
                if self._max_owners < ag.MAX_OWNERS or \
                        self._events_per_owner < ag.EVENTS_PER_OWNER:
                    self._available = True
                    self._compatible = False
                    self._conflict = "driver_version_not_multi_tenant"
                    self._last_error = (
                        f"DreamAVApiGuard {self._driver_version or '?'} lacks multi-tenant "
                        f"isolation; {ag.DRIVER_VERSION_TEXT}+ required")
                    client.close()
                    return self.status()
                if self._max_rules < ag.MAX_RULES:
                    self._available = True
                    self._compatible = False
                    self._conflict = "driver_version_rule_capacity_too_small"
                    self._last_error = (
                        f"DreamAVApiGuard {self._driver_version or '?'} exposes only "
                        f"{self._max_rules} rule slots; {ag.MAX_RULES}-slot driver "
                        f"{ag.DRIVER_VERSION_TEXT}+ required")
                    client.close()
                    return self.status()
                error = ag.readiness_error(version)
                if error:
                    self._conflict = "driver_not_ready"
                    raise ag.ApiGuardError(error)
                tenant_status = client.status()
                self._check_tenant(tenant_status, check_anchor=False)
                self._compatible = True
                anchor_pid = tenant_status["anchor_pid"]
                if anchor_pid not in (0, self._pid):
                    self._available = True
                    self._conflict = f"system_tenant_anchored_by_other_pid:{anchor_pid}"
                    self._last_error = (
                        f"system tenant anchor belongs to PID {anchor_pid}; refusing to "
                        "modify or clear another owner's driver state")
                    self._driver_status = dict(tenant_status)
                    client.close()
                    return self.status()
                # Claim anchor first (only tenant 0), then upload own rules and mode.
                self._expected_anchor = self._pid if self._anchor_enabled else anchor_pid
                if self._anchor_enabled and anchor_pid != self._pid:
                    tenant_status = client.set_anchor(self._pid)
                    self._check_tenant(tenant_status)
                    self._claimed_anchor = True
                tenant_status = client.set_rules(self._rules_for_upload())
                rules_written = True
                self._check_tenant(tenant_status)
                self._driver_status = dict(tenant_status)
                tenant_status = client.set_mode(desired)
                self._sync_from_driver_status(tenant_status)
                # Drain stale events from a previous crash of this tenant only.
                client.clear_events()
                tenant_status = client.status()
                self._sync_from_driver_status(tenant_status)
                self._client = client
                self._owned = True
                self._conflict = ""
                if start_thread:
                    self._thread = threading.Thread(
                        target=self._poll_loop, name="guard-kernel-api-guard", daemon=True)
                    self._thread.start()
                return self.status()
            except Exception as exc:  # noqa: BLE001
                self._rollback_own_tenant_locked(client, rules_written=rules_written)
                self._claimed_anchor = self._owned = False
                self._client = self._thread = None
                try:
                    client.close()
                except Exception:  # noqa: BLE001
                    pass
                winerror = getattr(exc, "winerror", None)
                if winerror in (1450, 8, 14):
                    self._conflict = "shared_rule_capacity_exhausted"
                    self._available = True
                    self._record_error_locked(
                        f"DreamAVApiGuard shared {ag.MAX_RULES}-rule pool is full; system tenant rules "
                        "were not installed (other tenant rules left untouched)", conflict="")
                elif winerror == ag.ERROR_ACCESS_DENIED:
                    self._conflict = "anchor_or_access_denied"
                    self._record_error_locked(
                        f"DreamAVApiGuard access denied while claiming system tenant: {exc}")
                else:
                    self._record_error_locked(
                        f"DreamAVApiGuard start failed: {type(exc).__name__}: {exc}")
                return self.status()

    def stop(self, timeout: float = 2.0) -> dict[str, Any]:
        """Stop polling and release ONLY the system tenant's rules/mode/events/anchor."""
        with self._lock:
            self._stop.set()
            thread = self._thread
            self._thread = None
            self._on_events = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        with self._lock:
            client = self._client
            if client is not None and self._owned:
                self._rollback_own_tenant_locked(client, rules_written=True)
            self._close_locked()
            self._driver_status = {}
            return self.status()

    def _poll_loop(self) -> None:
        while not self._stop.wait(self._poll_interval):
            events = self.poll_once()
            if events:
                callback = None
                with self._lock:
                    callback = self._on_events
                if callback is not None:
                    try:
                        callback(events)
                    except Exception as exc:  # noqa: BLE001
                        with self._lock:
                            self._record_error_locked(
                                f"kernel guard callback failed: {type(exc).__name__}: {exc}")
            with self._lock:
                if not self._owned:
                    break

    def poll_once(self) -> list[dict[str, Any]]:
        """Drain up to four batches from the system tenant ring and refresh status."""
        with self._lock:
            if not self._owned or self._client is None:
                return []
            client = self._client
            events: list[dict[str, Any]] = []
            try:
                # GET_EVENTS consumes entries. Do not drain after an ownership
                # change or when only a subset of the callbacks is present.
                self._sync_from_driver_status(client.status())
                for _ in range(POLL_BATCH_ROUNDS):
                    batch = client.get_events(ag.EVENT_BATCH)
                    rows = list(batch.get("events") or [])
                    events.extend(rows)
                    if rows:
                        now = time.time()
                        self._stats["events"] = int(self._stats.get("events") or 0) + len(rows)
                        self._stats["last_event_ts"] = now
                    if len(rows) < ag.EVENT_BATCH:
                        break
                status = client.status()
                self._stats["polls"] = int(self._stats.get("polls") or 0) + 1
                self._stats["last_poll_ts"] = time.time()
                self._stats["dropped"] = int(status.get("event_dropped") or 0)
                self._sync_from_driver_status(status)
                return events
            except Exception as exc:  # noqa: BLE001
                winerror = getattr(exc, "winerror", None)
                if winerror == ag.ERROR_ACCESS_DENIED:
                    self._conflict = "anchor_or_access_lost"
                    self._record_error_locked(
                        f"DreamAVApiGuard system tenant access lost: {type(exc).__name__}: {exc}")
                elif winerror in (2, 6, 1168):
                    self._available = False
                    self._record_error_locked(
                        f"DreamAVApiGuard device disappeared: {type(exc).__name__}: {exc}")
                else:
                    self._record_error_locked(
                        f"DreamAVApiGuard poll failed: {type(exc).__name__}: {exc}")
                self._close_locked()
                return []

    # -------------------------------------------------------------- controls
    def apply_mode(self, mode: str) -> dict[str, Any]:
        desired = _normalize_mode(mode)
        with self._lock:
            self._desired_mode = desired
            if not self._owned or self._client is None:
                return self.status()
            try:
                self._check_tenant(self._client.status())
                status = self._client.set_mode(desired)
                self._sync_from_driver_status(status)
                self._last_error = self._conflict = ""
            except Exception as exc:  # noqa: BLE001
                self._record_error_locked(
                    f"DreamAVApiGuard set_mode failed: {type(exc).__name__}: {exc}")
                if not self._compatible or getattr(exc, "winerror", None) == ag.ERROR_ACCESS_DENIED:
                    self._close_locked()
            return self.status()

    def refresh_rules(self, rules: list[dict[str, Any]] | None = None, *,
                      use_builtin: bool | None = None) -> dict[str, Any]:
        """Replace only tenant 0 rules. Keeps prior rules if driver rejects the snapshot."""
        with self._lock:
            old_use_builtin = self._use_builtin
            old_rules = self._rules
            if rules is not None:
                self._rules = copy.deepcopy(rules)
                if use_builtin is None:
                    self._use_builtin = False
            if use_builtin is not None:
                self._use_builtin = bool(use_builtin)
            if not self._owned or self._client is None:
                return self.status()
            try:
                self._check_tenant(self._client.status())
                status = self._client.set_rules(self._rules_for_upload())
                self._sync_from_driver_status(status)
                self._last_error = self._conflict = ""
            except Exception as exc:  # noqa: BLE001
                self._use_builtin = old_use_builtin
                self._rules = old_rules
                winerror = getattr(exc, "winerror", None)
                if winerror in (1450, 8, 14):
                    self._conflict = "shared_rule_capacity_exhausted"
                if not self._compatible or winerror == ag.ERROR_ACCESS_DENIED:
                    self._close_locked()
                self._record_error_locked(
                    f"DreamAVApiGuard set_rules failed: {type(exc).__name__}: {exc}")
            return self.status()

    def set_use_builtin(self, enabled: bool) -> dict[str, Any]:
        with self._lock:
            if bool(enabled) == self._use_builtin:
                return self.status()
        return self.refresh_rules(use_builtin=bool(enabled))

    def status(self, *, include_rules: bool = True) -> dict[str, Any]:
        with self._lock:
            thread = self._thread
            running = bool(self._owned and thread is not None and thread.is_alive())
            driver = dict(self._driver_status)
            ready = bool(self._available and self._compatible and self._owned
                         and not self._conflict and not self._last_error)
            blocked_total = (
                int(driver.get("process_access_blocked") or 0)
                + int(driver.get("registry_blocked") or 0)
                + int(driver.get("process_create_blocked") or 0)
            )
            checks_total = (
                int(driver.get("process_access_checks") or 0)
                + int(driver.get("registry_checks") or 0)
                + int(driver.get("process_create_checks") or 0)
            )
            result: dict[str, Any] = {
                "tenant": KERNEL_GUARD_TENANT,
                "owner_id": KERNEL_GUARD_OWNER_ID,
                "available": bool(self._available),
                "compatible": bool(self._compatible),
                "ready": ready,
                "active": bool(ready and driver.get("rule_count")),
                "degraded": bool(self._conflict or self._last_error or driver.get("last_error")),
                "driver_last_error": int(driver.get("last_error") or 0),
                "owned": bool(self._owned),
                "running": running,
                "driver_version": self._driver_version,
                "max_rules": self._max_rules,
                "max_owner_rules": ag.MAX_OWNER_RULES,
                "reserved_rules": ag.RESERVED_RULES,
                "max_owners": self._max_owners,
                "events_per_owner": self._events_per_owner,
                "conflict": self._conflict,
                "last_error": self._last_error,
                "mode": str(driver.get("mode") or self._desired_mode),
                "requested_mode": self._desired_mode,
                "anchor_enabled": bool(self._anchor_enabled),
                "anchor_pid": int(driver.get("anchor_pid") or 0),
                "rule_count": int(driver.get("rule_count") or 0),
                "builtin_rule_count": builtin_rule_count() if self._use_builtin
                                      else len(self._rules),
                "event_count": int(driver.get("event_count") or 0),
                "event_capacity": int(driver.get("event_capacity")
                                      or ag.EVENTS_PER_OWNER),
                "event_dropped": int(driver.get("event_dropped") or 0),
                "blocked_total": blocked_total,
                "checks_total": checks_total,
                "block_owner_mask": int(driver.get("block_owner_mask") or 0),
                "callback_mask": int(driver.get("callback_mask") or 0) if ready else 0,
                "callback_names": list(driver.get("callback_names") or []) if ready else [],
                "poll_interval": self._poll_interval,
                "rules": ((builtin_rule_summaries() if self._use_builtin
                           else copy.deepcopy(self._rules)) if include_rules else []),
                "rules_omitted": not include_rules,
                "stats": dict(self._stats),
            }
            return result


__all__ = [
    "KERNEL_GUARD_OWNER_ID",
    "KERNEL_GUARD_TENANT",
    "KernelApiGuardService",
    "builtin_rule_count",
    "builtin_rule_summaries",
    "builtin_system_rules",
    "kernel_event_audit",
    "kernel_event_to_api_call",
]
