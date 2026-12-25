"""DreamAV API 调用级主动防御（用户态判定引擎）。

本模块把不同来源的 API 调用遥测统一归一化成 ``api_call`` 事件，并用有界状态机
识别跨进程注入、线程劫持、进程镂空与凭据访问等 API 行为链：

* **ETW-TI**：``Microsoft-Windows-Threat-Intelligence`` 的跨进程内存/线程事件
  （事件后到达，``synchronous=False``，不能回滚已发生的调用）。
* **API 钩子 / 合作方监控**：调用前同步查询（``synchronous=True``），宿主可按
  决策结果在真正调用 API 之前拒绝；也可以是调用后的异步上报。
* **普通函数调用**：``NtWriteVirtualMemory`` / ``WriteProcessMemory`` 等名称
  自动映射到统一操作族。

边界：本模块是纯判定与建议层，不自行挂载钩子或结束进程；真正的同步阻断由
调用方钩子执行 ``decision.action == "block"``，终止处置由宿主/合作加载器在
``mode="protect"`` 下根据 ``recommendation`` 执行，并做 PID/创建时间校验。
"""
from __future__ import annotations

import fnmatch
import math
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

API_CALL_SCHEMA = "dreamav.api_call.v1"
API_CALL_EVENT = "api_call"
PROVIDER_THREAT_INTEL = "Microsoft-Windows-Threat-Intelligence"

MAX_IMAGE_CHARS = 512
MAX_API_CHARS = 128
MAX_TABLE_ACTORS = 4096
MAX_TARGETS_PER_ACTOR = 64
MAX_EVENTS_PER_TARGET = 64
MAX_WINDOW_SECONDS = 120.0
MAX_COOLDOWN_SECONDS = 3600.0

# Windows 内存保护常量（PAGE_*，只看低 8 位基础保护）。
_PROTECTION_BASE_MASK = 0xFF
_EXEC_PROTECTIONS = 0x10 | 0x20 | 0x40 | 0x80
_WRITE_PROTECTIONS = 0x04 | 0x08 | 0x40 | 0x80

# PROCESS_* 访问权限中与凭据窃取/注入最相关的位。
CREDENTIAL_ACCESS_MASK = 0x0008 | 0x0010 | 0x0020 | 0x0040  # VM_OPERATION|VM_READ|VM_WRITE|DUP_HANDLE

API_OPERATIONS = (
    "alloc", "protect", "mapview", "write", "read", "thread_create", "apc",
    "set_context", "open_process", "suspend", "resume", "unmap", "hook",
    "dump", "token", "call", "local",
)
DETECTORS = (
    "remote_injection",
    "thread_hijack",
    "process_hollowing",
    "credential_access",
    "exec_memory",
)
_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_FAMILY_CATEGORY = {
    "memory": "memory",
    "thread": "thread",
    "process": "process",
    "hook": "process",
    "token": "process",
    "dump": "memory",
    "other": "system",
    "local": "system",
}

# canonical name, operation, family
_API_TABLE: dict[str, tuple[str, str, str]] = {
    "virtualallocex": ("VirtualAllocEx", "alloc", "memory"),
    "virtualalloc": ("VirtualAlloc", "alloc", "memory"),
    "ntallocatevirtualmemory": ("NtAllocateVirtualMemory", "alloc", "memory"),
    "zwallocatevirtualmemory": ("NtAllocateVirtualMemory", "alloc", "memory"),
    "virtualprotectex": ("VirtualProtectEx", "protect", "memory"),
    "virtualprotect": ("VirtualProtect", "protect", "memory"),
    "ntprotectvirtualmemory": ("NtProtectVirtualMemory", "protect", "memory"),
    "zwprotectvirtualmemory": ("NtProtectVirtualMemory", "protect", "memory"),
    "writeprocessmemory": ("WriteProcessMemory", "write", "memory"),
    "ntwritevirtualmemory": ("NtWriteVirtualMemory", "write", "memory"),
    "zwwritevirtualmemory": ("NtWriteVirtualMemory", "write", "memory"),
    "readprocessmemory": ("ReadProcessMemory", "read", "memory"),
    "ntreadvirtualmemory": ("NtReadVirtualMemory", "read", "memory"),
    "zwreadvirtualmemory": ("NtReadVirtualMemory", "read", "memory"),
    "createremotethread": ("CreateRemoteThread", "thread_create", "thread"),
    "createremotethreadex": ("CreateRemoteThreadEx", "thread_create", "thread"),
    "ntcreatethreadex": ("NtCreateThreadEx", "thread_create", "thread"),
    "zwcreatethreadex": ("NtCreateThreadEx", "thread_create", "thread"),
    "rtlcreateuserthread": ("RtlCreateUserThread", "thread_create", "thread"),
    "queueuserapc": ("QueueUserAPC", "apc", "thread"),
    "ntqueueapcthread": ("NtQueueApcThread", "apc", "thread"),
    "zwqueueapcthread": ("NtQueueApcThread", "apc", "thread"),
    "ntqueueapcthreadex": ("NtQueueApcThreadEx", "apc", "thread"),
    "setthreadcontext": ("SetThreadContext", "set_context", "thread"),
    "wow64setthreadcontext": ("Wow64SetThreadContext", "set_context", "thread"),
    "ntsetcontextthread": ("NtSetContextThread", "set_context", "thread"),
    "zwsetcontextthread": ("NtSetContextThread", "set_context", "thread"),
    "mapviewoffile": ("MapViewOfFile", "mapview", "memory"),
    "ntmapviewofsection": ("NtMapViewOfSection", "mapview", "memory"),
    "zwmapviewofsection": ("NtMapViewOfSection", "mapview", "memory"),
    "unmapviewoffile": ("UnmapViewOfFile", "unmap", "memory"),
    "ntunmapviewofsection": ("NtUnmapViewOfSection", "unmap", "memory"),
    "zwunmapviewofsection": ("NtUnmapViewOfSection", "unmap", "memory"),
    "openprocess": ("OpenProcess", "open_process", "process"),
    "ntopenprocess": ("NtOpenProcess", "open_process", "process"),
    "zwopenprocess": ("NtOpenProcess", "open_process", "process"),
    "suspendthread": ("SuspendThread", "suspend", "thread"),
    "ntsuspendthread": ("NtSuspendThread", "suspend", "thread"),
    "suspendprocess": ("SuspendProcess", "suspend", "process"),
    "ntsuspendprocess": ("NtSuspendProcess", "suspend", "process"),
    "resumethread": ("ResumeThread", "resume", "thread"),
    "ntresumethread": ("NtResumeThread", "resume", "thread"),
    "resumeprocess": ("ResumeProcess", "resume", "process"),
    "ntresumeprocess": ("NtResumeProcess", "resume", "process"),
    "setwindowshookexa": ("SetWindowsHookExA", "hook", "hook"),
    "setwindowshookexw": ("SetWindowsHookExW", "hook", "hook"),
    "ntsetwindowshookex": ("NtSetWindowsHookEx", "hook", "hook"),
    "minidumpwritedump": ("MiniDumpWriteDump", "dump", "dump"),
    "ntopenprocesstoken": ("NtOpenProcessToken", "token", "token"),
    "ntopenprocesstokenex": ("NtOpenProcessTokenEx", "token", "token"),
    "openprocesstoken": ("OpenProcessToken", "token", "token"),
    "duplicatetokenex": ("DuplicateTokenEx", "token", "token"),
    "adjusttokenprivileges": ("AdjustTokenPrivileges", "token", "token"),
}

API_ALIASES: dict[str, tuple[str, str, str]] = _API_TABLE
SUPPORTED_API_NAMES: tuple[str, ...] = tuple(sorted({row[0] for row in _API_TABLE.values()}))

# ETW-TI 事件 ID：远程内存/线程 API 以及本地（自身进程）事件。
# 事件 ID 依据 Windows 11 26100 的 Microsoft-Windows-Threat-Intelligence 清单；
# 不同 Windows 版本可能变化，未知 ID 会被拒绝而不是猜猜。
_ETW_TI_REMOTE: dict[str, tuple[str, str, str, bool]] = {
    "1": ("NtAllocateVirtualMemory", "alloc", "memory", False),
    "2": ("NtProtectVirtualMemory", "protect", "memory", False),
    "3": ("NtMapViewOfSection", "mapview", "memory", False),
    "4": ("NtQueueApcThread", "apc", "thread", False),
    "5": ("NtSetContextThread", "set_context", "thread", False),
    "13": ("NtReadVirtualMemory", "read", "memory", False),
    "14": ("NtWriteVirtualMemory", "write", "memory", False),
    "21": ("NtAllocateVirtualMemory", "alloc", "memory", True),
    "22": ("NtProtectVirtualMemory", "protect", "memory", True),
    "23": ("NtMapViewOfSection", "mapview", "memory", True),
    "24": ("NtQueueApcThread", "apc", "thread", True),
    "25": ("NtSetContextThread", "set_context", "thread", True),
}
_ETW_TI_LOCAL = frozenset({
    "6", "7", "8", "11", "12", "15", "16", "17", "18", "19", "20", "26", "27", "28",
})
_REMOTE_CAPABLE_OPS = frozenset({
    "alloc", "protect", "mapview", "write", "read", "thread_create", "apc",
    "set_context", "open_process", "suspend", "resume", "unmap", "dump",
})
_WRITE_OPS = frozenset({"alloc", "write", "mapview", "protect"})
_EXEC_OPS = frozenset({"thread_create", "apc", "set_context"})


class ApiEventError(ValueError):
    """API 调用事件格式不正确或不受支持。"""


def _clean_text(value: Any, *, max_len: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(ch for ch in value if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    return cleaned.strip()[:max_len]


def _to_uint(value: Any, *, bits: int = 64, name: str = "value") -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        raise ApiEventError(f"{name} must be an integer")
    if isinstance(value, int):
        result = value
    elif isinstance(value, float):
        if not math.isfinite(value) or value != int(value):
            raise ApiEventError(f"{name} must be an integer")
        result = int(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text or text == "-":
            return 0
        try:
            result = int(text, 0)
        except ValueError as exc:
            raise ApiEventError(f"{name} must be an integer") from exc
    else:
        raise ApiEventError(f"{name} must be an integer")
    if result < 0 or result >= (1 << bits):
        raise ApiEventError(f"{name} is out of range")
    return result


def _create_time(value: Any) -> int:
    """Parse a process creation time as FILETIME; invalid/empty values return 0.

    ETW-TI reports ISO-8601 timestamps while API hooks usually report Windows
    FILETIME integers.  A malformed creation time must never drop the API event
    (enforcement simply falls back to PID-only matching with create_time=0).
    """
    if value is None or value == "":
        return 0
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return _to_uint(value, bits=64, name="create_time")
        except ApiEventError:
            return 0
    if not isinstance(value, str):
        return 0
    text = value.strip()
    if not text or text == "-":
        return 0
    try:
        return _to_uint(text, bits=64, name="create_time")
    except ApiEventError:
        pass
    iso = text
    if iso.endswith("Z"):
        iso = iso[:-1] + "+00:00"
    # Python fromisoformat accepts at most microseconds.
    if "." in iso:
        head, _, tail = iso.partition(".")
        digits = ""
        rest = ""
        for index, ch in enumerate(tail):
            if ch.isdigit():
                digits += ch
            else:
                rest = tail[index:]
                break
        iso = f"{head}.{digits[:6].ljust(6, '0')}{rest}" if digits else head + rest
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    seconds = (dt.astimezone(timezone.utc) - epoch).total_seconds()
    filetime = int(seconds * 10_000_000)
    return filetime if 0 <= filetime < (1 << 64) else 0


def _first(mapping: dict[str, Any], *names: str) -> Any:
    """Case-insensitive first present/non-empty value lookup."""
    lowered = {str(key).lower(): value for key, value in mapping.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value is not None and value != "":
            return value
    return None


def _field(fields: dict[str, Any], *names: str) -> str:
    value = _first(fields, *names)
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text in ("", "-") else text


def _lookup_api(name: str) -> tuple[str, str, str] | None:
    text = _clean_text(name, max_len=MAX_API_CHARS)
    if not text:
        return None
    return _API_TABLE.get(text.lower())


def _normalize_name(name: str) -> str:
    row = _lookup_api(name)
    if row is not None:
        return row[0]
    text = _clean_text(name, max_len=MAX_API_CHARS)
    if not text or not all(ch.isalnum() or ch in "._-:" for ch in text):
        raise ApiEventError("api name contains unsupported characters")
    return text


def normalize_api_call(raw: Any) -> dict[str, Any]:
    """把 ETW-TI 原始事件或通用 API 调用上报归一化为规则上下文。

    返回的字典同时兼容 ``dreamav.rule.v1`` 条件匹配（``event="api_call"``）
    与 ``_make_alert_event`` 的 subject/object 约定。输入非法时抛出
    :class:`ApiEventError`。
    """
    if not isinstance(raw, dict):
        raise ApiEventError("API event must be an object")

    if "threat_intel" in raw and isinstance(raw.get("threat_intel"), dict):
        # 已经是 threat_intel.evaluate 的命中结果。
        hit = raw["threat_intel"]
        raw = {**hit, "synchronous": raw.get("synchronous", False),
               "blocked": raw.get("blocked", False)}
    for flag in ("synchronous", "blocked", "kernel_caller"):
        if flag in raw and not isinstance(raw[flag], bool):
            raise ApiEventError(f"{flag} must be a boolean")
    provider = _clean_text(raw.get("provider"), max_len=256)
    is_etw_ti = provider == PROVIDER_THREAT_INTEL or (
        isinstance(raw.get("fields"), dict) and "event_id" in raw
        and not any(key in raw for key in ("api", "api_name", "operation"))
    )
    source = _clean_text(raw.get("source"), max_len=64) or ("etw-ti" if is_etw_ti else "api-monitor")
    raw_time = _first(raw, "time", "ts", "timestamp")
    time_text = _clean_text(raw_time if isinstance(raw_time, str) else "", max_len=64)
    blocked = raw.get("blocked", False) is True
    synchronous = raw.get("synchronous", False) is True

    caller_pid = 0
    target_pid = 0
    caller_image = ""
    target_image = ""
    target_create_time = 0
    caller_create_time = 0
    desired_access = 0
    protection = 0
    size = 0
    address = ""
    operation = ""
    family = "other"
    api_name = ""
    kernel_caller = raw.get("kernel_caller", False) is True
    declared_remote: bool | None = None
    if isinstance(raw.get("remote"), bool):
        declared_remote = bool(raw["remote"])

    if is_etw_ti:
        event_id = str(raw.get("event_id", "")).strip()
        if event_id in _ETW_TI_LOCAL:
            operation, family = "local", "local"
            api_name = "LocalApiCall"
        elif event_id in _ETW_TI_REMOTE:
            canonical, operation, family, kernel_caller = _ETW_TI_REMOTE[event_id]
            api_name = canonical
        else:
            raise ApiEventError(f"unsupported ETW-TI event_id {event_id!r}")
        fields = raw.get("fields")
        if not isinstance(fields, dict):
            # 兼容已经过 threat_intel.evaluate 归一化的命中字典：调用方只需
            # 传回命中结果即可进入 API 行为链评估。
            if any(key in raw for key in ("calling_pid", "target_pid", "operation")):
                fields = {
                    "CallingProcessId": raw.get("calling_pid"),
                    "TargetProcessId": raw.get("target_pid"),
                    "CallingProcessName": raw.get("calling_process"),
                    "TargetProcessName": raw.get("target_process"),
                    "CallingProcessCreateTime": raw.get("calling_create_time"),
                    "TargetProcessCreateTime": raw.get("target_create_time"),
                    "BaseAddress": raw.get("address"),
                    "RegionSize": raw.get("size"),
                    "ProtectionMask": raw.get("protection"),
                    "DesiredAccess": raw.get("desired_access"),
                }
            else:
                raise ApiEventError("ETW-TI event missing fields object")
        caller_pid = _to_uint(
            _first(fields, "CallingProcessId", "CallerProcessId", "SourceProcessId")
            or raw.get("process_id"), name="CallingProcessId", bits=32)
        target_pid = _to_uint(
            _field(fields, "TargetProcessId", "TargetPID"), name="TargetProcessId", bits=32)
        caller_image = _clean_text(_field(fields, "CallingProcessName", "SourceImage"),
                                   max_len=MAX_IMAGE_CHARS)
        target_image = _clean_text(_field(fields, "TargetProcessName", "TargetImage"),
                                   max_len=MAX_IMAGE_CHARS)
        target_create_time = _create_time(_field(fields, "TargetProcessCreateTime"))
        caller_create_time = _create_time(
            _field(fields, "CallingProcessCreateTime", "CallerProcessCreateTime"))
        desired_access = _to_uint(
            _field(fields, "DesiredAccess", "GrantedAccess", "AccessMask"),
            name="DesiredAccess", bits=32)
        protection = _to_uint(
            _field(fields, "ProtectionMask", "Protection"), name="ProtectionMask", bits=32)
        size = _to_uint(_field(fields, "RegionSize", "Size"), name="RegionSize", bits=64)
        address = _clean_text(_field(fields, "BaseAddress", "Address"), max_len=32)
        caller_type = _field(fields, "CallerType").strip().lower()
        if caller_type in ("kernel", "kernelmode", "system", "1", "true", "yes"):
            kernel_caller = True
    else:
        subject = raw.get("subject") if isinstance(raw.get("subject"), dict) else {}
        obj = raw.get("object") if isinstance(raw.get("object"), dict) else {}
        api_raw = _first(raw, "api", "api_name", "name") or _first(subject, "api")
        if isinstance(api_raw, dict):
            api_raw = _first(api_raw, "name", "api")
        api_text = _clean_text(api_raw if isinstance(api_raw, str) else "", max_len=MAX_API_CHARS)
        if not api_text:
            raise ApiEventError("API event missing api name")
        api_name = _normalize_name(api_text)
        row = _lookup_api(api_name)
        if row is not None:
            canonical, operation, family = row
            api_name = canonical
        else:
            operation = _clean_text(_first(raw, "operation", "op") or _first(obj, "operation"),
                                    max_len=32).lower()
            if not operation:
                operation = "call"
            if operation not in API_OPERATIONS:
                raise ApiEventError(f"unsupported API operation {operation!r}")
        # 显式提供的 operation 在已知 API 上只允许与内置族一致，避免伪造成本地调用。
        explicit_op = _clean_text(_first(raw, "operation", "op"), max_len=32).lower()
        if explicit_op and explicit_op in API_OPERATIONS and explicit_op != operation:
            raise ApiEventError(
                f"operation {explicit_op!r} conflicts with API {api_name} ({operation})")
        caller_pid = _to_uint(
            _first(raw, "calling_pid", "caller_pid", "pid", "process_id")
            or _first(subject, "pid"), name="pid", bits=32)
        target_pid = _to_uint(
            _first(raw, "target_pid", "target_process_id") or _first(obj, "target_pid"),
            name="target_pid", bits=32)
        caller_image = _clean_text(
            _first(raw, "process_image", "image", "process_name", "caller_image")
            or _first(subject, "image"), max_len=MAX_IMAGE_CHARS)
        target_image = _clean_text(
            _first(raw, "target_image", "target_name") or _first(obj, "target_image"),
            max_len=MAX_IMAGE_CHARS)
        target_create_time = _create_time(
            _first(raw, "target_create_time") or _first(obj, "target_create_time"))
        caller_create_time = _create_time(
            _first(raw, "create_time", "caller_create_time") or _first(subject, "create_time"))
        desired_access = _to_uint(
            _first(raw, "desired_access", "access") or _first(obj, "desired_access"),
            name="desired_access", bits=32)
        protection = _to_uint(
            _first(raw, "protection", "protection_mask") or _first(obj, "protection"),
            name="protection", bits=32)
        size = _to_uint(
            _first(raw, "size", "region_size") or _first(obj, "size"),
            name="size", bits=64)
        address = _clean_text(_first(raw, "address", "base_address") or _first(obj, "address"),
                              max_len=32)
        kernel_caller = raw.get("kernel_caller", False) is True

    if caller_pid == 0 and not kernel_caller and operation != "local":
        raise ApiEventError("API event missing calling pid")
    if declared_remote is None:
        remote = bool(target_pid and caller_pid and target_pid != caller_pid)
    else:
        remote = declared_remote
    if operation == "local" or (caller_pid and target_pid and caller_pid == target_pid):
        remote = False

    protection_base = protection & _PROTECTION_BASE_MASK
    executable = bool(protection_base & _EXEC_PROTECTIONS)
    writable = bool(protection_base & _WRITE_PROTECTIONS)
    category = _FAMILY_CATEGORY.get(family, "system")

    labels = ["api-guard", f"api:{api_name}", f"op:{operation}"]
    if remote:
        labels.append("remote")
    if executable and writable:
        labels.append("rwx")
    if kernel_caller:
        labels.append("kernel-caller")

    context: dict[str, Any] = {
        "event": API_CALL_EVENT,
        "source": source,
        "category": category,
        "action": "api_blocked" if blocked else "api_call",
        "subject": {
            "pid": caller_pid,
            "image": caller_image,
            "create_time": caller_create_time,
            "kernel_caller": kernel_caller,
        },
        "object": {
            "target_pid": target_pid,
            "target_image": target_image,
            "target_create_time": target_create_time,
            "desired_access": desired_access,
            "remote": remote,
            "protection": protection,
            "size": size,
            "address": address,
            "blocked": blocked,
            "synchronous": synchronous,
        },
        "api": {
            "name": api_name,
            "operation": operation,
            "family": family,
            "remote": remote,
            "protection": protection,
            "protection_executable": executable,
            "protection_writable": writable,
            "size": size,
            "address": address,
        },
        "labels": labels,
        "time": time_text,
    }
    return context


def _as_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _bounded_number(value: Any, name: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number) or not minimum <= number <= maximum:
        raise ValueError(f"{name} must be in [{minimum}, {maximum}]")
    return number


def _bounded_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer in [{minimum}, {maximum}]")
    return value


def _normalize_patterns(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise ValueError(f"{name} must be a string or list of strings")
    if len(items) > 128:
        raise ValueError(f"{name} has too many entries")
    result: list[str] = []
    for item in items:
        text = _clean_text(item, max_len=MAX_IMAGE_CHARS)
        if not text:
            raise ValueError(f"{name} contains an empty pattern")
        if text.lower() not in result:
            result.append(text.lower())
    return tuple(result)


class ApiBehaviorGuard:
    """有界 API 行为链检测器（monitor 仅告警，protect 可建议阻断/终止）。"""

    def __init__(self, policy: dict[str, Any] | None = None) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._actors: OrderedDict[tuple[int, int], OrderedDict[int, deque[dict[str, Any]]]] = \
            OrderedDict()
        self._last_alert: OrderedDict[tuple[int, int, int, str], float] = OrderedDict()
        self._stats: dict[str, Any] = {}
        self._mode = "monitor"
        self._window_s = 15.0
        self._cooldown_s = 60.0
        self._auto_terminate = False
        self._allow_images: tuple[str, ...] = ()
        self._allow_pids: tuple[int, ...] = ()
        self._credential_targets: tuple[str, ...] = ("lsass.exe",)
        self._detectors: tuple[str, ...] = DETECTORS
        self._allow_kernel_callers = False
        self.configure(policy or {})
        self.reset()

    # --------------------------------------------------------------- policy
    def configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        if patch is None:
            patch = {}
        if not isinstance(patch, dict):
            raise ValueError("API guard policy must be an object")
        allowed = {
            "mode", "window_s", "cooldown_s", "auto_terminate", "allow_images",
            "allow_pids", "credential_targets", "detectors", "allow_kernel_callers",
        }
        unknown = sorted(set(patch) - allowed)
        if unknown:
            raise ValueError(f"unknown API guard policy keys: {unknown}")
        mode = self._mode
        window_s = self._window_s
        cooldown_s = self._cooldown_s
        auto_terminate = self._auto_terminate
        allow_images = self._allow_images
        allow_pids = self._allow_pids
        credential_targets = self._credential_targets
        detectors = self._detectors
        allow_kernel_callers = self._allow_kernel_callers
        if "mode" in patch:
            mode = str(patch["mode"]).strip().lower()
            if mode not in ("monitor", "protect"):
                raise ValueError("mode must be monitor or protect")
        if "window_s" in patch:
            window_s = _bounded_number(patch["window_s"], "window_s", 1.0, MAX_WINDOW_SECONDS)
        if "cooldown_s" in patch:
            cooldown_s = _bounded_number(patch["cooldown_s"], "cooldown_s", 0.0,
                                         MAX_COOLDOWN_SECONDS)
        if "auto_terminate" in patch:
            auto_terminate = _as_bool(patch["auto_terminate"], "auto_terminate")
        if "allow_kernel_callers" in patch:
            allow_kernel_callers = _as_bool(patch["allow_kernel_callers"],
                                            "allow_kernel_callers")
        if "allow_images" in patch:
            allow_images = _normalize_patterns(patch["allow_images"], "allow_images")
        if "credential_targets" in patch:
            credential_targets = _normalize_patterns(patch["credential_targets"],
                                                     "credential_targets")
            if not credential_targets:
                raise ValueError("credential_targets must not be empty")
        if "allow_pids" in patch:
            raw = patch["allow_pids"]
            if isinstance(raw, int) and not isinstance(raw, bool):
                raw = [raw]
            if not isinstance(raw, (list, tuple)) or len(raw) > 256:
                raise ValueError("allow_pids must be a list of <=256 PIDs")
            pids: list[int] = []
            for item in raw:
                pid = _bounded_int(item, "allow_pids entry", 1, 0xFFFFFFFF)
                if pid not in pids:
                    pids.append(pid)
            allow_pids = tuple(pids)
        if "detectors" in patch:
            raw = patch["detectors"]
            if isinstance(raw, str):
                raw = [raw]
            if not isinstance(raw, (list, tuple)) or not raw:
                raise ValueError("detectors must be a non-empty list")
            selected: list[str] = []
            for item in raw:
                if item not in DETECTORS:
                    raise ValueError(f"unknown detector {item!r}")
                if item not in selected:
                    selected.append(item)
            detectors = tuple(selected)
        with self._lock:
            self._mode = mode
            self._window_s = window_s
            self._cooldown_s = cooldown_s
            self._auto_terminate = auto_terminate
            self._allow_images = allow_images
            self._allow_pids = allow_pids
            self._credential_targets = credential_targets
            self._detectors = detectors
            self._allow_kernel_callers = allow_kernel_callers
        return self.policy()

    def policy(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": self._mode,
                "window_s": self._window_s,
                "cooldown_s": self._cooldown_s,
                "auto_terminate": self._auto_terminate,
                "allow_images": list(self._allow_images),
                "allow_pids": list(self._allow_pids),
                "credential_targets": list(self._credential_targets),
                "detectors": list(self._detectors),
                "allow_kernel_callers": self._allow_kernel_callers,
            }

    def reset(self) -> None:
        with self._lock:
            self._seq = 0
            self._actors.clear()
            self._last_alert.clear()
            self._stats = {
                "events": 0, "invalid": 0, "allowlisted": 0,
                "suppressed_allowlisted": 0, "suppressed_cooldown": 0,
                "findings": 0, "detector_counts": {name: 0 for name in DETECTORS},
            }

    # ------------------------------------------------------------- main entry
    def ingest(self, raw: Any, *, now: float | None = None) -> dict[str, Any]:
        """归一化并评估一条 API 调用事件；永不抛出输入异常。"""
        try:
            context = normalize_api_call(raw)
        except ApiEventError as exc:
            with self._lock:
                self._stats["invalid"] += 1
            return {
                "ok": False,
                "error": str(exc),
                "event": None,
                "findings": [],
                "decision": {"action": "allow", "detector": "", "severity": "info",
                             "reason": str(exc), "block": False, "terminate": False,
                             "enforce": False},
                "deduplicated": False,
            }
        current = time.monotonic() if now is None else float(now)
        return self._ingest_context(context, current=current)

    def _allowlisted(self, context: dict[str, Any]) -> bool:
        subject = context["subject"]
        pid = int(subject.get("pid") or 0)
        if pid in self._allow_pids:
            return True
        if subject.get("kernel_caller") and not self._allow_kernel_callers:
            return True
        image = str(subject.get("image") or "").replace("/", "\\").lower()
        if image and any(fnmatch.fnmatchcase(image, pattern) for pattern in self._allow_images):
            return True
        return False

    def _prune_actor_locked(self, actor_key: tuple[int, int], target_key: int,
                            now: float) -> deque[dict[str, Any]]:
        actor = self._actors.get(actor_key)
        if actor is None:
            actor = OrderedDict()
            self._actors[actor_key] = actor
            while len(self._actors) > MAX_TABLE_ACTORS:
                self._actors.popitem(last=False)
        else:
            self._actors.move_to_end(actor_key)
        history = actor.get(target_key)
        if history is None:
            history = deque(maxlen=MAX_EVENTS_PER_TARGET)
            actor[target_key] = history
            while len(actor) > MAX_TARGETS_PER_ACTOR:
                actor.popitem(last=False)
        else:
            actor.move_to_end(target_key)
        cutoff = now - self._window_s
        while history and history[0]["time"] < cutoff:
            history.popleft()
        return history

    @staticmethod
    def _entry_from_context(context: dict[str, Any], now: float) -> dict[str, Any]:
        api = context["api"]
        obj = context["object"]
        return {
            "time": now,
            "op": str(api["operation"]),
            "api": str(api["name"]),
            "executable": bool(api["protection_executable"]),
            "writable": bool(api["protection_writable"]),
            "protection": int(api["protection"]),
            "size": int(api["size"]),
            "desired_access": int(obj.get("desired_access") or 0),
        }

    def _detect(self, ops: set[str], history: list[dict[str, Any]],
                context: dict[str, Any]) -> list[dict[str, Any]]:
        target_image = str(context["object"].get("target_image") or "").replace("/", "\\")
        basename = target_image.rsplit("\\", 1)[-1].lower()
        desired_access = int(context["object"].get("desired_access") or 0)
        api_names: list[str] = []
        for row in history:
            name = str(row["api"])
            if name not in api_names:
                api_names.append(name)
        api_names = api_names[:8]
        target_pid = int(context["object"].get("target_pid") or 0)
        caller_pid = int(context["subject"].get("pid") or 0)
        findings: list[dict[str, Any]] = []

        def add(detector: str, severity: str, score: float, title: str,
                reason: str) -> None:
            findings.append({
                "detector": detector,
                "severity": severity,
                "score": score,
                "title": title,
                "reason": reason,
                "caller_pid": caller_pid,
                "target_pid": target_pid,
                "target_image": target_image,
                "operations": sorted(ops),
                "api_names": list(api_names),
            })

        enabled = set(self._detectors)
        memory_ops = ops & _WRITE_OPS
        exec_ops = ops & _EXEC_OPS
        if "remote_injection" in enabled and memory_ops and exec_ops:
            severity = "critical" if (ops & {"write", "protect"}) and exec_ops else "high"
            add("remote_injection", severity, 96.0 if severity == "critical" else 88.0,
                "跨进程内存写入并触发远程执行",
                f"同一主体在窗口内对目标进程组合调用 {sorted(memory_ops)} 与 {sorted(exec_ops)}，"
                "符合远程线程/APC/上下文注入链。")
        if "thread_hijack" in enabled and "set_context" in ops \
                and (ops & {"write", "suspend", "alloc", "mapview"}):
            add("thread_hijack", "critical", 94.0, "远程线程上下文劫持",
                "修改另一进程线程上下文并伴随内存写入/挂起，符合线程劫持 API 行为链。")
        if "process_hollowing" in enabled and (ops & {"suspend", "unmap"}) \
                and "write" in ops and (ops & {"set_context", "resume", "thread_create"}):
            add("process_hollowing", "critical", 95.0, "进程镂空/映像替换",
                "挂起或卸载目标映像后写入内存并恢复/重设线程上下文，符合进程镂空 API 链。")
        if "credential_access" in enabled:
            credential_hit = basename in self._credential_targets and (
                bool(ops & {"read", "write", "dump"})
                or ("open_process" in ops and bool(desired_access & CREDENTIAL_ACCESS_MASK))
            )
            if credential_hit:
                add("credential_access", "critical", 97.0, "凭据进程内存访问",
                    f"主体访问受保护凭据目标 {basename}，读取/写入/转储或请求了进程内存权限。")
        if "exec_memory" in enabled:
            exec_memory = False
            for row in history:
                if row["op"] in ("alloc", "protect", "mapview") and row["executable"] \
                        and (row["writable"] or "write" in ops) \
                        and (exec_ops or "write" in ops):
                    exec_memory = True
                    break
            if exec_memory:
                add("exec_memory", "high", 86.0, "跨进程可执行内存写入",
                    "目标进程被分配/改为可执行（含可写）内存并伴随写入或远程执行准备。")
        return findings

    def _ingest_context(self, context: dict[str, Any], *, current: float) -> dict[str, Any]:
        with self._lock:
            self._stats["events"] += 1
            self._seq += 1
            decision_allow = {
                "action": "allow", "detector": "", "severity": "info", "reason": "",
                "block": False, "terminate": False, "enforce": False, "matched": False,
            }
            if context["api"]["operation"] == "local" or not context["object"].get("remote"):
                return self._result(context, [], decision_allow, current, deduplicated=False,
                                    sequence=[])
            if self._allowlisted(context):
                self._stats["allowlisted"] += 1
                self._stats["suppressed_allowlisted"] += 1
                return self._result(context, [], decision_allow, current, deduplicated=False,
                                    sequence=[])
            subject = context["subject"]
            actor_key = (int(subject.get("pid") or 0),
                         int(subject.get("create_time") or 0))
            target_pid = int(context["object"].get("target_pid") or 0)
            history = self._prune_actor_locked(actor_key, target_pid, current)
            entry = self._entry_from_context(context, current)
            history.append(entry)
            recent = list(history)
            ops = {row["op"] for row in recent}
            findings = self._detect(ops, recent, context)

            emitted: list[dict[str, Any]] = []
            suppressed = 0
            for finding in findings:
                key = (actor_key[0], actor_key[1], target_pid, finding["detector"])
                last = self._last_alert.get(key)
                if last is not None and self._cooldown_s > 0 \
                        and current - last < self._cooldown_s:
                    suppressed += 1
                    continue
                self._last_alert[key] = current
                while len(self._last_alert) > MAX_TABLE_ACTORS * 4:
                    self._last_alert.popitem(last=False)
                emitted.append(finding)
                self._stats["findings"] += 1
                self._stats["detector_counts"][finding["detector"]] = \
                    self._stats["detector_counts"].get(finding["detector"], 0) + 1
            if suppressed:
                self._stats["suppressed_cooldown"] += suppressed

            if not findings:
                decision = decision_allow
            else:
                top = max(findings, key=lambda row: (
                    _SEVERITY_ORDER.get(row["severity"], 0), float(row["score"])))
                synchronous = bool(context["object"].get("synchronous"))
                if self._mode == "protect":
                    if synchronous:
                        action = "block"
                    elif self._auto_terminate and top["severity"] == "critical":
                        action = "terminate"
                    else:
                        action = "alert"
                else:
                    action = "alert"
                decision = {
                    "action": action,
                    "detector": top["detector"],
                    "severity": top["severity"],
                    "reason": top["reason"],
                    "block": action == "block",
                    "terminate": action == "terminate",
                    "enforce": self._mode == "protect",
                    "matched": True,
                }
            return self._result(context, emitted, decision, current,
                                deduplicated=bool(findings and not emitted),
                                sequence=sorted(ops))

    def _result(self, context: dict[str, Any], findings: list[dict[str, Any]],
                decision: dict[str, Any], current: float, *, deduplicated: bool,
                sequence: list[str]) -> dict[str, Any]:
        return {
            "ok": True,
            "error": "",
            "event": context,
            "findings": findings,
            "decision": decision,
            "deduplicated": deduplicated,
            "sequence": sequence,
            "sequence_id": self._seq,
        }

    # --------------------------------------------------------------- events
    def event_for(self, assessment: dict[str, Any],
                  finding: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """把评估结果转成 ``dreamav.event.v1`` 审计事件（可选）。"""
        context = assessment.get("event")
        if not isinstance(context, dict):
            return None
        row = finding
        if row is None:
            rows = assessment.get("findings") or []
            if not rows:
                return None
            row = rows[0]
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        obj = dict(context.get("object") or {})
        api = context.get("api") or {}
        obj.update({
            "api": str(api.get("name") or ""),
            "api_operation": str(api.get("operation") or ""),
            "detector": str(row.get("detector") or ""),
            "reason": str(row.get("reason") or ""),
        })
        labels = [str(item) for item in (context.get("labels") or [])
                  if isinstance(item, str)][:20]
        labels.extend([f"detector:{row.get('detector', '')}",
                       "dreamav-api-guard"])
        subject = dict(context.get("subject") or {})
        subject["pid"] = int(subject.get("pid") or 0)
        return {
            "schema": "dreamav.event.v1",
            "event_id": f"api-guard:{int(subject.get('pid') or 0)}:"
                        f"{int(assessment.get('sequence_id') or 0)}:"
                        f"{row.get('detector', '')}",
            "ts": ts,
            "source": "dreamav-api-guard",
            "event": API_CALL_EVENT,
            "category": str(context.get("category") or "memory"),
            "action": str(context.get("action") or API_CALL_EVENT),
            "severity": str(row.get("severity") or "high"),
            "verdict": "malicious" if row.get("severity") in ("high", "critical")
                       else "suspicious",
            "subject": subject,
            "object": obj,
            "labels": labels[:32],
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": self._mode,
                "window_s": self._window_s,
                "cooldown_s": self._cooldown_s,
                "auto_terminate": self._auto_terminate,
                "detectors": list(self._detectors),
                "allow_images": list(self._allow_images),
                "allow_pids": list(self._allow_pids),
                "credential_targets": list(self._credential_targets),
                "allow_kernel_callers": self._allow_kernel_callers,
                "active_actors": len(self._actors),
                "schema": API_CALL_SCHEMA,
                "stats": {
                    **self._stats,
                    "detector_counts": dict(self._stats.get("detector_counts") or {}),
                },
            }


__all__ = [
    "API_ALIASES",
    "API_CALL_EVENT",
    "API_CALL_SCHEMA",
    "API_OPERATIONS",
    "ApiBehaviorGuard",
    "ApiEventError",
    "CREDENTIAL_ACCESS_MASK",
    "DETECTORS",
    "PROVIDER_THREAT_INTEL",
    "SUPPORTED_API_NAMES",
    "normalize_api_call",
]