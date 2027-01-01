"""DreamAV scenario rule templates (original, data-driven rule forging).

Templates are a productivity layer on top of ``dreamav.rule.v1``: callers pass
high-level parameters (and optional reusable parameter groups) and receive a
standard rule document evaluated by the same loader engine.  Templates never
bypass validation and never emit anything the rule engine cannot already run.
"""
from __future__ import annotations

import copy
import hashlib
import math
from typing import Any

from ..api_guard import API_OPERATIONS
from ..ipc import protocol as p
from .engine import compile_path_match, validate_rule_for_loader

TEMPLATE_SCHEMA = "dreamav.rule.template.v1"
MAX_TEMPLATE_ITEMS = 256
MAX_TEMPLATE_TEXT = 512
MAX_GROUPS = 64

_REG_MUTATION_EVENTS = [
    "reg_set_value", "reg_create_key", "reg_delete_value", "reg_delete_key",
    "reg_rename_key", "reg_replace_key", "reg_set_key_security",
]
_FILE_MUTATION_EVENTS = ["file_write", "file_create", "fs_set_file_information"]


def _invalid(message: str) -> p.ProtocolError:
    return p.ProtocolError(p.ERR_RULE_INVALID, message)


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_TEMPLATE_TEXT \
            or any(ord(ch) < 0x20 for ch in value):
        raise _invalid(f"{name} must be a non-empty string <= {MAX_TEMPLATE_TEXT} chars")
    return value


def _pattern_list(value: Any, name: str, *, required: bool = True) -> list[str]:
    if value is None:
        if required:
            raise _invalid(f"{name} is required")
        return []
    if isinstance(value, str):
        value = [value]
    if isinstance(value, list) and not value and not required:
        return []
    if not isinstance(value, list) or not value or len(value) > MAX_TEMPLATE_ITEMS:
        raise _invalid(f"{name} must be a string or non-empty list of <= {MAX_TEMPLATE_ITEMS} strings")
    result: list[str] = []
    for item in value:
        text = _text(item, name)
        if compile_path_match(text) is None:
            raise _invalid(f"{name} contains an invalid path pattern")
        if text not in result:
            result.append(text)
    return result


def _event_list(value: Any, name: str, default: list[str] | None = None) -> list[str]:
    if value is None:
        if default is None:
            raise _invalid(f"{name} is required")
        value = list(default)
    if not isinstance(value, list) or not 1 <= len(value) <= 32:
        raise _invalid(f"{name} must be a non-empty list of <= 32 event names")
    result: list[str] = []
    for item in value:
        text = _text(item, name)
        if len(text) > 128:
            raise _invalid(f"{name} event names must be <= 128 chars")
        if text not in result:
            result.append(text)
    return result


def _positive_number(value: Any, name: str, *, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(float(value)) or not minimum <= float(value) <= maximum:
        raise _invalid(f"{name} must be a number in [{minimum}, {maximum}]")
    return float(value)


def _positive_int(value: Any, name: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise _invalid(f"{name} must be an integer in [{minimum}, {maximum}]")
    return value


def _any_path(field: str, patterns: list[str]) -> dict[str, Any]:
    return {"any": [{"field": field, "op": "path_match", "value": pattern}
                    for pattern in patterns]}


def _guard_actor(field: str, trusted: list[str]) -> list[dict[str, Any]]:
    """Return the leaf list that excludes trusted actor images (may be empty)."""
    if not trusted:
        return []
    return [{"not": _any_path(field, trusted)}]


def _events_branch(events: list[str]) -> dict[str, Any]:
    return {"field": "event", "op": "in", "value": events}


def _resolve_groups(value: Any, groups: dict[str, list[str]]) -> Any:
    if isinstance(value, dict):
        if set(value) == {"$group"}:
            name = value.get("$group")
            if not isinstance(name, str) or name not in groups:
                raise _invalid(f"unknown parameter group: {name!r}")
            return list(groups[name])
        return {key: _resolve_groups(item, groups) for key, item in value.items()}
    if isinstance(value, list):
        resolved: list[Any] = []
        for item in value:
            if isinstance(item, dict) and set(item) == {"$group"}:
                resolved.extend(_resolve_groups(item, groups))
            else:
                resolved.append(_resolve_groups(item, groups))
        return resolved
    return value


def _normalize_groups(groups: Any) -> dict[str, list[str]]:
    if groups is None:
        return {}
    if not isinstance(groups, dict) or len(groups) > MAX_GROUPS:
        raise _invalid(f"groups must be an object with <= {MAX_GROUPS} entries")
    result: dict[str, list[str]] = {}
    for name, value in groups.items():
        if not isinstance(name, str) or not 1 <= len(name) <= 64:
            raise _invalid("group names must be strings of 1..64 chars")
        if isinstance(value, str):
            items = [value]
        elif isinstance(value, list) and 1 <= len(value) <= MAX_TEMPLATE_ITEMS:
            items = value
        else:
            raise _invalid(f"group {name!r} must be a string or non-empty string list")
        clean: list[str] = []
        for item in items:
            text = _text(item, f"groups.{name}")
            if text not in clean:
                clean.append(text)
        result[name] = clean
    return result


def _velocity_params(params: dict[str, Any], *, default_events: list[str] | None = None
                     ) -> tuple[list[str], dict[str, Any]]:
    events = _event_list(params.get("events"), "events", default_events)
    window_s = _positive_number(params.get("window_s", 5.0), "window_s",
                                minimum=0.05, maximum=p.RULE_VELOCITY_MAX_WINDOW_S)
    threshold = _positive_int(params.get("threshold", 10), "threshold",
                              minimum=1, maximum=p.RULE_VELOCITY_MAX_THRESHOLD)
    mode = params.get("mode", "distinct_targets")
    if mode not in p.RULE_VELOCITY_MODES:
        raise _invalid("mode must be distinct_targets or count")
    target_field = params.get("target_field", "object.path")
    if target_field not in p.RULE_FIELD_PATHS:
        raise _invalid("target_field is not a supported field")
    actor_fields = params.get("actor_fields", ["subject.pid", "subject.image"])
    if not isinstance(actor_fields, list) or not 1 <= len(actor_fields) <= 4:
        raise _invalid("actor_fields must be a list of 1..4 field paths")
    for field in actor_fields:
        if field not in p.RULE_FIELD_PATHS:
            raise _invalid(f"actor_fields contains unsupported field {field!r}")
    cooldown_s = _positive_number(params.get("cooldown_s", window_s), "cooldown_s",
                                  minimum=0.0, maximum=p.RULE_VELOCITY_MAX_WINDOW_S)
    velocity: dict[str, Any] = {
        "window_s": window_s, "threshold": threshold, "mode": mode,
        "target_field": target_field, "actor_fields": list(actor_fields),
        "cooldown_s": cooldown_s,
    }
    sustain_window = params.get("sustain_window_s")
    sustain_threshold = params.get("sustain_threshold")
    if sustain_window is not None or sustain_threshold is not None:
        if sustain_window is None or sustain_threshold is None:
            raise _invalid("sustain_window_s and sustain_threshold must be provided together")
        velocity["sustain_window_s"] = _positive_number(
            sustain_window, "sustain_window_s", minimum=0.05,
            maximum=p.RULE_VELOCITY_MAX_WINDOW_S)
        velocity["sustain_threshold"] = _positive_int(
            sustain_threshold, "sustain_threshold", minimum=1,
            maximum=p.RULE_VELOCITY_MAX_THRESHOLD)
    return events, velocity


def _build_doc_shield(params: dict[str, Any]) -> dict[str, Any]:
    protected = _pattern_list(params.get("protected"), "protected")
    trusted = _pattern_list(params.get("trusted"), "trusted", required=False)
    events = _event_list(params.get("events"), "events", _FILE_MUTATION_EVENTS)
    condition = {"all": [_any_path("object.path", protected),
                         *_guard_actor("subject.image", trusted)]}
    return {"events": events, "condition": condition}


def _build_privacy_shield(params: dict[str, Any]) -> dict[str, Any]:
    protected = _pattern_list(params.get("protected"), "protected")
    trusted = _pattern_list(params.get("trusted_readers", params.get("trusted")),
                            "trusted_readers", required=False)
    events = _event_list(params.get("events"), "events",
                         ["file_read", "file_open", "fs_create_file_section"])
    condition = {"all": [_any_path("object.path", protected),
                         *_guard_actor("subject.image", trusted)]}
    return {"events": events, "condition": condition}


def _build_process_guard(params: dict[str, Any]) -> dict[str, Any]:
    protected = _pattern_list(params.get("protected"), "protected")
    trusted = _pattern_list(params.get("trusted"), "trusted", required=False)
    events = _event_list(params.get("events"), "events",
                         ["process_terminate", "process_open", "thread_create",
                          "ob_create_handle"])
    branches: list[dict[str, Any]] = []
    if "process_terminate" in events:
        branches.append({"all": [{"field": "event", "op": "equals",
                                  "value": "process_terminate"},
                                 _any_path("subject.image", protected)]})
    access_events = [item for item in events if item != "process_terminate"]
    if access_events:
        branches.append({"all": [_events_branch(access_events),
                                 _any_path("object.target_image", protected),
                                 *_guard_actor("subject.image", trusted)]})
    condition = branches[0] if len(branches) == 1 else {"any": branches}
    return {"events": events, "condition": condition}


def _build_autorun_lock(params: dict[str, Any]) -> dict[str, Any]:
    keys = _pattern_list(params.get("keys"), "keys")
    trusted = _pattern_list(params.get("trusted"), "trusted", required=False)
    events = _event_list(params.get("events"), "events", _REG_MUTATION_EVENTS)
    condition = {"all": [_any_path("object.registry_path", keys),
                         *_guard_actor("subject.image", trusted)]}
    return {"events": events, "condition": condition}


def _build_script_chain_guard(params: dict[str, Any]) -> dict[str, Any]:
    parents = _pattern_list(params.get("parents"), "parents")
    children = _pattern_list(params.get("children"), "children")
    events = _event_list(params.get("events"), "events", ["process_create"])
    condition = {"all": [_any_path("subject.parent_image", parents),
                         _any_path("subject.image", children)]}
    return {"events": events, "condition": condition}


def _build_ransom_burst(params: dict[str, Any]) -> dict[str, Any]:
    paths = _pattern_list(params.get("paths"), "paths", required=False)
    if paths:
        condition = _any_path("object.path", paths)
    else:
        condition = {"field": "event", "op": "exists", "value": True}
    velocity_params = {
        "events": params.get("events"),
        "window_s": params.get("window_s", 5.0),
        "threshold": params.get("threshold", 12),
        "mode": "distinct_targets",
        "target_field": "object.path",
        "actor_fields": params.get("actor_fields", ["subject.pid", "subject.image"]),
        "cooldown_s": params.get("cooldown_s", 60.0),
    }
    if params.get("sustain_window_s") is not None or params.get("sustain_threshold") is not None:
        velocity_params["sustain_window_s"] = params.get("sustain_window_s")
        velocity_params["sustain_threshold"] = params.get("sustain_threshold")
    if velocity_params["events"] is None:
        velocity_params["events"] = list(_FILE_MUTATION_EVENTS)
    events, velocity = _velocity_params(velocity_params, default_events=list(_FILE_MUTATION_EVENTS))
    return {"events": events, "condition": condition, "velocity": velocity}


def _build_velocity_guard(params: dict[str, Any]) -> dict[str, Any]:
    events = _event_list(params.get("events"), "events")
    condition = params.get("condition")
    if condition is None:
        condition = {"field": "event", "op": "exists", "value": True}
    if not isinstance(condition, dict):
        raise _invalid("condition must be an object when provided")
    velocity_params = dict(params)
    velocity_params.pop("condition", None)
    velocity_params.setdefault("window_s", 5.0)
    velocity_params.setdefault("threshold", 10)
    _, velocity = _velocity_params(velocity_params, default_events=events)
    return {"events": events, "condition": condition, "velocity": velocity}


def _api_call_guard(params: dict[str, Any]) -> dict[str, Any]:
    parts: list[dict[str, Any]] = [
        {"field": "event", "op": "equals", "value": "api_call"},
    ]
    operations = params.get("operations")
    if operations is not None:
        if isinstance(operations, str):
            operations = [operations]
        if not isinstance(operations, list) or not 1 <= len(operations) <= 32:
            raise _invalid("operations must be a string or non-empty list of <= 32 names")
        clean_ops: list[str] = []
        for item in operations:
            if not isinstance(item, str) or item not in API_OPERATIONS:
                raise _invalid(f"unsupported API operation {item!r}")
            if item not in clean_ops:
                clean_ops.append(item)
        parts.append({"field": "api.operation", "op": "in", "value": clean_ops})
    apis = params.get("apis")
    if apis is not None:
        if isinstance(apis, str):
            apis = [apis]
        if not isinstance(apis, list) or not 1 <= len(apis) <= 128:
            raise _invalid("apis must be a string or non-empty list of <= 128 patterns")
        patterns: list[str] = []
        for item in apis:
            if not isinstance(item, str) or not 1 <= len(item) <= 128 \
                    or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in item):
                raise _invalid("apis entries must be strings of 1..128 chars")
            if any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                              "0123456789._-*?" for ch in item):
                raise _invalid("apis entries contain unsupported wildcard characters")
            if item not in patterns:
                patterns.append(item)
        parts.append({"any": [{"field": "api.name", "op": "glob", "value": pattern}
                              for pattern in patterns]})
    pipes = _pattern_list(params.get("pipes"), "pipes", required=False) \
        if params.get("pipes") is not None else []
    if pipes:
        full_patterns = [item if "\\" in item else f"\\\\.\\pipe\\{item}" for item in pipes]
        parts.append(_any_path("object.pipe_name", full_patterns))
    drivers = _pattern_list(params.get("drivers"), "drivers", required=False) \
        if params.get("drivers") is not None else []
    if drivers:
        driver_patterns = [item if "\\" in item else f"*\\{item}" for item in drivers]
        parts.append(_any_path("object.driver_path", driver_patterns))
    remote_only = params.get("remote_only", not (pipes or drivers))
    if not isinstance(remote_only, bool):
        raise _invalid("remote_only must be a boolean")
    if remote_only:
        parts.append({"field": "object.remote", "op": "equals", "value": True})
    trusted = _pattern_list(params.get("trusted"), "trusted", required=False) \
        if params.get("trusted") is not None else []
    parts.extend(_guard_actor("subject.image", trusted))
    targets = _pattern_list(params.get("targets"), "targets", required=False) \
        if params.get("targets") is not None else []
    if targets:
        parts.append(_any_path("object.target_image", targets))
    condition: dict[str, Any] = parts[0] if len(parts) == 1 else {"all": parts}
    return {"events": ["api_call"], "condition": condition}


def _build_kernel_api_guard(params: dict[str, Any]) -> dict[str, Any]:
    parts: list[dict[str, Any]] = []
    types = params.get("types")
    if types is not None:
        if isinstance(types, str):
            types = [types]
        if not isinstance(types, list) or not 1 <= len(types) <= 5 or any(
                item not in ("process_access", "registry", "process_create",
                             "kernel_image", "thread_create")
                for item in types):
            raise _invalid(
                "types must contain process_access, registry, process_create, "
                "kernel_image and/or thread_create")
        parts.append({"field": "object.type", "op": "in", "value": list(types)})
    callers = _pattern_list(params.get("callers"), "callers", required=False) \
        if params.get("callers") is not None else []
    if callers:
        parts.append(_any_path("subject.image", callers))
    targets = _pattern_list(params.get("targets"), "targets", required=False) \
        if params.get("targets") is not None else []
    if targets:
        parts.append(_any_path("object.path", targets))
    only_blocked = params.get("only_blocked", False)
    if not isinstance(only_blocked, bool):
        raise _invalid("only_blocked must be a boolean")
    if only_blocked:
        parts.append({"field": "object.blocked", "op": "equals", "value": True})
    if not parts:
        condition: dict[str, Any] = {
            "field": "event", "op": "equals", "value": "api_guard_event"}
    elif len(parts) == 1:
        condition = parts[0]
    else:
        condition = {"all": parts}
    return {"events": ["api_guard_event"], "condition": condition}


def _template(template_id: str, name: str, category: str, summary: str,
              parameters: dict[str, dict[str, Any]], builder: Any, *,
              default_severity: str = "high", default_enforcement: str = "alert",
              events: list[str] | None = None, mitre: list[str] | None = None,
              description: str = "") -> dict[str, Any]:
    return {
        "id": template_id,
        "schema": TEMPLATE_SCHEMA,
        "name": name,
        "category": category,
        "summary": summary,
        "description": description or summary,
        "parameters": copy.deepcopy(parameters),
        "default_severity": default_severity,
        "default_enforcement": default_enforcement,
        "events": list(events or []),
        "mitre": list(mitre or []),
        "_builder": builder,
    }


_TEMPLATES: dict[str, dict[str, Any]] = {item["id"]: item for item in [
    _template(
        "doc_shield", "文档保护", "file",
        "保护指定文档目录或扩展名：除信任进程外，阻止写入、创建、改名/删除等修改。",
        {
            "protected": {"type": "path_list", "required": True,
                          "description": "被保护路径通配列表，支持 > 目录子树、< 单级目录、$(SystemRoot) 等变量。"},
            "trusted": {"type": "path_list", "required": False,
                        "description": "允许修改保护路径的信任进程镜像通配列表。"},
            "events": {"type": "event_list", "required": False,
                       "description": "覆盖的事件列表，默认文件写入/创建/属性修改。"},
        },
        _build_doc_shield,
        default_severity="high", default_enforcement="block",
        events=_FILE_MUTATION_EVENTS, mitre=["T1485", "T1565.001"],
        description="适用于文档目录、合同/财务表格等防勒索与防篡改场景。",
    ),
    _template(
        "privacy_shield", "隐私读取保护", "file",
        "保护隐私文件读取：除信任读取进程外，对读取/打开/映射行为产生告警或阻断。",
        {
            "protected": {"type": "path_list", "required": True,
                          "description": "被保护文件路径通配列表。"},
            "trusted_readers": {"type": "path_list", "required": False,
                                "description": "允许读取的信任进程镜像通配列表。"},
            "events": {"type": "event_list", "required": False,
                       "description": "覆盖的事件列表，默认 file_read/file_open/fs_create_file_section。"},
        },
        _build_privacy_shield,
        default_severity="medium", default_enforcement="alert",
        events=["file_read", "file_open", "fs_create_file_section"],
        mitre=["T1005", "T1567"],
    ),
    _template(
        "process_guard", "进程守护", "process",
        "守护关键进程：终止保护进程，或由非信任进程打开句柄/创建远程线程时触发。",
        {
            "protected": {"type": "path_list", "required": True,
                          "description": "被保护进程镜像路径通配列表。"},
            "trusted": {"type": "path_list", "required": False,
                        "description": "允许访问目标进程的信任管理进程镜像列表。"},
            "events": {"type": "event_list", "required": False,
                       "description": "覆盖的事件列表，默认终止/打开/远程线程/句柄创建。"},
        },
        _build_process_guard,
        default_severity="critical", default_enforcement="alert",
        events=["process_terminate", "process_open", "thread_create", "ob_create_handle"],
        mitre=["T1562.001", "T1055"],
    ),
    _template(
        "autorun_lock", "自启动项锁", "registry",
        "锁定自启动与持久化注册表路径：只允许信任进程写入/删除/改权限。",
        {
            "keys": {"type": "path_list", "required": True,
                     "description": "注册表完整路径通配列表（匹配 object.registry_path）。"},
            "trusted": {"type": "path_list", "required": False,
                        "description": "允许修改这些注册表键的信任进程镜像列表。"},
            "events": {"type": "event_list", "required": False,
                       "description": "覆盖的注册表事件列表。"},
        },
        _build_autorun_lock,
        default_severity="high", default_enforcement="block",
        events=_REG_MUTATION_EVENTS, mitre=["T1547", "T1112"],
    ),
    _template(
        "script_chain_guard", "脚本链防护", "process",
        "父进程到子进程的高风险链检测（例如 Office/浏览器/阅读器拉起脚本解释器）。",
        {
            "parents": {"type": "path_list", "required": True,
                        "description": "父进程镜像路径通配列表（subject.parent_image）。"},
            "children": {"type": "path_list", "required": True,
                         "description": "子进程镜像路径通配列表（subject.image）。"},
            "events": {"type": "event_list", "required": False,
                       "description": "覆盖的事件列表，默认 process_create。"},
        },
        _build_script_chain_guard,
        default_severity="high", default_enforcement="alert",
        events=["process_create"], mitre=["T1204.002", "T1059"],
    ),
    _template(
        "ransom_burst", "勒索批量篡改拦截", "behavior",
        "双窗目标基数频率规则：短时间内修改大量不同文件（短窗突发）或持续低频篡改（长窗累积）时触发。",
        {
            "paths": {"type": "path_list", "required": False,
                      "description": "可选：仅统计匹配这些路径的目标。"},
            "window_s": {"type": "number", "required": False, "default": 5.0,
                         "description": "短窗时长（秒），默认 5。"},
            "threshold": {"type": "int", "required": False, "default": 12,
                          "description": "短窗内不同目标文件数阈值，默认 12。"},
            "sustain_window_s": {"type": "number", "required": False,
                                 "description": "可选长窗时长（秒），需与 sustain_threshold 同时提供。"},
            "sustain_threshold": {"type": "int", "required": False,
                                  "description": "可选长窗不同目标文件数阈值。"},
            "cooldown_s": {"type": "number", "required": False, "default": 60.0,
                           "description": "触发后的冷却锁存时长（秒），默认 60。"},
            "events": {"type": "event_list", "required": False,
                       "description": "默认统计 file_write/file_create/fs_set_file_information。"},
            "actor_fields": {"type": "field_list", "required": False,
                             "description": "行为主体维度，默认 [subject.pid, subject.image]。"},
        },
        _build_ransom_burst,
        default_severity="critical", default_enforcement="alert",
        events=_FILE_MUTATION_EVENTS, mitre=["T1486", "T1490"],
    ),
    _template(
        "velocity_guard", "通用频率/基数规则", "behavior",
        "通用双窗频率模板：自定义事件、条件、主体维度、目标字段与计数模式。",
        {
            "events": {"type": "event_list", "required": True,
                       "description": "统计的事件名列表。"},
            "condition": {"type": "condition", "required": False,
                          "description": "可选 dreamav.rule.v1 条件树；省略表示事件名匹配即可。"},
            "window_s": {"type": "number", "required": False, "default": 5.0},
            "threshold": {"type": "int", "required": False, "default": 10},
            "mode": {"type": "choice", "choices": ["distinct_targets", "count"],
                     "required": False, "default": "distinct_targets"},
            "target_field": {"type": "field", "required": False, "default": "object.path"},
            "actor_fields": {"type": "field_list", "required": False,
                             "default": ["subject.pid", "subject.image"]},
            "sustain_window_s": {"type": "number", "required": False},
            "sustain_threshold": {"type": "int", "required": False},
            "cooldown_s": {"type": "number", "required": False},
        },
        _build_velocity_guard,
        default_severity="high", default_enforcement="alert",
        mitre=[],
    ),
    _template(
        "api_call_guard", "API 调用守卫", "api",
        "按 API 名称/操作族/跨进程属性与信任进程条件匹配 API 调用事件，可审计、告警、同步阻断或终止调用方。",
        {
            "apis": {"type": "string_list", "required": False,
                     "description": "API 名称通配列表（如 NtWriteVirtualMemory、VirtualAllocEx、NtCreateThreadEx），支持 * ?；省略表示任意 API。"},
            "operations": {"type": "choice_list", "choices": list(API_OPERATIONS),
                           "required": False,
                           "description": "API 操作族列表：alloc/protect/write/read/mapview/apc/set_context/thread_create/open_process/suspend/resume/unmap/hook/dump/token/token_use/process_create/section/registry_set/registry_delete/service/pipe_open/pipe_create/process_terminate/driver_load 等。"},
            "pipes": {"type": "path_list", "required": False,
                      "description": "仅匹配命名管道通配列表（object.pipe_name 规范化路径）。不含反斜杠的模式自动匹配 \\\\.\\pipe\\ 下的同名管道，如 msagent_*、lsass；也可写完整/带路径模式如 *\\spoolss、\\\\.\\pipe\\lsass。"},
            "drivers": {"type": "path_list", "required": False,
                        "description": "仅匹配 NtLoadDriver 解析出的驱动映像路径通配列表（object.driver_path）。不含反斜杠的模式自动匹配任意目录下的同名文件，如 evil.sys 等价于 *\\evil.sys；也可写完整/带路径模式如 *\\Temp\\*.sys、*\\system32\\drivers\\*。"},
            "remote_only": {"type": "bool", "required": False, "default": True,
                            "description": "是否仅匹配跨进程调用（默认 true；设置 pipes 或 drivers 时为 false，同进程自身调用不触发）。"},
            "trusted": {"type": "path_list", "required": False,
                        "description": "允许调用这些 API 的信任进程镜像通配列表（subject.image）。"},
            "targets": {"type": "path_list", "required": False,
                        "description": "仅匹配目标进程镜像通配列表（object.target_image），如 lsass.exe、*\\winlogon.exe。"},
        },
        _api_call_guard,
        default_severity="high", default_enforcement="alert",
        events=["api_call"], mitre=["T1055", "T1134"],
        description="与 api_guard.evaluate 配合：调用前同步钩子传 synchronous=true 可接收 block=true 并拒绝 API；调用后遥测在 protect 模式下可告警或终止调用方。",
    ),
    _template(
        "kernel_api_guard", "内核 API 拦截守卫", "api",
        "匹配 DreamAVApiGuard 内核回调事件（进程/线程句柄访问剥离、注册表写/建/删/改权限拒绝、1.5.0 注册表 Hive 装载/卸载/替换/保存拒绝、1.6.0 可选注册表查询/枚举规则拒绝/告警、1.7.0 可选注册表打开/元数据写入/安全描述符查询规则拒绝/告警、进程创建拒绝，以及 1.4.0 映像加载/远程线程创建 Hook 观测），仅告警不重复阻断。",
        {
            "types": {"type": "choice_list",
                      "choices": ["process_access", "registry", "process_create",
                                  "kernel_image", "thread_create"],
                      "required": False,
                      "description": "事件类型：process_access/registry/process_create/kernel_image/thread_create；省略表示全部。"},
            "callers": {"type": "path_list", "required": False,
                        "description": "调用方镜像路径通配列表（subject.image）。"},
            "targets": {"type": "path_list", "required": False,
                        "description": "目标进程镜像或注册表键路径通配列表（object.path）。"},
            "only_blocked": {"type": "bool", "required": False, "default": False,
                             "description": "仅匹配已被内核实际拦截的事件（object.blocked=true）。"},
        },
        _build_kernel_api_guard,
        default_severity="high", default_enforcement="alert",
        events=["api_guard_event"], mitre=["T1055", "T1112", "T1106"],
        description="由驱动在回调中完成同步拦截，事件经 normalize_api_guard_event 归一化后进入规则引擎；可用于告警、审计或按合作方策略终止调用方。",
    ),
]}


def list_templates() -> list[dict[str, Any]]:
    """Return the public template catalog without internal builder callables."""
    catalog: list[dict[str, Any]] = []
    for template in _TEMPLATES.values():
        public = {key: copy.deepcopy(value) for key, value in template.items()
                  if not key.startswith("_")}
        catalog.append(public)
    return catalog


def get_template(template_id: str) -> dict[str, Any]:
    if not isinstance(template_id, str) or template_id not in _TEMPLATES:
        raise p.ProtocolError(p.ERR_NOT_FOUND, f"rule template not found: {template_id!r}",
                              details={"available": sorted(_TEMPLATES)})
    return _TEMPLATES[template_id]


def _allowed_params(template: dict[str, Any]) -> set[str]:
    return set(template["parameters"]) | {"title", "severity", "enforcement",
                                          "enabled", "description", "id", "action_hint"}


def instantiate_template(template_id: str, params: Any = None, *,
                         groups: Any = None, rule_id: str | None = None,
                         title: str | None = None, severity: str | None = None,
                         enforcement: str | None = None, enabled: bool | None = None,
                         description: str | None = None, action_hint: str | None = None,
                         priority: int | None = None) -> dict[str, Any]:
    """Resolve a template into a validated ``dreamav.rule.v1`` rule."""
    template = get_template(template_id)
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise _invalid("params must be an object")
    normalized_groups = _normalize_groups(groups)
    resolved = _resolve_groups(params, normalized_groups)
    if not isinstance(resolved, dict):
        raise _invalid("params must be an object")
    extra = set(resolved) - _allowed_params(template)
    if extra:
        raise _invalid(f"unknown template params: {sorted(extra)}")
    if rule_id is not None:
        if not isinstance(rule_id, str) or not 1 <= len(rule_id) <= 128 \
                or any(ch not in p.RULE_ID_CHARS for ch in rule_id):
            raise _invalid("rule id must match [A-Za-z0-9._:-]{1,128}")
    if title is not None and (not isinstance(title, str) or not title.strip()
                              or len(title) > 256):
        raise _invalid("title must be a non-empty string <= 256 chars")
    if severity is not None and severity not in p.SEVERITIES:
        raise _invalid("invalid severity")
    if enforcement is not None and enforcement not in p.RULE_ENFORCEMENTS:
        raise _invalid("invalid enforcement")
    if enabled is not None and not isinstance(enabled, bool):
        raise _invalid("enabled must be a boolean")
    if description is not None and (not isinstance(description, str)
                                    or len(description) > 2048):
        raise _invalid("description must be <= 2048 chars")
    # Pull top-level overrides out of params before handing parameters to the
    # template builder.
    resolved_params = {key: value for key, value in resolved.items()
                       if key in template["parameters"]}
    title_value = title if title is not None else resolved.get("title")
    severity_value = severity if severity is not None else resolved.get("severity")
    enforcement_value = enforcement if enforcement is not None else resolved.get("enforcement")
    enabled_value = enabled if enabled is not None else resolved.get("enabled", True)
    description_value = description if description is not None else resolved.get("description")
    action_hint_value = action_hint if action_hint is not None \
        else resolved.get("action_hint", "alert")
    rule_id_value = rule_id if rule_id is not None else resolved.get("id")
    if title_value is not None and (not isinstance(title_value, str)
                                    or not title_value.strip() or len(title_value) > 256):
        raise _invalid("title must be a non-empty string <= 256 chars")
    if severity_value is None:
        severity_value = template["default_severity"]
    if severity_value not in p.SEVERITIES:
        raise _invalid("invalid severity")
    if enforcement_value is None:
        enforcement_value = template["default_enforcement"]
    if enforcement_value not in p.RULE_ENFORCEMENTS:
        raise _invalid("invalid enforcement")
    if not isinstance(enabled_value, bool):
        raise _invalid("enabled must be a boolean")
    if description_value is None:
        description_value = template["description"]
    if not isinstance(description_value, str) or len(description_value) > 2048:
        raise _invalid("description must be <= 2048 chars")
    if action_hint_value not in p.RULE_ACTION_HINTS:
        raise _invalid("invalid action_hint")
    if priority is not None:
        _positive_int(priority, "priority", minimum=-p.RULE_PRIORITY_LIMIT,
                      maximum=p.RULE_PRIORITY_LIMIT)
    if rule_id_value is None:
        digest_source = p.canonical_json(
            {"template": template_id, "params": resolved_params,
             "groups": normalized_groups, "severity": severity_value,
             "enforcement": enforcement_value})
        if isinstance(digest_source, str):
            digest_source = digest_source.encode("utf-8")
        rule_id_value = f"tpl.{template_id}.{hashlib.sha256(digest_source).hexdigest()[:10]}"
    elif not isinstance(rule_id_value, str) or not 1 <= len(rule_id_value) <= 128 \
            or any(ch not in p.RULE_ID_CHARS for ch in rule_id_value):
        raise _invalid("rule id must match [A-Za-z0-9._:-]{1,128}")
    built = template["_builder"](resolved_params)
    rule: dict[str, Any] = {
        "schema": "dreamav.rule.v1",
        "id": rule_id_value,
        "title": title_value if title_value is not None else template["name"],
        "severity": severity_value,
        "action_hint": action_hint_value,
        "events": built["events"],
        "condition": built["condition"],
        "enforcement": enforcement_value,
        "enabled": enabled_value,
        "description": description_value,
        "template": {"schema": TEMPLATE_SCHEMA, "id": template_id,
                     "resolved_params": copy.deepcopy(resolved_params)},
    }
    if template.get("mitre"):
        rule["mitre"] = list(template["mitre"])
    if built.get("velocity") is not None:
        rule["velocity"] = built["velocity"]
    if priority is not None:
        rule["priority"] = int(priority)
    return validate_rule_for_loader(rule)