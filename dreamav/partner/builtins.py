"""Immutable built-in event rules shipped with the Partner Loader.

Built-in rules use the reserved ``builtin.`` rule-ID namespace and are always
evaluated together with every partner's own rules.  They are deliberately
conservative (alert-only) so they can coexist with partner rules without
creating contradictory block/allow behavior: a partner cannot edit, delete,
disable or shadow a built-in rule, and when both match one event the strongest
enforcement wins (terminate > block > alert > record).
"""
from __future__ import annotations

import copy
from typing import Any

from ..ipc import protocol as p
from .engine import evaluate_rule, rule_enabled, rule_enforcement

BUILTIN_PREFIX = "builtin."
BUILTIN_SOURCE = "builtin"


def _rule(rule_id: str, title: str, severity: str, events: list[str],
          condition: dict[str, Any], *, description: str, mitre: list[str],
          action_hint: str = "alert") -> dict[str, Any]:
    return {
        "schema": "dreamav.rule.v1",
        "id": rule_id,
        "title": title,
        "description": description,
        "severity": severity,
        "action_hint": action_hint,
        "verdict_hint": "suspicious",
        "mitre": mitre,
        "events": events,
        "condition": condition,
        "enforcement": "alert",
        "enabled": True,
    }


_BUILTIN_RULES: list[dict[str, Any]] = [
    _rule(
        "builtin.registry.run_persistence",
        "注册表 Run/RunOnce 自启动写入",
        "high",
        ["reg_set_value", "reg_create_key"],
        {"field": "object.registry_path", "op": "icontains",
         "value": r"\CurrentVersion\Run"},
        description="检测写入 Run/RunOnce 自启动项的注册表行为。",
        mitre=["T1547.001"],
    ),
    _rule(
        "builtin.registry.ifeo_hijack",
        "IFEO 映像劫持配置写入",
        "high",
        ["reg_set_value", "reg_create_key"],
        {"field": "object.registry_path", "op": "icontains",
         "value": r"\Image File Execution Options"},
        description="检测修改 Image File Execution Options 的调试器/劫持配置。",
        mitre=["T1546.012"],
    ),
    _rule(
        "builtin.registry.winlogon_tamper",
        "Winlogon Shell/Userinit 劫持",
        "critical",
        ["reg_set_value", "reg_create_key"],
        {"all": [
            {"field": "object.registry_path", "op": "icontains", "value": r"\Winlogon"},
            {"field": "object.value_name", "op": "in",
             "value": ["Shell", "Userinit", "GinaDLL", "Taskman", "VmApplet"]},
        ]},
        description="检测篡改 Winlogon 登录初始化值的注册表写入。",
        mitre=["T1547.004"],
    ),
    _rule(
        "builtin.registry.defender_exclusion",
        "Windows Defender 配置篡改",
        "high",
        ["reg_set_value", "reg_create_key"],
        {"field": "object.registry_path", "op": "icontains",
         "value": r"\Windows Defender"},
        description="检测修改 Windows Defender 策略或排除项的注册表写入。",
        mitre=["T1562.001"],
    ),
    _rule(
        "builtin.process.public_execution",
        "公共目录进程启动",
        "high",
        ["process_create"],
        {"field": "subject.image", "op": "icontains", "value": r"\Users\Public"},
        description="检测从 C:\\Users\\Public 启动的可执行文件。",
        mitre=["T1204"],
    ),
    _rule(
        "builtin.image.public_load",
        "公共目录映像加载",
        "high",
        ["process_load_image"],
        {"field": "object.path", "op": "icontains", "value": r"\Users\Public"},
        description="检测进程从 C:\\Users\\Public 加载的映像模块。",
        mitre=["T1574"],
    ),
    _rule(
        "builtin.registry.services_persistence",
        "服务注册表持久化写入",
        "medium",
        ["reg_set_value", "reg_create_key"],
        {"field": "object.registry_path", "op": "icontains",
         "value": r"\CurrentControlSet\Services"},
        description="检测服务控制管理器下的注册表写入（基线提示，可能包含合法安装行为）。",
        mitre=["T1543.003"],
    ),
]


def builtin_rules() -> list[dict[str, Any]]:
    """Return isolated, validated copies of all immutable built-in rules."""
    result: list[dict[str, Any]] = []
    for rule in _BUILTIN_RULES:
        validated = copy.deepcopy(p.validate_rule(rule))
        if not validated["id"].startswith(BUILTIN_PREFIX):
            raise ValueError("built-in rule id must use the builtin. prefix")
        result.append(validated)
    return result


def public_builtin_rules() -> list[dict[str, Any]]:
    """Decorate built-in rules with immutable/source metadata for API callers."""
    return [{**copy.deepcopy(rule), "source": BUILTIN_SOURCE, "immutable": True}
            for rule in builtin_rules()]


def match_builtin_rules(context: dict[str, Any],
                        rules: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    source = builtin_rules() if rules is None else rules
    return [rule for rule in source if rule_enabled(rule) and evaluate_rule(rule, context)]


def builtin_enforcement(matches: list[dict[str, Any]]) -> str | None:
    if not matches:
        return None
    from .engine import strongest_enforcement
    return strongest_enforcement(matches)


def is_builtin_rule_id(rule_id: Any) -> bool:
    return isinstance(rule_id, str) and rule_id.startswith(BUILTIN_PREFIX)


__all__ = [
    "BUILTIN_PREFIX", "BUILTIN_SOURCE", "builtin_rules", "public_builtin_rules",
    "match_builtin_rules", "builtin_enforcement", "is_builtin_rule_id",
    "rule_enforcement",
]