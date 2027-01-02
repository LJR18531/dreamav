"""原创行为规则工作台：模板化规则、布尔匹配、作用域信任与回放体检。

设计目标
--------
- 把「行为事件 -> 规则匹配 -> 动作裁决 -> 解释证据」做成可审计、可持久化、可回放的纯 Python 层；
- 借鉴通用主动防御产品的规则组织思路（模板参数、条件组合、作用域例外、导入合并），
  全部代码、字段命名、匹配语义与交互均为本仓库原创实现，不包含任何第三方规则文本或代码；
- 在通用能力之外增加本仓库独有增强：规则静态体检（宽泛/冲突/遮蔽/过期例外）、事件回放模拟、
  条件级通过轨迹、按作用域和策略哈希绑定的短期人工裁决缓存、可过期学习型例外。

典型用法
--------
``studio = BehaviorRuleStudio(path=...).load()``
``studio.add_rule({...})``
``result = studio.evaluate_event(event)``
``studio.lint()``
``studio.simulate(events)``
"""

from __future__ import annotations

import copy
import fnmatch
import hashlib
import ipaddress
import json
import math
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable
from .hips_rules import HIPS_RULE_PACKS

SCHEMA = "dreamav.rule_studio/v1"
MAX_RULES = 1000
MAX_TRUST_PER_RULE = 200
MAX_TRUST_INPUT = 1000
MAX_EXPR_DEPTH = 12
MAX_EXPR_NODES = 512
MAX_REGEX_LENGTH = 512
MAX_SIMULATE_EVENTS = 500
HISTORY_LIMIT = 200
MAX_CANDIDATE_KINDS = 32
DECISION_PURGE_INTERVAL_S = 10.0
MAX_TESTS_PER_RULE = 20
MAX_TEST_EVENT_BYTES = 8192
MAX_TEST_RUN_CASES = 2000

VALID_ACTIONS = ("observe", "notify", "ask", "suspend", "terminate", "deny")
ACTION_LABELS = {
    "observe": "仅记录",
    "notify": "通知",
    "ask": "询问",
    "suspend": "挂起",
    "terminate": "结束进程",
    "deny": "阻断",
}
ACTION_ALIASES = {
    "alert": "notify",
    "record": "observe",
    "log": "observe",
    "block": "deny",
    "kill": "terminate",
    "pause": "suspend",
}
ACTION_RANK = {
    "observe": 0, "notify": 1, "ask": 2,
    "suspend": 3, "terminate": 4, "deny": 5,
}
DESTRUCTIVE_ACTIONS = frozenset({"suspend", "terminate", "deny"})
TERMINAL_ACTIONS = frozenset({"deny", "terminate", "suspend"})
ACTION_SCORE = {
    "": 0.0, "observe": 0.25, "notify": 0.45, "ask": 0.62,
    "suspend": 0.78, "terminate": 0.88, "deny": 0.94,
}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DANGER_ORDER = {"info": 0, "warning": 1, "danger": 2}

VALID_OPS = (
    "eq", "neq", "eq_cs", "neq_cs",
    "contains", "not_contains", "contains_cs", "not_contains_cs",
    "wildcard", "not_wildcard", "wildcard_cs", "not_wildcard_cs",
    "regex", "not_regex", "regex_cs", "not_regex_cs",
    "in", "not_in", "gt", "gte", "lt", "lte", "between",
    "exists", "not_exists", "ip_in", "not_ip_in", "bit_has",
)

# 事件字段别名：统一从 Guard 事件/自定义事件中取可比较的值。
_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "event.kind": ("kind",),
    "event.action": ("action",),
    "event.verdict": ("verdict",),
    "event.score": ("score",),
    "event.rule": ("rule",),
    "event.severity": ("severity",),
    "process.path": ("process_path", "image", "exe"),
    "process.name": ("process_name", "name", "proc"),
    "process.cmdline": ("cmdline", "command_line", "commandline", "process_commandline", "command"),
    "process.parent": ("parent", "parent_name", "parent_path", "ppid"),
    "process.signer": ("signer", "process_signer"),
    "process.sha256": ("process_sha256",),
    "file.sha256": ("file_sha256", "target_sha256", "sha256"),
    "process.description": ("description", "file_description", "process_description"),
    "process.reputation": ("reputation", "process_reputation"),
    "target.path": ("target", "target_path", "file_path"),
    "file.name": ("file_name",),
    "file.ext": ("file_ext", "extension"),
    "registry.key": ("registry_key", "registry_path", "key"),
    "registry.value": ("registry_value", "value_name"),
    "network.host": ("remote_ip", "remote_host", "network_host", "host", "ip", "address",
                     "remote_address"),
    "network.port": ("port", "remote_port", "network_port", "dport"),
    "network.protocol": ("protocol", "proto"),
    "driver.path": ("driver_path", "image_path"),
    "memory.protection": ("protection", "new_protection"),
    "detail": ("detail",),
}

KNOWN_FIELDS: frozenset[str] = frozenset({
    *_FIELD_ALIASES.keys(),
    "kind", "action", "path", "verdict", "score", "detail", "severity", "rule",
    "pid", "ppid", "process_id", "process_uid", "process_path", "process_name",
    "process_commandline", "cmdline", "command_line", "commandline", "registry_path", "signer", "reputation",
    "target", "remote_ip", "port", "protocol", "driver_path", "memory_protection",
    "snapshot_hash", "rule_id", "rule_name", "matched_rules", "actions",
    "entry.command", "entry.key", "entry.name", "entry.kind",
})


def _now() -> float:
    return time.time()


def _fold(text: Any) -> str:
    return "" if text is None else str(text).casefold()


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        return " ".join(str(item) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _num(value: Any) -> float | None:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        if text.lower().startswith(("0x", "+0x", "-0x")):
            return float(int(text, 16))
        return float(text)
    except (TypeError, ValueError):
        return None


def _basename(value: Any) -> str:
    text = _text(value).replace("/", "\\").rstrip("\\")
    if not text:
        return ""
    return text.rsplit("\\", 1)[-1]


def _ext(value: Any) -> str:
    name = _basename(value)
    if "." not in name:
        return ""
    return "." + name.rsplit(".", 1)[-1].lower()


def resolve_field(event: dict[str, Any], field_name: str) -> Any:
    """按直接键、嵌套路径、别名和派生字段解析事件值。"""
    name = str(field_name or "").strip()
    if not name:
        return None
    if name in event and not isinstance(event.get(name), dict):
        return event.get(name)
    # 点号键、显式嵌套字段、别名、最后才是按事件类型推断的字段。
    if "." in name:
        cur: Any = event
        for part in name.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if cur is not None:
            return cur
    alias_keys = _FIELD_ALIASES.get(name)
    if alias_keys:
        for key in alias_keys:
            if key in event and event.get(key) not in (None, "") and not isinstance(event[key], dict):
                return event.get(key)
    if name == "process.sha256":
        kind = _text(resolve_field(event, "event.kind")).casefold()
        return event.get("sha256") or "" if kind in ("", "process", "execution") else ""
    if name == "file.sha256":
        return ""
    path = _text(event.get("path") or event.get("target") or event.get("target_path"))
    if name == "process.path":
        kind = _text(resolve_field(event, "event.kind")).casefold()
        return _text(event.get("path")) if kind in ("", "process", "execution", "network", "memory", "driver") else ""
    if name == "process.name":
        raw = event.get("process_name") or event.get("name") or event.get("proc")
        return _text(raw) if raw else _basename(resolve_field(event, "process.path"))
    if name == "process.cmdline":
        return _text(event.get("cmdline") or event.get("commandline")
                     or event.get("process_commandline") or event.get("command") or "")
    if name == "process.signer":
        return _text(event.get("signer") or event.get("process_signer") or "")
    if name == "process.description":
        return _text(event.get("description") or event.get("file_description")
                     or event.get("process_description") or "")
    if name == "target.path":
        raw = event.get("target") or event.get("target_path") or event.get("file_path") or path
        return _text(raw)
    if name == "file.name":
        return _basename(resolve_field(event, "target.path"))
    if name == "file.ext":
        raw = event.get("file_ext") or event.get("extension")
        return _text(raw).lower() if raw else _ext(resolve_field(event, "target.path"))
    if name in ("registry.key", "registry.value"):
        raw = _text(event.get("target") or event.get("registry_key") or event.get("registry_path")
                    or event.get("target_path") or path)
        key, sep, val = raw.partition("|")
        if name == "registry.key":
            return key
        return val if sep else _text(event.get("registry_value") or event.get("value_name") or "")
    if name == "network.host":
        for key in ("remote_ip", "remote_host", "network_host", "host", "ip", "address",
                    "remote_address"):
            if event.get(key) not in (None, ""):
                return _text(event.get(key))
        return ""
    if name == "network.port":
        for key in ("port", "remote_port", "network_port", "dport"):
            if event.get(key) not in (None, ""):
                return event.get(key)
        return ""
    if name == "network.protocol":
        return _text(event.get("protocol") or event.get("proto") or "")
    if name == "driver.path":
        return _text(event.get("driver_path") or event.get("image_path")
                     or event.get("process_path") or path)
    if name == "memory.protection":
        return _text(event.get("protection") or event.get("new_protection") or "")
    if name == "event.kind":
        return event.get("kind", "")
    if name == "event.action":
        return event.get("action", "")
    if name == "event.verdict":
        return event.get("verdict", "")
    if name == "event.score":
        return event.get("score", 0.0)
    if name == "event.rule":
        return event.get("rule", "")
    if name == "event.severity":
        return event.get("severity", "")
    # 最后尝试直接键
    return event.get(name)


def _resolve_cached(event: dict[str, Any], field_name: str,
                    cache: dict[str, Any] | None) -> Any:
    """在同一次事件求值内复用字段解析结果；不改变事件原始内容。"""
    if cache is None:
        return resolve_field(event, field_name)
    if field_name not in cache:
        cache[field_name] = resolve_field(event, field_name)
    return cache[field_name]


def _wildcard(text: str, pattern: str, *, case_sensitive: bool) -> bool:
    pat = _text(pattern)
    if case_sensitive:
        return fnmatch.fnmatchcase(text, pat)
    return fnmatch.fnmatchcase(text.casefold(), pat.casefold())


def _regex_match(text: str, pattern: str, compiled: re.Pattern[str] | None) -> bool:
    if compiled is None:
        compiled = re.compile(pattern)
    return bool(compiled.search(text))


def _ip_match(actual: str, expected: Any) -> bool:
    try:
        addr = ipaddress.ip_address(actual.strip())
    except ValueError:
        return False
    items = expected if isinstance(expected, (list, tuple, set)) else [expected]
    for item in items:
        raw = _text(item).strip()
        if not raw:
            continue
        if "-" in raw and "/" not in raw:
            left, _, right = raw.partition("-")
            try:
                lo = ipaddress.ip_address(left.strip())
                hi = ipaddress.ip_address(right.strip())
                if lo.version == hi.version == addr.version and lo <= addr <= hi:
                    return True
            except ValueError:
                pass
            continue
        try:
            if addr in ipaddress.ip_network(raw, strict=False):
                return True
        except ValueError:
            continue
    return False


def _compare_numeric(actual: Any, expected: Any, op: str) -> bool:
    a = _num(actual)
    if op == "between":
        if a is None or not isinstance(expected, (list, tuple)) or len(expected) != 2:
            return False
        lo, hi = _num(expected[0]), _num(expected[1])
        return lo is not None and hi is not None and lo <= a <= hi
    b = _num(expected)
    if a is None or b is None:
        return False
    if op == "gt":
        return a > b
    if op == "gte":
        return a >= b
    if op == "lt":
        return a < b
    if op == "lte":
        return a <= b
    return False


@dataclass
class Condition:
    field: str
    op: str
    value: Any = None
    case_sensitive: bool = False
    raw: dict[str, Any] = field(default_factory=dict)
    compiled_regex: re.Pattern[str] | None = None

    def evaluate(self, event: dict[str, Any],
                 cache: dict[str, Any] | None = None) -> tuple[bool, Any]:
        actual = _resolve_cached(event, self.field, cache)
        op = self.op
        expected = self.value
        try:
            if op == "exists":
                return actual is not None and _text(actual) != "", actual
            if op == "not_exists":
                return actual is None or _text(actual) == "", actual
            if op in ("eq", "neq", "eq_cs", "neq_cs"):
                cs = op.endswith("_cs") or self.case_sensitive
                a, b = _text(actual), _text(expected)
                same = (a == b) if cs else (a.casefold() == b.casefold())
                return (same if op.startswith("eq") else not same), actual
            if op in ("contains", "not_contains", "contains_cs", "not_contains_cs"):
                cs = op.endswith("_cs") or self.case_sensitive
                a = _text(actual)
                needles = expected if isinstance(expected, (list, tuple, set)) else [expected]
                if cs:
                    hit = any(_text(n) in a for n in needles)
                else:
                    low = a.casefold()
                    hit = any(_text(n).casefold() in low for n in needles)
                return (hit if op.startswith("contains") else not hit), actual
            if op in ("wildcard", "not_wildcard", "wildcard_cs", "not_wildcard_cs"):
                cs = op.endswith("_cs") or self.case_sensitive
                hit = _wildcard(_text(actual), _text(expected), case_sensitive=cs)
                return (hit if op.startswith("wildcard") else not hit), actual
            if op in ("regex", "not_regex", "regex_cs", "not_regex_cs"):
                cs = op.endswith("_cs") or self.case_sensitive
                pattern = _text(expected)
                if self.compiled_regex is not None and not self.case_sensitive:
                    regex = self.compiled_regex
                elif self.compiled_regex is not None and cs:
                    regex = self.compiled_regex
                else:
                    regex = re.compile(pattern, re.DOTALL if cs else re.IGNORECASE | re.DOTALL)
                hit = bool(regex.search(_text(actual)))
                return (hit if op.startswith("regex") else not hit), actual
            if op in ("in", "not_in"):
                values = expected if isinstance(expected, (list, tuple, set)) else [expected]
                text = _text(actual)
                if self.case_sensitive:
                    hit = any(text == _text(v) for v in values)
                else:
                    low = text.casefold()
                    hit = any(low == _text(v).casefold() for v in values)
                return (hit if op == "in" else not hit), actual
            if op in ("gt", "gte", "lt", "lte", "between"):
                return _compare_numeric(actual, expected, op), actual
            if op in ("ip_in", "not_ip_in"):
                hit = _ip_match(_text(actual), expected)
                return (hit if op == "ip_in" else not hit), actual
            if op == "bit_has":
                a, b = _num(actual), _num(expected)
                if a is None or b is None:
                    return False, actual
                return (int(a) & int(b)) != 0, actual
        except (re.error, ValueError, TypeError):
            return False, actual
        return False, actual

    def trace(self, event: dict[str, Any], passed: bool | None = None, actual: Any = "?",
              cache: dict[str, Any] | None = None) -> dict[str, Any]:
        if passed is None:
            passed, actual = self.evaluate(event, cache=cache)
        shown = actual
        if isinstance(shown, (dict, list, tuple)):
            shown = _text(shown)[:160]
        elif shown is not None:
            shown = str(shown)[:160]
        return {
            "field": self.field, "op": self.op, "expected": self.value,
            "actual": shown, "passed": bool(passed),
            "case_sensitive": self.case_sensitive,
        }

    def to_dict(self) -> dict[str, Any]:
        out = {"field": self.field, "op": self.op, "value": copy.deepcopy(self.value)}
        if self.case_sensitive:
            out["case_sensitive"] = True
        return out


@dataclass
class ExprNode:
    kind: str  # condition | all | any | not
    condition: Condition | None = None
    children: list["ExprNode"] = field(default_factory=list)

    def evaluate(self, event: dict[str, Any], *, trace: bool = False,
                 cache: dict[str, Any] | None = None) -> tuple[bool, Any]:
        if self.kind == "condition":
            assert self.condition is not None
            passed, actual = self.condition.evaluate(event, cache=cache)
            return passed, self.condition.trace(event, passed, actual, cache=cache) if trace else None
        if self.kind == "not":
            passed, child_trace = self.children[0].evaluate(event, trace=trace, cache=cache)
            if trace:
                return (not passed), {"logic": "not", "passed": not passed, "children": [child_trace]}
            return not passed, None
        if self.kind == "all":
            if trace:
                traces = []
                result = True
                for child in self.children:
                    ok, child_trace = child.evaluate(event, trace=True, cache=cache)
                    traces.append(child_trace)
                    result = result and ok
                return result, {"logic": "all", "passed": result, "children": traces}
            for child in self.children:
                ok, _ = child.evaluate(event, trace=False, cache=cache)
                if not ok:
                    return False, None
            return True, None
        # any
        if trace:
            traces = []
            result = False
            for child in self.children:
                ok, child_trace = child.evaluate(event, trace=True, cache=cache)
                traces.append(child_trace)
                result = result or ok
            return result, {"logic": "any", "passed": result, "children": traces}
        for child in self.children:
            ok, _ = child.evaluate(event, trace=False, cache=cache)
            if ok:
                return True, None
        return False, None

    def conditions(self) -> list[Condition]:
        if self.kind == "condition":
            return [self.condition] if self.condition is not None else []
        out: list[Condition] = []
        for child in self.children:
            out.extend(child.conditions())
        return out


def _compile_condition(raw: Any) -> Condition:
    if not isinstance(raw, dict):
        raise ValueError("条件必须是对象")
    field_name = str(raw.get("field") or raw.get("name") or "").strip()
    if not field_name:
        raise ValueError("条件缺少 field")
    op = str(raw.get("op") or raw.get("operator") or "eq").strip().lower()
    if op not in VALID_OPS:
        raise ValueError(f"不支持的操作符: {op}")
    case_sensitive = bool(raw.get("case_sensitive", False))
    value = copy.deepcopy(raw.get("value", raw.get("values")))
    if op in ("exists", "not_exists"):
        value = None
    elif op in ("in", "not_in", "between", "ip_in", "not_ip_in"):
        if op == "between":
            if not isinstance(value, (list, tuple)) or len(value) != 2:
                raise ValueError("between 需要 [最小值, 最大值]")
        elif not isinstance(value, (list, tuple)):
            value = [value]
    elif op not in ("regex", "not_regex", "regex_cs", "not_regex_cs", "gt", "gte", "lt", "lte", "bit_has"):
        if value is None:
            raise ValueError(f"操作符 {op} 需要 value")
    compiled: re.Pattern[str] | None = None
    if op in ("regex", "not_regex", "regex_cs", "not_regex_cs"):
        pattern = _text(value)
        if not pattern:
            raise ValueError("regex 规则不能为空")
        if len(pattern) > MAX_REGEX_LENGTH:
            raise ValueError(f"regex 超过 {MAX_REGEX_LENGTH} 字符")
        flags = re.DOTALL if (case_sensitive or op.endswith("_cs")) else re.IGNORECASE | re.DOTALL
        try:
            compiled = re.compile(pattern, flags)
        except re.error as exc:
            raise ValueError(f"regex 无效: {exc}") from exc
    elif op in ("gt", "gte", "lt", "lte", "bit_has"):
        if _num(value) is None:
            raise ValueError(f"{op} 需要数字 value")
    return Condition(field_name, op, value, case_sensitive, copy.deepcopy(raw), compiled)


def compile_expression(raw: Any, *, depth: int = 0,
                       _budget: list[int] | None = None) -> ExprNode:
    if _budget is None:
        _budget = [0]
    _budget[0] += 1
    if _budget[0] > MAX_EXPR_NODES:
        raise ValueError(f"条件树节点数超过上限 {MAX_EXPR_NODES}")
    if depth > MAX_EXPR_DEPTH:
        raise ValueError("条件嵌套过深")
    if not isinstance(raw, dict):
        raise ValueError("表达式必须是对象")
    if "all" in raw:
        children = raw["all"]
        if not isinstance(children, (list, tuple)) or not children:
            raise ValueError("all 条件组必须是非空数组")
        return ExprNode("all", children=[
            compile_expression(item, depth=depth + 1, _budget=_budget) for item in children
        ])
    if "any" in raw:
        children = raw["any"]
        if not isinstance(children, (list, tuple)) or not children:
            raise ValueError("any 条件组必须是非空数组")
        return ExprNode("any", children=[
            compile_expression(item, depth=depth + 1, _budget=_budget) for item in children
        ])
    if "not" in raw:
        return ExprNode("not", children=[
            compile_expression(raw["not"], depth=depth + 1, _budget=_budget)
        ])
    if "condition" in raw and isinstance(raw["condition"], dict):
        return ExprNode("condition", condition=_compile_condition(raw["condition"]))
    return ExprNode("condition", condition=_compile_condition(raw))


def _normalize_actions(actions: Any, default: Iterable[str] = ("observe",)) -> list[str]:
    if actions is None:
        raw = list(default)
    elif isinstance(actions, str):
        raw = [actions]
    elif isinstance(actions, (list, tuple, set)):
        raw = list(actions)
    else:
        raise ValueError("actions 必须是字符串或数组")
    out: list[str] = []
    for item in raw:
        name = str(item or "").strip().lower()
        name = ACTION_ALIASES.get(name, name)
        if not name:
            continue
        if name not in VALID_ACTIONS:
            raise ValueError(f"不支持的动作: {name}")
        if name not in out:
            out.append(name)
    if not out:
        out = ["observe"]
    out.sort(key=lambda item: ACTION_RANK.get(item, 0))
    return out


def _normalize_trust_entry(raw: Any, *, clock: float | None = None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("信任项必须是对象")
    if "condition" in raw and isinstance(raw["condition"], dict):
        cond_raw = copy.deepcopy(raw["condition"])
    else:
        cond_raw = {k: copy.deepcopy(raw.get(k)) for k in ("field", "op", "operator", "value", "values", "case_sensitive") if k in raw}
    cond = _compile_condition(cond_raw)
    expires_raw = raw.get("expires_at", 0)
    if expires_raw in (None, ""):
        expires_f = 0.0
    else:
        try:
            expires_f = float(expires_raw)
        except (TypeError, ValueError) as exc:
            raise ValueError("expires_at 必须是数字时间戳（0 表示永久）") from exc
        if not math.isfinite(expires_f):
            raise ValueError("expires_at 必须是有限数字时间戳")
    try:
        hits = int(raw.get("hits") or 0)
    except (TypeError, ValueError):
        hits = 0
    try:
        last_used = float(raw.get("last_used") or 0.0)
        if not math.isfinite(last_used):
            last_used = 0.0
    except (TypeError, ValueError):
        last_used = 0.0
    entry = {
        "id": str(raw.get("id") or f"tr_{uuid.uuid4().hex[:10]}"),
        "field": cond.field, "op": cond.op, "value": copy.deepcopy(cond.value),
        "note": str(raw.get("note") or "")[:200],
        "source": str(raw.get("source") or "manual")[:24],
        "expires_at": expires_f,
        "hits": max(0, hits),
        "last_used": max(0.0, last_used),
    }
    if cond.case_sensitive:
        entry["case_sensitive"] = True
    return entry


def _trust_condition(entry: dict[str, Any]) -> Condition:
    raw = {k: copy.deepcopy(entry.get(k)) for k in ("field", "op", "value", "case_sensitive") if k in entry}
    return _compile_condition(raw)


def _trust_signature(entry: dict[str, Any]) -> tuple[str, str, str, bool]:
    return (str(entry.get("field") or ""), str(entry.get("op") or ""),
            json.dumps(entry.get("value"), ensure_ascii=False, sort_keys=True),
            bool(entry.get("case_sensitive")))


def _as_flag(value: Any, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return default
        return value != 0
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y", "on", "match", "hit"):
        return True
    if text in ("0", "false", "no", "n", "off", "miss", "not_match"):
        return False
    return bool(value)


def _normalize_rule_tests(raw_tests: Any) -> list[dict[str, Any]]:
    """规范化规则自测用例：只包含事件样本与预期是否命中规则表达式。"""
    if raw_tests is None:
        return []
    if not isinstance(raw_tests, (list, tuple)):
        raise ValueError("tests 必须是数组")
    if len(raw_tests) > MAX_TESTS_PER_RULE:
        raise ValueError(f"单条规则最多 {MAX_TESTS_PER_RULE} 个自测用例")
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, raw in enumerate(raw_tests):
        if not isinstance(raw, dict):
            raise ValueError("自测用例必须是对象")
        event = raw.get("event")
        if not isinstance(event, dict):
            raise ValueError(f"第 {index + 1} 个自测用例缺少 event 对象")
        try:
            encoded = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                                 allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"第 {index + 1} 个自测用例 event 必须可序列化为 JSON") from exc
        if len(encoded.encode("utf-8")) > MAX_TEST_EVENT_BYTES:
            raise ValueError(f"自测用例 event 超过 {MAX_TEST_EVENT_BYTES} 字节上限")
        tid = str(raw.get("id") or "").strip() or f"tt_{uuid.uuid4().hex[:10]}"
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", tid):
            raise ValueError("自测用例 id 仅允许字母、数字、_ . : -，且不超过 64 字符")
        if tid in seen_ids:
            raise ValueError(f"自测用例 id 重复: {tid}")
        seen_ids.add(tid)
        out.append({
            "id": tid,
            "name": str(raw.get("name") or f"用例 {index + 1}")[:80],
            "event": copy.deepcopy(event),
            "expect_match": _as_flag(raw.get("expect_match"), True),
            "note": str(raw.get("note") or "")[:200],
        })
    return out


def _merge_trust_expiry(first: float, second: float) -> float:
    """合并同签名信任项有效期：永久（0）优先，否则取较晚到期时间。"""
    if not first or not second:
        return 0.0
    return max(first, second)


def _merge_trust_entry(previous: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    """将同签名信任项合并到先出现的条目，合并有效期与使用统计。"""
    previous["expires_at"] = _merge_trust_expiry(
        float(previous.get("expires_at") or 0.0),
        float(incoming.get("expires_at") or 0.0))
    if incoming.get("note") and not previous.get("note"):
        previous["note"] = incoming["note"]
    previous["hits"] = int(previous.get("hits") or 0) + int(incoming.get("hits") or 0)
    previous["last_used"] = max(float(previous.get("last_used") or 0.0),
                                float(incoming.get("last_used") or 0.0))
    return previous


def _dedup_trust_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_sig: dict[tuple[str, str, str, bool], dict[str, Any]] = {}
    for item in entries:
        sig = _trust_signature(item)
        if sig in by_sig:
            _merge_trust_entry(by_sig[sig], item)
        else:
            by_sig[sig] = item
    return list(by_sig.values())


def _policy_trust_entries(rule: dict[str, Any]) -> list[dict[str, Any]]:
    """仅保留影响匹配语义的信任字段，避免命中次数/备注导致策略摘要漂移。"""
    out: list[dict[str, Any]] = []
    for entry in rule.get("trust") or []:
        out.append({
            "field": entry.get("field"),
            "op": entry.get("op"),
            "value": copy.deepcopy(entry.get("value")),
            "case_sensitive": bool(entry.get("case_sensitive", False)),
            "expires_at": float(entry.get("expires_at") or 0.0),
        })
    return out


_RULE_META_FIELDS = frozenset({"created", "updated", "version", "hits", "last_hit"})
_KIND_FIELD_NAMES = frozenset({"event.kind", "kind"})


def _changed_rule_fields(before: dict[str, Any] | None,
                         after: dict[str, Any] | None) -> list[str]:
    if before is None or after is None:
        return []
    keys = (set(before) | set(after)) - _RULE_META_FIELDS
    return sorted(key for key in keys if before.get(key) != after.get(key))


def _required_kind_set(expr: ExprNode) -> frozenset[str] | None:
    """提取顶层必须满足的事件类型约束；None 表示无法预筛（需逐条求值）。

    只有根条件或 all 分支中的正向相等/集合条件才构成可安全预筛的必要条件；
    any / not 内部的约束不会被误当成必要条件。
    """
    if expr.kind == "condition" and expr.condition is not None:
        cond = expr.condition
        if cond.field not in _KIND_FIELD_NAMES:
            return None
        if cond.op in ("eq", "eq_cs"):
            return frozenset({_text(cond.value).casefold()})
        if cond.op == "in":
            vals = cond.value if isinstance(cond.value, (list, tuple, set)) else [cond.value]
            return frozenset(_text(item).casefold() for item in vals)
        return None
    if expr.kind == "all":
        required: frozenset[str] | None = None
        for child in expr.children:
            child_set = _required_kind_set(child)
            if child_set is None:
                continue
            required = child_set if required is None else (required & child_set)
        return required
    return None


def _flatten_all_conditions(expr: ExprNode) -> list[Condition]:
    if expr.kind == "condition" and expr.condition is not None:
        return [expr.condition]
    if expr.kind == "all":
        out: list[Condition] = []
        for child in expr.children:
            out.extend(_flatten_all_conditions(child))
        return out
    return []


def _contradiction_reason(expr: ExprNode) -> str:
    """检查顶层 all 约束中同一字段的必然矛盾；只报告确定的不可满足组合。"""
    conditions = _flatten_all_conditions(expr)
    if len(conditions) < 2:
        return ""
    by_field: dict[str, list[Condition]] = {}
    for cond in conditions:
        by_field.setdefault(cond.field, []).append(cond)
    for field, items in by_field.items():
        if any(c.op == "exists" for c in items) and any(c.op == "not_exists" for c in items):
            return f"字段 {field} 同时要求存在与不存在"
        positive_sets: list[set[str]] = []
        for cond in items:
            if cond.op in ("eq", "eq_cs"):
                positive_sets.append({_text(cond.value).casefold()})
            elif cond.op == "in":
                vals = cond.value if isinstance(cond.value, (list, tuple, set)) else [cond.value]
                positive_sets.append({_text(item).casefold() for item in vals})
        if len(positive_sets) >= 2:
            allowed = set(positive_sets[0])
            for item_set in positive_sets[1:]:
                allowed &= item_set
            if not allowed:
                return f"字段 {field} 的取值约束交集为空，条件无法同时满足"
        excluded: set[str] = set()
        for cond in items:
            if cond.op == "neq":
                excluded.add(_text(cond.value).casefold())
            elif cond.op == "not_in":
                vals = cond.value if isinstance(cond.value, (list, tuple, set)) else [cond.value]
                excluded.update(_text(item).casefold() for item in vals)
        if positive_sets and excluded:
            allowed = set(positive_sets[0])
            for item_set in positive_sets[1:]:
                allowed &= item_set
            if allowed and allowed <= excluded:
                return f"字段 {field} 允许的取值全部被否定条件排除"
        lower: tuple[float, bool] | None = None
        upper: tuple[float, bool] | None = None
        for cond in items:
            if cond.op in ("gt", "gte"):
                val = _num(cond.value)
                if val is None:
                    continue
                inclusive = cond.op == "gte"
                if lower is None or val > lower[0] or (val == lower[0] and not inclusive):
                    lower = (val, inclusive)
            elif cond.op in ("lt", "lte"):
                val = _num(cond.value)
                if val is None:
                    continue
                inclusive = cond.op == "lte"
                if upper is None or val < upper[0] or (val == upper[0] and not inclusive):
                    upper = (val, inclusive)
            elif cond.op == "between" and isinstance(cond.value, (list, tuple)) and len(cond.value) == 2:
                lo, hi = _num(cond.value[0]), _num(cond.value[1])
                if lo is not None and hi is not None:
                    if lo > hi:
                        return f"字段 {field} 的 between 下界大于上界"
                    if lower is None or lo > lower[0]:
                        lower = (lo, True)
                    if upper is None or hi < upper[0]:
                        upper = (hi, True)
        if lower is not None and upper is not None:
            if lower[0] > upper[0] or (lower[0] == upper[0] and not (lower[1] and upper[1])):
                return f"字段 {field} 的数值上下界无法同时满足"
    return ""


@dataclass(frozen=True)
class TemplateDef:
    id: str
    name: str
    description: str
    category: str
    danger: str
    allowed_actions: tuple[str, ...]
    default_actions: tuple[str, ...]
    default_enabled: bool
    schema: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "description": self.description,
            "category": self.category, "danger": self.danger,
            "allowed_actions": list(self.allowed_actions),
            "default_actions": list(self.default_actions),
            "default_enabled": self.default_enabled,
            "schema": dict(self.schema),
        }


TEMPLATES: dict[str, TemplateDef] = {
    "custom": TemplateDef(
        "custom", "自定义表达式", "直接编写 all/any/not 条件树，适合精细行为逻辑。",
        "自定义", "warning", VALID_ACTIONS, ("observe",), True,
        {"expression": "条件树对象（必填）"},
    ),
    "command_behavior": TemplateDef(
        "command_behavior", "命令行行为", "匹配进程路径与命令行内容，可用于脚本解释器/双扩展名等行为。",
        "进程行为", "warning", ("observe", "notify", "ask", "suspend", "terminate", "deny"),
        ("observe", "notify"), True,
        {"process": "进程路径通配符，默认 *", "command": "命令行匹配值（必填）",
         "operator": "wildcard/contains/regex，默认 wildcard", "kinds": "事件类型列表，默认 process/behavior"},
    ),
    "registry_write": TemplateDef(
        "registry_write", "注册表写入", "匹配注册表键与值名，适合启动项、服务与策略键保护。",
        "注册表", "warning", ("observe", "notify", "ask", "deny"),
        ("observe", "notify"), True,
        {"key": "注册表键通配符，默认 *", "value": "值名通配符，默认 *",
         "actions": "事件动作列表，默认 set/create/delete/modify"},
    ),
    "file_drop": TemplateDef(
        "file_drop", "文件落地", "匹配写入/创建/重命名到指定路径或扩展名的文件。",
        "文件系统", "info", ("observe", "notify", "ask", "deny"),
        ("observe",), True,
        {"path": "目标路径通配符，默认 *", "extension": "扩展名列表或单个，如 .dll 或 .exe,.scr",
         "actions": "事件动作列表，默认 create/write/rename/move"},
    ),
    "network_egress": TemplateDef(
        "network_egress", "网络外联", "匹配进程访问指定主机/端口的行为。",
        "网络", "info", ("observe", "notify", "ask", "deny"),
        ("observe", "notify"), True,
        {"process": "进程路径通配符，默认 *", "host": "远端主机/IP/域名通配符，默认 *",
         "port": "可选端口号"},
    ),
    "driver_load": TemplateDef(
        "driver_load", "驱动加载", "匹配驱动文件路径与签名者信息。",
        "驱动", "warning", ("observe", "notify", "ask", "deny"),
        ("observe", "notify"), True,
        {"path": "驱动路径通配符，默认 *.sys", "signer": "签名者通配符，默认 *",
         "imply_kind": "是否同时限定 driver/process 事件，默认 true"},
    ),
    "memory_event": TemplateDef(
        "memory_event", "内存行为", "匹配内存防护发现的进程与判定级别。",
        "内存", "warning", ("observe", "notify", "ask", "deny"),
        ("observe", "notify"), True,
        {"process": "进程路径通配符，默认 *", "verdict": "verdict 通配符，默认 *",
         "protection": "保护属性通配符，可选"},
    ),
}


# 原创 HIPS 规则包集中定义在 hips_rules，保持单一来源；默认不自动安装。
RULE_PACKS: tuple[dict[str, Any], ...] = HIPS_RULE_PACKS


def _template_expr(template_id: str, params: dict[str, Any], expression: Any) -> Any:
    tid = str(template_id or "custom").strip().lower()
    if tid not in TEMPLATES:
        raise ValueError(f"未知规则模板: {template_id}")
    p = params if isinstance(params, dict) else {}
    if tid == "custom":
        expr = expression if expression is not None else p.get("expression")
        if expr is None:
            raise ValueError("自定义模板需要 expression")
        return copy.deepcopy(expr)
    if tid == "command_behavior":
        command = p.get("command")
        if command in (None, ""):
            raise ValueError("command_behavior 需要 command 参数")
        op = str(p.get("operator") or "wildcard").strip().lower()
        op_map = {"wildcard": "wildcard", "contains": "contains", "regex": "regex",
                  "eq": "eq", "equal": "eq", "match": "wildcard"}
        op = op_map.get(op, op)
        if op not in ("wildcard", "contains", "regex", "eq", "not_wildcard", "not_contains", "not_regex"):
            raise ValueError(f"command_behavior 不支持 operator={op}")
        kinds = p.get("kinds", ["process", "behavior"])
        if isinstance(kinds, str):
            kinds = [kinds]
        process = str(p.get("process") or "*")
        return {"all": [
            {"field": "event.kind", "op": "in", "value": list(kinds)},
            {"field": "process.path", "op": "wildcard", "value": process},
            {"field": "process.cmdline", "op": op, "value": _text(command)},
        ]}
    if tid == "registry_write":
        actions = p.get("actions", ["set", "create", "setvalue", "delete", "modify"])
        if isinstance(actions, str):
            actions = [actions]
        return {"all": [
            {"field": "event.kind", "op": "eq", "value": "registry"},
            {"field": "event.action", "op": "in", "value": list(actions)},
            {"field": "registry.key", "op": "wildcard", "value": str(p.get("key") or "*")},
            {"field": "registry.value", "op": "wildcard", "value": str(p.get("value") or "*")},
        ]}
    if tid == "file_drop":
        actions = p.get("actions", ["create", "write", "rename", "move", "setvalue", "modify"])
        if isinstance(actions, str):
            actions = [actions]
        conditions: list[dict[str, Any]] = [
            {"field": "event.kind", "op": "eq", "value": "file"},
            {"field": "event.action", "op": "in", "value": list(actions)},
            {"field": "target.path", "op": "wildcard", "value": str(p.get("path") or "*")},
        ]
        ext = p.get("extension")
        if ext:
            exts = [item.strip().lower() for item in str(ext).split(",") if item.strip()]
            for index, item in enumerate(exts):
                if not item.startswith("."):
                    exts[index] = "." + item
            conditions.append({"field": "file.ext", "op": "in", "value": exts})
        return {"all": conditions}
    if tid == "network_egress":
        conditions = [
            {"field": "event.kind", "op": "eq", "value": "network"},
            {"field": "process.path", "op": "wildcard", "value": str(p.get("process") or "*")},
            {"field": "network.host", "op": "wildcard", "value": str(p.get("host") or "*")},
        ]
        if p.get("port") not in (None, ""):
            conditions.append({"field": "network.port", "op": "eq", "value": str(p.get("port"))})
        return {"all": conditions}
    if tid == "driver_load":
        conditions = [
            {"field": "target.path", "op": "wildcard", "value": str(p.get("path") or "*.sys")},
        ]
        if str(p.get("imply_kind", "true")).strip().lower() not in ("false", "0", "no", "off"):
            conditions.append({"any": [
                {"field": "event.kind", "op": "in", "value": ["driver", "process", "image", "file"]},
                {"field": "process.path", "op": "wildcard", "value": str(p.get("path") or "*.sys")},
            ]})
        signer = str(p.get("signer") or "*")
        if signer != "*":
            conditions.append({"field": "process.signer", "op": "wildcard", "value": signer})
        return {"all": conditions}
    if tid == "memory_event":
        conditions = [
            {"field": "event.kind", "op": "eq", "value": "memory"},
            {"field": "process.path", "op": "wildcard", "value": str(p.get("process") or "*")},
            {"field": "event.verdict", "op": "wildcard", "value": str(p.get("verdict") or "*")},
        ]
        if p.get("protection") not in (None, ""):
            conditions.append({"field": "memory.protection", "op": "wildcard", "value": str(p.get("protection"))})
        return {"all": conditions}
    raise ValueError(f"未知规则模板: {template_id}")


def _normalize_id(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        return f"rs_{uuid.uuid4().hex[:12]}"
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", text):
        raise ValueError("规则 id 仅允许字母、数字、_ . : -，且不超过 64 字符")
    return text


def _expression_specificity(expr: ExprNode) -> int:
    score = 0
    for cond in expr.conditions():
        val = _text(cond.value)
        wild = val.count("*") + val.count("?")
        score += 100 if wild == 0 else (30 if wild == 1 else 5)
        if cond.op in ("regex", "not_regex", "regex_cs", "not_regex_cs"):
            score += 10
        score += min(len(val), 40)
    return score


class CompiledRule:
    __slots__ = ("rule_id", "expression", "trust_conditions", "specificity", "kind_scope")

    def __init__(self, rule_id: str, expression: ExprNode,
                 trust_conditions: list[tuple[dict[str, Any], Condition]], *,
                 specificity: int = 0,
                 kind_scope: frozenset[str] | None = None) -> None:
        self.rule_id = rule_id
        self.expression = expression
        self.trust_conditions = trust_conditions
        self.specificity = specificity
        self.kind_scope = kind_scope


class BehaviorRuleStudio:
    """线程安全的行为规则存储、求值、体检与回放模拟器。"""

    def __init__(self, path: str | os.PathLike[str] | None = None,
                 *, clock: Callable[[], float] = _now) -> None:
        self._clock = clock
        self._path = Path(path) if path else None
        self._lock = threading.RLock()
        self._rules: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []
        self._compiled: dict[str, CompiledRule] = {}
        self._invalid: dict[str, str] = {}
        self._active_entries: list[tuple[str, dict[str, Any], CompiledRule]] = []
        self._kind_scope: dict[str, frozenset[str] | None] = {}
        self._candidate_cache: dict[str, list[tuple[str, dict[str, Any], CompiledRule]]] = {}
        self._expr_cache: dict[str, tuple[str, ExprNode, int, frozenset[str] | None]] = {}
        self._policy_cache: dict[bool, tuple[int, str]] = {}
        self._decisions: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._history: list[dict[str, Any]] = []
        self._next_rev = 1
        self._load_error = ""
        self._dirty = False
        self._counts = {"evaluated": 0, "matched_events": 0, "matched_rules": 0,
                        "trusted_overrides": 0, "cache_hits": 0}
        self._perf = {"candidate_skips": 0, "lint_cache_hits": 0, "lint_computes": 0}
        self._action_counts = {name: 0 for name in VALID_ACTIONS}
        self._last_match: dict[str, Any] = {}
        self._state_version = 0
        self._lint_cache: dict[str, Any] | None = None
        self._lint_cache_version = -1
        self._lint_cache_now = 0.0
        self._lint_cache_expiry: float | None = None
        self._last_purge_at = float("-inf")
        self._load()

    # ------------------------------------------------------------ 持久化
    @property
    def path(self) -> Path | None:
        return self._path

    def _load(self) -> None:
        if self._path is None or not self._path.exists():
            return
        try:
            payload = json.loads(self._path.read_text(encoding="utf-8"))
            raw_rules = payload.get("rules", []) if isinstance(payload, dict) else []
            for raw in raw_rules:
                if len(self._rules) >= MAX_RULES:
                    break
                try:
                    rule = self._normalize_rule(raw)
                except Exception as exc:  # noqa: BLE001
                    self._load_error = f"跳过无效规则: {type(exc).__name__}: {exc}"
                    continue
                if rule["id"] in self._rules:
                    continue
                self._rules[rule["id"]] = rule
                self._order.append(rule["id"])
            self._decisions = {}
            decisions = payload.get("decisions", []) if isinstance(payload, dict) else []
            if isinstance(decisions, dict):
                decision_items = list(decisions.values())
            elif isinstance(decisions, list):
                decision_items = decisions
            else:
                decision_items = []
            for item in decision_items:
                if not isinstance(item, dict):
                    continue
                rule_id = str(item.get("rule_id") or "")
                key = (rule_id, _fold(item.get("actor")), _fold(item.get("target")))
                if not rule_id or rule_id not in self._rules:
                    continue
                try:
                    expires_at = float(item.get("expires_at") or 0)
                except (TypeError, ValueError):
                    continue
                if not math.isfinite(expires_at):
                    continue
                try:
                    rule_version = int(item.get("rule_version") or 0)
                except (TypeError, ValueError):
                    rule_version = 0
                cleaned = copy.deepcopy(item)
                cleaned["rule_id"] = rule_id
                cleaned["expires_at"] = expires_at
                cleaned["rule_version"] = max(0, rule_version)
                self._decisions[key] = cleaned
            self._load_history_locked(payload)
            self._rebuild_compiled()
        except Exception as exc:  # noqa: BLE001
            self._load_error = f"规则工作台加载失败: {type(exc).__name__}: {exc}"

    def _load_history_locked(self, payload: Any) -> None:
        self._history = []
        self._next_rev = 1
        if not isinstance(payload, dict):
            return
        raw_history = payload.get("history", [])
        if not isinstance(raw_history, list):
            return
        cleaned: list[dict[str, Any]] = []
        for item in raw_history[-HISTORY_LIMIT:]:
            if not isinstance(item, dict):
                continue
            try:
                rev = int(item.get("rev") or 0)
            except (TypeError, ValueError):
                continue
            rule_id = str(item.get("rule_id") or "").strip()
            if rev <= 0 or not rule_id:
                continue
            raw_before = item.get("before")
            raw_after = item.get("after")
            if raw_before is not None and not isinstance(raw_before, dict):
                continue
            if raw_after is not None and not isinstance(raw_after, dict):
                continue
            before = raw_before if isinstance(raw_before, dict) else None
            after = raw_after if isinstance(raw_after, dict) else None
            try:
                ts = float(item.get("ts") or 0.0)
            except (TypeError, ValueError):
                ts = 0.0
            changed = item.get("changed_fields")
            cleaned.append({
                "rev": rev, "ts": ts,
                "action": str(item.get("action") or "update")[:24],
                "rule_id": rule_id,
                "rule_name": str(item.get("rule_name") or rule_id)[:160],
                "source": str(item.get("source") or "user")[:24],
                "summary": str(item.get("summary") or "")[:300],
                "changed_fields": [str(x)[:40] for x in changed[:30]] if isinstance(changed, list) else [],
                "before": copy.deepcopy(before), "after": copy.deepcopy(after),
            })
        dedup: dict[int, dict[str, Any]] = {}
        for entry in cleaned:
            dedup[entry["rev"]] = entry
        self._history = [dedup[key] for key in sorted(dedup)][-HISTORY_LIMIT:]
        try:
            saved_next = int(payload.get("history_rev") or 1)
        except (TypeError, ValueError):
            saved_next = 1
        self._next_rev = max([saved_next] + [entry["rev"] + 1 for entry in self._history] + [1])

    def save(self) -> dict[str, Any]:
        with self._lock:
            return self._save_locked()

    def _save_locked(self) -> dict[str, Any]:
        if self._path is None:
            self._dirty = False
            return {"ok": True, "saved": False, "reason": "未配置文件路径"}
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_suffix(self._path.suffix + ".tmp")
            payload = {
                "schema": SCHEMA,
                "updated_at": self._clock(),
                "rules": [copy.deepcopy(self._rules[rid]) for rid in self._order],
                "decisions": [copy.deepcopy(item) for item in self._decisions.values()],
                "history": copy.deepcopy(self._history[-HISTORY_LIMIT:]),
                "history_rev": self._next_rev,
            }
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, self._path)
            self._dirty = False
            return {"ok": True, "saved": True, "path": str(self._path), "rules": len(self._order)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "saved": False, "error": f"{type(exc).__name__}: {exc}"}

    def flush(self) -> dict[str, Any]:
        with self._lock:
            if not self._dirty:
                return {"ok": True, "saved": False, "reason": "无变更"}
            return self._save_locked()

    # ------------------------------------------------------------ 规范化与编译
    def _normalize_rule(self, raw: dict[str, Any], *, keep_stats: dict[str, Any] | None = None) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise ValueError("规则必须是对象")
        rid = _normalize_id(raw.get("id"))
        template_id = str(raw.get("template") or raw.get("template_id") or "custom").strip().lower()
        if template_id not in TEMPLATES:
            raise ValueError(f"未知规则模板: {template_id}")
        template = TEMPLATES[template_id]
        params = copy.deepcopy(raw.get("params") if isinstance(raw.get("params"), dict)
                               else raw.get("parameters") if isinstance(raw.get("parameters"), dict)
                               else {})
        expression = raw.get("expression")
        if expression is None:
            expression = _template_expr(template_id, params, None)
        else:
            expression = copy.deepcopy(expression)
            _template_expr(template_id, params, expression)  # 校验模板参数/表达式
        compile_expression(expression)
        actions_raw = raw.get("actions", raw.get("action"))
        actions = _normalize_actions(actions_raw if actions_raw is not None else template.default_actions,
                                     template.default_actions)
        disallowed = [a for a in actions if a not in template.allowed_actions]
        if disallowed:
            raise ValueError(f"模板 {template_id} 不支持动作: {', '.join(disallowed)}")
        name = str(raw.get("name") or raw.get("rule_name") or "").strip()
        if not name:
            name = f"{template.name}规则"
        if len(name) > 160:
            raise ValueError("规则名称过长")
        severity = str(raw.get("severity") or "medium").strip().lower()
        if severity not in SEVERITY_ORDER:
            severity = "medium"
        trust_raw = raw.get("trust", raw.get("trust_list", []))
        if trust_raw is None:
            trust_raw = []
        if not isinstance(trust_raw, (list, tuple)):
            raise ValueError("trust 必须是数组")
        if len(trust_raw) > MAX_TRUST_INPUT:
            raise ValueError(f"trust 输入项过多（最多 {MAX_TRUST_INPUT} 项）")
        trust = [_normalize_trust_entry(item, clock=self._clock()) for item in trust_raw]
        # 同签名去重并合并有效期与使用统计，保留首次出现的顺序与 id
        unique_trust = _dedup_trust_entries(trust)
        if len(unique_trust) > MAX_TRUST_PER_RULE:
            raise ValueError(f"单条规则最多 {MAX_TRUST_PER_RULE} 个信任项")
        created = float(raw.get("created") or self._clock())
        updated = float(raw.get("updated") or created)
        hits = int((keep_stats or {}).get("hits", raw.get("hits") or 0))
        last_hit = float((keep_stats or {}).get("last_hit", raw.get("last_hit") or 0.0))
        try:
            priority = int(raw.get("priority", 100))
        except (TypeError, ValueError):
            priority = 100
        rule = {
            "id": rid,
            "name": name,
            "description": str(raw.get("description") or "")[:1000],
            "folder": str(raw.get("folder") or "通用")[:120],
            "template": template_id,
            "params": params,
            "expression": expression,
            "actions": actions,
            "enabled": bool(raw.get("enabled", template.default_enabled)),
            "severity": severity,
            "danger": str(raw.get("danger") or template.danger).lower()
                      if str(raw.get("danger") or template.danger).lower() in DANGER_ORDER else template.danger,
            "source": str(raw.get("source") or "user")[:24],
            "priority": priority,
            "record_event": bool(raw.get("record_event", True)),
            "notify_when_blocked": bool(raw.get("notify_when_blocked", True)),
            "trust_break": bool(raw.get("trust_break", True)),
            "trust": unique_trust,
            "ask_tip": str(raw.get("ask_tip") or "")[:300],
            "tags": [str(x)[:40] for x in (raw.get("tags") or [])][:20] if isinstance(raw.get("tags"), (list, tuple)) else [],
            "tests": _normalize_rule_tests(raw.get("tests", raw.get("test_cases", []))),
            "version": int(raw.get("version") or 1),
            "created": created,
            "updated": updated,
            "hits": hits,
            "last_hit": last_hit,
        }
        return rule

    def _compile_one(self, rule: dict[str, Any]) -> CompiledRule:
        rid = str(rule.get("id") or "")
        expr_raw = rule["expression"]
        expr_sig = ""
        try:
            expr_sig = json.dumps(expr_raw, ensure_ascii=False, sort_keys=True,
                                  separators=(",", ":"))
        except (TypeError, ValueError):
            expr_sig = ""
        cached = self._expr_cache.get(rid) if expr_sig else None
        if cached is not None and cached[0] == expr_sig:
            expr, specificity, kind_scope = cached[1], cached[2], cached[3]
        else:
            expr = compile_expression(expr_raw)
            specificity = _expression_specificity(expr)
            kind_scope = _required_kind_set(expr)
            if expr_sig:
                self._expr_cache[rid] = (expr_sig, expr, specificity, kind_scope)
            else:
                self._expr_cache.pop(rid, None)
        # 信任条件始终绑定到当前规则中的条目对象，确保命中统计写入最新条目
        trust_conds: list[tuple[dict[str, Any], Condition]] = []
        for entry in rule.get("trust") or []:
            try:
                trust_conds.append((entry, _trust_condition(entry)))
            except Exception:
                continue
        return CompiledRule(rid, expr, trust_conds,
                            specificity=specificity, kind_scope=kind_scope)

    def _rebuild_compiled(self) -> None:
        compiled: dict[str, CompiledRule] = {}
        invalid: dict[str, str] = {}
        active: list[tuple[str, dict[str, Any], CompiledRule]] = []
        kind_scope: dict[str, frozenset[str] | None] = {}
        for rid in self._order:
            rule = self._rules.get(rid)
            if not rule:
                continue
            try:
                item = self._compile_one(rule)
            except Exception as exc:  # noqa: BLE001
                invalid[rid] = f"{type(exc).__name__}: {exc}"
                continue
            compiled[rid] = item
            if rule.get("enabled", True):
                active.append((rid, rule, item))
                kind_scope[rid] = item.kind_scope
        for cached_rid in list(self._expr_cache):
            if cached_rid not in self._rules:
                self._expr_cache.pop(cached_rid, None)
        self._compiled = compiled
        self._invalid = invalid
        self._active_entries = active
        self._kind_scope = kind_scope
        self._candidate_cache = {}
        self._state_version += 1
        self._lint_cache = None
        self._lint_cache_version = -1
        self._lint_cache_expiry = None

    def _touch(self) -> None:
        self._dirty = True
        try:
            if self._path is not None:
                self._save_locked()
        except Exception:
            pass

    # ------------------------------------------------------------ 修订历史
    def _record_history_locked(self, action: str, rule_id: str,
                               before: dict[str, Any] | None,
                               after: dict[str, Any] | None,
                               *, summary: str = "", source: str = "user") -> dict[str, Any]:
        rid = str(rule_id or "")
        changed = _changed_rule_fields(before, after)
        label_rule = after if isinstance(after, dict) else before if isinstance(before, dict) else {}
        entry = {
            "rev": self._next_rev,
            "ts": self._clock(),
            "action": str(action or "update")[:24],
            "rule_id": rid,
            "rule_name": str(label_rule.get("name") or rid)[:160],
            "source": str(source or "user")[:24],
            "summary": str(summary or "")[:300],
            "changed_fields": changed[:30],
            "before": copy.deepcopy(before),
            "after": copy.deepcopy(after),
        }
        self._next_rev += 1
        self._history.append(entry)
        if len(self._history) > HISTORY_LIMIT:
            self._history = self._history[-HISTORY_LIMIT:]
        return entry

    def history(self, limit: int = 50, *, include_snapshots: bool = False) -> dict[str, Any]:
        try:
            cap = max(1, min(HISTORY_LIMIT, int(limit)))
        except (TypeError, ValueError):
            cap = 50
        with self._lock:
            selected = list(reversed(self._history[-cap:]))
            entries: list[dict[str, Any]] = []
            for item in selected:
                out = {key: copy.deepcopy(item.get(key)) for key in (
                    "rev", "ts", "action", "rule_id", "rule_name", "source",
                    "summary", "changed_fields")}
                out["has_before"] = isinstance(item.get("before"), dict)
                out["has_after"] = isinstance(item.get("after"), dict)
                if include_snapshots:
                    out["before"] = copy.deepcopy(item.get("before"))
                    out["after"] = copy.deepcopy(item.get("after"))
                entries.append(out)
            return {"ok": True, "total": len(self._history),
                    "revision": max(0, self._next_rev - 1),
                    "entries": entries}

    def rollback_revision(self, rev: int) -> dict[str, Any]:
        """将某条修订对应的单规则状态恢复到该次变更之前，并记录一条新的回滚修订。"""
        try:
            target_rev = int(rev)
        except (TypeError, ValueError):
            return {"ok": False, "error": "rev 必须是整数"}
        with self._lock:
            entry = next((item for item in reversed(self._history)
                          if int(item.get("rev") or 0) == target_rev), None)
            if entry is None:
                return {"ok": False, "error": f"修订不存在: {target_rev}"}
            rid = str(entry.get("rule_id") or "")
            if not rid:
                return {"ok": False, "error": "该修订没有可回滚的规则对象"}
            current = copy.deepcopy(self._rules.get(rid))
            target = entry.get("before")
            if target is None:
                if current is None:
                    return {"ok": True, "rolled_back": target_rev, "noop": True,
                            "message": "规则当前已处于变更前状态"}
                self._rules.pop(rid, None)
                if rid in self._order:
                    self._order.remove(rid)
                for key in [k for k in self._decisions if k[0] == rid]:
                    self._decisions.pop(key, None)
                self._rebuild_compiled()
                record = self._record_history_locked(
                    "rollback", rid, current, None,
                    summary=f"回滚到修订 #{target_rev} 之前：移除规则", source="rollback")
                self._touch()
                return {"ok": True, "rolled_back": target_rev, "rev": record["rev"],
                        "restored": False, "rule": None}
            if not isinstance(target, dict):
                return {"ok": False, "error": "历史快照已损坏，无法回滚"}
            merged = copy.deepcopy(target)
            merged["id"] = rid
            try:
                if current is not None:
                    rule = self._normalize_rule(merged, keep_stats=current)
                    rule["id"] = rid
                    rule["created"] = current.get("created", rule.get("created"))
                    rule["version"] = int(current.get("version") or 1) + 1
                    rule["updated"] = self._clock()
                else:
                    rule = self._normalize_rule(merged)
                    rule["id"] = rid
                    rule["updated"] = self._clock()
                    if rid not in self._order:
                        self._order.append(rid)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"回滚快照校验失败: {type(exc).__name__}: {exc}"}
            self._rules[rid] = rule
            self._rebuild_compiled()
            record = self._record_history_locked(
                "rollback", rid, current, rule,
                summary=f"回滚到修订 #{target_rev} 之前", source="rollback")
            self._touch()
            return {"ok": True, "rolled_back": target_rev, "rev": record["rev"],
                    "restored": True, "rule": copy.deepcopy(rule)}

    # ------------------------------------------------------------ 模板与规则 CRUD
    def templates(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in TEMPLATES.values()]

    def rule_packs(self) -> dict[str, Any]:
        """返回内置原创场景规则包摘要与当前安装数量（只读）。"""
        with self._lock:
            packs: list[dict[str, Any]] = []
            for pack in RULE_PACKS:
                rules = pack.get("rules") or []
                rule_ids = [str(item.get("id") or "") for item in rules]
                installed = sum(1 for rid in rule_ids if rid in self._rules)
                packs.append({
                    "id": pack["id"],
                    "name": pack["name"],
                    "category": pack.get("category", ""),
                    "description": pack.get("description", ""),
                    "rule_count": len(rules),
                    "installed_count": installed,
                    "installed": bool(rules) and installed == len(rules),
                    "rules": [{
                        "id": item.get("id", ""),
                        "name": item.get("name", ""),
                        "description": item.get("description", ""),
                        "template": item.get("template", "custom"),
                        "severity": item.get("severity", "medium"),
                        "actions": list(item.get("actions") or []),
                        "test_count": len(item.get("tests") or []),
                        "installed": str(item.get("id") or "") in self._rules,
                    } for item in rules],
                })
            return {"ok": True, "total": len(packs), "packs": packs}

    def install_pack(self, pack_id: str, *, overwrite: bool = False,
                     save: bool = True) -> dict[str, Any]:
        """安装内置原创场景规则包；默认跳过已存在 ID，overwrite=True 时覆盖规则定义但保留信任项与命中统计。"""
        pid = str(pack_id or "").strip()
        pack = next((item for item in RULE_PACKS if item.get("id") == pid), None)
        if pack is None:
            return {"ok": False, "error": f"规则包不存在: {pack_id}"}
        with self._lock:
            rules = [copy.deepcopy(item) for item in (pack.get("rules") or [])]
            skipped_existing = 0
            if not overwrite:
                filtered: list[dict[str, Any]] = []
                for item in rules:
                    rid = str(item.get("id") or "").strip()
                    if rid and rid in self._rules:
                        skipped_existing += 1
                        continue
                    filtered.append(item)
                rules = filtered
            # merge_trust 在覆盖规则定义的同时保留已有的信任项；命中统计由 keep_stats 保留
            mode = "merge_trust" if overwrite else "keep_trust"
            res = self.import_rules({"schema": SCHEMA, "rules": rules}, mode, save=save)
            if not res.get("ok"):
                return res
            res.update({
                "pack_id": pack["id"],
                "pack_name": pack["name"],
                "skipped_existing": skipped_existing,
            })
            res.setdefault("renamed", [])
            return res

    def list_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            return [copy.deepcopy(self._rules[rid]) for rid in self._order]

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        with self._lock:
            rule = self._rules.get(str(rule_id or ""))
            return copy.deepcopy(rule) if rule else None

    def add_rule(self, payload: dict[str, Any], *, save: bool = True) -> dict[str, Any]:
        with self._lock:
            if len(self._rules) >= MAX_RULES:
                return {"ok": False, "error": f"规则数量已达上限 {MAX_RULES}"}
            try:
                rule = self._normalize_rule(payload)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            rid = rule["id"]
            if rid in self._rules:
                return {"ok": False, "error": f"规则 id 已存在: {rid}"}
            # 名称冲突只告警，不阻止（可通过 folder 区分）
            name_conflict = any(str(r.get("name")).casefold() == rule["name"].casefold()
                                for r in self._rules.values())
            _title, warning = self._check_rule_expression(rule)
            self._rules[rid] = rule
            self._order.append(rid)
            self._rebuild_compiled()
            self._record_history_locked(
                "add", rid, None, rule,
                summary=f"新增规则（模板 {rule.get('template', 'custom')}）")
            if save:
                self._touch()
            out = {"ok": True, "rule": copy.deepcopy(rule),
                   "warnings": ([warning] if warning else []) + (["存在同名规则，建议改名"] if name_conflict else [])}
            return out

    def update_rule(self, rule_id: str, patch: dict[str, Any], *, save: bool = True) -> dict[str, Any]:
        rid = str(rule_id or "")
        with self._lock:
            existing = self._rules.get(rid)
            if not existing:
                return {"ok": False, "error": f"规则不存在: {rid}"}
            merged = copy.deepcopy(existing)
            if isinstance(patch, dict):
                for key, value in patch.items():
                    if key in ("id", "created", "hits", "last_hit"):
                        continue
                    merged[key] = copy.deepcopy(value)
            merged["id"] = rid
            merged["updated"] = self._clock()
            merged["version"] = int(existing.get("version") or 1) + 1
            try:
                rule = self._normalize_rule(merged, keep_stats=existing)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            rule["id"] = rid
            rule["created"] = existing.get("created", rule["created"])
            self._rules[rid] = rule
            self._rebuild_compiled()
            changed = _changed_rule_fields(existing, rule)
            summary = ("修改字段: " + ", ".join(changed[:6])) if changed else "更新规则"
            self._record_history_locked("update", rid, existing, rule, summary=summary)
            if save:
                self._touch()
            return {"ok": True, "rule": copy.deepcopy(rule)}

    def delete_rule(self, rule_id: str, *, save: bool = True) -> dict[str, Any]:
        rid = str(rule_id or "")
        with self._lock:
            if rid not in self._rules:
                return {"ok": False, "error": f"规则不存在: {rid}"}
            before = copy.deepcopy(self._rules.get(rid))
            self._rules.pop(rid, None)
            if rid in self._order:
                self._order.remove(rid)
            for key in [k for k in self._decisions if k[0] == rid]:
                self._decisions.pop(key, None)
            self._rebuild_compiled()
            self._record_history_locked("delete", rid, before, None, summary="删除规则")
            if save:
                self._touch()
            return {"ok": True, "deleted": rid}

    def set_enabled(self, rule_id: str, enabled: bool, *, save: bool = True) -> dict[str, Any]:
        rid = str(rule_id or "")
        with self._lock:
            rule = self._rules.get(rid)
            if not rule:
                return {"ok": False, "error": f"规则不存在: {rid}"}
            before = copy.deepcopy(rule)
            rule["enabled"] = bool(enabled)
            rule["updated"] = self._clock()
            self._rebuild_compiled()
            self._record_history_locked(
                "toggle", rid, before, rule,
                summary="启用规则" if rule["enabled"] else "停用规则")
            if save:
                self._touch()
            return {"ok": True, "rule": copy.deepcopy(rule)}

    def set_rule_tests(self, rule_id: str, tests: Any, *, save: bool = True) -> dict[str, Any]:
        """替换规则的自测用例；不影响规则版本、策略摘要与运行时裁决。"""
        rid = str(rule_id or "")
        with self._lock:
            rule = self._rules.get(rid)
            if not rule:
                return {"ok": False, "error": f"规则不存在: {rid}"}
            try:
                normalized = _normalize_rule_tests(tests)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            before = copy.deepcopy(rule)
            if (rule.get("tests") or []) == normalized:
                return {"ok": True, "rule": copy.deepcopy(rule), "unchanged": True,
                        "test_count": len(normalized)}
            rule["tests"] = normalized
            rule["updated"] = self._clock()
            self._rebuild_compiled()
            self._record_history_locked(
                "update", rid, before, rule,
                summary=f"更新自测用例（{len(normalized)} 条）")
            if save:
                self._touch()
            return {"ok": True, "rule": copy.deepcopy(rule), "test_count": len(normalized)}

    # ------------------------------------------------------------ 导出 / 导入
    def export_rules(self, ids: Iterable[str] | None = None) -> dict[str, Any]:
        with self._lock:
            if isinstance(ids, str):
                wanted = [ids]
            elif ids is not None:
                wanted = [str(x) for x in ids]
            else:
                wanted = list(self._order)
            rules = [copy.deepcopy(self._rules[rid]) for rid in wanted if rid in self._rules]
            return {
                "schema": SCHEMA, "exported_at": self._clock(),
                "rules": rules,
                "templates": [t.to_dict() for t in TEMPLATES.values()],
            }

    def import_rules(self, payload: Any, mode: str = "keep_trust",
                     *, save: bool = True) -> dict[str, Any]:
        mode = str(mode or "keep_trust").strip().lower()
        if mode not in ("keep_trust", "merge_trust", "overwrite", "duplicate"):
            return {"ok": False, "error": "导入模式仅支持 keep_trust / merge_trust / overwrite / duplicate"}
        if isinstance(payload, dict):
            raw_rules = payload.get("rules", [])
        elif isinstance(payload, list):
            raw_rules = payload
        else:
            return {"ok": False, "error": "导入内容必须是规则数组或含 rules 的导出包"}
        if not isinstance(raw_rules, list):
            return {"ok": False, "error": "rules 必须是数组"}
        summary = {"added": 0, "updated": 0, "duplicated": 0, "skipped": 0,
                   "errors": [], "renamed": [], "updated_ids": []}
        with self._lock:
            for index, raw in enumerate(raw_rules):
                if len(self._rules) >= MAX_RULES:
                    summary["skipped"] += 1
                    summary["errors"].append({"index": index, "error": "规则数量已达上限"})
                    continue
                if not isinstance(raw, dict):
                    summary["skipped"] += 1
                    summary["errors"].append({"index": index, "error": "规则不是对象"})
                    continue
                raw = copy.deepcopy(raw)
                incoming_id = str(raw.get("id") or "").strip()
                incoming_name = str(raw.get("name") or raw.get("rule_name") or "").strip()
                existing_id = ""
                if incoming_id in self._rules:
                    existing_id = incoming_id
                elif incoming_name:
                    for rid in self._order:
                        if str(self._rules[rid].get("name") or "").casefold() == incoming_name.casefold():
                            existing_id = rid
                            break
                if existing_id:
                    if mode == "duplicate":
                        # 生成不冲突的新 id 与名称；副本从零开始统计，不继承原规则命中数据
                        base_name = incoming_name or str(raw.get("name") or "规则")
                        new_name = f"{base_name} (副本)"
                        n = 2
                        while any(str(r.get("name")).casefold() == new_name.casefold()
                                  for r in self._rules.values()):
                            new_name = f"{base_name} (副本 {n})"
                            n += 1
                        now = self._clock()
                        raw["id"] = f"rs_{uuid.uuid4().hex[:12]}"
                        raw["name"] = new_name
                        raw.pop("trust_list", None)
                        raw["created"] = now
                        raw["updated"] = now
                        raw["version"] = 1
                        raw["hits"] = 0
                        raw["last_hit"] = 0.0
                        for trust_key in ("trust", "trust_list"):
                            if isinstance(raw.get(trust_key), list):
                                cleaned_trust = []
                                for trust_item in raw[trust_key]:
                                    if isinstance(trust_item, dict):
                                        trust_item = copy.deepcopy(trust_item)
                                        trust_item["hits"] = 0
                                        trust_item["last_used"] = 0.0
                                    cleaned_trust.append(trust_item)
                                raw[trust_key] = cleaned_trust
                        try:
                            rule = self._normalize_rule(raw)
                        except Exception as exc:  # noqa: BLE001
                            summary["skipped"] += 1
                            summary["errors"].append({"index": index, "error": str(exc)})
                            continue
                        rule["id"] = raw["id"]
                        self._rules[rule["id"]] = rule
                        self._order.append(rule["id"])
                        self._record_history_locked(
                            "add", rule["id"], None, rule,
                            summary="导入副本", source="import")
                        summary["duplicated"] += 1
                        summary["renamed"].append(rule["id"])
                        continue
                    existing = self._rules[existing_id]
                    merged = copy.deepcopy(raw)
                    merged["id"] = existing_id
                    merged["created"] = existing.get("created", merged.get("created") or self._clock())
                    merged["updated"] = self._clock()
                    merged["version"] = int(existing.get("version") or 1) + 1
                    if (mode in ("keep_trust", "merge_trust")
                            and "tests" not in raw and "test_cases" not in raw):
                        merged["tests"] = copy.deepcopy(existing.get("tests") or [])
                    if mode in ("keep_trust", "merge_trust"):
                        existing_trust = copy.deepcopy(existing.get("trust") or [])
                        if mode == "keep_trust":
                            merged["trust"] = existing_trust
                            merged.pop("trust_list", None)
                        else:
                            incoming_trust = raw.get("trust", raw.get("trust_list", []))
                            if incoming_trust is None:
                                incoming_trust = []
                            if not isinstance(incoming_trust, (list, tuple)):
                                summary["skipped"] += 1
                                summary["errors"].append({"index": index, "error": "trust 必须是数组"})
                                continue
                            valid_incoming: list[dict[str, Any]] = []
                            for item in incoming_trust:
                                try:
                                    valid_incoming.append(_normalize_trust_entry(item, clock=self._clock()))
                                except Exception:
                                    continue
                            # 去重与有效期合并由 _normalize_rule 统一处理（永久优先、否则取较晚到期）
                            merged["trust"] = existing_trust + valid_incoming
                            merged.pop("trust_list", None)
                    try:
                        rule = self._normalize_rule(merged, keep_stats=existing)
                    except Exception as exc:  # noqa: BLE001
                        summary["skipped"] += 1
                        summary["errors"].append({"index": index, "error": str(exc)})
                        continue
                    rule["id"] = existing_id
                    self._rules[existing_id] = rule
                    self._record_history_locked(
                        "update", existing_id, existing, rule,
                        summary=f"导入更新（{mode}）", source="import")
                    summary["updated"] += 1
                    summary["updated_ids"].append(existing_id)
                    continue
                # 新规则
                incoming_id = str(raw.get("id") or "")
                if not incoming_id or incoming_id in self._rules:
                    raw["id"] = f"rs_{uuid.uuid4().hex[:12]}"
                try:
                    rule = self._normalize_rule(raw)
                except Exception as exc:  # noqa: BLE001
                    summary["skipped"] += 1
                    summary["errors"].append({"index": index, "error": str(exc)})
                    continue
                if rule["id"] in self._rules:
                    summary["skipped"] += 1
                    summary["errors"].append({"index": index, "error": "规则 id 冲突"})
                    continue
                rule["source"] = str(rule.get("source") or "imported")
                self._rules[rule["id"]] = rule
                self._order.append(rule["id"])
                self._record_history_locked(
                    "add", rule["id"], None, rule,
                    summary="导入新增", source="import")
                summary["added"] += 1
            changed_count = summary["added"] + summary["updated"] + summary["duplicated"]
            if changed_count:
                self._rebuild_compiled()
                if save:
                    self._touch()
        summary["ok"] = True
        return summary

    def preview_import(self, payload: Any, mode: str = "keep_trust") -> dict[str, Any]:
        """在隔离副本上模拟导入并返回变更预览、体检结果与策略摘要，不修改当前规则。"""
        mode = str(mode or "keep_trust").strip().lower()
        if mode not in ("keep_trust", "merge_trust", "overwrite", "duplicate"):
            return {"ok": False, "dry_run": True,
                    "error": "导入模式仅支持 keep_trust / merge_trust / overwrite / duplicate"}
        with self._lock:
            before_hash = self.policy_hash()
            clone = BehaviorRuleStudio(None, clock=self._clock)
            clone._rules = copy.deepcopy(self._rules)
            clone._order = list(self._order)
            clone._decisions = copy.deepcopy(self._decisions)
            clone._history = []
            clone._next_rev = self._next_rev
            clone._rebuild_compiled()
            try:
                res = clone.import_rules(copy.deepcopy(payload), mode, save=False)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "dry_run": True,
                        "error": f"{type(exc).__name__}: {exc}"}
            if not res.get("ok"):
                return {**res, "dry_run": True}
            old_rules = self._rules
            renamed = set(res.get("renamed") or [])
            updated_ids = set(res.get("updated_ids") or [])
            changes: list[dict[str, Any]] = []
            for rid in clone._order:
                after = clone._rules.get(rid)
                if after is None:
                    continue
                before = old_rules.get(rid)
                if before is None:
                    changes.append({
                        "action": "duplicated" if rid in renamed else "added",
                        "rule_id": rid, "rule_name": after.get("name", ""),
                        "changed_fields": [], "actions": list(after.get("actions") or []),
                    })
                elif rid in updated_ids:
                    changes.append({
                        "action": "updated",
                        "rule_id": rid, "rule_name": after.get("name", ""),
                        "changed_fields": _changed_rule_fields(before, after),
                        "actions": list(after.get("actions") or []),
                    })
            lint_result = clone.lint()
            after_hash = clone.policy_hash()
            out = dict(res)
            out.update({
                "dry_run": True,
                "changes": changes,
                "lint": {
                    "counts": copy.deepcopy(lint_result.get("counts") or {}),
                    "findings": copy.deepcopy(lint_result.get("findings") or [])[:30],
                },
                "policy_hash_before": before_hash,
                "policy_hash_after": after_hash,
                "policy_changed": before_hash != after_hash,
            })
            return out

    # ------------------------------------------------------------ 匹配与裁决
    def _actor_target(self, event: dict[str, Any],
                      field_cache: dict[str, Any] | None = None) -> tuple[str, str]:
        actor = _text(_resolve_cached(event, "process.path", field_cache)
                      or _resolve_cached(event, "process.name", field_cache))
        target = _text(_resolve_cached(event, "target.path", field_cache) or event.get("path") or "")
        if not actor:
            actor = _text(event.get("process_name") or "")
        return actor, target

    def _decision_key(self, rule_id: str, event: dict[str, Any],
                      field_cache: dict[str, Any] | None = None) -> tuple[str, str, str]:
        actor, target = self._actor_target(event, field_cache)
        return (rule_id, _fold(actor), _fold(target))

    def _decision_invalid_locked(self, item: dict[str, Any], now: float) -> bool:
        try:
            expires_at = float(item.get("expires_at") or 0)
        except (TypeError, ValueError):
            return True
        if not math.isfinite(expires_at) or expires_at <= now:
            return True
        rid = str(item.get("rule_id") or "")
        rule = self._rules.get(rid)
        if rule is None:
            return True
        try:
            stored_version = int(item.get("rule_version") or 0)
        except (TypeError, ValueError):
            return True
        return stored_version != int(rule.get("version") or 1)

    def _purge_expired_locked(self, *, force: bool = False) -> None:
        now = self._clock()
        if (not force and now >= self._last_purge_at
                and (now - self._last_purge_at) < DECISION_PURGE_INTERVAL_S):
            return
        self._last_purge_at = now
        expired = [key for key, item in self._decisions.items()
                   if self._decision_invalid_locked(item, now)]
        for key in expired:
            self._decisions.pop(key, None)

    def _cached_decision(self, rule_id: str, event: dict[str, Any],
                         field_cache: dict[str, Any] | None = None,
                         *, cleanup: bool = True) -> dict[str, Any] | None:
        key = self._decision_key(rule_id, event, field_cache)
        item = self._decisions.get(key)
        if not item:
            return None
        if self._decision_invalid_locked(item, self._clock()):
            if cleanup:
                self._decisions.pop(key, None)
            return None
        return item

    def _match_trust_locked(self, compiled: CompiledRule, event: dict[str, Any],
                            *, mutate: bool,
                            field_cache: dict[str, Any] | None = None) -> dict[str, Any] | None:
        now = self._clock()
        for entry, cond in compiled.trust_conditions:
            expires = float(entry.get("expires_at") or 0)
            if expires and expires <= now:
                continue
            passed, _ = cond.evaluate(event, cache=field_cache)
            if not passed:
                continue
            if mutate:
                entry["hits"] = int(entry.get("hits") or 0) + 1
                entry["last_used"] = now
                self._dirty = True
            return entry
        return None

    def _candidates_for_event_locked(self, event: dict[str, Any]) -> list[tuple[str, dict[str, Any], CompiledRule]]:
        """按事件类型返回候选启用规则（按原规则顺序），结果按类型缓存。"""
        if "event.kind" in event:
            # 极端自定义事件同时携带点号键时，直接走完整启用规则列表以保证语义一致
            return self._active_entries
        kind_key = _text(resolve_field(event, "event.kind")).casefold()
        cached = self._candidate_cache.get(kind_key)
        if cached is not None:
            # 命中后移到末尾，按 LRU 淘汰而不是清空全部已缓存事件类型
            self._candidate_cache.pop(kind_key)
            self._candidate_cache[kind_key] = cached
            return cached
        entries: list[tuple[str, dict[str, Any], CompiledRule]] = []
        for item in self._active_entries:
            scope = item[2].kind_scope
            if scope is None or kind_key in scope:
                entries.append(item)
        while len(self._candidate_cache) >= MAX_CANDIDATE_KINDS:
            oldest = next(iter(self._candidate_cache))
            self._candidate_cache.pop(oldest, None)
        self._candidate_cache[kind_key] = entries
        return entries

    @staticmethod
    def _compose_actions(matches: list[dict[str, Any]]) -> tuple[list[str], str]:
        actions: set[str] = set()
        for match in matches:
            actions.update(match.get("actions") or [])
        ordered = sorted(actions, key=lambda name: ACTION_RANK.get(name, 0))
        final = ordered[-1] if ordered else ""
        return ordered, final

    @staticmethod
    def _severity_of(matches: list[dict[str, Any]]) -> str:
        best = "info"
        for match in matches:
            sev = str(match.get("severity") or "info")
            if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(best, 0):
                best = sev
        return best

    def evaluate_event(self, event: dict[str, Any], *, trace: bool = False,
                       mutate: bool = True) -> dict[str, Any]:
        if not isinstance(event, dict):
            return {"matched": False, "matches": [], "actions": [], "final_action": "",
                    "trust_overrides": [], "record": False, "severity": "info", "score": 0.0}
        with self._lock:
            if mutate:
                self._purge_expired_locked()
            matches: list[dict[str, Any]] = []
            trust_overrides: list[dict[str, Any]] = []
            cache_hits = 0
            field_cache: dict[str, Any] = {}
            candidates = self._candidates_for_event_locked(event)
            skipped = len(self._active_entries) - len(candidates)
            if skipped > 0:
                self._perf["candidate_skips"] += skipped
            for rid, rule, compiled in candidates:
                passed, expr_trace = compiled.expression.evaluate(event, trace=trace, cache=field_cache)
                if not passed:
                    continue
                trust_entry = self._match_trust_locked(
                    compiled, event, mutate=mutate, field_cache=field_cache)
                if trust_entry is not None and rule.get("trust_break", True):
                    trust_overrides.append({
                        "rule_id": rid, "rule_name": rule.get("name", ""),
                        "trust_id": trust_entry.get("id", ""),
                        "trust_value": trust_entry.get("value"),
                        "reason": "scoped_trust",
                    })
                    continue
                cached = self._cached_decision(rid, event, field_cache, cleanup=mutate)
                if cached is not None:
                    cache_hits += 1
                    choice = str(cached.get("choice") or "").lower()
                    if choice == "allow":
                        trust_overrides.append({
                            "rule_id": rid, "rule_name": rule.get("name", ""),
                            "trust_id": "cache", "trust_value": choice,
                            "reason": "cached_allow",
                        })
                        continue
                    actions = list(rule.get("actions") or ["observe"])
                    if choice == "deny" and "deny" not in actions:
                        actions.append("deny")
                        actions.sort(key=lambda name: ACTION_RANK.get(name, 0))
                else:
                    actions = list(rule.get("actions") or ["observe"])
                trusted_soft = trust_entry is not None and not rule.get("trust_break", True)
                if trusted_soft:
                    # 弱例外：规则仍可见，但只保留观察/通知，不升级为处置。
                    actions = [a for a in actions if a in ("observe", "notify")] or ["observe"]
                match = {
                    "rule_id": rid,
                    "rule_name": rule.get("name", ""),
                    "folder": rule.get("folder", ""),
                    "severity": rule.get("severity", "medium"),
                    "actions": actions,
                    "record_event": bool(rule.get("record_event", True)),
                    "trusted": bool(trusted_soft),
                    "trust_reason": "soft_trust" if trusted_soft else "",
                    "rule": copy.deepcopy(rule) if trace else None,
                }
                if trace:
                    match["trace"] = expr_trace
                matches.append(match)
            matches.sort(key=lambda m: (
                -int((self._rules.get(m["rule_id"]) or {}).get("priority", 100)),
                -self._specificity(m["rule_id"]),
                m["rule_id"],
            ))
            actions, final_action = self._compose_actions(matches)
            severity = self._severity_of(matches)
            record = any(m.get("record_event") for m in matches) if matches else False
            result: dict[str, Any] = {
                "matched": bool(matches),
                "matches": matches,
                "trust_overrides": trust_overrides,
                "actions": actions,
                "final_action": final_action,
                "action_rank": ACTION_RANK.get(final_action, -1) if final_action else -1,
                "record": bool(record),
                "notify": ("notify" in actions) or (
                    bool(matches) and final_action in TERMINAL_ACTIONS
                    and any(bool((self._rules.get(m["rule_id"]) or {}).get("notify_when_blocked", True))
                            for m in matches)
                ),
                "severity": severity,
                "score": ACTION_SCORE.get(final_action, 0.0),
                "verdict": ("malicious" if final_action in ("deny", "terminate")
                            else "suspicious" if final_action in ("ask", "suspend")
                            else "info"),
                "cache_hits": cache_hits,
                "event": {"kind": event.get("kind", ""), "action": event.get("action", ""),
                          "path": event.get("path", "")},
            }
            if mutate:
                self._counts["evaluated"] += 1
                if trust_overrides:
                    self._counts["trusted_overrides"] += len(trust_overrides)
                    self._dirty = True
                if cache_hits:
                    self._counts["cache_hits"] += cache_hits
                if matches:
                    self._counts["matched_events"] += 1
                    self._counts["matched_rules"] += len(matches)
                    for name in actions:
                        if name in self._action_counts:
                            self._action_counts[name] += 1
                    now = self._clock()
                    for match in matches:
                        rule = self._rules.get(match["rule_id"])
                        if rule is not None:
                            rule["hits"] = int(rule.get("hits") or 0) + 1
                            rule["last_hit"] = now
                    self._last_match = {
                        "time": now, "event": result["event"],
                        "matched_rules": [m["rule_id"] for m in matches],
                        "final_action": final_action, "severity": severity,
                        "trust_overrides": trust_overrides,
                    }
                    self._dirty = True
            result["rule_ids"] = [m["rule_id"] for m in matches]
            result["rule_names"] = [m["rule_name"] for m in matches]
            result["trusted_rule_ids"] = [t.get("rule_id") for t in trust_overrides]
            return result

    def _specificity(self, rule_id: str) -> int:
        compiled = self._compiled.get(rule_id)
        return compiled.specificity if compiled is not None else 0

    def explain_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """返回所有启用规则的逐条件轨迹，不修改命中统计/缓存/信任计数。"""
        if not isinstance(event, dict):
            return {"ok": False, "error": "event 必须是对象"}
        with self._lock:
            rules_out: list[dict[str, Any]] = []
            field_cache: dict[str, Any] = {}
            for rid in self._order:
                rule = self._rules.get(rid)
                compiled = self._compiled.get(rid)
                if not rule or not compiled:
                    continue
                passed, expr_trace = compiled.expression.evaluate(event, trace=True, cache=field_cache)
                trust_entry = None
                if passed:
                    trust_entry = self._match_trust_locked(
                        compiled, event, mutate=False, field_cache=field_cache)
                cached = (self._cached_decision(rid, event, field_cache, cleanup=False)
                          if passed else None)
                status = "matched"
                if not passed:
                    status = "not_matched"
                elif trust_entry is not None and rule.get("trust_break", True):
                    status = "trusted_override"
                elif cached is not None:
                    status = f"cached_{cached.get('choice', 'unknown')}"
                elif not rule.get("enabled", True):
                    status = "disabled"
                rules_out.append({
                    "rule_id": rid, "rule_name": rule.get("name", ""),
                    "enabled": bool(rule.get("enabled", True)),
                    "matched": bool(passed), "status": status if rule.get("enabled", True) else "disabled",
                    "trust_match": ({"id": trust_entry.get("id"), "value": trust_entry.get("value")}
                                    if trust_entry else None),
                    "cached_decision": copy.deepcopy(cached) if cached else None,
                    "expression_trace": expr_trace,
                    "actions": list(rule.get("actions") or []),
                })
            evaluation = self.evaluate_event(event, trace=True, mutate=False)
            evaluation["ok"] = True
            evaluation["explain"] = rules_out
            return evaluation

    # ------------------------------------------------------------ 人工裁决缓存与学习型信任
    def remember_choice(self, rule_id: str, event: dict[str, Any], choice: str,
                        ttl_s: float = 900.0, *, add_trust: bool = False,
                        note: str = "") -> dict[str, Any]:
        rid = str(rule_id or "")
        if not isinstance(event, dict):
            return {"ok": False, "error": "event 必须是对象"}
        choice = str(choice or "").strip().lower()
        if choice not in ("allow", "deny"):
            return {"ok": False, "error": "choice 仅支持 allow / deny"}
        try:
            ttl_value = float(ttl_s)
            ttl = 900.0 if not math.isfinite(ttl_value) else max(1.0, min(86400.0, ttl_value))
        except (TypeError, ValueError):
            ttl = 900.0
        with self._lock:
            rule = self._rules.get(rid)
            if rule is None:
                return {"ok": False, "error": f"规则不存在: {rid}"}
            self._purge_expired_locked(force=True)
            actor, target = self._actor_target(event)
            key = self._decision_key(rid, event)
            now = self._clock()
            item = {"rule_id": rid, "actor": actor, "target": target,
                    "choice": choice, "created": now, "expires_at": now + ttl,
                    "rule_version": int(rule.get("version") or 1),
                    "note": str(note or "")[:200]}
            self._decisions[key] = item
            trust_entry = None
            trust_warning = ""
            trust_changed = False
            trust_refreshed = False
            before_rule: dict[str, Any] | None = None
            trust_summary = ""
            if add_trust:
                learned_value = actor or target
                if not learned_value:
                    trust_warning = "事件缺少可用于学习例外的进程/目标标识"
                else:
                    trust = rule.setdefault("trust", [])
                    before_rule = copy.deepcopy(rule)
                    raw_entry = {
                        "field": "process.path" if actor else "target.path",
                        "op": "eq",
                        "value": learned_value,
                        "note": note or "remembered trust",
                        "source": "learned",
                        "expires_at": 0.0,
                    }
                    entry = _normalize_trust_entry(raw_entry, clock=now)
                    sig = _trust_signature(entry)
                    existing = next((item2 for item2 in trust
                                     if _trust_signature(item2) == sig), None)
                    if existing is not None:
                        trust_entry = existing
                        old_expires = float(existing.get("expires_at") or 0.0)
                        if old_expires and old_expires <= now:
                            # 同签名的旧学习信任已过期：刷新为永久，避免无效“假添加”
                            existing["expires_at"] = 0.0
                            trust_changed = True
                            trust_refreshed = True
                            trust_summary = "记住裁决并刷新作用域信任"
                    elif len(trust) < MAX_TRUST_PER_RULE:
                        trust.append(entry)
                        trust_entry = entry
                        trust_changed = True
                        trust_summary = "记住裁决并添加作用域信任"
                    else:
                        trust_warning = f"单条规则最多 {MAX_TRUST_PER_RULE} 个信任项，未添加信任"
                    if trust_changed:
                        rule["updated"] = now
                        self._rebuild_compiled()
                        self._record_history_locked(
                            "update", rid, before_rule, rule,
                            summary=trust_summary)
            self._dirty = True
            self._touch()
            out: dict[str, Any] = {
                "ok": True, "decision": copy.deepcopy(item),
                "trust_entry": copy.deepcopy(trust_entry) if trust_entry else None,
            }
            if trust_warning:
                out["trust_warning"] = trust_warning
            if trust_refreshed:
                out["refreshed"] = True
            return out

    def remember_trust(self, rule_id: str, event: dict[str, Any], ttl_s: float = 0.0,
                       *, field: str | None = None, note: str = "") -> dict[str, Any]:
        rid = str(rule_id or "")
        if not isinstance(event, dict):
            return {"ok": False, "error": "event 必须是对象"}
        with self._lock:
            rule = self._rules.get(rid)
            if not rule:
                return {"ok": False, "error": f"规则不存在: {rid}"}
            actor, target = self._actor_target(event)
            if field:
                value = _text(resolve_field(event, field))
                chosen_field = field
            elif actor:
                value = actor
                chosen_field = "process.path"
            elif target:
                value = target
                chosen_field = "target.path"
            else:
                return {"ok": False, "error": "事件缺少可用于学习例外的进程/目标标识"}
            if not value:
                return {"ok": False, "error": "学习例外值为空"}
            expires = 0.0
            try:
                ttl_val = float(ttl_s or 0)
            except (TypeError, ValueError):
                return {"ok": False, "error": "ttl_s 必须是数字"}
            if not math.isfinite(ttl_val):
                return {"ok": False, "error": "ttl_s 必须是有限数字"}
            now = self._clock()
            if ttl_val > 0:
                expires = now + max(10.0, ttl_val)
            raw = {"field": chosen_field, "op": "eq", "value": value,
                   "note": note or "learned exception", "source": "learned",
                   "expires_at": expires}
            entry = _normalize_trust_entry(raw, clock=now)
            trust = rule.setdefault("trust", [])
            sig = _trust_signature(entry)
            existing = next((item2 for item2 in trust
                             if _trust_signature(item2) == sig), None)
            if existing is not None:
                old_expires = float(existing.get("expires_at") or 0.0)
                new_expires = _merge_trust_expiry(old_expires, expires)
                note_changed = bool(note) and str(note)[:200] != str(existing.get("note") or "")
                if new_expires == old_expires and not note_changed:
                    return {"ok": True, "entry": copy.deepcopy(existing),
                            "deduplicated": True}
                before = copy.deepcopy(rule)
                existing["expires_at"] = new_expires
                if note_changed:
                    existing["note"] = str(note)[:200]
                rule["updated"] = now
                self._rebuild_compiled()
                self._record_history_locked(
                    "update", rid, before, rule, summary="刷新作用域信任有效期")
                self._touch()
                return {"ok": True, "entry": copy.deepcopy(existing),
                        "deduplicated": True, "refreshed": True}
            if len(trust) >= MAX_TRUST_PER_RULE:
                return {"ok": False, "error": f"单条规则最多 {MAX_TRUST_PER_RULE} 个信任项"}
            before = copy.deepcopy(rule)
            trust.append(entry)
            rule["updated"] = now
            self._rebuild_compiled()
            self._record_history_locked(
                "update", rid, before, rule, summary="添加作用域信任")
            self._touch()
            return {"ok": True, "entry": copy.deepcopy(entry)}

    def remove_trust(self, rule_id: str, trust_id: str) -> dict[str, Any]:
        with self._lock:
            rid = str(rule_id or "")
            rule = self._rules.get(rid)
            if not rule:
                return {"ok": False, "error": "规则不存在"}
            before_count = len(rule.get("trust") or [])
            before = copy.deepcopy(rule)
            rule["trust"] = [item for item in (rule.get("trust") or []) if item.get("id") != trust_id]
            if len(rule["trust"]) == before_count:
                return {"ok": False, "error": "信任项不存在"}
            rule["updated"] = self._clock()
            self._rebuild_compiled()
            self._record_history_locked(
                "update", rid, before, rule, summary="移除作用域信任")
            self._touch()
            return {"ok": True, "removed": trust_id}

    def clear_decisions(self) -> dict[str, Any]:
        with self._lock:
            count = len(self._decisions)
            self._decisions.clear()
            self._touch()
            return {"ok": True, "cleared": count}

    # ------------------------------------------------------------ 静态体检
    def _check_rule_expression(self, rule: dict[str, Any]) -> tuple[bool, str]:
        try:
            compile_expression(rule.get("expression"))
            return True, ""
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)

    def _lint_cache_valid_locked(self, now: float) -> bool:
        return (self._lint_cache is not None
                and self._lint_cache_version == self._state_version
                and now >= self._lint_cache_now
                and (self._lint_cache_expiry is None or now < self._lint_cache_expiry))

    def lint(self) -> dict[str, Any]:
        with self._lock:
            now = self._clock()
            if self._lint_cache_valid_locked(now):
                self._perf["lint_cache_hits"] += 1
                return copy.deepcopy(self._lint_cache)
            findings: list[dict[str, Any]] = []
            rules = [self._rules[rid] for rid in self._order]
            next_expiry: float | None = None

            def add(rule: dict[str, Any] | None, severity: str, code: str, message: str,
                    suggestion: str = "") -> None:
                findings.append({
                    "rule_id": rule.get("id", "") if rule else "",
                    "rule_name": rule.get("name", "") if rule else "",
                    "severity": severity, "code": code,
                    "message": message, "suggestion": suggestion,
                })

            if self._load_error:
                add(None, "error", "load_error", self._load_error, "检查规则文件格式后重新导入")
            for rid, err in self._invalid.items():
                rule = self._rules.get(rid) or {"id": rid, "name": rid}
                add(rule, "error", "invalid_rule", f"规则无法编译: {err}", "修正表达式或重新导入")
            seen_expr: dict[str, dict[str, Any]] = {}
            seen_same_expr: dict[str, dict[str, Any]] = {}
            for rule in rules:
                rid = rule["id"]
                if rid in self._invalid:
                    continue
                compiled = self._compiled.get(rid)
                if compiled is None:
                    continue
                actions = list(rule.get("actions") or [])
                destructive = [a for a in actions if a in DESTRUCTIVE_ACTIONS]
                conditions = compiled.expression.conditions()
                if not conditions:
                    add(rule, "error", "empty_expression", "规则没有任何有效条件", "至少添加一个条件")
                else:
                    reason = _contradiction_reason(compiled.expression)
                    if not reason:
                        kind_scope = _required_kind_set(compiled.expression)
                        if kind_scope is not None and not kind_scope:
                            reason = "事件类型约束交集为空，规则不会命中任何事件"
                    if reason:
                        add(rule, "warning", "contradictory_condition", reason,
                            "移除互相矛盾的条件之一，或改用 any 分支表达可选条件")
                # 宽泛通配符
                for cond in conditions:
                    value = _text(cond.value)
                    if cond.op in ("wildcard", "not_wildcard", "wildcard_cs", "not_wildcard_cs"):
                        broad = value.strip().lower() in (
                            "*", "**", "*.*", "*.exe", "*.dll", "*.sys", "*.bat", "*.cmd",
                            "*.ps1", "*.vbs", "*.js", "*.scr", "*\\*", "c:\\*", "c:\\\\*",
                        )
                        if broad:
                            sev = "warning" if destructive else "info"
                            add(rule, sev, "broad_wildcard",
                                f"条件 {cond.field} 使用过于宽泛的通配符「{value}」",
                                "补充进程名/目录/扩展名白名单或增加作用域条件")
                    if cond.op in ("regex", "not_regex", "regex_cs", "not_regex_cs"):
                        pat = _text(cond.value)
                        if len(pat) > 256 or ".*.*" in pat or re.search(r"\([^)]*[+*][^)]*\)[+*+]", pat):
                            add(rule, "warning", "complex_regex",
                                f"条件 {cond.field} 的正则表达式可能过宽或回溯代价高",
                                "收窄正则范围，优先使用通配符或固定前缀")
                    if cond.field not in KNOWN_FIELDS and "." in cond.field:
                        add(rule, "info", "unknown_field",
                            f"条件字段 {cond.field} 不在内置字段表中",
                            "确认事件中确实存在该字段，或使用点号嵌套路径")
                if destructive and not (rule.get("trust") or []):
                    add(rule, "warning", "danger_without_trust",
                        "规则包含阻断/结束/挂起动作，但没有配置作用域例外",
                        "添加信任项或先以 observe/notify 试运行")
                if destructive and not (rule.get("tests") or []):
                    add(rule, "info", "untested_rule",
                        "规则包含阻断/结束/挂起动作，但还没有配置自测用例",
                        "添加至少一个应命中与一个不应命中的事件样例，运行规则自测回归")
                if rule.get("trust_break") is False and rule.get("trust"):
                    add(rule, "info", "soft_trust",
                        "信任项仅降低动作强度，不会跳过规则匹配（trust_break=false）",
                        "如需完全跳过，请将 trust_break 设为 true")
                # 重复/过期/重复信任项
                seen_trust: dict[tuple[str, str, str, bool], int] = {}
                for entry in rule.get("trust") or []:
                    sig = _trust_signature(entry)
                    seen_trust[sig] = seen_trust.get(sig, 0) + 1
                    expires = float(entry.get("expires_at") or 0)
                    if expires and expires > now and (next_expiry is None or expires < next_expiry):
                        next_expiry = expires
                    if expires and expires <= now:
                        add(rule, "info", "expired_trust",
                            f"信任项 {entry.get('id')} 已过期，不再生效",
                            "删除过期项或更新过期时间")
                for sig, count in seen_trust.items():
                    if count > 1:
                        add(rule, "info", "duplicate_trust", f"存在 {count} 个重复信任项",
                            "保留一个即可")
                # 表达式 + 动作签名重复/冲突
                sig_json = json.dumps(rule.get("expression"), ensure_ascii=False, sort_keys=True)
                expr_sig = hashlib.sha256(sig_json.encode("utf-8")).hexdigest()
                if expr_sig in seen_same_expr:
                    other_same = seen_same_expr[expr_sig]
                    other_actions = sorted(str(a) for a in (other_same.get("actions") or []))
                    if other_actions != sorted(str(a) for a in actions):
                        sev = "warning" if other_same.get("enabled", True) and rule.get("enabled", True) else "info"
                        add(rule, sev, "conflicting_rule",
                            f"与规则「{other_same.get('name')}」条件相同但动作不同；同时命中时动作会合并取更强处置",
                            "合并为一条规则，或调整作用域条件/优先级避免动作意外叠加")
                else:
                    seen_same_expr[expr_sig] = rule
                sig_actions = tuple(actions)
                full_sig = hashlib.sha256(
                    (sig_json + "|" + ",".join(sig_actions) + "|" + str(rule.get("trust_break"))).encode("utf-8")
                ).hexdigest()
                if full_sig in seen_expr:
                    other = seen_expr[full_sig]
                    sev = "warning" if other.get("enabled", True) and rule.get("enabled", True) else "info"
                    add(rule, sev, "duplicate_rule",
                        f"与规则「{other.get('name')}」表达式与动作完全相同",
                        "删除重复规则，或合并作用域例外")
                else:
                    seen_expr[full_sig] = rule
            # 简单遮蔽检测：同字段全量通配 + 更高/相同动作优先级会遮蔽同类更窄规则
            for broad in rules:
                if broad["id"] in self._invalid or not broad.get("enabled", True):
                    continue
                bcomp = self._compiled.get(broad["id"])
                if bcomp is None:
                    continue
                bconds = bcomp.expression.conditions()
                if len(bconds) != 1:
                    continue
                bcond = bconds[0]
                bval = _text(bcond.value).strip().lower()
                if not (bcond.op in ("wildcard", "wildcard_cs") and bval in ("*", "**", "*\\*")):
                    continue
                brank = max([ACTION_RANK.get(a, 0) for a in broad.get("actions") or ["observe"]] or [0])
                for narrow in rules:
                    if narrow["id"] == broad["id"] or narrow["id"] in self._invalid:
                        continue
                    if not narrow.get("enabled", True):
                        continue
                    ncomp = self._compiled.get(narrow["id"])
                    if ncomp is None:
                        continue
                    nconds = ncomp.expression.conditions()
                    if not nconds or not all(c.field == bcond.field for c in nconds):
                        continue
                    nrank = max([ACTION_RANK.get(a, 0) for a in narrow.get("actions") or ["observe"]] or [0])
                    if broad.get("folder") == narrow.get("folder") and nrank <= brank:
                        add(narrow, "warning", "shadowed_rule",
                            f"可能被更宽规则「{broad.get('name')}」遮蔽（同字段全量通配）",
                            "提高窄规则优先级、给宽规则增加作用域条件或排除例外")
            counts = {"error": 0, "warning": 0, "info": 0}
            for item in findings:
                counts[item["severity"]] = counts.get(item["severity"], 0) + 1
            result = {"ok": not counts["error"], "rules": len(rules),
                      "findings": findings, "counts": counts}
            self._perf["lint_computes"] += 1
            self._lint_cache = copy.deepcopy(result)
            self._lint_cache_version = self._state_version
            self._lint_cache_now = now
            self._lint_cache_expiry = next_expiry
            return result

    # ------------------------------------------------------------ 规则自测回归
    def run_rule_tests(self, rule_id: str | None = None) -> dict[str, Any]:
        """只读运行规则自测用例：仅验证规则表达式是否按预期命中，不修改统计/缓存/信任。"""
        target = str(rule_id or "").strip()
        with self._lock:
            if target:
                if target not in self._rules:
                    return {"ok": False, "error": f"规则不存在: {target}"}
                selected_ids = [target]
            else:
                selected_ids = list(self._order)
            selected: list[tuple[str, dict[str, Any], list[dict[str, Any]]]] = []
            for rid in selected_ids:
                rule = self._rules[rid]
                tests = rule.get("tests") or []
                if tests:
                    selected.append((rid, rule, tests))
            total_cases = sum(len(tests) for _, _, tests in selected)
            if total_cases > MAX_TEST_RUN_CASES:
                return {"ok": False,
                        "error": f"自测用例总数 {total_cases} 超过单次上限 {MAX_TEST_RUN_CASES}，请指定单条规则运行"}
            total = 0
            passed_total = 0
            rule_results: list[dict[str, Any]] = []
            for rid, rule, tests in selected:
                compiled = self._compiled.get(rid)
                failures: list[dict[str, Any]] = []
                rule_passed = 0
                for test in tests:
                    total += 1
                    test_id = str(test.get("id") or "")
                    test_name = str(test.get("name") or test_id)
                    expected = bool(test.get("expect_match", True))
                    if compiled is None:
                        failures.append({
                            "test_id": test_id, "test_name": test_name,
                            "expected_match": expected, "actual_matched": None,
                            "note": str(test.get("note") or ""),
                            "error": self._invalid.get(rid, "规则无法编译"),
                        })
                        continue
                    try:
                        matched, _ = compiled.expression.evaluate(
                            test.get("event") or {}, trace=False, cache={})
                        actual = bool(matched)
                        ok = actual == expected
                    except Exception as exc:  # noqa: BLE001
                        failures.append({
                            "test_id": test_id, "test_name": test_name,
                            "expected_match": expected, "actual_matched": None,
                            "note": str(test.get("note") or ""),
                            "error": f"{type(exc).__name__}: {exc}",
                        })
                        continue
                    if ok:
                        rule_passed += 1
                        passed_total += 1
                    else:
                        failures.append({
                            "test_id": test_id, "test_name": test_name,
                            "expected_match": expected, "actual_matched": actual,
                            "note": str(test.get("note") or ""),
                        })
                rule_results.append({
                    "rule_id": rid,
                    "rule_name": str(rule.get("name") or rid),
                    "enabled": bool(rule.get("enabled", True)),
                    "total": len(tests),
                    "passed": rule_passed,
                    "failed": len(tests) - rule_passed,
                    "failures": failures,
                })
            failed_total = total - passed_total
            return {
                "ok": True,
                "all_passed": failed_total == 0,
                "rules_checked": len(selected_ids),
                "rules_with_tests": len(selected),
                "total": total,
                "passed": passed_total,
                "failed": failed_total,
                "rule_results": rule_results,
            }

    # ------------------------------------------------------------ 回放模拟
    def simulate(self, events: Iterable[dict[str, Any]]) -> dict[str, Any]:
        if isinstance(events, dict):
            return {"ok": False, "error": "events 必须是事件数组"}
        if not isinstance(events, (list, tuple)):
            try:
                events = list(events)
            except TypeError:
                return {"ok": False, "error": "events 必须是数组"}
        events = list(events)
        if len(events) > MAX_SIMULATE_EVENTS:
            return {"ok": False, "error": f"一次最多模拟 {MAX_SIMULATE_EVENTS} 个事件"}
        with self._lock:
            details: list[dict[str, Any]] = []
            rule_hits: dict[str, int] = {}
            action_counts = {name: 0 for name in VALID_ACTIONS}
            matched_events = 0
            trusted_events = 0
            for index, event in enumerate(events):
                if not isinstance(event, dict):
                    details.append({"index": index, "error": "事件不是对象",
                                    "matched": False, "final_action": ""})
                    continue
                result = self.evaluate_event(event, trace=False, mutate=False)
                if result["matched"]:
                    matched_events += 1
                    for rid in result["rule_ids"]:
                        rule_hits[rid] = rule_hits.get(rid, 0) + 1
                    for name in result["actions"]:
                        if name in action_counts:
                            action_counts[name] += 1
                if result["trust_overrides"]:
                    trusted_events += 1
                details.append({
                    "index": index,
                    "event": result["event"],
                    "matched": result["matched"],
                    "rule_ids": result["rule_ids"],
                    "rule_names": result["rule_names"],
                    "trust_overrides": result["trust_overrides"],
                    "actions": result["actions"],
                    "final_action": result["final_action"],
                    "severity": result["severity"],
                    "record": result["record"],
                })
            hits_by_rule = {
                rid: {"name": (self._rules.get(rid) or {}).get("name", ""), "hits": count}
                for rid, count in rule_hits.items()
            }
            return {
                "ok": True, "events": len(events), "matched_events": matched_events,
                "unmatched_events": len(events) - matched_events,
                "trusted_events": trusted_events,
                "rule_hits": hits_by_rule, "action_counts": action_counts,
                "details": details,
            }

    # ------------------------------------------------------------ 状态
    def policy_hash(self, *, enabled_only: bool = True) -> str:
        with self._lock:
            cache_key = bool(enabled_only)
            cached = self._policy_cache.get(cache_key)
            if cached is not None and cached[0] == self._state_version:
                return cached[1]
            payload = []
            for rid in self._order:
                rule = self._rules[rid]
                if enabled_only and not rule.get("enabled", True):
                    continue
                # 仅纳入影响匹配/处置语义的字段；命中次数、备注、id 等运行态数据不得引起策略摘要漂移
                payload.append({
                    "id": rid, "name": rule.get("name", ""),
                    "enabled": bool(rule.get("enabled", True)),
                    "expression": rule.get("expression"),
                    "actions": rule.get("actions"),
                    "trust": _policy_trust_entries(rule),
                    "trust_break": rule.get("trust_break"),
                    "priority": rule.get("priority", 100),
                    "severity": rule.get("severity", "medium"),
                    "record_event": bool(rule.get("record_event", True)),
                    "notify_when_blocked": bool(rule.get("notify_when_blocked", True)),
                })
            raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            self._policy_cache[cache_key] = (self._state_version, digest)
            return digest

    def status(self) -> dict[str, Any]:
        with self._lock:
            self._purge_expired_locked(force=True)
            enabled = sum(1 for rid in self._order if self._rules[rid].get("enabled", True))
            trust_total = sum(len(self._rules[rid].get("trust") or []) for rid in self._order)
            test_cases_total = sum(len(self._rules[rid].get("tests") or []) for rid in self._order)
            rules_with_tests = sum(1 for rid in self._order if self._rules[rid].get("tests"))
            lint_counts = {"error": len(self._invalid) + (1 if self._load_error else 0),
                           "warning": 0, "info": 0}
            # 体检结果按状态版本与最近信任过期时间缓存，高频状态轮询不再重复 O(n²) 体检。
            # 缓存命中时只读取计数，避免每次状态轮询都深拷贝完整 findings 列表。
            now = self._clock()
            if self._lint_cache_valid_locked(now):
                self._perf["lint_cache_hits"] += 1
                lint_counts = dict((self._lint_cache or {}).get("counts") or lint_counts)
            else:
                try:
                    lint_result = self.lint()
                    lint_counts = dict(lint_result.get("counts") or lint_counts)
                except Exception:
                    pass
            return {
                "enabled": True,
                "rules": len(self._order),
                "enabled_rules": enabled,
                "templates": len(TEMPLATES),
                "trust_entries": trust_total,
                "test_cases": test_cases_total,
                "rules_with_tests": rules_with_tests,
                "decision_cache": len(self._decisions),
                "invalid_rules": len(self._invalid),
                "load_error": self._load_error,
                "counts": dict(self._counts),
                "action_counts": dict(self._action_counts),
                "last_match": copy.deepcopy(self._last_match),
                "lint": lint_counts,
                "policy_hash": self.policy_hash()[:16],
                "history_entries": len(self._history),
                "revision": max(0, self._next_rev - 1),
                "performance": {
                    "compiled_rules": len(self._compiled),
                    "enabled_rules": len(self._active_entries),
                    "cached_kinds": len(self._candidate_cache),
                    "candidate_skips": int(self._perf.get("candidate_skips") or 0),
                    "lint_cache_hits": int(self._perf.get("lint_cache_hits") or 0),
                    "lint_computes": int(self._perf.get("lint_computes") or 0),
                },
                "storage": str(self._path) if self._path else "",
                "dirty": bool(self._dirty),
            }
