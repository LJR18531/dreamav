"""Rule validation, condition evaluation and kernel-hint extraction for partners.

Partner rules use the same ``dreamav.rule.v1`` document that the internal
protocol already validates, with two optional additions:

* ``enforcement``: ``record`` | ``alert`` | ``block`` | ``terminate``
* ``enabled``: boolean (default ``true``)

The loader evaluates the full condition tree in user mode against normalized
driver events.  Only simple, deterministic leaves are additionally mapped to
the driver's additive kernel block lists; the rest remain user-mode
evaluation + response rather than being silently over-approximated.
"""
from __future__ import annotations

import copy
import fnmatch
import math
import re
from functools import lru_cache
from typing import Any

from ..ipc import protocol as p

_MISSING = object()
RESERVED_RULE_PREFIX = "builtin."
ENFORCEMENTS = ("record", "alert", "block", "terminate")
ENFORCEMENT_STRENGTH = {"record": 0, "alert": 1, "block": 2, "terminate": 3}
_ACTION_PRIORITY = {"record": 0, "alert": 1, "block": 2, "terminate": 3}


def validate_rule_for_loader(rule: Any) -> dict[str, Any]:
    """Validate a partner rule and return an isolated copy.

    Raises :class:`dreamav.ipc.protocol.ProtocolError` (``ERR_RULE_INVALID``)
    on any schema or value problem.
    """
    validated = p.validate_rule(rule)
    if str(validated.get("id") or "").startswith(RESERVED_RULE_PREFIX):
        raise p.ProtocolError(
            p.ERR_RULE_INVALID,
            f"rule id namespace '{RESERVED_RULE_PREFIX}' is reserved for immutable built-in rules",
            details={"reserved_prefix": RESERVED_RULE_PREFIX})
    # Reject conditions the loader cannot evaluate consistently: validate_rule
    # already enforces field/op/value types.  Keep a defensive copy so callers
    # cannot mutate a stored rule through the returned object.
    return copy.deepcopy(validated)


def rule_enabled(rule: dict[str, Any]) -> bool:
    return bool(rule.get("enabled", True))


def rule_enforcement(rule: dict[str, Any]) -> str:
    value = rule.get("enforcement")
    if isinstance(value, str) and value in ENFORCEMENTS:
        return value
    hint = rule.get("action_hint", "alert")
    if hint == "block_candidate":
        # A hint is not an authorization to block.  Explicit enforcement is
        # required before the loader will take an active response.
        return "alert"
    return "record" if hint == "record" else "alert"


def _strict_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        if isinstance(left, float) and not math.isfinite(left):
            return False
        if isinstance(right, float) and not math.isfinite(right):
            return False
        return left == right
    if isinstance(left, str) and isinstance(right, str):
        return left == right
    return left == right


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return float(value)


def _get_field(context: dict[str, Any], path: str) -> Any:
    if path == "labels":
        return context.get("labels", _MISSING)
    current: Any = context
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return _MISSING
        current = current[part]
    return current


@lru_cache(maxsize=512)
def _compiled_regex(pattern: str) -> re.Pattern[str] | None:
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        return None


def _match_leaf(node: dict[str, Any], context: dict[str, Any]) -> bool:
    field = node.get("field")
    op = node.get("op")
    expected = node.get("value", True)
    actual = _get_field(context, str(field))
    if op == "exists":
        if actual is _MISSING or actual is None:
            exists = False
        elif isinstance(actual, (list, dict, str)):
            exists = len(actual) > 0
        else:
            exists = True
        return exists == bool(expected)
    if actual is _MISSING or actual is None:
        return False
    if op == "equals":
        return _strict_equal(actual, expected)
    if op == "not_equals":
        return not _strict_equal(actual, expected)
    if op in ("iequals", "icontains", "startswith", "endswith", "contains",
              "glob", "regex", "iregex"):
        if isinstance(actual, list):
            if op == "contains":
                return any(_strict_equal(item, expected) for item in actual)
            if op == "icontains":
                needle = str(expected).lower()
                return any(str(item).lower() == needle for item in actual)
            return False
        if not isinstance(actual, str):
            return False
        text = str(actual)
        target = str(expected)
        if op == "iequals":
            return text.lower() == target.lower()
        if op == "contains":
            return target in text
        if op == "icontains":
            return target.lower() in text.lower()
        if op == "startswith":
            return text.startswith(target)
        if op == "endswith":
            return text.endswith(target)
        if op == "glob":
            return fnmatch.fnmatchcase(text.lower(), target.lower())
        compiled = _compiled_regex(target)
        return False if compiled is None else compiled.search(text) is not None
    if op == "in":
        if isinstance(actual, list):
            return any(_strict_equal(actual, expected))
        return any(_strict_equal(actual, item) for item in expected)
    if op == "not_in":
        if isinstance(actual, list):
            matched = any(_strict_equal(actual, expected))
        else:
            matched = any(_strict_equal(actual, item) for item in expected)
        return not matched
    if op in ("gt", "gte", "lt", "lte"):
        left = _as_number(actual)
        right = _as_number(expected)
        if left is None or right is None:
            return False
        if op == "gt":
            return left > right
        if op == "gte":
            return left >= right
        if op == "lt":
            return left < right
        return left <= right
    if op in ("bitmask_any", "bitmask_all"):
        if isinstance(actual, bool) or isinstance(expected, bool) \
                or not isinstance(actual, int) or not isinstance(expected, int):
            return False
        if actual < 0 or expected < 0:
            return False
        if op == "bitmask_any":
            return (actual & expected) != 0
        return (actual & expected) == expected
    return False


def match_condition(node: Any, context: dict[str, Any]) -> bool:
    if not isinstance(node, dict):
        return False
    if "all" in node:
        return all(match_condition(child, context) for child in node["all"])
    if "any" in node:
        return any(match_condition(child, context) for child in node["any"])
    if "not" in node:
        return not match_condition(node["not"], context)
    return _match_leaf(node, context)


def evaluate_rule(rule: dict[str, Any], context: dict[str, Any]) -> bool:
    r"""Return True when ``context`` satisfies ``rule``.

    ``context`` uses the flattened rule field vocabulary, e.g.::

        {"event": "process_create", "source": "r0", "category": "process",
         "subject": {"pid": 123, "image": r"C:\Temp\a.exe"}, "object": {}}
    """
    if not isinstance(context, dict):
        return False
    if not rule_enabled(rule):
        return False
    events = rule.get("events") or []
    if context.get("event") not in events:
        return False
    return match_condition(rule.get("condition"), context)


def evaluate_rules(rules: list[dict[str, Any]], context: dict[str, Any]) -> list[dict[str, Any]]:
    return [rule for rule in rules if evaluate_rule(rule, context)]


def strongest_enforcement(rules: list[dict[str, Any]]) -> str:
    best = "record"
    for rule in rules:
        candidate = rule_enforcement(rule)
        if ENFORCEMENT_STRENGTH.get(candidate, 0) > ENFORCEMENT_STRENGTH.get(best, 0):
            best = candidate
    return best


def validate_event_context(context: Any) -> dict[str, Any]:
    """Validate a caller-supplied event for ``rules.simulate/evaluate``."""
    if not isinstance(context, dict):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "event must be an object")
    event_name = context.get("event")
    if not isinstance(event_name, str) or not 1 <= len(event_name) <= 128:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "event.event must be a non-empty string <=128")
    for key in ("subject", "object"):
        if key in context and not isinstance(context[key], dict):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"event.{key} must be an object")
    labels = context.get("labels")
    if labels is not None and (not isinstance(labels, list)
                               or not all(isinstance(item, str) for item in labels)):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "event.labels must be a string list")
    return context


def _single_leaf(node: Any) -> dict[str, Any] | None:
    if not isinstance(node, dict):
        return None
    if "all" in node and isinstance(node["all"], list) and len(node["all"]) == 1:
        return _single_leaf(node["all"][0])
    if any(key in node for key in ("any", "not", "all")):
        return None
    return node


def extract_kernel_block_hints(rule: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract additive kernel primitives from a simple deterministic rule.

    Only a single leaf on the primary path field is mapped.  Compound rules
    are intentionally not over-approximated in kernel because the driver block
    list cannot express the extra conditions; they still run in user mode.
    """
    if not rule_enabled(rule) or rule_enforcement(rule) not in ("block", "terminate"):
        return []
    leaf = _single_leaf(rule.get("condition"))
    if not leaf:
        return []
    field = leaf.get("field")
    op = leaf.get("op")
    value = leaf.get("value")
    events = set(rule.get("events") or [])
    hints: list[dict[str, Any]] = []
    if "process_create" in events and field == "subject.image" \
            and op in ("equals", "iequals", "startswith") and isinstance(value, str) and value:
        if op == "startswith":
            # The driver's process list is exact-image only; do not widen a
            # prefix rule into a blanket exact block.
            return []
        if any(ch in value for ch in "*?["):
            return []
        hints.append({"type": "process", "path": value, "subtree": False,
                      "rule_id": rule.get("id", "")})
    if events & {"reg_set_value", "reg_create_key"} \
            and field in ("object.registry_path", "object.path") \
            and op in ("equals", "iequals", "startswith") and isinstance(value, str) and value:
        if any(ch in value for ch in "*?["):
            return []
        hints.append({"type": "registry", "path": value, "subtree": op == "startswith",
                      "rule_id": rule.get("id", "")})
    return hints