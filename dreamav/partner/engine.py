"""Rule validation, condition evaluation and kernel-hint extraction for partners.

Partner rules use the same ``dreamav.rule.v1`` document that the internal
protocol already validates, with optional DreamAV extensions:

* ``enforcement``: ``record`` | ``alert`` | ``block`` | ``terminate``
* ``enabled``: boolean (default ``true``)
* ``priority``: integer ordering hint (higher first)
* ``velocity``: dual-window burst/sustain frequency clause with optional
  distinct-target counting and cooldown latch
* ``path_match`` operator: extended Windows path wildcard (``>`` directory
  subtree, ``<`` single component, ``*``/``?``, allowlisted ``$(Var)``).

The loader evaluates the full condition tree in user mode against normalized
driver events.  Only simple, deterministic leaves are additionally mapped to
the driver's additive kernel block lists; the rest remain user-mode
evaluation + response rather than being silently over-approximated.
"""
from __future__ import annotations

import copy
import fnmatch
import math
import os
import re
import threading
import time
from collections import OrderedDict, deque
from functools import lru_cache
from typing import Any

from ..ipc import protocol as p

_MISSING = object()
RESERVED_RULE_PREFIX = "builtin."
ENFORCEMENTS = ("record", "alert", "block", "terminate")
ENFORCEMENT_STRENGTH = {"record": 0, "alert": 1, "block": 2, "terminate": 3}
_ACTION_PRIORITY = {"record": 0, "alert": 1, "block": 2, "terminate": 3}
_PATH_ENV_NAMES = {
    "systemroot": "SystemRoot",
    "systemdrive": "SystemDrive",
    "programdata": "ProgramData",
    "programfiles": "ProgramFiles",
    "programfiles(x86)": "ProgramFiles(x86)",
}
_PATH_ENV_FALLBACK = {
    "systemroot": r"C:\Windows",
    "systemdrive": "C:",
    "programdata": r"C:\ProgramData",
    "programfiles": r"C:\Program Files",
    "programfiles(x86)": r"C:\Program Files (x86)",
}
_PATH_VAR_RE = re.compile(r"\$\(([^()]*)\)")


def validate_rule_for_loader(rule: Any) -> dict[str, Any]:
    """Validate a partner rule and return an isolated copy.

    Raises :class:`dreamav.ipc.protocol.ProtocolError` (``ERR_RULE_INVALID``)
    on any schema or value problem.
    """
    validated = p.validate_rule(rule)
    if str(validated.get("id") or "").startswith(RESERVED_RULE_PREFIX):
        raise p.ProtocolError(
            p.ERR_RULE_INVALID,
            f"rule id namespace '{RESERVED_RULE_PREFIX}' is reserved; the partner loader ships no built-in rules and all rules must be partner-authored",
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
    if op == "path_match":
        if not isinstance(expected, str):
            return False
        if isinstance(actual, list):
            return any(match_path_extended(expected, item) for item in actual)
        return match_path_extended(expected, actual)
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


def _expand_path_variables(value: str) -> str:
    """Expand the small allowlist of Windows directory variables used by rules."""
    def _replace(match: re.Match[str]) -> str:
        key = match.group(1).strip().lower()
        if key not in _PATH_ENV_NAMES:
            return match.group(0)
        env_name = _PATH_ENV_NAMES[key]
        actual = os.environ.get(env_name)
        if not actual:
            for candidate, env_value in os.environ.items():
                if candidate.lower() == env_name.lower() and env_value:
                    actual = env_value
                    break
        return actual or _PATH_ENV_FALLBACK[key]
    return _PATH_VAR_RE.sub(_replace, value)


def _normalize_rule_path(value: str, *, expand: bool = True) -> str:
    text = (_expand_path_variables(value) if expand else value).strip().replace("/", "\\")
    while len(text) > 3 and text.endswith("\\"):
        text = text[:-1]
    return text


@lru_cache(maxsize=1024)
def compile_path_match(pattern: str) -> re.Pattern[str] | None:
    """Compile DreamAV's extended Windows path wildcard syntax.

    ``*`` crosses separators and ``?`` matches one character, while ``>`` (at
    the end of a pattern) matches the directory itself or any descendant and
    ``<`` matches a single path component. Matching is case-insensitive,
    separator-normalized and expands only the documented directory variables.
    """
    if not isinstance(pattern, str) or not pattern:
        return None
    normalized = _normalize_rule_path(pattern)
    if normalized.endswith("\\>"):
        normalized = normalized[:-2] + ">"
    if not normalized or len(normalized) > 512:
        return None
    parts: list[str] = []
    last = len(normalized) - 1
    for index, ch in enumerate(normalized):
        if ch == ">" and index == last:
            parts.append(r"(?:\\.*)?")
        elif ch == "<":
            parts.append(r"[^\\]*")
        elif ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    try:
        return re.compile("^" + "".join(parts) + "$", re.IGNORECASE)
    except re.error:
        return None


@lru_cache(maxsize=4096)
def _normalize_event_path(value: str) -> str:
    return _normalize_rule_path(value, expand=False)


def match_path_extended(pattern: str, value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    compiled = compile_path_match(pattern)
    if compiled is None:
        return False
    normalized = _normalize_event_path(value)
    if not normalized:
        return False
    return compiled.match(normalized) is not None


class VelocityEngine:
    """Bounded, thread-safe dual-window velocity tracker.

    A velocity rule triggers on the short window (burst) or an optional long
    window (low-and-slow); ``distinct_targets`` counts unique target values
    rather than raw repeats. When triggered, the bucket enters a cooldown latch
    and its counters reset so the next epoch starts clean.
    """

    def __init__(self, *, max_buckets: int = 4096,
                 max_events_per_bucket: int = 2048) -> None:
        self._lock = threading.Lock()
        self._buckets: OrderedDict[tuple[str, str, str], dict[str, Any]] = OrderedDict()
        self._max_buckets = max(16, int(max_buckets))
        self._max_events = max(8, int(max_events_per_bucket))
        self._triggers = 0
        self._evictions = 0

    @staticmethod
    def _actor_key(spec: dict[str, Any], context: dict[str, Any]) -> str:
        fields = spec.get("actor_fields") or ["subject.pid", "subject.image"]
        parts: list[str] = []
        for field in fields:
            value = _get_field(context, str(field))
            if value is _MISSING or value is None:
                parts.append("")
            elif isinstance(value, str):
                parts.append(value.lower())
            else:
                parts.append(str(value))
        return "\x1f".join(parts)

    @staticmethod
    def _target_token(spec: dict[str, Any], context: dict[str, Any]) -> str:
        if spec.get("mode", "distinct_targets") == "count":
            return "1"
        value = _get_field(context, str(spec.get("target_field") or "object.path"))
        if value is _MISSING or value is None:
            return ""
        text = value.lower() if isinstance(value, str) else str(value)
        return text[:512]

    def _new_bucket(self) -> dict[str, Any]:
        return {
            "short_q": deque(),
            "short_counts": {},
            "long_q": None,
            "long_counts": None,
            "cool_until": 0.0,
        }

    @staticmethod
    def _purge(queue: deque[tuple[float, str]], counts: dict[str, int],
               cutoff: float) -> None:
        while queue and queue[0][0] <= cutoff:
            _, target = queue.popleft()
            remaining = counts.get(target, 0) - 1
            if remaining <= 0:
                counts.pop(target, None)
            else:
                counts[target] = remaining

    @staticmethod
    def _push(queue: deque[tuple[float, str]], counts: dict[str, int],
              now: float, target: str, cap: int) -> None:
        while len(queue) >= cap:
            _, oldest = queue.popleft()
            remaining = counts.get(oldest, 0) - 1
            if remaining <= 0:
                counts.pop(oldest, None)
            else:
                counts[oldest] = remaining
        queue.append((now, target))
        counts[target] = counts.get(target, 0) + 1

    def observe(self, rule: dict[str, Any], context: dict[str, Any], *,
                scope: str = "", now: float | None = None) -> dict[str, Any]:
        spec = rule.get("velocity")
        if not isinstance(spec, dict) or not isinstance(context, dict):
            return {"triggered": False}
        now = time.monotonic() if now is None else float(now)
        window_s = float(spec.get("window_s", 5.0))
        threshold = int(spec.get("threshold", 1))
        sustain_s = float(spec.get("sustain_window_s", 0.0) or 0.0)
        sustain_threshold = int(spec.get("sustain_threshold", 0) or 0)
        cooldown_s = float(spec.get("cooldown_s", window_s))
        mode = str(spec.get("mode", "distinct_targets"))
        actor_key = self._actor_key(spec, context)
        target = self._target_token(spec, context)
        key = (str(scope or ""), str(rule.get("id") or ""), actor_key)
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = self._new_bucket()
                self._buckets[key] = bucket
                if len(self._buckets) > self._max_buckets:
                    self._buckets.popitem(last=False)
                    self._evictions += 1
            else:
                self._buckets.move_to_end(key)
            if now < float(bucket["cool_until"]):
                return {"triggered": True, "reason": "cooldown",
                        "cooldown_remaining_s": round(float(bucket["cool_until"]) - now, 3),
                        "distinct": 0, "short": 0, "long": 0}
            self._purge(bucket["short_q"], bucket["short_counts"], now - window_s)
            if sustain_s > 0 and bucket["long_q"] is None:
                bucket["long_q"] = deque()
                bucket["long_counts"] = {}
            if sustain_s > 0:
                self._purge(bucket["long_q"], bucket["long_counts"], now - sustain_s)
            self._push(bucket["short_q"], bucket["short_counts"], now, target,
                       self._max_events)
            if sustain_s > 0:
                self._push(bucket["long_q"], bucket["long_counts"], now, target,
                           self._max_events)
            short_value = len(bucket["short_counts"]) if mode == "distinct_targets" \
                else len(bucket["short_q"])
            long_value = 0
            if sustain_s > 0:
                long_value = len(bucket["long_counts"]) if mode == "distinct_targets" \
                    else len(bucket["long_q"])
            burst = short_value >= threshold
            sustain = bool(sustain_s > 0 and long_value >= sustain_threshold)
            triggered = burst or sustain
            detail: dict[str, Any] = {
                "triggered": False,
                "reason": "",
                "short": int(short_value),
                "long": int(long_value),
                "window_s": window_s,
                "threshold": threshold,
                "mode": mode,
            }
            if triggered:
                detail.update({
                    "triggered": True,
                    "reason": "burst" if burst else "sustain",
                    "distinct": int(short_value if mode == "distinct_targets" else max(short_value, long_value)),
                    "cooldown_until_s": now + cooldown_s,
                })
                bucket["cool_until"] = now + cooldown_s
                bucket["short_q"].clear()
                bucket["short_counts"].clear()
                if sustain_s > 0:
                    bucket["long_q"].clear()
                    bucket["long_counts"].clear()
                self._triggers += 1
            return detail

    def reset(self, *, scope: str | None = None, rule_id: str | None = None) -> int:
        with self._lock:
            if scope is None and rule_id is None:
                removed = len(self._buckets)
                self._buckets.clear()
                return removed
            victims = [key for key in self._buckets
                       if (scope is None or key[0] == scope)
                       and (rule_id is None or key[1] == rule_id)]
            for key in victims:
                self._buckets.pop(key, None)
            return len(victims)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"buckets": len(self._buckets), "max_buckets": self._max_buckets,
                    "triggers": self._triggers, "evictions": self._evictions}


def rule_priority(rule: dict[str, Any]) -> int:
    value = rule.get("priority", 0)
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return value


def evaluate_rule_detail(rule: dict[str, Any], context: dict[str, Any], *,
                         velocity: VelocityEngine | None = None,
                         scope: str = "", now: float | None = None
                         ) -> tuple[bool, dict[str, Any] | None]:
    """Evaluate a rule and optionally return the velocity decision detail."""
    if not isinstance(context, dict):
        return False, None
    if not rule_enabled(rule):
        return False, None
    events = rule.get("events") or []
    if context.get("event") not in events:
        return False, None
    if not match_condition(rule.get("condition"), context):
        return False, None
    spec = rule.get("velocity")
    if not isinstance(spec, dict):
        return True, None
    tracker = velocity if velocity is not None else VelocityEngine()
    detail = tracker.observe(rule, context, scope=scope, now=now)
    return bool(detail.get("triggered")), detail


def evaluate_rule(rule: dict[str, Any], context: dict[str, Any], *,
                  velocity: VelocityEngine | None = None,
                  scope: str = "", now: float | None = None) -> bool:
    r"""Return True when ``context`` satisfies ``rule``.

    ``context`` uses the flattened rule field vocabulary, e.g.::

        {"event": "process_create", "source": "r0", "category": "process",
         "subject": {"pid": 123, "image": r"C:\Temp\a.exe"}, "object": {}}

    Rules with an optional ``velocity`` clause require a shared
    :class:`VelocityEngine` (and stable ``scope``) to accumulate state; without
    one the clause is evaluated with a one-shot tracker.
    """
    matched, _detail = evaluate_rule_detail(rule, context, velocity=velocity,
                                            scope=scope, now=now)
    return matched


def evaluate_rules(rules: list[dict[str, Any]], context: dict[str, Any], *,
                   velocity: VelocityEngine | None = None,
                   scope: str = "", now: float | None = None) -> list[dict[str, Any]]:
    return [rule for rule in rules
            if evaluate_rule(rule, context, velocity=velocity, scope=scope, now=now)]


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
    if isinstance(rule.get("velocity"), dict):
        # Velocity rules are stateful and cannot be over-approximated as a
        # permanent kernel block entry.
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