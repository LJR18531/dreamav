"""统一策略编译快照（原创）。

把分散在 WESP 规则、Guard 规则、受保护目标、自适应阈值、驱动策略和
额外情报标签里的策略，编译成带 ``snapshot_hash`` 的只读结构化快照。
快照用于：
- 决策租约/复核缓存绑定（策略变化自动让旧租约失效）；
- 运行时差异审计（新增/删除/变更了哪些规则）；
- 原子回退（保留上一版快照，可一键切回）。

本模块是纯数据编译，不读取第三方文件，不包含任何外部产品常量。
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Iterable
from typing import Any

__all__ = [
    "PolicySnapshotStore",
    "compile_policy_snapshot",
    "diff_snapshots",
    "snapshot_hash",
]

SNAPSHOT_VERSION = 1


def _canonical(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _canonical(value[k]) for k in sorted(value, key=str)}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_canonical(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def snapshot_hash(snapshot: dict[str, Any]) -> str:
    body = {k: v for k, v in snapshot.items() if k not in ("compiled_at", "snapshot_hash")}
    raw = json.dumps(_canonical(body), ensure_ascii=False, sort_keys=True,
                     separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def _rule_row(rule: Any, source: str) -> dict[str, Any]:
    if isinstance(rule, dict):
        getter = rule.get
        row = {
            "id": str(getter("id") or getter("rule_id") or getter("name") or ""),
            "label": str(getter("label") or getter("name") or ""),
            "severity": str(getter("severity") or "info"),
            "verdict": str(getter("verdict") or getter("action") or getter("action_hint") or ""),
            "events": list(getter("events") or []),
        }
        for key in ("description", "mitre", "action_hint", "enabled"):
            if key in rule:
                row[key] = rule[key]
    else:
        row = {
            "id": str(getattr(rule, "id", "") or getattr(rule, "rule_id", "") or getattr(rule, "name", "")),
            "label": str(getattr(rule, "label", "") or getattr(rule, "name", "")),
            "severity": str(getattr(rule, "severity", "info") or "info"),
            "verdict": str(getattr(rule, "verdict", "") or getattr(rule, "action", "")
                           or getattr(rule, "action_hint", "")),
            "events": list(getattr(rule, "events", ()) or ()),
        }
        description = getattr(rule, "description", None)
        if description:
            row["description"] = str(description)
        mitre = getattr(rule, "mitre", None)
        if mitre:
            row["mitre"] = list(mitre)
        action_hint = getattr(rule, "action_hint", None)
        if action_hint:
            row["action_hint"] = str(action_hint)
        enabled = getattr(rule, "enabled", None)
        if enabled is not None:
            row["enabled"] = bool(enabled)
    row["source"] = source
    return row


def _collect_rules(items: Iterable[Any] | None, source: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if items is None:
        return rows
    if isinstance(items, dict):
        items = list(items.values())
    for item in items:
        try:
            row = _rule_row(item, source)
        except Exception:  # noqa: BLE001 - 单条坏规则不阻断整体编译
            continue
        if row.get("id") or row.get("label"):
            rows.append(row)
    rows.sort(key=lambda row: (row.get("id", ""), row.get("label", ""), row.get("source", "")))
    return rows


def _object_dict(value: Any) -> Any:
    if value is None:
        return {}
    if isinstance(value, dict):
        return _canonical(value)
    if hasattr(value, "to_dict") and callable(value.to_dict):
        try:
            return _canonical(value.to_dict())
        except Exception:  # noqa: BLE001
            pass
    if hasattr(value, "__dict__"):
        return _canonical({k: v for k, v in vars(value).items() if not k.startswith("_")})
    return _canonical(value)


def compile_policy_snapshot(*, wesp_rules: Iterable[Any] | None = None,
                            guard_rules: Iterable[Any] | None = None,
                            protected: Iterable[Any] | None = None,
                            adaptive_policy: Any = None,
                            driver_policy: Any = None,
                            extra: dict[str, Any] | None = None,
                            compiled_at: float | None = None) -> dict[str, Any]:
    sections = {
        "wesp": _collect_rules(wesp_rules, "wesp"),
        "guard": _collect_rules(guard_rules, "guard"),
        "protected": _canonical(list(protected or [])),
        "adaptive": _object_dict(adaptive_policy),
        "driver": _object_dict(driver_policy),
        "extra": _canonical(dict(extra or {})),
    }
    counts = {
        "wesp": len(sections["wesp"]),
        "guard": len(sections["guard"]),
        "protected": len(sections["protected"]),
        "adaptive_keys": len(sections["adaptive"]) if isinstance(sections["adaptive"], dict) else 0,
        "driver_keys": len(sections["driver"]) if isinstance(sections["driver"], dict) else 0,
        "extra_keys": len(sections["extra"]) if isinstance(sections["extra"], dict) else 0,
    }
    snapshot: dict[str, Any] = {
        "version": SNAPSHOT_VERSION,
        "compiled_at": time.time() if compiled_at is None else float(compiled_at),
        "counts": counts,
        "sections": sections,
    }
    snapshot["snapshot_hash"] = snapshot_hash(snapshot)
    return snapshot


def _section_rows(snapshot: dict[str, Any], name: str) -> dict[str, Any]:
    sections = snapshot.get("sections") if isinstance(snapshot, dict) else {}
    value = sections.get(name) if isinstance(sections, dict) else None
    if isinstance(value, list):
        result: dict[str, Any] = {}
        for row in value:
            if isinstance(row, dict):
                key = str(row.get("id") or row.get("label") or json.dumps(row, sort_keys=True, ensure_ascii=False))
                result[key] = _canonical(row)
            else:
                result[str(row)] = _canonical(row)
        return result
    if isinstance(value, dict):
        return _canonical(value)
    return {"$value": _canonical(value)}


def diff_snapshots(old: dict[str, Any] | None, new: dict[str, Any] | None) -> dict[str, Any]:
    previous = dict(old or {})
    current = dict(new or {})
    sections: dict[str, Any] = {}
    changed_total = 0
    for name in ("wesp", "guard", "protected", "adaptive", "driver", "extra"):
        before = _section_rows(previous, name)
        after = _section_rows(current, name)
        added = sorted(k for k in after if k not in before)
        removed = sorted(k for k in before if k not in after)
        changed = sorted(k for k in after if k in before and before[k] != after[k])
        sections[name] = {
            "added": added[:50],
            "removed": removed[:50],
            "changed": changed[:50],
            "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)},
        }
        changed_total += len(added) + len(removed) + len(changed)
    return {
        "changed": changed_total > 0,
        "total_changes": changed_total,
        "old_hash": str(previous.get("snapshot_hash") or ""),
        "new_hash": str(current.get("snapshot_hash") or ""),
        "sections": sections,
    }


class PolicySnapshotStore:
    """保存当前/上一版快照，支持差异审计与原子回退。线程安全。"""

    def __init__(self, *, history_limit: int = 8) -> None:
        self._lock = threading.RLock()
        self._current: dict[str, Any] | None = None
        self._previous: dict[str, Any] | None = None
        self._history: list[dict[str, Any]] = []
        self._history_limit = max(2, int(history_limit))
        self.updates = 0
        self.rollbacks = 0
        self.last_diff: dict[str, Any] = {}

    def update(self, snapshot: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            old = self._current
            if old is not None and old.get("snapshot_hash") == snapshot.get("snapshot_hash"):
                return {"changed": False, "same": True, "diff": {"changed": False, "total_changes": 0},
                        "snapshot_hash": snapshot.get("snapshot_hash")}
            diff = diff_snapshots(old, snapshot)
            if old is not None:
                self._previous = old
            self._current = snapshot
            self._history.append(snapshot)
            if len(self._history) > self._history_limit:
                self._history = self._history[-self._history_limit:]
            self.updates += 1
            self.last_diff = diff
            return {"changed": bool(diff.get("changed")), "same": False, "diff": diff,
                    "snapshot_hash": snapshot.get("snapshot_hash")}

    def update_if_changed(self, snapshot: dict[str, Any]) -> bool:
        result = self.update(snapshot)
        return bool(result.get("changed"))

    def current(self) -> dict[str, Any] | None:
        with self._lock:
            return self._current

    def previous(self) -> dict[str, Any] | None:
        with self._lock:
            return self._previous

    def current_hash(self) -> str:
        with self._lock:
            return str((self._current or {}).get("snapshot_hash") or "")

    def rollback(self) -> dict[str, Any]:
        with self._lock:
            if self._previous is None:
                return {"ok": False, "error": "没有可回退的上一版策略快照"}
            old = self._current
            restored = self._previous
            self._current = restored
            self._previous = old
            self._history.append(restored)
            if len(self._history) > self._history_limit:
                self._history = self._history[-self._history_limit:]
            self.rollbacks += 1
            diff = diff_snapshots(old, restored)
            self.last_diff = diff
            return {"ok": True, "snapshot_hash": restored.get("snapshot_hash"),
                    "reverted_from": (old or {}).get("snapshot_hash"), "diff": diff}

    def status(self, *, include_rules: bool = False) -> dict[str, Any]:
        with self._lock:
            current = self._current or {}
            return {
                "version": current.get("version", SNAPSHOT_VERSION),
                "snapshot_hash": current.get("snapshot_hash", ""),
                "compiled_at": current.get("compiled_at", 0.0),
                "counts": dict(current.get("counts") or {}),
                "has_previous": self._previous is not None,
                "previous_hash": (self._previous or {}).get("snapshot_hash", ""),
                "updates": self.updates,
                "rollbacks": self.rollbacks,
                "history": len(self._history),
                "last_diff": self.last_diff,
                **({"rules": current.get("sections", {})} if include_rules else {}),
            }