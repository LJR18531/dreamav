"""事件预算与证据环（原创）。

主动防御在事件风暴（批量写入、脚本循环、扫描器高频触发）时，逐条落盘既
昂贵又会淹没真正线索。本模块按「行为对象 + 动作 + 规则」合并刷屏：

- 同一键在窗口内只保留首条证据，后续重复累加计数；
- 证据环记录首次/末次时间、次数和样例事件摘要；
- 高优先级（critical/high 且 verdict=malicious）事件不压制，始终保留；
- 只做观测/统计与证据聚合，不丢弃审计日志本身。

线程安全，无系统依赖。
"""
from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
from pathlib import Path
import threading
import time
from typing import Any

__all__ = ["EventBudget", "BudgetPolicy"]

_RING_SIZE = 64
_MAX_KEYS = 2048
_CRITICAL_VERDICTS = {"malicious"}
_CRITICAL_SEVERITIES = {"critical", "high"}


@dataclass(frozen=True)
class BudgetPolicy:
    window_s: float = 60.0
    ring_size: int = _RING_SIZE
    max_keys: int = _MAX_KEYS
    keep_critical: bool = True


def _key_for(event: dict[str, Any]) -> str:
    kind = str(event.get("kind") or "").lower()
    action = str(event.get("action") or "").lower()
    rule = str(event.get("rule") or event.get("correlation") or event.get("scenario") or "").lower()
    path = str(event.get("path") or event.get("target") or "").replace("/", "\\").lower()
    actor = str(event.get("calling_process") or event.get("name") or event.get("pid") or "").lower()
    target = str(event.get("target_process") or event.get("target_pid") or "").lower()
    if kind in ("file", "registry", "process", "memory", "driver"):
        subject = f"{path}|{actor}|{target}"
    else:
        subject = f"{actor}|{target}|{path[:160]}"
    return f"{kind}:{action}:{rule}:{subject}"


def _summary(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": event.get("kind"),
        "action": event.get("action"),
        "verdict": event.get("verdict"),
        "severity": event.get("severity"),
        "rule": event.get("rule") or event.get("correlation") or "",
        "path": str(event.get("path") or "")[:240],
        "pid": event.get("pid"),
        "name": str(event.get("name") or event.get("calling_process") or "")[:80],
        "detail": str(event.get("detail") or "")[:200],
        "ts": event.get("ts") or time.time(),
    }


class EventBudget:
    """Deduplicating observation budget backed by an evidence ring."""

    def __init__(self, policy: BudgetPolicy | None = None, *,
                 clock=time.monotonic) -> None:
        self.policy = policy or BudgetPolicy()
        self._clock = clock
        self._lock = threading.RLock()
        self._buckets: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
        self._ring: "deque[dict[str, Any]]" = deque(maxlen=max(8, self.policy.ring_size))
        self.observed = 0
        self.kept = 0
        self.suppressed = 0
        self.critical = 0
        self._last_prune = float(self._clock())

    def _is_critical(self, event: dict[str, Any]) -> bool:
        return (str(event.get("verdict") or "").lower() in _CRITICAL_VERDICTS
                and str(event.get("severity") or "").lower() in _CRITICAL_SEVERITIES)

    def observe(self, event: dict[str, Any], now: float | None = None) -> dict[str, Any]:
        if not isinstance(event, dict):
            return {"kept": False, "duplicate": False, "count": 0}
        current = float(self._clock() if now is None else now)
        key = _key_for(event)
        window = float(self.policy.window_s)
        with self._lock:
            self.observed += 1
            bucket = self._buckets.get(key)
            if bucket is not None and current - bucket["first"] > window:
                self._buckets.pop(key, None)
                bucket = None
            if bucket is None:
                bucket = {
                    "key": key, "first": current, "last": current, "count": 0,
                    "suppressed": 0, "summary": _summary(event),
                }
                self._buckets[key] = bucket
                while len(self._buckets) > self.policy.max_keys:
                    self._buckets.popitem(last=False)
            bucket["count"] += 1
            bucket["last"] = current
            bucket["summary"] = _summary(event) if bucket["count"] == 1 else bucket["summary"]
            is_critical = bool(self.policy.keep_critical and self._is_critical(event))
            duplicate = bucket["count"] > 1 and not is_critical
            if duplicate:
                bucket["suppressed"] += 1
                self.suppressed += 1
            else:
                self.kept += 1
                if is_critical and bucket["count"] > 1:
                    self.critical += 1
            self._ring.append({
                "key": key,
                "ts": current,
                "count": bucket["count"],
                "kept": not duplicate,
                "summary": dict(bucket["summary"]),
            })
            if current - self._last_prune > max(window, 30.0):
                self._prune_locked(current)
            return {
                "key": key,
                "kept": not duplicate,
                "duplicate": duplicate,
                "count": bucket["count"],
                "suppressed": bucket["suppressed"],
                "critical": is_critical,
                "window_remaining_s": round(max(0.0, window - (current - bucket["first"])), 2),
            }

    def _prune_locked(self, now: float) -> None:
        self._last_prune = now
        window = float(self.policy.window_s)
        stale = [key for key, bucket in self._buckets.items()
                 if now - bucket["first"] > window and now - bucket["last"] > window]
        for key in stale:
            self._buckets.pop(key, None)

    def evidence(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._ring)[-max(1, int(limit)):]
            return [
                {
                    **dict(item["summary"]),
                    "key": item["key"],
                    "count": item["count"],
                    "kept": item["kept"],
                }
                for item in reversed(items)
            ]

    def status(self, *, limit: int = 12) -> dict[str, Any]:
        with self._lock:
            total = self.kept + self.suppressed
            buckets = sorted(self._buckets.values(), key=lambda b: b["count"], reverse=True)
            return {
                "window_s": self.policy.window_s,
                "tracked": len(self._buckets),
                "observed": self.observed,
                "kept": self.kept,
                "suppressed": self.suppressed,
                "critical_passthrough": self.critical,
                "suppression_rate": round(self.suppressed / total, 3) if total else 0.0,
                "top": [
                    {
                        "key": bucket["key"][:180],
                        "count": bucket["count"],
                        "suppressed": bucket["suppressed"],
                        "kind": bucket["summary"].get("kind"),
                        "action": bucket["summary"].get("action"),
                        "path": bucket["summary"].get("path"),
                    }
                    for bucket in buckets[:max(0, limit)]
                ],
                "recent": self.evidence(limit=max(0, limit)),
            }

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._ring.clear()
            self.observed = self.kept = self.suppressed = self.critical = 0