"""DreamAV 主动防御自适应熔断引擎（原创）。

设计目标
--------
传统主动防御容易在两个极端之间摆动：单条规则一律弹窗会产生大量噪声，而只按
固定规则处置又无法反映“同一对象短时间连续越界”的升级风险。本模块在不改变
既有规则/关联判定的前提下，增加一层**可解释风险账本**：

1. 将 Guard 产生的高价值事件归一化为风险信号，按对象（进程身份优先，其次
   文件路径，最后归入主机）累计积分；
2. 积分随时间按半衰期衰减，避免一次偶发事件永久贴标签；
3. 同一信号短时间重复只计少量分，不同来源/不同规则的独立信号有额外权重，
   抑制“单条规则刷屏”造成的虚高；
4. 积分跨过阈值时产生 ``watch → contain → lockdown`` 分级事件；默认只告警，
   仅在 ``protect`` 模式且显式配置 ``adaptive_action`` 时才挂起/结束调用方；
5. 长时间无新信号且积分自然衰减后自动降级/释放，事件链可审计。

边界：本模块只消费 Guard 已经判定/记录的事件，不自行扫描文件、不联网、不执行
样本。自动处置仍复用 Guard 的信任判定与进程身份校验，不直接操作内核。
"""

from __future__ import annotations

import math
import os
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from .. import rust_core as _rust_core

__all__ = [
    "TIER_RANK",
    "AdaptiveDefenseEngine",
    "AdaptivePolicy",
    "tier_severity",
]

TIER_RANK: dict[str, int] = {
    "normal": 0,
    "watch": 1,
    "contain": 2,
    "lockdown": 3,
}
_TIER_SEVERITY: dict[str, str] = {
    "watch": "high",
    "contain": "critical",
    "lockdown": "critical",
}
_ACTION_BONUS = frozenset({
    "detected", "blocked", "quarantined", "repaired",
    "terminated", "suspended", "circuit_open",
})
_IGNORE_ACTIONS_LOW = frozenset({"allowed", "unchanged", "cleaned", "started", "stopped"})
_SEVERITY_BASE = {"critical": 55.0, "high": 30.0, "medium": 12.0, "low": 4.0}
MAX_RISK = 200.0
MAX_ACTORS = 2048
MAX_SIGNALS_PER_ACTOR = 32
MAX_RECENT_TRANSITIONS = 128


def tier_severity(tier: str) -> str:
    return _TIER_SEVERITY.get(str(tier or ""), "info")


def _effective_level(verdict: str, score: float = 0.0) -> str:
    text = str(verdict or "").strip().lower()
    if text in ("critical",):
        return "critical"
    if text in ("high", "malicious", "blocked", "terminated", "suspended", "repaired"):
        return "high"
    if text in ("medium", "suspicious", "warning"):
        return "medium"
    if text in ("low", "info", "observed", "allowed", "error") and float(score or 0.0) >= 0.9:
        return "medium"
    return "low"


@dataclass(frozen=True)
class AdaptivePolicy:
    """熔断阈值与时间参数（全部带安全边界）。"""

    threshold: float = 80.0
    half_life_s: float = 180.0
    recovery_quiet_s: float = 60.0
    cooldown_s: float = 300.0
    repeat_window_s: float = 60.0
    signal_retention_s: float = 300.0
    actor_ttl_s: float = 1800.0

    def normalized(self) -> AdaptivePolicy:
        threshold = max(40.0, min(120.0, float(self.threshold)))
        half_life = max(15.0, min(3600.0, float(self.half_life_s)))
        quiet = max(5.0, min(600.0, float(self.recovery_quiet_s)))
        cooldown = max(30.0, min(3600.0, float(self.cooldown_s)))
        repeat = max(10.0, min(600.0, float(self.repeat_window_s)))
        retention = max(repeat, min(3600.0, float(self.signal_retention_s)))
        ttl = max(retention, min(7200.0, float(self.actor_ttl_s)))
        return AdaptivePolicy(
            threshold=threshold, half_life_s=half_life,
            recovery_quiet_s=quiet, cooldown_s=cooldown,
            repeat_window_s=repeat, signal_retention_s=retention,
            actor_ttl_s=ttl,
        )

    @property
    def watch_threshold(self) -> float:
        return round(self.threshold * 0.45, 2)

    @property
    def lockdown_threshold(self) -> float:
        return round(self.threshold + 15.0, 2)

    def tier_for(self, risk: float) -> str:
        if risk >= self.lockdown_threshold:
            return "lockdown"
        if risk >= self.threshold:
            return "contain"
        if risk >= self.watch_threshold:
            return "watch"
        return "normal"

    def to_dict(self) -> dict[str, float]:
        return {
            "threshold": self.threshold,
            "watch_threshold": self.watch_threshold,
            "lockdown_threshold": self.lockdown_threshold,
            "half_life_s": self.half_life_s,
            "recovery_quiet_s": self.recovery_quiet_s,
            "cooldown_s": self.cooldown_s,
            "repeat_window_s": self.repeat_window_s,
            "signal_retention_s": self.signal_retention_s,
            "actor_ttl_s": self.actor_ttl_s,
        }


@dataclass
class _Signal:
    ts: float
    key: str
    channel: str
    action: str
    level: str
    points: float
    detail: str = ""
    rule: str = ""
    technique: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": round(self.ts, 3), "key": self.key, "channel": self.channel,
            "action": self.action, "level": self.level,
            "points": round(self.points, 1), "rule": self.rule,
            "technique": self.technique, "detail": self.detail[:280],
        }


@dataclass
class _Actor:
    key: str
    label: str = ""
    pid: int = 0
    exe: str = ""
    name: str = ""
    create_time: str = ""
    risk: float = 0.0
    first_seen: float = 0.0
    last_update: float = 0.0
    last_signal: float = 0.0
    tier: str = "normal"
    last_transition: float = 0.0
    seen_keys: dict[str, float] = field(default_factory=dict)
    techniques: set[str] = field(default_factory=set)
    signals: deque[_Signal] = field(default_factory=lambda: deque(maxlen=MAX_SIGNALS_PER_ACTOR))

    def display(self) -> str:
        return self.label or self.name or (os.path.basename(self.exe) if self.exe else self.key)


class AdaptiveDefenseEngine:
    """风险账本 + 分段熔断 + 自动恢复；线程安全，回调在锁外执行。"""

    @property
    def policy(self) -> AdaptivePolicy:
        return self._policy

    @policy.setter
    def policy(self, value: AdaptivePolicy) -> None:
        self._policy = value
        handle = getattr(self, "_rust_handle", None)
        if handle is not None:
            try:
                _rust_core.call(
                    "adaptive.set_policy",
                    handle=int(handle),
                    **self._policy_payload(value),
                )
            except Exception:  # noqa: BLE001 - 策略同步失败时自动回退 Python
                self._rust_disable()

    @staticmethod
    def _policy_payload(policy: AdaptivePolicy) -> dict[str, float]:
        return {
            "threshold": float(policy.threshold),
            "half_life_s": float(policy.half_life_s),
            "recovery_quiet_s": float(policy.recovery_quiet_s),
            "cooldown_s": float(policy.cooldown_s),
            "repeat_window_s": float(policy.repeat_window_s),
            "signal_retention_s": float(policy.signal_retention_s),
            "actor_ttl_s": float(policy.actor_ttl_s),
        }

    def __init__(
        self,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        *,
        threshold: float = 80.0,
        half_life_s: float = 180.0,
        recovery_quiet_s: float = 60.0,
        cooldown_s: float = 300.0,
        repeat_window_s: float = 60.0,
        signal_retention_s: float = 300.0,
        actor_ttl_s: float = 1800.0,
        clock: Callable[[], float] = time.monotonic,
        use_rust: bool = True,
    ) -> None:
        self.policy = AdaptivePolicy(
            threshold=threshold, half_life_s=half_life_s,
            recovery_quiet_s=recovery_quiet_s, cooldown_s=cooldown_s,
            repeat_window_s=repeat_window_s,
            signal_retention_s=signal_retention_s, actor_ttl_s=actor_ttl_s,
        ).normalized()
        self._on_event = on_event
        self._clock = clock
        self._lock = threading.RLock()
        self._actors: dict[str, _Actor] = {}
        self._recent: deque[dict[str, Any]] = deque(maxlen=MAX_RECENT_TRANSITIONS)
        self.transitions = 0
        self.suppressed = 0
        self.observed = 0
        self._rust_handle: int | None = None
        if use_rust:
            self._init_rust_backend()

    @property
    def backend(self) -> str:
        return "rust" if self._rust_handle is not None else "python"

    def _init_rust_backend(self) -> None:
        try:
            if not (_rust_core.available() and _rust_core.adaptive_available()):
                return
            created = _rust_core.call(
                "adaptive.create",
                **self._policy_payload(self._policy),
            )
            handle = int((created or {}).get("handle") or 0)
        except Exception:  # noqa: BLE001 - 旧 DLL/接口异常时自动回退 Python
            self._rust_handle = None
            return
        self._rust_handle = handle if handle > 0 else None
        if self._rust_handle is not None and isinstance(created, dict):
            self._sync_rust_counters(created)

    def _rust_disable(self) -> None:
        handle = self._rust_handle
        self._rust_handle = None
        if handle is not None:
            try:
                _rust_core.call("adaptive.destroy", handle=int(handle))
            except BaseException:  # noqa: BLE001 - 退出/回退阶段不再抛出
                pass
        if hasattr(self, "_actors"):
            self._reset_python_state()

    def close(self) -> None:
        self._rust_disable()

    def __del__(self) -> None:
        try:
            self.close()
        except BaseException:  # noqa: BLE001
            pass

    def _sync_rust_counters(self, response: dict[str, Any]) -> None:
        counters = response.get("counters")
        source = counters if isinstance(counters, dict) else response
        for key in ("observed", "transitions", "suppressed"):
            if key in source:
                try:
                    setattr(self, key, int(source[key] or 0))
                except (TypeError, ValueError):
                    pass

    # ------------------------------------------------------------ 外部接口
    def observe(self, signal: dict[str, Any]) -> dict[str, Any] | None:
        """消费一条归一化事件；仅在等级变化时返回并触发熔断事件。"""
        handle = self._rust_handle
        if handle is not None:
            now = float(self._clock())
            try:
                response = _rust_core.call(
                    "adaptive.observe",
                    handle=int(handle),
                    now=repr(now),
                    signal=signal,
                )
            except Exception:  # noqa: BLE001 - 运行时异常自动回退 Python
                self._rust_disable()
            else:
                if isinstance(response, dict):
                    self._sync_rust_counters(response)
                    event = response.get("event")
                    if isinstance(event, dict):
                        if self._on_event is not None:
                            self._on_event(event)
                        return event
                    return None
                self._rust_disable()
            return self._observe_python(signal, now)
        return self._observe_python(signal)

    def _observe_python(
        self,
        signal: dict[str, Any],
        now: float | None = None,
    ) -> dict[str, Any] | None:
        current = float(self._clock() if now is None else now)
        event: dict[str, Any] | None = None
        with self._lock:
            event = self._observe_locked(signal, current)
        if event is not None and self._on_event is not None:
            self._on_event(event)
        return event

    def tick(self, now: float | None = None) -> list[dict[str, Any]]:
        """推进衰减：自动降级/释放长时间无新信号的 actor。"""
        current = float(self._clock() if now is None else now)
        handle = self._rust_handle
        if handle is not None:
            try:
                response = _rust_core.call("adaptive.tick", handle=int(handle), now=repr(current))
            except Exception:  # noqa: BLE001
                self._rust_disable()
            else:
                if isinstance(response, dict):
                    self._sync_rust_counters(response)
                    events = [
                        item for item in (response.get("events") or [])
                        if isinstance(item, dict)
                    ]
                    if self._on_event is not None:
                        for event in events:
                            self._on_event(event)
                    return events
                self._rust_disable()
            return self._tick_python(current)
        return self._tick_python(current)

    def _tick_python(self, now: float | None = None) -> list[dict[str, Any]]:
        current = float(self._clock() if now is None else now)
        events: list[dict[str, Any]] = []
        with self._lock:
            for key in list(self._actors):
                actor = self._actors[key]
                risk = self._decay(actor, current)
                actor.risk = risk
                actor.last_update = current
                target = self.policy.tier_for(risk)
                if TIER_RANK[target] < TIER_RANK[actor.tier]:
                    quiet = current - actor.last_signal
                    if quiet < self.policy.recovery_quiet_s:
                        continue
                    previous = actor.tier
                    actor.tier = target
                    actor.last_transition = current
                    phase = "released" if target == "normal" else "deescalated"
                    event = self._make_event(actor, phase, previous, current, [])
                    self._remember(event)
                    events.append(event)
                    if target == "normal" and current - actor.last_signal >= self.policy.actor_ttl_s:
                        self._actors.pop(key, None)
                elif (actor.tier == "normal"
                      and current - actor.last_signal >= self.policy.actor_ttl_s):
                    self._actors.pop(key, None)
        if self._on_event is not None:
            for event in events:
                self._on_event(event)
        return events

    def status(self) -> dict[str, Any]:
        handle = self._rust_handle
        if handle is not None:
            now = float(self._clock())
            try:
                response = _rust_core.call("adaptive.status", handle=int(handle), now=repr(now))
            except Exception:  # noqa: BLE001
                self._rust_disable()
            else:
                if isinstance(response, dict):
                    self._sync_rust_counters(response)
                    return response
                self._rust_disable()
            return self._status_python(now)
        return self._status_python()

    def _status_python(self, now: float | None = None) -> dict[str, Any]:
        current = float(self._clock() if now is None else now)
        with self._lock:
            levels = {"watch": 0, "contain": 0, "lockdown": 0}
            rows: list[dict[str, Any]] = []
            for actor in self._actors.values():
                risk = self._decay(actor, current)
                tier = self.policy.tier_for(risk)
                distinct = self._distinct_count(actor, current)
                if tier != "normal":
                    levels[tier] += 1
                rows.append({
                    "actor": actor.key,
                    "label": actor.display(),
                    "pid": actor.pid,
                    "name": actor.name,
                    "exe": actor.exe,
                    "create_time": actor.create_time,
                    "risk": round(risk, 1),
                    "tier": tier,
                    "distinct_signals": distinct,
                    "techniques": sorted(actor.techniques)[:12],
                    "last_signal": round(actor.last_signal, 3),
                    "signals": [item.to_dict() for item in list(actor.signals)[-3:]],
                })
            rows.sort(key=lambda item: (-float(item["risk"]), str(item["actor"])))
            active = sum(1 for item in rows if item["tier"] != "normal")
            return {
                "tracked": len(rows),
                "active": active,
                "levels": levels,
                "thresholds": self.policy.to_dict(),
                "observed": self.observed,
                "transitions": self.transitions,
                "suppressed": self.suppressed,
                "actors": rows[:12],
                "recent": list(self._recent)[-20:],
            }

    def reset(self) -> None:
        handle = self._rust_handle
        if handle is not None:
            try:
                response = _rust_core.call("adaptive.reset", handle=int(handle))
            except Exception:  # noqa: BLE001
                self._rust_disable()
            else:
                if isinstance(response, dict):
                    self._sync_rust_counters(response)
                else:
                    self._rust_disable()
        self._reset_python_state()

    def _reset_python_state(self) -> None:
        with self._lock:
            self._actors.clear()
            self._recent.clear()
            self.transitions = 0
            self.suppressed = 0
            self.observed = 0

    # ------------------------------------------------------------ 内部逻辑
    def _decay(self, actor: _Actor, now: float) -> float:
        if actor.last_update <= 0.0 or actor.risk <= 0.0:
            return max(0.0, actor.risk)
        elapsed = max(0.0, now - actor.last_update)
        if elapsed <= 0.0:
            return actor.risk
        factor = math.pow(0.5, elapsed / self.policy.half_life_s)
        return max(0.0, actor.risk * factor)

    def _distinct_count(self, actor: _Actor, now: float) -> int:
        cutoff = now - self.policy.signal_retention_s
        return sum(1 for stamp in actor.seen_keys.values() if stamp >= cutoff)

    def _observe_locked(self, signal: dict[str, Any], now: float) -> dict[str, Any] | None:
        action = str(signal.get("action") or "").lower()
        channel = str(signal.get("channel") or "").lower()
        level = _effective_level(str(signal.get("verdict") or ""), float(signal.get("score") or 0.0))
        score = max(0.0, min(1.0, float(signal.get("score") or 0.0)))
        if action in _IGNORE_ACTIONS_LOW:
            return None
        if level == "low" and score < 0.5:
            return None
        base = _SEVERITY_BASE[level]
        points = base + score * 15.0
        if action in _ACTION_BONUS:
            points += 10.0
        rule = str(signal.get("rule") or "").strip()
        technique = str(signal.get("technique") or "").strip()
        key = f"{channel}:{action}:{rule or technique or str(signal.get('detail') or '')[:80]}"

        actor_key = self._actor_key(signal)
        actor = self._actors.get(actor_key)
        if actor is None:
            actor = _Actor(
                key=actor_key,
                label=self._label(signal),
                pid=int(signal.get("pid") or 0),
                exe=str(signal.get("exe") or "").strip()[:520],
                name=str(signal.get("name") or "").strip()[:120],
                create_time=str(signal.get("create_time") or "").strip()[:80],
                first_seen=now,
                last_update=now,
            )
            self._actors[actor_key] = actor
        else:
            # 补全后续事件才携带的进程画像，但不覆盖已有非空字段。
            if not actor.exe and signal.get("exe"):
                actor.exe = str(signal.get("exe") or "").strip()[:520]
            if not actor.name and signal.get("name"):
                actor.name = str(signal.get("name") or "").strip()[:120]
            if not actor.create_time and signal.get("create_time"):
                actor.create_time = str(signal.get("create_time") or "").strip()[:80]
            if not actor.label:
                actor.label = self._label(signal)

        risk = self._decay(actor, now)
        previous = actor.tier
        cutoff = now - self.policy.signal_retention_s
        actor.seen_keys = {k: v for k, v in actor.seen_keys.items() if v >= cutoff}
        seen_stamp = actor.seen_keys.get(key)
        fresh = seen_stamp is None
        repeated = seen_stamp is not None and (now - seen_stamp) <= self.policy.repeat_window_s
        if fresh and actor.seen_keys:
            points += 5.0
        elif repeated:
            points *= 0.25
        actor.seen_keys[key] = now
        actor.techniques.update(t for t in technique.split() if t)
        actor.signals.append(_Signal(
            ts=now, key=key, channel=channel, action=action, level=level,
            points=points, detail=str(signal.get("detail") or ""),
            rule=rule, technique=technique,
        ))
        risk = min(MAX_RISK, risk + points)
        actor.risk = risk
        actor.last_update = now
        actor.last_signal = now
        self.observed += 1

        target = self.policy.tier_for(risk)
        if TIER_RANK[target] > TIER_RANK[previous]:
            actor.tier = target
            actor.last_transition = now
            phase = "opened" if previous == "normal" else "escalated"
            event = self._make_event(actor, phase, previous, now, [key])
            self._remember(event)
            self._enforce_actor_limit()
            return event
        if target == previous and previous != "normal" and now - actor.last_transition < self.policy.cooldown_s:
            self.suppressed += 1
        self._enforce_actor_limit()
        return None

    def _make_event(self, actor: _Actor, phase: str, previous: str,
                    now: float, new_keys: Iterable[str]) -> dict[str, Any]:
        risk = actor.risk
        distinct = self._distinct_count(actor, now)
        trigger = "；".join(
            f"{item.channel}:{item.action}" + (f"（{item.rule}）" if item.rule else "")
            for item in list(actor.signals)[-3:]
        )
        summary = (
            f"{actor.display()} 风险积分 {risk:.0f}（{actor.tier}，"
            f"独立信号 {distinct} 个）：{trigger or '综合行为越界'}"
        )
        self.transitions += 1
        return {
            "type": "adaptive",
            "phase": phase,
            "tier": actor.tier,
            "previous_tier": previous,
            "actor": actor.key,
            "label": actor.display(),
            "pid": actor.pid,
            "exe": actor.exe,
            "name": actor.name,
            "create_time": actor.create_time,
            "risk": round(risk, 1),
            "distinct_signals": distinct,
            "techniques": sorted(actor.techniques)[:12],
            "new_signal_keys": list(new_keys),
            "summary": summary,
            "signals": [item.to_dict() for item in list(actor.signals)[-5:]],
            "ts": now,
        }

    def _remember(self, event: dict[str, Any]) -> None:
        self._recent.append({
            "phase": event.get("phase"), "tier": event.get("tier"),
            "actor": event.get("actor"), "label": event.get("label"),
            "risk": event.get("risk"), "summary": event.get("summary"),
            "ts": round(float(event.get("ts") or 0.0), 3),
        })

    def _enforce_actor_limit(self) -> None:
        if len(self._actors) <= MAX_ACTORS:
            return
        ordered = sorted(self._actors.values(), key=lambda item: (item.risk, item.last_signal))
        for actor in ordered[: max(1, len(self._actors) - MAX_ACTORS)]:
            self._actors.pop(actor.key, None)

    @staticmethod
    def _actor_key(signal: dict[str, Any]) -> str:
        pid = int(signal.get("pid") or 0)
        create_time = str(signal.get("create_time") or "").strip()
        exe = str(signal.get("exe") or signal.get("path") or "").strip()
        if pid > 4:
            suffix = create_time or os.path.basename(exe.replace("/", "\\")).lower() or "unknown"
            return f"pid:{pid}:{suffix}"
        if exe:
            normalized = os.path.normcase(os.path.normpath(exe))
            return f"path:{normalized}"
        return "host"

    @staticmethod
    def _label(signal: dict[str, Any]) -> str:
        name = str(signal.get("name") or "").strip()
        if name:
            return name
        exe = str(signal.get("exe") or signal.get("path") or "").strip()
        if exe:
            return os.path.basename(exe.replace("/", "\\"))
        return "主机"