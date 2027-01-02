"""可撤销分级处置台账（原创）。

自适应熔断执行挂起/结束时，把动作写入台账并附带撤销回调。支持：

- 对可逆动作（挂起）设置租约 TTL，到期或风险等级回落时自动撤销；
- 手动按 ID 回退；按行为主体批量回退；
- 撤销前由调用方回调再次核对进程身份（PID 复用防护）；
- 不可逆动作（结束进程）只记账不伪装可逆。

本模块不做系统调用；回调由调用方注入。
"""
from __future__ import annotations

import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

__all__ = ["ContainmentLedger"]

MAX_ENTRIES = 512


class ContainmentLedger:
    def __init__(self, *, max_entries: int = MAX_ENTRIES, clock=time.monotonic) -> None:
        self.max_entries = max(32, int(max_entries))
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._callbacks: dict[str, Callable[..., Any]] = {}
        self.recorded = 0
        self.released = 0
        self.expired = 0
        self.failed = 0
        self.irreversible = 0

    def record(self, *, actor: str, action: str, tier: str = "",
               pid: int = 0, exe: str = "", create_time: Any = "",
               ttl_s: float = 300.0, reversible: bool = False,
               rollback: Callable[..., Any] | None = None,
               evidence: str = "", now: float | None = None) -> dict[str, Any]:
        current = float(self._clock() if now is None else now)
        entry_id = uuid.uuid4().hex[:12]
        active = bool(reversible and rollback is not None and ttl_s > 0)
        entry = {
            "id": entry_id,
            "actor": str(actor or ""),
            "action": str(action or ""),
            "tier": str(tier or ""),
            "pid": int(pid or 0),
            "exe": str(exe or ""),
            "create_time": create_time,
            "reversible": bool(reversible),
            "state": "active" if active else ("active_irreversible" if not reversible else "failed"),
            "created_at": current,
            "expires_at": current + float(ttl_s) if active else 0.0,
            "released_at": 0.0,
            "reason": "",
            "evidence": str(evidence or "")[:240],
        }
        with self._lock:
            if not reversible:
                self.irreversible += 1
            if entry["state"] == "failed":
                self.failed += 1
            self.recorded += 1
            self._entries[entry_id] = entry
            if active and rollback is not None:
                self._callbacks[entry_id] = rollback
            while len(self._entries) > self.max_entries:
                old_id, _ = self._entries.popitem(last=False)
                self._callbacks.pop(old_id, None)
        return dict(entry)

    def _release_locked(self, entry_id: str, reason: str, *, timed_out: bool) -> dict[str, Any]:
        entry = self._entries.get(entry_id)
        if entry is None:
            return {"ok": False, "error": "台账条目不存在"}
        if entry["state"] != "active":
            return {"ok": False, "error": f"条目状态为 {entry['state']}，不可回退"}
        callback = self._callbacks.pop(entry_id, None)
        entry["released_at"] = float(self._clock())
        entry["reason"] = str(reason or ("expired" if timed_out else "rollback"))
        if callback is None:
            entry["state"] = "failed"
            self.failed += 1
            return {"ok": False, "error": "缺少回退回调", "entry": dict(entry)}
        try:
            outcome = callback(entry)
        except Exception as exc:  # noqa: BLE001
            entry["state"] = "failed"
            entry["error"] = f"{type(exc).__name__}: {exc}"
            self.failed += 1
            return {"ok": False, "error": entry["error"], "entry": dict(entry)}
        ok = True
        if outcome is False or (isinstance(outcome, dict) and outcome.get("ok") is False):
            ok = False
        if ok:
            entry["state"] = "expired" if timed_out else "released"
            if timed_out:
                self.expired += 1
            else:
                self.released += 1
        else:
            entry["state"] = "failed"
            entry["error"] = str(outcome.get("error") if isinstance(outcome, dict) else "callback_failed")
            self.failed += 1
        return {"ok": ok, "entry": dict(entry), **({} if ok else {"error": entry.get("error", "")})}

    def rollback(self, entry_id: str, reason: str = "manual") -> dict[str, Any]:
        with self._lock:
            return self._release_locked(str(entry_id or ""), reason, timed_out=False)

    def release_actor(self, actor: str, reason: str = "risk_released") -> list[dict[str, Any]]:
        needle = str(actor or "")
        if not needle:
            return []
        with self._lock:
            ids = [entry_id for entry_id, entry in self._entries.items()
                   if entry["actor"] == needle and entry["state"] == "active"]
            return [self._release_locked(entry_id, reason, timed_out=False) for entry_id in ids]

    def expire(self, now: float | None = None) -> list[dict[str, Any]]:
        current = float(self._clock() if now is None else now)
        with self._lock:
            ids = [entry_id for entry_id, entry in self._entries.items()
                   if entry["state"] == "active" and entry["expires_at"] and current >= entry["expires_at"]]
            return [self._release_locked(entry_id, "expired", timed_out=True) for entry_id in ids]

    def active_for(self, actor: str) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(entry) for entry in self._entries.values()
                    if entry["actor"] == str(actor or "") and entry["state"] == "active"]

    def recent(self, limit: int = 12) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(entry) for entry in list(self._entries.values())[-max(1, int(limit)):][::-1]]

    def status(self, *, limit: int = 8) -> dict[str, Any]:
        with self._lock:
            states: dict[str, int] = {}
            for entry in self._entries.values():
                states[entry["state"]] = states.get(entry["state"], 0) + 1
            return {
                "entries": len(self._entries),
                "active": states.get("active", 0),
                "active_irreversible": states.get("active_irreversible", 0),
                "released": self.released,
                "expired": self.expired,
                "failed": self.failed,
                "recorded": self.recorded,
                "states": states,
                "recent": self.recent(limit=limit),
            }

    def reset(self) -> None:
        with self._lock:
            self._entries.clear()
            self._callbacks.clear()
            self.recorded = self.released = self.expired = self.failed = self.irreversible = 0