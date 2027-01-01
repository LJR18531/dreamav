"""短期决策租约缓存（原创）。

把高频 R0/R3 往返的裁决结果缓存为带身份绑定、动作绑定、快照哈希和
过期时间的租约。任何身份/动作/策略快照变化都会让旧租约自然失效。

本模块只做纯内存状态管理，不执行系统操作；线程安全。
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from typing import Any
import threading
import time

__all__ = ["DecisionLease", "DecisionLeaseCache"]

MAX_ENTRIES = 2048


@dataclass(frozen=True)
class DecisionLease:
    actor: str
    target: str
    action: str
    verdict: str
    snapshot_hash: str
    issued_at: float
    expires_at: float
    evidence: str = ""

    def to_dict(self, now: float | None = None) -> dict[str, Any]:
        current = time.monotonic() if now is None else float(now)
        return {
            "actor": self.actor,
            "target": self.target,
            "action": self.action,
            "verdict": self.verdict,
            "snapshot_hash": self.snapshot_hash,
            "issued_at": round(self.issued_at, 3),
            "expires_at": round(self.expires_at, 3),
            "ttl_remaining_s": round(max(0.0, self.expires_at - current), 3),
            "expired": current >= self.expires_at,
            "evidence": self.evidence[:280],
        }


class DecisionLeaseCache:
    """Thread-safe lease cache with snapshot binding and per-actor invalidation."""

    def __init__(self, *, ttl_s: float = 30.0, max_entries: int = MAX_ENTRIES,
                 clock=time.monotonic) -> None:
        self.ttl_s = max(1.0, min(600.0, float(ttl_s or 30.0)))
        self.max_entries = max(32, min(8192, int(max_entries or MAX_ENTRIES)))
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: "OrderedDict[tuple[str, str, str], DecisionLease]" = OrderedDict()
        self.issued = 0
        self.hits = 0
        self.misses = 0
        self.expired = 0
        self.invalidated = 0

    @staticmethod
    def _key(actor: str, target: str, action: str) -> tuple[str, str, str]:
        return (
            str(actor or "").strip().lower()[:520],
            str(target or "").strip().lower()[:520],
            str(action or "").strip().lower()[:80],
        )

    def issue(self, actor: str, target: str, action: str, verdict: str, *,
              snapshot_hash: str = "", ttl_s: float | None = None,
              evidence: str = "", now: float | None = None) -> DecisionLease:
        current = float(self._clock() if now is None else now)
        ttl = self.ttl_s if ttl_s is None else max(1.0, min(600.0, float(ttl_s)))
        lease = DecisionLease(
            actor=str(actor or "").strip()[:520],
            target=str(target or "").strip()[:520],
            action=str(action or "").strip().lower()[:80],
            verdict=str(verdict or "").strip().lower()[:40],
            snapshot_hash=str(snapshot_hash or "")[:80],
            issued_at=current,
            expires_at=current + ttl,
            evidence=str(evidence or "")[:4096],
        )
        key = self._key(lease.actor, lease.target, lease.action)
        with self._lock:
            self.issued += 1
            self._entries.pop(key, None)
            self._entries[key] = lease
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
        return lease

    def lookup(self, actor: str, target: str, action: str, *,
               snapshot_hash: str = "", now: float | None = None) -> DecisionLease | None:
        current = float(self._clock() if now is None else now)
        key = self._key(actor, target, action)
        with self._lock:
            lease = self._entries.get(key)
            if lease is None:
                self.misses += 1
                return None
            if current >= lease.expires_at:
                self._entries.pop(key, None)
                self.expired += 1
                self.misses += 1
                return None
            if snapshot_hash and lease.snapshot_hash and lease.snapshot_hash != snapshot_hash:
                self._entries.pop(key, None)
                self.invalidated += 1
                self.misses += 1
                return None
            self._entries.move_to_end(key)
            self.hits += 1
            return lease

    def invalidate_actor(self, actor: str) -> int:
        prefix = str(actor or "").strip().lower()[:520]
        if not prefix:
            return 0
        with self._lock:
            keys = [key for key in self._entries if key[0] == prefix]
            for key in keys:
                self._entries.pop(key, None)
            self.invalidated += len(keys)
            return len(keys)

    def invalidate_all(self) -> int:
        with self._lock:
            count = len(self._entries)
            self._entries.clear()
            self.invalidated += count
            return count

    def prune(self, now: float | None = None) -> int:
        current = float(self._clock() if now is None else now)
        with self._lock:
            keys = [key for key, lease in self._entries.items() if current >= lease.expires_at]
            for key in keys:
                self._entries.pop(key, None)
            self.expired += len(keys)
            return len(keys)

    def status(self, *, sample: int = 8) -> dict[str, Any]:
        current = float(self._clock())
        with self._lock:
            active = [lease for lease in self._entries.values() if current < lease.expires_at]
            rows = [lease.to_dict(current) for lease in list(self._entries.values())[-max(0, sample):]]
            total = self.hits + self.misses
            return {
                "ttl_s": self.ttl_s,
                "tracked": len(self._entries),
                "active": len(active),
                "issued": self.issued,
                "hits": self.hits,
                "misses": self.misses,
                "hit_rate": round(self.hits / total, 3) if total else 0.0,
                "expired": self.expired,
                "invalidated": self.invalidated,
                "sample": rows,
            }