"""自保护健康证明（原创）。

传统自保护只检查「当前是否开启」，无法证明保护面在运行期间没有悄悄
缩水。本模块周期收集自保护组件清单（配置、监控状态、驱动能力、策略快照
哈希等），按稳定序列化计算摘要，并把每次摘要串成哈希链：

- 首次检查建立基线；
- 后续检查若摘要变化，记录变化组件并标记降级；
- 每次检查生成新的链式哈希，防止历史检查记录被无声替换；
- 支持注入采集器，便于离线测试与未来内核挑战应答扩展。

本身不执行系统修改。
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable
from typing import Any

__all__ = ["SelfProtectionAttestor"]


def _canonical(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _canonical(value[k]) for k in sorted(value, key=str)}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_canonical(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(_canonical(payload), ensure_ascii=False, sort_keys=True,
                     separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


class SelfProtectionAttestor:
    """Manifest-hash-chain attestation over a pluggable collector."""

    def __init__(self, collector: Callable[[], dict[str, Any]], *,
                 interval_s: float = 30.0, clock=time.monotonic) -> None:
        self._collector = collector
        self.interval_s = max(5.0, float(interval_s or 30.0))
        self._clock = clock
        self._lock = threading.RLock()
        self._baseline_digest = ""
        self._previous_chain = "genesis"
        self._chain_length = 0
        self._last_check = 0.0
        self._last_result: dict[str, Any] = {}
        self._degraded = False
        self._issues: list[str] = []
        self.checks = 0
        self.degraded_events = 0
        self.errors = 0
        self._last_error = ""

    def attest(self, *, now: float | None = None, force: bool = False) -> dict[str, Any]:
        current = float(self._clock() if now is None else now)
        with self._lock:
            if not force and self._last_result and current - self._last_check < self.interval_s:
                return dict(self._last_result)
        try:
            manifest = self._collector() or {}
            if not isinstance(manifest, dict):
                manifest = {"value": manifest}
        except Exception as exc:  # noqa: BLE001 - 采集失败即降级，不抛出
            self.errors += 1
            self._last_error = f"{type(exc).__name__}: {exc}"
            issues = [f"采集器异常：{self._last_error}"]
            manifest = {"collector_error": self._last_error}
            digest = _digest(manifest)
            with self._lock:
                result = self._commit_locked(manifest, digest, issues, current, degraded=True)
            return result
        digest = _digest(manifest)
        with self._lock:
            if not self._baseline_digest:
                self._baseline_digest = digest
                issues: list[str] = []
            elif digest != self._baseline_digest:
                issues = ["自保护清单摘要偏离基线（保护组件发生变化）"]
            else:
                issues = []
            result = self._commit_locked(manifest, digest, issues, current,
                                         degraded=bool(issues))
        return result

    def _commit_locked(self, manifest: dict[str, Any], digest: str,
                       issues: list[str], now: float, *, degraded: bool) -> dict[str, Any]:
        link = hashlib.sha256(
            f"{self._previous_chain}|{digest}|{round(now, 3)}".encode("utf-8", "replace")
        ).hexdigest()
        self._previous_chain = link
        self._chain_length += 1
        self.checks += 1
        self._last_check = now
        if degraded and not self._degraded:
            self.degraded_events += 1
        self._degraded = bool(degraded)
        self._issues = list(issues)
        result = {
            "ok": not degraded,
            "degraded": bool(degraded),
            "digest": digest,
            "baseline_digest": self._baseline_digest,
            "chain_hash": link,
            "chain_length": self._chain_length,
            "issues": list(issues),
            "components": sorted(str(k) for k in manifest),
            "checked_at": round(now, 3),
            "checks": self.checks,
        }
        self._last_result = result
        return dict(result)

    def reset_baseline(self) -> dict[str, Any]:
        with self._lock:
            self._baseline_digest = ""
            self._last_result = {}
        return self.attest(force=True)

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "interval_s": self.interval_s,
                "checks": self.checks,
                "degraded": self._degraded,
                "degraded_events": self.degraded_events,
                "chain_length": self._chain_length,
                "chain_hash": self._previous_chain if self._chain_length else "",
                "baseline_digest": self._baseline_digest,
                "issues": list(self._issues),
                "last_error": self._last_error,
                "last": dict(self._last_result),
            }