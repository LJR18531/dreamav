"""合作加载器的 API 级主动防御网关状态与策略。

设计约束：合作加载器**不内置任何检测规则**。本模块只维护网关开关/模式与
统计，具体 API 调用是否拦截完全由合作方通过 ``dreamav.rule.v1`` 编写的
``api_call`` 规则决定（可用 ``api_call_guard`` 规则模板生成）。
"""
from __future__ import annotations

import copy
import threading
import time
from collections import deque
from typing import Any

from ..api_guard import (
    API_CALL_EVENT,
    API_CALL_SCHEMA,
    API_OPERATIONS,
    SUPPORTED_API_NAMES,
)
from ..ipc import protocol as p

API_GUARD_MODES = ("monitor", "protect")
RECENT_LIMIT = 64


class PartnerApiGuard:
    """网关策略与有界统计；所有变更由 LoaderService 持锁调用。"""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._enabled = True
        self._mode = "monitor"
        self._stats: dict[str, Any] = {}
        self._recent: deque[dict[str, Any]] = deque(maxlen=RECENT_LIMIT)
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._recent.clear()
            self._stats = {
                "evaluated": 0,
                "matched": 0,
                "blocked": 0,
                "terminated": 0,
                "action_failed": 0,
                "alerted": 0,
                "recorded": 0,
                "disabled": 0,
                "decisions": {"allow": 0, "record": 0, "alert": 0,
                              "block": 0, "terminate": 0},
            }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "mode": self._mode,
                "schema": API_CALL_SCHEMA,
                "event": API_CALL_EVENT,
                "builtin_rules": False,
                "note": "no built-in API rules; author dreamav.rule.v1 rules for event=api_call",
                "operations": list(API_OPERATIONS),
                "supported_api_count": len(SUPPORTED_API_NAMES),
                "stats": copy.deepcopy(self._stats),
                "recent": copy.deepcopy(list(self._recent)),
            }

    def set_policy(self, *, mode: Any = None, enabled: Any = None,
                   confirm: Any = None) -> dict[str, Any]:
        if mode is None and enabled is None:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "api_guard.set_policy requires mode or enabled")
        if mode is not None:
            if not isinstance(mode, str) or mode.strip().lower() not in API_GUARD_MODES:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "mode must be 'monitor' or 'protect'")
            mode = mode.strip().lower()
        if enabled is not None and not isinstance(enabled, bool):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "enabled must be a boolean")
        if confirm is not None and not isinstance(confirm, bool):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "confirm must be a boolean")
        if mode == "protect" and confirm is not True:
            raise p.ProtocolError(
                p.ERR_APPROVAL_REQUIRED,
                "switching api_guard to protect mode requires confirm=true",
                details={"required": {"confirm": True, "mode": "protect"}})
        with self._lock:
            if mode is not None:
                self._mode = mode
            if enabled is not None:
                self._enabled = enabled
            return self.status()

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._enabled

    @property
    def mode(self) -> str:
        with self._lock:
            return self._mode

    def record(self, *, peer_id: str, event: dict[str, Any], decision_action: str,
               matched: bool, block: bool, synchronous: bool, action_result: dict[str, Any],
               rule_ids: list[str]) -> None:
        with self._lock:
            self._stats["evaluated"] += 1
            counts = self._stats["decisions"]
            counts[decision_action] = int(counts.get(decision_action, 0)) + 1
            if matched:
                self._stats["matched"] += 1
                self._stats["alerted"] += 1
            if decision_action == "block" and block:
                self._stats["blocked"] += 1
            elif decision_action == "terminate":
                if action_result.get("terminated"):
                    self._stats["terminated"] += 1
                else:
                    self._stats["action_failed"] += 1
            elif decision_action == "record":
                self._stats["recorded"] += 1
            subject = event.get("subject") or {}
            obj = event.get("object") or {}
            api = event.get("api") or {}
            row = {
                "ts": time.time(),
                "peer_id": peer_id,
                "api": str(api.get("name") or ""),
                "operation": str(api.get("operation") or ""),
                "remote": bool(obj.get("remote")),
                "caller_pid": int(subject.get("pid") or 0),
                "target_pid": int(obj.get("target_pid") or 0),
                "synchronous": bool(synchronous),
                "matched": bool(matched),
                "decision": decision_action,
                "block": bool(block),
                "rule_ids": list(rule_ids)[:8],
                "action_result": copy.deepcopy(action_result),
            }
            self._recent.append(row)

    def note_disabled(self) -> None:
        with self._lock:
            self._stats["disabled"] += 1
            self._stats["evaluated"] += 1
            self._stats["decisions"]["allow"] = int(self._stats["decisions"].get("allow", 0)) + 1


__all__ = ["API_GUARD_MODES", "PartnerApiGuard"]