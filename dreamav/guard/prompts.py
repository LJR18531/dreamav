"""弹窗处置（单步动作询问）。

设计要点：
- 询问**不阻塞**监控线程：创建 prompt 后立即返回，处置动作在用户选择（或超时）
  后由 ``dispatch`` 执行。扫描/监控线程只负责发现事件。
- 超时选择默认动作；询问队列已满时只记录事件。
- 回调在复核并完成处置后才调用 ``remember``。
"""

from __future__ import annotations

import json
import math
import os
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_DECISIONS = 300


@dataclass
class Prompt:
    id: str
    kind: str
    title: str
    subject: str
    detail: str
    options: list[dict[str, Any]]
    default: str
    coalesce_key: tuple[str, ...]
    rule_id: str
    remember_key: str
    created: float
    deadline: float
    status: str = "pending"       # pending|decided|timeout|cancelled
    decision: str = ""
    decided_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "title": self.title,
            "subject": self.subject,
            "detail": self.detail,
            "options": list(self.options),
            "default": self.default,
            "rule_id": self.rule_id,
            "created": self.created,
            "deadline": self.deadline,
            "remaining_s": max(0.0, round(self.deadline - time.time(), 1)),
            "status": self.status,
            "decision": self.decision,
        }


class PromptManager:
    def __init__(self, decisions_path: Path | str | None, timeout: float = 25.0,
                 max_pending: int = 32,
                 dispatch: Callable[[Callable[[], None]], Any] | None = None,
                 on_event: Callable[[str, dict[str, Any]], None] | None = None) -> None:
        self.path = Path(decisions_path) if decisions_path else None
        self.timeout = max(1.0, float(timeout))
        self.max_pending = max(1, int(max_pending))
        self._dispatch = dispatch or (lambda fn: fn())
        self._on_event = on_event
        self._lock = threading.Lock()
        self._prompts: dict[str, Prompt] = {}
        self._timers: dict[str, threading.Timer] = {}
        self._callbacks: dict[str, Callable[[str, bool], None]] = {}
        self._decisions: dict[str, dict[str, Any]] = {}
        self._stopped = False
        self._counts = {"asked": 0, "decided": 0, "timeout": 0, "remembered": 0, "full": 0}
        self.load()

    # ------------------------------------------------------------ 持久化
    @staticmethod
    def _clean_meta(meta: Any) -> dict[str, Any]:
        """只保留可 JSON 序列化的简单元数据，避免持久化失败或注入异常对象。"""
        if not isinstance(meta, dict):
            return {}
        cleaned: dict[str, Any] = {}
        for key, value in meta.items():
            if not isinstance(key, str) or not key:
                continue
            if isinstance(value, (str, int, float, bool)) or value is None:
                cleaned[key[:64]] = value if not isinstance(value, str) else value[:512]
        return cleaned

    def load(self) -> None:
        self._decisions = {}
        if self.path is None or not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            return
        raw = data.get("decisions") if isinstance(data, dict) else None
        if not isinstance(raw, dict):
            return
        for key, item in raw.items():
            if not isinstance(item, dict) or not isinstance(item.get("action"), str):
                continue
            created = item.get("created", 0.0)
            if type(created) not in (int, float) or not 0 <= created < math.inf:
                continue
            entry: dict[str, Any] = {"action": item["action"], "created": created}
            meta = self._clean_meta(item.get("meta"))
            if meta:
                entry["meta"] = meta
            self._decisions[key] = entry

    def _save_locked(self, decisions: dict[str, dict[str, Any]]) -> None:
        assert self.path is not None
        payload = {"version": 1, "updated": time.strftime("%Y-%m-%d %H:%M:%S"),
                   "decisions": decisions}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.path.parent, prefix=".decisions-",
                                             suffix=".tmp", mode="w", encoding="utf-8", delete=False) as stream:
                temp_path = Path(stream.name)
                json.dump(payload, stream, ensure_ascii=True, indent=2)
            os.replace(temp_path, self.path)
            temp_path = None
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)

    def remember(self, key: str, action: str, meta: dict[str, Any] | None = None) -> bool:
        if not key:
            return False
        cleaned = self._clean_meta(meta)
        with self._lock:
            if self._stopped:
                return False
            entry: dict[str, Any] = {"action": action, "created": time.time()}
            if cleaned:
                entry["meta"] = cleaned
            decisions = {**self._decisions, key: entry}
            decisions = dict(sorted(decisions.items(), key=lambda item: item[1]["created"])[-MAX_DECISIONS:])
            if self.path is not None:
                self._save_locked(decisions)
            self._decisions = decisions
            return True

    def remembered_action(self, key: str) -> str:
        """查询某个记忆键已记住的动作；未记住时返回空串。"""
        if not key:
            return ""
        with self._lock:
            item = self._decisions.get(key)
            return str(item.get("action") or "") if isinstance(item, dict) else ""

    def decisions(self) -> list[dict[str, Any]]:
        """列出全部已记住的处置选择（按记忆时间倒序），包含可选 meta。"""
        with self._lock:
            rows = []
            for key, entry in self._decisions.items():
                meta = entry.get("meta") if isinstance(entry.get("meta"), dict) else {}
                rows.append({
                    "key": key,
                    "action": str(entry.get("action") or ""),
                    "created": float(entry.get("created") or 0.0),
                    "meta": dict(meta),
                })
        rows.sort(key=lambda item: item["created"], reverse=True)
        return rows

    def forget(self, key: str) -> bool:
        """撤销一条已记住的处置选择并持久化。"""
        if not key:
            return False
        with self._lock:
            if key not in self._decisions:
                return False
            decisions = {item: value for item, value in self._decisions.items() if item != key}
            if self.path is not None:
                self._save_locked(decisions)
            self._decisions = decisions
            return True

    # ------------------------------------------------------------ 询问
    def ask(self, *, kind: str, title: str, subject: str, options: list[dict[str, Any]],
            default: str, on_decide: Callable[[str, bool], None], detail: str = "",
            remember_key: str = "", coalesce_key: tuple[str, ...] = (), rule_id: str = "") -> dict[str, Any]:
        valid = {str(item["action"]) for item in options}
        if default not in valid:
            raise ValueError("弹窗默认动作必须在可选动作中")
        with self._lock:
            if self._stopped:
                return {"status": "cancelled"}
            remembered = self._decisions.get(remember_key, {}).get("action")
            if remembered in valid:
                status, decision = "remembered", remembered
                self._counts[status] += 1
            else:
                if coalesce_key:
                    for prompt in self._prompts.values():
                        if prompt.coalesce_key == coalesce_key:
                            return {"status": "coalesced", "id": prompt.id}
                if len(self._prompts) >= self.max_pending:
                    self._counts["full"] += 1
                    return {"status": "full"}
                now = time.time()
                prompt = Prompt(
                    id=uuid.uuid4().hex, kind=kind, title=title, subject=subject, detail=detail,
                    options=[dict(item) for item in options], default=default,
                    coalesce_key=coalesce_key, rule_id=rule_id, remember_key=remember_key,
                    created=now, deadline=now + self.timeout,
                )
                timer = threading.Timer(self.timeout, self._expire, args=(prompt.id,))
                timer.daemon = True
                self._prompts[prompt.id] = prompt
                self._timers[prompt.id] = timer
                self._callbacks[prompt.id] = on_decide
                self._counts["asked"] += 1
                payload = prompt.to_dict()
                status = "pending"
        if status == "pending":
            self._event("prompt", {"prompt": payload})
            timer.start()
            return {"status": "pending", "prompt": payload, "id": prompt.id}
        context = {"kind": kind, "subject": subject, "title": title, "rule_id": rule_id}
        if not self._call(on_decide, decision, False, context):
            return {"status": "failed"}
        self._event("auto", {**context, "decision": decision})
        return {"status": "remembered", "decision": decision}

    def decide(self, prompt_id: str, action: str, remember: bool = False) -> dict[str, Any]:
        action = str(action or "").strip()
        with self._lock:
            prompt = self._prompts.get(prompt_id)
            if prompt is None:
                return {"ok": False, "error": "事件不存在或已失效"}
            if action not in {item["action"] for item in prompt.options}:
                return {"ok": False, "error": f"不支持的处置动作: {action}"}
            callback = self._take_locked(prompt)
            prompt.status = "decided"
            prompt.decision = action
            prompt.decided_at = time.time()
            self._counts["decided"] += 1
        payload = {"prompt": prompt.to_dict(), "decision": action,
                   "remember_requested": bool(remember)}
        if not self._call(callback, action, bool(remember), payload):
            return {"ok": False, "error": "处置未提交，请查看守卫事件"}
        self._event("decided", payload)
        return {"ok": True, "prompt": payload["prompt"], "decision": action}

    def _take_locked(self, prompt: Prompt) -> Callable[[str, bool], None]:
        del self._prompts[prompt.id]
        self._timers.pop(prompt.id).cancel()
        return self._callbacks.pop(prompt.id)

    def _expire(self, prompt_id: str) -> None:
        with self._lock:
            prompt = self._prompts.get(prompt_id)
            if prompt is None:
                return
            callback = self._take_locked(prompt)
            prompt.status = "timeout"
            prompt.decision = prompt.default
            prompt.decided_at = time.time()
            self._counts["timeout"] += 1
        payload = {"prompt": prompt.to_dict(), "decision": prompt.default}
        if self._call(callback, prompt.default, False, payload):
            self._event("timeout", payload)

    # ------------------------------------------------------------ 回调
    def _call(self, callback: Callable[[str, bool], None], action: str, remember: bool,
              context: dict[str, Any]) -> bool:
        def run() -> None:
            try:
                callback(action, remember)
            except Exception as exc:
                self._event("error", {**context, "error": f"处置失败：{exc}"})

        try:
            self._dispatch(run)
        except Exception as exc:
            self._event("error", {**context, "error": f"无法提交处置：{exc}"})
            return False
        return True

    def _event(self, name: str, payload: dict[str, Any]) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event(name, payload)
        except Exception:
            pass

    # ------------------------------------------------------------ 查询/关停
    def pending(self) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            items = [prompt.to_dict() for prompt in self._prompts.values()]
        for item in items:
            item["remaining_s"] = max(0.0, round(float(item["deadline"]) - now, 1))
        items.sort(key=lambda item: item["created"])
        return items

    def status(self) -> dict[str, Any]:
        with self._lock:
            counts = dict(self._counts)
            pending = len(self._prompts)
            remembered = len(self._decisions)
        counts.update({"pending": pending, "remembered_rules": remembered,
                       "timeout_s": self.timeout})
        return counts

    def cancel_all(self, *, stop: bool = True) -> int:
        with self._lock:
            if stop:
                self._stopped = True
            count = len(self._prompts)
            for timer in self._timers.values():
                timer.cancel()
            self._prompts.clear()
            self._timers.clear()
            self._callbacks.clear()
            return count
