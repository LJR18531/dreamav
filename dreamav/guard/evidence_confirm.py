"""事件触发式二次确认（原创）。

高误报信号（启发式规则、脚本行为、内存低置信线索等）在进入自适应风险
账本前做一次轻量本地复核：检查对象是否存在、路径是否用户可写、目标是否
关键系统进程、是否短时间重复出现、规则严重度与跨域证据等。复核结果给出
可解释的置信度修正量：

- ``confirmed``：增加少量分数；
- ``weakened``：下调分数，避免误报升级为熔断；
- ``inconclusive`` / ``not_required``：不改变分数。

纯本地、只读、无外部依赖；可注入上下文函数做单测。
"""
from __future__ import annotations

import os
import threading
from collections.abc import Callable
from typing import Any

__all__ = ["EvidenceConfirmation"]

_CRITICAL_PROCESSES = {
    "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe",
    "winlogon.exe", "svchost.exe", "dwm.exe", "explorer.exe",
}
_SECURITY_TARGETS = (
    "\\windows defender\\", "\\windows\\system32\\config\\sam",
    "\\windows\\system32\\config\\security", "\\lsa\\", "\\policies\\",
)
_USER_WRITABLE = (
    "\\appdata\\", "\\temp\\", "\\tmp\\", "\\downloads\\", "\\public\\",
    "\\programdata\\", "\\startup\\", "\\$recycle.bin\\",
)
_EXEC_EXT = (".exe", ".dll", ".sys", ".scr", ".ps1", ".bat", ".cmd",
             ".vbs", ".js", ".hta", ".msi", ".lnk")
_SUSPICIOUS_ACTIONS = {
    "blocked", "quarantined", "suspended", "terminated", "removed",
    "restored", "decided", "auto", "prompt", "ask", "threat", "injection",
    "tamper", "persist", "cleared", "failed",
}


def _norm(value: Any) -> str:
    return str(value or "").replace("/", "\\").lower()


class EvidenceConfirmation:
    """Heuristic second-pass confirmation with explanation counters."""

    def __init__(self, *, exists_fn: Callable[[str], bool] | None = None) -> None:
        self._exists_fn = exists_fn or os.path.exists
        self._lock = threading.Lock()
        self.checked = 0
        self.confirmed = 0
        self.weakened = 0
        self.inconclusive = 0
        self.not_required = 0
        self.delta_total = 0.0

    def _path_exists(self, path: str) -> bool:
        if not path:
            return False
        try:
            return bool(self._exists_fn(path))
        except Exception:  # noqa: BLE001
            return False

    def confirm(self, event: dict[str, Any], *, budget_count: int = 1,
                context: dict[str, Any] | None = None) -> dict[str, Any]:
        if not isinstance(event, dict):
            return {"level": "not_required", "delta": 0.0, "reasons": [],
                    "evidence_score": 0.0}
        verdict = str(event.get("verdict") or "info").lower()
        severity = str(event.get("severity") or "").lower()
        kind = str(event.get("kind") or "").lower()
        action = str(event.get("action") or "").lower()
        if verdict not in ("suspicious", "malicious", "error") and \
                action not in _SUSPICIOUS_ACTIONS:
            with self._lock:
                self.not_required += 1
            return {"level": "not_required", "delta": 0.0,
                    "reasons": ["普通观察事件无需二次确认"], "evidence_score": 0.0}

        path = str(event.get("path") or "").strip()
        lower = _norm(path)
        name = str(event.get("name") or "").lower()
        calling = str(event.get("calling_process") or "").lower()
        target_name = str(event.get("target_process") or "").lower()
        target_pid = event.get("target_pid")
        evidence: dict[str, Any] = {}
        reasons: list[str] = []
        points = 0.0

        # 1) 进程/对象身份
        try:
            pid = int(event.get("pid") or 0)
        except (TypeError, ValueError):
            pid = 0
        if pid > 4 or name or calling:
            points += 0.05
            evidence["actor_identity"] = {"pid": pid, "name": name or calling}
            reasons.append("存在可识别的行为主体")
        if path and self._path_exists(path):
            points += 0.05
            evidence["path_exists"] = True
            reasons.append("目标对象真实存在于磁盘")
        elif path and kind in ("file", "process") and action not in ("removed", "quarantined", "terminated"):
            points -= 0.03
            evidence["path_exists"] = False
            reasons.append("目标路径当前不存在")

        # 2) 路径风险
        if any(marker in lower for marker in _USER_WRITABLE):
            points += 0.08
            evidence["user_writable"] = True
            reasons.append("路径位于用户可写目录")
        if lower.endswith(_EXEC_EXT):
            points += 0.03
            evidence["executable_target"] = True
        if any(marker in lower for marker in _SECURITY_TARGETS):
            points += 0.08
            evidence["security_target"] = True
            reasons.append("目标属于安全配置/防御组件")

        # 3) 规则严重度与跨域证据
        rule = str(event.get("rule") or event.get("correlation") or event.get("scenario") or "")
        if severity in ("critical", "high"):
            points += 0.08
            reasons.append(f"规则严重度为 {severity}")
        elif severity in ("medium", "low"):
            points += 0.02
        if kind in ("memory", "threat", "adaptive", "driver"):
            points += 0.04
            evidence["cross_domain"] = kind
            reasons.append(f"来自高价值监控域：{kind}")
        if action in ("blocked", "quarantined", "suspended", "terminated", "removed", "cleared"):
            points += 0.04
            reasons.append(f"已产生处置动作：{action}")

        # 4) 关键目标
        if target_name and target_name in _CRITICAL_PROCESSES:
            points += 0.08
            evidence["critical_target"] = target_name
            reasons.append("目标是关键系统进程")
        try:
            target_pid_i = int(target_pid or 0)
        except (TypeError, ValueError):
            target_pid_i = 0
        if target_pid_i and target_pid_i != pid:
            evidence["target_pid"] = target_pid_i
            points += 0.02

        # 5) 重复出现
        try:
            repeats = int(budget_count or 1)
        except (TypeError, ValueError):
            repeats = 1
        if repeats >= 2:
            points += min(0.10, 0.03 * (repeats - 1))
            evidence["repeat_count"] = repeats
            reasons.append(f"窗口内重复出现 {repeats} 次")
        if isinstance(context, dict) and context.get("lineage_suspicious"):
            points += 0.06
            evidence["lineage_suspicious"] = True
            reasons.append("进程血缘存在可疑前驱")

        # 6) 置信度原值
        raw_score = event.get("score")
        try:
            raw = float(raw_score) if raw_score is not None else None
        except (TypeError, ValueError):
            raw = None
        if raw is not None:
            evidence["raw_score"] = round(raw, 3)
            points += 0.04 if raw >= 0.8 else 0.0
        if not rule and raw is None:
            points -= 0.02

        points = round(max(0.0, min(1.0, points)), 3)
        if evidence.get("security_target") and evidence.get("user_writable"):
            level = "confirmed"
            delta = 0.08
            reasons.append("用户可写路径触碰安全配置，确认高风险")
        elif points >= 0.34:
            level = "confirmed"
            delta = 0.05
        elif points < 0.16:
            level = "weakened"
            delta = -0.12
            reasons.append("证据薄弱，下调自适应风险分")
        else:
            level = "inconclusive"
            delta = 0.0
            reasons.append("二次确认证据中性，保持原判")

        with self._lock:
            self.checked += 1
            if level == "confirmed":
                self.confirmed += 1
            elif level == "weakened":
                self.weakened += 1
            else:
                self.inconclusive += 1
            self.delta_total += delta
        return {
            "level": level,
            "delta": delta,
            "reasons": reasons[:10],
            "evidence_score": points,
            "evidence": evidence,
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "checked": self.checked,
                "confirmed": self.confirmed,
                "weakened": self.weakened,
                "inconclusive": self.inconclusive,
                "not_required": self.not_required,
                "avg_delta": round(self.delta_total / self.checked, 4) if self.checked else 0.0,
            }