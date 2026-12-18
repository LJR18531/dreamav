"""主动防御行为关联引擎（Kaspersky System Watcher 式多步判定）。

单个 ETW-TI 事件或单条父子链往往不足以定性。这里把短时间窗内的多个证据
（跨进程分配 → 写入 → APC/线程上下文；命令行转储 LSASS + TI 跨进程访问；
父子链 + 高信号命令行）关联成一个复合判定，减少“每一步都报一次”的噪声，
同时提高真正攻击链的置信度。

这里只做判定与告警文本，不直接处置；处置由 Guard 按现有
``behavior_action``/``mode`` 策略执行。时间窗和去重都在本模块内完成，
状态有上限，避免长跑占用内存。
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

# TI operation -> 归一化阶段
_STAGE = {
    "remote_alloc": "alloc",
    "remote_protect": "protect",
    "remote_mapview": "mapview",
    "remote_apc": "apc",
    "remote_thread_context": "context",
    "remote_read": "read",
    "remote_write": "write",
}
_EXEC_STAGES = {"apc", "context"}
_STAGING_STAGES = {"write", "mapview"}
# 同映像的多进程浏览器/运行时会在进程间做可执行内存管理，单独
# “分配+写入”不升级为注入；APC/线程上下文链仍保留。
_SELF_JIT_IMAGES = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "java.exe", "javaw.exe", "node.exe", "dotnet.exe", "devenv.exe", "code.exe",
}


def _stage(operation: str) -> str:
    text = str(operation or "")
    if text.endswith("_kernel_caller"):
        text = text[: -len("_kernel_caller")]
    return _STAGE.get(text, text)


def _exec_protection(value: Any) -> bool:
    """PAGE_EXECUTE*/RWX 的保护位（0x10/0x20/0x40/0x80）。"""
    text = str(value or "").strip()
    if not text:
        return False
    try:
        number = int(text, 0)
    except ValueError:
        return False
    return bool(number & (0x10 | 0x20 | 0x40 | 0x80))


def _base_name(name: str) -> str:
    text = str(name or "").strip().strip('"').replace("/", "\\")
    return text.rsplit("\\", 1)[-1].lower()


@dataclass(frozen=True)
class CorrelationHit:
    rule_id: str
    label: str
    severity: str
    score: float
    technique: str
    detail: str
    caller_pid: int = 0
    target_pid: int = 0
    caller_name: str = ""
    target_name: str = ""
    steps: tuple[str, ...] = field(default_factory=tuple)
    caller_create_time: str = ""
    target_create_time: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id, "label": self.label,
            "severity": self.severity, "score": self.score,
            "technique": self.technique, "detail": self.detail,
            "caller_pid": self.caller_pid, "target_pid": self.target_pid,
            "caller_name": self.caller_name, "target_name": self.target_name,
            "steps": list(self.steps), "caller_create_time": self.caller_create_time,
            "target_create_time": self.target_create_time,
        }


class BehaviorCorrelator:
    """维护短窗口证据并输出复合判定。

    ``on_detection`` 在调用线程内同步执行；Guard 只做入队/审计，不能阻塞。
    ``name_resolver(pid, create_time)`` 用于把 TI 目标 PID 解析成进程名
    （LSASS 判定需要）；解析失败时返回空串，不影响其他规则。
    """

    MAX_TI_SESSIONS = 4096
    MAX_PROCESSES = 2048
    MAX_DEDUPE = 4096

    def __init__(
        self,
        on_detection: Callable[[CorrelationHit], None],
        *,
        name_resolver: Callable[[int, str], str] | None = None,
        ti_window: float = 15.0,
        process_window: float = 30.0,
        lineage_window: float = 10.0,
        dedupe_window: float = 120.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._on_detection = on_detection
        self._name_resolver = name_resolver
        self._ti_window = max(2.0, float(ti_window))
        self._process_window = max(5.0, float(process_window))
        self._lineage_window = max(2.0, float(lineage_window))
        self._dedupe_window = max(10.0, float(dedupe_window))
        self._clock = clock
        self._ti: dict[tuple[int, str, int, str], dict[str, Any]] = {}
        self._processes: dict[int, dict[str, Any]] = {}
        self._lineage: dict[int, dict[str, Any]] = {}
        self._dedupe: dict[tuple[str, int, str, int, str], float] = {}
        self.detections = 0
        self.suppressed = 0
        self._lock = threading.RLock()

    def observe_ti(self, hit: dict[str, Any]) -> bool:
        with self._lock:
            return self._observe_ti(hit)

    def observe_lineage(self, child_pid: int, parent_name: str, child_name: str,
                        rule_id: str, label: str, severity: str) -> None:
        with self._lock:
            self._observe_lineage(child_pid, parent_name, child_name,
                                  rule_id, label, severity)

    def observe_process(self, pid: int, name: str, exe: str, cmdline: str,
                        command_rule_id: str = "", command_label: str = "",
                        command_severity: str = "") -> None:
        with self._lock:
            self._observe_process(pid, name, exe, cmdline, command_rule_id,
                                  command_label, command_severity)

    def status(self) -> dict[str, Any]:
        with self._lock:
            return self._status()

    # ------------------------------------------------------------ 内部
    def _name(self, pid: int, create_time: str) -> str:
        if not pid or self._name_resolver is None:
            return ""
        try:
            return str(self._name_resolver(int(pid), str(create_time or "")) or "")
        except Exception:  # noqa: BLE001 - 解析失败不能中断关联
            return ""

    def _prune(self, now: float) -> None:
        if len(self._ti) > self.MAX_TI_SESSIONS:
            self._ti = {
                key: item for key, item in self._ti.items()
                if now - float(item.get("last") or 0.0) <= self._ti_window
            } or dict(list(self._ti.items())[-self.MAX_TI_SESSIONS // 2:])
        if len(self._processes) > self.MAX_PROCESSES:
            self._processes = {
                pid: item for pid, item in self._processes.items()
                if now - float(item.get("ts") or 0.0) <= self._process_window
            } or dict(list(self._processes.items())[-self.MAX_PROCESSES // 2:])
        if len(self._lineage) > self.MAX_PROCESSES:
            self._lineage = {
                pid: item for pid, item in self._lineage.items()
                if now - float(item.get("ts") or 0.0) <= self._lineage_window
            }
        if len(self._dedupe) > self.MAX_DEDUPE:
            self._dedupe = {
                key: stamp for key, stamp in self._dedupe.items()
                if now - stamp <= self._dedupe_window
            }

    def _emit(self, hit: CorrelationHit, now: float) -> bool:
        key = (hit.rule_id, hit.caller_pid, hit.caller_create_time,
               hit.target_pid, hit.target_create_time)
        last = self._dedupe.get(key)
        if last is not None and now - last < self._dedupe_window:
            self.suppressed += 1
            return False
        self._dedupe[key] = now
        self.detections += 1
        self._on_detection(hit)
        return True

    # ------------------------------------------------------------ TI 关联
    def _observe_ti(self, hit: dict[str, Any]) -> bool:
        """喂入一条 ETW-TI 命中；返回 True 表示已产生复合判定。"""
        now = self._clock()
        self._prune(now)
        calling_pid = int(hit.get("calling_pid") or 0)
        target_pid = int(hit.get("target_pid") or 0)
        if not calling_pid or not target_pid or calling_pid == target_pid:
            return False
        caller_time = str(hit.get("calling_create_time") or "")
        target_time = str(hit.get("target_create_time") or "")
        caller_name = str(hit.get("calling_process") or "") or self._name(calling_pid, caller_time)
        target_name = str(hit.get("target_process") or "") or self._name(target_pid, target_time)
        stage = _stage(str(hit.get("operation") or ""))
        key = (calling_pid, caller_time, target_pid, target_time)
        session = self._ti.get(key)
        if session is None:
            session = {"ops": {}, "first": now, "last": now}
            self._ti[key] = session
        session["ops"][stage] = now
        session["last"] = now
        ops: dict[str, float] = session["ops"]
        steps = tuple(sorted(ops, key=ops.get))
        emitted = False
        process = self._processes.get(calling_pid)
        process_note = ""
        if process and now - float(process.get("ts") or 0.0) <= self._process_window:
            rule_label = str(process.get("command_label") or "")
            rule_sev = str(process.get("command_severity") or "").lower()
            if rule_label and rule_sev in ("high", "critical"):
                process_note = f"；调用方近期命令行命中「{rule_label}」"
        target_base = _base_name(target_name)

        # 只有读取才提示凭据访问风险；其他操作按各自的行为证据判断。
        if target_base == "lsass.exe" and stage == "read":
            verb = "读取"
            self._emit(CorrelationHit(
                "corr.lsass_access", f"LSASS 凭据{verb}",
                "critical", 96.0, "T1003.001",
                f"ETW-TI 捕获 {caller_name or calling_pid} {verb} LSASS "
                f"（{target_pid}）{process_note}",
                calling_pid, target_pid, caller_name, target_name, steps, caller_time, target_time,
            ), now)
            return True

        # 2) 注入链：写入/映射 + APC/线程上下文 = 跨进程注入执行。
        if ops.keys() & _EXEC_STAGES and ops.keys() & _STAGING_STAGES:
            exec_stage = "APC" if "apc" in ops else "线程上下文"
            self._emit(CorrelationHit(
                "corr.injection_chain", "跨进程注入执行链",
                "critical", 94.0, "T1055",
                f"{caller_name or calling_pid} → {target_name or target_pid}："
                f"{' → '.join(steps)}（{exec_stage} 执行阶段）{process_note}",
                calling_pid, target_pid, caller_name, target_name, steps, caller_time, target_time,
            ), now)
            return True

        # 3) 远程写入前已有远程分配：注入准备阶段。
        same_image_jit = (
            _base_name(caller_name) == _base_name(target_name)
            and _base_name(caller_name) in _SELF_JIT_IMAGES
        )
        if "write" in ops and "alloc" in ops and not same_image_jit:
            self._emit(CorrelationHit(
                "corr.injection_stage", "跨进程注入准备（分配+写入）",
                "high", 86.0, "T1055",
                f"{caller_name or calling_pid} → {target_name or target_pid}："
                f"远程分配后写入内存{process_note}",
                calling_pid, target_pid, caller_name, target_name, steps, caller_time, target_time,
            ), now)
            emitted = True

        # 4) 单独的远程线程上下文 / APC：线程劫持或 APC 注入。
        if not emitted and stage in _EXEC_STAGES:
            label = "远程线程上下文修改" if stage == "context" else "远程 APC 排队"
            technique = "T1055.003" if stage == "context" else "T1055.004"
            self._emit(CorrelationHit(
                "corr.thread_hijack" if stage == "context" else "corr.apc_injection",
                label, "medium", 65.0, technique,
                f"{caller_name or calling_pid} → {target_name or target_pid}：{label}{process_note}",
                calling_pid, target_pid, caller_name, target_name, steps, caller_time, target_time,
            ), now)
            emitted = True

        # 5) 单独的远程可执行分配/保护不单独定性：浏览器 JIT、.NET、Java
        #    也会跨进程分配 RWX。只有和写入/映射同时出现时才进入上面的
        #    injection_stage/injection_chain，避免把正常 JIT 当注入。

        # 6) 调用方近期有高信号命令行（如 LSASS 转储）时，把远程访问升级为链。
        if not emitted and process_note:
            self._emit(CorrelationHit(
                "corr.ti_command_chain", "命令行 + 跨进程内存操作",
                "high", 85.0, "T1055",
                f"{caller_name or calling_pid} → {target_name or target_pid}："
                f"{hit.get('note') or stage}{process_note}",
                calling_pid, target_pid, caller_name, target_name, steps, caller_time, target_time,
            ), now)
            emitted = True
        return emitted

    # ------------------------------------------------------------ 进程关联
    def _observe_lineage(self, child_pid: int, parent_name: str, child_name: str,
                        rule_id: str, label: str, severity: str) -> None:
        if not child_pid:
            return
        now = self._clock()
        self._lineage[int(child_pid)] = {
            "parent": parent_name, "child": child_name, "rule_id": rule_id,
            "label": label, "severity": severity, "ts": now,
        }

    def _observe_process(self, pid: int, name: str, exe: str, cmdline: str,
                        command_rule_id: str = "", command_label: str = "",
                        command_severity: str = "") -> None:
        """记录进程启动；若与已记录父子链在窗口内合并，输出复合判定。"""
        if not pid:
            return
        now = self._clock()
        self._prune(now)
        self._processes[int(pid)] = {
            "name": name, "exe": exe, "cmdline": str(cmdline or "")[:600],
            "command_rule_id": command_rule_id, "command_label": command_label,
            "command_severity": command_severity, "ts": now,
        }
        lineage = self._lineage.pop(int(pid), None)
        if lineage is None or now - float(lineage.get("ts") or 0.0) > self._lineage_window:
            return
        lineage_sev = str(lineage.get("severity") or "").lower()
        command_sev = str(command_severity or "").lower()
        if lineage_sev not in ("high", "critical") or command_sev not in ("medium", "high", "critical"):
            return
        severity = "critical" if "critical" in (lineage_sev, command_sev) else "high"
        score = 95.0 if severity == "critical" else 86.0
        technique = "T1204" if "office" in str(lineage.get("rule_id")) else "T1059"
        child = str(name or lineage.get("child") or "")
        parent = str(lineage.get("parent") or "")
        self._emit(CorrelationHit(
            "corr.lineage_command", "父子链 + 高信号命令行",
            severity, score, technique,
            f"攻击链：{parent or '未知父进程'} → {child}；"
            f"父子链「{lineage.get('label')}」+ 命令行「{command_label}」",
            int(pid), 0, child, parent, (str(lineage.get("rule_id")), command_rule_id),
        ), now)

    # ------------------------------------------------------------ 状态
    def _status(self) -> dict[str, Any]:
        now = self._clock()
        self._prune(now)
        return {
            "enabled": True,
            "detections": self.detections,
            "suppressed": self.suppressed,
            "ti_sessions": len(self._ti),
            "tracked_processes": len(self._processes),
            "lineage": len(self._lineage),
        }
