"""威胁溯源：把本机时间线事件还原成「威胁 → 操作时间线 → 攻击链」的可读视图。

设计要点：
- 只读：只消费 TimelineStore 里已有的本机事件（Guard / WESP / 扫描），不执行命令、
  不触碰文件、不上传数据；
- 可解释：每个节点都带稳定的操作类型中文名、最终裁决（放行 / 已阻止 / 已隔离 /
  已告警 …）与可复制的原始字段，未观测到的字段保持为空，不臆造；
- 会聚合：按 PID / 父子进程 / 进程映像路径 / 目标路径 / 祖先快照把同一威胁相关的
  事件并成一个案件，再按时间顺序串成攻击链；
- 可复现：案件 ID 取最强锚点事件的指纹哈希，同一批日志重建结果稳定。
"""
from __future__ import annotations

import csv
import datetime as _dt
import hashlib
import html
import io
import json
import os
import tempfile
import threading
import time
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
VERDICT_RANK = {"clean": 0, "info": 0, "unknown": 0, "error": 1, "suspicious": 2, "malicious": 3}
VERDICT_LABEL = {"malicious": "恶意", "suspicious": "可疑", "clean": "安全", "error": "错误", "info": ""}
SOURCE_LABEL = {"guard": "主动防御", "wesp": "WESP", "scan": "扫描引擎", "dreamav": "DreamAV"}
TELEMETRY_LABEL = {
    "etw-ti": "内核 ETW-TI",
    "sample-self-report": "样本自报（演示）",
    "demo-runner": "演练运行器补全（演示）",
    "correlator": "Guard 关联引擎",
    "guard": "Guard 用户态",
    "wesp": "WESP 防护",
    "scan": "扫描引擎",
    "other": "本机日志",
}
_IOC_TYPE_LABEL = {
    "process": "进程", "file": "文件路径", "command": "命令行", "rule": "命中规则",
    "technique": "ATT&CK", "registry": "注册表", "network": "网络", "hash": "SHA256",
}
_IOC_TYPE_ORDER = {name: index for index, name in enumerate(
    ("process", "file", "rule", "command", "technique", "registry", "network", "hash"))}
_IOC_GENERIC_PROCESSES = frozenset({
    "系统防护", "wesp 防护", "dreamav 扫描", "unknown", "未知进程",
})
_RELATION_COMMON_PROCESSES = frozenset({
    "explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
    "cscript.exe", "mshta.exe", "conhost.exe", "rundll32.exe", "regsvr32.exe",
    "services.exe", "svchost.exe", "winlogon.exe", "userinit.exe", "wininit.exe",
    "smss.exe", "csrss.exe", "taskeng.exe", "runtimebroker.exe", "system",
    "system idle process", "registry", "memcompression", "dreamav.exe",
})
_RELATION_GENERIC_RULES = frozenset({
    "proc.create", "file.write", "file.write?", "scan.result", "process.create",
})
RANGE_KEYS = ("all", "today", "7d", "30d")
SORT_KEYS = ("newest", "oldest", "severity", "handled", "nodes", "ioc", "related")
SORT_LABEL = {
    "newest": "最新优先", "oldest": "最早优先", "severity": "严重度优先",
    "handled": "已处置优先", "nodes": "节点数最多", "ioc": "IOC 最多",
    "related": "同源最多",
}
CASE_STATUS_LABELS = {"open": "待处理", "investigating": "处理中", "closed": "已闭环"}
CASE_STATUS_ORDER = ("open", "investigating", "closed")

ACTION_TYPES = {
    "process_create": "进程创建",
    "child_process": "子进程创建",
    "command_exec": "命令行执行",
    "memory_injection": "内存注入",
    "remote_thread": "远程线程",
    "credential_access": "凭据访问",
    "shadow_copy_delete": "卷影删除",
    "recovery_disable": "恢复禁用",
    "log_clear": "日志清除",
    "firewall_tamper": "防火墙篡改",
    "file_write": "文件写入",
    "file_delete": "文件删除",
    "file_acl": "权限修改",
    "startup_tamper": "启动项篡改",
    "autostart_write": "自启动写入",
    "registry_write": "注册表修改",
    "registry_tamper": "安全策略篡改",
    "service_create": "服务创建",
    "task_create": "计划任务",
    "ransomware_burst": "批量加密",
    "memory_clear": "内存清除",
    "memory_threat": "内存威胁",
    "network_block": "网络阻断",
    "network_event": "网络连接",
    "driver_load": "驱动加载",
    "image_load": "镜像加载",
    "handle_access": "句柄访问",
    "pipe_create": "管道创建",
    "threat_detected": "威胁检出",
    "file_scan": "文件扫描",
    "other": "其他操作",
}

_ACTION_DECISIONS = {
    "blocked": ("blocked", "已阻止"),
    "terminated": ("blocked", "已终止"),
    "suspended": ("blocked", "已挂起"),
    "r0_block": ("blocked", "已阻止"),
    "quarantined": ("quarantined", "已隔离"),
    "cleared": ("blocked", "已清除"),
    "removed": ("blocked", "已移除"),
    "restored": ("blocked", "已恢复"),
    "allowed": ("allowed", "放行"),
    "remembered": ("allowed", "放行"),
    "detected": ("alert", "已检出"),
    "ask": ("alert", "待确认"),
    "failed": ("alert", "处理失败"),
    "cancelled": ("alert", "已取消"),
    "timeout": ("alert", "已超时"),
}
_DECISION_TONE = {
    "allowed": "ok", "quarantined": "warn", "blocked": "danger", "alert": "danger", "info": "muted",
}
_OVERALL_PRIORITY = {
    "blocked": 90, "quarantined": 85, "alert": 50, "allowed": 30, "info": 10,
}
_ACTION_ANCHOR_WEIGHT = {
    "quarantined": 14, "blocked": 13, "terminated": 13, "r0_block": 13,
    "suspended": 12, "cleared": 12, "detected": 9,
}
_KIND_ANCHOR_WEIGHT = {"threat": 8, "memory": 7, "scan": 4}

# 视为「会话边界」的启动器/系统宿主：它们的子进程仍记为「进程创建」，
# 其它进程（如 veyra-worker.exe）再拉起子进程才记为「子进程创建」。
_BOUNDARY_NAMES = frozenset({
    "explorer.exe", "services.exe", "svchost.exe", "winlogon.exe", "userinit.exe",
    "wininit.exe", "smss.exe", "csrss.exe", "taskeng.exe", "runtimebroker.exe",
    "system", "system idle process", "registry", "memcompression", "dreamav.exe",
})

_INJECTION_TOKENS = (
    "injection", "t1055", "writeprocessmemory", "createremotethread", "ntcreatethreadex",
    "queueuserapc", "setthreadcontext", "ntmapviewofsection", "mapviewofsection",
    "ntwritevirtualmemory", "ntcreatethread", "内存注入", "进程注入", "注入",
)
_THREAD_TOKENS = ("remote_thread", "createremotethread", "ntcreatethread", "queueuserapc",
                  "setthreadcontext", "远程线程", "apc")
_CRED_TOKENS = ("lsass", "lsaiso", "credential", "minidump", "凭据")
_PERSIST_TOKENS = (
    "\\currentversion\\run", "\\runonce", "\\winlogon", "image file execution options",
    "appinit", "userinit", "policies\\explorer\\run", "persistence",
)
_TAMPER_TOKENS = ("security_tamper", "defender", "\\lsa\\", "enablelua", "policies\\system",
                  "firewall", "安全策略", "篡改")

_SEV_RANK = SEVERITY_RANK
_VERDICT_RANK = VERDICT_RANK


def _text(value: Any, limit: int = 4000) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _int_or_none(value: Any) -> int | None:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _basename(path: str) -> str:
    text = str(path or "").strip().strip('"')
    if not text:
        return ""
    return os.path.basename(text.replace("/", "\\"))


def _looks_like_path(text: str) -> bool:
    value = str(text or "").strip()
    return len(value) > 3 and ("\\" in value or ":/" in value or os.path.isabs(value))


def _norm_path(text: str) -> str:
    value = str(text or "").strip().strip('"').lower()
    if not value:
        return ""
    if "\\" in value or ":" in value:
        return value.rstrip("\\/")
    return ""


def _first_sentence(text: str, limit: int = 60) -> str:
    raw = str(text or "").strip()
    if not raw:
        return ""
    for sep in ("；", ";", "。", "\n"):
        if sep in raw:
            raw = raw.split(sep, 1)[0].strip()
            break
    if len(raw) > limit:
        raw = raw[:limit].rstrip() + "…"
    return raw


def _norm_severity(raw: Any, verdict_raw: str) -> str:
    value = _text(raw, 40).lower()
    if value in SEVERITY_RANK and value != "info":
        return value
    if verdict_raw in SEVERITY_RANK and verdict_raw != "info":
        return verdict_raw
    if verdict_raw == "malicious":
        return "high"
    if verdict_raw == "suspicious":
        return "medium"
    return "info"


def _verdict_class(verdict_raw: str, severity: str) -> str:
    value = verdict_raw.strip().lower()
    if value in ("malicious", "suspicious", "clean", "error"):
        return value
    if value in ("critical", "high"):
        return "suspicious"
    if value == "medium":
        return "suspicious"
    if severity == "critical":
        return "malicious"
    return "info"


def _decision_for(action: str, verdict_cls: str, severity: str, kind: str) -> tuple[str, str]:
    mapped = _ACTION_DECISIONS.get(action)
    if mapped is not None:
        return mapped
    if kind == "scan":
        if verdict_cls in ("malicious", "suspicious"):
            return ("alert", "已检出")
        if verdict_cls == "clean":
            return ("info", "安全")
        return ("info", "已扫描")
    if verdict_cls == "malicious" or severity == "critical":
        return ("alert", "已告警")
    if verdict_cls == "suspicious" or severity in ("high", "medium"):
        return ("alert", "已告警")
    if verdict_cls == "error":
        return ("info", "无法判定")
    return ("info", "已记录")


def _session_boundary(name: str) -> bool:
    base = _basename(name).lower()
    return base in _BOUNDARY_NAMES


class _UnionFind:
    __slots__ = ("parent", "rank")

    def __init__(self, size: int) -> None:
        self.parent = list(range(size))
        self.rank = [0] * size

    def find(self, x: int) -> int:
        parent = self.parent
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        rank = self.rank
        if rank[ra] < rank[rb]:
            ra, rb = rb, ra
        self.parent[rb] = ra
        if rank[ra] == rank[rb]:
            rank[ra] += 1


def _classify(kind: str, action: str, rule: str, detail: str, command: str, path: str,
              registry: str, correlation: str, technique: str, operation: str,
              proc_name: str, proc_path: str, parent_name: str, parent_pid: int | None,
              ppid: int | None, ancestry: list[dict[str, Any]],
              calling_process: str, target_process: str, target_pid: int | None,
              source: str, verdict_cls: str, severity: str) -> dict[str, Any]:
    """把一条原始事件映射成统一节点语义：操作类型 / 执行进程 / 操作目标。"""
    fallback_actor = {"guard": "系统防护", "wesp": "WESP 防护", "scan": "DreamAV 扫描"}.get(
        source, "系统防护")
    actor_name, actor_path, actor_pid = proc_name, proc_path, None
    target = ""
    target_kind = "other"
    target_pid_out: int | None = None
    code = ""
    text = " ".join([rule, correlation, detail, command, path]).lower()
    cmd_low = command.lower()

    if kind == "scan":
        actor_name, actor_path, actor_pid = "DreamAV 扫描", "", None
        target = path or "未知文件"
        target_kind = "file"
        code = "threat_detected" if verdict_cls in ("malicious", "suspicious") else "file_scan"
        return {"code": code, "actor": actor_name, "actor_path": actor_path, "actor_pid": actor_pid,
                "target": target, "target_kind": target_kind, "target_pid": target_pid_out}

    if kind in ("threat", "memory"):
        low_all = f"{rule} {correlation} {technique} {operation} {detail}".lower()
        if any(token in low_all for token in _INJECTION_TOKENS):
            code = "memory_injection"
            actor_name = calling_process or proc_name or fallback_actor
            target = target_process or (f"PID {target_pid}" if target_pid else (operation or "目标进程"))
            target_kind, target_pid_out = "process", target_pid
        elif any(token in low_all for token in _CRED_TOKENS):
            code = "credential_access"
            actor_name = calling_process or proc_name or fallback_actor
            target = target_process or "LSASS"
            target_kind, target_pid_out = "process", target_pid
        elif any(token in low_all for token in _THREAD_TOKENS):
            code = "remote_thread"
            actor_name = calling_process or proc_name or fallback_actor
            target = target_process or (f"PID {target_pid}" if target_pid else "远程线程")
            target_kind, target_pid_out = "process", target_pid
        elif kind == "memory":
            code = "memory_clear" if action == "cleared" else "memory_threat"
            actor_name = proc_name or calling_process or "DreamAV"
            target = path or proc_path or target_process or "内存区域"
            target_kind, target_pid_out = "memory", target_pid
        else:
            code = "threat_detected"
            actor_name = calling_process or proc_name or "ETW-TI"
            target = target_process or operation or _first_sentence(detail, 80) or "内核事件"
            target_kind, target_pid_out = "process", target_pid
        return {"code": code, "actor": actor_name, "actor_path": actor_path, "actor_pid": actor_pid,
                "target": target, "target_kind": target_kind, "target_pid": target_pid_out}

    # 破坏防护类命令/行为：由执行工具自身触发才归为「卷影删除」等；cmd.exe /c 包装层
    # 仍按「命令行执行」展示，真正落刀的工具进程再记为「卷影删除」。
    proc_base = _basename(proc_name or proc_path).lower()
    if proc_base != "cmd.exe":
        if ("vssadmin" in text or "shadowcopy" in text or "shadow copy" in text
                or "wbadmin" in text or "卷影" in detail) and any(
                    token in text for token in ("delete", "删除", "resize", "storage", "catalog")):
            code = "shadow_copy_delete"
            actor_name = proc_name or _basename(cmd_low.split(" ", 1)[0]) or fallback_actor
            target = command or _first_sentence(detail, 160) or "卷影副本"
            target_kind = "command"
        elif ("recoveryenabled" in text or ("bcdedit" in text and "recovery" in text)
              or "恢复环境" in detail or "关闭恢复" in detail):
            code = "recovery_disable"
            actor_name = proc_name or fallback_actor
            target = command or _first_sentence(detail, 160) or "系统恢复"
            target_kind = "command"
        elif (("wevtutil" in text and ("cl" in text.split() or "clear" in text))
              or "清除日志" in detail or "清日志" in detail):
            code = "log_clear"
            actor_name = proc_name or fallback_actor
            target = command or _first_sentence(detail, 160) or "安全日志"
            target_kind = "command"
        elif ("advfirewall" in text and "state" in text and "off" in text) or "关闭防火墙" in detail:
            code = "firewall_tamper"
            actor_name = proc_name or fallback_actor
            target = command or _first_sentence(detail, 160) or "Windows 防火墙"
            target_kind = "command"

    if not code and kind == "process":
        low_action = action.lower()
        if low_action == "wesp_thread" or "remote_create" in rule or "thread.remote" in rule:
            code = "remote_thread"
            actor_name = proc_name or calling_process or fallback_actor
            target = command or target_process or _first_sentence(detail, 120) or "远程线程"
            target_kind, target_pid_out = "process", target_pid
        elif low_action == "wesp_load_image" or "user_writable_load" in rule:
            code = "image_load"
            actor_name = proc_name or fallback_actor
            target = path or proc_path or proc_name or "映像"
            target_kind = "file"
        elif "pipe" in low_action or "pipe" in rule or "mailslot" in rule:
            code = "pipe_create"
            actor_name = proc_name or fallback_actor
            target = path or _first_sentence(detail, 120) or "命名管道"
            target_kind = "pipe"
        elif "driver" in low_action or "driver" in rule:
            code = "driver_load"
            actor_name = proc_name or fallback_actor
            target = path or proc_path or _first_sentence(detail, 120) or "驱动"
            target_kind = "driver"
        elif "handle" in low_action or "handle" in rule or rule.startswith("ob_"):
            code = "handle_access"
            actor_name = proc_name or calling_process or fallback_actor
            target = target_process or path or _first_sentence(detail, 120) or "目标对象"
            target_kind, target_pid_out = "process", target_pid
        else:
            # 父进程是否存在且不是会话边界，决定「进程创建」还是「子进程创建」；
            # cmd.exe 作为命令行包装层时仍记为「命令行执行」。
            parent_base = _basename(parent_name).lower()
            has_parent = bool(parent_name) and bool(parent_pid and parent_pid > 4)
            non_boundary_parent = has_parent and bool(parent_base) and not _session_boundary(parent_name)
            parent_node = None
            for item in ancestry[1:]:
                if isinstance(item, dict):
                    parent_node = item
                    break
            parent_path = _text((parent_node or {}).get("path"), 2000) if parent_node else ""
            is_command_rule = rule.startswith("cmd.") or "命令行" in detail
            if proc_base == "cmd.exe" and (command or is_command_rule):
                code = "command_exec"
                actor_name = proc_name or "cmd.exe"
                target = command or _first_sentence(detail, 160) or "cmd.exe"
                target_kind = "command"
            elif non_boundary_parent:
                code = "child_process"
                actor_name = parent_name
                actor_pid = parent_pid
                actor_path = parent_path
                target = command or proc_name or proc_path
                target_kind = "command" if command else "process"
            elif is_command_rule:
                code = "command_exec"
                actor_name = proc_name or _basename(proc_path) or fallback_actor
                target = command or _first_sentence(detail, 160) or proc_name
                target_kind = "command"
            elif has_parent and parent_base:
                code = "process_create"
                actor_name = parent_name
                actor_pid = parent_pid
                actor_path = parent_path
                target = proc_name or proc_path or command
                target_kind = "process"
            else:
                code = "process_create"
                actor_name = proc_name or _basename(proc_path) or fallback_actor
                actor_pid = None
                target = proc_path or proc_name or "进程"
                target_kind = "process"

    if not code and kind in ("file",):
        if "ransom" in rule.lower() or "勒索" in detail or "批量加密" in detail:
            code = "ransomware_burst"
            actor_name = proc_name or fallback_actor
            target = path or _basename(path) or "被加密文件"
            target_kind = "file"
        elif ("file.acl" in rule.lower() or "security_descriptor" in text
              or "security descriptor" in text or "setsecurity" in text
              or "权限修改" in detail or "修改权限" in detail):
            code = "file_acl"
            actor_name = proc_name or fallback_actor
            target = path or "文件"
            target_kind = "file"
        elif "delete" in text or "removed" in action or "删除" in detail:
            code = "file_delete"
            actor_name = proc_name or fallback_actor
            target = path or "文件"
            target_kind = "file"
        elif rule.startswith("file.startup") or "启动校验" in detail or "startup" in rule:
            code = "startup_tamper"
            actor_name = proc_name or fallback_actor
            target = path or "启动项"
            target_kind = "file"
        else:
            code = "file_write"
            actor_name = proc_name or fallback_actor
            target = path or "文件"
            target_kind = "file"

    if not code and kind in ("registry", "browser"):
        key_text = f"{rule} {registry or path}".lower()
        if any(token in key_text for token in _PERSIST_TOKENS):
            code = "autostart_write"
        elif any(token in key_text or token in detail.lower() for token in _TAMPER_TOKENS):
            code = "registry_tamper"
        else:
            code = "registry_write"
        actor_name = proc_name or fallback_actor
        target = registry or path or _first_sentence(detail, 160) or "注册表"
        target_kind = "registry"

    if not code and kind == "autostart":
        code = "autostart_write"
        actor_name = proc_name or fallback_actor
        target = path or registry or _first_sentence(detail, 160) or "自启动项"
        target_kind = "registry" if registry or "\\" in (path or "") else "file"

    if not code and kind == "service":
        code = "service_create"
        actor_name = proc_name or fallback_actor
        target = path or _first_sentence(detail, 160) or "Windows 服务"
        target_kind = "service"

    if not code and kind == "task":
        code = "task_create"
        actor_name = proc_name or fallback_actor
        target = path or _first_sentence(detail, 160) or "计划任务"
        target_kind = "task"

    if not code and kind == "network":
        blocked = action in ("blocked", "terminated", "r0_block")
        code = "network_block" if blocked else "network_event"
        actor_name = proc_name or fallback_actor
        target = path or _first_sentence(detail, 160) or "网络连接"
        target_kind = "network"

    if not code:
        code = "other"
        actor_name = proc_name or fallback_actor
        target = path or registry or _first_sentence(detail, 120) or "对象"

    return {"code": code, "actor": actor_name, "actor_path": actor_path, "actor_pid": actor_pid,
            "target": target, "target_kind": target_kind, "target_pid": target_pid_out}


def normalize_event(raw: dict[str, Any], index: int = 0) -> dict[str, Any] | None:
    """把 TimelineStore 行（或同形事件字典）规范成溯源节点。"""
    if not isinstance(raw, dict):
        return None
    kind = _text(raw.get("kind") or raw.get("event") or "event", 80).lower()
    if kind in ("system", ""):
        return None
    meta = raw.get("meta") if isinstance(raw.get("meta"), dict) else {}
    source = _text(raw.get("source") or "guard", 40).lower()
    action = _text(raw.get("action") or "observed", 80).lower()
    rule = _text(raw.get("rule_id") or raw.get("rule") or "", 200)
    detail = _text(raw.get("detail") or "", 4000)
    command = _text(raw.get("command") or raw.get("command_line") or "", 4000)
    path = _text(raw.get("path") or "", 4000)
    registry = _text(raw.get("registry_key") or raw.get("key") or "", 4000)
    remote_ip = _text(raw.get("remote_ip") or raw.get("ip") or "", 120)
    remote_port = _int_or_none(raw.get("remote_port") or raw.get("port"))
    try:
        ts = float(raw.get("ts") or 0.0)
    except (TypeError, ValueError):
        ts = 0.0
    pid = _int_or_none(raw.get("pid"))
    ppid = _int_or_none(raw.get("ppid"))
    ancestry = raw.get("ancestry") if isinstance(raw.get("ancestry"), list) else []
    ancestry = [item for item in ancestry if isinstance(item, dict)]
    proc_name = _text(raw.get("process") or "", 240)
    proc_path = _text(raw.get("process_path") or "", 2000)
    if not proc_name and ancestry and _int_or_none(ancestry[0].get("pid")) == pid:
        proc_name = _text(ancestry[0].get("name"), 240)
        proc_path = proc_path or _text(ancestry[0].get("path"), 2000)
    if not proc_name and proc_path:
        proc_name = _basename(proc_path)
    # Guard 对每次新进程都会提交一次例行扫描；扫描通过的记录（verdict=clean、
    # 无规则/命令行）只是确认，不是威胁操作，过滤掉以免污染攻击链。
    if kind == "process" and action == "observed" and not rule and not command:
        raw_verdict = _text(raw.get("verdict") or "", 40).lower()
        detail_low = detail.lower()
        clean_details = {"", proc_name.lower(), proc_path.lower(), _basename(proc_path).lower()}
        if raw_verdict == "clean" and detail_low in clean_details:
            return None
    if (not proc_name and not proc_path and kind == "process" and _looks_like_path(path)
            and action in ("observed", "wesp_rule", "wesp_thread", "wesp_load_image", "blocked",
                           "terminated", "suspended", "allowed", "remembered", "quarantined",
                           "detected")):
        # Guard / WESP 的进程告警里 path 就是进程映像（没有单独的 process 字段）。
        proc_path = path
        proc_name = _basename(path)
    parent_name = _text(meta.get("parent") or raw.get("parent"), 240)
    parent_pid = _int_or_none(meta.get("parent_pid") or raw.get("parent_pid"))
    if not parent_name and len(ancestry) >= 2 and _int_or_none(ancestry[0].get("pid")) == pid:
        parent_name = _text(ancestry[1].get("name"), 240)
        parent_pid = parent_pid or _int_or_none(ancestry[1].get("pid"))
    if not parent_pid and ppid and ppid > 4:
        parent_pid = ppid
    correlation = _text(meta.get("correlation") or raw.get("correlation"), 200)
    calling_process = _text(meta.get("calling_process") or raw.get("calling_process"), 240)
    target_process = _text(meta.get("target_process") or raw.get("target_process"), 240)
    if not target_process and (kind in ("threat", "memory") or correlation):
        target_process = _text(meta.get("target") or raw.get("target"), 240)
    target_pid = _int_or_none(meta.get("target_pid") or raw.get("target_pid"))
    technique = _text(meta.get("technique") or meta.get("mitre") or raw.get("technique")
                      or raw.get("mitre"), 120)
    operation = _text(meta.get("operation") or raw.get("operation"), 120)
    verdict_raw = _text(raw.get("verdict") or "", 40).lower()
    severity = _norm_severity(raw.get("severity"), verdict_raw)
    verdict_cls = _verdict_class(verdict_raw, severity)
    # Guard 的 threat/memory 事件按历史约定把 critical/high 写在 verdict 字段里，
    # 这类关联判定不是“可疑”，应还原为恶意。
    if kind in ("threat", "memory") and verdict_raw in ("critical", "high"):
        verdict_cls = "malicious"

    info = _classify(kind, action, rule, detail, command, path, registry, correlation, technique,
                     operation, proc_name, proc_path, parent_name, parent_pid, ppid, ancestry,
                     calling_process, target_process, target_pid, source, verdict_cls, severity)
    code = info["code"]
    decision, decision_label = _decision_for(action, verdict_cls, severity, kind)

    # 进程类事件若未给出执行者 PID，按原事件语义回填（actor 是父进程时用 parent_pid）。
    actor_pid = info.get("actor_pid")
    if actor_pid is None and code in ("process_create", "child_process"):
        actor_pid = parent_pid if info["actor"] and _basename(info["actor"]).lower() == _basename(parent_name).lower() else pid
    if actor_pid is None and code not in ("process_create", "child_process", "command_exec"):
        actor_pid = pid
    if code == "command_exec":
        actor_pid = pid

    detection = _text(raw.get("detection") or meta.get("detection") or "", 200)
    reasons = raw.get("reasons") or meta.get("reasons") or []
    if not isinstance(reasons, list):
        reasons = [str(reasons)] if reasons else []
    root_pid = _int_or_none(raw.get("root_pid"))
    if root_pid is None and ancestry:
        root_pid = _int_or_none(ancestry[-1].get("pid"))
    event_source = _text(meta.get("event_source") or raw.get("event_source") or "", 40).lower()
    telemetry_source = _text(
        meta.get("telemetry_source") or raw.get("telemetry_source") or "", 60).lower()
    if telemetry_source in ("sample-self-report", "demo-runner"):
        telemetry = telemetry_source
    elif source == "wesp":
        telemetry = "wesp"
    elif source == "scan":
        telemetry = "scan"
    elif source == "guard":
        if event_source == "etw-ti":
            telemetry = "etw-ti"
        elif event_source == "correlator":
            telemetry = "correlator"
        else:
            telemetry = "guard"
    else:
        telemetry = "other"
    sha256 = _text(raw.get("sha256") or meta.get("sha256") or "", 128).lower()
    evidence_meta = {}
    for key in ("correlation", "rule_label", "operation", "event_id", "score",
                "calling_process", "target_process", "target_pid", "steps",
                "calling_create_time", "target_create_time", "event_source",
                "telemetry_source", "quarantine", "attribution", "mode", "confidence"):
        value = meta.get(key)
        if value not in (None, "", [], {}):
            evidence_meta[key] = value
    evidence = {
        "fingerprint": _text(raw.get("fingerprint"), 200),
        "source": source,
        "event_source": event_source,
        "telemetry": telemetry,
        "kind": kind,
        "action": action,
        "rule_id": rule,
        "correlation": correlation,
        "severity": severity,
        "verdict": verdict_raw,
        "score": raw.get("score") if raw.get("score") is not None else meta.get("score"),
        "reasons": reasons[:6],
        "detail": detail,
        "command": command,
        "path": path,
        "meta": evidence_meta,
    }

    node = {
        "id": str(raw.get("id") if raw.get("id") is not None else f"e{index}"),
        "fingerprint": _text(raw.get("fingerprint"), 200),
        "ts": ts,
        "time": _text(raw.get("time") or time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)), 40),
        "time_hms": time.strftime("%H:%M:%S", time.localtime(ts)) if ts > 0 else "--:--:--",
        "source": source,
        "source_label": SOURCE_LABEL.get(source, source or "DreamAV"),
        "kind": kind,
        "action": action,
        "action_code": code,
        "action_type": ACTION_TYPES.get(code, "其他操作"),
        "process": info["actor"],
        "process_path": info.get("actor_path") or "",
        "pid": actor_pid,
        "parent": parent_name,
        "parent_pid": parent_pid,
        "target": _text(info.get("target"), 1000),
        "target_kind": info.get("target_kind") or "other",
        "target_pid": info.get("target_pid"),
        "command": command,
        "detail": detail,
        "rule_id": rule,
        "technique": technique,
        "correlation": correlation,
        "path": path,
        "registry_key": registry,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "severity": severity,
        "severity_label": SEVERITY_LABEL.get(severity, severity),
        "verdict": verdict_raw,
        "verdict_class": verdict_cls,
        "verdict_label": VERDICT_LABEL.get(verdict_cls, ""),
        "detection": detection,
        "reasons": reasons[:6],
        "decision": decision,
        "decision_label": decision_label,
        "decision_tone": _DECISION_TONE.get(decision, "muted"),
        "root_pid": root_pid,
        "telemetry": telemetry,
        "telemetry_label": TELEMETRY_LABEL.get(telemetry, telemetry),
        "sha256": sha256,
        "evidence": evidence,
        "is_anchor": False,
        "_order": index,
        "_ancestry": ancestry,
    }
    node["is_anchor"] = _is_anchor(node)
    node["_anchor_score"] = _anchor_score(node) if node["is_anchor"] else 0
    return node


def _is_anchor(node: dict[str, Any]) -> bool:
    kind = node["kind"]
    action = node["action"]
    verdict_cls = node["verdict_class"]
    severity = node["severity"]
    if kind == "system":
        return False
    if action in ("allowed", "remembered", "cancelled", "overflow", "ask", "timeout"):
        return False
    if kind in ("threat", "memory"):
        return True
    if verdict_cls == "malicious":
        return True
    if action in ("blocked", "terminated", "suspended", "quarantined", "cleared", "r0_block",
                  "detected"):
        return True
    if kind == "scan":
        return verdict_cls in ("malicious", "suspicious")
    if verdict_cls == "suspicious" and severity in ("critical", "high", "medium"):
        return True
    if action.startswith("wesp_") or node["source"] == "wesp":
        return verdict_cls in ("malicious", "suspicious") or severity in ("critical", "high")
    return False


def _anchor_score(node: dict[str, Any]) -> int:
    return (_SEV_RANK.get(node["severity"], 0) * 10
            + _VERDICT_RANK.get(node["verdict_class"], 0) * 6
            + _ACTION_ANCHOR_WEIGHT.get(node["action"], 0)
            + _KIND_ANCHOR_WEIGHT.get(node["kind"], 0))


def _category_for(code: str) -> str:
    if code == "ransomware_burst":
        return "勒索软件"
    if code in ("memory_injection", "remote_thread", "credential_access"):
        return "进程注入"
    if code in ("shadow_copy_delete", "recovery_disable", "log_clear", "firewall_tamper",
                "registry_tamper"):
        return "破坏防护"
    if code in ("startup_tamper", "autostart_write", "service_create", "task_create"):
        return "持久化"
    if code == "command_exec":
        return "可疑命令"
    if code == "threat_detected":
        return "恶意文件"
    if code in ("process_create", "child_process", "handle_access", "driver_load", "image_load"):
        return "可疑进程"
    return "可疑行为"


def _threat_title(anchor: dict[str, Any]) -> str:
    detection = _text(anchor.get("detection"), 140)
    if detection:
        return detection
    code = anchor.get("action_code") or ""
    detail = _text(anchor.get("detail"), 400)
    first = _first_sentence(detail, 58)
    if first and not first.startswith("WESP 进程加载镜像") and code not in ("process_create",):
        return first
    friendly = {
        "ransomware_burst": "勒索软件批量加密行为",
        "memory_injection": "进程内存注入行为",
        "remote_thread": "远程线程注入行为",
        "credential_access": "LSASS 凭据访问行为",
        "shadow_copy_delete": "卷影副本删除行为",
        "recovery_disable": "系统恢复禁用行为",
        "log_clear": "安全日志清除行为",
        "firewall_tamper": "防火墙篡改行为",
        "startup_tamper": "启动项完整性异常",
        "autostart_write": "自启动持久化行为",
        "threat_detected": "威胁检出",
        "command_exec": "可疑命令行执行",
    }
    return friendly.get(code) or first or f"{anchor.get('action_type') or '可疑行为'} · {anchor.get('process') or '未知进程'}"


def _dedupe_keep_order(values: Iterable[str], limit: int = 24) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        text = _text(value, 400)
        if not text:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(text)
        if len(out) >= limit:
            break
    return out


def _chain_edges(members: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """按时间顺序连边：优先连到同进程/父进程的上一个节点，否则连到上一个节点。"""
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str]] = set()
    by_actor: dict[str, int] = {}
    by_target: dict[str, int] = {}
    for i, node in enumerate(members):
        if i > 0:
            parent_idx = None
            actor_key = _basename(node.get("process") or "").lower()
            # 同进程的上一节点最直接（例如 powershell 的文件写入 → 内存注入），
            # 其次才看父进程节点（cmd.exe 由 powershell 启动），最后按目标进程回找。
            if actor_key and actor_key in by_actor and by_actor[actor_key] != i:
                parent_idx = by_actor[actor_key]
            if parent_idx is None:
                parent_key = _basename(node.get("parent") or "").lower()
                if parent_key and parent_key in by_actor and by_actor[parent_key] != i:
                    parent_idx = by_actor[parent_key]
            if parent_idx is None:
                if actor_key and actor_key in by_target and by_target[actor_key] != i:
                    parent_idx = by_target[actor_key]
            if parent_idx is None or parent_idx >= i:
                parent_idx = i - 1
            edge = (members[parent_idx]["id"], node["id"])
            if edge[0] != edge[1] and edge not in seen_edges:
                seen_edges.add(edge)
                edges.append({"from": edge[0], "to": edge[1], "label": ""})
        actor_key = _basename(node.get("process") or "").lower()
        if actor_key and actor_key != "系统防护" and actor_key != "dreamav 扫描":
            by_actor[actor_key] = i
        if node.get("target_kind") == "process":
            target_key = _basename(node.get("target") or "").lower()
            if target_key:
                by_target[target_key] = i
        elif node.get("target_kind") == "command" and node.get("target"):
            first = _basename(str(node["target"]).split(" ", 1)[0]).lower()
            if first.endswith(".exe"):
                by_actor.setdefault(first, i)
    return edges


def _build_ioc_items(members: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """从案件节点抽取结构化 IOC：进程 / 文件路径 / 命中规则 / 命令行 / ATT&CK 等。"""
    buckets: dict[tuple[str, str], dict[str, Any]] = {}

    def add(kind: str, value: Any, node: dict[str, Any]) -> None:
        text = _text(value, 1000)
        if not text or text in ("—", "-"):
            return
        key_value = (text.lower() if kind in ("process", "file", "rule", "command",
                                              "technique", "registry", "hash") else text)
        key = (kind, key_value)
        item = buckets.get(key)
        if item is None:
            item = {"type": kind, "type_label": _IOC_TYPE_LABEL.get(kind, kind),
                    "value": text, "count": 0, "node_ids": []}
            buckets[key] = item
        item["count"] += 1
        node_id = str(node.get("id") or "")
        if node_id and node_id not in item["node_ids"] and len(item["node_ids"]) < 12:
            item["node_ids"].append(node_id)

    for node in members:
        proc = _text(node.get("process"), 240)
        if proc and proc.lower() not in _IOC_GENERIC_PROCESSES and not proc.endswith("防护"):
            add("process", proc, node)
        if node.get("target_kind") == "process":
            target_proc = _text(node.get("target"), 240)
            if (target_proc and not target_proc.lower().startswith("pid ")
                    and target_proc.lower() not in _IOC_GENERIC_PROCESSES):
                add("process", target_proc, node)
        for candidate in (node.get("process_path"), node.get("path")):
            if _looks_like_path(candidate or ""):
                add("file", candidate, node)
        if node.get("target_kind") == "file" and _looks_like_path(node.get("target") or ""):
            add("file", node.get("target"), node)
        if node.get("command"):
            add("command", node.get("command"), node)
        rule = node.get("rule_id") or node.get("correlation") or ""
        if rule:
            add("rule", rule, node)
        if node.get("technique"):
            for part in str(node.get("technique")).replace(";", ",").replace("，", ",").split(","):
                part = part.strip()
                if part:
                    add("technique", part, node)
        if node.get("registry_key"):
            add("registry", node.get("registry_key"), node)
        if node.get("remote_ip"):
            value = (f"{node['remote_ip']}:{node['remote_port']}"
                     if node.get("remote_port") else node["remote_ip"])
            add("network", value, node)
        if node.get("sha256"):
            add("hash", node.get("sha256"), node)
    items = list(buckets.values())
    items.sort(key=lambda item: (_IOC_TYPE_ORDER.get(item["type"], 99),
                                 -int(item["count"]), item["value"].lower()))
    return items[:80]


def _make_trace(members: list[dict[str, Any]], trace_id: str | None = None) -> dict[str, Any]:
    anchors = [node for node in members if node.get("is_anchor")]
    best = sorted(anchors, key=lambda n: (-n.get("_anchor_score", 0), n["ts"], n["_order"]))[0]
    if not trace_id:
        basis = best.get("fingerprint") or best["id"]
        trace_id = "T" + hashlib.sha1(str(basis).encode("utf-8")).hexdigest()[:12]

    severity = best["severity"]
    for node in anchors:
        if _SEV_RANK.get(node["severity"], 0) > _SEV_RANK.get(severity, 0):
            severity = node["severity"]

    overall_src = max(members, key=lambda n: (
        _OVERALL_PRIORITY.get(n["decision"], 0),
        _SEV_RANK.get(n["severity"], 0),
        n["ts"],
    ))
    decision = {
        "code": overall_src["decision"],
        "label": overall_src["decision_label"],
        "tone": overall_src["decision_tone"],
    }

    counts = {"blocked": 0, "quarantined": 0, "allowed": 0, "alert": 0, "info": 0}
    for node in members:
        key = node["decision"]
        counts[key] = counts.get(key, 0) + 1

    action_types: list[str] = []
    for node in members:
        label = node["action_type"]
        if label not in action_types:
            action_types.append(label)
    chain_text = " → ".join(action_types[:6]) + ("…" if len(action_types) > 6 else "")

    first_ts = min(node["ts"] for node in members)
    last_ts = max(node["ts"] for node in members)
    edges = _chain_edges(members)

    processes = _dedupe_keep_order(
        (node["process"] for node in members
         if node.get("process") and not node["process"].endswith("防护") and node["process"] != "DreamAV 扫描"))
    paths = _dedupe_keep_order(
        value for node in members for value in (
            node.get("path") if _looks_like_path(node.get("path") or "") else "",
            node.get("target") if node.get("target_kind") == "file" else "",
        )
    )
    registry_keys = _dedupe_keep_order(
        node.get("registry_key") or (node.get("target") if node.get("target_kind") == "registry" else "")
        for node in members)
    commands = _dedupe_keep_order((node.get("command") for node in members), limit=12)
    ips = _dedupe_keep_order(
        (f"{node['remote_ip']}:{node['remote_port']}" if node.get("remote_port") else node.get("remote_ip"))
        for node in members)
    mitre = _dedupe_keep_order((node.get("technique") for node in members), limit=12)
    rule_ids = _dedupe_keep_order(
        (node.get("rule_id") or node.get("correlation") for node in members), limit=24)
    ioc_items = _build_ioc_items(members)
    telemetry_codes = _dedupe_keep_order(
        (node.get("telemetry") or "other" for node in members), limit=12)
    telemetry_sources = [
        {"code": code, "label": TELEMETRY_LABEL.get(code, code)} for code in telemetry_codes
    ]
    real_telemetry = any(code == "etw-ti" for code in telemetry_codes)
    demo_telemetry = any(code in ("sample-self-report", "demo-runner") for code in telemetry_codes)

    public_nodes = []
    for node in members:
        item = {key: value for key, value in node.items() if not key.startswith("_")}
        public_nodes.append(item)

    summary_text = best.get("detail") or best.get("target") or ""
    return {
        "id": trace_id,
        "title": _threat_title(best),
        "category": _category_for(best.get("action_code") or ""),
        "severity": severity,
        "severity_label": SEVERITY_LABEL.get(severity, severity),
        "decision": decision,
        "decision_code": decision["code"],
        "decision_label": decision["label"],
        "decision_tone": decision["tone"],
        "first_ts": first_ts,
        "last_ts": last_ts,
        "first_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(first_ts)) if first_ts else "",
        "last_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_ts)) if last_ts else "",
        "duration_s": round(max(0.0, last_ts - first_ts), 1),
        "process": best.get("process") or (processes[0] if processes else ""),
        "pid": best.get("pid"),
        "path": paths[0] if paths else (best.get("target") or ""),
        "target": best.get("target") or "",
        "summary": chain_text,
        "detail": _text(summary_text, 600),
        "rule_id": best.get("rule_id") or "",
        "technique": best.get("technique") or "",
        "stats": {
            "nodes": len(members),
            "blocked": counts.get("blocked", 0),
            "quarantined": counts.get("quarantined", 0),
            "allowed": counts.get("allowed", 0),
            "alert": counts.get("alert", 0),
            "info": counts.get("info", 0),
        },
        "iocs": {
            "processes": processes,
            "paths": paths,
            "registry_keys": registry_keys,
            "commands": commands,
            "remote": ips,
            "mitre": mitre,
            "rules": rule_ids,
        },
        "ioc_items": ioc_items,
        "ioc_count": len(ioc_items),
        "telemetry_sources": telemetry_sources,
        "real_telemetry": real_telemetry,
        "demo_telemetry": demo_telemetry,
        "mitre": mitre,
        "related_traces": [],
        "related_count": 0,
        "nodes": public_nodes,
        "edges": edges,
        "seq": 0,
    }


def _summary(trace: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "title", "category", "severity", "severity_label", "decision",
            "decision_code", "decision_label", "decision_tone", "first_ts", "last_ts",
            "first_time", "last_time", "duration_s", "process", "pid", "path", "target",
            "summary", "detail", "rule_id", "technique", "stats", "seq",
            "related_count", "ioc_count", "telemetry_sources",
            "real_telemetry", "demo_telemetry",
            "status", "status_label", "case_note", "case_updated_at")
    return {key: trace.get(key) for key in keys}


def _link_consecutive(uf: _UnionFind, indices: list[int], nodes: list[dict[str, Any]],
                      max_gap: float) -> None:
    if len(indices) < 2:
        return
    indices.sort(key=lambda i: (nodes[i]["ts"], i))
    previous = indices[0]
    for current in indices[1:]:
        if nodes[current]["ts"] - nodes[previous]["ts"] <= max_gap:
            uf.union(previous, current)
        previous = current


def _collapse_superseded(nodes: list[dict[str, Any]], window: float = 20.0) -> list[dict[str, Any]]:
    """合并同一次操作「先观察、后阻断」的两条记录，保留最终裁决。

    Guard 对敏感动作先记 observed，处置成功后再记 blocked / terminated；关联引擎也
    会先发 detected 再发 terminated。若两条记录 PID 与规则（或关联 ID）相同且间隔
    不超过 window 秒，删掉前一条观察记录，并把其中缺失的字段补到最终节点上，使
    时间线只保留一条清晰的操作与裁决（例如「卷影删除 · 已阻止」而不是两条）。
    """
    decisive = {"blocked", "terminated", "suspended", "quarantined", "cleared",
                "removed", "restored"}
    pending: dict[tuple[int, str], int] = {}
    dropped: set[int] = set()
    for index, node in enumerate(nodes):
        pid = node.get("pid")
        rule_key = _text(node.get("correlation") or node.get("rule_id") or "", 200).lower()
        if not isinstance(pid, int) or pid <= 4 or not rule_key:
            continue
        key = (pid, rule_key)
        action = node.get("action") or ""
        if action in ("observed", "detected"):
            pending[key] = index
            continue
        if action not in decisive:
            continue
        earlier_index = pending.pop(key, None)
        if earlier_index is None or earlier_index in dropped:
            continue
        earlier, current = nodes[earlier_index], node
        gap = current["ts"] - earlier["ts"]
        if gap < -1.0 or gap > window:
            continue
        for field in ("command", "technique", "detail", "target", "path", "detection"):
            if not current.get(field) and earlier.get(field):
                current[field] = earlier[field]
        reasons = list(current.get("reasons") or [])
        for item in earlier.get("reasons") or []:
            if item not in reasons:
                reasons.append(item)
        current["reasons"] = reasons[:6]
        dropped.add(earlier_index)
    if not dropped:
        return nodes
    return [node for index, node in enumerate(nodes) if index not in dropped]


def build_traces(events: Iterable[dict[str, Any]], *, max_traces: int = 100,
                 max_nodes_per_trace: int = 80,
                 fold_duplicates: bool = True) -> list[dict[str, Any]]:
    """把原始时间线事件聚合成威胁溯源案件（按最近时间倒序，带 seq 序号）。"""
    nodes: list[dict[str, Any]] = []
    for index, raw in enumerate(events or []):
        node = normalize_event(raw, index)
        if node is not None:
            nodes.append(node)
    if not nodes:
        return []
    nodes.sort(key=lambda n: (n["ts"], n["_order"]))
    if fold_duplicates:
        nodes = _collapse_superseded(nodes)
    size = len(nodes)
    uf = _UnionFind(size)

    by_pid: dict[int, list[int]] = defaultdict(list)
    by_root: dict[int, list[int]] = defaultdict(list)
    by_name: dict[str, list[int]] = defaultdict(list)
    by_path: dict[str, list[int]] = defaultdict(list)
    for index, node in enumerate(nodes):
        pid = node.get("pid")
        if isinstance(pid, int) and pid > 4:
            by_pid[pid].append(index)
        root_pid = node.get("root_pid")
        if isinstance(root_pid, int) and root_pid > 4:
            by_root[root_pid].append(index)
        name = _basename(node.get("process") or "").lower()
        if name and name not in ("系统防护", "dreamav 扫描"):
            by_name[name].append(index)
        for candidate in (node.get("path"), node.get("process_path")):
            key = _norm_path(candidate or "")
            if key and len(key) > 4:
                by_path[key].append(index)
        target_pid = node.get("target_pid")
        if isinstance(target_pid, int) and target_pid > 4:
            by_pid[target_pid].append(index)

    for indices in by_pid.values():
        _link_consecutive(uf, indices, nodes, 600.0)
    for indices in by_root.values():
        _link_consecutive(uf, indices, nodes, 900.0)
    for indices in by_path.values():
        _link_consecutive(uf, indices, nodes, 900.0)

    # 父子进程 / 祖先快照链接：同一 PID 只取时间最近且不超过 600 秒的事件。
    import bisect

    pid_times: dict[int, tuple[list[float], list[int]]] = {}
    for pid, indices in by_pid.items():
        order = sorted(indices, key=lambda i: (nodes[i]["ts"], i))
        pid_times[pid] = ([nodes[i]["ts"] for i in order], order)

    def nearest_pid(pid: int, ts: float, window: float = 600.0, exclude: int = -1) -> int | None:
        entry = pid_times.get(pid)
        if not entry:
            return None
        times, order = entry
        pos = bisect.bisect_left(times, ts)
        best: int | None = None
        best_gap = window + 1.0
        for candidate_pos in (pos - 1, pos):
            if 0 <= candidate_pos < len(order):
                j = order[candidate_pos]
                if j == exclude:
                    continue
                gap = abs(times[candidate_pos] - ts)
                if gap <= window and gap < best_gap:
                    best, best_gap = j, gap
        return best

    for index, node in enumerate(nodes):
        parent_pid = node.get("parent_pid")
        if isinstance(parent_pid, int) and parent_pid > 4 and parent_pid != node.get("pid"):
            other = nearest_pid(parent_pid, node["ts"], 600.0, exclude=index)
            if other is not None:
                uf.union(index, other)
        parent_name = _basename(node.get("parent") or "").lower()
        if parent_name and not parent_pid:
            candidates = by_name.get(parent_name) or []
            best = None
            for other in candidates:
                if other == index:
                    continue
                gap = node["ts"] - nodes[other]["ts"]
                if -5.0 <= gap <= 300.0 and (best is None or gap < node["ts"] - nodes[best]["ts"]):
                    best = other
            if best is not None:
                uf.union(index, best)
        ancestry = node.get("_ancestry") or []
        for item in ancestry[1:]:
            ancestor_pid = _int_or_none(item.get("pid"))
            if ancestor_pid and ancestor_pid > 4 and ancestor_pid != node.get("pid"):
                other = nearest_pid(ancestor_pid, node["ts"], 600.0, exclude=index)
                if other is not None:
                    uf.union(index, other)

    groups: dict[int, list[int]] = defaultdict(list)
    for index in range(size):
        groups[uf.find(index)].append(index)

    traces: list[dict[str, Any]] = []
    for indices in groups.values():
        anchor_indices = [i for i in indices if nodes[i]["is_anchor"]]
        if not anchor_indices:
            continue
        indices.sort(key=lambda i: (nodes[i]["ts"], i))
        if len(indices) > max_nodes_per_trace:
            anchor_ts = [nodes[i]["ts"] for i in anchor_indices]
            top_anchors = sorted(anchor_indices, key=lambda i: (-nodes[i]["_anchor_score"], nodes[i]["ts"]))[:24]
            keep = set(top_anchors)
            remaining = [i for i in indices if i not in keep]
            remaining.sort(key=lambda i: min(abs(nodes[i]["ts"] - ts) for ts in anchor_ts))
            keep.update(remaining[:max(0, max_nodes_per_trace - len(keep))])
            indices = sorted(keep, key=lambda i: (nodes[i]["ts"], i))
        members = [nodes[i] for i in indices]
        traces.append(_make_trace(members))

    # 稳定序号：按首次出现时间从旧到新编号（「第 N 个威胁」）；列表按最近活动倒序。
    traces.sort(key=lambda t: (t["first_ts"], t["id"]))
    for seq, trace in enumerate(traces, start=1):
        trace["seq"] = seq
    traces.sort(key=lambda t: (t["last_ts"], t["seq"]), reverse=True)
    if max_traces > 0:
        traces = traces[:max_traces]
    return traces


def _relation_profile(trace: dict[str, Any]) -> dict[tuple[str, str], str]:
    """跨案件关联特征：只保留有辨识度的规则 / 文件路径 / 进程名 / 哈希。"""
    strong: dict[tuple[str, str], str] = {}
    for node in trace.get("nodes") or []:
        rule = _text(node.get("rule_id") or node.get("correlation") or "", 200).lower()
        if rule and rule not in _RELATION_GENERIC_RULES:
            strong[("rule", rule)] = f"规则 {rule}"
        candidates = [node.get("path"), node.get("process_path")]
        if node.get("target_kind") == "file":
            candidates.append(node.get("target"))
        for candidate in candidates:
            if _looks_like_path(candidate or ""):
                key = _norm_path(candidate)
                if key and len(key) > 5:
                    strong[("file", key)] = f"文件 {_basename(candidate)}"
        proc = _basename(node.get("process") or "").lower()
        if (proc and proc not in _RELATION_COMMON_PROCESSES
                and proc not in ("系统防护", "未知进程", "unknown")):
            strong[("process", proc)] = f"进程 {proc}"
        sha256 = _text(node.get("sha256") or "", 128).lower()
        if sha256:
            strong[("hash", sha256)] = f"哈希 {sha256[:12]}…"
    return strong


def attach_relations(traces: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """为案件计算同源关联（共享规则 / 文件路径 / 进程名 / 哈希）。"""
    profiles = {trace["id"]: _relation_profile(trace) for trace in traces}
    for trace in traces:
        mine = profiles.get(trace["id"]) or {}
        related: list[dict[str, Any]] = []
        if mine:
            for other in traces:
                if other["id"] == trace["id"]:
                    continue
                theirs = profiles.get(other["id"]) or {}
                shared_keys = sorted(set(mine) & set(theirs))
                if not shared_keys:
                    continue
                shared = [mine[key] for key in shared_keys][:4]
                related.append({
                    "id": other["id"], "seq": other.get("seq"),
                    "title": other.get("title"), "category": other.get("category"),
                    "severity_label": other.get("severity_label"),
                    "decision_label": other.get("decision_label"),
                    "decision_tone": other.get("decision_tone"),
                    "last_ts": other.get("last_ts"), "last_time": other.get("last_time"),
                    "shared": shared,
                    "score": len(shared_keys),
                    "reason": "、".join(shared[:2]),
                })
        related.sort(key=lambda item: (-int(item.get("score") or 0),
                                        -float(item.get("last_ts") or 0.0)))
        trace["related_traces"] = related[:8]
        trace["related_count"] = len(related)
    return traces


# ---------------------------------------------------------------- 导出
def _csv_safe_cell(value: Any) -> Any:
    """防止攻击链 CSV 被表格软件当作公式执行（仅处理字符串单元格）。"""
    if isinstance(value, str) and value and value[0] in "=+-@\t\r":
        return "'" + value
    return value


def _trace_csv(trace: dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["序号", "时间", "时间戳", "操作类型", "进程", "进程路径", "PID", "操作目标",
                     "最终裁决", "严重度", "规则", "ATT&CK", "命令行", "说明", "来源"])
    for position, node in enumerate(trace.get("nodes") or [], start=1):
        writer.writerow([_csv_safe_cell(value) for value in (
            position, node.get("time") or node.get("time_hms") or "",
            node.get("ts") or "", node.get("action_type") or "",
            node.get("process") or "", node.get("process_path") or "",
            node.get("pid") if node.get("pid") is not None else "",
            node.get("target") or "", node.get("decision_label") or "",
            node.get("severity_label") or node.get("severity") or "",
            node.get("rule_id") or "", node.get("technique") or "",
            node.get("command") or "", node.get("detail") or "",
            node.get("source_label") or node.get("source") or "",
        )])
    return buffer.getvalue()


def _conclusion_lines(trace: dict[str, Any]) -> list[str]:
    stats = trace.get("stats") or {}
    code = trace.get("decision_code")
    label = trace.get("decision_label") or ""
    lines: list[str] = []
    if code in ("blocked", "quarantined"):
        lines.append(
            f"主要恶意行为已被处置（最终裁决：{label}），共阻止 {stats.get('blocked', 0)} 个、"
            f"隔离 {stats.get('quarantined', 0)} 个操作节点。")
    elif code == "alert":
        lines.append(f"检测到威胁操作但未执行自动阻断（最终裁决：{label}），建议人工复核相关进程与规则。")
    elif code == "allowed":
        lines.append("当前案件仅包含被放行的操作（未命中阻断规则），请确认该放行是否符合预期。")
    else:
        lines.append(f"最终裁决：{label or '未知'}。")
    summary = trace.get("summary") or ""
    if summary:
        lines.append(f"攻击链：{summary}。")
    if trace.get("real_telemetry"):
        lines.append("本案件包含内核 ETW-TI 遥测证据。")
    elif trace.get("demo_telemetry"):
        lines.append("注意：本案件的部分遥测由演示样本自报（当前环境无可用内核 ETW-TI），仅用于验证攻击链与阻断链还原。")
    return lines


def _recommendations(trace: dict[str, Any]) -> list[str]:
    stats = trace.get("stats") or {}
    iocs = trace.get("iocs") or {}
    recs: list[str] = []
    if stats.get("alert") or stats.get("allowed"):
        recs.append("复核仅告警或放行节点对应的规则与信任策略，确认是否需要改为阻断 / 隔离。")
    paths = list(iocs.get("paths") or [])[:2]
    if paths:
        recs.append("检查关联文件是否仍存在，必要时隔离或删除：" + "、".join(paths))
    rules = list(iocs.get("rules") or [])
    if rules:
        recs.append("在主动防御规则中复核命中规则：" + "、".join(rules[:3]))
    if trace.get("demo_telemetry"):
        recs.append("该案件来自安全演示样本，可在威胁溯源页点击「运行样本演练」重新复现完整攻击链与阻断链。")
    if trace.get("related_count"):
        recs.append(f"存在 {trace.get('related_count')} 个同源案件，建议一并查看并比对处置结果。")
    if not recs:
        recs.append("如需进一步排查，可导出 CSV / JSON 报告或查看原始事件证据。")
    return recs


def _redact_trace(trace: dict[str, Any], include_commands: bool) -> dict[str, Any]:
    if include_commands:
        return trace
    cloned = json.loads(json.dumps(trace, ensure_ascii=False, default=str))
    for node in cloned.get("nodes") or []:
        command = str(node.get("command") or "")
        if command:
            node["command"] = "（已隐藏命令行）"
            target = str(node.get("target") or "")
            if command in target:
                node["target"] = target.replace(command, "（已隐藏命令行）")
        evidence = node.get("evidence")
        if isinstance(evidence, dict) and evidence.get("command"):
            evidence["command"] = "（已隐藏命令行）"
    for item in cloned.get("ioc_items") or []:
        if item.get("type") == "command":
            item["value"] = "（已隐藏命令行）"
    iocs = cloned.get("iocs")
    if isinstance(iocs, dict) and iocs.get("commands"):
        iocs["commands"] = ["（已隐藏命令行）"]
    return cloned


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _trace_integrity(trace: dict[str, Any]) -> dict[str, Any]:
    """规范化案件 JSON 的 SHA-256 摘要，用于报告完整性与防篡改核对。"""
    canonical = json.dumps(trace, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"), default=str).encode("utf-8")
    return {
        "algorithm": "SHA-256",
        "scope": "canonical_trace_json",
        "trace_sha256": _sha256_bytes(canonical),
        "node_count": len(trace.get("nodes") or []),
        "ioc_count": len(trace.get("ioc_items") or []),
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


def _export_payload(trace: dict[str, Any], include_commands: bool = True) -> dict[str, Any]:
    prepared = _redact_trace(trace, include_commands)
    return {
        "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "generator": "DreamAV ThreatTrace",
        "options": {"include_commands": bool(include_commands)},
        "integrity": _trace_integrity(prepared),
        "trace": prepared,
    }


def _unique_path(base: Path, name: str) -> Path:
    path = base / name
    if not path.exists():
        return path
    stem, suffix = path.stem, path.suffix
    for index in range(2, 1000):
        candidate = base / f"{stem}-{index}{suffix}"
        if not candidate.exists():
            return candidate
    return base / f"{stem}-{int(time.time() * 1000) % 100000}{suffix}"


def export_bundle(traces: Iterable[dict[str, Any]], fmt: str = "zip",
                  out_dir: Path | str | None = None, *,
                  include_commands: bool = True) -> dict[str, Any]:
    """导出证据包 ZIP：每个案件包含 JSON/CSV/HTML/SVG/PNG 与 SHA-256 清单。"""
    wanted = str(fmt or "zip").strip().lower()
    if wanted != "zip":
        return {"ok": False, "error": "证据包仅支持 zip 格式"}
    cases = [trace for trace in (traces or []) if isinstance(trace, dict)]
    if not cases:
        return {"ok": False, "error": "没有可导出的案件"}
    base = Path(out_dir) if out_dir else Path("data") / "reports" / "traces"
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"ok": False, "error": f"创建导出目录失败：{type(exc).__name__}: {exc}"}
    stamp = time.strftime("%Y%m%d-%H%M%S")
    if len(cases) == 1:
        safe_label = "".join(
            ch for ch in str(cases[0].get("id") or "trace") if ch.isalnum() or ch in "-_")[:24]
    else:
        safe_label = f"bundle-{len(cases)}"
    name = f"DreamAV-evidence-{safe_label}-{stamp}.zip"
    path = _unique_path(base, name)
    exported_at = time.strftime("%Y-%m-%d %H:%M:%S")
    manifest_cases: list[dict[str, Any]] = []
    total_files = 0
    errors: list[str] = []
    temp_path: Path | None = None
    manifest_sha256 = ""
    try:
        # 先写同目录临时文件再原子替换；导出中途失败/磁盘满不会留下损坏的
        # 同名 ZIP 或覆盖已有证据包。
        fd, temp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp",
                                         dir=str(base))
        os.close(fd)
        temp_path = Path(temp_name)
        with zipfile.ZipFile(temp_path, "w", zipfile.ZIP_DEFLATED) as archive:
            used_names: set[str] = set()
            for trace in cases:
                trace_id = str(trace.get("id") or "trace")
                safe_id = "".join(ch for ch in trace_id if ch.isalnum() or ch in "-_")[:32] or "trace"
                folder = f"case-{safe_id}"
                if folder in used_names:
                    suffix = 2
                    while f"{folder}-{suffix}" in used_names:
                        suffix += 1
                    folder = f"{folder}-{suffix}"
                used_names.add(folder)
                prepared = _redact_trace(trace, include_commands)
                integrity = _trace_integrity(prepared)
                files_meta: dict[str, dict[str, Any]] = {}
                artifacts: list[tuple[str, str, bytes]] = []
                payload = {
                    "exported_at": exported_at,
                    "generator": "DreamAV ThreatTrace",
                    "options": {"include_commands": bool(include_commands)},
                    "integrity": integrity,
                    "trace": prepared,
                }
                artifacts.append((
                    "trace.json", "json",
                    json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")))
                artifacts.append((
                    "trace.csv", "csv", _trace_csv(prepared).encode("utf-8-sig")))
                artifacts.append((
                    "report.html", "html", _trace_html(prepared).encode("utf-8")))
                artifacts.append((
                    "chain.svg", "svg", _trace_svg(prepared).encode("utf-8")))
                try:
                    artifacts.append(("chain.png", "png", _trace_png(prepared)))
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{trace_id}: PNG 生成失败：{type(exc).__name__}: {exc}")
                for filename, kind, data in artifacts:
                    arcname = f"{folder}/{filename}"
                    archive.writestr(arcname, data)
                    files_meta[kind] = {
                        "path": arcname,
                        "sha256": _sha256_bytes(data),
                        "size": len(data),
                    }
                    total_files += 1
                manifest_cases.append({
                    "id": trace_id,
                    "seq": trace.get("seq"),
                    "title": trace.get("title") or "",
                    "category": trace.get("category") or "",
                    "severity": trace.get("severity") or "",
                    "severity_label": trace.get("severity_label") or "",
                    "decision_code": trace.get("decision_code") or "",
                    "decision_label": trace.get("decision_label") or "",
                    "first_time": trace.get("first_time") or "",
                    "last_time": trace.get("last_time") or "",
                    "trace_sha256": integrity["trace_sha256"],
                    "node_count": integrity["node_count"],
                    "ioc_count": integrity["ioc_count"],
                    "files": files_meta,
                })
            manifest = {
                "generator": "DreamAV ThreatTrace",
                "exported_at": exported_at,
                "options": {"include_commands": bool(include_commands)},
                "case_count": len(manifest_cases),
                "file_count": total_files,
                "cases": manifest_cases,
                "errors": errors,
            }
            manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
            manifest_sha256 = _sha256_bytes(manifest_bytes)
            archive.writestr("manifest.json", manifest_bytes)
            archive.writestr("manifest.sha256", f"{manifest_sha256}  manifest.json\n".encode("ascii"))
        os.replace(temp_path, path)
        temp_path = None
    except Exception as exc:  # noqa: BLE001 - 导出失败返回可读错误
        return {"ok": False, "error": f"写入证据包失败：{type(exc).__name__}: {exc}"}
    finally:
        if temp_path is not None:
            try:
                if temp_path.exists():
                    temp_path.unlink()
            except OSError:
                pass
    return {
        "ok": True,
        "path": str(path),
        "filename": path.name,
        "format": "zip",
        "label": "证据包 ZIP",
        "size": path.stat().st_size,
        "count": len(manifest_cases),
        "file_count": total_files,
        "case_ids": [item["id"] for item in manifest_cases],
        "errors": errors,
        "manifest_sha256": manifest_sha256,
        "integrity": [
            {"id": item["id"], "trace_sha256": item["trace_sha256"]} for item in manifest_cases
        ],
    }


def _trace_html(trace: dict[str, Any]) -> str:
    esc = lambda value: html.escape(str(value if value is not None else ""), quote=True)  # noqa: E731
    nodes = trace.get("nodes") or []
    stats = trace.get("stats") or {}
    ioc_items = trace.get("ioc_items") or []
    rows = []
    for position, node in enumerate(nodes, start=1):
        rows.append(
            "<tr>"
            f"<td>{position}</td><td class='mono'>{esc(node.get('time_hms') or '')}</td>"
            f"<td><b>{esc(node.get('action_type') or '')}</b></td>"
            f"<td>{esc(node.get('process') or '')}</td>"
            f"<td class='mono wrap'>{esc(node.get('target') or '')}</td>"
            f"<td><span class='badge {esc(node.get('decision_tone') or 'muted')}'>"
            f"{esc(node.get('decision_label') or '')}</span></td>"
            f"<td class='muted-cell'>{esc(node.get('telemetry_label') or '')}</td>"
            f"<td class='mono wrap'>{esc(node.get('command') or node.get('detail') or '')}</td>"
            "</tr>")
    steps = []
    for position, node in enumerate(nodes, start=1):
        steps.append(
            f"<div class='step tone-{esc(node.get('decision_tone') or 'muted')}'>"
            f"<div class='step-top'><span>#{position} · {esc(node.get('action_type') or '')}</span>"
            f"<span class='badge {esc(node.get('decision_tone') or 'muted')}'>"
            f"{esc(node.get('decision_label') or '')}</span></div>"
            f"<div class='step-proc'>{esc(node.get('process') or '')}</div>"
            f"<div class='step-target mono'>{esc(node.get('target') or '—')}</div>"
            f"<div class='step-time'>{esc(node.get('time_hms') or '')}</div></div>")
    ioc_rows = []
    for item in ioc_items[:40]:
        ioc_rows.append(
            f"<tr><td><span class='pill'>{esc(item.get('type_label') or item.get('type'))}</span></td>"
            f"<td class='mono wrap'>{esc(item.get('value'))}</td><td>{esc(item.get('count'))}</td></tr>")
    if not ioc_rows:
        ioc_rows.append("<tr><td colspan='3' class='muted-cell'>未提取到结构化 IOC</td></tr>")
    conclusion = "".join(f"<li>{esc(item)}</li>" for item in _conclusion_lines(trace))
    recs = "".join(f"<li>{esc(item)}</li>" for item in _recommendations(trace))
    related_rows = []
    for item in trace.get("related_traces") or []:
        related_rows.append(
            f"<tr><td>#{esc(item.get('seq'))}</td><td>{esc(item.get('title'))}</td>"
            f"<td>{esc(item.get('decision_label'))}</td><td>{esc(item.get('last_time'))}</td>"
            f"<td>{esc(item.get('reason'))}</td></tr>")
    related_html = ""
    if related_rows:
        related_html = (
            "<div class='card'><h2>同源案件</h2><table><thead><tr><th>序号</th><th>威胁</th>"
            "<th>裁决</th><th>最近时间</th><th>关联特征</th></tr></thead><tbody>"
            + "".join(related_rows) + "</tbody></table></div>")
    telemetry_text = " / ".join(
        str(item.get("label") or item.get("code") or "")
        for item in trace.get("telemetry_sources") or [])
    chain = " → ".join(f"{node.get('action_type')} · {node.get('process')}" for node in nodes)
    decision_tone = esc(trace.get("decision_tone") or "muted")
    stat_items = [
        ("节点", stats.get("nodes", len(nodes))), ("已阻止", stats.get("blocked", 0)),
        ("已隔离", stats.get("quarantined", 0)), ("已告警", stats.get("alert", 0)),
        ("放行", stats.get("allowed", 0)),
    ]
    stat_html = "".join(
        f"<div class='stat'><b>{esc(value)}</b><span>{esc(label)}</span></div>"
        for label, value in stat_items)
    integrity = _trace_integrity(trace)
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>DreamAV 威胁溯源 · {esc(trace.get('title'))}</title>
<style>
*{{box-sizing:border-box}}
body{{font-family:"Segoe UI","Microsoft YaHei UI",sans-serif;margin:0;background:#eef1f7;color:#151a26}}
main{{max-width:1120px;margin:0 auto;padding:28px 24px 44px}}
.cover{{position:relative;background:linear-gradient(130deg,#1b2142 0%,#2b3a7a 55%,#3d55d6 100%);color:#fff;border-radius:22px;padding:28px 30px;margin-bottom:16px;overflow:hidden}}
.cover::after{{content:"";position:absolute;right:-90px;top:-120px;width:340px;height:340px;border-radius:50%;background:rgba(255,255,255,.08)}}
.kicker{{font-size:11px;letter-spacing:.18em;font-weight:700;color:#b9c6ff;margin-bottom:10px}}
h1{{font-size:25px;margin:0 0 12px;line-height:1.35;position:relative;z-index:1}}
.cover-meta{{display:flex;flex-wrap:wrap;gap:8px 10px;align-items:center;font-size:12.5px;color:#dbe2ff;position:relative;z-index:1}}
.cover .badge{{font-size:12px;padding:3px 10px}}
.print-btn{{position:absolute;right:24px;top:22px;z-index:2;border:1px solid rgba(255,255,255,.35);background:rgba(255,255,255,.12);color:#fff;border-radius:10px;padding:7px 12px;font-size:12px;cursor:pointer}}
.print-btn:hover{{background:rgba(255,255,255,.22)}}
.stats{{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-bottom:14px}}
.stat{{background:#fff;border:1px solid #e3e7f0;border-radius:15px;padding:12px 15px;box-shadow:0 8px 22px -20px rgba(20,30,70,.35)}}
.stat b{{display:block;font-size:23px;letter-spacing:-.02em}} .stat span{{font-size:11.5px;color:#6b7486}}
.card{{background:#fff;border:1px solid #e3e7f0;border-radius:18px;padding:18px 20px;margin-bottom:14px;box-shadow:0 10px 28px -26px rgba(20,30,70,.35)}}
h2{{font-size:14px;margin:0 0 12px;letter-spacing:.01em}} h3{{font-size:12.5px;margin:12px 0 6px;color:#4b5565}}
.chain{{font-size:13px;line-height:1.8;color:#384152;word-break:break-word}}
.steps{{display:flex;flex-wrap:wrap;gap:10px}}
.step{{position:relative;flex:1 1 150px;min-width:150px;max-width:230px;border:1px solid #e3e7f0;border-left:3px solid #b7c0d3;border-radius:13px;padding:10px 12px;background:#f8fafd}}
.step.tone-danger{{border-left-color:#e5484d}} .step.tone-warn{{border-left-color:#e8a23a}} .step.tone-ok{{border-left-color:#22a565}}
.step-top{{display:flex;justify-content:space-between;align-items:center;gap:6px;font-size:10.5px;color:#6b7486}}
.step-proc{{font-size:13px;font-weight:650;margin:5px 0 2px;word-break:break-all}}
.step-target{{font-size:10.5px;color:#5b6475;word-break:break-all;line-height:1.45}}
.step-time{{font-size:10px;color:#8a93a5;margin-top:4px}}
.pill{{display:inline-block;padding:1px 8px;border-radius:6px;font-size:11px;font-weight:600;border:1px solid #d9deea;background:#f4f6fb;color:#4b5565;white-space:nowrap}}
.badge{{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:650;white-space:nowrap}}
.badge.ok{{background:#e9f9f0;color:#067647;border:1px solid #abefc6}}
.badge.danger{{background:#fef0ef;color:#b42318;border:1px solid #fecdca}}
.badge.warn{{background:#fff7e6;color:#b54708;border:1px solid #fedf89}}
.badge.muted{{background:#f1f4f9;color:#5b6472;border:1px solid #e1e6ef}}
table{{width:100%;border-collapse:collapse;font-size:12px}}
th,td{{text-align:left;padding:8px 8px;border-bottom:1px solid #eef1f6;vertical-align:top}}
th{{font-size:11px;color:#6b7280;font-weight:650;white-space:nowrap}}
.mono{{font-family:Consolas,"Cascadia Mono",monospace;font-size:11.5px}} .wrap{{word-break:break-all}}
.muted-cell{{color:#6b7486}}
.kv{{display:grid;grid-template-columns:112px 1fr;gap:6px 12px;font-size:12.5px}} .kv span:nth-child(odd){{color:#6b7486}}
ul{{margin:6px 0 0;padding-left:20px;font-size:12.5px;line-height:1.8;color:#384152}}
.split{{display:grid;grid-template-columns:1fr 1fr;gap:14px}}
footer{{color:#6b7486;font-size:11px;line-height:1.7;margin-top:4px}}
@media (max-width:820px){{.stats{{grid-template-columns:repeat(2,1fr)}}.split{{grid-template-columns:1fr}}}}
@media print{{body{{background:#fff}}main{{max-width:none;padding:0}}.print-btn{{display:none}}.card,.cover,.step{{break-inside:avoid}}}}
</style></head><body><main>
<section class="cover">
  <button class="print-btn" type="button" onclick="window.print()">打印 / 另存 PDF</button>
  <div class="kicker">DREAMAV · THREAT TRACE</div>
  <h1>{esc(trace.get('title'))}</h1>
  <div class="cover-meta">
    <span class="badge {decision_tone}">{esc(trace.get('decision_label'))}</span>
    <span>{esc(trace.get('category'))} · {esc(trace.get('severity_label'))} · 第 {esc(trace.get('seq'))} 个威胁</span>
    <span>{esc(trace.get('first_time'))} 至 {esc(trace.get('last_time'))}</span>
    <span>遥测：{esc(telemetry_text or '本机日志')}</span>
  </div>
</section>
<div class="stats">{stat_html}</div>
<div class="card"><h2>安全结论与处置建议</h2>
  <div class="split">
    <div><h3>结论</h3><ul>{conclusion}</ul></div>
    <div><h3>处置建议</h3><ul>{recs}</ul></div>
  </div>
</div>
<div class="card"><h2>案件概要</h2><div class="kv">
<span>威胁名称</span><span>{esc(trace.get('title'))}</span>
<span>主要进程</span><span>{esc(trace.get('process'))}{(' (PID ' + str(trace.get('pid')) + ')') if trace.get('pid') else ''}</span>
<span>关联路径</span><span class="mono wrap">{esc(trace.get('path'))}</span>
<span>命中说明</span><span>{esc(trace.get('detail'))}</span>
<span>操作链</span><span>{esc(trace.get('summary'))}</span>
<span>遥测来源</span><span>{esc(telemetry_text or '本机日志')}</span>
</div></div>
<div class="card"><h2>攻击链（{len(nodes)} 步）</h2>
  <div class="steps">{''.join(steps)}</div>
  <div class="chain" style="margin-top:12px">{esc(chain)}</div>
</div>
<div class="card"><h2>IOC 汇总（{len(ioc_items)} 项）</h2>
<table><thead><tr><th>类型</th><th>值</th><th>出现次数</th></tr></thead>
<tbody>{''.join(ioc_rows)}</tbody></table></div>
{related_html}
<div class="card"><h2>操作时间线（{len(nodes)} 个节点）</h2>
<table><thead><tr><th>#</th><th>时间</th><th>操作类型</th><th>进程</th><th>操作目标</th><th>最终裁决</th><th>遥测来源</th><th>命令行 / 说明</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div>
<div class="card"><h2>完整性校验</h2><div class="kv">
<span>算法</span><span>SHA-256（规范化案件 JSON）</span>
<span>案件哈希</span><span class="mono wrap">{esc(integrity['trace_sha256'])}</span>
<span>覆盖范围</span><span>{esc(integrity['node_count'])} 个节点 · {esc(integrity['ioc_count'])} 项 IOC（不含生成时间，命令行隐藏状态随导出选项生效）</span>
<span>核对方式</span><span>重新导出同一案件 JSON 并比对哈希；证据包 ZIP 的 manifest.json 同时记录每个文件的 SHA-256。</span>
</div></div>
<footer>由 DreamAV 威胁溯源在本机生成，仅包含本机防护日志与扫描记录，不包含文件内容。案件哈希：{esc(integrity['trace_sha256'])}。生成时间：{esc(time.strftime('%Y-%m-%d %H:%M:%S'))}</footer>
</main></body></html>"""


def _tone_color(tone: str) -> str:
    return {"danger": "#e5484d", "warn": "#e8a23a", "ok": "#22a565"}.get(tone or "", "#94a3b8")


def _clip(text: Any, limit: int) -> str:
    value = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    return value if len(value) <= limit else value[:limit - 1] + "…"


def _trace_svg(trace: dict[str, Any]) -> str:
    esc = lambda value: html.escape(str(value if value is not None else ""), quote=True)  # noqa: E731
    nodes = trace.get("nodes") or []
    ioc_items = (trace.get("ioc_items") or [])[:12]
    conclusions = _conclusion_lines(trace)
    recs = _recommendations(trace)
    width = 1280
    pad = 52
    inner_w = width - pad * 2
    header_h = 176
    summary_h = 104
    ioc_h = 58 + max(1, len(ioc_items)) * 25
    nodes_h = 52 + len(nodes) * 88
    concl_h = 54 + (len(conclusions) + len(recs)) * 24 + 28
    height = 36 + header_h + 20 + summary_h + 16 + nodes_h + 16 + ioc_h + 16 + concl_h + 66
    parts: list[str] = []
    parts.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">')
    parts.append('<defs><linearGradient id="cover" x1="0" y1="0" x2="1" y2="1">'
                 '<stop offset="0" stop-color="#1b2142"/><stop offset="0.6" stop-color="#2b3a7a"/>'
                 '<stop offset="1" stop-color="#3d55d6"/></linearGradient></defs>')
    parts.append(f'<rect width="{width}" height="{height}" fill="#eef1f7"/>')
    parts.append(f'<rect x="{pad - 20}" y="36" width="{width - (pad - 20) * 2}" height="{header_h}" rx="24" fill="url(#cover)"/>')
    parts.append(f'<circle cx="{width - 150}" cy="70" r="130" fill="rgba(255,255,255,0.07)"/>')
    parts.append(f'<text x="{pad}" y="78" font-size="13" font-weight="700" letter-spacing="3" fill="#b9c6ff">DREAMAV · THREAT TRACE</text>')
    parts.append(f'<text x="{pad}" y="122" font-size="27" font-weight="700" fill="#ffffff">{esc(_clip(trace.get("title"), 46))}</text>')
    tone = _tone_color(trace.get("decision_tone"))
    parts.append(f'<rect x="{pad}" y="146" width="118" height="30" rx="15" fill="{tone}"/>')
    parts.append(f'<text x="{pad + 59}" y="166" font-size="14" font-weight="700" text-anchor="middle" fill="#ffffff">{esc(_clip(trace.get("decision_label"), 8))}</text>')
    meta = f"{trace.get('category') or ''} · {trace.get('severity_label') or ''} · 第 {trace.get('seq')} 个威胁 · {trace.get('first_time') or ''} 至 {trace.get('last_time') or ''}"
    parts.append(f'<text x="{pad + 134}" y="166" font-size="13" fill="#dbe2ff">{esc(_clip(meta, 82))}</text>')

    y = 36 + header_h + 20
    parts.append(f'<rect x="{pad - 20}" y="{y}" width="{width - (pad - 20) * 2}" height="{summary_h}" rx="18" fill="#ffffff" stroke="#e3e7f0"/>')
    parts.append(f'<text x="{pad}" y="{y + 30}" font-size="14" font-weight="700" fill="#151a26">案件概要</text>')
    summary_text = f"攻击链：{trace.get('summary') or '—'}"
    parts.append(f'<text x="{pad}" y="{y + 56}" font-size="13" fill="#384152">{esc(_clip(summary_text, 104))}</text>')
    proc_text = f"主要进程：{trace.get('process') or '—'}" + (f" (PID {trace.get('pid')})" if trace.get("pid") else "")
    parts.append(f'<text x="{pad}" y="{y + 82}" font-size="12" fill="#6b7486">{esc(_clip(proc_text, 112))}</text>')
    y += summary_h + 16

    parts.append(f'<rect x="{pad - 20}" y="{y}" width="{width - (pad - 20) * 2}" height="{nodes_h}" rx="18" fill="#ffffff" stroke="#e3e7f0"/>')
    parts.append(f'<text x="{pad}" y="{y + 32}" font-size="14" font-weight="700" fill="#151a26">攻击链（{len(nodes)} 步）</text>')
    row_y = y + 46
    for index, node in enumerate(nodes, start=1):
        tone = _tone_color(node.get("decision_tone"))
        parts.append(f'<rect x="{pad}" y="{row_y}" width="{inner_w}" height="76" rx="13" fill="#f8fafd" stroke="#e7ebf3"/>')
        parts.append(f'<rect x="{pad}" y="{row_y}" width="5" height="76" rx="2.5" fill="{tone}"/>')
        parts.append(f'<circle cx="{pad + 32}" cy="{row_y + 38}" r="15" fill="#e8edfb"/>')
        parts.append(f'<text x="{pad + 32}" y="{row_y + 43}" font-size="12" font-weight="700" text-anchor="middle" fill="#33417a">{index:02d}</text>')
        line1 = f"[{node.get('action_type') or ''}]  {node.get('process') or ''}  →  {_clip(node.get('target') or '—', 64)}"
        parts.append(f'<text x="{pad + 58}" y="{row_y + 32}" font-size="14" font-weight="600" fill="#182033">{esc(_clip(line1, 96))}</text>')
        rule_text = node.get("rule_id") or node.get("correlation") or ""
        line2 = f"{node.get('time_hms') or ''} · {node.get('decision_label') or ''} · {node.get('telemetry_label') or ''}" + (f" · {rule_text}" if rule_text else "")
        parts.append(f'<text x="{pad + 58}" y="{row_y + 55}" font-size="11.5" fill="#6b7486">{esc(_clip(line2, 118))}</text>')
        parts.append(f'<rect x="{width - pad - 95}" y="{row_y + 14}" width="77" height="24" rx="12" fill="{tone}" opacity="0.14"/>')
        parts.append(f'<text x="{width - pad - 56}" y="{row_y + 30}" font-size="11.5" font-weight="700" text-anchor="middle" fill="{tone}">{esc(_clip(node.get("decision_label"), 7))}</text>')
        row_y += 88
    y += nodes_h + 16

    parts.append(f'<rect x="{pad - 20}" y="{y}" width="{width - (pad - 20) * 2}" height="{ioc_h}" rx="18" fill="#ffffff" stroke="#e3e7f0"/>')
    parts.append(f'<text x="{pad}" y="{y + 32}" font-size="14" font-weight="700" fill="#151a26">IOC 汇总（{len(trace.get("ioc_items") or [])} 项）</text>')
    ioc_y = y + 58
    if ioc_items:
        for item in ioc_items:
            label = f"[{item.get('type_label') or item.get('type')}]"
            parts.append(f'<text x="{pad}" y="{ioc_y}" font-size="11.5" font-weight="600" fill="#52607a">{esc(label)}</text>')
            parts.append(f'<text x="{pad + 120}" y="{ioc_y}" font-size="12" font-family="Consolas,monospace" fill="#2b3447">{esc(_clip(item.get("value"), 110))}</text>')
            ioc_y += 25
    else:
        parts.append(f'<text x="{pad}" y="{ioc_y}" font-size="12" fill="#8a93a5">未提取到结构化 IOC</text>')
    y += ioc_h + 16

    parts.append(f'<rect x="{pad - 20}" y="{y}" width="{width - (pad - 20) * 2}" height="{concl_h}" rx="18" fill="#ffffff" stroke="#e3e7f0"/>')
    parts.append(f'<text x="{pad}" y="{y + 32}" font-size="14" font-weight="700" fill="#151a26">安全结论与处置建议</text>')
    line_y = y + 58
    for text in conclusions:
        parts.append(f'<text x="{pad}" y="{line_y}" font-size="12.5" fill="#384152">• {esc(_clip(text, 108))}</text>')
        line_y += 24
    for text in recs:
        parts.append(f'<text x="{pad}" y="{line_y}" font-size="12" fill="#5b6475">→ {esc(_clip(text, 108))}</text>')
        line_y += 24
    parts.append(f'<text x="{pad}" y="{height - 24}" font-size="11" fill="#8a93a5">由 DreamAV 威胁溯源在本机生成 · 不包含文件内容 · {esc(time.strftime("%Y-%m-%d %H:%M:%S"))}</text>')
    parts.append('</svg>')
    return "\n".join(parts)


def _png_font(size: int, *, bold: bool = False):
    from PIL import ImageFont

    size = max(8, int(round(float(size))))
    candidates = []
    if bold:
        candidates += [r"C:\Windows\Fonts\msyhbd.ttc", r"C:\Windows\Fonts\simhei.ttf",
                       "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc"]
    candidates += [r"C:\Windows\Fonts\msyh.ttc", r"C:\Windows\Fonts\simhei.ttf",
                   "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                   r"C:\Windows\Fonts\arial.ttf"]
    for candidate in candidates:
        try:
            if Path(candidate).is_file():
                return ImageFont.truetype(candidate, size)
        except Exception:  # noqa: BLE001
            continue
    return ImageFont.load_default()


def _fit_text(draw: Any, text: Any, font: Any, max_width: float) -> str:
    value = str(text if text is not None else "").replace("\r", " ").replace("\n", " ").strip()
    if not value:
        return ""
    def width_of(sample: str) -> float:
        try:
            return float(draw.textlength(sample, font=font))
        except Exception:  # noqa: BLE001
            return len(sample) * 7.0
    if width_of(value) <= max_width:
        return value
    while value and width_of(value + "…") > max_width:
        value = value[:-1]
    return value + "…" if value else ""


def _trace_png(trace: dict[str, Any]) -> bytes:
    from PIL import Image, ImageDraw

    width = 1400
    pad = 56
    nodes = trace.get("nodes") or []
    ioc_items = (trace.get("ioc_items") or [])[:14]
    conclusions = _conclusion_lines(trace)
    recs = _recommendations(trace)
    header_h = 184
    summary_h = 112
    nodes_h = 58 + len(nodes) * 92
    ioc_h = 58 + max(1, len(ioc_items)) * 30
    concl_h = 58 + (len(conclusions) + len(recs)) * 30 + 18
    height = 40 + header_h + 22 + summary_h + 18 + nodes_h + 18 + ioc_h + 18 + concl_h + 58
    image = Image.new("RGB", (width, height), "#eef1f7")
    draw = ImageDraw.Draw(image)
    f = lambda size, bold=False: _png_font(size, bold=bold)  # noqa: E731

    def card(x1: int, y1: int, x2: int, y2: int, *, fill: str = "#ffffff") -> None:
        draw.rounded_rectangle([x1, y1, x2, y2], radius=20, fill=fill, outline="#e3e7f0", width=1)

    # 头部主视觉
    draw.rounded_rectangle([pad - 22, 40, width - pad + 22, 40 + header_h], radius=26, fill="#202a58")
    draw.ellipse([width - 360, -70, width - 60, 230], fill="#2b3a7a")
    draw.text((pad, 68), "DREAMAV  ·  THREAT TRACE", font=f(13, True), fill="#b9c6ff")
    draw.text((pad, 98), _fit_text(draw, trace.get("title"), f(28, True), width - pad * 2 - 40),
              font=f(28, True), fill="#ffffff")
    tone = _tone_color(trace.get("decision_tone"))
    draw.rounded_rectangle([pad, 148, pad + 128, 180], radius=16, fill=tone)
    badge = _fit_text(draw, trace.get("decision_label") or "", f(15, True), 106)
    draw.text((pad + 64, 154), badge, font=f(15, True), fill="#ffffff", anchor="ma")
    meta = (f"{trace.get('category') or ''} · {trace.get('severity_label') or ''} · "
            f"第 {trace.get('seq')} 个威胁 · {trace.get('first_time') or ''} 至 {trace.get('last_time') or ''}")
    draw.text((pad + 144, 154), _fit_text(draw, meta, f(13), width - pad * 2 - 180),
              font=f(13), fill="#dbe2ff")
    y = 40 + header_h + 22

    # 概要
    card(pad - 22, y, width - pad + 22, y + summary_h)
    draw.text((pad, y + 16), "案件概要", font=f(15, True), fill="#151a26")
    draw.text((pad, y + 44), _fit_text(draw, f"攻击链：{trace.get('summary') or '—'}", f(13), width - pad * 2 - 20),
              font=f(13), fill="#384152")
    proc_line = f"主要进程：{trace.get('process') or '—'}" + (f"  (PID {trace.get('pid')})" if trace.get("pid") else "")
    draw.text((pad, y + 74), _fit_text(draw, proc_line, f(12), width - pad * 2 - 20),
              font=f(12), fill="#6b7486")
    y += summary_h + 18

    # 攻击链
    card(pad - 22, y, width - pad + 22, y + nodes_h)
    draw.text((pad, y + 16), f"攻击链（{len(nodes)} 步）", font=f(15, True), fill="#151a26")
    row_y = y + 48
    for index, node in enumerate(nodes, start=1):
        tone = _tone_color(node.get("decision_tone"))
        draw.rounded_rectangle([pad, row_y, width - pad, row_y + 78], radius=14,
                               fill="#f8fafd", outline="#e7ebf3", width=1)
        draw.rounded_rectangle([pad, row_y + 6, pad + 5, row_y + 72], radius=2, fill=tone)
        draw.ellipse([pad + 16, row_y + 22, pad + 50, row_y + 56], fill="#e8edfb")
        draw.text((pad + 33, row_y + 31), f"{index:02d}", font=f(12, True), fill="#33417a", anchor="ma")
        line1 = (f"[{node.get('action_type') or ''}]  {node.get('process') or ''}  →  "
                 f"{node.get('target') or '—'}")
        draw.text((pad + 64, row_y + 14), _fit_text(draw, line1, f(15, True), width - pad * 2 - 240),
                  font=f(15, True), fill="#182033")
        rule_text = node.get("rule_id") or node.get("correlation") or ""
        line2 = (f"{node.get('time_hms') or ''} · {node.get('decision_label') or ''} · "
                 f"{node.get('telemetry_label') or ''}" + (f" · {rule_text}" if rule_text else ""))
        draw.text((pad + 64, row_y + 44), _fit_text(draw, line2, f(12), width - pad * 2 - 240),
                  font=f(12), fill="#6b7486")
        draw.rounded_rectangle([width - pad - 108, row_y + 24, width - pad - 16, row_y + 54], radius=15,
                               fill=tone)
        draw.text((width - pad - 62, row_y + 31), _fit_text(draw, node.get("decision_label") or "", f(12, True), 84),
                  font=f(12, True), fill="#ffffff", anchor="ma")
        row_y += 92
    y += nodes_h + 18

    # IOC
    card(pad - 22, y, width - pad + 22, y + ioc_h)
    draw.text((pad, y + 16), f"IOC 汇总（{len(trace.get('ioc_items') or [])} 项）", font=f(15, True), fill="#151a26")
    ioc_y = y + 50
    if ioc_items:
        for item in ioc_items:
            label = f"[{item.get('type_label') or item.get('type')}]"
            draw.text((pad, ioc_y), label, font=f(12, True), fill="#52607a")
            draw.text((pad + 118, ioc_y), _fit_text(draw, item.get("value"), f(12), width - pad * 2 - 130),
                      font=f(12), fill="#2b3447")
            ioc_y += 30
    else:
        draw.text((pad, ioc_y), "未提取到结构化 IOC", font=f(12), fill="#8a93a5")
    y += ioc_h + 18

    # 结论与建议
    card(pad - 22, y, width - pad + 22, y + concl_h)
    draw.text((pad, y + 16), "安全结论与处置建议", font=f(15, True), fill="#151a26")
    line_y = y + 50
    for text in conclusions:
        draw.text((pad, line_y), "• " + _fit_text(draw, text, f(12.5), width - pad * 2 - 30),
                  font=f(13), fill="#384152")
        line_y += 30
    for text in recs:
        draw.text((pad, line_y), "→ " + _fit_text(draw, text, f(12), width - pad * 2 - 30),
                  font=f(12), fill="#5b6475")
        line_y += 30
    footer = f"由 DreamAV 威胁溯源在本机生成 · 不包含文件内容 · {time.strftime('%Y-%m-%d %H:%M:%S')}"
    draw.text((pad, height - 36), footer, font=f(11), fill="#8a93a5")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", optimize=True)
    return buffer.getvalue()


def export_trace(trace: dict[str, Any], fmt: str = "json",
                 out_dir: Path | str | None = None,
                 * , include_commands: bool = True) -> dict[str, Any]:
    fmt = str(fmt or "json").strip().lower()
    if fmt not in ("json", "csv", "html", "svg", "png", "zip"):
        return {"ok": False, "error": "导出格式只支持 json / csv / html / svg / png / zip"}
    base = Path(out_dir) if out_dir else Path("data") / "reports" / "traces"
    if fmt == "zip":
        return export_bundle([trace], "zip", out_dir=base, include_commands=include_commands)
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"ok": False, "error": f"创建导出目录失败：{type(exc).__name__}: {exc}"}
    stamp = time.strftime("%Y%m%d-%H%M%S")
    safe_id = "".join(ch for ch in str(trace.get("id") or "trace") if ch.isalnum() or ch in "-_")[:24]
    path = _unique_path(base, f"DreamAV-trace-{safe_id}-{stamp}.{fmt}")
    prepared = _redact_trace(trace, include_commands)
    integrity = _trace_integrity(prepared)
    data: bytes | None = None
    if fmt == "json":
        payload = {
            "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "generator": "DreamAV ThreatTrace",
            "options": {"include_commands": bool(include_commands)},
            "integrity": integrity,
            "trace": prepared,
        }
        data = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    elif fmt == "csv":
        data = _trace_csv(prepared).encode("utf-8-sig")
    elif fmt == "html":
        data = _trace_html(prepared).encode("utf-8")
    elif fmt == "svg":
        data = _trace_svg(prepared).encode("utf-8")
    else:
        try:
            data = _trace_png(prepared)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"生成 PNG 失败：{type(exc).__name__}: {exc}"}
    temp_path: Path | None = None
    try:
        # 同目录临时文件 + 原子替换，避免并发导出或写入中断留下半截报告。
        fd, temp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(base))
        os.close(fd)
        temp_path = Path(temp_name)
        temp_path.write_bytes(data)
        os.replace(temp_path, path)
        temp_path = None
    except OSError as exc:
        return {"ok": False, "error": f"写入导出文件失败：{type(exc).__name__}: {exc}"}
    finally:
        if temp_path is not None:
            try:
                if temp_path.exists():
                    temp_path.unlink()
            except OSError:
                pass
    label = {"json": "JSON 数据", "csv": "CSV 时间线", "html": "HTML 报告",
             "svg": "SVG 攻击链长图", "png": "PNG 攻击链长图"}[fmt]
    return {"ok": True, "path": str(path), "filename": path.name, "format": fmt, "label": label,
            "size": len(data), "bytes": len(data), "sha256": _sha256_bytes(data),
            "integrity": integrity}


def _range_cutoff(range_key: str, now: float | None = None) -> float:
    key = str(range_key or "all").strip().lower()
    if key in ("all", "", "any"):
        return 0.0
    stamp = time.time() if now is None else float(now)
    if key == "today":
        moment = _dt.datetime.fromtimestamp(stamp)
        return moment.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    if key == "7d":
        return stamp - 7 * 86400.0
    if key == "30d":
        return stamp - 30 * 86400.0
    return 0.0


def _normalize_range(range_key: str) -> str:
    key = str(range_key or "all").strip().lower()
    return key if key in RANGE_KEYS else "all"


class ThreatTraceEngine:
    """在 TimelineStore 上建立威胁溯源缓存；事件无变化时不重复建链。

    ``state_path`` 持久化忽略误报的案件与「先观察后阻断」折叠开关；不传则仅内存生效。
    """

    def __init__(self, store: Any, *, max_events: int = 4000, max_traces: int = 100,
                 max_nodes_per_trace: int = 80, cache_ttl: float = 1.0,
                 state_path: Path | str | None = None) -> None:
        self.store = store
        self.max_events = int(max_events)
        self.max_traces = int(max_traces)
        self.max_nodes_per_trace = int(max_nodes_per_trace)
        self.cache_ttl = float(cache_ttl)
        self._lock = threading.RLock()
        self._cache_key: tuple[int, float, bool] | None = None
        self._cache_time = 0.0
        self._cache: list[dict[str, Any]] = []
        self._by_id: dict[str, dict[str, Any]] = {}
        self._build_count = 0
        self.state_path = Path(state_path) if state_path else None
        self._state: dict[str, Any] = {"ignored": {}, "fold_duplicates": True, "cases": {}}
        self._load_state()

    # ---- 持久化状态（误报忽略 / 折叠开关 / 案件处置状态与备注）
    def _load_state(self) -> None:
        if self.state_path is None:
            return
        try:
            if self.state_path.is_file():
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    ignored = data.get("ignored")
                    if isinstance(ignored, dict):
                        self._state["ignored"] = {
                            str(key): value if isinstance(value, dict) else {"note": str(value)}
                            for key, value in ignored.items() if key}
                    if "fold_duplicates" in data:
                        self._state["fold_duplicates"] = bool(data.get("fold_duplicates"))
                    cases = data.get("cases")
                    if isinstance(cases, dict):
                        loaded: dict[str, dict[str, Any]] = {}
                        for key, value in cases.items():
                            if not key or not isinstance(value, dict):
                                continue
                            status = str(value.get("status") or "open").strip().lower()
                            if status not in CASE_STATUS_LABELS:
                                status = "open"
                            loaded[str(key)] = {
                                "status": status,
                                "note": str(value.get("note") or "")[:500],
                                "updated_at": value.get("updated_at"),
                            }
                        self._state["cases"] = loaded
        except Exception:  # noqa: BLE001 - 状态文件损坏时回落默认值
            self._state = {"ignored": {}, "fold_duplicates": True, "cases": {}}

    def _save_state(self) -> None:
        if self.state_path is None:
            return
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            temp = self.state_path.with_suffix(self.state_path.suffix + ".tmp")
            temp.write_text(json.dumps(self._state, ensure_ascii=False, indent=2), encoding="utf-8")
            temp.replace(self.state_path)
        except OSError:
            pass

    def _snapshot(self, *, force: bool = False) -> list[dict[str, Any]]:
        try:
            stats = self.store.stats()
        except Exception:  # noqa: BLE001
            stats = {"total": 0, "newest": 0}
        fold = bool(self._state.get("fold_duplicates", True))
        key = (int(stats.get("total") or 0), round(float(stats.get("newest") or 0), 3), fold)
        now = time.monotonic()
        with self._lock:
            if (not force and self._cache_key == key
                    and now - self._cache_time < max(self.cache_ttl, 0.0)):
                return self._cache
        events = self.store.recent(limit=self.max_events)
        traces = build_traces(events, max_traces=self.max_traces,
                              max_nodes_per_trace=self.max_nodes_per_trace,
                              fold_duplicates=fold)
        traces = attach_relations(traces)
        with self._lock:
            self._cache_key = key
            self._cache_time = now
            self._cache = traces
            self._by_id = {trace["id"]: trace for trace in traces}
            self._build_count += 1
        return traces

    def invalidate(self) -> None:
        with self._lock:
            self._cache_key = None
            self._cache = []
            self._by_id = {}

    # ---- 误报忽略 / 折叠开关 / 同源
    def ignore(self, trace_id: str, note: str = "") -> dict[str, Any]:
        wanted = str(trace_id or "").strip()
        if not wanted:
            return {"ok": False, "error": "缺少案件 ID"}
        trace = self.detail(wanted)
        if trace is None:
            return {"ok": False, "error": "未找到该威胁溯源记录"}
        with self._lock:
            self._state.setdefault("ignored", {})[wanted] = {
                "title": trace.get("title") or "",
                "note": str(note or "")[:200],
                "ignored_at": round(time.time(), 3),
            }
            self._save_state()
        return {"ok": True, "id": wanted, "ignored": True}

    def unignore(self, trace_id: str) -> dict[str, Any]:
        wanted = str(trace_id or "").strip()
        with self._lock:
            removed = self._state.setdefault("ignored", {}).pop(wanted, None)
            self._save_state()
        return {"ok": True, "id": wanted, "ignored": False, "restored": removed is not None}

    def set_fold_duplicates(self, enabled: bool) -> dict[str, Any]:
        value = bool(enabled)
        with self._lock:
            changed = bool(self._state.get("fold_duplicates", True)) != value
            self._state["fold_duplicates"] = value
            self._save_state()
        if changed:
            self.invalidate()
        return {"ok": True, "fold_duplicates": value, "changed": changed}

    # ---- 案件处置状态与备注
    def _case_info(self, trace_id: str) -> dict[str, Any]:
        with self._lock:
            entry = dict((self._state.get("cases") or {}).get(trace_id) or {})
        status = str(entry.get("status") or "open").strip().lower()
        if status not in CASE_STATUS_LABELS:
            status = "open"
        return {
            "status": status,
            "status_label": CASE_STATUS_LABELS[status],
            "case_note": str(entry.get("note") or ""),
            "case_updated_at": entry.get("updated_at"),
        }

    def update_case(self, trace_id: str, status: str | None = None,
                    note: str | None = None) -> dict[str, Any]:
        wanted = str(trace_id or "").strip()
        if not wanted:
            return {"ok": False, "error": "缺少案件 ID"}
        if self.detail(wanted) is None:
            return {"ok": False, "error": "未找到该威胁溯源记录（可能已被清空或时间线已更新）"}
        new_status: str | None = None
        if status is not None:
            candidate = str(status or "").strip().lower()
            if candidate not in CASE_STATUS_LABELS:
                return {"ok": False, "error": "无效的处置状态（可选：open / investigating / closed）"}
            new_status = candidate
        new_note: str | None = None
        if note is not None:
            new_note = str(note).strip()[:500]
        if new_status is None and new_note is None:
            return {"ok": False, "error": "没有需要更新的内容"}
        with self._lock:
            cases = self._state.setdefault("cases", {})
            previous = dict(cases.get(wanted) or {})
            before = (str(previous.get("status") or "open"), str(previous.get("note") or ""))
            changed = False
            if new_status is not None and new_status != before[0]:
                previous["status"] = new_status
                changed = True
            if new_note is not None and new_note != before[1]:
                previous["note"] = new_note
                changed = True
            if "status" not in previous:
                previous["status"] = new_status or before[0]
            if "note" not in previous:
                previous["note"] = new_note if new_note is not None else before[1]
            if changed or wanted not in cases:
                previous["updated_at"] = round(time.time(), 3)
                cases[wanted] = previous
                self._save_state()
        info = self._case_info(wanted)
        return {"ok": True, "id": wanted, "changed": changed, **info}

    # ---- 批量操作（忽略 / 恢复 / 清理 / 导出证据包）
    def ignore_many(self, ids: Iterable[str], note: str = "") -> dict[str, Any]:
        wanted = [str(item or "").strip() for item in ids or [] if str(item or "").strip()]
        wanted = list(dict.fromkeys(wanted))
        if not wanted:
            return {"ok": False, "error": "请选择至少一个案件"}
        traces = self._snapshot()
        by_id = {trace["id"]: trace for trace in traces}
        changed: list[str] = []
        missing: list[str] = []
        stamp = round(time.time(), 3)
        with self._lock:
            ignored = self._state.setdefault("ignored", {})
            for trace_id in wanted:
                trace = by_id.get(trace_id)
                if trace is None:
                    missing.append(trace_id)
                    continue
                previous = ignored.get(trace_id)
                entry = dict(previous) if isinstance(previous, dict) else {}
                entry.update({
                    "title": trace.get("title") or entry.get("title") or "",
                    "note": str(note or entry.get("note") or "批量忽略")[:200],
                    "ignored_at": entry.get("ignored_at") or stamp,
                })
                ignored[trace_id] = entry
                changed.append(trace_id)
            if changed:
                self._save_state()
        if not changed and missing:
            return {"ok": False, "error": "未找到所选案件（可能已被清空或时间线已更新）"}
        return {"ok": True, "action": "ignore", "count": len(changed), "ids": changed,
                "missing": missing, "ignored_count": len(self._state.get("ignored") or {})}

    def unignore_many(self, ids: Iterable[str]) -> dict[str, Any]:
        wanted = [str(item or "").strip() for item in ids or [] if str(item or "").strip()]
        wanted = list(dict.fromkeys(wanted))
        if not wanted:
            return {"ok": False, "error": "请选择至少一个案件"}
        restored: list[str] = []
        missing: list[str] = []
        with self._lock:
            ignored = self._state.setdefault("ignored", {})
            for trace_id in wanted:
                if trace_id in ignored:
                    ignored.pop(trace_id, None)
                    restored.append(trace_id)
                else:
                    missing.append(trace_id)
            if restored:
                self._save_state()
        if not restored:
            return {"ok": True, "action": "unignore", "count": 0, "ids": [],
                    "missing": wanted, "message": "所选案件均未被标记为误报"}
        return {"ok": True, "action": "unignore", "count": len(restored), "ids": restored,
                "missing": missing, "ignored_count": len(self._state.get("ignored") or {})}

    def clear_ignored(self) -> dict[str, Any]:
        with self._lock:
            ignored = self._state.setdefault("ignored", {})
            count = len(ignored)
            if count:
                ignored.clear()
                self._save_state()
            remaining = len(ignored)
        return {"ok": True, "action": "clear_ignored", "count": count, "ignored_count": remaining}

    def export_many(self, ids: Iterable[str] | None = None, fmt: str = "zip",
                    out_dir: Path | str | None = None,
                    *, include_commands: bool = True) -> dict[str, Any]:
        traces = self._snapshot()
        by_id = {trace["id"]: trace for trace in traces}
        wanted = [str(item or "").strip() for item in (ids or []) if str(item or "").strip()]
        selected: list[dict[str, Any]] = []
        missing: list[str] = []
        if wanted:
            seen: set[str] = set()
            for trace_id in wanted:
                if trace_id in seen:
                    continue
                seen.add(trace_id)
                trace = self.detail(trace_id) or by_id.get(trace_id)
                if trace is None:
                    missing.append(trace_id)
                    continue
                selected.append(trace)
        else:
            with self._lock:
                ignored_map = dict(self._state.get("ignored") or {})
            selected = [dict(trace) for trace in traces if trace["id"] not in ignored_map]
        if not selected:
            return {"ok": False, "error": "没有可导出的案件"}
        result = export_bundle(selected, fmt, out_dir=out_dir, include_commands=include_commands)
        if result.get("ok") and missing:
            result["missing"] = missing
        return result

    def list(self, *, limit: int = 80, query: str = "", decision: str = "",
             severity: str = "", range_key: str = "all",
             include_ignored: bool = False, sort: str = "newest",
             status_key: str = "all") -> dict[str, Any]:
        traces = self._snapshot()
        try:
            limit = max(1, min(int(limit), 200))
        except (TypeError, ValueError):
            limit = 80
        text = str(query or "").strip().lower()
        decision = str(decision or "").strip().lower()
        severity = str(severity or "").strip().lower()
        min_rank = SEVERITY_RANK.get(severity, -1) if severity else -1
        range_norm = _normalize_range(range_key)
        now = time.time()
        cutoff = _range_cutoff(range_norm, now=now)
        with self._lock:
            ignored_map = dict(self._state.get("ignored") or {})
            cases_map = {str(key): dict(value) for key, value in (self._state.get("cases") or {}).items()
                         if isinstance(value, dict)}
            fold_enabled = bool(self._state.get("fold_duplicates", True))
        sort_key = str(sort or "newest").strip().lower()
        if sort_key not in SORT_KEYS:
            sort_key = "newest"
        status_norm = str(status_key or "all").strip().lower()
        if status_norm not in ("all", "ignored") and status_norm not in CASE_STATUS_LABELS:
            status_norm = "all"

        def trace_status(trace: dict[str, Any]) -> str:
            entry = cases_map.get(trace["id"]) or {}
            value = str(entry.get("status") or "open").strip().lower()
            return value if value in CASE_STATUS_LABELS else "open"

        active = [trace for trace in traces if trace["id"] not in ignored_map]
        scoped = [trace for trace in active if cutoff <= 0 or float(trace.get("last_ts") or 0) >= cutoff]
        pool = traces if (include_ignored or status_norm == "ignored") else active
        pool = [trace for trace in pool if cutoff <= 0 or float(trace.get("last_ts") or 0) >= cutoff]
        filtered: list[dict[str, Any]] = []
        for trace in pool:
            if decision and trace.get("decision_code") != decision:
                continue
            if min_rank >= 0 and SEVERITY_RANK.get(trace.get("severity") or "info", 0) < min_rank:
                continue
            if text and not self._trace_matches(trace, text):
                continue
            if status_norm == "ignored":
                if trace["id"] not in ignored_map:
                    continue
            elif status_norm in CASE_STATUS_LABELS and trace_status(trace) != status_norm:
                continue
            filtered.append(trace)

        def handled_count(trace: dict[str, Any]) -> int:
            tstats = trace.get("stats") or {}
            return int(tstats.get("blocked") or 0) + int(tstats.get("quarantined") or 0)

        def sort_key_fn(trace: dict[str, Any]):
            last_ts = float(trace.get("last_ts") or 0.0)
            first_ts = float(trace.get("first_ts") or 0.0)
            seq = int(trace.get("seq") or 0)
            sev = SEVERITY_RANK.get(trace.get("severity") or "info", 0)
            if sort_key == "oldest":
                return (first_ts, seq, trace["id"])
            if sort_key == "severity":
                return (-sev, -last_ts, -seq)
            if sort_key == "handled":
                return (-handled_count(trace), -sev, -last_ts)
            if sort_key == "nodes":
                return (-len(trace.get("nodes") or []), -sev, -last_ts)
            if sort_key == "ioc":
                ioc_total = trace.get("ioc_count")
                if ioc_total is None:
                    ioc_total = len(trace.get("ioc_items") or [])
                return (-int(ioc_total or 0), -sev, -last_ts)
            if sort_key == "related":
                return (-int(trace.get("related_count") or 0), -last_ts, -seq)
            return (-last_ts, -seq, trace["id"])

        filtered.sort(key=sort_key_fn)
        status_counts: dict[str, int] = {"all": len(scoped), "open": 0, "investigating": 0, "closed": 0}
        for trace in scoped:
            status_counts[trace_status(trace)] += 1
        status_counts["ignored"] = len(ignored_map)
        stats = {
            "total": len(scoped),
            "matched": len(filtered),
            "blocked": sum(1 for t in scoped if t.get("decision_code") == "blocked"),
            "quarantined": sum(1 for t in scoped if t.get("decision_code") == "quarantined"),
            "alert": sum(1 for t in scoped if t.get("decision_code") == "alert"),
            "allowed": sum(1 for t in scoped if t.get("decision_code") == "allowed"),
            "ignored": len(ignored_map),
            "newest": scoped[0]["last_ts"] if scoped else 0,
            "status_counts": status_counts,
        }
        handled = stats["blocked"] + stats["quarantined"]
        stats["handled"] = handled
        stats["handled_rate"] = int(round(handled * 100.0 / stats["total"])) if stats["total"] else 0
        # 近 7 天趋势（未过滤搜索条件，反映整体态势）
        today = _dt.datetime.fromtimestamp(now).date()
        trend_map: dict[str, dict[str, Any]] = {}
        for offset in range(6, -1, -1):
            day = today - _dt.timedelta(days=offset)
            key = day.isoformat()
            trend_map[key] = {"date": day.strftime("%m-%d"), "weekday": "一二三四五六日"[day.weekday()],
                              "count": 0, "blocked": 0}
        for trace in active:
            try:
                day = _dt.datetime.fromtimestamp(float(trace.get("last_ts") or 0)).date()
            except (ValueError, OSError, OverflowError):
                continue
            bucket = trend_map.get(day.isoformat())
            if bucket is not None:
                bucket["count"] += 1
                if trace.get("decision_code") in ("blocked", "quarantined"):
                    bucket["blocked"] += 1
        trend = [trend_map[(today - _dt.timedelta(days=offset)).isoformat()]
                 for offset in range(6, -1, -1)]
        technique_counts: dict[str, int] = defaultdict(int)
        for trace in scoped:
            for technique in set(trace.get("mitre") or []):
                if technique:
                    technique_counts[technique] += 1
        top_techniques = [
            {"technique": name, "count": count}
            for name, count in sorted(technique_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
        ]
        payload_traces = []
        for trace in filtered[:limit]:
            item = _summary(trace)
            item["ignored"] = trace["id"] in ignored_map
            if item["ignored"] and trace["id"] in ignored_map:
                item["ignored_note"] = str((ignored_map[trace["id"]] or {}).get("note") or "")
            case_entry = cases_map.get(trace["id"]) or {}
            case_status = trace_status(trace)
            item["status"] = case_status
            item["status_label"] = CASE_STATUS_LABELS[case_status]
            item["case_note"] = str(case_entry.get("note") or "")
            item["case_updated_at"] = case_entry.get("updated_at")
            payload_traces.append(item)
        return {"traces": payload_traces, "stats": stats, "generated_at": now,
                "range": range_norm, "trend": trend, "top_techniques": top_techniques,
                "sort": sort_key, "status": status_norm,
                "settings": {"fold_duplicates": fold_enabled, "ignored_count": len(ignored_map),
                             "sort": sort_key, "status": status_norm}}

    @staticmethod
    def _trace_matches(trace: dict[str, Any], text: str) -> bool:
        haystack = " ".join(str(trace.get(key) or "") for key in (
            "title", "category", "summary", "detail", "process", "path", "target", "rule_id",
            "decision_label", "severity_label"))
        if text in haystack.lower():
            return True
        for node in trace.get("nodes") or []:
            joined = " ".join(str(node.get(key) or "") for key in (
                "process", "process_path", "target", "path", "rule_id", "detail", "command",
                "action_type", "decision_label", "technique", "correlation"))
            if text in joined.lower():
                return True
        for item in trace.get("ioc_items") or []:
            if text in str(item.get("value") or "").lower():
                return True
        return False

    def detail(self, trace_id: str) -> dict[str, Any] | None:
        wanted = str(trace_id or "").strip()
        if not wanted:
            return None
        with self._lock:
            found = self._by_id.get(wanted)
        if found is None:
            self._snapshot(force=True)
            with self._lock:
                found = self._by_id.get(wanted)
        if found is None:
            return None
        with self._lock:
            ignored_entry = (self._state.get("ignored") or {}).get(wanted)
        case_info = self._case_info(wanted)
        if ignored_entry is not None:
            result = dict(found)
            result["ignored"] = True
            result["ignored_note"] = str(ignored_entry.get("note") or "")
            result["ignored_at"] = ignored_entry.get("ignored_at")
            result.update(case_info)
            return result
        result = dict(found)
        result.update(case_info)
        return result

    def export(self, trace_id: str, fmt: str = "json",
               out_dir: Path | str | None = None,
               *, include_commands: bool = True) -> dict[str, Any]:
        trace = self.detail(trace_id)
        if trace is None:
            return {"ok": False, "error": "未找到该威胁溯源记录（可能已被清空或时间线已更新）"}
        return export_trace(trace, fmt, out_dir=out_dir, include_commands=include_commands)