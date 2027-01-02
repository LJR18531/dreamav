"""结构化日志中心：统一读取、筛选、导出本机各类日志。

界面实时刷新时用文件大小/mtime 指纹跳过重复解析；所有读取都有字节与条数上限，
损坏行/坏块被跳过并计入 parse_errors，不会让日志页面或导出失败。
"""
from __future__ import annotations

import csv
import hashlib
import html as _html_mod
import io
import json
import logging
import logging.handlers
import os
import re
import time
import zipfile
from collections import Counter
from contextlib import nullcontext
from pathlib import Path
from typing import Any

MIN_LINES = 20
MAX_LINES = 5000
MAX_READ_BYTES = 6 * 1024 * 1024
LOG_SETTINGS_FILE = "log_settings.json"
DEFAULT_LOG_LIMIT_MB = 128
MIN_LOG_LIMIT_MB = 4
MAX_LOG_LIMIT_MB = 4096
LOG_LIMIT_PRESETS_MB = (32, 64, 128, 256, 512)
_LOG_BUDGET_SHARES = {
    "app": 0.25, "security": 0.15, "guard": 0.25,
    "ops": 0.05, "network": 0.05, "scan": 0.25,
}
MAX_QUERY_CHARS = 240
MAX_TOKENS = 8
MAX_FIELDS = 28
MAX_FIELD_CHARS = 1200
MAX_TITLE_CHARS = 280
MAX_DETAIL_CHARS = 4000
MAX_RAW_CHARS = 12000
LEVELS = ("critical", "error", "warn", "info")
EXPORT_FORMATS = ("txt", "json", "csv", "html")
LEVEL_LABELS = {"critical": "严重", "error": "错误", "warn": "警告", "info": "信息"}


def _html_escape(text: str) -> str:
    """HTML 导出用的转义（防注入，日志内容当纯文本展示）。"""
    return _html_mod.escape(str(text or ""), quote=True)

# key, 标签, 说明, 解析格式, 读取预算（每行字节）
SOURCE_SPECS: tuple[tuple[str, str, str, str, int], ...] = (
    ("security", "安全日志", "病毒防护、文件监控、行为拦截等安全事件", "security", 1600),
    ("guard", "主动防御", "主动防御规则命中、处置动作与系统事件", "jsonl_guard", 900),
    ("app", "运行日志", "程序运行、界面桥接与异常信息", "app", 700),
    ("scan", "扫描日志", "图形界面扫描的逐文件明细（保留最近 30 份）", "jsonl_scan", 700),
    ("ops", "操作审计", "隔离清理、剧本处置、配置恢复等敏感操作", "jsonl_ops", 700),
    ("network", "网络控制", "网络控制策略的应用、关闭与恢复记录", "jsonl_network", 700),
)
_SOURCE_BY_KEY = {item[0]: item for item in SOURCE_SPECS}
_APP_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(?P<level>[A-Z]+)\s+"
    r"\[(?P<logger>[^\]]+)\]\s?(?P<msg>.*)$"
)
_SEC_SEP_RE = re.compile(r"^\s*>{10,}\s*$")
_SCAN_NAME_RE = re.compile(r"^gui_scan_(\d{8})_(\d{6})_(\d{3})\.jsonl$")

def _clamp_int(value: Any, low: int, high: int, default: int) -> int:
    try: number = int(value)
    except (TypeError, ValueError): return default
    return max(low, min(high, number))

def _to_float(value: Any, default: float = 0.0) -> float:
    try: number = float(value)
    except (TypeError, ValueError): return default
    if number != number or number in (float("inf"), float("-inf")): return default
    return number

def _short(value: Any, limit: int) -> str:
    if value is None: return ""
    text = value if isinstance(value, str) else str(value)
    return text if len(text) <= limit else text[:limit] + "..."

def _ts_from_text(text: str) -> float:
    value = str(text or "").strip()
    if not value: return 0.0
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S"):
        try: return time.mktime(time.strptime(value[:26], fmt))
        except (ValueError, OverflowError): continue
    return 0.0

def _fmt_ts(ts: float) -> str:
    if ts <= 0: return ""
    try: return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
    except (OverflowError, OSError, ValueError): return ""

def _field_value(value: Any) -> str:
    if value is None: return ""
    if isinstance(value, bool): return "是" if value else "否"
    if isinstance(value, (int, float, str)): return str(value)
    try: return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError): return str(value)

def _fields_from_mapping(items: list[tuple[str, Any]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for label, value in items:
        if value is None or value == "": continue
        key = str(label)
        if key in out: continue
        out[key] = _short(_field_value(value), MAX_FIELD_CHARS)
        if len(out) >= MAX_FIELDS: break
    return out

def _make_record(*, source: str, raw: str, ts: float, time_text: str, level: str, category: str,
                 title: str, detail: str = "", fields: dict[str, str] | None = None,
                 process: str = "", pid: Any = 0, path: str = "", rule: str = "",
                 action: str = "", verdict: str = "") -> dict[str, Any]:
    full_raw = raw or ""
    try: pid_int = max(0, int(pid or 0))
    except (TypeError, ValueError): pid_int = 0
    return {
        "id": "", "ts": round(float(ts or 0.0), 3),
        "time": (time_text or _fmt_ts(ts) or "-")[:24],
        "level": level if level in LEVELS else "info",
        "category": _short(category or "其他", 80) or "其他",
        "title": _short((title or "").strip().replace("\r", "") or "日志事件", MAX_TITLE_CHARS),
        "detail": _short(detail or "", MAX_DETAIL_CHARS), "raw": _short(full_raw, MAX_RAW_CHARS),
        "fields": fields or {}, "process": _short(process or "", 600), "pid": pid_int,
        "path": _short(path or "", 1000), "rule": _short(rule or "", 200),
        "action": _short(action or "", 80), "verdict": _short(verdict or "", 40),
        "_source": source, "_raw_full": full_raw,
    }

def _finalize_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[str, int] = {}
    out: list[dict[str, Any]] = []
    for rec in records:
        full = rec.pop("_raw_full", rec.get("raw", ""))
        src = rec.pop("_source", "log")
        base = f"{src}-{hashlib.sha1(full.encode('utf-8', 'replace')).hexdigest()[:12]}"
        count = seen.get(base, 0) + 1
        seen[base] = count
        rec["id"] = base if count == 1 else f"{base}-{count}"
        out.append(rec)
    return out

def _tokenize(query: Any) -> list[str]:
    text = str(query or "").strip().lower()[:MAX_QUERY_CHARS]
    tokens: list[str] = []
    for part in text.split():
        if part and part not in tokens: tokens.append(part)
        if len(tokens) >= MAX_TOKENS: break
    return tokens

def _haystack(rec: dict[str, Any]) -> str:
    parts = [rec.get("time", ""), rec.get("level", ""), rec.get("category", ""), rec.get("title", ""),
             rec.get("detail", ""), rec.get("process", ""), rec.get("path", ""), rec.get("rule", ""),
             rec.get("action", ""), rec.get("verdict", ""), rec.get("raw", "")]
    for key, value in (rec.get("fields") or {}).items():
        parts.extend((str(key), str(value)))
    return "\n".join(parts).lower()

def _app_level(level: str) -> str:
    value = str(level or "").upper()
    if value == "CRITICAL": return "critical"
    if value in ("ERROR", "FATAL"): return "error"
    if value in ("WARNING", "WARN"): return "warn"
    return "info"

def _parse_app(text: str) -> tuple[list[dict[str, Any]], int]:
    groups: list[list[str]] = []
    current: list[str] | None = None
    for line in text.splitlines():
        if _APP_RE.match(line):
            if current is not None: groups.append(current)
            current = [line]
        elif current is not None: current.append(line)
        elif line.strip(): current = [line]
    if current is not None: groups.append(current)
    records: list[dict[str, Any]] = []
    for raw_lines in groups:
        while raw_lines and not raw_lines[-1].strip(): raw_lines.pop()
        if not raw_lines: continue
        match = _APP_RE.match(raw_lines[0])
        if not match:
            msg = raw_lines[0].strip()
            records.append(_make_record(source="app", raw="\n".join(raw_lines), ts=0.0, time_text="-",
                                        level="info", category="其他", title=msg, detail="\n".join(raw_lines)))
            continue
        ts_text, msg = match.group("ts"), match.group("msg")
        tail = "\n".join(raw_lines[1:]).rstrip()
        logger_name = match.group("logger")
        category = logger_name[len("dreamav."):] if logger_name.startswith("dreamav.") else logger_name
        records.append(_make_record(
            source="app", raw="\n".join(raw_lines), ts=_ts_from_text(ts_text), time_text=ts_text,
            level=_app_level(match.group("level")), category=category or "运行日志",
            title=msg or "(空日志)", detail=msg if not tail else f"{msg}\n{tail}",
            fields=_fields_from_mapping([("模块", logger_name)]), action=match.group("level").lower()))
    return records, 0

_GUARD_FIELD_LABELS = (
    ("kind", "类型"), ("action", "动作"), ("verdict", "判定"), ("score", "评分"),
    ("rule", "规则"), ("path", "路径"), ("process", "进程"), ("process_path", "进程路径"),
    ("pid", "进程ID"), ("detail", "说明"), ("mode", "模式"), ("source", "来源"),
    ("backend", "后端"), ("count", "次数"), ("window_s", "时间窗(秒)"), ("severity", "严重度"),
    ("reason", "原因"), ("command_line", "命令行"), ("version", "版本"),
    ("parent_pid", "父进程ID"), ("process_name", "进程名"), ("service_name", "服务名"),
    ("display_name", "显示名称"), ("driver_path", "驱动路径"), ("profiles", "配置文件"),
    ("rules_added", "新增规则"), ("rules_removed", "删除规则"),
    ("rules_modified", "修改规则"), ("added_rules", "新增规则名称"),
    ("removed_rules", "删除规则名称"), ("modified_rules", "修改规则名称"),
    ("action_scope", "记录级别"), ("installer_kind", "安装类型"),
    ("installer_name", "安装程序"), ("installer_event_id", "安装事件ID"),
    ("silent_install", "静默安装"), ("silent_args", "静默参数"),
    ("user_rule", "用户规则"), ("uac_inherited", "UAC 继承"),
    ("install_decision", "安装裁决"), ("initiator", "发起程序"),
    ("first_load", "首次加载"), ("driver_decision", "驱动裁决"),
    ("signature_type", "签名类型"), ("enforcement", "执行方式"),
    ("service_state", "服务状态"), ("signature", "签名"),
    ("publisher", "发布者"), ("terminated", "已终止"),
    ("error", "错误"), ("prompt_id", "询问ID"),
)
_GUARD_KIND_LABELS = {
    "process": "进程", "file": "文件", "registry": "注册表", "network": "网络",
    "system": "系统", "autostart": "自启动", "service": "服务", "task": "任务",
    "memory": "内存", "threat": "威胁", "browser": "浏览器", "scan": "扫描",
    "prompt": "弹窗", "self": "自身防护", "driver": "驱动", "event": "事件",
    "firewall": "防火墙", "install": "软件安装",
}
_GUARD_KNOWN_KEYS = {key for key, _ in _GUARD_FIELD_LABELS} | {"ts", "time", "raw", "persist"}

def _guard_level(action: str, verdict: str) -> str:
    value, act = str(verdict or "").lower(), str(action or "").lower()
    if value == "critical": return "critical"
    if value in ("malicious", "error", "high") or act in (
            "blocked", "quarantined", "terminated", "removed", "failed", "error", "suspended", "partial"):
        return "error"
    if value in ("suspicious", "warning", "medium") or act in (
            "ask", "prompt", "timeout", "denied", "decided", "remembered"):
        return "warn"
    return "info"

def _parse_guard(text: str) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    errors = 0
    for line in text.splitlines():
        raw = line.strip()
        if not raw: continue
        try: item = json.loads(raw)
        except (ValueError, TypeError): errors += 1; continue
        if not isinstance(item, dict): errors += 1; continue
        action, verdict = str(item.get("action") or "").strip(), str(item.get("verdict") or "").strip()
        # 旧版会把程序本体启动/退出（source=lifecycle）写进 guard.jsonl；这类属于运行日志，
        # 主动防御来源直接忽略，避免历史条目继续混在主动防御日志里。
        if str(item.get("source") or "").strip().lower() == "lifecycle" and action in (
                "app_start", "app_exit", "app_exit_abnormal"):
            continue
        kind = str(item.get("kind") or "system").strip()
        ts = _to_float(item.get("ts"))
        time_text = str(item.get("time") or "").strip() or _fmt_ts(ts)
        if ts <= 0 and time_text: ts = _ts_from_text(time_text)
        detail = str(item.get("detail") or item.get("message") or "").strip()
        path, rule = str(item.get("path") or "").strip(), str(item.get("rule") or item.get("rule_id") or "").strip()
        process = str(item.get("process") or item.get("process_path") or item.get("image") or "").strip()
        pairs = [(label, item.get(key)) for key, label in _GUARD_FIELD_LABELS
                 if key in item and item.get(key) not in (None, "")]
        pairs += [(str(key), value) for key, value in item.items()
                  if key not in _GUARD_KNOWN_KEYS and value not in (None, "")]
        title = detail or (f"{action} {path}".strip()) or "主动防御事件"
        records.append(_make_record(
            source="guard", raw=raw, ts=ts, time_text=time_text, level=_guard_level(action, verdict),
            category=_GUARD_KIND_LABELS.get(kind.lower(), kind or "主动防御"), title=title,
            detail=detail or title, fields=_fields_from_mapping(pairs), process=process,
            pid=item.get("pid") or 0, path=path, rule=rule, action=action, verdict=verdict))
    return records, errors

def _security_level(title: str, result: str) -> str:
    combined = f"{title} {result}"
    if any(word in combined for word in ("已隔离", "已清除", "已删除", "已阻止", "已拦截", "已拒绝", "已阻断", "处置成功")):
        return "error"
    if any(word in combined for word in ("已发现", "待处置", "已记录", "待复核", "可疑", "风险", "警告", "失败")):
        return "warn"
    return "info"

def _parse_security(text: str, ignore_first_bad: bool = False) -> tuple[list[dict[str, Any]], int]:
    blocks: list[list[str]] = []
    cur: list[str] = []
    for line in text.splitlines():
        if _SEC_SEP_RE.match(line):
            if any(part.strip() for part in cur): blocks.append(cur)
            cur = []
        else: cur.append(line)
    if any(part.strip() for part in cur): blocks.append(cur)
    records: list[dict[str, Any]] = []
    errors = 0
    for index, block in enumerate(blocks):
        while block and not block[0].strip(): block.pop(0)
        while block and not block[-1].strip(): block.pop()
        if not block: continue
        header_line = block[0].strip()
        close = header_line.find("】")
        if not header_line.startswith("【") or close < 2:
            if not (ignore_first_bad and index == 0): errors += 1
            continue
        parts = header_line[close + 1:].split(",", 3)
        if len(parts) < 3:
            if not (ignore_first_bad and index == 0): errors += 1
            continue
        ts_text, category, function = parts[0].strip(), parts[1].strip(), parts[2].strip()
        rest = parts[3].strip() if len(parts) > 3 else ""
        details: dict[str, str] = {}
        for line in block[1:]:
            stripped = line.strip()
            if not stripped: continue
            pos = stripped.find("：")
            if pos <= 0: pos = stripped.find(":")
            if pos <= 0: continue
            key, value = stripped[:pos].strip(), stripped[pos + 1:].strip()
            if key and key not in details: details[key] = value
        subject_action, result = (rest.rsplit("，", 1) if "，" in rest else (rest, ""))
        category_label = " / ".join(part for part in (category, function) if part) or "安全日志"
        title = f"{subject_action}，{result}" if result else (rest or "安全事件")
        pairs = ([("结果", result)] if result else []) + list(details.items())
        records.append(_make_record(
            source="security", raw="\n".join(block), ts=_ts_from_text(ts_text), time_text=ts_text,
            level=_security_level(subject_action, result), category=category_label, title=title,
            detail="\n".join(block), fields=_fields_from_mapping(pairs),
            process=details.get("操作进程") or "", pid=details.get("进程ID") or 0,
            path=details.get("文件路径") or details.get("文件") or "", verdict=result))
    return records, errors

_VERDICT_LABELS = {"clean": "干净", "malicious": "恶意", "suspicious": "可疑", "error": "错误"}
_SCAN_LEVELS = {"malicious": "error", "suspicious": "warn", "error": "error", "clean": "info"}

def _parse_scan(text: str) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    errors = 0
    for line in text.splitlines():
        raw = line.strip()
        if not raw: continue
        try: item = json.loads(raw)
        except (ValueError, TypeError): errors += 1; continue
        if not isinstance(item, dict): errors += 1; continue
        verdict = str(item.get("verdict") or "clean").strip().lower()
        label = _VERDICT_LABELS.get(verdict, verdict or "未知")
        path = str(item.get("path") or "")
        name = os.path.basename(path.replace("\\", "/")) or path or "（未知文件）"
        ts = _to_float(item.get("ts"))
        raw_reasons = item.get("reasons")
        reasons = "；".join(str(x) for x in raw_reasons if x) if isinstance(raw_reasons, list) else str(raw_reasons or "")
        score = _to_float(item.get("score"))
        size = _clamp_int(item.get("size"), 0, 2**53, 0)
        fields = _fields_from_mapping([
            ("判定", label), ("评分", f"{score:.4f}"), ("缓存", bool(item.get("cached"))),
            ("文件大小", f"{size} 字节"), ("SHA256", item.get("sha256")), ("路径", path), ("原因", reasons),
        ])
        records.append(_make_record(
            source="scan", raw=raw, ts=ts, time_text=_fmt_ts(ts), level=_SCAN_LEVELS.get(verdict, "info"),
            category=label, title=f"{label} · {name}", detail=reasons or f"{label}：{path}",
            fields=fields, path=path, verdict=verdict))
    return records, errors

_OPS_CATEGORY_LABELS = {
    "quarantine": "隔离区", "startup": "启动项", "network": "网络控制", "timeline": "时间线",
    "config": "配置备份", "scan": "扫描", "incident": "应急响应", "report": "报告",
    "trust": "信任区", "guard": "主动防御", "rule": "规则", "cobra": "烛龙引擎",
}

def _json_ts_time(item: dict[str, Any]) -> tuple[float, str]:
    ts = _to_float(item.get("ts") if item.get("ts") is not None else item.get("timestamp"))
    if ts > 1e11: ts /= 1000.0
    time_text = str(item.get("time") or "").strip()
    if ts <= 0 and time_text: ts = _ts_from_text(time_text)
    if not time_text: time_text = _fmt_ts(ts)
    return ts, time_text

def _parse_ops(text: str) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    errors = 0
    for line in text.splitlines():
        raw = line.strip()
        if not raw: continue
        try: item = json.loads(raw)
        except (ValueError, TypeError): errors += 1; continue
        if not isinstance(item, dict): errors += 1; continue
        ts, time_text = _json_ts_time(item)
        category_raw = str(item.get("category") or "ops").strip()
        category = _OPS_CATEGORY_LABELS.get(category_raw, category_raw or "操作审计")
        action = str(item.get("action") or "").strip()
        detail = str(item.get("detail") or "").strip()
        ok = item.get("ok", True) is not False
        fields = _fields_from_mapping([
            ("分类", category_raw), ("操作", action), ("结果", "成功" if ok else "失败"),
            ("详情", detail), ("附加信息", item.get("extra")), ("记录时间", item.get("time")),
        ])
        records.append(_make_record(
            source="ops", raw=raw, ts=ts, time_text=time_text, level="info" if ok else "error",
            category=category, title=f"{action} · {detail}" if detail else action or "操作审计",
            detail=detail or action, fields=fields, action=action, verdict="ok" if ok else "failed"))
    return records, errors

_NETWORK_ACTIONS = {
    "apply": "应用策略", "disable": "关闭网络控制", "restore": "恢复网络控制", "enable": "启用网络控制",
    "quick_block": "快捷封禁", "unblock": "解除封禁", "clear": "清空规则", "block": "阻止", "allow": "允许",
}

def _parse_network(text: str) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    errors = 0
    for line in text.splitlines():
        raw = line.strip()
        if not raw: continue
        try: item = json.loads(raw)
        except (ValueError, TypeError): errors += 1; continue
        if not isinstance(item, dict): errors += 1; continue
        ts, time_text = _json_ts_time(item)
        action = str(item.get("action") or "").strip()
        action_label = _NETWORK_ACTIONS.get(action.lower(), action or "网络控制")
        reason = str(item.get("reason") or "").strip()
        ok = item.get("ok", True) is not False
        fields = _fields_from_mapping([
            ("动作", action), ("原因", reason), ("模式", item.get("mode")), ("结果", "成功" if ok else "失败"),
            ("WFP规则数", item.get("wfp_rules")), ("已移除规则", item.get("wfp_removed")),
            ("目标", item.get("target")), ("地址", item.get("address")), ("附加信息", item.get("extra")),
        ])
        title = action_label + (f" · {reason}" if reason else "")
        records.append(_make_record(
            source="network", raw=raw, ts=ts, time_text=time_text, level="info" if ok else "error",
            category=action_label, title=title, detail=reason or title, fields=fields,
            action=action, verdict="ok" if ok else "failed"))
    return records, errors

def _local_utc_offset() -> int:
    """当前本地时区相对 UTC 的秒数（Windows/Linux 均可用）。"""
    try:
        now = time.localtime()
        offset = getattr(now, "tm_gmtoff", None)
        if offset is not None:
            return int(offset)
        if time.daylight and now.tm_isdst:
            return int(-time.altzone)
        return int(-time.timezone)
    except (OverflowError, OSError, ValueError):
        return 0


RUST_JSONL_FORMATS = {
    "jsonl_guard", "jsonl_scan", "jsonl_ops", "jsonl_network", "app", "security",
}


def _rust_query_jsonl(path: Path | None, fmt: str, lines: int, bytes_per_line: int,
                      query: str, level: str, category: str,
                      since: float, before: float) -> dict[str, Any] | None:
    """全部日志来源优先走 Rust 原生解析/查询；核心缺失或异常时回退 Python。"""
    if path is None or fmt not in RUST_JSONL_FORMATS:
        return None
    try:
        from .. import rust_core
        if not rust_core.available():
            return None
        result = rust_core.query_jsonl_log(
            path, fmt, lines=lines, bytes_per_line=bytes_per_line,
            query=query or "", level=level or "", category=category or "",
            since=float(_to_float(since)), before=float(_to_float(before)),
            tz_offset=_local_utc_offset(),
        )
    except Exception:  # noqa: BLE001 - 原生查询任何异常都回退 Python，不影响日志页面
        return None
    if not isinstance(result, dict):
        return None
    if not isinstance(result.get("records"), list):
        return None
    if not isinstance(result.get("categories"), list) or not isinstance(result.get("stats"), dict):
        return None
    return result


def _parse_dispatch(fmt: str, text: str, truncated_bytes: bool) -> tuple[list[dict[str, Any]], int]:
    if fmt == "app": return _parse_app(text)
    if fmt == "security": return _parse_security(text, ignore_first_bad=truncated_bytes)
    if fmt == "jsonl_guard": return _parse_guard(text)
    if fmt == "jsonl_scan": return _parse_scan(text)
    if fmt == "jsonl_ops": return _parse_ops(text)
    if fmt == "jsonl_network": return _parse_network(text)
    return [], 0

class LogCenter:
    """统一读取 data/logs、data/ops 下的各类日志。"""

    def __init__(self, data_dir: Path | str) -> None:
        self.data_dir = Path(data_dir)
        self.logs_dir = self.data_dir / "logs"
        self.ops_dir = self.data_dir / "ops"
        self.reports_dir = self.data_dir / "reports"
        self.settings_path = self.data_dir / LOG_SETTINGS_FILE

    @staticmethod
    def validate_source(source: Any) -> str:
        key = str(source or "security").strip().lower()
        return key if key in _SOURCE_BY_KEY else ""

    def _scan_label(self, path: Path, mtime: float) -> str:
        match = _SCAN_NAME_RE.match(path.name)
        if not match: return _fmt_ts(mtime) or path.stem
        date_s, time_s, _ = match.groups()
        return f"{date_s[:4]}-{date_s[4:6]}-{date_s[6:]} {time_s[:2]}:{time_s[2:4]}:{time_s[4:]}"

    def _scan_files(self) -> list[dict[str, Any]]:
        files: list[dict[str, Any]] = []
        try: candidates = list(self.logs_dir.glob("gui_scan_*.jsonl"))
        except OSError: candidates = []
        for path in candidates:
            try:
                if not path.is_file(): continue
                st = path.stat()
            except OSError: continue
            files.append({"name": path.name, "path": path, "size": int(st.st_size),
                          "mtime": float(st.st_mtime), "mtime_ns": int(st.st_mtime_ns),
                          "label": self._scan_label(path, st.st_mtime)})
        files.sort(key=lambda item: (item["mtime_ns"], item["name"]), reverse=True)
        return files

    def _resolve_path(self, source: str, scan_file: str, scan_files: list[dict[str, Any]] | None = None) -> tuple[Path | None, str]:
        if source == "security": return self.logs_dir / "security.log", ""
        if source == "guard": return self.logs_dir / "guard.jsonl", ""
        if source == "app": return self.logs_dir / "dreamav.log", ""
        if source == "ops": return self.ops_dir / "audit.jsonl", ""
        if source == "network": return self.logs_dir / "network_control_audit.jsonl", ""
        if source == "scan":
            files = scan_files if scan_files is not None else self._scan_files()
            if not files: return None, ""
            wanted = os.path.basename(str(scan_file or "").strip())
            for item in files:
                if wanted and item["name"] == wanted: return item["path"], item["name"]
            return files[0]["path"], files[0]["name"]
        return None, ""

    @staticmethod
    def _rev(path: Path | None) -> str:
        if path is None: return "missing"
        try:
            st = path.stat()
            if not path.is_file(): return "missing"
            return f"{path.name}:{int(st.st_size)}:{int(st.st_mtime_ns)}"
        except OSError: return "missing"

    # ------------------------------------------------------ 日志存储上限
    def _rotation_targets(self) -> dict[str, Path]:
        return {
            "app": self.logs_dir / "dreamav.log",
            "security": self.logs_dir / "security.log",
            "guard": self.logs_dir / "guard.jsonl",
            "ops": self.ops_dir / "audit.jsonl",
            "network": self.logs_dir / "network_control_audit.jsonl",
        }

    @staticmethod
    def _file_size(path: Path | None) -> int:
        if path is None:
            return 0
        try:
            return int(path.stat().st_size) if path.is_file() else 0
        except OSError:
            return 0

    @classmethod
    def _numeric_backups(cls, path: Path) -> list[Path]:
        """返回 path.1 / path.2 … 数字轮转备份，按编号升序。"""
        if path is None:
            return []
        try:
            parent, prefix = path.parent, path.name + "."
            candidates = list(parent.glob(path.name + ".*"))
        except OSError:
            return []
        found: list[tuple[int, Path]] = []
        for candidate in candidates:
            suffix = candidate.name[len(prefix):] if candidate.name.startswith(prefix) else ""
            if suffix.isdigit():
                found.append((int(suffix), candidate))
        found.sort(key=lambda item: item[0])
        return [item[1] for item in found]

    @staticmethod
    def _same_path(left: Path | str, right: Path | str) -> bool:
        try:
            return os.path.normcase(str(Path(left).resolve())) == os.path.normcase(str(Path(right).resolve()))
        except OSError:
            return os.path.normcase(str(left)) == os.path.normcase(str(right))

    @classmethod
    def _trim_file_tail(cls, path: Path | None, max_bytes: int, style: str = "lines") -> int:
        """把超大日志从文件头部裁掉，保留最新的完整行/完整安全事件块。"""
        if path is None or max_bytes <= 0:
            return 0
        size = cls._file_size(path)
        if size <= max_bytes:
            return 0
        keep = max(1024, int(max_bytes * 0.85))
        try:
            with path.open("rb") as handle:
                handle.seek(max(0, size - keep))
                data = handle.read()
        except OSError:
            return 0
        if len(data) >= size:
            data = b""
        if size > keep and data:
            newline = data.find(b"\n")
            data = data[newline + 1:] if newline >= 0 else b""
        if style == "security" and data:
            lines = data.splitlines(keepends=True)
            start = 0
            for index, line in enumerate(lines):
                if _SEC_SEP_RE.match(line.decode("utf-8", "replace").strip()):
                    start = index + 1
                    break
            else:
                marker = "【".encode("utf-8")
                for index, line in enumerate(lines):
                    if line.startswith(marker):
                        start = index
                        break
            data = b"".join(lines[start:])
        if not data:
            # 极长单行等罕见场景：至少保留末尾 keep 字节，避免把文件裁空。
            try:
                with path.open("rb") as handle:
                    handle.seek(max(0, size - keep))
                    data = handle.read()
            except OSError:
                return 0
        tmp = path.with_name(path.name + ".trimtmp")
        try:
            tmp.write_bytes(data)
            os.replace(tmp, path)
        except OSError:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            return 0
        return max(0, size - len(data))

    @classmethod
    def _unlink_counted(cls, path: Path | None) -> int:
        size = cls._file_size(path)
        if path is None or size <= 0 and not path.exists():
            return 0
        try:
            path.unlink(missing_ok=True)
            return size
        except OSError:
            return 0

    def _apply_file_limits(self, path: Path, active_bytes: int, backup_bytes: int,
                           style: str = "lines", keep_backups: int = 1) -> int:
        freed = self._trim_file_tail(path, active_bytes, style)
        for index, backup in enumerate(self._numeric_backups(path), 1):
            if index <= keep_backups:
                freed += self._trim_file_tail(backup, backup_bytes, style)
            else:
                freed += self._unlink_counted(backup)
        return freed

    def _apply_root_handler_limits(self, logger: Any, path: Path, active_bytes: int,
                                   backup_bytes: int) -> tuple[bool, int]:
        """在持锁状态下同步 RotatingFileHandler 上限并裁减现有文件。"""
        handled = False
        freed = 0
        for handler in list(getattr(logger, "handlers", []) or []):
            if not isinstance(handler, logging.handlers.RotatingFileHandler):
                continue
            try:
                if not self._same_path(handler.baseFilename, path):
                    continue
            except (OSError, AttributeError):
                continue
            handled = True
            handler.acquire()
            stream = getattr(handler, "stream", None)
            try:
                try:
                    handler.flush()
                except Exception:
                    pass
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
                    handler.stream = None
                freed += self._apply_file_limits(path, active_bytes, backup_bytes, "lines", 1)
                handler.maxBytes = max(64 * 1024, int(active_bytes))
                handler.backupCount = 1
                if getattr(handler, "stream", None) is None:
                    handler._open()
            except Exception:
                # 单个 handler 处理失败不能影响其余日志源的限额生效
                try:
                    if getattr(handler, "stream", None) is None:
                        handler._open()
                except Exception:
                    pass
            finally:
                handler.release()
        return handled, freed

    def _apply_owned_writer_limits(self, writer: Any, path: Path, active_bytes: int,
                                   backup_bytes: int, style: str, *, close_handle: bool = False,
                                   reset_size: bool = False) -> int:
        """对持有自身锁的写入器（Guard AuditLog / SecurityLog）安全应用新上限。"""
        freed = 0
        lock = getattr(writer, "_lock", None)
        ctx = lock if lock is not None and hasattr(lock, "__enter__") and hasattr(lock, "__exit__") else nullcontext()
        with ctx:
            if close_handle:
                handle = getattr(writer, "_handle", None)
                if handle is not None:
                    try:
                        handle.flush()
                    except Exception:
                        pass
                    try:
                        handle.close()
                    except Exception:
                        pass
                    writer._handle = None
            freed += self._apply_file_limits(path, active_bytes, backup_bytes, style, 1)
            try:
                writer.max_bytes = max(64 * 1024, int(active_bytes))
            except Exception:
                pass
            if reset_size:
                try:
                    writer._size = self._file_size(path)
                except Exception:
                    pass
            if hasattr(writer, "_existing_text"):
                try:
                    writer._existing_text = ""
                except Exception:
                    pass
        return freed

    def _load_limit_mb(self) -> int:
        try:
            raw = json.loads(self.settings_path.read_text(encoding="utf-8"))
            value = int(raw.get("max_total_mb"))
        except (OSError, ValueError, TypeError, AttributeError):
            return DEFAULT_LOG_LIMIT_MB
        return max(MIN_LOG_LIMIT_MB, min(MAX_LOG_LIMIT_MB, value))

    def _write_limit_mb(self, total_mb: int) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.settings_path.with_name(self.settings_path.name + ".tmp")
        payload = {"max_total_mb": int(total_mb), "updated_at": round(time.time(), 3)}
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.settings_path)

    def _usage_summary(self) -> dict[str, Any]:
        targets = self._rotation_targets()
        scan_paths = [item["path"] for item in self._scan_files()]
        total = 0
        sources: list[dict[str, Any]] = []
        for key, label, _desc, _fmt, _budget in SOURCE_SPECS:
            if key == "scan":
                paths = scan_paths
            else:
                path = targets.get(key)
                paths = ([path] + self._numeric_backups(path)) if path is not None else []
            size = sum(self._file_size(item) for item in paths)
            total += size
            sources.append({"key": key, "label": label, "bytes": int(size),
                            "files": sum(1 for item in paths if self._file_size(item) > 0)})
        return {"total_bytes": int(total), "total_mb": round(total / 1048576.0, 2), "sources": sources}

    def get_settings(self) -> dict[str, Any]:
        limit_mb = self._load_limit_mb()
        usage = self._usage_summary()
        return {"ok": True, "max_total_mb": limit_mb, "limit_bytes": limit_mb * 1024 * 1024,
                "default_mb": DEFAULT_LOG_LIMIT_MB, "min_mb": MIN_LOG_LIMIT_MB,
                "max_mb": MAX_LOG_LIMIT_MB, "presets_mb": list(LOG_LIMIT_PRESETS_MB),
                "usage": usage}

    def _enforce_storage(self, total_mb: int, *, logger: Any = None, guard_audit: Any = None,
                         security_log: Any = None, save: bool = False) -> dict[str, Any]:
        total_bytes = int(total_mb) * 1024 * 1024
        before = self._usage_summary()["total_bytes"]
        targets = self._rotation_targets()
        budgets: dict[str, tuple[int, int]] = {}
        for key in ("app", "security", "guard", "ops", "network"):
            share = int(total_bytes * _LOG_BUDGET_SHARES[key])
            active = max(64 * 1024, share // 2)
            backup = max(64 * 1024, share - active)
            budgets[key] = (active, backup)
        scan_budget = max(64 * 1024, total_bytes - sum(a + b for a, b in budgets.values()))

        root_applied, _ = (False, 0)
        if logger is not None:
            root_applied, _ = self._apply_root_handler_limits(
                logger, targets["app"], budgets["app"][0], budgets["app"][1])
        if guard_audit is not None and getattr(guard_audit, "path", None) is not None:
            if self._same_path(guard_audit.path, targets["guard"]):
                self._apply_owned_writer_limits(
                    guard_audit, targets["guard"], budgets["guard"][0], budgets["guard"][1],
                    "lines", close_handle=True, reset_size=True)
        if security_log is not None and getattr(security_log, "path", None) is not None:
            if self._same_path(security_log.path, targets["security"]):
                self._apply_owned_writer_limits(
                    security_log, targets["security"], budgets["security"][0], budgets["security"][1],
                    "security")
        for key, style in (("app", "lines"), ("security", "security"), ("guard", "lines"),
                           ("ops", "lines"), ("network", "lines")):
            self._apply_file_limits(targets[key], budgets[key][0], budgets[key][1], style, 1)

        # 扫描日志批次按时间从新到旧保留，总大小不超过扫描预算。
        kept = 0
        for index, item in enumerate(self._scan_files()):
            path = item["path"]
            if index == 0:
                self._trim_file_tail(path, scan_budget, "lines")
            size = self._file_size(path)
            if kept + size <= scan_budget:
                kept += size
            else:
                self._unlink_counted(path)

        # 兜底：最小单文件额度或外部残留导致总量仍超限时，先删除最旧备份/扫描批次，
        # 再裁减体积最大的活动日志尾部。
        usage = self._usage_summary()
        if usage["total_bytes"] > total_bytes:
            removable: list[tuple[float, Path]] = []
            for path in targets.values():
                for backup in self._numeric_backups(path):
                    try:
                        removable.append((backup.stat().st_mtime, backup))
                    except OSError:
                        pass
            for item in self._scan_files()[1:]:
                removable.append((item["mtime"], item["path"]))
            removable.sort(key=lambda pair: pair[0])
            for _mtime, path in removable:
                if usage["total_bytes"] <= total_bytes:
                    break
                removed = self._unlink_counted(path)
                if removed:
                    usage["total_bytes"] -= removed
            if usage["total_bytes"] > total_bytes:
                actives = sorted(((self._file_size(path), key, path) for key, path in targets.items()),
                                 reverse=True)
                for size, key, path in actives:
                    if usage["total_bytes"] <= total_bytes:
                        break
                    excess = usage["total_bytes"] - total_bytes
                    new_cap = max(64 * 1024, size - excess)
                    if new_cap >= size:
                        continue
                    style = "security" if key == "security" else "lines"
                    if key == "app" and root_applied and logger is not None:
                        # 通过关闭/重新打开流在 handler 锁内裁减
                        for handler in list(getattr(logger, "handlers", []) or []):
                            if not isinstance(handler, logging.handlers.RotatingFileHandler):
                                continue
                            try:
                                if not self._same_path(handler.baseFilename, path):
                                    continue
                            except (OSError, AttributeError):
                                continue
                            stream = getattr(handler, "stream", None)
                            handler.acquire()
                            try:
                                try:
                                    handler.flush()
                                except Exception:
                                    pass
                                if stream is not None:
                                    try:
                                        stream.close()
                                    except Exception:
                                        pass
                                    handler.stream = None
                                self._trim_file_tail(path, new_cap, style)
                                if getattr(handler, "stream", None) is None:
                                    handler._open()
                            except Exception:
                                pass
                            finally:
                                handler.release()
                    else:
                        self._trim_file_tail(path, new_cap, style)
                    usage["total_bytes"] -= max(0, size - self._file_size(path))

        if save:
            self._write_limit_mb(total_mb)
        result = self.get_settings()
        result["freed"] = max(0, before - result["usage"]["total_bytes"])
        return result

    def apply_saved_settings(self, *, logger: Any = None, guard_audit: Any = None,
                             security_log: Any = None) -> dict[str, Any]:
        return self._enforce_storage(self._load_limit_mb(), logger=logger, guard_audit=guard_audit,
                                     security_log=security_log, save=False)

    def set_settings(self, max_total_mb: Any = 100, *, logger: Any = None, guard_audit: Any = None,
                     security_log: Any = None) -> dict[str, Any]:
        if isinstance(max_total_mb, bool):
            return {"ok": False, "error": f"日志大小上限需为 {MIN_LOG_LIMIT_MB}–{MAX_LOG_LIMIT_MB} MB 的整数"}
        try:
            raw = float(str(max_total_mb).strip())
        except (TypeError, ValueError):
            return {"ok": False, "error": f"日志大小上限需为 {MIN_LOG_LIMIT_MB}–{MAX_LOG_LIMIT_MB} MB 的整数"}
        if raw != raw or raw in (float("inf"), float("-inf")):
            return {"ok": False, "error": f"日志大小上限需为 {MIN_LOG_LIMIT_MB}–{MAX_LOG_LIMIT_MB} MB 的整数"}
        if raw < MIN_LOG_LIMIT_MB or raw > MAX_LOG_LIMIT_MB:
            return {"ok": False, "error": f"日志大小上限需在 {MIN_LOG_LIMIT_MB}–{MAX_LOG_LIMIT_MB} MB 之间"}
        total_mb = int(round(raw))
        try:
            result = self._enforce_storage(total_mb, logger=logger, guard_audit=guard_audit,
                                           security_log=security_log, save=True)
        except OSError as exc:
            return {"ok": False, "error": f"保存日志大小设置失败：{exc}"}
        return result

    def _source_entries(self, scan_file: str = "") -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
        scan_files = self._scan_files()
        selected = scan_file if any(item["name"] == scan_file for item in scan_files) else (scan_files[0]["name"] if scan_files else "")
        sources: list[dict[str, Any]] = []
        for key, label, desc, fmt, _ in SOURCE_SPECS:
            if key == "scan":
                item = next((entry for entry in scan_files if entry["name"] == selected), None)
                exists, size, mtime = bool(item), item["size"] if item else 0, item["mtime"] if item else 0.0
                path, detail = str(item["path"]) if item else "", (f"{len(scan_files)} 份批次" if scan_files else "暂无扫描日志")
            else:
                path_obj, _ = self._resolve_path(key, "", scan_files)
                exists = bool(path_obj is not None and path_obj.is_file())
                size, mtime, path = 0, 0.0, str(path_obj or "")
                if exists and path_obj is not None:
                    try:
                        st = path_obj.stat()
                        size, mtime = int(st.st_size), float(st.st_mtime)
                    except OSError: exists = False
                detail = "已清空" if exists and size == 0 else ("暂无日志" if not exists else "")
            sources.append({"key": key, "label": label, "description": desc, "format": fmt,
                            "available": bool(exists and size > 0), "exists": exists,
                            "size": size, "mtime": mtime, "path": path, "detail": detail})
        public_scans = [{"name": item["name"], "label": item["label"], "size": item["size"],
                         "mtime": item["mtime"]} for item in scan_files]
        return sources, public_scans, selected

    def _read_tail(self, path: Path | None, lines: int, bytes_per_line: int) -> tuple[str, int, float, bool, bool]:
        if path is None: return "", 0, 0.0, False, False
        try:
            if not path.is_file(): return "", 0, 0.0, False, False
            st = path.stat()
        except OSError: return "", 0, 0.0, False, False
        size, mtime = int(st.st_size), float(st.st_mtime)
        if size <= 0: return "", size, mtime, False, True
        budget = min(MAX_READ_BYTES, max(256 * 1024, int(lines) * max(256, bytes_per_line)))
        offset = max(0, size - budget)
        try:
            with path.open("rb") as handle:
                if offset: handle.seek(offset)
                data = handle.read()
        except OSError: return "", size, mtime, False, True
        truncated = offset > 0
        if truncated:
            newline = data.find(b"\n")
            if newline >= 0: data = data[newline + 1:]
        text = data.decode("utf-8", "replace").lstrip("\ufeff")
        return text, size, mtime, truncated, True

    def query(self, source: str = "security", lines: int = 500, query: str = "", level: str = "",
              category: str = "", since: float = 0.0, before: float = 0.0, scan_file: str = "",
              rev: str = "") -> dict[str, Any]:
        key = self.validate_source(source)
        if not key: return {"ok": False, "error": "未知的日志来源"}
        _, label, _, fmt, budget_line = _SOURCE_BY_KEY[key]
        limit = _clamp_int(lines, MIN_LINES, MAX_LINES, 500)
        tokens = _tokenize(query)
        scan_files = self._scan_files()
        path, selected = self._resolve_path(key, scan_file, scan_files)
        sources, public_scans, _ = self._source_entries(selected)
        current_rev = self._rev(path)
        base_payload = {"ok": True, "source": key, "label": label, "path": str(path or ""),
                        "format": fmt, "scan_file": selected, "scan_files": public_scans,
                        "sources": sources, "tokens": tokens, "rev": current_rev,
                        "engine": "python"}
        if rev and rev == current_rev:
            return {**base_payload, "records": [], "categories": [], "changed": False,
                    "stats": {"unchanged": True}}
        since_f, before_f = max(0.0, _to_float(since)), max(0.0, _to_float(before))
        rust_result = _rust_query_jsonl(path, fmt, limit, budget_line, query, level, category,
                                        since_f, before_f)
        if rust_result is not None:
            return {**base_payload, "engine": "rust", "records": rust_result["records"],
                    "categories": rust_result["categories"], "changed": True,
                    "stats": rust_result["stats"]}
        text, size, mtime, truncated_bytes, _ = self._read_tail(path, limit, budget_line)
        parsed, parse_errors = _parse_dispatch(fmt, text, truncated_bytes) if text else ([], 0)
        truncated = bool(truncated_bytes)
        if len(parsed) > limit:
            parsed = parsed[-limit:]
            truncated = True
        records = _finalize_records(parsed)
        base: list[dict[str, Any]] = []
        for rec in records:
            rec_ts = rec["ts"]
            if since_f > 0 and (rec_ts <= 0 or rec_ts < since_f): continue
            if before_f > 0 and (rec_ts <= 0 or rec_ts > before_f): continue
            if tokens and not all(tok in _haystack(rec) for tok in tokens): continue
            base.append(rec)
        cat_counts = Counter(rec["category"] or "其他" for rec in base)
        categories = [{"key": name, "label": name, "count": int(count)}
                      for name, count in sorted(cat_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:40]]
        category_filter = str(category or "").strip()
        cat_applied = [rec for rec in base if not category_filter or rec["category"] == category_filter]
        by_level = {name: 0 for name in LEVELS}
        for rec in cat_applied: by_level[rec["level"]] = by_level.get(rec["level"], 0) + 1
        level_filter = str(level or "").strip().lower()
        if level_filter and level_filter not in LEVELS: level_filter = ""
        if level_filter == "error":
            matched = [rec for rec in cat_applied if rec["level"] in ("critical", "error")]
        elif level_filter:
            matched = [rec for rec in cat_applied if rec["level"] == level_filter]
        else:
            matched = list(cat_applied)
        stats = {"loaded": len(records), "base": len(base), "matched": len(matched),
                 "returned": len(matched), "by_level": by_level, "truncated": truncated,
                 "parse_errors": int(parse_errors), "size": int(size), "mtime": float(mtime),
                 "max_lines": limit}
        return {**base_payload, "records": matched, "categories": categories,
                "changed": True, "stats": stats}

    @staticmethod
    def _filter_summary(limit: int, query: str, level: str, category: str,
                        since: float, before: float, scan_file: str) -> str:
        parts = [f"最近 {limit} 条"]
        if str(query or "").strip(): parts.append(f"关键词={str(query).strip()[:120]}")
        if level: parts.append(f"级别={LEVEL_LABELS.get(level, level)}")
        if category: parts.append(f"分类={category}")
        if since > 0: parts.append(f"起始={_fmt_ts(since)}")
        if before > 0: parts.append(f"结束={_fmt_ts(before)}")
        if scan_file: parts.append(f"批次={scan_file}")
        return "；".join(parts)

    @staticmethod
    def _csv_safe(value: Any) -> str:
        text = _field_value(value)
        return "'" + text if text and text[0] in "=+-@\t\r" else text

    @staticmethod
    def _export_stamp() -> str:
        return time.strftime("%Y%m%d_%H%M%S") + f"_{int((time.time() % 1) * 1000):03d}"

    @staticmethod
    def _unique_export_path(folder: Path, stem: str, suffix: str) -> Path:
        target = folder / f"{stem}.{suffix}"
        counter = 1
        while target.exists():
            target = folder / f"{stem}_{counter}.{suffix}"
            counter += 1
        return target

    @staticmethod
    def _atomic_write_bytes(target: Path, data: bytes) -> None:
        tmp = target.with_name(f"{target.name}.{os.getpid()}.{time.time_ns()}.tmp")
        try:
            tmp.write_bytes(data)
            os.replace(tmp, target)
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    @staticmethod
    def _csv_header() -> list[str]:
        return ["time", "level", "category", "title", "detail", "process", "pid",
                "path", "rule", "action", "verdict", "fields", "raw"]

    def _csv_row(self, rec: dict[str, Any]) -> list[Any]:
        return [self._csv_safe(rec.get("time")), self._csv_safe(rec.get("level")),
                self._csv_safe(rec.get("category")), self._csv_safe(rec.get("title")),
                self._csv_safe(rec.get("detail")), self._csv_safe(rec.get("process")),
                rec.get("pid") or 0, self._csv_safe(rec.get("path")),
                self._csv_safe(rec.get("rule")), self._csv_safe(rec.get("action")),
                self._csv_safe(rec.get("verdict")),
                self._csv_safe(json.dumps(rec.get("fields") or {}, ensure_ascii=False)),
                self._csv_safe(rec.get("raw"))]

    def _render_csv(self, records: list[dict[str, Any]], *,
                    include_source: bool = False) -> bytes:
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        header = self._csv_header()
        writer.writerow((["source", "source_label"] if include_source else []) + header)
        for rec in records:
            row = self._csv_row(rec)
            if include_source:
                row = [self._csv_safe(rec.get("source")), self._csv_safe(rec.get("source_label"))] + row
            writer.writerow(row)
        return buffer.getvalue().encode("utf-8-sig")

    def _render_txt(self, *, title: str, key: str, label: str, path: str,
                    generated: str, summary: str, records: list[dict[str, Any]]) -> bytes:
        lines_out = [title, f"来源：{label}（{key}）", f"文件：{path or '（无）'}",
                     f"导出时间：{generated}", f"筛选：{summary}", f"条数：{len(records)}",
                     "=" * 72, ""]
        for rec in records:
            lines_out.append(rec.get("raw") or f"[{rec.get('time')}] [{rec.get('level')}] {rec.get('title')}")
            lines_out.append("")
        return "\n".join(lines_out).encode("utf-8-sig")

    def _render_html(self, *, title: str, key: str, label: str, path: str,
                     generated: str, summary: str, records: list[dict[str, Any]],
                     include_source: bool = False) -> bytes:
        html_doc = [
            "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">",
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
            f"<title>{_html_escape(label)} {_html_escape(title)}</title><style>",
            "body{font-family:'Segoe UI',system-ui,sans-serif;margin:24px;color:#1f2937;background:#f8fafc}",
            "h1{font-size:20px;margin:0 0 4px}p{color:#64748b;font-size:13px;margin:2px 0}",
            "table{border-collapse:collapse;width:100%;margin-top:14px;font-size:12.5px;background:#fff}",
            "th,td{border:1px solid #e2e8f0;padding:6px 8px;text-align:left;vertical-align:top}",
            "th{background:#f1f5f9;position:sticky;top:0}",
            "tr:hover td{background:#f8fafc}",
            ".lv-error{color:#b91c1c;font-weight:600}.lv-warning{color:#b54708;font-weight:600}",
            ".lv-info{color:#2563eb}.lv-debug{color:#64748b}",
            "</style></head><body>",
            f"<h1>{_html_escape(title)}</h1>",
            f"<p>来源：{_html_escape(label)}（{_html_escape(key)}） · 文件：{_html_escape(path or '（无）')}</p>",
            f"<p>导出时间：{_html_escape(generated)}</p>",
            f"<p>筛选：{_html_escape(summary)} · 共 {len(records)} 条</p>",
        ]
        src_head = "<th>来源</th>" if include_source else ""
        html_doc.append(
            "<table><thead><tr>" + src_head +
            "<th>时间</th><th>级别</th><th>分类</th><th>事件</th><th>详情</th></tr></thead><tbody>"
        )
        level_css_map = {"critical": "lv-error", "error": "lv-error",
                         "warn": "lv-warning", "warning": "lv-warning",
                         "info": "lv-info", "debug": "lv-debug"}
        for rec in records:
            level_text = str(rec.get("level") or "").lower()
            css = level_css_map.get(level_text, "")
            detail = str(rec.get("detail") or "")
            if len(detail) > 400:
                detail = detail[:400] + "…"
            src_cell = (f"<td>{_html_escape(str(rec.get('source_label') or rec.get('source') or ''))}</td>"
                        if include_source else "")
            html_doc.append(
                "<tr>" + src_cell +
                f"<td>{_html_escape(str(rec.get('time') or ''))}</td>"
                f"<td class=\"{css}\">{_html_escape(str(rec.get('level') or ''))}</td>"
                f"<td>{_html_escape(str(rec.get('category') or ''))}</td>"
                f"<td>{_html_escape(str(rec.get('title') or ''))}</td>"
                f"<td style=\"max-width:520px;white-space:pre-wrap;word-break:break-all\">{_html_escape(detail)}</td>"
                "</tr>"
            )
        html_doc.append("</tbody></table></body></html>")
        return "\n".join(html_doc).encode("utf-8")

    def _single_doc(self, *, key: str, label: str, path: str, generated: str,
                    filter_info: dict[str, Any], stats: dict[str, Any],
                    records: list[dict[str, Any]]) -> dict[str, Any]:
        return {"generated_at": generated, "source": key, "label": label,
                "path": path or "", "filter": filter_info,
                "stats": stats or {}, "records": records}

    @staticmethod
    def _level_counts(records: list[dict[str, Any]]) -> dict[str, int]:
        counts = {name: 0 for name in LEVELS}
        for rec in records:
            level = str(rec.get("level") or "info")
            counts[level] = counts.get(level, 0) + 1
        return counts

    @staticmethod
    def _parse_batch_sources(sources: Any) -> tuple[list[str], str]:
        if sources is None:
            return [], ""
        if isinstance(sources, str):
            raw_items: list[Any] = re.split(r"[,，;\s]+", sources.strip())
        elif isinstance(sources, (list, tuple, set)):
            raw_items = list(sources)
        else:
            return [], "日志来源参数格式不正确"
        ordered: list[str] = []
        for raw in raw_items:
            key = str(raw or "").strip().lower()
            if key and key not in ordered:
                ordered.append(key)
        return ordered, ""

    @staticmethod
    def _coerce_bool(value: Any, default: bool = False) -> bool:
        if isinstance(value, bool):
            return value
        if value is None:
            return default
        if isinstance(value, (int, float)):
            return bool(value)
        text = str(value).strip().lower()
        if text in ("1", "true", "yes", "on", "merge", "merged"):
            return True
        if text in ("0", "false", "no", "off", ""):
            return False
        return default

    def _export_history_path(self) -> Path:
        return self.reports_dir / "log_exports" / "export_history.json"

    def _append_export_history(self, entry: dict[str, Any]) -> None:
        try:
            path = self._export_history_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            items: list[dict[str, Any]] = []
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("items"), list):
                    items = [item for item in raw["items"] if isinstance(item, dict)]
                elif isinstance(raw, list):
                    items = [item for item in raw if isinstance(item, dict)]
            except (OSError, ValueError, TypeError):
                items = []
            items.insert(0, entry)
            kept: list[dict[str, Any]] = []
            seen: set[str] = set()
            for item in items:
                target = str(item.get("path") or "")
                if not target or target in seen:
                    continue
                seen.add(target)
                kept.append(item)
                if len(kept) >= 30:
                    break
            tmp = path.with_name(f"{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
            try:
                tmp.write_text(json.dumps({"version": 1, "items": kept}, ensure_ascii=False, indent=2),
                               encoding="utf-8")
                os.replace(tmp, path)
            finally:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
        except Exception:  # noqa: BLE001 - 导出记录属于辅助信息，失败不能影响导出文件本身
            pass

    def export_history(self, limit: Any = 12) -> dict[str, Any]:
        """返回最近的单条/批量导出记录，仅暴露仍位于导出目录内的文件。"""
        folder = self.reports_dir / "log_exports"
        limit_value = _clamp_int(limit, 1, 30, 12)
        items: list[dict[str, Any]] = []
        try:
            raw = json.loads(self._export_history_path().read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("items"), list):
                source_items = raw["items"]
            elif isinstance(raw, list):
                source_items = raw
            else:
                source_items = []
        except (OSError, ValueError, TypeError):
            source_items = []
        try:
            folder_resolved = folder.resolve()
        except OSError:
            folder_resolved = folder
        for item in source_items:
            if not isinstance(item, dict):
                continue
            try:
                raw_path = Path(str(item.get("path") or ""))
                resolved = raw_path.resolve()
                resolved.relative_to(folder_resolved)
            except (OSError, ValueError):
                continue
            sources: list[dict[str, Any]] = []
            for source in item.get("sources") if isinstance(item.get("sources"), list) else []:
                if not isinstance(source, dict):
                    continue
                sources.append({"key": str(source.get("key") or ""),
                                "label": str(source.get("label") or ""),
                                "count": _clamp_int(source.get("count"), 0, MAX_LINES * 10, 0)})
            try:
                bytes_value = max(0, int(item.get("bytes") or 0))
            except (TypeError, ValueError):
                bytes_value = 0
            items.append({
                "kind": str(item.get("kind") or "single"),
                "source": str(item.get("source") or ""),
                "label": str(item.get("label") or ""),
                "format": str(item.get("format") or ""),
                "mode": str(item.get("mode") or ""),
                "count": _clamp_int(item.get("count"), 0, MAX_LINES * 10, 0),
                "bytes": bytes_value,
                "sha256": str(item.get("sha256") or ""),
                "generated_at": str(item.get("generated_at") or ""),
                "filter": str(item.get("filter") or ""),
                "path": str(raw_path),
                "name": resolved.name,
                "exists": bool(resolved.is_file()),
                "sources": sources,
            })
            if len(items) >= limit_value:
                break
        return {"ok": True, "items": items, "folder": str(folder)}

    @staticmethod
    def _normalize_record_ids(value: Any) -> list[str]:
        """把 record_ids（列表或逗号分隔字符串）整理成去重后的记录 ID 列表。"""
        if value is None:
            return []
        if isinstance(value, str):
            parts: list[Any] = value.replace("\n", ",").split(",")
        elif isinstance(value, (list, tuple, set)):
            parts = list(value)
        else:
            return []
        out: list[str] = []
        for part in parts:
            key = str(part or "").strip()[:160]
            if key and key not in out:
                out.append(key)
            if len(out) >= 5000:
                break
        return out

    def export(self, source: str = "security", lines: int = 500, query: str = "", level: str = "",
               category: str = "", since: float = 0.0, before: float = 0.0, scan_file: str = "",
               fmt: str = "txt", directory: str = "", record_id: str = "",
               record_ids: Any = None) -> dict[str, Any]:
        key = self.validate_source(source)
        if not key: return {"ok": False, "error": "未知的日志来源"}
        fmt_value = str(fmt or "txt").strip().lower()
        if fmt_value not in EXPORT_FORMATS: return {"ok": False, "error": "不支持的导出格式"}
        limit = _clamp_int(lines, MIN_LINES, MAX_LINES, 500)
        payload = self.query(key, lines=limit, query=query, level=level, category=category,
                             since=since, before=before, scan_file=scan_file, rev="")
        if not payload.get("ok"): return payload
        records = payload.get("records") or []
        record_key = str(record_id or "").strip()[:160]
        wanted = self._normalize_record_ids(record_ids)
        if record_key and record_key not in wanted:
            wanted.insert(0, record_key)
        if wanted:
            wanted_set = set(wanted)
            records = [rec for rec in records if str(rec.get("id") or "") in wanted_set]
            if not records:
                return {"ok": False, "error": "未找到指定的日志记录（可能已被轮转或清空），请刷新列表后重试"}
        single = len(wanted) == 1
        label = str(payload.get("label") or key)
        selected = str(payload.get("scan_file") or "")
        stamp = self._export_stamp()
        raw_dir = str(directory or "").strip()
        if raw_dir:
            folder = Path(raw_dir)
            if not folder.is_dir():
                return {"ok": False, "error": "目标目录不存在，请重新选择"}
        else:
            folder = self.reports_dir / "log_exports"
        folder.mkdir(parents=True, exist_ok=True)
        if single:
            stem = f"log_{key}_one_{stamp}"
        elif wanted:
            stem = f"log_{key}_selected_{stamp}"
        else:
            stem = f"log_{key}_{stamp}"
        target = self._unique_export_path(folder, stem, fmt_value)
        since_f, before_f = max(0.0, _to_float(since)), max(0.0, _to_float(before))
        level_f = str(level or "").strip().lower()
        if single:
            summary = f"单条记录 id={wanted[0]}"
        elif wanted:
            summary = f"所选 {len(records)} 条（批量导出）"
        else:
            summary = self._filter_summary(limit, query, level_f, category, since_f, before_f, selected)
        generated = _fmt_ts(time.time())
        filter_info = {"lines": limit, "query": str(query or "")[:MAX_QUERY_CHARS], "level": level_f,
                       "category": str(category or ""), "since": since_f, "before": before_f,
                       "scan_file": selected, "record_id": record_key if single else "",
                       "record_ids": wanted}
        if fmt_value == "txt":
            data = self._render_txt(title="DreamAV 日志导出", key=key, label=label,
                                    path=str(payload.get("path") or ""), generated=generated,
                                    summary=summary, records=records)
        elif fmt_value == "json":
            doc = self._single_doc(key=key, label=label, path=str(payload.get("path") or ""),
                                   generated=generated, filter_info=filter_info,
                                   stats=payload.get("stats") or {}, records=records)
            data = json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8")
        elif fmt_value == "html":
            data = self._render_html(title="DreamAV 日志导出", key=key, label=label,
                                     path=str(payload.get("path") or ""), generated=generated,
                                     summary=summary, records=records)
        else:
            data = self._render_csv(records)
        self._atomic_write_bytes(target, data)
        digest = hashlib.sha256(data).hexdigest()
        result = {"ok": True, "path": str(target), "count": len(records), "format": fmt_value,
                  "source": key, "label": label, "bytes": len(data), "sha256": digest,
                  "generated_at": generated, "filter": summary}
        self._append_export_history({
            "kind": "single", "source": key, "label": label, "format": fmt_value, "mode": "single",
            "count": len(records), "bytes": len(data), "sha256": digest,
            "generated_at": generated, "filter": summary, "path": str(target),
            "sources": [{"key": key, "label": label, "count": len(records)}],
        })
        return result

    def export_batch(self, sources: Any = None, lines: int = 500, query: str = "",
                     level: str = "", category: str = "", since: float = 0.0, before: float = 0.0,
                     scan_file: str = "", fmt: str = "txt", merged: Any = False) -> dict[str, Any]:
        """按来源批量导出日志：默认打成 ZIP（每个来源独立文件 + manifest），也可合并为单文件。"""
        keys, parse_error = self._parse_batch_sources(sources)
        if parse_error: return {"ok": False, "error": parse_error}
        if not keys: return {"ok": False, "error": "请至少选择一个日志来源"}
        unknown = [key for key in keys if key not in _SOURCE_BY_KEY]
        if unknown:
            return {"ok": False, "error": f"包含未知的日志来源：{'、'.join(unknown)}"}
        fmt_value = str(fmt or "txt").strip().lower()
        if fmt_value not in EXPORT_FORMATS: return {"ok": False, "error": "不支持的导出格式"}
        merge_value = self._coerce_bool(merged, False)
        limit = _clamp_int(lines, MIN_LINES, MAX_LINES, 500)
        since_f, before_f = max(0.0, _to_float(since)), max(0.0, _to_float(before))
        level_f = str(level or "").strip().lower()
        if level_f and level_f not in LEVELS: level_f = ""

        entries: list[dict[str, Any]] = []
        total = 0
        for key in keys:
            _, label, _, _, _ = _SOURCE_BY_KEY[key]
            payload = self.query(key, lines=limit, query=query, level=level_f, category=category,
                                 since=since, before=before,
                                 scan_file=(scan_file if key == "scan" else ""), rev="")
            if not payload.get("ok"):
                return {"ok": False, "error": f"读取{label}失败：{payload.get('error') or '未知错误'}"}
            records = payload.get("records") or []
            total += len(records)
            entry_scan = str(payload.get("scan_file") or "")
            entries.append({
                "key": key, "label": label, "payload": payload, "records": records,
                "count": len(records), "scan_file": entry_scan,
                "summary": self._filter_summary(limit, query, level_f, category,
                                                since_f, before_f, entry_scan),
            })
        if total <= 0:
            return {"ok": False, "error": "所选来源在当前筛选条件下没有可导出的日志"}

        scan_selected = next((entry["scan_file"] for entry in entries if entry["key"] == "scan"), "")
        summary = self._filter_summary(limit, query, level_f, category, since_f, before_f, scan_selected)
        filter_info = {"lines": limit, "query": str(query or "")[:MAX_QUERY_CHARS], "level": level_f,
                       "category": str(category or ""), "since": since_f, "before": before_f,
                       "scan_file": scan_selected}
        generated = _fmt_ts(time.time())
        stamp = self._export_stamp()
        folder = self.reports_dir / "log_exports"
        folder.mkdir(parents=True, exist_ok=True)
        source_infos: list[dict[str, Any]] = []
        if merge_value:
            target = self._unique_export_path(folder, f"log_batch_{stamp}", fmt_value)
            merged_records: list[dict[str, Any]] = []
            for entry in entries:
                for rec in entry["records"]:
                    tagged = dict(rec)
                    tagged["source"] = entry["key"]
                    tagged["source_label"] = entry["label"]
                    merged_records.append(tagged)
            if fmt_value == "txt":
                lines_out = ["DreamAV 日志批量导出", f"导出时间：{generated}",
                             f"筛选：{summary}", f"来源数：{len(entries)}",
                             f"总条数：{total}", "=" * 72, ""]
                for entry in entries:
                    lines_out.append(f"######## {entry['label']}（{entry['key']}） · {entry['count']} 条 ########")
                    lines_out.append("")
                    for rec in entry["records"]:
                        lines_out.append(rec.get("raw") or f"[{rec.get('time')}] [{rec.get('level')}] {rec.get('title')}")
                        lines_out.append("")
                data = "\n".join(lines_out).encode("utf-8-sig")
                for entry in entries:
                    raw = self._render_txt(title="DreamAV 日志导出", key=entry["key"], label=entry["label"],
                                           path=str(entry["payload"].get("path") or ""),
                                           generated=generated, summary=entry["summary"],
                                           records=entry["records"])
                    source_infos.append({"key": entry["key"], "label": entry["label"],
                                         "count": entry["count"], "bytes": len(raw),
                                         "sha256": hashlib.sha256(raw).hexdigest(), "file": ""})
            elif fmt_value == "json":
                doc = {
                    "generated_at": generated, "batch": True, "merged": True,
                    "filter": filter_info, "filter_summary": summary,
                    "totals": {"sources": len(entries), "records": total,
                               "by_level": self._level_counts(merged_records),
                               "by_source": [{"key": entry["key"], "label": entry["label"],
                                              "count": entry["count"]} for entry in entries]},
                    "sources": [{
                        "source": entry["key"], "label": entry["label"],
                        "path": entry["payload"].get("path") or "",
                        "scan_file": entry["scan_file"], "count": entry["count"],
                        "stats": entry["payload"].get("stats") or {},
                        "records": [dict(rec, source=entry["key"], source_label=entry["label"])
                                    for rec in entry["records"]],
                    } for entry in entries],
                }
                data = json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8")
                for entry in entries:
                    raw = json.dumps(self._single_doc(
                        key=entry["key"], label=entry["label"],
                        path=str(entry["payload"].get("path") or ""), generated=generated,
                        filter_info=filter_info, stats=entry["payload"].get("stats") or {},
                        records=entry["records"]), ensure_ascii=False, indent=2).encode("utf-8")
                    source_infos.append({"key": entry["key"], "label": entry["label"],
                                         "count": entry["count"], "bytes": len(raw),
                                         "sha256": hashlib.sha256(raw).hexdigest(), "file": ""})
            elif fmt_value == "html":
                data = self._render_html(title="DreamAV 日志批量导出", key="batch", label="批量导出",
                                         path="", generated=generated, summary=summary,
                                         records=merged_records, include_source=True)
                for entry in entries:
                    raw = self._render_html(title="DreamAV 日志导出", key=entry["key"],
                                            label=entry["label"],
                                            path=str(entry["payload"].get("path") or ""),
                                            generated=generated, summary=entry["summary"],
                                            records=entry["records"])
                    source_infos.append({"key": entry["key"], "label": entry["label"],
                                         "count": entry["count"], "bytes": len(raw),
                                         "sha256": hashlib.sha256(raw).hexdigest(), "file": ""})
            else:
                data = self._render_csv(merged_records, include_source=True)
                for entry in entries:
                    raw = self._render_csv(entry["records"])
                    source_infos.append({"key": entry["key"], "label": entry["label"],
                                         "count": entry["count"], "bytes": len(raw),
                                         "sha256": hashlib.sha256(raw).hexdigest(), "file": ""})
            self._atomic_write_bytes(target, data)
            mode = "merged"
        else:
            target = self._unique_export_path(folder, f"log_batch_{stamp}", "zip")
            tmp = target.with_name(f"{target.name}.{os.getpid()}.{time.time_ns()}.tmp")
            members: list[dict[str, Any]] = []
            try:
                with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
                    for index, entry in enumerate(entries, 1):
                        file_name = f"{index:02d}_{entry['key']}.{fmt_value}"
                        if fmt_value == "txt":
                            raw = self._render_txt(title="DreamAV 日志导出", key=entry["key"],
                                                   label=entry["label"],
                                                   path=str(entry["payload"].get("path") or ""),
                                                   generated=generated, summary=entry["summary"],
                                                   records=entry["records"])
                        elif fmt_value == "json":
                            raw = json.dumps(self._single_doc(
                                key=entry["key"], label=entry["label"],
                                path=str(entry["payload"].get("path") or ""), generated=generated,
                                filter_info={"lines": limit, "query": str(query or "")[:MAX_QUERY_CHARS],
                                             "level": level_f, "category": str(category or ""),
                                             "since": since_f, "before": before_f,
                                             "scan_file": entry["scan_file"]},
                                stats=entry["payload"].get("stats") or {},
                                records=entry["records"]), ensure_ascii=False, indent=2).encode("utf-8")
                        elif fmt_value == "html":
                            raw = self._render_html(title="DreamAV 日志导出", key=entry["key"],
                                                    label=entry["label"],
                                                    path=str(entry["payload"].get("path") or ""),
                                                    generated=generated, summary=entry["summary"],
                                                    records=entry["records"])
                        else:
                            raw = self._render_csv(entry["records"])
                        archive.writestr(file_name, raw)
                        digest = hashlib.sha256(raw).hexdigest()
                        member = {"key": entry["key"], "label": entry["label"], "file": file_name,
                                  "count": entry["count"], "bytes": len(raw), "sha256": digest,
                                  "scan_file": entry["scan_file"],
                                  "stats": entry["payload"].get("stats") or {}}
                        members.append(member)
                        source_infos.append({"key": entry["key"], "label": entry["label"],
                                             "count": entry["count"], "bytes": len(raw),
                                             "sha256": digest, "file": file_name})
                    manifest = {
                        "generated_at": generated, "format": fmt_value, "merged": False,
                        "filter": filter_info, "filter_summary": summary,
                        "totals": {"sources": len(entries), "records": total,
                                   "bytes": sum(item["bytes"] for item in members),
                                   "by_level": self._level_counts(
                                       [rec for entry in entries for rec in entry["records"]])},
                        "entries": members,
                    }
                    archive.writestr("manifest.json",
                                     json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"))
                os.replace(tmp, target)
            finally:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
            mode = "zip"
        raw_bytes = target.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        label = f"批量导出（{len(entries)} 个来源）"
        result = {"ok": True, "path": str(target), "count": total, "format": fmt_value,
                  "mode": mode, "merged": merge_value, "sources": source_infos,
                  "source": "batch", "label": label, "bytes": len(raw_bytes),
                  "sha256": digest, "generated_at": generated, "filter": summary}
        self._append_export_history({
            "kind": "batch", "source": "batch", "label": label, "format": fmt_value, "mode": mode,
            "count": total, "bytes": len(raw_bytes), "sha256": digest,
            "generated_at": generated, "filter": summary, "path": str(target),
            "sources": [{"key": item["key"], "label": item["label"], "count": item["count"]}
                        for item in source_infos],
        })
        return result

    @staticmethod
    def _truncate_with_backups(path: Path, suffixes: tuple[str, ...]) -> int:
        freed, errors = 0, []
        for suffix in suffixes:
            candidate = Path(str(path) + suffix)
            try:
                if not candidate.is_file(): continue
                size = int(candidate.stat().st_size)
                with candidate.open("r+b") as handle: handle.truncate(0)
                freed += size
            except OSError as exc: errors.append(str(exc))
        if errors: raise OSError("；".join(errors))
        return freed

    def _clear_all(self, *, guard_audit: Any = None, security_log: Any = None) -> dict[str, Any]:
        freed = 0
        cleared: list[str] = []
        errors: list[str] = []
        for key, label, _desc, _fmt, _budget in SOURCE_SPECS:
            if key == "scan":
                removed_any = False
                for item in self._scan_files():
                    size = self._unlink_counted(item["path"])
                    if size:
                        freed += size
                    removed_any = True
                if removed_any:
                    cleared.append(key)
                continue
            res = self.clear(key, guard_audit=guard_audit, security_log=security_log)
            if res.get("ok"):
                freed += int(res.get("freed") or 0)
                cleared.append(key)
            else:
                errors.append(str(res.get("error") or f"{label}清空失败"))
        out: dict[str, Any] = {"ok": not errors, "source": "all", "label": "全部日志",
                               "freed": freed, "cleared": cleared, "removed": "", "path": ""}
        if errors:
            out["error"] = "；".join(errors)
        return out

    def clear(self, source: str = "app", scan_file: str = "", *, guard_audit: Any = None,
              security_log: Any = None) -> dict[str, Any]:
        if str(source or "").strip().lower() in ("all", "*"):
            try:
                return self._clear_all(guard_audit=guard_audit, security_log=security_log)
            except OSError as exc:
                return {"ok": False, "error": f"清空全部日志失败：{exc}"}
        key = self.validate_source(source)
        if not key: return {"ok": False, "error": "未知的日志来源"}
        try:
            scan_files = self._scan_files()
            path, selected = self._resolve_path(key, scan_file, scan_files)
            if key == "scan":
                if path is None or not path.is_file():
                    return {"ok": True, "source": key, "freed": 0, "removed": "", "path": ""}
                size = int(path.stat().st_size)
                path.unlink()
                return {"ok": True, "source": key, "freed": size, "removed": selected, "path": str(path)}
            freed = 0
            if path is not None:
                if key == "app":
                    from ..logging_setup import clear_log_file
                    freed = int(clear_log_file(path, backups=True))
                elif key == "guard":
                    cleaner = getattr(guard_audit, "clear_persisted", None)
                    freed = int(cleaner() or 0) if callable(cleaner) else self._truncate_with_backups(path, ("", ".1"))
                elif key == "security":
                    cleaner = getattr(security_log, "clear", None)
                    freed = int(cleaner() or 0) if callable(cleaner) else self._truncate_with_backups(path, ("", ".1"))
                else:
                    freed = self._truncate_with_backups(path, ("", ".1"))
            return {"ok": True, "source": key, "freed": freed, "removed": "", "path": str(path or "")}
        except OSError as exc:
            return {"ok": False, "error": f"清空日志失败：{exc}"}

    def search(self, query: str = "", limit: int = 6) -> list[dict[str, Any]]:
        tokens = _tokenize(query)
        if not tokens: return []
        wanted = _clamp_int(limit, 1, 20, 6)
        text = str(query or "").strip()[:MAX_QUERY_CHARS]
        candidates: list[tuple[float, int, dict[str, Any]]] = []
        order = 0
        for key, _label, _desc, _fmt, _budget in SOURCE_SPECS:
            payload = self.query(key, lines=160, query=text, level="", category="", since=0.0,
                                 before=0.0, scan_file="", rev="")
            if not payload.get("ok"): continue
            label = str(payload.get("label") or key)
            taken = 0
            for rec in reversed(payload.get("records") or []):
                if taken >= wanted: break
                ts = _to_float(rec.get("ts"))
                candidates.append((ts, order, {
                    "type": "log", "group": "日志", "id": str(rec.get("id") or ""),
                    "title": f"{label} · {rec.get('title') or '日志事件'}",
                    "subtitle": f"{rec.get('time') or '-'} · {LEVEL_LABELS.get(str(rec.get('level')), rec.get('level'))} · {rec.get('category') or ''}",
                    "action": "log",
                    "payload": {"source": key, "query": text, "record_id": str(rec.get("id") or ""),
                                "time": str(rec.get("time") or "")},
                }))
                taken += 1
                order += 1
        # 跨来源按时间倒序排列，同一时间保持来源/记录原有顺序。
        candidates.sort(key=lambda item: (-item[0] if item[0] > 0 else float("inf"), item[1]))
        return [item[2] for item in candidates[:wanted]]

__all__ = ["LogCenter", "SOURCE_SPECS", "EXPORT_FORMATS", "MIN_LINES", "MAX_LINES", "LEVEL_LABELS",
           "LOG_SETTINGS_FILE", "DEFAULT_LOG_LIMIT_MB", "MIN_LOG_LIMIT_MB", "MAX_LOG_LIMIT_MB",
           "LOG_LIMIT_PRESETS_MB"]