"""扫描计划：每日/每周，下一次运行时间在本地时间计算。

不依赖 Windows 任务计划程序，也不注册系统服务。DreamAV 的 WebView2 宿主
（或最小化到托盘的主进程）存活时由后台线程触发；应用退出后不会假装仍在运行。
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from ..config import DATA_DIR

SCHEDULE_FILE = DATA_DIR / "schedules.json"
MAX_ITEMS = 32
_LOCK = threading.RLock()
_WEEKDAY_LABELS = ("周一", "周二", "周三", "周四", "周五", "周六", "周日")


def _path(file_path: Path | str | None = None) -> Path:
    return Path(file_path) if file_path else SCHEDULE_FILE


def _read(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        data = data.get("items")
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def _write(path: Path, items: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"version": 1, "items": items[:MAX_ITEMS]},
                         ensure_ascii=False, indent=2)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass


def _parse_time(text: str) -> tuple[int, int]:
    raw = str(text or "").strip()
    parts = raw.split(":")
    if len(parts) < 2:
        raise ValueError("时间格式应为 HH:MM")
    hour, minute = int(parts[0]), int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError("时间超出范围")
    return hour, minute


def _normalize_weekdays(values: Any) -> list[int]:
    if not values:
        return list(range(7))
    out: list[int] = []
    for value in values:
        try:
            day = int(value)
        except (TypeError, ValueError):
            continue
        if 0 <= day <= 6 and day not in out:
            out.append(day)
    return out or list(range(7))


def compute_next(item: dict[str, Any], now: datetime | None = None) -> datetime | None:
    """计算下一次触发时间；无效/禁用条目返回 None。"""
    if not bool(item.get("enabled", True)):
        return None
    now = now or datetime.now()
    try:
        hour, minute = _parse_time(str(item.get("time") or "09:00"))
    except (TypeError, ValueError):
        return None
    kind = str(item.get("kind") or "daily")
    weekdays = _normalize_weekdays(item.get("weekdays"))
    for delta in range(0, 9):
        day = (now + timedelta(days=delta)).date()
        if kind == "weekly" and day.weekday() not in weekdays:
            continue
        candidate = datetime.combine(day, datetime.min.time()).replace(
            hour=hour, minute=minute, second=0, microsecond=0)
        if candidate > now:
            return candidate
    return None


def _iso(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else ""


def _decorate(item: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now()
    out = dict(item)
    out["enabled"] = bool(out.get("enabled", True))
    out["weekdays"] = _normalize_weekdays(out.get("weekdays"))
    out["weekday_labels"] = [_WEEKDAY_LABELS[day] for day in out["weekdays"]]
    # 绑定了扫描方案的计划：动态读取方案最新名称并标出方案是否已删除。
    plan_id = str(out.get("plan_id") or "").strip()
    out["plan_id"] = plan_id
    out["plan_name"] = str(out.get("plan_name") or "")
    out["plan_missing"] = False
    if plan_id:
        try:
            from . import plans as scan_plans
            plan = scan_plans.get(plan_id)
        except Exception:  # noqa: BLE001 - 方案文件不可读时按缺失处理
            plan = None
        if plan is not None:
            out["plan_name"] = str(plan.get("name") or out["plan_name"])
        else:
            out["plan_missing"] = True
    next_run = compute_next(out, now)
    out["next_run"] = _iso(next_run)
    out["next_run_ts"] = next_run.timestamp() if next_run else 0.0
    return out


def list_items(file_path: Path | str | None = None, now: datetime | None = None) -> list[dict[str, Any]]:
    path = _path(file_path)
    with _LOCK:
        items = _read(path)
    decorated = [_decorate(item, now) for item in items]
    decorated.sort(key=lambda item: (not item.get("enabled"), item.get("next_run_ts") or 0.0))
    return decorated


def add(payload: dict[str, Any], file_path: Path | str | None = None) -> dict[str, Any]:
    path = _path(file_path)
    name = str(payload.get("name") or "").strip() or "定时扫描"
    kind = str(payload.get("kind") or "daily").strip().lower()
    if kind not in ("daily", "weekly"):
        raise ValueError("只支持每日或每周")
    hour, minute = _parse_time(str(payload.get("time") or "09:00"))
    plan_id = str(payload.get("plan_id") or "").strip()
    plan_name = ""
    targets: list[str] = []
    if plan_id:
        from . import plans as scan_plans

        plan = scan_plans.get(plan_id)
        if plan is None:
            raise ValueError("扫描方案不存在（可能已被删除）")
        plan_name = str(plan.get("name") or "")
        mode = str(plan.get("mode") or "quick").strip().lower()
        if mode not in ("quick", "full", "custom"):
            raise ValueError("扫描方案的模式无效")
        # 绑定方案时目标/引擎/深度由方案决定，不在计划里另存一份以免漂移。
    else:
        mode = str(payload.get("mode") or "quick").strip().lower()
        if mode not in ("quick", "full", "custom"):
            raise ValueError("扫描模式只支持 quick / full / custom")
        for raw in payload.get("targets") or []:
            text = str(raw or "").strip()
            if text and text not in targets:
                targets.append(text[:500])
        if mode == "custom" and not targets:
            raise ValueError("自定义计划至少需要一个扫描路径")
    weekdays = _normalize_weekdays(payload.get("weekdays"))
    item = {
        "id": uuid.uuid4().hex[:10],
        "name": name[:60],
        "kind": kind,
        "time": f"{hour:02d}:{minute:02d}",
        "weekdays": weekdays,
        "mode": mode,
        "targets": targets,
        "plan_id": plan_id,
        "plan_name": plan_name,
        "enabled": True,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "last_run": "",
        "last_result": "",
        "last_error": "",
        "runs": 0,
    }
    nxt = compute_next(item)
    item["next_run"] = _iso(nxt)
    item["next_run_ts"] = nxt.timestamp() if nxt else 0.0
    with _LOCK:
        items = _read(path)
        if len(items) >= MAX_ITEMS:
            raise ValueError(f"最多 {MAX_ITEMS} 个计划")
        items.append(item)
        _write(path, items)
    return _decorate(item)


def remove(item_id: str, file_path: Path | str | None = None) -> bool:
    path = _path(file_path)
    with _LOCK:
        items = _read(path)
        kept = [item for item in items if str(item.get("id")) != str(item_id)]
        _write(path, kept)
    return len(kept) != len(items)


def set_enabled(item_id: str, enabled: bool,
                file_path: Path | str | None = None) -> dict[str, Any] | None:
    path = _path(file_path)
    with _LOCK:
        items = _read(path)
        for item in items:
            if str(item.get("id")) == str(item_id):
                item["enabled"] = bool(enabled)
                nxt = compute_next(item) if enabled else None
                item["next_run"] = _iso(nxt)
                item["next_run_ts"] = nxt.timestamp() if nxt else 0.0
                _write(path, items)
                return _decorate(item)
    return None


def due(now: datetime | None = None,
        file_path: Path | str | None = None) -> list[dict[str, Any]]:
    """返回已到点、启用的计划；不修改文件。

    必须使用**落盘的 next_run**，不能按 ``now`` 重算：否则到点后重算会把下一次
    推到明天，计划永远不会触发。
    """
    now = now or datetime.now()
    path = _path(file_path)
    out: list[dict[str, Any]] = []
    with _LOCK:
        items = _read(path)
    for item in items:
        if not bool(item.get("enabled", True)):
            continue
        ts = 0.0
        try:
            ts = float(item.get("next_run_ts") or 0.0)
        except (TypeError, ValueError):
            ts = 0.0
        if not ts:
            stored = str(item.get("next_run") or "")
            try:
                ts = datetime.strptime(stored, "%Y-%m-%d %H:%M:%S").timestamp()
            except ValueError:
                ts = 0.0
        if ts and ts <= now.timestamp() + 1e-6:
            out.append(_decorate(item, now))
    return out


def mark_run(item_id: str, *, ok: bool, message: str = "",
             file_path: Path | str | None = None,
             now: datetime | None = None) -> dict[str, Any] | None:
    path = _path(file_path)
    now = now or datetime.now()
    with _LOCK:
        items = _read(path)
        for item in items:
            if str(item.get("id")) != str(item_id):
                continue
            item["last_run"] = now.strftime("%Y-%m-%d %H:%M:%S")
            item["last_result"] = "ok" if ok else "error"
            item["last_error"] = "" if ok else str(message)[:300]
            item["runs"] = int(item.get("runs") or 0) + 1
            next_run = compute_next(item, now)
            item["next_run"] = _iso(next_run)
            item["next_run_ts"] = next_run.timestamp() if next_run else 0.0
            _write(path, items)
            return _decorate(item, now)
    return None


def normalize_stale(file_path: Path | str | None = None) -> list[dict[str, Any]]:
    """应用重启后修正过期的 next_run；1 小时内错过的计划保留一次补跑机会。"""
    path = _path(file_path)
    now = datetime.now()
    changed = False
    with _LOCK:
        items = _read(path)
        for item in items:
            if not item.get("enabled"):
                continue
            stored = str(item.get("next_run") or "")
            try:
                stored_dt = datetime.strptime(stored, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                stored_dt = None
            if stored_dt is None or (now - stored_dt).total_seconds() > 3600:
                nxt = compute_next(item, now)
                item["next_run"] = _iso(nxt)
                item["next_run_ts"] = nxt.timestamp() if nxt else 0.0
                changed = True
            elif "next_run_ts" not in item:
                item["next_run_ts"] = stored_dt.timestamp()
                changed = True
        if changed:
            _write(path, items)
    return list_items(path, now)
