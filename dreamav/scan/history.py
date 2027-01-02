"""扫描历史：轻量、原子写入、最多保留 200 条。

只记录「一次扫描结束时的摘要」，不保存文件内容。用于 GUI 的历史面板和
「最近 7 天」趋势；详细到每个文件的记录仍然在 data/logs/gui_scan_*.jsonl。
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..config import DATA_DIR

HISTORY_FILE = DATA_DIR / "history" / "scan_history.json"
MAX_ENTRIES = 200
_LOCK = threading.RLock()


def _path(file_path: Path | str | None = None) -> Path:
    return Path(file_path) if file_path else HISTORY_FILE


def _read_raw(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        data = data.get("items")
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def load(limit: int = 50, file_path: Path | str | None = None) -> list[dict[str, Any]]:
    """按时间倒序返回最近 ``limit`` 条。"""
    path = _path(file_path)
    with _LOCK:
        items = _read_raw(path)
    items.sort(key=lambda item: float(item.get("finished_ts") or 0.0), reverse=True)
    try:
        limit = max(1, min(MAX_ENTRIES, int(limit)))
    except (TypeError, ValueError):
        limit = 50
    return items[:limit]


def append(entry: dict[str, Any], file_path: Path | str | None = None) -> dict[str, Any]:
    """追加一条扫描记录，返回落盘后的条目。"""
    path = _path(file_path)
    item = dict(entry)
    item.setdefault("id", uuid.uuid4().hex[:12])
    item.setdefault("finished_ts", time.time())
    item.setdefault("finished_at", time.strftime("%Y-%m-%d %H:%M:%S"))
    with _LOCK:
        items = _read_raw(path)
        items.append(item)
        items.sort(key=lambda row: float(row.get("finished_ts") or 0.0), reverse=True)
        items = items[:MAX_ENTRIES]
        _write(path, items)
    return item


def clear(file_path: Path | str | None = None) -> int:
    path = _path(file_path)
    with _LOCK:
        items = _read_raw(path)
        _write(path, [])
    return len(items)


def remove(entry_id: str, file_path: Path | str | None = None) -> bool:
    """按 id 移除单条扫描历史；不存在的 id 返回 False 且不改写文件。"""
    wanted = str(entry_id or "").strip()
    if not wanted:
        return False
    path = _path(file_path)
    with _LOCK:
        items = _read_raw(path)
        kept = [item for item in items if str(item.get("id") or "") != wanted]
        if len(kept) == len(items):
            return False
        _write(path, kept)
        return True


def summary(items: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = list(items)
    scanned = sum(int((row.get("stats") or {}).get("scanned") or 0) for row in rows)
    threats = sum(
        int((row.get("stats") or {}).get("malicious") or 0)
        + int((row.get("stats") or {}).get("suspicious") or 0)
        for row in rows
    )
    durations = [float(row.get("duration_s") or 0.0) for row in rows if float(row.get("duration_s") or 0.0) > 0]
    return {
        "runs": len(rows),
        "scanned": scanned,
        "threats": threats,
        "avg_duration_s": round(sum(durations) / len(durations), 2) if durations else 0.0,
        "last_finished_at": rows[0].get("finished_at", "") if rows else "",
    }


def _write(path: Path, items: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"version": 1, "items": items}, ensure_ascii=False, indent=2)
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
