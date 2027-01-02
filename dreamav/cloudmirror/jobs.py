"""云镜 Pro 任务历史（JSONL 持久化）。

一行一个任务摘要；不保存完整报告正文（报告文件路径可回读）。最多保留
``max_records`` 条，更新时原子重写，避免 GUI/后台线程读到半行 JSON。
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..config import DATA_DIR


def _now_text() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


class JobStore:
    def __init__(self, path: Path | str | None = None, *, max_records: int = 1000) -> None:
        self.path = Path(path) if path else (DATA_DIR / "cloudmirror" / "jobs.jsonl")
        self.max_records = max(50, int(max_records))
        self._lock = threading.RLock()

    def _read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        records: list[dict[str, Any]] = []
        try:
            with self.path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(item, dict) and item.get("id"):
                        records.append(item)
        except OSError:
            return records
        return records[-self.max_records:]

    def _write(self, records: Iterable[dict[str, Any]]) -> None:
        items = list(records)[-self.max_records:]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_name(self.path.name + ".tmp")
        with temp.open("w", encoding="utf-8") as handle:
            for item in items:
                handle.write(json.dumps(item, ensure_ascii=False, default=str) + "\n")
        os.replace(temp, self.path)

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        item = dict(record)
        item.setdefault("id", f"cm-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}")
        item.setdefault("created_at", _now_text())
        item.setdefault("created_ts", time.time())
        with self._lock:
            records = self._read()
            records.append(item)
            self._write(records)
        return item

    def update(self, record_id: str, **fields: Any) -> dict[str, Any] | None:
        with self._lock:
            records = self._read()
            updated = None
            for item in records:
                if item.get("id") != record_id:
                    continue
                item.update(fields)
                updated = dict(item)
                break
            if updated is None:
                return None
            self._write(records)
            return updated

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            for item in reversed(self._read()):
                if item.get("id") == job_id:
                    return dict(item)
        return None

    def list(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            records = self._read()
        return list(reversed(records))[:max(1, min(500, int(limit)))]

    def clear(self) -> int:
        with self._lock:
            count = len(self._read())
            self._write([])
        return count
