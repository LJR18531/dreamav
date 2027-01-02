"""扫描增量索引：按「路径 + 大小 + 修改时间」跳过未变化的干净文件。

火绒这类引擎做全盘扫描时不会每次都把几十万文件原样重读一遍：它们依赖文件系统
的变更记录/文件 ID + 修改时间，命中缓存的干净文件直接跳过，只重扫新增或改动过
的文件。DreamAV 原来的流程是「先枚举全部文件、再逐个读盘算 SHA、再查内容缓存」，
枚举有上限、首扫之后也没有增量——这里补上增量这一层。

设计取舍：

* **键是路径元数据，不是内容。** 命中要求 ``size`` 与 ``mtime_ns`` 都和上次一致；
  文件被改动（哪怕只改一个字节）就必然 miss。刻意不存 SHA 做「路径命中」之外的
  二次校验，因为那需要重新读盘，等于没省。
* **只缓存 clean。** 恶意/可疑条目一律不跳过，下次扫描必须重新判定——宁可重扫，
  也不让一次误判或规则升级后的旧结论长期生效。
* **命名空间失效。** 引擎/规则/阈值任何变化都会改变 ``namespace``，整表清空重来，
  避免升级模型后还在用旧干净结论（与 ``VerdictCache`` 同一套命名空间）。
* **坏库不阻塞扫描。** SQLite 打不开/写失败时自动降级为「无索引」，只是变慢，
  不会让扫描失败或错误跳过文件。

已知限制：篡改文件后把 mtime 改回原值的样本可以骗过这一层（时间戳伪造）。
「深度 / 极深」扫描不使用索引，全量重扫；这也是不把它当唯一判据的原因。
"""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path
from typing import Any

INDEX_FORMAT = 1
_QUEUE_LIMIT = 1024


class ScanIndex:
    """SQLite 增量索引（只在扫描线程里使用）。"""

    def __init__(
        self,
        path: Path | str,
        namespace: str,
        *,
        max_entries: int = 1_000_000,
        enabled: bool = True,
    ) -> None:
        self.path = Path(path)
        self.namespace = str(namespace or "")
        self.max_entries = max(1000, int(max_entries))
        self.enabled = bool(enabled)
        self._conn: sqlite3.Connection | None = None
        self._queue: list[tuple[str, int, int, str, float, str, float]] = []
        self._broken = False
        self.hits = 0
        self.misses = 0
        self.written = 0

    # ------------------------------------------------------------ 生命周期
    def open(self) -> "ScanIndex":
        if not self.enabled or self._conn is not None or self._broken:
            return self
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.path), timeout=5.0)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute("PRAGMA cache_size=-16384")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS files ("
                " path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime INTEGER NOT NULL,"
                " verdict TEXT NOT NULL, score REAL NOT NULL, sha TEXT NOT NULL, seen REAL NOT NULL)"
            )
            stored = conn.execute(
                "SELECT value FROM meta WHERE key = 'namespace'"
            ).fetchone()
            wanted = f"{INDEX_FORMAT}:{self.namespace}"
            if not stored or stored[0] != wanted:
                conn.execute("DELETE FROM files")
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('namespace', ?)",
                    (wanted,),
                )
            conn.commit()
            self._conn = conn
        except Exception:  # noqa: BLE001 - 索引坏了就退化成全量扫描
            self._broken = True
            self._conn = None
        return self

    def close(self) -> None:
        self._flush()
        if self._conn is not None:
            try:
                self._trim()
                self._conn.commit()
            except Exception:  # noqa: BLE001
                pass
            try:
                self._conn.close()
            except Exception:  # noqa: BLE001
                pass
            self._conn = None

    @property
    def available(self) -> bool:
        return self._conn is not None and not self._broken

    # ------------------------------------------------------------ 查询 / 写入
    @staticmethod
    def key(path: str | Path) -> str:
        text = os.fspath(path)
        if not os.path.isabs(text):
            text = os.path.abspath(text)
        elif ".." in text:
            text = os.path.normpath(text)
        return os.path.normcase(text)

    def lookup(self, path: str | Path, size: int, mtime_ns: int) -> dict[str, Any] | None:
        """命中返回上次的判定（只会有 clean），否则 None。"""
        if not self.available:
            return None
        try:
            conn = self._conn
            row = conn.execute(  # type: ignore[union-attr]
                "SELECT verdict, score, sha FROM files"
                " WHERE path = ? AND size = ? AND mtime = ?",
                (self.key(path), int(size), int(mtime_ns)),
            ).fetchone() if conn is not None else None
        except Exception:  # noqa: BLE001
            self._broken = True
            self._conn = None
            return None
        if row is None or str(row[0]) != "clean":
            self.misses += 1
            return None
        self.hits += 1
        return {"verdict": str(row[0]), "score": float(row[1] or 0.0), "sha256": str(row[2] or "")}

    def lookup_batch(
        self, entries: list[tuple[str | Path, int, int]],
    ) -> list[dict[str, Any] | None]:
        """批量查询增量索引，减少全盘缓存命中时的逐条 SQL 往返。"""
        if not entries:
            return []
        if not self.available:
            return [None] * len(entries)
        keys = [self.key(path) for path, _, _ in entries]
        rows: dict[str, tuple[Any, ...]] = {}
        try:
            conn = self._conn
            if conn is None:
                return [None] * len(entries)
            unique_keys = list(dict.fromkeys(keys))
            for offset in range(0, len(unique_keys), 400):
                chunk = unique_keys[offset:offset + 400]
                placeholders = ",".join("?" for _ in chunk)
                found = conn.execute(
                    "SELECT path, size, mtime, verdict, score, sha FROM files"
                    f" WHERE path IN ({placeholders}) AND verdict = 'clean'",
                    chunk,
                ).fetchall()
                for row in found:
                    rows[str(row[0])] = row
        except Exception:  # noqa: BLE001
            self._broken = True
            self._conn = None
            return [None] * len(entries)
        out: list[dict[str, Any] | None] = []
        for (path, size, mtime_ns), key in zip(entries, keys):
            row = rows.get(key)
            if (row is not None and int(row[1]) == int(size)
                    and int(row[2]) == int(mtime_ns)):
                self.hits += 1
                out.append({"verdict": "clean", "score": float(row[4] or 0.0),
                            "sha256": str(row[5] or "")})
            else:
                self.misses += 1
                out.append(None)
        return out

    def remember(
        self,
        path: str | Path,
        size: int,
        mtime_ns: int,
        verdict: str,
        score: float,
        sha256: str,
    ) -> None:
        """记录一个干净文件。非 clean 判定不进入索引。"""
        if not self.available or str(verdict) != "clean":
            return
        self._queue.append((
            self.key(path), int(size), int(mtime_ns), str(verdict),
            float(score or 0.0), str(sha256 or ""), time.time(),
        ))
        if len(self._queue) >= _QUEUE_LIMIT:
            self._flush()

    def _flush(self) -> None:
        if not self._queue:
            return
        if self._conn is None:
            self._queue.clear()
            return
        pending, self._queue = self._queue, []
        try:
            self._conn.executemany(
                "INSERT OR REPLACE INTO files (path, size, mtime, verdict, score, sha, seen)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                pending,
            )
            self._conn.commit()
            self.written += len(pending)
        except Exception:  # noqa: BLE001 - 写失败不致命，下次会重试
            self._broken = True
            self._conn = None

    def _trim(self) -> None:
        if self._conn is None:
            return
        total = int(self._conn.execute("SELECT COUNT(*) FROM files").fetchone()[0])
        if total <= self.max_entries:
            return
        excess = min(total - self.max_entries, 50_000)
        self._conn.execute(
            "DELETE FROM files WHERE path IN"
            " (SELECT path FROM files ORDER BY seen ASC LIMIT ?)",
            (excess,),
        )

    def describe(self) -> dict[str, Any]:
        count = 0
        if self.available:
            try:
                count = int(self._conn.execute("SELECT COUNT(*) FROM files").fetchone()[0])  # type: ignore[union-attr]
            except Exception:  # noqa: BLE001
                count = 0
        return {
            "enabled": self.enabled,
            "available": self.available,
            "path": str(self.path),
            "entries": count,
            "hits": self.hits,
            "misses": self.misses,
            "written": self.written,
        }
