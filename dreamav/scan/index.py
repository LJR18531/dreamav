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
* **紧凑热索引（借鉴火绒 scancc 的「定长记录 + 整块读取」思路，独立实现）。**
  SQLite 是持久化与回退来源；另在旁边维护一个版本化的定长二进制快照（记录是
  16 字节路径摘要 + 大小 + mtime + 分数 + SHA256，不含完整路径）。打开时按
  generation/命名空间/CRC 校验后一次性读入内存字典，命中查询不再逐条走 SQL。
  快照只是派生缓存，校验失败或记录数超限时自动回到 SQLite 查询，不会比 SQLite
  多信任任何数据；写入失败也不影响扫描。

已知限制：篡改文件后把 mtime 改回原值的样本可以骗过这一层（时间戳伪造）。
「深度 / 极深」扫描不使用索引，全量重扫；这也是不把它当唯一判据的原因。
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import struct
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any

INDEX_FORMAT = 1
_QUEUE_LIMIT = 1024
_MEMORY_ENTRY_LIMIT = 120_000
_SNAPSHOT_MAGIC = b"DREAMAV_SCANIX\x01\x00"
_SNAPSHOT_VERSION = 1
_SNAPSHOT_HEADER_SIZE = 64
_SNAPSHOT_HEADER = struct.Struct("<16sIIQQ16sII")
_SNAPSHOT_RECORD = struct.Struct("<16sQQf64s")


class ScanIndex:
    """SQLite 增量索引（只在扫描线程里使用），带可选紧凑内存快照。"""

    def __init__(
        self,
        path: Path | str,
        namespace: str,
        *,
        max_entries: int = 1_000_000,
        enabled: bool = True,
        memory_limit: int = _MEMORY_ENTRY_LIMIT,
    ) -> None:
        self.path = Path(path)
        self.snapshot_path = self.path.with_name(self.path.name + ".bin")
        self.namespace = str(namespace or "")
        self.max_entries = max(1000, int(max_entries))
        self.memory_limit = max(0, int(memory_limit))
        self.enabled = bool(enabled)
        self._conn: sqlite3.Connection | None = None
        self._queue: list[tuple[str, int, int, str, float, str, float]] = []
        self._broken = False
        self._generation = 0
        self._namespace_digest = hashlib.blake2b(
            self.namespace.encode("utf-8", "surrogatepass"), digest_size=16
        ).digest()
        # path digest -> (size, mtime_ns, score, sha256)
        self._mem: dict[bytes, tuple[int, int, float, str]] | None = None
        self._snapshot_valid = False
        self._snapshot_dirty = False
        self.hits = 0
        self.misses = 0
        self.written = 0

    # ------------------------------------------------------------ 生命周期
    def open(self) -> "ScanIndex":
        if not self.enabled or self._conn is not None or self._broken:
            return self
        if self._mem is None and self.memory_limit > 0:
            snapshot = self._read_snapshot()
            if snapshot is not None:
                self._mem, self._generation = snapshot
                self._snapshot_valid = True
                self._snapshot_dirty = False
                return self
        self._open_sqlite()
        return self

    def _open_sqlite(self) -> None:
        if not self.enabled or self._conn is not None or self._broken:
            return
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
            stored_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'namespace'"
            ).fetchone()
            stored = stored_row[0] if stored_row else None
            wanted = f"{INDEX_FORMAT}:{self.namespace}"
            gen_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'generation'"
            ).fetchone()
            generation = int(gen_row[0]) if gen_row and str(gen_row[0]).isdigit() else 0
            reset = stored != wanted
            if reset:
                conn.execute("DELETE FROM files")
                generation += 1
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('namespace', ?)",
                    (wanted,),
                )
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('generation', ?)",
                    (str(generation),),
                )
                self._remove_snapshot()
            elif gen_row is None:
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('generation', '0')"
                )
            conn.commit()
            had_snapshot = (not reset and self._mem is not None
                            and self._snapshot_valid
                            and generation == self._generation)
            self._conn = conn
            self._generation = generation
            if reset:
                self._mem = None
                self._snapshot_valid = False
                self._snapshot_dirty = False
            if not had_snapshot:
                self._load_memory_index()
        except Exception:  # noqa: BLE001 - 索引坏了就退化成全量扫描
            self._broken = True
            self._mem = None
            self._snapshot_valid = False
            try:
                if 'conn' in locals():
                    conn.close()
            except Exception:  # noqa: BLE001
                pass
            self._conn = None

    def close(self) -> None:
        self._flush()
        if self._conn is not None:
            try:
                deleted = self._trim()
                if deleted:
                    self._drop_memory_index()
            except Exception:  # noqa: BLE001
                pass
            try:
                self._save_snapshot_if_needed()
            except Exception:  # noqa: BLE001
                pass
            try:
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
        return (self._conn is not None or self._mem is not None) and not self._broken

    # ------------------------------------------------------------ 紧凑快照
    @staticmethod
    def _path_digest(key: str) -> bytes:
        return hashlib.blake2b(
            key.encode("utf-8", "surrogatepass"), digest_size=16
        ).digest()

    def _remove_snapshot(self) -> None:
        try:
            self.snapshot_path.unlink(missing_ok=True)
        except OSError:
            pass

    def _drop_memory_index(self) -> None:
        self._mem = None
        self._snapshot_valid = False
        self._snapshot_dirty = False
        self._remove_snapshot()

    def _read_snapshot(
        self, expected_count: int | None = None, expected_generation: int | None = None,
    ) -> tuple[dict[bytes, tuple[int, int, float, str]], int] | None:
        try:
            st = self.snapshot_path.stat()
            if st.st_size < _SNAPSHOT_HEADER_SIZE:
                return None
            with self.snapshot_path.open("rb") as handle:
                head = handle.read(_SNAPSHOT_HEADER_SIZE)
                if len(head) != _SNAPSHOT_HEADER_SIZE:
                    return None
                try:
                    (magic, version, header_size, saved_count, generation,
                     ns_digest, crc, reserved) = _SNAPSHOT_HEADER.unpack(head)
                except struct.error:
                    return None
                if (magic != _SNAPSHOT_MAGIC or version != _SNAPSHOT_VERSION
                        or header_size != _SNAPSHOT_HEADER_SIZE
                        or ns_digest != self._namespace_digest or reserved != 0):
                    return None
                if self.memory_limit <= 0 or saved_count > self.memory_limit:
                    return None
                if expected_count is not None and saved_count != expected_count:
                    return None
                if expected_generation is not None and generation != expected_generation:
                    return None
                expected_size = _SNAPSHOT_HEADER_SIZE + saved_count * _SNAPSHOT_RECORD.size
                if st.st_size != expected_size:
                    return None
                raw = handle.read()
        except OSError:
            return None
        if len(raw) != saved_count * _SNAPSHOT_RECORD.size:
            return None
        payload = memoryview(raw)
        if (zlib.crc32(payload) & 0xFFFFFFFF) != crc:
            return None
        mem: dict[bytes, tuple[int, int, float, str]] = {}
        unpack = _SNAPSHOT_RECORD.unpack_from
        try:
            for off in range(0, len(payload), _SNAPSHOT_RECORD.size):
                key, size, mtime, score, sha_raw = unpack(payload, off)
                if key in mem:
                    return None
                sha = sha_raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
                mem[key] = (int(size), int(mtime), float(score), sha)
        except (struct.error, UnicodeError, ValueError):
            return None
        return (mem, generation) if len(mem) == saved_count else None

    def _load_memory_index(self) -> None:
        self._mem = None
        self._snapshot_valid = False
        self._snapshot_dirty = False
        conn = self._conn
        if conn is None or self.memory_limit <= 0:
            return
        try:
            count = int(conn.execute(
                "SELECT COUNT(*) FROM files WHERE verdict = 'clean'"
            ).fetchone()[0])
        except Exception:  # noqa: BLE001
            return
        if count > self.memory_limit:
            self._remove_snapshot()
            return
        snapshot = self._read_snapshot(count, self._generation)
        if snapshot is not None:
            self._mem = snapshot[0]
            self._snapshot_valid = True
            return
        try:
            rows = conn.execute(
                "SELECT path, size, mtime, score, sha FROM files WHERE verdict = 'clean'"
            ).fetchall()
        except Exception:  # noqa: BLE001
            return
        mem: dict[bytes, tuple[int, int, float, str]] = {}
        try:
            for path, size, mtime, score, sha in rows:
                digest = self._path_digest(str(path))
                if digest in mem:
                    return  # 16 字节摘要碰撞：退回 SQLite，不接受有歧义的热索引
                mem[digest] = (int(size), int(mtime), float(score or 0.0), str(sha or ""))
        except Exception:  # noqa: BLE001
            return
        self._mem = mem
        self._snapshot_dirty = True

    def _apply_memory_updates(
        self, pending: list[tuple[str, int, int, str, float, str, float]],
    ) -> None:
        if self._mem is None:
            return
        mem = self._mem
        limit = self.memory_limit
        for path_key, size, mtime, verdict, score, sha, _seen in pending:
            if str(verdict) != "clean":
                continue
            try:
                digest = self._path_digest(str(path_key))
            except Exception:  # noqa: BLE001
                self._drop_memory_index()
                return
            if digest not in mem and len(mem) >= limit:
                self._drop_memory_index()
                return
            mem[digest] = (int(size), int(mtime), float(score or 0.0), str(sha or ""))

    def _save_snapshot_if_needed(self) -> None:
        if not self.enabled or self._broken or self._conn is None or self._mem is None:
            return
        if self._snapshot_valid and not self._snapshot_dirty:
            return
        try:
            count = int(self._conn.execute(
                "SELECT COUNT(*) FROM files WHERE verdict = 'clean'"
            ).fetchone()[0])
        except Exception:  # noqa: BLE001
            return
        if count != len(self._mem) or count > self.memory_limit:
            return
        payload = bytearray()
        try:
            for digest, (size, mtime, score, sha) in self._mem.items():
                sha_raw = sha.encode("utf-8", "surrogatepass")
                if len(sha_raw) > 64:
                    return
                payload.extend(_SNAPSHOT_RECORD.pack(
                    digest, int(size), int(mtime), float(score),
                    sha_raw.ljust(64, b"\x00"),
                ))
        except Exception:  # noqa: BLE001
            return
        header = _SNAPSHOT_HEADER.pack(
            _SNAPSHOT_MAGIC, _SNAPSHOT_VERSION, _SNAPSHOT_HEADER_SIZE,
            count, self._generation, self._namespace_digest,
            zlib.crc32(payload) & 0xFFFFFFFF, 0,
        )
        tmp_path = ""
        try:
            self.snapshot_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(
                prefix=self.snapshot_path.name + ".", suffix=".tmp",
                dir=str(self.snapshot_path.parent),
            )
            with os.fdopen(fd, "wb") as handle:
                handle.write(header)
                handle.write(payload)
            os.replace(tmp_path, self.snapshot_path)
            tmp_path = ""
            self._snapshot_valid = True
            self._snapshot_dirty = False
        except OSError:
            pass
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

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
        key = self.key(path)
        if self._mem is not None:
            row = self._mem.get(self._path_digest(key))
            if row is None or row[0] != int(size) or row[1] != int(mtime_ns):
                self.misses += 1
                return None
            self.hits += 1
            return {"verdict": "clean", "score": float(row[2]), "sha256": str(row[3])}
        try:
            conn = self._conn
            row = conn.execute(  # type: ignore[union-attr]
                "SELECT verdict, score, sha FROM files"
                " WHERE path = ? AND size = ? AND mtime = ?",
                (key, int(size), int(mtime_ns)),
            ).fetchone() if conn is not None else None
        except Exception:  # noqa: BLE001
            self._broken = True
            self._mem = None
            self._conn = None
            return None
        if row is None or str(row[0]) != "clean":
            self.misses += 1
            return None
        self.hits += 1
        return {"verdict": str(row[0]), "score": float(row[1] or 0.0), "sha256": str(row[2] or "")}

    def lookup_batch(
        self,
        entries: list[tuple[str | Path, int, int]],
        *,
        keys: list[str] | None = None,
    ) -> list[dict[str, Any] | None]:
        """批量查询增量索引，减少全盘缓存命中时的逐条 SQL 往返。

        ``keys`` 可传入调用方已归一化的路径键（``ScanIndex.key()``），避免
        同一批文件在调用方与索引之间重复调用 ``abspath/normcase``。
        """
        if not entries:
            return []
        if not self.available:
            return [None] * len(entries)
        if keys is None:
            keys = [self.key(path) for path, _, _ in entries]
        elif len(keys) != len(entries):
            raise ValueError("keys must match entries length")
        if self._mem is not None:
            mem = self._mem
            digest = self._path_digest
            out: list[dict[str, Any] | None] = []
            hits = 0
            misses = 0
            for (_, size, mtime_ns), key in zip(entries, keys):
                row = mem.get(digest(key))
                if row is not None and row[0] == int(size) and row[1] == int(mtime_ns):
                    hits += 1
                    out.append({"verdict": "clean", "score": float(row[2]),
                                "sha256": str(row[3])})
                else:
                    misses += 1
                    out.append(None)
            self.hits += hits
            self.misses += misses
            return out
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
            self._mem = None
            self._conn = None
            return [None] * len(entries)
        out = []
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
        if self._conn is None:
            self._open_sqlite()
            if not self.available:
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
            self._open_sqlite()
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
            new_generation = self._generation + 1
            self._conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('generation', ?)",
                (str(new_generation),),
            )
            self._conn.commit()
            self._generation = new_generation
            self.written += len(pending)
            self._snapshot_dirty = True
            self._apply_memory_updates(pending)
        except Exception:  # noqa: BLE001 - 写失败不致命，下次会重试
            self._broken = True
            self._mem = None
            self._conn = None

    def _trim(self) -> int:
        if self._conn is None:
            return 0
        total = int(self._conn.execute("SELECT COUNT(*) FROM files").fetchone()[0])
        if total <= self.max_entries:
            return 0
        excess = min(total - self.max_entries, 50_000)
        if excess <= 0:
            return 0
        self._conn.execute(
            "DELETE FROM files WHERE path IN"
            " (SELECT path FROM files ORDER BY seen ASC LIMIT ?)",
            (excess,),
        )
        new_generation = self._generation + 1
        self._conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('generation', ?)",
            (str(new_generation),),
        )
        self._conn.commit()
        self._generation = new_generation
        return excess

    def describe(self) -> dict[str, Any]:
        count = 0
        if self.available:
            if self._conn is not None:
                try:
                    count = int(self._conn.execute("SELECT COUNT(*) FROM files").fetchone()[0])  # type: ignore[union-attr]
                except Exception:  # noqa: BLE001
                    count = 0
            elif self._mem is not None:
                count = len(self._mem)
        return {
            "enabled": self.enabled,
            "available": self.available,
            "path": str(self.path),
            "entries": count,
            "memory_index": self._mem is not None,
            "memory_entries": len(self._mem) if self._mem is not None else 0,
            "snapshot": str(self.snapshot_path),
            "snapshot_valid": self._snapshot_valid,
            "hits": self.hits,
            "misses": self.misses,
            "written": self.written,
        }
