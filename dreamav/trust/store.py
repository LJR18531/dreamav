"""Persistent trust library for user-approved files.

The hash whitelist remains the engine's fast path for compatibility, but this
store keeps the provenance that a plain 64-character line cannot express:
which path the hash came from, who added it, when it was last seen, and whether
it was user-approved. File trust is **content-bound**: a path entry is only
considered trusted when its current SHA256 still matches the stored hash.

R0 file scanning must still go through the engine. The engine may use the hash
whitelist as its existing fast path, but the R0 broker does not make allow/block
decisions from a path or a rule name.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat as stat_module
import tempfile
import threading
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ..config import DATA_DIR, MODELS_DIR
from ..rules.hashes import _normalize, load_hashes, save_hashes


def sha256_file(path: str | Path, chunk: int = 1024 * 1024) -> str:
    # 默认块大小走 Rust 流式哈希，与实时快扫共享同一原生实现；共享库不可用、
    # 读取失败或调用方显式指定分块大小时保持原有 Python 实现与异常语义。
    if chunk == 1024 * 1024:
        try:
            from .. import rust_core

            digest = rust_core.sha256_file_hex(path)
            if digest:
                return digest
        except Exception:  # noqa: BLE001 - 回退 Python 哈希
            pass
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def _path_key(path: str | Path) -> str:
    """Normalize a path for the path index; reject NUL/overlong values."""
    raw = str(path or "")
    if not raw or "\x00" in raw or len(raw) > 32767:
        return ""
    try:
        return os.path.normcase(os.path.abspath(raw))
    except (OSError, ValueError):
        return ""


def _clean_meta(value: Any, default: str, limit: int) -> str:
    text = str(value if value is not None else default)
    text = text.replace("\x00", "").replace("\r", " ").replace("\n", " ").strip()
    return text[:limit] or default


@dataclass
class TrustEntry:
    sha256: str
    path: str = ""
    size: int = 0
    source: str = "user"       # user|quarantine|import|system
    note: str = ""
    created: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TrustStore:
    """Small, atomic, thread-safe JSON trust store.

    It deliberately does not execute or hash arbitrary paths on read. Callers
    that have a path must provide the current digest for content-bound checks.
    """

    VERSION = 1
    MAX_ENTRIES = 200_000

    def __init__(self, path: Path | str | None = None,
                 legacy_path: Path | str | None = None) -> None:
        self.path = Path(path) if path else (Path(DATA_DIR) / "trust" / "trust.json")
        self.legacy_path = Path(legacy_path) if legacy_path else (Path(MODELS_DIR) / "hash_whitelist.txt")
        self._lock = threading.RLock()
        self.entries: dict[str, TrustEntry] = {}
        self._path_index: dict[str, str] = {}
        self.load_error = ""
        self._load()
        # First run: bring in the legacy engine whitelist so adding one new hash
        # cannot overwrite existing locally trusted hashes with a one-line file.
        # 若 trust.json 已损坏（load_error 非空），不要自动导入旧名单并在后续
        # 写入时覆盖原文件，保留现场供用户/工具恢复。
        if not self.entries and not self.load_error and self.legacy_path.exists():
            self.import_legacy()

    # ------------------------------------------------------------ persistence
    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            self.load_error = f"{type(exc).__name__}: {exc}"
            return
        if not isinstance(data, dict):
            self.load_error = "信任库 JSON 顶层不是对象"
            return
        raw_entries = data.get("entries", [])
        if not isinstance(raw_entries, list):
            self.load_error = "信任库 entries 字段不是数组"
            return
        for raw in raw_entries:
            if not isinstance(raw, dict):
                continue
            digest = _normalize(str(raw.get("sha256") or ""))
            if len(digest) != 64:
                continue
            stamp = _clean_meta(raw.get("note"), "", 512)
            source = _clean_meta(raw.get("source"), "user", 32)
            raw_path = str(raw.get("path") or "")
            if raw_path and not _path_key(raw_path):
                continue
            try:
                entry = TrustEntry(
                    sha256=digest,
                    path=raw_path,
                    size=max(0, int(raw.get("size") or 0)),
                    source=source,
                    note=stamp,
                    created=float(raw.get("created") or time.time()),
                    last_seen=float(raw.get("last_seen") or time.time()),
                )
            except (TypeError, ValueError):
                continue
            self.entries[digest] = entry
            key = _path_key(entry.path)
            if key:
                self._path_index[key] = digest

    def _save(self) -> tuple[bool, str]:
        payload = {
            "version": self.VERSION,
            "updated": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "entries": [entry.to_dict() for entry in self.entries.values()],
        }
        tmp_name = ""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=self.path.name + ".",
                                            suffix=".tmp", dir=str(self.path.parent))
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
            tmp_name = ""
            self.load_error = ""
            return True, ""
        except OSError as exc:
            return False, f"{type(exc).__name__}: {exc}"
        finally:
            if tmp_name:
                try:
                    if os.path.exists(tmp_name):
                        os.unlink(tmp_name)
                except OSError:
                    pass

    def _snapshot(self) -> tuple[dict[str, TrustEntry], dict[str, str]]:
        """复制内存状态，用于 JSON/旧白名单落盘失败时回滚。"""
        entries = {digest: TrustEntry(**entry.to_dict())
                   for digest, entry in self.entries.items()}
        return entries, dict(self._path_index)

    def _restore_snapshot(self, snapshot: tuple[dict[str, TrustEntry], dict[str, str]]) -> None:
        self.entries, self._path_index = snapshot

    def _persist(self, snapshot: tuple[dict[str, TrustEntry], dict[str, str]]) -> tuple[bool, str]:
        """先写 JSON 再写旧白名单；任一步失败都回滚内存与已写出的 JSON。"""
        ok, error = self._save()
        if not ok:
            self._restore_snapshot(snapshot)
            return False, error
        legacy_ok, legacy_error = self._save_legacy()
        if not legacy_ok:
            self._restore_snapshot(snapshot)
            rollback_ok, rollback_error = self._save()
            if rollback_ok:
                return False, f"{legacy_error}（信任库已回滚）"
            return False, f"{legacy_error}（信任库 JSON 回滚失败：{rollback_error}）"
        return True, ""

    def _save_legacy(self) -> tuple[bool, str]:
        try:
            save_hashes(self.legacy_path, self.hashes)
            return True, ""
        except OSError as exc:
            return False, f"{type(exc).__name__}: {exc}"

    # ------------------------------------------------------------ queries
    @property
    def hashes(self) -> set[str]:
        with self._lock:
            return set(self.entries)

    def get(self, digest: str) -> TrustEntry | None:
        with self._lock:
            return self.entries.get(_normalize(digest))

    def is_trusted_hash(self, digest: str) -> bool:
        return self.get(digest) is not None

    def is_trusted_path(self, path: str | Path, current_sha256: str | None = None) -> bool:
        """Exact path trust, bound to the stored content hash when present."""
        target = _path_key(path)
        if not target:
            return False
        with self._lock:
            digest = self._path_index.get(target)
            if digest is None:
                return False
            entry = self.entries.get(digest)
            if entry is None:
                return False
            if current_sha256 is None:
                return True
            return _normalize(current_sha256) == entry.sha256

    # ------------------------------------------------------------ mutation
    def add_hash(self, digest: str, path: str = "", size: int = 0,
                 source: str = "user", note: str = "") -> tuple[TrustEntry | None, str]:
        digest = _normalize(digest)
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            return None, "SHA256 格式不正确"
        raw_path = str(path or "")
        path_key = _path_key(raw_path) if raw_path else ""
        if raw_path and not path_key:
            return None, "信任路径格式不正确"
        source = _clean_meta(source, "user", 32)
        note = _clean_meta(note, "", 512)
        with self._lock:
            if len(self.entries) >= self.MAX_ENTRIES and digest not in self.entries:
                return None, "信任库条目已达上限"
            snapshot = self._snapshot()
            old = self.entries.get(digest)
            if old is not None and old.path:
                old_key = _path_key(old.path)
                if old_key and self._path_index.get(old_key) == digest:
                    self._path_index.pop(old_key, None)
            try:
                entry_size = max(0, int(size or (old.size if old else 0)))
            except (TypeError, ValueError):
                return None, "文件大小格式不正确"
            entry = TrustEntry(
                sha256=digest, path=raw_path or (old.path if old else ""),
                size=entry_size,
                source=source,
                note=note or (old.note if old else ""),
                created=old.created if old else time.time(),
                last_seen=time.time(),
            )
            self.entries[digest] = entry
            if entry.path:
                key = _path_key(entry.path)
                if key:
                    self._path_index[key] = digest
            ok, error = self._persist(snapshot)
            if not ok:
                return None, error
            return entry, ""

    def add_file(self, path: str | Path, source: str = "user",
                 note: str = "") -> tuple[TrustEntry | None, str]:
        target = os.path.abspath(str(path))
        # Hash + stat 两次比对，避免文件在计算哈希过程中被替换却把旧摘要绑定到新路径。
        for _attempt in range(2):
            try:
                before = os.stat(target)
                if not stat_module.S_ISREG(before.st_mode):
                    return None, "文件不存在"
                digest = sha256_file(target)
                after = os.stat(target)
            except OSError as exc:
                return None, f"{type(exc).__name__}: {exc}"
            if (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns):
                return self.add_hash(digest, target, int(after.st_size),
                                     source=source, note=note)
        return None, "文件在计算哈希期间发生变化，请重试"

    def remove_hash(self, digest: str) -> tuple[bool, str]:
        digest = _normalize(digest)
        with self._lock:
            if digest not in self.entries:
                return False, "条目不存在"
            snapshot = self._snapshot()
            entry = self.entries[digest]
            if entry.path:
                key = _path_key(entry.path)
                if key and self._path_index.get(key) == digest:
                    self._path_index.pop(key, None)
            del self.entries[digest]
            ok, error = self._persist(snapshot)
            return ok, error

    def remove_many(self, digests: Iterable[str]) -> tuple[int, list[str], str]:
        """Remove several hashes and persist JSON + legacy whitelist only once."""
        wanted = []
        seen: set[str] = set()
        for raw in digests or []:
            digest = _normalize(str(raw or ""))
            if digest and digest not in seen:
                seen.add(digest)
                wanted.append(digest)
        removed = 0
        missing: list[str] = []
        with self._lock:
            snapshot = self._snapshot()
            for digest in wanted:
                entry = self.entries.get(digest)
                if entry is None:
                    missing.append(digest)
                    continue
                if entry.path:
                    key = _path_key(entry.path)
                    if key and self._path_index.get(key) == digest:
                        self._path_index.pop(key, None)
                del self.entries[digest]
                removed += 1
            if removed:
                ok, error = self._persist(snapshot)
                if not ok:
                    return 0, missing, error
        return removed, missing, ""

    def import_legacy(self) -> int:
        """Import hashes that exist only in the legacy whitelist file."""
        imported = 0
        with self._lock:
            snapshot = self._snapshot()
            for digest in load_hashes(self.legacy_path):
                if digest in self.entries:
                    continue
                self.entries[digest] = TrustEntry(sha256=digest, source="import",
                                                   note="legacy hash whitelist")
                imported += 1
            if imported:
                ok, error = self._save()
                if not ok:
                    self._restore_snapshot(snapshot)
                    self.load_error = f"legacy import not saved: {error}"
                    return 0
        return imported

    def sync_legacy(self) -> int:
        """Write the engine's legacy whitelist from this store; return count."""
        with self._lock:
            save_hashes(self.legacy_path, self.hashes)
            return len(self.entries)

    def list_entries(self, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            items = sorted(self.entries.values(), key=lambda item: item.last_seen,
                           reverse=True)
            return [entry.to_dict() for entry in items[:max(0, int(limit))]]

    def describe(self) -> dict[str, Any]:
        with self._lock:
            return {"count": len(self.entries), "path": str(self.path),
                    "legacy_path": str(self.legacy_path),
                    "load_error": self.load_error}


def merge_trust_hashes(*stores: Iterable[str]) -> set[str]:
    out: set[str] = set()
    for hashes in stores:
        out.update(_normalize(item) for item in hashes if item)
    return out
