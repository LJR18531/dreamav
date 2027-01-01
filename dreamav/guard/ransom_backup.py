"""勒索写前备份用户态 broker（对接 DreamAVFilter 写前同步询问）。

驱动在 ``IRP_MJ_WRITE`` 及重命名/删除/截断等破坏性 SetInformation 的 pre-op 中，
向 ``\\DreamAVFilterBackupPort`` 发送 ``DREAMAV_MESSAGE_BACKUP_REQUEST`` 并短暂等待
（默认 3 秒）。broker 收到后在变更落地前复制原文件到备份目录并记录 SHA-256 清单，
然后回复 ALLOW；备份失败时按配置回复 BLOCK（默认 fail-open，避免磁盘满/备份目录
异常拖死系统 I/O）。

驱动仅对 broker 进程自身的写入跳过备份，防止递归；同一路径 2 秒内核态节流 +
用户态 300 秒去重，避免大文件多块写入或连续重命名/删除时重复复制。
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from ..r0.filter_client import (
    BACKUP_PORT,
    DECISION_ALLOW,
    DECISION_BLOCK,
    FilterClient,
    FilterError,
)

DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024
DEFAULT_DEDUPE_TTL = 300.0
_BACKUP_OPERATIONS = frozenset({"write", "rename", "delete", "truncate"})


class PreWriteBackupBroker:
    """处理驱动写前备份请求，所有路径操作均限制在备份目录内。"""

    def __init__(self, backup_dir: str | os.PathLike[str], *,
                 max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
                 block_on_failure: bool = False,
                 dedupe_ttl: float = DEFAULT_DEDUPE_TTL) -> None:
        self.backup_dir = Path(backup_dir)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.max_file_bytes = int(max_file_bytes)
        self.block_on_failure = bool(block_on_failure)
        self.dedupe_ttl = float(dedupe_ttl)
        self._lock = threading.RLock()
        self._seen: dict[str, tuple[float, str]] = {}
        self.manifest_path = self.backup_dir / "manifest.jsonl"
        self.stats: dict[str, int] = {
            "received": 0, "backed_up": 0, "deduped": 0, "skipped": 0,
            "failed": 0, "blocked": 0, "allowed": 0,
        }

    def _is_within_backup_dir(self, path: str) -> bool:
        try:
            target = os.path.normcase(os.path.abspath(path))
            root = os.path.normcase(os.path.abspath(str(self.backup_dir)))
            return os.path.commonpath([target, root]) == root
        except Exception:  # noqa: BLE001
            return True

    def _backup_name(self, path: str) -> str:
        digest = hashlib.sha256(path.encode("utf-8", "surrogatepass")).hexdigest()[:16]
        base = os.path.basename(path) or "file"
        base = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in base)[:80]
        return f"{digest}_{base}.bak"

    def _write_manifest(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        with self.manifest_path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    def _backup_file(self, src: str) -> tuple[bool, str, int, str]:
        """返回 (ok, backup_path, size, sha256)。"""
        size = os.path.getsize(src)
        if size > self.max_file_bytes:
            return False, "", size, "file_too_large"
        destination = self.backup_dir / self._backup_name(src)
        temp = self.backup_dir / f".{destination.name}.{uuid.uuid4().hex}.tmp"
        try:
            shutil.copyfile(src, temp)
            os.replace(temp, destination)
        except Exception:
            try:
                if temp.exists():
                    temp.unlink()
            except Exception:  # noqa: BLE001
                pass
            raise
        digest = hashlib.sha256()
        with destination.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return True, str(destination), size, digest.hexdigest()

    def handle_message(self, event: dict[str, Any]) -> int:
        """执行写前/变更前备份并返回 DREAMAV_DECISION_ALLOW / BLOCK。"""
        with self._lock:
            self.stats["received"] += 1
        operation = str(event.get("operation") or "").lower()
        if event.get("message_type") != "backup" or operation not in _BACKUP_OPERATIONS:
            with self._lock:
                self.stats["skipped"] += 1
                self.stats["allowed"] += 1
            return DECISION_ALLOW
        path = str(event.get("path") or "")
        if not path or event.get("path_error") or self._is_within_backup_dir(path):
            with self._lock:
                self.stats["skipped"] += 1
                self.stats["allowed"] += 1
            return DECISION_ALLOW
        try:
            stat = os.stat(path)
        except OSError:
            with self._lock:
                self.stats["skipped"] += 1
                self.stats["allowed"] += 1
            return DECISION_ALLOW
        if not os.path.isfile(path) or stat.st_size <= 0:
            with self._lock:
                self.stats["skipped"] += 1
                self.stats["allowed"] += 1
            return DECISION_ALLOW
        if stat.st_size > self.max_file_bytes:
            with self._lock:
                self.stats["skipped"] += 1
                self.stats["allowed"] += 1
            return DECISION_ALLOW
        now = time.monotonic()
        key = os.path.normcase(os.path.abspath(path))
        with self._lock:
            previous = self._seen.get(key)
            if previous is not None:
                seen_at, backup_path = previous
                if self.dedupe_ttl > 0 and now - seen_at <= self.dedupe_ttl and \
                        os.path.isfile(backup_path):
                    self.stats["deduped"] += 1
                    self.stats["allowed"] += 1
                    return DECISION_ALLOW
        try:
            ok, backup_path, size, digest = self._backup_file(path)
            if not ok:
                with self._lock:
                    self.stats["skipped"] += 1
                    self.stats["allowed"] += 1
                return DECISION_ALLOW
            record = {
                "time": time.time(), "path": path, "backup": backup_path,
                "operation": operation, "size": size, "sha256": digest,
                "process_id": int(event.get("process_id") or 0),
            }
            with self._lock:
                self._write_manifest(record)
                self._seen[key] = (now, backup_path)
                self._prune_seen(now)
                self.stats["backed_up"] += 1
                self.stats["allowed"] += 1
            return DECISION_ALLOW
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self.stats["failed"] += 1
                if self.block_on_failure:
                    self.stats["blocked"] += 1
                    return DECISION_BLOCK
                self.stats["allowed"] += 1
            return DECISION_ALLOW

    def _prune_seen(self, now: float) -> None:
        if len(self._seen) < 512:
            return
        expired = [key for key, (ts, _p) in self._seen.items()
                   if self.dedupe_ttl <= 0 or now - ts > self.dedupe_ttl]
        for key in expired:
            self._seen.pop(key, None)

    def process_message(self, message_id: int, event: dict[str, Any], client: Any) -> int:
        decision = self.handle_message(event)
        try:
            client.reply_scan(int(message_id), int(event.get("request_id") or 0), decision)
        except Exception:  # noqa: BLE001
            pass
        return decision

    def run_forever(self, client: Any, *, stop_event: threading.Event | None = None,
                    poll_timeout: float = 0.5) -> int:
        processed = 0
        while stop_event is None or not stop_event.is_set():
            try:
                message_id, event = client.read_message(timeout=poll_timeout)
            except TimeoutError:
                continue
            except FilterError:
                break
            self.process_message(message_id, event, client)
            processed += 1
        return processed


def start_backup_broker(backup_dir: str | os.PathLike[str], *,
                        block_on_failure: bool = False,
                        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
                        client_factory: Callable[[], Any] | None = None,
                        stop_event: threading.Event | None = None) -> tuple[PreWriteBackupBroker, threading.Thread]:
    """连接 ``\\DreamAVFilterBackupPort`` 并启动后台备份线程（驱动未加载时线程自然退出）。"""
    broker = PreWriteBackupBroker(backup_dir, block_on_failure=block_on_failure,
                                  max_file_bytes=max_file_bytes)
    stop = stop_event or threading.Event()

    def worker() -> None:
        factory = client_factory or (lambda: FilterClient(BACKUP_PORT))
        client = None
        try:
            client = factory()
            if hasattr(client, "open"):
                client.open()
            broker.run_forever(client, stop_event=stop)
        except Exception:  # noqa: BLE001
            pass
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:  # noqa: BLE001
                    pass

    thread = threading.Thread(target=worker, daemon=True, name="dreamav-ransom-backup")
    thread.start()
    return broker, thread
