"""防护对象的备份/还原与处置动作（不依赖 Guard 主类，便于单测）。

诚实边界：
- 备份/还原是**事后**动作；R3 没有文件过滤驱动，无法在写入前阻止。
- HKLM 写入/删除、主机文件还原都需要管理员；失败会返回真实错误，不谎报成功。
- 超过采集上限的文件只记录大小和对象身份，不备份，也不宣称内容已验证。
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import threading
import time
import xml.etree.ElementTree as ET
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import winapi

MAX_BACKUP_FILE = 64 * 1024 * 1024
MAX_FILE_HASH = 256 * 1024 * 1024
MAX_DIR_ENTRIES = 3000
MAX_DIR_BYTES = 64 * 1024 * 1024
MAX_DIR_FILE_SIZE = 8 * 1024 * 1024
MAX_VAULT_METADATA = 16 * 1024 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")


# ---------------------------------------------------------------- 文件保护
@dataclass
class FileTarget:
    path: str
    kind: str = "file"          # file|dir
    action: str = "restore"     # restore|alert|block_new
    category: str = "自定义"
    severity: str = "high"
    rule_id: str = ""
    label: str = ""
    source: str = "user"


@dataclass
class VaultEntry:
    path: str
    kind: str
    backup: str = ""
    sha256: str = ""
    size: int = 0
    mtime_ns: int = 0
    exists: bool = True
    files: dict[str, dict[str, Any]] = field(default_factory=dict)
    partial: bool = False
    captured: float = 0.0
    identity: tuple[int, ...] = ()
    parent_identity: tuple[int, ...] = ()
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path, "kind": self.kind, "backup": self.backup,
            "sha256": self.sha256, "size": self.size, "mtime_ns": self.mtime_ns,
            "exists": self.exists, "files": self.files, "partial": self.partial,
            "captured": self.captured, "identity": self.identity,
            "parent_identity": self.parent_identity, "error": self.error,
        }


def _identity(value: Any) -> tuple[int, ...]:
    if isinstance(value, (list, tuple)) and len(value) == 3 and all(type(x) is int and x >= 0 for x in value):
        return tuple(value)
    return ()


class FileProtectionManager:
    def __init__(self, data_dir: Path, project_root: Path, *, policy_path: Path | None = None) -> None:
        self.data_dir = Path(data_dir).absolute()
        self.project_root = Path(project_root)
        self._policy_path = winapi.norm_path(policy_path) if policy_path is not None else None
        self.root = self.data_dir / "guard"
        self.backup_dir = self.root / "backup"
        self.meta_path = self.root / "protected.json"
        self._targets: list[FileTarget] = []
        self._entries: dict[str, VaultEntry] = {}
        self._lock = threading.RLock()
        self._load_error = ""
        self._load()

    def _load(self) -> None:
        try:
            with winapi.pinned_directory(self.root) as parent:
                with winapi.checked_file(parent, self.meta_path.name) as (handle, _):
                    data = json.loads(winapi.read_open_file(handle, MAX_VAULT_METADATA).decode("utf-8-sig"))
            if (not isinstance(data, dict) or type(data.get("version")) is not int
                    or data["version"] not in (1, 2) or not isinstance(data.get("entries"), dict)):
                raise ValueError("保护清单无效")
            entries = {}
            for key, item in data["entries"].items():
                if not isinstance(item, dict):
                    raise ValueError("保护条目无效")
                kind = item.get("kind", "file")
                path = winapi.safe_file_path(item.get("path") or key)
                files = item.get("files", {})
                if (key != winapi.norm_path(path) or kind not in ("file", "dir")
                        or not isinstance(files, dict) or len(files) > MAX_DIR_ENTRIES
                        or kind == "file" and files):
                    raise ValueError("保护条目的标识或类型无效")
                for rel, member in files.items():
                    if not isinstance(member, dict):
                        raise ValueError("目录保护条目无效")
                    if data["version"] == 1 and "path" not in member:
                        member["path"] = str(path / rel)
                    self._member_path(path, rel, member)
                    self._validate_file_record(member)
                self._validate_file_record(item)
                captured = float(item.get("captured") or 0.0)
                if not math.isfinite(captured):
                    raise ValueError("保护清单包含无效时间")
                entry = VaultEntry(
                    path=str(path), kind=kind, backup=item.get("backup") or "", sha256=item.get("sha256") or "",
                    size=item.get("size", 0), mtime_ns=int(item.get("mtime_ns") or 0),
                    exists=bool(item.get("exists", True)), files=files,
                    partial=bool(item.get("partial", False)), captured=captured,
                    identity=_identity(item.get("identity")), parent_identity=_identity(item.get("parent_identity")),
                    error=str(item.get("error") or ""),
                )
                entries[key] = entry
            self._entries = entries
        except FileNotFoundError:
            return
        except (OSError, TypeError, ValueError, OverflowError, RecursionError) as exc:
            self._load_error = str(exc)

    @staticmethod
    def _validate_file_record(item: dict) -> None:
        backup, digest, size = item.get("backup", ""), item.get("sha256", ""), item.get("size", 0)
        if (not isinstance(backup, str) or not isinstance(digest, str)
                or digest and not _SHA256.fullmatch(digest) or type(size) is not int or size < 0):
            raise ValueError("备份路径、哈希或大小无效")

    def _save(self) -> None:
        payload = {"version": 2, "updated": time.strftime("%Y-%m-%d %H:%M:%S"),
                   "entries": {key: entry.to_dict() for key, entry in self._entries.items()}}
        content = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        if len(content) > MAX_VAULT_METADATA:
            raise OSError("保护清单超过大小上限")
        with winapi.pinned_directory(self.root, create=True) as parent:
            winapi.atomic_file(parent, self.meta_path.name, content, replace=True)

    def _backup_name(self, path: str | Path, digest: str) -> str:
        path_id = hashlib.sha256(winapi.norm_path(path).encode("utf-8")).hexdigest()
        return f"{path_id}.{digest}"

    # ------------------------------------------------------------ 目标
    def set_targets(self, targets: list[FileTarget]) -> None:
        with self._lock:
            self._targets = [self._normalize_target(item) for item in targets]

    def _normalize_target(self, target: FileTarget) -> FileTarget:
        return FileTarget(
            path=os.path.abspath(winapi.expand_env(target.path)),
            kind="dir" if target.kind == "dir" else "file",
            action=target.action if target.action in ("restore", "alert", "block_new") else "restore",
            category=target.category, severity=target.severity,
            rule_id=target.rule_id or f"file.{winapi.norm_path(target.path)}",
            label=target.label or Path(target.path).name, source=target.source,
        )

    @property
    def targets(self) -> list[FileTarget]:
        with self._lock:
            return list(self._targets)

    def targets_for(self, path: str) -> list[FileTarget]:
        norm = winapi.norm_path(path)
        exact: list[FileTarget] = []
        inside: list[FileTarget] = []
        with self._lock:
            for target in self._targets:
                tnorm = winapi.norm_path(target.path)
                if target.kind == "file" and norm == tnorm:
                    exact.append(target)
                elif target.kind == "dir" and (norm == tnorm or norm.startswith(tnorm + "\\")):
                    inside.append(target)
        return exact + sorted(inside, key=lambda item: len(item.path), reverse=True)

    def entry_for(self, path: str) -> VaultEntry | None:
        with self._lock:
            return self._entries.get(winapi.norm_path(path))

    def has_directory_member(self, target: FileTarget, path: str) -> bool:
        root = Path(target.path)
        leaf = Path(path)
        if leaf == root or not leaf.is_relative_to(root):
            return False
        with self._lock:
            entry = self._entries.get(winapi.norm_path(root))
            return bool(entry and entry.kind == "dir" and str(leaf.relative_to(root)).lower() in entry.files)

    def is_policy_file(self, path: str | Path) -> bool:
        return self._policy_path is not None and winapi.norm_path(path) == self._policy_path

    # ------------------------------------------------------------ 采集
    def initialize(self, *, verify: bool = True) -> list[dict[str, Any]]:
        events = []
        with self._lock:
            if self._load_error:
                raise OSError(self._load_error)
            updated: dict[str, VaultEntry | None] = {}
            try:
                for target in self._targets:
                    key = winapi.norm_path(target.path)
                    if key == self._policy_path:
                        continue
                    entry = self._entries.get(key)
                    if entry is None or verify and entry.kind == target.kind == "file" and not entry.identity and entry.sha256:
                        if entry is None:
                            candidate = self._capture_target(target)
                        else:
                            candidate = self._capture_target(target, expected=entry.sha256)
                            if not candidate.identity:
                                candidate = entry
                        if candidate is not entry:
                            updated[key] = entry
                            self._entries[key] = entry = candidate
                    if verify:
                        problem = self._verify_entry(target, entry)
                        if problem:
                            events.append({"target": target, "entry": entry, "reason": problem})
                if updated:
                    self._save()
            except OSError:
                for key, previous in updated.items():
                    if previous is None:
                        self._entries.pop(key)
                    else:
                        self._entries[key] = previous
                raise
        return events

    def _write_backup(self, path: Path, content: bytes, digest: str, *, replace: bool = False) -> str:
        with winapi.pinned_directory(self.backup_dir, create=True) as parent:
            name = self._backup_name(path, digest)
            try:
                winapi.atomic_file(parent, name, content, replace=replace)
            except FileExistsError:
                with winapi.checked_file(parent, name) as (handle, _):
                    if winapi.read_open_file(handle, len(content)) != content:
                        raise OSError("现有备份内容与待记录的基线不一致")
            return str(parent.path / name)

    def _read_backup(self, path: Path, backup: str, digest: str, size: int, limit: int) -> bytes:
        if not _SHA256.fullmatch(digest) or not 0 <= size <= limit:
            raise OSError("备份哈希、大小或范围无效")
        name = self._backup_name(path, digest)
        if not backup or winapi.safe_file_path(backup) != self.backup_dir / name:
            raise OSError("备份不属于此受保护文件")
        with winapi.pinned_directory(self.backup_dir) as parent:
            with winapi.checked_file(parent, name) as (handle, info):
                if info.size != size:
                    raise OSError("备份大小与记录不符")
                content = winapi.read_open_file(handle, size)
        if len(content) != size or hashlib.sha256(content).hexdigest() != digest:
            raise OSError("备份 SHA256 与记录不符")
        return content

    def capture_policy(self, path: str, content: bytes, *, approved: bool) -> bool:
        path = str(winapi.safe_file_path(path))
        key = winapi.norm_path(path)
        with self._lock:
            if self._load_error:
                raise OSError(self._load_error)
            if key != self._policy_path:
                raise OSError("仅能记录已配置的规则文件")
            digest = hashlib.sha256(content).hexdigest()
            previous = self._entries.get(key)
            if previous and previous.sha256 == digest:
                try:
                    self._read_backup(Path(path), previous.backup, digest, len(content), MAX_BACKUP_FILE)
                    return True
                except OSError:
                    if not approved:
                        raise
            if not approved:
                return False
            if len(content) > MAX_BACKUP_FILE:
                raise OSError("规则基线超过备份大小上限")
            backup = self._write_backup(Path(path), content, digest, replace=True)
            self._entries[key] = VaultEntry(path=path, kind="file", backup=backup, sha256=digest,
                                           size=len(content), captured=time.time())
            try:
                self._save()
            except OSError:
                if previous is None:
                    self._entries.pop(key)
                else:
                    self._entries[key] = previous
                raise
            if previous and _SHA256.fullmatch(previous.sha256) and previous.sha256 != digest:
                name = self._backup_name(path, previous.sha256)
                if previous.backup == str(self.backup_dir / name):
                    with winapi.pinned_directory(self.backup_dir) as parent:
                        try:
                            with winapi.checked_file(parent, name, delete=True) as (handle, _):
                                winapi.delete_open_file(handle)
                        except FileNotFoundError:
                            pass
            return True

    def _excluded(self, path: Path) -> bool:
        return self.is_policy_file(path) or path.is_relative_to(self.root)

    def _capture_target(self, target: FileTarget, *, expected: str = "") -> VaultEntry:
        entry = VaultEntry(path=target.path, kind=target.kind, captured=time.time())
        try:
            path = winapi.safe_file_path(target.path)
            if self._excluded(path) or path == Path(path.anchor):
                raise OSError("不能采集保护库或卷根目录")
            if target.kind == "dir":
                self._capture_dir(target, path, entry)
            else:
                self._capture_file(target, path, entry, MAX_BACKUP_FILE, expected)
        except FileNotFoundError:
            entry.exists = False
        except OSError as exc:
            entry.error = str(exc)
            entry.partial = True
        return entry

    def _capture_file(self, target: FileTarget, path: Path, entry: VaultEntry,
                      limit: int, expected: str = "") -> None:
        with winapi.pinned_directory(path.parent) as parent:
            with winapi.checked_file(parent, path.name) as (handle, info):
                entry.size, entry.mtime_ns = info.size, info.mtime_ns
                if target.kind == "file" and info.size > limit and info.size <= MAX_FILE_HASH:
                    digest = self._hash_open_file(handle, info.size)
                    entry.partial = target.action == "restore"
                elif info.size > limit:
                    entry.partial = True
                    if not expected:
                        entry.identity, entry.parent_identity = info.identity, parent.identity
                    return
                else:
                    content = winapi.read_open_file(handle, limit)
                    if len(content) != info.size:
                        raise OSError("采集时文件大小已改变")
                    digest = hashlib.sha256(content).hexdigest()
                if expected and digest != expected:
                    raise OSError("内容与已记录的基线不一致")
                if info.size <= limit and target.action == "restore":
                    entry.backup = self._write_backup(path, content, digest)
                entry.sha256, entry.identity, entry.parent_identity = digest, info.identity, parent.identity

    @staticmethod
    def _hash_open_file(handle: int, size: int) -> str:
        digest = hashlib.sha256()
        with winapi.file_stream(handle) as stream:
            stream.seek(0)
            remaining = size
            while remaining:
                block = stream.read(min(remaining, 1024 * 1024))
                if not block:
                    raise OSError("校验时文件缩短")
                digest.update(block)
                remaining -= len(block)
            if stream.read(1):
                raise OSError("校验时文件增长")
        return digest.hexdigest()

    def _capture_dir(self, target: FileTarget, root: Path, entry: VaultEntry) -> None:
        count, budget = 0, MAX_DIR_BYTES

        def collect(parent: winapi.PinnedDirectory, depth: int) -> None:
            nonlocal count, budget
            with os.scandir(parent.path) as scanned:
                for child in scanned:
                    if count >= MAX_DIR_ENTRIES:
                        entry.partial = True
                        return
                    count += 1
                    path = parent.path / child.name
                    if self._excluded(path):
                        continue
                    try:
                        info = child.stat(follow_symlinks=False)
                        if info.st_file_attributes & 0x400:
                            entry.partial = True
                        elif stat.S_ISDIR(info.st_mode) and depth < 32:
                            with winapi.pinned_child(parent, child.name) as directory:
                                collect(directory, depth + 1)
                        elif stat.S_ISREG(info.st_mode):
                            item = VaultEntry(str(path), "file")
                            self._capture_file(target, path, item, min(MAX_DIR_FILE_SIZE, budget))
                            entry.partial |= item.partial
                            if item.sha256:
                                budget -= item.size
                            entry.files[str(path.relative_to(root)).lower()] = item.to_dict()
                        else:
                            entry.partial = True
                    except OSError as exc:
                        entry.partial = True
                        entry.error = str(exc)

        with winapi.pinned_directory(root) as directory:
            entry.identity = directory.identity
            collect(directory, 0)

    def _member_path(self, root: Path, rel: str, item: dict) -> Path:
        parts = Path(rel)
        if parts.anchor or not parts.parts:
            raise OSError("目录基线含无效的相对路径")
        path = winapi.safe_file_path(root / parts)
        recorded = winapi.safe_file_path(item.get("path") or "")
        if recorded != path or self._excluded(path):
            raise OSError("目录基线中的目标路径不匹配")
        return recorded

    def _verify_file(self, path: Path, digest: str, size: int, identity: tuple[int, ...],
                     parent_identity: tuple[int, ...], limit: int) -> str:
        try:
            with winapi.pinned_directory(path.parent) as parent:
                if parent_identity and parent.identity != parent_identity:
                    return "父目录已更换"
                with winapi.checked_file(parent, path.name) as (handle, info):
                    if identity and info.identity != identity:
                        return "文件对象已更换"
                    if size != info.size:
                        return "内容被修改（大小变化）"
                    if digest and (size > limit or self._hash_open_file(handle, size) != digest):
                        return "内容被修改或超出校验上限"
        except FileNotFoundError:
            return "文件缺失"
        except OSError as exc:
            return f"无法校验：{exc}"
        return ""

    def verify_target(self, target: FileTarget) -> str:
        with self._lock:
            entry = self._entries.get(winapi.norm_path(target.path))
            return self._verify_entry(target, entry) if entry is not None else "没有已记录的基线"

    def _verify_entry(self, target: FileTarget, entry: VaultEntry) -> str:
        if entry.kind != target.kind:
            return "基线类型与现行规则不符"
        if entry.error:
            return entry.error
        if not entry.exists:
            return ""
        path = Path(target.path)
        if target.kind == "file":
            return self._verify_file(path, entry.sha256, entry.size, entry.identity,
                                     entry.parent_identity, MAX_FILE_HASH)
        try:
            with winapi.pinned_directory(path) as root:
                if entry.identity and root.identity != entry.identity:
                    return "保护目录已更换"
                for rel, item in entry.files.items():
                    member = self._member_path(path, rel, item)
                    problem = self._verify_file(member, str(item.get("sha256") or ""), int(item.get("size") or 0),
                                                _identity(item.get("identity")), _identity(item.get("parent_identity")),
                                                MAX_DIR_FILE_SIZE)
                    if problem:
                        return f"{problem}：{rel}"
        except (OSError, TypeError, ValueError) as exc:
            return f"无法校验目录：{exc}"
        return ""

    def _restore_baseline(self, target: FileTarget) -> VaultEntry:
        entry = self._entries.get(winapi.norm_path(target.path))
        if self._load_error:
            raise OSError(self._load_error)
        if target not in self._targets or target.action != "restore":
            raise OSError("现行规则没有授权还原此目标")
        if entry is None or entry.kind != target.kind or not entry.identity:
            raise OSError("缺少可核验的基线或对象身份")
        return entry

    def restore(self, path: str, target: FileTarget | None = None) -> tuple[bool, str]:
        result, detail = self.restore_result(path, target)
        return result in ("restored", "unchanged"), detail

    def restore_result(self, path: str, target: FileTarget | None = None, *,
                       authorize_write: Callable[[], None] | None = None) -> tuple[str, str]:
        written = False
        with self._lock:
            try:
                leaf = winapi.safe_file_path(path)
                if self._excluded(leaf):
                    raise OSError("规则和备份库文件不自动还原")
                target = target or next(iter(self.targets_for(path)), None)
                if target is None:
                    raise OSError("没有该路径的保护规则")
                entry = self._restore_baseline(target)
                root = winapi.safe_file_path(target.path)
                if target.kind == "file":
                    if leaf != root:
                        raise OSError("目标与保护路径不匹配")
                    written, identity = self._restore_file(root, entry.to_dict(), MAX_BACKUP_FILE, authorize_write)
                    if identity != entry.identity:
                        previous, entry.identity = entry.identity, identity
                        try:
                            self._save()
                        except OSError:
                            entry.identity = previous
                            raise
                else:
                    rel = str(leaf.relative_to(root)).lower()
                    item = entry.files.get(rel)
                    if not isinstance(item, dict):
                        raise OSError("该文件没有受保护的备份")
                    member = self._member_path(root, rel, item)
                    with winapi.pinned_directory(root) as directory:
                        if directory.identity != entry.identity:
                            raise OSError("保护目录已更换，拒绝还原")
                        written, identity = self._restore_file(member, item, MAX_DIR_FILE_SIZE, authorize_write)
                    if identity != _identity(item.get("identity")):
                        previous, item["identity"] = item["identity"], identity
                        try:
                            self._save()
                        except OSError:
                            item["identity"] = previous
                            raise
            except winapi.WriteCancelled as exc:
                return "cancelled", str(exc)
            except (OSError, TypeError, ValueError, OverflowError) as exc:
                if written:
                    return "partial", f"内容已恢复，但新对象身份未保存：{exc}"
                return "failed", str(exc)
        if written:
            return "restored", "已从 SHA256 校验通过的备份还原"
        return "unchanged", "内容已与备份一致，未写入"

    def _restore_file(self, path: Path, item: dict, limit: int,
                      authorize_write: Callable[[], None] | None) -> tuple[bool, tuple[int, ...]]:
        identity = _identity(item.get("identity"))
        parent_identity = _identity(item.get("parent_identity"))
        if not identity or not parent_identity:
            raise OSError("缺少可核验的文件或父目录身份")
        digest = str(item.get("sha256") or "")
        size = int(item.get("size") or 0)
        content = self._read_backup(path, str(item.get("backup") or ""), digest, size, limit)
        with winapi.pinned_directory(path.parent) as parent:
            if parent.identity != parent_identity:
                raise OSError("父目录已更换，拒绝还原")
            with ExitStack() as opened:
                try:
                    handle, info = opened.enter_context(winapi.checked_file(parent, path.name, write=True))
                except FileNotFoundError:
                    return True, winapi.atomic_file(parent, path.name, content, replace=False,
                                                   authorize_write=authorize_write)
                if info.identity != identity:
                    raise OSError("同名文件不是原保护对象，拒绝覆盖")
                if info.size == size and winapi.read_open_file(handle, size) == content:
                    return False, identity
                if authorize_write is not None:
                    authorize_write()
                winapi.write_open_file(handle, content)
                if winapi.read_open_file(handle, size) != content:
                    raise OSError("写入后的目标与已核验备份不符")
                return True, identity

    def restore_tree(self, target: FileTarget, *,
                     authorize_write: Callable[[], None] | None = None) -> tuple[int, int, str]:
        with self._lock:
            ok = failed = 0
            last_error = ""
            try:
                entry = self._restore_baseline(target)
                root = winapi.safe_file_path(target.path)
                if target.kind != "dir" or self._excluded(root):
                    raise OSError("不支持还原此目录")
                with winapi.pinned_directory(root) as directory:
                    if directory.identity != entry.identity:
                        raise OSError("保护目录已更换，拒绝还原")
                    if entry.partial:
                        failed, last_error = 1, "目录基线不完整"
                    changed = []
                    for rel, item in entry.files.items():
                        try:
                            member = self._member_path(root, rel, item)
                            written, identity = self._restore_file(member, item, MAX_DIR_FILE_SIZE, authorize_write)
                            ok += int(written)
                            if identity != _identity(item.get("identity")):
                                changed.append((item, item["identity"]))
                                item["identity"] = identity
                        except winapi.WriteCancelled as exc:
                            failed += 1
                            last_error = f"{rel}: {exc}；其余文件未处理"
                            break
                        except (OSError, TypeError, ValueError, OverflowError) as exc:
                            failed += 1
                            last_error = f"{rel}: {exc}"
                    if changed:
                        try:
                            self._save()
                        except OSError:
                            for item, identity in changed:
                                item["identity"] = identity
                            raise
            except (OSError, TypeError, ValueError, OverflowError) as exc:
                failed += 1
                last_error = str(exc)
            return ok, failed, last_error

    def status(self) -> dict[str, Any]:
        with self._lock:
            entries = list(self._entries.values())
        backups = 0
        bytes_total = 0
        partial = 0
        for entry in entries:
            if entry.partial:
                partial += 1
            if entry.kind == "file":
                paths = [entry.backup] if entry.backup else []
            else:
                paths = [item.get("backup", "") for item in entry.files.values()]
            for backup in paths:
                if not backup:
                    continue
                backups += 1
                try:
                    bytes_total += os.path.getsize(backup)
                except OSError:
                    pass
        return {"targets": len(self._targets), "baselines": len(entries),
                "backups": backups, "backup_bytes": bytes_total, "partial": partial,
                "meta_path": str(self.meta_path)}


# ---------------------------------------------------------------- 命令行解析
def parse_autostart_command(command: str) -> str:
    """从自启动命令行里解析出可扫描的目标路径（尽力而为，返回原串说明失败）。"""
    text = str(command or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        candidate = text[1:end] if end > 0 else text[1:]
    else:
        candidate = text.split(" ", 1)[0]
    candidate = os.path.expandvars(candidate.strip())
    return candidate


def parse_service_image_path(command: str) -> str:
    text = str(command or "").strip()
    if not text:
        return ""
    text = text.replace("/", "\\")
    if text.lower().startswith("\\??\\"):
        text = text[4:]
    if text.lower().startswith("\\systemroot\\"):
        text = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), text[len("\\SystemRoot\\"):])
    elif text.lower().startswith("system32\\"):
        text = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), text)
    elif text.lower().startswith("system32/"):
        text = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), text)
    if text.startswith('"'):
        end = text.find('"', 1)
        text = text[1:end] if end > 0 else text[1:]
    else:
        text = text.split(" ", 1)[0]
    return os.path.expandvars(text.strip())


def parse_task_xml(data: bytes) -> tuple[str, str]:
    """解析计划任务 XML，返回第一条 Exec 的 (Command, Arguments)。"""
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return "", ""
    for element in root.iter():
        tag = str(element.tag).rsplit("}", 1)[-1]
        if tag != "Exec":
            continue
        command = arguments = ""
        for child in element:
            child_tag = str(child.tag).rsplit("}", 1)[-1]
            if child_tag == "Command" and child.text:
                command = child.text.strip()
            elif child_tag == "Arguments" and child.text:
                arguments = child.text.strip()
        if command:
            return os.path.expandvars(command), arguments
    return "", ""


def read_task_command(task_name: str) -> tuple[str, str]:
    """从 C:\\Windows\\System32\\Tasks\\<name> 的 XML 里取第一条 Exec 的 Command/Arguments。"""
    name = str(task_name or "").strip().lstrip("\\")
    if not name:
        return "", ""
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    path = Path(system_root) / "System32" / "Tasks" / name
    try:
        if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
            return "", ""
        return parse_task_xml(path.read_bytes())
    except OSError:
        return "", ""


# ---------------------------------------------------------------- 处置动作
def quarantine_file(quarantine: Any, path: str | Path, result: Any, *,
                    max_bytes: int, parent_identity: tuple[int, int, int] | None = None,
                    file_identity: tuple[int, int, int] | None = None,
                    authorize_write: Callable[[], None] | None = None) -> tuple[str, str]:
    source = Path(path)
    try:
        with winapi.pinned_directory(source.parent) as parent:
            if parent_identity is not None and parent.identity != parent_identity:
                return "failed", "文件父目录已更换，未处置"
            with winapi.checked_file(parent, source.name, delete=True) as (handle, info):
                if file_identity is not None and info.identity != file_identity:
                    return "failed", "文件对象已更换，未处置"
                if info.size != result.size or not 0 < info.size <= max_bytes:
                    return "failed", "文件大小已变化或超过隔离上限，未处置"
                data = winapi.read_open_file(handle, info.size)
                if len(data) != info.size or hashlib.sha256(data).hexdigest() != result.sha256:
                    return "failed", "文件内容已变化或无法核对，未处置"
                if authorize_write is not None:
                    authorize_write()
                quarantine.add_bytes(str(source), data, result.sha256, result.verdict.value,
                                     result.score, result.reasons[:5])
                if quarantine.read_bytes(result.sha256) != data:
                    return "failed", "隔离副本校验失败，未删除原件"
                try:
                    if authorize_write is not None:
                        authorize_write()
                    winapi.delete_open_file(handle)
                except winapi.WriteCancelled as exc:
                    return "partial", f"已核对隔离副本，未删除原件：{exc}"
                except OSError as exc:
                    return "partial", f"已核对隔离副本，但删除原件失败：{exc}"
    except winapi.WriteCancelled as exc:
        return "cancelled", str(exc)
    except (OSError, ValueError) as exc:
        return "failed", f"隔离失败，未删除原件：{exc}"
    return "quarantined", ""


def remove_autostart_value(key: str, name: str) -> tuple[bool, str]:
    return winapi.delete_reg_value(key, name)
