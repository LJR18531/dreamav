"""用户态诱饵：只管理已登记对象，改动只告警。"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from ..config import DATA_DIR
from . import winapi

DECOY_DIR_NAME = "DreamAV 勒索诱饵"
MANIFEST_NAME = "decoys.json"
MAX_MANIFEST_BYTES = 64 * 1024
DEFAULT_DECOYS = (
    ("重要合同_2026.docx", "合同备份说明：此文件由 DreamAV 创建，用于检测勒索软件批量改写。\n"),
    ("财务数据_Q4.xlsx", "财务数据占位：此文件由 DreamAV 创建，不包含真实数据。\n"),
    ("项目计划.pdf", "项目计划占位：此文件由 DreamAV 创建，不包含真实数据。\n"),
    ("家庭照片备份.jpg", "照片备份占位：此文件由 DreamAV 创建，不包含真实数据。\n"),
    ("客户名单.csv", "客户名单占位：此文件由 DreamAV 创建，不包含真实数据。\n"),
    ("数据库备份.sql", "-- DreamAV 勒索诱饵，不包含真实数据。\n"),
)
_CONTENT = {name: text.encode("utf-8") for name, text in DEFAULT_DECOYS}


def _valid_identity(value: Any) -> bool:
    return isinstance(value, list) and len(value) == 3 and all(type(x) is int and x >= 0 for x in value)


class DecoyManager:
    def __init__(self, manifest_path: Path | str | None = None, root_dir: Path | str | None = None) -> None:
        self.manifest_path = Path(manifest_path or DATA_DIR / "guard" / MANIFEST_NAME).absolute()
        self.root = Path(root_dir or Path(os.environ.get("USERPROFILE") or Path.home()) / "Documents" / DECOY_DIR_NAME).absolute()
        self._lock = threading.RLock()
        self._error = ""
        self._manifest: dict[str, Any] = {"version": 2, "root": str(self.root), "root_identity": [],
                                         "installed_at": "", "files": {}}
        try:
            with winapi.pinned_directory(self.manifest_path.parent) as parent:
                with winapi.checked_file(parent, self.manifest_path.name) as (handle, _):
                    manifest = json.loads(winapi.read_open_file(handle, MAX_MANIFEST_BYTES).decode("utf-8"))
            if (not isinstance(manifest, dict) or type(manifest.get("version")) is not int
                    or manifest["version"] != 2 or manifest.get("root") != str(self.root)
                    or not isinstance(manifest.get("installed_at"), str)
                    or not isinstance(manifest.get("files"), dict)
                    or manifest["files"] and not _valid_identity(manifest.get("root_identity"))
                    or any(name not in _CONTENT or not _valid_identity(identity)
                           for name, identity in manifest["files"].items())):
                raise ValueError("诱饵清单不可核验（旧清单也不自动认领），保留原文件")
            self._manifest = manifest
        except FileNotFoundError:
            pass
        except (OSError, ValueError, RecursionError) as exc:
            self._error = str(exc)

    @property
    def enabled(self) -> bool:
        with self._lock:
            return bool(self._manifest["files"])

    def _save(self, directory: winapi.PinnedDirectory, files: dict[str, list[int]]) -> None:
        manifest = {"version": 2, "root": str(self.root), "root_identity": list(directory.identity) if files else [],
                    "installed_at": (self._manifest["installed_at"] or time.strftime("%Y-%m-%d %H:%M:%S")) if files else "",
                    "files": files}
        content = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
        with winapi.pinned_directory(self.manifest_path.parent, create=True) as parent:
            winapi.atomic_file(parent, self.manifest_path.name, content, replace=True)
        self._manifest = manifest

    def _check_root(self, directory: winapi.PinnedDirectory) -> None:
        if self._manifest["files"] and list(directory.identity) != self._manifest["root_identity"]:
            raise OSError("诱饵目录已更换，拒绝操作新目录")

    def _check_config(self) -> None:
        if self._error:
            raise OSError(self._error)
        root = winapi.safe_file_path(self.root)
        if root == Path(root.anchor) or self.manifest_path.is_relative_to(root):
            raise OSError("诱饵目录不得是卷根或包含管理清单")

    def _create(self, directory: winapi.PinnedDirectory, name: str) -> None:
        with winapi.checked_file(directory, name, write=True, create=True, delete=True) as (handle, info):
            try:
                winapi.write_open_file(handle, _CONTENT[name])
                self._save(directory, {**self._manifest["files"], name: list(info.identity)})
            except OSError as exc:
                try:
                    winapi.delete_open_file(handle)
                except OSError as cleanup:
                    raise OSError(f"登记失败：{exc}；未登记文件清理失败：{cleanup}") from cleanup
                raise

    def _finish(self, errors: dict[str, str], **counts: int) -> dict[str, Any]:
        return {**self.status(), **counts, "operation_errors": errors}

    def install(self, count: int = len(DEFAULT_DECOYS)) -> dict[str, Any]:
        with self._lock:
            self._check_config()
            count = max(1, min(len(DEFAULT_DECOYS), int(count)))
            errors = {}
            with winapi.pinned_directory(self.root, create=not self.enabled) as directory:
                self._check_root(directory)
                for name in tuple(_CONTENT)[:count]:
                    if name not in self._manifest["files"]:
                        try:
                            self._create(directory, name)
                        except OSError as exc:
                            errors[name] = str(exc)
            return self._finish(errors)

    def repair(self) -> dict[str, Any]:
        with self._lock:
            self._check_config()
            if not self.enabled:
                raise OSError("没有已登记的诱饵可修复")
            errors = {}
            with winapi.pinned_directory(self.root) as directory:
                self._check_root(directory)
                for name, expected in self._manifest["files"].items():
                    try:
                        with winapi.checked_file(directory, name, write=True) as (handle, info):
                            if list(info.identity) != expected:
                                raise OSError("同名文件不是原诱饵，未覆盖")
                            content = _CONTENT[name]
                            if info.size != len(content) or winapi.read_open_file(handle, len(content)) != content:
                                winapi.write_open_file(handle, content)
                                if winapi.read_open_file(handle, len(content)) != content:
                                    raise OSError("写入后内容不一致")
                    except FileNotFoundError:
                        try:
                            self._create(directory, name)
                        except OSError as exc:
                            errors[name] = str(exc)
                    except OSError as exc:
                        errors[name] = str(exc)
            return self._finish(errors)

    def remove(self) -> dict[str, Any]:
        with self._lock:
            self._check_config()
            errors = {}
            removed = 0
            if self.enabled:
                with winapi.pinned_directory(self.root) as directory:
                    self._check_root(directory)
                    for name, expected in self._manifest["files"].items():
                        try:
                            try:
                                with winapi.checked_file(directory, name, delete=True) as (handle, info):
                                    if list(info.identity) != expected:
                                        raise OSError("同名文件不是原诱饵，未删除")
                                    winapi.delete_open_file(handle)
                                removed += 1
                            except FileNotFoundError:
                                pass
                            files = dict(self._manifest["files"])
                            files.pop(name)
                            self._save(directory, files)
                        except OSError as exc:
                            errors[name] = str(exc)
            return self._finish(errors, removed=removed)

    def expected_paths(self) -> set[str]:
        with self._lock:
            return {winapi.norm_path(self.root / name) for name in self._manifest["files"]}

    def matches(self, path: str | Path) -> bool:
        return winapi.norm_path(path) in self.expected_paths()

    def _state(self, directory: winapi.PinnedDirectory, name: str, expected: list[int]) -> str:
        try:
            with winapi.checked_file(directory, name) as (handle, info):
                content = _CONTENT[name]
                if (list(info.identity) != expected or info.size != len(content)
                        or winapi.read_open_file(handle, len(content)) != content):
                    return "changed"
        except FileNotFoundError:
            return "missing"
        return "intact"

    def state_for(self, path: str | Path) -> str | None:
        key = winapi.norm_path(path)
        with self._lock:
            for name, identity in self._manifest["files"].items():
                if winapi.norm_path(self.root / name) == key:
                    try:
                        with winapi.pinned_directory(self.root) as directory:
                            self._check_root(directory)
                            return self._state(directory, name, identity)
                    except FileNotFoundError:
                        return "missing"
                    except OSError:
                        return "unavailable"
        return None

    def status(self) -> dict[str, Any]:
        with self._lock:
            registered = self._manifest["files"]
            states: dict[str, str] = {}
            errors: dict[str, str] = {}
            reachable = False
            if registered:
                try:
                    with winapi.pinned_directory(self.root) as directory:
                        self._check_root(directory)
                        reachable = True
                        for name, identity in registered.items():
                            try:
                                states[name] = self._state(directory, name, identity)
                            except OSError as exc:
                                errors[name] = str(exc)
                except FileNotFoundError:
                    states = dict.fromkeys(registered, "missing")
                except OSError as exc:
                    errors["root"] = str(exc)
            files = [{"name": name, "path": str(self.root / name), "state": states.get(name, "unavailable"),
                      "exists": states[name] != "missing" if name in states else None, "changed": states.get(name) == "changed",
                      "size": len(_CONTENT[name]), "sha256": hashlib.sha256(_CONTENT[name]).hexdigest()}
                     for name in registered]
            return {"enabled": bool(registered), "root": str(self.root), "files": files, "count": len(files),
                    "missing": sum(state == "missing" for state in states.values()),
                    "changed": sum(state == "changed" for state in states.values()),
                    "installed_at": self._manifest["installed_at"], "reachable": reachable,
                    "error": self._error, "check_errors": errors,
                    "note": "诱饵只告警，不阻止加密；请勿把真实重要文件放进此目录。"}
