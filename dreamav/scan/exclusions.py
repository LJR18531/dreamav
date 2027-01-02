"""路径豁免（原「扫描排除」，现并入信任区）：用户明确指定不扫描的目录/文件。

只影响 GUI/计划扫描的文件枚举；不改变 R3 实时监控、不改变引擎本身的判定。
排除项按绝对路径前缀匹配；目录项包含其全部子项。禁止把磁盘根目录/系统关键目录
加为排除项，避免用户误操作把整机扫描变成空扫。
"""

from __future__ import annotations

import json
import os
import tempfile
import time
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..config import DATA_DIR

EXCLUSIONS_FILE = DATA_DIR / "exclusions.json"
_MAX = 200


def _path(file_path: Path | str | None = None) -> Path:
    return Path(file_path) if file_path else EXCLUSIONS_FILE


def _read(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        data = data.get("items")
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict) and item.get("path")]


def _write(path: Path, items: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"version": 1, "items": items[:_MAX]},
                         ensure_ascii=False, indent=2)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def _norm(value: str | Path) -> str:
    text = os.path.expandvars(str(value or "").strip().strip('"').strip("'"))
    text = os.path.expanduser(text)
    if not os.path.isabs(text):
        text = os.path.abspath(text)
    return os.path.normcase(os.path.abspath(text)).rstrip("\\/") or "\\"


def _critical_dirs() -> list[str]:
    """返回不允许作为排除项的系统关键目录（含其全部子目录）。"""
    system = _norm(os.environ.get("SystemRoot") or r"C:\Windows")
    roots = [
        os.path.join(system, name)
        for name in ("System32", "SysWOW64", "WinSxS", "Boot", "servicing")
    ]
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env)
        if base:
            roots.append(os.path.join(base, "Windows Defender"))
    program_data = os.environ.get("ProgramData")
    if program_data:
        roots.append(os.path.join(program_data, "Microsoft", "Windows Defender"))
    return [_norm(item) for item in roots]


def _forbidden(path: str) -> str:
    norm = _norm(path)
    drive, tail = os.path.splitdrive(norm)
    if not tail or tail == "\\":
        return "不能把整个磁盘根目录加入目录信任"
    system = _norm(os.environ.get("SystemRoot") or r"C:\Windows")
    if norm == system or system.startswith(norm + "\\"):
        return "不能把 Windows 系统目录或其上级目录加入信任"
    for critical in _critical_dirs():
        if norm == critical or norm.startswith(critical + "\\"):
            return "不能把 Windows 系统关键目录（System32/SysWOW64/WinSxS 等）加入信任"
    return ""


def list_items(file_path: Path | str | None = None) -> list[dict[str, Any]]:
    return _read(_path(file_path))


def add(path: str, *, kind: str = "auto",
        file_path: Path | str | None = None) -> dict[str, Any]:
    raw = str(path or "").strip().strip('"').strip("'")
    if not raw:
        raise ValueError("路径不能为空")
    resolved = os.path.abspath(os.path.expandvars(os.path.expanduser(raw)))
    if not os.path.exists(resolved):
        raise ValueError("路径不存在（请先创建或选择已有文件/目录）")
    error = _forbidden(resolved)
    if not error:
        try:
            real = os.path.realpath(resolved)
        except OSError:
            real = resolved
        if os.path.normcase(real) != os.path.normcase(resolved):
            error = _forbidden(real)
    if error:
        raise ValueError(error)
    item = {
        "id": uuid.uuid4().hex[:10],
        "path": resolved,
        "kind": "dir" if os.path.isdir(resolved) else "file",
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    target = _path(file_path)
    items = _read(target)
    key = _norm(resolved)
    if any(_norm(row.get("path") or "") == key for row in items):
        raise ValueError("该路径已在信任列表中")
    if len(items) >= _MAX:
        raise ValueError(f"最多 {_MAX} 个路径豁免项")
    items.append(item)
    _write(target, items)
    return item


def remove(item_id: str, file_path: Path | str | None = None) -> bool:
    target = _path(file_path)
    items = _read(target)
    kept = [item for item in items if str(item.get("id")) != str(item_id)]
    _write(target, kept)
    return len(kept) != len(items)


def clear(file_path: Path | str | None = None) -> int:
    target = _path(file_path)
    items = _read(target)
    _write(target, [])
    return len(items)


def _fast_norm(value: str | Path) -> str:
    """Normalize an already-resolved scan candidate without re-expanding env/quotes."""
    text = os.fspath(value)
    if not os.path.isabs(text):
        text = os.path.abspath(text)
    else:
        text = os.path.normpath(text)
    return os.path.normcase(text).rstrip("\\/") or "\\"


class ExclusionMatcher:
    """Precompiled exclusion prefixes for hot per-file matching loops."""

    __slots__ = ("_prefixes",)

    def __init__(self, items: Iterable[dict[str, Any] | str]) -> None:
        prefixes: list[str] = []
        for item in items:
            raw = item.get("path") if isinstance(item, dict) else item
            base = _norm(raw or "")
            if not base:
                continue
            # 防止被手工改坏的排除文件把磁盘根目录或系统关键目录当作排除项。
            if _forbidden(base):
                continue
            prefixes.append(base)
        # Longest prefix first keeps nested exclusions a little cheaper.
        prefixes.sort(key=len, reverse=True)
        self._prefixes = tuple(prefixes)

    def __bool__(self) -> bool:
        return bool(self._prefixes)

    def matches(self, path: str | Path) -> bool:
        if not self._prefixes:
            return False
        target = _fast_norm(path)
        for base in self._prefixes:
            if target == base or target.startswith(base + "\\"):
                return True
        return False


def compile_matcher(items: Iterable[dict[str, Any] | str]) -> ExclusionMatcher:
    return ExclusionMatcher(items)


def is_excluded(path: str | Path, items: Iterable[dict[str, Any]] | None = None) -> bool:
    target = _norm(path)
    for item in (items if items is not None else list_items()):
        base = _norm(item.get("path") or "")
        if not base:
            continue
        # 防止被手工改坏的排除文件把磁盘根目录或系统关键目录当作排除项。
        if _forbidden(base):
            continue
        if target == base or target.startswith(base + "\\"):
            return True
    return False


def status(file_path: Path | str | None = None) -> dict[str, Any]:
    items = list_items(file_path)
    return {
        "ok": True,
        "items": items,
        "count": len(items),
        "note": "路径豁免只影响手动/定时扫描的文件枚举；R3 主动防御不受影响。",
    }
