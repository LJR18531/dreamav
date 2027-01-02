"""垃圾与临时文件清理（原创小工具，白名单目录 + 严格确认 + 清理清单备份）。

只处理明确列入白名单的临时/缓存目录中的**普通文件**，不删除目录、不遍历重解析点/符号
链接、不清理系统关键目录或用户文档目录：

- ``scan_junk`` 只读：列出白名单目录中超过最小保留时长（默认用户/Windows 临时目录 7 天，
  崩溃转储 1 天）的普通文件，按大小排序，最多展示 200 项、扫描总量上限 2 GiB；
- ``clean_junk`` 必须 ``confirm is True``：逐项重新校验路径仍在白名单根内、非符号链接/
  重解析点、仍为普通文件、修改时间与大小未变化，先写入 JSON 清理清单（仅记录路径/大小/
  修改时间，不保留文件内容）再仅删除所选文件；单文件失败/变化进入跳过或失败列表；
- 不调用 shell、不递归删除目录、不触碰回收站；所有参数可注入便于离线测试。
"""
from __future__ import annotations

import json
import os
import re
import stat
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

_DEFAULT_AGE_HOURS = 168.0
_CRASH_AGE_HOURS = 24.0
_MAX_SCAN_FILES = 5000
_MAX_LIST_ITEMS = 200
_MAX_CLEAN_FILES = 200
_MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
_MAX_SCAN_ENTRIES = 20000
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _format_size(size: int) -> str:
    n = float(max(0, int(size or 0)))
    if n < 1024:
        return f"{int(n)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        n /= 1024.0
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if n >= 100 else f"{n:.1f} {unit}"
    return f"{int(size)} B"


def _iso_time(ts: float) -> str:
    from datetime import datetime
    try:
        return datetime.fromtimestamp(float(ts)).astimezone().isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return ""


def _is_reparse(st: os.stat_result) -> bool:
    try:
        if stat.S_ISLNK(st.st_mode):
            return True
        return bool(getattr(st, "st_file_attributes", 0) & 0x400)
    except Exception:  # noqa: BLE001
        return True


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(path)))


def _default_roots() -> list[dict[str, Any]]:
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    local = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
    temp = os.environ.get("TEMP") or os.environ.get("TMP") or os.path.join(local, "Temp")
    return [
        {"id": "user_temp", "label": "用户临时目录", "path": temp,
         "min_age_hours": _DEFAULT_AGE_HOURS, "exts": []},
        {"id": "windows_temp", "label": "Windows 临时目录", "path": os.path.join(system_root, "Temp"),
         "min_age_hours": _DEFAULT_AGE_HOURS, "exts": []},
        {"id": "crash_dumps", "label": "应用崩溃转储", "path": os.path.join(local, "CrashDumps"),
         "min_age_hours": _CRASH_AGE_HOURS, "exts": [".dmp"]},
        {"id": "minidump", "label": "系统蓝屏小转储", "path": os.path.join(system_root, "Minidump"),
         "min_age_hours": _DEFAULT_AGE_HOURS, "exts": [".dmp"]},
        {"id": "inetcache", "label": "系统网页缓存（IE/INetCache）",
         "path": os.path.join(local, "Microsoft", "Windows", "INetCache", "IE"),
         "min_age_hours": _DEFAULT_AGE_HOURS, "exts": []},
    ]


def _normalize_roots(roots: list[Any] | None) -> list[dict[str, Any]]:
    raw_roots = _default_roots() if roots is None else roots
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    if not isinstance(raw_roots, (list, tuple)):
        return out
    for item in raw_roots:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "").strip()
        if not path or _CTRL_RE.search(path) or "\x00" in path:
            continue
        try:
            if not os.path.isabs(path):
                continue
            norm = _norm(path)
        except (OSError, ValueError):
            continue
        if norm in seen:
            continue
        try:
            min_age = float(item.get("min_age_hours", _DEFAULT_AGE_HOURS))
        except (TypeError, ValueError):
            min_age = _DEFAULT_AGE_HOURS
        if min_age < 0:
            min_age = 0.0
        exts_raw = item.get("exts") or []
        exts: tuple[str, ...] = ()
        if isinstance(exts_raw, (list, tuple)):
            exts = tuple(sorted({str(e).strip().lower() for e in exts_raw
                                 if str(e).strip().startswith(".") and len(str(e)) <= 16}))
        out.append({
            "id": str(item.get("id") or "custom")[:40],
            "label": str(item.get("label") or "临时目录")[:80],
            "path": path,
            "min_age_hours": min_age,
            "exts": exts,
            "_norm": norm,
        })
        seen.add(norm)
        if len(out) >= 20:
            break
    return out


def _within(path: str, root: str) -> bool:
    try:
        norm_path = _norm(path)
        norm_root = _norm(root)
        if norm_path == norm_root:
            return False
        return os.path.commonpath([norm_path, norm_root]) == norm_root
    except (ValueError, OSError):
        return False


def _root_for(path: str, roots: list[dict[str, Any]]) -> dict[str, Any] | None:
    matches = [r for r in roots if _within(path, r["path"])]
    if not matches:
        return None
    return max(matches, key=lambda r: len(r["path"]))


def _has_reparse_ancestor(path: str, root: str) -> bool:
    """True if root or any directory between root and path is a reparse/symlink."""
    try:
        root_norm = _norm(root)
        current = os.path.dirname(_norm(path))
        for _ in range(64):
            if current == root_norm:
                break
            st = os.lstat(current)
            if _is_reparse(st):
                return True
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent
        else:
            return True
        if current != root_norm:
            return True
        root_st = os.lstat(root)
        return _is_reparse(root_st) or not stat.S_ISDIR(root_st.st_mode)
    except OSError:
        return True


def scan_junk(*, roots: list[Any] | None = None,
              now: float | None = None) -> dict[str, Any]:
    """只读扫描白名单目录中的可清理旧文件；不创建/删除/修改任何文件。"""
    now_ts = float(now) if now is not None else time.time()
    root_specs = _normalize_roots(roots)
    if not root_specs:
        return {"ok": False, "error": "没有可用的白名单临时目录", "items": [],
                "item_count": 0, "total_count": 0, "total_size": 0, "total_size_text": "0 B"}
    candidates: list[dict[str, Any]] = []
    root_errors: list[str] = []
    scanned_entries = 0
    total_size = 0
    truncated = False
    for root in root_specs:
        try:
            root_stat = os.lstat(root["path"])
        except FileNotFoundError:
            continue
        except OSError as exc:
            root_errors.append(f"{root['label']}: {type(exc).__name__}: {exc}")
            continue
        if _is_reparse(root_stat) or not stat.S_ISDIR(root_stat.st_mode):
            continue
        cutoff = now_ts - float(root["min_age_hours"]) * 3600.0
        stack = [root["path"]]
        root_dirs_seen = 0
        while stack and not truncated:
            current = stack.pop()
            root_dirs_seen += 1
            if root_dirs_seen > 2000:
                truncated = True
                break
            try:
                entries = list(os.scandir(current))
            except OSError as exc:
                root_errors.append(f"{current}: {type(exc).__name__}: {exc}")
                continue
            for entry in entries:
                scanned_entries += 1
                if scanned_entries > _MAX_SCAN_ENTRIES or len(candidates) >= _MAX_SCAN_FILES:
                    truncated = True
                    break
                try:
                    st = entry.stat(follow_symlinks=False)
                    if _is_reparse(st):
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        stack.append(entry.path)
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    name = entry.name
                    if root["exts"] and not name.casefold().endswith(root["exts"]):
                        continue
                    if float(st.st_mtime) > cutoff:
                        continue
                    size = max(0, int(st.st_size))
                    if total_size + size > _MAX_TOTAL_BYTES:
                        truncated = True
                        break
                    total_size += size
                    candidates.append({
                        "path": os.path.abspath(entry.path),
                        "name": name[:240],
                        "root_id": root["id"],
                        "root_label": root["label"],
                        "size": size,
                        "size_text": _format_size(size),
                        "mtime": float(st.st_mtime),
                        "modified_at": _iso_time(float(st.st_mtime)),
                        "min_age_hours": root["min_age_hours"],
                    })
                except OSError:
                    continue
            if truncated:
                break
    candidates.sort(key=lambda x: (-x["size"], x["path"].casefold()))
    total_count = len(candidates)
    items = candidates[:_MAX_LIST_ITEMS]
    return {
        "ok": True,
        "items": items,
        "item_count": len(items),
        "total_count": total_count,
        "total_size": total_size,
        "total_size_text": _format_size(total_size),
        "truncated": bool(truncated or total_count > len(items)),
        "roots": [{k: v for k, v in r.items() if not k.startswith("_")} for r in root_specs],
        "root_errors": root_errors,
        "generated_at": now_ts,
        "note": ("只读扫描白名单临时/缓存目录中超过保留时长的普通文件；仅展示前 200 项，"
                 "清理只删除勾选文件并先写清单备份，不删除目录、不保留文件内容。"),
    }


def clean_junk(paths: Any, *, confirm: bool = False,
               roots: list[Any] | None = None,
               backup_dir: str | os.PathLike[str] | None = None,
               now: float | None = None,
               unlink_fn: Callable[[str], Any] | None = None) -> dict[str, Any]:
    """清理勾选的临时文件：严格确认 -> 白名单/属性复核 -> 写清单备份 -> 只删除普通文件。"""
    if not isinstance(paths, (list, tuple)):
        return {"ok": False, "executed": False, "error": "paths 必须是待清理文件路径列表"}
    raw_paths = list(paths)
    if not raw_paths:
        return {"ok": False, "executed": False, "error": "至少选择一个要清理的文件"}
    if len(raw_paths) > _MAX_CLEAN_FILES:
        return {"ok": False, "executed": False,
                "error": f"一次最多清理 {_MAX_CLEAN_FILES} 个文件"}
    selected: list[str] = []
    seen: set[str] = set()
    for raw in raw_paths:
        if not isinstance(raw, str):
            return {"ok": False, "executed": False, "error": "文件路径格式无效"}
        text = raw.strip()
        if not text or _CTRL_RE.search(text) or "\x00" in text:
            return {"ok": False, "executed": False, "error": "文件路径包含非法字符"}
        if not os.path.isabs(text):
            return {"ok": False, "executed": False, "error": f"只允许绝对路径：{text[:120]}"}
        norm = _norm(text)
        if norm in seen:
            continue
        seen.add(norm)
        selected.append(os.path.abspath(text))
    if confirm is not True:
        return {
            "ok": False, "executed": False, "confirmation_required": True,
            "paths": selected,
            "message": ("将永久删除勾选的临时/缓存文件（不进入回收站，不删除目录）。"
                        "删除前会先写入 JSON 清理清单；必须显式传入 confirm=True 才会执行。"),
            "error": "",
        }
    root_specs = _normalize_roots(roots)
    if not root_specs:
        return {"ok": False, "executed": False, "error": "没有可用的白名单临时目录，已中止"}
    if backup_dir is None:
        return {"ok": False, "executed": False, "error": "缺少清理清单备份目录，已中止"}
    now_ts = float(now) if now is not None else time.time()

    verified: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []
    for path in selected:
        root = _root_for(path, root_specs)
        if root is None:
            rejected.append({"path": path, "error": "不在允许清理的白名单临时目录内"})
            continue
        if _has_reparse_ancestor(path, root["path"]):
            rejected.append({"path": path, "error": "拒绝清理：路径包含符号链接/重解析点"})
            continue
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            rejected.append({"path": path, "error": "文件已不存在"})
            continue
        except OSError as exc:
            rejected.append({"path": path, "error": f"无法读取文件属性：{type(exc).__name__}: {exc}"})
            continue
        if _is_reparse(st):
            rejected.append({"path": path, "error": "拒绝清理符号链接/重解析点"})
            continue
        if not stat.S_ISREG(st.st_mode):
            rejected.append({"path": path, "error": "拒绝清理目录或非普通文件"})
            continue
        name = os.path.basename(path)
        if root["exts"] and not name.casefold().endswith(root["exts"]):
            rejected.append({"path": path, "error": "文件扩展名不在该目录允许的清理类型内"})
            continue
        cutoff = now_ts - float(root["min_age_hours"]) * 3600.0
        if float(st.st_mtime) > cutoff:
            rejected.append({"path": path, "error": f"文件较新（未超过保留时长 {root['min_age_hours']} 小时），拒绝清理"})
            continue
        verified.append({
            "path": os.path.abspath(path), "name": name[:240],
            "root_id": root["id"], "root_label": root["label"],
            "size": max(0, int(st.st_size)), "size_text": _format_size(int(st.st_size)),
            "mtime": float(st.st_mtime), "modified_at": _iso_time(float(st.st_mtime)),
        })
    total_bytes = sum(item["size"] for item in verified)
    if total_bytes > _MAX_TOTAL_BYTES:
        return {"ok": False, "executed": False,
                "error": f"所选文件总大小超过单次上限 {_format_size(_MAX_TOTAL_BYTES)}，请分批清理",
                "rejected": rejected}
    if not verified:
        return {"ok": False, "executed": False, "error": "没有通过复核的可清理文件",
                "rejected": rejected, "removed": [], "failed": [], "skipped": []}

    backup_path = Path(backup_dir)
    manifest_path = backup_path if backup_path.suffix == ".json" else backup_path / (
        f"junk_backup_{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}.json")
    payload = {
        "version": 1, "created_at": time.time(),
        "note": "清理前清单：仅记录路径、大小与修改时间，不保留文件内容；清理不进回收站。",
        "items": verified,
    }
    try:
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = manifest_path.with_name(manifest_path.name + f".tmp.{os.getpid()}")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, manifest_path)
    except OSError as exc:
        return {"ok": False, "executed": False,
                "error": f"写入清理清单失败，已中止清理：{type(exc).__name__}: {exc}",
                "rejected": rejected, "removed": [], "failed": [], "skipped": []}

    unlink = unlink_fn or os.unlink
    removed: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    freed = 0
    for item in verified:
        path = item["path"]
        # 删除前再次复核白名单归属与祖先目录：防止校验后父目录被替换为 junction/符号链接。
        root = _root_for(path, root_specs)
        if root is None or _has_reparse_ancestor(path, root["path"]):
            skipped.append({"path": path, "reason": "路径白名单或祖先目录已变化，拒绝删除"})
            continue
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            skipped.append({"path": path, "reason": "文件已不存在"})
            continue
        except OSError as exc:
            failed.append({"path": path, "error": f"无法复核文件：{type(exc).__name__}: {exc}"})
            continue
        if _is_reparse(st) or not stat.S_ISREG(st.st_mode):
            skipped.append({"path": path, "reason": "文件类型已变化，拒绝删除"})
            continue
        if int(st.st_size) != item["size"] or abs(float(st.st_mtime) - item["mtime"]) > 1e-6:
            skipped.append({"path": path, "reason": "文件大小或修改时间已变化，跳过删除"})
            continue
        try:
            unlink(path)
        except OSError as exc:
            failed.append({"path": path, "error": f"{type(exc).__name__}: {exc}"})
            continue
        freed += item["size"]
        removed.append({"path": path, "name": item["name"], "size": item["size"],
                        "size_text": item["size_text"]})
    ok = len(failed) == 0
    return {
        "ok": ok,
        "executed": True,
        "removed": removed,
        "removed_count": len(removed),
        "failed": failed,
        "failed_count": len(failed),
        "skipped": skipped,
        "skipped_count": len(skipped),
        "rejected": rejected,
        "rejected_count": len(rejected),
        "freed_bytes": freed,
        "freed_size_text": _format_size(freed),
        "backup_path": str(manifest_path),
        "message": (f"已清理 {len(removed)} 个文件（{_format_size(freed)}）" +
                    (f"，{len(skipped)} 个跳过" if skipped else "") +
                    (f"，{len(failed)} 个失败" if failed else "") +
                    "；未删除任何目录，未保留文件内容。"),
        "error": "" if ok else "部分文件删除失败",
    }
