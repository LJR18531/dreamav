"""扫描方案：用户命名的持久化扫描配置。

保存扫描模式、自定义位置/系统项目、引擎组合、强度预设、拆解深度与
「显示全部文件」开关，供扫描页一键套用。只存配置，不存任何扫描结果；
最多 20 个方案，原子写入 ``data/scan_plans.json``。
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from ..config import DATA_DIR

PLANS_FILE = DATA_DIR / "scan_plans.json"
MAX_PLANS = 20
MAX_TARGETS = 50
MAX_CATEGORIES = 20
NAME_MAX = 40
PATH_MAX = 512
MODES = ("quick", "full", "custom")
INTENSITIES = ("fast", "deep", "ultra", "custom")
PROFILES = ("fast", "deep", "ultra")

_LOCK = threading.RLock()
_CATEGORY_ID_RE = re.compile(r"^[a-z0-9_]{1,32}$")
_ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")


def _path(file_path: Path | str | None = None) -> Path:
    return Path(file_path) if file_path else PLANS_FILE


def _read(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        data = data.get("items")
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict) and item.get("id")]


def _write(path: Path, items: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"version": 1, "items": items[:MAX_PLANS]},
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


def _clean_name(raw: Any) -> str:
    name = " ".join(str(raw or "").split())
    if not name:
        raise ValueError("方案名称不能为空")
    if len(name) > NAME_MAX:
        raise ValueError(f"方案名称不能超过 {NAME_MAX} 个字符")
    return name


def _clean_paths(raw: Any) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("扫描路径列表格式错误")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        text = str(item or "").strip().strip('"').strip("'").strip()
        if not text:
            continue
        if len(text) > PATH_MAX:
            raise ValueError(f"扫描路径过长（最多 {PATH_MAX} 个字符）")
        if "\x00" in text:
            raise ValueError("扫描路径包含无效字符")
        text = text.replace("/", "\\")
        if not _ABS_PATH_RE.match(text):
            raise ValueError(f"扫描路径必须是绝对路径：{text}")
        if len(text) > 3:
            text = text.rstrip("\\") or text
        key = os.path.normcase(text).rstrip("\\")
        if key in seen:
            continue
        seen.add(key)
        out.append(text)
        if len(out) > MAX_TARGETS:
            raise ValueError(f"自定义方案最多保存 {MAX_TARGETS} 个扫描路径")
    return out


def _clean_categories(raw: Any) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("系统项目列表格式错误")
    from .categories import category_meta

    meta = {item["id"]: item for item in category_meta()}
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        cid = str(item.get("id") if isinstance(item, dict) else item or "").strip().lower()
        if not cid or cid in seen:
            continue
        if not _CATEGORY_ID_RE.match(cid):
            raise ValueError(f"无效的系统项目：{cid}")
        info = meta.get(cid)
        if info is None:
            raise ValueError(f"未知的系统项目：{cid}")
        if not info.get("available"):
            raise ValueError(f"系统项目暂不可用：{info.get('label') or cid}")
        seen.add(cid)
        out.append(cid)
        if len(out) >= MAX_CATEGORIES:
            break
    return out


def _clean_engines(raw: Any) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("引擎列表格式错误")
    from ..engines import AVAILABLE_ENGINES

    allowed = [str(item["key"]) for item in AVAILABLE_ENGINES]
    wanted = {str(key or "").strip() for key in raw if str(key or "").strip()}
    unknown = sorted(wanted - set(allowed))
    if unknown:
        raise ValueError(f"未知引擎：{', '.join(unknown)}")
    return [key for key in allowed if key in wanted]


def _clean_intensity(raw: Any) -> str:
    if raw is None:
        raw = "fast"
    name = str(raw).strip().lower()
    if name == "":
        name = "custom"
    if name not in INTENSITIES:
        raise ValueError("不支持的扫描强度")
    return name


def _clean_profile(raw: Any, intensity: str, mode: str) -> str:
    """实际执行预设（决定缓存/索引策略）；缺失时按强度与模式推导。"""
    if raw is None or str(raw).strip() == "":
        if intensity in PROFILES:
            return intensity
        return "ultra" if mode == "custom" else "fast"
    name = str(raw).strip().lower()
    if name not in PROFILES:
        raise ValueError("不支持的扫描执行预设")
    return name


def _clean_depth(raw: Any) -> int:
    try:
        depth = int(raw if raw is not None else 0)
    except (TypeError, ValueError):
        raise ValueError("拆解深度必须是 0 到 4 的整数") from None
    if depth < 0 or depth > 4:
        raise ValueError("拆解深度必须在 0 到 4 之间")
    return depth


def normalize_spec(payload: dict[str, Any]) -> dict[str, Any]:
    """校验并归一化方案字段；不修改输入，不访问磁盘。"""
    if not isinstance(payload, dict):
        raise ValueError("方案内容格式错误")
    mode = str(payload.get("mode") or "quick").strip().lower()
    if mode not in MODES:
        raise ValueError("不支持的扫描模式")
    targets = _clean_paths(payload.get("targets"))
    categories = _clean_categories(payload.get("categories"))
    if mode != "custom":
        # 快速/全盘由后端枚举目标；不保留自定义位置，避免套用时误以为会扫这些路径。
        targets = []
        categories = []
    elif not targets and not categories:
        raise ValueError("自定义方案至少需要一个扫描路径或系统项目")
    raw_show = payload.get("show_all", False)
    if isinstance(raw_show, str):
        show_all = raw_show.strip().lower() in ("1", "true", "yes", "on")
    else:
        show_all = bool(raw_show)
    intensity = _clean_intensity(payload.get("intensity", payload.get("profile", "fast")))
    profile = _clean_profile(payload.get("profile"), intensity, mode)
    return {
        "mode": mode,
        "targets": targets,
        "categories": categories,
        "engines": _clean_engines(payload.get("engines")),
        "depth": _clean_depth(payload.get("depth", 0)),
        "intensity": intensity,
        "profile": profile,
        "show_all": show_all,
    }


def list_items(file_path: Path | str | None = None) -> list[dict[str, Any]]:
    return _read(_path(file_path))


def get(item_id: str, file_path: Path | str | None = None) -> dict[str, Any] | None:
    wanted = str(item_id or "")
    for item in list_items(file_path):
        if str(item.get("id")) == wanted:
            return dict(item)
    return None


def save(payload: dict[str, Any], file_path: Path | str | None = None) -> dict[str, Any]:
    """新建或更新方案（带 ``id`` 时更新，否则新建）。同名（忽略大小写）拒绝。"""
    if not isinstance(payload, dict):
        raise ValueError("方案内容格式错误")
    name = _clean_name(payload.get("name"))
    spec = normalize_spec(payload)
    plan_id = str(payload.get("id") or "").strip()
    target = _path(file_path)
    now_text = time.strftime("%Y-%m-%d %H:%M:%S")
    with _LOCK:
        items = _read(target)
        folded = name.casefold()
        for row in items:
            if str(row.get("id")) != plan_id and str(row.get("name") or "").casefold() == folded:
                raise ValueError("同名方案已存在，请换一个名称")
        if plan_id:
            index = next((i for i, row in enumerate(items) if str(row.get("id")) == plan_id), -1)
            if index < 0:
                raise ValueError("要更新的扫描方案不存在（可能已被删除）")
            item = dict(items[index])
            item.update(spec)
            item["name"] = name
            item["updated_at"] = now_text
            items[index] = item
        else:
            if len(items) >= MAX_PLANS:
                raise ValueError(f"最多保存 {MAX_PLANS} 个扫描方案，请先删除不用的方案")
            item = {
                "id": uuid.uuid4().hex[:10],
                "name": name,
                **spec,
                "created_at": now_text,
                "updated_at": now_text,
            }
            items.insert(0, item)
        _write(target, items)
        return dict(item)


def remove(item_id: str, file_path: Path | str | None = None) -> bool:
    target = _path(file_path)
    wanted = str(item_id or "")
    with _LOCK:
        items = _read(target)
        kept = [item for item in items if str(item.get("id")) != wanted]
        if len(kept) == len(items):
            return False
        _write(target, kept)
        return True