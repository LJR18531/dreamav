"""启动项状态快照：保存、预览差异与按快照恢复。

设计原则：
1. 快照只记录启动项当前的启用/禁用状态，不保存可执行命令内容；
2. 恢复前先做只读差异预览（dry_run），真正执行需要 confirm=True；
3. 只修改当前仍存在、存在目标文件且支持启停的项，其余写入 skipped；
4. 快照之后新增的启动项不触碰，并在结果中单独计数。
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from ..config import DATA_DIR

SNAPSHOT_FILE = Path(DATA_DIR) / "startup" / "snapshot.json"
_SNAPSHOT_VERSION = 1
_LOCK = threading.Lock()


def _now_text(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts if ts is not None else time.time()))


def _snapshot_path() -> Path:
    return Path(SNAPSHOT_FILE)


def _read_snapshot() -> dict[str, Any] | None:
    path = _snapshot_path()
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"启动项快照文件无法读取：{exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("items"), list):
        raise ValueError("启动项快照文件格式无效")
    return raw


def _write_snapshot(snapshot: dict[str, Any]) -> None:
    path = _snapshot_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        tmp.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _current_items() -> list[dict[str, Any]]:
    from . import startup

    data = startup.startup_items()
    if not isinstance(data, dict) or not data.get("ok"):
        error = (data or {}).get("error") if isinstance(data, dict) else ""
        raise RuntimeError(str(error or "读取启动项失败"))
    items = data.get("items") or []
    if not isinstance(items, list):
        raise RuntimeError("启动项返回格式无效")
    return [item for item in items if isinstance(item, dict)]


def _counts(items: list[dict[str, Any]]) -> dict[str, int]:
    enabled = sum(1 for item in items if bool(item.get("enabled")))
    return {"total": len(items), "enabled": enabled, "disabled": len(items) - enabled}


def _snapshot_meta(snapshot: dict[str, Any]) -> dict[str, Any]:
    items = snapshot.get("items") if isinstance(snapshot.get("items"), list) else []
    counts = snapshot.get("counts") if isinstance(snapshot.get("counts"), dict) else _counts(items)
    saved_at = float(snapshot.get("saved_at") or 0.0)
    return {
        "version": int(snapshot.get("version") or _SNAPSHOT_VERSION),
        "saved_at": saved_at,
        "saved_at_text": str(snapshot.get("saved_at_text") or (_now_text(saved_at) if saved_at else "—")),
        "counts": {
            "total": int(counts.get("total") or len(items)),
            "enabled": int(counts.get("enabled") or 0),
            "disabled": int(counts.get("disabled") or 0),
        },
        "item_count": len(items),
    }


def _snapshot_item(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(item.get("id") or ""),
        "name": str(item.get("name") or item.get("value_name") or "未命名启动项"),
        "enabled": bool(item.get("enabled")),
        "path": str(item.get("path") or ""),
        "source": str(item.get("source") or ""),
    }


def status(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """返回快照是否存在及其元信息，以及当前启动项计数。"""
    try:
        snapshot = _read_snapshot()
        snapshot_error = ""
    except ValueError as exc:
        snapshot = None
        snapshot_error = str(exc)
    current_error = ""
    if items is not None:
        current = [item for item in items if isinstance(item, dict)]
    else:
        try:
            current = _current_items()
        except Exception as exc:  # noqa: BLE001
            current = []
            current_error = str(exc)
    return {
        "ok": True,
        "exists": bool(snapshot),
        "snapshot": _snapshot_meta(snapshot) if snapshot else None,
        "error": snapshot_error,
        "current": _counts(current) if not current_error else {},
        "current_error": current_error,
    }


def save(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """保存当前启动项启用状态快照（覆盖上一份）。"""
    try:
        current = [item for item in items if isinstance(item, dict)] if items is not None else _current_items()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}
    saved_at = time.time()
    snapshot_items = [_snapshot_item(item) for item in current if str(item.get("id") or "").strip()]
    snapshot = {
        "version": _SNAPSHOT_VERSION,
        "saved_at": saved_at,
        "saved_at_text": _now_text(saved_at),
        "counts": _counts(snapshot_items),
        "items": snapshot_items,
    }
    try:
        with _LOCK:
            _write_snapshot(snapshot)
    except OSError as exc:
        return {"ok": False, "error": f"保存启动项快照失败：{exc}"}
    return {"ok": True, "saved": True, "snapshot": _snapshot_meta(snapshot)}


def _plan_restore(snapshot: dict[str, Any], current: list[dict[str, Any]]) -> dict[str, Any]:
    current_by_id: dict[str, dict[str, Any]] = {}
    for item in current:
        item_id = str(item.get("id") or "")
        if item_id:
            current_by_id[item_id] = item
    snap_ids: set[str] = set()
    plan: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    unchanged = 0
    for raw in snapshot.get("items") or []:
        if not isinstance(raw, dict):
            continue
        item_id = str(raw.get("id") or "")
        if not item_id:
            continue
        snap_ids.add(item_id)
        name = str(raw.get("name") or item_id)
        target_enabled = bool(raw.get("enabled"))
        cur = current_by_id.get(item_id)
        if cur is None:
            skipped.append({
                "id": item_id, "name": name, "from": None, "to": target_enabled,
                "reason": "当前系统中未找到该启动项（可能已删除或已变化）",
            })
            continue
        current_enabled = bool(cur.get("enabled"))
        if current_enabled == target_enabled:
            unchanged += 1
            continue
        if not cur.get("exists"):
            skipped.append({
                "id": item_id, "name": str(cur.get("name") or name),
                "from": current_enabled, "to": target_enabled,
                "reason": "目标文件不存在（已失效），不做自动修改",
            })
            continue
        if not cur.get("can_disable"):
            skipped.append({
                "id": item_id, "name": str(cur.get("name") or name),
                "from": current_enabled, "to": target_enabled,
                "reason": "当前项目不支持启停",
            })
            continue
        plan.append({
            "id": item_id,
            "name": str(cur.get("name") or name),
            "from": current_enabled,
            "to": target_enabled,
            "action": "enable" if target_enabled else "disable",
            "path": str(cur.get("path") or raw.get("path") or ""),
            "source": str(cur.get("source") or raw.get("source") or ""),
        })
    new_items = [
        {"id": item_id, "name": str(item.get("name") or item_id)}
        for item_id, item in current_by_id.items()
        if item_id not in snap_ids
    ]
    return {
        "plan": plan,
        "skipped": skipped,
        "unchanged": unchanged,
        "new_items": new_items,
        "to_enable": sum(1 for row in plan if row["action"] == "enable"),
        "to_disable": sum(1 for row in plan if row["action"] == "disable"),
    }


def restore(dry_run: bool = True, confirm: bool = False) -> dict[str, Any]:
    """预览或执行启动项快照恢复。dry_run=True 只返回差异预览，不改系统。"""
    try:
        with _LOCK:
            snapshot = _read_snapshot()
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    if snapshot is None:
        return {"ok": False, "error": "还没有保存启动项状态快照，请先备份当前状态"}
    if not dry_run and not confirm:
        return {"ok": False, "error": "恢复启动项快照需要二次确认（confirm=True）"}
    try:
        current = _current_items()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"读取当前启动项失败：{exc}"}
    meta = _snapshot_meta(snapshot)
    planned = _plan_restore(snapshot, current)
    base = {
        "ok": True,
        "dry_run": bool(dry_run),
        "saved_at": meta["saved_at"],
        "saved_at_text": meta["saved_at_text"],
        "plan": planned["plan"],
        "apply_count": len(planned["plan"]),
        "to_enable": planned["to_enable"],
        "to_disable": planned["to_disable"],
        "unchanged": planned["unchanged"],
        "skipped": planned["skipped"],
        "skipped_count": len(planned["skipped"]),
        "new_items": planned["new_items"],
        "new_count": len(planned["new_items"]),
    }
    if dry_run:
        return base

    from . import startup

    succeeded: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for row in planned["plan"]:
        action = row["action"]
        try:
            if action == "enable":
                result = startup.enable_startup(row["id"])
            else:
                result = startup.disable_startup(row["id"])
        except Exception as exc:  # noqa: BLE001
            result = {"ok": False, "error": str(exc)}
        if isinstance(result, dict) and result.get("ok"):
            succeeded.append(row)
        else:
            failed.append({
                **row,
                "error": str((result or {}).get("error") or "操作失败"),
            })
    return {
        **base,
        "dry_run": False,
        "succeeded": len(succeeded),
        "failed": failed,
        "failed_count": len(failed),
        "applied": succeeded,
        "complete": not failed,
    }


def delete() -> dict[str, Any]:
    """删除已保存的启动项快照。"""
    try:
        with _LOCK:
            path = _snapshot_path()
            if not path.exists():
                return {"ok": True, "deleted": False}
            path.unlink()
    except OSError as exc:
        return {"ok": False, "error": f"删除启动项快照失败：{exc}"}
    return {"ok": True, "deleted": True}


__all__ = ["SNAPSHOT_FILE", "status", "save", "restore", "delete"]