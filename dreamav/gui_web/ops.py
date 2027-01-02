"""跨模块运维增强核心：隔离区自动清理、信任元数据、规则统计、时间线标记、定时报告与配置备份。

设计约束（安全优先）：
- 所有“自动”删除/清理默认关闭；开启自动清理不会立刻删除任何东西，只清理
  “开启开关之后新隔离、且已超过手动设置天数”的条目；开启前已存在的旧条目
  必须经过预览 + 明确确认的手动清理，避免改小天数后误删旧隔离样本。
- 配置备份恢复只接受固定白名单路径，并校验 ZIP 内每个文件的 SHA-256；
  恢复前自动生成当前配置的安全备份。
- 所有路径都由调用方传入 data_dir / project_root，便于测试隔离。
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import threading
import time
import zipfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

_LOCK = threading.RLock()
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
AUTO_CLEAN_DEFAULT_DAYS = 30
AUTO_CLEAN_MIN_DAYS = 1
AUTO_CLEAN_MAX_DAYS = 365
AUTO_CLEAN_CHECK_INTERVAL = 3600  # 每小时最多检查一次自动清理策略
REPORT_TICK_INTERVAL = 30


# ------------------------------------------------------------------ 基础工具
def _now() -> float:
    return time.time()


def _time_text(ts: float | int | None = None) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts or _now())))


def _ops_dir(data_dir: Path | str) -> Path:
    path = Path(data_dir) / "ops"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _read_json(path: Path, default: Any) -> Any:
    try:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    return default


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass


def audit(data_dir: Path | str, category: str, action: str, detail: str = "",
          *, ok: bool = True, extra: Any = None) -> dict[str, Any]:
    """Append one audit record (best effort; never raises into caller business logic)."""
    record: dict[str, Any] = {
        "ts": _now(),
        "time": _time_text(),
        "category": str(category),
        "action": str(action),
        "ok": bool(ok),
        "detail": str(detail)[:500],
    }
    if extra is not None:
        record["extra"] = extra
    try:
        path = _ops_dir(data_dir) / "audit.jsonl"
        try:
            if path.exists() and path.stat().st_size > 2_000_000:
                backup = path.with_name("audit.jsonl.1")
                try:
                    if backup.exists():
                        backup.unlink()
                    path.replace(backup)
                except OSError:
                    pass
        except OSError:
            pass
        with _LOCK:
            with path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    except Exception:  # noqa: BLE001 - 审计失败不应阻断主流程
        pass
    return record


def parse_timestamp(value: Any) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        return number / 1000.0 if number > 1e11 else number
    text = str(value or "").strip()
    if not text:
        return 0.0
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f",
                "%Y-%m-%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S"):
        try:
            return time.mktime(time.strptime(text[:26], fmt))
        except (ValueError, OverflowError):
            continue
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            return dt.timestamp()
        return dt.timestamp()
    except (ValueError, OverflowError):
        return 0.0


# ================================================================== 1. 隔离区
def _auto_clean_path(data_dir: Path | str) -> Path:
    return Path(data_dir) / "quarantine" / "auto_clean.json"


def _normalize_days(value: Any, default: int = AUTO_CLEAN_DEFAULT_DAYS) -> int:
    if isinstance(value, bool):
        raise ValueError("天数必须是整数")
    try:
        days = int(float(value))
    except (TypeError, ValueError):
        raise ValueError("天数必须是整数") from None
    if str(value).strip() and float(value) != days:
        raise ValueError("天数必须是整数")
    if days < AUTO_CLEAN_MIN_DAYS or days > AUTO_CLEAN_MAX_DAYS:
        raise ValueError(f"天数范围应为 {AUTO_CLEAN_MIN_DAYS}–{AUTO_CLEAN_MAX_DAYS} 天")
    return days


def auto_clean_config(data_dir: Path | str) -> dict[str, Any]:
    raw = _read_json(_auto_clean_path(data_dir), {})
    if not isinstance(raw, dict):
        raw = {}
    try:
        days = _normalize_days(raw.get("days", AUTO_CLEAN_DEFAULT_DAYS))
    except ValueError:
        days = AUTO_CLEAN_DEFAULT_DAYS
    return {
        "enabled": bool(raw.get("enabled", False)),
        "days": days,
        "enabled_at": float(raw.get("enabled_at") or 0.0),
        "enabled_at_text": _time_text(raw.get("enabled_at")) if raw.get("enabled_at") else "",
        "last_check_at": float(raw.get("last_check_at") or 0.0),
        "last_run_at": float(raw.get("last_run_at") or 0.0),
        "last_run_text": _time_text(raw.get("last_run_at")) if raw.get("last_run_at") else "",
        "last_result": raw.get("last_result") if isinstance(raw.get("last_result"), dict) else {},
        "min_days": AUTO_CLEAN_MIN_DAYS,
        "max_days": AUTO_CLEAN_MAX_DAYS,
        "default_days": AUTO_CLEAN_DEFAULT_DAYS,
    }


def auto_clean_set(data_dir: Path | str, enabled: Any = None, days: Any = None) -> dict[str, Any]:
    """Persist auto-clean settings. Never deletes files."""
    current = auto_clean_config(data_dir)
    try:
        new_days = current["days"] if days is None else _normalize_days(days)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    new_enabled = current["enabled"] if enabled is None else bool(enabled)
    now = _now()
    payload = _read_json(_auto_clean_path(data_dir), {})
    if not isinstance(payload, dict):
        payload = {}
    payload["days"] = new_days
    payload["enabled"] = new_enabled
    if new_enabled and not current["enabled"]:
        # 关键安全语义：记录启用时刻；自动清理只处理此刻之后新隔离的样本。
        payload["enabled_at"] = now
        payload["last_check_at"] = 0.0
    elif not new_enabled:
        payload["enabled_at"] = 0.0
    elif not payload.get("enabled_at"):
        payload["enabled_at"] = now
    payload["updated_at"] = now
    _write_json(_auto_clean_path(data_dir), payload)
    cfg = auto_clean_config(data_dir)
    audit(data_dir, "quarantine", "auto_clean_config", (
        f"enabled={cfg['enabled']} days={cfg['days']}，未删除任何文件"
    ), extra={"enabled": cfg["enabled"], "days": cfg["days"]})
    cfg.update({"ok": True, "saved": True, "deleted": 0})
    return cfg


def _quarantine_instance(data_dir: Path | str):
    from ..scan.quarantine import Quarantine

    return Quarantine(Path(data_dir) / "quarantine")


def _annotate_quarantine(items: list[dict[str, Any]], days: int, now: float,
                         enabled_at: float = 0.0) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for raw in items or []:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        ts = parse_timestamp(item.get("quarantined_at"))
        age_seconds = max(0.0, now - ts) if ts else 0.0
        item["sha256"] = str(item.get("sha256") or "").strip().lower()
        item["size"] = int(item.get("size") or 0)
        item["quarantined_ts"] = ts
        item["age_days"] = round(age_seconds / 86400.0, 2)
        item["expired"] = bool(ts and now - ts >= days * 86400)
        item["auto_eligible"] = bool(
            item["expired"] and enabled_at > 0 and ts >= enabled_at)
        item["arm_protected"] = bool(item["expired"] and not item["auto_eligible"])
        item["expires_at"] = ts + days * 86400 if ts else 0.0
        item["encryption_label"] = "后量子混合加密" if int(item.get("version") or 1) >= 2 else "旧版混淆（可升级 PQ）"
        out.append(item)
    return out


def quarantine_list_enhanced(data_dir: Path | str, query: str = "", verdict: str = "",
                             sort: str = "newest", days: Any = None) -> dict[str, Any]:
    try:
        cfg = auto_clean_config(data_dir)
        target_days = cfg["days"] if days in (None, "") else _normalize_days(days)
        q = _quarantine_instance(data_dir)
        now = _now()
        items = _annotate_quarantine(q.list_entries(), target_days, now, cfg["enabled_at"])
        qtext = str(query or "").strip().lower()
        verdict = str(verdict or "").strip().lower()
        filtered = []
        for item in items:
            if verdict and str(item.get("verdict") or "").lower() != verdict:
                continue
            if qtext:
                hay = " ".join(str(item.get(k) or "") for k in
                               ("sha256", "original_path", "verdict", "quarantined_at", "reasons"))
                if qtext not in hay.lower():
                    continue
            filtered.append(item)
        key = str(sort or "newest").lower()
        if key == "oldest":
            filtered.sort(key=lambda x: (x["quarantined_ts"] or 0, x["sha256"]))
        elif key == "name":
            filtered.sort(key=lambda x: (str(x.get("original_path") or "").lower(), x["sha256"]))
        elif key == "size":
            filtered.sort(key=lambda x: (-int(x.get("size") or 0), x["sha256"]))
        elif key == "age":
            filtered.sort(key=lambda x: (-x["age_days"], x["sha256"]))
        else:
            filtered.sort(key=lambda x: (-(x["quarantined_ts"] or 0), x["sha256"]))
        stats = {
            "total": len(items),
            "shown": len(filtered),
            "expired": sum(1 for x in items if x["expired"]),
            "auto_eligible": sum(1 for x in items if x["auto_eligible"]),
            "arm_protected": sum(1 for x in items if x["arm_protected"]),
            "malicious": sum(1 for x in items if str(x.get("verdict")) == "malicious"),
            "suspicious": sum(1 for x in items if str(x.get("verdict")) == "suspicious"),
            "pq": sum(1 for x in items if int(x.get("version") or 1) >= 2),
            "legacy": sum(1 for x in items if int(x.get("version") or 1) < 2),
            "total_size": sum(int(x.get("size") or 0) for x in items),
        }
        return {"ok": True, "items": filtered, "total": len(items), "shown": len(filtered),
                "stats": stats, "auto_clean": cfg, "days": target_days}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "items": [],
                "stats": {}, "auto_clean": auto_clean_config(data_dir)}


def auto_clean_preview(data_dir: Path | str, *, days: Any = None,
                       include_existing: bool = True) -> dict[str, Any]:
    cfg = auto_clean_config(data_dir)
    try:
        target_days = cfg["days"] if days in (None, "") else _normalize_days(days)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    q = _quarantine_instance(data_dir)
    now = _now()
    items = _annotate_quarantine(q.list_entries(), target_days, now, cfg["enabled_at"])
    expired = [x for x in items if x["expired"]]
    auto_items = [x for x in expired if x["auto_eligible"]]
    if include_existing:
        candidates = expired
    else:
        candidates = auto_items
    return {
        "ok": True,
        "days": target_days,
        "config": cfg,
        "now": now,
        "candidates": candidates,
        "count": len(candidates),
        "auto_candidates": auto_items,
        "auto_count": len(auto_items),
        "protected_count": sum(1 for x in expired if not x["auto_eligible"]),
        "note": (
            f"按 {target_days} 天阈值，共有 {len(candidates)} 条已过期隔离项。"
            "自动清理只会处理开启开关之后新隔离且已过期的条目；"
            "开启前已存在的旧条目必须手动确认清理。"
        ),
    }


def _safe_remove_quarantine(data_dir: Path | str, sha: str) -> bool:
    """Remove only one validated quarantine entry pair inside the vault root."""
    digest = str(sha or "").strip().lower()
    if not _SHA_RE.match(digest):
        raise ValueError("隔离条目 SHA256 无效")
    q = _quarantine_instance(data_dir)
    root = q.root.resolve()
    blob = (q.root / f"{digest}.quar").resolve()
    meta = (q.root / f"{digest}.json").resolve()
    for path in (blob, meta):
        if path.parent != root:
            raise ValueError("拒绝访问隔离区之外的路径")
    info = _read_json(meta, {})
    if not isinstance(info, dict) or str(info.get("sha256") or "").lower() != digest:
        raise ValueError("隔离元数据与 SHA256 不匹配，已拒绝删除")
    return q.remove(digest)


def _run_cleanup(data_dir: Path | str, candidates: list[dict[str, Any]], *,
                 trigger: str, days: int) -> dict[str, Any]:
    deleted: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for item in candidates:
        sha = item["sha256"]
        try:
            if _safe_remove_quarantine(data_dir, sha):
                deleted.append({
                    "sha256": sha,
                    "original_path": item.get("original_path", ""),
                    "size": item.get("size", 0),
                    "quarantined_at": item.get("quarantined_at", ""),
                    "age_days": item.get("age_days", 0),
                })
            else:
                failed.append({"sha256": sha, "error": "隔离文件已不存在"})
        except Exception as exc:  # noqa: BLE001
            failed.append({"sha256": sha, "error": f"{type(exc).__name__}: {exc}"})
    now = _now()
    result = {"deleted": len(deleted), "failed": failed, "trigger": trigger,
              "days": days, "at": now, "at_text": _time_text(now),
              "items": deleted[:200]}
    cfg_path = _auto_clean_path(data_dir)
    payload = _read_json(cfg_path, {})
    if not isinstance(payload, dict):
        payload = {}
    payload["last_run_at"] = now
    payload["last_result"] = result
    _write_json(cfg_path, payload)
    audit(data_dir, "quarantine", "auto_clean_run" if trigger == "auto" else "manual_cleanup",
          f"删除 {len(deleted)} 条过期隔离项，失败 {len(failed)} 条（阈值 {days} 天）",
          ok=not failed, extra={"trigger": trigger, "days": days,
                                "deleted": [x["sha256"] for x in deleted[:50]],
                                "failed": failed[:20]})
    return result


def auto_clean_run(data_dir: Path | str, *, dry_run: bool = True, confirm: bool = False,
                   days: Any = None, scope: str = "auto") -> dict[str, Any]:
    """Preview or apply cleanup.

    scope="auto": only candidates eligible for automatic cleanup (requires enabled).
    scope="manual": all entries older than days (explicit manual cleanup, preview then confirm).
    """
    cfg = auto_clean_config(data_dir)
    try:
        target_days = cfg["days"] if days in (None, "") else _normalize_days(days)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    scope = "manual" if str(scope).lower() == "manual" else "auto"
    if scope == "auto" and not cfg["enabled"]:
        return {"ok": False, "error": "自动清理未开启；请先在设置中手动打开开关并设置天数"}
    preview = auto_clean_preview(data_dir, days=target_days, include_existing=True)
    if not preview.get("ok"):
        return preview
    if scope == "auto":
        candidates = preview["auto_candidates"]
    else:
        candidates = preview["candidates"]
    if dry_run:
        return {"ok": True, "dry_run": True, "scope": scope, "days": target_days,
                "count": len(candidates), "candidates": candidates,
                "protected_count": preview["protected_count"],
                "config": cfg,
                "note": preview["note"]}
    if not confirm:
        return {"ok": False, "error": "清理前需要明确确认（confirm=true）"}
    result = _run_cleanup(data_dir, candidates, trigger="auto" if scope == "auto" else "manual",
                          days=target_days)
    return {"ok": not result["failed"], "dry_run": False, "scope": scope,
            "days": target_days, **result}


def auto_clean_tick(data_dir: Path | str) -> dict[str, Any]:
    """Background-safe auto cleanup. Default off; never deletes pre-arm entries."""
    cfg = auto_clean_config(data_dir)
    if not cfg["enabled"]:
        return {"ok": True, "skipped": "disabled"}
    now = _now()
    if cfg["last_check_at"] and now - cfg["last_check_at"] < AUTO_CLEAN_CHECK_INTERVAL:
        return {"ok": True, "skipped": "recent_check"}
    payload = _read_json(_auto_clean_path(data_dir), {})
    if not isinstance(payload, dict):
        payload = {}
    payload["last_check_at"] = now
    _write_json(_auto_clean_path(data_dir), payload)
    preview = auto_clean_preview(data_dir, include_existing=True)
    candidates = preview.get("auto_candidates") or []
    if not candidates:
        return {"ok": True, "checked": True, "deleted": 0}
    result = _run_cleanup(data_dir, candidates, trigger="auto", days=cfg["days"])
    return {"ok": not result["failed"], "checked": True, **result}


def quarantine_batch(data_dir: Path | str, *, action: str, hashes: list[str] | None = None,
                     confirm: bool = False, overwrite: bool = False) -> dict[str, Any]:
    action = str(action or "").strip().lower()
    digests = []
    for raw in hashes or []:
        sha = str(raw or "").strip().lower()
        if _SHA_RE.match(sha) and sha not in digests:
            digests.append(sha)
    if not digests:
        return {"ok": False, "error": "请先选择隔离条目"}
    if action not in ("restore", "delete"):
        return {"ok": False, "error": "批量操作只支持 restore / delete"}
    if not confirm:
        return {"ok": False, "error": "批量操作需要明确确认（confirm=true）"}
    if action == "delete":
        deleted: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        for sha in digests:
            try:
                entry = next((x for x in _quarantine_instance(data_dir).list_entries()
                              if str(x.get("sha256") or "").lower() == sha), None)
                if _safe_remove_quarantine(data_dir, sha):
                    deleted.append({"sha256": sha,
                                    "original_path": (entry or {}).get("original_path", "")})
                else:
                    failed.append({"sha256": sha, "error": "条目不存在"})
            except Exception as exc:  # noqa: BLE001
                failed.append({"sha256": sha, "error": f"{type(exc).__name__}: {exc}"})
        audit(data_dir, "quarantine", "batch_delete",
              f"永久删除 {len(deleted)} 条隔离项，失败 {len(failed)} 条",
              ok=not failed, extra={"deleted": [x["sha256"] for x in deleted],
                                    "failed": failed[:20]})
        return {"ok": not failed, "action": "delete", "deleted": len(deleted),
                "removed": len(deleted), "removed_items": deleted, "failed": failed,
                "total": len(digests)}

    # restore：先做全量预检（目标存在、条目可解密且校验通过），再逐条写回。
    # 任何目标文件已存在时默认拒绝覆盖，避免把用户现有文件“清错了”。
    from ..scan.quarantine import PQCryptoError

    q = _quarantine_instance(data_dir)
    entries = {str(x.get("sha256") or "").lower(): x
               for x in q.list_entries() if isinstance(x, dict)}
    plan: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for sha in digests:
        meta = entries.get(sha)
        if not meta:
            failed.append({"sha256": sha, "error": "条目不存在"})
            continue
        original = str(meta.get("original_path") or "").strip()
        if not original:
            failed.append({"sha256": sha, "error": "条目缺少原路径，无法安全还原"})
            continue
        dest = Path(original)
        if not dest.is_absolute():
            failed.append({"sha256": sha, "error": "原路径不是绝对路径，已拒绝还原"})
            continue
        if dest.exists() and not overwrite:
            failed.append({"sha256": sha, "error": f"目标已存在，拒绝覆盖：{dest}"})
            continue
        try:
            _meta2, data = q._entry_bytes(sha)  # 解密并校验内容 SHA-256
        except (PQCryptoError, OSError, ValueError) as exc:
            failed.append({"sha256": sha, "error": f"无法解密/校验：{exc}"})
            continue
        plan.append({"sha256": sha, "dest": dest, "data": data,
                     "original_path": original})
    restored: list[dict[str, Any]] = []
    for item in plan:
        dest: Path = item["dest"]
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists() and not overwrite:
                failed.append({"sha256": item["sha256"],
                               "error": f"目标已存在，拒绝覆盖：{dest}"})
                continue
            if overwrite:
                dest.write_bytes(item["data"])
            else:
                # "xb" 原子拒绝覆盖（即使预检后出现了同名文件）。
                with open(dest, "xb") as handle:
                    handle.write(item["data"])
            vault_removed = False
            try:
                vault_removed = bool(_safe_remove_quarantine(data_dir, item["sha256"]))
            except (OSError, ValueError) as exc:
                failed.append({"sha256": item["sha256"],
                               "error": f"已写回目标文件，但移除隔离副本失败：{exc}"})
                continue
            restored.append({"sha256": item["sha256"], "path": str(dest),
                             "size": len(item["data"]), "vault_removed": vault_removed})
        except FileExistsError:
            failed.append({"sha256": item["sha256"],
                           "error": f"目标已存在，拒绝覆盖：{dest}"})
        except OSError as exc:
            failed.append({"sha256": item["sha256"],
                           "error": f"{type(exc).__name__}: {exc}"})
    audit(data_dir, "quarantine", "batch_restore",
          f"还原 {len(restored)} 条隔离项，失败 {len(failed)} 条（不覆盖已有文件）",
          ok=not failed, extra={"restored": restored, "failed": failed[:20]})
    return {"ok": not failed, "action": "restore", "restored": len(restored),
            "items": restored, "failed": failed, "total": len(digests)}


# ================================================================== 2. 启动项
def enrich_startup_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach explainable risk tags to startup items without claiming certainty."""
    import re as _re

    # 弱信号（正常软件/更新器也常用）：只做提示、低权重。
    weak_tokens = (
        ("powershell", "PowerShell 启动"), ("pwsh", "PowerShell 启动"),
        ("wscript", "脚本宿主启动"), ("cscript", "脚本宿主启动"),
        ("mshta", "HTA 脚本宿主"), ("regsvr32", "Regsvr32 代理执行"),
        ("rundll32", "Rundll32 代理执行"), ("cmd.exe", "命令提示符启动"),
    )
    # 强信号（脚本下载/编码执行/隐藏窗口/远程载荷）：才给高权重。
    strong_tokens = (
        ("-encodedcommand", "编码命令执行"), (" -enc ", "编码命令执行"),
        (" -enc", "编码命令执行"), ("frombase64string", "Base64 解码执行"),
        ("downloadstring", "远程脚本下载"), ("invoke-expression", "动态表达式执行"),
        (" -w hidden", "隐藏窗口执行"), ("-windowstyle hidden", "隐藏窗口执行"),
        ("http://", "命令行包含 URL"), ("https://", "命令行包含 URL"),
        ("certutil", "Certutil 下载/解码"), ("bitsadmin", "Bitsadmin 传输"),
    )
    # 仅把用户临时/下载目录视为临时目录；ProgramData 是正常软件安装/数据目录，不再误判。
    temp_tokens = ("\\temp\\", "\\tmp\\", "appdata\\local\\temp", "\\downloads\\",
                   "\\users\\public\\")
    out: list[dict[str, Any]] = []
    for raw in items or []:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        text = f"{item.get('name') or ''} {item.get('command') or ''} {item.get('path') or ''}".lower()
        path = str(item.get("path") or "")
        exists = bool(item.get("exists"))
        is_lnk = path.lower().endswith(".lnk") or bool(item.get("lnk_path")) and not item.get("resolved")
        tags: list[str] = []
        score = 0
        broken = bool(not exists and (path or item.get("command")))
        sig = str(item.get("signature_status") or "").strip().lower()
        bad_sig = any(tok in sig for tok in ("invalid", "untrusted", "tamper", "fail", "bad", "error"))
        trusted = bool(item.get("trusted_publisher")) and not bad_sig
        verified = bool(trusted or item.get("signature_verified") or sig in ("valid", "trusted", "signed"))
        if broken:
            # 目标文件缺失只表示启动项已损坏/失效，不再按风险累加评分。
            tags.append("目标不存在")
        if item.get("user_writable") and exists:
            tags.append("用户可写目录")
            # 可信签名程序放在用户目录（自动更新型应用）只提示不加风险分；
            # 已签名但非可信名单 +4；无有效签名才 +15。
            if trusted:
                score += 0
            elif verified:
                score += 4
            else:
                score += 15
        if exists and path:
            if bad_sig:
                tags.append("签名异常")
                score += 38
            elif not verified:
                if sig == "unparsable" and (is_lnk or Path(path).suffix.lower() in (".lnk", ".url")):
                    tags.append("快捷方式未解析")
                    score += 3
                else:
                    tags.append("未签名/无法验证")
                    score += 10
        weak_hit = False
        for token, label in weak_tokens:
            if token in text and label not in tags:
                tags.append(label)
                weak_hit = True
        if weak_hit:
            score += 6
        strong_hit = False
        for token, label in strong_tokens:
            # "-enc" 只匹配真正的参数形式，避免命中普通文件名片段。
            if token == " -enc" and not _re.search(r"\s-(?:enc|encodedcommand)\b", text):
                continue
            if token in text and label not in tags:
                tags.append(label)
                strong_hit = True
        if strong_hit:
            score += 28
        if any(tok in text for tok in temp_tokens):
            if "临时/下载目录" not in tags:
                tags.append("临时/下载目录")
            score += 4 if verified else 14
        # DreamAV 情报库联动：已知启动项画像（含“建议关闭”标记）与风险/PUP 软件匹配。
        intel_autorun: dict[str, Any] | None = None
        intel_risk: list[dict[str, Any]] = []
        try:
            from ..intel.store import get_intel_store

            store = get_intel_store()
            if store.available():
                intel_autorun = store.lookup_autorun(
                    str(item.get("name") or ""),
                    str(item.get("command") or ""),
                    str(item.get("path") or ""),
                )
                if isinstance(intel_autorun, dict):
                    desc = str(intel_autorun.get("description") or "").strip()
                    short = desc[:36] + ("…" if len(desc) > 36 else "")
                    if intel_autorun.get("suggest"):
                        tag = f"建议关闭自启：{short}" if short else "情报库建议关闭自启"
                        if tag not in tags:
                            tags.append(tag)
                        # “建议关闭”只是体验建议（如可手动启动的网盘/更新器），不作为风险加分。
                        score += 2
                    elif short:
                        tag = f"已知启动项：{short}"
                        if tag not in tags:
                            tags.append(tag)
                intel_risk = store.match_risk_software(text)
                for entry in intel_risk[:2]:
                    label = str(entry.get("name") or entry.get("recname") or "").strip()
                    if not label:
                        continue
                    tag = (f"弹窗/PUP 软件：{label}" if entry.get("clsname") == "POPUP"
                           else f"风险软件：{label}")
                    if tag not in tags:
                        tags.append(tag)
                if intel_risk:
                    # 风险软件/PUP 画像仅作弱提示：可信签名或仅“建议关闭”类软件不因此升级为高危。
                    score += 6 if trusted else 12
        except Exception:  # noqa: BLE001 - 情报库异常不影响启动项基础评分
            intel_autorun = None
            intel_risk = []
        item["intel_autorun"] = intel_autorun
        item["intel_risk_software"] = intel_risk
        if not item.get("trust_label"):
            if trusted:
                item["trust_label"] = "可信发布者签名"
            elif verified:
                item["trust_label"] = "已签名（证书链有效）"
            elif bad_sig:
                item["trust_label"] = "签名校验失败"
            elif exists and path:
                item["trust_label"] = "未签名/无法验证"
            else:
                item["trust_label"] = ""
        if item.get("source") and "HKLM" in str(item.get("source")):
            machine = True  # noqa: F841 - marker only
        if item.get("disabled_supported") is False:
            item["can_disable"] = False
        diagnostic_tags = list(tags)
        if broken:
            # 已损坏的启动项不参与风险定级：保留诊断标签，但风险分与等级归零。
            score = 0
            tags = ["目标不存在"]
        score = max(0, min(100, score))
        if broken:
            level = "none"
        elif not item.get("enabled"):
            level = "low" if score < 20 else ("medium" if score < 45 else "high")
        elif score >= 70:
            level = "critical"
        elif score >= 45:
            level = "high"
        elif score >= 20:
            level = "medium"
        elif score > 0:
            level = "low"
        else:
            level = "none"
        labels = {"critical": "严重", "high": "高危", "medium": "中危",
                  "low": "低危", "none": "无明显风险"}
        item["broken"] = broken
        item["health"] = "broken" if broken else ("ok" if exists else "unknown")
        item["diagnostic_tags"] = diagnostic_tags
        item["risk_score"] = score
        item["risk_level"] = level
        item["risk_label"] = labels[level]
        item["risk_tags"] = tags
        out.append(item)
    return out


def startup_filter(items: list[dict[str, Any]], query: str = "", status: str = "all",
                   risk: str = "all", sort: str = "risk") -> list[dict[str, Any]]:
    q = str(query or "").strip().lower()
    status = str(status or "all").lower()
    risk = str(risk or "all").lower()
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    result = []
    for item in items:
        if q:
            hay = " ".join(str(item.get(k) or "") for k in
                           ("name", "command", "path", "source", "publisher", "company", "id"))
            if q not in hay.lower():
                continue
        if status == "enabled" and not item.get("enabled"):
            continue
        if status == "disabled" and item.get("enabled"):
            continue
        if risk == "risky" and (
                item.get("broken") or item.get("risk_level") not in ("critical", "high", "medium")):
            continue
        if risk in ("broken", "invalid"):
            if not item.get("broken"):
                continue
        elif risk == "none":
            if item.get("risk_level") != "none" or item.get("broken"):
                continue
        elif risk in ("critical", "high", "medium", "low") and item.get("risk_level") != risk:
            continue
        result.append(item)
    key = str(sort or "risk").lower()
    if key == "name":
        result.sort(key=lambda x: str(x.get("name") or "").lower())
    elif key == "status":
        result.sort(key=lambda x: (bool(x.get("enabled")), str(x.get("name") or "").lower()))
    elif key == "newest":
        result.sort(key=lambda x: (str(x.get("source") or ""), str(x.get("name") or "").lower()))
    elif key == "broken":
        result.sort(key=lambda x: (0 if x.get("broken") else 1,
                                   bool(x.get("enabled")),
                                   str(x.get("name") or "").lower()))
    else:
        result.sort(key=lambda x: (rank.get(str(x.get("risk_level")), 9),
                                   -int(x.get("risk_score") or 0),
                                   str(x.get("name") or "").lower()))
    return result


def startup_stats(items: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "total": len(items),
        "enabled": sum(1 for x in items if x.get("enabled")),
        "disabled": sum(1 for x in items if not x.get("enabled")),
        "broken": sum(1 for x in items if x.get("broken")),
        "risky": sum(1 for x in items if not x.get("broken")
                     and x.get("risk_level") in ("critical", "high", "medium")),
        "critical": sum(1 for x in items if x.get("risk_level") == "critical"),
        "high": sum(1 for x in items if x.get("risk_level") == "high"),
        "medium": sum(1 for x in items if x.get("risk_level") == "medium"),
        "low": sum(1 for x in items if x.get("risk_level") == "low"),
    }


# ================================================================== 3. 信任区
def _trust_meta_path(data_dir: Path | str) -> Path:
    return _ops_dir(data_dir) / "trust_meta.json"


def trust_meta_load(data_dir: Path | str) -> dict[str, dict[str, Any]]:
    raw = _read_json(_trust_meta_path(data_dir), {})
    entries = raw.get("entries") if isinstance(raw, dict) else {}
    return {str(k).lower(): dict(v) for k, v in (entries or {}).items()
            if isinstance(v, dict) and _SHA_RE.match(str(k).lower())}


def trust_meta_save(data_dir: Path | str, entries: dict[str, dict[str, Any]]) -> None:
    _write_json(_trust_meta_path(data_dir), {"version": 1, "entries": entries})


def trust_meta_set(data_dir: Path | str, sha: str, *, ttl_hours: Any = 0,
                   note: str = "", kind: str = "", now: float | None = None) -> dict[str, Any]:
    digest = str(sha or "").strip().lower()
    if not _SHA_RE.match(digest):
        return {"ok": False, "error": "SHA256 格式不正确"}
    try:
        ttl = float(ttl_hours or 0)
    except (TypeError, ValueError):
        return {"ok": False, "error": "有效期必须是数字（小时）"}
    if ttl < 0 or ttl > 24 * 365:
        return {"ok": False, "error": "有效期范围应为 0（永久）到 8760 小时"}
    now = float(now or _now())
    entries = trust_meta_load(data_dir)
    old = entries.get(digest) or {}
    expires_at = now + ttl * 3600 if ttl > 0 else 0.0
    kind_norm = str(kind or old.get("kind") or "").strip().lower()
    if kind_norm not in ("file", "hash", "process"):
        kind_norm = "file" if old.get("kind") == "file" else "hash"
    entries[digest] = {
        "kind": kind_norm,
        "ttl_hours": round(ttl, 3),
        "expires_at": expires_at,
        "note": str(note or old.get("note") or "")[:200],
        "updated_at": now,
        "temporary": ttl > 0,
    }
    trust_meta_save(data_dir, entries)
    return {"ok": True, "sha256": digest, "kind": kind_norm,
            "ttl_hours": round(ttl, 3), "expires_at": expires_at,
            "expires_at_text": _time_text(expires_at) if expires_at else "",
            "note": entries[digest]["note"], "temporary": ttl > 0}


def _derive_trust_items(store, meta: dict[str, dict[str, Any]], now: float,
                        check_paths: bool = True) -> list[dict[str, Any]]:
    """Decorate trust entries with kind/expiry/validity; only hash files on demand path entries."""
    from ..trust.store import sha256_file

    items: list[dict[str, Any]] = []
    for entry in store.entries.values():
        sha = str(entry.sha256).lower()
        m = meta.get(sha) or {}
        path = str(entry.path or "")
        kind = str(m.get("kind") or ("file" if path else "hash")).lower()
        if kind not in ("file", "hash", "process"):
            kind = "file" if path else "hash"
        expires_at = float(m.get("expires_at") or 0.0)
        expired = bool(expires_at and now >= expires_at)
        status = "valid"
        reason = ""
        if expired:
            status = "expired"
            reason = "临时信任已过期"
        elif not path:
            status = "hash_only"
        elif not check_paths:
            status = "valid"
        else:
            try:
                p = Path(path)
                if not p.is_file():
                    status = "missing"
                    reason = "路径不存在"
                elif sha256_file(p) != sha:
                    status = "changed"
                    reason = "文件内容已变化（不再匹配信任哈希）"
            except OSError:
                status = "missing"
                reason = "路径无法读取"
        ttl_hours = float(m.get("ttl_hours") or 0.0)
        items.append({
            "key": sha,
            "is_path": False,
            "exclusion_id": "",
            "sha256": sha,
            "path": path,
            "size": int(entry.size or 0),
            "source": entry.source,
            "note": str(m.get("note") or entry.note or ""),
            "created": float(entry.created or 0.0),
            "last_seen": float(entry.last_seen or 0.0),
            "kind": kind,
            "kind_label": {"file": "文件", "hash": "哈希", "process": "进程"}.get(kind, kind),
            "ttl_hours": ttl_hours,
            "temporary": bool(ttl_hours > 0 or expires_at > 0),
            "expires_at": expires_at,
            "expires_at_text": _time_text(expires_at) if expires_at else "",
            "expired": expired,
            "status": status,
            "status_label": {
                "valid": "有效", "hash_only": "哈希有效", "missing": "路径失效",
                "changed": "内容变化", "expired": "已过期",
            }.get(status, status),
            "reason": reason,
        })
    return items


def _parse_stamp(value: Any) -> float:
    text = str(value or "").strip()
    if not text:
        return 0.0
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return time.mktime(time.strptime(text[:19], fmt))
        except (ValueError, OverflowError):
            continue
    try:
        return float(text)
    except (TypeError, ValueError):
        return 0.0


def _path_trust_items(now: float, check_paths: bool = True) -> list[dict[str, Any]]:
    """原「扫描排除」的目录/文件路径豁免，合并展示在信任区列表里。

    单个文件走内容哈希信任（_derive_trust_items）；只有按路径直接跳过的目录
    （以及历史遗留的文件排除项）从这里进入信任区列表，统一在信任区里查看、
    选择与移除。
    """
    try:
        from ..scan import exclusions

        rows = exclusions.list_items()
    except Exception:  # noqa: BLE001
        rows = []
    items: list[dict[str, Any]] = []
    for row in rows or []:
        path = str(row.get("path") or "")
        if not path:
            continue
        kind = "dir" if str(row.get("kind") or "").lower() == "dir" else "file"
        exists = True
        if check_paths:
            try:
                exists = Path(path).exists()
            except OSError:
                exists = False
        stamp = _parse_stamp(row.get("created_at")) or 0.0
        item_id = str(row.get("id") or "")
        items.append({
            "key": f"path:{item_id}",
            "is_path": True,
            "exclusion_id": item_id,
            "sha256": "",
            "path": path,
            "size": 0,
            "source": "trust",
            "note": "",
            "created": stamp,
            "last_seen": stamp,
            "kind": kind,
            "kind_label": "目录" if kind == "dir" else "文件",
            "ttl_hours": 0.0,
            "temporary": False,
            "expires_at": 0.0,
            "expires_at_text": "",
            "expired": False,
            "status": "valid" if exists else "missing",
            "status_label": "有效" if exists else "路径失效",
            "reason": ("整个目录不参与手动/定时扫描；R3 主动防御不受影响。" if kind == "dir"
                       else "该文件不参与手动/定时扫描；R3 主动防御不受影响。")
                      if exists else "路径不存在（该路径豁免已失效）",
        })
    return items


def _trust_remove_hashes(store, data_dir: Path | str, digests: list[str]) -> tuple[int, list[str]]:
    removed = 0
    errors: list[str] = []
    if not digests:
        return 0, []
    if hasattr(store, "remove_many"):
        removed, errors, err = store.remove_many(digests)
        if err:
            errors.append(err)
    else:  # 兼容旧版 store
        for sha in digests:
            ok, err = store.remove_hash(sha)
            if ok:
                removed += 1
            elif err != "条目不存在":
                errors.append(f"{sha[:12]}: {err}")
    meta = trust_meta_load(data_dir)
    for sha in digests:
        meta.pop(sha, None)
    trust_meta_save(data_dir, meta)
    return removed, errors


def trust_enhanced(data_dir: Path | str | None = None, *, query: str = "", kind: str = "all",
                   status: str = "all", sort: str = "newest", limit: int = 500,
                   purge_expired: bool = True) -> dict[str, Any]:
    from ..trust.store import TrustStore

    try:
        store = TrustStore()
        if data_dir is None:
            data_dir = store.path.parent.parent
        store.import_legacy()
        meta = trust_meta_load(data_dir)
        now = _now()
        # 过期临时信任：自动撤销（TTL 由用户主动设置），并写审计。
        expired_shas = [sha for sha, info in meta.items()
                        if float(info.get("expires_at") or 0.0) > 0
                        and now >= float(info.get("expires_at") or 0.0)]
        if purge_expired and expired_shas:
            removed, errors = _trust_remove_hashes(store, data_dir, expired_shas)
            audit(data_dir, "trust", "expire_cleanup",
                  f"临时信任到期自动移除 {removed} 条", ok=not errors,
                  extra={"removed": removed, "errors": errors})
            meta = trust_meta_load(data_dir)
        all_items = _derive_trust_items(store, meta, now) + _path_trust_items(now)
        qtext = str(query or "").strip().lower()
        kind = str(kind or "all").lower()
        status = str(status or "all").lower()
        filtered = []
        for item in all_items:
            if kind == "temporary" and not item["temporary"]:
                continue
            if kind in ("file", "hash", "process", "dir") and item["kind"] != kind:
                continue
            if status == "invalid" and item["status"] not in ("missing", "changed"):
                continue
            if status == "valid" and item["status"] not in ("valid", "hash_only"):
                continue
            if status == "hash_only" and item["status"] != "hash_only":
                continue
            if status == "temporary" and not item["temporary"]:
                continue
            if qtext:
                hay = " ".join(str(item.get(k) or "") for k in
                               ("sha256", "path", "note", "source", "status_label", "kind_label"))
                if qtext not in hay.lower():
                    continue
            filtered.append(item)
        key = str(sort or "newest").lower()
        def _row_key(row: dict[str, Any]) -> str:
            return str(row.get("key") or row.get("sha256") or "")
        if key == "oldest":
            filtered.sort(key=lambda x: (x["created"], _row_key(x)))
        elif key == "name":
            filtered.sort(key=lambda x: (Path(x["path"]).name.lower() if x["path"] else _row_key(x), x["path"]))
        elif key == "expires":
            filtered.sort(key=lambda x: (x["expires_at"] or 10**15, _row_key(x)))
        elif key == "size":
            filtered.sort(key=lambda x: (-x["size"], _row_key(x)))
        else:
            filtered.sort(key=lambda x: (-x["last_seen"], _row_key(x)))
        try:
            limit_n = max(1, min(int(limit), 2000))
        except (TypeError, ValueError):
            limit_n = 500
        stats = {
            "total": len(all_items),
            "shown": len(filtered),
            "file": sum(1 for x in all_items if x["kind"] == "file"),
            "hash": sum(1 for x in all_items if x["kind"] == "hash"),
            "dir": sum(1 for x in all_items if x["kind"] == "dir"),
            "path": sum(1 for x in all_items if x.get("is_path")),
            "temporary": sum(1 for x in all_items if x["temporary"]),
            "invalid": sum(1 for x in all_items if x["status"] in ("missing", "changed")),
            "expired": sum(1 for x in all_items if x["status"] == "expired"),
        }
        return {"ok": True, "items": filtered[:limit_n], "total": len(all_items),
                "shown": min(len(filtered), limit_n), "stats": stats,
                "store_path": str(store.path), "limit": limit_n}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "items": [], "stats": {}}


def trust_cleanup(data_dir: Path | str | None = None, *, scope: str = "invalid", dry_run: bool = True,
                  confirm: bool = False, hashes: list[str] | None = None) -> dict[str, Any]:
    from ..trust.store import TrustStore

    try:
        store = TrustStore()
        if data_dir is None:
            data_dir = store.path.parent.parent
        store.import_legacy()
        meta = trust_meta_load(data_dir)
        now = _now()
        items = _derive_trust_items(store, meta, now) + _path_trust_items(now)
        scope = str(scope or "invalid").lower()
        if scope not in ("invalid", "expired", "all"):
            scope = "invalid"
        candidates = []
        for item in items:
            if item["status"] == "expired":
                if scope in ("expired", "all"):
                    candidates.append(item)
            elif item["status"] in ("missing", "changed"):
                if scope in ("invalid", "all"):
                    candidates.append(item)
        if hashes:
            wanted = {str(x).strip().lower() for x in hashes}
            candidates = [x for x in candidates if x["sha256"] in wanted]
        # 去重并最多处理 5000 条，防止误触大量删除时阻塞界面。
        seen = set()
        unique = []
        for item in candidates:
            row_key = str(item.get("key") or item.get("sha256") or "")
            if not row_key or row_key in seen:
                continue
            seen.add(row_key)
            unique.append(item)
        candidates = unique[:5000]
        if dry_run:
            return {"ok": True, "dry_run": True, "scope": scope,
                    "count": len(candidates), "items": candidates,
                    "note": "仅预览，未移除任何信任条目"}
        if not confirm:
            return {"ok": False, "error": "清理信任条目需要明确确认（confirm=true）"}
        path_items = [x for x in candidates if x.get("is_path")]
        digests = [x["sha256"] for x in candidates if not x.get("is_path")]
        removed = 0
        errors: list[str] = []
        if digests:
            removed, hash_errors = _trust_remove_hashes(store, data_dir, digests)
            errors.extend(hash_errors)
        remaining_paths = 0
        try:
            from ..scan import exclusions

            for item in path_items:
                try:
                    if exclusions.remove(str(item.get("exclusion_id") or "")):
                        removed += 1
                    else:
                        errors.append(f"{item.get('path') or item.get('key')}: 条目不存在")
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{item.get('path') or item.get('key')}: {exc}")
            remaining_paths = len(exclusions.list_items())
        except Exception as exc:  # noqa: BLE001
            if path_items:
                errors.append(f"路径信任存储不可用：{exc}")
        audit(data_dir, "trust", "cleanup",
              f"清理 {scope} 信任条目 {removed} 条，失败 {len(errors)} 条",
              ok=not errors, extra={"scope": scope, "removed": removed, "errors": errors[:20]})
        return {"ok": not errors, "dry_run": False, "scope": scope, "removed": removed,
                "count": removed, "errors": errors[:20],
                "remaining": len(store.hashes) + remaining_paths}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


# ================================================================== 4. 规则统计
def _rule_feedback_path(data_dir: Path | str) -> Path:
    return _ops_dir(data_dir) / "rule_feedback.json"


def rule_feedback_load(data_dir: Path | str) -> dict[str, dict[str, Any]]:
    raw = _read_json(_rule_feedback_path(data_dir), {})
    rules = raw.get("rules") if isinstance(raw, dict) else {}
    return {str(k): dict(v) for k, v in (rules or {}).items() if isinstance(v, dict)}


def rule_feedback_set(data_dir: Path | str, rule_id: str, *, false_positive: bool,
                      note: str = "") -> dict[str, Any]:
    rid = str(rule_id or "").strip()
    if not rid:
        return {"ok": False, "error": "缺少规则 ID"}
    rules = rule_feedback_load(data_dir)
    if false_positive:
        rules[rid] = {"false_positive": True, "note": str(note or "")[:300],
                      "updated_at": _now(), "updated_at_text": _time_text()}
    else:
        rules.pop(rid, None)
    _write_json(_rule_feedback_path(data_dir), {"version": 1, "rules": rules})
    audit(data_dir, "guard", "rule_false_positive" if false_positive else "rule_false_positive_clear",
          f"规则 {rid} {'标记误报' if false_positive else '撤销误报'}",
          extra={"rule_id": rid})
    return {"ok": True, "rule_id": rid, "false_positive": bool(false_positive),
            "note": (rules.get(rid) or {}).get("note", "")}


def _classify_rule_action(event: dict[str, Any]) -> str:
    action = str(event.get("action") or event.get("decision") or "").strip().lower()
    result = str(event.get("result") or "").strip().lower()
    blocked_words = ("block", "deny", "denied", "terminat", "kill", "quarantin", "remov",
                     "prevent", "suspend", "restore", "reject", "delete")
    allowed_words = ("allow", "permit", "whitelist", "trusted")
    if event.get("blocked") is True or any(w in action for w in blocked_words) or any(w in result for w in blocked_words):
        return "blocked"
    if any(w in action for w in allowed_words) or result in ("allowed", "allow", "permitted"):
        return "allowed"
    return "alerted"


def guard_rule_stats(data_dir: Path | str, log_path: Path | str, rules: list[dict[str, Any]] | None = None,
                     days: int = 7) -> dict[str, Any]:
    """Aggregate rule hits from guard.jsonl for the recent N days + manual FP feedback."""
    try:
        days = max(1, min(int(days), 90))
    except (TypeError, ValueError):
        days = 7
    now = _now()
    cutoff = now - days * 86400
    fb = rule_feedback_load(data_dir)
    buckets: dict[str, dict[str, Any]] = {}

    def bucket(rid: str) -> dict[str, Any]:
        key = str(rid or "").strip()
        if key not in buckets:
            buckets[key] = {"hits": 0, "blocked": 0, "allowed": 0, "alerted": 0,
                            "daily": [0] * days, "last_ts": 0.0, "last_time": "",
                            "last_detail": "", "last_path": "", "recent": []}
        return buckets[key]

    path = Path(log_path)
    lines_read = 0
    if path.is_file():
        try:
            # 仅读取文件尾部，防止超大日志拖慢界面；24MB 足够覆盖近期命中。
            size = path.stat().st_size
            with path.open("rb") as handle:
                if size > 24 * 1024 * 1024:
                    handle.seek(size - 24 * 1024 * 1024)
                    handle.readline()
                raw_lines = handle.read().decode("utf-8", errors="replace").splitlines()
            for line in raw_lines[-50000:]:
                lines_read += 1
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue
                rid = str(event.get("rule_id") or event.get("rule") or event.get("rule_label") or "").strip()
                if not rid:
                    detail = str(event.get("detail") or "")
                    m = re.search(r"\brule[=: ]+([A-Za-z0-9_.:-]{3,80})", detail)
                    if m:
                        rid = m.group(1)
                if not rid:
                    continue
                ts = parse_timestamp(event.get("ts") or event.get("time") or event.get("timestamp"))
                if ts and ts < cutoff:
                    continue
                if not ts:
                    ts = now
                day_idx = int((now - ts) // 86400)
                if day_idx < 0 or day_idx >= days:
                    continue
                b = bucket(rid)
                b["hits"] += 1
                b[_classify_rule_action(event)] += 1
                b["daily"][days - 1 - day_idx] += 1
                if ts >= b["last_ts"]:
                    b["last_ts"] = ts
                    b["last_time"] = _time_text(ts)
                    b["last_detail"] = str(event.get("detail") or event.get("action") or "")[:200]
                    b["last_path"] = str(event.get("path") or event.get("target") or "")[:300]
                if len(b["recent"]) < 3:
                    b["recent"].append({
                        "time": _time_text(ts),
                        "action": str(event.get("action") or event.get("decision") or ""),
                        "verdict": str(event.get("verdict") or ""),
                        "detail": str(event.get("detail") or "")[:160],
                        "path": str(event.get("path") or "")[:200],
                    })
        except OSError:
            pass

    rule_list = []
    seen_rules = set()
    for raw in rules or []:
        if not isinstance(raw, dict):
            continue
        rid = str(raw.get("id") or "").strip()
        if not rid:
            continue
        seen_rules.add(rid)
        b = buckets.get(rid) or {}
        feedback = fb.get(rid) or {}
        hits = int(b.get("hits") or 0)
        rule_list.append({
            "id": rid,
            "name": str(raw.get("name") or rid),
            "target": raw.get("target") or "",
            "severity": raw.get("severity") or "",
            "enabled": raw.get("enabled") is not False,
            "source": raw.get("source") or "",
            "hits": hits,
            "blocked": int(b.get("blocked") or 0),
            "allowed": int(b.get("allowed") or 0),
            "alerted": int(b.get("alerted") or 0),
            "daily": b.get("daily") or [0] * days,
            "last_ts": float(b.get("last_ts") or 0.0),
            "last_time": b.get("last_time") or "",
            "last_detail": b.get("last_detail") or "",
            "last_path": b.get("last_path") or "",
            "recent": b.get("recent") or [],
            "false_positive": bool(feedback.get("false_positive")),
            "false_positive_note": feedback.get("note") or "",
            "false_positive_at": feedback.get("updated_at") or 0.0,
        })
    extra = []
    for rid, b in sorted(buckets.items(), key=lambda kv: -int(kv[1].get("hits") or 0)):
        if rid in seen_rules:
            continue
        feedback = fb.get(rid) or {}
        extra.append({
            "id": rid, "name": rid, "target": "telemetry", "severity": "",
            "enabled": True, "source": "telemetry",
            "hits": int(b.get("hits") or 0),
            "blocked": int(b.get("blocked") or 0),
            "allowed": int(b.get("allowed") or 0),
            "alerted": int(b.get("alerted") or 0),
            "daily": b.get("daily") or [0] * days,
            "last_ts": float(b.get("last_ts") or 0.0),
            "last_time": b.get("last_time") or "",
            "last_detail": b.get("last_detail") or "",
            "last_path": b.get("last_path") or "",
            "recent": b.get("recent") or [],
            "false_positive": bool(feedback.get("false_positive")),
            "false_positive_note": feedback.get("note") or "",
            "false_positive_at": feedback.get("updated_at") or 0.0,
        })
    total_hits = sum(x["hits"] for x in rule_list) + sum(x["hits"] for x in extra)
    total_blocked = sum(x["blocked"] for x in rule_list) + sum(x["blocked"] for x in extra)
    summary = {
        "rule_count": len(rule_list) + len(extra),
        "rules_with_hits": sum(1 for x in rule_list + extra if x["hits"] > 0),
        "total_hits": total_hits,
        "blocked": total_blocked,
        "alerted": sum(x["alerted"] for x in rule_list) + sum(x["alerted"] for x in extra),
        "allowed": sum(x["allowed"] for x in rule_list) + sum(x["allowed"] for x in extra),
        "false_positive": sum(1 for x in rule_list + extra if x["false_positive"]),
    }
    return {"ok": True, "days": days, "generated_at": _time_text(now),
            "summary": summary, "rules": rule_list, "extra_rules": extra[:50],
            "log_lines": lines_read}


# ================================================================== 5. 时间线标记
def timeline_marks_path(data_dir: Path | str) -> Path:
    return _ops_dir(data_dir) / "timeline_marks.json"


def timeline_marks_load(data_dir: Path | str) -> dict[str, dict[str, Any]]:
    raw = _read_json(timeline_marks_path(data_dir), {})
    marks = raw.get("marks") if isinstance(raw, dict) else {}
    return {str(k): dict(v) for k, v in (marks or {}).items() if isinstance(v, dict)}


def timeline_mark_set(data_dir: Path | str, *, fingerprint: str, marked: bool = True,
                      note: str = "", summary: str = "") -> dict[str, Any]:
    key = str(fingerprint or "").strip()
    if not key:
        return {"ok": False, "error": "缺少事件指纹"}
    marks = timeline_marks_load(data_dir)
    if marked:
        marks[key] = {"marked": True, "note": str(note or "")[:300],
                      "summary": str(summary or "")[:300],
                      "marked_at": _now(), "marked_at_text": _time_text()}
    else:
        marks.pop(key, None)
    _write_json(timeline_marks_path(data_dir), {"version": 1, "marks": marks})
    return {"ok": True, "fingerprint": key, "marked": bool(marked),
            "count": len(marks)}


def timeline_summary(events: list[dict[str, Any]], marks: dict[str, dict[str, Any]]) -> dict[str, Any]:
    by_severity: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    by_source: dict[str, int] = {}
    rules: dict[str, int] = {}
    processes: dict[str, int] = {}
    marked_count = 0
    for event in events or []:
        sev = str(event.get("severity") or "info").lower()
        kind = str(event.get("kind") or "event").lower()
        source = str(event.get("source") or "unknown").lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_kind[kind] = by_kind.get(kind, 0) + 1
        by_source[source] = by_source.get(source, 0) + 1
        if event.get("rule_id"):
            rid = str(event["rule_id"])
            rules[rid] = rules.get(rid, 0) + 1
        if event.get("process"):
            proc = str(event["process"])
            processes[proc] = processes.get(proc, 0) + 1
        if event.get("marked"):
            marked_count += 1
    return {
        "total": len(events or []),
        "marked": marked_count,
        "marks_total": len(marks),
        "by_severity": by_severity,
        "by_kind": by_kind,
        "by_source": by_source,
        "top_rules": sorted(([{"id": k, "count": v} for k, v in rules.items()]),
                            key=lambda x: -x["count"])[:8],
        "top_processes": sorted(([{"name": k, "count": v} for k, v in processes.items()]),
                                key=lambda x: -x["count"])[:8],
    }


# ================================================================== 6. 定时报告
def _report_schedule_path(data_dir: Path | str) -> Path:
    return Path(data_dir) / "report_schedule.json"


def _parse_hhmm(value: str) -> tuple[int, int] | None:
    m = re.match(r"^(\d{1,2}):(\d{2})$", str(value or "").strip())
    if not m:
        return None
    hour, minute = int(m.group(1)), int(m.group(2))
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        return None
    return hour, minute


def _next_report_time(now: float, frequency: str, run_time: str, weekday: int = 0) -> float:
    hm = _parse_hhmm(run_time) or (9, 0)
    base = datetime.fromtimestamp(now)
    target = base.replace(hour=hm[0], minute=hm[1], second=0, microsecond=0)
    if frequency == "weekly":
        # weekday: 0=周一 ... 6=周日
        days_ahead = (int(weekday) - base.weekday()) % 7
        target = target + timedelta(days=days_ahead)
        if target.timestamp() <= now:
            target = target + timedelta(days=7)
    else:
        if target.timestamp() <= now:
            target = target + timedelta(days=1)
    return target.timestamp()


def report_schedule_get(data_dir: Path | str) -> dict[str, Any]:
    raw = _read_json(_report_schedule_path(data_dir), {})
    if not isinstance(raw, dict):
        raw = {}
    frequency = "weekly" if str(raw.get("frequency")) == "weekly" else "daily"
    run_time = str(raw.get("time") or "09:00")
    if _parse_hhmm(run_time) is None:
        run_time = "09:00"
    try:
        weekday = max(0, min(6, int(raw.get("weekday") or 0)))
    except (TypeError, ValueError):
        weekday = 0
    enabled = bool(raw.get("enabled", False))
    now = _now()
    next_ts = float(raw.get("next_run_ts") or 0.0)
    if enabled and next_ts <= now:
        next_ts = _next_report_time(now, frequency, run_time, weekday)
        raw["next_run_ts"] = next_ts
        raw["next_run"] = _time_text(next_ts)
        _write_json(_report_schedule_path(data_dir), raw)
    return {
        "ok": True,
        "enabled": enabled,
        "frequency": frequency,
        "frequency_label": "每周" if frequency == "weekly" else "每天",
        "time": run_time,
        "weekday": weekday,
        "last_run_ts": float(raw.get("last_run_ts") or 0.0),
        "last_run": str(raw.get("last_run") or ""),
        "last_report": str(raw.get("last_report") or ""),
        "last_summary": raw.get("last_summary") if isinstance(raw.get("last_summary"), dict) else {},
        "next_run_ts": next_ts,
        "next_run": _time_text(next_ts) if next_ts else "",
        "schedule_file": str(_report_schedule_path(data_dir)),
    }


def report_schedule_set(data_dir: Path | str, payload: dict[str, Any] | None = None,
                        **kwargs: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        payload = {}
    merged = {**payload, **kwargs}
    current = report_schedule_get(data_dir)
    enabled = bool(merged.get("enabled", current["enabled"]))
    frequency = str(merged.get("frequency", current["frequency"]) or "daily").lower()
    if frequency not in ("daily", "weekly"):
        frequency = "daily"
    run_time = str(merged.get("time", current["time"]) or "09:00").strip()
    if _parse_hhmm(run_time) is None:
        return {"ok": False, "error": "时间格式应为 HH:MM（例如 09:00）"}
    try:
        weekday = max(0, min(6, int(merged.get("weekday", current["weekday"]))))
    except (TypeError, ValueError):
        return {"ok": False, "error": "星期参数无效"}
    now = _now()
    raw = _read_json(_report_schedule_path(data_dir), {})
    if not isinstance(raw, dict):
        raw = {}
    raw.update({
        "enabled": enabled, "frequency": frequency, "time": run_time,
        "weekday": weekday, "updated_at": now,
    })
    if enabled:
        raw["next_run_ts"] = _next_report_time(now, frequency, run_time, weekday)
        raw["next_run"] = _time_text(raw["next_run_ts"])
    else:
        raw["next_run_ts"] = 0.0
        raw["next_run"] = ""
    _write_json(_report_schedule_path(data_dir), raw)
    audit(data_dir, "reports", "schedule_save",
          f"定时报告 {'开启' if enabled else '关闭'} · {frequency} {run_time} 周{weekday + 1}")
    return report_schedule_get(data_dir)


def _report_history_path(data_dir: Path | str) -> Path:
    return _ops_dir(data_dir) / "report_history.json"


def report_history_load(data_dir: Path | str) -> list[dict[str, Any]]:
    raw = _read_json(_report_history_path(data_dir), {})
    items = raw.get("reports") if isinstance(raw, dict) else []
    return [x for x in (items or []) if isinstance(x, dict)]


def report_compare(previous: dict[str, Any] | None, current: dict[str, Any]) -> dict[str, Any]:
    if not previous:
        return {"has_previous": False, "score_delta": 0, "changes": [],
                "note": "首次生成，暂无上期对比"}

    def metric(data: dict[str, Any], key: str) -> int:
        value = data.get(key)
        if isinstance(value, dict):
            value = value.get("count", value.get("total", 0))
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    changes = []
    labels = {"quarantine": "隔离区", "trust": "信任区", "network": "外联连接",
              "startup": "启动项"}
    for key, label in labels.items():
        before, after = metric(previous, key), metric(current, key)
        changes.append({"key": key, "label": label, "before": before, "after": after,
                        "delta": after - before})
    before_score = int(previous.get("score") or 0)
    after_score = int(current.get("score") or 0)
    return {
        "has_previous": True,
        "previous_at": previous.get("generated_at") or "",
        "score_delta": after_score - before_score,
        "changes": changes,
        "note": "较上次：" + ("、".join(
            f"{row['label']} {row['delta']:+d}" for row in changes if row["delta"]) or "各项数量无变化"),
    }


def _snapshot_from_report(report_data: dict[str, Any], score_payload: dict[str, Any]) -> dict[str, Any]:
    def count(key: str) -> int:
        value = report_data.get(key)
        if isinstance(value, dict):
            value = value.get("count", value.get("total", 0))
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0
    return {
        "generated_at": report_data.get("generated_at") or _time_text(),
        "score": int(score_payload.get("score") or 0),
        "grade": str(score_payload.get("grade") or ""),
        "quarantine": count("quarantine"),
        "trust": count("trust"),
        "network": count("network"),
        "startup": count("startup"),
    }


def report_record_result(data_dir: Path | str, report_data: dict[str, Any],
                         score_payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    history = report_history_load(data_dir)
    previous = history[-1] if history else None
    snapshot = _snapshot_from_report(report_data, score_payload)
    comparison = report_compare(previous, snapshot)
    history.append(snapshot)
    history = history[-30:]
    _write_json(_report_history_path(data_dir), {"version": 1, "reports": history})
    audit(data_dir, "reports", "scheduled_report",
          f"生成定时安全报告；{comparison['note']}",
          extra={"snapshot": snapshot, "comparison": comparison})
    return snapshot, comparison


def report_schedule_mark_run(data_dir: Path | str, *, report_path: str, snapshot: dict[str, Any]) -> dict[str, Any]:
    now = _now()
    raw = _read_json(_report_schedule_path(data_dir), {})
    if not isinstance(raw, dict):
        raw = {}
    raw["last_run_ts"] = now
    raw["last_run"] = _time_text(now)
    raw["last_report"] = str(report_path or "")
    raw["last_summary"] = snapshot
    if raw.get("enabled"):
        raw["next_run_ts"] = _next_report_time(now, str(raw.get("frequency") or "daily"),
                                               str(raw.get("time") or "09:00"),
                                               int(raw.get("weekday") or 0))
        raw["next_run"] = _time_text(raw["next_run_ts"])
    _write_json(_report_schedule_path(data_dir), raw)
    return report_schedule_get(data_dir)


# ================================================================== 7. 配置备份
BACKUP_ALLOWLIST = (
    "config.json",
    "data/guard/rules.json",
    "data/trust/trust.json",
    "data/models/hash_whitelist.txt",
    "data/exclusions.json",
    "data/schedules.json",
    "data/scan_plans.json",
    "data/rules/url_blacklist.json",
    "data/startup/disabled.json",
    "data/startup/snapshot.json",
    "data/quarantine/auto_clean.json",
    "data/report_schedule.json",
    "data/ops/trust_meta.json",
    "data/ops/rule_feedback.json",
)
_BACKUP_LABELS = {
    "config.json": "应用配置",
    "data/guard/rules.json": "规则中心规则",
    "data/trust/trust.json": "信任库",
    "data/models/hash_whitelist.txt": "引擎哈希白名单",
    "data/exclusions.json": "目录 / 文件路径豁免（信任区）",
    "data/schedules.json": "扫描计划",
    "data/scan_plans.json": "扫描方案",
    "data/rules/url_blacklist.json": "恶意网址库",
    "data/startup/disabled.json": "启动项禁用备份",
    "data/startup/snapshot.json": "启动项状态快照",
    "data/quarantine/auto_clean.json": "隔离区自动清理设置",
    "data/report_schedule.json": "定时报告设置",
    "data/ops/trust_meta.json": "信任区分组/临时信任元数据",
    "data/ops/rule_feedback.json": "规则误报反馈",
}


def _backup_dir(reports_dir: Path | str) -> Path:
    path = Path(reports_dir) / "backups"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _backup_source(project_root: Path | str, archive_name: str) -> Path | None:
    if archive_name == "config.json":
        return Path(project_root) / "config.json"
    if archive_name.startswith("data/"):
        return Path(project_root) / "data" / archive_name[len("data/"):]
    return None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def config_backup_export(project_root: Path | str, reports_dir: Path | str,
                         label: str = "") -> dict[str, Any]:
    try:
        root = Path(project_root)
        out_dir = _backup_dir(reports_dir)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        name = f"DreamAV-config-backup-{stamp}.zip"
        counter = 1
        while (out_dir / name).exists():
            name = f"DreamAV-config-backup-{stamp}_{counter}.zip"
            counter += 1
        archive_path = out_dir / name
        files_meta: list[dict[str, Any]] = []
        payloads: dict[str, bytes] = {}
        skipped: list[dict[str, str]] = []
        for arcname in BACKUP_ALLOWLIST:
            src = _backup_source(project_root, arcname)
            if src is None or not src.is_file():
                skipped.append({"name": arcname, "reason": "文件不存在"})
                continue
            try:
                data = src.read_bytes()
            except OSError as exc:
                skipped.append({"name": arcname, "reason": f"{type(exc).__name__}: {exc}"})
                continue
            payloads[arcname] = data
            files_meta.append({"name": arcname, "label": _BACKUP_LABELS.get(arcname, arcname),
                               "size": len(data), "sha256": _sha256_bytes(data)})
        manifest = {
            "format": "dreamav-config-backup",
            "version": 1,
            "created_at": _now(),
            "created_at_text": _time_text(),
            "label": str(label or "")[:80],
            "file_count": len(files_meta),
            "files": files_meta,
            "skipped": skipped,
        }
        manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", manifest_bytes)
            for item in files_meta:
                zf.writestr(item["name"], payloads[item["name"]])
        archive_bytes = archive_path.read_bytes()
        result = {
            "ok": True,
            "name": name,
            "path": str(archive_path),
            "size": len(archive_bytes),
            "sha256": _sha256_bytes(archive_bytes),
            "created_at_text": manifest["created_at_text"],
            "file_count": len(files_meta),
            "total_size": sum(x["size"] for x in files_meta),
            "files": files_meta,
            "skipped": skipped,
        }
        audit(project_root / "data", "backup", "export",
              f"导出配置备份 {name}（{len(files_meta)} 个文件）", extra={"name": name})
        return result
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def _resolve_backup_path(reports_dir: Path | str, path: str) -> Path:
    base = _backup_dir(reports_dir).resolve()
    raw = str(path or "").strip()
    if not raw:
        raise ValueError("缺少备份文件路径")
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        # 允许直接传备份目录中的文件名。
        candidate = base / candidate
    candidate = candidate.resolve()
    if candidate.parent != base:
        raise ValueError("只允许读取 DreamAV 备份目录中的配置文件")
    if not candidate.is_file():
        raise FileNotFoundError("备份文件不存在")
    if candidate.suffix.lower() != ".zip":
        raise ValueError("备份文件必须是 .zip")
    return candidate


def _inspect_backup(project_root: Path | str, reports_dir: Path | str,
                    path: str) -> dict[str, Any]:
    resolved = _resolve_backup_path(reports_dir, path)
    with zipfile.ZipFile(resolved, "r") as zf:
        names = zf.namelist()
        if "manifest.json" not in names:
            raise ValueError("备份包缺少 manifest.json")
        try:
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"备份清单损坏: {exc}") from exc
        if not isinstance(manifest, dict) or manifest.get("format") != "dreamav-config-backup":
            raise ValueError("不是 DreamAV 配置备份包")
        entries = manifest.get("files") if isinstance(manifest.get("files"), list) else []
        allowed = set(BACKUP_ALLOWLIST)
        files_out: list[dict[str, Any]] = []
        tampered: list[str] = []
        for item in entries:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            if name not in allowed:
                tampered.append(f"{name or '?'}: 不在允许列表")
                continue
            if name not in names:
                tampered.append(f"{name}: 清单中的文件缺失")
                continue
            data = zf.read(name)
            actual = _sha256_bytes(data)
            expected = str(item.get("sha256") or "")
            if actual != expected:
                tampered.append(f"{name}: SHA-256 不匹配")
                continue
            src = _backup_source(project_root, name)
            exists = bool(src and src.is_file())
            cur_size = 0
            cur_sha = ""
            if exists:
                try:
                    cur = src.read_bytes()
                    cur_size = len(cur)
                    cur_sha = _sha256_bytes(cur)
                except OSError:
                    exists = False
            files_out.append({
                "name": name,
                "label": _BACKUP_LABELS.get(name, name),
                "size": len(data),
                "sha256": actual,
                "exists": exists,
                "current_size": cur_size,
                "current_sha256": cur_sha,
                "changed": (not exists) or cur_sha != actual,
            })
    return {
        "path": str(resolved),
        "name": resolved.name,
        "manifest": manifest,
        "files": files_out,
        "tampered": tampered,
        "created_at_text": manifest.get("created_at_text") or "",
        "label": manifest.get("label") or "",
    }


def config_backup_list(project_root: Path | str, reports_dir: Path | str,
                       limit: int = 30) -> dict[str, Any]:
    try:
        base = _backup_dir(reports_dir)
        items = []
        for path in sorted(base.glob("DreamAV-config-backup-*.zip"),
                           key=lambda p: p.stat().st_mtime, reverse=True)[:max(1, min(int(limit), 100))]:
            meta: dict[str, Any] | None = None
            error = ""
            try:
                with zipfile.ZipFile(path, "r") as zf:
                    raw = json.loads(zf.read("manifest.json").decode("utf-8"))
                    if isinstance(raw, dict) and raw.get("format") == "dreamav-config-backup":
                        meta = raw
            except Exception as exc:  # noqa: BLE001
                error = f"{type(exc).__name__}: {exc}"
            stat = path.stat()
            items.append({
                "name": path.name,
                "path": str(path),
                "size": stat.st_size,
                "mtime": stat.st_mtime,
                "mtime_text": _time_text(stat.st_mtime),
                "created_at_text": (meta or {}).get("created_at_text") or _time_text(stat.st_mtime),
                "file_count": int((meta or {}).get("file_count") or 0),
                "label": (meta or {}).get("label") or "",
                "valid": bool(meta) and not error,
                "error": error,
            })
        return {"ok": True, "items": items, "dir": str(base), "count": len(items)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "items": []}


def config_backup_preview(project_root: Path | str, reports_dir: Path | str,
                          path: str) -> dict[str, Any]:
    try:
        info = _inspect_backup(project_root, reports_dir, path)
        changed = [x["name"] for x in info["files"] if x["changed"]]
        return {
            "ok": not info["tampered"],
            "safe": not info["tampered"],
            "name": info["name"],
            "path": info["path"],
            "created_at_text": info["created_at_text"],
            "label": info["label"],
            "files": info["files"],
            "changed": changed,
            "unchanged_count": len(info["files"]) - len(changed),
            "tampered": info["tampered"],
            "note": ("校验通过，可恢复；恢复前会自动保存当前配置备份。"
                     if not info["tampered"] else "备份校验失败，已禁止恢复。"),
        }
    except (ValueError, FileNotFoundError, zipfile.BadZipFile, OSError) as exc:
        return {"ok": False, "safe": False, "error": str(exc), "files": [], "tampered": []}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "safe": False, "error": f"{type(exc).__name__}: {exc}",
                "files": [], "tampered": []}


def config_backup_restore(project_root: Path | str, reports_dir: Path | str,
                          path: str, *, confirm: bool = False) -> dict[str, Any]:
    if not confirm:
        return {"ok": False, "error": "恢复配置需要明确确认（confirm=true）"}
    try:
        info = _inspect_backup(project_root, reports_dir, path)
        if info["tampered"]:
            return {"ok": False, "error": "备份校验失败，拒绝恢复：" + "；".join(info["tampered"][:5])}
        if not info["files"]:
            return {"ok": False, "error": "备份中没有可恢复的配置文件"}
        # 恢复前先给当前配置做一份安全备份。
        safety = config_backup_export(project_root, reports_dir, label="恢复前自动备份")
        resolved = Path(info["path"])
        restored: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        with zipfile.ZipFile(resolved, "r") as zf:
            for item in info["files"]:
                name = item["name"]
                target = _backup_source(project_root, name)
                if target is None or name not in BACKUP_ALLOWLIST:
                    failed.append({"name": name, "error": "路径不在允许列表"})
                    continue
                try:
                    data = zf.read(name)
                    if _sha256_bytes(data) != item["sha256"]:
                        raise ValueError("恢复时 SHA-256 校验失败")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    fd, tmp_name = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp",
                                                    dir=str(target.parent))
                    try:
                        with os.fdopen(fd, "wb") as handle:
                            handle.write(data)
                            handle.flush()
                            os.fsync(handle.fileno())
                        os.replace(tmp_name, target)
                    finally:
                        if os.path.exists(tmp_name):
                            os.unlink(tmp_name)
                    restored.append({"name": name, "label": item["label"],
                                     "size": len(data), "sha256": item["sha256"]})
                except Exception as exc:  # noqa: BLE001
                    failed.append({"name": name, "error": f"{type(exc).__name__}: {exc}"})
        audit(project_root / "data", "backup", "restore",
              f"从 {info['name']} 恢复 {len(restored)} 个文件，失败 {len(failed)} 个；"
              f"已先生成安全备份 {safety.get('name', '') if safety.get('ok') else '（失败）'}",
              ok=not failed, extra={"restored": [x["name"] for x in restored],
                                    "failed": failed, "safety_backup": safety.get("name", "")})
        return {
            "ok": not failed,
            "restored": restored,
            "count": len(restored),
            "failed": failed,
            "safety_backup": safety if safety.get("ok") else None,
            "safety_backup_error": "" if safety.get("ok") else safety.get("error", ""),
            "note": "配置已恢复；部分界面或引擎缓存会在下次刷新/重启后重新加载。",
        }
    except (ValueError, FileNotFoundError, zipfile.BadZipFile, OSError) as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


# ================================================================== 8. 扫描误报记录
def scan_fp_path(data_dir: Path | str) -> Path:
    return _ops_dir(data_dir) / "scan_false_positive.json"


def scan_fp_load(data_dir: Path | str) -> dict[str, dict[str, Any]]:
    raw = _read_json(scan_fp_path(data_dir), {})
    items = raw.get("items") if isinstance(raw, dict) else {}
    return {str(k).lower(): dict(v) for k, v in (items or {}).items()
            if isinstance(v, dict) and _SHA_RE.match(str(k).lower())}


def scan_fp_save(data_dir: Path | str, items: dict[str, dict[str, Any]]) -> None:
    _write_json(scan_fp_path(data_dir), {"version": 1, "items": items})


def scan_fp_mark(data_dir: Path | str, hashes: list[str] | None = None, *,
                 marked: bool = True, note: str = "") -> dict[str, Any]:
    valid = []
    for raw in hashes or []:
        sha = str(raw or "").strip().lower()
        if _SHA_RE.match(sha) and sha not in valid:
            valid.append(sha)
    if not valid:
        return {"ok": False, "error": "没有有效的文件 SHA-256"}
    items = scan_fp_load(data_dir)
    changed = []
    now = _now()
    for sha in valid:
        if marked:
            items[sha] = {"false_positive": True, "note": str(note or "")[:200],
                          "updated_at": now, "updated_at_text": _time_text(now)}
            changed.append(sha)
        elif sha in items:
            items.pop(sha, None)
            changed.append(sha)
    scan_fp_save(data_dir, items)
    audit(data_dir, "scan", "false_positive" if marked else "false_positive_clear",
          f"{'标记' if marked else '取消标记'}误报 {len(changed)} 个文件",
          extra={"hashes": changed[:100]})
    return {"ok": True, "marked": bool(marked), "count": len(changed),
            "changed": changed, "total": len(items)}


# ================================================================== 9. 网络风险
HIGH_RISK_PORTS = {21, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 4444, 1337, 5555, 6667, 8081}
NORMAL_PORTS = {53, 80, 123, 443, 853, 8080, 8443, 993, 995, 587, 465, 110, 143}
SCRIPT_HOSTS = ("powershell", "pwsh", "cmd.exe", "wscript.exe", "cscript.exe",
                "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe")
NETWORK_SCORING_VERSION = "2"
# 系统关键进程名：正常只应从系统目录运行；同名文件出现在用户目录/临时目录是强伪装信号。
SYSTEM_PROCESS_NAMES = frozenset({
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
    "smss.exe", "wininit.exe", "spoolsv.exe", "taskhostw.exe", "lsm.exe",
})
SYSTEM_DIR_TOKENS = ("\\windows\\system32\\", "\\windows\\syswow64\\",
                     "\\windows\\winsxs\\", "\\windows\\servicing\\")
TEMP_DIR_TOKENS = ("\\temp\\", "\\tmp\\", "appdata\\local\\temp", "\\downloads\\",
                   "\\users\\public\\", "\\windows\\temp\\")
VALID_SIGNATURE_STATES = frozenset({"ok", "valid", "trusted", "signed", "catalog", "catalog-valid"})
SIGNATURE_INVALID_TOKENS = ("invalid", "mismatch", "tamper", "untrusted", "bad", "fail", "error")
NETWORK_SCORING_NOTE = (
    "低误报评分（v2）：普通外联、非常用端口既不扣分也不打标签；未验证签名保持中性；"
    "有效/可信签名可抵消用户可写目录的轻量加分，仅临时/下载目录、签名异常、"
    "系统进程路径异常、脚本宿主外联、高风险端口等高置信信号显著计分。"
)


def _split_remote(value: Any) -> tuple[str, int, bool]:
    text = str(value or "").strip()
    if not text:
        return "", 0, False
    host, port = text, 0
    if text.startswith("["):
        end = text.find("]")
        if end > 0:
            host = text[1:end]
            rest = text[end + 1:]
            if rest.startswith(":") and rest[1:].isdigit():
                port = int(rest[1:])
    elif ":" in text:
        h, _, p = text.rpartition(":")
        if p.isdigit():
            host, port = h, int(p)
        else:
            host = text
    return host, port, True


def _is_private_or_loopback(host: str) -> tuple[bool, bool]:
    import ipaddress

    try:
        ip = ipaddress.ip_address(host)
        return bool(ip.is_loopback), bool(ip.is_private) and not ip.is_loopback
    except ValueError:
        name = host.lower()
        if name in ("localhost",):
            return True, False
        return False, False


def _network_signature_state(item: dict[str, Any]) -> str:
    """把各来源的签名状态归一为 valid / invalid / unsigned / unknown。"""
    sig = str(item.get("signature_status") or "").strip().lower()
    if not sig or sig in ("unknown", "unverified", "unavailable", "skipped"):
        return "unknown"
    if sig == "unsigned":
        return "unsigned"
    if any(tok in sig for tok in SIGNATURE_INVALID_TOKENS):
        return "invalid"
    if sig in VALID_SIGNATURE_STATES:
        return "valid"
    return "unknown"


def _norm_win_path(value: str) -> str:
    return str(value or "").replace("/", "\\").lower()


def enrich_network_connections(connections: list[dict[str, Any]],
                               blocked_rules: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """为网络连接附加低误报风险评分。

    v2 口径：普通外联不因「在联网」本身加分；非常用端口仅作提示不加分；签名未验证
    保持中性；有效签名（非名单内）和可信签名分别抵消部分用户可写目录加分；只有
    临时/下载目录、签名校验失败、系统进程路径异常、脚本宿主外联、高风险端口等
    高置信信号才显著推高等级。
    """
    blocked_addr: set[tuple[str, int]] = set()
    blocked_program: set[str] = set()
    for rule in blocked_rules or []:
        if not isinstance(rule, dict):
            continue
        addr, port, _ = _split_remote(rule.get("address") or rule.get("remote") or "")
        if addr:
            blocked_addr.add((addr.lower(), port))
        prog = str(rule.get("program") or "").lower()
        if prog:
            blocked_program.add(prog)
    out: list[dict[str, Any]] = []
    for raw in connections or []:
        if not isinstance(raw, dict):
            continue
        c = dict(raw)
        remote = str(c.get("remote") or c.get("raddr") or "")
        host, port, has_remote = _split_remote(remote)
        exe = str(c.get("exe") or c.get("path") or "")
        process = str(c.get("process") or c.get("name") or Path(exe).name or "")
        pname = (process or Path(exe).name).lower()
        exe_low = _norm_win_path(exe)
        loopback, private = _is_private_or_loopback(host) if host else (False, False)
        is_blocked = ((host.lower(), port) in blocked_addr or (host.lower(), 0) in blocked_addr
                      or (bool(exe) and exe.lower() in blocked_program))
        score = 0
        tags: list[str] = []
        factors: list[dict[str, Any]] = []

        def add(delta: int, tag: str) -> None:
            nonlocal score
            if tag and tag not in tags:
                tags.append(tag)
            if delta:
                score += delta
                factors.append({"tag": tag, "delta": delta})

        sig_state = _network_signature_state(c)
        trusted = bool(c.get("trusted_publisher"))
        is_temp = bool(exe_low) and any(tok in exe_low for tok in TEMP_DIR_TOKENS)
        in_system_dir = bool(exe_low) and any(tok in exe_low for tok in SYSTEM_DIR_TOKENS)
        is_system_component = bool(in_system_dir and (trusted or sig_state == "valid"))

        # 1) 系统进程名与路径异常（强伪装信号）
        if pname in SYSTEM_PROCESS_NAMES and exe_low and not in_system_dir:
            add(45, "系统进程路径异常")

        # 2) 程序位置：临时/下载目录明显高于普通用户目录；普通可写目录只给轻量分
        if is_temp:
            add(35, "临时/下载目录")
        elif c.get("user_writable"):
            add(10, "用户可写目录")

        # 3) 签名：未验证保持中性；有效/可信签名减分；校验失败才重罚
        if sig_state == "invalid":
            add(40, "签名异常")
        elif trusted:
            add(-20, "可信签名")
        elif sig_state == "valid":
            add(-12, "有效签名")
        elif sig_state == "unsigned":
            add(8, "未签名")
        if is_system_component:
            add(-8, "系统组件")

        # 4) 脚本宿主/代理执行程序外联
        if pname in SCRIPT_HOSTS or any(tok in exe_low for tok in (
                "\\powershell.exe", "\\pwsh.exe", "\\wscript.exe", "\\cscript.exe",
                "\\mshta.exe", "\\cmd.exe", "\\rundll32.exe", "\\regsvr32.exe")):
            add(30, "脚本/解释器外联")

        # 5) 远端：外联本身不加分；私网仅标记；仅高风险端口显著计分
        if has_remote and not loopback:
            if private:
                if "内网地址" not in tags:
                    tags.append("内网地址")
            if port in HIGH_RISK_PORTS:
                add(30, f"高风险端口 {port}")
            # 非常用端口不再加分也不打标签（大量正常软件使用 8883/51820/高位端口，旧标签是主要误报来源之一）
        if is_blocked and "已有阻断规则" not in tags:
            tags.append("已有阻断规则")

        score = max(0, min(100, score))
        if score >= 80:
            level = "critical"
        elif score >= 55:
            level = "high"
        elif score >= 30:
            level = "medium"
        elif score > 0:
            level = "low"
        else:
            level = "none"
        c.update({
            "process": process,
            "pid": c.get("pid"),
            "protocol": str(c.get("protocol") or c.get("proto") or c.get("type") or "TCP").upper(),
            "remote": remote,
            "remote_host": host,
            "remote_port": port,
            "loopback": loopback,
            "private_remote": private,
            "risk_score": score,
            "risk_level": level,
            "risk_label": {"critical": "严重", "high": "高危", "medium": "中危",
                           "low": "低危", "none": "无"}[level],
            "risk_tags": tags,
            "risk_factors": factors,
            "scoring_version": NETWORK_SCORING_VERSION,
            "blocked": bool(is_blocked),
        })
        out.append(c)
    return out


def network_filter(items: list[dict[str, Any]], query: str = "", risk: str = "all",
                   sort: str = "risk") -> list[dict[str, Any]]:
    q = str(query or "").strip().lower()
    risk = str(risk or "all").lower()
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    filtered = []
    for item in items:
        if q:
            hay = " ".join(str(item.get(k) or "") for k in
                           ("process", "pid", "exe", "remote", "local", "protocol", "remote_host"))
            if q not in hay.lower():
                continue
        level = item.get("risk_level")
        if risk == "risky" and level not in ("critical", "high", "medium"):
            continue
        if risk in ("critical", "high", "medium", "low", "none") and level != risk:
            continue
        if risk == "blocked" and not item.get("blocked"):
            continue
        filtered.append(item)
    key = str(sort or "risk").lower()
    if key == "process":
        filtered.sort(key=lambda x: (str(x.get("process") or "").lower(), str(x.get("remote") or "")))
    elif key == "remote":
        filtered.sort(key=lambda x: (str(x.get("remote_host") or ""), int(x.get("remote_port") or 0)))
    elif key == "pid":
        filtered.sort(key=lambda x: int(x.get("pid") or 0))
    elif key == "newest":
        filtered.sort(key=lambda x: (-int(x.get("pid") or 0), str(x.get("process") or "")))
    else:
        filtered.sort(key=lambda x: (rank.get(str(x.get("risk_level")), 9),
                                     -int(x.get("risk_score") or 0),
                                     str(x.get("process") or "").lower()))
    return filtered


def network_stats(items: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "total": len(items),
        "critical": sum(1 for x in items if x.get("risk_level") == "critical"),
        "high": sum(1 for x in items if x.get("risk_level") == "high"),
        "medium": sum(1 for x in items if x.get("risk_level") == "medium"),
        "low": sum(1 for x in items if x.get("risk_level") == "low"),
        "none": sum(1 for x in items if x.get("risk_level") == "none"),
        "risky": sum(1 for x in items if x.get("risk_level") in ("critical", "high", "medium")),
        "blocked": sum(1 for x in items if x.get("blocked")),
    }


# ================================================================== 10. 应急处置历史
def playbook_history_path(data_dir: Path | str) -> Path:
    return _ops_dir(data_dir) / "playbook_history.json"


def playbook_history_append(data_dir: Path | str, entry: dict[str, Any]) -> dict[str, Any]:
    raw = _read_json(playbook_history_path(data_dir), {})
    items = raw.get("runs") if isinstance(raw, dict) else []
    if not isinstance(items, list):
        items = []
    items.append(entry)
    items = items[-30:]
    _write_json(playbook_history_path(data_dir), {"version": 1, "runs": items})
    return entry


def playbook_history_load(data_dir: Path | str) -> list[dict[str, Any]]:
    raw = _read_json(playbook_history_path(data_dir), {})
    items = raw.get("runs") if isinstance(raw, dict) else []
    return [x for x in (items or []) if isinstance(x, dict)][-10:][::-1]


# ================================================================== 11. 审计读取
def audit_tail(data_dir: Path | str, limit: int = 80) -> list[dict[str, Any]]:
    path = _ops_dir(data_dir) / "audit.jsonl"
    if not path.is_file():
        return []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out = []
    for line in lines[-max(1, min(int(limit), 500)):][::-1]:
        try:
            item = json.loads(line)
            if isinstance(item, dict):
                out.append(item)
        except json.JSONDecodeError:
            continue
    return out

# ================================================================== 12. 开机自启（HKCU Run）
AUTOSTART_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "DreamAV"
_AUTOSTART_LAUNCHER = "dreamav_autostart.pyw"


def autostart_supported() -> bool:
    return os.name == "nt"


def _autostart_launcher(data_dir: Path | str) -> Path:
    return _ops_dir(data_dir) / _AUTOSTART_LAUNCHER


def _write_autostart_launcher(data_dir: Path | str) -> Path:
    """写一个 pythonw 启动脚本：不依赖当前工作目录，双击/开机自启都能找到工程。"""
    from ..config import PROJECT_ROOT

    launcher = _autostart_launcher(data_dir)
    text = (
        "# DreamAV 开机自启启动脚本（由设置页自动生成，可删除）\n"
        "import sys\n"
        f"sys.path.insert(0, {str(PROJECT_ROOT)!r})\n"
        "from dreamav.gui_web.app import run\n"
        "raise SystemExit(run())\n"
    )
    launcher.write_text(text, encoding="utf-8")
    return launcher


def autostart_command(data_dir: Path | str) -> str:
    import sys

    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    exe = Path(sys.executable)
    pythonw = exe.with_name("pythonw.exe")
    if not pythonw.is_file():
        pythonw = exe
    launcher = _write_autostart_launcher(data_dir)
    return f'"{pythonw}" "{launcher}"'


def autostart_status(data_dir: Path | str) -> dict[str, Any]:
    base: dict[str, Any] = {
        "ok": True, "supported": autostart_supported(), "enabled": False,
        "command": "", "expected_command": "", "launcher": str(_autostart_launcher(data_dir)),
        "note": "开机登录后自动启动 DreamAV 图形界面，关闭窗口会驻留托盘继续防护与定时任务。",
    }
    if not autostart_supported():
        base["note"] = "仅 Windows 支持开机自启。"
        return base
    try:
        import winreg

        base["expected_command"] = autostart_command(data_dir)
    except Exception as exc:  # noqa: BLE001
        base["expected_command"] = ""
        base["error"] = f"生成启动命令失败：{exc}"
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_PATH, 0, winreg.KEY_READ) as key:
            value, _kind = winreg.QueryValueEx(key, AUTOSTART_VALUE_NAME)
            command = str(value or "")
        base["command"] = command
        base["enabled"] = bool(command.strip())
    except FileNotFoundError:
        base["enabled"] = False
    except OSError as exc:
        base["ok"] = False
        base["error"] = f"读取开机自启注册表失败：{exc}"
    return base


def autostart_set(data_dir: Path | str, enabled: Any = False) -> dict[str, Any]:
    if not autostart_supported():
        return {"ok": False, "error": "仅 Windows 支持开机自启", "supported": False}
    enabled = bool(enabled)
    try:
        import winreg

        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
            if enabled:
                command = autostart_command(data_dir)
                winreg.SetValueEx(key, AUTOSTART_VALUE_NAME, 0, winreg.REG_SZ, command)
            else:
                try:
                    winreg.DeleteValue(key, AUTOSTART_VALUE_NAME)
                except FileNotFoundError:
                    pass
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"写入开机自启注册表失败：{exc}", "supported": True}
    audit(data_dir, "settings", "autostart", "开启开机自启" if enabled else "关闭开机自启", ok=True)
    return autostart_status(data_dir)
