"""运行环境诊断：只读收集本地状态并生成可复制的文本摘要。

不修改任何配置、不访问网络；用于在「设置 → 关于」快速确认磁盘、日志、
隔离区、驱动安装组件与引擎资产是否处于可用状态，或复制给排障人员。
"""
from __future__ import annotations

import os
import platform
import shutil
import sys
import time
from pathlib import Path
from typing import Any

LEVEL_ORDER = {"ok": 0, "warn": 1, "error": 2}
LEVEL_LABELS = {"ok": "正常", "warn": "提醒", "error": "异常"}


def _format_bytes(value: Any) -> str:
    try:
        size = float(value or 0)
    except (TypeError, ValueError):
        size = 0.0
    if size < 1024:
        return f"{int(size)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        size /= 1024.0
        if size < 1024 or unit == "TB":
            return f"{size:.1f} {unit}"
    return f"{size:.1f} TB"


def _dir_stats(path: Path) -> dict[str, Any]:
    """Best-effort recursive file count and total bytes for a directory."""
    count = 0
    total = 0
    errors = 0
    if not path.exists():
        return {"exists": False, "file_count": 0, "size_bytes": 0, "errors": 0}
    if path.is_file():
        try:
            return {"exists": True, "file_count": 1, "size_bytes": path.stat().st_size, "errors": 0}
        except OSError:
            return {"exists": True, "file_count": 1, "size_bytes": 0, "errors": 1}

    def _on_error(_exc: OSError) -> None:
        nonlocal errors
        errors += 1

    for base, _dirs, files in os.walk(path, onerror=_on_error):
        for name in files:
            count += 1
            try:
                total += os.path.getsize(os.path.join(base, name))
            except OSError:
                errors += 1
    return {"exists": True, "file_count": count, "size_bytes": total, "errors": errors}


def _check(check_id: str, level: str, title: str, detail: str, advice: str = "") -> dict[str, Any]:
    return {
        "id": check_id,
        "level": level,
        "label": LEVEL_LABELS.get(level, level),
        "title": title,
        "detail": detail,
        "advice": advice,
    }


def collect_diagnostics(project_root: str | Path | None = None,
                        data_dir: str | Path | None = None, *,
                        admin: Any = None,
                        frozen: bool | None = None,
                        version: str | None = None,
                        now: float | None = None,
                        disk_usage_override: tuple[int, int, int] | None = None) -> dict[str, Any]:
    root = Path(project_root) if project_root else Path(__file__).resolve().parents[2]
    data = Path(data_dir) if data_dir else root / "data"
    generated_ts = float(now if now is not None else time.time())
    generated_at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(generated_ts))

    if version is None:
        try:
            import dreamav

            version = str(getattr(dreamav, "__version__", "") or "")
        except Exception:  # noqa: BLE001
            version = ""
    if frozen is None:
        frozen = bool(getattr(sys, "frozen", False))
    if admin is None:
        try:
            from dreamav.elevation import elevation_status

            admin = elevation_status()
        except Exception:  # noqa: BLE001
            admin = {"elevated": False, "note": ""}
    if isinstance(admin, dict):
        elevated = bool(admin.get("elevated"))
    else:
        elevated = bool(admin)

    checks: list[dict[str, Any]] = []

    # 1) 数据目录
    if not data.exists():
        checks.append(_check("data_dir", "warn", "数据目录尚未创建",
                             f"未找到数据目录：{data}",
                             "首次运行或完成一次扫描后会自动创建；若持续缺失请确认安装目录可写。"))
    elif not data.is_dir():
        checks.append(_check("data_dir", "error", "数据目录不是文件夹",
                             f"路径被文件占用：{data}",
                             "请移走同名文件或重新安装到可写目录。"))
    else:
        checks.append(_check("data_dir", "ok", "数据目录可访问", f"数据目录：{data}"))

    # 2) 磁盘空间（检查数据目录所在分区）
    disk_total = disk_used = disk_free = 0
    disk_error = ""
    try:
        usage = disk_usage_override
        if usage is None:
            probe = data if data.exists() else root
            usage = shutil.disk_usage(probe)
        disk_total, disk_used, disk_free = (int(usage[0]), int(usage[1]), int(usage[2]))
    except Exception as exc:  # noqa: BLE001
        disk_error = f"{type(exc).__name__}: {exc}"
    if disk_error or disk_total <= 0:
        checks.append(_check("disk_space", "warn", "无法读取磁盘空间",
                             disk_error or "磁盘信息不可用",
                             "可在资源管理器中确认数据目录所在盘剩余空间。"))
        disk_used_pct = 0.0
    else:
        disk_used_pct = round(disk_used / disk_total * 100.0, 1) if disk_total else 0.0
        detail = f"可用 {_format_bytes(disk_free)} / 总计 {_format_bytes(disk_total)}（已用 {disk_used_pct}%）"
        if disk_free < 512 * 1024 * 1024:
            checks.append(_check("disk_space", "error", "磁盘空间不足", detail,
                                 "请清理磁盘后再进行扫描、隔离或导出报告。"))
        elif disk_free < 2 * 1024 ** 3:
            checks.append(_check("disk_space", "warn", "磁盘空间偏紧", detail,
                                 "建议保留至少 2 GB 可用空间，避免隔离与日志写入失败。"))
        else:
            checks.append(_check("disk_space", "ok", "磁盘空间充足", detail))

    # 3) 日志目录
    logs_dir = data / "logs"
    logs_stat = _dir_stats(logs_dir)
    logs_detail = f"日志 {logs_stat['file_count']} 个文件，占用 {_format_bytes(logs_stat['size_bytes'])}"
    if logs_stat["size_bytes"] >= 1024 ** 3:
        checks.append(_check("logs_size", "error", "日志占用过大", logs_detail,
                             "在「日志与报告 → 日志中心 → 存储管理」中清理旧日志或降低保留上限。"))
    elif logs_stat["size_bytes"] >= 256 * 1024 * 1024:
        checks.append(_check("logs_size", "warn", "日志占用偏大", logs_detail,
                             "可在日志中心清理旧日志，或调整单日/总量上限。"))
    else:
        checks.append(_check("logs_size", "ok", "日志占用正常", logs_detail))

    # 4) 隔离区（复用增强隔离区统计；失败时回退为目录统计）
    quarantine: dict[str, Any] = {"count": 0, "size_bytes": 0, "expired": 0,
                                  "auto_clean_enabled": False, "auto_clean_days": 0,
                                  "error": ""}
    q_stats: dict[str, Any] = {}
    q_cfg: dict[str, Any] = {}
    try:
        from dreamav.gui_web import ops

        q_res = ops.quarantine_list_enhanced(data)
        if q_res.get("ok"):
            q_stats = q_res.get("stats") or {}
            q_cfg = q_res.get("auto_clean") or {}
            quarantine["count"] = int(q_stats.get("total") or 0)
            quarantine["size_bytes"] = int(q_stats.get("total_size") or 0)
            quarantine["expired"] = int(q_stats.get("expired") or 0)
            quarantine["auto_clean_enabled"] = bool(q_cfg.get("enabled"))
            quarantine["auto_clean_days"] = int(q_cfg.get("days") or 0)
        else:
            quarantine["error"] = str(q_res.get("error") or "读取隔离区失败")
    except Exception as exc:  # noqa: BLE001
        quarantine["error"] = f"{type(exc).__name__}: {exc}"
    if quarantine["error"]:
        q_dir = _dir_stats(data / "quarantine")
        quarantine["count"] = q_dir["file_count"]
        quarantine["size_bytes"] = q_dir["size_bytes"]
        checks.append(_check("quarantine", "warn", "隔离区统计不完整",
                             f"已读取目录占用 {_format_bytes(q_dir['size_bytes'])}；{quarantine['error']}",
                             "可在「工具箱 → 隔离区」确认隔离区是否可正常打开。"))
    else:
        q_detail = (f"隔离区 {quarantine['count']} 项，占用 {_format_bytes(quarantine['size_bytes'])}"
                    f"；过期 {quarantine['expired']} 项")
        if quarantine["expired"] > 0 and not quarantine["auto_clean_enabled"]:
            checks.append(_check("quarantine", "warn", "隔离区存在过期项", q_detail,
                                 "在「工具箱 → 隔离区」手动清理，或开启自动清理并设置保留天数。"))
        elif quarantine["size_bytes"] >= 1024 ** 3:
            checks.append(_check("quarantine", "warn", "隔离区占用较大", q_detail,
                                 "建议检查隔离区条目并清理不再需要的样本。"))
        else:
            extra = (f"；自动清理已开启（保留 {quarantine['auto_clean_days']} 天）"
                     if quarantine["auto_clean_enabled"] else "")
            checks.append(_check("quarantine", "ok", "隔离区状态正常", q_detail + extra))

    # 5) 驱动安装组件
    driver: dict[str, Any] = {"ok": False, "components": [], "missing": [], "error": ""}
    try:
        from dreamav.onboarding import driver_payload_status

        d_res = driver_payload_status(project_root=root) or {}
        driver["ok"] = bool(d_res.get("ok"))
        driver["components"] = list(d_res.get("components") or [])
        driver["missing"] = list(d_res.get("missing") or [])
    except Exception as exc:  # noqa: BLE001
        driver["error"] = f"{type(exc).__name__}: {exc}"
    if driver["ok"] and not driver["missing"]:
        checks.append(_check("driver_payload", "ok", "驱动安装组件完整",
                             "已就绪：" + " / ".join(driver["components"] or [])))
    else:
        missing_text = "、".join(driver["missing"] or []) or driver["error"] or "未知"
        checks.append(_check("driver_payload", "warn", "驱动安装组件不完整",
                             f"缺少组件或安装脚本：{missing_text}",
                             "请使用包含 driver/ 与 bin/x64/Release 的完整发布包；开发环境可忽略。"))

    # 6) 引擎资产（只查文件存在性，不加载模型；跟随实际 data_dir）
    asset_specs = [
        ("树模型", data / "models" / "leakfree_v1_tree.txt"),
        ("CNN 模型", data / "models" / "malconv.onnx"),
        ("DreamAV YARA 规则", data / "rules" / "dreamav_modern.yar"),
        ("网址库 SQLite", data / "rules" / "url_blacklist.json.sqlite3"),
        ("威胁情报库", data / "intel" / "dreamav_intel.sqlite3"),
    ]
    present_assets = [name for name, path in asset_specs if path.exists() and path.is_file()]
    missing_assets = [name for name, path in asset_specs if not (path.exists() and path.is_file())]
    assets = {"present": present_assets, "missing": missing_assets,
              "total": len(asset_specs)}
    asset_detail = f"已就绪 {len(present_assets)} / {len(asset_specs)} 项资产"
    if missing_assets:
        asset_detail += "；缺少：" + "、".join(missing_assets)
        checks.append(_check("engine_assets", "warn", "部分引擎资产缺失", asset_detail,
                             "请确认使用完整发布包，或在「引擎详情」查看加载备注。"))
    else:
        checks.append(_check("engine_assets", "ok", "引擎资产齐全", asset_detail))

    # 其它只读计数（配置备份位于 reports/backups，单独统计，不重复计入报告文件）
    events_stat = _dir_stats(data / "events")
    reports_full = _dir_stats(data / "reports")
    backup_root = _dir_stats(data / "reports" / "backups")
    reports_stat = dict(reports_full)
    if backup_root["exists"]:
        reports_stat["file_count"] = max(0, reports_full["file_count"] - backup_root["file_count"])
        reports_stat["size_bytes"] = max(0, reports_full["size_bytes"] - backup_root["size_bytes"])
    counts = {
        "log_files": logs_stat["file_count"],
        "log_bytes": logs_stat["size_bytes"],
        "events_bytes": events_stat["size_bytes"],
        "report_files": reports_stat["file_count"],
        "report_bytes": reports_stat["size_bytes"],
        "backup_items": backup_root["file_count"],
    }

    summary = {
        "status": "ok",
        "label": "运行正常",
        "ok": 0,
        "warn": 0,
        "error": 0,
        "total": len(checks),
    }
    for item in checks:
        lvl = item["level"]
        summary[lvl] = int(summary.get(lvl, 0)) + 1
    worst = max((item["level"] for item in checks), key=lambda x: LEVEL_ORDER.get(x, 0), default="ok")
    summary["status"] = worst
    summary["label"] = {"ok": "运行正常", "warn": "有提醒项", "error": "存在异常"}.get(worst, "运行正常")

    report: dict[str, Any] = {
        "ok": True,
        "generated_at": generated_at,
        "generated_ts": generated_ts,
        "app": {
            "version": version or "",
            "frozen": bool(frozen),
            "python": platform.python_version(),
            "os": platform.platform(),
            "admin": elevated,
            "admin_note": str(admin.get("note") or "") if isinstance(admin, dict) else "",
        },
        "paths": {"root": str(root), "data": str(data)},
        "storage": {
            "disk_total_bytes": disk_total,
            "disk_used_bytes": disk_used,
            "disk_free_bytes": disk_free,
            "disk_used_percent": disk_used_pct,
            "disk_error": disk_error,
            "logs": logs_stat,
            "quarantine": quarantine,
            "events": events_stat,
            "reports": reports_stat,
            "backups": backup_root,
        },
        "components": {"driver_payload": driver, "engine_assets": assets},
        "counts": counts,
        "checks": checks,
        "summary": summary,
    }
    report["text"] = format_diagnostics_text(report)
    return report


def format_diagnostics_text(report: dict[str, Any]) -> str:
    app = report.get("app") or {}
    paths = report.get("paths") or {}
    storage = report.get("storage") or {}
    counts = report.get("counts") or {}
    components = report.get("components") or {}
    summary = report.get("summary") or {}
    checks = report.get("checks") or []

    lines: list[str] = [
        "DreamAV 运行诊断",
        f"生成时间: {report.get('generated_at') or '—'}",
        f"版本: {app.get('version') or '未知'}"
        f"（{'冻结包' if app.get('frozen') else '源码运行'} / 管理员: {'是' if app.get('admin') else '否'}）",
        f"系统: {app.get('os') or '—'} / Python {app.get('python') or '—'}",
        f"项目目录: {paths.get('root') or '—'}",
        f"数据目录: {paths.get('data') or '—'}",
    ]
    if storage.get("disk_total_bytes"):
        lines.append(
            "磁盘: 可用 {} / 总计 {}（已用 {}%）".format(
                _format_bytes(storage.get("disk_free_bytes")),
                _format_bytes(storage.get("disk_total_bytes")),
                storage.get("disk_used_percent", 0),
            )
        )
    else:
        lines.append(f"磁盘: 无法读取（{storage.get('disk_error') or '未知'}）")
    q = storage.get("quarantine") or {}
    lines.append(
        "占用: 日志 {}（{} 个文件） / 隔离区 {} 项 {} / 报告 {} 个文件{}".format(
            _format_bytes((storage.get("logs") or {}).get("size_bytes")),
            (storage.get("logs") or {}).get("file_count", 0),
            q.get("count", 0),
            _format_bytes(q.get("size_bytes")),
            counts.get("report_files", 0),
            f" / 配置备份 {counts.get('backup_items', 0)} 个文件" if counts.get("backup_items") else "",
        )
    )
    driver = components.get("driver_payload") or {}
    assets = components.get("engine_assets") or {}
    driver_text = ("完整：" + " / ".join(driver.get("components") or [])
                   if driver.get("ok") and not driver.get("missing") else
                   "不完整（缺失：" + ("、".join(driver.get("missing") or []) or driver.get("error") or "未知") + "）")
    lines.append(
        "组件: 驱动安装组件 {}；引擎资产 {}/{}".format(
            driver_text, len(assets.get("present") or []), int(assets.get("total") or 0)
        )
    )
    lines.append(
        f"检查结果: {summary.get('label') or '—'}（正常 {summary.get('ok', 0)} / 提醒 {summary.get('warn', 0)} / 异常 {summary.get('error', 0)}）"
    )
    for item in checks:
        prefix = {"ok": "[OK]", "warn": "[提醒]", "error": "[异常]"}.get(item.get("level"), "[信息]")
        lines.append(f"{prefix} {item.get('title')}：{item.get('detail')}")
        if item.get("advice"):
            lines.append(f"     建议：{item.get('advice')}")
    return "\n".join(lines)