"""统一持久化巡检：计划任务、WMI 事件订阅、服务/驱动、PATH/环境变量。

只读分析已有模块，汇总为统一按严重度排序的 findings，方便 Guard/CLI/UI
一次调用完成持久化面盘点；不注册、不删除、不执行任何任务/服务/脚本。
"""

from __future__ import annotations

from typing import Any

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1,
                  "invalid": 0, "unreadable": 0, "none": 0, "info": 0}
_SOURCE_LABELS = {
    "tasks": "计划任务",
    "wmi": "WMI 订阅",
    "services": "服务/驱动",
    "path_env": "PATH/环境变量",
}


def _normalize_source(source: str, result: dict[str, Any],
                      include_clean: bool) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not isinstance(result, dict):
        return rows, {"ok": False, "error": "返回非字典", "total": 0, "findings": 0}
    for row in result.get("items") or []:
        if not isinstance(row, dict):
            continue
        severity = str(row.get("severity") or "none").lower()
        if not include_clean and severity in ("none", "info"):
            continue
        name = str(row.get("name") or row.get("kind_label") or row.get("kind") or "")
        reasons = row.get("reasons") or row.get("issues") or []
        if not isinstance(reasons, list):
            reasons = [str(reasons)]
        rows.append({
            "source": source,
            "source_label": _SOURCE_LABELS.get(source, source),
            "kind": str(row.get("kind") or ""),
            "name": name,
            "severity": severity,
            "score": float(row.get("score") or 0),
            "risky": bool(row.get("risky")) or severity in ("critical", "high", "medium"),
            "reasons": [str(x)[:160] for x in reasons[:6]],
            "detail": row,
        })
    summary = {
        "ok": bool(result.get("ok", True)),
        "total": int(result.get("total") or 0),
        "findings": int(result.get("findings_count") or len(rows)),
        "risky_count": int(result.get("risky_count") or 0),
        "by_severity": dict(result.get("by_severity") or {}),
        "error": str(result.get("error") or ""),
    }
    return rows, summary


def audit_persistence(
    *,
    live: bool = False,
    tasks: list[dict[str, Any]] | None = None,
    wmi: list[dict[str, Any]] | None = None,
    services: list[dict[str, Any]] | None = None,
    path_env: list[dict[str, Any]] | None = None,
    task_root: str | None = None,
    limit: int = 200,
    include_clean: bool = False,
    sources: tuple[str, ...] | list[str] | None = None,
) -> dict[str, Any]:
    """汇总四类持久化面巡检。

    ``tasks/wmi/services/path_env`` 提供离线记录；若为 ``None`` 且 ``live=True``
    才执行真实系统枚举（只读，可能较慢）。不存在的来源会被跳过并标注。
    """
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    selected = list(sources) if sources is not None else ["tasks", "wmi", "services", "path_env"]
    selected = [s for s in selected if s in _SOURCE_LABELS]
    findings: list[dict[str, Any]] = []
    summaries: dict[str, Any] = {}
    errors: list[dict[str, Any]] = []
    ran = 0
    for source in selected:
        records = {"tasks": tasks, "wmi": wmi, "services": services,
                   "path_env": path_env}[source]
        if records is None and not live:
            summaries[source] = {"ok": True, "skipped": True,
                                 "reason": "live=false 且未提供记录"}
            continue
        try:
            if source == "tasks":
                from . import task_audit
                result = task_audit.audit_tasks(
                    records=records, root=task_root if records is None else None,
                    limit=limit, include_clean=include_clean)
            elif source == "wmi":
                from . import wmi_guard
                result = wmi_guard.audit_wmi_subscriptions(
                    records=records, limit=limit, include_clean=include_clean)
            elif source == "services":
                from . import service_audit
                result = service_audit.audit_services(
                    records=records, limit=limit, include_clean=include_clean)
            else:
                from . import path_guard
                result = path_guard.audit_path_environment(
                    records=records, limit=limit, include_clean=include_clean)
        except Exception as exc:  # noqa: BLE001 - 单来源异常不影响其他巡检
            result = {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                      "items": [], "total": 0, "by_severity": {}}
        rows, summary = _normalize_source(source, result, include_clean)
        summaries[source] = summary
        if not summary["ok"]:
            errors.append({"source": source, "error": summary.get("error") or "未知错误"})
        findings.extend(rows)
        ran += 1
    findings.sort(key=lambda r: (-_SEVERITY_RANK.get(r["severity"], 0),
                                 -r["score"], r["source"], r["name"].lower()))
    by_severity: dict[str, int] = {}
    by_source: dict[str, int] = {}
    for row in findings:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
        by_source[row["source"]] = by_source.get(row["source"], 0) + 1
    max_score = max((r["score"] for r in findings), default=0.0)
    severity = "critical" if by_severity.get("critical") else (
        "high" if by_severity.get("high") else (
            "medium" if by_severity.get("medium") else (
                "low" if by_severity.get("low") else "none")))
    return {
        "ok": len(errors) == 0,
        "live": bool(live),
        "sources_run": ran,
        "sources": summaries,
        "finding_count": len(findings),
        "by_severity": by_severity,
        "by_source": by_source,
        "max_score": round(max_score, 2),
        "severity": severity,
        "findings": findings[:limit],
        "truncated": len(findings) > limit,
        "errors": errors,
    }
