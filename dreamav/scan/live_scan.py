"""系统检查项目的只读实时巡检编排。

把「系统进程 / 启动项 / 服务与驱动 / 引导区」从单纯的磁盘文件展开，升级为：

* 磁盘文件继续交给统一文件扫描引擎（由 ``categories.py`` 解析）；
* 同时运行对应的**只读语义巡检**：
  - 进程：命令行异常、系统进程名伪装、私有可执行内存高置信注入线索；
  - 启动项：Run/RunOnce 与启动目录、计划任务、Winlogon/IFEO/AppInit 启动劫持、
    AppCert/AeDebug/BootExecute 注入配置、WMI 事件订阅、BITS 通知命令；
  - 服务与驱动：服务 ImagePath 语义与内核/文件系统/识别器驱动服务配置；
  - 引导区：复用 BootGuard 的 MBR/GPT/VBR + BIOS/UEFI 启动链只读巡检。

判定策略（低误报优先）
----------------------
- 语义巡检里的 ``invalid``/``low``/``none`` 不升级为威胁；``medium`` 以及配置弱点
  （如未加引号服务路径）默认只计入“提示”，不进入扫描告警；
- 只有高危且可解释的线索才生成 ``ScanResult``，并统一标为「可疑」而非直接判恶意；
- 用户可写目录中的服务/驱动/注入配置若文件本身具有可信签名，降级为提示；
  临时/下载目录、远程路径、脚本宿主/编码命令等强特征除外；
- 同一服务被服务巡检与驱动巡检同时命中时按服务名去重，保留更高等级的一条。
"""

from __future__ import annotations

import hashlib
import os
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import quote

from . import (
    bits_guard,
    boot_guard,
    driver_guard,
    injection_guard,
    process_audit,
    service_audit,
    startup_hijack,
    startup_risk_guard,
    task_audit,
    wmi_guard,
)
from .verdict import ScanResult, Verdict

LIVE_CATEGORY_IDS: tuple[str, ...] = ("processes", "autostart", "services")
SUPPORTED_CATEGORY_IDS: tuple[str, ...] = LIVE_CATEGORY_IDS + ("boot",)

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_TRUST_CHECK_KEYS = ("target", "target_path", "exe", "image_path", "path",
                     "dump_folder", "script_file", "file", "value")


def _row_target(row: dict[str, Any]) -> str:
    for key in _TRUST_CHECK_KEYS:
        raw = row.get(key)
        if not isinstance(raw, str) or not raw.strip():
            continue
        text = raw.strip()
        if text.startswith('"'):
            end = text.find('"', 1)
            text = text[1:end] if end > 0 else text[1:]
        else:
            text = text.split(" ", 1)[0] if key in ("value", "image_path") else text
        text = text.strip().strip('"')
        low = text.lower()
        if low.startswith("\\??\\"):
            text = text[4:]
        elif low.startswith("\\systemroot\\"):
            system_root = os.environ.get("SystemRoot") or r"C:\Windows"
            text = os.path.join(system_root, text[len("\\SystemRoot\\"):])
        if text:
            return text
    return ""


def _is_trusted_signed(path: str, checker: Callable[[str], bool] | None = None) -> bool:
    text = str(path or "").strip().strip('"')
    if not text or "://" in text or "%" in text or "\x00" in text:
        return False
    try:
        if not os.path.isfile(text):
            return False
    except OSError:
        return False
    if checker is not None:
        try:
            return bool(checker(text))
        except Exception:  # noqa: BLE001
            return False
    try:
        from .trusted_signers import trust_report

        return bool(trust_report(text).get("trusted"))
    except Exception:  # noqa: BLE001
        return False


def should_promote_row(
    category: str,
    source: str,
    row: dict[str, Any],
    *,
    trusted_checker: Callable[[str], bool] | None = None,
) -> bool:
    """判断一条语义巡检结果是否升级为扫描告警（纯函数，便于单测）。"""
    if not isinstance(row, dict):
        return False
    severity = str(row.get("severity") or "none").lower()
    if severity not in ("critical", "high", "medium"):
        return False
    issues = {str(item) for item in (row.get("issues") or []) if str(item)}
    target = _row_target(row)
    missing_target = bool(row.get("target_missing") is True or row.get("exists") is False)

    def signed() -> bool:
        return bool(target) and not missing_target and _is_trusted_signed(target, trusted_checker)

    if category == "processes":
        # 进程命令行异常/内存注入：仅 high 及以上进入告警；certutil 等 medium 只作提示。
        return severity == "high" or severity == "critical"

    if category == "autostart":
        if source == "startup_items":
            return severity in ("critical", "high")
        if source == "scheduled_tasks":
            if severity not in ("critical", "high"):
                return False
            if issues & {"suspicious_command", "remote_path"}:
                return True
            if missing_target:
                return False
            if issues & {"user_writable_path"} and signed():
                return False
            return True
        if source == "startup_hijack":
            if severity not in ("critical", "high"):
                return False
            if issues & {"remote_startup_target", "suspicious_command"}:
                return True
            if missing_target:
                return False
            if target and signed() and not (issues & {"script_startup_file"}):
                return False
            return True
        if source == "injection_config":
            if severity not in ("critical", "high"):
                return False
            strong_markers = ("remote_", "script_", "temp_", "staging_")
            if any(any(marker in issue for marker in strong_markers) for issue in issues):
                return True
            # WER 转储目录只是可写目录配置，非执行路径时降级为非告警提示。
            if any("dump_folder" in issue or issue.startswith("wer_") for issue in issues):
                return any("staging" in issue or "remote" in issue for issue in issues)
            if missing_target:
                return False
            if target and signed():
                return False
            return True
        if source == "wmi_subscriptions":
            # 非默认 WMI 订阅本身可能是管理软件创建的，仅 critical 告警。
            return severity == "critical"
        if source == "bits_jobs":
            if severity not in ("critical", "high"):
                return False
            if missing_target:
                return False
            if issues & {"user_writable_path"} and signed():
                return False
            return True
        return severity in ("critical", "high")

    if category == "services":
        if source == "service_audit":
            if issues & {"suspicious_command", "remote_path"}:
                return True
            if missing_target:
                # 失效/残留服务项不计入风险；即使路径位于用户可写目录也不猜测恶意。
                return False
            if "user_writable_path" in issues:
                # 普通用户目录下的已签名服务（常见按用户安装软件）降级提示；
                # 临时/下载目录中的未签名服务保留告警；可信签名的硬件工具驱动/服务
                # （常见于 CPUID/ThrottleStop 等临时加载场景）降级为提示。
                return not signed()
            # 未加引号路径、相对路径、空路径等配置弱点只计入提示。
            return False
        if source == "driver_guard":
            if missing_target:
                return False
            if issues & {"driver_temp_image"}:
                return not signed()
            return False
        return severity in ("critical", "high")

    return severity == "critical"


def _safe_scheme_name(value: Any, fallback: str = "item", limit: int = 96) -> str:
    text = str(value or "").strip().lstrip("\\")
    if not text:
        text = fallback
    if len(text) > limit:
        digest = hashlib.sha1(text.encode("utf-8", errors="replace")).hexdigest()[:8]
        text = text[: max(8, limit - 9)] + "-" + digest
    return quote(text.replace("\\", "/"), safe="/._-")


def row_uri(category: str, source: str, row: dict[str, Any], index: int = 0) -> str:
    if category == "processes":
        return process_audit.process_uri(row, index)
    name = str(row.get("name") or row.get("kind") or f"item-{index}")
    kind = str(row.get("kind") or "").strip()
    if source == "startup_items":
        return f"startup://{_safe_scheme_name(kind, 'startup', 32)}/{_safe_scheme_name(name)}"
    if source == "scheduled_tasks":
        return f"task://{_safe_scheme_name(name)}"
    if source == "service_audit":
        return f"service://{_safe_scheme_name(name)}"
    if source == "driver_guard":
        return f"driver://{_safe_scheme_name(name)}"
    if source == "boot_guard":
        return f"boot://finding/{index}"
    tail = _safe_scheme_name("/".join(part for part in (kind, name) if part), str(index))
    return f"autostart://{source}/{tail}"


def _dedupe_key(category: str, source: str, row: dict[str, Any]) -> str:
    if category == "services":
        name = str(row.get("name") or "").strip().casefold()
        if name:
            return f"service:{name}"
    if category == "processes":
        try:
            pid = int(row.get("pid") or 0)
        except (TypeError, ValueError):
            pid = 0
        return (f"{pid}:{row.get('kind')}:{row.get('value')}:"
                f"{row.get('name')}:{_row_target(row)}")
    return "|".join((
        str(category), str(source), str(row.get("kind") or ""),
        str(row.get("location") or ""), str(row.get("name") or ""), _row_target(row),
    ))


def _guard_name_for(source: str, row: dict[str, Any]) -> str:
    defaults = {
        "startup_items": "StartupGuard",
        "scheduled_tasks": "TaskGuard",
        "startup_hijack": "StartupGuard",
        "injection_config": "InjectionGuard",
        "wmi_subscriptions": "WmiGuard",
        "bits_jobs": "BitsGuard",
        "service_audit": "ServiceGuard",
        "driver_guard": "DriverGuard",
        "process_audit": "ProcessGuard",
    }
    guard = defaults.get(source, "SystemGuard")
    issues = [str(item) for item in (row.get("issues") or []) if str(item)]
    return f"{guard}!{issues[0]}" if issues else guard


def row_to_scan_result(
    category: str,
    source: str,
    row: dict[str, Any],
    *,
    index: int = 0,
    verdict: Verdict = Verdict.SUSPICIOUS,
    score: float | None = None,
) -> ScanResult:
    reasons = [str(item) for item in (row.get("reasons") or []) if str(item)]
    if not reasons and row.get("risk_reason"):
        reasons = [str(row.get("risk_reason"))]
    if row.get("advice"):
        reasons.append(f"处理建议：{row['advice']}")
    severity = str(row.get("severity") or "").lower()
    if score is None:
        score = {
            "critical": 0.86,
            "high": 0.78,
            "medium": 0.58,
        }.get(severity, 0.5)
    path = row_uri(category, source, row, index)
    return ScanResult(
        path=path,
        sha256=str(row.get("sha256") or ""),
        size=0,
        verdict=verdict,
        score=float(score),
        reasons=reasons[:6],
        detection=_guard_name_for(source, row),
        factors={
            "system_audit": row,
            "audit_source": source,
            "category": category,
        },
    )


def boot_audit_to_results(audit: dict[str, Any]) -> list[ScanResult]:
    """把 BootGuard 巡检结果转换为扫描结果（仅保留 critical/high/medium 风险项）。"""
    results: list[ScanResult] = []
    for index, row in enumerate(audit.get("items") or []):
        if not isinstance(row, dict):
            continue
        severity = str(row.get("severity") or "none").lower()
        if severity == "critical":
            verdict, score = Verdict.MALICIOUS, 0.95
        elif severity == "high":
            verdict, score = Verdict.SUSPICIOUS, 0.82
        elif severity == "medium":
            verdict, score = Verdict.SUSPICIOUS, 0.62
        else:
            continue
        issues = [str(item) for item in (row.get("issues") or []) if str(item)]
        reasons = [str(item) for item in (row.get("reasons") or []) if str(item)]
        if row.get("advice"):
            reasons.append(f"处理建议：{row['advice']}")
        results.append(ScanResult(
            path=str(row.get("uri") or f"boot://finding/{index}"),
            sha256=str(row.get("sha256") or ""),
            size=0,
            verdict=verdict,
            score=score,
            reasons=reasons[:6],
            detection=(f"BootGuard!{issues[0]}" if issues else "BootGuard"),
            factors={"boot_audit": row},
        ))
    return results


def _autostart_jobs(limit: int) -> list[tuple[str, str, Callable[[], dict[str, Any]]]]:
    return [
        ("startup_items", "启动项", lambda: startup_risk_guard.audit_startup_items(
            limit=limit, include_clean=False)),
        ("scheduled_tasks", "计划任务", lambda: task_audit.audit_tasks(
            limit=limit, include_clean=False)),
        ("startup_hijack", "启动劫持", lambda: startup_hijack.audit_hijacks(
            limit=limit, include_clean=False)),
        ("injection_config", "注入配置", lambda: injection_guard.audit_injection_settings(
            limit=limit, include_clean=False)),
        ("wmi_subscriptions", "WMI 订阅", lambda: wmi_guard.audit_wmi_subscriptions(
            limit=limit, include_clean=False)),
        ("bits_jobs", "BITS 任务", lambda: bits_guard.audit_bits_jobs(
            limit=limit, include_clean=False)),
    ]


def _services_jobs(limit: int) -> list[tuple[str, str, Callable[[], dict[str, Any]]]]:
    return [
        ("service_audit", "服务配置", lambda: service_audit.audit_services(
            limit=limit, include_clean=False)),
        ("driver_guard", "驱动服务", lambda: driver_guard.audit_driver_services(
            limit=limit, include_clean=False)),
    ]


def _run_jobs(
    jobs: list[tuple[str, str, Callable[[], dict[str, Any]]]],
) -> list[tuple[str, str, dict[str, Any]]]:
    outcomes: list[tuple[str, str, dict[str, Any]]] = []
    if not jobs:
        return outcomes
    workers = min(4, max(1, len(jobs)))
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dreamav-live") as pool:
        futures = [(source, label, pool.submit(func)) for source, label, func in jobs]
        for source, label, future in futures:
            try:
                report = future.result()
                if not isinstance(report, dict):
                    raise TypeError("巡检结果不是字典")
            except Exception as exc:  # noqa: BLE001 - 单项失败不影响其他巡检
                report = {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                          "items": [], "total": 0, "risky_count": 0,
                          "invalid_count": 0, "by_severity": {}}
            outcomes.append((source, label, report))
    return outcomes


def _audit_category(
    category: str,
    outcomes: list[tuple[str, str, dict[str, Any]]],
    *,
    limit: int,
    trusted_checker: Callable[[str], bool] | None = None,
) -> tuple[dict[str, Any], list[ScanResult]]:
    total = 0
    invalid = 0
    advisory = 0
    candidates: dict[str, tuple[str, dict[str, Any]]] = {}
    order: list[str] = []
    source_stats: list[dict[str, Any]] = []
    results: list[ScanResult] = []

    for source, label, report in outcomes:
        stat = {"source": source, "label": label, "ok": bool(report.get("ok", False)),
                "total": int(report.get("total") or 0),
                "invalid": int(report.get("invalid_count") or 0),
                "promoted": 0, "advisory": 0,
                "error": str(report.get("error") or "")}
        source_stats.append(stat)
        total += stat["total"]
        invalid += stat["invalid"]
        if not stat["ok"]:
            continue
        rows = report.get("items")
        if not isinstance(rows, list):
            rows = report.get("findings") if isinstance(report.get("findings"), list) else []
        for row in rows:
            if not isinstance(row, dict):
                continue
            severity = str(row.get("severity") or "none").lower()
            if severity not in ("critical", "high", "medium"):
                continue
            key = _dedupe_key(category, source, row)
            prior = candidates.get(key)
            if prior is not None:
                prior_source, prior_row = prior
                prior_sev = _SEVERITY_RANK.get(str(prior_row.get("severity") or "none"), 0)
                new_sev = _SEVERITY_RANK.get(severity, 0)
                if (new_sev, int(row.get("score") or 0)) <= (
                        prior_sev, int(prior_row.get("score") or 0)):
                    continue
            else:
                order.append(key)
            candidates[key] = (source, row)

    promoted_rows: list[tuple[str, dict[str, Any], str]] = []
    row_source_stats = {item["source"]: item for item in source_stats}
    for key in order:
        source, row = candidates[key]
        if should_promote_row(category, source, row, trusted_checker=trusted_checker):
            promoted_rows.append((source, row, key))
            stat = row_source_stats.get(source)
            if stat is not None:
                stat["promoted"] += 1
        else:
            advisory += 1
            stat = row_source_stats.get(source)
            if stat is not None:
                stat["advisory"] += 1

    promoted_rows.sort(key=lambda item: (
        -_SEVERITY_RANK.get(str(item[1].get("severity") or "none"), 0),
        -int(item[1].get("score") or 0),
        str(item[1].get("name") or "").lower(),
    ))
    seen_paths: set[str] = set()
    for index, (source, row, _key) in enumerate(promoted_rows[:limit]):
        result = row_to_scan_result(category, source, row, index=index)
        if result.path in seen_paths:
            result.path = f"{result.path}#{index}"
        seen_paths.add(result.path)
        results.append(result)

    parts: list[str] = []
    for stat in source_stats:
        if not stat["ok"]:
            parts.append(f"{stat['label']}失败（{stat['error'] or '未知错误'}）")
            continue
        extras: list[str] = []
        if stat["promoted"]:
            extras.append(f"风险 {stat['promoted']}")
        if stat["advisory"]:
            extras.append(f"提示 {stat['advisory']}")
        if stat["invalid"]:
            extras.append(f"失效 {stat['invalid']}")
        text = f"{stat['label']} {stat['total']}"
        if extras:
            text += "（" + "、".join(extras) + "）"
        parts.append(text)
    note = "；".join(parts)
    if note:
        note += "。"
    note += f"命中高危线索 {len(results)} 条，提示 {advisory} 条（提示不计入威胁）。"
    summary = {
        "id": category,
        "scanned": total,
        "threats": len(results),
        "advisory": advisory,
        "invalid": invalid,
        "note": note,
        "audits": {item["source"]: item for item in source_stats},
    }
    return summary, results


def _boot_category(
    *, limit: int,
) -> tuple[dict[str, Any], list[ScanResult]]:
    try:
        audit = boot_guard.audit_boot(record=True, limit=limit, include_clean=False)
    except Exception as exc:  # noqa: BLE001
        audit = {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                 "items": [], "total": 0, "risky_count": 0}
    results = boot_audit_to_results(audit) if audit.get("ok", True) else []
    total = int(audit.get("total") or len(audit.get("items") or []) or 0)
    risky = audit.get("risky_count")
    if risky is None:
        risky = sum(1 for row in (audit.get("items") or [])
                    if isinstance(row, dict)
                    and str(row.get("severity") or "").lower() in ("critical", "high", "medium"))
    baseline = audit.get("baseline") if isinstance(audit.get("baseline"), dict) else {}
    if audit.get("ok", True):
        note = (f"只读巡检 {total} 项，风险 {int(risky or 0)} 项，"
                f"引擎 {audit.get('engine', '')}；基线 {baseline.get('status', '')}。")
    else:
        note = f"引导区巡检失败：{audit.get('error') or '未知错误'}"
    summary = {
        "id": "boot",
        "scanned": total,
        "threats": int(risky or 0),
        "advisory": 0,
        "invalid": int(audit.get("invalid_count") or 0),
        "note": note,
        "audits": {"boot_guard": {"ok": bool(audit.get("ok", True)),
                                  "total": total, "risky": int(risky or 0),
                                  "engine": audit.get("engine", ""),
                                  "error": audit.get("error", "")}},
    }
    return summary, results


def run_live_audits(
    category_ids: list[str] | tuple[str, ...],
    *,
    deep: bool = False,
    limit: int = 500,
    trusted_checker: Callable[[str], bool] | None = None,
) -> dict[str, Any]:
    """对指定系统项目运行只读语义巡检，返回摘要与待记录 ScanResult。

    不修改系统、不执行被检命令、不加载 DLL/驱动；单项失败只记录在审计摘要中。
    """
    started = time.perf_counter()
    try:
        limit = max(1, min(2000, int(limit)))
    except (TypeError, ValueError):
        limit = 500
    wanted: list[str] = []
    for raw in category_ids or []:
        cid = str(raw or "").strip()
        if cid in SUPPORTED_CATEGORY_IDS and cid not in wanted:
            wanted.append(cid)
    summaries: dict[str, dict[str, Any]] = {}
    results: list[ScanResult] = []

    for category in wanted:
        if category == "boot":
            summary, rows = _boot_category(limit=limit)
        elif category == "processes":
            outcomes = _run_jobs([
                ("process_audit", "进程", lambda: process_audit.audit_processes(
                    deep=deep, limit=limit, model=False))
            ])
            summary, rows = _audit_category(
                category, outcomes, limit=limit, trusted_checker=trusted_checker)
            # 进程巡检的报告字段 total/scanned_processes 都已提供；补充提示说明。
            process_report = outcomes[0][2] if outcomes else {}
            if isinstance(process_report, dict) and process_report.get("note"):
                summary["note"] = str(process_report["note"]) + " " + summary["note"]
                summary["audits"]["process_audit"]["note"] = str(process_report["note"])
            memory = process_report.get("memory") if isinstance(process_report, dict) else None
            if isinstance(memory, dict):
                summary["memory"] = memory
                summary["audits"]["process_audit"]["memory"] = memory
        elif category == "autostart":
            summary, rows = _audit_category(
                category, _run_jobs(_autostart_jobs(limit)),
                limit=limit, trusted_checker=trusted_checker)
        elif category == "services":
            summary, rows = _audit_category(
                category, _run_jobs(_services_jobs(limit)),
                limit=limit, trusted_checker=trusted_checker)
        else:  # pragma: no cover - wanted 已过滤
            continue
        summaries[category] = summary
        results.extend(rows)

    return {
        "ok": True,
        "categories": summaries,
        "results": results,
        "total_findings": len(results),
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
    }
