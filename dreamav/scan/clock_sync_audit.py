"""Windows 系统时钟与时间同步安全体检（原创只读小工具）。

只读检查 Windows 时间服务（W32Time）与时间同步注册表配置：
- 时间服务启动类型（禁用/手动/自动等）；
- 同步类型（NTP / NT5DS / AllSync / NoSync）与 NTP 服务器配置；
- 时区配置与夏令时开关（仅展示事实）。

为什么关注时钟：系统时间严重漂移会导致 TLS/证书校验失败、日志时间线错乱，
也会影响依赖时间戳的安全审计与双因素认证。本模块**只读**：只读取注册表并
分析，不调用 ``w32tm``、不修改服务/时钟/时区、不联网探测 NTP 服务器；
``snapshot`` 与 ``collector`` 均可注入，便于离线测试。
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable
from typing import Any

from .. import rust_core

_SEVERITY_RANK = {"medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"medium": "需关注", "low": "提示", "info": "信息"}
_START_LABELS = {
    0: ("boot", "引导启动"),
    1: ("system", "系统启动"),
    2: ("automatic", "自动"),
    3: ("manual", "手动"),
    4: ("disabled", "已禁用"),
}
_SYNC_TYPE_LABELS = {
    "ntp": "外部 NTP 服务器",
    "nt5ds": "域时间层级（NT5DS）",
    "allsync": "全部同步（AllSync）",
    "nosync": "不同步（NoSync）",
}
_NTP_SERVER_CHARS_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]]+$")
_MAX_NTP_SERVERS = 16
_MAX_TEXT = 240


def _clean_text(value: Any, limit: int = _MAX_TEXT) -> str:
    if value is None:
        return ""
    text = "".join(ch for ch in str(value) if ch >= " " or ch in "\t").strip()
    return text[:limit]


def _int_value(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _read_values(winreg: Any, root: Any, subkey: str, names: tuple[str, ...],
                 access: int) -> tuple[bool, dict[str, Any], str]:
    """Read selected values from one registry key. Returns (exists, values, error)."""
    values: dict[str, Any] = {name: None for name in names}
    try:
        with winreg.OpenKey(root, subkey, 0, access) as key:
            for name in names:
                try:
                    value, _kind = winreg.QueryValueEx(key, name)
                    values[name] = value
                except OSError:
                    values[name] = None
            return True, values, ""
    except FileNotFoundError:
        return False, values, ""
    except OSError as exc:
        return False, values, f"{type(exc).__name__}: {exc}"


def _collect_registry() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "系统时钟与时间同步体检仅支持 Windows"}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg 注册表模块"}
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    warnings: list[str] = []
    systems: list[tuple[str, str, tuple[str, ...], str]] = [
        ("w32time", r"SYSTEM\CurrentControlSet\Services\W32Time",
         ("Start", "DelayedAutoStart"), "W32Time 服务"),
        ("parameters", r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters",
         ("Type", "NtpServer"), "W32Time 参数"),
        ("config", r"SYSTEM\CurrentControlSet\Services\W32Time\Config",
         ("MaxPosPhaseCorrection", "MaxNegPhaseCorrection"), "W32Time 配置"),
        ("timezone", r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
         ("TimeZoneKeyName", "StandardName", "DaylightName", "DynamicDaylightTimeDisabled"),
         "时区配置"),
    ]
    data: dict[str, dict[str, Any]] = {}
    present: dict[str, bool] = {}
    hard_errors = 0
    for key, subkey, names, label in systems:
        exists, values, error = _read_values(winreg, winreg.HKEY_LOCAL_MACHINE, subkey, names, access)
        data[key] = values
        present[key] = exists
        if error:
            hard_errors += 1
            warnings.append(f"读取{label}失败：{error}")
    if not any(present.values()) and hard_errors:
        return {"ok": False, "error": "；".join(warnings) or "无法读取时间同步注册表配置"}
    w32 = data.get("w32time") or {}
    params = data.get("parameters") or {}
    cfg = data.get("config") or {}
    tz = data.get("timezone") or {}
    return {
        "ok": True,
        "w32time_present": bool(present.get("w32time")),
        "parameters_present": bool(present.get("parameters")),
        "start": w32.get("Start"),
        "delayed_auto_start": w32.get("DelayedAutoStart"),
        "type": params.get("Type"),
        "ntp_server": params.get("NtpServer"),
        "max_pos_phase_correction": cfg.get("MaxPosPhaseCorrection"),
        "max_neg_phase_correction": cfg.get("MaxNegPhaseCorrection"),
        "timezone_key_name": tz.get("TimeZoneKeyName"),
        "standard_name": tz.get("StandardName"),
        "daylight_name": tz.get("DaylightName"),
        "daylight_disabled": tz.get("DynamicDaylightTimeDisabled"),
        "warnings": warnings,
    }


def _parse_ntp_servers(raw: Any) -> tuple[list[str], list[str]]:
    """Parse ``host,flags host2,flags`` style NtpServer value."""
    text = _clean_text(raw, 600)
    servers: list[str] = []
    invalid: list[str] = []
    seen: set[str] = set()
    for token in text.split():
        host = token.split(",", 1)[0].strip()
        if not host:
            continue
        if not _NTP_SERVER_CHARS_RE.match(host) or host.startswith(("-", ".")):
            if host not in invalid:
                invalid.append(host)
            continue
        folded = host.casefold()
        if folded in seen:
            continue
        seen.add(folded)
        servers.append(host[:120])
        if len(servers) >= _MAX_NTP_SERVERS:
            break
    return servers, invalid


def _add_finding(findings: list[dict[str, Any]], severity: str, code: str,
                 title: str, detail: str, advice: str = "") -> None:
    findings.append({
        "severity": severity,
        "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code,
        "title": title,
        "detail": detail,
        "advice": advice,
    })


def _base_result() -> dict[str, Any]:
    return {
        "ok": False,
        "error": "",
        "status": "ok",
        "service_present": False,
        "service_start": None,
        "service_start_label": "未知",
        "service_start_key": "unknown",
        "sync_type": "",
        "sync_type_label": "未知",
        "ntp_servers": [],
        "ntp_server_raw": "",
        "timezone_name": "",
        "timezone_standard": "",
        "daylight_disabled": None,
        "findings": [],
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
        "finding_count": 0,
        "warnings": [],
        "note": "",
    }


def analyze_clock_sync(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze an injected/collected registry snapshot without touching the system."""
    if isinstance(snapshot, dict):
        rust_result = rust_core.tool_analyze("clock_sync", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    result = _base_result()
    if not isinstance(snapshot, dict):
        result["error"] = "时间同步配置快照格式无效"
        return result
    if snapshot.get("ok") is False:
        result["error"] = _clean_text(snapshot.get("error"), 400) or "无法读取时间同步注册表配置"
        return result

    findings: list[dict[str, Any]] = []
    warnings = [_clean_text(item, 300) for item in (snapshot.get("warnings") or [])
                if _clean_text(item, 300)]
    service_present = bool(snapshot.get("w32time_present", True))
    params_present = bool(snapshot.get("parameters_present", True))
    start = _int_value(snapshot.get("start"))
    start_key, start_label = _START_LABELS.get(start, ("unknown", "未知")) if start is not None else ("unknown", "未知")
    sync_type_raw = _clean_text(snapshot.get("type"), 60)
    sync_type = sync_type_raw.casefold()
    sync_type_label = _SYNC_TYPE_LABELS.get(sync_type, sync_type_raw or "未配置")
    ntp_servers, invalid_servers = _parse_ntp_servers(snapshot.get("ntp_server"))
    ntp_raw = _clean_text(snapshot.get("ntp_server"), 300)

    if not service_present:
        _add_finding(
            findings, "medium", "time_service_missing",
            "未找到 Windows 时间服务（W32Time）配置",
            "注册表缺少 W32Time 服务项，系统可能无法自动同步时间，或时间服务被移除/篡改。",
            "确认 W32Time 服务未被恶意删除；如需自动校时，可通过系统设置或 sfc /scannow 修复时间服务。",
        )
    elif start == 4:
        _add_finding(
            findings, "medium", "time_service_disabled",
            "Windows 时间服务已被禁用",
            "W32Time 服务的启动类型为“已禁用”，系统不会自动同步时间，长期运行后时钟漂移可能影响证书校验与日志时间线。",
            "如无特殊离线需求，建议将 Windows Time 服务恢复为自动启动并检查时间同步配置。",
        )
    elif start == 3:
        _add_finding(
            findings, "low", "time_service_manual",
            "Windows 时间服务为手动启动",
            "W32Time 启动类型为“手动”，可能由其他校时机制或按需触发启动；若系统依赖自动校时，请确认实际同步仍正常。",
            "若未使用其他校时方式，可将 Windows Time 服务设置为自动启动。",
        )
    elif start is not None and start not in (0, 1, 2):
        _add_finding(
            findings, "low", "time_service_unknown_start",
            "Windows 时间服务启动类型异常",
            f"读取到未知的 W32Time 启动类型值：{start}。",
            "检查服务配置是否被异常修改。",
        )

    if sync_type == "nosync":
        _add_finding(
            findings, "medium", "time_sync_disabled",
            "时间同步类型配置为 NoSync",
            "W32Time 的 Type 为 NoSync，表示不主动同步时间，系统时钟可能持续漂移。",
            "如需自动校时，请将同步类型改为 NTP（独立设备）或使用域时间层级（域内设备）。",
        )
    elif sync_type in ("ntp", "allsync") and not ntp_servers:
        _add_finding(
            findings, "medium", "ntp_server_missing",
            "已启用外部时间同步但未配置有效 NTP 服务器",
            f"同步类型为 {sync_type_label}，但 NtpServer 为空或没有可解析的服务器地址。",
            "在 Windows 时间设置中配置可靠的时间服务器（例如组织内部 NTP 或 time.windows.com），并确认网络可达。",
        )
    elif not sync_type:
        _add_finding(
            findings, "low", "time_sync_type_missing",
            "未找到时间同步类型配置（Type）",
            "W32Time Parameters 中缺少 Type 值，可能使用了默认行为，也可能是配置被清理/损坏。",
            "检查 W32Time Parameters\\Type 是否为预期值（独立设备通常为 NTP，域内通常为 NT5DS）。",
        )
    if invalid_servers:
        _add_finding(
            findings, "low", "ntp_server_malformed",
            "NtpServer 中存在格式异常的服务器项",
            "以下条目不是合法的主机名/IP 形式，可能无法用于校时：" + "、".join(invalid_servers[:5]),
            "在时间设置中重新填写正确的 NTP 服务器地址。",
        )

    timezone_name = _clean_text(snapshot.get("timezone_key_name")
                                or snapshot.get("standard_name")) or ""
    standard_name = _clean_text(snapshot.get("standard_name"))
    if standard_name.startswith("@"):
        standard_name = ""
    daylight_raw = _int_value(snapshot.get("daylight_disabled"))
    daylight_disabled = bool(daylight_raw) if daylight_raw in (0, 1) else None
    pos = _int_value(snapshot.get("max_pos_phase_correction"))
    neg = _int_value(snapshot.get("max_neg_phase_correction"))
    unlimited = {0xFFFFFFFF, 0x7FFFFFFF, -1}
    phase_limited = (pos is not None and pos not in unlimited and 0 < pos < 3600) or (
        neg is not None and neg not in unlimited and 0 < neg < 3600)

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    findings.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["code"]))

    result.update({
        "ok": True,
        "status": "warn" if counts["medium"] or counts["high"] else "ok",
        "service_present": service_present,
        "parameters_present": params_present,
        "service_start": start,
        "service_start_key": start_key,
        "service_start_label": start_label,
        "sync_type": sync_type,
        "sync_type_label": sync_type_label,
        "ntp_servers": ntp_servers,
        "ntp_server_raw": ntp_raw,
        "timezone_name": timezone_name,
        "timezone_standard": standard_name,
        "daylight_disabled": daylight_disabled,
        "phase_correction_limited": bool(phase_limited),
        "findings": findings,
        "marked_count": counts["high"] + counts["medium"] + counts["low"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "info_count": counts["info"],
        "finding_count": len(findings),
        "warnings": warnings,
        "note": "只读检查 Windows 时间服务、同步类型与 NTP 服务器注册表配置；不调用 w32tm，不修改服务/时钟/时区，不联网探测 NTP 服务器。",
    })
    return result


def scan_clock_sync(*, snapshot: dict[str, Any] | None = None,
                    collector: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Run read-only clock/time-sync audit. ``snapshot`` or ``collector`` may be injected."""
    if snapshot is None:
        try:
            snapshot = collector() if collector is not None else _collect_registry()
        except Exception as exc:  # noqa: BLE001
            result = _base_result()
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
    if not isinstance(snapshot, dict):
        result = _base_result()
        result["error"] = "时间同步配置采集结果格式无效"
        return result
    return analyze_clock_sync(snapshot)


# Alias for callers preferring the audit_* naming used by older scan modules.
audit_clock_sync = scan_clock_sync
