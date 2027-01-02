"""系统日志服务与审计可见性体检（原创只读小工具）。

只读检查：
- Windows Event Log 服务（EventLog）启动类型；
- Application / System / Security 关键事件日志是否启用、最大容量与记录数
  （Security 日志通常需要管理员权限读取，权限不足时仅作读取提示，不判定为风险）；
- 最近 30 天内 System（事件 ID 104）与 Security（事件 ID 1102）中的日志清空事件，
  作为审计/反取证线索（管理员维护也可能清空日志，仅作需关注提示）。

本模块**只读**：注册表只读查询，事件日志通过固定 PowerShell 脚本只读查询；
不调用 wevtutil、不清空/修改日志、不修改服务启动类型、不删除事件、不提升权限；
``snapshot`` 与 ``collector`` 可注入，便于离线测试。
"""
from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Callable

from .. import rust_core

_MAX_LOGS = 20
_MAX_CLEARED = 50
_MAX_TEXT = 300
_LOOKBACK_DAYS = 30
_SMALL_LOG_BYTES = 5 * 1024 * 1024
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}
_START_LABELS = {0: "引导启动", 1: "系统启动", 2: "自动", 3: "手动", 4: "已禁用"}
_LOG_LABELS = {"Application": "应用程序日志", "System": "系统日志", "Security": "安全日志"}


def _clean_text(value: Any, limit: int = _MAX_TEXT) -> str:
    if value is None:
        return ""
    return "".join(ch for ch in str(value) if ch >= " " or ch in "\t").strip()[:limit]


def _to_int(value: Any, default: int | None = None) -> int | None:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _to_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value) if value in (0, 1) else None
    if isinstance(value, str):
        text = value.strip().casefold()
        if text in ("true", "1", "yes", "y"):
            return True
        if text in ("false", "0", "no", "n"):
            return False
    return None


def _warning_text(value: Any) -> str:
    text = _clean_text(value, 300)
    while "。。" in text:
        text = text.replace("。。", "。")
    return text


def _format_bytes(value: int) -> str:
    n = float(max(0, int(value or 0)))
    if n < 1024:
        return f"{int(n)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        n /= 1024.0
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}"
    return f"{int(value)} B"


def _powershell_exe() -> str:
    root = os.path.abspath(os.environ.get("SystemRoot") or r"C:\Windows")
    return os.path.join(root, "System32", r"WindowsPowerShell\v1.0\powershell.exe")


def _decode_output(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    raw = bytes(data)
    for enc in ("utf-8-sig", "utf-8", "mbcs", "gbk", "cp1252"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def _parse_json_output(text: str) -> Any:
    raw = str(text or "").strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        pass
    for line in reversed(raw.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            return json.loads(line)
        except ValueError:
            continue
    start = raw.find("{")
    end = raw.rfind("}")
    if 0 <= start < end:
        try:
            return json.loads(raw[start:end + 1])
        except ValueError:
            return None
    return None


def _read_eventlog_service() -> dict[str, Any]:
    if os.name != "nt":
        return {"present": False, "start": None, "error": "事件日志体检仅支持 Windows"}
    try:
        import winreg
    except ImportError:
        return {"present": False, "start": None, "error": "无法加载 winreg 模块"}
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Services\EventLog", 0, access) as key:
            start, _kind = winreg.QueryValueEx(key, "Start")
            return {"present": True, "start": _to_int(start), "error": ""}
    except FileNotFoundError:
        return {"present": False, "start": None, "error": ""}
    except OSError as exc:
        return {"present": False, "start": None, "error": f"{type(exc).__name__}: {exc}"}


_LOG_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
try { try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {} } catch {}
$warnings = @(); $logs = @(); $cleared = @(); $readable = @{}
foreach ($name in @('Application','System')) {
  try {
    $l = Get-WinEvent -ListLog $name -ErrorAction Stop
    $readable[$name] = $true
    $logs += [pscustomobject]@{
      name = [string]$l.LogName
      enabled = [bool]$l.IsEnabled
      max_size = [int64]$l.MaximumSizeInBytes
      file_size = [int64]$l.FileSize
      record_count = [int64]$l.RecordCount
      mode = [string]$l.LogMode
    }
  } catch { $warnings += ($name + ' 日志读取失败: ' + [string]$_.Exception.Message) }
}
try {
  $l = Get-WinEvent -ListLog Security -ErrorAction Stop
  $readable['Security'] = $true
  $logs += [pscustomobject]@{
    name = 'Security'
    enabled = [bool]$l.IsEnabled
    max_size = [int64]$l.MaximumSizeInBytes
    file_size = [int64]$l.FileSize
    record_count = [int64]$l.RecordCount
    mode = [string]$l.LogMode
  }
} catch { $warnings += 'Security 日志需要管理员权限读取（当前可能未以管理员身份运行）' }
$since = (Get-Date).AddDays(-__DAYS__)
foreach ($query in @(@{ log = 'System'; id = 104 }, @{ log = 'Security'; id = 1102 })) {
  if (-not $readable.ContainsKey($query.log)) { continue }
  try {
    $evs = @(Get-WinEvent -FilterHashtable @{ LogName = $query.log; Id = $query.id; StartTime = $since } -MaxEvents 10 -ErrorAction Stop)
    foreach ($e in $evs) {
      $cleared += [pscustomobject]@{
        log = [string]$query.log
        id = [int]$query.id
        time = [string]$e.TimeCreated.ToUniversalTime().ToString('o')
      }
    }
  } catch {
    $msg = [string]$_.Exception.Message
    if ($msg -notmatch 'No events|没有找到|没有与指定|找不到任何') {
      $warnings += ($query.log + ' 清空事件查询失败: ' + $msg)
    }
  }
}
[pscustomobject]@{ ok = $true; logs = $logs; cleared_events = $cleared; warnings = $warnings } | ConvertTo-Json -Depth 5 -Compress
""".strip().replace("__DAYS__", str(_LOOKBACK_DAYS))


def _collect_event_logs(timeout: float = 30.0) -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "事件日志体检仅支持 Windows"}
    cmd = [_powershell_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
           "-Command", _LOG_SCRIPT]
    kwargs: dict[str, Any] = dict(capture_output=True, timeout=float(timeout), check=False,
                                  stdin=subprocess.DEVNULL)
    kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(cmd, **kwargs)  # noqa: S603 - fixed read-only system query
    stdout = _decode_output(proc.stdout).strip()
    stderr = _decode_output(proc.stderr).strip()
    if int(proc.returncode) != 0:
        return {"ok": False, "error": f"读取事件日志配置失败（退出码 {proc.returncode}）：{(stderr or stdout)[:300]}"}
    payload = _parse_json_output(stdout)
    if not isinstance(payload, dict):
        return {"ok": False, "error": "读取事件日志配置返回格式无效"}
    return payload


def _collect_snapshot() -> dict[str, Any]:
    service = _read_eventlog_service()
    warnings: list[str] = []
    if service.get("error"):
        warnings.append(f"读取 EventLog 服务配置失败：{service['error']}")
    try:
        payload = _collect_event_logs()
    except Exception as exc:  # noqa: BLE001 - event log query failure should not hide service status
        payload = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        if isinstance(payload, dict) and payload.get("error"):
            warnings.append(f"事件日志配置查询不可用：{_clean_text(payload.get('error'), 240)}")
        else:
            warnings.append("事件日志配置查询不可用")
        payload = {"logs": [], "cleared_events": [], "warnings": []}
    warnings.extend(_warning_text(w) for w in (payload.get("warnings") or []) if _warning_text(w))
    if not service.get("present") and not payload.get("logs") and not service.get("error") and not warnings:
        return {"ok": False, "error": "未读取到 EventLog 服务或事件日志配置"}
    return {
        "ok": True,
        "service_present": bool(service.get("present")),
        "service_error": _clean_text(service.get("error"), 300),
        "service_start": service.get("start"),
        "logs": payload.get("logs") if isinstance(payload.get("logs"), list) else [],
        "cleared_events": payload.get("cleared_events") if isinstance(payload.get("cleared_events"), list) else [],
        "warnings": warnings,
    }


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
        "ok": False, "error": "", "status": "ok",
        "service_present": False, "service_error": "", "service_start": None, "service_start_label": "未知",
        "logs": [], "log_count": 0, "cleared_events": [], "cleared_count": 0,
        "findings": [], "high_count": 0, "medium_count": 0, "low_count": 0,
        "info_count": 0, "finding_count": 0, "warnings": [], "note": "",
    }


def analyze_eventlog_audit(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze injected/collected event-log health snapshot; read-only."""
    if isinstance(snapshot, dict):
        rust_result = rust_core.tool_analyze("eventlog", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    result = _base_result()
    if not isinstance(snapshot, dict):
        result["error"] = "事件日志体检快照格式无效"
        return result
    if snapshot.get("ok") is False:
        raw_warnings = snapshot.get("warnings")
        if isinstance(raw_warnings, str):
            raw_warnings = [raw_warnings]
        elif not isinstance(raw_warnings, list):
            raw_warnings = []
        fallback = "；".join(_warning_text(w) for w in raw_warnings[:2] if _warning_text(w))
        result["error"] = _clean_text(snapshot.get("error"), 400) or fallback or "无法读取事件日志配置"
        return result

    raw_warnings = snapshot.get("warnings")
    if isinstance(raw_warnings, str):
        raw_warnings = [raw_warnings]
    elif not isinstance(raw_warnings, list):
        raw_warnings = []
    warnings = [_warning_text(item) for item in raw_warnings if _warning_text(item)]
    service_present = bool(snapshot.get("service_present", True))
    service_error = _clean_text(snapshot.get("service_error"), 300)
    start = _to_int(snapshot.get("service_start"))
    start_label = _START_LABELS.get(start, "未知") if start is not None else "未知"
    findings: list[dict[str, Any]] = []
    if not service_present and not service_error:
        _add_finding(
            findings, "medium", "eventlog_service_missing",
            "未找到 Windows Event Log 服务配置",
            "注册表缺少 EventLog 服务项，系统事件日志/审计记录能力可能被破坏；正常 Windows 应存在该服务。",
            "检查系统文件与事件日志服务是否被异常删除；可运行 sfc /scannow 类系统修复并确认日志服务可用。",
        )
    elif start == 4:
        _add_finding(
            findings, "medium", "eventlog_service_disabled",
            "Windows Event Log 服务已被禁用",
            "EventLog 服务启动类型为“已禁用”，系统将无法正常记录安全/系统/应用事件，安全审计与故障排查会失去日志依据。",
            "如无特殊离线要求，建议将 Windows Event Log 服务恢复为自动启动，并复核近期日志是否完整。",
        )
    elif start == 3:
        _add_finding(
            findings, "low", "eventlog_service_manual",
            "Windows Event Log 服务为手动启动",
            "EventLog 启动类型为“手动”，可能影响部分依赖事件日志的审计与监控组件；正常 Windows 通常为自动启动。",
            "如无特殊定制，建议将 Windows Event Log 服务设为自动启动。",
        )

    raw_logs = snapshot.get("logs")
    if isinstance(raw_logs, dict):
        raw_logs = [raw_logs]
    logs: list[dict[str, Any]] = []
    seen_logs: set[str] = set()
    for raw in raw_logs if isinstance(raw_logs, list) else []:
        if not isinstance(raw, dict):
            continue
        name = _clean_text(raw.get("name") or raw.get("LogName"), 80)
        if not name:
            continue
        key = name.casefold()
        if key in seen_logs:
            continue
        seen_logs.add(key)
        enabled = _to_bool(raw.get("enabled", raw.get("IsEnabled")))
        max_size = max(0, _to_int(raw.get("max_size", raw.get("MaximumSizeInBytes")), 0) or 0)
        file_size = max(0, _to_int(raw.get("file_size", raw.get("FileSize")), 0) or 0)
        record_count = max(0, _to_int(raw.get("record_count", raw.get("RecordCount")), 0) or 0)
        mode = _clean_text(raw.get("mode", raw.get("LogMode")), 60)
        row = {
            "name": name,
            "label": _LOG_LABELS.get(name, name),
            "enabled": enabled,
            "max_size_bytes": max_size,
            "max_size_text": _format_bytes(max_size) if max_size else "未知",
            "file_size_bytes": file_size,
            "file_size_text": _format_bytes(file_size) if file_size else "未知",
            "record_count": record_count,
            "mode": mode,
        }
        logs.append(row)
        if enabled is False:
            _add_finding(
                findings, "medium", "event_log_disabled",
                f"{row['label']}已禁用：{name}",
                f"事件日志 {name} 当前处于禁用状态，相关系统/安全审计记录无法写入；请确认是否为有意配置。",
                f"在事件查看器或组策略中重新启用 {name} 日志，并检查日志服务与磁盘空间。",
            )
        elif max_size and max_size < _SMALL_LOG_BYTES:
            _add_finding(
                findings, "low", "event_log_small",
                f"{row['label']}容量较小：{name}",
                f"事件日志 {name} 最大容量仅 {row['max_size_text']}，较小容量会更快覆盖历史记录，影响审计追溯；Windows 默认通常为 20 MB 左右。",
                f"在事件查看器属性或组策略中适当提高 {name} 日志最大大小（如 20 MB 或以上）。",
            )
        # 上限用在前一条分析完成之后，避免第 _MAX_LOGS 条只展示不分析。
        if len(logs) >= _MAX_LOGS:
            break

    raw_cleared = snapshot.get("cleared_events")
    if isinstance(raw_cleared, dict):
        raw_cleared = [raw_cleared]
    cleared: list[dict[str, Any]] = []
    by_log: dict[str, list[dict[str, Any]]] = {}
    for raw in raw_cleared if isinstance(raw_cleared, list) else []:
        if not isinstance(raw, dict):
            continue
        log_name = _clean_text(raw.get("log") or raw.get("LogName"), 60)
        event_id = _to_int(raw.get("id", raw.get("Id")), 0) or 0
        if not log_name:
            continue
        when = _clean_text(raw.get("time") or raw.get("TimeCreated"), 60)
        row = {"log": log_name, "id": event_id, "time": when}
        cleared.append(row)
        by_log.setdefault(log_name, []).append(row)
        # 先归入 by_log 再判断上限，避免第 _MAX_CLEARED 条被截掉分组计数。
        if len(cleared) >= _MAX_CLEARED:
            break
    for log_name, items in sorted(by_log.items()):
        label = _LOG_LABELS.get(log_name, log_name)
        latest = max((item["time"] for item in items if item["time"]), default="")
        _add_finding(
            findings, "medium", "audit_log_cleared",
            f"近期存在{label}清空事件：{log_name}",
            f"近 {_LOOKBACK_DAYS} 天内检测到 {len(items)} 条{label}清空事件"
            + (f"，最近时间：{latest}" if latest else "")
            + "；管理员维护/排障也可能清空日志，但也可能是攻击者清理痕迹，请结合变更记录核实。",
            "确认清空操作是否来自授权管理员；如非授权操作，请检查同一时间段的登录、提权与安全工具变更记录。",
        )

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    findings.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["code"], item["title"]))
    result.update({
        "ok": True,
        "status": "warn" if counts["high"] or counts["medium"] else "ok",
        "service_present": service_present,
        "service_error": service_error,
        "service_start": start,
        "service_start_label": start_label,
        "logs": logs,
        "log_count": len(logs),
        "cleared_events": cleared,
        "cleared_count": len(cleared),
        "findings": findings,
        "marked_count": counts["high"] + counts["medium"] + counts["low"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "info_count": counts["info"],
        "finding_count": len(findings),
        "warnings": warnings,
        "note": "只读检查 EventLog 服务启动类型与 Application/System/Security 日志配置、近 30 天日志清空事件；不调用 wevtutil、不清空或修改日志、不修改服务；Security 日志读取需要管理员权限，权限不足仅作提示。",
    })
    return result


def scan_eventlog_audit(*, snapshot: dict[str, Any] | None = None,
                        collector: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Run read-only event-log health audit."""
    if snapshot is None:
        try:
            snapshot = collector() if collector is not None else _collect_snapshot()
        except Exception as exc:  # noqa: BLE001
            result = _base_result()
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
        if isinstance(snapshot, str):
            parsed = _parse_json_output(snapshot)
            snapshot = parsed if parsed is not None else snapshot
    if not isinstance(snapshot, dict):
        result = _base_result()
        result["error"] = "事件日志体检采集结果格式无效"
        return result
    return analyze_eventlog_audit(snapshot)


audit_eventlog = scan_eventlog_audit
