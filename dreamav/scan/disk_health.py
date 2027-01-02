"""磁盘健康与空间体检（原创只读小工具）。

通过系统自带的 PowerShell 只读查询：
- ``Get-PhysicalDisk``：物理磁盘名称、介质类型、健康状态、运行状态、总线类型与容量；
- ``Get-Volume``：卷标、盘符、文件系统、健康状态、运行状态、总容量与剩余空间；
  若 ``Get-Volume`` 不可用，则降级使用只读的 ``Win32_LogicalDisk`` 查询本地固定磁盘。

只给出事实与建议（磁盘健康异常、运行状态异常、固定磁盘剩余空间偏低），不运行
chkdsk/format/clean 等修改操作、不初始化磁盘、不修改分区或卷。所有查询命令固定，
不接受用户输入；``collector`` 与 ``disks`` / ``volumes`` 注入便于离线测试。
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from typing import Any, Callable

from .. import rust_core

_MAX_DISKS = 200
_MAX_VOLUMES = 300
_MAX_FINDINGS = 200
_MIN_SPACE_VOLUME_BYTES = 256 * 1024 * 1024
_HIGH_FREE_RATIO = 0.05
_MEDIUM_FREE_RATIO = 0.10
_LOW_FREE_RATIO = 0.15
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}
_BAD_OPERATIONAL = {
    "predictivefailure": "high",
    "lostcommunication": "high",
    "offline": "high",
    "failed": "high",
    "error": "high",
    "degraded": "medium",
    "stressed": "medium",
}
_SKIP_SPACE_DRIVE_TYPES = {"cd-rom", "cdrom", "removable", "network", "5", "ram disk"}


def _decode_output(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    try:
        raw = bytes(data)
    except Exception:  # noqa: BLE001
        return str(data)
    for enc in ("utf-8", "mbcs", "gbk", "cp1252"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def _parse_json_object(text: str) -> Any:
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


def _format_size(size: int) -> str:
    n = float(max(0, int(size or 0)))
    if n < 1024:
        return f"{int(n)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        n /= 1024.0
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if n >= 100 else f"{n:.1f} {unit}"
    return f"{int(size)} B"


def _to_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return int(value)
        if value is None or value == "":
            return default
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default


def _text(value: Any, limit: int = 240) -> str:
    return "".join(ch for ch in str(value or "") if ch >= " " or ch in "\t").strip()[:limit]


def _as_dict_list(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def _normalize_op_status(value: Any) -> tuple[str, list[str]]:
    if isinstance(value, (list, tuple)):
        parts = [_text(item, 60) for item in value]
    else:
        parts = [part.strip() for part in _text(value, 200).replace(";", ",").split(",")]
    parts = [part for part in parts if part]
    return ", ".join(parts), parts


def _op_key(token: str) -> str:
    return "".join(ch for ch in str(token).casefold() if ch.isalnum())


def _normalize_disk(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    name = _text(raw.get("friendly_name") or raw.get("FriendlyName") or raw.get("name") or raw.get("Name"), 160)
    health = _text(raw.get("health_status") or raw.get("HealthStatus") or raw.get("health"), 60)
    op_text, op_parts = _normalize_op_status(
        raw.get("operational_status") if "operational_status" in raw else raw.get("OperationalStatus"))
    size = max(0, _to_int(raw.get("size") if "size" in raw else raw.get("Size")))
    media = _text(raw.get("media_type") or raw.get("MediaType") or raw.get("media"), 40)
    if not name and not health and not size:
        return None
    return {
        "name": name or "未命名物理磁盘",
        "media_type": media,
        "health_status": health or "Unknown",
        "operational_status": op_text or "Unknown",
        "operational_parts": op_parts,
        "size": size,
        "size_text": _format_size(size),
        "bus_type": _text(raw.get("bus_type") or raw.get("BusType"), 40),
    }


def _normalize_drive_letter(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, int):
        try:
            if 65 <= value <= 90 or 97 <= value <= 122:
                return chr(value).upper()
        except (ValueError, OverflowError):
            return ""
        return ""
    text = _text(value, 8).rstrip(":\\/").strip()
    if len(text) == 1 and text.isalpha():
        return text.upper()
    return ""


def _normalize_volume(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    drive = _normalize_drive_letter(
        raw.get("drive_letter") if "drive_letter" in raw else raw.get("DriveLetter"))
    name = _text(raw.get("friendly_name") or raw.get("FriendlyName") or raw.get("name") or raw.get("Name"), 160)
    file_system = _text(raw.get("file_system") or raw.get("FileSystem"), 40)
    drive_type = _text(raw.get("drive_type") or raw.get("DriveType"), 40)
    health = _text(raw.get("health_status") or raw.get("HealthStatus") or raw.get("health"), 60)
    op_raw = raw.get("operational_status") if "operational_status" in raw else raw.get("OperationalStatus")
    op_text, op_parts = _normalize_op_status(op_raw)
    size = max(0, _to_int(raw.get("size") if "size" in raw else raw.get("Size")))
    rem_raw = raw.get("size_remaining") if "size_remaining" in raw else raw.get("SizeRemaining")
    if rem_raw is None and "free_space" in raw:
        rem_raw = raw.get("free_space")
    if rem_raw is None and "FreeSpace" in raw:
        rem_raw = raw.get("FreeSpace")
    remaining: int | None = None
    if rem_raw is not None and not isinstance(rem_raw, bool):
        try:
            remaining = max(0, int(float(rem_raw)))
        except (TypeError, ValueError, OverflowError):
            remaining = None
    if remaining is not None and size > 0 and remaining > size:
        remaining = size
    if not drive and not name and size <= 0:
        return None
    label = f"{drive}:" if drive else (name or "未挂载卷")
    free_ratio: float | None = None
    free_percent: float | None = None
    if remaining is not None and size > 0:
        free_ratio = max(0.0, min(1.0, remaining / float(size)))
        free_percent = round(free_ratio * 100.0, 1)
    return {
        "drive_letter": drive,
        "label": label,
        "friendly_name": name,
        "file_system": file_system,
        "drive_type": drive_type or "Unknown",
        "health_status": health or "Unknown",
        "operational_status": op_text or "Unknown",
        "operational_parts": op_parts,
        "size": size,
        "size_text": _format_size(size),
        "size_remaining": remaining,
        "free_text": _format_size(remaining) if remaining is not None else "",
        "free_ratio": free_ratio,
        "free_percent": free_percent,
    }


def _add_finding(findings: list[dict[str, Any]], seen: set[tuple[str, str]],
                 severity: str, code: str, target: str, title: str, detail: str,
                 advice: str) -> None:
    key = (code, target.casefold())
    if key in seen:
        return
    seen.add(key)
    findings.append({
        "severity": severity, "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code, "target": target, "title": title, "detail": detail, "advice": advice,
    })


def _health_finding(health: str) -> tuple[str, str, str] | None:
    low = health.casefold()
    if not low or low in ("healthy", "ok", "unknown"):
        return None
    if any(word in low for word in ("unhealthy", "failed", "critical", "error", "bad")):
        return "high", "disk_health_failed", "磁盘健康状态异常"
    if any(word in low for word in ("warning", "degraded")):
        return "medium", "disk_health_warning", "磁盘健康状态为警告"
    return None


def _operational_finding(parts: list[str]) -> tuple[str, str, str] | None:
    best: tuple[str, str, str] | None = None
    for part in parts:
        key = _op_key(part)
        if key not in _BAD_OPERATIONAL:
            continue
        severity = _BAD_OPERATIONAL[key]
        candidate = (severity, "disk_operational_issue", f"运行状态异常：{part}")
        if best is None or _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK.get(best[0], 0):
            best = candidate
    return best


def analyze_disk_health(disks: Any, volumes: Any, *,
                        errors: list[str] | None = None) -> dict[str, Any]:
    """Normalize disk/volume facts and build low-noise health findings (Rust-first)."""
    snapshot = {
        "disks": disks,
        "volumes": volumes,
        "errors": [str(e) for e in (errors or [])],
    }
    try:
        rust_result = rust_core.tool_analyze("disk_health", snapshot)
        if isinstance(rust_result, dict) and rust_result.get("ok") is True:
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退 Python 同语义实现
        pass
    return _analyze_disk_health_python(disks, volumes, errors=errors)


def _analyze_disk_health_python(disks: Any, volumes: Any, *,
                                errors: list[str] | None = None) -> dict[str, Any]:
    """Normalize disk/volume facts and build low-noise health findings (pure)."""
    raw_disks = _as_dict_list(disks)
    raw_volumes = _as_dict_list(volumes)
    norm_disks: list[dict[str, Any]] = []
    for item in raw_disks:
        norm = _normalize_disk(item)
        if norm is None:
            continue
        # 同型号同容量物理磁盘可以有多块，不能按名称/容量去重而漏报其中一块。
        norm_disks.append(norm)

    norm_volumes: list[dict[str, Any]] = []
    seen_volumes: set[tuple[str, str, int]] = set()
    for item in raw_volumes:
        norm = _normalize_volume(item)
        if norm is None:
            continue
        key = (norm["drive_letter"].casefold(), norm["label"].casefold(), norm["size"])
        if key in seen_volumes:
            continue
        seen_volumes.add(key)
        norm_volumes.append(norm)

    findings: list[dict[str, Any]] = []
    seen_findings: set[tuple[str, str]] = set()
    for disk in norm_disks:
        target = f"disk:{disk['name']}"
        health_info = _health_finding(disk["health_status"])
        if health_info:
            severity, code, label = health_info
            _add_finding(
                findings, seen_findings, severity, code, target,
                f"{label}：{disk['name']}",
                f"物理磁盘 {disk['name']} 的健康状态为 {disk['health_status']}，"
                f"运行状态：{disk['operational_status']}，容量：{disk['size_text']}。",
                "请立即备份重要数据，检查磁盘连接/固件与厂商诊断工具；若状态持续异常请考虑更换磁盘。",
            )
        op_info = _operational_finding(disk["operational_parts"])
        if op_info and not health_info:
            severity, code, label = op_info
            _add_finding(
                findings, seen_findings, severity, code, target,
                f"物理磁盘{label}：{disk['name']}",
                f"物理磁盘 {disk['name']} 的运行状态包含异常项：{disk['operational_status']}。",
                "请检查磁盘连接、存储控制器驱动与事件日志；重要数据请先备份，必要时联系硬件厂商诊断。",
            )

    for vol in norm_volumes:
        target = f"volume:{vol['drive_letter'] or vol['label']}"
        failure = _health_finding(vol["health_status"])
        if failure:
            severity, code, label = failure
            _add_finding(
                findings, seen_findings, severity, code, target,
                f"{label}：{vol['label']}",
                f"卷 {vol['label']} 的健康状态为 {vol['health_status']}，"
                f"运行状态：{vol['operational_status']}。",
                "请先备份重要数据并检查磁盘硬件与文件系统状态；本工具不会自动运行修复命令。",
            )
        op_info = _operational_finding(vol["operational_parts"])
        if op_info and not failure:
            severity, code, label = op_info
            _add_finding(
                findings, seen_findings, severity, code, target,
                f"卷{label}：{vol['label']}",
                f"卷 {vol['label']} 的运行状态包含异常项：{vol['operational_status']}。",
                "请检查磁盘连接与事件日志，重要数据请先备份。",
            )
        if vol["free_ratio"] is None or vol["size"] <= 0:
            continue
        drive_type_low = vol["drive_type"].casefold()
        if not vol["drive_letter"] or drive_type_low in _SKIP_SPACE_DRIVE_TYPES:
            continue
        if drive_type_low not in ("fixed", "local", "3", "unknown", ""):
            continue
        if vol["size"] < _MIN_SPACE_VOLUME_BYTES:
            continue
        ratio = float(vol["free_ratio"])
        percent = float(vol["free_percent"] or 0.0)
        if ratio < _HIGH_FREE_RATIO:
            severity, code = "high", "low_disk_space"
        elif ratio < _MEDIUM_FREE_RATIO:
            severity, code = "medium", "low_disk_space"
        elif ratio < _LOW_FREE_RATIO:
            severity, code = "low", "low_disk_space"
        else:
            continue
        _add_finding(
            findings, seen_findings, severity, code, target,
            f"磁盘剩余空间偏低：{vol['label']} 剩余 {percent:.1f}%",
            f"卷 {vol['label']} 总容量 {vol['size_text']}，剩余 {vol['free_text']}（{percent:.1f}%）。",
            "建议清理临时文件、卸载不用的程序或迁移大文件，保持至少 15% 可用空间以保证系统更新与日志正常。",
        )

    error_list = [str(e)[:300] for e in (errors or []) if str(e).strip()]
    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0),
                                 f["target"].casefold(), f["code"]))
    high_count = sum(1 for f in findings if f["severity"] == "high")
    medium_count = sum(1 for f in findings if f["severity"] == "medium")
    low_count = sum(1 for f in findings if f["severity"] == "low")
    warnings = [f"部分磁盘/卷查询失败：{err}" for err in error_list[:5]]
    return {
        "ok": True,
        "status": "warn" if (high_count or medium_count) else "ok",
        "disks": norm_disks[:_MAX_DISKS],
        "disk_count": len(norm_disks),
        "volumes": norm_volumes[:_MAX_VOLUMES],
        "volume_count": len(norm_volumes),
        "findings": findings[:_MAX_FINDINGS],
        "finding_count": len(findings),
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "errors": error_list,
        "warnings": warnings,
        "note": ("只读查询物理磁盘与卷的健康/容量信息，并给出备份或清理建议；"
                 "不运行 chkdsk/format/clean，不初始化磁盘，不修改分区或卷。"),
    }


def _powershell_exe() -> str:
    root = os.path.abspath(os.environ.get("SystemRoot") or r"C:\Windows")
    return os.path.join(root, "System32", r"WindowsPowerShell\v1.0\powershell.exe")


_DISK_QUERY_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
try { try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {} } catch {}
$errs = @()
$disks = @()
$vols = @()
try {
  $items = @(Get-PhysicalDisk -ErrorAction Stop)
  foreach ($d in $items) {
    $op = @($d.OperationalStatus) | ForEach-Object { [string]$_ }
    $disks += [pscustomobject]@{
      friendly_name = [string]$d.FriendlyName
      media_type = [string]$d.MediaType
      health_status = [string]$d.HealthStatus
      operational_status = ($op -join ',')
      size = [int64]$d.Size
      bus_type = [string]$d.BusType
    }
  }
} catch {
  $errs += ('物理磁盘查询失败: ' + [string]$_.Exception.Message)
}
$volOk = $false
try {
  $vitems = @(Get-Volume -ErrorAction Stop)
  foreach ($v in $vitems) {
    $op = @($v.OperationalStatus) | ForEach-Object { [string]$_ }
    $dl = ''
    if ($v.DriveLetter) { $dl = [string]$v.DriveLetter }
    $vols += [pscustomobject]@{
      drive_letter = $dl
      friendly_name = [string]$v.FriendlyName
      file_system = [string]$v.FileSystem
      drive_type = [string]$v.DriveType
      health_status = [string]$v.HealthStatus
      operational_status = ($op -join ',')
      size = [int64]$v.Size
      size_remaining = [int64]$v.SizeRemaining
    }
  }
  $volOk = $true
} catch {
  $errs += ('卷查询失败: ' + [string]$_.Exception.Message)
}
if (-not $volOk -or $vols.Count -eq 0) {
  try {
    $lds = @(Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction Stop | Where-Object { $_.DriveType -eq 3 })
    foreach ($l in $lds) {
      $vols += [pscustomobject]@{
        drive_letter = [string]$l.DeviceID
        friendly_name = [string]$l.VolumeName
        file_system = [string]$l.FileSystem
        drive_type = 'Fixed'
        health_status = 'Unknown'
        operational_status = 'OK'
        size = [int64]$l.Size
        size_remaining = [int64]$l.FreeSpace
      }
    }
  } catch {
    $errs += ('逻辑磁盘查询失败: ' + [string]$_.Exception.Message)
  }
}
$ok = $true
if (($disks.Count + $vols.Count) -eq 0 -and $errs.Count -gt 0) { $ok = $false }
[pscustomobject]@{ ok = $ok; disks = $disks; volumes = $vols; errors = $errs } | ConvertTo-Json -Depth 5 -Compress
""".strip()


def _collect_disk_info(timeout: float = 25.0) -> dict[str, Any]:
    if os.name != "nt":
        raise OSError("磁盘健康体检仅支持 Windows")
    cmd = [_powershell_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
           "-Command", _DISK_QUERY_SCRIPT]
    kwargs: dict[str, Any] = dict(capture_output=True, timeout=float(timeout), check=False,
                                  stdin=subprocess.DEVNULL)
    kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(cmd, **kwargs)  # noqa: S603 - fixed read-only system query
    stdout = _decode_output(proc.stdout).strip()
    stderr = _decode_output(proc.stderr).strip()
    if int(proc.returncode) != 0:
        raise RuntimeError(f"磁盘信息查询失败（退出码 {proc.returncode}）：{(stderr or stdout)[:300]}")
    payload = _parse_json_object(stdout)
    if not isinstance(payload, dict):
        raise RuntimeError("磁盘信息查询返回格式无效")
    if payload.get("ok") is not True:
        errors = payload.get("errors")
        if isinstance(errors, (list, tuple)) and errors:
            raise RuntimeError("；".join(str(e) for e in errors[:3])[:300])
        raise RuntimeError(str(payload.get("error") or "磁盘信息查询失败"))
    return payload


def scan_disk_health(*, collector: Callable[[], Any] | None = None,
                     disks: Any = None, volumes: Any = None,
                     now: float | None = None) -> dict[str, Any]:
    """Read-only disk health and free-space check; never modifies disks/volumes."""
    failure = {"ok": False, "status": "error", "disks": [], "volumes": [], "findings": [],
               "disk_count": 0, "volume_count": 0, "finding_count": 0,
               "high_count": 0, "medium_count": 0, "low_count": 0, "errors": [], "warnings": []}
    if disks is not None or volumes is not None:
        payload: Any = {"ok": True, "disks": disks or [], "volumes": volumes or [], "errors": []}
    else:
        try:
            if collector is not None:
                payload = collector()
            else:
                payload = _collect_disk_info()
        except Exception as exc:  # noqa: BLE001
            return {**failure, "error": f"读取磁盘信息失败：{type(exc).__name__}: {exc}"}
    if isinstance(payload, dict) and payload.get("ok") is False:
        errors = payload.get("errors")
        msg = payload.get("error")
        if not msg and isinstance(errors, (list, tuple)) and errors:
            msg = "；".join(str(e) for e in errors[:3])
        return {**failure, "error": str(msg or "读取磁盘信息失败")[:400],
                "errors": [str(e)[:300] for e in errors[:10]] if isinstance(errors, (list, tuple)) else []}
    if isinstance(payload, list):
        payload = {"disks": payload, "volumes": [], "errors": []}
    if not isinstance(payload, dict):
        return {**failure, "error": "磁盘信息采集结果格式无效"}
    raw_errors = payload.get("errors")
    if isinstance(raw_errors, str):
        error_list = [raw_errors]
    elif isinstance(raw_errors, (list, tuple)):
        error_list = [str(e) for e in raw_errors]
    else:
        error_list = []
    try:
        result = analyze_disk_health(payload.get("disks"), payload.get("volumes"), errors=error_list)
    except Exception as exc:  # noqa: BLE001
        return {**failure, "error": f"分析磁盘信息失败：{type(exc).__name__}: {exc}"}
    result["generated_at"] = float(now) if now is not None else time.time()
    return result
