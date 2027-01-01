"""BITS 后台传输任务持久化只读巡检（新防护项目）。

Windows BITS（Background Intelligent Transfer Service）任务可由攻击者用于：
- 持久化下载执行：到达/出错时触发 ``NotifyCmdLine``（例如 powershell/cscript/mshta）；
- 隐秘投递：借系统服务下载可执行文件/脚本，任务重启后继续传输。

实现只读：
- 通过系统自带 Windows PowerShell 的 ``Get-BitsTransfer`` 查询当前用户任务，并在有
  权限时附加 ``-AllUsers`` 全局任务；不创建/修改/完成/取消任务、不执行 NotifyCmdLine；
- 同时支持离线 records 分析，便于测试与取证导入；
- 对已知系统更新任务（Edge Component Updater / Windows Update 等，无 NotifyCmdLine、
  无脚本宿主/远程可疑路径）视为正常，避免把日常更新任务报成风险。
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
from typing import Any

KIND_LABELS = {
    "bits_job": "BITS 后台传输任务",
}

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}

_NOTIFY_HIGH_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "cmd.exe", "cmd /c", "cmd /k", "certutil", "bitsadmin", "msiexec", "python",
    "node.exe", "curl", "wget", "-enc", "-encodedcommand", "hidden", "bypass",
    "downloadstring", "downloadfile", "frombase64string", "invoke-expression",
    "http://", "https://", "\\\\", "%temp%", "%appdata%", "\\users\\public",
    "\\appdata\\", "\\temp\\", "\\windows\\temp\\",
)
_NOTIFY_CRITICAL_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "-enc", "-encodedcommand", "downloadstring", "downloadfile", "frombase64string",
    "invoke-expression", "hidden", "bypass", "http://", "https://", "\\\\",
    "%temp%", "%appdata%", "\\users\\public",
)
_SUSPICIOUS_HOSTS = (
    "discord", "telegram", "ngrok", "pastebin", "transfer.sh", "raw.githubusercontent",
    "anonfiles", "mega.nz", "temp.sh", "bit.ly", "tinyurl", "t.me", "cdn.discordapp",
)
_EXECUTABLE_EXTS = (
    ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".scr", ".msi", ".com", ".pif", ".lnk", ".cpl",
)
_SYSTEM_UPDATE_TOKENS = (
    "edge component updater", "windows update", "microsoft update", "microsoft edge update",
    "windows defender", "office update", "visual studio updater", "delivery optimization",
)
_SYSTEM_HOST_TOKENS = (
    "microsoft.com", "windowsupdate.com", "windows.com", "msedge.net", "msftconnecttest.com",
    "office.com", "officecdn.microsoft.com", "windowsupdate.microsoft.com",
)
_RAW_IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|$)")
_TARGET_RE = re.compile(r"^(.*?\.(?:exe|com|bat|cmd|ps1|vbs|js|hta|msi|dll|scr|lnk))(?:\s|$)", re.IGNORECASE)

_PS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$jobs = @()
$notes = @()
foreach ($scope in @('all_users', 'current_user')) {
  try {
    if ($scope -eq 'all_users') {
      $items = @(Get-BitsTransfer -AllUsers -ErrorAction Stop)
    } else {
      $items = @(Get-BitsTransfer -ErrorAction Stop)
    }
    foreach ($i in $items) {
      $files = @()
      foreach ($f in @($i.FileList)) { if ($null -ne $f) { $files += [string]$f } }
      $notify = @()
      foreach ($n in @($i.NotifyCmdLine)) { if ($null -ne $n) { $notify += [string]$n } }
      $created = ''
      $modified = ''
      try { if ($i.CreationTime) { $created = [string]$i.CreationTime } } catch {}
      try { if ($i.ModificationTime) { $modified = [string]$i.ModificationTime } } catch {}
      $jobs += [pscustomobject]@{
        scope = $scope
        job_id = [string]$i.JobId
        display_name = [string]$i.DisplayName
        description = [string]$i.Description
        owner = [string]$i.OwnerAccount
        job_state = [string]$i.JobState
        transfer_type = [string]$i.TransferType
        priority = [string]$i.Priority
        bytes_total = [int64]$i.BytesTotal
        bytes_transferred = [int64]$i.BytesTransferred
        creation_time = $created
        modification_time = $modified
        notify_cmd_line = @($notify)
        notify_flags = [string]$i.NotifyFlags
        file_list = @($files)
        error_code = [string]$i.ErrorCode
        error_description = [string]$i.ErrorDescription
      }
    }
  } catch {
    $notes += "${scope}: $($_.Exception.Message)"
  }
}
[pscustomobject]@{ ok = $true; jobs = @($jobs); notes = @($notes) } | ConvertTo-Json -Depth 6 -Compress
"""


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _clean_list(values: Any) -> list[str]:
    out: list[str] = []
    for item in _as_list(values):
        text = str(item or "").strip()
        if text:
            out.append(text)
    return out


def _is_user_writable_path(path: str) -> bool:
    if not path:
        return False
    try:
        target = os.path.normcase(os.path.abspath(os.path.expandvars(path)))
    except (OSError, ValueError):
        return False
    roots: list[str] = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            roots.append(os.path.normcase(os.path.abspath(value)))
    for sub in ("Downloads", "Desktop", "Documents"):
        value = os.environ.get("USERPROFILE")
        if value:
            roots.append(os.path.normcase(os.path.abspath(os.path.join(value, sub))))
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    roots.append(os.path.normcase(os.path.abspath(os.path.join(system_root, "Temp"))))
    roots.append(r"c:\users\public")
    return any(target == root or target.startswith(root + os.sep) for root in roots)


def _extract_target(command: str) -> str:
    raw = str(command or "").strip()
    if not raw:
        return ""
    if raw.startswith('"'):
        end = raw.find('"', 1)
        if end > 1:
            return raw[1:end].strip()
    match = _TARGET_RE.match(raw)
    if match:
        return match.group(1).strip().strip('"')
    return raw.split(None, 1)[0].strip().strip('"')


def _hits(text: str, tokens: tuple[str, ...]) -> list[str]:
    low = str(text or "").lower()
    return [token for token in tokens if token in low]


def _is_system_update_job(record: dict[str, Any]) -> bool:
    name = str(record.get("display_name") or "").lower()
    desc = str(record.get("description") or "").lower()
    files = _clean_list(record.get("file_list"))
    joined = " ".join([name, desc, *files]).lower()
    if not any(token in joined for token in _SYSTEM_UPDATE_TOKENS):
        return False
    if _clean_list(record.get("notify_cmd_line")):
        return False
    if _hits(joined, _NOTIFY_CRITICAL_TOKENS):
        return False
    if any(_is_user_writable_path(path) for path in files):
        return False
    return True


def normalize_bits_record(record: dict[str, Any], *, scope: str = "") -> dict[str, Any]:
    """把在线 PowerShell 记录或离线 records 统一成内部分析结构。"""
    return {
        "kind": "bits_job",
        "scope": str(record.get("scope") or scope or "unknown"),
        "job_id": str(record.get("job_id") or record.get("JobId") or ""),
        "display_name": str(record.get("display_name") or record.get("DisplayName") or ""),
        "description": str(record.get("description") or record.get("Description") or ""),
        "owner": str(record.get("owner") or record.get("OwnerAccount") or record.get("Owner") or ""),
        "job_state": str(record.get("job_state") or record.get("JobState") or ""),
        "transfer_type": str(record.get("transfer_type") or record.get("TransferType") or ""),
        "priority": str(record.get("priority") or record.get("Priority") or ""),
        "bytes_total": int(record.get("bytes_total") or record.get("BytesTotal") or 0),
        "bytes_transferred": int(
            record.get("bytes_transferred") or record.get("BytesTransferred") or 0
        ),
        "creation_time": str(record.get("creation_time") or record.get("CreationTime") or ""),
        "modification_time": str(
            record.get("modification_time") or record.get("ModificationTime") or ""
        ),
        "notify_cmd_line": _clean_list(
            record.get("notify_cmd_line", record.get("NotifyCmdLine"))
        ),
        "notify_flags": str(record.get("notify_flags") or record.get("NotifyFlags") or ""),
        "file_list": _clean_list(record.get("file_list", record.get("FileList"))),
        "error_code": str(record.get("error_code") or record.get("ErrorCode") or ""),
        "error_description": str(
            record.get("error_description") or record.get("ErrorDescription") or ""
        ),
    }


def analyze_bits_job(record: dict[str, Any]) -> dict[str, Any]:
    """分析单个 BITS 任务的持久化/下载执行风险。"""
    rec = normalize_bits_record(record)
    name = rec["display_name"] or rec["job_id"] or "(未命名 BITS 任务)"
    scope = rec["scope"]
    location = f"BITS\\{scope}\\{rec['job_id']}" if rec["job_id"] else f"BITS\\{scope}"
    row: dict[str, Any] = {
        "kind": "bits_job",
        "kind_label": KIND_LABELS["bits_job"],
        "name": name,
        "location": location,
        "target": "",
        "value": "",
        "scope": scope,
        "job_id": rec["job_id"],
        "display_name": rec["display_name"],
        "description": rec["description"],
        "owner": rec["owner"],
        "job_state": rec["job_state"],
        "transfer_type": rec["transfer_type"],
        "bytes_total": rec["bytes_total"],
        "bytes_transferred": rec["bytes_transferred"],
        "creation_time": rec["creation_time"],
        "modification_time": rec["modification_time"],
        "notify_cmd_line": rec["notify_cmd_line"],
        "notify_flags": rec["notify_flags"],
        "file_list": rec["file_list"],
        "issues": [],
        "reasons": [],
        "risk_reason": "",
        "severity": "none",
        "risk": "none",
        "score": 0,
        "invalid": False,
        "risky": False,
    }
    issues = row["issues"]
    reasons = row["reasons"]

    notify_commands = [cmd for cmd in rec["notify_cmd_line"] if cmd.strip()]
    if notify_commands:
        joined_notify = " | ".join(notify_commands)
        row["target"] = _extract_target(notify_commands[0])
        critical_hits = _hits(joined_notify, _NOTIFY_CRITICAL_TOKENS)
        high_hits = _hits(joined_notify, _NOTIFY_HIGH_TOKENS)
        if critical_hits:
            issues.append("notify_cmd_suspicious")
            reasons.append(
                "BITS NotifyCmdLine 含脚本宿主/编码/隐藏/远程下载等高危特征："
                + ", ".join(critical_hits[:6])
            )
            row["severity"] = "critical"
        elif high_hits or any(_is_user_writable_path(cmd) for cmd in notify_commands):
            issues.append("notify_cmd_present")
            reasons.append("BITS 任务完成/出错时会执行 NotifyCmdLine：" + joined_notify[:180])
            row["severity"] = "high"
        else:
            issues.append("notify_cmd_present")
            reasons.append("BITS 任务配置了 NotifyCmdLine 通知命令：" + joined_notify[:180])
            row["severity"] = "high"

    files = rec["file_list"]
    joined_files = " ".join(files)
    if files:
        row["value"] = files[0][:240]
    executable_files = [
        path for path in files
        if str(path).lower().split("?", 1)[0].endswith(_EXECUTABLE_EXTS)
    ]
    # Edge 等系统更新的本地缓存文件以 .BitsFile 结尾；仅对显式可执行/脚本扩展名或
    # 远程 URL/可疑域名提升风险，避免把正常 BITS 缓存误报。
    if executable_files:
        issues.append("executable_payload")
        reasons.append(
            "BITS 任务文件名包含可执行/脚本扩展名：" + ", ".join(executable_files[:4])
        )
        if _SEVERITY_RANK[row["severity"]] < _SEVERITY_RANK["medium"]:
            row["severity"] = "medium"
    suspicious_files = [
        path for path in files
        if _RAW_IP_RE.search(path) or _hits(path, _SUSPICIOUS_HOSTS)
    ]
    if suspicious_files:
        issues.append("suspicious_download_source")
        reasons.append(
            "BITS 下载路径包含裸 IP 或高风险托管域名：" + ", ".join(suspicious_files[:4])
        )
        # 可疑来源 + 可执行/脚本载荷时升为高危
        if executable_files or _hits(joined_files, _EXECUTABLE_EXTS):
            row["severity"] = "high"
        elif _SEVERITY_RANK[row["severity"]] < _SEVERITY_RANK["medium"]:
            row["severity"] = "medium"

    desc_text = " ".join([rec["display_name"], rec["description"]])
    desc_hits = _hits(desc_text, _NOTIFY_HIGH_TOKENS)
    if desc_hits:
        issues.append("suspicious_description")
        reasons.append("BITS 任务名称/描述含可疑命令或下载特征：" + ", ".join(desc_hits[:5]))
        if _SEVERITY_RANK[row["severity"]] < _SEVERITY_RANK["medium"]:
            row["severity"] = "medium"

    if _is_system_update_job(rec) and not issues:
        row["severity"] = "none"

    if row["severity"] != "none":
        row["risk"] = row["severity"]
        row["score"] = _SCORES.get(row["severity"], 0)
        if len(set(issues)) > 1:
            row["score"] = min(98, row["score"] + 6)
        row["risky"] = True
    row["risk_reason"] = "；".join(reasons)
    return row


def parse_bits_enumerator_output(text: str) -> list[dict[str, Any]]:
    """解析 PowerShell 只读枚举脚本输出的 JSON。"""
    raw = str(text or "").strip().lstrip("\ufeff")
    if not raw:
        raise ValueError("BITS 查询输出为空")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        # 某些 PowerShell 版本可能输出多行；只取最后一个完整 JSON 对象行
        for line in reversed(raw.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                data = json.loads(line)
                break
        else:
            raise
    if isinstance(data, list):
        jobs = data
        notes: list[Any] = []
    elif isinstance(data, dict):
        jobs = _as_list(data.get("jobs"))
        notes = _as_list(data.get("notes"))
    else:
        raise ValueError("BITS 查询输出格式无法识别")
    records: list[dict[str, Any]] = []
    for item in jobs:
        if isinstance(item, dict):
            rec = normalize_bits_record(item)
            records.append(rec)
    if notes:
        # 额外提示不进入记录，由 audit 的 notes 参数处理；这里保持返回记录列表
        pass
    return records


def _run_bits_powershell(timeout: int = 30) -> str:
    exe = shutil.which("powershell.exe") or shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        raise RuntimeError("未找到 PowerShell，无法只读查询 BITS 任务")
    encoded = base64.b64encode(_PS_SCRIPT.encode("utf-16le")).decode("ascii")
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    proc = subprocess.run(
        [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-EncodedCommand", encoded],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, **kwargs,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "PowerShell 查询失败").strip()[:300])
    output = (proc.stdout or "").strip()
    if not output:
        raise RuntimeError((proc.stderr or "PowerShell 未返回 BITS 结果").strip()[:300])
    return output


def enumerate_bits_jobs(*, timeout: int = 30) -> list[dict[str, Any]]:
    """只读查询当前用户 BITS 任务（管理员时含全局任务）；不修改/不执行任务。"""
    if os.name != "nt":
        raise RuntimeError("仅 Windows 支持 BITS 任务巡检；离线分析请传入 records")
    return parse_bits_enumerator_output(_run_bits_powershell(timeout=timeout))


def audit_bits_jobs(records: list[dict[str, Any]] | None = None, *,
                    limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 BITS 后台传输任务；可传入 records 离线分析。"""
    notes: list[str] = []
    if records is None:
        try:
            raw_output = _run_bits_powershell() if os.name == "nt" else ""
            if os.name != "nt":
                raise RuntimeError("仅 Windows 支持 BITS 任务巡检；离线分析请传入 records")
            data = json.loads(raw_output.strip().lstrip("\ufeff")) if raw_output else {}
            if isinstance(data, dict):
                notes = [str(x) for x in _as_list(data.get("notes")) if str(x).strip()]
                raw_jobs = _as_list(data.get("jobs"))
            elif isinstance(data, list):
                raw_jobs = data
            else:
                raise ValueError("BITS 查询输出格式无法识别")
            records = [normalize_bits_record(item) for item in raw_jobs if isinstance(item, dict)]
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False, "error": f"{type(exc).__name__}: {exc}",
                "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                "clean_count": 0, "by_severity": {}, "notes": [],
            }
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    normalized = [record for record in (records or []) if isinstance(record, dict)]
    analyzed = [analyze_bits_job(record) for record in normalized]
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (
        -_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
        row["name"].lower(), row["job_id"],
    ))
    scope_counts: dict[str, int] = {}
    for row in analyzed:
        key = str(row.get("scope") or "unknown")
        scope_counts[key] = scope_counts.get(key, 0) + 1
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "by_severity": by_severity,
        "scope_counts": scope_counts,
        "notes": notes,
        "note": "只读查询 BITS 后台传输任务（当前用户；管理员时包含全部用户），"
                "不创建/修改/完成/取消任务、不执行 NotifyCmdLine；"
                "无通知命令且无脚本/可执行载荷的已知系统更新任务视为正常。",
    }
