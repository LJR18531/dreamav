"""本地用户账户与管理员组安全体检（原创只读小工具）。

通过系统自带的 Windows PowerShell 只读查询本地用户（Get-LocalUser）与内置
Administrators 本地组（按 SID ``S-1-5-32-544`` 定位，避免系统语言不同导致组名差异）：
- 内置 Administrator（SID 以 ``-500`` 结尾）是否被启用；
- 内置 Guest（SID 以 ``-501`` 结尾）是否被启用；
- 已启用普通本地账户是否存在 ``PasswordRequired=False``（未要求密码，可能允许空密码）；
- 展示启用账户数、管理员组成员与账户基本信息。

本模块**只读**：不读取密码哈希/明文、不修改账户口令或启用状态、不修改组策略、
不导出账户数据库；``snapshot`` 与 ``collector`` 可注入，便于离线测试。
低误报约束：禁用账户、系统默认禁用账户（DefaultAccount/WDAGUtilityAccount 等）不告警；
保留内置 Administrator/Guest 的独立规则并避免与“未要求密码”重复刷屏。
"""
from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Callable

from .. import rust_core

_MAX_USERS = 200
_MAX_ANALYZE_USERS = 5000
_MAX_ADMINS = 100
_MAX_TEXT = 240
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}
_SYSTEM_ACCOUNT_NAMES = {"defaultaccount", "wdagutilityaccount", "system", "localservice", "networkservice"}


def _clean_text(value: Any, limit: int = _MAX_TEXT) -> str:
    if value is None:
        return ""
    return "".join(ch for ch in str(value) if ch >= " " or ch in "\t").strip()[:limit]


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


def _to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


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


_ACCOUNT_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
try { try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {} } catch {}
$warnings = @()
$users = @()
try {
  $rawUsers = @(Get-LocalUser -ErrorAction Stop)
  foreach ($u in $rawUsers) {
    $sid = ''
    try { if ($u.SID) { $sid = [string]$u.SID.Value } } catch {}
    $last = ''
    try { if ($u.LastLogon) { $last = [string]($u.LastLogon.ToString('o')) } } catch {}
    $users += [pscustomobject]@{
      name = [string]$u.Name
      enabled = [bool]$u.Enabled
      password_required = $(if ($null -eq $u.PasswordRequired) { $null } else { [bool]$u.PasswordRequired })
      password_changeable = $(if ($null -eq $u.PasswordChangeable) { $null } else { [bool]$u.PasswordChangeable })
      sid = $sid
      description = [string]$u.Description
      last_logon = $last
    }
  }
} catch { $warnings += ('枚举本地用户失败: ' + [string]$_.Exception.Message) }
$admins = @()
try {
  $group = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
  $members = @(Get-LocalGroupMember -Group $group -ErrorAction Stop)
  foreach ($m in $members) {
    $msid = ''
    try { if ($m.SID) { $msid = [string]$m.SID.Value } } catch {}
    $admins += [pscustomobject]@{
      name = [string]$m.Name
      object_class = [string]$m.ObjectClass
      principal_source = [string]$m.PrincipalSource
      sid = $msid
    }
  }
} catch { $warnings += ('枚举管理员组失败: ' + [string]$_.Exception.Message) }
$ok = ($users.Count -gt 0) -or ($admins.Count -gt 0)
if (-not $ok -and $warnings.Count -eq 0) { $warnings += '未读取到本地账户信息' }
[pscustomobject]@{ ok = $ok; users = $users; admin_members = $admins; warnings = $warnings } | ConvertTo-Json -Depth 5 -Compress
""".strip()


def _collect_accounts(timeout: float = 25.0) -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "本地账户体检仅支持 Windows"}
    cmd = [_powershell_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
           "-Command", _ACCOUNT_SCRIPT]
    kwargs: dict[str, Any] = dict(capture_output=True, timeout=float(timeout), check=False,
                                  stdin=subprocess.DEVNULL)
    kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(cmd, **kwargs)  # noqa: S603 - fixed read-only local query
    stdout = _decode_output(proc.stdout).strip()
    stderr = _decode_output(proc.stderr).strip()
    if int(proc.returncode) != 0:
        return {"ok": False, "error": f"读取本地账户失败（退出码 {proc.returncode}）：{(stderr or stdout)[:300]}"}
    payload = _parse_json_output(stdout)
    if not isinstance(payload, dict):
        return {"ok": False, "error": "读取本地账户返回格式无效"}
    return payload


def _add_finding(findings: list[dict[str, Any]], severity: str, code: str,
                 title: str, detail: str, advice: str = "", account: str = "") -> None:
    findings.append({
        "severity": severity,
        "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code,
        "title": title,
        "detail": detail,
        "advice": advice,
        "account": account,
    })


def _base_result() -> dict[str, Any]:
    return {
        "ok": False,
        "error": "",
        "status": "ok",
        "users": [],
        "user_count": 0,
        "truncated": False,
        "enabled_count": 0,
        "admin_members": [],
        "admin_count": 0,
        "findings": [],
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
        "finding_count": 0,
        "warnings": [],
        "note": "",
    }


def _normalize_user(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    name = _clean_text(raw.get("name") or raw.get("Name"), 120)
    sid = _clean_text(raw.get("sid") or raw.get("SID") or raw.get("sID"), 120)
    if not name and not sid:
        return None
    enabled = _to_bool(raw.get("enabled", raw.get("Enabled")))
    password_required = _to_bool(raw.get("password_required", raw.get("PasswordRequired")))
    password_changeable = _to_bool(raw.get("password_changeable", raw.get("PasswordChangeable")))
    last_logon_raw = raw.get("last_logon", raw.get("LastLogon"))
    last_logon = ""
    if isinstance(last_logon_raw, str):
        last_logon = _clean_text(last_logon_raw, 60)
    elif last_logon_raw is not None:
        last_logon = _clean_text(last_logon_raw, 60)
    return {
        "name": name or sid,
        "sid": sid,
        "enabled": enabled,
        "password_required": password_required,
        "password_changeable": password_changeable,
        "description": _clean_text(raw.get("description", raw.get("Description")), 200),
        "last_logon": last_logon,
        # 有 SID 时只信 SID，避免普通账户取名为 administrator/guest 被误当成内置账户。
        "builtin_administrator": (sid.endswith("-500") if sid else name.casefold() == "administrator"),
        "builtin_guest": (sid.endswith("-501") if sid else name.casefold() == "guest"),
        "system_account": name.casefold() in _SYSTEM_ACCOUNT_NAMES,
    }


def _normalize_admin(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    name = _clean_text(raw.get("name") or raw.get("Name"), 200)
    sid = _clean_text(raw.get("sid") or raw.get("SID"), 120)
    if not name and not sid:
        return None
    return {
        "name": name or sid,
        "sid": sid,
        "object_class": _clean_text(raw.get("object_class", raw.get("ObjectClass")), 60),
        "principal_source": _clean_text(raw.get("principal_source", raw.get("PrincipalSource")), 60),
    }


def analyze_local_accounts(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze injected/collected local account snapshot; never reads passwords."""
    if isinstance(snapshot, dict):
        rust_result = rust_core.tool_analyze("local_account", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    result = _base_result()
    if not isinstance(snapshot, dict):
        result["error"] = "本地账户体检快照格式无效"
        return result
    if snapshot.get("ok") is False:
        raw_warnings = snapshot.get("warnings")
        if isinstance(raw_warnings, str):
            raw_warnings = [raw_warnings]
        elif not isinstance(raw_warnings, list):
            raw_warnings = []
        fallback = "；".join(_clean_text(w, 200) for w in raw_warnings[:2] if _clean_text(w, 200))
        result["error"] = _clean_text(snapshot.get("error"), 400) or fallback or "无法读取本地账户信息"
        return result

    raw_warnings = snapshot.get("warnings")
    if isinstance(raw_warnings, str):
        raw_warnings = [raw_warnings]
    elif not isinstance(raw_warnings, list):
        raw_warnings = []
    warnings = [_clean_text(item, 300) for item in raw_warnings if _clean_text(item, 300)]
    raw_users = snapshot.get("users")
    if isinstance(raw_users, dict):
        raw_users = [raw_users]
    normalized_users: list[dict[str, Any]] = []
    seen: set[str] = set()
    total_enabled = 0
    for raw in raw_users if isinstance(raw_users, list) else []:
        row = _normalize_user(raw)
        if row is None:
            continue
        key = (row["sid"] or row["name"]).casefold()
        if key in seen:
            continue
        seen.add(key)
        if row["enabled"] is True:
            total_enabled += 1
        if len(normalized_users) < _MAX_ANALYZE_USERS:
            normalized_users.append(row)
    users = normalized_users[:_MAX_USERS]
    raw_admins = snapshot.get("admin_members")
    if isinstance(raw_admins, dict):
        raw_admins = [raw_admins]
    admins: list[dict[str, Any]] = []
    seen_admins: set[str] = set()
    for raw in raw_admins if isinstance(raw_admins, list) else []:
        row = _normalize_admin(raw)
        if row is None:
            continue
        key = (row["sid"] or row["name"]).casefold()
        if key in seen_admins:
            continue
        seen_admins.add(key)
        if len(admins) < _MAX_ADMINS:
            admins.append(row)

    findings: list[dict[str, Any]] = []
    for user in normalized_users:
        if user["enabled"] is not True:
            continue
        name = user["name"]
        sid_text = f"（SID {user['sid']}）" if user["sid"] else ""
        if user["builtin_administrator"]:
            _add_finding(
                findings, "medium", "builtin_administrator_enabled",
                f"内置 Administrator 账户已启用：{name}",
                f"内置管理员账户{name}{sid_text}处于启用状态；默认 Windows 通常禁用该账户以降低口令爆破与横向移动风险。",
                "如无必须使用内置 Administrator 的场景，建议禁用该账户并确认现有管理员账户使用强密码。",
                account=name,
            )
            continue
        if user["builtin_guest"]:
            _add_finding(
                findings, "medium", "guest_account_enabled",
                f"内置 Guest 来宾账户已启用：{name}",
                f"内置来宾账户{name}{sid_text}处于启用状态，可能允许无密码或来宾身份访问本机共享/资源；Windows 默认通常禁用。",
                "如无来宾访问需求，建议禁用 Guest 账户并检查共享、远程访问与安全策略。",
                account=name,
            )
            continue
        if user["system_account"]:
            continue
        if user["password_required"] is False:
            _add_finding(
                findings, "medium", "password_not_required",
                f"已启用账户未要求密码：{name}",
                f"本地账户{name}处于启用状态且 PasswordRequired=False，可能允许空密码登录；请确认该账户确实设置了密码（若为 Windows Hello/无密码登录，请确认仍符合组织安全策略）。",
                "为该账户设置强密码，或在确认无需该账户后将其禁用。",
                account=name,
            )

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    findings.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["code"], item["account"]))
    enabled_count = total_enabled
    result.update({
        "ok": True,
        "status": "warn" if counts["medium"] or counts["high"] else "ok",
        "users": users,
        "user_count": len(seen),
        "truncated": len(seen) > len(users),
        "enabled_count": enabled_count,
        "admin_members": admins,
        "admin_count": len(admins),
        "findings": findings,
        "marked_count": counts["high"] + counts["medium"] + counts["low"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "info_count": counts["info"],
        "finding_count": len(findings),
        "warnings": warnings,
        "note": "只读枚举本地用户与内置 Administrators 组；不读取密码哈希或明文、不修改账户或口令、不启用/禁用账户、不修改组策略。",
    })
    return result


def scan_local_accounts(*, snapshot: dict[str, Any] | None = None,
                        collector: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Run read-only local account audit."""
    if snapshot is None:
        try:
            snapshot = collector() if collector is not None else _collect_accounts()
        except Exception as exc:  # noqa: BLE001
            result = _base_result()
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
        if isinstance(snapshot, str):
            parsed = _parse_json_output(snapshot)
            snapshot = parsed if parsed is not None else snapshot
    if not isinstance(snapshot, dict):
        result = _base_result()
        result["error"] = "本地账户采集结果格式无效"
        return result
    return analyze_local_accounts(snapshot)


audit_local_accounts = scan_local_accounts
