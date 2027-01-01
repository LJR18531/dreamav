"""SMB 共享与局域网暴露只读巡检（新防护项目）。

只读检查本机 SMB 共享与 SMB 安全参数，不创建/修改/删除共享、不修改注册表、
不连接任何网络共享、不发送 SMB/网络探测请求：
- 通过系统自带 ``Get-SmbShare`` / ``Get-SmbShareAccess`` 只读枚举共享名称、路径、
  是否内置管理共享与共享级 ACL；
- 共享风险：直接暴露磁盘根目录、Windows 系统目录、用户配置根目录（如 ``C:\\Users``）
  为 high；共享位于具体用户配置目录 medium；匿名/Guest 允许访问 high（只读 medium）；
  ``Everyone`` 允许完全控制/更改 medium、只读 low；路径为空/记录损坏 invalid；
- 安全参数（只读注册表）：
  - 服务端 ``RequireSecuritySignature`` 未启用 medium、``EnableSecuritySignature`` 关闭 low；
    ``RestrictNullSessAccess=0`` high、非空 ``NullSessionPipes`` medium、非空 ``NullSessionShares`` high；
  - 客户端 ``AllowInsecureGuestAuth=1`` medium、``RequireSecuritySignature`` 未启用 medium、
    ``EnablePlainTextPassword=1`` high、``EnableSecuritySignature=0`` low；
  - 组策略 ``AllowInsecureGuestAuth=1`` medium；
  - LSA ``LimitBlankPasswordUse=0`` high、``LmCompatibilityLevel<3`` medium、
    ``NoLmHash=0`` medium、``RestrictAnonymousSAM=0`` medium。
本模块只读注册表与 SMB 共享配置，不修改任何共享、ACL、注册表或网络设置。
"""
from __future__ import annotations

import base64
import json
import ntpath
import os
import re
import shutil
import subprocess
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "smb_share": "SMB 共享",
    "smb_setting": "SMB 安全设置",
}
SERVER_PARAMS_KEY = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
WORKSTATION_PARAMS_KEY = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
POLICY_WORKSTATION_KEY = r"SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"
LSA_KEY = r"SYSTEM\CurrentControlSet\Control\Lsa"
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}
_ADMIN_SHARES = {"ADMIN$", "IPC$", "PRINT$"}
_PS_SCRIPT = r"""
try {
  [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
  $shares = @(Get-SmbShare -ErrorAction Stop)
  $out = @()
  foreach ($s in $shares) {
    $acl = @()
    $err = ''
    try {
      $acl = @(Get-SmbShareAccess -Name $s.Name -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
          Account = [string]$_.AccountName
          Type = [string]$_.AccessControlType
          Right = [string]$_.AccessRight
        }
      })
    } catch { $err = [string]$_.Exception.Message }
    $out += [pscustomobject]@{
      Name = [string]$s.Name
      Path = [string]$s.Path
      Description = [string]$s.Description
      Special = [bool]$s.Special
      EncryptData = [bool]$s.EncryptData
      FolderEnumerationMode = [string]$s.FolderEnumerationMode
      Acl = @($acl)
      AclError = $err
    }
  }
  [pscustomobject]@{ ok = $true; shares = @($out) } | ConvertTo-Json -Depth 6 -Compress
} catch {
  [pscustomobject]@{ ok = $false; error = [string]$_.Exception.Message } | ConvertTo-Json -Depth 3 -Compress
}
"""


def _base_row(kind: str, name: str, location: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind or "未知类型"),
        "name": name,
        "location": location,
        "target": "",
        "value": "",
        "issues": [],
        "reasons": [],
        "risk_reason": "",
        "severity": "none",
        "risk": "none",
        "score": 0,
        "invalid": False,
        "risky": False,
    }


def _finish(row: dict[str, Any]) -> dict[str, Any]:
    severity = row.get("severity") or "none"
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(row.get("issues") or [])) > 1:
        score = min(100, score + 5)
    row["risk"] = severity
    row["score"] = score
    row["invalid"] = severity == "invalid"
    row["risky"] = severity in ("critical", "high", "medium")
    row["risk_reason"] = "；".join(row.get("reasons") or [])
    return row


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return 1 if value else 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in re.split(r"[,\x00;]+", value) if item.strip()]
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            text = str(item or "").strip().strip("\x00")
            if text:
                out.append(text)
        return out
    text = str(value).strip()
    return [text] if text else []


def _norm_win_path(path: str) -> str:
    text = os.path.expandvars(str(path or "").strip().strip('"'))
    if not text:
        return ""
    if text.startswith(("\\\\", "//")) or "://" in text:
        return text
    try:
        return ntpath.normcase(ntpath.normpath(text))
    except (TypeError, ValueError):
        return text.lower()


def _system_root() -> str:
    return _norm_win_path(os.environ.get("SystemRoot") or r"C:\Windows")


def _users_root() -> str:
    profile = os.environ.get("USERPROFILE") or ""
    if profile:
        return _norm_win_path(ntpath.dirname(ntpath.normpath(os.path.expandvars(profile))))
    return _norm_win_path(r"C:\Users")


def _is_drive_root(path: str) -> bool:
    try:
        drive, rest = ntpath.splitdrive(path)
    except (TypeError, ValueError):
        return False
    return bool(drive) and rest in ("\\", "/", "")


def _path_under(path: str, root: str) -> bool:
    return bool(path and root) and (path == root or path.startswith(root + os.sep))


def _normalize_account(account: str) -> str:
    return " ".join(str(account or "").strip().lower().replace("/", "\\").split())


def _account_kind(account: str) -> str:
    acc = _normalize_account(account)
    if acc in ("everyone", "builtin\\everyone", "*"):
        return "everyone"
    if acc in ("guest", "builtin\\guest", "guest account") or acc.endswith("\\guest"):
        return "guest"
    if acc in ("anonymous logon", "nt authority\\anonymous logon", "anonymous") or acc.endswith("\\anonymous logon"):
        return "anonymous"
    return "other"


def _right_kind(right: str) -> str:
    text = str(right or "").strip().lower().replace(" ", "")
    if text in ("full", "fullcontrol", "2032127"):
        return "full"
    if text in ("change", "modify", "1245631"):
        return "change"
    if text in ("read", "readandexecute", "read&execute"):
        return "read"
    return text or "unknown"


def _acl_entries(record: dict[str, Any]) -> list[dict[str, str]]:
    raw = record.get("acl")
    rows: list[dict[str, str]] = []
    for item in _as_list(raw):
        if not isinstance(item, dict):
            continue
        account = str(item.get("account") or item.get("Account") or item.get("AccountName") or "").strip()
        if not account:
            continue
        access_type = str(item.get("access_type") or item.get("Type") or item.get("AccessControlType") or "Allow").strip()
        right = str(item.get("access_right") or item.get("Right") or item.get("AccessRight") or "").strip()
        rows.append({"account": account, "access_type": access_type, "access_right": right})
    return rows


def analyze_smb_share(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 SMB 共享记录；可离线传入 acl/path/special。"""
    if not isinstance(record, dict):
        raise TypeError("SMB 共享记录必须是字典")
    name = str(record.get("name") or "").strip()
    raw_path = str(record.get("path") or "").strip()
    description = str(record.get("description") or "").strip()
    special_raw = record.get("special")
    special = _truthy(special_raw) if special_raw is not None else name.upper() in _ADMIN_SHARES or name.endswith("$")
    row = _base_row("smb_share", name or "(未知共享)", f"Get-SmbShare -Name {name}" if name else "Get-SmbShare")
    row["share_name"] = name
    row["path"] = raw_path
    row["special"] = special
    acl = _acl_entries(record)
    row["acl"] = acl
    acl_error = str(record.get("acl_error") or "").strip()
    row["acl_error"] = acl_error
    if not name:
        row["severity"] = "invalid"
        row["issues"].append("empty_smb_share")
        row["reasons"].append("SMB 共享缺少名称（失效/损坏，不计入风险等级）")
        return _finish(row)
    acl_display = "；".join(f"{entry['account']}:{entry['access_type']}:{entry['access_right']}" for entry in acl[:4])
    row["value"] = f"{raw_path or '（无路径）'}{(' · ' + acl_display) if acl_display else ''}"
    if not special and not raw_path:
        row["severity"] = "invalid"
        row["issues"].append("empty_share_path")
        row["reasons"].append(f"自定义共享 {name} 缺少本地路径（失效/损坏，不计入风险等级）")
        return _finish(row)
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    if not special and raw_path:
        norm = _norm_win_path(raw_path)
        remote = norm.startswith(("\\\\", "//")) or "://" in raw_path
        system_root = _system_root()
        users_root = _users_root()
        public_root = _norm_win_path(ntpath.join(users_root, "Public"))
        if remote:
            add("high", "share_remote_path",
                f"共享 {name} 的路径为 UNC/远程/URL：{raw_path}，配置异常且可能指向不可信位置")
        elif _is_drive_root(norm):
            add("high", "share_exposes_drive",
                f"共享 {name} 直接暴露整个磁盘根目录：{raw_path}；任何可访问该共享的用户都能浏览/读写整盘文件")
        elif _path_under(norm, system_root):
            add("high", "share_exposes_system",
                f"共享 {name} 暴露 Windows 系统目录：{raw_path}；可能泄露系统文件或被用于替换系统组件")
        elif _path_under(norm, users_root) and norm != public_root and not _path_under(norm, public_root):
            if norm == users_root:
                add("high", "share_exposes_user_profiles",
                    f"共享 {name} 直接暴露用户配置根目录：{raw_path}，包含所有用户的个人文件/浏览器配置/凭据缓存")
            else:
                add("medium", "share_exposes_user_profile",
                    f"共享 {name} 位于具体用户配置目录：{raw_path}，可能暴露个人文档与浏览器/凭据缓存，请确认共享必要性")
    for entry in acl:
        if not str(entry["access_type"]).strip().lower().startswith(("allow", "0")):
            continue
        kind = _account_kind(entry["account"])
        right = _right_kind(entry["access_right"])
        if kind in ("guest", "anonymous"):
            if right in ("full", "change"):
                add("high", "share_anonymous_write",
                    f"共享 {name} 允许来宾/匿名账户（{entry['account']}）以 {entry['access_right']} 访问，"
                    "未认证用户可读取或篡改共享内容")
            else:
                add("medium", "share_anonymous_read",
                    f"共享 {name} 允许来宾/匿名账户（{entry['account']}）访问（{entry['access_right']}），请确认是否必要")
        elif kind == "everyone":
            if right in ("full", "change"):
                add("medium", "share_everyone_write",
                    f"共享 {name} 对 Everyone 授予 {entry['access_right']} 权限；任何可访问本机的账户都能"
                    "读取/修改共享内容，建议改为仅授权指定账户并遵循最小权限")
            elif right == "read":
                add("low", "share_everyone_read",
                    f"共享 {name} 对 Everyone 授予只读权限（请确认共享内容不包含敏感信息）")
    if acl_error and not special:
        add("low", "share_acl_unavailable",
            f"共享 {name} 的共享级 ACL 读取失败（可能权限不足），无法确认是否存在过宽授权：{acl_error[:120]}")
    if special:
        if not reasons:
            reasons.append(f"内置管理共享 {name}（系统默认共享，仅管理员使用）")
    elif not reasons:
        reasons.append(f"自定义共享未发现路径暴露或匿名/Everyone 授权问题：{raw_path}")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    return _finish(row)


def analyze_smb_setting(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 SMB/相关安全设置记录（离线可用）。"""
    if not isinstance(record, dict):
        raise TypeError("SMB 设置记录必须是字典")
    scope = str(record.get("scope") or "").strip().lower()
    setting = str(record.get("setting") or record.get("name") or "").strip()
    location = str(record.get("location") or "").strip()
    raw = record.get("value")
    present = bool(record.get("value_present", raw is not None))
    scope_label = {"server": "SMB 服务端", "workstation": "SMB 客户端",
                   "policy": "SMB 组策略", "lsa": "LSA 认证"}.get(scope, scope or "SMB")
    display_name = f"{scope_label} · {setting}"
    row = _base_row("smb_setting", display_name, location)
    row.update({"scope": scope, "setting": setting, "raw_value": raw, "value_present": present})
    known = {
        ("server", "RequireSecuritySignature"),
        ("server", "EnableSecuritySignature"),
        ("server", "RestrictNullSessAccess"),
        ("server", "NullSessionPipes"),
        ("server", "NullSessionShares"),
        ("workstation", "AllowInsecureGuestAuth"),
        ("workstation", "RequireSecuritySignature"),
        ("workstation", "EnablePlainTextPassword"),
        ("workstation", "EnableSecuritySignature"),
        ("policy", "AllowInsecureGuestAuth"),
        ("lsa", "LimitBlankPasswordUse"),
        ("lsa", "LmCompatibilityLevel"),
        ("lsa", "NoLmHash"),
        ("lsa", "RestrictAnonymousSAM"),
    }
    if (scope, setting) not in known:
        row["severity"] = "invalid"
        row["issues"].append("unknown_smb_setting")
        row["reasons"].append("未知的 SMB/LSA 安全设置类型（失效/损坏，不计入风险等级）")
        return _finish(row)
    is_list = setting in ("NullSessionPipes", "NullSessionShares")
    val_int = None if is_list else _as_int(raw)
    if is_list:
        items = _string_list(raw)
        row["value"] = "，".join(items) if items else ("（未配置）" if not present else "（空）")
    else:
        row["value"] = str(raw) if present and raw is not None else "（未配置，使用系统默认值）"
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    if setting == "RequireSecuritySignature" and scope == "server":
        if val_int != 1:
            add("medium", "smb_signing_not_required",
                "SMB 服务端未强制数据包签名（RequireSecuritySignature≠1），"
                "易受 SMB 中继/中间人篡改；建议在域/企业环境启用 SMB 签名要求")
    elif setting == "EnableSecuritySignature" and scope == "server":
        if present and val_int == 0:
            add("low", "smb_signing_disabled",
                "SMB 服务端未启用签名（EnableSecuritySignature=0），建议开启以降低中继风险")
    elif setting == "RestrictNullSessAccess" and scope == "server":
        if present and val_int == 0:
            add("high", "smb_null_session_allowed",
                "SMB 服务端允许空会话访问（RestrictNullSessAccess=0），匿名用户可枚举共享/账户信息")
    elif setting == "NullSessionPipes" and scope == "server":
        items = _string_list(raw)
        if items:
            add("medium", "smb_null_session_pipes",
                f"SMB 空会话允许访问命名管道：{', '.join(items[:8])}；匿名用户可借此探测或调用系统服务")
    elif setting == "NullSessionShares" and scope == "server":
        items = _string_list(raw)
        if items:
            add("high", "smb_null_session_shares",
                f"SMB 配置了允许空会话访问的共享：{', '.join(items[:8])}；未认证用户可直接读取共享")
    elif setting == "AllowInsecureGuestAuth" and scope == "workstation":
        if present and val_int == 1:
            add("medium", "smb_insecure_guest_auth",
                "SMB 客户端允许不安全的来宾登录（AllowInsecureGuestAuth=1），"
                "可能被诱导访问恶意共享或遭遇认证降级；如无局域网共享需求建议关闭")
    elif setting == "RequireSecuritySignature" and scope == "workstation":
        if val_int != 1:
            add("medium", "smb_client_signing_not_required",
                "SMB 客户端未强制签名（RequireSecuritySignature≠1），连接不可信 SMB 服务器时易受中继攻击")
    elif setting == "EnablePlainTextPassword" and scope == "workstation":
        if present and val_int == 1:
            add("high", "smb_plaintext_password",
                "SMB 客户端允许明文密码（EnablePlainTextPassword=1），凭据可能被网络嗅探窃取")
    elif setting == "EnableSecuritySignature" and scope == "workstation":
        if present and val_int == 0:
            add("low", "smb_client_signing_disabled",
                "SMB 客户端未启用签名（EnableSecuritySignature=0），建议开启")
    elif setting == "AllowInsecureGuestAuth" and scope == "policy":
        if present and val_int == 1:
            add("medium", "smb_policy_insecure_guest",
                "组策略允许 SMB 客户端不安全来宾登录（AllowInsecureGuestAuth=1），请确认是否为网络共享所需")
    elif setting == "LimitBlankPasswordUse" and scope == "lsa":
        if present and val_int == 0:
            add("high", "smb_blank_password_network_logon",
                "LSA 允许空密码本地账户进行网络登录（LimitBlankPasswordUse=0），远程用户可无密码访问本机")
    elif setting == "LmCompatibilityLevel" and scope == "lsa":
        if present and val_int is not None and val_int < 3:
            add("medium", "smb_ntlm_v1_allowed",
                f"LmCompatibilityLevel={val_int}（<3）允许 NTLMv1/LM 认证，易被降级/中继；建议设为 3 或更高")
    elif setting == "NoLmHash" and scope == "lsa":
        if present and val_int == 0:
            add("medium", "smb_lm_hash_stored",
                "NoLmHash=0 允许存储 LM 哈希（弱哈希易被破解），建议设为 1 禁用")
    elif setting == "RestrictAnonymousSAM" and scope == "lsa":
        if present and val_int == 0:
            add("medium", "smb_anonymous_sam_enum",
                "RestrictAnonymousSAM=0 允许匿名用户枚举 SAM 账户，建议设为 1")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"SMB/LSA 安全设置正常或使用安全默认值：{scope_label}/{setting}")
    return _finish(row)


def analyze_smb_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("SMB 巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "smb_share":
        return analyze_smb_share(record)
    if kind == "smb_setting":
        return analyze_smb_setting(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的 SMB 巡检记录类型（失效/损坏，不计入风险等级）")
    return _finish(row)


def _access_read() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _enum_reg_values(root: Any, path: str) -> dict[str, Any]:
    values: dict[str, Any] = {}
    if winreg is None:
        return values
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                values[str(name)] = value
                index += 1
    except OSError:
        return values
    return values


def _enumerate_setting_records() -> list[dict[str, Any]]:
    if winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    server = _enum_reg_values(hklm, SERVER_PARAMS_KEY)
    workstation = _enum_reg_values(hklm, WORKSTATION_PARAMS_KEY)
    policy = _enum_reg_values(hklm, POLICY_WORKSTATION_KEY)
    lsa = _enum_reg_values(hklm, LSA_KEY)
    specs = (
        ("server", "RequireSecuritySignature", SERVER_PARAMS_KEY, server),
        ("server", "EnableSecuritySignature", SERVER_PARAMS_KEY, server),
        ("server", "RestrictNullSessAccess", SERVER_PARAMS_KEY, server),
        ("server", "NullSessionPipes", SERVER_PARAMS_KEY, server),
        ("server", "NullSessionShares", SERVER_PARAMS_KEY, server),
        ("workstation", "AllowInsecureGuestAuth", WORKSTATION_PARAMS_KEY, workstation),
        ("workstation", "RequireSecuritySignature", WORKSTATION_PARAMS_KEY, workstation),
        ("workstation", "EnablePlainTextPassword", WORKSTATION_PARAMS_KEY, workstation),
        ("workstation", "EnableSecuritySignature", WORKSTATION_PARAMS_KEY, workstation),
        ("policy", "AllowInsecureGuestAuth", POLICY_WORKSTATION_KEY, policy),
        ("lsa", "LimitBlankPasswordUse", LSA_KEY, lsa),
        ("lsa", "LmCompatibilityLevel", LSA_KEY, lsa),
        ("lsa", "NoLmHash", LSA_KEY, lsa),
        ("lsa", "RestrictAnonymousSAM", LSA_KEY, lsa),
    )
    records: list[dict[str, Any]] = []
    for scope, setting, key_path, values in specs:
        present = setting in values
        value = values.get(setting)
        if setting in ("NullSessionPipes", "NullSessionShares"):
            value = _string_list(value) if present else None
        records.append({
            "kind": "smb_setting", "scope": scope, "setting": setting,
            "location": f"HKLM\\{key_path}\\{setting}",
            "value": value, "value_present": present,
        })
    return records


def _run_smb_powershell(timeout: float = 20.0) -> str:
    exe = shutil.which("powershell") or shutil.which("powershell.exe")
    if not exe:
        candidate = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows",
                                 "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        exe = candidate if os.path.isfile(candidate) else ""
    if not exe:
        exe = shutil.which("pwsh") or ""
    if not exe:
        raise RuntimeError("未找到 Windows PowerShell/pwsh，无法只读查询 SMB 共享")
    encoded = base64.b64encode(_PS_SCRIPT.encode("utf-16-le")).decode("ascii")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", encoded],
            capture_output=True, timeout=timeout, creationflags=flags)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"调用 PowerShell 查询 SMB 共享失败：{type(exc).__name__}: {exc}") from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace")[:300] if proc.stderr else ""
        raise RuntimeError(f"PowerShell 查询 SMB 共享失败（退出码 {proc.returncode}）：{err}")
    raw = proc.stdout
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def parse_smb_enumerator_output(text: str) -> list[dict[str, Any]]:
    """解析 Get-SmbShare/Get-SmbShareAccess 枚举 JSON；异常抛出 RuntimeError。"""
    raw = str(text or "").strip()
    if not raw:
        raise RuntimeError("SMB 共享查询没有返回内容")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise RuntimeError(f"SMB 共享查询输出不是有效 JSON：{exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError("SMB 共享查询输出格式无效")
    if data.get("ok") is False:
        raise RuntimeError(str(data.get("error") or "SMB 共享查询返回失败"))
    records: list[dict[str, Any]] = []
    for item in _as_list(data.get("shares")):
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or item.get("name") or "").strip()
        path = str(item.get("Path") or item.get("path") or "").strip()
        description = str(item.get("Description") or item.get("description") or "").strip()
        acl_items: list[dict[str, str]] = []
        for acl in _as_list(item.get("Acl") if item.get("Acl") is not None else item.get("acl")):
            if not isinstance(acl, dict):
                continue
            account = str(acl.get("Account") or acl.get("account") or acl.get("AccountName") or "").strip()
            if not account:
                continue
            acl_items.append({
                "account": account,
                "access_type": str(acl.get("Type") or acl.get("type") or acl.get("AccessControlType") or "Allow").strip(),
                "access_right": str(acl.get("Right") or acl.get("right") or acl.get("AccessRight") or "").strip(),
            })
        records.append({
            "kind": "smb_share",
            "name": name,
            "path": path,
            "description": description,
            "special": _truthy(item.get("Special") if item.get("Special") is not None else item.get("special")),
            "encrypt_data": _truthy(item.get("EncryptData") if item.get("EncryptData") is not None else item.get("encrypt_data")),
            "folder_enumeration_mode": str(item.get("FolderEnumerationMode") or item.get("folder_enumeration_mode") or ""),
            "acl": acl_items,
            "acl_error": str(item.get("AclError") or item.get("acl_error") or ""),
        })
    return records


def enumerate_smb_settings() -> list[dict[str, Any]]:
    """只读枚举 SMB 安全设置与共享（PowerShell 只读 Get-SmbShare*）；不修改系统。"""
    if os.name != "nt" or winreg is None:
        return []
    records = _enumerate_setting_records()
    records.extend(parse_smb_enumerator_output(_run_smb_powershell()))
    return records


def audit_smb_settings(records: list[dict[str, Any]] | None = None, *,
                       limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 SMB 共享暴露与 SMB/LSA 安全设置；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持 SMB 共享巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_smb_settings()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    analyzed: list[dict[str, Any]] = []
    for record in records or []:
        if not isinstance(record, dict):
            continue
        try:
            analyzed.append(analyze_smb_record(record))
        except Exception:  # noqa: BLE001
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower()))
    share_rows = [row for row in analyzed if row["kind"] == "smb_share"]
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
        "share_count": len(share_rows),
        "custom_share_count": sum(1 for row in share_rows if not row.get("special")),
        "special_share_count": sum(1 for row in share_rows if row.get("special")),
        "setting_count": sum(1 for row in analyzed if row["kind"] == "smb_setting"),
        "note": "只读检查本机 SMB 共享路径/ACL 与 SMB 服务端/客户端/LSA 安全参数；"
                "不修改共享、ACL、注册表或网络设置，不连接远端共享、不发送网络探测请求。",
    }
