"""登录阶段自动执行点只读巡检（新防护项目）。

只读检查以下「登录/启动阶段自动执行」持久化位置，不修改注册表/文件、不执行任何命令、
不加载 DLL、不联网：
- Active Setup（``HKLM/HKCU\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components\\*\\StubPath``，
  枚举 64/32 位视图并按 GUID+StubPath 聚合）：HKLM 条目的目标位置/脚本宿主/参数风险评估；
  HKCU 条目可被非管理员写入并在登录时以当前用户权限执行，与 HKLM 不一致或 HKLM 无对应项时
  按来源分级（用户可写/暂存/远程/脚本宿主 critical~high，其余 medium）；
- 屏幕保护程序（``HKCU\\Control Panel\\Desktop\\SCRNSAVE.EXE`` 与
  ``HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop\\SCRNSAVE.EXE``）：
  暂存目录 critical，用户可写/远程/脚本宿主/编码命令 high，非 .scr 目标 medium，缺失失效；
- 组策略登录/启动脚本（``GroupPolicy\\{Machine,User}\\Scripts\\{Startup,Shutdown,Logon,Logoff}``
  与 ``GroupPolicyUsers\\*\\User\\Scripts\\{Logon,Logoff}``）：解析 ``scripts.ini`` /
  ``psscripts.ini`` 引用的脚本路径与参数（远程/暂存/用户可写/编码参数/缺失引用），并扫描目录内
  脚本文件（.ps1 复用 PowerShell 高置信指标；.bat/.cmd/.vbs/.js/.wsf/.hta 使用高置信指标：
  编码 PowerShell、mshta 远程、下载执行、Defender 篡改、阴影副本/恢复删除、持久化命令、账户创建）。

低误报约束：
- 系统/Program Files 目录内的正常 Active Setup 入口（Chrome/Edge 安装器、ie4uinit、rundll32
  加载 System32 DLL 等）判为正常；仅对用户可写/暂存/远程/脚本宿主/编码命令等处置信；
- 普通目录内程序、ProgramData 目标只给 low 供核实；
- 组策略脚本只报告命中的高置信指标与行号摘要，不回显脚本内容（可能包含凭据/令牌）；
- 目标缺失且无其他风险标记的记录列为 invalid（失效/残留，不计入风险）。
"""
from __future__ import annotations

import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

from . import ps_guard

KIND_LABELS = {
    "active_setup": "Active Setup 入口",
    "screensaver": "屏幕保护程序",
    "gpo_script": "组策略脚本文件",
    "gpo_script_ref": "组策略脚本引用",
}
ACTIVE_SETUP_KEY = r"SOFTWARE\Microsoft\Active Setup\Installed Components"
SCREENSAVER_KEY = r"Control Panel\Desktop"
SCREENSAVER_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop"
MAX_GPO_SCRIPT_BYTES = 256 * 1024
MAX_GPO_INI_BYTES = 64 * 1024
MAX_GPO_DIRS = 64
MAX_GPO_FILES = 200

_SCRIPT_EXTS = (".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".bat", ".cmd", ".pif")
_GPO_SCAN_EXTS = _SCRIPT_EXTS + (".exe",)
_SCRIPT_HOSTS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "wscript.exe", "wscript",
    "cscript.exe", "cscript", "mshta.exe", "mshta", "rundll32.exe", "rundll32",
    "regsvr32.exe", "regsvr32", "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "msiexec.exe", "msiexec",
}
_PROXY_HOSTS = {"rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32"}
_SHELL_HOSTS = {"cmd.exe", "cmd"}
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_COMMAND_EXT_RE = re.compile(
    r"(?i)^(.*?\.(?:exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|scr|pif|dll|ocx|cpl))(?=\s|,|$)")
_SCRIPT_ARG_RE = re.compile(
    r'(?i)(?:"([^"]+\.(?:vbs|vbe|js|jse|wsf|wsh|hta|ps1|bat|cmd))"|([^\s"]+\.(?:vbs|vbe|js|jse|wsf|wsh|hta|ps1|bat|cmd)))')
_MODULE_ARG_RE = re.compile(r"(?i)([^\s\",]+\.(?:dll|ocx|cpl))")
_REMOTE_RE = re.compile(r"(?i)(?:https?|ftp)://|\\\\[A-Za-z0-9_.$%-]+\\")
_ENCODED_RE = re.compile(
    r"(?i)(?:^|\s)-(?:enc|encodedcommand|e)\b|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b")
_HIDDEN_RE = re.compile(r"(?i)(?:^|\s)(?:-windowstyle\s+hidden|-w\s+hidden|hidden)\b")
_ENV_RESIDUE_RE = re.compile(r"%[^%\s]+%")
_INI_CMD_RE = re.compile(r"(?i)^\s*(\d+)\s*CmdLine\s*=\s*(.*?)\s*$")
_INI_PARAM_RE = re.compile(r"(?i)^\s*(\d+)\s*Parameters\s*=\s*(.*?)\s*$")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}

# 组策略脚本（.bat/.cmd/.vbs/.js/.wsf/.hta）高置信指标
_POWERSHELL_RE = re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b")
_MSHTA_REMOTE_RE = re.compile(r"(?i)\bmshta(?:\.exe)?\s+[\"']?(?:https?|ftp)://")
_XMLHTTP_RE = re.compile(
    r"(?i)downloadstring|downloadfile|urldownloadtofile|msxml2?\.(?:server)?xmlhttp|"
    r"winhttprequest|internetopen|invoke-webrequest|start-bitstransfer|"
    r"bitsadmin(?:\.exe)?\s+/transfer|certutil(?:\.exe)?[^\n]{0,80}-urlcache")
_URL_RE = re.compile(r"(?i)https?://|ftp://")
_DEFENDER_TAMPER_RE = re.compile(
    r"(?i)(?:\b(?:set|add)-mppreference\b[^\n]*(?:exclusion|disablerealtimemonitoring|"
    r"disablebehaviormonitoring|disableioavprotection|disableantispyware|disablescriptscanning))|"
    r"(?:sc(?:\.exe)?\s+(?:stop|config)\s+(?:windefend|wscsvc|sense)\b)|"
    r"(?:net(?:\.exe)?\s+stop\s+(?:windefend|wscsvc)\b)")
_RECOVERY_TAMPER_RE = re.compile(
    r"(?i)vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete|"
    r"bcdedit(?:\.exe)?\s+/set\s+\S+\s+recoveryenabled\s+no")
_PERSIST_CMD_RE = re.compile(
    r"(?i)reg(?:\.exe)?\s+add\s+\S*\\?(?:CurrentVersion\\(?:Run|RunOnce|Winlogon|Explorer)|"
    r"Image File Execution Options|Active Setup)\b|"
    r"schtasks(?:\.exe)?\s+/create\b|sc(?:\.exe)?\s+create\b|"
    r"wmic(?:\.exe)?\s+[^\n]{0,40}call\s+create\b|register-scheduledtask\b|new-scheduledtask\b")
_USER_ADD_RE = re.compile(r"(?i)\bnet(?:\.exe)?\s+user\s+\S+\s+\S+\s+/add\b")
_ADMIN_GROUP_RE = re.compile(r"(?i)\bnet(?:\.exe)?\s+localgroup\s+administrators\b[^\n]*/add\b")
_AMSI_RE = re.compile(r"(?i)\bamsi(?:utils|initfailed|context|scanbuffer|\.dll)\b|amsi\s*bypass")
_CRED_DUMP_RE = re.compile(r"(?i)invoke-mimikatz|mimikatz|sekurlsa::|dumpcreds|comsvcs[^\n]{0,40}minidump")
_LONG_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{300,}={0,2}")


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


# ------------------------------------------------------------------ path helpers
def _norm_path(path: str) -> str:
    try:
        return os.path.normcase(os.path.abspath(os.path.expandvars(str(path).strip().strip('"'))))
    except (OSError, ValueError):
        return ""


def _under_root(target: str, root: str) -> bool:
    if not target or not root:
        return False
    clean = root.rstrip("\\/")
    return bool(clean) and (target == clean or target.startswith(clean + os.sep))


def _system_root() -> str:
    return os.environ.get("SystemRoot") or r"C:\Windows"


def _public_root() -> str:
    system_drive = os.environ.get("SystemDrive") or "C:"
    return os.environ.get("PUBLIC") or os.path.join(system_drive + os.sep, "Users", "Public")


def _roots_from_env(names: tuple[str, ...]) -> list[str]:
    result: list[str] = []
    for name in names:
        value = os.environ.get(name)
        if value:
            item = _norm_path(value)
            if item and item not in result:
                result.append(item)
    return result


def _staging_roots() -> list[str]:
    roots = _roots_from_env(("TEMP", "TMP"))
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        item = _norm_path(os.path.join(userprofile, "Downloads"))
        if item:
            roots.append(item)
    system_root = _system_root()
    for value in (os.path.join(system_root, "Temp"), _public_root()):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return roots


def _user_writable_roots() -> list[str]:
    roots = _roots_from_env(("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"))
    for sub in ("Downloads", "Desktop", "Documents"):
        userprofile = os.environ.get("USERPROFILE")
        if userprofile:
            item = _norm_path(os.path.join(userprofile, sub))
            if item:
                roots.append(item)
    return roots


def _program_files_roots() -> list[str]:
    return _roots_from_env(("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"))


def _program_data_roots() -> list[str]:
    roots = _roots_from_env(("ProgramData", "ALLUSERSPROFILE"))
    if not roots:
        drive = os.environ.get("SystemDrive") or "C:"
        roots.append(_norm_path(os.path.join(drive + os.sep, "ProgramData")))
    return roots


def _is_staging_path(path: str) -> bool:
    target = _norm_path(path)
    return bool(target) and any(_under_root(target, root) for root in _staging_roots())


def _is_user_writable_path(path: str) -> bool:
    target = _norm_path(path)
    return bool(target) and any(_under_root(target, root) for root in _user_writable_roots())


def classify_location(path: str, *, remote: bool = False, unqualified: bool = False) -> str:
    """返回目标位置分类：remote/staging/user_writable/system/program_files/program_data/other/unqualified。"""
    if remote:
        return "remote"
    if unqualified:
        return "unqualified"
    target = _norm_path(path)
    if not target:
        return ""
    for root in _staging_roots():
        if _under_root(target, root):
            return "staging"
    for root in _user_writable_roots():
        if _under_root(target, root):
            return "user_writable"
    if _under_root(target, _norm_path(_system_root())):
        return "system"
    for root in _program_files_roots():
        if _under_root(target, root):
            return "program_files"
    for root in _program_data_roots():
        if _under_root(target, root):
            return "program_data"
    return "other"


# ------------------------------------------------------------------ command helpers
def _split_command(command: str) -> tuple[str, str]:
    raw = str(command or "").strip()
    if not raw:
        return "", ""
    if raw.startswith('"'):
        end = raw.find('"', 1)
        if end > 0:
            return raw[1:end].strip(), raw[end + 1:].strip()
        return raw.strip('"').strip(), ""
    match = _COMMAND_EXT_RE.match(raw)
    if match:
        return match.group(1).strip(), raw[match.end():].strip()
    parts = raw.split(None, 1)
    return parts[0].strip().strip('"'), (parts[1].strip() if len(parts) > 1 else "")


def _normalize_target(target: str) -> dict[str, Any]:
    original = str(target or "").strip().strip('"')
    text = original
    remote = False
    low = text.lower()
    if low.startswith("\\\\?\\unc\\"):
        remote = True
        text = "\\\\" + text[8:]
    elif text[:4].lower() in ("\\??\\", "\\\\?\\"):
        text = text[4:]
    system_root = _system_root()
    if text[:12].lower() == "\\systemroot\\":
        text = os.path.join(system_root, text[12:])
    text = os.path.expandvars(text)
    if text and not _DRIVE_RE.match(text) and not remote and text.lower().startswith(("system32\\", "syswow64\\")):
        text = os.path.join(system_root, text)
    if text.startswith("\\\\") or text.startswith("//"):
        remote = True
    has_drive = bool(_DRIVE_RE.match(text))
    has_sep = ("\\" in text) or ("/" in text)
    unqualified = bool(text) and not has_drive and not remote and not has_sep
    return {"original": original, "target": text, "remote_path": remote, "unqualified": unqualified}


def _looks_like_command(raw: str) -> bool:
    text = str(raw or "").strip().strip('"').strip()
    if not text:
        return False
    if _COMMAND_EXT_RE.match(text):
        return True
    if text.startswith("\\\\") or "\\" in text or re.match(r"^[A-Za-z]:[\\/]", text):
        return True
    if _ENV_RESIDUE_RE.search(text):
        return True
    return False


def _extract_script_args(arguments: str) -> list[str]:
    result: list[str] = []
    for quoted, bare in _SCRIPT_ARG_RE.findall(str(arguments or "")):
        item = (quoted or bare or "").strip().strip('"')
        if item:
            expanded = os.path.expandvars(item)
            if expanded not in result:
                result.append(expanded)
    return result


def _extract_module_arg(arguments: str) -> str:
    match = _MODULE_ARG_RE.search(str(arguments or ""))
    if not match:
        return ""
    return os.path.expandvars(match.group(1).strip().strip('"'))


def _canonical_command(value: str) -> str:
    text = os.path.expandvars(str(value or "").strip())
    return re.sub(r"\s+", " ", text).strip().strip('"').lower()


def _resolve_exists(record: dict[str, Any], target: str, remote: bool, unqualified: bool) -> bool | None:
    exists_raw = record.get("exists")
    if isinstance(exists_raw, bool):
        return exists_raw
    if target and not remote and not unqualified and not _ENV_RESIDUE_RE.search(target):
        try:
            return bool(os.path.isfile(target))
        except OSError:
            return False
    return None


# ------------------------------------------------------------------ Active Setup
def analyze_active_setup(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 Active Setup StubPath 记录（不访问注册表，可用 exists 覆盖）。"""
    if not isinstance(record, dict):
        raise TypeError("Active Setup 记录必须是字典")
    guid = str(record.get("guid") or record.get("name") or "").strip()
    stub = str(record.get("stub") or record.get("value") or "").strip()
    hive = str(record.get("hive") or "HKLM").strip().upper()
    if hive not in ("HKLM", "HKCU"):
        hive = "HKLM"
    location = str(record.get("location") or f"{hive}\\{ACTIVE_SETUP_KEY}\\{guid}\\StubPath")
    row = _base_row("active_setup", guid or "(缺少 GUID)", location)
    row.update({
        "hive": hive,
        "guid": guid,
        "stub_path": stub,
        "is_installed": record.get("is_installed"),
        "views": [str(view) for view in (record.get("views") or [])],
    })
    row["value"] = stub
    if not stub:
        row["severity"] = "invalid"
        row["issues"].append("empty_active_setup_stub")
        row["reasons"].append("Active Setup 条目缺少 StubPath（失效/损坏，不计入风险）")
        return _finish(row)
    target_raw, arguments = _split_command(stub)
    if not _looks_like_command(target_raw):
        row["reasons"].append(f"StubPath 为非路径占位值（系统内置占位，不构成启动风险）：{stub[:80]}")
        return _finish(row)
    target_info = _normalize_target(target_raw)
    target = target_info["target"]
    base = target.replace("/", "\\").rsplit("\\", 1)[-1].lower() if target else ""
    ext = os.path.splitext(base)[1].lower() if base else ""
    remote = bool(target_info["remote_path"] or _REMOTE_RE.search(arguments or "") or _REMOTE_RE.search(stub))
    unqualified = bool(target_info["unqualified"])
    row.update({"target": target, "arguments": arguments, "basename": base, "remote_path": remote})
    row["exists"] = _resolve_exists(record, target, remote, unqualified)

    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    loc = classify_location(target, remote=remote, unqualified=unqualified)
    row["location_class"] = loc
    if loc == "remote":
        add("high", "stub_remote_path",
            f"Active Setup StubPath 指向远程路径或 URL，可能在登录时加载远程载荷：{stub[:160]}")
    if loc == "staging":
        add("critical", "stub_staging_path",
            f"StubPath 目标位于临时/下载/公共可写目录，易被替换并随每次登录执行：{target}")
    elif loc == "user_writable":
        add("high", "stub_user_writable_path",
            f"StubPath 目标位于用户可写目录，登录时会以当前用户权限执行：{target}")

    script_args = _extract_script_args(arguments)
    arg_user_writable = any(_is_user_writable_path(arg) for arg in script_args)
    arg_remote = any(_REMOTE_RE.search(arg) for arg in script_args)
    encoded = bool(_ENCODED_RE.search(arguments or "") or _ENCODED_RE.search(stub or ""))
    hidden = bool(_HIDDEN_RE.search(arguments or ""))
    is_host = base in _SCRIPT_HOSTS
    is_shell = base in _SHELL_HOSTS and bool(re.search(r"(?i)(?:^|\s)/c\b", arguments or ""))
    row["script_host"] = base if (is_host or is_shell) else ""

    if ext in _SCRIPT_EXTS:
        level = "high" if loc in ("staging", "user_writable") else "medium"
        add(level, "stub_script_file",
            f"StubPath 直接运行脚本文件（{ext}），登录阶段执行脚本可被用于持久化/绕过防护：{target}")

    if is_host or is_shell:
        if encoded:
            add("critical", "stub_suspicious_encoded_command",
                f"StubPath 通过脚本宿主/命令解释器执行编码或下载执行命令：{stub[:160]}")
        elif remote or arg_remote:
            add("critical" if is_host else "high", "stub_remote_command",
                f"StubPath 通过脚本宿主/命令解释器执行远程内容：{stub[:160]}")
        elif hidden or arg_user_writable or loc in ("staging", "user_writable"):
            add("high", "stub_suspicious_script_host",
                f"StubPath 通过脚本宿主/命令解释器运行隐藏命令或用户可写脚本：{stub[:160]}")
        elif base in _PROXY_HOSTS:
            module = _extract_module_arg(arguments)
            if not module:
                add("medium", "stub_script_host",
                    f"StubPath 通过 {base} 执行未限定模块，请确认来源：{stub[:160]}")
            else:
                mod_info = _normalize_target(module)
                mod_target = mod_info["target"]
                mod_loc = classify_location(mod_target, remote=bool(mod_info["remote_path"]),
                                            unqualified=bool(mod_info["unqualified"]))
                if mod_loc == "remote":
                    add("critical", "stub_remote_command",
                        f"StubPath 通过 {base} 加载远程模块：{stub[:160]}")
                elif mod_loc == "staging":
                    add("critical", "stub_staging_path",
                        f"StubPath 通过 {base} 加载暂存/公共目录模块：{mod_target}")
                elif mod_loc == "user_writable":
                    add("high", "stub_user_writable_path",
                        f"StubPath 通过 {base} 加载用户可写目录模块：{mod_target}")
                elif mod_loc in ("other", "program_data"):
                    add("medium", "stub_proxy_exec",
                        f"StubPath 通过 {base} 加载非系统/非 Program Files 目录模块，请确认来源：{mod_target}")
                # 受信任目录（System32/Program Files）内的 mscories.dll 等按正常处理，不产生噪声
        else:
            add("medium", "stub_script_host",
                f"StubPath 使用脚本宿主/命令解释器，请确认脚本来源与必要性：{stub[:160]}")

    if unqualified and not (is_host or is_shell):
        add("low", "unqualified_stub_target",
            f"StubPath 使用未限定路径的命令（依赖 PATH/系统目录搜索）：{target}")
    if loc == "other":
        add("low", "nonstandard_stub_dir",
            f"StubPath 指向非系统/非 Program Files 目录，请确认来源：{target}")
    elif loc == "program_data":
        add("low", "programdata_stub_target",
            f"StubPath 指向 ProgramData 目录（普通用户可创建子目录），请确认来源：{target}")

    if row["exists"] is False:
        current = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
        if current in ("none", "low"):
            row["severity"] = "invalid"
            row["issues"] = issues + ["missing_stub_target"]
            row["reasons"] = [f"StubPath 目标文件不存在（失效/残留，不计入风险）：{target}"]
            return _finish(row)
        reasons.append(f"StubPath 目标文件当前不存在：{target}")

    if hive == "HKCU":
        hklm_stub = str(record.get("hklm_stub") or "").strip()
        same = bool(hklm_stub) and _canonical_command(hklm_stub) == _canonical_command(stub)
        row["hklm_stub"] = hklm_stub
        row["same_as_hklm"] = same
        if same:
            if not candidates:
                reasons.append("与 HKLM 的 Active Setup StubPath 一致（按用户副本，正常）")
        else:
            current = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
            if current in ("none", "low"):
                add("medium", "hkcu_active_setup_entry",
                    f"当前用户（HKCU）Active Setup StubPath {'与 HKLM 不同' if hklm_stub else '在 HKLM 无对应项'}，"
                    f"登录时以当前用户权限执行且非管理员即可写入，请核实来源：{stub[:160]}")
            else:
                reasons.append("HKCU Active Setup 覆盖/新增项（登录时以当前用户权限执行）")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        if loc in ("system", "program_files"):
            reasons.append(f"StubPath 位于系统/受信任程序目录（正常）：{target}")
        else:
            reasons.append(f"Active Setup StubPath 未发现风险（正常）：{stub[:120]}")
    return _finish(row)


# ------------------------------------------------------------------ screensaver
def analyze_screensaver(record: dict[str, Any]) -> dict[str, Any]:
    """分析屏幕保护程序配置记录（SCRNSAVE.EXE）。"""
    if not isinstance(record, dict):
        raise TypeError("屏幕保护程序记录必须是字典")
    raw = str(record.get("path") or record.get("value") or "").strip()
    hive = str(record.get("hive") or "HKCU").strip().upper()
    location = str(record.get("location") or f"{hive}\\{SCREENSAVER_KEY}\\SCRNSAVE.EXE")
    row = _base_row("screensaver", "屏幕保护程序 (SCRNSAVE.EXE)", location)
    row.update({
        "hive": hive,
        "screensaver_path": raw,
        "screensaver_active": record.get("active"),
        "screensaver_secure": record.get("is_secure"),
        "policy": bool(record.get("policy")),
    })
    row["value"] = raw
    if not raw:
        row["severity"] = "invalid"
        row["issues"].append("empty_screensaver_path")
        row["reasons"].append("SCRNSAVE.EXE 为空（失效/损坏，不计入风险）")
        return _finish(row)
    target_raw, arguments = _split_command(raw)
    if not _looks_like_command(target_raw):
        row["severity"] = "invalid"
        row["issues"].append("invalid_screensaver_path")
        row["reasons"].append(f"SCRNSAVE.EXE 不是有效命令/路径（失效/损坏，不计入风险）：{raw[:120]}")
        return _finish(row)
    target_info = _normalize_target(target_raw)
    target = target_info["target"]
    base = target.replace("/", "\\").rsplit("\\", 1)[-1].lower() if target else ""
    ext = os.path.splitext(base)[1].lower() if base else ""
    remote = bool(target_info["remote_path"] or _REMOTE_RE.search(arguments or "") or _REMOTE_RE.search(raw))
    unqualified = bool(target_info["unqualified"])
    row.update({"target": target, "arguments": arguments, "basename": base, "remote_path": remote})
    row["exists"] = _resolve_exists(record, target, remote, unqualified)

    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    loc = classify_location(target, remote=remote, unqualified=unqualified)
    row["location_class"] = loc
    if loc == "remote":
        add("high", "screensaver_remote_path",
            f"屏幕保护程序指向远程路径或 URL，空闲/锁屏时可能加载远程内容：{raw[:160]}")
    if loc == "staging":
        add("critical", "screensaver_staging_path",
            f"屏幕保护程序位于临时/下载/公共可写目录，易被替换并在空闲时执行：{target}")
    elif loc == "user_writable":
        add("high", "screensaver_user_writable",
            f"屏幕保护程序位于用户可写目录，普通用户可替换并在空闲/锁屏时执行：{target}")

    script_args = _extract_script_args(arguments)
    arg_user_writable = any(_is_user_writable_path(arg) for arg in script_args)
    arg_remote = any(_REMOTE_RE.search(arg) for arg in script_args)
    encoded = bool(_ENCODED_RE.search(arguments or "") or _ENCODED_RE.search(raw or ""))
    hidden = bool(_HIDDEN_RE.search(arguments or ""))
    is_host = base in _SCRIPT_HOSTS or base in _SHELL_HOSTS
    row["script_host"] = base if is_host else ""

    if is_host:
        if encoded:
            add("critical", "screensaver_suspicious_command",
                f"屏幕保护程序通过脚本宿主/命令解释器执行编码或下载执行命令：{raw[:160]}")
        elif remote or arg_remote:
            add("critical", "screensaver_remote_command",
                f"屏幕保护程序通过脚本宿主/命令解释器执行远程内容：{raw[:160]}")
        elif hidden or arg_user_writable:
            add("high", "screensaver_suspicious_command",
                f"屏幕保护程序通过脚本宿主/命令解释器运行隐藏命令或用户可写脚本：{raw[:160]}")
        else:
            add("medium", "screensaver_script_host",
                f"屏幕保护程序使用脚本宿主/命令解释器而非 .scr 文件，请确认来源：{raw[:160]}")
    elif ext in _SCRIPT_EXTS:
        level = "high" if loc in ("staging", "user_writable") else "medium"
        add(level, "screensaver_script_file",
            f"屏幕保护程序配置为脚本文件（{ext}），而非 .scr 可执行屏幕保护程序：{target}")
    elif ext != ".scr":
        level = "low" if loc in ("system", "program_files") else "medium"
        add(level, "screensaver_non_scr",
            f"SCRNSAVE.EXE 指向非 .scr 文件（{ext or '无扩展名'}），请确认来源：{target}")

    if unqualified and not is_host:
        add("low", "unqualified_screensaver",
            f"屏幕保护程序使用未限定路径的命令（依赖 PATH/系统目录搜索）：{target}")
    if loc == "other":
        add("low", "nonstandard_screensaver_dir",
            f"屏幕保护程序位于非系统/非 Program Files 目录，请确认来源：{target}")
    elif loc == "program_data":
        add("low", "programdata_screensaver",
            f"屏幕保护程序位于 ProgramData 目录（普通用户可创建子目录），请确认来源：{target}")

    if row["exists"] is False:
        current = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
        if current in ("none", "low"):
            row["severity"] = "invalid"
            row["issues"] = issues + ["missing_screensaver_target"]
            row["reasons"] = [f"SCRNSAVE.EXE 指向的文件不存在（失效/残留配置，不计入风险）：{target}"]
            return _finish(row)
        reasons.append(f"SCRNSAVE.EXE 指向的文件当前不存在：{target}")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        if row.get("policy"):
            reasons.append(f"组策略强制屏幕保护程序位于受信任目录（正常）：{target}")
        else:
            active = record.get("active")
            active_off = active is not None and str(active).strip() in ("0", "false", "False")
            suffix = "；当前未启用屏保（配置保留）" if active_off else ""
            reasons.append(f"屏幕保护程序位于受信任目录（正常）：{target}{suffix}")
    return _finish(row)


# ------------------------------------------------------------------ GPO scripts
def _strip_comment_markers(text: str) -> list[str]:
    lines: list[str] = []
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line:
            lines.append("")
            continue
        if line.startswith(("#", "'", "::")) or re.match(r"(?i)^rem(?:\s|$)", line):
            lines.append("")
            continue
        lines.append(line)
    return lines


def scan_cmd_script_text(text: str) -> dict[str, Any]:
    """扫描批处理/VBScript/JScript/HTA 文本的高置信度恶意指标；不返回原文。"""
    lines = _strip_comment_markers(text)
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()

    def hit(severity: str, issue: str, line_no: int) -> None:
        if issue not in seen:
            seen.add(issue)
            hits.append({"severity": severity, "issue": issue, "line": line_no})

    joined = "\n".join(lines)
    download_line = 0
    url_line = 0
    for index, line in enumerate(lines, 1):
        if not line:
            continue
        low = line.lower()
        if not download_line and _XMLHTTP_RE.search(line):
            download_line = index
        if not url_line and _URL_RE.search(line):
            url_line = index
        if _AMSI_RE.search(line):
            hit("critical", "gpo_script_amsi_bypass", index)
        if _DEFENDER_TAMPER_RE.search(line):
            hit("critical", "gpo_script_defender_tamper", index)
        if _CRED_DUMP_RE.search(line) or ("lsass" in low and any(
                token in low for token in ("minidump", "procdump", "comsvcs", "dumpbin"))):
            hit("critical", "gpo_script_credential_dump", index)
        if _MSHTA_REMOTE_RE.search(line):
            hit("critical", "gpo_script_mshta_remote", index)
        if _POWERSHELL_RE.search(line) and _ENCODED_RE.search(line):
            hit("high", "gpo_script_encoded_powershell", index)
        if _XMLHTTP_RE.search(line) and _URL_RE.search(line):
            hit("high", "gpo_script_download_activity", index)
        if _RECOVERY_TAMPER_RE.search(line):
            hit("high", "gpo_script_recovery_tamper", index)
        if _PERSIST_CMD_RE.search(line):
            hit("medium", "gpo_script_persistence_command", index)
        if _POWERSHELL_RE.search(line) and _HIDDEN_RE.search(line):
            hit("medium", "gpo_script_hidden_powershell", index)
    if download_line and url_line and "gpo_script_download_activity" not in seen:
        # 下载/网络对象与 URL 分处不同行（如 VBScript 先 CreateObject 再 Open URL）
        hit("high", "gpo_script_download_activity", download_line)
    if _USER_ADD_RE.search(joined) and _ADMIN_GROUP_RE.search(joined):
        hit("high", "gpo_script_account_creation", 0)
    blob_line = 0
    for index, line in enumerate(lines, 1):
        if _LONG_BLOB_RE.search(line):
            blob_line = index
            break
    if blob_line:
        hit("medium", "gpo_script_obfuscated_blob", blob_line)
    hits.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["line"], item["issue"]))
    severity = max((item["severity"] for item in hits), key=lambda level: _SEVERITY_RANK.get(level, 0),
                   default="none")
    return {"hits": hits, "severity": severity, "line_count": len(str(text or "").splitlines())}


_GPO_REASON_BY_ISSUE = {
    "gpo_script_amsi_bypass": "组策略脚本包含 AMSI 绕过相关标识",
    "gpo_script_defender_tamper": "组策略脚本修改 Defender 排除项/关闭保护或停止安全服务",
    "gpo_script_credential_dump": "组策略脚本包含 LSASS 转储或 Mimikatz 凭据窃取标识",
    "gpo_script_mshta_remote": "组策略脚本通过 mshta 执行远程 HTA 内容",
    "gpo_script_encoded_powershell": "组策略脚本通过 PowerShell 执行编码/下载执行命令",
    "gpo_script_download_activity": "组策略脚本从 HTTP(S) 下载脚本或可执行内容",
    "gpo_script_recovery_tamper": "组策略脚本删除卷影副本/备份或关闭系统恢复（勒索/反恢复特征）",
    "gpo_script_persistence_command": "组策略脚本写入自启动项/计划任务/服务（持久化命令）",
    "gpo_script_hidden_powershell": "组策略脚本以隐藏窗口运行 PowerShell",
    "gpo_script_account_creation": "组策略脚本创建账户并加入管理员组",
    "gpo_script_obfuscated_blob": "组策略脚本包含超长 Base64 编码块（300+ 字符）",
}
_ABSENCE_ISSUE_REASONS = {
    "ps_amsi_bypass_indicator": "组策略 PowerShell 脚本包含 AMSI 绕过相关标识",
    "ps_defender_tamper_indicator": "组策略 PowerShell 脚本修改 Defender 排除项或关闭实时保护",
    "ps_credential_dump_indicator": "组策略 PowerShell 脚本包含 LSASS 转储/Mimikatz 标识",
    "ps_download_execute_cradle": "组策略 PowerShell 脚本包含下载并执行载荷的调用链",
    "ps_profile_download_activity": "组策略 PowerShell 脚本从 HTTP(S) 下载脚本/可执行内容",
    "ps_encoded_command_indicator": "组策略 PowerShell 脚本使用 -EncodedCommand/Base64 解码执行",
    "ps_reflective_assembly_load": "组策略 PowerShell 脚本通过 [Reflection.Assembly]::Load 加载程序集",
    "ps_obfuscated_base64_blob": "组策略 PowerShell 脚本包含超长 Base64 编码块",
}


def _read_script_text(path: str, max_bytes: int) -> tuple[str, int, str]:
    """只读读取脚本文本，返回 (text, size, error_code)。"""
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        return "", 0, f"unreadable:{type(exc).__name__}"
    if size > max_bytes:
        return "", size, "oversized"
    try:
        with open(path, "rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError as exc:
        return "", size, f"unreadable:{type(exc).__name__}"
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace").lstrip("\ufeff")
    elif len(raw) >= 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":
        text = raw.decode("utf-16-le", errors="replace").lstrip("\ufeff")
    else:
        text = raw.decode("utf-8-sig", errors="replace")
    return text, size, ""


def analyze_gpo_script(record: dict[str, Any]) -> dict[str, Any]:
    """分析组策略脚本目录内的脚本文件（可传入 text 离线分析）。"""
    if not isinstance(record, dict):
        raise TypeError("组策略脚本记录必须是字典")
    path = str(record.get("path") or "").strip()
    scope = str(record.get("scope") or "Machine").strip()
    category = str(record.get("category") or "Startup").strip()
    basename = os.path.basename(path) if path else str(record.get("name") or "").strip()
    location = str(record.get("location") or path or f"GroupPolicy {scope} {category}")
    row = _base_row("gpo_script", f"{scope} {category} · {basename or '(未命名)'}", location)
    row.update({"scope": scope, "category": category, "script_path": path})
    row["target"] = path
    ext = os.path.splitext(basename)[1].lower() if basename else ""
    row["command_ext"] = ext
    if not basename:
        row["severity"] = "invalid"
        row["issues"].append("missing_gpo_script_name")
        row["reasons"].append("组策略脚本记录缺少文件名（失效/损坏，不计入风险）")
        return _finish(row)
    text_value: Any = record.get("text")
    size = 0
    if isinstance(text_value, str):
        text = text_value
        size = len(text.encode("utf-8", errors="replace"))
    else:
        if not path:
            row["severity"] = "invalid"
            row["issues"].append("missing_gpo_script_path")
            row["reasons"].append("组策略脚本记录缺少路径（失效/损坏，不计入风险）")
            return _finish(row)
        if not os.path.isfile(path):
            row["severity"] = "invalid"
            row["issues"].append("missing_gpo_script")
            row["reasons"].append(f"组策略脚本文件不存在：{path}（失效/损坏，不计入风险）")
            return _finish(row)
        text, size, error = _read_script_text(path, MAX_GPO_SCRIPT_BYTES)
        if error == "oversized":
            row["severity"] = "invalid"
            row["issues"].append("oversized_gpo_script")
            row["reasons"].append(f"组策略脚本超过 {MAX_GPO_SCRIPT_BYTES // 1024} KB 上限：{path}（失效/损坏，不计入风险）")
            return _finish(row)
        if error:
            row["severity"] = "invalid"
            row["issues"].append("unreadable_gpo_script")
            row["reasons"].append(f"组策略脚本读取失败：{path}（{error}；失效/损坏，不计入风险）")
            return _finish(row)
    row["size_bytes"] = size
    if ext == ".exe":
        row["severity"] = "low"
        row["issues"].append("gpo_executable_script")
        row["value"] = f"{size} 字节 · 可执行文件（不解析内容）"
        row["reasons"].append("组策略启动/登录目录中配置了可执行文件，请确认是否为管理员部署："
                              f"{path or basename}")
        return _finish(row)

    hits: list[dict[str, Any]] = []
    reasons: list[str] = []
    candidates: list[str] = []
    if ext == ".ps1":
        result = ps_guard.scan_profile_text(text)
        for item in result["hits"]:
            hits.append(dict(item))
            base_reason = _ABSENCE_ISSUE_REASONS.get(item["issue"], item["issue"])
            note = f"{base_reason}（第 {item['line']} 行）"
            if note not in reasons:
                reasons.append(note)
            candidates.append(item["severity"])
        line_count = result["line_count"]
    else:
        result = scan_cmd_script_text(text)
        for item in result["hits"]:
            hits.append(dict(item))
            base_reason = _GPO_REASON_BY_ISSUE.get(item["issue"], item["issue"])
            note = f"{base_reason}（第 {item['line']} 行）" if item.get("line") else base_reason
            if note not in reasons:
                reasons.append(note)
            candidates.append(item["severity"])
        line_count = result["line_count"]
    row["line_count"] = line_count
    row["hits"] = hits
    hit_names = ", ".join(item["issue"] for item in hits)
    row["value"] = (f"{size} 字节 · {line_count} 行"
                    + (f" · 命中指标：{hit_names}" if hit_names else " · 未命中高置信指标"))
    row["issues"] = []
    for item in hits:
        if item["issue"] not in row["issues"]:
            row["issues"].append(item["issue"])
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if row["severity"] == "none":
        row["reasons"].append(f"组策略{category}脚本未命中高置信恶意指标（正常，{line_count} 行）")
    return _finish(row)


def analyze_gpo_script_ref(record: dict[str, Any]) -> dict[str, Any]:
    """分析 scripts.ini/psscripts.ini 中引用的脚本路径与参数。"""
    if not isinstance(record, dict):
        raise TypeError("组策略脚本引用记录必须是字典")
    raw_path = str(record.get("path") or "").strip()
    parameters = str(record.get("parameters") or "").strip()
    directory = str(record.get("directory") or "").strip()
    scope = str(record.get("scope") or "Machine").strip()
    category = str(record.get("category") or "Startup").strip()
    location = str(record.get("location") or directory or f"GroupPolicy {scope} {category}")
    display = os.path.basename(raw_path.replace("\\", "/")) if raw_path else "(空引用)"
    row = _base_row("gpo_script_ref", f"{scope} {category} · {display}", location)
    row.update({"scope": scope, "category": category, "script_path": raw_path, "parameters": parameters})
    row["value"] = " ".join(part for part in (raw_path, parameters) if part)
    if not raw_path:
        row["severity"] = "invalid"
        row["issues"].append("empty_gpo_script_ref")
        row["reasons"].append("组策略脚本引用为空（失效/损坏，不计入风险）")
        return _finish(row)
    expanded = os.path.expandvars(raw_path)
    target = expanded
    is_url = bool(re.match(r"(?i)^[a-z][a-z0-9+.-]*://", expanded))
    if not is_url and not _DRIVE_RE.match(target) and not target.startswith(("\\\\", "//")):
        if directory:
            target = os.path.join(directory, expanded)
    target_info = _normalize_target(target)
    norm_target = target_info["target"]
    base = norm_target.replace("/", "\\").rsplit("\\", 1)[-1].lower() if norm_target else ""
    ext = os.path.splitext(base)[1].lower() if base else ""
    remote_unc = bool(str(raw_path).startswith("\\\\") or target_info["remote_path"])
    url = is_url
    remote = bool(remote_unc or url or _URL_RE.search(parameters or ""))
    unqualified = bool(target_info["unqualified"])
    row.update({"target": norm_target, "command_ext": ext, "remote_path": remote})
    row["exists"] = _resolve_exists(record, norm_target, remote_unc or url, unqualified)

    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    inside = bool(directory and norm_target and not url and not remote_unc
                  and _under_root(_norm_path(norm_target), _norm_path(directory)))
    if url:
        add("high", "gpo_ref_remote_url",
            f"组策略脚本引用指向 HTTP(S)/FTP 地址，登录/启动时可能加载远程内容：{raw_path[:160]}")
    elif remote_unc:
        add("medium", "gpo_ref_remote_unc",
            f"组策略脚本引用指向 UNC 共享路径（域 NETLOGON 登录脚本常见），请确认来源：{raw_path[:160]}")
    loc = "remote" if (url or remote_unc) else classify_location(norm_target, remote=False, unqualified=unqualified)
    row["location_class"] = loc
    if loc == "staging":
        add("critical", "gpo_ref_staging_path",
            f"组策略脚本引用指向临时/下载/公共可写目录，易被替换并在登录/启动时执行：{norm_target}")
    elif loc == "user_writable":
        add("high", "gpo_ref_user_writable",
            f"组策略脚本引用指向用户可写目录，普通用户可篡改并在登录/启动时执行：{norm_target}")
    if _ENCODED_RE.search(parameters or ""):
        add("high", "gpo_ref_encoded_parameters",
            f"组策略脚本引用参数包含编码/下载执行标识（-enc/-EncodedCommand/DownloadString/IEX 等）：{parameters[:120]}")
    elif _HIDDEN_RE.search(parameters or ""):
        add("medium", "gpo_ref_hidden_parameters",
            f"组策略脚本引用参数包含隐藏窗口标识：{parameters[:120]}")
    if inside:
        if row["exists"] is False and not candidates:
            row["severity"] = "low"
            row["issues"] = issues + ["missing_gpo_ref_target"]
            row["reasons"] = [f"组策略引用的脚本不存在（残留引用，请核实）：{norm_target}"]
            return _finish(row)
        if not candidates:
            reasons.append("脚本引用位于组策略脚本目录内（由目录文件扫描覆盖，正常）")
            row["issues"] = issues
            row["reasons"] = reasons
            return _finish(row)
    elif row["exists"] is False and not remote and not unqualified:
        current = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
        if current in ("none", "low"):
            row["severity"] = "low"
            row["issues"] = issues + ["missing_gpo_ref_target"]
            row["reasons"] = [f"组策略引用的脚本不存在（残留引用，请核实）：{norm_target}"]
            return _finish(row)
        reasons.append(f"组策略引用的脚本当前不存在：{norm_target}")
    elif loc in ("other", "program_data") and not candidates:
        add("low", "gpo_ref_nonstandard_dir",
            f"组策略脚本引用位于组策略目录之外（{loc}），请确认来源：{norm_target}")
    if loc in ("system", "program_files") and not candidates:
        add("low", "gpo_ref_outside_dir",
            f"组策略脚本引用位于组策略目录之外的系统/程序目录，请确认来源：{norm_target}")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not row["reasons"]:
        row["reasons"].append(f"组策略脚本引用未发现风险（正常）：{raw_path[:120]}")
    return _finish(row)


def analyze_logon_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("登录阶段自动执行巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "active_setup":
        return analyze_active_setup(record)
    if kind == "screensaver":
        return analyze_screensaver(record)
    if kind == "gpo_script":
        return analyze_gpo_script(record)
    if kind == "gpo_script_ref":
        return analyze_gpo_script_ref(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的登录阶段自动执行巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ enumeration
def _read_access(wow: int = 64) -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY if wow == 64 else winreg.KEY_WOW64_32KEY
    return access


def _query_value(root: Any, path: str, name: str, access: int | None = None) -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, access if access is not None else _read_access()) as key:
            value, _kind = winreg.QueryValueEx(key, name)
            return value
    except OSError:
        return None


def _enum_subkeys(root: Any, path: str, access: int | None = None) -> list[str]:
    if winreg is None:
        return []
    names: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, access if access is not None else _read_access()) as key:
            index = 0
            while True:
                try:
                    names.append(winreg.EnumKey(key, index))
                except OSError:
                    break
                index += 1
    except OSError:
        return []
    return names


def _enum_active_setup() -> list[dict[str, Any]]:
    if winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER
    records: list[dict[str, Any]] = []
    for hive_name, root in (("HKLM", hklm), ("HKCU", hkcu)):
        aggregated: dict[tuple[str, str], dict[str, Any]] = {}
        for wow in (64, 32):
            access = _read_access(wow)
            for sub in _enum_subkeys(root, ACTIVE_SETUP_KEY, access):
                sub_path = f"{ACTIVE_SETUP_KEY}\\{sub}"
                stub = _query_value(root, sub_path, "StubPath", access)
                if stub is None:
                    continue
                stub_text = str(stub).strip()
                if not stub_text:
                    continue
                guid = sub.strip()
                key = (guid.lower(), stub_text.lower())
                entry = aggregated.get(key)
                if entry is None:
                    is_installed = _query_value(root, sub_path, "IsInstalled", access)
                    entry = {
                        "kind": "active_setup",
                        "hive": hive_name,
                        "guid": guid,
                        "stub": stub_text,
                        "is_installed": None if is_installed is None else str(is_installed),
                        "views": [],
                        "location": f"{hive_name}\\{ACTIVE_SETUP_KEY}\\{guid}\\StubPath",
                    }
                    if hive_name == "HKCU":
                        hklm_stub = _query_value(hklm, sub_path, "StubPath", _read_access(64))
                        if hklm_stub is None:
                            hklm_stub = _query_value(hklm, sub_path, "StubPath", _read_access(32))
                        entry["hklm_stub"] = "" if hklm_stub is None else str(hklm_stub)
                    aggregated[key] = entry
                view = f"{wow}-bit"
                if view not in entry["views"]:
                    entry["views"].append(view)
        records.extend(aggregated.values())
    return records


def _enum_screensavers() -> list[dict[str, Any]]:
    if winreg is None:
        return []
    hkcu = winreg.HKEY_CURRENT_USER
    hklm = winreg.HKEY_LOCAL_MACHINE
    records: list[dict[str, Any]] = []
    sources = (
        (hkcu, "HKCU", SCREENSAVER_KEY, False),
        (hklm, "HKLM", SCREENSAVER_POLICY_KEY, True),
    )
    for root, hive_name, key_path, is_policy in sources:
        access = _read_access(64) if not is_policy else _read_access(64)
        value = _query_value(root, key_path, "SCRNSAVE.EXE", access)
        if value is None or not str(value).strip():
            continue
        record: dict[str, Any] = {
            "kind": "screensaver",
            "hive": hive_name,
            "path": str(value).strip(),
            "policy": is_policy,
            "location": f"{hive_name}\\{key_path}\\SCRNSAVE.EXE",
        }
        if not is_policy:
            record["active"] = _query_value(root, key_path, "ScreenSaveActive", access)
            record["is_secure"] = _query_value(root, key_path, "ScreenSaverIsSecure", access)
        records.append(record)
    return records


def _gpo_scope_dirs() -> list[tuple[str, str, str]]:
    """列出组策略脚本目录（Machine/User 与本地用户 GPO）。"""
    system_root = _system_root()
    gp_root = os.path.join(system_root, "System32", "GroupPolicy")
    scopes: list[tuple[str, str, str]] = []
    for scope, category in (("Machine", "Startup"), ("Machine", "Shutdown"),
                            ("User", "Logon"), ("User", "Logoff")):
        scopes.append((scope, category, os.path.join(gp_root, scope, "Scripts", category)))
    gpu_root = os.path.join(system_root, "System32", "GroupPolicyUsers")
    try:
        sids = sorted(name for name in os.listdir(gpu_root)
                      if os.path.isdir(os.path.join(gpu_root, name)))[:MAX_GPO_DIRS]
    except OSError:
        sids = []
    for sid in sids:
        for category in ("Logon", "Logoff"):
            scopes.append(("UserGPO", category, os.path.join(gpu_root, sid, "User", "Scripts", category)))
    return scopes


def _read_gpo_ini_refs(ini_path: str) -> list[tuple[str, str, int]]:
    """读取 scripts.ini / psscripts.ini 的脚本引用，返回 [(cmdline, parameters, index)]。"""
    try:
        if not os.path.isfile(ini_path):
            return []
        if os.path.getsize(ini_path) > MAX_GPO_INI_BYTES:
            return []
        with open(ini_path, "rb") as handle:
            raw = handle.read(MAX_GPO_INI_BYTES + 1)
    except OSError:
        return []
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
    else:
        text = raw.decode("utf-8-sig", errors="replace")
    cmdlines: dict[int, str] = {}
    params: dict[int, str] = {}
    for line in text.splitlines():
        match = _INI_CMD_RE.match(line)
        if match:
            cmdlines[int(match.group(1))] = match.group(2).strip()
            continue
        match = _INI_PARAM_RE.match(line)
        if match:
            params[int(match.group(1))] = match.group(2).strip()
    result: list[tuple[str, str, int]] = []
    for index in sorted(cmdlines):
        cmdline = cmdlines[index].strip()
        if cmdline:
            result.append((cmdline, params.get(index, ""), index))
    return result


def _extract_cmdline_path(cmdline: str) -> str:
    raw = str(cmdline or "").strip()
    if not raw:
        return ""
    if raw.startswith('"'):
        end = raw.find('"', 1)
        if end > 0:
            return raw[1:end].strip()
        return raw.strip('"').strip()
    match = _COMMAND_EXT_RE.match(raw)
    if match:
        return match.group(1).strip()
    parts = raw.split(None, 1)
    return parts[0].strip().strip('"')


def _iter_gpo_yield(directory: str):
    """遍历组策略脚本目录内脚本/可执行文件（最多 3 层、200 个）。"""
    base_depth = directory.rstrip("\\/").count(os.sep)
    count = 0
    try:
        for root, dirs, files in os.walk(directory):
            dirs.sort()
            files.sort()
            if root.rstrip("\\/").count(os.sep) - base_depth > 2:
                dirs[:] = []
                continue
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if ext not in _GPO_SCAN_EXTS:
                    continue
                yield os.path.join(root, fname)
                count += 1
                if count >= MAX_GPO_FILES:
                    return
    except OSError:
        return


def _enum_gpo_scripts() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for scope, category, directory in _gpo_scope_dirs():
        if not directory or not os.path.isdir(directory):
            continue
        for ini_name in ("scripts.ini", "psscripts.ini"):
            ini_path = os.path.join(directory, ini_name)
            for cmdline, parameters, index in _read_gpo_ini_refs(ini_path):
                path = _extract_cmdline_path(cmdline)
                if not path:
                    continue
                records.append({
                    "kind": "gpo_script_ref",
                    "scope": scope,
                    "category": category,
                    "directory": directory,
                    "path": path,
                    "parameters": parameters,
                    "location": f"{ini_path}#{index}",
                })
        for path in _iter_gpo_yield(directory):
            records.append({
                "kind": "gpo_script",
                "scope": scope,
                "category": category,
                "directory": directory,
                "path": path,
                "location": path,
            })
        if len(records) >= 500:
            break
    return records


def enumerate_logon_autostart() -> list[dict[str, Any]]:
    """只读枚举 Active Setup、屏幕保护程序与组策略登录/启动脚本；不执行任何命令。"""
    records: list[dict[str, Any]] = []
    if winreg is not None:
        records.extend(_enum_active_setup())
        records.extend(_enum_screensavers())
    records.extend(_enum_gpo_scripts())
    return records


def audit_logon_autostart(records: list[dict[str, Any]] | None = None, *,
                          limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检登录阶段自动执行点（Active Setup / 屏保 / 组策略脚本）；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持登录阶段自动执行巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        if winreg is None:
            return {"ok": False, "error": "缺少 winreg 模块，无法枚举注册表；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_logon_autostart()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    analyzed: list[dict[str, Any]] = []
    skipped = 0
    for record in records or []:
        if not isinstance(record, dict):
            skipped += 1
            continue
        try:
            analyzed.append(analyze_logon_record(record))
        except Exception:  # noqa: BLE001 - 单条异常不拖垮整体巡检
            skipped += 1
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower(), row["location"].lower()))
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "skipped_count": skipped,
        "by_severity": by_severity,
        "active_setup_count": sum(1 for row in analyzed if row["kind"] == "active_setup"),
        "screensaver_count": sum(1 for row in analyzed if row["kind"] == "screensaver"),
        "gpo_script_count": sum(1 for row in analyzed if row["kind"] in ("gpo_script", "gpo_script_ref")),
        "note": "只读检查 Active Setup StubPath（HKLM/HKCU、64/32 位视图）、屏幕保护程序 SCRNSAVE.EXE"
                "与组策略登录/启动脚本（scripts.ini/psscripts.ini 引用与脚本文件高置信指标）；"
                "不修改注册表/文件、不执行命令、不加载 DLL、不联网；脚本内容不回显，"
                "隐藏/混淆载荷可能规避静态指标，请结合脚本块日志与端点行为综合判断。",
    }
