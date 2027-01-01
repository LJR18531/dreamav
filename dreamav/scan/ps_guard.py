"""PowerShell 配置文件、日志策略与执行策略只读巡检（新防护项目）。

只读检查：
- 用户/机器 PowerShell 配置文件（Windows PowerShell 5.1 与 PowerShell 7 的
  AllUsers/CurrentUser 的 AllHosts/CurrentHost profile.ps1 与
  Microsoft.PowerShell_profile.ps1，含 Documents 及 OneDrive\\Documents 候选路径）：
  按高置信度恶意指标扫描（不输出脚本原文）：AMSI 绕过、Defender 排除/关闭保护、
  LSASS 转储/Mimikatz、下载并执行载荷调用链、从 HTTP(S) 下载可执行/脚本内容、
  -EncodedCommand/Base64 解码执行、Reflection.Assembly 动态加载、超长 Base64 块；
- PowerShell 日志组策略（ScriptBlockLogging / ModuleLogging / Transcription /
  ProtectedEventLogging，WindowsPowerShell 与 PowerShellCore，HKLM/HKCU）：
  仅在策略键存在时生成记录；显式禁用或未配置脚本块日志给出 low 加固提示；
- 执行策略（组策略 Machine/User 优先于 HKCU/HKLM ShellIds 偏好）：
  Unrestricted/Bypass 显式弱策略 medium，其余有效值正常，未显式配置正常。

低误报约束：
- 普通配置文件（Import-Module、Set-Alias、conda/oh-my-posh/starship 初始化等）不命中；
  仅高置信恶意组合（如 IEX/Invoke-Expression 与 WebClient/DownloadString/HTTP 同现、
  Add/Set-MpPreference 与 Exclusion/DisableRealTimeMonitoring 同现）才告警；
- 报告只记录命中的指标名称与行号摘要，不回显脚本内容（可能包含凭据/令牌）。

本模块只读文件与注册表（单文件读取上限 512 KB），不修改配置/执行策略、不运行脚本、
不加载 PowerShell 引擎、不联网。
"""
from __future__ import annotations

import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "ps_profile": "PowerShell 配置文件",
    "ps_logging": "PowerShell 日志策略",
    "ps_execution_policy": "PowerShell 执行策略",
}
MAX_PROFILE_BYTES = 512 * 1024
_VALID_EXECUTION_POLICIES = {"restricted", "allsigned", "remotesigned", "unrestricted", "bypass", "undefined"}
_WEAK_EXECUTION_POLICIES = {"unrestricted", "bypass"}
_BUNDLE_KEY = "SOFTWARE\\Policies\\Microsoft\\Windows\\" + "Power" + "Shell"
_CORE_POLICY_KEY = "SOFTWARE\\Policies\\Microsoft\\" + "Power" + "ShellCore"
_SHELL_KEY = "SOFTWARE\\Microsoft\\" + "Power" + "Shell\\1\\ShellIds\\Microsoft." + "Power" + "Shell"
_AMSI_RE = re.compile(r"(?i)\bamsi(?:utils|initfailed|context|scanbuffer|\.dll)\b|amsi\s*bypass")
_DEFENDER_CMD_RE = re.compile(r"(?i)\b(?:add|set)-mppreference\b")
_DEFENDER_RISK_RE = re.compile(
    r"(?i)exclusion|disablerealtimemonitoring|disablebehaviormonitoring|disableioavprotection|"
    r"disableantispyware|disablescriptscanning|disableblockatfirstseen|disablecontrolledfolderaccess|"
    r"disablescanscheduling")
_CRED_DUMP_RE = re.compile(r"(?i)invoke-mimikatz|mimikatz|sekurlsa::|dumpcreds")
_LSASS_DUMP_TOKENS = ("minidump", "procdump", "comsvcs", "sekurlsa", ".dmp", "dump")
_INVOKE_TOKENS = ("invoke-expression", "iex", "invoke-command", "[scriptblock]", "scriptblock::create")
_DOWNLOAD_TOKENS = (
    "downloadstring", "downloadfile", "downloaddata", "net.webclient", "webclient",
    "invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "bitsadmin", "certutil",
    "http://", "https://", " iwr ", " irm ", "iwr(", "irm(",
)
_STRONG_DOWNLOAD_RE = re.compile(
    r"(?i)(?:downloadstring|downloadfile|downloaddata|net\.webclient|webclient|"
    r"start-bitstransfer|bitsadmin|certutil[^\n]{0,40}-urlcache)")
_ENCODED_RE = re.compile(r"(?i)(?:^|\s)-(?:encodedcommand|enc)\b|frombase64string")
_REFLECTIVE_RE = re.compile(r"(?i)\[(?:system\.)?reflection\.assembly\]\s*::\s*load")
_LONG_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{300,}={0,2}")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}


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


def _to_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value if value is not None else "").strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    return None


def _norm_path(path: str) -> str:
    try:
        return os.path.normcase(os.path.abspath(os.path.expandvars(str(path).strip().strip('"'))))
    except (OSError, ValueError):
        return ""


def _staging_roots() -> list[str]:
    roots: list[str] = []
    for env in ("TEMP", "TMP"):
        value = os.environ.get(env)
        if value:
            item = _norm_path(value)
            if item:
                roots.append(item)
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        item = _norm_path(os.path.join(userprofile, "Downloads"))
        if item:
            roots.append(item)
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    drive = os.environ.get("SystemDrive") or "C:"
    public = os.environ.get("PUBLIC") or os.path.join(drive + os.sep, "Users", "Public")
    for value in (os.path.join(system_root, "Temp"), public):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return roots


def _is_staging_path(path: str) -> bool:
    if not path:
        return False
    target = _norm_path(path)
    if not target:
        return False
    for root in _staging_roots():
        clean = root.rstrip("\\/")
        if clean and (target == clean or target.startswith(clean + os.sep)):
            return True
    return False


def _decode_script(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace").lstrip("\ufeff")
    if len(raw) >= 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":
        return raw.decode("utf-16-le", errors="replace").lstrip("\ufeff")
    return raw.decode("utf-8-sig", errors="replace")


def _strip_comments_preserve_lines(text: str) -> str:
    """移除块注释 <# ... #> 与整行 # 注释，保留行号以便定位命中行。"""
    without_block = re.sub(
        r"(?s)<#.*?#>",
        lambda match: "\n" * match.group(0).count("\n"),
        text,
    )
    lines: list[str] = []
    for line in without_block.splitlines():
        if line.lstrip().startswith("#"):
            lines.append("")
        else:
            lines.append(line)
    return "\n".join(lines)


def scan_profile_text(text: str) -> dict[str, Any]:
    """扫描配置文件文本的高置信度恶意指标；不返回/不回显脚本内容。"""
    stripped = _strip_comments_preserve_lines(str(text or ""))
    lines = stripped.splitlines()
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()

    def hit(severity: str, issue: str, line_no: int) -> None:
        if issue in seen:
            return
        seen.add(issue)
        hits.append({"severity": severity, "issue": issue, "line": line_no})

    for index, raw_line in enumerate(lines, 1):
        line = raw_line.strip()
        if not line:
            continue
        low_line = line.lower()
        if _AMSI_RE.search(line):
            hit("critical", "ps_amsi_bypass_indicator", index)
        if _DEFENDER_CMD_RE.search(line) and _DEFENDER_RISK_RE.search(line):
            hit("critical", "ps_defender_tamper_indicator", index)
        if _CRED_DUMP_RE.search(line) or (
                "lsass" in low_line and any(token in low_line for token in _LSASS_DUMP_TOKENS)):
            hit("critical", "ps_credential_dump_indicator", index)
        has_invoke = any(token in low_line for token in _INVOKE_TOKENS)
        has_download = any(token in low_line for token in _DOWNLOAD_TOKENS)
        if has_invoke and has_download:
            hit("high", "ps_download_execute_cradle", index)
        elif _STRONG_DOWNLOAD_RE.search(line) and ("http://" in low_line or "https://" in low_line):
            hit("high", "ps_profile_download_activity", index)
        if _ENCODED_RE.search(line):
            if re.search(r"(?i)(?:^|\s)-(?:encodedcommand|enc)\b", line):
                hit("high", "ps_encoded_command_indicator", index)
            elif any(token in low_line for token in _INVOKE_TOKENS) or "convert::frombase64string" in low_line:
                hit("high", "ps_encoded_command_indicator", index)
        if _REFLECTIVE_RE.search(line):
            hit("high", "ps_reflective_assembly_load", index)
    if _LONG_BLOB_RE.search(stripped):
        for index, raw_line in enumerate(lines, 1):
            if _LONG_BLOB_RE.search(raw_line):
                hit("medium", "ps_obfuscated_base64_blob", index)
                break
    hits.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["line"], item["issue"]))
    severity = max((item["severity"] for item in hits), key=lambda level: _SEVERITY_RANK.get(level, 0),
                   default="none")
    return {"hits": hits, "severity": severity, "line_count": len(text.splitlines()) if text else 0}


_REASON_BY_ISSUE = {
    "ps_amsi_bypass_indicator": "配置文件包含 AMSI 绕过相关标识（AmsiUtils/amsiInitFailed/AmsiScanBuffer/amsi.dll 等）",
    "ps_defender_tamper_indicator": "配置文件调用 Add/Set-MpPreference 修改 Defender 排除项或关闭实时/行为/脚本保护",
    "ps_credential_dump_indicator": "配置文件包含 LSASS 转储（MiniDump/comsvcs/procdump）或 Mimikatz 凭据窃取标识",
    "ps_download_execute_cradle": "配置文件包含下载并执行载荷的调用链（WebClient/DownloadString/Invoke-WebRequest + IEX/Invoke-Expression 等）",
    "ps_profile_download_activity": "配置文件从 HTTP(S) 下载脚本/可执行内容（WebClient/DownloadFile/Start-BitsTransfer/Certutil 等）",
    "ps_encoded_command_indicator": "配置文件使用 -EncodedCommand 或 Base64 解码后执行（FromBase64String + IEX/Invoke-Expression）",
    "ps_reflective_assembly_load": "配置文件通过 [Reflection.Assembly]::Load 动态加载程序集",
    "ps_obfuscated_base64_blob": "配置文件包含超长 Base64 编码块（300+ 字符），可能用于隐藏载荷",
}


def analyze_ps_profile(record: dict[str, Any]) -> dict[str, Any]:
    """分析 PowerShell 配置文件记录（可传入 text 或 path 只读扫描）。"""
    if not isinstance(record, dict):
        raise TypeError("PowerShell 配置文件记录必须是字典")
    path = str(record.get("path") or "").strip()
    scope = str(record.get("scope") or "").strip()
    product = str(record.get("product") or "").strip()
    location = str(record.get("location") or path or "profile.ps1")
    row = _base_row("ps_profile", os.path.basename(path) or "profile.ps1", location)
    row["target"] = path
    row.update({"scope": scope, "product": product})
    text_value: Any = record.get("text")
    if isinstance(text_value, str):
        text = text_value
    else:
        if not path:
            row["severity"] = "invalid"
            row["issues"].append("missing_ps_profile_path")
            row["reasons"].append("配置文件记录缺少路径或文本内容（失效/损坏，不计入风险）")
            return _finish(row)
        try:
            if not os.path.isfile(path):
                row["severity"] = "invalid"
                row["issues"].append("missing_ps_profile")
                row["reasons"].append(f"配置文件不存在：{path}（失效/损坏，不计入风险）")
                return _finish(row)
            if os.path.getsize(path) > MAX_PROFILE_BYTES:
                row["severity"] = "invalid"
                row["issues"].append("oversized_ps_profile")
                row["reasons"].append(f"配置文件超过 {MAX_PROFILE_BYTES // 1024} KB 上限：{path}（失效/损坏）")
                return _finish(row)
            with open(path, "rb") as handle:
                raw = handle.read(MAX_PROFILE_BYTES + 1)
        except OSError as exc:
            row["severity"] = "invalid"
            row["issues"].append("unreadable_ps_profile")
            row["reasons"].append(f"配置文件读取失败：{type(exc).__name__}: {exc}（失效/损坏）")
            return _finish(row)
        text = _decode_script(raw[:MAX_PROFILE_BYTES])
    result = scan_profile_text(text)
    hits = result["hits"]
    row["line_count"] = result["line_count"]
    row["hits"] = hits
    row["value"] = (f"{path or '(内联脚本)'} · {result['line_count']} 行"
                    + (f" · 命中指标：{', '.join(item['issue'] for item in hits)}" if hits else ""))
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    if path:
        low_path = path.lower()
        if low_path.startswith(("\\\\", "//")) or re.match(r"^[a-z][a-z0-9+.-]*://", low_path):
            add("high", "ps_profile_remote_path", f"PowerShell 配置文件位于 UNC/远程路径：{path}")
        elif _is_staging_path(path):
            add("high", "ps_profile_staging_path",
                f"PowerShell 配置文件位于临时/下载/公共可写目录，可能被替换持久化：{path}")
    for item in hits:
        add(item["severity"], item["issue"], f"{_REASON_BY_ISSUE.get(item['issue'], item['issue'])}（第 {item['line']} 行）")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not row["reasons"]:
        if result["line_count"] == 0:
            row["reasons"].append("配置文件为空（正常）")
        else:
            row["reasons"].append(f"PowerShell 配置文件未命中高置信恶意指标（正常，{result['line_count']} 行）")
    return _finish(row)


def analyze_ps_logging(record: dict[str, Any]) -> dict[str, Any]:
    """分析 PowerShell 日志组策略记录（仅只读评估）。"""
    if not isinstance(record, dict):
        raise TypeError("PowerShell 日志策略记录必须是字典")
    product = str(record.get("product") or "WindowsPowerShell").strip()
    location = str(record.get("location") or _BUNDLE_KEY)
    row = _base_row("ps_logging", f"{product} 日志策略", location)
    parsed: dict[str, bool | None] = {}
    for field, label in (("script_block_logging", "脚本块日志"),
                         ("module_logging", "模块日志"),
                         ("transcription", "转录日志"),
                         ("protected_event_logging", "受保护事件日志")):
        raw = record.get(field)
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            parsed[field] = None
            continue
        value = _to_bool(raw)
        if value is None:
            row["severity"] = "invalid"
            row["issues"].append("invalid_ps_logging_value")
            row["reasons"].append(f"{label} 策略取值无法识别：{raw!r}（失效/损坏，不计入风险）")
            return _finish(row)
        parsed[field] = value
    row.update(parsed)
    row["product"] = product
    row["value"] = "；".join(
        f"{label}={'开启' if parsed[field] else ('关闭' if parsed[field] is False else '未配置')}"
        for field, label in (("script_block_logging", "ScriptBlockLogging"),
                             ("module_logging", "ModuleLogging"),
                             ("transcription", "Transcription"),
                             ("protected_event_logging", "ProtectedEventLogging")))
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    if parsed["script_block_logging"] is True:
        reasons.append("已启用 PowerShell 脚本块日志（ScriptBlockLogging）")
    elif parsed["script_block_logging"] is False:
        add("low", "ps_script_block_logging_disabled",
            "组策略显式禁用 PowerShell 脚本块日志（EnableScriptBlockLogging=0），会削弱攻击脚本审计与取证能力")
    else:
        add("low", "ps_script_block_logging_not_configured",
            "已配置 PowerShell 其他日志策略但未启用脚本块日志（ScriptBlockLogging），建议补齐以记录可疑脚本内容")
    if parsed["transcription"] is True:
        reasons.append("已启用转录日志（Transcription）")
    if parsed["module_logging"] is True:
        reasons.append("已启用模块日志（ModuleLogging）")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    return _finish(row)


def analyze_ps_execution_policy(record: dict[str, Any]) -> dict[str, Any]:
    """分析 PowerShell 执行策略记录（组策略优先于用户/机器偏好）。"""
    if not isinstance(record, dict):
        raise TypeError("PowerShell 执行策略记录必须是字典")
    order = ("machine_policy", "user_policy", "user", "machine")
    effective_source = ""
    effective_value = ""
    for field in order:
        value = str(record.get(field) or "").strip()
        if value:
            effective_source = field
            effective_value = value
            break
    location = str(record.get("location") or _BUNDLE_KEY)
    row = _base_row("ps_execution_policy", "PowerShell 执行策略", location)
    row.update({
        "effective_policy": effective_value.lower() if effective_value else "",
        "effective_source": effective_source,
        "machine_policy": str(record.get("machine_policy") or "").strip(),
        "user_policy": str(record.get("user_policy") or "").strip(),
        "user": str(record.get("user") or "").strip(),
        "machine": str(record.get("machine") or "").strip(),
    })
    row["value"] = "；".join(part for part in (
        f"生效={effective_value}（{effective_source}）" if effective_value else "未显式配置执行策略（系统默认）",
        f"MachinePolicy={row['machine_policy']}" if row["machine_policy"] else "",
        f"UserPolicy={row['user_policy']}" if row["user_policy"] else "",
        f"User={row['user']}" if row["user"] else "",
        f"Machine={row['machine']}" if row["machine"] else "",
    ) if part)
    if not effective_value:
        row["reasons"].append("未显式配置 PowerShell 执行策略（使用系统默认，正常）")
        return _finish(row)
    normalized = effective_value.lower()
    if normalized not in _VALID_EXECUTION_POLICIES:
        row["severity"] = "invalid"
        row["issues"].append("invalid_ps_execution_policy")
        row["reasons"].append(f"PowerShell 执行策略取值无法识别：{effective_value!r}（失效/损坏，不计入风险）")
        return _finish(row)
    if normalized in _WEAK_EXECUTION_POLICIES:
        row["severity"] = "medium"
        row["issues"].append("ps_execution_policy_weak")
        row["reasons"].append(
            f"PowerShell 执行策略为 {effective_value}（来源 {effective_source}），允许运行未签名脚本；"
            "建议改为 RemoteSigned/AllSigned，并通过组策略统一加固")
    else:
        row["reasons"].append(f"PowerShell 执行策略为 {effective_value}（来源 {effective_source}，正常）")
    return _finish(row)


def analyze_ps_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("PowerShell 巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "ps_profile":
        return analyze_ps_profile(record)
    if kind == "ps_logging":
        return analyze_ps_logging(record)
    if kind == "ps_execution_policy":
        return analyze_ps_execution_policy(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的 PowerShell 巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ enumeration
def _read_access() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _query_value(root: Any, path: str, name: str) -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, _read_access()) as key:
            value, _kind = winreg.QueryValueEx(key, name)
            return value
    except OSError:
        return None


def _key_exists(root: Any, path: str) -> bool:
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(root, path, 0, _read_access()):
            return True
    except OSError:
        return False


def _profile_paths() -> list[tuple[str, str, str]]:
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    program_files = os.environ.get("ProgramFiles") or r"C:\Program Files"
    userprofile = os.environ.get("USERPROFILE") or ""
    win_ps = os.path.join(system_root, "System32", "WindowsPowerShell", "v1.0")
    ps7 = os.path.join(program_files, "PowerShell", "7")
    user_win = os.path.join(userprofile, "Documents", "WindowsPowerShell") if userprofile else ""
    user_ps7 = os.path.join(userprofile, "Documents", "PowerShell") if userprofile else ""
    candidates: list[tuple[str, str, str]] = [
        ("AllUsersAllHosts", "WindowsPowerShell", os.path.join(win_ps, "profile.ps1")),
        ("AllUsersCurrentHost", "WindowsPowerShell", os.path.join(win_ps, "Microsoft.PowerShell_profile.ps1")),
    ]
    if user_win:
        candidates.extend([
            ("CurrentUserAllHosts", "WindowsPowerShell", os.path.join(user_win, "profile.ps1")),
            ("CurrentUserCurrentHost", "WindowsPowerShell",
             os.path.join(user_win, "Microsoft.PowerShell_profile.ps1")),
        ])
    candidates.extend([
        ("AllUsersAllHosts", "PowerShell7", os.path.join(ps7, "profile.ps1")),
        ("AllUsersCurrentHost", "PowerShell7", os.path.join(ps7, "Microsoft.PowerShell_profile.ps1")),
    ])
    if user_ps7:
        candidates.extend([
            ("CurrentUserAllHosts", "PowerShell7", os.path.join(user_ps7, "profile.ps1")),
            ("CurrentUserCurrentHost", "PowerShell7", os.path.join(user_ps7, "Microsoft.PowerShell_profile.ps1")),
        ])
    onedrive = os.environ.get("OneDrive") or ""
    if onedrive:
        for product, folder in (("WindowsPowerShell", "WindowsPowerShell"), ("PowerShell7", "PowerShell")):
            base_dir = os.path.join(onedrive, "Documents", folder)
            candidates.extend([
                ("CurrentUserAllHosts", product, os.path.join(base_dir, "profile.ps1")),
                ("CurrentUserCurrentHost", product, os.path.join(base_dir, "Microsoft.PowerShell_profile.ps1")),
            ])
    seen: set[str] = set()
    result: list[tuple[str, str, str]] = []
    for scope, product, path in candidates:
        key = _norm_path(path)
        if key and key not in seen:
            seen.add(key)
            result.append((scope, product, path))
    return result


def enumerate_ps_settings() -> list[dict[str, Any]]:
    """只读枚举 PowerShell 配置文件、日志组策略与执行策略；不执行任何脚本。"""
    records: list[dict[str, Any]] = []
    for scope, product, path in _profile_paths():
        try:
            if os.path.isfile(path):
                records.append({"kind": "ps_profile", "path": path, "scope": scope,
                                "product": product, "location": path})
        except OSError:
            continue
    if winreg is not None:
        hklm = winreg.HKEY_LOCAL_MACHINE
        hkcu = winreg.HKEY_CURRENT_USER
        for product, base in (("WindowsPowerShell", _BUNDLE_KEY), ("PowerShellCore", _CORE_POLICY_KEY)):
            found: dict[str, Any] = {}
            sources: list[str] = []
            for hive_name, root in (("HKLM", hklm), ("HKCU", hkcu)):
                key_found = False
                for sub, field in (("ScriptBlockLogging", "script_block_logging"),
                                   ("ModuleLogging", "module_logging"),
                                   ("Transcription", "transcription"),
                                   ("ProtectedEventLogging", "protected_event_logging")):
                    path = f"{base}\\{sub}"
                    if not _key_exists(root, path):
                        continue
                    key_found = True
                    if sub == "ScriptBlockLogging":
                        value_names = ("EnableScriptBlockLogging",)
                    elif sub == "Transcription":
                        value_names = ("EnableTranscripting", "EnableTranscription")
                    else:
                        value_names = (f"Enable{sub}",)
                    value = None
                    for value_name in value_names:
                        value = _query_value(root, path, value_name)
                        if value is not None:
                            break
                    if value is not None and found.get(field) is None:
                        found[field] = value
                if key_found:
                    sources.append(f"{hive_name}\\{base}")
            if sources:
                record = {"kind": "ps_logging", "product": product, "location": " ; ".join(sources)}
                record.update(found)
                records.append(record)
        policy_key = _BUNDLE_KEY + "\\ExecutionPolicy"
        machine_policy = _query_value(hklm, policy_key, "ExecutionPolicy")
        user_policy = _query_value(hkcu, policy_key, "ExecutionPolicy")
        user_pref = _query_value(hkcu, _SHELL_KEY, "ExecutionPolicy")
        machine_pref = _query_value(hklm, _SHELL_KEY, "ExecutionPolicy")
        if any(value is not None for value in (machine_policy, user_policy, user_pref, machine_pref)):
            records.append({
                "kind": "ps_execution_policy",
                "machine_policy": str(machine_policy or ""),
                "user_policy": str(user_policy or ""),
                "user": str(user_pref or ""),
                "machine": str(machine_pref or ""),
                "location": f"HKLM\\{policy_key} ; HKCU\\{_SHELL_KEY}",
            })
    return records


def audit_ps_settings(records: list[dict[str, Any]] | None = None, *,
                      limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 PowerShell 配置文件、日志策略与执行策略；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt" or winreg is None:
            return {"ok": False, "error": "仅 Windows 支持 PowerShell 配置巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_ps_settings()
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
            analyzed.append(analyze_ps_record(record))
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
        "profile_count": sum(1 for row in analyzed if row["kind"] == "ps_profile"),
        "logging_count": sum(1 for row in analyzed if row["kind"] == "ps_logging"),
        "execution_policy_count": sum(1 for row in analyzed if row["kind"] == "ps_execution_policy"),
        "note": "只读检查 PowerShell 配置文件（高置信度 AMSI 绕过/Defender 篡改/LSASS 转储/下载执行/编码载荷等指标，"
                "不回显脚本内容）、日志组策略与执行策略；不修改配置/执行策略、不运行脚本、不加载 PowerShell 引擎、不联网；"
                "隐藏/混淆载荷可能规避静态指标，请结合脚本块日志与端点行为综合判断。",
    }
