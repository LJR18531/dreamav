"""PATH / 环境变量 / App Paths 劫持只读巡检（新防护项目）。

只读检查注册表中的系统/用户 PATH、关键环境变量（ComSpec/SystemRoot/windir/PATHEXT/
PSModulePath）以及 App Paths 注册项，不修改环境变量或注册表、不执行任何命令。

风险判定：
- 系统 PATH 包含用户可写目录 → high；包含 UNC/远程/HTTP 路径、相对路径或空条目 → high/medium；
  系统 PATH 目录不存在 → low；重复条目 → low；
- 用户 PATH 包含 UNC/远程、相对路径、空条目或 Temp/Public/Downloads 等危险可写目录 → medium；
  普通用户目录（AppData、.local、go/bin 等）属于正常用户工具路径，不告警；
- ComSpec 未指向系统目录 cmd.exe → high；SystemRoot/windir 被改 → high；
  PATHEXT 缺少 .EXE → high、包含 .PS1 → low；PSModulePath 系统范围含用户可写/远程目录 → high；
- App Paths：HKLM 指向用户可写目录/UNC/远程或可疑脚本参数 → high/critical；
  HKCU 定义受保护的系统/浏览器/Office 程序名，或覆盖 HKLM 已有同名项并指向非预期路径 → high/critical；
  普通 HKCU 用户级应用路径（用户目录内）视为正常；目标不存在 → low；空路径 → invalid。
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
    "path_entry": "PATH 目录项",
    "env_var": "环境变量",
    "app_path": "App Paths 注册项",
}
SYSTEM_ENV_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
USER_ENV_KEY = r"Environment"
APP_PATHS_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"
PROTECTED_APP_NAMES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "explorer.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "wscript.exe", "cscript.exe", "certutil.exe", "bitsadmin.exe",
    "curl.exe", "wmic.exe", "schtasks.exe", "conhost.exe", "notepad.exe", "taskmgr.exe",
    "regedit.exe", "control.exe", "mmc.exe", "chrome.exe", "msedge.exe", "firefox.exe",
    "winword.exe", "excel.exe", "outlook.exe", "teams.exe", "onedrive.exe", "code.exe",
    "bash.exe", "wt.exe", "powershell_ise.exe", "msiexec.exe",
}
_DANGEROUS_USER_SUBDIRS = ("temp", "tmp", "downloads", "desktop", "documents", "public")
_SUSPICIOUS_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "cmd.exe", "cmd /c", "certutil", "bitsadmin", "-enc", "-encodedcommand",
    "hidden", "http://", "https://", "\\\\", "\\users\\public", "%public%", "%temp%",
)
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}


def _is_user_writable_path(path: str) -> bool:
    if not path:
        return False
    try:
        target = os.path.normcase(os.path.abspath(os.path.expandvars(str(path))))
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


def _is_dangerous_writable_dir(path: str) -> bool:
    if not path or not _is_user_writable_path(path):
        return False
    try:
        norm = os.path.normcase(os.path.normpath(os.path.expandvars(str(path))))
    except (OSError, ValueError):
        return False
    parts = [p for p in norm.replace("/", "\\").split("\\") if p]
    lower = [p.lower() for p in parts]
    if "users" in lower and "public" in lower:
        return True
    if len(lower) > 2 and ("temp" in lower[2:] or "tmp" in lower[2:] or
                           "downloads" in lower[2:] or "desktop" in lower[2:] or
                           "documents" in lower[2:]):
        return True
    return False


def expand_env(value: str) -> str:
    text = str(value or "").strip().strip('"')
    if not text:
        return ""
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    # 优先用当前进程环境变量展开；%SystemRoot% 常量兜底
    text = text.replace("%SystemRoot%", system_root).replace("%windir%", system_root)
    return os.path.expandvars(text)


def _normalize_dir(path: str) -> str:
    text = str(path or "").strip().strip('"')
    if not text:
        return ""
    expanded = expand_env(text)
    if not expanded:
        return ""
    try:
        norm = os.path.normpath(expanded)
    except (OSError, ValueError):
        norm = expanded
    return norm


def _is_remote(text: str) -> bool:
    low = str(text or "").strip().lower()
    return low.startswith(("\\\\", "//", "http://", "https://", "ftp://"))


def _is_relative(text: str) -> bool:
    raw = str(text or "").strip().strip('"')
    if not raw:
        return True
    if raw in (".", "..") or raw.startswith(("./", ".\\", "../", "..\\")):
        return True
    expanded = expand_env(raw)
    if not _DRIVE_RE.match(expanded) and not expanded.startswith("\\\\"):
        return True
    return False


def split_path_entries(raw_path: str) -> list[str]:
    text = str(raw_path if raw_path is not None else "")
    if text == "":
        return []
    parts = text.split(";")
    # 保留首尾/中间空条目，用于识别空 PATH 段（当前目录搜索风险）
    return parts


def _base_row(kind: str, name: str, location: str, scope: str = "") -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind or "未知类型"),
        "name": name,
        "location": location,
        "scope": scope,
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


def analyze_path_entry(record: dict[str, Any]) -> dict[str, Any]:
    scope = str(record.get("scope") or "system").strip().lower()
    entry = str(record.get("entry") if record.get("entry") is not None else record.get("value") or "").strip()
    location = str(record.get("location") or ("HKCU\\Environment\\Path" if scope == "user"
                                             else "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\\Path"))
    row = _base_row("path_entry", "Path", location, scope)
    row["value"] = entry
    candidates: list[str] = []
    if not entry or entry.strip() == "":
        row["issues"].append("empty_path_entry")
        if scope == "system":
            row["severity"] = "high"
            row["reasons"].append("系统 PATH 包含空条目（等价于搜索当前目录），可能被工作目录中的恶意程序劫持")
        else:
            row["severity"] = "medium"
            row["reasons"].append("用户 PATH 包含空条目（等价于搜索当前目录），存在路径劫持风险")
        return _finish(row)
    if _is_remote(entry):
        row["issues"].append("remote_path_entry")
        if scope == "system":
            row["severity"] = "high"
            row["reasons"].append(f"系统 PATH 包含 UNC/远程或 HTTP 路径：{entry}")
        else:
            row["severity"] = "medium"
            row["reasons"].append(f"用户 PATH 包含 UNC/远程或 HTTP 路径：{entry}")
        return _finish(row)
    if _is_relative(entry):
        row["issues"].append("relative_path_entry")
        row["severity"] = "high" if scope == "system" else "medium"
        row["reasons"].append(f"{'系统' if scope == 'system' else '用户'} PATH 包含相对路径（依赖当前目录）：{entry}")
        return _finish(row)
    target = _normalize_dir(entry)
    row["target"] = target
    user_writable = _is_user_writable_path(target)
    dangerous = _is_dangerous_writable_dir(target)
    exists: bool | None = None
    if isinstance(record.get("exists"), bool):
        exists = bool(record.get("exists"))
    elif target:
        try:
            exists = os.path.isdir(target)
        except OSError:
            exists = False
    row["exists"] = exists
    if scope == "system":
        if user_writable:
            row["severity"] = "high"
            row["issues"].append("system_path_user_writable")
            row["reasons"].append(f"系统 PATH 包含用户可写目录，低权限程序可在其中放置同名 EXE 劫持管理员命令：{target}")
        elif exists is False:
            row["severity"] = "low"
            row["issues"].append("missing_path_directory")
            row["reasons"].append(f"系统 PATH 目录不存在（可能是残留配置）：{target}")
        else:
            row["reasons"].append(f"系统 PATH 目录正常：{target}")
    else:
        if user_writable and dangerous:
            row["severity"] = "medium"
            row["issues"].append("user_path_dangerous_dir")
            row["reasons"].append(f"用户 PATH 包含临时/下载/公共等可写目录：{target}")
        elif user_writable:
            row["reasons"].append(f"用户工具目录：{target}")
        else:
            row["reasons"].append(f"用户 PATH 目录：{target}")
    return _finish(row)


def analyze_env_var(record: dict[str, Any]) -> dict[str, Any]:
    scope = str(record.get("scope") or "system").strip().lower()
    name = str(record.get("name") or "").strip()
    value = record.get("value")
    text = "" if value is None else str(value)
    location = str(record.get("location") or
                     (f"HKCU\\{USER_ENV_KEY}\\{name}" if scope == "user"
                      else f"HKLM\\{SYSTEM_ENV_KEY}\\{name}"))
    row = _base_row("env_var", name, location, scope)
    row["value"] = text
    if not name:
        row["severity"] = "invalid"
        row["issues"].append("empty_env_name")
        row["reasons"].append("环境变量缺少名称（失效/损坏）")
        return _finish(row)
    low = name.lower()
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    if low == "comspec":
        expanded = _normalize_dir(text)
        row["target"] = expanded
        expected = {
            os.path.normcase(os.path.normpath(os.path.join(system_root, "System32", "cmd.exe"))),
            os.path.normcase(os.path.normpath(os.path.join(system_root, "SysWOW64", "cmd.exe"))),
        }
        if os.path.normcase(os.path.normpath(expanded)) not in expected:
            row["severity"] = "high"
            row["issues"].append("comspec_tampered")
            row["reasons"].append(f"ComSpec 未指向系统目录 cmd.exe（当前：{text}），可能劫持命令行解释器启动")
        else:
            row["reasons"].append(f"ComSpec 正常：{text}")
    elif low in ("systemroot", "windir"):
        expanded = _normalize_dir(text)
        row["target"] = expanded
        expected = os.path.normcase(os.path.normpath(system_root))
        if os.path.normcase(os.path.normpath(expanded)) != expected:
            row["severity"] = "high"
            row["issues"].append("systemroot_tampered")
            row["reasons"].append(f"{name} 指向非系统 Windows 目录（当前：{text}），可能重定向系统 DLL/配置加载")
        else:
            row["reasons"].append(f"{name} 正常：{text}")
    elif low == "pathext":
        items = [x.strip().upper() for x in text.split(";") if x.strip()]
        row["target"] = ";".join(items)
        if ".EXE" not in items:
            row["severity"] = "high"
            row["issues"].append("pathext_missing_exe")
            row["reasons"].append("PATHEXT 缺少 .EXE，可能影响或劫持可执行文件解析")
        elif ".PS1" in items:
            row["severity"] = "low"
            row["issues"].append("pathext_includes_ps1")
            row["reasons"].append("PATHEXT 包含 .PS1，脚本可能像可执行文件一样被直接匹配执行")
        else:
            row["reasons"].append("PATHEXT 配置正常")
    elif low == "psmodulepath":
        entries = [x for x in text.split(";") if x.strip()]
        risky: list[tuple[str, str]] = []
        for entry in entries:
            if _is_remote(entry):
                risky.append(("remote", entry))
            elif _is_relative(entry):
                risky.append(("relative", entry))
            else:
                target = _normalize_dir(entry)
                if scope == "system" and _is_user_writable_path(target):
                    risky.append(("user_writable", target))
                elif scope == "user" and _is_dangerous_writable_dir(target):
                    risky.append(("dangerous", target))
        if risky:
            kinds = {kind for kind, _ in risky}
            if "remote" in kinds or "relative" in kinds or (scope == "system" and "user_writable" in kinds):
                row["severity"] = "high" if scope == "system" else "medium"
                issue = "remote_psmodulepath" if "remote" in kinds else (
                    "relative_psmodulepath" if "relative" in kinds else "system_psmodulepath_user_writable")
                row["issues"].append(issue)
            else:
                row["severity"] = "medium"
                row["issues"].append("user_psmodulepath_dangerous_dir")
            row["reasons"].append("PSModulePath 包含高风险目录："
                                  + "；".join(f"{kind}:{path}" for kind, path in risky[:5]))
        else:
            row["reasons"].append("PSModulePath 配置正常")
    else:
        row["severity"] = "invalid"
        row["issues"].append("unknown_env_var")
        row["reasons"].append("不在检查范围内的环境变量（失效/忽略）")
    return _finish(row)


def _split_app_path_value(raw: str) -> tuple[str, str]:
    """拆分 App Paths 默认值为（可执行路径, 额外参数）。"""
    text = str(raw or "").strip()
    if not text:
        return "", ""
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 1:
            return text[1:end].strip(), text[end + 1:].strip()
    match = re.match(r"^(.*?\.(?:exe|com|bat|cmd|scr|dll))(?:\s+|$)", text, re.IGNORECASE)
    if match:
        return match.group(1).strip(), text[match.end():].strip()
    return text, ""


def analyze_app_path(record: dict[str, Any]) -> dict[str, Any]:
    hive = str(record.get("hive") or "HKLM").strip().upper()
    name = str(record.get("name") or "").strip()
    raw = str(record.get("value") if record.get("value") is not None else record.get("path") or "").strip()
    location = str(record.get("location") or f"{hive}\\{APP_PATHS_KEY}\\{name}")
    scope = "user" if hive == "HKCU" else "system"
    row = _base_row("app_path", name, location, scope)
    row["hive"] = hive
    row["value"] = raw
    if not name:
        row["severity"] = "invalid"
        row["issues"].append("empty_app_path")
        row["reasons"].append("App Paths 注册项缺少程序名（失效/损坏）")
        return _finish(row)
    if not raw:
        row["reasons"].append("App Paths 子键未设置默认可执行路径（仅含目录/系统标志，正常）")
        return _finish(row)
    target_raw, args_text = _split_app_path_value(raw)
    target = _normalize_dir(target_raw)
    row["target"] = target
    remote = _is_remote(target)
    relative = _is_relative(target)
    user_writable = bool(target and not remote and not relative and _is_user_writable_path(target))
    hits = [tok for tok in _SUSPICIOUS_TOKENS if tok in args_text.lower()]
    in_hklm = bool(record.get("in_hklm"))
    hklm_value = record.get("hklm_value")
    same_as_hklm = False
    if in_hklm and hklm_value:
        hklm_target, hklm_args = _split_app_path_value(str(hklm_value))
        same_as_hklm = (os.path.normcase(_normalize_dir(hklm_target)) == os.path.normcase(target)
                        and not hklm_args and not args_text)
    protected = name.lower() in PROTECTED_APP_NAMES
    exists: bool | None = None
    if isinstance(record.get("exists"), bool):
        exists = bool(record.get("exists"))
    elif target and not remote and not relative:
        try:
            exists = os.path.isfile(target)
        except OSError:
            exists = False
    row["exists"] = exists
    row["user_writable"] = user_writable
    candidates: list[str] = []
    if remote:
        candidates.append("high")
        row["issues"].append("remote_app_path")
        row["reasons"].append(f"App Paths 指向 UNC/远程或 HTTP 路径：{raw}")
    if relative:
        candidates.append("medium")
        row["issues"].append("relative_app_path")
        row["reasons"].append(f"App Paths 使用相对路径（依赖当前目录）：{raw}")
    if hits:
        candidates.append("critical")
        row["issues"].append("suspicious_app_path")
        row["reasons"].append(f"App Paths 包含脚本宿主/隐藏窗口/编码等可疑参数：{', '.join(hits[:5])}")
    if user_writable:
        if hive == "HKLM":
            if protected:
                candidates.append("high")
                row["issues"].append("machine_app_path_protected_user_writable")
                row["reasons"].append(f"机器级 App Paths 将受保护程序名 {name} 指向用户可写目录：{target}")
            else:
                candidates.append("low")
                row["issues"].append("machine_app_path_user_writable")
                row["reasons"].append(
                    f"机器级 App Paths 指向用户目录（常见于按用户安装的软件），仅记录，请确认是该软件自身安装位置：{target}")
        elif protected or (in_hklm and not same_as_hklm):
            candidates.append("high")
            row["issues"].append("user_app_path_shadowing")
            row["reasons"].append(f"用户级 App Paths 覆盖/伪造受保护或已注册程序名 {name}：{target}")
        # 普通 HKCU 用户级应用（如 AppData 下的用户安装程序，或与 HKLM 指向同一目标）视为正常
    if exists is False and not remote and not relative:
        candidates.append("low")
        row["issues"].append("app_path_target_missing")
        row["reasons"].append(f"App Paths 指向的目标文件不存在（可能是卸载残留）：{target}")
    if candidates:
        row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0))
    elif not row["reasons"]:
        if hive == "HKCU" and user_writable:
            row["reasons"].append(f"用户级 App Paths 指向当前用户目录（普通用户安装程序）：{target}")
        elif same_as_hklm:
            row["reasons"].append(f"用户级 App Paths 与机器级注册指向同一目标（正常重复注册）：{target}")
        else:
            row["reasons"].append(f"App Paths 正常：{target}")
    return _finish(row)


def analyze_path_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("PATH 巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "path_entry":
        return analyze_path_entry(record)
    if kind == "env_var":
        return analyze_env_var(record)
    if kind == "app_path":
        return analyze_app_path(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的 PATH/环境变量巡检类型（失效/损坏）")
    return _finish(row)


def _access_read() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _query_value(root: Any, path: str, name: str) -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            value, _kind = winreg.QueryValueEx(key, name)
            return value
    except OSError:
        return None


def _enum_subkeys(root: Any, path: str) -> list[str]:
    if winreg is None:
        return []
    names: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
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


def enumerate_path_environment() -> list[dict[str, Any]]:
    """只读枚举系统/用户 PATH、关键环境变量和 App Paths 注册项。"""
    if os.name != "nt" or winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER
    records: list[dict[str, Any]] = []
    for scope, root, key in (("system", hklm, SYSTEM_ENV_KEY), ("user", hkcu, USER_ENV_KEY)):
        raw_path = _query_value(root, key, "Path")
        if raw_path is not None:
            location = ("HKLM\\" + SYSTEM_ENV_KEY if scope == "system" else "HKCU\\" + USER_ENV_KEY) + "\\Path"
            for index, entry in enumerate(split_path_entries(str(raw_path))):
                records.append({
                    "kind": "path_entry", "scope": scope, "name": "Path",
                    "entry": entry, "value": entry, "index": index, "location": location,
                })
        for name in ("ComSpec", "windir", "SystemRoot", "PATHEXT", "PSModulePath"):
            value = _query_value(root, key, name)
            if value is not None:
                location = ("HKLM\\" + SYSTEM_ENV_KEY if scope == "system" else "HKCU\\" + USER_ENV_KEY) + "\\" + name
                records.append({
                    "kind": "env_var", "scope": scope, "name": name,
                    "value": str(value), "location": location,
                })

    hklm_app_paths = {name.lower() for name in _enum_subkeys(hklm, APP_PATHS_KEY)}
    hklm_app_values = {
        name.lower(): _query_value(hklm, f"{APP_PATHS_KEY}\\{name}", "") or ""
        for name in _enum_subkeys(hklm, APP_PATHS_KEY)
    }
    for hive, root in (("HKLM", hklm), ("HKCU", hkcu)):
        for name in sorted(_enum_subkeys(root, APP_PATHS_KEY)):
            key_path = f"{APP_PATHS_KEY}\\{name}"
            value = _query_value(root, key_path, "")
            if value is None:
                path_value = _query_value(root, key_path, "Path")
                value = ""
            else:
                path_value = None
            record = {
                "kind": "app_path", "hive": hive, "name": name,
                "value": str(value), "in_hklm": name.lower() in hklm_app_paths,
                "location": f"{hive}\\{key_path}",
            }
            if hive == "HKCU" and name.lower() in hklm_app_values:
                record["hklm_value"] = str(hklm_app_values[name.lower()])
            if path_value:
                record["path_value"] = str(path_value)
            records.append(record)
    return records


def audit_path_environment(records: list[dict[str, Any]] | None = None, *,
                           limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 PATH/环境变量/App Paths 劫持；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持 PATH/环境变量巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_path_environment()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    analyzed_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for record in records or []:
        if not isinstance(record, dict):
            continue
        try:
            analyzed_pairs.append((record, analyze_path_record(record)))
        except Exception:  # noqa: BLE001 - 单条记录异常不影响整体巡检
            continue
    analyzed: list[dict[str, Any]] = [row for _record, row in analyzed_pairs]
    # PATH 重复条目：同一 scope 下第二次及以后出现的目录（规范化）标记 low（只标重复项）
    seen: dict[tuple[str, str], int] = {}
    for _record, row in analyzed_pairs:
        if row.get("kind") != "path_entry" or row.get("severity") == "invalid":
            continue
        key = (row.get("scope", ""), os.path.normcase(os.path.normpath(row.get("target") or row.get("value") or "")))
        if not key[1]:
            continue
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > 1:
            if "duplicate_path_entry" not in row["issues"]:
                row["issues"].append("duplicate_path_entry")
                row["reasons"].append("PATH 中存在重复目录（仅记录，不影响安全定级）")
                if row["severity"] == "none":
                    row["severity"] = "low"
                    row["risk"] = "low"
                    row["score"] = _SCORES["low"]
                    row["risky"] = False
                row["risk_reason"] = "；".join(row["reasons"])
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["scope"], row["location"].lower(), row["value"].lower()))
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
        "note": "只读检查系统/用户 PATH、ComSpec/SystemRoot/windir/PATHEXT/PSModulePath 与 App Paths 注册项，"
                "不修改环境变量或注册表、不执行任何命令；普通用户目录在用户 PATH/HKCU App Paths 中属于正常布局。",
    }
