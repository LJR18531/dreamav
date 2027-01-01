"""Chromium 系浏览器（Edge/Chrome/Brave/360/QQ 等）快捷方式与外部扩展只读巡检（新防护项目）。

补充 browser_guard（Edge/Chrome 策略与 Preferences 扩展）与 firefox_guard（Firefox 策略/配置）
未覆盖的两类常见浏览器劫持面，全程只读（不修改注册表/快捷方式、不启动浏览器、不联网）：
- **外部扩展注册项**：``HKLM/HKCU``（64/32 位视图，去重）下
  ``SOFTWARE\\Google\\Chrome\\Extensions``、``SOFTWARE\\Microsoft\\Edge\\Extensions``、
  ``SOFTWARE\\Chromium\\Extensions``、``SOFTWARE\\BraveSoftware\\Brave-Browser\\Extensions``
  的 ``<扩展ID>`` 子键（``path``/``update_url``/``version``）；
- **浏览器快捷方式**：桌面/公共桌面/开始菜单/公共开始菜单/任务栏固定中的 ``.lnk``，解析目标与参数
  （仅分析目标为已知浏览器可执行文件的快捷方式）。

外部扩展风险判定：
- 扩展 ID 不是标准 32 位 a-p 字母（浏览器不会加载）invalid；既无 path 也无 update_url invalid；
- ``update_url`` 非浏览器官方商店（clients2.google.com / edge.microsoft.com）high；官方商店自动安装 low；
- ``path`` 位于临时/公共可写目录 high，位于用户可写目录 medium（普通用户可替换），远程/UNC high；
  Program Files 等受信任目录 low（如 IDM 附带扩展，供确认）；非 ``.crx`` 路径 medium；文件缺失且无其他风险 invalid。

快捷方式风险判定：
- 目标浏览器程序位于暂存/远程 high，位于用户可写目录 low（360 浏览器用户级安装/便携版常见，供确认），
  其他非标准目录 low；
- ``--load-extension=``/``--disable-extensions-except=`` 指向用户可写/暂存/远程 high，指向受信任目录 medium；
- 降低安全性的参数（``--disable-web-security``、``--no-sandbox``、``--ignore-certificate-errors`` 等）medium；
- ``--proxy-server``/``--proxy-pac-url``（用户可写/远程 PAC high，其余 medium）、
  ``--host-resolver-rules``（DNS 覆盖）medium、非零 ``--remote-debugging-port`` medium、
  ``--homepage=`` medium、自定义 ``--user-data-dir`` low（远程 high）；
- 位置参数携带 URL（启动即打开指定页面，主页劫持常见）medium；
- 正常参数（``--profile-directory=``、``--incognito``/``--inprivate``、``--source-shortcut-location=``、
  ``--no-first-run``、``--new-window`` 等）与 ``--app=``（Chrome「创建快捷方式」应用模式）不告警。
"""
from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import urlparse

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

from .startup import _resolve_lnk

KIND_LABELS = {
    "external_extension": "浏览器外部扩展注册项",
    "browser_shortcut": "浏览器快捷方式",
}
# 浏览器名 -> 外部扩展注册表路径
BROWSER_EXTENSION_KEYS = (
    ("Chrome", r"SOFTWARE\Google\Chrome\Extensions"),
    ("Edge", r"SOFTWARE\Microsoft\Edge\Extensions"),
    ("Chromium", r"SOFTWARE\Chromium\Extensions"),
    ("Brave", r"SOFTWARE\BraveSoftware\Brave-Browser\Extensions"),
)
STORE_UPDATE_HOSTS = {
    "Chrome": {"clients2.google.com", "chrome.google.com"},
    "Chromium": {"clients2.google.com", "chrome.google.com"},
    "Brave": {"clients2.google.com", "chrome.google.com"},
    "Edge": {"edge.microsoft.com", "microsoftedge.microsoft.com"},
    "": {"clients2.google.com", "chrome.google.com", "edge.microsoft.com"},
}
BROWSER_EXES = {
    "msedge.exe", "chrome.exe", "chromium.exe", "brave.exe", "firefox.exe", "opera.exe",
    "vivaldi.exe", "360se.exe", "360chrome.exe", "qqbrowser.exe", "sogouexplorer.exe",
    "2345explorer.exe", "maxthon.exe", "sleipnir.exe",
}
_UNSAFE_FLAGS = {
    "--disable-web-security", "--allow-running-insecure-content", "--ignore-certificate-errors",
    "--reduce-security-for-testing", "--no-sandbox", "--disable-features=IsolateOrigins,site-per-process",
}
_SAFE_ARG_PREFIXES = (
    "--profile-directory=", "--source-shortcut-location=", "--disable-features=",
    "--enable-features=", "--window-size=", "--window-position=", "--app=",
)
_ID_RE = re.compile(r"^[a-pA-P]{32}$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_DOMAIN_ARG_RE = re.compile(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d+)?(?:[/?#].*)?$")
_URL_ARG_RE = re.compile(r"(?i)^(?:https?|ftp)://")
_ENV_RESIDUE_RE = re.compile(r"%[^%\s]+%")
_REMOTE_RE = re.compile(r"(?i)(?:https?|ftp)://|\\\\[A-Za-z0-9_.$%-]+\\")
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


# ------------------------------------------------------------------ path helpers
def _norm_path(path: str) -> str:
    try:
        text = str(path).strip().strip('"').replace("/", "\\")
        return os.path.normcase(os.path.abspath(os.path.expandvars(text)))
    except (OSError, ValueError):
        return ""


def _under_root(target: str, root: str) -> bool:
    if not target or not root:
        return False
    clean = root.rstrip("\\/")
    return bool(clean) and (target == clean or target.startswith(clean + os.sep))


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
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    drive = os.environ.get("SystemDrive") or "C:"
    public = os.environ.get("PUBLIC") or os.path.join(drive + os.sep, "Users", "Public")
    for value in (os.path.join(system_root, "Temp"), public):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return roots


def _user_writable_roots() -> list[str]:
    return _roots_from_env(("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"))


def _program_files_roots() -> list[str]:
    return _roots_from_env(("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"))


def _classify_path(path: str, *, remote: bool = False) -> str:
    if remote:
        return "remote"
    target = _norm_path(path)
    if not target:
        return ""
    for root in _staging_roots():
        if _under_root(target, root):
            return "staging"
    for root in _user_writable_roots():
        if _under_root(target, root):
            return "user_writable"
    for root in _program_files_roots():
        if _under_root(target, root):
            return "program_files"
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    if _under_root(target, _norm_path(system_root)):
        return "system"
    return "other"


def _file_exists(record: dict[str, Any], key: str, target: str, remote: bool) -> bool | None:
    exists_raw = record.get(key)
    if isinstance(exists_raw, bool):
        return exists_raw
    if target and not remote and not _ENV_RESIDUE_RE.search(target):
        try:
            return bool(os.path.isfile(target))
        except OSError:
            return False
    return None


def _host_of(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            host = urlparse(text).hostname or ""
            if host:
                return host.lower().rstrip(".")
        except ValueError:
            pass
    return ""


def _tokenize_args(text: str) -> list[str]:
    tokens: list[str] = []
    current = ""
    quote = ""
    for ch in str(text or ""):
        if quote:
            if ch == quote:
                quote = ""
            else:
                current += ch
            continue
        if ch in ("\"", "'"):
            quote = ch
            continue
        if ch.isspace():
            if current:
                tokens.append(current)
                current = ""
            continue
        current += ch
    if current:
        tokens.append(current)
    return tokens


# ------------------------------------------------------------------ analyzers
def analyze_external_extension(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条浏览器外部扩展注册项（External Extensions）。"""
    if not isinstance(record, dict):
        raise TypeError("外部扩展记录必须是字典")
    browser = str(record.get("browser") or "Chrome").strip()
    ext_id = str(record.get("extension_id") or record.get("id") or "").strip()
    raw_path = str(record.get("path") or "").strip()
    update_url = str(record.get("update_url") or "").strip()
    version = str(record.get("version") or "").strip()
    location = str(record.get("location") or f"HKLM\\{BROWSER_EXTENSION_KEYS[0][1]}\\{ext_id}")
    row = _base_row("external_extension", f"{browser} 外部扩展 · {ext_id or '(缺少ID)'}", location)
    row.update({
        "browser": browser,
        "extension_id": ext_id,
        "crx_path": raw_path,
        "update_url": update_url,
        "version": version,
        "hives": [str(item) for item in (record.get("hives") or [])],
        "views": [str(item) for item in (record.get("views") or [])],
    })
    row["value"] = " ; ".join(part for part in (
        f"path={raw_path}" if raw_path else "",
        f"update_url={update_url}" if update_url else "",
        f"version={version}" if version else "",
    ) if part)
    if not ext_id:
        row["severity"] = "invalid"
        row["issues"].append("empty_extension_id")
        row["reasons"].append("外部扩展注册项缺少扩展 ID（失效/损坏，不计入风险）")
        return _finish(row)
    if not _ID_RE.match(ext_id):
        row["severity"] = "invalid"
        row["issues"].append("invalid_extension_id")
        row["reasons"].append(
            f"外部扩展 ID 不是标准 32 位 a-p 字母格式（浏览器不会加载该注册项）：{ext_id[:48]}")
        return _finish(row)
    if not raw_path and not update_url:
        row["severity"] = "invalid"
        row["issues"].append("missing_extension_source")
        row["reasons"].append("外部扩展注册项既无 path 也无 update_url（失效/损坏，不计入风险）")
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

    if update_url:
        host = _host_of(update_url)
        allowed = STORE_UPDATE_HOSTS.get(browser, STORE_UPDATE_HOSTS[""])
        if host and host in allowed:
            add("low", "external_extension_store_update",
                f"外部扩展通过官方商店更新源自动安装（{host}），请确认是否为本人安装的软件写入：{ext_id}")
        elif host:
            add("high", "external_extension_external_update",
                f"外部扩展更新源不是官方商店（{host}），浏览器可自动安装/更新非商店扩展：{update_url[:140]}")
        else:
            add("medium", "external_extension_unusual_update",
                f"外部扩展 update_url 格式异常（非 http/https 地址）：{update_url[:120]}")

    loc = ""
    exists: bool | None = None
    if raw_path:
        remote = bool(_REMOTE_RE.search(raw_path) or raw_path.startswith("\\\\"))
        loc = _classify_path(raw_path, remote=remote)
        row["location_class"] = loc
        row["target"] = _norm_path(raw_path) if not remote else raw_path
        exists = _file_exists(record, "exists", raw_path, remote)
        row["exists"] = exists
        if loc == "remote":
            add("high", "external_extension_remote_path",
                f"外部扩展 path 指向远程路径：{raw_path[:160]}")
        elif loc == "staging":
            add("high", "external_extension_staging_path",
                f"外部扩展 CRX 位于临时/下载/公共可写目录，易被替换并在浏览器启动时加载：{raw_path[:160]}")
        elif loc == "user_writable":
            add("medium", "external_extension_user_writable",
                f"外部扩展 CRX 位于用户可写目录，普通用户可替换，浏览器启动时会加载：{raw_path[:160]}")
        elif loc == "program_files":
            add("low", "external_extension_program_files",
                f"外部扩展由已安装软件通过注册表注册（Program Files），请确认是否为本人安装：{raw_path[:160]}")
        elif loc in ("other", "system"):
            add("low", "external_extension_nonstandard_dir",
                f"外部扩展位于非标准目录，请确认来源：{raw_path[:160]}")
        ext = os.path.splitext(raw_path.replace("\\", "/"))[1].lower()
        if ext != ".crx":
            add("medium", "external_extension_non_crx",
                f"外部扩展 path 未指向 .crx 文件（{ext or '无扩展名'}），可能为解包目录或可执行文件：{raw_path[:160]}")
        if exists is False:
            current = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
            if current in ("none", "low"):
                row["severity"] = "invalid"
                row["issues"] = issues + ["missing_extension_crx"]
                row["reasons"] = [f"外部扩展 CRX 文件不存在（失效/残留，不计入风险）：{raw_path[:160]}"]
                return _finish(row)
            reasons.append(f"外部扩展 CRX 文件当前不存在：{raw_path[:160]}")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append("外部扩展注册项未发现风险（正常）")
    return _finish(row)


def analyze_browser_shortcut(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条浏览器快捷方式（目标与命令行参数）。"""
    if not isinstance(record, dict):
        raise TypeError("浏览器快捷方式记录必须是字典")
    shortcut = str(record.get("shortcut_path") or record.get("path") or "").strip()
    target_raw = str(record.get("target") or "").strip()
    arguments = str(record.get("arguments") or record.get("args") or "").strip()
    browser = str(record.get("browser") or "").strip()
    location = str(record.get("location") or shortcut or "browser shortcut")
    filename = os.path.basename(shortcut.replace("\\", "/")) if shortcut else (browser or "浏览器快捷方式")
    row = _base_row("browser_shortcut", f"{browser or '浏览器'} · {filename}", location)
    row["shortcut_path"] = shortcut
    row["arguments"] = arguments
    row["browser"] = browser
    row["value"] = f'"{target_raw}" {arguments}'.strip() if target_raw else arguments
    if not target_raw and not arguments:
        row["severity"] = "invalid"
        row["issues"].append("missing_browser_shortcut")
        row["reasons"].append("浏览器快捷方式记录缺少目标与参数（失效/损坏，不计入风险）")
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

    if not target_raw:
        row["severity"] = "invalid"
        row["issues"].append("missing_shortcut_target")
        row["reasons"].append("浏览器快捷方式目标无法解析（失效/损坏，不计入风险）")
        return _finish(row)
    target_text = target_raw.strip().strip('"')
    remote_target = bool(_REMOTE_RE.search(target_text) or target_text.startswith("\\\\"))
    target = target_text if remote_target else _norm_path(target_text)
    row["target"] = target
    base = os.path.basename(target.replace("/", "\\")).lower() if target else ""
    if not browser:
        browser = base
        row["browser"] = browser
    target_loc = _classify_path(target_text, remote=remote_target)
    row["location_class"] = target_loc
    exists = _file_exists(record, "exists", target, remote_target)
    row["exists"] = exists
    if target_loc == "remote":
        add("high", "browser_target_remote",
            f"浏览器快捷方式指向远程/UNC 程序：{target_text[:160]}")
    elif target_loc == "staging":
        add("high", "browser_target_staging",
            f"浏览器快捷方式指向临时/下载/公共可写目录中的程序（可能是仿冒浏览器）：{target[:160]}")
    elif target_loc == "user_writable":
        add("low", "browser_target_user_writable",
            f"浏览器程序位于用户可写目录（360 浏览器用户级安装/便携版或仿冒程序，请确认）：{target[:160]}")
    elif target_loc in ("other", "program_data"):
        add("low", "browser_target_nonstandard_dir",
            f"浏览器程序位于非标准安装目录，请确认来源：{target[:160]}")

    tokens = _tokenize_args(arguments)
    index = 0
    positional_urls: list[str] = []

    def flag_value(flag: str) -> str:
        nonlocal index
        if "=" in flag:
            return flag.split("=", 1)[1].strip().strip('"')
        if index + 1 < len(tokens) and not tokens[index + 1].startswith("-"):
            index += 1
            return tokens[index].strip().strip('"')
        return ""

    while index < len(tokens):
        raw_token = tokens[index]
        token = raw_token.strip()
        low = token.lower()
        base_flag = low.split("=", 1)[0]
        if base_flag in ("--load-extension", "--disable-extensions-except"):
            value = flag_value(token)
            for item in [part.strip() for part in value.split(",") if part.strip()]:
                remote_item = bool(_REMOTE_RE.search(item))
                loc = _classify_path(item, remote=remote_item)
                if loc in ("staging", "remote"):
                    add("high", "shortcut_load_extension_writable",
                        f"浏览器快捷方式通过 {base_flag} 加载临时/远程扩展：{item[:140]}")
                elif loc == "user_writable":
                    add("high", "shortcut_load_extension_writable",
                        f"浏览器快捷方式通过 {base_flag} 加载用户可写目录扩展，可被替换劫持：{item[:140]}")
                elif item:
                    add("medium", "shortcut_load_extension",
                        f"浏览器快捷方式通过 {base_flag} 加载扩展（非常规用户快捷方式参数），请确认来源：{item[:140]}")
        elif base_flag in ("--proxy-server", "--proxy-pac-url"):
            value = flag_value(token)
            if base_flag == "--proxy-pac-url":
                remote_item = bool(_REMOTE_RE.search(value))
                loc = _classify_path(value, remote=remote_item) if value else ""
                if loc in ("staging", "user_writable", "remote"):
                    add("high", "shortcut_proxy_override",
                        f"浏览器快捷方式通过 --proxy-pac-url 指定用户可写/远程 PAC 脚本：{value[:140]}")
                else:
                    add("medium", "shortcut_proxy_override",
                        f"浏览器快捷方式强制指定 PAC 代理：{value[:140]}")
            else:
                add("medium", "shortcut_proxy_override",
                    f"浏览器快捷方式强制指定代理服务器（浏览器流量经该代理）：{value[:140]}")
        elif base_flag == "--host-resolver-rules":
            value = flag_value(token)
            add("medium", "shortcut_dns_override",
                f"浏览器快捷方式通过 --host-resolver-rules 覆盖域名解析：{value[:140]}")
        elif base_flag in ("--remote-debugging-port", "--remote-debugging-address"):
            value = flag_value(token)
            if base_flag == "--remote-debugging-port" and value and value != "0":
                add("medium", "shortcut_remote_debugging",
                    f"浏览器快捷方式开启远程调试端口（{value}），其他本地程序可控制浏览器会话")
        elif base_flag in ("--homepage", "--home-page"):
            value = flag_value(token)
            add("medium", "shortcut_homepage_override",
                f"浏览器快捷方式强制指定主页：{value[:140]}")
        elif base_flag == "--user-data-dir":
            value = flag_value(token)
            remote_item = bool(_REMOTE_RE.search(value))
            loc = _classify_path(value, remote=remote_item) if value else ""
            if loc == "remote":
                add("high", "shortcut_remote_user_data_dir",
                    f"浏览器快捷方式把用户数据目录指向远程路径：{value[:140]}")
            elif value:
                add("low", "shortcut_custom_user_data_dir",
                    f"浏览器快捷方式使用自定义用户数据目录（多账号/便携工具常见，请确认）：{value[:140]}")
        elif low in _UNSAFE_FLAGS or base_flag in _UNSAFE_FLAGS:
            add("medium", "shortcut_unsafe_flag",
                f"浏览器快捷方式包含降低安全性的参数：{token[:120]}")
        elif low.startswith("-"):
            pass  # 其他参数（含 --profile-directory/--incognito/--no-first-run 等）视为正常
        else:
            if _URL_ARG_RE.match(token) or _DOMAIN_ARG_RE.match(token):
                positional_urls.append(token)
        index += 1

    if positional_urls:
        add("medium", "shortcut_url_argument",
            f"浏览器快捷方式附带 URL 参数，启动时会打开指定页面（主页劫持常见手法），请确认：{positional_urls[0][:140]}")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append("浏览器快捷方式参数正常（无强制 URL/扩展/代理/调试端口等参数）")
    return _finish(row)


def analyze_browser_hijack_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("浏览器劫持巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "external_extension":
        return analyze_external_extension(record)
    if kind == "browser_shortcut":
        return analyze_browser_shortcut(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的浏览器劫持巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ enumeration
def _read_access(wow: int) -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY if wow == 64 else winreg.KEY_WOW64_32KEY
    return access


def _enum_subkeys(root: Any, path: str, access: int) -> list[str]:
    names: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, access) as key:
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


def _enum_values(root: Any, path: str, access: int) -> list[tuple[str, Any]]:
    values: list[tuple[str, Any]] = []
    try:
        with winreg.OpenKey(root, path, 0, access) as key:
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                index += 1
                values.append((str(name), value))
    except OSError:
        return []
    return values


def _enum_external_extensions() -> list[dict[str, Any]]:
    if winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER
    aggregated: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for hive_name, root in (("HKLM", hklm), ("HKCU", hkcu)):
        for browser, key_path in BROWSER_EXTENSION_KEYS:
            for wow in (64, 32):
                access = _read_access(wow)
                for ext_id in _enum_subkeys(root, key_path, access):
                    values = dict(_enum_values(root, f"{key_path}\\{ext_id}", access))
                    raw_path = str(values.get("path") or "").strip()
                    update_url = str(values.get("update_url") or "").strip()
                    version = str(values.get("version") or "").strip()
                    key = (browser, ext_id.lower(), raw_path.lower(), update_url.lower())
                    entry = aggregated.get(key)
                    if entry is None:
                        entry = {
                            "kind": "external_extension",
                            "browser": browser,
                            "extension_id": ext_id,
                            "path": raw_path,
                            "update_url": update_url,
                            "version": version,
                            "hives": [],
                            "views": [],
                            "location": f"{hive_name}\\{key_path}\\{ext_id}",
                        }
                        aggregated[key] = entry
                    if hive_name not in entry["hives"]:
                        entry["hives"].append(hive_name)
                    view = f"{wow}-bit"
                    if view not in entry["views"]:
                        entry["views"].append(view)
    return list(aggregated.values())


def _shortcut_roots() -> list[tuple[str, str]]:
    userprofile = os.environ.get("USERPROFILE") or ""
    appdata = os.environ.get("APPDATA") or ""
    programdata = os.environ.get("ProgramData") or ""
    public = os.environ.get("PUBLIC") or (
        os.path.join(os.environ.get("SystemDrive") or "C:", os.sep, "Users", "Public"))
    roots: list[tuple[str, str]] = []
    if userprofile:
        roots.append(("桌面", os.path.join(userprofile, "Desktop")))
    roots.append(("公共桌面", os.path.join(public, "Desktop")))
    if appdata:
        roots.append(("开始菜单", os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs")))
        roots.append(("任务栏固定", os.path.join(appdata, "Microsoft", "Internet Explorer", "Quick Launch",
                                              "User Pinned", "TaskBar")))
    if programdata:
        roots.append(("公共开始菜单", os.path.join(programdata, "Microsoft", "Windows", "Start Menu",
                                               "Programs")))
    seen: set[str] = set()
    result: list[tuple[str, str]] = []
    for label, path in roots:
        key = _norm_path(path)
        if key and key not in seen:
            seen.add(key)
            result.append((label, path))
    return result


def _enum_browser_shortcuts() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    walked = 0
    max_walk = 1500
    for label, root in _shortcut_roots():
        if not os.path.isdir(root):
            continue
        base_depth = root.rstrip("\\/").count(os.sep)
        try:
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames.sort()
                filenames.sort()
                if dirpath.rstrip("\\/").count(os.sep) - base_depth > 4:
                    dirnames[:] = []
                    continue
                for filename in filenames:
                    if not filename.lower().endswith(".lnk"):
                        continue
                    walked += 1
                    if walked > max_walk:
                        break
                    lnk_path = os.path.join(dirpath, filename)
                    try:
                        target, arguments = _resolve_lnk(lnk_path)
                    except Exception:  # noqa: BLE001 - 单个快捷方式解析失败跳过
                        continue
                    if not target:
                        continue
                    base = os.path.basename(str(target).replace("/", "\\")).lower()
                    if base not in BROWSER_EXES:
                        continue
                    records.append({
                        "kind": "browser_shortcut",
                        "shortcut_path": lnk_path,
                        "target": target,
                        "arguments": arguments or "",
                        "browser": base,
                        "root_label": label,
                        "location": lnk_path,
                    })
                    if len(records) >= 200:
                        return records
                if walked > max_walk:
                    break
        except OSError:
            continue
        if walked > max_walk:
            break
    return records


def enumerate_browser_hijacks() -> list[dict[str, Any]]:
    """只读枚举浏览器外部扩展注册项与浏览器快捷方式；不修改系统、不启动浏览器。"""
    records: list[dict[str, Any]] = []
    records.extend(_enum_external_extensions())
    records.extend(_enum_browser_shortcuts())
    return records


def audit_browser_hijacks(records: list[dict[str, Any]] | None = None, *,
                          limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检浏览器外部扩展与快捷方式劫持；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持浏览器快捷方式/外部扩展巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_browser_hijacks()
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
            analyzed.append(analyze_browser_hijack_record(record))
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
        "low_count": sum(1 for row in analyzed if row["severity"] == "low"),
        "skipped_count": skipped,
        "by_severity": by_severity,
        "external_extension_count": sum(1 for row in analyzed if row["kind"] == "external_extension"),
        "browser_shortcut_count": sum(1 for row in analyzed if row["kind"] == "browser_shortcut"),
        "note": "只读检查浏览器外部扩展注册项（Chrome/Edge/Chromium/Brave 的 External Extensions：path/update_url）"
                "与桌面/开始菜单/任务栏浏览器快捷方式的参数（强制 URL、--load-extension、代理、DNS 规则、调试端口、"
                "不安全参数等）；不修改注册表/快捷方式、不启动浏览器、不联网；外部扩展多为第三方软件（下载器/"
                "词典/浏览器助手）写入，请结合已安装软件确认。",
    }
