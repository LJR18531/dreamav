"""Firefox 策略与配置文件劫持只读巡检（新防护项目，补充 browser_guard 的 Edge/Chrome 覆盖）。

只读检查（不修改策略/配置/扩展，不启动浏览器、不联网、不执行脚本）：
- 策略来源：``HKLM/HKCU\\SOFTWARE\\Policies\\Mozilla\\Firefox`` 注册表树，以及 Firefox 安装目录下
  ``distribution\\policies.json``（Program Files / Program Files (x86) 的 Mozilla Firefox / ESR / Firefox）；
- 用户配置文件：读取 ``%APPDATA%\\Mozilla\\Firefox\\profiles.ini`` 与 ``Profiles\\*`` 下含
  ``prefs.js`` / ``user.js`` 的配置目录，解析 ``user_pref(...)`` 合并（user.js 覆盖 prefs.js）。

策略风险判定（对齐 browser_guard 的 Chrome/Edge 分级）：
- 强制手动代理（远端主机）或 PAC 自动代理（远端/用户可写/UNC）high；本地代理或无 PAC 地址的自动检测
  （WPAD）medium；``Mode=system``/``none`` 正常；
- 强制扩展：非 addons.mozilla.org 安装源 high，AMO 强制安装 medium；
- 强制主页/启动页（非 about:）medium；DoH 策略 medium；``DisableAppUpdate`` 禁用更新 medium。

配置文件风险判定（高置信、低误报）：
- 更新/扩展服务地址改为非 Mozilla 主机（app.update.url.override / extensions.update.url 等）high；
- PAC 指向用户可写目录/UNC high，PAC 远端 URL medium；手动代理指向远端主机 medium，仅本地代理正常；
- ``xpinstall.signatures.required=false`` 关闭扩展签名校验 medium；``general.config.filename`` 启用
  autoconfig 启动脚本 medium；非 Mozilla 主机的自定义 DoH（mode=2/3）medium；
- ``user.js`` 强制 http(s) 主页 low（预置覆盖，供确认）；其余普通偏好不告警。
"""
from __future__ import annotations

import json
import os
import re
from typing import Any
from urllib.parse import unquote, urlparse

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "firefox_policy": "Firefox 策略配置",
    "firefox_profile": "Firefox 配置文件",
}
FIREFOX_POLICY_KEY = r"SOFTWARE\Policies\Mozilla\Firefox"
MOZILLA_TRUSTED_HOSTS = ("mozilla.org", "mozilla.net", "mozilla.com")
UPDATE_URL_KEYS = (
    "app.update.url", "app.update.url.override", "extensions.update.url",
    "extensions.update.background.url", "extensions.getaddons.search.url",
)
PROFILE_NAMES = ("Mozilla Firefox", "Mozilla Firefox ESR", "Firefox", "Firefox ESR")
MAX_POLICY_JSON_BYTES = 256 * 1024
MAX_PREFS_BYTES = 16 * 1024 * 1024
MAX_USER_JS_BYTES = 512 * 1024
MAX_PROFILES = 40
_PREF_RE = re.compile(r'^user_pref\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*(.*)\)\s*;?\s*$')
_SCHEME_RE = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://")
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


# ------------------------------------------------------------------ helpers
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


def _classify_file_path(path: str) -> str:
    """返回 staging/user_writable/remote/system/other（用于 PAC 文件路径）。"""
    text = str(path or "").strip()
    if not text:
        return ""
    if text.startswith("\\\\") or text.startswith("//"):
        return "remote"
    target = _norm_path(text)
    if not target:
        return ""
    for root in _staging_roots():
        if _under_root(target, root):
            return "staging"
    for root in _user_writable_roots():
        if _under_root(target, root):
            return "user_writable"
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    if _under_root(target, _norm_path(system_root)):
        return "system"
    return "other"


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value if value is not None else "").strip().lower()
    return text in ("1", "true", "yes", "on", "enabled")


def _falsy(value: Any) -> bool:
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return value == 0
    text = str(value if value is not None else "").strip().lower()
    return text in ("0", "false", "no", "off", "disabled")


def _to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value if value is not None else "").strip()
    try:
        return int(text)
    except (TypeError, ValueError):
        return None


def _host_of(value: Any) -> str:
    """从 URL / host:port / [::1]:port / host 中提取小写主机名。"""
    text = str(value or "").strip().strip('"').strip()
    if not text:
        return ""
    if "://" in text:
        try:
            parsed = urlparse(text)
            host = parsed.hostname or ""
        except ValueError:
            host = ""
        if host:
            return host.strip("[]").lower().rstrip(".")
        text = re.sub(r"(?i)^[a-z][a-z0-9+.-]*://", "", text)
    text = text.split("/", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if text.startswith("["):
        end = text.find("]")
        if end > 0:
            return text[1:end].lower()
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            text = host
    return text.strip("[]").lower().rstrip(".")


def _is_local_host(host: str) -> bool:
    return host in ("localhost", "127.0.0.1", "::1", "0:0:0:0:0:0:0:1", "127.0.0.2")


def _is_mozilla_host(host: str) -> bool:
    if not host:
        return False
    return any(host == suffix or host.endswith("." + suffix) for suffix in MOZILLA_TRUSTED_HOSTS)


def _normalize_policy(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(key).lower(): _normalize_policy(value) for key, value in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_normalize_policy(item) for item in obj]
    return obj


def _sub(norm: dict[str, Any], key: str) -> dict[str, Any]:
    value = norm.get(key)
    return value if isinstance(value, dict) else {}


def _decode_bytes(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace").lstrip("\ufeff")
    if len(raw) >= 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":
        return raw.decode("utf-16-le", errors="replace").lstrip("\ufeff")
    return raw.decode("utf-8-sig", errors="replace")


def _read_text(path: str, max_bytes: int) -> tuple[str, int, str]:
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
    return _decode_bytes(raw), size, ""


# ------------------------------------------------------------------ policy analysis
def _classify_pac_url(pac_url: str) -> tuple[str, str, str]:
    """返回 (level, issue, reason) 用于 PAC 自动代理配置。"""
    raw = str(pac_url or "").strip()
    if not raw:
        return "medium", "firefox_pac_configured", "配置了 PAC 自动代理模式但未提供脚本地址（请确认）"
    low = raw.lower()
    if low.startswith("file://") or (not _SCHEME_RE.match(low) and (low.startswith("\\\\") or low.startswith("//") or re.match(r"^[a-z]:[\\/]", low))):
        if low.startswith("file://"):
            path = unquote(urlparse(raw).path or "")
            if re.match(r"^/[a-z]:/", path, re.IGNORECASE):
                path = path[1:]
            path = path.replace("/", "\\")
        else:
            path = raw
        loc = _classify_file_path(path)
        if loc in ("staging", "user_writable"):
            return ("high", "firefox_pac_hijack",
                    f"PAC 自动代理脚本位于用户可写/临时目录，可能被替换劫持：{path[:160]}")
        if loc == "remote":
            return ("high", "firefox_pac_hijack", f"PAC 自动代理脚本位于 UNC 共享路径：{raw[:160]}")
        return ("medium", "firefox_pac_configured",
                f"配置了本地 PAC 自动代理脚本（请确认来源）：{path[:160]}")
    if low.startswith(("http://", "https://", "ftp://")):
        host = _host_of(raw)
        if _is_local_host(host):
            return ("medium", "firefox_pac_configured",
                    f"PAC 自动代理脚本指向本机地址（请确认本机代理服务来源）：{raw[:160]}")
        return ("high", "firefox_pac_hijack",
                f"PAC 自动代理脚本指向远端地址（浏览器流量按远程脚本转发）：{raw[:160]}")
    return ("medium", "firefox_pac_configured", f"配置了非常规 PAC 自动代理地址（请确认）：{raw[:160]}")


def analyze_firefox_policy(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 Firefox 策略记录（注册表树或 policies.json）。"""
    if not isinstance(record, dict):
        raise TypeError("Firefox 策略记录必须是字典")
    source = str(record.get("source") or "registry").strip().lower()
    hive = str(record.get("hive") or "").strip().upper()
    if source == "registry":
        name = f"Firefox 策略（注册表 {hive or '?'}）"
        location = str(record.get("location") or f"{hive or 'HKLM'}\\{FIREFOX_POLICY_KEY}")
    else:
        name = "Firefox 策略（policies.json）"
        location = str(record.get("location") or record.get("path") or "distribution\\policies.json")
    row = _base_row("firefox_policy", name, location)
    row.update({"source": source, "hive": hive, "policy_path": str(record.get("path") or "")})
    parse_error = str(record.get("parse_error") or "").strip()
    if parse_error:
        row["severity"] = "invalid"
        row["issues"].append("invalid_firefox_policy")
        row["reasons"].append(f"Firefox 策略文件无法解析：{parse_error}（失效/损坏，不计入风险）")
        row["value"] = parse_error[:160]
        return _finish(row)
    raw_policy = record.get("policy")
    if not isinstance(raw_policy, dict):
        row["severity"] = "invalid"
        row["issues"].append("missing_firefox_policy")
        row["reasons"].append("Firefox 策略记录缺少策略内容（失效/损坏，不计入风险）")
        return _finish(row)
    norm = _normalize_policy(raw_policy)
    if not norm:
        row["reasons"].append("Firefox 策略为空（正常）")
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

    # 代理策略
    proxy = _sub(norm, "proxy")
    mode = str(proxy.get("mode") or "").strip().lower()
    proxy_hosts: list[tuple[str, str]] = []
    for key in ("httpproxy", "sslproxy", "ftpproxy", "socksproxy"):
        value = str(proxy.get(key) or "").strip()
        if value:
            proxy_hosts.append((key, value))
    pac_url = str(proxy.get("autoconfigurl") or "").strip()
    manual_mode = mode == "manual" or (not mode and (proxy_hosts or pac_url))
    if manual_mode and proxy_hosts:
        remote_hosts = [(key, value) for key, value in proxy_hosts if not _is_local_host(_host_of(value))]
        if remote_hosts:
            key, value = remote_hosts[0]
            add("high", "firefox_policy_proxy",
                f"Firefox 策略强制手动代理（{key}={value[:100]}），浏览器流量不经系统代理，可能被代理监视/劫持，请确认来源")
        else:
            key, value = proxy_hosts[0]
            add("medium", "firefox_policy_proxy_local",
                f"Firefox 策略强制使用本地手动代理（{key}={value[:100]}），请确认来源")
    if pac_url or mode in ("autoconfig", "auto-config", "autoconfigurl"):
        level, issue, reason = _classify_pac_url(pac_url)
        add(level, issue, f"Firefox 策略强制 PAC 自动代理：{reason}" if pac_url else reason)
    elif mode in ("autodetect", "auto-detect", "wpad", "autodetectproxy"):
        add("medium", "firefox_policy_proxy_autodetect",
            "Firefox 策略强制自动检测代理（WPAD），可能被局域网劫持，请确认来源")

    # 强制主页/启动页
    home = _sub(norm, "homepage")
    home_url = str(home.get("url") or "").strip()
    if not home_url and isinstance(norm.get("homepage"), str):
        home_url = str(norm.get("homepage") or "").strip()
    if home_url and not home_url.lower().startswith("about:"):
        add("medium", "firefox_policy_homepage",
            f"Firefox 策略强制主页/启动页地址：{home_url[:160]}；用户可能无法改回，请确认来源")

    # 强制安装扩展
    extensions = _sub(norm, "extensions")
    install = extensions.get("install")
    install_urls: list[str] = []
    if isinstance(install, str) and install.strip():
        text = install.strip()
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
            if isinstance(parsed, list):
                install_urls = [str(item).strip() for item in parsed if str(item).strip()]
            else:
                install_urls = [text]
        else:
            install_urls = [text]
    elif isinstance(install, (list, tuple)):
        install_urls = [str(item).strip() for item in install if str(item).strip()]
    elif isinstance(install, dict):
        install_urls = [str(item).strip() for _k, item in sorted(install.items())
                        if isinstance(item, str) and item.strip()]
    for url in install_urls[:10]:
        host = _host_of(url)
        if host == "addons.mozilla.org":
            add("medium", "firefox_policy_force_extension",
                f"Firefox 策略强制安装 AMO 扩展：{url[:140]}；请确认是否为管理员部署")
        else:
            add("high", "firefox_policy_force_extension_external",
                f"Firefox 策略强制从非官方源安装扩展（{host or '未知主机'}）：{url[:140]}")

    # 安全 DNS（DoH）策略
    doh = _sub(norm, "dnsoverhttps")
    doh_enabled = doh.get("enabled")
    provider = str(doh.get("providerurl") or "").strip()
    if provider or _truthy(doh_enabled):
        add("medium", "firefox_policy_doh",
            f"Firefox 策略指定安全 DNS（DoH）配置（Enabled={doh_enabled if doh_enabled is not None else '未设置'}；"
            f"ProviderURL={provider[:120] or '(空)'}），会绕过系统 DNS/hosts；若 DoH 不可达可能导致网页打不开，请确认来源")

    # 禁用浏览器更新
    if _truthy(norm.get("disableappupdate")):
        add("medium", "firefox_policy_updates_disabled",
            "Firefox 策略禁用浏览器自动更新（DisableAppUpdate），会延迟安全补丁，请确认是否为受管理环境需要")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append("Firefox 策略未发现强制代理/扩展/主页/DoH 或禁用更新配置（正常）")
    keys = ", ".join(sorted(norm)[:8])
    row["value"] = f"策略项：{keys}" + ("…" if len(norm) > 8 else "")
    return _finish(row)


# ------------------------------------------------------------------ profile analysis
def _parse_pref_lines(text: str) -> dict[str, Any]:
    prefs: dict[str, Any] = {}
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("user_pref("):
            continue
        match = _PREF_RE.match(line)
        if not match:
            continue
        name = match.group(1).replace('\\"', '"')
        raw_value = match.group(2).strip().rstrip(";").strip()
        try:
            value = json.loads(raw_value)
        except ValueError:
            value = raw_value.strip('"')
        prefs[name] = value
    return prefs


def analyze_firefox_profile(record: dict[str, Any]) -> dict[str, Any]:
    """分析一个 Firefox 配置目录（prefs.js + user.js）；可传入文本离线分析。"""
    if not isinstance(record, dict):
        raise TypeError("Firefox 配置文件记录必须是字典")
    path = str(record.get("profile_path") or record.get("path") or "").strip()
    location = str(record.get("location") or path or "Firefox profile")
    name = os.path.basename(path.rstrip("\\/")) if path else "(离线配置)"
    row = _base_row("firefox_profile", name or "(未知配置)", location)
    row["profile_path"] = path
    prefs_text = record.get("prefs_text") if isinstance(record.get("prefs_text"), str) else None
    user_text = record.get("user_js_text") if isinstance(record.get("user_js_text"), str) else None

    if prefs_text is None or user_text is None:
        if not path:
            row["severity"] = "invalid"
            row["issues"].append("missing_firefox_profile")
            row["reasons"].append("Firefox 配置记录缺少路径与文本内容（失效/损坏，不计入风险）")
            return _finish(row)
        if not os.path.isdir(path):
            row["severity"] = "invalid"
            row["issues"].append("missing_firefox_profile")
            row["reasons"].append(f"Firefox 配置目录不存在：{path}（失效/损坏，不计入风险）")
            return _finish(row)
        if prefs_text is None:
            prefs_path = os.path.join(path, "prefs.js")
            if os.path.isfile(prefs_path):
                text, _size, error = _read_text(prefs_path, MAX_PREFS_BYTES)
                if error:
                    row["severity"] = "invalid"
                    row["issues"].append("unreadable_firefox_prefs")
                    row["reasons"].append(f"prefs.js 读取失败：{error}（失效/损坏，不计入风险）")
                    return _finish(row)
                prefs_text = text
            else:
                prefs_text = ""
        if user_text is None:
            user_path = os.path.join(path, "user.js")
            if os.path.isfile(user_path):
                text, _size, error = _read_text(user_path, MAX_USER_JS_BYTES)
                if error:
                    row["severity"] = "invalid"
                    row["issues"].append("unreadable_firefox_userjs")
                    row["reasons"].append(f"user.js 读取失败：{error}（失效/损坏，不计入风险）")
                    return _finish(row)
                user_text = text
            else:
                user_text = ""
        if not prefs_text and not user_text:
            row["severity"] = "invalid"
            row["issues"].append("missing_firefox_prefs")
            row["reasons"].append("配置目录中不存在 prefs.js 或 user.js（失效/损坏，不计入风险）")
            return _finish(row)

    prefs = _parse_pref_lines(prefs_text)
    sources: dict[str, str] = {key: "prefs.js" for key in prefs}
    user_prefs = _parse_pref_lines(user_text)
    for key, value in user_prefs.items():
        prefs[key] = value
        sources[key] = "user.js"
    row["pref_count"] = len(prefs)
    row["user_js_count"] = len(user_prefs)

    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []
    hits: list[dict[str, Any]] = []

    def add(level: str, issue: str, reason: str, pref: str = "") -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)
        if pref and not any(hit["pref"] == pref and hit["issue"] == issue for hit in hits):
            hits.append({"severity": level, "issue": issue, "pref": pref, "source": sources.get(pref, "")})

    # 1) 更新/扩展服务地址被改为非 Mozilla 主机
    for key in UPDATE_URL_KEYS:
        value = prefs.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        host = _host_of(value)
        if host and not _is_mozilla_host(host):
            add("high", "firefox_update_url_hijack",
                f"Firefox 更新/扩展服务地址指向非 Mozilla 主机（{key} → {host}），可能劫持更新与扩展下载", key)

    # 2) 代理配置
    proxy_type = _to_int(prefs.get("network.proxy.type"))
    if proxy_type == 1:
        proxy_hosts: list[tuple[str, str]] = []
        for key in ("network.proxy.http", "network.proxy.ssl", "network.proxy.socks", "network.proxy.ftp"):
            value = prefs.get(key)
            if isinstance(value, str) and value.strip():
                proxy_hosts.append((key, value.strip()))
        remote_hosts = [(key, value) for key, value in proxy_hosts if not _is_local_host(_host_of(value))]
        if remote_hosts:
            key, value = remote_hosts[0]
            add("medium", "firefox_manual_proxy",
                f"Firefox 配置手动代理指向远端主机（{key}={_host_of(value) or value[:80]}），流量经该代理，"
                f"请确认是否为本人设置", key)
        elif proxy_hosts:
            reasons.append("Firefox 使用本地手动代理（如本机代理工具，正常）")
    elif proxy_type == 2:
        pac = prefs.get("network.proxy.autoconfig_url")
        pac_text = str(pac).strip() if isinstance(pac, str) else ""
        level, issue, reason = _classify_pac_url(pac_text)
        add(level, issue, f"Firefox 配置 PAC 自动代理：{reason}", "network.proxy.autoconfig_url")

    # 3) 关闭扩展签名校验
    if "xpinstall.signatures.required" in prefs and _falsy(prefs.get("xpinstall.signatures.required")):
        add("medium", "firefox_addon_signature_disabled",
            "Firefox 关闭了扩展签名强制校验（xpinstall.signatures.required=false），可加载未签名/篡改扩展，请确认来源",
            "xpinstall.signatures.required")

    # 4) autoconfig 启动脚本
    autoconfig = prefs.get("general.config.filename")
    if isinstance(autoconfig, str) and autoconfig.strip():
        add("medium", "firefox_autoconfig_enabled",
            f"Firefox 启用 autoconfig 启动脚本（general.config.filename={autoconfig.strip()[:80]}），"
            "启动时会从安装目录加载配置脚本，请确认来源", "general.config.filename")

    # 5) 自定义 DoH（绕过系统 DNS/hosts）
    trr_mode = _to_int(prefs.get("network.trr.mode"))
    trr_uri = prefs.get("network.trr.uri")
    if trr_mode in (2, 3) and isinstance(trr_uri, str) and trr_uri.strip():
        host = _host_of(trr_uri)
        if host and "mozilla" not in host:
            add("medium", "firefox_custom_doh",
                f"Firefox 启用自定义 DoH 解析（network.trr.mode={trr_mode}，服务器 {host}），"
                "会绕过系统 DNS/hosts，请确认来源", "network.trr.uri")

    # 6) user.js 强制设置 http(s) 主页（每次启动覆盖，供确认）
    homepage = prefs.get("browser.startup.homepage")
    if sources.get("browser.startup.homepage") == "user.js" and isinstance(homepage, str):
        low_home = homepage.strip().lower()
        if low_home.startswith(("http://", "https://")):
            add("low", "firefox_userjs_homepage",
                f"user.js 强制设置浏览器主页（每次启动覆盖）：{homepage.strip()[:120]}，请确认",
                "browser.startup.homepage")

    hit_names = ", ".join(sorted({hit["issue"] for hit in hits}))
    row["hits"] = hits
    row["value"] = (f"prefs {len(prefs)} 项 · user.js {len(user_prefs)} 项"
                    + (f" · 命中指标：{hit_names}" if hit_names else ""))
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"Firefox 配置未命中高置信劫持指标（正常，prefs {len(prefs)} 项 / user.js {len(user_prefs)} 项）")
    return _finish(row)


def analyze_firefox_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("Firefox 巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "firefox_policy":
        return analyze_firefox_policy(record)
    if kind == "firefox_profile":
        return analyze_firefox_profile(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的 Firefox 巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ enumeration
def _read_access() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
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


def _policy_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return _decode_bytes(value)
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return value


def _read_reg_tree(root: Any, path: str, access: int, depth: int = 0) -> dict[str, Any]:
    tree: dict[str, Any] = {}
    for name, value in _enum_values(root, path, access):
        if name:
            tree[name.lower()] = _policy_value(value)
    if depth >= 3:
        return tree
    for sub in _enum_subkeys(root, path, access):
        child = _read_reg_tree(root, f"{path}\\{sub}", access, depth + 1)
        if child:
            tree[sub.lower()] = child
    return tree


def _policies_json_paths() -> list[str]:
    candidates: list[str] = []
    roots: list[str] = []
    for env in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
        value = os.environ.get(env)
        if value:
            item = _norm_path(value)
            if item and item not in roots:
                roots.append(item)
    for root in roots:
        for name in PROFILE_NAMES:
            path = os.path.join(root, name, "distribution", "policies.json")
            key = _norm_path(path)
            if key and key not in {_norm_path(item) for item in candidates}:
                candidates.append(path)
    return [path for path in candidates if os.path.isfile(path)]


def _profile_dirs() -> list[str]:
    appdata = os.environ.get("APPDATA")
    if not appdata:
        return []
    base = os.path.join(appdata, "Mozilla", "Firefox")
    result: list[str] = []
    seen: set[str] = set()

    def add(path: str) -> None:
        if not path:
            return
        key = _norm_path(path)
        if not key or key in seen:
            return
        if not os.path.isdir(path):
            return
        if not (os.path.isfile(os.path.join(path, "prefs.js"))
                or os.path.isfile(os.path.join(path, "user.js"))):
            return
        seen.add(key)
        result.append(path)

    ini_path = os.path.join(base, "profiles.ini")
    if os.path.isfile(ini_path):
        text, _size, error = _read_text(ini_path, 64 * 1024)
        if not error:
            section: dict[str, str] = {}
            sections: list[dict[str, str]] = []
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line.startswith((";", "#")):
                    continue
                if line.startswith("[") and line.endswith("]"):
                    if section:
                        sections.append(section)
                    section = {}
                    continue
                if "=" in line:
                    key, value = line.split("=", 1)
                    section[key.strip().lower()] = value.strip()
            if section:
                sections.append(section)
            for sec in sections:
                rel_path = sec.get("path", "")
                if not rel_path:
                    continue
                if sec.get("isrelative", "1").strip() == "0":
                    add(rel_path)
                else:
                    add(os.path.join(base, rel_path))
    profiles_root = os.path.join(base, "Profiles")
    try:
        names = sorted(os.listdir(profiles_root))[:MAX_PROFILES]
    except OSError:
        names = []
    for name in names:
        add(os.path.join(profiles_root, name))
    return result[:MAX_PROFILES]


def enumerate_firefox() -> list[dict[str, Any]]:
    """只读枚举 Firefox 策略（注册表/policies.json）与用户配置目录；不启动浏览器。"""
    records: list[dict[str, Any]] = []
    if winreg is not None:
        hklm = winreg.HKEY_LOCAL_MACHINE
        hkcu = winreg.HKEY_CURRENT_USER
        access = _read_access()
        for hive_name, root in (("HKLM", hklm), ("HKCU", hkcu)):
            tree = _read_reg_tree(root, FIREFOX_POLICY_KEY, access)
            if tree:
                records.append({
                    "kind": "firefox_policy",
                    "source": "registry",
                    "hive": hive_name,
                    "policy": tree,
                    "location": f"{hive_name}\\{FIREFOX_POLICY_KEY}",
                })
    for path in _policies_json_paths():
        record: dict[str, Any] = {
            "kind": "firefox_policy",
            "source": "policies_json",
            "path": path,
            "location": path,
        }
        text, _size, error = _read_text(path, MAX_POLICY_JSON_BYTES)
        if error == "oversized":
            record["parse_error"] = f"文件超过 {MAX_POLICY_JSON_BYTES // 1024} KB 上限"
            records.append(record)
            continue
        if error:
            record["parse_error"] = error
            records.append(record)
            continue
        try:
            data = json.loads(text)
        except ValueError as exc:
            record["parse_error"] = f"JSON 解析失败：{exc}"
            records.append(record)
            continue
        if not isinstance(data, dict):
            record["parse_error"] = "JSON 顶层不是对象"
            records.append(record)
            continue
        payload = data.get("policies") if isinstance(data.get("policies"), dict) else data
        record["policy"] = payload
        records.append(record)
    for path in _profile_dirs():
        records.append({"kind": "firefox_profile", "profile_path": path, "location": path})
    return records


def audit_firefox(records: list[dict[str, Any]] | None = None, *,
                  limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 Firefox 策略与配置文件劫持；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持 Firefox 巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        if winreg is None:
            return {"ok": False, "error": "缺少 winreg 模块，无法读取策略注册表；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_firefox()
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
            analyzed.append(analyze_firefox_record(record))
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
        "policy_count": sum(1 for row in analyzed if row["kind"] == "firefox_policy"),
        "profile_count": sum(1 for row in analyzed if row["kind"] == "firefox_profile"),
        "note": "只读检查 Firefox 策略（HKLM/HKCU Policies\\Mozilla\\Firefox 与安装目录 distribution\\policies.json）"
                "与用户配置目录 prefs.js/user.js（强制代理/PAC、非 Mozilla 更新地址、关闭扩展签名、autoconfig、"
                "自定义 DoH、user.js 主页）；不修改策略/配置/扩展、不启动浏览器、不联网；"
                "普通用户设置的主页/代理/隐私 user.js（如 about:blank）不会报风险。",
    }
