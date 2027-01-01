"""浏览器策略与扩展劫持只读巡检（新防护项目）。

只读检查 Microsoft Edge / Google Chrome：
- 机器/用户策略注册表（HKLM/HKCU ``SOFTWARE\\Policies\\Microsoft\\Edge`` 与
  ``SOFTWARE\\Policies\\Google\\Chrome``）：强制主页/新标签页、强制启动页、
  强制安装扩展（ExtensionInstallForcelist）、浏览器级代理策略与 DoH 策略；
- 浏览器配置文件（Default / Profile N）的 ``Preferences`` / ``Secure Preferences``
  中的 ``extensions.settings``：第三方更新源扩展、解包/开发者模式扩展、远程路径扩展。

规则：
- 强制扩展更新源不是官方商店（Chrome Web Store / Edge 加载项商店）high；官方商店强制扩展 medium；
- 强制主页/新标签页、强制启动页 medium；浏览器级代理策略 high；DoH 策略 medium；
- 扩展更新源非官方 high；解包/开发者模式扩展 medium；官方商店正常扩展为 none；
- 已禁用扩展仅正常记录，不报风险。
本模块只读注册表与浏览器本地配置文件，不修改策略/主页/扩展，不联网、不执行扩展代码。
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "browser_policy": "浏览器策略配置",
    "browser_extension": "浏览器扩展",
}
BROWSERS = ("Edge", "Chrome")
POLICY_PATHS = {
    "Edge": r"SOFTWARE\Policies\Microsoft\Edge",
    "Chrome": r"SOFTWARE\Policies\Google\Chrome",
}
USER_DATA_DIRS = {
    "Edge": os.path.join("Microsoft", "Edge", "User Data"),
    "Chrome": os.path.join("Google", "Chrome", "User Data"),
}
OFFICIAL_UPDATE_HOSTS = {"clients2.google.com", "edge.microsoft.com", "chrome.google.com"}
POLICY_VALUE_NAMES = (
    "HomepageLocation", "NewTabPageLocation", "RestoreOnStartup",
    "ProxyMode", "ProxyServer", "ProxyPacUrl",
    "DnsOverHttpsMode", "DnsOverHttpsTemplates",
)
POLICY_SUBKEYS = ("RestoreOnStartupURLs", "ExtensionInstallForcelist")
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


def _lower_dict(values: Any) -> dict[str, str]:
    if not isinstance(values, dict):
        return {}
    return {str(key).lower(): str(value if value is not None else "").strip() for key, value in values.items()}


def _lower_lists(values: Any) -> dict[str, list[str]]:
    if not isinstance(values, dict):
        return {}
    result: dict[str, list[str]] = {}
    for key, raw in values.items():
        if isinstance(raw, (list, tuple)):
            result[str(key).lower()] = [str(item).strip() for item in raw if str(item).strip()]
        elif raw not in (None, ""):
            result[str(key).lower()] = [str(raw).strip()]
    return result


def _update_host(url: str) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "https://" + text
    try:
        return (urlparse(text).hostname or "").lower()
    except ValueError:
        return ""


def _is_official_update_url(url: str) -> bool:
    host = _update_host(url)
    if not host:
        return True
    if host in OFFICIAL_UPDATE_HOSTS:
        return True
    return host.endswith(".google.com") or host.endswith(".microsoft.com") or host.endswith(".googleapis.com")


def analyze_browser_policy(record: dict[str, Any]) -> dict[str, Any]:
    """分析浏览器策略配置记录（可离线传入 values/subkeys）。"""
    if not isinstance(record, dict):
        raise TypeError("浏览器策略记录必须是字典")
    browser = str(record.get("browser") or "").strip()
    if record.get("values") is not None and not isinstance(record.get("values"), dict):
        row = _base_row("browser_policy", browser or "浏览器", str(record.get("location") or ""))
        row.update({"browser": browser, "values": {}, "subkeys": {}})
        row["severity"] = "invalid"
        row["issues"].append("invalid_browser_policy_fields")
        row["reasons"].append("浏览器策略记录 values 字段类型异常（应为字典），无法评估（失效/损坏）")
        return _finish(row)
    if record.get("subkeys") is not None and not isinstance(record.get("subkeys"), dict):
        row = _base_row("browser_policy", browser or "浏览器", str(record.get("location") or ""))
        row.update({"browser": browser, "values": _lower_dict(record.get("values")), "subkeys": {}})
        row["severity"] = "invalid"
        row["issues"].append("invalid_browser_policy_fields")
        row["reasons"].append("浏览器策略记录 subkeys 字段类型异常（应为字典），无法评估（失效/损坏）")
        return _finish(row)
    values = _lower_dict(record.get("values"))
    subkeys = _lower_lists(record.get("subkeys"))
    location = str(record.get("location") or f"HKLM\\{POLICY_PATHS.get(browser, '')}")
    row = _base_row("browser_policy", browser or "浏览器", location)
    row["browser"] = browser
    row["values"] = values
    row["subkeys"] = subkeys
    row["value"] = "; ".join(f"{key}={val}" for key, val in list(values.items())[:6] if val)
    if not browser:
        row["severity"] = "invalid"
        row["issues"].append("empty_browser_policy")
        row["reasons"].append("浏览器策略记录缺少浏览器名称（失效/损坏）")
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

    homepage = values.get("homepagelocation") or values.get("newtabpagelocation") or ""
    if homepage:
        add("medium", "browser_policy_homepage",
            f"{browser} 策略强制主页/新标签页地址：{homepage}；用户可能无法改回，请确认是否为本人/管理员设置")
    startup_urls = [url for url in (subkeys.get("restoreonstartupurls") or []) if url]
    if startup_urls:
        add("medium", "browser_policy_startup_urls",
            f"{browser} 策略强制启动页：{', '.join(startup_urls[:4])}；请确认来源，谨防首页劫持")
    forced = subkeys.get("extensioninstallforcelist") or []
    for item in forced:
        parts = [part.strip() for part in str(item).split(";")]
        ext_id = parts[0] if parts else ""
        update_url = parts[1] if len(parts) > 1 else ""
        label = ext_id or item
        if update_url and not _is_official_update_url(update_url):
            add("high", "browser_policy_force_extension_external",
                f"{browser} 策略强制安装扩展 {label}，更新源不是官方商店（{update_url}），可能被第三方控制/劫持")
        else:
            add("medium", "browser_policy_force_extension",
                f"{browser} 策略强制安装扩展 {label}（更新源：{update_url or '官方商店'}）；请确认是否为企业统一管理")
    proxy_mode = values.get("proxymode", "").lower()
    proxy_server = values.get("proxyserver", "")
    proxy_pac = values.get("proxypacurl", "")
    # direct/system 模式会忽略遗留的 ProxyServer/PAC 值，不应据此误报
    if proxy_mode == "direct":
        proxy_server = ""
        proxy_pac = ""
    elif proxy_mode == "system":
        proxy_server = ""
        proxy_pac = ""
    if proxy_mode not in ("", "system", "direct") or proxy_server or proxy_pac:
        add("high", "browser_policy_proxy",
            f"{browser} 策略覆盖了浏览器代理（模式：{proxy_mode or '未指定'}；服务器：{proxy_server or '(空)'}；"
            f"PAC：{proxy_pac or '(空)'}），浏览器流量可能被重定向，且不随系统代理设置变化")
    doh_mode = values.get("dnsoverhttpsmode", "").lower()
    doh_templates = values.get("dnsoverhttpstemplates", "")
    if doh_mode == "off":
        doh_templates = ""
    if doh_mode not in ("", "off") or doh_templates:
        add("medium", "browser_policy_doh",
            f"{browser} 策略指定了安全 DNS（DoH）配置（模式：{doh_mode or '未指定'}；模板：{doh_templates or '(空)'}），"
            "会绕过系统 DNS/hosts；若 DoH 不可达可能导致网页打不开，请确认来源")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"{browser} 未配置强制主页/扩展/代理/DoH 策略（或策略为默认）")
    return _finish(row)


def analyze_browser_extension(record: dict[str, Any]) -> dict[str, Any]:
    """分析单个浏览器扩展记录（来自 Preferences / Secure Preferences 或离线构造）。"""
    if not isinstance(record, dict):
        raise TypeError("浏览器扩展记录必须是字典")
    browser = str(record.get("browser") or "").strip()
    ext_id = str(record.get("extension_id") or record.get("id") or "").strip()
    name = str(record.get("name") or "").strip()
    version = str(record.get("version") or "").strip()
    update_url = str(record.get("update_url") or "").strip()
    path = str(record.get("path") or "").strip()
    location_num = record.get("location")
    state_raw = record.get("state")
    profile = str(record.get("profile") or "").strip()
    location = str(record.get("location_path") or record.get("source") or f"{browser} {profile}".strip())
    display = name or ext_id or "(未知扩展)"
    row = _base_row("browser_extension", display, location)
    row.update({"browser": browser, "extension_id": ext_id, "name": display, "version": version,
                "update_url": update_url, "extension_path": path, "location_code": location_num,
                "state": state_raw, "profile": profile})
    row["target"] = update_url or path
    row["value"] = f"{display}{(' ' + version) if version else ''} · {update_url or path or '(无路径)'}"
    if not browser or (not ext_id and not name):
        row["severity"] = "invalid"
        row["issues"].append("empty_browser_extension")
        row["reasons"].append("浏览器扩展记录缺少浏览器名称或扩展 ID/名称（失效/损坏）")
        return _finish(row)
    disabled = str(state_raw).strip() == "0" or str(record.get("enabled") or "").strip().lower() in ("0", "false")
    disable_reasons = record.get("disable_reasons")
    if isinstance(disable_reasons, (list, tuple, set, dict)) and len(disable_reasons) > 0:
        disabled = True
    elif isinstance(disable_reasons, int) and not isinstance(disable_reasons, bool) and disable_reasons != 0:
        disabled = True
    if disabled:
        row["severity"] = "none"
        row["reasons"].append("扩展已禁用（仅记录，不报风险）")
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

    unpacked = str(location_num) == "4" or (not update_url and bool(path))
    if path.startswith(("\\\\", "//")) or "://" in path:
        add("high", "browser_extension_remote_path",
            f"扩展 {display} 的加载路径位于远程/URL：{path[:160]}，可能加载远程代码")
    if update_url and not _is_official_update_url(update_url):
        add("high", "browser_extension_external_update",
            f"扩展 {display} 的更新源不是官方商店（{update_url}），可能被第三方服务器控制或劫持")
    if unpacked:
        add("medium", "browser_extension_unpacked",
            f"扩展 {display} 以解包/开发者模式或本地路径加载（{path or '无路径'}），可读取/修改网页内容，请确认是否本人安装")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"浏览器商店扩展（官方更新源）：{display}")
    return _finish(row)


def analyze_browser_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("浏览器巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "browser_policy":
        return analyze_browser_policy(record)
    if kind == "browser_extension":
        return analyze_browser_extension(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的浏览器巡检记录类型（失效/损坏）")
    return _finish(row)


def _access_read() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _decode_reg_value(value: Any) -> str:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-16-le", errors="replace").rstrip("\x00")
        except Exception:  # noqa: BLE001
            return value.decode("utf-8", errors="replace")
    return str(value if value is not None else "")


def _read_reg_values(root: Any, path: str) -> dict[str, str]:
    if winreg is None:
        return {}
    values: dict[str, str] = {}
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                index += 1
                if name:
                    values[str(name)] = _decode_reg_value(value)
    except OSError:
        return {}
    return values


def _read_reg_subkey_values(root: Any, path: str) -> list[str]:
    if winreg is None:
        return []
    values: list[tuple[str, str]] = []
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                index += 1
                if value is None:
                    continue
                text = str(value).strip()
                if text:
                    values.append((str(name), text))
    except OSError:
        return []
    values.sort(key=lambda item: (len(item[0]), item[0]))
    return [value for _name, value in values]


def _registry_key_exists(root: Any, path: str) -> bool:
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(root, path, 0, _access_read()):
            return True
    except OSError:
        return False


def _read_extension_entries(browser: str, base: Path) -> list[dict[str, Any]]:
    records: dict[tuple[str, str, str], dict[str, Any]] = {}
    if not base.is_dir():
        return []
    profiles: list[Path] = []
    default_profile = base / "Default"
    if default_profile.is_dir():
        profiles.append(default_profile)
    try:
        for child in sorted(base.iterdir()):
            if child.is_dir() and child.name.startswith("Profile ") and child not in profiles:
                profiles.append(child)
    except OSError:
        pass
    for profile_dir in profiles:
        for filename in ("Preferences", "Secure Preferences"):
            prefs_path = profile_dir / filename
            if not prefs_path.is_file():
                continue
            try:
                if prefs_path.stat().st_size > 32 * 1024 * 1024:
                    continue
                data = json.loads(prefs_path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            extensions = data.get("extensions")
            settings = extensions.get("settings") if isinstance(extensions, dict) else None
            if not isinstance(settings, dict):
                continue
            for ext_id, row in settings.items():
                if not isinstance(row, dict):
                    continue
                manifest = row.get("manifest") if isinstance(row.get("manifest"), dict) else {}
                location_code = row.get("location")
                update_url = str(row.get("update_url") or manifest.get("update_url") or "").strip()
                path = str(row.get("path") or "").strip()
                # 内置组件扩展（location 5/10）且无第三方更新源时忽略，避免系统扩展噪声
                if location_code in (5, "5", 10, "10") and not update_url:
                    continue
                if not update_url and location_code not in (4, "4") and not path:
                    continue
                name = str(manifest.get("name") or row.get("name") or "").strip()
                if name.startswith("__MSG_") and name.endswith("__"):
                    name = ""
                key = (browser, profile_dir.name, str(ext_id))
                records[key] = {
                    "kind": "browser_extension",
                    "browser": browser,
                    "profile": profile_dir.name,
                    "extension_id": str(ext_id),
                    "name": name or str(ext_id),
                    "version": str(manifest.get("version") or "").strip(),
                    "update_url": update_url,
                    "path": path,
                    "location": location_code,
                    "state": row.get("state"),
                    "disable_reasons": row.get("disable_reasons"),
                    "location_path": str(prefs_path),
                }
    return list(records.values())


def enumerate_browser_settings() -> list[dict[str, Any]]:
    """只读枚举 Edge/Chrome 策略与扩展配置；不修改任何浏览器设置。"""
    if os.name != "nt" or winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER
    local_app_data_raw = os.environ.get("LOCALAPPDATA") or ""
    local_app_data = Path(local_app_data_raw) if local_app_data_raw else None
    records: list[dict[str, Any]] = []
    for browser in BROWSERS:
        policy_path = POLICY_PATHS[browser]
        found_values: dict[str, str] = {}
        found_subkeys: dict[str, list[str]] = {}
        sources: list[str] = []
        key_seen = False
        for hive_name, root in (("HKLM", hklm), ("HKCU", hkcu)):
            if not _registry_key_exists(root, policy_path):
                continue
            key_seen = True
            sources.append(f"{hive_name}\\{policy_path}")
            raw_values = _read_reg_values(root, policy_path)
            for name in POLICY_VALUE_NAMES:
                for actual, value in raw_values.items():
                    if actual.lower() == name.lower() and str(value).strip():
                        found_values[actual] = str(value).strip()
            for sub in POLICY_SUBKEYS:
                items = _read_reg_subkey_values(root, f"{policy_path}\\{sub}")
                if items:
                    found_subkeys[sub] = items
        user_data = (local_app_data / USER_DATA_DIRS[browser]) if local_app_data is not None else None
        has_user_data = bool(user_data is not None and user_data.is_dir())
        if key_seen or has_user_data:
            records.append({
                "kind": "browser_policy",
                "browser": browser,
                "values": found_values,
                "subkeys": found_subkeys,
                "location": " ; ".join(sources) if sources else f"未配置 {browser} 策略注册表",
            })
        if has_user_data and user_data is not None:
            records.extend(_read_extension_entries(browser, user_data))
    return records


def audit_browser_settings(records: list[dict[str, Any]] | None = None, *,
                           limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检浏览器策略与扩展劫持线索；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持浏览器策略/扩展巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_browser_settings()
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
            analyzed.append(analyze_browser_record(record))
        except Exception:  # noqa: BLE001
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower()))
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
        "policy_count": sum(1 for row in analyzed if row["kind"] == "browser_policy"),
        "extension_count": sum(1 for row in analyzed if row["kind"] == "browser_extension"),
        "note": "只读检查 Edge/Chrome 策略注册表（强制主页/启动页/扩展/代理/DoH）与配置文件中的扩展条目，"
                "不修改浏览器设置、不联网、不执行扩展代码；企业统一策略与本人安装的扩展请结合环境确认。",
    }
