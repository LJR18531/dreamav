"""DNS / NRPT / 浏览器安全 DNS (DoH) 只读劫持巡检（新防护项目）。

只读检查：
- 各网卡 IPv4/IPv6 DNS 服务器配置（静态 ``NameServer`` 与 DHCP 下发 ``DhcpNameServer``）：
  DNS 指向回环地址 medium；启用 DHCP 时静态 DNS 覆盖 DHCP 下发 DNS low（可能手动设置或代理工具接管）；
  服务器地址格式异常 medium；校验失败/空配置 invalid；
- 全局 DNS 覆盖（``Tcpip\\Parameters\\NameServer`` / ``Tcpip6\\Parameters\\NameServer``）非空 high；
- DNS 组策略强制指定 DNS 服务器（``Policies\\Microsoft\\Windows NT\\DNSClient\\NameServers``）high；
- NRPT 名称解析策略（``Dnscache\\Parameters\\DnsPolicyConfig``）：通配规则 high、针对安全厂商/系统更新
  等敏感域名的规则 high、其他带自定义 DNS 服务器的规则 medium、仅策略规则 low；
- Microsoft Edge / Google Chrome ``Local State`` 中的 ``dns_over_https`` 配置：强制外部 DoH medium，
  自动外部 DoH low（可能绕过系统 DNS/hosts；若该 DoH 服务不可达会导致网页打不开）。
本模块不修改注册表、不修改浏览器配置、不发起 DNS/网络请求。
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from typing import Any
from urllib.parse import urlparse

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "dns_interface": "网卡 DNS 服务器",
    "dns_global": "全局 DNS 覆盖",
    "dns_policy": "DNS 组策略覆盖",
    "nrpt_rule": "NRPT 名称解析策略",
    "browser_doh": "浏览器安全 DNS (DoH)",
}
TCPIP4_INTERFACES = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
TCPIP6_INTERFACES = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces"
TCPIP4_PARAMS = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
TCPIP6_PARAMS = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters"
DNS_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
NRPT_KEY = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
SENSITIVE_DOMAINS = (
    "windowsupdate.com", "update.microsoft.com", "microsoft.com", "windows.com",
    "windowsdefender.com", "wdcp.microsoft.com", "msftconnecttest.com", "msftncsi.com",
    "verisign.com", "digicert.com", "globalsign.com", "symantec.com",
    "kaspersky.com", "huorong.cn", "360.cn", "virustotal.com", "github.com",
    "githubusercontent.com",
)
_BROWSER_DOH_PATHS = (
    ("Edge", os.path.join("Microsoft", "Edge", "User Data", "Local State")),
    ("Chrome", os.path.join("Google", "Chrome", "User Data", "Local State")),
)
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


def _add_candidate(row: dict[str, Any], candidates: list[str], level: str,
                   issue: str, reason: str) -> None:
    candidates.append(level)
    if issue not in row["issues"]:
        row["issues"].append(issue)
    if reason not in row["reasons"]:
        row["reasons"].append(reason)


def _pick(candidates: list[str]) -> str:
    if not candidates:
        return "none"
    return max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0))


def parse_dns_servers(text: Any) -> tuple[list[str], list[str]]:
    """解析 DNS 服务器列表（逗号/分号/空白分隔），返回（合法地址, 非法项）。"""
    raw = str(text or "").strip()
    if not raw:
        return [], []
    valid: list[str] = []
    invalid: list[str] = []
    for token in re.split(r"[,;\s]+", raw):
        item = token.strip().strip("[]")
        if not item:
            continue
        probe = item.split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(probe)
        except ValueError:
            invalid.append(item)
            continue
        # 保留原始作用域（若为 IPv6 链路本地地址），并用标准形式输出
        display = f"{ip_obj.compressed}%{item.split('%', 1)[1]}" if "%" in item else ip_obj.compressed
        if display not in valid:
            valid.append(display)
    return valid, invalid


def _is_loopback_or_unspecified(server: str) -> bool:
    probe = str(server or "").split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(probe)
    except ValueError:
        return False
    return bool(ip_obj.is_loopback or ip_obj.is_unspecified)


def _safe_url_host(url: str) -> str:
    """容错提取 URL 主机名；畸形 URL（如 ``https://[::1``）返回空字符串而不是抛异常。"""
    text = str(url or "").strip()
    try:
        parsed = urlparse(text)
        return (parsed.hostname or "").lower()
    except ValueError:
        return ""


def _is_loopback_host(host: str) -> bool:
    value = str(host or "").strip().lower().strip("[]")
    if not value:
        return False
    if value == "localhost":
        return True
    try:
        return bool(ipaddress.ip_address(value).is_loopback)
    except ValueError:
        return False


def _is_sensitive_namespace(namespace: str) -> bool:
    value = str(namespace or "").strip().lower().strip(".")
    if not value:
        return False
    value = value.lstrip(".")
    return any(value == domain or value.endswith("." + domain) for domain in SENSITIVE_DOMAINS)


def analyze_dns_interface(record: dict[str, Any]) -> dict[str, Any]:
    """分析单个网卡 DNS 配置记录（静态 NameServer 与 DHCP 下发 DNS）。"""
    family = str(record.get("family") or "ipv4").strip().lower()
    interface_id = str(record.get("interface_id") or "").strip()
    name_server = str(record.get("name_server") or "").strip()
    dhcp_server = str(record.get("dhcp_name_server") or "").strip()
    enable_dhcp_raw = record.get("enable_dhcp")
    enable_dhcp = bool(enable_dhcp_raw) if isinstance(enable_dhcp_raw, bool) else str(enable_dhcp_raw).strip() in ("1", "true", "True")
    base = TCPIP4_INTERFACES if family == "ipv4" else TCPIP6_INTERFACES
    location = str(record.get("location") or f"HKLM\\{base}\\{interface_id}")
    display_name = f"{family.upper()} {interface_id or '(未知接口)'}"
    row = _base_row("dns_interface", display_name, location)
    row.update({"family": family, "interface_id": interface_id,
                "name_server": name_server, "dhcp_name_server": dhcp_server,
                "enable_dhcp": enable_dhcp})
    if not name_server and not dhcp_server:
        row["severity"] = "invalid"
        row["issues"].append("empty_dns_interface")
        row["reasons"].append("网卡 DNS 配置为空（失效/损坏，不计入风险等级）")
        return _finish(row)
    candidates: list[str] = []
    static_valid, static_invalid = parse_dns_servers(name_server)
    dhcp_valid, dhcp_invalid = parse_dns_servers(dhcp_server)
    if static_invalid:
        _add_candidate(row, candidates, "medium", "malformed_dns_server",
                       f"网卡静态 DNS 配置包含无法解析的服务器地址：{', '.join(static_invalid[:5])}")
    if not static_valid and not name_server and dhcp_invalid:
        _add_candidate(row, candidates, "medium", "malformed_dns_server",
                       f"DHCP 下发 DNS 配置包含无法解析的服务器地址：{', '.join(dhcp_invalid[:5])}")
    used = static_valid if static_valid else (dhcp_valid if not name_server else [])
    if used:
        loopback = [srv for srv in used if _is_loopback_or_unspecified(srv)]
        if loopback:
            _add_candidate(row, candidates, "medium", "loopback_dns_server",
                           f"DNS 指向本机回环/未指定地址（{', '.join(loopback)}），可能由本机代理/DNS 工具接管解析；"
                           "若不知情需警惕本机域名劫持")
        if static_valid:
            if enable_dhcp and (dhcp_valid != static_valid or not dhcp_valid):
                _add_candidate(row, candidates, "low", "dns_static_override",
                               f"启用 DHCP 时静态 DNS 覆盖了自动下发的 DNS（DHCP：{dhcp_server or '(空)'}；"
                               f"静态：{', '.join(static_valid)}），请确认是否为本人/可信网络工具设置")
            if not row["reasons"]:
                row["reasons"].append(f"网卡静态 DNS：{', '.join(static_valid)}")
        else:
            row["reasons"].append(f"DHCP 下发 DNS：{', '.join(dhcp_valid)}")
    row["servers"] = used
    row["target"] = "; ".join(used)
    row["value"] = name_server or dhcp_server
    if candidates:
        row["severity"] = _pick(candidates)
    elif not row["reasons"]:
        row["reasons"].append("网卡 DNS 配置正常")
    return _finish(row)


def analyze_dns_global(record: dict[str, Any]) -> dict[str, Any]:
    """分析全局 DNS 覆盖记录（Tcpip/Tcpip6 Parameters\\NameServer）。"""
    family = str(record.get("family") or "ipv4").strip().lower()
    value = str(record.get("value") if record.get("value") is not None else record.get("name_server") or "").strip()
    location = str(record.get("location") or
                     (f"HKLM\\{TCPIP4_PARAMS}\\NameServer" if family == "ipv4"
                      else f"HKLM\\{TCPIP6_PARAMS}\\NameServer"))
    row = _base_row("dns_global", f"{family.upper()} 全局 NameServer", location)
    row["family"] = family
    row["value"] = value
    if not value:
        row["severity"] = "invalid"
        row["issues"].append("empty_dns_global")
        row["reasons"].append("全局 DNS 覆盖值为空（失效/损坏）")
        return _finish(row)
    valid, invalid = parse_dns_servers(value)
    row["servers"] = valid
    row["target"] = "; ".join(valid) if valid else value
    candidates: list[str] = []
    if valid:
        _add_candidate(row, candidates, "high", "global_dns_override",
                       f"存在全局 DNS 覆盖（{', '.join(valid)}），会覆盖所有网卡的 DNS 解析设置，"
                       "请确认是否由本人/管理员设置，谨防全局 DNS 劫持")
        loop = [srv for srv in valid if _is_loopback_or_unspecified(srv)]
        if loop:
            _add_candidate(row, candidates, "medium", "loopback_dns_server",
                           f"全局 DNS 包含回环/未指定地址：{', '.join(loop)}")
    if invalid:
        _add_candidate(row, candidates, "medium", "malformed_dns_server",
                       f"全局 DNS 包含无法解析的服务器地址：{', '.join(invalid[:5])}")
    row["severity"] = _pick(candidates) if candidates else "none"
    if not row["reasons"]:
        row["reasons"].append("全局 DNS 未被覆盖")
    return _finish(row)


def analyze_dns_policy(record: dict[str, Any]) -> dict[str, Any]:
    """分析 DNS 组策略强制指定 DNS 记录。"""
    name = str(record.get("name") or "NameServers").strip()
    value = str(record.get("value") if record.get("value") is not None else record.get("name_servers") or "").strip()
    location = str(record.get("location") or f"HKLM\\{DNS_POLICY_KEY}\\{name}")
    row = _base_row("dns_policy", name, location)
    row["value"] = value
    if not value:
        row["severity"] = "invalid"
        row["issues"].append("empty_dns_policy")
        row["reasons"].append("DNS 组策略值为空（失效/损坏）")
        return _finish(row)
    valid, invalid = parse_dns_servers(value)
    row["servers"] = valid
    row["target"] = "; ".join(valid) if valid else value
    candidates: list[str] = []
    if valid:
        _add_candidate(row, candidates, "high", "dns_policy_override",
                       f"DNS 组策略强制指定了 DNS 服务器（{', '.join(valid)}），会覆盖所有网卡的解析设置；"
                       "请确认是否为企业统一管理，否则可能是恶意组策略劫持")
        loop = [srv for srv in valid if _is_loopback_or_unspecified(srv)]
        if loop:
            _add_candidate(row, candidates, "medium", "loopback_dns_server",
                           f"组策略 DNS 包含回环/未指定地址：{', '.join(loop)}")
    if invalid:
        _add_candidate(row, candidates, "medium", "malformed_dns_server",
                       f"组策略 DNS 包含无法解析的服务器地址：{', '.join(invalid[:5])}")
    row["severity"] = _pick(candidates) if candidates else "none"
    if not row["reasons"]:
        row["reasons"].append("未配置强制 DNS 组策略")
    return _finish(row)


def analyze_nrpt_rule(record: dict[str, Any]) -> dict[str, Any]:
    """分析单条 NRPT 名称解析策略（DnsPolicyConfig）。"""
    rule_id = str(record.get("rule_id") or record.get("id") or "").strip()
    namespace = str(record.get("namespace") or record.get("name") or record.get("Name") or "").strip()
    servers_text = str(record.get("generic_dns_servers") or record.get("GenericDNSServers") or "").strip()
    config_options = record.get("config_options")
    if config_options is None:
        config_options = record.get("ConfigOptions")
    location = str(record.get("location") or f"HKLM\\{NRPT_KEY}\\{rule_id}")
    display = namespace or rule_id or "(未知规则)"
    row = _base_row("nrpt_rule", display, location)
    row.update({"rule_id": rule_id, "namespace": namespace,
                "servers": [], "config_options": config_options})
    row["value"] = servers_text or (f"ConfigOptions={config_options}" if config_options is not None else "")
    if not namespace:
        row["severity"] = "invalid"
        row["issues"].append("empty_nrpt_rule")
        row["reasons"].append("NRPT 规则缺少命名空间（失效/损坏，不计入风险等级）")
        return _finish(row)
    valid, invalid = parse_dns_servers(servers_text)
    row["servers"] = valid
    row["target"] = "; ".join(valid) if valid else namespace
    candidates: list[str] = []
    wildcard = namespace in (".", "..", "*") or namespace.strip("*") == ""
    sensitive = _is_sensitive_namespace(namespace)
    if invalid:
        _add_candidate(row, candidates, "medium", "malformed_nrpt_server",
                       f"NRPT 规则包含无法解析的 DNS 服务器地址：{', '.join(invalid[:5])}")
    if wildcard:
        if valid:
            _add_candidate(row, candidates, "high", "nrpt_wildcard_rule",
                           f"NRPT 通配规则（{namespace}）将全部域名解析交给自定义 DNS（{', '.join(valid)}），"
                           "可能劫持所有域名解析")
        else:
            _add_candidate(row, candidates, "medium", "nrpt_wildcard_rule",
                           f"存在 NRPT 通配策略规则（{namespace}），请确认是否由 VPN/企业策略创建")
    elif sensitive and (valid or servers_text):
        _add_candidate(row, candidates, "high", "nrpt_sensitive_domain",
                       f"NRPT 规则针对敏感域名 {namespace} 指定自定义 DNS（{', '.join(valid) or servers_text}），"
                       "可能劫持安全更新/厂商域名解析")
    elif valid:
        _add_candidate(row, candidates, "medium", "nrpt_custom_rule",
                       f"NRPT 规则将域名 {namespace} 的解析交给自定义 DNS（{', '.join(valid)}）；"
                       "可能是 VPN/企业内网拆分解析，也可能是定向域名劫持，请确认来源")
    else:
        _add_candidate(row, candidates, "low", "nrpt_policy_rule",
                       f"存在 NRPT 策略规则（{namespace}，未指定自定义 DNS 服务器），仅记录")
    row["severity"] = _pick(candidates) if candidates else "none"
    return _finish(row)


def analyze_browser_doh(record: dict[str, Any]) -> dict[str, Any]:
    """分析浏览器安全 DNS（DoH）配置记录；不改浏览器设置。"""
    browser = str(record.get("browser") or "").strip()
    mode = str(record.get("mode") or "").strip().lower()
    raw_templates = record.get("templates")
    if isinstance(raw_templates, (list, tuple)):
        templates = [str(item).strip() for item in raw_templates if str(item).strip()]
    else:
        templates = [part.strip() for part in re.split(r"[\s,;]+", str(raw_templates or "")) if part.strip()]
    location = str(record.get("location") or browser)
    row = _base_row("browser_doh", browser or "浏览器", location)
    row.update({"browser": browser, "mode": mode, "templates": templates})
    row["value"] = "；".join(templates) if templates else mode
    if not browser or (not mode and not templates):
        row["severity"] = "invalid"
        row["issues"].append("empty_browser_doh")
        row["reasons"].append("浏览器 DoH 配置缺少浏览器名或模式（失效/损坏）")
        return _finish(row)
    if mode in ("", "off", "disabled", "none"):
        row["reasons"].append("浏览器未启用安全 DNS（DoH）")
        return _finish(row)
    external: list[tuple[str, str]] = []
    for template in templates:
        low = template.lower()
        if low.startswith(("http://", "https://")):
            host = _safe_url_host(template)
            if not host:
                external.append((template, "(无效或无法解析的 DoH 地址)"))
            elif not _is_loopback_host(host):
                external.append((template, host))
    row["target"] = "; ".join(t for t, _ in external) or "; ".join(templates)
    candidates: list[str] = []
    if mode == "secure":
        if external:
            _add_candidate(row, candidates, "medium", "browser_doh_secure_external",
                           f"{browser} 已强制使用外部安全 DNS（DoH）：{', '.join(h for _, h in external[:3])}；"
                           "会绕过系统 DNS 与 hosts，若该 DoH 服务不可达会导致网页打不开，也可能绕过本地 DNS 过滤/监控")
        else:
            _add_candidate(row, candidates, "low", "browser_doh_secure",
                           f"{browser} 已开启强制安全 DNS（DoH），请确认解析服务来源")
    elif mode == "automatic":
        if external:
            _add_candidate(row, candidates, "low", "browser_doh_automatic_external",
                           f"{browser} 自动安全 DNS 配置了外部 DoH 模板：{', '.join(h for _, h in external[:3])}；"
                           "正常时会绕过系统 DNS/hosts，若该 DoH 服务被网络阻断会导致解析超时、网页打不开")
        else:
            _add_candidate(row, candidates, "low", "browser_doh_automatic",
                           f"{browser} 已开启自动安全 DNS（DoH），若解析异常可在浏览器设置中关闭安全 DNS")
    elif templates:
        _add_candidate(row, candidates, "low", "browser_doh_custom",
                       f"{browser} 配置了自定义安全 DNS（模式：{mode}；模板：{', '.join(templates[:3])}），请确认来源")
    else:
        _add_candidate(row, candidates, "low", "browser_doh_configured",
                       f"{browser} 配置了安全 DNS（模式：{mode}），请确认来源")
    row["severity"] = _pick(candidates) if candidates else "none"
    return _finish(row)


def analyze_dns_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("DNS 巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "dns_interface":
        return analyze_dns_interface(record)
    if kind == "dns_global":
        return analyze_dns_global(record)
    if kind == "dns_policy":
        return analyze_dns_policy(record)
    if kind == "nrpt_rule":
        return analyze_nrpt_rule(record)
    if kind == "browser_doh":
        return analyze_browser_doh(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的 DNS 巡检记录类型（失效/损坏）")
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


def _enum_values(root: Any, path: str) -> dict[str, Any]:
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


def _values_ci(values: dict[str, Any]) -> dict[str, Any]:
    return {str(key).lower(): value for key, value in values.items()}


def enumerate_dns_settings() -> list[dict[str, Any]]:
    """只读枚举网卡 DNS、全局/组策略 DNS、NRPT 与浏览器 DoH 配置。"""
    if os.name != "nt" or winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    records: list[dict[str, Any]] = []
    for family, base in (("ipv4", TCPIP4_INTERFACES), ("ipv6", TCPIP6_INTERFACES)):
        for guid in sorted(_enum_subkeys(hklm, base)):
            path = f"{base}\\{guid}"
            name_server = _query_value(hklm, path, "NameServer")
            dhcp_server = _query_value(hklm, path, "DhcpNameServer")
            name_text = str(name_server or "").strip()
            dhcp_text = str(dhcp_server or "").strip()
            if not name_text and not dhcp_text:
                continue
            enable_dhcp = _query_value(hklm, path, "EnableDHCP")
            records.append({
                "kind": "dns_interface", "family": family, "interface_id": guid,
                "name_server": name_text, "dhcp_name_server": dhcp_text,
                "enable_dhcp": bool(enable_dhcp) if isinstance(enable_dhcp, (int, bool)) else str(enable_dhcp or ""),
                "location": f"HKLM\\{path}",
            })
    for family, base in (("ipv4", TCPIP4_PARAMS), ("ipv6", TCPIP6_PARAMS)):
        value = _query_value(hklm, base, "NameServer")
        if value is not None and str(value).strip():
            records.append({
                "kind": "dns_global", "family": family, "value": str(value).strip(),
                "location": f"HKLM\\{base}\\NameServer",
            })
    policy_value = _query_value(hklm, DNS_POLICY_KEY, "NameServers")
    if policy_value is not None and str(policy_value).strip():
        records.append({
            "kind": "dns_policy", "name": "NameServers", "value": str(policy_value).strip(),
            "location": f"HKLM\\{DNS_POLICY_KEY}\\NameServers",
        })
    for rule_id in sorted(_enum_subkeys(hklm, NRPT_KEY)):
        path = f"{NRPT_KEY}\\{rule_id}"
        values = _values_ci(_enum_values(hklm, path))
        namespace = str(values.get("name") or "").strip()
        generic = str(values.get("genericdnsservers") or "").strip()
        config_options = values.get("configoptions")
        if not namespace and not generic and config_options is None:
            continue
        records.append({
            "kind": "nrpt_rule", "rule_id": rule_id, "namespace": namespace,
            "generic_dns_servers": generic, "config_options": config_options,
            "location": f"HKLM\\{path}",
        })
    local_app_data = os.environ.get("LOCALAPPDATA") or ""
    if local_app_data:
        for browser, relative in _BROWSER_DOH_PATHS:
            path = os.path.join(local_app_data, relative)
            if not os.path.isfile(path):
                continue
            try:
                if os.path.getsize(path) > 16 * 1024 * 1024:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    data = json.load(handle)
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            doh = data.get("dns_over_https")
            if not isinstance(doh, dict):
                continue
            mode = str(doh.get("mode") or "").strip()
            templates = doh.get("templates") or ""
            if not mode and not templates:
                continue
            records.append({
                "kind": "browser_doh", "browser": browser, "mode": mode,
                "templates": templates, "location": path,
            })
    return records


def audit_dns_settings(records: list[dict[str, Any]] | None = None, *,
                       limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 DNS / NRPT / 浏览器 DoH 配置；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持 DNS/NRPT 配置巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_dns_settings()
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
            analyzed.append(analyze_dns_record(record))
        except Exception:  # noqa: BLE001 - 单条记录异常不影响整体巡检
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
        "interfaces_count": sum(1 for row in analyzed if row["kind"] == "dns_interface"),
        "nrpt_count": sum(1 for row in analyzed if row["kind"] == "nrpt_rule"),
        "browser_doh_count": sum(1 for row in analyzed if row["kind"] == "browser_doh"),
        "note": "只读检查网卡/全局/组策略 DNS、NRPT 名称解析策略与 Edge/Chrome 安全 DNS（DoH）配置，"
                "不修改注册表、浏览器设置或 DNS 配置，不发起 DNS/网络请求；普通公共 DNS 与 VPN/企业内网 NRPT 规则需结合网络环境确认。",
    }
