"""Windows 网络协议栈与网络提供程序只读巡检（新防护项目）。

只读检查常被用于局域网名称解析投毒、凭据中继与网络持久化的配置面，不修改
注册表/网络设置、不加载 DLL、不执行 netsh 或任何命令、不发起网络请求：

- LLMNR（``DNSClient\\EnableMulticast``）与 mDNS（``EnableMDNS``）策略；
- NetBIOS over TCP/IP 各接口 ``NetbiosOptions``（按接口聚合）与 NetBT 全局
  ``EnableProxy`` / ``NodeType``；
- IPv6 过渡隧道（``Tcpip6\\Parameters\\DisabledComponents`` 位掩码与
  Teredo/6to4/ISATAP 服务启动类型）；
- ``NetworkProvider\\Order\\ProviderOrder`` 网络提供程序顺序及各自
  ``ProviderPath``（DLL 路径、用户可写/临时/远程/脚本宿主/非内置提供程序）；
- 64/32 位 ``HKLM\\SOFTWARE\\Microsoft\\NetSh`` 下的 Netsh 辅助 DLL
  （``add helper`` 持久化面）。

所有规则只做注册表与文件存在性/路径检查，不启动服务、不调用 netsh。
"""
from __future__ import annotations

import ntpath
import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

from .driver_guard import (
    _is_staging_path,
    _is_trusted_install_path,
    _is_user_writable_path,
    normalize_driver_path,
)

KIND_LABELS = {
    "llmnr": "LLMNR 多播名称解析",
    "mdns": "mDNS 多播名称解析",
    "netbios": "NetBIOS over TCP/IP",
    "netbt_global": "NetBT 全局参数",
    "ipv6_transition": "IPv6 过渡隧道",
    "network_provider": "网络提供程序",
    "netsh_helper": "Netsh 辅助 DLL",
}
DNS_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
DNS_CLIENT_PARAMS_KEY = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters"
NETBT_PARAMS_KEY = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters"
NETBT_INTERFACES_KEY = NETBT_PARAMS_KEY + r"\Interfaces"
TCPIP6_PARAMS_KEY = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters"
NETWORK_PROVIDER_ORDER_KEY = r"SYSTEM\CurrentControlSet\Control\NetworkProvider\Order"
NETSH_KEY = r"SOFTWARE\Microsoft\NetSh"
NETSH_VIEWS = (("64", "64"), ("32", "32"))

BUILTIN_NETWORK_PROVIDERS = {
    "rdpnp", "p9np", "lanmanworkstation", "webclient",
}
TRANSITION_TECHS = ("6to4", "ISATAP", "Teredo")
TRANSITION_BITS = {"6to4": 0x02, "ISATAP": 0x04, "Teredo": 0x08}
TRANSITION_SERVICES = ("Teredo", "6to4", "ISATAP")
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_SCRIPT_HOSTS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "wscript.exe", "wscript",
    "cscript.exe", "cscript", "mshta.exe", "mshta", "rundll32.exe", "rundll32",
    "regsvr32.exe", "regsvr32", "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "cmd.exe", "cmd", "explorer.exe",
}
_NON_DLL_EXTS = {
    ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".scr", ".pif", ".lnk", ".msi",
}
_SUSPICIOUS_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "certutil", "bitsadmin", "http://", "https://", "ftp://", "-enc",
    "-encodedcommand", "hidden", "downloadstring", "downloadfile",
    "frombase64string", "invoke-expression", "\\appdata\\", "%appdata%",
    "\\temp\\", "%temp%", "\\users\\public", "%public%", "cmd /c", "cmd /k",
)
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}


def _system_root() -> str:
    return os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"


def _system32_view(view: str) -> str:
    root = _system_root()
    if str(view) == "32":
        wow = ntpath.join(root, "SysWOW64")
        if os.path.isdir(wow):
            return wow
    return ntpath.join(root, "System32")


def _norm_path(path: str) -> str:
    text = os.path.expandvars(str(path or "").strip())
    if not text:
        return ""
    try:
        return ntpath.normcase(ntpath.normpath(text))
    except (TypeError, ValueError):
        return text.lower()


def _is_windows_system_dir(path: str) -> bool:
    target = _norm_path(path)
    if not target:
        return False
    root = _system_root()
    for sub in ("System32", "SysWOW64"):
        base = _norm_path(ntpath.join(root, sub))
        if base and (target == base or target.startswith(base + os.sep)):
            return True
    return False


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return 1 if value is True else (0 if value is False else None)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            if text.lower().startswith(("0x", "+0x", "-0x")):
                return int(text, 16)
            return int(text)
        except ValueError:
            return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _base_row(kind: str, name: str, location: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind),
        "name": name,
        "location": location,
        "value": "",
        "target": "",
        "arguments": "",
        "display_name": "",
        "view": "",
        "order_index": None,
        "remote_path": False,
        "exists": None,
        "user_writable": False,
        "staging_path": False,
        "trusted_path": False,
        "system32_path": False,
        "issues": [],
        "reasons": [],
        "risk_reason": "",
        "advice": "",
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


def _pick(candidates: list[str]) -> str:
    if not candidates:
        return "none"
    return max(candidates, key=lambda item: _SEVERITY_RANK.get(item, 0))


def _add(candidates: list[str], issues: list[str], reasons: list[str],
         severity: str, issue: str, reason: str) -> None:
    candidates.append(severity)
    if issue not in issues:
        issues.append(issue)
    reasons.append(reason)


def analyze_llmnr(record: dict[str, Any]) -> dict[str, Any]:
    """分析 LLMNR 策略（``EnableMulticast``）；未配置时 Windows 默认启用。"""
    if not isinstance(record, dict):
        raise TypeError("LLMNR 记录必须是字典")
    location = str(record.get("location") or f"HKLM\\{DNS_POLICY_KEY}\\EnableMulticast")
    row = _base_row("llmnr", "LLMNR（链路本地多播名称解析）", location)
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []
    raw = record.get("value")
    if raw is None:
        _add(candidates, issues, reasons, "medium", "llmnr_enabled_default",
             "未通过组策略禁用 LLMNR（EnableMulticast 未配置，Windows 默认启用）；"
             "局域网内可被 LLMNR 响应投毒，将主机名解析重定向到攻击者并诱导 NTLM 中继")
        row["value"] = "未配置（Windows 默认启用）"
        row["advice"] = "如无局域网名称解析需求，可通过组策略「关闭多播名称解析」将 EnableMulticast 设为 0。"
    else:
        val = _as_int(raw)
        if val is None:
            _add(candidates, issues, reasons, "invalid", "invalid_llmnr_value",
                 f"无法识别 EnableMulticast 值（失效/损坏，不计入风险等级）：{raw!r}")
            row["value"] = str(raw)
        elif val == 0:
            row["value"] = "0（已禁用）"
            reasons.append("LLMNR 已通过策略禁用")
        elif val == 1:
            _add(candidates, issues, reasons, "medium", "llmnr_enabled",
                 "EnableMulticast=1 显式启用 LLMNR；局域网内可被 LLMNR 投毒与 NTLM 中继")
            row["value"] = "1（已启用）"
            row["advice"] = "如无局域网名称解析需求，建议将 EnableMulticast 设为 0。"
        else:
            _add(candidates, issues, reasons, "invalid", "invalid_llmnr_value",
                 f"EnableMulticast 非预期值（应为 0/1，失效/损坏，不计入风险等级）：{raw!r}")
            row["value"] = str(raw)
    row["severity"] = _pick(candidates)
    row["issues"] = issues
    row["reasons"] = reasons
    return _finish(row)


def analyze_mdns(record: dict[str, Any]) -> dict[str, Any]:
    """分析 mDNS 配置（策略 ``EnableMDNS`` 与 Dnscache 服务参数 ``EnableMDNS``）。"""
    if not isinstance(record, dict):
        raise TypeError("mDNS 记录必须是字典")
    location = str(record.get("location") or (
        f"HKLM\\{DNS_POLICY_KEY}\\EnableMDNS ; HKLM\\{DNS_CLIENT_PARAMS_KEY}\\EnableMDNS"))
    row = _base_row("mdns", "mDNS（多播 DNS）", location)
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []
    raw = record.get("value")
    service_raw = record.get("service_value")
    policy_val = _as_int(raw) if raw is not None else None
    service_val = _as_int(service_raw) if service_raw is not None else None
    invalid_parts: list[str] = []
    if raw is not None and policy_val not in (0, 1):
        invalid_parts.append(f"策略 EnableMDNS={raw!r}")
    if service_raw is not None and service_val not in (0, 1):
        invalid_parts.append(f"Dnscache 服务参数 EnableMDNS={service_raw!r}")
    if invalid_parts:
        _add(candidates, issues, reasons, "invalid", "invalid_mdns_value",
             "mDNS 配置值异常（应为 0/1，失效/损坏，不计入风险等级）：" + "；".join(invalid_parts))
        row["value"] = "；".join(invalid_parts)
    else:
        explicit_enabled = policy_val == 1 or service_val == 1
        explicit_disabled = policy_val == 0 or service_val == 0
        parts: list[str] = []
        if policy_val is not None:
            parts.append(f"策略={policy_val}")
        if service_val is not None:
            parts.append(f"Dnscache={service_val}")
        if explicit_enabled:
            _add(candidates, issues, reasons, "low", "mdns_enabled",
                 "mDNS 显式启用（EnableMDNS=1）；局域网多播可被伪造响应/探测服务")
            if explicit_disabled:
                reasons.append("策略与 Dnscache 服务参数存在冲突（同时出现 0 与 1），按启用保守判定")
            row["value"] = " / ".join(parts)
        elif explicit_disabled:
            row["value"] = " / ".join(parts) + "（已禁用）"
            reasons.append("mDNS 已通过策略或 Dnscache 参数禁用")
        else:
            _add(candidates, issues, reasons, "low", "mdns_enabled_default",
                 "未通过策略或 Dnscache 参数禁用 mDNS（默认启用）；局域网多播可被伪造响应/探测服务")
            row["value"] = "未配置（默认启用）"
            row["advice"] = "如无局域网设备发现需求，可通过组策略或 EnableMDNS=0 禁用 mDNS。"
    row["severity"] = _pick(candidates)
    row["issues"] = issues
    row["reasons"] = reasons
    return _finish(row)


def analyze_netbios(record: dict[str, Any]) -> dict[str, Any]:
    """分析按接口聚合的 NetBIOS over TCP/IP（``NetbiosOptions``）记录。"""
    if not isinstance(record, dict):
        raise TypeError("NetBIOS 记录必须是字典")
    location = str(record.get("location") or f"HKLM\\{NETBT_INTERFACES_KEY}")
    interfaces = record.get("interfaces")
    row = _base_row("netbios", "NetBIOS over TCP/IP", location)
    if not isinstance(interfaces, list):
        row["severity"] = "invalid"
        row["issues"] = ["invalid_netbios_record"]
        row["reasons"] = ["NetBIOS 接口记录格式异常（失效/损坏，不计入风险等级）"]
        return _finish(row)
    row["name"] = f"NetBIOS over TCP/IP（{len(interfaces)} 个接口）"
    if not interfaces:
        row["value"] = "未发现 NetBT 接口配置项"
        row["reasons"] = ["未发现 NetBT 接口配置项"]
        return _finish(row)
    enabled: list[str] = []
    default: list[str] = []
    disabled: list[str] = []
    malformed: list[str] = []
    normalized: list[dict[str, Any]] = []
    for item in interfaces:
        if not isinstance(item, dict):
            malformed.append("?")
            continue
        name = str(item.get("name") or item.get("interface") or "?").strip() or "?"
        raw = item.get("value")
        val = _as_int(raw)
        if raw is None or val == 0:
            default.append(name)
        elif val == 1:
            enabled.append(name)
        elif val == 2:
            disabled.append(name)
        else:
            malformed.append(name)
        normalized.append({"name": name, "value": raw, "parsed": val})
    row["interfaces"] = normalized
    parts = [f"启用 {len(enabled)}", f"DHCP 决定 {len(default)}", f"已禁用 {len(disabled)}"]
    if malformed:
        parts.append(f"异常 {len(malformed)}")
    row["value"] = " / ".join(parts)
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []
    if enabled:
        preview = "、".join(enabled[:4]) + (" 等" if len(enabled) > 4 else "")
        _add(candidates, issues, reasons, "medium", "netbios_enabled",
             f"NetBIOS over TCP/IP 已启用（{len(enabled)} 个接口：{preview}）；"
             "局域网内可被 NBT-NS 投毒并诱导 NTLM 中继")
        row["advice"] = "如无旧版 NetBIOS 文件共享/名称解析需求，建议在各接口禁用 NetBIOS over TCP/IP（NetbiosOptions=2）。"
    if default:
        preview = "、".join(default[:4]) + (" 等" if len(default) > 4 else "")
        _add(candidates, issues, reasons, "low", "netbios_default_dhcp",
             f"NetBIOS over TCP/IP 由 DHCP 决定（{len(default)} 个接口：{preview}），默认启用，无法保证关闭")
        if not row["advice"]:
            row["advice"] = "可将各接口 NetbiosOptions 显式设为 2（禁用）。"
    if malformed:
        _add(candidates, issues, reasons, "invalid", "netbios_invalid_value",
             f"存在无法识别的 NetbiosOptions 值（{len(malformed)} 个接口，失效/损坏）")
    row["severity"] = _pick(candidates) if candidates else "none"
    row["issues"] = issues
    row["reasons"] = reasons
    return _finish(row)


def analyze_netbt_global(record: dict[str, Any]) -> dict[str, Any]:
    """分析 NetBT 全局参数（``EnableProxy`` / ``NodeType``）。"""
    if not isinstance(record, dict):
        raise TypeError("NetBT 记录必须是字典")
    location = str(record.get("location") or f"HKLM\\{NETBT_PARAMS_KEY}")
    row = _base_row("netbt_global", "NetBT 全局参数", location)
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []
    proxy_raw = record.get("enable_proxy")
    node_raw = record.get("node_type")
    proxy_val = _as_int(proxy_raw)
    node_val = _as_int(node_raw)
    if proxy_raw is not None and (proxy_val is None or proxy_val not in (0, 1)):
        _add(candidates, issues, reasons, "invalid", "invalid_netbt_enable_proxy",
             f"EnableProxy 值异常（失效/损坏，不计入风险等级）：{proxy_raw!r}")
    elif proxy_val == 1:
        _add(candidates, issues, reasons, "medium", "netbt_proxy_enabled",
             "NetBIOS 代理（EnableProxy=1）已启用，主机可代理广播名称解析请求")
        row["advice"] = "如无 WINS 代理需求，建议将 NetBT\\Parameters\\EnableProxy 设为 0。"
    if node_raw is not None and (node_val is None or node_val not in (1, 2, 4, 8)):
        _add(candidates, issues, reasons, "invalid", "invalid_netbt_node_type",
             f"NodeType 值异常（应为 1/2/4/8，失效/损坏，不计入风险等级）：{node_raw!r}")
    elif node_val in (1, 4):
        _add(candidates, issues, reasons, "low", "netbt_broadcast_node",
             f"NetBT NodeType={node_val}（B/M 节点）依赖广播进行名称解析，易受局域网 NBT-NS 投毒")
        if not row["advice"]:
            row["advice"] = "如无广播名称解析需求，建议使用 P 节点（2）或 H 节点（8）。"
    row["value"] = (f"EnableProxy={proxy_raw if proxy_raw is not None else '未配置（默认 0）'}"
                    f" · NodeType={node_raw if node_raw is not None else '未配置（默认 8/H 节点）'}")
    if not candidates:
        reasons.append("NetBT 全局参数正常（未启用 NetBIOS 代理，节点类型未依赖纯广播）")
    row["severity"] = _pick(candidates)
    row["issues"] = issues
    row["reasons"] = reasons
    return _finish(row)


def analyze_ipv6_transition(record: dict[str, Any]) -> dict[str, Any]:
    """分析 IPv6 过渡隧道（``DisabledComponents`` 位掩码与隧道服务启动类型）。"""
    if not isinstance(record, dict):
        raise TypeError("IPv6 过渡记录必须是字典")
    location = str(record.get("location") or f"HKLM\\{TCPIP6_PARAMS_KEY}\\DisabledComponents")
    row = _base_row("ipv6_transition", "IPv6 过渡隧道（6to4 / ISATAP / Teredo）", location)
    raw = record.get("disabled_components")
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []
    if raw is None:
        val = 0
        display = "未配置（默认 0，全部启用）"
    else:
        val = _as_int(raw)
        if val is None or val < 0 or val > 0xFFFFFFFF:
            row["value"] = str(raw)
            row["severity"] = "invalid"
            row["issues"] = ["invalid_disabled_components"]
            row["reasons"] = [f"DisabledComponents 值异常（失效/损坏，不计入风险等级）：{raw!r}"]
            return _finish(row)
        display = f"0x{val:02X}（{val}）"
    services_raw = record.get("services")
    services = services_raw if isinstance(services_raw, dict) else {}
    services_lower = {str(k).lower(): v for k, v in services.items()}
    disabled: dict[str, bool] = {}
    for tech in TRANSITION_TECHS:
        if val & 0x01:
            disabled[tech] = True
        else:
            disabled[tech] = bool(val & TRANSITION_BITS[tech])
    enabled = [tech for tech in TRANSITION_TECHS if not disabled[tech]]
    service_parts: list[str] = []
    auto_services: list[str] = []
    for svc in TRANSITION_SERVICES:
        start_raw = services_lower.get(svc.lower())
        start = _as_int(start_raw)
        if start_raw is not None:
            service_parts.append(f"{svc}=Start {start if start is not None else start_raw}")
            if start == 2 and not disabled.get(svc, False):
                auto_services.append(svc)
    row["disabled_components"] = val
    row["services"] = {svc: _as_int(services_lower.get(svc.lower())) for svc in TRANSITION_SERVICES}
    row["value"] = display + (" · " + " · ".join(service_parts) if service_parts else "")
    if enabled:
        _add(candidates, issues, reasons, "low", "ipv6_transition_enabled",
             "IPv6 过渡隧道未通过 DisabledComponents 禁用：" + "/".join(enabled) +
             " 仍允许启用；可能绕过企业网络代理/DNS 策略或形成额外外联通道")
        present_services = [svc for svc in TRANSITION_SERVICES
                            if services_lower.get(svc.lower()) is not None]
        if not present_services:
            reasons.append("当前未检测到 Teredo/6to4/ISATAP 独立服务注册项，实际可用性取决于系统版本与 IP Helper 服务")
        row["advice"] = "如无 IPv6 过渡需求，建议将 DisabledComponents 设为 0x01（禁用全部隧道接口）或按需设置 0x02/0x04/0x08。"
    else:
        reasons.append("IPv6 过渡隧道已禁用（DisabledComponents 位掩码生效）")
    if auto_services:
        _add(candidates, issues, reasons, "medium", "ipv6_transition_auto_service",
             "IPv6 过渡服务配置为自动启动且对应隧道未禁用：" + "、".join(auto_services))
    row["severity"] = _pick(candidates)
    row["issues"] = issues
    row["reasons"] = reasons
    return _finish(row)


def _payload_issues(prefix: str, target: str, args: str, raw: str,
                    candidates: list[str], issues: list[str], reasons: list[str]) -> None:
    base = ntpath.basename(target or "").lower()
    ext = ntpath.splitext(base)[1].lower()
    if base in _SCRIPT_HOSTS or ext in _NON_DLL_EXTS:
        _add(candidates, issues, reasons, "high", f"{prefix}_script_or_executable",
             f"目标不是普通 DLL（{target or raw}），疑似脚本宿主/可执行文件")
    if args.strip():
        _add(candidates, issues, reasons, "medium", f"{prefix}_arguments",
             f"配置包含额外命令行参数：{args.strip()[:160]}")
    joined = args.lower()
    hit = next((tok for tok in _SUSPICIOUS_TOKENS if tok in joined), None)
    if hit:
        _add(candidates, issues, reasons, "high", f"{prefix}_suspicious_command",
             f"配置包含可疑命令特征「{hit}」")


def _resolve_provider_path(raw: str) -> dict[str, Any]:
    info = normalize_driver_path(raw)
    return {
        "path": info["path"],
        "arguments": info["arguments"],
        "remote_path": bool(info["remote_path"]),
        "unqualified": bool(info["unqualified"]),
    }


def analyze_network_provider(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条网络提供程序（ProviderOrder 中的一项）记录。"""
    if not isinstance(record, dict):
        raise TypeError("网络提供程序记录必须是字典")
    name = str(record.get("name") or "").strip()
    raw_path = str(record.get("path") or record.get("provider_path") or "").strip()
    display_name = str(record.get("display_name") or "").strip()
    order_index = record.get("order_index")
    location = str(record.get("location") or (
        f"HKLM\\{NETWORK_PROVIDER_ORDER_KEY}\\ProviderOrder"
        + (f" · {name}" if name else "")))
    row = _base_row("network_provider", name or "(未知网络提供程序)", location)
    row["display_name"] = display_name
    try:
        row["order_index"] = int(order_index) if order_index is not None else None
    except (TypeError, ValueError):
        row["order_index"] = None
    if not name:
        row["severity"] = "invalid"
        row["issues"] = ["empty_provider_name"]
        row["reasons"] = ["网络提供程序名称为空（失效/损坏，不计入风险等级）"]
        return _finish(row)
    if not raw_path:
        row["value"] = "（无 ProviderPath）"
        row["severity"] = "invalid"
        row["issues"] = ["empty_provider_path"]
        row["reasons"] = ["网络提供程序缺少 ProviderPath（失效/损坏，不计入风险等级）"]
        return _finish(row)
    info = _resolve_provider_path(raw_path)
    target = info["path"]
    args = info["arguments"]
    remote = info["remote_path"]
    unqualified = info["unqualified"]
    row.update({
        "target": target,
        "arguments": args,
        "remote_path": remote,
        "value": raw_path + (f" · {display_name}" if display_name else ""),
    })
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []
    exists_raw = record.get("exists")
    if isinstance(exists_raw, bool):
        exists: bool | None = exists_raw
    elif remote or unqualified or not target:
        exists = None
    else:
        exists = os.path.isfile(target)
    row["exists"] = exists
    staging = _is_staging_path(target) if target else False
    user_writable = _is_user_writable_path(target) if target else False
    trusted = _is_trusted_install_path(target) if target else False
    row.update({"user_writable": user_writable, "staging_path": staging, "trusted_path": trusted})
    if remote:
        _add(candidates, issues, reasons, "high", "provider_remote_path",
             f"网络提供程序 DLL 位于 UNC/远程/URL 路径：{target}")
    elif unqualified:
        _add(candidates, issues, reasons, "medium", "provider_unqualified_path",
             f"网络提供程序 ProviderPath 未限定到具体目录：{target}")
    else:
        if staging and exists is True:
            _add(candidates, issues, reasons, "critical", "provider_staging_path",
                 f"网络提供程序 DLL 位于临时/下载/公共可写目录且文件存在：{target}")
        elif user_writable and exists is True:
            _add(candidates, issues, reasons, "critical", "provider_user_writable",
                 f"网络提供程序 DLL 位于用户可写目录且文件存在：{target}")
        elif exists is True and not trusted:
            _add(candidates, issues, reasons, "medium", "provider_custom_path",
                 f"网络提供程序 DLL 位于非系统/非 Program Files 的自定义路径：{target}")
        elif exists is False and (staging or user_writable):
            _add(candidates, issues, reasons, "medium", "provider_missing_user_path",
                 f"网络提供程序 DLL 指向用户可写目录但文件不存在（残留或待投放）：{target}")
        elif exists is False:
            _add(candidates, issues, reasons, "low", "provider_missing_file",
                 f"网络提供程序 DLL 文件不存在（可能为残留/损坏配置）：{target}")
        if (name.lower() not in BUILTIN_NETWORK_PROVIDERS and exists is True
                and not any(c in ("critical", "high") for c in candidates)):
            _add(candidates, issues, reasons, "medium", "provider_non_builtin",
                 f"非 Windows 内置网络提供程序：{name}（请确认来源与用途）")
    _payload_issues("provider", target, args, raw_path, candidates, issues, reasons)
    row["severity"] = _pick(candidates)
    if not candidates:
        reasons.append("Windows 内置网络提供程序，DLL 位于系统目录且文件存在")
    row["issues"] = issues
    row["reasons"] = reasons
    return _finish(row)


def resolve_netsh_helper_path(raw: str, view: str = "64") -> dict[str, Any]:
    """解析 Netsh 辅助 DLL 值（裸文件名按视图解析到 System32/SysWOW64）。"""
    info = normalize_driver_path(str(raw or ""))
    text = str(info["path"] or "")
    remote = bool(info["remote_path"])
    resolved_relative = False
    if text and not remote:
        low = text.lower()
        drive = bool(_DRIVE_RE.match(text))
        rooted = text.startswith("\\")
        if not drive and not rooted:
            base = _system32_view(view)
            text = ntpath.normpath(ntpath.join(base, text))
            resolved_relative = True
    return {
        "path": text,
        "arguments": info["arguments"],
        "remote_path": remote,
        "resolved_relative": resolved_relative,
    }


def analyze_netsh_helper(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 Netsh 辅助 DLL 注册记录（64/32 位视图）。"""
    if not isinstance(record, dict):
        raise TypeError("Netsh 辅助 DLL 记录必须是字典")
    name = str(record.get("name") or "").strip()
    view = str(record.get("view") or "64").strip() or "64"
    raw_path = record.get("value", record.get("path", ""))
    raw_path = "" if raw_path is None else str(raw_path).strip()
    location = str(record.get("location") or f"HKLM\\{NETSH_KEY}\\{name}")
    row = _base_row("netsh_helper", name or "(未知辅助模块)", location)
    row["view"] = view
    if not name:
        row["severity"] = "invalid"
        row["issues"] = ["empty_helper_name"]
        row["reasons"] = ["Netsh 辅助模块名称为空（失效/损坏，不计入风险等级）"]
        return _finish(row)
    if not raw_path:
        row["value"] = "（空 DLL 路径）"
        row["severity"] = "invalid"
        row["issues"] = ["empty_helper_path"]
        row["reasons"] = ["Netsh 辅助 DLL 路径为空（失效/损坏，不计入风险等级）"]
        return _finish(row)
    info = resolve_netsh_helper_path(raw_path, view)
    target = info["path"]
    args = info["arguments"]
    remote = bool(info["remote_path"])
    row.update({
        "target": target,
        "arguments": args,
        "remote_path": remote,
        "value": f"{raw_path}（{view} 位视图）",
    })
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []
    exists_raw = record.get("exists")
    if isinstance(exists_raw, bool):
        exists: bool | None = exists_raw
    elif remote or not target:
        exists = None
    else:
        exists = os.path.isfile(target)
    row["exists"] = exists
    staging = _is_staging_path(target) if target else False
    user_writable = _is_user_writable_path(target) if target else False
    trusted = _is_trusted_install_path(target) if target else False
    system_dir = _is_windows_system_dir(target) if target else False
    row.update({
        "user_writable": user_writable, "staging_path": staging,
        "trusted_path": trusted, "system32_path": system_dir,
    })
    if remote:
        _add(candidates, issues, reasons, "high", "helper_remote_path",
             f"Netsh 辅助 DLL 位于 UNC/远程/URL 路径：{target}")
    else:
        if staging and exists is True:
            _add(candidates, issues, reasons, "critical", "helper_staging_path",
                 f"Netsh 辅助 DLL 位于临时/下载/公共可写目录且文件存在：{target}")
        elif user_writable and exists is True:
            _add(candidates, issues, reasons, "critical", "helper_user_writable",
                 f"Netsh 辅助 DLL 位于用户可写目录且文件存在：{target}")
        elif exists is False and (staging or user_writable):
            _add(candidates, issues, reasons, "medium", "helper_missing_user_path",
                 f"Netsh 辅助 DLL 指向用户可写目录但文件不存在（残留或待投放）：{target}")
        elif exists is False:
            _add(candidates, issues, reasons, "low", "helper_missing_file",
                 f"Netsh 辅助 DLL 文件不存在（可能为残留配置）：{target}")
        elif exists is True and not system_dir:
            _add(candidates, issues, reasons, "medium", "helper_outside_system32",
                 f"Netsh 辅助 DLL 位于 System32/SysWOW64 之外的路径：{target}")
    _payload_issues("helper", target, args, raw_path, candidates, issues, reasons)
    if target and ntpath.splitext(ntpath.basename(target))[1].lower() not in ("", ".dll"):
        _add(candidates, issues, reasons, "high", "helper_non_dll",
             f"Netsh 辅助模块不是 DLL 文件：{target}")
    row["severity"] = _pick(candidates)
    if not candidates:
        reasons.append("Netsh 系统内置辅助 DLL，位于系统目录且文件存在")
    row["issues"] = issues
    row["reasons"] = reasons
    return _finish(row)


def analyze_network_stack_record(record: dict[str, Any]) -> dict[str, Any]:
    """按类型分析一条网络协议栈记录；未知类型记为 invalid。"""
    if not isinstance(record, dict):
        raise TypeError("网络协议栈记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "llmnr":
        return analyze_llmnr(record)
    if kind == "mdns":
        return analyze_mdns(record)
    if kind == "netbios":
        return analyze_netbios(record)
    if kind == "netbt_global":
        return analyze_netbt_global(record)
    if kind == "ipv6_transition":
        return analyze_ipv6_transition(record)
    if kind == "network_provider":
        return analyze_network_provider(record)
    if kind == "netsh_helper":
        return analyze_netsh_helper(record)
    row = _base_row(kind or "unknown", str(record.get("name") or "(未知记录)"),
                    str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"] = ["unknown_kind"]
    row["reasons"] = [f"未知的网络协议栈巡检记录类型：{kind or '(空)'}（失效/损坏，不计入风险等级）"]
    return _finish(row)


def _access_read(view: str = "64") -> int:
    if winreg is None:
        return 0
    access = winreg.KEY_READ
    if str(view) == "64" and hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    elif str(view) == "32" and hasattr(winreg, "KEY_WOW64_32KEY"):
        access |= winreg.KEY_WOW64_32KEY
    return access


def _query_value(root: Any, path: str, name: str, view: str = "64") -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, _access_read(view)) as key:
            value, _type = winreg.QueryValueEx(key, name)
            return value
    except OSError:
        return None


def _enum_subkeys(root: Any, path: str, view: str = "64") -> list[str]:
    if winreg is None:
        return []
    names: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, _access_read(view)) as key:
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


def _enum_values(root: Any, path: str, view: str = "64") -> list[tuple[str, Any]]:
    if winreg is None:
        return []
    values: list[tuple[str, Any]] = []
    try:
        with winreg.OpenKey(root, path, 0, _access_read(view)) as key:
            index = 0
            while True:
                try:
                    name, value, _type = winreg.EnumValue(key, index)
                    values.append((str(name), value))
                except OSError:
                    break
                index += 1
    except OSError:
        return []
    return values


def enumerate_network_stack_records() -> list[dict[str, Any]]:
    """只读枚举 LLMNR/mDNS/NetBIOS/NetBT/IPv6 过渡/网络提供程序/Netsh 辅助 DLL。"""
    if os.name != "nt" or winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    records: list[dict[str, Any]] = []
    # 1) LLMNR / mDNS
    records.append({
        "kind": "llmnr",
        "location": f"HKLM\\{DNS_POLICY_KEY}\\EnableMulticast",
        "value": _query_value(hklm, DNS_POLICY_KEY, "EnableMulticast"),
    })
    records.append({
        "kind": "mdns",
        "location": f"HKLM\\{DNS_POLICY_KEY}\\EnableMDNS ; HKLM\\{DNS_CLIENT_PARAMS_KEY}\\EnableMDNS",
        "value": _query_value(hklm, DNS_POLICY_KEY, "EnableMDNS"),
        "service_value": _query_value(hklm, DNS_CLIENT_PARAMS_KEY, "EnableMDNS"),
    })
    # 2) NetBIOS over TCP/IP（按接口聚合）
    interfaces: list[dict[str, Any]] = []
    for sub in _enum_subkeys(hklm, NETBT_INTERFACES_KEY):
        item_path = f"{NETBT_INTERFACES_KEY}\\{sub}"
        interfaces.append({
            "name": sub,
            "value": _query_value(hklm, item_path, "NetbiosOptions"),
            "location": f"HKLM\\{item_path}\\NetbiosOptions",
        })
    records.append({
        "kind": "netbios",
        "location": f"HKLM\\{NETBT_INTERFACES_KEY}",
        "interfaces": interfaces,
    })
    # 3) NetBT 全局参数
    records.append({
        "kind": "netbt_global",
        "location": f"HKLM\\{NETBT_PARAMS_KEY}",
        "enable_proxy": _query_value(hklm, NETBT_PARAMS_KEY, "EnableProxy"),
        "node_type": _query_value(hklm, NETBT_PARAMS_KEY, "NodeType"),
    })
    # 4) IPv6 过渡隧道
    services = {
        svc: _query_value(hklm, rf"SYSTEM\CurrentControlSet\Services\{svc}", "Start")
        for svc in TRANSITION_SERVICES
    }
    records.append({
        "kind": "ipv6_transition",
        "location": f"HKLM\\{TCPIP6_PARAMS_KEY}\\DisabledComponents",
        "disabled_components": _query_value(hklm, TCPIP6_PARAMS_KEY, "DisabledComponents"),
        "services": services,
    })
    # 5) 网络提供程序顺序
    order_value = _query_value(hklm, NETWORK_PROVIDER_ORDER_KEY, "ProviderOrder")
    order_text = str(order_value or "")
    order_names = [part.strip() for part in order_text.split(",") if part.strip()]
    for index, name in enumerate(order_names):
        provider_key = rf"SYSTEM\CurrentControlSet\Services\{name}\NetworkProvider"
        records.append({
            "kind": "network_provider",
            "name": name,
            "path": _query_value(hklm, provider_key, "ProviderPath"),
            "display_name": _query_value(hklm, provider_key, "Name"),
            "order_index": index,
            "location": f"HKLM\\{NETWORK_PROVIDER_ORDER_KEY}\\ProviderOrder · {name}",
        })
    # 6) Netsh 辅助 DLL（64/32 位视图）
    for view, _label in NETSH_VIEWS:
        for name, value in _enum_values(hklm, NETSH_KEY, view):
            records.append({
                "kind": "netsh_helper",
                "name": name,
                "value": value,
                "view": view,
                "location": f"HKLM\\{NETSH_KEY}\\{name}（{view} 位视图）",
            })
    return records


def audit_network_stack(records: list[dict[str, Any]] | None = None, *,
                        limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检网络协议栈与提供程序；传入 ``records`` 可离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持网络协议栈巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "low_count": 0, "by_severity": {}, "kind_counts": {}}
        try:
            records = enumerate_network_stack_records()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "low_count": 0, "by_severity": {}, "kind_counts": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    analyzed: list[dict[str, Any]] = []
    for record in records or []:
        if not isinstance(record, dict):
            continue
        try:
            analyzed.append(analyze_network_stack_record(record))
        except Exception:  # noqa: BLE001 - 单条损坏记录不影响整体巡检
            continue
    by_severity: dict[str, int] = {}
    kind_counts: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
        kind_counts[row["kind"]] = kind_counts.get(row["kind"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["location"].lower(), row["kind"], row["name"].lower()))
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
        "by_severity": by_severity,
        "kind_counts": kind_counts,
        "note": "只读检查 LLMNR/mDNS、NetBIOS over TCP/IP 与 NetBT、IPv6 过渡隧道、"
                "网络提供程序顺序与 Netsh 辅助 DLL，不修改注册表或网络设置、不加载 DLL、"
                "不执行 netsh 或任何命令、不发起网络请求。",
    }
