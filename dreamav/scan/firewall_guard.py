"""Windows 防火墙入站规则与端口转发（PortProxy）只读巡检（新防护项目）。

只读检查：
- Windows 防火墙规则（``HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\
  Parameters\\FirewallPolicy\\FirewallRules`` 下的 ``v2.xx|Action=...|...`` 规则串）：
  仅关注「已启用 + 入站 + 允许」规则，识别：
  * 应用位于 Temp/Downloads/Users\\Public 等暂存/公共可写目录、UNC/远程路径或脚本宿主；
  * 未指定应用程序且允许任意远程访问全部端口（放开全部入站）的规则；
  * 对任意远程开放高危端口（RDP 3389、SMB 445、RPC 135、SSH 22、WinRM 5985/5986、
    Telnet 23、VNC 5900、数据库 1433/3306/5432/6379/9200/11211/27017 等）的规则；
  * 应用位于用户可写目录同时开放高危端口或启用 Edge 遍历（Internet 入站）的规则；
  应用商店/包身份（PFN/AppPkgId）作用域规则、出站/阻止/未启用规则与仅本地子网访问的
  系统文件共享规则判为正常，不误报。
- 端口转发（``HKLM\\SYSTEM\\CurrentControlSet\\Services\\PortProxy`` 的
  ``v4tov4/v4tov6/v6tov4/v6tov6`` → ``tcp/udp``）：任何 netsh portproxy 转发都属于
  非默认配置；监听在通配/非回环地址 high，转发到外部地址或高危端口 high，纯本机回环
  转发 medium；端点格式异常/端口越界单列 invalid。

本模块只读注册表，不调用 netsh/PowerShell，不修改/新增/删除防火墙规则、不重置 portproxy、
不发起网络请求、不探测端口。
"""
from __future__ import annotations

import ipaddress
import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "firewall_rule": "Windows 防火墙规则",
    "portproxy": "端口转发 (PortProxy)",
}
FIREWALL_RULES_KEY = (
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
)
PORTPROXY_KEY = r"SYSTEM\CurrentControlSet\Services\PortProxy"
PORTPROXY_DIRECTIONS = ("v4tov4", "v4tov6", "v6tov4", "v6tov6")
PORTPROXY_PROTOCOLS = ("tcp", "udp")
HIGH_RISK_PORTS = frozenset({
    21, 22, 23, 135, 137, 138, 139, 445, 1433, 1521, 3306, 3389, 5432,
    5900, 5985, 5986, 6379, 9200, 11211, 2375, 2376, 27017,
})
_SCRIPT_HOSTS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "wscript.exe", "wscript",
    "cscript.exe", "cscript", "mshta.exe", "mshta", "rundll32.exe", "rundll32",
    "regsvr32.exe", "regsvr32", "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "cmd.exe", "cmd",
}
_ANY_REMOTE_TOKENS = {"*", "any", "0.0.0.0/0", "::/0", "internet", "anyip"}
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}
_ADVICE = "本工具只读巡检不会修改防火墙；确认规则来源后，不需要时请在「Windows Defender 防火墙 → 高级设置 → 入站规则」中禁用或删除对应规则。"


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
    if severity in ("critical", "high", "medium"):
        row["advice"] = _ADVICE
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
    if not clean:
        return False
    return target == clean or target.startswith(clean + os.sep)


def _system_roots() -> tuple[str, str]:
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    system_drive = os.environ.get("SystemDrive") or (system_root[:2] if len(system_root) > 2 else "C:")
    public_dir = os.environ.get("PUBLIC") or os.path.join(system_drive + os.sep, "Users", "Public")
    return system_root, public_dir


def _user_writable_roots() -> list[str]:
    roots: list[str] = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            item = _norm_path(value)
            if item:
                roots.append(item)
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        for sub in ("Downloads", "Desktop", "Documents", "AppData"):
            item = _norm_path(os.path.join(userprofile, sub))
            if item:
                roots.append(item)
    system_root, public_dir = _system_roots()
    for value in (os.path.join(system_root, "Temp"), public_dir):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return roots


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
    system_root, public_dir = _system_roots()
    for value in (os.path.join(system_root, "Temp"), public_dir):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return roots


def _is_under_any(path: str, roots: list[str]) -> bool:
    if not path:
        return False
    target = _norm_path(path)
    if not target:
        return False
    return any(_under_root(target, root) for root in roots)


def _is_user_writable_path(path: str) -> bool:
    return _is_under_any(path, _user_writable_roots())


def _is_staging_path(path: str) -> bool:
    return _is_under_any(path, _staging_roots())


def normalize_app_path(raw: Any) -> dict[str, Any]:
    """展开防火墙规则中的 App 路径（``%SystemRoot%``、``\\SystemRoot\\``、引号等）。"""
    text = str(raw or "").strip().strip('"')
    result: dict[str, Any] = {
        "raw": str(raw or "").strip(), "target": text, "remote": False,
        "system_special": False, "exists": None,
    }
    if not text:
        return result
    if text.lower() in ("system", "system32", "svchost.exe"):
        result["system_special"] = True
        return result
    expanded = text
    low = expanded.lower()
    if low.startswith("\\\\?\\unc\\"):
        result["remote"] = True
        expanded = "\\\\" + expanded[8:]
    elif expanded[:4].lower() in ("\\??\\", "\\\\?\\"):
        expanded = expanded[4:]
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    if expanded[:12].lower() == "\\systemroot\\":
        expanded = os.path.join(system_root, expanded[12:])
    expanded = os.path.expandvars(expanded)
    if expanded.startswith(("\\\\", "//")):
        result["remote"] = True
    result["target"] = expanded
    if not result["remote"] and _DRIVE_RE.match(expanded):
        try:
            result["exists"] = bool(os.path.isfile(expanded))
        except OSError:
            result["exists"] = False
    return result


# ------------------------------------------------------------------ portproxy endpoints
def parse_endpoint(text: Any) -> dict[str, Any]:
    """解析 PortProxy 端点（``地址:端口``、``地址/端口``、``地址\\端口``、``[IPv6]:端口``）。"""
    raw = str(text or "").strip().strip('"')
    result: dict[str, Any] = {"raw": raw, "host": "", "port": None, "malformed": ""}
    if not raw:
        result["malformed"] = "端点为空"
        return result
    host = ""
    port_text = ""
    if raw.startswith("["):
        match = re.match(r"^\[([^\]]+)\]\s*(?:[:/\\]|\s)\s*(\d+)$", raw)
        if match:
            host, port_text = match.group(1), match.group(2)
        else:
            result["malformed"] = "IPv6 端点格式异常（应为 [地址]:端口）"
            return result
    elif "/" in raw:
        host, port_text = raw.rsplit("/", 1)
    elif "\\" in raw:
        host, port_text = raw.rsplit("\\", 1)
    elif re.search(r"\s", raw):
        host, port_text = raw.rsplit(None, 1)
    elif raw.count(":") == 1:
        host, port_text = raw.rsplit(":", 1)
    elif raw.count(":") > 1:
        candidate_host, candidate_port = raw.rsplit(":", 1)
        try:
            ipaddress.ip_address(candidate_host)
        except ValueError:
            result["malformed"] = "端点格式异常（IPv6 地址请使用 [地址]:端口）"
            return result
        host, port_text = candidate_host, candidate_port
    else:
        result["malformed"] = "端点缺少端口"
        return result
    host = host.strip().strip("[]")
    port_text = port_text.strip()
    if not host:
        result["malformed"] = "端点缺少监听/连接地址"
        return result
    if re.search(r"\s", host):
        result["malformed"] = f"端点地址包含空白：{host[:40]}"
        return result
    if not port_text.isdigit():
        result["malformed"] = f"端口不是数字：{port_text[:20]}"
        return result
    port = int(port_text)
    if port < 1 or port > 65535:
        result["malformed"] = f"端口超出 1-65535 范围：{port}"
        return result
    result.update({"host": host, "port": port})
    return result


def _host_kind(host: str) -> str:
    value = str(host or "").strip().strip("[]").lower()
    if not value or value == "*":
        return "any"
    if value == "localhost":
        return "loopback"
    try:
        ip_obj = ipaddress.ip_address(value)
    except ValueError:
        return "hostname"
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_unspecified:
        return "any"
    if ip_obj.is_private or ip_obj.is_link_local:
        return "private"
    return "public"


def analyze_portproxy(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 netsh portproxy 端口转发记录。"""
    if not isinstance(record, dict):
        raise TypeError("端口转发记录必须是字典")
    protocol = str(record.get("protocol") or "tcp").strip().lower() or "tcp"
    direction = str(record.get("direction") or "v4tov4").strip().lower() or "v4tov4"
    listen_raw = record.get("listen")
    if listen_raw in (None, ""):
        listen_raw = f"{record.get('listen_address') or ''}/{record.get('listen_port') or ''}".strip("/")
    connect_raw = record.get("connect")
    if connect_raw in (None, ""):
        connect_raw = f"{record.get('connect_address') or ''}/{record.get('connect_port') or ''}".strip("/")
    location = str(record.get("location") or f"HKLM\\{PORTPROXY_KEY}\\{direction}\\{protocol}")
    row = _base_row("portproxy", f"{direction}/{protocol}", location)
    row.update({"protocol": protocol, "direction": direction,
                "listen": str(listen_raw or ""), "connect": str(connect_raw or "")})
    row["value"] = f"{listen_raw} -> {connect_raw}"
    if direction not in PORTPROXY_DIRECTIONS:
        row["severity"] = "invalid"
        row["issues"].append("unknown_portproxy_direction")
        row["reasons"].append(f"未知的端口转发方向：{direction}（失效/损坏，不计入风险）")
        return _finish(row)
    listen = parse_endpoint(listen_raw)
    connect = parse_endpoint(connect_raw)
    if listen["malformed"] or connect["malformed"]:
        row["severity"] = "invalid"
        row["issues"].append("malformed_portproxy")
        problems = []
        if listen["malformed"]:
            problems.append(f"监听端点：{listen['malformed']}")
        if connect["malformed"]:
            problems.append(f"连接端点：{connect['malformed']}")
        row["reasons"].append("端口转发记录格式异常（失效/损坏，不计入风险）：" + "；".join(problems))
        return _finish(row)
    listen_host, listen_port = listen["host"], listen["port"]
    connect_host, connect_port = connect["host"], connect["port"]
    row.update({
        "listen_address": listen_host, "listen_port": listen_port,
        "connect_address": connect_host, "connect_port": connect_port,
        "target": f"{listen_host}:{listen_port} -> {connect_host}:{connect_port}",
    })
    listen_kind = _host_kind(listen_host)
    connect_kind = _host_kind(connect_host)
    listen_loopback = listen_kind == "loopback"
    connect_loopback = connect_kind == "loopback"
    row.update({"listen_loopback": listen_loopback, "connect_loopback": connect_loopback})
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    add("medium", "portproxy_configured",
        f"存在 netsh portproxy 端口转发规则（非系统默认）：{protocol.upper()} {listen_host}:{listen_port} -> "
        f"{connect_host}:{connect_port}；请确认是否本人或管理员为远程访问/开发调试配置")
    if not listen_loopback:
        add("high", "portproxy_exposed_listener",
            f"端口转发监听在所有网卡/非回环地址（{listen_host}:{listen_port}），局域网/外部主机可经本机转发访问目标服务")
    if connect_kind == "public":
        add("high", "portproxy_external_target",
            f"端口转发目标为外部公网地址（{connect_host}:{connect_port}），本机可能被用作流量中转/代理跳板")
    elif connect_kind in ("private", "hostname"):
        add("medium", "portproxy_lan_target",
            f"端口转发目标为内网/主机名地址（{connect_host}:{connect_port}），可能被用于横向访问内网服务")
    risky_ports = sorted({port for port in (listen_port, connect_port) if port in HIGH_RISK_PORTS})
    if risky_ports:
        add("high", "portproxy_high_risk_port",
            f"端口转发涉及高危端口 {', '.join(str(p) for p in risky_ports)}（如 RDP/SMB/RPC/WinRM/数据库），"
            "可能暴露或转发敏感服务")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if row["severity"] in ("high", "critical"):
        row["advice"] = "本工具只读巡检不会修改端口转发；如确认非本人配置，请以管理员身份运行 `netsh interface portproxy reset` 清除并排查来源。"
    return _finish(row)


# ------------------------------------------------------------------ firewall rules
def _parse_port_tokens(raw: str) -> tuple[set[int], list[str]]:
    """解析 LPort/RPort 端口列表为数值端口集合与原始关键令牌列表。"""
    ports: set[int] = set()
    tokens: list[str] = []
    for token in re.split(r"[,;\s]+", str(raw or "").strip()):
        token = token.strip()
        if not token:
            continue
        tokens.append(token)
        if token.isdigit():
            value = int(token)
            if 1 <= value <= 65535:
                ports.add(value)
            continue
        match = re.match(r"^(\d+)\s*-\s*(\d+)$", token)
        if match:
            start, end = int(match.group(1)), int(match.group(2))
            if 1 <= start <= end <= 65535 and end - start <= 256:
                ports.update(range(start, end + 1))
    return ports, tokens


def parse_firewall_rule(raw: Any, name: str = "") -> dict[str, Any]:
    """解析防火墙规则注册表字符串（``v2.xx|Action=Allow|Active=TRUE|Dir=In|...``）。"""
    text = str(raw or "").strip()
    info: dict[str, Any] = {
        "rule_id": str(name or "").strip(), "display_name": "", "raw": text, "version": "",
        "action": "", "active": None, "direction": "", "protocol": "any", "profiles": [],
        "local_ports_raw": "", "remote_ports_raw": "", "remote_addresses": [],
        "app": "", "service": "", "package": "", "edge": False, "malformed": "",
    }
    if not text:
        info["malformed"] = "规则内容为空"
        return info
    parts = text.split("|")
    if parts and re.match(r"^v\d", parts[0].strip(), re.IGNORECASE):
        info["version"] = parts[0].strip()
        parts = parts[1:]
    kv: dict[str, str] = {}
    bad_parts = 0
    for part in parts:
        piece = part.strip()
        if not piece:
            continue
        if "=" not in piece:
            bad_parts += 1
            continue
        key, value = piece.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "profile":
            if value and value not in info["profiles"]:
                info["profiles"].append(value)
        elif key in ("ra4", "ra6", "ra", "remoteip"):
            if value:
                info["remote_addresses"].append(value)
        else:
            kv[key] = value
    info["action"] = kv.get("action", "").strip().lower()
    info["direction"] = (kv.get("dir") or kv.get("direction") or "").strip().lower()
    info["protocol"] = kv.get("protocol", "any").strip().lower() or "any"
    local_parts = [kv.get("lport", "").strip(), kv.get("lport2_10", "").strip()]
    remote_parts = [kv.get("rport", "").strip(), kv.get("rport2_10", "").strip()]
    info["local_ports_raw"] = ",".join(part for part in local_parts if part)
    info["remote_ports_raw"] = ",".join(part for part in remote_parts if part)
    info["app"] = kv.get("app", "").strip()
    info["service"] = kv.get("svc", "").strip()
    info["package"] = (kv.get("pfn") or kv.get("apppkgid") or kv.get("appcontainername") or "").strip()
    info["display_name"] = kv.get("name", "").strip()
    info["edge"] = kv.get("edge", "").strip().lower() in ("true", "1", "yes")
    active_raw = kv.get("active", "").strip().lower()
    if active_raw in ("true", "1", "yes"):
        info["active"] = True
    elif active_raw in ("false", "0", "no"):
        info["active"] = False
    else:
        info["active"] = None
    if bad_parts:
        info["malformed"] = f"规则包含 {bad_parts} 个缺少等号的字段"
    elif not info["action"]:
        info["malformed"] = "规则缺少 Action 字段"
    elif not info["direction"]:
        info["malformed"] = "规则缺少 Dir/Direction 字段"
    elif info["active"] is None:
        info["malformed"] = "规则缺少或无法识别 Active 字段"
    return info


def _record_to_rule_info(record: dict[str, Any]) -> dict[str, Any]:
    raw = record.get("raw")
    if raw is None:
        raw = record.get("value") if isinstance(record.get("value"), str) else record.get("rule")
    rule_id = str(record.get("rule_id") or record.get("id") or record.get("name") or "").strip()
    if isinstance(raw, str) and raw.strip():
        info = parse_firewall_rule(raw, rule_id)
        if not rule_id:
            rule_id = str(record.get("name") or info.get("display_name") or "").strip()
        info["rule_id"] = rule_id
        return info
    # 结构化字段（离线构造）也转成同一 info 形态
    def field(*keys: str) -> str:
        for key in keys:
            value = record.get(key)
            if value is not None and str(value).strip() != "":
                return str(value).strip()
        return ""
    info = {
        "rule_id": rule_id, "display_name": field("display_name", "rule_name", "title"),
        "raw": "", "version": "", "action": field("action").lower(),
        "active": None, "direction": field("direction", "dir").lower(),
        "protocol": field("protocol") or "any", "profiles": [],
        "local_ports_raw": field("local_ports", "lport", "local_port"),
        "remote_ports_raw": field("remote_ports", "rport"),
        "remote_addresses": [], "app": field("app", "application"),
        "service": field("service", "svc"), "package": field("package", "pfn", "apppkgid"),
        "edge": bool(record.get("edge")), "malformed": "",
    }
    active_value = record.get("active", record.get("enabled"))
    if isinstance(active_value, bool):
        info["active"] = active_value
    elif isinstance(active_value, (int, float)):
        info["active"] = active_value != 0
    elif isinstance(active_value, str):
        info["active"] = active_value.strip().lower() in ("true", "1", "yes", "on")
    raw_profiles = record.get("profiles")
    if isinstance(raw_profiles, (list, tuple)):
        info["profiles"] = [str(p).strip() for p in raw_profiles if str(p).strip()]
    elif isinstance(raw_profiles, str) and raw_profiles.strip():
        info["profiles"] = [p.strip() for p in re.split(r"[,;\s]+", raw_profiles) if p.strip()]
    raw_remote = record.get("remote_addresses", record.get("remoteip", record.get("ra4")))
    if isinstance(raw_remote, (list, tuple)):
        info["remote_addresses"] = [str(a).strip() for a in raw_remote if str(a).strip()]
    elif isinstance(raw_remote, str) and raw_remote.strip():
        info["remote_addresses"] = [p.strip() for p in re.split(r"[,;\s]+", raw_remote) if p.strip()]
    if not info["action"]:
        info["malformed"] = "规则缺少 Action 字段"
    elif not info["direction"]:
        info["malformed"] = "规则缺少 Dir/Direction 字段"
    elif info["active"] is None:
        info["malformed"] = "规则缺少或无法识别 Active 字段"
    return info


def analyze_firewall_rule(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条防火墙规则记录；仅关注已启用的入站 Allow 规则。"""
    if not isinstance(record, dict):
        raise TypeError("防火墙规则记录必须是字典")
    info = _record_to_rule_info(record)
    rule_id = info.get("rule_id") or ""
    display_name = info.get("display_name") or rule_id or "(未命名规则)"
    location = str(record.get("location") or f"HKLM\\{FIREWALL_RULES_KEY}\\{rule_id}")
    row = _base_row("firewall_rule", rule_id or display_name, location)
    row.update({
        "rule_id": rule_id, "rule_name": display_name, "action": info.get("action") or "",
        "active": info.get("active"), "direction": info.get("direction") or "",
        "protocol": info.get("protocol") or "any", "profiles": list(info.get("profiles") or []),
        "app": info.get("app") or "", "service": info.get("service") or "",
        "package": info.get("package") or "", "edge": bool(info.get("edge")),
        "local_ports": info.get("local_ports_raw") or "", "remote_ports": info.get("remote_ports_raw") or "",
        "remote_addresses": list(info.get("remote_addresses") or []),
    })
    row["value"] = " ; ".join(part for part in (
        f"Action={info.get('action') or '?'}", f"Active={info.get('active')}",
        f"Dir={info.get('direction') or '?'}", f"Profile={','.join(info.get('profiles') or []) or 'Any'}",
        f"Protocol={info.get('protocol') or 'any'}",
        f"LPort={info.get('local_ports_raw') or 'Any'}",
        f"App={info.get('app') or '(Any)'}",
        f"Name={display_name}",
    ) if part)
    if info.get("malformed"):
        row["severity"] = "invalid"
        row["issues"].append("malformed_firewall_rule")
        row["reasons"].append(f"防火墙规则格式异常：{info['malformed']}（失效/损坏，不计入风险）")
        return _finish(row)
    action = str(info.get("action") or "").lower()
    direction = str(info.get("direction") or "").lower()
    if action not in ("allow", "block"):
        row["severity"] = "invalid"
        row["issues"].append("unknown_firewall_action")
        row["reasons"].append(f"未知的防火墙动作：{action or '(空)'}（失效/损坏，不计入风险）")
        return _finish(row)
    if direction not in ("in", "out"):
        row["severity"] = "invalid"
        row["issues"].append("unknown_firewall_direction")
        row["reasons"].append(f"未知的防火墙方向：{direction or '(空)'}（失效/损坏，不计入风险）")
        return _finish(row)
    if action == "block":
        row["reasons"].append("阻止规则（Block），正常")
        return _finish(row)
    if info.get("active") is not True:
        row["reasons"].append("规则未启用（Active=FALSE），不生效")
        return _finish(row)
    if direction == "out":
        row["reasons"].append("出站规则（Dir=Out），不属于入站暴露")
        return _finish(row)

    app_raw = str(info.get("app") or "").strip()
    package = str(info.get("package") or "").strip()
    service = str(info.get("service") or "").strip()
    if package and not app_raw:
        row["reasons"].append(f"应用商店/包身份（{package[:80]}）作用域入站规则，按包限制，正常")
        return _finish(row)
    ports, port_tokens = _parse_port_tokens(info.get("local_ports_raw") or "")
    high_risk_ports = sorted(ports & HIGH_RISK_PORTS)
    remote_addresses = [str(item).strip() for item in (info.get("remote_addresses") or []) if str(item).strip()]
    any_remote = (not remote_addresses) or any(
        item.lower() in _ANY_REMOTE_TOKENS for item in remote_addresses)
    row["high_risk_ports"] = high_risk_ports
    row["any_remote"] = any_remote
    app = normalize_app_path(app_raw)
    app_target = app["target"]
    app_base = app_target.replace("/", "\\").rsplit("\\", 1)[-1].lower() if app_target else ""
    app_staging = bool(app_target and not app["remote"] and _is_staging_path(app_target))
    app_user_writable = bool(app_target and not app["remote"] and not app_staging
                             and _is_user_writable_path(app_target))
    app_script_host = app_base in _SCRIPT_HOSTS
    row.update({"app_target": app_target, "app_user_writable": app_user_writable,
                "app_staging": app_staging, "app_script_host": app_script_host,
                "app_system": bool(app.get("system_special") or app_raw.lower() == "system")})
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    ports_label = info.get("local_ports_raw") or "Any"
    if app_staging:
        add("high", "staging_inbound_app",
            f"入站允许规则指向临时/下载/公共可写目录中的程序（{app_target}），可被替换后接受外部连接"
            f"（端口：{ports_label}；远程：{'任意' if any_remote else ', '.join(remote_addresses[:3])}）")
    if app["remote"]:
        add("high", "remote_inbound_app",
            f"入站允许规则指向 UNC/远程路径程序（{app_target}），可能加载远程载荷并接受连接")
    if app_script_host:
        add("high", "script_host_inbound_app",
            f"入站允许规则放行脚本宿主/命令解释器（{app_base}；App：{app_raw or '(空)'}），"
            "可能被用于反弹 Shell 或远程命令执行")
    elif app_target and app_user_writable:
        if high_risk_ports and any_remote:
            add("high", "high_risk_port_user_app",
                f"入站允许规则对任意远程开放高危端口 {', '.join(str(p) for p in high_risk_ports)}，"
                f"且放行程序位于用户可写目录（{app_target}），可被替换后暴露敏感服务")
        elif high_risk_ports:
            add("medium", "high_risk_port_user_app",
                f"入站允许规则开放高危端口 {', '.join(str(p) for p in high_risk_ports)}，"
                f"且放行程序位于用户可写目录（{app_target}）；请确认是否必要")
        else:
            # Windows 防火墙首次联网弹窗产生的普通应用入站规则极为常见，不作为风险项，仅记录说明。
            reasons.append(
                f"普通应用的入站允许规则（程序位于用户可写目录，端口：{ports_label}；"
                f"远程：{'任意' if any_remote else ', '.join(remote_addresses[:3])}）：{app_target}")
    elif not app_raw:
        if not ports and not service and any_remote:
            add("high", "unrestricted_inbound_rule",
                "入站允许规则未限定应用程序且未限定端口，并对任意远程地址开放，等同放开全部入站连接")
        elif high_risk_ports and any_remote:
            add("medium", "sensitive_port_exposed_any_app",
                f"入站允许规则对任意远程开放高危端口 {', '.join(str(p) for p in high_risk_ports)}，"
                "且未限定应用程序（任意程序均可监听该端口）")
        elif high_risk_ports:
            add("medium", "sensitive_port_exposed_any_app",
                f"入站允许规则开放高危端口 {', '.join(str(p) for p in high_risk_ports)}，且未限定应用程序；"
                "请确认是否必要")
        elif info.get("local_ports_raw") and any_remote:
            add("low", "open_port_any_app",
                f"入站允许规则对任意远程开放端口 {info.get('local_ports_raw')} 且未限定应用程序，"
                "任意程序监听该端口都会被放行（请确认是否由本人/管理软件创建）")
    else:
        if high_risk_ports and any_remote:
            add("medium", "sensitive_port_exposed",
                f"入站允许规则对任意远程开放高危端口 {', '.join(str(p) for p in high_risk_ports)}"
                f"（应用：{app_raw or app_target or '(空)'}；配置文件：{','.join(info.get('profiles') or []) or '任意'}）；"
                "请确认是否必需，不需要时建议禁用或收窄远程地址")
        if high_risk_ports and info.get("edge"):
            add("high", "edge_traversal_exposed",
                f"入站允许规则开放高危端口 {', '.join(str(p) for p in high_risk_ports)} 并允许边缘遍历"
                "（Edge=TRUE，Internet 主机可访问），暴露面显著增大")
        if app_base and app.get("exists") is False and not app["remote"] and not app_user_writable \
                and not app_staging and not app_script_host and not info.get("service"):
            # 目标缺失通常为卸载残留，仅记录说明，不计入风险
            reasons.append(f"规则引用的程序不存在（可能是卸载残留规则，正常忽略）：{app_target}")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not row["reasons"]:
        row["reasons"].append("规则未发现入站暴露风险（未启用/出站/阻止/仅本地子网/包作用域/普通应用规则）")
    return _finish(row)


def analyze_firewall_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("防火墙巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "firewall_rule":
        return analyze_firewall_rule(record)
    if kind == "portproxy":
        return analyze_portproxy(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的防火墙/端口转发巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ registry enumeration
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


def _enum_reg_values(root: Any, path: str, access: int) -> list[tuple[str, str]]:
    if winreg is None:
        return []
    values: list[tuple[str, str]] = []
    try:
        with winreg.OpenKey(root, path, 0, access) as key:
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                index += 1
                values.append((str(name), _decode_reg_value(value)))
    except OSError:
        return []
    return values


def enumerate_firewall_settings() -> list[dict[str, Any]]:
    """只读枚举防火墙规则与 PortProxy 端口转发；不调用 netsh、不修改任何规则。"""
    if os.name != "nt" or winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    access = _access_read()
    records: list[dict[str, Any]] = []
    for rule_id, raw in _enum_reg_values(hklm, FIREWALL_RULES_KEY, access):
        records.append({
            "kind": "firewall_rule", "rule_id": rule_id, "raw": raw,
            "location": f"HKLM\\{FIREWALL_RULES_KEY}\\{rule_id}",
        })
    for direction in PORTPROXY_DIRECTIONS:
        for protocol in PORTPROXY_PROTOCOLS:
            key_path = f"{PORTPROXY_KEY}\\{direction}\\{protocol}"
            for listen, connect in _enum_reg_values(hklm, key_path, access):
                records.append({
                    "kind": "portproxy", "direction": direction, "protocol": protocol,
                    "listen": listen, "connect": connect,
                    "location": f"HKLM\\{key_path}\\{listen}",
                })
    return records


def audit_firewall_settings(records: list[dict[str, Any]] | None = None, *,
                            limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检防火墙入站规则与端口转发；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt" or winreg is None:
            return {"ok": False, "error": "仅 Windows 支持防火墙/端口转发巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_firewall_settings()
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
            analyzed.append(analyze_firewall_record(record))
        except Exception:  # noqa: BLE001 - 单条记录异常不影响整体巡检
            skipped += 1
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower(), row["location"].lower()))
    active_inbound_allow = sum(
        1 for row in analyzed
        if row["kind"] == "firewall_rule" and row.get("action") == "allow"
        and row.get("active") is True and row.get("direction") == "in")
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
        "rule_count": sum(1 for row in analyzed if row["kind"] == "firewall_rule"),
        "portproxy_count": sum(1 for row in analyzed if row["kind"] == "portproxy"),
        "active_inbound_allow_count": active_inbound_allow,
        "note": "只读检查 Windows 防火墙已启用的入站允许规则（脚本宿主/临时目录/任意程序开放高危端口等）"
                "与 netsh portproxy 端口转发配置；应用商店包作用域、出站/阻止/未启用规则与仅本地子网文件共享规则不误报；"
                "不调用 netsh、不修改或删除任何规则、不探测端口。",
    }
