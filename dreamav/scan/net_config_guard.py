"""Windows 网络代理与 Winsock LSP 劫持只读巡检（新防护项目）。

只读检查：
- 当前用户 IE/系统代理设置（``ProxyEnable``/``ProxyServer``/``AutoConfigURL``/``ProxyOverride``）：
  PAC 自动配置脚本指向远程外部地址（high）、指向用户可写本地文件（high）、
  外部代理或 SOCKS 代理启用（medium）、仅本机/内网代理启用（low）；
- Winsock LSP 目录（``WinSock2\\Parameters\\Protocol_Catalog9\\Catalog_Entries*``）中
  协议所引用的分层服务 DLL：用户可写目录（critical）、非系统目录或 UNC 远程路径（high）、
  系统目录内但缺失（low）；系统 DLL 视为正常；
- Winsock 命名空间提供程序（``NameSpace_Catalog5\\Catalog_Entries*``）的 ``LibraryPath``：
  用户可写目录（critical）、非系统目录或 UNC 远程路径（high）、系统目录内但缺失（low），
  用于发现通过名称解析提供程序劫持域名/服务解析的持久化项。
本模块只读注册表与文件是否存在，不修改代理/网络设置、不加载 DLL、不发起网络请求。
"""
from __future__ import annotations

import ipaddress
import os
import re
from typing import Any
from urllib.parse import unquote, urlparse

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "proxy": "系统代理/PAC 设置",
    "winhttp": "WinHTTP 代理配置",
    "proxy_env": "代理环境变量",
    "lsp": "Winsock LSP",
    "nsp": "Winsock 命名空间提供程序",
}
PROXY_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
WINHTTP_CONNECTIONS_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections"
PROXY_ENV_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "NO_PROXY")
ENV_KEYS = (
    ("user", r"Environment", r"HKCU\Environment"),
    ("machine", r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
     r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
)
WINSOCK_CATALOG_KEYS = (
    r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries",
    r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries64",
)
NAMESPACE_CATALOG_KEYS = (
    r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries",
    r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries64",
)
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_DLL_PATH_RE = re.compile(
    r"(?i)((?:%systemroot%|%windir%|\\systemroot\\|[A-Za-z]:\\)[^,\x00\x22]+?\.dll)",
)
_WINHTTP_URL_RE = re.compile(r"(?:https?|file)://[^\s\x00\"'<>]+", re.IGNORECASE)
_WINHTTP_PROXY_RE = re.compile(
    r"(?i)(?:(?:https?|socks[45]?)=)?(?:\[[0-9a-f:]+\]|[a-z0-9_.\-]+):\d{2,5}")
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


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _safe_urlparse(url: str) -> Any | None:
    """容错解析 URL：畸形 IPv6 字面量（如 ``http://[::1``）会让 urlparse 抛 ValueError。"""
    try:
        return urlparse(str(url or "").strip())
    except ValueError:
        return None


def _split_host_port(server: str) -> tuple[str, int | None]:
    text = str(server or "").strip()
    if "://" in text:
        parsed = _safe_urlparse(text)
        if parsed is None:
            return "", None
        host = ""
        try:
            host = parsed.hostname or ""
        except ValueError:
            host = ""
        try:
            port = parsed.port
        except ValueError:
            port = None
        return host, port
    if text.startswith("["):
        end = text.find("]")
        if end > 0:
            host = text[1:end]
            rest = text[end + 1:]
            port_text = rest[1:] if rest.startswith(":") else ""
            try:
                return host, int(port_text) if port_text else None
            except ValueError:
                return host, None
    if text.count(":") == 1:
        host, port_text = text.rsplit(":", 1)
        try:
            return host, int(port_text)
        except ValueError:
            return host, None
    return text, None


def parse_proxy_server(value: str) -> list[dict[str, Any]]:
    """解析 ``ProxyServer``（``host:port`` 或 ``http=...;https=...;socks=...``）。"""
    text = str(value or "").strip()
    if not text:
        return []
    entries: list[dict[str, Any]] = []
    for part in re.split(r"[;\s]+", text):
        part = part.strip()
        if not part:
            continue
        scheme = ""
        server = part
        if "=" in part:
            scheme, server = part.split("=", 1)
            scheme = scheme.strip().lower()
            server = server.strip()
        host, port = _split_host_port(server)
        entries.append({"raw": part, "scheme": scheme, "host": host, "port": port})
    return entries


def _is_local_host(host: str) -> bool:
    value = str(host or "").strip().strip("[]").lower()
    if not value or value in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip_obj = ipaddress.ip_address(value)
        return bool(ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local
                    or ip_obj.is_unspecified)
    except ValueError:
        return "." not in value


def _normalize_local_path(path: str) -> str:
    text = str(path or "").strip().strip('"')
    if text.lower().startswith("\\systemroot\\"):
        system_root = os.environ.get("SystemRoot") or r"C:\Windows"
        text = os.path.join(system_root, text[12:])
    text = os.path.expandvars(text)
    return text


def normalize_dll_path(dll: str) -> str:
    text = _normalize_local_path(dll)
    if text[:4].lower() in ("\\??\\", "\\\\?\\"):
        text = text[4:]
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    if text and not _DRIVE_RE.match(text) and not text.startswith("\\\\"):
        if text.lower().startswith(("system32\\", "syswow64\\")):
            text = os.path.join(system_root, text)
        elif "\\" not in text:
            text = os.path.join(system_root, "System32", text)
    return text


def is_system_dll(path: str) -> bool:
    if not path or path.startswith(("\\\\", "//")):
        return False
    try:
        norm = os.path.normcase(os.path.abspath(os.path.expandvars(path)))
    except (OSError, ValueError):
        return False
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    for sub in ("System32", "SysWOW64", "WinSxS"):
        root = os.path.normcase(os.path.abspath(os.path.join(system_root, sub)))
        if norm == root or norm.startswith(root + os.sep):
            return True
    return False


def extract_lsp_dll(protocol_name: str, packed: bytes | None = None) -> str:
    """从 ProtocolName（常见为 ``@%SystemRoot%\\System32\\mswsock.dll,-60200``）或
    PackedCatalogItem 二进制中提取 LSP DLL 路径；不加载 DLL。"""
    text = str(protocol_name or "").strip()
    match = _DLL_PATH_RE.search(text)
    if match:
        return normalize_dll_path(match.group(1))
    if isinstance(packed, (bytes, bytearray)) and packed:
        raw = bytes(packed)
        decoded = raw.decode("utf-16-le", errors="ignore")
        match = _DLL_PATH_RE.search(decoded)
        if match:
            return normalize_dll_path(match.group(1))
        decoded8 = raw.decode("utf-8", errors="ignore")
        match = _DLL_PATH_RE.search(decoded8)
        if match:
            return normalize_dll_path(match.group(1))
    return ""


def _classify_pac_url(url: str) -> dict[str, Any]:
    text = str(url or "").strip()
    low = text.lower()
    result: dict[str, Any] = {
        "url": text, "kind": "other", "host": "", "local_path": "",
        "user_writable": False, "local": False, "severity": "medium", "exists": None,
    }
    if low.startswith(("http://", "https://")):
        parsed = _safe_urlparse(text)
        if parsed is None:
            result.update({"kind": "malformed", "severity": "medium"})
            return result
        try:
            host = parsed.hostname or ""
        except ValueError:
            result.update({"kind": "malformed", "severity": "medium"})
            return result
        result.update({"kind": "remote", "host": host, "local": _is_local_host(host)})
        result["severity"] = "medium" if result["local"] else "high"
        return result
    if low.startswith("file://"):
        parsed = _safe_urlparse(text)
        if parsed is None:
            result.update({"kind": "malformed", "severity": "medium"})
            return result
        path = unquote(parsed.path or "")
        if re.match(r"^/[A-Za-z]:/", path):
            path = path[1:].replace("/", "\\")
        path = _normalize_local_path(path)
        user_writable = bool(path and _is_user_writable_path(path))
        exists: bool | None = None
        if path:
            try:
                exists = bool(os.path.isfile(path))
            except OSError:
                exists = False
        result.update({
            "kind": "file", "local_path": path, "user_writable": user_writable,
            "local": True, "exists": exists,
            "severity": "high" if user_writable else "medium",
        })
        return result
    # 其它协议或裸路径（如相对路径/PAC 本地路径）
    path = _normalize_local_path(text)
    if _DRIVE_RE.match(path) or path.startswith("\\\\"):
        user_writable = bool(_is_user_writable_path(path) and not path.startswith("\\\\"))
        result.update({
            "kind": "file", "local_path": path, "user_writable": user_writable,
            "local": not path.startswith("\\\\"),
            "severity": "high" if (user_writable or path.startswith("\\\\")) else "medium",
        })
    return result


def analyze_proxy(record: dict[str, Any]) -> dict[str, Any]:
    """分析系统代理/PAC 设置记录；不访问系统（只做静态判断）。"""
    enabled = _as_bool(record.get("proxy_enable"))
    proxy_server = str(record.get("proxy_server") or "").strip()
    pac_url = str(record.get("auto_config_url") or "").strip()
    proxy_override = str(record.get("proxy_override") or "").strip()
    auto_detect = record.get("auto_detect")
    location = str(record.get("location") or f"HKCU\\{PROXY_KEY}")
    issues: list[str] = []
    reasons: list[str] = []
    severity = "none"
    entries = parse_proxy_server(proxy_server) if enabled and proxy_server else []
    pac = _classify_pac_url(pac_url) if pac_url else None
    candidates: list[str] = []

    def add(level: str, code: str, reason: str) -> None:
        issues.append(code)
        reasons.append(reason)
        candidates.append(level)

    if pac:
        kind = pac["kind"]
        if kind == "remote":
            if pac["local"]:
                add("medium", "pac_local_url",
                    f"已配置 PAC 自动代理脚本（本机/内网地址）：{pac_url}")
            else:
                add("high", "pac_remote_url",
                    f"已配置远程 PAC 自动代理脚本，所有浏览器流量可能被重定向：{pac_url}")
        elif kind == "malformed":
            add("medium", "malformed_pac_url", f"PAC 自动代理脚本 URL 格式异常：{pac_url}")
        elif kind == "file":
            if pac["user_writable"]:
                add("high", "pac_user_writable_file",
                    f"PAC 自动代理脚本位于用户可写目录，可能被替换劫持：{pac['local_path'] or pac_url}")
            elif pac["exists"] is False:
                add("low", "pac_file_missing",
                    f"PAC 自动代理脚本文件不存在：{pac['local_path'] or pac_url}")
            else:
                add("medium", "pac_file_configured",
                    f"已配置本地 PAC 自动代理脚本：{pac['local_path'] or pac_url}")
        else:
            add("medium", "pac_other_scheme", f"已配置非 HTTP(S) 的 PAC 自动代理脚本：{pac_url}")
    elif enabled and proxy_server and not entries:
        add("medium", "malformed_proxy_server", f"代理已启用但 ProxyServer 格式异常：{proxy_server}")

    if enabled and entries:
        malformed_entries = [entry for entry in entries if not entry.get("host")]
        if malformed_entries and (len(malformed_entries) != len(entries) or not (
                pac_url and "malformed_proxy_server" in issues)):
            add("medium", "malformed_proxy_server",
                f"代理已启用但 ProxyServer 部分格式异常：{'; '.join(str(e.get('raw') or '') for e in malformed_entries[:5])}")
        for entry in entries:
            if not entry.get("host"):
                continue
            scheme = entry.get("scheme") or ""
            host = str(entry.get("host") or "")
            target = entry.get("raw") or host
            if scheme == "socks":
                add("medium", "socks_proxy_enabled", f"已启用 SOCKS 代理：{target}")
            elif _is_local_host(host):
                add("low", "local_proxy_enabled", f"已启用本机/内网代理：{target}")
            else:
                add("medium", "external_proxy_enabled",
                    f"已启用外部代理服务器，流量可能被代理截取：{target}")

    if candidates:
        severity = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0))
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(issues)) > 1:
        score = min(100, score + 5)
    if not reasons:
        if enabled:
            reasons.append("系统代理已启用但未解析到具体代理地址")
        elif proxy_server:
            reasons.append("系统代理未启用（历史 ProxyServer 配置不生效）")
        else:
            reasons.append("未启用系统代理，未配置 PAC 自动配置脚本")
    return {
        "kind": "proxy",
        "kind_label": KIND_LABELS["proxy"],
        "location": location,
        "name": "Internet Settings",
        "proxy_enable": enabled,
        "proxy_server": proxy_server,
        "auto_config_url": pac_url,
        "auto_detect": auto_detect,
        "proxy_override": proxy_override,
        "proxy_entries": entries,
        "pac": pac,
        "target": proxy_server if enabled and proxy_server else pac_url,
        "user_writable": bool(pac and pac.get("user_writable")),
        "remote_path": bool(pac and pac.get("kind") == "remote" and not pac.get("local")),
        "issues": issues,
        "reasons": reasons,
        "risk_reason": "；".join(reasons),
        "severity": severity,
        "risk": severity,
        "score": score,
        "invalid": False,
        "risky": severity in ("critical", "high", "medium"),
        "value": pac_url or (proxy_server if enabled else ""),
    }


def extract_winhttp_strings(raw: Any) -> list[str]:
    """从 WinHttpSettings 二进制/文本中提取 PAC URL 与代理地址串（不访问系统）。"""
    texts: list[str] = []
    if isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
        if not data:
            return []
        for encoding in ("utf-16-le", "utf-8", "latin-1"):
            try:
                texts.append(data.decode(encoding, errors="ignore"))
            except Exception:  # noqa: BLE001
                continue
    elif isinstance(raw, str):
        texts.append(raw)
    else:
        return []
    found: list[str] = []
    for text in texts:
        urls = [(m.start(), m.end(), m.group(0).strip().rstrip(".,;"))
                for m in _WINHTTP_URL_RE.finditer(text)]
        for _start, _end, url in urls:
            if url and url not in found:
                found.append(url)
        for match in _WINHTTP_PROXY_RE.finditer(text):
            if any(start <= match.start() < end for start, end, _url in urls):
                continue
            token = match.group(0).strip().strip(";,")
            if token and token not in found:
                # 排除被二进制乱码带出的纯数字串，要求含字母主机名或带方案前缀
                if re.search(r"[A-Za-z]", token) or token.lower().startswith(("http=", "https=", "socks")):
                    found.append(token)
    return found


def analyze_winhttp(record: dict[str, Any]) -> dict[str, Any]:
    """分析机器级 WinHTTP 代理配置（WinHttpSettings）；不访问网络、不修改配置。"""
    raw_value = record.get("raw")
    if raw_value is None:
        raw_value = record.get("bytes")
    location = str(record.get("location") or f"HKLM\\{WINHTTP_CONNECTIONS_KEY}\\WinHttpSettings")
    if raw_value is not None and not isinstance(raw_value, (bytes, bytearray, str)):
        return {
            "kind": "winhttp", "kind_label": KIND_LABELS["winhttp"], "location": location,
            "name": "WinHttpSettings", "target": "", "value": "",
            "proxy_strings": [], "proxy_entries": [], "pac": None, "raw_size": 0,
            "issues": ["malformed_winhttp_value"],
            "reasons": [f"WinHttpSettings 数据类型异常（{type(raw_value).__name__}），应为二进制或字符串（失效/损坏）"],
            "risk_reason": "WinHttpSettings 数据类型异常（失效/损坏）",
            "severity": "invalid", "risk": "invalid", "score": 0,
            "invalid": True, "risky": False,
        }
    strings = extract_winhttp_strings(raw_value)
    proxy_server_hint = str(record.get("proxy_server") or "").strip()
    pac_hint = str(record.get("auto_config_url") or "").strip()
    if proxy_server_hint:
        for part in re.split(r"[;\s]+", proxy_server_hint):
            if part and part not in strings:
                strings.append(part)
    if pac_hint and pac_hint not in strings:
        strings.append(pac_hint)
    urls = [item for item in strings if item.lower().startswith(("http://", "https://", "file://"))]
    if pac_hint and pac_hint not in urls:
        urls.append(pac_hint)
    proxy_tokens = [item for item in strings if item not in urls]
    issues: list[str] = []
    reasons: list[str] = []
    candidates: list[str] = []

    def add(level: str, code: str, reason: str) -> None:
        candidates.append(level)
        if code not in issues:
            issues.append(code)
        if reason not in reasons:
            reasons.append(reason)

    pac_infos: list[dict[str, Any]] = []
    for url in urls:
        pac = _classify_pac_url(url)
        pac_infos.append(pac)
        if pac.get("kind") == "remote":
            if pac.get("local"):
                add("medium", "winhttp_local_pac", f"WinHTTP 配置了本机/内网 PAC 自动代理脚本：{url}")
            else:
                add("high", "winhttp_remote_pac",
                    f"WinHTTP 配置了远程 PAC 自动代理脚本，系统服务/后台 HTTP 流量可能被重定向：{url}")
        elif pac.get("kind") == "malformed":
            add("medium", "winhttp_malformed_pac", f"WinHTTP PAC 自动代理脚本 URL 格式异常：{url}")
        elif pac.get("kind") == "file":
            if pac.get("user_writable"):
                add("high", "winhttp_user_writable_pac",
                    f"WinHTTP PAC 文件位于用户可写目录，可能被替换劫持：{pac.get('local_path') or url}")
            elif pac.get("exists") is False:
                add("low", "winhttp_pac_missing", f"WinHTTP PAC 文件不存在：{pac.get('local_path') or url}")
            else:
                add("medium", "winhttp_local_pac_file",
                    f"WinHTTP 配置了本地 PAC 自动代理脚本：{pac.get('local_path') or url}")
        else:
            add("medium", "winhttp_other_pac", f"WinHTTP 配置了非 HTTP(S) 的 PAC 脚本：{url}")
    entries = parse_proxy_server(";".join(proxy_tokens)) if proxy_tokens else []
    if proxy_tokens and not entries:
        add("medium", "winhttp_malformed_proxy", f"WinHTTP 代理配置格式异常：{'; '.join(proxy_tokens[:5])}")
    for entry in entries:
        scheme = str(entry.get("scheme") or "")
        host = str(entry.get("host") or "")
        target = entry.get("raw") or host
        if scheme == "socks":
            add("high", "winhttp_socks_proxy", f"WinHTTP 启用了 SOCKS 代理，系统服务/后台 HTTP 流量会被代理：{target}")
        elif _is_local_host(host):
            add("medium", "winhttp_local_proxy",
                f"WinHTTP 启用了本机/内网代理，系统服务/后台 HTTP 流量会被代理：{target}")
        else:
            add("high", "winhttp_external_proxy",
                f"WinHTTP 启用了外部代理服务器，系统服务/后台 HTTP 流量可能被截取：{target}")
    severity = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(issues)) > 1:
        score = min(100, score + 5)
    if not reasons:
        if strings:
            reasons.append(f"WinHTTP 配置包含未识别为代理的字符串：{'; '.join(strings[:3])}")
        elif isinstance(raw_value, (bytes, bytearray)) and raw_value:
            reasons.append("WinHTTP 未配置代理（直连）")
        else:
            reasons.append("WinHttpSettings 未设置（默认直连，未配置 WinHTTP 代理）")
    return {
        "kind": "winhttp",
        "kind_label": KIND_LABELS["winhttp"],
        "location": location,
        "name": "WinHttpSettings",
        "target": "; ".join(urls or proxy_tokens),
        "value": "; ".join(strings) if strings else "（直连/未配置）",
        "proxy_strings": strings,
        "proxy_entries": entries,
        "pac": pac_infos[0] if pac_infos else None,
        "raw_size": len(raw_value) if isinstance(raw_value, (bytes, bytearray, str)) else 0,
        "issues": issues,
        "reasons": reasons,
        "risk_reason": "；".join(reasons),
        "severity": severity,
        "risk": severity,
        "score": score,
        "invalid": False,
        "risky": severity in ("critical", "high", "medium"),
    }


def _parse_env_proxy(value: str) -> dict[str, Any]:
    text = str(value or "").strip().strip('"')
    info: dict[str, Any] = {"value": text, "scheme": "", "host": "", "port": None}
    if not text:
        return info
    candidate = text.split()[0]
    if "://" in candidate:
        parsed = _safe_urlparse(candidate)
        if parsed is None:
            return info
        try:
            info["scheme"] = (parsed.scheme or "").lower()
            info["host"] = parsed.hostname or ""
            info["port"] = parsed.port
        except ValueError:
            info["host"] = ""
            info["port"] = None
        return info
    candidate = candidate.rsplit("@", 1)[-1]
    host, port = _split_host_port(candidate)
    info["host"] = host
    info["port"] = port
    return info


def analyze_proxy_env(record: dict[str, Any]) -> dict[str, Any]:
    """分析 HTTP_PROXY/HTTPS_PROXY/ALL_PROXY 等代理环境变量（只做静态判断）。"""
    location = str(record.get("location") or "HKCU\\Environment ; HKLM\\...\\Environment")
    entries: list[dict[str, str]] = []
    raw_entries = record.get("entries")
    if isinstance(raw_entries, list):
        for item in raw_entries:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip().upper()
            value = str(item.get("value") or "").strip()
            if name in PROXY_ENV_NAMES and value:
                entries.append({"scope": str(item.get("scope") or ""), "name": name, "value": value,
                                "location": str(item.get("location") or location)})
    elif isinstance(record.get("values"), dict):
        for name, value in record.get("values").items():
            name_text = str(name).strip().upper()
            value_text = str(value or "").strip()
            if name_text in PROXY_ENV_NAMES and value_text:
                entries.append({"scope": "user", "name": name_text, "value": value_text, "location": location})
    issues: list[str] = []
    reasons: list[str] = []
    candidates: list[str] = []
    parsed_rows: list[dict[str, Any]] = []

    def add(level: str, code: str, reason: str) -> None:
        candidates.append(level)
        if code not in issues:
            issues.append(code)
        if reason not in reasons:
            reasons.append(reason)

    for entry in entries:
        name = entry["name"]
        if name in ("NO_PROXY", "NOPROXY"):
            continue
        value = entry["value"]
        parsed = _parse_env_proxy(value)
        parsed.update({"scope": entry["scope"], "name": name})
        parsed_rows.append(parsed)
        host = str(parsed.get("host") or "").lower()
        if not host:
            add("medium", "env_proxy_malformed",
                f"{entry['scope'] or '环境'}变量 {name} 的代理地址格式异常：{value}")
            continue
        scheme = str(parsed.get("scheme") or "").lower()
        is_socks = scheme.startswith("socks")
        is_loopback = host in ("localhost", "127.0.0.1", "::1")
        if not is_loopback:
            try:
                is_loopback = bool(ipaddress.ip_address(host).is_loopback)
            except ValueError:
                is_loopback = False
        label = f"{entry['scope'] or '环境'}变量 {name}={value}"
        if is_loopback and not is_socks:
            add("low", "env_proxy_local",
                f"{label} 指向本机回环代理（常见于本机代理客户端；请确认是否本人设置）")
        elif is_socks:
            add("medium", "env_proxy_socks",
                f"{label} 设置了 SOCKS 代理环境变量，命令行/开发工具 HTTP 流量可能被代理，请确认来源")
        elif _is_local_host(host):
            add("medium", "env_proxy_private",
                f"{label} 指向内网/私有地址代理，相关工具流量可能被代理或截取，请确认来源")
        else:
            add("medium", "env_proxy_external",
                f"{label} 指向外部代理，命令行/开发工具流量可能经过该代理，请确认是否本人/企业统一设置")
    severity = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(issues)) > 1:
        score = min(100, score + 5)
    if not reasons:
        reasons.append("未配置 HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/FTP_PROXY 代理环境变量")
    return {
        "kind": "proxy_env",
        "kind_label": KIND_LABELS["proxy_env"],
        "location": location,
        "name": "HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / FTP_PROXY",
        "target": "; ".join(str(row.get("value") or "") for row in parsed_rows),
        "value": "; ".join(f"{entry['name']}={entry['value']}" for entry in entries) or "（未配置）",
        "entries": entries,
        "parsed": parsed_rows,
        "issues": issues,
        "reasons": reasons,
        "risk_reason": "；".join(reasons),
        "severity": severity,
        "risk": severity,
        "score": score,
        "invalid": False,
        "risky": severity in ("critical", "high", "medium"),
    }


def analyze_lsp(record: dict[str, Any]) -> dict[str, Any]:
    """分析 Winsock LSP 目录记录；不加载 DLL。"""
    raw_dll = str(record.get("dll") or record.get("dll_path") or "").strip()
    catalog = str(record.get("catalog") or "").strip()
    entries = [str(x) for x in (record.get("entries") or []) if x]
    protocol_name = str(record.get("protocol_name") or "").strip()
    location = str(record.get("location") or "").strip()
    issues: list[str] = []
    reasons: list[str] = []
    severity = "none"
    invalid = False
    target = normalize_dll_path(raw_dll) if raw_dll else ""
    remote = bool(target.startswith(("\\\\", "//")))
    user_writable = bool(target and not remote and _is_user_writable_path(target))
    system_dll = is_system_dll(target) if target else False
    exists: bool | None = None
    if isinstance(record.get("exists"), bool):
        exists = bool(record.get("exists"))
    elif target and not remote:
        try:
            exists = bool(os.path.isfile(target))
        except OSError:
            exists = False
    candidates: list[str] = []
    if not target:
        invalid = True
        issues.append("missing_lsp_dll")
        reasons.append("Winsock LSP 记录缺少 DLL 路径（失效/损坏，不计入风险等级）")
        severity = "invalid"
    else:
        if user_writable:
            candidates.append("critical")
            issues.append("user_writable_lsp")
            reasons.append(f"Winsock LSP 指向用户可写目录，可能劫持全部网络流量：{target}")
        if remote:
            candidates.append("high")
            issues.append("remote_lsp")
            reasons.append(f"Winsock LSP 指向 UNC/远程路径：{target}")
        if not system_dll and not user_writable and not remote:
            candidates.append("high")
            issues.append("non_system_lsp")
            reasons.append(f"Winsock LSP DLL 位于非系统目录，请确认是否由可信网络软件安装：{target}")
        if system_dll and exists is False:
            candidates.append("low")
            issues.append("lsp_dll_missing")
            reasons.append(f"Winsock LSP 引用的系统 DLL 不存在（可能是残留目录项）：{target}")
        if candidates:
            severity = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0))
        if not reasons:
            reasons.append(f"系统目录内 Winsock LSP 组件：{target}")
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(issues)) > 1:
        score = min(100, score + 5)
    return {
        "kind": "lsp",
        "kind_label": KIND_LABELS["lsp"],
        "location": location or f"HKLM\\{catalog}",
        "catalog": catalog,
        "name": target.rsplit("\\", 1)[-1] if target else "",
        "dll": target or raw_dll,
        "protocol_name": protocol_name,
        "entries": entries,
        "target": target,
        "user_writable": user_writable,
        "remote_path": remote,
        "system_dll": system_dll,
        "exists": exists,
        "issues": issues,
        "reasons": reasons,
        "risk_reason": "；".join(reasons),
        "severity": severity,
        "risk": severity,
        "score": score,
        "invalid": invalid,
        "risky": severity in ("critical", "high", "medium"),
        "value": target or raw_dll,
    }


def analyze_nsp(record: dict[str, Any]) -> dict[str, Any]:
    """分析 Winsock 命名空间提供程序记录（LibraryPath）；不加载 DLL、不发网络请求。"""
    raw_dll = str(record.get("dll") or record.get("library_path") or "").strip()
    catalogs = [str(x) for x in (record.get("catalogs") or []) if x]
    catalog = str(record.get("catalog") or (catalogs[0] if catalogs else "")).strip()
    entries = [str(x) for x in (record.get("entries") or []) if x]
    display_strings = [str(x) for x in (record.get("display_strings") or []) if x]
    enabled_raw = record.get("enabled", True)
    disabled = enabled_raw is False or str(enabled_raw).strip().lower() in ("0", "false", "no")
    location = str(record.get("location") or "").strip()
    row = {
        "kind": "nsp", "kind_label": KIND_LABELS["nsp"], "location": location,
        "catalog": catalog, "catalogs": catalogs, "entries": entries,
        "display_strings": display_strings,
        "name": raw_dll.replace("/", "\\").rsplit("\\", 1)[-1] if raw_dll else "",
        "dll": "", "target": "", "value": "", "enabled": not disabled,
        "user_writable": False, "remote_path": False, "system_dll": False, "exists": None,
        "issues": [], "reasons": [], "risk_reason": "",
        "severity": "none", "risk": "none", "score": 0, "invalid": False, "risky": False,
    }
    if disabled:
        row["dll"] = raw_dll
        row["target"] = raw_dll
        row["value"] = f"{raw_dll}（已禁用）"
        row["reasons"].append("Winsock 命名空间提供程序已禁用（仅记录，不报风险）")
        row["risk_reason"] = "；".join(row["reasons"])
        return row
    target = normalize_dll_path(raw_dll) if raw_dll else ""
    remote = bool(target.startswith(("\\\\", "//")))
    user_writable = bool(target and not remote and _is_user_writable_path(target))
    system_dll = is_system_dll(target) if target else False
    exists: bool | None = None
    if isinstance(record.get("exists"), bool):
        exists = bool(record.get("exists"))
    elif target and not remote:
        try:
            exists = bool(os.path.isfile(target))
        except OSError:
            exists = False
    row.update({"dll": target or raw_dll, "target": target, "value": target or raw_dll,
                "user_writable": user_writable, "remote_path": remote,
                "system_dll": system_dll, "exists": exists})
    issues: list[str] = []
    reasons: list[str] = []
    candidates: list[str] = []
    invalid = False
    if not target:
        invalid = True
        issues.append("missing_nsp_dll")
        reasons.append("Winsock 命名空间提供程序缺少 LibraryPath（失效/损坏，不计入风险等级）")
    else:
        if user_writable:
            candidates.append("critical")
            issues.append("user_writable_nsp")
            reasons.append(f"Winsock 命名空间提供程序指向用户可写目录，可能劫持域名/服务名称解析：{target}")
        if remote:
            candidates.append("high")
            issues.append("remote_nsp")
            reasons.append(f"Winsock 命名空间提供程序指向 UNC/远程路径：{target}")
        if not system_dll and not user_writable and not remote:
            candidates.append("high")
            issues.append("non_system_nsp")
            reasons.append(f"Winsock 命名空间提供程序位于非系统目录，请确认是否由可信网络软件安装：{target}")
        if system_dll and exists is False:
            candidates.append("low")
            issues.append("nsp_dll_missing")
            reasons.append(f"Winsock 命名空间提供程序引用的系统 DLL 不存在（可能是残留目录项）：{target}")
        if not reasons:
            reasons.append(f"系统目录内 Winsock 命名空间提供程序：{target}")
    severity = "invalid" if invalid else (
        max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none")
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(issues)) > 1:
        score = min(100, score + 5)
    row.update({
        "issues": issues, "reasons": reasons, "risk_reason": "；".join(reasons),
        "severity": severity, "risk": severity, "score": score,
        "invalid": invalid, "risky": severity in ("critical", "high", "medium"),
    })
    return row


def analyze_network_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("网络配置记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "proxy":
        return analyze_proxy(record)
    if kind == "winhttp":
        return analyze_winhttp(record)
    if kind == "proxy_env":
        return analyze_proxy_env(record)
    if kind == "lsp":
        return analyze_lsp(record)
    if kind == "nsp":
        return analyze_nsp(record)
    return {
        "kind": kind, "kind_label": kind or "未知类型", "location": str(record.get("location") or ""),
        "name": "", "target": "", "value": "", "user_writable": False, "remote_path": False,
        "issues": ["unknown_kind"], "reasons": ["未知的网络配置检查类型（失效/损坏）"],
        "risk_reason": "未知的网络配置检查类型（失效/损坏）",
        "severity": "invalid", "risk": "invalid", "score": 0, "invalid": True, "risky": False,
    }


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


def enumerate_network_settings() -> list[dict[str, Any]]:
    """只读枚举代理/PAC 设置、WinHTTP 代理与 Winsock LSP 目录；不修改系统、不发网络请求。"""
    if os.name != "nt" or winreg is None:
        return []
    hkcu = winreg.HKEY_CURRENT_USER
    hklm = winreg.HKEY_LOCAL_MACHINE
    records: list[dict[str, Any]] = []
    proxy_enable = _query_value(hkcu, PROXY_KEY, "ProxyEnable")
    proxy_server = _query_value(hkcu, PROXY_KEY, "ProxyServer")
    auto_config_url = _query_value(hkcu, PROXY_KEY, "AutoConfigURL")
    auto_detect = _query_value(hkcu, PROXY_KEY, "AutoDetect")
    proxy_override = _query_value(hkcu, PROXY_KEY, "ProxyOverride")
    records.append({
        "kind": "proxy",
        "location": f"HKCU\\{PROXY_KEY}",
        "proxy_enable": proxy_enable if proxy_enable is not None else 0,
        "proxy_server": str(proxy_server or ""),
        "auto_config_url": str(auto_config_url or ""),
        "auto_detect": auto_detect,
        "proxy_override": str(proxy_override or ""),
    })
    winhttp_raw = _query_value(hklm, WINHTTP_CONNECTIONS_KEY, "WinHttpSettings")
    records.append({
        "kind": "winhttp",
        "location": f"HKLM\\{WINHTTP_CONNECTIONS_KEY}\\WinHttpSettings",
        "raw": bytes(winhttp_raw) if isinstance(winhttp_raw, (bytes, bytearray)) else b"",
    })
    env_entries: list[dict[str, str]] = []
    for scope, path, display in ENV_KEYS:
        root = hkcu if display.startswith("HKCU") else hklm
        raw_env = _enum_reg_values(root, path)
        for name, value in raw_env.items():
            upper = str(name).upper()
            if upper in PROXY_ENV_NAMES and str(value or "").strip():
                env_entries.append({
                    "scope": scope, "name": upper, "value": str(value).strip(),
                    "location": display,
                })
    records.append({
        "kind": "proxy_env",
        "location": "HKCU\\Environment ; HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
        "entries": env_entries,
    })

    aggregated: dict[str, dict[str, Any]] = {}
    for catalog in WINSOCK_CATALOG_KEYS:
        short = catalog.rsplit("\\", 1)[-1]
        for sub in _enum_subkeys(hklm, catalog):
            path = f"{catalog}\\{sub}"
            protocol_name = _query_value(hklm, path, "ProtocolName")
            packed = _query_value(hklm, path, "PackedCatalogItem")
            dll = extract_lsp_dll(str(protocol_name or ""),
                                  packed if isinstance(packed, (bytes, bytearray)) else None)
            if not dll:
                continue
            key = os.path.normcase(dll)
            row = aggregated.get(key)
            if row is None:
                row = {
                    "kind": "lsp", "dll": dll, "catalog": short,
                    "location": f"HKLM\\{catalog}\\{sub}\\PackedCatalogItem",
                    "entries": [], "protocol_names": [],
                }
                aggregated[key] = row
            if sub not in row["entries"]:
                row["entries"].append(sub)
            if protocol_name and str(protocol_name) not in row["protocol_names"]:
                row["protocol_names"].append(str(protocol_name))
            if not row.get("protocol_name") and protocol_name:
                row["protocol_name"] = str(protocol_name)
    records.extend(aggregated.values())
    nsp_aggregated: dict[str, dict[str, Any]] = {}
    for catalog in NAMESPACE_CATALOG_KEYS:
        short = catalog.rsplit("\\", 1)[-1]
        for sub in _enum_subkeys(hklm, catalog):
            path = f"{catalog}\\{sub}"
            library_path = _query_value(hklm, path, "LibraryPath")
            lib = str(library_path or "").strip()
            if not lib:
                continue
            enabled_raw = _query_value(hklm, path, "Enabled")
            try:
                enabled = not (enabled_raw is not None and int(enabled_raw) == 0)
            except (TypeError, ValueError):
                enabled = True
            display = str(_query_value(hklm, path, "DisplayString") or "").strip()
            key = os.path.normcase(lib)
            row = nsp_aggregated.get(key)
            if row is None:
                row = {
                    "kind": "nsp", "dll": lib, "catalogs": [], "catalog": short,
                    "location": f"HKLM\\{catalog}\\{sub}\\LibraryPath",
                    "entries": [], "display_strings": [], "enabled": enabled,
                }
                nsp_aggregated[key] = row
            else:
                row["enabled"] = bool(row.get("enabled") or enabled)
            if short not in row["catalogs"]:
                row["catalogs"].append(short)
            entry = f"{short}\\{sub}"
            if entry not in row["entries"]:
                row["entries"].append(entry)
            if display and display not in row["display_strings"]:
                row["display_strings"].append(display)
    records.extend(nsp_aggregated.values())
    return records


def audit_network_settings(records: list[dict[str, Any]] | None = None, *,
                           limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检代理/PAC、Winsock LSP 与命名空间提供程序；传入 ``records`` 可离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持网络配置巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_network_settings()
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
            analyzed.append(analyze_network_record(record))
        except Exception:  # noqa: BLE001 - 单条记录异常不影响整体巡检
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["location"].lower()))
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
        "note": "只读检查系统代理/PAC 设置、机器级 WinHTTP 代理配置、代理环境变量（HTTP_PROXY 等）、Winsock LSP 与命名空间提供程序目录，"
                "不修改代理或网络配置、不加载 DLL、不发起网络请求；代理/PAC 属于配置面线索，请结合网络环境确认。",
    }
