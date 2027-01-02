"""WinINET 代理与 PAC 自动配置劫持只读体检（原创只读小工具）。

只读读取四个注册表层（组策略优先级高于用户/机器本地配置）：
- ``HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings``；
- ``HKCU\\Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings``；
- ``HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings``；
- ``HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings``。

每层读取 ``ProxyEnable``、``ProxyServer``、``AutoConfigURL``、``AutoDetect``、
``ProxyOverride``。风险判定遵循低误报原则：
- PAC 指向本地路径/UNC/``file:``、URL 内嵌凭据为高关注；非常规协议/无效 URL 为需关注；
- 非组策略下发的用户/机器级 PAC 为需关注（常见代理劫持/广告软件写法）；
  组策略明文 HTTP PAC 仅作低关注提示；
- ``ProxyEnable=1`` 但无代理服务器与 PAC、代理指向本机回环地址、ProxyEnable 非法值为低关注；
- 未配置 PAC/代理、正常组策略 HTTPS PAC 不告警。

本模块**只读**：不修改代理/PAC 配置、不访问 PAC URL、不发起网络请求；``snapshot``
与 ``collector`` 可注入。Rust 负责判定/聚合/排序；原生库不可用或异常时回退本文件同语义实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_FIELDS: tuple[tuple[str, str], ...] = (
    ("proxy_enable", "ProxyEnable"),
    ("proxy_server", "ProxyServer"),
    ("auto_config_url", "AutoConfigURL"),
    ("auto_detect", "AutoDetect"),
    ("proxy_override", "ProxyOverride"),
)
_FIELD_KEYS = tuple(key for key, _ in _FIELDS)
_POLICY_HKLM = r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"
_POLICY_HKCU = r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"
_USER = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_MACHINE = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}


def _clean_text(value: Any, limit: int = 400) -> str:
    if value is None:
        return ""
    text = "True" if value is True else ("False" if value is False else str(value))
    return "".join(ch for ch in text if ch >= " " or ch == "\t").strip()[:limit]


def _to_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _warnings(snapshot: dict[str, Any]) -> list[str]:
    raw = snapshot.get("warnings")
    if isinstance(raw, str):
        items: list[Any] = [raw]
    elif isinstance(raw, list):
        items = raw
    else:
        return []
    out: list[str] = []
    for item in items:
        text = _clean_text(item, 4096)
        if text:
            out.append(text)
    return out


def _error_result(error: str, warnings: list[str] | None = None, now: Any = 0.0) -> dict[str, Any]:
    return {
        "ok": False, "error": error,
        "proxy_enable": None, "proxy_server": None,
        "auto_config_url": None, "auto_detect": None,
        "proxy_override": None,
        "auto_config_url_source": "", "policy_controlled": False,
        "status": "ok", "findings": [], "finding_count": 0,
        "high_count": 0, "medium_count": 0, "low_count": 0,
        "warnings": warnings or [], "generated_at": now,
    }


def _add(findings: list[dict[str, Any]], severity: str, code: str,
         title: str, detail: str, advice: str) -> None:
    findings.append({
        "severity": severity,
        "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code, "title": title, "detail": detail, "advice": advice,
    })


def _is_blank_value(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _effective_value(snapshot: dict[str, Any], field: str) -> tuple[Any, str]:
    for source in ("policy_hklm", "policy_hkcu", "user", "machine"):
        layer = snapshot.get(source)
        if not isinstance(layer, dict):
            continue
        value = layer.get(field)
        if not _is_blank_value(value):
            return value, source
    return None, ""


def _policy_controlled(snapshot: dict[str, Any]) -> bool:
    for source in ("policy_hklm", "policy_hkcu"):
        layer = snapshot.get(source)
        if not isinstance(layer, dict):
            continue
        for field in _FIELD_KEYS:
            if not _is_blank_value(layer.get(field)):
                return True
    return False


def _is_local_pac(url: str) -> bool:
    lower = url.strip().lower()
    if lower.startswith("file:") or lower.startswith("\\\\") or lower.startswith("//"):
        return True
    return (len(lower) >= 3 and "a" <= lower[0] <= "z" and lower[1] == ":"
            and lower[2] in ("\\", "/"))


def _pac_classification(url: str) -> str:
    lower = url.strip().lower()
    if _is_local_pac(lower):
        return "local"
    pos = lower.find("://")
    if pos < 0:
        return "invalid"
    scheme = lower[:pos]
    rest = lower[pos + 3:]
    authority = rest
    for i, ch in enumerate(rest):
        if ch in "/?#":
            authority = rest[:i]
            break
    if "@" in authority:
        return "credentials"
    if scheme not in ("http", "https"):
        return "scheme"
    return "http" if scheme == "http" else "https"


def _host_from_endpoint(part: str) -> str:
    s = part.strip()
    if "=" in s:
        s = s.split("=", 1)[1].strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    for i, ch in enumerate(s):
        if ch in "/?#":
            s = s[:i]
            break
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    if s.startswith("["):
        end = s.find("]")
        return s[1:end] if end >= 0 else s
    if ":" in s:
        host, port = s.rsplit(":", 1)
        if port and port.isdigit():
            return host
    return s


def _has_loopback(server: str) -> bool:
    for part in server.split(";"):
        if not part.strip():
            continue
        host = _host_from_endpoint(part).strip().lower()
        if host == "localhost" or host == "127.0.0.1" or host == "::1" or host.startswith("127."):
            return True
    return False


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "代理配置体检快照读取失败",
                             warnings, now)
    findings: list[dict[str, Any]] = []
    policy_controlled = _policy_controlled(snapshot)

    raw_enable, _ = _effective_value(snapshot, "proxy_enable")
    proxy_enable: int | None = None
    if raw_enable is not None:
        parsed = _to_int(raw_enable)
        if parsed is None:
            _add(findings, "low", "proxy_enable_invalid_value",
                 "WinINET ProxyEnable 取值异常",
                 f"代理启用开关 ProxyEnable={_clean_text(raw_enable, 80)} 无法识别为 0/1。",
                 "检查 Internet 选项或注册表 Internet Settings 下的 ProxyEnable 值，必要时重置为 0 或 1。")
        else:
            proxy_enable = parsed

    server_raw, _ = _effective_value(snapshot, "proxy_server")
    pac_raw, pac_source = _effective_value(snapshot, "auto_config_url")
    autodetect_raw, _ = _effective_value(snapshot, "auto_detect")
    override_raw, _ = _effective_value(snapshot, "proxy_override")

    proxy_server = _clean_text(server_raw, 512) or None
    auto_config_url = _clean_text(pac_raw, 512) or None
    proxy_override = _clean_text(override_raw, 512) or None
    auto_detect = _to_int(autodetect_raw)

    if auto_config_url is not None:
        url = auto_config_url
        kind = _pac_classification(url)
        if kind == "local":
            _add(findings, "high", "proxy_pac_local_path",
                 "WinINET 自动代理配置指向本地路径或 UNC",
                 f"AutoConfigURL={url} 指向本地文件/网络共享，低权限进程可替换 PAC 脚本劫持全部 HTTP(S) 流量。",
                 "删除或修正 AutoConfigURL；如使用企业 PAC，应由可验证的 HTTPS 策略地址下发。")
        elif kind == "credentials":
            _add(findings, "high", "proxy_pac_credentials",
                 "WinINET 自动代理配置 URL 内嵌凭据",
                 f"AutoConfigURL={url} 的 URL 权威段包含用户信息（@），可能泄露凭据或混淆真实主机。",
                 "移除 URL 中的用户名/口令，核对 PAC 主机来源并改用受控策略下发。")
        elif kind == "scheme":
            _add(findings, "medium", "proxy_pac_unsupported_scheme",
                 "WinINET 自动代理配置使用非常规协议",
                 f"AutoConfigURL={url} 不是 http/https 协议。",
                 "核对 PAC 配置来源，改用受控的 http/https 地址或删除该配置。")
        elif kind == "invalid":
            _add(findings, "medium", "proxy_pac_invalid_url",
                 "WinINET 自动代理配置地址无效",
                 f"AutoConfigURL={url} 不是合法的 http/https URL 或本地路径。",
                 "检查 AutoConfigURL 配置，确认是否被第三方软件/广告软件篡改。")
        else:
            if pac_source in ("user", "machine"):
                label = "用户级" if pac_source == "user" else "机器级"
                _add(findings, "medium", "proxy_pac_unmanaged",
                     "检测到非组策略下发的 WinINET 自动代理配置",
                     f"{label} Internet Settings 配置了 AutoConfigURL={url}；非策略 PAC 常被广告软件或代理劫持写入。",
                     "确认该 PAC 是否由可信 VPN/运维软件设置；如来源不明，删除 AutoConfigURL 并检查代理设置。")
            elif kind == "http":
                _add(findings, "low", "proxy_pac_unencrypted",
                     "组策略 PAC 使用明文 HTTP 下发",
                     f"策略 AutoConfigURL={url} 使用 http:// 明文下发；请确认 PAC 主机可信且网络路径可防篡改。",
                     "条件允许时改用 HTTPS 托管 PAC，或限制 PAC 主机仅企业内网可达。")

    if proxy_enable == 1:
        if proxy_server is None and auto_config_url is None:
            _add(findings, "low", "proxy_enabled_without_server",
                 "WinINET 已启用代理但未配置代理服务器",
                 "ProxyEnable=1 但 ProxyServer 与 AutoConfigURL 均为空，代理配置可能不完整或存在残留。",
                 "检查 Internet 选项代理设置，关闭无用代理或补全代理服务器配置。")
        if proxy_server is not None and _has_loopback(proxy_server):
            _add(findings, "low", "proxy_loopback",
                 "WinINET 代理服务器指向本机回环地址",
                 f"ProxyEnable=1 且 ProxyServer={proxy_server} 包含本机回环地址；本机代理软件可拦截/修改全部 HTTP(S) 流量。",
                 "确认是否为本机调试/代理工具；如非明确需要，关闭本机代理并检查代理软件来源。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "proxy_enable": proxy_enable,
        "proxy_server": proxy_server,
        "auto_config_url": auto_config_url,
        "auto_detect": auto_detect,
        "proxy_override": proxy_override,
        "auto_config_url_source": pac_source,
        "policy_controlled": policy_controlled,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 HKLM/HKCU 组策略与用户/机器 WinINET Internet Settings 的 ProxyEnable、ProxyServer、AutoConfigURL、AutoDetect、ProxyOverride；不修改代理配置、不访问 PAC URL、不联网。",
    }


def analyze_proxy_security(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a WinINET proxy snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("代理配置体检快照格式无效", [])
    try:
        result = rust_core.tool_analyze("proxy_security_audit", snapshot)
        if isinstance(result, dict):
            return result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _read_layer(winreg: Any, root: Any, path: str, access: int,
                warnings: list[str], label: str) -> dict[str, Any]:
    layer: dict[str, Any] = {field: None for field in _FIELD_KEYS}
    try:
        with winreg.OpenKey(root, path, 0, access) as handle:
            for field, name in _FIELDS:
                try:
                    value, _kind = winreg.QueryValueEx(handle, name)
                    layer[field] = value
                except OSError:
                    layer[field] = None
    except FileNotFoundError:
        pass
    except OSError as exc:
        warnings.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
    return layer


def _collect_proxy_security() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "代理配置体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    layers = (
        ("policy_hklm", winreg.HKEY_LOCAL_MACHINE, _POLICY_HKLM, "HKLM 组策略代理配置"),
        ("policy_hkcu", winreg.HKEY_CURRENT_USER, _POLICY_HKCU, "HKCU 组策略代理配置"),
        ("user", winreg.HKEY_CURRENT_USER, _USER, "用户代理配置"),
        ("machine", winreg.HKEY_LOCAL_MACHINE, _MACHINE, "机器代理配置"),
    )
    out: dict[str, Any] = {"ok": True, "warnings": warnings, "generated_at": time.time()}
    for key, root, path, label in layers:
        out[key] = _read_layer(winreg, root, path, access, warnings, label)
    return out


def scan_proxy_security(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_proxy_security
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"代理配置体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("代理配置体检快照格式无效", [])
    try:
        return analyze_proxy_security(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"代理配置体检分析失败：{type(exc).__name__}: {exc}", [])
