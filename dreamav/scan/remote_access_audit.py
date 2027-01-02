"""远程访问服务与 WinRM 安全配置只读体检（原创小工具）。

只读读取以下注册表项（不包含 RDP，RDP 由 ``rdp_security_audit`` 单独覆盖）：
- 服务启动类型：``HKLM\\SYSTEM\\CurrentControlSet\\Services\\{WinRM,RemoteRegistry,TlntSvr,sshd}`` 的 ``Start``；
- WinRM/WSMan 服务端配置：``HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WSMAN\\Service``
  的 ``AllowUnencrypted`` 与 ``AuthBasic``（普通用户无权限读取时记为不可访问，不告警）。

判定要点：
- WinRM / RemoteRegistry：禁用正常，手动启动低关注，自动启动中关注；
- Telnet：存在且未禁用（Start≠4）即高关注；
- OpenSSH sshd：未安装正常，禁用正常，手动启动低关注，自动启动中关注；
- WSMan ``AllowUnencrypted=True`` 高关注，``AuthBasic=True`` 中关注；
- 未安装或未配置项不告警，低关注项不影响 ``status``（仅提示）。

本模块**只读**：不启停服务、不修改注册表、不执行命令、不发起远程连接或网络探测。
Rust 引擎负责判定/聚合；原生库不可用或异常时回退本文件的同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_SERVICES = (
    ("winrm", "WinRM"),
    ("remote_registry", "RemoteRegistry"),
    ("telnet", "TlntSvr"),
    ("sshd", "sshd"),
)
_WSMAN_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service"
_WSMAN_VALUES = ("AllowUnencrypted", "AuthBasic")
_START_LABELS = {0: "引导启动", 1: "系统启动", 2: "自动", 3: "手动", 4: "已禁用"}
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}


def _clean_text(value: Any, limit: int = 400) -> str:
    if value is None:
        return ""
    text = "True" if value is True else ("False" if value is False else str(value))
    filtered = "".join(ch for ch in text if ch >= " " or ch == "\t")
    return filtered.strip()[:limit]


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


def _to_bool_opt(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("1", "true", "yes", "on"):
            return True
        if text in ("0", "false", "no", "off"):
            return False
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
        "ok": False,
        "error": error,
        "winrm_present": False,
        "winrm_start": None,
        "winrm_start_label": "未知",
        "remote_registry_present": False,
        "remote_registry_start": None,
        "remote_registry_start_label": "未知",
        "telnet_present": False,
        "telnet_start": None,
        "telnet_start_label": "未知",
        "sshd_present": False,
        "sshd_start": None,
        "sshd_start_label": "未知",
        "wsman_accessible": False,
        "winrm_allow_unencrypted": None,
        "winrm_basic_auth": None,
        "status": "ok",
        "findings": [],
        "finding_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "warnings": warnings or [],
        "generated_at": now,
    }


def _add(findings: list[dict[str, Any]], severity: str, code: str,
         title: str, detail: str, advice: str) -> None:
    findings.append({
        "severity": severity,
        "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code,
        "title": title,
        "detail": detail,
        "advice": advice,
    })


def _section(snapshot: dict[str, Any], name: str) -> dict[str, Any]:
    raw = snapshot.get(name)
    return raw if isinstance(raw, dict) else {}


def _service(snapshot: dict[str, Any], pid: str) -> tuple[bool, int | None]:
    raw = (_section(snapshot, "services")).get(pid)
    raw = raw if isinstance(raw, dict) else {}
    present = bool(raw.get("present"))
    start = _to_int(raw.get("start"))
    return present, start


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "远程访问服务快照读取失败",
                             warnings, now)

    service_facts: dict[str, tuple[bool, int | None]] = {}
    for pid, _name in _SERVICES:
        service_facts[pid] = _service(snapshot, pid)
    wsman = _section(snapshot, "wsman")
    wsman_accessible = bool(wsman.get("accessible"))
    wsman_values = wsman.get("values") if isinstance(wsman.get("values"), dict) else {}
    allow_unencrypted = _to_bool_opt(wsman_values.get("AllowUnencrypted")) if wsman_accessible else None
    basic_auth = _to_bool_opt(wsman_values.get("AuthBasic")) if wsman_accessible else None

    findings: list[dict[str, Any]] = []

    winrm_present, winrm_start = service_facts["winrm"]
    if winrm_present and winrm_start == 3:
        _add(findings, "low", "winrm_manual_start",
             "WinRM 服务为手动启动",
             "WinRM 服务启动类型为手动（Start=3），可被远程管理工具或攻击者按需拉起；请确认未配置监听与信任主机。",
             "若不使用 WinRM，将 WinRM 服务设为禁用（Start=4）；如确需使用，请限制监听地址、认证方式与信任主机。")
    elif winrm_present and winrm_start in (0, 1, 2):
        _add(findings, "medium", "winrm_remote_service_enabled",
             "WinRM 服务已启用自动启动",
             f"WinRM 服务启动类型为 {_START_LABELS.get(winrm_start, '未知')}（Start={winrm_start}）；"
             "提供远程 PowerShell/WSMan 管理入口，可能被用于横向移动与远程命令执行。",
             "如无集中管理需求，将 WinRM 服务设为禁用（Start=4）；如确需使用，请限制监听范围、启用 Kerberos/证书认证并移除不必要的信任主机。")

    remote_present, remote_start = service_facts["remote_registry"]
    if remote_present and remote_start == 3:
        _add(findings, "low", "remote_registry_manual_start",
             "RemoteRegistry 服务为手动启动",
             "RemoteRegistry 服务启动类型为手动（Start=3），远程注册表访问可被按需启用；请确认是否需要。",
             "如无远程注册表管理需求，将 RemoteRegistry 服务设为禁用（Start=4）。")
    elif remote_present and remote_start in (0, 1, 2):
        _add(findings, "medium", "remote_registry_enabled",
             "RemoteRegistry 服务已启用",
             f"RemoteRegistry 服务启动类型为 {_START_LABELS.get(remote_start, '未知')}（Start={remote_start}）；"
             "允许远程读取/修改注册表，可能扩大横向移动面。",
             "将 RemoteRegistry 服务设为禁用（Start=4），仅在确有受控管理需求时临时启用。")

    telnet_present, telnet_start = service_facts["telnet"]
    if telnet_present and telnet_start != 4:
        _add(findings, "high", "telnet_service_enabled",
             "Telnet 服务端未禁用",
             f"Telnet 服务端存在且启动类型为 {_START_LABELS.get(telnet_start, '未知/未配置')}（Start={telnet_start if telnet_start is not None else '未配置'}）；"
             "Telnet 明文传输账号口令且缺乏完整性保护。",
             "禁用并移除 Telnet 服务端（Start=4），改用 SSH 或其他加密远程管理方式。")

    sshd_present, sshd_start = service_facts["sshd"]
    if sshd_present and sshd_start == 3:
        _add(findings, "low", "sshd_manual_start",
             "OpenSSH 服务端为手动启动",
             "sshd 服务启动类型为手动（Start=3），可被按需拉起；请确认是否部署了 OpenSSH 服务端及配置是否安全。",
             "如不提供 SSH 远程管理，将 sshd 服务设为禁用（Start=4）；如确需使用，请检查 sshd_config 的认证与监听配置。")
    elif sshd_present and sshd_start in (0, 1, 2):
        _add(findings, "medium", "sshd_auto_start",
             "OpenSSH 服务端已启用自动启动",
             f"sshd 服务启动类型为 {_START_LABELS.get(sshd_start, '未知')}（Start={sshd_start}）；"
             "SSH 远程管理入口持续开放，需核查弱口令、密码认证与可见网络范围。",
             "确认 SSH 服务端为业务所需；限制来源地址、优先使用密钥认证，并审查 sshd_config。")

    if allow_unencrypted is True:
        _add(findings, "high", "winrm_allow_unencrypted",
             "WinRM 允许未加密流量",
             "WSMan AllowUnencrypted=True；凭据与远程命令可能以未加密形式传输，易被中间人窃听或篡改。",
             "将 WSMan AllowUnencrypted 设为 False，并使用 HTTPS/5986 或 Kerberos 消息加密。")
    if basic_auth is True:
        _add(findings, "medium", "winrm_basic_auth",
             "WinRM 启用 Basic 认证",
             "WSMan AuthBasic=True；Basic 认证会以可逆/明文形式传输凭据，建议改用 Kerberos/Negotiate 或证书认证。",
             "将 WSMan AuthBasic 设为 False，并改用 Kerberos、Negotiate 或证书认证。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "winrm_present": winrm_present,
        "winrm_start": winrm_start,
        "winrm_start_label": _START_LABELS.get(winrm_start, "未知") if winrm_start is not None else "未知",
        "remote_registry_present": remote_present,
        "remote_registry_start": remote_start,
        "remote_registry_start_label": _START_LABELS.get(remote_start, "未知") if remote_start is not None else "未知",
        "telnet_present": telnet_present,
        "telnet_start": telnet_start,
        "telnet_start_label": _START_LABELS.get(telnet_start, "未知") if telnet_start is not None else "未知",
        "sshd_present": sshd_present,
        "sshd_start": sshd_start,
        "sshd_start_label": _START_LABELS.get(sshd_start, "未知") if sshd_start is not None else "未知",
        "wsman_accessible": wsman_accessible,
        "winrm_allow_unencrypted": allow_unencrypted,
        "winrm_basic_auth": basic_auth,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 WinRM、RemoteRegistry、Telnet、OpenSSH sshd 服务启动类型与 WSMan AllowUnencrypted/AuthBasic；"
                 "WSMan 配置不可访问或服务未安装按默认处理不告警；不启停服务、不修改注册表、不执行命令、不联网。"),
    }


def analyze_remote_access(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a collected remote-access services snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("远程访问服务快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("remote_access_audit", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _collect_remote_access() -> dict[str, Any]:
    """Read remote-access service and WSMan settings (read-only)."""
    if os.name != "nt":
        return {"ok": False, "error": "远程访问服务体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    services: dict[str, Any] = {}
    for pid, service_name in _SERVICES:
        present = False
        start: Any = None
        try:
            with winreg.OpenKey(hklm, f"SYSTEM\\CurrentControlSet\\Services\\{service_name}", 0, access) as handle:
                present = True
                try:
                    start, _kind = winreg.QueryValueEx(handle, "Start")
                except OSError:
                    start = None
        except FileNotFoundError:
            present = False
        except OSError as exc:
            warnings.append(f"读取服务 {service_name} 失败：{type(exc).__name__}: {exc}")
        services[pid] = {"present": present, "start": start}

    wsman_accessible = False
    wsman_values: dict[str, Any] = {name: None for name in _WSMAN_VALUES}
    try:
        with winreg.OpenKey(hklm, _WSMAN_KEY, 0, access) as handle:
            wsman_accessible = True
            for name in _WSMAN_VALUES:
                try:
                    value, _kind = winreg.QueryValueEx(handle, name)
                    wsman_values[name] = value
                except OSError:
                    continue
    except (FileNotFoundError, PermissionError):
        wsman_accessible = False
    except OSError as exc:
        warnings.append(f"读取 WSMan 配置失败：{type(exc).__name__}: {exc}")
    return {
        "ok": True,
        "services": services,
        "wsman": {"accessible": wsman_accessible, "values": wsman_values},
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_remote_access(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_remote_access
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"远程访问服务体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("远程访问服务快照格式无效", [])
    try:
        return analyze_remote_access(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"远程访问服务体检分析失败：{type(exc).__name__}: {exc}", [])
