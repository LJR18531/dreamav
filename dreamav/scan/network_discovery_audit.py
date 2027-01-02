"""网络发现与 WebDAV 客户端服务暴露面体检（原创只读小工具）。

只读读取以下服务注册表
``HKLM\\SYSTEM\\CurrentControlSet\\Services\\<服务>\\Start``：
- ``WebClient``：WebDAV/HTTP UNC 客户端；自动启动为中关注（WebDAV 远程路径
  诱导、凭据泄露与横向移动面扩大），手动/禁用/未安装不告警；
- ``SSDPSRV``、``upnphost``、``FDResPub``、``fdPHost``：SSDP/UPnP/功能发现；
  自动启动时合并为一条低关注提示，手动/禁用/未安装不告警；
- 非常规 Win32 服务启动类型（非 2/3/4）给出低关注提示。

本模块**只读**：不启停或修改服务、不修改注册表、不发送 SSDP/UPnP/mDNS
发现报文、不访问网络。``snapshot`` 与 ``collector`` 可注入。Rust 负责判定/
聚合/排序；原生库不可用或异常时回退本文件同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
_WEBCLIENT_KEY = "WebClient"
_DISCOVERY_KEYS: tuple[tuple[str, str, str], ...] = (
    ("SSDPSRV", "ssdpsrv", "SSDPSRV"),
    ("upnphost", "upnphost", "upnphost"),
    ("FDResPub", "fdrespub", "FDResPub"),
    ("fdPHost", "fdphost", "fdPHost"),
)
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
        "webclient_start": None, "webclient_state": "unknown",
        "ssdpsrv_start": None, "upnphost_start": None,
        "fdrespub_start": None, "fdphost_start": None,
        "discovery_auto_services": [], "discovery_auto_count": 0,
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


def _service_state(raw: Any, present: bool) -> tuple[str, int | None]:
    if not present or raw is None:
        return "absent", None
    parsed = _to_int(raw)
    if parsed is None:
        return "invalid", None
    if parsed in (2, 3, 4):
        return {2: "automatic", 3: "manual", 4: "disabled"}[parsed], parsed
    return "unexpected", parsed


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "网络发现体检快照读取失败",
                             warnings, now)
    findings: list[dict[str, Any]] = []
    services = snapshot.get("services")
    if not isinstance(services, dict):
        services = {}

    raw_webclient = services.get("WebClient")
    webclient_state, webclient_start = _service_state(
        raw_webclient, "WebClient" in services and raw_webclient is not None)
    if webclient_state == "automatic":
        _add(findings, "medium", "webclient_automatic",
             "WebClient（WebDAV 客户端）服务自动启动",
             "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WebClient\\Start=2（自动）；"
             "WebClient 会自动处理 WebDAV/HTTP UNC 路径，扩大远程路径诱导与凭据泄露面。",
             "若无 WebDAV 访问需求，将 WebClient 服务设为手动（3）或禁用（4），避免自动启动。")
    elif webclient_state in ("unexpected", "invalid"):
        _add(findings, "low", "webclient_start_unexpected",
             "WebClient 服务启动类型取值异常",
             f"WebClient\\Start={_clean_text(raw_webclient, 80)} 不在常规 Win32 服务启动类型 2/3/4 范围内。",
             "将 WebClient 的 Start 设为 3（手动）或 4（禁用），并复查是否有软件篡改服务配置。")

    discovery_starts: dict[str, int | None] = {}
    disc_auto: list[str] = []
    disc_unexpected: list[str] = []
    for key, out_key, label in _DISCOVERY_KEYS:
        raw = services.get(key)
        state, parsed = _service_state(raw, key in services and raw is not None)
        discovery_starts[out_key] = parsed
        if state == "automatic":
            disc_auto.append(label)
        elif state in ("unexpected", "invalid"):
            disc_unexpected.append(f"{label}={_clean_text(raw, 80)}")
    if disc_auto:
        _add(findings, "low", "discovery_services_automatic",
             "网络发现相关服务设为自动启动",
             f"以下网络发现/设备发布服务为自动启动：{'、'.join(disc_auto)}；"
             "会增加局域网设备发现与 UPnP/SSDP 暴露面。",
             "如无家庭组/UPnP 设备发现需求，将上述服务设为手动或禁用，并按需关闭网络发现。")
    if disc_unexpected:
        _add(findings, "low", "discovery_services_start_unexpected",
             "网络发现服务启动类型取值异常",
             f"以下服务 Start 取值不在常规 Win32 服务范围 2/3/4 内：{'、'.join(disc_unexpected)}。",
             "核对这些服务的启动配置，非驱动服务建议设为手动（3）或禁用（4）。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "webclient_start": webclient_start,
        "webclient_state": webclient_state,
        "ssdpsrv_start": discovery_starts.get("ssdpsrv"),
        "upnphost_start": discovery_starts.get("upnphost"),
        "fdrespub_start": discovery_starts.get("fdrespub"),
        "fdphost_start": discovery_starts.get("fdphost"),
        "discovery_auto_services": disc_auto,
        "discovery_auto_count": len(disc_auto),
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 WebClient、SSDPSRV、upnphost、FDResPub、fdPHost 服务 Start 注册表值；"
                 "未安装/未配置服务不告警，手动/禁用不告警，仅自动启动或异常取值给出提示；"
                 "不启停服务、不修改注册表、不访问网络、不发起设备发现。"),
    }


def analyze_network_discovery(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a network-discovery snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("网络发现体检快照格式无效", [])
    try:
        result = rust_core.tool_analyze("network_discovery_audit", snapshot)
        if isinstance(result, dict):
            return result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _read_start(winreg: Any, root: Any, service: str, access: int,
                warnings: list[str]) -> Any:
    path = _SERVICES_KEY + "\\" + service
    try:
        with winreg.OpenKey(root, path, 0, access) as handle:
            try:
                value, _kind = winreg.QueryValueEx(handle, "Start")
                return value
            except OSError:
                return None
    except FileNotFoundError:
        return None
    except OSError as exc:
        warnings.append(f"读取 {service} 服务配置失败：{type(exc).__name__}: {exc}")
        return None


def _collect_network_discovery() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "网络发现体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    services: dict[str, Any] = {}
    for service in (_WEBCLIENT_KEY,) + tuple(key for key, _, _ in _DISCOVERY_KEYS):
        value = _read_start(winreg, hklm, service, access, warnings)
        if value is not None:
            services[service] = value
    return {
        "ok": True,
        "services": services,
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_network_discovery(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_network_discovery
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"网络发现体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("网络发现体检快照格式无效", [])
    try:
        return analyze_network_discovery(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"网络发现体检分析失败：{type(exc).__name__}: {exc}", [])
