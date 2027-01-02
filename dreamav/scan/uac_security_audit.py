"""用户账户控制（UAC）与管理员令牌策略只读体检（原创小工具）。

只读读取 ``HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System``：
- ``EnableLUA``：UAC 总开关；
- ``ConsentPromptBehaviorAdmin``：管理员提升提示行为；
- ``PromptOnSecureDesktop``：UAC 提示是否显示在安全桌面；
- ``LocalAccountTokenFilterPolicy``：远程登录本地管理员令牌过滤策略；
- ``FilterAdministratorToken`` 与 ``EnableVirtualization``：仅作为事实字段展示。

低误报约束：未配置项按 Windows 默认处理，不告警；仅对显式弱配置给出线索，
UAC 总开关关闭时不再重复叠加提权提示行为告警。

本模块**只读**：不修改注册表、不调整 UAC、不启停服务、不发起任何提权操作、不联网。
Rust 引擎负责判定/聚合；原生库不可用或异常时回退本文件的同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_UAC_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
_VALUE_NAMES = (
    "EnableLUA",
    "ConsentPromptBehaviorAdmin",
    "PromptOnSecureDesktop",
    "LocalAccountTokenFilterPolicy",
    "FilterAdministratorToken",
    "EnableVirtualization",
)
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}
_CONSENT_LABELS = {
    0: "不提示直接提升（最弱）",
    1: "在安全桌面提示凭据",
    2: "在安全桌面提示同意",
    3: "提示凭据",
    4: "提示同意",
    5: "仅对非 Windows 二进制提示同意",
}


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
        "enable_lua": None,
        "consent_prompt_behavior_admin": None,
        "consent_prompt_behavior_admin_label": "未知",
        "prompt_on_secure_desktop": None,
        "local_account_token_filter_policy": None,
        "filter_administrator_token": None,
        "enable_virtualization": None,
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


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "UAC 安全快照读取失败",
                             warnings, now)

    raw = snapshot.get("settings")
    settings = raw if isinstance(raw, dict) else {}
    enable_lua = _to_int(settings.get("EnableLUA"))
    consent = _to_int(settings.get("ConsentPromptBehaviorAdmin"))
    secure_desktop = _to_int(settings.get("PromptOnSecureDesktop"))
    token_filter = _to_int(settings.get("LocalAccountTokenFilterPolicy"))
    filter_admin = _to_int(settings.get("FilterAdministratorToken"))
    virtualization = _to_int(settings.get("EnableVirtualization"))
    consent_label = _CONSENT_LABELS.get(consent, "未配置/默认") if consent is not None else "未配置/默认"

    findings: list[dict[str, Any]] = []
    if enable_lua == 0:
        _add(findings, "high", "uac_disabled",
             "用户账户控制（UAC）被关闭",
             "EnableLUA=0；管理员进程将以完整令牌运行，无法通过 UAC 降低权限提升与静默提权风险。",
             "将 EnableLUA 设为 1 并重启；随后检查 ConsentPromptBehaviorAdmin 与 PromptOnSecureDesktop 是否保持安全值。")
    else:
        if consent == 0:
            _add(findings, "high", "uac_admin_no_prompt",
                 "管理员提权不提示（自动批准）",
                 "ConsentPromptBehaviorAdmin=0；管理员权限请求不会显示 UAC 提示，恶意程序可在无提示下静默提升。",
                 "将 ConsentPromptBehaviorAdmin 设为 2（在安全桌面提示同意）或 1（在安全桌面提示凭据）。")
        elif consent is not None and consent not in (1, 2, 3, 4, 5):
            _add(findings, "low", "uac_invalid_consent_setting",
                 "管理员 UAC 提示行为配置值异常",
                 f"ConsentPromptBehaviorAdmin={consent}，不是有效的 0-5 配置值。",
                 "核对 UAC 组策略与本地安全策略，恢复标准的管理员提升提示行为。")
        if secure_desktop == 0:
            _add(findings, "medium", "uac_secure_desktop_disabled",
                 "UAC 提示未显示在安全桌面",
                 "PromptOnSecureDesktop=0；UAC 提示显示在普通桌面，可能被同会话低权限进程伪造、遮挡或自动点击。",
                 "将 PromptOnSecureDesktop 设为 1，确保 UAC 提示在独立安全桌面显示。")
        if token_filter == 1:
            _add(findings, "medium", "uac_local_account_token_filter_policy_enabled",
                 "已启用 LocalAccountTokenFilterPolicy（削弱远程 UAC 令牌过滤）",
                 "LocalAccountTokenFilterPolicy=1；远程登录的本地管理员组账户可保留完整管理员令牌，可能被用于横向移动。",
                 "除非确有受控的 SMB/管理自动化需求，否则将该值设为 0 或删除；如必须保留，请限制 445/5985 仅对可信来源开放。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "enable_lua": enable_lua,
        "consent_prompt_behavior_admin": consent,
        "consent_prompt_behavior_admin_label": consent_label,
        "prompt_on_secure_desktop": secure_desktop,
        "local_account_token_filter_policy": token_filter,
        "filter_administrator_token": filter_admin,
        "enable_virtualization": virtualization,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 UAC 开关、管理员提升提示行为、安全桌面提示与远程令牌过滤策略；"
                 "未配置项按系统默认处理，不修改注册表、不调整 UAC、不发起提权操作、不联网。"),
    }


def analyze_uac_security(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a collected UAC snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("UAC 安全快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("uac_security_audit", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _collect_uac_security() -> dict[str, Any]:
    """Read UAC policy values (read-only). Returns an analysis snapshot."""
    if os.name != "nt":
        return {"ok": False, "error": "UAC 安全体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    settings: dict[str, Any] = {name: None for name in _VALUE_NAMES}
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _UAC_KEY, 0, access) as handle:
            for name in _VALUE_NAMES:
                try:
                    value, _kind = winreg.QueryValueEx(handle, name)
                    settings[name] = value
                except OSError:
                    continue
    except FileNotFoundError:
        pass
    except OSError as exc:
        warnings.append(f"读取 UAC 策略失败：{type(exc).__name__}: {exc}")
    return {
        "ok": True,
        "settings": settings,
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_uac_security(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_uac_security
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"UAC 安全体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("UAC 安全快照格式无效", [])
    try:
        return analyze_uac_security(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"UAC 安全体检分析失败：{type(exc).__name__}: {exc}", [])
