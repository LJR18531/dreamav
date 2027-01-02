"""SmartScreen 与 Web 内容信誉防护只读体检（原创小工具）。

只读读取：
- 组策略 ``HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System`` 的
  ``EnableSmartScreen``（0 关闭、1 开启）与 ``ShellSmartScreenLevel``（Warn/Block）；
- 本地 ``HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer`` 的
  ``SmartScreenEnabled``（Off/Warn/RequireAdmin）；
- ``HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppHost`` 的
  ``EnableWebContentEvaluation``（0 关闭、1 开启）。

判定要点：
- 策略优先于 Explorer 本地值；策略显式关闭为高关注并只报根因；
- 策略开启但级别为 Warn 为低关注，级别异常为低关注，缺级别按开启处理不告警；
- 策略缺失或无效时检查 Explorer：Off 高关注、Warn 低关注、RequireAdmin 正常、
  异常值低关注；未配置不告警；
- AppHost 显式关闭为中关注，异常值低关注，未配置不告警；
- 只读，不修改注册表/浏览器策略、不访问网络、不调用 SmartScreen 云接口。
Rust 负责判定/聚合/排序；原生库不可用或异常时回退本文件同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\System"
_EXPLORER_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
_APPHOST_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppHost"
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
        "policy_enable_smartscreen": None, "policy_shell_level": "",
        "explorer_smartscreen_enabled": "",
        "apphost_enable_web_content_evaluation": None,
        "effective_state": "unknown", "effective_source": "",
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


def _section(snapshot: dict[str, Any], name: str) -> dict[str, Any]:
    raw = snapshot.get(name)
    return raw if isinstance(raw, dict) else {}


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "SmartScreen 快照读取失败",
                             warnings, now)
    policy = _section(snapshot, "policy")
    explorer = _section(snapshot, "explorer")
    apphost = _section(snapshot, "apphost")

    raw_enable = policy.get("EnableSmartScreen")
    raw_enable = None if raw_enable is None else raw_enable
    enable = _to_int(raw_enable)
    level_raw = _clean_text(policy.get("ShellSmartScreenLevel"), 80)
    level = level_raw.strip().lower()
    explorer_raw = _clean_text(explorer.get("SmartScreenEnabled"), 80)
    explorer_low = explorer_raw.strip().lower()
    raw_apphost = apphost.get("EnableWebContentEvaluation")
    apphost_val = _to_int(raw_apphost)

    findings: list[dict[str, Any]] = []
    effective_state = "unknown"
    effective_source = ""
    policy_valid = False
    policy_disabled = False

    if raw_enable is not None and enable is None:
        _add(findings, "low", "smartscreen_policy_invalid_value",
             "SmartScreen 策略取值无法识别",
             f"EnableSmartScreen={_clean_text(raw_enable, 200)} 无法识别为 0/1，策略可能损坏或写错。",
             "将 EnableSmartScreen 设为 1（开启），并按需将 ShellSmartScreenLevel 设为 Block。")
    elif enable == 0:
        policy_valid = True
        policy_disabled = True
        effective_state = "disabled"
        effective_source = "policy"
        _add(findings, "high", "smartscreen_disabled",
             "SmartScreen 策略已关闭",
             "EnableSmartScreen=0（来源：policy）；下载/运行未知程序时缺少 SmartScreen 云信誉拦截。",
             "在 Windows 安全中心 → 应用和浏览器控制 → 基于声誉的保护中开启 SmartScreen，或将 EnableSmartScreen 设为 1。")
    elif enable == 1:
        policy_valid = True
        effective_source = "policy"
        if level == "block":
            effective_state = "block"
        elif level == "warn":
            effective_state = "warn"
            _add(findings, "low", "smartscreen_policy_warn_only",
                 "SmartScreen 策略仅为警告模式",
                 "ShellSmartScreenLevel=Warn（来源：policy）；对未知程序仅警告而不阻止，用户可能仍然放行。",
                 "确认业务兼容性后，将 ShellSmartScreenLevel 设为 Block。")
        elif level == "":
            effective_state = "enabled"
        else:
            effective_state = "unknown"
            _add(findings, "low", "smartscreen_policy_level_invalid_value",
                 "SmartScreen 策略级别取值无法识别",
                 f"ShellSmartScreenLevel={level_raw} 无法识别为 Warn 或 Block，策略可能损坏或写错。",
                 "将 ShellSmartScreenLevel 设为 Block（阻止）或 Warn（仅警告）。")
    elif enable is not None:
        _add(findings, "low", "smartscreen_policy_unexpected_value",
             "SmartScreen 策略取值非预期",
             f"EnableSmartScreen={enable} 不在 0/1 期望范围内，策略可能损坏或写错。",
             "将 EnableSmartScreen 设为 1（开启）并配合 ShellSmartScreenLevel=Block。")

    if not policy_valid:
        if explorer_low in ("off", "0", "disabled", "false"):
            _add(findings, "high", "smartscreen_explorer_disabled",
                 "SmartScreen 筛选器已关闭",
                 f"Explorer\\SmartScreenEnabled={explorer_raw}（关闭），下载/运行未知程序时缺少 SmartScreen 云信誉拦截。",
                 "在 Windows 安全中心 → 应用和浏览器控制 → 基于声誉的保护中开启 SmartScreen，或将 SmartScreenEnabled 设为 RequireAdmin。")
            if not effective_source:
                effective_state = "disabled"
                effective_source = "explorer"
        elif explorer_low == "warn":
            _add(findings, "low", "smartscreen_explorer_warn_only",
                 "SmartScreen 筛选器仅为警告模式",
                 "Explorer\\SmartScreenEnabled=Warn；对未知程序仅警告而不阻止，用户可能仍然放行。",
                 "确认业务兼容性后，将 SmartScreenEnabled 提升为 RequireAdmin，或通过策略将 ShellSmartScreenLevel 设为 Block。")
            if not effective_source:
                effective_state = "warn"
                effective_source = "explorer"
        elif explorer_low == "requireadmin":
            if not effective_source:
                effective_state = "block"
                effective_source = "explorer"
        elif explorer_low == "":
            pass
        else:
            _add(findings, "low", "smartscreen_explorer_invalid_value",
                 "SmartScreen 筛选器取值无法识别",
                 f"Explorer\\SmartScreenEnabled={explorer_raw} 无法识别为 Off/Warn/RequireAdmin。",
                 "将 SmartScreenEnabled 设为 RequireAdmin，或删除该值以使用系统默认。")
            if not effective_source:
                effective_state = "unknown"
                effective_source = "explorer"

    if not policy_disabled and raw_apphost is not None:
        if apphost_val is None:
            _add(findings, "low", "smartscreen_web_content_invalid_value",
                 "Web 内容评估 SmartScreen 取值无法识别",
                 f"AppHost\\EnableWebContentEvaluation={_clean_text(raw_apphost, 200)} 无法识别为 0/1。",
                 "将 EnableWebContentEvaluation 设为 1（开启），删除该值以使用系统默认。")
            if not effective_source:
                effective_state = "unknown"
                effective_source = "apphost"
        elif apphost_val == 0:
            _add(findings, "medium", "smartscreen_web_content_disabled",
                 "Web 内容评估（SmartScreen）已关闭",
                 "AppHost\\EnableWebContentEvaluation=0；Edge/应用容器对下载与网页内容的 SmartScreen 评估被关闭。",
                 "将 EnableWebContentEvaluation 设为 1，并在 Windows 安全中心确认基于声誉的保护开启。")
            if not effective_source:
                effective_state = "disabled"
                effective_source = "apphost"
        elif apphost_val == 1:
            if not effective_source:
                effective_state = "block"
                effective_source = "apphost"
        elif apphost_val is not None:
            _add(findings, "low", "smartscreen_web_content_unexpected_value",
                 "Web 内容评估 SmartScreen 取值非预期",
                 f"AppHost\\EnableWebContentEvaluation={apphost_val} 不在 0/1 期望范围内。",
                 "将 EnableWebContentEvaluation 设为 1（开启）。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "policy_enable_smartscreen": enable,
        "policy_shell_level": level_raw,
        "explorer_smartscreen_enabled": explorer_raw,
        "apphost_enable_web_content_evaluation": apphost_val,
        "effective_state": effective_state,
        "effective_source": effective_source,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high, "medium_count": medium, "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 SmartScreen 组策略（EnableSmartScreen/ShellSmartScreenLevel）、"
                 "Explorer SmartScreenEnabled 与 AppHost EnableWebContentEvaluation；策略优先于本地值，"
                 "未配置按系统默认不告警；不修改注册表/浏览器策略、不访问网络、不调用 SmartScreen 云接口。"),
    }


def analyze_smartscreen(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a SmartScreen snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("SmartScreen 快照格式无效", [])
    try:
        result = rust_core.tool_analyze("smartscreen_audit", snapshot)
        if isinstance(result, dict):
            return result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _read_value(winreg: Any, root: Any, path: str, name: str, access: int,
                warnings: list[str], label: str) -> Any:
    try:
        with winreg.OpenKey(root, path, 0, access) as handle:
            try:
                value, _kind = winreg.QueryValueEx(handle, name)
                return value
            except OSError:
                return None
    except FileNotFoundError:
        return None
    except OSError as exc:
        warnings.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
        return None


def _collect_smartscreen() -> dict[str, Any]:
    """Read SmartScreen policy/Explorer/AppHost registry values (read-only)."""
    if os.name != "nt":
        return {"ok": False, "error": "SmartScreen 体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    return {
        "ok": True,
        "policy": {
            "EnableSmartScreen": _read_value(winreg, hklm, _POLICY_KEY, "EnableSmartScreen",
                                             access, warnings, "SmartScreen 策略"),
            "ShellSmartScreenLevel": _read_value(winreg, hklm, _POLICY_KEY, "ShellSmartScreenLevel",
                                                 access, warnings, "SmartScreen 策略级别"),
        },
        "explorer": {
            "SmartScreenEnabled": _read_value(winreg, hklm, _EXPLORER_KEY, "SmartScreenEnabled",
                                              access, warnings, "Explorer SmartScreen"),
        },
        "apphost": {
            "EnableWebContentEvaluation": _read_value(winreg, hklm, _APPHOST_KEY, "EnableWebContentEvaluation",
                                                      access, warnings, "AppHost Web 内容评估"),
        },
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_smartscreen(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_smartscreen
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"SmartScreen 体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("SmartScreen 快照格式无效", [])
    try:
        return analyze_smartscreen(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"SmartScreen 体检分析失败：{type(exc).__name__}: {exc}", [])
