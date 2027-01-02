"""PowerShell 日志策略与执行策略只读体检（原创小工具）。

只读读取 Windows PowerShell 与 PowerShell 7 的策略键：
- 日志策略（HKLM/HKCU 的 ``...\\Windows\\PowerShell`` 与 ``...\\PowerShellCore``）：
  ``ScriptBlockLogging.EnableScriptBlockLogging``、
  ``ModuleLogging.EnableModuleLogging``、
  ``Transcription.EnableTranscripting``/``EnableTranscription``、
  ``ProtectedEventLogging.EnableProtectedEventLogging``；
- 执行策略：组策略 Machine/UserPolicy 优先于 HKCU/HKLM ShellIds 偏好。

判定要点：
- 脚本块日志显式关闭、日志策略已配置但缺少脚本块日志 -> 低关注；
- 模块日志/转录/受保护事件日志显式关闭 -> 低关注；
- 生效执行策略为 Unrestricted/Bypass -> 中关注；未知取值 -> 低关注；
- 未配置任何日志策略且未显式配置执行策略时不告警；
- 本模块只读：不修改注册表/执行策略、不运行脚本、不加载 PowerShell 引擎、不联网。
Rust 引擎负责判定/聚合；原生库不可用或异常时回退本文件的同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_PRODUCT_KEYS = (
    ("WindowsPowerShell", r"SOFTWARE\Policies\Microsoft\Windows\PowerShell"),
    ("PowerShellCore", r"SOFTWARE\Policies\Microsoft\PowerShellCore"),
)
_CATEGORIES = (
    ("script_block_logging", "ScriptBlockLogging", ("EnableScriptBlockLogging",)),
    ("module_logging", "ModuleLogging", ("EnableModuleLogging",)),
    ("transcription", "Transcription", ("EnableTranscripting", "EnableTranscription")),
    ("protected_event_logging", "ProtectedEventLogging", ("EnableProtectedEventLogging",)),
)
_SHELL_KEY = r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell"
_EXEC_KEY = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ExecutionPolicy"
_VALID_POLICIES = {"restricted", "allsigned", "remotesigned", "unrestricted", "bypass", "undefined"}
_WEAK_POLICIES = {"unrestricted", "bypass"}
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}


def _clean_text(value: Any, limit: int = 400) -> str:
    if value is None:
        return ""
    text = "True" if value is True else ("False" if value is False else str(value))
    return "".join(ch for ch in text if ch >= " " or ch == "\t").strip()[:limit]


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


def _flag_int(value: Any) -> int | None:
    parsed = _to_bool_opt(value)
    if parsed is None:
        return None
    return 1 if parsed else 0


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


def _empty_products_output() -> list[dict[str, Any]]:
    return [
        {"product": name, "script_block_logging": None, "module_logging": None,
         "transcription": None, "protected_event_logging": None,
         "logging_policy_present": False}
        for name, _key in _PRODUCT_KEYS
    ]


def _error_result(error: str, warnings: list[str] | None = None, now: Any = 0.0) -> dict[str, Any]:
    return {
        "ok": False, "error": error,
        "products": _empty_products_output(),
        "execution_policy_effective": "", "execution_policy_source": "",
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


def _entry(snapshot: dict[str, Any], product: str, field: str) -> dict[str, Any]:
    products = snapshot.get("products")
    if not isinstance(products, dict):
        return {}
    row = products.get(product)
    if not isinstance(row, dict):
        return {}
    entry = row.get(field)
    return entry if isinstance(entry, dict) else {}


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "PowerShell 策略快照读取失败",
                             warnings, now)

    findings: list[dict[str, Any]] = []
    out_products: list[dict[str, Any]] = []
    for product, _key in _PRODUCT_KEYS:
        label = "Windows PowerShell" if product == "WindowsPowerShell" else "PowerShell 7"
        entries = {field: _entry(snapshot, product, field) for field, _sub, _names in _CATEGORIES}
        present = {field: bool(entries[field].get("present")) for field in entries}
        raw_values = {field: entries[field].get("value") for field in entries}
        parsed = {field: _flag_int(raw_values[field]) for field in entries}
        any_present = any(present.values())
        row = {"product": product, "logging_policy_present": any_present}
        for field in ("script_block_logging", "module_logging", "transcription", "protected_event_logging"):
            row[field] = parsed[field]
        out_products.append(row)

        raw = raw_values["script_block_logging"]
        if parsed["script_block_logging"] is True or parsed["script_block_logging"] == 1:
            pass
        elif present["script_block_logging"] and raw is not None and parsed["script_block_logging"] is None:
            _add(findings, "low", "powershell_script_block_logging_invalid",
                 f"{label} 脚本块日志策略取值无法识别",
                 f"{label} 的 EnableScriptBlockLogging={_clean_text(raw)} 无法识别为 0/1，策略可能损坏或写错。",
                 "将 EnableScriptBlockLogging 设为 1（启用）或 0（明确关闭），建议启用脚本块日志。")
        elif present["script_block_logging"] and parsed["script_block_logging"] == 0:
            _add(findings, "low", "powershell_script_block_logging_disabled",
                 f"{label} 已显式关闭脚本块日志",
                 f"{label} 的 EnableScriptBlockLogging=0；攻击者执行编码/无文件脚本时缺少脚本内容审计与取证记录。",
                 "将 EnableScriptBlockLogging 设为 1，启用 PowerShell 脚本块日志。")
        elif any_present:
            _add(findings, "low", "powershell_script_block_logging_not_configured",
                 f"{label} 已配置日志策略但未启用脚本块日志",
                 f"{label} 存在 PowerShell 日志策略键，但未设置 EnableScriptBlockLogging 或值为空；可疑脚本内容不会被记录。",
                 "在 ScriptBlockLogging 下将 EnableScriptBlockLogging 设为 1，补齐脚本块日志。")

        for field, sub, _names in _CATEGORIES:
            if field == "script_block_logging":
                continue
            if present[field] and raw_values[field] is not None and parsed[field] is None:
                _add(findings, "low", f"powershell_{field}_invalid",
                     f"{label} {sub} 策略取值无法识别",
                     f"{label} 的 {sub} 策略值 {_clean_text(raw_values[field])} 无法识别为 0/1。",
                     "检查该策略值，按需设为 1（启用）或 0（关闭）。")
            elif present[field] and parsed[field] == 0:
                _add(findings, "low", f"powershell_{field}_disabled",
                     f"{label} 已显式关闭 {sub}",
                     f"{label} 的 {sub} 策略显式关闭；会削弱 PowerShell 活动审计与取证能力。",
                     f"如无特殊兼容需求，将 {sub} 策略设为 1。")

    ep = snapshot.get("execution_policy")
    ep = ep if isinstance(ep, dict) else {}
    fields = ("machine_policy", "user_policy", "user", "machine")
    values = {name: _clean_text(ep.get(name), 200) for name in fields}
    effective = ""
    source = ""
    for name in fields:
        if values[name]:
            effective = values[name]
            source = name
            break
    normalized = effective.lower()
    if effective:
        if normalized not in _VALID_POLICIES:
            _add(findings, "low", "powershell_execution_policy_invalid",
                 "PowerShell 执行策略取值无法识别",
                 f"生效执行策略为 {effective}（来源：{source}），无法识别为有效策略值，策略可能损坏或写错。",
                 "检查组策略与 ShellIds 下的 ExecutionPolicy 值，使用 Restricted/AllSigned/RemoteSigned 等有效值。")
        elif normalized in _WEAK_POLICIES:
            _add(findings, "medium", "powershell_execution_policy_weak",
                 "PowerShell 执行策略允许运行未签名脚本",
                 f"生效执行策略为 {effective}（来源：{source}）；Unrestricted/Bypass 会放宽脚本执行限制，增加脚本落地执行风险。",
                 "建议将执行策略设为 RemoteSigned 或 AllSigned，并通过 MachinePolicy/UserPolicy 统一管理。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "products": out_products,
        "execution_policy_effective": effective,
        "execution_policy_source": source,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high, "medium_count": medium, "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 Windows PowerShell/PowerShell 7 的脚本块日志、模块日志、转录、"
                 "受保护事件日志策略与执行策略；未配置日志策略或未显式配置执行策略时不告警；"
                 "不修改注册表/执行策略、不运行脚本、不加载 PowerShell 引擎、不联网。"),
    }


def analyze_powershell_policy(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a PowerShell logging/execution-policy snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("PowerShell 策略快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("powershell_policy_audit", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _collect_powershell_policy() -> dict[str, Any]:
    """Read PowerShell logging and execution policy keys (read-only)."""
    if os.name != "nt":
        return {"ok": False, "error": "PowerShell 策略体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER
    products: dict[str, Any] = {}
    for product, base in _PRODUCT_KEYS:
        row: dict[str, Any] = {}
        for field, sub, value_names in _CATEGORIES:
            present = False
            value: Any = None
            scope = ""
            for scope_name, root in (("HKLM", hklm), ("HKCU", hkcu)):
                try:
                    with winreg.OpenKey(root, f"{base}\\{sub}", 0, access) as handle:
                        present = True
                        for value_name in value_names:
                            try:
                                raw, _kind = winreg.QueryValueEx(handle, value_name)
                            except OSError:
                                continue
                            if value is None:
                                value = raw
                                scope = scope_name
                            break
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    warnings.append(f"读取{product} {sub} {scope_name} 失败：{type(exc).__name__}: {exc}")
            row[field] = {"present": present, "value": value, "scope": scope}
        products[product] = row

    ep = {"machine_policy": "", "user_policy": "", "user": "", "machine": ""}
    reads = (
        ("machine_policy", hklm, _EXEC_KEY),
        ("user_policy", hkcu, _EXEC_KEY),
        ("user", hkcu, _SHELL_KEY),
        ("machine", hklm, _SHELL_KEY),
    )
    for field, root, path in reads:
        try:
            with winreg.OpenKey(root, path, 0, access) as handle:
                raw, _kind = winreg.QueryValueEx(handle, "ExecutionPolicy")
                ep[field] = _clean_text(raw, 200)
        except FileNotFoundError:
            continue
        except OSError as exc:
            warnings.append(f"读取 PowerShell 执行策略 {field} 失败：{type(exc).__name__}: {exc}")
    return {
        "ok": True,
        "products": products,
        "execution_policy": ep,
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_powershell_policy(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_powershell_policy
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"PowerShell 策略体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("PowerShell 策略快照格式无效", [])
    try:
        return analyze_powershell_policy(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"PowerShell 策略体检分析失败：{type(exc).__name__}: {exc}", [])
