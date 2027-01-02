"""Defender 攻击面缩减（受控文件夹访问 / 网络保护 / ASR 规则）只读体检。

只读读取：
- 受控文件夹访问（CFA）：策略键与本地键 ``...\\Windows Defender Exploit Guard\\
  Controlled Folder Access`` 的 ``EnableControlledFolderAccess``（0 关闭、1 阻止、2 仅审核）；
- 网络保护（Network Protection）：``...\\Network Protection`` 的
  ``EnableNetworkProtection``（0 关闭、1 阻止、2 仅审核）；
- 攻击面缩减规则（ASR）：``...\\ASR`` 的 ``ExploitGuard_ASR_Rules`` 与 ``ASR\\Rules``
  下各 GUID 值（0 关闭、1 阻止、2 仅审核、6 警告）。

判定要点：
- 生效 CFA/网络保护为 0 -> 中关注；为 2（仅审核）或取值异常 -> 低关注；
- 显式 ASR 全局开关为 0 -> 中关注；ASR 规则中存在禁用/仅审核/异常取值 -> 低关注；
  存在 ASR 键但未配置任何规则 -> 低关注；
- 策略值优先于本地值；未配置键时不告警（按系统默认）；
- 只读，不修改注册表/Defender 设置、不调用 Defender 接口、不联网。
Rust 引擎负责判定/聚合/排序；原生库不可用或异常时回退本文件同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_EFG_POLICY = r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard"
_EFG_LOCAL = r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard"
_CFA_SUB = r"Controlled Folder Access"
_NP_SUB = r"Network Protection"
_ASR_SUB = r"ASR"
_CFA_VALUE = "EnableControlledFolderAccess"
_NP_VALUE = "EnableNetworkProtection"
_ASR_GLOBAL = "ExploitGuard_ASR_Rules"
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
        "cfa_effective": None, "cfa_source": "",
        "network_protection_effective": None, "network_protection_source": "",
        "asr_global": None, "asr_rule_count": 0, "asr_disabled_count": 0, "asr_audit_count": 0,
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


def _effective(section: dict[str, Any]) -> tuple[int | None, str, bool]:
    """Return (parsed value, source, invalid)."""
    for source in ("policy", "local"):
        raw = section.get(source)
        if raw is not None:
            parsed = _to_int(raw)
            return parsed, source, parsed is None
    return None, "", False


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "攻击面缩减快照读取失败",
                             warnings, now)

    findings: list[dict[str, Any]] = []
    cfa, cfa_source, cfa_invalid = _effective(_section(snapshot, "cfa"))
    np_val, np_source, np_invalid = _effective(_section(snapshot, "network_protection"))

    if cfa_invalid:
        _add(findings, "low", "cfa_invalid_value",
             "受控文件夹访问策略取值无法识别",
             f"受控文件夹访问生效值无法识别为 0/1/2（来源：{cfa_source}），策略可能损坏或写错。",
             "将 EnableControlledFolderAccess 设为 1（阻止）或 2（仅审核），并检查组策略。")
    elif cfa == 0:
        _add(findings, "medium", "cfa_disabled",
             "受控文件夹访问已关闭",
             f"受控文件夹访问生效值为 0（来源：{cfa_source}）；勒索软件可自由改写受保护的用户文档与关键目录。",
             "在 Windows 安全中心 → 病毒和威胁防护 → 勒索软件防护中启用受控文件夹访问，或将 EnableControlledFolderAccess 设为 1。")
    elif cfa == 2:
        _add(findings, "low", "cfa_audit_only",
             "受控文件夹访问仅为审核模式",
             f"受控文件夹访问生效值为 2（来源：{cfa_source}）；仅记录事件，不会阻止可疑程序改写受保护目录。",
             "确认应用兼容性后，将 EnableControlledFolderAccess 从 2（仅审核）提升为 1（阻止）。")
    elif cfa not in (None, 1):
        _add(findings, "low", "cfa_unexpected_value",
             "受控文件夹访问取值非预期",
             f"受控文件夹访问生效值为 {cfa}（来源：{cfa_source}），不在 0/1/2 期望范围内。",
             "将 EnableControlledFolderAccess 设为 1（阻止）或 2（仅审核）。")

    if np_invalid:
        _add(findings, "low", "network_protection_invalid_value",
             "网络保护策略取值无法识别",
             f"网络保护生效值无法识别为 0/1/2（来源：{np_source}），策略可能损坏或写错。",
             "将 EnableNetworkProtection 设为 1（阻止）或 2（仅审核），并检查组策略。")
    elif np_val == 0:
        _add(findings, "medium", "network_protection_disabled",
             "网络保护已关闭",
             f"网络保护生效值为 0（来源：{np_source}）；可拦截恶意 IP/域名的出站连接缺少阻止保护。",
             "在 Windows 安全中心 → 应用和浏览器控制 → 基于声誉的保护中启用网络保护，或将 EnableNetworkProtection 设为 1。")
    elif np_val == 2:
        _add(findings, "low", "network_protection_audit_only",
             "网络保护仅为审核模式",
             f"网络保护生效值为 2（来源：{np_source}）；仅记录事件，不会阻止恶意网络连接。",
             "确认业务兼容性后，将 EnableNetworkProtection 从 2（仅审核）提升为 1（阻止）。")
    elif np_val not in (None, 1):
        _add(findings, "low", "network_protection_unexpected_value",
             "网络保护取值非预期",
             f"网络保护生效值为 {np_val}（来源：{np_source}），不在 0/1/2 期望范围内。",
             "将 EnableNetworkProtection 设为 1（阻止）或 2（仅审核）。")

    asr = _section(snapshot, "asr")
    asr_present = bool(asr.get("present"))
    asr_global_raw = asr.get("global")
    asr_global = _to_int(asr_global_raw)
    rules_raw = asr.get("rules")
    rules = rules_raw if isinstance(rules_raw, dict) else {}
    disabled: list[str] = []
    audit: list[str] = []
    invalid: list[str] = []
    for name in sorted(rules):
        value = _to_int(rules.get(name))
        if value == 0:
            disabled.append(str(name))
        elif value == 2:
            audit.append(str(name))
        elif value not in (1, 6):
            invalid.append(str(name))

    if asr_global_raw is not None and asr_global is None:
        _add(findings, "low", "asr_global_invalid_value",
             "ASR 全局开关取值无法识别",
             f"ExploitGuard_ASR_Rules={_clean_text(asr_global_raw)} 无法识别为 0/1，策略可能损坏。",
             "将 ExploitGuard_ASR_Rules 设为 1，并核查 ASR 规则配置。")
    elif asr_global == 0 and (asr_present or rules):
        _add(findings, "medium", "asr_global_disabled",
             "Defender ASR 规则全局开关已关闭",
             "ExploitGuard_ASR_Rules=0；已配置的攻击面缩减规则不会生效，Office/脚本/凭据窃取等行为缺少 ASR 防护。",
             "将 ExploitGuard_ASR_Rules 设为 1，并按需启用关键 ASR 规则。")

    def preview(names: list[str]) -> str:
        shown = "、".join(names[:6])
        return shown + (" 等" if len(names) > 6 else "")

    if disabled:
        _add(findings, "low", "asr_rules_disabled",
             "存在被禁用的 ASR 规则",
             f"共 {len(disabled)} 条 ASR 规则值为 0（关闭/禁用）：{preview(disabled)}。",
             "核查禁用的 ASR 规则是否确有必要；如无兼容性冲突，建议启用关键规则并先以仅审核验证。")
    if audit:
        _add(findings, "low", "asr_rules_audit_only",
             "存在仅审核模式的 ASR 规则",
             f"共 {len(audit)} 条 ASR 规则值为 2（仅审核）：{preview(audit)}。",
             "确认业务兼容且模板无误报后，将关键规则从仅审核（2）提升为阻止（1）。")
    if invalid:
        _add(findings, "low", "asr_rules_invalid",
             "存在取值异常的 ASR 规则",
             f"共 {len(invalid)} 条 ASR 规则取值不在 0/1/2/6 范围：{preview(invalid)}。",
             "检查对应 GUID 的 ASR 规则值，修正为 0（关闭）、1（阻止）、2（仅审核）或 6（警告）。")
    if asr_present and not rules:
        _add(findings, "low", "asr_rules_not_configured",
             "已存在 ASR 策略键但未配置任何规则",
             "检测到 Defender Exploit Guard ASR 键，但 ASR\\Rules 下没有任何 GUID 规则值。",
             "按需配置关键 ASR 规则，先审核后阻止，避免一次性拦截业务脚本。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "cfa_effective": cfa, "cfa_source": cfa_source,
        "network_protection_effective": np_val, "network_protection_source": np_source,
        "asr_global": asr_global,
        "asr_rule_count": len(rules),
        "asr_disabled_count": len(disabled),
        "asr_audit_count": len(audit),
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high, "medium_count": medium, "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 Defender Exploit Guard 的受控文件夹访问、网络保护与 ASR 规则配置；"
                 "策略优先于本地值，未配置键时不告警；不修改注册表/Defender 设置、"
                 "不调用 Defender 接口、不联网。"),
    }


def analyze_attack_surface(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze an Exploit Guard / ASR snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("攻击面缩减快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("attack_surface_audit", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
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


def _read_rules(winreg: Any, root: Any, path: str, access: int,
                warnings: list[str], label: str) -> tuple[bool, dict[str, Any]]:
    try:
        with winreg.OpenKey(root, path, 0, access) as handle:
            rules: dict[str, Any] = {}
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(handle, index)
                except OSError:
                    break
                index += 1
                if isinstance(name, str) and name:
                    rules[name] = value
            return True, rules
    except FileNotFoundError:
        return False, {}
    except OSError as exc:
        warnings.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
        return False, {}


def _collect_attack_surface() -> dict[str, Any]:
    """Read Defender Exploit Guard CFA/Network Protection/ASR keys (read-only)."""
    if os.name != "nt":
        return {"ok": False, "error": "攻击面缩减体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    cfa = {
        "policy": _read_value(winreg, hklm, _EFG_POLICY + "\\" + _CFA_SUB, _CFA_VALUE,
                              access, warnings, "CFA 策略"),
        "local": _read_value(winreg, hklm, _EFG_LOCAL + "\\" + _CFA_SUB, _CFA_VALUE,
                             access, warnings, "CFA 本地配置"),
    }
    np = {
        "policy": _read_value(winreg, hklm, _EFG_POLICY + "\\" + _NP_SUB, _NP_VALUE,
                              access, warnings, "网络保护策略"),
        "local": _read_value(winreg, hklm, _EFG_LOCAL + "\\" + _NP_SUB, _NP_VALUE,
                             access, warnings, "网络保护本地配置"),
    }
    asr_policy_path = _EFG_POLICY + "\\" + _ASR_SUB
    asr_local_path = _EFG_LOCAL + "\\" + _ASR_SUB
    asr_present = False
    try:
        with winreg.OpenKey(hklm, asr_policy_path, 0, access):
            asr_present = True
    except FileNotFoundError:
        pass
    except OSError as exc:
        warnings.append(f"读取ASR 策略键失败：{type(exc).__name__}: {exc}")
    asr_global = _read_value(winreg, hklm, asr_policy_path, _ASR_GLOBAL,
                             access, warnings, "ASR 全局开关")
    if asr_global is None:
        asr_global = _read_value(winreg, hklm, asr_local_path, _ASR_GLOBAL,
                                 access, warnings, "ASR 本地全局开关")
        if asr_global is not None:
            asr_present = True
    rules_present, rules = _read_rules(winreg, hklm, asr_policy_path + "\\Rules",
                                       access, warnings, "ASR 策略规则")
    if not rules_present:
        local_present, local_rules = _read_rules(winreg, hklm, asr_local_path + "\\Rules",
                                                 access, warnings, "ASR 本地规则")
        if local_present:
            rules_present = True
            rules = local_rules
            asr_present = True
    if rules:
        asr_present = True
    return {
        "ok": True,
        "cfa": cfa,
        "network_protection": np,
        "asr": {
            "present": asr_present,
            "rules_present": rules_present,
            "global": asr_global,
            "rules": rules,
        },
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_attack_surface(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_attack_surface
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"攻击面缩减体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("攻击面缩减快照格式无效", [])
    try:
        return analyze_attack_surface(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"攻击面缩减体检分析失败：{type(exc).__name__}: {exc}", [])
