"""系统还原、卷影副本与 Windows 恢复环境就绪度体检（原创只读小工具）。

勒索软件常删除/禁用系统还原与卷影副本以阻断恢复。本工具只读检查：
- 卷影复制服务（VSS）与卷影复制提供程序服务（swprv）是否存在及启动类型；
- 系统还原禁用策略（``DisableSR``）与配置禁用策略（``DisableConfig``）；
- 默认路径下 Windows 恢复环境文件（ReAgent.xml / Winre.wim）是否可检测到。

判定遵循低误报原则：
- 服务为手动/自动、未配置 DisableSR 均属正常，不告警；
- 仅在服务缺失/已禁用、显式禁用系统还原、恢复环境文件均未检测到时给出低关注提示，
  且明确说明属于“恢复能力加固建议”，不直接判定系统被入侵；
- 只读注册表与文件存在性检查，不调用 vssadmin/rstrui/reagentc，不创建/删除还原点，
  不修改服务、注册表、卷或恢复分区；``snapshot`` 与 ``collector`` 可注入。
"""
from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

from .. import rust_core

_SEVERITY_RANK = {"medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"medium": "需关注", "low": "提示", "info": "信息"}
_START_LABELS = {
    0: "引导启动", 1: "系统启动", 2: "自动", 3: "手动", 4: "已禁用",
}
_MAX_TEXT = 200


def _clean_text(value: Any, limit: int = _MAX_TEXT) -> str:
    if value is None:
        return ""
    text = "".join(ch for ch in str(value) if ch >= " " or ch in "\t").strip()
    return text[:limit]


def _parse_tri_state(value: Any) -> tuple[str, int | None]:
    if value is None:
        return "missing", None
    if isinstance(value, bool):
        return "valid", int(value)
    if isinstance(value, int):
        return ("valid", value) if value in (0, 1) else ("invalid", None)
    if isinstance(value, str):
        text = value.strip()
        if text in ("0", "1"):
            return "valid", int(text)
        return "invalid", None
    return "invalid", None


def _int_value(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _read_service(winreg: Any, root: Any, name: str, access: int) -> tuple[bool, Any, str]:
    try:
        with winreg.OpenKey(root, f"SYSTEM\\CurrentControlSet\\Services\\{name}", 0, access) as key:
            try:
                start, _kind = winreg.QueryValueEx(key, "Start")
            except OSError:
                start = None
            return True, start, ""
    except FileNotFoundError:
        return False, None, ""
    except OSError as exc:
        return False, None, f"{type(exc).__name__}: {exc}"


def _read_value_if_key(winreg: Any, root: Any, subkey: str, name: str,
                       access: int) -> tuple[bool, Any, str]:
    try:
        with winreg.OpenKey(root, subkey, 0, access) as key:
            try:
                value, _kind = winreg.QueryValueEx(key, name)
                return True, value, ""
            except OSError:
                return True, None, ""
    except FileNotFoundError:
        return False, None, ""
    except OSError as exc:
        return False, None, f"{type(exc).__name__}: {exc}"


def _collect_system() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "恢复能力体检仅支持 Windows"}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg 注册表模块"}
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    warnings: list[str] = []
    vss_present, vss_start, vss_err = _read_service(winreg, winreg.HKEY_LOCAL_MACHINE, "VSS", access)
    if vss_err:
        warnings.append(f"读取 VSS 服务配置失败：{vss_err}")
    swprv_present, swprv_start, swprv_err = _read_service(winreg, winreg.HKEY_LOCAL_MACHINE, "swprv", access)
    if swprv_err:
        warnings.append(f"读取 swprv 服务配置失败：{swprv_err}")

    sr_ok, disable_sr, sr_err = _read_value_if_key(
        winreg, winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore", "DisableSR", access)
    if sr_err:
        warnings.append(f"读取系统还原配置失败：{sr_err}")
    pol_ok, policy_disable_sr, pol_err = _read_value_if_key(
        winreg, winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", "DisableSR", access)
    if pol_err:
        warnings.append(f"读取系统还原策略失败：{pol_err}")
    cfg_ok, policy_disable_config, cfg_err = _read_value_if_key(
        winreg, winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", "DisableConfig", access)
    if cfg_err:
        warnings.append(f"读取系统还原配置策略失败：{cfg_err}")

    system_root = os.path.abspath(os.environ.get("SystemRoot") or r"C:\Windows")
    recovery_dir = os.path.join(system_root, "System32", "Recovery")
    reagent = os.path.isfile(os.path.join(recovery_dir, "ReAgent.xml"))
    winre_wim = os.path.isfile(os.path.join(recovery_dir, "Winre.wim"))
    if not (vss_present or swprv_present or sr_ok or pol_ok or cfg_ok) and warnings:
        return {"ok": False, "error": "；".join(warnings)}
    return {
        "ok": True,
        "vss_present": bool(vss_present),
        "vss_start": vss_start,
        "swprv_present": bool(swprv_present),
        "swprv_start": swprv_start,
        "system_restore_disable_sr": disable_sr if sr_ok else None,
        "policy_disable_sr": policy_disable_sr if pol_ok else None,
        "policy_disable_config": policy_disable_config if cfg_ok else None,
        "winre_reagent_present": bool(reagent),
        "winre_wim_present": bool(winre_wim),
        "warnings": warnings,
    }


def _add_finding(findings: list[dict[str, Any]], severity: str, code: str,
                 title: str, detail: str, advice: str = "") -> None:
    findings.append({
        "severity": severity,
        "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code,
        "title": title,
        "detail": detail,
        "advice": advice,
    })


def _base_result() -> dict[str, Any]:
    return {
        "ok": False,
        "error": "",
        "status": "ok",
        "vss_present": False,
        "vss_start": None,
        "vss_start_label": "未知",
        "swprv_present": False,
        "swprv_start": None,
        "swprv_start_label": "未知",
        "system_restore_disable_sr": None,
        "system_restore_label": "未配置禁用",
        "policy_disable_sr": None,
        "policy_disable_config": None,
        "winre_present": False,
        "winre_reagent_present": False,
        "winre_wim_present": False,
        "findings": [],
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
        "finding_count": 0,
        "warnings": [],
        "note": "",
    }


def analyze_recovery_readiness(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze injected/collected recovery readiness snapshot; read-only."""
    if isinstance(snapshot, dict):
        rust_result = rust_core.tool_analyze("recovery_readiness", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    result = _base_result()
    if not isinstance(snapshot, dict):
        result["error"] = "恢复能力体检快照格式无效"
        return result
    if snapshot.get("ok") is False:
        result["error"] = _clean_text(snapshot.get("error"), 400) or "无法读取恢复能力配置"
        return result

    raw_warnings = snapshot.get("warnings")
    if isinstance(raw_warnings, str):
        raw_warnings = [raw_warnings]
    elif not isinstance(raw_warnings, list):
        raw_warnings = []
    warnings = [_clean_text(item, 300) for item in raw_warnings if _clean_text(item, 300)]
    findings: list[dict[str, Any]] = []

    service_defs = (
        ("vss", "VSS", "卷影复制服务（VSS）", "系统还原与卷影副本依赖 VSS 服务；该服务默认通常为手动启动。"),
        ("swprv", "swprv", "卷影复制提供程序服务（swprv）", "系统还原与备份恢复依赖 swprv 服务；该服务默认通常为手动启动。"),
    )
    service_result: dict[str, Any] = {}
    for key, svc, label, context in service_defs:
        present = bool(snapshot.get(f"{key}_present", True))
        start = _int_value(snapshot.get(f"{key}_start"))
        start_label = _START_LABELS.get(start, "未知") if start is not None else "未知"
        service_result[key] = {"present": present, "start": start, "start_label": start_label}
        if not present:
            _add_finding(
                findings, "low", f"{key}_service_missing",
                f"未找到{label}",
                f"注册表缺少 {svc} 服务配置，恢复能力可能受限（如系统组件被精简或异常修改）。{context}",
                "确认系统组件未被异常删除；如需系统还原/卷影副本，可运行系统文件修复并检查服务配置。",
            )
        elif start == 4:
            _add_finding(
                findings, "low", f"{key}_service_disabled",
                f"{label}已被禁用",
                f"{svc} 服务启动类型为“已禁用”，系统还原/卷影副本/备份恢复能力可能不可用。{context}",
                "如无特殊离线需求，建议将服务恢复为手动或自动启动，以保留勒索软件事件后的系统恢复能力。",
            )
        elif start is not None and start not in (0, 1, 2, 3):
            _add_finding(
                findings, "low", f"{key}_start_invalid",
                f"{label}启动类型值异常",
                f"读取到未知的 {svc} 启动类型值：{start}。",
                "检查服务配置是否被异常修改。",
            )

    sr_state, sr_value = _parse_tri_state(snapshot.get("system_restore_disable_sr"))
    pol_state, pol_value = _parse_tri_state(snapshot.get("policy_disable_sr"))
    cfg_state, cfg_value = _parse_tri_state(snapshot.get("policy_disable_config"))
    invalid_sr: list[str] = []
    if sr_state == "invalid":
        invalid_sr.append("SystemRestore\\DisableSR")
    if pol_state == "invalid":
        invalid_sr.append("Policies\\SystemRestore\\DisableSR")
    if cfg_state == "invalid":
        invalid_sr.append("Policies\\SystemRestore\\DisableConfig")
    if invalid_sr:
        _add_finding(
            findings, "low", "system_restore_value_invalid",
            "系统还原配置值异常",
            "以下系统还原配置不是 0/1：" + "、".join(invalid_sr) + "。异常值可能被系统忽略或产生非预期行为。",
            "检查这些注册表值是否为 0 或 1；如非有意配置，建议恢复为系统默认。",
        )
    disabled_sources: list[str] = []
    if sr_value == 1:
        disabled_sources.append("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore\\DisableSR")
    if pol_value == 1:
        disabled_sources.append("策略 DisableSR")
    if disabled_sources:
        _add_finding(
            findings, "low", "system_restore_disabled",
            "系统还原被显式禁用",
            "检测到系统还原禁用配置（" + "、".join(disabled_sources) + "）；勒索软件加密/删除文件后无法通过系统还原点恢复。",
            "如非组织策略要求，建议启用系统还原并保留足够磁盘空间；这属于恢复能力加固建议，不代表已被入侵。",
        )
    if cfg_value == 1:
        _add_finding(
            findings, "low", "system_restore_config_disabled",
            "系统还原配置界面被策略禁用",
            "DisableConfig=1 禁用了系统还原的配置入口，普通用户/管理员无法在界面调整还原设置。",
            "如无集中管理要求，建议移除此策略以便维护系统还原设置。",
        )
    restore_label = "已禁用"
    if not disabled_sources:
        restore_label = "未配置禁用" if (sr_state == "missing" and pol_state == "missing") else "已配置"

    winre_reagent = bool(snapshot.get("winre_reagent_present"))
    winre_wim = bool(snapshot.get("winre_wim_present"))
    winre_present = winre_reagent or winre_wim
    if not winre_present:
        _add_finding(
            findings, "low", "winre_not_detected",
            "默认路径未检测到 Windows 恢复环境文件",
            "未在 %SystemRoot%\\System32\\Recovery 下检测到 ReAgent.xml 或 Winre.wim；恢复环境可能被禁用/迁移到自定义恢复分区。",
            "可在系统恢复设置中确认恢复环境是否可用；如已迁移到独立恢复分区，本提示可忽略。",
        )

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    findings.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["code"], item["title"]))
    result.update({
        "ok": True,
        "status": "warn" if counts["high"] or counts["medium"] else "ok",
        "vss_present": service_result["vss"]["present"],
        "vss_start": service_result["vss"]["start"],
        "vss_start_label": service_result["vss"]["start_label"],
        "swprv_present": service_result["swprv"]["present"],
        "swprv_start": service_result["swprv"]["start"],
        "swprv_start_label": service_result["swprv"]["start_label"],
        "system_restore_disable_sr": sr_value,
        "policy_disable_sr": pol_value,
        "policy_disable_config": cfg_value,
        "system_restore_label": restore_label,
        "winre_present": winre_present,
        "winre_reagent_present": winre_reagent,
        "winre_wim_present": winre_wim,
        "findings": findings,
        "marked_count": counts["high"] + counts["medium"] + counts["low"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "info_count": counts["info"],
        "finding_count": len(findings),
        "warnings": warnings,
        "note": "只读检查 VSS/swprv 服务启动类型、系统还原禁用策略与默认路径 Windows 恢复环境文件；不调用 vssadmin/rstrui/reagentc，不创建或删除还原点，不修改服务、注册表或卷。",
    })
    return result


def scan_recovery_readiness(*, snapshot: dict[str, Any] | None = None,
                            collector: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Run read-only system recovery readiness audit."""
    if snapshot is None:
        try:
            snapshot = collector() if collector is not None else _collect_system()
        except Exception as exc:  # noqa: BLE001
            result = _base_result()
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
    if not isinstance(snapshot, dict):
        result = _base_result()
        result["error"] = "恢复能力体检采集结果格式无效"
        return result
    return analyze_recovery_readiness(snapshot)


audit_recovery_readiness = scan_recovery_readiness
