"""打印后台处理程序与 Point-and-Print 策略安全体检（原创只读小工具）。

只读检查：
- 打印后台处理程序（Spooler）服务启动类型与是否存在；
- 打印 RPC 认证隐私级别（``HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print`` 的
  ``RpcAuthnLevelPrivacyEnabled``）；
- Point-and-Print 策略（``HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers``
  与 ``...\\Printers\\PointAndPrint``）：是否允许非管理员安装打印驱动、是否关闭驱动
  安装/更新时的警告与提权提示、是否允许 Web PnP 驱动下载。

判定遵循低误报原则：
- Spooler 自动/手动/禁用状态只作为事实展示（禁用表示打印攻击面关闭），不单独告警；
- 策略未配置表示使用系统默认，不当作风险；只有显式弱化安全的 0/1 配置才给出提示；
- 不打印测试页、不查询打印队列内容、不安装/修改驱动、不修改注册表或服务。

本模块**只读**：只读取注册表并分析；``snapshot`` 与 ``collector`` 均可注入。
"""
from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

from .. import rust_core

_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}
_START_LABELS = {
    0: "引导启动", 1: "系统启动", 2: "自动", 3: "手动", 4: "已禁用",
}
_MAX_TEXT = 200
_POLICY_NAMES = (
    "rpc_privacy_enabled",
    "restrict_driver_installation_to_admins",
    "no_warning_no_elevation_on_install",
    "update_prompt_settings",
    "disable_web_pnp_download",
)
_REGISTRY_SOURCES = (
    ("print", r"SYSTEM\CurrentControlSet\Control\Print", ("RpcAuthnLevelPrivacyEnabled",)),
    ("pointandprint", r"SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint",
     ("RestrictDriverInstallationToAdministrators", "NoWarningNoElevationOnInstall", "UpdatePromptSettings")),
    ("printers", r"SOFTWARE\Policies\Microsoft\Windows NT\Printers",
     ("DisableWebPnPDownload",)),
)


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


def _read_values(winreg: Any, root: Any, subkey: str, names: tuple[str, ...],
                 access: int) -> tuple[bool, dict[str, Any], str]:
    values = {name: None for name in names}
    try:
        with winreg.OpenKey(root, subkey, 0, access) as key:
            for name in names:
                try:
                    value, _kind = winreg.QueryValueEx(key, name)
                    values[name] = value
                except OSError:
                    values[name] = None
            return True, values, ""
    except FileNotFoundError:
        return False, values, ""
    except OSError as exc:
        return False, values, f"{type(exc).__name__}: {exc}"


def _collect_registry() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "打印服务安全体检仅支持 Windows"}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg 注册表模块"}
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    warnings: list[str] = []
    spooler_path = r"SYSTEM\CurrentControlSet\Services\Spooler"
    spooler_present = False
    spooler_start: Any = None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, spooler_path, 0, access) as key:
            spooler_present = True
            try:
                spooler_start, _kind = winreg.QueryValueEx(key, "Start")
            except OSError:
                spooler_start = None
    except FileNotFoundError:
        spooler_present = False
    except OSError as exc:
        warnings.append(f"读取 Spooler 服务配置失败：{type(exc).__name__}: {exc}")

    collected: dict[str, Any] = {}
    any_key = bool(spooler_present)
    for key, subkey, names in _REGISTRY_SOURCES:
        exists, values, error = _read_values(
            winreg, winreg.HKEY_LOCAL_MACHINE, subkey, names, access)
        if error:
            warnings.append(f"读取打印配置 {subkey} 失败：{error}")
        if exists:
            any_key = True
        if key == "print":
            collected["rpc_privacy_enabled"] = values.get("RpcAuthnLevelPrivacyEnabled")
        elif key == "pointandprint":
            collected["restrict_driver_installation_to_admins"] = values.get(
                "RestrictDriverInstallationToAdministrators")
            collected["no_warning_no_elevation_on_install"] = values.get("NoWarningNoElevationOnInstall")
            collected["update_prompt_settings"] = values.get("UpdatePromptSettings")
        elif key == "printers":
            collected["disable_web_pnp_download"] = values.get("DisableWebPnPDownload")

    if not any_key and warnings:
        return {"ok": False, "error": "；".join(warnings)}
    return {
        "ok": True,
        "spooler_present": bool(spooler_present),
        "spooler_start": spooler_start,
        "rpc_privacy_enabled": collected.get("rpc_privacy_enabled"),
        "restrict_driver_installation_to_admins": collected.get("restrict_driver_installation_to_admins"),
        "no_warning_no_elevation_on_install": collected.get("no_warning_no_elevation_on_install"),
        "update_prompt_settings": collected.get("update_prompt_settings"),
        "disable_web_pnp_download": collected.get("disable_web_pnp_download"),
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
    policies = {
        "rpc_privacy_enabled": {"value": None, "state": "missing", "label": "未配置"},
        "restrict_driver_installation_to_admins": {"value": None, "state": "missing", "label": "未配置"},
        "no_warning_no_elevation_on_install": {"value": None, "state": "missing", "label": "未配置"},
        "update_prompt_settings": {"value": None, "state": "missing", "label": "未配置"},
        "disable_web_pnp_download": {"value": None, "state": "missing", "label": "未配置"},
    }
    return {
        "ok": False,
        "error": "",
        "status": "ok",
        "spooler_present": False,
        "spooler_start": None,
        "spooler_start_label": "未知",
        "spooler_state": "unknown",
        "spooler_state_label": "未知",
        "policies": policies,
        "rpc_privacy_enabled": None,
        "rpc_privacy_label": "未配置",
        "restrict_driver_installation_to_admins": None,
        "restrict_driver_installation_label": "未配置",
        "no_warning_no_elevation_on_install": None,
        "no_warning_no_elevation_label": "未配置",
        "update_prompt_settings": None,
        "update_prompt_settings_label": "未配置",
        "disable_web_pnp_download": None,
        "disable_web_pnp_label": "未配置",
        "findings": [],
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
        "finding_count": 0,
        "warnings": [],
        "note": "",
    }


def _policy_label(name: str, value: int | None, state: str) -> str:
    if state == "missing":
        return "未配置"
    if state == "invalid":
        return "值异常"
    if name == "rpc_privacy_enabled":
        return "已启用 RPC 认证隐私" if value == 1 else "已禁用 RPC 认证隐私"
    if name == "restrict_driver_installation_to_admins":
        return "仅管理员可安装驱动" if value == 1 else "允许非管理员安装驱动"
    if name == "no_warning_no_elevation_on_install":
        return "已关闭警告与提权提示" if value == 1 else "保留警告与提权提示"
    if name == "update_prompt_settings":
        return "已关闭更新警告与提权提示" if value == 1 else "保留更新警告与提权提示"
    if name == "disable_web_pnp_download":
        return "已禁用 Web PnP 下载" if value == 1 else "允许 Web PnP 下载"
    return "未配置"


def analyze_print_security(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze injected/collected print spooler/Point-and-Print snapshot; read-only."""
    if isinstance(snapshot, dict):
        rust_result = rust_core.tool_analyze("print_security", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    result = _base_result()
    if not isinstance(snapshot, dict):
        result["error"] = "打印安全配置快照格式无效"
        return result
    if snapshot.get("ok") is False:
        result["error"] = _clean_text(snapshot.get("error"), 400) or "无法读取打印安全配置"
        return result

    raw_warnings = snapshot.get("warnings")
    if isinstance(raw_warnings, str):
        raw_warnings = [raw_warnings]
    elif not isinstance(raw_warnings, list):
        raw_warnings = []
    warnings = [_clean_text(item, 300) for item in raw_warnings if _clean_text(item, 300)]
    findings: list[dict[str, Any]] = []

    spooler_present = bool(snapshot.get("spooler_present", True))
    start = _int_value(snapshot.get("spooler_start"))
    if not spooler_present:
        spooler_state = "missing"
        spooler_state_label = "未检测到 Spooler 服务（打印功能不可用或已移除）"
        start_label = "未安装/缺失"
    else:
        start_label = _START_LABELS.get(start, "未知") if start is not None else "未知"
        if start == 4:
            spooler_state = "disabled"
            spooler_state_label = "已禁用（打印攻击面关闭）"
        elif start == 2:
            spooler_state = "automatic"
            spooler_state_label = "自动启动"
        elif start == 3:
            spooler_state = "manual"
            spooler_state_label = "手动启动"
        elif start is not None and start in (0, 1):
            spooler_state = "boot"
            spooler_state_label = "随系统启动"
        else:
            spooler_state = "unknown"
            spooler_state_label = "启动类型未知"
            if start is not None:
                _add_finding(
                    findings, "low", "spooler_start_invalid",
                    "Spooler 服务启动类型值异常",
                    f"读取到未知的 Spooler 服务启动类型值：{start}。",
                    "检查打印后台处理程序服务配置是否被异常修改。",
                )

    policy_values: dict[str, tuple[int | None, str]] = {}
    invalid_policies: list[str] = []
    for name in _POLICY_NAMES:
        state, value = _parse_tri_state(snapshot.get(name))
        policy_values[name] = (value, state)
        if state == "invalid":
            invalid_policies.append(name)
        result["policies"][name] = {
            "value": value,
            "state": state,
            "label": _policy_label(name, value, state),
        }
    if invalid_policies:
        _add_finding(
            findings, "low", "print_policy_invalid",
            "打印安全策略配置值异常",
            "以下打印策略值不是 0/1：" + "、".join(invalid_policies) + "；异常值可能被系统忽略。",
            "检查这些注册表值是否为 0 或 1；如非有意配置，建议改为系统默认。",
        )

    def value_of(name: str) -> int | None:
        return policy_values[name][0]

    rpc_privacy = value_of("rpc_privacy_enabled")
    restrict_install = value_of("restrict_driver_installation_to_admins")
    no_warning = value_of("no_warning_no_elevation_on_install")
    update_prompt = value_of("update_prompt_settings")
    disable_web_pnp = value_of("disable_web_pnp_download")

    if no_warning == 1:
        _add_finding(
            findings, "high", "pointandprint_no_warning_elevation",
            "Point-and-Print 已关闭驱动安装警告与提权提示",
            "NoWarningNoElevationOnInstall=1 允许非管理员在安装打印驱动时不显示警告/不提权，属于 PrintNightmare 类打印驱动提权漏洞的高风险配置。",
            "删除或设为 0 该策略，并确保 RestrictDriverInstallationToAdministrators=1 且系统补丁已更新。",
        )
    if update_prompt == 1:
        _add_finding(
            findings, "medium", "pointandprint_update_no_prompt",
            "Point-and-Print 已关闭驱动更新警告与提权提示",
            "UpdatePromptSettings=1 会在更新打印驱动时关闭警告与提权提示，可能被利用替换为恶意打印驱动。",
            "删除或设为 0 该策略，并限制打印驱动安装仅管理员可操作。",
        )
    if restrict_install == 0:
        _add_finding(
            findings, "medium", "pointandprint_driver_install_unrestricted",
            "Point-and-Print 允许非管理员安装打印驱动",
            "RestrictDriverInstallationToAdministrators=0 显式允许非管理员安装/更新打印驱动，扩大打印驱动提权与恶意驱动加载面。",
            "建议将该策略设为 1（仅管理员可安装打印驱动）；如为兼容旧打印服务器确需放宽，请限制网络边界并确认补丁完整。",
        )
    if rpc_privacy == 0:
        _add_finding(
            findings, "medium", "print_rpc_privacy_disabled",
            "打印 RPC 认证隐私级别已禁用",
            "RpcAuthnLevelPrivacyEnabled=0 关闭了打印后台处理程序 RPC 连接的认证隐私级别保护，可能增加打印 RPC 中继/提权风险。",
            "如系统补丁支持，建议删除该项或设为 1 启用 RPC 认证隐私级别。",
        )
    if disable_web_pnp == 0:
        _add_finding(
            findings, "low", "print_web_pnp_allowed",
            "打印策略显式允许 Web PnP 驱动下载",
            "DisableWebPnPDownload=0 显式允许通过即插即用从网络下载打印驱动，可能引入不受信任驱动。",
            "如无 Web PnP 驱动下载需求，建议将 DisableWebPnPDownload 设为 1。",
        )

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    findings.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["code"], item["title"]))
    result.update({
        "ok": True,
        "status": "warn" if counts["high"] or counts["medium"] else "ok",
        "spooler_present": spooler_present,
        "spooler_start": start,
        "spooler_start_label": start_label,
        "spooler_state": spooler_state,
        "spooler_state_label": spooler_state_label,
        "rpc_privacy_enabled": rpc_privacy,
        "rpc_privacy_label": _policy_label("rpc_privacy_enabled", rpc_privacy, policy_values["rpc_privacy_enabled"][1]),
        "restrict_driver_installation_to_admins": restrict_install,
        "restrict_driver_installation_label": _policy_label(
            "restrict_driver_installation_to_admins", restrict_install,
            policy_values["restrict_driver_installation_to_admins"][1]),
        "no_warning_no_elevation_on_install": no_warning,
        "no_warning_no_elevation_label": _policy_label(
            "no_warning_no_elevation_on_install", no_warning,
            policy_values["no_warning_no_elevation_on_install"][1]),
        "update_prompt_settings": update_prompt,
        "update_prompt_settings_label": _policy_label(
            "update_prompt_settings", update_prompt, policy_values["update_prompt_settings"][1]),
        "disable_web_pnp_download": disable_web_pnp,
        "disable_web_pnp_label": _policy_label(
            "disable_web_pnp_download", disable_web_pnp, policy_values["disable_web_pnp_download"][1]),
        "findings": findings,
        "marked_count": counts["high"] + counts["medium"] + counts["low"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "info_count": counts["info"],
        "finding_count": len(findings),
        "warnings": warnings,
        "note": "只读检查打印后台处理程序 Spooler 启动类型、打印 RPC 隐私级别与 Point-and-Print 驱动安装/更新策略；不打印测试页、不安装或修改驱动、不修改注册表或服务。",
    })
    return result


def scan_print_security(*, snapshot: dict[str, Any] | None = None,
                        collector: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Run read-only print spooler and Point-and-Print policy audit."""
    if snapshot is None:
        try:
            snapshot = collector() if collector is not None else _collect_registry()
        except Exception as exc:  # noqa: BLE001
            result = _base_result()
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
    if not isinstance(snapshot, dict):
        result = _base_result()
        result["error"] = "打印安全配置采集结果格式无效"
        return result
    return analyze_print_security(snapshot)


audit_print_security = scan_print_security
