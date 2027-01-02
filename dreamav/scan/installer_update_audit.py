"""Windows Installer 提权配置与 Windows Update 源策略体检（原创只读小工具）。

只读检查两个与提权和补丁来源相关的策略面：
1. Windows Installer 策略（HKLM/HKCU ``Software\\Policies\\Microsoft\\Windows\\Installer``）：
   - ``AlwaysInstallElevated``：仅当 HKLM 与 HKCU 同时为 1 时策略生效（MSI 以 SYSTEM
     权限安装，是经典本地提权面），给高关注；仅单侧为 1 时策略通常不生效，只给低关注
     的配置残留提示；值异常给提示；
   - ``EnableUserControl``：显式允许普通用户更改通常仅管理员可改的安装选项，给提示。
2. Windows Update 策略（HKLM ``Software\\Policies\\Microsoft\\Windows\\WindowsUpdate``
   及其 ``AU`` 子键）：
   - 仅检查更新源与更新策略（``WUServer``、``WUStatusServer``、``UseWUServer``、
     ``DoNotConnectToWindowsUpdateInternetLocations``、``DisableWindowsUpdateAccess``、
     ``NoAutoUpdate``、``AUOptions``），不重复检查更新服务启动类型；
   - 未配置策略视为使用 Windows Update 默认，不告警；仅在显式关闭更新访问、禁用
     联网更新但缺少有效 WSUS 源、指定使用 WSUS 却缺少/写错源地址、策略值异常时提示；
   - 不因内网 WSUS 使用 HTTP 而告警（企业内网 WSUS 常见配置），只检查 URL 基本格式。

本模块**只读**：只读取注册表，不修改安装策略、不运行 msiexec、不触发 Windows Update、
不访问网络；``snapshot`` 与 ``collector`` 均可注入。
"""
from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from .. import rust_core

_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}
_MAX_TEXT = 300
_INSTALLER_PATH = r"SOFTWARE\Policies\Microsoft\Windows\Installer"
_WU_PATH = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
_AU_PATH = _WU_PATH + r"\AU"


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


def _to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _read_values(winreg: Any, root: Any, subkey: str, names: tuple[str, ...],
                 access: int) -> tuple[bool, dict[str, Any], str]:
    values: dict[str, Any] = {name: None for name in names}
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
        return {"ok": False, "error": "安装与更新源策略体检仅支持 Windows"}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg 注册表模块"}
    access_hklm = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    access_hkcu = winreg.KEY_READ
    warnings: list[str] = []
    hklm_ok, hklm_values, hklm_err = _read_values(
        winreg, winreg.HKEY_LOCAL_MACHINE, _INSTALLER_PATH,
        ("AlwaysInstallElevated", "EnableUserControl"), access_hklm)
    if hklm_err:
        warnings.append(f"读取 HKLM Installer 策略失败：{hklm_err}")
    hkcu_ok, hkcu_values, hkcu_err = _read_values(
        winreg, winreg.HKEY_CURRENT_USER, _INSTALLER_PATH,
        ("AlwaysInstallElevated",), access_hkcu)
    if hkcu_err:
        warnings.append(f"读取 HKCU Installer 策略失败：{hkcu_err}")

    wu_ok, wu_values, wu_err = _read_values(
        winreg, winreg.HKEY_LOCAL_MACHINE, _WU_PATH,
        ("WUServer", "WUStatusServer", "DoNotConnectToWindowsUpdateInternetLocations",
         "DisableWindowsUpdateAccess"), access_hklm)
    if wu_err:
        warnings.append(f"读取 Windows Update 策略失败：{wu_err}")
    au_ok, au_values, au_err = _read_values(
        winreg, winreg.HKEY_LOCAL_MACHINE, _AU_PATH,
        ("NoAutoUpdate", "UseWUServer", "AUOptions"), access_hklm)
    if au_err:
        warnings.append(f"读取 Windows Update AU 策略失败：{au_err}")

    if not (hklm_ok or hkcu_ok or wu_ok or au_ok) and warnings:
        return {"ok": False, "error": "；".join(warnings)}
    return {
        "ok": True,
        "hklm_installer_present": bool(hklm_ok),
        "hkcu_installer_present": bool(hkcu_ok),
        "always_install_elevated_hklm": hklm_values.get("AlwaysInstallElevated"),
        "always_install_elevated_hkcu": hkcu_values.get("AlwaysInstallElevated"),
        "enable_user_control": hklm_values.get("EnableUserControl"),
        "wu_policy_present": bool(wu_ok),
        "au_policy_present": bool(au_ok),
        "wu_server": wu_values.get("WUServer"),
        "wu_status_server": wu_values.get("WUStatusServer"),
        "do_not_connect_internet_locations": wu_values.get("DoNotConnectToWindowsUpdateInternetLocations"),
        "disable_wu_access": wu_values.get("DisableWindowsUpdateAccess"),
        "no_auto_update": au_values.get("NoAutoUpdate"),
        "use_wu_server": au_values.get("UseWUServer"),
        "au_options": au_values.get("AUOptions"),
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
        "hklm_installer_present": False,
        "hkcu_installer_present": False,
        "always_install_elevated_hklm": None,
        "always_install_elevated_hkcu": None,
        "always_install_elevated_effective": False,
        "always_install_elevated_label": "未同时启用",
        "enable_user_control": None,
        "enable_user_control_label": "未配置",
        "wu_policy_present": False,
        "au_policy_present": False,
        "wu_server": "",
        "wu_status_server": "",
        "wu_source_label": "使用 Windows Update 默认",
        "wu_server_valid": False,
        "wu_status_server_valid": False,
        "use_wu_server": None,
        "disable_wu_access": None,
        "do_not_connect_internet_locations": None,
        "no_auto_update": None,
        "au_options": None,
        "findings": [],
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
        "finding_count": 0,
        "warnings": [],
        "note": "",
    }


def _safe_url_valid(value: Any) -> tuple[bool, str]:
    text = _clean_text(value, 400)
    if not text:
        return False, ""
    try:
        parsed = urlparse(text)
    except ValueError:
        return False, text
    if parsed.scheme.casefold() not in ("http", "https") or not parsed.netloc:
        return False, text
    return True, text


def _url_display(value: str) -> str:
    """Return scheme://host[:port] only, dropping path/userinfo/query."""
    try:
        parsed = urlparse(value)
        host = parsed.hostname or ""
        if not host:
            return value
        hostpart = f"[{host}]" if ":" in host else host
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port:
            hostpart += f":{port}"
        return f"{parsed.scheme}://{hostpart}"
    except ValueError:
        return value


def analyze_installer_update(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze injected/collected Installer and Windows Update policy snapshot; read-only."""
    if isinstance(snapshot, dict):
        rust_result = rust_core.tool_analyze("installer_update", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    result = _base_result()
    if not isinstance(snapshot, dict):
        result["error"] = "安装与更新源策略快照格式无效"
        return result
    if snapshot.get("ok") is False:
        result["error"] = _clean_text(snapshot.get("error"), 400) or "无法读取安装与更新源策略"
        return result

    raw_warnings = snapshot.get("warnings")
    if isinstance(raw_warnings, str):
        raw_warnings = [raw_warnings]
    elif not isinstance(raw_warnings, list):
        raw_warnings = []
    warnings = [_clean_text(item, 300) for item in raw_warnings if _clean_text(item, 300)]
    findings: list[dict[str, Any]] = []

    hklm_state, hklm_val = _parse_tri_state(snapshot.get("always_install_elevated_hklm"))
    hkcu_state, hkcu_val = _parse_tri_state(snapshot.get("always_install_elevated_hkcu"))
    user_ctrl_state, user_ctrl_val = _parse_tri_state(snapshot.get("enable_user_control"))

    installer_invalid: list[str] = []
    if hklm_state == "invalid":
        installer_invalid.append("HKLM AlwaysInstallElevated")
    if hkcu_state == "invalid":
        installer_invalid.append("HKCU AlwaysInstallElevated")
    if user_ctrl_state == "invalid":
        installer_invalid.append("EnableUserControl")
    if installer_invalid:
        _add_finding(
            findings, "low", "installer_policy_value_invalid",
            "Windows Installer 策略值异常",
            "以下 Installer 策略值不是 0/1：" + "、".join(installer_invalid) + "；异常值可能被系统忽略。",
            "检查这些注册表值是否为 0 或 1；如非有意配置，建议删除策略值以使用系统默认。",
        )

    effective = hklm_val == 1 and hkcu_val == 1
    if effective:
        _add_finding(
            findings, "high", "always_install_elevated_enabled",
            "AlwaysInstallElevated 已在 HKLM 与 HKCU 同时启用",
            "HKLM 与 HKCU 的 AlwaysInstallElevated 均为 1，Windows Installer 会以 SYSTEM 权限安装 MSI 包；"
            "任何本地用户都可利用构造的 MSI 提升到 SYSTEM 权限。",
            "立即删除 HKLM 与 HKCU 下的 AlwaysInstallElevated 策略值（或设为 0），仅在受控测试环境中临时使用。",
        )
    elif hklm_val == 1 or hkcu_val == 1:
        _add_finding(
            findings, "low", "always_install_elevated_partial",
            "AlwaysInstallElevated 仅单侧启用",
            "仅在 " + ("HKLM" if hklm_val == 1 else "HKCU") + " 检测到 AlwaysInstallElevated=1，"
            "两侧未同时启用时该提权策略通常不生效，但属于配置残留或误配置。",
            "删除两侧残留的 AlwaysInstallElevated 策略值，保持默认未配置/0。",
        )
    if user_ctrl_val == 1:
        _add_finding(
            findings, "low", "installer_user_control_enabled",
            "Windows Installer 允许用户控制安装选项",
            "EnableUserControl=1 显式允许普通用户更改通常仅管理员可修改的 Windows Installer 安装选项，可能被用于绕过安装限制。",
            "如无明确的受控业务需求，建议删除 EnableUserControl 或设为 0。",
        )

    wu_warnings: list[str] = []
    for name, raw_value, target in (
        ("DoNotConnectToWindowsUpdateInternetLocations", snapshot.get("do_not_connect_internet_locations"), "wu_invalid"),
        ("DisableWindowsUpdateAccess", snapshot.get("disable_wu_access"), "wu_invalid"),
        ("NoAutoUpdate", snapshot.get("no_auto_update"), "wu_invalid"),
        ("UseWUServer", snapshot.get("use_wu_server"), "wu_invalid"),
    ):
        state, _value = _parse_tri_state(raw_value)
        if state == "invalid":
            wu_warnings.append(name)
    if wu_warnings:
        _add_finding(
            findings, "low", "update_policy_value_invalid",
            "Windows Update 策略值异常",
            "以下更新策略值不是 0/1：" + "、".join(wu_warnings) + "；异常值可能被系统忽略。",
            "检查这些注册表值是否为 0 或 1；如非有意配置，建议恢复默认。",
        )

    _, do_not_connect = _parse_tri_state(snapshot.get("do_not_connect_internet_locations"))
    _, disable_access = _parse_tri_state(snapshot.get("disable_wu_access"))
    _, no_auto_update = _parse_tri_state(snapshot.get("no_auto_update"))
    _, use_wu_server = _parse_tri_state(snapshot.get("use_wu_server"))
    wu_server_valid, wu_server_text = _safe_url_valid(snapshot.get("wu_server"))
    wu_status_valid, wu_status_text = _safe_url_valid(snapshot.get("wu_status_server"))

    au_options_raw = snapshot.get("au_options")
    au_options = _to_int(au_options_raw)
    if au_options_raw is not None and (au_options is None or au_options not in (2, 3, 4, 5)):
        _add_finding(
            findings, "low", "update_au_options_invalid",
            "Windows Update 自动更新选项值异常",
            f"AUOptions 读取值为 {_clean_text(au_options_raw, 40)}，不在常见范围 2-5 内，可能未按预期工作。",
            "检查 AUOptions 是否为 2/3/4/5（通知下载/自动下载通知安装/自动下载并安装/由管理员决定）。",
        )

    if disable_access == 1:
        _add_finding(
            findings, "medium", "wu_access_disabled",
            "Windows Update 用户访问被策略禁用",
            "DisableWindowsUpdateAccess=1 显式阻止用户使用 Windows Update 功能，可能导致普通用户无法手动检查/安装安全更新。",
            "确认是否为集中补丁管理要求；如无集中管理，请删除该策略或设为 0，确保安全更新可正常安装。",
        )
    if no_auto_update == 1:
        _add_finding(
            findings, "low", "wu_auto_update_disabled",
            "自动更新被策略关闭",
            "NoAutoUpdate=1 显式关闭自动更新，补丁需要人工或集中管理工具安装，可能延长漏洞暴露窗口。",
            "确认有可靠的集中补丁管理机制；否则建议删除 NoAutoUpdate 或设为 0，并定期检查更新。",
        )
    if do_not_connect == 1 and not wu_server_valid:
        _add_finding(
            findings, "medium", "wu_internet_blocked_without_server",
            "禁止连接 Windows Update 但未配置有效 WSUS 源",
            "DoNotConnectToWindowsUpdateInternetLocations=1 禁止连接 Microsoft Windows Update 在线服务，同时未检测到有效的 WUServer，可能导致本机无法获取安全更新。",
            "如使用 WSUS/更新管理服务器，请配置有效的 WUServer 与 WUStatusServer；否则移除该策略以允许连接 Windows Update。",
        )
    if use_wu_server == 1 and not wu_server_valid:
        _add_finding(
            findings, "medium", "wu_use_server_without_url",
            "指定使用 WSUS 但 WUServer 缺失或无效",
            "UseWUServer=1 要求更新客户端使用指定 WSUS，但 WUServer 为空或不是有效的 http/https URL，可能导致更新检查失败。",
            "配置有效的 WUServer（如 http://wsus.example.local）并同步 WUStatusServer，或删除 UseWUServer 策略。",
        )
    elif (wu_server_text and not wu_server_valid) or (wu_status_text and not wu_status_valid):
        _add_finding(
            findings, "low", "wu_server_url_invalid",
            "Windows Update 源地址格式异常",
            "WUServer/WUStatusServer 不是有效的 http/https URL，可能被系统忽略或导致更新失败。",
            "检查更新源地址是否为完整 URL（包含 http:// 或 https:// 与主机名）；如非有意配置，请删除该策略。",
        )

    if not wu_server_valid and not wu_status_valid:
        source_label = "使用 Windows Update 默认"
    elif wu_server_valid and wu_status_valid and _url_display(wu_server_text) == _url_display(wu_status_text):
        source_label = f"已配置更新源：{_url_display(wu_server_text)}"
    else:
        source_label = f"更新源：{_url_display(wu_server_text) if wu_server_valid else '未配置有效 WUServer'}"
        if wu_status_valid:
            source_label += f" · 状态源：{_url_display(wu_status_text)}"

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    findings.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["code"], item["title"]))

    user_ctrl_label = "未配置"
    if user_ctrl_state == "valid":
        user_ctrl_label = "已启用" if user_ctrl_val == 1 else "已关闭"
    elif user_ctrl_state == "invalid":
        user_ctrl_label = "值异常"
    result.update({
        "ok": True,
        "status": "warn" if counts["high"] or counts["medium"] else "ok",
        "hklm_installer_present": bool(snapshot.get("hklm_installer_present", False)),
        "hkcu_installer_present": bool(snapshot.get("hkcu_installer_present", False)),
        "always_install_elevated_hklm": hklm_val,
        "always_install_elevated_hkcu": hkcu_val,
        "always_install_elevated_effective": effective,
        "always_install_elevated_label": "已同时启用" if effective else ("仅单侧启用" if (hklm_val == 1 or hkcu_val == 1) else "未同时启用"),
        "enable_user_control": user_ctrl_val,
        "enable_user_control_label": user_ctrl_label,
        "wu_policy_present": bool(snapshot.get("wu_policy_present", False)),
        "au_policy_present": bool(snapshot.get("au_policy_present", False)),
        "wu_server": _url_display(wu_server_text) if wu_server_valid else wu_server_text,
        "wu_status_server": _url_display(wu_status_text) if wu_status_valid else wu_status_text,
        "wu_source_label": source_label,
        "wu_server_valid": wu_server_valid,
        "wu_status_server_valid": wu_status_valid,
        "use_wu_server": use_wu_server,
        "disable_wu_access": disable_access,
        "do_not_connect_internet_locations": do_not_connect,
        "no_auto_update": no_auto_update,
        "au_options": au_options if au_options is not None else (None if au_options_raw is None else _clean_text(au_options_raw, 40)),
        "findings": findings,
        "marked_count": counts["high"] + counts["medium"] + counts["low"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "info_count": counts["info"],
        "finding_count": len(findings),
        "warnings": warnings,
        "note": "只读检查 Windows Installer 提权策略与 Windows Update 更新源/访问策略；不运行 msiexec、不触发更新、不访问网络、不修改注册表或服务。",
    })
    return result


def scan_installer_update(*, snapshot: dict[str, Any] | None = None,
                          collector: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Run read-only MSI privilege and Windows Update source policy audit."""
    if snapshot is None:
        try:
            snapshot = collector() if collector is not None else _collect_registry()
        except Exception as exc:  # noqa: BLE001
            result = _base_result()
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
    if not isinstance(snapshot, dict):
        result = _base_result()
        result["error"] = "安装与更新源策略采集结果格式无效"
        return result
    return analyze_installer_update(snapshot)


audit_installer_update = scan_installer_update
