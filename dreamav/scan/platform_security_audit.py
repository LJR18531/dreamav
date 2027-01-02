"""系统固件与启动安全体检（原创只读小工具）。

只读检查 Windows 平台启动安全相关注册表事实：
- UEFI 安全启动状态（SecureBoot\\State\\UEFISecureBootEnabled）；
- 基于虚拟化的安全（VBS）与内存完整性（HVCI）配置；
- LSA 保护（RunAsPPL）；
- 固件/机型基础信息（仅展示，用于识别设备）。

本模块**只读**：不调用 bcdedit、不修改固件/注册表/组策略、不启用或关闭任何
虚拟化/安全功能；``snapshot`` 与 ``collector`` 可注入，便于离线测试。
安全启动状态缺失（例如 Legacy BIOS 或系统未暴露）标记为“未知”，不当作风险。
"""
from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

from .. import rust_core

_SEVERITY_RANK = {"medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"medium": "需关注", "low": "提示", "info": "信息"}
_MAX_TEXT = 200


def _clean_text(value: Any, limit: int = _MAX_TEXT) -> str:
    if value is None:
        return ""
    text = "".join(ch for ch in str(value) if ch >= " " or ch in "\t").strip()
    return text[:limit]


def _int_value(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _tri_bool(value: Any) -> bool | None:
    number = _int_value(value)
    if number == 1:
        return True
    if number == 0:
        return False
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
        return {"ok": False, "error": "系统固件与启动安全体检仅支持 Windows"}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg 注册表模块"}
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    warnings: list[str] = []
    sources: list[tuple[str, str, tuple[str, ...], str]] = [
        ("secure_boot", r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
         ("UEFISecureBootEnabled",), "安全启动状态"),
        ("device_guard", r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
         ("EnableVirtualizationBasedSecurity", "RequirePlatformSecurityFeatures", "Locked"),
         "Device Guard 配置"),
        ("hvci", r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
         ("Enabled",), "内存完整性（HVCI）配置"),
        ("credential_guard", r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard",
         ("Enabled",), "Credential Guard 配置"),
        ("lsa", r"SYSTEM\CurrentControlSet\Control\Lsa",
         ("RunAsPPL",), "LSA 保护配置"),
        ("system", r"SYSTEM\CurrentControlSet\Control\SystemInformation",
         ("SystemManufacturer", "SystemProductName", "BIOSVersion", "BIOSReleaseDate"),
         "系统信息"),
    ]
    data: dict[str, dict[str, Any]] = {}
    present: dict[str, bool] = {}
    errors = 0
    for key, subkey, names, label in sources:
        exists, values, error = _read_values(winreg, winreg.HKEY_LOCAL_MACHINE, subkey, names, access)
        data[key] = values
        present[key] = exists
        if error:
            errors += 1
            warnings.append(f"读取{label}失败：{error}")
    if not any(present.values()) and errors:
        return {"ok": False, "error": "；".join(warnings) or "无法读取平台启动安全配置"}

    sb = data.get("secure_boot") or {}
    dg = data.get("device_guard") or {}
    hvci = data.get("hvci") or {}
    cg = data.get("credential_guard") or {}
    lsa = data.get("lsa") or {}
    sysinfo = data.get("system") or {}
    return {
        "ok": True,
        "secure_boot_present": bool(present.get("secure_boot")),
        "secure_boot_enabled": sb.get("UEFISecureBootEnabled"),
        "vbs_enabled": dg.get("EnableVirtualizationBasedSecurity"),
        "vbs_platform_security": dg.get("RequirePlatformSecurityFeatures"),
        "vbs_locked": dg.get("Locked"),
        "hvci_enabled": hvci.get("Enabled"),
        "credential_guard_enabled": cg.get("Enabled"),
        "lsa_ppl": lsa.get("RunAsPPL"),
        "manufacturer": sysinfo.get("SystemManufacturer"),
        "product": sysinfo.get("SystemProductName"),
        "bios_version": sysinfo.get("BIOSVersion"),
        "bios_date": sysinfo.get("BIOSReleaseDate"),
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
        "secure_boot": "unknown",
        "secure_boot_label": "未知",
        "vbs_enabled": None,
        "vbs_label": "未知",
        "hvci_enabled": None,
        "hvci_label": "未知",
        "credential_guard_enabled": None,
        "lsa_ppl": None,
        "lsa_ppl_label": "未知",
        "platform": {},
        "findings": [],
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
        "finding_count": 0,
        "warnings": [],
        "note": "",
    }


def analyze_platform_security(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze injected/collected platform security snapshot; never modifies state."""
    if isinstance(snapshot, dict):
        rust_result = rust_core.tool_analyze("platform_security", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    result = _base_result()
    if not isinstance(snapshot, dict):
        result["error"] = "平台启动安全配置快照格式无效"
        return result
    if snapshot.get("ok") is False:
        result["error"] = _clean_text(snapshot.get("error"), 400) or "无法读取平台启动安全配置"
        return result

    findings: list[dict[str, Any]] = []
    warnings = [_clean_text(item, 300) for item in (snapshot.get("warnings") or [])
                if _clean_text(item, 300)]
    sb_present = bool(snapshot.get("secure_boot_present", snapshot.get("secure_boot_enabled") is not None))
    sb_enabled = _tri_bool(snapshot.get("secure_boot_enabled"))
    if sb_enabled is True:
        secure_boot = "enabled"
        secure_boot_label = "已启用"
    elif sb_enabled is False:
        secure_boot = "disabled"
        secure_boot_label = "未启用"
    else:
        secure_boot = "unknown"
        secure_boot_label = "未知"
    if secure_boot == "disabled":
        _add_finding(
            findings, "medium", "secure_boot_disabled",
            "安全启动（Secure Boot）未启用",
            "系统固件安全启动处于关闭状态，启动链完整性与引导组件校验保护减弱；这不代表系统已被入侵。",
            "如设备支持 UEFI 且无兼容性限制，可在固件设置中启用 Secure Boot，并确认 BitLocker 恢复密钥可用。",
        )

    vbs_enabled = _tri_bool(snapshot.get("vbs_enabled"))
    hvci_enabled = _tri_bool(snapshot.get("hvci_enabled"))
    credential_guard_enabled = _tri_bool(snapshot.get("credential_guard_enabled"))
    vbs_label = "已启用" if vbs_enabled is True else ("未启用" if vbs_enabled is False else "未配置或未知")
    hvci_label = "已启用" if hvci_enabled is True else ("未启用" if hvci_enabled is False else "未配置或未知")

    disabled_items: list[str] = []
    if vbs_enabled is not True:
        disabled_items.append(f"VBS（基于虚拟化的安全）：{vbs_label}")
    if hvci_enabled is not True:
        disabled_items.append(f"HVCI（内存完整性）：{hvci_label}")
    if disabled_items:
        _add_finding(
            findings, "low", "virtualization_hardening_disabled",
            "虚拟化安全加固项未全部启用",
            "；".join(disabled_items) + "。这些是可选加固项，未启用不等于系统存在入侵迹象。",
            "如硬件与驱动兼容，可在 Windows 安全中心或组策略中按需启用内核隔离（内存完整性）与 VBS；启用前确认旧驱动/虚拟机软件兼容。",
        )

    lsa_ppl = _int_value(snapshot.get("lsa_ppl"))
    if lsa_ppl == 2:
        lsa_label = "已启用（UEFI 锁定）"
    elif lsa_ppl == 1:
        lsa_label = "已启用"
    elif lsa_ppl == 0:
        lsa_label = "未启用"
    else:
        lsa_label = "未配置或未知"
    if lsa_ppl not in (1, 2):
        _add_finding(
            findings, "low", "lsa_ppl_disabled",
            "LSA 保护（RunAsPPL）未启用",
            "本地安全机构（LSASS）未配置 RunAsPPL 保护，凭据转储类工具更容易读取进程内存；未启用属于常见默认配置，不等于已被攻击。",
            "如第三方安全软件/驱动兼容，可按微软文档启用 LSA 保护（RunAsPPL）；启用后需重启并关注驱动兼容性。",
        )

    platform = {
        "manufacturer": _clean_text(snapshot.get("manufacturer")),
        "product": _clean_text(snapshot.get("product")),
        "bios_version": _clean_text(snapshot.get("bios_version")),
        "bios_date": _clean_text(snapshot.get("bios_date")),
    }
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    findings.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["code"]))
    result.update({
        "ok": True,
        "status": "warn" if counts["medium"] or counts["high"] else "ok",
        "secure_boot": secure_boot,
        "secure_boot_present": sb_present,
        "secure_boot_label": secure_boot_label,
        "vbs_enabled": vbs_enabled,
        "vbs_label": vbs_label,
        "hvci_enabled": hvci_enabled,
        "hvci_label": hvci_label,
        "credential_guard_enabled": credential_guard_enabled,
        "lsa_ppl": lsa_ppl,
        "lsa_ppl_label": lsa_label,
        "platform": platform,
        "findings": findings,
        "marked_count": counts["high"] + counts["medium"] + counts["low"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "info_count": counts["info"],
        "finding_count": len(findings),
        "warnings": warnings,
        "note": "只读检查安全启动、VBS/内存完整性、LSA 保护与设备固件信息；不调用 bcdedit，不修改固件/注册表/组策略，不启用或关闭任何安全功能。",
    })
    return result


def scan_platform_security(*, snapshot: dict[str, Any] | None = None,
                           collector: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Run read-only platform/firmware security audit."""
    if snapshot is None:
        try:
            snapshot = collector() if collector is not None else _collect_registry()
        except Exception as exc:  # noqa: BLE001
            result = _base_result()
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
    if not isinstance(snapshot, dict):
        result = _base_result()
        result["error"] = "平台启动安全配置采集结果格式无效"
        return result
    return analyze_platform_security(snapshot)


audit_platform_security = scan_platform_security
