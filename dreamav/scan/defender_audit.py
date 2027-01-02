"""Microsoft Defender 防护配置与排除项只读体检（原创小工具）。

只读读取 ``HKLM\\SOFTWARE\\Microsoft\\Windows Defender`` 及其 Policies、Real-Time
Protection、Exclusions 子键与 WinDefend 服务启动类型，分析：
- 防病毒、实时保护、行为监控/脚本扫描等组件是否被关闭；
- WinDefend 服务是否被禁用；
- PUA 防护、云保护、样本提交配置；
- 路径、扩展名、进程排除项（含过宽通配符/磁盘根目录与用户可写目录）。

本模块**只读**：不修改注册表、不调用 Defender 接口、不联网、不执行任何程序。
Rust 引擎负责全部分析/判定；原生库不可用或异常时回退本文件的同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_WD_ROOT = r"SOFTWARE\Microsoft\Windows Defender"
_WD_POLICY = r"SOFTWARE\Policies\Microsoft\Windows Defender"
_RT_NAMES = (
    "DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection",
    "DisableScriptScanning", "DisableArchiveScanning", "DisableRemovableDriveScanning",
    "DisableBlockAtFirstSeen",
)
_BASE_NAMES = ("DisableAntiSpyware", "DisableAntiVirus", "PUAProtection",
               "MAPSReporting", "SubmitSamplesConsent")
_COMPONENTS = (
    ("DisableBehaviorMonitoring", "行为监控"),
    ("DisableIOAVProtection", "下载文件与附件扫描"),
    ("DisableScriptScanning", "脚本扫描"),
    ("DisableArchiveScanning", "压缩包扫描"),
    ("DisableRemovableDriveScanning", "可移动驱动器扫描"),
    ("DisableBlockAtFirstSeen", "首次见到即阻止"),
)
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}
_MAX_EXCLUSIONS_PER_KIND = 500


def _clean_text(value: Any, limit: int = 400) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        text = "True" if value else "False"
    elif isinstance(value, (str, int, float)):
        text = str(value)
    else:
        return str(value)[:limit]
    filtered = "".join(ch for ch in text if ch >= " " or ch == "\t")
    return filtered.strip()[:limit]


def _defender_int(value: Any) -> int | None:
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


def _section_int(snapshot: dict[str, Any], sections: tuple[str, ...], key: str) -> int | None:
    for section in sections:
        container = snapshot.get(section)
        if isinstance(container, dict):
            value = _defender_int(container.get(key))
            if value is not None:
                return value
    return None


def _fmt_setting(value: int | None) -> str:
    return str(value) if value is not None else "未设置"


def _any_section_one(snapshot: dict[str, Any], sections: tuple[str, ...], key: str) -> bool:
    """Disable flags are risky if *any* policy/local source sets them to 1."""
    return any(_defender_int((snapshot.get(section) or {}).get(key)) == 1
               if isinstance(snapshot.get(section), dict) else False
               for section in sections)


def _add_finding(findings: list[dict[str, Any]], severity: str, code: str,
                 title: str, detail: str, advice: str) -> None:
    findings.append({
        "severity": severity, "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code, "title": title, "detail": detail, "advice": advice,
    })


def _is_broad_path(text: str) -> bool:
    trimmed = str(text).strip()
    if trimmed in ("*", "/", "\\"):
        return True
    if len(trimmed) >= 2 and trimmed[0].isascii() and trimmed[0].isalpha() and trimmed[1] == ":":
        rest = trimmed[2:].strip("\\/")
        if not rest:
            return True
    return False


def _is_user_writable_exclusion(path: str) -> bool:
    low = str(path).lower()
    return ("%userprofile%" in low or "\\appdata\\" in low or "\\temp" in low
            or "\\downloads" in low or "\\users\\public" in low or "\\public\\" in low
            or "%temp%" in low or "%localappdata%" in low)


def _exclusion_list(snapshot: dict[str, Any], section: str, kind: str) -> list[str]:
    merged: list[str] = []
    for container in (section, "policy_exclusions"):
        obj = snapshot.get(container)
        if not isinstance(obj, dict):
            continue
        values = obj.get(kind)
        if not isinstance(values, list):
            continue
        for item in values:
            text = _clean_text(item, 400)
            if text and text not in merged:
                merged.append(text)
    return merged


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings_raw = snapshot.get("warnings")
    if isinstance(warnings_raw, str):
        warnings_raw = [warnings_raw]
    elif not isinstance(warnings_raw, list):
        warnings_raw = []
    warnings = []
    for item in warnings_raw:
        text = _clean_text(item, 4096)
        if text:
            warnings.append(text)
    if not snapshot.get("ok", True):
        return {
            "ok": False, "error": _clean_text(snapshot.get("error"), 400),
            "findings": [], "finding_count": 0,
            "high_count": 0, "medium_count": 0, "low_count": 0,
            "warnings": warnings,
        }
    defender_present = bool(snapshot.get("defender_present", True))
    service_start = _defender_int(snapshot.get("service_start"))
    all_sections = ("values", "policy", "real_time", "policy_real_time")
    # Policy keys override local preferences for positive settings; real-time
    # policy is checked before the general policy key.
    sections = ("policy_real_time", "policy", "real_time", "values")
    findings: list[dict[str, Any]] = []

    anti_spyware = _section_int(snapshot, sections, "DisableAntiSpyware")
    anti_virus = _section_int(snapshot, sections, "DisableAntiVirus")
    if _any_section_one(snapshot, all_sections, "DisableAntiSpyware") or \
            _any_section_one(snapshot, all_sections, "DisableAntiVirus"):
        _add_finding(
            findings, "high", "defender_antivirus_disabled",
            "Microsoft Defender 防病毒被策略禁用",
            f"检测到 Defender 禁用配置：DisableAntiSpyware={_fmt_setting(anti_spyware)}，DisableAntiVirus={_fmt_setting(anti_virus)}。",
            "检查 HKLM\\SOFTWARE\\Microsoft\\Windows Defender 与 Policies 下的防病毒策略，移除非必要的禁用项并重启防护。",
        )
    if _any_section_one(snapshot, all_sections, "DisableRealtimeMonitoring"):
        _add_finding(
            findings, "high", "defender_realtime_disabled",
            "Microsoft Defender 实时保护被关闭",
            "DisableRealtimeMonitoring=1；实时文件、行为与进程防护可能不会生效。",
            "检查 Defender 设置与组策略中的“关闭实时保护”，恢复默认开启并确认篡改防护状态。",
        )
    if service_start == 4:
        _add_finding(
            findings, "high", "defender_service_disabled",
            "WinDefend 服务启动类型为已禁用",
            "WinDefend 服务 Start=4（已禁用），系统重启后 Defender 防护不会随系统启动。",
            "如非使用第三方杀毒软件替代，请将 WinDefend 服务恢复为自动启动并重新检查系统。",
        )
    disabled_components = [label for key, label in _COMPONENTS
                           if _any_section_one(snapshot, all_sections, key)]
    if disabled_components:
        _add_finding(
            findings, "medium", "defender_components_disabled",
            "Microsoft Defender 部分实时防护组件被关闭",
            f"以下组件配置为禁用：{'、'.join(disabled_components)}。",
            "检查 Real-Time Protection 与 Policies\\Real-Time Protection 下的禁用项，恢复需要启用的组件。",
        )
    pua = _section_int(snapshot, sections, "PUAProtection")
    if pua == 0:
        _add_finding(
            findings, "low", "defender_pua_disabled",
            "Microsoft Defender 潜在不受欢迎应用防护未启用",
            "PUAProtection=0（未启用），潜在不受欢迎程序可能不会被拦截。",
            "可在 Windows 安全中心启用“阻止潜在不受欢迎的应用”。",
        )
    elif pua == 2:
        _add_finding(
            findings, "low", "defender_pua_audit_only",
            "Microsoft Defender 潜在不受欢迎应用防护仅审核模式",
            "PUAProtection=2（仅审核），不会直接阻止潜在不受欢迎程序。",
            "确认业务兼容性后可将 PUAProtection 调整为启用模式。",
        )
    maps = _section_int(snapshot, sections, "MAPSReporting")
    if maps == 0:
        _add_finding(
            findings, "low", "defender_cloud_off",
            "Microsoft Defender 云保护（MAPS）未启用",
            "MAPSReporting=0，云端信誉与未知样本判定能力未开启。",
            "建议在 Windows 安全中心启用基于云的保护。",
        )
    consent = _section_int(snapshot, sections, "SubmitSamplesConsent")
    if consent == 2:
        _add_finding(
            findings, "low", "defender_sample_submit_off",
            "Microsoft Defender 自动样本提交已关闭",
            "SubmitSamplesConsent=2（从不发送），可疑样本无法自动提交云端进一步分析。",
            "如隐私与合规允许，可在 Windows 安全中心启用安全样本提交。",
        )

    paths = _exclusion_list(snapshot, "exclusions", "paths")
    extensions = _exclusion_list(snapshot, "exclusions", "extensions")
    processes = _exclusion_list(snapshot, "exclusions", "processes")
    broad_paths = [p for p in paths if _is_broad_path(p)]
    writable_paths = [p for p in paths if not _is_broad_path(p) and _is_user_writable_exclusion(p)]
    other_paths = [p for p in paths if not _is_broad_path(p) and p not in writable_paths]
    if broad_paths:
        _add_finding(
            findings, "high", "defender_broad_exclusion",
            "Microsoft Defender 存在过宽的路径排除项",
            f"排除通配符或磁盘根目录会大范围跳过扫描：{'；'.join(broad_paths[:5])}",
            "立即审查并删除过宽的 Defender 路径排除项，排除目录应尽可能精确且仅用于必要的业务。",
        )
    if writable_paths:
        _add_finding(
            findings, "medium", "defender_user_writable_exclusion",
            "Microsoft Defender 排除了用户可写目录",
            f"用户可写/临时目录中的文件不会被扫描，恶意程序可放入其中规避检测：{'；'.join(writable_paths[:5])}",
            "审查并删除用户可写、临时或下载目录的排除项；如确需保留请记录业务原因并限制目录权限。",
        )
    if other_paths:
        _add_finding(
            findings, "medium", "defender_path_exclusion",
            "Microsoft Defender 配置了路径排除项",
            f"发现 {len(other_paths)} 条路径排除：{'；'.join(other_paths[:5])}",
            "逐条核对排除项的必要性；恶意软件常通过添加排除项规避 Defender 扫描。",
        )
    extension_risky = []
    for ext in extensions:
        low = str(ext).strip().lstrip(".").lower()
        if low == "*" or low in ("exe", "dll", "ps1", "js", "vbs", "bat", "cmd",
                                 "scr", "msi", "com", "hta"):
            extension_risky.append(ext)
    if extensions:
        if any(str(e).strip() == "*" for e in extension_risky):
            severity, code, title = (
                "high", "defender_extension_exclusion_broad",
                "Microsoft Defender 排除了全部扩展名",
            )
        elif extension_risky:
            severity, code, title = (
                "medium", "defender_extension_exclusion",
                "Microsoft Defender 排除了高风险扩展名",
            )
        else:
            severity, code, title = (
                "low", "defender_extension_exclusion_low",
                "Microsoft Defender 配置了扩展名排除项",
            )
        _add_finding(
            findings, severity, code, title,
            f"发现 {len(extensions)} 条扩展名排除：{'、'.join(extensions[:8])}",
            "删除不必要的扩展名排除项；排除可执行脚本扩展名会显著降低 Defender 拦截能力。",
        )
    if processes:
        _add_finding(
            findings, "medium", "defender_process_exclusion",
            "Microsoft Defender 配置了进程排除项",
            f"被排除进程的文件活动不会进入实时扫描：{'；'.join(processes[:8])}",
            "核对进程排除项是否仍然必要；不要排除浏览器、脚本宿主或系统工具等可被滥用的进程。",
        )
    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high_count = sum(1 for f in findings if f["severity"] == "high")
    medium_count = sum(1 for f in findings if f["severity"] == "medium")
    low_count = sum(1 for f in findings if f["severity"] == "low")
    service_label = {0: "引导启动", 1: "系统启动", 2: "自动", 3: "手动", 4: "已禁用"}.get(
        service_start, "未知")
    return {
        "ok": True,
        "defender_present": defender_present,
        "service_start": service_start,
        "service_start_label": service_label,
        "status": "warn" if (high_count or medium_count) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "exclusions": {"paths": paths, "extensions": extensions, "processes": processes},
        "exclusion_count": len(paths) + len(extensions) + len(processes),
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 Microsoft Defender 注册表配置与排除项，不修改策略、"
                 "不调用 Defender 接口、不联网；发现项为配置风险线索，请结合是否使用第三方杀毒软件判断。"),
    }


def analyze_defender_config(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a collected Defender snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return {"ok": False, "error": "Defender 配置快照格式无效", "findings": [],
                "finding_count": 0, "high_count": 0, "medium_count": 0, "low_count": 0,
                "warnings": []}
    try:
        rust_result = rust_core.tool_analyze("defender_audit", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退 Python 同语义实现
        rust_result = None
    return _analyze_python(snapshot)


def _read_named_values(winreg: Any, root: Any, subkey: str, names: tuple[str, ...],
                       access: int, warnings: list[str], label: str) -> tuple[bool, dict[str, Any]]:
    values: dict[str, Any] = {name: None for name in names}
    try:
        with winreg.OpenKey(root, subkey, 0, access) as handle:
            for name in names:
                try:
                    value, _kind = winreg.QueryValueEx(handle, name)
                    values[name] = value
                except OSError:
                    continue
    except FileNotFoundError:
        return False, values
    except OSError as exc:
        warnings.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
        return False, values
    return True, values


def _read_exclusions(winreg: Any, root: Any, subkey: str, access: int,
                     warnings: list[str], label: str) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {"paths": [], "extensions": [], "processes": []}
    kind_map = (("paths", "Paths"), ("extensions", "Extensions"), ("processes", "Processes"))
    for kind, child in kind_map:
        try:
            with winreg.OpenKey(root, subkey + "\\" + child, 0, access) as handle:
                index = 0
                while len(result[kind]) < _MAX_EXCLUSIONS_PER_KIND:
                    try:
                        value_name, _value, _kind = winreg.EnumValue(handle, index)
                    except OSError:
                        break
                    index += 1
                    text = _clean_text(value_name, 400)
                    if text and text not in result[kind]:
                        result[kind].append(text)
        except FileNotFoundError:
            continue
        except OSError as exc:
            warnings.append(f"读取{label}\\{child}失败：{type(exc).__name__}: {exc}")
    return result


def _collect_defender_config() -> dict[str, Any]:
    """Read Defender configuration (read-only). Returns an analysis snapshot."""
    if os.name != "nt":
        return {"ok": False, "error": "Microsoft Defender 体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    defender_present, values = _read_named_values(
        winreg, hklm, _WD_ROOT, _BASE_NAMES, access, warnings, "Defender 主配置")
    rt_present, real_time = _read_named_values(
        winreg, hklm, _WD_ROOT + r"\Real-Time Protection", _RT_NAMES, access, warnings,
        "Defender 实时保护配置")
    policy_present, policy = _read_named_values(
        winreg, hklm, _WD_POLICY, _BASE_NAMES, access, warnings, "Defender 策略配置")
    policy_rt_present, policy_real_time = _read_named_values(
        winreg, hklm, _WD_POLICY + r"\Real-Time Protection", _RT_NAMES, access, warnings,
        "Defender 策略实时保护配置")
    exclusions = _read_exclusions(
        winreg, hklm, _WD_ROOT + r"\Exclusions", access, warnings, "Defender 排除项")
    policy_exclusions = _read_exclusions(
        winreg, hklm, _WD_POLICY + r"\Exclusions", access, warnings, "Defender 策略排除项")
    service_start: Any = None
    try:
        with winreg.OpenKey(hklm, r"SYSTEM\CurrentControlSet\Services\WinDefend", 0, access) as handle:
            try:
                service_start, _kind = winreg.QueryValueEx(handle, "Start")
            except OSError:
                service_start = None
    except OSError:
        service_start = None
    return {
        "ok": True,
        # 主键缺失时，策略键 / 策略实时保护键 / 策略排除项仍可能存在（例如第三方杀毒产品接管或仅下发策略）；
        # 任一处存在都应如实标记 Defender 配置存在，避免误报“未安装/不存在”。
        "defender_present": bool(
            defender_present or rt_present or policy_present or policy_rt_present
            or any(policy_exclusions.values())
        ),
        "service_start": service_start,
        "values": values,
        "real_time": real_time,
        "policy": policy,
        "policy_real_time": policy_real_time,
        "exclusions": exclusions,
        "policy_exclusions": policy_exclusions,
        "warnings": warnings,
    }


def scan_defender_audit(*, collector: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Read-only Microsoft Defender configuration and exclusion audit."""
    try:
        snapshot = collector() if collector is not None else _collect_defender_config()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"Microsoft Defender 配置采集失败：{type(exc).__name__}: {exc}",
                "findings": [], "finding_count": 0, "high_count": 0,
                "medium_count": 0, "low_count": 0, "warnings": []}
    if not isinstance(snapshot, dict):
        return {"ok": False, "error": "Microsoft Defender 配置快照格式无效", "findings": [],
                "finding_count": 0, "high_count": 0, "medium_count": 0, "low_count": 0,
                "warnings": []}
    if snapshot.get("ok") is not False:
        snapshot = dict(snapshot)
        snapshot["generated_at"] = time.time()
    return analyze_defender_config(snapshot)
