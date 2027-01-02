"""自动播放与自动运行策略体检（原创只读小工具）。

只读读取用户/机器策略中的 NoAutorun、NoDriveTypeAutoRun、现代 Explorer
策略 NoAutoplayfornonVolume 以及 AutoPlayHandlers 的 DisableAutoplay；识别
显式开启自动运行、未禁用可移动介质自动运行等配置问题。未配置加固策略只做
低关注提示，不直接告警；不修改策略、不挂载或扫描可移动介质、不联网。

Rust 负责分析/判定，Python 保留同语义回退；``snapshot`` 与 ``collector``
可注入，便于离线测试。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}
_LAYERS = (
    ("user_policy", "HKCU 策略",
     (("no_drive_type_autorun", "NoDriveTypeAutoRun"),
      ("no_autorun", "NoAutorun"))),
    ("machine_policy", "HKLM 策略",
     (("no_drive_type_autorun", "NoDriveTypeAutoRun"),
      ("no_autorun", "NoAutorun"))),
    ("modern_policy", "HKLM Explorer 策略",
     (("no_autoplay_for_non_volume", "NoAutoplayfornonVolume"),)),
    ("user_handlers", "HKCU 自动播放处理程序",
     (("disable_autoplay", "DisableAutoplay"),)),
    ("machine_handlers", "HKLM 自动播放处理程序",
     (("disable_autoplay", "DisableAutoplay"),)),
)
_COLLECT_LAYERS = (
    ("user_policy", "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
     (("no_drive_type_autorun", "NoDriveTypeAutoRun"),
      ("no_autorun", "NoAutorun")), "HKCU 策略"),
    ("machine_policy", "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
     (("no_drive_type_autorun", "NoDriveTypeAutoRun"),
      ("no_autorun", "NoAutorun")), "HKLM 策略"),
    ("modern_policy", "HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Explorer",
     (("no_autoplay_for_non_volume", "NoAutoplayfornonVolume"),),
     "HKLM Explorer 策略"),
    ("user_handlers", "HKCU",
     r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers",
     (("disable_autoplay", "DisableAutoplay"),), "HKCU 自动播放处理程序"),
    ("machine_handlers", "HKLM",
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers",
     (("disable_autoplay", "DisableAutoplay"),), "HKLM 自动播放处理程序"),
)
_NOTE = (
    "只读体检：读取 HKCU/HKLM 策略中的 NoAutorun、NoDriveTypeAutoRun、"
    "NoAutoplayfornonVolume 与 AutoPlayHandlers 的 DisableAutoplay 配置；"
    "不修改策略、不挂载或扫描可移动介质、不联网。"
)
_NOT_CONFIGURED_TITLE = "未检测到关闭自动播放/自动运行的策略"
_NOT_CONFIGURED_DETAIL = (
    "当前未发现 NoAutorun=1、NoDriveTypeAutoRun 可移动介质位（0x04）、"
    "NoAutoplayfornonVolume=1 或 DisableAutoplay=1 的显式加固配置。"
)
_NOT_CONFIGURED_ADVICE = (
    "如无特殊介质业务需求，建议通过组策略关闭自动播放，并对可移动介质禁用自动运行"
    "（NoDriveTypeAutoRun 至少包含 0x04，常见加固值为 0x95）。"
)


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
        "no_drive_type_autorun": None, "no_autorun": None,
        "no_autoplay_for_non_volume": None, "disable_autoplay": None,
        "autorun_removable_disabled": False, "autoplay_policy_disabled": False,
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


def _invalid_value(findings: list[dict[str, Any]], label: str, field_label: str,
                   raw: Any, expected: str) -> None:
    _add(findings, "low", "autorun_policy_invalid_value",
         "自动播放/自动运行策略值异常",
         f"{label} {field_label}={_clean_text(raw, 80)} 无法识别为{expected}。",
         "检查对应策略键值类型与取值（布尔策略应为 0 或 1，"
         "NoDriveTypeAutoRun 应为非负整数位掩码）。")


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(
            _clean_text(snapshot.get("error"), 400) or "自动播放策略体检快照读取失败",
            warnings, now)
    findings: list[dict[str, Any]] = []
    effective: dict[str, int | None] = {
        "no_drive_type_autorun": None,
        "no_autorun": None,
        "no_autoplay_for_non_volume": None,
        "disable_autoplay": None,
    }
    no_autorun_one = False
    ndta_removable_disabled = False
    nonvolume_disabled = False
    handler_disabled = False

    for layer_key, layer_label, fields in _LAYERS:
        layer = snapshot.get(layer_key)
        if not isinstance(layer, dict):
            continue
        for field_key, field_label in fields:
            raw = layer.get(field_key)
            if raw is None:
                continue
            parsed = _to_int(raw)
            if field_key == "no_drive_type_autorun":
                if parsed is None or parsed < 0:
                    _invalid_value(findings, layer_label, field_label, raw, "非负整数")
                    continue
                if effective[field_key] is None:
                    effective[field_key] = parsed
                if parsed & 0x04:
                    ndta_removable_disabled = True
                else:
                    _add(findings, "medium", "autorun_removable_enabled",
                         "自动运行策略未禁用可移动介质",
                         f"{layer_label} NoDriveTypeAutoRun={parsed}（0x{parsed:x}）"
                         "未设置 0x04 可移动介质位。",
                         "在对应策略中将 NoDriveTypeAutoRun 设为包含 0x04 的位掩码"
                         "（常见加固值 0x95），禁用可移动介质自动运行。")
            elif field_key == "no_autorun":
                if parsed not in (0, 1):
                    _invalid_value(findings, layer_label, field_label, raw, "0/1")
                    continue
                if effective[field_key] is None:
                    effective[field_key] = parsed
                if parsed == 0:
                    _add(findings, "medium", "autorun_explicitly_enabled",
                         "策略显式启用自动运行",
                         f"{layer_label} NoAutorun=0 显式启用自动运行。",
                         "将 NoAutorun 设为 1（禁用自动运行），并检查该策略写入来源。")
                else:
                    no_autorun_one = True
            elif field_key == "no_autoplay_for_non_volume":
                if parsed not in (0, 1):
                    _invalid_value(findings, layer_label, field_label, raw, "0/1")
                    continue
                if effective[field_key] is None:
                    effective[field_key] = parsed
                if parsed == 1:
                    nonvolume_disabled = True
                else:
                    _add(findings, "medium", "autoplay_nonvolume_enabled",
                         "非卷设备自动播放未被策略禁用",
                         f"{layer_label} NoAutoplayfornonVolume=0 未禁用非卷设备自动播放。",
                         "将 NoAutoplayfornonVolume 设为 1，关闭非卷设备自动播放。")
            elif field_key == "disable_autoplay":
                if parsed not in (0, 1):
                    _invalid_value(findings, layer_label, field_label, raw, "0/1")
                    continue
                if effective[field_key] is None:
                    effective[field_key] = parsed
                if parsed == 1:
                    handler_disabled = True
                else:
                    _add(findings, "low", "autoplay_handler_not_disabled",
                         "自动播放处理程序未禁用",
                         f"{layer_label} DisableAutoplay=0 未禁用自动播放处理程序。",
                         "如无自动播放业务需求，将 DisableAutoplay 设为 1。")

    removable_disabled = no_autorun_one or ndta_removable_disabled
    autoplay_disabled = removable_disabled or nonvolume_disabled or handler_disabled
    if not autoplay_disabled:
        _add(findings, "low", "autoplay_not_configured",
             _NOT_CONFIGURED_TITLE, _NOT_CONFIGURED_DETAIL, _NOT_CONFIGURED_ADVICE)

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        **effective,
        "autorun_removable_disabled": removable_disabled,
        "autoplay_policy_disabled": autoplay_disabled,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": _NOTE,
    }


def analyze_autorun_policy(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze an AutoPlay/AutoRun policy snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("自动播放策略体检快照格式无效", [])
    try:
        result = rust_core.tool_analyze("autorun_policy_audit", snapshot)
        if isinstance(result, dict):
            return result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _read_layer(winreg: Any, root: Any, path: str,
                fields: tuple[tuple[str, str], ...],
                access: int, warnings: list[str], label: str) -> dict[str, Any]:
    layer: dict[str, Any] = {field: None for field, _ in fields}
    try:
        with winreg.OpenKey(root, path, 0, access) as handle:
            for field, name in fields:
                try:
                    value, _kind = winreg.QueryValueEx(handle, name)
                    layer[field] = value
                except FileNotFoundError:
                    layer[field] = None
    except FileNotFoundError:
        pass
    except OSError as exc:
        warnings.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
    return layer


def _collect_autorun_policy() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "自动播放策略体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hkcu = winreg.HKEY_CURRENT_USER
    hklm = winreg.HKEY_LOCAL_MACHINE
    out: dict[str, Any] = {"ok": True, "warnings": warnings, "generated_at": time.time()}
    for key, hive, path, fields, label in _COLLECT_LAYERS:
        root = hkcu if hive == "HKCU" else hklm
        out[key] = _read_layer(winreg, root, path, fields, access, warnings, label)
    return out


def scan_autorun_policy(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_autorun_policy
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"自动播放策略体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("自动播放策略体检快照格式无效", [])
    try:
        return analyze_autorun_policy(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"自动播放策略体检分析失败：{type(exc).__name__}: {exc}", [])
