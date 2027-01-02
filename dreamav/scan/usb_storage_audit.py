"""USB 存储设备与写保护策略体检（原创只读小工具）。

只读枚举注册表 ``HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR`` 中曾经接入
过的 USB 大容量存储设备历史记录，并读取可移动存储策略（写保护/拒绝读写等）；
帮助用户核对陌生 U 盘/移动硬盘接入痕迹，以及是否配置了 USB 写保护策略。

本模块**只读**：不访问磁盘扇区、不读取 U 盘文件、不区分设备当前是否仍插入
（只反映注册表历史记录）、不修改注册表/组策略、不弹出设备；``snapshot`` 与
``collector`` 可注入，便于离线测试。未配置写保护策略属于 Windows 默认状态，
仅作为信息展示，不作为风险告警。
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable
from typing import Any

from .. import rust_core

_SEVERITY_RANK = {"medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"medium": "需关注", "low": "提示", "info": "信息"}
_MAX_TEXT = 200
_MAX_CLASSES = 200
_MAX_INSTANCES_PER_CLASS = 50
_MAX_DEVICES = 500
_KNOWN_STORAGE_SERVICES = {
    "disk", "cdrom", "floppy", "usbstor", "usbccgp", "usbhub", "storport",
    "ehstorclass", "wudfrd", "partmgr", "volume",
}
_CLASS_RE = re.compile(r"(?i)^(?P<kind>[^&]+)&Ven_(?P<vendor>[^&]+)&Prod_(?P<product>[^&]+)(?:&Rev_(?P<rev>[^&]+))?")
_POLICY_NAMES = ("Deny_All", "Deny_Read", "Deny_Write", "Deny_Execute")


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


def _parse_class_key(class_key: str) -> dict[str, str]:
    text = _clean_text(class_key, 240)
    match = _CLASS_RE.match(text)
    if not match:
        return {"class_key": text, "device_kind": "", "vendor": "", "product": "", "revision": ""}
    return {
        "class_key": text,
        "device_kind": _clean_text(match.group("kind")),
        "vendor": _clean_text(match.group("vendor")),
        "product": _clean_text(match.group("product")),
        "revision": _clean_text(match.group("rev") or ""),
    }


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
        return {"ok": False, "error": "USB 存储设备与写保护策略体检仅支持 Windows"}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg 注册表模块"}
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    warnings: list[str] = []
    devices: list[dict[str, Any]] = []
    truncated = False
    device_limit_reached = False

    usbstor_subkey = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
    usbstor_present = False
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, usbstor_subkey, 0, access) as root:
            usbstor_present = True
            class_index = 0
            while class_index < _MAX_CLASSES:
                try:
                    class_key = winreg.EnumKey(root, class_index)
                except OSError:
                    break
                class_index += 1
                parsed = _parse_class_key(class_key)
                try:
                    with winreg.OpenKey(root, class_key, 0, access) as class_handle:
                        inst_index = 0
                        while inst_index < _MAX_INSTANCES_PER_CLASS:
                            try:
                                serial = winreg.EnumKey(class_handle, inst_index)
                            except OSError:
                                break
                            inst_index += 1
                            if len(devices) >= _MAX_DEVICES:
                                truncated = True
                                device_limit_reached = True
                                break
                            row = dict(parsed)
                            row.update({
                                "serial": _clean_text(serial, 160),
                                "friendly_name": "",
                                "device_desc": "",
                                "manufacturer": "",
                                "service": "",
                            })
                            try:
                                with winreg.OpenKey(class_handle, serial, 0, access) as inst_handle:
                                    for name, field in (("FriendlyName", "friendly_name"),
                                                        ("DeviceDesc", "device_desc"),
                                                        ("Mfg", "manufacturer"),
                                                        ("Service", "service")):
                                        try:
                                            val, _kind = winreg.QueryValueEx(inst_handle, name)
                                            row[field] = _clean_text(val, 200)
                                        except OSError:
                                            pass
                            except OSError:
                                pass
                            row["label"] = (row["friendly_name"] or row["product"]
                                            or row["device_desc"] or row["class_key"])
                            devices.append(row)
                        if device_limit_reached:
                            break
                        if inst_index >= _MAX_INSTANCES_PER_CLASS:
                            # 已枚举到单类上限：确认是否还存在下一条实例，避免虚报截断。
                            try:
                                winreg.EnumKey(class_handle, inst_index)
                                truncated = True
                            except OSError:
                                pass
                except OSError:
                    continue
            if class_index >= _MAX_CLASSES:
                # 已枚举到设备类上限：确认是否还存在下一个设备类。
                try:
                    winreg.EnumKey(root, class_index)
                    truncated = True
                except OSError:
                    pass
    except FileNotFoundError:
        usbstor_present = False
    except OSError as exc:
        warnings.append(f"读取 USBSTOR 设备历史失败：{type(exc).__name__}: {exc}")

    wp_exists, wp_values, wp_error = _read_values(
        winreg, winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies",
        ("WriteProtect",), access)
    if wp_error:
        warnings.append(f"读取 StorageDevicePolicies 失败：{wp_error}")
    pol_exists, pol_values, pol_error = _read_values(
        winreg, winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices",
        _POLICY_NAMES, access)
    if pol_error:
        warnings.append(f"读取 RemovableStorageDevices 策略失败：{pol_error}")
    exp_exists, exp_values, exp_error = _read_values(
        winreg, winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        ("NoDriveTypeAutoRun", "NoAutorun"), access)
    if exp_error:
        warnings.append(f"读取自动播放策略失败：{exp_error}")

    if not usbstor_present and not wp_exists and not pol_exists and not exp_exists and warnings:
        return {"ok": False, "error": "；".join(warnings)}

    return {
        "ok": True,
        "usbstor_present": bool(usbstor_present),
        "devices": devices,
        "truncated": bool(truncated),
        "write_protect_present": bool(wp_exists and wp_values.get("WriteProtect") is not None),
        "write_protect": wp_values.get("WriteProtect"),
        "removable_policies": {name: pol_values.get(name) for name in _POLICY_NAMES},
        "removable_policies_present": bool(pol_exists),
        "nodrive_type_autorun": exp_values.get("NoDriveTypeAutoRun") if exp_exists else None,
        "no_autorun": exp_values.get("NoAutorun") if exp_exists else None,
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
        "devices": [],
        "device_count": 0,
        "class_count": 0,
        "truncated": False,
        "write_protect": None,
        "write_protect_label": "未知",
        "removable_policies": {},
        "removable_policy_label": "未知",
        "nodrive_type_autorun": None,
        "no_autorun": None,
        "findings": [],
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
        "finding_count": 0,
        "warnings": [],
        "note": "",
    }


def analyze_usb_storage(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze injected/collected USB storage snapshot; never reads device contents."""
    if isinstance(snapshot, dict):
        rust_result = rust_core.tool_analyze("usb_storage", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    result = _base_result()
    if not isinstance(snapshot, dict):
        result["error"] = "USB 存储策略快照格式无效"
        return result
    if snapshot.get("ok") is False:
        result["error"] = _clean_text(snapshot.get("error"), 400) or "无法读取 USB 存储策略配置"
        return result

    findings: list[dict[str, Any]] = []
    warnings = [_clean_text(item, 300) for item in (snapshot.get("warnings") or [])
                if _clean_text(item, 300)]
    raw_devices = snapshot.get("devices") if isinstance(snapshot.get("devices"), list) else []
    devices: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    class_keys: set[str] = set()
    invalid_service_rows: list[str] = []
    for raw in raw_devices:
        if not isinstance(raw, dict):
            continue
        class_key = _clean_text(raw.get("class_key"), 240)
        serial = _clean_text(raw.get("serial"), 160)
        key = (class_key.casefold(), serial.casefold())
        if key in seen:
            continue
        seen.add(key)
        parsed = _parse_class_key(class_key)
        row = {
            "class_key": class_key,
            "device_kind": _clean_text(raw.get("device_kind")) or parsed["device_kind"],
            "vendor": _clean_text(raw.get("vendor")) or parsed["vendor"],
            "product": _clean_text(raw.get("product")) or parsed["product"],
            "revision": _clean_text(raw.get("revision")) or parsed["revision"],
            "serial": serial,
            "friendly_name": _clean_text(raw.get("friendly_name")),
            "device_desc": _clean_text(raw.get("device_desc")),
            "manufacturer": _clean_text(raw.get("manufacturer")),
            "service": _clean_text(raw.get("service"), 80),
        }
        row["label"] = (row["friendly_name"] or row["product"]
                        or row["device_desc"] or row["class_key"] or "USB 存储设备")
        service = row["service"].casefold()
        if service and service not in _KNOWN_STORAGE_SERVICES:
            invalid_service_rows.append(f"{row['label']}（Service={row['service']}）")
        if class_key:
            class_keys.add(class_key.casefold())
        if len(devices) < 200:
            devices.append(row)

    write_protect_raw = snapshot.get("write_protect")
    write_protect = _int_value(write_protect_raw)
    wp_present = bool(snapshot.get("write_protect_present", write_protect_raw is not None))
    if not wp_present:
        write_protect = None
        wp_label = "未配置（系统默认允许读写）"
    elif write_protect == 1:
        wp_label = "已启用（禁止写入）"
    elif write_protect == 0:
        wp_label = "已关闭（允许写入）"
    else:
        wp_label = "值异常"

    policies_raw = snapshot.get("removable_policies")
    policies: dict[str, Any] = {}
    if isinstance(policies_raw, dict):
        for name in _POLICY_NAMES:
            raw_val = policies_raw.get(name)
            if raw_val is None:
                continue
            policies[name] = raw_val
    policy_labels: list[str] = []
    invalid_policy_names: list[str] = []
    for name in _POLICY_NAMES:
        if name not in policies:
            continue
        val = _int_value(policies[name])
        if val not in (0, 1):
            invalid_policy_names.append(f"{name}={_clean_text(policies[name], 40)}")
        elif val == 1:
            policy_labels.append({
                "Deny_All": "拒绝所有可移动存储",
                "Deny_Read": "拒绝读取",
                "Deny_Write": "拒绝写入",
                "Deny_Execute": "拒绝执行",
            }.get(name, name))
    if policy_labels:
        removable_policy_label = "；".join(policy_labels)
    elif policies:
        removable_policy_label = "已配置但未启用限制"
    else:
        removable_policy_label = "未配置"

    if wp_present and write_protect_raw is not None and write_protect not in (0, 1):
        _add_finding(
            findings, "low", "usb_write_protect_invalid",
            "USB 写保护策略值异常",
            f"StorageDevicePolicies\\WriteProtect 的值为 {_clean_text(write_protect_raw, 40)}，不是预期的 0 或 1。",
            "检查该注册表值是否被异常软件破坏；需要写保护时请设置为 1。",
        )
    if invalid_policy_names:
        _add_finding(
            findings, "low", "removable_policy_invalid",
            "可移动存储策略值异常",
            "以下策略值不是预期的 0 或 1：" + "、".join(invalid_policy_names[:5]),
            "通过组策略或注册表重新设置可移动存储访问策略。",
        )
    if invalid_service_rows:
        _add_finding(
            findings, "low", "usb_device_unexpected_service",
            "USB 存储设备使用了非预期的驱动服务名",
            "以下 USB 存储设备实例的 Service 值不在常见大容量存储服务列表中："
            + "；".join(invalid_service_rows[:5]),
            "如非特殊存储驱动/厂商工具，建议核对该设备来源与驱动签名。",
        )

    if devices:
        _add_finding(
            findings, "info", "usb_storage_history",
            f"发现 {len(seen)} 条历史 USB 存储设备记录",
            f"共 {len(class_keys)} 个设备类、{len(seen)} 条实例记录（仅枚举注册表历史，不代表当前已接入，也不读取设备内容）。",
            "如发现陌生设备，可结合设备接入时间与文件访问记录排查数据拷贝风险。",
        )
        if wp_label.startswith("未配置"):
            _add_finding(
                findings, "info", "usb_write_protect_not_configured",
                "USB 存储写保护策略未配置",
                "系统未配置 StorageDevicePolicies\\WriteProtect，默认允许对 USB 存储设备读写；这是 Windows 默认状态，不是入侵迹象。",
                "在需要防止数据被写入/拷贝的环境中，可通过组策略或 WriteProtect=1 启用 USB 写保护。",
            )
    if policies and policy_labels and len(seen):
        _add_finding(
            findings, "info", "removable_policy_with_history",
            "已配置可移动存储限制但存在历史接入记录",
            f"当前策略：{removable_policy_label}；注册表中仍保留 {len(seen)} 条历史设备记录（策略通常不会清除历史枚举项）。",
            "策略已限制访问；历史记录仅用于核对设备来源，不代表当前仍可访问。",
        )

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    findings.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["code"]))
    result.update({
        "ok": True,
        "status": "warn" if counts["medium"] or counts["high"] else "ok",
        "devices": devices,
        "device_count": len(seen),
        "class_count": len(class_keys),
        "truncated": bool(snapshot.get("truncated")) or len(seen) > len(devices),
        "write_protect": write_protect,
        "write_protect_label": wp_label,
        "removable_policies": policies,
        "removable_policy_label": removable_policy_label,
        "nodrive_type_autorun": snapshot.get("nodrive_type_autorun"),
        "no_autorun": snapshot.get("no_autorun"),
        "findings": findings,
        "marked_count": counts["high"] + counts["medium"] + counts["low"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "info_count": counts["info"],
        "finding_count": len(findings),
        "warnings": warnings,
        "note": "只读枚举 USBSTOR 注册表历史记录与可移动存储策略；不读取 U 盘内容、不区分当前是否插入、不修改注册表/组策略。",
    })
    return result


def scan_usb_storage(*, snapshot: dict[str, Any] | None = None,
                     collector: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Run read-only USB storage/policy audit."""
    if snapshot is None:
        try:
            snapshot = collector() if collector is not None else _collect_registry()
        except Exception as exc:  # noqa: BLE001
            result = _base_result()
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
    if not isinstance(snapshot, dict):
        result = _base_result()
        result["error"] = "USB 存储策略采集结果格式无效"
        return result
    return analyze_usb_storage(snapshot)


audit_usb_storage = scan_usb_storage
