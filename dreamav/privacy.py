"""Windows 隐私设备/个人数据权限的只读审计。

边界：
- 只读取 HKCU（以及少量 HKLM 全局值）的 CapabilityAccessManager\\ConsentStore；
  不调用 SetValue/DeleteKey，不改系统隐私设置，不阻止摄像头/麦克风/定位。
- 实际设备访问还受驱动、应用自身权限、系统策略、硬件开关与 UWP 生命周期影响，
  因此这里给出的是“用户同意存储快照/风险线索”，不是强制拦截，也不是实时监控。
- 仅返回本地内存结果，不把应用路径或使用时间写入审计日志/网络。
- LastUsedTimeStart/Stop 是 Windows 维护的时间戳提示；Stop 为 0 只表示“可能仍在使用/
  上次未观察到停止”，不能证明当前确实正在采集。无时间戳只表示没有记录。
"""

from __future__ import annotations

import os
import time
from typing import Any

__all__ = [
    "CAPABILITIES",
    "PRIVACY_SETTINGS_URI",
    "normalize_permission",
    "filetime_to_unix",
    "decode_desktop_key",
    "load_consent_store",
    "build_privacy_report",
    "audit_privacy",
    "open_windows_privacy_settings",
]

_FILETIME_UNIX_EPOCH = 116444736000000000
_MAX_SUBKEYS = 2048
_MAX_STRING = 512

CAPABILITIES: tuple[dict[str, str], ...] = (
    {"id": "webcam", "label": "摄像头", "sensitive": True},
    {"id": "microphone", "label": "麦克风", "sensitive": True},
    {"id": "location", "label": "位置", "sensitive": True},
    {"id": "bluetoothSync", "label": "蓝牙同步", "sensitive": False},
    {"id": "contacts", "label": "联系人", "sensitive": False},
    {"id": "appointments", "label": "日历", "sensitive": False},
    {"id": "email", "label": "电子邮件", "sensitive": False},
    {"id": "phoneCall", "label": "通话", "sensitive": False},
    {"id": "userNotificationListener", "label": "通知访问", "sensitive": True},
    {"id": "activity", "label": "活动历史", "sensitive": False},
    {"id": "radios", "label": "无线电控制", "sensitive": False},
    {"id": "broadFileSystemAccess", "label": "广泛文件系统访问", "sensitive": True},
)

_CAPABILITY_LABELS = {item["id"]: item["label"] for item in CAPABILITIES}
_CAPABILITY_SENSITIVE = {item["id"]: item["sensitive"] for item in CAPABILITIES}
PRIVACY_SETTINGS_URI = "ms-settings:privacy"


def normalize_permission(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    mapping = {"allow": "Allow", "deny": "Deny", "prompt": "Prompt"}
    return mapping.get(text.lower(), "Unknown")


def decode_desktop_key(key_name: str) -> str:
    raw = str(key_name or "").replace("\x00", "")
    # ConsentStore 把反斜杠路径分隔符编码为 '#'，例如 C:#Program Files#App#a.exe。
    return raw.replace("#", "\\")[:_MAX_STRING]


def _safe_str(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.replace("\x00", "").strip()
    return text[:_MAX_STRING] if text else None


def filetime_to_unix(value: Any, *, now: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return 0.0
    seconds = (value - _FILETIME_UNIX_EPOCH) / 10_000_000.0
    if seconds <= 0:
        return 0.0
    ceiling = (now if now is not None else time.time()) + 86400 * 366
    if seconds > ceiling:
        return 0.0
    return round(seconds, 3)


def _read_app_rows(parent: Any, winreg: Any, limit: int) -> tuple[list[dict[str, Any]], bool, list[str]]:
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    truncated = False
    index = 0
    while True:
        try:
            name = winreg.EnumKey(parent, index)
        except OSError:
            break
        index += 1
        if index > _MAX_SUBKEYS:
            truncated = True
            break
        if len(rows) >= limit:
            truncated = True
            break
        row: dict[str, Any] = {"name": name}
        try:
            with winreg.OpenKey(parent, name, 0, winreg.KEY_READ) as child:
                for source, dest in (("Value", "value"), ("LastUsedTimeStart", "start"),
                                     ("LastUsedTimeStop", "stop")):
                    try:
                        raw, _kind = winreg.QueryValueEx(child, source)
                        row[dest] = _safe_str(raw) if dest == "value" else raw
                    except OSError:
                        row[dest] = None
        except OSError as exc:
            row["value"] = row["start"] = row["stop"] = None
            if len(errors) < 8:
                errors.append(f"{_safe_str(name) or '子项'} 读取失败：{type(exc).__name__}")
        rows.append(row)
    return rows, truncated, errors


def load_consent_store(max_apps: int = 300) -> dict[str, Any]:
    """只读枚举 ConsentStore；返回原始快照，不写注册表。"""
    limit = max(1, min(int(max_apps), 1000))
    if os.name != "nt":
        return {"platform": os.name, "supported": False, "capabilities": {},
                "error": "Windows CapabilityAccessManager 只读审计仅在 Windows 上可用"}
    try:
        import winreg
    except ImportError:
        return {"platform": os.name, "supported": False, "capabilities": {},
                "error": "当前 Python 缺少 winreg，无法读取 Windows 同意存储"}
    base = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
    machine_base = base
    capabilities: dict[str, Any] = {}
    for item in CAPABILITIES:
        cap = item["id"]
        data: dict[str, Any] = {
            "user_root": None, "user_nonpackaged": None,
            "machine_root": None, "machine_nonpackaged": None,
            "packaged": [], "desktop": [], "truncated": False, "errors": [],
        }
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base + "\\" + cap, 0, winreg.KEY_READ) as root_key:
                data["user_root"] = _safe_str(_query(winreg, root_key, "Value"))
                for name in ("NonPackaged",):
                    try:
                        with winreg.OpenKey(root_key, name, 0, winreg.KEY_READ) as sub:
                            data["user_nonpackaged"] = _safe_str(_query(winreg, sub, "Value"))
                            rows, truncated, errors = _read_app_rows(sub, winreg, limit)
                            data["desktop"] = rows
                            data["truncated"] = data["truncated"] or truncated
                            data["errors"].extend(errors)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        data["errors"].append(f"NonPackaged 读取失败：{type(exc).__name__}")
                # 打包应用子键（除 NonPackaged 外）。
                index = 0
                packaged_rows: list[dict[str, Any]] = []
                while True:
                    try:
                        name = winreg.EnumKey(root_key, index)
                    except OSError:
                        break
                    index += 1
                    if index > _MAX_SUBKEYS:
                        data["truncated"] = True
                        break
                    if name == "NonPackaged":
                        continue
                    if len(packaged_rows) >= limit:
                        data["truncated"] = True
                        break
                    row: dict[str, Any] = {"name": name}
                    try:
                        with winreg.OpenKey(root_key, name, 0, winreg.KEY_READ) as child:
                            for source, dest in (("Value", "value"), ("LastUsedTimeStart", "start"),
                                                 ("LastUsedTimeStop", "stop")):
                                try:
                                    raw, _kind = winreg.QueryValueEx(child, source)
                                    row[dest] = _safe_str(raw) if dest == "value" else raw
                                except OSError:
                                    row[dest] = None
                    except OSError as exc:
                        row["value"] = row["start"] = row["stop"] = None
                        if len(data["errors"]) < 8:
                            data["errors"].append(f"应用子项读取失败：{type(exc).__name__}")
                    packaged_rows.append(row)
                data["packaged"] = packaged_rows
        except FileNotFoundError:
            pass
        except OSError as exc:
            data["errors"].append(f"能力键读取失败：{type(exc).__name__}")
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, machine_base + "\\" + cap, 0, winreg.KEY_READ) as mkey:
                data["machine_root"] = _safe_str(_query(winreg, mkey, "Value"))
                try:
                    with winreg.OpenKey(mkey, "NonPackaged", 0, winreg.KEY_READ) as msub:
                        data["machine_nonpackaged"] = _safe_str(_query(winreg, msub, "Value"))
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    if len(data["errors"]) < 8:
                        data["errors"].append(f"HKLM NonPackaged 读取失败：{type(exc).__name__}")
        except FileNotFoundError:
            pass
        except OSError as exc:
            if len(data["errors"]) < 8:
                data["errors"].append(f"HKLM 能力键读取失败：{type(exc).__name__}")
        capabilities[cap] = data
    return {"platform": "windows", "supported": True, "capabilities": capabilities, "error": ""}


def _query(winreg: Any, key: Any, name: str) -> Any:
    try:
        value, _kind = winreg.QueryValueEx(key, name)
        return value
    except OSError:
        return None


def _permission(value: Any) -> str | None:
    raw = _safe_str(value)
    return normalize_permission(raw) if raw is not None else None


def build_privacy_report(raw: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
    """把原始 ConsentStore 快照转成可展示报告；纯函数，便于用伪造快照测试。"""
    moment = time.time() if now is None else float(now)
    raw_dict = raw if isinstance(raw, dict) else {}
    supported = bool(raw_dict.get("supported"))
    if not supported:
        return {"ok": True, "supported": False, "read_only": True, "platform": str(raw_dict.get("platform") or ""),
                "generated_at": moment, "capabilities": [], "observations": [],
                "note": str(raw_dict.get("error") or "仅支持 Windows"), "summary": {
                    "capabilities": 0, "apps": 0, "allowed_apps": 0, "denied_apps": 0,
                    "prompt_apps": 0, "unknown_apps": 0, "recent_allowed": 0,
                }}
    raw_caps = raw_dict.get("capabilities") if isinstance(raw_dict.get("capabilities"), dict) else {}
    output_caps: list[dict[str, Any]] = []
    observations: list[dict[str, str]] = []
    totals = {"apps": 0, "allowed": 0, "denied": 0, "prompt": 0, "unknown": 0, "recent_allowed": 0}
    for meta in CAPABILITIES:
        cap = meta["id"]
        source = raw_caps.get(cap) if isinstance(raw_caps.get(cap), dict) else {}
        user_root = _permission(source.get("user_root"))
        user_nonpackaged = _permission(source.get("user_nonpackaged"))
        machine_root = _permission(source.get("machine_root"))
        machine_nonpackaged = _permission(source.get("machine_nonpackaged"))
        apps: list[dict[str, Any]] = []
        counts = {"Allow": 0, "Deny": 0, "Prompt": 0, "Unknown": 0}
        for kind_key, kind in (("packaged", "packaged"), ("desktop", "desktop")):
            rows = source.get(kind_key) if isinstance(source.get(kind_key), list) else []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                raw_name = str(row.get("name") or "")
                if not raw_name:
                    continue
                explicit = _permission(row.get("value"))
                if explicit is not None:
                    effective = explicit
                elif kind == "desktop":
                    effective = user_nonpackaged or user_root or machine_nonpackaged or machine_root or "Unknown"
                else:
                    effective = user_root or machine_root or "Unknown"
                start = filetime_to_unix(row.get("start"), now=moment)
                stop = filetime_to_unix(row.get("stop"), now=moment)
                recent = bool(effective == "Allow" and start and moment - start <= 30 * 86400)
                in_use_hint = bool(start and not stop)
                display = decode_desktop_key(raw_name) if kind == "desktop" else _safe_str(raw_name) or ""
                item = {
                    "name": display[:300], "kind": kind, "explicit": explicit,
                    "effective": effective, "last_used": start, "last_stopped": stop,
                    "recent_30d": recent, "in_use_hint": in_use_hint,
                }
                if effective in counts:
                    counts[effective] += 1
                else:
                    counts["Unknown"] += 1
                apps.append(item)
        apps.sort(key=lambda app: (-float(app["last_used"] or 0), app["name"].lower()))
        allowed_apps = [app for app in apps if app["effective"] == "Allow"]
        recent_allowed = [app for app in allowed_apps if app["recent_30d"]]
        desktop_default = user_nonpackaged or user_root or "Unknown"
        total_cap = len(apps)
        totals["apps"] += total_cap
        totals["allowed"] += counts["Allow"]
        totals["denied"] += counts["Deny"]
        totals["prompt"] += counts["Prompt"]
        totals["unknown"] += counts["Unknown"]
        totals["recent_allowed"] += len(recent_allowed)
        if meta["sensitive"] and desktop_default == "Allow":
            observations.append({
                "capability": cap,
                "level": "notice",
                "code": "desktop_default_allow",
                "message": f"{meta['label']}：桌面应用默认允许请求访问；具体应用仍可能有单独设置，请结合实际需要检查。",
            })
        if meta["sensitive"] and recent_allowed:
            observations.append({
                "capability": cap,
                "level": "info",
                "code": "recent_allowed_apps",
                "message": f"{meta['label']}：近 30 天有 {len(recent_allowed)} 个允许的应用留下使用时间戳记录，可展开核对是否需要。",
            })
        output_caps.append({
            "id": cap, "label": meta["label"], "sensitive": meta["sensitive"],
            "user_root": user_root, "user_nonpackaged": user_nonpackaged,
            "machine_root": machine_root, "machine_nonpackaged": machine_nonpackaged,
            "desktop_default": desktop_default, "counts": counts,
            "apps": apps, "recent_allowed": len(recent_allowed),
            "truncated": bool(source.get("truncated")),
            "errors": list(source.get("errors") or [])[:8],
        })
    summary = {
        "capabilities": len(output_caps),
        "apps": totals["apps"], "allowed_apps": totals["allowed"], "denied_apps": totals["denied"],
        "prompt_apps": totals["prompt"], "unknown_apps": totals["unknown"],
        "recent_allowed": totals["recent_allowed"],
    }
    return {
        "ok": True, "supported": True, "read_only": True, "platform": "windows",
        "generated_at": moment, "capabilities": output_caps, "summary": summary,
        "observations": observations,
        "note": "只读快照：来自当前用户 Windows ConsentStore；不修改系统权限、不阻止设备、不记录历史。"
                "“允许/提示/拒绝”为注册表同意提示线索，实际访问还受应用权限、系统策略与硬件开关影响；"
                "时间戳不能证明当前正在采集。",
    }


def audit_privacy(*, now: float | None = None, max_apps: int = 300) -> dict[str, Any]:
    """公开入口：读取并分析本地 ConsentStore；不产生文件或网络请求。"""
    return build_privacy_report(load_consent_store(max_apps=max_apps), now=now)


def open_windows_privacy_settings() -> dict[str, Any]:
    """显式请求打开 Windows 隐私设置主页；不在本函数内修改任何权限。"""
    if os.name != "nt":
        return {"ok": False, "error": "打开 Windows 隐私设置仅在 Windows 上可用"}
    try:
        os.startfile(PRIVACY_SETTINGS_URI)  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"无法打开 Windows 隐私设置：{type(exc).__name__}"}
    return {"ok": True, "uri": PRIVACY_SETTINGS_URI,
            "note": "已请求打开 Windows 隐私设置主页；具体权限仍需你在系统界面中核对并修改。"}
