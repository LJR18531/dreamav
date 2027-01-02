"""Windows Script Host 策略与脚本文件关联体检（原创只读小工具）。

只读读取 Windows Script Host 的 Enabled 本地/组策略配置，以及 .vbs/.vbe/
.js/.jse/.wsf/.wsh/.hta 的默认宿主关联命令；重点识别脚本文件关联被高风险
解释器或用户可写/远程路径接管的情况。默认编辑器等非 WSH 关联只做低关注提示，
不直接判定为风险；不修改注册表、不执行脚本、不联网。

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
_EXTENSIONS = (".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta")
_EXPECTED_HOSTS = {
    ".vbs": ("wscript.exe", "cscript.exe"),
    ".vbe": ("wscript.exe", "cscript.exe"),
    ".js": ("wscript.exe", "cscript.exe"),
    ".jse": ("wscript.exe", "cscript.exe"),
    ".wsf": ("wscript.exe", "cscript.exe"),
    ".wsh": ("wscript.exe", "cscript.exe"),
    ".hta": ("mshta.exe",),
}
_EXPECTED_LABEL = {
    ".vbs": "wscript.exe/cscript.exe",
    ".vbe": "wscript.exe/cscript.exe",
    ".js": "wscript.exe/cscript.exe",
    ".jse": "wscript.exe/cscript.exe",
    ".wsf": "wscript.exe/cscript.exe",
    ".wsh": "wscript.exe/cscript.exe",
    ".hta": "mshta.exe",
}
_HIGH_RISK_HOSTS = {
    "cmd.exe", "cmd", "powershell.exe", "powershell", "pwsh.exe", "pwsh",
    "wscript.exe", "wscript", "cscript.exe", "cscript", "mshta.exe", "mshta",
    "rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32",
    "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "wmic.exe", "wmic", "msiexec.exe", "msiexec", "explorer.exe",
    "explorer", "hh.exe",
}
_WSH_SETTINGS_LOCAL = r"Software\Microsoft\Windows Script Host\Settings"
_WSH_SETTINGS_POLICY = r"Software\Policies\Microsoft\Windows Script Host\Settings"
_WSH_HKLM_LOCAL = "SOFTWARE\\Microsoft\\Windows Script Host\\Settings"
_WSH_HKLM_POLICY = "SOFTWARE\\Policies\\Microsoft\\Windows Script Host\\Settings"
_NOTE = (
    "只读体检：读取 Windows Script Host Enabled 本地/组策略设置与 "
    ".vbs/.vbe/.js/.jse/.wsf/.wsh/.hta 默认宿主关联；不修改注册表、"
    "不执行脚本、不联网。"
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
        "wsh_local_hklm": None, "wsh_local_hkcu": None,
        "wsh_policy_hklm": None, "wsh_policy_hkcu": None,
        "wsh_disabled": False,
        "extension_count": 0, "command_count": 0, "user_override_count": 0,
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


def _first_executable_token(raw: str) -> str:
    s = raw.strip()
    if s.startswith('"'):
        rest = s[1:]
        token = rest.split('"', 1)[0] if '"' in rest else rest
    else:
        token = s.split()[0] if s.split() else ""
    token = token.strip('"')
    return token.rsplit("\\", 1)[-1].lower()


def _is_unsafe_path(raw: str) -> bool:
    s = raw.strip()
    if not s:
        return False
    lower = s.lower()
    if "://" in lower:
        return True
    if any(token in lower for token in (
            "%temp%", "%tmp%", "%appdata%", "%localappdata%",
            "%userprofile%", "%public%")):
        return True
    norm = lower.replace("/", "\\")
    if norm.startswith("\\\\"):
        return True
    return any(pat in norm for pat in (
        "\\appdata\\", "\\temp\\", "\\users\\public\\", "\\downloads\\"))


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(
            _clean_text(snapshot.get("error"), 400) or "Windows Script Host 体检快照读取失败",
            warnings, now)
    findings: list[dict[str, Any]] = []
    wsh = snapshot.get("wsh") if isinstance(snapshot.get("wsh"), dict) else {}
    fields = (
        ("wsh_local_hklm", "local_hklm", "HKLM 本地 WSH 设置"),
        ("wsh_local_hkcu", "local_hkcu", "HKCU 本地 WSH 设置"),
        ("wsh_policy_hklm", "policy_hklm", "HKLM 组策略 WSH 设置"),
        ("wsh_policy_hkcu", "policy_hkcu", "HKCU 组策略 WSH 设置"),
    )
    values: dict[str, int | None] = {}
    wsh_disabled = False
    for out_key, raw_key, label in fields:
        raw = wsh.get(raw_key)
        values[out_key] = None
        if raw is None:
            continue
        parsed = _to_int(raw)
        if parsed not in (0, 1):
            _add(findings, "low", "wsh_enabled_invalid_value",
                 "Windows Script Host Enabled 配置值异常",
                 f"{label} Enabled={_clean_text(raw, 80)} 无法识别为 0/1。",
                 "检查 Windows Script Host 的 Enabled 值，应为 0（禁用）或 1（启用）。")
            continue
        values[out_key] = parsed
        if parsed == 0:
            wsh_disabled = True

    extension_count = 0
    command_count = 0
    user_override_count = 0
    raw_extensions = snapshot.get("extensions")
    if isinstance(raw_extensions, list):
        for item in raw_extensions:
            if not isinstance(item, dict):
                continue
            ext = _clean_text(item.get("ext"), 16).lower()
            if ext not in _EXPECTED_HOSTS:
                continue
            extension_count += 1
            progid = _clean_text(item.get("progid"), 160)
            command = _clean_text(item.get("command"), 512)
            source = _clean_text(item.get("source"), 16).lower()
            if source == "user":
                user_override_count += 1
            if not command:
                continue
            command_count += 1
            host = _first_executable_token(command)
            unsafe = _is_unsafe_path(command)
            expected = _EXPECTED_HOSTS[ext]
            source_label = "用户级" if source == "user" else (
                "机器级" if source == "machine" else "未知来源")
            progid_label = progid or "未记录"
            host_label = host or "未知"
            if host in expected and not unsafe:
                continue
            if unsafe or host in _HIGH_RISK_HOSTS:
                _add(findings, "high", "script_assoc_unsafe_host",
                     "脚本文件关联指向高风险宿主或不可信路径",
                     f"{ext} 由{source_label}关联到 ProgID={progid_label}，打开命令为：{command}"
                     f"（宿主：{host_label}）。",
                     "核对并恢复脚本文件扩展名的默认关联；检查 HKCU\\Software\\Classes "
                     "与 HKLM\\SOFTWARE\\Classes 下的脚本宿主关联命令。")
            else:
                _add(findings, "low", "script_assoc_host_mismatch",
                     "脚本文件默认打开方式不是 Windows 脚本宿主",
                     f"{ext} 由{source_label}关联到 ProgID={progid_label}，打开命令为：{command}"
                     f"（宿主：{host_label}，预期宿主：{_EXPECTED_LABEL[ext]}）。",
                     "如非主动设置的编辑器关联，恢复为 wscript.exe/cscript.exe"
                     "（.hta 为 mshta.exe）并检查写入来源。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        **values,
        "wsh_disabled": wsh_disabled,
        "extension_count": extension_count,
        "command_count": command_count,
        "user_override_count": user_override_count,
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


def analyze_script_host(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a Windows Script Host snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("Windows Script Host 体检快照格式无效", [])
    try:
        result = rust_core.tool_analyze("script_host_audit", snapshot)
        if isinstance(result, dict):
            return result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _read_value(winreg: Any, root: Any, path: str, name: str,
                access: int, warnings: list[str], label: str) -> Any:
    try:
        with winreg.OpenKey(root, path, 0, access) as handle:
            try:
                value, _kind = winreg.QueryValueEx(handle, name)
                return value
            except FileNotFoundError:
                return None
    except FileNotFoundError:
        return None
    except OSError as exc:
        warnings.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
        return None


def _read_default(winreg: Any, root: Any, path: str, access: int,
                  warnings: list[str], label: str) -> str | None:
    raw = _read_value(winreg, root, path, "", access, warnings, label)
    if raw is None:
        return None
    text = _clean_text(raw, 512)
    return text or None


def _collect_script_host() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "Windows Script Host 体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hkcu = winreg.HKEY_CURRENT_USER
    hklm = winreg.HKEY_LOCAL_MACHINE
    wsh = {
        "local_hklm": _read_value(winreg, hklm, _WSH_HKLM_LOCAL, "Enabled",
                                  access, warnings, "HKLM 本地 WSH 设置"),
        "local_hkcu": _read_value(winreg, hkcu, _WSH_SETTINGS_LOCAL, "Enabled",
                                  access, warnings, "HKCU 本地 WSH 设置"),
        "policy_hklm": _read_value(winreg, hklm, _WSH_HKLM_POLICY, "Enabled",
                                   access, warnings, "HKLM 组策略 WSH 设置"),
        "policy_hkcu": _read_value(winreg, hkcu, _WSH_SETTINGS_POLICY, "Enabled",
                                   access, warnings, "HKCU 组策略 WSH 设置"),
    }
    entries: list[dict[str, Any]] = []
    for ext in _EXTENSIONS:
        user_ext = _read_default(
            winreg, hkcu, "Software\\Classes\\" + ext, access, warnings,
            f"用户级 {ext} 文件关联")
        machine_ext = _read_default(
            winreg, hklm, "SOFTWARE\\Classes\\" + ext, access, warnings,
            f"机器级 {ext} 文件关联")
        progid = user_ext or machine_ext
        if not progid:
            continue
        source = "user" if user_ext else "machine"
        user_cmd = _read_default(
            winreg, hkcu,
            "Software\\Classes\\" + progid + "\\shell\\open\\command",
            access, warnings, f"用户级 {progid} 打开命令")
        machine_cmd = _read_default(
            winreg, hklm,
            "SOFTWARE\\Classes\\" + progid + "\\shell\\open\\command",
            access, warnings, f"机器级 {progid} 打开命令")
        command = user_cmd or machine_cmd or ""
        if user_cmd:
            source = "user"
        entries.append({
            "ext": ext,
            "progid": progid,
            "command": command,
            "source": source,
        })
    return {
        "ok": True, "wsh": wsh, "extensions": entries,
        "warnings": warnings, "generated_at": time.time(),
    }


def scan_script_host(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_script_host
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"Windows Script Host 体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("Windows Script Host 体检快照格式无效", [])
    try:
        return analyze_script_host(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"Windows Script Host 体检分析失败：{type(exc).__name__}: {exc}", [])
