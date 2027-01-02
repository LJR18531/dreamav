"""Winlogon 登录链完整性只读体检（原创小工具）。

只读读取 ``HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon``：
- ``Shell``：默认 ``explorer.exe``；被改为其它命令通常意味着登录 shell 劫持；
- ``Userinit``：标准值为 ``<SystemRoot>\\System32\\userinit.exe,``；除 userinit.exe 外
  追加额外命令、或首个程序不是 userinit.exe 均为登录链篡改；
- ``Notify`` 子键：旧式 Winlogon 通知 DLL 持久化入口，正常系统通常不存在子键。

低误报约束：
- 仅在实际值不是标准安全形态时告警，不因未配置/空值告警；
- 只读，不修改注册表、不加载 DLL、不执行任何程序、不联网。
Rust 引擎负责判定/聚合；原生库不可用或异常时回退本文件同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_WINLOGON_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}


def _clean_text(value: Any, limit: int = 400) -> str:
    if value is None:
        return ""
    text = "True" if value is True else ("False" if value is False else str(value))
    return "".join(ch for ch in text if ch >= " " or ch == "\t").strip()[:limit]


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
        "shell": "", "userinit": "", "notify_subkeys": [],
        "shell_modified": False, "userinit_modified": False, "notify_count": 0,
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


def _normalize_shell(raw: Any) -> str:
    text = _clean_text(raw, 400).strip().strip('"').strip().lower()
    return text.replace("/", "\\")


def _shell_modified(raw: Any) -> bool:
    text = _normalize_shell(raw)
    if not text:
        return False
    return text != "explorer.exe"


def _userinit_modified(raw: Any) -> bool:
    text = _clean_text(raw, 400).strip()
    if not text:
        return False
    parts = text.split(",")
    first = parts[0].strip().strip('"').strip().lower().replace("/", "\\")
    base = first.rsplit("\\", 1)[-1]
    if base != "userinit.exe":
        return True
    return any(part.strip() for part in parts[1:])


def _notify_list(snapshot: dict[str, Any]) -> list[str]:
    raw = snapshot.get("notify_subkeys")
    if not isinstance(raw, list):
        return []
    names: list[str] = []
    for item in raw:
        text = _clean_text(item, 200).strip()
        if text and text not in names:
            names.append(text)
    names.sort()
    return names


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "Winlogon 快照读取失败",
                             warnings, now)
    shell = _clean_text(snapshot.get("shell"), 400)
    userinit = _clean_text(snapshot.get("userinit"), 400)
    notify = _notify_list(snapshot)
    shell_mod = _shell_modified(shell)
    userinit_mod = _userinit_modified(userinit)
    findings: list[dict[str, Any]] = []
    if shell_mod:
        _add(findings, "high", "winlogon_shell_modified",
             "Winlogon Shell 登录壳被修改",
             f"Winlogon\\Shell 当前值为“{shell}”，不是标准 explorer.exe；登录后会直接执行自定义程序，常见于登录持久化/劫持。",
             "确认是否为受控 Kiosk 等有意配置；否则将 Shell 恢复为 explorer.exe，并排查近期改动来源。")
    if userinit_mod:
        _add(findings, "high", "winlogon_userinit_modified",
             "Winlogon Userinit 登录初始化链被修改",
             f"Winlogon\\Userinit 当前值为“{userinit}”，除标准 userinit.exe 外包含额外程序或首个程序异常；登录时会自动执行附加命令。",
             "将 Userinit 恢复为标准值（%SystemRoot%\\System32\\userinit.exe,），并排查附加命令来源。")
    if notify:
        shown = "、".join(notify[:6]) + (" 等" if len(notify) > 6 else "")
        _add(findings, "high", "winlogon_notify_present",
             "存在 Winlogon Notify 持久化子键",
             f"Winlogon\\Notify 下发现 {len(notify)} 个子键：{shown}；旧式 Winlogon 通知 DLL 入口常被用于登录持久化。",
             "核查各子键对应 DLL 的来源与签名；非必要项应备份后移除并重启确认。")
    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "shell": shell,
        "userinit": userinit,
        "notify_subkeys": notify,
        "shell_modified": shell_mod,
        "userinit_modified": userinit_mod,
        "notify_count": len(notify),
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high, "medium_count": medium, "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 Winlogon 的 Shell、Userinit 与 Notify 子键，识别登录链劫持；"
                 "未配置/空值不告警；不修改注册表、不加载 DLL、不执行任何程序、不联网。"),
    }


def analyze_winlogon_integrity(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a Winlogon snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("Winlogon 快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("winlogon_integrity_audit", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _collect_winlogon_integrity() -> dict[str, Any]:
    """Read Winlogon Shell/Userinit and Notify subkeys (read-only)."""
    if os.name != "nt":
        return {"ok": False, "error": "Winlogon 体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    shell: Any = None
    userinit: Any = None
    notify: list[str] = []
    try:
        with winreg.OpenKey(hklm, _WINLOGON_KEY, 0, access) as handle:
            for name, target in (("Shell", "shell"), ("Userinit", "userinit")):
                try:
                    value, _kind = winreg.QueryValueEx(handle, name)
                except OSError:
                    continue
                if target == "shell":
                    shell = value
                else:
                    userinit = value
            try:
                with winreg.OpenKey(handle, "Notify", 0, access) as notify_handle:
                    index = 0
                    while True:
                        try:
                            name = winreg.EnumKey(notify_handle, index)
                        except OSError:
                            break
                        index += 1
                        if isinstance(name, str) and name:
                            notify.append(name)
            except FileNotFoundError:
                pass
            except OSError as exc:
                warnings.append(f"读取 Winlogon Notify 失败：{type(exc).__name__}: {exc}")
    except FileNotFoundError:
        pass
    except OSError as exc:
        warnings.append(f"读取 Winlogon 失败：{type(exc).__name__}: {exc}")
    return {
        "ok": True,
        "shell": shell,
        "userinit": userinit,
        "notify_subkeys": notify,
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_winlogon_integrity(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_winlogon_integrity
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"Winlogon 体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("Winlogon 快照格式无效", [])
    try:
        return analyze_winlogon_integrity(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"Winlogon 体检分析失败：{type(exc).__name__}: {exc}", [])
