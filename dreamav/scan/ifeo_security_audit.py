"""Image File Execution Options 既存劫持配置只读体检（原创只读小工具）。

只读检查 ``HKLM`` 64/32 位视图的
``SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options``
（32 位视图为 ``SOFTWARE\\WOW6432Node\\...``）与各映像子键下的
``SilentProcessExit``：

- ``Debugger``：敏感系统进程设置调试器为高关注；指向暂存/用户可写/远程路径为高关注；
  指向命令解释器为需关注；其余已配置项为低关注提示；
- ``VerifierDlls``：敏感进程或不可信路径为高关注，非 ``.dll`` 为需关注，其余为低关注；
- ``SilentProcessExit\\MonitorProcess``：敏感进程/不可信路径/解释器为高关注，其余为需关注；
- 独立 ``GlobalFlag``（非 0，且无其它调试器配置）为低关注。

本模块**只读**：不修改注册表、不加载 DLL、不执行程序、不联网；``snapshot`` 与
``collector`` 可注入。Rust 负责判定/聚合/排序；原生库不可用或异常时回退本文件同语义实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_IFEO_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
_IFEO_WOW64_KEY = r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
_MAX_ENTRIES = 512
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}
_SENSITIVE_TARGETS = {
    "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
    "wininit.exe", "svchost.exe", "msmpeng.exe", "mssense.exe",
    "securityhealthservice.exe", "consent.exe", "logonui.exe", "explorer.exe",
    "sihost.exe", "taskhostw.exe", "searchapp.exe", "searchindexer.exe",
    "spoolsv.exe", "dwm.exe", "msdefendercoreservice.exe", "mpcmdrun.exe",
}
_INTERPRETERS = {
    "cmd.exe", "cmd", "powershell.exe", "powershell", "pwsh.exe", "pwsh",
    "wscript.exe", "wscript", "cscript.exe", "cscript", "mshta.exe", "mshta",
    "rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32", "bash.exe",
    "wsl.exe", "sh.exe", "certutil.exe", "bitsadmin.exe",
}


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
        "entry_count": 0, "debugger_count": 0, "verifier_dll_count": 0,
        "silent_exit_count": 0, "global_flag_count": 0,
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


def _normalize_path(raw: str) -> str:
    return raw.strip().lower().replace("/", "\\")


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
    if ("%temp%" in lower or "%appdata%" in lower
            or "%userprofile%" in lower or "%public%" in lower):
        return True
    norm = _normalize_path(raw)
    if norm.startswith("\\\\"):
        return True
    return any(pat in norm for pat in ("\\appdata\\", "\\temp\\", "\\users\\public\\", "\\downloads\\"))


def _is_interpreter(raw: str) -> bool:
    return _first_executable_token(raw) in _INTERPRETERS


def _is_sensitive_target(exe: str) -> bool:
    return exe.strip().lower() in _SENSITIVE_TARGETS


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "Image File Execution Options 体检快照读取失败",
                             warnings, now)
    findings: list[dict[str, Any]] = []
    entry_count = 0
    debugger_count = 0
    verifier_dll_count = 0
    silent_exit_count = 0
    global_flag_count = 0
    entries = snapshot.get("entries")
    if isinstance(entries, list):
        for item in entries:
            if not isinstance(item, dict):
                continue
            exe_raw = _clean_text(item.get("exe"), 200)
            debugger = _clean_text(item.get("debugger"), 512)
            verifier = _clean_text(item.get("verifier_dlls"), 512)
            global_flags = _clean_text(item.get("global_flags"), 120)
            monitor = _clean_text(item.get("monitor_process"), 512)
            if not (exe_raw or debugger or verifier or global_flags or monitor):
                continue
            entry_count += 1
            exe = exe_raw or "未命名映像"
            view = _clean_text(item.get("view"), 8)
            if not view:
                view_label = "未知"
            elif view == "64":
                view_label = "64 位视图"
            elif view == "32":
                view_label = "32 位视图"
            else:
                view_label = f"{view} 位视图"
            sensitive = _is_sensitive_target(exe)

            if debugger:
                debugger_count += 1
                if sensitive:
                    _add(findings, "high", "ifeo_debugger_sensitive_target",
                         "敏感系统进程设置了 IFEO Debugger",
                         f"{exe}（{view_label}）的 Image File Execution Options 配置了 Debugger：{debugger}；该进程每次启动都会被调试器接管。",
                         "如非受控调试/开发用途，立即删除该 IFEO 子键下的 Debugger 值并排查来源；敏感系统进程不应配置调试器。")
                elif _is_unsafe_path(debugger):
                    _add(findings, "high", "ifeo_debugger_unsafe_path",
                         "IFEO Debugger 指向不可信路径",
                         f"{exe}（{view_label}）的 Debugger 指向暂存/用户可写/远程路径：{debugger}。",
                         "删除该 Debugger 配置并检查对应程序与注册表写入来源。")
                elif _is_interpreter(debugger):
                    _add(findings, "medium", "ifeo_debugger_interpreter",
                         "IFEO Debugger 使用命令解释器",
                         f"{exe}（{view_label}）的 Debugger 指向命令解释器：{debugger}。",
                         "确认调试用途；如非明确运维需要，删除该 Debugger 值。")
                else:
                    _add(findings, "low", "ifeo_debugger_configured",
                         "检测到 IFEO Debugger 配置",
                         f"{exe}（{view_label}）配置了 Debugger：{debugger}；请确认是否为受控调试/开发配置。",
                         "核对调试工具来源；不再需要时删除该 IFEO 子键下的 Debugger 值。")

            if verifier:
                verifier_dll_count += 1
                if sensitive:
                    _add(findings, "high", "ifeo_verifierdll_sensitive_target",
                         "敏感系统进程设置了 IFEO VerifierDlls",
                         f"{exe}（{view_label}）配置了 VerifierDlls：{verifier}；可被用于向系统进程注入验证器 DLL。",
                         "删除该 IFEO 子键下的 VerifierDlls 值并排查写入来源。")
                elif _is_unsafe_path(verifier):
                    _add(findings, "high", "ifeo_verifierdll_unsafe_path",
                         "IFEO VerifierDlls 指向不可信路径",
                         f"{exe}（{view_label}）的 VerifierDlls 位于暂存/用户可写/远程路径：{verifier}。",
                         "删除该 VerifierDlls 配置并检查对应 DLL 与注册表写入来源。")
                elif not _normalize_path(verifier).endswith(".dll"):
                    _add(findings, "medium", "ifeo_verifierdll_non_dll",
                         "IFEO VerifierDlls 不是 DLL 文件",
                         f"{exe}（{view_label}）的 VerifierDlls 取值不是 .dll 文件：{verifier}。",
                         "核对 VerifierDlls 配置；非 .dll 路径通常不是正常调试器配置。")
                else:
                    _add(findings, "low", "ifeo_verifierdll_configured",
                         "检测到 IFEO VerifierDlls 配置",
                         f"{exe}（{view_label}）配置了 VerifierDlls：{verifier}；请确认是否为受控调试配置。",
                         "核对验证器 DLL 来源；不再需要时删除该值。")

            if monitor:
                silent_exit_count += 1
                if sensitive:
                    _add(findings, "high", "ifeo_silent_exit_sensitive_target",
                         "敏感系统进程设置了 SilentProcessExit 监视进程",
                         f"{exe}（{view_label}）的 SilentProcessExit 配置了 MonitorProcess：{monitor}；进程退出时会自动启动该命令。",
                         "删除该 SilentProcessExit\\MonitorProcess 配置并排查写入来源。")
                elif _is_unsafe_path(monitor):
                    _add(findings, "high", "ifeo_silent_exit_unsafe_path",
                         "SilentProcessExit MonitorProcess 指向不可信路径",
                         f"{exe}（{view_label}）的 MonitorProcess 位于暂存/用户可写/远程路径：{monitor}。",
                         "删除该 SilentProcessExit 配置并检查对应程序与注册表写入来源。")
                elif _is_interpreter(monitor):
                    _add(findings, "high", "ifeo_silent_exit_interpreter",
                         "SilentProcessExit MonitorProcess 使用命令解释器",
                         f"{exe}（{view_label}）的 MonitorProcess 指向命令解释器：{monitor}。",
                         "删除该 SilentProcessExit 配置，检查是否存在退出触发型持久化。")
                else:
                    _add(findings, "medium", "ifeo_silent_exit_monitor_configured",
                         "检测到 SilentProcessExit MonitorProcess 配置",
                         f"{exe}（{view_label}）配置了 MonitorProcess：{monitor}；请确认是否为受控调试/监控工具配置。",
                         "核对监视进程来源；如非排障需要，删除 SilentProcessExit\\MonitorProcess 并检查 ReportingMode。")

            if global_flags and global_flags != "0" and global_flags.lower() != "0x0":
                global_flag_count += 1
                if not debugger and not verifier and not monitor:
                    _add(findings, "low", "ifeo_global_flag_configured",
                         "检测到 IFEO GlobalFlag 配置",
                         f"{exe}（{view_label}）设置了 GlobalFlag={global_flags}；通常由调试/PageHeap 工具写入，请确认来源。",
                         "确认是否为开发调试配置；如来源不明，删除该 GlobalFlag 值并排查写入程序。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "entry_count": entry_count,
        "debugger_count": debugger_count,
        "verifier_dll_count": verifier_dll_count,
        "silent_exit_count": silent_exit_count,
        "global_flag_count": global_flag_count,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 HKLM 64/32 位视图 Image File Execution Options 的 Debugger、VerifierDlls、GlobalFlag 与 SilentProcessExit\\MonitorProcess；不修改注册表、不加载 DLL、不执行程序、不联网。",
    }


def analyze_ifeo_security(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze an IFEO snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("Image File Execution Options 体检快照格式无效", [])
    try:
        result = rust_core.tool_analyze("ifeo_security_audit", snapshot)
        if isinstance(result, dict):
            return result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _read_named(winreg: Any, handle: Any, name: str, limit: int = 512) -> str | None:
    try:
        value, _kind = winreg.QueryValueEx(handle, name)
    except OSError:
        return None
    text = _clean_text(value, limit)
    return text or None


def _collect_ifeo_security() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "Image File Execution Options 体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    entries: list[dict[str, Any]] = []
    for view, base in (("64", _IFEO_KEY), ("32", _IFEO_WOW64_KEY)):
        try:
            with winreg.OpenKey(hklm, base, 0, access) as parent:
                index = 0
                while index < _MAX_ENTRIES:
                    try:
                        name = winreg.EnumKey(parent, index)
                    except OSError:
                        break
                    index += 1
                    if not isinstance(name, str) or not name or name.lower() == "silentprocessexit":
                        continue
                    path = base + "\\" + name
                    try:
                        with winreg.OpenKey(hklm, path, 0, access) as exe_key:
                            debugger = _read_named(winreg, exe_key, "Debugger", 512)
                            verifier = _read_named(winreg, exe_key, "VerifierDlls", 512)
                            global_flags = _read_named(winreg, exe_key, "GlobalFlag", 120)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        warnings.append(f"读取 IFEO 映像 {name} 失败：{type(exc).__name__}: {exc}")
                        continue
                    monitor = None
                    reporting = None
                    try:
                        with winreg.OpenKey(hklm, path + "\\SilentProcessExit", 0, access) as spe_key:
                            monitor = _read_named(winreg, spe_key, "MonitorProcess", 512)
                            reporting = _read_named(winreg, spe_key, "ReportingMode", 64)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        warnings.append(f"读取 IFEO SilentProcessExit {name} 失败：{type(exc).__name__}: {exc}")
                    if debugger or verifier or global_flags or monitor:
                        entries.append({
                            "view": view, "hive": "HKLM", "exe": name,
                            "debugger": debugger, "verifier_dlls": verifier,
                            "global_flags": global_flags, "monitor_process": monitor,
                            "reporting_mode": reporting,
                        })
        except FileNotFoundError:
            pass
        except OSError as exc:
            warnings.append(f"读取 IFEO {view} 位视图失败：{type(exc).__name__}: {exc}")
    entries.sort(key=lambda e: (str(e.get("view")), str(e.get("exe", "")).lower()))
    return {"ok": True, "entries": entries[:512], "warnings": warnings, "generated_at": time.time()}


def scan_ifeo_security(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_ifeo_security
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"Image File Execution Options 体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("Image File Execution Options 体检快照格式无效", [])
    try:
        return analyze_ifeo_security(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"Image File Execution Options 体检分析失败：{type(exc).__name__}: {exc}", [])
