"""进程注入与崩溃调试配置只读巡检（新防护项目）。

只读检查四类常被持久化/注入滥用的系统配置面，不修改注册表、不加载 DLL、
不执行调试器、不触发崩溃转储：

- ``AppCertDlls``：会被加载到调用 CreateProcess 系列 API 的进程中的 DLL；
- ``AeDebug``（HKLM 64/32 位与 HKCU）：进程崩溃时自动启动的调试器；
- ``Windows Error Reporting\\LocalDumps``（64/32 位，全局与按映像子键）：本地崩溃转储目录；
- ``Session Manager\\BootExecute``：系统启动阶段执行的原生程序。

风险规则：
- 位于临时/下载/公共可写目录或用户可写目录：文件存在 critical（AeDebug/WER 按 high），
  不存在 medium；
- UNC/远程/URL 路径、脚本宿主/命令解释器：high；
- 非系统、非 Program Files/ProgramData 的自定义目录：存在 medium，缺失 low；
- 系统默认配置（AppCertDlls 为空、AeDebug 指向受信任的 vsjitdebugger 等、
  WER LocalDumps 未配置、BootExecute 仅为 autocheck autochk）判为正常；
- 受信任目录中的非默认项给出 low 提示，不计入风险等级；
- 空值/损坏配置判为 invalid（不计风险）。
"""
from __future__ import annotations

import ntpath
import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

from .driver_guard import (
    _is_staging_path,
    _is_trusted_install_path,
    _is_user_writable_path,
    normalize_driver_path,
)

KIND_LABELS = {
    "appcert_dll": "AppCertDlls 注入 DLL",
    "aedebug": "AeDebug 崩溃调试器",
    "wer_localdump": "WER 本地转储",
    "boot_execute": "BootExecute 启动执行",
}
APPCERT_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls"
SESSION_MANAGER_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager"
AEDEBUG_SLOTS = (
    ("AeDebug（64 位）", "HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug", "64"),
    ("AeDebug（32 位）", "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug", "64"),
    ("AeDebug（当前用户）", "HKCU", r"Software\Microsoft\Windows NT\CurrentVersion\AeDebug", "default"),
)
WER_LOCALDUMP_SLOTS = (
    ("LocalDumps（64 位）", r"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps", "64"),
    ("LocalDumps（32 位）",
     r"SOFTWARE\WOW6432Node\Microsoft\Windows\Windows Error Reporting\LocalDumps", "64"),
)
_SCRIPT_HOSTS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "wscript.exe", "wscript",
    "cscript.exe", "cscript", "mshta.exe", "mshta", "rundll32.exe", "rundll32",
    "regsvr32.exe", "regsvr32", "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "cmd.exe", "cmd", "msiexec.exe", "msiexec", "explorer.exe", "explorer",
}
_KNOWN_DEBUGGERS = {
    "vsjitdebugger.exe", "windbg.exe", "windbgx.exe", "cdb.exe", "ntsd.exe", "kd.exe",
}
# 按映像 LocalDumps 若针对系统/高权限进程，写入用户可写目录会放大崩溃转储泄露风险。
_SENSITIVE_IMAGE_NAMES = frozenset({
    "lsass.exe", "winlogon.exe", "services.exe", "svchost.exe", "csrss.exe",
    "smss.exe", "wininit.exe", "explorer.exe", "consent.exe", "spoolsv.exe",
    "lsaiso.exe", "securityhealthservice.exe", "msmpeng.exe", "wudfhost.exe",
    "dllhost.exe", "taskhostw.exe", "runtimebroker.exe", "sihost.exe",
    "userinit.exe", "fontdrvhost.exe", "dwm.exe", "searchindexer.exe",
})
_AUTOCHK_RE = re.compile(r"(?i)^autocheck\s+autochk(?:\s|$)")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}


def _system_root() -> str:
    return os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"


def _base_row(kind: str, name: str, location: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind),
        "name": name,
        "location": location,
        "value": "",
        "target": "",
        "arguments": "",
        "remote_path": False,
        "exists": None,
        "user_writable": False,
        "staging_path": False,
        "trusted_path": False,
        "configured": False,
        "issues": [],
        "reasons": [],
        "risk_reason": "",
        "severity": "none",
        "risk": "none",
        "score": 0,
        "invalid": False,
        "risky": False,
    }


def _finish(row: dict[str, Any]) -> dict[str, Any]:
    severity = row.get("severity") or "none"
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(row.get("issues") or [])) > 1:
        score = min(100, score + 5)
    row["risk"] = severity
    row["score"] = score
    row["invalid"] = severity == "invalid"
    row["risky"] = severity in ("critical", "high", "medium")
    row["risk_reason"] = "；".join(row.get("reasons") or [])
    return row


def _add(candidates: list[str], issues: list[str], reasons: list[str],
         level: str, issue: str, reason: str) -> None:
    candidates.append(level)
    if issue not in issues:
        issues.append(issue)
    if reason not in reasons:
        reasons.append(reason)


def _resolve_exists(record: dict[str, Any], target: str, *, remote: bool, unqualified: bool,
                    is_dir: bool = False) -> bool | None:
    raw = record.get("exists")
    if isinstance(raw, bool):
        return raw
    if remote or unqualified or not target:
        return None
    try:
        return bool(os.path.isdir(target) if is_dir else os.path.isfile(target))
    except OSError:
        return False


def _is_standard_wer_folder(path: str) -> bool:
    if not path:
        return False
    try:
        target = ntpath.normcase(ntpath.normpath(path))
    except (TypeError, ValueError):
        return False
    roots = [
        ntpath.normcase(ntpath.normpath(ntpath.join(_system_root(), "WER"))),
        ntpath.normcase(ntpath.normpath(ntpath.join(_system_root(), "Minidump"))),
    ]
    program_data = os.environ.get("ProgramData") or r"C:\ProgramData"
    roots.append(ntpath.normcase(ntpath.normpath(
        ntpath.join(program_data, r"Microsoft\Windows\WER"))))
    return any(target == root or target.startswith(root + os.sep) for root in roots)


def _is_local_crashdumps_folder(path: str) -> bool:
    local = os.environ.get("LOCALAPPDATA") or ""
    if not local or not path:
        return False
    expected = ntpath.normcase(ntpath.normpath(ntpath.join(local, "CrashDumps")))
    try:
        actual = ntpath.normcase(ntpath.normpath(path))
    except (TypeError, ValueError):
        return False
    return actual == expected


def analyze_appcert_dll(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 AppCertDlls 记录；可离线传入 exists。"""
    if not isinstance(record, dict):
        raise TypeError("AppCertDlls 记录必须是字典")
    name = str(record.get("name") or "Default").strip() or "Default"
    location = str(record.get("location") or f"HKLM\\{APPCERT_KEY}\\{name}").strip()
    raw = str(record.get("value", record.get("path", "")) or "").strip()
    row = _base_row("appcert_dll", name, location)
    row["configured"] = record.get("configured") is not False and bool(raw)
    if not raw:
        row["value"] = "（空）"
        if record.get("configured") is False:
            row["reasons"].append("未配置 AppCertDlls 注入项（系统默认）")
            return _finish(row)
        row["severity"] = "invalid"
        row["issues"].append("empty_appcert_dll")
        row["reasons"].append("AppCertDlls 条目缺少 DLL 路径（失效/损坏，不计入风险等级）")
        return _finish(row)
    info = normalize_driver_path(raw)
    target = info["path"]
    args = info["arguments"]
    remote = bool(info["remote_path"])
    unqualified = bool(info["unqualified"])
    exists = _resolve_exists(record, target, remote=remote, unqualified=unqualified)
    user_writable = bool(target and not remote and not unqualified and _is_user_writable_path(target))
    staging = bool(target and not remote and not unqualified and _is_staging_path(target))
    trusted = bool(target and not remote and _is_trusted_install_path(target))
    row.update({
        "value": raw, "target": target, "arguments": args, "remote_path": remote,
        "exists": exists, "user_writable": user_writable, "staging_path": staging,
        "trusted_path": trusted,
    })
    basename = ntpath.basename(target).lower() if target else ""
    ext = ntpath.splitext(target)[1].lower() if target else ""
    candidates: list[str] = []
    issues = row["issues"]
    reasons = row["reasons"]

    def add(level: str, issue: str, reason: str) -> None:
        _add(candidates, issues, reasons, level, issue, reason)

    if not target:
        row["severity"] = "invalid"
        issues.append("empty_appcert_target")
        reasons.append("无法解析 AppCertDlls 目标路径（失效/损坏，不计入风险等级）")
        return _finish(row)
    if remote:
        add("high", "remote_appcert_dll",
            f"AppCertDlls 指向 UNC/远程/URL 路径，可能把远程 DLL 注入所有子进程：{target}")
    if basename in _SCRIPT_HOSTS:
        add("high", "script_appcert_dll",
            f"AppCertDlls 指向脚本宿主/命令解释器而非 DLL：{raw}")
    if staging:
        if exists is True:
            add("critical", "appcert_temp_dll",
                f"AppCertDlls 指向临时/下载/公共可写目录且文件存在，可能向所有新进程注入恶意 DLL：{target}")
        else:
            add("medium", "appcert_stale_temp_path",
                f"AppCertDlls 指向临时/公共可写目录但文件不存在；低权限用户仍可预置同名 DLL：{target}")
    elif user_writable:
        if exists is True:
            add("critical", "appcert_user_writable_dll",
                f"AppCertDlls 指向用户可写目录且文件存在，可能向所有新进程注入未授权 DLL：{target}")
        else:
            add("medium", "appcert_stale_user_path",
                f"AppCertDlls 指向用户可写目录但文件不存在，存在被预置同名 DLL 的风险：{target}")
    elif unqualified:
        add("low", "unqualified_appcert_path",
            f"AppCertDlls 使用未限定文件名，依赖系统搜索顺序：{target}")
    elif not trusted:
        if exists is True:
            add("medium", "appcert_nonstandard_path",
                f"AppCertDlls 指向非系统/非 Program Files 的自定义目录：{target}，请确认来源")
        else:
            add("medium", "appcert_stale_custom_path",
                f"AppCertDlls 指向自定义目录但文件不存在，可能是残留注入配置：{target}")
    else:
        if exists is False:
            add("low", "appcert_dll_missing",
                f"AppCertDlls 配置的 DLL 位于受信任目录但文件不存在（残留配置）：{target}")
        else:
            add("low", "custom_appcert_dll",
                f"已配置非默认 AppCertDlls（位于受信任目录），请确认是否由可信安全/调试软件安装：{target}")
    if ext and ext != ".dll" and not remote and basename not in _SCRIPT_HOSTS:
        add("medium", "non_dll_appcert_entry",
            f"AppCertDlls 条目不是 .dll 文件：{target}")
    row["severity"] = max(candidates, key=lambda item: _SEVERITY_RANK.get(item, 0)) if candidates else "none"
    return _finish(row)


def analyze_aedebug(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 AeDebug 崩溃调试器记录；可离线传入 exists。"""
    if not isinstance(record, dict):
        raise TypeError("AeDebug 记录必须是字典")
    name = str(record.get("name") or "Debugger").strip() or "Debugger"
    location = str(record.get("location") or "").strip()
    raw = str(record.get("value", record.get("debugger", "")) or "").strip()
    row = _base_row("aedebug", name, location)
    configured = record.get("configured")
    row["configured"] = configured is True or (configured is None and bool(raw))
    if not raw:
        if configured is False:
            row["reasons"].append("未配置 AeDebug 调试器（Windows 默认）")
            return _finish(row)
        row["value"] = "（空）"
        row["severity"] = "invalid"
        row["issues"].append("empty_aedebug_debugger")
        row["reasons"].append("AeDebug Debugger 为空（失效/损坏，不计入风险等级）")
        return _finish(row)
    info = normalize_driver_path(raw)
    target = info["path"]
    args = info["arguments"]
    remote = bool(info["remote_path"])
    unqualified = bool(info["unqualified"])
    exists = _resolve_exists(record, target, remote=remote, unqualified=unqualified)
    user_writable = bool(target and not remote and not unqualified and _is_user_writable_path(target))
    staging = bool(target and not remote and not unqualified and _is_staging_path(target))
    trusted = bool(target and not remote and _is_trusted_install_path(target))
    row.update({
        "value": raw, "target": target, "arguments": args, "remote_path": remote,
        "exists": exists, "user_writable": user_writable, "staging_path": staging,
        "trusted_path": trusted,
    })
    basename = ntpath.basename(target).lower() if target else ""
    candidates: list[str] = []
    issues = row["issues"]
    reasons = row["reasons"]

    def add(level: str, issue: str, reason: str) -> None:
        _add(candidates, issues, reasons, level, issue, reason)

    if not target:
        row["severity"] = "invalid"
        issues.append("empty_aedebug_target")
        reasons.append("无法解析 AeDebug 调试器路径（失效/损坏，不计入风险等级）")
        return _finish(row)
    if remote:
        add("high", "remote_aedebug_debugger",
            f"AeDebug 调试器指向 UNC/远程/URL 路径，进程崩溃时可能执行远程载荷：{target}")
    if basename in _SCRIPT_HOSTS:
        add("high", "script_aedebug_debugger",
            f"AeDebug 调试器指向脚本宿主/命令解释器而非调试器：{raw}")
    if staging:
        if exists is True:
            add("critical", "aedebug_temp_debugger",
                f"AeDebug 调试器位于临时/下载/公共可写目录且文件存在，崩溃时可能执行恶意程序：{target}")
        else:
            add("medium", "aedebug_stale_temp_path",
                f"AeDebug 调试器位于临时/公共可写目录但文件不存在，可能被预置同名程序：{target}")
    elif user_writable:
        if exists is True:
            add("high", "aedebug_user_writable_debugger",
                f"AeDebug 调试器位于用户可写目录且文件存在，进程崩溃时可能执行未授权程序：{target}")
        else:
            add("medium", "aedebug_stale_user_path",
                f"AeDebug 调试器位于用户可写目录但文件不存在，存在被预置同名程序的风险：{target}")
    elif unqualified:
        add("low", "unqualified_aedebug_path",
            f"AeDebug 调试器使用未限定文件名，依赖系统搜索顺序：{target}")
    elif not trusted:
        if exists is True:
            add("medium", "aedebug_nonstandard_path",
                f"AeDebug 调试器位于非系统/非 Program Files 的自定义目录：{target}，请确认来源")
        else:
            add("low", "aedebug_missing_debugger",
                f"AeDebug 配置的调试器不存在（残留配置）：{target}")
    elif exists is False:
        add("low", "aedebug_missing_debugger",
            f"AeDebug 配置的调试器位于受信任目录但文件不存在（残留配置）：{target}")
    elif basename in _KNOWN_DEBUGGERS:
        reasons.append(f"使用受信任的崩溃调试器：{target}")
    else:
        add("low", "custom_aedebug_debugger",
            f"AeDebug 配置了非默认调试器（位于受信任目录）：{target}，请确认是否由调试工具安装")
    row["severity"] = max(candidates, key=lambda item: _SEVERITY_RANK.get(item, 0)) if candidates else "none"
    return _finish(row)


def analyze_wer_localdump(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 WER LocalDumps 转储配置记录；可离线传入 exists。"""
    if not isinstance(record, dict):
        raise TypeError("WER LocalDumps 记录必须是字典")
    name = str(record.get("name") or "LocalDumps").strip() or "LocalDumps"
    location = str(record.get("location") or "").strip()
    raw = str(record.get("dump_folder", record.get("value", "")) or "").strip()
    dump_type = record.get("dump_type")
    dump_count = record.get("dump_count")
    configured = record.get("configured")
    scope = str(record.get("scope") or ("image" if record.get("image_name") else "global")).strip()
    image_name = str(record.get("image_name") or "").strip()
    row = _base_row("wer_localdump", name, location)
    row["scope"] = scope
    row["image_name"] = image_name
    row["configured"] = configured is True or (
        configured is None and (bool(raw) or dump_type is not None or dump_count is not None))
    if configured is False:
        row["reasons"].append("未配置 WER 本地崩溃转储（系统默认）")
        return _finish(row)
    parts = []
    if raw:
        parts.append(f"DumpFolder={raw}")
    if dump_type is not None:
        parts.append(f"DumpType={dump_type}")
    if dump_count is not None:
        parts.append(f"DumpCount={dump_count}")
    row["value"] = " · ".join(parts) or "（空）"
    if not raw and dump_type is None and dump_count is None:
        row["severity"] = "invalid"
        row["issues"].append("empty_wer_configuration")
        row["reasons"].append("WER 本地转储配置为空（失效/损坏，不计入风险等级）")
        return _finish(row)
    candidates: list[str] = []
    issues = row["issues"]
    reasons = row["reasons"]

    def add(level: str, issue: str, reason: str) -> None:
        _add(candidates, issues, reasons, level, issue, reason)

    if not raw:
        add("low", "wer_localdump_without_folder",
            "已配置 WER 本地转储但未指定 DumpFolder，将写入默认用户 CrashDumps 目录")
        row["severity"] = "low"
        return _finish(row)
    info = normalize_driver_path(raw)
    target = info["path"]
    remote = bool(info["remote_path"])
    unqualified = bool(info["unqualified"])
    exists = _resolve_exists(record, target, remote=remote, unqualified=unqualified, is_dir=True)
    user_writable = bool(target and not remote and not unqualified and _is_user_writable_path(target))
    staging = bool(target and not remote and not unqualified and _is_staging_path(target))
    trusted = bool(target and not remote and _is_trusted_install_path(target))
    row.update({
        "target": target, "value": row["value"], "remote_path": remote, "exists": exists,
        "user_writable": user_writable, "staging_path": staging, "trusted_path": trusted,
    })
    if not target:
        row["severity"] = "invalid"
        issues.append("empty_wer_folder")
        reasons.append("无法解析 WER DumpFolder 路径（失效/损坏，不计入风险等级）")
        return _finish(row)
    image_base = ntpath.basename(image_name or name).lower()
    sensitive_image = image_base in _SENSITIVE_IMAGE_NAMES
    if remote:
        add("high", "remote_wer_dump_folder",
            f"WER 本地转储目录指向 UNC/远程/URL 路径，崩溃内存转储可能泄露到远程位置：{target}")
    elif unqualified:
        add("low", "unqualified_wer_folder",
            f"WER 本地转储目录使用相对/未限定路径：{target}")
    elif scope == "image" and not sensitive_image:
        # 第三方程序为自身映像配置转储是常见行为；只对公共/临时目录和远程路径提示，避免误报。
        if staging:
            add("low", "wer_image_dump_public_folder",
                f"按映像 LocalDumps（仅影响 {image_base or name}）把崩溃转储写入公共/临时目录，"
                f"其他用户可能读取其中数据：{target}")
        else:
            reasons.append(f"按映像 LocalDumps 配置（仅影响 {image_base or name}），"
                           f"属于应用程序自行管理的崩溃转储配置：{target}")
    elif staging:
        add("high", "wer_dump_staging_folder",
            f"WER 本地转储目录位于临时/下载/公共可写目录，崩溃转储可能被低权限用户读取：{target}")
    elif _is_local_crashdumps_folder(target):
        add("low", "wer_dump_user_crashdumps",
            f"WER 本地转储写入当前用户标准 CrashDumps 目录，请确认是否为本人配置：{target}")
    elif user_writable:
        add("high", "wer_dump_user_writable_folder",
            f"WER 本地转储目录位于用户可写目录，"
            f"{'系统/高权限进程 ' + image_base if scope == 'image' else '特权进程'}崩溃转储可能被未授权读取：{target}")
    elif not trusted:
        add("medium", "wer_dump_nonstandard_folder",
            f"WER 本地转储目录位于非系统/非 ProgramData 的自定义位置：{target}，请确认来源")
    elif _is_standard_wer_folder(target):
        reasons.append(f"使用标准 WER 转储目录：{target}")
    elif exists is False:
        add("low", "wer_dump_folder_missing",
            f"WER 本地转储目录不存在（残留配置）：{target}")
    else:
        add("low", "custom_wer_dump_folder",
            f"WER 本地转储目录位于受信任目录但不是标准 WER 路径：{target}，请确认来源")
    row["severity"] = max(candidates, key=lambda item: _SEVERITY_RANK.get(item, 0)) if candidates else "none"
    return _finish(row)


def analyze_boot_execute(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 BootExecute 启动项记录；可离线传入 exists。"""
    if not isinstance(record, dict):
        raise TypeError("BootExecute 记录必须是字典")
    name = str(record.get("name") or "BootExecute").strip() or "BootExecute"
    location = str(record.get("location") or f"HKLM\\{SESSION_MANAGER_KEY}\\BootExecute").strip()
    raw = str(record.get("value", record.get("command", "")) or "").strip()
    row = _base_row("boot_execute", name, location)
    configured = record.get("configured")
    row["configured"] = configured is True or (configured is None and bool(raw))
    if not raw:
        row["value"] = "（空）"
        if configured is False:
            row["reasons"].append("未配置额外 BootExecute 启动执行项（系统默认）")
            return _finish(row)
        row["severity"] = "invalid"
        row["issues"].append("empty_boot_execute")
        row["reasons"].append("BootExecute 条目为空（失效/损坏，不计入风险等级）")
        return _finish(row)
    row["value"] = raw
    if _AUTOCHK_RE.match(raw):
        row["reasons"].append("Windows 默认启动时自动磁盘检查（autocheck autochk）")
        return _finish(row)
    info = normalize_driver_path(raw)
    target = info["path"]
    args = info["arguments"]
    remote = bool(info["remote_path"])
    unqualified = bool(info["unqualified"])
    exists = _resolve_exists(record, target, remote=remote, unqualified=unqualified)
    user_writable = bool(target and not remote and not unqualified and _is_user_writable_path(target))
    staging = bool(target and not remote and not unqualified and _is_staging_path(target))
    trusted = bool(target and not remote and _is_trusted_install_path(target))
    row.update({
        "target": target, "arguments": args, "remote_path": remote, "exists": exists,
        "user_writable": user_writable, "staging_path": staging, "trusted_path": trusted,
    })
    basename = ntpath.basename(target).lower() if target else ""
    candidates: list[str] = []
    issues = row["issues"]
    reasons = row["reasons"]

    def add(level: str, issue: str, reason: str) -> None:
        _add(candidates, issues, reasons, level, issue, reason)

    if not target:
        row["severity"] = "invalid"
        issues.append("empty_boot_target")
        reasons.append("无法解析 BootExecute 条目（失效/损坏，不计入风险等级）")
        return _finish(row)
    if remote:
        add("high", "remote_boot_execute_entry",
            f"BootExecute 指向 UNC/远程/URL 路径，系统启动阶段可能执行远程载荷：{target}")
    if basename in _SCRIPT_HOSTS:
        add("high", "script_boot_execute_entry",
            f"BootExecute 指向脚本宿主/命令解释器而非原生启动程序：{raw}")
    if staging:
        if exists is True:
            add("critical", "boot_execute_temp_entry",
                f"BootExecute 条目位于临时/下载/公共可写目录且文件存在，可能以系统权限在启动阶段执行：{target}")
        else:
            add("medium", "boot_execute_stale_temp_path",
                f"BootExecute 条目位于临时/公共可写目录但文件不存在，可能被预置同名程序：{target}")
    elif user_writable:
        if exists is True:
            add("critical", "boot_execute_user_writable_entry",
                f"BootExecute 条目位于用户可写目录且文件存在，可能以系统权限在启动阶段执行：{target}")
        else:
            add("medium", "boot_execute_stale_user_path",
                f"BootExecute 条目位于用户可写目录但文件不存在，存在被预置同名程序的风险：{target}")
    elif unqualified:
        add("low", "unqualified_boot_entry",
            f"BootExecute 使用未限定文件名：{target}")
    elif not trusted:
        if exists is True:
            add("medium", "boot_execute_nonstandard_path",
                f"BootExecute 配置了非系统/非 Program Files 的自定义原生程序：{target}，请确认来源")
        else:
            add("low", "boot_execute_missing_entry",
                f"BootExecute 配置的原生程序不存在（残留配置）：{target}")
    elif exists is False:
        add("low", "boot_execute_missing_entry",
            f"BootExecute 配置的原生程序位于受信任目录但文件不存在（残留配置）：{target}")
    else:
        add("low", "custom_boot_execute_entry",
            f"BootExecute 配置了非默认启动阶段原生程序：{target}，请确认是否由可信安全/维护工具安装")
    row["severity"] = max(candidates, key=lambda item: _SEVERITY_RANK.get(item, 0)) if candidates else "none"
    return _finish(row)


def analyze_injection_record(record: dict[str, Any]) -> dict[str, Any]:
    """按 kind 分派分析一条注入/调试配置记录。"""
    if not isinstance(record, dict):
        raise TypeError("记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "appcert_dll":
        return analyze_appcert_dll(record)
    if kind == "aedebug":
        return analyze_aedebug(record)
    if kind == "wer_localdump":
        return analyze_wer_localdump(record)
    if kind == "boot_execute":
        return analyze_boot_execute(record)
    name = str(record.get("name") or "").strip()
    location = str(record.get("location") or "").strip()
    row = _base_row(kind or "unknown", name, location)
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append(f"未知的注入/调试配置类型：{kind or '（空）'}（失效/损坏，不计入风险等级）")
    return _finish(row)


def _access_read(view: str = "64") -> int:
    access = winreg.KEY_READ  # type: ignore[union-attr]
    if view == "64" and hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _query_value(root: Any, path: str, name: str, view: str = "64") -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, _access_read(view)) as key:
            value, _kind = winreg.QueryValueEx(key, name)
            return value
    except OSError:
        return None


def _enum_values(root: Any, path: str, view: str = "64") -> list[tuple[str, Any]]:
    if winreg is None:
        return []
    out: list[tuple[str, Any]] = []
    try:
        with winreg.OpenKey(root, path, 0, _access_read(view)) as key:
            count = winreg.QueryInfoKey(key)[1]
            for index in range(count):
                try:
                    name, value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                out.append((name, value))
    except OSError:
        return []
    return out


def _enum_subkeys(root: Any, path: str, view: str = "64") -> list[str]:
    if winreg is None:
        return []
    out: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, _access_read(view)) as key:
            count = winreg.QueryInfoKey(key)[0]
            for index in range(count):
                try:
                    out.append(winreg.EnumKey(key, index))
                except OSError:
                    break
    except OSError:
        return []
    return out


def enumerate_injection_records() -> list[dict[str, Any]]:
    """只读枚举 AppCertDlls/AeDebug/WER LocalDumps/BootExecute 配置，不修改系统。"""
    if os.name != "nt" or winreg is None:
        return []
    records: list[dict[str, Any]] = []
    try:
        hklm = winreg.HKEY_LOCAL_MACHINE
        hkcu = winreg.HKEY_CURRENT_USER
    except AttributeError:  # pragma: no cover
        return []

    # 1) AppCertDlls：每个值对应一个 DLL，空/缺失视为未配置。
    appcert_records: list[dict[str, Any]] = []
    for value_name, value in _enum_values(hklm, APPCERT_KEY, "64"):
        if isinstance(value, str) and value.strip():
            label = value_name or "Default"
            appcert_records.append({
                "kind": "appcert_dll",
                "name": label,
                "value": value,
                "configured": True,
                "location": f"HKLM\\{APPCERT_KEY}\\{label}",
            })
    if not appcert_records:
        appcert_records.append({
            "kind": "appcert_dll", "name": "AppCertDlls", "value": "",
            "configured": False, "location": f"HKLM\\{APPCERT_KEY}",
        })
    records.extend(appcert_records)

    # 2) AeDebug：HKLM 64/32 位与当前用户；未配置时保留一条正常占位项。
    for label, hive_name, path, view in AEDEBUG_SLOTS:
        root = hkcu if hive_name == "HKCU" else hklm
        value = _query_value(root, path, "Debugger", view)
        if isinstance(value, str) and value.strip():
            records.append({
                "kind": "aedebug", "name": label, "value": value, "configured": True,
                "location": f"{hive_name}\\{path}\\Debugger",
            })
        else:
            records.append({
                "kind": "aedebug", "name": label, "value": "", "configured": False,
                "location": f"{hive_name}\\{path}",
            })

    # 3) WER LocalDumps：全局值 + 按映像子键；未配置时保留一条正常占位项。
    for label, path, view in WER_LOCALDUMP_SLOTS:
        prefix = f"HKLM\\{path}"
        made = 0
        values = dict(_enum_values(hklm, path, view))
        folder = values.get("DumpFolder", "")
        dtype = values.get("DumpType")
        dcount = values.get("DumpCount")
        if (isinstance(folder, str) and folder.strip()) or dtype is not None or dcount is not None:
            records.append({
                "kind": "wer_localdump", "name": label, "scope": "global",
                "dump_folder": str(folder or ""), "dump_type": dtype, "dump_count": dcount,
                "configured": True, "location": prefix,
            })
            made += 1
        for sub in _enum_subkeys(hklm, path, view):
            subpath = f"{path}\\{sub}"
            sub_values = dict(_enum_values(hklm, subpath, view))
            sub_folder = sub_values.get("DumpFolder", "")
            sub_type = sub_values.get("DumpType")
            sub_count = sub_values.get("DumpCount")
            if ((isinstance(sub_folder, str) and sub_folder.strip())
                    or sub_type is not None or sub_count is not None):
                records.append({
                    "kind": "wer_localdump", "name": f"{label} · {sub}",
                    "scope": "image", "image_name": sub,
                    "dump_folder": str(sub_folder or ""), "dump_type": sub_type,
                    "dump_count": sub_count, "configured": True,
                    "location": f"HKLM\\{subpath}",
                })
                made += 1
        if made == 0:
            records.append({
                "kind": "wer_localdump", "name": label, "scope": "global", "dump_folder": "",
                "configured": False, "location": prefix,
            })

    # 4) BootExecute：启动阶段原生程序列表；默认 autocheck 单独成一条正常项。
    raw_boot = _query_value(hklm, SESSION_MANAGER_KEY, "BootExecute", "64")
    entries: list[str] = []
    if isinstance(raw_boot, (list, tuple)):
        entries = [str(item).strip() for item in raw_boot if str(item).strip()]
    elif isinstance(raw_boot, str) and raw_boot.strip():
        entries = [raw_boot.strip()]
    boot_location = f"HKLM\\{SESSION_MANAGER_KEY}\\BootExecute"
    if entries:
        for entry in entries:
            records.append({
                "kind": "boot_execute", "name": "BootExecute", "value": entry,
                "configured": True, "location": boot_location,
            })
    else:
        records.append({
            "kind": "boot_execute", "name": "BootExecute", "value": "",
            "configured": False, "location": boot_location,
        })
    return records


def audit_injection_settings(records: list[dict[str, Any]] | None = None, *,
                             limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检注入/调试配置面；传入 ``records`` 可离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持注入/调试配置巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_injection_records()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    analyzed: list[dict[str, Any]] = []
    for record in records or []:
        if not isinstance(record, dict):
            continue
        try:
            analyzed.append(analyze_injection_record(record))
        except Exception:  # noqa: BLE001 - 单条损坏记录不影响整体巡检
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["location"].lower(), row["kind"], row["name"].lower()))
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "by_severity": by_severity,
        "note": "只读检查 AppCertDlls、AeDebug、WER LocalDumps 与 BootExecute 配置，"
                "不修改注册表、不加载 DLL、不执行调试器、不触发崩溃转储、不联网。",
    }
