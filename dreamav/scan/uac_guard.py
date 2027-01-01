"""UAC 提权面与辅助功能程序劫持只读巡检（新防护项目）。

只读检查两类常被用于 UAC 绕过、提权与登录界面后门的系统配置面：

- ``HKCU\\Software\\Classes`` 下高风险文件类型/协议（``ms-settings``、``mscfile``、
  ``exefile``、``cmdfile``、``batfile``、``piffile``、``comfile``、``scrfile``、
  ``lnkfile``、``Folder``、``*``）的 ``shell\\open|runas\\command`` 覆盖，以及
  HKLM ``ms-settings`` 协议命令；识别与系统默认不一致、指向用户可写/临时/远程
  路径、脚本宿主或可疑参数的命令；
- Windows 登录界面可调用的辅助功能系统程序（``sethc.exe``、``osk.exe``、
  ``utilman.exe``、``magnify.exe``、``narrator.exe``、``AtBroker.exe``、
  ``DisplaySwitch.exe``、``charmap.exe``）：检查是否存在、是否通过 Windows
  catalog 签名校验、发布者与 PE 版本 ``OriginalFilename`` 是否匹配，识别被
  ``cmd.exe`` 等程序替换的粘滞键后门。

本模块只读注册表、文件属性与签名信息，不修改注册表、不替换/删除文件、
不执行命令、不启停服务、不联网。
"""
from __future__ import annotations

import ctypes
import ntpath
import os
import re
import struct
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
    "uac_class_override": "UAC/Shell 命令覆盖",
    "accessibility_binary": "辅助功能系统程序",
}
MS_SETTINGS_GUID = "{4ed3a719-cea8-4bd9-910d-e252f997afc2}"
FOLDER_DELEGATE_GUID = "{11dbb47c-a525-400b-9e80-a54615a090c0}"
UAC_CLASS_TARGETS = (
    ("ms-settings", r"shell\open\command"),
    ("mscfile", r"shell\open\command"),
    ("mscfile", r"shell\runas\command"),
    ("exefile", r"shell\open\command"),
    ("exefile", r"shell\runas\command"),
    ("cmdfile", r"shell\open\command"),
    ("cmdfile", r"shell\runas\command"),
    ("batfile", r"shell\open\command"),
    ("batfile", r"shell\runas\command"),
    ("piffile", r"shell\open\command"),
    ("comfile", r"shell\open\command"),
    ("scrfile", r"shell\open\command"),
    ("lnkfile", r"shell\open\command"),
    ("Folder", r"shell\open\command"),
    ("*", r"shell\runas\command"),
)
_DEFAULT_COMMANDS = {
    ("exefile", r"shell\open\command"): r'"%1" %*',
    ("exefile", r"shell\runas\command"): r'"%1" %*',
    ("cmdfile", r"shell\open\command"): r'"%1" %*',
    ("batfile", r"shell\open\command"): r'"%1" %*',
    ("piffile", r"shell\open\command"): r'"%1" %*',
    ("comfile", r"shell\open\command"): r'"%1" %*',
    ("scrfile", r"shell\open\command"): r'"%1" %*',
    ("lnkfile", r"shell\open\command"): r'"%1" %*',
    ("mscfile", r"shell\open\command"): r'%SystemRoot%\system32\mmc.exe "%1" %*',
    ("mscfile", r"shell\runas\command"): r'%SystemRoot%\system32\mmc.exe "%1" %*',
    ("cmdfile", r"shell\runas\command"): r'%SystemRoot%\System32\cmd.exe /C "%1" %*',
    ("batfile", r"shell\runas\command"): r'%SystemRoot%\System32\cmd.exe /C "%1" %*',
    ("Folder", r"shell\open\command"): r"%SystemRoot%\Explorer.exe",
}
_SCRIPT_HOSTS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "wscript.exe", "wscript",
    "cscript.exe", "cscript", "mshta.exe", "mshta", "rundll32.exe", "rundll32",
    "regsvr32.exe", "regsvr32", "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "cmd.exe", "cmd", "msiexec.exe", "msiexec", "explorer.exe",
}
_SUSPICIOUS_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "certutil", "bitsadmin", "http://", "https://", "ftp://", "-enc", "-encodedcommand",
    "hidden", "downloadstring", "downloadfile", "frombase64string", "invoke-expression",
    "\\appdata\\", "%appdata%", "\\temp\\", "%temp%", "\\users\\public", "%public%",
    "cmd /c", "cmd /k", "&", "|", ">", "<",
)
# 登录界面可调用的辅助功能二进制，以及允许的版本 OriginalFilename（不同版本/本地化资源可能带 .mui）。
ACCESSIBILITY_BINARIES = {
    "sethc.exe": {"sethc.exe", "sethc.exe.mui"},
    "osk.exe": {"osk.exe", "osk.exe.mui"},
    "utilman.exe": {"utilman.exe", "utilman2.exe", "utilman2.exe.mui"},
    "magnify.exe": {"magnify.exe", "screenmagnifier.exe", "screenmagnifier.exe.mui"},
    "narrator.exe": {"narrator.exe", "sr.exe", "sr.exe.mui"},
    "AtBroker.exe": {"atbroker.exe"},
    "DisplaySwitch.exe": {"displayswitch.exe", "displayswitch.exe.mui"},
    "charmap.exe": {"charmap.exe", "charmap.exe.mui"},
}
_ALLOWED_ORIGINALS = {
    key.lower(): {value.lower() for value in values}
    for key, values in ACCESSIBILITY_BINARIES.items()
}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}


def _system_root() -> str:
    return os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"


def _system32() -> str:
    return ntpath.join(_system_root(), "System32")


def _norm_command(value: str) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip()).lower()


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
        "present": False,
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


def _expected_delegate(progid: str, subkey: str) -> str:
    if progid.lower() == "ms-settings":
        return MS_SETTINGS_GUID
    if progid.lower() == "folder" and subkey.lower() == r"shell\open\command":
        return FOLDER_DELEGATE_GUID
    return ""


def _expected_command(progid: str, subkey: str, record: dict[str, Any]) -> str:
    if "expected_command" in record and record.get("expected_command") is not None:
        return str(record.get("expected_command") or "")
    return _DEFAULT_COMMANDS.get((progid, subkey), "")


def _analyze_override_command(row: dict[str, Any], raw: str, candidates: list[str],
                              issues: list[str], reasons: list[str]) -> None:
    def add(level: str, issue: str, reason: str) -> None:
        _add(candidates, issues, reasons, level, issue, reason)

    info = normalize_driver_path(raw)
    target = info["path"]
    args = info["arguments"]
    remote = bool(info["remote_path"])
    unqualified = bool(info["unqualified"])
    if remote or unqualified or not target:
        exists = None
    else:
        try:
            exists = bool(os.path.isfile(target))
        except OSError:
            exists = False
    user_writable = bool(target and not remote and not unqualified and _is_user_writable_path(target))
    staging = bool(target and not remote and not unqualified and _is_staging_path(target))
    trusted = bool(target and not remote and _is_trusted_install_path(target))
    row.update({
        "target": target, "arguments": args, "remote_path": remote, "exists": exists,
        "user_writable": user_writable, "staging_path": staging, "trusted_path": trusted,
    })
    basename = ntpath.basename(target).lower() if target else ""
    lower_raw = raw.lower()
    if not target:
        row["severity"] = "invalid"
        issues.append("empty_uac_command_target")
        reasons.append("无法解析 UAC/Shell 覆盖命令目标（失效/损坏，不计入风险等级）")
        return
    if remote:
        add("critical", "uac_remote_command",
            f"UAC/Shell 覆盖命令指向 UNC/远程/URL 路径，提权或打开文件时可能执行远程载荷：{target}")
    if basename in _SCRIPT_HOSTS:
        add("high", "suspicious_uac_shell_command",
            f"UAC/Shell 覆盖命令指向脚本宿主/命令解释器：{raw}")
    if any(token in lower_raw for token in _SUSPICIOUS_TOKENS):
        add("high", "suspicious_uac_command",
            f"UAC/Shell 覆盖命令包含可疑参数或路径：{raw}")
    if staging:
        if exists is True:
            add("critical", "uac_temp_command",
                f"UAC/Shell 覆盖命令位于临时/下载/公共可写目录且文件存在：{target}")
        else:
            add("medium", "uac_stale_temp_path",
                f"UAC/Shell 覆盖命令位于临时/公共可写目录但文件不存在，可能被预置同名程序：{target}")
    elif user_writable:
        if exists is True:
            add("critical", "uac_user_writable_command",
                f"UAC/Shell 覆盖命令位于用户可写目录且文件存在，提权/打开文件时可能执行未授权程序：{target}")
        else:
            add("medium", "uac_stale_user_path",
                f"UAC/Shell 覆盖命令位于用户可写目录但文件不存在，存在被预置同名程序的风险：{target}")
    elif unqualified:
        add("low", "unqualified_uac_command",
            f"UAC/Shell 覆盖命令使用未限定文件名：{target}")
    elif not trusted:
        if exists is True:
            add("high", "uac_custom_command",
                f"UAC/Shell 覆盖命令指向非系统/非 Program Files 的自定义路径：{target}，请确认来源")
        else:
            add("medium", "uac_missing_custom_command",
                f"UAC/Shell 覆盖命令指向自定义路径但文件不存在：{target}")
    else:
        if exists is False:
            add("low", "uac_missing_command",
                f"UAC/Shell 覆盖命令指向受信任目录但文件不存在：{target}")
        elif not candidates:
            add("medium", "uac_class_override_modified",
                f"HKCU 覆盖命令指向受信任目录但与系统默认命令不同，请确认来源：{raw}")


def analyze_uac_class_override(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 HKCU/HKLM Classes 命令覆盖记录；可离线分析。"""
    if not isinstance(record, dict):
        raise TypeError("UAC 覆盖记录必须是字典")
    progid = str(record.get("progid") or "").strip()
    subkey = str(record.get("subkey") or r"shell\open\command").strip()
    hive = str(record.get("hive") or "HKCU").strip().upper()
    location = str(record.get("location") or "").strip() or (
        f"{hive}\\Software\\Classes\\{progid}\\{subkey}")
    name = str(record.get("name") or f"{progid}\\{subkey}").strip()
    command = str(record.get("command", record.get("value", "")) or "").strip()
    delegate = str(record.get("delegate", record.get("delegate_execute", "")) or "").strip()
    present = record.get("present")
    if not isinstance(present, bool):
        present = bool(command or delegate)
    row = _base_row("uac_class_override", name, location)
    row.update({"progid": progid, "subkey": subkey, "hive": hive, "present": present,
                "command": command, "delegate": delegate})
    row["value"] = command or (f"DelegateExecute={delegate}" if delegate else "（无默认命令）")
    if not progid or not subkey:
        row["severity"] = "invalid"
        row["issues"].append("empty_uac_target")
        row["reasons"].append("UAC 覆盖记录缺少 ProgID 或子键路径（失效/损坏，不计入风险等级）")
        return _finish(row)
    if not present:
        row["reasons"].append(
            "未发现 HKCU 命令覆盖（使用系统默认）" if hive == "HKCU" else "未配置自定义命令（使用系统默认）")
        return _finish(row)
    expected_delegate = str(record.get("expected_delegate") or _expected_delegate(progid, subkey)).strip()
    expected_command = _expected_command(progid, subkey, record).strip()
    candidates: list[str] = []
    issues = row["issues"]
    reasons = row["reasons"]

    def add(level: str, issue: str, reason: str) -> None:
        _add(candidates, issues, reasons, level, issue, reason)

    is_ms_settings = progid.lower() == "ms-settings"
    if is_ms_settings:
        if command:
            add("high", "uac_ms_settings_command",
                f"ms-settings 协议存在自定义默认命令（fodhelper/computerdefaults UAC 绕过常见手法）：{command}")
            _analyze_override_command(row, command, candidates, issues, reasons)
        elif delegate and expected_delegate and delegate.lower() != expected_delegate.lower():
            add("high", "uac_delegate_override",
                f"ms-settings 协议 DelegateExecute 被改为非系统默认值：{delegate}")
        elif hive == "HKCU":
            add("medium", "uac_ms_settings_override_key",
                "HKCU 存在 ms-settings 协议覆盖键（即使内容与默认一致，也可能被用于自动提权链路，建议删除）")
        else:
            reasons.append("使用系统默认 ms-settings 协议委托（未设置自定义命令）")
        row["severity"] = max(candidates, key=lambda item: _SEVERITY_RANK.get(item, 0)) if candidates else "none"
        return _finish(row)

    command_matches_default = bool(expected_command) and _norm_command(command) == _norm_command(expected_command)
    delegate_matches = (not delegate) or (not expected_delegate) or (delegate.lower() == expected_delegate.lower())
    if command and command_matches_default and delegate_matches:
        row["reasons"].append("HKCU 覆盖命令与系统默认命令一致")
        return _finish(row)
    if delegate and not delegate_matches:
        add("high", "uac_delegate_override",
            f"DelegateExecute 被改为非系统默认值：{delegate}")
    if not command:
        if not candidates:
            add("medium", "uac_empty_class_override",
                f"{hive} 创建了空的 {progid}\\{subkey} 覆盖键（无默认命令），疑似被篡改或残留")
        row["severity"] = max(candidates, key=lambda item: _SEVERITY_RANK.get(item, 0)) if candidates else "none"
        return _finish(row)
    _analyze_override_command(row, command, candidates, issues, reasons)
    row["severity"] = max(candidates, key=lambda item: _SEVERITY_RANK.get(item, 0)) if candidates else "none"
    return _finish(row)


def _file_version_string(path: str, key: str = "OriginalFilename") -> str:
    """通过 version.dll 读取 PE 版本资源的字符串字段（只读，不加载/执行文件）。"""
    if os.name != "nt" or not path or not os.path.isfile(path):
        return ""
    try:
        version = ctypes.WinDLL("version", use_last_error=True)
        version.GetFileVersionInfoSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        version.GetFileVersionInfoSizeW.restype = ctypes.c_uint32
        version.GetFileVersionInfoW.argtypes = [
            ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        version.GetFileVersionInfoW.restype = ctypes.c_int
        version.VerQueryValueW.argtypes = [
            ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint32)]
        version.VerQueryValueW.restype = ctypes.c_int
        handle = ctypes.c_uint32(0)
        size = version.GetFileVersionInfoSizeW(path, ctypes.byref(handle))
        if not size:
            return ""
        buf = ctypes.create_string_buffer(size)
        if not version.GetFileVersionInfoW(path, 0, size, buf):
            return ""
        trans_ptr = ctypes.c_void_p()
        trans_len = ctypes.c_uint32(0)
        if not version.VerQueryValueW(
                buf, r"\VarFileInfo\Translation", ctypes.byref(trans_ptr), ctypes.byref(trans_len)):
            return ""
        if not trans_ptr.value or trans_len.value < 4:
            return ""
        lang, codepage = struct.unpack("<HH", ctypes.string_at(trans_ptr.value, 4))
        query = f"\\StringFileInfo\\{lang:04x}{codepage:04x}\\{key}"
        val_ptr = ctypes.c_void_p()
        val_len = ctypes.c_uint32(0)
        if not version.VerQueryValueW(buf, query, ctypes.byref(val_ptr), ctypes.byref(val_len)):
            return ""
        if not val_ptr.value:
            return ""
        # VerQueryValue 对字符串返回的 puLen 是字符数（不含结尾 NUL）。
        return str(ctypes.wstring_at(val_ptr.value, int(val_len.value))).strip("\x00").strip()
    except Exception:  # noqa: BLE001 - 版本资源读取失败不影响签名判定
        return ""


def _catalog_ok(path: str) -> bool:
    try:
        from .trusted_signers import catalog_trusted

        return bool(catalog_trusted(path))
    except Exception:  # noqa: BLE001
        return False


def _company_name(path: str) -> str:
    try:
        from .file_meta import company_name

        return str(company_name(path) or "")
    except Exception:  # noqa: BLE001
        return ""


def analyze_accessibility_binary(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条辅助功能系统程序记录；可离线传入 exists/catalog_ok/company/original_filename。"""
    if not isinstance(record, dict):
        raise TypeError("辅助功能程序记录必须是字典")
    name = str(record.get("name") or "").strip()
    if not name:
        row = _base_row("accessibility_binary", "", "")
        row["severity"] = "invalid"
        row["issues"].append("empty_accessibility_name")
        row["reasons"].append("辅助功能程序记录缺少文件名（失效/损坏，不计入风险等级）")
        return _finish(row)
    base_name = ntpath.basename(name)
    path = str(record.get("path") or ntpath.join(_system32(), base_name)).strip()
    exists_raw = record.get("exists")
    if isinstance(exists_raw, bool):
        exists = exists_raw
    else:
        try:
            exists = bool(os.path.isfile(path))
        except OSError:
            exists = False
    row = _base_row("accessibility_binary", base_name, path)
    row.update({"path": path, "exists": exists, "value": path})
    if not exists:
        row["severity"] = "low"
        row["issues"].append("accessibility_binary_missing")
        row["reasons"].append(
            f"系统辅助功能程序不存在：{path}（可能被删除或未安装该可选组件；若系统原有该文件请排查篡改）")
        return _finish(row)
    catalog_raw = record.get("catalog_ok")
    if isinstance(catalog_raw, bool):
        catalog_ok = catalog_raw
    else:
        catalog_ok = _catalog_ok(path)
    company = str(record.get("company") or "").strip()
    if not company and os.path.isfile(path):
        company = _company_name(path)
    original = str(record.get("original_filename") or "").strip()
    if not original and os.path.isfile(path):
        original = _file_version_string(path, "OriginalFilename")
    row.update({"catalog_ok": catalog_ok, "company": company, "original_filename": original})
    candidates: list[str] = []
    issues = row["issues"]
    reasons = row["reasons"]

    def add(level: str, issue: str, reason: str) -> None:
        _add(candidates, issues, reasons, level, issue, reason)

    if catalog_ok is False:
        add("critical", "accessibility_binary_not_verified",
            f"辅助功能系统程序未通过 Windows catalog 签名校验，可能已被替换或修改：{path}")
    if company and "microsoft" not in company.lower():
        add("high", "accessibility_publisher_mismatch",
            f"辅助功能系统程序发布者为 {company}，不是 Microsoft：{path}")
    allowed = _ALLOWED_ORIGINALS.get(base_name.lower(), {base_name.lower()})
    if original and original.lower() not in allowed:
        add("high", "accessibility_identity_mismatch",
            f"辅助功能系统程序版本标识 OriginalFilename={original} 与预期 {base_name} 不符，"
            f"疑似被其他程序替换（例如 cmd.exe 伪装为粘滞键后门）：{path}")
    if not candidates:
        row["reasons"].append(
            f"Windows catalog 签名校验通过，版本标识与发布者正常（{company or 'Microsoft'}）：{base_name}")
    row["severity"] = max(candidates, key=lambda item: _SEVERITY_RANK.get(item, 0)) if candidates else "none"
    return _finish(row)


def analyze_uac_record(record: dict[str, Any]) -> dict[str, Any]:
    """按 kind 分派分析一条 UAC/辅助功能记录。"""
    if not isinstance(record, dict):
        raise TypeError("记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "uac_class_override":
        return analyze_uac_class_override(record)
    if kind == "accessibility_binary":
        return analyze_accessibility_binary(record)
    name = str(record.get("name") or "").strip()
    location = str(record.get("location") or "").strip()
    row = _base_row(kind or "unknown", name, location)
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append(f"未知的 UAC/辅助功能记录类型：{kind or '（空）'}（失效/损坏，不计入风险等级）")
    return _finish(row)


def _access_read(view: str = "64") -> int:
    access = winreg.KEY_READ  # type: ignore[union-attr]
    if view == "32" and hasattr(winreg, "KEY_WOW64_32KEY"):
        access |= winreg.KEY_WOW64_32KEY
    elif view == "64" and hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _read_class_key(root: Any, progid: str, subkey: str, view: str = "64") -> tuple[bool, str, str]:
    """读取 Classes\\ProgID\\shell\\...\\command 的默认值与 DelegateExecute。"""
    if winreg is None:
        return False, "", ""
    path = f"Software\\Classes\\{progid}\\{subkey}"
    try:
        with winreg.OpenKey(root, path, 0, _access_read(view)) as key:
            values: dict[str, Any] = {}
            count = winreg.QueryInfoKey(key)[1]
            for index in range(count):
                try:
                    name, value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                values[name] = value
            command = values.get("", "")
            delegate = values.get("DelegateExecute", "")
            return True, str(command or "").strip(), str(delegate or "").strip()
    except OSError:
        return False, "", ""


def _enumerate_uac_override_records() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if winreg is None:
        return records
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER

    # HKLM ms-settings 协议命令：系统默认只有 DelegateExecute，默认命令应为空。
    present64, cmd64, del64 = _read_class_key(hklm, "ms-settings", r"shell\open\command", "64")
    present = present64
    cmd, delegate, view = cmd64, del64, "64"
    if not present:
        present32, cmd32, del32 = _read_class_key(hklm, "ms-settings", r"shell\open\command", "32")
        if present32:
            present, cmd, delegate, view = True, cmd32, del32, "32"
    records.append({
        "kind": "uac_class_override", "hive": "HKLM", "progid": "ms-settings",
        "subkey": r"shell\open\command", "present": present, "command": cmd,
        "delegate": delegate, "expected_command": "",
        "expected_delegate": MS_SETTINGS_GUID,
        "location": f"HKLM\\Software\\Classes\\ms-settings\\shell\\open\\command",
        "name": "HKLM\\ms-settings\\shell\\open\\command",
    })

    for progid, subkey in UAC_CLASS_TARGETS:
        # 预期默认值从 HKLM 读取（同 ProgID/子键），读不到则回退内置默认。
        _, hklm_cmd, hklm_del = _read_class_key(hklm, progid, subkey, "64")
        expected_cmd = hklm_cmd if hklm_cmd else _DEFAULT_COMMANDS.get((progid, subkey), "")
        expected_del = hklm_del or _expected_delegate(progid, subkey)
        candidates: list[tuple[str, bool, str, str]] = []
        for view_name in ("64", "32"):
            present_v, cmd_v, del_v = _read_class_key(hkcu, progid, subkey, view_name)
            if present_v:
                candidates.append((view_name, True, cmd_v, del_v))
        if not candidates:
            # 64 位视图下键不存在且 32 位也没有：记录为未配置占位项。
            records.append({
                "kind": "uac_class_override", "hive": "HKCU", "progid": progid,
                "subkey": subkey, "present": False, "command": "", "delegate": "",
                "expected_command": expected_cmd, "expected_delegate": expected_del,
                "location": f"HKCU\\Software\\Classes\\{progid}\\{subkey}",
                "name": f"HKCU\\{progid}\\{subkey}",
            })
            continue
        seen: set[tuple[str, str]] = set()
        for view_name, present_v, cmd_v, del_v in candidates:
            marker = (cmd_v.strip().lower(), del_v.strip().lower())
            if marker in seen and len(candidates) > 1:
                continue
            seen.add(marker)
            records.append({
                "kind": "uac_class_override", "hive": "HKCU", "progid": progid,
                "subkey": subkey, "present": present_v, "command": cmd_v,
                "delegate": del_v, "expected_command": expected_cmd,
                "expected_delegate": expected_del,
                "location": f"HKCU\\Software\\Classes\\{progid}\\{subkey}"
                            + (f"（{'32' if view_name == '32' else '64'} 位视图）" if len(candidates) > 1 else ""),
                "name": f"HKCU\\{progid}\\{subkey}",
            })
    return records


def enumerate_uac_records() -> list[dict[str, Any]]:
    """只读枚举 UAC Shell 命令覆盖与辅助功能系统程序，不修改系统。"""
    if os.name != "nt" or winreg is None:
        return []
    records = _enumerate_uac_override_records()
    for name in ACCESSIBILITY_BINARIES:
        path = ntpath.join(_system32(), name)
        exists = False
        try:
            exists = bool(os.path.isfile(path))
        except OSError:
            exists = False
        record: dict[str, Any] = {
            "kind": "accessibility_binary", "name": name, "path": path, "exists": exists,
        }
        if exists:
            record["catalog_ok"] = _catalog_ok(path)
            record["company"] = _company_name(path)
            record["original_filename"] = _file_version_string(path, "OriginalFilename")
        records.append(record)
    return records


def audit_uac_hijacks(records: list[dict[str, Any]] | None = None, *,
                      limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 UAC/Shell 命令覆盖与辅助功能程序；传入 ``records`` 可离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持 UAC/辅助功能巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_uac_records()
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
            analyzed.append(analyze_uac_record(record))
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
        "uac_override_count": sum(1 for row in analyzed if row["kind"] == "uac_class_override"),
        "accessibility_binary_count": sum(1 for row in analyzed if row["kind"] == "accessibility_binary"),
        "note": "只读检查 HKCU/HKLM 高风险文件类型/协议 Shell 命令覆盖与 Windows 辅助功能系统程序"
                "签名/版本身份，不修改注册表、不替换或删除文件、不执行命令、不联网。",
    }
