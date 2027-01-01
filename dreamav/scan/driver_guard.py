"""Windows 内核/文件系统驱动服务只读巡检（新防护项目）。

只读枚举 ``HKLM\\SYSTEM\\CurrentControlSet\\Services`` 中类型为内核驱动（1）、
文件系统驱动（2）或文件系统识别器驱动（8）的服务，检查 ``ImagePath``、``Start``
与本地文件是否存在，**不加载/卸载驱动、不启动/停止服务、不修改注册表、不联网**。

风险规则：
- ImagePath 位于 Temp / Downloads / Users\\Public 等暂存/公共可写目录：文件存在 critical
  （恶意驱动落地并注册服务持久化），文件不存在 medium（残留服务项，目录仍可被低权限用户写入）；
- ImagePath 位于用户配置目录（AppData、Users\\<用户> 等）：文件存在 high，文件不存在 medium；
- ImagePath 为 UNC/远程/URL 路径：high；
- ImagePath 使用脚本宿主/命令解释器，或内核驱动带命令行参数、非系统目录下不是 .sys 文件：high；
- 文件存在且位于非系统、非 Program Files/ProgramData 的自定义目录：medium；
- 系统/Program Files 目录内驱动文件缺失：low（残留失效服务项，不计风险）；
- 未限定路径（依赖系统搜索顺序）：low；
- 已禁用（Start=4）且未命中路径风险：low（仅记录）；
- 缺少 ImagePath/服务类型未知：invalid（失效/损坏，不计风险）；
- 系统目录、Program Files、DriverStore 内的正常驱动为 none。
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

KIND_LABELS = {"driver_service": "驱动服务"}
SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
SERVICE_TYPES = {1: "内核驱动", 2: "文件系统驱动", 8: "文件系统识别器驱动"}
START_LABELS = {0: "Boot 启动", 1: "System 启动", 2: "自动", 3: "按需", 4: "已禁用"}
# Windows 自带的内核/文件系统驱动可能不写 ImagePath（内核按默认映像名加载），不应判为失效。
_BUILTIN_IMPLICIT_DRIVERS = frozenset({
    "beep", "cimfs", "exfat", "fastfat", "fs_rec", "msfs", "msrpc", "npfs",
    "ntfs", "null", "refs", "refsv1", "wof",
})
_SCRIPT_HOSTS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "wscript.exe", "wscript",
    "cscript.exe", "cscript", "mshta.exe", "mshta", "rundll32.exe", "rundll32",
    "regsvr32.exe", "regsvr32", "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "cmd.exe", "cmd", "svchost.exe", "services.exe",
}
_TARGET_RE = re.compile(
    r"(?i)^(.*?\.(?:sys|dll|exe|ocx|cpl|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta))(?=\s|,|$)"
)
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}


def _system_root() -> str:
    return os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"


def _norm_key(path: str) -> str:
    text = os.path.expandvars(str(path or "").strip())
    if not text:
        return ""
    try:
        return ntpath.normcase(ntpath.normpath(text))
    except (TypeError, ValueError):
        return text.lower()


def _users_root() -> str:
    profile = os.environ.get("USERPROFILE") or ""
    if profile:
        return _norm_key(ntpath.dirname(ntpath.normpath(os.path.expandvars(profile))))
    return _norm_key(r"C:\Users")


def _is_user_writable_path(path: str) -> bool:
    target = _norm_key(path)
    if not target:
        return False
    roots: list[str] = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            roots.append(_norm_key(os.path.expandvars(value)))
    profile = os.environ.get("USERPROFILE")
    if profile:
        for sub in ("Downloads", "Desktop", "Documents"):
            roots.append(_norm_key(ntpath.join(os.path.expandvars(profile), sub)))
    roots.append(_norm_key(ntpath.join(_system_root(), "Temp")))
    roots.append(_norm_key(r"C:\Users\Public"))
    roots.append(_users_root())
    for root in roots:
        if root and (target == root or target.startswith(root + os.sep)):
            return True
    return False


def _is_staging_path(path: str) -> bool:
    target = _norm_key(path)
    if not target:
        return False
    roots: list[str] = []
    for env in ("TEMP", "TMP"):
        value = os.environ.get(env)
        if value:
            roots.append(_norm_key(os.path.expandvars(value)))
    profile = os.environ.get("USERPROFILE")
    if profile:
        roots.append(_norm_key(ntpath.join(os.path.expandvars(profile), "Downloads")))
    roots.append(_norm_key(ntpath.join(_system_root(), "Temp")))
    roots.append(_norm_key(r"C:\Users\Public"))
    return any(root and (target == root or target.startswith(root + os.sep)) for root in roots)


def _is_trusted_install_path(path: str) -> bool:
    target = _norm_key(path)
    if not target:
        return False
    roots = [_norm_key(_system_root())]
    for env in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
        value = os.environ.get(env)
        if value:
            roots.append(_norm_key(value))
    # 64 位进程下 ProgramFiles 通常已指向 64 位目录，仍兼容常见绝对路径测试。
    roots.extend((r"C:\Program Files", r"C:\Program Files (x86)", r"C:\ProgramData"))
    return any(root and (target == root or target.startswith(root + os.sep)) for root in roots)


def _base_row(name: str, location: str) -> dict[str, Any]:
    return {
        "kind": "driver_service",
        "kind_label": KIND_LABELS["driver_service"],
        "name": name or "(未知驱动)",
        "location": location,
        "display_name": "",
        "service_type": None,
        "service_type_label": "",
        "start_mode": None,
        "start_label": "",
        "image_path": "",
        "arguments": "",
        "target": "",
        "value": "",
        "exists": None,
        "user_writable": False,
        "staging_path": False,
        "remote_path": False,
        "trusted_path": False,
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


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return 1 if value else 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def normalize_driver_path(raw: str) -> dict[str, Any]:
    """解析驱动 ImagePath（支持引号、\\??\\、\\SystemRoot\\、system32\\ 前缀与环境变量）。"""
    original = str(raw or "").strip()
    text = original
    args = ""
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 0:
            args = text[end + 1:].strip()
            text = text[1:end].strip()
        else:
            text = text.strip('"').strip()
    else:
        match = _TARGET_RE.match(text)
        if match:
            text = match.group(1).strip()
            args = original[match.end():].strip()
        else:
            parts = text.split(None, 1)
            text = parts[0].strip().strip('"')
            args = parts[1].strip() if len(parts) > 1 else ""
    text = os.path.expandvars(text)
    low = text.lower()
    if low.startswith("\\??\\"):
        text = text[4:]
    elif low.startswith("\\\\?\\"):
        text = text[4:]
    low = text.lower()
    if low.startswith("\\systemroot\\"):
        text = ntpath.join(_system_root(), text[12:])
    elif low.startswith("system32\\") or low.startswith("syswow64\\"):
        text = ntpath.join(_system_root(), text)
    remote = text.startswith(("\\\\", "//")) or "://" in text
    drive = bool(_DRIVE_RE.match(text))
    has_sep = ("\\" in text) or ("/" in text)
    unqualified = bool(text) and not remote and not drive and not has_sep
    return {
        "original": original,
        "path": text,
        "arguments": args,
        "remote_path": remote,
        "unqualified": unqualified,
    }


def analyze_driver_service(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条驱动服务记录；可离线传入 exists。不加载驱动、不访问服务。"""
    if not isinstance(record, dict):
        raise TypeError("驱动服务记录必须是字典")
    name = str(record.get("name") or "").strip()
    location = str(record.get("location") or "").strip() or f"HKLM\\{SERVICES_KEY}\\{name}"
    row = _base_row(name, location)
    if not name:
        row["severity"] = "invalid"
        row["issues"].append("empty_driver_name")
        row["reasons"].append("驱动服务缺少服务名（失效/损坏，不计入风险等级）")
        return _finish(row)
    service_type = _as_int(record.get("service_type", record.get("type")))
    start_mode = _as_int(record.get("start", record.get("start_mode")))
    raw_path = record.get("image_path", record.get("image", record.get("path", "")))
    raw_path = "" if raw_path is None else str(raw_path).strip()
    display_name = str(record.get("display_name") or "").strip()
    row.update({
        "display_name": display_name,
        "service_type": service_type,
        "service_type_label": SERVICE_TYPES.get(service_type, f"未知类型 {service_type}" if service_type is not None else ""),
        "start_mode": start_mode,
        "start_label": START_LABELS.get(start_mode, f"未知启动值 {start_mode}" if start_mode is not None else ""),
        "image_path": raw_path,
    })
    if service_type not in SERVICE_TYPES:
        row["severity"] = "invalid"
        row["issues"].append("unknown_driver_type")
        row["reasons"].append("未知的驱动服务类型（失效/损坏，不计入风险等级）")
        row["value"] = raw_path or "（无 ImagePath）"
        return _finish(row)
    if not raw_path:
        if name.lower() in _BUILTIN_IMPLICIT_DRIVERS:
            row["value"] = "（系统默认映像）"
            row["reasons"].append("Windows 内置驱动（未显式配置 ImagePath，由内核按默认映像名加载）")
            row["risk_reason"] = "；".join(row["reasons"])
            return _finish(row)
        row["severity"] = "invalid"
        row["issues"].append("empty_driver_image")
        row["reasons"].append("驱动服务缺少 ImagePath（失效/损坏，不计入风险等级）")
        row["value"] = "（无 ImagePath）"
        return _finish(row)
    info = normalize_driver_path(raw_path)
    target = info["path"]
    args = info["arguments"]
    remote = bool(info["remote_path"])
    unqualified = bool(info["unqualified"])
    row.update({"target": target, "arguments": args, "remote_path": remote})
    row["value"] = f"{raw_path} · {row['service_type_label']}/{row['start_label']}"
    exists_raw = record.get("exists")
    if isinstance(exists_raw, bool):
        exists: bool | None = exists_raw
    elif remote or unqualified or not target:
        exists = None
    else:
        try:
            exists = bool(os.path.isfile(target))
        except OSError:
            exists = False
    row["exists"] = exists
    user_writable = bool(target and not remote and _is_user_writable_path(target))
    staging = bool(target and not remote and _is_staging_path(target))
    trusted = bool(target and not remote and _is_trusted_install_path(target))
    row.update({"user_writable": user_writable, "staging_path": staging, "trusted_path": trusted})
    basename = ntpath.basename(target).lower() if target else ""
    ext = ntpath.splitext(target)[1].lower() if target else ""
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    if remote:
        add("high", "remote_driver_image",
            f"驱动服务 ImagePath 指向 UNC/远程/URL 路径，可能从不可信位置加载驱动：{target}")
    if target and basename in _SCRIPT_HOSTS:
        add("high", "script_driver_image",
            f"驱动服务 ImagePath 指向脚本宿主/服务宿主程序而非驱动文件，疑似服务配置被滥用：{raw_path}")
    if args and not remote and basename not in _SCRIPT_HOSTS:
        add("high", "driver_command_arguments",
            f"驱动服务 ImagePath 含额外命令行参数，内核驱动通常不应带参数，疑似服务配置被篡改：{raw_path}")
    if staging:
        if exists is True:
            add("critical", "driver_temp_image",
                f"驱动服务 ImagePath 位于临时/下载/公共可写目录且文件存在，可能被用于持久化加载恶意驱动：{target}")
        else:
            add("medium", "driver_stale_temp_path",
                f"驱动服务 ImagePath 位于临时/下载/公共可写目录但文件不存在，服务项可能是残留配置；"
                f"低权限用户仍可向该路径写入同名驱动，建议确认后清理：{target}")
    elif user_writable:
        if exists is True:
            add("high", "driver_user_writable_image",
                f"驱动服务 ImagePath 位于用户可写目录且文件存在，可能被用于加载未授权驱动：{target}")
        else:
            add("medium", "driver_stale_user_path",
                f"驱动服务 ImagePath 位于用户可写目录但文件不存在，服务项可能是残留配置，建议确认后清理：{target}")
    elif target and not remote and not trusted and ext and ext != ".sys":
        add("high", "non_sys_driver_image",
            f"非系统目录下的驱动服务 ImagePath 不是 .sys 文件，疑似服务配置被滥用：{target}")
    elif target and not remote and not trusted and not unqualified and not staging and not user_writable and not args:
        if basename in _SCRIPT_HOSTS:
            pass  # 已在上面记录
        elif ext == ".sys" and exists is True:
            add("medium", "driver_nonstandard_path",
                f"驱动服务 ImagePath 位于非系统/非 Program Files 的自定义目录：{target}，"
                "请确认是否由可信硬件/安全工具安装")
    if exists is False and target:
        if not reasons:
            add("low", "driver_image_missing",
                f"驱动服务引用的文件不存在（残留/失效服务项，不计入风险等级）：{target}")
        elif user_writable or staging:
            pass  # 已在路径规则说明文件不存在
    if unqualified and not reasons:
        add("low", "unqualified_driver_path",
            f"驱动服务 ImagePath 使用未限定路径（依赖系统搜索顺序）：{target}")
    if start_mode == 4 and not reasons:
        add("low", "disabled_driver_service",
            f"驱动服务已禁用（Start=4，仅记录）：{raw_path}")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"驱动服务位于系统/受信任目录或配置正常：{target or raw_path}")
    return _finish(row)


def analyze_driver_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("驱动巡检记录必须是字典")
    kind = str(record.get("kind") or "driver_service").strip()
    if kind != "driver_service":
        row = _base_row(str(record.get("name") or ""), str(record.get("location") or ""))
        row["severity"] = "invalid"
        row["issues"].append("unknown_kind")
        row["reasons"].append("未知的驱动巡检记录类型（失效/损坏，不计入风险等级）")
        return _finish(row)
    return analyze_driver_service(record)


def _access_read() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _query_value(key: Any, name: str) -> Any:
    try:
        return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def enumerate_driver_services() -> list[dict[str, Any]]:
    """只读枚举内核/文件系统/识别器驱动服务注册表项；不打开服务、不加载驱动。"""
    if os.name != "nt" or winreg is None:
        return []
    records: list[dict[str, Any]] = []
    hklm = winreg.HKEY_LOCAL_MACHINE
    try:
        with winreg.OpenKey(hklm, SERVICES_KEY, 0, _access_read()) as base:
            index = 0
            names: list[str] = []
            while True:
                try:
                    names.append(winreg.EnumKey(base, index))
                except OSError:
                    break
                index += 1
    except OSError:
        return []
    for name in names:
        key_path = f"{SERVICES_KEY}\\{name}"
        try:
            with winreg.OpenKey(hklm, key_path, 0, _access_read()) as key:
                service_type = _as_int(_query_value(key, "Type"))
                if service_type not in SERVICE_TYPES:
                    continue
                image_path = _query_value(key, "ImagePath")
                start_mode = _as_int(_query_value(key, "Start"))
                display_name = _query_value(key, "DisplayName")
                records.append({
                    "kind": "driver_service",
                    "name": name,
                    "display_name": str(display_name or "").strip(),
                    "service_type": service_type,
                    "start": start_mode,
                    "image_path": "" if image_path is None else str(image_path).strip(),
                    "location": f"HKLM\\{key_path}",
                })
        except OSError:
            continue
    return records


def audit_driver_services(records: list[dict[str, Any]] | None = None, *,
                          limit: int = 200, include_clean: bool = False,
                          include_low: bool = True) -> dict[str, Any]:
    """只读巡检驱动服务配置；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持驱动服务巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_driver_services()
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
            analyzed.append(analyze_driver_record(record))
        except Exception:  # noqa: BLE001
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1

    def visible(row: dict[str, Any]) -> bool:
        severity = row["severity"]
        if include_clean:
            return True
        if severity == "none":
            return False
        if severity == "low" and not include_low:
            return False
        return True

    findings = [row for row in analyzed if visible(row)]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["name"].lower()))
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
        "driver_count": len(analyzed),
        "kernel_driver_count": sum(1 for row in analyzed if row["service_type"] == 1),
        "filesystem_driver_count": sum(1 for row in analyzed if row["service_type"] == 2),
        "recognizer_driver_count": sum(1 for row in analyzed if row["service_type"] == 8),
        "note": "只读检查 Windows 内核/文件系统/识别器驱动服务的注册表 ImagePath 与 Start，"
                "识别临时/用户可写/远程/带参数/非标准路径驱动与残留失效项；"
                "不加载或卸载驱动、不启动或停止服务、不修改服务配置、不联网。",
    }
