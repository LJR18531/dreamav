"""LSA 包 / 凭据提供程序 / 打印监视器持久化只读巡检（新防护项目）。

只读检查以下高价值持久化位置，不修改注册表、不加载 DLL、不执行任何命令：
- ``HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa`` 的 ``Security Packages`` /
  ``Authentication Packages`` / ``Notification Packages``（未知/自定义安全包、
  密码通知筛选器或路径指向用户可写目录）；
- ``HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers``
  与 ``Credential Provider Filters`` 引用的 CLSID ``InprocServer32`` DLL；
- ``HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors`` 与
  ``Print\\Environments\\*\\Print Processors`` 的打印驱动 DLL。

风险判定与现有只读巡检保持一致：用户可写目录 critical，UNC/远程 high，
脚本宿主/可疑参数 high，非系统目录 medium（第三方组件需确认），系统 DLL 缺失 low，
空值/未知类型 invalid。
"""
from __future__ import annotations

import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "lsa_package": "LSA 安全/认证/通知包",
    "credential_provider": "凭据提供程序",
    "print_monitor": "打印监视器",
    "print_processor": "打印处理器",
}
LSA_KEY = r"SYSTEM\CurrentControlSet\Control\Lsa"
CREDENTIAL_PROVIDER_KEYS = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters",
)
PRINT_MONITORS_KEY = r"SYSTEM\CurrentControlSet\Control\Print\Monitors"
PRINT_ENVIRONMENTS_KEY = r"SYSTEM\CurrentControlSet\Control\Print\Environments"

# Windows 内置/常见受信任 LSA 包名（小写）；未列出的认证包标为待确认（medium），
# Notification Packages 属于密码筛选器，未列出时更严格（high）。
KNOWN_LSA_PACKAGES = {
    "kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "cloudap",
    "negoexts", "scecli", "rassfm", "sv1", "samsrv", "lsasrv", "netlogon",
    "livessp", "usblogon", "sshdpinauthlsa", "credssp", "digest", "npfs",
    "msv1_0.dll", "kerberos.dll", "schannel.dll", "wdigest.dll", "scecli.dll",
    "rassfm.dll", "sshdpinauthlsa.dll",
}
_SCRIPT_HOST_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "cmd.exe", "cmd /c", "certutil", "bitsadmin", "msiexec", "regasm", "installutil",
    "-enc", "-encodedcommand", "-windowstyle hidden", " -w hidden",
)
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}
_TARGET_RE = re.compile(r"^(.*?\.(?:dll|exe|ocx|cpl|scr|bat|cmd|ps1|vbs|js))(?:\s|$)", re.IGNORECASE)


def _is_user_writable_path(path: str) -> bool:
    if not path:
        return False
    try:
        target = os.path.normcase(os.path.abspath(os.path.expandvars(str(path))))
    except (OSError, ValueError):
        return False
    roots: list[str] = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            roots.append(os.path.normcase(os.path.abspath(value)))
    for sub in ("Downloads", "Desktop", "Documents"):
        value = os.environ.get("USERPROFILE")
        if value:
            roots.append(os.path.normcase(os.path.abspath(os.path.join(value, sub))))
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    roots.append(os.path.normcase(os.path.abspath(os.path.join(system_root, "Temp"))))
    roots.append(r"c:\users\public")
    return any(target == root or target.startswith(root + os.sep) for root in roots)


def normalize_dll_path(path: str) -> str:
    """规范化 DLL/驱动路径（支持 ``\\SystemRoot\\``、``System32\\`` 相对与裸 DLL 名）。"""
    text = str(path or "").strip().strip('"')
    if not text:
        return ""
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    low = text.lower()
    if low.startswith("\\systemroot\\") or low.startswith("%systemroot%\\"):
        text = os.path.join(system_root, text.split("\\", 1)[1])
    elif low.startswith("%windir%\\"):
        text = os.path.join(system_root, text.split("\\", 1)[1])
    elif low.startswith("system32\\"):
        text = os.path.join(system_root, "System32", text.split("\\", 1)[1])
    elif low.startswith("syswow64\\"):
        text = os.path.join(system_root, "SysWOW64", text.split("\\", 1)[1])
    text = os.path.expandvars(text)
    if text and "\\" not in text and "/" not in text and text.lower().endswith(".dll"):
        text = os.path.join(system_root, "System32", text)
    return text


def is_system_dll(path: str) -> bool:
    if not path:
        return False
    target = os.path.normcase(os.path.normpath(str(path)))
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    roots = [
        os.path.normcase(os.path.normpath(os.path.join(system_root, part)))
        for part in ("System32", "SysWOW64", "WinSxS")
    ]
    return any(target == root or target.startswith(root + os.sep) for root in roots)


def _extract_target(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if raw.startswith('"'):
        end = raw.find('"', 1)
        if end > 1:
            return raw[1:end].strip()
    match = _TARGET_RE.match(raw)
    if match:
        return match.group(1).strip().strip('"')
    return raw.split()[0].strip().strip('"')


def _suspicious_hits(text: str) -> list[str]:
    low = str(text or "").lower()
    return [token for token in _SCRIPT_HOST_TOKENS if token in low]


def _base_row(kind: str, location: str, name: str, target: str, raw_value: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind or "未知类型"),
        "location": location,
        "name": name,
        "target": target,
        "value": raw_value,
        "user_writable": False,
        "remote_path": False,
        "system_dll": False,
        "exists": None,
        "suspicious_hits": [],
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
    issues = row.get("issues") or []
    severity = row.get("severity") or "none"
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(issues)) > 1:
        score = min(100, score + 5)
    row["risk"] = severity
    row["score"] = score
    row["invalid"] = severity == "invalid"
    row["risky"] = severity in ("critical", "high", "medium")
    row["risk_reason"] = "；".join(row.get("reasons") or [])
    return row


def analyze_lsa_package(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 LSA 安全/认证/通知包记录。"""
    category = str(record.get("category") or record.get("name") or "Security Packages").strip()
    package = str(record.get("package") or record.get("value") or "").strip().strip('"').strip()
    location = str(record.get("location") or f"HKLM\\{LSA_KEY}\\{category}")
    row = _base_row("lsa_package", location, category, "", package)
    row["category"] = category
    row["package"] = package
    if not package:
        row["issues"].append("empty_lsa_package")
        row["reasons"].append("LSA 包名称为空（失效/损坏）")
        row["severity"] = "invalid"
        return _finish(row)
    low = package.lower()
    is_notification = category.lower().startswith("notification")
    path_like = any(ch in package for ch in ("\\", "/", ":")) or low.endswith(".dll")
    if path_like:
        target = normalize_dll_path(_extract_target(package))
        row["target"] = target
        remote = target.startswith(("\\\\", "//"))
        user_writable = bool(target and not remote and _is_user_writable_path(target))
        system_dll = is_system_dll(target) if target else False
        exists: bool | None = None
        if isinstance(record.get("exists"), bool):
            exists = bool(record.get("exists"))
        elif target and not remote:
            try:
                exists = bool(os.path.isfile(target))
            except OSError:
                exists = False
        hits = _suspicious_hits(package)
        row.update({
            "target": target, "user_writable": user_writable, "remote_path": remote,
            "system_dll": system_dll, "exists": exists, "suspicious_hits": hits,
        })
        if user_writable:
            row["severity"] = "critical"
            row["issues"].append("user_writable_lsa_package")
            row["reasons"].append(f"LSA 包路径位于用户可写目录，可在登录/改密链路加载：{target}")
        elif remote:
            row["severity"] = "high"
            row["issues"].append("remote_lsa_package")
            row["reasons"].append(f"LSA 包路径指向 UNC/远程位置：{target}")
        elif hits:
            row["severity"] = "high"
            row["issues"].append("suspicious_lsa_package")
            row["reasons"].append(f"LSA 包命令行包含脚本宿主或可疑参数：{', '.join(hits)}")
        elif not system_dll:
            row["severity"] = "high"
            row["issues"].append("non_system_lsa_package")
            row["reasons"].append(f"LSA 包 DLL 位于非系统目录，请确认来源：{target}")
        elif exists is False:
            row["severity"] = "low"
            row["issues"].append("lsa_package_missing")
            row["reasons"].append(f"LSA 包引用的系统 DLL 不存在（可能是残留配置）：{target}")
        else:
            row["reasons"].append(f"系统目录内 LSA 包：{target}")
        return _finish(row)

    known = low in KNOWN_LSA_PACKAGES
    if not known and is_notification:
        row["severity"] = "high"
        row["issues"].append("custom_notification_package")
        row["reasons"].append(
            f"Notification Packages 中存在非系统内置密码通知包：{package}（可能是第三方密码筛选器，请确认来源）")
    elif not known:
        row["severity"] = "medium"
        row["issues"].append("unknown_lsa_package")
        row["reasons"].append(f"LSA 包 {package} 不在系统内置/常见列表，请确认是否为可信认证组件")
    else:
        row["reasons"].append(f"已知 LSA 包：{package}")
    return _finish(row)


def analyze_credential_provider(record: dict[str, Any]) -> dict[str, Any]:
    """分析凭据提供程序/筛选器的 InprocServer32 DLL。"""
    clsid = str(record.get("clsid") or record.get("name") or "").strip()
    raw_dll = str(record.get("dll") or record.get("value") or "").strip()
    category = str(record.get("category") or "Credential Providers").strip()
    location = str(record.get("location")
                     or f"HKLM\\SOFTWARE\\Classes\\CLSID\\{clsid}\\InprocServer32")
    row = _base_row("credential_provider", location, clsid, "", raw_dll)
    row["category"] = category
    row["clsid"] = clsid
    if not clsid or not raw_dll:
        row["issues"].append("missing_credential_provider_dll")
        row["reasons"].append("凭据提供程序缺少 CLSID 或 InprocServer32 DLL（失效/损坏）")
        row["severity"] = "invalid"
        return _finish(row)
    target = normalize_dll_path(_extract_target(raw_dll))
    remote = target.startswith(("\\\\", "//"))
    user_writable = bool(target and not remote and _is_user_writable_path(target))
    system_dll = is_system_dll(target) if target else False
    exists: bool | None = None
    if isinstance(record.get("exists"), bool):
        exists = bool(record.get("exists"))
    elif target and not remote:
        try:
            exists = bool(os.path.isfile(target))
        except OSError:
            exists = False
    hits = _suspicious_hits(raw_dll)
    row.update({
        "target": target, "user_writable": user_writable, "remote_path": remote,
        "system_dll": system_dll, "exists": exists, "suspicious_hits": hits,
    })
    candidates: list[str] = []
    if user_writable:
        candidates.append("critical")
        row["issues"].append("user_writable_credential_provider")
        row["reasons"].append(f"凭据提供程序位于用户可写目录，可拦截登录凭据：{target}")
    if remote:
        candidates.append("high")
        row["issues"].append("remote_credential_provider")
        row["reasons"].append(f"凭据提供程序指向 UNC/远程路径：{target}")
    if hits:
        candidates.append("high")
        row["issues"].append("suspicious_credential_provider")
        row["reasons"].append(f"凭据提供程序命令包含脚本宿主或可疑参数：{', '.join(hits)}")
    if not system_dll and not user_writable and not remote:
        candidates.append("medium")
        row["issues"].append("non_system_credential_provider")
        row["reasons"].append(f"凭据提供程序 DLL 位于非系统目录（第三方组件，请确认来源）：{target}")
    if system_dll and exists is False:
        candidates.append("low")
        row["issues"].append("credential_provider_dll_missing")
        row["reasons"].append(f"凭据提供程序引用的系统 DLL 不存在（可能是残留注册）：{target}")
    if candidates:
        row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0))
    elif not row["reasons"]:
        row["reasons"].append(f"系统目录内凭据提供程序：{target}")
    return _finish(row)


def _resolve_print_driver(raw_driver: str, kind: str, environment: str = "") -> str:
    """解析打印驱动路径：裸 DLL 名按打印监视器/处理器实际加载目录查找。"""
    extracted = _extract_target(raw_driver)
    if not extracted:
        return ""
    bare = "\\" not in extracted and "/" not in extracted and ":" not in extracted
    if not bare:
        return normalize_dll_path(extracted)
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    candidates: list[str] = []
    if kind == "print_processor":
        env_low = environment.lower()
        arch_dirs = ("w32x86", "x64") if ("32" in env_low or "x86" in env_low) else ("x64", "w32x86")
        candidates.extend(
            os.path.join(system_root, "System32", "spool", "prtprocs", arch, extracted)
            for arch in arch_dirs
        )
    candidates.append(os.path.join(system_root, "System32", extracted))
    for candidate in candidates:
        try:
            if os.path.isfile(candidate):
                return candidate
        except OSError:
            continue
    return candidates[0]


def analyze_print_driver(record: dict[str, Any]) -> dict[str, Any]:
    """分析打印监视器/打印处理器驱动 DLL。"""
    kind = str(record.get("kind") or "print_monitor").strip()
    if kind not in ("print_monitor", "print_processor"):
        kind = "print_monitor"
    name = str(record.get("name") or "").strip()
    raw_driver = str(record.get("driver") or record.get("value") or "").strip()
    environment = str(record.get("environment") or "").strip()
    location = str(record.get("location") or "").strip()
    row = _base_row(kind, location, name, "", raw_driver)
    if environment:
        row["environment"] = environment
    if not name or not raw_driver:
        row["issues"].append("empty_print_driver")
        row["reasons"].append("打印监视器/处理器缺少名称或驱动 DLL（失效/损坏）")
        row["severity"] = "invalid"
        return _finish(row)
    target = _resolve_print_driver(raw_driver, kind, environment)
    remote = target.startswith(("\\\\", "//"))
    user_writable = bool(target and not remote and _is_user_writable_path(target))
    system_dll = is_system_dll(target) if target else False
    exists: bool | None = None
    if isinstance(record.get("exists"), bool):
        exists = bool(record.get("exists"))
    elif target and not remote:
        try:
            exists = bool(os.path.isfile(target))
        except OSError:
            exists = False
    hits = _suspicious_hits(raw_driver)
    row.update({
        "target": target, "user_writable": user_writable, "remote_path": remote,
        "system_dll": system_dll, "exists": exists, "suspicious_hits": hits,
    })
    candidates: list[str] = []
    if user_writable:
        candidates.append("critical")
        row["issues"].append("user_writable_print_driver")
        row["reasons"].append(f"打印驱动位于用户可写目录，打印服务加载时可被劫持：{target}")
    if remote:
        candidates.append("high")
        row["issues"].append("remote_print_driver")
        row["reasons"].append(f"打印驱动指向 UNC/远程路径：{target}")
    if hits:
        candidates.append("high")
        row["issues"].append("suspicious_print_driver")
        row["reasons"].append(f"打印驱动配置包含脚本宿主或可疑参数：{', '.join(hits)}")
    if not system_dll and not user_writable and not remote:
        candidates.append("medium")
        row["issues"].append("non_system_print_driver")
        row["reasons"].append(f"打印驱动位于非系统目录（第三方打印组件，请确认来源）：{target}")
    if system_dll and exists is False:
        candidates.append("low")
        row["issues"].append("print_driver_missing")
        row["reasons"].append(f"打印驱动引用的系统 DLL 不存在（可能是残留条目）：{target}")
    if candidates:
        row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0))
    elif not row["reasons"]:
        row["reasons"].append(f"系统目录内打印驱动：{target}")
    return _finish(row)


def analyze_persistence_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("持久化巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "lsa_package":
        return analyze_lsa_package(record)
    if kind == "credential_provider":
        return analyze_credential_provider(record)
    if kind in ("print_monitor", "print_processor"):
        return analyze_print_driver(record)
    row = _base_row(kind, str(record.get("location") or ""), "", "", str(record.get("value") or ""))
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的持久化巡检类型（失效/损坏）")
    row["severity"] = "invalid"
    return _finish(row)


def _access_read() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _query_value(root: Any, path: str, name: str) -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            value, _kind = winreg.QueryValueEx(key, name)
            return value
    except OSError:
        return None


def _enum_subkeys(root: Any, path: str) -> list[str]:
    if winreg is None:
        return []
    names: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            index = 0
            while True:
                try:
                    names.append(winreg.EnumKey(key, index))
                except OSError:
                    break
                index += 1
    except OSError:
        return []
    return names


def enumerate_persistence() -> list[dict[str, Any]]:
    """只读枚举 LSA 包、凭据提供程序与打印监视器/处理器配置。"""
    if os.name != "nt" or winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    records: list[dict[str, Any]] = []
    for category in ("Security Packages", "Authentication Packages", "Notification Packages"):
        raw = _query_value(hklm, LSA_KEY, category)
        if raw is None:
            continue
        packages = raw if isinstance(raw, (list, tuple)) else [raw]
        for item in packages:
            package = str(item or "").strip().strip('"').strip()
            if not package:
                continue
            records.append({
                "kind": "lsa_package", "category": category, "package": package,
                "location": f"HKLM\\{LSA_KEY}\\{category}", "value": package,
            })

    for base in CREDENTIAL_PROVIDER_KEYS:
        category = base.rsplit("\\", 1)[-1]
        for clsid in _enum_subkeys(hklm, base):
            cls_path = rf"SOFTWARE\Classes\CLSID\{clsid}\InprocServer32"
            dll = _query_value(hklm, cls_path, "")
            dll_text = str(dll or "").strip()
            if not dll_text:
                # 没有 InprocServer32 时再试 LocalServer32，避免把服务器型 COM 误判为损坏
                local = _query_value(hklm, rf"SOFTWARE\Classes\CLSID\{clsid}\LocalServer32", "")
                dll_text = str(local or "").strip()
                cls_path = rf"SOFTWARE\Classes\CLSID\{clsid}\LocalServer32"
            records.append({
                "kind": "credential_provider", "category": category, "clsid": clsid,
                "dll": dll_text, "location": f"HKLM\\{cls_path}", "value": dll_text,
            })

    for name in _enum_subkeys(hklm, PRINT_MONITORS_KEY):
        path = f"{PRINT_MONITORS_KEY}\\{name}"
        driver = _query_value(hklm, path, "Driver")
        if driver is None:
            driver = ""
        records.append({
            "kind": "print_monitor", "name": name, "driver": str(driver),
            "location": f"HKLM\\{path}\\Driver", "value": str(driver),
        })

    for env_name in _enum_subkeys(hklm, PRINT_ENVIRONMENTS_KEY):
        processors_path = f"{PRINT_ENVIRONMENTS_KEY}\\{env_name}\\Print Processors"
        for name in _enum_subkeys(hklm, processors_path):
            path = f"{processors_path}\\{name}"
            driver = _query_value(hklm, path, "Driver")
            if driver is None:
                driver = ""
            records.append({
                "kind": "print_processor", "name": name, "environment": env_name,
                "driver": str(driver), "location": f"HKLM\\{path}\\Driver", "value": str(driver),
            })
    return records


def audit_persistence(records: list[dict[str, Any]] | None = None, *,
                      limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 LSA/凭据提供程序/打印驱动持久化；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持持久化巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_persistence()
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
            analyzed.append(analyze_persistence_record(record))
        except Exception:  # noqa: BLE001 - 单条记录异常不影响整体巡检
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["location"].lower(), row["name"].lower()))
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
        "note": "只读巡检 LSA 安全/认证/通知包、凭据提供程序与打印监视器/处理器配置，"
                "不修改注册表、不加载 DLL、不执行命令；第三方安全/打印/生物识别组件请结合来源确认。",
    }
