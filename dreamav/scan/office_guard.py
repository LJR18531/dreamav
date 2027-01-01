"""Office 宏安全设置 / 受信任位置 / 加载项只读巡检（新防护项目）。

Office 宏与加载项是常见的初始访问与持久化入口。本模块只读检查：
- 各 Office 版本（16.0/15.0/14.0/12.0）各应用（Word/Excel/PowerPoint/Outlook/Access/
  Publisher/Visio/MS Project）的 ``Security`` 注册表设置（HKLM 与 HKCU）：
  ``VBAWarnings``、``AccessVBOM``、``BlockContentExecutionFromInternet``；
- 受信任位置 ``Trusted Locations`` 与组策略受信任位置（每个 Location 子键的
  ``Path`` / ``AllowSubfolders`` / ``AllowNetworkLocations``）；
- COM 加载项 ``Office\\<App>\\Addins\\<ProgID>``（HKLM/HKCU/WOW6432Node）的
  ``LoadBehavior``、友好名与解析到的 DLL/EXE 路径；
- 用户 Office 启动目录（Word STARTUP / Excel XLSTART / PowerPoint STARTUP / AddIns）
  中的 VBA 加载项文件（.xlam/.dotm/.xlsm/.ppam 等）。

风险规则：
- ``VBAWarnings=1``（启用所有宏不提示）high；``=2/3/4``（禁用宏/仅数字签名宏）正常；非标准值 low；
- ``AccessVBOM=1``（允许程序化访问 VBA 工程对象模型）medium；
- ``BlockContentExecutionFromInternet=0``（不阻止来自 Internet 的内容执行）medium；
- 受信任位置指向 Temp/Downloads/Users\\Public 等暂存/公共目录、网络/UNC 路径、
  磁盘根/系统根等宽泛目录、或开启子目录且位于用户可写目录 → high；
  其他用户可写目录 → medium；Office 默认用户模板目录（AppData\\...\\Microsoft\\Templates）→ low；
  程序目录（Program Files 下 Office 模板）→ none；路径为空 → invalid；
- COM 加载项 ``LoadBehavior`` 含启动加载位（3/7/11 等）且 DLL 位于用户可写目录 → high，
  位于 UNC/远程或脚本宿主 → critical；程序目录 → none；未启用自动加载 → none；
  解析不到 DLL/服务器路径或目标文件缺失 → invalid；WOW6432Node 视图同判；
- Office 启动目录中的 VBA 加载项文件 → medium（启动即加载，可执行宏）；
- 不具备风险特征的已知安全设置/位置/加载项 → none。

本模块只读注册表与本地目录，不修改任何 Office 设置、不注册/卸载加载项、不执行宏、
不加载 DLL、不联网。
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

KIND_LABELS = {
    "office_setting": "Office 宏/安全设置",
    "office_trusted_location": "Office 受信任位置",
    "office_addin": "Office 加载项",
}
OFFICE_VERSIONS = ("16.0", "15.0", "14.0", "12.0")
OFFICE_APPS = ("Word", "Excel", "PowerPoint", "Outlook", "Access", "Publisher", "Visio", "MS Project")
SECURITY_VALUE_NAMES = ("VBAWarnings", "AccessVBOM", "BlockContentExecutionFromInternet")
_VBA_ADDIN_EXTS = (".xlam", ".dotm", ".xlsm", ".ppam", ".pptm", ".xla", ".dot", ".docm")
_SCRIPT_HOSTS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "wscript.exe", "wscript",
    "cscript.exe", "cscript", "mshta.exe", "mshta", "rundll32.exe", "rundll32",
    "regsvr32.exe", "regsvr32", "cmd.exe", "cmd",
}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


def _base_row(kind: str, name: str, location: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind or "未知类型"),
        "name": name,
        "location": location,
        "target": "",
        "value": "",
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


def _norm_key(path: str) -> str:
    text = str(path or "").strip().strip('"')
    if not text:
        return ""
    text = os.path.expandvars(text)
    try:
        return ntpath.normcase(ntpath.normpath(text))
    except (TypeError, ValueError):
        return text.lower()


def _user_writable_roots() -> list[str]:
    roots: list[str] = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            roots.append(_norm_key(value))
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        for sub in ("Downloads", "Desktop", "Documents"):
            roots.append(_norm_key(ntpath.join(os.path.expandvars(userprofile), sub)))
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    roots.append(_norm_key(ntpath.join(system_root, "Temp")))
    roots.append(_norm_key(r"C:\Users\Public"))
    return roots


def _staging_roots() -> list[str]:
    roots: list[str] = []
    for env in ("TEMP", "TMP"):
        value = os.environ.get(env)
        if value:
            roots.append(_norm_key(value))
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        roots.append(_norm_key(ntpath.join(os.path.expandvars(userprofile), "Downloads")))
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    roots.append(_norm_key(ntpath.join(system_root, "Temp")))
    roots.append(_norm_key(r"C:\Users\Public"))
    return roots


def _under_any(target: str, roots: list[str]) -> bool:
    return any(target == root or target.startswith(root + os.sep) for root in roots)


def _is_user_writable(path: str) -> bool:
    target = _norm_key(path)
    return bool(target) and _under_any(target, _user_writable_roots())


def _is_staging(path: str) -> bool:
    target = _norm_key(path)
    return bool(target) and _under_any(target, _staging_roots())


def _is_broad_root(target: str) -> bool:
    if not target:
        return False
    system_root = _norm_key(os.environ.get("SystemRoot") or r"C:\Windows")
    if re.match(r"^[a-z]:\\?$", target) or target in ("\\", "/"):
        return True
    users_root = _norm_key(ntpath.join(ntpath.dirname(os.environ.get("USERPROFILE") or r"C:\Users"), ""))
    profile = os.environ.get("USERPROFILE") or ""
    if profile:
        users_root = _norm_key(ntpath.dirname(ntpath.normpath(os.path.expandvars(profile))))
    return target in (system_root, users_root, _norm_key(r"C:\Users"))


def _is_remote(path: str) -> bool:
    text = str(path or "").strip()
    return text.startswith(("\\\\", "//")) or "://" in text


def _is_office_template_dir(target: str) -> bool:
    """Office 默认模板目录（Program Files 下的 Office 模板 / AppData Templates）。"""
    return "\\microsoft\\templates" in target or ("\\microsoft office\\" in target and "\\templates" in target)


def _is_office_default_user_dir(target: str) -> bool:
    """Office 默认用户可信目录（用户模板/启动/加载项目录），按用户可写但属默认配置。"""
    return bool(target) and any(
        target.endswith(suffix) or (suffix + os.sep) in target
        for suffix in (
            "\\microsoft\\templates", "\\microsoft\\addins",
            "\\microsoft\\word\\startup", "\\microsoft\\excel\\xlstart",
            "\\microsoft\\powerpoint\\startup",
        ))


def _server_basename(target: str) -> str:
    return str(target or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _reg_view_access() -> list[int]:
    if winreg is None:
        return [0]
    accs: list[int] = []
    for flag in ("KEY_WOW64_64KEY", "KEY_WOW64_32KEY"):
        if hasattr(winreg, flag):
            accs.append(winreg.KEY_READ | getattr(winreg, flag))
    if not accs:
        accs.append(winreg.KEY_READ)
    return accs


def _default_of(root: Any, path: str, acc: int) -> str:
    if winreg is None:
        return ""
    try:
        with winreg.OpenKey(root, path, 0, acc) as key:
            value, _kind = winreg.QueryValueEx(key, "")
            return str(value or "").strip()
    except OSError:
        return ""


def _resolve_addin_server(prog_id: str, hive_hint: str = "HKCU") -> str:
    """只读解析 COM 加载项 ProgID 的 CLSID → InprocServer32/LocalServer32 路径。

    兼容：ProgID 直接含 CLSID 子键、CurVer 子键指向版本化 ProgID、ProgID 本身是
    {GUID}，以及 64/32 位注册表视图（32 位 Office 常见）。
    """
    if os.name != "nt" or winreg is None or not prog_id:
        return ""
    prog = str(prog_id).strip()
    roots = [winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE]
    accs = _reg_view_access()
    prefixes = ("Software\\Classes\\", "SOFTWARE\\Classes\\")
    found: list[tuple[Any, int, str]] = []
    for root in roots:
        for acc in accs:
            for prefix in prefixes:
                base = prefix + prog
                clsid = _default_of(root, base + "\\CLSID", acc)
                if not clsid:
                    cur = _default_of(root, base + "\\CurVer", acc)
                    if cur:
                        clsid = _default_of(root, prefix + cur + "\\CLSID", acc)
                if clsid:
                    found.append((root, acc, clsid))
                    break
            if found:
                break
        if found:
            break
    direct: list[str] = []
    if prog.startswith("{") and prog.endswith("}"):
        direct.append(prog)
    for _root, _acc, clsid in found:
        if clsid.startswith("{") and clsid.endswith("}"):
            direct.append(clsid)
    for root in roots:
        for acc in accs:
            for prefix in prefixes:
                for clsid in direct:
                    for sub in ("InprocServer32", "LocalServer32"):
                        path = _default_of(root, f"{prefix}CLSID\\{clsid}\\{sub}", acc)
                        if path:
                            return path
    return ""


# ------------------------------------------------------------------ 分析函数
def analyze_office_setting(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 Office 宏/安全设置记录（离线可用）。"""
    if not isinstance(record, dict):
        raise TypeError("Office 设置记录必须是字典")
    kind = str(record.get("kind") or "office_setting").strip()
    app = str(record.get("app") or "").strip()
    version = str(record.get("version") or "").strip()
    setting = str(record.get("setting") or record.get("name") or "").strip()
    raw = record.get("value")
    hive = str(record.get("hive") or "").strip()
    location = str(record.get("location") or f"{hive or 'HKCU'}\\Software\\Microsoft\\Office\\{version}\\{app}\\Security\\{setting}")
    row = _base_row(kind or "office_setting", f"{app or 'Office'} · {setting}".strip(" ·"),
                    location)
    row.update({"app": app, "version": version, "setting": setting, "raw_value": raw, "hive": hive})
    try:
        value = int(raw) if raw not in (None, "") else None
    except (TypeError, ValueError):
        value = None
    row["value"] = f"{app or 'Office'} {version or ''} · {setting}={raw}".strip()
    if kind != "office_setting":
        row["severity"] = "invalid"
        row["issues"].append("unknown_kind")
        row["reasons"].append("未知的 Office 设置记录类型（失效/损坏）")
        return _finish(row)
    if not setting:
        row["severity"] = "invalid"
        row["issues"].append("empty_office_setting")
        row["reasons"].append("Office 设置记录缺少设置项名称（失效/损坏）")
        return _finish(row)
    if setting not in SECURITY_VALUE_NAMES:
        row["severity"] = "invalid"
        row["issues"].append("unknown_office_setting")
        row["reasons"].append("未知的 Office 安全设置项（失效/损坏）")
        return _finish(row)
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    if setting == "VBAWarnings":
        # 官方取值：1=启用所有宏；2=禁用所有宏并通知（默认，安全）；3=禁用所有宏但启用数字签名宏；4=禁用所有宏不通知。
        if value == 1:
            add("high", "office_vba_enabled_no_prompt",
                f"{app or 'Office'} 设置 VBAWarnings=1：启用所有宏且不提示即运行，恶意文档宏可直接执行，"
                "是宏病毒/钓鱼附件最危险的配置，建议改回 2/4（禁用宏）或 3（仅数字签名宏）")
        elif value in (2, 3, 4):
            pass
        elif value is None:
            add("low", "office_vba_value_invalid",
                f"{app or 'Office'} 的 VBAWarnings 取值无法识别（{raw!r}），无法判定宏安全级别")
        else:
            add("low", "office_vba_value_unknown",
                f"{app or 'Office'} 的 VBAWarnings={value}（非标准值，标准为 1..4），请确认宏安全级别")
    elif setting == "AccessVBOM":
        if value == 1:
            add("medium", "office_vbom_access_enabled",
                f"{app or 'Office'} 设置 AccessVBOM=1：允许程序化访问 VBA 工程对象模型，"
                "恶意脚本可静默读写模块/添加宏代码（持久化/自我复制），如非开发需要在信任中心取消勾选")
    elif setting == "BlockContentExecutionFromInternet":
        if value == 0:
            add("medium", "office_internet_content_allowed",
                f"{app or 'Office'} 设置 BlockContentExecutionFromInternet=0：不阻止来自 Internet 的内容/宏执行，"
                "下载的带宏文档更易被直接激活，建议保持默认阻止")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"Office 安全设置处于安全值：{app or 'Office'} {setting}={raw}")
    return _finish(row)


def analyze_trusted_location(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 Office 受信任位置记录（离线可用）。"""
    if not isinstance(record, dict):
        raise TypeError("Office 受信任位置记录必须是字典")
    kind = str(record.get("kind") or "office_trusted_location").strip()
    app = str(record.get("app") or "").strip()
    version = str(record.get("version") or "").strip()
    raw_path = str(record.get("path") or "").strip()
    loc_name = str(record.get("location_name") or "").strip()
    allow_sub = bool(record.get("allow_subfolders"))
    allow_net = bool(record.get("allow_network_locations"))
    location = str(record.get("location") or f"Office\\{version}\\{app}\\Security\\Trusted Locations\\{loc_name}")
    row = _base_row(kind or "office_trusted_location", raw_path or loc_name or "(未命名受信任位置)", location)
    row.update({"app": app, "version": version, "allow_subfolders": allow_sub,
                "allow_network_locations": allow_net, "location_name": loc_name, "path": raw_path})
    row["value"] = f"{raw_path}{' · 含子目录' if allow_sub else ''}{' · 允许网络位置' if allow_net else ''}"
    if kind != "office_trusted_location":
        row["severity"] = "invalid"
        row["issues"].append("unknown_kind")
        row["reasons"].append("未知的 Office 受信任位置记录类型（失效/损坏）")
        return _finish(row)
    if not raw_path:
        row["severity"] = "invalid"
        row["issues"].append("empty_trusted_location_path")
        row["reasons"].append("受信任位置缺少目录路径（失效/损坏，不计入风险等级）")
        return _finish(row)
    row["target"] = raw_path
    if _is_remote(raw_path):
        row["severity"] = "high"
        row["issues"].append("trusted_location_remote")
        row["reasons"].append(f"Office 受信任位置指向网络/UNC/URL 路径：{raw_path}；"
                              "远程目录中的宏文档可无提示运行，易被共享盘/中间人投放")
        return _finish(row)
    target = _norm_key(raw_path)
    row["path"] = raw_path
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    staging = _is_staging(raw_path)
    user_writable = _is_user_writable(raw_path)
    broad = _is_broad_root(target)
    if staging:
        add("high", "trusted_location_staging",
            f"Office 受信任位置位于临时/下载/公共可写目录：{raw_path}；"
            "该目录中的宏文档可无提示运行且易被替换，建议移除")
    elif broad:
        add("high", "trusted_location_broad",
            f"Office 受信任位置覆盖磁盘根/系统根/用户根等宽泛目录：{raw_path}；信任范围过大，建议改为具体子目录")
    elif user_writable:
        if _is_office_template_dir(target) or _is_office_default_user_dir(target):
            add("low", "trusted_location_user_templates",
                f"Office 默认用户可信目录（按用户可写，宏文档可无提示运行，易被投放模板宏）：{raw_path}；如非需要可移除")
        elif allow_sub:
            add("high", "trusted_location_user_writable_subfolders",
                f"Office 受信任位置位于用户可写目录且允许子目录：{raw_path}；"
                "用户态写入的宏文档可无提示运行，建议移除以降低宏攻击面")
        else:
            add("medium", "trusted_location_user_writable",
                f"Office 受信任位置位于用户可写目录：{raw_path}；该目录中的宏文档运行不提示，请确认必要性")
    if allow_net and not _is_remote(raw_path):
        add("medium", "trusted_location_network_allowed",
            "受信任位置允许网络位置（AllowNetworkLocations=1），可能信任远程共享中的宏文档")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"受信任位置位于程序目录或安全位置：{raw_path}")
    return _finish(row)


def analyze_office_addin(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 Office COM/VBA 加载项记录（离线可用）。"""
    if not isinstance(record, dict):
        raise TypeError("Office 加载项记录必须是字典")
    kind = str(record.get("kind") or "office_addin").strip()
    app = str(record.get("app") or "").strip()
    prog_id = str(record.get("prog_id") or "").strip()
    name = str(record.get("name") or prog_id or "").strip()
    raw_behavior = record.get("load_behavior")
    dll_path = str(record.get("dll_path") or record.get("path") or "").strip()
    hive = str(record.get("hive") or "").strip()
    vba_file = bool(record.get("vba_file"))
    location = str(record.get("location") or f"{hive or 'HKCU'}\\Software\\Microsoft\\Office\\{app}\\Addins\\{prog_id}")
    row = _base_row(kind or "office_addin", name or "(未知加载项)", location)
    row.update({"app": app, "prog_id": prog_id, "hive": hive, "allow_macros": bool(record.get("allow_macros"))})
    try:
        behavior = int(raw_behavior) if raw_behavior not in (None, "") else None
    except (TypeError, ValueError):
        behavior = None
    auto_load = bool(behavior is not None and (behavior & 3) == 3)
    row["load_behavior"] = behavior
    row["auto_load"] = auto_load
    row["target"] = dll_path
    if kind != "office_addin":
        row["severity"] = "invalid"
        row["issues"].append("unknown_kind")
        row["reasons"].append("未知的 Office 加载项记录类型（失效/损坏）")
        return _finish(row)
    if vba_file:
        # 启动目录中的 VBA 加载项文件（.xlam/.dotm 等）
        if not dll_path:
            row["severity"] = "invalid"
            row["issues"].append("empty_vba_addin_path")
            row["reasons"].append("VBA 加载项记录缺少文件路径（失效/损坏）")
            return _finish(row)
        row["value"] = f"VBA 加载项文件：{dll_path}"
        candidates: list[str] = []
        issues: list[str] = []
        reasons: list[str] = []

        def add_vba(level: str, issue: str, reason: str) -> None:
            candidates.append(level)
            if issue not in issues:
                issues.append(issue)
            if reason not in reasons:
                reasons.append(reason)

        if _is_remote(dll_path):
            add_vba("high", "office_vba_addin_remote",
                    f"Office 启动目录中的 VBA 加载项位于远程路径：{dll_path}")
        elif _is_staging(dll_path):
            add_vba("high", "office_vba_addin_staging",
                    f"Office 启动目录中的 VBA 加载项位于临时/下载/公共目录：{dll_path}")
        else:
            add_vba("medium", "office_vba_addin_startup",
                    f"Office 启动目录存在 VBA 加载项文件，Office 启动时会自动加载并执行其中的宏：{dll_path}；"
                    "如非本人安装的模板/插件请核实或移出启动目录")
        row["issues"] = issues
        row["reasons"] = reasons
        row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0))
        return _finish(row)
    # COM 加载项
    if not prog_id and not name:
        row["severity"] = "invalid"
        row["issues"].append("empty_office_addin")
        row["reasons"].append("Office 加载项记录缺少 ProgID/名称（失效/损坏）")
        return _finish(row)
    row["value"] = f"{name or prog_id} · LoadBehavior={raw_behavior} · {dll_path or '(未解析到服务器路径)'}"
    if not dll_path:
        row["severity"] = "invalid"
        row["issues"].append("office_addin_unresolved")
        row["reasons"].append("Office COM 加载项未解析到 InprocServer32/LocalServer32 路径（可能未注册或已失效）")
        return _finish(row)
    exists_raw = record.get("exists")
    if isinstance(exists_raw, bool):
        exists: bool | None = exists_raw
    elif _is_remote(dll_path):
        exists = None
    else:
        try:
            exists = bool(os.path.isfile(dll_path))
        except OSError:
            exists = False
    row["exists"] = exists
    if exists is False:
        row["severity"] = "invalid"
        row["issues"].append("office_addin_missing")
        row["reasons"].append(f"Office 加载项引用的文件不存在：{dll_path}（失效/损坏，不计入风险等级）")
        return _finish(row)
    if not auto_load:
        row["severity"] = "none"
        row["reasons"].append(f"COM 加载项未启用启动自动加载（LoadBehavior={raw_behavior}）")
        return _finish(row)
    candidates = []
    issues = []
    reasons = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    base = _server_basename(dll_path)
    if _is_remote(dll_path):
        add("critical", "office_addin_remote",
            f"Office COM 加载项位于远程/UNC 路径，加载即执行远程代码：{dll_path}")
    elif base in _SCRIPT_HOSTS:
        add("critical", "office_addin_script_host",
            f"Office COM 加载项指向脚本宿主/命令解释器（{base}），异常加载方式：{dll_path}")
    elif _is_staging(dll_path):
        add("high", "office_addin_staging",
            f"Office COM 加载项位于临时/下载/公共可写目录且随 Office 启动自动加载：{dll_path}")
    elif _is_user_writable(dll_path):
        add("high", "office_addin_user_writable",
            f"Office COM 加载项位于用户可写目录且随 Office 启动自动加载（LoadBehavior={raw_behavior}），"
            f"易被替换为持久化后门：{dll_path}")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"COM 加载项位于程序目录且来源为已安装软件：{dll_path}")
    return _finish(row)


def analyze_office_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("Office 巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "office_setting":
        return analyze_office_setting(record)
    if kind == "office_trusted_location":
        return analyze_trusted_location(record)
    if kind == "office_addin":
        return analyze_office_addin(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的 Office 巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ 枚举
def _access_read() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _reg_values(root: Any, path: str) -> dict[str, Any]:
    values: dict[str, Any] = {}
    if winreg is None:
        return values
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                values[str(name)] = value
                index += 1
    except OSError:
        return values
    return values


def _reg_subkeys(root: Any, path: str) -> list[str]:
    names: list[str] = []
    if winreg is None:
        return names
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
        return names
    return names


def _reg_exists(root: Any, path: str) -> bool:
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(root, path, 0, _access_read()):
            return True
    except OSError:
        return False


def _int_value(raw: Any) -> int | None:
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def enumerate_office_records() -> list[dict[str, Any]]:
    """只读枚举 Office 宏设置/受信任位置/加载项；不修改注册表、不执行宏、不加载 DLL。"""
    if os.name != "nt" or winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER
    records: list[dict[str, Any]] = []
    seen_settings: set[tuple[str, str, str, str, str]] = set()

    def add_setting(hive: str, root: Any, version: str, app: str, security_path: str) -> None:
        values = _reg_values(root, security_path)
        for setting in SECURITY_VALUE_NAMES:
            if setting not in values:
                continue
            key = (hive, version, app, setting, str(values[setting]))
            if key in seen_settings:
                continue
            seen_settings.add(key)
            records.append({
                "kind": "office_setting", "hive": hive, "version": version, "app": app,
                "setting": setting, "value": values[setting],
                "location": f"{hive}\\{security_path}\\{setting}",
            })

    for hive, root, prefix in (("HKLM", hklm, "SOFTWARE"), ("HKCU", hkcu, "Software")):
        for version in OFFICE_VERSIONS:
            for app in OFFICE_APPS:
                security_path = f"{prefix}\\Microsoft\\Office\\{version}\\{app}\\Security"
                if not _reg_exists(root, security_path):
                    continue
                add_setting(hive, root, version, app, security_path)
                # 受信任位置
                tl_base = f"{security_path}\\Trusted Locations"
                for sub in _reg_subkeys(root, tl_base):
                    vals = _reg_values(root, f"{tl_base}\\{sub}")
                    path = str(vals.get("Path") or "").strip()
                    if not path:
                        continue
                    records.append({
                        "kind": "office_trusted_location", "hive": hive, "version": version, "app": app,
                        "location_name": sub, "path": path,
                        "allow_subfolders": bool(_int_value(vals.get("AllowSubfolders"))),
                        "allow_network_locations": bool(_int_value(vals.get("AllowNetworkLocations"))),
                        "description": str(vals.get("Description") or ""),
                        "location": f"{hive}\\{tl_base}\\{sub}",
                    })
        # 组策略受信任位置
        for version in OFFICE_VERSIONS:
            for app in OFFICE_APPS:
                policy_tl = f"{prefix}\\Policies\\Microsoft\\Office\\{version}\\{app}\\Security\\Trusted Locations"
                for sub in _reg_subkeys(root, policy_tl):
                    vals = _reg_values(root, f"{policy_tl}\\{sub}")
                    path = str(vals.get("Path") or "").strip()
                    if not path:
                        continue
                    records.append({
                        "kind": "office_trusted_location", "hive": hive, "version": version, "app": app,
                        "location_name": sub, "path": path,
                        "allow_subfolders": bool(_int_value(vals.get("AllowSubfolders"))),
                        "allow_network_locations": bool(_int_value(vals.get("AllowNetworkLocations"))),
                        "description": str(vals.get("Description") or ""),
                        "location": f"{hive}\\{policy_tl}\\{sub}",
                    })
            # 组策略宏设置
            for app in ("Word", "Excel", "PowerPoint", "Outlook", "Access"):
                policy_sec = f"{prefix}\\Policies\\Microsoft\\Office\\{version}\\{app}\\Security"
                if _reg_exists(root, policy_sec):
                    add_setting(hive, root, version, app, policy_sec)

    # COM 加载项
    addin_bases = (
        ("HKCU", hkcu, r"Software\Microsoft\Office"),
        ("HKLM", hklm, r"SOFTWARE\Microsoft\Office"),
        ("HKLM", hklm, r"SOFTWARE\WOW6432Node\Microsoft\Office"),
    )
    seen_addins: set[tuple[str, str, str, str]] = set()
    for hive, root, base in addin_bases:
        for app in OFFICE_APPS:
            addins_path = f"{base}\\{app}\\Addins"
            for prog_id in _reg_subkeys(root, addins_path):
                vals = _reg_values(root, f"{addins_path}\\{prog_id}")
                behavior_raw = vals.get("LoadBehavior")
                behavior = _int_value(behavior_raw)
                name = str(vals.get("FriendlyName") or "").strip() or prog_id
                dll_path = _resolve_addin_server(prog_id, hive)
                if not dll_path:
                    clsid_value = str(vals.get("CLSID") or "").strip()
                    if clsid_value:
                        dll_path = _resolve_addin_server(clsid_value, hive)
                key = (hive, app, prog_id.lower(), str(behavior))
                if key in seen_addins:
                    continue
                seen_addins.add(key)
                records.append({
                    "kind": "office_addin", "hive": hive, "app": app, "prog_id": prog_id,
                    "name": name, "load_behavior": behavior_raw, "dll_path": dll_path,
                    "location": f"{hive}\\{addins_path}\\{prog_id}",
                })

    # 用户 Office 启动目录中的 VBA 加载项文件
    appdata = os.environ.get("APPDATA") or ""
    if appdata:
        startup_dirs = (
            os.path.join(appdata, "Microsoft", "Word", "STARTUP"),
            os.path.join(appdata, "Microsoft", "Excel", "XLSTART"),
            os.path.join(appdata, "Microsoft", "PowerPoint", "STARTUP"),
            os.path.join(appdata, "Microsoft", "AddIns"),
        )
        for directory in startup_dirs:
            if not os.path.isdir(directory):
                continue
            try:
                names = sorted(os.listdir(directory))
            except OSError:
                continue
            for filename in names:
                full = os.path.join(directory, filename)
                if not os.path.isfile(full):
                    continue
                if os.path.splitext(filename)[1].lower() not in _VBA_ADDIN_EXTS:
                    continue
                records.append({
                    "kind": "office_addin", "vba_file": True, "hive": "USER",
                    "app": os.path.basename(os.path.dirname(directory)),
                    "prog_id": "", "name": filename, "dll_path": full,
                    "load_behavior": None, "location": full,
                })
    return records


def audit_office_settings(records: list[dict[str, Any]] | None = None, *,
                          limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 Office 宏安全设置、受信任位置与加载项；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持 Office 宏/加载项巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_office_records()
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
            analyzed.append(analyze_office_record(record))
        except Exception:  # noqa: BLE001
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower()))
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
        "setting_count": sum(1 for row in analyzed if row["kind"] == "office_setting"),
        "trusted_location_count": sum(1 for row in analyzed if row["kind"] == "office_trusted_location"),
        "addin_count": sum(1 for row in analyzed if row["kind"] == "office_addin"),
        "note": "只读检查 Office 宏安全设置（VBAWarnings/AccessVBOM/BlockContentExecutionFromInternet）、"
                "受信任位置与 COM/VBA 加载项，识别启用所有宏不提示、用户可写/网络受信任位置与用户可写目录自动加载项；"
                "不修改任何 Office 设置、不注册/卸载加载项、不执行宏、不加载 DLL、不联网。",
    }