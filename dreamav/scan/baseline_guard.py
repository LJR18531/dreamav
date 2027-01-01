"""系统安全基线只读巡检（新防护项目）。

只读检查 UAC、Microsoft Defender 策略、SmartScreen、Windows 防火墙配置、
SMBv1、远程桌面（RDP/NLA）、PowerShell 执行策略与 LSA 保护（RunAsPPL）等
关键安全基线，输出当前状态、严重级别与可操作加固建议。
不修改注册表、不修改防火墙/系统策略、不启动或停止任何服务。
"""
from __future__ import annotations

import os
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "uac": "用户账户控制 (UAC)",
    "defender": "Microsoft Defender 策略",
    "defender_exclusion": "Defender 排除项",
    "smartscreen": "SmartScreen 筛选器",
    "firewall": "Windows 防火墙配置",
    "smb1": "SMBv1 协议",
    "rdp": "远程桌面 (RDP)",
    "powershell": "PowerShell 执行策略",
    "lsa_protection": "LSA 保护 (RunAsPPL)",
}
UAC_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
DEFENDER_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows Defender"
DEFENDER_POLICY_RT_KEY = DEFENDER_POLICY_KEY + r"\Real-Time Protection"
DEFENDER_STATE_RT_KEY = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
SMARTSCREEN_EXPLORER_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
SMARTSCREEN_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\System"
FIREWALL_POLICY_KEY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
SMB_SERVER_KEY = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
RDP_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
RDP_TCP_KEY = RDP_KEY + r"\WinStations\RDP-Tcp"
POWERSHELL_KEY = r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell"
LSA_KEY = r"SYSTEM\CurrentControlSet\Control\Lsa"
DEFENDER_EXCLUSIONS_KEY = r"SOFTWARE\Microsoft\Windows Defender\Exclusions"
DEFENDER_POLICY_EXCLUSIONS_KEY = r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions"
_EXCLUSION_SUBKEYS = ("Paths", "Extensions", "Processes")
_DANGEROUS_EXCLUSION_EXTENSIONS = {
    "exe", "dll", "ps1", "psm1", "vbs", "vbe", "js", "jse", "hta", "bat", "cmd",
    "scr", "com", "msi", "msp", "lnk", "wsf", "wsh", "jar", "docm", "xlsm", "pptm",
    "py", "pyw", "reg",
}
_HIGH_RISK_EXCLUSION_EXTENSIONS = {
    "exe", "dll", "ps1", "vbs", "js", "hta", "bat", "cmd", "scr", "com", "wsf", "wsh",
}
_SCRIPT_HOST_NAMES = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
}

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}
_DEFENDER_FLAGS = {
    "disableantispyware": ("high", "defender_disabled", "Defender 策略被显式禁用"),
    "disablerealtimemonitoring": ("high", "defender_realtime_disabled", "Defender 实时保护被策略禁用"),
    "disablebehaviormonitoring": ("medium", "defender_behavior_disabled", "Defender 行为监控被策略禁用"),
    "disableioavprotection": ("medium", "defender_ioav_disabled", "Defender 下载/附件扫描被策略禁用"),
    "disablescriptscanning": ("medium", "defender_script_disabled", "Defender 脚本扫描被策略禁用"),
    "disablearchivescanning": ("low", "defender_archive_disabled", "Defender 压缩包扫描被策略禁用"),
}


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value or "").strip().lower()
    if text in ("true", "yes", "on"):
        return 1
    if text in ("false", "no", "off"):
        return 0
    try:
        return int(text)
    except ValueError:
        return None


def _truthy(value: Any) -> bool:
    number = _as_int(value)
    if number is not None:
        return number != 0
    return str(value or "").strip().lower() in ("true", "yes", "on", "enabled")


def analyze_uac(record: dict[str, Any]) -> dict[str, Any]:
    name = str(record.get("name") or "").strip()
    low = name.lower()
    value = record.get("value")
    row = _base_row("uac", record, name, value)
    number = _as_int(value)
    if low == "enablelua":
        if number == 0:
            row.update(_finding(row, "high", "uac_disabled",
                                "UAC 已关闭（EnableLUA=0），所有程序以管理员权限静默运行",
                                "在注册表 Policies\\System 将 EnableLUA 设为 1，或使用控制面板 → 用户账户 → 更改用户账户控制设置开启，然后重启。"))
        else:
            row["reasons"].append("UAC 已启用（EnableLUA=1）")
    elif low == "consentpromptbehavioradmin":
        if number == 0:
            row.update(_finding(row, "high", "uac_admin_elevate_without_prompt",
                                "管理员提权时不提示（ConsentPromptBehaviorAdmin=0），恶意程序可直接静默提权",
                                "将 ConsentPromptBehaviorAdmin 设为 2（安全桌面上同意提示，系统默认）或 5（仅非 Windows 程序提示），并设置 PromptOnSecureDesktop=1。"))
        elif number == 4:
            row.update(_finding(row, "medium", "uac_admin_prompt_no_secure_desktop",
                                "管理员提权提示未使用安全桌面（ConsentPromptBehaviorAdmin=4），可能被界面欺骗绕过",
                                "将 ConsentPromptBehaviorAdmin 改为 2，并设置 PromptOnSecureDesktop=1。"))
        else:
            row["reasons"].append(f"管理员提权提示配置正常（ConsentPromptBehaviorAdmin={value}）")
    elif low == "promptonsecuredesktop":
        if number == 0:
            row.update(_finding(row, "medium", "uac_secure_desktop_disabled",
                                "UAC 提示未在安全桌面显示（PromptOnSecureDesktop=0），容易被模拟点击/界面欺骗绕过",
                                "将 PromptOnSecureDesktop 设为 1，使 UAC 提示在独立安全桌面显示。"))
        else:
            row["reasons"].append("UAC 提示使用安全桌面")
    elif low == "localaccounttokenfilterpolicy":
        if number == 1:
            row.update(_finding(row, "high", "uac_remote_token_filter_disabled",
                                "LocalAccountTokenFilterPolicy=1，关闭了远程 UAC 令牌过滤，本地管理员可被远程直接利用",
                                "删除 LocalAccountTokenFilterPolicy 或设为 0，避免对本地管理员账户关闭远程 UAC 限制。"))
        else:
            row["reasons"].append("远程 UAC 令牌过滤保持默认")
    else:
        return _invalid_row(row, "不再检查的 UAC 项或未知设置名")
    return _finish(row)


def analyze_defender(record: dict[str, Any]) -> dict[str, Any]:
    name = str(record.get("name") or "").strip()
    low = name.lower()
    value = record.get("value")
    row = _base_row("defender", record, name, value)
    flag = _DEFENDER_FLAGS.get(low)
    if flag is None:
        return _invalid_row(row, "未知的 Defender 策略项")
    severity, issue, text = flag
    number = _as_int(value)
    if number == 1 or (number is None and _truthy(value)):
        row.update(_finding(row, severity, issue, f"{text}（{name}={value}）",
                            "检查组策略/注册表策略是否被刻意关闭；如非企业统一管理，删除对应 Disable 策略值并恢复 Defender 默认防护，随后运行一次快速扫描确认。" ))
    else:
        row["reasons"].append(f"{name} 未被禁用（当前值：{value}）")
    return _finish(row)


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


def analyze_defender_exclusion(record: dict[str, Any]) -> dict[str, Any]:
    """分析单条 Defender 排除项记录：kind=defender_exclusion，category=Paths/Extensions/Processes。"""
    category = str(record.get("category") or record.get("subkey") or "Paths").strip()
    cat_low = category.lower()
    value = str(record.get("value") if record.get("value") is not None else record.get("entry") or "").strip()
    row = _base_row("defender_exclusion", record, f"{category}: {value}" if value else category, value)
    row["category"] = category
    row["target"] = value
    if not value:
        return _invalid_row(row, "Defender 排除项缺少具体路径/扩展名/进程名")
    if cat_low in ("paths", "path"):
        cleaned = value.strip().strip('"')
        low = cleaned.lower()
        remote = low.startswith(("\\\\", "//", "http://", "https://")) or "\\\\" in cleaned
        wildcard_broad = low in ("*", "*.*", "?:\\", "?:\\*") or any(ch in cleaned for ch in ("*", "?")) and (
            cleaned.endswith("\\*") or cleaned.count("*") >= 1 and len(cleaned.strip("*:\\/")) <= 3)
        if low == "*":
            row.update(_finding(row, "high", "defender_exclusion_blanket_path",
                                "Defender 排除了全部文件路径（*），实时防护形同虚设",
                                "删除该 Paths 排除项，仅对确认无误信任的单个文件或极窄目录保留必要排除，并重新运行一次快速扫描。"))
        elif remote:
            row.update(_finding(row, "high", "defender_exclusion_remote_path",
                                f"Defender 排除了 UNC/远程或 HTTP 路径：{cleaned}",
                                "删除远程/网络路径排除项，避免攻击者控制共享目录绕过 Defender 扫描。"))
        elif wildcard_broad:
            row.update(_finding(row, "high", "defender_exclusion_broad_wildcard",
                                f"Defender 排除了范围过宽的路径通配符：{cleaned}",
                                "收窄或删除该通配符排除项，改为仅排除具体文件或必要子目录。"))
        elif _is_user_writable_path(cleaned):
            row.update(_finding(row, "high", "defender_exclusion_user_writable_path",
                                f"Defender 排除了用户可写目录：{cleaned}，恶意程序可把载荷放入该目录逃避扫描",
                                "删除用户可写目录（桌面/下载/临时目录/AppData/公共目录）的 Defender 排除项，恢复对这些目录的实时扫描。"))
        else:
            target_norm = os.path.normcase(os.path.normpath(os.path.expandvars(cleaned)))
            system_root = os.path.normcase(os.path.normpath(os.environ.get("SystemRoot") or r"C:\Windows"))
            if target_norm == system_root or target_norm.startswith(system_root + os.sep):
                row.update(_finding(row, "medium", "defender_exclusion_system_path",
                                    f"Defender 排除了 Windows 系统目录：{cleaned}，系统目录内恶意文件不会被扫描",
                                    "除非确认是系统组件兼容性问题，否则删除系统目录排除项；确需排除时只精确到单个文件并定期复核。"))
            else:
                row.update(_finding(row, "low", "defender_exclusion_path",
                                    f"存在 Defender 路径排除项：{cleaned}",
                                    "确认该排除项仍为必要的软件兼容性设置；定期复核，不再需要时删除。"))
    elif cat_low in ("extensions", "extension"):
        ext = value.lower().strip()
        while ext.startswith("*."):
            ext = ext[2:]
        if ext.startswith("."):
            ext = ext[1:]
        if ext == "*":
            row.update(_finding(row, "high", "defender_exclusion_blanket_extension",
                                "Defender 排除了全部扩展名（*），文件扫描被大幅削弱",
                                "删除该 Extensions 排除项，仅对确需排除的单一文件类型做窄范围排除。"))
        elif ext in _HIGH_RISK_EXCLUSION_EXTENSIONS:
            row.update(_finding(row, "high", "defender_exclusion_high_risk_extension",
                                f"Defender 排除了高风险可执行/脚本扩展名：.{ext}，攻击者可直接投放此类文件",
                                "删除该扩展名排除项；若为开发编译目录临时排除，请改为精确目录排除并在完成后移除。"))
        elif ext in _DANGEROUS_EXCLUSION_EXTENSIONS:
            row.update(_finding(row, "medium", "defender_exclusion_script_extension",
                                f"Defender 排除了可携带脚本/宏的扩展名：.{ext}",
                                "确认排除范围是否必要；建议删除扩展名级排除，改为对具体可信文件/构建输出目录设置临时排除。"))
        else:
            row.update(_finding(row, "low", "defender_exclusion_extension",
                                f"存在 Defender 扩展名排除项：.{ext}",
                                "确认该扩展名排除仍为必要兼容性设置，定期复核并在不需要时删除。"))
    elif cat_low in ("processes", "process"):
        cleaned = value.strip().strip('"')
        base = os.path.basename(cleaned.replace("/", "\\")).lower()
        if cleaned == "*":
            row.update(_finding(row, "high", "defender_exclusion_blanket_process",
                                "Defender 排除了全部进程（*），任意程序的活动都不会被扫描",
                                "立即删除该 Processes 排除项并运行一次快速扫描。"))
        elif base in _SCRIPT_HOST_NAMES:
            row.update(_finding(row, "high", "defender_exclusion_script_host_process",
                                f"Defender 排除了脚本宿主/系统工具进程：{cleaned}，可被用来代理执行任意脚本/载荷",
                                "删除对 powershell/cmd/wscript/mshta/rundll32 等宿主进程的排除，改为仅对具体可信程序文件做排除。"))
        elif cleaned not in ("", "*") and _is_user_writable_path(cleaned):
            row.update(_finding(row, "high", "defender_exclusion_user_process",
                                f"Defender 排除了用户可写目录下的进程：{cleaned}，该路径进程可绕过扫描",
                                "删除用户可写目录进程排除项；如确需排除某个可信程序，改用其受保护安装目录下的绝对路径并定期复核。"))
        else:
            row.update(_finding(row, "low", "defender_exclusion_process",
                                f"存在 Defender 进程排除项：{cleaned}",
                                "确认该进程排除仍为必要设置，定期复核并在不需要时删除。"))
    else:
        return _invalid_row(row, f"未知的 Defender 排除项类别：{category}")
    return _finish(row)


def analyze_smartscreen(record: dict[str, Any]) -> dict[str, Any]:
    name = str(record.get("name") or "").strip()
    low = name.lower()
    value = record.get("value")
    row = _base_row("smartscreen", record, name, value)
    text = str(value or "").strip().lower()
    disabled = False
    if low == "enablesmartscreen":
        disabled = _as_int(value) == 0
    else:
        disabled = text in ("off", "0", "disabled", "false")
    if disabled:
        row.update(_finding(row, "high", "smartscreen_disabled",
                            f"SmartScreen 已被关闭（{name}={value}），下载/运行未知程序时缺少云信誉拦截",
                            "在 Windows 安全中心 → 应用和浏览器控制 → 基于声誉的保护中开启 SmartScreen，并删除 EnableSmartScreen=0 策略值。"))
    else:
        row["reasons"].append(f"SmartScreen 未被关闭（{name}={value}）")
    return _finish(row)


def analyze_firewall(record: dict[str, Any]) -> dict[str, Any]:
    name = str(record.get("name") or "").strip()
    low = name.lower()
    value = record.get("value")
    profile = str(record.get("profile") or "").strip().lower()
    row = _base_row("firewall", record, name, value)
    row["profile"] = profile
    number = _as_int(value)
    if low == "enablefirewall":
        if number == 0:
            if profile == "public":
                severity, issue = "high", "firewall_public_disabled"
                text = "公用网络配置文件防火墙已关闭（EnableFirewall=0），公共 Wi-Fi 下暴露本机端口"
            elif profile in ("standard", "private"):
                severity, issue = "high", "firewall_private_disabled"
                text = "专用/标准网络配置文件防火墙已关闭（EnableFirewall=0），局域网设备可直连本机端口"
            else:
                severity, issue = "medium", "firewall_domain_disabled"
                text = "域网络配置文件防火墙已关闭（EnableFirewall=0）"
            row.update(_finding(row, severity, issue, text,
                                "打开 Windows 安全中心 → 防火墙和网络保护，为对应网络配置文件重新开启防火墙；不要通过第三方“一键关闭”工具长期关闭防火墙。"))
        else:
            row["reasons"].append(f"{profile or '防火墙'}配置文件防火墙已启用")
    elif low == "defaultinboundaction":
        # 0 = 允许入站，1 = 阻止入站
        if number == 0:
            row.update(_finding(row, "high", "firewall_inbound_allow",
                                "防火墙默认入站动作为允许（DefaultInboundAction=0），未匹配规则的入站连接会被放行",
                                "将对应配置文件的 DefaultInboundAction 恢复为 1（阻止），并检查是否存在宽松的入站放行规则。"))
        else:
            row["reasons"].append("防火墙默认入站动作正常（阻止）")
    else:
        return _invalid_row(row, "未知的防火墙设置项")
    return _finish(row)


def analyze_baseline_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("安全基线记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "uac":
        return analyze_uac(record)
    if kind == "defender":
        return analyze_defender(record)
    if kind == "defender_exclusion":
        return analyze_defender_exclusion(record)
    if kind == "smartscreen":
        return analyze_smartscreen(record)
    if kind == "firewall":
        return analyze_firewall(record)

    name = str(record.get("name") or "").strip()
    value = record.get("value")
    row = _base_row(kind, record, name, value)
    if kind == "smb1":
        number = _as_int(value)
        if number == 1:
            row.update(_finding(row, "high", "smb1_enabled",
                                "SMBv1 已启用（SMB1=1），存在 EternalBlue 等历史漏洞利用面",
                                "在“启用或关闭 Windows 功能”中取消 SMB 1.0/CIFS 文件共享支持，或将 LanmanServer\\Parameters\\SMB1 设为 0 后重启。"))
        elif number == 0:
            row["reasons"].append("SMBv1 已禁用")
        else:
            return _invalid_row(row, "SMB1 取值无法识别")
        return _finish(row)
    if kind == "rdp":
        deny = _as_int(value)
        nla = _as_int(record.get("nla"))
        if deny == 1:
            row["reasons"].append("远程桌面已禁用")
        elif deny == 0:
            if nla == 0:
                row.update(_finding(row, "high", "rdp_enabled_without_nla",
                                    "远程桌面已启用且未要求网络级身份验证（NLA），暴露面风险较高",
                                    "如不需要远程桌面，启用“远程桌面”关闭开关（fDenyTSConnections=1）；确需使用请开启 NLA（UserAuthentication=1），并限制来源 IP/启用账户锁定策略。"))
            else:
                row.update(_finding(row, "medium", "rdp_enabled",
                                    "远程桌面已启用（fDenyTSConnections=0，NLA 已开启）",
                                    "确认是否需要长期开放 3389 端口；不需要时关闭远程桌面，需要时使用防火墙限制来源 IP 并启用强密码/多因素认证。"))
        else:
            return _invalid_row(row, "RDP 开关取值无法识别")
        return _finish(row)
    if kind == "powershell":
        policy = str(value or "").strip().lower()
        if policy in ("unrestricted", "bypass"):
            row.update(_finding(row, "medium", "powershell_execution_policy_weak",
                                f"PowerShell 执行策略过于宽松（{name}={value}），脚本可无限制运行",
                                "将执行策略设为 RemoteSigned 或 AllSigned（Set-ExecutionPolicy RemoteSigned），避免长期使用 Bypass/Unrestricted。"))
        elif policy:
            row["reasons"].append(f"PowerShell 执行策略：{value}")
        else:
            row["reasons"].append("未配置宽松的 PowerShell 执行策略")
        return _finish(row)
    if kind == "lsa_protection":
        number = _as_int(value)
        if number == 0:
            row.update(_finding(row, "low", "lsa_ppl_disabled",
                                "LSA 保护未启用（RunAsPPL=0），LSASS 进程未以 PPL 运行",
                                "在注册表 Lsa 键将 RunAsPPL 设为 1（或 2 启用 UEFI 锁定）后重启，可降低凭据窃取类攻击成功率。"))
        elif number in (1, 2):
            row["reasons"].append("LSA 保护已启用（RunAsPPL 已配置）")
        else:
            row["reasons"].append(f"LSA 保护状态：RunAsPPL={value}")
        return _finish(row)
    return _invalid_row(row, "未知的安全基线检查类型")


def _base_row(kind: str, record: dict[str, Any], name: str, value: Any) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind or "未知类型"),
        "location": str(record.get("location") or ""),
        "name": name,
        "target": name,
        "value": "" if value is None else str(value),
        "issues": [],
        "reasons": [],
        "advice": "",
        "risk_reason": "",
        "severity": "none",
        "risk": "none",
        "score": 0,
        "invalid": False,
        "risky": False,
    }


def _finding(row: dict[str, Any], severity: str, issue: str, reason: str, advice: str) -> dict[str, Any]:
    row["severity"] = severity
    row["issues"] = [issue]
    row["reasons"] = [reason]
    row["advice"] = advice
    return row


def _invalid_row(row: dict[str, Any], reason: str) -> dict[str, Any]:
    row["severity"] = "invalid"
    row["issues"] = ["invalid_baseline_item"]
    row["reasons"] = [f"{reason}（失效/损坏，不计入风险等级）"]
    return _finish(row)


def _finish(row: dict[str, Any]) -> dict[str, Any]:
    severity = row.get("severity") or "none"
    row["risk"] = severity
    row["score"] = _SCORES.get(severity, 0) + (
        5 if severity in ("critical", "high", "medium", "low") and len(set(row.get("issues") or [])) > 1 else 0)
    row["invalid"] = severity == "invalid"
    row["risky"] = severity in ("critical", "high", "medium")
    row["risk_reason"] = "；".join(row.get("reasons") or [])
    return row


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


def _enum_exclusion_values(root: Any, path: str) -> list[str]:
    if winreg is None:
        return []
    names: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            index = 0
            while True:
                try:
                    name, _value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                names.append(str(name))
                index += 1
    except OSError:
        return []
    return names


def enumerate_baseline() -> list[dict[str, Any]]:
    """只读枚举系统安全基线注册表值。"""
    if os.name != "nt" or winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    records: list[dict[str, Any]] = []

    def add(kind: str, path: str, name: str, value: Any, **extra: Any) -> None:
        record = {
            "kind": kind, "name": name, "value": value,
            "location": f"HKLM\\{path}\\{name}" if name else f"HKLM\\{path}",
        }
        record.update(extra)
        records.append(record)

    for name in ("EnableLUA", "ConsentPromptBehaviorAdmin", "PromptOnSecureDesktop",
                 "LocalAccountTokenFilterPolicy"):
        value = _query_value(hklm, UAC_KEY, name)
        if value is not None:
            add("uac", UAC_KEY, name, value)

    for path in (DEFENDER_POLICY_KEY, DEFENDER_POLICY_RT_KEY, DEFENDER_STATE_RT_KEY):
        for name in _DEFENDER_FLAGS:
            value = _query_value(hklm, path, name)
            if value is not None:
                add("defender", path, name, value)

    value = _query_value(hklm, SMARTSCREEN_EXPLORER_KEY, "SmartScreenEnabled")
    if value is not None:
        add("smartscreen", SMARTSCREEN_EXPLORER_KEY, "SmartScreenEnabled", value)
    value = _query_value(hklm, SMARTSCREEN_POLICY_KEY, "EnableSmartScreen")
    if value is not None:
        add("smartscreen", SMARTSCREEN_POLICY_KEY, "EnableSmartScreen", value)

    for profile in ("DomainProfile", "StandardProfile", "PublicProfile"):
        path = f"{FIREWALL_POLICY_KEY}\\{profile}"
        short = profile.replace("Profile", "").lower()
        for name in ("EnableFirewall", "DefaultInboundAction"):
            value = _query_value(hklm, path, name)
            if value is not None:
                add("firewall", path, name, value, profile=short)

    value = _query_value(hklm, SMB_SERVER_KEY, "SMB1")
    if value is not None:
        add("smb1", SMB_SERVER_KEY, "SMB1", value)

    deny = _query_value(hklm, RDP_KEY, "fDenyTSConnections")
    nla = _query_value(hklm, RDP_TCP_KEY, "UserAuthentication")
    if deny is not None:
        records.append({
            "kind": "rdp", "name": "fDenyTSConnections", "value": deny,
            "nla": nla, "location": f"HKLM\\{RDP_KEY}\\fDenyTSConnections",
        })

    value = _query_value(hklm, POWERSHELL_KEY, "ExecutionPolicy")
    if value is not None:
        add("powershell", POWERSHELL_KEY, "ExecutionPolicy", value)

    value = _query_value(hklm, LSA_KEY, "RunAsPPL")
    if value is not None:
        add("lsa_protection", LSA_KEY, "RunAsPPL", value)

    # Defender 排除项（HKLM 常规配置 + 组策略配置；无排除项时不产生记录）
    for base in (DEFENDER_EXCLUSIONS_KEY, DEFENDER_POLICY_EXCLUSIONS_KEY):
        for subkey in _EXCLUSION_SUBKEYS:
            sub_path = f"{base}\\{subkey}"
            for item in _enum_exclusion_values(hklm, sub_path):
                records.append({
                    "kind": "defender_exclusion",
                    "category": subkey,
                    "name": item,
                    "value": item,
                    "location": f"HKLM\\{sub_path}\\{item}",
                })
    return records


def audit_baseline(records: list[dict[str, Any]] | None = None, *,
                   limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检系统安全基线；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持安全基线巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_baseline()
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
            analyzed.append(analyze_baseline_record(record))
        except Exception:  # noqa: BLE001 - 单条记录异常不影响整体巡检
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["location"].lower()))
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
        "note": "只读检查系统安全基线（UAC/Defender 策略与排除项/SmartScreen/防火墙/SMBv1/RDP/PowerShell 策略/LSA 保护），"
                "不修改注册表、系统策略、防火墙或服务；当前值反映注册表配置，系统最终生效状态以 Windows 安全中心为准。",
    }
