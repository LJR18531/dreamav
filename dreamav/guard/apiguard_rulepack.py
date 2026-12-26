"""DreamAVApiGuard 原创内置系统规则包（仅系统租户 owner 0）。

规则全部由 DreamAV 独立设计：只描述 Windows 公开的持久化、凭据访问、UAC 绕过、
破坏性命令与防御规避行为面，不包含任何第三方安全厂商的私有规则、字符串或数据。
分两类动作：

* ``block``：窄范围、高置信的单点行为，在 block 模式下由内核在 API 生效前拒绝；
* ``monitor``：覆盖面更广的观测点，只记录事件并送入行为链，不阻断正常软件。

规则顺序固定为 block 在前、monitor 在后；驱动按租户规则顺序返回首个命中，
该顺序确保窄范围阻断不会被宽范围观测规则遮蔽。系统规则与共享 256 规则池的
关系由 ``kernel_api_guard`` 与测试校验（系统占 224，合作租户保留 32 槽）。
"""
from __future__ import annotations

from typing import Any

PROCESS_STRIP_MASK = 0x2 | 0x8 | 0x10 | 0x20 | 0x40  # TERMINATE|VM_OP|VM_READ|VM_WRITE|DUP
CREDENTIAL_STRIP_MASK = 0x10 | 0x40  # VM_READ|DUP_HANDLE


def _pa(action: str, target: str, mask: int = PROCESS_STRIP_MASK) -> dict[str, Any]:
    return {
        "type": "process_access", "action": action, "caller": "*",
        "target": target, "operations": ["create", "duplicate"],
        "access_mask": mask,
    }


def _reg(action: str, target: str, value: str = "",
         operations: Any = "all") -> dict[str, Any]:
    return {
        "type": "registry", "action": action, "caller": "*",
        "target": target, "value": value, "operations": operations,
    }


def _pc(action: str, target: str, value: str, caller: str = "*") -> dict[str, Any]:
    return {
        "type": "process_create", "action": action, "caller": caller,
        "target": target, "value": value,
    }


# ---------------------------------------------------------------------------
# process_access：凭据存储与关键系统进程
# ---------------------------------------------------------------------------
_PROCESS_BLOCK = (
    _pa("block", "lsass.exe"),
    _pa("block", "lsaiso.exe", CREDENTIAL_STRIP_MASK),
)

_PROCESS_MONITOR_TARGETS = (
    "winlogon.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe",
    "spoolsv.exe", "explorer.exe", "dwm.exe", "svchost.exe", "MsMpEng.exe",
    "MpDefenderCoreService.exe", "SecurityHealthService.exe", "SenseIR.exe",
    "SenseCncProxy.exe", "SgrmBroker.exe", "sppsvc.exe", "SppExtComObj.exe",
    "taskhostw.exe", "runtimebroker.exe", "sihost.exe", "SearchIndexer.exe",
    "SearchProtocolHost.exe", "audiodg.exe", "fontdrvhost.exe",
)
_PROCESS_MONITOR = tuple(_pa("monitor", target) for target in _PROCESS_MONITOR_TARGETS)


# ---------------------------------------------------------------------------
# registry：高置信阻断（IFEO / UAC 文件类劫持）
# ---------------------------------------------------------------------------
_REGISTRY_BLOCK = (
    _reg("block",
         r"HKLM\SOFTWARE\*Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*",
         "Debugger", ["set_value"]),
    _reg("block", r"HKLM\SOFTWARE\Classes\ms-settings\Shell\Open\command"),
    _reg("block", r"HKLM\SOFTWARE\Classes\mscfile\Shell\Open\command"),
    _reg("block", r"HKCU\Software\Classes\ms-settings\Shell\Open\command"),
    _reg("block", r"HKCU\Software\Classes\mscfile\Shell\Open\command"),
    _reg("block", r"HKCU\Software\Classes\exefile\Shell\Runas\command"),
)


# ---------------------------------------------------------------------------
# registry：观测级启动项 / 登录 / 服务 / 安全策略 / COM / 关联键
# ---------------------------------------------------------------------------
_REGISTRY_MONITOR: tuple[dict[str, Any], ...] = (

    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run*', operations=['set_value', 'delete_value']),
    _reg("monitor", 'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run*', operations=['set_value', 'delete_value']),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run*', operations=['set_value', 'delete_value']),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run*', operations=['set_value', 'delete_value']),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run*', operations=['set_value', 'delete_value']),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows'),
    _reg("monitor", 'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows'),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\DOS Devices'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellServiceObjectDelayLoad'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SharedTaskScheduler'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Authentication\\Credential Providers*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Authentication\\Credential Provider Filters*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Authentication\\PLAP Providers*'),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\Scripts\\Startup*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\*Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\*', 'GlobalFlag', operations="all"),
    _reg("monitor", 'HKLM\\SOFTWARE\\*Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\*', 'VerifierDlls', operations="all"),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Custom*'),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Custom*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\*', 'ImagePath', operations="all"),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\*', 'ServiceDll', operations="all"),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\*', 'FailureCommand', operations="all"),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\*\\Parameters'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\*\\Parameters', 'ServiceDll', operations="all"),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\*\\Parameters', 'DllName', operations="all"),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\WBEM\\ESS\\*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Wbem\\CIMOM'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer'),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments'),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppLocker'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender Security Center*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows Security Health*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\WdNisSvc*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\WdBoot*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\WdFilter*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\WdNisDrv*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\SecurityHealthService*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\wscsvc*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy'),
    _reg("monitor", 'HKCU\\Software\\Classes\\CLSID\\*\\*Server32'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Classes\\CLSID\\*\\*Server32'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Classes\\WOW6432Node\\CLSID\\*\\*Server32'),
    _reg("monitor", 'HKCU\\Software\\Classes\\CLSID\\*\\TreatAs'),
    _reg("monitor", 'HKCU\\Software\\Classes\\Folder\\Shell\\Open\\Command'),
    _reg("monitor", 'HKCU\\Software\\Classes\\ms-settings\\CurVer'),
    _reg("monitor", 'HKCU\\Software\\Classes\\mscfile\\CurVer'),
    _reg("monitor", 'HKCU\\Software\\Classes\\ms-msdt\\Shell\\Open\\Command'),
    _reg("monitor", 'HKCU\\Software\\Classes\\search-ms\\Shell\\Open\\Command'),
    _reg("monitor", 'HKCU\\Software\\Classes\\ms-officecmd\\Shell\\Open\\Command'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Classes\\Protocols\\Handler*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Command Processor', 'AutoRun', operations="all"),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Command Processor', 'AutoRun', operations="all"),
    _reg("monitor", 'HKCU\\Environment', 'UserInitMprLogonScript', operations="all"),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment', 'UserInitMprLogonScript', operations="all"),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Print\\Providers*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\NetworkProvider*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Drivers32*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Safeboot*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell', 'ExecutionPolicy', operations="all"),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell', 'ExecutionPolicy', operations="all"),
    _reg("monitor", 'HKLM\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ExtensionInstallForcelist*'),
    _reg("monitor", 'HKCU\\Software\\Policies\\Google\\Chrome\\ExtensionInstallForcelist*'),
    _reg("monitor", 'HKCU\\Software\\Policies\\Microsoft\\Edge\\ExtensionInstallForcelist*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Policies\\Mozilla\\Firefox\\Extensions'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Google\\Chrome\\NativeMessagingHosts*'),
    _reg("monitor", 'HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Edge\\NativeMessagingHosts*'),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts*'),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Office\\16.0\\Excel\\Security'),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Office\\16.0\\Word\\Security'),
    _reg("monitor", 'HKCU\\Software\\Microsoft\\Office\\16.0\\PowerPoint\\Security'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'),
)


# ---------------------------------------------------------------------------
# process_create：高置信阻断（破坏、防御关闭、脚本宿主远程执行）
# ---------------------------------------------------------------------------
_PROCESS_CREATE_BLOCK: tuple[dict[str, Any], ...] = (
    _pc("block", "vssadmin.exe", "*delete*shadows*"),
    _pc("block", "wbadmin.exe", "*delete*catalog*"),
    _pc("block", "bcdedit.exe", "*recoveryenabled*no*"),
    _pc("block", "bcdedit.exe", "*bootstatuspolicy*ignoreallfailures*"),
    _pc("block", "wmic.exe", "*shadowcopy*delete*"),
    _pc("block", "powershell.exe", "*win32_shadowcopy*delete*"),
    _pc("block", "pwsh.exe", "*win32_shadowcopy*delete*"),
    _pc("block", "mshta.exe", "*http://*"),
    _pc("block", "mshta.exe", "*https://*"),
    _pc("block", "mshta.exe", "*javascript:*"),
    _pc("block", "mshta.exe", "*vbscript:*"),
    _pc("block", "regsvr32.exe", "*scrobj.dll*"),
    _pc("block", "regsvr32.exe", "*/i:http*"),
    _pc("block", "regsvr32.exe", "*/i:https*"),
    _pc("block", "rundll32.exe", "*javascript:*"),
    _pc("block", "certutil.exe", "*-urlcache*-split*http*"),
    _pc("block", "schtasks.exe", "* -enc*"),
    _pc("block", "schtasks.exe", r"*\users\public\*"),
    _pc("block", "sc.exe", "*stop*windefend*"),
    _pc("block", "sc.exe", "*delete*windefend*"),
    _pc("block", "sc.exe", "*config*windefend*start*=*disabled*"),
    _pc("block", "net.exe", "*stop*windefend*"),
    _pc("block", "taskkill.exe", "*msmpeng.exe*"),
    _pc("block", "taskkill.exe", "*securityhealthservice.exe*"),
    _pc("block", "powershell.exe", "*set-mppreference*-disable*"),
    _pc("block", "pwsh.exe", "*set-mppreference*-disable*"),
    _pc("block", "cmd.exe", "*", caller="winlogon.exe"),
    _pc("block", "powershell.exe", "*", caller="winlogon.exe"),
    _pc("block", "wscript.exe", "*", caller="winlogon.exe"),
    _pc("block", "cmd.exe", "*", caller="spoolsv.exe"),
    _pc("block", "powershell.exe", "*", caller="spoolsv.exe"),
    _pc("block", "wscript.exe", "*", caller="spoolsv.exe"),
    _pc("block", "powershell.exe", "* -enc*", caller="wscript.exe"),
    _pc("block", "powershell.exe", "* -enc*", caller="cscript.exe"),
    _pc("block", "powershell.exe", "* -enc*", caller="mshta.exe"),
    _pc("block", "cmd.exe", "*http*", caller="mshta.exe"),
    _pc("block", "wscript.exe", "*", caller="mshta.exe"),
)


# ---------------------------------------------------------------------------
# process_create：观测级 LOLBin / 编码 / 下载 / 防御规避 / 异常进程链
# ---------------------------------------------------------------------------
_PROCESS_CREATE_MONITOR: tuple[dict[str, Any], ...] = (

    _pc("monitor", 'powershell.exe', '* -enc*'),
    _pc("monitor", 'powershell.exe', '*-w hidden*'),
    _pc("monitor", 'powershell.exe', '*-nop*-w hidden*'),
    _pc("monitor", 'powershell.exe', '*downloadstring*'),
    _pc("monitor", 'powershell.exe', '*downloadfile*'),
    _pc("monitor", 'powershell.exe', '*invoke-webrequest*'),
    _pc("monitor", 'powershell.exe', '*invoke-expression*'),
    _pc("monitor", 'powershell.exe', '*frombase64string*'),
    _pc("monitor", 'powershell.exe', '*add-mppreference*exclusion*'),
    _pc("monitor", 'powershell.exe', '*net.firewallprofile*enabled*false*'),
    _pc("monitor", 'wmic.exe', '*process*call*create*'),
    _pc("monitor", 'wmic.exe', '*process*get*commandline*'),
    _pc("monitor", 'mshta.exe', '*'),
    _pc("monitor", 'regsvr32.exe', '*/i:*'),
    _pc("monitor", 'rundll32.exe', '*\\users\\public\\*'),
    _pc("monitor", 'rundll32.exe', '*\\windows\\temp\\*'),
    _pc("monitor", 'msiexec.exe', '*http://*'),
    _pc("monitor", 'msiexec.exe', '*https://*'),
    _pc("monitor", 'certutil.exe', '*-urlcache*'),
    _pc("monitor", 'certutil.exe', '*-decode*'),
    _pc("monitor", 'certutil.exe', '*-decodehex*'),
    _pc("monitor", 'bitsadmin.exe', '*/transfer*'),
    _pc("monitor", 'bitsadmin.exe', '*http*'),
    _pc("monitor", 'curl.exe', '*-o*http*'),
    _pc("monitor", 'wget.exe', '*http*'),
    _pc("monitor", 'netsh.exe', '*advfirewall*state*off*'),
    _pc("monitor", 'netsh.exe', '*firewall*opmode*disable*'),
    _pc("monitor", 'wevtutil.exe', '*clear-log*'),
    _pc("monitor", 'wevtutil.exe', '*cl*'),
    _pc("monitor", 'sc.exe', '*stop*wscsvc*'),
    _pc("monitor", 'sc.exe', '*delete*securityhealthservice*'),
    _pc("monitor", 'taskkill.exe', '*senseir.exe*'),
    _pc("monitor", 'taskkill.exe', '*mssense.exe*'),
    _pc("monitor", 'reg.exe', '*microsoft\\windows defender*'),
    _pc("monitor", 'reg.exe', '*windows nt\\currentversion\\winlogon*'),
    _pc("monitor", 'vssadmin.exe', '*delete*'),
    _pc("monitor", 'wbadmin.exe', '*delete*'),
    _pc("monitor", 'diskshadow.exe', '*'),
    _pc("monitor", 'diskpart.exe', '*clean*'),
    _pc("monitor", 'powershell.exe', '*\\users\\public\\*'),
    _pc("monitor", 'powershell.exe', '*\\windows\\temp\\*'),
    _pc("monitor", 'wscript.exe', '*\\users\\public\\*'),
    _pc("monitor", 'mshta.exe', '*\\users\\public\\*'),
    _pc("monitor", 'net.exe', '*user* /add*'),
    _pc("monitor", 'net.exe', '*localgroup*administrators* /add*'),
    _pc("monitor", 'powershell.exe', '*', caller='w3wp.exe'),
    _pc("monitor", 'cmd.exe', '*', caller='w3wp.exe'),
)


BUILTIN_SYSTEM_RULES: tuple[dict[str, Any], ...] = (
    _PROCESS_BLOCK
    + _PROCESS_MONITOR
    + _REGISTRY_BLOCK
    + _REGISTRY_MONITOR
    + _PROCESS_CREATE_BLOCK
    + _PROCESS_CREATE_MONITOR
)


__all__ = ["BUILTIN_SYSTEM_RULES"]
