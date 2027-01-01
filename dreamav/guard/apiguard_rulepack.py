"""DreamAVApiGuard 原创内置系统规则包（仅系统租户 owner 0）。

规则全部由 DreamAV 独立设计：只描述 Windows 公开的持久化、凭据访问、UAC 绕过、
破坏性命令与防御规避行为面，不包含任何第三方安全厂商的私有规则、字符串或数据。
分两类动作：

* ``block``：窄范围、高置信的单点行为，在 block 模式下由内核在 API 生效前拒绝；
* ``monitor``：覆盖面更广的观测点，只记录事件并送入行为链，不阻断正常软件。

rule 顺序固定为 block 在前、monitor 在后。驱动 1.7.1 起在 process_access 匹配中
跳过与 DesiredAccess 无交集的规则并继续检查同租户后续规则；1.7.2 起
process_create 按完整 UNICODE_STRING 长度匹配命令行，不再受 260 字符截断限制；
1.7.3 起通配匹配中规则的反斜杠 `\\` 同时匹配正斜杠 `/`（单向），防止
`C:/Users/Public/...` 这类正斜杠写法绕过反斜杠路径规则，同时保持 `*/clear*` 等
正斜杠开关模式不误匹配路径反斜杠；1.8.1 驱动将租户规则压缩的重叠拷贝改为
overlap-safe 的 RtlMoveMemory，wire layout 不变。1.8.0 将驱动共享规则池扩展到
512 条（单租户上限 480，至少为另一租户保留 32 槽），1.8.1 规则包共 319 条
（233 block / 86 monitor），后续新增 AMSI/ETW 绕过与 LSASS 转储 LOLBin 等高置信阻断规则后当前为
335 条（249 block / 86 monitor），系统常驻时仍为合作租户留出 177 个可用槽位
（且至少 32 槽有硬性保留）。系统规则与共享规则池的关系由 ``kernel_api_guard``
与测试校验。
"""
from __future__ import annotations

from typing import Any

# PROCESS_TERMINATE(0x1) must stay in the strip mask: without it a caller that
# only requests terminate access never intersects the rule mask, so both block
# and monitor rules silently miss terminate-only opens.
PROCESS_STRIP_MASK = 0x1 | 0x2 | 0x8 | 0x10 | 0x20 | 0x40  # TERMINATE|CREATE_THREAD|VM_OP|VM_READ|VM_WRITE|DUP_HANDLE
# Cross-process injection rights for high-risk callers (script hosts, Office
# and browsers): CREATE_THREAD | VM_OPERATION | VM_READ(THREAD_SET_CONTEXT) |
# VM_WRITE | DUP_HANDLE.  Deliberately excludes PROCESS_TERMINATE so normal
# task management (e.g. PowerShell Stop-Process) still works.
INJECTION_STRIP_MASK = 0x2 | 0x8 | 0x10 | 0x20 | 0x40  # 0x7A
# Target-side injection-only mask: no VM_READ and no TERMINATE, so Defender /
# DreamAV memory scanners and service stop operations remain functional while
# WriteProcessMemory / CreateRemoteThread / duplicate-handle injection is cut.
INJECTION_TARGET_MASK = 0x2 | 0x8 | 0x20 | 0x40  # 0x6A
# Broad "any target" callers (browsers, runtimes, installers, explorer) keep
# CREATE_THREAD | VM_OPERATION | VM_WRITE but drop DUP_HANDLE: browser sandbox
# brokers and shell plumbing legitimately duplicate handles to their own child
# processes.  High-value target rules above still block DUP_HANDLE (0x6A).
INJECTION_WRITE_MASK = 0x2 | 0x8 | 0x20  # 0x2A


def _pa(action: str, target: str, mask: int = PROCESS_STRIP_MASK,
        caller: str = "*") -> dict[str, Any]:
    return {
        "type": "process_access", "action": action, "caller": caller,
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


def _ki(action: str, target: str, kind: str = "kernel", caller: str = "*") -> dict[str, Any]:
    return {
        "type": "kernel_image", "action": action, "caller": caller,
        "target": target, "value": kind, "operations": ["load"], "access_mask": 0,
    }


def _tc(action: str, target: str, caller: str = "*") -> dict[str, Any]:
    return {
        "type": "thread_create", "action": action, "caller": caller,
        "target": target, "value": "", "operations": ["create"], "access_mask": 0,
    }


# ---------------------------------------------------------------------------
# process_access：凭据存储、关键系统进程与进程注入
# 顺序：核心目标全掩码 block（0x7B，含 TERMINATE）→ 高危调用方注入 block
# （0x7A / 0x2A）→ 其他关键目标注入 block（0x6A，不含 VM_READ/TERMINATE）→
# 观测级 monitor（0x7B）。驱动 1.7.1 起跳过与 DesiredAccess 无交集的规则，
# 旧 1.7.0 下该顺序也避免零交集调用方规则遮蔽核心目标规则。
# ---------------------------------------------------------------------------
_PROCESS_CORE_BLOCK = (
    _pa("block", "lsass.exe"),
    _pa("block", "lsaiso.exe"),
    # Core system processes: terminate / inject / duplicate / read memory is
    # never needed by normal software.  Query-limited access stays allowed.
    _pa("block", "winlogon.exe"),
    _pa("block", "services.exe"),
    _pa("block", "wininit.exe"),
    _pa("block", "csrss.exe"),
    _pa("block", "smss.exe"),
    # Defender's own processes are frequent tamper targets (terminate, inject,
    # duplicate handle, read memory).  Normal callers only query limited info,
    # which is intentionally outside PROCESS_STRIP_MASK.
    _pa("block", "MsMpEng.exe"),
    _pa("block", "MpDefenderCoreService.exe"),
    _pa("block", "SecurityHealthService.exe"),
    # Defender for Endpoint sensor process: normal software never needs
    # terminate/duplicate/read control over it.
    _pa("block", "MsSense.exe"),
    # Sense helper processes (SenseIR / SenseCncProxy / SenseNdr / SenseSamples):
    # normal software never opens them with terminate, injection or duplicate
    # rights.  MsSense.exe is matched by its own rule above; this wildcard is
    # basename-only and does not match the Ms prefix.
    _pa("block", "Sense*.exe"),
)

# Script hosts / Office never need cross-process VM_WRITE / remote-thread
# rights in normal use; browsers and temp-dir callers use the narrower
# no-VM_READ mask.  Public/Downloads executables get the full injection mask.
_INJECTION_CALLERS_FULL = (
    # Basename wildcard fusion: one slot covers powershell.exe, pwsh.exe and
    # powershell_ise.exe with the full injection mask.
    "p*w*sh*.exe",
    # Basename wildcard fusion: covers wscript.exe and cscript.exe (and other
    # *script.exe hosts) with the full injection mask.
    "*script.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "winword.exe", "excel.exe", "outlook.exe",
    "powerpnt.exe", "msaccess.exe", "onenote.exe", "mspub.exe",
)
_INJECTION_CALLER_PATHS_FULL = (
    r"*\Users\Public\*",
    r"*\Downloads\*",
)
_INJECTION_CALLER_PATHS_WRITE = (
    # Wildcard fusion: covers both Windows\Temp and AppData\Local\Temp (and any
    # other Temp staging directory) with the handle-dup-free write mask 0x2A.
    r"*\Temp\*",
)
_INJECTION_CALLERS_WRITE = (
    # Basename wildcard fusion: msedge*.exe covers msedge.exe and embedded
    # WebView2 (msedgewebview2.exe) with the same write-injection mask 0x2A.
    "msedge*.exe", "chrome.exe",
    # Basename wildcard fusion: covers python.exe, pythonw.exe and versioned
    # python3*.exe launchers with the same write-injection mask 0x2A.
    "python*.exe", "node.exe", "w3wp.exe",
    "installutil.exe", "msbuild.exe", "regasm.exe", "regsvcs.exe",
    "msiexec.exe", "explorer.exe",
)
_INJECTION_CALLER_BLOCK = (
    tuple(_pa("block", "*", INJECTION_STRIP_MASK, caller) for caller in _INJECTION_CALLERS_FULL)
    + tuple(_pa("block", "*", INJECTION_STRIP_MASK, caller) for caller in _INJECTION_CALLER_PATHS_FULL)
    + tuple(_pa("block", "*", INJECTION_WRITE_MASK, caller) for caller in _INJECTION_CALLERS_WRITE)
    + tuple(_pa("block", "*", INJECTION_WRITE_MASK, caller) for caller in _INJECTION_CALLER_PATHS_WRITE)
)

# Additional high-value injection targets.  Target-side mask excludes
# PROCESS_VM_READ and PROCESS_TERMINATE so memory scanners and normal process
# management are not broken; Windows Search stays readable.
_INJECTION_TARGETS = (
    "dwm.exe",
    # Basename wildcard fusion: one rule covers all Sense/Spp/Search helpers.
    "Sense*.exe", "SgrmBroker.exe",
    "Spp*.exe",
    "taskhostw.exe", "runtimebroker.exe", "sihost.exe",
    "svchost.exe",
    "Search*.exe", "wmiprvse.exe", "spoolsv.exe",
    "MpCmdRun.exe", "NisSrv.exe",
    # Logon/UAC/security UI and userinit are high-value injection targets;
    # 0x6A leaves terminate and memory read alone.
    "LogonUI.exe", "userinit.exe", "Consent.exe",
    "smartscreen.exe", "LockApp.exe",
)
_INJECTION_TARGET_BLOCK = tuple(
    _pa("block", target, INJECTION_TARGET_MASK) for target in _INJECTION_TARGETS
)

_PROCESS_BLOCK = (
    _PROCESS_CORE_BLOCK + _INJECTION_CALLER_BLOCK + _INJECTION_TARGET_BLOCK
)

_PROCESS_MONITOR_TARGETS = (
    "explorer.exe",
)
_PROCESS_MONITOR = tuple(_pa("monitor", target) for target in _PROCESS_MONITOR_TARGETS)


# ---------------------------------------------------------------------------
# registry：高置信阻断（IFEO / UAC 文件类与协议处理器劫持）
# HKCU rules use HKU\* instead of HKCU: the client expands HKCU to the SID of
# the uploading process only, which misses other logged-in users (and maps to
# the service SID when DreamAV runs as SYSTEM).  \Registry\User\* covers every
# loaded user hive, including .DEFAULT.
# ---------------------------------------------------------------------------
_REGISTRY_BLOCK = (
    _reg("block",
         r"HKLM\SOFTWARE\*Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*",
         "Debugger", ["set_value"]),
    _reg("block",
         r"HKLM\SOFTWARE\*Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*\SilentProcessExit",
         "MonitorProcess", ["set_value"]),
    _reg("block", r"HKLM\SOFTWARE\Classes\ms-settings\Shell\Open\command"),
    _reg("block", r"HKLM\SOFTWARE\Classes\mscfile\Shell\Open\command"),
    # Machine-level counterparts of the per-user protocol/file handler blocks
    # below: elevated malware disabling the UAC/file-class hijack surface rarely
    # rewrites HKLM handlers; normal installers use their own ProgIDs.
    _reg("block", r"HKLM\SOFTWARE\Classes\exefile\Shell\*\command"),
    _reg("block", r"HKLM\SOFTWARE\Classes\batfile\Shell\Open\command"),
    _reg("block", r"HKLM\SOFTWARE\Classes\cmdfile\Shell\Open\command"),
    _reg("block", r"HKLM\SOFTWARE\Classes\comfile\Shell\Open\command"),
    _reg("block", r"HKLM\SOFTWARE\Classes\piffile\Shell\Open\command"),
    _reg("block", r"HKLM\SOFTWARE\Classes\scrfile\Shell\Open\command"),
    _reg("block", r"HKLM\SOFTWARE\Classes\ms-msdt\Shell\Open\Command"),
    _reg("block", r"HKLM\SOFTWARE\Classes\search-ms\Shell\Open\Command"),
    _reg("block", r"HKLM\SOFTWARE\Classes\Folder\Shell\Open\Command"),
    # Security-baseline downgrades: UAC off (EnableLUA=0) and LSA protection
    # off (RunAsPPL/RunAsPPLBoot); only set_value is blocked so reads/cleanup
    # remain visible.  The whole Policies\System and Lsa subtrees stay monitored.
    _reg("block", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
         "EnableLUA", ["set_value"]),
    _reg("block", r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
         "RunAsPPL*", ["set_value"]),
    # WDigest UseLogonCredential=1 forces cleartext credentials into LSASS
    # memory; it is the classic credential-dumping prerequisite and normal
    # applications/updates never toggle it.
    _reg("block", r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
         "UseLogonCredential", ["set_value"]),
    _reg("block", r"HKU\*\Software\Classes\ms-settings\Shell\Open\command"),
    _reg("block", r"HKU\*\Software\Classes\mscfile\Shell\Open\command"),
    _reg("block", r"HKU\*\Software\Classes\exefile\Shell\*\command"),
    _reg("block", r"HKU\*\Software\Classes\ms-msdt\Shell\Open\Command"),
    _reg("block", r"HKU\*\Software\Classes\search-ms\Shell\Open\Command"),
    _reg("block", r"HKU\*\Software\Classes\Folder\Shell\Open\Command"),
    # Logon hijack persistence: Userinit value rewrite; only set_value blocked,
    # so read/delete cleanup and other Winlogon values remain observable/monitored.
    _reg("block", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
         "Userinit", ["set_value"]),
    # Replacing the interactive shell is a direct logon-hijack persistence
    # primitive; normal installers/apps do not rewrite Winlogon\Shell.
    _reg("block", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
         "Shell", ["set_value"]),
    # AppCertDlls forces a DLL into every CreateProcess child; upgraded from
    # monitor to block (write/lifecycle mask) to cut DLL-injection persistence.
    _reg("block", r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls"),
    # AppInit_DLLs / LoadAppInit_DLLs injection persistence; only set_value is
    # blocked; other Winlogon/Windows key changes stay on the monitor rule.
    _reg("block", r"HKLM\SOFTWARE\*Microsoft\Windows NT\CurrentVersion\Windows",
         "*AppInit_DLLs*", ["set_value"]),
    # Per-user COM TreatAs hijack (no admin required); machine-level TreatAs
    # writes are rarer and left out to avoid blocking legacy app compatibility.
    _reg("block", r"HKU\*\Software\Classes\CLSID\*\TreatAs"),
)


# ---------------------------------------------------------------------------
# registry：1.5.0 注册表 Hive 生命周期阻断（保存凭据/系统 Hive、从用户可写目录装载）
# ---------------------------------------------------------------------------
_REGISTRY_HIVE_BLOCK = (
    # Fusion: save_key + replace_key + set_information_key share one rule per
    # hive because target/value/action are identical and operations are a
    # bitmask checked by the driver.  6 rules (3 hives x save/replace) plus 3
    # metadata rules collapse to 3.
    _reg("block", r"HKLM\SAM*", value="*",
         operations=["save_key", "replace_key", "set_information_key"]),
    _reg("block", r"HKLM\SECURITY*", value="*",
         operations=["save_key", "replace_key", "set_information_key"]),
    _reg("block", r"HKLM\SYSTEM*", value="*",
         operations=["save_key", "replace_key", "set_information_key"]),
    _reg("block", r"\Registry\*", value=r"*\Temp\*", operations=["load_key"]),
    _reg("block", r"\Registry\*", value=r"*\Users\Public\*", operations=["load_key"]),
    _reg("block", r"\Registry\*", value=r"*\Downloads\*", operations=["load_key"]),
)


# ---------------------------------------------------------------------------
# registry：观测级启动项 / 登录 / 服务 / 安全策略 / COM / 关联键
# 2026-12-26 rebalance (still 224 total): per-user entries use HKU\* so every
# loaded user hive is covered; Folder / ms-msdt / search-ms command handlers
# moved to block; legacy SilentProcessExit, Policies\Explorer, Drivers32,
# LogonUI, RDP-Tcp and EventLog monitors were dropped to fund the IFEO
# SilentProcessExit block and KnownDLLs monitor.
# ---------------------------------------------------------------------------
_REGISTRY_MONITOR: tuple[dict[str, Any], ...] = (

    # Fused HKLM/HKU per-user parity: * spans Explorer\Run,
    # Policies\Explorer\Run, Run/RunOnce/RunServices in native and WOW views.
    _reg("monitor", 'HKLM\\SOFTWARE\\*Microsoft\\Windows\\CurrentVersion\\*Run*', operations=['set_value', 'delete_value']),
    _reg("monitor", 'HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\*Run*', operations=['set_value', 'delete_value']),
    # Session Manager subtree covers BootExecute, KnownDLLs, AppCertDlls,
    # PendingFileRenameOperations and Session Manager\Environment logon scripts.
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager*'),
    # Trailing * covers the Winlogon key itself (Shell/Userinit values) plus
    # subkeys such as Notify; the previous exact target missed subkey writes.
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Authentication\\Credential Providers*'),
    # Whole IFEO write monitor behind the narrower Debugger / SilentProcessExit
    # block rules; replaces two value-specific monitors.
    _reg("monitor", 'HKLM\\SOFTWARE\\*Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\*', 'ImagePath', operations="all"),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\*', 'ServiceDll', operations="all"),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\*', 'FailureCommand', operations="all"),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\*\\Parameters', 'DllName', operations="all"),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Wbem\\*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders*'),
    _reg("monitor", 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'),
    _reg("monitor", 'HKLM\\SOFTWARE\\*Microsoft\\Windows Defender*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\W*d*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\SecurityHealthService*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\wscsvc*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard*'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy'),
    _reg("monitor", 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors*'),
    # Fusion: one native path covers per-user and machine COM server loading,
    # including WOW6432Node CLSID registrations.  Replaces the previous HKU/HKLM
    # pair (saves one slot).  CurVer was dropped as a narrower COM hijack view:
    # CLSID Server32 writes themselves remain monitored here.
    _reg("monitor", r'\Registry\*\*Classes\*CLSID\*\*Server32'),
    _reg("monitor", 'HKLM\\SOFTWARE\\*Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects*'),
    # Fused HKLM/HKU Command Processor AutoRun monitor via native pattern:
    # \Registry\* matches Machine and User; the middle * matches the SID for HKU.
    _reg("monitor", r'\Registry\*\*Software\Microsoft\Command Processor', 'AutoRun', operations="all"),
    # Startup folder redirection persistence (HKLM Common Startup / HKU Startup):
    # native pattern covers Machine and User hives in one slot.
    _reg("monitor", r'\Registry\*\*Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders',
         '*Startup*', operations="all"),
    # Fusion: one native wildcard covers both the policy-side firewall keys
    # (Policies\Microsoft\WindowsFirewall*) and the service-side FirewallPolicy
    # subtree under SharedAccess\Parameters (saves one slot).  Monitor-only.
    _reg("monitor", r'\Registry\Machine\*\*Firewall*'),
    # Classic Group Policy / malware lockdown keys (DisableTaskMgr, NoRun,
    # NoExec, etc.) across machine and every loaded user hive in one slot.
    _reg("monitor", r'\Registry\*\*Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'),
    # Hidden-account persistence via Winlogon SpecialAccounts\UserList.
    _reg("monitor", r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts*'),
    # Print driver / environment writes used for printer-driver persistence.
    _reg("monitor", r'HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments*'),
    # 1.7.0 metadata operations are fused into the SAM/SECURITY/SYSTEM hive
    # block rules above; Browser ExtensionInstallForcelist was dropped (policy
    # deployment noise) to fund higher-confidence service tamper blocks.
)


# ---------------------------------------------------------------------------
# process_create：高置信阻断（破坏、防御关闭、脚本宿主远程执行）
# ---------------------------------------------------------------------------
_PROCESS_CREATE_BLOCK: tuple[dict[str, Any], ...] = (
    # Require the space after "shadows": vssadmin syntax is
    # "delete shadows /all|/for=..." while "delete shadowstorage" is a benign
    # storage-association cleanup command (previously matched by *shadows*,
    # causing a false positive).
    _pc("block", "vssadmin.exe", "*delete*shadows *"),
    _pc("block", "wbadmin.exe", "*delete*catalog*"),
    _pc("block", "wbadmin.exe", "*delete*systemstatebackup*"),
    _pc("block", "bcdedit.exe", "*recoveryenabled*no*"),
    _pc("block", "bcdedit.exe", "*bootstatuspolicy*ignoreallfailures*"),
    _pc("block", "bcdedit.exe", "*deletevalue*recoveryenabled*"),
    _pc("block", "bcdedit.exe", "*deletevalue*bootstatuspolicy*"),
    _pc("block", "wmic.exe", "*shadowcopy*delete*"),
    # PowerShell Desktop + PowerShell 7 (+ ISE) share one basename wildcard;
    # blocks match only destructive command lines, and the tighter wildcard
    # excludes unrelated names such as photoshop.exe / publish.exe.
    _pc("block", "p*w*sh*.exe", "*win32_shadowcopy*delete*"),
    # Any URL scheme (http/https/ftp/file) executed by mshta; the old
    # "*http*//*" form missed non-HTTP schemes and protocol-relative forms.
    _pc("block", "mshta.exe", "*://*"),
    # Block UNC/network HTA execution (mshta \\server\share\evil.hta).
    # A command line containing a double backslash is a UNC or \\?\ path;
    # normal local mshta invocations use single backslashes.
    _pc("block", "mshta.exe", r"*\\*"),
    _pc("block", "mshta.exe", "*script:*"),
    _pc("block", "regsvr32.exe", "*scrobj.dll*"),
    # Any URL scheme after /i: or -i: (http/https/ftp); the '?' matches the
    # switch prefix so both regsvr32 /i:... and -i:... forms are covered while
    # scrobj.dll stays covered by its own rule.
    _pc("block", "regsvr32.exe", "*?i:*://*"),
    # Remote UNC/WebDAV DLL registration (regsvr32 \\server\share\x.dll).
    _pc("block", "regsvr32.exe", r"*\\*"),
    _pc("block", "regsvr32.exe", r"*\downloads\*"),
    # Public is a shared user-writable staging directory; registering a COM
    # DLL from there is a high-confidence persistence/execution pattern.
    _pc("block", "regsvr32.exe", r"*\users\public\*"),
    _pc("block", "rundll32.exe", "*javascript:*"),
    # VBScript execution through the same scriptlet engine is equally high
    # confidence and has no legitimate product use.
    _pc("block", "rundll32.exe", "*vbscript:*"),
    # Remote UNC/WebDAV DLL execution (rundll32 \\server\share\x.dll,Entry).
    _pc("block", "rundll32.exe", r"*\\*"),
    # certutil accepts both -urlcache and /urlcache; match either prefix.
    _pc("block", "certutil.exe", "*urlcache*://*"),
    _pc("block", "schtasks.exe", r"*\users\public\*"),
    _pc("block", "schtasks.exe", r"*\downloads\*"),
    _pc("block", "schtasks.exe", r"*\windows\temp\*"),
    # Tampering with Defender's built-in scheduled maintenance tasks (disable
    # scan/update/cache cleanup or delete them) weakens protection; normal apps
    # never modify this task folder.
    _pc("block", "schtasks.exe", "*change*windows defender*disable*"),
    _pc("block", "schtasks.exe", "*disable*windows defender*"),
    _pc("block", "schtasks.exe", "*delete*windows defender*"),
    _pc("block", "sc.exe", "*stop*windefend*"),
    _pc("block", "sc.exe", "*delete*windefend*"),
    _pc("block", "sc.exe", "*config*windefend*start*=*disabled*"),
    _pc("block", "sc.exe", "*stop*wscsvc*"),
    _pc("block", "sc.exe", "*config*wscsvc*start*=*disabled*"),
    # Firewall service (mpssvc) and Defender for Endpoint sensor (Sense) tamper
    # via SCM.  Normal service lifecycle (updates/troubleshooting automation)
    # uses SCM APIs, not `sc.exe stop/config/delete` command lines.
    _pc("block", "sc.exe", "*stop*mpssvc*"),
    _pc("block", "sc.exe", "*delete*mpssvc*"),
    _pc("block", "sc.exe", "*config*mpssvc*start*=*disabled*"),
    _pc("block", "sc.exe", "*stop*sense*"),
    _pc("block", "sc.exe", "*config*sense*start*=*disabled*"),
    _pc("block", "sc.exe", "*stop*securityhealthservice*"),
    _pc("block", "sc.exe", "*delete*securityhealthservice*"),
    _pc("block", "sc.exe", "*config*securityhealthservice*start*=*disabled*"),
    # Partial demotion to manual start (start= demand) is a common quieter
    # tamper step that avoids the loud 'disabled' status.
    _pc("block", "sc.exe", "*config*windefend*start*=*demand*"),
    _pc("block", "sc.exe", "*config*wscsvc*start*=*demand*"),
    _pc("block", "sc.exe", "*config*mpssvc*start*=*demand*"),
    _pc("block", "sc.exe", "*config*sense*start*=*demand*"),
    _pc("block", "sc.exe", "*config*securityhealthservice*start*=*demand*"),
    # Delete paths previously only covered stop/disable for these two services.
    _pc("block", "sc.exe", "*delete*wscsvc*"),
    _pc("block", "sc.exe", "*delete*sense*"),
    # Service persistence whose binary lives in a user-writable staging folder.
    _pc("block", "sc.exe", r"*binpath*\users\public\*"),
    _pc("block", "sc.exe", r"*binpath*\windows\temp\*"),
    _pc("block", "sc.exe", r"*binpath*\downloads\*"),
    _pc("block", "sc.exe", r"*binpath*\appdata\*"),
    # "w*defend*" also covers net stop "Windows Defender Antivirus Service".
    _pc("block", "net*.exe", "*stop*w*defend*"),
    _pc("block", "net*.exe", "*stop*mpssvc*"),
    _pc("block", "net*.exe", "*stop*wscsvc*"),
    _pc("block", "net*.exe", "*stop*sense*"),
    # MsMpEng / MsSense / SecurityHealthService terminate is already blocked
    # below at process_access 0x7B (any caller); Sense helper processes and
    # NisSrv keep their narrower access mask so command-line taskkill rules
    # cover the remaining termination surface.
    _pc("block", "taskkill.exe", "*mssense.exe*"),
    _pc("block", "taskkill.exe", "*senseir.exe*"),
    _pc("block", "taskkill.exe", "*nissrv.exe*"),
    _pc("block", "reg.exe", r"*delete*microsoft\windows defender*"),
    # Audit-policy wipe is an anti-forensics step with no normal runtime use;
    # require the /clear switch so unrelated arguments containing "clear" do
    # not match.  Driver 1.7.3 separator matching is one-way: the '/' here
    # only matches a real forward slash switch, never C:\clear-backup.csv.
    _pc("block", "auditpol.exe", "*/clear*"),
    # Only block explicit $true/$ True disables; -DisableX:$false (re-enabling)
    # must not be blocked.  The broad -disable form is monitor-only below.
    _pc("block", "p*w*sh*.exe", "*set-mppreference*-disable*$true*"),
    # PowerShell parses 1 and True as true for Boolean parameters; cover those
    # spellings without matching 0/$false/False.
    _pc("block", "p*w*sh*.exe", "*set-mppreference*-disable* 1*"),
    _pc("block", "p*w*sh*.exe", "*set-mppreference*-disable* true*"),
    # Defender exclusions for user-writable staging folders are a high-confidence
    # defense-evasion step; IT-managed exclusions for Program Files are not
    # matched by these path-scoped rules.
    _pc("block", "p*w*sh*.exe", r"*mppreference*exclusion*\users\public*"),
    _pc("block", "p*w*sh*.exe", r"*mppreference*exclusion*\downloads*"),
    _pc("block", "p*w*sh*.exe", r"*mppreference*exclusion*\appdata*"),
    _pc("block", "p*w*sh*.exe", r"*mppreference*exclusion*\temp*"),
    # PowerShell service-cmdlet tamper paths that bypass sc.exe / net.exe.
    # Set-Service is blocked only for disabling/stopping WinDefend (and for
    # both argument orders): a legitimate repair such as "Set-Service -Name
    # WinDefend -StartupType Automatic" must not be blocked.
    # "w*defend*" covers both the service name WinDefend and the display name
    # "Windows Defender ..." / Windows Defender Firewall when using -DisplayName.
    _pc("block", "p*w*sh*.exe", "*stop-service*w*defend*"),
    # 1.8.0 fix: w*defend* also matches the display name "Windows Defender
    # Firewall" (not only WinDefend), matching the comment above.
    _pc("block", "p*w*sh*.exe", "*set-service*w*defend*disabled*"),
    _pc("block", "p*w*sh*.exe", "*set-service*disabled*w*defend*"),
    _pc("block", "p*w*sh*.exe", "*set-service*w*defend*stop*"),
    # Firewall / Security Center / Sense tamper through PowerShell cmdlets.
    _pc("block", "p*w*sh*.exe", "*stop-service*mpssvc*"),
    _pc("block", "p*w*sh*.exe", "*set-service*mpssvc*disabled*"),
    _pc("block", "p*w*sh*.exe", "*set-service*disabled*mpssvc*"),
    _pc("block", "p*w*sh*.exe", "*stop-service*firewall*"),
    _pc("block", "p*w*sh*.exe", "*set-service*firewall*disabled*"),
    _pc("block", "p*w*sh*.exe", "*set-service*disabled*firewall*"),
    _pc("block", "p*w*sh*.exe", "*stop-service*wscsvc*"),
    _pc("block", "p*w*sh*.exe", "*set-service*wscsvc*disabled*"),
    _pc("block", "p*w*sh*.exe", "*set-service*disabled*wscsvc*"),
    _pc("block", "p*w*sh*.exe", "*stop-service*sense*"),
    _pc("block", "p*w*sh*.exe", "*set-service*sense*disabled*"),
    _pc("block", "p*w*sh*.exe", "*set-service*disabled*sense*"),
    # Set-Service -StartupType Manual (both argument orders) quietly demotes
    # security services; legitimate repair sets StartupType Automatic, not Manual.
    _pc("block", "p*w*sh*.exe", "*set-service*w*defend*manual*"),
    _pc("block", "p*w*sh*.exe", "*set-service*manual*w*defend*"),
    _pc("block", "p*w*sh*.exe", "*set-service*mpssvc*manual*"),
    _pc("block", "p*w*sh*.exe", "*set-service*manual*mpssvc*"),
    _pc("block", "p*w*sh*.exe", "*set-service*firewall*manual*"),
    _pc("block", "p*w*sh*.exe", "*set-service*manual*firewall*"),
    _pc("block", "p*w*sh*.exe", "*set-service*wscsvc*manual*"),
    _pc("block", "p*w*sh*.exe", "*set-service*manual*wscsvc*"),
    _pc("block", "p*w*sh*.exe", "*set-service*sense*manual*"),
    _pc("block", "p*w*sh*.exe", "*set-service*manual*sense*"),
    # AMSI/ETW defense-evasion command lines are fileless-malware primitives
    # with no normal business use; narrow technical tokens keep false positives
    # near zero while blocking before the script can run.
    _pc("block", "p*w*sh*.exe", "*amsiinitfailed*"),
    _pc("block", "p*w*sh*.exe", "*amsiutils*getfield*"),
    _pc("block", "p*w*sh*.exe", "*amsiutils*setvalue*"),
    _pc("block", "p*w*sh*.exe", "*amsiscanbuffer*virtualprotect*"),
    _pc("block", "p*w*sh*.exe", "*amsiscanbuffer*writeprocessmemory*"),
    _pc("block", "p*w*sh*.exe", "*amsi.dll*virtualprotect*"),
    _pc("block", "p*w*sh*.exe", "*complus_etwenabled=0*"),
    _pc("block", "p*w*sh*.exe", "*amsi bypass*"),
    _pc("block", "p*w*sh*.exe", "*amsi-bypass*"),
    _pc("block", "p*w*sh*.exe", "*amsi_bypass*"),
    # Signed/whitelisted LOLBin LSASS minidump tools: block before execution
    # when the command line names lsass.  Numeric-PID invocations (e.g. a
    # minidumper call that only carries lsass_gitmd output text) are still
    # stopped at the kernel process-access callback by stripping VM_READ from
    # lsass handles, so MiniDumpWriteDump cannot open a readable handle.
    _pc("block", "*minidumper*.exe", "*lsass*"),
    _pc("block", "*minidump64*.exe", "*lsass*"),
    _pc("block", "*createdump*.exe", "*lsass*"),
    _pc("block", "*sqldumper*.exe", "*lsass*"),
    _pc("block", "*procdump*.exe", "*lsass*"),
    _pc("block", "*rundll32*.exe", "*comsvcs*lsass*"),
    # WMIC process creation launching an encoded PowerShell command or a
    # high-risk script/DLL host (WMIC is a common fileless execution trampoline).
    _pc("block", "wmic.exe", "*process*call*create*p*w*sh* -enc*"),
    _pc("block", "wmic.exe", "*process*call*create*mshta*"),
    _pc("block", "wmic.exe", "*process*call*create*rundll32*"),
    _pc("block", "wmic.exe", "*process*call*create*regsvr32*"),
    _pc("block", "wmic.exe", "*process*call*create*script.exe*"),
    _pc("block", "cmd.exe", "*", caller="winlogon.exe"),
    _pc("block", "p*w*sh*.exe", "*", caller="winlogon.exe"),
    _pc("block", "*script.exe", "*", caller="winlogon.exe"),
    _pc("block", "cmd.exe", "*", caller="spoolsv.exe"),
    _pc("block", "p*w*sh*.exe", "*", caller="spoolsv.exe"),
    _pc("block", "*script.exe", "*", caller="spoolsv.exe"),
    _pc("block", "p*w*sh*.exe", "* -enc*", caller="*script.exe"),
    _pc("block", "p*w*sh*.exe", "* -enc*", caller="mshta.exe"),
    _pc("block", "cmd.exe", "*http*", caller="mshta.exe"),
    _pc("block", "*script.exe", "*", caller="mshta.exe"),
    # Credential-dumping tools and injected code often try to create a child
    # process from lsass; lsass never needs to spawn anything in normal use.
    _pc("block", "*", "*", caller="lsass.exe"),
    # Service hosts and the logon process never launch script-host/DLL-host
    # binaries under normal operation.
    _pc("block", "mshta.exe", "*", caller="winlogon.exe"),
    _pc("block", "mshta.exe", "*", caller="spoolsv.exe"),
    _pc("block", "rundll32.exe", "*", caller="winlogon.exe"),
    _pc("block", "rundll32.exe", "*", caller="spoolsv.exe"),
    # Neither the logon process nor the Service Control Manager ever spawns
    # regsvr32.exe under normal operation; this closes the COM-registration host
    # bypass not covered by the earlier cmd/powershell/script/mshta/rundll32
    # child blocks.  svchost already blocks regsvr32 above.
    _pc("block", "regsvr32.exe", "*", caller="winlogon.exe"),
    _pc("block", "regsvr32.exe", "*", caller="services.exe"),
    # Service Control Manager spawning an interactive shell / script host is a
    # classic malicious-service execution chain; real services do not do this.
    _pc("block", "cmd.exe", "*", caller="services.exe"),
    _pc("block", "p*w*sh*.exe", "*", caller="services.exe"),
    _pc("block", "*script.exe", "*", caller="services.exe"),
    _pc("block", "mshta.exe", "*", caller="services.exe"),
    _pc("block", "rundll32.exe", "*", caller="services.exe"),
    # Service host processes (svchost.exe) spawning interactive shells or
    # script/DLL hosts is a classic webshell/exploit escape chain; normal
    # services run hosted DLLs in-process and never create these children.
    _pc("block", "cmd.exe", "*", caller="svchost.exe"),
    _pc("block", "p*w*sh*.exe", "*", caller="svchost.exe"),
    _pc("block", "*script.exe", "*", caller="svchost.exe"),
    _pc("block", "mshta.exe", "*", caller="svchost.exe"),
    _pc("block", "regsvr32.exe", "*", caller="svchost.exe"),
    _pc("block", "rundll32.exe", "*", caller="svchost.exe"),
    # Office and browser processes spawning an encoded PowerShell command is a
    # classic macro/exploit chain.  Encoded PowerShell elsewhere stays monitor-only.
    _pc("block", "p*w*sh*.exe", "* -enc*", caller="winword.exe"),
    _pc("block", "p*w*sh*.exe", "* -enc*", caller="excel.exe"),
    _pc("block", "p*w*sh*.exe", "* -enc*", caller="outlook.exe"),
    _pc("block", "p*w*sh*.exe", "* -enc*", caller="msedge*.exe"),
    _pc("block", "p*w*sh*.exe", "* -enc*", caller="chrome.exe"),
    # Office documents/macros spawning HTML/WSH hosts is a classic exploit
    # chain; Office itself never needs mshta or wscript child processes.
    _pc("block", "mshta.exe", "*", caller="winword.exe"),
    _pc("block", "*script.exe", "*", caller="winword.exe"),
    _pc("block", "mshta.exe", "*", caller="excel.exe"),
    _pc("block", "*script.exe", "*", caller="excel.exe"),
    _pc("block", "mshta.exe", "*", caller="outlook.exe"),
    # Script hosts executing payloads from user-writable directories; the broad
    # mshta / WSH monitor rules remain for everything else.
    _pc("block", "mshta.exe", r"*\users\public\*"),
    _pc("block", "mshta.exe", r"*\windows\temp\*"),
    _pc("block", "mshta.exe", r"*\downloads\*"),
    _pc("block", "mshta.exe", r"*\appdata\*"),
    _pc("block", "rundll32.exe", r"*\users\public\*"),
    _pc("block", "rundll32.exe", r"*\downloads\*"),
    _pc("block", "*script.exe", r"*\users\public\*"),
    _pc("block", "*script.exe", r"*\downloads\*"),
)


# ---------------------------------------------------------------------------
# process_create：观测级 LOLBin / 编码 / 下载 / 防御规避 / 异常进程链
# 2026-12-26 rebalance: redundant/subsumed monitors (duplicate -nop*-w hidden,
# duplicate mshta Public, broad curl/bitsadmin-http/certutil-decode) were
# removed and wscript.exe Public was promoted to block to keep exactly 224
# entries while adding the high-confidence blocks above.
# ---------------------------------------------------------------------------
_PROCESS_CREATE_MONITOR: tuple[dict[str, Any], ...] = (

    _pc("monitor", 'p*w*sh*.exe', '* -enc*'),
    _pc("monitor", 'p*w*sh*.exe', '*-w hidden*'),
    _pc("monitor", 'p*w*sh*.exe', '*windowstyle hidden*'),
    _pc("monitor", 'p*w*sh*.exe', '*invoke-expression*'),
    _pc("monitor", 'p*w*sh*.exe', '*downloadstring*'),
    _pc("monitor", 'p*w*sh*.exe', '*downloadfile*'),
    # PowerShell alias for Invoke-Expression; previously an IEX-based download
    # cradle evaded the invoke-expression monitor.  Monitor-only (no blocking).
    _pc("monitor", 'p*w*sh*.exe', '*iex*'),
    # Covers Add/Set/Remove-MpPreference with any Exclusion* parameter; monitor
    # only so legitimate exclusion management remains reviewable, not blocked.
    _pc("monitor", 'p*w*sh*.exe', '*mppreference*exclusion*'),
    _pc("monitor", 'p*w*sh*.exe', '*set-mppreference*-disable*'),
    # Fixed: the old pattern contained a literal dot ("net.firewallprofile")
    # and could never match Set-NetFirewallProfile.  Use the contiguous cmdlet
    # name; matches Desktop PowerShell, pwsh and ISE via p*w*sh*.exe.
    _pc("monitor", 'p*w*sh*.exe', '*netfirewallprofile*enabled*false*'),
    _pc("monitor", 'mshta.exe', '*'),
    _pc("monitor", 'netsh.exe', '*advfirewall*state*off*'),
    # Firewall reset drops all configured rules; legacy opmode disable syntax
    # bypassed the advfirewall state off monitor.
    _pc("monitor", 'netsh.exe', '*advfirewall*reset*'),
    _pc("monitor", 'netsh.exe', '*firewall*opmode*disable*'),
    # Match both "wevtutil clear-log" and the "wevtutil cl" abbreviation.
    _pc("monitor", 'wevtutil.exe', '* cl*'),
    _pc("monitor", 'fsutil.exe', '*usn*deletejournal*'),
    # Fusion: monitor any diskpart/diskshadow invocation (clean, create, shadow
    # manipulation); low-frequency admin tools and monitor-only, frees a slot
    # while also covering diskpart commands beyond "clean".
    _pc("monitor", 'disk*.exe', '*'),
    _pc("monitor", 'p*w*sh*.exe', '*\\users\\public\\*'),
    _pc("monitor", 'p*w*sh*.exe', '*\\windows\\temp\\*'),
    _pc("monitor", 'p*w*sh*.exe', '*\\downloads\\*'),
    _pc("monitor", 'net*.exe', '* /add*'),
    # WMIC process creation, scheduled-task creation and URL-capable download
    # / cert utilities are high-value telemetry; narrow high-risk variants above
    # stay blocked.
    _pc("monitor", 'wmic.exe', '*process*call*create*'),
    _pc("monitor", 'schtasks.exe', '* /create*'),
    _pc("monitor", 'certutil.exe', '*://*'),
    _pc("monitor", 'bitsadmin.exe', '*transfer*'),
    # Fusion: monitor every child process of IIS worker processes; covers
    # powershell, pwsh, cmd, mshta, regsvr32, rundll32 and script hosts with
    # one rule (replaces separate powershell/cmd monitors).
    _pc("monitor", '*.exe', '*', caller='w3wp.exe'),
)


# ---------------------------------------------------------------------------
# 1.4.0 内核 Hook：kernel_image / thread_create（仅 monitor）
# ---------------------------------------------------------------------------
_KERNEL_IMAGE_MONITOR: tuple[dict[str, Any], ...] = (
    _ki("monitor", r"*\Temp\*", "kernel"),
    # Fused kind coverage (round 16): value "" matches both kernel drivers and
    # user-mode DLLs, merging the former Public/Downloads kernel+user pairs so
    # two slots are freed for regsvr32/rundll32 UNC blocks.  AppData stays
    # kernel-only and Windows\Temp user-only to keep event volume low.
    _ki("monitor", r"*\Users\Public\*", ""),
    _ki("monitor", r"*\AppData\*", "kernel"),
    _ki("monitor", r"*\Downloads\*", ""),
    _ki("monitor", r"*\Windows\Temp\*", "user"),
    # Kernel drivers loaded from shared ProgramData staging; user DLLs are left
    # out to avoid noise from package managers.
    _ki("monitor", r"*\ProgramData\*", "kernel"),
    # Kernel drivers loaded from any user profile directory (not just
    # Downloads/AppData/Public) or the Recycle Bin are high-signal staging.
    _ki("monitor", r"*\Users\*", "kernel"),
    _ki("monitor", r"*\Recycle.Bin\*", "kernel"),
)

_THREAD_CREATE_MONITOR: tuple[dict[str, Any], ...] = (
    _tc("monitor", "*", r"*\Temp\*"),
    _tc("monitor", "*", r"*\Users\Public\*"),
    _tc("monitor", "*", r"*\AppData\*"),
    _tc("monitor", "*", r"*\Downloads\*"),
    # Basename wildcard: covers lsass.exe and lsaiso.exe (credential stores).
    _tc("monitor", r"*lsa*.exe", "*"),
    # Remote thread creation inside logon/SCM/Defender processes (pre-existing
    # or duplicated handles are still caught by the notify callback).
    _tc("monitor", r"*winlogon.exe", "*"),
    _tc("monitor", r"*services.exe", "*"),
    _tc("monitor", r"*wininit.exe", "*"),
    _tc("monitor", r"*csrss.exe", "*"),
    # Basename wildcard covers MsMpEng.exe, MpCmdRun.exe, MpDefenderCoreService.exe.
    _tc("monitor", r"*Mp*.exe", "*"),
    _tc("monitor", r"*Sense*.exe", "*"),
    _tc("monitor", r"*SecurityHealthService.exe", "*"),
    _tc("monitor", r"*smartscreen.exe", "*"),
    _tc("monitor", r"*LogonUI.exe", "*"),
    _tc("monitor", r"*Consent.exe", "*"),
    _tc("monitor", r"*dwm.exe", "*"),
    # Additional high-value remote-thread targets (cross-process only; the
    # callback ignores same-process threads).
    _tc("monitor", r"*explorer.exe", "*"),
    _tc("monitor", r"*spoolsv.exe", "*"),
    _tc("monitor", r"*wmiprvse.exe", "*"),
    _tc("monitor", r"*SearchIndexer.exe", "*"),
    _tc("monitor", r"*SgrmBroker.exe", "*"),
)


# ---------------------------------------------------------------------------
# 1.6.0 可选注册表只读查询/枚举规则（默认不进入 BUILTIN_SYSTEM_RULES，
# 避免系统全局读热路径开销；需要凭据读取审计时显式上传/合并）
# ---------------------------------------------------------------------------
REGISTRY_QUERY_MONITOR_RULES: tuple[dict[str, Any], ...] = (
    _reg("monitor", r"HKLM\SECURITY\Policy\Secrets*", value="*",
         operations=["query_value"]),
    _reg("monitor", r"HKLM\SECURITY\Policy\Secrets*", value="",
         operations=["enumerate_key"]),
    _reg("monitor", r"HKLM\SAM\SAM\Domains\Account*", value="*",
         operations=["query_value", "enumerate_value"]),
    _reg("monitor", r"HKLM\SAM\SAM\Domains\Account\Users*", value="",
         operations=["query_key", "enumerate_key"]),
)


# ---------------------------------------------------------------------------
# 1.7.0 可选注册表打开/安全描述符审计规则（同样为显式 opt-in；任一此类规则存在
# 时驱动才会在 NtOpenKey/NtOpenKeyEx/NtQueryKeySecurity 热路径做路径解析）
# ---------------------------------------------------------------------------
REGISTRY_ACCESS_AUDIT_MONITOR_RULES: tuple[dict[str, Any], ...] = (
    _reg("monitor", r"HKLM\SAM\SAM\Domains\Account*", value="*",
         operations=["open_key", "query_security"]),
    _reg("monitor", r"HKLM\SECURITY\Policy\Secrets*", value="*",
         operations=["open_key", "query_security"]),
)


BUILTIN_SYSTEM_RULES: tuple[dict[str, Any], ...] = (
    _PROCESS_BLOCK
    + _PROCESS_MONITOR
    + _REGISTRY_BLOCK
    + _REGISTRY_HIVE_BLOCK
    + _REGISTRY_MONITOR
    + _PROCESS_CREATE_BLOCK
    + _PROCESS_CREATE_MONITOR
    + _KERNEL_IMAGE_MONITOR
    + _THREAD_CREATE_MONITOR
)


__all__ = ["BUILTIN_SYSTEM_RULES", "REGISTRY_QUERY_MONITOR_RULES",
           "REGISTRY_ACCESS_AUDIT_MONITOR_RULES"]
