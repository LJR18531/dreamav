"""DreamAV API 调用级主动防御（用户态判定引擎）。

本模块把不同来源的 API 调用遥测统一归一化成 ``api_call`` 事件，并用有界状态机
识别跨进程注入、线程劫持、进程镂空与凭据访问等 API 行为链：

* **ETW-TI**：``Microsoft-Windows-Threat-Intelligence`` 的跨进程内存/线程事件
  （事件后到达，``synchronous=False``，不能回滚已发生的调用）。
* **API 钩子 / 合作方监控**：调用前同步查询（``synchronous=True``），宿主可按
  决策结果在真正调用 API 之前拒绝；也可以是调用后的异步上报。
* **普通函数调用**：``NtWriteVirtualMemory`` / ``WriteProcessMemory`` 等名称
  自动映射到统一操作族。

边界：本模块是纯判定与建议层，不自行挂载钩子或结束进程；真正的同步阻断由
调用方钩子执行 ``decision.action == "block"``，终止处置由宿主/合作加载器在
``mode="protect"`` 下根据 ``recommendation`` 执行，并做 PID/创建时间校验。
"""
from __future__ import annotations

import fnmatch
import math
import os
import re
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from .command_context import command_evidence

API_CALL_SCHEMA = "dreamav.api_call.v1"
API_CALL_EVENT = "api_call"
PROVIDER_THREAT_INTEL = "Microsoft-Windows-Threat-Intelligence"

MAX_IMAGE_CHARS = 512
MAX_API_CHARS = 128
MAX_TABLE_ACTORS = 4096
MAX_TARGETS_PER_ACTOR = 64
MAX_EVENTS_PER_TARGET = 64
MAX_WINDOW_SECONDS = 120.0
MAX_COOLDOWN_SECONDS = 3600.0

# Windows 内存保护常量（PAGE_*，只看低 8 位基础保护）。
_PROTECTION_BASE_MASK = 0xFF
_EXEC_PROTECTIONS = 0x10 | 0x20 | 0x40 | 0x80
_WRITE_PROTECTIONS = 0x04 | 0x08 | 0x40 | 0x80

# PROCESS_* 访问权限中与凭据窃取/注入最相关的位。
CREDENTIAL_ACCESS_MASK = 0x0008 | 0x0010 | 0x0020 | 0x0040  # VM_OPERATION|VM_READ|VM_WRITE|DUP_HANDLE

API_OPERATIONS = (
    "alloc", "protect", "mapview", "write", "read", "thread_create", "apc",
    "set_context", "open_process", "suspend", "resume", "unmap", "hook",
    "dump", "token", "call", "local", "token_use", "process_create",
    "section", "registry_set", "service", "pipe_open", "pipe_create",
    "process_terminate", "registry_delete", "registry_query", "driver_load",
    "file_delete", "file_move", "file_write", "device_open", "device_control",
    "device_write",
    "network_download", "network_connect", "module_load", "defense_evasion",
    "driver_unload", "dpapi_decrypt", "lsa_query",
    "credential_query", "debug_attach", "clipboard_read", "firmware_set",
)
DETECTORS = (
    "remote_injection",
    "thread_hijack",
    "process_hollowing",
    "credential_access",
    "exec_memory",
    "token_abuse",
    "token_privilege_abuse",
    "global_hook",
    "shadow_copy_abuse",
    "persistence_abuse",
    "defense_tamper",
    "uac_bypass",
    "scheduled_task_abuse",
    "com_hijack",
    "named_pipe_abuse",
    "process_termination_abuse",
    "driver_load_abuse",
    "behavior_context_chain",
    "file_tamper_abuse",
    "dll_side_load_abuse",
    "evasion_abuse",
    "network_download_abuse",
    "lateral_execution_abuse",
    "process_masquerade_abuse",
    "registry_secret_abuse",
    "mass_file_abuse",
    "browser_secret_abuse",
    "account_manipulation_abuse",
    "firewall_tamper_abuse",
    "office_spawn_abuse",
    "wmi_abuse",
    "browser_policy_abuse",
    "network_config_abuse",
    "lsa_query_abuse",
    "log_tamper_abuse",
    "amsi_evasion_abuse",
    "credential_store_abuse",
    "debug_attach_abuse",
    "file_assoc_hijack_abuse",
    "office_macro_abuse",
    "lolbin_command_abuse",
    "root_cert_install_abuse",
    "shell_folder_abuse",
    "native_messaging_abuse",
    "print_provider_abuse",
    "lsa_package_abuse",
    "office_addin_abuse",
    "winlogon_extension_abuse",
    "credential_dump_command_abuse",
    "security_service_command_abuse",
    "remote_access_enable_abuse",
    "browser_data_theft_abuse",
    "webserver_shell_spawn_abuse",
    "installer_lolbin_abuse",
    "netsh_helper_abuse",
    "safeboot_tamper_abuse",
    "wdigest_credential_abuse",
    "security_restriction_abuse",
    "appcert_dll_abuse",
    "shell_extension_abuse",
    "ime_hijack_abuse",
    "wsh_policy_abuse",
    "startup_folder_abuse",
    "clipboard_access_abuse",
)
# 一个 API 可按事件显式选择多种操作族（例如 CreateFile 的管道/原始磁盘）。
_MULTI_OPERATION_APIS: dict[str, frozenset[str]] = {
    "CreateFileA": frozenset({"pipe_open", "device_open", "file_write"}),
    "CreateFileW": frozenset({"pipe_open", "device_open", "file_write"}),
    "NtCreateFile": frozenset({"pipe_open", "device_open", "file_write"}),
    "NtOpenFile": frozenset({"pipe_open", "device_open", "file_write"}),
    "SetFileInformationByHandle": frozenset({"file_delete", "file_move"}),
    "NtSetInformationFile": frozenset({"file_delete", "file_move"}),
    "WriteFile": frozenset({"device_write"}),
    "NtWriteFile": frozenset({"device_write"}),
}
# 子进程行为上下文传播：有界 TTL/条目数、按跳衰减、限制继承深度。
CONTEXT_TTL_S = 600.0
CONTEXT_DECAY_FACTOR = 0.65
CONTEXT_MIN_SCORE = 35.0
CONTEXT_MAX_DEPTH = 3
CONTEXT_MAX_ENTRIES = 256
CONTEXT_MAX_DETECTORS = 8
_DEFAULT_PRIVILEGED_TARGETS = ("lsass.exe", "winlogon.exe", "services.exe", "wininit.exe")
_TOKEN_HIGH_RISK_PRIVILEGE_MASK = 0x3FF
_DANGEROUS_TOKEN_INFO_CLASSES = frozenset({2, 3, 4, 5, 6, 12, 25})
_HIGH_RISK_HOOK_IDS = frozenset({2, 3, 5, 7, 13, 14})
_SUSPICIOUS_HOOK_PATH_PARTS = (
    "\\temp\\", "\\appdata\\local\\temp\\", "\\appdata\\roaming\\",
    "\\programdata\\", "\\users\\public\\", "\\downloads\\",
    "\\$recycle.bin\\", "\\recycler\\",
)
_SECURITY_SERVICES = frozenset({
    "windefend", "wdnissvc", "wdfilter", "wdnisdrv", "securityhealthservice",
    "sense", "wscsvc", "mpssvc", "msmpeng", "mssense",
})
_SECURITY_PROCESSES = ("msmpeng.exe", "securityhealthservice.exe", "senseir.exe",
                       "nissrv.exe", "mpcmdrun.exe")
_CRITICAL_SYSTEM_PROCESSES = ("lsass.exe", "winlogon.exe", "wininit.exe",
                              "services.exe", "csrss.exe", "smss.exe")
# 关键进程保护（参考 HIPS 对系统核心/桌面外壳/打印与安全进程的重点保护面）：
# 对这类目标单独出现远程线程/APC/上下文改写也应判定为注入，而不要求先观察到内存写入。
_INJECTION_SENSITIVE_PROCESSES = frozenset({
    *_CRITICAL_SYSTEM_PROCESSES,
    "lsaiso.exe", "explorer.exe", "spoolsv.exe", "dwm.exe",
    "sihost.exe", "fontdrvhost.exe", "logonui.exe", "userinit.exe",
    *_SECURITY_PROCESSES,
})
_DLL_PLANT_SUFFIXES = (".dll", ".ocx", ".cpl")
_DLL_LINK_APIS = frozenset({
    "CreateHardLinkA", "CreateHardLinkW",
    "CreateSymbolicLinkA", "CreateSymbolicLinkW",
})
_DLL_SEARCH_PATH_APIS = frozenset({"SetDllDirectoryA", "SetDllDirectoryW", "AddDllDirectory"})
_PROCESS_TERMINATION_CONTROLLERS = frozenset({
    "services.exe", "wininit.exe", "winlogon.exe", "csrss.exe", "smss.exe", "svchost.exe",
})
_SECURITY_PROCESS_TERMINATION_CALLERS = (
    _PROCESS_TERMINATION_CONTROLLERS | frozenset(_SECURITY_PROCESSES)
)
_DRIVER_SUSPICIOUS_PATH_PARTS = (
    "\\temp\\", "\\windows\\temp\\", "\\appdata\\", "\\programdata\\",
    "\\users\\public\\", "\\downloads\\", "\\$recycle.bin\\", "\\recycler\\",
)
_DRIVER_SUSPICIOUS_CALLER_PARTS = (
    "\\temp\\", "\\appdata\\", "\\programdata\\", "\\users\\public\\",
    "\\$recycle.bin\\", "\\recycler\\",
)
_LOLBIN_MARKERS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32",
    "regsvr32", "msiexec", "cmd.exe /c", "cmd.exe /k", "http://", "https://",
)
_TASK_SUSPICIOUS_PATH_PARTS = (
    "\\temp\\", "\\windows\\temp\\", "\\appdata\\", "\\programdata\\",
    "\\users\\public\\", "\\downloads\\", "\\$recycle.bin\\", "\\recycler\\",
)
_TASK_ENCODED_MARKERS = (
    " -enc", "-encodedcommand", "frombase64string", "downloadstring",
    "invoke-expression", "iex(", "iex ", "http://", "https://",
    "-w hidden", "-windowstyle hidden",
)
_TASK_LOLBIN_MARKERS = (
    "mshta", "rundll32", "regsvr32", "wscript", "cscript", "bitsadmin", "certutil",
)
_PIPE_TOOL_PREFIXES = (
    "msagent_", "meterpreter", "cobaltstrike", "beacon_", "c2_", "poshc2",
    "empire_",
)
_SENSITIVE_NAMED_PIPES = frozenset({
    "lsarpc", "samr", "svcctl", "winreg", "spoolss", "epmapper", "netlogon",
    "lsass", "keysvc", "protected_storage", "atsvc", "schedsvc", "eventlog",
    "browser", "ntsvcs", "scerpc",
})
_PIPE_CALLER_SUSPICIOUS_PARTS = (
    "\\temp\\", "\\windows\\temp\\", "\\appdata\\", "\\programdata\\",
    "\\users\\public\\", "\\downloads\\", "\\$recycle.bin\\", "\\recycler\\",
)
_SUSPICIOUS_CALLER_PARTS = _PIPE_CALLER_SUSPICIOUS_PARTS
_RAW_DEVICE_PREFIXES = (
    "\\\\?\\globalroot\\device\\",
    "\\\\.\\globalroot\\device\\",
    "\\??\\globalroot\\device\\",
    "\\dosdevices\\device\\",
    "\\device\\",
    "\\dosdevices\\",
    "\\\\.\\",
    "\\\\?\\",
    "\\??\\",
)
_CRITICAL_FILE_PARTS = (
    "\\windows\\system32\\config\\", "\\windows\\system32\\drivers\\",
    "\\windows\\defender\\", "\\programdata\\microsoft\\windows defender\\",
    "\\program files\\windows defender\\", "\\boot\\", "\\efi\\microsoft\\boot\\",
    "\\recovery\\", "\\system volume information\\",
)
_BOOT_CHAIN_WRITE_PARTS = (
    "\\efi\\microsoft\\boot\\", "\\efi\\boot\\", "\\boot\\bcd", "\\bootmgr",
    "\\recovery\\windowsre\\", "\\windows\\system32\\recovery\\",
    "\\windows\\system32\\winload.", "\\windows\\system32\\winresume.",
    "\\windows\\system32\\boot\\winload.", "\\windows\\system32\\boot\\winresume.",
)
_SYSTEM_FILE_PARTS = (
    "\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\",
    "\\windows\\",
)
_SECURITY_PRODUCT_PARTS = (
    "\\windows defender\\", "\\microsoft security client\\",
    "\\securityhealth\\", "\\antimalware\\",
)
_SIDELOAD_DLL_NAMES = frozenset({
    "version.dll", "winmm.dll", "dbghelp.dll", "cryptbase.dll", "uxtheme.dll",
    "profapi.dll", "wldp.dll", "comctl32.dll", "msimg32.dll", "textinputframework.dll",
    "twain_32.dll", "mfplat.dll", "avifil32.dll", "wininet.dll", "iertutil.dll",
    "urlmon.dll", "dwrite.dll", "edputil.dll", "ksuser.dll", "secur32.dll",
    # Union with the high-value side-load candidates covered by the API rulepack.
    "cryptsp.dll", "dwmapi.dll", "propsys.dll", "mswsock.dll", "wshbth.dll",
    "mpr.dll", "netutils.dll", "srvcli.dll", "wlbsctrl.dll", "windowscodecs.dll",
    "d3d9.dll", "usp10.dll", "olepro32.dll", "rasadhlp.dll", "userenv.dll",
    "winhttp.dll", "ncrypt.dll", "ntasn1.dll", "wldap32.dll", "wintrust.dll",
})
_EXECUTABLE_FILE_SUFFIXES = (
    ".exe", ".dll", ".scr", ".com", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".hta", ".bat", ".cmd", ".msi", ".lnk", ".wsf", ".wsh", ".cpl", ".ocx",
)
_DOWNLOAD_LOLBINS = frozenset({
    "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "curl.exe", "wget.exe", "installutil.exe", "msiexec.exe",
})
_DESTRUCTIVE_DISK_IOCTLS = frozenset({
    # Windows SDK ntdddisk.h CTL_CODE values (IOCTL_DISK_BASE=7, METHOD_BUFFERED,
    # FILE_READ_ACCESS|FILE_WRITE_ACCESS): partition/layout writes, format, and
    # delete-drive-layout. Keep in sync with rust/dreamav-core/src/apiguard.rs.
    0x0007C008, 0x0007C010, 0x0007C018, 0x0007C02C, 0x0007C04C,
    0x0007C054, 0x0007C058, 0x0007C100, 0x0007C3CC,
    0x00090018, 0x00090020,
})
_SECURITY_DRIVER_SERVICES = frozenset({
    "wdnissvc", "wdfilter", "wdnisdrv", "mpsdrv", "mssecflt", "wdf01000",
    "tcpip", "ndis", "afd", "netio", "wfplwfs", "fileinfo", "fltmgr",
})
# 0.77.0 API 行为链扩展用的常量集合。
_SYSTEM_PROCESS_BASENAMES = frozenset({
    "lsass.exe", "winlogon.exe", "services.exe", "wininit.exe", "csrss.exe",
    "smss.exe", "svchost.exe", "explorer.exe", "taskhostw.exe", "spoolsv.exe",
    "dwm.exe", "sihost.exe", "fontdrvhost.exe", "logonui.exe", "userinit.exe",
    "conhost.exe", "runtimebroker.exe", "lsm.exe",
})
_DEFAULT_BROWSER_TARGETS = (
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "vivaldi.exe", "chromium.exe", "iexplore.exe",
)
_MASS_FILE_DEFAULT_THRESHOLD = 10
_MASS_FILE_MIN_THRESHOLD = 3
_MASS_FILE_MAX_THRESHOLD = 64
_SECRET_REGISTRY_PREFIXES = (
    "hklm\\sam\\sam",
    "hklm\\security\\policy\\secrets",
    "hklm\\security\\cache",
    "hklm\\system\\currentcontrolset\\control\\lsa\\secrets",
    "hklm\\system\\currentcontrolset\\control\\lsa\\dpapi",
)
_REGISTRY_ROOT_ALIASES = (
    ("\\registry\\machine\\", "hklm\\"),
    ("\\registry\\user\\", "hku\\"),
    ("hkey_local_machine\\", "hklm\\"),
    ("hkey_users\\", "hku\\"),
    ("hkey_current_user\\", "hku\\"),
)
_LATERAL_TOOL_MARKERS = (
    "psexec", "wmiexec", "smbexec", "atexec", "dcomexec", "crackmapexec",
    "evil-winrm",
)
_LATERAL_PS_MARKERS = ("invoke-command", "enter-pssession", "new-pssession")
_LATERAL_COPY_TOOLS = frozenset({
    "copy", "copy.exe", "xcopy", "xcopy.exe", "robocopy", "robocopy.exe",
})
_ACCOUNT_SHELL_TOOLS = frozenset({"net", "net.exe", "net1", "net1.exe"})
_PS_FIREWALL_DISABLE_RE = re.compile(
    r"set-netfirewallprofile\b[^\r\n]*-enabled\s*:?\s*(?:\$?false|0)(?![0-9a-z_])")
# 0.78.0 API 行为链扩展用的常量集合。
_DOCUMENT_HOST_BASENAMES = frozenset({
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
    "msaccess.exe", "mspub.exe", "visio.exe", "wps.exe", "et.exe", "wpp.exe",
    "wpspdf.exe", "acrord32.exe", "acrobat.exe", "foxitreader.exe",
    "foxitpdfreader.exe", "sumatrapdf.exe", "thunderbird.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "vivaldi.exe", "iexplore.exe",
})
_SPAWN_SHELL_BASENAMES = frozenset({
    "powershell.exe", "pwsh.exe", "cmd.exe", "cmd", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "installutil.exe", "regasm.exe", "regsvcs.exe", "msiexec.exe", "wmic.exe",
    "schtasks.exe", "bash.exe", "wsl.exe", "forfiles.exe", "pcalua.exe",
    "msbuild.exe", "curl.exe", "expand.exe", "extrac32.exe",
})
_BROWSER_POLICY_ROOTS = (
    "\\policies\\google\\chrome",
    "\\policies\\microsoft\\edge",
    "\\policies\\chromium",
    "\\policies\\brave",
)
_BROWSER_POLICY_VALUES = frozenset({
    "extensioninstallforcelist", "extensioninstallsources",
    "homepagelocation", "restoreonstartup", "restoreonstartupurls",
    "newtabpagelocation", "defaultsearchprovidersearchurl",
    "defaultsearchproviderurl", "defaultsearchproviderenabled",
    "proxyserver", "proxymode", "proxypacurl", "proxybypasslist",
    "dnsoverhttpsmode", "dnsoverhttpstemplates", "safebrowsingenabled",
})
_OFFICIAL_EXTENSION_HOSTS = (
    "clients2.google.com", "chrome.google.com",
    "edge.microsoft.com", "microsoftedge.microsoft.com",
)
_NETWORK_PS_DNS_CMDLETS = (
    "set-dnsclientserveraddress", "add-dnsclientserveraddress",
    "set-dnsclientglobalsetting", "add-dnsclientnrptrule",
    "set-dnsclientnrptrule",
)
_NETWORK_HOSTS_MARKERS = (
    "echo", "add-content", "set-content", "out-file", "copy", "move",
    "remove-item", "del ", "icacls", "takeown", "attrib",
)
# 0.82.0 API 行为链扩展用的常量集合。
_FILE_ASSOC_SENSITIVE_EXTENSIONS = frozenset({
    "exe", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "hta",
    "wsf", "wsh", "msi", "msp", "lnk", "reg", "scr", "pif", "cpl",
    "txt", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "rtf",
    "jpg", "jpeg", "png", "zip",
})
_FILE_ASSOC_PROGIDS = frozenset({
    "exefile", "comfile", "batfile", "cmdfile", "regfile", "txtfile",
    "inifile", "lnkfile", "scrfile", "piffile", "msiefile", "docfile",
})
_FILE_ASSOC_COMMAND_MARKERS = (
    "http://", "https://", "powershell", "pwsh", "mshta", "wscript",
    "cscript", "cmd.exe /c", "cmd.exe /k", "rundll32", "regsvr32",
    "-enc", "-encodedcommand", "frombase64string", "downloadstring",
    "javascript:", "vbscript:",
)
_OFFICE_TRUSTED_LOCATION_MARKERS = (
    "\\temp\\", "\\windows\\temp\\", "\\appdata\\", "\\programdata\\",
    "\\users\\public\\", "\\downloads\\", "\\$recycle.bin\\", "\\recycler\\",
)
_LOLBIN_DOWNLOAD_BASENAMES = frozenset({
    "certutil", "certutil.exe", "bitsadmin", "bitsadmin.exe",
    "mshta", "mshta.exe", "regsvr32", "regsvr32.exe",
    "rundll32", "rundll32.exe",
})
_LOLBIN_CRITICAL_MARKERS = (
    " -enc", "-encodedcommand", "frombase64string", "downloadstring",
    "invoke-expression", "iex(", "iex ", "-w hidden", "-windowstyle hidden",
    "javascript:", "vbscript:", "scrobj.dll",
)
# 0.83.0 API 行为链扩展用的常量集合（严格限定可疑路径，降低误报）。
_SHELL_FOLDER_EXPECTED_SUFFIX = {
    "startup": "\\start menu\\programs\\startup",
    "common startup": "\\start menu\\programs\\startup",
    "desktop": "\\desktop",
    "common desktop": "\\desktop",
    "personal": "\\documents",
    "appdata": "\\appdata\\roaming",
    "local appdata": "\\appdata\\local",
    "programs": "\\start menu\\programs",
    "common programs": "\\start menu\\programs",
    "recent": "\\recent",
}
_NATIVE_MESSAGING_SUSPICIOUS_MARKERS = (
    "\\temp\\", "\\windows\\temp\\", "\\users\\public\\", "\\downloads\\",
    "\\$recycle.bin\\", "\\recycler\\",
)
_NATIVE_MESSAGING_BAD_SUFFIXES = (
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".scr", ".lnk",
)
_LSA_PACKAGE_VALUES = frozenset({
    "security packages", "authentication packages", "notification packages",
})
_LSA_PACKAGE_SUSPICIOUS_MARKERS = (
    "\\temp\\", "\\windows\\temp\\", "\\appdata\\", "\\programdata\\",
    "\\users\\public\\", "\\downloads\\", "\\$recycle.bin\\", "\\recycler\\",
)
_OFFICE_ADDIN_MANIFEST_VALUES = frozenset({"manifest", "manifestpath"})
_OFFICE_ADDIN_SUSPICIOUS_MARKERS = (
    "\\temp\\", "\\windows\\temp\\", "\\users\\public\\", "\\downloads\\",
    "\\$recycle.bin\\", "\\recycler\\",
)
_OFFICE_ADDIN_BAD_SUFFIXES = (
    ".exe", ".dll", ".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd",
)
_PRINT_PROVIDER_PATH_PARTS = (
    "\\monitors\\", "\\providers\\", "\\print processors\\",
)
# 0.88.0 API 行为链扩展：命令行凭据窃取、安全服务停用、远程访问开放、浏览器数据导出、
# 服务端进程派生脚本宿主与安装器 LOLBin。
_SECURITY_GUARD_SERVICES = frozenset({
    "windefend", "wscsvc", "securityhealthservice", "sense", "wdnissvc",
    "wdfilter", "wdnisdrv", "msmpeng", "mssense", "mpssvc", "mpsdrv",
    "sharedaccess", "bfe", "eventlog", "sysmon", "sysmon64", "mssecflt",
})
_SECURITY_CORE_SERVICES = frozenset({
    "windefend", "wscsvc", "securityhealthservice", "sense", "wdnissvc",
    "wdfilter", "wdnisdrv", "msmpeng", "mssense", "mpssvc", "mpsdrv",
    "sharedaccess", "bfe", "mssecflt",
})
_SECURITY_EXTRA_SERVICES = frozenset({"sharedaccess", "bfe", "eventlog", "sysmon", "sysmon64"})
_SECURITY_GUARD_PROCESSES = (
    "msmpeng.exe", "securityhealthservice.exe", "senseir.exe", "mpcmdrun.exe",
    "sysmon.exe", "sysmon64.exe",
)
_CREDENTIAL_DUMP_TOOL_BASENAMES = frozenset({
    "mimikatz", "mimikatz.exe", "mimikatz_trunk", "lazagne", "lazagne.exe",
    "secretsdump", "secretsdump.py", "pwdump", "pwdump.py", "pwdump7.exe",
    "pwdump8.exe", "gsecdump.exe", "fgdump.exe", "wce.exe", "pypykatz",
    "nanodump.exe", "sharpdump.exe", "safetykatz.exe", "rubeus.exe",
    "dumpert.exe", "creddump7",
})
_DUMP_OUTPUT_PATH_PARTS = (
    "\\temp\\", "\\windows\\temp\\", "\\appdata\\", "\\users\\public\\",
    "\\downloads\\", "\\$recycle.bin\\", "\\recycler\\",
)
_BROWSER_DATA_FILE_MARKERS = (
    "\\login data", "\\login data for account", "\\cookies", "\\web data",
    "\\local state", "\\logins.json", "\\key4.db", "\\key3.db", "\\cookies.sqlite",
)
_BROWSER_PROFILE_MARKERS = (
    "\\user data\\", "\\google\\chrome\\", "\\microsoft\\edge\\",
    "\\mozilla\\firefox\\profiles", "\\bravesoftware\\", "\\operagx stable\\",
    "\\yandexbrowser\\",
)
# 浏览器数据源本身位于 AppData，判定导出目的地异常时排除 AppData，只保留临时/公共/下载/回收站/UNC/URL。
_BROWSER_THEFT_DEST_PARTS = (
    "\\temp\\", "\\windows\\temp\\", "\\users\\public\\", "\\downloads\\",
    "\\$recycle.bin\\", "\\recycler\\",
)
_COPY_OR_ARCHIVE_BASENAMES = frozenset({
    "copy", "copy.exe", "xcopy", "xcopy.exe", "robocopy", "robocopy.exe",
    "copy-item", "compress-archive", "tar", "tar.exe", "rar", "rar.exe",
    "7z", "7z.exe", "7za", "7za.exe", "winrar.exe",
})
_ARCHIVE_TOOL_MARKERS = (
    "compress-archive", "7z", "winrar", " rar ", "\\rar.exe", "tar -",
)
_WEB_SERVER_BASENAMES = frozenset({
    "w3wp.exe", "httpd.exe", "apache.exe", "nginx.exe", "php-cgi.exe",
    "tomcat.exe", "tomcat6.exe", "tomcat7.exe", "tomcat8.exe", "tomcat9.exe",
    "tomcat10.exe", "prunsrv.exe",
})
_DATABASE_SERVER_BASENAMES = frozenset({
    "sqlservr.exe", "mysqld.exe", "mariadbd.exe", "oracle.exe", "postgres.exe",
})
_SHELL_CHILD_BASENAMES = frozenset({
    "cmd.exe", "cmd", "powershell.exe", "powershell", "pwsh.exe", "pwsh",
    "wscript.exe", "wscript", "cscript.exe", "cscript", "mshta.exe", "mshta",
    "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin", "bash.exe", "bash",
    "wsl.exe", "wsl",
})
_INSTALLER_TEMP_PARTS = (
    "\\temp\\", "\\windows\\temp\\", "\\appdata\\", "\\users\\public\\",
    "\\$recycle.bin\\", "\\recycler\\",
)
# 0.89.0 API 行为链扩展：Netsh 助手 DLL 持久化、安全模式配置篡改、WDigest 明文凭据缓存、
# 安全工具限制策略与 AppCertDlls 注入点（均限定具体注册表键/命令组合并放行正常系统写入）。
_NETSH_HELPER_KEY_SUFFIXES = (
    "\\software\\microsoft\\netsh",
    "\\software\\wow6432node\\microsoft\\netsh",
)
_SAFEBOOT_KEY_SUFFIX = "\\control\\safeboot"
_SAFEBOOT_CRITICAL_VALUES = frozenset({"alternateshell", "optionvalue", "usealternateshell"})
_WDIGEST_KEY_SUFFIX = "\\control\\securityproviders\\wdigest"
_SECURITY_RESTRICTION_VALUES = frozenset({
    "disabletaskmgr", "disableregistrytools", "preventaccesstoregistryeditingtools",
    "disablecmd", "norun", "nofolderoptions", "noviewondrive", "nodrives",
    "nocontrolpanel", "disablemsi",
})
_SECURITY_RESTRICTION_PATH_MARKERS = (
    "\\policies\\system",
    "\\policies\\explorer",
    "\\policies\\microsoft\\windows\\system",
    "\\policies\\microsoft\\windows\\explorer",
)
_GP_TRUSTED_WRITERS = frozenset({
    "svchost.exe", "gpscript.exe", "services.exe", "gpupdate.exe",
})
_APPCERT_DLLS_SUFFIX = "\\control\\session manager\\appcertdlls"
# 0.90.0 API 行为链扩展：Shell 扩展/BHO 注册劫持、输入法模块劫持、WSH 策略禁用、
# 启动目录/计划任务目录文件写入与可疑进程剪贴板读取。
_SHELL_HOOK_REGISTRY_SUFFIXES = (
    "\\explorer\\shellexecutehooks",
    "\\explorer\\shellserviceobjectdelayload",
)
_SHELL_EXTENSION_MARKERS = (
    "\\explorer\\shelliconoverlayidentifiers",
    "\\explorer\\browser helper objects",
)
_SHELL_EXTENSION_EXEC_SUFFIXES = (
    ".dll", ".exe", ".ocx", ".cpl", ".msi", ".scr", ".ps1", ".vbs", ".js",
    ".cmd", ".bat", ".hta",
)
_IME_KEYBOARD_LAYOUTS_MARKER = "\\control\\keyboard layouts\\"
_IME_MODULE_VALUES = frozenset({"ime file", "layout file"})
_IME_MODULE_SUFFIXES = (".dll", ".ime", ".exe", ".ocx", ".sys")
_WSH_SETTINGS_SUFFIX = "\\windows script host\\settings"
_STARTUP_DIR_MARKERS = (
    "\\start menu\\programs\\startup\\",
    "\\start menu\\programs\\startup",
)
_TASKS_DIR_MARKERS = (
    "\\windows\\system32\\tasks\\",
    "\\windows\\syswow64\\tasks\\",
)
_STARTUP_DANGEROUS_SUFFIXES = (
    ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1",
    ".hta", ".exe", ".scr", ".com", ".pif", ".msi", ".dll", ".reg", ".url",
)
_TASK_SERVICE_WRITERS = frozenset({
    "svchost.exe", "taskhostw.exe", "taskeng.exe", "services.exe",
})
_UAC_COMMAND_SUFFIXES = (
    "\\ms-settings\\shell\\open\\command",
    "\\mscfile\\shell\\open\\command",
    "\\folder\\shell\\open\\command",
)
_UAC_RUNAS_SUFFIX = "\\exefile\\shell\\runas\\command"
_UAC_SUSPICIOUS_MARKERS = (
    "cmd.exe", "cmd /c", "powershell", "pwsh", "mshta", "rundll32",
    "regsvr32", "wscript", "cscript", "ms-settings:",
)
_DEFENDER_DISABLE_VALUES = frozenset({
    "disableantispyware", "disableantivirus", "disablerealtimemonitoring",
    "disablebehaviormonitoring", "disableioavprotection", "disablescriptscanning",
    "disableintrusionpreventionsystem", "disableblockatfirstsight",
})
_ISO_CREATE_TIME_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))?(?:([Zz])|([+-])(\d{2})(?::?(\d{2}))?)?$"
)
_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_FAMILY_CATEGORY = {
    "memory": "memory",
    "thread": "thread",
    "process": "process",
    "hook": "process",
    "token": "process",
    "dump": "memory",
    "other": "system",
    "local": "system",
    "pipe": "system",
    "registry": "system",
    "driver": "system",
    "file": "system",
    "device": "system",
    "network": "network",
    "module": "system",
    "credential": "credential",
    "firmware": "system",
}

# canonical name, operation, family
_API_TABLE: dict[str, tuple[str, str, str]] = {
    "virtualallocex": ("VirtualAllocEx", "alloc", "memory"),
    "virtualalloc": ("VirtualAlloc", "alloc", "memory"),
    "ntallocatevirtualmemory": ("NtAllocateVirtualMemory", "alloc", "memory"),
    "zwallocatevirtualmemory": ("NtAllocateVirtualMemory", "alloc", "memory"),
    "virtualprotectex": ("VirtualProtectEx", "protect", "memory"),
    "virtualprotect": ("VirtualProtect", "protect", "memory"),
    "ntprotectvirtualmemory": ("NtProtectVirtualMemory", "protect", "memory"),
    "zwprotectvirtualmemory": ("NtProtectVirtualMemory", "protect", "memory"),
    "writeprocessmemory": ("WriteProcessMemory", "write", "memory"),
    "ntwritevirtualmemory": ("NtWriteVirtualMemory", "write", "memory"),
    "zwwritevirtualmemory": ("NtWriteVirtualMemory", "write", "memory"),
    "readprocessmemory": ("ReadProcessMemory", "read", "memory"),
    "ntreadvirtualmemory": ("NtReadVirtualMemory", "read", "memory"),
    "zwreadvirtualmemory": ("NtReadVirtualMemory", "read", "memory"),
    "createremotethread": ("CreateRemoteThread", "thread_create", "thread"),
    "createremotethreadex": ("CreateRemoteThreadEx", "thread_create", "thread"),
    "ntcreatethreadex": ("NtCreateThreadEx", "thread_create", "thread"),
    "zwcreatethreadex": ("NtCreateThreadEx", "thread_create", "thread"),
    "rtlcreateuserthread": ("RtlCreateUserThread", "thread_create", "thread"),
    "queueuserapc": ("QueueUserAPC", "apc", "thread"),
    "queueuserapc2": ("QueueUserAPC2", "apc", "thread"),
    "ntqueueapcthread": ("NtQueueApcThread", "apc", "thread"),
    "zwqueueapcthread": ("NtQueueApcThread", "apc", "thread"),
    "ntqueueapcthreadex": ("NtQueueApcThreadEx", "apc", "thread"),
    "setthreadcontext": ("SetThreadContext", "set_context", "thread"),
    "wow64setthreadcontext": ("Wow64SetThreadContext", "set_context", "thread"),
    "wow64suspendthread": ("Wow64SuspendThread", "suspend", "thread"),
    "ntsetcontextthread": ("NtSetContextThread", "set_context", "thread"),
    "zwsetcontextthread": ("NtSetContextThread", "set_context", "thread"),
    "mapviewoffile": ("MapViewOfFile", "mapview", "memory"),
    "ntmapviewofsection": ("NtMapViewOfSection", "mapview", "memory"),
    "zwmapviewofsection": ("NtMapViewOfSection", "mapview", "memory"),
    "ntmapviewofsectionex": ("NtMapViewOfSectionEx", "mapview", "memory"),
    "zwmapviewofsectionex": ("NtMapViewOfSectionEx", "mapview", "memory"),
    "unmapviewoffile": ("UnmapViewOfFile", "unmap", "memory"),
    "ntunmapviewofsection": ("NtUnmapViewOfSection", "unmap", "memory"),
    "zwunmapviewofsection": ("NtUnmapViewOfSection", "unmap", "memory"),
    "ntunmapviewofsectionex": ("NtUnmapViewOfSectionEx", "unmap", "memory"),
    "zwunmapviewofsectionex": ("NtUnmapViewOfSectionEx", "unmap", "memory"),
    "openprocess": ("OpenProcess", "open_process", "process"),
    "ntopenprocess": ("NtOpenProcess", "open_process", "process"),
    "zwopenprocess": ("NtOpenProcess", "open_process", "process"),
    "suspendthread": ("SuspendThread", "suspend", "thread"),
    "ntsuspendthread": ("NtSuspendThread", "suspend", "thread"),
    "ntalertresumethread": ("NtAlertResumeThread", "resume", "thread"),
    "suspendprocess": ("SuspendProcess", "suspend", "process"),
    "ntsuspendprocess": ("NtSuspendProcess", "suspend", "process"),
    "resumethread": ("ResumeThread", "resume", "thread"),
    "ntresumethread": ("NtResumeThread", "resume", "thread"),
    "resumeprocess": ("ResumeProcess", "resume", "process"),
    "ntresumeprocess": ("NtResumeProcess", "resume", "process"),
    "setwindowshookexa": ("SetWindowsHookExA", "hook", "hook"),
    "setwindowshookexw": ("SetWindowsHookExW", "hook", "hook"),
    "ntsetwindowshookex": ("NtSetWindowsHookEx", "hook", "hook"),
    "minidumpwritedump": ("MiniDumpWriteDump", "dump", "dump"),
    "ntopenprocesstoken": ("NtOpenProcessToken", "token", "token"),
    "ntopenprocesstokenex": ("NtOpenProcessTokenEx", "token", "token"),
    "openprocesstoken": ("OpenProcessToken", "token", "token"),
    "duplicatetokenex": ("DuplicateTokenEx", "token", "token"),
    "adjusttokenprivileges": ("AdjustTokenPrivileges", "token", "token"),
    "settokeninformation": ("SetTokenInformation", "token", "token"),
    "ntadjustprivilegestoken": ("NtAdjustPrivilegesToken", "token", "token"),
    "ntsetinformationtoken": ("NtSetInformationToken", "token", "token"),
    "ntallocatevirtualmemoryex": ("NtAllocateVirtualMemoryEx", "alloc", "memory"),
    "ntwow64writevirtualmemory64": ("NtWow64WriteVirtualMemory64", "write", "memory"),
    "ntwow64readvirtualmemory64": ("NtWow64ReadVirtualMemory64", "read", "memory"),
    "ntcreatethread": ("NtCreateThread", "thread_create", "thread"),
    "ntqueueapcthreadex2": ("NtQueueApcThreadEx2", "apc", "thread"),
    "mapviewoffileex": ("MapViewOfFileEx", "mapview", "memory"),
    "ntcreatesection": ("NtCreateSection", "section", "memory"),
    "zwcreatesection": ("NtCreateSection", "section", "memory"),
    "ntcreatesectionex": ("NtCreateSectionEx", "section", "memory"),
    "zwcreatesectionex": ("NtCreateSectionEx", "section", "memory"),
    "openthreadtoken": ("OpenThreadToken", "token", "token"),
    "openthreadtokenex": ("OpenThreadTokenEx", "token", "token"),
    "ntopenthreadtoken": ("NtOpenThreadToken", "token", "token"),
    "ntopenthreadtokenex": ("NtOpenThreadTokenEx", "token", "token"),
    "duplicatetoken": ("DuplicateToken", "token", "token"),
    "logonuserw": ("LogonUserW", "token", "token"),
    "logonusera": ("LogonUserA", "token", "token"),
    "createprocesswithtokenw": ("CreateProcessWithTokenW", "token_use", "token"),
    "createprocesswithtokena": ("CreateProcessWithTokenA", "token_use", "token"),
    "impersonateloggedonuser": ("ImpersonateLoggedOnUser", "token_use", "token"),
    "setthreadtoken": ("SetThreadToken", "token_use", "token"),
    "createprocessa": ("CreateProcessA", "process_create", "process"),
    "createprocessw": ("CreateProcessW", "process_create", "process"),
    "createprocessasuserw": ("CreateProcessAsUserW", "process_create", "process"),
    "createprocessasusera": ("CreateProcessAsUserA", "process_create", "process"),
    "createprocesswithlogonw": ("CreateProcessWithLogonW", "process_create", "process"),
    "winexec": ("WinExec", "process_create", "process"),
    "shellexecutea": ("ShellExecuteA", "process_create", "process"),
    "shellexecutew": ("ShellExecuteW", "process_create", "process"),
    "shellexecuteexa": ("ShellExecuteExA", "process_create", "process"),
    "shellexecuteexw": ("ShellExecuteExW", "process_create", "process"),
    "ntcreateuserprocess": ("NtCreateUserProcess", "process_create", "process"),
    "rtlcreateuserprocess": ("RtlCreateUserProcess", "process_create", "process"),
    "ntcreateprocess": ("NtCreateProcess", "process_create", "process"),
    "zwcreateprocess": ("NtCreateProcess", "process_create", "process"),
    "ntcreateprocessex": ("NtCreateProcessEx", "process_create", "process"),
    "zwcreateprocessex": ("NtCreateProcessEx", "process_create", "process"),
    "rtlcreateprocessreflection": ("RtlCreateProcessReflection", "process_create", "process"),
    "terminateprocess": ("TerminateProcess", "process_terminate", "process"),
    "ntterminateprocess": ("NtTerminateProcess", "process_terminate", "process"),
    "zwterminateprocess": ("NtTerminateProcess", "process_terminate", "process"),
    "regsetvalueexa": ("RegSetValueExA", "registry_set", "registry"),
    "regsetvalueexw": ("RegSetValueExW", "registry_set", "registry"),
    "ntsetvaluekey": ("NtSetValueKey", "registry_set", "registry"),
    "zwnsetvaluekey": ("NtSetValueKey", "registry_set", "registry"),
    "regdeletevaluea": ("RegDeleteValueA", "registry_delete", "registry"),
    "regdeletevaluew": ("RegDeleteValueW", "registry_delete", "registry"),
    "regdeletekeya": ("RegDeleteKeyA", "registry_delete", "registry"),
    "regdeletekeyw": ("RegDeleteKeyW", "registry_delete", "registry"),
    "regdeletekeyexa": ("RegDeleteKeyExA", "registry_delete", "registry"),
    "regdeletekeyexw": ("RegDeleteKeyExW", "registry_delete", "registry"),
    "ntdeletevaluekey": ("NtDeleteValueKey", "registry_delete", "registry"),
    "zwdeletevaluekey": ("NtDeleteValueKey", "registry_delete", "registry"),
    "ntdeletekey": ("NtDeleteKey", "registry_delete", "registry"),
    "zwdeletekey": ("NtDeleteKey", "registry_delete", "registry"),
    "ntloaddriver": ("NtLoadDriver", "driver_load", "driver"),
    "zwloaddriver": ("NtLoadDriver", "driver_load", "driver"),
    "createservicea": ("CreateServiceA", "service", "service"),
    "createservicew": ("CreateServiceW", "service", "service"),
    "changeserviceconfiga": ("ChangeServiceConfigA", "service", "service"),
    "changeserviceconfigw": ("ChangeServiceConfigW", "service", "service"),
    "startservicea": ("StartServiceA", "service", "service"),
    "startservicew": ("StartServiceW", "service", "service"),
    "setfirmwareenvironmentvariablea": ("SetFirmwareEnvironmentVariableA", "firmware_set", "firmware"),
    "setfirmwareenvironmentvariablew": ("SetFirmwareEnvironmentVariableW", "firmware_set", "firmware"),
    "openscmanagera": ("OpenSCManagerA", "service", "service"),
    "openscmanagerw": ("OpenSCManagerW", "service", "service"),
    "createfilea": ("CreateFileA", "pipe_open", "pipe"),
    "createfilew": ("CreateFileW", "pipe_open", "pipe"),
    "getclipboarddata": ("GetClipboardData", "clipboard_read", "other"),
    "ntcreatefile": ("NtCreateFile", "pipe_open", "pipe"),
    "ntopenfile": ("NtOpenFile", "pipe_open", "pipe"),
    "zwopenfile": ("NtOpenFile", "pipe_open", "pipe"),
    "createnamedpipea": ("CreateNamedPipeA", "pipe_create", "pipe"),
    "createnamedpipew": ("CreateNamedPipeW", "pipe_create", "pipe"),
    "regcreatekeyexa": ("RegCreateKeyExA", "registry_set", "registry"),
    "regcreatekeyexw": ("RegCreateKeyExW", "registry_set", "registry"),
    "regsetkeyvaluea": ("RegSetKeyValueA", "registry_set", "registry"),
    "regsetkeyvaluew": ("RegSetKeyValueW", "registry_set", "registry"),
    "regrenamekey": ("RegRenameKey", "registry_set", "registry"),
    "regrestorekeya": ("RegRestoreKeyA", "registry_set", "registry"),
    "regrestorekeyw": ("RegRestoreKeyW", "registry_set", "registry"),
    "ntcreatekey": ("NtCreateKey", "registry_set", "registry"),
    "zwcreatekey": ("NtCreateKey", "registry_set", "registry"),
    "ntrenamekey": ("NtRenameKey", "registry_set", "registry"),
    "zwrenamekey": ("NtRenameKey", "registry_set", "registry"),
    "ntrestorekey": ("NtRestoreKey", "registry_set", "registry"),
    "zwrestorekey": ("NtRestoreKey", "registry_set", "registry"),
    "ntloadkey": ("NtLoadKey", "registry_set", "registry"),
    "zwloadkey": ("NtLoadKey", "registry_set", "registry"),
    "ntunloadkey": ("NtUnloadKey", "registry_delete", "registry"),
    "zwunloadkey": ("NtUnloadKey", "registry_delete", "registry"),
    "ntreplacekey": ("NtReplaceKey", "registry_set", "registry"),
    "zwreplacekey": ("NtReplaceKey", "registry_set", "registry"),
    "ntsavekey": ("NtSaveKey", "registry_set", "registry"),
    "zwsavekey": ("NtSaveKey", "registry_set", "registry"),
    "regloadkeya": ("NtLoadKey", "registry_set", "registry"),
    "regloadkeyw": ("NtLoadKey", "registry_set", "registry"),
    "regunloadkeya": ("NtUnloadKey", "registry_delete", "registry"),
    "regunloadkeyw": ("NtUnloadKey", "registry_delete", "registry"),
    "regreplacekeya": ("NtReplaceKey", "registry_set", "registry"),
    "regreplacekeyw": ("NtReplaceKey", "registry_set", "registry"),
    "regsavekeya": ("NtSaveKey", "registry_set", "registry"),
    "regsavekeyw": ("NtSaveKey", "registry_set", "registry"),
    "ntsetkeysecurity": ("NtSetKeySecurity", "registry_set", "registry"),
    "zwnsetkeysecurity": ("NtSetKeySecurity", "registry_set", "registry"),
    "ntquerykey": ("NtQueryKey", "registry_query", "registry"),
    "zwquerykey": ("NtQueryKey", "registry_query", "registry"),
    "ntopenkey": ("NtOpenKey", "registry_query", "registry"),
    "zwopenkey": ("NtOpenKey", "registry_query", "registry"),
    "ntopenkeyex": ("NtOpenKeyEx", "registry_query", "registry"),
    "zwopenkeyex": ("NtOpenKeyEx", "registry_query", "registry"),
    "ntquerysecurityobject": ("NtQuerySecurityObject", "registry_query", "registry"),
    "zwquerysecurityobject": ("NtQuerySecurityObject", "registry_query", "registry"),
    "reggetkeysecurity": ("RegGetKeySecurity", "registry_query", "registry"),
    "regopenkeya": ("RegOpenKeyA", "registry_query", "registry"),
    "regopenkeyw": ("RegOpenKeyW", "registry_query", "registry"),
    "regopenkeyexa": ("RegOpenKeyExA", "registry_query", "registry"),
    "regopenkeyexw": ("RegOpenKeyExW", "registry_query", "registry"),
    "ntsetinformationkey": ("NtSetInformationKey", "registry_set", "registry"),
    "zwsetinformationkey": ("NtSetInformationKey", "registry_set", "registry"),
    "ntqueryvaluekey": ("NtQueryValueKey", "registry_query", "registry"),
    "zwqueryvaluekey": ("NtQueryValueKey", "registry_query", "registry"),
    "ntenumeratekey": ("NtEnumerateKey", "registry_query", "registry"),
    "zwenumeratekey": ("NtEnumerateKey", "registry_query", "registry"),
    "ntenumeratevaluekey": ("NtEnumerateValueKey", "registry_query", "registry"),
    "zwenumeratevaluekey": ("NtEnumerateValueKey", "registry_query", "registry"),
    "regqueryvaluea": ("RegQueryValueA", "registry_query", "registry"),
    "regqueryvaluew": ("RegQueryValueW", "registry_query", "registry"),
    "regqueryvalueexa": ("RegQueryValueExA", "registry_query", "registry"),
    "regqueryvalueexw": ("RegQueryValueExW", "registry_query", "registry"),
    "regenumkeyexa": ("RegEnumKeyExA", "registry_query", "registry"),
    "regenumkeyexw": ("RegEnumKeyExW", "registry_query", "registry"),
    "regenumvaluea": ("RegEnumValueA", "registry_query", "registry"),
    "regenumvaluew": ("RegEnumValueW", "registry_query", "registry"),
    "regqueryinfokeya": ("RegQueryInfoKeyA", "registry_query", "registry"),
    "regqueryinfokeyw": ("RegQueryInfoKeyW", "registry_query", "registry"),
    "openservicea": ("OpenServiceA", "service", "service"),
    "openservicew": ("OpenServiceW", "service", "service"),
    "closeservicehandle": ("CloseServiceHandle", "service", "service"),
    "changeserviceconfig2a": ("ChangeServiceConfig2A", "service", "service"),
    "changeserviceconfig2w": ("ChangeServiceConfig2W", "service", "service"),
    "deleteservice": ("DeleteService", "service", "service"),
    "controlservice": ("ControlService", "service", "service"),
    "deletefilea": ("DeleteFileA", "file_delete", "file"),
    "deletefilew": ("DeleteFileW", "file_delete", "file"),
    "movefileexa": ("MoveFileExA", "file_move", "file"),
    "movefileexw": ("MoveFileExW", "file_move", "file"),
    "createhardlinka": ("CreateHardLinkA", "file_write", "file"),
    "createhardlinkw": ("CreateHardLinkW", "file_write", "file"),
    "createsymboliclinka": ("CreateSymbolicLinkA", "file_write", "file"),
    "createsymboliclinkw": ("CreateSymbolicLinkW", "file_write", "file"),
    "setfileinformationbyhandle": ("SetFileInformationByHandle", "file_delete", "file"),
    "ntsetinformationfile": ("NtSetInformationFile", "file_delete", "file"),
    "zwnsetinformationfile": ("NtSetInformationFile", "file_delete", "file"),
    "deviceiocontrol": ("DeviceIoControl", "device_control", "device"),
    "ntdeviceiocontrolfile": ("NtDeviceIoControlFile", "device_control", "device"),
    "zwdeviceiocontrolfile": ("NtDeviceIoControlFile", "device_control", "device"),
    "ntunloaddriver": ("NtUnloadDriver", "driver_unload", "driver"),
    "zwunloaddriver": ("NtUnloadDriver", "driver_unload", "driver"),
    "urldownloadtofilea": ("URLDownloadToFileA", "network_download", "network"),
    "urldownloadtofilew": ("URLDownloadToFileW", "network_download", "network"),
    "internetopenurla": ("InternetOpenUrlA", "network_download", "network"),
    "internetopenurlw": ("InternetOpenUrlW", "network_download", "network"),
    "winhttpconnect": ("WinHttpConnect", "network_connect", "network"),
    "ldrloaddll": ("LdrLoadDll", "module_load", "module"),
    "loadlibrarya": ("LoadLibraryA", "module_load", "module"),
    "loadlibraryw": ("LoadLibraryW", "module_load", "module"),
    "loadlibraryexa": ("LoadLibraryExA", "module_load", "module"),
    "loadlibraryexw": ("LoadLibraryExW", "module_load", "module"),
    "loadpackagedlibrary": ("LoadPackagedLibrary", "module_load", "module"),
    "setdlldirectorya": ("SetDllDirectoryA", "module_load", "module"),
    "setdlldirectoryw": ("SetDllDirectoryW", "module_load", "module"),
    "adddlldirectory": ("AddDllDirectory", "module_load", "module"),
    "setdefaultdlldirectories": ("SetDefaultDllDirectories", "module_load", "module"),
    "cryptunprotectdata": ("CryptUnprotectData", "dpapi_decrypt", "credential"),
    "ntsetinformationthread": ("NtSetInformationThread", "defense_evasion", "other"),
    "zwnsetinformationthread": ("NtSetInformationThread", "defense_evasion", "other"),
    "ntsetinformationprocess": ("NtSetInformationProcess", "defense_evasion", "other"),
    "zwnsetinformationprocess": ("NtSetInformationProcess", "defense_evasion", "other"),
    "lsaenumeratelogonsessions": ("LsaEnumerateLogonSessions", "lsa_query", "credential"),
    "lsagetlogonsessiondata": ("LsaGetLogonSessionData", "lsa_query", "credential"),
    "lsacallauthenticationpackage": ("LsaCallAuthenticationPackage", "lsa_query", "credential"),
    "lsaenumerateaccountswithuserright": (
        "LsaEnumerateAccountsWithUserRight", "lsa_query", "credential"),
    "lsaqueryinformationpolicy": ("LsaQueryInformationPolicy", "lsa_query", "credential"),
    "lsaenumerateaccountrights": ("LsaEnumerateAccountRights", "lsa_query", "credential"),
    "credreadw": ("CredReadW", "credential_query", "credential"),
    "credreada": ("CredReadA", "credential_query", "credential"),
    "credenumeratew": ("CredEnumerateW", "credential_query", "credential"),
    "credenumeratea": ("CredEnumerateA", "credential_query", "credential"),
    "credwritew": ("CredWriteW", "credential_query", "credential"),
    "credwritea": ("CredWriteA", "credential_query", "credential"),
    "creddeletew": ("CredDeleteW", "credential_query", "credential"),
    "creddeletea": ("CredDeleteA", "credential_query", "credential"),
    "debugactiveprocess": ("DebugActiveProcess", "debug_attach", "process"),
    "ntdebugactiveprocess": ("NtDebugActiveProcess", "debug_attach", "process"),
    "zwdebugactiveprocess": ("NtDebugActiveProcess", "debug_attach", "process"),
}

API_ALIASES: dict[str, tuple[str, str, str]] = _API_TABLE
SUPPORTED_API_NAMES: tuple[str, ...] = tuple(sorted({row[0] for row in _API_TABLE.values()}))

# ETW-TI 事件 ID：远程内存/线程 API 以及本地（自身进程）事件。
# 事件 ID 依据 Windows 11 26100 的 Microsoft-Windows-Threat-Intelligence 清单；
# 不同 Windows 版本可能变化，未知 ID 会被拒绝而不是猜猜。
_ETW_TI_REMOTE: dict[str, tuple[str, str, str, bool]] = {
    "1": ("NtAllocateVirtualMemory", "alloc", "memory", False),
    "2": ("NtProtectVirtualMemory", "protect", "memory", False),
    "3": ("NtMapViewOfSection", "mapview", "memory", False),
    "4": ("NtQueueApcThread", "apc", "thread", False),
    "5": ("NtSetContextThread", "set_context", "thread", False),
    "13": ("NtReadVirtualMemory", "read", "memory", False),
    "14": ("NtWriteVirtualMemory", "write", "memory", False),
    "21": ("NtAllocateVirtualMemory", "alloc", "memory", True),
    "22": ("NtProtectVirtualMemory", "protect", "memory", True),
    "23": ("NtMapViewOfSection", "mapview", "memory", True),
    "24": ("NtQueueApcThread", "apc", "thread", True),
    "25": ("NtSetContextThread", "set_context", "thread", True),
}
_ETW_TI_LOCAL = frozenset({
    "6", "7", "8", "11", "12", "15", "16", "17", "18", "19", "20", "26", "27", "28",
})
_REMOTE_CAPABLE_OPS = frozenset({
    "alloc", "protect", "mapview", "write", "read", "thread_create", "apc",
    "set_context", "open_process", "suspend", "resume", "unmap", "dump",
})
_WRITE_OPS = frozenset({"alloc", "write", "mapview", "protect"})
_EXEC_OPS = frozenset({"thread_create", "apc", "set_context"})


class ApiEventError(ValueError):
    """API 调用事件格式不正确或不受支持。"""


def _clean_text(value: Any, *, max_len: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(ch for ch in value if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    return cleaned.strip()[:max_len]


def _to_uint(value: Any, *, bits: int = 64, name: str = "value") -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        raise ApiEventError(f"{name} must be an integer")
    if isinstance(value, int):
        result = value
    elif isinstance(value, float):
        if not math.isfinite(value) or value != int(value):
            raise ApiEventError(f"{name} must be an integer")
        result = int(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text or text == "-":
            return 0
        try:
            result = int(text, 0)
        except ValueError as exc:
            raise ApiEventError(f"{name} must be an integer") from exc
    else:
        raise ApiEventError(f"{name} must be an integer")
    if result < 0 or result >= (1 << bits):
        raise ApiEventError(f"{name} is out of range")
    return result


def _create_time(value: Any) -> int:
    """Parse a process creation time as FILETIME with exact 100 ns precision.

    ETW-TI reports ISO-8601 timestamps while API hooks usually report Windows
    FILETIME integers.  All date arithmetic below uses integers so a 100 ns
    tick is never lost through float multiplication; malformed values return 0.
    """
    if value is None or value == "":
        return 0
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return _to_uint(value, bits=64, name="create_time")
        except ApiEventError:
            return 0
    if not isinstance(value, str):
        return 0
    text = value.strip()
    if not text or text == "-":
        return 0
    try:
        return _to_uint(text, bits=64, name="create_time")
    except ApiEventError:
        pass
    match = _ISO_CREATE_TIME_RE.match(text)
    if match is None:
        return 0
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    fraction = match.group(7) or ""
    frac_ticks = int((fraction[:7]).ljust(7, "0")) if fraction else 0
    offset_seconds = 0
    if match.group(9):
        off_hour = int(match.group(10))
        off_minute = int(match.group(11) or "0")
        if off_hour > 23 or off_minute > 59:
            return 0
        offset_seconds = (off_hour * 3600 + off_minute * 60) * (
            -1 if match.group(9) == "-" else 1)
    try:
        local = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return 0
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    delta_days = (local - epoch).days
    total_seconds = delta_days * 86_400 + hour * 3600 + minute * 60 + second - offset_seconds
    if total_seconds < 0:
        return 0
    filetime = total_seconds * 10_000_000 + frac_ticks
    return filetime if 0 <= filetime < (1 << 64) else 0


def _address_text(value: Any, *, max_len: int = 32) -> str:
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, str):
        return _clean_text(value, max_len=max_len)
    if isinstance(value, (int, float)):
        try:
            parsed = _to_uint(value, bits=64, name="address")
        except ApiEventError:
            return ""
        return f"0x{parsed:X}"
    return ""


def _pattern_matches(text: str, patterns: Iterable[str]) -> bool:
    lowered = text.lower()
    return any(fnmatch.fnmatchcase(lowered, pattern) for pattern in patterns)


def _destructive_shadow_command(command_line: str) -> bool:
    lower = command_line.lower()
    tokens = [token.strip("\"'") for token in lower.split()]
    if not tokens:
        return False
    has_token = lambda needle: any(token == needle for token in tokens)  # noqa: E731
    has_contains = lambda needle: any(needle in token for token in tokens)  # noqa: E731
    has_delete = has_token("delete")
    if has_contains("vssadmin") and has_delete and has_contains("shadow"):
        return True
    if has_contains("wmic") and has_contains("shadowcopy") and has_delete:
        return True
    if has_contains("wbadmin") and has_delete and (
            has_contains("catalog") or has_contains("systemstatebackup")):
        return True
    if has_contains("reagentc") and has_contains("disable"):
        return True
    if has_contains("powershell") and has_contains("shadowcopy") and (
            has_delete or has_contains("remove-")):
        return True
    if has_contains("bcdedit"):
        if has_contains("recoveryenabled") and has_token("no"):
            return True
        if has_contains("bootstatuspolicy") and has_contains("ignoreallfailures"):
            return True
        if has_token("deletevalue") and (
                has_contains("recoveryenabled") or has_contains("bootstatuspolicy")):
            return True
    return False


def _normalize_path_text(value: Any) -> str:
    return str(value or "").strip().replace("/", "\\").lower()


_NAMED_PIPE_PREFIXES = (
    "\\\\.\\pipe\\", "\\\\?\\pipe\\", "\\??\\pipe\\", "\\dosdevices\\pipe\\",
    "\\device\\namedpipe\\", "\\??\\device\\namedpipe\\",
    "\\dosdevices\\device\\namedpipe\\",
)


def _canonical_pipe_name(value: Any) -> str:
    cleaned = _clean_text(value, max_len=1024).replace("/", "\\")
    if not cleaned:
        return ""
    lowered = cleaned.lower()
    rest = ""
    for prefix in _NAMED_PIPE_PREFIXES:
        if lowered.startswith(prefix):
            rest = cleaned[len(prefix):]
            break
    if not rest:
        return ""
    rest = "".join(ch for ch in rest if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    rest = rest.strip("\\")
    if not rest:
        return ""
    return "\\\\.\\pipe\\" + rest[:480]


def _payload_is_suspicious(value: Any) -> bool:
    """Path/command heuristics shared by persistence rules (low-noise)."""
    text = _normalize_path_text(value)
    if not text:
        return False
    if any(part in text for part in _SUSPICIOUS_HOOK_PATH_PARTS):
        return True
    if "\\windows\\temp\\" in text or "\\$recycle.bin\\" in text:
        return True
    return any(marker in text for marker in _LOLBIN_MARKERS)


def _persistence_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    """Detect high-confidence autostart / service persistence writes."""
    api = context["api"]
    obj = context["object"]
    operation = str(api.get("operation") or "")
    kernel_event = str(context.get("source") or "") == "dreamav-api-guard-kernel"
    if operation == "registry_set":
        path = _normalize_path_text(obj.get("registry_path"))
        value = str(obj.get("value_name") or "").strip().strip("\"").lower()
        data = str(obj.get("value_data") or "")
        suspicious = _payload_is_suspicious(data)
        if not path:
            return None
        if path.endswith("\\winlogon") and value in ("shell", "userinit", "taskman", "vmapplet"):
            if kernel_event:
                return ("high", "登录进程配置变更（内核 API 拦截）",
                        f"内核 API 拦截到 Winlogon\\{value} 写入")
            if suspicious or (value == "shell" and data.strip().lower() not in ("explorer.exe", "")) \
                    or (value == "userinit" and "userinit.exe" not in data.lower()) \
                    or (value == "taskman" and data.strip()):
                return ("critical", "登录进程劫持持久化",
                        f"写入 Winlogon\\{value} 启动项且内容异常：{data or '(空)'}")
        if "\\image file execution options\\" in path and value == "debugger":
            if kernel_event:
                return ("critical", "IFEO 调试器劫持持久化",
                        "内核 API 拦截到 IFEO Debugger 写入")
            if suspicious or any(marker in data.lower() for marker in (
                    "cmd.exe", "powershell", "wscript", "cscript", "mshta",
                    "rundll32", "regsvr32", "msiexec", "explorer.exe")):
                return ("critical", "IFEO 调试器劫持持久化",
                        f"写入 IFEO Debugger 指向高风险载荷：{data or '(空)'}")
        if path.endswith("\\windows nt\\currentversion\\windows") and value == "appinit_dlls":
            if data.strip():
                return ("high", "AppInit_DLLs 注入持久化",
                        f"写入 AppInit_DLLs：{data}")
        if path.endswith("\\environment") and value == "userinitmprlogonscript":
            if suspicious:
                return ("high", "登录脚本环境变量持久化",
                        f"写入 UserInitMprLogonScript：{data}")
        if re.search(r"\\currentversion\\(?:policies\\explorer\\)?run"
                     r"(?:once|services|servicesonce)?(?:\\|$)", path):
            if kernel_event:
                return ("high", "运行键自启动持久化",
                        f"内核 API 拦截到自启动运行键写入 {obj.get('registry_path')}\\{obj.get('value_name')}")
            if suspicious:
                return ("high", "运行键自启动持久化",
                        f"写入自启动运行键 {obj.get('registry_path')}\\{obj.get('value_name')}：{data}")
        if "\\currentversion\\windows" in path and value in ("load", "run") and suspicious:
            return ("high", "Win.ini 兼容自启动持久化",
                    f"写入 {value} 启动项：{data}")
        if "\\currentcontrolset\\services\\" in path and value in ("servicedll", "imagepath"):
            if kernel_event:
                return ("high", "服务配置持久化",
                        f"内核 API 拦截到服务 {path} 的 {obj.get('value_name')} 写入")
            if suspicious:
                return ("high", "服务配置持久化",
                        f"写入服务 {path} 的 {obj.get('value_name')}：{data}")
        return None
    if operation == "service":
        binary = str(obj.get("service_binary") or "")
        if _payload_is_suspicious(binary):
            return ("high", "可疑服务持久化",
                    f"创建/配置服务 {obj.get('service_name') or '(未知)'} 指向可疑载荷：{binary}")
    return None


def _destructive_security_command(command_line: str) -> bool:
    lower = " ".join(command_evidence(command_line).lower().split())
    if not lower:
        return False
    tokens = [token.strip("\"'") for token in lower.split()]
    has_token = lambda needle: any(token == needle for token in tokens)  # noqa: E731
    has_contains = lambda needle: any(needle in token for token in tokens)  # noqa: E731
    security_hit = any(
        _normalize_path_text(token).removesuffix(".exe") in _SECURITY_SERVICES
        or token.removesuffix(".exe") in _SECURITY_SERVICES
        for token in tokens
    ) or any(proc in lower for proc in _SECURITY_PROCESSES)
    if (re.search(r'''\bsc(?:\.exe)?["']?\s+(?:stop|delete|failure|config)\b''', lower)
            and security_hit and (not has_token("config") or re.search(
                r'''\b(?:start=\s*["']?disabled\b|binpath=)''', lower))):
        return True
    if (has_token("net") or has_token("net.exe") or has_contains("net.exe")) \
            and has_token("stop") and security_hit:
        return True
    if has_contains("taskkill") and any(proc in lower for proc in _SECURITY_PROCESSES):
        return True
    if has_contains("reg") and has_token("add") and (
            "windows defender" in lower or any(name in lower for name in _DEFENDER_DISABLE_VALUES)
            or "\\exclusions\\" in lower or "enablelua" in lower and " /d 0" in lower):
        return True
    if (has_contains("powershell") or has_contains("pwsh")) and re.search(
            r'''\b(?:set|add)-mppreference\b[^;|]*\s-(?:exclusion\w+|mapsreporting\s+(?:0|disabled)\b|'''
            r'''disable\w+(?:\s+|:\s*)["']?(?:\$?true|1)\b)''', lower):
        return True
    return False


def _defense_tamper_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    """Detect attempts to weaken Windows security controls."""
    api = context["api"]
    obj = context["object"]
    operation = str(api.get("operation") or "")
    api_name = str(api.get("name") or "")
    if operation == "firmware_set" or api_name in (
            "SetFirmwareEnvironmentVariableW", "SetFirmwareEnvironmentVariableA"):
        var = str(obj.get("value_name") or "").strip().strip('"').lower()
        guid = str(obj.get("registry_path") or "").strip()
        caller = _normalize_path_text(context["subject"].get("image"))
        if not _is_windows_owned_path(caller):
            boot_slot = (len(var) == 8 and var.startswith("boot")
                         and all(ch in "0123456789abcdef" for ch in var[4:]))
            sensitive = var in {
                "secureboot", "pk", "kek", "db", "dbx", "bootorder", "bootnext",
                "bootcurrent", "setupmode", "custommode", "auditmode", "deployedmode",
                "osindications",
            } or boot_slot
            severity = "critical" if sensitive else "high"
            title = "UEFI 安全启动/启动变量被篡改" if sensitive else "UEFI 固件变量被修改"
            return (severity, title,
                    f"进程 {caller or '(未知映像)'} 通过 {api_name} 修改 UEFI 固件变量 "
                    f"{obj.get('value_name') or '(未知变量)'}（GUID={guid or '未知'}），"
                    "疑似篡改安全启动信任链、启动顺序或注入 UEFI 持久化载荷。")
    if operation == "registry_set":
        path = _normalize_path_text(obj.get("registry_path"))
        value = str(obj.get("value_name") or "").strip().strip("\"").lower()
        data = str(obj.get("value_data") or "").strip().lower()
        if not path:
            return None
        if "\\control\\session manager\\knowndlls" in path:
            caller = _normalize_path_text(context["subject"].get("image"))
            if not (_is_windows_owned_path(caller) and not _is_suspicious_caller_path(caller)):
                return ("critical", "KnownDlls 劫持配置被篡改",
                        f"进程 {caller or '(未知映像)'} 通过 {api_name} 修改 KnownDlls 注册表项 "
                        f"{obj.get('registry_path')}（{value or '默认值'}），"
                        "可能将系统 DLL 加载重定向到恶意模块实施 DLL 劫持。")
        if _is_security_registry_path(path):
            restored_file = _normalize_path_text(obj.get("file_path"))
            if restored_file:
                return ("critical", "安全注册表配置被整体恢复",
                        f"通过 {api.get('name')} 从文件 {restored_file} 恢复安全相关注册表项 "
                        f"{obj.get('registry_path')}。")
            renamed_target = str(obj.get("registry_target") or "").strip()
            if renamed_target:
                return ("critical", "安全注册表项被重命名",
                        f"通过 {api.get('name')} 将安全注册表项 {obj.get('registry_path')} "
                        f"重命名为 {renamed_target}。")
        is_on = bool(re.fullmatch(r"(?:true|(?:0x)?0*1)", data))
        is_off = bool(re.fullmatch(r"(?:false|(?:0x)?0+)", data))
        if "\\windows defender\\" in path + "\\":
            if "\\exclusions\\" in path + "\\" or (value in _DEFENDER_DISABLE_VALUES and is_on):
                return ("critical", "Windows Defender 配置篡改",
                        f"写入安全防护禁用/排除项 {obj.get('registry_path')}\\{obj.get('value_name')}={data}")
        if "\\currentcontrolset\\services\\" in path:
            for service in _SECURITY_SERVICES:
                if f"\\services\\{service}\\" in path + "\\":
                    return ("critical", "安全服务配置篡改",
                            f"修改安全服务注册表配置：{obj.get('registry_path')}")
            if "\\services\\trustedinstaller" in path \
                    and value in ("start", "imagepath"):
                caller = _normalize_path_text(context["subject"].get("image"))
                if not _is_windows_owned_path(caller):
                    return ("critical", "TrustedInstaller 服务配置被篡改",
                            f"进程 {caller or '(未知映像)'} 修改 TrustedInstaller 服务的 "
                            f"{value} 配置，疑似借其高权限执行载荷。")
        if ("\\policies\\microsoft\\windowsfirewall" in path
                or "\\currentcontrolset\\services\\sharedaccess\\parameters\\firewallpolicy" in path):
            if ((value == "disablefirewall" and is_on)
                    or (value in ("enablefirewall", "enablefirewallgroup") and is_off)):
                return ("critical", "防火墙配置篡改",
                        f"尝试关闭防火墙策略：{obj.get('registry_path')}\\{obj.get('value_name')}={data}")
        if "\\policies\\microsoft\\windows\\system" in path or "\\currentversion\\policies\\system" in path:
            if value == "enablelua" and is_off:
                return ("critical", "UAC 配置篡改",
                        "尝试通过 EnableLUA=0 关闭用户账户控制。")
            if value == "enablesmartscreen" and is_off:
                return ("high", "SmartScreen 配置篡改",
                        "尝试关闭 SmartScreen 应用与浏览器防护。")
        if "\\currentcontrolset\\control\\lsa\\" in path + "\\" and value == "runasppl" and is_off:
            return ("critical", "LSA 保护降级",
                    "尝试通过 RunAsPPL=0 关闭 LSA 进程保护。")
        return None
    if operation == "registry_delete":
        path = _normalize_path_text(obj.get("registry_path"))
        value = str(obj.get("value_name") or "").strip().strip("\"").lower()
        if not path:
            return None
        if "\\control\\session manager\\knowndlls" in path:
            caller = _normalize_path_text(context["subject"].get("image"))
            if not (_is_windows_owned_path(caller) and not _is_suspicious_caller_path(caller)):
                target = str(obj.get("registry_path") or "") + (f"\\{value}" if value else "")
                return ("critical", "KnownDlls 劫持配置被删除",
                        f"进程 {caller or '(未知映像)'} 通过 {api.get('name')} 删除 KnownDlls "
                        f"注册表配置 {target}，可能移除系统 DLL 重定向保护或为 DLL 劫持创造条件。")
        if "\\currentcontrolset\\services\\" in path:
            for service in _SECURITY_SERVICES:
                if f"\\services\\{service}\\" in path + "\\":
                    target = f"{obj.get('registry_path')}" + (f"\\{value}" if value else "")
                    return ("critical", "安全服务注册项被删除",
                            f"删除安全服务注册表配置：{target}。")
        if "\\currentcontrolset\\control\\lsa" in path:
            if path.rstrip("\\").endswith("\\currentcontrolset\\control\\lsa") \
                    or value == "runasppl":
                return ("critical", "LSA 保护配置被删除",
                        f"删除 LSA 进程保护注册表配置：{obj.get('registry_path')}"
                        + (f"\\{value}" if value else "") + "。")
        return None
    if operation == "service":
        name = str(obj.get("service_name") or "").strip().strip("\"").lower()
        action = str(obj.get("service_action") or "create").strip().lower() or "create"
        control = int(obj.get("service_control") or 0)
        caller = _normalize_path_text(context["subject"].get("image"))
        if name == "trustedinstaller" and action in ("config", "delete", "start") \
                and not _is_windows_owned_path(caller):
            return ("critical", "TrustedInstaller 服务被操控",
                    f"进程 {caller or '(未知映像)'} 通过 {api.get('name')} 对 TrustedInstaller "
                    f"服务执行 {action} 操作，疑似借其高权限身份执行载荷。")
        if name in _SECURITY_SERVICES:
            if action in ("create", "config", "delete"):
                return ("critical", "安全服务被创建/重配/删除",
                        f"尝试通过服务 API 对安全服务执行 {action} 操作：{name}")
            if action == "control" and control in (1, 2, 3):
                forbidden = {1: "STOP", 2: "PAUSE", 3: "CONTINUE"}.get(control, str(control))
                return ("critical", "安全服务被控制",
                        f"尝试通过 ControlService({forbidden}) 干扰安全服务：{name}")
            return None
        if action in ("config", "delete") and str(obj.get("service_binary") or "").strip() \
                and _payload_is_suspicious(obj.get("service_binary")):
            return ("critical", "安全相关服务被指向可疑载荷",
                    f"服务 {name or '(未知)'} 的配置被修改为可疑载荷：{obj.get('service_binary')}")
        return None
    if operation == "driver_unload":
        service = str(obj.get("driver_service") or "").strip().lower()
        caller = _normalize_path_text(context["subject"].get("image"))
        if service in _SECURITY_DRIVER_SERVICES:
            return ("critical", "安全/核心驱动被卸载",
                    f"进程 {caller or '(未知映像)'} 通过 {api.get('name')} 尝试卸载安全或核心驱动 "
                    f"{service}。")
        if _is_suspicious_caller_path(caller):
            return ("high", "可疑进程卸载内核驱动",
                    f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 {api.get('name')} "
                    f"卸载内核驱动 {service or '(未知服务)'}。")
        return None
    if operation == "process_create" and _destructive_security_command(
            str(obj.get("command_line") or "")):
        return ("critical", "安全防护组件被命令停用",
                f"通过进程创建 API 尝试停用/篡改安全防护：{obj.get('command_line') or ''}")
    return None


def _uac_bypass_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    """Detect auto-elevated binary hijack / ms-settings UAC bypass registry writes."""
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path or "\\software\\classes\\" not in path:
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    data = str(obj.get("value_data") or "").strip()
    lower_data = data.lower()
    kernel_event = str(context.get("source") or "") == "dreamav-api-guard-kernel"
    if not kernel_event and not data and value != "delegateexecute":
        return None
    if any(path.endswith(suffix) for suffix in _UAC_COMMAND_SUFFIXES):
        suspicious = _payload_is_suspicious(data) or any(
            marker in lower_data for marker in _UAC_SUSPICIOUS_MARKERS)
        if kernel_event and not data:
            severity = "critical" if ("ms-settings" in path or "mscfile" in path) else "high"
            shown = "(内核事件未携带值数据)"
        else:
            severity = "critical" if suspicious or value == "delegateexecute" else "high"
            shown = data or "(空)"
        return (
            severity,
            "UAC 绕过注册表劫持",
            f"写入自动提权命令键 {obj.get('registry_path')}"
            f"\\{obj.get('value_name') or '(默认)'}={shown}",
        )
    if path.endswith(_UAC_RUNAS_SUFFIX) and value in ("", "(default)"):
        baseline = lower_data.replace(" ", "")
        if baseline in ("\"%1\"%*", "%1%*", "%1") or not data:
            return None
        suspicious = _payload_is_suspicious(data) or any(
            marker in lower_data for marker in _UAC_SUSPICIOUS_MARKERS) \
            or "\\users\\" in lower_data
        severity = "critical" if suspicious else "high"
        return (
            severity,
            "UAC 绕过 runas 命令劫持",
            f"写入 runas 自动提权命令 {obj.get('registry_path')}={data}",
        )
    return None


def _scheduled_task_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    """Detect scheduled-task persistence created via schtasks/PowerShell APIs."""
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "process_create":
        return None
    raw = str(obj.get("command_line") or "")
    lower = " ".join(raw.lower().strip().split())
    if not lower:
        return None
    tokens = [token.strip("\"'") for token in lower.split()]
    has_token = lambda needle: any(token == needle for token in tokens)  # noqa: E731
    is_schtasks = any(
        token in ("schtasks", "schtasks.exe")
        or token.endswith("\\schtasks") or token.endswith("\\schtasks.exe")
        for token in tokens)
    suspicious_path = any(part in lower for part in _TASK_SUSPICIOUS_PATH_PARTS)
    encoded = any(marker in lower for marker in _TASK_ENCODED_MARKERS)
    lolbin = any(marker in lower for marker in _TASK_LOLBIN_MARKERS)
    ps_suspicious = (
        ("powershell" in lower or "pwsh" in lower)
        and (encoded or "download" in lower or "iex" in lower or "hidden" in lower
             or "bypass" in lower or "frombase64" in lower)
    )
    if not (suspicious_path or encoded or lolbin or ps_suspicious):
        return None
    if is_schtasks and (has_token("/create") or has_token("-create")):
        severity = "critical" if (
            encoded or lolbin or ps_suspicious
            or "http://" in lower or "https://" in lower) else "high"
        return (
            severity,
            "计划任务持久化",
            f"通过 schtasks 创建指向可疑载荷的计划任务：{raw}",
        )
    if ("register-scheduledtask" in lower
            and ("powershell" in lower or "pwsh" in lower)
            and any(marker in lower for marker in (
                "-action", "-execute", "new-scheduledtaskaction"))):
        severity = "critical" if (
            encoded or "http://" in lower or "https://" in lower
            or "downloadstring" in lower or "iex" in lower) else "high"
        return (
            severity,
            "计划任务持久化",
            f"通过计划任务 PowerShell API 注册可疑任务：{raw}",
        )
    return None


def _com_hijack_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    """Detect HKCU COM server hijack writes pointing to suspicious payloads."""
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if "\\classes\\clsid\\" not in path or not (
            path.endswith("\\inprocserver32") or path.endswith("\\localserver32")):
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    data = str(obj.get("value_data") or "").strip()
    kernel_event = str(context.get("source") or "") == "dreamav-api-guard-kernel"
    if not kernel_event and value not in ("", "(default)"):
        return None
    if kernel_event and not data:
        return (
            "high",
            "COM 服务器劫持",
            f"内核 API 拦截到 COM 注册项 {obj.get('registry_path')} 写入",
        )
    if not data or not _payload_is_suspicious(data):
        return None
    lower_data = _normalize_path_text(data)
    severity = "critical" if any(
        part in lower_data for part in (
            "\\windows\\temp\\", "\\users\\public\\", "\\appdata\\",
            "\\programdata\\",
        )) else "high"
    return (
        severity,
        "COM 服务器劫持",
        f"写入 COM 注册项 {obj.get('registry_path')} 指向可疑载荷：{data}",
    )


def _pipe_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    """Detect attack-tool pipe names and sensitive RPC pipe access from untrusted paths."""
    api = context["api"]
    obj = context["object"]
    operation = str(api.get("operation") or "")
    if operation not in ("pipe_open", "pipe_create"):
        return None
    pipe_name = _canonical_pipe_name(obj.get("pipe_name"))
    if not pipe_name:
        return None
    leaf = pipe_name[len("\\\\.\\pipe\\"):].strip("\\").lower()
    if not leaf:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    caller_name = caller.rsplit("\\", 1)[-1] if caller else "(未知映像)"
    for prefix in _PIPE_TOOL_PREFIXES:
        if leaf.startswith(prefix) or leaf == prefix.rstrip("_"):
            action = "创建" if operation == "pipe_create" else "访问"
            return (
                "critical",
                "攻击工具命名管道通信",
                f"进程 {caller_name} 通过 {api.get('name')} {action}疑似攻击工具命名管道 "
                f"{pipe_name}。",
            )
    suspicious_caller = not caller or any(
        part in caller for part in _PIPE_CALLER_SUSPICIOUS_PARTS)
    if leaf in _SENSITIVE_NAMED_PIPES and suspicious_caller:
        if operation == "pipe_create":
            return (
                "critical",
                "敏感命名管道仿冒创建",
                f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 {api.get('name')} "
                f"创建仿冒敏感系统命名管道 {pipe_name}。",
            )
        return (
            "high",
            "敏感命名管道异常访问",
            f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 {api.get('name')} "
            f"访问敏感系统命名管道 {pipe_name}。",
        )
    return None


def _process_termination_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    """Detect high-confidence termination of security or critical system processes."""
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "process_terminate":
        return None
    target = _normalize_path_text(obj.get("target_image"))
    if not target:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    target_name = target.rsplit("\\", 1)[-1]
    caller_name = caller.rsplit("\\", 1)[-1] if caller else ""
    api_name = str(api.get("name") or "TerminateProcess")
    if target_name in _SECURITY_PROCESSES:
        if caller_name in _SECURITY_PROCESS_TERMINATION_CALLERS:
            return None
        return (
            "critical",
            "安全进程被终止",
            f"进程 {caller or '(未知映像)'} 通过 {api_name} 终止安全防护进程 {target_name}。",
        )
    if target_name in _CRITICAL_SYSTEM_PROCESSES:
        if caller_name in _PROCESS_TERMINATION_CONTROLLERS:
            return None
        return (
            "critical",
            "关键系统进程被终止",
            f"进程 {caller or '(未知映像)'} 通过 {api_name} 终止关键系统进程 {target_name}。",
        )
    return None


def _driver_load_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    """Detect kernel driver loads from user-writable paths or untrusted loaders."""
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "driver_load":
        return None
    raw_path = str(obj.get("driver_path") or "").strip().replace("/", "\\")
    service = str(obj.get("driver_service") or "").strip()
    caller = _normalize_path_text(context["subject"].get("image"))
    driver_path = _normalize_path_text(raw_path)
    for prefix in ("\\??\\", "\\\\?\\"):
        if driver_path.startswith(prefix):
            driver_path = driver_path[len(prefix):]
    api_name = str(api.get("name") or "NtLoadDriver")
    if driver_path and any(part in driver_path for part in _DRIVER_SUSPICIOUS_PATH_PARTS):
        return (
            "critical",
            "可疑路径驱动加载",
            f"进程 {caller or '(未知映像)'} 通过 {api_name} 加载位于可疑路径的内核驱动 "
            f"{service or '(未知服务)'}：{raw_path}",
        )
    suspicious_caller = not caller or any(
        part in caller for part in _DRIVER_SUSPICIOUS_CALLER_PARTS)
    if suspicious_caller:
        return (
            "critical",
            "可疑进程加载内核驱动",
            f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 {api_name} 加载内核驱动 "
            f"{raw_path or service or '(未知驱动)'}。",
        )
    return None


def _is_suspicious_caller_path(caller: str) -> bool:
    return not caller or any(part in caller for part in _SUSPICIOUS_CALLER_PARTS)


def _strip_drive_prefix(path: str) -> str:
    if len(path) >= 3 and path[1] == ":" and path[2] == "\\":
        return path[2:]
    return path


def _is_under_windows_dir(path: str) -> bool:
    return _strip_drive_prefix(path).startswith("\\windows\\")


def _is_system_module_path(path: str) -> bool:
    normalized = _strip_drive_prefix(path)
    return any(normalized.startswith(prefix) for prefix in (
        "\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\"))


def _is_windows_owned_path(path: str) -> bool:
    normalized = _strip_drive_prefix(path)
    return normalized.startswith("\\windows\\") or normalized.startswith("\\program files\\") \
        or normalized.startswith("\\program files (x86)\\")


def _is_raw_device_path(path: str) -> bool:
    if not path:
        return False
    normalized = _normalize_path_text(path)
    rest = ""
    for prefix in _RAW_DEVICE_PREFIXES:
        if normalized.startswith(prefix):
            rest = normalized[len(prefix):].rstrip("\\")
            break
    if not rest:
        return False
    # Drive-letter raw volume: \\.\C:, \\?\C:, \??\C: ...
    if len(rest) == 2 and rest[1] == ":" and "a" <= rest[0] <= "z":
        return True
    # Nested path (e.g. \Device\HarddiskVolume3\Windows\file.dll) is a normal
    # file namespace path, not a raw volume handle; only HarddiskN\DRn is raw.
    head, separator, tail = rest.partition("\\")
    if separator:
        return (
            head.startswith("harddisk")
            and head[8:].isdigit()
            and (
                (tail.startswith("dr") and tail[2:].isdigit())
                or (tail.startswith("partition") and tail[9:].isdigit())
            )
        )
    return (
        head.startswith("physicaldrive")
        or head.startswith("harddisk")
        or head.startswith("volume")
    )


def _is_security_registry_path(path: str) -> bool:
    if not path:
        return False
    if "\\windows defender\\" in path + "\\" or "\\currentcontrolset\\control\\lsa\\" in path + "\\":
        return True
    if "\\currentcontrolset\\services\\" in path:
        for service in _SECURITY_SERVICES | _SECURITY_DRIVER_SERVICES:
            if f"\\services\\{service}\\" in path + "\\":
                return True
    return False


def _file_tamper_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    operation = str(api.get("operation") or "")
    api_name = str(api.get("name") or "")
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    if operation in ("file_delete", "file_move"):
        paths = [p for p in (
            _normalize_path_text(obj.get("file_path")),
            _normalize_path_text(obj.get("file_target")),
        ) if p]
        if not paths:
            return None
        critical_hit = any(
            any(part in path for part in _CRITICAL_FILE_PARTS)
            or any(part in path for part in _SECURITY_PRODUCT_PARTS)
            for path in paths)
        system_hit = any(
            any(part in path for part in _SYSTEM_FILE_PARTS) for path in paths)
        if critical_hit and suspicious_caller:
            return (
                "critical", "关键系统/安全文件被篡改",
                f"进程 {caller or '(未知映像)'} 通过 {api_name} 对关键系统或安全文件执行 "
                f"{operation}：{paths[0]}",
            )
        module_paths = [p for p in paths if p.endswith(_DLL_PLANT_SUFFIXES)]
        if module_paths:
            windows_trusted = bool(caller) and _is_under_windows_dir(caller) \
                and not suspicious_caller
            system_modules = [p for p in module_paths if _is_system_module_path(p)]
            program_modules = [
                p for p in module_paths
                if not _is_system_module_path(p) and _is_windows_owned_path(p)
                and not _is_under_windows_dir(p)
            ]
            action_text = "移动/重命名" if operation == "file_move" else "删除"
            if system_modules and not windows_trusted:
                severity = "high" if (
                    _is_windows_owned_path(caller) and not suspicious_caller) else "critical"
                return (
                    severity, "系统目录 DLL 被删除或移动（DLL 劫持准备）",
                    f"进程 {caller or '(未知映像)'} 通过 {api_name} {action_text}系统目录模块 "
                    f"{system_modules[0]}，疑似移除合法 DLL 为同名恶意模块让位或破坏模块加载。",
                )
            if program_modules and suspicious_caller:
                return (
                    "high", "程序目录 DLL 被删除或移动（DLL 劫持准备）",
                    f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 {api_name} "
                    f"{action_text}程序目录模块 {program_modules[0]}，疑似实施 DLL 侧加载/劫持。",
                )
        if system_hit and suspicious_caller:
            action_text = "移动" if operation == "file_move" else "删除"
            return (
                "high", "系统文件被删除或移动",
                f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 {api_name} "
                f"{action_text}系统文件：{' / '.join(paths)}",
            )
        source = _normalize_path_text(obj.get("file_path"))
        target = _normalize_path_text(obj.get("file_target"))
        if operation == "file_move" and suspicious_caller \
                and _is_windows_owned_path(source) and target \
                and any(part in target for part in _SUSPICIOUS_CALLER_PARTS):
            return (
                "high", "系统文件被移出受保护目录",
                f"进程 {caller or '(未知映像)'} 通过 {api_name} 将系统文件 {source} "
                f"移动到可疑路径 {target}。",
            )
        return None
    if operation == "file_write":
        path = _normalize_path_text(obj.get("file_path") or obj.get("file_target"))
        if path and any(part in path for part in _BOOT_CHAIN_WRITE_PARTS):
            if _is_windows_owned_path(caller) and not suspicious_caller:
                return None
            return (
                "critical", "引导文件/启动配置被覆盖",
                f"进程 {caller or '(未知映像)'} 通过 {api_name} 以写权限打开引导敏感文件 {path}，"
                "疑似篡改 UEFI 启动加载器、BCD、Windows 加载器或恢复环境。",
            )
        # DLL 植入/预置劫持：以写权限打开系统目录或程序目录中的模块文件。
        # Windows 目录内的正常维护由 Windows 目录进程执行，不误报；可疑/未知调用方
        # 直接写系统目录模块记为 critical，非系统可信目录调用方写入记为 high；
        # 程序目录只记录来自可疑/未知路径的调用方（允许程序自身更新自己的 DLL）。
        if path and path.endswith(_DLL_PLANT_SUFFIXES):
            link_api = api_name in _DLL_LINK_APIS
            link_source = _normalize_path_text(obj.get("file_target")) or "外部文件"
            if _is_under_windows_dir(path):
                if not (_is_under_windows_dir(caller) and not suspicious_caller):
                    severity = "high" if (
                        _is_windows_owned_path(caller) and not suspicious_caller) else "critical"
                    if link_api:
                        return (
                            severity, "系统目录 DLL 被链接植入（DLL 劫持）",
                            f"进程 {caller or '(未知映像)'} 通过 {api_name} 将 {link_source} "
                            f"链接为系统目录模块 {path}，疑似通过硬链接/符号链接植入 DLL 实施劫持。",
                        )
                    return (
                        severity, "系统目录 DLL 被写入（DLL 植入/劫持）",
                        f"进程 {caller or '(未知映像)'} 通过 {api_name} 以写权限打开系统目录模块 "
                        f"{path}，疑似预置/覆盖系统 DLL 实施 DLL 搜索劫持或植入。",
                    )
            elif _is_windows_owned_path(path) and suspicious_caller:
                if link_api:
                    return (
                        "high", "程序目录 DLL 被可疑进程链接植入（DLL 劫持）",
                        f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 {api_name} "
                        f"将 {link_source} 链接为程序目录模块 {path}，疑似实施 DLL 侧加载植入。",
                    )
                return (
                    "high", "程序目录 DLL 被可疑进程写入（DLL 植入）",
                    f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 {api_name} "
                    f"以写权限打开程序目录模块 {path}，疑似实施 DLL 侧加载植入。",
                )
        return None
    if operation == "device_open":
        path = _normalize_path_text(obj.get("file_path"))
        if not _is_raw_device_path(path):
            return None
        under_windows = _is_under_windows_dir(caller)
        if under_windows and not suspicious_caller:
            return None
        desired_access = int(obj.get("desired_access") or 0)
        write_intent = bool(desired_access & 0xC0000002)  # GENERIC_WRITE/ALL | FILE_WRITE_DATA
        severity = "critical" if suspicious_caller or write_intent else "high"
        return (
            severity, "原始磁盘设备直接访问",
            f"进程 {caller or '(未知映像)'} 通过 {api_name} 打开原始磁盘/卷设备 {path}"
            f"（desired_access=0x{desired_access:X}），可能尝试绕过文件系统读写磁盘扇区。",
        )
    if operation == "device_write":
        path = _normalize_path_text(obj.get("file_path"))
        if not _is_raw_device_path(path):
            return None
        if _is_under_windows_dir(caller) and not suspicious_caller:
            return None
        size = int(obj.get("size") or 0)
        return (
            "critical", "原始磁盘设备直接写入",
            f"进程 {caller or '(未知映像)'} 通过 {api_name} 直接向原始磁盘/卷设备 {path} 写入"
            f"{('（' + str(size) + ' 字节）') if size else ''}，疑似覆盖引导扇区、GPT 或擦除磁盘数据。",
        )
    if operation == "section":
        path = _normalize_path_text(obj.get("file_path"))
        if not path or not _is_raw_device_path(path):
            return None
        if not bool(context.get("api", {}).get("protection_writable")):
            return None
        if _is_under_windows_dir(caller) and not suspicious_caller:
            return None
        protection = int(obj.get("protection") or 0)
        return (
            "critical", "原始磁盘设备内存映射写入",
            f"进程 {caller or '(未知映像)'} 通过 {api_name} 为原始磁盘/卷设备 {path} "
            f"创建可写内存映射（protection=0x{protection:X}），疑似绕过 WriteFile "
            "直接改写分区表、引导扇区或卷数据。",
        )
    if operation == "device_control":
        ioctl_code = int(obj.get("ioctl_code") or 0)
        if ioctl_code not in _DESTRUCTIVE_DISK_IOCTLS:
            return None
        if _is_under_windows_dir(caller) and not suspicious_caller:
            return None
        return (
            "critical", "破坏性磁盘控制码调用",
            f"进程 {caller or '(未知映像)'} 通过 {api_name} 发送破坏性磁盘控制码 "
            f"0x{ioctl_code:08X}，可能改写分区表、引导扇区或磁盘布局。",
        )
    return None


def _dll_side_load_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "module_load":
        return None
    api_name = str(api.get("name") or "")
    caller = _normalize_path_text(context["subject"].get("image"))
    trusted = bool(caller) and _is_windows_owned_path(caller)
    if api_name == "SetDefaultDllDirectories":
        # flags=0 清除安全 DLL 搜索顺序，恢复 exe 目录/CWD/PATH 优先，易被白加黑侧加载利用。
        if int(obj.get("desired_access") or 0) != 0 or trusted:
            return None
        return (
            "high",
            "DLL 安全搜索顺序被降级",
            f"进程 {caller or '(未知映像)'} 通过 SetDefaultDllDirectories(0) 清除安全 DLL "
            "搜索顺序，后续加载可能优先命中当前目录或 PATH 中的同名模块。",
        )
    module = _normalize_path_text(obj.get("module"))
    if not module:
        return None
    for prefix in ("\\\\?\\", "\\??\\"):
        if module.startswith(prefix):
            module = module[len(prefix):]
    if not module:
        return None
    if api_name in _DLL_SEARCH_PATH_APIS:
        # DLL 搜索路径劫持：SetDllDirectory/AddDllDirectory 指向临时/公共/下载/回收站、
        # UNC、相对/上级遍历或盘符相对路径；SetDllDirectoryW(NULL) 恢复默认不在此列。
        module_dir = module if module.endswith("\\") else module + "\\"
        suspicious_dir = any(part in module_dir for part in _SUSPICIOUS_HOOK_PATH_PARTS)
        unc_path = module.startswith("\\\\")
        relative_path = (
            module.startswith(".\\") or module.startswith("..\\")
            or "\\..\\" in module
            or (len(module) >= 2 and module[1] == ":"
                and not module.startswith(module[:2] + "\\"))
        )
        if not (suspicious_dir or unc_path or relative_path):
            return None
        return (
            "critical" if trusted else "high",
            "DLL 搜索路径被设为可疑目录",
            f"进程 {caller or '(未知映像)'} 通过 {api_name} 将 DLL 搜索目录设置为可疑路径 "
            f"{module}，可能用于 DLL 侧加载或搜索顺序劫持。",
        )
    leaf = module.rsplit("\\", 1)[-1]
    suspicious_dir = any(part in module for part in _SUSPICIOUS_HOOK_PATH_PARTS)
    unc_path = module.startswith("\\\\")
    current_dir_module = module.startswith(".\\")
    parent_traversal = module.startswith("..\\") or "\\..\\" in module
    relative_module = current_dir_module or parent_traversal
    if leaf in _SIDELOAD_DLL_NAMES:
        # 裸文件名或正常绝对路径不判定；仅当位于用户可写/回收站/UNC/相对路径
        # （当前目录/上级目录）时命中，覆盖 LoadLibrary/LdrLoadDll 两种上报路径。
        if not (suspicious_dir or unc_path or relative_module):
            return None
        severity = "critical" if trusted else "high"
        title = (
            "DLL 劫持（相对路径加载已知可劫持模块）"
            if relative_module
            else "DLL 侧加载（已知可劫持模块名）"
        )
    elif trusted and (suspicious_dir or unc_path or parent_traversal):
        severity = "critical"
        title = "可信进程从可疑目录加载 DLL"
    else:
        return None
    return (
        severity, title,
        f"进程 {caller or '(未知映像)'} 通过 {api.get('name')} 从可疑路径加载模块 {module}。",
    )


def _evasion_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "defense_evasion":
        return None
    api_name = str(api.get("name") or "")
    info_class = int(obj.get("information_class") or 0)
    info_value = int(obj.get("information_value") or 0)
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    if api_name == "NtSetInformationThread" and info_class == 17:
        if not suspicious_caller:
            return None
        return (
            "high", "隐藏线程以规避调试/监控",
            f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 调用 "
            "NtSetInformationThread(ThreadHideFromDebugger) 隐藏线程，可能用于反调试或规避行为监控。",
        )
    if api_name == "NtSetInformationThread" and info_class == 29:
        if _is_under_windows_dir(caller) and not suspicious_caller:
            return None
        return (
            "high", "线程防终止保护设置",
            f"进程 {caller or '(未知映像)'} 设置线程 BreakOnTermination，"
            "可能导致调试器/安全工具终止线程时触发系统崩溃。",
        )
    if api_name == "NtSetInformationProcess" and info_class == 29:
        if _is_under_windows_dir(caller) and not suspicious_caller:
            return None
        return (
            "high", "进程防终止保护设置",
            f"进程 {caller or '(未知映像)'} 设置 ProcessBreakOnTermination，"
            "可能用于对抗安全软件终止处置。",
        )
    if api_name == "NtSetInformationProcess" and info_class == 40:
        if info_value == 0:
            if _is_under_windows_dir(caller) and not suspicious_caller:
                return None
            return (
                "high", "清除进程插桩回调",
                f"进程 {caller or '(未知映像)'} 通过 NtSetInformationProcess 清除进程插桩回调，"
                "可能试图摆脱安全产品/遥测监控。",
            )
        if suspicious_caller:
            return (
                "high", "设置异常进程插桩回调",
                f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 设置进程插桩回调地址 "
                f"0x{info_value:X}，可能用于拦截或篡改进程执行流。",
            )
    return None


def _network_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    operation = str(api.get("operation") or "")
    caller = _normalize_path_text(context["subject"].get("image"))
    caller_name = caller.rsplit("\\", 1)[-1] if caller else ""
    if operation == "network_download":
        url = str(obj.get("url") or "").strip().lower()
        file_path = _normalize_path_text(obj.get("file_path"))
        suspicious_caller = _is_suspicious_caller_path(caller) \
            or caller_name in _DOWNLOAD_LOLBINS
        target_suspicious = bool(file_path) and (
            any(part in file_path for part in _SUSPICIOUS_HOOK_PATH_PARTS)
            or file_path.endswith(_EXECUTABLE_FILE_SUFFIXES))
        if not url:
            return None
        if suspicious_caller:
            severity = "critical" if target_suspicious or caller_name in _DOWNLOAD_LOLBINS else "high"
            return (
                severity, "可疑网络载荷下载",
                f"进程 {caller or '(未知映像)'} 通过 {api.get('name')} 下载 {url}"
                + (f" 到 {file_path}" if file_path else "") + "。",
            )
        if target_suspicious and url.startswith("http://"):
            return (
                "high", "明文协议下载可执行载荷",
                f"进程 {caller or '(未知映像)'} 通过 {api.get('name')} 使用非加密 HTTP 下载"
                f"可执行/脚本载荷到 {file_path}：{url}",
            )
        return None
    if operation == "network_connect":
        if not _is_suspicious_caller_path(caller):
            return None
        port = int(obj.get("network_port") or 0)
        if port in (0, 80, 443):
            return None
        host = str(obj.get("network_host") or "") or "(未知主机)"
        return (
            "high", "可疑进程外联非常规端口",
            f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 {api.get('name')} "
            f"连接 {host}:{port}。",
        )
    return None


def _command_tokens(command_line: Any) -> list[str]:
    text = str(command_line or "").lower()
    return [token.strip("\"'") for token in text.split() if token.strip("\"'")]


def _token_basename(token: str) -> str:
    return token.rsplit("\\", 1)[-1]


def _command_executable(command_line: Any) -> str:
    text = str(command_line or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        token = text[1:end] if end != -1 else text[1:]
    else:
        token = text.split(None, 1)[0]
    return token.strip().replace("/", "\\")


def _is_lateral_command(command_line: Any) -> bool:
    text = str(command_line or "").strip().lower()
    if not text:
        return False
    tokens = _command_tokens(text)
    token_set = set(tokens)
    basenames = {_token_basename(token) for token in tokens}
    if any(marker in token for token in tokens for marker in _LATERAL_TOOL_MARKERS):
        return True
    if ("wmic" in basenames or "wmic.exe" in basenames) \
            and any(token.startswith("/node:") for token in tokens):
        return True
    if "winrs" in text and any(token.startswith("-r:") or token == "-r" for token in tokens):
        return True
    if ("schtasks" in basenames or "schtasks.exe" in basenames) and "/s" in token_set:
        return True
    if ("sc" in basenames or "sc.exe" in basenames) \
            and any(token.startswith("\\\\") for token in tokens) \
            and bool(token_set & {"create", "start", "config", "stop", "delete"}):
        return True
    if any(marker in text for marker in _LATERAL_PS_MARKERS):
        return True
    if ("admin$" in text or "ipc$" in text) \
            and any(_token_basename(token) in _LATERAL_COPY_TOOLS for token in tokens):
        return True
    return False


def _lateral_command_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    command_line = str(context["object"].get("command_line") or "")
    if not _is_lateral_command(command_line):
        return None
    text = command_line.lower()
    critical = any(marker in text for marker in _TASK_SUSPICIOUS_PATH_PARTS) \
        or any(marker in text for marker in _TASK_ENCODED_MARKERS) \
        or ("\\\\" in text and ("admin$" in text or "ipc$" in text))
    severity = "critical" if critical else "high"
    return (severity, "横向移动远程执行命令",
            f"主体通过进程创建 API 执行疑似横向移动的远程执行命令：{command_line}")


def _in_system_process_dir(path: str) -> bool:
    normalized = _normalize_path_text(path)
    if "\\" not in normalized:
        return False
    directory = normalized.rsplit("\\", 1)[0]
    return _strip_drive_prefix(directory) in ("\\windows\\system32", "\\windows\\syswow64")


def _process_masquerade_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    command_line = str(context["object"].get("command_line") or "")
    exe = _command_executable(command_line)
    if not exe:
        return None
    basename = exe.rsplit("\\", 1)[-1].lower()
    if basename not in _SYSTEM_PROCESS_BASENAMES:
        return None
    if _in_system_process_dir(exe):
        return None
    normalized_exe = _normalize_path_text(exe)
    if "\\" not in normalized_exe:
        return ("high", "系统进程名伪装",
                f"进程创建命令行仅以裸文件名 {basename} 启动系统进程，"
                "未给出 Windows 系统目录完整路径，疑似系统进程名伪装。")
    severity = "critical" if _is_suspicious_caller_path(normalized_exe) else "high"
    return (severity, "系统进程名伪装",
            f"进程创建命令行以系统进程名 {basename} 启动，但可执行路径 {exe} "
            "不在 Windows 系统目录，疑似系统进程名伪装。")


def _normalize_registry_root(path: Any) -> str:
    text = str(path or "").strip().replace("/", "\\").lower()
    for prefix, repl in _REGISTRY_ROOT_ALIASES:
        if text.startswith(prefix):
            return repl + text[len(prefix):]
    return text


def _is_secret_registry_path(path: Any) -> bool:
    normalized = _normalize_registry_root(path).rstrip("\\")
    if not normalized:
        return False
    for prefix in _SECRET_REGISTRY_PREFIXES:
        if normalized == prefix or normalized.startswith(prefix + "\\"):
            return True
    return False


def _registry_secret_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "registry_query":
        return None
    path = context["object"].get("registry_path")
    if not _is_secret_registry_path(path):
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    severity = "critical" if _is_suspicious_caller_path(caller) else "high"
    value_name = str(context["object"].get("value_name") or "").strip()
    target = str(path or "")
    if value_name:
        target = f"{target}\\{value_name}"
    return (severity, "敏感凭据注册表查询/枚举",
            f"主体 {caller or '(未知映像)'} 通过 {context['api']['name']} "
            f"读取/枚举敏感凭据注册表 {target}，可能尝试获取 SAM/SECURITY/LSA 机密。")


def _browser_secret_finding(context: dict[str, Any],
                            browser_targets: tuple[str, ...]) -> tuple[str, str, str] | None:
    target_image = str(context["object"].get("target_image") or "").replace("/", "\\")
    basename = target_image.rsplit("\\", 1)[-1].lower()
    if not basename or not _pattern_matches(basename, browser_targets):
        return None
    operation = str(context["api"]["operation"] or "")
    desired_access = int(context["object"].get("desired_access") or 0)
    hit = operation in ("read", "write", "dump", "token") or (
        operation == "open_process" and bool(desired_access & CREDENTIAL_ACCESS_MASK))
    if not hit:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    if caller and _is_windows_owned_path(caller):
        return None
    severity = "critical" if _is_suspicious_caller_path(caller) else "high"
    return (severity, "浏览器进程凭据/内存访问",
            f"主体 {caller or '(未知映像)'} 通过 {context['api']['name']} "
            f"访问浏览器进程 {basename} 的内存/令牌/转储，疑似窃取浏览器凭据或会话数据。")


def _account_command_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    command_line = str(context["object"].get("command_line") or "")
    if not command_line.strip():
        return None
    text = " " + " ".join(command_line.lower().split()) + " "
    tokens = _command_tokens(command_line)
    token_set = set(tokens)
    basenames = {_token_basename(token) for token in tokens}
    net_shell = bool(basenames & _ACCOUNT_SHELL_TOOLS)
    matched = False
    critical = False
    if net_shell and "localgroup" in token_set and "/add" in token_set \
            and "administrators" in token_set:
        matched = True
        critical = True
    if net_shell and "user" in token_set and "/add" in token_set:
        matched = True
    if net_shell and "user" in token_set \
            and any(token == "/active:yes" for token in tokens):
        matched = True
        critical = True
    if "new-localuser" in text:
        matched = True
    if "add-localgroupmember" in text and "administrators" in text:
        matched = True
        critical = True
    if not matched:
        return None
    severity = "critical" if critical else "high"
    return (severity, "账户创建/提权命令",
            f"主体通过进程创建 API 执行账户操纵命令：{command_line}")


def _firewall_disable_command(command_line: str) -> bool:
    text = " ".join(str(command_line or "").lower().split())
    if not text:
        return False
    tokens = _command_tokens(text)
    token_set = set(tokens)
    if "netsh" in text:
        if "advfirewall" in token_set and "state" in token_set and "off" in token_set:
            return True
        if "firewall" in token_set and "opmode" in token_set \
                and ("disable" in token_set or "mode=disable" in token_set):
            return True
    return bool(_PS_FIREWALL_DISABLE_RE.search(text))


def _firewall_tamper_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    command_line = str(context["object"].get("command_line") or "")
    if not _firewall_disable_command(command_line):
        return None
    return ("critical", "防火墙配置关闭/禁用",
            f"主体通过进程创建 API 执行关闭/禁用系统防火墙的命令：{command_line}")


def _office_spawn_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    caller_base = caller.rsplit("\\", 1)[-1] if caller else ""
    if not caller_base or caller_base not in _DOCUMENT_HOST_BASENAMES:
        return None
    command_line = str(context["object"].get("command_line") or "")
    if not command_line.strip():
        return None
    exe = _command_executable(command_line).lower()
    exe_base = exe.rsplit("\\", 1)[-1] if exe else ""
    tokens = _command_tokens(command_line)
    basenames = {_token_basename(token) for token in tokens}
    if exe_base not in _SPAWN_SHELL_BASENAMES and not (basenames & _SPAWN_SHELL_BASENAMES):
        return None
    lower = command_line.lower()
    critical = any(marker in lower for marker in _TASK_ENCODED_MARKERS) \
        or any(part in lower for part in _TASK_SUSPICIOUS_PATH_PARTS)
    severity = "critical" if critical else "high"
    return (severity, "文档/浏览器衍生脚本宿主执行",
            f"文档/浏览器类进程 {caller_base} 通过进程创建 API 启动脚本宿主或系统工具子进程："
            f"{command_line}")


def _is_wmi_abuse_command(command_line: Any) -> bool:
    text = " ".join(str(command_line or "").lower().split())
    if not text:
        return False
    tokens = _command_tokens(text)
    token_set = set(tokens)
    basenames = {_token_basename(token) for token in tokens}
    if (basenames & {"wmic", "wmic.exe"}) \
            and {"process", "call", "create"} <= token_set \
            and not any(token.startswith("/node:") for token in tokens):
        return True
    if ("invoke-cimmethod" in text or "invoke-wmimethod" in text) \
            and "win32_process" in text and "create" in text:
        return True
    if "register-cimindicationevent" in text or "register-wmievent" in text:
        return True
    return False


def _wmi_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    command_line = str(context["object"].get("command_line") or "")
    if not _is_wmi_abuse_command(command_line):
        return None
    lower = command_line.lower()
    critical = any(marker in lower for marker in _TASK_ENCODED_MARKERS) \
        or any(part in lower for part in _TASK_SUSPICIOUS_PATH_PARTS) \
        or _is_suspicious_caller_path(_normalize_path_text(context["subject"].get("image")))
    severity = "critical" if critical else "high"
    return (severity, "WMI 进程创建/事件订阅滥用",
            f"主体通过进程创建 API 执行 WMI 本地进程创建或事件订阅命令：{command_line}")


def _browser_policy_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path:
        return None
    root_rest: str | None = None
    for root in _BROWSER_POLICY_ROOTS:
        index = path.find(root)
        if index == -1:
            continue
        after = path[index + len(root):]
        if after and not after.startswith("\\"):
            continue
        root_rest = after.lstrip("\\")
        break
    if root_rest is None:
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    if value in ("", "(default)"):
        value = ""
    policy_name = ""
    for segment in (root_rest.split("\\") if root_rest else []):
        if segment in _BROWSER_POLICY_VALUES:
            policy_name = segment
            break
    if not policy_name and value in _BROWSER_POLICY_VALUES:
        policy_name = value
    if not policy_name:
        return None
    data = str(obj.get("value_data") or "").strip()
    lower_data = data.lower()
    caller = _normalize_path_text(context["subject"].get("image"))
    remote = "http://" in lower_data or "https://" in lower_data
    official = any(host in lower_data for host in _OFFICIAL_EXTENSION_HOSTS)
    local_only = "127.0.0.1" in lower_data or "localhost" in lower_data
    critical = _is_suspicious_caller_path(caller) \
        or (remote and not official and not local_only)
    severity = "critical" if critical else "high"
    target = str(obj.get("registry_path") or "")
    if value:
        target = f"{target}\\{value}"
    return (severity, "浏览器策略/扩展强制配置篡改",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 写入浏览器策略 "
            f"{target}={data or '(空)'}，疑似劫持浏览器扩展、主页、代理或安全 DNS 配置。")


def _network_config_command(command_line: Any) -> bool:
    text = " ".join(str(command_line or "").lower().split())
    if not text:
        return False
    tokens = _command_tokens(text)
    token_set = set(tokens)
    basenames = {_token_basename(token) for token in tokens}
    has_netsh = bool(basenames & {"netsh", "netsh.exe"})
    if has_netsh:
        if ("dns" in token_set or "dnsservers" in token_set) \
                and bool(token_set & {"set", "add"}):
            return True
        if "winhttp" in token_set and "proxy" in token_set and "set" in token_set:
            return True
        if "portproxy" in token_set and bool(token_set & {"add", "set"}):
            return True
    if any(marker in text for marker in _NETWORK_PS_DNS_CMDLETS):
        return True
    if "\\drivers\\etc\\hosts" in text \
            and any(marker in text for marker in _NETWORK_HOSTS_MARKERS):
        return True
    has_reg = bool(basenames & {"reg", "reg.exe"})
    if (has_netsh or has_reg) and "add" in token_set:
        if "internet settings" in text and any(
                value in text for value in ("proxyserver", "proxyenable", "autoconfigurl")):
            return True
        if "\\tcpip\\parameters" in text and "nameserver" in text:
            return True
    return False


def _network_config_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    operation = str(api.get("operation") or "")
    caller = _normalize_path_text(context["subject"].get("image"))
    if operation == "process_create":
        command_line = str(obj.get("command_line") or "")
        if not _network_config_command(command_line):
            return None
        lower = command_line.lower()
        critical = any(marker in lower for marker in _TASK_ENCODED_MARKERS) \
            or any(part in lower for part in _TASK_SUSPICIOUS_PATH_PARTS) \
            or _is_suspicious_caller_path(caller)
        severity = "critical" if critical else "high"
        return (severity, "DNS/代理/主机解析配置篡改",
                f"主体通过进程创建 API 修改 DNS/代理/portproxy/hosts 网络解析配置："
                f"{command_line}")
    if operation != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path:
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    data = str(obj.get("value_data") or "").strip()
    matched = False
    if "\\internet settings" in path \
            and value in ("proxyserver", "proxyenable", "autoconfigurl", "proxyoverride"):
        matched = True
    if "\\tcpip\\parameters" in path and value in ("nameserver", "dnsservers"):
        matched = True
    if not matched:
        return None
    severity = "critical" if _is_suspicious_caller_path(caller) else "high"
    target = str(obj.get("registry_path") or "")
    if value:
        target = f"{target}\\{value}"
    return (severity, "DNS/代理/主机解析配置篡改",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 写入网络解析/代理配置 "
            f"{target}={data or '(空)'}，可能劫持系统 DNS 或代理流量。")


def _lsa_query_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    if str(api.get("operation") or "") != "lsa_query":
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    if caller and _is_windows_owned_path(caller):
        return None
    severity = "critical" if _is_suspicious_caller_path(caller) else "high"
    return (severity, "LSA 会话/认证信息枚举访问",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 枚举 LSA 登录会话/认证包/"
            "账户权限信息，可能用于凭据收集或横向移动准备。")


def _log_tamper_command(command_line: Any) -> tuple[bool, bool]:
    text = " ".join(str(command_line or "").lower().split())
    if not text:
        return (False, False)
    tokens = _command_tokens(text)
    token_set = set(tokens)
    basenames = {_token_basename(token) for token in tokens}
    if (basenames & {"wevtutil", "wevtutil.exe"}) \
            and ("cl" in token_set or "clear-log" in token_set):
        return (True, False)
    if "clear-eventlog" in text or "remove-eventlog" in text:
        return (True, False)
    if "auditpol" in text:
        if "/clear" in text or " clear" in text:
            return (True, True)
        if "/set" in text and (
                "/success:disable" in text or "/failure:disable" in text
                or "disable" in text):
            return (True, True)
    return (False, False)


def _log_tamper_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    command_line = str(context["object"].get("command_line") or "")
    hit, audit = _log_tamper_command(command_line)
    if not hit:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    critical = audit or _is_suspicious_caller_path(caller)
    severity = "critical" if critical else "high"
    return (severity, "事件日志/审计策略被清除或禁用",
            f"主体通过进程创建 API 清除事件日志或禁用审计策略：{command_line}")


def _amsi_evasion_command(command_line: Any) -> tuple[bool, bool]:
    """识别高置信 AMSI/ETW 绕过命令行，返回 (命中, 是否强特征)。"""
    text = " ".join(str(command_line or "").lower().split())
    if not text:
        return (False, False)
    if "amsiinitfailed" in text:
        return (True, True)
    if "amsiutils" in text and any(
            token in text for token in ("getfield", "getfields", "setvalue", "nonpublic", "assembly")):
        return (True, True)
    if "amsiscanbuffer" in text and any(
            token in text for token in ("virtualprotect", "writeprocessmemory",
                                        "memcpy", "patch", "0x", "address")):
        return (True, True)
    if "amsi.dll" in text and any(
            token in text for token in ("virtualprotect", "writeprocessmemory", "unhook", "patch")):
        return (True, True)
    etw_bypass = False
    etw_name = "complus_etwenabled"
    etw_index = text.find(etw_name)
    if etw_index >= 0:
        tail = text[etw_index + len(etw_name):etw_index + len(etw_name) + 24]
        tail = tail.lstrip(" \"'")
        if tail.startswith("="):
            value = tail[1:].lstrip(" \"'")
            etw_bypass = value.startswith("0")
    amsi_bypass = any(
        phrase in text for phrase in (
            "amsi bypass", "amsi-bypass", "amsi_bypass", "amsibypass",
            "amsi 绕过", "amsi绕过", "绕过 amsi", "绕过amsi"))
    return (bool(etw_bypass or amsi_bypass), False)


def _amsi_evasion_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    command_line = str(context["object"].get("command_line") or "")
    hit, strong = _amsi_evasion_command(command_line)
    if not hit:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    critical = strong or _is_suspicious_caller_path(caller)
    severity = "critical" if critical else "high"
    return (severity, "AMSI/ETW 安全接口绕过",
            f"主体通过进程创建 API 执行 AMSI/ETW 绕过命令：{command_line}")


def _credential_store_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    if str(api.get("operation") or "") != "credential_query":
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    if caller and _is_windows_owned_path(caller):
        return None
    severity = "critical" if _is_suspicious_caller_path(caller) else "high"
    return (severity, "Windows 凭据管理器访问",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 读取/枚举/写入/删除 "
            "Windows 凭据管理器凭据，疑似窃取或持久化凭据。")


def _debug_attach_finding(context: dict[str, Any],
                          browser_targets: tuple[str, ...]
                          ) -> tuple[str, str, str] | None:
    api = context["api"]
    if str(api.get("operation") or "") != "debug_attach":
        return None
    target = _normalize_path_text(context["object"].get("target_image"))
    target_base = target.rsplit("\\", 1)[-1] if target else ""
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious = _is_suspicious_caller_path(caller)
    caller_display = caller or "(未知映像)"
    api_name = str(api.get("name") or "")
    if target_base in _CRITICAL_SYSTEM_PROCESSES or target_base in _SECURITY_PROCESSES:
        return ("critical", "敏感进程调试附加",
                f"主体 {caller_display} 通过 {api_name} 对关键/安全进程 {target_base} 附加调试器，"
                "可能窃取凭据或篡改受保护进程内存。")
    if target_base and _pattern_matches(target_base, browser_targets):
        severity = "critical" if suspicious else "high"
        return (severity, "浏览器进程调试附加",
                f"主体 {caller_display} 通过 {api_name} 对浏览器进程 {target_base} 附加调试器，"
                "可能窃取会话/Cookie 或篡改浏览器内存。")
    if not suspicious:
        return None
    target_display = target_base or "(未知目标)"
    return ("high", "可疑进程调试附加",
            f"来自可疑/未知路径的进程 {caller_display} 通过 {api_name} 对目标进程 "
            f"{target_display} 附加调试器。")


def _is_file_assoc_open_command(path: str) -> bool:
    marker = "\\classes\\"
    index = path.find(marker)
    if index == -1:
        return False
    rest = path[index + len(marker):]
    suffix = "\\shell\\open\\command"
    if not rest.endswith(suffix):
        return False
    prefix = rest[:-len(suffix)].strip("\\")
    if not prefix:
        return False
    if prefix.startswith("."):
        return prefix[1:].lower() in _FILE_ASSOC_SENSITIVE_EXTENSIONS
    return prefix.split("\\", 1)[0].lower() in _FILE_ASSOC_PROGIDS


def _file_assoc_hijack_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path or not _is_file_assoc_open_command(path):
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    if value not in ("", "(default)", "default"):
        return None
    data = str(obj.get("value_data") or "").strip()
    if not data:
        return None
    lower_data = data.lower()
    suspicious = _payload_is_suspicious(data) or any(
        marker in lower_data for marker in _FILE_ASSOC_COMMAND_MARKERS)
    if not suspicious:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    critical = _is_suspicious_caller_path(caller) or any(
        marker in lower_data for marker in _FILE_ASSOC_COMMAND_MARKERS)
    severity = "critical" if critical else "high"
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    target = f"{obj.get('registry_path')}\\{display_value}"
    return (severity, "文件关联/打开命令劫持",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 篡改文件关联打开命令 "
            f"{target}={data}，疑似劫持文件打开行为以执行恶意载荷。")


def _office_trusted_location_suspicious(data: Any) -> bool:
    lower = str(data or "").strip().lower()
    if not lower:
        return False
    if lower.startswith("\\\\") or "http://" in lower or "https://" in lower:
        return True
    return any(part in lower for part in _OFFICE_TRUSTED_LOCATION_MARKERS)


def _office_macro_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path or "\\microsoft\\office\\" not in path:
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    if value in ("", "(default)"):
        value = ""
    data = str(obj.get("value_data") or "").strip()
    lower_data = data.lower()
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    api_name = str(api.get("name") or "")
    path_display = str(obj.get("registry_path") or "")
    target = f"{path_display}\\{value or '(默认)'}"
    if "\\security\\" not in path and not path.endswith("\\security"):
        return None
    if value == "vbawarnings" and data == "1":
        return ("critical", "Office 宏安全/受信任位置篡改",
                f"主体 {caller or '(未知映像)'} 通过 {api_name} 修改 Office 宏安全设置 "
                f"{target}={data}，可能允许恶意宏执行或绕过受保护视图。")
    if value == "blockcontentexecutionfrominternet" and lower_data in ("0", "false"):
        return ("critical", "Office 宏安全/受信任位置篡改",
                f"主体 {caller or '(未知映像)'} 通过 {api_name} 修改 Office 宏安全设置 "
                f"{target}={data}，可能允许恶意宏执行或绕过受保护视图。")
    if value == "accessvbom" and lower_data in ("1", "true"):
        severity = "critical" if suspicious_caller else "high"
        return (severity, "Office 宏安全/受信任位置篡改",
                f"主体 {caller or '(未知映像)'} 通过 {api_name} 修改 Office 宏安全设置 "
                f"{target}={data}，可能允许恶意宏执行或绕过受保护视图。")
    if "\\trusted locations" in path and value == "path" \
            and _office_trusted_location_suspicious(data):
        return ("critical", "Office 宏安全/受信任位置篡改",
                f"主体 {caller or '(未知映像)'} 通过 {api_name} 将受信任位置 "
                f"{target} 设置为可疑路径 {data}，可能诱导 Office 直接启用恶意宏/文档内容。")
    return None


def _lolbin_command_hit(command_line: Any) -> bool:
    text = " ".join(str(command_line or "").lower().split())
    if not text:
        return False
    tokens = _command_tokens(text)
    basenames = {_token_basename(token) for token in tokens}
    if not (basenames & _LOLBIN_DOWNLOAD_BASENAMES):
        return False
    has_url = "http://" in text or "https://" in text
    if (basenames & {"certutil", "certutil.exe"}) and has_url \
            and any(token in ("-urlcache", "/urlcache", "-verifyctl", "/verifyctl")
                    for token in tokens):
        return True
    if (basenames & {"bitsadmin", "bitsadmin.exe"}) and has_url \
            and any(token in ("transfer", "/transfer") for token in tokens):
        return True
    if (basenames & {"mshta", "mshta.exe"}) and (
            has_url or "javascript:" in text or "vbscript:" in text):
        return True
    if (basenames & {"regsvr32", "regsvr32.exe"}) and (
            "scrobj.dll" in text or (has_url and ("/i:" in text or "-i:" in text))):
        return True
    if (basenames & {"rundll32", "rundll32.exe"}) and (
            "javascript:" in text or has_url):
        return True
    return False


def _lolbin_command_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    command_line = str(context["object"].get("command_line") or "")
    if not _lolbin_command_hit(command_line):
        return None
    lower = command_line.lower()
    critical = any(marker in lower for marker in _LOLBIN_CRITICAL_MARKERS) \
        or any(part in lower for part in _TASK_SUSPICIOUS_PATH_PARTS)
    severity = "critical" if critical else "high"
    return (severity, "LOLBin 下载/脚本执行命令行",
            f"主体通过进程创建 API 执行高风险 LOLBin 命令：{command_line}")


def _root_cert_install_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path:
        return None
    prefixes = (
        "\\systemcertificates\\root\\certificates\\",
        "\\systemcertificates\\root\\protectedroots",
    )
    if not any(prefix in path for prefix in prefixes):
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    if caller and _is_windows_owned_path(caller):
        return None
    severity = "critical" if _is_suspicious_caller_path(caller) else "high"
    value = str(obj.get("value_name") or "").strip().strip("\"") or "(默认)"
    return (severity, "根证书存储写入/安装",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 向 {obj.get('registry_path')} "
            f"写入根证书配置（value={value}），可能尝试安装不受信任根证书实施中间人劫持。")


def _shell_folder_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path or not (
            path.endswith("\\currentversion\\explorer\\user shell folders")
            or path.endswith("\\currentversion\\explorer\\shell folders")):
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    expected = _SHELL_FOLDER_EXPECTED_SUFFIX.get(value)
    if expected is None:
        return None
    data = str(obj.get("value_data") or "").strip()
    if not data:
        return None
    lower_data = data.lower().rstrip("\\")
    unc_or_url = lower_data.startswith("\\\\") or "http://" in lower_data \
        or "https://" in lower_data
    if not unc_or_url and lower_data.endswith(expected):
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    critical = _is_suspicious_caller_path(caller) or unc_or_url
    severity = "critical" if critical else "high"
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    target = f"{obj.get('registry_path')}\\{display_value}"
    return (severity, "用户 Shell 文件夹重定向劫持",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 将用户 Shell 文件夹 {target} "
            f"重定向为异常路径 {data}，偏离标准用户目录布局，可能用于劫持启动项/桌面/文档访问或隐藏持久化。")


def _native_messaging_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path or "\\nativemessaginghosts" not in path:
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    if value not in ("", "(default)", "default"):
        return None
    data = str(obj.get("value_data") or "").strip().strip("\"")
    if not data:
        return None
    lower_data = data.lower()
    unc_or_url = lower_data.startswith("\\\\") or "http://" in lower_data \
        or "https://" in lower_data
    bad_suffix = lower_data.endswith(_NATIVE_MESSAGING_BAD_SUFFIXES)
    suspicious = unc_or_url or bad_suffix or any(
        marker in lower_data for marker in _NATIVE_MESSAGING_SUSPICIOUS_MARKERS)
    if not suspicious:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    critical = _is_suspicious_caller_path(caller) or unc_or_url or bad_suffix
    severity = "critical" if critical else "high"
    return (severity, "浏览器本机消息宿主注册篡改",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 注册浏览器本机消息宿主 "
            f"{obj.get('registry_path')} -> {data}，指向可疑/用户可写清单路径，可能用于扩展提权或持久化执行。")


def _print_provider_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path or "\\control\\print\\" not in path or not any(
            part in path for part in _PRINT_PROVIDER_PATH_PARTS):
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    if caller and _is_windows_owned_path(caller):
        return None
    data = str(obj.get("value_data") or "").strip().strip("\"")
    if not data:
        return None
    lower_data = data.lower()
    normalized_data = _normalize_path_text(data)
    unc_or_url = lower_data.startswith("\\\\") or "http://" in lower_data \
        or "https://" in lower_data
    suspicious = _payload_is_suspicious(data) or unc_or_url or (
        normalized_data.endswith((".dll", ".exe"))
        and not _is_windows_owned_path(normalized_data))
    if not suspicious:
        return None
    severity = "critical" if _is_suspicious_caller_path(caller) else "high"
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    target = f"{obj.get('registry_path')}\\{display_value}"
    return (severity, "打印提供程序/监视器注册劫持",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 写入打印提供程序/监视器/处理器配置 "
            f"{target}={data}，指向可疑模块路径，可能用于打印流程劫持或持久化。")


def _lsa_package_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path or not (
            path.endswith("\\control\\lsa") or path.endswith("\\control\\lsa\\osconfig")):
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    if value not in _LSA_PACKAGE_VALUES:
        return None
    data = str(obj.get("value_data") or "").strip()
    if not data:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    if caller and _is_windows_owned_path(caller):
        return None
    lower_data = data.lower()
    normalized_data = _normalize_path_text(data)
    suspicious = (
        lower_data.startswith("\\\\") or "http://" in lower_data
        or "https://" in lower_data
        or any(marker in lower_data for marker in _LSA_PACKAGE_SUSPICIOUS_MARKERS)
        or ".dll" in lower_data
        or (("\\" in lower_data or "/" in lower_data)
            and not _is_windows_owned_path(normalized_data)))
    if not suspicious:
        return None
    severity = "critical" if _is_suspicious_caller_path(caller) else "high"
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    target = f"{obj.get('registry_path')}\\{display_value}"
    return (severity, "LSA 认证/安全包配置篡改",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 修改 LSA 包列表 {target}={data}，"
            "可能注入恶意安全/认证包以劫持登录凭据或持久化。")


def _office_addin_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path or "\\microsoft\\office\\" not in path or "\\addins\\" not in path:
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    data = str(obj.get("value_data") or "").strip()
    if not data:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    target = f"{obj.get('registry_path')}\\{display_value}"
    if value in _OFFICE_ADDIN_MANIFEST_VALUES:
        lower_data = data.lower()
        normalized_data = _normalize_path_text(data)
        unc_or_url = lower_data.startswith("\\\\") or "http://" in lower_data \
            or "https://" in lower_data
        suspicious = unc_or_url or any(
            marker in lower_data for marker in _OFFICE_ADDIN_SUSPICIOUS_MARKERS) or (
            normalized_data.endswith(_OFFICE_ADDIN_BAD_SUFFIXES)
            and not _is_windows_owned_path(normalized_data))
        if not suspicious:
            return None
        severity = "critical" if (suspicious_caller or unc_or_url) else "high"
        return (severity, "Office 加载项注册劫持",
                f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 将 Office 加载项 {target} "
                f"指向可疑清单/路径 {data}，可能借加载项实现持久化或代码执行。")
    if value == "loadbehavior" and data.lower() in ("3", "16", "18") \
            and suspicious_caller:
        return ("high", "Office 加载项注册劫持",
                f"来自可疑/未知路径的进程 {caller} 通过 {api.get('name')} 修改 Office 加载项 "
                f"{target}={data}（启动时加载），可能利用加载项实现持久化。")
    return None


def _winlogon_extension_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path or "\\currentversion\\winlogon" not in path:
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    data = str(obj.get("value_data") or "").strip()
    if not data:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    target = f"{obj.get('registry_path')}\\{display_value}"
    if path.endswith("\\winlogon") and value == "ginadll":
        return ("critical", "Winlogon 扩展配置篡改",
                f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 修改 Winlogon 扩展项 "
                f"{target}={data}，疑似配置恶意凭据采集 DLL（GinaDLL），可能劫持登录凭据。")
    matched = (
        (path.endswith("\\winlogon") and value in ("notify", "appsetup"))
        or ("\\winlogon\\notify\\" in path and value == "dllname")
    )
    if not matched:
        return None
    lower_data = data.lower()
    normalized_data = _normalize_path_text(data)
    unc_or_url = lower_data.startswith("\\\\") or "http://" in lower_data \
        or "https://" in lower_data
    has_bad_module = normalized_data.endswith((".dll", ".exe")) \
        and not _is_windows_owned_path(normalized_data) \
        and not normalized_data.startswith("%")
    suspicious = _payload_is_suspicious(data) or unc_or_url or has_bad_module
    if not suspicious:
        return None
    severity = "critical" if suspicious_caller else "high"
    return (severity, "Winlogon 扩展配置篡改",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 修改 Winlogon 扩展项 {target}={data}，"
            "可能通过登录通知/配置脚本 DLL 实现持久化或凭据窃取。")


def _service_mentioned(text: str, service: str) -> bool:
    return re.search(rf"(?<![a-z0-9_]){re.escape(service)}(?![a-z0-9_])", text) is not None


def _credential_dump_command_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    raw = str(context["object"].get("command_line") or "")
    text = " ".join(raw.lower().split())
    if not text:
        return None
    tokens = _command_tokens(text)
    token_set = set(tokens)
    basenames = {_token_basename(token) for token in tokens}
    exe = _command_executable(text).lower()
    exe_base = _token_basename(exe) if exe else ""
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    matched = False
    strong = False
    if basenames & _CREDENTIAL_DUMP_TOOL_BASENAMES or exe_base in _CREDENTIAL_DUMP_TOOL_BASENAMES:
        matched = True
        strong = True
    if "comsvcs.dll" in text and ("minidump" in text or "#24" in text):
        matched = True
        strong = True
    if exe_base in ("procdump", "procdump.exe", "procdump64", "procdump64.exe") \
            or (basenames & {"procdump", "procdump.exe", "procdump64", "procdump64.exe"}):
        if "lsass" in text:
            matched = True
            if token_set & {"-ma", "-mm", "-mp", "/ma", "/mm", "/mp", "-e", "/e"}:
                strong = True
    if (basenames & {"reg", "reg.exe"}) and "save" in token_set:
        hive_tokens = [token for token in tokens
                       if token.startswith(("hklm\\", "\\registry\\machine\\"))]
        if any("\\sam" in token or "\\system" in token or "\\security" in token
               for token in hive_tokens):
            matched = True
    if (basenames & {"ntdsutil", "ntdsutil.exe"}) and (
            "ifm" in token_set or "install from media" in text
            or ("create" in token_set and "full" in token_set)):
        matched = True
        strong = True
    if (basenames & {"esentutl", "esentutl.exe"}) and "ntds.dit" in text:
        matched = True
    if (basenames & {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}) \
            and "lsass" in text and any(marker in text for marker in (
                "minidump", "out-minidump", "dumpminidump", "comsvcs", "procdump")):
        matched = True
        strong = True
    if not matched:
        return None
    risky_target = any(part in text for part in _DUMP_OUTPUT_PATH_PARTS) \
        or "\\\\" in text or "http://" in text or "https://" in text
    severity = "critical" if (strong or suspicious_caller or risky_target) else "high"
    return (severity, "凭据转储/窃取命令行",
            f"主体通过进程创建 API 执行凭据转储/窃取相关命令：{raw}")


def _security_service_command_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    raw = str(context["object"].get("command_line") or "")
    text = " ".join(raw.lower().split())
    if not text:
        return None
    tokens = _command_tokens(text)
    token_set = set(tokens)
    basenames = {_token_basename(token) for token in tokens}
    exe = _command_executable(text).lower()
    exe_base = _token_basename(exe) if exe else ""
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    ps = bool(basenames & {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}
              or exe_base in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"))
    wmic = bool(basenames & {"wmic", "wmic.exe"} or exe_base in ("wmic", "wmic.exe"))
    sc = bool(basenames & {"sc", "sc.exe"} or exe_base in ("sc", "sc.exe"))
    net = bool(basenames & {"net", "net.exe", "net1", "net1.exe"}
               or exe_base in ("net", "net.exe", "net1", "net1.exe"))
    reg = bool(basenames & {"reg", "reg.exe"} or exe_base in ("reg", "reg.exe"))
    targets: set[str] = set()
    process_hit = ""
    if ps:
        ps_stop = any(command in text for command in (
            "stop-service", "suspend-service", "remove-service", "disable-service"))
        ps_set = "set-service" in text and any(
            marker in text for marker in ("disabled", "stopped"))
        if ps_stop or ps_set:
            for service in _SECURITY_GUARD_SERVICES:
                if _service_mentioned(text, service):
                    targets.add(service)
        if any(command in text for command in ("stop-process", "kill ", "taskkill")):
            for process in _SECURITY_GUARD_PROCESSES:
                if process in text:
                    process_hit = process
                    break
    if wmic and "service" in token_set and token_set & {"stopservice", "delete", "changeservice"}:
        for service in _SECURITY_GUARD_SERVICES:
            if _service_mentioned(text, service):
                targets.add(service)
    if reg and "add" in token_set and "\\services\\" in text and "start" in token_set \
            and token_set & {"4", "0x4"}:
        for service in _SECURITY_GUARD_SERVICES:
            if f"\\services\\{service}" in text:
                targets.add(service)
    if sc and token_set & {"stop", "delete"}:
        for service in _SECURITY_EXTRA_SERVICES:
            if _service_mentioned(text, service):
                targets.add(service)
    elif sc and "config" in token_set and token_set & {"disabled", "4", "0x4"}:
        for service in _SECURITY_EXTRA_SERVICES:
            if _service_mentioned(text, service):
                targets.add(service)
    if net and "stop" in token_set:
        for service in _SECURITY_EXTRA_SERVICES:
            if _service_mentioned(text, service):
                targets.add(service)
    if (basenames & {"taskkill", "taskkill.exe"} or exe_base in ("taskkill", "taskkill.exe")):
        if "sysmon64.exe" in text:
            process_hit = process_hit or "sysmon64.exe"
        elif "sysmon.exe" in text:
            process_hit = process_hit or "sysmon.exe"
    if not targets and not process_hit:
        return None
    critical = any(service in _SECURITY_CORE_SERVICES for service in targets) \
        or process_hit in ("msmpeng.exe", "securityhealthservice.exe", "senseir.exe", "mpcmdrun.exe") \
        or suspicious_caller \
        or any(marker in text for marker in _TASK_ENCODED_MARKERS)
    severity = "critical" if critical else "high"
    target_text = "、".join(sorted(targets)) if targets else process_hit
    return (severity, "安全/防火墙服务被命令停用",
            f"主体通过进程创建 API 尝试停用/删除安全、防火墙或日志监控服务/进程（{target_text}）：{raw}")


def _remote_access_enable_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    operation = str(api.get("operation") or "")
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    if operation == "registry_set":
        path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
        value = str(obj.get("value_name") or "").strip().strip("\"").lower()
        data = str(obj.get("value_data") or "").strip().lower()
        if not path:
            return None
        rdp_path = (
            path.endswith("\\currentcontrolset\\control\\terminal server")
            or path.endswith("\\policies\\microsoft\\windows nt\\terminal services")
            or path.endswith("\\currentcontrolset\\control\\terminal server\\winstations\\rdp-tcp")
        )
        if rdp_path and value == "fdenytsconnections" and data in ("0", "false"):
            severity = "critical" if suspicious_caller else "high"
            return (severity, "远程桌面（RDP）被开放",
                    f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 写入 "
                    f"{obj.get('registry_path')}\\{obj.get('value_name')}={data}，"
                    "将终端服务配置为允许远程桌面连接，可能被用于远程访问或攻击者持久化入口。")
        return None
    if operation != "process_create":
        return None
    raw = str(obj.get("command_line") or "")
    text = " ".join(raw.lower().split())
    if not text:
        return None
    tokens = _command_tokens(text)
    token_set = set(tokens)
    basenames = {_token_basename(token) for token in tokens}
    exe = _command_executable(text).lower()
    exe_base = _token_basename(exe) if exe else ""
    matched = False
    if (basenames & {"reg", "reg.exe"} or exe_base in ("reg", "reg.exe")) \
            and "add" in token_set and "fdenytsconnections" in text \
            and token_set & {"0", "false"}:
        matched = True
    if (basenames & {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}
            or exe_base in ("powershell", "powershell.exe", "pwsh", "pwsh.exe")) \
            and any(command in text for command in (
                "set-itemproperty", "new-itemproperty", "set-item", "new-item")) \
            and "fdenytsconnections" in text and token_set & {"0", "false"}:
        matched = True
    if (basenames & {"netsh", "netsh.exe"} or exe_base in ("netsh", "netsh.exe")):
        if "advfirewall" in token_set and "add" in token_set and "rule" in token_set \
                and any(token == "allow" or token.endswith("=allow") for token in tokens) and (
                    "3389" in text or "remotedesktop" in text or "remote desktop" in text):
            matched = True
        elif "firewall" in token_set and "remotedesktop" in text and "enable" in token_set:
            matched = True
    if not matched:
        return None
    critical = suspicious_caller \
        or any(marker in text for marker in _TASK_ENCODED_MARKERS) \
        or any(part in text for part in _TASK_SUSPICIOUS_PATH_PARTS)
    severity = "critical" if critical else "high"
    return (severity, "远程桌面（RDP）/远程访问被命令开放",
            f"主体通过进程创建 API 开放远程桌面或远程访问入口：{raw}")


def _browser_data_theft_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    raw = str(context["object"].get("command_line") or "")
    text = " ".join(raw.lower().split())
    if not text:
        return None
    tokens = _command_tokens(text)
    basenames = {_token_basename(token) for token in tokens}
    exe = _command_executable(text).lower()
    exe_base = _token_basename(exe) if exe else ""
    if not (basenames & _COPY_OR_ARCHIVE_BASENAMES or exe_base in _COPY_OR_ARCHIVE_BASENAMES):
        return None
    if not any(marker in text for marker in _BROWSER_DATA_FILE_MARKERS):
        return None
    if not any(marker in text for marker in _BROWSER_PROFILE_MARKERS):
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    archive_used = any(marker in text for marker in _ARCHIVE_TOOL_MARKERS) \
        or bool(basenames & {"compress-archive", "7z", "7z.exe", "7za", "7za.exe",
                             "rar", "rar.exe", "winrar.exe", "tar", "tar.exe"})
    risky_destination = any(part in text for part in _BROWSER_THEFT_DEST_PARTS) \
        or "\\\\" in text or "http://" in text or "https://" in text
    critical = suspicious_caller or risky_destination or archive_used \
        or any(marker in text for marker in _TASK_ENCODED_MARKERS)
    severity = "critical" if critical else "high"
    return (severity, "浏览器凭据/会话数据被复制导出",
            f"主体通过进程创建 API 使用复制/打包工具导出浏览器凭据或会话数据文件：{raw}")


def _webserver_shell_spawn_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    caller_base = caller.rsplit("\\", 1)[-1] if caller else ""
    if not caller_base:
        return None
    is_web = caller_base in _WEB_SERVER_BASENAMES or (
        caller_base.startswith("tomcat") and caller_base.endswith(".exe"))
    is_database = caller_base in _DATABASE_SERVER_BASENAMES
    if not (is_web or is_database):
        return None
    raw = str(context["object"].get("command_line") or "")
    if not raw.strip():
        return None
    exe = _command_executable(raw).lower()
    exe_base = exe.rsplit("\\", 1)[-1] if exe else ""
    tokens = _command_tokens(raw)
    basenames = {_token_basename(token) for token in tokens}
    if exe_base not in _SHELL_CHILD_BASENAMES and not (basenames & _SHELL_CHILD_BASENAMES):
        return None
    lower = raw.lower()
    suspicious = any(marker in lower for marker in _TASK_ENCODED_MARKERS) \
        or any(part in lower for part in _TASK_SUSPICIOUS_PATH_PARTS) \
        or "http://" in lower or "https://" in lower
    critical = is_web or suspicious
    severity = "critical" if critical else "high"
    return (severity, "服务端进程派生脚本宿主命令",
            f"Web/数据库服务进程 {caller_base} 通过进程创建 API 启动脚本宿主或系统工具子进程：{raw}")


def _installer_lolbin_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    if context["api"]["operation"] != "process_create":
        return None
    raw = str(context["object"].get("command_line") or "")
    text = " ".join(raw.lower().split())
    if not text:
        return None
    tokens = _command_tokens(text)
    token_set = set(tokens)
    basenames = {_token_basename(token) for token in tokens}
    exe = _command_executable(text).lower()
    exe_base = _token_basename(exe) if exe else ""
    has_url = "http://" in text or "https://" in text
    has_unc = "\\\\" in text
    has_temp = any(part in text for part in _INSTALLER_TEMP_PARTS)
    matched = False
    remote_only = False
    if (basenames & {"msiexec", "msiexec.exe"} or exe_base in ("msiexec", "msiexec.exe")) \
            and token_set & {"/i", "-i", "/package", "-package", "/update", "-update", "/f", "-f"}:
        if has_url or has_unc:
            matched = True
            remote_only = not has_url
    if (basenames & {"installutil", "installutil.exe"}
            or exe_base in ("installutil", "installutil.exe")):
        if has_url or has_unc or has_temp:
            matched = True
    if not matched:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    critical = suspicious_caller or has_url \
        or (not remote_only and (has_temp or has_unc)) \
        or any(marker in text for marker in _TASK_ENCODED_MARKERS)
    severity = "critical" if critical else "high"
    return (severity, "安装器 LOLBin 远程/临时路径执行",
            f"主体通过进程创建 API 使用安装器/安装工具从远程或可疑临时路径执行载荷：{raw}")


def _netsh_helper_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    operation = str(api.get("operation") or "")
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    if operation == "registry_set":
        path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
        if not any(path.endswith(suffix) for suffix in _NETSH_HELPER_KEY_SUFFIXES):
            return None
        data = str(obj.get("value_data") or "").strip().strip("\"")
        if not data or ".dll" not in data.lower():
            return None
        lower_data = data.lower()
        normalized_data = _normalize_path_text(data)
        unc_or_url = lower_data.startswith("\\\\") \
            or "http://" in lower_data or "https://" in lower_data
        # 系统/Program Files 目录内的 Helper DLL 大多为正常安装，只有可疑调用方
        # 或 UNC/URL/可疑路径才告警，避免第三方 VPN/驱动安装被误报。
        if _is_windows_owned_path(normalized_data) and not unc_or_url and not suspicious_caller:
            return None
        display_value = str(obj.get("value_name") or "").strip() or "(默认)"
        target = f"{obj.get('registry_path')}\\{display_value}"
        critical = suspicious_caller or unc_or_url or _payload_is_suspicious(data)
        severity = "critical" if critical else "high"
        return (severity, "Netsh 助手 DLL 持久化",
                f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 在 {target} 注册 Netsh 助手 DLL "
                f"{data}，可能借 netsh add helper 实现持久化或命令劫持。")
    if operation != "process_create":
        return None
    raw = str(obj.get("command_line") or "")
    text = " ".join(raw.lower().split())
    if not text or "netsh" not in text:
        return None
    tokens = _command_tokens(text)
    token_set = set(tokens)
    basenames = {_token_basename(token) for token in tokens}
    exe = _command_executable(text).lower()
    exe_base = _token_basename(exe) if exe else ""
    if not ((basenames & {"netsh", "netsh.exe"}) or exe_base in ("netsh", "netsh.exe")):
        return None
    if not ("add" in token_set and "helper" in token_set):
        return None
    dll_tokens = [token.strip("\"'") for token in tokens
                  if token.strip("\"'").lower().endswith(".dll")]
    if not dll_tokens:
        return None
    dll = dll_tokens[-1]
    lower_dll = dll.lower()
    normalized_dll = _normalize_path_text(dll)
    unc_or_url = lower_dll.startswith("\\\\") \
        or "http://" in lower_dll or "https://" in lower_dll
    if _is_windows_owned_path(normalized_dll) and not unc_or_url and not suspicious_caller:
        return None
    critical = suspicious_caller or unc_or_url or _payload_is_suspicious(dll)
    severity = "critical" if critical else "high"
    return (severity, "Netsh 助手 DLL 持久化",
            f"主体通过进程创建 API 执行 netsh add helper 注册助手 DLL {dll}：{raw}")


def _safeboot_tamper_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    operation = str(api.get("operation") or "")
    if operation not in ("registry_set", "registry_delete"):
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path:
        return None
    index = path.rfind(_SAFEBOOT_KEY_SUFFIX)
    if index < 0:
        return None
    tail = path[index + len(_SAFEBOOT_KEY_SUFFIX):]
    if tail and not tail.startswith("\\"):
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    if operation == "registry_delete":
        target = str(obj.get("registry_path") or "")
        if display_value != "(默认)":
            target = f"{target}\\{display_value}"
        return ("critical", "安全模式配置篡改（SafeBoot）",
                f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 删除安全模式启动配置 {target}，"
                "疑似阻止系统进入安全模式以便对抗安全排查。")
    data = str(obj.get("value_data") or "").strip()
    if "\\option" in tail or value in _SAFEBOOT_CRITICAL_VALUES:
        severity = "critical"
    elif suspicious_caller:
        severity = "critical"
    else:
        severity = "high"
    target = f"{obj.get('registry_path')}\\{display_value}"
    return (severity, "安全模式配置篡改（SafeBoot）",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 修改安全模式配置 {target}={data}，"
            "可能改变安全模式启动项（如 AlternateShell），用于持久化或阻断安全模式排查。")


def _wdigest_credential_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path.endswith(_WDIGEST_KEY_SUFFIX):
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    data = str(obj.get("value_data") or "").strip().strip("\"").lower()
    if value != "uselogoncredential" or data not in ("1", "true", "0x1"):
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    return ("critical", "WDigest 明文凭据缓存被启用",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 将 "
            f"{obj.get('registry_path')}\\{display_value} 设为 {data}，"
            "启用 WDigest 明文口令缓存，凭据可被内存窃取工具直接读取。")


def _security_restriction_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path or not any(marker in path for marker in _SECURITY_RESTRICTION_PATH_MARKERS):
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    if value not in _SECURITY_RESTRICTION_VALUES:
        return None
    data = str(obj.get("value_data") or "").strip().strip("\"").lower()
    if data not in ("1", "true", "0x1"):
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    basename = caller.rsplit("\\", 1)[-1] if caller else ""
    # 组策略刷新（svchost/gpscript）正常写入限制策略时放行，避免企业终端误报。
    if _is_windows_owned_path(caller) and basename in _GP_TRUSTED_WRITERS \
            and "\\policies\\" in path:
        return None
    suspicious_caller = _is_suspicious_caller_path(caller)
    severity = "critical" if suspicious_caller else "high"
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    return (severity, "安全工具/管理限制策略被启用",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 将策略 "
            f"{obj.get('registry_path')}\\{display_value} 设为 {data}，"
            "限制任务管理器/注册表编辑器/命令行等系统管理工具，常见于恶意软件对抗排查。")


def _appcert_dll_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path.endswith(_APPCERT_DLLS_SUFFIX):
        return None
    data = str(obj.get("value_data") or "").strip().strip("\"")
    if not data:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    lower_data = data.lower()
    normalized_data = _normalize_path_text(data)
    unc_or_url = lower_data.startswith("\\\\") \
        or "http://" in lower_data or "https://" in lower_data
    suspicious_data = unc_or_url or _payload_is_suspicious(data) or (
        not _is_windows_owned_path(normalized_data)
        and ("\\" in normalized_data or normalized_data.endswith(".dll")))
    severity = "critical" if (suspicious_caller or suspicious_data) else "high"
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    return (severity, "AppCertDlls 注入持久化",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 将 AppCertDlls 项 "
            f"{display_value} 写入 {data}，系统将在进程创建时加载该 DLL，"
            "常被用于注入与持久化。")


def _shell_extension_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path:
        return None
    hook_key = any(path.endswith(suffix) or (suffix + "\\") in path
                   for suffix in _SHELL_HOOK_REGISTRY_SUFFIXES)
    extension_key = any(marker in path for marker in _SHELL_EXTENSION_MARKERS)
    if not (hook_key or extension_key):
        return None
    data = str(obj.get("value_data") or "").strip().strip("\"")
    if not data:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    lower_data = data.lower()
    normalized_data = _normalize_path_text(data)
    unc_or_url = lower_data.startswith("\\\\") \
        or "http://" in lower_data or "https://" in lower_data
    path_like = ("\\" in normalized_data or "/" in data) and (
        normalized_data.endswith(_SHELL_EXTENSION_EXEC_SUFFIXES)
        or lower_data.startswith("\\\\"))
    suspicious_data = unc_or_url or _payload_is_suspicious(data) or (
        path_like and not _is_windows_owned_path(normalized_data))
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    target = f"{obj.get('registry_path')}\\{display_value}"
    if hook_key:
        # ShellExecuteHooks / ShellServiceObjectDelayLoad：现代软件很少直接写入，
        # 任何写入先 high，带可疑路径/UNC/可疑调用方升级 critical。
        severity = "critical" if (suspicious_caller or suspicious_data) else "high"
        return (severity, "Shell 扩展/BHO 注册劫持",
                f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 写入 Shell 扩展注册项 "
                f"{target}={data}，可随资源管理器/Shell 执行加载任意模块。")
    # 图标覆盖/BHO：正常软件常写 CLSID，仅可疑数据或可疑调用方才告警。
    if not (suspicious_data or suspicious_caller):
        return None
    severity = "critical" if (suspicious_caller or unc_or_url or suspicious_data) else "high"
    return (severity, "Shell 扩展/BHO 注册劫持",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 写入 Shell 扩展/BHO 注册项 "
            f"{target}={data}，指向可疑路径，可能劫持 Shell 扩展或加载恶意对象。")


def _ime_hijack_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    marker_index = path.find(_IME_KEYBOARD_LAYOUTS_MARKER)
    if marker_index < 0:
        return None
    tail = path[marker_index + len(_IME_KEYBOARD_LAYOUTS_MARKER):]
    if not tail or "\\" in tail:
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    if value not in _IME_MODULE_VALUES:
        return None
    data = str(obj.get("value_data") or "").strip().strip("\"")
    if not data:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    lower_data = data.lower()
    normalized_data = _normalize_path_text(data)
    unc_or_url = lower_data.startswith("\\\\") \
        or "http://" in lower_data or "https://" in lower_data
    has_path = "\\" in normalized_data or "/" in data
    suspicious_path = has_path and not _is_windows_owned_path(normalized_data)
    suspicious = unc_or_url or suspicious_path or _payload_is_suspicious(data) or (
        suspicious_caller and lower_data.endswith(_IME_MODULE_SUFFIXES))
    if not suspicious:
        return None
    severity = "critical" if (suspicious_caller or unc_or_url) else "high"
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    target = f"{obj.get('registry_path')}\\{display_value}"
    return (severity, "输入法(IME)模块加载劫持",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 修改输入法/键盘布局模块配置 "
            f"{target}={data}，可能劫持输入法加载路径或指向可疑模块。")


def _wsh_policy_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    if str(api.get("operation") or "") != "registry_set":
        return None
    path = _normalize_path_text(obj.get("registry_path")).rstrip("\\")
    if not path.endswith(_WSH_SETTINGS_SUFFIX):
        return None
    value = str(obj.get("value_name") or "").strip().strip("\"").lower()
    data = str(obj.get("value_data") or "").strip().strip("\"").lower()
    if value != "enabled" or data not in ("0", "false", "0x0"):
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    severity = "critical" if suspicious_caller else "high"
    display_value = str(obj.get("value_name") or "").strip() or "(默认)"
    return (severity, "Windows Script Host 策略被禁用",
            f"主体 {caller or '(未知映像)'} 通过 {api.get('name')} 将 "
            f"{obj.get('registry_path')}\\{display_value} 设为 {data}，"
            "禁用 Windows Script Host 脚本执行，常被恶意软件用于规避脚本排查。")


def _startup_folder_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    obj = context["object"]
    operation = str(api.get("operation") or "")
    if operation not in ("file_write", "file_move"):
        return None
    if operation == "file_write":
        path = _normalize_path_text(obj.get("file_path") or obj.get("file_target"))
    else:
        path = _normalize_path_text(obj.get("file_target"))
    if not path:
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    suspicious_caller = _is_suspicious_caller_path(caller)
    basename = caller.rsplit("\\", 1)[-1] if caller else ""
    is_startup = path.endswith("\\start menu\\programs\\startup") \
        or any(marker in path for marker in _STARTUP_DIR_MARKERS)
    if is_startup:
        leaf = path.rsplit("\\", 1)[-1]
        suffix = ("." + leaf.rsplit(".", 1)[-1]) if "." in leaf else ""
        if suspicious_caller:
            return ("critical", "启动目录/计划任务目录写入",
                    f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 {api.get('name')} "
                    f"向开机启动目录写入文件 {path}，可能用于持久化。")
        if suffix in _STARTUP_DANGEROUS_SUFFIXES:
            return ("critical", "启动目录/计划任务目录写入",
                    f"进程 {caller or '(未知映像)'} 通过 {api.get('name')} "
                    f"向开机启动目录写入可执行/脚本文件 {path}，可能用于持久化。")
        return None
    if any(marker in path for marker in _TASKS_DIR_MARKERS):
        if _is_windows_owned_path(caller) and basename in _TASK_SERVICE_WRITERS:
            return None
        severity = "critical" if suspicious_caller else "high"
        return (severity, "启动目录/计划任务目录写入",
                f"进程 {caller or '(未知映像)'} 通过 {api.get('name')} 直接写入计划任务目录 "
                f"{path}，可能绕过任务计划服务创建持久化任务。")
    return None


def _clipboard_access_abuse_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    api = context["api"]
    if str(api.get("operation") or "") != "clipboard_read":
        return None
    caller = _normalize_path_text(context["subject"].get("image"))
    if not _is_suspicious_caller_path(caller):
        return None
    return ("critical", "可疑进程读取剪贴板数据",
            f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 {api.get('name')} "
            "读取剪贴板内容，可能窃取口令、令牌或敏感文本。")


def _first(mapping: dict[str, Any], *names: str) -> Any:
    """Case-insensitive first present/non-empty value lookup."""
    lowered = {str(key).lower(): value for key, value in mapping.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value is not None and value != "":
            return value
    return None


def _field(fields: dict[str, Any], *names: str) -> str:
    value = _first(fields, *names)
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text in ("", "-") else text


def _lookup_api(name: str) -> tuple[str, str, str] | None:
    text = _clean_text(name, max_len=MAX_API_CHARS)
    if not text:
        return None
    return _API_TABLE.get(text.lower())


def _normalize_name(name: str) -> str:
    row = _lookup_api(name)
    if row is not None:
        return row[0]
    text = _clean_text(name, max_len=MAX_API_CHARS)
    if not text or not all(ch.isalnum() or ch in "._-:" for ch in text):
        raise ApiEventError("api name contains unsupported characters")
    return text


def normalize_api_call(raw: Any) -> dict[str, Any]:
    """把 ETW-TI 原始事件或通用 API 调用上报归一化为规则上下文。

    返回的字典同时兼容 ``dreamav.rule.v1`` 条件匹配（``event="api_call"``）
    与 ``_make_alert_event`` 的 subject/object 约定。输入非法时抛出
    :class:`ApiEventError`。
    """
    if not isinstance(raw, dict):
        raise ApiEventError("API event must be an object")

    if "threat_intel" in raw and isinstance(raw.get("threat_intel"), dict):
        # 已经是 threat_intel.evaluate 的命中结果。
        hit = raw["threat_intel"]
        raw = {**hit, "synchronous": raw.get("synchronous", False),
               "blocked": raw.get("blocked", False)}
    for flag in ("synchronous", "blocked", "kernel_caller"):
        if flag in raw and not isinstance(raw[flag], bool):
            raise ApiEventError(f"{flag} must be a boolean")
    provider = _clean_text(raw.get("provider"), max_len=256)
    is_etw_ti = provider == PROVIDER_THREAT_INTEL or (
        isinstance(raw.get("fields"), dict) and "event_id" in raw
        and not any(key in raw for key in ("api", "api_name", "operation"))
    )
    source = _clean_text(raw.get("source"), max_len=64) or ("etw-ti" if is_etw_ti else "api-monitor")
    raw_time = _first(raw, "time", "ts", "timestamp")
    time_text = _clean_text(raw_time if isinstance(raw_time, str) else "", max_len=64)
    blocked = raw.get("blocked", False) is True
    synchronous = raw.get("synchronous", False) is True

    caller_pid = 0
    target_pid = 0
    caller_image = ""
    target_image = ""
    target_create_time = 0
    caller_create_time = 0
    desired_access = 0
    protection = 0
    size = 0
    address = ""
    operation = ""
    family = "other"
    api_name = ""
    kernel_caller = raw.get("kernel_caller", False) is True
    declared_remote: bool | None = None
    if isinstance(raw.get("remote"), bool):
        declared_remote = bool(raw["remote"])

    if is_etw_ti:
        event_id = str(raw.get("event_id", "")).strip()
        if event_id in _ETW_TI_LOCAL:
            operation, family = "local", "local"
            api_name = "LocalApiCall"
        elif event_id in _ETW_TI_REMOTE:
            canonical, operation, family, kernel_caller = _ETW_TI_REMOTE[event_id]
            api_name = canonical
        else:
            raise ApiEventError(f"unsupported ETW-TI event_id {event_id!r}")
        fields = raw.get("fields")
        if not isinstance(fields, dict):
            # 兼容已经过 threat_intel.evaluate 归一化的命中字典：调用方只需
            # 传回命中结果即可进入 API 行为链评估。
            if any(key in raw for key in ("calling_pid", "target_pid", "operation")):
                fields = {
                    "CallingProcessId": raw.get("calling_pid"),
                    "TargetProcessId": raw.get("target_pid"),
                    "CallingProcessName": raw.get("calling_process"),
                    "TargetProcessName": raw.get("target_process"),
                    "CallingProcessCreateTime": raw.get("calling_create_time"),
                    "TargetProcessCreateTime": raw.get("target_create_time"),
                    "BaseAddress": raw.get("address"),
                    "RegionSize": raw.get("size"),
                    "ProtectionMask": raw.get("protection"),
                    "DesiredAccess": raw.get("desired_access"),
                }
            else:
                raise ApiEventError("ETW-TI event missing fields object")
        caller_pid = _to_uint(
            _first(fields, "CallingProcessId", "CallerProcessId", "SourceProcessId")
            or raw.get("process_id"), name="CallingProcessId", bits=32)
        target_pid = _to_uint(
            _field(fields, "TargetProcessId", "TargetPID"), name="TargetProcessId", bits=32)
        caller_image = _clean_text(_field(fields, "CallingProcessName", "SourceImage"),
                                   max_len=MAX_IMAGE_CHARS)
        target_image = _clean_text(_field(fields, "TargetProcessName", "TargetImage"),
                                   max_len=MAX_IMAGE_CHARS)
        target_create_time = _create_time(_field(fields, "TargetProcessCreateTime"))
        caller_create_time = _create_time(
            _field(fields, "CallingProcessCreateTime", "CallerProcessCreateTime"))
        desired_access = _to_uint(
            _field(fields, "DesiredAccess", "GrantedAccess", "AccessMask"),
            name="DesiredAccess", bits=32)
        protection = _to_uint(
            _field(fields, "ProtectionMask", "Protection"), name="ProtectionMask", bits=32)
        size = _to_uint(_field(fields, "RegionSize", "Size"), name="RegionSize", bits=64)
        address = _address_text(_first(fields, "BaseAddress", "Address"))
        caller_type = _field(fields, "CallerType").strip().lower()
        if caller_type in ("kernel", "kernelmode", "system", "1", "true", "yes"):
            kernel_caller = True
    else:
        subject = raw.get("subject") if isinstance(raw.get("subject"), dict) else {}
        obj = raw.get("object") if isinstance(raw.get("object"), dict) else {}
        api_raw = _first(raw, "api", "api_name", "name") or _first(subject, "api")
        if isinstance(api_raw, dict):
            api_raw = _first(api_raw, "name", "api")
        api_text = _clean_text(api_raw if isinstance(api_raw, str) else "", max_len=MAX_API_CHARS)
        if not api_text:
            raise ApiEventError("API event missing api name")
        api_name = _normalize_name(api_text)
        row = _lookup_api(api_name)
        if row is not None:
            canonical, operation, family = row
            api_name = canonical
        else:
            operation = _clean_text(_first(raw, "operation", "op") or _first(obj, "operation"),
                                    max_len=32).lower()
            if not operation:
                operation = "call"
            if operation not in API_OPERATIONS:
                raise ApiEventError(f"unsupported API operation {operation!r}")
        # 显式提供的 operation 在已知 API 上只允许与内置族一致；多操作族 API
# （如 CreateFile 的 pipe_open/device_open）允许显式选择其合法集合内的操作，
# 防止把其它 API 伪造成本地调用。
        explicit_op = _clean_text(
            _first(raw, "operation", "op") or _first(obj, "operation"),
            max_len=32).lower()
        if explicit_op and explicit_op in API_OPERATIONS and explicit_op != operation:
            allowed_ops = _MULTI_OPERATION_APIS.get(api_name)
            if allowed_ops is not None and explicit_op in allowed_ops:
                operation = explicit_op
            else:
                raise ApiEventError(
                    f"operation {explicit_op!r} conflicts with API {api_name} ({operation})")
        caller_pid = _to_uint(
            _first(raw, "calling_pid", "caller_pid", "pid", "process_id")
            or _first(subject, "pid"), name="pid", bits=32)
        target_pid = _to_uint(
            _first(raw, "target_pid", "target_process_id") or _first(obj, "target_pid"),
            name="target_pid", bits=32)
        caller_image = _clean_text(
            _first(raw, "process_image", "image", "process_name", "caller_image")
            or _first(subject, "image"), max_len=MAX_IMAGE_CHARS)
        target_image = _clean_text(
            _first(raw, "target_image", "target_name") or _first(obj, "target_image"),
            max_len=MAX_IMAGE_CHARS)
        target_create_time = _create_time(
            _first(raw, "target_create_time") or _first(obj, "target_create_time"))
        caller_create_time = _create_time(
            _first(raw, "create_time", "caller_create_time") or _first(subject, "create_time"))
        desired_access = _to_uint(
            _first(raw, "desired_access", "access") or _first(obj, "desired_access"),
            name="desired_access", bits=32)
        protection = _to_uint(
            _first(raw, "protection", "protection_mask") or _first(obj, "protection"),
            name="protection", bits=32)
        size = _to_uint(
            _first(raw, "size", "region_size") or _first(obj, "size"),
            name="size", bits=64)
        raw_address = _first(raw, "address", "base_address")
        if raw_address is None:
            raw_address = _first(obj, "address")
        address = _address_text(raw_address)
        kernel_caller = raw.get("kernel_caller", False) is True

    extra_source: dict[str, Any] = {}
    extra_object: dict[str, Any] = {}
    if is_etw_ti and isinstance(raw.get("fields"), dict):
        extra_source = raw["fields"]
    else:
        extra_object = raw.get("object") if isinstance(raw.get("object"), dict) else {}

    def _extra(*names: str) -> Any:
        value = _first(raw, *names)
        if value is not None:
            return value
        value = _first(extra_source, *names)
        if value is not None:
            return value
        value = _first(extra_object, *names)
        if value is not None:
            return value
        subject_map = raw.get("subject") if isinstance(raw.get("subject"), dict) else {}
        return _first(subject_map, *names)

    command_line = _clean_text(_extra("command_line", "cmdline", "command",
                                      "process_command_line"), max_len=2048)
    hook_id = _to_uint(_extra("hook_id", "id_hook"), name="hook_id", bits=32)
    thread_id = _to_uint(_extra("thread_id", "hook_thread_id", "tid"),
                         name="thread_id", bits=32)
    module = _clean_text(_extra("module", "module_path", "dll", "hook_module"),
                         max_len=MAX_IMAGE_CHARS)
    registry_path = _clean_text(_extra("registry_path", "key_path"),
                                max_len=MAX_IMAGE_CHARS)
    value_name = _clean_text(_extra("value_name"), max_len=256)
    data_raw = _extra("value_data")
    if isinstance(data_raw, int) and 0 <= data_raw <= 0xFFFFFFFF:
        data_raw = str(int(data_raw))  # DWORD 0 也是有效值，不能当成字段缺失。
    value_data = _clean_text(data_raw, max_len=1024)
    service_name = _clean_text(_extra("service_name"), max_len=256)
    service_binary = _clean_text(_extra("service_binary", "binary_path", "service_path"),
                                 max_len=1024)
    creation_flags = _to_uint(_extra("creation_flags"), name="creation_flags", bits=32)
    section_handle = _to_uint(_extra("section_handle", "section"), name="section_handle", bits=64)
    parent_pid = _to_uint(_extra("parent_pid"), name="parent_pid", bits=32)
    raw_subject = raw.get("subject") if isinstance(raw.get("subject"), dict) else {}
    caller_ppid = _to_uint(
        _first(raw, "ppid", "caller_parent_pid", "subject_parent_pid")
        or _first(extra_source, "ppid", "caller_parent_pid")
        or _first(raw_subject, "ppid", "parent_pid"),
        name="ppid", bits=32)
    privilege_mask = _to_uint(_extra("privilege_mask"), name="privilege_mask", bits=32)
    privilege_count = _to_uint(_extra("privilege_count"), name="privilege_count", bits=32)
    disable_all = _extra("disable_all") is True
    token_information_class = _to_uint(_extra("token_information_class"),
                                       name="token_information_class", bits=32)
    pipe_name = _canonical_pipe_name(_extra("pipe_name", "named_pipe", "pipe"))
    driver_service = _clean_text(_extra("driver_service"), max_len=256)
    driver_path = _clean_text(_extra("driver_path", "image_path"), max_len=1024)
    file_path = _clean_text(_extra("file_path"), max_len=1024)
    file_target = _clean_text(_extra("file_target"), max_len=1024)
    registry_target = _clean_text(_extra("registry_target"), max_len=512)
    ioctl_code = _to_uint(_extra("ioctl_code"), name="ioctl_code", bits=32)
    information_class = _to_uint(_extra("information_class"),
                                 name="information_class", bits=32)
    information_value = _to_uint(_extra("information_value"),
                                 name="information_value", bits=64)
    url = _clean_text(_extra("url"), max_len=2048)
    network_host = _clean_text(_extra("network_host"), max_len=512)
    network_port = _to_uint(_extra("network_port"), name="network_port", bits=16)
    service_action = _clean_text(_extra("service_action"), max_len=32).lower()
    service_control = _to_uint(_extra("service_control"), name="service_control", bits=32)
    user_name = _clean_text(_extra("user_name"), max_len=256)

    if caller_pid == 0 and not kernel_caller and operation != "local":
        raise ApiEventError("API event missing calling pid")
    if declared_remote is None:
        remote = bool(target_pid and caller_pid and target_pid != caller_pid)
    else:
        remote = declared_remote
    if operation == "local" or (caller_pid and target_pid and caller_pid == target_pid):
        remote = False

    protection_base = protection & _PROTECTION_BASE_MASK
    executable = bool(protection_base & _EXEC_PROTECTIONS)
    writable = bool(protection_base & _WRITE_PROTECTIONS)
    category = _FAMILY_CATEGORY.get(family, "system")

    labels = ["api-guard", f"api:{api_name}", f"op:{operation}"]
    if remote:
        labels.append("remote")
    if executable and writable:
        labels.append("rwx")
    if kernel_caller:
        labels.append("kernel-caller")

    context: dict[str, Any] = {
        "event": API_CALL_EVENT,
        "source": source,
        "category": category,
        "action": "api_blocked" if blocked else "api_call",
        "subject": {
            "pid": caller_pid,
            "image": caller_image,
            "create_time": caller_create_time,
            "kernel_caller": kernel_caller,
            "ppid": caller_ppid,
        },
        "object": {
            "target_pid": target_pid,
            "target_image": target_image,
            "target_create_time": target_create_time,
            "desired_access": desired_access,
            "remote": remote,
            "protection": protection,
            "size": size,
            "address": address,
            "blocked": blocked,
            "synchronous": synchronous,
            "command_line": command_line,
            "hook_id": hook_id,
            "thread_id": thread_id,
            "module": module,
            "registry_path": registry_path,
            "value_name": value_name,
            "value_data": value_data,
            "service_name": service_name,
            "service_binary": service_binary,
            "creation_flags": creation_flags,
            "section_handle": section_handle,
            "parent_pid": parent_pid,
            "privilege_mask": privilege_mask,
            "privilege_count": privilege_count,
            "disable_all": disable_all,
            "token_information_class": token_information_class,
            "pipe_name": pipe_name,
            "driver_service": driver_service,
            "driver_path": driver_path,
            "file_path": file_path,
            "file_target": file_target,
            "registry_target": registry_target,
            "ioctl_code": ioctl_code,
            "information_class": information_class,
            "information_value": information_value,
            "url": url,
            "network_host": network_host,
            "network_port": network_port,
            "service_action": service_action,
            "service_control": service_control,
            "user_name": user_name,
        },
        "api": {
            "name": api_name,
            "operation": operation,
            "family": family,
            "remote": remote,
            "protection": protection,
            "protection_executable": executable,
            "protection_writable": writable,
            "size": size,
            "address": address,
        },
        "labels": labels,
        "time": time_text,
    }
    return context


def _as_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _bounded_number(value: Any, name: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number) or not minimum <= number <= maximum:
        raise ValueError(f"{name} must be in [{minimum}, {maximum}]")
    return number


def _bounded_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer in [{minimum}, {maximum}]")
    return value


def _normalize_patterns(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise ValueError(f"{name} must be a string or list of strings")
    if len(items) > 128:
        raise ValueError(f"{name} has too many entries")
    result: list[str] = []
    for item in items:
        text = _clean_text(item, max_len=MAX_IMAGE_CHARS)
        if not text:
            raise ValueError(f"{name} contains an empty pattern")
        normalized = text.replace("/", "\\").lower()
        if normalized not in result:
            result.append(normalized)
    return tuple(result)


class _PythonApiBehaviorGuard:
    """有界 API 行为链检测器（monitor 仅告警，protect 可建议阻断/终止）。"""

    def __init__(self, policy: dict[str, Any] | None = None) -> None:
        self._lock = threading.RLock()
        self._seq = 0
        self._actors: OrderedDict[tuple[int, int], OrderedDict[int, deque[dict[str, Any]]]] = \
            OrderedDict()
        self._contexts: OrderedDict[int, dict[str, Any]] = OrderedDict()
        self._last_alert: OrderedDict[tuple[int, int, int, int, str], float] = OrderedDict()
        self._stats: dict[str, Any] = {}
        self._mode = "monitor"
        self._window_s = 15.0
        self._cooldown_s = 60.0
        self._auto_terminate = False
        self._allow_images: tuple[str, ...] = ()
        self._allow_pids: tuple[int, ...] = ()
        self._credential_targets: tuple[str, ...] = ("lsass.exe",)
        self._privileged_targets: tuple[str, ...] = _DEFAULT_PRIVILEGED_TARGETS
        self._browser_targets: tuple[str, ...] = _DEFAULT_BROWSER_TARGETS
        self._mass_file_threshold = _MASS_FILE_DEFAULT_THRESHOLD
        self._detectors: tuple[str, ...] = DETECTORS
        self._allow_kernel_callers = False
        self.configure(policy or {})
        self.reset()

    # --------------------------------------------------------------- policy
    def configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        if patch is None:
            patch = {}
        if not isinstance(patch, dict):
            raise ValueError("API guard policy must be an object")
        allowed = {
            "mode", "window_s", "cooldown_s", "auto_terminate", "allow_images",
            "allow_pids", "credential_targets", "privileged_targets", "detectors",
            "allow_kernel_callers", "browser_targets", "mass_file_threshold",
        }
        unknown = sorted(set(patch) - allowed)
        if unknown:
            raise ValueError(f"unknown API guard policy keys: {unknown}")
        with self._lock:
            mode = self._mode
            window_s = self._window_s
            cooldown_s = self._cooldown_s
            auto_terminate = self._auto_terminate
            allow_images = self._allow_images
            allow_pids = self._allow_pids
            credential_targets = self._credential_targets
            privileged_targets = self._privileged_targets
            browser_targets = self._browser_targets
            mass_file_threshold = self._mass_file_threshold
            detectors = self._detectors
            allow_kernel_callers = self._allow_kernel_callers
            if "mode" in patch:
                mode = str(patch["mode"]).strip().lower()
                if mode not in ("monitor", "protect"):
                    raise ValueError("mode must be monitor or protect")
            if "window_s" in patch:
                window_s = _bounded_number(patch["window_s"], "window_s", 1.0, MAX_WINDOW_SECONDS)
            if "cooldown_s" in patch:
                cooldown_s = _bounded_number(patch["cooldown_s"], "cooldown_s", 0.0,
                                             MAX_COOLDOWN_SECONDS)
            if "auto_terminate" in patch:
                auto_terminate = _as_bool(patch["auto_terminate"], "auto_terminate")
            if "allow_kernel_callers" in patch:
                allow_kernel_callers = _as_bool(patch["allow_kernel_callers"],
                                                "allow_kernel_callers")
            if "allow_images" in patch:
                allow_images = _normalize_patterns(patch["allow_images"], "allow_images")
            if "credential_targets" in patch:
                credential_targets = _normalize_patterns(patch["credential_targets"],
                                                         "credential_targets")
                if not credential_targets:
                    raise ValueError("credential_targets must not be empty")
            if "privileged_targets" in patch:
                privileged_targets = _normalize_patterns(patch["privileged_targets"],
                                                         "privileged_targets")
                if not privileged_targets:
                    raise ValueError("privileged_targets must not be empty")
            if "browser_targets" in patch:
                browser_targets = _normalize_patterns(patch["browser_targets"],
                                                      "browser_targets")
                if not browser_targets:
                    raise ValueError("browser_targets must not be empty")
            if "mass_file_threshold" in patch:
                mass_file_threshold = _bounded_int(
                    patch["mass_file_threshold"], "mass_file_threshold",
                    _MASS_FILE_MIN_THRESHOLD, _MASS_FILE_MAX_THRESHOLD)
            if "allow_pids" in patch:
                raw = patch["allow_pids"]
                if isinstance(raw, int) and not isinstance(raw, bool):
                    raw = [raw]
                if not isinstance(raw, (list, tuple)) or len(raw) > 256:
                    raise ValueError("allow_pids must be a list of <=256 PIDs")
                pids: list[int] = []
                for item in raw:
                    pid = _bounded_int(item, "allow_pids entry", 1, 0xFFFFFFFF)
                    if pid not in pids:
                        pids.append(pid)
                allow_pids = tuple(pids)
            if "detectors" in patch:
                raw = patch["detectors"]
                if isinstance(raw, str):
                    raw = [raw]
                if not isinstance(raw, (list, tuple)) or not raw:
                    raise ValueError("detectors must be a non-empty list")
                selected: list[str] = []
                for item in raw:
                    if item not in DETECTORS:
                        raise ValueError(f"unknown detector {item!r}")
                    if item not in selected:
                        selected.append(item)
                detectors = tuple(selected)
            self._mode = mode
            self._window_s = window_s
            self._cooldown_s = cooldown_s
            self._auto_terminate = auto_terminate
            self._allow_images = allow_images
            self._allow_pids = allow_pids
            self._credential_targets = credential_targets
            self._privileged_targets = privileged_targets
            self._browser_targets = browser_targets
            self._mass_file_threshold = mass_file_threshold
            self._detectors = detectors
            self._allow_kernel_callers = allow_kernel_callers
            return self.policy()

    def policy(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": self._mode,
                "window_s": self._window_s,
                "cooldown_s": self._cooldown_s,
                "auto_terminate": self._auto_terminate,
                "allow_images": list(self._allow_images),
                "allow_pids": list(self._allow_pids),
                "credential_targets": list(self._credential_targets),
                "privileged_targets": list(self._privileged_targets),
                "browser_targets": list(self._browser_targets),
                "mass_file_threshold": int(self._mass_file_threshold),
                "detectors": list(self._detectors),
                "allow_kernel_callers": self._allow_kernel_callers,
            }

    def reset(self) -> None:
        with self._lock:
            self._seq = 0
            self._actors.clear()
            self._contexts.clear()
            self._last_alert.clear()
            self._stats = {
                "events": 0, "invalid": 0, "allowlisted": 0,
                "suppressed_allowlisted": 0, "suppressed_cooldown": 0,
                "findings": 0, "detector_counts": {name: 0 for name in DETECTORS},
            }

    # ------------------------------------------------------------- main entry
    def ingest(self, raw: Any, *, now: float | None = None) -> dict[str, Any]:
        """归一化并评估一条 API 调用事件；永不抛出输入异常。"""
        try:
            context = normalize_api_call(raw)
        except ApiEventError as exc:
            with self._lock:
                self._stats["invalid"] += 1
            return {
                "ok": False,
                "error": str(exc),
                "event": None,
                "findings": [],
                "decision": {"action": "allow", "detector": "", "severity": "info",
                             "reason": str(exc), "block": False, "terminate": False,
                             "enforce": False},
                "deduplicated": False,
            }
        current = time.monotonic() if now is None else float(now)
        return self._ingest_context(context, current=current)

    def _allowlisted(self, context: dict[str, Any]) -> bool:
        subject = context["subject"]
        pid = int(subject.get("pid") or 0)
        if pid in self._allow_pids:
            return True
        if subject.get("kernel_caller") and not self._allow_kernel_callers:
            return True
        image = str(subject.get("image") or "").replace("/", "\\").lower()
        if image and any(fnmatch.fnmatchcase(image, pattern) for pattern in self._allow_images):
            return True
        return False

    def _prune_actor_locked(self, actor_key: tuple[int, int], target_key: int,
                            now: float) -> deque[dict[str, Any]]:
        actor = self._actors.get(actor_key)
        if actor is None:
            actor = OrderedDict()
            self._actors[actor_key] = actor
            while len(self._actors) > MAX_TABLE_ACTORS:
                self._actors.popitem(last=False)
        else:
            self._actors.move_to_end(actor_key)
        history = actor.get(target_key)
        if history is None:
            history = deque(maxlen=MAX_EVENTS_PER_TARGET)
            actor[target_key] = history
            while len(actor) > MAX_TARGETS_PER_ACTOR:
                actor.popitem(last=False)
        else:
            actor.move_to_end(target_key)
        cutoff = now - self._window_s
        if any(row["time"] < cutoff for row in history):
            pruned = deque((row for row in history if row["time"] >= cutoff),
                           maxlen=MAX_EVENTS_PER_TARGET)
            actor[target_key] = pruned
            history = pruned
        return history

    @staticmethod
    def _entry_from_context(context: dict[str, Any], now: float) -> dict[str, Any]:
        api = context["api"]
        obj = context["object"]
        return {
            "time": now,
            "op": str(api["operation"]),
            "api": str(api["name"]),
            "executable": bool(api["protection_executable"]),
            "writable": bool(api["protection_writable"]),
            "protection": int(api["protection"]),
            "size": int(api["size"]),
            "desired_access": int(obj.get("desired_access") or 0),
        }

    @staticmethod
    def _round1(value: float) -> float:
        return math.floor(float(value) * 10.0 + 0.5) / 10.0

    @staticmethod
    def _context_high_risk(finding: dict[str, Any]) -> bool:
        return (str(finding.get("severity") or "") in ("high", "critical")
                or float(finding.get("score") or 0.0) >= 85.0)

    def _prune_contexts_locked(self, now: float) -> None:
        expired = [pid for pid, ctx in self._contexts.items()
                   if float(ctx.get("expires_at") or 0.0) <= now]
        for pid in expired:
            self._contexts.pop(pid, None)

    def _store_context_locked(self, pid: int, ctx: dict[str, Any]) -> None:
        self._contexts.pop(pid, None)
        while len(self._contexts) >= CONTEXT_MAX_ENTRIES:
            self._contexts.popitem(last=False)
        self._contexts[pid] = ctx

    def _inherited_context_locked(self, ppid: int, caller_pid: int,
                                  caller_image: str, now: float) -> dict[str, Any] | None:
        if ppid <= 0 or ppid == caller_pid:
            return None
        parent = self._contexts.get(ppid)
        if parent is None:
            return None
        if float(parent["expires_at"]) <= now or int(parent["depth"]) >= CONTEXT_MAX_DEPTH:
            return None
        score = self._round1(float(parent["score"]) * CONTEXT_DECAY_FACTOR)
        if score < CONTEXT_MIN_SCORE:
            return None
        self._contexts.move_to_end(ppid)
        return {
            "pid": caller_pid,
            "score": score,
            "depth": int(parent["depth"]) + 1,
            "root_pid": int(parent["root_pid"]),
            "detectors": list(parent["detectors"]),
            "image": caller_image,
            "expires_at": min(float(parent["expires_at"]), now + CONTEXT_TTL_S),
        }

    def _remember_inherited_locked(self, pid: int, inherited: dict[str, Any],
                                   now: float) -> None:
        if pid <= 0:
            return
        existing = self._contexts.get(pid)
        if existing is not None and float(existing["expires_at"]) > now:
            return
        if existing is not None:
            self._contexts.pop(pid, None)
        self._store_context_locked(pid, dict(inherited))

    def _record_context_locked(self, subject: dict[str, Any],
                               findings: list[dict[str, Any]], now: float) -> None:
        own = [row for row in findings
               if row.get("detector") != "behavior_context_chain"
               and self._context_high_risk(row)]
        if not own:
            return
        pid = int(subject.get("pid") or 0)
        if pid <= 0:
            return
        names = sorted({str(row["detector"]) for row in own})[:CONTEXT_MAX_DETECTORS]
        score = self._round1(max(float(row["score"]) for row in own))
        image = str(subject.get("image") or "")
        existing = self._contexts.get(pid)
        if existing is not None and float(existing["expires_at"]) > now:
            merged = sorted(set(existing["detectors"]) | set(names))[:CONTEXT_MAX_DETECTORS]
            updated = {
                **existing,
                "detectors": merged,
                "score": max(float(existing["score"]), score),
                "image": image,
                "expires_at": now + CONTEXT_TTL_S,
            }
            self._contexts.pop(pid, None)
            self._contexts[pid] = updated
            return
        if existing is not None:
            self._contexts.pop(pid, None)
        self._store_context_locked(pid, {
            "pid": pid,
            "score": score,
            "depth": 0,
            "root_pid": pid,
            "detectors": names,
            "image": image,
            "expires_at": now + CONTEXT_TTL_S,
        })

    def _mass_file_finding(self, context: dict[str, Any],
                           history: list[dict[str, Any]]) -> tuple[str, str, str] | None:
        deletes = sum(1 for row in history if row["op"] == "file_delete")
        moves = sum(1 for row in history if row["op"] == "file_move")
        total = deletes + moves
        threshold = int(self._mass_file_threshold)
        if total <= 0 or total < threshold:
            return None
        caller = _normalize_path_text(context["subject"].get("image"))
        if caller and _is_windows_owned_path(caller):
            return None
        severity = "critical" if _is_suspicious_caller_path(caller) else "high"
        return (severity, "批量文件删除/移动",
                f"主体 {caller or '(未知映像)'} 在滑动窗口内连续发起 {total} 次文件删除/移动"
                f"（file_delete={deletes}、file_move={moves}），达到批量破坏阈值 {threshold}，"
                "疑似勒索加密或破坏性删除行为。")

    def _detect(self, ops: set[str], history: list[dict[str, Any]],
                context: dict[str, Any],
                inherited: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        target_image = str(context["object"].get("target_image") or "").replace("/", "\\")
        basename = target_image.rsplit("\\", 1)[-1].lower()
        desired_access = int(context["object"].get("desired_access") or 0)
        api_names: list[str] = []
        for row in history:
            name = str(row["api"])
            if name not in api_names:
                api_names.append(name)
        api_names = api_names[:8]
        target_pid = int(context["object"].get("target_pid") or 0)
        caller_pid = int(context["subject"].get("pid") or 0)
        findings: list[dict[str, Any]] = []

        def add(detector: str, severity: str, score: float, title: str,
                reason: str) -> None:
            findings.append({
                "detector": detector,
                "severity": severity,
                "score": score,
                "title": title,
                "reason": reason,
                "caller_pid": caller_pid,
                "target_pid": target_pid,
                "target_image": target_image,
                "operations": sorted(ops),
                "api_names": list(api_names),
            })

        enabled = set(self._detectors)
        obj = context["object"]
        memory_ops = set(ops & {"alloc", "write", "mapview"})
        if any(row["op"] == "protect" and (row["writable"] or row["executable"])
               for row in history):
            memory_ops.add("protect")
        exec_ops = ops & _EXEC_OPS
        if "remote_injection" in enabled and memory_ops and exec_ops:
            critical_memory = "write" in ops or any(
                row["op"] == "protect" and (row["writable"] or row["executable"])
                for row in history)
            severity = "critical" if critical_memory else "high"
            add("remote_injection", severity, 96.0 if severity == "critical" else 88.0,
                "跨进程内存写入并触发远程执行",
                f"同一主体在窗口内对目标进程组合调用 {sorted(memory_ops)} 与 {sorted(exec_ops)}，"
                "符合远程线程/APC/上下文注入链。")
        elif "remote_injection" in enabled \
                and (ops & {"thread_create", "apc", "set_context"}) \
                and (basename in _INJECTION_SENSITIVE_PROCESSES or "dreamav" in basename):
            # 关键进程保护：对核心系统/桌面外壳/安全进程只出现远程线程、APC 或
            # 上下文改写（即使没有观察到前置内存写入，如复用已有代码/ROP 链）也判定注入。
            add("remote_injection", "critical", 95.0, "向关键进程执行远程注入",
                f"同一主体在窗口内对关键进程 {basename} 执行远程线程/APC/上下文改写操作，"
                "未观察到前置内存写入，疑似利用已有内存或系统调用链实施注入。")
        elif "remote_injection" in enabled \
                and sum(1 for row in history if row["op"] == "apc") >= 2 \
                and _is_suspicious_caller_path(
                    _normalize_path_text(context["subject"].get("image"))):
            # 无前置内存写入的跨进程 APC 注入：复用目标已有代码（如 LoadLibrary 地址/ROP）
            # 并对多个线程重复排入 APC，来自可疑/未知路径的主体连续两次即判定。
            add("remote_injection", "high", 90.0, "跨进程 APC 队列注入",
                "来自可疑/未知路径的同一主体在窗口内多次向目标进程线程排入 APC，"
                "即使未观察到前置内存写入也符合 APC 注入链。")
        if "thread_hijack" in enabled and "set_context" in ops \
                and (ops & {"write", "suspend", "alloc", "mapview"}):
            add("thread_hijack", "critical", 94.0, "远程线程上下文劫持",
                "修改另一进程线程上下文并伴随内存写入/挂起，符合线程劫持 API 行为链。")
        if "process_hollowing" in enabled and (ops & {"suspend", "unmap"}) \
                and (ops & {"write", "mapview"}) \
                and (ops & {"set_context", "resume", "thread_create"}):
            add("process_hollowing", "critical", 95.0, "进程镂空/映像替换",
                "挂起或卸载目标映像后写入/映射内存并恢复/重设线程上下文，符合进程镂空 API 链。")
        api_name = str(context["api"].get("name") or "")
        section_handle = int(obj.get("section_handle") or 0)
        if "process_hollowing" in enabled \
                and context["api"].get("operation") == "process_create" \
                and section_handle and api_name in ("NtCreateProcess", "NtCreateProcessEx"):
            # Process Ghosting / Doppelgänging：直接以节区句柄创建进程，绕过正常映像文件加载。
            caller = _normalize_path_text(context["subject"].get("image"))
            if not (caller and _is_windows_owned_path(caller)
                    and not _is_suspicious_caller_path(caller)):
                suspicious = _is_suspicious_caller_path(caller)
                add("process_hollowing", "critical" if suspicious else "high",
                    95.0 if suspicious else 90.0,
                    "从内存节区直接创建进程（进程幽灵/替身注入）",
                    f"进程 {caller or '(未知映像)'} 通过 {api_name} 使用 SectionHandle 创建进程，"
                    "绕过正常映像文件加载流程，疑似 Process Ghosting/Doppelgänging 或节区注入。")
        if "process_hollowing" in enabled \
                and context["api"].get("operation") == "process_create" \
                and api_name == "RtlCreateProcessReflection":
            # Process Reflection 注入：克隆进程并通过 StartRoutine 在克隆体内执行代码，
            # 常被用于绕过常规远程线程/APC 注入检测；受信 Windows 组件自身快照放行。
            caller = _normalize_path_text(context["subject"].get("image"))
            if not (caller and _is_windows_owned_path(caller)
                    and not _is_suspicious_caller_path(caller)):
                suspicious = _is_suspicious_caller_path(caller)
                add("process_hollowing", "critical" if suspicious else "high",
                    95.0 if suspicious else 90.0,
                    "进程反射克隆执行代码（Process Reflection 注入）",
                    f"进程 {caller or '(未知映像)'} 通过 RtlCreateProcessReflection 克隆进程并执行反射代码，"
                    "可绕过常规远程线程/APC 注入监控，疑似进程反射注入。")
        if "credential_access" in enabled:
            credential_hit = _pattern_matches(basename, self._credential_targets) and (
                bool(ops & {"read", "write", "dump", "token"})
                or ("open_process" in ops and bool(desired_access & CREDENTIAL_ACCESS_MASK))
            )
            if credential_hit:
                add("credential_access", "critical", 97.0, "凭据进程内存/令牌访问",
                    f"主体访问受保护凭据目标 {basename}，读取/写入/转储/打开令牌或请求了进程内存权限。")
            elif context["api"]["operation"] == "dpapi_decrypt":
                caller = _normalize_path_text(context["subject"].get("image"))
                if _is_suspicious_caller_path(caller):
                    add("credential_access", "high", 88.0, "可疑进程调用 DPAPI 解密",
                        f"来自可疑/未知路径的进程 {caller or '(未知映像)'} 通过 "
                        f"{context['api']['name']} 调用 DPAPI 解密受保护数据，可能尝试窃取保存的凭据。")
        if "exec_memory" in enabled:
            exec_memory = False
            for row in history:
                if row["op"] in ("alloc", "protect", "mapview") and row["executable"] \
                        and (row["writable"] or "write" in ops) \
                        and (exec_ops or "write" in ops):
                    exec_memory = True
                    break
            if exec_memory:
                add("exec_memory", "high", 86.0, "跨进程可执行内存写入",
                    "目标进程被分配/改为可执行（含可写）内存并伴随写入或远程执行准备。")
        if "token_abuse" in enabled \
                and _pattern_matches(basename, self._privileged_targets) \
                and "token" in ops and "token_use" in ops:
            add("token_abuse", "critical", 95.0, "敏感进程令牌窃取/冒用",
                f"主体访问敏感目标 {basename} 的令牌并尝试冒用或以令牌启动进程，"
                "符合令牌窃取 API 链。")
        if "token_privilege_abuse" in enabled \
                and _pattern_matches(basename, self._privileged_targets):
            api_name = str(context["api"].get("name") or "")
            if api_name in ("AdjustTokenPrivileges", "NtAdjustPrivilegesToken"):
                privilege_mask = int(obj.get("privilege_mask") or 0)
                if not bool(obj.get("disable_all")) \
                        and privilege_mask & _TOKEN_HIGH_RISK_PRIVILEGE_MASK:
                    add("token_privilege_abuse", "critical", 96.0,
                        "敏感进程令牌特权修改",
                        f"主体修改敏感目标 {basename} 的令牌特权并启用高风险权限"
                        f"（privilege_mask=0x{privilege_mask:X}），可能用于凭据窃取或权限提升。")
            elif api_name in ("SetTokenInformation", "NtSetInformationToken"):
                info_class = int(obj.get("token_information_class") or 0)
                if info_class in _DANGEROUS_TOKEN_INFO_CLASSES:
                    add("token_privilege_abuse", "critical", 96.0,
                        "敏感进程令牌安全信息篡改",
                        f"主体修改敏感目标 {basename} 的令牌安全信息"
                        f"（class={info_class}），可能用于提升权限或伪造身份。")
        if "global_hook" in enabled and context["api"]["operation"] == "hook":
            hook_id = int(obj.get("hook_id") or 0)
            thread_id = int(obj.get("thread_id") or 0)
            module = str(obj.get("module") or "").strip().replace("/", "\\").lower()
            module_has_path = bool(module) and (
                any(part in module for part in _SUSPICIOUS_HOOK_PATH_PARTS)
                or "\\..\\" in module or module.startswith(".\\") or module.startswith("..\\")
            )
            suspicious_module = (
                not module
                or module_has_path
                or not (module.startswith("\\\\") or (
                    len(module) >= 3 and module[0].isalpha()
                    and module[1:3] == ":\\"))
            )
            if thread_id == 0 and hook_id in _HIGH_RISK_HOOK_IDS and suspicious_module:
                add("global_hook", "high", 90.0, "全局高风险钩子安装",
                    f"主体安装全局高风险钩子（hook_id={hook_id}），模块位于可疑路径或为空，"
                    "可能用于键盘记录/消息劫持或 DLL 注入。")
            elif thread_id == 0 and module_has_path:
                # 低风险 hook id 也不能从用户可写/回收站/相对路径加载全局钩子 DLL。
                add("global_hook", "high", 88.0, "全局钩子从可疑路径加载模块",
                    f"主体安装全局钩子（hook_id={hook_id}）并从可疑路径加载模块 {module}，"
                    "可能用于 DLL 注入或消息劫持。")
        if "shadow_copy_abuse" in enabled \
                and context["api"]["operation"] == "process_create" \
                and _destructive_shadow_command(str(obj.get("command_line") or "")):
            add("shadow_copy_abuse", "critical", 96.0, "卷影副本/恢复环境破坏命令",
                "主体通过进程创建 API 执行破坏性卷影副本/恢复环境命令："
                f"{obj.get('command_line') or ''}")
        if "persistence_abuse" in enabled:
            persistence = _persistence_finding(context)
            if persistence is not None:
                severity, title, reason = persistence
                add("persistence_abuse", severity, 92.0 if severity == "critical" else 84.0,
                    title, reason)
        if "defense_tamper" in enabled:
            tamper = _defense_tamper_finding(context)
            if tamper is not None:
                severity, title, reason = tamper
                add("defense_tamper", severity, 98.0 if severity == "critical" else 88.0,
                    title, reason)
        if "uac_bypass" in enabled:
            bypass = _uac_bypass_finding(context)
            if bypass is not None:
                severity, title, reason = bypass
                add("uac_bypass", severity, 96.0 if severity == "critical" else 86.0,
                    title, reason)
        if "scheduled_task_abuse" in enabled:
            task = _scheduled_task_finding(context)
            if task is not None:
                severity, title, reason = task
                add("scheduled_task_abuse", severity,
                    94.0 if severity == "critical" else 84.0, title, reason)
        if "com_hijack" in enabled:
            com = _com_hijack_finding(context)
            if com is not None:
                severity, title, reason = com
                add("com_hijack", severity, 92.0 if severity == "critical" else 84.0,
                    title, reason)
        if "named_pipe_abuse" in enabled:
            pipe = _pipe_abuse_finding(context)
            if pipe is not None:
                severity, title, reason = pipe
                add("named_pipe_abuse", severity, 96.0 if severity == "critical" else 88.0,
                    title, reason)
        if "process_termination_abuse" in enabled:
            termination = _process_termination_finding(context)
            if termination is not None:
                severity, title, reason = termination
                add("process_termination_abuse", severity, 96.0, title, reason)
        if "driver_load_abuse" in enabled:
            driver = _driver_load_finding(context)
            if driver is not None:
                severity, title, reason = driver
                add("driver_load_abuse", severity, 96.0, title, reason)
        if "file_tamper_abuse" in enabled:
            tamper = _file_tamper_finding(context)
            if tamper is not None:
                severity, title, reason = tamper
                add("file_tamper_abuse", severity,
                    97.0 if severity == "critical" else 88.0, title, reason)
        if "dll_side_load_abuse" in enabled:
            sideload = _dll_side_load_finding(context)
            if sideload is not None:
                severity, title, reason = sideload
                add("dll_side_load_abuse", severity,
                    95.0 if severity == "critical" else 86.0, title, reason)
        if "evasion_abuse" in enabled:
            evasion = _evasion_abuse_finding(context)
            if evasion is not None:
                severity, title, reason = evasion
                add("evasion_abuse", severity,
                    92.0 if severity == "high" else 78.0, title, reason)
        if "network_download_abuse" in enabled:
            network = _network_abuse_finding(context)
            if network is not None:
                severity, title, reason = network
                add("network_download_abuse", severity,
                    95.0 if severity == "critical" else 86.0, title, reason)
        if "lateral_execution_abuse" in enabled:
            lateral = _lateral_command_finding(context)
            if lateral is not None:
                severity, title, reason = lateral
                add("lateral_execution_abuse", severity,
                    93.0 if severity == "critical" else 86.0, title, reason)
        if "process_masquerade_abuse" in enabled:
            masquerade = _process_masquerade_finding(context)
            if masquerade is not None:
                severity, title, reason = masquerade
                add("process_masquerade_abuse", severity,
                    93.0 if severity == "critical" else 85.0, title, reason)
        if "registry_secret_abuse" in enabled:
            secret = _registry_secret_finding(context)
            if secret is not None:
                severity, title, reason = secret
                add("registry_secret_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "mass_file_abuse" in enabled:
            mass = self._mass_file_finding(context, history)
            if mass is not None:
                severity, title, reason = mass
                add("mass_file_abuse", severity,
                    94.0 if severity == "critical" else 88.0, title, reason)
        if "browser_secret_abuse" in enabled:
            browser = _browser_secret_finding(context, self._browser_targets)
            if browser is not None:
                severity, title, reason = browser
                add("browser_secret_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "account_manipulation_abuse" in enabled:
            account = _account_command_finding(context)
            if account is not None:
                severity, title, reason = account
                add("account_manipulation_abuse", severity,
                    92.0 if severity == "critical" else 85.0, title, reason)
        if "firewall_tamper_abuse" in enabled:
            firewall = _firewall_tamper_finding(context)
            if firewall is not None:
                severity, title, reason = firewall
                add("firewall_tamper_abuse", severity, 93.0, title, reason)
        if "office_spawn_abuse" in enabled:
            office = _office_spawn_finding(context)
            if office is not None:
                severity, title, reason = office
                add("office_spawn_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "wmi_abuse" in enabled:
            wmi = _wmi_abuse_finding(context)
            if wmi is not None:
                severity, title, reason = wmi
                add("wmi_abuse", severity,
                    93.0 if severity == "critical" else 85.0, title, reason)
        if "browser_policy_abuse" in enabled:
            policy_hit = _browser_policy_finding(context)
            if policy_hit is not None:
                severity, title, reason = policy_hit
                add("browser_policy_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "network_config_abuse" in enabled:
            network_cfg = _network_config_finding(context)
            if network_cfg is not None:
                severity, title, reason = network_cfg
                add("network_config_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "lsa_query_abuse" in enabled:
            lsa = _lsa_query_finding(context)
            if lsa is not None:
                severity, title, reason = lsa
                add("lsa_query_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "log_tamper_abuse" in enabled:
            log_hit = _log_tamper_finding(context)
            if log_hit is not None:
                severity, title, reason = log_hit
                add("log_tamper_abuse", severity,
                    93.0 if severity == "critical" else 85.0, title, reason)
        if "amsi_evasion_abuse" in enabled:
            amsi_hit = _amsi_evasion_finding(context)
            if amsi_hit is not None:
                severity, title, reason = amsi_hit
                add("amsi_evasion_abuse", severity,
                    93.0 if severity == "critical" else 85.0, title, reason)
        if "credential_store_abuse" in enabled:
            cred_store = _credential_store_finding(context)
            if cred_store is not None:
                severity, title, reason = cred_store
                add("credential_store_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "debug_attach_abuse" in enabled:
            debug_attach = _debug_attach_finding(context, self._browser_targets)
            if debug_attach is not None:
                severity, title, reason = debug_attach
                add("debug_attach_abuse", severity,
                    95.0 if (severity == "critical" and title == "敏感进程调试附加")
                    else (94.0 if severity == "critical" else 86.0), title, reason)
        if "file_assoc_hijack_abuse" in enabled:
            assoc = _file_assoc_hijack_finding(context)
            if assoc is not None:
                severity, title, reason = assoc
                add("file_assoc_hijack_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "office_macro_abuse" in enabled:
            macro = _office_macro_finding(context)
            if macro is not None:
                severity, title, reason = macro
                add("office_macro_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "lolbin_command_abuse" in enabled:
            lolbin = _lolbin_command_finding(context)
            if lolbin is not None:
                severity, title, reason = lolbin
                add("lolbin_command_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "root_cert_install_abuse" in enabled:
            root_cert = _root_cert_install_finding(context)
            if root_cert is not None:
                severity, title, reason = root_cert
                add("root_cert_install_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "shell_folder_abuse" in enabled:
            shell_folder = _shell_folder_abuse_finding(context)
            if shell_folder is not None:
                severity, title, reason = shell_folder
                add("shell_folder_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "native_messaging_abuse" in enabled:
            native_msg = _native_messaging_abuse_finding(context)
            if native_msg is not None:
                severity, title, reason = native_msg
                add("native_messaging_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "print_provider_abuse" in enabled:
            print_provider = _print_provider_abuse_finding(context)
            if print_provider is not None:
                severity, title, reason = print_provider
                add("print_provider_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "lsa_package_abuse" in enabled:
            lsa_package = _lsa_package_abuse_finding(context)
            if lsa_package is not None:
                severity, title, reason = lsa_package
                add("lsa_package_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "office_addin_abuse" in enabled:
            addin = _office_addin_abuse_finding(context)
            if addin is not None:
                severity, title, reason = addin
                add("office_addin_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "winlogon_extension_abuse" in enabled:
            winlogon_ext = _winlogon_extension_abuse_finding(context)
            if winlogon_ext is not None:
                severity, title, reason = winlogon_ext
                add("winlogon_extension_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "credential_dump_command_abuse" in enabled:
            dump_cmd = _credential_dump_command_finding(context)
            if dump_cmd is not None:
                severity, title, reason = dump_cmd
                add("credential_dump_command_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "security_service_command_abuse" in enabled:
            svc_cmd = _security_service_command_finding(context)
            if svc_cmd is not None:
                severity, title, reason = svc_cmd
                add("security_service_command_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "remote_access_enable_abuse" in enabled:
            remote_access = _remote_access_enable_finding(context)
            if remote_access is not None:
                severity, title, reason = remote_access
                add("remote_access_enable_abuse", severity,
                    93.0 if severity == "critical" else 85.0, title, reason)
        if "browser_data_theft_abuse" in enabled:
            browser_data = _browser_data_theft_finding(context)
            if browser_data is not None:
                severity, title, reason = browser_data
                add("browser_data_theft_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "webserver_shell_spawn_abuse" in enabled:
            web_spawn = _webserver_shell_spawn_finding(context)
            if web_spawn is not None:
                severity, title, reason = web_spawn
                add("webserver_shell_spawn_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "installer_lolbin_abuse" in enabled:
            installer = _installer_lolbin_finding(context)
            if installer is not None:
                severity, title, reason = installer
                add("installer_lolbin_abuse", severity,
                    93.0 if severity == "critical" else 85.0, title, reason)
        if "netsh_helper_abuse" in enabled:
            netsh_helper = _netsh_helper_abuse_finding(context)
            if netsh_helper is not None:
                severity, title, reason = netsh_helper
                add("netsh_helper_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "safeboot_tamper_abuse" in enabled:
            safeboot = _safeboot_tamper_finding(context)
            if safeboot is not None:
                severity, title, reason = safeboot
                add("safeboot_tamper_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "wdigest_credential_abuse" in enabled:
            wdigest = _wdigest_credential_abuse_finding(context)
            if wdigest is not None:
                severity, title, reason = wdigest
                add("wdigest_credential_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "security_restriction_abuse" in enabled:
            restriction = _security_restriction_abuse_finding(context)
            if restriction is not None:
                severity, title, reason = restriction
                add("security_restriction_abuse", severity,
                    93.0 if severity == "critical" else 85.0, title, reason)
        if "appcert_dll_abuse" in enabled:
            appcert = _appcert_dll_abuse_finding(context)
            if appcert is not None:
                severity, title, reason = appcert
                add("appcert_dll_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "shell_extension_abuse" in enabled:
            shell_ext = _shell_extension_abuse_finding(context)
            if shell_ext is not None:
                severity, title, reason = shell_ext
                add("shell_extension_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "ime_hijack_abuse" in enabled:
            ime = _ime_hijack_abuse_finding(context)
            if ime is not None:
                severity, title, reason = ime
                add("ime_hijack_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "wsh_policy_abuse" in enabled:
            wsh = _wsh_policy_abuse_finding(context)
            if wsh is not None:
                severity, title, reason = wsh
                add("wsh_policy_abuse", severity,
                    93.0 if severity == "critical" else 85.0, title, reason)
        if "startup_folder_abuse" in enabled:
            startup = _startup_folder_abuse_finding(context)
            if startup is not None:
                severity, title, reason = startup
                add("startup_folder_abuse", severity,
                    94.0 if severity == "critical" else 86.0, title, reason)
        if "clipboard_access_abuse" in enabled:
            clipboard = _clipboard_access_abuse_finding(context)
            if clipboard is not None:
                severity, title, reason = clipboard
                add("clipboard_access_abuse", severity,
                    93.0 if severity == "critical" else 85.0, title, reason)
        if "behavior_context_chain" in enabled and inherited is not None:
            own = [row for row in findings
                   if row["detector"] != "behavior_context_chain"
                   and self._context_high_risk(row)]
            if own:
                top = max(own, key=lambda row: (
                    _SEVERITY_ORDER.get(str(row["severity"]), 0),
                    float(row["score"]), str(row["detector"])))
                inherited_score = float(inherited["score"])
                severity = "critical" if inherited_score >= 60.0 else "high"
                score = min(99.0, self._round1(max(float(top["score"]),
                                                   inherited_score + 18.0)))
                detectors_text = "、".join(str(item) for item in inherited["detectors"])
                image_text = str(context["subject"].get("image") or "") or "未知镜像"
                ppid = int(context["subject"].get("ppid") or 0)
                reason = (
                    f"子进程 PID {caller_pid}（{image_text}，PPID {ppid}）继承了祖先 PID "
                    f"{int(inherited['root_pid'])} 的高风险行为上下文（{detectors_text}；"
                    f"衰减后 {inherited_score:.1f} 分，继承深度 {int(inherited['depth'])}），"
                    f"并在本次调用中触发 {top['detector']}"
                    f"（{top['severity']}/{float(top['score']):.1f}），构成二次执行链。")
                add("behavior_context_chain", severity, score,
                    "子进程继承高风险行为上下文", reason)
        return findings

    def _ingest_context(self, context: dict[str, Any], *, current: float) -> dict[str, Any]:
        with self._lock:
            self._stats["events"] += 1
            self._seq += 1
            decision_allow = {
                "action": "allow", "detector": "", "severity": "info", "reason": "",
                "block": False, "terminate": False, "enforce": False, "matched": False,
            }
            operation = context["api"]["operation"]
            if operation == "local" or (
                    not context["object"].get("remote")
                    and operation not in ("hook", "process_create", "registry_set",
                                          "service", "token_use", "pipe_open",
                                          "pipe_create", "registry_delete", "registry_query",
                                          "driver_load",
                                          "file_delete", "file_move", "file_write",
                                          "clipboard_read", "device_open",
                                          "device_control", "device_write",
                                          "network_download",
                                          "network_connect", "module_load",
                                          "defense_evasion", "driver_unload",
                                          "dpapi_decrypt", "section", "lsa_query",
                                          "credential_query", "debug_attach", "firmware_set")):
                return self._result(context, [], decision_allow, current, deduplicated=False,
                                    sequence=[])
            if self._allowlisted(context):
                self._stats["allowlisted"] += 1
                self._stats["suppressed_allowlisted"] += 1
                return self._result(context, [], decision_allow, current, deduplicated=False,
                                    sequence=[])
            subject = context["subject"]
            actor_key = (int(subject.get("pid") or 0),
                         int(subject.get("create_time") or 0))
            target_pid = int(context["object"].get("target_pid") or 0)
            target_create_time = int(context["object"].get("target_create_time") or 0)
            self._prune_contexts_locked(current)
            inherited = self._inherited_context_locked(
                int(subject.get("ppid") or 0), actor_key[0],
                str(subject.get("image") or ""), current)
            if inherited is not None:
                self._remember_inherited_locked(actor_key[0], inherited, current)
            history = self._prune_actor_locked(actor_key, target_pid, current)
            entry = self._entry_from_context(context, current)
            history.append(entry)
            recent = list(history)
            ops = {row["op"] for row in recent}
            findings = self._detect(ops, recent, context, inherited)
            self._record_context_locked(subject, findings, current)

            emitted: list[dict[str, Any]] = []
            suppressed = 0
            for finding in findings:
                key = (actor_key[0], actor_key[1], target_pid, target_create_time,
                       finding["detector"])
                last = self._last_alert.get(key)
                if last is not None and self._cooldown_s > 0 \
                        and current - last < self._cooldown_s:
                    suppressed += 1
                    continue
                self._last_alert[key] = current
                while len(self._last_alert) > MAX_TABLE_ACTORS * 4:
                    self._last_alert.popitem(last=False)
                emitted.append(finding)
                self._stats["findings"] += 1
                self._stats["detector_counts"][finding["detector"]] = \
                    self._stats["detector_counts"].get(finding["detector"], 0) + 1
            if suppressed:
                self._stats["suppressed_cooldown"] += suppressed

            if not findings:
                decision = decision_allow
            else:
                top = max(findings, key=lambda row: (
                    _SEVERITY_ORDER.get(row["severity"], 0), float(row["score"])))
                synchronous = bool(context["object"].get("synchronous"))
                if self._mode == "protect":
                    if synchronous:
                        action = "block"
                    elif self._auto_terminate and top["severity"] == "critical":
                        action = "terminate"
                    else:
                        action = "alert"
                else:
                    action = "alert"
                decision = {
                    "action": action,
                    "detector": top["detector"],
                    "severity": top["severity"],
                    "reason": top["reason"],
                    "block": action == "block",
                    "terminate": action == "terminate",
                    "enforce": self._mode == "protect",
                    "matched": True,
                }
            return self._result(context, emitted, decision, current,
                                deduplicated=bool(findings and not emitted),
                                sequence=sorted(ops))

    def _result(self, context: dict[str, Any], findings: list[dict[str, Any]],
                decision: dict[str, Any], current: float, *, deduplicated: bool,
                sequence: list[str]) -> dict[str, Any]:
        return {
            "ok": True,
            "error": "",
            "event": context,
            "findings": findings,
            "decision": decision,
            "deduplicated": deduplicated,
            "sequence": sequence,
            "sequence_id": self._seq,
        }

    # --------------------------------------------------------------- events
    def event_for(self, assessment: dict[str, Any],
                  finding: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """把评估结果转成 ``dreamav.event.v1`` 审计事件（可选）。"""
        return _event_for(assessment, finding)

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": self._mode,
                "window_s": self._window_s,
                "cooldown_s": self._cooldown_s,
                "auto_terminate": self._auto_terminate,
                "detectors": list(self._detectors),
                "allow_images": list(self._allow_images),
                "allow_pids": list(self._allow_pids),
                "credential_targets": list(self._credential_targets),
                "privileged_targets": list(self._privileged_targets),
                "browser_targets": list(self._browser_targets),
                "mass_file_threshold": int(self._mass_file_threshold),
                "allow_kernel_callers": self._allow_kernel_callers,
                "active_actors": len(self._actors),
                "schema": API_CALL_SCHEMA,
                "stats": {
                    **self._stats,
                    "detector_counts": dict(self._stats.get("detector_counts") or {}),
                },
            }


def _event_for(assessment: dict[str, Any],
               finding: dict[str, Any] | None = None) -> dict[str, Any] | None:
    context = assessment.get("event")
    if not isinstance(context, dict):
        return None
    row = finding
    if row is None:
        rows = assessment.get("findings") or []
        if not rows:
            return None
        row = rows[0]
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    obj = dict(context.get("object") or {})
    api = context.get("api") or {}
    obj.update({
        "api": str(api.get("name") or ""),
        "api_operation": str(api.get("operation") or ""),
        "detector": str(row.get("detector") or ""),
        "reason": str(row.get("reason") or ""),
    })
    labels = [str(item) for item in (context.get("labels") or [])
              if isinstance(item, str)][:20]
    labels.extend([f"detector:{row.get('detector', '')}", "dreamav-api-guard"])
    subject = dict(context.get("subject") or {})
    subject["pid"] = int(subject.get("pid") or 0)
    return {
        "schema": "dreamav.event.v1",
        "event_id": f"api-guard:{int(subject.get('pid') or 0)}:"
                    f"{int(assessment.get('sequence_id') or 0)}:"
                    f"{row.get('detector', '')}",
        "ts": ts,
        "source": "dreamav-api-guard",
        "event": API_CALL_EVENT,
        "category": str(context.get("category") or "memory"),
        "action": str(context.get("action") or API_CALL_EVENT),
        "severity": str(row.get("severity") or "high"),
        "verdict": "malicious" if row.get("severity") in ("high", "critical")
                   else "suspicious",
        "subject": subject,
        "object": obj,
        "labels": labels[:32],
    }


_POLICY_KEYS = (
    "mode", "window_s", "cooldown_s", "auto_terminate", "allow_images",
    "allow_pids", "credential_targets", "privileged_targets", "browser_targets",
    "mass_file_threshold", "detectors", "allow_kernel_callers",
)


def _policy_from_status(status: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in _POLICY_KEYS:
        value = status.get(key)
        if key in ("allow_images", "allow_pids", "credential_targets",
                   "privileged_targets", "browser_targets", "detectors"):
            result[key] = list(value or [])
        else:
            result[key] = value
    return result


def _rust_core_module() -> Any:
    try:
        from . import rust_core
        return rust_core
    except Exception:  # noqa: BLE001
        return None


def _destroy_rust_handle(handle: int) -> None:
    try:
        core = _rust_core_module()
        if core is not None and core.available():
            core.call("apiguard.destroy", handle=int(handle))
    except Exception:  # noqa: BLE001 - finalizer must never raise
        pass


class ApiBehaviorGuard:
    """API 行为链检测门面：优先使用 Rust 核心，缺失时回退纯 Python。

    ``backend="auto"`` 在 ``dreamav_core`` 提供 ``apiguard`` 能力时使用进程内
    Rust 引擎（零额外进程/零 Python 热路径开销），否则回退 Python。可用
    ``backend="python"`` / ``"rust"`` 显式选择；``backend`` 属性给出实际后端。
    """

    def __init__(self, policy: dict[str, Any] | None = None, *,
                 backend: str = "auto") -> None:
        if backend not in ("auto", "rust", "python"):
            raise ValueError("backend must be auto, rust or python")
        if backend == "auto":
            env_backend = os.environ.get("DREAMAV_API_GUARD_BACKEND", "").strip().lower()
            if env_backend in ("rust", "python"):
                backend = env_backend
        self._backend = "python"
        self._python: _PythonApiBehaviorGuard | None = None
        self._rust_core: Any = None
        self._rust_handle = 0
        self._finalizer: Any = None
        if backend in ("auto", "rust"):
            core = _rust_core_module()
            supported = False
            if core is not None:
                try:
                    supported = bool((core.info().get("apiguard") or {}).get(
                        "backend") == "rust")
                except Exception:  # noqa: BLE001
                    supported = False
            if supported:
                try:
                    status = core.call("apiguard.create",
                                       policy=policy if policy is not None else {})
                    handle = int(status.get("handle") or 0)
                    if handle <= 0:
                        raise core.RustCoreError("Rust API guard did not return a handle")
                except Exception as exc:  # noqa: BLE001
                    if backend == "rust":
                        raise ValueError(str(exc)) from None
                    # An old/incompatible Rust library falls back to Python.
                    if isinstance(exc, core.RustCoreError) and "unknown" not in str(exc).lower():
                        raise ValueError(str(exc)) from None
                else:
                    self._rust_core = core
                    self._rust_handle = handle
                    self._backend = "rust"
                    import weakref
                    self._finalizer = weakref.finalize(self, _destroy_rust_handle, handle)
                    return
            if backend == "rust":
                raise RuntimeError("Rust API guard backend is unavailable")
        self._python = _PythonApiBehaviorGuard(policy)

    @property
    def backend(self) -> str:
        return self._backend

    def _rust_call(self, op: str, **fields: Any) -> Any:
        if self._backend != "rust" or self._rust_core is None:
            raise RuntimeError("Rust API guard backend is not active")
        return self._rust_core.call(op, handle=self._rust_handle, **fields)

    def _fallback_python(self) -> _PythonApiBehaviorGuard:
        if self._python is None:
            try:
                policy = self.policy()
            except Exception:  # noqa: BLE001
                policy = {}
            self._python = _PythonApiBehaviorGuard(policy)
        return self._python

    def configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        if patch is None:
            patch = {}
        if self._backend == "python":
            assert self._python is not None
            return self._python.configure(patch)
        try:
            status = self._rust_call("apiguard.configure", patch=patch)
        except Exception as exc:  # noqa: BLE001
            raise ValueError(str(exc)) from None
        return _policy_from_status(status)

    def policy(self) -> dict[str, Any]:
        if self._backend == "python":
            assert self._python is not None
            return self._python.policy()
        return _policy_from_status(self._rust_call("apiguard.status"))

    def reset(self) -> None:
        if self._backend == "python":
            assert self._python is not None
            self._python.reset()
            return
        self._rust_call("apiguard.reset")

    def ingest(self, raw: Any, *, now: float | None = None) -> dict[str, Any]:
        if self._backend == "python":
            assert self._python is not None
            return self._python.ingest(raw, now=now)
        current = time.monotonic() if now is None else float(now)
        try:
            direct_ingest = getattr(self._rust_core, "apiguard_ingest", None)
            if callable(direct_ingest):
                return direct_ingest(self._rust_handle, raw, now=current)
            return self._rust_call("apiguard.ingest", event=raw, now=current)
        except Exception:  # noqa: BLE001 - never leak backend failures into callers
            return self._fallback_python().ingest(raw, now=current)

    def ingest_with_rules(self, raw: Any, *, now: float | None = None,
                          limit: int = 4) -> dict[str, Any] | None:
        """一次 Rust C ABI 调用完成事件摄入 + 内置规则评估（规则包已加载时）。

        返回 ``{assessment, rules_ready, rule_evaluated, rule_matches}``；
        非 Rust 后端、旧版核心或调用失败时返回 ``None``，调用方应回退到
        :meth:`ingest` 与原有规则评估路径。
        """
        if self._backend != "rust" or self._rust_core is None:
            return None
        direct = getattr(self._rust_core, "apiguard_ingest_rules", None)
        if not callable(direct):
            return None
        current = time.monotonic() if now is None else float(now)
        try:
            result = direct(self._rust_handle, raw, now=current, limit=int(limit))
        except Exception:  # noqa: BLE001 - 回退标准 ingest 路径
            return None
        return result if isinstance(result, dict) else None

    def event_for(self, assessment: dict[str, Any],
                  finding: dict[str, Any] | None = None) -> dict[str, Any] | None:
        if self._backend == "python":
            return _event_for(assessment, finding)
        try:
            direct_event_for = getattr(self._rust_core, "apiguard_event_for", None)
            if callable(direct_event_for):
                return direct_event_for(assessment, finding)
            return self._rust_call("apiguard.event_for", assessment=assessment,
                                   finding=finding)
        except Exception:  # noqa: BLE001 - audit event generation never breaks callers
            return _event_for(assessment, finding)

    def status(self) -> dict[str, Any]:
        if self._backend == "python":
            assert self._python is not None
            status = dict(self._python.status())
        else:
            status = dict(self._rust_call("apiguard.status"))
            status.pop("handle", None)
        status["backend"] = self._backend
        return status

    def close(self) -> None:
        if self._finalizer is not None:
            self._finalizer.detach()
            _destroy_rust_handle(self._rust_handle)
        self._rust_handle = 0
        self._rust_core = None

    def __enter__(self) -> "ApiBehaviorGuard":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()


__all__ = [
    "API_ALIASES",
    "API_CALL_EVENT",
    "API_CALL_SCHEMA",
    "API_OPERATIONS",
    "ApiBehaviorGuard",
    "ApiEventError",
    "CREDENTIAL_ACCESS_MASK",
    "DETECTORS",
    "PROVIDER_THREAT_INTEL",
    "SUPPORTED_API_NAMES",
    "normalize_api_call",
]
