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
    "process_terminate", "registry_delete", "driver_load",
    "file_delete", "file_move", "device_open", "device_control",
    "network_download", "network_connect", "module_load", "defense_evasion",
    "driver_unload", "dpapi_decrypt",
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
)
# 一个 API 可按事件显式选择多种操作族（例如 CreateFile 的管道/原始磁盘）。
_MULTI_OPERATION_APIS: dict[str, frozenset[str]] = {
    "CreateFileA": frozenset({"pipe_open", "device_open"}),
    "CreateFileW": frozenset({"pipe_open", "device_open"}),
    "NtCreateFile": frozenset({"pipe_open", "device_open"}),
    "NtOpenFile": frozenset({"pipe_open", "device_open"}),
    "SetFileInformationByHandle": frozenset({"file_delete", "file_move"}),
    "NtSetInformationFile": frozenset({"file_delete", "file_move"}),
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
)
_SECURITY_SERVICES = frozenset({
    "windefend", "wdnissvc", "wdfilter", "wdnisdrv", "securityhealthservice",
    "sense", "wscsvc", "mpssvc", "msmpeng", "mssense",
})
_SECURITY_PROCESSES = ("msmpeng.exe", "securityhealthservice.exe", "senseir.exe",
                       "nissrv.exe", "mpcmdrun.exe")
_CRITICAL_SYSTEM_PROCESSES = ("lsass.exe", "winlogon.exe", "wininit.exe",
                              "services.exe", "csrss.exe", "smss.exe")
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
_RAW_DEVICE_PREFIXES = ("\\\\.\\physicaldrive", "\\\\.\\harddisk", "\\\\.\\volume")
_CRITICAL_FILE_PARTS = (
    "\\windows\\system32\\config\\", "\\windows\\system32\\drivers\\",
    "\\windows\\defender\\", "\\programdata\\microsoft\\windows defender\\",
    "\\program files\\windows defender\\", "\\boot\\", "\\efi\\microsoft\\boot\\",
    "\\recovery\\", "\\system volume information\\",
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
    0x00070004, 0x00070048, 0x00070054, 0x0007C018, 0x0007C02C, 0x0007C058, 0x0007C080,
})
_SECURITY_DRIVER_SERVICES = frozenset({
    "wdnissvc", "wdfilter", "wdnisdrv", "mpsdrv", "mssecflt", "wdf01000",
    "tcpip", "ndis", "afd", "netio", "wfplwfs", "fileinfo", "fltmgr",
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
    "disablebehaviormonitoring", "disableioavprotection",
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
    "ntqueueapcthread": ("NtQueueApcThread", "apc", "thread"),
    "zwqueueapcthread": ("NtQueueApcThread", "apc", "thread"),
    "ntqueueapcthreadex": ("NtQueueApcThreadEx", "apc", "thread"),
    "setthreadcontext": ("SetThreadContext", "set_context", "thread"),
    "wow64setthreadcontext": ("Wow64SetThreadContext", "set_context", "thread"),
    "ntsetcontextthread": ("NtSetContextThread", "set_context", "thread"),
    "zwsetcontextthread": ("NtSetContextThread", "set_context", "thread"),
    "mapviewoffile": ("MapViewOfFile", "mapview", "memory"),
    "ntmapviewofsection": ("NtMapViewOfSection", "mapview", "memory"),
    "zwmapviewofsection": ("NtMapViewOfSection", "mapview", "memory"),
    "unmapviewoffile": ("UnmapViewOfFile", "unmap", "memory"),
    "ntunmapviewofsection": ("NtUnmapViewOfSection", "unmap", "memory"),
    "zwunmapviewofsection": ("NtUnmapViewOfSection", "unmap", "memory"),
    "openprocess": ("OpenProcess", "open_process", "process"),
    "ntopenprocess": ("NtOpenProcess", "open_process", "process"),
    "zwopenprocess": ("NtOpenProcess", "open_process", "process"),
    "suspendthread": ("SuspendThread", "suspend", "thread"),
    "ntsuspendthread": ("NtSuspendThread", "suspend", "thread"),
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
    "openscmanagera": ("OpenSCManagerA", "service", "service"),
    "openscmanagerw": ("OpenSCManagerW", "service", "service"),
    "createfilea": ("CreateFileA", "pipe_open", "pipe"),
    "createfilew": ("CreateFileW", "pipe_open", "pipe"),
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
    "cryptunprotectdata": ("CryptUnprotectData", "dpapi_decrypt", "credential"),
    "ntsetinformationthread": ("NtSetInformationThread", "defense_evasion", "other"),
    "zwnsetinformationthread": ("NtSetInformationThread", "defense_evasion", "other"),
    "ntsetinformationprocess": ("NtSetInformationProcess", "defense_evasion", "other"),
    "zwnsetinformationprocess": ("NtSetInformationProcess", "defense_evasion", "other"),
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
    lower = " ".join(str(command_line or "").lower().strip().split())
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
    if has_contains("sc") and (has_token("stop") or has_token("delete")
                               or has_token("config") or has_token("failure")) and security_hit:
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
    if (has_contains("powershell") or has_contains("pwsh")) and (
            "set-mppreference" in lower or "add-mppreference" in lower) and any(
                marker in lower for marker in (
                    "disable", "exclusion", "-mapreporting", "disableantispyware")):
        return True
    return False


def _defense_tamper_finding(context: dict[str, Any]) -> tuple[str, str, str] | None:
    """Detect attempts to weaken Windows security controls."""
    api = context["api"]
    obj = context["object"]
    operation = str(api.get("operation") or "")
    if operation == "registry_set":
        path = _normalize_path_text(obj.get("registry_path"))
        value = str(obj.get("value_name") or "").strip().strip("\"").lower()
        data = str(obj.get("value_data") or "").strip().lower()
        if not path:
            return None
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
        if "\\windows defender" in path:
            if "\\exclusions\\" in path or value in _DEFENDER_DISABLE_VALUES:
                return ("critical", "Windows Defender 配置篡改",
                        f"写入安全防护禁用/排除项 {obj.get('registry_path')}\\{obj.get('value_name')}={data}")
        if "\\currentcontrolset\\services\\" in path:
            for service in _SECURITY_SERVICES:
                if f"\\services\\{service}" in path:
                    return ("critical", "安全服务配置篡改",
                            f"修改安全服务注册表配置：{obj.get('registry_path')}")
        if ("\\policies\\microsoft\\windowsfirewall" in path
                or "\\currentcontrolset\\services\\sharedaccess\\parameters\\firewallpolicy" in path):
            if value.startswith("disable") or (value == "enablefirewall" and data in ("0", "false")):
                return ("critical", "防火墙配置篡改",
                        f"尝试关闭防火墙策略：{obj.get('registry_path')}\\{obj.get('value_name')}={data}")
        if "\\policies\\microsoft\\windows\\system" in path or "\\currentversion\\policies\\system" in path:
            if value == "enablelua" and data in ("0", "false"):
                return ("critical", "UAC 配置篡改",
                        "尝试通过 EnableLUA=0 关闭用户账户控制。")
            if value == "enablesmartscreen" and data in ("0", "false"):
                return ("high", "SmartScreen 配置篡改",
                        "尝试关闭 SmartScreen 应用与浏览器防护。")
        if "\\currentcontrolset\\control\\lsa" in path and value == "runasppl" and data in ("0", "false"):
            return ("critical", "LSA 保护降级",
                    "尝试通过 RunAsPPL=0 关闭 LSA 进程保护。")
        return None
    if operation == "registry_delete":
        path = _normalize_path_text(obj.get("registry_path"))
        value = str(obj.get("value_name") or "").strip().strip("\"").lower()
        if not path:
            return None
        if "\\currentcontrolset\\services\\" in path:
            for service in _SECURITY_SERVICES:
                if f"\\services\\{service}" in path:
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


def _is_windows_owned_path(path: str) -> bool:
    normalized = _strip_drive_prefix(path)
    return normalized.startswith("\\windows\\") or normalized.startswith("\\program files\\") \
        or normalized.startswith("\\program files (x86)\\")


def _is_raw_device_path(path: str) -> bool:
    if not path:
        return False
    for prefix in _RAW_DEVICE_PREFIXES:
        if path.startswith(prefix):
            rest = path[len(prefix):]
            if prefix.endswith("volume") and rest and rest[0] not in "{0123456789":
                continue
            return True
    if path.startswith("\\device\\physicaldrive") or path.startswith("\\device\\harddisk"):
        return True
    return False


def _is_security_registry_path(path: str) -> bool:
    if not path:
        return False
    if "\\windows defender" in path or "\\currentcontrolset\\control\\lsa" in path:
        return True
    if "\\currentcontrolset\\services\\" in path:
        for service in _SECURITY_SERVICES | _SECURITY_DRIVER_SERVICES:
            if f"\\services\\{service}" in path:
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
    module = _normalize_path_text(obj.get("module"))
    if not module:
        return None
    for prefix in ("\\\\?\\", "\\??\\"):
        if module.startswith(prefix):
            module = module[len(prefix):]
    if not any(part in module for part in _SUSPICIOUS_HOOK_PATH_PARTS):
        return None
    leaf = module.rsplit("\\", 1)[-1]
    caller = _normalize_path_text(context["subject"].get("image"))
    trusted = bool(caller) and _is_windows_owned_path(caller)
    if leaf in _SIDELOAD_DLL_NAMES:
        severity = "critical" if trusted else "high"
        title = "DLL 侧加载（已知可劫持模块名）"
    elif trusted:
        severity = "critical"
        title = "可信进程从可疑目录加载 DLL"
    else:
        return None
    return (
        severity, title,
        f"进程 {caller or '(未知映像)'} 通过 {api.get('name')} 从可疑目录加载模块 {module}。",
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
    value_data = _clean_text(_extra("value_data"), max_len=1024)
    service_name = _clean_text(_extra("service_name"), max_len=256)
    service_binary = _clean_text(_extra("service_binary", "binary_path", "service_path"),
                                 max_len=1024)
    creation_flags = _to_uint(_extra("creation_flags"), name="creation_flags", bits=32)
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
            "allow_kernel_callers",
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
        if "thread_hijack" in enabled and "set_context" in ops \
                and (ops & {"write", "suspend", "alloc", "mapview"}):
            add("thread_hijack", "critical", 94.0, "远程线程上下文劫持",
                "修改另一进程线程上下文并伴随内存写入/挂起，符合线程劫持 API 行为链。")
        if "process_hollowing" in enabled and (ops & {"suspend", "unmap"}) \
                and "write" in ops and (ops & {"set_context", "resume", "thread_create"}):
            add("process_hollowing", "critical", 95.0, "进程镂空/映像替换",
                "挂起或卸载目标映像后写入内存并恢复/重设线程上下文，符合进程镂空 API 链。")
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
            suspicious_module = (
                not module
                or any(part in module for part in _SUSPICIOUS_HOOK_PATH_PARTS)
                or not (module.startswith("\\\\") or (
                    len(module) >= 3 and module[0].isalpha()
                    and module[1:3] == ":\\"))
            )
            if hook_id in _HIGH_RISK_HOOK_IDS and thread_id == 0 and suspicious_module:
                add("global_hook", "high", 90.0, "全局高风险钩子安装",
                    f"主体安装全局高风险钩子（hook_id={hook_id}），模块位于可疑路径或为空，"
                    "可能用于键盘记录/消息劫持。")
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
                                          "pipe_create", "registry_delete", "driver_load",
                                          "file_delete", "file_move", "device_open",
                                          "device_control", "network_download",
                                          "network_connect", "module_load",
                                          "defense_evasion", "driver_unload",
                                          "dpapi_decrypt", "section")):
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
    "allow_pids", "credential_targets", "privileged_targets", "detectors",
    "allow_kernel_callers",
)


def _policy_from_status(status: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in _POLICY_KEYS:
        value = status.get(key)
        if key in ("allow_images", "allow_pids", "credential_targets",
                   "privileged_targets", "detectors"):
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
            return self._rust_call("apiguard.ingest", event=raw, now=current)
        except Exception:  # noqa: BLE001 - never leak backend failures into callers
            return self._fallback_python().ingest(raw, now=current)

    def event_for(self, assessment: dict[str, Any],
                  finding: dict[str, Any] | None = None) -> dict[str, Any] | None:
        if self._backend == "python":
            return _event_for(assessment, finding)
        try:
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