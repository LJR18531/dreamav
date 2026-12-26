//! API 调用级主动防御核心（Rust 实现）。
//!
//! 与 Python 侧 `dreamav/api_guard.py` 保持同一份 schema 与检测语义：
//! - 归一化 ETW-TI / API 钩子事件为 `dreamav.api_call.v1` 规则上下文；
//! - 有界行为链状态机（跨进程注入/线程劫持/进程镂空/凭据访问/可执行内存，
//!   以及令牌窃取、全局高风险钩子、卷影副本删除命令）；
//! - 通过 `apiguard.*` JSON 操作向 `dreamav-core` C ABI/CLI 与 Python ctypes 桥
//!   暴露有状态引擎。
//!
//! 这里仍是判定/建议层：同步阻断由调用方钩子在调用原 API 前执行，
//! ETW-TI 为调用后遥测，不能回滚已完成的调用。

#![allow(clippy::collapsible_if)]

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use serde_json::{Map, Value, json};

pub const API_CALL_SCHEMA: &str = "dreamav.api_call.v1";
pub const API_CALL_EVENT: &str = "api_call";
pub const PROVIDER_THREAT_INTEL: &str = "Microsoft-Windows-Threat-Intelligence";

pub const MAX_IMAGE_CHARS: usize = 512;
pub const MAX_API_CHARS: usize = 128;
pub const MAX_COMMAND_CHARS: usize = 2048;
pub const MAX_TABLE_ACTORS: usize = 4096;
pub const MAX_TARGETS_PER_ACTOR: usize = 64;
pub const MAX_EVENTS_PER_TARGET: usize = 64;
pub const MAX_WINDOW_SECONDS: f64 = 120.0;
pub const MAX_COOLDOWN_SECONDS: f64 = 3600.0;
pub const MAX_HANDLES: usize = 128;
pub const CREDENTIAL_ACCESS_MASK: u32 = 0x0008 | 0x0010 | 0x0020 | 0x0040;

const PROTECTION_BASE_MASK: u32 = 0xFF;
const EXEC_PROTECTIONS: u32 = 0x10 | 0x20 | 0x40 | 0x80;
const WRITE_PROTECTIONS: u32 = 0x04 | 0x08 | 0x40 | 0x80;
const HIGH_RISK_HOOK_IDS: [u32; 6] = [2, 3, 5, 7, 13, 14];
const TOKEN_HIGH_RISK_PRIVILEGE_MASK: u32 = 0x3FF;
const DANGEROUS_TOKEN_INFO_CLASSES: [u32; 7] = [2, 3, 4, 5, 6, 12, 25];
const PIPE_TOOL_PREFIXES: [&str; 7] = [
    "msagent_",
    "meterpreter",
    "cobaltstrike",
    "beacon_",
    "c2_",
    "poshc2",
    "empire_",
];
const SENSITIVE_NAMED_PIPES: [&str; 16] = [
    "lsarpc",
    "samr",
    "svcctl",
    "winreg",
    "spoolss",
    "epmapper",
    "netlogon",
    "lsass",
    "keysvc",
    "protected_storage",
    "atsvc",
    "schedsvc",
    "eventlog",
    "browser",
    "ntsvcs",
    "scerpc",
];
const PIPE_CALLER_SUSPICIOUS_PARTS: [&str; 8] = [
    "\\temp\\",
    "\\windows\\temp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
];
const SECURITY_PROCESSES: [&str; 5] = [
    "msmpeng.exe",
    "securityhealthservice.exe",
    "senseir.exe",
    "nissrv.exe",
    "mpcmdrun.exe",
];
const CRITICAL_SYSTEM_PROCESSES: [&str; 6] = [
    "lsass.exe",
    "winlogon.exe",
    "wininit.exe",
    "services.exe",
    "csrss.exe",
    "smss.exe",
];
const PROCESS_TERMINATION_CONTROLLERS: [&str; 6] = [
    "services.exe",
    "wininit.exe",
    "winlogon.exe",
    "csrss.exe",
    "smss.exe",
    "svchost.exe",
];
const DRIVER_SUSPICIOUS_PATH_PARTS: [&str; 8] = [
    "\\temp\\",
    "\\windows\\temp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
];
const DRIVER_SUSPICIOUS_CALLER_PARTS: [&str; 5] = [
    "\\temp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\$recycle.bin\\",
];
const SUSPICIOUS_HOOK_PATH_PARTS: [&str; 6] = [
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\downloads\\",
];
const SUSPICIOUS_CALLER_PARTS: [&str; 8] = [
    "\\temp\\",
    "\\windows\\temp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
];
const RAW_DEVICE_PREFIXES: [&str; 3] = ["\\\\.\\physicaldrive", "\\\\.\\harddisk", "\\\\.\\volume"];
const CRITICAL_FILE_PARTS: [&str; 9] = [
    "\\windows\\system32\\config\\",
    "\\windows\\system32\\drivers\\",
    "\\windows\\defender\\",
    "\\programdata\\microsoft\\windows defender\\",
    "\\program files\\windows defender\\",
    "\\boot\\",
    "\\efi\\microsoft\\boot\\",
    "\\recovery\\",
    "\\system volume information\\",
];
const SYSTEM_FILE_PARTS: [&str; 4] = [
    "\\windows\\system32\\",
    "\\windows\\syswow64\\",
    "\\windows\\winsxs\\",
    "\\windows\\",
];
const SECURITY_PRODUCT_PARTS: [&str; 4] = [
    "\\windows defender\\",
    "\\microsoft security client\\",
    "\\securityhealth\\",
    "\\antimalware\\",
];
const SIDELOAD_DLL_NAMES: [&str; 20] = [
    "version.dll",
    "winmm.dll",
    "dbghelp.dll",
    "cryptbase.dll",
    "uxtheme.dll",
    "profapi.dll",
    "wldp.dll",
    "comctl32.dll",
    "msimg32.dll",
    "textinputframework.dll",
    "twain_32.dll",
    "mfplat.dll",
    "avifil32.dll",
    "wininet.dll",
    "iertutil.dll",
    "urlmon.dll",
    "dwrite.dll",
    "edputil.dll",
    "ksuser.dll",
    "secur32.dll",
];
const EXECUTABLE_FILE_SUFFIXES: [&str; 18] = [
    ".exe", ".dll", ".scr", ".com", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".bat",
    ".cmd", ".msi", ".lnk", ".wsf", ".wsh", ".cpl", ".ocx",
];
const DOWNLOAD_LOLBINS: [&str; 13] = [
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "curl.exe",
    "wget.exe",
    "installutil.exe",
    "msiexec.exe",
];
const DESTRUCTIVE_DISK_IOCTLS: [u32; 7] = [
    0x00070004, 0x00070048, 0x00070054, 0x0007C018, 0x0007C02C, 0x0007C058, 0x0007C080,
];
const SECURITY_SERVICES: [&str; 10] = [
    "windefend",
    "wdnissvc",
    "wdfilter",
    "wdnisdrv",
    "securityhealthservice",
    "sense",
    "wscsvc",
    "mpssvc",
    "msmpeng",
    "mssense",
];
const SECURITY_DRIVER_SERVICES: [&str; 13] = [
    "wdnissvc",
    "wdfilter",
    "wdnisdrv",
    "mpsdrv",
    "mssecflt",
    "wdf01000",
    "tcpip",
    "ndis",
    "afd",
    "netio",
    "wfplwfs",
    "fileinfo",
    "fltmgr",
];

pub const API_OPERATIONS: &[&str] = &[
    "alloc",
    "protect",
    "mapview",
    "write",
    "read",
    "thread_create",
    "apc",
    "set_context",
    "open_process",
    "suspend",
    "resume",
    "unmap",
    "hook",
    "dump",
    "token",
    "call",
    "local",
    "token_use",
    "process_create",
    "section",
    "registry_set",
    "service",
    "pipe_open",
    "pipe_create",
    "process_terminate",
    "registry_delete",
    "driver_load",
    "file_delete",
    "file_move",
    "device_open",
    "device_control",
    "network_download",
    "network_connect",
    "module_load",
    "defense_evasion",
    "driver_unload",
    "dpapi_decrypt",
];

pub const DETECTORS: &[&str] = &[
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
];

fn allowed_multi_operation(api_name: &str, operation: &str) -> bool {
    match api_name {
        "CreateFileA" | "CreateFileW" | "NtCreateFile" | "NtOpenFile" => {
            operation == "pipe_open" || operation == "device_open"
        }
        "SetFileInformationByHandle" | "NtSetInformationFile" => {
            operation == "file_delete" || operation == "file_move"
        }
        _ => false,
    }
}

// 子进程行为上下文传播：有界 TTL/条目数、按跳衰减、限制继承深度。
const CONTEXT_TTL_S: f64 = 600.0;
const CONTEXT_DECAY_FACTOR: f64 = 0.65;
const CONTEXT_MIN_SCORE: f64 = 35.0;
const CONTEXT_MAX_DEPTH: u32 = 3;
const CONTEXT_MAX_ENTRIES: usize = 256;
const CONTEXT_MAX_DETECTORS: usize = 8;

const ETW_TI_LOCAL: &[&str] = &[
    "6", "7", "8", "11", "12", "15", "16", "17", "18", "19", "20", "26", "27", "28",
];

// canonical name, operation, family
fn lookup_api(name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let row = match name.to_ascii_lowercase().as_str() {
        "virtualallocex" => ("VirtualAllocEx", "alloc", "memory"),
        "virtualalloc" => ("VirtualAlloc", "alloc", "memory"),
        "ntallocatevirtualmemory" => ("NtAllocateVirtualMemory", "alloc", "memory"),
        "zwallocatevirtualmemory" => ("NtAllocateVirtualMemory", "alloc", "memory"),
        "ntallocatevirtualmemoryex" => ("NtAllocateVirtualMemoryEx", "alloc", "memory"),
        "virtualprotectex" => ("VirtualProtectEx", "protect", "memory"),
        "virtualprotect" => ("VirtualProtect", "protect", "memory"),
        "ntprotectvirtualmemory" => ("NtProtectVirtualMemory", "protect", "memory"),
        "zwprotectvirtualmemory" => ("NtProtectVirtualMemory", "protect", "memory"),
        "writeprocessmemory" => ("WriteProcessMemory", "write", "memory"),
        "ntwritevirtualmemory" => ("NtWriteVirtualMemory", "write", "memory"),
        "zwwritevirtualmemory" => ("NtWriteVirtualMemory", "write", "memory"),
        "ntwow64writevirtualmemory64" => ("NtWow64WriteVirtualMemory64", "write", "memory"),
        "readprocessmemory" => ("ReadProcessMemory", "read", "memory"),
        "ntreadvirtualmemory" => ("NtReadVirtualMemory", "read", "memory"),
        "zwreadvirtualmemory" => ("NtReadVirtualMemory", "read", "memory"),
        "ntwow64readvirtualmemory64" => ("NtWow64ReadVirtualMemory64", "read", "memory"),
        "createremotethread" => ("CreateRemoteThread", "thread_create", "thread"),
        "createremotethreadex" => ("CreateRemoteThreadEx", "thread_create", "thread"),
        "ntcreatethreadex" => ("NtCreateThreadEx", "thread_create", "thread"),
        "zwcreatethreadex" => ("NtCreateThreadEx", "thread_create", "thread"),
        "ntcreatethread" => ("NtCreateThread", "thread_create", "thread"),
        "rtlcreateuserthread" => ("RtlCreateUserThread", "thread_create", "thread"),
        "queueuserapc" => ("QueueUserAPC", "apc", "thread"),
        "ntqueueapcthread" => ("NtQueueApcThread", "apc", "thread"),
        "zwqueueapcthread" => ("NtQueueApcThread", "apc", "thread"),
        "ntqueueapcthreadex" => ("NtQueueApcThreadEx", "apc", "thread"),
        "ntqueueapcthreadex2" => ("NtQueueApcThreadEx2", "apc", "thread"),
        "setthreadcontext" => ("SetThreadContext", "set_context", "thread"),
        "wow64setthreadcontext" => ("Wow64SetThreadContext", "set_context", "thread"),
        "ntsetcontextthread" => ("NtSetContextThread", "set_context", "thread"),
        "zwsetcontextthread" => ("NtSetContextThread", "set_context", "thread"),
        "mapviewoffile" => ("MapViewOfFile", "mapview", "memory"),
        "mapviewoffileex" => ("MapViewOfFileEx", "mapview", "memory"),
        "ntmapviewofsection" => ("NtMapViewOfSection", "mapview", "memory"),
        "zwmapviewofsection" => ("NtMapViewOfSection", "mapview", "memory"),
        "unmapviewoffile" => ("UnmapViewOfFile", "unmap", "memory"),
        "ntunmapviewofsection" => ("NtUnmapViewOfSection", "unmap", "memory"),
        "zwunmapviewofsection" => ("NtUnmapViewOfSection", "unmap", "memory"),
        "ntcreatesection" => ("NtCreateSection", "section", "memory"),
        "zwcreatesection" => ("NtCreateSection", "section", "memory"),
        "openprocess" => ("OpenProcess", "open_process", "process"),
        "ntopenprocess" => ("NtOpenProcess", "open_process", "process"),
        "zwopenprocess" => ("NtOpenProcess", "open_process", "process"),
        "suspendthread" => ("SuspendThread", "suspend", "thread"),
        "ntsuspendthread" => ("NtSuspendThread", "suspend", "thread"),
        "suspendprocess" => ("SuspendProcess", "suspend", "process"),
        "ntsuspendprocess" => ("NtSuspendProcess", "suspend", "process"),
        "resumethread" => ("ResumeThread", "resume", "thread"),
        "ntresumethread" => ("NtResumeThread", "resume", "thread"),
        "resumeprocess" => ("ResumeProcess", "resume", "process"),
        "ntresumeprocess" => ("NtResumeProcess", "resume", "process"),
        "setwindowshookexa" => ("SetWindowsHookExA", "hook", "hook"),
        "setwindowshookexw" => ("SetWindowsHookExW", "hook", "hook"),
        "ntsetwindowshookex" => ("NtSetWindowsHookEx", "hook", "hook"),
        "minidumpwritedump" => ("MiniDumpWriteDump", "dump", "dump"),
        "ntopenprocesstoken" => ("NtOpenProcessToken", "token", "token"),
        "ntopenprocesstokenex" => ("NtOpenProcessTokenEx", "token", "token"),
        "openprocesstoken" => ("OpenProcessToken", "token", "token"),
        "openthreadtoken" => ("OpenThreadToken", "token", "token"),
        "openthreadtokenex" => ("OpenThreadTokenEx", "token", "token"),
        "ntopenthreadtoken" => ("NtOpenThreadToken", "token", "token"),
        "ntopenthreadtokenex" => ("NtOpenThreadTokenEx", "token", "token"),
        "duplicatetoken" => ("DuplicateToken", "token", "token"),
        "duplicatetokenex" => ("DuplicateTokenEx", "token", "token"),
        "adjusttokenprivileges" => ("AdjustTokenPrivileges", "token", "token"),
        "settokeninformation" => ("SetTokenInformation", "token", "token"),
        "ntadjustprivilegestoken" => ("NtAdjustPrivilegesToken", "token", "token"),
        "ntsetinformationtoken" => ("NtSetInformationToken", "token", "token"),
        "logonuserw" => ("LogonUserW", "token", "token"),
        "logonusera" => ("LogonUserA", "token", "token"),
        "createprocesswithtokenw" => ("CreateProcessWithTokenW", "token_use", "token"),
        "createprocesswithtokena" => ("CreateProcessWithTokenA", "token_use", "token"),
        "impersonateloggedonuser" => ("ImpersonateLoggedOnUser", "token_use", "token"),
        "setthreadtoken" => ("SetThreadToken", "token_use", "token"),
        "createprocessa" => ("CreateProcessA", "process_create", "process"),
        "createprocessw" => ("CreateProcessW", "process_create", "process"),
        "createprocessasuserw" => ("CreateProcessAsUserW", "process_create", "process"),
        "createprocessasusera" => ("CreateProcessAsUserA", "process_create", "process"),
        "createprocesswithlogonw" => ("CreateProcessWithLogonW", "process_create", "process"),
        "winexec" => ("WinExec", "process_create", "process"),
        "shellexecutea" => ("ShellExecuteA", "process_create", "process"),
        "shellexecutew" => ("ShellExecuteW", "process_create", "process"),
        "shellexecuteexa" => ("ShellExecuteExA", "process_create", "process"),
        "shellexecuteexw" => ("ShellExecuteExW", "process_create", "process"),
        "ntcreateuserprocess" => ("NtCreateUserProcess", "process_create", "process"),
        "rtlcreateuserprocess" => ("RtlCreateUserProcess", "process_create", "process"),
        "terminateprocess" => ("TerminateProcess", "process_terminate", "process"),
        "ntterminateprocess" => ("NtTerminateProcess", "process_terminate", "process"),
        "zwterminateprocess" => ("NtTerminateProcess", "process_terminate", "process"),
        "regsetvalueexa" => ("RegSetValueExA", "registry_set", "registry"),
        "regsetvalueexw" => ("RegSetValueExW", "registry_set", "registry"),
        "ntsetvaluekey" => ("NtSetValueKey", "registry_set", "registry"),
        "zwnsetvaluekey" => ("NtSetValueKey", "registry_set", "registry"),
        "regdeletevaluea" => ("RegDeleteValueA", "registry_delete", "registry"),
        "regdeletevaluew" => ("RegDeleteValueW", "registry_delete", "registry"),
        "regdeletekeya" => ("RegDeleteKeyA", "registry_delete", "registry"),
        "regdeletekeyw" => ("RegDeleteKeyW", "registry_delete", "registry"),
        "regdeletekeyexa" => ("RegDeleteKeyExA", "registry_delete", "registry"),
        "regdeletekeyexw" => ("RegDeleteKeyExW", "registry_delete", "registry"),
        "ntdeletevaluekey" => ("NtDeleteValueKey", "registry_delete", "registry"),
        "zwdeletevaluekey" => ("NtDeleteValueKey", "registry_delete", "registry"),
        "ntdeletekey" => ("NtDeleteKey", "registry_delete", "registry"),
        "zwdeletekey" => ("NtDeleteKey", "registry_delete", "registry"),
        "ntloaddriver" => ("NtLoadDriver", "driver_load", "driver"),
        "zwloaddriver" => ("NtLoadDriver", "driver_load", "driver"),
        "createservicea" => ("CreateServiceA", "service", "service"),
        "createservicew" => ("CreateServiceW", "service", "service"),
        "changeserviceconfiga" => ("ChangeServiceConfigA", "service", "service"),
        "changeserviceconfigw" => ("ChangeServiceConfigW", "service", "service"),
        "startservicea" => ("StartServiceA", "service", "service"),
        "startservicew" => ("StartServiceW", "service", "service"),
        "openscmanagera" => ("OpenSCManagerA", "service", "service"),
        "openscmanagerw" => ("OpenSCManagerW", "service", "service"),
        "createfilea" => ("CreateFileA", "pipe_open", "pipe"),
        "createfilew" => ("CreateFileW", "pipe_open", "pipe"),
        "ntcreatefile" => ("NtCreateFile", "pipe_open", "pipe"),
        "ntopenfile" => ("NtOpenFile", "pipe_open", "pipe"),
        "zwopenfile" => ("NtOpenFile", "pipe_open", "pipe"),
        "createnamedpipea" => ("CreateNamedPipeA", "pipe_create", "pipe"),
        "createnamedpipew" => ("CreateNamedPipeW", "pipe_create", "pipe"),
        "regcreatekeyexa" => ("RegCreateKeyExA", "registry_set", "registry"),
        "regcreatekeyexw" => ("RegCreateKeyExW", "registry_set", "registry"),
        "regsetkeyvaluea" => ("RegSetKeyValueA", "registry_set", "registry"),
        "regsetkeyvaluew" => ("RegSetKeyValueW", "registry_set", "registry"),
        "regrenamekey" => ("RegRenameKey", "registry_set", "registry"),
        "regrestorekeya" => ("RegRestoreKeyA", "registry_set", "registry"),
        "regrestorekeyw" => ("RegRestoreKeyW", "registry_set", "registry"),
        "ntcreatekey" => ("NtCreateKey", "registry_set", "registry"),
        "zwcreatekey" => ("NtCreateKey", "registry_set", "registry"),
        "ntrenamekey" => ("NtRenameKey", "registry_set", "registry"),
        "zwrenamekey" => ("NtRenameKey", "registry_set", "registry"),
        "ntrestorekey" => ("NtRestoreKey", "registry_set", "registry"),
        "zwrestorekey" => ("NtRestoreKey", "registry_set", "registry"),
        "openservicea" => ("OpenServiceA", "service", "service"),
        "openservicew" => ("OpenServiceW", "service", "service"),
        "closeservicehandle" => ("CloseServiceHandle", "service", "service"),
        "changeserviceconfig2a" => ("ChangeServiceConfig2A", "service", "service"),
        "changeserviceconfig2w" => ("ChangeServiceConfig2W", "service", "service"),
        "deleteservice" => ("DeleteService", "service", "service"),
        "controlservice" => ("ControlService", "service", "service"),
        "deletefilea" => ("DeleteFileA", "file_delete", "file"),
        "deletefilew" => ("DeleteFileW", "file_delete", "file"),
        "movefileexa" => ("MoveFileExA", "file_move", "file"),
        "movefileexw" => ("MoveFileExW", "file_move", "file"),
        "setfileinformationbyhandle" => ("SetFileInformationByHandle", "file_delete", "file"),
        "ntsetinformationfile" => ("NtSetInformationFile", "file_delete", "file"),
        "zwnsetinformationfile" => ("NtSetInformationFile", "file_delete", "file"),
        "deviceiocontrol" => ("DeviceIoControl", "device_control", "device"),
        "ntdeviceiocontrolfile" => ("NtDeviceIoControlFile", "device_control", "device"),
        "zwdeviceiocontrolfile" => ("NtDeviceIoControlFile", "device_control", "device"),
        "ntunloaddriver" => ("NtUnloadDriver", "driver_unload", "driver"),
        "zwunloaddriver" => ("NtUnloadDriver", "driver_unload", "driver"),
        "urldownloadtofilea" => ("URLDownloadToFileA", "network_download", "network"),
        "urldownloadtofilew" => ("URLDownloadToFileW", "network_download", "network"),
        "internetopenurla" => ("InternetOpenUrlA", "network_download", "network"),
        "internetopenurlw" => ("InternetOpenUrlW", "network_download", "network"),
        "winhttpconnect" => ("WinHttpConnect", "network_connect", "network"),
        "ldrloaddll" => ("LdrLoadDll", "module_load", "module"),
        "cryptunprotectdata" => ("CryptUnprotectData", "dpapi_decrypt", "credential"),
        "ntsetinformationthread" => ("NtSetInformationThread", "defense_evasion", "other"),
        "zwnsetinformationthread" => ("NtSetInformationThread", "defense_evasion", "other"),
        "ntsetinformationprocess" => ("NtSetInformationProcess", "defense_evasion", "other"),
        "zwnsetinformationprocess" => ("NtSetInformationProcess", "defense_evasion", "other"),
        _ => return None,
    };
    Some(row)
}

pub fn supported_api_names() -> Vec<&'static str> {
    let mut names = vec![
        "CreateProcessA",
        "CreateProcessAsUserA",
        "CreateProcessAsUserW",
        "CreateProcessWithLogonA",
        "CreateProcessWithLogonW",
        "CreateProcessWithTokenA",
        "CreateProcessWithTokenW",
        "CreateProcessW",
        "CreateRemoteThread",
        "CreateRemoteThreadEx",
        "CreateServiceA",
        "CreateServiceW",
        "ChangeServiceConfigA",
        "ChangeServiceConfigW",
        "DuplicateToken",
        "DuplicateTokenEx",
        "ImpersonateLoggedOnUser",
        "LogonUserA",
        "LogonUserW",
        "MapViewOfFile",
        "MapViewOfFileEx",
        "MiniDumpWriteDump",
        "NtAllocateVirtualMemory",
        "NtAllocateVirtualMemoryEx",
        "NtCreateSection",
        "NtCreateThread",
        "NtCreateThreadEx",
        "NtCreateUserProcess",
        "NtMapViewOfSection",
        "NtOpenProcess",
        "NtOpenProcessToken",
        "NtOpenProcessTokenEx",
        "NtOpenThreadToken",
        "NtOpenThreadTokenEx",
        "NtProtectVirtualMemory",
        "NtQueueApcThread",
        "NtQueueApcThreadEx",
        "NtQueueApcThreadEx2",
        "NtReadVirtualMemory",
        "NtResumeProcess",
        "NtResumeThread",
        "NtSetContextThread",
        "NtSetValueKey",
        "NtSetWindowsHookEx",
        "NtSuspendProcess",
        "NtSuspendThread",
        "NtUnmapViewOfSection",
        "NtWow64ReadVirtualMemory64",
        "NtWow64WriteVirtualMemory64",
        "NtWriteVirtualMemory",
        "OpenProcess",
        "OpenProcessToken",
        "OpenSCManagerA",
        "OpenSCManagerW",
        "OpenThreadToken",
        "OpenThreadTokenEx",
        "ReadProcessMemory",
        "RegSetValueExA",
        "RegSetValueExW",
        "ResumeProcess",
        "ResumeThread",
        "RtlCreateUserProcess",
        "RtlCreateUserThread",
        "SetThreadContext",
        "SetThreadToken",
        "SetWindowsHookExA",
        "SetWindowsHookExW",
        "ShellExecuteA",
        "ShellExecuteExA",
        "ShellExecuteExW",
        "ShellExecuteW",
        "StartServiceA",
        "StartServiceW",
        "SuspendProcess",
        "SuspendThread",
        "UnmapViewOfFile",
        "VirtualAlloc",
        "VirtualAllocEx",
        "VirtualProtect",
        "VirtualProtectEx",
        "WinExec",
        "Wow64SetThreadContext",
        "WriteProcessMemory",
        "AdjustTokenPrivileges",
        "NtAdjustPrivilegesToken",
        "NtSetInformationToken",
        "QueueUserAPC",
        "SetTokenInformation",
        "CreateFileA",
        "CreateFileW",
        "CreateNamedPipeA",
        "CreateNamedPipeW",
        "NtCreateFile",
        "TerminateProcess",
        "NtTerminateProcess",
        "RegDeleteValueA",
        "RegDeleteValueW",
        "RegDeleteKeyA",
        "RegDeleteKeyW",
        "RegDeleteKeyExA",
        "RegDeleteKeyExW",
        "NtDeleteValueKey",
        "NtDeleteKey",
        "NtLoadDriver",
        "OpenServiceA",
        "OpenServiceW",
        "CloseServiceHandle",
        "ChangeServiceConfig2A",
        "ChangeServiceConfig2W",
        "DeleteService",
        "ControlService",
        "RegCreateKeyExA",
        "RegCreateKeyExW",
        "RegSetKeyValueA",
        "RegSetKeyValueW",
        "RegRenameKey",
        "RegRestoreKeyA",
        "RegRestoreKeyW",
        "NtCreateKey",
        "NtRenameKey",
        "NtRestoreKey",
        "DeleteFileA",
        "DeleteFileW",
        "MoveFileExA",
        "MoveFileExW",
        "SetFileInformationByHandle",
        "NtSetInformationFile",
        "NtOpenFile",
        "DeviceIoControl",
        "NtDeviceIoControlFile",
        "NtUnloadDriver",
        "URLDownloadToFileA",
        "URLDownloadToFileW",
        "InternetOpenUrlA",
        "InternetOpenUrlW",
        "WinHttpConnect",
        "LdrLoadDll",
        "CryptUnprotectData",
        "NtSetInformationThread",
        "NtSetInformationProcess",
    ];
    names.sort_unstable();
    names.dedup();
    names
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Detector {
    RemoteInjection,
    ThreadHijack,
    ProcessHollowing,
    CredentialAccess,
    ExecMemory,
    TokenAbuse,
    TokenPrivilegeAbuse,
    GlobalHook,
    ShadowCopyAbuse,
    PersistenceAbuse,
    DefenseTamper,
    UacBypass,
    ScheduledTaskAbuse,
    ComHijack,
    NamedPipeAbuse,
    ProcessTerminationAbuse,
    DriverLoadAbuse,
    BehaviorContextChain,
    FileTamperAbuse,
    DllSideLoadAbuse,
    EvasionAbuse,
    NetworkDownloadAbuse,
}

impl Detector {
    fn name(self) -> &'static str {
        match self {
            Self::RemoteInjection => "remote_injection",
            Self::ThreadHijack => "thread_hijack",
            Self::ProcessHollowing => "process_hollowing",
            Self::CredentialAccess => "credential_access",
            Self::ExecMemory => "exec_memory",
            Self::TokenAbuse => "token_abuse",
            Self::TokenPrivilegeAbuse => "token_privilege_abuse",
            Self::GlobalHook => "global_hook",
            Self::ShadowCopyAbuse => "shadow_copy_abuse",
            Self::PersistenceAbuse => "persistence_abuse",
            Self::DefenseTamper => "defense_tamper",
            Self::UacBypass => "uac_bypass",
            Self::ScheduledTaskAbuse => "scheduled_task_abuse",
            Self::ComHijack => "com_hijack",
            Self::NamedPipeAbuse => "named_pipe_abuse",
            Self::ProcessTerminationAbuse => "process_termination_abuse",
            Self::DriverLoadAbuse => "driver_load_abuse",
            Self::BehaviorContextChain => "behavior_context_chain",
            Self::FileTamperAbuse => "file_tamper_abuse",
            Self::DllSideLoadAbuse => "dll_side_load_abuse",
            Self::EvasionAbuse => "evasion_abuse",
            Self::NetworkDownloadAbuse => "network_download_abuse",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::RemoteInjection => 0,
            Self::ThreadHijack => 1,
            Self::ProcessHollowing => 2,
            Self::CredentialAccess => 3,
            Self::ExecMemory => 4,
            Self::TokenAbuse => 5,
            Self::TokenPrivilegeAbuse => 6,
            Self::GlobalHook => 7,
            Self::ShadowCopyAbuse => 8,
            Self::PersistenceAbuse => 9,
            Self::DefenseTamper => 10,
            Self::UacBypass => 11,
            Self::ScheduledTaskAbuse => 12,
            Self::ComHijack => 13,
            Self::NamedPipeAbuse => 14,
            Self::ProcessTerminationAbuse => 15,
            Self::DriverLoadAbuse => 16,
            Self::BehaviorContextChain => 17,
            Self::FileTamperAbuse => 18,
            Self::DllSideLoadAbuse => 19,
            Self::EvasionAbuse => 20,
            Self::NetworkDownloadAbuse => 21,
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "remote_injection" => Some(Self::RemoteInjection),
            "thread_hijack" => Some(Self::ThreadHijack),
            "process_hollowing" => Some(Self::ProcessHollowing),
            "credential_access" => Some(Self::CredentialAccess),
            "exec_memory" => Some(Self::ExecMemory),
            "token_abuse" => Some(Self::TokenAbuse),
            "token_privilege_abuse" => Some(Self::TokenPrivilegeAbuse),
            "global_hook" => Some(Self::GlobalHook),
            "shadow_copy_abuse" => Some(Self::ShadowCopyAbuse),
            "persistence_abuse" => Some(Self::PersistenceAbuse),
            "defense_tamper" => Some(Self::DefenseTamper),
            "uac_bypass" => Some(Self::UacBypass),
            "scheduled_task_abuse" => Some(Self::ScheduledTaskAbuse),
            "com_hijack" => Some(Self::ComHijack),
            "named_pipe_abuse" => Some(Self::NamedPipeAbuse),
            "process_termination_abuse" => Some(Self::ProcessTerminationAbuse),
            "driver_load_abuse" => Some(Self::DriverLoadAbuse),
            "behavior_context_chain" => Some(Self::BehaviorContextChain),
            "file_tamper_abuse" => Some(Self::FileTamperAbuse),
            "dll_side_load_abuse" => Some(Self::DllSideLoadAbuse),
            "evasion_abuse" => Some(Self::EvasionAbuse),
            "network_download_abuse" => Some(Self::NetworkDownloadAbuse),
            _ => None,
        }
    }
}

fn severity_rank(value: &str) -> u8 {
    match value {
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

fn category_for(family: &str) -> &'static str {
    match family {
        "memory" => "memory",
        "thread" => "thread",
        "process" | "hook" | "token" => "process",
        "dump" => "memory",
        "network" => "network",
        "credential" => "credential",
        _ => "system",
    }
}

// ------------------------------------------------------------------ text utils

fn clean_text_str(value: &str, max_len: usize) -> String {
    let filtered: String = value
        .chars()
        .filter(|ch| (*ch as u32) >= 0x20 && *ch != '\x7f')
        .collect();
    filtered.trim().chars().take(max_len).collect()
}

fn clean_text(value: Option<&Value>, max_len: usize) -> String {
    match value {
        Some(Value::String(text)) => clean_text_str(text, max_len),
        _ => String::new(),
    }
}

fn py_string(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Bool(flag) => {
            if *flag {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Number(number) => number.to_string(),
        Value::Array(_) | Value::Object(_) => value.to_string(),
    }
}

fn is_empty_value(value: &Value) -> bool {
    matches!(value, Value::Null) || matches!(value, Value::String(text) if text.is_empty())
}

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::String(text) => !text.is_empty(),
        Value::Number(number) => number.as_f64().map(|v| v != 0.0).unwrap_or(true),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn first_value<'a>(map: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    // Python builds one lowered dict, so a later key with the same lowercase
    // spelling wins; preserve that behavior.
    let mut lowered: HashMap<String, &'a Value> = HashMap::with_capacity(map.len());
    for (key, value) in map {
        lowered.insert(key.to_lowercase(), value);
    }
    for name in names {
        if let Some(value) = lowered.get(&name.to_lowercase()) {
            if !is_empty_value(value) {
                return Some(*value);
            }
        }
    }
    None
}

fn first_truthy<'a>(map: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    first_value(map, names).filter(|value| is_truthy(value))
}

fn field_text(fields: &Map<String, Value>, names: &[&str]) -> String {
    match first_value(fields, names) {
        None => String::new(),
        Some(value) => {
            let text = py_string(value);
            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed == "-" {
                String::new()
            } else {
                trimmed.to_string()
            }
        }
    }
}

fn parse_uint_text(text: &str, bits: u32, name: &str) -> Result<u64, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return Ok(0);
    }
    let cleaned: String = trimmed.chars().filter(|ch| *ch != '_').collect();
    let (negative, rest) = if let Some(rest) = cleaned.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = cleaned.strip_prefix('+') {
        (false, rest)
    } else {
        (false, cleaned.as_str())
    };
    if rest.is_empty() {
        return Err(format!("{name} must be an integer"));
    }
    let lower = rest.to_ascii_lowercase();
    let (radix, digits) = if let Some(rest) = lower.strip_prefix("0x") {
        (16u32, rest.to_string())
    } else if let Some(rest) = lower.strip_prefix("0o") {
        (8u32, rest.to_string())
    } else if let Some(rest) = lower.strip_prefix("0b") {
        (2u32, rest.to_string())
    } else {
        (10u32, lower.clone())
    };
    if digits.is_empty() {
        return Err(format!("{name} must be an integer"));
    }
    let parsed = u128::from_str_radix(&digits, radix)
        .map_err(|_| format!("{name} must be an integer"))?;
    if negative && parsed != 0 {
        return Err(format!("{name} is out of range"));
    }
    let limit: u128 = 1u128 << bits;
    if parsed >= limit {
        return Err(format!("{name} is out of range"));
    }
    Ok(parsed as u64)
}

fn uint_value(value: Option<&Value>, bits: u32, name: &str) -> Result<u64, String> {
    let range_limit: u128 = 1u128 << bits;
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Bool(_)) => Err(format!("{name} must be an integer")),
        Some(Value::String(text)) => parse_uint_text(text, bits, name),
        Some(Value::Number(number)) => {
            if let Some(unsigned) = number.as_u64() {
                if u128::from(unsigned) >= range_limit {
                    return Err(format!("{name} is out of range"));
                }
                return Ok(unsigned);
            }
            if let Some(signed) = number.as_i64() {
                if signed < 0 {
                    return Err(format!("{name} is out of range"));
                }
                let unsigned = signed as u128;
                if unsigned >= range_limit {
                    return Err(format!("{name} is out of range"));
                }
                return Ok(unsigned as u64);
            }
            let Some(float) = number.as_f64() else {
                return Err(format!("{name} must be an integer"));
            };
            if !float.is_finite() || float.fract() != 0.0 {
                return Err(format!("{name} must be an integer"));
            }
            if float < 0.0 {
                return Err(format!("{name} is out of range"));
            }
            let unsigned = float as u128;
            if unsigned >= range_limit {
                return Err(format!("{name} is out of range"));
            }
            Ok(unsigned as u64)
        }
        Some(_) => Err(format!("{name} must be an integer")),
    }
}


fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn parse_two_digits(bytes: &[u8], start: usize) -> Option<i64> {
    let first = *bytes.get(start)?;
    let second = *bytes.get(start + 1)?;
    if !first.is_ascii_digit() || !second.is_ascii_digit() {
        return None;
    }
    Some(i64::from(first - b'0') * 10 + i64::from(second - b'0'))
}

fn parse_four_digits(bytes: &[u8], start: usize) -> Option<i64> {
    let first = parse_two_digits(bytes, start)?;
    let second = parse_two_digits(bytes, start + 2)?;
    Some(first * 100 + second)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Parse ISO-8601 to Windows FILETIME with 100 ns precision (no float math).
pub fn iso_to_filetime(text: &str) -> u64 {
    let trimmed = text.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 19 {
        return 0;
    }
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[13] != b':' || bytes[16] != b':' {
        return 0;
    }
    if !(bytes[10] == b'T' || bytes[10] == b't' || bytes[10] == b' ') {
        return 0;
    }
    let Some(year) = parse_four_digits(bytes, 0) else {
        return 0;
    };
    let Some(month) = parse_two_digits(bytes, 5) else {
        return 0;
    };
    let Some(day) = parse_two_digits(bytes, 8) else {
        return 0;
    };
    let Some(hour) = parse_two_digits(bytes, 11) else {
        return 0;
    };
    let Some(minute) = parse_two_digits(bytes, 14) else {
        return 0;
    };
    let Some(second) = parse_two_digits(bytes, 17) else {
        return 0;
    };
    let mut index = 19usize;
    let mut frac_ticks = 0i64;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return 0;
        }
        let mut digits: String = trimmed[start..index].chars().take(7).collect();
        while digits.len() < 7 {
            digits.push('0');
        }
        frac_ticks = digits.parse::<i64>().unwrap_or(0);
    }
    let mut offset_seconds = 0i64;
    if index < bytes.len() {
        let rest = &trimmed[index..];
        if rest.eq_ignore_ascii_case("z") {
            offset_seconds = 0;
        } else if rest.starts_with('+') || rest.starts_with('-') {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            let zone = &rest[1..];
            let zone_bytes = zone.as_bytes();
            let (zone_hour, zone_minute) = if zone_bytes.len() == 5 && zone_bytes[2] == b':' {
                let Some(h) = parse_two_digits(zone_bytes, 0) else {
                    return 0;
                };
                let Some(m) = parse_two_digits(zone_bytes, 3) else {
                    return 0;
                };
                (h, m)
            } else if zone_bytes.len() == 4 {
                let Some(h) = parse_two_digits(zone_bytes, 0) else {
                    return 0;
                };
                let Some(m) = parse_two_digits(zone_bytes, 2) else {
                    return 0;
                };
                (h, m)
            } else if zone_bytes.len() == 2 {
                let Some(h) = parse_two_digits(zone_bytes, 0) else {
                    return 0;
                };
                (h, 0)
            } else {
                return 0;
            };
            if zone_hour > 23 || zone_minute > 59 {
                return 0;
            }
            offset_seconds = sign * (zone_hour * 3600 + zone_minute * 60);
        } else {
            return 0;
        }
    }
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return 0;
    }
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return 0,
    };
    if !(1..=month_days).contains(&day) || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute) || !(0..=59).contains(&second)
    {
        return 0;
    }
    let days_1601 = days_from_civil(1601, 1, 1);
    let days = days_from_civil(year, month, day) - days_1601;
    if days < 0 {
        return 0;
    }
    let total_seconds = days
        .checked_mul(86_400)
        .and_then(|v| v.checked_add(hour * 3600 + minute * 60 + second))
        .and_then(|v| v.checked_sub(offset_seconds));
    let Some(total_seconds) = total_seconds else {
        return 0;
    };
    if total_seconds < 0 {
        return 0;
    }
    let Some(ticks) = total_seconds
        .checked_mul(10_000_000)
        .and_then(|v| v.checked_add(frac_ticks))
    else {
        return 0;
    };
    if ticks < 0 || (ticks as u128) > u128::from(u64::MAX) {
        return 0;
    }
    ticks as u64
}

fn create_time_value(value: Option<&Value>) -> u64 {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(_)) => 0,
        Some(Value::Number(_)) => uint_value(value, 64, "create_time").unwrap_or(0),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed == "-" {
                return 0;
            }
            if let Ok(parsed) = parse_uint_text(trimmed, 64, "create_time") {
                return parsed;
            }
            iso_to_filetime(trimmed)
        }
        Some(_) => 0,
    }
}

fn address_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(_)) => String::new(),
        Some(Value::String(text)) => clean_text_str(text, 32),
        Some(Value::Number(number)) => {
            let parsed = if let Some(unsigned) = number.as_u64() {
                Some(unsigned)
            } else if let Some(signed) = number.as_i64() {
                if signed >= 0 { Some(signed as u64) } else { None }
            } else {
                number.as_f64().and_then(|float| {
                    if float.is_finite() && float >= 0.0 && float.fract() == 0.0
                        && float <= u64::MAX as f64
                    {
                        Some(float as u64)
                    } else {
                        None
                    }
                })
            };
            parsed.map(|value| format!("0x{value:X}")).unwrap_or_default()
        }
        Some(_) => String::new(),
    }
}

fn normalize_api_name(text: &str) -> Result<String, String> {
    let cleaned = clean_text_str(text, MAX_API_CHARS);
    if cleaned.is_empty() {
        return Err("API event missing api name".to_string());
    }
    if !cleaned
        .chars()
        .all(|ch| ch.is_alphanumeric() || matches!(ch, '.' | '_' | '-' | ':'))
    {
        return Err("api name contains unsupported characters".to_string());
    }
    Ok(cleaned)
}

// ------------------------------------------------------------------ glob match

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut memo: HashMap<(usize, usize), bool> = HashMap::new();
    fn go(
        p: &[char],
        t: &[char],
        pi: usize,
        ti: usize,
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(value) = memo.get(&(pi, ti)) {
            return *value;
        }
        let result = if pi == p.len() {
            ti == t.len()
        } else {
            match p[pi] {
                '*' => {
                    let mut matched = go(p, t, pi + 1, ti, memo);
                    if !matched && ti < t.len() {
                        matched = go(p, t, pi, ti + 1, memo);
                    }
                    matched
                }
                '?' => ti < t.len() && go(p, t, pi + 1, ti + 1, memo),
                '[' => {
                    if let Some(end) = find_class_end(p, pi + 1) {
                        if ti < t.len() && class_match(p, pi + 1, end, t[ti]) {
                            go(p, t, end + 1, ti + 1, memo)
                        } else {
                            false
                        }
                    } else {
                        ti < t.len() && t[ti] == '[' && go(p, t, pi + 1, ti + 1, memo)
                    }
                }
                other => ti < t.len() && t[ti] == other && go(p, t, pi + 1, ti + 1, memo),
            }
        };
        memo.insert((pi, ti), result);
        result
    }
    fn find_class_end(pattern: &[char], start: usize) -> Option<usize> {
        let mut index = start;
        if index < pattern.len() && (pattern[index] == '!' || pattern[index] == '^') {
            index += 1;
        }
        if index < pattern.len() && pattern[index] == ']' {
            index += 1;
        }
        while index < pattern.len() {
            if pattern[index] == ']' {
                return Some(index);
            }
            index += 1;
        }
        None
    }
    fn class_match(pattern: &[char], start: usize, end: usize, ch: char) -> bool {
        let mut index = start;
        let negate = if index < end && (pattern[index] == '!' || pattern[index] == '^') {
            index += 1;
            true
        } else {
            false
        };
        let mut matched = false;
        while index < end {
            if index + 2 < end && pattern[index + 1] == '-' {
                if pattern[index] <= ch && ch <= pattern[index + 2] {
                    matched = true;
                }
                index += 3;
            } else {
                if pattern[index] == ch {
                    matched = true;
                }
                index += 1;
            }
        }
        if negate { !matched } else { matched }
    }
    go(&p, &t, 0, 0, &mut memo)
}

fn basename_matches(image: &str, patterns: &[String]) -> bool {
    let normalized = image.replace('/', "\\");
    let basename = normalized.rsplit('\\').next().unwrap_or("").to_lowercase();
    if basename.is_empty() {
        return false;
    }
    patterns.iter().any(|pattern| glob_match(pattern, &basename))
}

fn normalize_patterns(value: Option<&Value>, name: &str) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items: Vec<&Value> = match value {
        Value::String(_) => vec![value],
        Value::Array(rows) => rows.iter().collect(),
        _ => return Err(format!("{name} must be a string or list of strings")),
    };
    if items.len() > 128 {
        return Err(format!("{name} has too many entries"));
    }
    let mut result: Vec<String> = Vec::new();
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(format!("{name} must be a string or list of strings"));
        };
        let cleaned = clean_text_str(text, MAX_IMAGE_CHARS).replace('/', "\\").to_lowercase();
        if cleaned.is_empty() {
            return Err(format!("{name} contains an empty pattern"));
        }
        if !result.contains(&cleaned) {
            result.push(cleaned);
        }
    }
    Ok(result)
}

// ------------------------------------------------------------------ context

#[derive(Debug, Clone)]
struct Normalized {
    source: String,
    time: String,
    blocked: bool,
    synchronous: bool,
    caller_pid: u32,
    caller_image: String,
    caller_create_time: u64,
    caller_ppid: u32,
    kernel_caller: bool,
    target_pid: u32,
    target_image: String,
    target_create_time: u64,
    desired_access: u32,
    remote: bool,
    protection: u32,
    size: u64,
    address: String,
    api_name: String,
    operation: String,
    family: String,
    api_executable: bool,
    api_writable: bool,
    command_line: String,
    hook_id: u32,
    thread_id: u32,
    module: String,
    registry_path: String,
    value_name: String,
    value_data: String,
    service_name: String,
    service_binary: String,
    creation_flags: u32,
    parent_pid: u32,
    privilege_mask: u32,
    privilege_count: u32,
    disable_all: bool,
    token_information_class: u32,
    pipe_name: String,
    driver_service: String,
    driver_path: String,
    file_path: String,
    file_target: String,
    registry_target: String,
    ioctl_code: u32,
    information_class: u32,
    information_value: u64,
    url: String,
    network_host: String,
    network_port: u16,
    service_action: String,
    service_control: u32,
    user_name: String,
}

impl Normalized {
    fn to_json(&self) -> Value {
        let mut labels = vec![
            json!("api-guard"),
            json!(format!("api:{}", self.api_name)),
            json!(format!("op:{}", self.operation)),
        ];
        if self.remote {
            labels.push(json!("remote"));
        }
        if self.api_executable && self.api_writable {
            labels.push(json!("rwx"));
        }
        if self.kernel_caller {
            labels.push(json!("kernel-caller"));
        }
        json!({
            "event": API_CALL_EVENT,
            "source": self.source,
            "category": category_for(&self.family),
            "action": if self.blocked { "api_blocked" } else { "api_call" },
            "subject": {
                "pid": self.caller_pid,
                "image": self.caller_image,
                "create_time": self.caller_create_time,
                "kernel_caller": self.kernel_caller,
                "ppid": self.caller_ppid,
            },
            "object": {
                "target_pid": self.target_pid,
                "target_image": self.target_image,
                "target_create_time": self.target_create_time,
                "desired_access": self.desired_access,
                "remote": self.remote,
                "protection": self.protection,
                "size": self.size,
                "address": self.address,
                "blocked": self.blocked,
                "synchronous": self.synchronous,
                "command_line": self.command_line,
                "hook_id": self.hook_id,
                "thread_id": self.thread_id,
                "module": self.module,
                "registry_path": self.registry_path,
                "value_name": self.value_name,
                "value_data": self.value_data,
                "service_name": self.service_name,
                "service_binary": self.service_binary,
                "creation_flags": self.creation_flags,
                "parent_pid": self.parent_pid,
                "privilege_mask": self.privilege_mask,
                "privilege_count": self.privilege_count,
                "disable_all": self.disable_all,
                "token_information_class": self.token_information_class,
                "pipe_name": self.pipe_name,
                "driver_service": self.driver_service,
                "driver_path": self.driver_path,
                "file_path": self.file_path,
                "file_target": self.file_target,
                "registry_target": self.registry_target,
                "ioctl_code": self.ioctl_code,
                "information_class": self.information_class,
                "information_value": self.information_value,
                "url": self.url,
                "network_host": self.network_host,
                "network_port": self.network_port,
                "service_action": self.service_action,
                "service_control": self.service_control,
                "user_name": self.user_name,
            },
            "api": {
                "name": self.api_name,
                "operation": self.operation,
                "family": self.family,
                "remote": self.remote,
                "protection": self.protection,
                "protection_executable": self.api_executable,
                "protection_writable": self.api_writable,
                "size": self.size,
                "address": self.address,
            },
            "labels": labels,
            "time": self.time,
        })
    }
}

#[allow(unused_assignments)]
fn normalize_event(raw: &Value) -> Result<Normalized, String> {
    let Some(original) = raw.as_object() else {
        return Err("API event must be an object".to_string());
    };
    let mut object_map: Map<String, Value> = original.clone();
    if let Some(Value::Object(hit)) = original.get("threat_intel") {
        let mut merged = hit.clone();
        merged.insert(
            "synchronous".to_string(),
            original.get("synchronous").cloned().unwrap_or(json!(false)),
        );
        merged.insert(
            "blocked".to_string(),
            original.get("blocked").cloned().unwrap_or(json!(false)),
        );
        object_map = merged;
    }
    for flag in ["synchronous", "blocked", "kernel_caller"] {
        if let Some(value) = object_map.get(flag) {
            if !value.is_boolean() {
                return Err(format!("{flag} must be a boolean"));
            }
        }
    }
    let provider = clean_text(object_map.get("provider"), 256);
    let has_api_escape = ["api", "api_name", "operation"]
        .iter()
        .any(|key| object_map.contains_key(*key));
    let is_etw_ti = provider == PROVIDER_THREAT_INTEL
        || (object_map
            .get("fields")
            .map(Value::is_object)
            .unwrap_or(false)
            && object_map.contains_key("event_id")
            && !has_api_escape);
    let source = {
        let explicit = clean_text(object_map.get("source"), 64);
        if explicit.is_empty() {
            if is_etw_ti {
                "etw-ti".to_string()
            } else {
                "api-monitor".to_string()
            }
        } else {
            explicit
        }
    };
    let raw_time = first_value(&object_map, &["time", "ts", "timestamp"]);
    let time_text = match raw_time {
        Some(Value::String(_)) => clean_text(raw_time, 64),
        _ => String::new(),
    };
    let blocked = object_map.get("blocked") == Some(&Value::Bool(true));
    let synchronous = object_map.get("synchronous") == Some(&Value::Bool(true));

    let mut caller_pid: u32 = 0;
    let mut target_pid: u32 = 0;
    let mut caller_image = String::new();
    let mut target_image = String::new();
    let mut caller_create_time: u64 = 0;
    let mut target_create_time: u64 = 0;
    let mut desired_access: u32 = 0;
    let mut protection: u32 = 0;
    let mut size: u64 = 0;
    let mut address = String::new();
    let mut operation = String::new();
    let mut family = "other".to_string();
    let mut api_name = String::new();
    let mut kernel_caller = object_map.get("kernel_caller") == Some(&Value::Bool(true));
    let declared_remote = object_map.get("remote").and_then(Value::as_bool);

    if is_etw_ti {
        let event_id = py_string(object_map.get("event_id").unwrap_or(&Value::Null))
            .trim()
            .to_string();
        let mut fields_owned: Option<Map<String, Value>> = None;
        let mut remote_row: Option<(&'static str, &'static str, &'static str, bool)> = None;
        let cleaned_event_id = event_id.as_str();
        if ETW_TI_LOCAL.contains(&cleaned_event_id) {
            operation = "local".to_string();
            family = "local".to_string();
            api_name = "LocalApiCall".to_string();
        } else {
            remote_row = match cleaned_event_id {
                "1" => Some(("NtAllocateVirtualMemory", "alloc", "memory", false)),
                "2" => Some(("NtProtectVirtualMemory", "protect", "memory", false)),
                "3" => Some(("NtMapViewOfSection", "mapview", "memory", false)),
                "4" => Some(("NtQueueApcThread", "apc", "thread", false)),
                "5" => Some(("NtSetContextThread", "set_context", "thread", false)),
                "13" => Some(("NtReadVirtualMemory", "read", "memory", false)),
                "14" => Some(("NtWriteVirtualMemory", "write", "memory", false)),
                "21" => Some(("NtAllocateVirtualMemory", "alloc", "memory", true)),
                "22" => Some(("NtProtectVirtualMemory", "protect", "memory", true)),
                "23" => Some(("NtMapViewOfSection", "mapview", "memory", true)),
                "24" => Some(("NtQueueApcThread", "apc", "thread", true)),
                "25" => Some(("NtSetContextThread", "set_context", "thread", true)),
                _ => None,
            };
            if let Some((canonical, op, fam, is_kernel)) = remote_row {
                api_name = canonical.to_string();
                operation = op.to_string();
                family = fam.to_string();
                kernel_caller = is_kernel;
            } else {
                return Err(format!("unsupported ETW-TI event_id {event_id:?}"));
            }
        }
        let fields: &Map<String, Value> =
            if let Some(value) = object_map.get("fields").and_then(Value::as_object) {
                value
            } else if ["calling_pid", "target_pid", "operation"]
                .iter()
                .any(|key| object_map.contains_key(*key))
            {
                let mut built = Map::new();
                built.insert(
                    "CallingProcessId".to_string(),
                    object_map.get("calling_pid").cloned().unwrap_or(Value::Null),
                );
                built.insert(
                    "TargetProcessId".to_string(),
                    object_map.get("target_pid").cloned().unwrap_or(Value::Null),
                );
                built.insert(
                    "CallingProcessName".to_string(),
                    object_map.get("calling_process").cloned().unwrap_or(Value::Null),
                );
                built.insert(
                    "TargetProcessName".to_string(),
                    object_map.get("target_process").cloned().unwrap_or(Value::Null),
                );
                built.insert(
                    "CallingProcessCreateTime".to_string(),
                    object_map
                        .get("calling_create_time")
                        .cloned()
                        .unwrap_or(Value::Null),
                );
                built.insert(
                    "TargetProcessCreateTime".to_string(),
                    object_map
                        .get("target_create_time")
                        .cloned()
                        .unwrap_or(Value::Null),
                );
                built.insert(
                    "BaseAddress".to_string(),
                    object_map.get("address").cloned().unwrap_or(Value::Null),
                );
                built.insert(
                    "RegionSize".to_string(),
                    object_map.get("size").cloned().unwrap_or(Value::Null),
                );
                built.insert(
                    "ProtectionMask".to_string(),
                    object_map.get("protection").cloned().unwrap_or(Value::Null),
                );
                built.insert(
                    "DesiredAccess".to_string(),
                    object_map.get("desired_access").cloned().unwrap_or(Value::Null),
                );
                fields_owned = Some(built);
                fields_owned.as_ref().unwrap()
            } else {
                return Err("ETW-TI event missing fields object".to_string());
            };
        let caller_value = first_truthy(
            fields,
            &["CallingProcessId", "CallerProcessId", "SourceProcessId"],
        )
        .or_else(|| first_truthy(&object_map, &["process_id"]));
        caller_pid = uint_value(caller_value, 32, "CallingProcessId")? as u32;
        let target_text = field_text(fields, &["TargetProcessId", "TargetPID"]);
        target_pid = parse_uint_text(&target_text, 32, "TargetProcessId")? as u32;
        caller_image = clean_text_str(
            &field_text(fields, &["CallingProcessName", "SourceImage"]),
            MAX_IMAGE_CHARS,
        );
        target_image = clean_text_str(
            &field_text(fields, &["TargetProcessName", "TargetImage"]),
            MAX_IMAGE_CHARS,
        );
        target_create_time = create_time_value(Some(&Value::String(field_text(
            fields,
            &["TargetProcessCreateTime"],
        ))));
        caller_create_time = create_time_value(Some(&Value::String(field_text(
            fields,
            &["CallingProcessCreateTime", "CallerProcessCreateTime"],
        ))));
        desired_access = parse_uint_text(
            &field_text(fields, &["DesiredAccess", "GrantedAccess", "AccessMask"]),
            32,
            "DesiredAccess",
        )? as u32;
        protection = parse_uint_text(
            &field_text(fields, &["ProtectionMask", "Protection"]),
            32,
            "ProtectionMask",
        )? as u32;
        size = parse_uint_text(
            &field_text(fields, &["RegionSize", "Size"]),
            64,
            "RegionSize",
        )?;
        address = clean_text(
            Some(&Value::String(field_text(
                fields,
                &["BaseAddress", "Address"],
            ))),
            32,
        );
        let caller_type = field_text(fields, &["CallerType"]).trim().to_lowercase();
        if matches!(
            caller_type.as_str(),
            "kernel" | "kernelmode" | "system" | "1" | "true" | "yes"
        ) {
            kernel_caller = true;
        }
    } else {
        let empty_map = Map::new();
        let subject = object_map
            .get("subject")
            .and_then(Value::as_object)
            .unwrap_or(&empty_map);
        let object = object_map
            .get("object")
            .and_then(Value::as_object)
            .unwrap_or(&empty_map);
        let api_raw = first_truthy(&object_map, &["api", "api_name", "name"])
            .or_else(|| first_truthy(subject, &["api"]));
        let api_value = match api_raw {
            Some(Value::Object(map)) => {
                first_truthy(map, &["name", "api"]).unwrap_or(api_raw.unwrap())
            }
            other => other.unwrap_or(&Value::Null),
        };
        let api_text = clean_text(Some(api_value), MAX_API_CHARS);
        if api_text.is_empty() {
            return Err("API event missing api name".to_string());
        }
        if let Some((canonical, op, fam)) = lookup_api(&api_text) {
            api_name = canonical.to_string();
            operation = op.to_string();
            family = fam.to_string();
        } else {
            api_name = normalize_api_name(&api_text)?;
            let raw_op = first_truthy(&object_map, &["operation", "op"])
                .or_else(|| first_truthy(object, &["operation"]));
            let op_text = clean_text(raw_op, 32).to_lowercase();
            operation = if op_text.is_empty() {
                "call".to_string()
            } else {
                op_text
            };
            if !API_OPERATIONS.contains(&operation.as_str()) {
                return Err(format!("unsupported API operation {operation:?}"));
            }
        }
        let explicit_op = clean_text(
            first_truthy(&object_map, &["operation", "op"])
                .or_else(|| first_truthy(object, &["operation"])),
            32,
        )
        .to_lowercase();
        if !explicit_op.is_empty()
            && API_OPERATIONS.contains(&explicit_op.as_str())
            && explicit_op != operation
        {
            if allowed_multi_operation(&api_name, &explicit_op) {
                operation = explicit_op;
            } else {
                return Err(format!(
                    "operation {explicit_op:?} conflicts with API {api_name} ({operation})"
                ));
            }
        }
        let caller_value = first_truthy(
            &object_map,
            &["calling_pid", "caller_pid", "pid", "process_id"],
        )
        .or_else(|| first_truthy(subject, &["pid"]));
        caller_pid = uint_value(caller_value, 32, "pid")? as u32;
        let target_value = first_truthy(&object_map, &["target_pid", "target_process_id"])
            .or_else(|| first_truthy(object, &["target_pid"]));
        target_pid = uint_value(target_value, 32, "target_pid")? as u32;
        caller_image = clean_text(
            first_truthy(
                &object_map,
                &["process_image", "image", "process_name", "caller_image"],
            )
            .or_else(|| first_truthy(subject, &["image"])),
            MAX_IMAGE_CHARS,
        );
        target_image = clean_text(
            first_truthy(&object_map, &["target_image", "target_name"])
                .or_else(|| first_truthy(object, &["target_image"])),
            MAX_IMAGE_CHARS,
        );
        target_create_time = create_time_value(
            first_truthy(&object_map, &["target_create_time"])
                .or_else(|| first_truthy(object, &["target_create_time"])),
        );
        caller_create_time = create_time_value(
            first_truthy(&object_map, &["create_time", "caller_create_time"])
                .or_else(|| first_truthy(subject, &["create_time"])),
        );
        desired_access = uint_value(
            first_truthy(&object_map, &["desired_access", "access"])
                .or_else(|| first_truthy(object, &["desired_access"])),
            32,
            "desired_access",
        )? as u32;
        protection = uint_value(
            first_truthy(&object_map, &["protection", "protection_mask"])
                .or_else(|| first_truthy(object, &["protection"])),
            32,
            "protection",
        )? as u32;
        size = uint_value(
            first_truthy(&object_map, &["size", "region_size"])
                .or_else(|| first_truthy(object, &["size"])),
            64,
            "size",
        )?;
        address = address_text(
            first_truthy(&object_map, &["address", "base_address"])
                .or_else(|| first_truthy(object, &["address"])),
        );
        kernel_caller = object_map.get("kernel_caller") == Some(&Value::Bool(true));
    }

    if caller_pid == 0 && !kernel_caller && operation != "local" {
        return Err("API event missing calling pid".to_string());
    }
    let mut remote = match declared_remote {
        Some(flag) => flag,
        None => target_pid != 0 && caller_pid != 0 && target_pid != caller_pid,
    };
    if operation == "local"
        || (caller_pid != 0 && target_pid != 0 && caller_pid == target_pid)
    {
        remote = false;
    }

    let empty_map = Map::new();
    let subject = object_map
        .get("subject")
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);
    let nested_object = object_map
        .get("object")
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);
    let caller_ppid = uint_value(
        first_truthy(&object_map, &["ppid", "caller_parent_pid", "subject_parent_pid"])
            .or_else(|| first_truthy(subject, &["ppid", "parent_pid"])),
        32,
        "ppid",
    )? as u32;
    let command_line = clean_text(
        first_truthy(
            &object_map,
            &["command_line", "cmdline", "command", "process_command_line"],
        )
        .or_else(|| first_truthy(nested_object, &["command_line"]))
        .or_else(|| first_truthy(subject, &["command_line"])),
        MAX_COMMAND_CHARS,
    );
    let hook_id = uint_value(
        first_truthy(&object_map, &["hook_id", "id_hook"])
            .or_else(|| first_truthy(nested_object, &["hook_id"])),
        32,
        "hook_id",
    )? as u32;
    let thread_id = uint_value(
        first_truthy(&object_map, &["thread_id", "hook_thread_id", "tid"])
            .or_else(|| first_truthy(nested_object, &["thread_id"])),
        32,
        "thread_id",
    )? as u32;
    let module = clean_text(
        first_truthy(&object_map, &["module", "module_path", "dll", "hook_module"])
            .or_else(|| first_truthy(nested_object, &["module"])),
        MAX_IMAGE_CHARS,
    );
    let registry_path = clean_text(
        first_truthy(&object_map, &["registry_path", "key_path"])
            .or_else(|| first_truthy(nested_object, &["registry_path"])),
        MAX_IMAGE_CHARS,
    );
    let value_name = clean_text(
        first_truthy(&object_map, &["value_name"])
            .or_else(|| first_truthy(nested_object, &["value_name"])),
        256,
    );
    let value_data = clean_text(
        first_truthy(&object_map, &["value_data"])
            .or_else(|| first_truthy(nested_object, &["value_data"])),
        1024,
    );
    let service_name = clean_text(
        first_truthy(&object_map, &["service_name"])
            .or_else(|| first_truthy(nested_object, &["service_name"])),
        256,
    );
    let service_binary = clean_text(
        first_truthy(&object_map, &["service_binary", "binary_path", "service_path"])
            .or_else(|| first_truthy(nested_object, &["service_binary"])),
        1024,
    );
    let creation_flags = uint_value(
        first_truthy(&object_map, &["creation_flags"])
            .or_else(|| first_truthy(nested_object, &["creation_flags"])),
        32,
        "creation_flags",
    )? as u32;
    let parent_pid = uint_value(
        first_truthy(&object_map, &["parent_pid"])
            .or_else(|| first_truthy(nested_object, &["parent_pid"])),
        32,
        "parent_pid",
    )? as u32;
    let privilege_mask = uint_value(
        first_truthy(&object_map, &["privilege_mask"])
            .or_else(|| first_truthy(nested_object, &["privilege_mask"])),
        32,
        "privilege_mask",
    )? as u32;
    let privilege_count = uint_value(
        first_truthy(&object_map, &["privilege_count"])
            .or_else(|| first_truthy(nested_object, &["privilege_count"])),
        32,
        "privilege_count",
    )? as u32;
    let disable_all = first_truthy(&object_map, &["disable_all"])
        .or_else(|| first_truthy(nested_object, &["disable_all"]))
        == Some(&Value::Bool(true));
    let token_information_class = uint_value(
        first_truthy(&object_map, &["token_information_class"])
            .or_else(|| first_truthy(nested_object, &["token_information_class"])),
        32,
        "token_information_class",
    )? as u32;
    let pipe_name = first_truthy(&object_map, &["pipe_name", "named_pipe", "pipe"])
        .or_else(|| first_truthy(nested_object, &["pipe_name"]))
        .and_then(Value::as_str)
        .map(canonical_pipe_name)
        .unwrap_or_default();
    let driver_service = first_truthy(&object_map, &["driver_service"])
        .or_else(|| first_truthy(nested_object, &["driver_service"]))
        .and_then(Value::as_str)
        .map(|text| clean_text_str(text, 256))
        .unwrap_or_default();
    let driver_path = first_truthy(&object_map, &["driver_path", "image_path"])
        .or_else(|| first_truthy(nested_object, &["driver_path"]))
        .and_then(Value::as_str)
        .map(|text| clean_text_str(text, 1024))
        .unwrap_or_default();
    let file_path = first_truthy(&object_map, &["file_path"])
        .or_else(|| first_truthy(nested_object, &["file_path"]))
        .and_then(Value::as_str)
        .map(|text| clean_text_str(text, 1024))
        .unwrap_or_default();
    let file_target = first_truthy(&object_map, &["file_target"])
        .or_else(|| first_truthy(nested_object, &["file_target"]))
        .and_then(Value::as_str)
        .map(|text| clean_text_str(text, 1024))
        .unwrap_or_default();
    let registry_target = first_truthy(&object_map, &["registry_target"])
        .or_else(|| first_truthy(nested_object, &["registry_target"]))
        .and_then(Value::as_str)
        .map(|text| clean_text_str(text, 512))
        .unwrap_or_default();
    let ioctl_code = uint_value(
        first_truthy(&object_map, &["ioctl_code"])
            .or_else(|| first_truthy(nested_object, &["ioctl_code"])),
        32,
        "ioctl_code",
    )? as u32;
    let information_class = uint_value(
        first_truthy(&object_map, &["information_class"])
            .or_else(|| first_truthy(nested_object, &["information_class"])),
        32,
        "information_class",
    )? as u32;
    let information_value = uint_value(
        first_truthy(&object_map, &["information_value"])
            .or_else(|| first_truthy(nested_object, &["information_value"])),
        64,
        "information_value",
    )?;
    let url = first_truthy(&object_map, &["url"])
        .or_else(|| first_truthy(nested_object, &["url"]))
        .and_then(Value::as_str)
        .map(|text| clean_text_str(text, 2048))
        .unwrap_or_default();
    let network_host = first_truthy(&object_map, &["network_host"])
        .or_else(|| first_truthy(nested_object, &["network_host"]))
        .and_then(Value::as_str)
        .map(|text| clean_text_str(text, 512))
        .unwrap_or_default();
    let network_port = uint_value(
        first_truthy(&object_map, &["network_port"])
            .or_else(|| first_truthy(nested_object, &["network_port"])),
        16,
        "network_port",
    )? as u16;
    let service_action = first_truthy(&object_map, &["service_action"])
        .or_else(|| first_truthy(nested_object, &["service_action"]))
        .and_then(Value::as_str)
        .map(|text| clean_text_str(text, 32).to_lowercase())
        .unwrap_or_default();
    let service_control = uint_value(
        first_truthy(&object_map, &["service_control"])
            .or_else(|| first_truthy(nested_object, &["service_control"])),
        32,
        "service_control",
    )? as u32;
    let user_name = first_truthy(&object_map, &["user_name"])
        .or_else(|| first_truthy(nested_object, &["user_name"]))
        .and_then(Value::as_str)
        .map(|text| clean_text_str(text, 256))
        .unwrap_or_default();

    let protection_base = protection & PROTECTION_BASE_MASK;
    let api_executable = protection_base & EXEC_PROTECTIONS != 0;
    let api_writable = protection_base & WRITE_PROTECTIONS != 0;

    Ok(Normalized {
        source,
        time: time_text,
        blocked,
        synchronous,
        caller_pid,
        caller_image,
        caller_create_time,
        caller_ppid,
        kernel_caller,
        target_pid,
        target_image,
        target_create_time,
        desired_access,
        remote,
        protection,
        size,
        address,
        api_name,
        operation,
        family,
        api_executable,
        api_writable,
        command_line,
        hook_id,
        thread_id,
        module,
        registry_path,
        value_name,
        value_data,
        service_name,
        service_binary,
        creation_flags,
        parent_pid,
        privilege_mask,
        privilege_count,
        disable_all,
        token_information_class,
        pipe_name,
        driver_service,
        driver_path,
        file_path,
        file_target,
        registry_target,
        ioctl_code,
        information_class,
        information_value,
        url,
        network_host,
        network_port,
        service_action,
        service_control,
        user_name,
    })
}

pub fn normalize(raw: &Value) -> Result<Value, String> {
    Ok(normalize_event(raw)?.to_json())
}

// ------------------------------------------------------------------ engine

#[derive(Debug, Clone)]
struct Policy {
    mode: String,
    window_s: f64,
    cooldown_s: f64,
    auto_terminate: bool,
    allow_images: Vec<String>,
    allow_pids: Vec<u32>,
    credential_targets: Vec<String>,
    privileged_targets: Vec<String>,
    detectors: Vec<Detector>,
    allow_kernel_callers: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: "monitor".to_string(),
            window_s: 15.0,
            cooldown_s: 60.0,
            auto_terminate: false,
            allow_images: Vec::new(),
            allow_pids: Vec::new(),
            credential_targets: vec!["lsass.exe".to_string()],
            privileged_targets: vec![
                "lsass.exe".to_string(),
                "winlogon.exe".to_string(),
                "services.exe".to_string(),
                "wininit.exe".to_string(),
            ],
            detectors: vec![
                Detector::RemoteInjection,
                Detector::ThreadHijack,
                Detector::ProcessHollowing,
                Detector::CredentialAccess,
                Detector::ExecMemory,
                Detector::TokenAbuse,
                Detector::TokenPrivilegeAbuse,
                Detector::GlobalHook,
                Detector::ShadowCopyAbuse,
                Detector::PersistenceAbuse,
                Detector::DefenseTamper,
                Detector::UacBypass,
                Detector::ScheduledTaskAbuse,
                Detector::ComHijack,
                Detector::NamedPipeAbuse,
                Detector::ProcessTerminationAbuse,
                Detector::DriverLoadAbuse,
                Detector::BehaviorContextChain,
                Detector::FileTamperAbuse,
                Detector::DllSideLoadAbuse,
                Detector::EvasionAbuse,
                Detector::NetworkDownloadAbuse,
            ],
            allow_kernel_callers: false,
        }
    }
}

impl Policy {
    fn to_json(&self) -> Value {
        json!({
            "mode": self.mode,
            "window_s": self.window_s,
            "cooldown_s": self.cooldown_s,
            "auto_terminate": self.auto_terminate,
            "allow_images": self.allow_images,
            "allow_pids": self.allow_pids,
            "credential_targets": self.credential_targets,
            "privileged_targets": self.privileged_targets,
            "detectors": self.detectors.iter().map(|item| item.name()).collect::<Vec<_>>(),
            "allow_kernel_callers": self.allow_kernel_callers,
        })
    }

    fn configure(&mut self, patch: &Value) -> Result<(), String> {
        let Some(patch) = patch.as_object() else {
            return Err("API guard policy must be an object".to_string());
        };
        let allowed = [
            "mode",
            "window_s",
            "cooldown_s",
            "auto_terminate",
            "allow_images",
            "allow_pids",
            "credential_targets",
            "privileged_targets",
            "detectors",
            "allow_kernel_callers",
        ];
        let unknown: Vec<String> = patch
            .keys()
            .filter(|key| !allowed.contains(&key.as_str()))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            let mut sorted = unknown;
            sorted.sort();
            return Err(format!("unknown API guard policy keys: {sorted:?}"));
        }
        let mut next = self.clone();
        if let Some(value) = patch.get("mode") {
            let mode = py_string(value).trim().to_lowercase();
            if mode != "monitor" && mode != "protect" {
                return Err("mode must be monitor or protect".to_string());
            }
            next.mode = mode;
        }
        if let Some(value) = patch.get("window_s") {
            next.window_s = bounded_number(value, "window_s", 1.0, MAX_WINDOW_SECONDS)?;
        }
        if let Some(value) = patch.get("cooldown_s") {
            next.cooldown_s = bounded_number(value, "cooldown_s", 0.0, MAX_COOLDOWN_SECONDS)?;
        }
        if let Some(value) = patch.get("auto_terminate") {
            next.auto_terminate = require_bool(value, "auto_terminate")?;
        }
        if let Some(value) = patch.get("allow_kernel_callers") {
            next.allow_kernel_callers = require_bool(value, "allow_kernel_callers")?;
        }
        if let Some(value) = patch.get("allow_images") {
            next.allow_images = normalize_patterns(Some(value), "allow_images")?;
        }
        if let Some(value) = patch.get("credential_targets") {
            let patterns = normalize_patterns(Some(value), "credential_targets")?;
            if patterns.is_empty() {
                return Err("credential_targets must not be empty".to_string());
            }
            next.credential_targets = patterns;
        }
        if let Some(value) = patch.get("privileged_targets") {
            let patterns = normalize_patterns(Some(value), "privileged_targets")?;
            if patterns.is_empty() {
                return Err("privileged_targets must not be empty".to_string());
            }
            next.privileged_targets = patterns;
        }
        if let Some(value) = patch.get("allow_pids") {
            next.allow_pids = parse_allow_pids(value)?;
        }
        if let Some(value) = patch.get("detectors") {
            next.detectors = parse_detectors(value)?;
        }
        *self = next;
        Ok(())
    }
}

fn bounded_number(value: &Value, name: &str, minimum: f64, maximum: f64) -> Result<f64, String> {
    let number = match value {
        Value::Number(number) => number.as_f64(),
        _ => None,
    }
    .ok_or_else(|| format!("{name} must be a number"))?;
    if !number.is_finite() || number < minimum || number > maximum {
        return Err(format!("{name} must be in [{minimum}, {maximum}]"));
    }
    Ok(number)
}

fn require_bool(value: &Value, name: &str) -> Result<bool, String> {
    value
        .as_bool()
        .ok_or_else(|| format!("{name} must be a boolean"))
}

fn parse_allow_pids(value: &Value) -> Result<Vec<u32>, String> {
    let items: Vec<&Value> = match value {
        Value::Number(_) => vec![value],
        Value::Array(rows) => rows.iter().collect(),
        _ => return Err("allow_pids must be a list of <=256 PIDs".to_string()),
    };
    if items.len() > 256 {
        return Err("allow_pids must be a list of <=256 PIDs".to_string());
    }
    let mut pids: Vec<u32> = Vec::new();
    for item in items {
        let parsed = match item {
            Value::Number(number) if number.is_u64() => number.as_u64().unwrap_or(0),
            Value::Number(number) if number.is_i64() => {
                let signed = number.as_i64().unwrap_or(0);
                if signed < 1 {
                    return Err("allow_pids entry must be an integer in [1, 4294967295]".to_string());
                }
                signed as u64
            }
            _ => {
                return Err("allow_pids entry must be an integer in [1, 4294967295]".to_string());
            }
        };
        if parsed == 0 || parsed > u64::from(u32::MAX) {
            return Err("allow_pids entry must be an integer in [1, 4294967295]".to_string());
        }
        if !pids.contains(&(parsed as u32)) {
            pids.push(parsed as u32);
        }
    }
    Ok(pids)
}

fn parse_detectors(value: &Value) -> Result<Vec<Detector>, String> {
    let items: Vec<&Value> = match value {
        Value::String(_) => vec![value],
        Value::Array(rows) => rows.iter().collect(),
        _ => return Err("detectors must be a non-empty list".to_string()),
    };
    if items.is_empty() {
        return Err("detectors must be a non-empty list".to_string());
    }
    let mut selected: Vec<Detector> = Vec::new();
    for item in items {
        let Some(name) = item.as_str() else {
            return Err("detectors entries must be strings".to_string());
        };
        let Some(detector) = Detector::parse(name) else {
            return Err(format!("unknown detector {name:?}"));
        };
        if !selected.contains(&detector) {
            selected.push(detector);
        }
    }
    Ok(selected)
}

#[derive(Debug, Clone)]
struct HistEvent {
    time: f64,
    op: String,
    api: String,
    executable: bool,
    writable: bool,
}

impl HistEvent {
    fn from_context(context: &Normalized, now: f64) -> Self {
        Self {
            time: now,
            op: context.operation.clone(),
            api: context.api_name.clone(),
            executable: context.api_executable,
            writable: context.api_writable,
        }
    }
}

#[derive(Default)]
struct TargetState {
    history: VecDeque<HistEvent>,
    last_used: u64,
}

#[derive(Default)]
struct ActorState {
    targets: HashMap<u32, TargetState>,
    last_used: u64,
}

#[derive(Clone)]
struct BehaviorContext {
    score: f64,
    depth: u32,
    root_pid: u32,
    detectors: Vec<String>,
    expires: f64,
    last_used: u64,
}

#[derive(Default)]
struct Stats {
    events: u64,
    invalid: u64,
    allowlisted: u64,
    suppressed_allowlisted: u64,
    suppressed_cooldown: u64,
    findings: u64,
    detector_counts: [u64; 22],
}

impl Stats {
    fn to_json(&self) -> Value {
        let mut counts = Map::new();
        for detector in [
            Detector::RemoteInjection,
            Detector::ThreadHijack,
            Detector::ProcessHollowing,
            Detector::CredentialAccess,
            Detector::ExecMemory,
            Detector::TokenAbuse,
            Detector::TokenPrivilegeAbuse,
            Detector::GlobalHook,
            Detector::ShadowCopyAbuse,
            Detector::PersistenceAbuse,
            Detector::DefenseTamper,
            Detector::UacBypass,
            Detector::ScheduledTaskAbuse,
            Detector::ComHijack,
            Detector::NamedPipeAbuse,
            Detector::ProcessTerminationAbuse,
            Detector::DriverLoadAbuse,
            Detector::BehaviorContextChain,
            Detector::FileTamperAbuse,
            Detector::DllSideLoadAbuse,
            Detector::EvasionAbuse,
            Detector::NetworkDownloadAbuse,
        ] {
            counts.insert(
                detector.name().to_string(),
                json!(self.detector_counts[detector.index()]),
            );
        }
        json!({
            "events": self.events,
            "invalid": self.invalid,
            "allowlisted": self.allowlisted,
            "suppressed_allowlisted": self.suppressed_allowlisted,
            "suppressed_cooldown": self.suppressed_cooldown,
            "findings": self.findings,
            "detector_counts": counts,
        })
    }
}

#[derive(Clone)]
struct Finding {
    detector: Detector,
    severity: &'static str,
    score: f64,
    title: &'static str,
    reason: String,
    caller_pid: u32,
    target_pid: u32,
    target_image: String,
    operations: Vec<String>,
    api_names: Vec<String>,
}

impl Finding {
    fn to_json(&self) -> Value {
        json!({
            "detector": self.detector.name(),
            "severity": self.severity,
            "score": self.score,
            "title": self.title,
            "reason": self.reason,
            "caller_pid": self.caller_pid,
            "target_pid": self.target_pid,
            "target_image": self.target_image,
            "operations": self.operations,
            "api_names": self.api_names,
        })
    }
}

fn py_list(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|item| format!("'{item}'")).collect();
    format!("[{}]", quoted.join(", "))
}

fn suspicious_hook_module(module: &str) -> bool {
    let normalized = module.trim().replace('/', "\\").to_lowercase();
    if normalized.is_empty() {
        return true;
    }
    const NEEDLES: [&str; 6] = [
        "\\temp\\",
        "\\appdata\\local\\temp\\",
        "\\appdata\\roaming\\",
        "\\programdata\\",
        "\\users\\public\\",
        "\\downloads\\",
    ];
    if NEEDLES.iter().any(|needle| normalized.contains(needle)) {
        return true;
    }
    let bytes = normalized.as_bytes();
    let absolute_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\';
    let unc = normalized.starts_with("\\\\");
    !(absolute_drive || unc)
}

fn destructive_shadow_command(command_line: &str) -> bool {
    let lower = command_line.to_lowercase();
    let tokens: Vec<String> = lower
        .split_whitespace()
        .map(|token| token.trim_matches('"').trim_matches('\'').to_string())
        .collect();
    if tokens.is_empty() {
        return false;
    }
    let has_token = |needle: &str| tokens.iter().any(|token| token == needle);
    let has_contains = |needle: &str| tokens.iter().any(|token| token.contains(needle));
    let has_delete = has_token("delete");
    if has_contains("vssadmin") && has_delete && has_contains("shadow") {
        return true;
    }
    if has_contains("wmic") && has_contains("shadowcopy") && has_delete {
        return true;
    }
    if has_contains("wbadmin")
        && has_delete
        && (has_contains("catalog") || has_contains("systemstatebackup"))
    {
        return true;
    }
    if has_contains("reagentc") && has_contains("disable") {
        return true;
    }
    if has_contains("powershell")
        && has_contains("shadowcopy")
        && (has_delete || has_contains("remove-"))
    {
        return true;
    }
    if has_contains("bcdedit") {
        if has_contains("recoveryenabled") && has_token("no") {
            return true;
        }
        if has_contains("bootstatuspolicy") && has_contains("ignoreallfailures") {
            return true;
        }
        if has_token("deletevalue")
            && (has_contains("recoveryenabled") || has_contains("bootstatuspolicy"))
        {
            return true;
        }
    }
    false
}

fn normalize_path_text(value: &str) -> String {
    value.trim().replace('/', "\\").to_lowercase()
}

const NAMED_PIPE_PREFIXES: [&str; 7] = [
    "\\\\.\\pipe\\",
    "\\\\?\\pipe\\",
    "\\??\\pipe\\",
    "\\dosdevices\\pipe\\",
    "\\device\\namedpipe\\",
    "\\??\\device\\namedpipe\\",
    "\\dosdevices\\device\\namedpipe\\",
];

fn canonical_pipe_name(value: &str) -> String {
    let cleaned = clean_text_str(value, 1024).replace('/', "\\");
    if cleaned.is_empty() {
        return String::new();
    }
    let lowered = cleaned.to_lowercase();
    let mut rest = "";
    for prefix in NAMED_PIPE_PREFIXES {
        if lowered.starts_with(prefix) {
            rest = &cleaned[prefix.len()..];
            break;
        }
    }
    if rest.is_empty() {
        return String::new();
    }
    let rest: String = rest
        .chars()
        .filter(|ch| (*ch as u32) >= 0x20 && *ch != '\x7f')
        .collect();
    let rest = rest.trim_matches('\\');
    if rest.is_empty() {
        return String::new();
    }
    let bounded: String = rest.chars().take(480).collect();
    format!("\\\\.\\pipe\\{bounded}")
}

fn payload_is_suspicious(value: &str) -> bool {
    let text = normalize_path_text(value);
    if text.is_empty() {
        return false;
    }
    const PATH_PARTS: [&str; 9] = [
        "\\temp\\",
        "\\appdata\\local\\temp\\",
        "\\appdata\\roaming\\",
        "\\programdata\\",
        "\\users\\public\\",
        "\\downloads\\",
        "\\windows\\temp\\",
        "\\$recycle.bin\\",
        "\\recycler\\",
    ];
    if PATH_PARTS.iter().any(|part| text.contains(part)) {
        return true;
    }
    const LOLBINS: [&str; 14] = [
        "powershell",
        "pwsh",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "regsvr32",
        "msiexec",
        "cmd.exe /c",
        "cmd.exe /k",
        "http://",
        "https://",
        "bitsadmin",
        "certutil",
    ];
    LOLBINS.iter().any(|marker| text.contains(marker))
}

fn persistence_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    let kernel_event = context.source == "dreamav-api-guard-kernel";
    if context.operation == "registry_set" {
        let path = normalize_path_text(&context.registry_path);
        let value = context
            .value_name
            .trim()
            .trim_matches('"')
            .to_lowercase();
        let data = context.value_data.as_str();
        let lower_data = data.trim().to_lowercase();
        let suspicious = payload_is_suspicious(data);
        if path.is_empty() {
            return None;
        }
        if path.ends_with("\\winlogon")
            && matches!(value.as_str(), "shell" | "userinit" | "taskman" | "vmapplet")
        {
            if kernel_event {
                return Some((
                    "high",
                    "登录进程配置变更（内核 API 拦截）",
                    format!("内核 API 拦截到 Winlogon\\{value} 写入"),
                ));
            }
            let abnormal = suspicious
                || (value == "shell" && !lower_data.is_empty() && lower_data != "explorer.exe")
                || (value == "userinit" && !lower_data.contains("userinit.exe"))
                || (value == "taskman" && !lower_data.is_empty());
            if abnormal {
                let shown = if data.is_empty() { "(空)" } else { data };
                return Some((
                    "critical",
                    "登录进程劫持持久化",
                    format!("写入 Winlogon\\{value} 启动项且内容异常：{shown}"),
                ));
            }
        }
        if path.contains("\\image file execution options\\") && value == "debugger" {
            if kernel_event {
                return Some((
                    "critical",
                    "IFEO 调试器劫持持久化",
                    "内核 API 拦截到 IFEO Debugger 写入".to_string(),
                ));
            }
            let high_risk = suspicious
                || [
                    "cmd.exe",
                    "powershell",
                    "wscript",
                    "cscript",
                    "mshta",
                    "rundll32",
                    "regsvr32",
                    "msiexec",
                    "explorer.exe",
                ]
                .iter()
                .any(|marker| lower_data.contains(marker));
            if high_risk {
                let shown = if data.is_empty() { "(空)" } else { data };
                return Some((
                    "critical",
                    "IFEO 调试器劫持持久化",
                    format!("写入 IFEO Debugger 指向高风险载荷：{shown}"),
                ));
            }
        }
        if path.ends_with("\\windows nt\\currentversion\\windows")
            && value == "appinit_dlls"
            && !lower_data.is_empty()
        {
            return Some((
                "high",
                "AppInit_DLLs 注入持久化",
                format!("写入 AppInit_DLLs：{data}"),
            ));
        }
        if path.ends_with("\\environment")
            && value == "userinitmprlogonscript"
            && suspicious
        {
            return Some((
                "high",
                "登录脚本环境变量持久化",
                format!("写入 UserInitMprLogonScript：{data}"),
            ));
        }
        let run_key = path.contains("\\currentversion\\run")
            || path.contains("\\currentversion\\runonce")
            || path.contains("\\currentversion\\runservices")
            || path.contains("\\currentversion\\runservicesonce")
            || path.contains("\\policies\\explorer\\run");
        if run_key {
            if kernel_event {
                return Some((
                    "high",
                    "运行键自启动持久化",
                    format!(
                        "内核 API 拦截到自启动运行键写入 {}\\{}",
                        context.registry_path, context.value_name
                    ),
                ));
            }
            if suspicious {
                return Some((
                    "high",
                    "运行键自启动持久化",
                    format!(
                        "写入自启动运行键 {}\\{}：{data}",
                        context.registry_path, context.value_name
                    ),
                ));
            }
        }
        if path.contains("\\currentversion\\windows")
            && matches!(value.as_str(), "load" | "run")
            && suspicious
        {
            return Some((
                "high",
                "Win.ini 兼容自启动持久化",
                format!("写入 {value} 启动项：{data}"),
            ));
        }
        if path.contains("\\currentcontrolset\\services\\")
            && matches!(value.as_str(), "servicedll" | "imagepath")
        {
            if kernel_event {
                return Some((
                    "high",
                    "服务配置持久化",
                    format!(
                        "内核 API 拦截到服务 {path} 的 {} 写入",
                        context.value_name
                    ),
                ));
            }
            if suspicious {
                return Some((
                    "high",
                    "服务配置持久化",
                    format!(
                        "写入服务 {path} 的 {}：{data}",
                        context.value_name
                    ),
                ));
            }
        }
        return None;
    }
    if context.operation == "service" && payload_is_suspicious(&context.service_binary) {
        let name = if context.service_name.is_empty() {
            "(未知)"
        } else {
            context.service_name.as_str()
        };
        return Some((
            "high",
            "可疑服务持久化",
            format!(
                "创建/配置服务 {name} 指向可疑载荷：{}",
                context.service_binary
            ),
        ));
    }
    None
}

fn destructive_security_command(command_line: &str) -> bool {
    let lower = command_line
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if lower.is_empty() {
        return false;
    }
    let tokens: Vec<String> = lower
        .split_whitespace()
        .map(|token| token.trim_matches('"').trim_matches('\'').to_string())
        .collect();
    let has_token = |needle: &str| tokens.iter().any(|token| token == needle);
    let has_contains = |needle: &str| tokens.iter().any(|token| token.contains(needle));
    const SECURITY_SERVICES: [&str; 10] = [
        "windefend",
        "wdnissvc",
        "wdfilter",
        "wdnisdrv",
        "securityhealthservice",
        "sense",
        "wscsvc",
        "mpssvc",
        "msmpeng",
        "mssense",
    ];
    const SECURITY_PROCESSES: [&str; 5] = [
        "msmpeng.exe",
        "securityhealthservice.exe",
        "senseir.exe",
        "nissrv.exe",
        "mpcmdrun.exe",
    ];
    let security_hit = tokens.iter().any(|token| {
        let normalized = token.replace('/', "\\");
        let basename = normalized.rsplit('\\').next().unwrap_or(&normalized);
        let stripped = basename.strip_suffix(".exe").unwrap_or(basename);
        SECURITY_SERVICES.contains(&stripped)
    }) || SECURITY_PROCESSES.iter().any(|proc_name| lower.contains(proc_name));
    let has_sc = has_token("sc") || tokens.iter().any(|token| token.ends_with("sc.exe"));
    if has_sc
        && (has_token("stop")
            || has_token("delete")
            || has_token("config")
            || has_token("failure"))
        && security_hit
    {
        return true;
    }
    if (has_token("net") || has_token("net.exe")) && has_token("stop") && security_hit {
        return true;
    }
    if has_contains("taskkill")
        && SECURITY_PROCESSES.iter().any(|proc_name| lower.contains(proc_name))
    {
        return true;
    }
    let defender_value = [
        "disableantispyware",
        "disableantivirus",
        "disablerealtimemonitoring",
        "disablebehaviormonitoring",
        "disableioavprotection",
        "disableintrusionpreventionsystem",
        "disableblockatfirstsight",
    ]
    .iter()
    .any(|name| lower.contains(name));
    if (has_token("reg") || has_contains("reg.exe"))
        && has_token("add")
        && (lower.contains("windows defender")
            || defender_value
            || lower.contains("\\exclusions\\")
            || (lower.contains("enablelua") && lower.contains(" /d 0")))
    {
        return true;
    }
    if (has_contains("powershell") || has_contains("pwsh"))
        && (lower.contains("set-mppreference") || lower.contains("add-mppreference"))
        && ["disable", "exclusion", "-mapreporting", "disableantispyware"]
            .iter()
            .any(|marker| lower.contains(marker))
    {
        return true;
    }
    false
}

fn is_under_windows_dir(path: &str) -> bool {
    let normalized_text = normalize_path_text(path);
    let normalized = strip_drive_prefix(&normalized_text);
    normalized.starts_with("\\windows\\")
}

fn strip_drive_prefix(path: &str) -> &str {
    let bytes = path.as_bytes();
    if bytes.len() >= 3 && bytes[1] == b':' && bytes[2] == b'\\' {
        return &path[2..];
    }
    path
}

fn is_windows_owned_path(path: &str) -> bool {
    let normalized_text = normalize_path_text(path);
    let normalized = strip_drive_prefix(&normalized_text);
    normalized.starts_with("\\windows\\")
        || normalized.starts_with("\\program files\\")
        || normalized.starts_with("\\program files (x86)\\")
}

fn is_suspicious_caller_path(caller: &str) -> bool {
    caller.is_empty() || SUSPICIOUS_CALLER_PARTS.iter().any(|part| caller.contains(part))
}

fn is_raw_device_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    for prefix in RAW_DEVICE_PREFIXES {
        if let Some(rest) = path.strip_prefix(prefix) {
            if prefix.ends_with("volume") {
                let first = rest.chars().next();
                if first.is_some()
                    && !matches!(first, Some('{') | Some('0'..='9'))
                {
                    continue;
                }
            }
            return true;
        }
    }
    path.starts_with("\\device\\physicaldrive") || path.starts_with("\\device\\harddisk")
}

fn is_security_registry_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    if path.contains("\\windows defender") || path.contains("\\currentcontrolset\\control\\lsa") {
        return true;
    }
    if path.contains("\\currentcontrolset\\services\\") {
        for service in SECURITY_SERVICES
            .iter()
            .chain(SECURITY_DRIVER_SERVICES.iter())
        {
            if path.contains(&format!("\\services\\{service}")) {
                return true;
            }
        }
    }
    false
}

fn leaf_name(path: &str) -> String {
    path.rsplit('\\').next().unwrap_or(path).to_string()
}

fn file_tamper_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    let operation = context.operation.as_str();
    let api_name = context.api_name.as_str();
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    if operation == "file_delete" || operation == "file_move" {
        let source = normalize_path_text(&context.file_path);
        let target = normalize_path_text(&context.file_target);
        let mut paths: Vec<String> = Vec::new();
        if !source.is_empty() {
            paths.push(source.clone());
        }
        if !target.is_empty() {
            paths.push(target.clone());
        }
        if paths.is_empty() {
            return None;
        }
        let critical_hit = paths.iter().any(|path| {
            CRITICAL_FILE_PARTS.iter().any(|part| path.contains(part))
                || SECURITY_PRODUCT_PARTS
                    .iter()
                    .any(|part| path.contains(part))
        });
        let system_hit = paths.iter().any(|path| {
            SYSTEM_FILE_PARTS.iter().any(|part| path.contains(part))
        });
        if critical_hit && suspicious_caller {
            return Some((
                "critical",
                "关键系统/安全文件被篡改",
                format!(
                    "进程 {} 通过 {api_name} 对关键系统或安全文件执行 {operation}：{}",
                    if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
                    paths[0]
                ),
            ));
        }
        if system_hit && suspicious_caller {
            let action_text = if operation == "file_move" { "移动" } else { "删除" };
            return Some((
                "high",
                "系统文件被删除或移动",
                format!(
                    "来自可疑/未知路径的进程 {} 通过 {api_name} {action_text}系统文件：{}",
                    if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
                    paths.join(" / ")
                ),
            ));
        }
        if operation == "file_move"
            && suspicious_caller
            && is_windows_owned_path(&source)
            && !target.is_empty()
            && SUSPICIOUS_CALLER_PARTS
                .iter()
                .any(|part| target.contains(part))
        {
            return Some((
                "high",
                "系统文件被移出受保护目录",
                format!(
                    "进程 {} 通过 {api_name} 将系统文件 {source} 移动到可疑路径 {target}。",
                    if caller.is_empty() { "(未知映像)" } else { caller.as_str() }
                ),
            ));
        }
        return None;
    }
    if operation == "device_open" {
        let path = normalize_path_text(&context.file_path);
        if !is_raw_device_path(&path) {
            return None;
        }
        let under_windows = is_under_windows_dir(&caller);
        if under_windows && !suspicious_caller {
            return None;
        }
        let write_intent = (context.desired_access & 0xC0000002) != 0;
        let severity = if suspicious_caller || write_intent {
            "critical"
        } else {
            "high"
        };
        return Some((
            severity,
            "原始磁盘设备直接访问",
            format!(
                "进程 {} 通过 {api_name} 打开原始磁盘/卷设备 {path}（desired_access=0x{:X}），可能尝试绕过文件系统读写磁盘扇区。",
                if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
                context.desired_access
            ),
        ));
    }
    if operation == "device_control" {
        if !DESTRUCTIVE_DISK_IOCTLS.contains(&context.ioctl_code) {
            return None;
        }
        if is_under_windows_dir(&caller) && !suspicious_caller {
            return None;
        }
        return Some((
            "critical",
            "破坏性磁盘控制码调用",
            format!(
                "进程 {} 通过 {api_name} 发送破坏性磁盘控制码 0x{:08X}，可能改写分区表、引导扇区或磁盘布局。",
                if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
                context.ioctl_code
            ),
        ));
    }
    None
}

fn dll_side_load_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "module_load" {
        return None;
    }
    let mut module = normalize_path_text(&context.module);
    if module.is_empty() {
        return None;
    }
    for prefix in ["\\\\?\\", "\\??\\"] {
        if let Some(stripped) = module.strip_prefix(prefix) {
            module = stripped.to_string();
            break;
        }
    }
    if !SUSPICIOUS_HOOK_PATH_PARTS
        .iter()
        .any(|part| module.contains(part))
    {
        return None;
    }
    let leaf = leaf_name(&module);
    let caller = normalize_path_text(&context.caller_image);
    let trusted = !caller.is_empty() && is_windows_owned_path(&caller);
    let severity;
    let title;
    if SIDELOAD_DLL_NAMES.iter().any(|name| *name == leaf.as_str()) {
        severity = if trusted { "critical" } else { "high" };
        title = "DLL 侧加载（已知可劫持模块名）";
    } else if trusted {
        severity = "critical";
        title = "可信进程从可疑目录加载 DLL";
    } else {
        return None;
    }
    Some((
        severity,
        title,
        format!(
            "进程 {} 通过 {} 从可疑目录加载模块 {module}。",
            if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
            context.api_name
        ),
    ))
}

fn evasion_abuse_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "defense_evasion" {
        return None;
    }
    let api_name = context.api_name.as_str();
    let info_class = context.information_class;
    let info_value = context.information_value;
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let caller_display = if caller.is_empty() { "(未知映像)" } else { caller.as_str() };
    if api_name == "NtSetInformationThread" && info_class == 17 {
        if !suspicious_caller {
            return None;
        }
        return Some((
            "high",
            "隐藏线程以规避调试/监控",
            format!(
                "来自可疑/未知路径的进程 {caller_display} 调用 NtSetInformationThread(ThreadHideFromDebugger) 隐藏线程，可能用于反调试或规避行为监控。"
            ),
        ));
    }
    if api_name == "NtSetInformationThread" && info_class == 29 {
        if is_under_windows_dir(&caller) && !suspicious_caller {
            return None;
        }
        return Some((
            "high",
            "线程防终止保护设置",
            format!(
                "进程 {caller_display} 设置线程 BreakOnTermination，可能导致调试器/安全工具终止线程时触发系统崩溃。"
            ),
        ));
    }
    if api_name == "NtSetInformationProcess" && info_class == 29 {
        if is_under_windows_dir(&caller) && !suspicious_caller {
            return None;
        }
        return Some((
            "high",
            "进程防终止保护设置",
            format!(
                "进程 {caller_display} 设置 ProcessBreakOnTermination，可能用于对抗安全软件终止处置。"
            ),
        ));
    }
    if api_name == "NtSetInformationProcess" && info_class == 40 {
        if info_value == 0 {
            if is_under_windows_dir(&caller) && !suspicious_caller {
                return None;
            }
            return Some((
                "high",
                "清除进程插桩回调",
                format!(
                    "进程 {caller_display} 通过 NtSetInformationProcess 清除进程插桩回调，可能试图摆脱安全产品/遥测监控。"
                ),
            ));
        }
        if suspicious_caller {
            return Some((
                "high",
                "设置异常进程插桩回调",
                format!(
                    "来自可疑/未知路径的进程 {caller_display} 设置进程插桩回调地址 0x{info_value:X}，可能用于拦截或篡改进程执行流。"
                ),
            ));
        }
    }
    None
}

fn network_abuse_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    let operation = context.operation.as_str();
    let caller = normalize_path_text(&context.caller_image);
    let caller_name = leaf_name(&caller).to_lowercase();
    let caller_display = if caller.is_empty() { "(未知映像)" } else { caller.as_str() };
    if operation == "network_download" {
        let url = context.url.trim().to_lowercase();
        let file_path = normalize_path_text(&context.file_path);
        if url.is_empty() {
            return None;
        }
        let suspicious_caller = is_suspicious_caller_path(&caller)
            || DOWNLOAD_LOLBINS.contains(&caller_name.as_str());
        let target_suspicious = !file_path.is_empty()
            && (SUSPICIOUS_HOOK_PATH_PARTS
                .iter()
                .any(|part| file_path.contains(part))
                || EXECUTABLE_FILE_SUFFIXES
                    .iter()
                    .any(|suffix| file_path.to_lowercase().ends_with(suffix)));
        if suspicious_caller {
            let severity = if target_suspicious
                || DOWNLOAD_LOLBINS.contains(&caller_name.as_str())
            {
                "critical"
            } else {
                "high"
            };
            let target_text = if file_path.is_empty() {
                String::new()
            } else {
                format!(" 到 {file_path}")
            };
            return Some((
                severity,
                "可疑网络载荷下载",
                format!(
                    "进程 {caller_display} 通过 {} 下载 {url}{target_text}。",
                    context.api_name
                ),
            ));
        }
        if target_suspicious && url.starts_with("http://") {
            return Some((
                "high",
                "明文协议下载可执行载荷",
                format!(
                    "进程 {caller_display} 通过 {} 使用非加密 HTTP 下载可执行/脚本载荷到 {file_path}：{url}",
                    context.api_name
                ),
            ));
        }
        return None;
    }
    if operation == "network_connect" {
        if !is_suspicious_caller_path(&caller) {
            return None;
        }
        let port = context.network_port;
        if port == 0 || port == 80 || port == 443 {
            return None;
        }
        let host = if context.network_host.is_empty() {
            "(未知主机)"
        } else {
            context.network_host.as_str()
        };
        return Some((
            "high",
            "可疑进程外联非常规端口",
            format!(
                "来自可疑/未知路径的进程 {caller_display} 通过 {} 连接 {host}:{port}。",
                context.api_name
            ),
        ));
    }
    None
}

fn defense_tamper_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    const DISABLE_VALUES: [&str; 7] = [
        "disableantispyware",
        "disableantivirus",
        "disablerealtimemonitoring",
        "disablebehaviormonitoring",
        "disableioavprotection",
        "disableintrusionpreventionsystem",
        "disableblockatfirstsight",
    ];
    if context.operation == "registry_set" {
        let path = normalize_path_text(&context.registry_path);
        let value = context
            .value_name
            .trim()
            .trim_matches('"')
            .to_lowercase();
        let data = context.value_data.trim().to_lowercase();
        if path.is_empty() {
            return None;
        }
        if is_security_registry_path(&path) {
            let restored_file = normalize_path_text(&context.file_path);
            if !restored_file.is_empty() {
                return Some((
                    "critical",
                    "安全注册表配置被整体恢复",
                    format!(
                        "通过 {} 从文件 {restored_file} 恢复安全相关注册表项 {}。",
                        context.api_name, context.registry_path
                    ),
                ));
            }
            let renamed_target = context.registry_target.trim();
            if !renamed_target.is_empty() {
                return Some((
                    "critical",
                    "安全注册表项被重命名",
                    format!(
                        "通过 {} 将安全注册表项 {} 重命名为 {renamed_target}。",
                        context.api_name, context.registry_path
                    ),
                ));
            }
        }
        if path.contains("\\windows defender")
            && (path.contains("\\exclusions\\") || DISABLE_VALUES.contains(&value.as_str()))
        {
            return Some((
                "critical",
                "Windows Defender 配置篡改",
                format!(
                    "写入安全防护禁用/排除项 {}\\{}={data}",
                    context.registry_path, context.value_name
                ),
            ));
        }
        if path.contains("\\currentcontrolset\\services\\") {
            for service in SECURITY_SERVICES {
                if path.contains(&format!("\\services\\{service}")) {
                    return Some((
                        "critical",
                        "安全服务配置篡改",
                        format!("修改安全服务注册表配置：{}", context.registry_path),
                    ));
                }
            }
        }
        if (path.contains("\\policies\\microsoft\\windowsfirewall")
            || path.contains("\\currentcontrolset\\services\\sharedaccess\\parameters\\firewallpolicy"))
            && (value.starts_with("disable")
                || (value == "enablefirewall" && matches!(data.as_str(), "0" | "false")))
        {
            return Some((
                "critical",
                "防火墙配置篡改",
                format!(
                    "尝试关闭防火墙策略：{}\\{}={data}",
                    context.registry_path, context.value_name
                ),
            ));
        }
        if path.contains("\\policies\\microsoft\\windows\\system")
            || path.contains("\\currentversion\\policies\\system")
        {
            if value == "enablelua" && matches!(data.as_str(), "0" | "false") {
                return Some((
                    "critical",
                    "UAC 配置篡改",
                    "尝试通过 EnableLUA=0 关闭用户账户控制。".to_string(),
                ));
            }
            if value == "enablesmartscreen" && matches!(data.as_str(), "0" | "false") {
                return Some((
                    "high",
                    "SmartScreen 配置篡改",
                    "尝试关闭 SmartScreen 应用与浏览器防护。".to_string(),
                ));
            }
        }
        if path.contains("\\currentcontrolset\\control\\lsa")
            && value == "runasppl"
            && matches!(data.as_str(), "0" | "false")
        {
            return Some((
                "critical",
                "LSA 保护降级",
                "尝试通过 RunAsPPL=0 关闭 LSA 进程保护。".to_string(),
            ));
        }
        return None;
    }
    if context.operation == "registry_delete" {
        let path = normalize_path_text(&context.registry_path);
        let value = context
            .value_name
            .trim()
            .trim_matches('"')
            .to_lowercase();
        if path.is_empty() {
            return None;
        }
        if path.contains("\\currentcontrolset\\services\\") {
            for service in SECURITY_SERVICES {
                if path.contains(&format!("\\services\\{service}")) {
                    let target = if value.is_empty() {
                        context.registry_path.clone()
                    } else {
                        format!("{}\\{}", context.registry_path, value)
                    };
                    return Some((
                        "critical",
                        "安全服务注册项被删除",
                        format!("删除安全服务注册表配置：{target}。"),
                    ));
                }
            }
        }
        if path.contains("\\currentcontrolset\\control\\lsa")
            && (path
                .trim_end_matches('\\')
                .ends_with("\\currentcontrolset\\control\\lsa")
                || value == "runasppl")
        {
            let target = if value.is_empty() {
                context.registry_path.clone()
            } else {
                format!("{}\\{}", context.registry_path, value)
            };
            return Some((
                "critical",
                "LSA 保护配置被删除",
                format!("删除 LSA 进程保护注册表配置：{target}。"),
            ));
        }
        return None;
    }
    if context.operation == "service" {
        let name = context
            .service_name
            .trim()
            .trim_matches('"')
            .to_lowercase();
        let action = if context.service_action.trim().is_empty() {
            "create".to_string()
        } else {
            context.service_action.trim().to_lowercase()
        };
        let control = context.service_control;
        if SECURITY_SERVICES.contains(&name.as_str()) {
            if matches!(action.as_str(), "create" | "config" | "delete") {
                return Some((
                    "critical",
                    "安全服务被创建/重配/删除",
                    format!("尝试通过服务 API 对安全服务执行 {action} 操作：{name}"),
                ));
            }
            if action == "control" && matches!(control, 1 | 2 | 3) {
                let forbidden = match control {
                    1 => "STOP",
                    2 => "PAUSE",
                    3 => "CONTINUE",
                    _ => "",
                };
                return Some((
                    "critical",
                    "安全服务被控制",
                    format!("尝试通过 ControlService({forbidden}) 干扰安全服务：{name}"),
                ));
            }
            return None;
        }
        if matches!(action.as_str(), "config" | "delete")
            && !context.service_binary.trim().is_empty()
            && payload_is_suspicious(&context.service_binary)
        {
            let display = if name.is_empty() { "(未知)" } else { name.as_str() };
            return Some((
                "critical",
                "安全相关服务被指向可疑载荷",
                format!(
                    "服务 {display} 的配置被修改为可疑载荷：{}",
                    context.service_binary
                ),
            ));
        }
        return None;
    }
    if context.operation == "driver_unload" {
        let service = context.driver_service.trim().to_lowercase();
        let caller = normalize_path_text(&context.caller_image);
        let caller_display = if caller.is_empty() {
            "(未知映像)"
        } else {
            caller.as_str()
        };
        if SECURITY_DRIVER_SERVICES.contains(&service.as_str()) {
            return Some((
                "critical",
                "安全/核心驱动被卸载",
                format!(
                    "进程 {caller_display} 通过 {} 尝试卸载安全或核心驱动 {service}。",
                    context.api_name
                ),
            ));
        }
        if is_suspicious_caller_path(&caller) {
            let service_display = if service.is_empty() {
                "(未知服务)"
            } else {
                service.as_str()
            };
            return Some((
                "high",
                "可疑进程卸载内核驱动",
                format!(
                    "来自可疑/未知路径的进程 {caller_display} 通过 {} 卸载内核驱动 {service_display}。",
                    context.api_name
                ),
            ));
        }
        return None;
    }
    if context.operation == "process_create"
        && destructive_security_command(&context.command_line)
    {
        return Some((
            "critical",
            "安全防护组件被命令停用",
            format!(
                "通过进程创建 API 尝试停用/篡改安全防护：{}",
                context.command_line
            ),
        ));
    }
    None
}

fn uac_bypass_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty() || !path.contains("\\software\\classes\\") {
        return None;
    }
    let value = context
        .value_name
        .trim()
        .trim_matches('"')
        .to_lowercase();
    let data = context.value_data.trim();
    let lower_data = data.to_lowercase();
    let kernel_event = context.source == "dreamav-api-guard-kernel";
    if !kernel_event && data.is_empty() && value != "delegateexecute" {
        return None;
    }
    let suspicious = payload_is_suspicious(data)
        || [
            "cmd.exe",
            "cmd /c",
            "powershell",
            "pwsh",
            "mshta",
            "rundll32",
            "regsvr32",
            "wscript",
            "cscript",
            "ms-settings:",
        ]
        .iter()
        .any(|marker| lower_data.contains(marker));
    const COMMAND_SUFFIXES: [&str; 3] = [
        "\\ms-settings\\shell\\open\\command",
        "\\mscfile\\shell\\open\\command",
        "\\folder\\shell\\open\\command",
    ];
    if COMMAND_SUFFIXES
        .iter()
        .any(|suffix| path.ends_with(suffix))
    {
        let (severity, shown) = if kernel_event && data.is_empty() {
            let severity = if path.contains("ms-settings") || path.contains("mscfile") {
                "critical"
            } else {
                "high"
            };
            (severity, "(内核事件未携带值数据)")
        } else {
            let severity = if suspicious || value == "delegateexecute" {
                "critical"
            } else {
                "high"
            };
            let shown = if data.is_empty() { "(空)" } else { data };
            (severity, shown)
        };
        let value_name = if context.value_name.is_empty() {
            "(默认)"
        } else {
            context.value_name.as_str()
        };
        return Some((
            severity,
            "UAC 绕过注册表劫持",
            format!(
                "写入自动提权命令键 {}\\{value_name}={shown}",
                context.registry_path
            ),
        ));
    }
    if path.ends_with("\\exefile\\shell\\runas\\command")
        && (value.is_empty() || value == "(default)")
    {
        let baseline = lower_data.replace(' ', "");
        if baseline == "\"%1\"%*" || baseline == "%1%*" || baseline == "%1" || data.is_empty() {
            return None;
        }
        let suspicious = suspicious || lower_data.contains("\\users\\");
        let severity = if suspicious { "critical" } else { "high" };
        return Some((
            severity,
            "UAC 绕过 runas 命令劫持",
            format!(
                "写入 runas 自动提权命令 {}={data}",
                context.registry_path
            ),
        ));
    }
    None
}

fn scheduled_task_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let raw = context.command_line.as_str();
    let lower = raw
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if lower.is_empty() {
        return None;
    }
    let tokens: Vec<String> = lower
        .split_whitespace()
        .map(|token| token.trim_matches('"').trim_matches('\'').to_string())
        .collect();
    let has_token = |needle: &str| tokens.iter().any(|token| token == needle);
    let is_schtasks = tokens.iter().any(|token| {
        token == "schtasks"
            || token == "schtasks.exe"
            || token.ends_with("\\schtasks")
            || token.ends_with("\\schtasks.exe")
    });
    let suspicious_path = [
        "\\temp\\",
        "\\windows\\temp\\",
        "\\appdata\\",
        "\\programdata\\",
        "\\users\\public\\",
        "\\downloads\\",
        "\\$recycle.bin\\",
        "\\recycler\\",
    ]
    .iter()
    .any(|part| lower.contains(part));
    let encoded = [
        " -enc",
        "-encodedcommand",
        "frombase64string",
        "downloadstring",
        "invoke-expression",
        "iex(",
        "iex ",
        "http://",
        "https://",
        "-w hidden",
        "-windowstyle hidden",
    ]
    .iter()
    .any(|marker| lower.contains(marker));
    let lolbin = [
        "mshta",
        "rundll32",
        "regsvr32",
        "wscript",
        "cscript",
        "bitsadmin",
        "certutil",
    ]
    .iter()
    .any(|marker| lower.contains(marker));
    let ps_suspicious = (lower.contains("powershell") || lower.contains("pwsh"))
        && (encoded
            || lower.contains("download")
            || lower.contains("iex")
            || lower.contains("hidden")
            || lower.contains("bypass")
            || lower.contains("frombase64"));
    if !(suspicious_path || encoded || lolbin || ps_suspicious) {
        return None;
    }
    if is_schtasks && (has_token("/create") || has_token("-create")) {
        let severity = if encoded
            || lolbin
            || ps_suspicious
            || lower.contains("http://")
            || lower.contains("https://")
        {
            "critical"
        } else {
            "high"
        };
        return Some((
            severity,
            "计划任务持久化",
            format!("通过 schtasks 创建指向可疑载荷的计划任务：{raw}"),
        ));
    }
    if lower.contains("register-scheduledtask")
        && (lower.contains("powershell") || lower.contains("pwsh"))
        && ["-action", "-execute", "new-scheduledtaskaction"]
            .iter()
            .any(|marker| lower.contains(marker))
    {
        let severity = if encoded
            || lower.contains("http://")
            || lower.contains("https://")
            || lower.contains("downloadstring")
            || lower.contains("iex")
        {
            "critical"
        } else {
            "high"
        };
        return Some((
            severity,
            "计划任务持久化",
            format!("通过计划任务 PowerShell API 注册可疑任务：{raw}"),
        ));
    }
    None
}

fn com_hijack_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if !path.contains("\\classes\\clsid\\")
        || !(path.ends_with("\\inprocserver32") || path.ends_with("\\localserver32"))
    {
        return None;
    }
    let value = context
        .value_name
        .trim()
        .trim_matches('"')
        .to_lowercase();
    let kernel_event = context.source == "dreamav-api-guard-kernel";
    if !kernel_event && !(value.is_empty() || value == "(default)") {
        return None;
    }
    let data = context.value_data.trim();
    if kernel_event && data.is_empty() {
        return Some((
            "high",
            "COM 服务器劫持",
            format!(
                "内核 API 拦截到 COM 注册项 {} 写入",
                context.registry_path
            ),
        ));
    }
    if data.is_empty() || !payload_is_suspicious(data) {
        return None;
    }
    let lower_data = normalize_path_text(data);
    let severity = if [
        "\\windows\\temp\\",
        "\\users\\public\\",
        "\\appdata\\",
        "\\programdata\\",
    ]
    .iter()
    .any(|part| lower_data.contains(part))
    {
        "critical"
    } else {
        "high"
    };
    Some((
        severity,
        "COM 服务器劫持",
        format!(
            "写入 COM 注册项 {} 指向可疑载荷：{data}",
            context.registry_path
        ),
    ))
}

fn named_pipe_abuse_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if !matches!(context.operation.as_str(), "pipe_open" | "pipe_create") {
        return None;
    }
    let pipe_name = canonical_pipe_name(&context.pipe_name);
    if pipe_name.is_empty() {
        return None;
    }
    let leaf = pipe_name
        .strip_prefix("\\\\.\\pipe\\")
        .unwrap_or(&pipe_name)
        .trim_matches('\\')
        .to_lowercase();
    if leaf.is_empty() {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let caller_name = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
            .rsplit('\\')
            .next()
            .unwrap_or("(未知映像)")
            .to_string()
    };
    for prefix in PIPE_TOOL_PREFIXES {
        if leaf.starts_with(prefix) || leaf == prefix.trim_end_matches('_') {
            let action = if context.operation == "pipe_create" {
                "创建"
            } else {
                "访问"
            };
            return Some((
                "critical",
                "攻击工具命名管道通信",
                format!(
                    "进程 {caller_name} 通过 {} {action}疑似攻击工具命名管道 {pipe_name}。",
                    context.api_name
                ),
            ));
        }
    }
    let suspicious_caller = caller.is_empty()
        || PIPE_CALLER_SUSPICIOUS_PARTS
            .iter()
            .any(|part| caller.contains(part));
    if SENSITIVE_NAMED_PIPES.contains(&leaf.as_str()) && suspicious_caller {
        let shown = if caller.is_empty() {
            "(未知映像)"
        } else {
            caller.as_str()
        };
        if context.operation == "pipe_create" {
            return Some((
                "critical",
                "敏感命名管道仿冒创建",
                format!(
                    "来自可疑/未知路径的进程 {shown} 通过 {} 创建仿冒敏感系统命名管道 {pipe_name}。",
                    context.api_name
                ),
            ));
        }
        return Some((
            "high",
            "敏感命名管道异常访问",
            format!(
                "来自可疑/未知路径的进程 {shown} 通过 {} 访问敏感系统命名管道 {pipe_name}。",
                context.api_name
            ),
        ));
    }
    None
}

fn process_termination_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_terminate" {
        return None;
    }
    let target = normalize_path_text(&context.target_image);
    if target.is_empty() {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let target_name = target.rsplit('\\').next().unwrap_or("");
    let caller_name = if caller.is_empty() {
        ""
    } else {
        caller.rsplit('\\').next().unwrap_or("")
    };
    if SECURITY_PROCESSES.contains(&target_name) {
        if PROCESS_TERMINATION_CONTROLLERS.contains(&caller_name)
            || SECURITY_PROCESSES.contains(&caller_name)
        {
            return None;
        }
        let shown = if caller.is_empty() {
            "(未知映像)"
        } else {
            caller.as_str()
        };
        return Some((
            "critical",
            "安全进程被终止",
            format!(
                "进程 {shown} 通过 {} 终止安全防护进程 {target_name}。",
                context.api_name
            ),
        ));
    }
    if CRITICAL_SYSTEM_PROCESSES.contains(&target_name) {
        if PROCESS_TERMINATION_CONTROLLERS.contains(&caller_name) {
            return None;
        }
        let shown = if caller.is_empty() {
            "(未知映像)"
        } else {
            caller.as_str()
        };
        return Some((
            "critical",
            "关键系统进程被终止",
            format!(
                "进程 {shown} 通过 {} 终止关键系统进程 {target_name}。",
                context.api_name
            ),
        ));
    }
    None
}

fn driver_load_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "driver_load" {
        return None;
    }
    let raw_path = context.driver_path.trim().replace('/', "\\");
    let service = context.driver_service.trim();
    let caller = normalize_path_text(&context.caller_image);
    let mut driver_path = normalize_path_text(&raw_path);
    if let Some(stripped) = driver_path.strip_prefix("\\??\\") {
        driver_path = stripped.to_string();
    } else if let Some(stripped) = driver_path.strip_prefix("\\\\?\\") {
        driver_path = stripped.to_string();
    }
    let shown_caller = if caller.is_empty() {
        "(未知映像)"
    } else {
        caller.as_str()
    };
    if !driver_path.is_empty()
        && DRIVER_SUSPICIOUS_PATH_PARTS
            .iter()
            .any(|part| driver_path.contains(part))
    {
        let shown_service = if service.is_empty() {
            "(未知服务)"
        } else {
            service
        };
        return Some((
            "critical",
            "可疑路径驱动加载",
            format!(
                "进程 {shown_caller} 通过 {} 加载位于可疑路径的内核驱动 {shown_service}：{raw_path}",
                context.api_name
            ),
        ));
    }
    let suspicious_caller = caller.is_empty()
        || DRIVER_SUSPICIOUS_CALLER_PARTS
            .iter()
            .any(|part| caller.contains(part));
    if suspicious_caller {
        let target = if !raw_path.is_empty() {
            raw_path.as_str()
        } else if !service.is_empty() {
            service
        } else {
            "(未知驱动)"
        };
        return Some((
            "critical",
            "可疑进程加载内核驱动",
            format!(
                "来自可疑/未知路径的进程 {shown_caller} 通过 {} 加载内核驱动 {target}。",
                context.api_name
            ),
        ));
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct AlertKey {
    caller_pid: u32,
    caller_create_time: u64,
    target_pid: u32,
    target_create_time: u64,
    detector: Detector,
}

pub struct Engine {
    policy: Policy,
    seq: u64,
    access_tick: u64,
    actors: HashMap<(u32, u64), ActorState>,
    contexts: HashMap<u32, BehaviorContext>,
    last_alert: HashMap<AlertKey, (f64, u64)>,
    alert_order: VecDeque<(AlertKey, u64)>,
    stats: Stats,
}

impl Engine {
    pub fn new(policy: Option<&Value>) -> Result<Self, String> {
        let mut engine = Self {
            policy: Policy::default(),
            seq: 0,
            access_tick: 0,
            actors: HashMap::new(),
            contexts: HashMap::new(),
            last_alert: HashMap::new(),
            alert_order: VecDeque::new(),
            stats: Stats::default(),
        };
        if let Some(policy) = policy {
            if !policy.is_null() {
                engine.configure(policy)?;
            }
        }
        Ok(engine)
    }

    pub fn configure(&mut self, patch: &Value) -> Result<(), String> {
        self.policy.configure(patch)
    }

    pub fn reset(&mut self) {
        self.seq = 0;
        self.access_tick = 0;
        self.actors.clear();
        self.contexts.clear();
        self.last_alert.clear();
        self.alert_order.clear();
        self.stats = Stats::default();
    }

    pub fn policy_json(&self) -> Value {
        self.policy.to_json()
    }

    pub fn status(&self) -> Value {
        let mut status = self.policy.to_json();
        if let Some(map) = status.as_object_mut() {
            map.insert("active_actors".to_string(), json!(self.actors.len()));
            map.insert("schema".to_string(), json!(API_CALL_SCHEMA));
            map.insert("stats".to_string(), self.stats.to_json());
        }
        status
    }

    pub fn ingest_raw(&mut self, raw: &Value, now: f64) -> Value {
        match normalize_event(raw) {
            Err(error) => {
                self.stats.invalid += 1;
                json!({
                    "ok": false,
                    "error": error,
                    "event": Value::Null,
                    "findings": [],
                    "decision": {
                        "action": "allow",
                        "detector": "",
                        "severity": "info",
                        "reason": error,
                        "block": false,
                        "terminate": false,
                        "enforce": false,
                    },
                    "deduplicated": false,
                })
            }
            Ok(context) => self.ingest_context(&context, now),
        }
    }

    fn allowlisted(&self, context: &Normalized) -> bool {
        if self.policy.allow_pids.contains(&context.caller_pid) {
            return true;
        }
        if context.kernel_caller && !self.policy.allow_kernel_callers {
            return true;
        }
        let image = context.caller_image.replace('/', "\\").to_lowercase();
        !image.is_empty()
            && self
                .policy
                .allow_images
                .iter()
                .any(|pattern| glob_match(pattern, &image))
    }

    fn result(
        &self,
        context: &Normalized,
        findings: &[Finding],
        decision: Value,
        deduplicated: bool,
        sequence: Vec<String>,
    ) -> Value {
        json!({
            "ok": true,
            "error": "",
            "event": context.to_json(),
            "findings": findings.iter().map(Finding::to_json).collect::<Vec<_>>(),
            "decision": decision,
            "deduplicated": deduplicated,
            "sequence": sequence,
            "sequence_id": self.seq,
        })
    }

    fn allow_decision(reason: &str) -> Value {
        json!({
            "action": "allow",
            "detector": "",
            "severity": "info",
            "reason": reason,
            "block": false,
            "terminate": false,
            "enforce": false,
            "matched": false,
        })
    }

    fn ingest_context(&mut self, context: &Normalized, now: f64) -> Value {
        self.stats.events += 1;
        self.seq += 1;
        if context.operation == "local"
            || (!context.remote
                && !matches!(
                    context.operation.as_str(),
                    "hook" | "process_create" | "registry_set" | "service" | "token_use"
                        | "pipe_open" | "pipe_create" | "registry_delete" | "driver_load"
                        | "file_delete" | "file_move" | "device_open" | "device_control"
                        | "network_download" | "network_connect" | "module_load"
                        | "defense_evasion" | "driver_unload" | "dpapi_decrypt" | "section"
                ))
        {
            return self.result(context, &[], Self::allow_decision(""), false, Vec::new());
        }
        if self.allowlisted(context) {
            self.stats.allowlisted += 1;
            self.stats.suppressed_allowlisted += 1;
            return self.result(context, &[], Self::allow_decision(""), false, Vec::new());
        }

        let actor_key = (context.caller_pid, context.caller_create_time);
        self.prune_contexts(now);
        let inherited = self.inherited_context(context, now);
        if let Some(parent_context) = inherited.as_ref() {
            self.remember_inherited(context.caller_pid, parent_context, now);
        }
        let target_key = context.target_pid;
        self.access_tick += 1;
        let tick = self.access_tick;
        if !self.actors.contains_key(&actor_key) {
            if self.actors.len() >= MAX_TABLE_ACTORS {
                if let Some(old_key) = self
                    .actors
                    .iter()
                    .min_by_key(|(_, actor)| actor.last_used)
                    .map(|(key, _)| *key)
                {
                    self.actors.remove(&old_key);
                }
            }
            self.actors.insert(actor_key, ActorState::default());
        }
        let actor = self.actors.get_mut(&actor_key).unwrap();
        actor.last_used = tick;
        if !actor.targets.contains_key(&target_key) {
            if actor.targets.len() >= MAX_TARGETS_PER_ACTOR {
                if let Some(old_target) = actor
                    .targets
                    .iter()
                    .min_by_key(|(_, target)| target.last_used)
                    .map(|(key, _)| *key)
                {
                    actor.targets.remove(&old_target);
                }
            }
            actor.targets.insert(target_key, TargetState::default());
        }
        let target = actor.targets.get_mut(&target_key).unwrap();
        target.last_used = tick;
        let cutoff = now - self.policy.window_s;
        target.history.retain(|row| row.time >= cutoff);
        target
            .history
            .push_back(HistEvent::from_context(context, now));
        while target.history.len() > MAX_EVENTS_PER_TARGET {
            target.history.pop_front();
        }
        let history: Vec<HistEvent> = target.history.iter().cloned().collect();

        let findings = self.detect(context, &history, inherited.as_ref());
        self.record_context(context, &findings, now);
        let mut emitted: Vec<Finding> = Vec::new();
        let mut suppressed = 0u64;
        for finding in &findings {
            let key = AlertKey {
                caller_pid: context.caller_pid,
                caller_create_time: context.caller_create_time,
                target_pid: context.target_pid,
                target_create_time: context.target_create_time,
                detector: finding.detector,
            };
            self.access_tick += 1;
            let stamp = self.access_tick;
            if let Some((last, _)) = self.last_alert.get(&key).copied() {
                if self.policy.cooldown_s > 0.0 && now - last < self.policy.cooldown_s {
                    suppressed += 1;
                    continue;
                }
            }
            self.last_alert.insert(key, (now, stamp));
            self.alert_order.push_back((key, stamp));
            while self.last_alert.len() > MAX_TABLE_ACTORS * 4 {
                let Some((old_key, old_stamp)) = self.alert_order.pop_front() else {
                    break;
                };
                if self
                    .last_alert
                    .get(&old_key)
                    .map(|(_, current)| *current == old_stamp)
                    .unwrap_or(false)
                {
                    self.last_alert.remove(&old_key);
                }
            }
            emitted.push(finding.clone());
            self.stats.findings += 1;
            self.stats.detector_counts[finding.detector.index()] += 1;
        }
        if suppressed > 0 {
            self.stats.suppressed_cooldown += suppressed;
        }

        let mut sequence: Vec<String> = history.iter().map(|row| row.op.clone()).collect();
        sequence.sort();
        sequence.dedup();

        let decision = if findings.is_empty() {
            Self::allow_decision("")
        } else {
            let mut top = &findings[0];
            for finding in &findings[1..] {
                let left = (
                    severity_rank(finding.severity),
                    finding.score,
                );
                let right = (
                    severity_rank(top.severity),
                    top.score,
                );
                if left > right {
                    top = finding;
                }
            }
            let action = if self.policy.mode == "protect" {
                if context.synchronous {
                    "block"
                } else if self.policy.auto_terminate && top.severity == "critical" {
                    "terminate"
                } else {
                    "alert"
                }
            } else {
                "alert"
            };
            json!({
                "action": action,
                "detector": top.detector.name(),
                "severity": top.severity,
                "reason": top.reason,
                "block": action == "block",
                "terminate": action == "terminate",
                "enforce": self.policy.mode == "protect",
                "matched": true,
            })
        };
        let deduplicated = !findings.is_empty() && emitted.is_empty();
        self.result(context, &emitted, decision, deduplicated, sequence)
    }

    fn round1(value: f64) -> f64 {
        (value * 10.0 + 0.5).floor() / 10.0
    }

    fn is_context_high_risk(finding: &Finding) -> bool {
        matches!(finding.severity, "high" | "critical") || finding.score >= 85.0
    }

    fn prune_contexts(&mut self, now: f64) {
        self.contexts.retain(|_, item| item.expires > now);
    }

    fn insert_context(&mut self, pid: u32, context: BehaviorContext) {
        self.contexts.remove(&pid);
        while self.contexts.len() >= CONTEXT_MAX_ENTRIES {
            let Some(old_pid) = self
                .contexts
                .iter()
                .min_by_key(|(_, item)| item.last_used)
                .map(|(key, _)| *key)
            else {
                break;
            };
            self.contexts.remove(&old_pid);
        }
        self.contexts.insert(pid, context);
    }

    fn inherited_context(&mut self, context: &Normalized, now: f64) -> Option<BehaviorContext> {
        let ppid = context.caller_ppid;
        if ppid == 0 || ppid == context.caller_pid {
            return None;
        }
        self.access_tick += 1;
        let tick = self.access_tick;
        let parent = self.contexts.get_mut(&ppid)?;
        if parent.expires <= now || parent.depth >= CONTEXT_MAX_DEPTH {
            return None;
        }
        let score = Self::round1(parent.score * CONTEXT_DECAY_FACTOR);
        if score < CONTEXT_MIN_SCORE {
            return None;
        }
        parent.last_used = tick;
        Some(BehaviorContext {
            score,
            depth: parent.depth + 1,
            root_pid: parent.root_pid,
            detectors: parent.detectors.clone(),
            expires: parent.expires.min(now + CONTEXT_TTL_S),
            last_used: tick,
        })
    }

    fn remember_inherited(&mut self, pid: u32, inherited: &BehaviorContext, now: f64) {
        if pid == 0 {
            return;
        }
        if let Some(existing) = self.contexts.get(&pid) {
            if existing.expires > now {
                return;
            }
        }
        self.insert_context(pid, inherited.clone());
    }

    fn record_context(&mut self, context: &Normalized, findings: &[Finding], now: f64) {
        let own: Vec<&Finding> = findings
            .iter()
            .filter(|row| {
                row.detector != Detector::BehaviorContextChain
                    && Self::is_context_high_risk(row)
            })
            .collect();
        if own.is_empty() || context.caller_pid == 0 {
            return;
        }
        let mut detectors: Vec<String> = own
            .iter()
            .map(|row| row.detector.name().to_string())
            .collect();
        detectors.sort();
        detectors.dedup();
        detectors.truncate(CONTEXT_MAX_DETECTORS);
        let score = Self::round1(own.iter().map(|row| row.score).fold(0.0_f64, f64::max));
        self.access_tick += 1;
        let tick = self.access_tick;
        if let Some(existing) = self.contexts.get(&context.caller_pid) {
            if existing.expires > now {
                let mut merged = existing.detectors.clone();
                merged.extend(detectors);
                merged.sort();
                merged.dedup();
                merged.truncate(CONTEXT_MAX_DETECTORS);
                let updated = BehaviorContext {
                    score: existing.score.max(score),
                    depth: existing.depth,
                    root_pid: existing.root_pid,
                    detectors: merged,
                    expires: now + CONTEXT_TTL_S,
                    last_used: tick,
                };
                self.insert_context(context.caller_pid, updated);
                return;
            }
        }
        self.insert_context(
            context.caller_pid,
            BehaviorContext {
                score,
                depth: 0,
                root_pid: context.caller_pid,
                detectors,
                expires: now + CONTEXT_TTL_S,
                last_used: tick,
            },
        );
    }

    fn detect(
        &self,
        context: &Normalized,
        history: &[HistEvent],
        inherited: Option<&BehaviorContext>,
    ) -> Vec<Finding> {
        let enabled = |detector: Detector| self.policy.detectors.contains(&detector);
        let has_op = |op: &str| history.iter().any(|row| row.op == op);
        let mut operations: Vec<String> = history.iter().map(|row| row.op.clone()).collect();
        operations.sort();
        operations.dedup();
        let mut api_names: Vec<String> = Vec::new();
        for row in history {
            if !api_names.contains(&row.api) {
                api_names.push(row.api.clone());
                if api_names.len() >= 8 {
                    break;
                }
            }
        }
        let target_image = context.target_image.replace('/', "\\");
        let basename = target_image
            .rsplit('\\')
            .next()
            .unwrap_or("")
            .to_lowercase();
        let caller_pid = context.caller_pid;
        let target_pid = context.target_pid;
        let mut findings: Vec<Finding> = Vec::new();

        let make = |detector: Detector,
                    severity: &'static str,
                    score: f64,
                    title: &'static str,
                    reason: String| Finding {
            detector,
            severity,
            score,
            title,
            reason,
            caller_pid,
            target_pid,
            target_image: target_image.clone(),
            operations: operations.clone(),
            api_names: api_names.clone(),
        };

        let memory_ops: Vec<String> = ["alloc", "write", "mapview"]
            .iter()
            .filter(|op| has_op(op))
            .map(|op| op.to_string())
            .chain(
                history
                    .iter()
                    .any(|row| row.op == "protect" && (row.writable || row.executable))
                    .then(|| "protect".to_string()),
            )
            .collect::<Vec<_>>();
        let mut memory_ops_sorted = memory_ops.clone();
        memory_ops_sorted.sort();
        memory_ops_sorted.dedup();
        let exec_ops: Vec<String> = ["thread_create", "apc", "set_context"]
            .iter()
            .filter(|op| has_op(op))
            .map(|op| op.to_string())
            .collect::<Vec<_>>();
        let mut exec_ops_sorted = exec_ops.clone();
        exec_ops_sorted.sort();
        exec_ops_sorted.dedup();
        if enabled(Detector::RemoteInjection) && !memory_ops_sorted.is_empty() && !exec_ops.is_empty() {
            let critical_memory = has_op("write")
                || history
                    .iter()
                    .any(|row| row.op == "protect" && (row.writable || row.executable));
            let severity = if critical_memory { "critical" } else { "high" };
            findings.push(make(
                Detector::RemoteInjection,
                severity,
                if critical_memory { 96.0 } else { 88.0 },
                "跨进程内存写入并触发远程执行",
                format!(
                    "同一主体在窗口内对目标进程组合调用 {} 与 {}，符合远程线程/APC/上下文注入链。",
                    py_list(&memory_ops_sorted),
                    py_list(&exec_ops_sorted)
                ),
            ));
        }
        if enabled(Detector::ThreadHijack)
            && has_op("set_context")
            && (has_op("write") || has_op("suspend") || has_op("alloc") || has_op("mapview"))
        {
            findings.push(make(
                Detector::ThreadHijack,
                "critical",
                94.0,
                "远程线程上下文劫持",
                "修改另一进程线程上下文并伴随内存写入/挂起，符合线程劫持 API 行为链。".to_string(),
            ));
        }
        if enabled(Detector::ProcessHollowing)
            && (has_op("suspend") || has_op("unmap"))
            && has_op("write")
            && (has_op("set_context") || has_op("resume") || has_op("thread_create"))
        {
            findings.push(make(
                Detector::ProcessHollowing,
                "critical",
                95.0,
                "进程镂空/映像替换",
                "挂起或卸载目标映像后写入内存并恢复/重设线程上下文，符合进程镂空 API 链。".to_string(),
            ));
        }
        if enabled(Detector::CredentialAccess) {
            let credential_hit = basename_matches(&target_image, &self.policy.credential_targets)
                && (has_op("read")
                    || has_op("write")
                    || has_op("dump")
                    || has_op("token")
                    || (has_op("open_process")
                        && context.desired_access & CREDENTIAL_ACCESS_MASK != 0));
            if credential_hit {
                findings.push(make(
                    Detector::CredentialAccess,
                    "critical",
                    97.0,
                    "凭据进程内存/令牌访问",
                    format!(
                        "主体访问受保护凭据目标 {basename}，读取/写入/转储/打开令牌或请求了进程内存权限。"
                    ),
                ));
            } else if context.operation == "dpapi_decrypt" {
                let caller = normalize_path_text(&context.caller_image);
                if is_suspicious_caller_path(&caller) {
                    let caller_display = if caller.is_empty() {
                        "(未知映像)"
                    } else {
                        caller.as_str()
                    };
                    findings.push(make(
                        Detector::CredentialAccess,
                        "high",
                        88.0,
                        "可疑进程调用 DPAPI 解密",
                        format!(
                            "来自可疑/未知路径的进程 {caller_display} 通过 {} 调用 DPAPI 解密受保护数据，可能尝试窃取保存的凭据。",
                            context.api_name
                        ),
                    ));
                }
            }
        }
        if enabled(Detector::ExecMemory) {
            let has_write = has_op("write");
            let has_exec = !exec_ops.is_empty();
            let exec_memory = history.iter().any(|row| {
                (row.op == "alloc" || row.op == "protect" || row.op == "mapview")
                    && row.executable
                    && (row.writable || has_write)
                    && (has_exec || has_write)
            });
            if exec_memory {
                findings.push(make(
                    Detector::ExecMemory,
                    "high",
                    86.0,
                    "跨进程可执行内存写入",
                    "目标进程被分配/改为可执行（含可写）内存并伴随写入或远程执行准备。".to_string(),
                ));
            }
        }
        if enabled(Detector::TokenAbuse)
            && basename_matches(&target_image, &self.policy.privileged_targets)
            && has_op("token")
            && has_op("token_use")
        {
            findings.push(make(
                Detector::TokenAbuse,
                "critical",
                95.0,
                "敏感进程令牌窃取/冒用",
                format!(
                    "主体访问敏感目标 {basename} 的令牌并尝试冒用或以令牌启动进程，符合令牌窃取 API 链。"
                ),
            ));
        }
        if enabled(Detector::TokenPrivilegeAbuse)
            && basename_matches(&target_image, &self.policy.privileged_targets)
        {
            if matches!(
                context.api_name.as_str(),
                "AdjustTokenPrivileges" | "NtAdjustPrivilegesToken"
            ) {
                if !context.disable_all
                    && context.privilege_mask & TOKEN_HIGH_RISK_PRIVILEGE_MASK != 0
                {
                    findings.push(make(
                        Detector::TokenPrivilegeAbuse,
                        "critical",
                        96.0,
                        "敏感进程令牌特权修改",
                        format!(
                            "主体修改敏感目标 {basename} 的令牌特权并启用高风险权限（privilege_mask=0x{:X}），可能用于凭据窃取或权限提升。",
                            context.privilege_mask
                        ),
                    ));
                }
            } else if matches!(
                context.api_name.as_str(),
                "SetTokenInformation" | "NtSetInformationToken"
            ) && DANGEROUS_TOKEN_INFO_CLASSES.contains(&context.token_information_class)
            {
                findings.push(make(
                    Detector::TokenPrivilegeAbuse,
                    "critical",
                    96.0,
                    "敏感进程令牌安全信息篡改",
                    format!(
                        "主体修改敏感目标 {basename} 的令牌安全信息（class={}），可能用于提升权限或伪造身份。",
                        context.token_information_class
                    ),
                ));
            }
        }
        if enabled(Detector::GlobalHook)
            && context.operation == "hook"
            && HIGH_RISK_HOOK_IDS.contains(&context.hook_id)
            && context.thread_id == 0
            && suspicious_hook_module(&context.module)
        {
            findings.push(make(
                Detector::GlobalHook,
                "high",
                90.0,
                "全局高风险钩子安装",
                format!(
                    "主体安装全局高风险钩子（hook_id={}），模块位于可疑路径或为空，可能用于键盘记录/消息劫持。",
                    context.hook_id
                ),
            ));
        }
        if enabled(Detector::ShadowCopyAbuse)
            && context.operation == "process_create"
            && destructive_shadow_command(&context.command_line)
        {
            findings.push(make(
                Detector::ShadowCopyAbuse,
                "critical",
                96.0,
                "卷影副本/恢复环境破坏命令",
                format!(
                    "主体通过进程创建 API 执行破坏性卷影副本/恢复环境命令：{}",
                    context.command_line
                ),
            ));
        }
        if enabled(Detector::PersistenceAbuse) {
            if let Some((severity, title, reason)) = persistence_finding(context) {
                findings.push(make(
                    Detector::PersistenceAbuse,
                    severity,
                    if severity == "critical" { 92.0 } else { 84.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::DefenseTamper) {
            if let Some((severity, title, reason)) = defense_tamper_finding(context) {
                findings.push(make(
                    Detector::DefenseTamper,
                    severity,
                    if severity == "critical" { 98.0 } else { 88.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::UacBypass) {
            if let Some((severity, title, reason)) = uac_bypass_finding(context) {
                findings.push(make(
                    Detector::UacBypass,
                    severity,
                    if severity == "critical" { 96.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::ScheduledTaskAbuse) {
            if let Some((severity, title, reason)) = scheduled_task_finding(context) {
                findings.push(make(
                    Detector::ScheduledTaskAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 84.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::ComHijack) {
            if let Some((severity, title, reason)) = com_hijack_finding(context) {
                findings.push(make(
                    Detector::ComHijack,
                    severity,
                    if severity == "critical" { 92.0 } else { 84.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::NamedPipeAbuse) {
            if let Some((severity, title, reason)) = named_pipe_abuse_finding(context) {
                findings.push(make(
                    Detector::NamedPipeAbuse,
                    severity,
                    if severity == "critical" { 96.0 } else { 88.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::ProcessTerminationAbuse) {
            if let Some((severity, title, reason)) = process_termination_finding(context) {
                findings.push(make(
                    Detector::ProcessTerminationAbuse,
                    severity,
                    96.0,
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::DriverLoadAbuse) {
            if let Some((severity, title, reason)) = driver_load_finding(context) {
                findings.push(make(
                    Detector::DriverLoadAbuse,
                    severity,
                    96.0,
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::FileTamperAbuse) {
            if let Some((severity, title, reason)) = file_tamper_finding(context) {
                findings.push(make(
                    Detector::FileTamperAbuse,
                    severity,
                    if severity == "critical" { 97.0 } else { 88.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::DllSideLoadAbuse) {
            if let Some((severity, title, reason)) = dll_side_load_finding(context) {
                findings.push(make(
                    Detector::DllSideLoadAbuse,
                    severity,
                    if severity == "critical" { 95.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::EvasionAbuse) {
            if let Some((severity, title, reason)) = evasion_abuse_finding(context) {
                findings.push(make(
                    Detector::EvasionAbuse,
                    severity,
                    if severity == "high" { 92.0 } else { 78.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::NetworkDownloadAbuse) {
            if let Some((severity, title, reason)) = network_abuse_finding(context) {
                findings.push(make(
                    Detector::NetworkDownloadAbuse,
                    severity,
                    if severity == "critical" { 95.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::BehaviorContextChain) {
            if let Some(inherited) = inherited {
                let mut top: Option<&Finding> = None;
                for row in &findings {
                    if row.detector == Detector::BehaviorContextChain
                        || !Self::is_context_high_risk(row)
                    {
                        continue;
                    }
                    let better = match top {
                        None => true,
                        Some(current) => {
                            (severity_rank(row.severity), row.score, row.detector.name())
                                > (
                                    severity_rank(current.severity),
                                    current.score,
                                    current.detector.name(),
                                )
                        }
                    };
                    if better {
                        top = Some(row);
                    }
                }
                if let Some(top) = top {
                    let inherited_score = inherited.score;
                    let severity = if inherited_score >= 60.0 {
                        "critical"
                    } else {
                        "high"
                    };
                    let score = Self::round1(top.score.max(inherited_score + 18.0)).min(99.0);
                    let detectors_text = inherited.detectors.join("、");
                    let image_text = if context.caller_image.is_empty() {
                        "未知镜像"
                    } else {
                        context.caller_image.as_str()
                    };
                    let inherited_score_text = format!("{:.1}", inherited_score);
                    let top_score_text = format!("{:.1}", top.score);
                    let reason = format!(
                        "子进程 PID {}（{}，PPID {}）继承了祖先 PID {} 的高风险行为上下文（{}；衰减后 {} 分，继承深度 {}），并在本次调用中触发 {}（{}/{}），构成二次执行链。",
                        context.caller_pid,
                        image_text,
                        context.caller_ppid,
                        inherited.root_pid,
                        detectors_text,
                        inherited_score_text,
                        inherited.depth,
                        top.detector.name(),
                        top.severity,
                        top_score_text,
                    );
                    findings.push(make(
                        Detector::BehaviorContextChain,
                        severity,
                        score,
                        "子进程继承高风险行为上下文",
                        reason,
                    ));
                }
            }
        }
        findings
    }
}

// ------------------------------------------------------------------ registry/dispatch

struct Registry {
    next_handle: u64,
    engines: HashMap<u64, Arc<Mutex<Engine>>>,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            next_handle: 1,
            engines: HashMap::new(),
        })
    })
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn handle_from_req(req: &Value) -> Result<u64, String> {
    req.get("handle")
        .and_then(Value::as_u64)
        .filter(|handle| *handle > 0)
        .ok_or_else(|| "缺少有效的 handle 字段".to_string())
}

fn engine_by_handle(handle: u64) -> Result<Arc<Mutex<Engine>>, String> {
    lock(registry())
        .engines
        .get(&handle)
        .cloned()
        .ok_or_else(|| format!("未知的 API guard handle: {handle}"))
}

fn with_handle_status(handle: u64, mut status: Value) -> Value {
    if let Some(map) = status.as_object_mut() {
        map.insert("handle".to_string(), json!(handle));
    }
    status
}

fn now_from_req(req: &Value) -> Result<f64, String> {
    let Some(value) = req.get("now") else {
        return Err("缺少 now 字段".to_string());
    };
    let Some(now) = value.as_f64() else {
        return Err("now must be a finite number".to_string());
    };
    if !now.is_finite() {
        return Err("now must be a finite number".to_string());
    }
    Ok(now)
}

fn json_truthy_text(value: Option<&Value>, default: &str) -> String {
    match value {
        None | Some(Value::Null) => default.to_string(),
        Some(Value::String(text)) if text.is_empty() => default.to_string(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Bool(false)) => default.to_string(),
        Some(Value::Number(number)) => {
            if number.as_f64() == Some(0.0) {
                default.to_string()
            } else {
                number.to_string()
            }
        }
        Some(Value::Array(rows)) if rows.is_empty() => default.to_string(),
        Some(Value::Object(map)) if map.is_empty() => default.to_string(),
        Some(other) => other.to_string(),
    }
}

fn json_truthy_i64(value: Option<&Value>) -> i64 {
    match value {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|value| value as i64))
            .unwrap_or(0),
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(0),
        Some(Value::Bool(true)) => 1,
        _ => 0,
    }
}

fn utc_timestamp_now() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds_of_day / 3_600,
        (seconds_of_day % 3_600) / 60,
        seconds_of_day % 60
    )
}

/// Build a `dreamav.event.v1` audit event from an assessment result.
/// Returns JSON null when the assessment has no normalized event or finding.
pub fn event_for_json(assessment: &Value, finding: &Value) -> Value {
    let Some(assessment_obj) = assessment.as_object() else {
        return Value::Null;
    };
    let Some(context) = assessment_obj.get("event").and_then(Value::as_object) else {
        return Value::Null;
    };
    let row = if finding.is_object() {
        Some(finding)
    } else {
        assessment_obj
            .get("findings")
            .and_then(Value::as_array)
            .and_then(|rows| rows.first())
    };
    let Some(row) = row.and_then(Value::as_object) else {
        return Value::Null;
    };

    let detector = json_truthy_text(row.get("detector"), "");
    let severity = json_truthy_text(row.get("severity"), "high");
    let verdict = if severity == "high" || severity == "critical" {
        "malicious"
    } else {
        "suspicious"
    };
    let mut object = context
        .get("object")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let api = context.get("api").and_then(Value::as_object);
    object.insert(
        "api".to_string(),
        json!(json_truthy_text(
            api.and_then(|map| map.get("name")),
            ""
        )),
    );
    object.insert(
        "api_operation".to_string(),
        json!(json_truthy_text(
            api.and_then(|map| map.get("operation")),
            ""
        )),
    );
    object.insert("detector".to_string(), json!(detector));
    object.insert(
        "reason".to_string(),
        json!(json_truthy_text(row.get("reason"), "")),
    );

    let mut labels: Vec<String> = context
        .get("labels")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(Value::as_str)
                .take(20)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    labels.push(format!("detector:{detector}"));
    labels.push("dreamav-api-guard".to_string());
    labels.truncate(32);

    let mut subject = context
        .get("subject")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let pid = json_truthy_i64(subject.get("pid"));
    subject.insert("pid".to_string(), json!(pid));
    let sequence_id = json_truthy_i64(assessment_obj.get("sequence_id"));

    json!({
        "schema": "dreamav.event.v1",
        "event_id": format!("api-guard:{pid}:{sequence_id}:{detector}"),
        "ts": utc_timestamp_now(),
        "source": "dreamav-api-guard",
        "event": API_CALL_EVENT,
        "category": json_truthy_text(context.get("category"), "memory"),
        "action": json_truthy_text(context.get("action"), API_CALL_EVENT),
        "severity": severity,
        "verdict": verdict,
        "subject": Value::Object(subject),
        "object": Value::Object(object),
        "labels": labels,
    })
}

pub fn info_json() -> Value {
    let active = lock(registry()).engines.len();
    json!({
        "schema": API_CALL_SCHEMA,
        "event": API_CALL_EVENT,
        "backend": "rust",
        "ops": [
            "apiguard.info", "apiguard.normalize", "apiguard.create", "apiguard.configure",
            "apiguard.ingest", "apiguard.status", "apiguard.reset", "apiguard.destroy",
            "apiguard.event_for"
        ],
        "detectors": DETECTORS,
        "operations": API_OPERATIONS,
        "supported_api_count": supported_api_names().len(),
        "active_handles": active,
        "max_handles": MAX_HANDLES,
    })
}

pub fn dispatch(op: &str, req: &Value) -> Result<Value, String> {
    match op {
        "apiguard.info" => Ok(info_json()),
        "apiguard.normalize" => {
            let event = req.get("event").cloned().unwrap_or(Value::Null);
            normalize(&event)
        }
        "apiguard.event_for" => {
            let assessment = req.get("assessment").cloned().unwrap_or(Value::Null);
            let finding = req.get("finding").cloned().unwrap_or(Value::Null);
            Ok(event_for_json(&assessment, &finding))
        }
        "apiguard.create" => {
            let engine = Engine::new(req.get("policy"))?;
            let status = engine.status();
            let mut guard = lock(registry());
            if guard.engines.len() >= MAX_HANDLES {
                return Err(format!(
                    "too many API guard handles (max {MAX_HANDLES}); destroy unused handles first"
                ));
            }
            let handle = guard.next_handle;
            guard.next_handle = guard.next_handle.saturating_add(1).max(1);
            guard.engines.insert(handle, Arc::new(Mutex::new(engine)));
            Ok(with_handle_status(handle, status))
        }
        "apiguard.configure" => {
            let handle = handle_from_req(req)?;
            let engine = engine_by_handle(handle)?;
            let mut guard = lock(&engine);
            let patch = req.get("patch").cloned().unwrap_or(json!({}));
            guard.configure(&patch)?;
            let status = guard.status();
            Ok(with_handle_status(handle, status))
        }
        "apiguard.ingest" => {
            let handle = handle_from_req(req)?;
            let engine = engine_by_handle(handle)?;
            let now = now_from_req(req)?;
            let event = req.get("event").cloned().unwrap_or(Value::Null);
            let mut guard = lock(&engine);
            Ok(guard.ingest_raw(&event, now))
        }
        "apiguard.status" => {
            let handle = handle_from_req(req)?;
            let engine = engine_by_handle(handle)?;
            let guard = lock(&engine);
            Ok(with_handle_status(handle, guard.status()))
        }
        "apiguard.reset" => {
            let handle = handle_from_req(req)?;
            let engine = engine_by_handle(handle)?;
            let mut guard = lock(&engine);
            guard.reset();
            let status = guard.status();
            Ok(with_handle_status(handle, status))
        }
        "apiguard.destroy" => {
            let handle = handle_from_req(req)?;
            let removed = lock(registry()).engines.remove(&handle).is_some();
            Ok(json!({"handle": handle, "destroyed": removed}))
        }
        other => Err(format!("未知操作：{other}")),
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn ti(event_id: &str, extra: &[(&str, &str)]) -> Value {
        let mut fields = serde_json::Map::new();
        fields.insert("CallingProcessId".into(), json!("4242"));
        fields.insert(
            "CallingProcessCreateTime".into(),
            json!("2026-12-12T12:00:00.000000000Z"),
        );
        fields.insert("TargetProcessId".into(), json!("99"));
        fields.insert(
            "TargetProcessCreateTime".into(),
            json!("2026-12-12T11:00:00.000000000Z"),
        );
        fields.insert("BaseAddress".into(), json!("0x7FF600000000"));
        fields.insert("RegionSize".into(), json!("0x1000"));
        fields.insert("ProtectionMask".into(), json!("64"));
        for (key, value) in extra {
            fields.insert((*key).into(), json!(value));
        }
        json!({
            "provider": PROVIDER_THREAT_INTEL,
            "event_id": event_id,
            "time": "2026-12-12T12:00:01.000000000Z",
            "process_id": "4242",
            "fields": fields,
        })
    }

    fn api(name: &str, pid: u32, target: u32, extra: Value) -> Value {
        let mut base = json!({
            "api": name,
            "pid": pid,
            "create_time": 10,
            "target_pid": target,
            "image": r"C:\Users\Public\dropper.exe",
            "target_image": r"C:\Windows\System32\victim.exe",
        });
        if let (Some(base_map), Some(extra_map)) = (base.as_object_mut(), extra.as_object()) {
            for (key, value) in extra_map {
                base_map.insert(key.clone(), value.clone());
            }
        }
        base
    }

    #[test]
    fn normalize_etw_ti_write_and_exact_filetime() {
        let context = normalize(&ti("14", &[])).unwrap();
        assert_eq!(context["api"]["name"], "NtWriteVirtualMemory");
        assert_eq!(context["api"]["operation"], "write");
        assert_eq!(context["subject"]["pid"], 4242);
        assert_eq!(context["object"]["remote"], true);
        assert_eq!(context["object"]["synchronous"], false);
        assert_eq!(context["category"], "memory");
        // Exact 100ns FILETIME, without float precision loss.
        let parsed = create_time_value(Some(&json!("2026-12-12T12:00:00.123456789Z")));
        let expected = create_time_value(Some(&json!(
            (days_from_civil(2026, 12, 12) - days_from_civil(1601, 1, 1)) * 86_400 * 10_000_000i64
                + 12 * 3600 * 10_000_000
                + 1_234_567
        )));
        assert_eq!(parsed, expected);
        assert_eq!(
            iso_to_filetime("2026-12-12T12:00:00.123456789+00:00"),
            parsed
        );
        assert_eq!(
            iso_to_filetime("2026-12-12T20:00:00.123456789+08:00"),
            parsed
        );
        assert_eq!(iso_to_filetime("not-a-date"), 0);
    }

    #[test]
    fn normalize_generic_numeric_address_and_extra_fields() {
        let raw = api(
            "SetWindowsHookExW",
            100,
            0,
            json!({
                "hook_id": 13,
                "thread_id": 0,
                "module": "",
                "address": 140737488355328u64,
            }),
        );
        let context = normalize(&raw).unwrap();
        assert_eq!(context["api"]["name"], "SetWindowsHookExW");
        assert_eq!(context["api"]["operation"], "hook");
        assert_eq!(context["object"]["hook_id"], 13);
        assert_eq!(context["object"]["address"], "0x800000000000");
        assert_eq!(context["object"]["remote"], false);

        let bad = json!({"api": "VirtualAllocEx", "pid": 1, "target_pid": 2, "operation": "local"});
        assert!(normalize(&bad).is_err());
    }

    #[test]
    fn engine_remote_injection_and_protect_readonly_fp_fix() {
        let mut engine = Engine::new(Some(&json!({"mode": "monitor"}))).unwrap();
        engine.ingest_raw(
            &api("VirtualAllocEx", 1000, 2000, json!({"protection": 0x40})),
            1.0,
        );
        engine.ingest_raw(
            &api("WriteProcessMemory", 1000, 2000, json!({})),
            2.0,
        );
        let result = engine.ingest_raw(&api("CreateRemoteThread", 1000, 2000, json!({})), 3.0);
        assert_eq!(result["ok"], true);
        let detectors: Vec<&str> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["detector"].as_str().unwrap())
            .collect();
        assert!(detectors.contains(&"remote_injection"));
        assert_eq!(result["decision"]["action"], "alert");

        let mut protect = Engine::new(Some(&json!({"mode": "protect"}))).unwrap();
        protect.ingest_raw(
            &api(
                "VirtualProtectEx",
                1000,
                2000,
                json!({"protection": 0x02, "synchronous": true}),
            ),
            1.0,
        );
        let readonly = protect.ingest_raw(
            &api(
                "CreateRemoteThread",
                1000,
                2000,
                json!({"synchronous": true}),
            ),
            2.0,
        );
        assert_eq!(readonly["findings"], json!([]));
        assert_eq!(readonly["decision"]["block"], false);
    }

    #[test]
    fn engine_new_detectors() {
        let mut token = Engine::new(Some(&json!({"mode": "protect"}))).unwrap();
        token.ingest_raw(
            &api(
                "OpenProcessToken",
                1000,
                2000,
                json!({"target_image": r"C:\Windows\System32\lsass.exe", "synchronous": true}),
            ),
            1.0,
        );
        let result = token.ingest_raw(
            &api(
                "ImpersonateLoggedOnUser",
                1000,
                2000,
                json!({"target_image": r"C:\Windows\System32\lsass.exe", "synchronous": true}),
            ),
            2.0,
        );
        let detectors: Vec<&str> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["detector"].as_str().unwrap())
            .collect();
        assert!(detectors.contains(&"token_abuse"));
        assert_eq!(result["decision"]["action"], "block");

        let mut hook = Engine::new(Some(&json!({"mode": "protect"}))).unwrap();
        let hook_result = hook.ingest_raw(
            &api(
                "SetWindowsHookExW",
                1000,
                0,
                json!({
                    "hook_id": 13,
                    "thread_id": 0,
                    "module": r"C:\Users\Public\hook.dll",
                    "synchronous": true,
                }),
            ),
            3.0,
        );
        assert_eq!(hook_result["findings"][0]["detector"], "global_hook");
        assert_eq!(hook_result["decision"]["action"], "block");
        // A system DLL global hook is not flagged by the built-in heuristic.
        let benign_hook = hook.ingest_raw(
            &api(
                "SetWindowsHookExW",
                1001,
                0,
                json!({
                    "hook_id": 13,
                    "thread_id": 0,
                    "module": r"C:\Windows\System32\user32.dll",
                    "synchronous": true,
                }),
            ),
            4.0,
        );
        assert_eq!(benign_hook["findings"], json!([]));

        let mut shadow = Engine::new(Some(&json!({"mode": "protect"}))).unwrap();
        let shadow_result = shadow.ingest_raw(
            &api(
                "CreateProcessW",
                1000,
                0,
                json!({
                    "command_line": "vssadmin.exe delete shadows /all /quiet",
                    "synchronous": true,
                }),
            ),
            5.0,
        );
        assert_eq!(shadow_result["findings"][0]["detector"], "shadow_copy_abuse");
        assert_eq!(shadow_result["decision"]["action"], "block");
    }

    #[test]
    fn engine_token_privilege_abuse_detector() {
        let mut engine = Engine::new(Some(&json!({"mode": "protect"}))).unwrap();
        let result = engine.ingest_raw(
            &api(
                "AdjustTokenPrivileges",
                1000,
                2000,
                json!({
                    "target_image": r"C:\Windows\System32\winlogon.exe",
                    "privilege_mask": 1,
                    "privilege_count": 1,
                    "disable_all": false,
                    "synchronous": true,
                }),
            ),
            1.0,
        );
        assert_eq!(result["findings"][0]["detector"], "token_privilege_abuse");
        assert_eq!(result["decision"]["action"], "block");
        assert_eq!(result["event"]["object"]["privilege_mask"], 1);

        let mut benign = Engine::new(Some(&json!({"mode": "protect"}))).unwrap();
        let disabled = benign.ingest_raw(
            &api(
                "AdjustTokenPrivileges",
                1000,
                2000,
                json!({
                    "target_image": r"C:\Windows\System32\winlogon.exe",
                    "privilege_mask": 1,
                    "privilege_count": 1,
                    "disable_all": true,
                    "synchronous": true,
                }),
            ),
            2.0,
        );
        assert_eq!(disabled["findings"], json!([]));

        let mut info = Engine::new(Some(&json!({"mode": "protect"}))).unwrap();
        let info_result = info.ingest_raw(
            &api(
                "SetTokenInformation",
                1000,
                2000,
                json!({
                    "target_image": r"C:\Windows\System32\winlogon.exe",
                    "token_information_class": 25,
                    "synchronous": true,
                }),
            ),
            3.0,
        );
        assert_eq!(info_result["findings"][0]["detector"], "token_privilege_abuse");
        assert_eq!(info_result["decision"]["action"], "block");
    }

    #[test]
    fn engine_named_pipe_abuse_detector() {
        let mut engine = Engine::new(Some(&json!({"mode": "protect"}))).unwrap();
        let tool = engine.ingest_raw(
            &api(
                "CreateFileW",
                1200,
                0,
                json!({
                    "image": r"C:\Windows\System32\cmd.exe",
                    "pipe_name": r"\\.\pipe\msagent_1234",
                    "remote": false,
                    "synchronous": true,
                }),
            ),
            1.0,
        );
        assert_eq!(tool["findings"][0]["detector"], "named_pipe_abuse");
        assert_eq!(tool["decision"]["action"], "block");
        assert_eq!(tool["decision"]["severity"], "critical");
        assert_eq!(tool["event"]["object"]["pipe_name"], r"\\.\pipe\msagent_1234");
        assert_eq!(tool["event"]["api"]["name"], "CreateFileW");
        assert_eq!(tool["event"]["api"]["operation"], "pipe_open");

        let nt_alias = engine.ingest_raw(
            &api(
                "NtCreateFile",
                1201,
                0,
                json!({
                    "image": r"C:\Windows\System32\cmd.exe",
                    "pipe_name": r"\??\pipe\msagent_5678",
                    "remote": false,
                    "synchronous": true,
                }),
            ),
            2.0,
        );
        assert_eq!(nt_alias["findings"][0]["detector"], "named_pipe_abuse");
        assert_eq!(
            nt_alias["event"]["object"]["pipe_name"],
            r"\\.\pipe\msagent_5678"
        );

        let mut benign = Engine::new(Some(&json!({"mode": "protect"}))).unwrap();
        let normal = benign.ingest_raw(
            &api(
                "CreateFileW",
                1202,
                0,
                json!({
                    "image": r"C:\Program Files\Vendor\app.exe",
                    "pipe_name": r"\\.\pipe\spoolss",
                    "remote": false,
                    "synchronous": true,
                }),
            ),
            3.0,
        );
        assert_eq!(normal["findings"], json!([]));

        let created = benign.ingest_raw(
            &api(
                "CreateNamedPipeW",
                1210,
                0,
                json!({
                    "image": r"C:\Users\Public\drop.exe",
                    "pipe_name": r"\\.\pipe\lsass",
                    "remote": false,
                    "synchronous": true,
                }),
            ),
            4.0,
        );
        assert_eq!(created["findings"][0]["detector"], "named_pipe_abuse");
        assert_eq!(created["decision"]["action"], "block");
        assert_eq!(created["decision"]["severity"], "critical");
        assert_eq!(created["event"]["api"]["operation"], "pipe_create");
    }

    #[test]
    fn engine_process_termination_driver_load_and_registry_delete_detectors() {
        let mut engine = Engine::new(Some(&json!({"mode": "protect"}))).unwrap();
        let killed = engine.ingest_raw(
            &api(
                "TerminateProcess",
                1300,
                2000,
                json!({
                    "image": r"C:\Users\Public\drop.exe",
                    "target_image": r"C:\Windows\System32\lsass.exe",
                    "synchronous": true,
                }),
            ),
            1.0,
        );
        assert_eq!(
            killed["findings"][0]["detector"],
            "process_termination_abuse"
        );
        assert_eq!(killed["decision"]["action"], "block");
        assert_eq!(killed["decision"]["severity"], "critical");
        assert_eq!(killed["event"]["api"]["operation"], "process_terminate");

        let nt_killed = engine.ingest_raw(
            &api(
                "NtTerminateProcess",
                1301,
                2001,
                json!({
                    "image": r"C:\Users\Public\drop.exe",
                    "target_image": r"C:\Program Files\Windows Defender\MsMpEng.exe",
                    "synchronous": true,
                }),
            ),
            2.0,
        );
        assert_eq!(
            nt_killed["findings"][0]["detector"],
            "process_termination_abuse"
        );

        let benign_target = engine.ingest_raw(
            &api(
                "TerminateProcess",
                1302,
                2002,
                json!({
                    "image": r"C:\Users\Public\drop.exe",
                    "target_image": r"C:\Windows\System32\notepad.exe",
                    "synchronous": true,
                }),
            ),
            3.0,
        );
        assert_eq!(benign_target["findings"], json!([]));

        let trusted_controller = engine.ingest_raw(
            &api(
                "TerminateProcess",
                1303,
                2003,
                json!({
                    "image": r"C:\Windows\System32\services.exe",
                    "target_image": r"C:\Program Files\Windows Defender\MsMpEng.exe",
                    "synchronous": true,
                }),
            ),
            4.0,
        );
        assert_eq!(trusted_controller["findings"], json!([]));

        let loaded = engine.ingest_raw(
            &api(
                "NtLoadDriver",
                1400,
                0,
                json!({
                    "image": r"C:\Windows\System32\svchost.exe",
                    "driver_service": "evil",
                    "driver_path": r"C:\Users\Public\evil.sys",
                    "synchronous": true,
                }),
            ),
            5.0,
        );
        assert_eq!(loaded["findings"][0]["detector"], "driver_load_abuse");
        assert_eq!(loaded["decision"]["action"], "block");
        assert_eq!(loaded["decision"]["severity"], "critical");
        assert_eq!(loaded["event"]["api"]["operation"], "driver_load");
        assert_eq!(
            loaded["event"]["object"]["driver_path"],
            r"C:\Users\Public\evil.sys"
        );
        assert_eq!(loaded["event"]["object"]["driver_service"], "evil");

        let legit_driver = engine.ingest_raw(
            &api(
                "NtLoadDriver",
                1401,
                0,
                json!({
                    "image": r"C:\Windows\System32\svchost.exe",
                    "driver_service": "disk",
                    "driver_path": r"C:\Windows\System32\drivers\disk.sys",
                    "synchronous": true,
                }),
            ),
            6.0,
        );
        assert_eq!(legit_driver["findings"], json!([]));

        let suspicious_loader = engine.ingest_raw(
            &api(
                "NtLoadDriver",
                1402,
                0,
                json!({
                    "image": r"C:\Users\Public\drop.exe",
                    "driver_service": "disk",
                    "driver_path": r"C:\Windows\System32\drivers\disk.sys",
                    "synchronous": true,
                }),
            ),
            7.0,
        );
        assert_eq!(
            suspicious_loader["findings"][0]["detector"],
            "driver_load_abuse"
        );

        let deleted = engine.ingest_raw(
            &api(
                "RegDeleteValueW",
                1500,
                1500,
                json!({
                    "image": r"C:\Users\Public\drop.exe",
                    "registry_path": r"HKLM\SYSTEM\CurrentControlSet\Services\WinDefend",
                    "value_name": "Start",
                    "synchronous": true,
                }),
            ),
            8.0,
        );
        assert_eq!(deleted["findings"][0]["detector"], "defense_tamper");
        assert_eq!(deleted["decision"]["action"], "block");
        assert_eq!(deleted["event"]["api"]["operation"], "registry_delete");

        let deleted_nt = engine.ingest_raw(
            &api(
                "NtDeleteValueKey",
                1501,
                1501,
                json!({
                    "image": r"C:\Users\Public\drop.exe",
                    "registry_path": r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
                    "value_name": "RunAsPPL",
                    "synchronous": true,
                }),
            ),
            9.0,
        );
        assert_eq!(deleted_nt["findings"][0]["detector"], "defense_tamper");

        let benign_delete = engine.ingest_raw(
            &api(
                "RegDeleteKeyW",
                1502,
                1502,
                json!({
                    "image": r"C:\Program Files\Vendor\app.exe",
                    "registry_path": r"HKCU\Software\Vendor\App",
                    "synchronous": true,
                }),
            ),
            10.0,
        );
        assert_eq!(benign_delete["findings"], json!([]));
    }

    #[test]
    fn engine_cooldown_key_includes_target_create_time() {
        let mut engine = Engine::new(Some(&json!({
            "mode": "protect",
            "cooldown_s": 60,
        })))
        .unwrap();
        engine.ingest_raw(&api("WriteProcessMemory", 1000, 2000, json!({"synchronous": true})), 100.0);
        let first = engine.ingest_raw(&api("QueueUserAPC", 1000, 2000, json!({"synchronous": true})), 101.0);
        assert_ne!(first["findings"], json!([]));
        // Same target PID, different target process create time: must not be deduplicated.
        let second = engine.ingest_raw(
            &api(
                "QueueUserAPC",
                1000,
                2000,
                json!({"synchronous": true, "target_create_time": 999}),
            ),
            102.0,
        );
        assert_ne!(second["findings"], json!([]));
    }

    #[test]
    fn handle_lifecycle_and_errors() {
        let created = dispatch("apiguard.create", &json!({"policy": {"mode": "monitor"}})).unwrap();
        let handle = created["handle"].as_u64().unwrap();
        let status = dispatch("apiguard.status", &json!({"handle": handle})).unwrap();
        assert_eq!(status["schema"], API_CALL_SCHEMA);
        assert_eq!(status["mode"], "monitor");
        assert_eq!(status["stats"]["invalid"], 0);

        let configured = dispatch(
            "apiguard.configure",
            &json!({"handle": handle, "patch": {"mode": "protect"}}),
        )
        .unwrap();
        assert_eq!(configured["mode"], "protect");

        let invalid = dispatch(
            "apiguard.ingest",
            &json!({"handle": handle, "event": {"api": "VirtualAllocEx"}, "now": 1.0}),
        )
        .unwrap();
        assert_eq!(invalid["ok"], false);
        assert_eq!(invalid["decision"]["action"], "allow");

        let destroyed = dispatch("apiguard.destroy", &json!({"handle": handle})).unwrap();
        assert_eq!(destroyed["destroyed"], true);
        assert!(dispatch("apiguard.status", &json!({"handle": handle})).is_err());
        assert!(dispatch("apiguard.configure", &json!({"handle": handle, "patch": {"mode": "bad"}})).is_err());
    }

    #[test]
    fn event_for_builds_dreamav_event_and_handles_missing() {
        let mut engine = Engine::new(Some(&json!({"mode": "protect"}))).unwrap();
        engine.ingest_raw(&api("WriteProcessMemory", 1000, 2000, json!({})), 1.0);
        let assessment = engine.ingest_raw(&api("CreateRemoteThread", 1000, 2000, json!({})), 2.0);
        let event = event_for_json(&assessment, &Value::Null);
        assert_eq!(event["schema"], "dreamav.event.v1");
        assert_eq!(event["source"], "dreamav-api-guard");
        assert_eq!(event["event"], "api_call");
        assert_eq!(event["object"]["detector"], "remote_injection");
        assert_eq!(event["object"]["api"], "CreateRemoteThread");
        assert_eq!(event["severity"], "critical");
        assert_eq!(event["verdict"], "malicious");
        let stamp = event["ts"].as_str().unwrap();
        assert_eq!(stamp.len(), 20);
        assert!(stamp.ends_with('Z'));

        let manual = event_for_json(
            &assessment,
            &json!({"detector": "manual", "severity": "low", "reason": "test"}),
        );
        assert_eq!(manual["object"]["detector"], "manual");
        assert_eq!(manual["verdict"], "suspicious");
        assert!(manual["labels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|label| label == "detector:manual"));
        assert_eq!(
            event_for_json(&json!({"findings": []}), &Value::Null),
            Value::Null
        );
        let via_dispatch = dispatch(
            "apiguard.event_for",
            &json!({"assessment": assessment, "finding": Value::Null}),
        )
        .unwrap();
        assert_eq!(via_dispatch["schema"], "dreamav.event.v1");
    }

    #[test]
    fn engine_behavior_context_chain_detector() {
        let mut engine = Engine::new(None).unwrap();
        let detectors = |result: &Value| -> Vec<String> {
            result["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|row| row["detector"].as_str().map(str::to_string))
                .collect()
        };
        engine.ingest_raw(&api("WriteProcessMemory", 1000, 2000, json!({})), 10.0);
        engine.ingest_raw(&api("CreateRemoteThread", 1000, 2000, json!({})), 10.5);
        let quiet = engine.ingest_raw(
            &api("WriteProcessMemory", 3000, 2001, json!({"ppid": 1000})),
            11.0,
        );
        assert!(quiet["findings"].as_array().unwrap().is_empty());
        let child = engine.ingest_raw(
            &api("CreateRemoteThread", 3000, 2001, json!({"ppid": 1000})),
            11.5,
        );
        assert_eq!(
            detectors(&child),
            vec!["remote_injection".to_string(), "behavior_context_chain".to_string()]
        );
        let chain = &child["findings"][1];
        assert_eq!(chain["severity"], "critical");
        assert_eq!(chain["score"], 96.0);
        assert_eq!(chain["title"], "子进程继承高风险行为上下文");
        let reason = chain["reason"].as_str().unwrap();
        assert!(reason.contains("PPID 1000"));
        assert!(reason.contains("衰减后 62.4 分，继承深度 1"));
        assert!(reason.contains("构成二次执行链"));
        assert_eq!(
            engine.status()["stats"]["detector_counts"]["behavior_context_chain"],
            1
        );
        let no_ppid = engine.ingest_raw(
            &api("CreateRemoteThread", 4000, 2002, json!({})),
            12.0,
        );
        assert!(!detectors(&no_ppid).contains(&"behavior_context_chain".to_string()));
        engine.reset();
        assert!(engine.contexts.is_empty());
        let after_reset = engine.ingest_raw(
            &api("CreateRemoteThread", 3000, 2001, json!({"ppid": 1000})),
            13.0,
        );
        assert!(!detectors(&after_reset).contains(&"behavior_context_chain".to_string()));
    }
}