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

use std::collections::{HashMap, HashSet, VecDeque};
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
const INJECTION_SENSITIVE_PROCESSES: [&str; 19] = [
    "lsass.exe",
    "winlogon.exe",
    "wininit.exe",
    "services.exe",
    "csrss.exe",
    "smss.exe",
    "lsaiso.exe",
    "explorer.exe",
    "spoolsv.exe",
    "dwm.exe",
    "sihost.exe",
    "fontdrvhost.exe",
    "logonui.exe",
    "userinit.exe",
    "msmpeng.exe",
    "securityhealthservice.exe",
    "senseir.exe",
    "nissrv.exe",
    "mpcmdrun.exe",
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
const SUSPICIOUS_HOOK_PATH_PARTS: [&str; 8] = [
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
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
const RAW_DEVICE_PREFIXES: [&str; 9] = [
    "\\\\?\\globalroot\\device\\",
    "\\\\.\\globalroot\\device\\",
    "\\??\\globalroot\\device\\",
    "\\dosdevices\\device\\",
    "\\device\\",
    "\\dosdevices\\",
    "\\\\.\\",
    "\\\\?\\",
    "\\??\\",
];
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
const BOOT_CHAIN_WRITE_PARTS: [&str; 10] = [
    "\\efi\\microsoft\\boot\\",
    "\\efi\\boot\\",
    "\\boot\\bcd",
    "\\bootmgr",
    "\\recovery\\windowsre\\",
    "\\windows\\system32\\recovery\\",
    "\\windows\\system32\\winload.",
    "\\windows\\system32\\winresume.",
    "\\windows\\system32\\boot\\winload.",
    "\\windows\\system32\\boot\\winresume.",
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
const SIDELOAD_DLL_NAMES: [&str; 40] = [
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
    // Union with the high-value side-load candidates covered by the API rulepack.
    "cryptsp.dll",
    "dwmapi.dll",
    "propsys.dll",
    "mswsock.dll",
    "wshbth.dll",
    "mpr.dll",
    "netutils.dll",
    "srvcli.dll",
    "wlbsctrl.dll",
    "windowscodecs.dll",
    "d3d9.dll",
    "usp10.dll",
    "olepro32.dll",
    "rasadhlp.dll",
    "userenv.dll",
    "winhttp.dll",
    "ncrypt.dll",
    "ntasn1.dll",
    "wldap32.dll",
    "wintrust.dll",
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
// 0.77.0 API 行为链扩展常量。
const DEFAULT_BROWSER_TARGETS: [&str; 8] = [
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "chromium.exe",
    "iexplore.exe",
];
const MASS_FILE_DEFAULT_THRESHOLD: u32 = 10;
const MASS_FILE_MIN_THRESHOLD: u32 = 3;
const MASS_FILE_MAX_THRESHOLD: u32 = 64;
const SYSTEM_PROCESS_BASENAMES: [&str; 18] = [
    "lsass.exe",
    "winlogon.exe",
    "services.exe",
    "wininit.exe",
    "csrss.exe",
    "smss.exe",
    "svchost.exe",
    "explorer.exe",
    "taskhostw.exe",
    "spoolsv.exe",
    "dwm.exe",
    "sihost.exe",
    "fontdrvhost.exe",
    "logonui.exe",
    "userinit.exe",
    "conhost.exe",
    "runtimebroker.exe",
    "lsm.exe",
];
const SECRET_REGISTRY_PREFIXES: [&str; 5] = [
    "hklm\\sam\\sam",
    "hklm\\security\\policy\\secrets",
    "hklm\\security\\cache",
    "hklm\\system\\currentcontrolset\\control\\lsa\\secrets",
    "hklm\\system\\currentcontrolset\\control\\lsa\\dpapi",
];
const LATERAL_TOOL_MARKERS: [&str; 7] = [
    "psexec",
    "wmiexec",
    "smbexec",
    "atexec",
    "dcomexec",
    "crackmapexec",
    "evil-winrm",
];
const LATERAL_PS_MARKERS: [&str; 3] = ["invoke-command", "enter-pssession", "new-pssession"];
const LATERAL_ENCODED_MARKERS: [&str; 11] = [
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
];
const FILE_ASSOC_SENSITIVE_EXTENSIONS: [&str; 32] = [
    "exe",
    "com",
    "bat",
    "cmd",
    "ps1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "hta",
    "wsf",
    "wsh",
    "msi",
    "msp",
    "lnk",
    "reg",
    "scr",
    "pif",
    "cpl",
    "txt",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "pdf",
    "rtf",
    "jpg",
    "jpeg",
    "png",
    "zip",
];
const FILE_ASSOC_PROGIDS: [&str; 12] = [
    "exefile",
    "comfile",
    "batfile",
    "cmdfile",
    "regfile",
    "txtfile",
    "inifile",
    "lnkfile",
    "scrfile",
    "piffile",
    "msiefile",
    "docfile",
];
const FILE_ASSOC_COMMAND_MARKERS: [&str; 17] = [
    "http://",
    "https://",
    "powershell",
    "pwsh",
    "mshta",
    "wscript",
    "cscript",
    "cmd.exe /c",
    "cmd.exe /k",
    "rundll32",
    "regsvr32",
    "-enc",
    "-encodedcommand",
    "frombase64string",
    "downloadstring",
    "javascript:",
    "vbscript:",
];
const OFFICE_TRUSTED_LOCATION_MARKERS: [&str; 8] = [
    "\\temp\\",
    "\\windows\\temp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
];
const LOLBIN_DOWNLOAD_BASENAMES: [&str; 10] = [
    "certutil",
    "certutil.exe",
    "bitsadmin",
    "bitsadmin.exe",
    "mshta",
    "mshta.exe",
    "regsvr32",
    "regsvr32.exe",
    "rundll32",
    "rundll32.exe",
];
const LOLBIN_CRITICAL_MARKERS: [&str; 12] = [
    " -enc",
    "-encodedcommand",
    "frombase64string",
    "downloadstring",
    "invoke-expression",
    "iex(",
    "iex ",
    "-w hidden",
    "-windowstyle hidden",
    "javascript:",
    "vbscript:",
    "scrobj.dll",
];
const SHELL_FOLDER_EXPECTED_SUFFIX: [(&str, &str); 10] = [
    ("startup", "\\start menu\\programs\\startup"),
    ("common startup", "\\start menu\\programs\\startup"),
    ("desktop", "\\desktop"),
    ("common desktop", "\\desktop"),
    ("personal", "\\documents"),
    ("appdata", "\\appdata\\roaming"),
    ("local appdata", "\\appdata\\local"),
    ("programs", "\\start menu\\programs"),
    ("common programs", "\\start menu\\programs"),
    ("recent", "\\recent"),
];
const NATIVE_MESSAGING_SUSPICIOUS_MARKERS: [&str; 6] = [
    "\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
];
const NATIVE_MESSAGING_BAD_SUFFIXES: [&str; 10] = [
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".scr", ".lnk",
];
const LSA_PACKAGE_VALUES: [&str; 3] = [
    "security packages",
    "authentication packages",
    "notification packages",
];
const LSA_PACKAGE_SUSPICIOUS_MARKERS: [&str; 8] = [
    "\\temp\\",
    "\\windows\\temp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
];
const OFFICE_ADDIN_MANIFEST_VALUES: [&str; 2] = ["manifest", "manifestpath"];
const OFFICE_ADDIN_SUSPICIOUS_MARKERS: [&str; 6] = [
    "\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
];
const OFFICE_ADDIN_BAD_SUFFIXES: [&str; 8] = [
    ".exe", ".dll", ".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd",
];
const PRINT_PROVIDER_PATH_PARTS: [&str; 3] = ["\\monitors\\", "\\providers\\", "\\print processors\\"];
// 0.88.0 API 行为链扩展常量。
const SECURITY_GUARD_SERVICES: [&str; 17] = [
    "windefend",
    "wscsvc",
    "securityhealthservice",
    "sense",
    "wdnissvc",
    "wdfilter",
    "wdnisdrv",
    "msmpeng",
    "mssense",
    "mpssvc",
    "mpsdrv",
    "sharedaccess",
    "bfe",
    "eventlog",
    "sysmon",
    "sysmon64",
    "mssecflt",
];
const SECURITY_CORE_SERVICES: [&str; 14] = [
    "windefend",
    "wscsvc",
    "securityhealthservice",
    "sense",
    "wdnissvc",
    "wdfilter",
    "wdnisdrv",
    "msmpeng",
    "mssense",
    "mpssvc",
    "mpsdrv",
    "sharedaccess",
    "bfe",
    "mssecflt",
];
const SECURITY_EXTRA_SERVICES: [&str; 5] = [
    "sharedaccess",
    "bfe",
    "eventlog",
    "sysmon",
    "sysmon64",
];
const SECURITY_GUARD_PROCESSES: [&str; 6] = [
    "msmpeng.exe",
    "securityhealthservice.exe",
    "senseir.exe",
    "mpcmdrun.exe",
    "sysmon.exe",
    "sysmon64.exe",
];
const CREDENTIAL_DUMP_TOOL_BASENAMES: [&str; 21] = [
    "mimikatz",
    "mimikatz.exe",
    "mimikatz_trunk",
    "lazagne",
    "lazagne.exe",
    "secretsdump",
    "secretsdump.py",
    "pwdump",
    "pwdump.py",
    "pwdump7.exe",
    "pwdump8.exe",
    "gsecdump.exe",
    "fgdump.exe",
    "wce.exe",
    "pypykatz",
    "nanodump.exe",
    "sharpdump.exe",
    "safetykatz.exe",
    "rubeus.exe",
    "dumpert.exe",
    "creddump7",
];
const DUMP_OUTPUT_PATH_PARTS: [&str; 7] = [
    "\\temp\\",
    "\\windows\\temp\\",
    "\\appdata\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
];
const BROWSER_DATA_FILE_MARKERS: [&str; 9] = [
    "\\login data",
    "\\login data for account",
    "\\cookies",
    "\\web data",
    "\\local state",
    "\\logins.json",
    "\\key4.db",
    "\\key3.db",
    "\\cookies.sqlite",
];
const BROWSER_PROFILE_MARKERS: [&str; 7] = [
    "\\user data\\",
    "\\google\\chrome\\",
    "\\microsoft\\edge\\",
    "\\mozilla\\firefox\\profiles",
    "\\bravesoftware\\",
    "\\operagx stable\\",
    "\\yandexbrowser\\",
];
const BROWSER_THEFT_DEST_PARTS: [&str; 6] = [
    "\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
];
const COPY_OR_ARCHIVE_BASENAMES: [&str; 17] = [
    "copy",
    "copy.exe",
    "xcopy",
    "xcopy.exe",
    "robocopy",
    "robocopy.exe",
    "copy-item",
    "compress-archive",
    "tar",
    "tar.exe",
    "rar",
    "rar.exe",
    "7z",
    "7z.exe",
    "7za",
    "7za.exe",
    "winrar.exe",
];
const ARCHIVE_TOOL_MARKERS: [&str; 6] = [
    "compress-archive",
    "7z",
    "winrar",
    " rar ",
    "\\rar.exe",
    "tar -",
];
const WEB_SERVER_BASENAMES: [&str; 12] = [
    "w3wp.exe",
    "httpd.exe",
    "apache.exe",
    "nginx.exe",
    "php-cgi.exe",
    "tomcat.exe",
    "tomcat6.exe",
    "tomcat7.exe",
    "tomcat8.exe",
    "tomcat9.exe",
    "tomcat10.exe",
    "prunsrv.exe",
];
const DATABASE_SERVER_BASENAMES: [&str; 5] = [
    "sqlservr.exe",
    "mysqld.exe",
    "mariadbd.exe",
    "oracle.exe",
    "postgres.exe",
];
const SHELL_CHILD_BASENAMES: [&str; 20] = [
    "cmd.exe",
    "cmd",
    "powershell.exe",
    "powershell",
    "pwsh.exe",
    "pwsh",
    "wscript.exe",
    "wscript",
    "cscript.exe",
    "cscript",
    "mshta.exe",
    "mshta",
    "certutil.exe",
    "certutil",
    "bitsadmin.exe",
    "bitsadmin",
    "bash.exe",
    "bash",
    "wsl.exe",
    "wsl",
];
const INSTALLER_TEMP_PARTS: [&str; 6] = [
    "\\temp\\",
    "\\windows\\temp\\",
    "\\appdata\\",
    "\\users\\public\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
];
const NETSH_HELPER_KEY_SUFFIXES: [&str; 2] = [
    "\\software\\microsoft\\netsh",
    "\\software\\wow6432node\\microsoft\\netsh",
];
const SAFEBOOT_KEY_SUFFIX: &str = "\\control\\safeboot";
const SAFEBOOT_CRITICAL_VALUES: [&str; 3] = ["alternateshell", "optionvalue", "usealternateshell"];
const WDIGEST_KEY_SUFFIX: &str = "\\control\\securityproviders\\wdigest";
const SECURITY_RESTRICTION_VALUES: [&str; 10] = [
    "disabletaskmgr",
    "disableregistrytools",
    "preventaccesstoregistryeditingtools",
    "disablecmd",
    "norun",
    "nofolderoptions",
    "noviewondrive",
    "nodrives",
    "nocontrolpanel",
    "disablemsi",
];
const SECURITY_RESTRICTION_PATH_MARKERS: [&str; 4] = [
    "\\policies\\system",
    "\\policies\\explorer",
    "\\policies\\microsoft\\windows\\system",
    "\\policies\\microsoft\\windows\\explorer",
];
const GP_TRUSTED_WRITERS: [&str; 4] = ["svchost.exe", "gpscript.exe", "services.exe", "gpupdate.exe"];
const APPCERT_DLLS_SUFFIX: &str = "\\control\\session manager\\appcertdlls";
const SHELL_HOOK_REGISTRY_SUFFIXES: [&str; 2] = [
    "\\explorer\\shellexecutehooks",
    "\\explorer\\shellserviceobjectdelayload",
];
const SHELL_EXTENSION_MARKERS: [&str; 2] = [
    "\\explorer\\shelliconoverlayidentifiers",
    "\\explorer\\browser helper objects",
];
const SHELL_EXTENSION_EXEC_SUFFIXES: [&str; 12] = [
    ".dll", ".exe", ".ocx", ".cpl", ".msi", ".scr", ".ps1", ".vbs", ".js",
    ".cmd", ".bat", ".hta",
];
const IME_KEYBOARD_LAYOUTS_MARKER: &str = "\\control\\keyboard layouts\\";
const IME_MODULE_VALUES: [&str; 2] = ["ime file", "layout file"];
const IME_MODULE_SUFFIXES: [&str; 5] = [".dll", ".ime", ".exe", ".ocx", ".sys"];
const WSH_SETTINGS_SUFFIX: &str = "\\windows script host\\settings";
const STARTUP_DIR_MARKERS: [&str; 2] = [
    "\\start menu\\programs\\startup\\",
    "\\start menu\\programs\\startup",
];
const TASKS_DIR_MARKERS: [&str; 2] = [
    "\\windows\\system32\\tasks\\",
    "\\windows\\syswow64\\tasks\\",
];
const STARTUP_DANGEROUS_SUFFIXES: [&str; 18] = [
    ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1",
    ".hta", ".exe", ".scr", ".com", ".pif", ".msi", ".dll", ".reg", ".url",
];
const TASK_SERVICE_WRITERS: [&str; 4] = [
    "svchost.exe", "taskhostw.exe", "taskeng.exe", "services.exe",
];
const DOCUMENT_HOST_BASENAMES: [&str; 25] = [
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "msaccess.exe",
    "mspub.exe",
    "visio.exe",
    "wps.exe",
    "et.exe",
    "wpp.exe",
    "wpspdf.exe",
    "acrord32.exe",
    "acrobat.exe",
    "foxitreader.exe",
    "foxitpdfreader.exe",
    "sumatrapdf.exe",
    "thunderbird.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "iexplore.exe",
];
const SPAWN_SHELL_BASENAMES: [&str; 25] = [
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "cmd",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "msiexec.exe",
    "wmic.exe",
    "schtasks.exe",
    "bash.exe",
    "wsl.exe",
    "forfiles.exe",
    "pcalua.exe",
    "msbuild.exe",
    "curl.exe",
    "expand.exe",
    "extrac32.exe",
];
const BROWSER_POLICY_ROOTS: [&str; 4] = [
    "\\policies\\google\\chrome",
    "\\policies\\microsoft\\edge",
    "\\policies\\chromium",
    "\\policies\\brave",
];
const BROWSER_POLICY_VALUES: [&str; 16] = [
    "extensioninstallforcelist",
    "extensioninstallsources",
    "homepagelocation",
    "restoreonstartup",
    "restoreonstartupurls",
    "newtabpagelocation",
    "defaultsearchprovidersearchurl",
    "defaultsearchproviderurl",
    "defaultsearchproviderenabled",
    "proxyserver",
    "proxymode",
    "proxypacurl",
    "proxybypasslist",
    "dnsoverhttpsmode",
    "dnsoverhttpstemplates",
    "safebrowsingenabled",
];
const OFFICIAL_EXTENSION_HOSTS: [&str; 4] = [
    "clients2.google.com",
    "chrome.google.com",
    "edge.microsoft.com",
    "microsoftedge.microsoft.com",
];
const NETWORK_PS_DNS_CMDLETS: [&str; 5] = [
    "set-dnsclientserveraddress",
    "add-dnsclientserveraddress",
    "set-dnsclientglobalsetting",
    "add-dnsclientnrptrule",
    "set-dnsclientnrptrule",
];
const NETWORK_HOSTS_MARKERS: [&str; 11] = [
    "echo",
    "add-content",
    "set-content",
    "out-file",
    "copy",
    "move",
    "remove-item",
    "del ",
    "icacls",
    "takeown",
    "attrib",
];
const DESTRUCTIVE_DISK_IOCTLS: [u32; 11] = [
    0x0007C008, 0x0007C010, 0x0007C018, 0x0007C02C, 0x0007C04C,
    0x0007C054, 0x0007C058, 0x0007C100, 0x0007C3CC,
    0x00090018, 0x00090020,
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
    "registry_query",
    "driver_load",
    "file_delete",
    "file_move",
    "file_write",
    "device_open",
    "device_control",
    "device_write",
    "network_download",
    "network_connect",
    "module_load",
    "defense_evasion",
    "driver_unload",
    "dpapi_decrypt",
    "lsa_query",
    "credential_query",
    "debug_attach",
    "clipboard_read",
    "firmware_set",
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
];

fn allowed_multi_operation(api_name: &str, operation: &str) -> bool {
    match api_name {
        "CreateFileA" | "CreateFileW" | "NtCreateFile" | "NtOpenFile" => {
            operation == "pipe_open" || operation == "device_open" || operation == "file_write"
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
        "queueuserapc2" => ("QueueUserAPC2", "apc", "thread"),
        "ntqueueapcthread" => ("NtQueueApcThread", "apc", "thread"),
        "zwqueueapcthread" => ("NtQueueApcThread", "apc", "thread"),
        "ntqueueapcthreadex" => ("NtQueueApcThreadEx", "apc", "thread"),
        "ntqueueapcthreadex2" => ("NtQueueApcThreadEx2", "apc", "thread"),
        "setthreadcontext" => ("SetThreadContext", "set_context", "thread"),
        "wow64setthreadcontext" => ("Wow64SetThreadContext", "set_context", "thread"),
        "wow64suspendthread" => ("Wow64SuspendThread", "suspend", "thread"),
        "ntsetcontextthread" => ("NtSetContextThread", "set_context", "thread"),
        "zwsetcontextthread" => ("NtSetContextThread", "set_context", "thread"),
        "mapviewoffile" => ("MapViewOfFile", "mapview", "memory"),
        "mapviewoffileex" => ("MapViewOfFileEx", "mapview", "memory"),
        "ntmapviewofsection" => ("NtMapViewOfSection", "mapview", "memory"),
        "zwmapviewofsection" => ("NtMapViewOfSection", "mapview", "memory"),
        "ntmapviewofsectionex" => ("NtMapViewOfSectionEx", "mapview", "memory"),
        "zwmapviewofsectionex" => ("NtMapViewOfSectionEx", "mapview", "memory"),
        "unmapviewoffile" => ("UnmapViewOfFile", "unmap", "memory"),
        "ntunmapviewofsection" => ("NtUnmapViewOfSection", "unmap", "memory"),
        "zwunmapviewofsection" => ("NtUnmapViewOfSection", "unmap", "memory"),
        "ntunmapviewofsectionex" => ("NtUnmapViewOfSectionEx", "unmap", "memory"),
        "zwunmapviewofsectionex" => ("NtUnmapViewOfSectionEx", "unmap", "memory"),
        "ntcreatesection" => ("NtCreateSection", "section", "memory"),
        "zwcreatesection" => ("NtCreateSection", "section", "memory"),
        "ntcreatesectionex" => ("NtCreateSectionEx", "section", "memory"),
        "zwcreatesectionex" => ("NtCreateSectionEx", "section", "memory"),
        "openprocess" => ("OpenProcess", "open_process", "process"),
        "ntopenprocess" => ("NtOpenProcess", "open_process", "process"),
        "zwopenprocess" => ("NtOpenProcess", "open_process", "process"),
        "suspendthread" => ("SuspendThread", "suspend", "thread"),
        "ntsuspendthread" => ("NtSuspendThread", "suspend", "thread"),
        "ntalertresumethread" => ("NtAlertResumeThread", "resume", "thread"),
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
        "ntcreateprocess" => ("NtCreateProcess", "process_create", "process"),
        "zwcreateprocess" => ("NtCreateProcess", "process_create", "process"),
        "ntcreateprocessex" => ("NtCreateProcessEx", "process_create", "process"),
        "zwcreateprocessex" => ("NtCreateProcessEx", "process_create", "process"),
        "rtlcreateprocessreflection" => ("RtlCreateProcessReflection", "process_create", "process"),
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
        "setfirmwareenvironmentvariablea" => {
            ("SetFirmwareEnvironmentVariableA", "firmware_set", "firmware")
        }
        "setfirmwareenvironmentvariablew" => {
            ("SetFirmwareEnvironmentVariableW", "firmware_set", "firmware")
        }
        "openscmanagera" => ("OpenSCManagerA", "service", "service"),
        "openscmanagerw" => ("OpenSCManagerW", "service", "service"),
        "createfilea" => ("CreateFileA", "pipe_open", "pipe"),
        "createfilew" => ("CreateFileW", "pipe_open", "pipe"),
        "getclipboarddata" => ("GetClipboardData", "clipboard_read", "other"),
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
        "ntloadkey" => ("NtLoadKey", "registry_set", "registry"),
        "zwloadkey" => ("NtLoadKey", "registry_set", "registry"),
        "ntunloadkey" => ("NtUnloadKey", "registry_delete", "registry"),
        "zwunloadkey" => ("NtUnloadKey", "registry_delete", "registry"),
        "ntreplacekey" => ("NtReplaceKey", "registry_set", "registry"),
        "zwreplacekey" => ("NtReplaceKey", "registry_set", "registry"),
        "ntsavekey" => ("NtSaveKey", "registry_set", "registry"),
        "zwsavekey" => ("NtSaveKey", "registry_set", "registry"),
        "regloadkeya" => ("NtLoadKey", "registry_set", "registry"),
        "regloadkeyw" => ("NtLoadKey", "registry_set", "registry"),
        "regunloadkeya" => ("NtUnloadKey", "registry_delete", "registry"),
        "regunloadkeyw" => ("NtUnloadKey", "registry_delete", "registry"),
        "regreplacekeya" => ("NtReplaceKey", "registry_set", "registry"),
        "regreplacekeyw" => ("NtReplaceKey", "registry_set", "registry"),
        "regsavekeya" => ("NtSaveKey", "registry_set", "registry"),
        "regsavekeyw" => ("NtSaveKey", "registry_set", "registry"),
        "ntsetkeysecurity" => ("NtSetKeySecurity", "registry_set", "registry"),
        "zwnsetkeysecurity" => ("NtSetKeySecurity", "registry_set", "registry"),
        "ntquerykey" => ("NtQueryKey", "registry_query", "registry"),
        "zwquerykey" => ("NtQueryKey", "registry_query", "registry"),
        "ntopenkey" => ("NtOpenKey", "registry_query", "registry"),
        "zwopenkey" => ("NtOpenKey", "registry_query", "registry"),
        "ntopenkeyex" => ("NtOpenKeyEx", "registry_query", "registry"),
        "zwopenkeyex" => ("NtOpenKeyEx", "registry_query", "registry"),
        "ntquerysecurityobject" => ("NtQuerySecurityObject", "registry_query", "registry"),
        "zwquerysecurityobject" => ("NtQuerySecurityObject", "registry_query", "registry"),
        "reggetkeysecurity" => ("RegGetKeySecurity", "registry_query", "registry"),
        "regopenkeya" => ("RegOpenKeyA", "registry_query", "registry"),
        "regopenkeyw" => ("RegOpenKeyW", "registry_query", "registry"),
        "regopenkeyexa" => ("RegOpenKeyExA", "registry_query", "registry"),
        "regopenkeyexw" => ("RegOpenKeyExW", "registry_query", "registry"),
        "ntsetinformationkey" => ("NtSetInformationKey", "registry_set", "registry"),
        "zwsetinformationkey" => ("NtSetInformationKey", "registry_set", "registry"),
        "ntqueryvaluekey" => ("NtQueryValueKey", "registry_query", "registry"),
        "zwqueryvaluekey" => ("NtQueryValueKey", "registry_query", "registry"),
        "ntenumeratekey" => ("NtEnumerateKey", "registry_query", "registry"),
        "zwenumeratekey" => ("NtEnumerateKey", "registry_query", "registry"),
        "ntenumeratevaluekey" => ("NtEnumerateValueKey", "registry_query", "registry"),
        "zwenumeratevaluekey" => ("NtEnumerateValueKey", "registry_query", "registry"),
        "regqueryvaluea" => ("RegQueryValueA", "registry_query", "registry"),
        "regqueryvaluew" => ("RegQueryValueW", "registry_query", "registry"),
        "regqueryvalueexa" => ("RegQueryValueExA", "registry_query", "registry"),
        "regqueryvalueexw" => ("RegQueryValueExW", "registry_query", "registry"),
        "regenumkeyexa" => ("RegEnumKeyExA", "registry_query", "registry"),
        "regenumkeyexw" => ("RegEnumKeyExW", "registry_query", "registry"),
        "regenumvaluea" => ("RegEnumValueA", "registry_query", "registry"),
        "regenumvaluew" => ("RegEnumValueW", "registry_query", "registry"),
        "regqueryinfokeya" => ("RegQueryInfoKeyA", "registry_query", "registry"),
        "regqueryinfokeyw" => ("RegQueryInfoKeyW", "registry_query", "registry"),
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
        "createhardlinka" => ("CreateHardLinkA", "file_write", "file"),
        "createhardlinkw" => ("CreateHardLinkW", "file_write", "file"),
        "createsymboliclinka" => ("CreateSymbolicLinkA", "file_write", "file"),
        "createsymboliclinkw" => ("CreateSymbolicLinkW", "file_write", "file"),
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
        "loadlibrarya" => ("LoadLibraryA", "module_load", "module"),
        "loadlibraryw" => ("LoadLibraryW", "module_load", "module"),
        "loadlibraryexa" => ("LoadLibraryExA", "module_load", "module"),
        "loadlibraryexw" => ("LoadLibraryExW", "module_load", "module"),
        "loadpackagedlibrary" => ("LoadPackagedLibrary", "module_load", "module"),
        "setdlldirectorya" => ("SetDllDirectoryA", "module_load", "module"),
        "setdlldirectoryw" => ("SetDllDirectoryW", "module_load", "module"),
        "adddlldirectory" => ("AddDllDirectory", "module_load", "module"),
        "setdefaultdlldirectories" => ("SetDefaultDllDirectories", "module_load", "module"),
        "cryptunprotectdata" => ("CryptUnprotectData", "dpapi_decrypt", "credential"),
        "ntsetinformationthread" => ("NtSetInformationThread", "defense_evasion", "other"),
        "zwnsetinformationthread" => ("NtSetInformationThread", "defense_evasion", "other"),
        "ntsetinformationprocess" => ("NtSetInformationProcess", "defense_evasion", "other"),
        "zwnsetinformationprocess" => ("NtSetInformationProcess", "defense_evasion", "other"),
        "lsaenumeratelogonsessions" => ("LsaEnumerateLogonSessions", "lsa_query", "credential"),
        "lsagetlogonsessiondata" => ("LsaGetLogonSessionData", "lsa_query", "credential"),
        "lsacallauthenticationpackage" => {
            ("LsaCallAuthenticationPackage", "lsa_query", "credential")
        }
        "lsaenumerateaccountswithuserright" => {
            ("LsaEnumerateAccountsWithUserRight", "lsa_query", "credential")
        }
        "lsaqueryinformationpolicy" => ("LsaQueryInformationPolicy", "lsa_query", "credential"),
        "lsaenumerateaccountrights" => ("LsaEnumerateAccountRights", "lsa_query", "credential"),
        "credreadw" => ("CredReadW", "credential_query", "credential"),
        "credreada" => ("CredReadA", "credential_query", "credential"),
        "credenumeratew" => ("CredEnumerateW", "credential_query", "credential"),
        "credenumeratea" => ("CredEnumerateA", "credential_query", "credential"),
        "credwritew" => ("CredWriteW", "credential_query", "credential"),
        "credwritea" => ("CredWriteA", "credential_query", "credential"),
        "creddeletew" => ("CredDeleteW", "credential_query", "credential"),
        "creddeletea" => ("CredDeleteA", "credential_query", "credential"),
        "debugactiveprocess" => ("DebugActiveProcess", "debug_attach", "process"),
        "ntdebugactiveprocess" => ("NtDebugActiveProcess", "debug_attach", "process"),
        "zwdebugactiveprocess" => ("NtDebugActiveProcess", "debug_attach", "process"),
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
        "NtCreateSectionEx",
        "NtCreateThread",
        "NtCreateThreadEx",
        "NtCreateUserProcess",
        "NtCreateProcess",
        "RtlCreateProcessReflection",
        "NtCreateProcessEx",
        "NtMapViewOfSection",
        "NtMapViewOfSectionEx",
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
        "NtUnmapViewOfSectionEx",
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
        "SetFirmwareEnvironmentVariableA",
        "SetFirmwareEnvironmentVariableW",
        "SuspendProcess",
        "SuspendThread",
        "UnmapViewOfFile",
        "VirtualAlloc",
        "VirtualAllocEx",
        "VirtualProtect",
        "VirtualProtectEx",
        "WinExec",
        "Wow64SetThreadContext",
        "Wow64SuspendThread",
        "WriteProcessMemory",
        "AdjustTokenPrivileges",
        "NtAdjustPrivilegesToken",
        "NtSetInformationToken",
        "QueueUserAPC",
        "QueueUserAPC2",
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
        "NtLoadKey",
        "NtUnloadKey",
        "NtReplaceKey",
        "NtSaveKey",
        "NtSetKeySecurity",
        "NtSetInformationKey",
        "NtQueryKey",
        "NtOpenKey",
        "NtOpenKeyEx",
        "NtQuerySecurityObject",
        "RegGetKeySecurity",
        "RegOpenKeyA",
        "RegOpenKeyW",
        "RegOpenKeyExA",
        "RegOpenKeyExW",
        "NtQueryValueKey",
        "NtEnumerateKey",
        "NtEnumerateValueKey",
        "RegQueryValueA",
        "RegQueryValueW",
        "RegQueryValueExA",
        "RegQueryValueExW",
        "RegEnumKeyExA",
        "RegEnumKeyExW",
        "RegEnumValueA",
        "RegEnumValueW",
        "RegQueryInfoKeyA",
        "RegQueryInfoKeyW",
        "DeleteFileA",
        "GetClipboardData",
        "DeleteFileW",
        "MoveFileExA",
        "MoveFileExW",
        "CreateHardLinkA",
        "CreateHardLinkW",
        "CreateSymbolicLinkA",
        "CreateSymbolicLinkW",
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
        "LoadLibraryA",
        "LoadLibraryW",
        "LoadLibraryExA",
        "LoadLibraryExW",
        "LoadPackagedLibrary",
        "SetDllDirectoryA",
        "SetDllDirectoryW",
        "AddDllDirectory",
        "SetDefaultDllDirectories",
        "CryptUnprotectData",
        "NtSetInformationThread",
        "NtSetInformationProcess",
        "LsaEnumerateLogonSessions",
        "LsaGetLogonSessionData",
        "LsaCallAuthenticationPackage",
        "LsaEnumerateAccountsWithUserRight",
        "LsaQueryInformationPolicy",
        "LsaEnumerateAccountRights",
        "CredReadW",
        "CredReadA",
        "CredEnumerateW",
        "CredEnumerateA",
        "CredWriteW",
        "CredWriteA",
        "CredDeleteW",
        "CredDeleteA",
        "DebugActiveProcess",
        "NtDebugActiveProcess",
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
    LateralExecutionAbuse,
    ProcessMasqueradeAbuse,
    RegistrySecretAbuse,
    MassFileAbuse,
    BrowserSecretAbuse,
    AccountManipulationAbuse,
    FirewallTamperAbuse,
    OfficeSpawnAbuse,
    WmiAbuse,
    BrowserPolicyAbuse,
    NetworkConfigAbuse,
    LsaQueryAbuse,
    LogTamperAbuse,
    AmsiEvasionAbuse,
    CredentialStoreAbuse,
    DebugAttachAbuse,
    FileAssocHijackAbuse,
    OfficeMacroAbuse,
    LolbinCommandAbuse,
    RootCertInstallAbuse,
    ShellFolderAbuse,
    NativeMessagingAbuse,
    PrintProviderAbuse,
    LsaPackageAbuse,
    OfficeAddinAbuse,
    WinlogonExtensionAbuse,
    CredentialDumpCommandAbuse,
    SecurityServiceCommandAbuse,
    RemoteAccessEnableAbuse,
    BrowserDataTheftAbuse,
    WebserverShellSpawnAbuse,
    InstallerLolbinAbuse,
    NetshHelperAbuse,
    SafebootTamperAbuse,
    WdigestCredentialAbuse,
    SecurityRestrictionAbuse,
    AppcertDllAbuse,
    ShellExtensionAbuse,
    ImeHijackAbuse,
    WshPolicyAbuse,
    StartupFolderAbuse,
    ClipboardAccessAbuse,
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
            Self::LateralExecutionAbuse => "lateral_execution_abuse",
            Self::ProcessMasqueradeAbuse => "process_masquerade_abuse",
            Self::RegistrySecretAbuse => "registry_secret_abuse",
            Self::MassFileAbuse => "mass_file_abuse",
            Self::BrowserSecretAbuse => "browser_secret_abuse",
            Self::AccountManipulationAbuse => "account_manipulation_abuse",
            Self::FirewallTamperAbuse => "firewall_tamper_abuse",
            Self::OfficeSpawnAbuse => "office_spawn_abuse",
            Self::WmiAbuse => "wmi_abuse",
            Self::BrowserPolicyAbuse => "browser_policy_abuse",
            Self::NetworkConfigAbuse => "network_config_abuse",
            Self::LsaQueryAbuse => "lsa_query_abuse",
            Self::LogTamperAbuse => "log_tamper_abuse",
            Self::AmsiEvasionAbuse => "amsi_evasion_abuse",
            Self::CredentialStoreAbuse => "credential_store_abuse",
            Self::DebugAttachAbuse => "debug_attach_abuse",
            Self::FileAssocHijackAbuse => "file_assoc_hijack_abuse",
            Self::OfficeMacroAbuse => "office_macro_abuse",
            Self::LolbinCommandAbuse => "lolbin_command_abuse",
            Self::RootCertInstallAbuse => "root_cert_install_abuse",
            Self::ShellFolderAbuse => "shell_folder_abuse",
            Self::NativeMessagingAbuse => "native_messaging_abuse",
            Self::PrintProviderAbuse => "print_provider_abuse",
            Self::LsaPackageAbuse => "lsa_package_abuse",
            Self::OfficeAddinAbuse => "office_addin_abuse",
            Self::WinlogonExtensionAbuse => "winlogon_extension_abuse",
            Self::CredentialDumpCommandAbuse => "credential_dump_command_abuse",
            Self::SecurityServiceCommandAbuse => "security_service_command_abuse",
            Self::RemoteAccessEnableAbuse => "remote_access_enable_abuse",
            Self::BrowserDataTheftAbuse => "browser_data_theft_abuse",
            Self::WebserverShellSpawnAbuse => "webserver_shell_spawn_abuse",
            Self::InstallerLolbinAbuse => "installer_lolbin_abuse",
            Self::NetshHelperAbuse => "netsh_helper_abuse",
            Self::SafebootTamperAbuse => "safeboot_tamper_abuse",
            Self::WdigestCredentialAbuse => "wdigest_credential_abuse",
            Self::SecurityRestrictionAbuse => "security_restriction_abuse",
            Self::AppcertDllAbuse => "appcert_dll_abuse",
            Self::ShellExtensionAbuse => "shell_extension_abuse",
            Self::ImeHijackAbuse => "ime_hijack_abuse",
            Self::WshPolicyAbuse => "wsh_policy_abuse",
            Self::StartupFolderAbuse => "startup_folder_abuse",
            Self::ClipboardAccessAbuse => "clipboard_access_abuse",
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
            Self::LateralExecutionAbuse => 22,
            Self::ProcessMasqueradeAbuse => 23,
            Self::RegistrySecretAbuse => 24,
            Self::MassFileAbuse => 25,
            Self::BrowserSecretAbuse => 26,
            Self::AccountManipulationAbuse => 27,
            Self::FirewallTamperAbuse => 28,
            Self::OfficeSpawnAbuse => 29,
            Self::WmiAbuse => 30,
            Self::BrowserPolicyAbuse => 31,
            Self::NetworkConfigAbuse => 32,
            Self::LsaQueryAbuse => 33,
            Self::LogTamperAbuse => 34,
            Self::AmsiEvasionAbuse => 35,
            Self::CredentialStoreAbuse => 36,
            Self::DebugAttachAbuse => 37,
            Self::FileAssocHijackAbuse => 38,
            Self::OfficeMacroAbuse => 39,
            Self::LolbinCommandAbuse => 40,
            Self::RootCertInstallAbuse => 41,
            Self::ShellFolderAbuse => 42,
            Self::NativeMessagingAbuse => 43,
            Self::PrintProviderAbuse => 44,
            Self::LsaPackageAbuse => 45,
            Self::OfficeAddinAbuse => 46,
            Self::WinlogonExtensionAbuse => 47,
            Self::CredentialDumpCommandAbuse => 48,
            Self::SecurityServiceCommandAbuse => 49,
            Self::RemoteAccessEnableAbuse => 50,
            Self::BrowserDataTheftAbuse => 51,
            Self::WebserverShellSpawnAbuse => 52,
            Self::InstallerLolbinAbuse => 53,
            Self::NetshHelperAbuse => 54,
            Self::SafebootTamperAbuse => 55,
            Self::WdigestCredentialAbuse => 56,
            Self::SecurityRestrictionAbuse => 57,
            Self::AppcertDllAbuse => 58,
            Self::ShellExtensionAbuse => 59,
            Self::ImeHijackAbuse => 60,
            Self::WshPolicyAbuse => 61,
            Self::StartupFolderAbuse => 62,
            Self::ClipboardAccessAbuse => 63,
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
            "lateral_execution_abuse" => Some(Self::LateralExecutionAbuse),
            "process_masquerade_abuse" => Some(Self::ProcessMasqueradeAbuse),
            "registry_secret_abuse" => Some(Self::RegistrySecretAbuse),
            "mass_file_abuse" => Some(Self::MassFileAbuse),
            "browser_secret_abuse" => Some(Self::BrowserSecretAbuse),
            "account_manipulation_abuse" => Some(Self::AccountManipulationAbuse),
            "firewall_tamper_abuse" => Some(Self::FirewallTamperAbuse),
            "office_spawn_abuse" => Some(Self::OfficeSpawnAbuse),
            "wmi_abuse" => Some(Self::WmiAbuse),
            "browser_policy_abuse" => Some(Self::BrowserPolicyAbuse),
            "network_config_abuse" => Some(Self::NetworkConfigAbuse),
            "lsa_query_abuse" => Some(Self::LsaQueryAbuse),
            "log_tamper_abuse" => Some(Self::LogTamperAbuse),
            "amsi_evasion_abuse" => Some(Self::AmsiEvasionAbuse),
            "credential_store_abuse" => Some(Self::CredentialStoreAbuse),
            "debug_attach_abuse" => Some(Self::DebugAttachAbuse),
            "file_assoc_hijack_abuse" => Some(Self::FileAssocHijackAbuse),
            "office_macro_abuse" => Some(Self::OfficeMacroAbuse),
            "lolbin_command_abuse" => Some(Self::LolbinCommandAbuse),
            "root_cert_install_abuse" => Some(Self::RootCertInstallAbuse),
            "shell_folder_abuse" => Some(Self::ShellFolderAbuse),
            "native_messaging_abuse" => Some(Self::NativeMessagingAbuse),
            "print_provider_abuse" => Some(Self::PrintProviderAbuse),
            "lsa_package_abuse" => Some(Self::LsaPackageAbuse),
            "office_addin_abuse" => Some(Self::OfficeAddinAbuse),
            "winlogon_extension_abuse" => Some(Self::WinlogonExtensionAbuse),
            "credential_dump_command_abuse" => Some(Self::CredentialDumpCommandAbuse),
            "security_service_command_abuse" => Some(Self::SecurityServiceCommandAbuse),
            "remote_access_enable_abuse" => Some(Self::RemoteAccessEnableAbuse),
            "browser_data_theft_abuse" => Some(Self::BrowserDataTheftAbuse),
            "webserver_shell_spawn_abuse" => Some(Self::WebserverShellSpawnAbuse),
            "installer_lolbin_abuse" => Some(Self::InstallerLolbinAbuse),
            "netsh_helper_abuse" => Some(Self::NetshHelperAbuse),
            "safeboot_tamper_abuse" => Some(Self::SafebootTamperAbuse),
            "wdigest_credential_abuse" => Some(Self::WdigestCredentialAbuse),
            "security_restriction_abuse" => Some(Self::SecurityRestrictionAbuse),
            "appcert_dll_abuse" => Some(Self::AppcertDllAbuse),
            "shell_extension_abuse" => Some(Self::ShellExtensionAbuse),
            "ime_hijack_abuse" => Some(Self::ImeHijackAbuse),
            "wsh_policy_abuse" => Some(Self::WshPolicyAbuse),
            "startup_folder_abuse" => Some(Self::StartupFolderAbuse),
            "clipboard_access_abuse" => Some(Self::ClipboardAccessAbuse),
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
    section_handle: u64,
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
                "section_handle": self.section_handle,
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
    let section_handle = uint_value(
        first_truthy(&object_map, &["section_handle", "section"])
            .or_else(|| first_truthy(nested_object, &["section_handle", "section"])),
        64,
        "section_handle",
    )?;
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
        section_handle,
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
    browser_targets: Vec<String>,
    mass_file_threshold: u32,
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
            browser_targets: DEFAULT_BROWSER_TARGETS
                .iter()
                .map(|item| item.to_string())
                .collect(),
            mass_file_threshold: MASS_FILE_DEFAULT_THRESHOLD,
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
                Detector::LateralExecutionAbuse,
                Detector::ProcessMasqueradeAbuse,
                Detector::RegistrySecretAbuse,
                Detector::MassFileAbuse,
                Detector::BrowserSecretAbuse,
                Detector::AccountManipulationAbuse,
                Detector::FirewallTamperAbuse,
                Detector::OfficeSpawnAbuse,
                Detector::WmiAbuse,
                Detector::BrowserPolicyAbuse,
                Detector::NetworkConfigAbuse,
                Detector::LsaQueryAbuse,
                Detector::LogTamperAbuse,
                Detector::AmsiEvasionAbuse,
                Detector::CredentialStoreAbuse,
                Detector::DebugAttachAbuse,
                Detector::FileAssocHijackAbuse,
                Detector::OfficeMacroAbuse,
                Detector::LolbinCommandAbuse,
                Detector::RootCertInstallAbuse,
                Detector::ShellFolderAbuse,
                Detector::NativeMessagingAbuse,
                Detector::PrintProviderAbuse,
                Detector::LsaPackageAbuse,
                Detector::OfficeAddinAbuse,
                Detector::WinlogonExtensionAbuse,
                Detector::CredentialDumpCommandAbuse,
                Detector::SecurityServiceCommandAbuse,
                Detector::RemoteAccessEnableAbuse,
                Detector::BrowserDataTheftAbuse,
                Detector::WebserverShellSpawnAbuse,
                Detector::InstallerLolbinAbuse,
                Detector::NetshHelperAbuse,
                Detector::SafebootTamperAbuse,
                Detector::WdigestCredentialAbuse,
                Detector::SecurityRestrictionAbuse,
                Detector::AppcertDllAbuse,
                Detector::ShellExtensionAbuse,
                Detector::ImeHijackAbuse,
                Detector::WshPolicyAbuse,
                Detector::StartupFolderAbuse,
                Detector::ClipboardAccessAbuse,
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
            "browser_targets": self.browser_targets,
            "mass_file_threshold": self.mass_file_threshold,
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
            "browser_targets",
            "mass_file_threshold",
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
        if let Some(value) = patch.get("browser_targets") {
            let patterns = normalize_patterns(Some(value), "browser_targets")?;
            if patterns.is_empty() {
                return Err("browser_targets must not be empty".to_string());
            }
            next.browser_targets = patterns;
        }
        if let Some(value) = patch.get("mass_file_threshold") {
            let parsed = match value.as_u64() {
                Some(number) => number,
                None => {
                    return Err(format!(
                        "mass_file_threshold must be an integer in [{MASS_FILE_MIN_THRESHOLD}, {MASS_FILE_MAX_THRESHOLD}]"
                    ));
                }
            };
            if !(MASS_FILE_MIN_THRESHOLD as u64..=MASS_FILE_MAX_THRESHOLD as u64).contains(&parsed) {
                return Err(format!(
                    "mass_file_threshold must be an integer in [{MASS_FILE_MIN_THRESHOLD}, {MASS_FILE_MAX_THRESHOLD}]"
                ));
            }
            next.mass_file_threshold = parsed as u32;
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

struct Stats {
    events: u64,
    invalid: u64,
    allowlisted: u64,
    suppressed_allowlisted: u64,
    suppressed_cooldown: u64,
    findings: u64,
    detector_counts: [u64; 64],
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            events: 0,
            invalid: 0,
            allowlisted: 0,
            suppressed_allowlisted: 0,
            suppressed_cooldown: 0,
            findings: 0,
            detector_counts: [0; 64],
        }
    }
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
            Detector::LateralExecutionAbuse,
            Detector::ProcessMasqueradeAbuse,
            Detector::RegistrySecretAbuse,
            Detector::MassFileAbuse,
            Detector::BrowserSecretAbuse,
            Detector::AccountManipulationAbuse,
            Detector::FirewallTamperAbuse,
            Detector::OfficeSpawnAbuse,
            Detector::WmiAbuse,
            Detector::BrowserPolicyAbuse,
            Detector::NetworkConfigAbuse,
            Detector::LsaQueryAbuse,
            Detector::LogTamperAbuse,
            Detector::AmsiEvasionAbuse,
            Detector::CredentialStoreAbuse,
            Detector::DebugAttachAbuse,
            Detector::FileAssocHijackAbuse,
            Detector::OfficeMacroAbuse,
            Detector::LolbinCommandAbuse,
            Detector::RootCertInstallAbuse,
            Detector::ShellFolderAbuse,
            Detector::NativeMessagingAbuse,
            Detector::PrintProviderAbuse,
            Detector::LsaPackageAbuse,
            Detector::OfficeAddinAbuse,
            Detector::WinlogonExtensionAbuse,
            Detector::CredentialDumpCommandAbuse,
            Detector::SecurityServiceCommandAbuse,
            Detector::RemoteAccessEnableAbuse,
            Detector::BrowserDataTheftAbuse,
            Detector::WebserverShellSpawnAbuse,
            Detector::InstallerLolbinAbuse,
            Detector::NetshHelperAbuse,
            Detector::SafebootTamperAbuse,
            Detector::WdigestCredentialAbuse,
            Detector::SecurityRestrictionAbuse,
            Detector::AppcertDllAbuse,
            Detector::ShellExtensionAbuse,
            Detector::ImeHijackAbuse,
            Detector::WshPolicyAbuse,
            Detector::StartupFolderAbuse,
            Detector::ClipboardAccessAbuse,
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
    if SUSPICIOUS_HOOK_PATH_PARTS
        .iter()
        .any(|needle| normalized.contains(needle))
    {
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

fn is_system_module_path(path: &str) -> bool {
    let normalized_text = normalize_path_text(path);
    let normalized = strip_drive_prefix(&normalized_text);
    normalized.starts_with("\\windows\\system32\\")
        || normalized.starts_with("\\windows\\syswow64\\")
        || normalized.starts_with("\\windows\\winsxs\\")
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
    let normalized = normalize_path_text(path);
    let mut rest = "";
    for prefix in RAW_DEVICE_PREFIXES {
        if let Some(found) = normalized.strip_prefix(prefix) {
            rest = found.trim_end_matches('\\');
            break;
        }
    }
    if rest.is_empty() {
        return false;
    }
    // Drive-letter raw volume: \\.\C:, \\?\C:, \??\C: ...
    let bytes = rest.as_bytes();
    if bytes.len() == 2 && bytes[1] == b':' && bytes[0].is_ascii_lowercase() {
        return true;
    }
    // Nested path (e.g. \Device\HarddiskVolume3\Windows\file.dll) is a normal
    // file namespace path, not a raw volume handle; only HarddiskN\DRn is raw.
    let numeric_after = |value: &str, prefix: &str| {
        value
            .strip_prefix(prefix)
            .is_some_and(|num| !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()))
    };
    if let Some((head, tail)) = rest.split_once('\\') {
        return numeric_after(head, "harddisk")
            && (numeric_after(tail, "dr") || numeric_after(tail, "partition"));
    }
    rest.starts_with("physicaldrive")
        || rest.starts_with("harddisk")
        || rest.starts_with("volume")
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
        let module_paths: Vec<&String> = paths
            .iter()
            .filter(|path| {
                path.ends_with(".dll") || path.ends_with(".ocx") || path.ends_with(".cpl")
            })
            .collect();
        if !module_paths.is_empty() {
            let windows_trusted =
                !caller.is_empty() && is_under_windows_dir(&caller) && !suspicious_caller;
            let system_module = module_paths
                .iter()
                .find(|path| is_system_module_path(path))
                .copied();
            let program_module = module_paths
                .iter()
                .find(|path| {
                    !is_system_module_path(path)
                        && !is_under_windows_dir(path)
                        && is_windows_owned_path(path)
                })
                .copied();
            let action_text = if operation == "file_move" { "移动/重命名" } else { "删除" };
            if let Some(system_path) = system_module {
                if !windows_trusted {
                    let severity = if is_windows_owned_path(&caller) && !suspicious_caller {
                        "high"
                    } else {
                        "critical"
                    };
                    return Some((
                        severity,
                        "系统目录 DLL 被删除或移动（DLL 劫持准备）",
                        format!(
                            "进程 {} 通过 {api_name} {action_text}系统目录模块 {system_path}，疑似移除合法 DLL 为同名恶意模块让位或破坏模块加载。",
                            if caller.is_empty() { "(未知映像)" } else { caller.as_str() }
                        ),
                    ));
                }
            }
            if let Some(program_path) = program_module {
                if suspicious_caller {
                    return Some((
                        "high",
                        "程序目录 DLL 被删除或移动（DLL 劫持准备）",
                        format!(
                            "来自可疑/未知路径的进程 {} 通过 {api_name} {action_text}程序目录模块 {program_path}，疑似实施 DLL 侧加载/劫持。",
                            if caller.is_empty() { "(未知映像)" } else { caller.as_str() }
                        ),
                    ));
                }
            }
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
    if operation == "file_write" {
        let path = normalize_path_text(&context.file_path);
        if !path.is_empty()
            && BOOT_CHAIN_WRITE_PARTS.iter().any(|part| path.contains(part))
        {
            if !(is_windows_owned_path(&caller) && !suspicious_caller) {
                return Some((
                    "critical",
                    "引导文件/启动配置被覆盖",
                    format!(
                        "进程 {} 通过 {api_name} 以写权限打开引导敏感文件 {path}，疑似篡改 UEFI 启动加载器、BCD、Windows 加载器或恢复环境。",
                        if caller.is_empty() { "(未知映像)" } else { caller.as_str() }
                    ),
                ));
            }
        }
        if !path.is_empty()
            && (path.ends_with(".dll") || path.ends_with(".ocx") || path.ends_with(".cpl"))
        {
            let link_api = matches!(
                api_name,
                "CreateHardLinkA"
                    | "CreateHardLinkW"
                    | "CreateSymbolicLinkA"
                    | "CreateSymbolicLinkW"
            );
            let link_source_raw = normalize_path_text(&context.file_target);
            let link_source = if link_source_raw.is_empty() {
                "外部文件".to_string()
            } else {
                link_source_raw
            };
            if is_under_windows_dir(&path) {
                if !(is_under_windows_dir(&caller) && !suspicious_caller) {
                    let severity = if is_windows_owned_path(&caller) && !suspicious_caller {
                        "high"
                    } else {
                        "critical"
                    };
                    if link_api {
                        return Some((
                            severity,
                            "系统目录 DLL 被链接植入（DLL 劫持）",
                            format!(
                                "进程 {} 通过 {api_name} 将 {link_source} 链接为系统目录模块 {path}，疑似通过硬链接/符号链接植入 DLL 实施劫持。",
                                if caller.is_empty() { "(未知映像)" } else { caller.as_str() }
                            ),
                        ));
                    }
                    return Some((
                        severity,
                        "系统目录 DLL 被写入（DLL 植入/劫持）",
                        format!(
                            "进程 {} 通过 {api_name} 以写权限打开系统目录模块 {path}，疑似预置/覆盖系统 DLL 实施 DLL 搜索劫持或植入。",
                            if caller.is_empty() { "(未知映像)" } else { caller.as_str() }
                        ),
                    ));
                }
            } else if is_windows_owned_path(&path) && suspicious_caller {
                if link_api {
                    return Some((
                        "high",
                        "程序目录 DLL 被可疑进程链接植入（DLL 劫持）",
                        format!(
                            "来自可疑/未知路径的进程 {} 通过 {api_name} 将 {link_source} 链接为程序目录模块 {path}，疑似实施 DLL 侧加载植入。",
                            if caller.is_empty() { "(未知映像)" } else { caller.as_str() }
                        ),
                    ));
                }
                return Some((
                    "high",
                    "程序目录 DLL 被可疑进程写入（DLL 植入）",
                    format!(
                        "来自可疑/未知路径的进程 {} 通过 {api_name} 以写权限打开程序目录模块 {path}，疑似实施 DLL 侧加载植入。",
                        if caller.is_empty() { "(未知映像)" } else { caller.as_str() }
                    ),
                ));
            }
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
    if operation == "device_write" {
        let path = normalize_path_text(&context.file_path);
        if !is_raw_device_path(&path) {
            return None;
        }
        if is_under_windows_dir(&caller) && !suspicious_caller {
            return None;
        }
        let size_text = if context.size != 0 {
            format!("（{} 字节）", context.size)
        } else {
            String::new()
        };
        return Some((
            "critical",
            "原始磁盘设备直接写入",
            format!(
                "进程 {} 通过 {api_name} 直接向原始磁盘/卷设备 {path} 写入{size_text}，疑似覆盖引导扇区、GPT 或擦除磁盘数据。",
                if caller.is_empty() { "(未知映像)" } else { caller.as_str() }
            ),
        ));
    }
    if operation == "section" {
        let path = normalize_path_text(&context.file_path);
        if path.is_empty() || !is_raw_device_path(&path) || !context.api_writable {
            return None;
        }
        if is_under_windows_dir(&caller) && !suspicious_caller {
            return None;
        }
        return Some((
            "critical",
            "原始磁盘设备内存映射写入",
            format!(
                "进程 {} 通过 {api_name} 为原始磁盘/卷设备 {path} 创建可写内存映射（protection=0x{:X}），疑似绕过 WriteFile 直接改写分区表、引导扇区或卷数据。",
                if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
                context.protection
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
    let caller = normalize_path_text(&context.caller_image);
    let trusted = !caller.is_empty() && is_windows_owned_path(&caller);
    if context.api_name == "SetDefaultDllDirectories" {
        if context.desired_access != 0 || trusted {
            return None;
        }
        return Some((
            "high",
            "DLL 安全搜索顺序被降级",
            format!(
                "进程 {} 通过 SetDefaultDllDirectories(0) 清除安全 DLL 搜索顺序，后续加载可能优先命中当前目录或 PATH 中的同名模块。",
                if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
            ),
        ));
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
    if module.is_empty() {
        return None;
    }
    if matches!(
        context.api_name.as_str(),
        "SetDllDirectoryA" | "SetDllDirectoryW" | "AddDllDirectory"
    ) {
        let module_dir = if module.ends_with('\\') {
            module.clone()
        } else {
            format!("{module}\\")
        };
        let suspicious_dir = SUSPICIOUS_HOOK_PATH_PARTS
            .iter()
            .any(|part| module_dir.contains(part));
        let unc_path = module.starts_with("\\\\");
        let drive_relative = module.len() >= 2
            && module.as_bytes()[1] == b':'
            && !(module.len() >= 3 && module.as_bytes()[2] == b'\\');
        let relative_path = module.starts_with(".\\")
            || module.starts_with("..\\")
            || module.contains("\\..\\")
            || drive_relative;
        if !(suspicious_dir || unc_path || relative_path) {
            return None;
        }
        return Some((
            if trusted { "critical" } else { "high" },
            "DLL 搜索路径被设为可疑目录",
            format!(
                "进程 {} 通过 {} 将 DLL 搜索目录设置为可疑路径 {module}，可能用于 DLL 侧加载或搜索顺序劫持。",
                if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
                context.api_name
            ),
        ));
    }
    let leaf = leaf_name(&module);
    let suspicious_dir = SUSPICIOUS_HOOK_PATH_PARTS
        .iter()
        .any(|part| module.contains(part));
    let unc_path = module.starts_with("\\\\");
    let current_dir_module = module.starts_with(".\\");
    let parent_traversal = module.starts_with("..\\") || module.contains("\\..\\");
    let relative_module = current_dir_module || parent_traversal;
    let (severity, title) = if SIDELOAD_DLL_NAMES.contains(&leaf.as_str()) {
        if !(suspicious_dir || unc_path || relative_module) {
            return None;
        }
        (
            if trusted { "critical" } else { "high" },
            if relative_module {
                "DLL 劫持（相对路径加载已知可劫持模块）"
            } else {
                "DLL 侧加载（已知可劫持模块名）"
            },
        )
    } else if trusted && (suspicious_dir || unc_path || parent_traversal) {
        ("critical", "可信进程从可疑目录加载 DLL")
    } else {
        return None;
    };
    Some((
        severity,
        title,
        format!(
            "进程 {} 通过 {} 从可疑路径加载模块 {module}。",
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

fn token_basename(token: &str) -> &str {
    token.rsplit('\\').next().unwrap_or(token)
}

fn command_tokens(command_line: &str) -> Vec<String> {
    command_line
        .to_lowercase()
        .split_whitespace()
        .map(|token| token.trim_matches(|ch| ch == '"' || ch == '\'').to_string())
        .filter(|token| !token.is_empty())
        .collect()
}

fn command_executable(command_line: &str) -> String {
    let text = command_line.trim();
    if text.is_empty() {
        return String::new();
    }
    let token = if let Some(rest) = text.strip_prefix('"') {
        match rest.find('"') {
            Some(end) => &rest[..end],
            None => rest,
        }
    } else {
        text.split_whitespace().next().unwrap_or("")
    };
    token.trim().replace('/', "\\")
}

fn is_lateral_command(command_line: &str) -> bool {
    let text = command_line.trim().to_lowercase();
    if text.is_empty() {
        return false;
    }
    let tokens = command_tokens(&text);
    let token_set: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    if tokens
        .iter()
        .any(|token| LATERAL_TOOL_MARKERS.iter().any(|marker| token.contains(marker)))
    {
        return true;
    }
    if (basenames.contains("wmic") || basenames.contains("wmic.exe"))
        && tokens.iter().any(|token| token.starts_with("/node:"))
    {
        return true;
    }
    if text.contains("winrs")
        && tokens
            .iter()
            .any(|token| token.starts_with("-r:") || token == "-r")
    {
        return true;
    }
    if (basenames.contains("schtasks") || basenames.contains("schtasks.exe"))
        && token_set.contains("/s")
    {
        return true;
    }
    if (basenames.contains("sc") || basenames.contains("sc.exe"))
        && tokens.iter().any(|token| token.starts_with("\\\\"))
        && (token_set.contains("create")
            || token_set.contains("start")
            || token_set.contains("config")
            || token_set.contains("stop")
            || token_set.contains("delete"))
    {
        return true;
    }
    if LATERAL_PS_MARKERS.iter().any(|marker| text.contains(marker)) {
        return true;
    }
    if (text.contains("admin$") || text.contains("ipc$"))
        && tokens.iter().any(|token| {
            matches!(
                token_basename(token),
                "copy" | "copy.exe" | "xcopy" | "xcopy.exe" | "robocopy" | "robocopy.exe"
            )
        })
    {
        return true;
    }
    false
}

fn lateral_command_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let command_line = context.command_line.as_str();
    if !is_lateral_command(command_line) {
        return None;
    }
    let text = command_line.to_lowercase();
    let critical = SUSPICIOUS_CALLER_PARTS
        .iter()
        .any(|marker| text.contains(marker))
        || LATERAL_ENCODED_MARKERS
            .iter()
            .any(|marker| text.contains(marker))
        || (text.contains("\\\\") && (text.contains("admin$") || text.contains("ipc$")));
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "横向移动远程执行命令",
        format!("主体通过进程创建 API 执行疑似横向移动的远程执行命令：{command_line}"),
    ))
}

fn in_system_process_dir(path: &str) -> bool {
    let normalized = normalize_path_text(path);
    let Some((directory, _)) = normalized.rsplit_once('\\') else {
        return false;
    };
    let stripped = strip_drive_prefix(directory);
    stripped == "\\windows\\system32" || stripped == "\\windows\\syswow64"
}

fn process_masquerade_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let exe = command_executable(&context.command_line);
    if exe.is_empty() {
        return None;
    }
    let basename = exe.rsplit('\\').next().unwrap_or("").to_lowercase();
    if !SYSTEM_PROCESS_BASENAMES.contains(&basename.as_str()) {
        return None;
    }
    if in_system_process_dir(&exe) {
        return None;
    }
    let normalized_exe = normalize_path_text(&exe);
    if !normalized_exe.contains('\\') {
        return Some((
            "high",
            "系统进程名伪装",
            format!(
                "进程创建命令行仅以裸文件名 {basename} 启动系统进程，未给出 Windows 系统目录完整路径，疑似系统进程名伪装。"
            ),
        ));
    }
    let severity = if is_suspicious_caller_path(&normalized_exe) {
        "critical"
    } else {
        "high"
    };
    Some((
        severity,
        "系统进程名伪装",
        format!(
            "进程创建命令行以系统进程名 {basename} 启动，但可执行路径 {exe} 不在 Windows 系统目录，疑似系统进程名伪装。"
        ),
    ))
}

fn normalize_registry_root(path: &str) -> String {
    let text = path.trim().replace('/', "\\").to_lowercase();
    const ALIASES: [(&str, &str); 5] = [
        ("\\registry\\machine\\", "hklm\\"),
        ("\\registry\\user\\", "hku\\"),
        ("hkey_local_machine\\", "hklm\\"),
        ("hkey_users\\", "hku\\"),
        ("hkey_current_user\\", "hku\\"),
    ];
    for (prefix, repl) in ALIASES {
        if let Some(rest) = text.strip_prefix(prefix) {
            return format!("{repl}{rest}");
        }
    }
    text
}

fn is_secret_registry_path(path: &str) -> bool {
    let normalized = normalize_registry_root(path);
    let trimmed = normalized.trim_end_matches('\\');
    if trimmed.is_empty() {
        return false;
    }
    SECRET_REGISTRY_PREFIXES.iter().any(|prefix| {
        trimmed == *prefix || trimmed.starts_with(&format!("{prefix}\\"))
    })
}

fn registry_secret_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_query" {
        return None;
    }
    if !is_secret_registry_path(&context.registry_path) {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let severity = if is_suspicious_caller_path(&caller) {
        "critical"
    } else {
        "high"
    };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let value_name = context.value_name.trim();
    let mut target = context.registry_path.clone();
    if !value_name.is_empty() {
        target.push('\\');
        target.push_str(value_name);
    }
    Some((
        severity,
        "敏感凭据注册表查询/枚举",
        format!(
            "主体 {caller_display} 通过 {} 读取/枚举敏感凭据注册表 {target}，可能尝试获取 SAM/SECURITY/LSA 机密。",
            context.api_name
        ),
    ))
}

fn browser_secret_finding(
    context: &Normalized,
    browser_targets: &[String],
) -> Option<(&'static str, &'static str, String)> {
    let target_image = context.target_image.replace('/', "\\");
    let basename = target_image
        .rsplit('\\')
        .next()
        .unwrap_or("")
        .to_lowercase();
    if basename.is_empty() || !basename_matches(&target_image, browser_targets) {
        return None;
    }
    let hit = matches!(
        context.operation.as_str(),
        "read" | "write" | "dump" | "token"
    ) || (context.operation == "open_process"
        && context.desired_access & CREDENTIAL_ACCESS_MASK != 0);
    if !hit {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    if !caller.is_empty() && is_windows_owned_path(&caller) {
        return None;
    }
    let severity = if is_suspicious_caller_path(&caller) {
        "critical"
    } else {
        "high"
    };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    Some((
        severity,
        "浏览器进程凭据/内存访问",
        format!(
            "主体 {caller_display} 通过 {} 访问浏览器进程 {basename} 的内存/令牌/转储，疑似窃取浏览器凭据或会话数据。",
            context.api_name
        ),
    ))
}

fn account_command_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let command_line = context.command_line.as_str();
    if command_line.trim().is_empty() {
        return None;
    }
    let text = format!(
        " {} ",
        command_line
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    );
    let tokens = command_tokens(command_line);
    let token_set: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    let net_shell = basenames.contains("net")
        || basenames.contains("net.exe")
        || basenames.contains("net1")
        || basenames.contains("net1.exe");
    let mut matched = false;
    let mut critical = false;
    if net_shell
        && token_set.contains("localgroup")
        && token_set.contains("/add")
        && token_set.contains("administrators")
    {
        matched = true;
        critical = true;
    }
    if net_shell && token_set.contains("user") && token_set.contains("/add") {
        matched = true;
    }
    if net_shell
        && token_set.contains("user")
        && tokens.iter().any(|token| token == "/active:yes")
    {
        matched = true;
        critical = true;
    }
    if text.contains("new-localuser") {
        matched = true;
    }
    if text.contains("add-localgroupmember") && text.contains("administrators") {
        matched = true;
        critical = true;
    }
    if !matched {
        return None;
    }
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "账户创建/提权命令",
        format!("主体通过进程创建 API 执行账户操纵命令：{command_line}"),
    ))
}

fn firewall_disable_command(command_line: &str) -> bool {
    let text = command_line
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return false;
    }
    let tokens = command_tokens(&text);
    let token_set: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    if text.contains("netsh") {
        if token_set.contains("advfirewall")
            && token_set.contains("state")
            && token_set.contains("off")
        {
            return true;
        }
        if token_set.contains("firewall")
            && token_set.contains("opmode")
            && (token_set.contains("disable") || token_set.contains("mode=disable"))
        {
            return true;
        }
    }
    if let Some(position) = text.find("set-netfirewallprofile") {
        let rest = &text[position..];
        if let Some(enabled_position) = rest.find("-enabled") {
            let mut tail = &rest[enabled_position + "-enabled".len()..];
            tail = tail.trim_start_matches(|ch: char| ch.is_whitespace() || ch == ':');
            let value = tail.split_whitespace().next().unwrap_or("");
            let cleaned = value.trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '$');
            if matches!(cleaned, "false" | "$false" | "0") {
                return true;
            }
        }
    }
    false
}

fn firewall_tamper_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let command_line = context.command_line.as_str();
    if !firewall_disable_command(command_line) {
        return None;
    }
    Some((
        "critical",
        "防火墙配置关闭/禁用",
        format!("主体通过进程创建 API 执行关闭/禁用系统防火墙的命令：{command_line}"),
    ))
}

fn office_spawn_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let caller_base = caller.rsplit('\\').next().unwrap_or("").to_string();
    if caller_base.is_empty() || !DOCUMENT_HOST_BASENAMES.contains(&caller_base.as_str()) {
        return None;
    }
    let command_line = context.command_line.as_str();
    if command_line.trim().is_empty() {
        return None;
    }
    let exe = command_executable(command_line).to_lowercase();
    let exe_base = exe.rsplit('\\').next().unwrap_or("");
    let tokens = command_tokens(command_line);
    let spawn = SPAWN_SHELL_BASENAMES.contains(&exe_base)
        || tokens
            .iter()
            .any(|token| SPAWN_SHELL_BASENAMES.contains(&token_basename(token)));
    if !spawn {
        return None;
    }
    let lower = command_line.to_lowercase();
    let critical = LATERAL_ENCODED_MARKERS.iter().any(|marker| lower.contains(marker))
        || SUSPICIOUS_CALLER_PARTS.iter().any(|part| lower.contains(part));
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "文档/浏览器衍生脚本宿主执行",
        format!(
            "文档/浏览器类进程 {caller_base} 通过进程创建 API 启动脚本宿主或系统工具子进程：{command_line}"
        ),
    ))
}

fn is_wmi_abuse_command(command_line: &str) -> bool {
    let text = command_line
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return false;
    }
    let tokens = command_tokens(&text);
    let token_set: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    if (basenames.contains("wmic") || basenames.contains("wmic.exe"))
        && token_set.contains("process")
        && token_set.contains("call")
        && token_set.contains("create")
        && !tokens.iter().any(|token| token.starts_with("/node:"))
    {
        return true;
    }
    if (text.contains("invoke-cimmethod") || text.contains("invoke-wmimethod"))
        && text.contains("win32_process")
        && text.contains("create")
    {
        return true;
    }
    if text.contains("register-cimindicationevent") || text.contains("register-wmievent") {
        return true;
    }
    false
}

fn wmi_abuse_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let command_line = context.command_line.as_str();
    if !is_wmi_abuse_command(command_line) {
        return None;
    }
    let lower = command_line.to_lowercase();
    let caller = normalize_path_text(&context.caller_image);
    let critical = LATERAL_ENCODED_MARKERS.iter().any(|marker| lower.contains(marker))
        || SUSPICIOUS_CALLER_PARTS.iter().any(|part| lower.contains(part))
        || is_suspicious_caller_path(&caller);
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "WMI 进程创建/事件订阅滥用",
        format!("主体通过进程创建 API 执行 WMI 本地进程创建或事件订阅命令：{command_line}"),
    ))
}

fn browser_policy_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized_path = normalize_path_text(&context.registry_path);
    let path = normalized_path.trim_end_matches('\\');
    if path.is_empty() {
        return None;
    }
    let mut root_rest: Option<String> = None;
    for root in BROWSER_POLICY_ROOTS {
        if let Some(index) = path.find(root) {
            let after = &path[index + root.len()..];
            if !after.is_empty() && !after.starts_with('\\') {
                continue;
            }
            root_rest = Some(after.trim_start_matches('\\').to_string());
            break;
        }
    }
    let root_rest = root_rest?;
    let mut value = context.value_name.trim().trim_matches('"').to_lowercase();
    if value == "(default)" {
        value.clear();
    }
    let mut policy_name = String::new();
    for segment in root_rest.split('\\') {
        if BROWSER_POLICY_VALUES.contains(&segment) {
            policy_name = segment.to_string();
            break;
        }
    }
    if policy_name.is_empty() && BROWSER_POLICY_VALUES.contains(&value.as_str()) {
        policy_name = value.clone();
    }
    if policy_name.is_empty() {
        return None;
    }
    let data = context.value_data.trim().to_string();
    let lower_data = data.to_lowercase();
    let caller = normalize_path_text(&context.caller_image);
    let remote = lower_data.contains("http://") || lower_data.contains("https://");
    let official = OFFICIAL_EXTENSION_HOSTS
        .iter()
        .any(|host| lower_data.contains(host));
    let local_only = lower_data.contains("127.0.0.1") || lower_data.contains("localhost");
    let critical =
        is_suspicious_caller_path(&caller) || (remote && !official && !local_only);
    let severity = if critical { "critical" } else { "high" };
    let mut target = context.registry_path.clone();
    if !value.is_empty() {
        target.push('\\');
        target.push_str(&value);
    }
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let data_display = if data.is_empty() {
        "(空)".to_string()
    } else {
        data
    };
    Some((
        severity,
        "浏览器策略/扩展强制配置篡改",
        format!(
            "主体 {caller_display} 通过 {} 写入浏览器策略 {target}={data_display}，疑似劫持浏览器扩展、主页、代理或安全 DNS 配置。",
            context.api_name
        ),
    ))
}

fn network_config_command(command_line: &str) -> bool {
    let text = command_line
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return false;
    }
    let tokens = command_tokens(&text);
    let token_set: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    let has_netsh = basenames.contains("netsh") || basenames.contains("netsh.exe");
    if has_netsh {
        if (token_set.contains("dns") || token_set.contains("dnsservers"))
            && (token_set.contains("set") || token_set.contains("add"))
        {
            return true;
        }
        if token_set.contains("winhttp")
            && token_set.contains("proxy")
            && token_set.contains("set")
        {
            return true;
        }
        if token_set.contains("portproxy")
            && (token_set.contains("add") || token_set.contains("set"))
        {
            return true;
        }
    }
    if NETWORK_PS_DNS_CMDLETS
        .iter()
        .any(|marker| text.contains(marker))
    {
        return true;
    }
    if text.contains("\\drivers\\etc\\hosts")
        && NETWORK_HOSTS_MARKERS.iter().any(|marker| text.contains(marker))
    {
        return true;
    }
    let has_reg = basenames.contains("reg") || basenames.contains("reg.exe");
    if (has_netsh || has_reg) && token_set.contains("add") {
        if text.contains("internet settings")
            && ["proxyserver", "proxyenable", "autoconfigurl"]
                .iter()
                .any(|value| text.contains(value))
        {
            return true;
        }
        if text.contains("\\tcpip\\parameters") && text.contains("nameserver") {
            return true;
        }
    }
    false
}

fn network_config_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    let caller = normalize_path_text(&context.caller_image);
    if context.operation == "process_create" {
        let command_line = context.command_line.as_str();
        if !network_config_command(command_line) {
            return None;
        }
        let lower = command_line.to_lowercase();
        let critical = LATERAL_ENCODED_MARKERS.iter().any(|marker| lower.contains(marker))
            || SUSPICIOUS_CALLER_PARTS.iter().any(|part| lower.contains(part))
            || is_suspicious_caller_path(&caller);
        let severity = if critical { "critical" } else { "high" };
        return Some((
            severity,
            "DNS/代理/主机解析配置篡改",
            format!(
                "主体通过进程创建 API 修改 DNS/代理/portproxy/hosts 网络解析配置：{command_line}"
            ),
        ));
    }
    if context.operation != "registry_set" {
        return None;
    }
    let normalized_path = normalize_path_text(&context.registry_path);
    let path = normalized_path.trim_end_matches('\\');
    if path.is_empty() {
        return None;
    }
    let mut value = context.value_name.trim().trim_matches('"').to_lowercase();
    if value == "(default)" {
        value.clear();
    }
    let data = context.value_data.trim().to_string();
    let mut matched = false;
    if path.contains("\\internet settings")
        && matches!(
            value.as_str(),
            "proxyserver" | "proxyenable" | "autoconfigurl" | "proxyoverride"
        )
    {
        matched = true;
    }
    if path.contains("\\tcpip\\parameters")
        && matches!(value.as_str(), "nameserver" | "dnsservers")
    {
        matched = true;
    }
    if !matched {
        return None;
    }
    let severity = if is_suspicious_caller_path(&caller) {
        "critical"
    } else {
        "high"
    };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let mut target = context.registry_path.clone();
    if !value.is_empty() {
        target.push('\\');
        target.push_str(&value);
    }
    let data_display = if data.is_empty() {
        "(空)".to_string()
    } else {
        data
    };
    Some((
        severity,
        "DNS/代理/主机解析配置篡改",
        format!(
            "主体 {caller_display} 通过 {} 写入网络解析/代理配置 {target}={data_display}，可能劫持系统 DNS 或代理流量。",
            context.api_name
        ),
    ))
}

fn lsa_query_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "lsa_query" {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    if !caller.is_empty() && is_windows_owned_path(&caller) {
        return None;
    }
    let severity = if is_suspicious_caller_path(&caller) {
        "critical"
    } else {
        "high"
    };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    Some((
        severity,
        "LSA 会话/认证信息枚举访问",
        format!(
            "主体 {caller_display} 通过 {} 枚举 LSA 登录会话/认证包/账户权限信息，可能用于凭据收集或横向移动准备。",
            context.api_name
        ),
    ))
}

fn log_tamper_command(command_line: &str) -> (bool, bool) {
    let text = command_line
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return (false, false);
    }
    let tokens = command_tokens(&text);
    let token_set: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    if (basenames.contains("wevtutil") || basenames.contains("wevtutil.exe"))
        && (token_set.contains("cl") || token_set.contains("clear-log"))
    {
        return (true, false);
    }
    if text.contains("clear-eventlog") || text.contains("remove-eventlog") {
        return (true, false);
    }
    if text.contains("auditpol") {
        if text.contains("/clear") || text.contains(" clear") {
            return (true, true);
        }
        if text.contains("/set")
            && (text.contains("/success:disable")
                || text.contains("/failure:disable")
                || text.contains("disable"))
        {
            return (true, true);
        }
    }
    (false, false)
}

fn log_tamper_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let command_line = context.command_line.as_str();
    let (hit, audit) = log_tamper_command(command_line);
    if !hit {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let critical = audit || is_suspicious_caller_path(&caller);
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "事件日志/审计策略被清除或禁用",
        format!("主体通过进程创建 API 清除事件日志或禁用审计策略：{command_line}"),
    ))
}

fn amsi_evasion_command(command_line: &str) -> (bool, bool) {
    let text = command_line
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return (false, false);
    }
    if text.contains("amsiinitfailed") {
        return (true, true);
    }
    if text.contains("amsiutils")
        && ["getfield", "getfields", "setvalue", "nonpublic", "assembly"]
            .iter()
            .any(|token| text.contains(token))
    {
        return (true, true);
    }
    if text.contains("amsiscanbuffer")
        && ["virtualprotect", "writeprocessmemory", "memcpy", "patch", "0x", "address"]
            .iter()
            .any(|token| text.contains(token))
    {
        return (true, true);
    }
    if text.contains("amsi.dll")
        && ["virtualprotect", "writeprocessmemory", "unhook", "patch"]
            .iter()
            .any(|token| text.contains(token))
    {
        return (true, true);
    }
    let mut etw_bypass = false;
    let etw_name = "complus_etwenabled";
    if let Some(index) = text.find(etw_name) {
        let rest = &text[index + etw_name.len()..];
        let tail: String = rest.chars().take(24).collect();
        let trimmed = tail.trim_start_matches([' ', '"', '\'']);
        if let Some(value) = trimmed.strip_prefix('=') {
            etw_bypass = value.trim_start_matches([' ', '"', '\'']).starts_with('0');
        }
    }
    let amsi_bypass = [
        "amsi bypass",
        "amsi-bypass",
        "amsi_bypass",
        "amsibypass",
        "amsi 绕过",
        "amsi绕过",
        "绕过 amsi",
        "绕过amsi",
    ]
    .iter()
    .any(|phrase| text.contains(phrase));
    (etw_bypass || amsi_bypass, false)
}

fn amsi_evasion_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let command_line = context.command_line.as_str();
    let (hit, strong) = amsi_evasion_command(command_line);
    if !hit {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let critical = strong || is_suspicious_caller_path(&caller);
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "AMSI/ETW 安全接口绕过",
        format!("主体通过进程创建 API 执行 AMSI/ETW 绕过命令：{command_line}"),
    ))
}

fn credential_store_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "credential_query" {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    if !caller.is_empty() && is_windows_owned_path(&caller) {
        return None;
    }
    let severity = if is_suspicious_caller_path(&caller) {
        "critical"
    } else {
        "high"
    };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    Some((
        severity,
        "Windows 凭据管理器访问",
        format!(
            "主体 {caller_display} 通过 {} 读取/枚举/写入/删除 Windows 凭据管理器凭据，疑似窃取或持久化凭据。",
            context.api_name
        ),
    ))
}

fn debug_attach_finding(
    context: &Normalized,
    browser_targets: &[String],
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "debug_attach" {
        return None;
    }
    let target = normalize_path_text(&context.target_image);
    let target_base = target.rsplit('\\').next().unwrap_or("").to_string();
    let caller = normalize_path_text(&context.caller_image);
    let suspicious = is_suspicious_caller_path(&caller);
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    if CRITICAL_SYSTEM_PROCESSES.contains(&target_base.as_str())
        || SECURITY_PROCESSES.contains(&target_base.as_str())
    {
        return Some((
            "critical",
            "敏感进程调试附加",
            format!(
                "主体 {caller_display} 通过 {} 对关键/安全进程 {target_base} 附加调试器，可能窃取凭据或篡改受保护进程内存。",
                context.api_name
            ),
        ));
    }
    if !target_base.is_empty() && basename_matches(&target_base, browser_targets) {
        let severity = if suspicious { "critical" } else { "high" };
        return Some((
            severity,
            "浏览器进程调试附加",
            format!(
                "主体 {caller_display} 通过 {} 对浏览器进程 {target_base} 附加调试器，可能窃取会话/Cookie 或篡改浏览器内存。",
                context.api_name
            ),
        ));
    }
    if !suspicious {
        return None;
    }
    let target_display = if target_base.is_empty() {
        "(未知目标)".to_string()
    } else {
        target_base
    };
    Some((
        "high",
        "可疑进程调试附加",
        format!(
            "来自可疑/未知路径的进程 {caller_display} 通过 {} 对目标进程 {target_display} 附加调试器。",
            context.api_name
        ),
    ))
}

fn is_file_assoc_open_command(path: &str) -> bool {
    let Some(index) = path.find("\\classes\\") else {
        return false;
    };
    let marker = "\\classes\\";
    let rest = &path[index + marker.len()..];
    let suffix = "\\shell\\open\\command";
    let Some(prefix_raw) = rest.strip_suffix(suffix) else {
        return false;
    };
    let prefix = prefix_raw.trim_matches('\\');
    if prefix.is_empty() {
        return false;
    }
    if let Some(ext) = prefix.strip_prefix('.') {
        let lower = ext.to_lowercase();
        return FILE_ASSOC_SENSITIVE_EXTENSIONS.contains(&lower.as_str());
    }
    let first = prefix.split('\\').next().unwrap_or("").to_lowercase();
    FILE_ASSOC_PROGIDS.contains(&first.as_str())
}

fn file_assoc_hijack_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty() || !is_file_assoc_open_command(path) {
        return None;
    }
    let mut value = context.value_name.trim().trim_matches('"').to_lowercase();
    if value.is_empty() || value == "(default)" || value == "default" {
        value.clear();
    } else {
        return None;
    }
    let data = context.value_data.trim().to_string();
    if data.is_empty() {
        return None;
    }
    let lower_data = data.to_lowercase();
    let suspicious = payload_is_suspicious(&data)
        || FILE_ASSOC_COMMAND_MARKERS
            .iter()
            .any(|marker| lower_data.contains(marker));
    if !suspicious {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let critical = is_suspicious_caller_path(&caller)
        || FILE_ASSOC_COMMAND_MARKERS
            .iter()
            .any(|marker| lower_data.contains(marker));
    let severity = if critical { "critical" } else { "high" };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let trimmed_value = context.value_name.trim();
    let display_value = if trimmed_value.is_empty() {
        "(默认)".to_string()
    } else {
        trimmed_value.to_string()
    };
    Some((
        severity,
        "文件关联/打开命令劫持",
        format!(
            "主体 {caller_display} 通过 {} 篡改文件关联打开命令 {}\\{display_value}={data}，疑似劫持文件打开行为以执行恶意载荷。",
            context.api_name, context.registry_path
        ),
    ))
}

fn office_trusted_location_suspicious(data: &str) -> bool {
    let lower = data.trim().to_lowercase();
    if lower.is_empty() {
        return false;
    }
    if lower.starts_with("\\\\")
        || lower.contains("http://")
        || lower.contains("https://")
    {
        return true;
    }
    OFFICE_TRUSTED_LOCATION_MARKERS
        .iter()
        .any(|part| lower.contains(part))
}

fn office_macro_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty() || !path.contains("\\microsoft\\office\\") {
        return None;
    }
    let mut value = context.value_name.trim().trim_matches('"').to_lowercase();
    if value == "(default)" {
        value.clear();
    }
    let data = context.value_data.trim().to_string();
    let lower_data = data.to_lowercase();
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    if !path.contains("\\security\\") && !path.ends_with("\\security") {
        return None;
    }
    let value_display = if value.is_empty() {
        "(默认)".to_string()
    } else {
        value.clone()
    };
    let target = format!("{}\\{value_display}", context.registry_path);
    if value == "vbawarnings" && data == "1" {
        return Some((
            "critical",
            "Office 宏安全/受信任位置篡改",
            format!(
                "主体 {caller_display} 通过 {} 修改 Office 宏安全设置 {target}={data}，可能允许恶意宏执行或绕过受保护视图。",
                context.api_name
            ),
        ));
    }
    if value == "blockcontentexecutionfrominternet"
        && (lower_data == "0" || lower_data == "false")
    {
        return Some((
            "critical",
            "Office 宏安全/受信任位置篡改",
            format!(
                "主体 {caller_display} 通过 {} 修改 Office 宏安全设置 {target}={data}，可能允许恶意宏执行或绕过受保护视图。",
                context.api_name
            ),
        ));
    }
    if value == "accessvbom" && (lower_data == "1" || lower_data == "true") {
        let severity = if suspicious_caller { "critical" } else { "high" };
        return Some((
            severity,
            "Office 宏安全/受信任位置篡改",
            format!(
                "主体 {caller_display} 通过 {} 修改 Office 宏安全设置 {target}={data}，可能允许恶意宏执行或绕过受保护视图。",
                context.api_name
            ),
        ));
    }
    if path.contains("\\trusted locations")
        && value == "path"
        && office_trusted_location_suspicious(&data)
    {
        return Some((
            "critical",
            "Office 宏安全/受信任位置篡改",
            format!(
                "主体 {caller_display} 通过 {} 将受信任位置 {target} 设置为可疑路径 {data}，可能诱导 Office 直接启用恶意宏/文档内容。",
                context.api_name
            ),
        ));
    }
    None
}

fn lolbin_command_hit(command_line: &str) -> bool {
    let text = command_line
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return false;
    }
    let tokens = command_tokens(&text);
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    if !LOLBIN_DOWNLOAD_BASENAMES
        .iter()
        .any(|name| basenames.contains(name))
    {
        return false;
    }
    let has_url = text.contains("http://") || text.contains("https://");
    let has_token = |name: &str| tokens.iter().any(|token| token == name);
    if (basenames.contains("certutil") || basenames.contains("certutil.exe"))
        && has_url
        && (has_token("-urlcache")
            || has_token("/urlcache")
            || has_token("-verifyctl")
            || has_token("/verifyctl"))
    {
        return true;
    }
    if (basenames.contains("bitsadmin") || basenames.contains("bitsadmin.exe"))
        && has_url
        && (has_token("transfer") || has_token("/transfer"))
    {
        return true;
    }
    if (basenames.contains("mshta") || basenames.contains("mshta.exe"))
        && (has_url || text.contains("javascript:") || text.contains("vbscript:"))
    {
        return true;
    }
    if (basenames.contains("regsvr32") || basenames.contains("regsvr32.exe"))
        && (text.contains("scrobj.dll")
            || (has_url && (text.contains("/i:") || text.contains("-i:"))))
    {
        return true;
    }
    if (basenames.contains("rundll32") || basenames.contains("rundll32.exe"))
        && (text.contains("javascript:") || has_url)
    {
        return true;
    }
    false
}

fn lolbin_command_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let command_line = context.command_line.as_str();
    if !lolbin_command_hit(command_line) {
        return None;
    }
    let lower = command_line.to_lowercase();
    let critical = LOLBIN_CRITICAL_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
        || SUSPICIOUS_CALLER_PARTS
            .iter()
            .any(|part| lower.contains(part));
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "LOLBin 下载/脚本执行命令行",
        format!("主体通过进程创建 API 执行高风险 LOLBin 命令：{command_line}"),
    ))
}

fn root_cert_install_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty() {
        return None;
    }
    if !path.contains("\\systemcertificates\\root\\certificates\\")
        && !path.contains("\\systemcertificates\\root\\protectedroots")
    {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    if !caller.is_empty() && is_windows_owned_path(&caller) {
        return None;
    }
    let severity = if is_suspicious_caller_path(&caller) {
        "critical"
    } else {
        "high"
    };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let value_raw = context.value_name.trim().trim_matches('"');
    let value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    Some((
        severity,
        "根证书存储写入/安装",
        format!(
            "主体 {caller_display} 通过 {} 向 {} 写入根证书配置（value={value}），可能尝试安装不受信任根证书实施中间人劫持。",
            context.api_name, context.registry_path
        ),
    ))
}

fn shell_folder_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty()
        || !(path.ends_with("\\currentversion\\explorer\\user shell folders")
            || path.ends_with("\\currentversion\\explorer\\shell folders"))
    {
        return None;
    }
    let value = context.value_name.trim().trim_matches('"').to_lowercase();
    let expected = SHELL_FOLDER_EXPECTED_SUFFIX
        .iter()
        .find(|(name, _)| *name == value)
        .map(|(_, suffix)| *suffix)?;
    let data = context.value_data.trim().to_string();
    if data.is_empty() {
        return None;
    }
    let lower = data.to_lowercase();
    let trimmed_lower = lower.trim_end_matches('\\');
    let unc_or_url = trimmed_lower.starts_with("\\\\")
        || trimmed_lower.contains("http://")
        || trimmed_lower.contains("https://");
    if !unc_or_url && trimmed_lower.ends_with(expected) {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let critical = is_suspicious_caller_path(&caller) || unc_or_url;
    let severity = if critical { "critical" } else { "high" };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    let target = format!("{}\\{display_value}", context.registry_path);
    Some((
        severity,
        "用户 Shell 文件夹重定向劫持",
        format!(
            "主体 {caller_display} 通过 {} 将用户 Shell 文件夹 {target} 重定向为异常路径 {data}，偏离标准用户目录布局，可能用于劫持启动项/桌面/文档访问或隐藏持久化。",
            context.api_name
        ),
    ))
}

fn native_messaging_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty() || !path.contains("\\nativemessaginghosts") {
        return None;
    }
    let value = context.value_name.trim().trim_matches('"').to_lowercase();
    if !matches!(value.as_str(), "" | "(default)" | "default") {
        return None;
    }
    let data = context.value_data.trim().trim_matches('"').to_string();
    if data.is_empty() {
        return None;
    }
    let lower_data = data.to_lowercase();
    let unc_or_url = lower_data.starts_with("\\\\")
        || lower_data.contains("http://")
        || lower_data.contains("https://");
    let bad_suffix = NATIVE_MESSAGING_BAD_SUFFIXES
        .iter()
        .any(|suffix| lower_data.ends_with(suffix));
    let suspicious = unc_or_url
        || bad_suffix
        || NATIVE_MESSAGING_SUSPICIOUS_MARKERS
            .iter()
            .any(|marker| lower_data.contains(marker));
    if !suspicious {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let critical = is_suspicious_caller_path(&caller) || unc_or_url || bad_suffix;
    let severity = if critical { "critical" } else { "high" };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    Some((
        severity,
        "浏览器本机消息宿主注册篡改",
        format!(
            "主体 {caller_display} 通过 {} 注册浏览器本机消息宿主 {} -> {data}，指向可疑/用户可写清单路径，可能用于扩展提权或持久化执行。",
            context.api_name, context.registry_path
        ),
    ))
}

fn print_provider_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty()
        || !path.contains("\\control\\print\\")
        || !PRINT_PROVIDER_PATH_PARTS
            .iter()
            .any(|part| path.contains(part))
    {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    if !caller.is_empty() && is_windows_owned_path(&caller) {
        return None;
    }
    let data = context.value_data.trim().trim_matches('"').to_string();
    if data.is_empty() {
        return None;
    }
    let lower_data = data.to_lowercase();
    let normalized_data = normalize_path_text(&data);
    let unc_or_url = lower_data.starts_with("\\\\")
        || lower_data.contains("http://")
        || lower_data.contains("https://");
    let suspicious = payload_is_suspicious(&data)
        || unc_or_url
        || ((normalized_data.ends_with(".dll") || normalized_data.ends_with(".exe"))
            && !is_windows_owned_path(&normalized_data));
    if !suspicious {
        return None;
    }
    let severity = if is_suspicious_caller_path(&caller) {
        "critical"
    } else {
        "high"
    };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    let target = format!("{}\\{display_value}", context.registry_path);
    Some((
        severity,
        "打印提供程序/监视器注册劫持",
        format!(
            "主体 {caller_display} 通过 {} 写入打印提供程序/监视器/处理器配置 {target}={data}，指向可疑模块路径，可能用于打印流程劫持或持久化。",
            context.api_name
        ),
    ))
}

fn lsa_package_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty()
        || !(path.ends_with("\\control\\lsa") || path.ends_with("\\control\\lsa\\osconfig"))
    {
        return None;
    }
    let value = context.value_name.trim().trim_matches('"').to_lowercase();
    if !LSA_PACKAGE_VALUES.contains(&value.as_str()) {
        return None;
    }
    let data = context.value_data.trim().to_string();
    if data.is_empty() {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    if !caller.is_empty() && is_windows_owned_path(&caller) {
        return None;
    }
    let lower_data = data.to_lowercase();
    let normalized_data = normalize_path_text(&data);
    let suspicious = lower_data.starts_with("\\\\")
        || lower_data.contains("http://")
        || lower_data.contains("https://")
        || LSA_PACKAGE_SUSPICIOUS_MARKERS
            .iter()
            .any(|marker| lower_data.contains(marker))
        || lower_data.contains(".dll")
        || ((lower_data.contains('\\') || lower_data.contains('/'))
            && !is_windows_owned_path(&normalized_data));
    if !suspicious {
        return None;
    }
    let severity = if is_suspicious_caller_path(&caller) {
        "critical"
    } else {
        "high"
    };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    let target = format!("{}\\{display_value}", context.registry_path);
    Some((
        severity,
        "LSA 认证/安全包配置篡改",
        format!(
            "主体 {caller_display} 通过 {} 修改 LSA 包列表 {target}={data}，可能注入恶意安全/认证包以劫持登录凭据或持久化。",
            context.api_name
        ),
    ))
}

fn office_addin_finding(context: &Normalized) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty()
        || !path.contains("\\microsoft\\office\\")
        || !path.contains("\\addins\\")
    {
        return None;
    }
    let value = context.value_name.trim().trim_matches('"').to_lowercase();
    let data = context.value_data.trim().to_string();
    if data.is_empty() {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller.clone()
    };
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    let target = format!("{}\\{display_value}", context.registry_path);
    if OFFICE_ADDIN_MANIFEST_VALUES.contains(&value.as_str()) {
        let lower_data = data.to_lowercase();
        let normalized_data = normalize_path_text(&data);
        let unc_or_url = lower_data.starts_with("\\\\")
            || lower_data.contains("http://")
            || lower_data.contains("https://");
        let suspicious = unc_or_url
            || OFFICE_ADDIN_SUSPICIOUS_MARKERS
                .iter()
                .any(|marker| lower_data.contains(marker))
            || (OFFICE_ADDIN_BAD_SUFFIXES
                .iter()
                .any(|suffix| normalized_data.ends_with(suffix))
                && !is_windows_owned_path(&normalized_data));
        if !suspicious {
            return None;
        }
        let severity = if suspicious_caller || unc_or_url {
            "critical"
        } else {
            "high"
        };
        return Some((
            severity,
            "Office 加载项注册劫持",
            format!(
                "主体 {caller_display} 通过 {} 将 Office 加载项 {target} 指向可疑清单/路径 {data}，可能借加载项实现持久化或代码执行。",
                context.api_name
            ),
        ));
    }
    if value == "loadbehavior"
        && matches!(data.to_lowercase().as_str(), "3" | "16" | "18")
        && suspicious_caller
    {
        return Some((
            "high",
            "Office 加载项注册劫持",
            format!(
                "来自可疑/未知路径的进程 {caller} 通过 {} 修改 Office 加载项 {target}={data}（启动时加载），可能利用加载项实现持久化。",
                context.api_name
            ),
        ));
    }
    None
}

fn winlogon_extension_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty() || !path.contains("\\currentversion\\winlogon") {
        return None;
    }
    let value = context.value_name.trim().trim_matches('"').to_lowercase();
    let data = context.value_data.trim().to_string();
    if data.is_empty() {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    let target = format!("{}\\{display_value}", context.registry_path);
    if path.ends_with("\\winlogon") && value == "ginadll" {
        return Some((
            "critical",
            "Winlogon 扩展配置篡改",
            format!(
                "主体 {caller_display} 通过 {} 修改 Winlogon 扩展项 {target}={data}，疑似配置恶意凭据采集 DLL（GinaDLL），可能劫持登录凭据。",
                context.api_name
            ),
        ));
    }
    let matched = (path.ends_with("\\winlogon")
        && (value == "notify" || value == "appsetup"))
        || (path.contains("\\winlogon\\notify\\") && value == "dllname");
    if !matched {
        return None;
    }
    let lower_data = data.to_lowercase();
    let normalized_data = normalize_path_text(&data);
    let unc_or_url = lower_data.starts_with("\\\\")
        || lower_data.contains("http://")
        || lower_data.contains("https://");
    let has_bad_module = (normalized_data.ends_with(".dll") || normalized_data.ends_with(".exe"))
        && !is_windows_owned_path(&normalized_data)
        && !normalized_data.starts_with('%');
    let suspicious = payload_is_suspicious(&data) || unc_or_url || has_bad_module;
    if !suspicious {
        return None;
    }
    let severity = if suspicious_caller {
        "critical"
    } else {
        "high"
    };
    Some((
        severity,
        "Winlogon 扩展配置篡改",
        format!(
            "主体 {caller_display} 通过 {} 修改 Winlogon 扩展项 {target}={data}，可能通过登录通知/配置脚本 DLL 实现持久化或凭据窃取。",
            context.api_name
        ),
    ))
}

fn service_mentioned(text: &str, service: &str) -> bool {
    if service.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    for (idx, _) in text.match_indices(service) {
        let before_ok = idx == 0 || !is_word(bytes[idx - 1]);
        let after_idx = idx + service.len();
        let after_ok = after_idx >= bytes.len() || !is_word(bytes[after_idx]);
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn credential_dump_command_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let raw = context.command_line.as_str();
    let text = raw
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return None;
    }
    let tokens = command_tokens(&text);
    let token_set: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    let exe = command_executable(&text).to_lowercase();
    let exe_base = if exe.is_empty() {
        String::new()
    } else {
        token_basename(&exe).to_string()
    };
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let mut matched = false;
    let mut strong = false;
    if basenames
        .iter()
        .any(|name| CREDENTIAL_DUMP_TOOL_BASENAMES.contains(name))
        || CREDENTIAL_DUMP_TOOL_BASENAMES.contains(&exe_base.as_str())
    {
        matched = true;
        strong = true;
    }
    if text.contains("comsvcs.dll") && (text.contains("minidump") || text.contains("#24")) {
        matched = true;
        strong = true;
    }
    let is_procdump = exe_base == "procdump"
        || exe_base == "procdump.exe"
        || exe_base == "procdump64"
        || exe_base == "procdump64.exe"
        || basenames.contains("procdump")
        || basenames.contains("procdump.exe")
        || basenames.contains("procdump64")
        || basenames.contains("procdump64.exe");
    if is_procdump && text.contains("lsass") {
        matched = true;
        if ["-ma", "-mm", "-mp", "/ma", "/mm", "/mp", "-e", "/e"]
            .iter()
            .any(|flag| token_set.contains(flag))
        {
            strong = true;
        }
    }
    if (basenames.contains("reg") || basenames.contains("reg.exe")) && token_set.contains("save") {
        let hive_tokens: Vec<&String> = tokens
            .iter()
            .filter(|token| {
                token.starts_with("hklm\\") || token.starts_with("\\registry\\machine\\")
            })
            .collect();
        if hive_tokens.iter().any(|token| {
            token.contains("\\sam") || token.contains("\\system") || token.contains("\\security")
        }) {
            matched = true;
        }
    }
    if (basenames.contains("ntdsutil") || basenames.contains("ntdsutil.exe"))
        && (token_set.contains("ifm")
            || text.contains("install from media")
            || (token_set.contains("create") && token_set.contains("full")))
    {
        matched = true;
        strong = true;
    }
    if (basenames.contains("esentutl") || basenames.contains("esentutl.exe"))
        && text.contains("ntds.dit")
    {
        matched = true;
    }
    if (basenames.contains("powershell")
        || basenames.contains("powershell.exe")
        || basenames.contains("pwsh")
        || basenames.contains("pwsh.exe"))
        && text.contains("lsass")
        && ["minidump", "out-minidump", "dumpminidump", "comsvcs", "procdump"]
            .iter()
            .any(|marker| text.contains(marker))
    {
        matched = true;
        strong = true;
    }
    if !matched {
        return None;
    }
    let risky_target = DUMP_OUTPUT_PATH_PARTS
        .iter()
        .any(|part| text.contains(part))
        || text.contains("\\\\")
        || text.contains("http://")
        || text.contains("https://");
    let severity = if strong || suspicious_caller || risky_target {
        "critical"
    } else {
        "high"
    };
    Some((
        severity,
        "凭据转储/窃取命令行",
        format!("主体通过进程创建 API 执行凭据转储/窃取相关命令：{raw}"),
    ))
}

fn security_service_command_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let raw = context.command_line.as_str();
    let text = raw
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return None;
    }
    let tokens = command_tokens(&text);
    let token_set: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    let exe = command_executable(&text).to_lowercase();
    let exe_base = if exe.is_empty() {
        String::new()
    } else {
        token_basename(&exe).to_string()
    };
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let ps = basenames.contains("powershell")
        || basenames.contains("powershell.exe")
        || basenames.contains("pwsh")
        || basenames.contains("pwsh.exe")
        || matches!(exe_base.as_str(), "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe");
    let wmic = basenames.contains("wmic")
        || basenames.contains("wmic.exe")
        || matches!(exe_base.as_str(), "wmic" | "wmic.exe");
    let sc = basenames.contains("sc")
        || basenames.contains("sc.exe")
        || matches!(exe_base.as_str(), "sc" | "sc.exe");
    let net = basenames.contains("net")
        || basenames.contains("net.exe")
        || basenames.contains("net1")
        || basenames.contains("net1.exe")
        || matches!(exe_base.as_str(), "net" | "net.exe" | "net1" | "net1.exe");
    let reg = basenames.contains("reg")
        || basenames.contains("reg.exe")
        || matches!(exe_base.as_str(), "reg" | "reg.exe");
    let mut targets: Vec<String> = Vec::new();
    let mut process_hit = String::new();
    if ps {
        let ps_stop = ["stop-service", "suspend-service", "remove-service", "disable-service"]
            .iter()
            .any(|command| text.contains(command));
        let ps_set = text.contains("set-service")
            && ["disabled", "stopped"]
                .iter()
                .any(|marker| text.contains(marker));
        if ps_stop || ps_set {
            for service in SECURITY_GUARD_SERVICES {
                if service_mentioned(&text, service) && !targets.iter().any(|item| item == service)
                {
                    targets.push(service.to_string());
                }
            }
        }
        if ["stop-process", "kill ", "taskkill"]
            .iter()
            .any(|command| text.contains(command))
        {
            for process in SECURITY_GUARD_PROCESSES {
                if text.contains(process) {
                    process_hit = process.to_string();
                    break;
                }
            }
        }
    }
    if wmic
        && token_set.contains("service")
        && ["stopservice", "delete", "changeservice"]
            .iter()
            .any(|value| token_set.contains(value))
    {
        for service in SECURITY_GUARD_SERVICES {
            if service_mentioned(&text, service) && !targets.iter().any(|item| item == service) {
                targets.push(service.to_string());
            }
        }
    }
    if reg
        && token_set.contains("add")
        && text.contains("\\services\\")
        && token_set.contains("start")
        && ["4", "0x4"].iter().any(|value| token_set.contains(value))
    {
        for service in SECURITY_GUARD_SERVICES {
            if text.contains(&format!("\\services\\{service}"))
                && !targets.iter().any(|item| item == service)
            {
                targets.push(service.to_string());
            }
        }
    }
    if sc
        && (token_set.contains("stop") || token_set.contains("delete"))
    {
        for service in SECURITY_EXTRA_SERVICES {
            if service_mentioned(&text, service) && !targets.iter().any(|item| item == service) {
                targets.push(service.to_string());
            }
        }
    } else if sc
        && token_set.contains("config")
        && ["disabled", "4", "0x4"].iter().any(|value| token_set.contains(value))
    {
        for service in SECURITY_EXTRA_SERVICES {
            if service_mentioned(&text, service) && !targets.iter().any(|item| item == service) {
                targets.push(service.to_string());
            }
        }
    }
    if net && token_set.contains("stop") {
        for service in SECURITY_EXTRA_SERVICES {
            if service_mentioned(&text, service) && !targets.iter().any(|item| item == service) {
                targets.push(service.to_string());
            }
        }
    }
    if basenames.contains("taskkill")
        || basenames.contains("taskkill.exe")
        || matches!(exe_base.as_str(), "taskkill" | "taskkill.exe")
    {
        if text.contains("sysmon64.exe") && process_hit.is_empty() {
            process_hit = "sysmon64.exe".to_string();
        } else if text.contains("sysmon.exe") && process_hit.is_empty() {
            process_hit = "sysmon.exe".to_string();
        }
    }
    if targets.is_empty() && process_hit.is_empty() {
        return None;
    }
    let process_core = matches!(
        process_hit.as_str(),
        "msmpeng.exe" | "securityhealthservice.exe" | "senseir.exe" | "mpcmdrun.exe"
    );
    let critical = targets
        .iter()
        .any(|service| SECURITY_CORE_SERVICES.contains(&service.as_str()))
        || process_core
        || suspicious_caller
        || LATERAL_ENCODED_MARKERS
            .iter()
            .any(|marker| text.contains(marker));
    let severity = if critical { "critical" } else { "high" };
    targets.sort();
    let target_text = if targets.is_empty() {
        process_hit
    } else {
        targets.join("、")
    };
    Some((
        severity,
        "安全/防火墙服务被命令停用",
        format!(
            "主体通过进程创建 API 尝试停用/删除安全、防火墙或日志监控服务/进程（{target_text}）：{raw}"
        ),
    ))
}

fn remote_access_enable_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    if context.operation == "registry_set" {
        let normalized = normalize_path_text(&context.registry_path);
        let path = normalized.trim_end_matches('\\');
        let value = context.value_name.trim().trim_matches('"').to_lowercase();
        let data = context.value_data.trim().to_lowercase();
        if path.is_empty() {
            return None;
        }
        let rdp_path = path.ends_with("\\currentcontrolset\\control\\terminal server")
            || path.ends_with("\\policies\\microsoft\\windows nt\\terminal services")
            || path.ends_with("\\currentcontrolset\\control\\terminal server\\winstations\\rdp-tcp");
        if rdp_path && value == "fdenytsconnections" && (data == "0" || data == "false") {
            let severity = if suspicious_caller { "critical" } else { "high" };
            let caller_display = if caller.is_empty() {
                "(未知映像)".to_string()
            } else {
                caller
            };
            return Some((
                severity,
                "远程桌面（RDP）被开放",
                format!(
                    "主体 {caller_display} 通过 {} 写入 {}\\{}={data}，将终端服务配置为允许远程桌面连接，可能被用于远程访问或攻击者持久化入口。",
                    context.api_name, context.registry_path, context.value_name
                ),
            ));
        }
        return None;
    }
    if context.operation != "process_create" {
        return None;
    }
    let raw = context.command_line.as_str();
    let text = raw
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return None;
    }
    let tokens = command_tokens(&text);
    let token_set: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    let exe = command_executable(&text).to_lowercase();
    let exe_base = if exe.is_empty() {
        String::new()
    } else {
        token_basename(&exe).to_string()
    };
    let mut matched = false;
    if (basenames.contains("reg")
        || basenames.contains("reg.exe")
        || matches!(exe_base.as_str(), "reg" | "reg.exe"))
        && token_set.contains("add")
        && text.contains("fdenytsconnections")
        && (token_set.contains("0") || token_set.contains("false"))
    {
        matched = true;
    }
    if (basenames.contains("powershell")
        || basenames.contains("powershell.exe")
        || basenames.contains("pwsh")
        || basenames.contains("pwsh.exe")
        || matches!(exe_base.as_str(), "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe"))
        && ["set-itemproperty", "new-itemproperty", "set-item", "new-item"]
            .iter()
            .any(|command| text.contains(command))
        && text.contains("fdenytsconnections")
        && (token_set.contains("0") || token_set.contains("false"))
    {
        matched = true;
    }
    if basenames.contains("netsh")
        || basenames.contains("netsh.exe")
        || matches!(exe_base.as_str(), "netsh" | "netsh.exe")
    {
        if token_set.contains("advfirewall")
            && token_set.contains("add")
            && token_set.contains("rule")
            && tokens
                .iter()
                .any(|token| token == "allow" || token.ends_with("=allow"))
            && (text.contains("3389")
                || text.contains("remotedesktop")
                || text.contains("remote desktop"))
        {
            matched = true;
        } else if token_set.contains("firewall")
            && text.contains("remotedesktop")
            && token_set.contains("enable")
        {
            matched = true;
        }
    }
    if !matched {
        return None;
    }
    let critical = suspicious_caller
        || LATERAL_ENCODED_MARKERS
            .iter()
            .any(|marker| text.contains(marker))
        || SUSPICIOUS_CALLER_PARTS.iter().any(|part| text.contains(part));
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "远程桌面（RDP）/远程访问被命令开放",
        format!("主体通过进程创建 API 开放远程桌面或远程访问入口：{raw}"),
    ))
}

fn browser_data_theft_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let raw = context.command_line.as_str();
    let text = raw
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return None;
    }
    let tokens = command_tokens(&text);
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    let exe = command_executable(&text).to_lowercase();
    let exe_base = if exe.is_empty() {
        String::new()
    } else {
        token_basename(&exe).to_string()
    };
    if !basenames
        .iter()
        .any(|name| COPY_OR_ARCHIVE_BASENAMES.contains(name))
        && !COPY_OR_ARCHIVE_BASENAMES.contains(&exe_base.as_str())
    {
        return None;
    }
    if !BROWSER_DATA_FILE_MARKERS
        .iter()
        .any(|marker| text.contains(marker))
    {
        return None;
    }
    if !BROWSER_PROFILE_MARKERS
        .iter()
        .any(|marker| text.contains(marker))
    {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let archive_used = ARCHIVE_TOOL_MARKERS
        .iter()
        .any(|marker| text.contains(marker))
        || basenames.iter().any(|name| {
            matches!(
                *name,
                "compress-archive"
                    | "7z"
                    | "7z.exe"
                    | "7za"
                    | "7za.exe"
                    | "rar"
                    | "rar.exe"
                    | "winrar.exe"
                    | "tar"
                    | "tar.exe"
            )
        });
    let risky_destination = BROWSER_THEFT_DEST_PARTS
        .iter()
        .any(|part| text.contains(part))
        || text.contains("\\\\")
        || text.contains("http://")
        || text.contains("https://");
    let critical = suspicious_caller
        || risky_destination
        || archive_used
        || LATERAL_ENCODED_MARKERS
            .iter()
            .any(|marker| text.contains(marker));
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "浏览器凭据/会话数据被复制导出",
        format!("主体通过进程创建 API 使用复制/打包工具导出浏览器凭据或会话数据文件：{raw}"),
    ))
}

fn webserver_shell_spawn_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let caller_base = caller.rsplit('\\').next().unwrap_or("").to_string();
    if caller_base.is_empty() {
        return None;
    }
    let is_web = WEB_SERVER_BASENAMES.contains(&caller_base.as_str())
        || (caller_base.starts_with("tomcat") && caller_base.ends_with(".exe"));
    let is_database = DATABASE_SERVER_BASENAMES.contains(&caller_base.as_str());
    if !is_web && !is_database {
        return None;
    }
    let raw = context.command_line.as_str();
    if raw.trim().is_empty() {
        return None;
    }
    let exe = command_executable(raw).to_lowercase();
    let exe_base = if exe.is_empty() {
        String::new()
    } else {
        exe.rsplit('\\').next().unwrap_or("").to_string()
    };
    let tokens = command_tokens(raw);
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    if !SHELL_CHILD_BASENAMES.contains(&exe_base.as_str())
        && !basenames.iter().any(|name| SHELL_CHILD_BASENAMES.contains(name))
    {
        return None;
    }
    let lower = raw.to_lowercase();
    let suspicious = LATERAL_ENCODED_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
        || SUSPICIOUS_CALLER_PARTS.iter().any(|part| lower.contains(part))
        || lower.contains("http://")
        || lower.contains("https://");
    let critical = is_web || suspicious;
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "服务端进程派生脚本宿主命令",
        format!(
            "Web/数据库服务进程 {caller_base} 通过进程创建 API 启动脚本宿主或系统工具子进程：{raw}"
        ),
    ))
}

fn installer_lolbin_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "process_create" {
        return None;
    }
    let raw = context.command_line.as_str();
    let text = raw
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return None;
    }
    let tokens = command_tokens(&text);
    let token_set: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    let exe = command_executable(&text).to_lowercase();
    let exe_base = if exe.is_empty() {
        String::new()
    } else {
        token_basename(&exe).to_string()
    };
    let has_url = text.contains("http://") || text.contains("https://");
    let has_unc = text.contains("\\\\");
    let has_temp = INSTALLER_TEMP_PARTS
        .iter()
        .any(|part| text.contains(part));
    let mut matched = false;
    let mut remote_only = false;
    if (basenames.contains("msiexec")
        || basenames.contains("msiexec.exe")
        || matches!(exe_base.as_str(), "msiexec" | "msiexec.exe"))
        && ["/i", "-i", "/package", "-package", "/update", "-update", "/f", "-f"]
            .iter()
            .any(|flag| token_set.contains(flag))
        && (has_url || has_unc)
    {
        matched = true;
        remote_only = !has_url;
    }
    if (basenames.contains("installutil")
        || basenames.contains("installutil.exe")
        || matches!(exe_base.as_str(), "installutil" | "installutil.exe"))
        && (has_url || has_unc || has_temp)
    {
        matched = true;
    }
    if !matched {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let critical = suspicious_caller
        || has_url
        || (!remote_only && (has_temp || has_unc))
        || LATERAL_ENCODED_MARKERS
            .iter()
            .any(|marker| text.contains(marker));
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "安装器 LOLBin 远程/临时路径执行",
        format!("主体通过进程创建 API 使用安装器/安装工具从远程或可疑临时路径执行载荷：{raw}"),
    ))
}

fn netsh_helper_abuse_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller.clone()
    };
    if context.operation == "registry_set" {
        let normalized = normalize_path_text(&context.registry_path);
        let path = normalized.trim_end_matches('\\');
        if !NETSH_HELPER_KEY_SUFFIXES
            .iter()
            .any(|suffix| path.ends_with(suffix))
        {
            return None;
        }
        let data = context.value_data.trim().trim_matches('"').to_string();
        let lower_data = data.to_lowercase();
        if data.is_empty() || !lower_data.contains(".dll") {
            return None;
        }
        let normalized_data = normalize_path_text(&data);
        let unc_or_url = lower_data.starts_with("\\\\")
            || lower_data.contains("http://")
            || lower_data.contains("https://");
        if is_windows_owned_path(&normalized_data) && !unc_or_url && !suspicious_caller {
            return None;
        }
        let value_raw = context.value_name.trim();
        let display_value = if value_raw.is_empty() {
            "(默认)"
        } else {
            value_raw
        };
        let target = format!("{}\\{}", context.registry_path, display_value);
        let critical = suspicious_caller || unc_or_url || payload_is_suspicious(&data);
        let severity = if critical { "critical" } else { "high" };
        return Some((
            severity,
            "Netsh 助手 DLL 持久化",
            format!(
                "主体 {caller_display} 通过 {} 在 {target} 注册 Netsh 助手 DLL {data}，可能借 netsh add helper 实现持久化或命令劫持。",
                context.api_name
            ),
        ));
    }
    if context.operation != "process_create" {
        return None;
    }
    let raw = context.command_line.as_str();
    let text = raw
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() || !text.contains("netsh") {
        return None;
    }
    let tokens = command_tokens(&text);
    let token_set: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let basenames: HashSet<&str> = tokens.iter().map(|token| token_basename(token)).collect();
    let exe = command_executable(&text).to_lowercase();
    let exe_base = if exe.is_empty() {
        String::new()
    } else {
        token_basename(&exe).to_string()
    };
    if !(basenames.contains("netsh")
        || basenames.contains("netsh.exe")
        || matches!(exe_base.as_str(), "netsh" | "netsh.exe"))
    {
        return None;
    }
    if !(token_set.contains("add") && token_set.contains("helper")) {
        return None;
    }
    let dll = tokens
        .iter()
        .rev()
        .find(|token| token.to_lowercase().ends_with(".dll"))
        .cloned()?;
    let lower_dll = dll.to_lowercase();
    let normalized_dll = normalize_path_text(&dll);
    let unc_or_url = lower_dll.starts_with("\\\\")
        || lower_dll.contains("http://")
        || lower_dll.contains("https://");
    if is_windows_owned_path(&normalized_dll) && !unc_or_url && !suspicious_caller {
        return None;
    }
    let critical = suspicious_caller || unc_or_url || payload_is_suspicious(&dll);
    let severity = if critical { "critical" } else { "high" };
    Some((
        severity,
        "Netsh 助手 DLL 持久化",
        format!("主体通过进程创建 API 执行 netsh add helper 注册助手 DLL {dll}：{raw}"),
    ))
}

fn safeboot_tamper_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" && context.operation != "registry_delete" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty() {
        return None;
    }
    let index = path.rfind(SAFEBOOT_KEY_SUFFIX)?;
    let tail = &path[index + SAFEBOOT_KEY_SUFFIX.len()..];
    if !tail.is_empty() && !tail.starts_with('\\') {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let value = context.value_name.trim().trim_matches('"').to_lowercase();
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    if context.operation == "registry_delete" {
        let target = if display_value == "(默认)" {
            context.registry_path.clone()
        } else {
            format!("{}\\{}", context.registry_path, display_value)
        };
        return Some((
            "critical",
            "安全模式配置篡改（SafeBoot）",
            format!(
                "主体 {caller_display} 通过 {} 删除安全模式启动配置 {target}，疑似阻止系统进入安全模式以便对抗安全排查。",
                context.api_name
            ),
        ));
    }
    let data = context.value_data.trim().to_string();
    let severity = if tail.contains("\\option")
        || SAFEBOOT_CRITICAL_VALUES.contains(&value.as_str())
        || suspicious_caller
    {
        "critical"
    } else {
        "high"
    };
    let target = format!("{}\\{}", context.registry_path, display_value);
    Some((
        severity,
        "安全模式配置篡改（SafeBoot）",
        format!(
            "主体 {caller_display} 通过 {} 修改安全模式配置 {target}={data}，可能改变安全模式启动项（如 AlternateShell），用于持久化或阻断安全模式排查。",
            context.api_name
        ),
    ))
}

fn wdigest_credential_abuse_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if !path.ends_with(WDIGEST_KEY_SUFFIX) {
        return None;
    }
    let value = context.value_name.trim().trim_matches('"').to_lowercase();
    let data = context.value_data.trim().trim_matches('"').to_lowercase();
    if value != "uselogoncredential" || !matches!(data.as_str(), "1" | "true" | "0x1") {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    Some((
        "critical",
        "WDigest 明文凭据缓存被启用",
        format!(
            "主体 {caller_display} 通过 {} 将 {}\\{display_value} 设为 {data}，启用 WDigest 明文口令缓存，凭据可被内存窃取工具直接读取。",
            context.api_name, context.registry_path
        ),
    ))
}

fn security_restriction_abuse_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty()
        || !SECURITY_RESTRICTION_PATH_MARKERS
            .iter()
            .any(|marker| path.contains(marker))
    {
        return None;
    }
    let value = context.value_name.trim().trim_matches('"').to_lowercase();
    if !SECURITY_RESTRICTION_VALUES.contains(&value.as_str()) {
        return None;
    }
    let data = context.value_data.trim().trim_matches('"').to_lowercase();
    if !matches!(data.as_str(), "1" | "true" | "0x1") {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let basename = caller.rsplit('\\').next().unwrap_or("");
    if is_windows_owned_path(&caller)
        && GP_TRUSTED_WRITERS.contains(&basename)
        && path.contains("\\policies\\")
    {
        return None;
    }
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let severity = if suspicious_caller { "critical" } else { "high" };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    Some((
        severity,
        "安全工具/管理限制策略被启用",
        format!(
            "主体 {caller_display} 通过 {} 将策略 {}\\{display_value} 设为 {data}，限制任务管理器/注册表编辑器/命令行等系统管理工具，常见于恶意软件对抗排查。",
            context.api_name, context.registry_path
        ),
    ))
}

fn appcert_dll_abuse_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if !path.ends_with(APPCERT_DLLS_SUFFIX) {
        return None;
    }
    let data = context.value_data.trim().trim_matches('"').to_string();
    if data.is_empty() {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let lower_data = data.to_lowercase();
    let normalized_data = normalize_path_text(&data);
    let unc_or_url = lower_data.starts_with("\\\\")
        || lower_data.contains("http://")
        || lower_data.contains("https://");
    let suspicious_data = unc_or_url
        || payload_is_suspicious(&data)
        || (!is_windows_owned_path(&normalized_data)
            && (normalized_data.contains('\\') || normalized_data.ends_with(".dll")));
    let severity = if suspicious_caller || suspicious_data {
        "critical"
    } else {
        "high"
    };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    Some((
        severity,
        "AppCertDlls 注入持久化",
        format!(
            "主体 {caller_display} 通过 {} 将 AppCertDlls 项 {display_value} 写入 {data}，系统将在进程创建时加载该 DLL，常被用于注入与持久化。",
            context.api_name
        ),
    ))
}

fn shell_extension_abuse_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if path.is_empty() {
        return None;
    }
    let hook_key = SHELL_HOOK_REGISTRY_SUFFIXES
        .iter()
        .any(|suffix| path.ends_with(suffix) || path.contains(&format!("{suffix}\\")));
    let extension_key = SHELL_EXTENSION_MARKERS
        .iter()
        .any(|marker| path.contains(marker));
    if !(hook_key || extension_key) {
        return None;
    }
    let data = context.value_data.trim().trim_matches('"').to_string();
    if data.is_empty() {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller.clone()
    };
    let lower_data = data.to_lowercase();
    let normalized_data = normalize_path_text(&data);
    let unc_or_url = lower_data.starts_with("\\\\")
        || lower_data.contains("http://")
        || lower_data.contains("https://");
    let path_like = (normalized_data.contains('\\') || data.contains('/'))
        && (SHELL_EXTENSION_EXEC_SUFFIXES
            .iter()
            .any(|suffix| normalized_data.ends_with(suffix))
            || lower_data.starts_with("\\\\"));
    let suspicious_data = unc_or_url
        || payload_is_suspicious(&data)
        || (path_like && !is_windows_owned_path(&normalized_data));
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    let target = format!("{}\\{display_value}", context.registry_path);
    if hook_key {
        let severity = if suspicious_caller || suspicious_data {
            "critical"
        } else {
            "high"
        };
        return Some((
            severity,
            "Shell 扩展/BHO 注册劫持",
            format!(
                "主体 {caller_display} 通过 {} 写入 Shell 扩展注册项 {target}={data}，可随资源管理器/Shell 执行加载任意模块。",
                context.api_name
            ),
        ));
    }
    if !(suspicious_data || suspicious_caller) {
        return None;
    }
    let severity = if suspicious_caller || unc_or_url || suspicious_data {
        "critical"
    } else {
        "high"
    };
    Some((
        severity,
        "Shell 扩展/BHO 注册劫持",
        format!(
            "主体 {caller_display} 通过 {} 写入 Shell 扩展/BHO 注册项 {target}={data}，指向可疑路径，可能劫持 Shell 扩展或加载恶意对象。",
            context.api_name
        ),
    ))
}

fn ime_hijack_abuse_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    let marker_index = path.find(IME_KEYBOARD_LAYOUTS_MARKER)?;
    let tail = &path[marker_index + IME_KEYBOARD_LAYOUTS_MARKER.len()..];
    if tail.is_empty() || tail.contains('\\') {
        return None;
    }
    let value = context.value_name.trim().trim_matches('"').to_lowercase();
    if !IME_MODULE_VALUES.contains(&value.as_str()) {
        return None;
    }
    let data = context.value_data.trim().trim_matches('"').to_string();
    if data.is_empty() {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let lower_data = data.to_lowercase();
    let normalized_data = normalize_path_text(&data);
    let unc_or_url = lower_data.starts_with("\\\\")
        || lower_data.contains("http://")
        || lower_data.contains("https://");
    let has_path = normalized_data.contains('\\') || data.contains('/');
    let suspicious_path = has_path && !is_windows_owned_path(&normalized_data);
    let suspicious = unc_or_url
        || suspicious_path
        || payload_is_suspicious(&data)
        || (suspicious_caller
            && IME_MODULE_SUFFIXES
                .iter()
                .any(|suffix| lower_data.ends_with(suffix)));
    if !suspicious {
        return None;
    }
    let severity = if suspicious_caller || unc_or_url {
        "critical"
    } else {
        "high"
    };
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    let target = format!("{}\\{display_value}", context.registry_path);
    Some((
        severity,
        "输入法(IME)模块加载劫持",
        format!(
            "主体 {caller_display} 通过 {} 修改输入法/键盘布局模块配置 {target}={data}，可能劫持输入法加载路径或指向可疑模块。",
            context.api_name
        ),
    ))
}

fn wsh_policy_abuse_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "registry_set" {
        return None;
    }
    let normalized = normalize_path_text(&context.registry_path);
    let path = normalized.trim_end_matches('\\');
    if !path.ends_with(WSH_SETTINGS_SUFFIX) {
        return None;
    }
    let value = context.value_name.trim().trim_matches('"').to_lowercase();
    let data = context.value_data.trim().trim_matches('"').to_lowercase();
    if value != "enabled" || !matches!(data.as_str(), "0" | "false" | "0x0") {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let severity = if suspicious_caller { "critical" } else { "high" };
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    let value_raw = context.value_name.trim();
    let display_value = if value_raw.is_empty() {
        "(默认)"
    } else {
        value_raw
    };
    Some((
        severity,
        "Windows Script Host 策略被禁用",
        format!(
            "主体 {caller_display} 通过 {} 将 {}\\{display_value} 设为 {data}，禁用 Windows Script Host 脚本执行，常被恶意软件用于规避脚本排查。",
            context.api_name, context.registry_path
        ),
    ))
}

fn startup_folder_abuse_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    let operation = context.operation.as_str();
    if operation != "file_write" && operation != "file_move" {
        return None;
    }
    let raw_path = if operation == "file_write" {
        if !context.file_path.is_empty() {
            context.file_path.as_str()
        } else {
            context.file_target.as_str()
        }
    } else {
        context.file_target.as_str()
    };
    let path = normalize_path_text(raw_path);
    if path.is_empty() {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    let suspicious_caller = is_suspicious_caller_path(&caller);
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller.clone()
    };
    let basename = caller.rsplit('\\').next().unwrap_or("");
    let is_startup = path.ends_with("\\start menu\\programs\\startup")
        || STARTUP_DIR_MARKERS
            .iter()
            .any(|marker| path.contains(marker));
    if is_startup {
        let leaf = path.rsplit('\\').next().unwrap_or("");
        let suffix = if leaf.contains('.') {
            format!(".{}", leaf.rsplit('.').next().unwrap_or(""))
        } else {
            String::new()
        };
        if suspicious_caller {
            return Some((
                "critical",
                "启动目录/计划任务目录写入",
                format!(
                    "来自可疑/未知路径的进程 {caller_display} 通过 {} 向开机启动目录写入文件 {path}，可能用于持久化。",
                    context.api_name
                ),
            ));
        }
        if STARTUP_DANGEROUS_SUFFIXES.contains(&suffix.as_str()) {
            return Some((
                "critical",
                "启动目录/计划任务目录写入",
                format!(
                    "进程 {caller_display} 通过 {} 向开机启动目录写入可执行/脚本文件 {path}，可能用于持久化。",
                    context.api_name
                ),
            ));
        }
        return None;
    }
    if TASKS_DIR_MARKERS.iter().any(|marker| path.contains(marker)) {
        if is_windows_owned_path(&caller) && TASK_SERVICE_WRITERS.contains(&basename) {
            return None;
        }
        let severity = if suspicious_caller { "critical" } else { "high" };
        return Some((
            severity,
            "启动目录/计划任务目录写入",
            format!(
                "进程 {caller_display} 通过 {} 直接写入计划任务目录 {path}，可能绕过任务计划服务创建持久化任务。",
                context.api_name
            ),
        ));
    }
    None
}

fn clipboard_access_abuse_finding(
    context: &Normalized,
) -> Option<(&'static str, &'static str, String)> {
    if context.operation != "clipboard_read" {
        return None;
    }
    let caller = normalize_path_text(&context.caller_image);
    if !is_suspicious_caller_path(&caller) {
        return None;
    }
    let caller_display = if caller.is_empty() {
        "(未知映像)".to_string()
    } else {
        caller
    };
    Some((
        "critical",
        "可疑进程读取剪贴板数据",
        format!(
            "来自可疑/未知路径的进程 {caller_display} 通过 {} 读取剪贴板内容，可能窃取口令、令牌或敏感文本。",
            context.api_name
        ),
    ))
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
    // UEFI firmware environment variables (Secure Boot keys, BootOrder, boot####)
    // are writable only with SeSystemEnvironmentPrivilege and have no legitimate
    // reason to be modified by processes outside Windows/Program Files.
    if context.operation == "firmware_set"
        || matches!(
            context.api_name.as_str(),
            "SetFirmwareEnvironmentVariableW" | "SetFirmwareEnvironmentVariableA"
        )
    {
        let var = context
            .value_name
            .trim()
            .trim_matches('"')
            .to_lowercase();
        let caller = normalize_path_text(&context.caller_image);
        if !is_windows_owned_path(&caller) {
            let boot_slot = var.len() == 8
                && var.starts_with("boot")
                && var[4..].chars().all(|ch| ch.is_ascii_hexdigit());
            let sensitive = matches!(
                var.as_str(),
                "secureboot"
                    | "pk"
                    | "kek"
                    | "db"
                    | "dbx"
                    | "bootorder"
                    | "bootnext"
                    | "bootcurrent"
                    | "setupmode"
                    | "custommode"
                    | "auditmode"
                    | "deployedmode"
                    | "osindications"
            ) || boot_slot;
            let severity = if sensitive { "critical" } else { "high" };
            let title = if sensitive {
                "UEFI 安全启动/启动变量被篡改"
            } else {
                "UEFI 固件变量被修改"
            };
            let guid = context.registry_path.trim();
            return Some((
                severity,
                title,
                format!(
                    "进程 {} 通过 {} 修改 UEFI 固件变量 {}（GUID={}），疑似篡改安全启动信任链、启动顺序或注入 UEFI 持久化载荷。",
                    if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
                    context.api_name,
                    if context.value_name.trim().is_empty() {
                        "(未知变量)"
                    } else {
                        context.value_name.trim()
                    },
                    if guid.is_empty() { "未知" } else { guid }
                ),
            ));
        }
    }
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
        if path.contains("\\control\\session manager\\knowndlls") {
            let caller = normalize_path_text(&context.caller_image);
            if !(is_windows_owned_path(&caller) && !is_suspicious_caller_path(&caller)) {
                return Some((
                    "critical",
                    "KnownDlls 劫持配置被篡改",
                    format!(
                        "进程 {} 通过 {} 修改 KnownDlls 注册表项 {}（{}），可能将系统 DLL 加载重定向到恶意模块实施 DLL 劫持。",
                        if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
                        context.api_name,
                        context.registry_path,
                        if value.is_empty() { "默认值" } else { value.as_str() }
                    ),
                ));
            }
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
            if path.contains("\\services\\trustedinstaller")
                && matches!(value.as_str(), "start" | "imagepath")
            {
                let caller = normalize_path_text(&context.caller_image);
                if !is_windows_owned_path(&caller) {
                    return Some((
                        "critical",
                        "TrustedInstaller 服务配置被篡改",
                        format!(
                            "进程 {} 修改 TrustedInstaller 服务的 {value} 配置，疑似借其高权限执行载荷。",
                            if caller.is_empty() { "(未知映像)" } else { caller.as_str() }
                        ),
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
        if path.contains("\\control\\session manager\\knowndlls") {
            let caller = normalize_path_text(&context.caller_image);
            if !(is_windows_owned_path(&caller) && !is_suspicious_caller_path(&caller)) {
                let target = if value.is_empty() {
                    context.registry_path.clone()
                } else {
                    format!("{}\\{}", context.registry_path, value)
                };
                return Some((
                    "critical",
                    "KnownDlls 劫持配置被删除",
                    format!(
                        "进程 {} 通过 {} 删除 KnownDlls 注册表配置 {target}，可能移除系统 DLL 重定向保护或为 DLL 劫持创造条件。",
                        if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
                        context.api_name
                    ),
                ));
            }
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
        if name == "trustedinstaller"
            && matches!(action.as_str(), "config" | "delete" | "start")
        {
            let caller = normalize_path_text(&context.caller_image);
            if !is_windows_owned_path(&caller) {
                return Some((
                    "critical",
                    "TrustedInstaller 服务被操控",
                    format!(
                        "进程 {} 通过 {} 对 TrustedInstaller 服务执行 {action} 操作，疑似借其高权限身份执行载荷。",
                        if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
                        context.api_name
                    ),
                ));
            }
        }
        if SECURITY_SERVICES.contains(&name.as_str()) {
            if matches!(action.as_str(), "create" | "config" | "delete") {
                return Some((
                    "critical",
                    "安全服务被创建/重配/删除",
                    format!("尝试通过服务 API 对安全服务执行 {action} 操作：{name}"),
                ));
            }
            if action == "control" && matches!(control, 1..=3) {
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
                        | "file_delete" | "file_move" | "file_write" | "device_open"
                        | "device_control" | "device_write" | "clipboard_read"
                        | "network_download" | "network_connect" | "module_load"
                        | "defense_evasion" | "driver_unload" | "dpapi_decrypt" | "section"
                        | "registry_query" | "lsa_query"
                        | "credential_query" | "debug_attach" | "firmware_set"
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
        } else if enabled(Detector::RemoteInjection)
            && (INJECTION_SENSITIVE_PROCESSES.contains(&basename.as_str())
                || basename.contains("dreamav"))
            && (has_op("thread_create") || has_op("apc") || has_op("set_context"))
        {
            findings.push(make(
                Detector::RemoteInjection,
                "critical",
                95.0,
                "向关键进程执行远程注入",
                format!(
                    "同一主体在窗口内对关键进程 {basename} 执行远程线程/APC/上下文改写操作，未观察到前置内存写入，疑似利用已有内存或系统调用链实施注入。"
                ),
            ));
        } else if enabled(Detector::RemoteInjection)
            && history.iter().filter(|row| row.op == "apc").count() >= 2
            && is_suspicious_caller_path(&normalize_path_text(&context.caller_image))
        {
            findings.push(make(
                Detector::RemoteInjection,
                "high",
                90.0,
                "跨进程 APC 队列注入",
                "来自可疑/未知路径的同一主体在窗口内多次向目标进程线程排入 APC，即使未观察到前置内存写入也符合 APC 注入链。"
                    .to_string(),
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
            && (has_op("write") || has_op("mapview"))
            && (has_op("set_context") || has_op("resume") || has_op("thread_create"))
        {
            findings.push(make(
                Detector::ProcessHollowing,
                "critical",
                95.0,
                "进程镂空/映像替换",
                "挂起或卸载目标映像后写入/映射内存并恢复/重设线程上下文，符合进程镂空 API 链。"
                    .to_string(),
            ));
        }
        if enabled(Detector::ProcessHollowing)
            && context.operation == "process_create"
            && context.section_handle != 0
            && matches!(
                context.api_name.as_str(),
                "NtCreateProcess" | "NtCreateProcessEx"
            )
        {
            let caller = normalize_path_text(&context.caller_image);
            let trusted = !caller.is_empty()
                && is_windows_owned_path(&caller)
                && !is_suspicious_caller_path(&caller);
            if !trusted {
                let suspicious = is_suspicious_caller_path(&caller);
                findings.push(make(
                    Detector::ProcessHollowing,
                    if suspicious { "critical" } else { "high" },
                    if suspicious { 95.0 } else { 90.0 },
                    "从内存节区直接创建进程（进程幽灵/替身注入）",
                    format!(
                        "进程 {} 通过 {} 使用 SectionHandle 创建进程，绕过正常映像文件加载流程，疑似 Process Ghosting/Doppelgänging 或节区注入。",
                        if caller.is_empty() { "(未知映像)" } else { caller.as_str() },
                        context.api_name
                    ),
                ));
            }
        }
        if enabled(Detector::ProcessHollowing)
            && context.operation == "process_create"
            && context.api_name == "RtlCreateProcessReflection"
        {
            let caller = normalize_path_text(&context.caller_image);
            let trusted = !caller.is_empty()
                && is_windows_owned_path(&caller)
                && !is_suspicious_caller_path(&caller);
            if !trusted {
                let suspicious = is_suspicious_caller_path(&caller);
                findings.push(make(
                    Detector::ProcessHollowing,
                    if suspicious { "critical" } else { "high" },
                    if suspicious { 95.0 } else { 90.0 },
                    "进程反射克隆执行代码（Process Reflection 注入）",
                    format!(
                        "进程 {} 通过 RtlCreateProcessReflection 克隆进程并执行反射代码，可绕过常规远程线程/APC 注入监控，疑似进程反射注入。",
                        if caller.is_empty() { "(未知映像)" } else { caller.as_str() }
                    ),
                ));
            }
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
            && context.thread_id == 0
        {
            let module = context.module.trim().replace('/', "\\").to_lowercase();
            let module_has_path = !module.is_empty()
                && (SUSPICIOUS_HOOK_PATH_PARTS
                    .iter()
                    .any(|part| module.contains(part))
                    || module.contains("\\..\\")
                    || module.starts_with(".\\")
                    || module.starts_with("..\\"));
            if HIGH_RISK_HOOK_IDS.contains(&context.hook_id)
                && suspicious_hook_module(&context.module)
            {
                findings.push(make(
                    Detector::GlobalHook,
                    "high",
                    90.0,
                    "全局高风险钩子安装",
                    format!(
                        "主体安装全局高风险钩子（hook_id={}），模块位于可疑路径或为空，可能用于键盘记录/消息劫持或 DLL 注入。",
                        context.hook_id
                    ),
                ));
            } else if module_has_path {
                findings.push(make(
                    Detector::GlobalHook,
                    "high",
                    88.0,
                    "全局钩子从可疑路径加载模块",
                    format!(
                        "主体安装全局钩子（hook_id={}）并从可疑路径加载模块 {module}，可能用于 DLL 注入或消息劫持。",
                        context.hook_id
                    ),
                ));
            }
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
        if enabled(Detector::LateralExecutionAbuse) {
            if let Some((severity, title, reason)) = lateral_command_finding(context) {
                findings.push(make(
                    Detector::LateralExecutionAbuse,
                    severity,
                    if severity == "critical" { 93.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::ProcessMasqueradeAbuse) {
            if let Some((severity, title, reason)) = process_masquerade_finding(context) {
                findings.push(make(
                    Detector::ProcessMasqueradeAbuse,
                    severity,
                    if severity == "critical" { 93.0 } else { 85.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::RegistrySecretAbuse) {
            if let Some((severity, title, reason)) = registry_secret_finding(context) {
                findings.push(make(
                    Detector::RegistrySecretAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::MassFileAbuse) {
            let deletes = history.iter().filter(|row| row.op == "file_delete").count();
            let moves = history.iter().filter(|row| row.op == "file_move").count();
            let total = deletes + moves;
            let threshold = self.policy.mass_file_threshold as usize;
            let caller = normalize_path_text(&context.caller_image);
            if total > 0
                && total >= threshold
                && (caller.is_empty() || !is_windows_owned_path(&caller))
            {
                let severity = if is_suspicious_caller_path(&caller) {
                    "critical"
                } else {
                    "high"
                };
                let caller_display = if caller.is_empty() {
                    "(未知映像)".to_string()
                } else {
                    caller.clone()
                };
                let reason = format!(
                    "主体 {caller_display} 在滑动窗口内连续发起 {total} 次文件删除/移动（file_delete={deletes}、file_move={moves}），达到批量破坏阈值 {threshold}，疑似勒索加密或破坏性删除行为。"
                );
                findings.push(make(
                    Detector::MassFileAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 88.0 },
                    "批量文件删除/移动",
                    reason,
                ));
            }
        }
        if enabled(Detector::BrowserSecretAbuse) {
            if let Some((severity, title, reason)) =
                browser_secret_finding(context, &self.policy.browser_targets)
            {
                findings.push(make(
                    Detector::BrowserSecretAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::AccountManipulationAbuse) {
            if let Some((severity, title, reason)) = account_command_finding(context) {
                findings.push(make(
                    Detector::AccountManipulationAbuse,
                    severity,
                    if severity == "critical" { 92.0 } else { 85.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::FirewallTamperAbuse) {
            if let Some((severity, title, reason)) = firewall_tamper_finding(context) {
                findings.push(make(
                    Detector::FirewallTamperAbuse,
                    severity,
                    93.0,
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::OfficeSpawnAbuse) {
            if let Some((severity, title, reason)) = office_spawn_finding(context) {
                findings.push(make(
                    Detector::OfficeSpawnAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::WmiAbuse) {
            if let Some((severity, title, reason)) = wmi_abuse_finding(context) {
                findings.push(make(
                    Detector::WmiAbuse,
                    severity,
                    if severity == "critical" { 93.0 } else { 85.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::BrowserPolicyAbuse) {
            if let Some((severity, title, reason)) = browser_policy_finding(context) {
                findings.push(make(
                    Detector::BrowserPolicyAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::NetworkConfigAbuse) {
            if let Some((severity, title, reason)) = network_config_finding(context) {
                findings.push(make(
                    Detector::NetworkConfigAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::LsaQueryAbuse) {
            if let Some((severity, title, reason)) = lsa_query_finding(context) {
                findings.push(make(
                    Detector::LsaQueryAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::LogTamperAbuse) {
            if let Some((severity, title, reason)) = log_tamper_finding(context) {
                findings.push(make(
                    Detector::LogTamperAbuse,
                    severity,
                    if severity == "critical" { 93.0 } else { 85.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::AmsiEvasionAbuse) {
            if let Some((severity, title, reason)) = amsi_evasion_finding(context) {
                findings.push(make(
                    Detector::AmsiEvasionAbuse,
                    severity,
                    if severity == "critical" { 93.0 } else { 85.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::CredentialStoreAbuse) {
            if let Some((severity, title, reason)) = credential_store_finding(context) {
                findings.push(make(
                    Detector::CredentialStoreAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::DebugAttachAbuse) {
            if let Some((severity, title, reason)) =
                debug_attach_finding(context, &self.policy.browser_targets)
            {
                let score = if severity == "critical" {
                    if title == "敏感进程调试附加" { 95.0 } else { 94.0 }
                } else {
                    86.0
                };
                findings.push(make(
                    Detector::DebugAttachAbuse,
                    severity,
                    score,
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::FileAssocHijackAbuse) {
            if let Some((severity, title, reason)) = file_assoc_hijack_finding(context) {
                findings.push(make(
                    Detector::FileAssocHijackAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::OfficeMacroAbuse) {
            if let Some((severity, title, reason)) = office_macro_finding(context) {
                findings.push(make(
                    Detector::OfficeMacroAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::LolbinCommandAbuse) {
            if let Some((severity, title, reason)) = lolbin_command_finding(context) {
                findings.push(make(
                    Detector::LolbinCommandAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::RootCertInstallAbuse) {
            if let Some((severity, title, reason)) = root_cert_install_finding(context) {
                findings.push(make(
                    Detector::RootCertInstallAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::ShellFolderAbuse) {
            if let Some((severity, title, reason)) = shell_folder_finding(context) {
                findings.push(make(
                    Detector::ShellFolderAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::NativeMessagingAbuse) {
            if let Some((severity, title, reason)) = native_messaging_finding(context) {
                findings.push(make(
                    Detector::NativeMessagingAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::PrintProviderAbuse) {
            if let Some((severity, title, reason)) = print_provider_finding(context) {
                findings.push(make(
                    Detector::PrintProviderAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::LsaPackageAbuse) {
            if let Some((severity, title, reason)) = lsa_package_finding(context) {
                findings.push(make(
                    Detector::LsaPackageAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::OfficeAddinAbuse) {
            if let Some((severity, title, reason)) = office_addin_finding(context) {
                findings.push(make(
                    Detector::OfficeAddinAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::WinlogonExtensionAbuse) {
            if let Some((severity, title, reason)) = winlogon_extension_finding(context) {
                findings.push(make(
                    Detector::WinlogonExtensionAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::CredentialDumpCommandAbuse) {
            if let Some((severity, title, reason)) = credential_dump_command_finding(context) {
                findings.push(make(
                    Detector::CredentialDumpCommandAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::SecurityServiceCommandAbuse) {
            if let Some((severity, title, reason)) = security_service_command_finding(context) {
                findings.push(make(
                    Detector::SecurityServiceCommandAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::RemoteAccessEnableAbuse) {
            if let Some((severity, title, reason)) = remote_access_enable_finding(context) {
                findings.push(make(
                    Detector::RemoteAccessEnableAbuse,
                    severity,
                    if severity == "critical" { 93.0 } else { 85.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::BrowserDataTheftAbuse) {
            if let Some((severity, title, reason)) = browser_data_theft_finding(context) {
                findings.push(make(
                    Detector::BrowserDataTheftAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::WebserverShellSpawnAbuse) {
            if let Some((severity, title, reason)) = webserver_shell_spawn_finding(context) {
                findings.push(make(
                    Detector::WebserverShellSpawnAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::InstallerLolbinAbuse) {
            if let Some((severity, title, reason)) = installer_lolbin_finding(context) {
                findings.push(make(
                    Detector::InstallerLolbinAbuse,
                    severity,
                    if severity == "critical" { 93.0 } else { 85.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::NetshHelperAbuse) {
            if let Some((severity, title, reason)) = netsh_helper_abuse_finding(context) {
                findings.push(make(
                    Detector::NetshHelperAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::SafebootTamperAbuse) {
            if let Some((severity, title, reason)) = safeboot_tamper_finding(context) {
                findings.push(make(
                    Detector::SafebootTamperAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::WdigestCredentialAbuse) {
            if let Some((severity, title, reason)) = wdigest_credential_abuse_finding(context) {
                findings.push(make(
                    Detector::WdigestCredentialAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::SecurityRestrictionAbuse) {
            if let Some((severity, title, reason)) = security_restriction_abuse_finding(context) {
                findings.push(make(
                    Detector::SecurityRestrictionAbuse,
                    severity,
                    if severity == "critical" { 93.0 } else { 85.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::AppcertDllAbuse) {
            if let Some((severity, title, reason)) = appcert_dll_abuse_finding(context) {
                findings.push(make(
                    Detector::AppcertDllAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::ShellExtensionAbuse) {
            if let Some((severity, title, reason)) = shell_extension_abuse_finding(context) {
                findings.push(make(
                    Detector::ShellExtensionAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::ImeHijackAbuse) {
            if let Some((severity, title, reason)) = ime_hijack_abuse_finding(context) {
                findings.push(make(
                    Detector::ImeHijackAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::WshPolicyAbuse) {
            if let Some((severity, title, reason)) = wsh_policy_abuse_finding(context) {
                findings.push(make(
                    Detector::WshPolicyAbuse,
                    severity,
                    if severity == "critical" { 93.0 } else { 85.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::StartupFolderAbuse) {
            if let Some((severity, title, reason)) = startup_folder_abuse_finding(context) {
                findings.push(make(
                    Detector::StartupFolderAbuse,
                    severity,
                    if severity == "critical" { 94.0 } else { 86.0 },
                    title,
                    reason,
                ));
            }
        }
        if enabled(Detector::ClipboardAccessAbuse) {
            if let Some((severity, title, reason)) = clipboard_access_abuse_finding(context) {
                findings.push(make(
                    Detector::ClipboardAccessAbuse,
                    severity,
                    if severity == "critical" { 93.0 } else { 85.0 },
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

/// Direct C-ABI ingest path: parse the event JSON once and borrow it into the
/// engine, avoiding the generic request envelope and the cloned `event` Value
/// done by `apiguard.ingest` dispatch. Returns the same result object as the
/// JSON op so Python can share one response parser.
pub fn ingest_handle_json(handle: u64, event_bytes: &[u8], now: f64) -> Result<Value, String> {
    if handle == 0 {
        return Err("缺少有效的 handle 字段".to_string());
    }
    let engine = engine_by_handle(handle)?;
    if !now.is_finite() {
        return Err("now must be a finite number".to_string());
    }
    let event: Value = if event_bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(event_bytes).map_err(|e| format!("事件 JSON 无效：{e}"))?
    };
    let mut guard = lock(&engine);
    Ok(guard.ingest_raw(&event, now))
}

/// Combined direct C-ABI ingest + built-in rule evaluation.
///
/// Parses the event JSON once, runs the API behavior guard, and — when the
/// guard returned a clean event that was not deduplicated — evaluates the
/// already-loaded built-in rulepack directly on the normalized context. This
/// removes a second JSON encode/decode + ctypes round-trip from the per-event
/// hot path. `rules_ready=false` signals that the rulepack is not loaded yet so
/// Python keeps its existing warmup / Python-fallback behavior.
pub fn ingest_handle_rules_json(
    handle: u64,
    event_bytes: &[u8],
    now: f64,
    limit: usize,
) -> Result<Value, String> {
    if handle == 0 {
        return Err("缺少有效的 handle 字段".to_string());
    }
    let engine = engine_by_handle(handle)?;
    if !now.is_finite() {
        return Err("now must be a finite number".to_string());
    }
    let event: Value = if event_bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(event_bytes).map_err(|e| format!("事件 JSON 无效：{e}"))?
    };
    let assessment = {
        let mut guard = lock(&engine);
        guard.ingest_raw(&event, now)
    };
    let ok = assessment
        .get("ok")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let deduplicated = assessment
        .get("deduplicated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut rules_ready = true;
    let mut rule_evaluated = false;
    let mut rule_matches: Vec<Value> = Vec::new();
    // Rules are evaluated even when the guard already produced findings or
    // deduplicated a repeated detector finding: an event such as
    // NtWriteVirtualMemory(lsass) triggers both the behavior chain and API
    // rules, and a repeated synchronous disk/boot destructive call must still
    // return rule matches so the caller can block it every time.
    let _ = deduplicated;
    if ok {
        if let Some(context) = assessment.get("event").filter(|value| value.is_object()) {
            match crate::apirules::evaluate_loaded(context, limit) {
                Some(matches) => {
                    rules_ready = true;
                    rule_evaluated = true;
                    rule_matches = matches;
                }
                None => {
                    rules_ready = false;
                }
            }
        }
    }
    Ok(json!({
        "assessment": assessment,
        "rules_ready": rules_ready,
        "rule_evaluated": rule_evaluated,
        "rule_matches": rule_matches,
    }))
}

/// Direct C-ABI companion for `apiguard.event_for`: both inputs are raw JSON
/// bytes instead of a wrapped request object.
pub fn event_for_json_bytes(assessment_bytes: &[u8], finding_bytes: &[u8]) -> Result<Value, String> {
    let assessment: Value = if assessment_bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(assessment_bytes).map_err(|e| format!("评估结果 JSON 无效：{e}"))?
    };
    let finding: Value = if finding_bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(finding_bytes).map_err(|e| format!("命中项 JSON 无效：{e}"))?
    };
    Ok(event_for_json(&assessment, &finding))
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
    fn lookup_registry_hive_lifecycle_aliases() {
        let expected = [
            ("ntloadkey", ("NtLoadKey", "registry_set", "registry")),
            ("regloadkeyw", ("NtLoadKey", "registry_set", "registry")),
            ("ntunloadkey", ("NtUnloadKey", "registry_delete", "registry")),
            ("regunloadkeya", ("NtUnloadKey", "registry_delete", "registry")),
            ("ntreplacekey", ("NtReplaceKey", "registry_set", "registry")),
            ("regreplacekeyw", ("NtReplaceKey", "registry_set", "registry")),
            ("ntsavekey", ("NtSaveKey", "registry_set", "registry")),
            ("regsavekeyw", ("NtSaveKey", "registry_set", "registry")),
            ("ntsetkeysecurity", ("NtSetKeySecurity", "registry_set", "registry")),
        ];
        for (name, want) in expected {
            assert_eq!(lookup_api(name), Some(want), "alias {name}");
        }
        let supported = supported_api_names();
        for canonical in [
            "NtLoadKey",
            "NtUnloadKey",
            "NtReplaceKey",
            "NtSaveKey",
            "NtSetKeySecurity",
        ] {
            assert!(supported.contains(&canonical), "supported names missing {canonical}");
        }
    }

    #[test]
    fn lookup_registry_query_aliases() {
        let expected = [
            ("ntquerykey", ("NtQueryKey", "registry_query", "registry")),
            ("ntqueryvaluekey", ("NtQueryValueKey", "registry_query", "registry")),
            ("zwqueryvaluekey", ("NtQueryValueKey", "registry_query", "registry")),
            ("ntenumeratekey", ("NtEnumerateKey", "registry_query", "registry")),
            ("ntenumeratevaluekey", ("NtEnumerateValueKey", "registry_query", "registry")),
            ("regqueryvalueexw", ("RegQueryValueExW", "registry_query", "registry")),
            ("regenumkeyexa", ("RegEnumKeyExA", "registry_query", "registry")),
            ("regenumvaluew", ("RegEnumValueW", "registry_query", "registry")),
            ("regqueryinfokeyw", ("RegQueryInfoKeyW", "registry_query", "registry")),
            ("ntopenkey", ("NtOpenKey", "registry_query", "registry")),
            ("ntopenkeyex", ("NtOpenKeyEx", "registry_query", "registry")),
            ("ntquerysecurityobject", ("NtQuerySecurityObject", "registry_query", "registry")),
            ("reggetkeysecurity", ("RegGetKeySecurity", "registry_query", "registry")),
            ("regopenkeyexw", ("RegOpenKeyExW", "registry_query", "registry")),
            ("ntsetinformationkey", ("NtSetInformationKey", "registry_set", "registry")),
        ];
        for (name, want) in expected {
            assert_eq!(lookup_api(name), Some(want), "alias {name}");
        }
        assert!(API_OPERATIONS.contains(&"registry_query"));
        assert!(API_OPERATIONS.contains(&"registry_set"));
        let supported = supported_api_names();
        for canonical in [
            "NtQueryKey",
            "NtQueryValueKey",
            "NtEnumerateKey",
            "NtEnumerateValueKey",
            "RegQueryValueExW",
            "RegEnumKeyExA",
            "NtOpenKey",
            "NtOpenKeyEx",
            "NtQuerySecurityObject",
            "RegGetKeySecurity",
            "NtSetInformationKey",
        ] {
            assert!(supported.contains(&canonical), "supported names missing {canonical}");
        }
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