"""Immutable built-in event rules shipped with the Partner Loader.

Built-in rules use the reserved ``builtin.`` rule-ID namespace and are always
evaluated together with every partner's own rules.  They are deliberately
conservative (alert-only) so they can coexist with partner rules without
creating contradictory block/allow behavior: a partner cannot edit, delete,
disable or shadow a built-in rule, and when both match one event the strongest
enforcement wins (terminate > block > alert > record).

The catalog is intentionally restricted to high-confidence, observable
techniques (persistence, tamper, credential access, destructive recovery
commands, script/LOLBin execution, cross-process injection, suspicious driver
loads).  It is the loader's own active-defence baseline and never requires a
partner to ship rules for basic coverage.
"""
from __future__ import annotations

import copy
from typing import Any

from ..ipc import protocol as p
from .engine import evaluate_rule, rule_enabled, rule_enforcement

BUILTIN_PREFIX = "builtin."
BUILTIN_SOURCE = "builtin"

_REG_PERSIST_EVENTS = ["reg_set_value", "reg_create_key"]
_REG_DELETE_EVENTS = ["reg_set_value", "reg_create_key", "reg_delete_value",
                      "reg_delete_key", "reg_rename_key", "reg_replace_key"]
_SHELL_CHILD_RE = (
    r"\\(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|"
    r"regasm|installutil|wmic)\.exe$"
)
_OFFICE_PARENT_RE = (
    r"\\(?:winword|excel|powerpnt|outlook|msaccess|mspub|visio)\.exe$"
)
_READER_PARENT_RE = (
    r"\\(?:acrobat|acrord32|foxitpdfreader|foxitreader|sumatrapdf|pdfxedit)\.exe$"
)
_BROWSER_PARENT_RE = (
    r"\\(?:chrome|msedge|firefox|iexplore|brave|opera|vivaldi|360se|360chrome|"
    r"qqbrowser|sogouexplorer)\.exe$"
)
_CRITICAL_PARENT_RE = r"\\(?:lsass|winlogon|wininit|smss)\.exe$"
_SECURITY_IMAGE_RE = (
    r"\\(?:msmpeng|mpdefendercoreservice|mpcmdrun|windefend|wscsvc|"
    r"dreamav|dreamavd|dreamavservice|dreamavpartnerloader)\.exe$"
)
_USER_WRITABLE_DIRS_RE = (
    r"\\(?:users\\public|windows\\temp|appdata\\local\\temp|appdata\\roaming\\temp|"
    r"downloads|desktop)\\|(?:^|\\)temp\\"
)


def _rule(rule_id: str, title: str, severity: str, events: list[str],
          condition: dict[str, Any], *, description: str, mitre: list[str],
          action_hint: str = "alert") -> dict[str, Any]:
    return {
        "schema": "dreamav.rule.v1",
        "id": rule_id,
        "title": title,
        "description": description,
        "severity": severity,
        "action_hint": action_hint,
        "verdict_hint": "suspicious",
        "mitre": mitre,
        "events": events,
        "condition": condition,
        "enforcement": "alert",
        "enabled": True,
    }


_BUILTIN_RULES: list[dict[str, Any]] = [
    # ------------------------------------------------------------------ registry
    _rule(
        "builtin.registry.run_persistence",
        "注册表 Run/RunOnce 自启动写入",
        "high",
        _REG_PERSIST_EVENTS,
        {"field": "object.registry_path", "op": "icontains",
         "value": r"\CurrentVersion\Run"},
        description="检测写入 Run/RunOnce 自启动项的注册表行为。",
        mitre=["T1547.001"],
    ),
    _rule(
        "builtin.registry.ifeo_hijack",
        "IFEO 映像劫持配置写入",
        "high",
        _REG_PERSIST_EVENTS,
        {"field": "object.registry_path", "op": "icontains",
         "value": r"\Image File Execution Options"},
        description="检测修改 Image File Execution Options 的调试器/劫持配置。",
        mitre=["T1546.012"],
    ),
    _rule(
        "builtin.registry.winlogon_tamper",
        "Winlogon Shell/Userinit 劫持",
        "critical",
        _REG_PERSIST_EVENTS,
        {"all": [
            {"field": "object.registry_path", "op": "icontains", "value": r"\Winlogon"},
            {"field": "object.value_name", "op": "in",
             "value": ["Shell", "Userinit", "GinaDLL", "Taskman", "VmApplet"]},
        ]},
        description="检测篡改 Winlogon 登录初始化值的注册表写入。",
        mitre=["T1547.004"],
    ),
    _rule(
        "builtin.registry.defender_exclusion",
        "Windows Defender 配置篡改",
        "high",
        _REG_DELETE_EVENTS,
        {"field": "object.registry_path", "op": "icontains",
         "value": r"\Windows Defender"},
        description="检测修改 Windows Defender 策略或排除项的注册表写入/删除。",
        mitre=["T1562.001"],
    ),
    _rule(
        "builtin.registry.services_persistence",
        "服务注册表持久化写入",
        "medium",
        _REG_PERSIST_EVENTS,
        {"field": "object.registry_path", "op": "icontains",
         "value": r"\CurrentControlSet\Services"},
        description="检测服务控制管理器下的注册表写入（基线提示，可能包含合法安装行为）。",
        mitre=["T1543.003"],
    ),
    _rule(
        "builtin.registry.appinit_dlls",
        "AppInit_DLLs 注入配置写入",
        "high",
        _REG_PERSIST_EVENTS,
        {"all": [
            {"field": "object.registry_path", "op": "icontains",
             "value": r"\CurrentVersion\Windows"},
            {"field": "object.value_name", "op": "in",
             "value": ["AppInit_DLLs", "LoadAppInit_DLLs"]},
        ]},
        description="检测修改 AppInit_DLLs 注入配置的注册表写入。",
        mitre=["T1546.010"],
    ),
    _rule(
        "builtin.registry.lsa_packages",
        "LSA 安全包配置篡改",
        "critical",
        _REG_PERSIST_EVENTS,
        {"all": [
            {"field": "object.registry_path", "op": "icontains", "value": r"\Control\Lsa"},
            {"field": "object.value_name", "op": "in",
             "value": ["Security Packages", "Authentication Packages",
                       "Notification Packages"]},
        ]},
        description="检测篡改 LSA 安全/认证包列表的注册表写入。",
        mitre=["T1547.005"],
    ),
    _rule(
        "builtin.registry.uac_policy_tamper",
        "UAC 策略值篡改",
        "high",
        _REG_DELETE_EVENTS,
        {"all": [
            {"field": "object.registry_path", "op": "icontains",
             "value": r"\Policies\System"},
            {"field": "object.value_name", "op": "in",
             "value": ["EnableLUA", "ConsentPromptBehaviorAdmin",
                       "FilterAdministratorToken"]},
        ]},
        description="检测关闭 UAC 或降低管理员提示级别的策略值修改。",
        mitre=["T1562.001", "T1548.002"],
    ),
    _rule(
        "builtin.registry.hive_load_restore",
        "注册表配置单元加载/恢复",
        "high",
        ["reg_load_key", "reg_restore_key", "reg_replace_key"],
        {"field": "object.registry_path", "op": "exists", "value": True},
        description="检测 RegLoadKey/RegRestoreKey/RegReplaceKey 方式的注册表配置单元加载或恢复。",
        mitre=["T1112"],
    ),
    # ------------------------------------------------------------------- process
    _rule(
        "builtin.process.public_execution",
        "公共目录进程启动",
        "high",
        ["process_create"],
        {"field": "subject.image", "op": "icontains", "value": r"\Users\Public"},
        description="检测从 C:\\Users\\Public 启动的可执行文件。",
        mitre=["T1204"],
    ),
    _rule(
        "builtin.process.temp_execution",
        "临时目录进程启动",
        "medium",
        ["process_create"],
        {"any": [
            {"field": "subject.image", "op": "icontains", "value": r"\AppData\Local\Temp"},
            {"field": "subject.image", "op": "icontains", "value": r"\Windows\Temp"},
            {"field": "subject.image", "op": "iregex", "value": r"(?:^|\\)Temp\\[^\\]+\.exe$"},
        ]},
        description="检测从临时目录启动的可执行文件（基线提示，安装程序也可能触发）。",
        mitre=["T1204.002"],
    ),
    _rule(
        "builtin.process.office_shell",
        "Office 进程拉起脚本解释器/网络工具",
        "critical",
        ["process_create"],
        {"all": [
            {"field": "subject.parent_image", "op": "iregex",
             "value": _OFFICE_PARENT_RE},
            {"field": "subject.image", "op": "iregex", "value": _SHELL_CHILD_RE},
        ]},
        description="检测 Word/Excel/PowerPoint/Outlook 等 Office 进程直接拉起 cmd/powershell/mshta/rundll32 等子进程，常见于恶意文档/宏投递。",
        mitre=["T1566", "T1204", "T1059"],
    ),
    _rule(
        "builtin.process.reader_shell",
        "PDF 阅读器拉起脚本解释器/网络工具",
        "critical",
        ["process_create"],
        {"all": [
            {"field": "subject.parent_image", "op": "iregex",
             "value": _READER_PARENT_RE},
            {"field": "subject.image", "op": "iregex", "value": _SHELL_CHILD_RE},
        ]},
        description="检测 Acrobat/Foxit/SumatraPDF 等 PDF 阅读器直接拉起脚本解释器或 LOLBin。",
        mitre=["T1204.002"],
    ),
    _rule(
        "builtin.process.browser_shell",
        "浏览器进程拉起脚本解释器/网络工具",
        "high",
        ["process_create"],
        {"all": [
            {"field": "subject.parent_image", "op": "iregex",
             "value": _BROWSER_PARENT_RE},
            {"field": "subject.image", "op": "iregex", "value": _SHELL_CHILD_RE},
        ]},
        description="检测浏览器进程直接拉起 cmd/powershell/mshta 等子进程，常见于浏览器漏洞利用或下载器。",
        mitre=["T1204.002"],
    ),
    _rule(
        "builtin.process.critical_system_shell",
        "关键系统进程拉起脚本解释器",
        "critical",
        ["process_create"],
        {"all": [
            {"field": "subject.parent_image", "op": "iregex",
             "value": _CRITICAL_PARENT_RE},
            {"field": "subject.image", "op": "iregex", "value": _SHELL_CHILD_RE},
        ]},
        description="检测 LSASS/Winlogon/Wininit/SMSS 等关键系统进程拉起 shell/LOLBin。",
        mitre=["T1059"],
    ),
    _rule(
        "builtin.process.security_process_terminate",
        "安全组件进程被终止",
        "high",
        ["process_terminate"],
        {"field": "subject.image", "op": "iregex", "value": _SECURITY_IMAGE_RE},
        description="检测 Windows Defender/DreamAV 等安全组件进程退出（可能是攻击者强杀或系统更新）。",
        mitre=["T1562.001"],
    ),
    # ------------------------------------------------------------------ commands
    _rule(
        "builtin.command.encoded_powershell",
        "编码 PowerShell 命令",
        "high",
        ["process_create"],
        {"field": "subject.command_line", "op": "iregex",
         "value": r"(?:^|\s)(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:-(?:enc(?:odedcommand)?|ec)\b|-e\s+[A-Za-z0-9+/=]{16,})"},
        description="检测 PowerShell/Pwsh 使用 -EncodedCommand/-enc/-ec 或 -e 后跟长 Base64 参数。",
        mitre=["T1059.001", "T1027"],
    ),
    _rule(
        "builtin.command.powershell_download",
        "PowerShell 下载/内存加载载荷",
        "high",
        ["process_create"],
        {"field": "subject.command_line", "op": "iregex",
         "value": r"(?:^|\s)(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|\biex\b|invoke-expression|net\.webclient|start-bitstransfer|frombase64string)"},
        description="检测 PowerShell 调用 DownloadString/Invoke-WebRequest/WebClient/IEX/FromBase64String 等下载或内存执行原语。",
        mitre=["T1059.001", "T1105"],
    ),
    _rule(
        "builtin.command.powershell_hidden_bypass",
        "隐藏窗口并绕过执行策略的 PowerShell",
        "high",
        ["process_create"],
        {"field": "subject.command_line", "op": "iregex",
         "value": r"(?:^|\s)(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:-w(?:indowstyle)?\s+(?:hidden|1)\b[^\n]*-(?:ep|executionpolicy)\s+bypass\b|-(?:ep|executionpolicy)\s+bypass\b[^\n]*-w(?:indowstyle)?\s+(?:hidden|1)\b)"},
        description="检测同时使用隐藏窗口与 ExecutionPolicy Bypass 的 PowerShell 命令。",
        mitre=["T1059.001", "T1564.003", "T1027"],
    ),
    _rule(
        "builtin.command.recovery_tamper",
        "破坏恢复/日志/卷影命令",
        "critical",
        ["process_create"],
        {"field": "subject.command_line", "op": "iregex",
         "value": r"(?:vssadmin(?:\.exe)?\b[^\n]*\bdelete\b[^\n]*\bshadows\b|wmic(?:\.exe)?\b[^\n]*\bshadowcopy\b[^\n]*\bdelete\b|wbadmin(?:\.exe)?\b[^\n]*\bdelete\b[^\n]*\b(?:catalog|shadow)\b|bcdedit(?:\.exe)?\b[^\n]*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)|wevtutil(?:\.exe)?\b[^\n]*(?:\bcl\b|clear-log)|fsutil(?:\.exe)?\b[^\n]*\busn\b[^\n]*\bdeletejournal\b)"},
        description="检测删除卷影副本、删除备份目录、关闭恢复环境、清空事件日志或删除 USN 日志等勒索/反取证前置行为。",
        mitre=["T1490", "T1070.001"],
    ),
    _rule(
        "builtin.command.credential_dump",
        "凭据转储命令",
        "critical",
        ["process_create"],
        {"field": "subject.command_line", "op": "iregex",
         "value": r"(?:procdump(?:64)?(?:\.exe)?\b[^\n]*\blsass(?:\.exe)?\b|comsvcs\.dll[^\n]*(?:minidump|#24)|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b|ntdsutil(?:\.exe)?\b[^\n]*(?:ac\s+i\s+ntds|ifm|create\s+full)|esentutl(?:\.exe)?\b[^\n]*\bntds\.dit\b)"},
        description="检测 procdump/comsvcs MiniDump/reg save HKLM/ntdsutil/esentutl 等凭据转储命令。",
        mitre=["T1003"],
    ),
    _rule(
        "builtin.command.defender_tamper",
        "关闭/排除 Defender 或防火墙命令",
        "high",
        ["process_create"],
        {"field": "subject.command_line", "op": "iregex",
         "value": r"(?:\bset-mppreference(?:\.cmd)?\b[^\n]*(?:-disable|-exclusionpath|-exclusionprocess|-exclusionextension)|\badd-mppreference\b[^\n]*-exclusion|\bsc(?:\.exe)?\s+(?:stop|config)\b[^\n]*(?:windefend|mpssvc|wscsvc)|\bnetsh\b[^\n]*\badvfirewall\b[^\n]*\bstate\s+off\b)"},
        description="检测 Set-MpPreference/Add-MpPreference 排除项或禁用、停止安全服务、关闭防火墙命令。",
        mitre=["T1562.001"],
    ),
    _rule(
        "builtin.command.amsi_bypass",
        "AMSI 绕过命令/脚本",
        "high",
        ["process_create"],
        {"field": "subject.command_line", "op": "iregex",
         "value": r"(?:amsiinitfailed|amsiutils|amsi\.dll\b[^\n]*(?:bypass|setfake|patch)|system\.management\.automation\.amsi|reflection\.assembly[^\n]*gettype[^\n]*amsi)"},
        description="检测 AmsiInitFailed/AmsiUtils/反射修改 Amsi.dll 等 AMSI 绕过特征。",
        mitre=["T1562.001", "T1027"],
    ),
    _rule(
        "builtin.command.lolbin_download_execute",
        "LOLBin 下载/执行行为",
        "high",
        ["process_create"],
        {"field": "subject.command_line", "op": "iregex",
         "value": r"(?:certutil(?:\.exe)?\b[^\n]*(?:-urlcache|-verifyctl|-split)\b[^\n]*https?://|bitsadmin(?:\.exe)?\b[^\n]*(?:/transfer|/addfile)\b[^\n]*https?://|mshta(?:\.exe)?\b[^\n]*(?:https?://|javascript:|vbscript:)|regsvr32(?:\.exe)?\b[^\n]*(?:scrobj\.dll|/i:https?://)|rundll32(?:\.exe)?\b[^\n]*(?:javascript:|vbscript:|url\.dll[^\n]*https?://)|wmic(?:\.exe)?\b[^\n]*process\b[^\n]*call\b[^\n]*create\b)"},
        description="检测 certutil/bitsadmin/mshta/regsvr32/rundll32/wmic 等系统二进制被用于远程下载或执行。",
        mitre=["T1218", "T1105"],
    ),
    _rule(
        "builtin.command.scheduled_task_abuse",
        "计划任务持久化/执行可疑载荷",
        "high",
        ["process_create"],
        {"field": "subject.command_line", "op": "iregex",
         "value": r"(?:^|\s)schtasks(?:\.exe)?\b[^\n]*\s/create\b[^\n]*(?:\\temp\\|\\users\\public\\|\\appdata\\|\\downloads\\|powershell(?:\.exe)?\b|pwsh(?:\.exe)?\b|cmd(?:\.exe)?\s+/c\b|wscript(?:\.exe)?\b|cscript(?:\.exe)?\b|mshta(?:\.exe)?\b|regsvr32(?:\.exe)?\b|rundll32(?:\.exe)?\b)"},
        description="检测 schtasks /create 计划任务指向临时/公共目录或脚本解释器。",
        mitre=["T1053.005"],
    ),
    # ---------------------------------------------------------------- image/file
    _rule(
        "builtin.image.public_load",
        "公共目录映像加载",
        "high",
        ["process_load_image"],
        {"field": "object.path", "op": "icontains", "value": r"\Users\Public"},
        description="检测进程从 C:\\Users\\Public 加载的映像模块。",
        mitre=["T1574"],
    ),
    _rule(
        "builtin.image.startup_folder_load",
        "启动目录映像加载",
        "high",
        ["process_load_image"],
        {"field": "object.path", "op": "icontains",
         "value": r"\Start Menu\Programs\Startup"},
        description="检测进程从开始菜单启动目录加载的 DLL/模块。",
        mitre=["T1547.001"],
    ),
    _rule(
        "builtin.file.startup_folder_write",
        "启动目录文件写入",
        "high",
        ["file_create", "file_write", "fs_set_file_information"],
        {"field": "object.path", "op": "icontains",
         "value": r"\Start Menu\Programs\Startup"},
        description="检测向开始菜单启动目录写入/创建文件。",
        mitre=["T1547.001"],
    ),
    _rule(
        "builtin.file.hosts_tamper",
        "hosts 文件修改",
        "medium",
        ["file_write", "fs_set_file_information"],
        {"field": "object.path", "op": "iregex",
         "value": r"\\drivers\\etc\\hosts$"},
        description="检测 hosts 文件写入或属性修改（基线提示，管理员/安全软件也可能合法修改）。",
        mitre=["T1565.001"],
    ),
    # ---------------------------------------------------------- handles / threads
    _rule(
        "builtin.thread.remote_thread_create",
        "远程线程创建",
        "high",
        ["thread_create"],
        {"field": "object.remote", "op": "equals", "value": True},
        description="检测跨进程线程创建/注入（object.remote=true）。",
        mitre=["T1055.003"],
    ),
    _rule(
        "builtin.handle.lsass_access",
        "LSASS 进程句柄访问",
        "critical",
        ["ob_create_handle", "ob_duplicate_handle"],
        {"all": [
            {"field": "object.target_image", "op": "iregex",
             "value": r"\\lsass\.exe$"},
            {"field": "object.desired_access", "op": "bitmask_any", "value": 0x0010},
        ]},
        description="检测以 PROCESS_VM_READ 权限打开/复制 LSASS 进程句柄（凭据转储前置行为）。",
        mitre=["T1003.001"],
    ),
    _rule(
        "builtin.handle.critical_process_write",
        "关键系统进程写入/远程线程句柄",
        "critical",
        ["ob_create_handle", "ob_duplicate_handle"],
        {"all": [
            {"field": "object.target_image", "op": "iregex",
             "value": r"\\(?:winlogon|services|csrss|wininit|smss|lsaiso)\.exe$"},
            {"field": "object.desired_access", "op": "bitmask_any", "value": 0x0022},
        ]},
        description="检测以 PROCESS_VM_WRITE 或 PROCESS_CREATE_THREAD 权限打开/复制关键系统进程句柄。",
        mitre=["T1055", "T1562.001"],
    ),
    # --------------------------------------------------------------------- boot
    _rule(
        "builtin.boot.user_writable_driver",
        "用户可写目录驱动加载",
        "high",
        ["boot_load_driver"],
        {"field": "object.path", "op": "iregex", "value": _USER_WRITABLE_DIRS_RE},
        description="检测从用户可写目录（Temp/Downloads/Desktop/AppData/Users\\Public 等）加载的启动驱动。",
        mitre=["T1543.003"],
    ),
]

_VALIDATED_BUILTINS: tuple[dict[str, Any], ...] | None = None


def builtin_rules() -> list[dict[str, Any]]:
    """Return isolated, validated copies of all immutable built-in rules."""
    global _VALIDATED_BUILTINS
    if _VALIDATED_BUILTINS is None:
        validated_rules: list[dict[str, Any]] = []
        for rule in _BUILTIN_RULES:
            validated = copy.deepcopy(p.validate_rule(rule))
            if not validated["id"].startswith(BUILTIN_PREFIX):
                raise ValueError("built-in rule id must use the builtin. prefix")
            validated_rules.append(validated)
        _VALIDATED_BUILTINS = tuple(validated_rules)
    return [copy.deepcopy(rule) for rule in _VALIDATED_BUILTINS]


def builtin_rules_by_event(rules: list[dict[str, Any]] | tuple[dict[str, Any], ...]
                           ) -> dict[str, tuple[dict[str, Any], ...]]:
    """Index enabled built-in rules by event name for the hot evaluation path.

    A rule that lists several events is placed under each of them; callers
    look up exactly one event name per incoming context and never iterate the
    whole catalog.
    """
    index: dict[str, list[dict[str, Any]]] = {}
    for rule in rules:
        if not rule_enabled(rule):
            continue
        for event_name in rule.get("events") or []:
            if isinstance(event_name, str) and event_name:
                index.setdefault(event_name, []).append(rule)
    return {event_name: tuple(items) for event_name, items in index.items()}


def public_builtin_rules() -> list[dict[str, Any]]:
    """Decorate built-in rules with immutable/source metadata for API callers."""
    return [{**rule, "source": BUILTIN_SOURCE, "immutable": True}
            for rule in builtin_rules()]


def match_builtin_rules(context: dict[str, Any],
                        rules: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    if rules is None:
        source = builtin_rules()
    else:
        event_name = context.get("event") if isinstance(context, dict) else None
        index = builtin_rules_by_event(rules)
        source = index.get(str(event_name), ()) if event_name is not None else ()
    return [rule for rule in source if rule_enabled(rule) and evaluate_rule(rule, context)]


def builtin_enforcement(matches: list[dict[str, Any]]) -> str | None:
    if not matches:
        return None
    from .engine import strongest_enforcement
    return strongest_enforcement(matches)


def is_builtin_rule_id(rule_id: Any) -> bool:
    return isinstance(rule_id, str) and rule_id.startswith(BUILTIN_PREFIX)


__all__ = [
    "BUILTIN_PREFIX", "BUILTIN_SOURCE", "builtin_rules", "builtin_rules_by_event",
    "public_builtin_rules", "match_builtin_rules", "builtin_enforcement",
    "is_builtin_rule_id", "rule_enforcement",
]