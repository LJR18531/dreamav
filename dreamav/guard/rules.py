"""主动防御规则：内置加固项 + 用户自定义保护/进程规则。

两类规则：

1. **内置规则**（只读定义、可开关）：Winlogon / AppInit / LSA / IFEO / 服务 /
   计划任务 / Defender / 浏览器主页与代理 / Hosts。默认只启用监控，是否自动
   回滚由全局 ``hardening`` 设置决定（``alert`` / ``restore``）。
2. **用户规则**：保护文件/目录、保护注册表键、按路径挂起/告警进程。

规则只描述「匹配什么、命中后建议做什么」，不直接执行副作用；执行在 core/protect
里，便于单测与权限失败时如实记录。
"""

from __future__ import annotations

import fnmatch
import math
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, asdict, replace
from pathlib import Path
from typing import AbstractSet, Any, NamedTuple

from .. import rust_core as _rust_core
from ..command_context import command_evidence
from ..policy_reload import MAX_POLICY_RULES, ReloadablePolicy
from .smart import ENCODED_SWITCH_PATTERN, HIDDEN_POWERSHELL_PATTERN

# ---------------------------------------------------------------- 内置注册表目标
# values=() 表示该键下所有值；subkeys=True 表示还要快照子键名。
# fields 表示对每个子键读取哪些值（服务/IFEO/计划任务用）。
REG_TARGETS: tuple["RegTarget", ...] = ()


@dataclass(frozen=True)
class RegTarget:
    id: str
    label: str
    key: str
    kind: str = "hardening"       # autostart|hardening|browser|service|task|protected
    values: tuple[str, ...] = ()
    subtree: bool = False
    subkeys: bool = False
    fields: tuple[str, ...] = ()
    category: str = "系统加固"
    severity: str = "medium"
    value_pattern: str | None = None   # 用户值级规则：只关注匹配的值名


def _reg(
    rid: str, label: str, key: str, kind: str = "hardening",
    values: tuple[str, ...] = (), subtree: bool = False, subkeys: bool = False,
    fields: tuple[str, ...] = (), category: str = "系统加固", severity: str = "medium",
    value_pattern: str | None = None,
) -> RegTarget:
    return RegTarget(rid, label, key, kind, values, subtree, subkeys, fields, category,
                     severity, value_pattern)


@dataclass(frozen=True)
class CommandRule:
    """进程命令行行为规则：只对高信号 LOLBin/持久化/破坏命令告警。

    ``action`` 固定为 ``alert``：命令行命中只发 ``process / observed`` 事件，
    不自动挂起/终止（避免误杀管理员脚本）；``note`` 说明证据边界与误报场景。
    """
    id: str
    label: str
    pattern: str
    severity: str = "high"
    category: str = "行为规则"
    action: str = "alert"
    note: str = ""


COMMAND_RULES: tuple[CommandRule, ...] = (
    CommandRule("cmd.powershell_encoded", "PowerShell 编码命令",
                r"(?:powershell|pwsh)(?:\.exe)?\b[^\n]*[\s'\"]"
                + ENCODED_SWITCH_PATTERN),
    CommandRule("cmd.powershell_download", "PowerShell 下载/内存执行",
                r"(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:"
                r"invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod|"
                r"downloadstring|downloadfile|downloaddata|net\.webclient|"
                r"start-bitstransfer|invoke-expression|\biex\b|"
                r"invoke-command|\[scriptblock\]::create)",
                severity="high"),
    CommandRule("cmd.certutil_urlcache", "certutil 下载缓存",
                r"certutil(?:\.exe)?\b[^\n]*-urlcache\b"),
    CommandRule("cmd.bitsadmin_transfer", "BITS 后台传输",
                r"bitsadmin(?:\.exe)?\b[^\n]*\/transfer\b"),
    CommandRule("cmd.mshta_remote", "mshta 远程脚本",
                r"mshta(?:\.exe)?\b[^\n]*(?:https?://|javascript:)"),
    CommandRule("cmd.regsvr32_remote", "regsvr32 远程脚本",
                r"regsvr32(?:\.exe)?\b[^\n]*\/i:(?:https?|ftp)"),
    CommandRule("cmd.rundll32_script", "rundll32 脚本执行",
                r"rundll32(?:\.exe)?\b[^\n]*javascript:"),
    CommandRule("cmd.wmic_remote", "WMIC 远程创建进程",
                r"wmic(?:\.exe)?\b[^\n]*\/node:[^\s]+[^\n]*\bprocess\b[^\n]*\bcall\s+create\b",
                severity="high",
                note="wmic /node: 远程 process call create，常见于横向移动；企业运维也可能使用。"),
    CommandRule("cmd.wmic_process_create", "WMIC 创建进程",
                r"wmic(?:\.exe)?\b[^\n]*process\s+call\s+create\b"),
    CommandRule("cmd.vssadmin_shadow_delete", "删除卷影副本",
                r"vssadmin(?:\.exe)?\b[^\n]*delete\s+shadows\b", severity="critical"),
    CommandRule("cmd.wbadmin_delete", "删除备份目录",
                r"wbadmin(?:\.exe)?\b[^\n]*delete\s+(?:catalog|systemstatebackup)\b",
                severity="critical"),
    CommandRule("cmd.bcdedit_modify", "修改启动配置",
                r'''\bbcdedit(?:\.exe)?["']?\s+(?:/store\s+(?:"[^"]+"|\S+)\s+)?[/-](?:set|delete|deletevalue)\b'''),
    CommandRule("cmd.firewall_off", "关闭防火墙",
                r"netsh(?:\.exe)?\b[^\n]*(?:advfirewall|firewall)[^\n]*\boff\b",
                severity="critical"),
    CommandRule("cmd.sc_create_temp", "服务指向临时目录",
                r"sc(?:\.exe)?\b[^\n]*create\b[^\n]*binpath=[^\n]*(?:\\temp\\|\\appdata\\|\\users\\public\\)",
                severity="critical"),
    CommandRule("cmd.reg_run_add", "注册表 Run 持久化",
                r"reg(?:\.exe)?\s+add\b[^\n]*\\run(?:once)?\b"),
    CommandRule("cmd.curl_temp", "curl 下载到临时目录",
                r"curl(?:\.exe)?\b[^\n]*(?:-o|--output)\b[^\n]*(?:\\temp\\|\\users\\public\\|\\appdata\\)"),

    # ---------------- 安全功能关闭 / 反取证（补充高信号破坏与规避命令）
    CommandRule("cmd.defender_disable", "Defender 实时防护关闭",
                r'''\bset-mppreference\b[^;|\n]*\s-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|blockatfirstseen|antispyware)(?:\s+|:\s*)["']?(?:\$?true|1)\b''',
                severity="critical",
                note="Set-MpPreference 把实时/行为/IOAV/脚本扫描关为 true/1；管理员也可能临时关闭排查，只告警。"),
    CommandRule("cmd.defender_exclusion", "Defender 添加排除项",
                r"add-mppreference\b[^\n]*\s-exclusion(?:path|extension|process|ipaddress)\b",
                severity="high",
                note="Add-MpPreference 添加路径/扩展名/进程/IP 排除；管理员和安装器也会用，只告警并保留命令行。"),
    CommandRule("cmd.defender_reg_tamper", "reg 修改 Defender 配置",
                r"reg(?:\.exe)?\s+add\b[^\n]*\\windows defender\b",
                severity="critical",
                note="reg add 写入 Windows Defender 键（关闭策略/排除项常见路径）；需结合值名与权限复核。"),
    CommandRule("cmd.security_service_stop", "停止/删除安全服务",
                r'''\b(?:sc(?:\.exe)?["']?\s+(?:stop|delete)\b|net(?:\.exe)?["']?\s+stop\b|stop-service\b)[^;|\n]*\b(?:windefend|wscsvc|securityhealthservice|mpssvc|sense|mdcoresvc|smartscreen)\b''',
                severity="critical",
                note="sc stop/delete、net stop、Stop-Service 指向 Defender/安全中心/防火墙等服务；只告警，不终止进程。"),
    CommandRule("cmd.security_service_disable", "禁用安全服务启动",
                r"(?:sc(?:\.exe)?\s+config\b[^\n]*\b(?:windefend|wscsvc|securityhealthservice|mpssvc|sense|mdcoresvc|smartscreen)\b[^\n]*\bstart=\s*\"?disabled\"?|set-service\b[^\n]*\b(?:windefend|wscsvc|securityhealthservice|mpssvc|sense|mdcoresvc|smartscreen)\b[^\n]*-startuptype\s+\"?disabled\"?)",
                severity="critical",
                note="sc config start=disabled 或 Set-Service -StartupType Disabled 把安全服务改为禁用；重启后仍生效。"),
    CommandRule("cmd.firewall_policy_disable", "通过策略关闭防火墙",
                r"(?:set-netfirewallprofile\b[^\n]*-enabled\s+\$?false\b|netsh(?:\.exe)?\b[^\n]*(?:advfirewall|firewall)[^\n]*(?:\bopmode\s+disable\b|\bstate\s+disable\b|\bstate\s+off\b))",
                severity="critical",
                note="Set-NetFirewallProfile -Enabled False 或 netsh 旧式 opmode disable；state off 由旧规则 cmd.firewall_off 优先命中。"),
    CommandRule("cmd.wbadmin_delete_backup", "删除 Windows 备份",
                r"wbadmin(?:\.exe)?\b[^\n]*delete\s+backup\b",
                severity="critical",
                note="删除备份版本/备份集；旧规则已覆盖 delete catalog/systemstatebackup，这里补 delete backup。"),
    CommandRule("cmd.vssadmin_shadowstorage_shrink", "调整卷影存储容量（常为缩小）",
                r"vssadmin(?:\.exe)?\b[^\n]*resize\s+shadowstorage\b",
                severity="high",
                note="resize shadowstorage 可缩容破坏恢复点，也可能只是管理员扩容；只告警。"),
    CommandRule("cmd.wmic_shadowcopy_delete", "WMI 删除卷影副本",
                r"wmic(?:\.exe)?\b[^\n]*\bshadowcopy\b[^\n]*\bdelete\b",
                severity="critical",
                note="通过 WMI 删除卷影副本，可绕过只匹配 vssadmin 的命令行规则。"),
    CommandRule("cmd.wevtutil_clear", "清空事件日志",
                r"wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b",
                severity="high",
                note="清空事件日志属于反取证行为；管理员维护也可能使用，只告警。"),
    # ---------------- 注册表持久化命令（与内置 REG_TARGETS 对应）
    CommandRule("cmd.ifeo_debugger", "reg 写入 IFEO 映像劫持",
                r"reg(?:\.exe)?\s+add\b[^\n]*\\image file execution options\b",
                severity="critical",
                note="reg add 写入 Image File Execution Options，常用于 Debugger 映像劫持；调试工具/安装器也可能写 GlobalFlag。"),
    CommandRule("cmd.appinit_persist", "reg 写入 AppInit_DLLs",
                r"reg(?:\.exe)?\s+add\b[^\n]*\\currentversion\\windows\b[^\n]*\/v\s+\"?appinit_dlls\b\"?",
                severity="critical",
                note="reg add 写 AppInit_DLLs（含 WOW6432Node），全局 DLL 注入；还需 LoadAppInit_DLLs=1 才生效。"),
    CommandRule("cmd.winlogon_persist", "reg 修改 Winlogon 登录项",
                r"reg(?:\.exe)?\s+add\b[^\n]*\\winlogon\b[^\n]*\/v\s+\"?(?:shell|userinit|ginadll|taskman)\b\"?",
                severity="critical",
                note="reg add 修改 Winlogon Shell/Userinit/GinaDLL/Taskman，属登录持久化；系统更新也可能改这些值。"),
    CommandRule("cmd.com_clsid_hijack", "reg 写入 COM CLSID 劫持",
                r"reg(?:\.exe)?\s+add\b[^\n]*\\clsid\\[^\n]*(?:inprocserver32|localserver32)\b",
                severity="high",
                note="reg add 写 CLSID 的 InprocServer32/LocalServer32（含 HKCU 用户级 COM 劫持）；安装器注册 COM 也会写。"),
    CommandRule("cmd.schtasks_security_task", "计划任务禁用安全任务",
                r"schtasks(?:\.exe)?\b[^\n]*\/(?:change|delete)\b[^\n]*\\microsoft\\windows\\(?:windows defender|defender|security|backup|systemrestore|windowsupdate|updateorchestrator|eventlog|event log|smartscreen)\b",
                severity="high",
                note="schtasks /change|/delete 指向 Microsoft\\Windows 下 Defender/安全/备份/更新等任务；不匹配 /query。"),
    CommandRule("cmd.auditpol_clear", "清除审核策略",
                r"auditpol(?:\.exe)?\s+\/(?:clear|remove)\b",
                severity="high",
                note="清除或删除审核策略，削弱审计证据；管理员排障也可能使用。"),
    CommandRule("cmd.lolbin_unc_exec", "LOLBin 从 UNC 加载",
                r"(?:rundll32|regsvr32|regasm|regsvcs|cscript|wscript|mshta)(?:\.exe)?\b[^\n]*\\\\[a-z0-9_.\-]+\\[a-z0-9_.\-$]+",
                severity="high",
                note="rundll32/regsvr32 等从 \\\\server\\share 加载 DLL/脚本，常见于横向移动；企业软件分发也可能使用。"),
    CommandRule("cmd.remote_binpath_unc", "服务指向 UNC 网络路径",
                r"sc(?:\.exe)?\b[^\n]*\bcreate\b[^\n]*binpath=\s*\"?\\\\[a-z0-9_.\-]+\\",
                severity="critical",
                note="sc create 的 binPath 指向 UNC 网络共享，服务持久化/横向移动常见；只告警，不删除服务。"),
    # ---------------- 反取证 / 破坏系统 ACL / Defender 删除
    CommandRule("cmd.fsutil_usn_delete", "删除 USN 变更日志",
                r"fsutil(?:\.exe)?\b[^\n]*\busn\b[^\n]*\bdeletejournal\b",
                severity="high",
                note="fsutil usn deletejournal 删除 USN 日志，常用于反取证；管理员维护也可能使用，只告警。"),
    CommandRule("cmd.cipher_wipe", "擦除磁盘空闲空间",
                r"cipher(?:\.exe)?\b[^\n]*\s\/w(?::|\s|$)",
                severity="high",
                note="cipher /w 覆写空闲空间，可能销毁已删除证据；也可能是合规清理，只告警。"),
    CommandRule("cmd.icacls_system_acl", "改写系统目录 ACL",
                r"icacls(?:\.exe)?\b[^\n]*\b(?:system32|\\windows\\|program files|programdata)[^\n]*\/(?:deny|remove|reset)\b",
                severity="critical",
                note="icacls 对系统目录/程序目录执行 deny/remove/reset，可能破坏安全策略或为后续写入铺路；只告警。"),
    CommandRule("cmd.takeown_system", "接管系统文件所有权",
                r"takeown(?:\.exe)?\b[^\n]*\/f\s+\"?[^\n]*(?:system32|\\windows\\|program files|programdata)",
                severity="high",
                note="takeown /f 指向系统/程序目录，常与 icacls 配合修改受保护文件；管理员修复也会用，只告警。"),
    CommandRule("cmd.defender_reg_delete", "reg 删除 Defender 配置",
                r"reg(?:\.exe)?\s+delete\b[^\n]*\\windows defender\b",
                severity="critical",
                note="reg delete 删除 Defender 键/值（与 reg add 篡改分开），可能关闭防护；只告警。"),
    CommandRule("cmd.portproxy", "netsh 端口代理转发",
                r"netsh(?:\.exe)?\b[^\n]*\binterface\s+portproxy\s+add\b",
                severity="high",
                note="netsh interface portproxy add 建立端口转发，常见于内网穿透/横向移动；管理员排障也可能使用。"),
    CommandRule("cmd.hidden_user", "隐藏本地账户",
                r"reg(?:\.exe)?\s+add\b[^\n]*\\winlogon\\specialaccounts\\userlist\b[^\n]*\/d\s+\"?0\"?",
                severity="critical",
                note="向 Winlogon\\SpecialAccounts\\UserList 写 0 可隐藏登录界面账户；正常软件很少修改。"),
    CommandRule("cmd.localgroup_admin", "把账户加入管理员组",
                r"net(?:\.exe)?\s+localgroup\s+(?:administrators|administratoren|管理员)\b[^\n]*\/add\b",
                severity="high",
                note="net localgroup administrators /add 提升本地账户权限；安装器/运维也可能使用，只告警。"),
    # ---------------- 敏感动作/横向移动/持久化（参考系统加固清单）
    CommandRule("cmd.ps_hidden", "PowerShell 隐藏窗口执行",
                HIDDEN_POWERSHELL_PATTERN,
                severity="high",
                note="隐藏窗口执行 PowerShell 常用于规避可见性；运维脚本也可能使用，只告警。"),
    CommandRule("cmd.ps_startup_write", "PowerShell 写启动项",
                r"powershell(?:\.exe)?\b[^\n]*(?:currentversion\\+run|startup|schtasks|new-scheduledtask)",
                severity="high",
                note="PowerShell 创建 Run/启动目录/计划任务持久化；只告警。"),
    CommandRule("cmd.msiexec_remote", "msiexec 远程安装包",
                r"msiexec(?:\.exe)?\b[^\n]*\/(?:i|package)\s+\"?https?://",
                severity="high",
                note="msiexec 直接从 HTTP(S) 安装 MSI，常见于远程投放；只告警。"),
    CommandRule("cmd.remote_script", "远程脚本宿主执行",
                r"(?:wscript|cscript)(?:\.exe)?\b[^\n]*(?:https?://|\\\\[a-z0-9_.\-]+\\\\)",
                severity="high",
                note="wscript/cscript 加载远程或 UNC 脚本；只告警。"),
    CommandRule("cmd.ftp_script", "FTP 脚本下载",
                r"ftp(?:\.exe)?\b[^\n]*\s-s:",
                severity="high",
                note="ftp -s 使用脚本批量下载/上传，常见于投放和回传；只告警。"),
    CommandRule("cmd.miner", "挖矿程序/矿池特征",
                r"\b(?:xmrig|minerd|ethminer|nbminer|phoenixminer|stratum\+tcp)\b",
                severity="critical",
                note="命令行出现矿工程序或矿池协议；只告警，不自动结束。"),
    CommandRule("cmd.net_user_add", "命令行创建本地账户",
                r"net(?:\.exe)?\s+user\s+[^\s/]+\s+[^\s/]+\s+\/add\b",
                severity="high",
                note="net user 创建本地账户；运维也可能使用，只告警。"),
    CommandRule("cmd.net_user_delete", "命令行删除本地账户",
                r"net(?:\.exe)?\s+user\s+[^\s/]+\s+\/delete\b",
                severity="high",
                note="net user /delete 删除账户；只告警。"),
    CommandRule("cmd.wmic_terminate", "WMI 远程结束进程",
                r"wmic(?:\.exe)?\b[^\n]*\bprocess\b[^\n]*\bcall\s+terminate\b",
                severity="critical",
                note="WMI 结束进程可用于对抗安全软件；只告警。"),
    CommandRule("cmd.schtasks_remote", "远程/隐藏计划任务",
                r"schtasks(?:\.exe)?\b[^\n]*\/create\b[^\n]*(?:\/s\s+|https?://|\\\\\\)",
                severity="high",
                note="schtasks /create 指向远程主机/UNC，常用于横向持久化；只告警。"),
    CommandRule("cmd.sc_delete", "删除系统服务",
                r"sc(?:\.exe)?\b[^\n]*\bdelete\b",
                severity="high",
                note="sc delete 删除服务；可能误伤，只告警。"),
    CommandRule("cmd.taskkill_critical", "结束关键进程",
                r"taskkill(?:\.exe)?\b[^\n]*\/f\b[^\n]*\/im\s+\"?(?:lsass|csrss|winlogon|services|smss|svchost)\.exe",
                severity="critical",
                note="强制结束关键系统进程；只告警。"),
    CommandRule("cmd.curl_download", "curl 下载可执行文件",
                r"curl(?:\.exe)?\b[^\n]*(?:-o|--output)\s+\"?[^\n]+\.(?:exe|dll|ps1|bat|cmd|vbs|js)\b[^\n]*https?://",
                severity="high",
                note="curl 下载可执行文件；开发/运维也可能使用，只告警。"),
    CommandRule("cmd.installutil_remote", "InstallUtil 远程程序集",
                r"installutil(?:\.exe)?\b[^\n]*(?:https?://|\\\\[a-z0-9_.\-]+\\\\)",
                severity="critical",
                note="InstallUtil 从远程/UNC 加载程序集，常见于 LOLBin 绕过；只告警。"),
    CommandRule("cmd.reg_delete_run", "删除 Run 启动项",
                r"reg(?:\.exe)?\s+delete\b[^\n]*\\currentversion\\run\b",
                severity="high",
                note="reg delete 删除 Run 启动项；可能破坏持久化或清理痕迹，只告警。"),
    CommandRule("cmd.safe_mode", "修改安全模式启动",
                r"bcdedit(?:\.exe)?\b[^\n]*\b(?:safeboot|safebootalternateshell)\b",
                severity="high",
                note="修改安全模式配置；只告警。"),

    # ---------------- 凭据窃取 / 安全绕过 / 远程访问补充（高信号，仅告警）
    CommandRule("cmd.amsi_bypass", "AMSI 绕过迹象",
                r"(?:amsiutils|amsiinitfailed|amsiscanbuffer|amsi\.dll)[^\n]*(?:patch|bypass|disable|failed)|(?:patch|bypass|disable)[^\n]*(?:amsiutils|amsi\.dll)",
                severity="critical",
                note="命令中出现 AMSI 组件/绕过关键字；安全工具也可能调试 AMSI，因此只告警。"),
    CommandRule("cmd.etw_patch", "ETW 补丁/绕过迹象",
                r"(?:etweventwrite|nttraceevent)\b[^\n]*(?:patch|ret|0xc3)|etwpatch(?:\.exe)?\b",
                severity="high",
                note="命令中出现 ETW 写入函数或 etwpatch；常见于规避遥测，也可能来自安全研究。"),
    CommandRule("cmd.lsass_dump", "LSASS 内存转储",
                r"(?:comsvcs\.dll[^\n]*\bminidump\b|procdump(?:64)?(?:\.exe)?\b[^\n]*\blsass\b|rundll32(?:\.exe)?\b[^\n]*\bminidump\b)",
                severity="critical",
                note="通过 comsvcs/procdump/rundll32 转储 LSASS；凭据窃取高信号，只告警。"),
    CommandRule("cmd.credential_hive_dump", "SAM/SECURITY/NTDS 凭据导出",
                r"(?:reg(?:\.exe)?\s+save\b[^\n]*\b(?:sam|security|system)\b|ntdsutil(?:\.exe)?\b[^\n]*\b(?:ifm|snapshot)\b|esentutl(?:\.exe)?\b[^\n]*\bntds\.dit\b)",
                severity="critical",
                note="reg save/ntdsutil/esentutl 导出 SAM、SECURITY 或 NTDS；域控运维也可能使用。"),
    CommandRule("cmd.recovery_disable", "关闭系统恢复/忽略启动失败",
                r"bcdedit(?:\.exe)?\b[^\n]*\b(?:recoveryenabled|bootstatuspolicy)\b[^\n]*\b(?:no|ignoreallfailures)\b",
                severity="high",
                note="关闭恢复环境或忽略启动失败，常被勒索软件用于阻止恢复；只告警。"),
    CommandRule("cmd.wmi_subscription", "WMI 事件订阅持久化",
                r"wmic(?:\.exe)?\b[^\n]*\b(?:__eventfilter|commandlineeventconsumer)\b|\\root\\subscription\b",
                severity="high",
                note="WMI 永久事件订阅常见于无文件持久化；管理软件也可能注册。"),
    CommandRule("cmd.psexec_remote", "PsExec 远程执行",
                r"psexec(?:64)?(?:\.exe)?\b[^\n]*\\[a-z0-9_.\-]+",
                severity="high",
                note="PsExec 指向远程主机，常见于横向移动；运维也可能合法使用。"),
    CommandRule("cmd.remote_access_silent", "远程控制软件静默安装/启动",
                r"(?:anydesk|teamviewer|rustdesk|screenconnect)(?:\.exe)?\b[^\n]*(?:--silent|/silent|/s\b|--install|/install)",
                severity="medium",
                note="远程控制软件静默安装/启动；可能是远程运维，也可能是未授权远控。"),
    CommandRule("cmd.uac_disable", "尝试关闭 UAC",
                r"(?:reg(?:\.exe)?\s+add\b[^\n]*\bEnableLUA\b[^\n]*\/d\s+0|set-itemproperty\b[^\n]*\bEnableLUA\b[^\n]*\b0\b)",
                severity="critical",
                note="修改 EnableLUA=0 会降低 UAC 保护；正常软件很少这样操作。"),
    # ---------------- 现代 LOLBin / 凭据 / 安全软件破坏补充
    CommandRule("cmd.certutil_decode", "certutil 解码载荷",
                r"certutil(?:\.exe)?\b[^\n]*(?:-decode(?:hex)?|/decode(?:hex)?)\b",
                severity="high",
                note="certutil -decode/-decodehex 常把 base64/hex 载荷还原到磁盘；管理员也可能用它处理证书/测试数据，只告警。"),
    CommandRule("cmd.rundll32_appdata", "rundll32 从临时/用户目录加载",
                r"rundll32(?:\.exe)?\b[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\)",
                severity="high",
                note="rundll32 从 Temp/AppData/Public 加载 DLL，常见于侧载/投放；安装器和驱动工具也可能这样调用。"),
    CommandRule("cmd.regsvr32_appdata", "regsvr32 从临时/用户目录注册",
                r"regsvr32(?:\.exe)?\b[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\)",
                severity="critical",
                note="regsvr32 从用户可写目录注册 DLL，常被用于无文件/侧载；软件安装也可能临时注册。"),
    CommandRule("cmd.mshta_appdata", "mshta 从临时/用户目录执行",
                r"mshta(?:\.exe)?\b[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\)",
                severity="high",
                note="mshta 执行 Temp/AppData 中的 HTA，常见于钓鱼/下载器；企业脚本也可能使用。"),
    CommandRule("cmd.forfiles_exec", "forfiles 执行命令",
                r"forfiles(?:\.exe)?\b[^\n]*\/c\s+[^\n]*(?:cmd|powershell|pwsh|wscript|cscript|mshta)",
                severity="high",
                note="forfiles /c 运行命令可作为 LOLBin 绕过；管理员批处理也可能使用，只告警。"),
    CommandRule("cmd.pcalua", "pcalua 启动程序",
                r"pcalua(?:\.exe)?\b[^\n]*-a\b",
                severity="medium",
                note="pcalua -a 可启动任意程序，常见于绕过应用控制；兼容性排障也可能使用。"),
    CommandRule("cmd.installutil_appdata", "InstallUtil 从临时/用户目录加载",
                r"installutil(?:\.exe)?\b[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\)",
                severity="critical",
                note="InstallUtil 从用户可写目录加载程序集，常被用于 LOLBin 绕过；安装器也可能使用。"),
    CommandRule("cmd.mpcmdrun_remove_defs", "MpCmdRun 删除 Defender 定义",
                r"mpcmdrun(?:\.exe)?\b[^\n]*(?:-removedefinitions|/removedefinitions)\b",
                severity="critical",
                note="MpCmdRun -RemoveDefinitions 删除 Defender 病毒定义，常见于关闭防护；只告警。"),
    CommandRule("cmd.ps_shadowcopy_delete", "PowerShell 删除卷影副本",
                r"powershell(?:\.exe)?\b[^\n]*(?:win32_shadowcopy|shadowcopy)[^\n]*(?:delete|remove)",
                severity="critical",
                note="PowerShell/WMI 删除卷影副本，常被勒索软件用于阻止恢复；只告警。"),
    CommandRule("cmd.schtasks_temp_xml", "计划任务从临时/用户目录导入 XML",
                r"schtasks(?:\.exe)?\b[^\n]*\/create\b[^\n]*\/xml\s+\"?[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\)",
                severity="high",
                note="从用户可写目录导入计划任务 XML，常见于持久化；安装器也可能使用。"),
    CommandRule("cmd.rundll32_url", "rundll32 通过 URL 协议处理器下载/执行",
                r"rundll32(?:\.exe)?\b[^\n]*\burl\.dll\s*,\s*fileprotocolhandler\b",
                severity="high",
                note="rundll32 url.dll,FileProtocolHandler 可打开远程/本地文件，常被用于下载执行；只告警。"),
    CommandRule("cmd.regsvr32_sct", "regsvr32 加载 SCT 脚本",
                r"regsvr32(?:\.exe)?\b[^\n]*\.sct\b",
                severity="critical",
                note="regsvr32 加载 .sct scriptlet，常见于 Squiblydoo 无文件执行；只告警。"),
    CommandRule("cmd.cmstp_inf", "cmstp 安装 INF 配置",
                r"cmstp(?:\.exe)?\b[^\n]*(?:\/s\b|\.inf\b)",
                severity="high",
                note="cmstp 可通过 INF 执行命令，常被用于绕过应用控制；管理员部署也可能使用。"),
    CommandRule("cmd.msbuild_inline", "MSBuild 内联任务执行",
                r"msbuild(?:\.exe)?\b[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\|taskfactory|codeTaskFactory)",
                severity="critical",
                note="MSBuild 从用户可写目录/内联任务加载代码，常被用作 LOLBin；只告警。"),
    CommandRule("cmd.wsl_cmd", "WSL 调用 Windows 命令行/脚本",
                r"wsl(?:\.exe)?\b[^\n]*(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)\b",
                severity="high",
                note="wsl 跨边界调用 Windows shell/脚本，可能用于绕过检测；开发环境也可能使用。"),
    CommandRule("cmd.bash_reverse", "bash 反向连接",
                r"bash(?:\.exe)?\b[^\n]*(?:\/dev\/tcp\/|\/dev\/udp\/|nc\s+[^\n]*\s-e\b)",
                severity="critical",
                note="bash /dev/tcp 或 nc -e 反向 shell；只告警。"),
    CommandRule("cmd.nc_reverse", "netcat 反向 shell",
                r"\b(?:nc|ncat|netcat)(?:\.exe)?\b[^\n]*\s-(?:e|c)\b[^\n]*(?:cmd|powershell|bash)",
                severity="critical",
                note="netcat 以 -e/-c 执行 shell，属远程控制高信号；只告警。"),
    CommandRule("cmd.tunnel_tool", "远程隧道/代理工具",
                r"\b(?:ngrok|frpc|frps|chisel|plink|socat|iodine|dnscat2)(?:\.exe)?\b",
                severity="high",
                note="命令行出现隧道/代理工具，可能用于内网穿透或 C2；运维也可能合法使用。"),
    CommandRule("cmd.powershell_temp_file", "PowerShell 执行用户可写目录脚本",
                r"powershell(?:\.exe)?\b[^\n]*\s-(?:file|f)\s+\"?[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\)[^\n]*\.(?:ps1|bat|cmd|vbs|js)",
                severity="high",
                note="PowerShell 直接从 AppData/Temp/Public/Downloads 执行脚本，常见于投放；安装器也可能使用。"),
    CommandRule("cmd.cmd_temp_exec", "cmd 执行用户可写目录程序",
                r"cmd(?:\.exe)?\b[^\n]*\/c\b[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\)[^\n]*\.(?:exe|bat|cmd|vbs|js|ps1)",
                severity="high",
                note="cmd /c 直接从用户可写目录执行程序/脚本，常见于钓鱼投放；只告警。"),
    CommandRule("cmd.curl_pipe_shell", "curl 管道到 shell 执行",
                r"curl(?:\.exe)?\b[^\n]*\|[^\n]*(?:powershell|pwsh|cmd|bash|sh)\b",
                severity="critical",
                note="curl 输出直接管道给 shell，常见于无文件下载执行；只告警。"),
    CommandRule("cmd.rdp_enable", "开启远程桌面/放行 RDP",
                r"(?:reg(?:\.exe)?\s+add\b[^\n]*\bfDenyTSConnections\b[^\n]*\/d\s+0|netsh(?:\.exe)?\b[^\n]*\bremote\s+desktop\b[^\n]*\benable\b|netsh(?:\.exe)?\b[^\n]*\bgroup\s*=\s*\"?remote desktop\"?[^\n]*\benable\b)",
                severity="high",
                note="开启 RDP 或放行远程桌面组，常见于横向移动准备；管理员也可能远程维护。"),
    CommandRule("cmd.share_create", "创建网络共享",
                r"net(?:\.exe)?\s+share\s+(?!delete\b)[^\s=]+\s*=\s*[a-z]:\\",
                severity="high",
                note="net share 把本地盘符共享出去，可能用于横向移动/数据外传；只告警。"),
    CommandRule("cmd.admin_share", "访问管理共享",
                r"net(?:\.exe)?\s+use\s+\\\\[a-z0-9_.\-]+\\[a-z]\$(?:\s|$)",
                severity="high",
                note="net use 访问 C$/ADMIN$ 管理共享，常见于横向移动；运维也可能使用。"),
    CommandRule("cmd.ntlm_dump", "凭据窃取工具关键字",
                r"\b(?:mimikatz|sekurlsa|lsadump|kerberos::golden|dcsync|procdump[^\n]*lsass)\b",
                severity="critical",
                note="命令行出现 Mimikatz/sekurlsa/lsadump 等凭据窃取关键字；只告警。"),
    CommandRule("cmd.wuauserv_disable", "停止/禁用 Windows 更新服务",
                r"(?:sc(?:\.exe)?\s+(?:stop|config)\b[^\n]*\bwuauserv\b|net(?:\.exe)?\s+stop\s+wuauserv\b|stop-service\b[^\n]*\bwuauserv\b)",
                severity="high",
                note="停止/禁用 Windows 更新服务，勒索软件常用来阻止补丁/恢复；管理员维护也可能使用。"),
    CommandRule("cmd.ads_hide", "写入 NTFS 备用数据流隐藏载荷",
                r"(?:type|copy|echo)[^\n]*>\s*\"?[^\n\"]+:[a-z0-9_.\-]{2,}\"?\s*$",
                severity="high",
                note="命令把内容重定向到 NTFS 备用数据流（file:stream）以隐藏载荷；只告警。"),
    CommandRule("cmd.wmic_xsl", "WMIC 通过 XSL 执行脚本",
                r"wmic(?:\.exe)?\b[^\n]*\/format:\s*\"?[^\n]*(?:https?://|\\\\|\\appdata\\|\\temp\\|\\users\\public\\)",
                severity="critical",
                note="wmic /format 指向远程/用户可写 XSL，可执行脚本（XSL 执行技巧）；只告警。"),
    CommandRule("cmd.mshta_vbscript", "mshta 执行本地 VBScript",
                r"mshta(?:\.exe)?\b[^\n]*\bvbscript:",
                severity="high",
                note="mshta 直接执行 vbscript:，常见于无文件/钓鱼；只告警。"),
    CommandRule("cmd.script_temp", "脚本宿主执行用户可写目录脚本",
                r"(?:wscript|cscript)(?:\.exe)?\b[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\)[^\n]*\.(?:vbs|js|jse|wsf|wsh)",
                severity="high",
                note="wscript/cscript 执行 Temp/AppData/Public/Downloads 脚本，常见于投放；只告警。"),
    CommandRule("cmd.powershell_reflection", "PowerShell 反射加载程序集",
                r"powershell(?:\.exe)?\b[^\n]*(?:\[reflection\.assembly\]::load|assembly\]::loadfrom|assembly\.load\()",
                severity="high",
                note="PowerShell 反射加载程序集，常用于无文件执行；管理脚本也可能使用，只告警。"),
    CommandRule("cmd.firewall_rule_add", "防火墙新增放行规则",
                r"netsh(?:\.exe)?\b[^\n]*\badvfirewall\s+firewall\s+add\s+rule\b[^\n]*\b(?:allow|action\s*=\s*allow)\b",
                severity="high",
                note="netsh 新增允许入站/出站规则，可能为后门/远控放行；管理员也可能正常放行。"),
    CommandRule("cmd.hosts_write", "改写 hosts 文件",
                r"(?:echo|type|copy|add-content|set-content)[^\n]*(?:>>?|>)\s*[^\n]*\\drivers\\etc\\hosts\b",
                severity="high",
                note="向 hosts 追加/覆盖记录，可能用于劫持更新/域名；管理员也可能手动修改。"),
    CommandRule("cmd.route_persist", "添加持久路由",
                r"route(?:\.exe)?\s+add\b[^\n]*\s-p\b",
                severity="medium",
                note="route add -p 写入持久路由，可能用于流量重定向；运维也可能使用。"),
    CommandRule("cmd.dns_change", "修改 DNS 配置",
                r"(?:netsh(?:\.exe)?\b[^\n]*\binterface\s+ip(?:v4)?\s+set\s+dns\b|set-dnsclientserversaddress\b)",
                severity="high",
                note="修改接口 DNS，可能劫持解析/阻止安全更新；管理员也可能调整网络。"),
    CommandRule("cmd.proxy_set", "设置系统代理",
                r"netsh(?:\.exe)?\b[^\n]*\bwinhttp\s+set\s+proxy\b",
                severity="medium",
                note="设置 WinHTTP 系统代理，可能用于流量重定向；企业代理配置也会使用。"),
    CommandRule("cmd.schtasks_logon", "计划任务登录/启动触发",
                r"schtasks(?:\.exe)?\b[^\n]*\/create\b[^\n]*\/sc\s+(?:onlogon|onstart|onidle)\b",
                severity="high",
                note="创建登录/启动触发计划任务，常见于持久化；安装器也可能使用。"),
    # ---------------- 敏感动作：引导区/磁盘/卷挂载点/账户口令（默认只告警；
    # protect 模式且显式 sensitive_action=block 时才终止发起进程）
    CommandRule("cmd.bootsect_write", "改写引导扇区/主引导记录",
                r"\bbootsect(?:\.exe)?\b[^\n]*(?:\/(?:mbr|fixmbr|fixboot|nt60|nt52|ntfs|fat|fat32|exfat|ufs|upd|force|device|sys|all)\b)",
                severity="critical",
                note="bootsect 改写 MBR、引导扇区或系统分区引导代码；正常系统维护很少在命令行直接执行。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.format_drive", "命令行格式化磁盘/分区",
                r"\bformat(?:\.com)?\s+(?:[a-z]:|\\\\\.\\[a-z]:)",
                severity="critical",
                note="format 直接格式化盘符/卷；勒索软件或破坏性脚本可能使用，管理员也可能在初始化磁盘时使用。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.diskpart_script", "diskpart 脚本执行磁盘操作",
                r"\bdiskpart(?:\.exe)?\b[^\n]*\/s\b",
                severity="high",
                note="diskpart /s 执行脚本（可能包含 clean/create/format）；脚本内容需另行检查，命令行只能看到脚本路径。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.diskpart_inline_wipe", "命令行内联 diskpart 清盘/删分区",
                r"(?:\bdiskpart(?:\.exe)?\b[^\n]*(?:\bclean\b|delete\s+partition|create\s+partition|\bformat\b|convert\s+(?:mbr|gpt))|\bclean\b[^\n]*\|\s*diskpart(?:\.exe)?\b)",
                severity="critical",
                note="命令行中以内联方式向 diskpart 传入 clean/delete/format/convert（例如 echo clean | diskpart），可能清空分区表/引导；正常维护少见。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.bootrec_repair", "bootrec 重写 MBR/引导/BCD",
                r"\bbootrec(?:\.exe)?\b[^\n]*\s\/(?:fixmbr|fixboot|scanos|rebuildbcd)\b",
                severity="critical",
                note="bootrec /fixmbr /fixboot /rebuildbcd 改写 MBR、引导扇区或 BCD；WinRE 恢复排障也会使用。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.bcdboot_rewrite", "bcdboot 重写启动配置与引导文件",
                r"\bbcdboot(?:\.exe)?\b[^\n]*(?:[a-z]:\\|\s\/[sfldp]\b)",
                severity="high",
                note="bcdboot 重写 BCD/EFI 引导文件；系统安装或修复也会使用，恶意程序可能借此覆盖启动配置。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.disk_wipe_powershell", "PowerShell 清盘/格式化/删除分区",
                r"\b(?:clear-disk|clear-volume|format-volume|initialize-disk|remove-partition)\b",
                severity="critical",
                note="PowerShell 存储 cmdlet 清除/格式化磁盘或删除分区；存储管理员也可能使用。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.raw_disk_write", "原始磁盘写入工具",
                r"\b(?:dd|ddrescue|hddrawcopy|rawcopy|ddcopy|hdclone)(?:\.exe)?\b[^\n]*(?:\\\\\.\\physicaldrive\d+|physicaldrive\d+)",
                severity="critical",
                note="dd/rawcopy 等工具命令行指向 PhysicalDrive（原始磁盘写入），常见于引导区破坏；仅凭命令行不能证明实际写入，显式开启阻断后才终止调用进程。"),
    CommandRule("cmd.physicaldrive_open", "脚本打开物理磁盘写入",
                r"\\\\\.\\physicaldrive\d+[^\n]*\b(?:write|writeallbytes|writealltext|set-content|out-file|streamwriter|createfile)\b",
                severity="high",
                note="命令行以写模式打开 \\\\.\\PhysicalDriveN；可能是磁盘工具/取证，也可能是引导区破坏。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.mountvol_mount_efi", "挂载 EFI 系统分区",
                r"\bmountvol(?:\.exe)?\b[^\n]*\s\/s\b",
                severity="critical",
                note="mountvol /S 挂载 EFI 系统分区，常被用于覆盖 bootmgfw.efi/bootx64.efi 等引导文件。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.mountvol_delete", "删除卷挂载点",
                r"\bmountvol(?:\.exe)?\b[^\n]*\s\/(?:d|r)\b",
                severity="high",
                note="mountvol /d 或 /r 删除卷挂载点/卸载不在使用的卷；可能导致盘符丢失或恢复环境不可用。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.volume_dismount", "强制卸载/删除挂载点",
                r"(?:\bmountvol(?:\.exe)?\b[^\n]*\s\/p\b|\b(?:dismount-volume|remove-mountpoint)\b)",
                severity="high",
                note="mountvol /p、Dismount-Volume 或 Remove-MountPoint 强制卸载卷；存储维护也可能使用。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.net_user_password", "命令行修改账户口令",
                r"\bnet(?:\.exe)?\s+user\s+[^\s/]+\s+(?!/)(?:\"[^\"]*\"|\S+)",
                severity="high",
                note="net user <账户> <口令> 修改本地/域账户密码；用户自助改密或管理员重置也会使用。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.bypass_password_change", "关闭口令复杂度/强制改密要求",
                r"(?:\bnet(?:\.exe)?\s+accounts\b[^\n]*\/minpwlen[:\s]+0\b|\bnet(?:\.exe)?\s+user\b[^\n]*\/passwordreq:no\b)",
                severity="critical",
                note="net accounts /minpwlen:0 或 net user /passwordreq:no 关闭口令强度/强制改密要求，可被用于弱口令持久化。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.net_accounts_policy", "修改口令/锁定策略",
                r"\bnet(?:\.exe)?\s+accounts\b[^\n]*\/(?:minpwlen|maxpwage|minpwage|lockoutthreshold|lockoutduration|lockoutwindow|uniqueoff)\b",
                severity="high",
                note="net accounts 修改最短口令长度/有效期/锁定阈值等账户策略；管理员也可能调整。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.reagentc_disable", "禁用 Windows 恢复环境",
                r"\breagentc(?:\.exe)?\b[^\n]*\/(?:disable|setreimage[^\n]*\/disabled)\b",
                severity="high",
                note="reagentc 禁用 WinRE/恢复镜像；勒索软件常用此削弱恢复能力，管理员排障也可能使用。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.computerrestore_disable", "禁用系统还原",
                r"\bdisable-computerrestore\b",
                severity="high",
                note="PowerShell Disable-ComputerRestore 关闭系统还原；可能被勒索软件用于阻止回滚。只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.bitlocker_protector_delete", "删除 BitLocker 密钥保护器",
                r"\bmanage-bde(?:\.exe)?\b[^\n]*\s-protectors?\b[^\n]*\s-(?:delete|deleteall)\b",
                severity="critical",
                note="manage-bde -protectors -delete/-deleteall 删除恢复口令、TPM 等保护器，可能导致加密卷无法恢复；企业重新封装加密时也可能使用。默认只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.bitlocker_disable", "关闭 BitLocker 加密",
                r"\bmanage-bde(?:\.exe)?\b[^\n]*\s-off\b",
                severity="critical",
                note="manage-bde -off 解密并关闭卷的 BitLocker 保护；可能为破坏/数据窃取铺路，管理员维护也可能使用。默认只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.fsutil_setzerodata", "零化文件数据",
                r"\bfsutil(?:\.exe)?\b[^\n]*\bsetzerodata\b",
                severity="high",
                note="fsutil file setzerodata 把文件指定范围清零/标记为零数据，可能用于销毁证据或破坏文件；存储/虚拟化工具也可能使用。默认只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.eventlog_disable", "停用/禁用事件日志服务或通道",
                r"(?:\bwevtutil(?:\.exe)?\s+sl\b[^\n]*\/e:\s*false\b|\b(?:sc(?:\.exe)?\s+(?:stop|config)\b|net(?:\.exe)?\s+stop\b|stop-service\b|set-service\b)[^\n]*\beventlog\b)",
                severity="high",
                note="wevtutil sl /e:false、sc stop/config、net stop、Stop-Service/Set-Service 指向 eventlog，可能用于关闭审计/反取证；系统维护也可能短暂重启事件日志。默认只告警，显式开启敏感动作阻断后才终止调用进程。"),
    CommandRule("cmd.winrm_enable", "启用 WinRM 远程管理",
                r"(?:winrm(?:\.cmd)?\s+quickconfig|enable-psremoting\b|set-item\s+wsman:\\localhost\\client\\trustedhosts)",
                severity="high",
                note="启用 WinRM/PowerShell Remoting 会开放远程管理入口；企业部署也常见，只告警并保留命令行。"),
    CommandRule("cmd.security_center_exclusion", "修改安全中心或防火墙排除策略",
                r"(?:add-mppreference\b[^\n]*-exclusion|set-netfirewallprofile\b[^\n]*-enabled\s+\$?false|netsh(?:\.exe)?\b[^\n]*advfirewall[^\n]*state\s+off)",
                severity="high",
                note="修改安全中心排除或关闭防火墙；可能来自管理工具，保持告警不自动终止。"),
    CommandRule("cmd.remote_service_create", "通过远程管理创建服务",
                r"(?:sc(?:\.exe)?\s+\\\\[^\s]+\s+create\b|\\\\[^\s]+\\admin\$[^\n]*\\(?:psexec|paexec))",
                severity="high",
                note="通过远程 Service Control/管理共享部署服务，常见于横向移动，也可能是合法运维。"),
    # ---------------- 2026-12 补充：现代 LOLBin / 持久化 / 凭据与外传覆盖
    CommandRule("cmd.wscript_unc", "脚本宿主执行网络路径脚本",
                r"(?:wscript|cscript)(?:\.exe)?\b[^\n]*(?:\\\\[a-z0-9_.\-]+\\|https?://)",
                severity="high",
                note="wscript/cscript 直接执行 UNC 或 HTTP 脚本，常被用于无文件投递；脚本维护也可能访问共享目录，保留告警。"),
    CommandRule("cmd.ps_new_service", "PowerShell 从用户可写目录注册服务",
                r"\bnew-service\b[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\|%appdata%|%temp%|%userprofile%|\$env:(?:appdata|temp|userprofile|public))",
                severity="critical",
                note="New-Service 的可执行文件位于用户可写目录，是常见持久化方式；软件安装器正常不会指向这些目录。"),
    CommandRule("cmd.ps_register_scheduled_task", "PowerShell 注册隐藏/用户目录计划任务",
                r"\bregister-scheduledtask\b[^\n]*(?:\s-hidden\b|\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\|%appdata%|%temp%|%userprofile%|\$env:(?:appdata|temp|userprofile|public))",
                severity="high",
                note="Register-ScheduledTask 使用隐藏选项或用户可写目录载荷，常见于持久化；运维脚本也可能从用户目录运行，保留告警。"),
    CommandRule("cmd.pnputil_add_driver", "PnPUtil 安装外部驱动",
                r"\bpnputil(?:\.exe)?\b[^\n]*\/(?:add-driver|install)\b[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\|%appdata%|%temp%|%userprofile%|\$env:(?:appdata|temp|userprofile|public)|\\\\[a-z0-9_.\-]+\\|https?://)",
                severity="high",
                note="从用户目录/网络路径安装驱动包，常被用于 BYOVD（自带易受攻击驱动）；正常驱动安装请核对来源。"),
    CommandRule("cmd.dism_disable_defender", "DISM 移除/禁用安全组件",
                r"\bdism(?:\.exe)?\b[^\n]*\/(?:disable-feature|remove-package|remove-provisionedappxpackage)\b[^\n]*(?:windefend|windows-defender|securityhealth|sense|defender)",
                severity="critical",
                note="通过 DISM 禁用或移除 Defender 组件，会直接削弱系统安全防护；仅告警，开启敏感动作阻断后可终止调用进程。"),
    CommandRule("cmd.wlan_key_export", "导出 Wi-Fi 明文密码",
                r"\bnetsh(?:\.exe)?\b[^\n]*\bwlan\b[^\n]*\bshow\s+profile\b[^\n]*\bkey\s*=\s*clear\b",
                severity="medium",
                note="netsh wlan show profile key=clear 会显示已保存 Wi-Fi 密码，常被信息窃取脚本调用；管理员排障也可能使用。"),
    CommandRule("cmd.curl_upload", "curl 上传本地数据到外网",
                r"\bcurl(?:\.exe)?\b[^\n]*(?:\s-T\s+|--upload-file\b|\s-F\s+|(?:\s-d|--data-binary)\s+@)[^\n]*https?://",
                severity="high",
                note="curl 以 -T/-F/-d @/--data-binary @ 把本地文件或数据发往远端，可能是数据外传；开发/运维上传也可能触发。"),
    CommandRule("cmd.reg_import_temp", "从临时目录导入注册表文件",
                r"\breg(?:\.exe)?\s+import\b[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\|%appdata%|%temp%|%userprofile%|\$env:(?:appdata|temp|userprofile|public))",
                severity="high",
                note="reg import 从用户可写目录导入 .reg，常用于批量写入持久化或策略项；安装器也可能使用，保留告警。"),
    CommandRule("cmd.forensic_clean", "清除 Prefetch 或近期痕迹",
                r"\b(?:del|erase|remove-item|rm)\b[^\n]*(?:\\prefetch\\|\\eventlogs\\|\\recent\\)[^\n]*(?:\*|\.pf\b|\.evtx\b)",
                severity="medium",
                note="批量删除 Prefetch、事件日志或 Recent 记录可能用于反取证；清理工具/管理员排障也可能执行。"),
    CommandRule("cmd.uac_bypass_registry", "写入 UAC 绕过注册表项",
                r"(?:reg(?:\.exe)?\s+add\b[^\n]*(?:\\ms-settings\\shell\\open\\command|\\mscfile\\shell\\open\\command)|\b(?:fodhelper|eventvwr|computerdefaults|sdclt)(?:\.exe)?\b[^\n]*\breg(?:\.exe)?\s+add\b)",
                severity="critical",
                note="向 ms-settings/mscfile 的 shell\\open\\command 写入或配合 fodhelper/eventvwr 等自动提权程序写注册表，是典型 UAC 绕过手法。"),
    # 通用规则必须排在专用规则之后，否则会用更宽的 /create 命中抢走
    # schtasks 远程/安全任务/临时 XML 等更具体的证据。
    CommandRule("cmd.schtasks_create", "创建计划任务",
                r"schtasks(?:\.exe)?\b[^\n]*\/create\b", severity="medium"),
)
# 敏感动作防护集合：命中这些规则时，只有 protect 模式 + 显式
# sensitive_action=block 才终止调用进程；默认仍是只告警。
SENSITIVE_ACTION_RULES: frozenset[str] = frozenset({
    "cmd.bootsect_write", "cmd.format_drive", "cmd.diskpart_script",
    "cmd.diskpart_inline_wipe", "cmd.bootrec_repair", "cmd.bcdboot_rewrite",
    "cmd.disk_wipe_powershell", "cmd.raw_disk_write", "cmd.physicaldrive_open",
    "cmd.mountvol_mount_efi", "cmd.mountvol_delete", "cmd.volume_dismount", "cmd.net_user_password",
    "cmd.net_accounts_policy", "cmd.bypass_password_change", "cmd.reagentc_disable",
    "cmd.computerrestore_disable", "cmd.vssadmin_shadow_delete",
    "cmd.wbadmin_delete", "cmd.wbadmin_delete_backup", "cmd.wmic_shadowcopy_delete",
    "cmd.ps_shadowcopy_delete", "cmd.bcdedit_modify", "cmd.safe_mode",
    "cmd.recovery_disable",
    "cmd.wevtutil_clear", "cmd.fsutil_usn_delete", "cmd.cipher_wipe",
    "cmd.icacls_system_acl", "cmd.takeown_system", "cmd.auditpol_clear",
    "cmd.schtasks_security_task", "cmd.vssadmin_shadowstorage_shrink",
    "cmd.bitlocker_protector_delete", "cmd.bitlocker_disable",
    "cmd.fsutil_setzerodata", "cmd.eventlog_disable",
})
# Python 回退正则延迟编译：Rust 引擎可用时只编译 3 条含前瞻/后顾的
# 不兼容规则，不再在 import 时常驻 136 个 Python 正则对象。
_PY_COMMAND_RE: tuple[tuple[CommandRule, re.Pattern[str]], ...] | None = None
_PY_SENSITIVE_RE: tuple[tuple[CommandRule, re.Pattern[str]], ...] | None = None


def _python_command_re() -> tuple[tuple[CommandRule, re.Pattern[str]], ...]:
    global _PY_COMMAND_RE
    with _GUARDCMD_LOCK:
        if _PY_COMMAND_RE is None:
            _PY_COMMAND_RE = tuple(
                (rule, re.compile(rule.pattern, re.IGNORECASE | re.DOTALL))
                for rule in COMMAND_RULES
            )
        return _PY_COMMAND_RE


def _python_sensitive_re() -> tuple[tuple[CommandRule, re.Pattern[str]], ...]:
    global _PY_SENSITIVE_RE
    with _GUARDCMD_LOCK:
        if _PY_SENSITIVE_RE is None:
            _PY_SENSITIVE_RE = tuple(
                (rule, pattern)
                for rule, pattern in _python_command_re()
                if rule.id in SENSITIVE_ACTION_RULES
            )
        return _PY_SENSITIVE_RE


# Rust 命令行规则引擎状态：只编译一次；不支持的前瞻/后顾等少规则由 Python
# 按原始顺序补评，119+ 条兼容规则全部由 Rust regex 线性时间执行。
_GUARDCMD_LOCK = threading.RLock()
_GUARDCMD_STATE = "unloaded"  # unloaded | ready | disabled
_GUARDCMD_UNSUPPORTED: tuple[tuple[int, CommandRule, re.Pattern[str]], ...] = ()
_GUARDCMD_LOAD_INFO: dict[str, Any] = {}


def _guardcmd_disable() -> None:
    global _GUARDCMD_STATE, _GUARDCMD_UNSUPPORTED
    with _GUARDCMD_LOCK:
        _GUARDCMD_STATE = "disabled"
        _GUARDCMD_UNSUPPORTED = ()


def _guardcmd_ensure() -> bool:
    global _GUARDCMD_STATE, _GUARDCMD_UNSUPPORTED, _GUARDCMD_LOAD_INFO
    state = _GUARDCMD_STATE
    if state == "ready":
        return True
    if state == "disabled":
        return False
    with _GUARDCMD_LOCK:
        if _GUARDCMD_STATE == "ready":
            return True
        if _GUARDCMD_STATE == "disabled":
            return False
        try:
            if not _rust_core.available() or not _rust_core.guardcmd_available():
                _GUARDCMD_STATE = "disabled"
                return False
            payload = [
                {
                    "index": index,
                    "id": rule.id,
                    "pattern": rule.pattern,
                    "sensitive": rule.id in SENSITIVE_ACTION_RULES,
                }
                for index, rule in enumerate(COMMAND_RULES)
            ]
            result = _rust_core.call("guardcmd.load", rules=payload)
            if not isinstance(result, dict) or not result.get("engine"):
                _GUARDCMD_STATE = "disabled"
                return False
            unsupported: list[tuple[int, CommandRule, re.Pattern[str]]] = []
            for item in result.get("unsupported") or []:
                index = item.get("index")
                if type(index) is not int or not 0 <= index < len(COMMAND_RULES):
                    raise ValueError("invalid fallback rule index")
                rule = COMMAND_RULES[index]
                pattern = re.compile(rule.pattern, re.IGNORECASE | re.DOTALL)
                unsupported.append((index, rule, pattern))
            unsupported.sort(key=lambda entry: entry[0])
            _GUARDCMD_UNSUPPORTED = tuple(unsupported)
            _GUARDCMD_LOAD_INFO = dict(result)
            _GUARDCMD_STATE = "ready"
            return True
        except Exception:  # noqa: BLE001 - Rust 引擎不可用时静默回退 Python
            _GUARDCMD_STATE = "disabled"
            _GUARDCMD_UNSUPPORTED = ()
            return False


def command_engine_status() -> dict[str, Any]:
    """当前命令行规则引擎状态（rust/python 回退与不兼容规则数量）。"""
    ready = _guardcmd_ensure()
    return {
        "backend": "rust" if ready else "python",
        "state": _GUARDCMD_STATE,
        "rule_count": len(COMMAND_RULES),
        "supported": int(_GUARDCMD_LOAD_INFO.get("supported") or 0) if ready else 0,
        "unsupported": [rule.id for _, rule, _ in _GUARDCMD_UNSUPPORTED] if ready else [],
    }


def _guardcmd_run(
    mode: str, text: str, disabled: AbstractSet[str]
) -> list[tuple[int, CommandRule]] | None:
    """调用 Rust 引擎；返回 [(index, rule)]；Rust 不可用/失败时返回 None 触发回退。"""
    if not _guardcmd_ensure():
        return None
    # 优先走直通 C ABI：不构造 JSON 请求/响应，也不解析规则对象，降低每次
    # 进程创建命令行匹配的分配与延迟；旧版核心无此符号或直通调用异常时
    # 自动回退原有 JSON 路径。
    try:
        direct = getattr(_rust_core, "guardcmd_match_direct", None)
        indices = direct(text, mode, disabled) if direct is not None else None
        if indices is None:
            result = _rust_core.call(
                "guardcmd.match", command=text, disabled=list(disabled), mode=mode
            )
            if not isinstance(result, dict) or not isinstance(result.get("matches"), list):
                return None
            indices = [item["index"] for item in result["matches"]]
        if not isinstance(indices, (list, tuple)) or (mode != "all" and len(indices) > 1):
            return None
        matches: list[tuple[int, CommandRule]] = []
        for index in indices:
            if type(index) is not int or not 0 <= index < len(COMMAND_RULES):
                return None
            rule = COMMAND_RULES[index]
            if rule.id in disabled or (mode == "sensitive_first" and rule.id not in SENSITIVE_ACTION_RULES):
                return None
            matches.append((index, rule))
        return matches
    except Exception:  # noqa: BLE001 - 运行期失败降级到 Python 全量匹配
        _guardcmd_disable()
        return None


def match_command_rule(command: str, disabled: AbstractSet[str] = frozenset()) -> CommandRule | None:
    """匹配进程命令行；只返回第一条命中，避免同一进程重复告警。"""
    text = command_evidence(command)
    if not text:
        return None
    rust_matches = _guardcmd_run("first", text, disabled)
    if rust_matches is None:
        for rule, pattern in _python_command_re():
            if rule.id not in disabled and pattern.search(text):
                return rule
        return None
    rust_index = rust_matches[0][0] if rust_matches else len(COMMAND_RULES) + 1
    for index, rule, pattern in _GUARDCMD_UNSUPPORTED:
        if index >= rust_index:
            break
        if rule.id not in disabled and pattern.search(text):
            return rule
    return rust_matches[0][1] if rust_matches else None


def match_sensitive_command_rule(
    command: str, disabled: AbstractSet[str] = frozenset()
) -> CommandRule | None:
    """只匹配敏感动作规则；用于避免被更宽规则/智能放行绕过。"""
    text = command_evidence(command)
    if not text:
        return None
    rust_matches = _guardcmd_run("sensitive_first", text, disabled)
    if rust_matches is None:
        for rule, pattern in _python_sensitive_re():
            if rule.id not in disabled and pattern.search(text):
                return rule
        return None
    rust_index = rust_matches[0][0] if rust_matches else len(COMMAND_RULES) + 1
    for index, rule, pattern in _GUARDCMD_UNSUPPORTED:
        if index >= rust_index:
            break
        if (rule.id in SENSITIVE_ACTION_RULES and rule.id not in disabled
                and pattern.search(text)):
            return rule
    return rust_matches[0][1] if rust_matches else None


def match_command_rules(
    command: str, disabled: AbstractSet[str] = frozenset()
) -> tuple[CommandRule, ...]:
    """返回全部命中的已启用命令行规则（按定义顺序）。

    智能判断只允许放行 ``cmd.ps_hidden`` 自身；只要还有任何其它命令规则命中
    （编码、下载、防火墙关闭、注册表外导、管理员组变更……），就必须保留告警，
    不能被更宽/更早的隐藏窗口规则或智能评分吞掉。
    """
    text = command_evidence(command)
    if not text:
        return ()
    rust_matches = _guardcmd_run("all", text, disabled)
    if rust_matches is None:
        return tuple(rule for rule, pattern in _python_command_re()
                     if rule.id not in disabled and pattern.search(text))
    matched: dict[int, CommandRule] = {index: rule for index, rule in rust_matches}
    for index, rule, pattern in _GUARDCMD_UNSUPPORTED:
        if rule.id not in disabled and pattern.search(text):
            matched[index] = rule
    return tuple(matched[index] for index in sorted(matched))


REG_TARGETS = (
    # ---------------- 自启动：值级监控，命中后解析命令行再扫目标
    _reg("run.hkcu", "HKCU Run 自启动", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
         kind="autostart", category="自启动防护", severity="high"),
    _reg("runonce.hkcu", "HKCU RunOnce 自启动", r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
         kind="autostart", category="自启动防护", severity="high"),
    _reg("run.hklm", "HKLM Run 自启动", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
         kind="autostart", category="自启动防护", severity="high"),
    _reg("runonce.hklm", "HKLM RunOnce 自启动", r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
         kind="autostart", category="自启动防护", severity="high"),
    _reg("run.wow", "HKLM WOW6432 Run 自启动",
         r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
         kind="autostart", category="自启动防护", severity="high"),
    _reg("runonce.wow", "HKLM WOW6432 RunOnce 自启动",
         r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
         kind="autostart", category="自启动防护", severity="high"),
    # 旧式 RunServices（Windows 9x 时代遗留，仍会被部分加载器/恶意软件写入）
    _reg("runservices.hklm", "HKLM RunServices 自启动（旧式）",
         r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices",
         kind="autostart", category="自启动防护", severity="high"),
    _reg("runservicesonce.hklm", "HKLM RunServicesOnce 自启动（旧式）",
         r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
         kind="autostart", category="自启动防护", severity="high"),
    _reg("runservices.wow", "HKLM WOW6432 RunServices 自启动（旧式）",
         r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunServices",
         kind="autostart", category="自启动防护", severity="high"),

    # ---------------- 系统加固：经典持久化/劫持位置
    _reg("winlogon", "Winlogon 登录项（Shell / Userinit / GinaDLL）",
         r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
         values=("Shell", "Userinit", "Taskman", "AppSetup", "GinaDLL"),
         severity="critical"),
    _reg("uac", "UAC / 管理员批准策略",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
         values=("EnableLUA", "ConsentPromptBehaviorAdmin", "PromptOnSecureDesktop",
                 "FilterAdministratorToken", "LocalAccountTokenFilterPolicy"),
         severity="critical"),
    _reg("appinit", "AppInit_DLLs 注入项",
         r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
         values=("AppInit_DLLs", "LoadAppInit_DLLs"), severity="high"),
    _reg("appinit.wow", "WOW6432 AppInit_DLLs 注入项",
         r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
         values=("AppInit_DLLs", "LoadAppInit_DLLs"), severity="high"),
    _reg("lsa", "LSA 安全包 / 通知包",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
         values=("Notification Packages", "Authentication Packages", "Security Packages"),
         severity="critical"),
    _reg("known_dlls", "KnownDLLs 系统 DLL 映射",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs",
         values=(), severity="high"),
    _reg("session_manager", "Session Manager 启动项",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
         values=("BootExecute", "SetupExecute", "S0InitialCommand"),
         severity="critical"),
    _reg("ifeo", "IFEO 映像劫持（Debugger）",
         r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
         subtree=True, subkeys=True, fields=("Debugger", "GlobalFlag", "VerifierDlls"),
         severity="critical"),
    # 以下为高信号持久化位置：正常软件很少修改，命中后再由上下文区分开发/安装器
    _reg("appcert", "AppCert DLL 注入（Session Manager）",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls",
         values=(), severity="critical"),
    _reg("winlogon_notify", "Winlogon Notify 登录通知 DLL",
         r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify",
         subtree=True, subkeys=True, fields=("DllName", "Logon", "Impersonate"),
         severity="critical"),
    _reg("active_setup", "Active Setup 登录初始化组件（StubPath）",
         r"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components",
         subtree=True, subkeys=True, fields=("StubPath",),
         category="系统持久化", severity="high"),
    _reg("credential_providers", "凭据提供程序（Credential Providers）",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers",
         subtree=True, subkeys=True, fields=("",),
         category="系统持久化", severity="high"),
    _reg("bho", "浏览器辅助对象（BHO / COM 劫持）",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
         subtree=True, subkeys=True, fields=("",),
         category="系统持久化", severity="high"),
    _reg("bho.hkcu", "HKCU 浏览器辅助对象（BHO）",
         r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
         subtree=True, subkeys=True, fields=("",),
         category="系统持久化", severity="high"),
    _reg("bho.wow", "WOW6432 浏览器辅助对象（BHO）",
         r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
         subtree=True, subkeys=True, fields=("",),
         category="系统持久化", severity="high"),
    _reg("print_monitors", "打印端口监视器 DLL",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors",
         subtree=True, subkeys=True, fields=("Driver",),
         category="系统持久化", severity="high"),
    _reg("time_providers", "W32Time 时间提供程序 DLL",
         r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders",
         subtree=True, subkeys=True, fields=("DllName", "Enabled"),
         category="系统持久化", severity="high"),
    _reg("shell_service", "ShellServiceObjectDelayLoad COM 劫持",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad",
         values=(), category="系统持久化", severity="high"),
    _reg("shellexecute_hooks", "ShellExecuteHooks 资源管理器劫持",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks",
         values=(), category="系统持久化", severity="high"),
    _reg("shared_task_scheduler", "SharedTaskScheduler COM 劫持",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler",
         values=(), category="系统持久化", severity="high"),
    _reg("netsh_helpers", "Netsh 帮助程序 DLL",
         r"HKLM\SOFTWARE\Microsoft\NetSh",
         values=(), category="系统持久化", severity="critical"),
    _reg("run_policy.hklm", "HKLM 策略 Run 自启动",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
         kind="autostart", category="自启动防护", severity="high"),
    _reg("run_policy.hkcu", "HKCU 策略 Run 自启动",
         r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
         kind="autostart", category="自启动防护", severity="high"),
    _reg("logon_script", "用户登录脚本（UserInitMprLogonScript）",
         r"HKCU\Environment", values=("UserInitMprLogonScript",),
         kind="autostart", category="自启动防护", severity="high"),
    _reg("logon_scripts", "登录/注销脚本（组策略 Scripts）",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Scripts",
         subtree=True, subkeys=True, fields=("Script", "Parameters"),
         category="系统持久化", severity="high"),
    _reg("gpo_scripts", "组策略脚本缓存",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts",
         subtree=True, subkeys=True, fields=("Script", "Parameters"),
         category="系统持久化", severity="high"),
    _reg("winload.hkcu", "HKCU Windows Load/Run 旧式启动",
         r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows",
         values=("Load", "Run"), kind="autostart",
         category="自启动防护", severity="high"),
    _reg("winload.hklm", "HKLM Windows Load/Run 旧式启动",
         r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows",
         values=("Load", "Run"), kind="autostart",
         category="自启动防护", severity="high"),
    _reg("services", "服务 / 驱动程序安装与修改",
         r"HKLM\SYSTEM\CurrentControlSet\Services",
         kind="service", subtree=True, subkeys=True,
         fields=("ImagePath", "Type", "Start", "ServiceDll", "ObjectName"),
         category="服务与驱动", severity="high"),
    _reg("tasks", "计划任务创建与修改",
         r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks",
         kind="task", subtree=True, subkeys=True, fields=("Path",),
         category="计划任务", severity="high"),
    _reg("defender_policy", "Defender 防篡改策略",
         r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender",
         values=("DisableAntiSpyware", "DisableAntiVirus", "DisableRealtimeMonitoring",
                 "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning"),
         severity="critical"),
    _reg("defender_exclusions", "Defender 排除项（Paths）",
         r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths",
         values=(), severity="critical"),
    _reg("firewall", "防火墙策略",
         r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
         values=("EnableFirewall", "DisableNotifications"), severity="high"),

    # ---------------- 安全功能关闭 / 凭据窃取 / 补充持久化（R3 规则扩充）
    # Defender：策略实时防护、实际排除项（非策略键由 Defender 自身维护）、防篡改与云保护
    _reg("defender_realtime_policy", "Defender 实时防护策略（Real-Time Protection）",
         r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
         values=("DisableRealtimeMonitoring", "DisableBehaviorMonitoring",
                 "DisableOnAccessProtection", "DisableScanOnRealtimeEnable",
                 "DisableIOAVProtection"),
         category="防篡改防护", severity="critical"),
    _reg("defender_exclusions_paths", "Defender 实际排除路径（Exclusions\\Paths）",
         r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
         values=(), category="防篡改防护", severity="critical"),
    _reg("defender_exclusions_processes", "Defender 实际排除进程（Exclusions\\Processes）",
         r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes",
         values=(), category="防篡改防护", severity="critical"),
    _reg("defender_exclusions_extensions", "Defender 实际排除扩展名（Exclusions\\Extensions）",
         r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions",
         values=(), category="防篡改防护", severity="critical"),
    _reg("defender_exclusions_ips", "Defender 实际排除 IP（Exclusions\\IpAddresses）",
         r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\IpAddresses",
         values=(), category="防篡改防护", severity="critical"),
    _reg("defender_features", "Defender 防篡改特性（TamperProtection）",
         r"HKLM\SOFTWARE\Microsoft\Windows Defender\Features",
         values=("TamperProtection", "AMPPL"),
         category="防篡改防护", severity="critical"),
    _reg("defender_spynet", "Defender 云保护 / 样本提交策略",
         r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet",
         values=("SpynetReporting", "SubmitSamplesConsent"),
         category="防篡改防护", severity="high"),

    # 凭据与 LSA：WDigest 明文凭据、PPL 保护关闭、凭据提供程序过滤 DLL
    _reg("wdigest", "WDigest 明文凭据缓存（UseLogonCredential）",
         r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
         values=("UseLogonCredential", "Negotiate"),
         category="凭据与 LSA", severity="critical"),
    _reg("lsa_protection", "LSA 保护 / 远程 SAM 限制",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
         values=("RunAsPPL", "RunAsPPLBoot", "RestrictRemoteSAM",
                 "DisableRestrictedAdmin"),
         category="凭据与 LSA", severity="critical"),
    _reg("credential_provider_filters", "凭据提供程序过滤器 DLL",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters",
         subtree=True, subkeys=True, fields=("",),
         category="凭据与 LSA", severity="high"),
    _reg("security_providers", "安全提供程序（SecurityProviders）",
         r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders",
         values=("SecurityProviders",),
         category="凭据与 LSA", severity="critical"),

    # 持久化补充：应用兼容性 shim、RunOnceEx、WMI Autologger、用户级 COM CLSID 劫持
    _reg("appcompat_layers.hklm", "HKLM 应用兼容性 shim（AppCompatFlags\\Layers）",
         r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
         values=(), category="系统持久化", severity="high"),
    _reg("appcompat_layers.hkcu", "HKCU 应用兼容性 shim（AppCompatFlags\\Layers）",
         r"HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
         values=(), category="系统持久化", severity="high"),
    _reg("runonceex", "HKLM RunOnceEx 自启动",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
         values=(), kind="autostart", category="自启动防护", severity="high"),
    _reg("wmi_autologger", "WMI Autologger 持久化",
         r"HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger",
         subtree=True, subkeys=True, fields=("Start", "FileName", "GUID"),
         category="系统持久化", severity="high"),
    _reg("clsid_mrupidl.hkcu", "HKCU COM 劫持（MruPidlList CLSID）",
         r"HKCU\SOFTWARE\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}",
         subtree=True, subkeys=True, fields=("",),
         category="系统持久化", severity="high"),
    _reg("clsid_caccpropservices.hkcu", "HKCU COM 劫持（CAccPropServicesClass CLSID）",
         r"HKCU\SOFTWARE\Classes\CLSID\{b5f8350b-0548-48b1-a6ee-88bd00b4a5e7}",
         subtree=True, subkeys=True, fields=("",),
         category="系统持久化", severity="high"),

    # 网络与远程：公共防火墙配置、GPO 防火墙、RDP、MOTW 附件策略
    _reg("firewall_policy_public", "公共配置文件防火墙策略",
         r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
         values=("EnableFirewall", "DefaultInboundAction", "DefaultOutboundAction"),
         category="网络与远程", severity="high"),
    _reg("firewall_gpo", "组策略防火墙配置（GPO）",
         r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall",
         subtree=True, subkeys=True,
         fields=("EnableFirewall", "DefaultInboundAction", "DefaultOutboundAction"),
         category="网络与远程", severity="high"),
    _reg("rdp_terminal_server", "远程桌面启用 / 会话策略",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
         values=("fDenyTSConnections", "fSingleSessionPerUser"),
         category="网络与远程", severity="high"),
    _reg("attachments_policy", "附件 MOTW / 杀毒扫描策略（Attachments）",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments",
         values=("SaveZoneInformation", "ScanWithAntiVirus"),
         category="系统加固", severity="high"),

    # ---------------- 浏览器保护（主页/搜索/代理）
    _reg("ie_main", "IE 主页 / 搜索页",
         r"HKCU\Software\Microsoft\Internet Explorer\Main",
         values=("Start Page", "Search Page", "Default_Page_URL", "Default_Search_URL"),
         kind="browser", category="浏览器保护", severity="medium"),
    _reg("internet_settings", "系统代理设置",
         r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
         values=("ProxyEnable", "ProxyServer", "AutoConfigURL"),
         kind="browser", category="浏览器保护", severity="high"),
    _reg("edge_policy", "Edge 主页策略",
         r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
         values=("HomepageLocation", "HomepageIsNewTabPage", "NewTabPageLocation",
                 "RestoreOnStartup"),
         kind="browser", category="浏览器保护", severity="medium"),
    _reg("chrome_policy", "Chrome 主页策略",
         r"HKLM\SOFTWARE\Policies\Google\Chrome",
         values=("HomepageLocation", "HomepageIsNewTabPage", "NewTabPageLocation",
                 "RestoreOnStartup"),
         kind="browser", category="浏览器保护", severity="medium"),
    # ---------------- 安全功能防篡改 / 凭据保护补充
    _reg("defender.rtp", "Defender 实时保护配置",
         r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
         values=("DisableRealtimeMonitoring", "DisableBehaviorMonitoring",
                 "DisableIOAVProtection", "DisableScriptScanning"),
         kind="hardening", category="安全功能防篡改", severity="critical"),
    _reg("defender.policy", "Defender 策略关闭开关",
         r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender",
         values=("DisableAntiSpyware", "DisableAntiVirus"),
         kind="hardening", category="安全功能防篡改", severity="critical"),
    _reg("lsa.protection", "LSA 保护配置",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
         values=("RunAsPPL", "RunAsPPLBoot", "DisableRestrictedAdmin"),
         kind="hardening", category="凭据保护", severity="high"),
    _reg("wdigest.logon", "WDigest 明文凭据缓存",
         r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
         values=("UseLogonCredential",), kind="hardening",
         category="凭据保护", severity="critical"),
    _reg("uac.policy", "UAC 策略配置",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
         values=("EnableLUA", "ConsentPromptBehaviorAdmin"),
         kind="hardening", category="系统加固", severity="high"),
    _reg("windefend.service", "Defender 服务启动配置",
         r"HKLM\SYSTEM\CurrentControlSet\Services\WinDefend",
         values=("Start",), kind="hardening", category="安全功能防篡改", severity="critical"),
    _reg("securityhealth.service", "安全中心服务启动配置",
         r"HKLM\SYSTEM\CurrentControlSet\Services\SecurityHealthService",
         values=("Start",), kind="hardening", category="安全功能防篡改", severity="high"),

    # ---------------- 系统加固补充：登录扩展 / 安全模式 / 域缓存凭据 / Explorer 扩展
    _reg("gpextensions", "Winlogon 组策略扩展 DLL（GPExtensions）",
         r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions",
         subtree=True, subkeys=True, fields=("DllName",),
         category="系统持久化", severity="critical"),
    _reg("safeboot", "安全模式启动配置（SafeBoot）",
         r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot",
         subtree=True, subkeys=True, fields=("",),
         category="系统加固", severity="critical"),
    # 与现有 winlogon 目标共用键，但只监控域缓存凭据数量这一个值，不改原目标。
    _reg("winlogon.cached_logons", "Winlogon 域缓存凭据数量（CachedLogonsCount）",
         r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
         values=("CachedLogonsCount",), category="系统加固", severity="high"),
    _reg("context_menu_handlers", "资源管理器文件上下文菜单扩展（ContextMenuHandlers）",
         r"HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers",
         subtree=True, subkeys=True,
         category="系统持久化", severity="high"),
    _reg("shell_icon_overlay_identifiers", "资源管理器图标叠加标识（ShellIconOverlayIdentifiers）",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers",
         subtree=True, subkeys=True,
         category="系统持久化", severity="high"),

    # ---------------- 2026-12 补充：崩溃调试劫持 / 文件关联 / 策略限制 / 自动登录 / UAC 绕过
    _reg("ae_debug", "崩溃调试器劫持（AeDebug）",
         r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug",
         values=("Debugger", "Auto", "UserDebuggerHotKey"),
         category="系统加固", severity="critical"),
    _reg("exefile_command", "可执行文件关联劫持（exefile\\shell\\open\\command）",
         r"HKLM\SOFTWARE\Classes\exefile\shell\open\command",
         values=(), category="系统加固", severity="critical"),
    _reg("policy_system_restrict", "系统策略限制（任务管理器/注册表/命令行）",
         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
         values=("DisableTaskMgr", "DisableRegistryTools", "DisableCMD", "NoRun",
                 "NoFolderOptions", "NoControlPanel"),
         category="系统加固", severity="high"),
    _reg("winlogon_autologon", "Winlogon 自动登录配置（可能保存明文密码）",
         r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
         values=("AutoAdminLogon", "DefaultUserName", "DefaultPassword"),
         category="凭据保护", severity="high"),
    _reg("uac_bypass_ms_settings", "UAC 绕过注册表（ms-settings COM 劫持）",
         r"HKCU\SOFTWARE\Classes\ms-settings\shell\open\command",
         values=(), category="系统加固", severity="critical"),
    _reg("uac_bypass_mscfile", "UAC 绕过注册表（mscfile COM 劫持）",
         r"HKCU\SOFTWARE\Classes\mscfile\shell\open\command",
         values=(), category="系统加固", severity="critical"),
)


@dataclass(frozen=True)
class FileTarget:
    id: str
    label: str
    path: str
    kind: str = "file"        # file|dir
    action: str = "restore"   # restore|alert|block_new
    category: str = "系统加固"
    severity: str = "high"


def builtin_file_targets(project_root: Path, data_dir: Path) -> list[FileTarget]:
    """内置受保护文件/目录：Hosts、启动目录、任务/驱动目录与 DreamAV 自身配置。

    路径在调用时用 ``os.environ`` 展开（不是导入时），与 core 的
    ``_startup_dirs()`` 保持一致；目录目标交给现有 FileProtectionManager 处理。
    """
    system_root = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
    program_data = Path(os.environ.get("ProgramData") or r"C:\ProgramData")
    startup = Path("Microsoft") / "Windows" / "Start Menu" / "Programs" / "Startup"
    hosts = system_root / "System32" / "drivers" / "etc" / "hosts"
    out = [
        FileTarget("hosts", "Hosts 文件（DNS 劫持防护）", str(hosts), action="restore",
                   category="系统加固", severity="high"),
        FileTarget("self.config", "DreamAV 配置", str(project_root / "config.json"),
                   action="restore", category="自我保护", severity="high"),
        FileTarget("self.rules", "DreamAV 防御规则", str(data_dir / "guard" / "rules.json"),
                   action="restore", category="自我保护", severity="high"),
        FileTarget("self.exe", "DreamAV 主程序完整性", str(project_root / "DreamAV.exe"),
                   action="alert", category="自我保护", severity="critical"),
        FileTarget("self.brew", "BrewTotal 主程序完整性",
                   str(project_root / "DreamAV.BrewTotal.exe"),
                   action="alert", category="自我保护", severity="critical"),
        FileTarget("startup.user", "用户启动目录（Startup）", str(appdata / startup),
                   kind="dir", action="restore", category="系统加固", severity="high"),
        FileTarget("startup.common", "公共启动目录（Common Startup）",
                   str(program_data / startup),
                   kind="dir", action="restore", category="系统加固", severity="high"),
        FileTarget("system.tasks", "计划任务目录（Tasks）",
                   str(system_root / "System32" / "Tasks"),
                   kind="dir", action="restore", category="系统加固", severity="high"),
    ]
    return out


# ---------------------------------------------------------------- 用户规则
# 动作必须与目标匹配：R3 没有打开前拦截，因此文件规则不能使用 block_new；
# 进程规则也不能假装能隔离/还原注册表。这里在写入前拒绝，避免“规则看似生效、
# 实际只告警”的可靠性问题。
TARGET_ACTIONS: dict[str, tuple[str, ...]] = {
    "file": ("allow", "alert", "quarantine"),
    "registry": ("allow", "alert", "restore"),
    "process": ("allow", "alert", "suspend", "terminate"),
}
VALID_ACTIONS = {action for actions in TARGET_ACTIONS.values() for action in actions}
VALID_TARGETS = set(TARGET_ACTIONS)

ACTION_LABELS = {
    "allow": "信任（不扫描/不处置）",
    "alert": "只告警",
    "quarantine": "隔离文件",
    "restore": "还原注册表值",
    "suspend": "挂起进程",
    "terminate": "终止进程",
}

# 规则分层：决定命中后是否询问用户。
# silent：直接按 action 处置/告警（默认行为，不询问）
# prompt：有可执行处置时走 PromptManager；未启用询问时仍按 action 执行
# trust：命中即按信任放行并记录（与 allow 动作一致）
VALID_LAYERS = ("silent", "prompt", "trust")
LAYER_LABELS = {
    "silent": "静默处置",
    "prompt": "询问用户",
    "trust": "信任放行",
}


def normalize_layer(value: Any) -> tuple[str, str]:
    """返回 (layer, warning)。空值保持空（按默认规则推断）；未知值回退 prompt。"""
    layer = str(value or "").strip().lower()
    if not layer:
        return "", ""
    if layer in VALID_LAYERS:
        return layer, ""
    return "prompt", f"未知 layer「{layer}」已回退 prompt"


def action_rank(action: str) -> int:
    """同目标多规则命中时的处置优先级（数字越小越强）。"""
    return {"quarantine": 0, "terminate": 0, "suspend": 1, "restore": 1,
            "alert": 2, "allow": -1}.get(str(action), 3)


def pattern_specificity(pattern: str) -> int:
    """无通配符、路径更长的规则更具体，避免宽规则覆盖窄规则。"""
    text = str(pattern or "")
    wildcard = text.count("*") + text.count("?") + text.count("[")
    exact = 2 if wildcard == 0 else (1 if wildcard == 1 else 0)
    return exact * 10000 + min(len(text), 9999)


def rule_validation_error(target: str, action: str, pattern: str) -> str:
    """返回空串表示合法；否则返回可直接展示给用户的原因。"""
    target = str(target or "").strip().lower()
    action = str(action or "").strip().lower()
    pattern = str(pattern or "").strip()
    if target not in TARGET_ACTIONS:
        return f"不支持的规则类型: {target}"
    if action not in TARGET_ACTIONS[target]:
        allowed = " / ".join(ACTION_LABELS[item] for item in TARGET_ACTIONS[target])
        return f"{target} 规则不支持动作「{action}」；可用：{allowed}"
    if not pattern:
        return "匹配内容不能为空"
    if target == "registry":
        _key, error = _normalize_reg_pattern(pattern)
        if error:
            return error
    elif not expand_path(pattern):
        return "路径不能为空"
    return ""


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    target: str          # file|registry|process
    pattern: str
    action: str = "alert"  # 见 TARGET_ACTIONS
    severity: str = "medium"
    category: str = "自定义"
    source: str = "user"   # builtin|user
    enabled: bool = True
    note: str = ""
    created: float = 0.0
    hits: int = 0
    last_hit: float = 0.0
    layer: str = ""        # silent|prompt|trust；空 = 按内置/用户规则默认推断

    def resolved_layer(self) -> str:
        """解析实际生效的分层。

        显式值优先；旧规则没有该字段时按现有行为推断：
        - 内置高风险/自我保护 → silent（沿用原有直接处置）
        - 其余 → prompt（未启用询问时行为不变，仍按 action 执行）
        """
        if self.layer in VALID_LAYERS:
            return self.layer
        if self.source == "builtin" and (
                self.severity in ("high", "critical") or self.category == "自我保护"):
            return "silent"
        return "prompt"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ProtectedResource:
    id: str
    kind: str            # file|dir
    path: str
    action: str = "restore"   # restore|alert|block_new
    severity: str = "high"
    source: str = "user"
    created: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def expand_path(text: str) -> str:
    return os.path.expandvars(os.path.expanduser(str(text or "").strip()))


def norm_pattern(pattern: str) -> str:
    text = expand_path(pattern).replace("/", "\\").rstrip("\\")
    if not text:
        return ""
    if not re.match(r"^[A-Za-z]:", text) and not text.startswith("\\\\"):
        text = os.path.abspath(text)
    return text.lower()


def norm_target_path(path: str | Path) -> str:
    text = str(path or "").strip().strip('"')
    return os.path.abspath(os.path.normpath(text)).rstrip("\\/").lower() if text else ""


def match_file_pattern(pattern: str, path: str | Path) -> bool:
    pat = norm_pattern(pattern)
    target = norm_target_path(path)
    if not pat or not target:
        return False
    if "*" in pat or "?" in pat or "[" in pat:
        return fnmatch.fnmatchcase(target, pat)
    return target == pat or target.startswith(pat + "\\")


_HIVE_SHORT = {"HKEY_LOCAL_MACHINE": "HKLM", "HKEY_CURRENT_USER": "HKCU",
               "HKEY_CLASSES_ROOT": "HKCR", "HKEY_USERS": "HKU", "HKEY_CURRENT_CONFIG": "HKCC"}


def _split_reg_pattern(pattern: str) -> tuple[str, str | None]:
    text = str(pattern or "").strip()
    value: str | None = None
    # 支持 HIVE\KEY|ValueName 形式（'|' 不会出现在合法键名里）
    if "|" in text:
        text, value = text.split("|", 1)
        value = value.strip()
    text = text.replace("/", "\\").rstrip("\\")
    if not text or "\\" not in text:
        return text, value
    hive, _, sub = text.partition("\\")
    return f"{_HIVE_SHORT.get(hive.upper(), hive.upper())}\\{sub}", value


def match_registry_pattern(pattern: str, key: str, value_name: str | None = None) -> bool:
    pat, value_pat = _split_reg_pattern(pattern)
    pat_l = pat.casefold()
    key_l = _split_reg_pattern(key)[0].casefold()
    if not pat_l or not key_l:
        return False
    has_wild = any(ch in pat_l for ch in "*?[")
    if has_wild:
        key_ok = fnmatch.fnmatchcase(key_l, pat_l)
        # HIVE\Key\* 同时覆盖根键本身（值级保护/信任规则常用）
        if not key_ok and pat_l.endswith("\\*"):
            base = pat_l[:-2]
            key_ok = key_l == base or key_l.startswith(base + "\\")
    else:
        key_ok = key_l == pat_l or key_l.startswith(pat_l + "\\")
    if not key_ok:
        return False
    if value_pat is None:
        return True
    if value_name is None:
        return False
    return fnmatch.fnmatchcase(str(value_name).lower(), value_pat.lower())


def match_process_pattern(pattern: str, path: str | Path) -> bool:
    raw = expand_path(pattern)
    target = norm_target_path(path)
    if not target:
        return False
    if raw and not any(ch in raw for ch in "/\\:*?["):
        return os.path.basename(target) == raw.lower()
    pat = norm_pattern(pattern)
    if not pat or not target:
        return False
    if "*" in pat or "?" in pat or "[" in pat:
        return fnmatch.fnmatchcase(target, pat)
    return target == pat


class GuardPolicy(NamedTuple):
    rules: tuple[Rule, ...] = ()
    protected: tuple[ProtectedResource, ...] = ()
    disabled: frozenset[str] = frozenset()
    warnings: tuple[str, ...] = ()


def compile_guard_policy(data: object) -> GuardPolicy:
    if not isinstance(data, dict) or type(data.get("version", 1)) is not int or data.get("version", 1) != 1:
        raise ValueError("Guard 规则文件版本必须为 1")
    rules = data.get("rules", [])
    protected = data.get("protected", [])
    disabled = data.get("disabled", [])
    if not all(isinstance(rows, list) for rows in (rules, protected, disabled)):
        raise ValueError("rules、protected、disabled 必须为列表")
    if len(rules) + len(protected) > MAX_POLICY_RULES or len(disabled) > MAX_POLICY_RULES:
        raise ValueError("Guard 规则和保护项合计最多 4096 条，停用项最多 4096 条")
    if any(not isinstance(item, str) or not item.strip() for item in disabled) or len(set(disabled)) != len(disabled):
        raise ValueError("disabled 必须为无重复的非空规则 ID 列表")

    ids: set[str] = set()
    user_rules: list[Rule] = []
    resources: list[ProtectedResource] = []
    warnings: list[str] = []
    for raw in rules:
        if not isinstance(raw, dict):
            raise ValueError("自定义规则必须为对象")
        try:
            layer, layer_warning = normalize_layer(raw.get("layer"))
            if layer_warning:
                warnings.append(f"规则 {raw.get('name') or raw.get('id') or '?'}：{layer_warning}")
            rule = Rule(
                id=str(raw.get("id") or f"user-{uuid.uuid4().hex[:8]}"),
                name=str(raw.get("name") or "未命名规则"),
                target=str(raw.get("target") or "file").strip().lower(),
                pattern=str(raw.get("pattern") or "").strip(),
                action=str(raw.get("action") or "alert").strip().lower(),
                severity=str(raw.get("severity") or "medium"),
                category=str(raw.get("category") or "自定义"),
                enabled=raw.get("enabled", True),
                note=str(raw.get("note") or ""),
                created=float(raw.get("created") or time.time()),
                hits=int(raw.get("hits") or 0),
                last_hit=float(raw.get("last_hit") or 0.0),
                layer=layer,
            )
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("自定义规则包含无效数值") from exc
        error = rule_validation_error(rule.target, rule.action, rule.pattern)
        if error:
            raise ValueError(f"规则 {rule.name} 未加载：{error}")
        if (type(rule.enabled) is not bool or rule.hits < 0 or '\x00' in rule.pattern
                or not math.isfinite(rule.created) or not math.isfinite(rule.last_hit)):
            raise ValueError(f"规则 {rule.name} 包含无效字段")
        user_rules.append(rule)
    for raw in protected:
        if not isinstance(raw, dict):
            raise ValueError("保护项必须为对象")
        try:
            resource = ProtectedResource(
                id=str(raw.get("id") or f"prot-{uuid.uuid4().hex[:8]}"),
                kind=str(raw.get("kind") or "file"), path=str(raw.get("path") or "").strip(),
                action=str(raw.get("action") or "restore"), severity=str(raw.get("severity") or "high"),
                created=float(raw.get("created") or time.time()),
            )
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("保护项包含无效时间") from exc
        if (resource.kind not in ("file", "dir") or not resource.path or '\x00' in resource.path
                or resource.action not in ("restore", "alert", "block_new") or not math.isfinite(resource.created)):
            raise ValueError(f"无效保护项：{resource.id}")
        resources.append(resource)
    for item in (*user_rules, *resources):
        if not item.id.strip() or item.id in ids or item.id.startswith(("file.", "reg.", "cmd.", "cli-reg-")):
            raise ValueError(f"重复或保留的规则 ID：{item.id}")
        ids.add(item.id)
    return GuardPolicy(tuple(user_rules), tuple(resources), frozenset(disabled),
                       tuple(warnings))


class RuleSet:
    VERSION = 1

    def __init__(self, path: Path | str | None, project_root: Path, data_dir: Path) -> None:
        self.path = Path(path) if path else None
        self.project_root = Path(project_root)
        self.data_dir = Path(data_dir)
        self._lock = threading.RLock()
        self._policy = ReloadablePolicy(self.path, compile_guard_policy, GuardPolicy())
        self._stats: dict[str, tuple[int, float]] = {}
        self.load(missing_ok=True)

    @property
    def snapshot(self) -> tuple[int, GuardPolicy]:
        return self._policy.snapshot

    @property
    def user_rules(self) -> list[Rule]:
        with self._lock:
            return [self._with_hits(rule) for rule in self.snapshot[1].rules]

    @property
    def protected(self) -> list[ProtectedResource]:
        return list(self.snapshot[1].protected)

    @property
    def disabled(self) -> frozenset[str]:
        return self.snapshot[1].disabled

    @property
    def load_error(self) -> str:
        return self._policy.error

    @property
    def warnings(self) -> list[str]:
        return list(self.snapshot[1].warnings)

    @property
    def validated_content(self) -> bytes | None:
        return self._policy.content

    def source_error(self) -> str:
        with self._lock:
            return self._policy.source_error()

    def verify_source(self) -> str:
        with self._lock:
            return self._policy.verify_source()

    def load(self, *, missing_ok: bool = False) -> bool:
        with self._lock:
            previous = self.snapshot[1]
            changed = self._policy.refresh(missing_ok=missing_ok, force=True)
            if changed:
                self._reconcile_hits(previous)
            return changed

    def _with_hits(self, rule: Rule) -> Rule:
        with self._lock:
            hits, last_hit = self._stats.get(rule.id, (rule.hits, rule.last_hit))
        return replace(rule, hits=hits, last_hit=last_hit)

    def _reconcile_hits(self, previous: GuardPolicy) -> None:
        keys = {rule.id: (rule.target, rule.pattern, rule.action, rule.layer)
                for rule in previous.rules}
        next_keys = {rule.id: (rule.target, rule.pattern, rule.action, rule.layer)
                     for rule in self.snapshot[1].rules}
        kept = {rid: stat for rid, stat in self._stats.items()
                if rid in next_keys and keys.get(rid) == next_keys[rid]}
        # 内置规则的命中统计同样保留（用户规则 id 为 user-*，不会与内置 id 冲突）。
        builtin_ids = {rule.id for rule in self.builtin_rules()}
        for rid, stat in self._stats.items():
            if rid in builtin_ids:
                kept[rid] = stat
        self._stats = kept

    def record_command_hit(self, rule_id: str) -> None:
        """记录一次内置命令行规则命中（用于规则中心展示命中次数与最近命中时间）。"""
        rid = str(rule_id or "").strip()
        if not rid:
            return
        with self._lock:
            hits, _ = self._stats.get(rid, (0, 0.0))
            self._stats[rid] = (hits + 1, time.time())

    def _save(self, candidate: GuardPolicy) -> tuple[bool, str]:
        previous = self.snapshot[1]
        payload = {
            "version": self.VERSION,
            "rules": [self._with_hits(rule).to_dict() for rule in candidate.rules],
            "protected": [item.to_dict() for item in candidate.protected],
            "disabled": sorted(candidate.disabled),
            "updated": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        try:
            self._policy.save(payload)
        except (OSError, ValueError) as exc:
            return False, str(exc)
        self._reconcile_hits(previous)
        return True, ""

    # ------------------------------------------------------------ 内置规则视图
    def builtin_rules(self) -> list[Rule]:
        out: list[Rule] = []
        for command in COMMAND_RULES:
            out.append(Rule(
                id=command.id, name=command.label, target="command",
                pattern=command.pattern, action="alert",
                severity=command.severity, category=command.category,
                source="builtin", enabled=command.id not in self.disabled,
                note=command.note,
            ))
        for target in REG_TARGETS:
            rid = f"reg.{target.id}"
            # 服务/计划任务的变更由专用处理分支扫描+告警，没有安全回滚路径；
            # 视图必须如实显示“只告警”，不能把 restore 当成已实现。
            restore_supported = target.kind not in ("autostart", "service", "task")
            out.append(Rule(
                id=rid, name=target.label, target="registry", pattern=target.key,
                action="restore" if restore_supported else "alert",
                severity=target.severity, category=target.category,
                source="builtin", enabled=rid not in self.disabled,
                note=("命中后按全局加固策略处置" if restore_supported
                      else "仅告警/扫描（服务与计划任务不自动回滚）"),
            ))
        for target in builtin_file_targets(self.project_root, self.data_dir):
            rid = f"file.{target.id}"
            out.append(Rule(
                id=rid, name=target.label, target="file", pattern=target.path,
                action=target.action, severity=target.severity, category=target.category,
                source="builtin", enabled=rid not in self.disabled,
            ))
        return [self._with_hits(rule) for rule in out]

    def match_command(self, command: str) -> CommandRule | None:
        return match_command_rule(command, self.disabled)

    def match_commands(self, command: str) -> tuple[CommandRule, ...]:
        return match_command_rules(command, self.disabled)

    def match_sensitive_command(self, command: str) -> CommandRule | None:
        return match_sensitive_command_rule(command, self.disabled)

    def all_rules(self) -> list[Rule]:
        return self.builtin_rules() + list(self.user_rules)

    def search_rules(self, query: str = "", target: str = "", severity: str = "",
                     source: str = "", category: str = "", enabled: bool | None = None,
                     layer: str = "", limit: int = 200) -> list[Rule]:
        """Search built-in and user rules; supports target:/severity:/source:/layer: tokens."""
        text = str(query or "").strip().lower()
        tokens: list[str] = []
        filters = {
            "target": str(target or "").strip().lower(),
            "severity": str(severity or "").strip().lower(),
            "source": str(source or "").strip().lower(),
            "category": str(category or "").strip().lower(),
            "layer": str(layer or "").strip().lower(),
            "enabled": enabled,
        }
        for token in text.split():
            if ":" in token:
                key, value = token.split(":", 1)
                if key in ("target", "severity", "source", "category", "layer") and value:
                    filters[key] = value.lower()
                    continue
                if key == "enabled" and value in ("true", "on", "yes", "1", "false", "off", "no", "0"):
                    filters["enabled"] = value in ("true", "on", "yes", "1")
                    continue
            tokens.append(token)
        try:
            max_rows = max(1, min(int(limit), 1000))
        except (TypeError, ValueError):
            max_rows = 200
        out: list[Rule] = []
        for rule in self.all_rules():
            effective_layer = rule.resolved_layer()
            haystack = " ".join((rule.id, rule.name, rule.pattern, rule.category,
                                 rule.target, rule.severity, rule.source, rule.note,
                                 rule.layer, effective_layer)).lower()
            if any(token not in haystack for token in tokens):
                continue
            if filters["target"] and rule.target.lower() != filters["target"]:
                continue
            if filters["severity"] and rule.severity.lower() != filters["severity"]:
                continue
            if filters["source"] and rule.source.lower() != filters["source"]:
                continue
            if filters["category"] and filters["category"] not in rule.category.lower():
                continue
            if filters["layer"] and effective_layer != filters["layer"]:
                continue
            if filters["enabled"] is not None and bool(rule.enabled) != filters["enabled"]:
                continue
            out.append(rule)
            if len(out) >= max_rows:
                break
        return out

    def audit(self) -> dict[str, Any]:
        """规则体检：统计启用情况并找出停用关键规则、过宽信任、重复/冲突规则。"""
        with self._lock:
            builtin = self.builtin_rules()
            user = [self._with_hits(rule) for rule in self.snapshot[1].rules]
            load_error = self.load_error
        rows = builtin + user
        by_target: dict[str, dict[str, int]] = {}
        by_severity: dict[str, dict[str, int]] = {}
        for rule in rows:
            target_stats = by_target.setdefault(rule.target or "other", {"total": 0, "enabled": 0})
            target_stats["total"] += 1
            target_stats["enabled"] += 1 if rule.enabled else 0
            severity_stats = by_severity.setdefault(rule.severity or "medium", {"total": 0, "enabled": 0})
            severity_stats["total"] += 1
            severity_stats["enabled"] += 1 if rule.enabled else 0
        total = len(rows)
        enabled = sum(1 for rule in rows if rule.enabled)
        disabled = total - enabled
        critical_disabled = [rule for rule in rows
                             if not rule.enabled and str(rule.severity).lower() == "critical"]
        broad_allow = [
            rule for rule in user
            if rule.enabled and rule.target in ("file", "process", "registry")
            and (rule.action == "allow" or rule.resolved_layer() == "trust")
            and pattern_specificity(rule.pattern) < 15000
        ]
        grouped: dict[tuple[str, str], list[Rule]] = {}
        for rule in user:
            grouped.setdefault((rule.target.lower(), rule.pattern.strip().lower()), []).append(rule)
        duplicate_groups = [group for group in grouped.values() if len(group) > 1]
        conflict_groups = [
            group for group in duplicate_groups
            if len({(rule.action, rule.resolved_layer()) for rule in group}) > 1
        ]

        findings: list[dict[str, Any]] = []
        deduct = 0
        if load_error:
            findings.append({
                "level": "risk",
                "title": "自定义规则文件校验失败，当前仅使用内置规则",
                "detail": str(load_error),
                "rule_ids": [],
                "hint": "检查 data/guard/rules.json 的格式与签名，或恢复备份后重载规则。",
            })
            deduct += 12
        if critical_disabled:
            names = "、".join(rule.name for rule in critical_disabled[:4])
            if len(critical_disabled) > 4:
                names += f" 等 {len(critical_disabled)} 条"
            findings.append({
                "level": "risk",
                "title": f"已停用 {len(critical_disabled)} 条严重级别规则",
                "detail": names,
                "rule_ids": [rule.id for rule in critical_disabled[:12]],
                "hint": "到规则列表重新启用关键防护项，避免持久化/破坏行为失去覆盖。",
            })
            deduct += min(36, 12 * len(critical_disabled))
        if broad_allow:
            names = "、".join(f"「{rule.name}」" for rule in broad_allow[:4])
            findings.append({
                "level": "warn",
                "title": f"存在 {len(broad_allow)} 条过宽的信任规则",
                "detail": f"{names} 会放行较大范围的文件/进程/注册表对象，容易被恶意程序利用。",
                "rule_ids": [rule.id for rule in broad_allow[:12]],
                "hint": "把匹配范围收窄到具体文件名或完整路径，并尽量配合内容哈希/来源校验。",
            })
            deduct += min(24, 12 * len(broad_allow))
        if conflict_groups:
            names = "；".join(" / ".join(rule.name for rule in group[:3])
                              for group in conflict_groups[:3])
            findings.append({
                "level": "warn",
                "title": f"发现 {len(conflict_groups)} 组处置不一致的规则",
                "detail": f"同一目标的相同模式被设置了不同处置：{names}。实际只会按具体度/优先级生效一条。",
                "rule_ids": [rule.id for group in conflict_groups for rule in group][:12],
                "hint": "合并或删除重复规则，只保留一个明确的处置动作。",
            })
            deduct += min(16, 8 * len(conflict_groups))
        if duplicate_groups:
            non_conflict = [group for group in duplicate_groups if group not in conflict_groups]
            if non_conflict:
                findings.append({
                    "level": "info",
                    "title": f"发现 {len(non_conflict)} 组重复的自定义规则",
                    "detail": "同一目标与模式的规则重复定义，不影响生效但会增加维护成本。",
                    "rule_ids": [rule.id for group in non_conflict for rule in group][:12],
                    "hint": "可在规则列表删除多余条目保持配置简洁。",
                })
                deduct += min(8, 4 * len(non_conflict))
        if not any(item["level"] in ("risk", "warn") for item in findings):
            findings.insert(0, {
                "level": "ok",
                "title": "规则体检通过",
                "detail": f"共 {total} 条规则，{enabled} 条启用；严重级别关键规则全部启用。",
                "rule_ids": [],
                "hint": "",
            })

        score = max(0, min(100, 100 - deduct))
        if score >= 90:
            grade, grade_label = "excellent", "优秀"
        elif score >= 75:
            grade, grade_label = "good", "良好"
        elif score >= 60:
            grade, grade_label = "attention", "需关注"
        else:
            grade, grade_label = "risk", "风险"
        attention = sum(1 for item in findings if item["level"] in ("risk", "warn"))
        summary = (f"共 {total} 条规则（启用 {enabled} / 停用 {disabled}）"
                   + (f"，{attention} 项需要关注。" if attention else "，防护配置完整。"))
        return {
            "score": score,
            "grade": grade,
            "grade_label": grade_label,
            "summary": summary,
            "findings": findings,
            "stats": {
                "total": total,
                "enabled": enabled,
                "disabled": disabled,
                "builtin": len(builtin),
                "user": len(user),
                "critical_disabled": len(critical_disabled),
                "broad_allow": len(broad_allow),
                "conflicts": len(conflict_groups),
                "by_target": by_target,
                "by_severity": by_severity,
            },
        }

    # ------------------------------------------------------------ 规则包
    def export_pack(self) -> dict[str, Any]:
        """Export user rules as a portable pack. Built-in rules stay in the app."""
        return {
            "schema": "dreamav.rulepack",
            "version": 1,
            "created": time.strftime("%Y-%m-%d %H:%M:%S"),
            "rules": [rule.to_dict() for rule in self.user_rules],
        }

    @staticmethod
    def _compile_pack(pack: object) -> tuple[list[Rule], str, list[str]]:
        if not isinstance(pack, dict):
            return [], "规则包必须是 JSON 对象", []
        if str(pack.get("schema") or "") != "dreamav.rulepack":
            return [], "不是 DreamAV 规则包（schema 不匹配）", []
        if pack.get("version") != 1:
            return [], "不支持的规则包版本", []
        rows = pack.get("rules")
        if not isinstance(rows, list):
            return [], "规则包缺少 rules 列表", []
        if len(rows) > 1000:
            return [], "单个规则包最多 1000 条规则", []
        out: list[Rule] = []
        warnings: list[str] = []
        seen: set[str] = set()
        for index, raw in enumerate(rows, 1):
            if not isinstance(raw, dict):
                return [], f"第 {index} 条规则不是对象", []
            rid = str(raw.get("id") or "").strip()
            name = str(raw.get("name") or "").strip() or f"导入规则 {index}"
            target = str(raw.get("target") or "").strip().lower()
            pattern = str(raw.get("pattern") or "").strip()
            action = str(raw.get("action") or "alert").strip().lower()
            severity = str(raw.get("severity") or "medium").strip().lower()
            if severity not in ("low", "medium", "high", "critical"):
                severity = "medium"
            if not rid or rid in seen:
                return [], f"第 {index} 条规则 ID 为空或重复", []
            if rid.startswith(("file.", "reg.", "cmd.", "cli-reg-")):
                return [], f"第 {index} 条规则使用了保留 ID：{rid}", []
            error = rule_validation_error(target, action, pattern)
            if error:
                return [], f"第 {index} 条规则无效：{error}", []
            layer, layer_warning = normalize_layer(raw.get("layer"))
            if layer_warning:
                warnings.append(f"第 {index} 条规则：{layer_warning}（已按 prompt 导入）")
            seen.add(rid)
            out.append(Rule(
                id=rid, name=name, target=target, pattern=pattern, action=action,
                severity=severity, category=str(raw.get("category") or "导入规则"),
                source="user", enabled=False, note=str(raw.get("note") or ""),
                layer=layer,
            ))
        return out, "", warnings

    def preview_pack(self, pack: object) -> tuple[dict[str, Any], str]:
        rules, error, warnings = self._compile_pack(pack)
        if error:
            return {}, error
        existing = {rule.id for rule in self.user_rules}
        conflicts = [rule.id for rule in rules if rule.id in existing]
        by_target: dict[str, int] = {}
        by_layer: dict[str, int] = {}
        for rule in rules:
            by_target[rule.target] = by_target.get(rule.target, 0) + 1
            layer = rule.resolved_layer()
            by_layer[layer] = by_layer.get(layer, 0) + 1
        return {
            "count": len(rules), "by_target": by_target, "by_layer": by_layer,
            "conflicts": conflicts[:100], "conflict_count": len(conflicts),
            "rules": [rule.to_dict() for rule in rules],
            "warnings": warnings,
            "note": "导入后默认停用，需在规则中心手动启用。",
        }, ""

    def import_pack(self, pack: object, *, apply: bool = False) -> tuple[dict[str, Any], str]:
        preview, error = self.preview_pack(pack)
        if error:
            return {}, error
        if not apply:
            return preview, ""
        rules, error, _warnings = self._compile_pack(pack)
        if error:
            return {}, error
        with self._lock:
            current = self.snapshot[1]
            existing = {rule.id for rule in current.rules}
            added = [rule for rule in rules if rule.id not in existing]
            if not added:
                return {**preview, "added": 0, "skipped": len(rules)}, ""
            candidate = current._replace(rules=tuple(current.rules) + tuple(added))
            ok, save_error = self._save(candidate)
            if not ok:
                return {}, save_error
            return {**preview, "added": len(added),
                    "skipped": len(rules) - len(added)}, ""

    def find_rule(self, rule_id: str) -> Rule | None:
        for rule in self.builtin_rules():
            if rule.id == rule_id:
                return rule
        for rule in self.user_rules:
            if rule.id == rule_id:
                return rule
        return None

    def set_enabled(self, rule_id: str, enabled: bool) -> tuple[bool, str]:
        with self._lock:
            _, current = self.snapshot
            user = next((rule for rule in current.rules if rule.id == rule_id), None)
            if user is not None:
                rules = tuple(replace(rule, enabled=bool(enabled)) if rule is user else rule
                              for rule in current.rules)
                return self._save(current._replace(rules=rules))
            if not any(rule.id == rule_id for rule in self.builtin_rules()):
                return False, "规则不存在"
            disabled = current.disabled - {rule_id} if enabled else current.disabled | {rule_id}
            return self._save(current._replace(disabled=disabled))

    def add_rule(self, name: str, target: str, pattern: str, action: str,
                 severity: str = "medium", note: str = "", layer: str = "") -> tuple[Rule | None, str]:
        target = str(target or "").strip().lower()
        action = str(action or "").strip().lower()
        pattern = str(pattern or "").strip()
        layer = str(layer or "").strip().lower()
        if layer and layer not in VALID_LAYERS:
            return None, f"不支持的 layer「{layer}」，可用：silent / prompt / trust"
        error = rule_validation_error(target, action, pattern)
        if error:
            return None, error
        if target == "registry":
            pattern, _ = _normalize_reg_pattern(pattern)
        severity = str(severity or "medium").lower()
        if severity not in ("info", "low", "medium", "high", "critical"):
            severity = "medium"
        rule = Rule(
            id=f"user-{uuid.uuid4().hex[:8]}", name=str(name or "自定义规则").strip()[:80],
            target=target, pattern=pattern, action=action,
            severity=severity, source="user", enabled=True,
            note=str(note or "")[:200], created=time.time(), layer=layer,
        )
        with self._lock:
            _, current = self.snapshot
            if any((item.target, item.action, item.pattern.lower()) == (target, action, pattern.lower())
                   for item in current.rules):
                return None, "相同类型/匹配/动作的规则已存在"
            ok, error = self._save(current._replace(rules=(*current.rules, rule)))
            return (rule, "") if ok else (None, error)

    def remove_rule(self, rule_id: str) -> tuple[bool, str]:
        with self._lock:
            _, current = self.snapshot
            rules = tuple(rule for rule in current.rules if rule.id != rule_id)
            if len(rules) != len(current.rules):
                return self._save(current._replace(rules=rules))
            if any(item.id == rule_id for item in current.protected):
                return self.remove_protected(rule_id)
            return False, "内置规则不能删除，只能停用"

    # ------------------------------------------------------------ 受保护资源
    def add_protected(self, kind: str, path: str, action: str = "restore") -> tuple[ProtectedResource | None, str]:
        kind = str(kind or "").strip().lower()
        if kind not in ("file", "dir"):
            return None, "类型必须是 file 或 dir"
        action = str(action or "restore").strip().lower()
        if action not in ("restore", "alert", "block_new"):
            return None, "动作必须是 restore / alert / block_new"
        raw = str(path or "").strip()
        if not raw:
            return None, "路径不能为空"
        resolved = expand_path(raw)
        if not os.path.isabs(resolved):
            resolved = os.path.abspath(resolved)
        if not os.path.exists(resolved):
            return None, f"路径不存在: {resolved}"
        if kind == "dir" and not os.path.isdir(resolved):
            return None, "指定的是文件，不是目录"
        if kind == "file" and not os.path.isfile(resolved):
            return None, "指定的是目录，不是文件"
        norm = norm_target_path(resolved)
        resource = ProtectedResource(
            id=f"prot-{uuid.uuid4().hex[:8]}", kind=kind, path=resolved,
            action=action, severity="high", source="user", created=time.time(),
        )
        with self._lock:
            _, current = self.snapshot
            if any(norm_target_path(item.path) == norm for item in current.protected):
                return None, "该路径已在保护列表中"
            ok, error = self._save(current._replace(protected=(*current.protected, resource)))
            return (resource, "") if ok else (None, error)

    def remove_protected(self, resource_id: str) -> tuple[bool, str]:
        with self._lock:
            _, current = self.snapshot
            protected = tuple(item for item in current.protected if item.id != resource_id)
            if len(protected) == len(current.protected):
                return False, "保护项不存在"
            return self._save(current._replace(protected=protected))

    # ------------------------------------------------------------ 运行时目标
    def enabled_reg_targets(self) -> list[RegTarget]:
        out = [target for target in REG_TARGETS if f"reg.{target.id}" not in self.disabled]
        for rule in self.user_rules:
            if not rule.enabled or rule.target != "registry" or rule.action == "allow":
                continue
            key, subtree, value_pattern = _user_reg_target(rule.pattern)
            if not key:
                continue
            out.append(RegTarget(
                id=rule.id, label=rule.name, key=key, kind="protected",
                values=(), subtree=subtree, subkeys=subtree,
                category=rule.category, severity=rule.severity,
                value_pattern=value_pattern,
            ))
        return out

    def enabled_file_targets(self) -> list[FileTarget]:
        out = [target for target in builtin_file_targets(self.project_root, self.data_dir)
               if f"file.{target.id}" not in self.disabled]
        return out

    def protected_resources(self) -> list[ProtectedResource]:
        return list(self.protected)

    def process_rules(self) -> list[Rule]:
        return [rule for rule in self.user_rules if rule.enabled and rule.target == "process"]

    # ------------------------------------------------------------ 匹配
    def _ordered_matches(self, rules: list[Rule]) -> list[Rule]:
        """更具体规则优先；同具体程度时 allow 优先。

        安全语义：宽泛的 ``allow C:\\Users\\*`` 不能覆盖更具体的
        ``quarantine C:\\Users\\me\\Downloads\\bad.exe``。旧版 allow 永远第一，
        会让一个过宽的信任规则静默压掉精确阻断；现在按 specificity 先排序。
        """
        return sorted(rules, key=lambda rule: (
            -pattern_specificity(rule.pattern),
            0 if rule.action == "allow" else 1,
            action_rank(rule.action),
            float(rule.created or 0.0),
        ))

    def _record_hit(self, matches: list[Rule]) -> Rule | None:
        if not matches:
            return None
        rule = self._ordered_matches(matches)[0]
        hits = self._stats.get(rule.id, (rule.hits, rule.last_hit))[0] + 1
        last_hit = time.time()
        self._stats[rule.id] = hits, last_hit
        return replace(rule, hits=hits, last_hit=last_hit)

    def match_file_rule(self, path: str | Path, action: str | None = None) -> Rule | None:
        with self._lock:
            return self._record_hit([
                rule for rule in self.snapshot[1].rules
                if rule.enabled and rule.target == "file" and (action is None or rule.action == action)
                and match_file_pattern(rule.pattern, path)
            ])

    def match_registry_rule(self, key: str, value_name: str | None = None) -> Rule | None:
        with self._lock:
            return self._record_hit([
                rule for rule in self.snapshot[1].rules
                if rule.enabled and rule.target == "registry" and match_registry_pattern(rule.pattern, key, value_name)
            ])

    def match_process_rule(self, path: str | Path) -> Rule | None:
        with self._lock:
            return self._record_hit([
                rule for rule in self.snapshot[1].rules
                if rule.enabled and rule.target == "process" and match_process_pattern(rule.pattern, path)
            ])

    def test_rule(self, target: str, sample: str) -> dict[str, Any]:
        """规则测试：返回命中的规则、最终生效规则与冲突/风险提示。"""
        target = str(target or "").strip().lower()
        sample_text = str(sample or "").strip()
        if target not in VALID_TARGETS:
            return {"matches": [], "effective": None, "warnings": [],
                    "error": f"不支持的规则类型: {target}"}
        if not sample_text:
            return {"matches": [], "effective": None, "warnings": [],
                    "error": "测试样例不能为空"}
        matches: list[dict[str, Any]] = []
        warnings: list[str] = []
        if target == "file":
            if not os.path.isabs(expand_path(sample_text)):
                warnings.append("文件样例不是绝对路径；规则测试按当前目录解析。")
            for rule in self.user_rules:
                if (rule.enabled and rule.target == "file"
                        and match_file_pattern(rule.pattern, sample_text)):
                    matches.append(rule.to_dict())
            for item in self.builtin_rules():
                if item.target == "file" and item.enabled and match_file_pattern(
                        item.pattern, sample_text):
                    matches.append(item.to_dict())
        elif target == "registry":
            key, value = _split_reg_pattern(sample_text)
            if "|" not in sample_text:
                warnings.append("样例没有 |ValueName；只命中键级规则，值级规则不会被测试。")
            if not key:
                return {"matches": [], "effective": None, "warnings": warnings,
                        "error": "注册表样例格式应为 HIVE\\Key 或 HIVE\\Key|Value"}
            key = key.rstrip("\\")
            for rule in self.user_rules:
                if rule.enabled and rule.target == "registry" and match_registry_pattern(
                        rule.pattern, key, value):
                    matches.append(rule.to_dict())
            for item in self.enabled_reg_targets():
                # 用户规则已经在上面的 user_rules 循环里按 value_pattern 测过；
                # 这里只列内置目标，避免值级规则在键级样例上被误报为命中。
                if item.kind == "protected":
                    continue
                if match_registry_pattern(item.key, key, value):
                    matches.append({"id": f"reg.{item.id}", "name": item.label,
                                    "target": "registry", "pattern": item.key,
                                    "action": "restore", "source": "builtin",
                                    "enabled": True, "severity": item.severity})
        else:
            if not os.path.isabs(expand_path(sample_text)) and "\\" in sample_text:
                warnings.append("进程样例不是绝对路径；裸进程名规则仍可命中。")
            for rule in self.user_rules:
                if rule.enabled and rule.target == "process" and match_process_pattern(
                        rule.pattern, sample_text):
                    matches.append(rule.to_dict())

        def _key(item: dict[str, Any]) -> tuple[Any, ...]:
            return (-pattern_specificity(str(item.get("pattern") or "")),
                    0 if item.get("action") == "allow" else 1,
                    action_rank(str(item.get("action") or "")),
                    str(item.get("id") or ""))

        matches.sort(key=_key)
        effective = matches[0] if matches else None
        if effective:
            effective_spec = pattern_specificity(str(effective.get("pattern") or ""))
            if effective.get("action") != "allow":
                broader_allow = [
                    item for item in matches
                    if item.get("action") == "allow"
                    and pattern_specificity(str(item.get("pattern") or "")) < effective_spec
                ]
                if broader_allow:
                    warnings.append(
                        "更具体的规则覆盖了更宽的信任规则："
                        + "、".join(str(item.get("name") or item.get("id"))
                                   for item in broader_allow[:3])
                    )
            else:
                same_allow = [
                    item for item in matches[1:]
                    if item.get("action") != "allow"
                    and pattern_specificity(str(item.get("pattern") or "")) == effective_spec
                ]
                if same_allow:
                    warnings.append(
                        "同一具体程度下信任优先，已覆盖："
                        + "、".join(str(item.get("name") or item.get("id"))
                                   for item in same_allow[:3])
                    )
        if not matches:
            warnings.append("没有规则命中该样例。")
        return {"matches": matches, "effective": effective, "warnings": warnings,
                "sample": sample_text, "target": target}


def _normalize_reg_pattern(pattern: str) -> tuple[str, str]:
    text = str(pattern or "").strip().replace("/", "\\")
    if "|" in text:
        key, value = text.split("|", 1)
    else:
        key, value = text, None
    key = key.rstrip("\\")
    hive, _, sub = key.partition("\\")
    hive = _HIVE_SHORT.get(hive.upper(), hive)
    if hive.upper() not in ("HKLM", "HKCU", "HKCR", "HKU", "HKCC") or not sub:
        return "", "注册表规则格式应为 HIVE\\Key（可加 |ValueName）"
    normalized = f"{hive.upper()}\\{sub}"
    if value is not None:
        value = value.strip()
        if not value:
            return "", "值名不能为空（键级规则请去掉 |）"
        normalized += f"|{value}"
    return normalized, ""


def _user_reg_target(pattern: str) -> tuple[str, bool, str | None]:
    key, value_pattern = _split_reg_pattern(pattern)
    subtree = key.rstrip("\\").endswith("*")
    key = key.rstrip("\\").rstrip("*").rstrip("\\")
    return key, subtree, value_pattern or None
