"""脚本检测链：纯静态、可解释、证据组合的规则引擎。

背景（V8 审计）
----------------
引擎对非 PE 文件只剩下一个用 **PE 字节训练**的 CNN；实测非 PE 场景只有在
CNN ≥0.90 时才采信，且最高只判「可疑」。结果 40 个 ``Trojan.Script.ServiceRestart``
BAT 服务看门狗全部拿到 0.34 分（= suspicious_threshold - 0.01）判 clean，
wave6 的旧式 VBS/JS/HTA 邮件蠕虫也基本漏检。树模型的特征全部来自 PE 结构，
对脚本天然不可用，所以脚本需要一条**独立的证据链**。

设计原则
--------
1. **只升不降、不越界**：本模块返回的分数区间是 ``[0, 0.74]``。恶意阈值是
   0.75，所以脚本链**永远不会**单独判 malicious；接入时用 ``score = max(score, script_score)``
   合并，脚本证据不会把引擎已经判出的可疑/恶意降成安全。
2. **证据组合，不做单关键词判定**：每条规则只给一个较小的权重，最终分由
   多条证据按 ``1 - Π(1-w)`` 组合。唯一能在**单条**证据下达到 suspicious 的
   是结构性证据（Base64 解出 PE、删除系统目录等），它们不是关键词而是数据本身。
3. **支持信号（support）只有在至少一条主信号（primary）成立时才计入**，
   避免 `-nop`、隐藏窗口这类弱特征在普通安装脚本里累积成误报。
4. 全部理由是给人看的：命中哪些规则、为什么可疑，直接进报告，不做黑盒打分。

支持的格式：``.bat .cmd .ps1 .vbs .vbe .js .jse .wsf .hta``。
编码：UTF-8（含 BOM）、UTF-16LE/BE（含/不含 BOM）、CP936/GBK，最后才退回
latin-1；解码后仍不像文本、或本身是 PE/ELF/ZIP 等二进制则 ``applicable=False``，
由引擎原来的分支处理。

成本：典型脚本（<10KB）几十微秒；160 字节的 BAT 在 0.1ms 量级；带超大
Base64 的 374KB JS 也在几毫秒内（Base64 解码有数量/长度上限）。

本模块不依赖任何模型、不联网、不执行脚本。
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable, Sequence

# 与 dreamav/config.py 的 verdict 阈值保持一致。脚本链只负责把 clean 抬到
# suspicious，因此最终分数被硬性截断在恶意阈值之下（留 0.01 余量）。
SUSPICIOUS_THRESHOLD = 0.35
MALICIOUS_THRESHOLD = 0.75
SCORE_CAP = 0.74

SCRIPT_EXTENSIONS: frozenset[str] = frozenset({
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
})

_EXT_KIND = {
    ".bat": "bat",
    ".cmd": "bat",
    ".ps1": "ps1",
    ".vbs": "vbs",
    ".vbe": "vbs",
    ".js": "js",
    ".jse": "js",
    ".wsf": "wsf",
    ".hta": "hta",
}

# 单文件分析文本上限（防止 2MB 级脚本在极端情况下拖慢扫描）。真正的恶意
# 脚本几乎都远小于此；被截断时会在 reasons 里明确说明。
_MAX_TEXT_CHARS = 4 * 1024 * 1024
_MAX_BASE64_BLOBS = 8
_MAX_BASE64_DECODE_BYTES = 256 * 1024

# 只在脚本里出现、不会误伤普通文本的关键词门控（便宜的子串判断，用于在跑
# 昂贵正则前先短路）。全部小写。
_BAT_CMDS = (
    "tasklist", "findstr", "goto ", "sc start", "sc create", "sc stop",
    "schtasks", "reg add", "reg delete", "regdelete", "regwrite", "xcopy",
    "taskkill", "net user", "net localgroup", "vssadmin", "bcdedit", "cipher",
    "diskpart", "wevtutil", "netsh", "timeout", "ping ", "start ", "del ",
    "rd ", "rmdir", "attrib", "certutil", "bitsadmin", "mshta", "msiexec",
    "regsvr32", "rundll32", "powershell", "wscript", "cscript", "curl",
    "wget", "shutdown", "format ",
)
_PS_ONLY = (
    "invoke-", "iex", "downloadstring", "downloadfile", "webclient",
    "start-bitstransfer", "frombase64string", "encodedcommand", "set-mppreference",
    "amsi", "reflection.assembly", "new-localuser", "register-scheduledtask",
    "register-wmievent", "add-mppreference", "add-type", "set-netfirewallprofile",
    "disable-computerrestore", "clear-eventlog", "remove-item", "get-psdrive",
    "invoke-webrequest", "invoke-restmethod", "net.webclient", "httpclient",
)


# ---------------------------------------------------------------------------
# 证据目录
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _SignalDef:
    weight: float
    family: str
    role: str  # primary | support
    reason: str


_SIGNALS: dict[str, _SignalDef] = {
    # ---- 服务看门狗 ----
    "watchdog_loop": _SignalDef(
        0.12, "watchdog", "support",
        "BAT 用 :标签 + goto 构成无限轮询循环，并带 timeout/ping 等待",
    ),
    "watchdog_process_poll": _SignalDef(
        0.20, "watchdog", "primary",
        "BAT 用 tasklist + findstr/errorlevel 轮询进程是否存活（服务看门狗的存活检测）",
    ),
    "watchdog_service_restart": _SignalDef(
        0.22, "watchdog", "primary",
        "BAT 用 sc start / net start 拉起服务，与轮询组合构成服务看门狗",
    ),
    # ---- 计划任务持久化 ----
    "schtasks_create": _SignalDef(
        0.16, "scheduled_task", "primary",
        "创建计划任务（schtasks /create）",
    ),
    "schtasks_system": _SignalDef(
        0.16, "scheduled_task", "primary",
        "计划任务以 SYSTEM / HIGHEST 权限运行",
    ),
    "schtasks_payload": _SignalDef(
        0.22, "scheduled_task", "primary",
        "计划任务动作含隐藏/编码/远程/用户可写目录等可疑执行特征",
    ),
    # ---- PowerShell ----
    "ps_encoded_command": _SignalDef(
        0.26, "powershell", "primary",
        "PowerShell 使用 -EncodedCommand 执行 Base64 编码命令（隐藏真实命令行）",
    ),
    "ps_frombase64": _SignalDef(
        0.10, "powershell", "support",
        "出现 [Convert]::FromBase64String，解码后动态执行的典型前置步骤",
    ),
    "ps_download": _SignalDef(
        0.20, "powershell", "primary",
        "PowerShell 下载原语（DownloadString/WebClient/Invoke-WebRequest）与远程 URL 同时出现",
    ),
    "ps_iex": _SignalDef(
        0.18, "powershell", "primary",
        "出现 IEX / Invoke-Expression 动态执行",
    ),
    "ps_hidden": _SignalDef(
        0.10, "powershell", "support",
        "PowerShell 隐藏窗口/绕过执行策略（-w hidden、-nop、-ep bypass）",
    ),
    "ps_assembly_load": _SignalDef(
        0.22, "powershell", "primary",
        "[Reflection.Assembly]::Load 内存加载程序集（不落盘执行）",
    ),
    "ps_amsi_bypass": _SignalDef(
        0.24, "powershell", "primary",
        "出现高置信 AMSI 绕过特征（amsiInitFailed/AmsiUtils，或篡改 AmsiContext/Session）",
    ),
    "ps_defender_exclusion": _SignalDef(
        0.24, "powershell", "primary",
        "修改 Defender 排除项或关闭实时防护（Set-MpPreference/Add-MpPreference）",
    ),
    "ps_add_type": _SignalDef(
        0.08, "powershell", "support",
        "Add-Type 编译内联 C# 源码（.NET 动态代码执行）",
    ),
    "ps_marshal_shellcode": _SignalDef(
        0.36, "powershell", "primary",
        "PowerShell 通过 Marshal 组合可执行内存分配、字节复制与线程/委托调用加载 shellcode",
    ),
    "ps_inline_csharp_download": _SignalDef(
        0.18, "powershell", "primary",
        "Add-Type 内联 C# 与下载原语/远程 URL 同时出现（编译后直接下载执行）",
    ),
    # ---- VBS/JS 脚本宿主 ----
    "vbs_shell_run": _SignalDef(
        0.22, "execution", "primary",
        "VBS/JS 通过 WScript.Shell/GetObject 的 .Run/.Exec 执行命令",
    ),
    "vbs_ie_auto": _SignalDef(
        0.20, "download", "primary",
        "VBS/JS 通过 InternetExplorer.Application/Shell.Application 自动化下载或执行",
    ),
    "vbs_obf_createobject": _SignalDef(
        0.26, "obfuscation", "primary",
        "VBS 用 CreateObject(Replace(...)) 噪声拆分对象名并执行（隐藏 WScript.Shell）",
    ),
    "shell_remote_pipe": _SignalDef(
        0.36, "download", "primary",
        "Shell 脚本用 wget/curl 下载远程载荷并 chmod/管道执行（Linux dropper）",
    ),
    "shell_masscan_bruteforce": _SignalDef(
        0.42, "recon", "primary",
        "Shell 脚本用 masscan 批量扫描网段并衔接 banner 抓取/brute 暴力破解",
    ),
    # ---- 下载链 ----
    "certutil_download": _SignalDef(
        0.24, "download", "primary",
        "certutil -urlcache/-verifyctl 从远程 URL 下载文件",
    ),
    "bitsadmin_download": _SignalDef(
        0.22, "download", "primary",
        "bitsadmin /transfer 从远程 URL 下载文件",
    ),
    "mshta_remote": _SignalDef(
        0.22, "download", "primary",
        "mshta 执行远程/内嵌的 HTA、VBScript 或 JScript",
    ),
    "regsvr32_remote": _SignalDef(
        0.22, "download", "primary",
        "regsvr32 + scrobj.dll / 远程脚本加载（Squiblydoo 类无文件执行）",
    ),
    "msi_remote": _SignalDef(
        0.20, "download", "primary",
        "msiexec 从远程 URL 安装 MSI",
    ),
    "rundll32_script_host": _SignalDef(
        0.24, "execution", "primary",
        "rundll32 调用 javascript:/vbscript:/mshtml/ShellExec 等脚本宿主执行链",
    ),
    "http_object": _SignalDef(
        0.14, "download", "primary",
        "脚本用 XMLHTTP/WinHttp.WinHttpRequest 主动发起 HTTP 请求",
    ),
    "stream_save": _SignalDef(
        0.18, "download", "primary",
        "ADODB.Stream/二进制流写入文件（下载落地的典型形态）",
    ),
    "download_exec_temp": _SignalDef(
        0.18, "download", "primary",
        "远程 URL + 用户可写目录 + 落地/执行动作同时出现",
    ),
    "execute_user_temp": _SignalDef(
        0.28, "download", "primary",
        "从 %TEMP%/AppData/ProgramData 等用户可写目录启动可执行文件或脚本",
    ),
    "hidden_execution": _SignalDef(
        0.10, "execution", "support",
        "以隐藏窗口方式启动进程（Run ...,0 / -WindowStyle Hidden / start /min）",
    ),
    # ---- 持久化 ----
    "persist_run_key": _SignalDef(
        0.16, "persistence", "primary",
        "写注册表 Run/RunOnce 键实现开机自启",
    ),
    "persist_run_key_suspicious": _SignalDef(
        0.24, "persistence", "primary",
        "Run 键指向临时目录/用户目录/脚本宿主/远程 URL 等可疑目标",
    ),
    "persist_startup_copy": _SignalDef(
        0.18, "persistence", "primary",
        "向启动目录（Start Menu\\\\Programs\\\\Startup / shell:startup）复制文件",
    ),
    "persist_startup_hidden": _SignalDef(
        0.06, "persistence", "support",
        "启动项同时设置隐藏属性或隐藏扩展名",
    ),
    "persist_service_create": _SignalDef(
        0.26, "persistence", "primary",
        "sc create / New-Service 创建指向可疑路径的服务",
    ),
    "persist_wmi_event": _SignalDef(
        0.30, "persistence", "primary",
        "WMI 事件订阅持久化（__EventFilter / CommandLineEventConsumer / ActiveScriptEventConsumer / __FilterToConsumerBinding）",
    ),
    "persist_registry_hijack": _SignalDef(
        0.28, "persistence", "primary",
        "注册表劫持持久化（Winlogon Shell/Userinit、AppInit_DLLs 或 IFEO Debugger 写入）",
    ),
    # ---- 破坏性操作 / 凭据 ----
    "destroy_shadow_copies": _SignalDef(
        0.30, "destructive", "primary",
        "删除卷影副本/备份（vssadmin delete shadows 等），勒索软件典型行为",
    ),
    "destroy_boot_config": _SignalDef(
        0.30, "destructive", "primary",
        "禁用系统恢复/忽略启动失败策略（bcdedit recoveryenabled no / bootstatuspolicy ignoreallfailures）",
    ),
    "destroy_disk_format": _SignalDef(
        0.28, "destructive", "primary",
        "格式化/擦除磁盘（format、diskpart clean、cipher /w）",
    ),
    "destroy_system_folder": _SignalDef(
        0.32, "destructive", "primary",
        "递归删除 Windows 根目录、System32/SysWOW64/drivers 或用户根目录",
    ),
    "destroy_mass_delete": _SignalDef(
        0.18, "destructive", "primary",
        "递归强删系统盘根目录、用户目录根、Program Files/ProgramData 等关键位置",
    ),
    "credential_dump": _SignalDef(
        0.36, "credential", "primary",
        "转储 LSASS 内存或导出 SAM/SYSTEM/SECURITY/NTDS 凭据（comsvcs MiniDump、procdump、reg save、ntdsutil、Mimikatz）",
    ),
    "account_add": _SignalDef(
        0.30, "account", "primary",
        "创建本地账户（net user /add、New-LocalUser）",
    ),
    "account_password_set": _SignalDef(
        0.12, "account", "support",
        "为本地账户设置密码（net user <name> <password>）",
    ),
    "account_privilege_add": _SignalDef(
        0.16, "account", "primary",
        "把账户加入管理员组（net localgroup administrators /add、Add-LocalGroupMember）",
    ),
    # ---- 防御规避 ----
    "defense_av_disable": _SignalDef(
        0.22, "defense_evasion", "primary",
        "停止/杀死安全软件服务或进程（net stop WinDefend、taskkill MSASCui 等）",
    ),
    "defense_av_registry_delete": _SignalDef(
        0.20, "defense_evasion", "primary",
        "删除安全软件的自启动注册表项",
    ),
    "defense_defender_registry": _SignalDef(
        0.24, "defense_evasion", "primary",
        "通过注册表关闭 Windows Defender 防护/云保护或添加排除项（DisableAntiSpyware、Exclusions 等）",
    ),
    "defense_firewall_disable": _SignalDef(
        0.20, "defense_evasion", "primary",
        "关闭系统防火墙（netsh firewall ... off / Set-NetFirewallProfile -Enabled False / EnableFirewall=0）",
    ),
    "defense_policy_sabotage": _SignalDef(
        0.18, "defense_evasion", "primary",
        "修改系统策略禁用任务管理器/注册表工具/显示隐藏文件等",
    ),
    "defense_wevtutil_clear": _SignalDef(
        0.22, "defense_evasion", "primary",
        "清除 Windows 事件日志（wevtutil cl / Clear-EventLog）",
    ),
    "defense_process_kill_critical": _SignalDef(
        0.16, "defense_evasion", "primary",
        "杀死系统关键进程（winlogon/lsass/csrss/smss/wininit 单个即命中；services/svchost 等需批量）",
    ),
    "hidden_files_attr": _SignalDef(
        0.06, "defense_evasion", "support",
        "设置文件/文件夹隐藏属性（attrib +h / Attributes or 2）",
    ),
    # ---- 蠕虫 / 邮件传播 ----
    "email_worm_outlook": _SignalDef(
        0.30, "worm", "primary",
        "通过 Outlook/MAPI 通讯簿群发带附件邮件（邮件蠕虫特征）",
    ),
    "worm_self_replication": _SignalDef(
        0.28, "worm", "primary",
        "读取自身并复制/感染其他文件（自复制蠕虫特征）",
    ),
    "worm_drive_spread": _SignalDef(
        0.20, "worm", "primary",
        "遍历磁盘/文件夹并写入自身或 AutoRun（U 盘/磁盘传播）",
    ),
    "worm_file_infection": _SignalDef(
        0.22, "worm", "primary",
        "改写已有文件内容并批量感染（文件感染型蠕虫）",
    ),
    "worm_mirc_spread": _SignalDef(
        0.20, "worm", "primary",
        "写入 mIRC script.ini 并通过 DCC 传播",
    ),
    "worm_autorun_inf": _SignalDef(
        0.24, "worm", "primary",
        "生成/复制 AutoRun.inf 实现介质自启动",
    ),
    "file_association_hijack": _SignalDef(
        0.24, "worm", "primary",
        "劫持文件关联（txtfile/hlpfile/regfile shell\\\\open\\\\command）指向脚本宿主",
    ),
    "script_writes_script": _SignalDef(
        0.20, "dropper", "primary",
        "BAT 用 echo >> 生成新的 .bat/.vbs/.js/.reg 脚本（释放下一阶段载荷）",
    ),
    # ---- 浏览器恶作剧（.js/.hta）----
    "browser_prank": _SignalDef(
        0.30, "browser", "primary",
        "浏览器恶作剧行为组合（弹窗风暴 + 按键拦截/收藏夹注入）",
    ),
    "browser_popup_storm": _SignalDef(
        0.10, "browser", "support",
        "连续打开大量浏览器窗口（window.open x N）",
    ),
    "browser_key_intercept": _SignalDef(
        0.10, "browser", "support",
        "拦截键盘事件（Alt+F4/Ctrl/Delete）阻止用户关闭页面",
    ),
    "browser_favorite": _SignalDef(
        0.10, "browser", "support",
        "向收藏夹注入链接（window.external.AddFavorite）",
    ),
    # ---- 混淆 ----
    "obf_base64_pe": _SignalDef(
        0.42, "obfuscation", "primary",
        "Base64 数据解码后是可执行文件（MZ/PE 头）",
    ),
    "obf_base64_script": _SignalDef(
        0.26, "obfuscation", "primary",
        "Base64 数据解码后是脚本代码（CreateObject/IEX/DownloadString 等）",
    ),
    "obf_base64_long": _SignalDef(
        0.10, "obfuscation", "support",
        "脚本包含超长 Base64 数据块",
    ),
    "obf_chr_build": _SignalDef(
        0.20, "obfuscation", "primary",
        "大量使用 Chr()/ChrW()/fromCharCode 拼接字符串",
    ),
    "obf_assignment_swarm": _SignalDef(
        0.24, "obfuscation", "primary",
        "数百行随机变量赋值构成字符串拼装外壳（赋值行密度极高）",
    ),
    "obf_string_concat": _SignalDef(
        0.18, "obfuscation", "support",
        "大量使用 &/+ 拼接字符串碎片",
    ),
    "obf_var_random": _SignalDef(
        0.20, "obfuscation", "primary",
        "变量名呈随机单词+大小写+数字后缀的高度随机特征",
    ),
    "obf_dynamic_exec": _SignalDef(
        0.20, "obfuscation", "primary",
        "存在 Eval/Execute/IEX 等动态执行，且参数经过拼接/编码构造",
    ),
    "obf_eval_decode": _SignalDef(
        0.22, "obfuscation", "primary",
        "解码函数（atob/unescape/decodeURIComponent 等）的结果直接交给 eval/Execute 执行",
    ),
    "obf_nested_b64_eval": _SignalDef(
        0.18, "obfuscation", "primary",
        "超大 Base64 数据块与 Eval/Execute 同时出现（多层编码载荷）",
    ),
    "js_obfuscator_io": _SignalDef(
        0.24, "obfuscation", "primary",
        "javascript-obfuscator 特征：_0x 字符串表 + 控制流平坦化/parseInt 轮转",
    ),
    "obf_noise_padding": _SignalDef(
        0.22, "obfuscation", "primary",
        "字符串中插入大量重复噪声分隔符（!@@@@!/____|$|____/~#*@*#~）隐藏真实文本",
    ),
    "obf_hex_blob": _SignalDef(
        0.12, "obfuscation", "support",
        "脚本包含超长十六进制数据块（常见于 shellcode/加密载荷）",
    ),
    "obf_caret_escape": _SignalDef(
        0.08, "obfuscation", "support",
        "BAT 大量使用 ^ 转义拆分命令关键字",
    ),
    "obf_hex_escapes": _SignalDef(
        0.10, "obfuscation", "support",
        "大量使用 \\\\x 十六进制转义字符串",
    ),
    "lolbin_certutil_decode": _SignalDef(
        0.12, "obfuscation", "support",
        "certutil -decode 解码本地文件（可被用于还原载荷）",
    ),
    "uac_bypass_fodhelper": _SignalDef(
        0.22, "defense_evasion", "primary",
        "使用 fodhelper/computerdefaults 等 UAC 绕过路径",
    ),
    "vm_detect": _SignalDef(
        0.10, "anti_analysis", "support",
        "查询虚拟机/沙箱厂商信息",
    ),
    "anti_debug": _SignalDef(
        0.08, "anti_analysis", "support",
        "调试器检测（IsDebuggerPresent / CheckRemoteDebuggerPresent）",
    ),
    "elevation_request": _SignalDef(
        0.05, "execution", "support",
        "请求管理员权限（runas）",
    ),
}

# 公开只读元数据，评估工具与文档直接使用，避免两处维护。
SIGNAL_WEIGHTS: dict[str, float] = {sid: d.weight for sid, d in _SIGNALS.items()}
SIGNAL_FAMILIES: dict[str, str] = {sid: d.family for sid, d in _SIGNALS.items()}
SIGNAL_ROLES: dict[str, str] = {sid: d.role for sid, d in _SIGNALS.items()}


# ---------------------------------------------------------------------------
# 结果结构
# ---------------------------------------------------------------------------

@dataclass
class ScriptResult:
    """脚本静态分析的输出。

    score:       0.0~0.74。>=0.35 即可疑，永远 <0.75（不会单独判恶意）。
    signals:     命中的规则 ID（按权重降序），可直接做统计/白名单。
    reasons:     与 signals 一一对应的中文可读理由。
    kind:        脚本格式（bat/ps1/vbs/js/wsf/hta），或 pe/binary/other。
    applicable:  False 表示不是本模块能处理的脚本（PE、二进制、未知扩展名），
                 接入时应当忽略本结果而不是按 clean 处理。
    evidence:    结构化证据（id/weight/family/role/reason/decoded），供评估与
                 报告使用；与 signals 一一对应。
    """

    score: float
    signals: list[str]
    reasons: list[str]
    kind: str
    applicable: bool
    evidence: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 解码
# ---------------------------------------------------------------------------

def _looks_like_pe(data: bytes) -> bool:
    """MZ + e_lfanew -> PE\0\0。不看扩展名（VanToM-Rat.bat 就是 PE）。"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    try:
        offset = int.from_bytes(data[0x3C:0x40], "little")
    except Exception:
        return False
    if offset <= 0 or offset + 4 > len(data):
        return False
    return data[offset:offset + 4] == b"PE\x00\x00"


def _looks_like_binary_magic(data: bytes) -> str:
    head = data[:16]
    if _looks_like_pe(data):
        return "pe"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"Rar!"):
        return "rar"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return "ole"
    return ""


_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_NON_PRINTABLE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufffd]")
_WHITESPACE = " \t\r\n"


def _printable_ratio(text: str, limit: int = 65536) -> float:
    """用正则统计不可打印字符比例（比逐字符 Python 循环快一个量级）。"""
    sample = text[:limit]
    if not sample:
        return 0.0
    # 先按 UTF-8 可编码性粗筛：无法编码的孤立代理项按坏字符计。
    bad = len(_NON_PRINTABLE_RE.findall(sample))
    return 1.0 - bad / len(sample)


def _text_likeness(text: str) -> bool:
    """解码后的文本是否像脚本源码（而不是把二进制误当文本）。"""
    if not text or not text.strip():
        return False
    sample = text[:65536]
    controls = len(_CONTROL_CHARS_RE.findall(sample))
    if controls / len(sample) > 0.02:
        return False
    if _printable_ratio(sample) < 0.90:
        return False
    return True


def _looks_like_markup(text: str) -> bool:
    """CSS/HTML/SVG 资源不是脚本代码。

    真实误报：`effect` 的 `httpApiSwagger.js` 尾部其实是 Swagger UI 的 CSS，
    里面有大量 `@media`、`font-family:`、`url(data:image/svg...)`，却因为扩展名
    是 .js 被脚本启发式当成 PowerShell/动态执行，打了 0.66。这里按内容拒识，
    而不是按路径/包名加白。
    """
    head = text[:4096].lstrip().lower()
    if head.startswith(("<!doctype", "<html", "<svg", "<?xml", "<style")):
        return True
    sample = text[:200000].lower()
    css = (
        sample.count("@media")
        + sample.count("font-family:")
        + sample.count("border-radius:")
        + sample.count("background-color:")
    )
    js = (
        sample.count("function")
        + sample.count("=>")
        + sample.count("module.exports")
        + sample.count("require(")
        + sample.count("import ")
        + sample.count("export ")
    )
    return css >= 8 and css >= js * 2


def _decode_utf16(data: bytes) -> tuple[str, str] | None:
    head = data[:8192]
    even_nul = head[0::2].count(0)
    odd_nul = head[1::2].count(0)
    pair = len(head) // 2 or 1
    if odd_nul / pair >= 0.20 and odd_nul >= even_nul * 3:
        return data.decode("utf-16-le", errors="replace"), "utf-16-le"
    if even_nul / pair >= 0.20 and even_nul >= odd_nul * 3:
        return data.decode("utf-16-be", errors="replace"), "utf-16-be"
    # 非 ASCII 比例较高时 NUL 分布不明显：两种都试，取更像文本的
    best: tuple[str, str] | None = None
    for encoding in ("utf-16-le", "utf-16-be"):
        try:
            text = data.decode(encoding, errors="replace")
        except Exception:
            continue
        if _text_likeness(text) and (best is None or _printable_ratio(text) > _printable_ratio(best[0])):
            best = (text, encoding)
    return best


def decode_script_bytes(data: bytes) -> tuple[str | None, str]:
    """把脚本字节解码成文本；返回 ``(text, encoding)``，失败为 ``(None, "")``。"""
    if not data:
        return None, ""
    magic = _looks_like_binary_magic(data)
    if magic:
        return None, magic
    if data.startswith(b"\xef\xbb\xbf"):
        text = data.decode("utf-8", errors="replace")
        if _text_likeness(text):
            return text, "utf-8-sig"
        return None, ""
    if data.startswith(b"\xff\xfe"):
        text = data.decode("utf-16-le", errors="replace")
        return (text, "utf-16-le") if _text_likeness(text) else (None, "")
    if data.startswith(b"\xfe\xff"):
        text = data.decode("utf-16-be", errors="replace")
        return (text, "utf-16-be") if _text_likeness(text) else (None, "")
    nul = data[:8192].count(0)
    if nul >= max(4, len(data[:8192]) // 8):
        result = _decode_utf16(data)
        if result is not None and _text_likeness(result[0]):
            return result
        return None, ""
    for encoding in ("utf-8", "cp936"):
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        if _text_likeness(text):
            return text, encoding
    # 最后才退回 latin-1：必须非常像文本才接受，否则视为二进制
    text = data.decode("latin-1", errors="replace")
    if _text_likeness(text):
        return text, "latin-1"
    return None, ""


# ---------------------------------------------------------------------------
# 分析上下文与工具
# ---------------------------------------------------------------------------

_ASSIGN_LINE_RE = re.compile(
    r"^\s*(?:set\s+|setlocal\s+|dim\s+|const\s+|let\s+|var\s+|my\s+)?"
    r"[A-Za-z_][A-Za-z0-9_.]*\s*=\s*",
)
_ASSIGN_NAME_RE = re.compile(
    r"^\s*(?:set\s+|setlocal\s+|dim\s+|const\s+|let\s+|var\s+|my\s+)?"
    r"([A-Za-z_][A-Za-z0-9_]*)"
)
# 这些是正常脚本里极常见的短变量名；计算「随机变量名」占比时排除。
_COMMON_VARS = frozenset({
    "i", "j", "k", "n", "x", "y", "s", "p", "f", "v", "a", "b", "c", "d", "e",
    "file", "files", "folder", "path", "name", "value", "result", "count",
    "index", "item", "items", "args", "params", "temp", "tmp", "dir", "list",
    "text", "line", "lines", "data", "output", "input", "error", "status",
    "shell", "fso", "obj", "object", "key", "reg", "url", "cmd", "run",
})
_CONCAT_LINE_RE = re.compile(r"(?:\s&\s|\s\+\s)[\"']?[A-Za-z_]")
_URL_RE = re.compile(r"(?:https?|ftp)://[^\s\"'<>]+", re.IGNORECASE)


@dataclass
class _Ctx:
    text: str
    low: str
    rule: str  # 把长 Base64 块替换成占位符后的 lower 文本（命令类规则用）
    compact: str
    kind: str
    line_count: int
    b64_blobs: list[str]
    decoded_texts: list[str]
    depth: int = 0

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()

    def has(self, *needles: str) -> bool:
        return all(needle in self.low for needle in needles)

    def any(self, *needles: str) -> bool:
        return any(needle in self.low for needle in needles)


_CONCAT_FRAG_RE = re.compile(
    r"""(?:"([^"\r\n]{1,1024})"|'([^'\r\n]{1,1024})')"""
    r"""[ \t]*(?:\+|&)[ \t]*"""
    r"""(?:"([^"\r\n]{1,1024})"|'([^'\r\n]{1,1024})')"""
)


def _merge_concat_fragments(text: str) -> str:
    """把 ``"Dow" + "nloadString"`` / ``'Amsi' & 'InitFailed'`` 合并成连续文本。

    只合并同一行内由 ``+`` 或 ``&`` 连接的字符串字面量，最多 8 轮（覆盖多段
    拆分）；不改变普通字符串，也不跨行，避免把无关文本拼在一起。关键字规则
    在合并后的副本上匹配，原始文本仍保留给混淆统计/行级统计使用。
    """
    if len(text) < 8 or ("+" not in text and "&" not in text):
        return text
    if '"' not in text and "'" not in text:
        return text
    for _ in range(8):
        merged, count = _CONCAT_FRAG_RE.subn(
            lambda m: '"' + (m.group(1) or m.group(2) or "")
            + (m.group(3) or m.group(4) or "") + '"',
            text,
        )
        if not count:
            break
        text = merged
    return text


def _normalize(low: str, kind: str, *, merge_concat: bool = True) -> str:
    """去掉 BAT 的 ^、PowerShell 反引号和零宽字符，并合并字符串拼接片段。

    关键字规则使用合并后的 compact 副本，原始文本仍用于混淆/行级统计。
    """
    out = low.replace("\u200b", "").replace("\ufeff", "").replace("\u00ad", "")
    if kind in ("bat",):
        out = out.replace("^", "")
    if kind in ("ps1",):
        # PowerShell 反引号后换行是续行符：先并成同一逻辑行，再清掉剩余反引号，
        # 这样行级判断（如 Defender/防火墙注册表篡改）对跨行命令同样有效。
        out = out.replace("`\r\n", " ").replace("`\n", " ")
        out = out.replace("`", "")
    if merge_concat:
        out = _merge_concat_fragments(out)
    return out


def _line_around(text: str, start: int, end: int) -> str:
    """返回匹配所在的一行（用于要求写操作与参数值处在同一逻辑行）。"""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    return text[line_start:line_end]


_LONG_B64_RE = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")
_DIGIT_RE = re.compile(r"\d")


def _mask_long_base64(text: str) -> str:
    """把长 Base64 块替换成 ``<b64>``。

    命令类规则不需要扫描几百 KB 的随机 Base64 文本（既慢又容易因字节巧合
    误命中）；Base64 本身由专门的 ``obf_base64_*`` 规则解码后判断。替换后
    GoldenEye 这类「Base64 套娃」脚本的规则扫描文本从 ~374KB 降到 ~40KB。
    """
    return _LONG_B64_RE.sub(" <b64> ", text)


def _find_base64_blobs(text: str) -> list[str]:
    """在**保留大小写**的原文里找长 Base64 块（Base64 大小写敏感）。"""
    if len(text) < 160:
        return []
    # 长 Base64 至少是单行 160+ 字符；先看最长行，避免每份长脚本都跑一遍
    # 全量正则（词沙拉脚本通常每行只有几十个字符）。
    longest_line = 0
    for line in text.splitlines():
        length = len(line)
        if length > longest_line:
            longest_line = length
            if longest_line >= 160:
                break
    if longest_line < 160:
        return []
    return re.findall(r"[A-Za-z0-9+/]{160,}={0,2}", text)


def _decode_base64(blob: str) -> bytes:
    padding = "=" * (-len(blob) % 4)
    try:
        return base64.b64decode(blob + padding, validate=False)
    except (binascii.Error, ValueError):
        return b""


def _payload_text(blob: str) -> str:
    """尝试把 base64 块解码成可读文本（PS 编码命令是 UTF-16LE，也兼容 UTF-16BE）。"""
    raw = _decode_base64(blob)
    if not raw or len(raw) > _MAX_BASE64_DECODE_BYTES:
        return ""
    if raw.count(0) / len(raw) > 0.10:
        # 恶意载荷可能使用 UTF-16BE；两种顺序都试，按 ASCII 可读字符数选择，
        # 避免把 BE 内容按 LE 解成 CJK 乱码后丢失关键字。
        best = ""
        best_score = -1
        for encoding in ("utf-16-le", "utf-16-be"):
            candidate = raw.decode(encoding, errors="replace")
            if not _text_likeness(candidate):
                continue
            score = sum(
                1 for ch in candidate
                if ch.isascii() and (ch.isprintable() or ch in "\r\n\t")
            )
            if score > best_score:
                best, best_score = candidate, score
        return best
    for encoding in ("utf-8", "cp936", "latin-1"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if _text_likeness(text):
            return text
    return ""


def _has_script_payload_tokens(text: str) -> bool:
    low = text.lower()
    tokens = (
        "createobject", "powershell", "invoke-expression", "iex(", "iex ",
        "wscript", "cscript", "shell.application", "downloadstring", "downloadfile",
        "adodb.stream", "frombase64string", "execute(", "eval(", "regwrite",
        "reg.write",
        "currentversion\\run", "schtasks", "certutil", "bitsadmin",
    )
    return any(token in low for token in tokens)


def _queue_decoded_text(ctx: _Ctx, payload: str) -> None:
    """把解码出的内嵌脚本加入待分析列表（最多 2 段、去重、忽略空串）。"""
    if not payload or len(ctx.decoded_texts) >= 2:
        return
    if payload in ctx.decoded_texts:
        return
    ctx.decoded_texts.append(payload)


def _count(pattern: re.Pattern[str], text: str) -> int:
    return sum(1 for _ in pattern.finditer(text))


def _randomish_var(name: str) -> bool:
    """变量名是否像「随机词 + 随机大小写/数字后缀」的机器生成名。"""
    lowered = name.lower()
    if len(name) < 6 or lowered in _COMMON_VARS:
        return False
    core = name.replace("_", "").replace(".", "")
    if not core.isalpha():  # 数字/特殊字符混入
        return True
    if name != lowered:  # 随机大小写
        return True
    return len(name) >= 10


def _line_stats(ctx: _Ctx) -> dict[str, Any]:
    """计算模糊化统计量；只在大文本且疑似拼装时调用。

    用字符串切分而不是逐行正则：VBS 词沙拉动辄几千行，per-line `re.match`
    是这里最大的性能陷阱。行数上限 3000，足以区分词沙拉和正常脚本。
    """
    text = ctx.text
    lines = [line for line in text.splitlines() if line.strip()]
    n = len(lines)
    if n > 3000:
        lines = lines[:3000]
        n = 3000
    if n < 60:
        return {"lines": n, "assign": 0.0, "concat": 0.0,
                "assigned": 0.0, "random_assigned": 0.0}
    assign = 0
    concat = 0
    assigned_names: list[str] = []
    for line in lines:
        stripped = line.strip()
        if " & " in stripped or " + " in stripped:
            concat += 1
        eq = stripped.find("=")
        if eq <= 0:
            continue
        head = stripped[:eq].strip()
        if not head or head[0] in "\"'(":
            continue
        name = head.split()[-1]
        if not name or not name.replace(".", "_").isidentifier():
            continue
        assigned_names.append(name.rsplit(".", 1)[-1])
        assign += 1
    distinct = set(assigned_names)
    random_assigned = sum(1 for name in distinct if _randomish_var(name))
    return {
        "lines": n,
        "assign": assign / n,
        "concat": concat / n,
        "assigned": len(distinct),
        "random_assigned": random_assigned,
    }


# ---------------------------------------------------------------------------
# 规则实现
# ---------------------------------------------------------------------------

def _signal(sid: str, detail: str = "") -> dict[str, Any]:
    definition = _SIGNALS[sid]
    reason = definition.reason
    if detail:
        reason = f"{reason}（{detail}）"
    return {
        "id": sid,
        "weight": definition.weight,
        "family": definition.family,
        "role": definition.role,
        "reason": reason,
        "decoded": False,
    }


def _collect_obfuscation(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low

    # ---- Base64 ----
    blobs = ctx.b64_blobs
    if blobs:
        total = sum(len(blob) for blob in blobs)
        longest = max(len(blob) for blob in blobs)
        if longest >= 1500 or (len(blobs) >= 2 and total >= 2000):
            hits.append(_signal("obf_base64_long", f"{len(blobs)} 块 / 共 {total} 字符"))
        decoded_pe = False
        decoded_script = False
        for blob in blobs[:_MAX_BASE64_BLOBS]:
            raw = _decode_base64(blob)
            if not raw:
                continue
            if raw[:2] == b"MZ":
                decoded_pe = True
                break
            payload = _payload_text(blob)
            if payload and payload is not ctx.text and _has_script_payload_tokens(payload):
                decoded_script = True
                _queue_decoded_text(ctx, payload)
        if decoded_pe:
            hits.append(_signal("obf_base64_pe", "解码后以 MZ 开头"))
        if decoded_script:
            hits.append(_signal("obf_base64_script"))

    # ---- Chr() / fromCharCode ----
    chr_count = 0
    if "chr" in ctx.rule or "char" in ctx.rule:
        chr_count = _nontrivial_chr_count(ctx.rule)
    if chr_count >= 20:
        hits.append(_signal("obf_chr_build", f"{chr_count} 次非常规字符码拼接"))

    # ---- 赋值/拼接/随机变量统计 ----
    stats = None
    if len(low) >= 2000 and ("=" in low or "dim " in low):
        stats = _line_stats(ctx)
        if stats["lines"] >= 150 and stats["assign"] >= 0.55 and stats["assigned"] >= 80:
            hits.append(_signal(
                "obf_assignment_swarm",
                f"{int(stats['lines'])} 行中 {stats['assign']:.0%} 为赋值行、{int(stats['assigned'])} 个变量",
            ))
        if stats["lines"] >= 150 and stats["concat"] >= 0.10:
            hits.append(_signal("obf_string_concat", f"{stats['concat']:.0%} 的行含字符串拼接"))
        if (stats["lines"] >= 150 and stats["assign"] >= 0.70
                and stats["assigned"] >= 80
                and stats["random_assigned"] / max(stats["assigned"], 1) >= 0.60):
            hits.append(_signal(
                "obf_var_random",
                f"{int(stats['random_assigned'])}/{int(stats['assigned'])} 个赋值变量名呈随机特征",
            ))
    if not any(hit["id"] == "obf_string_concat" for hit in hits) and ("\"" in ctx.rule or "'" in ctx.rule):
        concat_count = len(re.findall(r"[\"'][^\"'\n]{1,80}[\"']\s*(?:\+|&)\s*[\"']", ctx.rule))
        if concat_count >= 20:
            hits.append(_signal("obf_string_concat", f"{concat_count} 处字符串拼接"))
        elif concat_count >= 6 and ctx.kind in ("vbs", "js"):
            hits.append(_signal("obf_string_concat", f"{concat_count} 处字符串拼接"))

    # ---- 动态执行 ----
    dynamic_exec = False
    if any(token in ctx.rule for token in (
        "eval", "execute", "executeglobal", "iex", "invoke-expression", "scriptblock",
    )):
        dynamic_exec = re.search(
            r"\b(?:eval\s*\(|execute\s*\(|executeglobal\s*\(|\biex\b|invoke-expression)|"
            r"\[\s*scriptblock\s*\]\s*::\s*create\s*\(",
            ctx.rule,
        ) is not None
    constructed = bool(blobs) or chr_count >= 8 or any(
        hit["id"] in ("obf_assignment_swarm", "obf_string_concat", "obf_var_random",
                      "obf_noise_padding")
        for hit in hits
    )
    if dynamic_exec and constructed:
        hits.append(_signal("obf_dynamic_exec"))
    if re.search(
        r"\b(?:eval|execute|executeglobal|settimeout|setinterval|(?:new\s+)?function)\s*\(\s*"
        r"(?:window\.)?(?:atob|unescape|decodeuricomponent)\s*\(",
        ctx.rule,
    ):
        hits.append(_signal("obf_eval_decode"))
    if dynamic_exec and blobs and sum(len(blob) for blob in blobs) >= 10000:
        hits.append(_signal("obf_nested_b64_eval", f"共 {sum(len(blob) for blob in blobs)} 字符 Base64"))
    # javascript-obfuscator / obfuscator.io：大量 _0x 标识符 + 字符串表轮转。
    if len(re.findall(r"_0x[0-9a-fA-F]{4,}", ctx.text)) >= 20 and (
        "while(!![])" in ctx.rule or "while (!![])" in ctx.rule or "parseint(" in ctx.rule
    ):
        hits.append(_signal("js_obfuscator_io"))
    # 噪声填充混淆：!@@@@! / ____|$|____ / ~#*@*#~ 这类重复分隔符把字符串
    # 真实内容拆散；VBS 的 CreateObject(Replace(...)) 是同一手法的对象名版本。
    noise_markers = ("!@@@@!", "____|$|____", "~#*@*#~")
    if any(ctx.text.count(marker) >= 20 for marker in noise_markers):
        hits.append(_signal("obf_noise_padding"))
        # 噪声填充 + eval：拆散后的字符串最终仍交给 eval 执行。
        if "eval(" in ctx.low and not any(hit["id"] == "obf_dynamic_exec" for hit in hits):
            hits.append(_signal("obf_dynamic_exec"))
    if re.search(r"createobject\s*\(\s*replace\s*\(", ctx.rule) and ".run" in ctx.rule:
        hits.append(_signal("vbs_obf_createobject"))
    if len(re.findall(r"[0-9a-fA-F]{2000,}", ctx.text)) >= 1:
        hits.append(_signal("obf_hex_blob"))

    # ---- BAT 转义 / hex ----
    if ctx.kind == "bat" and "^" in low:
        caret = len(re.findall(r"\^[a-z]", low))
        if caret >= 8:
            hits.append(_signal("obf_caret_escape", f"{caret} 处 ^ 转义"))
    if "\\x" in low:
        hex_count = len(re.findall(r"\\x[0-9a-f]{2}", low))
        if hex_count >= 16:
            hits.append(_signal("obf_hex_escapes", f"{hex_count} 处 \\x 转义"))
    return hits


def _collect_watchdog(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if "goto" not in low or ":" not in low:
        return hits
    labels = re.findall(r"(?m)^\s*:([A-Za-z0-9_.-]{2,})", low)
    if labels and "goto" in low:
        jump_targets = set(re.findall(r"\bgoto\s+([A-Za-z0-9_.-]+)", low))
        if jump_targets & set(labels):
            wait = re.search(r"\b(?:timeout\s+/t\s+\d+|ping\s+(?:-n\s+\d+\s+)?(?:localhost|127\.0\.0\.1)|choice\s+/t)\b", low)
            if wait:
                hits.append(_signal("watchdog_loop"))
    if ("tasklist" in low and ("findstr" in low or "find " in low)
            and re.search(r"(?:pid\s+eq|errorlevel|/fi\s+)", low)):
        hits.append(_signal("watchdog_process_poll"))
    watchdog_context = any(
        hit["id"] in ("watchdog_loop", "watchdog_process_poll") for hit in hits
    )
    if watchdog_context and ("sc start" in low or "sc create" in low or "sc config" in low
                             or "sc.exe" in low or "net start" in low):
        if re.search(r"\bsc(?:\.exe)?\s+(?:start|create|config)\b", low) or re.search(r"\bnet\s+start\b", low):
            hits.append(_signal("watchdog_service_restart"))
    return hits


def _scheduled_payload_suspicious(window: str) -> bool:
    """计划任务动作窗口里是否具备可疑执行目标与隐藏/编码/落地/远程特征。"""
    if re.search(
        r"(?:%temp%|%tmp%|%appdata%|%localappdata%|users\\+public|\\+appdata\\+|/tmp/|"
        r"\$env:(?:temp|tmp|appdata|localappdata|programdata))"
        r"[^\s\"']*\.(?:exe|dll|scr|ps1|vbs|js|hta|bat|cmd)\b",
        window,
    ):
        return True
    if re.search(r"\.hta\b", window):
        return True
    target = re.search(
        r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|mshta(?:\.exe)?|wscript(?:\.exe)?|"
        r"cscript(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|regsvr32(?:\.exe)?|"
        r"rundll32(?:\.exe)?)\b",
        window,
    )
    if not target:
        return False
    risk = re.search(
        r"(?:^|\s)-w(?:indowstyle)?\s+(?:hidden|h)\b|"
        r"-nop(?:rofile)?\b|-executionpolicy\s+bypass\b|-ep\s+bypass\b|"
        r"\biex\b|invoke-expression|downloadstring|downloadfile|frombase64",
        window,
    )
    if risk or _PS_ENCODED_SWITCH_RE.search(window):
        return True
    if re.search(r"\b(?:mshta|regsvr32|certutil|bitsadmin)\b", window) and "http" in window:
        return True
    return False


def _collect_scheduled_tasks(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if "schtasks" in low:
        if re.search(r"/create\b", low):
            hits.append(_signal("schtasks_create"))
        if re.search(
            r"/ru\s+[\"']?(?:system|nt\s+authority\\+system)\b|/rl\s+[\"']?highest\b|"
            r"-user\s+[\"']?(?:system|nt\s+authority\\+system)\b|-runlevel\s+highest",
            low,
        ):
            hits.append(_signal("schtasks_system"))
        for match in re.finditer(r"/tr\s+", low):
            tail = low[match.end(): match.end() + 360].split("\n", 1)[0]
            tail = re.split(r"\s/(?:ru|rl|sc|mo|tn|tr|st|ri|du|z|f|it|ec)\b", tail, maxsplit=1)[0]
            if _scheduled_payload_suspicious(tail):
                hits.append(_signal("schtasks_payload"))
                break
    if "register-scheduledtask" in low:
        if re.search(r"register-scheduledtask\b", low):
            hits.append(_signal("schtasks_create"))
        if re.search(r"-(?:user|runlevel)\s+[\"']?(?:system|nt\s+authority\\+system|highest)", low):
            hits.append(_signal("schtasks_system"))
    if "new-scheduledtaskaction" in low or "register-scheduledtask" in low:
        for match in re.finditer(r"(?:new-scheduledtaskaction|register-scheduledtask)\b", low):
            tail = low[match.start(): match.start() + 400].split("\n", 1)[0]
            if _scheduled_payload_suspicious(tail):
                hits.append(_signal("schtasks_payload"))
                break
    return hits


_PS_ENCODED_SWITCH = (
    r"(?:-encodedcommand|-encodedcomman|-encodedcomma|-encodedcomm|-encodedcom|-encodedco|"
    r"-encodedc|-encoded|-encode|-encod|-enco|-enc|-en|-ec|-e)"
)
_PS_ENCODED_SWITCH_RE = re.compile(rf"(?:^|\s){_PS_ENCODED_SWITCH}\b", re.IGNORECASE)
_PS_ENCODED_CMD_RE = re.compile(
    rf"(?:^|\s){_PS_ENCODED_SWITCH}\b[\s:]+[\"']?([A-Za-z0-9+/=]{{40,}})",
    re.IGNORECASE,
)
_PS_ENCODED_VAR_RE = re.compile(
    rf"(?:^|\s){_PS_ENCODED_SWITCH}\b[\s:]+[\"']?\$([A-Za-z_][A-Za-z0-9_]{{0,40}})",
    re.IGNORECASE,
)
_PS_DOWNLOAD_ALIAS_RE = re.compile(r"(?:^|[\s;|&(])(?:iwr|irm)(?:[\s;|&)(]|$)")
_PS_DOWNLOAD_SHELL_ALIAS_RE = re.compile(r"(?:^|[\s;|&(])(?:curl|wget)(?:[\s;|&)]|$)")
_B64_VAR_REF_RE = re.compile(r"""^\s*\(?\s*["']?\$?([a-z_][a-z0-9_]{1,40})\b""", re.IGNORECASE)


def _base64_variable_reference(window: str) -> str | None:
    match = _B64_VAR_REF_RE.match(window)
    return match.group(1) if match else None


def _variable_base64_assignments(text: str, var_name: str) -> list[str]:
    """查找 `$var = "..."` / `var = "..."` 的 Base64 字面量赋值（最多 2 处）。"""
    pattern = re.compile(
        rf"(?:^|[\s;])(?:set\s+|dim\s+)?\$?{re.escape(var_name)}\s*=\s*[\"']?"
        rf"([A-Za-z0-9+/=]{{40,}})",
        re.IGNORECASE,
    )
    return [match.group(1) for match in list(pattern.finditer(text))[:2]]


def _mppreference_disables(window: str) -> bool:
    """Set/Add-MpPreference 窗口是否真的关闭防护或添加排除项。

    `-DisableRealtimeMonitoring $false` / `0` 是重新开启防护，旧实现只看参数名
    会误报修复脚本；只有非 false/0 的 disable 参数才算关闭。
    """
    if re.search(r"-exclusion(?:path|process|extension|ipaddress)?\b", window):
        return True
    if re.search(
        r"-mapsreporting\s+[\"']?(?:disabled|0)\b|"
        r"-submitsamplesconsent\s+[\"']?(?:neversend|2)\b|"
        r"-puaprotection\s+[\"']?(?:disabled|0)\b",
        window,
    ):
        return True
    for match in re.finditer(
        r"-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|"
        r"blockatfirstseen|archivescanning|emailscanning|removabledrivescanning|scanningnetworkfiles)\b",
        window,
    ):
        tail = window[match.end():match.end() + 24]
        if not re.match(r"[\s:=]*[\"']?\$?(?:false|0)\b", tail):
            return True
    return False


def _collect_powershell(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    download_primitives = (
        "downloadstring", "downloadfile", "downloaddata", "invoke-webrequest",
        "invoke-restmethod", "start-bitstransfer", "net.webclient", "httpclient",
    )
    url = _URL_RE.search(ctx.low) if "http" in ctx.low else None
    has_download = any(token in low for token in download_primitives) or bool(
        _PS_DOWNLOAD_ALIAS_RE.search(low)
    ) or (ctx.kind == "ps1" and bool(_PS_DOWNLOAD_SHELL_ALIAS_RE.search(low)))
    if has_download and url:
        hits.append(_signal("ps_download", url.group(0)[:60]))
    if ("iex" in low or "invoke-expression" in low) and re.search(
        r"\b(?:iex|invoke-expression)\b", low
    ):
        hits.append(_signal("ps_iex"))
    if ("-w" in low or "-nop" in low or "-ep" in low or "executionpolicy" in low
            or "-noninteractive" in low or "-noni" in low) and re.search(
        r"(?:\s-w(?:indowstyle)?\s+(?:hidden|h)\b|-nop\b|-noprofile\b|-executionpolicy\s+bypass\b|-ep\s+bypass\b|-noninteractive\b)", low
    ):
        hits.append(_signal("ps_hidden"))
    merged_text = (
        _merge_concat_fragments(ctx.text)
        if ("frombase64string" in low or "-e" in low)
        else ""
    )
    if "frombase64string" in low:
        hits.append(_signal("ps_frombase64"))
        for decoded in _base64_arguments(merged_text, "frombase64string"):
            _queue_decoded_text(ctx, decoded)
    if "reflection.assembly" in low and re.search(r"\[reflection\.assembly\]::(?:load|loadfrom|loadwithpartialname)", low):
        hits.append(_signal("ps_assembly_load"))
    if "amsi" in low:
        if "amsiinitfailed" in low or "amsiutils" in low:
            hits.append(_signal("ps_amsi_bypass"))
        elif re.search(
            r"amsi(?:context|session|scanbuffer|opensession|initialize|uninitialize|notify|\.dll)",
            low,
        ) and re.search(
            r"\b(?:getfield|setvalue|bindingflags|nonpublic|virtualprotect|writeprocessmemory|"
            r"getprocaddress|loadlibrary|dllimport|memorystream|reflection\.emit|marshal)\b",
            low,
        ):
            hits.append(_signal("ps_amsi_bypass"))
    if not any(hit["id"] == "ps_amsi_bypass" for hit in hits):
        # 反射式 AMSI 绕过常故意不出现 "amsi" 字面量：用 [Ref].Assembly.GetTypes()
        # + NonPublic/GetFields + Context/iUtils 组合识别。
        if re.search(
            r"\[\s*ref(?:lection\.assembly)?\s*\]\s*[\.:]{1,2}\s*(?:assembly\s*\.\s*)?gettypes\s*\(",
            low,
        ) and re.search(r"\bgetfields\b", low) and re.search(r"\bnonpublic\b|\bbindingflags\b", low) and re.search(
            r"\bcontext\b|\biutils\b", low
        ):
            hits.append(_signal("ps_amsi_bypass"))
    if "mppreference" in low:
        for match in re.finditer(r"(?:set|add)-mppreference\b", low):
            window = low[match.start(): match.start() + 400]
            if _mppreference_disables(window):
                hits.append(_signal("ps_defender_exclusion"))
                break
    if "add-type" in low:
        hits.append(_signal("ps_add_type"))
        if url and has_download:
            hits.append(_signal("ps_inline_csharp_download", url.group(0)[:60]))
    if "marshal" in low:
        has_memory = re.search(r"virtualalloc|allochglobal|writeprocessmemory|ntallocatevirtualmemory", low)
        has_copy = re.search(r"marshal[^\r\n]{0,24}\bcopy\b", low)
        has_exec = re.search(r"createthread|createremotethread|getdelegateforfunctionpointer|callwindowproc|queueuserapc|ntcreatethread", low)
        has_pointer = re.search(r"ptrtostring(?:bstr|ansi|auto)?|securestringtobstr", low)
        # 必须存在线程/委托等执行原语，单纯的 Marshal 内存互操作与 SecureString 转换不判。
        if has_exec and (has_memory or has_copy or has_pointer):
            hits.append(_signal("ps_marshal_shellcode"))
    # -EncodedCommand：接受 PowerShell 实际支持的全部前缀简写（-e/-en/-ec/-enc/
    # -encoded...）；合并拼接片段后逐条解码（最多 4 条、排队 2 段），避免第一条
    # 是良性编码命令时漏掉后面的恶意命令。Base64 大小写敏感，必须在保留大小写
    # 的合并原文上匹配；先用小写文本做门控。
    if "-e" in low:
        seen = 0
        for match in _PS_ENCODED_CMD_RE.finditer(merged_text):
            if seen == 0:
                hits.append(_signal("ps_encoded_command", f"{len(match.group(1))} 字符"))
            _queue_decoded_text(ctx, _payload_text(match.group(1)))
            seen += 1
            if seen >= 4:
                break
        if seen < 4:
            for match in _PS_ENCODED_VAR_RE.finditer(merged_text):
                var_name = match.group(1)
                for blob in _variable_base64_assignments(merged_text, var_name):
                    if seen == 0:
                        hits.append(_signal("ps_encoded_command", f"变量 ${var_name}"))
                    _queue_decoded_text(ctx, _payload_text(blob))
                    seen += 1
                    if seen >= 4:
                        break
                if seen >= 4:
                    break
    return hits


def _base64_arguments(text: str, anchor: str) -> list[str]:
    """在 anchor（如 frombase64string）之后的窗口里提取 Base64 并解码成文本。

    先合并同一行 ``"..." + "..."`` / ``'...' & '...'`` 字符串片段，避免把
    Base64 参数拆成多段后绕过解码检测；最多检查 4 处 anchor、收集 2 段载荷。
    实参是变量时还要回溯 `$var = "..."` 赋值，覆盖 `$b=...; FromBase64String($b)`。
    """
    payloads: list[str] = []
    for index, match in enumerate(re.finditer(re.escape(anchor), text, re.IGNORECASE)):
        if index >= 4 or len(payloads) >= 2:
            break
        window = text[match.end():match.end() + 4096]
        found = re.search(r"[A-Za-z0-9+/]{40,}={0,2}", window)
        blobs: list[str]
        if found:
            blobs = [found.group(0)]
        else:
            var_name = _base64_variable_reference(window)
            if not var_name:
                continue
            blobs = _variable_base64_assignments(text, var_name)
        for blob in blobs:
            if len(payloads) >= 2:
                break
            payload = _payload_text(blob)
            if payload and payload not in payloads:
                payloads.append(payload)
    return payloads


_CHR_CALL_RE = re.compile(r"\bchrw?\s*\(\s*([^)\r\n]{1,60})\)", re.IGNORECASE)
_FROMCHAR_RE = re.compile(r"string\.fromcharcode\s*\(\s*([^)\r\n]{1,80})\)", re.IGNORECASE)
_PS_CHAR_CAST_RE = re.compile(
    r"\[\s*char\s*\]\s*(0x[0-9a-f]{1,4}|\d{1,5})\b", re.IGNORECASE
)
_TRIVIAL_CHR_ARGS = frozenset({"9", "10", "13", "32", "34", "39"})


def _is_trivial_char_code(arg: str) -> bool:
    try:
        code = int(arg, 16) if arg.lower().startswith("0x") else int(arg, 10)
    except ValueError:
        return False
    return code in (9, 10, 13, 32, 34, 39)


def _nontrivial_chr_count(text: str) -> int:
    """统计"非常规字符码"：排除 Chr(10)/Chr(13)/Chr(34)/Chr(39) 这类引号/换行。

    合法脚本（如微软 ADPlus.vbs）大量用 Chr(34)/Chr(10) 拼日志；真正靠
    Chr()/ChrW()/[char] 还原字符串的恶意脚本则遍布各种码点。仅统计非常规码，
    避免误报。
    """
    count = 0
    for match in _CHR_CALL_RE.finditer(text):
        arg = match.group(1).strip().lower()
        if not arg:
            continue
        if arg.isdigit() and arg in _TRIVIAL_CHR_ARGS:
            continue
        if arg in ("vbcr", "vblf", "vbcrlf", "vbnewline", "vbtab", "vbquote", "vbnullchar"):
            continue
        count += 1
    for match in _FROMCHAR_RE.finditer(text):
        args = [part.strip() for part in match.group(1).split(",") if part.strip()]
        if any(part.isdigit() and part in _TRIVIAL_CHR_ARGS for part in args) and len(args) <= 2:
            continue
        count += 1
    for match in _PS_CHAR_CAST_RE.finditer(text):
        if not _is_trivial_char_code(match.group(1)):
            count += 1
    return count


def _collect_downloaders(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    url = _URL_RE.search(low) if "http" in low else None
    url_text = url.group(0) if url else ""
    if "certutil" in low:
        if re.search(r"-urlcache\b|-verifyctl\b", low) and url_text:
            hits.append(_signal("certutil_download", url_text[:60]))
        elif re.search(r"-decode\b|-decodehex\b", low):
            hits.append(_signal("lolbin_certutil_decode"))
    if "bitsadmin" in low and re.search(r"/transfer\b", low) and url_text:
        hits.append(_signal("bitsadmin_download", url_text[:60]))
    if "mshta" in low and (url_text or re.search(r"\.hta\b|vbscript:|javascript:", low)):
        hits.append(_signal("mshta_remote"))
    if "regsvr32" in low and (re.search(r"/i:https?://", low) or "scrobj.dll" in low):
        hits.append(_signal("regsvr32_remote"))
    if "msiexec" in low and url_text and re.search(r"/i\s+[\"']?https?://", low):
        hits.append(_signal("msi_remote", url_text[:60]))
    if "rundll32" in low and re.search(
        r"\brundll32(?:\.exe)?\b[^\n]{0,160}(?:javascript\s*:|vbscript\s*:|mshtml|runhtmlapplication|shellexec_rundll|shell32\.dll,\s*shellexec)",
        low,
    ):
        hits.append(_signal("rundll32_script_host"))

    http_object = re.search(
        r"(?:msxml2?\.xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest)", low
    )
    if http_object and re.search(r"\.(?:open|send)\b\s*(?:\(|[\"'])", low):
        hits.append(_signal("http_object"))

    if "adodb.stream" in low and ("savetofile" in low or "write" in low):
        if re.search(r"savetofile|\bwrite\b", low) and re.search(
            r"%temp%|%tmp%|%appdata%|%localappdata%|%programdata%|users\\public|"
            r"appdata\\local|programdata|\\temp\\|/tmp/|\.exe\b|\.dll\b|\.scr\b|"
            r"\.vbs\b|\.js\b|\.bat\b",
            low,
        ):
            hits.append(_signal("stream_save"))

    # 「用户可写目录」必须是命令附近的真实路径，而不是文件任意位置出现过
    # `%TEMP%`/`.exe`（合法帮助脚本的注释里有大量示例路径，跨全文配对会误报）。
    user_writable_pattern = (
        r"%temp%|%tmp%|%appdata%|%localappdata%|%programdata%|users\\public|"
        r"appdata\\local|\\programdata\\|gettemp(?:path|folder)|"
        r"getspecialfolder\s*\(\s*2\s*\)|\$env:(?:temp|tmp|appdata|localappdata|programdata)"
    )
    user_writable = re.search(user_writable_pattern, low)
    if url_text and user_writable:
        for match in _URL_RE.finditer(low):
            window = low[max(0, match.start() - 160):match.end() + 240]
            if re.search(user_writable_pattern, window) and re.search(
                r"\.open\s*\(|\.send\s*\(|savetofile|\bwrite\b|certutil|bitsadmin|curl|wget|invoke-webrequest|download",
                window,
            ):
                hits.append(_signal("download_exec_temp"))
                break

    exec_re = re.compile(
        r"(?:shell\.run|start-process|\.run\s*\(|cmd(?:\.exe)?\s*/c\s+start|start\s+/min|%comspec%)"
    )
    interpreter_names = {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
        "conhost.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe",
    }
    if user_writable:
        for match in exec_re.finditer(low):
            window = low[max(0, match.start() - 300):match.start() + 360]
            if not re.search(user_writable_pattern, window):
                continue
            targets = [
                token for token in re.findall(r"[\w.\-]+\.(?:exe|vbs|js|bat|hta|ps1|vbe|jse|wsf|cmd|scr)\b", window)
                if token not in interpreter_names
            ]
            if targets:
                hits.append(_signal("execute_user_temp", targets[0]))
                break

    if (".run" in low or "start-process" in low or "start /min" in low
            or "start /b" in low) and (", 0" in low or ",0" in low
            or "-windowstyle" in low or "/min" in low or "/b" in low) and re.search(
        r"(?:\.run\s|shell\.run|start-process|wscript\.shell.*?run|start\s+/min|start\s+/b)",
        low,
    ) and re.search(r",\s*0\s*(?:,|\)|$)|-windowstyle\s+hidden|/min\b|/b\b", low):
        hits.append(_signal("hidden_execution"))
    return hits


_WINLOGON_PATH_RE = re.compile(r"currentversion[\\/]+winlogon\b")
_WINLOGON_VALUE_RE = re.compile(
    r"/v\s+[\"']?(?:shell|userinit|taskman|notify)\b|"
    r"-name\s+[\"']?(?:shell|userinit|taskman|notify)\b|"
    r"[\"'](?:shell|userinit|taskman|notify)[\"']\s*[,=]|"
    r"\b(?:shell|userinit|taskman)\s*="
)
_APPINIT_RE = re.compile(r"\bappinit_dlls\b")
_IFEO_PATH_RE = re.compile(r"image file execution options\b")
_IFEO_DEBUGGER_RE = re.compile(
    r"/v\s+[\"']?debugger\b|-name\s+[\"']?debugger\b|"
    r"[\"']debugger[\"']\s*[,=]|\bdebugger\s*="
)
_REG_WRITE_RE = re.compile(r"\breg(?:\.exe)?\s+(?:add|delete)\b|reg\.?write\b|(?:set|new)-itemproperty\b")


def _registry_hijack(low: str) -> bool:
    """Winlogon Shell/Userinit、AppInit_DLLs、IFEO Debugger 写入劫持。

    要求「完整注册表路径/值名 + 写操作」在邻近窗口内同时成立；只读查询或
    仅提到 Winlogon/IFEO 不命中，避免巡检脚本误报。
    """
    if not _REG_WRITE_RE.search(low):
        return False
    for match in _WINLOGON_PATH_RE.finditer(low):
        window = low[max(0, match.start() - 260): match.end() + 260]
        if _REG_WRITE_RE.search(window) and _WINLOGON_VALUE_RE.search(window):
            return True
    for match in _APPINIT_RE.finditer(low):
        window = low[max(0, match.start() - 260): match.end() + 260]
        if _REG_WRITE_RE.search(window):
            return True
    for match in _IFEO_PATH_RE.finditer(low):
        window = low[max(0, match.start() - 300): match.end() + 300]
        if _REG_WRITE_RE.search(window) and _IFEO_DEBUGGER_RE.search(window):
            return True
    return False


def _wmi_event_persistence(low: str) -> bool:
    if "register-wmievent" in low:
        return True
    has_class = any(
        token in low
        for token in (
            "__eventfilter", "commandlineeventconsumer",
            "activescripteventconsumer", "__filtertoconsumerbinding",
        )
    )
    return has_class and bool(_WMI_PERSIST_ACTION_RE.search(low))


def _collect_persistence(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    run_key = None
    if "currentversion" in low:
        run_key = re.search(r"currentversion\\+(?:run|runonce)\b", low)
    writes_registry = bool(
        re.search(
            r"\breg(?:\.exe)?\s+(?:add|delete)\b|reg\.?write\b|(?:set|new)-itemproperty",
            low,
        )
    )
    if run_key and writes_registry:
        hits.append(_signal("persist_run_key"))
        # Run 键的值经常先赋给变量、再写注册表；同时看键前后 320 字符窗口，
        # 不再只看键之后的片段而漏掉变量赋值在前的写法。
        tail = low[max(0, run_key.start() - 320): run_key.end() + 320]
        tail_suspicious = re.search(
            r"%temp%|%tmp%|%appdata%|%localappdata%|users\\public|programdata|"
            r"https?://|wscript|cscript|mshta|powershell|\.vbs\b|\.js\b|\.hta\b|\.bat\b",
            tail,
        )
        # Run 键的值经常是变量（vbsPath/exePath），字面量在函数外几百字符处。
        # 退一步：全文出现用户可写目录 + 脚本扩展名 + 复制/写文件动作，也算
        # 指向脚本的自启动（真实恶意样本的常见写法）。
        full_text_script_target = (
            re.search(
                r"%temp%|%tmp%|%appdata%|%localappdata%|users\\public|programdata|"
                r"getspecialfolders?\s*\(\s*(?:1|2)\s*\)|getspecialfolder",
                low,
            )
            and re.search(r"\.vbs\b|\.js\b|\.hta\b|\.bat\b", low)
            and re.search(r"copyfile|\.copy\s|\.write\b|savetofile|createfile|createfolder", low)
        )
        if tail_suspicious or full_text_script_target:
            hits.append(_signal("persist_run_key_suspicious"))

    startup = None
    if "startup" in low:
        startup = re.search(
            r"start menu\\+programs\\+startup|shell:startup|specialfolders?\s*\(\s*[\"']startup|"
            r"getfolderpath\s*\(\s*[\"']startup",
            low,
        )
    if startup and any(tok in low for tok in (
        "copy", "xcopy", "move", ".lnk", "set-content", "out-file", "add-content",
    )):
        if re.search(
            r"\b(?:copy|xcopy|move|createobject|\.copy\s|copyfile|\.lnk|"
            r"set-content|out-file|add-content)\b",
            low,
        ):
            hits.append(_signal("persist_startup_copy"))
            if re.search(r"attrib\s+\+h\b|attributes\s*=.*\bor\s+2|\+h\b", low):
                hits.append(_signal("persist_startup_hidden"))

    if re.search(r"\bsc(?:\.exe)?\s+create\b|new-service\b", low) and re.search(
        r"binpath|binarypathname", low
    ):
        if re.search(
            r"%temp%|%appdata%|users\\public|programdata|https?://|powershell|wscript|"
            r"cmd\.exe|\.vbs\b|\.js\b|\.bat\b|"
            r"\$env:(?:temp|tmp|appdata|localappdata|programdata|userprofile|public)",
            low,
        ):
            hits.append(_signal("persist_service_create"))

    if _wmi_event_persistence(low):
        hits.append(_signal("persist_wmi_event"))
    if _registry_hijack(low):
        hits.append(_signal("persist_registry_hijack"))
    return hits


_SYSTEM_DELETE_TARGET_RE = re.compile(
    r"(?:"
    r"[a-z]:\\+windows\\+(?:system32|syswow64|drivers)(?=[\\\s\"';&|),]|$)"
    r"|(?:%systemroot%|%windir%|\$env:(?:systemroot|windir))\\+(?:system32|syswow64|drivers)(?=[\\\s\"';&|),]|$)"
    r"|[a-z]:\\+(?:windows|users)(?:\\\*?)?(?=[\s\"';&|),]|$)"
    r"|(?:%systemroot%|%windir%|\$env:(?:systemroot|windir))(?:\\\*?)?(?=[\s\"';&|),]|$)"
    r")"
)
_WIPE_DELETE_TARGET_RE = re.compile(
    r"(?:"
    r"[a-z]:\\+(?:\*(?=[\s\"';&|),]|$)|(?=[\s\"';&|),]|$))"
    r"|[a-z]:\\+(?:program files(?: \(x86\))?|programdata|users)(?:\\\*?)?(?=[\s\"';&|),]|$)"
    r"|(?:%systemdrive%|\$env:systemdrive)(?:\\\*?)?(?=[\s\"';&|),]|$)"
    r"|(?:%userprofile%|%programfiles%|%programdata%|\$env:(?:userprofile|programfiles|programdata)|%home%|\$home)(?:\\\*?)?(?=[\s\"';&|),]|$)"
    r"|" + _SYSTEM_DELETE_TARGET_RE.pattern + r")"
)


def _collect_destructive(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if ("vssadmin" in low or "shadowcopy" in low) and "delete" in low:
        if re.search(
            r"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete|win32_shadowcopy",
            low,
        ):
            hits.append(_signal("destroy_shadow_copies"))
    if "bcdedit" in low:
        if re.search(
            r"\bbcdedit(?:\.exe)?\b[^\n]{0,200}(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)\b",
            low,
        ):
            hits.append(_signal("destroy_boot_config"))
    if ("format " in low or "format.com" in low or "diskpart" in low
            or "cipher" in low or "wbadmin" in low):
        diskpart_clean = bool(
            "diskpart" in low and re.search(
                r"\bselect\s+(?:disk|volume)\b[\s\S]{0,200}\bclean\b|"
                r"\bclean\b[\s\S]{0,160}\bselect\s+(?:disk|volume)\b",
                low,
            )
        )
        if diskpart_clean or re.search(
            r"\bformat(?:\.com)?\s+[a-z]:|cipher(?:\.exe)?\s+/w|"
            r"wbadmin(?:\.exe)?\s+delete\s+(?:catalog|series|systemstate)",
            low,
        ):
            hits.append(_signal("destroy_disk_format"))
    if any(tok in low for tok in ("deletefolder", "remove-item", "rmdir", "rd ", "rd/", "del ", "erase ")):
        system_hit = False
        mass_hit = False
        for match in re.finditer(r"\b(?:deletefolder|remove-item|rmdir|rd|del|erase)\b", low):
            cmd = match.group(0)
            segment = low[match.start(): match.start() + 220]
            segment = re.split(r"[;&|\r\n]", segment, maxsplit=1)[0]
            if cmd in ("del", "erase", "rd", "rmdir"):
                if not re.search(r"/[a-z]*s[a-z]*\b", segment):
                    continue
            elif cmd == "remove-item" and "-recurse" not in segment:
                continue
            if _SYSTEM_DELETE_TARGET_RE.search(segment):
                system_hit = True
            if _WIPE_DELETE_TARGET_RE.search(segment):
                mass_hit = True
            if system_hit and mass_hit:
                break
        if system_hit:
            hits.append(_signal("destroy_system_folder"))
        if mass_hit:
            hits.append(_signal("destroy_mass_delete"))
    if "user" in low:
        if re.search(r"\bnet(?:1)?(?:\.exe)?\s+user\s+[^\s\"']+\s+(?:[^\n]*\s)?/add\b|new-localuser\b", low):
            hits.append(_signal("account_add"))
        if re.search(r"\bnet(?:1)?(?:\.exe)?\s+user\s+[^\s\"']+\s+(?![/\s])[^\s\"']+", low) and not re.search(
            r"\bnet(?:1)?(?:\.exe)?\s+user\s+[^\s\"']+\s+/", low
        ):
            hits.append(_signal("account_password_set"))
    if ("localgroup" in low or "add-localgroupmember" in low):
        if re.search(
            r"\bnet(?:1)?(?:\.exe)?\s+localgroup\s+(?:administrators?|administradores)\s+[^\n]*?/add\b|"
            r"\badd-localgroupmember\b[^\n]{0,160}(?:administrators?|administradores|-sid\s+[\"']?s-1-5-32-544\b)",
            low,
        ):
            hits.append(_signal("account_privilege_add"))
    return hits


_DEFENDER_REG_WRITE_RE = re.compile(
    r"\breg(?:\.exe)?\s+add\b|reg\.?write\b|(?:set|new)-itemproperty\b"
)
_DEFENDER_EXCLUSION_RE = re.compile(r"windows defender\\+exclusions\b")
_DEFENDER_FEATURE_RE = re.compile(
    r"disable(?:antispyware|antivirus|realtimemonitoring|behaviormonitoring|ioavprotection|"
    r"scriptscanning|archivescanning|emailscanning|removabledrivescanning|blockatfirstseen)"
)
_DEFENDER_ZERO_FEATURE_RE = re.compile(
    r"(?:spynetreporting|mapsreporting|tamperprotection)\b"
)
_DEFENDER_CONSENT_RE = re.compile(r"submitsamplesconsent\b")
_ENABLE_FIREWALL_RE = re.compile(r"enablefirewall\b")
_POLICY_WRITE_RE = re.compile(r"reg(?:\.exe)?\s+add|reg\.?write\b|(?:set|new)-itemproperty\b")
_VALUE_ON_RE = re.compile(
    r"(?:/d\s+[\"']?(?:1|0x0*1)\b|-value\s+[\"']?\$?(?:true|1)\b|"
    r"(?:=|,)\s*[\"']?(?:1|true|\$true)\b|dword:0*1\b)"
)
_VALUE_ZERO_RE = re.compile(
    r"(?:/d\s+[\"']?(?:0|0x0+|disabled)\b|-value\s+[\"']?\$?(?:false|0|disabled)\b|"
    r"(?:=|,)\s*[\"']?(?:0|false|\$false|disabled)\b|dword:0+\b)"
)
_VALUE_CONSENT_RE = re.compile(
    r"(?:/d\s+[\"']?2\b|-value\s+[\"']?2\b|(?:=|,)\s*[\"']?2\b|dword:0*2\b)"
)


def _defender_registry_tamper(low: str) -> bool:
    """注册表写入是否在关闭 Defender 防护/云保护/样本提交或添加排除项。

    只认「写操作 + Defender 路径/参数 + 危险值」三重组合：把
    DisableAntiSpyware 写回 0/$false 或只是查询 Exclusions 不会命中。
    """
    if "windows defender" not in low or not _DEFENDER_REG_WRITE_RE.search(low):
        return False
    for match in _DEFENDER_EXCLUSION_RE.finditer(low):
        line = _line_around(low, match.start(), match.end())
        if _DEFENDER_REG_WRITE_RE.search(line):
            return True
    checks = (
        (_DEFENDER_FEATURE_RE, _VALUE_ON_RE),
        (_DEFENDER_ZERO_FEATURE_RE, _VALUE_ZERO_RE),
        (_DEFENDER_CONSENT_RE, _VALUE_CONSENT_RE),
    )
    for feature_re, value_re in checks:
        for match in feature_re.finditer(low):
            line = _line_around(low, match.start(), match.end())
            if _DEFENDER_REG_WRITE_RE.search(line) and value_re.search(line):
                return True
    return False


def _firewall_registry_disable(low: str) -> bool:
    if "enablefirewall" not in low or not _POLICY_WRITE_RE.search(low):
        return False
    for match in _ENABLE_FIREWALL_RE.finditer(low):
        line = _line_around(low, match.start(), match.end())
        if _POLICY_WRITE_RE.search(line) and _VALUE_ZERO_RE.search(line):
            return True
    return False


_CRED_COMSVCS_RE = re.compile(r"\bcomsvcs(?:\.dll)?\b[^\n]{0,80}\bminidump\b")
_CRED_PROCDUMP_RE = re.compile(
    r"\bprocdump(?:64)?(?:\.exe)?\b[^\n]{0,120}\blsass(?:\.exe)?\b"
)
_CRED_REG_SAVE_RE = re.compile(
    r"\breg(?:\.exe)?\s+save\s+(?:hklm\\+)?(?:sam|system|security)\b"
)
_CRED_NTDSUTIL_RE = re.compile(
    r"\bntdsutil(?:\.exe)?\b[\s\S]{0,160}\b(?:ac\s+i\s+ntds|ifm)\b"
)
_CRED_MIMIKATZ_RE = re.compile(r"\b(?:mimikatz|sekurlsa|invoke-mimikatz)\b")
_CRED_ESENTUTL_RE = re.compile(r"\besentutl(?:\.exe)?\b[^\n]{0,160}\bntds\.dit\b")
_STOP_CRITICAL_RE = re.compile(
    r"\bstop-process\b[^\n]{0,100}(?:-name\s+)?[\"']?(winlogon|lsass|csrss|smss|wininit)\b"
)
_WMI_PERSIST_ACTION_RE = re.compile(
    r"\bspawninstance_?|\bput_|set-wmiinstance|set-ciminstance|new-ciminstance|"
    r"register-cimindicationevent|invoke-cimmethod|\bmofcomp(?:\.exe)?\b|"
    r"\bwmic(?:\.exe)?\b[^\n]{0,200}\bcreate\b"
)


def _collect_credentials(ctx: _Ctx) -> list[dict[str, Any]]:
    """LSASS 内存转储、注册表 hive 导出、NTDS 提取与 Mimikatz 关键字。"""
    low = ctx.low
    if not (
        "lsass" in low or "comsvcs" in low or "procdump" in low
        or "mimikatz" in low or "sekurlsa" in low or "ntdsutil" in low
        or "esentutl" in low
        or ("reg" in low and "save" in low)
    ):
        return []
    if (
        _CRED_COMSVCS_RE.search(low)
        or _CRED_PROCDUMP_RE.search(low)
        or _CRED_REG_SAVE_RE.search(low)
        or _CRED_NTDSUTIL_RE.search(low)
        or _CRED_MIMIKATZ_RE.search(low)
        or _CRED_ESENTUTL_RE.search(low)
    ):
        return [_signal("credential_dump")]
    return []


def _collect_defense_evasion(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    av_service_names = (
        r"windefend|windows defender|sense|securityhealthservice|wdnissvc|wuauserv|sharedaccess|mpssvc|"
        r"mcafee|mcshield|avast|avastsvc|avgsvc|avp|kaspersky|ekrn|eset|nod32|symantec|"
        r"ccsvchst|avguard|360rp|360sd|360safe|360tray|zhudongfangyu|qqpcmgr"
    )
    if re.search(
        rf"\b(?:net|sc(?:\.exe)?)\s+(?:stop|delete)\s+[\"']?(?:{av_service_names})\b|"
        rf"\bsc(?:\.exe)?\s+config\s+[\"']?(?:{av_service_names})\b[^\n]{{0,80}}\bstart=\s*disabled\b|"
        rf"\bstop-service\b[^\n]{{0,120}}\b(?:{av_service_names})\b|"
        rf"\bset-service\b[^\n]{{0,120}}\b(?:{av_service_names})\b[^\n]{{0,120}}-startuptype\s+disabled\b|"
        rf"\bset-service\b[^\n]{{0,120}}-startuptype\s+disabled\b[^\n]{{0,120}}\b(?:{av_service_names})\b|"
        rf"\bstop-process\b[^\n]{{0,100}}\b(?:msmpeng|msascui|avp|ekrn|ccsvchst|avguard|360tray|"
        rf"qqpcmgr|zhudongfangyu|avastsvc|avgsvc|mcshield)\b",
        low,
    ):
        hits.append(_signal("defense_av_disable"))
    elif "taskkill" in low and re.search(
        r"\b(?:msmpeng|msascui|avp|ekrn|ccsvchst|avguard|360tray|qqpcmgr|zhudongfangyu|"
        r"avastsvc|avgsvc|mcshield)\.exe\b",
        low,
    ):
        hits.append(_signal("defense_av_disable"))

    if ("reg delete" in low or "regdelete" in low) and "currentversion" in low:
        if re.search(r"reg(?:\.exe)?\s+delete\b|regdelete\b", low) and re.search(
            r"currentversion\\+run(?:once)?\b", low
        ) and re.search(
            r"avp|norton|navw|kaspersky|mcafee|panda|trend|nod32|eset|symantec|zonealarm|truevector|security",
            low,
        ):
            hits.append(_signal("defense_av_registry_delete"))

    if "netsh" in low:
        if re.search(
            r"\bnetsh\s+(?:advfirewall\s+set\s+[^\n]{0,80}\bstate\s+off\b|"
            r"(?:advfirewall\s+)?firewall\s+set\s+[^\n]{0,120}\b(?:off|disable)\b)",
            low,
        ):
            hits.append(_signal("defense_firewall_disable"))
    if "set-netfirewallprofile" in low and re.search(r"-enabled[\s:]+[\"']?\$?false\b", low):
        hits.append(_signal("defense_firewall_disable"))
    if _firewall_registry_disable(low):
        hits.append(_signal("defense_firewall_disable"))
    if _defender_registry_tamper(low):
        hits.append(_signal("defense_defender_registry"))

    if ("disabletaskmgr" in low or "disableregistrytools" in low or "disablecmd" in low
            or "nofolderoptions" in low or "hidefileext" in low or "norun" in low
            or "nodriveautorun" in low):
        if re.search(
            r"disabletaskmgr|disableregistrytools|disablecmd|nofolderoptions|hidefileext|norun\b|nodriveautorun",
            low,
        ) and re.search(r"reg(?:\.exe)?\s+add|reg\.?write\b|(?:set|new)-itemproperty", low):
            hits.append(_signal("defense_policy_sabotage"))

    if ("wevtutil" in low or "clear-eventlog" in low) and re.search(
        r"wevtutil(?:\.exe)?\s+cl\b|clear-eventlog\b", low
    ):
        hits.append(_signal("defense_wevtutil_clear"))

    if "taskkill" in low:
        critical = re.findall(
            r"taskkill[^\n]{0,80}/im\s+[\"']?(services|winlogon|svchost|csrss|lsass|smss|wininit)\.exe",
            low,
        )
        core = re.findall(
            r"taskkill[^\n]{0,80}/im\s+[\"']?(winlogon|lsass|csrss|smss|wininit)\.exe",
            low,
        )
        if core:
            hits.append(_signal("defense_process_kill_critical", f"{len(set(core))} 个核心系统进程"))
        elif len(set(critical)) >= 2:
            hits.append(_signal("defense_process_kill_critical", f"{len(set(critical))} 个系统进程"))

    if "stop-process" in low:
        match = _STOP_CRITICAL_RE.search(low)
        if match:
            hits.append(_signal("defense_process_kill_critical", f"Stop-Process {match.group(1)}"))

    if ("attrib" in low or "setfileattr" in low) and re.search(
        r"attrib\s+\+h\b|attributes\s*=.*\bor\s+2\b|setfileattr", low
    ):
        hits.append(_signal("hidden_files_attr"))
    return hits


def _collect_worm(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if "outlook.application" in low:
        if re.search(r"mapi|addresslists|addressentries", low) and re.search(
            r"\.send\b|createitem", low
        ):
            hits.append(_signal("email_worm_outlook"))
    has_self_ref_tokens = (
        "scriptfullname" in low or "scriptname" in low or "%0" in low
        or "myinvocation" in low
    )
    self_ref = re.search(
        r"wscript\.scriptfullname|wscript\.scriptname|%0\b|\$myinvocation\.mycommand|scriptname\b",
        low,
    ) if has_self_ref_tokens else None
    has_copy_tokens = (
        ".copy" in low or "filecopy" in low or "copyfile" in low
        or "readall" in low or "getfile" in low
    )
    copy_self = re.search(
        r"\.copy\s|filecopy|copyfile|readall|opentextfile\s*\(\s*wscript|getfile\s*\(\s*wscript",
        low,
    ) if has_copy_tokens else None
    infect = re.search(
        r"opentextfile[\s\S]{0,220}(?:,\s*2\b|forwriting|write)|createfile|\.write\b|writeline",
        low,
    ) if ("opentextfile" in low or "createfile" in low or "write" in low) else None
    ext_filter = None
    if self_ref is not None or copy_self is not None:
        ext_filter = re.search(
            r"\.vbs\b|\.vbe\b|\.js\b|\.jse\b|\.hta\b|\.jpg\b|\.jpeg\b|\.mp3\b|\.doc\b", low
        )
    # 真正的自复制要能证明「复制的源就是自己」，而不是任意 Copy 调用。
    copy_self_evidence = re.search(
        r"(?:\.copy\s*[^\n]{0,120}(?:scriptfullname|%0\b)|"
        r"(?:filecopy|copyfile)\s+[^\n]{0,160}(?:scriptfullname|%0\b)|"
        r"open(?:text)?file\s*\(\s*(?:wscript\.)?scriptfullname|"
        r"getfile\s*\(\s*(?:wscript\.)?scriptfullname)",
        low,
    )
    script_ext_write = re.search(
        r"(?:createfile|createtextfile|open(?:text)?file|\.write\b|savetofile)"
        r"[\s\S]{0,220}\.(?:vbs|vbe|js|jse|bat|cmd|exe|hta|scr)\b",
        low,
    )
    if self_ref and copy_self_evidence and (infect or ext_filter or script_ext_write):
        hits.append(_signal("worm_self_replication"))
    if (".drives" in low or "drivetype" in low or "get-psdrive" in low or "driveletter" in low):
        if re.search(
            r"for\s+each\s+\w+\s+in\s+[^\n]*\.drives|drivetype|get-psdrive|driveletter", low
        ) and (copy_self or re.search(r"copyfile|\.copy\s|write\b", low)):
            if re.search(r"&?\s*[\"']:\\+[\"']|driveletter|\.rootfolder", low):
                hits.append(_signal("worm_drive_spread"))
    if ("opentextfile" in low or "openfile" in low) and (self_ref or copy_self_evidence):
        if re.search(
            r"open(?:text)?file[\s\S]{0,260}(?:,\s*2\b|forwriting)[\s\S]{0,260}(?:write|savetofile)",
            low,
        ):
            hits.append(_signal("worm_file_infection"))
    if "script.ini" in low and "mirc" in low and re.search(r"dcc\s+send|/dcc", low):
        hits.append(_signal("worm_mirc_spread"))
    if "autorun.inf" in low and re.search(r"\[autorun\]|shellexecute", low):
        hits.append(_signal("worm_autorun_inf"))
    if "classes\\" in low or "shell\\open" in low or "hkcr" in low or "hkey_classes_root" in low:
        if re.search(
            r"(?:classes\\+|hkcr:(?:[\\/]+)?|hkcr\\+|registry::hkey_classes_root\\+)"
            r"(?:txtfile|hlpfile|regfile|chmfile|chm\.file|exefile|batfile|inifile|"
            r"cmdfile|vbsfile|jsfile|jsefile|wsffile)",
            low,
        ) and re.search(r"shell\\+open\\+command", low) and re.search(
            r"reg\.?write\b|reg(?:\.exe)?\s+add|(?:set|new)-itemproperty", low
        ):
            hits.append(_signal("file_association_hijack"))

    if ctx.kind in ("bat",) and "echo" in low:
        # 只统计「echo 出来的内容本身就有下一阶段恶意行为」的脚本生成行。
        # 大量合法安装器也会 echo >> temp.vbs 刷新环境变量；不要求内容特征
        # 会把它们全打成可疑。
        writes = 0
        for match in re.finditer(
            r"\becho\b[^\r\n]{0,220}>>?\s*[\"']?[^\s\"']+\.(?:bat|vbs|js|ps1|reg|hta)\b",
            low,
        ):
            line = match.group(0)
            if re.search(
                r"\btasklist\b|\bsc\s+(?:start|create|delete)\b|\breg(?:\.exe)?\s+add\b|"
                r"\bnet\s+(?:stop|user|localgroup)\b|\bvssadmin\b|\bbcdedit\b|"
                r"\bcertutil\b|\bbitsadmin\b|\bpowershell\b|\bmshta\b|"
                r"\bstart\s+[\w\"]|\bdel\s+/|\brd\s+/s|\brundll32\b|\bregsvr32\b|"
                r"wscript\.exe|cscript\.exe",
                line,
            ):
                writes += 1
        if writes >= 2:
            hits.append(_signal("script_writes_script", f"{writes} 处"))
    return hits


def _collect_browser(ctx: _Ctx) -> list[dict[str, Any]]:
    """浏览器页面/扩展 JS 的恶作剧特征（单独成组，用于区分浏览器 JS 与 WSH JS）。"""
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if "window.open" in low or "openwindow" in low:
        popups = low.count("window.open") + len(re.findall(r"\bopenwindow\s*\(", low))
        favorite = "addfavorite" in low
        keyboard = bool(re.search(r"onkeydown|onkeyup|keycode\s*==\s*(?:18|115|17|46)", low))
        onunload = "onunload" in low
        if popups >= 3 and (favorite or keyboard or onunload):
            hits.append(_signal("browser_prank", f"window.open/openWindow x{popups}"))
        if popups >= 3:
            hits.append(_signal("browser_popup_storm", f"window.open/openWindow x{popups}"))
        if keyboard:
            hits.append(_signal("browser_key_intercept"))
        if favorite:
            hits.append(_signal("browser_favorite"))
    return hits


_WSH_LOCAL_RES = {
    "wscript": re.compile(r"wscript\s*(?:\.|\.exe\b)"),
    "cscript": re.compile(r"cscript\.exe\b"),
    "wshshell": re.compile(r"\bwshshell\b"),
    # 浏览器兼容层也会 new ActiveXObject("htmlfile")（Swagger UI 等），
    # 这不是 WSH；只有危险 ProgID 才算 WSH 标记。
    "activexobject": re.compile(
        r"new\s+activexobject\s*\(\s*[\"'](?:wscript\.shell|wscript\.network|"
        r"scripting\.filesystemobject|shell\.application|adodb\.stream|msxml2\.xmlhttp)"
    ),
    "createobject": re.compile(
        r"createobject\s*\(\s*[\"'](?:wscript\.shell|wscript\.network|"
        r"scripting\.filesystemobject|shell\.application|adodb\.stream)"
    ),
    "shell.application": re.compile(r"shell\.application\s*[.)]"),
}


def _has_wsh_markers(low: str) -> bool:
    """是否有 Windows Script Host / ActiveX 痕迹（区分浏览器 JS 与 WSH JS）。

    必须用词边界/带引号的 ProgID：浏览器 bundle 里 "allowscriptlevelchange"
    （含 wscript）和 `x.createobject(a,b)` 这类方法调用会把朴素子串判断打穿。
    2MB 的压缩 JS 上直接跑大正则要 80~100ms；这里先用 C 级 `find` 定位
    token，只在 token 附近 ±64 字符窗口里跑小正则。
    """
    for token, pattern in _WSH_LOCAL_RES.items():
        index = low.find(token)
        attempts = 0
        while index >= 0 and attempts < 8:
            window = low[max(0, index - 12):index + 64]
            if pattern.search(window):
                return True
            attempts += 1
            index = low.find(token, index + len(token))
    return False


def _collect_misc(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if any(tok in low for tok in ("fodhelper", "computerdefaults", "sdclt", "eventvwr")):
        for match in re.finditer(r"\b(?:fodhelper|computerdefaults|sdclt|eventvwr)(?:\.exe)?\b", low):
            window = low[max(0, match.start() - 500): match.end() + 500]
            if re.search(r"hkc?u\\+software\\+classes|hkcr:[\\/]", window) and re.search(
                r"ms-settings|mscfile|\\+shell\\+open\\+command|delegateexecute",
                window,
            ):
                hits.append(_signal("uac_bypass_fodhelper"))
                break
    if ("vmware" in low or "virtualbox" in low or "qemu" in low
            or "hyper-v" in low or "vbox" in low):
        if re.search(r"win32_computersystem|manufacturer|model", low):
            hits.append(_signal("vm_detect"))
    if "debugger" in low or "isdebuggerpresent" in low:
        if re.search(r"isdebuggerpresent|checkremotedebuggerpresent", low):
            hits.append(_signal("anti_debug"))
    if "runas" in low and re.search(r"runas\b|verb\s+runas|shell\.execute", low) and re.search(
        r"scriptfullname|%0\b|\.exe\b|\.vbs\b", low
    ):
        hits.append(_signal("elevation_request"))
    return hits


def _collect_vbs(ctx: _Ctx) -> list[dict[str, Any]]:
    """VBS/JS 宿主的执行链：WScript.Shell/GetObject + .Run/.Exec、IE 自动化。"""
    hits: list[dict[str, Any]] = []
    low = ctx.low
    shell = bool(re.search(
        r"(?:createobject|getobject)\s*\(\s*[\"']?(?:wscript\.shell|shell\.application)|"
        r"\bwscript\.shell\b|\bshell\.application\b",
        low,
    ))
    run = bool(re.search(r"\.\s*(?:run|exec)\b", low))
    if shell and run:
        hits.append(_signal("vbs_shell_run"))
    if re.search(r"internetexplorer\.application|shell\.application", low) and re.search(
        r"\.navigate\s*\(|\.document\.(?:documentelement|body|write)|\.run\s*\(|\.shellexecute\b",
        low,
    ):
        hits.append(_signal("vbs_ie_auto"))
    return hits


def _collect_shell(ctx: _Ctx) -> list[dict[str, Any]]:
    """Linux shell dropper：wget/curl 下载后 chmod/管道/解释器执行。"""
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if not (low.lstrip().startswith("#!") or "wget " in low or "curl " in low):
        return hits
    if re.search(r"\b(?:wget|curl)\b", low) and _URL_RE.search(low):
        if re.search(
            r"chmod\s+[+0-7]*[xX]|chmod\s+777|\|\s*(?:(?:ba|da|a|z)?sh|python\d*|perl|ruby|node|php)\b|"
            r"\b(?:sh|bash|dash|ash|zsh|python\d*|perl|ruby|node|php)\s+/(?:tmp|var/tmp|dev/shm)/\S+|"
            r"(?:&&|;)\s*/(?:tmp|var/tmp|dev/shm)/\S+|"
            r"(?:&&|;)\s*(?:ba|da|a|z)?sh\s+[^\s;&|]+|"
            r"(?:&&|;)\s*\./\S+",
            low,
        ):
            hits.append(_signal("shell_remote_pipe"))
    if ("masscan" in low and re.search(
            r"masscan\b[^\n]*(?:--range|--ports|--max-rate)|\./masscan\b", low)
            and re.search(r"\b(?:brute(?:-?force)?|banner|hydra|medusa|patator|sshpass|found\.ssh)\b",
                          low)
            and re.search(r"\b(?:ssh|22|banner|brute|found\.ssh)\b", low)):
        hits.append(_signal("shell_masscan_bruteforce"))
    return hits


def _collect_signals(ctx: _Ctx) -> list[dict[str, Any]]:
    # 命令/持久化/破坏性规则只看「去 Base64」的文本：既避免随机 Base64
    # 字符造成关键字巧合，也把大脚本的扫描长度降一个量级。混淆规则仍用
    # 原文（要统计 Base64/Chr/拼接）。
    #
    # 浏览器 JS（扩展/Electron/网页 bundle）和 WSH JS 共用 .js 扩展名，但
    # 前者没有 WScript/ActiveX 能力。实测浏览器 bundle 里的 eval/fromCharCode
    # /XMLHTTP 字符串会把 PowerShell/持久化规则打成误报（360se6 扩展、
    # pdf.js 等 8/700）。所以纯浏览器 JS 只跑浏览器恶作剧规则；真 WSH JS
    # （出现 WScript/ActiveXObject/CreateObject）仍走完整规则集。
    browser_only = ctx.kind == "js" and not _has_wsh_markers(ctx.low)
    rule_ctx = replace(ctx, low=ctx.compact)
    if browser_only:
        dispatch: list[tuple[Any, _Ctx]] = [(_collect_browser, rule_ctx)]
    else:
        dispatch = [
            (_collect_watchdog, rule_ctx),
            (_collect_scheduled_tasks, rule_ctx),
            (_collect_powershell, rule_ctx),
            (_collect_downloaders, rule_ctx),
            (_collect_persistence, rule_ctx),
            (_collect_destructive, rule_ctx),
            (_collect_credentials, rule_ctx),
            (_collect_defense_evasion, rule_ctx),
            (_collect_worm, rule_ctx),
            (_collect_vbs, rule_ctx),
            (_collect_shell, rule_ctx),
            (_collect_obfuscation, ctx),
            (_collect_misc, rule_ctx),
            (_collect_browser, rule_ctx),
        ]
    cols: list[list[dict[str, Any]]] = []
    for collect, arg in dispatch:
        try:
            cols.append(collect(arg))
        except Exception:
            # 单条规则组异常不能连带丢弃其他组已命中的证据。
            continue
    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    for group in cols:
        for hit in group:
            if hit["id"] in seen:
                continue
            seen.add(hit["id"])
            merged.append(hit)
    return merged


# ---------------------------------------------------------------------------
# 打分
# ---------------------------------------------------------------------------

def combine_evidence(evidence: Sequence[dict[str, Any]]) -> float:
    """把证据组合成 0~0.74 的分。

    主证据先按 ``1 - Π(1-w)`` 组合；support 证据只有在主证据已经成立
    （组合分 ≥0.15）时才计入，避免弱特征单独累积成误报。
    """
    primary = [item for item in evidence if item["role"] == "primary"]
    support = [item for item in evidence if item["role"] == "support"]
    if not primary:
        return 0.0
    score = 1.0
    for item in primary:
        score *= 1.0 - float(item["weight"])
    score = 1.0 - score
    if score >= 0.15:
        rest = 1.0 - score
        for item in support:
            rest *= 1.0 - float(item["weight"])
        score = 1.0 - rest
    return round(min(SCORE_CAP, max(0.0, score)), 4)


# ---------------------------------------------------------------------------
# 对外接口
# ---------------------------------------------------------------------------

def guess_kind(text: str, suffix: str) -> str:
    suffix = suffix.lower()
    if suffix in _EXT_KIND:
        return _EXT_KIND[suffix]
    low = text[:4096].lower()
    if "<html" in low or "<script" in low:
        return "hta"
    if "@echo off" in low or "goto " in low or "tasklist" in low:
        return "bat"
    if "param(" in low or "$" in low and "get-" in low:
        return "ps1"
    if "createobject(" in low or "wscript." in low or "dim " in low:
        return "vbs"
    return "script"


def _not_applicable(reason: str, kind: str) -> ScriptResult:
    return ScriptResult(score=0.0, signals=[], reasons=[reason], kind=kind, applicable=False)


def _looks_like_script_text(text: str) -> bool:
    """无扩展名时的内容闸门：只放过确实像脚本的文本。

    协议层偶尔只传 file_name 或被内部标签覆盖，导致 .py/.jar 文本以空 suffix
    进入脚本链；BAT 看门狗规则会误命中 Python 里的 ``sc start``/``tasklist``。
    这里要求首段出现 shebang/BAT/WSH/PowerShell 标记，避免把普通源码当脚本。
    """
    head = text.lstrip("\ufeff \t\r\n")[:4096].lower()
    if not head:
        return False
    markers = (
        "#!", "@echo", "rem ", "setlocal", "goto ", "call ", ":loop",
        "powershell", "pwsh", "cmd /", "cscript", "wscript", "mshta",
        "createobject", "getobject", "activexobject", "shell.application",
        "document.write", "unescape(", "<script", "on error resume next",
        "add-type", "runtime.interopservices", "frombase64string", "downloadstring",
        "eval(", "wget ", "curl ", "chmod ", "cd /tmp", "var ",
        "!@@@@!", "____|$|____", "reg add", "reg delete",
    )
    return any(marker in head for marker in markers)


def _script_result_from_evidence(
    evidence: Sequence[dict[str, Any]],
    kind: str,
    *,
    truncated: bool = False,
) -> ScriptResult:
    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in evidence:
        if item["id"] in seen:
            continue
        seen.add(item["id"])
        deduped.append(item)
    deduped.sort(key=lambda item: (-item["weight"], item["id"]))
    score = combine_evidence(deduped)
    reasons = [item["reason"] for item in deduped]
    if truncated:
        reasons.append("脚本超过 4MB 文本上限，仅分析前 4MB")
    return ScriptResult(
        score=score,
        signals=[item["id"] for item in deduped],
        reasons=reasons,
        kind=kind,
        applicable=True,
        evidence=deduped,
    )


def _rust_signal_evidence(raw: Any) -> list[dict[str, Any]] | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("signals"), list):
        return None
    evidence: list[dict[str, Any]] = []
    for item in raw["signals"]:
        if not isinstance(item, dict):
            continue
        sid = item.get("id")
        if not isinstance(sid, str) or sid not in _SIGNALS:
            continue
        detail = str(item.get("detail") or "")
        ev = _signal(sid, detail)
        if item.get("decoded"):
            ev["decoded"] = True
            ev["reason"] += "（来自解码后的内嵌载荷）"
        evidence.append(ev)
    return evidence


def _analyze_with_rust(text: str, kind: str, *, truncated: bool = False) -> ScriptResult | None:
    """调用 Rust 规则引擎；共享库不可用/版本过旧/返回异常时返回 None 回退。"""
    try:
        from .. import rust_core

        if not rust_core.available():
            return None
        raw = rust_core.script_scan(text, kind)
    except Exception:  # noqa: BLE001
        return None
    evidence = _rust_signal_evidence(raw)
    if evidence is None:
        return None
    return _script_result_from_evidence(evidence, kind, truncated=truncated)


def _analyze_bytes_with_rust(data: bytes, suffix: str) -> ScriptResult | None:
    """Rust 字节级直通分析：解码/闸门/截断/规则扫描都在核心内完成。

    返回 None 表示符号不可用、异常、旧版核心或需要 cp936/latin-1 等
    Python 专属解码的输入，由 ``analyze`` 走原有 Python 解码回退链。
    """
    try:
        from .. import rust_core

        if not rust_core.available():
            return None
        raw = rust_core.script_analyze(data, suffix)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(raw, dict) or not raw.get("handled"):
        return None
    if not raw.get("applicable"):
        return _not_applicable(
            str(raw.get("reason") or "脚本链不适用"),
            str(raw.get("kind") or "other"),
        )
    evidence = _rust_signal_evidence(raw)
    if evidence is None:
        return None
    kind = raw.get("kind")
    if not isinstance(kind, str) or not kind:
        kind = "script"
    return _script_result_from_evidence(
        evidence, kind, truncated=bool(raw.get("truncated"))
    )


def _analyze_python_text(text: str, kind: str, *, truncated: bool = False) -> ScriptResult:
    """Python 规则实现（Rust 核心不可用时自动回退）。"""
    low = text.lower()
    # 浏览器 JS 只跑浏览器恶作剧规则：不必扫描几 MB 的 bundle 找 Base64，
    # 也不需要「去 Base64 的命令文本」。这同时把大 .js 的分析成本降下来。
    browser_only = kind == "js" and not _has_wsh_markers(low)
    b64_blobs = [] if browser_only else _find_base64_blobs(text)
    # 没有长 Base64 时不必再做一次全量替换（省下约 1~2ms/大文件）。
    rule = low if (browser_only or not b64_blobs) else _mask_long_base64(text).lower()
    compact = _normalize(rule, kind, merge_concat=not browser_only)
    ctx = _Ctx(
        text=text,
        low=low,
        rule=rule,
        compact=compact,
        kind=kind,
        line_count=text.count("\n") + 1,
        b64_blobs=b64_blobs,
        decoded_texts=[],
    )
    evidence = _collect_signals(ctx)

    # 第一层载荷：-EncodedCommand / FromBase64String / 内嵌脚本解码后再跑一次
    # （只做一层，且最多 2 段，防止解码炸弹/递归）。命中证据沿用原规则 ID，
    # 理由里注明「来自解码载荷」。
    if ctx.decoded_texts:
        for payload in ctx.decoded_texts[:2]:
            try:
                sub_kind = guess_kind(payload, "")
                if sub_kind == "script":
                    sub_kind = "ps1"
                sub_low = payload.lower()
                sub_rule = _mask_long_base64(payload).lower()
                sub_ctx = _Ctx(
                    text=payload,
                    low=sub_low,
                    rule=sub_rule,
                    compact=_normalize(sub_rule, sub_kind),
                    kind=sub_kind,
                    line_count=payload.count("\n") + 1,
                    b64_blobs=_find_base64_blobs(payload),
                    decoded_texts=[],
                    depth=1,
                )
                for item in _collect_signals(sub_ctx):
                    clone = dict(item)
                    clone["decoded"] = True
                    clone["reason"] = item["reason"] + "（来自解码后的内嵌载荷）"
                    evidence.append(clone)
            except Exception:
                continue

    return _script_result_from_evidence(evidence, kind, truncated=truncated)


def analyze(data: bytes, filename: str = "") -> ScriptResult:
    """分析一个脚本文件的字节内容。

    参数：
        data:     文件字节（调用方已读取；本函数不读磁盘）。
        filename: 文件名或完整路径（用扩展名判断格式，大小写不敏感）。

    返回：``ScriptResult``。``applicable=False`` 表示内容/扩展名不归脚本链处理。
    """
    try:
        from .formats import KNOWN_NON_SCRIPT_SUFFIXES

        suffix = Path(str(filename)).suffix.lower() if filename else ""
        if suffix and suffix not in SCRIPT_EXTENSIONS and suffix in KNOWN_NON_SCRIPT_SUFFIXES:
            return _not_applicable(
                f"非脚本扩展名（{suffix}），脚本链不适用", suffix.lstrip(".") or "other"
            )
        if not data:
            return _not_applicable("空文件，脚本链不适用", "other")
        rust_result = _analyze_bytes_with_rust(data, suffix)
        if rust_result is not None:
            return rust_result
        magic = _looks_like_binary_magic(data)
        if magic:
            return _not_applicable(
                f"内容是 {magic.upper()} 二进制（不是脚本文本），脚本链不适用", magic
            )
        text, encoding = decode_script_bytes(data)
        if text is None:
            return _not_applicable("内容无法解码为文本（二进制/损坏），脚本链不适用", "binary")
        # 未知/伪造后缀（.gen-<hash>、.a-<hash>）必须过内容闸门；已知脚本
        # 扩展名（.ps1/.vbs/...）直接分析。这样既覆盖“改后缀”，又不会把
        # .py/.txt/.jar 这类真实文本/容器按 BAT 看门狗规则误判。
        if suffix not in SCRIPT_EXTENSIONS and not _looks_like_script_text(text):
            return _not_applicable(
                "无脚本扩展名且内容不像脚本（无 shebang/BAT/WSH/HTML 标记），脚本链不适用",
                "other",
            )
        if suffix == ".js" and _looks_like_markup(text):
            return _not_applicable("内容为 CSS/HTML/SVG 标记（扩展名是 .js），脚本链不适用", "markup")

        truncated = False
        if len(text) > _MAX_TEXT_CHARS:
            text = text[:_MAX_TEXT_CHARS]
            truncated = True
        kind = guess_kind(text, suffix)
        rust_result = _analyze_with_rust(text, kind, truncated=truncated)
        if rust_result is not None:
            return rust_result
        return _analyze_python_text(text, kind, truncated=truncated)
    except Exception as exc:  # pragma: no cover - 防御性兜底
        return _not_applicable(
            f"脚本分析异常（{type(exc).__name__}: {exc}），交由其他分支处理", "error"
        )


def analyze_file(path: str | Path) -> ScriptResult:
    """便捷入口：读取文件并分析（评估/CLI 用）。"""
    file_path = Path(path)
    try:
        data = file_path.read_bytes()
    except OSError as exc:
        return _not_applicable(f"读取失败：{exc}", "error")
    return analyze(data, str(file_path))


__all__ = [
    "SCRIPT_EXTENSIONS",
    "SUSPICIOUS_THRESHOLD",
    "MALICIOUS_THRESHOLD",
    "SCORE_CAP",
    "SIGNAL_WEIGHTS",
    "SIGNAL_FAMILIES",
    "SIGNAL_ROLES",
    "ScriptResult",
    "analyze",
    "analyze_file",
    "combine_evidence",
    "decode_script_bytes",
    "guess_kind",
]
