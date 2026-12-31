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

import os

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

class _SignalDef:
    __slots__ = ("weight", "family", "role", "reason")

    def __init__(self, weight: float, family: str, role: str, reason: str) -> None:
        self.weight = weight
        self.family = family
        self.role = role
        self.reason = reason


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
    "ps_language_mode_bypass": _SignalDef(
        0.24, "powershell", "primary",
        "PowerShell 强制将 LanguageMode 设为 FullLanguage（绕过受限语言模式）",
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
    "persist_accessibility_backdoor": _SignalDef(
        0.28, "persistence", "primary",
        "复制 cmd/powershell/explorer 覆盖辅助功能程序（sethc/osk/utilman 等），疑似粘滞键后门",
    ),
    "persist_explorer_run": _SignalDef(
        0.24, "persistence", "primary",
        "写入 Policies\\Explorer\\Run 隐藏自启动项（普通 Run 键之外的用户级持久化位置）",
    ),
    "persist_screensaver": _SignalDef(
        0.20, "persistence", "primary",
        "修改 Control Panel\\Desktop 的 SCRNSAVE.EXE 屏保程序（注册表持久化）",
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
    "credential_browser_steal": _SignalDef(
        0.24, "credential", "primary",
        "复制/打包浏览器凭据文件（Login Data/Cookies/logins.json/key4.db）到临时目录、公共目录或压缩包",
    ),
    "credential_wifi_dump": _SignalDef(
        0.22, "credential", "primary",
        "导出本机保存的 Wi-Fi 配置与明文密码（netsh wlan show profile ... key=clear）",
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
    "defense_uac_registry_disable": _SignalDef(
        0.20, "defense_evasion", "primary",
        "修改 UAC 注册表策略为不提示（EnableLUA/ConsentPromptBehaviorAdmin/PromptOnSecureDesktop=0）",
    ),
    "defense_wevtutil_clear": _SignalDef(
        0.22, "defense_evasion", "primary",
        "清除 Windows 事件日志（wevtutil cl / Clear-EventLog）",
    ),
    "defense_eventlog_disable": _SignalDef(
        0.18, "defense_evasion", "primary",
        "停止/禁用 Windows 事件日志服务或关闭日志记录（eventlog 服务、wevtutil sl /e:false）",
    ),
    "defense_rdp_enable": _SignalDef(
        0.22, "defense_evasion", "primary",
        "同时启用 RDP 注册表开关并放行远程桌面防火墙（3389/Remote Desktop）",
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

# 公开只读元数据：高频路径无需这些派生映射，首次访问时再由模块
# __getattr__ 生成并缓存，避免导入 scripts 时多分配三份字典。
_SIGNAL_MAP_FIELDS = {
    "SIGNAL_WEIGHTS": "weight",
    "SIGNAL_FAMILIES": "family",
    "SIGNAL_ROLES": "role",
}


# ---------------------------------------------------------------------------
# 结果结构
# ---------------------------------------------------------------------------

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

    __slots__ = ("score", "signals", "reasons", "kind", "applicable", "evidence")

    def __init__(
        self,
        score: float,
        signals: list[str],
        reasons: list[str],
        kind: str,
        applicable: bool,
        evidence: list[dict[str, Any]] | None = None,
    ) -> None:
        self.score = score
        self.signals = signals
        self.reasons = reasons
        self.kind = kind
        self.applicable = applicable
        self.evidence = [] if evidence is None else evidence

    def __repr__(self) -> str:
        return (
            f"ScriptResult(score={self.score!r}, signals={self.signals!r}, "
            f"reasons={self.reasons!r}, kind={self.kind!r}, "
            f"applicable={self.applicable!r}, evidence={self.evidence!r})"
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ScriptResult):
            return NotImplemented
        return (
            self.score, self.signals, self.reasons,
            self.kind, self.applicable, self.evidence,
        ) == (
            other.score, other.signals, other.reasons,
            other.kind, other.applicable, other.evidence,
        )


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
# 懒加载的 Python 回退实现
# ---------------------------------------------------------------------------

def _load_fallback():
    from . import scripts_fallback

    return scripts_fallback


def __getattr__(name: str):
    """按需加载回退模块里的解码/规则函数，正常 Rust 路径不编译其正则。"""
    field = _SIGNAL_MAP_FIELDS.get(name)
    if field is not None:
        value = {sid: getattr(definition, field) for sid, definition in _SIGNALS.items()}
        globals()[name] = value
        return value
    if name in {
        "__all__", "__path__", "__spec__", "__loader__", "__package__",
        "__file__", "__cached__",
    }:
        raise AttributeError(name)
    fallback = _load_fallback()
    try:
        return getattr(fallback, name)
    except AttributeError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None


# ---------------------------------------------------------------------------
# 对外接口
# ---------------------------------------------------------------------------

def _not_applicable(reason: str, kind: str) -> ScriptResult:
    return ScriptResult(score=0.0, signals=[], reasons=[reason], kind=kind, applicable=False)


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


def analyze(data: bytes, filename: str = "") -> ScriptResult:
    """分析一个脚本文件的字节内容。

    参数：
        data:     文件字节（调用方已读取；本函数不读磁盘）。
        filename: 文件名或完整路径（用扩展名判断格式，大小写不敏感）。

    返回：``ScriptResult``。``applicable=False`` 表示内容/扩展名不归脚本链处理。
    """
    try:
        suffix = os.path.splitext(str(filename))[1].lower() if filename else ""
        if suffix == ".":
            suffix = ""
        if suffix and suffix not in SCRIPT_EXTENSIONS:
            from .formats import KNOWN_NON_SCRIPT_SUFFIXES

            if suffix in KNOWN_NON_SCRIPT_SUFFIXES:
                return _not_applicable(
                    f"非脚本扩展名（{suffix}），脚本链不适用", suffix.lstrip(".") or "other"
                )
        if not data:
            return _not_applicable("空文件，脚本链不适用", "other")
        rust_result = _analyze_bytes_with_rust(data, suffix)
        if rust_result is not None:
            return rust_result
        fb = _load_fallback()
        magic = _looks_like_binary_magic(data)
        if magic:
            return _not_applicable(
                f"内容是 {magic.upper()} 二进制（不是脚本文本），脚本链不适用", magic
            )
        text, encoding = fb.decode_script_bytes(data)
        if text is None:
            return _not_applicable("内容无法解码为文本（二进制/损坏），脚本链不适用", "binary")
        # 未知/伪造后缀（.gen-<hash>、.a-<hash>）必须过内容闸门；已知脚本
        # 扩展名（.ps1/.vbs/...）直接分析。这样既覆盖“改后缀”，又不会把
        # .py/.txt/.jar 这类真实文本/容器按 BAT 看门狗规则误判。
        if suffix not in SCRIPT_EXTENSIONS and not fb._looks_like_script_text(text):
            return _not_applicable(
                "无脚本扩展名且内容不像脚本（无 shebang/BAT/WSH/HTML 标记），脚本链不适用",
                "other",
            )
        if suffix == ".js" and fb._looks_like_markup(text):
            return _not_applicable("内容为 CSS/HTML/SVG 标记（扩展名是 .js），脚本链不适用", "markup")

        truncated = False
        if len(text) > _MAX_TEXT_CHARS:
            text = text[:_MAX_TEXT_CHARS]
            truncated = True
        kind = fb.guess_kind(text, suffix)
        rust_result = _analyze_with_rust(text, kind, truncated=truncated)
        if rust_result is not None:
            return rust_result
        return fb._analyze_python_text(text, kind, truncated=truncated)
    except Exception as exc:  # pragma: no cover - 防御性兜底
        return _not_applicable(
            f"脚本分析异常（{type(exc).__name__}: {exc}），交由其他分支处理", "error"
        )


def analyze_file(path: str | os.PathLike[str]) -> ScriptResult:
    """便捷入口：读取文件并分析（评估/CLI 用）。"""
    path_str = os.fspath(path)
    try:
        with open(path_str, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        return _not_applicable(f"读取失败：{exc}", "error")
    return analyze(data, path_str)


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
