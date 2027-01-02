"""脚本信号证据目录（按需加载）。

仅在命中信号或访问公开元数据时导入；正常脚本扫描的 Rust 路径与零命中
结果不需要构造这百余条 _SignalDef，从而减少 scripts 模块导入时的内存。
"""
from __future__ import annotations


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
        0.05, "powershell", "support",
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
    "ps_process_injection": _SignalDef(
        0.34, "powershell", "primary",
        "脚本内联代码组合 3 个以上进程注入原语（OpenProcess/VirtualAllocEx/WriteProcessMemory/CreateRemoteThread 等）",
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
        "VBS/JS 通过 InternetExplorer.Application 自动化下载/执行，或 Shell.Application 启动远程/脚本宿主载荷",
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
    "bitsadmin_notify_exec": _SignalDef(
        0.26, "download", "primary",
        "bitsadmin 使用 /SetNotifyCmdLine 配置下载完成后自动执行的命令（BITS 通知命令执行/持久化）",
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
    "lolbin_wmic_xsl": _SignalDef(
        0.28, "execution", "primary",
        "wmic 使用 /format: 加载远程地址或 .xsl 文件（WMIC XSL 脚本执行绕过）",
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
    "persist_shortcut_lnk": _SignalDef(
        0.38, "persistence", "primary",
        "通过 WScript.Shell/CreateShortcut 创建快捷方式（.lnk）且目标为脚本宿主/编码参数/临时目录/远程地址",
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
    "persist_com_hijack": _SignalDef(
        0.24, "persistence", "primary",
        "写 COM CLSID 的 InprocServer32/LocalServer32 指向临时/公共目录或脚本宿主（COM 劫持持久化）",
    ),
    "persist_office_startup": _SignalDef(
        0.22, "persistence", "primary",
        "向 Office 启动目录（Excel XLSTART / Word STARTUP / Outlook VBA）写入或复制文件（Office 启动持久化）",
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
        "转储 LSASS 内存或导出 SAM/SYSTEM/SECURITY/NTDS 凭据（comsvcs MiniDump、MiniDumpWriteDump、procdump、reg save、ntdsutil、Mimikatz）",
    ),
    "reverse_shell": _SignalDef(
        0.42, "remote_access", "primary",
        "脚本建立交互式远程 Shell 通道（.NET TcpClient/GetStream、原始 Socket Connect+Send/Receive、/dev/tcp、netcat/socat exec）",
    ),
    "spyware_keylogger": _SignalDef(
        0.38, "credential", "primary",
        "脚本通过 GetAsyncKeyState / SetWindowsHookEx 持续记录键盘输入",
    ),
    "spyware_screen_capture": _SignalDef(
        0.36, "credential", "primary",
        "脚本截取屏幕内容并保存/编码外传（CopyFromScreen / BitBlt + Bitmap.Save/MemoryStream）",
    ),
    "credential_browser_steal": _SignalDef(
        0.24, "credential", "primary",
        "复制/打包浏览器凭据文件（Login Data/Cookies/logins.json/key4.db）到临时目录、公共目录或压缩包",
    ),
    "credential_ssh_key_steal": _SignalDef(
        0.24, "credential", "primary",
        "复制/打包 .ssh 私钥（id_rsa/id_ed25519/id_ecdsa/id_dsa）到临时/公共目录或压缩包/上传目标",
    ),
    "credential_gpp_cpassword": _SignalDef(
        0.26, "credential", "primary",
        "读取 SYSVOL/Groups.xml 中的 cpassword 或使用 Get-GPPPassword 提取组策略首选项密码",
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
    "defense_defender_definitions_remove": _SignalDef(
        0.22, "defense_evasion", "primary",
        "调用 MpCmdRun -RemoveDefinitions 删除 Windows Defender 病毒库定义",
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
    "defense_lsa_ppl_disable": _SignalDef(
        0.24, "defense_evasion", "primary",
        "写 LSA 注册表关闭 RunAsPPL/RunAsPPLBoot 保护，降低 LSASS 内存转储门槛",
    ),
    "defense_powershell_logging_disable": _SignalDef(
        0.18, "defense_evasion", "primary",
        "修改注册表关闭 PowerShell 脚本块/模块/会话记录（ScriptBlockLogging/ModuleLogging/Transcription）",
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
    "uac_bypass_installutil": _SignalDef(
        0.20, "defense_evasion", "primary",
        "InstallUtil 使用 /U 并关闭控制台日志（/LogToConsole=false）执行程序（UAC 绕过/无窗口执行）",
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
