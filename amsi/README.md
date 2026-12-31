# DreamAV AMSI Provider

DreamAV 的 AMSI 方案由 **原生成内 COM Provider DLL** 与 **用户态命名管道 broker** 组成：

```text
PowerShell / WSH / Office VBA
        │  AMSI
        ▼
DreamAVAmsiProvider.dll  ── named pipe (DAM2) ──►  DreamAV AMSI broker
        │                                              │
        └──── AMSI_RESULT_DETECTED ◄───────────────────┘  DreamAV 引擎 + 脚本检测链
```

- **Provider DLL**：`amsi/DreamAVAmsiProvider/DreamAVAmsiProvider.cpp`，x64，导出
  `DllGetClassObject` / `DllCanUnloadNow` / `DllRegisterServer` / `DllUnregisterServer`，
  实现 `IAntimalwareProvider` 与 `IAntimalwareProvider2`。
- **Broker**：`dreamav/amsi.py`，默认命名管道 `\\.\pipe\DreamAVAMSI`，
  `python -m dreamav amsi serve` 启动。
- **仅高置信证据阻断**：引擎 verdict=`malicious`、high/critical YARA 证据，或脚本
  检测链命中高置信单一信号/组合（如 AMSI 绕过、shellcode、破坏卷影、下载+执行链）。
  普通 `suspicious`、引擎错误、超时、队列饱和都不阻断（fail-open），避免把启发式
  误报或扫描故障变成脚本执行阻断。
- **fail-open 语义**：broker 未启动、管道不可用或扫描超时时，Provider 返回
  `AMSI_RESULT_NOT_DETECTED`，不伪造“干净”，也不让脚本宿主长时间卡死。
- **脚本规则去混淆与收敛**（`dreamav/scan/scripts.py`，规则引擎已迁入 Rust
  `rust/dreamav-core/src/scriptscan.rs`，Rust 不可用时自动回退同语义 Python 实现）：
  - 规则匹配前合并同一行内由 `+`/`&` 连接的字符串字面量（如
    `"Dow" + "nloadString"`、`'Amsi' & 'InitFailed'`，单段上限 1024 字符，
    最多 8 轮），同逻辑行内最多检查 4 处 `FromBase64String` / `-EncodedCommand`
    参数并排队 2 段解码载荷；`-EncodedCommand` 覆盖 PowerShell 实际接受的
    全部前缀简写（`-e`/`-en`/`-enc`/`-ec`/`-encoded`/`-encodedcom` 等）；UTF-16
    载荷同时尝试 LE/BE 并按 ASCII 可读字符数选择正确解码；BAT `^` 与 PowerShell
    反引号还原（反引号续行先合并为同一逻辑行）；原始文本仍保留给混淆/行级统计。
  - 收紧易误报规则：`ps_marshal_shellcode` 必须同时具备执行原语（线程/委托）
    与内存/字节操作；`ps_amsi_bypass` 排除仅引用 AMSI API 的脚本；`bcdedit`
    仅匹配 `recoveryenabled no` / `bootstatuspolicy ignoreallfailures`；
    `destroy_system_folder` / `destroy_mass_delete` 区分系统/关键根目录与普通
    `%TEMP%`、自身安装目录清理；`rd /s /q` 不再无条件命中；
    `Set-MpPreference -DisableRealtimeMonitoring $false/0/'$false'` 不再误报
    （`$true`、排除项、关闭 MAPS/样本提交仍命中）；普通 VBS 日志/脚本生成器
    不因扩展名被判蠕虫文件感染。
  - 补齐检出：反射式 AMSI 绕过（`[Ref].Assembly.GetTypes()` + `GetFields`
    + `NonPublic` + `Context/iUtils`）、`Register-ScheduledTask` 隐藏编码载荷
    （含 `-w hidden`/`-w h`/`-windowstyle h`）、`Stop-Service/Set-Service/Stop-Process`
    关闭安全服务（含 `Set-Service -StartupType Disabled -Name ...` 参数逆序）、
    HKCR 文件关联劫持（含 `Registry::HKEY_CLASSES_ROOT` 与 `vbsfile/jsfile/...`）、
    `Start-Process` 执行 `%TEMP%` 下 exe/vbs/js/bat/hta/ps1 等脚本载荷、Run 键
    写入前 320 字符内变量赋值、BAT 单 `>` 重定向写脚本、shell 管道到
    python3/perl/ruby/node/php/zsh；解码载荷按内容识别真实脚本类型（不再强制
    `.ps1`）；修复 `sc.exe create`、`vssadmin.exe`/`wmic.exe`/`wbadmin.exe`/
    `cipher.exe`/`wevtutil.exe`/`net.exe`/`net1.exe` 的 `.exe` 后缀绕过；
    补齐 `iwr`/`irm` 别名、`Add-LocalGroupMember`、`NT AUTHORITY\SYSTEM`
    计划任务、单杀核心系统进程与 WMI `ActiveScriptEventConsumer`/消费者绑定。
  - 新增三条规则信号：`credential_dump`（0.36，凭据转储：comsvcs MiniDump、
    procdump lsass、reg save SAM/SYSTEM/SECURITY、ntdsutil IFM、Mimikatz，
    排除普通 procdump/reg save 非敏感 hive 查询）、`defense_defender_registry`
    （0.24，Defender 注册表关闭/排除项写入，同一逻辑行判断且写回 0/`$false`
    不误报）、`obf_eval_decode`（0.22，动态执行原语包裹 Base64/URI 解码）；
    `defense_firewall_disable` 扩展检测注册表 `EnableFirewall=0`。
  - AMSI 高置信组合新增 `ps_download + ps_encoded_command` 与
    `download_exec_temp + persist_run_key_suspicious`。
  - 第四轮继续补齐与收敛：`FromBase64String($var)` 与 `-EncodedCommand $var`
    会回溯变量赋值解码（含 `-EncodedCommand:<base64>` 冒号形式）；PowerShell
    `[char]NN` 字符码拼接纳入 `obf_chr_build`（排除 9/10/13/32/34/39 常见码点）；
    `Set-MpPreference` 补充 `-MAPSReporting 0` / `-SubmitSamplesConsent 2` /
    `-PUAProtection 0|Disabled`；防火墙补充 `Set-NetFirewallProfile -Enabled:$false`；
    `Stop-Process -Name lsass|winlogon|csrss|smss|wininit` 计入关键进程查杀；
    `.ps1` 的 `curl`/`wget` 别名下载仅对 PowerShell 脚本计入 `ps_download`；
    `esentutl ... ntds.dit` 计为 `credential_dump`；VBS
    `Shell.Application.ShellExecute` 计为 `vbs_ie_auto`；`persist_wmi_event`
    要求 `Register-WmiEvent` 或订阅类 + 创建动作，避免只读枚举 WMI 订阅误报。
  - 第五轮新增 `persist_registry_hijack`（0.28，Winlogon `Shell`/`Userinit`/
    `Taskman`/`Notify`、`AppInit_DLLs`、IFEO `Debugger` 写入劫持，要求写操作与
    路径/值名近邻共存，只读查询不误报）与 `rundll32_script_host`（0.24，
    `rundll32` 加载 `javascript:`/`vbscript:`/`mshtml`/`ShellExec_RunDLL` 等
    脚本宿主）；`persist_startup_copy` 补充 `Set-Content`/`Out-File`/
    `Add-Content` 写入启动目录；动态执行识别 `[ScriptBlock]::Create(`；
    `obf_eval_decode` 补充无 `new` 的 `Function(atob(...))`。
  - 第六轮 Rust 化：新增字节级直通入口 `dreamav_script_analyze`，二进制魔数、
    UTF-8/UTF-16 编码探测、4M 字符截断、格式闸门、类型推断与扫描均在 Rust 内
    完成；UTF-8/ASCII 零拷贝借用输入缓冲，Python 侧不再构造解码后的脚本字符串。
    cp936/latin-1 等输入自动回退 Python 解码链，实测结果与原链路一致。
  - 单个规则组异常不再丢弃其他规则组的命中证据。
  - 第七轮 Python 侧减负：将 Python 规则实现、解码与 40+ 个正则拆到懒加载模块
    `dreamav/scan/scripts_fallback.py`，`dreamav/scan/scripts.py` 默认只保留评分、
    结果结构与 Rust 直通封装（第十一轮进一步将信号目录拆到按需加载的
    `scripts_signals.py`）；正常 Rust 路径不导入回退模块、不编译任何正则
    （测试/工具访问 `_analyze_python_text`、`decode_script_bytes`、`guess_kind`
    等名字时通过模块 `__getattr__` 自动加载）。同时移除默认路径的 `dataclasses`
    与 `pathlib` 依赖（改用 `__slots__` 结果类和 `os.path`）。实测导入
    `dreamav.scan.scripts`：耗时约 132.4 ms → 36.5 ms，`tracemalloc` 峰值约
    3072 KiB → 1757 KiB，模块顶层正则对象 44 → 0。
  - 第八轮规则补强：新增 `ps_language_mode_bypass`（0.24，PowerShell 强制
    `SessionState.LanguageMode = "FullLanguage"` 或
    `[System.Management.Automation.LanguageMode]::FullLanguage`，仅读取
    LanguageMode 不误报）、`persist_accessibility_backdoor`（0.28，复制
    cmd/powershell/pwsh/explorer 覆盖辅助功能程序 sethc/osk/utilman/magnify/
    narrator/displayswitch.exe，覆盖 copy/xcopy/Copy-Item/FSO CopyFile/.NET
    File::Copy，普通备份不误报）、`defense_uac_registry_disable`（0.20，写
    UAC 策略注册表将 EnableLUA/ConsentPromptBehaviorAdmin/
    PromptOnSecureDesktop 置 0，要求写操作 + 路径 + 值名 + 零值近邻共存，
    查询和写回 1 不误报）；Rust 与 Python 回退实现同步并纳入一致性测试。
    本轮 release DLL 2,446,336 字节（较上轮 +2,560 字节）。
  - 第九轮 Rust 内存/分配优化与规则补强：`normalize` 改为返回 `Cow`，仅在确有
    不可见字符、BAT `^`、PowerShell 反引号或字符串拼接合并时才分配；
    `Ctx.compact` 改为 `Arc<str>`，常规脚本与 `low`/`rule` 共享同一份文本，
    不再额外复制整段（例如 4MB 脚本少一份约 4MB 的瞬时副本）；字符串拼接合并
    改用 `Cow` 延迟分配；解码载荷无长 Base64 时复用 `low`；纯 ASCII 文本走
    `to_ascii_lowercase` 快路径（非 ASCII 仍用 Unicode 小写，语义不变）。
    Python 侧 `analyze` 仅在非脚本扩展名时导入 `formats`，正常脚本热路径不再
    加载 `dreamav.scan.formats` 及其 zipfile/pathlib/dataclasses 依赖，并移除
    `scripts.py` 对 `typing` 的顶层导入。
  - 第九轮新增三条规则：`credential_browser_steal`（0.24，复制/压缩浏览器凭据
    文件 `Login Data`/`Web Data`/`Cookies`/`logins.json`/`key4.db`，要求邻近
    窗口同时出现复制/打包动作与临时目录/公共目录/压缩包/上传投递标记，普通
    文档备份不误报）、`persist_explorer_run`（0.24，写
    `Policies\Explorer\Run` / `Explorer\Run` 隐藏自启动项，要求路径 ±220 字符
    内有注册表写入或 `.SetValue(`，只读查询不误报）、`defense_eventlog_disable`
    （0.18，停止/禁用 `eventlog` 服务或 `wevtutil sl ... /e:false` 关闭事件
    日志，`sc query` 与 `/e:true` 不误报）；Rust 与 Python 回退实现同步，
    定向测试 146 项通过。本轮 release DLL 2,450,944 字节。
  - 第十轮规则与导入减负：`SIGNAL_WEIGHTS`/`SIGNAL_FAMILIES`/`SIGNAL_ROLES`
    改为通过模块 `__getattr__` 首次访问时生成并缓存，正常导入 `scripts` 不再
    预建三份派生字典，且访问这些元数据不会触发回退模块加载；新增
    `persist_screensaver`（0.20，写 `Control Panel\Desktop` 的
    `SCRNSAVE.EXE` 屏保注册表值，要求路径 ±260 字符内有写入动作，只读查询
    不误报）、`defense_rdp_enable`（0.22，同时出现启用 RDP 的
    `fDenyTSConnections=0` 注册表写入与放行远程桌面/3389 的防火墙规则，
    单改注册表或写回 1 不误报）、`credential_wifi_dump`（0.22，
    `netsh wlan show profile ... key=clear` 导出明文 Wi-Fi 密码，普通
    `netsh wlan show profile` 不误报）；Rust 与 Python 回退实现同步，定向
    测试 147 项通过。本轮 release DLL 2,454,016 字节。
  - 第十一轮 Rust/Python 占用与规则优化：信号目录（`_SignalDef` 与全部
    `_SIGNALS`）拆到按需加载的 `dreamav/scan/scripts_signals.py`，`scripts.py`
    通过模块 `__getattr__` 保持兼容导入；干净脚本零命中的 Rust 快路径不再导入
    `scripts_signals`（实测导入 `scripts` 后及干净扫描后 `scripts_signals` 与
    `scripts_fallback` 均未加载，首次命中信号才按需加载），命中脚本与公开
    `SIGNAL_WEIGHTS/FAMILIES/ROLES` 访问语义不变。Rust `Ctx.kind` 从 `String`
    改为借用 `&'a str`，每次根脚本扫描与解码载荷扫描都省去一次类型标签堆分配。
    新增三条规则：`ps_process_injection`（0.34，脚本内联代码同时出现 3 个及以上
    进程注入原语：OpenProcess/VirtualAllocEx/WriteProcessMemory/CreateRemoteThread/
    QueueUserAPC/SetThreadContext/Nt* 等，仅两个原语或普通 Add-Type 不命中）、
    `defense_lsa_ppl_disable`（0.24，写 `Control\Lsa` 将 RunAsPPL/RunAsPPLBoot
    置 0，要求路径+写入+零值近邻共存，查询或写回 1 不误报）、
    `defense_powershell_logging_disable`（0.18，写 PowerShell
    ScriptBlockLogging/ModuleLogging/Transcription 策略并将 Enable* 置 0，
    查询或写回 1 不误报）；Rust 与 Python 回退实现同步，Rust 全量 66 项单测、
    定向 pytest 148 项通过。本轮 release DLL 2,458,624 字节（较上轮 +4,608 字节）。
  - 第十二轮规则与热路径优化：`credential_dump` 扩展识别 `MiniDumpWriteDump` 与
    `lsass` 近邻（C#/PowerShell P/Invoke 直接转储 LSASS，转储其他进程不命中）；
    新增 `credential_ssh_key_steal`（0.24，复制/打包 `.ssh` 下
    id_rsa/id_ed25519/id_ecdsa/id_dsa 私钥到临时/公共目录或压缩包/上传目标，
    `.pub` 公钥与 ssh-keygen 生成不命中）、`persist_com_hijack`（0.24，写 COM
    CLSID 的 InprocServer32/LocalServer32 且目标指向临时/公共目录或脚本宿主，
    查询或指向 Program Files 的常规注册不命中）、`bitsadmin_notify_exec`
    （0.26，bitsadmin `/SetNotifyCmdLine` 配置下载完成通知命令，普通
    `/transfer` 不命中）。Python `_script_result_from_evidence` 增加零证据快路径，
    不再创建去重集合、排序与证据组合临时列表。Rust 与 Python 回退同步，Rust
    全量 67 项单测、定向 pytest 149 项通过。本轮 release DLL 2,462,208 字节
    （较上轮 +3,584 字节）。
  - 第十三轮 Rust 零拷贝与规则优化：Rust 新增 `SharedStr<'a>`（借用/Arc 共享二态），
    根脚本已是纯 ASCII 小写且无需 Base64 遮蔽、BAT/PowerShell 还原时，
    `low`/`rule`/`compact` 三份视图全部直接借用原文，4MB 小写脚本不再产生整段
    小写副本；需要遮蔽时 `lowercase_owned_arc` 直接在已分配 String 上原地转小写，
    少一次完整副本与分配；`find_base64_blobs` 改用 `any` 提前短路，不再对整个
    大脚本求最长行。新增三条规则：`credential_gpp_cpassword`（0.26，`cpassword`
    与 SYSVOL/Groups.xml/Get-GPPPassword 近邻 600 字节内共存，普通文本中的
    cpassword 不命中）、`defense_defender_definitions_remove`（0.22，MpCmdRun
    同行 140 字节内出现 `-RemoveDefinitions`，`-SignatureUpdate` 不命中）、
    `lolbin_wmic_xsl`（0.28，wmic 同行 220 字节内 `/format:` 指向 http(s) 或
    `.xsl`，`/format:csv` 等常规格式不命中）；Rust 与 Python 回退同步，Rust
    全量 69 项单测、定向 pytest 150 项通过。本轮 release DLL 2,464,768 字节
    （较上轮 +2,560 字节）。
  - 第十四轮新增两条规则：`uac_bypass_installutil`（0.20，InstallUtil 同一行内
    关闭控制台日志 `/LogToConsole=false` 且带 `/U` 开关，普通卸载与无 `/U`
    调用不命中）、`persist_office_startup`（0.22，Excel `XLSTART`、Word
    `STARTUP` 或 Outlook `VbaProject.otm` 路径所在行同时有复制/写入/下载保存动作，
    只读查询、删除或普通文档复制不命中）；Rust 与 Python 回退同步，Rust 全量
    70 项单测、定向 pytest 151 项通过。本轮 release DLL 2,465,792 字节
    （较上轮 +1,024 字节）。

## 管道协议（v2，兼容 v1）

所有整数均为小端。

### 请求

v1（旧 Provider 仍在用，broker 兼容接收）：

| 字段 | 大小 | 说明 |
| --- | --- | --- |
| magic | 4 | `DAM1` |
| version | 4 | `1` |
| contentLen | 4 | 脚本字节数，上限 8 MiB |
| nameLen | 4 | 名称 UTF-8 字节数，上限 1024 |

v2（当前 Provider）：

| 字段 | 大小 | 说明 |
| --- | --- | --- |
| magic | 4 | `DAM2` |
| version | 4 | `2` |
| contentLen | 4 | 脚本字节数，上限 8 MiB |
| nameLen | 4 | 内容名 UTF-8 字节数，上限 1024 |
| appLen | 4 | 宿主应用名 UTF-8 字节数，上限 1024 |
| flags | 4 | 见下表 |
| session | 8 | AMSI session（`Notify` 路径为 0） |
| 跟随段 | — | 一次性连续写入：`content` + `name` + `app`（name/app 为 UTF-8 字节） |

v2 请求总长为 32 字节固定头 + `contentLen + nameLen + appLen` 字节。

| 标志位 | 值 | 含义 |
| --- | --- | --- |
| `FLAG_CONTENT_TRUNCATED` | `0x1` | 超大脚本只发送了首尾采样，非完整内容 |

v1 请求总长为 16 字节固定头 + `contentLen + nameLen` 字节；解析端按头部长度
严格限界，name 截断至 1024 字节，兼容旧 Provider。

### 响应（`DAMR`，20 字节）

| 字段 | 大小 | 说明 |
| --- | --- | --- |
| magic | 4 | `DAMR` |
| version | 4 | 随请求版本回应：v1 回 `1`，v2 回 `2` |
| status | 4 | `0=NOT_DETECTED`，`1=DETECTED`，`2=ERROR` |
| score | 4 | `score × 1000` 的整数（0–1000，对应 0.0–1.0） |
| reasonLen | 4 | 后续 `reason` 的 UTF-8 字节数，上限 4096 |

`reason` 为可选诊断文本（截断至 4096 字节）；v1/v2 响应布局相同。

### Broker 并发、缓存与超时

| 参数 | 值 | 说明 |
| --- | --- | --- |
| `SCAN_TIMEOUT_S` | 1.5 s | 单次引擎扫描超时，超时返回 `ERROR`（不阻断） |
| `CLIENT_READ_TIMEOUT_S` | 4.0 s | 管道客户端读/发包超时 |
| `MAX_CLIENTS` | 16 | 并发客户端上限 |
| `SCAN_WORKERS` | 8 | 扫描线程池大小 |
| `SCAN_QUEUE_FACTOR` | 2 | 等待队列上限 = `8 × 2 = 16` |
| `CACHE_MAX_ENTRIES` | 1024 | 结果缓存条目上限 |
| `CACHE_TTL_S` | 300 s | 缓存 TTL |
| `PIPE_BUFFER_BYTES` | 256 KiB | 管道缓冲区 |

- 扫描队列有界：饱和时立即回 `ERROR`（reason 提示“AMSI 扫描队列繁忙，未阻断”），
  并计入 `counts.saturated`，不会无限堆线程或让宿主长时间等待。
- 排队扫描超时被取消后会释放 pending 槽位；`epoch` 防止 broker 重启后旧任务误减计数。
- 缓存键为 `(sha256(content), name.lower()[:260])`；相同内容+名称+非截断标记可命中
  `cached:true`。截断内容仍会记录原始 `sha256` 与 `flags`。
- 事件 `on_event` 与 `last_hit` 包含：`app_name`、`session`、`client_pid`（通过
  `GetNamedPipeClientProcessId` 获取）、`flags`、`truncated`。
- `status()` 字段包括：`protocol_version=2`、`compat_protocol_versions=[1,2]`、
  `max_content_bytes`、`max_name_bytes`、`max_app_bytes`、`scan_timeout_s`、
  `scan_queue_limit`、`pending_scans`、`counts`（含 `saturated`/`truncated`）等。
- 提供 `clear_cache()` 供运行期主动清空结果缓存。

### 脚本字节归一化

`normalise_script_bytes` 会在送入 YARA/引擎前识别 UTF-16LE/BE（含 BOM 与无 BOM），
转为 UTF-8；支持奇数长度与末尾半个码元容错，短至 8 字节的 UTF-16 无 BOM 脚本也会
归一化，避免因编码绕过检测。可打印字符比例门槛为 0.85/0.9，非文本二进制不走该
转换，避免破坏原始 PE 特征。

## 原生 Provider 行为

- 同时支持 `Scan(IAmsiStream*)` 与 `Notify(buffer, length, contentName, appName)`；
  读取 `AMSI_ATTRIBUTE_CONTENT_SIZE`、`CONTENT_NAME`、`APP_NAME`、`SESSION`，
  `Notify` 路径以 `session=0` 上报。
- **大脚本不跳过**：内容超过 8 MiB 时，取头部 4 MiB + 尾部 4 MiB 拼接（共 8 MiB）
  并置 `flags=FLAG_CONTENT_TRUNCATED`，既覆盖头部载荷也覆盖尾部追加逻辑。`Scan`
  路径通过 `IAmsiStream::Read` 分块读取；`Notify` 路径直接从调用缓冲区采样。
- **进程内缓存**：128 项、TTL 120 秒、`SRWLOCK` 保护；key 覆盖内容+名称+应用名+
  flags+长度，只缓存 clean/detected 结果。同一进程重复执行同一脚本可绕过管道往返。
- **时间预算**：连接预算 250 ms，整体 I/O 预算 2000 ms（broker 的 1.5 s 扫描超时
  先于 Provider 预算返回明确 `ERROR`）。broker 不可用时约 250 ms fail-open。
- **内存与安全性**：C++ 编译带 `/utf-8 /GS /guard:cf`，链接带
  `/DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /guard:cf`；请求一次写入，缓冲区与长度
  受上限约束，进程内异常/分配失败按 fail-open 处理。

## 构建

```powershell
powershell -ExecutionPolicy Bypass -File amsi\build-amsi.ps1 -Configuration Release

# 测试机可附加自签名测试证书（不是生产签名）
powershell -ExecutionPolicy Bypass -File amsi\build-amsi.ps1 `
  -Configuration Release -SignCertificateThumbprint <40位指纹>
```

产物：`bin\amsi\Release\DreamAVAmsiProvider.dll`。构建脚本自动探测最新 Windows SDK
的 `um\x64\amsi.lib`（回退 `10.0.26100.0`），编译后通过 `dumpbin /exports` 校验
四个必需导出；缺少任一导出则构建失败。

## 安装（管理员）

```powershell
powershell -ExecutionPolicy Bypass -File amsi\install-amsi.ps1 `
  -DllPath (Resolve-Path bin\amsi\Release\DreamAVAmsiProvider.dll)

# 启动 broker（保持运行；可在另一个提权窗口）
.\.venv\Scripts\python.exe -m dreamav amsi serve

# 卸载
powershell -ExecutionPolicy Bypass -File amsi\install-amsi.ps1 -Unregister
```

`install-amsi.ps1` 会：

1. 创建 `%ProgramData%\DreamAV\AMSI\`，用 `icacls` 设置严格 ACL（移除继承；
   `SYSTEM`/`Administrators` 完全控制，`Users` 仅读取执行，使用 SID 避免本地化名称）；
2. 以 staged copy + 原子移动方式复制 DLL 并校验 SHA-256；
3. 调用 `regsvr32` 注册 COM CLSID / `InProcServer32`（`ThreadingModel=Both`）；
4. 写入 `HKLM\SOFTWARE\Microsoft\AMSI\Providers\{7D3E5C2A-9B4E-4A42-9C3D-6F1A2B8C4D51}`，
   并回读校验 Provider 键与 `InProcServer32` 默认值等于目标 DLL 路径；
5. 卸载时反注册 COM、尽力删除 Provider 键、DLL 与空目录。

这些键位于 HKLM，必须管理员权限。安装脚本不启动 broker、不修改 PowerShell 策略。
当前实现中 `regsvr32` 需要能加载 DLL，若 DLL 正被宿主进程占用，卸载删除可能失败，
脚本会明确报告而不是静默成功。

## 验证

```powershell
# 诊断直连：不经过 Provider，直接让引擎扫描脚本内容
.\.venv\Scripts\python.exe -m dreamav amsi scan C:\path\suspicious.ps1

# 查看 Provider 注册（管理员）
reg query "HKLM\SOFTWARE\Microsoft\AMSI\Providers" /s
reg query "HKLM\SOFTWARE\Classes\CLSID\{7D3E5C2A-9B4E-4A42-9C3D-6F1A2B8C4D51}\InProcServer32"
```

自动化测试：

- `tests/test_amsi_broker.py`：v2 元数据/事件/status、v1 兼容、队列饱和
  fail-open、排队超时释放 pending、`clear_cache`、高置信信号/组合、无扩展名脚本
  fallback 分析、引擎工厂异常返回 `ERROR`。
- `tests/test_amsi_api.py`：API 启停与扫描。
- `tests/test_amsi_encoding.py`：UTF-16LE/BE、奇数尾字节、短 UTF-16 归一化。
- `tests/test_scripts_nonpe_guard.py`：非 PE 脚本检测回归（含 `http_object` 对
  VBS `http.Open "GET"` 无括号调用的识别）。
- `tests/test_script_rules_refinement.py`：规则整理与融合回归（82 项）：字符串
  片段合并/转义还原、编码命令前缀简写/冒号形式/变量回溯与多载荷、UTF-16BE
  Base64、`[char]` 混淆、注册表劫持/启动目录写入/rundll32 脚本宿主/ScriptBlock
  与裸 Function 解码、WMI 只读枚举不误报、AMSI 高置信规则表一致性、
  Rust/Python 一致性、直通脚本/字节级 C ABI 与旧链路一致性及 `engine_scanner`
  回退链。

本轮已执行（Rust 单测 58 项通过；定向脚本/AMSI 测试集）：

```text
pytest -q tests/test_script_rules_refinement.py tests/test_scripts_nonpe_guard.py \
  tests/test_amsi_broker.py tests/test_amsi_api.py tests/test_amsi_encoding.py \
  tests/test_js_script_scan.py tests/test_installer_script_scan.py tests/test_nonpe_formats.py
144 passed
```

原生 Provider 本轮用临时 in-process harness（`LoadLibraryW` + `DllGetClassObject` +
mock `IAmsiStream`，连接本地测试 broker，不写注册表）验证了：

- `Scan` / `Notify` 的 clean 返回 `AMSI_RESULT_NOT_DETECTED=1`、恶意内容返回
  `AMSI_RESULT_DETECTED=32768`；
- v2 元数据（`app_name`、`session=0x123456789`、`client_pid`、`flags`）正确到达
  broker；
- 进程内缓存：同进程连续两次 `Notify` 第一次触发 broker 扫描、第二次 0 ms 且
  broker 只收到一次事件；
- 9 MiB 脚本首尾采样（`flags=1`、`bytes=8388608`）：尾部载荷检出耗时约 62 ms；
- broker 未启动时 Provider 约 250 ms 返回 `NOT_DETECTED`（fail-open）。

2026-12-12 管理员注册后做过早期版本真机宿主验证（测试后已卸载）：PowerShell 5.1
实际加载旧版 Provider，恶意探针退出码 1 并报 `ScriptContainedMaliciousContent`，
良性脚本退出码 0；并据此修复了 UTF-16LE 脚本归一化。该记录对应旧版 DLL，本轮
未重新执行 HKLM 注册安装与 PowerShell 宿主实测。

## 边界（重要）

- **不是 PPL/ELAM**。AMSI Provider 是用户态 COM DLL；在受保护进程中加载仍受
  Windows Code Integrity 的 antimalware signing level 约束，测试证书不授予
  Microsoft 的 PPL/ELAM 签名。
- **覆盖范围**：已验证 x64 Windows PowerShell 5.1 的进程内加载（早期版本）与
  x64 mock `IAmsiStream` / `Notify` 路径（本轮）；不覆盖 WOW64/x86、WSH、Office
  VBA，也不声称已在本轮做过整机注册验证。
- **大脚本采样边界**：9 MiB 脚本若恶意载荷只位于中部（头 4 MiB 与尾 4 MiB 之外），
  当前首尾采样不会看到它；这是 8 MiB 上限下“覆盖头尾、避免跳过等于放行”的已知
  取舍。`large-mid` harness 已验证该边界返回 clean（`flags=1`）。
- **进程内缓存粒度**：以内容+名称+应用名+flags+长度为 key，最多 128 项 / 120 秒；
  同一进程内内容相同但名称不同会重新扫描，不会互相污染结果。
- **部署状态**：broker 仍是 `amsi serve` 前台进程（GUI 也有启停入口），当前未
  自动安装为 Windows 服务；Provider 未注册时不会生效，broker 未运行时 fail-open。
- Provider 由脚本宿主加载，受宿主完整性/签名策略影响；如果宿主拒绝加载，需要在
  Code Integrity/安全日志中查原因，不能靠修改注册表强行绕过。