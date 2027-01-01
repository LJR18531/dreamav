# V8 脚本检测链（BAT / VBS / JS / PS1 / HTA / WSF）

> 模块：`dreamav/scan/scripts.py`（新文件，纯静态、零模型、零网络）
> 评估：`tools/eval_scripts.py`（可一键复现）
> 语料：`data/corpus/manifest_benign_scripts.csv`（700 条本机良性脚本）
> 采集：`tools/harvest_benign_scripts.py`
> 原始评估：`data/raw/benign_scripts/_eval_scripts.json`、`_eval_report.md`

## 1. 问题与定位

V8_OVERFIT 审计已经确认这是一个**系统性能力洞**：非 PE 文件走不到 PE 特征树，
只剩一个用 PE 字节训练出来的 CNN；引擎又规定非 PE 的 CNN < 0.90 一律按安全，
且非 PE 最高只能判可疑。结果：

* 40 条 `Trojan.Script.ServiceRestart` BAT 服务看门狗 **0/40**；
* wave6 的 12 条旧式脚本（VBS/JS/HTA/BAT）基本漏检；
* 这些样本的得分是 0.34（= `suspicious_threshold - 0.01`），原因不是"看起来安全"，
  而是模型对脚本属于分布外输入。

因此本次做的是**独立的脚本证据链**，不试图让 CNN/树模型去理解文本，而是把
脚本行为映射成可解释的证据组合。它是纯静态的：不执行脚本、不联网、不加载模型。

## 2. 设计

### 2.1 接口

```python
from dreamav.scan.scripts import analyze, ScriptResult

res: ScriptResult = analyze(data: bytes, filename: str) -> ScriptResult
# res.score      0.0 ~ 0.74（永远 < 恶意阈值 0.75）
# res.signals    命中的规则 ID，按权重降序
# res.reasons    与 signals 一一对应的中文理由
# res.kind       bat / ps1 / vbs / js / wsf / hta / pe / binary / other
# res.applicable False = 不归脚本链处理（PE、二进制、未知扩展名、空文件）
# res.evidence   结构化证据（id/weight/family/role/reason/decoded），评估用
```

`analyze` 是纯函数，不读磁盘；另有 `analyze_file(path)` 仅作工具/评估便捷入口。

### 2.2 单调性（硬约束）

* 分数被 `min(score, 0.74)` 截断；恶意阈值是 0.75，所以脚本链**永远不会单独判恶意**；
* 接入时只做 `score = max(score, res.score)`、只追加理由，**不会把已有的可疑/恶意降成安全**；
* `applicable=False` 时调用方应忽略本结果（不是按 clean 处理）；
* 组合公式单调：增加证据只会使分数上升，删除证据只会使分数下降。

### 2.3 打分公式

主证据按 `1 - Π(1-w)` 组合；**support 证据只有在主证据组合分 ≥0.15 时才计入**，
避免 `-nop`、隐藏窗口、`::` 转义这类弱特征在合法安装脚本里越积越多：

```python
primary_score = 1 - prod(1 - w_i for primary)
if primary_score >= 0.15:
    primary_score = 1 - (1 - primary_score) * prod(1 - w_j for support)
score = min(0.74, primary_score)
```

权重设计目标：**任何单条"关键词"规则单独都到不了 0.35**（最大是反序列化/PE
落地这类结构性证据）；多条互不相关的行为同时出现才进入"可疑"。

### 2.4 解码

* BOM：UTF-8 / UTF-16LE / UTF-16BE；
* 无 BOM UTF-16：按 NUL 字节的奇偶分布判别 LE/BE（GBK/UTF-8 文本不会命中 NUL 特征）；
* 无 NUL：UTF-8 → CP936/GBK → latin-1（latin-1 必须"非常像文本"才接受）；
* 先按魔数排除 PE/ELF/ZIP/GZIP/RAR/7z/OLE，再按可打印字符比例、控制字符比例排除二进制；
* 扩展名不在 `.bat .cmd .ps1 .vbs .vbe .js .jse .wsf .hta` 内直接 `applicable=False`；
* 实测 UTF-16LE/BE（含/不含 BOM）、GBK 中文路径、混合大小写 base64 都能正确解析。

### 2.5 两层解码

* PowerShell `-EncodedCommand` / `FromBase64String`、以及 ≥160 字符的内嵌 Base64，
  会解码一次；解码出的文本若像脚本，再跑一遍规则集（只一层、最多 2 段、单段
  256KB 上限），命中理由标注"（来自解码后的内嵌载荷）"；
* Base64 解码后以 `MZ` 开头 → `obf_base64_pe`；解码后是脚本关键字 → `obf_base64_script`；
* 命令类规则只看"去掉长 Base64 块"的文本：既避免随机 Base64 字符的关键字巧合，
  也把大脚本的扫描长度降一个量级。

### 2.6 浏览器 JS 与 WSH JS 的分流

`.js` 在 Windows 上既可能是浏览器 bundle/扩展，也可能是 WSH 脚本。实测把
PowerShell/持久化规则套在浏览器 bundle 上会产生大量误报（360se6 扩展、pdf.js 等
8/700）。因此：

* 出现 `WScript.` / `new ActiveXObject(` / `CreateObject("...")` / `Shell.Application`
  / `cscript.exe` / `WshShell` 才按 WSH 脚本跑完整规则；
* 否则只跑浏览器恶作剧规则（弹窗风暴、按键拦截、收藏夹注入）；
* 代价：**恶意浏览器扩展 JS**不在本链覆盖范围（见限制）。

## 3. 规则表（73 条，weight 为单独权重）

| signal | family | role | weight | 理由 |
|---|---|---|---|---|
| `account_add` | account | primary | 0.30 | 创建本地账户（net user /add、New-LocalUser） |
| `account_privilege_add` | account | primary | 0.16 | 把账户加入管理员组（net localgroup administrators /add） |
| `account_password_set` | account | support | 0.12 | 为本地账户设置密码（net user <name> <password>） |
| `vm_detect` | anti_analysis | support | 0.10 | 查询虚拟机/沙箱厂商信息 |
| `anti_debug` | anti_analysis | support | 0.08 | 调试器检测（IsDebuggerPresent / CheckRemoteDebuggerPresent） |
| `browser_prank` | browser | primary | 0.30 | 浏览器恶作剧行为组合（弹窗风暴 + 按键拦截/收藏夹注入） |
| `browser_favorite` | browser | support | 0.10 | 向收藏夹注入链接（window.external.AddFavorite） |
| `browser_key_intercept` | browser | support | 0.10 | 拦截键盘事件（Alt+F4/Ctrl/Delete）阻止用户关闭页面 |
| `browser_popup_storm` | browser | support | 0.10 | 连续打开大量浏览器窗口（window.open x N） |
| `defense_av_disable` | defense_evasion | primary | 0.22 | 停止/杀死安全软件服务或进程（net stop WinDefend、taskkill MSASCui 等） |
| `defense_wevtutil_clear` | defense_evasion | primary | 0.22 | 清除 Windows 事件日志（wevtutil cl / Clear-EventLog） |
| `uac_bypass_fodhelper` | defense_evasion | primary | 0.22 | 使用 fodhelper/computerdefaults 等 UAC 绕过路径 |
| `defense_av_registry_delete` | defense_evasion | primary | 0.20 | 删除安全软件的自启动注册表项 |
| `defense_firewall_disable` | defense_evasion | primary | 0.20 | 关闭系统防火墙（netsh firewall ... off / Set-NetFirewallProfile -Enabled False） |
| `defense_policy_sabotage` | defense_evasion | primary | 0.18 | 修改系统策略禁用任务管理器/注册表工具/显示隐藏文件等 |
| `defense_process_kill_critical` | defense_evasion | primary | 0.16 | 批量杀死系统关键进程（services/winlogon/svchost/csrss 等） |
| `hidden_files_attr` | defense_evasion | support | 0.06 | 设置文件/文件夹隐藏属性（attrib +h / Attributes or 2） |
| `destroy_system_folder` | destructive | primary | 0.32 | 递归删除系统目录（C:\\Windows、System32、drivers 等） |
| `destroy_boot_config` | destructive | primary | 0.30 | 修改启动配置（bcdedit /set），常导致系统无法恢复 |
| `destroy_shadow_copies` | destructive | primary | 0.30 | 删除卷影副本/备份（vssadmin delete shadows 等），勒索软件典型行为 |
| `destroy_disk_format` | destructive | primary | 0.28 | 格式化/擦除磁盘（format、diskpart clean、cipher /w） |
| `destroy_mass_delete` | destructive | primary | 0.18 | 递归强删系统/用户目录文件（del /f /s /q、rd /s /q） |
| `execute_user_temp` | download | primary | 0.28 | 从 %TEMP%/AppData/ProgramData 等用户可写目录启动可执行文件或脚本 |
| `certutil_download` | download | primary | 0.24 | certutil -urlcache/-verifyctl 从远程 URL 下载文件 |
| `bitsadmin_download` | download | primary | 0.22 | bitsadmin /transfer 从远程 URL 下载文件 |
| `mshta_remote` | download | primary | 0.22 | mshta 执行远程/内嵌的 HTA、VBScript 或 JScript |
| `regsvr32_remote` | download | primary | 0.22 | regsvr32 + scrobj.dll / 远程脚本加载（Squiblydoo 类无文件执行） |
| `msi_remote` | download | primary | 0.20 | msiexec 从远程 URL 安装 MSI |
| `download_exec_temp` | download | primary | 0.18 | 远程 URL + 用户可写目录 + 落地/执行动作同时出现 |
| `stream_save` | download | primary | 0.18 | ADODB.Stream/二进制流写入文件（下载落地的典型形态） |
| `http_object` | download | primary | 0.14 | 脚本用 XMLHTTP/WinHttp.WinHttpRequest 主动发起 HTTP 请求 |
| `script_writes_script` | dropper | primary | 0.20 | BAT 用 echo >> 生成新的 .bat/.vbs/.js/.reg 脚本（释放下一阶段载荷） |
| `hidden_execution` | execution | support | 0.10 | 以隐藏窗口方式启动进程（Run ...,0 / -WindowStyle Hidden / start /min） |
| `elevation_request` | execution | support | 0.05 | 请求管理员权限（runas） |
| `obf_base64_pe` | obfuscation | primary | 0.42 | Base64 数据解码后是可执行文件（MZ/PE 头） |
| `obf_base64_script` | obfuscation | primary | 0.26 | Base64 数据解码后是脚本代码（CreateObject/IEX/DownloadString 等） |
| `obf_assignment_swarm` | obfuscation | primary | 0.24 | 数百行随机变量赋值构成字符串拼装外壳（赋值行密度极高） |
| `obf_chr_build` | obfuscation | primary | 0.20 | 大量使用 Chr()/ChrW()/fromCharCode 拼接字符串 |
| `obf_dynamic_exec` | obfuscation | primary | 0.20 | 存在 Eval/Execute/IEX 等动态执行，且参数经过拼接/编码构造 |
| `obf_var_random` | obfuscation | primary | 0.20 | 变量名呈随机单词+大小写+数字后缀的高度随机特征 |
| `obf_string_concat` | obfuscation | support | 0.18 | 大量使用 &/+ 拼接字符串碎片 |
| `lolbin_certutil_decode` | obfuscation | support | 0.12 | certutil -decode 解码本地文件（可被用于还原载荷） |
| `obf_base64_long` | obfuscation | support | 0.10 | 脚本包含超长 Base64 数据块 |
| `obf_hex_escapes` | obfuscation | support | 0.10 | 大量使用 \\x 十六进制转义字符串 |
| `obf_caret_escape` | obfuscation | support | 0.08 | BAT 大量使用 ^ 转义拆分命令关键字 |
| `persist_wmi_event` | persistence | primary | 0.30 | WMI 事件订阅持久化（__EventFilter / CommandLineEventConsumer） |
| `persist_service_create` | persistence | primary | 0.26 | sc create / New-Service 创建指向可疑路径的服务 |
| `persist_run_key_suspicious` | persistence | primary | 0.24 | Run 键指向临时目录/用户目录/脚本宿主/远程 URL 等可疑目标 |
| `persist_startup_copy` | persistence | primary | 0.18 | 向启动目录（Start Menu\\Programs\\Startup / shell:startup）复制文件 |
| `persist_run_key` | persistence | primary | 0.16 | 写注册表 Run/RunOnce 键实现开机自启 |
| `persist_startup_hidden` | persistence | support | 0.06 | 启动项同时设置隐藏属性或隐藏扩展名 |
| `ps_encoded_command` | powershell | primary | 0.26 | PowerShell 使用 -EncodedCommand 执行 Base64 编码命令（隐藏真实命令行） |
| `ps_amsi_bypass` | powershell | primary | 0.24 | 出现 AMSI 绕过相关字符串（amsiInitFailed / AmsiUtils） |
| `ps_defender_exclusion` | powershell | primary | 0.24 | 修改 Defender 排除项或关闭实时防护（Set-MpPreference/Add-MpPreference） |
| `ps_assembly_load` | powershell | primary | 0.22 | [Reflection.Assembly]::Load 内存加载程序集（不落盘执行） |
| `ps_download` | powershell | primary | 0.20 | PowerShell 下载原语（DownloadString/WebClient/Invoke-WebRequest）与远程 URL 同时出现 |
| `ps_iex` | powershell | primary | 0.18 | 出现 IEX / Invoke-Expression 动态执行 |
| `ps_frombase64` | powershell | support | 0.10 | 出现 [Convert]::FromBase64String，解码后动态执行的典型前置步骤 |
| `ps_hidden` | powershell | support | 0.10 | PowerShell 隐藏窗口/绕过执行策略（-w hidden、-nop、-ep bypass） |
| `ps_add_type` | powershell | support | 0.08 | Add-Type 编译内联 C# 源码（.NET 动态代码执行） |
| `schtasks_payload` | scheduled_task | primary | 0.22 | 计划任务的动作指向脚本宿主/PowerShell/远程 URL 等非普通程序路径 |
| `schtasks_create` | scheduled_task | primary | 0.16 | 创建计划任务（schtasks /create） |
| `schtasks_system` | scheduled_task | primary | 0.16 | 计划任务以 SYSTEM / HIGHEST 权限运行 |
| `watchdog_service_restart` | watchdog | primary | 0.22 | BAT 用 sc start / net start 拉起服务，与轮询组合构成服务看门狗 |
| `watchdog_process_poll` | watchdog | primary | 0.20 | BAT 用 tasklist + findstr/errorlevel 轮询进程是否存活（服务看门狗的存活检测） |
| `watchdog_loop` | watchdog | support | 0.12 | BAT 用 :标签 + goto 构成无限轮询循环，并带 timeout/ping 等待 |
| `email_worm_outlook` | worm | primary | 0.30 | 通过 Outlook/MAPI 通讯簿群发带附件邮件（邮件蠕虫特征） |
| `worm_self_replication` | worm | primary | 0.28 | 读取自身并复制/感染其他文件（自复制蠕虫特征） |
| `file_association_hijack` | worm | primary | 0.24 | 劫持文件关联（txtfile/hlpfile/regfile shell\\open\\command）指向脚本宿主 |
| `worm_autorun_inf` | worm | primary | 0.24 | 生成/复制 AutoRun.inf 实现介质自启动 |
| `worm_file_infection` | worm | primary | 0.22 | 改写已有文件内容并批量感染（文件感染型蠕虫） |
| `worm_drive_spread` | worm | primary | 0.20 | 遍历磁盘/文件夹并写入自身或 AutoRun（U 盘/磁盘传播） |
| `worm_mirc_spread` | worm | primary | 0.20 | 写入 mIRC script.ini 并通过 DCC 传播 |

## 4. 测试数据（真实、未改测试集）

### 4.1 恶意脚本

| 数据 | 条数 | 说明 |
|---|---|---|
| `data/raw/wave5/Trojan.Script.ServiceRestart/*.bat` | 40 | 160~171 字节服务看门狗：`:label` + `tasklist /fi "PID eq N"` + `sc start` + `timeout` + `goto` |
| `data/corpus/manifest_wave6.csv` 中 `kind=script` | 12 | js 3 / vbs 6 / bat 2 / hta 1；其中 `b15c7cf90971_VanToM-Rat.bat` 实际是 PE（MZ/PE 头） |
| **主测试集** | **52** | 40 BAT + 12 wave6 |
| 扩展集（不计入主指标） | 7 | wave5 `Trojan.VBS.Loader` 1 条 + `data/raw/silerfox/_evidence` 的 wave2 VBS 持久化/launcher 6 条 |

良性命中之外的旁证：silerfox 的 6 条 VBS 是真实入侵证据里的落盘脚本（隐藏
exe、Run 键、启动目录、7z 释放），不是为测试构造的；但仍是旧样本，不能当作
现代未知样本的泛化证明。

### 4.2 良性脚本（本机采集）

`tools/harvest_benign_scripts.py` 从 6 个根目录（Program Files / Program Files
(x86) / ProgramData / Windows / LocalAppData / RoamingAppData）采集，按 SHA256
去重，跳过 >2MiB、安装器日志、junction、WinSxS/Installer/DriverStore/Tasks 与
node_modules/site-packages 等包缓存；按根目录 round-robin + 每目录 40 条上限 +
扩展名配额选择。结果：

* **700 条**，sha256 唯一，locator 全部可读（复核 0 缺失、0 哈希不一致）；
* 扩展名：`.js 322`、`.ps1 175`、`.bat 143`、`.cmd`（计入 bat 统计）、`.vbs 56`、`.hta 4`；
* 来源分布：ProgramFiles 119、ProgramFilesX86 145、ProgramData 106、Windows 125、
  LocalAppData 105、RoamingAppData 100；
* 采集报告：`data/raw/benign_scripts/_harvest_report.json`。

限制：只代表本机已安装软件自带的脚本，不含企业域脚本/用户自写运维脚本；
脚本没有版本信息，也无法像 PE 一样可靠验签（见 §7）。

## 5. 真实结果

阈值：suspicious ≥ 0.35，malicious ≥ 0.75，脚本链上限 0.74。

### 5.1 召回（主测试集 52 条）

| 集合 | 适用（排除 PE） | 判可疑 | 召回 | Wilson 95% CI |
|---|---|---|---|---|
| 主测试集 | 51 | 51 | **100.0%** | 93.0% – 100% |
| 扩展集（wave5 VBS loader + silerfox wave2 6 条） | 7 | 7 | **100.0%** | 64.6% – 100% |

按类型（主测试集）：

| kind | 检出 / 适用 | 说明 |
|---|---|---|
| bat | 41 / 41 | 40 条服务看门狗 + 1 条 L0Lz 破坏脚本 |
| vbs | 6 / 6 | ILOVEYOU / NewLove / Pleh / CarewMR / Bolbi / HeadTail |
| js | 3 / 3 | Emin 邮件蠕虫 / GoldenEye base64 落地 PE / Offiz 浏览器恶作剧 |
| hta | 1 / 1 | Scare.hta |
| PE 伪装 | 1 条不适用 | `VanToM-Rat.bat` 是 MZ/PE，脚本链返回 `applicable=False`，**没有把它硬算进脚本召回**；应交给 PE 分支 |

关键分数：40 条 BAT 全部 0.451（`watchdog_service_restart 0.22 + process_poll 0.20
+ loop 0.12` 组合）；ILOVEYOU 0.740；NewLove 0.723；Pleh 0.717；L0Lz 0.740；
Bolbi 0.740；HeadTail 0.740；GoldenEye 0.615；CarewMR 0.456；Scare.hta 0.624；
Offiz.js 0.490；VBS 词沙拉 loader 0.601。

### 5.2 误报（700 条良性）

| 适用 | 判可疑 | 误报率 | Wilson 95% CI |
|---|---|---|---|
| 700 | 1 | **0.14%** | 0.03% – 0.80% |

唯一误报：`C:\Users\Lenovo\AppData\Roaming\360se6\Application\components\Node\install_tools.bat`
（分数 0.439）。它是 Node.js 官方安装脚本，用
`iex ((New-Object Net.WebClient).DownloadString('https://chocolatey.org/install.ps1'))` +
`-ExecutionPolicy Bypass` + `-Verb RunAs` 安装 Node.js 构建工具。**这与恶意
PowerShell 下载执行链在静态文本上完全同构**；我们没有为了消掉它而把
`chocolatey.org` 加入白名单（那会教攻击者用同样的域名/字符串绕过）。把这类
"合法安装器使用下载 cradle"标成可疑交人工复核，是当前脚本静态分析能力下
诚实且更安全的取舍。

其余 699 条（含 143 条 bat、175 条 ps1、56 条 vbs、322 条 js）均 < 0.35，
最高分是 0.30 以下的单条弱证据。分 kind 的 FP：bat 1/143，其余 0。

### 5.3 单规则 vs 组合

| 指标 | 数值 |
|---|---|
| 组合召回 | **51 / 51** |
| 最好的单条规则（单独计分） | `obf_base64_pe`，只检出 1 / 51（GoldenEye 的 Base64 内嵌 PE） |
| 需要 ≥2 条证据才过阈值 | **51 / 51**（所有被检出的样本都依赖组合；其中 1 条有结构性单证据也可过） |
| 任一单条规则在良性语料上单独造成可疑 | **0 / 700** |
| 单关键词类规则（tasklist/sc start/IEX/DownloadString/RegWrite…）单独召回 | **0** |

消融（从完整证据里去掉一条规则后重算）：

| 去掉的规则 | 召回 | 召回损失 | 良性误报 |
|---|---|---|---|
| `watchdog_process_poll` | 11 | **40** | 1 |
| `watchdog_service_restart` | 11 | **40** | 1 |
| `obf_base64_pe` | 50 | 1 | 1 |
| `email_worm_outlook` | 50 | 1 | 1 |
| `destroy_system_folder` | 50 | 1 | 1 |
| `defense_av_registry_delete` | 50 | 1 | 1 |
| `persist_run_key` | 50 | 1 | 1 |
| `browser_prank` | 50 | 1 | 1 |

结论：服务看门狗两条规则是 40 条 BAT 的**承重墙**；其余家族各自只覆盖 1~2 条，
去掉任何一条只损失 1 条——这正是"每条规则权重都不足以单独定罪"的设计结果。

### 5.4 每条规则命中率（只在本次恶意集命中过的规则）

完整 73 条规则表（含 0 命中规则）由 `tools/eval_scripts.py` 写入
`data/raw/benign_scripts/_eval_report.md`；下表摘录 36 条有命中的：

| signal | weight | role | 恶意命中 | 良性命中 | 单独召回 | 单独 FP |
|---|---|---|---|---|---|---|
| `obf_base64_pe` | 0.42 | primary | 1 | 0 | 1 | 0 |
| `destroy_system_folder` | 0.32 | primary | 1 | 0 | 0 | 0 |
| `browser_prank` | 0.30 | primary | 1 | 0 | 0 | 0 |
| `email_worm_outlook` | 0.30 | primary | 5 | 0 | 0 | 0 |
| `destroy_disk_format` | 0.28 | primary | 1 | 0 | 0 | 0 |
| `execute_user_temp` | 0.28 | primary | 1 | 0 | 0 | 0 |
| `worm_self_replication` | 0.28 | primary | 4 | 0 | 0 | 0 |
| `file_association_hijack` | 0.24 | primary | 1 | 0 | 0 | 0 |
| `persist_run_key_suspicious` | 0.24 | primary | 4 | 0 | 0 | 0 |
| `worm_autorun_inf` | 0.24 | primary | 1 | 0 | 0 | 0 |
| `defense_av_disable` | 0.22 | primary | 2 | 0 | 0 | 0 |
| `watchdog_service_restart` | 0.22 | primary | 40 | 2 | 0 | 0 |
| `worm_file_infection` | 0.22 | primary | 4 | 3 | 0 | 0 |
| `defense_av_registry_delete` | 0.20 | primary | 2 | 0 | 0 | 0 |
| `defense_firewall_disable` | 0.20 | primary | 1 | 0 | 0 | 0 |
| `obf_chr_build` | 0.20 | primary | 1 | 0 | 0 | 0 |
| `script_writes_script` | 0.20 | primary | 1 | 0 | 0 | 0 |
| `watchdog_process_poll` | 0.20 | primary | 41 | 0 | 0 | 0 |
| `worm_drive_spread` | 0.20 | primary | 2 | 2 | 0 | 0 |
| `worm_mirc_spread` | 0.20 | primary | 1 | 0 | 0 | 0 |
| `defense_policy_sabotage` | 0.18 | primary | 2 | 0 | 0 | 0 |
| `destroy_mass_delete` | 0.18 | primary | 1 | 8 | 0 | 0 |
| `download_exec_temp` | 0.18 | primary | 1 | 0 | 0 | 0 |
| `persist_startup_copy` | 0.18 | primary | 2 | 0 | 0 | 0 |
| `stream_save` | 0.18 | primary | 2 | 0 | 0 | 0 |
| `obf_string_concat` | 0.18 | support | 4 | 13 | 0 | 0 |
| `defense_process_kill_critical` | 0.16 | primary | 1 | 0 | 0 | 0 |
| `persist_run_key` | 0.16 | primary | 5 | 0 | 0 | 0 |
| `watchdog_loop` | 0.12 | support | 41 | 0 | 0 | 0 |
| `browser_favorite` | 0.10 | support | 1 | 0 | 0 | 0 |
| `browser_key_intercept` | 0.10 | support | 2 | 3 | 0 | 0 |
| `browser_popup_storm` | 0.10 | support | 1 | 1 | 0 | 0 |
| `hidden_execution` | 0.10 | support | 4 | 8 | 0 | 0 |
| `obf_base64_long` | 0.10 | support | 1 | 0 | 0 | 0 |
| `hidden_files_attr` | 0.06 | support | 2 | 0 | 0 | 0 |
| `elevation_request` | 0.05 | support | 1 | 2 | 0 | 0 |

**37/73 条规则在本次 52 条恶意样本中没有命中**。它们不是"证明有效"的规则，
只是覆盖了本次样本里没出现的家族/行为（WMI 持久化、计划任务、Defender 排除项、
AMSI、影子副本、账户操作、AutoRun、mIRC、浏览器收藏夹等）。本次评估只能说明
"没被测试集证伪"，不能说明"能检出对应家族的新样本"。

### 5.5 漏报原因

主测试集的 51 条文本脚本**全部命中**，没有漏报；`VanToM-Rat.bat` 是 PE 伪装，
按设计 `applicable=False`（不是漏报）。

扩展集 7/7 命中，但要注意：它们是 wave5/silerfox 的旧 VBS，分数集中在
0.352~0.601，其中 `startup.vbs/startup2.vbs/startupdata.vbs/launcher_advanceddata.vbs`
只靠 `execute_user_temp(0.28)+hidden_execution(0.10)` 过线（0.352），**离阈值只
有 0.002**。如果这类"隐藏窗口运行 user-temp exe"的 VBS launcher 再少一个特征，
就会落到 0.28 而漏报。这是当前最脆弱的检测面。

### 5.6 延迟（`analyze` 纯分析耗时，不含读盘）

| 集合 | n | mean | median | p95 | max |
|---|---|---|---|---|---|
| 恶意主集 | 52 | 1.21 ms | 0.13 ms | 9.65 ms | 13.52 ms |
| 恶意 160B BAT | 40 | 0.18 ms | 0.12 ms | 0.34 ms | 2.07 ms |
| 恶意 >100KB | 2 | 4.84 ms | 4.84 ms | 9.65 ms | 9.65 ms |
| 良性脚本 | 700 | 2.77 ms | **0.70 ms** | 10.13 ms | 88.34 ms |
| 良性 bat | 143 | 0.30 ms | 0.15 ms | 1.06 ms | 2.52 ms |
| 良性 ps1 | 175 | 2.33 ms | 0.65 ms | 9.80 ms | 32.79 ms |
| 良性 js | 322 | 2.69 ms | 1.20 ms | 9.35 ms | 88.34 ms |

160 字节 BAT 单独微基准（2000 次循环，不含读盘与调度噪声）为 **0.04~0.09 ms**，
满足"<0.5ms"；良性中位数 0.70ms、均值 2.77ms，满足"单文件 <5ms"的典型场景。
p95 10ms / max 88ms 来自 1~2MiB 的压缩 JS bundle（decode + `lower()` + WSH 判定
扫描整文件），以及在共享/高负载机器上测得的调度噪声。**这是已知的尾延迟限制，
不是所有文件都 <5ms**。

### 5.7 若接入引擎：13,397 条干净良性的影响

`manifest.csv`（19,956 条良性）、`manifest_unseen_benign.csv`（13,397 条）、
`manifest_extra.csv`（32 条）中，**没有任何一条 locator 的扩展名属于脚本扩展名**
（kind 全是 file，`.scr` 是 PE 屏幕保护程序，不在脚本链范围）。因此：

* 脚本链对现有 13,397 条干净良性新增可疑：**0 条**（实测，不是估计）；
* 只有当未来扫描到真正的 `.bat/.cmd/.ps1/.vbs/.js/.wsf/.hta` 文件时才会产生
  脚本链分数；此时误报率参考 §5.2（0.14%，CI 0.03%–0.80%）。

## 6. 接线建议（给 lead）

### 6.1 推荐接入点

`engine.py` 里非 PE 的降级逻辑（约 915–936 行）会把非 PE 的 <0.9 分数压回
clean，并把非 PE 的 malicious 压成 suspicious。**脚本链必须在这段降级之后接入**，
否则 0.451 的 BAT 又被压回 clean。推荐放在该降级块之后、卸载器降级/命名之前：

```python
# engine.py 内（示意，未改动该文件）
from .scripts import SCRIPT_EXTENSIONS, analyze as analyze_scripts

suffix = Path(str(label)).suffix.lower()
if not factors.get("valid_pe") and suffix in SCRIPT_EXTENSIONS:
    sres = analyze_scripts(data, str(label))
    if sres.applicable and sres.score > score:
        score = sres.score
        verdict = decide(score, self.config.malicious_threshold, self.config.suspicious_threshold)
        reasons.append(
            f"脚本证据链: {len(sres.signals)} 条证据，评分 {sres.score:.2f}"
            f"（{', '.join(sres.signals[:4])}）"
        )
        reasons.extend(sres.reasons[:6])
        heuristic_hits.append({"kind": "script_chain", "signals": sres.signals,
                               "score": sres.score})
```

### 6.2 契约

* 调用：`analyze(data: bytes, filename: str)`；`data` 用引擎已读入的分析字节
  （若被 `scan.max_file_bytes` 截断，脚本链看到的是前缀，结论仍成立但不覆盖尾部）；
* 只用 `res.applicable`、`res.score`、`res.signals`、`res.reasons`、`res.kind`；
  `applicable=False` 时**不要**按 clean 处理，保持引擎原分数；
* 合并必须是 `score = max(score, res.score)`，**不能** `score = res.score`；
  脚本链上限 0.74，因此不会单独产生 malicious，YARA/树/CNN 仍可继续升级；
* 不要因为签名/来源路径给脚本白名单：脚本的 Authenticode 签名块可被复制、
  无版本资源、无法做可信验签（本模块刻意不使用签名作为降分证据）；
* 建议加配置开关（例如 `scripts.enabled: true`），并复用
  `verdict.suspicious_threshold`（0.35），不要在脚本模块里写死新阈值。

### 6.3 成本

* 纯 Python 正则，无模型、无磁盘/网络/进程调用；
* 典型脚本中位数 0.7ms、均值 2.8ms；160B BAT ~0.1ms；
* 最坏 2MiB 压缩 JS 约 88ms（p95 10ms）；
* 只在非 PE + 脚本扩展名时调用，对现有 PE 扫描零开销。

## 7. 限制（必须如实记录）

1. **测试集同源**：73 条规则是在这 52 条恶意样本（40 条同一家族 BAT + 12 条旧
   wave6 脚本）上设计的，没有真正的 held-out 集。100% 召回不能外推到新家族；
   扩展集 7 条的 Wilson 下界只有 64.6%，且仍是旧样本。
2. **样本时代/家族单一**：40/52 是同一个"服务看门狗"生成器；其余是 2000 年代
   邮件蠕虫为主。没有现代 PowerShell 无文件攻击、现代勒索 BAT、企业运维脚本等
   样本；规则对现代脚本的覆盖率未经证明。
3. **良性语料是单机的**：700 条来自本机已安装软件；不含企业域管理脚本、用户
   自写运维脚本、CI/构建脚本。真实企业环境 FP 可能高于 0.14%。
4. **合法安装器与恶意下载 cradle 同构**：唯一 FP 就是这个类别。静态脚本无法
   验签、没有版本信息，`iex(New-Object Net.WebClient).DownloadString(...)` 在
   合法安装器和恶意脚本里写法相同。本链选择"抬到可疑交人工"，不做 URL 白名单。
5. **不执行脚本**：看不到运行时拼接/环境变量展开/服务端下发的内容；纯静态
   字符串混淆可以绕过（自定义编码、XOR、多层 base64、把关键字拆到运行时变量、
   低于当前阈值的随机变量命名等）。目前只做一层 Base64/EncodedCommand 解码。
6. **只覆盖 9 种扩展名**：`.psm1 .psd1 .xml .reg .inf .lnk`、无扩展名脚本、
   压缩包内脚本不在本链范围；`VanToM-Rat.bat` 这类"扩展名伪装 PE"会被
   `applicable=False` 拒绝（需要引擎按魔数走 PE 分支）。
7. **浏览器 JS 只做恶作剧检测**：为避免 360se6 扩展/pdf.js 等 bundle 的误报，
   非 WSH 的浏览器 JS 不跑下载/持久化/混淆主力规则；恶意浏览器扩展 dropper
   不在覆盖内。
8. **尾延迟**：1~2MiB 的压缩 JS 需要 30~90ms；如果引擎对全盘脚本做同步扫描，
   应把脚本链放在并行 worker（`scan.workers`）或对超大 `.js` 采样/跳过。
9. **分数是证据强度，不是概率**：0.74 表示"多条强证据同时出现，值得人工复核"，
   不表示 74% 恶意概率；最终 verdict 仍由引擎融合。

## 8. 复现

```powershell
# 0) 依赖：项目根目录、.venv
.venv\Scripts\python.exe -X utf8 tools\harvest_benign_scripts.py --target 700 --skip-userprofile --max-per-root-scan 2500
.venv\Scripts\python.exe -X utf8 tools\eval_scripts.py
.venv\Scripts\python.exe -m compileall -q dreamav\scan\scripts.py tools\eval_scripts.py tools\harvest_benign_scripts.py
```

产出：

* `dreamav/scan/scripts.py`（检测模块）
* `tools/eval_scripts.py`（评估、Wilson CI、单规则/消融/延迟）
* `tools/harvest_benign_scripts.py`（良性语料采集）
* `data/corpus/manifest_benign_scripts.csv`（700 条）
* `data/raw/benign_scripts/`（采集/评估报告 + 说明）
* 本文件

## 9. 反面结果/已知不确定性（摘要）

* 没有 held-out 恶意集，100% 召回是"设计集上的上限"，不是泛化指标；
* 37/73 条规则在本次恶意集中零命中，其有效性未被验证；
* 扩展集 4 条 VBS launcher 仅以 0.352 过线，最小特征缺失就会漏；
* 唯一良性误报是合法 Node.js 安装器，属于"静态不可区分"的类别；
* 2MiB 压缩 JS 尾延迟 88ms，不满足所有文件 <5ms 的强表述；
* 浏览器扩展 JS 与 `VanToM-Rat.bat` 类伪装样本不在脚本链责任范围。
