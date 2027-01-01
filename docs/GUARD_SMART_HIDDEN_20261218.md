# 隐藏 PowerShell 智能判断 v2（2026-12-18）

> 基于火绒论坛帖《建议7.0大版本增加“智能判断”模式》的方法论：
> 父进程有效数字签名信誉、操作进程有效数字签名信誉、执行命令安全性、目标
> 注册表敏感度综合打分，低于阈值放行。
> <https://bbs.huorong.cn/thread-158357-1-1.html>
>
> 本轮不是再加一条静态白名单，而是修复 v1 的误放行/误报漏洞，并让结论在默认
> Guard 配置下真正覆盖 System32 的 `powershell.exe`。

## 1. v1 的主要问题（审计确认）

| 问题 | 例子 | v1 结果 |
|---|---|---|
| 智能放行吞掉其它命令规则 | 隐藏 PowerShell 执行 `net localgroup administrators X /add`、`sc config mpssvc start= disabled`、`certutil -decode`、`reg save HKLM\SAM`、`Set-MpPreference -Disable...` | `smart_allowed` 只检查敏感动作规则，其它规则全部被忽略 |
| 隐藏窗口参数缩写漏检 | `-windowsty Hidden`、`-windowstyl Hidden`、`-w hi`、`-w hid`、`ps.exe -w hidden` | 无 `cmd.ps_hidden` 事件 |
| 编码参数缩写漏检 | `-encod`、`-encodedc`、`-encodedco`、`Start-Process ... -ArgumentList '-EncodedCommand',...` | 编码规则不命中；部分场景智能分数 0 直接放行 |
| 非字面量/非普通文件路径 | `& $env:PAYLOAD`、`& ('I'+'nvoke-Expression')`、`-fi ...`、`-File $env:TEMP\x.ps1`、`-File \\server\share\x.ps1`、`Start-Process $env:TEMP\a.exe` | 关键字/路径正则匹配不到，分数低于阈值 |
| 行续接/反引号拆分 | `Set-MpPreference \`` 换行 `-DisableIOAVProtection $true`、`schtasks` 换行 | 行内正则在换行处截断 |
| 只读命令前缀误判为安全 | `Get-ChildItem ...; Remove-Item C:\Windows -Recurse -Force`、`Get-Process \| Stop-Process -Name lsass` | v1 只看首个 cmdlet，前后分号/管道未区分 |
| 只读字面量误报 | `Get-Content C:\Logs\iex.log`、`Select-String ... -Pattern 'mimikatz'`、`Write-Output 'Invoke-Expression'` | 参数文本里的关键字被当成执行证据（v2 硬因子） |
| 常用运维管道误报 | `Get-Service -Name ContosoAgent \| Restart-Service`（taskhostw） | v2 中途版本把所有“只读前缀 + 非只读管道”都当 mixed 前缀 |
| 回调内同步签名 I/O | `_remember_smart_hidden` 内同步 `evaluate_caller(exe/parent)`，触发 WinVerifyTrust、整文件哈希、catalog 读取，甚至写签名缓存 | 阻塞进程轮询/ETW 回调线程 |
| 系统 PowerShell 不进入 `_on_process` | 默认 `include_system_processes=false`，ProcessWatcher 在行为回调后跳过 System32 | 智能判断只对复制到用户目录的 powershell 生效，正常系统 powershell 没有事件 |
| 注册表敏感度只做整串关键字 | `$k = Get-Item 'HKCU:\...\Run'; $k.Del\`ete()`、`Set-ItemProperty -Path $k ...`、带空格的 `Windows NT\CurrentVersion\Winlogon` | 路径/变量/空格/反引号导致漏报；也可能把只读 Run 查询误当持久化 |

## 2. v2 实现

### 2.1 只允许放行 `cmd.ps_hidden` 自身

- `dreamav/guard/rules.py` 新增 `match_command_rules()` / `RuleSet.match_commands()`，返回**全部**命中的已启用命令行规则。
- `Guard._command_rule_context()` 返回 `(展示/处置规则, cmd.ps_hidden, 其它规则, 敏感动作规则)`；其它规则优先展示，敏感动作优先处置。
- `smart_allowed` 仅当：
  - `cmd.ps_hidden` 已启用且命中；
  - **没有任何其它命令规则命中**（编码、下载、删卷影、关闭安全服务、管理员组变更、证书解码、注册表蜂巢导出、Defender 修改等）；
  - 无敏感动作规则命中。
- 事件里的 `smart.overridden_by_rule` 记录覆盖智能放行的规则 ID，便于审计。

### 2.2 参数/混淆归一化

- 隐藏窗口：`HIDDEN_POWERSHELL_PATTERN` 覆盖 `-WindowStyle`、`-windowsty`、`-windowstyl`、`-w` 等无歧义前缀以及 `Hidden/hi/hid/hidd/hidde/hidden` 值前缀；支持 `powershell.exe`、`pwsh.exe`、改名 `ps.exe`、`-w h`、带引号值；普通 `Normal/Maximized` 不命中。
- 编码参数：`ENCODED_SWITCH_PATTERN` 由 `encoded`、`encodedcommand`、`encodedarguments` 的全部前缀加 `ec` 别名生成，覆盖 `-e/-en/-enc/-encod/-encoded/-encodedc/-encodedco/-EncodedArguments`；允许参数被单/双引号、逗号包裹（`-ArgumentList '-EncodedCommand',<b64>`）。
- 归一化 `_deobfuscate()`：先把反引号/^ 后换行合并成空格，再反复去掉单词字母之间的反引号/^；风险正则与注册表分析都在归一化后的文本上执行。
- `-Command` 脚本文本改用**保留内部引号**的原始切片解析；遇到 `-File/-f/-fi/-fil` 不再凭文件名降分。
- `-Command -`（标准输入脚本）、变量/表达式 call operator（`& $env:X`、`& ('I'+'nvoke-Expression')`）、`Start-Process $env:TEMP\a.exe` 均作为硬证据。
- `-File` 指向 `%TEMP%/%APPDATA%/%PUBLIC%/Downloads/Desktop/Documents/ProgramData`、`$env:TEMP` 等环境变量或 UNC 路径，作为 `user_script` 硬证据；已验证的 msiexec/taskhostw/services 等安装器/服务上下文且仅 `user_script` 一个硬证据时允许一次例外（安装器临时脚本场景）。
- 持久化补充：`schtasks /create`、`Register/New/Set-ScheduledTask`、`sc create`、`New-Service`、复制/写入 Startup/Start Menu 的 lnk/ps1/exe/bat/cmd/vbs/js/url。

### 2.3 命令语义与只读例外

- `_body_kind()` 返回 `safe / mixed / unknown`：
  - `safe`：整条 `-Command` 只由只读 cmdlet 的简单管道组成（含 `Get-ChildItem/Get-Process/Get-Service/Get-Content/Get-ItemProperty/Select-String/Write-Output/Start-Sleep` 等白名单），且无分号/换行/反引号/子表达式/调用运算符/重定向/花括号；
  - `mixed`：语句分隔符（`;`、换行、`&&`、`||`）把只读前缀与后续非只读命令拼接，加 +3 嫌疑分；
  - 普通运维管道（`Get-Service X | Restart-Service`）不按 mixed 处理，由 `state_change` 等具体因子计分。
- `safe` 命令跳过参数文本类风险因子（`iex`、`download`、`mimikatz`、`tamper` 等），但宿主级 `encoded/bypass` 仍检查；因此读取 `C:\Logs\iex.log`、在日志里搜索 `mimikatz`、`Write-Output 'Invoke-Expression'` 不会误报。
- 硬证据（强制告警，不因父进程/系统签名降分洗白）：编码参数、下载、IEX/Invoke-Expression/Invoke-Command/ScriptBlock::Create、Base64、反引号/字符异或混淆、关闭 Defender/防火墙/清日志、删除卷影/磁盘/启动配置、凭据转储、计划任务/服务/启动目录持久化、静默导入注册表、`-Command -`、动态调用、终止 LSASS/CSRSS/Winlogon/Defender 等关键进程、用户可写/环境变量/UNC 脚本、敏感注册表写入。
- 普通计分项：下载/编码等之外，`bypass` +1、`state_change` +2、只读脚本 -1、混合只读前缀 +3、远程 URL/UNC +2、`Start-Process` 用户目录 +2 等。

### 2.4 进程/父进程信任（不再在回调里阻塞）

- `judge_hidden_powershell` 接受 `process_trust` / `parent_trust`，优先使用 Guard 的 `trust.evaluate` 结论（系统/发布者/不可信/冒牌/用户可写/签名原因）；输出字段包含 `process_trust`、`parent_trust`、`canonical_powershell_path` 等，均 JSON 可序列化。
- 规范路径只做**精确路径**匹配（`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`、`SysWOW64` 同名、Program Files PowerShell 7）；不再用路径子串信任，`C:\Users\...\windows\system32\...`、`D:\Windows\...`、`powershell.exe.bak` 都不算。
- 不可信/冒牌/用户可写进程 +4；非 Microsoft 签名进程 +2；已验证系统/Publisher 进程 -1；普通规范路径未取得签名结论仅弱降 -1。
- 父进程：Office/浏览器/脚本宿主/rundll32/dllhost/wsmprovhost 等高风险名称一律 +3；用户可写/不可信父进程 +3，不因名称是 explorer 而降分；已验证系统父进程 -2、签名 Publisher 父进程 -1、规范系统路径 -2、Program Files 内常见父进程 -1；无路径只给名称弱降 -1；名称/路径不一致加 +1 且不使用该路径的签名降分。
- `dreamav/guard/trust.py` 新增 `peek()`：只读内存缓存并 `stat` 当前文件身份，不做 WinVerifyTrust/整文件哈希/写缓存。
- `Guard._remember_smart_hidden()` 只调用 `peek`；未命中时通过独立 `guard-smart-trust` 线程（`_smart_trust_pool`）异步 `evaluate_caller()` 预热，回调线程不等待；停止 Guard 时关闭该线程池。`_smart_trust_pending` 去重、上限 64。
- 结论缓存 `_smart_hidden` 以 `sha256(exe + "\0" + cmdline)` 绑定 PID；消费时摘要不一致即丢弃，防 PID 复用/事件乱序把正常命令的放行套到恶意命令。另有 `_smart_delivered` 标记避免重复事件。

### 2.5 默认 Guard 下覆盖 System32 powershell

- ProcessWatcher 在默认 `include_system_processes=false` 时仍调用行为回调，但不会调用 `_on_process`。v2 在 `_on_process_behavior()` 中：
  - 若 `_on_process` 后续会运行（用户目录/已开启系统进程回调），只缓存结论；
  - 若不会运行（System32 且未开启系统扫描、或位于 data_dir 排除路径），直接调用 `_emit_smart_hidden()` 发出 `allowed`/`observed` 事件，并登记交付摘要，避免重复。
- `on_behavior` 现在在 `behavior_rules=false` 但 `smart_hidden=true` 时也会挂载；关闭 `guard.smart_hidden=false` 恢复“命中即告警”旧行为。
- 规则禁用时不会仅凭智能层发告警；但其它已启用规则仍会在行为回调中被告警。

### 2.6 注册表目标敏感度（语句级 + 变量接续）

- `_registry_targets()` 只把**同一语句**内的写操作与注册表路径绑定；支持单/双引号包裹的带空格路径（`Windows NT\CurrentVersion\Winlogon`、`Image File Execution Options`、`Windows Defender`），空路径被等长空白遮罩，避免截断。
- 敏感键：`CurrentVersion\Run/RunOnce/RunServices`、`Policies\Explorer\Run`、`Winlogon`、`Control\LSA`/`SecurityProviders`、`Microsoft\Windows Defender`、`Image File Execution Options`、`CurrentVersion\Windows`、`Active Setup\Installed Components`、`Policies\System`、`Explorer\Shell Folders`。
- 写操作：`reg add/delete/import/restore/load/unload`、`Set/New/Remove/Rename/Clear/Copy/Move-ItemProperty`、`Set/New/Remove/Rename/Clear/Copy/Move-Item`，以及注册表对象方法 `.SetValue()/.DeleteValue()/.CreateValue()/.CreateSubKey()/.DeleteSubKey()/.DeleteSubKeyTree()/.Delete()`（反引号混淆已归一化）。
- 变量引用：`$k = Get-Item 'HKCU:\...\Run'; $k.Delete()` 或 `$k = 'HKCU:\...\Run'; Set-ItemProperty -Path $k ...` 会沿用紧邻上一条语句的注册表路径（仅限注册表对象方法/`*-ItemProperty`）；读取 Run 后再写普通键不误报。
- 只有写敏感键才 +5 硬证据；只读 `Get-ItemProperty ...\Run` 不加分，普通键写入仅走正常状态变更计分。

### 2.7 评分与阈值

基础 3 分；上述加减分后截断到 `[0,10]`；**低于 4 且无硬因子才放行**。硬因子即使总分被系统/父进程降分压到 4 以下也强制告警。所有理由、贡献项、命中因子、硬因子、进程/父进程信任摘要、注册表目标都写入 `smart.factors`/`smart.reasons`，`silent=True` 的 allowed 仍进入审计日志与时间线。

## 3. 验证

- `tests/test_guard_smart.py` + `tests/test_guard_command_rules.py`：**91 passed**。
- 覆盖：隐藏参数缩写、编码参数全部前缀、被引号/逗号包裹的 `-EncodedCommand`、`ps.exe`、只读管道与链式混合、路径子串不可买信任、冒牌/用户可写进程、父进程名称伪造/路径不一致、Office 高风险父进程、注册表普通读/语句级敏感写/带空格路径/变量 delete 与 set-itemproperty、Defender/卷影/凭据/关键进程硬证据、反引号混淆、安装器临时脚本例外、只读日志/搜索字面量不误报、taskhostw 运维管道不误报、`_on_process` 未调用时默认 Guard 仍发事件、同 PID 不同命令不复用过期放行、回调线程不调用 `evaluate_caller` 等。
- 未做真实企业端点误报率 A/B；结论基于可解释规则与单元/集成测试，不是机器学习概率。

## 4. 仍存在的边界

- 只覆盖 `cmd.ps_hidden` 的智能降误报；编码、下载、其它 LOLBin 等规则照常告警，不由智能层放行。
- 智能层是**用户态事后判断**，不能在内核执行前拦截；`mode=monitor` 仍只记录，`protect+sensitive_action=block` 才会终止命令规则命中的发起进程（且不是所有命令规则都可 block）。
- 签名评估缓存未命中时首个事件只按路径/文件名/可写性给保守结论，后台预热完成后后续事件才使用真实签名；极短命名的父进程可能在读取 parent_exe 前退出，同样按 unknown 处理，不会凭空降分。
- `-EncodedCommand` 即使解码后是只读命令仍会强告警；本轮未引入“可信解码后降级”，避免成为新的绕过面。
- 无法穷尽所有合法/恶意 cmdlet 变体；例如未知变量构造的动态调用仍可能触发告警或依赖其它规则。需要在实际端点事件流上继续调阈值。

## 5. 相关文件

- `dreamav/guard/smart.py`
- `dreamav/guard/core.py`
- `dreamav/guard/rules.py`
- `dreamav/guard/trust.py`
- `tests/test_guard_smart.py`
- `tests/test_guard_command_rules.py`
