# R3/R0 防护强化：能力、验证与和卡巴斯基的真实差距

> **2026-12-18（0.37.1）当前更新**：DreamAVKernel **0.13.15** 移除 `ExAllocatePool2`
> （Win10 1507+ 可加载），self-PPL 与内核线程终止改为保留 ABI 的 `STATUS_NOT_SUPPORTED`
> 安全桩（不再改 EPROCESS 私有字段/调用未公开例程），Guard 将 self_ppl 标为
> `supported=false` 并跳过 watchdog 复核；ETW-TI sidecar 因此不可用。关联引擎/Guard 做
> 注入防御与误报收敛（PID 创建时间纳入会话与去重、自访问排除、LSASS 仅读取判 T1003.001、
> 单独 APC/线程上下文降为 medium/65、自动处置/R0 阻止前核对双方身份），审计日志补齐
> 空闲 flush、错误/丢弃计数、重开竞争保护和 `important` 模式 threat/memory 留盘。
> 详见 [`DREAMAV_0.37.1_20261218.md`](DREAMAV_0.37.1_20261218.md)；下方 0.36.0 及更早
> 记录中的 self-PPL/线程终止生效描述为历史状态。

> 目标：把 R3 行为链、R0 关键进程句柄保护和检测规则继续做强，同时明确
> **不能因为代码里出现了某个能力就宣称“和卡巴斯基一样”**。

## 0. 0.36.0 更新（2026-12-18）：自保护增强 + 规则继续扩充

> 本节为当前状态；下一节 0.35.0 与下文 1.x/2/3 为历史阶段记录。

- **SHA-256 内容完整性基线（自保护 v2）**：`SelfProtectionMonitor` 为受保护文件记录
  SHA-256（≤64 MiB，分块读取；`self_protection.hash_files` 默认 true，可关），
  周期性复核能发现“同大小 + 恢复 mtime”的内容替换，报
  `文件内容被修改（SHA-256 变化）`；读取失败报“无法校验文件内容”。状态新增
  `hash_files/hashed_files/hash_limit_bytes`。默认清单在项目目录/数据目录外自动加入
  真实存在的 `config.json` 与 `data/guard/vulnerable_drivers.json`（Guard 自身不写它们，
  被改会削弱保护策略/哈希名单）。R3 仍是写后检测，不冒充写前拦截。
- **R0 自保护/策略 watchdog 复核与自动恢复**：`Guard._verify_r0_self_protection()` 按
  `self_guard_interval`（默认 5s，CLI `--self-guard-interval`）检查并恢复：
  self-PPL（验证 `0x31/7/7`，被清后重设）、关键进程句柄保护（模式/回调/数量/PID 变化，
  LSASS 重启后登记新 PID）、漏洞驱动策略（enabled/block_count/hash_count 与预期不符时
  重下完整名单）、R0 阻止模式（被切 monitor 时恢复 block）、注册表写前规则
  （`protected_keys=0` 时重新同步）。恢复成功发 `verdict=high`、`reapplied=true` 事件，
  `r0_self_guard.components` 计数；相同失败组合只告警一次。仅复核本次已成功启用的能力。
- **真机验证** `evidence/guard_driver/self_guard_20261218-204236.json`
  （`tools/self_guard_probe.py --interval 1`，Kernel 0.13.14 + WFP/Filter 运行）：
  独立 R0 客户端模拟外部操作后，内核状态为 self-PPL `0x00/0/0 applied=false`、
  `protected_processes=0/disabled`、驱动策略 `enabled=false/block_count=0`、模式 `monitor`；
  下一轮 watchdog 自动恢复为 self-PPL `0x31/7/7 applied=true`、`protected_processes=2`、
  驱动策略 `enabled=true/block_count=35/hash_count=3064`、模式 `block`，
  `r0_self_guard.checks=2/reapplied=1`，`last_reapplied=[self_ppl,key_process,
  driver_policy,r0_mode]`。同一探针中同大小/同 mtime 篡改临时受保护文件被
  `self_protection/observed` 以 `SHA-256 变化` 捕获，恢复原内容后校验归零；
  Guard.stop 后清理到哈希 0、策略 disabled、句柄保护 0。
- **规则继续增强：122 条命令规则 / 33 条敏感动作**（0.35 为 118/21）：
  - 新增 `cmd.bitlocker_disable`（`manage-bde -off`）、`cmd.bitlocker_protector_delete`
    （`manage-bde -protectors -delete/-deleteall`）、`cmd.fsutil_setzerodata`
    （`fsutil file setzerodata`）、`cmd.eventlog_disable`（`wevtutil sl /e:false`、
    `sc stop/config eventlog`、`net stop eventlog`、`Stop-Service/Set-Service eventlog`）；
  - 将 8 条已有高破坏/反取证规则提升进敏感动作：`cmd.wevtutil_clear`、
    `cmd.fsutil_usn_delete`、`cmd.cipher_wipe`（并修复 `/w:<dir>` 冒号形式）、
    `cmd.icacls_system_acl`、`cmd.takeown_system`、`cmd.auditpol_clear`、
    `cmd.schtasks_security_task`、`cmd.vssadmin_shadowstorage_shrink`；
  - 全部仍 `action=alert`：默认只告警；仅 `mode=protect` + `sensitive_action=block`
    才在检测并核对 PID 映像后终止调用进程（观察后处置，不是执行前拦截）；新规则均有
    正例和良性对照（`manage-bde -status`、`wevtutil qe`、`fsutil usn queryjournal`、
    `cipher /?`、`auditpol /get`、`wevtutil sl /e:true` 等不命中）。
- **仍存在的边界**：test-signed 开发驱动（需 test signing/关闭 Secure Boot）；self-PPL
  非官方 PPL/ELAM；watchdog 是用户态周期复核（窗口 ≤ 配置间隔，不能对抗内核级攻击者）；
  SHA-256 仅对 ≤64 MiB 文件，大文件退回 size/mtime；未做 Driver Verifier/soak/HVCI/重启后验证。

## 0. 0.35.0 更新（2026-12-18）：哈希无上限 + 主动防御实用化 + 首次运行安装

> 本节是当前状态；下文 1.x/2/3 节保留 0.32/0.33 阶段的历史记录（如“105 条规则”、
> “WFP 验证后删除服务”），不代表 0.36.0 的当前数量或运行状态（见上一节）。

- **漏洞驱动哈希表无固定上限**：DreamAVKernel 0.13.14 将固定数组改为分页池分块链表
  （1016 条/块，无总容量上限），新增 `0x81D BEGIN` / `0x81E ADD` / `0x81F COMMIT`；
  `max_hashes=0` 表示无固定上限。旧 `0x81C` 对 ≤1024 条保持兼容。分块上传期间旧表
  继续拦截，COMMIT 原子切换。
- **全量真实名单**：`driver-blocklist update` 聚合并真实抓取微软 WDAC 与 LOLDrivers，
  2026-12-18 缓存去重后 **3064 条 SHA-256**（微软 829 + LOLDrivers 2237，重叠 2），
  不再截断；Guard 启动会把全部 3064 条下发内核。
- **真机验证**：`driver_hash_20261218-201636.json` 中 3065 条（3064 + 探针）下发后
  `hash_count=3065, max_hashes=0`，位于索引 3064 的探针哈希被内核拒绝；暂存未提交时
  旧表仍有效；清空后恢复。`guard_real_20261218-201751.json` 中真实 Guard 启动下发
  3064 条并同时启用 self-PPL（`0x31/7/7`）与 LSASS+自身句柄保护（2 个），停止后清理。
- **命令行规则 105 → 118 条，其中 21 条敏感动作**：新增引导扇区写入、格式化、diskpart
  脚本、PowerShell 擦盘、物理盘打开/原始写、mountvol 删除、卷卸载、账户口令/策略篡改、
  绕过密码策略、禁用 WinRE/系统还原；覆盖卷影删除、wbadmin 备份删除、bcdedit、安全模式、
  恢复禁用等。新增 `sensitive_action=alert|block`（默认 `alert`）：仅 `mode=protect` 且
  `block` 时，对已确认映像未复用的命中调用进程执行终止（`process/blocked`），属于
  **R3 观察后处置，不是执行前拦截**；不会把 cmd/PowerShell 等解释器加入 R0 永久阻止名单。
- **关键进程句柄保护接入 Guard/CLI/UI**：`--key-process-protection [--key-process-name ...]
  [--no-key-process-self]`；默认保护 `lsass.exe` 并把 Guard 自身 PID 纳入保护；仅登记
  System32 下真实进程；退出时 `protect_system_processes(enable=False, clear=True)`。
  GUI 有开关并需确认；真机 `key_process_20261218-201714.json` 登记后
  `protected_processes=1`、禁用清空后归零。对象回调仅削减部分句柄权限，不是 PPL/ELAM。
- **self-PPL 默认随 Guard 启动**：`self_ppl` 默认 `true`（`--no-self-ppl` 可关）；仅在
  R0 可用时对当前 Guard 进程调用 `set_self_protection(True)` 并查询真实 `applied`，
  成功发 `system/self_ppl`；停止时恢复。`self_ppl_20261218-201706.json` 真机确认
  0x31/7/7、非特权 helper 打开 `PROCESS_TERMINATE` 被拒（WinError 5）、关闭后恢复；
  **这是实验性 self-only 字节修改，不是 Microsoft 官方 PPL/ELAM 授权**，只保护调用方进程。
- **WFP 驱动实用化接入（0.35.0 / 1.1.0 历史）**：Guard 的 IP 临时封禁/解封走 `dreamav/network/wfp_backend.py`：
  DreamAVWfp `ready` 时使用内核 ALE callout（`backend=dreamav-wfp-callout`，key
  `callout:<id>`），旧实现否则回退 Windows 防火墙并记录后端。此 Guard 独立路径仍与
  网络控制面板区分。2026-12-18 真机
  `wfp_backend_20261218-201651.json`：驱动 1.1.0/ABI 2 `ready=true`，`block()` 生成
  callout 规则且可见，`unblock()` 后规则消失。WFP 只做 ALE 授权，不是包内容检测。
- **首次运行安装指引**：`guard` 首次运行自动询问（非交互/`--yes`/`--install-drivers` 语义见
  CLI 文档），同意后请求 UAC 并在管理员进程安装三组件；GUI 主动防御页顶部新增状态卡片 /
  安装按钮 / 暂不 / 刷新；`onboard status|apply` 可手动检查/安装。安装成功后进入实用预设
  （`vulnerable_driver`、`r0_block`、`key_process_protection`、`lateral_defense`、
  `bruteforce_defense`、`self_ppl`），`sensitive_action` 仍默认 alert、`r0_registry_block`
  不自动开启。2026-12-18 本机真实 `onboard apply` 后三组件全部就绪且运行；
  `data/guard/onboarding.json` 记录 `components={kernel,wfp,filter}=true`。
- **边界**：测试签名开发驱动（需 test signing、关闭 Secure Boot），非 WHQL/正式分发；
  self-PPL 非官方 PPL/ELAM；哈希拦截只覆盖服务 ImagePath 写入、文件不可读 fail-open；
  未做 Driver Verifier/soak/HVCI/重启后状态；敏感动作/行为链/网络关联仍是 R3 检测后处置。

## 1. 本轮实际新增

### 1.1 R3 父子链行为规则

新增 [`dreamav/guard/behavior.py`](../dreamav/guard/behavior.py)，10 条规则：

| 规则 | 父进程 | 子进程 | 默认严重度 |
|---|---|---|---|
| `behavior.office_shell` | Word/Excel/PowerPoint/Outlook 等 | cmd/PowerShell/mshta/rundll32 等 | critical |
| `behavior.browser_shell` | Chrome/Edge/Firefox 等 | shell/LOLBin | high |
| `behavior.archive_shell` | WinRAR/7-Zip/Bandizip 等 | shell/LOLBin | high |
| `behavior.script_host_shell` | wscript/cscript/mshta/rundll32/regsvr32 | PowerShell/cmd 等 | high |
| `behavior.system_host_shell` | services/svchost/WMI/taskhost/dllhost | PowerShell/cmd 等 | high |
| `behavior.lsass_shell` | lsass | shell/LOLBin | critical |
| `behavior.winlogon_shell` | winlogon | shell/LOLBin | critical |
| `behavior.reader_shell` | Acrobat/Foxit/Sumatra 等 PDF 阅读器 | shell/LOLBin | critical |
| `behavior.installer_shell` | msiexec/setup/install | shell/LOLBin | medium |
| `behavior.userdir_child` | Office/浏览器/阅读器/安装器 | 任意子程序（子路径在 AppData/Temp/Public/Downloads） | high |

- `ProcessWatcher` 现在把父 PID/父进程名和新进程一起上报；**System32 子进程
  也会进入行为链检查**（扫描回调仍按 `include_system_processes` 过滤）。
- 默认 `behavior_action="alert"`，只产生 `process / observed` 事件。
- 只有用户显式选择 `suspend`/`terminate` 且 Guard 处于 `protect` 模式时，才
  挂起/结束**子进程**；用户信任的进程不会自动处置。
- 管理员且随包 sidecar 可用时，R3 进程启动监控优先走实时 ETW
  `Microsoft-Windows-Kernel-Process`；否则回退用户态 `psutil` 轮询（默认 1s）。
  两者都不是内核回调，仍存在“进程已创建才看到”的窗口。
### 1.1.1 多步行为关联（System Watcher 式）

新增 [`dreamav/guard/correlator.py`](../dreamav/guard/correlator.py)：

- ETW-TI 15 秒会话窗：远程分配 + 写入 = 注入准备；再出现 APC/线程上下文 =
  注入执行链（T1055）；远程 RWX/可执行保护、远程 APC、线程上下文单独成链；
  LSASS 读/写/分配/APC 直接按凭据窃取（T1003.001）。
- 父子链 + 命令行：Office/PDF/浏览器/压缩包拉起 shell，且命令行命中编码
  PowerShell、下载、远程脚本等规则时，合并成一条组合攻击链，而不是两条
  互不相关的告警。
- 命令行 + TI：调用方近期有 LSASS 转储等 critical 命令，再出现跨进程内存
  操作时并入同一判定链。
- 120 秒去重、状态有上限；默认只告警，`protect` + 显式
  `behavior_action=suspend/terminate` 时处置**判定为不可信的调用方**。

### 1.1.2 调用方信任：按文件身份，不按目录（0.32.1）

原先「系统目录调用方只告警」等于给攻击者留了后门：把样本复制进
`C:\Windows\System32`（或 `Windows\Temp`）就能绕过自动处置。0.32.1 新增
[`dreamav/guard/trust.py`](../dreamav/guard/trust.py)：

| 调用方 | 判定 | 自动处置 |
|---|---|---|
| System32 内 catalog 哈希签名 / Microsoft 嵌入式签名通过 | `system`（系统映像） | 否，只告警 |
| System32 内未签名、签名损坏、`Windows\Temp` 等可写目录 | `untrusted`（冒牌） | `protect` + 显式动作时处置 |
| System32 内签名副本改名（`OriginalFileName` 不符且原文件存在） | `untrusted`（T1036.005） | 同上 |
| 系统目录外有效签名（Chrome/Discord 等） | `publisher` | 否，只告警 |
| 其他未签名程序 | `untrusted` | 同上 |

- 进程启动时异步判定系统目录映像，命中输出
  `behavior.system_dir_impostor`（critical），计入 `impostor_events`；处置前
  校验 PID 未复用。该判定独立于 `behavior_rules` 开关。
- 真机复现：改名 `cmd.exe` → `System32\dreamav_renamed_probe.exe` 并启动，
  Guard 记 `observed` → `terminated`，对照组真正的 `cmd.exe` 不受影响。
- 边界：签名副本本身仍可能是被滥用的白程序（LOLBin）；这类程序位于用户
  可写目录时按不可信处理，但位于正常安装目录时不自动结束，只保留行为链
  告警。这是为了避免误杀会做跨进程操作的正常软件。

### 1.2 R3 命令规则扩充与顺序修复

`dreamav/guard/rules.py` 的命令行规则现为 **105 条**（本轮新增 27 条）：

- certutil 解码载荷、rundll32/regsvr32/mshta 从 Temp/AppData/Public 加载、
  forfiles 执行命令、pcalua、InstallUtil 用户目录、MpCmdRun 删除定义、
  PowerShell 删除卷影副本、计划任务从用户目录导入 XML。
- 修复 `schtasks /create` 通用规则抢在专用规则前面的顺序问题；现在专用规则
  先命中，通用规则兜底。
- 全部仍是 `action=alert`：命令行命中只告警，不自动杀进程；误报边界写在每条
  `note` 里。

### 1.3 R0 关键进程句柄保护（LSASS，opt-in）

新增 [`dreamav/r0/system_protection.py`](../dreamav/r0/system_protection.py)：

- 只接受 basename；只登记真实 `%SystemRoot%\System32` 下的进程，拒绝同名临时目录冒牌进程。
- 默认目标 `lsass.exe`；可传 `--names`，最多 16 个。
- 调用 DreamAVKernel 的 `add_protected_process(pid)` + `set_protection_mode("enabled")`，
  通过对象回调削减其他进程对目标进程的部分句柄权限。
- CLI：

```powershell
# 需要管理员权限 + DreamAVKernel 已加载
python -m dreamav r0 protect-system-processes --action enable --names lsass.exe
python -m dreamav r0 protect-system-processes --action status
python -m dreamav r0 protect-system-processes --action disable --clear
```

- API：`r0_protect_system_processes`、`r0_system_protection_status`。
- GUI R0 面板新增「保护 DreamAV 进程（R0）」/「解除自保护」，对应
  `r0_protect_self`；它保护的是当前 Web 服务进程，不是所有 DreamAV 子进程。
- **这不是 PPL/ELAM**：R0 驱动仍是测试签名；本轮加载验证后服务已删除，默认不加载。
  对象回调也不能防住已取得内核权限的攻击者。启用前应在隔离 VM 验证登录、备份、
  EDR/安全工具兼容性。

### 1.4 AMSI Provider 与 WFP callout

- **AMSI Provider**：新增 `amsi/DreamAVAmsiProvider`（原生 x64 COM DLL，
  `IAntimalwareProvider`/`IAntimalwareProvider2`）和 `dreamav/amsi.py` 用户态
  broker；CLI `python -m dreamav amsi serve`，API `amsi_start/amsi_stop/amsi_status`，
  GUI 主动防御页有 AMSI 卡片。
  - broker 对 `malicious` 或 high/critical YARA 证据返回 DETECTED；suspicious/
    错误/超时不阻断；
  - 2026-12-12 在本机管理员上下文完成注册 + PowerShell 5.1 实测：恶意探针退出 1、
    报 `ScriptContainedMaliciousContent`，良性脚本正常；测试后已卸载，HKLM AMSI
    Provider/CLSID 键已删除；
  - 发现并修复宿主 UTF-16LE 编码：PowerShell 送来的脚本内容先归一化为 UTF-8
    再交给 YARA/引擎；修复前同一宿主路径返回 clean；
  - 未验证 PowerShell 7（本机未安装）、WSH、Office VBA、PPL 宿主；只覆盖 x64。
- **WFP callout**：`driver/DreamAVWfp` 源码已有，本轮重新构建并测试签名；
  InfVerif/Inf2Cat 通过，`DreamAVWfp.sys` SHA256
  `11ABEBFDDBCA0C7572C1096FB29BDD0D6ADE52A2DA753A31270234E48C63AB90`；
  2026-12-12 通过 `pnputil` 安装并启动，`wfp-driver status` 返回
  `loaded=true, ready=true, abi=2, version=1.1.0`，空策略 `stats` 为
  71 classified / 71 continued / 0 blocked；测试后停止、删除服务与 DriverStore 包。
- **ETW**：普通 `Microsoft-Windows-Kernel-Process` 已有两条路径：Guard 在管理员且
  随包 sidecar 可用时走实时 Rust 消费者（毫秒级、失败回退 `psutil`）；ETW 页面仍用
  `logman/tracerpt` 文件式采集。ETW-TI 另走自保护 sidecar：`0x818` 只对 sidecar
  自己写 `0x31/7/7`，用 `--enable-vm-logging` 打开进程级读写日志，再用
  `--keywords 0xAFCCC` 只订阅跨进程事件；Guard 的行为关联引擎消费这些事件。
- **病毒防御 · 内存防护**：默认走 DreamAVKernel 0.13.8 内核扫描（MZ/PE 私有可执行
  映射、deep shellcode 标记、sled），支持灵敏度/仅记录/弹窗/内核结束进程与隔离区备份；
  驱动不可用时显式回退 R3 并标注。它仍不是 PPL/ELAM，也不能在首次执行前拦截；
  只有高置信 MZ/PE 映射触发自动处置，低置信线索只记录。详见
  [`KERNEL_MEMORY_PROTECTION.md`](KERNEL_MEMORY_PROTECTION.md)。
- **PPL/ELAM/ETW-TI**：PPL-like 自保护（self-only `0x31/7/7`）与实验性 ETW-TI
  已落地；官方 PPL/ELAM 信任链仍不在本机实现。见
  [`PPL_ELAM_FEASIBILITY.md`](PPL_ELAM_FEASIBILITY.md)。

### 1.5 主动防御五项补齐（0.33.0）

| 能力 | 实现 | 真机证据 | 边界 |
|---|---|---|---|
| 漏洞驱动拦截 | DreamAVKernel 0.13.12 `0x81A/0x81B/0x81C`；注册表 `ImagePath` 写前拒绝；35 条名称名单 + 路径规则 + 例外 + **1024 条 SHA-256 哈希**（在线更新） | `evidence/guard_driver/driver_hash_20261213-114935.json`：哈希命中拒绝、清空恢复、在线 829 条下发；`driver_block_20261213-102523.json`：名称/路径拦截 | 只覆盖服务 `ImagePath` 写入；哈希读取失败 fail-open；已有内存驱动/直接 `NtLoadDriver` 不覆盖 |
| 暴破攻击防护 | `bruteforce.py` 解析 4625，阈值 5/300s，可选入站封 IP + 到期解封 | `evidence/network_defense/network_defense_20261213-101545.json`：6 次→检测→防火墙规则创建→解封删除 | 依赖“审核登录失败”；轮询式；NAT 后可能误封 |
| 横向渗透防护 | `lateral.py` 关联 5140/5145 + 7045/4698/4697，四条规则，可选封 IP | 同上：5140+7045 → `remote_service_install`、`service_userdir` | 依赖审核策略；7045 无 IP，只能按账号关联，命中率受限 |
| 高置信判定联动 R0 | `r0_block`：关联/冒牌判定中的不可信调用方 → `add_process` + block 模式 | `evidence/guard_driver/r0_block_20261213-102604.json`：受控副本加入名单后启动被拒（WinError 5），对照组正常退出 0 | 只阻止同名映像**后续**启动；当前进程仍靠 R3 处置；系统映像/已签名第三方不加入 |
| 系统加固补齐 | 文件目标 5→8（用户/公共启动、Tasks）；注册表 74→79；**注册表 hardening 子集走 R0 写前阻断**（`r0_registry_block`，76 条含 ControlSet 别名）；`block_new` 落盘后隔离；服务/任务视图改为如实“只告警” | `evidence/guard_driver/r0_registry_20261213-104625.json`：SafeBoot 测试值策略前 OK → 策略后 DENIED（值不存在）→ 停止后 OK；`tests/test_hardening_targets.py`、`tests/test_guard_hardening.py` | 文件目录保护仍是写后回滚/隔离，不是写前阻断（minifilter 多根路径为下一步）；SafeBoot 只快照直接子键 |

- 网络封禁使用 Windows 防火墙 `DreamAV-WFP-*` 规则（WFP 驱动未安装时的现有
  后端），入站、按来源 IP、TTL 到期删除；Guard 停止时也会尝试清理未到期规则。
- 所有新模块默认关闭：`vulnerable_driver`、`r0_block`、`lateral_defense`、
  `bruteforce_defense`；`*_block` 还需第二次显式开启。

### 1.5 规则内容与审计

- `data/rules/dreamav_modern.yar` 新增：
  - `DreamAV_WMI_EventConsumer_Persistence`
  - `DreamAV_UAC_Bypass_Autoelevate`
- 全量规则审计：**10 个文件 / 55 条规则，0 错误 / 1 警告**
  （外部规则 `HVM_Obfuscated_Strings` 的开放上界正则），MZ 门控文件 7 个。
- 继续避免用“规则命中”直接等同于“已拦截”：非 PE 命中只作证据，YARA 硬阻断
  仍要求模型共识（显式 opt-in 的本地高置信规则除外）。

## 2. 为什么现在不能声称“和卡巴斯基一样”

卡巴斯基的“顶级”不是靠一条 YARA 或一个规则列表，而是（下表为 0.32/0.33 阶段记录，0.35.0 更新见第 0 节）：

| 能力 | 卡巴斯基（商业产品形态） | DreamAV 当前真实状态 |
|---|---|---|
| 内核文件/注册表/进程拦截 | WHQL/ELAM 签名驱动、minifilter、Cm/Ps/Ob 回调 | R0 源码 + **测试签名**；已做一次控制驱动/过滤器加载验证后停止并删除服务；无 WHQL |
| 引导期保护 | ELAM 证书/驱动 | **没有** Microsoft ELAM 证书 |
| 受保护进程/PPL | 可注册 PPL、ETW-TI | self-only PPL-like patch + 自保护 ETW-TI 已落地；官方 PPL/ELAM 信任链未实现 |
| AMSI 脚本内存扫描 | 完整 AMSI Provider + 云查 | 原生 Provider/测试签名 + broker；**2026-12-12 PowerShell 5.1 实测拦截后卸载**，仍非 PPL/生产签名 |
| 网络拦截 | WFP callout/NDIS 等 | DreamAVWfp 1.2.0 / ABI 2 已完成 Release 构建、InfVerif、Inf2Cat 和测试签名；本轮未加载或下发限制策略。仅在 ALE 授权层阻止 TCP/UDP 新连接，不逐包过滤、不覆盖其他 IP 协议、不主动断开既有连接；网络面板不回退 Windows 防火墙。旧版 1.1.0 于 2026-12-12 做过空策略检查，2026-12-18 做过 Guard IP 封禁/解封测试 |
| 云信誉/机器学习 | 全球样本、云查、行为沙箱 | 本地模型 + 可选云镜，样本/覆盖率有限 |
| 分发与运维 | WHQL、自动更新、WSC、支持体系 | 未签名/测试模式、无正式分发签名、无独立第三方评测 |

所以 0.35.0 的准确表述是：**“在用户态多步行为关联（ETW-TI 注入链、LSASS 访问、
父子链+命令行）、118 条命令行规则（含 21 条敏感动作及可选观察后终止）、10 条父子链、内核内存扫描/结束、句柄保护、
AMSI Provider 和 WFP callout 上都有可运行实现；ETW-TI 注入准备链已在真机
受控探针中命中。但与卡巴斯基的商业产品形态仍有差距：没有其全球样本/云信誉、
持久化服务化部署和第三方评测，不能声称同级。”**

## 3. 验证与边界

本轮验证：

- 新增 `tests/test_guard_behavior.py`：7 条父子链正例、良性父进程不命中、
  Guard 事件、可选挂起子进程。
- 新增 `tests/test_r0_system_protection.py`：真实 System32 校验、冒牌路径拒绝、
  登记/开启/关闭/部分失败。
- 扩充 `tests/test_guard_command_rules.py`：新规则正例与白样本。
- 扩充 `tests/test_dreamav_yara_rules.py`：WMI/UAC 规则命中与良性回归。
- 2026-12-12 在管理员 UAC 下完成一次真机加载验证：DreamAVKernel 0.13.7 启动并
  注册 LSASS 句柄保护（`protected_processes=1`）后清除；DreamAVFilter v9 加载/
  卸载；DreamAVWfp 1.1.0/ABI 2 启动并返回 `ready=true`、空策略统计 71/71/0；
  AMSI Provider 由 PowerShell 5.1 实际加载并阻断恶意探针。测试后已删除服务并回滚，
  详见 [`ELEVATED_VALIDATION_20261212.md`](ELEVATED_VALIDATION_20261212.md)。
- 2026-12-12 控制驱动 0.13.8 内核内存扫描验证：跨进程命中 RWX 私有 MZ/PE
  （high 95），错误创建时间拒绝结束（0xC0000225），正确创建时间结束成功，
  服务删除后未加载；未做 Driver Verifier/soak/HVCI/PPL。证据见
  `evidence/kernel_memory_validation/kernel_memory_final_probe.json`。
- 仍未做：Driver Verifier、文件门控实际阻止/超时/断连、WFP 规则压力/BFE 重启、
  PowerShell 7/WSH/Office VBA、PPL 宿主、PPL/ELAM/ETW-TI、WHQL；测试签名不是
  PPL/ELAM 授权，详见 [`PPL_ELAM_FEASIBILITY.md`](PPL_ELAM_FEASIBILITY.md)。

## 4. 使用建议

1. 先以 `guard --mode monitor` 观察行为链事件，确认 Office/浏览器/运维脚本的噪声。
2. 需要处置时再使用：

```powershell
python -m dreamav guard --mode protect --behavior-action suspend
```

3. LSASS 保护仅在已加载 R0 驱动、确认兼容性后开启；不要在生产机直接首次启用。
4. 任何“已拦截/已保护”的结论都必须有对应真实事件、驱动状态和回滚记录，不能只看代码。
