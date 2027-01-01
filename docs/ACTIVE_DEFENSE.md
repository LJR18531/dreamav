# DreamAV 主动防御（R3 用户态）完整版：设计、能力与边界

> **2026-12-18（0.37.1）当前更新**：DreamAVKernel **0.13.15** 做 Win10 兼容/安全收敛：
> 移除仅 Win10 2004+ 导出的 `ExAllocatePool2`；self-PPL 与内核线程终止不再修改 EPROCESS
> 私有字段/调用未公开例程，改为保留 ABI 的 `STATUS_NOT_SUPPORTED` 桩，Guard 将其标为
> `supported=false` 并在 watchdog 跳过（ETW-TI sidecar 依赖 self-PPL，因此不可用）。
> 注入关联纳入 PID 创建时间并排除自访问，LSASS 仅读取判凭据访问，单独 APC/线程上下文
> 降为 medium/65，自动处置/R0 阻止前核对双方身份；审计日志空闲 flush、写/轮转失败计数、
> reopen 生命周期保护，`important` 模式必留 `threat`/`memory`。详见
> [`DREAMAV_0.37.1_20261218.md`](DREAMAV_0.37.1_20261218.md)。

> **2026-12-18（0.36.0）更新**：自保护基线升级为 **SHA-256 内容哈希**（同大小/mtime
> 篡改可检出），默认保护 `config.json` 与 `data/guard/vulnerable_drivers.json`；Guard
> watchdog 周期复核并自动恢复被外部清除的 **self-PPL、关键进程句柄保护、漏洞驱动策略、
> R0 block 模式与注册表写前规则**（`r0_self_guard` 计数 + 高优先级 `reapplied` 事件；
> CLI `--self-guard-interval`）。命令行规则扩到 **122 条**、敏感动作 **33 条**（新增
> BitLocker 关闭/删保护器、`fsutil setzerodata`、事件日志停用；提升事件日志清理/USN 删除/
> cipher 擦除/系统 ACL/所有权/审核策略/安全任务/卷影缩容 8 条）。真机证据
> `evidence/guard_driver/self_guard_20261218-204236.json`。详见
> [`TOP_TIER_DEFENSE.md`](TOP_TIER_DEFENSE.md) 0.36.0 节。

> **0.37.1（2026-12-19）当前网络状态**：网络控制面板策略要求 DreamAVWfp 1.2.0/ABI 2，
> 在 WFP ALE 授权层处理 TCP/UDP 新连接；驱动不可用时不回退 Windows 防火墙。Guard 临时
> IP 封禁属于独立功能路径，可单独选择 WFP 或 Windows 防火墙后端。能力与验证边界见
> [`NETWORK_CONTROL_AND_ACCESS_20261218.md`](NETWORK_CONTROL_AND_ACCESS_20261218.md)。

> **2026-12-18（0.35.0）历史更新**：命令行规则 **118 条**（其中 21 条敏感动作，可选
> `sensitive_action=block` 在 protect 模式下观察后终止调用进程）；Guard 新增关键进程
> 句柄保护（LSASS + 自身）并默认开启 self-only PPL-like 自保护（非官方 PPL/ELAM）；
> 当时 WFP 驱动（1.1.0/ABI 2）已安装运行并接入 Guard IP 封禁/解封（`dreamav-wfp-callout`，
> 可用性不足时由该 Guard 单 IP 路径回退 Windows 防火墙）；这不表示网络控制面板会回退。
> DreamAVKernel **0.13.14** 使用无固定上限分块链表
> 哈希表，在线聚合微软 + LOLDrivers 共 **3064 条 SHA-256** 并已真机验证 3065 条
> 分块下发/末尾命中；首次运行自动询问安装三组件并提供 `onboard status|apply` 与 GUI
> 状态卡片。详细证据与边界见 [`TOP_TIER_DEFENSE.md`](TOP_TIER_DEFENSE.md) 第 0 节与
> [`R0_KERNEL.md`](R0_KERNEL.md)「0.13.14」节。下文 0.14.x/0.33/0.34 数量与“驱动未加载”
> 等表述为历史状态。

> 2026-12-12 增补：R3 新增 7 条父子链行为规则（可选挂起/结束子进程），
> R0 新增 LSASS 等关键进程句柄保护（opt-in），命令规则扩到 78 条。
> 真实差距和部署边界见 [`TOP_TIER_DEFENSE.md`](TOP_TIER_DEFENSE.md)。

版本：DreamAV 0.37.1（2026-12-19；网络控制面板使用 DreamAVWfp 1.2.0/ABI 2；Guard 与控制驱动能力仍受下面历史实测记录约束。R0 控制驱动 0.13.15，含无固定上限哈希表、显式句柄防护、
self-PPL、映像审计和线程生命周期审计；下方 0.14.3 功能表为历史基线）
范围：R3 用户态主动防御 + R0 控制驱动、文件微过滤器、broker 与 WebView2 运行区源码，以及浏览器域名拦截扩展。

> 对照商业产品（本机火绒 6.0 / 冰盾 5.4）的内核驱动分工、minifilter 高度、自保护清单
> 与可落地改进见 `docs/ACTIVE_DEFENSE_COMPARISON.md`（只读分析，含复现工具
> `tools/probe_active_defense.py`）。

> R3 负责文件落地后的监控与处置；R0 源码包含默认关闭的同步文件执行门控、显式登记的句柄权限削减和内核映像加载审计。驱动未签名、未安装或加载，不代表这些运行时能力已生效。
> 网络控制面板在 WFP ALE 层处理 TCP/UDP 新连接，不逐包过滤、不覆盖其他 IP 协议、不主动切断既有连接；驱动不可用时不回退 Windows 防火墙。WebView2 主动防御页可显示 R0 broker/过滤器状态、显式启停 broker、手动切换门控并查看错误和事件。
> 这些界面与源码状态不构成真实驱动已加载或已拦截的证据。
>
> 2026-12-12 更新：在用户授权的管理员 UAC 下完成一次 AMSI/R0/WFP 测试签名加载验证，
> 并已删除服务回滚；结果、限制与残留见
> [`ELEVATED_VALIDATION_20261212.md`](ELEVATED_VALIDATION_20261212.md)。本表里
> “未加载验证”等描述是该轮验证前的历史状态。


---

## 1. 调研：R3 真实能做什么

| 能力 | 真实实现方式 | 代表资料 |
|---|---|---|
| 文件实时监控 | `ReadDirectoryChangesW`（目录句柄 + 递归 + `FILE_NOTIFY_CHANGE_*`）；缓冲溢出要整目录重扫 | [Microsoft ReadDirectoryChangesW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-readdirectorychangesw) |
| 注册表实时监控 | `RegNotifyChangeKeyValue`（`REG_NOTIFY_CHANGE_LAST_SET/NAME`，事件可异步，多个键用 `WaitForMultipleObjects` 等） | [Microsoft RegNotifyChangeKeyValue](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regnotifychangekeyvalue) |
| 进程启动监控 | ETW `Microsoft-Windows-Kernel-Process`（毫秒级、需管理员/实时消费者，Python 可用 `pyetwkit`）、WMI `Win32_ProcessStartTrace`（需管理员）、`psutil` 轮询（免管理员、秒级） | [pyetwkit](https://pypi.org/pypi/pyetwkit/json)、[进程监控方案对比](https://www.volcengine.com/article/3446508) |
| 脚本内容扫描 | AMSI Provider（COM `IAntimalwareProvider`，用户态）——PowerShell/Office/WSH 在执行前把内容交给已注册 AV | [AMSI 脚本宿主示例](https://github.com/adanto/winlow/blob/main/part3/05-amsi-script-host.md)、专利 US10740459（AMSI 查询流程） |
| 事后处置 | `NtSuspendProcess`/`TerminateProcess`、删除自启动值、隔离文件、删除服务/计划任务、回滚注册表 | 火绒「单步动作防御」——[火绒 2.5 单步动作防御](https://bbs.huorong.cn/forum.php?mod=viewthread&tid=3325) |
| 打开前拦截 | 文件系统微过滤驱动（`FltRegisterFilter`）+ 内核进程回调（`PsSetCreateProcessNotifyRoutineEx`）+ 对象回调 | 需要 EV 签名驱动，R3 做不到 |

**R3 的能力上限**（不来自实现细节，来自产品形态）：

- 文件写入/改注册表已经发生，监控才能看到；处置是「回滚/删除/挂起」，不是阻止；
- 恶意进程已经创建，只能在其运行时挂起/终止；
- HKLM 写入、服务删除、高完整性进程操作需要管理员；
- 进程轮询不是毫秒级；本机默认 1.0s；
- 自我保护只能防篡改文件/配置，**不能阻止用户/管理员结束 DreamAV 进程**；那需要 R0 对象回调。

---

## 2. 这一版实现了什么（功能矩阵）

| 模块 | 机制 | 默认 | `protect` 时动作 | 关键限制 |
|---|---|---|---|---|
| 文件落地 | 递归 `ReadDirectoryChangesW`；64 KiB 缓冲；溢出重扫；打开失败降级为 1.5s 轮询 | 开（桌面/下载/临时/启动目录） | 恶意文件：加密入隔离区 + 删除原件 | 无法阻止写入；文件很大/被占用时可能删除失败，如实记 `failed` |
| 勒索诱饵 | Documents 下 6 个无真实数据诱饵；加入 RDCW 递归订阅；改写/删除触发 `ransomware.decoy` critical | 默认关，用户显式开启 | 只告警，不阻止加密、不动真实文件 | 不是内核级拦截；诱饵目录被整目录删除可能漏报；详见 `docs/GUARD_DECOYS.md` |
| 自启动 | `HKCU/HKLM Run/RunOnce`（含 WOW6432Node）+ 两个 Startup 目录；启动时可选扫描现有目标 | 开 | 恶意目标：删除自启动值（HKCU）；HKLM 需管理员 | 启动目录 `.lnk` 不解析快捷方式目标（R3 限制，会扫 `.lnk` 本身） |
| 进程启动 | 管理员且随包 sidecar 可用时走实时 ETW `Kernel-Process`；否则 `psutil.pids()` 1s 轮询；只对新 PID 取 exe/name；默认跳过 System32 | 开 | 恶意进程：挂起（默认，可恢复）或终止；用户进程规则可先行挂起/终止 | 非管理员/无 sidecar 时不是毫秒级；进程可能在判定前已执行；高完整性进程需要管理员 |
| **ETW-TI 行为源（实验性）** | 自保护 sidecar 订阅 `Microsoft-Windows-Threat-Intelligence`，并为可访问进程打开 `ProcessEnableReadWriteVmLogging`；只订阅跨进程/内核调用方 AllocVM/ProtectVM/MapView/QueueApc/SetContext/ReadVM/WriteVM | `etw_ti=auto`（需 DreamAVKernel + 管理员）；驱动缺失时明示不可用 | 只告警（`kind=threat`，5 秒去重，全局 60 条/分钟，其余计 suppressed），不挂起/不结束 | 依赖未授权的 self-PPL patch；TI 事件在操作后到达，不是阻断；打开全进程 VmLogging 有内核日志开销；BYOVD/内核漏洞可关闭；事件 ID 随 Windows 版本可能变化 |
| **行为关联（多步判定）** | 15 秒 TI 会话窗把“远程分配→写入→APC/线程上下文”合成注入链；LSASS 访问、远程 RWX、父子链+高信号命令行、命令行+TI 合并为一宗判定；120 秒去重 | 随 Guard 启动（`behavior_rules` 或 `etw_ti` 开启时） | 默认只告警；`protect` + 显式 `behavior_action=suspend/terminate` 时处置**调用方**，系统目录调用方不自动处置 | 关联只覆盖已采集到的事件；异步判定，不是执行前拦截；进程可能已退出；规则窗口/阈值需要按真实样本调优 |
| **病毒防御 · 内存防护** | 默认 DreamAVKernel 0.13.8 内核后端：驱动枚举目标进程虚拟内存、在内核读取私有可执行区首部 64 KiB，检测 MZ/PE、deep shellcode 标记串、NOP/INT3 sled 与高多样性 RWX；驱动不可用/只读时明确回退 R3 只读扫描 | 默认关，用户显式开启；内核后端需管理员 + 驱动已加载 | `record` 只记录；`prompt` 弹窗让用户选清除/忽略；`auto` 由内核结束命中进程（创建时间防 PID 复用），可选把进程映像备份到隔离区 | 不是 PPL/ELAM；不能打开 PPL/受保护进程，不拦截首次执行，也不是常驻内核扫描线程；无 PE 头/加密载荷可能漏报，JIT 可能产生低置信噪声；驱动为测试签名、需显式安装/加载；见 [`KERNEL_MEMORY_PROTECTION.md`](KERNEL_MEMORY_PROTECTION.md) |
| 注册表加固 | `RegNotifyChangeKeyValue` 多键订阅 + 值级快照 diff；79 个内置注册表目标（含本轮新增的 GPExtensions/SafeBoot/域缓存凭据等） | 开，只告警 | `hardening=restore` 时回滚基线（改回原值 / 删除新增值 / 删除新增 IFEO 子键）；服务与计划任务只告警/扫描 | 没有「阻止写入」；HKLM 需管理员；只备份值级，整键/子键删除只能告警；新增目标的逐值语义仍走 `expectations.py` 通用分支（见 4.4） |
| 服务/驱动 | `Services` 子树订阅；新增/改 `ImagePath/Type/Start/ServiceDll/Parameters.ServiceDll` 时扫描映像 | 开 | 恶意服务：`sc stop` + `sc delete`（需管理员） | 驱动已加载时删键不等于卸载；服务安装可能被 SCM 缓存竞态影响 |
| 计划任务 | `TaskCache\Tasks` 子树订阅；读任务 XML 的 `Exec/Command/Arguments`，扫目标 | 开 | 恶意任务：`schtasks /Delete /TN ... /F`（需管理员） | 任务 XML 不可读/被 ACL 拒绝时只能告警 |
| 浏览器设置加固 | IE `Main` 主页/搜索页、系统代理、Edge/Chrome 策略键 | 开，只告警 | `hardening=restore` 时回滚基线值 | 不覆盖 Firefox `prefs.js`、不处理快捷方式参数 |
| 浏览器域名拦截 | Chromium/Edge MV3 扩展的本地 DNR 规则 | 用户手动添加并授权后生效 | 阻止匹配域名的顶层导航，转至扩展本地告警页 | 不过滤其他应用或子资源；不拦截 IP 直连、别名域名；未运行验证 |
| 保护文件/目录 | 启动时快照+备份；运行时 RDCW + 10s 周期校验；用户可加文件/目录 | 内置 Hosts / DreamAV 配置与规则；用户可加 | 改/删后从备份还原；目录可选「禁止新增可执行」 | 备份上限 64 MiB/文件、目录 64 MiB/3000 文件；大文件只能告警 |
| 规则准确性 | 路径/系统目录、MOTW、WinVerifyTrust 内嵌签名、Microsoft 版本信息、命令行可疑 token；加固值语义校验（Winlogon/AppInit/LSA/IFEO/Defender/防火墙/代理） | 自动 | 安全值不回滚、不刷日志；高风险值按策略告警/回滚 | 签名只作证据，不是放行白名单；Windows catalog 签名 WinVerifyTrust 覆盖不全（用路径+版本补足，并明确标注） |
| 信任/排除规则 | 用户 file/process/registry 规则的 `allow`；更具体规则优先，同一具体程度下 `allow` 优先 | 无内置信任 | 跳过扫描/处置；只进内存环形事件，不写盘 | 用户显式信任；宽信任不能压掉更具体的阻断 |
| 信任库 | `data/trust/trust.json`：SHA256 + 来源路径/大小/来源/时间；同步旧哈希白名单 | 空 | 引擎哈希快路径；GUI 显示来源；CLI `r0 trust-*` | 路径信任绑定内容哈希；不按路径名放行 |
| R0 文件门控 | `DreamAVFilter` executable open/close 事件；`FILE_EXECUTE` PreCreate 可同步请求 broker 判定 | 默认关闭；未加载验证 | broker 调引擎判定，状态/错误/事件显示在主动防御页 | 仅覆盖过滤器识别的请求；没有 broker 时不构成保护；UI 无恢复/信任处置 |
| R0 进程/线程句柄 | 控制驱动对象回调按登记的进程对象削减受支持的句柄创建/复制权限 | 名单为空、模式关闭；显式登记并启用后才作用 | CLI 提供状态、登记、清空和模式切换 | 不涵盖 VM_READ、所有查询、同进程/Token 全路径或内核攻击者；未加载验证 |
| R0 内核映像审计 | `PsSetLoadImageNotifyRoutine` 记录系统模式映像到独立 64 项队列 | 驱动加载时注册；仅审计 | CLI 读取回调状态、事件和丢弃计数 | 队列有界会丢弃；不阻止映像加载；未加载验证 |
| 规则测试 | GUI/API `guard_rule_test` 输入路径或 `HIVE\Key\Value`，返回命中的内置/自定义规则 | 可用 | 无副作用 | 只测规则匹配，不跑引擎；内置目标只显示被监控的注册表键 |
| 自我保护 | 配置/规则备份还原；主程序哈希完整性校验；安装目录非递归订阅 | 开 | 配置/规则被改/删自动还原；主程序变化告警（不复制 50MB exe） | 不能防止 DreamAV 被结束；exe 被替换只能告警并要求重装 |
| 弹窗处置 | 待处理事件队列；允许/阻止/隔离等按钮；超时默认动作；记住选择 | GUI 可开；CLI 默认自动 | 用户选择后异步执行 | 最多 32 条待处理；超时默认 25s；无界面时按默认动作 |
| 审计 | 内存 500 条 + 异步批量 `data/logs/guard.jsonl`（默认只写安全相关，20 MiB 轮转）+ 计数/性能指标 | 开（`important`/`all`/`off`） | 检测/处置/弹窗/自启动/注册表/服务/任务/受保护文件写事件 | 日志只在本机；没有远程上报 |

### 2.1 内置注册表目标（可逐项开关）

| 类别 | 目标 |
|---|---|
| 自启动 | HKCU/HKLM `Run`、`RunOnce`、WOW6432Node `Run/RunOnce` |
| 系统加固 | Winlogon（Shell/Userinit/Taskman/AppSetup）、AppInit_DLLs（含 WOW6432）、LSA 包、KnownDLLs、Session Manager 启动项、IFEO（Debugger 等） |
| 持久化辅助 | AppCertDlls、Winlogon Notify、Print Monitors、W32Time TimeProviders、ShellServiceObjectDelayLoad、ShellExecuteHooks、SharedTaskScheduler、Netsh Helpers、Policies\Explorer\Run（HKLM/HKCU）、UAC 策略、凭据提供程序、BHO（HKLM/HKCU/WOW6432）、RunServices/RunServicesOnce（旧式自启动）、Active Setup（StubPath）、UserInitMprLogonScript |
| 服务/计划任务 | `Services` 子树、`TaskCache\Tasks` 子树 |
| 防篡改 | Defender 策略（DisableAntiSpyware/RealtimeMonitoring 等）、Real-Time Protection 子键、策略与实际的 Paths 排除项、Processes/Extensions/IpAddresses 排除项、TamperProtection/AMPPL、Spynet 云保护、标准/公共/GPO 防火墙策略 |
| 凭据与 LSA | WDigest `UseLogonCredential`、LSA PPL/`RestrictRemoteSAM`/`DisableRestrictedAdmin`、凭据提供程序过滤器 DLL、`SecurityProviders` |
| 持久化补充 | `AppCompatFlags\Layers`（HKLM/HKCU）、RunOnceEx、WMI Autologger、HKCU 用户级 COM CLSID（MruPidlList / CAccPropServicesClass） |
| 网络与远程 | 远程桌面 `Terminal Server` 策略（`fDenyTSConnections` 等） |
| 附件与 MOTW | 附件策略 `Attachments`（`SaveZoneInformation` / `ScanWithAntiVirus`） |
| 浏览器 | IE 主页/搜索页、系统代理、Edge/Chrome 策略 |

目标缺失（例如没装 Defender 策略键）不会报错：进入「等待创建」队列，每 5 秒检查一次，出现后自动纳入监控并建立基线。

---

## 3. 运行时架构（`dreamav/guard/`）

| 文件 | 职责 |
|---|---|
| `winapi.py` | ctypes 原语：RDCW（**必须 `FILE_FLAG_OVERLAPPED`**，否则 stop 卡死）、注册表通知、服务/任务删除、文件哈希、路径归一化 |
| `watchers.py` | 文件 watcher（RDCW + 轮询降级）、进程 watcher（`psutil.pids()`）、注册表 watcher 分组 |
| `rules.py` | 内置目标 + 用户规则/保护项；更具体优先、同具体 allow 优先；glob 匹配；重复/动作校验；命中统计；原子持久化 `data/guard/rules.json` |
| `context.py` | 路径/系统目录、MOTW、WinVerifyTrust 内嵌签名、版本信息、命令行风险；缓存签名/版本，目标上下文只用于事件严重度 |
| `expectations.py` | 加固值语义：Winlogon/AppInit/LSA/IFEO/Defender/防火墙/代理的预期安全值与危险值 |
| `protect.py` | 文件快照/备份/还原、目录还原、服务映像/任务 XML 解析、隔离/挂起/删除动作 |
| `scanner.py` | 有界优先级队列 + 单工作线程 + `(path,size,mtime)` 缓存 + 引擎预加载 |
| `prompts.py` | 待处理事件、超时、记住选择、并发上限 |
| `audit.py` | 事件环形缓冲 + JSONL 追加/轮转 |
| `core.py` | 编排：监控→扫描→判定→询问/处置→审计；状态/性能指标 |

线程模型（空闲时全部阻塞/低频）：

1. 每个文件根目录 1 个 RDCW 线程（降级时 1 个 1.5s 轮询线程）；
2. 1 个注册表通知线程（最多 60 键/线程，`WaitForMultipleObjects`，300ms 超时）；
3. 1 个进程轮询线程（1s）；
4. 1 个文件事件分发线程（0.2s 条件唤醒 + 去抖）；
5. 1 个注册表分发线程（0.3s 去抖，最多 3s 合并）；
6. 1 个扫描工作线程（单线程，避免模型并发争抢）；
7. 1 个看门狗线程（5s 健康检查/缺键补齐，10s 保护文件校验，300s 主程序哈希）；
8. 1 个引擎预热线程（启动后立即加载，不让第一个恶意文件等模型 8-10s）。

### 3.1 性能设计

- 文件事件先入队再 **0.35s 去抖 + 文件稳定检查**（mtime/大小），避免扫到「写一半」的文件；
- 扫描队列有界（2048），按 `进程 > 自启动/服务/任务 > 文件` 优先级；同一路径同类型去重；
- 判定缓存 `(path,size,mtime)`，文件改了 key 自动失效，避免重复扫同一文件；
- 事件日志由**独立审计线程异步批量写**，0.5s/128 条 flush 一次；默认 `important` 过滤掉干净的进程启动噪声；20 MiB 轮转；环形缓冲固定 500；
- 目标上下文（WinVerifyTrust/版本/路径/MOTW）只在自启动、服务、任务等低频事件上计算，并按 `(path,size,mtime)` 缓存；不对每个文件扫描重复验签；
- 进程源：管理员且随包 sidecar 可用时走实时 ETW（30 分钟 Release soak：8,177 条事件、
  句柄 108 全程不变、RSS 7.54–8.04 MiB、CPU 0.75s、无残留 session）；否则只取
  `psutil.pids()`（不构造每进程对象），只对新 PID 取 exe/name——实测把 1s 轮询开销
  从约 1.25% 降到约 0.31%；
- `data/logs/security.log` 只记恶意/可疑（每 20 条或扫描结束 flush），并在 8 MiB 时轮转出 `.1`，避免长期运行变成超大文件；
- 引擎启动预热：避免第一个事件白等模型加载（本机实测加载约 2.0s）；
- 所有等待/队列有界；事件风暴时丢弃并计数，不阻塞监控线程。

---

## 4. 模式、询问与处置语义

| 模式 | 行为 |
|---|---|
| `monitor`（默认） | 只产生事件，不改文件/进程/注册表 |
| `protect` | 执行处置；`ask=true` 时先弹窗，超时按默认动作 |
| `hardening=alert`（默认） | 注册表加固只告警 |
| `hardening=restore` | 按启动时基线回滚；只回滚**值级**变化，新增子键删除；删除子键/整键无完整备份时只告警 |
| `hardening=off` | 不订阅加固键（Hosts 文件保护也关闭） |

处置动作与默认值：

| 事件 | 默认动作 | 可选项 |
|---|---|---|
| 恶意文件 | 隔离 | 隔离 / 放行 |
| 恶意进程 | `suspend`（可恢复） | 挂起 / 终止 / 放行 |
| 恶意自启动值 | 删除值 | 移除 / 放行 |
| 恶意服务/驱动 | 删除服务 | 删除 / 放行 |
| 恶意计划任务 | 删除任务 | 删除 / 放行 |
| 受保护文件改/删 | 从备份还原 | 无需询问（用户显式保护） |

安全细节：

- 隔离先写 `data/quarantine`，再删原件；删除失败返回 `partial`，不谎报「已隔离」；
- 进程挂起不终止；可在任务管理器/隔离区人工恢复；
- 服务/任务删除失败会返回真实错误；非管理员时 HKLM/服务操作直接失败并记录；
- 规则写盘前抑制自身文件事件，避免「自己改规则→自己还原规则」；
- 保护目录的「禁止新增可执行」只删除扩展名在白名单内的新文件（exe/dll/sys/脚本/lnk），不碰普通数据文件；
- 文件在判定后发生变化（大小不一致）时放弃处置并重新扫描，避免把新文件误隔离。

---

### 4.1 规则可靠性/准确性（V15.2）

- **不把「值变了」当同一件事**：Winlogon Shell=explorer.exe、Userinit=System32\userinit.exe、
  AppInit_DLLs 为空、Defender Disable*=0、EnableFirewall=1、BootExecute 是系统自动检查
  等视为安全值，更新基线但不回滚、不写盘；改成 `C:\Temp\explorer.exe`、AppInit_DLLs
  非空、Defender Disable*=1 等才是 critical。
- **目标上下文影响严重度**：用户可写目录、未签名/签名损坏、MOTW ZoneId=3/4、脚本/快捷方式、
  命令行含 `powershell/mshta/downloadstring/http://...` 等提高风险；System32 + Microsoft
  版本信息降低风险。**但签名文件仍会交给引擎扫描**，签名不是放行。
- **更具体优先 + 同具体 allow**：宽泛的 `allow C:\Users\*` 不能覆盖更具体的
  `quarantine C:\Users\me\Downloads\bad.exe`；同一具体程度下信任才优先；
  file 规则还可直接 `quarantine`（不依赖引擎）或只告警。重复规则会被拒绝。
- **规则测试**：GUI「规则与加固项 → 测试规则」/ API `guard_rule_test` 可输入路径或
  `HIVE\Key\Value`，立即看到命中的内置/自定义规则与动作，便于调整而不猜。
- 实测：系统 notepad `signed=system risk=0 low`；临时未签名 exe `unsigned risk=4 high`；
  `C:\Temp\explorer.exe` 被判 critical；`DisableAntiSpyware=1` critical、`=0` benign；
  allow 规则命中后伪引擎扫描次数为 0；规则测试命中内置 Hosts。
- 边界：没有内核回调，无法知道是哪一进程改的注册表；签名只验证内嵌签名，catalog 签名
  用路径+版本补足；allow 是用户显式授权，误加会降低防护。

### 4.2 命令行行为规则（当前共 78 条；本文件以下 45 条为 2026-11-27 记录）

进程监控现在读取新进程的完整命令行（psutil，失败则空），命中高信号命令时发
`process / observed` 事件并带上规则 id/严重度；规则对象的 `action` 固定为 `alert`，
不自动挂起/终止，避免误杀管理员脚本。每条新增规则都带 `note`，说明证据边界与可能
的误报场景（如管理员排障、软件安装器）。覆盖：

- PowerShell 编码命令、`IEX/DownloadString/Invoke-WebRequest`；
- `certutil -urlcache`、`bitsadmin /transfer`、`mshta`/`regsvr32` 远程脚本；
- `wmic process call create`、`rundll32 javascript:`；
- `vssadmin delete shadows`、`wbadmin delete`、`bcdedit set/delete`；
- `netsh ... firewall off`、`sc create` 指向 Temp/AppData/Public；
- `msiexec` 远程安装、`reg add ...\Run`、`net user ... /add`、`curl` 下载到临时目录；
- `schtasks /create`（medium）。
- **Defender 关闭/排除**：`Set-MpPreference -DisableRealtimeMonitoring $true`、
  `Add-MpPreference -ExclusionPath/Extension/Process`、`reg add ...\Windows Defender`；
- **安全服务/防火墙**：`sc stop|delete`、`net stop`、`Stop-Service` 指向
  `WinDefend/wscsvc/SecurityHealthService/mpssvc/Sense` 等；`sc config start= disabled`
  与 `Set-Service -StartupType Disabled`；`Set-NetFirewallProfile -Enabled False`、
  `netsh firewall set opmode disable`；
- **恢复点/取证破坏**：`wbadmin delete backup`、`vssadmin resize shadowstorage`、
  `wmic shadowcopy delete`、`wevtutil cl/clear-log`、`auditpol /clear|/remove`；
- **注册表持久化命令**：`reg add` 写 IFEO、AppInit_DLLs（含 WOW6432Node）、
  Winlogon `Shell/Userinit/GinaDLL/Taskman`、COM `CLSID\...\InprocServer32/LocalServer32`；
- **计划任务**：`schtasks /change|/delete` 指向 `Microsoft\Windows` 下
  Defender/安全/备份/系统还原/更新等任务；
- **远程载荷/横向**：`rundll32/regsvr32/regasm/cscript/wscript/mshta` 从
  `\\server\share` 加载，`sc create` 的 `binPath` 指向 UNC。

安全误报控制：`powershell -Command Get-Process`、`certutil -hashfile`、`sc query`、
`sc config Demo start= auto`、`Set-MpPreference -DisableRealtimeMonitoring $false`、
`Get-MpPreference`、`wbadmin get versions`、`vssadmin list shadows`、
`wmic shadowcopy list`、`wevtutil qe`、`reg query`、`schtasks /query`、
`auditpol /get`、本地 `rundll32/regsvr32`、本地 `sc create binPath= C:\...` 等不命中；
用户 file/process `allow` 仍然优先。命令行证据会随事件写入 R3 日志与 GUI 告警，
不把“命令行出现某个词”等同于已执行恶意行为。

### 4.3 勒索批量改写规则

R3 文件监控对同一监控根下短窗口内的文档/图片/数据文件改写做计数：默认 **30 个 /
10 秒**触发一次 `file / observed / critical`，规则 id `ransomware.burst`，同一根
**60 秒冷却**。只告警，不自动加密/终止/隔离；系统目录、Program Files、ProgramData、
DreamAV 数据目录不计入，避免安装/编译噪声。相关参数可通过 Guard 选项
`ransomware_burst` / `ransomware_threshold` / `ransomware_window` /
`ransomware_cooldown` 调整。已知限制：压测/解压/同步大量文件也会触发，需要结合进程
与路径判断；命令规则和本规则都只是用户态启发式，不是内核行为拦截。

### 4.4 R3 规则扩充（2026-11-27）

本次只扩充 R3 用户态内置规则，不改 R0、不改引擎判定，也不新增任何拦截能力：

- **命令行规则 18 → 45 条**：新增 Defender 实时防护关闭/排除、安全服务停止/
  删除/禁用启动、策略关闭防火墙、删除备份/卷影、清事件日志/审核策略、
  IFEO/AppInit/Winlogon/COM CLSID 注册表持久化命令、计划任务禁用安全任务、
  LOLBin 从 UNC 加载、服务 `binPath` 指向 UNC；追加 `fsutil usn deletejournal`、
  `cipher /w`、系统目录 `icacls /deny|/remove|/reset`、`takeown /f` 系统路径、
  `reg delete ...\\Windows Defender` 五条反取证/破坏 ACL 规则。每条都有
  `id/label/pattern/severity/action/note`，`action` 固定 `alert`，命中只发
  `process / observed`。
- **注册表目标 46 → 67 个**：新增 21 个目标——Defender Real-Time Protection 策略、
  实际 Paths/Processes/Extensions/IpAddresses 排除项、TamperProtection/AMPPL、
  Spynet 云保护、WDigest、LSA 保护、凭据提供程序过滤器、SecurityProviders、
  AppCompatFlags Layers（HKLM/HKCU）、RunOnceEx、WMI Autologger、HKCU 两个高价值
  COM CLSID（MruPidlList / CAccPropServicesClass）、公共/GPO 防火墙、
  RDP Terminal Server、MOTW 附件策略（Attachments）。
- **动作模型沿用现有实现**：内置加固目标默认只告警；`hardening=restore` 时只对
  值级新增/修改回滚、对新增子键删除，整键/子键删除仍只告警；HKLM 操作需要管理员。
  没有新增「阻止写入」，也没有自动结束进程。
- **严重度说明（重要）**：`expectations.py` 本次未改，新增目标 id 的逐值语义仍走
  其通用分支——值级变更按 `medium`、子键新增按 `high` 评估；
  `RegTarget.severity` 用于监控元数据/规则列表/缺键等待展示，不等于事件已按
  `critical` 定级。要按 Defender/WDigest 等语义给出 `critical`，需后续在
  `expectations.py` 增加分支（本次按任务文件边界未改）。

验证（本次实际运行，仅规则单测）：

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_guard_rules_v2.py tests/test_guard_command_rules.py tests/test_guard_rules_v153.py -q
# 243 passed in 0.37s
```

新增 `tests/test_guard_rules_v2.py`（233 项）与 `tests/test_guard_rules_extra.py`（2 项）：
原 18 条命令行规则与样本 id 回归、
18 条新规则正例（45 个命令形态）、每条新规则至少 2 个白样本（共 36 个）、
大小写/引号容错、21 个注册表目标的结构/大小写匹配/值级匹配/禁用开关、
非 benign 评估与动作模型。白样本包括 `Set-MpPreference ... $false`、
`sc query/start`、`sc config Demo start= auto`、`wbadmin get versions`、
`vssadmin list shadows`、`wmic shadowcopy list`、`wevtutil qe`、`reg query`、
`schtasks /query`、`auditpol /get`、本地 rundll32/regsvr32 等。

边界：没有运行真实恶意命令，没有在管理员/HKLM 环境验证回滚，没有 R0 驱动、
浏览器、基准或构建测试；这些单测只证明规则匹配与动作模型符合当前代码，
不证明对真实攻击的检出率，也不构成「阻断」能力。

## 5. 性能实测（本机真实数据）

机器：Intel Core Ultra 5 125H / 18 逻辑核 / 31.6 GiB / Windows 11 专业版 26200。
方法：`tools/guard_bench.py`，CPU 用 `psutil.Process().cpu_times()` 前后差，单核=100%；空闲测量前先等引擎预热并稳定 1s。

| 场景 | 启动 | 空闲 CPU（5s） | 内存 | 负载/吞吐 | 停止 |
|---|---|---|---|---|---|
| 全模块（假引擎，100 个文件） | 0.12s | **0.0%** | 29.2 MB / 10 线程 | 100 文件 1.14s；平均事件延迟 1009ms；队列峰值 83；丢弃 0 | 0.19s |
| 含进程轮询（假引擎，无新进程） | 0.14s | **0.31%**（0.016s CPU/5s） | 29.5 MB / 11 线程 | 轮询 1s/次 | 0.85s |
| 真引擎（5 个 notepad 副本） | 0.21s | **0.31%** | 212.8 MB / 10 线程 | 引擎预热 1.99s；5 文件 2.26s；平均延迟 902ms | 0.17s |

说明：

- 假引擎用于衡量**框架自身**开销；真引擎内存主要来自 LightGBM/CNN/ONNX 模型。
- 「平均事件延迟」包含 0.35s 去抖 + 等待文件稳定 + 排队；单文件通常 0.5~0.7s。
- 进程监控遇到用户新开浏览器/安装器时，会触发一次真实扫描（这是功能，不是空闲开销）；重复启动同一路径会命中缓存。
- 这些数字是**本机一次实测**，不是跨机器承诺；复跑命令见第 8 节。

---

## 6. 权限与自我保护

- GUI 无参数启动自动申请一次管理员（`dreamav/elevation.py`）；取消则降级运行，面板显示「管理员：否（HKLM 修改/服务删除受限）」。
- CLI/BrewTotal 默认不弹 UAC（服务/CI 非交互会 740 失败）；需要时 `guard --elevate` 或 `--elevate <命令>`。
- 管理员权限只影响：HKLM 删除/回滚、服务/驱动删除、高完整性进程挂起、Hosts 还原。
- 自我保护能做到：配置/规则被改/删自动还原；主程序哈希变化告警；安装目录/规则目录订阅。
- 自我保护**做不到**：阻止结束 DreamAV 进程、阻止管理员卸载、防止被替换后继续运行——这些需要 R0 对象回调/驱动。

---

## 7. 已知限制（R3 边界，必须如实告知）

1. **没有打开前拦截**：文件已落盘、进程已创建、注册表已写入，才轮到本模块；处置是回滚/删除/挂起。
2. **进程延迟分两档**：管理员且随包 sidecar 可用时走实时 ETW `Kernel-Process`；
   否则回退 `psutil` 轮询（默认 1s）。文件去抖 0.35s + 稳定检查；注册表通知是实时的，但值级 diff 有 0.3s 合并。
3. **HKLM/服务/任务需要管理员**：非管理员下这些动作会失败并记录真实错误，不会假装成功。
4. **服务删除不是卸载**：运行中的驱动已加载，删注册表键不等于停止内核驱动；需要重启或 R0。
5. **整键/子键删除无法还原**：只做值级备份；对手删除整个键时只能告警（除非有自定义保护项的目录备份）。
6. **快捷方式**：Startup 目录的 `.lnk` 不解析目标（需要 COM ShellLink；且目标可能不存在）。
7. **AMSI 未接入**：PowerShell/WSH 的内存脚本不在实时扫描范围。
8. **普通 ETW 已接入进程启动监控；ETW-TI 为实验性可选源**：管理员且
   `dreamav-etw.exe` 随包时优先实时 `Microsoft-Windows-Kernel-Process`，
   失败/退出自动回退 `psutil.pids()` 轮询。DreamAVKernel 已加载时，Guard 还会
   启动 `--provider etw-ti --self-ppl` 的 sidecar 订阅受保护 provider，对跨进程
   分配/写内存/APC/线程上下文告警（`etw_ti=auto`）。它依赖实验性 PPL-like
   EPROCESS patch，不是官方 ETW-TI 授权，只告警、不阻断；驱动未加载时该源
   明确不可用，不影响 psutil 进程源。
9. **内存防护默认走内核扫描，但不是 PPL/ELAM，也不是首次执行前拦截**：
   DreamAVKernel 0.13.8 在内核枚举/读取私有可执行内存，并在 `auto` 时用内核结束进程；
   R3 只负责周期调度、策略、弹窗和隔离备份。驱动不可用/版本过旧/非管理员时显式回退
   R3 只读检查并标注 `backend=user`。仍不能还原加密载荷、不能打开 PPL/受保护进程，
   也不能在恶意代码第一次执行前拦截；自动清除的实际动作是结束进程，隔离区只备份
   进程映像，不删除原件。详见 [`KERNEL_MEMORY_PROTECTION.md`](KERNEL_MEMORY_PROTECTION.md)。
10. **自我保护不能防结束**：只能检测/还原文件与配置。
11. **R0 路线**：阶段 1.1 已实现注册表写前拒绝（含精确值名）、进程创建前拒绝/事件、
    精确镜像 allow-list；文件 minifilter 与可选同步执行门控已有源码，默认关闭且未加载验证。
    句柄保护名单默认空、模式关闭；映像加载只审计不阻止。尚未实现注册表数据内容匹配、键创建前判断和驱动自保护；正式发布还需签名、HVCI 兼容、
    蓝屏风险与 altitude 冲突验证。

---

## 8. 用法与验证

### GUI

左侧盾牌「主动防御」：

- R0 文件门控：显示 broker/过滤器状态、决策统计、事件与错误；显式启动/停止 broker；门控默认关闭且需手动启用；没有恢复、临时放行或信任操作；
- 防护策略：模式、加固策略、恶意进程动作、弹窗询问、10 个模块开关、监控目录；
- 病毒防御：内存防护开关、低/中/高扫描灵敏度、仅记录/弹窗/自动处理、
  清除时备份进程映像到隔离区、立即检查与深度线索；显示「扫描后端」为内核驱动
  （DreamAVKernel 0.13.8）或用户态回退，并给出回退原因；
- 保护文件/注册表：添加文件/目录（还原/告警/禁止新增可执行）与注册表键；
- 待处理事件：允许/阻止/隔离 + 记住选择 + 倒计时；
- 规则与加固项：内置项开关、用户规则增删、进程规则；
- 防护状态：模块、扫描队列/缓存、CPU/内存、文件/注册表/进程监视状态、警告；
- 事件：按类型过滤、清空；JSONL 异步写 `data/logs/guard.jsonl`（默认只写安全相关）。
- 桌面弹窗：R3 运行期间后台每 2 秒轮询，不依赖「主动防御」页是否打开；
  高风险/已处置/待处理询问 → **屏幕正中红色置顶弹窗**（可直接点处置按钮），
  中低风险 → **屏幕右下角无焦点提示**（8 秒自动消失）。WebView2 宿主绘制原生窗口，
  浏览器打开时退回页面内 fixed 弹窗。

![右下角低级警告](r3_alert_warning.png)

![屏幕正中紧急弹窗](r3_alert_urgent.png)

### CLI

```powershell
# 监控（默认，不动任何东西）
DreamAV.exe guard

# 防护：隔离/挂起/删 HKCU 自启动；加固只告警
DreamAV.exe guard --mode protect

# 病毒防御/内存防护：开周期检查；驱动已加载且管理员时走内核扫描/结束，
# 否则显式回退 R3 只读扫描
DreamAV.exe guard --memory-protect --memory-sensitivity high --memory-action auto

# 系统加固自动回滚 + 保护一个目录/一个注册表键
DreamAV.exe guard --mode protect --hardening restore `
  --protect D:\重要配置 --protect-reg "HKCU\Software\MyApp\*"

# 只开文件落地，跑 10 分钟，事件 JSON 行
DreamAV.exe guard --dirs C:\Users\me\Desktop D:\incoming `
  --no-autostart --no-process --no-registry --no-services --no-tasks `
  --no-browser --no-self --hardening off --log-events important --duration 600 --json
```

`--log-events important|all|off`：只写安全相关（默认）/ 写全部事件 / 不写盘。
GUI 的「防护策略 → 事件日志」有同选项；「日志写入」行显示已写/待写/过滤/大小。

### Web API

`guard_start` / `guard_stop` / `guard_status` / `guard_events` / `guard_clear_events` /
`guard_prompts` / `guard_decide` / `guard_rules` / `guard_rule_add` / `guard_rule_remove` /
`guard_rule_toggle` / `guard_rule_test` / `guard_protected_add` / `guard_protected_remove`；
R0 文件门控 API：`r0_file_status` / `r0_file_start` / `r0_file_stop` / `r0_file_set_gate` / `r0_file_events`。

### 历史验证记录

以下命令与输出数字来自此前记录，不代表本次改动已经验证。2026-11-27 的规则扩充只运行了
4.4 节的规则单测；未运行浏览器、基准、构建或驱动命令。

```powershell
# 全量测试（排除机学侧 test_seq_attn）
.\.venv\Scripts\python.exe -m pytest tests -q --ignore=tests\test_seq_attn.py
# 124 passed（含 test_guard_r3.py 13 项、test_guard_context.py 9 项、
# test_guard_rules_v153.py 6 项、test_r0_client.py 10 项、test_r0_filter.py 4 项、
# test_r0_file_broker.py 2 项、test_trust_store.py 3 项、test_guard_audit.py 5 项）

# 界面冒烟：Edge headless + CDP，真实点按钮
.\.venv\Scripts\python.exe tools\ui_smoke.py --shots data\tmp\ui_shots_r3
# 52/52 PASS（含告警分级、右下角警告、正中红色紧急弹窗、规则测试命中内置 Hosts、R0 状态行）；主动防御截图 data/tmp/ui_shots_rules3/06_guard.png

# 性能基准（假引擎 / 真引擎）
.\.venv\Scripts\python.exe tools\guard_bench.py --idle 5 --files 100 --out data\tmp\guard_bench_fake.json
.\.venv\Scripts\python.exe tools\guard_bench.py --idle 5 --real 5 --out data\tmp\guard_bench_real.json
```

测试覆盖：规则匹配/持久化、文件保护备份/还原、真实 RDCW 文件变更还原、真实
`RegNotifyChangeKeyValue` 注册表值还原、弹窗决策/超时/记住、扫描缓存/去重/缺文件、
全模块启停、CLI 真实子进程、Web API 规则接口、服务映像/任务 XML 解析；
新增 BHO（HKLM/HKCU/WOW6432）与 RunServices/RunServicesOnce 规则、告警分级与
右下角/正中弹窗定位（smoke）。

真机端到端（非 mock 事件）：monitor 模式只开文件模块，监视临时目录；投入一个已知
恶意 PE 后 guard 产生 `file / observed / malicious` 事件，宿主实际弹出「DreamAV 紧急提醒」
窗口（按窗口标题枚举验证）。protect 模式的询问按钮和「记住选择」用合成 prompt 验证，
未在真实威胁上点过处置按钮。

---

## 9. 版本与变更

- `dreamav.__version__ = "0.14.1"`；
- 本版新增 `dreamav/guard/` 包（替换旧的单文件 `dreamav/guard.py`，`from dreamav.guard import Guard` 保持兼容）；
- 新增 `tools/guard_bench.py`、`tests/test_guard_r3.py`；
- 新增 [V15.3 规则严格校验/确定性优先级/值级规则](V15_UPDATE.md)；
- R0 文件执行门控、句柄防护、映像审计和测试包安装/卸载说明见 [R0_KERNEL.md](R0_KERNEL.md)；驱动未安装/加载验证；
- Chromium/Edge 本地浏览器域名扩展见 `browser-extension/`，仅拦截用户添加规则命中的顶层导航；未实现 WFP 全机网络过滤；
- R0 进程句柄、内核映像审计、Token、文件写入/删除和原始磁盘覆盖的当前边界见 [V15_UPDATE.md](V15_UPDATE.md) V15.8/V15.9；
- GUI/CLI/API 增加规则、保护项、询问、性能/监视状态；
- R3 桌面告警：WebView2 宿主原生窗口，低级别在屏幕右下角（不抢焦点、8 秒消失），
  紧急事件/待处置询问在屏幕正中且红色标题，可直接选处置动作；后台每 2 秒轮询，
  不再依赖「主动防御」面板是否打开；
- 规则新增 HKCU/WOW6432 BHO、RunServices/RunServicesOnce 旧式自启动。
- R3 规则扩充（2026-11-27/28）：命令行规则 18 → 45 条、内置注册表目标 46 → 67 个；
  新增 `tests/test_guard_rules_v2.py`；动作仍只告警或按 `hardening` 策略回滚，
  未新增内核拦截。验证结果与边界见 4.4。
- 模型、阈值、训练语料未动；判定仍由 DreamAV 引擎负责。
- 2026-12-13（0.33.0/0.33.1/0.34.0）：命令行规则 105 条、内置注册表目标 79 个、内置文件目标 8 个；
  新增漏洞驱动拦截（DreamAVKernel 0.13.12，名称/路径 + SHA-256 哈希 + 微软官方
  在线名单更新）、暴破攻击防护、横向渗透防护、`r0_block` 精确阻止联动；注册表
  hardening 子集可切到 R0 写前拒绝（`r0_registry_block`，76 条含 ControlSet 别名）；
  `block_new` 在受保护目录落盘后隔离；服务/计划任务规则视图改为如实标注
  “只告警/扫描”。证据：
  `evidence/guard_driver/driver_block_20261213-102523.json`、
  `evidence/guard_driver/r0_registry_20261213-104625.json`、
  `evidence/network_defense/network_defense_20261213-101545.json`。
- 2026-12-18（0.35.0）：命令行规则 **118 条**、敏感动作 **21 条**（`sensitive_action=block`
  仅 `protect` 下观察后终止命中调用进程；默认只告警）；新增关键进程句柄保护接入 Guard/CLI/UI
  （默认 LSASS + 自身，退出清理）；self-PPL 默认随 R0 启动自动对 Guard 进程启用；
  WFP 驱动接入 Guard 临时 IP 封禁/解封（`dreamav-wfp-callout`，旧版 Guard 路径可回退 Windows 防火墙）；
  DreamAVKernel 0.13.14 无固定上限哈希表 + 微软/LOLDrivers 聚合 **3064 条 SHA-256**；
  首次运行安装询问、`onboard status|apply`、GUI 状态卡片与 `install-wfp.ps1`。
  真机证据：`evidence/guard_driver/driver_hash_20261218-201636.json`（3065 条下发，
  末尾索引 3064 命中，`max_hashes=0`，服务/文件清理）、
  `evidence/guard_driver/self_ppl_20261218-201706.json`（0x31/7/7，helper WinError 5）、
  `evidence/guard_driver/key_process_20261218-201714.json`（LSASS 登记/清理）、
  `evidence/guard_driver/guard_real_20261218-201751.json`（真实 Guard 启动/停止）、
  `evidence/network_defense/wfp_backend_20261218-201651.json`（WFP callout 封禁/解封）。
  三组件当前已安装并运行（test-signed 开发驱动，非 WHQL/官方 PPL；边界见 TOP_TIER_DEFENSE 第 0 节）。
- 2026-12-18（0.36.0）：自保护内容基线与 R0 自保护/策略自动恢复；规则 **122 条** /
  敏感动作 **33 条**。真实探针模拟外部清除 self-PPL/关键进程/驱动策略并切回 monitor，
  watchdog 下一轮恢复全部状态（`r0_self_guard.checks=2/reapplied=1`）；同大小/同 mtime
  文件篡改由 SHA-256 捕获。证据 `evidence/guard_driver/self_guard_20261218-204236.json`。
  新增 `tools/self_guard_probe.py`、`tests/test_guard_r0_self_guard.py`。边界：R3 自保护
  仍是事后检测 + 用户态周期恢复，不是写前拦截/内核不可绕过防护，非官方 PPL/ELAM。

变更细节与验收记录见 [V15_UPDATE.md](V15_UPDATE.md)。
