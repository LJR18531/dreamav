# DreamAV V15：完整 R3 主动防御（2026-11-21 深夜）

需求原话：「像火绒一样实现完整 r3 防护。并确保没有 bug。也要确保系统性能」。

## 0. 一句话结论

把 R3（用户态）能做的防护面做完整了：文件、注册表、自启动、进程、服务/驱动、
计划任务、浏览器设置、受保护文件/注册表、自我保护、弹窗处置、审计、性能指标。

**仍然不是火绒的内核级防护**：没有 minifilter / 内核进程回调，做不到打开前拦截；
所有处置都是「发现后回滚/删除/挂起」。界面、文档、日志都按这个边界标注。

模型、阈值、训练语料没有改；判定仍由现有 DreamAV 引擎负责。

## 1. 新增/重写

| 文件 | 内容 |
|---|---|
| `dreamav/guard/__init__.py` | 公开 `Guard` / `default_dirs` / `parse_autostart_command`（旧单文件 `guard.py` → 包，导入路径兼容） |
| `dreamav/guard/winapi.py` | ctypes：RDCW（`FILE_FLAG_OVERLAPPED`，可取消）、`RegNotifyChangeKeyValue`、服务/任务删除、注册表读写/删除、哈希/路径 |
| `dreamav/guard/watchers.py` | 文件 RDCW + 轮询降级、注册表多键通知、进程 `psutil.pids()` 轮询 |
| `dreamav/guard/rules.py` | 22 个内置注册表目标、内置文件目标、用户规则/保护项、glob 匹配、原子持久化 |
| `dreamav/guard/protect.py` | 文件/目录备份还原、服务 ImagePath/ServiceDll 解析、任务 XML 解析、隔离/挂起/删除动作 |
| `dreamav/guard/scanner.py` | 有界优先级队列、单工作线程、`(path,size,mtime)` 缓存、引擎预热 |
| `dreamav/guard/prompts.py` | 待处理弹窗、超时默认动作、记住选择、并发上限、同 key 去重 |
| `dreamav/guard/audit.py` | 500 条环形事件 + JSONL 20 MiB 轮转 |
| `dreamav/guard/core.py` | 编排、状态、规则热更新、看门狗、自我保护校验、性能指标 |
| `tools/guard_bench.py` | 可复跑性能基准（空闲 CPU / 事件延迟 / 吞吐 / 内存 / 停止耗时） |
| `tests/test_guard_r3.py` | 13 项回归（真实 RDCW、真实 RegNotify、弹窗、缓存、全模块、CLI、Web API） |

## 2. 防护能力

| 模块 | 机制 | 处置 |
|---|---|---|
| 文件落地 | 递归 RDCW，64 KiB 缓冲，溢出重扫，失败降级 1.5s 轮询 | 恶意：隔离 + 删原件 |
| 自启动 | Run/RunOnce HKCU/HKLM/WOW + Startup 目录；可选启动基线扫描 | 恶意：删 HKCU 值；HKLM 需管理员 |
| 进程 | `psutil.pids()` 1s 轮询，新 PID 才取 exe/name；默认跳过 System32 | 挂起（默认）/终止 |
| 注册表加固 | RegNotify 多键 + 值级快照；Winlogon/AppInit/LSA/KnownDLLs/Session Manager/IFEO/Defender/防火墙 | 默认告警；`restore` 时回滚基线 |
| 服务/驱动 | Services 子树；ImagePath/Type/Start/ServiceDll/Parameters.ServiceDll | 恶意：`sc stop` + `sc delete`（管理员） |
| 计划任务 | TaskCache\Tasks；解析任务 XML Command/Arguments | 恶意：`schtasks /Delete /F`（管理员） |
| 浏览器 | IE 主页/搜索页、代理、Edge/Chrome 策略 | 默认告警；`restore` 回滚 |
| 保护文件 | Hosts、DreamAV 配置/规则；用户文件/目录；启动校验+10s 周期校验 | 改/删：从备份还原；目录可禁止新增可执行 |
| 自我保护 | 安装目录/配置/规则订阅；主程序哈希校验 | 配置/规则还原；主程序变化告警 |
| 弹窗 | GUI 允许/阻止/隔离 + 记住 + 倒计时（默认 25s，最多 32 条） | 用户选择后异步执行 |
| 审计 | `data/logs/guard.jsonl` + 内存环形缓冲 + 计数/性能 | 所有处置落日志 |

默认策略：

- `mode=monitor`：只告警；
- `mode=protect`：自动处置；GUI 可勾选「弹窗询问」；
- `hardening=alert`：加固只告警（默认，避免误改系统设置）；`restore` 才自动回滚；
- `hardening=off`：关闭加固与 Hosts 保护；
- 自我保护默认开；进程默认跳过 System32。

## 3. 关键修复（实现过程中真实踩到的坑）

1. **RDCW 必须用 `FILE_FLAG_OVERLAPPED`**：否则带 OVERLAPPED 参数调用会同步阻塞，
   `stop()` 取消不了线程；实测卡死。
2. **RDCW 的 ready 要在第一次 `ReadDirectoryChangesW` 发出之后**：否则
   `start()` 返回后立刻落盘的文件可能落在 arm 之前，事件丢失（重启测试抓到）。
3. **注册表 watcher 的 stop 不能 set 共享 stop_event**：规则热更新时重建订阅会把整个
   Guard 停掉；改成 per-watcher closing event。
4. **一个目录 watcher 失败不能停掉所有 watcher**：同样用 per-watcher closing。
5. **`Quarantine.add()` 只复制不删原件**：主动防御在写入隔离区成功后显式 unlink，
   失败返回 `partial`，不谎报。
6. **psutil `process_iter(["pid"])` 比 `pids()` 贵一个数量级**：改成 `pids()` 后
   1s 进程轮询空闲 CPU 从约 1.25% 降到约 0.31%。
7. **第一个恶意文件等模型加载 8-10s**：启动时异步预热引擎，本机加载约 2s，
   第一个事件不再等。
8. **规则热更新会触发自己的文件保护**：写规则前抑制事件，写后更新基线。
9. **重复文件事件风暴**：0.35s 去抖 + 文件稳定检查 + 同路径同类型去重 + 有界队列。
10. **ScanEngine 初始化块被误放进了 `_cleanup_stale_receptor_temp`**：发布包/源码上
    `status`、任何 `ScanEngine(...)` 都会 `NameError: use_tree`；已把初始化块移回
    `__init__`，`status`/扫描实测恢复。
11. **冻结包路径统一到 config**：日志（`logging_setup`）、PEiD 默认库、stage2、
    指纹/时序/开集缓存、oneclick 的 UPX 查找都改用 `DATA_DIR/MODELS_DIR/RULES_DIR/
    CACHE_DIR/PROJECT_ROOT`，不再落到 `_internal`；发布包日志现在在 exe 旁
    `data/logs/`。

## 4. 测试与验证

- `pytest tests -q --ignore=tests/test_seq_attn.py` → **89 passed**（新增 13 项）；
- `tools/ui_smoke.py` → **16/16 PASS**，截图 `data/tmp/ui_shots_r3c/06_guard.png`；
- 真实文件保护：改受保护文件 → 约 0.5-2s 内还原；
- 真实注册表保护：改 HKCU 测试键值 → 约 1s 内回滚并产生 `restored` 事件；
- 弹窗：恶意文件 → 待处理事件 → 选择隔离 → 文件删除；
- CLI：`python -m dreamav guard ... --duration 1 --json` 退出码 0；
- 全模块启动/停止：注册表 22 个目标（18 个存在/4 个等待创建），停止 < 1s。

性能（本机：Ultra 5 125H / Win11 26200）：

| 场景 | 空闲 CPU | 内存 | 负载 | 停止 |
|---|---|---|---|---|
| 假引擎全模块 100 文件 | 0.0% | 29.2 MB | 100 文件 1.14s，延迟均值 1009ms，丢弃 0 | 0.19s |
| 含进程轮询 | 0.31% | 29.5 MB | 1s 轮询 | 0.85s |
| 真引擎 5 文件 | 0.31% | 212.8 MB | 预热 1.99s；5 文件 2.26s；延迟均值 902ms | 0.17s |

## 5. V15.1 日志写入优化（2026-11-22 上午）

- **异步批量审计**：事件线程只入有界队列（4096），独立 `guard-audit` 线程每 0.5s 或
  128 条批量写 `guard.jsonl`，不再每条 `write+flush`；崩溃最多丢最后 0.5s，环形缓冲
  仍实时保留全部事件。
- **默认过滤**：`important` 只写检测/处置/弹窗/自启动/注册表/服务/任务/受保护文件；
  干净的“新进程已观察”不写盘（仍显示在界面事件里）。`all` 写全部，`off` 完全不写。
- **可配置**：CLI `--log-events important|all|off`；GUI「防护策略 → 事件日志」；
  API/设置 `audit_mode`。状态面板显示已写/待写/过滤/文件大小。
- **安全日志轮转**：`security.log` 8 MiB 轮转 `.1`（先轮转再写，`export` 仍能看到最新
  事件）；只记恶意/可疑，每 20 条或扫描结束 flush。
- 实测：100 个告警事件 → `guard.jsonl` **101 行 / 35.9 KB**，待写 0、丢弃 0、过滤 4；
  空闲进程轮询 0.31%，停止 0.21s。全量测试 **89 passed**（含审计/轮转测试）。

## 6. V15.2 规则可靠性、准确性、实用性（2026-11-22 上午）

- **可信上下文**（`dreamav/guard/context.py`）：用户可写目录、系统目录、MOTW ZoneId、
  WinVerifyTrust 内嵌签名、Microsoft 版本信息、脚本/快捷方式、命令行可疑 token。
  只用于**严重度**，签名不是放行白名单；引擎仍会扫描。
- **语义加固**（`dreamav/guard/expectations.py`）：Winlogon Shell/Userinit、AppInit_DLLs、
  LSA、KnownDLLs、Session Manager、IFEO、Defender、防火墙、IE/代理/浏览器策略的
  预期安全值/危险值。安全值不回滚、不刷盘，避免与合法设置互相打架。
- **信任优先**：用户 file/process/registry `allow` 规则优先于同匹配的告警/处置；
  file 规则可直接 `quarantine`（不依赖引擎）或只告警；重复规则拒绝。
- **规则测试**：GUI「规则与加固项 → 测试规则」/ API `guard_rule_test`，
  输入路径或 `HIVE\Key\Value` 返回命中的内置/自定义规则。
- 关键修复：`HIVE\Key\*` 现在也匹配根键本身（此前 allow/保护规则会漏掉根值）；
  Winlogon Shell/Userinit 必须是裸文件名或 System32 下的真实系统文件，
  `C:\Temp\explorer.exe` 不会被误判安全。
- 验证：`pytest` **89 passed**；UI **18/18**（含规则测试命中 Hosts）；89 项中新增
  `tests/test_guard_context.py` 9 项（上下文/预期值/allow/直接隔离/规则测试）。
  实测：系统 notepad system risk=0 low；临时未签名 exe unsigned risk=4 high；
  Defender DisableAntiSpyware=1 critical、=0 benign；allow 命中后扫描 0 次。

## 7. V15.3 规则可靠性/准确性（2026-11-22 下午）

- **动作/目标强校验**：文件规则只允许 `allow/alert/quarantine`，注册表规则只允许
  `allow/alert/restore`，进程规则只允许 `allow/alert/suspend/terminate`。旧版可以给
  文件规则选 `block_new`、给进程选 `quarantine`，实际只走告警，属于“看似生效”的
  可靠性问题；现在写入前拒绝并给出可用动作。加载旧规则时非法组合不加载并在
  `load_error` 里说明，不再静默降级。
- **确定性优先级**：allow 仍最高；其余命中按「更具体（无通配符/更长）→ 处置更强 →
  更早创建」排序，宽规则不再因为先创建而覆盖窄规则。
- **值级注册表规则修复**：`HKCU\Key|Value` 之前会把整个 Key 作为保护目标，导致同键
  其他值变化也触发回滚/告警；现在 `RegTarget/RegistryWatchSpec.value_pattern` 把
  快照和 diff 限制到目标值名（支持通配符）。
- **规则测试诊断**：返回 `effective` 最终生效规则、命中列表、冲突/风险提示
  （宽 allow 覆盖更具体规则、值级样例缺 `|ValueName`、未知类型等），GUI 直接显示。
- **新增 8 个高信号持久化目标**：AppCertDlls、Winlogon Notify、Print Monitors、
  W32Time TimeProviders、ShellServiceObjectDelayLoad、Netsh Helpers、HKLM/HKCU
  Policies\Explorer\Run；并补充对应语义预期（空值安全、用户可写 DLL 路径 critical）。
- 验证：`pytest tests -q --ignore=tests/test_seq_attn.py` → **104 passed**；
  UI smoke **19/19**。新增 `tests/test_guard_rules_v153.py` 6 项、`tests/test_r0_client.py` 9 项。

## 8. R0 内核骨架（2026-11-22 下午，初始历史状态）

- 新增 `driver/`：WDM 控制设备 + `CmRegisterCallbackEx` 注册表写前拒绝 +
  `PsSetCreateProcessNotifyRoutineEx` 进程创建前拒绝/事件；固定布局 IOCTL；
  SYSTEM/Administrators DACL；有界事件队列（256）。
- 新增 `dreamav/r0/`：Windows 用户态 client（ctypes）、保守规则桥接、
  `python -m dreamav.r0 status|sync|events|set-mode`。
- 构建：`driver/build.ps1` Debug/Release 通过；PE 校验 `Native` + `Check integrity`
  （进程回调必需）；Release SHA256 见 `bin/x64/Release/build-info.json`。
- **未加载**：当前无管理员、未开启 test signing；没有在真机验证注册表/进程拒绝，
  也没有做 Driver Verifier。不能写成“已获得内核拦截”。
- 当时尚未实现文件 minifilter、打开前文件拦截、键创建前阻止和正式签名；值级规则
  与 allow-list 后续在 V15.4 补上（精确值名/精确原生镜像路径）。
- 设计、加载前置条件、真机清单见 [R0_KERNEL.md](R0_KERNEL.md) 和
  [driver/README.md](../driver/README.md)。

## 9. V15.4 规则安全优先级 + R0 值级/allow-list（2026-11-22 下午，历史状态）

- **安全优先级修正**：旧版 allow 永远第一，宽泛的 `allow C:\Users\*` 会压掉更具体的
  `quarantine C:\Users\me\Downloads\bad.exe`。现在先按 specificity 排序，更具体规则
  优先；同一具体程度下 allow 才优先。规则测试会明确提示“更具体规则覆盖了更宽信任”。
- **命中统计**：用户规则显示累计命中次数（`hits`/`last_hit`，随规则保存），便于判断
  哪些规则真正在工作；内置规则不计数。
- **新增 UAC / 凭据提供程序 / BHO 目标**：UAC `EnableLUA=0`、管理员提权无提示、
  `LocalAccountTokenFilterPolicy=1`、GinaDLL、凭据提供程序/BHO 新增等有明确语义；
  正常值不回滚。
- **R0 阶段 1.1**：注册表规则支持**精确值名**（`HKCU\Key|Value`）；驱动保存
  `value_pattern` 并按 ValueName 匹配，用户值级 restore 规则可直接同步（通配值名
  仍跳过并报告）。新增 `DREAMAV_KEY_INPUT`（C/Python 均 2572 B）和值级事件。
- **R0 allow-list**：新增管理员配置的精确**原生镜像路径** allow-list（最多 16 个）；
  R3 自身路径通过 `QueryDosDevice` 转成 `\Device\...` 后自动加入，避免 block 模式
  拦住 R3 的回滚写入。allow-list 不是不可信进程的免死金牌，仅管理员可配置。
- 验证：`pytest tests -q --ignore=tests/test_seq_attn.py` → **105 passed**；
  UI smoke **19/19**；驱动 Debug/Release 重新编译通过，PE `Native + Check integrity`，
  `InfVerif /w` 通过。仍未加载/未做 Driver Verifier。

## 10. V15.5 信任库 + R0 文件引擎扫描（2026-11-22 下午，历史状态）

- **持久化信任库** `dreamav/trust/store.py`：`data/trust/trust.json` 记录 SHA256、来源
  路径、大小、来源与时间；路径信任绑定内容哈希，同步写旧 `hash_whitelist.txt` 兼容
  现有引擎。GUI 信任区改为显示来源/路径，API 新增 `trust_entries`；CLI 新增
  `r0 trust-list/add/add-file/remove`。
- **文件仍由引擎判定**：`FileScanBroker` 对 R0 文件事件调用
  `ScanEngine.scan_file`；信任库只提供 `trusted` 元数据/引擎哈希快路径，不在 broker
  中按路径或规则名直接判安全或恶意。
- V15.5 当时的过滤器仅按 monitor 描述，未接通本次门控运行 UI；当前源码另含默认关闭的
  PreCreate 门控，实际行为仍未由本轮运行验证。
- 原始测试和构建数字仅记录 V15.5 当时状态，不代表 V15.6 修改已验证。驱动未签名，未做真机加载/Driver Verifier。

## 11. V15.6 R0 文件门控运行区与安装脚本静态更新（2026-11-22）

- WebView2 主动防御页提供 R0 文件门控运行区：broker/过滤器状态、启动/停止、默认关闭的显式门控开关、决策计数、事件和错误；停止警告直接显示，不提供尚未实现的恢复或信任操作。
- API 启动 broker 固定使用 `gate=False`；broker 停止先请求关闭门控，再取消同步消息读取。无法确认门控关闭时返回可见警告，停止失败保留可重试状态。
- 驱动安装脚本改用 `DiInstallDriver`；卸载和安装回滚通过 Driver Store 中的已发布 INF 调用 `DiUninstallDriver`。实例路径校正为 `Services\\DreamAVFilter\\Parameters\\Instances`，不再假设 DIRID 13 文件位于 `System32\\drivers`。
- INF 使用 AntiVirus 类/GUID、`FSFilter Anti-Virus`、DIRID 13、架构装饰的 `DefaultInstall.NTamd64` 和 `Parameters\\Instances`，移除普通 `DefaultUninstall` 节。
- 版本更新为 DreamAV `0.13.1`、过滤器 INF `0.15.2.0`。此前章节中的测试/构建数字是对应历史版本的记录，不是本次验证。
- **本次仅静态检查**：没有运行 pytest、浏览器、构建、InfVerif、驱动安装/加载/卸载或 Driver Verifier。INF/API 与 PowerShell 安装脚本仍需在可回滚测试机验证。

## 12. V15.7 浏览器网站导航拦截（2026-11-22）

- 新增 `browser-extension/` Chromium/Edge MV3 扩展：用户手工录入域名，在弹窗点击添加时请求对应站点权限，并用浏览器 declarativeNetRequest 阻止匹配域名的顶层导航，重定向至扩展内本地告警页。
- 扩展源码随发布包复制到 `browser-extension/`；升级部署时替换该目录，不修改用户浏览器配置。
- 不提供 WFP 全机连接拦截、TLS 中间人、远程情报订阅或子资源拦截；IP 直连、未录入的别名域名和其他应用流量不在覆盖范围。
- 版本更新为 DreamAV `0.13.2`。仅作静态检查；没有运行浏览器、扩展、测试、构建或驱动。
- WebHost 源码没有显式处理 `WM_QUERYENDSESSION` / `WM_ENDSESSION`。不能据此断言伪造的窗口消息一定会被忽略：宿主正常返回时入口会停止本地 API 服务；宿主非零异常退出时入口会回退到默认浏览器并继续运行，直到 Ctrl+C。会话结束消息、普通窗口关闭与强制结束进程是不同路径，本次没有运行验证它们的实际行为。

## 13. V15.8 防护能力边界复核（2026-11-22）

- V15.8 历史记录：产品版本 DreamAV `0.13.3`；当时驱动接口/二进制版本为 `0.13.1`。本节描述保留为当时快照，当前能力以 V15.9 为准。
- 移除 R0 进程退出事件。`PsSetCreateProcessNotifyRoutineEx` 的退出通知不能拒绝退出；退出事件没有界面消费者，还会挤占 256 条内核有界事件队列。创建前按进程映像规则拒绝的逻辑保留。
- 扩展添加域名时请求 apex 与子域站点权限；移除拦截规则不会自动撤销浏览器权限。扩展仍只处理本地规则命中的顶层导航，不是 WFP。
- R0 源码能力矩阵：

| 面 | 当前源码实现 | 尚未实现 / 边界 | 可行防护点 |
|---|---|---|---|
| 进程 | 创建通知中按映像规则设置 `CreationStatus` 拒绝创建；当前版本另有显式登记的进程/线程句柄对象回调 | 退出通知不能拒绝退出；句柄防护默认关闭、名单为空，只覆盖回调支持削减的句柄权限；不能通用拦截命令解释器内的嵌套或加密命令，也不能对抗任意内核模式攻击者 | 对受支持脚本宿主可接 AMSI；句柄规则仅控制登记进程的部分句柄创建/复制权限 |
| 内存与 Token | 不提供跨进程内存读写或 Token 专用策略；句柄回调会削减部分受支持的 VM 写入/操作和句柄复制权限 | 不移除 VM_READ；不防护同进程访问、所有查询、Token 的全部访问路径或已执行内核代码；不能宣称阻止 Token 窃取 | 结合 LSASS PPL、Credential Guard 等 Windows 缓解措施；需独立配置、兼容性与权限验证 |
| 注册表 | 受保护键的值设置/删除、键删除/重命名、安全属性设置和 restore 操作可在 block 模式拒绝 | 不阻止查询；不阻止键创建（创建通知也可能代表打开已有键）；未实现 hive load、惰性写入/刷新拦截及对所有注册表操作的完整 CRUD 门控 | 逐项补充有明确 pre-operation 语义的变更类型；创建/打开需区分，不能为了拦创建而误拒绝读取或打开 |
| 文件 | minifilter 注册 Create/Cleanup；默认关闭的门控仅针对用户态 `FILE_OPEN` 且请求 `FILE_EXECUTE` 的请求 | 未注册文件写入、创建、删除/重命名或信息修改门控；不是反勒索保护。已取得内核执行权的恶意驱动可能攻击过滤器自身或绕开文件系统路径 | minifilter 增加写前、删除/重命名和 disposition 门控，配合按文件身份的行为检测与可恢复版本；需限定目标、降低误拦截并验证分页 I/O、死锁和性能 |
| 物理磁盘 | 无 | 没有物理磁盘设备打开/写入过滤、MBR/GPT 备份或覆写防护；文件系统 minifilter 不等于原始磁盘过滤 | 需独立存储栈过滤器检查目标设备、偏移和写入范围；MBR/GPT 备份是独立恢复能力，不会自动阻止覆写。必须在隔离测试机验证启动盘与存储兼容性 |
| 网络 | 浏览器扩展按用户添加的域名阻止顶层导航并打开扩展本地页面 | 没有 WFP 系统连接过滤；阻断网络连接本身也不会自动生成浏览器告警页。扩展权限、重定向和运行状态未作浏览器验证 | 全机连接策略需单独实现 WFP callout；浏览器本地告警页继续由扩展导航规则负责，不应把 HTTPS 中间人作为阻断的默认方案 |

- 这些缺口是新的内核/系统防护工程，不是把现有回调切到 block 模式即可补齐；需分别设计过滤点、策略、故障行为与性能预算，再在可回滚测试机验证。
- 修正关机路径描述：宿主正常退出时本地 API 服务在 `finally` 中停止；宿主异常非零退出会转到默认浏览器并继续等待 Ctrl+C，不会立即停止服务。静态源码不能证明伪造会话结束消息是否会触发宿主默认关闭行为。

## 14. V15.9 R0 句柄防护与映像审计（2026-11-28）

- DreamAV 产品版本为 `0.14.1`，R0 控制驱动协议版本仍为 1，驱动版本 `0.13.4`；既有 40 字节状态结构不变，新能力使用独立 IOCTL。
- 对象回调可登记最多 64 个运行中进程对象，并在显式启用后削减支持的进程/线程句柄权限。初始模式关闭、名单为空；内核句柄及当前进程创建路径豁免，重复登记不重复计数。对象身份按引用的 `PEPROCESS` 匹配，进程退出时移除。
- 回调不强制改写 `MAXIMUM_ALLOWED`，也不声称覆盖读取内存、任意查询、同进程访问、所有 Token 操作或内核攻击者。生效还依赖驱动已加载、对象回调注册成功、目标已登记以及显式启用；本轮没有运行时验证。
- `PsSetLoadImageNotifyRoutine` 仅记录系统模式映像加载，使用独立 64 项有界队列；队列满会计数丢弃，注册失败可经状态 IOCTL 读取。它是审计，不是加载阻止；用户态 CLI 可查看状态和排空事件。
- `g_ProtectedProcessLock` 统一为 push lock，通过 critical-region helper 操作；未实现的 IRP major function 显式回绝。
- Release 构建写入 `release-0.13.4`，未签名，未安装或加载。DreamAV 发布采用独立 `-OutputRoot`；只有显式加 `-IncludeDrivers -DriverOutputRoot <目录>` 才复制驱动产物，默认只带驱动源码。未运行 pytest、浏览器或运行时验证。

## 15. 已知限制

1. R3 无打开前文件拦截，处置是事后回滚/删除/挂起；R0 源码另有默认关闭的可选门控，仅覆盖过滤器识别的执行打开请求，尚未加载验证。
2. 进程轮询 1s；文件去抖 0.35s；注册表值级 diff 0.3s 合并。
3. HKLM/服务/任务/高完整性进程需要管理员；失败如实记录。
4. 服务删除不等于卸载运行中的驱动。
5. 整键/子键删除无完整备份，只能告警。
6. Startup `.lnk` 不解析目标；AMSI/ETW 未接入。
7. 自我保护不能阻止进程被结束。
8. R0 驱动与文件门控源码尚未加载验证；文件微过滤器除 monitor 事件外还包含可选同步引擎门控，默认关闭。
9. R0 值级规则只支持精确值名（不支持 `*`），allow-list 只作用于注册表回调，
   不豁免进程创建阻止。

完整设计与边界见 [ACTIVE_DEFENSE.md](ACTIVE_DEFENSE.md)。
