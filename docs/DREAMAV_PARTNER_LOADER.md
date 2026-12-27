# DreamAV 合作加载器（Partner Loader）接入规范 v1.1（2026-12-26 修订）

> **重要：2026-12-25 零内置规则修订（优先于本文旧内容）**
> - 合作加载器**不内置任何规则/策略**：旧版 33 条 `builtin.*` 规则已全部移除，`builtin_rules()` 恒为空；`builtin_policy.json` 不再读取，`--builtin-policy`、`builtin_policy`、`builtin_policy_path` 已移除/拒绝；`rules.builtins` 仅兼容保留（`count=0`、`deprecated=true`）；合作方必须通过 `rules.create` 等自行编写全部规则；`include_builtin` 为无操作兼容项。
> - `file_protect.status.builtin` 恒为 `{"enabled":false,"items":[]}`，`network.status.builtin` 恒为 `{"enabled":false,"policy":null}`；PPL/自保护声明只有合作方 `owner="partner"` 与加载器 `owner="loader"`，不再有 `owner="builtin"`。
> - **DreamAVApiGuard 1.8.1 多租户与 512 规则池（当前，2026-12-27）**：合作加载器固定使用合作租户 owner 1（DreamAV 主程序直接使用系统租户 owner 0，并上传 319 条原创系统规则：233 block / 86 monitor），两租户规则/模式/锚点/事件环隔离；共享 **512** 条规则总池、单租户上限 **480** 条、至少为另一租户保留 **32** 槽（系统常驻 319 条时合作租户最多可用 193 槽），池满返回碰撞错误不驱逐；合作方仍零内置规则（动作 `status/version/set_mode/set_rules/get_rules/rules/clear_rules/events/clear_events/set_anchor`，见第 11 节）。1.8.1 保持 wire layout 不变并将租户规则压缩改为 overlap-safe `RtlMoveMemory`；旧单租户或 256 槽驱动（`max_owners<2` / `max_rules<512`）返回 `ERR_CONFLICT(driver_version_conflict)`，`SET_RULES`/`GET_RULES` wire 尺寸 675848 字节、客户端按实际规则数发送前缀，详见 `docs/DREAMAV_APIGUARD_1.2_MULTI_TENANT.md` 与 `docs/KERNEL_RULES_APIGUARD_224.md` 第 22 节。
> - `drivers.catalog` 升级为 `catalog_version=8`、`driver_order=["kernel","filter","wfp","arp","guard","wesp","api_guard"]`；在 DreamAVKernel 0.16.0 BootGuard（MBR/GPT/启动扇区）与 DreamAVArp 1.0.0（ARP 防欺骗）基础上，新增 DreamAVApiGuard 1.3.0 多租户内核态 API 拦截驱动（进程/线程句柄、注册表、进程创建）：合作加载器固定使用合作租户 owner 1（DreamAV 主程序直接使用系统租户 owner 0，并上传 224 条原创内置系统规则），两租户规则/模式/锚点/事件环相互隔离，共享 256 条规则总池（合作租户保留 32 槽）且池满返回碰撞错误不驱逐；合作方仍零内置规则（动作 `status/version/set_mode/set_rules/get_rules/rules/clear_rules/events/clear_events/set_anchor`，见第 11 节）。旧单租户驱动（`max_owners<2`）会返回 `ERR_CONFLICT(driver_version_conflict)`，详见 `docs/DREAMAV_APIGUARD_1.2_MULTI_TENANT.md`。
> - BootGuard/ARP 事件在 `drivers.invoke(kernel,"boot_guard_events",...)` / `drivers.invoke(arp,"events",...)` 返回前自动规范化并送入合作方规则引擎（事件名 `boot_raw_write|boot_partition_table|boot_scsi_passthrough|boot_guard_event`、`arp_guard_event`；返回含 `evaluated`），告警 `object.event_data` 保留裁剪后的详情；**加载器后台轮询每轮自动排空这两个事件环**，`events.poll` 同步排空并返回 `guard_poll`。ARP 配置与绑定需满足交叉校验（`gateway_mac`/`gateway_ip`/`learn_gateway` 联动、绑定 MAC 非零单播、`flags=0`、IP 唯一且不等于网关 IP）。
> - DreamAVApiGuard 1.1.0 事件由加载器后台轮询与 `events.poll` 每轮自动排空，经 `normalize_api_guard_event` 归一化为 `event="api_guard_event"`（`source="dreamav-api-guard-kernel"`、`category=registry|process`、`action=blocked|would_block|observed`，`object` 含操作名/访问位/规则命中/阻断标志及 `registry_path/value_name` 或 `command_line`）送入所有已启用合作方规则引擎；可用 `kernel_api_guard` 模板生成规则。驱动未加载时 `guard_poll.api_guard={ok:true,processed:0,available:false}`，不使整次 poll 失败。
> - 许可证边界：`driver/` 闭源专有，发布包不携带驱动源码；`dreamav/partner/` 采用 **MIT + NO CLAUDE（MITNC-1.1，正式名 MIT + No Capture License，SPDX `LicenseRef-MITNC-1.1`，源码可用、非 OSI 开源）**，见 `dreamav/partner/LICENSE`，再分发须完整附带该许可及其第 1 节声明与第 2 节 NO CAPTURE 排除条款。
> - 精确动作、参数、响应与 AI 接入提示词见 `docs/DREAMAV_PARTNER_ZERO_BUILTIN_AND_BOOT_ARP.md`、`docs/DREAMAV_INTERNAL_PROTOCOL.md` 第 13 节与本文第 11 节；本文下文涉及内置规则/内置策略/五驱动的旧段落视为历史参考。

状态：实现版（2026-12-19）；参考实现：`dreamav/partner/`、`dreamav/ipc/protocol.py`。  
适用对象：需要接入 DreamAV 主动防御的合作方杀毒/EDR 产品及其 AI 编码助手。

> 结论先说：**合作方进程不直接打开 `\\.\DreamAVKernel`，也不需要使用旧内核设备 ABI。** 合作方只连接 DreamAV 合作加载器（`dreamav.partner.loader`）的命名管道，用 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 的 v1.1 协议完成认证，然后通过本文件规定的方法完成：
>
> - 信息获取：`system.info`、`driver.status`、`events.poll`、`alerts.list`；
> - 规则判断：`rules.validate`、`rules.simulate`、`rules.evaluate`、`rules.builtins`、`rules.templates`、`rules.instantiate`、`rules.velocity_stats`；
> - 拦截/处置：`response.request` + 规则 `enforcement=block/terminate`（经加载器调用 DreamAVKernel）；
> - 规则自管理：`rules.create/update/delete/set_enabled`（每个合作方只能改自己的规则，且始终与不可变内置规则同时生效）；
> - 自保护声明：`protection.protect_process/unprotect_process/status/list`（声明需要内核保护的合作方进程，阻止任务管理器结束、注入/写内存等危险访问）；
> - 实验性 PPL-like 进程保护：`protection.ppl_status/set_ppl/clear_ppl`（经 DreamAVKernel `0x823/0x824` 将非系统、当前未受保护的目标进程标记为 PPL-like 反恶意软件签名者；**不是微软官方 PPL/ELAM**，详见 5.4.1）；
> - 高级文件保护：`file_protect.*`（内置文件保护层 + 合作方独立层的无冲突合并，经 DreamAVFilter 访问控制端口执行）；
> - 网络控制：`network.*`（内置网络层 + 合作方独立层的无冲突合并，经 DreamAVWfp 过滤器执行）；
> - 全驱动全功能调用：`drivers.catalog / drivers.status / drivers.invoke`（经加载器统一查询并调用全部自研驱动 `DreamAVKernel`、`DreamAVFilter`、`DreamAVWfp`、`DreamAVArp`、`DreamAVGuard`、`DreamAVApiGuard` 以及 Windows 平台 **WESP（Windows Endpoint Security Platform）** 的**全部运行时能力**：内核状态/版本/扫描/事件/终止/名单/策略/保护声明/PPL/BootGuard，Filter 状态与访问控制重应用/受控清理，WFP 查询及合作方专属保留编号段的原始规则读写/应急锁定/出口与扫描守卫，ARP 防欺骗，API 内核拦截规则，Guard 策略/重置，WESP 探测/导出/调试标记、主动防御规则目录与离线评估、原生 BLOCK 规则目录、托管监控启停、事件缓冲与指标；加载器仍是唯一设备/单连接端口持有者，详见 5.8 与第 11 节）。
>
> 加载器默认开启自保护（`--self-protect` 默认开），启动时先激活内核自保护锚点再声明保护自身（可选 `--self-protect-ppl`），任一步失败即 fail-closed 拒绝启动；退出时按固定顺序释放连接、撤销 loader 声明并关闭锚点（详见 2.1）。
>
> 合作方规则、事件和审计按 `peer_id` 隔离；内置事件规则（`builtin.*`）不可被合作方修改；文件保护/网络控制/自保护的内置层由管理员配置且不可被协议修改。合作方无法关闭 DreamAV 自保护、清空审计或覆盖 DreamAV 内置规则。

---

## 1. 架构与信任边界

```
+-------------------+   命名管道 \\.\pipe\DreamAV.Internal.v1    +-------------------------+
| 合作方进程         |  v1.1 帧 / HMAC / 双向证明 / 序列防重放   | DreamAV Partner Loader  |
| ( PartnerClient ) | <======================================> | (管理员/SYSTEM 运行)    |
+-------------------+                                          |  - peers.json 认证       |
                                                               |  - 规则隔离存储          |
                                                               |  - 规则引擎/事件队列     |
                                                               |  - 审计日志              |
                                                               +------------+------------+
                                                                            | 唯一持有
                                                                            v
                                              +-------------------------+   +-------------------------+
                                              | 自研驱动: Kernel/Filter |   | WESP 平台（微软）        |
                                              | Wfp/Guard（设备/端口）   |   | espclient.dll + wesp.sys|
                                              +-------------------------+   +-------------------------+
```

- **加载器 = 特权边界**：只有加载器进程打开 `\\.\DreamAVKernel`、DreamAVFilter 访问控制保护端口、调用 DreamAVWfp 网络控制后端并持有唯一 WESP 监控 worker（`WespMonitor`）。合作方不需要、也不应直接操作驱动设备、WFP 或 WESP 句柄。
- **传输协议**：完全复用 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 的帧格式、4 帧握手、`Session`、防重放、错误码；本文件只补充“合作加载器 Profile”的方法和规则语义。
- **加载器管道**：默认 `\\.\pipe\DreamAV.Internal.v1`（`protocol.PIPE_NAME`，可用 `--pipe` 修改）；SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`，只允许 SYSTEM 与 Administrators 连接。
- **合作方认证**：`peers.json` 中的 `secret_hex`（至少 16 字节，推荐 32 字节随机数）+ 可选 `binary_sha256`（按连接客户端 PID 查询可执行文件哈希）。认证失败连续 5 次锁定 60 秒，对外只返回 `ERR_UNAUTHENTICATED (4001)`。
- **不传代码**：规则是声明式 `dreamav.rule.v1` JSON 谓词树；不传脚本、正则扩展语法、DLL、驱动或内存转储。

---

## 2. 启动加载器

### 2.1 命令行

```powershell
# 生产/真实驱动模式（需以管理员或 SYSTEM 运行；默认开启自保护）
python -m dreamav.partner.loader serve `
  --config "C:\ProgramData\DreamAV\peers\peers.json" `
  --rules-dir "C:\ProgramData\DreamAV\peers\rules" `
  --audit-log "C:\ProgramData\DreamAV\peers\logs\loader-audit.jsonl"

# 可选：同时申请实验性 PPL-like 保护加载器（驱动 >= 0.13.18）
python -m dreamav.partner.loader serve --self-protect-ppl --config ...

# 仅在排障/离线联调时显式关闭自保护（不推荐；生产禁止）
python -m dreamav.partner.loader serve --no-self-protect --config ...

# 可选：启动前显式安装并加载 DreamAV 驱动（需要管理员、有效签名包；
# 测试签名要求 testsigning=Yes 且 Secure Boot=Off）
python -m dreamav.partner.loader serve --load-driver --config ...

# 非真实驱动阶段可用离线演示/单元测试后端
python -m dreamav.partner.loader serve --backend mock --config .\peers.json
# 等价简写：python -m dreamav.partner serve ...

# 单独安装/启动驱动
python -m dreamav.partner.loader load-driver

# 向运行中的加载器发送已认证 system.shutdown（读取 peers.json 中该 peer 的密钥，需该 peer 有 system.shutdown 权限）
python -m dreamav.partner.loader shutdown --config "C:\ProgramData\DreamAV\peers\peers.json" `
  --peer-id partner.acme.av --reason "maintenance"
```

| 参数 | 说明 |
| --- | --- |
| `--config` | `peers.json` 路径；默认 `%ProgramData%\DreamAV\peers\peers.json` |
| `--rules-dir` | 每合作方规则 JSON 目录；默认 `%ProgramData%\DreamAV\peers\rules` |
| `--audit-log` | 审计 JSONL 路径；缺省为 `rules-dir` 同级的 `logs\loader-audit.jsonl` |
| `--pipe` | 命名管道名；默认 `\\.\pipe\DreamAV.Internal.v1` |
| `--backend r0\|mock` | `r0`（默认，真实 `R0Backend`）或 `mock`（内存后端） |
| `--load-driver` | 显式调用 `dreamav.onboarding.install_drivers(...)` 安装并启动驱动；默认加载全部组件 `kernel,filter,wfp,arp,api_guard`（可用 `--components` 覆盖；ARP 由 `driver/install-arp.ps1` 通过 `netcfg` 安装，API 内核拦截驱动由 `driver/install-api-guard.ps1` 安装） |
| `--components` | 配合 `--load-driver`，逗号分隔的组件列表，默认跟随 `PARTNER_COMPONENTS`（`kernel,filter,wfp,arp,api_guard`） |
| `--self-protect` | **默认开启**。让加载器进程调用 `SET_KERNEL_SELF_PROTECTION(confirmed=true)` 成为内核自保护锚点，并把加载器 PID 登记为 `owner="loader"` 保护声明（不可被合作方撤销） |
| `--no-self-protect` | 显式关闭加载器自保护（仅排障/离线使用；生产环境禁止，否则加载器可被低权限/任务管理器直接终止） |
| `--self-protect-ppl` | 在自保护基础上为加载器进程申请实验性 PPL-like（`antimalware`，驱动需 ≥ 0.13.18）；申请失败会 fail-closed 拒绝启动 |
| `--feature-dir` | 文件保护/网络控制/自保护声明持久化目录；默认 `<rules-dir>/../features` |
| ~~`--builtin-policy`~~ | **已移除**：合作加载器零内置策略，由合作方通过 `file_protect.*`/`network.*`/`protection.*` 显式声明 |
| `--poll-interval` | 后台事件轮询间隔秒数（默认 `0.05`，最小 `0.01`）；每轮同时排空内核事件与 BootGuard/ARP/DreamAVApiGuard 事件环并评估合作方规则，启动即立即抓取，满 256 条内核事件时连续追批（最多 8 批后让出）再等待，缩短恶意事件排队延迟 |
| `--no-background-poll` | 禁用后台轮询（仅由客户端 `events.poll` 触发排空） |
| `--project-root` | 可选，配合 `--load-driver` |

> 启动日志只打印加载器版本（当前 `1.6.0`）、管道名、合作方数量、后端摘要（不打印任何密钥/proof/MAC）与各特性层摘要；`console_control` 字段标明 `ctrl_c_ignored`/`ctrl_break_ignored` 与 `shutdown_method="system.shutdown"`。

#### 2.1.1 启动前检查、启动顺序与退出顺序（必须遵守）

**启动前检查：**
1. 以管理员或 SYSTEM 运行加载器；合作方也需属于 Administrators（管道 SDDL 仅允许 `SY`/`BA`）。
2. 准备好 `peers.json`、规则目录、`feature-dir` 和（可选）`builtin_policy.json`，确保加载器对这些路径有读写权限；`builtin_policy.json` 只允许管理员修改。
3. 驱动需已安装并加载（驱动运行时能力由 `drivers.status` 反映；安装/加载不在协议内）。`serve --load-driver` / `load-driver` 默认负责 `kernel,filter,wfp,arp,api_guard`（ARP 通过 `driver/install-arp.ps1` 的 `netcfg` 路径，API 内核拦截驱动通过 `driver/install-api-guard.ps1`；可用 `--components` 指定子集）；`DreamAVGuard` 必须按 `driver/build-wfp.ps1 -Driver DreamAVGuard` 单独安装/加载。测试签名环境要求 `testsigning=Yes` 且 Secure Boot=Off，否则驱动无法加载。**WESP 不是 DreamAV 自研驱动，不需要 `--load-driver` 安装**：它由 Windows 11 25H2/26H2 预览版（build 26200.9818/26300.9818+）自带 `espclient.dll` + `wesp.sys` 提供，加载器在调用 `wesp.probe/start` 时按需探测；**Windows 10 或更早系统（NT build < 22000）上 `probe`/`status` 显式返回 `os_below_windows_11=true`、`os_supported=false`、`loadable=false`、`reason="wesp_requires_windows_11"` 以及“当前系统低于 Windows 11，WESP 不可用”的 `error`，`wesp.start` 在启动 worker 前即拒绝并返回 `ERR_BACKEND_UNAVAILABLE(reason="wesp_requires_windows_11", retryable=false)`**；Windows 11 但缺少运行时/非支持预览版时 `drivers.status` 的 `wesp.available=false`，`wesp.start` 分别返回 `ERR_BACKEND_UNAVAILABLE(reason="wesp_runtime_missing"/"wesp_preview_build_required", retryable=false)`；其它平台不可用/启动失败仍返回 `reason="wesp_unavailable"`；缺少管理员权限时 `wesp.start` 返回 `ERR_FORBIDDEN(reason="wesp_requires_admin")`；`rules`/`native_rules`/`rules_evaluate`/`schema` 离线目录与评估在任意 Windows 上可用。启动前确认没有其他进程占用单连接端口（`\DreamAVFilterProtectPort`、`\DreamAVGuardControl`），否则对应动作会返回 `ERR_CONFLICT`/`ERR_BACKEND_UNAVAILABLE`（加载器不会抢占）。
4. 确认没有其他进程持有 DreamAVKernel 自保护锚点；已有锚点时 `enable_self_protection()` 只有幂等成功才可继续，否则 fail-closed。

**启动顺序（`serve` 内部）：**
0. **控制台信号免疫（最先执行）**：`serve` 调用 `SetConsoleCtrlHandler` 注册忽略回调，返回 `TRUE` 处理 `CTRL_C_EVENT`、`CTRL_BREAK_EVENT`、`CTRL_CLOSE_EVENT`、`CTRL_LOGOFF_EVENT`、`CTRL_SHUTDOWN_EVENT`。因此在控制台按 Ctrl+C、恶意进程 `AttachConsole + GenerateConsoleCtrlEvent` 模拟 Ctrl+C/Ctrl+Break 都不会停止加载器或撤销主动防御；`Ctrl+C` 不再走 `KeyboardInterrupt` 正常退出路径；关闭控制台窗口事件同样被拦截（系统级关机/注销最终由操作系统终止所有进程，不属于恶意软件可单方面触发的普通信号）。若注册失败则启动失败退出码 2（绝不带着可被信号打断的状态开放管道）。停止加载器只能通过已认证的 `system.shutdown` 协议请求或本地管理员 `shutdown` 子命令；硬终止 `TerminateProcess` 由内核自保护声明拦截，实现“只有授权通道能优雅退出”。
1. 解析参数；需要时先执行 `--load-driver`（失败立即退出码 1）。
2. 加载 `peers.json`、`RuleStore`、创建后端（`R0Backend` 或 `MockBackend`），构造 `LoaderService`（加载并校验内置策略，创建保护/文件/网络管理器并挂接驱动网关；此时尚未开放任何管道）。
3. 调用 `start_features(loader_pid=本进程, self_protect=True, self_protect_ppl=..., background_poll_interval=...)`：
   - **先**激活内核自保护锚点（`enable_self_protection`，若 `backend.info().self_protection` 已激活则幂等复用；失败记录 `stage="loader_self_protection"`）；
   - **再**登记加载器保护声明（`protection.add_builtin(loader_pid, owner="loader")`；`--self-protect-ppl` 时附带 `ppl="antimalware"`，失败记录 `stage="loader_protection"` 或 `"loader_ppl"`）；
   - 任何 `loader_*` 阶段错误、锚点未 ok 或未取得 `loader_protection` 时 → **fail-closed**：向 stderr 打印 `stage="loader_self_protection"` 错误、调用 `service.close()` 清理已申请的部分状态、返回退出码 1，**绝不创建命名管道**；
   - 随后恢复 `builtin_policy.json` 中 `protected_processes`（含可选 PPL）→ `protection.restore()`（校验镜像/创建时间并重建合作方保护声明，清理 PID 复用）→ `file_protect.reapply()`（内置+合作方文件层）→ `network.reapply()`（内置+合作方网络层）；
   - 启动后台事件轮询线程（默认 0.05s，启动立即抓取；`--no-background-poll` 则不启动）；
   - 打印 `dreamav.partner_loader.started` 事件（含 `features` 报告、`wesp` 平台摘要与 `warnings` 列表）；若当前系统低于 Windows 11（WESP 不可用），启动时会额外向 stderr 输出一条 `dreamav.partner_loader.warning` JSON（`code="wesp_requires_windows_11"`、含“当前系统低于 Windows 11，WESP 不可用”与改用 R0/R3 的提示），并在 started 事件的 `warnings` 中保留同一提示。
4. 最后创建并进入 `WindowsPipeServer.serve_forever()` 监听管道。管道在保护/策略/轮询全部就绪后才出现，合作方一旦能连接即可获得完整防护。

**退出顺序（仅由已认证 `system.shutdown`、本地管理员 `shutdown` CLI（同样走协议）或异常退出 finally 触发）：**
1. 具备 `system.shutdown` 权限的已认证调用方发送 `system.shutdown {"confirm":true,"reason":"..."}`；服务端在会话线程中**先发送成功响应**并调用 `note_shutdown_response_sent()`，然后断开该会话；`shutdown` 监听线程随即调用 `pipe.stop(close_clients=False)` 唤醒阻塞的 `ConnectNamedPipe` 并停止接受新连接（不立即切断正在发送响应的流）。
2. 主线程在 `finally` 中等待 `wait_shutdown_response(0.5)`（最多 0.5 秒让 ack 发出；即使调用方已断开也不会卡住），再 `pipe.stop(close_clients=True)` 关闭所有活跃客户端流，`pipe.join(timeout=1.0)` 等待连接处理线程退出。
3. `service.close()`（幂等）：
   1. 置 `_closed=true` 并停止后台轮询线程（此后任何新请求返回 `ERR_BACKEND_UNAVAILABLE`，`message="loader is shutting down"`，`retryable=true`）；
   2. 撤销加载器保护声明 `protection.unprotect("loader", loader_pid)`（若带 PPL 一并清除）；
   3. 关闭内核自保护锚点（真实后端 `set_kernel_self_protection(false, confirmed=true)`；Mock 移除 anchor）；
   4. `drivers.close()`：关闭 WESP 监控（若已由合作方通过 `wesp.start` 启动：真实模式调用 `WespMonitor.stop()` 优雅停止 worker；Mock 置为 stopped）并清空 WESP 事件缓冲、释放 Guard 控制端口连接（驱动自动恢复 allow/allow/allow）并关闭状态查询线程池；
   5. `file_protect.close()`：释放 Filter Protect 端口（驱动自动清空运行时访问规则，持久层文件保留到下次启动 reapply）；
   6. `network.close()`：WFP 网络控制规则按既有设计保留在驱动中（下次启动 `network.reapply()` 校验/恢复）；
   7. `backend.close()`：关闭内核等设备句柄。
   > 关闭顺序说明：`service.close()` 先在锁内完成 `_closed=true`、撤销 loader 声明、关闭锚点并捕获各管理器，再**释放锁**逐个关闭 `drivers/file_protect/network/backend`。这样 `WespMonitor.stop()` 等待 reader 线程退出时，即使仍有 WESP 回调触发也会看到 `_closed=true` 并立即返回，不会与 `service._lock` 形成死锁；WESP 事件缓冲由 `drivers.close()` 内的 `WespRuntime.close()` 清空。
4. 进程返回退出码 0（正常退出）；加载器不删除持久化规则/策略/声明/审计。

**崩溃/断电场景（未走正常退出）：**
- 内核自保护锚点随加载器进程对象销毁自动释放；Guard 控制端口断开 → 驱动自动 `GuardPolicyReset` 恢复 allow；Filter Protect 端口断开 → 驱动清空运行时访问规则（持久层保留，下次启动恢复）；WFP 中网络控制/合作方规则持久保留，下次启动 `network.reapply()` 核验；WESP 监控 worker 随加载器进程退出而终止，WESP 侧不会残留跨进程句柄（重启后合作方需重新调用 `wesp.start`）。
- 崩溃时加载器自身的保护声明可能留在驱动保护列表与 `protection.json` 中（下一次启动时因新 PID/镜像/创建时间不匹配被 `protection.restore()` 清理）；合作方 `partner`/`builtin` 保护声明保留并在下次启动恢复。
- 若重启时旧加载器仍存活（PID 复用/双实例），新实例的锚点激活或 loader 声明可能失败 → 按 fail-closed 拒绝启动；**不要通过删除保护声明或关闭自保护来绕过**，应先停止旧实例。

### 2.2 `peers.json` 与权限

```json
{
  "schema": "dreamav.peers.v1",
  "peers": [
    {
      "peer_id": "partner.acme.av",
      "name": "ACME AV",
      "secret_hex": "64位十六进制（32字节随机数，至少16字节）",
      "enabled": true,
      "permissions": [
        "system.read",
        "system.shutdown",
        "events.read",
        "events.publish",
        "rules.read",
        "rules.simulate",
        "rules.write",
        "response.request",
        "protection.read",
        "protection.write",
        "ppl.read",
        "ppl.write",
        "file_protect.read",
        "file_protect.write",
        "network.read",
        "network.write",
        "driver.read",
        "driver.write"
      ],
      "binary_sha256": [],
      "max_rules": 256,
      "notes": "合作方主程序"
    }
  ]
}
```

- `peer_id`：`[A-Za-z0-9._:-]{1,80}`，同时决定规则文件 `rules/<peer_id>.json`；不得重复。
- 省略 `permissions` 时默认仅：`system.read`、`events.read`、`events.publish`、`rules.read`、`rules.simulate`。
- `system.shutdown` 默认不授予；仅应授予受信管理员控制进程。具备该权限的 peer 发送 `system.shutdown {"confirm":true}` 可使整个加载器优雅退出（先返回响应，再停管道、撤销 loader 自保护声明、关闭内核锚点并释放驱动）；`session.bye` 只关闭当前连接。恶意软件模拟 Ctrl+C/Ctrl+Break 或关闭控制台不会触发退出。为避免管理员把自己锁死，部署时至少保留一个可信 peer 拥有该权限并保管好 `peers.json` 写权限。
- `rules.write` 和 `response.request` 必须显式授予：
  - `rules.write`：允许创建/更新/删除/启停**本合作方自己的**规则；
  - `response.request`：允许 `response.request` 方法，并且是规则 `enforcement=block/terminate` 主动拦截/终止的必要条件（两者缺一不可）；
  - `protection.read/write`：查询/声明需要内核自保护的进程（只有 `write` 才能 `protect_process/unprotect_process`）；
  - `ppl.read/write`：查询/声明/撤销实验性 PPL-like 进程保护（`ppl.read` 用于 `protection.ppl_status`，`ppl.write` 用于 `protection.set_ppl/clear_ppl`；需要驱动 `0.13.18+`，默认不授予）；
  - `file_protect.read/write`：查看/管理本合作方文件保护层（`write` 才能增删路径、授权、启停、重应用）；
  - `network.read/write`：查看/预演/设置本合作方网络控制层（`write` 才能 `set_policy/set_enabled/clear/reapply`）；
  - `driver.read/write`：经 `drivers.catalog/status/invoke` 调用全部自研驱动及 WESP 的只读动作（`driver.read`）和有状态的控制动作（`driver.write`，包括 `DreamAVGuard.set_policy/reset`、`DreamAVApiGuard` 写动作与 WESP `start/stop/clear_events`）；`DreamAVKernel.drain_thread_events` 与 0.14.0+ `drain_handle_events` 另需 `events.read`；`wfp` 的 `egress_guard_clear`/`sweep_guard_clear`/`port_scan_guard_clear` 也需 `confirm=true`；默认均不授予；Filter/WFP 的写操作仍由 `file_protect.write`/`network.write` 经各自专用方法控制；
  - 权限被撤销后立即生效：正在排空事件时若已无 `response.request`，原 `block/terminate` 规则降级为告警（`action=alerted`）；无对应特性权限时相关方法返回 `ERR_FORBIDDEN (4003)`。
- `binary_sha256`（可选）：非空时加载器按管道客户端 PID 读取可执行文件 SHA-256，必须命中列表才允许认证。
- 文件按 mtime 自动重载；损坏的编辑保留上一次有效登记。轮换密钥/禁用合作方不需要重启监听。

---

## 3. 会话与握手

与 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 第 2 节完全一致，不再另造帧格式。合作方可直接使用 `dreamav/partner/client.py` 的 `PartnerClient`：

```python
from dreamav.partner.client import PartnerClient

client = PartnerClient.connect_pipe(
    r"\\.\pipe\DreamAV.Internal.v1",
    "partner.acme.av",
    "64位十六进制密钥或原始密钥字节",
)
ready = client.handshake()
print(ready["protocol"], ready["permissions"], ready["limits"])

info = client.request("system.info", {})
print(info["backend"])          # 驱动是否可用、版本、模式等

client.request("rules.create", {"rule": {...}})
events = client.request("events.poll", {"since_seq": 0, "max_events": 128})
client.bye()
```

握手要点：

1. `session.hello` 的 `client.peer_id` 必须在 `peers.json` 中存在且 `enabled=true`；v1.1 必须提供 32 hex `nonce_c`。
2. 推荐 `protocol={"min":"1.0","max":"1.1"}`；加载器选择共同最高版本。
3. `session.ready` 返回 `session_id`、`protocol`、`peer_id`、`permissions`、`limits`、`loader_version`；v1.1 必含 `server_proof`，客户端必须用 `verify_proof(server_auth_proof(...), ready["server_proof"])` 校验。
4. 认证成功后双方 `seq` 从 0 开始，方向密钥按 v1.1 nonce 绑定 KDF 派生；任何 MAC/序列/解析错误 fail-closed，必须重连重握手。
5. 未知 `peer_id`、被禁用、密钥错误、哈希不匹配、锁定中均只得到 `ERR_UNAUTHENTICATED`（未知 peer 直接断开，不泄露是否存在）。
6. 幂等方法：`rules.create/update/delete/set_enabled` 和 `response.request` 支持 `idempotency_key`（缺省用请求 `id`），加载器缓存 10 分钟结果，相同键不会重复执行。

---

## 4. 规则规范：`dreamav.rule.v1` + Partner 扩展

合作方规则就是内部协议第 5 节的 `dreamav.rule.v1`，额外支持以下可选顶层字段：

| 字段 | 取值 | 默认 | 说明 |
| --- | --- | --- | --- |
| `enforcement` | `record` \| `alert` \| `block` \| `terminate` | 按 `action_hint` 推导 | 实际执行级别；`block_candidate` 只推导为 `alert`，不会隐式拦截 |
| `enabled` | `true` \| `false` | `true` | 是否启用；`rules.set_enabled` 等价修改 |
| `priority` | 整数 `-100000..100000` | `0` | 优先级，越大越先评估/排序；用于多规则命中排序、告警 top-rule 与 `rules.evaluate` 结果顺序 |
| `velocity` | 对象，见 4.2.1 | 无 | DreamAV 原创双窗频率/目标基数子句；只在用户态评估，不进入驱动静态块名单 |
| `template` | 对象 | 无 | `rules.instantiate` 生成时记录的模板 ID 与解析参数（只读元数据，不接受脚本/代码） |

示例：拦截指定进程：

```json
{
  "schema": "dreamav.rule.v1",
  "id": "partner.acme.block_dropper",
  "title": "ACME: 拦截投放器",
  "description": "阻止 C:\\Users\\Public\\drop.exe 启动",
  "severity": "high",
  "action_hint": "alert",
  "enforcement": "block",
  "enabled": true,
  "events": ["process_create"],
  "condition": {"field": "subject.image", "op": "iequals", "value": "C:\\Users\\Public\\drop.exe"}
}
```

示例：注册表持久化阻止（复合条件只在用户态评估并告警；简单单叶可同步到内核）：

```json
{
  "schema": "dreamav.rule.v1",
  "id": "partner.acme.run_key",
  "title": "ACME: Run 键持久化",
  "severity": "medium",
  "enforcement": "alert",
  "events": ["reg_set_value"],
  "condition": {"all": [
    {"field": "object.registry_path", "op": "icontains", "value": "\\software\\microsoft\\windows\\currentversion\\run"},
    {"field": "subject.pid", "op": "gte", "value": 4}
  ]}
}
```

### 4.1 字段与事件

加载器把 DreamAVKernel 原始事件归一化为规则上下文（字段名与 `RULE_FIELD_PATHS` 一致）：

| 归一化 `event` | `category` | 主要字段 |
| --- | --- | --- |
| `process_create` | `process` | `subject.pid/parent_pid/image`、`action`（`observed`/`blocked`）；源事件提供时附带 `subject.command_line`、`subject.parent_image` |
| `process_terminate` | `process` | `subject.pid/parent_pid/image` |
| `reg_set_value` / `reg_create_key` | `registry` | `object.registry_path/path`、`object.value_name`、`subject.pid/image` |
| `thread_create` | `thread` | `subject.pid/image`、`object.thread_id` |
| `process_load_image`（映像审计） | `image` | `subject.image`、`object.path` |
| `boot_raw_write` / `boot_partition_table` / `boot_scsi_passthrough`（`boot_guard_events`） | `volume` | `subject.pid`、`object.disk_index/operation/operation_name/offset/length/data_length/blocked`；`action=blocked` 表示驱动已阻断 |
| `arp_guard_event`（`arp.events`） | `network` | `subject.ip/mac/interface_index`、`object.direction/operation/reasons/reason_names/sender_mac/sender_ip/target_mac/target_ip/blocked/gateway_mismatch/static_mismatch/duplicate_claim/invalid_sender`；`action=blocked` 表示驱动已丢弃该帧 |

可用字段与操作符完全遵循内部协议 `RULE_FIELD_PATHS` / `RULE_OPS`：`equals/not_equals/iequals/contains/icontains/startswith/endswith/glob/path_match/regex/iregex/in/not_in/exists/gt/gte/lt/lte/bitmask_any/bitmask_all`；组合节点仅 `all`/`any`/`not`。禁止脚本、代码字段和危险正则（回溯引用/环视/命名分组）。`path_match` 是 DreamAV 原创的 Windows 路径通配：大小写不敏感，`*` 跨分隔符、`?` 单字符、`<` 单级路径分量、末尾 `>` 匹配目录本身及其后代，并支持 `$(SystemRoot)`、`$(SystemDrive)`、`$(ProgramData)`、`$(ProgramFiles)`、`$(ProgramFiles(x86))` 变量展开（详见内部协议第 5 节）。

### 4.2.1 DreamAV 原创规则扩展：双窗频率/目标基数与场景模板

为降低规则编写门槛并提升对“低频慢速/批量篡改”类行为的检出，加载器在 `dreamav.rule.v1` 上增加了以下原创能力（仅借鉴公开规则思想，未复制任何第三方代码/规则/二进制）：

1. **双窗目标基数频率子句 `velocity`**：
   - `window_s`（0.05–3600 秒，必填）与 `threshold`（1–1000000，必填）定义短窗突发阈值；
   - `mode: "distinct_targets"`（默认，推荐）统计窗口内去重后的目标值个数，`"count"` 统计原始事件次数；`target_field` 默认 `object.path`；`actor_fields` 默认 `["subject.pid","subject.image"]`，按行为主体分桶，互不串扰；
   - 可选低慢检测：`sustain_window_s`（必须 ≥ `window_s`）与 `sustain_threshold`（必须 ≥ `threshold`，两者必须同时提供）；短窗突发或长窗累积任一达标即命中；
   - `cooldown_s`（默认等于 `window_s`）触发后进入冷却锁存，冷却期内同桶事件继续命中（`reason: "cooldown"`）且不重复累计；冷却结束后从干净周期重新计数；
   - 状态有界：引擎总桶上限 4096、单桶事件上限 2048（LRU 回收）；规则更新/删除/启停、`rules.instantiate --create` 替换与加载器重启会清空对应合作方状态；`rules.simulate/evaluate` 每次请求使用独立临时状态，不污染线上判定，且批量 `events` 按顺序累计；
   - 示例（5 秒内同一进程修改 ≥12 个不同文件触发，冷却 60 秒）：

```json
{
  "schema": "dreamav.rule.v1",
  "id": "partner.acme.ransom_burst",
  "title": "ACME: 批量文件篡改",
  "severity": "critical",
  "action_hint": "alert",
  "enforcement": "alert",
  "events": ["file_write", "file_create", "fs_set_file_information"],
  "condition": {"field": "object.path", "op": "path_match", "value": "D:\\Work>"},
  "velocity": {"window_s": 5, "threshold": 12, "mode": "distinct_targets",
               "target_field": "object.path",
               "actor_fields": ["subject.pid", "subject.image"],
               "cooldown_s": 60}
}
```

2. **场景规则模板（`rules.templates` / `rules.instantiate`）与参数组**：
   - 模板是“参数 → 标准 `dreamav.rule.v1`”的受控展开层，生成结果仍走原有 `validate_rule_for_loader` 校验、规则存储、内核同步与评估链路，不引入脚本或新执行面；
   - 内置 7 个模板：`doc_shield`（文档保护）、`privacy_shield`（隐私读取保护）、`process_guard`（进程守护）、`autorun_lock`（自启动项锁）、`script_chain_guard`（脚本链防护）、`ransom_burst`（勒索批量篡改拦截）、`velocity_guard`（通用频率/基数规则）；
   - 参数值可用 `{"$group":"组名"}` 引用顶层 `groups` 中可复用的字符串列表（也支持在列表中混用），未知组/未知参数/缺失必填参数返回 `ERR_RULE_INVALID (5101)`；
   - `rules.instantiate` 默认只预览（`create:false`，返回规则不落盘）；`create:true` 时需 `rules.write`，若 `enforcement` 为 `block/terminate` 还需 `response.request`，创建成功后返回 `sync` 报告并清除该合作方旧频率状态；
   - 模板目录、参数说明和默认值通过 `rules.templates` 获取，AI/合作方可先读目录再实例化，禁止传脚本/代码字段。

3. **性能与优先级**：
   - `RuleStore` 维护按事件名索引的缓存（规则文件 mtime/size 变化时失效），每个事件只遍历声明了该事件的规则；规则按 `(priority 降序, rule id)` 排序；
   - `path_match` 编译后 LRU 缓存，事件路径归一化也做有界缓存，热路径不重复编译正则；
   - 频率引擎每事件每规则仅做 O(1) 摊销的窗口维护（双端队列 + 目标计数表），不分配扫描全量历史。

> 限制：`velocity` 规则不能抽成驱动静态块名单（`extract_kernel_block_hints` 对含 `velocity` 的规则返回空，`sync.skipped` 给出原因），仅在用户态产生告警/响应；`path_match` 属于复合/通配条件，同样只走用户态。规则状态为内存易失状态，加载器重启后重新累计。

### 4.2 执行语义

1. 每个驱动/发布事件都会同时用**不可变内置规则**和**所有已启用合作方的启用规则**评估；对每个合作方，命中集合 = 内置命中 + 该合作方自己的命中，写入**该合作方自己的事件队列**（最多 512 条，按序号递增，溢出丢最旧；审计不删）。若当前没有任何启用的合作方但内置规则命中，加载器仍执行内置动作并以 `peer_id="builtin"` 写审计。
2. 告警事件字段：
   - `source = "dreamav-partner-loader/<peer_id>"`，`category` 取自原事件；
   - `action`：`recorded` / `alerted` / `terminated` / `blocked` / `block_requested` / `action_failed`；
   - `object.matched_rules`（同时包含 `builtin.*` 与合作方规则 ID）、`object.enforcement`、`object.action_result`、`object.source_event`；
   - `labels` 包含 `partner:<peer_id>`、`rule:<最高优先级规则 id>`、`enforcement:<级别>`、`dreamav-partner-loader`；命中内置规则时另加 `dreamav-builtin`。
3. `enforcement` 强弱：`terminate > block > alert > record`；多规则/多合作方同时命中同一原始事件时取最强，并记录全部命中规则 ID。
4. 主动响应：
   - 同一原始事件共享一次响应决策缓存：即使多个规则、多个合作方同时命中需要终止的 `process_create`，加载器也只调用驱动终止一次，避免重复处置与重复审计副作用；
   - 若合作方没有 `response.request`，其自身的 `block/terminate` 降级为 `alert`，但内置规则/其他具备权限的合作方仍可独立触发处置；
   - 原事件 `action="blocked"`（驱动已阻断）：记为 `blocked`，不再重复终止；
   - `process_create` 命中 `block/terminate` 且具备 `response.request`：加载器调用驱动终止该 PID（可带 `create_time` 绑定进程身份），成功记 `terminated`，失败记 `action_failed`；
   - `registry` 事件命中 `block/terminate`：记 `block_requested`（加载器无法回滚已经发生的写入，只能依赖驱动块名单阻止后续写入）；
   - 其他事件无对应主动原语时记 `alerted` 并在 `action_result` 说明；不会虚报已拦截。
5. **内核块名单同步是“加法且保守”的**：
   - 仅当规则启用、`enforcement` 为 `block/terminate`，且条件为**单叶子**：
     - `events` 含 `process_create` + `subject.image` 的 `equals/iequals`（无通配符）→ `R0Client.add_process(绝对路径)`；
     - `events` 含 `reg_set_value/reg_create_key` + `object.registry_path/object.path` 的 `equals/iequals`（subtree=false）或 `startswith`（subtree=true）→ `R0Client.add_key(path, subtree=...)`。
   - 复合条件、通配符、正则等不会在内核被过度近似，运行在用户态规则评估（`sync.skipped` 会给出原因）；用户态命中 `process_create` 再调用终止。
   - 驱动块名单是共享/附加的：`rules.delete` 或禁用规则**不会**删除之前已写入驱动的条目，`sync.note` 会明确提示；需要清空时由 DreamAV 管理员重启驱动或使用既有管理 CLI 清理。
   - 加载器不修改驱动的全局 monitor/block 模式；只有驱动已处于 `block` 模式时，进程/注册表块名单才会在执行前拦截。`driver.status` 会返回当前模式。
6. **后台轮询**：加载器启动后默认每 `--poll-interval`（默认 `0.05` 秒，最小 `0.01` 秒）查询驱动事件（含 BootGuard/ARP/DreamAVApiGuard 事件环）并执行上述评估/处置，不依赖合作方调用 `events.poll`；启动后立即抓取一次，若单批排空 256 条仍满载则连续追批（最多 8 批后等待下一间隔）；`--no-background-poll` 可关闭。多个合作方消费同一批驱动事件时各自只得到与自己/内置命中相关的副本。

### 4.3 不可变内置事件规则（`builtin.*`）

内置事件规则随加载器代码发布，共 **33 条**（9 critical / 21 high / 3 medium），`rules.builtins` 返回 `source:"builtin"`、`immutable:true`，保留前缀 `builtin.`。合作方不得创建、校验通过、修改、删除或禁用 `builtin.` 规则（`rules.create/validate` 返回 `ERR_RULE_INVALID`，`get/update/delete/set_enabled` 返回 `ERR_FORBIDDEN`）。内置规则均为 `enforcement:"alert"`，与合作方的自定义规则同时评估，不会覆盖合作方的拦截/终止决定（取更强级别）。加载器在启动时一次性校验并缓存内置目录，并按事件名索引（`builtin_rules_by_event`）：每个事件只评估声明了该事件的内置规则子集，例如 `process_create` 只跑 15 条、`reg_set_value` 只跑 8 条，避免热路径全量遍历；新增规则保持同样的高置信、可观测、低误报标准（父子链规则依赖事件源提供 `subject.parent_image`，缺失时不触发）。

| 内置规则 ID | 严重级别 | 事件 | 触发条件摘要 |
| --- | --- | --- | --- |
| `builtin.registry.run_persistence` | high | `reg_set_value` / `reg_create_key` | `object.registry_path` 含 `\CurrentVersion\Run` |
| `builtin.registry.ifeo_hijack` | high | 同上 | 路径含 `\Image File Execution Options` |
| `builtin.registry.winlogon_tamper` | critical | 同上 | 路径含 `\Winlogon` 且 `object.value_name` 为 `Shell/Userinit/GinaDLL/Taskman/VmApplet` |
| `builtin.registry.defender_exclusion` | high | 注册表写入/删除/改名/替换 | 路径含 `\Windows Defender` |
| `builtin.registry.services_persistence` | medium | `reg_set_value` / `reg_create_key` | 路径含 `\CurrentControlSet\Services`（基线提示，合法安装也可能触发） |
| `builtin.registry.appinit_dlls` | high | 注册表写入 | 路径含 `\CurrentVersion\Windows` 且 `object.value_name` 为 `AppInit_DLLs/LoadAppInit_DLLs` |
| `builtin.registry.lsa_packages` | critical | 注册表写入 | 路径含 `\Control\Lsa` 且 `object.value_name` 为 `Security Packages/Authentication Packages/Notification Packages` |
| `builtin.registry.uac_policy_tamper` | high | 注册表写入/删除/改名/替换 | 路径含 `\Policies\System` 且 `object.value_name` 为 `EnableLUA/ConsentPromptBehaviorAdmin/FilterAdministratorToken` |
| `builtin.registry.hive_load_restore` | high | `reg_load_key` / `reg_restore_key` / `reg_replace_key` | 存在 `object.registry_path`（配置单元加载/恢复/替换） |
| `builtin.process.public_execution` | high | `process_create` | `subject.image` 含 `\Users\Public` |
| `builtin.process.temp_execution` | medium | `process_create` | `subject.image` 位于 `\AppData\Local\Temp`、`\Windows\Temp` 或 `\Temp\*.exe`（基线提示，安装程序也可能触发） |
| `builtin.process.office_shell` | critical | `process_create` | `subject.parent_image` 为 Office 进程（winword/excel/powerpnt/outlook/msaccess/mspub/visio）且 `subject.image` 为 cmd/powershell/pwsh/wscript/cscript/mshta/rundll32/regsvr32/regasm/installutil/wmic |
| `builtin.process.reader_shell` | critical | `process_create` | `subject.parent_image` 为 Acrobat/AcrobatReader/Foxit/SumatraPDF/PDFXEdit 且子进程为上述 shell/LOLBin |
| `builtin.process.browser_shell` | high | `process_create` | `subject.parent_image` 为 Chrome/Edge/Firefox/IE/Brave/Opera/Vivaldi/360/QQ/搜狗浏览器 且子进程为上述 shell/LOLBin |
| `builtin.process.critical_system_shell` | critical | `process_create` | `subject.parent_image` 为 lsass/winlogon/wininit/smss 且子进程为上述 shell/LOLBin |
| `builtin.process.security_process_terminate` | high | `process_terminate` | `subject.image` 为 MsMpEng/MpDefenderCoreService/MpCmdRun/WinDefend/WscSvc/DreamAV 等安全组件 |
| `builtin.command.encoded_powershell` | high | `process_create` | `subject.command_line` 为 PowerShell/Pwsh 使用 `-EncodedCommand`/`-enc`/`-ec` 或 `-e <长 Base64>` |
| `builtin.command.powershell_download` | high | `process_create` | `subject.command_line` 含 DownloadString/DownloadFile/DownloadData/Invoke-WebRequest/Invoke-RestMethod/IWR/IRM/IEX/Net.WebClient/Start-BitsTransfer/FromBase64String |
| `builtin.command.powershell_hidden_bypass` | high | `process_create` | `subject.command_line` 同时含隐藏窗口（`-w/-windowstyle hidden/1`）与 ExecutionPolicy Bypass（顺序不限） |
| `builtin.command.recovery_tamper` | critical | `process_create` | `subject.command_line` 含 vssadmin delete shadows、wmic shadowcopy delete、wbadmin delete catalog/shadow、bcdedit recoveryenabled no/bootstatuspolicy ignoreallfailures、wevtutil cl/clear-log、fsutil usn deletejournal |
| `builtin.command.credential_dump` | critical | `process_create` | `subject.command_line` 含 procdump lsass、comsvcs MiniDump/#24、reg save HKLM SAM/SYSTEM/SECURITY、ntdsutil/ifm、esentutl ntds.dit |
| `builtin.command.defender_tamper` | high | `process_create` | `subject.command_line` 含 Set-MpPreference 禁用/排除项、Add-MpPreference 排除项、sc stop/config WinDefend/MPSSvc/WscSvc、netsh advfirewall set state off |
| `builtin.command.amsi_bypass` | high | `process_create` | `subject.command_line` 含 AmsiInitFailed、AmsiUtils、Amsi.dll bypass/setfake/patch、System.Management.Automation.Amsi、Reflection.Assembly.GetType Amsi |
| `builtin.command.lolbin_download_execute` | high | `process_create` | `subject.command_line` 含 certutil/bitsadmin/mshta/regsvr32/rundll32/wmic 的远程下载或执行参数 |
| `builtin.command.scheduled_task_abuse` | high | `process_create` | `subject.command_line` 的 `schtasks /create` 指向 Temp/Users\Public/AppData/Downloads 或 shell/LOLBin |
| `builtin.image.public_load` | high | `process_load_image` | `object.path` 含 `\Users\Public` |
| `builtin.image.startup_folder_load` | high | `process_load_image` | `object.path` 含 `\Start Menu\Programs\Startup` |
| `builtin.file.startup_folder_write` | high | `file_create` / `file_write` / `fs_set_file_information` | `object.path` 含 `\Start Menu\Programs\Startup` |
| `builtin.file.hosts_tamper` | medium | `file_write` / `fs_set_file_information` | `object.path` 以 `\drivers\etc\hosts` 结尾（基线提示） |
| `builtin.thread.remote_thread_create` | high | `thread_create` | `object.remote == true` |
| `builtin.handle.lsass_access` | critical | `ob_create_handle` / `ob_duplicate_handle` | `object.target_image` 为 lsass.exe 且 `object.desired_access` 含 `0x0010`（PROCESS_VM_READ） |
| `builtin.handle.critical_process_write` | critical | `ob_create_handle` / `ob_duplicate_handle` | `object.target_image` 为 winlogon/services/csrss/wininit/smss/lsaiso 且 `object.desired_access` 含 `0x0020`（VM_WRITE）或 `0x0002`（CREATE_THREAD） |
| `builtin.boot.user_writable_driver` | high | `boot_load_driver` | `object.path` 位于 Users\Public、Windows\Temp、AppData\Local\Temp、AppData\Roaming\Temp、Downloads、Desktop 或 `\Temp\` 等用户可写目录 |

- 所有内置规则对每个启用合作方都可见（作为 `object.matched_rules` 中的 `builtin.*` 条目）；`rules.simulate/evaluate` 支持 `include_builtin`（默认 `true`）与 `rule_id=builtin.*`。
- 合作方若想缓解内置规则误报，不能修改内置规则本身；可在自己的规则/策略中降低自身动作，或由管理员通过文件保护/网络策略与权限配置控制。

---

## 5. 方法定义（Partner Loader Profile）

所有方法都需先完成握手；权限在每次请求时重新校验（不仅依赖握手返回值）。成功返回 `type:"response", ok:true, result:{...}`；失败返回 `type:"error"`，错误码见内部协议第 7 节。

| 方法 | 权限 | 请求 `params` | 成功 `result` 摘要 |
| --- | --- | --- | --- |
| `session.ping` | 已认证 | `{}` 或 `{"nonce":"..."}` | `{"pong":true,"ts","peer_id"}` |
| `session.bye` | 已认证 | `{}` | `{"pong":true,...}` 后服务端关闭连接 |
| `system.info` | `system.read` | `{}` | `{"name":"DreamAV Partner Loader","loader_version","protocol_version","protocol_supported","peer":{...},"backend":{...},"wesp":{available,installed,loadable,os_supported,os_below_windows_11,requires_windows_11,reason,error,...},"warnings":[...]}`；Windows 10 或更早系统上 `warnings` 含 `code="wesp_requires_windows_11"` 的明确不可用提示（含 `message`/`hint`） |
| `system.capabilities` | `system.read` | `{}` | `methods`、`rule_schema`、`template_schema`、`rule_enforcements`、`rule_limits`、`rule_extensions`（`operators`/`path_match_variables`/`path_match_wildcards`/`velocity_modes`/`priority_limit`）、`rule_templates`、`event_categories`、`permissions`、`kernel_sync`、`backend`、`features`（含 `rule_templates`/`velocity_rules`/`path_match`/`authenticated_shutdown:true`）、`warnings`（低于 Windows 11 时含 WESP 不可用告警） |
| `system.shutdown` | `system.shutdown` | `{"confirm":true,"reason"?:str≤256}` | `{"accepted":true,"shutting_down":true,"already_requested":false,"loader_version":"1.2.0","request":{"peer_id","reason","requested_at"}}`；响应发出后加载器按退出顺序停止（停管道/关流→撤销 loader 声明→关闭锚点→释放驱动）；缺 `confirm=true` 返回 `ERR_INVALID_PARAMS`，无权限返回 `ERR_FORBIDDEN`；重复请求 `already_requested:true` |
| `driver.status` | `system.read` | `{}` | `{"backend":{...},"last_poll":{...}}` |
| `rules.list` | `rules.read` | `{"enabled"?: bool}` | `{"peer_id","count","rules":[...],"quota":{"used","max"}}` |
| `rules.get` | `rules.read` | `{"rule_id":"..."}` | `{"rule":{...}}` |
| `rules.validate` | `rules.simulate` | `{"rule":{...}}` | `{"valid":true,"rule":{...},"enforcement":"..."}` |
| `rules.templates` | `rules.read` | `{}` 或 `{"template_id":"..."}` | `{"schema":"dreamav.rule.template.v1","count","templates":[...]}` 或 `{"schema","template":{...}}`；模板目录含参数类型/必填/默认值/事件/默认 enforcement |
| `rules.instantiate` | 预览 `rules.read`；`create:true` 需 `rules.write`（active 另需 `response.request`） | `{"template":"...","params"?:{...},"groups"?:{...},"create"?:bool,"rule_id"?,"title"?,"severity"?,"enforcement"?,"enabled"?,"description"?,"action_hint"?,"priority"?}` | `{"template","created":bool,"rule":{...},"sync"?:{...}}`；预览不落盘；`params` 内也可用 `{"$group":"name"}` 引用 `groups`；未知模板 `ERR_NOT_FOUND`，参数/校验错误 `ERR_RULE_INVALID` |
| `rules.velocity_stats` | `rules.read` | `{}` | `{"velocity":{"buckets","max_buckets","triggers","evictions"}}`（诊断用，不暴露桶键/主体） |
| `rules.simulate` | `rules.simulate` | `{"rule"\|"rule_id", "event":{...}}` | `{"matched":bool,"matches":[{"rule_id","enforcement","severity","velocity"?}],"enforcement":...}` |
| `rules.evaluate` | `rules.simulate` | `{"event"\|"events":[...], "rule"?,"rule_id"?,"include_builtin"?}`（`include_builtin` 仅为兼容项，不注入规则） | `{"results":[{"event","matched","matches","enforcement"}]}`；不带 rule 时用本合作方全部启用规则；默认同时评估内置规则；每次调用使用独立临时频率状态，`events` 列表按顺序累计；命中 `velocity` 规则时 `matches[].velocity` 给出 `reason`（`burst`/`sustain`/`cooldown`）与计数 |
| `rules.builtins` | `rules.read` | `{}` | `{"source":"builtin","immutable":true,"count":0,"deprecated":true,"reserved_prefix":"builtin.","rules":[]}`（兼容保留；零内置规则） |
| `rules.create` | `rules.write`；active 还需 `response.request` | `{"rule":{...}}` | `{"rule":{...},"sync":{...}}` |
| `rules.update` | 同上 | `{"rule_id":"...","rule":{...}}` | `{"rule":{...},"sync":{...}}`；`rule.id` 必须等于 `rule_id` |
| `rules.delete` | `rules.write` | `{"rule_id":"..."}` | `{"deleted":true,"rule_id","remaining","sync":{...}}` |
| `rules.set_enabled` | `rules.write`；启用 active 规则还需 `response.request` | `{"rule_id":"...","enabled":bool}` | `{"rule":{...},"sync":{...}}` |
| `events.poll` | `events.read` | `{"since_seq"?: int≥0, "max_events"?: 1..512}` | `{"peer_id","events":[{"seq","event"}],"next_seq","latest_seq","acked_seq","backend_poll":{"ok","processed","error"},"guard_poll":{"ok","processed","error","boot_guard":{...},"arp":{...},"api_guard":{...}}}` |
| `alerts.list` | `events.read` | 同 `events.poll` | 同结构但**不排空驱动事件**（只读本合作方已入队事件） |
| `events.ack` | `events.read` | `{"event_seq": int≥0}` | `{"acked_seq": n}`（仅推进游标） |
| `events.publish` | `events.publish` | `{"event": dreamav.event.v1}` | `{"accepted":true,"duplicate":bool,"event_id","peer_id"}`（2048 条 ID 去重） |
| `response.request` | `response.request` | `{"action":"terminate_process","process_id":int,"create_time"?:int≥0,"reason"?:str≤512}` | `{"action","process_id","status":"completed"\|"failed","result":{...},"reason"}` |
| `protection.status` | `protection.read` | `{}` | `{"peer_id","backend":{...},"entries":[可见声明],"own_count","visible_count","max_protected_processes","note"}`；`backend` 不返回完整 `protected_pids` |
| `protection.list` | `protection.read` | `{}` | `{"peer_id","count","entries":[{"process_id","image","create_time","label","owner_kind","owned_by_peer","live"}],"max_protected_processes"}` |
| `protection.protect_process` | `protection.write` | `{"process_id":int,"image"?:str,"create_time"?:int≥0,"label"?:str≤128}` | `{"entry":{...},"already_protected":bool,"shared":bool,"backend":{...}}`；校验活进程镜像/创建时间，拒绝 PID 4 与加载器 PID |
| `protection.unprotect_process` | `protection.write` | `{"process_id":int}` | `{"process_id","removed":true,"driver_removed":bool,"still_protected_by_builtin":bool,"shared_with_other_owners":bool,"ppl_cleared":bool,"backend":{...}}`；只能撤销自己的声明，内置/加载器声明不可移除；若撤销者持有该 PID 的最后一个 PPL 声明，会先清理驱动 PPL-like 状态 |
| `protection.ppl_status` | `ppl.read` | `{}` | `{"peer_id","backend":{...},"supported":bool,"entries":[可见声明+ppl应用/驱动字节字段],"count","max_ppl_processes":16,"levels":["antimalware"],"note"}`；`note` 明确非 Microsoft PPL/ELAM |
| `protection.set_ppl` | `ppl.write` | `{"process_id":int,"level"?:"antimalware","image"?:str,"create_time"?:int≥0,"label"?:str≤128}` | `{"entry":{...,"ppl":"antimalware"},"already_protected":bool,"shared":bool,"ppl":{"level","already_present","shared","backend":{...}},"backend":{...}}`；同时建立/复用普通自保护声明，详见 5.4.1 |
| `protection.clear_ppl` | `ppl.write` | `{"process_id":int}` | `{"process_id","cleared":bool,"already_clear"?bool,"driver_cleared":bool,"shared_with_other_owners":bool,"ppl":{...},"entry":{...}}`；只撤销 PPL 声明，保留普通自保护声明；内置/加载器 PPL 声明返回 `ERR_FORBIDDEN` |
| `file_protect.status` | `file_protect.read` | `{}` | `{"peer_id","builtin":{"enabled","items":[...]},"peer_layer":{"enabled","items":[...],"error"},"effective_rule_count","effective_error","applied","applied_rule_count","adapter":{...},"limits":{...}}`；不暴露其他合作方原始层 |
| `file_protect.add_path` | `file_protect.write` | `{"path":str,"kind"?:"file"\|"directory","label"?:str≤128}` | `{"item":{"id":"fp-...","path","native_path","kind","label","processes":[],"owner"},"apply":{...}}` |
| `file_protect.remove_path` | `file_protect.write` | `{"item_id":"fp-..."}` | `{"deleted":true,"item_id","item","apply":{...}}` |
| `file_protect.grant` | `file_protect.write` | `{"item_id":"fp-...","process_path":str,"permissions":["read","write"...]}` | `{"item_id","process":{...},"updated":bool,"apply":{...}}`；权限位 `read=1/write=2/delete=4/rename=8` |
| `file_protect.revoke` | `file_protect.write` | `{"item_id":"fp-...","process_path":str}` | `{"item_id","revoked":true,"removed":int,"apply":{...}}` |
| `file_protect.set_enabled` | `file_protect.write` | `{"enabled":bool}` | `{"enabled":bool,"apply":{...}}` |
| `file_protect.reapply` | `file_protect.write` | `{}` | `{"ok","applied","rule_count","apply_error",...}`（重新合并内置+所有启用合作方层并应用） |
| `network.status` | `network.read` | `{}` | `{"peer_id","builtin":{"enabled","policy"},"peer_layer":{"configured","enabled","policy","error"},"effective":{"active","mode","layer_count","conflicts","devices"},"effective_error","applied","adapter":{...},"limits":{...}}`；`effective` 仅含脱敏摘要与涉及本人的冲突 |
| `network.preview` | `network.read` | `{"policy"?:{...}}` | `{"active","plan":{"ok","rule_count","default_deny","warnings"},"effective":{...}}`；无副作用、不持久化 |
| `network.set_policy` | `network.write` | `{"policy":{...},"enabled"?:bool=true}` | `{"layer":{"schema","peer_id","enabled","policy","updated"},"apply":{"ok","applied","effective",...}}`；冲突返回 `ERR_CONFLICT (4090)` 且保留原层/驱动不变 |
| `network.set_enabled` | `network.write` | `{"enabled":bool}` | `{"enabled":bool,"apply":{...}}` |
| `network.clear` | `network.write` | `{}` | `{"cleared":bool,"apply":{...}}`；仅清除本合作方层，内置层与其他合作方层继续生效 |
| `network.reapply` | `network.write` | `{}` | `{"ok","applied","active","effective",...}` |
| `drivers.catalog` | `driver.read` | `{}` | `{"catalog_version":8,"driver_order":["kernel","filter","wfp","arp","guard","wesp","api_guard"],"drivers":{每个驱动的名称/类型/设备/端口/动作与参数说明},"permissions":{"read":"driver.read","write":"driver.write","events":"events.read","...":"..."},"note"}`；只读，不访问驱动 |
| `drivers.status` | `driver.read` | `{}` | `{"ok":true,"catalog_version":8,"drivers":{"kernel":{...},"filter":{...},"wfp":{...},"arp":{...},"guard":{...},"wesp":{...},"api_guard":{...}},"available":[...],"all_available":bool,"warnings":[...],"checked_at"}`；单驱动不可用只在其条目返回 `available:false`/`error`/`reason`，不使整个请求失败；**Windows 10 或更早系统上 `warnings` 顶层包含 `{"code":"wesp_requires_windows_11","severity":"warning","driver":"wesp","reason":"wesp_requires_windows_11","message":"当前系统低于 Windows 11，WESP 不可用…","hint":"…改用 R0/R3…"}`**；此方法不写审计 |
| `drivers.invoke` | 按动作决定：`driver.read`（只读）、`driver.write`（Guard 策略、WESP 启停/清缓冲）、`events.read`（Kernel `drain_thread_events`/`drain_handle_events`） | `{"driver":"kernel\|filter\|wfp\|guard\|wesp","action":"...","params"?:{...}}` | `{"driver","action","permission","ok":bool,"result":{...}}`；动作与参数见 5.8 |

### 5.1 `sync` 报告格式

```json
{
  "applied": [
    {"peer_id": "partner.acme.av", "rule_id": "partner.acme.block_dropper",
     "type": "process", "path": "C:\\Users\\Public\\drop.exe"}
  ],
  "already_applied": [],
  "skipped": [
    {"peer_id": "partner.acme.av", "rule_id": "partner.acme.run_key",
     "reason": "no deterministic kernel primitive; rule runs in user mode"}
  ],
  "errors": [],
  "note": "kernel block lists are additive; deleting a rule does not remove earlier driver entries (...)"
}
```

- `already_applied` 是加载器进程内去重（避免每次写规则重复 IOCTL）；不表示全局驱动状态可回滚。
- 后端不可用时 `applied` 为空、`errors` 含后端错误；规则本身仍已保存并通过校验，后续后端恢复后重新启用/更新规则可再次同步。

### 5.2 事件拉取流程

```json
// 请求
{"v":"1.1","id":"req-1","type":"request","method":"events.poll",
 "params":{"since_seq":0,"max_events":128},"ts":"2026-12-19T00:00:00Z"}

// 成功响应 result（节选）
{
  "peer_id": "partner.acme.av",
  "events": [
    {"seq": 1, "event": {
      "schema": "dreamav.event.v1",
      "event_id": "loader:...",
      "source": "dreamav-partner-loader/partner.acme.av",
      "category": "process", "action": "terminated",
      "severity": "high", "verdict": "suspicious",
      "subject": {"pid": 1234, "image": "C:\\Users\\Public\\drop.exe"},
      "object": {"matched_rules": ["partner.acme.block_dropper"],
                 "enforcement": "block", "action_result": {"ok": true, "terminated": true}},
      "labels": ["partner:partner.acme.av", "rule:partner.acme.block_dropper",
                 "enforcement:block", "dreamav-partner-loader"]
    }}
  ],
  "next_seq": 1,
  "latest_seq": 1,
  "acked_seq": 0,
  "backend_poll": {"ok": true, "processed": 1, "error": ""},
  "guard_poll": {"ok": true, "processed": 0, "error": "",
                 "boot_guard": {"ok": true, "processed": 0, "error": ""},
                 "arp": {"ok": true, "processed": 0, "error": ""},
                 "api_guard": {"ok": true, "processed": 0, "available": true, "error": ""}}
}
```

- `events.poll` 先调用后端 `drain_events(max_events)` 拉取内核通用事件并逐条用**所有已启用合作方的规则**评估（只把命中事件放进各自队列），随后排空 BootGuard/ARP/api_guard 事件环并交给同一规则引擎评估（api_guard 事件经 `normalize_api_guard_event` 归一化为 `api_guard_event`；返回 `guard_poll` 状态），再返回 `seq > since_seq` 的记录。
- 后台轮询（默认开启）每轮同样排空 BootGuard/ARP/api_guard 事件环；`driver.status` 与 `system.capabilities` 提供 `last_guard_poll`/`background_poll.last_guard_poll` 与 `guard_event_background_poll: true`。BootGuard/ARP 不可用只影响对应 `guard_poll.<key>.ok`；api_guard 未加载时返回 `guard_poll.api_guard={ok:true,processed:0,available:false,error:""}`，均不影响 `backend_poll`。
- 建议客户端保存 `next_seq`，下次传 `since_seq=next_seq`；每批处理后可发 `events.ack(event_seq=next_seq)`。
- 后端不可用：`backend_poll.ok=false`、`error` 给出原因；本次已入队事件仍会返回。不要假设驱动事件一定到达。
- 队列上限 512 条/合作方；被覆盖的最旧事件不会通过后续 `events.poll` 返回（审计 JSONL 仍保留命中记录）。

### 5.3 `response.request`

仅支持 `terminate_process`；拒绝 PID 4、PID 0 及加载器自身 PID。`create_time` 为 0 表示不绑定创建时间（存在 PID 复用风险，建议合作方尽量提供 `subject.create_time` 或由规则引擎带入）。返回 `status:"completed"` 仅表示驱动调用返回成功终止，不代表目标已确认退出。

### 5.4 自保护进程声明（`protection.*`）

- **作用**：向 DreamAVKernel 声明“需要内核自保护的进程”。加载器通过 `R0Backend.protect_process` 打开驱动自保护模式并把 PID 加入内核 `g_ProtectedProcessList`（IOCTL `0x821` / `0x820`）；受保护进程的内核回调会阻止结束进程、注入/写内存、挂起线程等危险访问（例如任务管理器“结束任务”会被拒绝）。
- **声明校验**：`process_id` 必须是 1..4294967295 的整数；拒绝 PID 4（System）和加载器自身 PID（由加载器管理）；目标进程必须存活且可查询，若提供 `image`/`create_time` 必须与活进程匹配（不符返回 `ERR_CONFLICT`）；最多 64 个不同受保护 PID（超限 `ERR_PAYLOAD_TOO_LARGE`）。
- **多所有者共享**：同一 PID 可由多个合作方/内置层/加载器同时声明；每个所有者只能撤销自己的声明，只有最后一个声明被移除时才调用驱动 `remove_protected_process`（IOCTL `0x822`）移除内核保护；尝试撤销 `builtin`/`loader` 声明返回 `ERR_FORBIDDEN`。
- **恢复与 PID 复用防护**：声明持久化在 `<feature-dir>/protection.json`（schema `dreamav.partner.protection.v1`）。加载器启动 `start_features()` 时调用 `restore()`：重新核对每个声明对应进程的镜像/创建时间，过期或 PID 已被复用的旧声明会被清理，仍存活的重新应用到驱动；`protection.status` 只返回脱敏后端摘要（不返回完整 `protected_pids`），且可见范围仅限本人声明 + `builtin`/`loader` 声明。
- **内置/加载器声明**：管理员在 `builtin_policy.json` 的 `protected_processes` 中声明的进程以 `owner="builtin"` 加入（启动时校验活进程后应用）；`--self-protect` 默认开启，锚点激活成功后以 `owner="loader"` 声明加载器自身（`--self-protect-ppl` 同时申请 `antimalware` PPL-like；失败 fail-closed 拒绝启动）。
- 典型调用：

  ```json
  // protection.protect_process
  {"process_id": 1234, "image": "C:\\Program Files\\Vendor\\agent.exe",
   "create_time": 1766083200, "label": "vendor main service"}
  ```

  返回 `entry`、`already_protected`、`shared` 与驱动 `backend` 结果；驱动不可用返回 `ERR_BACKEND_UNAVAILABLE (5030)`/`retryable=true`，不会虚假记录成功。

#### 5.4.1 实验性 PPL-like 进程保护（`protection.*_ppl`，驱动 0.13.18+）

> **重要边界（必须向接入方说明）**：这是 KSword/PPLcontrol 风格的 **EPROCESS 近似保护（PPL-like）**，不是 Microsoft 官方 Protected Process Light / ELAM 授权，也不具备微软反恶意软件签名。它把目标进程的 `Protection`/`SignatureLevel`/`SectionSignatureLevel` 三个字节写成 `0x31 / 7 / 7`（`antimalware` 等级），在目标机实测中可让非 PPL 助手以 `PROCESS_TERMINATE` 打开目标时失败；但该做法依赖 EPROCESS 私有布局，可能受 Windows 版本/补丁与 PatchGuard 影响，也可能导致目标进程后续无法加载未签名 DLL 或被系统组件按 PPL 语义对待。正式发行前必须在目标 Windows 10 实机加载已签名驱动验证。驱动每次加载时通过导出函数 `PsGetProcessProtection` / `PsGetProcessSignatureLevel` 的指令偏移动态解析字段并校验活体字节，解析失败时 fail-closed（`supported=false`，`set_ppl` 返回不支持）。

- **调用链与权限**：合作方只调用加载器方法；加载器经 `R0Backend` 调 `R0Client` 的 `set_process_ppl/get_process_ppl`，驱动侧 IOCTL 为 `0x823`（`DREAMAV_IOCTL_SET_PROCESS_PPL`，需要读写）与 `0x824`（`DREAMAV_IOCTL_GET_PROCESS_PPL`，只读）；`0x823` 受内核自保护控制面保护（加载器自身锚点启用时被保护）。`protection.ppl_status` 需 `ppl.read`，`protection.set_ppl/clear_ppl` 需 `ppl.write`；无权限返回 `ERR_FORBIDDEN (4003)`。建议同时授予 `protection.read/write`，因为 `set_ppl` 会建立普通自保护声明。
- **`protection.set_ppl` 参数**：
  - `process_id`：必填整数 `1..4294967295`（拒绝 bool、0、负数）；PID 4/System 及系统关键映像（`system`、`registry`、`memcompression`、`secure system`、`idle`、`smss.exe`、`csrss.exe`、`wininit.exe`、`winlogon.exe`、`services.exe`、`lsass.exe`、`lsaiso.exe`、`svchost.exe`、`fontdrvhost.exe`、`dwm.exe`）被驱动拒绝并返回 `ERR_FORBIDDEN`（`details.reason="forbidden_process"`）。
  - `level`：可选，默认且**仅支持** `"antimalware"`（`0x31/7/7`）；其他值在加载器侧立即返回 `ERR_INVALID_PARAMS (-32602)`，不会触达驱动。
  - `image`/`create_time`/`label`：可选，与 `protection.protect_process` 相同，用于绑定活进程镜像与创建时间（不符返回 `ERR_CONFLICT`），防 PID 复用。
  - 加载器调用后端时会自动带上 `confirmed=true`（即驱动要求的 `DREAMAV_PPL_FLAG_CONFIRMED`）；协议不开放“未确认设置”。
- **执行语义**：
  1. 先按普通自保护声明建立/复用该 PID 的 `owner=peer_id` 普通保护声明（因此 `set_ppl` 成功同时意味着普通自保护已生效）；
  2. 若其他所有者（其他合作方、`builtin` 或 `loader`）已对该 PID 声明 `ppl="antimalware"`，只增加本合作方的 PPL 声明，不重复写驱动；返回 `ppl.already_present=true`、`ppl.shared=true`；
  3. 否则检查加载器侧唯一 PPL PID 配额（16）与驱动侧跟踪配额（`DREAMAV_MAX_PPL_PROCESSES=16`），再调用驱动；驱动要求目标当前 `Protection==0`（已受外部保护或已被本驱动跟踪的进程：本驱动跟踪则幂等成功，外部保护则 `ERR_CONFLICT`，绝不覆盖别家已有保护）；
  4. 若本次新建了普通声明但 PPL 应用失败，加载器回滚本次新建的普通声明并返回错误（已有普通声明不受影响）。
- **`protection.ppl_status`**：返回 `backend`（可用性/驱动版本/`max_ppl_processes`/`note`）、`supported`（驱动 `process_ppl` 能力，需 `0.13.18+`/`0x00000D12`）、可见条目（本人声明 + `builtin`/`loader` 声明，不泄露其他合作方声明）以及每个条目的实时驱动字段：`ppl`（声明的等级，`""` 表示仅普通自保护）、`ppl_supported`、`ppl_applied`、`ppl_tracked`、`protection_hex`、`signature_level`、`section_signature_level`、`ppl_error`。驱动不支持时 `supported=false`，查询各条目的 `ppl_error` 说明原因。
- **`protection.clear_ppl`**：只撤销本合作方的 PPL 声明，**不会删除普通自保护声明**（需另调 `protection.unprotect_process`）。若同一 PID 仍有其他所有者声明 PPL，驱动状态保持不变（`driver_cleared=false`、`shared_with_other_owners=true`）；只有最后一个 PPL 声明撤销时才调用驱动恢复原三字节并回读校验（`driver_cleared=true`）。本合作方对该 PID 没有普通声明时返回 `ERR_NOT_FOUND (4104)`；`builtin`/`loader` 的 PPL 声明不可被合作方清除（`ERR_FORBIDDEN`）；清除幂等，已无 PPL 声明时返回 `cleared=false, already_clear=true`。
- **`protection.unprotect_process` 与 PPL 的交互**：撤销自己的普通声明时，若被移除条目持有该 PID 的 PPL 声明且没有其他所有者声明 PPL，会先调用驱动清除 PPL-like 字节（返回 `ppl_cleared=true`），再按共享规则决定是否移除普通保护；若还有其他所有者持有普通声明，仅清理 PPL 而保留普通保护；若其他所有者仍持有 PPL 声明，则 PPL 状态保持。驱动在目标进程退出、加载器重启恢复失败清理、驱动卸载时也会恢复/释放自己跟踪的 PPL 状态。
- **内置策略**：`builtin_policy.json` 的 `protected_processes[]` 可增加可选字段 `"ppl": "antimalware"`（缺省或空表示仅普通自保护）；`load_builtin_policy` 只接受 `"antimalware"`，其他值阻止加载器启动（`ValueError`）；启动应用失败时 `start_features()` 在 `errors` 记录 `stage="builtin_ppl"`、对应 `builtin_protection` 条目带 `ppl_error`，普通保护仍保留，且 `report.ok=false`。重启恢复 `restore()` 会重新应用所有带 `ppl` 的存活声明，失败记入 `ppl_failed` 并使 `ok=false`。
- **错误映射**：

  | 场景 | 协议错误码 | 细节 |
  | --- | --- | --- |
  | `level` 非 `antimalware`、PID 非法、驱动报 `invalid` | `ERR_INVALID_PARAMS (-32602)` | 参数校验/驱动 `reason="invalid"` |
  | 驱动/后端不支持 `0x823`/`0x824`（版本低于 `0.13.18` 或偏移解析失败） | `ERR_BACKEND_UNAVAILABLE (5030)`，`retryable=false` | `details.reason="ppl_unsupported"`；`ppl_status.supported=false` |
  | 拒绝的目标（PID 4、系统关键映像、驱动 `forbidden`） | `ERR_FORBIDDEN (4003)` | `details.reason="forbidden_process"` |
  | 目标已被外部保护，或清除时驱动未跟踪但字节仍受保护 | `ERR_CONFLICT (4090)` | `details.reason="target_already_protected"`，不修改已有保护 |
  | 驱动/加载器 PPL 配额（16 个唯一 PID）已满 | `ERR_PAYLOAD_TOO_LARGE (4130)` | `details.max_ppl_processes=16` |
  | 驱动 `busy`、IOCTL 失败、设备不可用等 | `ERR_BACKEND_UNAVAILABLE (5030)`，`retryable=true` | 检查 `details.backend`/`error` 后重试 |
  | `clear_ppl` 时本合作方无该 PID 声明 | `ERR_NOT_FOUND (4104)` | 不泄露其他合作方声明 |

- **典型调用与响应（节选）**：

  ```json
  // 请求
  {"method": "protection.set_ppl",
   "params": {"process_id": 4321, "level": "antimalware",
              "image": "C:\\Program Files\\Vendor\\agent.exe",
              "create_time": 1766083200, "label": "vendor agent"}}

  // 成功 result（节选）
  {
    "entry": {"process_id": 4321, "image": "C:\\Program Files\\Vendor\\agent.exe",
              "owner": "self", "owner_kind": "partner", "ppl": "antimalware"},
    "already_protected": false, "shared": false,
    "ppl": {"level": "antimalware", "already_present": false, "shared": false,
            "backend": {"ok": true, "backend": "r0", "supported": true,
                        "applied": true, "tracked": true,
                        "protection": 49, "protection_hex": "0x31",
                        "signature_level": 7, "section_signature_level": 7,
                        "original_protection": 0, "original_signature_level": 0,
                        "original_section_signature_level": 0,
                        "ntstatus": 0, "reason_code": 0, "reason": "none", "error": ""}},
    "backend": {"ok": true, "supported": true, "applied": true, "tracked": true}
  }

  // 查询
  {"method": "protection.ppl_status", "params": {}}
  // 返回（节选）
  {"supported": true, "max_ppl_processes": 16, "levels": ["antimalware"],
   "entries": [{"process_id": 4321, "ppl": "antimalware",
                "ppl_supported": true, "ppl_applied": true, "ppl_tracked": true,
                "protection_hex": "0x31", "signature_level": 7,
                "section_signature_level": 7, "ppl_error": ""}]}
  ```

> 注：以上 `protection 49 / 0x31` 为十进制/十六进制对照；Mock 后端只模拟上述字段，不修改真实 EPROCESS。真实驱动输出以目标机返回为准；`protection.clear_ppl` 成功返回中的 `entry.ppl` 为空字符串。

### 5.5 高级文件保护（`file_protect.*`）

采用**分层策略模型**，内置层（管理员文件，不可通过协议修改）和每个合作方独立层（`<feature-dir>/file_layers/<peer_id>.json`，schema `dreamav.partner.file_layer.v1`）同时存在并合并：

- **路径规则**：`path` 必须存在、为本地盘绝对路径，禁止保护关键系统根（如 `C:\Windows`、`C:\Users`、`Program Files`、`ProgramData` 等及其祖先目录；其子目录允许）、符号链接/联接点/路径别名、ADS 流；`kind` 可显式指定 `file` 或 `directory`（不匹配返回 `ERR_INVALID_PARAMS`），实际路径映射为内核 `\Device\HarddiskVolumeX\...` 原生路径；路径上限 400 字符，进程路径上限 300。
- **授权语义**：对受保护路径默认拒绝所有进程；通过 `grant` 为指定进程（`.exe/.com/.scr` 真实存在路径）授予权限位 `read=1 / write=2 / delete=4 / rename=8`。未授权的访问会被 DreamAVFilter 访问控制端口按规则拒绝（`blocked_open/read/write/set_info/...`）。`revoke` 撤销某进程授权；新增路径后默认为空授权列表（即全部拒绝），需要显式 `grant`。
- **合并与冲突规则**：
  - 内置层路径为保留路径：合作方 `add_path` 命中内置层的同一路径（大小写/长路径归一化比较）返回 `ERR_CONFLICT (4090)`，不能覆盖、修改或给内置路径追加授权；
  - 不同合作方可以保护不同路径，合并后共同生效；若两个合作方声明同一路径/目录，则合并为一条规则并对**同一进程**的权限位取按位或（同进程授权并集），移除其中一个所有者条目不会影响另一个所有者的条目仍生效；
  - 每个合作方最多 64 项、合并后有效规则最多 64 条、每项最多 64 个进程授权；超限 `ERR_PAYLOAD_TOO_LARGE`；
  - 每项由 `add_path` 分配 `item_id`（`fp-...`），合作方只能操作自己层内的 `item_id`（否则 `ERR_NOT_FOUND`），内置层条目对合作方不可见为可编辑项。
- **应用与持久化**：每次修改层后编译“内置启用层 + 所有启用合作方层”的有效规则，按签名去重后调用适配器；真实适配器通过 `FilterClient` 连接 DreamAVFilter 的访问控制保护端口（`access_add_rule`/`access_clear`/`access_status`），若端口被其他控制器占用或过滤器不可用，返回 `apply.ok=false` + `apply_error`/`conflict`，但层文件仍持久化（`runtime` 标记未应用），故障恢复后调用 `file_protect.reapply` 重新应用。空有效规则时自动清除此前由加载器应用的规则。
- **状态视图**：`file_protect.status` 返回 `builtin`（启用/项数摘要）、`peer_layer`（本人层完整项与授权）、`effective_rule_count`/`effective_error`（合并后规则数，不包含其他合作方原始层）、`applied`/`applied_rule_count` 与 `adapter` 状态。

### 5.6 网络控制（`network.*`）

同样采用“内置层 + 合作方独立层”合并，每个合作方层保存于 `<feature-dir>/network_layers/<peer_id>.json`（schema `dreamav.partner.network_layer.v1`）：

- **策略对象字段**（与 DreamAV `network_control.validate_policy` 一致）：`mode` 为 `normal / outbound_only / inbound_only / lan_only / whitelist / blocked` 之一；列表字段 `allow_programs/block_programs/allow_addresses/block_addresses/allow_ports/block_ports`（端口格式如 `TCP:4444`、地址/域名/程序路径按既有校验规则），设备开关 `allow_dns`/`allow_dhcp`（默认 `true`），可选 `name`。
- **合并规则（无冲突设计）**：
  1. 只有 `enabled=true` 的层参与合并；`normal` 是中性模式，不参与默认拒绝模式冲突；
  2. 所有启用层中最多只能出现**一种**非 `normal` 模式（如 `blocked`）；若合作方设置的非 `normal` 模式与内置层或其他合作方层已有的非 `normal` 模式不同，`set_policy`/`set_enabled` 返回 `ERR_CONFLICT (4090)`（`details.reason="network_mode_conflict"`），新层不持久化、驱动保持原合并策略不变；
  3. `allow_*` 与 `block_*` 各自取并集；同一程序/地址/端口同时出现在 allow 与 block 时 **block 永远获胜**，并从生效 allow 中剔除，同时在 `effective.conflicts` 中返回 `{"type":"program|address|port","value":...,"resolution":"block_wins"}`（仅向涉及该值的合作方展示）；
  4. `allow_dns`/`allow_dhcp` 取所有启用层的逻辑与（任一层禁用则合并后禁用）。
  5. 非 `whitelist` 模式与 `whitelist` 层同时存在即模式冲突（`whitelist` 与 `blocked` 等不能混用），必须由管理员/合作方通过 `set_enabled` 或 `clear` 明确消除。
- **应用**：真实适配器使用 DreamAV `NetworkControl`（DreamAVWfp 过滤器，状态文件 `<feature-dir>/network_control.json`）应用合并策略。如果 DreamAV 主程序默认网络策略文件 `config.DATA_DIR/security/network_policy.json` 处于 active 状态，加载器拒绝覆盖并返回 `conflict=true`（避免与主程序抢控制权）；此时层仍持久化，待主程序策略停用后 `network.reapply` 生效。所有失败都返回 `apply.ok=false` 与 `apply_error`，不虚报已生效。
- `network.clear` 只删除本合作方层并重算合并（其他层/内置层仍生效）；`network.preview` 对候选策略（未提供 `policy` 时用本人当前层）干跑合并与规则计划，不落盘、不调用驱动。

### 5.7 管理员内置策略文件 `builtin_policy.json`

路径：`--builtin-policy` 指定，或默认 `<feature-dir>/../builtin_policy.json`（`--feature-dir` 默认 `<rules-dir>/../features`，即规则目录同级的 `builtin_policy.json`）。文件缺失时内置层均为禁用。schema `dreamav.partner.builtin.v1`，启动时由加载器加载校验；字段非法或未知键会阻止启动（管理员配置错误不会被静默忽略）。示例：

```json
{
  "schema": "dreamav.partner.builtin.v1",
  "description": "DreamAV operator-owned immutable baseline",
  "file_protect": {
    "enabled": true,
    "items": [
      {
        "path": "C:\\ProgramData\\Vendor\\config",
        "kind": "directory",
        "label": "vendor config",
        "processes": [
          {"path": "C:\\Program Files\\Vendor\\agent.exe", "permissions": ["read", "write"]}
        ]
      }
    ]
  },
  "network": {
    "enabled": true,
    "policy": {
      "mode": "normal",
      "block_addresses": ["203.0.113.66"],
      "block_programs": ["C:\\Users\\Public\\drop.exe"]
    }
  },
  "protected_processes": [
    {"process_id": 1234, "image": "C:\\Program Files\\Vendor\\agent.exe",
     "create_time": 1766083200, "label": "vendor main service",
     "ppl": "antimalware"}
  ]
}
```

- `file_protect.enabled` 控制整个内置层是否参与编译；`network.enabled=true` 时必须提供 `network.policy` 且通过策略校验；`protected_processes` 每项在启动时校验活进程（镜像/创建时间匹配）并注册为 `owner="builtin"`，不满足时记录到 `start_features()` 报告的 `errors`，不影响其余层。可选的 `"ppl": "antimalware"` 会同时应用实验性 PPL-like 保护（仅支持该值；失败记录 `stage="builtin_ppl"`、普通保护保留、`report.ok=false`；详见 5.4.1）。
- 内置策略仅管理员可改文件（建议 ACL 限制为 SYSTEM/Administrators）；修改后重启加载器生效。协议层没有任何修改内置层/内置事件规则的写方法。

### 5.8 全驱动调用网关（`drivers.*`）

合作方进程仍然**不直接打开任何驱动设备或过滤端口，也不直接持有 WESP 客户端句柄**；加载器通过 `drivers.catalog / drivers.status / drivers.invoke` 暴露仓库全部六个自研驱动以及 Windows 平台 WESP 的**全部运行时能力**。加载器独占所有设备句柄、单连接端口和唯一的 WESP 监控 worker，并负责参数校验、权限校验、冲突保护、审计与生命周期绑定。目录版本 `catalog_version=8`（`driver_order=["kernel","filter","wfp","arp","guard","wesp","api_guard"]`，其中 `wesp` 是系统平台而非自研驱动）。

| driver | 驱动/平台 | 加载器调用路径 | 全部动作概览 |
| --- | --- | --- | --- |
| `kernel` | `DreamAVKernel`（自研） | `R0Backend`/`R0Client`（`\\.\DreamAVKernel`，驱动 ≥ 0.13.18；0.14.0+ 句柄审计/线程防护、0.15.0+ 线程防护 2.0 见下） | 只读：`status`、`version`、`driver_status`、`protection_status`、`self_protection_status`、`legacy_self_protection_status`、`get_process_ppl`、`driver_policy`、`memory_status`、`scan_memory`、`image_audit_status`、`thread_audit_status`、`handle_audit_status`、`thread_guard_status`；事件：`drain_thread_events`、`drain_events`、`drain_image_events`、`drain_handle_events`（均需 `events.read`，会消费队列）；写/控制：`clear_events`、`clear_handle_events`、`set_thread_guard`、`terminate_process`、`terminate_thread`、`add_process`、`clear_processes`、`add_key`、`clear_keys`、`add_allow_process`、`clear_allow_processes`、`set_mode`、`set_protection_mode`、`set_kernel_self_protection`、`set_self_protection`、`set_driver_policy`、`set_driver_hashes`、`clear_driver_hashes`；保护声明（与 `protection.*` 共用管理器）：`protect_process`、`unprotect_process`、`set_ppl`、`clear_ppl`、`ppl_status` |
| `filter` | `DreamAVFilter`（自研） | `dreamav.r0.filter_client` + 加载器 `FileProtectManager` | 只读：`status`、`access_status`；访问控制：`access_reapply`、`access_clear`（均需 `file_protect.write`） |
| `wfp` | `DreamAVWfp`（自研） | `dreamav.network.wfp_client`（`\\.\Global\DreamAVWfp`，ABI 2） | 只读：`status`、`version`、`stats`、`rules`、`lockdown_status`（需 1.5.0+）、`egress_guard_status`（需 1.6.0+）、`sweep_guard_status`（需 1.7.0+）、`port_scan_guard_status`（需 1.8.0+）；合作方分区写（`driver.write`）：`rule_add`、`rule_delete`、`rules_apply`、`rules_clear`、`clear_rules`（需 `confirm=true`）；内核应急网络锁定（`driver.write`，需 1.5.0+）：`lockdown_enable`、`lockdown_release`（需 `confirm=true`）；内核出口速度守卫（`driver.write`，需 1.6.0+）：`egress_guard_enable`、`egress_guard_clear`（需 `confirm=true`）；内核入站扫描守卫（`driver.write`，需 1.7.0+）：`sweep_guard_enable`、`sweep_guard_clear`（需 `confirm=true`）；内核出站端口扫描守卫（`driver.write`，需 1.8.0+）：`port_scan_guard_enable`、`port_scan_guard_clear`（需 `confirm=true`） |
| `guard` | `DreamAVGuard`（自研） | `dreamav.guard.driver_client`（状态端口 `\DreamAVGuardStatus`，控制端口 `\DreamAVGuardControl`） | 只读：`status`；写（`driver.write`）：`set_policy`、`reset`。策略绑定加载器持有的 Guard 控制端口单连接；加载器退出/崩溃/断开连接时驱动自动恢复 allow/allow/allow |
| `wesp` | WESP（Windows Endpoint Security Platform，微软平台，非自研驱动） | `dreamav.partner.wesp_runtime.WespRuntime` + `dreamav.wesp`（`espclient.dll` + `wesp.sys`，仅 Windows 11 25H2/26H2 预览版） | 只读：`status`、`probe`、`exports`、`tagging_status`、`rules`、`native_rules`、`rules_evaluate`、`schema`、`events`、`metrics`；控制（`driver.write`）：`start`、`stop`、`clear_events`（需 `confirm=true`）。托管单实例 `WespMonitor`，WESP 事件经有界异步队列归一化进入内置+合作方 `dreamav.rule.v1` 规则引擎 |

**权限映射（`drivers.catalog` 的 `permissions` 字段）：**

| 分类 | 权限 |
| --- | --- |
| `read` | `driver.read` |
| `write` | `driver.write` |
| `events` | `events.read` |
| `protection` | `protection.write`（`protect_process`/`unprotect_process`）；`ppl.write`（`set_ppl`/`clear_ppl`）；`ppl.read`（`ppl_status`）；`protection_status`/`self_protection_status` 仍为 `driver.read` |
| `ppl` | `ppl.read` / `ppl.write` |
| `file_protect` | `file_protect.write`；`access_status` 用 `driver.read` |
| `wesp` | `driver.read`（只读动作）/ `driver.write`（`start`/`stop`/`clear_events`） |

**通用调用与返回：**

```json
// drivers.invoke 请求
{"method": "drivers.invoke",
 "params": {"driver": "kernel", "action": "scan_memory",
            "params": {"process_id": 1234, "deep": false, "max_regions": 8192}}}

// 成功响应 result（外层统一包装）
{"driver": "kernel", "action": "scan_memory", "permission": "driver.read",
 "ok": true, "result": {"ok": true, "backend": "r0", "process_id": 1234,
                         "findings": [], "denied": false, "...": "..."}}
```

- `driver` 与 `action` 不区分大小写并会归一化为小写；`params` 省略或 `null` 按 `{}` 处理，非对象返回 `ERR_INVALID_PARAMS (-32602)`；未知 `driver`/`action` 同样返回 `ERR_INVALID_PARAMS`（错误信息列出可选值）。
- 权限顺序：先校验 `driver`/`action` 是否存在于目录，再按动作所需权限做 `_require_permission`，然后才校验 `params` 形状。因此对无权限的写动作（如仅持有 `driver.read` 时调用 `guard.set_policy`）返回 `ERR_FORBIDDEN (4003)`，不会泄露参数细节。
- 外层 `ok` 取 `result.ok`（缺省 `true`）；动作级失败以 `result.ok=false` 表达（如 `terminate_thread` 返回 `STATUS_NOT_SUPPORTED`、`scan_memory` 拒绝访问），请求本身仍为成功帧；协议级错误返回 `type:"error"`。
- 安全与冲突约束（统一规则）：
  - 销毁性动作必须显式 `confirm=true`（`clear_events`、`clear_handle_events`、`clear_processes`、`clear_keys`、`clear_allow_processes`、`set_self_protection`、`clear_rules`、`wfp.lockdown_release`、`wfp.egress_guard_clear`、`wfp.sweep_guard_clear`、`wfp.port_scan_guard_clear`），缺失返回 `ERR_INVALID_PARAMS`。
  - `kernel.clear_processes` / `kernel.clear_keys` 在加载器仍有规则同步写入的块条目（`_applied_process` / `_applied_registry`）时返回 `ERR_CONFLICT`，`details.reason="managed_kernel_blocks"`；先停用/删除相关规则并 reload 再清。
  - `kernel.set_protection_mode("disabled")` 在存在任何保护声明（`protected_processes_active`）或加载器自保护已激活（`loader_self_protection_active`）时返回 `ERR_CONFLICT`；**永不**允许 `set_kernel_self_protection(enabled=false)`（`ERR_FORBIDDEN`，`details.reason="loader_self_protection_immutable"`）。
  - `kernel.terminate_process` / `terminate_thread` 拒绝 PID 4、加载器自身 PID 以及任何已声明保护进程（`ERR_INVALID_PARAMS` / `ERR_FORBIDDEN`，`details.reason="protected_process"`）；`terminate_thread` 在驱动 ≥0.13.15 返回动作级 `ok:false`、`ntstatus=0xC00000BB`、`error="STATUS_NOT_SUPPORTED"`。
  - `kernel.protect_process/unprotect_process/set_ppl/clear_ppl/ppl_status` 与 `protection.*` **共用同一个 `ProcessProtectionManager`**：持久化、引用计数、内置/loader 不可撤销、系统关键 PID 拒绝、PPL 16 个 PID 配额与失败回滚完全一致；通过 `drivers.invoke` 调用不能绕过任何声明规则。
  - `wfp` 原始写只操作**合作方专属保留编号段** `0x4E440000..0x4E440FFF`（最多 4096 条，`NETWORK_POLICY` 标志由加载器强制为 false）。`rules_apply` 原子替换合作方分区，`rule_add`（可显式 `rule_id` 或自动分配空闲段内 ID，重复 `ERR_CONFLICT`）、`rule_delete`、`rules_clear` 只影响合作方分区；网络控制保留段 `0x4E430000..0x4E430FFF`、Guard 规则与主程序诊断规则始终保留。`clear_rules(confirm=true)` 仅当规则表中**不存在任何非合作方规则**时才允许清空，否则返回 `ERR_CONFLICT`、`details.reason="external_wfp_rules_active"`。真实写入使用 `GET_RULES` generation 做 CAS（遇到 `ERROR_REVISION_MISMATCH=1306` 自动重读重试 3 次，仍冲突返回 `ERR_CONFLICT`、`reason="revision_mismatch"`、`retryable=true`）。
  - `filter.access_clear` 仅当 `file_protect` 没有任何有效规则（内置+合作方合并后为空）时允许清空 Protect 端口访问控制；否则返回 `ERR_CONFLICT`、`details.reason="file_protect_rules_active"`。Filter broker 端口 `\DreamAVFilterPort` 为单连接且连接/断开会触发 `DreamAVResetPolicy`，**不对外开放**。
  - `wesp` 由加载器持有唯一单实例 `WespMonitor` / WESP worker，多个合作方共享同一订阅与事件缓冲：`start` 传入的选项与当前运行选项一致时返回 `already_running:true` 不重复订阅；**选项不同时会先优雅停止旧 worker 再以新选项启动**（返回 `restarted:true`；停止旧实例失败返回 `ERR_BACKEND_UNAVAILABLE`、`details.reason="wesp_stop_incomplete"`、`retryable=true`），后调用者覆盖监控选项，需要协调时由合作方自行串行化；任何新启动/重启都会清空加载器侧 WESP 事件缓冲、把 `seq` 归零并递增内部事件代次（旧代次尚未评估的排队事件会被丢弃）。`stop` 停止 worker 并等待清理（真实模式 `ok:false` 表示尚未完成，可重试）；`clear_events` 必须显式 `confirm=true`，只清空**加载器侧缓冲**，不影响 WESP 内部队列，且不会清空其他合作方已入队的事件/审计；WESP 事件缓冲容量 5000，溢出丢弃最旧记录并累计 `buffer_dropped`。
  - WESP 事件经 `wesp_event_context` 归一化后交给**有界异步评估队列**（容量 4096，单个 `wesp-ingest` 守护线程顺序消费并调用 `LoaderService.ingest_wesp_event`），WESP reader 回调只做复制、缓冲与 `put_nowait`，永不阻塞在规则评估或加载器锁上——因此 `wesp.stop`/加载器关闭不会与评估回调互锁，缓存事件也不会反压 WESP worker；队列满时丢弃该条评估（保留原始事件缓冲）并累计 `ingest_dropped`。评估流程与驱动事件一致（内置 `builtin.*` + 所有启用合作方的 `dreamav.rule.v1` 规则；命中告警进入该合作方事件队列，`labels` 含 `source:wesp`，`subject/object` 使用标准字段名，可按普通规则匹配/处置）；评估异常只累计 `ingest_errors`/`ingest_last_error`，不影响后续事件。`wesp.start` 的 `active_block` 可启用 WESP 原生 BLOCK 规则（内置 12 条），内置防御规则 50 条；合作方规则 `enforcement=block/terminate` 仍按既有约束执行。WESP 平台/预览版/OOBE/权限相关限制见 5.8.5 与第 7 节。
- 常见错误映射：
  - 参数非法（PID/布尔/范围/Guard 策略/镜像名/摘要/WFP 规则字段/WESP 事件对象等）：`ERR_INVALID_PARAMS (-32602)`；Guard 真实策略校验 `ValueError` 映射为 `ERR_INVALID_PARAMS`（`details.reason="invalid_guard_policy"`）。
  - 缺少权限：`ERR_FORBIDDEN (4003)`，`details.required_permission` 为所需权限位。
  - 驱动未加载、设备/端口不可用、内核写动作后端返回 `ok:false`：`ERR_BACKEND_UNAVAILABLE (5104)`，`details={"driver","action","reason":"driver_unavailable"}`。
  - WESP：`wesp.start` 在 Windows 10 或更早系统（低于 Windows 11）拒绝启动且不拉起 worker，返回 `ERR_BACKEND_UNAVAILABLE (5104)`、`details={"driver":"wesp","action":"start","reason":"wesp_requires_windows_11"}`、`retryable=false`、消息含“当前系统低于 Windows 11，WESP 不可用”；Windows 11 缺少运行时/不支持预览版返回 `reason="wesp_runtime_missing"` 或 `"wesp_preview_build_required"`（均 `retryable=false`）；缺少管理员返回 `ERR_FORBIDDEN (4003)`、`details={"driver":"wesp","action":"start","reason":"wesp_requires_admin"}`；其它 WESP 未安装/启动失败返回 `ERR_BACKEND_UNAVAILABLE (5104)`、`details={"driver":"wesp","action":"start","reason":"wesp_unavailable"}`（`retryable=true`）；切换启动选项时旧实例停止未完成返回 `ERR_BACKEND_UNAVAILABLE`（`reason="wesp_stop_incomplete"`、`retryable=true`）；`exports`/`tagging_status` 底层异常同样映射为 `ERR_BACKEND_UNAVAILABLE`（`reason="wesp_unavailable"`）；`rules_evaluate` 事件非法或超过 64 KiB 返回 `ERR_INVALID_PARAMS`；`events` 的 `limit`/`drain`/`since_seq`/`event`/`category`/`matched_only` 参数非法返回 `ERR_INVALID_PARAMS`。
  - 保护进程拒绝终止：`ERR_FORBIDDEN` + `reason="protected_process"`；受管块名单冲突：`ERR_CONFLICT` + `reason="managed_kernel_blocks"`；外部 WFP 规则存在：`ERR_CONFLICT` + `reason="external_wfp_rules_active"`；有效文件保护规则存在：`ERR_CONFLICT` + `reason="file_protect_rules_active"`；Guard 控制端口被占用：`ERR_CONFLICT` + `reason="driver_busy"`。
- `drivers.status` 是聚合健康检查：并行查询七个独立驱动/平台（互不阻塞），单个不可用时该条目返回 `available:false, error, reason`，其它条目继续返回；`available` 只列出可用项，`all_available` 表示全部可用。WESP 条目 `available` 取决于探测结果 `loadable`（未安装 `espclient.dll`/`wesp.sys` 或非预览版时为 `false`）；**低于 Windows 11 时顶层 `warnings` 数组会附带 `wesp_requires_windows_11` 告警（`message`/`hint` 明确指出 WESP 不可用并建议改用 R0/R3）**；Mock 后端下 `wesp` 始终可用。`drivers.status` 不写审计日志；`drivers.invoke` 按普通方法审计（不含密钥/内存内容/WESP 原始事件）。
- `drivers.catalog` 返回与本节一致的机器可读目录（`catalog_version=8`、七个驱动/平台的完整动作、参数说明、`related_methods` 与权限映射），AI 接入应以 `drivers.catalog` 为准动态读取，不要硬编码动作列表。若 `drivers.status` 中某驱动不可用，`drivers.invoke` 调用它会得到 `ERR_BACKEND_UNAVAILABLE`（WESP `start` 视原因可能为 `ERR_FORBIDDEN`），不要把 `available:false` 当作成功。

#### 5.8.1 `kernel`（DreamAVKernel）

| action | 权限 | params | 行为 / 说明 |
| --- | --- | --- | --- |
| `status` | `driver.read` | `{}` | 聚合内核状态（`R0Backend.status`，含 `self_protection_detail`）；请用 `driver_status`/`version` 避免重复查询 |
| `version` | `driver.read` | `{}` | 驱动版本、协议版本、`process_ppl`/`kernel_self_protection` 能力位、规则/保护进程上限 |
| `driver_status` | `driver.read` | `{}` | 驱动原始 status：`mode`、队列长度、进程/注册表/放行规则计数、`dropped_events`、`blocked_events` |
| `protection_status` | `driver.read` | `{}` | 句柄保护开关、保护进程数/上限、回调状态（真实后端不含 `protected_pids`） |
| `self_protection_status` | `driver.read` | `{}` | 内核级自保护锚点、控制面锁定/卸载锁定、拒绝计数、回调状态 |
| `legacy_self_protection_status` | `driver.read` | `{}` | 旧版 self-PPL 状态（仅 ABI 兼容） |
| `get_process_ppl` | `driver.read` | `process_id` 必填 | 查询单进程 EPROCESS 保护/签名级别；驱动拒绝时动作级 `ok:false`（含 `supported/applied/tracked/ntstatus/reason`） |
| `driver_policy` | `driver.read` | `{}` | BYOVD 策略：`enabled`、规则/哈希计数、拦截计数与上限 |
| `memory_status` | `driver.read` | `{}` | 内核内存扫描器版本/限额/统计 |
| `scan_memory` | `driver.read` | `process_id` 必填 `1..4294967295`；`deep`/`include_mapped` bool；`max_regions 1..8192`；`max_findings 1..16` | 只读扫描；**动作级失败不抛协议错误**，外层 `ok:false`，结果含 `denied:true` 或 `error` |
| `image_audit_status` | `driver.read` | `{}` | 映像审计回调与队列状态 |
| `thread_audit_status` | `driver.read` | `{}` | 线程审计回调与队列状态 |
| `drain_thread_events` | `events.read` | `limit 1..64` 默认 64 | 读取并**消费**内核线程审计队列（0.14.0+ 走 V2 事件，返回 `creator_process_id/creator_thread_id/flags/remote_create/system_creator/event_version`），返回 `events/count/error` |
| `handle_audit_status` | `driver.read` | `{}` | 0.14.0+ 句柄权限剥离审计环状态：`callback_registered/callback_status/queued_events/dropped_events/max_events(256)/total_reduced`；旧驱动返回 `ERR_BACKEND_UNAVAILABLE` |
| `drain_handle_events` | `events.read` | `limit 1..64` 默认 64 | 0.14.0+ 读取并**消费**句柄剥离审计事件（`caller_process_id/target_process_id/target_type/operation/original_access(_hex)/result_access(_hex)/flags/self_protected/protected_list/remote_thread_guard/thread_handle_guard`；`HANDLE_FLAG_THREAD_HANDLE_GUARD=0x8` 为 0.15.0+ 跨进程线程句柄控制写权限缩减标志） |
| `clear_handle_events` | `driver.write` | `confirm=true` | 清空 0.14.0+ 句柄剥离审计环（丢弃未读取事件） |
| `thread_guard_status` | `driver.read` | `{}` | 0.14.0+ 远程线程防护状态：`enabled/remote_threads_observed/cross_process_handle_reduced/thread_handles_reduced(0.15.0+)/callback_status` |
| `set_thread_guard` | `driver.write` | `enabled` 必填 bool | 0.14.0+ 启停跨进程句柄剥离；**0.15.0+ 线程防护 2.0** 同时剥离新打开/复制进程句柄的 `PROCESS_CREATE_THREAD` 与跨进程线程句柄的控制写权限（`TERMINATE/SUSPEND_RESUME/SET_CONTEXT/SET_INFORMATION/SET_THREAD_TOKEN/IMPERSONATE/DIRECT_IMPERSONATION/SET_LIMITED_INFORMATION`），封堵远程线程与 APC/上下文劫持通路；默认关闭；只影响新打开/复制句柄，已打开旧句柄不追溯；状态回读校验 |
| `drain_events` | `events.read` | `limit 1..256` 默认 64 | 排空主事件队列并送入规则引擎评估，返回归一化 `events/count/evaluated`；会消费队列 |
| `drain_image_events` | `events.read` | `limit 1..256` 默认 64 | 排空映像审计原始队列并先经规则引擎评估；会消费队列 |
| `clear_events` | `driver.write` | `confirm=true` | 清空驱动主事件队列（丢弃未轮询原始事件） |
| `terminate_process` | `driver.write` | `process_id` 必填；`create_time` 可选 | 调 `TerminateProcess` 内核原语；拒绝 PID 4/loader 自身/已声明保护进程；结果为动作级 `terminated/ntstatus` |
| `terminate_thread` | `driver.write` | `process_id`、`thread_id` 必填；`process_create_time`/`thread_create_time` 可选 | 0.13.15+ 返回动作级 `ok:false`、`ntstatus=0xC00000BB`（`STATUS_NOT_SUPPORTED`），参数与保护检查仍生效 |
| `add_process` | `driver.write` | `path` 必填（进程映像路径） | 向驱动进程阻止名单追加条目（附加式） |
| `clear_processes` | `driver.write` | `confirm=true` | 清空驱动进程阻止名单；存在 loader 规则同步条目时 `ERR_CONFLICT(reason=managed_kernel_blocks)` |
| `add_key` | `driver.write` | `key` 必填；`subtree` bool 默认 true；`value` 可选 | 向驱动注册表保护名单追加条目 |
| `clear_keys` | `driver.write` | `confirm=true` | 清空驱动注册表名单；存在 loader 规则同步条目时 `ERR_CONFLICT(reason=managed_kernel_blocks)` |
| `add_allow_process` | `driver.write` | `path` 必填 | 向驱动放行进程名单追加条目 |
| `clear_allow_processes` | `driver.write` | `confirm=true` | 清空放行进程名单 |
| `set_mode` | `driver.write` | `mode` 必填 `monitor\|block` | 切换驱动监控/阻止模式 |
| `set_protection_mode` | `driver.write` | `mode` 必填 `enabled\|disabled` | 启用/停用进程句柄保护；存在保护声明或 loader 自保护激活时 `disabled` 返回 `ERR_CONFLICT` |
| `set_kernel_self_protection` | `driver.write` | `enabled` 必填 bool | 仅允许 `true`（幂等确认/激活内核自保护锚点）；`false` 永远 `ERR_FORBIDDEN(reason=loader_self_protection_immutable)` |
| `set_self_protection` | `driver.write` | `enabled` 必填 bool；`confirm=true` | 旧版 self-PPL ABI 入口；0.13.15+ 返回动作级 `ok:false`/`STATUS_NOT_SUPPORTED` |
| `set_driver_policy` | `driver.write` | `block_names` 必填列表；`allow_names` 可选列表；`enabled` bool 默认 true | 设置 BYOVD 驱动加载拦截（各 ≤64 条，文件名不含 `/` `\`） |
| `set_driver_hashes` | `driver.write` | `hashes` 必填：64 位十六进制 SHA-256 列表（≤8192，自动去重） | 原子替换驱动哈希名单 |
| `clear_driver_hashes` | `driver.write` | `{}` | 清空驱动哈希名单 |
| `protect_process` | `protection.write` | `process_id` 必填；`image`/`create_time`/`label` 可选 | 经保护声明管理器声明保护（持久化、引用计数、与 `protection.protect_process` 完全一致），响应带 `protection` 状态 |
| `unprotect_process` | `protection.write` | `process_id` 必填 | 撤销本合作方声明；内置/loader 声明不可撤销 |
| `set_ppl` | `ppl.write` | `process_id` 必填；`level` 默认 `antimalware`；`image`/`create_time`/`label` 可选 | 经保护管理器声明实验性 PPL-like（与 `protection.set_ppl` 相同校验与回滚） |
| `clear_ppl` | `ppl.write` | `process_id` 必填 | 清除本合作方 PPL 声明 |
| `ppl_status` | `ppl.read` | `{}` | 查询 PPL-like 能力与本合作方可见声明状态 |

- 除 `scan_memory`、`get_process_ppl`、`terminate_process`、`terminate_thread` 的动作级结果外，内核只读/写动作在后端不可用或返回 `ok:false` 时统一映射为 `ERR_BACKEND_UNAVAILABLE (5104)`。
- `drain_events`、`drain_image_events` 仍会触发加载器规则评估（与后台轮询/`events.poll` 使用同一规则引擎），返回的事件队列可被消费一次；合作方若还要通过 `events.poll` 读取告警，注意事件已被本次排空评估过并进入对应事件队列（`drain_*` 自身不推进 `since_seq`）。

#### 5.8.2 `filter`（DreamAVFilter）

- `status`（`driver.read`）：只读打开状态端口 `\DreamAVFilterStatusPort` 后立即关闭，不连接单连接 broker；返回 `available:true`、`backend:"dreamav-filter"`、`port`、`protocol_version`、`connected`、`gate_enabled`、`fail_closed`、`timeout_ms`、`test_mode`、`generation`、`protected_root_enabled`、`protected_writes_blocked`、`access_enabled`、`access_rule_count`、`access_blocked_open` 等（Mock 带 `mock:true`）。
- `access_status`（`driver.read`）：通过加载器持有的 Protect 端口读取访问控制规则与拦截计数（`RealFileProtectAdapter.status()`）；返回 `ok:true`、`available`、`applied`、`backend`（真实含 `driver` 原始状态，Mock 含 `rule_count`）。
- `access_reapply`（`file_protect.write`）：将内置+合作方 `file_protect` 合并结果重新下发 Protect 端口，等价 `file_protect.reapply()`，返回 `ok/applied/rule_count/apply_error/signature` 等。
- `access_clear`（`file_protect.write`）：仅当不存在任何有效文件保护规则时清空 Protect 端口访问控制并返回 `ok:true, cleared:true, applied:false`；若仍有规则返回 `ERR_CONFLICT(reason=file_protect_rules_active)`。有规则需要清空时应通过 `file_protect.remove_path`/`set_enabled` 管理。
- Filter broker 端口 `\DreamAVFilterPort` 为单连接且连接/断开会调用 `DreamAVResetPolicy`，由主程序/broker 所有，**不对合作方开放**；文件保护规则的增删改仍统一走 `file_protect.*` 或上述受控动作。

#### 5.8.3 `wfp`（DreamAVWfp）

- `status`（`driver.read`）：`driver_status()`；未加载返回 `ERR_BACKEND_UNAVAILABLE`；返回 `available:true`、`backend:"dreamav-wfp"`、`loaded`、`ready`、`abi`(2)、`version`、`limit`(4096)、`rule_count`、`engine_status`、`capabilities`、`error`。**`loaded=true` 但 `ready=false` 仍是成功响应**，调用方必须检查 `ready`；此时后续动作返回 `ERR_BACKEND_UNAVAILABLE`。
- `version`（`driver.read`）：`GET_VERSION` 返回 `loaded/ready/abi/version/limit/engine_status/capabilities`。
- `stats`（`driver.read`）：规则匹配/阻止统计与每条规则命中计数（`generation/classified/continued/blocked/no_action_right/matched/rule_count/last_set_status/matches[]`）。
- `rules`（`driver.read`）：解码当前完整 WFP 规则表（含网络控制保留段与 Guard/主程序规则）；字段含 `rule_id, priority, enabled, action, direction, protocol, family, local_address, remote_address, local_port, remote_port, process_id, has_program, match_all, prefixed, network_policy, managed_by("network-control"|"wfp"), name`。
- 合作方原始写（`driver.write`，仅合作方保留编号段 `0x4E440000..0x4E440FFF`，不含 `NETWORK_POLICY` 标志）：
  - 规则对象允许字段：`direction`（`outbound|inbound`）、`action`（`PERMIT|BLOCK`）、`protocol`（`ANY|TCP|UDP`）、`local_address`、`remote_address`（IP 或 CIDR）、`local_port`、`remote_port`（0..65535）、`process_id`、`program`（程序绝对路径）、`priority`、`enabled`、`family`（0/4/6）、`name`（≤63 UTF-16 单元）。未知字段返回 `ERR_INVALID_PARAMS`；其他约束由 `wfp_client.pack_rule` 校验（如 BLOCK 规则必须至少有一个条件；地址族一致；默认 `action="BLOCK"`、`direction="outbound"`、`protocol="ANY"`）。
  - `rules_apply`：`rules` 必填列表（≤4096），按顺序分配 `0x4E440000+i` 作为规则 ID，**原子替换合作方分区**；外部/网络控制/Guard 规则保留不动。返回 `ok:true, generation, partner_count, count（全表）, rules（合作方分区解码结果）`。
  - `rule_add`：`rule` 必填；`rule_id` 可选（必须位于保留段且未被占用，否则 `ERR_INVALID_PARAMS`/`ERR_CONFLICT`；省略时自动分配段内最小空闲 ID）。返回 `ok:true, generation, partner_count, count, rules, rule（新增规则解码）`。
  - `rule_delete`：`rule_id` 必填（必须在合作方保留段）；找不到返回 `ERR_NOT_FOUND`；仅删除合作方分区中的规则。
  - `rules_clear`：清空合作方分区（不影响外部规则），返回 `ok:true, generation, partner_count:0, count`。
  - `clear_rules`：`confirm=true` 必填；若表中存在任何非合作方规则（网络控制/Guard/主程序/外部规则）返回 `ERR_CONFLICT(reason=external_wfp_rules_active)`；否则清空整表并返回 `removed, count:0, generation`。
  - 真实写入使用驱动 generation 做 CAS，`ERROR_REVISION_MISMATCH(1306)` 自动重试最多 3 次；仍冲突返回 `ERR_CONFLICT(reason=revision_mismatch, retryable=true)`。**注意**：合作方原始 WFP 规则与 `network.*` 分层策略是两套并行数据；`network.*` 只管理 `0x4E430000..0x4E430FFF` 网络控制保留段，`rules_apply`/`rules_clear` 不会改动它，`clear_rules` 在存在网络控制规则时也会拒绝。若需要网络控制层的语义（默认拒绝模式、allow/block 冲突优先级），仍使用 `network.*`。
- 内核应急网络锁定（DreamAVWfp 1.5.0+，`CAP_LOCKDOWN` 未置位返回 `ERR_BACKEND_UNAVAILABLE(reason="unsupported_driver")`）：
  - `lockdown_status`（`driver.read`）：返回 `{ok, backend, available, lockdown:{active, allow_count, allow_process_ids, created/expires(FILETIME/ISO/unix), blocked, evicted, failed, name}}`。
  - `lockdown_enable`（`driver.write`）：`ttl_seconds` 可选 `0..86400`（0=直到显式释放，默认 0）；`allow_process_ids` 可选 PID 列表（`1..4294967295`，不重复，最多 8 个，进程退出后内核自动移除防 PID 复用）；`name` 可选 ≤63 字符且无控制字符（空则用 `"Network-Lockdown"`）。启用后除回环与白名单 PID 外阻断全部流量，并立即追断未放行 PID 的既有 TCP 流；白名单 PID 仍受租约/静态规则约束。
  - `lockdown_release`（`driver.write`）：`confirm=true` 必填；解除锁定并保留累计 `blocked/evicted/failed` 计数。
- 内核出口速度守卫（DreamAVWfp 1.6.0+，`CAP_EGRESS_GUARD` 未置位返回 `ERR_BACKEND_UNAVAILABLE(reason="unsupported_driver")`）：
  - `egress_guard_status`（`driver.read`）：返回 `{ok, backend, available, egress_guard:{active, mode("off"|"monitor"|"brake"), flags, evict, window_seconds, connection_threshold, target_threshold, cooldown_seconds, allow_count, allow_process_ids, tracked_processes, active_brakes, trip_events, observed_outbound, trips, brakes, blocked, evicted, failed, dropped, created/updated(FILETIME/ISO/unix), name}}`。
  - `egress_guard_enable`（`driver.write`）：`mode` 可选 `monitor|brake|off`（默认 `monitor`；`off` 等价清除）；`window_seconds` 1..60 默认 10；`connection_threshold` 1..4096 默认 64；`target_threshold` 1..16 默认 12；`cooldown_seconds` `brake` 模式 1..3600、其它 0..3600 默认 30；`allow_process_ids` 可选 PID 列表（1..4294967295，不重复，最多 32 个，进程退出内核自动移除）；`evict` 可选 bool 默认 false（刹车时追断该 PID 既有出站 TCP 流）；`name` 可选 ≤63 字符且无控制字符（空默认 `"Egress-Velocity-Guard"`）。触发逻辑：窗口内出口连接尝试数 ≥ `connection_threshold` 或不同远端目标数 ≥ `target_threshold`。`monitor` 每 PID 每窗口最多一条 `VELOCITY` 告警事件（不阻断）；`brake` 触发后阻断该 PID 后续出口连接 `cooldown_seconds`，可选追断既有出站 TCP 流；允许 PID/回环/PID 0..4 不评估；不覆盖应急锁定/隔离租约优先级；活跃刹车桶不会被新 PID 挤出，满表新 PID 失败放行并 `dropped++`。
  - `egress_guard_clear`（`driver.write`）：`confirm=true` 必填；关闭守卫并清空固定表与累计计数。
- 内核入站扫描守卫（DreamAVWfp 1.7.0+，`CAP_SWEEP_GUARD` 未置位返回 `ERR_BACKEND_UNAVAILABLE(reason="unsupported_driver")`）：
  - `sweep_guard_status`（`driver.read`）：返回 `{ok, backend, available, sweep_guard:{active, mode("off"|"monitor"|"brake"), flags, evict, window_seconds, connection_threshold, port_threshold, cooldown_seconds, allow_count, allow_sources, tracked_sources, active_brakes, trip_events, observed_inbound, trips, brakes, blocked, evicted, failed, dropped, created/updated(FILETIME/ISO/unix), name}}`。
  - `sweep_guard_enable`（`driver.write`）：`mode` 可选 `monitor|brake|off`（默认 `monitor`；`off` 等价清除）；`window_seconds` 1..60 默认 10；`connection_threshold` 1..4096 默认 64；`port_threshold` 1..16 默认 12；`cooldown_seconds` `brake` 模式 1..3600、其它 0..3600 默认 60；`allow_sources` 可选来源地址列表（单个 IPv4/IPv6 地址，无 zone/无 CIDR，IPv4-mapped IPv6 归一为 IPv4，拒绝未指定/组播/广播/重复，最多 8 个，默认空）；`evict` 可选 bool 默认 false（刹车时追断该来源既有入站 TCP 流）；`name` 可选 ≤63 字符且无控制字符（空默认 `"Inbound-Sweep-Guard"`）。触发逻辑：窗口内同一来源入站连接尝试数 ≥ `connection_threshold` 或不同本地端口数 ≥ `port_threshold`。`monitor` 每来源每窗口最多一条 `SWEEP` 告警事件（不阻断）；`brake` 触发后阻断该来源后续入站连接 `cooldown_seconds`，可选追断既有入站 TCP 流；允许来源/回环/未指定/组播/广播不评估；不覆盖应急锁定/隔离租约优先级；固定 64 个来源桶，每桶最多 16 个本地端口，活跃刹车桶不会被新来源挤出，满表新来源失败放行并 `dropped++`。
  - `sweep_guard_clear`（`driver.write`）：`confirm=true` 必填；关闭守卫并清空固定表与累计计数。
- 内核出站端口扫描守卫（DreamAVWfp 1.8.0+，`CAP_PORT_SCAN_GUARD` 未置位返回 `ERR_BACKEND_UNAVAILABLE(reason="unsupported_driver")`）：
  - `port_scan_guard_status`（`driver.read`）：返回 `{ok, backend, available, port_scan_guard:{active, mode("off"|"monitor"|"brake"), flags, evict, window_seconds, host_threshold, port_threshold, cooldown_seconds, allow_count, allow_process_ids, tracked_processes, active_brakes, trip_events, observed_outbound, trips, brakes, blocked, evicted, failed, dropped, created/updated(FILETIME/ISO/unix), name}}`。
  - `port_scan_guard_enable`（`driver.write`）：`mode` 可选 `monitor|brake|off`（默认 `monitor`；`off` 等价清除）；`window_seconds` 1..60 默认 10；`host_threshold` 1..16 默认 8；`port_threshold` 1..32 默认 16；`cooldown_seconds` `brake` 模式 1..3600、其它 0..3600 默认 60；`allow_process_ids` 可选 PID 列表（1..4294967295，不重复，最多 16 个，进程退出内核自动移除）；`evict` 可选 bool 默认 false（刹车时追断该 PID 既有非回环出站 TCP 流）；`name` 可选 ≤63 字符且无控制字符（空默认 `"Port-Scan-Guard"`）。触发逻辑：窗口内同一 PID 去重远端主机数 ≥ `host_threshold` 或去重远端端口数 ≥ `port_threshold`。`monitor` 每 PID 每窗口最多一条 `PORT_SCAN` 告警事件（不阻断）；`brake` 触发后阻断该 PID 后续出站连接 `cooldown_seconds`，可选追断既有出站 TCP 流；允许 PID/PID 0..4/回环/未指定/组播/广播目标不评估；不覆盖出口速度守卫已阻断结果与应急锁定/隔离租约优先级；固定 64 个 PID 桶（每桶最多 16 主机/32 端口），活跃刹车桶不会被新 PID 挤出，满表新 PID 失败放行并 `dropped++`。
  - `port_scan_guard_clear`（`driver.write`）：`confirm=true` 必填；关闭守卫并清空固定表与累计计数。
- Mock 后端完整实现同一套分区语义、generation 递增、1.5.0 锁定语义、1.6.0 出口速度守卫语义、1.7.0 入站扫描守卫语义与 1.8.0 出站端口扫描守卫语义（Mock 版本 1.8.0），可用于离线联调。

#### 5.8.4 `guard`（DreamAVGuard）

- `status`（`driver.read`）：真实实现用 `GuardClient()` 只读打开 `\DreamAVGuardStatus` 并归一化为：`available:true`、`backend:"dreamav-guard"`、`port:"\\DreamAVGuardStatus"`、`policy_version`、`file_mode`/`registry_mode`/`process_mode`（`allow`/`audit`/`block`/`managed`，合作方不会写入 `managed`）、`safe_mode`、`audited{file,registry,process}`、`blocked{file,registry,process}`、`counters{file_audited,registry_audited,registry_blocked,process_audited,process_blocked,file_blocked,file_completed,file_name_errors}`、`owner`（加载器当前是否持有控制端口）；Mock 额外返回 `mock:true`、`image`、`owner`。
- `set_policy`（`driver.write`）参数：
  - `file_mode`、`registry_mode`、`process_mode`：每个可选 `"allow"|"audit"|"block"`（缺省 `"allow"`；大小写不敏感并归一化为小写）；不支持 `"managed"`（主程序事务专用，传入返回 `ERR_INVALID_PARAMS`）。
  - `image`：可选字符串；`process_mode` 为 `audit`/`block` 时**必填**，为 `allow` 时**必须为空**；必须是 Guard 受保护目录的**直接子级 `.exe` 文件名**（不能包含 `/`、`\`、`:`、`\x00`，长度 ≤200）。真实模式下加载器用 `private_directories()` 取得受保护目录并校验该文件存在，用 `verified_image()` 校验可选摘要/签名。
  - `sha256`：可选，需同时提供 `image`；64 位十六进制，归一化小写。
  - `signer`：可选，需同时提供 `image`；40 位十六进制证书指纹，归一化大写。
  - 行为：三个模式全为 `allow`（且无 `image`）时，等价于释放策略：若加载器持有控制客户端则下发 `policy(0,0,0)` 并关闭连接，返回 `changed` 表示是否确实释放过；非全 `allow` 时加载器确保持有唯一控制端口连接（`GuardClient(control=True)`）并下发策略，返回 `ok:true`、`applied:true`、`owner:true`、`policy`（归一化后的策略，含 `sha256`/`signer` 的 `null` 或小写/大写值）和最新 `status`。Mock 行为相同（不含 `changed` 字段，直接返回 `policy`/`status`，`owner` 表示是否处于非全 allow 策略）。
  - 失败处理：若本次新打开的控制连接在策略应用/镜像校验中失败，加载器关闭新连接；已是加载器持有的连接在成功前不会虚报 `applied:true`。控制端口被其他进程占用返回 `ERR_CONFLICT (4090)`，`details.reason="driver_busy"`；镜像/哈希/签名文件校验失败按真实实现映射（`ValueError` -> `ERR_INVALID_PARAMS`，其它 -> `ERR_BACKEND_UNAVAILABLE`）。
- `reset`（`driver.write`）：参数 `{}`。若加载器持有 Guard 控制连接，则下发 `policy(0,0,0)` 并关闭连接，返回 `ok:true`、`applied:true`、`changed:true`、`owner:false`、`status`；若加载器未持有连接（`changed:false`），**不会抢占或修改其他进程持有的 Guard 策略**，仍返回 `status` 供调用方判断当前实际模式。
- **连接绑定与自动恢复**：Guard 策略归属于 `\DreamAVGuardControl` 的单连接所有者（即加载器）。加载器进程退出、崩溃或连接断开时，驱动自动执行 `GuardPolicyReset` 恢复 `allow/allow/allow`，不会留下无人持有的阻止策略；`drivers.status` 的 `guard.owner` 表示加载器当前是否持有该连接。多合作方共享同一加载器连接，后调用的 `set_policy` 会覆盖前一次策略，需要协调时由合作方自行串行化或约定策略所有权；`reset` 只释放加载器自己持有的策略。

#### 5.8.5 `wesp`（Windows Endpoint Security Platform，Windows 平台，非 DreamAV 自研驱动）

`driver="wesp"` 是 WESP 平台网关入口，封装仓库已有的 `dreamav.wesp`（`api.py/probe.py/defense.py/monitor.py/worker.py/tagging.py/constants.py`）。它**不是 DreamAV 自研内核驱动**，不需要也不能通过 `load-driver`/`drivers.invoke` 安装、加载或卸载；它依赖 Windows 11 25H2/26H2 预览版（build 26200.9818/26300.9818+）自带的 `espclient.dll` + `wesp.sys` 与管理员权限。**Windows 10 或更早系统（NT build < 22000，例如 Win10 19045/21999）不支持 WESP：`probe`/`status` 返回 `os_supported:false, os_below_windows_11:true, requires_windows_11:true, loadable:false, reason:"wesp_requires_windows_11"` 和明确错误文案，`start` 返回 `ERR_BACKEND_UNAVAILABLE(reason="wesp_requires_windows_11", retryable=false)` 且不会创建/拉起 WESP worker。合作方 AI 应先检查 `reason`/`os_below_windows_11`，提示用户升级到受支持的 Windows 11 预览版或改用自研驱动/R3 监控，不要重试。** 加载器独占唯一的 `WespMonitor` 实例，合作方只通过以下动作使用 WESP 全部能力：

| action | 权限 | params | 行为 / 返回摘要 |
| --- | --- | --- | --- |
| `status` | `driver.read` | `{}` | 聚合 `probe` + 监控状态：`ok:true, backend:"dreamav-wesp", mock(仅 mock), installed, loadable, os_supported, os_below_windows_11, requires_windows_11, reason, error, preview_build_supported, admin, test_mode, dll, driver, windows, build, registered_clients, exports, debug_tagging, state, running, started_at, events(mock), buffer_events, buffer_dropped, last_event, subscriptions, metrics, callback_errors, callback_error, options, ingest_queue, ingest_processed, ingest_dropped, ingest_errors, ingest_last_error, ingest_worker_alive, defense`；真实模式监控未启动时仅做探测（`check_registry=true`），已启动时合并 `WespMonitor.status()`；`drivers.status` 的 `available` 取 `loadable`。低于 Windows 11 时 `reason="wesp_requires_windows_11"`，`error` 保留探测的明确提示。 |
| `probe` | `driver.read` | `{}` | 只读环境探测（不写注册表）：返回 `ok, backend, installed, loadable, os_supported, os_below_windows_11, requires_windows_11, reason, error, preview_build_supported, admin, test_mode, dll, driver, windows, build, registered_clients, exports{required,available,missing}, debug_tagging` 等；**Windows 10 或更早系统（NT build < 22000）直接返回 `os_supported:false, os_below_windows_11:true, loadable:false, reason:"wesp_requires_windows_11"`，`error` 含“当前系统低于 Windows 11，WESP 不可用”；非支持预览版返回 `reason:"wesp_preview_build_required"`；缺运行时返回 `reason:"wesp_runtime_missing"`**；底层探测异常返回 `ok:false`（仍为成功帧）。 |
| `exports` | `driver.read` | `{}` | `espclient.dll` 导出覆盖查询（`WespApi().export_coverage()`）：`ok, backend, required, available, missing`；底层失败返回 `ERR_BACKEND_UNAVAILABLE(reason=wesp_unavailable)`。 |
| `tagging_status` | `driver.read` | `{"image_path"?: str≤1024 非空无 NUL}` | WESP 调试进程标记/权限状态（`debug_tagging_status(image_path)`）：`ok, backend, ready, integrity_check, token_claim_found, effective_debug_permission, ...`；`image_path` 非法返回 `ERR_INVALID_PARAMS`；底层失败返回 `ERR_BACKEND_UNAVAILABLE(reason=wesp_unavailable)`。 |
| `rules` | `driver.read` | `{}` | 内置 WESP 主动防御规则目录：`ok, backend, rule_count, summary{...}, rules[{id,label,events,severity,verdict,description,mitre,action_hint}]`；只读缓存，不访问 WESP 运行时。 |
| `native_rules` | `driver.read` | `{"event_type"?: int 1..100000}` | WESP 原生 BLOCK 规则目录；可选 `event_type` 精确过滤；返回 `ok, backend, event_type, count, rules[{id,event_type,property_id,pattern,reason,case_sensitive,order_group,description}]`；`event_type` 非法返回 `ERR_INVALID_PARAMS`。 |
| `rules_evaluate` | `driver.read` | `{"event": {...}}` | 用内置 WESP 防御规则离线评估一条事件。`event.event` 必须是非空字符串 ≤128；整个 `event` 必须可 JSON 序列化且 ≤64 KiB；返回 `ok, backend, event, count, matches, primary_match`（无命中时 `primary_match:null`）；按事件类型索引 O(k) 只评估匹配该事件名的规则；`event` 非对象/缺 `event`/超限/底层评估异常均映射 `ERR_INVALID_PARAMS`。无副作用、不落盘。 |
| `schema` | `driver.read` | `{}` | WESP 协议模式/能力发现：`ok, backend, schema_version:1, event_count:46, events[{code,name,category,covered_by,telemetry_only,native_block_supported}], capabilities[{bit,name}], scan_strengths, native_block_event_types, rule_count, native_rule_count, limits{event_buffer_max,ingest_queue_max,events_limit,rules_evaluate_max_bytes}, normalization{subject,object}`；只读缓存，不访问 WESP 运行时。合作方/AI 应优先用 `schema` 发现可用事件名、分类、属性位与限额。 |
| `start` | `driver.write` | `duration` 可选 0..86400 秒（默认 0=持续运行）；`defense_rules` bool 默认 `true`；`active_block` bool 默认 `false`（启用 WESP 原生 BLOCK 规则）；`file_events` bool 默认 `false`；`all_events` bool 默认 `true`；`dedupe_seconds` 0..60 默认 2；`scan_strength` ∈ `fast\|balanced\|deep\|all` 默认 `deep` | 启动加载器持有的 WESP 监控 worker（`WespMonitor.start(...)`，使用传入参数覆盖全局配置，不修改配置文件）。返回 `ok:true, backend, state, running, started_at, already_running, restarted, client, options, ...`。**单实例**：多合作方共享同一 worker；选项与当前运行选项一致时返回 `already_running:true` 不重复订阅；选项不同时先停止旧 worker 再以新选项启动（`restarted:true`），停止失败返回 `ERR_BACKEND_UNAVAILABLE(reason="wesp_stop_incomplete", retryable=true)`。新启动/重启会清空加载器侧事件缓冲、`seq` 归零并递增事件代次。失败映射：低于 Windows 11 → `ERR_BACKEND_UNAVAILABLE(reason="wesp_requires_windows_11", retryable=false)`（启动前拒绝，不拉起 worker）；缺管理员 → `ERR_FORBIDDEN(reason="wesp_requires_admin")`；Windows 11 缺少运行时/不支持预览版 → `ERR_BACKEND_UNAVAILABLE(reason="wesp_runtime_missing"/"wesp_preview_build_required", retryable=false)`；其它启动失败 → `ERR_BACKEND_UNAVAILABLE(reason="wesp_unavailable", retryable=true)`；参数非法 → `ERR_INVALID_PARAMS`。 |
| `stop` | `driver.write` | `{}` | 停止 WESP worker 并等待队列清理；未启动时返回 `ok:true, state:"stopped", already_stopped:true`；真实模式返回 `WespMonitor.stop()` 结果（`ok:false` 表示尚未完成，可重试）；Mock 返回 `stopped` 表示之前是否在运行。停止在运行时生命周期锁内执行、不持事件锁等待回调，避免与评估队列互锁；成功后清空 `status.options`。 |
| `events` | `driver.read` | `{"limit"?: int 1..1000 默认 100, "drain"?: bool 默认 false, "since_seq"?: int≥0, "event"?: str≤128, "category"?: str≤64, "matched_only"?: bool}` | 读取加载器缓冲的 WESP 事件：`ok, backend, events[{seq,received_at,event,category,matched}], count, remaining, drained, dropped, filters{...}`。`matched` 表示原始事件带有 WESP 内置规则命中/阻止标记（`rule`/`defense_matches`/`blocked`），不代表合作方规则命中（合作方规则告警走 `events.poll`）。`drain=false` 只读最近 `limit` 条满足过滤条件的快照（不消费）；`drain=true` 按先进先出**只消费**最早的至多 `limit` 条满足过滤条件的事件，未匹配事件原样保留且 `remaining` 为过滤后剩余缓冲数。事件缓冲上限 5000（满时丢最旧并累计 `dropped`）；任一过滤参数类型/范围非法返回 `ERR_INVALID_PARAMS`。 |
| `clear_events` | `driver.write` | `{"confirm": true}` | 必须显式 `confirm=true`（否则 `ERR_INVALID_PARAMS`）；清空加载器侧 WESP 事件缓冲，返回 `ok, backend, cleared, remaining:0`；不影响 WESP 内部队列、已进入异步评估队列的事件、其他合作方队列或审计。 |
| `metrics` | `driver.read` | `{}` | 返回 `ok, backend, events/buffer_events`（当前缓冲条数）、`dropped/buffer_dropped`、`metrics`、`subscriptions`、`callback_errors`、`callback_error`、`policy`、`defense`、`ingest_queue`、`ingest_processed`、`ingest_dropped`、`ingest_errors`、`ingest_last_error`、`ingest_worker_alive`；不消费事件、不修改状态。`callback_errors` 为 WESP 监听回调层错误，`ingest_errors` 为规则评估/入库错误。 |

**WESP 事件进入合作方规则引擎：**
- `WespMonitor` 的每个事件经 `WespRuntime._on_event` 复制并缓冲，同时由 `wesp_event_context(item)` 归一化为 `dreamav.rule.v1` 规则上下文：
  - `event` = WESP 事件名（如 `process_create`/`reg_set_value`/`file_create`），`source="wesp"`，`category` 取 `constants.EVENT_CATEGORY[event_type]`（缺失时按事件名前缀推导为 `process/thread/registry/file_object/file_system/volume/pipe/mailslot/object_manager/wesp`），`action="observed"`；
  - `subject`：`pid`、`parent_pid`、`image`、`command_line`、`user`、`sha256`、`signer`（WESP 原始事件提供 `parent_image` 时归一化为 `subject.parent_image`，并同步进入内置父子链规则）；R0 归一化 `process_create`/`process_terminate` 也会在源事件带 `parent_image`/`parent_path` 时填充该字段，并在提供 `command_line` 时填充命令行；
  - `object`：`type`（=category）、`path`，并按 WESP 事件字段映射 `registry_path`（category 为 registry 时 = path）、`value_name`、`target_pid`、`target_image`、`desired_access`、`remote`、`flags`、`device_type`、`pipe_name`、`service_name`、`thread_id`（`thread_create` 等线程事件的线程 ID，R0 `normalize_raw_event` 与 WESP 均会填充）；`raw` 保存原始事件副本供内置 WESP 规则评估使用。
- 归一化上下文放入容量 4096 的有界队列，由 `wesp-ingest` 后台线程**顺序异步**调用 `LoaderService.ingest_wesp_event(context)`；WESP reader 回调只做缓冲与 `put_nowait`，不会阻塞在规则评估/加载器锁上（`wesp.stop` 与加载器关闭不会与回调死锁，也不会反压 WESP worker）。队列满时丢弃评估（原始事件仍在 `events` 缓冲中）并计入 `ingest_dropped`；评估异常计入 `ingest_errors`/`ingest_last_error`，不终止 worker。
- 评估流程与驱动事件一致：先评估不可变内置事件规则（`builtin.*`），再评估所有启用合作方的规则；命中后按规则 `enforcement`（`alert/record/block/terminate`）处置并把告警写入所属合作方的事件队列，可通过 `events.poll` 获取（`source` 字段为 `dreamav-partner-loader/<peer_id>`，`labels` 含 `source:wesp`、`partner:<peer_id>`、`rule:<id>` 等；`object.source_event` 为 WESP 事件名）。
- `events` 缓冲（最多 5000 条）独立于异步评估队列和合作方事件队列（512 条/合作方）；`wesp.events` 的 `matched_only` 基于原始事件的 WESP 内置规则/阻止标注，不包含合作方规则命中。
- 内置 WESP 防御规则共 **50 条**（38 个事件有覆盖、8 个遥测事件、9 条 critical/30 条 high/11 条 medium；包括用户可写目录安全组件伪装、凭据转储命令、计划任务滥用、AMSI 绕过命令、磁盘/卷破坏、BitLocker 关闭、本地账户/口令策略篡改与事件日志篡改等新增高置信规则），按事件类型索引 `RULES_BY_EVENT` 评估；WESP 原生 BLOCK 规则 **12 条**（含 Procdump LSASS、comsvcs MiniDump、reg save HKLM、certutil URL 下载等）。合作方规则可直接按标准字段匹配 WESP 事件，例如 `subject.image`、`object.registry_path`、`object.value_name`、`object.target_pid`；`rules_evaluate` 只是离线用**内置 WESP 防御规则**评估原始 WESP 事件，不会评估合作方规则，也不会写入事件队列。
- `native_rules` 仅返回目录（供合作方了解 WESP 原生 BLOCK 规则或与 `start.active_block` 配合），协议不提供增删 WESP 原生规则的接口；修改原生规则需使用 WESP 官方工具并重启监控。

**WESP 运行边界与注意事项：**
- **合作加载器自身提示**：在 Windows 10 或更早系统运行 `serve` 时，启动输出 `dreamav.partner_loader.started` 的 `wesp`/`warnings` 字段与 stderr 的 `dreamav.partner_loader.warning` 事件都会明确提示“当前系统低于 Windows 11，WESP 不可用”；合作方连接后的 `system.info`/`loader.info`/`system.capabilities`/`drivers.status` 也都会返回 `warnings` 中的 `code="wesp_requires_windows_11"` 告警（含 `message` 与改用 R0/R3 的 `hint`）。Mock 后端下加载器仍可用，但告警会注明“当前为 Mock 后端，真实 WESP 不可用”。
- **Windows 10 及更早系统（低于 Windows 11，NT build < 22000）明确不支持 WESP**：`probe`/`status` 返回 `os_supported:false, os_below_windows_11:true, requires_windows_11:true, loadable:false, reason:"wesp_requires_windows_11"` 以及 `error="当前系统低于 Windows 11，WESP 不可用…"`；`drivers.status` 的 `wesp.available=false`；`wesp.start` 返回 `ERR_BACKEND_UNAVAILABLE(reason="wesp_requires_windows_11", retryable=false)` 且不拉起 worker。Windows 11 正式/非支持预览版（build ≥ 22000 但 `preview_build_supported=false`）返回 `reason="wesp_preview_build_required"`；缺少 `espclient.dll`/`wesp.sys` 返回 `reason="wesp_runtime_missing"`；仅 Windows 11 25H2/26H2 预览版（build 26200.9818/26300.9818+）且运行时与导出完整时 `loadable=true`。离线目录/评估（`rules`/`native_rules`/`rules_evaluate`/`schema`）与 Mock 后端可在任意平台使用。
- Mock 后端（`--backend mock`）使用确定性的内存 WESP runtime：`probe/status/exports/tagging_status/rules/native_rules/rules_evaluate/schema/start/stop/events/clear_events/metrics` 全部可用，返回 `mock:true`，不会加载 `espclient.dll` 或调用 WESP API；用于合作方离线联调。真实模式下 `drivers.status` 的 `wesp.available` 为探测结果，不能用 mock 成功推断真机成功。
- `start` 需要加载器进程具备管理员权限（真实 WESP 客户端要求）；返回 `ERR_FORBIDDEN(reason="wesp_requires_admin")` 时不要重试，应提示管理员以管理员/SYSTEM 运行加载器。加载器退出时 `WespRuntime.close()` 会优雅停止 worker 并清空缓冲（见 2.1.1）。

#### 5.8.6 驱动安装/加载边界与示例

- `drivers.*` **只负责运行时调用，不负责安装、加载、卸载或重载驱动**；协议不新增 `drivers.install` 等方法。安装/启动仍由管理员执行：`python -m dreamav.partner.loader load-driver`（或 `serve --load-driver --components kernel,filter,wfp,arp,api_guard`，默认这五个组件，需要管理员、有效签名包；测试签名环境另需 `testsigning=Yes` 且 Secure Boot=Off）；ARP 由 `driver/install-arp.ps1` 调用 `netcfg` 注册 NDIS 轻量筛选器；API 内核拦截驱动由 `driver/install-api-guard.ps1 -Configuration Release -Start` 安装；`DreamAVGuard` 不在默认组件中，需按 `driver/build-wfp.ps1 -Driver DreamAVGuard` 产物和对应安装流程单独安装/加载；WESP 是 Windows 11 25H2/26H2 预览版系统平台，不需要也无法由 DreamAV 安装/加载，只需系统已启用 WESP 且加载器以管理员运行。加载器启动后，六个已加载的自研驱动（kernel/filter/wfp/arp/guard/api_guard）与 WESP（如平台可用）都可以通过 `drivers.catalog/status/invoke` 调用；未加载的驱动/平台在 `drivers.status` 中显示 `available:false`，调用返回 `ERR_BACKEND_UNAVAILABLE`（WESP 缺管理员启动时为 `ERR_FORBIDDEN`）。
- 完整调用示例：

```json
// 1) 发现动作目录
{"method":"drivers.catalog","params":{}}

// 2) 聚合查看七个驱动/平台状态（单个不可用不报错）
{"method":"drivers.status","params":{}}

// 3) 只读内核内存扫描
{"method":"drivers.invoke","params":{"driver":"kernel","action":"scan_memory",
 "params":{"process_id":4321,"deep":true,"include_mapped":true,"max_regions":1024,"max_findings":8}}}

// 4) 读取 WFP 规则表
{"method":"drivers.invoke","params":{"driver":"wfp","action":"rules","params":{}}}

// 5) 设置 Guard 策略（需要 driver.write；process_mode 非 allow 时提供受保护目录内 exe 文件名）
{"method":"drivers.invoke","params":{"driver":"guard","action":"set_policy",
 "params":{"file_mode":"audit","registry_mode":"block","process_mode":"block",
            "image":"agent.exe","sha256":"<64位hex>","signer":"<40位hex>"}}}

// 6) 释放加载器持有的 Guard 策略并关闭控制连接
{"method":"drivers.invoke","params":{"driver":"guard","action":"reset","params":{}}}

// 7) 内核动作：版本、终止（仅非保护进程）、块名单与驱动策略（写操作需 driver.write）
{"method":"drivers.invoke","params":{"driver":"kernel","action":"version","params":{}}}
{"method":"drivers.invoke","params":{"driver":"kernel","action":"terminate_process",
 "params":{"process_id":4321,"create_time":133000000000000000}}}
{"method":"drivers.invoke","params":{"driver":"kernel","action":"add_process",
 "params":{"path":"C:\\Malware\\bad.exe"}}}
{"method":"drivers.invoke","params":{"driver":"kernel","action":"clear_processes","params":{"confirm":true}}}
{"method":"drivers.invoke","params":{"driver":"kernel","action":"set_driver_hashes",
 "params":{"hashes":["<64位hex>"]}}}
{"method":"drivers.invoke","params":{"driver":"kernel","action":"set_protection_mode","params":{"mode":"enabled"}}}
{"method":"drivers.invoke","params":{"driver":"kernel","action":"set_kernel_self_protection","params":{"enabled":true}}}

// 8) 经驱动网关调用内核保护/PPL（与 protection.* 共用管理器，不绕过声明规则）
{"method":"drivers.invoke","params":{"driver":"kernel","action":"protect_process",
 "params":{"process_id":4321,"image":"C:\\Apps\\agent.exe","create_time":133000000000000000}}}
{"method":"drivers.invoke","params":{"driver":"kernel","action":"set_ppl",
 "params":{"process_id":4321,"level":"antimalware"}}}
{"method":"drivers.invoke","params":{"driver":"kernel","action":"ppl_status","params":{}}}
{"method":"drivers.invoke","params":{"driver":"kernel","action":"unprotect_process","params":{"process_id":4321}}}

// 9) Filter 访问控制状态/重应用/受控清理（清理需要无有效文件保护规则）
{"method":"drivers.invoke","params":{"driver":"filter","action":"access_status","params":{}}}
{"method":"drivers.invoke","params":{"driver":"filter","action":"access_reapply","params":{}}}
{"method":"drivers.invoke","params":{"driver":"filter","action":"access_clear","params":{}}}

// 10) WFP 合作方分区原始规则（写操作需 driver.write；ID 由 0x4E440000 起自动分配/指定）
{"method":"drivers.invoke","params":{"driver":"wfp","action":"version","params":{}}}
{"method":"drivers.invoke","params":{"driver":"wfp","action":"rules_apply",
 "params":{"rules":[{"direction":"outbound","protocol":"TCP","remote_address":"203.0.113.0/24",
                     "remote_port":443,"action":"BLOCK","name":"partner-block"}]}}}
{"method":"drivers.invoke","params":{"driver":"wfp","action":"rule_add",
 "params":{"rule":{"protocol":"UDP","remote_port":53,"action":"BLOCK"}}}}
{"method":"drivers.invoke","params":{"driver":"wfp","action":"rule_delete","params":{"rule_id":1179648000}}}
{"method":"drivers.invoke","params":{"driver":"wfp","action":"rules_clear","params":{}}}
{"method":"drivers.invoke","params":{"driver":"wfp","action":"clear_rules","params":{"confirm":true}}}

// 11) WESP 平台能力（读写动作分别需要 driver.read / driver.write）
{"method":"drivers.invoke","params":{"driver":"wesp","action":"status","params":{}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"probe","params":{}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"exports","params":{}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"tagging_status",
 "params":{"image_path":"C:\\Apps\\agent.exe"}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"rules","params":{}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"schema","params":{}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"native_rules","params":{"event_type":1000}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"rules_evaluate",
 "params":{"event":{"event":"process_create","event_type":1000,"pid":123,
                   "image":"C:\\Users\\Public\\svchost.exe",
                   "command_line":"svchost.exe -k netsvcs"}}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"start",
 "params":{"defense_rules":true,"active_block":true,"file_events":true,
           "all_events":true,"dedupe_seconds":1,"scan_strength":"all"}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"events","params":{"limit":100,"drain":true}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"events",
 "params":{"event":"process_create","category":"process","matched_only":true,"since_seq":0}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"metrics","params":{}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"stop","params":{}}}
{"method":"drivers.invoke","params":{"driver":"wesp","action":"clear_events","params":{"confirm":true}}}
```

> 说明：Mock 后端下七个入口（kernel/filter/wfp/arp/guard/wesp/api_guard）都可调用，用于合作方离线联调；真实后端下 `drivers.status`/`drivers.invoke` 的实际结果取决于目标机已安装/加载的驱动版本、单连接端口占用情况以及 WESP 预览平台是否可用，`drivers.status` 的 `available:false`/`error` 与 `drivers.invoke` 的 `ERR_BACKEND_UNAVAILABLE`/`ERR_CONFLICT`/`ERR_FORBIDDEN` 必须按真实返回处理，不得假设 mock 成功即真机成功。WFP 示例中十进制 `1179648000` 即 `0x4E440000`。WESP `events` 返回的是加载器侧原始 WESP 事件缓冲（用于诊断/取证）；要获取经过内置+合作方规则评估后的告警，仍使用 `events.poll`（命中告警 `labels` 含 `source:wesp`）。WESP 事件评估为异步队列，`wesp.events`/`events.poll` 看到的评估结果可能有毫秒级延迟；`wesp.stop` 只停止 WESP worker，不阻塞正在进行的评估。

---

## 6. 持久化与审计

- 规则文件：`<rules-dir>/<peer_id>.json`，格式：

  ```json
  {"schema":"dreamav.partner.rules.v1","peer_id":"partner.acme.av","updated":1766083200,"rules":[ ... ]}
  ```

  原子写入；`peer_id` 与文件不匹配、schema 不符或规则被篡改都会拒绝加载。
- 每个合作方最多 `max_rules`（默认 256，可配 1..4096）条；超限返回 `ERR_PAYLOAD_TOO_LARGE (4130)`；重复 ID 返回 `ERR_CONFLICT (4090)`。
- 特性层持久化目录（默认 `<rules-dir>/../features`，可用 `--feature-dir` 修改）：
  - `protection.json`（schema `dreamav.partner.protection.v1`）：自保护进程声明，含 `process_id/image/create_time/label/owner/added_at/ppl`（`ppl` 为 `""` 或 `"antimalware"`）；
  - `file_layers/<peer_id>.json`（schema `dreamav.partner.file_layer.v1`）：每个合作方自己的文件保护层，含 `enabled` 与 `items`（`path/native_path/kind/label/processes`）；
  - `network_layers/<peer_id>.json`（schema `dreamav.partner.network_layer.v1`）：每个合作方自己的网络控制层；
  - `file_applied.json` / `network_applied.json`：加载器最近一次成功应用到驱动/Filters 的签名与状态（用于判断是否需要 clear/reapply，不是策略来源）；
  - `network_control.json`：DreamAVWfp `NetworkControl` 的 WFP 状态文件。
  - 上述层文件均为原子写入；`peer_id` 与文件/schema 不匹配会拒绝读取并返回 `ERR_CONFLICT`。
- 管理员内置策略文件：`<feature-dir>/../builtin_policy.json`（或 `--builtin-policy`），schema `dreamav.partner.builtin.v1`，只能由管理员修改。
- 审计文件默认 `%ProgramData%\DreamAV\peers\logs\loader-audit.jsonl`（或 `--audit-log`），记录：`ts, peer_id, method, outcome, rule_ids/action/enforcement` 等；不记录密钥、proof、MAC、原始进程内存。规则写入、删除、启停、`rules.builtins`、自保护/文件/网络策略变更、`drivers.invoke` 调用、`event.matched`、错误均写入审计（`drivers.status` 等轮询类只读查询不写审计）。
- 加载器不暴露删除/清空审计的协议方法。

---

## 7. 安全边界与已知限制

1. **管理员边界**：加载器必须以管理员/SYSTEM 运行；合作方连接进程也需通过默认管道 ACL（SYSTEM/Administrators）。非管理员进程即使持有密钥也无法连接。
2. **合作方隔离**：规则文件按 `peer_id` 隔离；`rules.get/update/delete/set_enabled` 只能操作自己的规则。一个合作方的规则命中不会写入另一个合作方的事件队列。
3. **权限不可绕过**：`rules.write` 与 `response.request` 均在每次请求时校验；配置撤销后立即生效（已启用规则降级为告警）。
4. **规则安全**：只接受 `dreamav.rule.v1` 声明式谓词；节点数 ≤256、深度 ≤16、规则 ≤64 KiB、正则长度 ≤512 且禁止回溯引用/环视/命名分组；`rules.validate`/`simulate` 无副作用。
5. **驱动/过滤器边界**：加载器调用 `R0Client` 的全部运行时原语（查询/扫描/事件排空/内核终止/名单管理/模式与驱动策略/`protect_process`/`remove_protected_process`（0.13.17+，IOCTL `0x822`）/`set_process_ppl`/`get_process_ppl`（0.13.18+，IOCTL `0x823`/`0x824`））；通过 `drivers.invoke` 暴露时仍保留强约束：不关闭自保护（`set_kernel_self_protection(false)` 永远拒绝）、禁用保护模式受保护声明/自保护限制、清空受管块名单返回 `ERR_CONFLICT`、WFP 只允许合作方保留段且 `clear_rules` 不能删除外部规则、Filter broker 不开放、Protect 清理仅在无有效文件规则时允许。内核块名单是附加的，删除合作方规则不会移除已写入驱动的条目。
6. **自保护（加载器自身）**：默认 `--self-protect` 开启：启动先 `enable_self_protection` 激活内核自保护锚点，再登记 `owner="loader"` 保护声明（可选 `--self-protect-ppl` 申请 `antimalware` PPL-like）；任一步失败或未取得 `loader_protection` → fail-closed 退出码 1，不创建管道。正常退出按 2.1.1 顺序撤销 loader 声明、关闭锚点并释放端口；合作方不能撤销内置/loader 声明，也不能通过协议关闭自保护模式。若启动时已有其他进程锚点，只有幂等成功才可继续，否则同样 fail-closed。
7. **特性层冲突约束**：文件保护内置层路径不可被合作方重定义；网络控制只允许一种非 `normal` 模式（不同则 `ERR_CONFLICT` 且不改变现网策略）；allow/block 冲突一律 block 优先并报告。所有“已应用”均以适配器实际返回为准，失败时层仍持久化但 `applied=false`，需 `reapply`，不会虚报生效。
8. **未覆盖/如实说明**：事件规则的内核同步仍只支持简单单叶进程/注册表原语；其他规则在用户态评估（`file_*`/网络/句柄事件不会经 `rules.create` 自动变成内核拦截，需改用 `file_protect.*`/`network.*` 策略层或由合作方观察事件后调用 `response.request`）；`response.request` 目前只实现 `terminate_process`，`quarantine_file`、`block_sha256` 等动作尚未实现，会返回 `ERR_INVALID_PARAMS`。真实文件/网络适配器和驱动 `0x822` 的端到端行为需要管理员在目标 Windows 10 环境加载已签名驱动后验证（当前单元测试使用 Mock 适配器/后端）。
9. **PPL-like 的诚实边界**：`protection.set_ppl` 只是实验性 EPROCESS 近似（`0x31/7/7`，仅 `antimalware`），**不能**冒充或获得 Microsoft 官方 PPL/ELAM 授权；仅接受当前未受保护的非系统关键进程，最多跟踪 16 个 PID，绝不覆盖其他安全产品已设置的保护。它依赖 `PsGetProcessProtection`/`PsGetProcessSignatureLevel` 导出函数的运行期偏移解析与活体字节校验，解析失败时整体不支持（fail-closed）；可能影响目标进程后续加载未签名 DLL，也可能随 Windows 版本/补丁失效或触发系统完整性检查，必须在实际目标系统上验证后再用于生产。错误权限/清除失败时加载器保留声明并报错，不会伪报已恢复。
10. **全驱动调用边界**：`drivers.*` 开放全部运行时动作，但加载器仍是所有设备/单连接端口和 WESP 监控 worker 的唯一持有者。强制边界：`set_kernel_self_protection(false)` 永远 `ERR_FORBIDDEN`；`set_protection_mode("disabled")` 在存在保护声明/自保护时 `ERR_CONFLICT`；`clear_processes`/`clear_keys` 在仍有 loader 规则同步块时 `ERR_CONFLICT`；`terminate_process`/`terminate_thread` 拒绝系统/loader/已声明保护进程；`protect_process/set_ppl` 等必须经保护管理器（引用计数、持久化、不可撤销内置/loader 声明）；WFP 原始写限定合作方保留编号段并 CAS 重试，`clear_rules` 遇到任何外部规则返回 `ERR_CONFLICT`；WFP 1.5.0+ 应急锁定 `lockdown_enable/lockdown_release` 仅 `driver.write` 可调用，`lockdown_release` 必须 `confirm=true`，旧驱动返回 `ERR_BACKEND_UNAVAILABLE(reason=unsupported_driver)`；WFP 1.6.0+ 出口速度守卫 `egress_guard_enable/egress_guard_clear` 仅 `driver.write` 可调用，`egress_guard_clear` 必须 `confirm=true`，旧驱动同样返回 `ERR_BACKEND_UNAVAILABLE(reason=unsupported_driver)`；WFP 1.7.0+ 入站扫描守卫 `sweep_guard_enable/sweep_guard_clear` 仅 `driver.write` 可调用，`sweep_guard_clear` 必须 `confirm=true`，旧驱动返回 `ERR_BACKEND_UNAVAILABLE(reason=unsupported_driver)`；WFP 1.8.0+ 出站端口扫描守卫 `port_scan_guard_enable/port_scan_guard_clear` 仅 `driver.write` 可调用，`port_scan_guard_clear` 必须 `confirm=true`，旧驱动返回 `ERR_BACKEND_UNAVAILABLE(reason=unsupported_driver)`；Kernel 0.14.0+ `clear_handle_events` 必须 `confirm=true`，`drain_handle_events` 需 `events.read`，0.15.0+ 线程防护 2.0 额外覆盖跨进程线程句柄控制写权限；Filter 写必须走 `file_protect.*` 或受控 `access_reapply/access_clear`，broker 不开放；Guard 策略绑定加载器连接并在加载器断开时自动恢复 allow；WESP 由加载器单实例托管（多合作方共享 worker/事件缓冲，选项相同返回 `already_running:true`、选项不同会先停后启并返回 `restarted:true`，`clear_events` 仅清加载器侧缓冲且需 `confirm=true`，事件经 4096 有界队列异步评估、不阻塞 reader/停止操作，不提供安装/加载/卸载或修改原生规则接口，缺管理员 `ERR_FORBIDDEN(wesp_requires_admin)`，平台不可用/重启停止失败 `ERR_BACKEND_UNAVAILABLE(wesp_unavailable/wesp_stop_incomplete)`）。`drivers.invoke` 权限先于参数校验；`scan_memory`/`terminate_*`/`get_process_ppl` 的动作级拒绝/不支持用 `result.ok=false` 表达，不抛协议错误；`drain_events`/`drain_image_events`/`drain_thread_events`/`drain_handle_events` 会消费队列并需要 `events.read`。安装/加载/卸载驱动不在协议范围内，需管理员 CLI/独立安装流程（`DreamAVGuard` 需单独安装；WESP 随 Windows 11 预览版提供）。
11. **性能与争分夺秒**：后台轮询默认 0.05s 且启动立即抓取；单次轮询满 256 条事件时连续追批（最多 8 批）后再等待，减少突发恶意事件排队；规则存储按文件 mtime/size 缓存不变元组（`enabled_rules` 零拷贝、写入失效）、正则表达式 `lru_cache` 编译缓存、内置规则启动一次性校验缓存 + 按事件名索引（`builtin_rules_by_event`，33 条内置规则在热路径只评估声明了当前事件名的子集）、`rules.evaluate/simulate` 同样按事件名索引候选规则、审计日志单次 `os.open/write` 追加；`drivers.status` 并行查询七驱动/平台；`R0Backend.status/info` 复用单次自保护状态 IOCTL；WESP 规则目录/原生规则目录/`schema` `lru_cache` 缓存、事件缓冲 `deque(maxlen=5000)` O(1) 追加、WESP 事件按事件类型索引评估（50 条规则只跑匹配当前事件名的子集）、事件评估走有界异步队列不阻塞 WESP reader、`start/stop` 使用独立生命周期锁避免持事件锁等待回调。所有优化不改变规则语义与安全约束。
12. **WESP 平台边界**：`wesp` 资源来自微软 Windows 11 25H2/26H2 预览版（`espclient.dll` + `wesp.sys`），**不是 DreamAV 自研驱动，也不提供内核级保障**。Windows 10 及更早系统（NT build < 22000）上 `probe`/`status` 必须显示 `os_below_windows_11=true, os_supported=false, reason="wesp_requires_windows_11"` 和“当前系统低于 Windows 11，WESP 不可用”，`wesp.start` 返回不可重试的 `ERR_BACKEND_UNAVAILABLE(reason="wesp_requires_windows_11")` 且不得拉起 worker；合作方应提示改用 R0/R3 而不是重试。正式版 Windows 11 返回 `wesp_preview_build_required`；任意平台仍可使用离线目录/评估（`rules`/`native_rules`/`rules_evaluate`/`schema`）和 Mock。真实监控需要预览版系统、管理员加载器并满足 WESP 的 OOBE/调试标记/导出要求。`tagging_status` 和 `probe` 仅反映本机探测结果，不代表 WESP 已授权或监控已启动；合作方必须按 `drivers.status.wesp.available`、`wesp.status.loadable/running/state` 和错误码分支处理。WESP 事件到合作方规则的字段映射是 DreamAV 的归一化约定（见 5.8.5），不保证覆盖 WESP 全部原始字段，需要完整原始数据时使用 `wesp.events` 缓冲；`wesp.events` 的 `matched` 仅表示原始事件带 WESP 内置规则/阻止标记，不表示合作方规则命中。

---

## 8. 合作方 AI 接入提示词模板

```text
你在为 DreamAV 合作加载器编写合作方接入代码。
硬性要求：
1. 不要直接打开 \\.\DreamAVKernel，也不要调用驱动 IOCTL；只连接 DreamAV Partner Loader 管道（默认 \\.\pipe\DreamAV.Internal.v1）。
2. 使用 docs/DREAMAV_INTERNAL_PROTOCOL.md 的 v1.1 帧格式/握手/Session（推荐直接复用 dreamav/ipc/protocol.py）；校验 session.ready.server_proof，任何 MAC/序列/解析错误断开重连。
3. 规则格式必须是 dreamav.rule.v1，只使用文档列出的字段和操作符；主动拦截规则必须显式设置 enforcement=block/terminate，且确认 peers.json 已授予 rules.write 和 response.request。禁止使用 builtin. 前缀的规则 ID；内置规则通过 rules.builtins 只读查看。
4. 规则方法：rules.validate -> rules.simulate（至少 3 条良性事件 + 1 条命中事件，默认同时评估内置规则）-> rules.create/update/delete/set_enabled；只操作自己的规则，内置规则始终与合作方规则同时生效。
5. 事件读取使用 events.poll（保存 next_seq，传 since_seq），处理 backend_poll.ok=false 与 guard_poll.<key>.ok=false 的情况；events.ack 只推进游标。注意：加载器默认有后台轮询（同时排空内核通用事件与 BootGuard/ARP/DreamAVApiGuard 事件环；api_guard 不可用时 `guard_poll.api_guard.available=false` 且 `ok=true`），events.poll 仍可用于消费队列，不要假设只有自己调用时才产生告警；读到的 BootGuard/ARP/API Guard 告警对象详见 docs/DREAMAV_PARTNER_ZERO_BUILTIN_AND_BOOT_ARP.md 与 docs/DREAMAV_INTERNAL_PROTOCOL.md 第 13 节。
6. 自保护使用 protection.protect_process（提供准确的 image/create_time 绑定），撤销用 protection.unprotect_process；不要声明 PID 4 或加载器 PID，不要尝试移除内置/加载器声明。
7. 高级文件保护通过 file_protect.add_path/grant/revoke/remove_path/set_enabled/reapply 管理自己的层；受保护路径默认全部拒绝，授权权限仅 read/write/delete/rename；不要尝试保护系统关键根，也不要尝试覆盖内置层路径（会 ERR_CONFLICT）。
8. 网络控制通过 network.preview 预演后再 network.set_policy/set_enabled/clear/reapply；遵守“非 normal 模式唯一”规则，遇到 ERR_CONFLICT 不要重试覆盖，应先 clear/set_enabled 消除冲突；block 列表优先于 allow。
9. PPL-like 保护（可选）需额外授予 ppl.read/ppl.write，并在确认驱动版本 >= 0.13.18 后调用 protection.set_ppl（level 只能 "antimalware"，建议同时提供 image/create_time）；撤销用 protection.clear_ppl，普通自保护声明需另用 protection.unprotect_process。必须向最终用户说明这不是 Microsoft 官方 PPL/ELAM、可能影响目标 DLL 加载且需目标机验证；不要尝试声明 PID 4/系统关键进程，不要伪造驱动返回或把 supported=false 当作成功。
10. 不要实现关闭自保护、清空驱动块名单、修改其他合作方/内置规则或内置策略文件、远程网络监听或下发代码。
11. 所有日志不得打印密钥、proof、MAC；退出时 session.bye。
12. 需要调用驱动/平台能力时，先以 drivers.catalog（catalog_version=8，driver_order=[kernel,filter,wfp,arp,guard,wesp,api_guard]）动态读取全部动作/权限/参数并用 drivers.status 检查可用性，再调用 drivers.invoke；不要直接打开 \\.\DreamAVKernel、Filter/Guard 端口、WFP 设备或 WESP 句柄。kernel 全部动作可用：只读状态/版本/扫描/审计（含 handle_audit_status/thread_guard_status）、事件排空（drain_events/drain_image_events/drain_thread_events/drain_handle_events 需 events.read 且消费队列）、clear_events/clear_handle_events/set_thread_guard/terminate_process/terminate_thread、add_process/clear_processes/add_key/clear_keys/add_allow_process/clear_allow_processes/set_mode/set_protection_mode/set_kernel_self_protection/set_self_protection/set_driver_policy/set_driver_hashes/clear_driver_hashes、protect_process/unprotect_process/set_ppl/clear_ppl/ppl_status（后五项与 protection.* 共用管理器，权限分别 protection.write/ppl.write/ppl.read）；所有销毁性动作需显式 confirm=true；不要尝试 set_kernel_self_protection(false) 或对受管块名单/保护进程/自保护做绕过；动作级结果要检查 result.ok/result.denied/ntstatus；filter 用 status/access_status/access_reapply/access_clear（清理仅在无有效文件保护规则时成功），文件保护规则写继续走 file_protect.*；wfp 除 status/version/stats/rules 外可用 rule_add/rule_delete/rules_apply/rules_clear 管理 0x4E440000..0x4E440FFF 合作方分区，clear_rules 需 confirm=true 且在存在外部/network-control 规则时返回 ERR_CONFLICT，不要尝试删除其他所有者规则，网络控制语义仍走 network.*；DreamAVWfp 1.5.0+ 还提供 lockdown_status（driver.read）与 lockdown_enable/lockdown_release（driver.write，release 需 confirm=true，参数 ttl_seconds/allow_process_ids/name，旧驱动返回 ERR_BACKEND_UNAVAILABLE(reason=unsupported_driver)），应急锁定阻断除回环与白名单 PID 外全部流量并追断既有未放行 TCP 流；DreamAVWfp 1.6.0+ 还提供 egress_guard_status（driver.read）与 egress_guard_enable/egress_guard_clear（driver.write，clear 需 confirm=true，参数 mode/window_seconds/connection_threshold/target_threshold/cooldown_seconds/allow_process_ids/evict/name，旧驱动返回 ERR_BACKEND_UNAVAILABLE(reason=unsupported_driver)），按 PID 固定 64 桶统计窗口出口连接数与目标分散度，monitor 仅告警、brake 可阻断触发 PID 或追断既有出站 TCP 流；DreamAVWfp 1.7.0+ 还提供 sweep_guard_status（driver.read）与 sweep_guard_enable/sweep_guard_clear（driver.write，clear 需 confirm=true，参数 mode/window_seconds/connection_threshold/port_threshold/cooldown_seconds/allow_sources/evict/name，allow_sources 为最多 8 个单个 IPv4/IPv6 地址且 IPv4-mapped 归一为 IPv4，旧驱动返回 ERR_BACKEND_UNAVAILABLE(reason=unsupported_driver)），按规范化来源 IP 固定 64 桶统计窗口入站连接尝试数与不同本地端口数（每桶 16 端口），跳过回环/未指定/组播/广播/允许来源，monitor 仅告警、brake 可阻断触发来源或追断既有入站 TCP 流，活跃刹车桶不被挤出、满表新来源 fail-open；DreamAVWfp 1.8.0+ 还提供 port_scan_guard_status（driver.read）与 port_scan_guard_enable/port_scan_guard_clear（driver.write，clear 需 confirm=true，参数 mode/window_seconds/host_threshold/port_threshold/cooldown_seconds/allow_process_ids/evict/name，allow_process_ids 为最多 16 个 PID，旧驱动返回 ERR_BACKEND_UNAVAILABLE(reason=unsupported_driver)），按 PID 固定 64 桶统计窗口去重远端主机数与端口数（每桶 16 主机/32 端口），跳过 PID 0..4/回环/未指定/组播/广播/允许 PID，进程退出自动清理，monitor 仅告警、brake 可阻断触发 PID 或追断其既有非回环出站 TCP 流，活跃刹车桶不被挤出、满表新 PID fail-open；api_guard 用 status/version/get_rules/rules（driver.read；get_rules/rules 需管理员读写句柄）、set_mode/set_rules/clear_rules/set_anchor（driver.write，clear_rules 需 confirm=true）、events（events.read）与 clear_events（driver.write，confirm=true），共享规则池 512 条（DreamAV 主程序常驻 319 条原创内置规则，合作租户单租户上限 480 且至少保留 32 槽、系统常驻时最多 193 槽）、驱动本身零内置规则、type=process_access|registry|process_create、action=monitor|block，建议上传规则后 set_anchor(process_id="loader") 锁定修改权与事件读取/清空权再 set_mode("block")，退出前恢复 monitor 并清空规则/事件；其事件由后台轮询/events.poll 自动归一化为 api_guard_event 进入规则引擎（可用 kernel_api_guard 模板，未加载时 guard_poll.api_guard.available=false 不影响 poll）；guard 用 set_policy/reset 需要 driver.write，ERR_CONFLICT(driver_busy) 不抢占，加载器退出自动恢复 allow；wesp 用 status/probe/exports/tagging_status/rules/native_rules/rules_evaluate/schema/events/metrics（driver.read）与 start/stop/clear_events（driver.write，clear_events 需 confirm=true），start 参数 duration/defense_rules/active_block/file_events/all_events/dedupe_seconds/scan_strength，选项相同时返回 already_running=true、不同时先停后启返回 restarted=true；用 wesp.schema 发现 46 个事件类型/能力位/限额，wesp.events 支持 limit/drain/since_seq/event/category/matched_only（drain 只消费匹配项，matched 仅代表 WESP 内置规则/阻止标注）；WESP 事件经 4096 有界异步队列评估，评估异常计入 ingest_errors 不终止 worker；WESP 仅 Windows 11 25H2/26H2 预览版真实可用（低于 Windows 11 返回不可重试的 `wesp_requires_windows_11` 且不会拉起 worker，应提示改用 R0/R3），缺管理员 ERR_FORBIDDEN(wesp_requires_admin)、缺少运行时/不支持预览版 ERR_BACKEND_UNAVAILABLE(wesp_runtime_missing/wesp_preview_build_required)、其它平台不可用 ERR_BACKEND_UNAVAILABLE(wesp_unavailable)、重启停旧失败 wesp_stop_incomplete，不要重试不可重试错误；WESP 事件经归一化进入内置+合作方规则引擎（告警 labels 含 source:wesp，可按 subject.image/object.path/object.registry_path/value_name/target_pid 匹配），原始事件用 wesp.events 读取；drivers.* 不提供安装/加载驱动（WESP 随预览版系统提供），启动/退出顺序见 2.1.1。
输出：单一 Python 文件客户端（可依赖标准库 + 项目内 dreamav.partner.client/dreamav.ipc.protocol）+ 自测说明（Mock 后端即可跑通规则/事件/自保护/文件/网络/PPL-like/全驱动含 WESP 与内核 api_guard 方法）。
```

### 8.1 接入检查表

- [ ] 加载器以管理员运行，`peers.json` 中已登记 `peer_id`、密钥、`enabled=true` 与所需权限。
- [ ] 合作方使用 `PartnerClient`（或严格按内部协议实现的客户端）连接管道；v1.1 校验 `server_proof`。
- [ ] 所有规则先 `rules.validate`，再对良性/命中事件 `rules.simulate`，再 `rules.create`。
- [ ] 主动规则同时具备 `rules.write` + `response.request`；理解内核块名单是加法、不会随删除回滚。
- [ ] 已调用 `rules.builtins` 确认内置规则，并知道 `builtin.` 命名空间不可写；理解内置+自定义同时评估、多合作方共享一次处置。
- [ ] 若使用自保护：已授予 `protection.read/write`，验证 `protection.protect_process` 返回后任务管理器无法结束目标进程，并用 `protection.status/list` 确认共享/归属正确。
- [ ] 若使用 PPL-like：已授予 `ppl.read/ppl.write` 且驱动版本 ≥ 0.13.18；先 `protection.ppl_status` 确认 `supported=true`，再 `set_ppl`（`level="antimalware"`）并核对 `ppl.backend.applied=true`、`protection_hex="0x31"`；理解它不是微软官方 PPL/ELAM，目标进程可能无法再加载未签名 DLL；验证 `clear_ppl` 后普通声明仍在、`unprotect_process` 后 PPL 与普通保护按共享规则清理；不要把 `ERR_FORBIDDEN/ERR_CONFLICT` 当作可重试错误。
- [ ] 若使用文件保护：已授予 `file_protect.read/write`，先 `file_protect.status` 查看内置层，再 `add_path`/`grant`；确认 `apply.ok=true`，失败时检查 `apply_error`/`conflict` 并调用 `file_protect.reapply`。
- [ ] 若使用网络控制：已授予 `network.read/write`，先 `network.preview`；设置冲突模式时正确处理 `ERR_CONFLICT`；理解 `block` 优先并检查 `effective.conflicts`。
- [ ] 若使用全驱动调用：已授予 `driver.read`（以及需要时的 `driver.write`、`events.read`、`protection.write`、`ppl.read/ppl.write`、`file_protect.write`）；先 `drivers.catalog` 动态读取动作并 `drivers.status` 检查七个驱动/平台可用性；调用 `drivers.invoke` 时正确处理 `ERR_INVALID_PARAMS/ERR_FORBIDDEN/ERR_BACKEND_UNAVAILABLE/ERR_CONFLICT` 各 `details.reason`；所有销毁性动作传 `confirm=true`；`scan_memory`/`terminate_*`/`get_process_ppl` 检查 `result.ok` 与 `result.denied/error/ntstatus`；`drain_*` 确认可消费队列且需要 `events.read`；kernel 保护/PPL 动作遵守与 `protection.*` 相同的声明/引用计数/不可撤销约束；`clear_processes/clear_keys` 与 `set_protection_mode("disabled")` 遇 `ERR_CONFLICT` 不重试绕过；WFP `rules_apply/rule_add/rule_delete/rules_clear` 仅操作合作方保留段，`clear_rules` 遇 `external_wfp_rules_active` 应改用 `rules_clear`/`network.*`；Filter 写走 `file_protect.*` 或 `access_reapply/access_clear`（`file_protect_rules_active` 时不能清理）；guard `set_policy` 遵守镜像/摘要参数约束并在结束时 `reset`（或理解加载器退出自动恢复 allow）；wesp 先 `probe`/`status` 确认 `loadable`/`available` 与 `os_below_windows_11`/`reason`（低于 Windows 11 时 `reason="wesp_requires_windows_11"`、`start` 返回不可重试错误且不拉起 worker，应提示改选 R0/R3），可用 `schema` 发现事件/能力/限额，`start` 按 `driver.write` 权限并处理 `ERR_FORBIDDEN(wesp_requires_admin)`/`ERR_BACKEND_UNAVAILABLE(wesp_requires_windows_11/wesp_runtime_missing/wesp_preview_build_required, retryable=false)`/`ERR_BACKEND_UNAVAILABLE(wesp_unavailable, retryable=true)`/`wesp_stop_incomplete`，`events` 读取原始事件（`drain=true` 仅消费匹配项，`matched_only` 只过滤 WESP 内置命中/阻止标注）、`clear_events` 传 `confirm=true`、`rules_evaluate` 事件 ≤64 KiB，理解 WESP 事件经异步队列进入规则引擎、告警走 `events.poll`（`labels` 含 `source:wesp`），评估异常看 `metrics.ingest_errors`；知道 `drivers.*` 不负责驱动安装/加载、`DreamAVGuard` 需单独安装、WESP 需 Windows 11 预览版；验证加载器默认自保护启动失败 fail-closed 与退出清理（含 WESP 停止）。
- [ ] 已处理 `events.poll` 的 `backend_poll.ok=false`、`guard_poll.<key>.ok=false`、`ERR_BACKEND_UNAVAILABLE`、`ERR_FORBIDDEN`、`ERR_RULE_INVALID`、`ERR_NOT_FOUND`、`ERR_CONFLICT`、`ERR_PAYLOAD_TOO_LARGE`。
- [ ] 日志无密钥/proof/MAC；退出发送 `session.bye` 并关闭连接。

---

## 9. 参考文件与测试

| 文件 | 内容 |
| --- | --- |
| `dreamav/partner/config.py` | `peers.json` 加载、权限校验、认证锁定 |
| `dreamav/partner/builtins.py` | 不可变内置事件规则（`builtin.*`） |
| `dreamav/partner/engine.py` | `dreamav.rule.v1` 扩展校验、条件求值、内核原语提取 |
| `dreamav/partner/rules.py` | 每合作方独立规则持久化存储（mtime/size 缓存、`enabled_rules` 零拷贝） |
| `dreamav/partner/protect.py` | 自保护进程声明管理器（持久化、归属隔离、共享引用、PPL-like 声明与应用/清除、重启恢复） |
| `dreamav/partner/features.py` | 文件保护/网络控制分层策略管理器、内置策略加载与 Mock/真实适配器 |
| `dreamav/partner/drivers.py` | 全驱动全功能网关（`catalog_version=8`、`drivers.catalog/status/invoke`、Kernel/Filter/WFP/ARP/Guard/WESP/ApiGuard 全部动作、WFP 合作方保留段与 CAS、冲突保护、并行状态查询） |
| `dreamav/partner/wesp_runtime.py` | 加载器托管的 WESP 运行时（探测/导出/调试标记、50 条防御规则目录与离线评估、12 条原生 BLOCK 规则目录、`schema` 能力发现、Mock/真实监控启停与选项变更重启、带过滤/匹配标记的事件缓冲、有界异步评估队列与归一化入规则引擎、指标与优雅关闭） |
| `dreamav/wesp/` | WESP 平台绑定与主动防御实现（`api.py/probe.py/defense.py/monitor.py/worker.py/tagging.py/constants.py`；按事件类型索引评估、50 条防御规则与 12 条原生 BLOCK 规则） |
| `dreamav/partner/backend.py` | `R0Backend`（真实驱动，含全部 Kernel 动作、单次自保护 IOCTL 查询）与 `MockBackend` |
| `dreamav/partner/service.py` | 加载器请求处理、事件队列、拦截、特性生命周期、驱动网关桥接、自保护启动/退出清理、审计、预过滤规则缓存与后台追批轮询 |
| `dreamav/partner/server.py` | 握手与会话服务循环 |
| `dreamav/partner/client.py` | 合作方参考客户端 `PartnerClient` |
| `dreamav/partner/pipe_server.py` | Windows 命名管道 ACL/监听（跟踪并关闭活跃流、join） |
| `dreamav/partner/loader.py` | `python -m dreamav.partner.loader` CLI（默认自保护、控制台信号免疫、`shutdown` 子命令、fail-closed、退出顺序） |
| `dreamav/r0/client.py` | R0 IOCTL 封装（含 `remove_protected_process` / `0x822`、`set_process_ppl`/`get_process_ppl` / `0x823`/`0x824`） |
| `driver/DreamAVKernel/` | DreamAVKernel 驱动（`Protocol.h` 0.13.18 / `0x00000D12`，含 `0x822`、`0x823`、`0x824`；PPL-like 实现在 `Ppl.c`） |
| `tests/test_partner_loader.py` | 规则/服务/握手/隔离/真实管道测试 |
| `tests/test_partner_features.py` | 内置规则、自保护声明、PPL-like 声明/共享/错误映射、文件保护/网络控制分层与冲突测试 |
| `tests/test_partner_drivers.py` | 全驱动目录/聚合状态/七驱动调用（含 WESP 全动作面、api_guard 规则/事件/锚点/权限、事件归一化入合作方规则、参数校验）/WFP 规则解码/真实网关可构造测试 |
| `tests/test_partner_active_defense.py` | 33 条内置主动防御规则逐条命中、良性近似事件不误报、`subject.parent_image`/`object.thread_id` 字段与 R0/WESP 归一化、规则目录校验与事件索引缓存测试 |

验证命令：

```powershell
.venv\Scripts\python.exe -m pytest tests\test_ipc_protocol.py tests\test_partner_loader.py tests\test_partner_features.py tests\test_r0_client.py tests\test_partner_drivers.py -q
```

---

## 10. API 级主动防御网关（2026-12-26 更新）

- 加载器新增 `api_guard.status`（`protection.read`）、`api_guard.set_policy`（`protection.write`）、`api_guard.evaluate`（`events.publish`）三个方法；**加载器不内置任何 API 规则**，判定规则全部由合作方以 `dreamav.rule.v1` 编写（`events=["api_call"]`，可用 `rules.templates` 的 `api_call_guard` 模板生成）。
- `api_guard.evaluate` 接收 ETW-TI 原始事件、`threat_intel` 命中字典或通用 API 钩子上报（`{"api","pid","target_pid","image","target_image","desired_access","protection","size","address","synchronous",...}`）；`synchronous=true` 表示调用前钩子，`decision.block=true` 时钩子必须在调用原 API 前拒绝；异步事件只告警/按规则终止调用方，不能回滚调用。
- `mode` 默认 `monitor`，切到 `protect` 必须 `confirm=true`；只有 `protect` 下且规则所属合作方具备 `response.request` 时才执行 `block/terminate`。`terminate` 终止调用方 PID（非目标进程），拒绝 PID≤4、加载器自身/锚点 PID 与任何已声明受保护进程。若同步事件同时命中 `block` 与其他合作方的 `terminate`，终止被拒时 `decision.block` 仍为 `true`（`action_result.block=true`、`block_enforced_by="api_guard_caller"`），调用方钩子必须拦截本次调用。
- 事件扩展字段 `command_line/hook_id/thread_id/module/registry_path/registry_target/value_name/value_data/service_name/service_binary/service_action/service_control/file_path/file_target/ioctl_code/information_class/information_value/url/network_host/network_port/user_name/creation_flags/parent_pid/pipe_name/driver_path/driver_service/privilege_mask/privilege_count/disable_all/token_information_class` 已纳入归一化与规则字段；`api_call_guard` 模板 `operations` 支持 `token_use/process_create/section/registry_set/registry_delete/service/pipe_open/pipe_create/process_terminate/driver_load/file_delete/file_move/device_open/device_control/network_download/network_connect/module_load/defense_evasion/driver_unload/dpapi_decrypt`，并新增可选 `targets`（`object.target_image` 路径通配）、`pipes`（命名管道通配列表，按 `object.pipe_name` 匹配，不含反斜杠时自动补全 `\\.\pipe\`）与 `drivers`（驱动路径通配列表，按 `object.driver_path` 匹配，不含反斜杠时自动补全 `*\<pattern>`）以限定保护/阻断的目标进程、管道与驱动。非跨进程的 `hook/process_create/registry_set/registry_delete/service/token_use/pipe_open/pipe_create/driver_load/driver_unload/file_delete/file_move/device_open/device_control/network_download/network_connect/module_load/defense_evasion/dpapi_decrypt/section` 事件也会进入评估（模板需设置 `remote_only=false`；设置 `pipes` 或 `drivers` 时默认自动为 `false`）。
- **原生客户对接入**：合作方业务进程可加载 `DreamAVApiHook.dll`（`native/api_hook/`，配置示例 `DreamAVApiHook.ini.example`，v1.6.0），DLL 自动完成 v1.1 HMAC 握手并同步调用 `api_guard.evaluate`，对最多 111 个原生 API（102 个常驻核心 + `MiniDumpWriteDump` 条件钩子 + 8 个可选模块钩子；基线 40 个 Win32（含 `MiniDumpWriteDump`）+ 23 个 ntdll `Nt*`，v1.6.0 新增进程/线程执行、内存/规避、服务控制、注册表变更、文件/磁盘、驱动卸载、网络下载/连接、模块侧加载与 DPAPI 解密共 48 个调用点）实现调用前阻断，直接调用 `ntdll!Nt*` 绕过 Win32 也会命中同名规则；令牌来源链会校验 `TokenId` 并将真实来源进程写入 `target_pid/target_image`，`AdjustTokenPrivileges`/`SetTokenInformation`/`NtAdjustPrivilegesToken`/`NtSetInformationToken` 事件还会携带 `privilege_mask`/`privilege_count`/`disable_all`/`token_information_class`，命名管道事件携带规范化 `pipe_name`，驱动加载/卸载事件携带 `driver_service`/`driver_path`，文件/磁盘/服务/注册表/网络/规避事件携带 `file_path/file_target/registry_target/ioctl_code/information_class/information_value/url/network_host/network_port/service_action/service_control/user_name`。加载器侧只需登记该合作方 `peer_id`、密钥与自有 `api_call` 规则（如 `api_call_guard` 模板的 `apis=["NtWriteVirtualMemory"]`、`operations=["write"]`、`targets=["*cmd.exe"]`，或 `pipes=["msagent_*"]`/`pipes=["lsarpc"]`、`drivers=["evil.sys"]`、`operations=["file_delete","device_control","network_download"]`、`apis=["DeleteFileW","DeviceIoControl","URLDownloadToFileW"]`），并在 `api_guard.set_policy` 中显式开启 `protect`；DLL 在加载器不可用或请求失败时按 `fail_mode=open|closed` 选择放行/拒绝（默认 `open`），失败后按 `reconnect_interval_ms` 节流避免重复超时。排障开关 `DREAMAV_API_HOOK_DEBUG=1`。
- 规则字段与模板参数详见 `docs/API_ACTIVE_DEFENSE_20261225.md` 第 5 节；协议级摘要与原生接入示例见 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 第 11、12 节。测试：`tests/test_api_guard.py`、`tests/test_native_api_hook.py`。

---

## 11. 内核态 API 拦截驱动网关（`drivers.invoke(driver="api_guard")`，2026-12-26，驱动 1.3.0 多租户）

> **1.8.1 多租户与 512 规则池（当前）**：合作加载器只使用合作租户 owner 1，DreamAV 主程序直接使用系统租户 owner 0（主程序 319 条原创内置系统规则：233 block / 86 monitor 由主程序进程上传，加载器仍零内置规则）。每租户独立规则/模式/锚点/64 条事件环，共享 **512** 条规则总池、单租户上限 **480** 条且至少为另一租户保留 **32** 槽（主程序常驻 319 条后，合作租户最多 193 槽；具体以 `api_guard` 状态为准）；旧单租户或 256 槽驱动返回 `ERR_CONFLICT(driver_version_conflict)`，池满返回 `ERR_CONFLICT(rule_capacity_exhausted)` 不驱逐；`events` limit 1..64 并返回 `owner_id/owner`。1.8.1 保持 wire layout 不变并将租户规则压缩改为 overlap-safe `RtlMoveMemory`；`SET_RULES`/`GET_RULES` wire 尺寸 675848 字节（8+512×1320），客户端按实际规则数发送 `8+N×1320` 前缀。详见 `docs/DREAMAV_APIGUARD_1.2_MULTI_TENANT.md` 与 `docs/KERNEL_RULES_APIGUARD_224.md` 第 22 节。下文 1.1.0 的历史参数/数量（如 limit 1..128、单数 128 环、最多 32 条）按此更新理解。

- 与第 10 节**用户态** `api_guard.status/set_policy/evaluate` 不同，本节是通过 `drivers.invoke` 调用内核驱动 `DreamAVApiGuard.sys`（设备 `\\.\DreamAVApiGuard`，ABI 1 / 1.1.0）：使用公开 `ObRegisterCallbacks`（进程/线程句柄创建与复制）、`CmRegisterCallbackEx`（注册表写/删/建/重命名/安全/恢复）和 `PsSetCreateProcessNotifyRoutineEx`（进程创建）回调；不改 SSDT/KiServiceTable/ntoskrnl，无内置规则。
- 动作与权限：`status/version/get_rules/rules`（`driver.read`；1.1.0 起 `get_rules/rules` 的驱动 IOCTL 要求管理员读写权限，只读 Users 句柄返回 `ERROR_ACCESS_DENIED`）、`set_mode/set_rules/clear_rules/set_anchor`（`driver.write`，`clear_rules` 需 `confirm=true`）、`events`（`events.read`）、`clear_events`（`driver.write`，`confirm=true`）。`drivers.status.api_guard` 反映驱动是否可打开；驱动未加载时调用返回 `ERR_BACKEND_UNAVAILABLE`；锚点不匹配/权限不足返回 `ERR_FORBIDDEN`（`details.reason="anchor_or_access_denied"`）。
- 规则（`set_rules` 全量快照，共享池 512 条、单租户上限 480 且至少为另一租户保留 32 槽；DreamAV 主程序占用 319 条后合作租户最多 193 槽，驱动本身零内置规则）：`type` 为 `process_access|registry|process_create`，`action` 为 `monitor|block`（默认 block），`caller`/`target` 为路径通配符（`caller` 缺省 `*`；DOS 路径、HKLM/HKCU 注册表别名由客户端先归一化为 kernel native 形式），`value` 为注册表值名或进程创建命令行通配符，`operations` 为操作位掩码/别名，`access_mask` 为进程/线程危险访问位（缺省进程 `0x1FFB`、线程 `0x7B3`，可收窄）。`process_access` 命中 `block` 时剥离危险访问位；`registry` 命中 `block` 时拒绝写/删/建/重命名等操作；`process_create` 命中 `block` 时写 `CreationStatus=STATUS_ACCESS_DENIED`。
- 模式与锚点：默认 `monitor`（只记录事件，block 规则标 `would_block`）；`set_mode("block")` 才实际执行剥离/拒绝。`set_anchor` 建议传 `{"process_id":"loader"}`（将锚点设为加载器 PID）；锚点非 0 后只有锚点 PID 可再改模式/规则/锚点及读取/清空事件环，非锚点请求被驱动拒绝（`status/version/get_rules` 诊断仍可用，`get_rules` 需管理员读写句柄）。
- 事件与规则引擎（1.1.0）：加载器后台轮询与 `events.poll` 每轮自动排空 api_guard 事件环（`drivers.invoke(api_guard,"events")` 自身不自动评估，只返回原始事件并消费事件环），经 `normalize_api_guard_event` 归一化为 `api_guard_event` 进入所有已启用合作方规则引擎，`guard_poll.api_guard` 返回 `{ok,processed,available,error}`；未加载时 `{ok:true,processed:0,available:false}` 不使 poll 失败。事件字段见 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 第 13 节；可用 `rules.templates` 的 `kernel_api_guard`（参数 `types/callers/targets/only_blocked`，默认 `enforcement=alert`）生成告警/审计规则。因后台轮询默认消费事件环，合作方优先用 `events.poll` 读取命中告警；如需直接调用 `drivers.invoke(api_guard,"events")` 取原始事件，应了解它与后台轮询竞争并会消费事件（`limit` 1..128，每批最多 16 自动循环；满 128 环丢弃时返回 `dropped` 累计），通常仅用于暂停后台轮询的调试场景。
- 启动/退出约定：先 `drivers.invoke(kernel, ...)` 等初始化；需要强制时按 `set_rules` → `set_anchor` → `set_mode("block")` 顺序执行；退出前建议 `set_mode("monitor")` → `clear_rules(confirm=true)` → `clear_events(confirm=true)` 再关闭加载器（驱动规则会跨加载器重启保留，不会自动清空；锚点设为非当前进程后只能重载驱动/服务清除）。安装/启动：`driver/build-api-guard.ps1 -Configuration Release`（使用 `dreamav.pfx` 签名时生成有效 `.sys`/`.cat`）、`driver/install-api-guard.ps1 -Configuration Release -TrustTestCertificate -Start`（测试签名环境）；`load-driver` 默认组件已包含 `api_guard`。Windows 10 x64 设计兼容（仅用 Win7+ 公开回调），本轮在 Windows 11 26200（testsigning）实机加载通过并清理；完整参数/事件示例见 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 第 13 节与 `docs/ACTIVE_DEFENSE_DRIVER_STACK.md` 第 12 节；测试 `tests/test_kernel_api_guard.py`（13 项）与 `tests/test_kernel_api_guard_live.py`（8 项，实机，默认跳过，需 `DREAMAV_LIVE_API_GUARD=1` 与管理员）。