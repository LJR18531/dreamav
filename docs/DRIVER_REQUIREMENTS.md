# DreamAV 驱动工程交底（v0.1）

面向驱动实现方（ChatGPT / 内核开发者）。此文档定义**可验收的接口和行为**，不是营销需求。
所有“必须”项都是验收条件；未验证的内核能力不得在 DreamAV UI 宣称已启用。

## 0. 总原则

- 目标系统：Windows 11 x64，优先 25H2 build 26200；不得假设只支持某一 Insider build。
- 先测试签名/测试 VM，后生产签名；**禁止在开发者日常主机直接加载未验证驱动**。
- 默认不阻断；只有显式且有效的策略才可阻断。未知或无效的配置请求应拒绝，不能因此阻断网络或文件。
- 用户态策略通过有 ACL 的设备接口下发；设备默认仅管理员/SYSTEM 可打开。
- 任何 IOCTL 输入都必须做长度、对齐、版本、范围校验；坏输入返回错误，不得蓝屏。
- 驱动卸载必须可重复、无残留回调、无定时器、无未完成 IRP。
- 不实现“自动云查杀/自动上传文件”之类需要额外授权的能力。

## 1. 交付物

1. `DreamAVWfp` WFP callout 驱动（Phase 1，必须）
2. 对应 `.inf`、`.vcxproj`/`.sln`、构建脚本、测试签名脚本
3. 版本化用户态/内核共享 ABI 头 `dreamav_wfp_abi.h`
4. 用户态测试 CLI：加载规则、查询统计、清空规则、压力测试
5. `DreamAVGuard` 文件/注册表/进程回滚驱动（Phase 2，另立验收）
6. 静态分析报告、Driver Verifier 日志、压力测试日志、已知限制
7. 不提交私钥/证书密码；测试证书只用于测试 VM

## 2. Phase 1：DreamAVWfp（WFP callout）

### 2.1 过滤层

至少覆盖：

- `FWPM_LAYER_ALE_AUTH_CONNECT_V4`
- `FWPM_LAYER_ALE_AUTH_CONNECT_V6`
- `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4`
- `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6`

可选：`FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V4/V6` 做统计，不得用其做安全阻断的唯一依据。

### 2.2 规则条件

每条规则可组合：

- 出站 / 入站
- TCP / UDP / ANY
- 本地/远端 IPv4 或 IPv6 地址
- 本地/远端端口（0 表示任意）
- 进程 PID
- 应用路径（转换为 WFP app ID）
- 动作：`PERMIT` / `BLOCK`
- 优先级/序号
- 启用标志

不支持：

- HTTP Host/URL 解析
- DNS 查询语义解析
- TLS SNI
- 应用层协议状态机

这些不能写在驱动的能力声明里。

### 2.3 规则语义

- 默认策略：DreamAV 不阻断。未命中或命中 `PERMIT` 时返回 `CONTINUE`，由 Windows 防火墙等其他筛选器继续裁决。
- 显式 `BLOCK` 优先于 `PERMIT`；同一动作按优先级降序，同级按提交顺序。
- 规则替换必须是**原子快照**：新规则集全部校验通过后一次切换；失败保留旧规则。
- 最大规则数是 4096；超过返回 `STATUS_INVALID_PARAMETER`，不截断。
- 清空后新的分类请求使用空表；不会主动对现有连接重新授权。
- 规则命中计数：总命中、按规则命中、最后命中时间。换表后分规则统计重新开始。
- `ANY` 只覆盖 TCP 和 UDP，不代表其他 IP 协议。

### 2.4 设备与 ABI

设备名为 `\Device\DreamAVWfp`，全局符号链接为 `\DosDevices\Global\DreamAVWfp`，用户态用 `\\.\Global\DreamAVWfp` 打开。设备类型是 `FILE_DEVICE_NETWORK`，ACL 仅允许 SYSTEM 和内置管理员。

当前 **ABI 2** 的结构体和控制码以 [共享头文件](../driver/DreamAVWfp/dreamav_wfp_abi.h) 为准。头部的 `Size` 为头部本身的字节数；需要携带记录的请求另行校验总长度。地址用网络序字节，端口用主机序，`AppId` 是 `FwpmGetAppIdFromFileName0` 返回的不透明字节串，不是路径字符串。

| IOCTL | 输入 | 输出 |
| --- | --- | --- |
| `SET_RULES` | 24 字节表头 + 每条 1240 字节规则 | 无；按表头 generation 原子替换 |
| `CLEAR_RULES` | 24 字节表头，规则数为 0 | 无 |
| `GET_RULES` | 8 字节请求头 | 24 字节表头 + 规则记录 |
| `GET_STATS` | 8 字节请求头 | 64 字节统计头 + 每条 24 字节的统计 |
| `GET_VERSION` | 8 字节请求头 | 24 字节响应，含 ABI、规则上限和引擎状态 |

全部使用 `METHOD_BUFFERED`；设置和清空要求写权限，查询要求读权限。内核不直接使用用户态指针并返回 NTSTATUS。

### 2.5 并发与 IRQL

- classify 回调可能在 `<= DISPATCH_LEVEL` 执行；不得调用分页代码或阻塞等待。
- 规则表用 RCU/引用计数/读写锁之一；读取路径不能持有会睡眠的锁。
- 规则替换期间允许短暂旧快照；不能出现半套规则。
- 计数器用原子操作；不要用普通 `++` 造成竞态。
- 卸载时先注销 callout/filter，再等待 classify 全部退出，再释放规则表。

### 2.6 安全要求

- 设备对象 DACL 只允许 `SYSTEM` 和 `Builtin\Administrators`。
- 拒绝任意物理内存读写、任意内核地址读写、任意进程句柄操作。
- 所有 IP/端口/路径必须规范化；路径转换 app ID 失败则拒绝该条规则，不能放行成通配。
- 日志中不得记录用户隐私文件内容；只记录规则/计数/错误码。
- 驱动不得修改系统防火墙全局策略，只管理自己的 WFP provider/sublayer/filter。

## 3. Phase 2：DreamAVGuard 文件/注册表/进程保护

Phase 2 另立驱动，不与 WFP 混在一个二进制里。

### 3.1 文件 minifilter

- 支持受保护文件/目录的 `CREATE / WRITE / SET_INFORMATION / CLEANUP` 预/后回调。
- 动作：允许 / 告警 / 拒绝写入 / 备份后允许。
- 备份写入受控目录，不能无限增长；有配额和清理策略。
- 回滚必须可验证：备份哈希、原路径、时间戳、事务日志。
- 不得在 `DISPATCH_LEVEL` 做文件 I/O 或等待。
- 与 DreamAV 用户态的备份/隔离目录有明确 ACL，防止普通进程篡改。

### 3.2 注册表回调

- 支持受保护键/值的创建、写值、删除、重命名。
- 动作：允许 / 告警 / 拒绝。
- 不得拦截系统关键启动路径导致无法开机；必须有安全模式/恢复策略。

### 3.3 进程回调

- 支持基于路径/哈希/签名的进程创建阻断或挂起。
- 必须提供明确的白名单/安全模式，防止误伤 lsass、csrss、winlogon、services、svchost。
- 不得自动结束进程；阻断/挂起只能由显式策略触发。

### 3.4 回滚

- 备份与回滚不得依赖用户态网络/云。
- 回滚失败要保留证据并返回错误，不能报告“已回滚”。
- 支持崩溃恢复：驱动重启后能识别未完成事务。

## 4. 测试矩阵（必须提供证据）

### WFP

- IPv4 TCP/UDP 出站/入站
- IPv6 TCP/UDP 出站/入站
- 端口 0/1/65535/越界
- 空地址、非法地址、非法协议
- 0/1/4096/4097 条规则
- 规则原子替换失败
- 规则清空恢复默认允许
- 1 万次规则替换 + 并发连接
- 长时间压力后卸载
- Driver Verifier 标准 + 低资源模拟
- 不破坏系统更新、DNS、DHCP、时间同步

### 回滚

- 受保护文件写入/删除/重命名
- 系统目录/启动目录/任务目录
- 备份配额满
- 回滚中断/重启恢复
- 误拦白名单的恢复
- 不能拆卸/损坏系统关键文件

### 安全

- 非管理员打开设备失败
- 畸形 IOCTL（长度、计数、指针、版本）不蓝屏
- 规则路径/地址注入失败
- 符号链接/重解析点攻击
- 卸载时仍有流量/文件操作

## 5. 签名与发布

- 测试：测试证书 + `bcdedit /set testsigning on`，只在隔离 VM。
- 生产：EV/WHQL/微软要求的签名；WFP callout 和 minifilter 分别走对应认证。
- 不得在源码/仓库中提交私钥。
- 发布物必须附 SHA256、版本、支持的 OS build、已知限制。

## 6. 与 DreamAV 用户态集成契约

网络面板策略要求 DreamAVWfp 1.2.0 的 `default_deny` 能力。驱动不可用或版本过旧时
网络面板报告不可用并拒绝应用，不回退为 Windows 防火墙策略。Guard 单条 IP 封禁仍由
其现有路由单独选择后端。

用户态需要：

- `driver_status`：loaded / version / ABI / rule count / error
- `set_rules`：原子替换
- `clear_rules`
- `stats`
- 设备打开失败时不得假装已启用

WESP/WFP/ETW 的状态必须分开显示，不能把“WFP 用户态防火墙”说成“自定义 callout 已启用”。

## 7. 验收门槛

不做以下声明，直到全部通过：

- “46 类 WESP 全字段解码完成”
- “PPL ETW-TI 已消费”
- “自定义 WFP callout 已启用”
- “内核阻断/回滚已上线”

当前实现与证据边界：

- WESP 保留 FS 3001 路径解码，为 Volume 4000/4002 与 Boot 9000 实现字段配置、规则发布状态和通知解码；此前的规则失败没有新的实测结果覆盖，真实收件与字段完整性仍未验收。
- 既有 ETW-TI 捕获在 testsigning 环境收到 `Access denied`，本轮没有重测。
- 网络面板使用 DreamAVWfp 1.2.0；状态分别报告 WFP 规则核验与旧版防火墙诊断。ALE
  授权仅处理 TCP/UDP 新连接，不逐包过滤、不覆盖所有 IP 协议，也不主动撤销既有连接。
  驱动/BFE 停止、BFE 重启、其他 provider 的阻止决定及本机管理员操作不由面板绕过。
- DreamAVGuard 仅实现下文限定的保护与回滚范围。没有进行装卸、压力或运行恢复验收，不能从静态构建记录推出不会蓝屏。

## 8. 实现与交付记录（2026-12-05）

| 驱动 | 版本 / ABI | Release 构建 | 运行验收 |
| --- | --- | --- | --- |
| DreamAVWfp | 1.1.0.0 / 2 | x64 Native PE、InfVerif `/w`、Inf2Cat、MSVC 静态分析通过；项目源码零诊断 | 未运行 |
| DreamAVGuard | 0.1.0.0 / 1 | x64 Native PE、InfVerif `/w`、Inf2Cat、MSVC 静态分析通过；项目源码零诊断 | 未运行 |

（2026-12-05 历史构建）构建主机为 Windows `10.0.26200.0`，WDK 为 `10.0.26100.0`。首选验收环境是 Windows 11 25H2 x64 隔离 VM，未测得 OS 兼容范围。当时两包未签名；各自的 `build-info.json` 记录 SYS、INF、CAT 的 SHA256，6 个文件哈希已独立核对。INF 均为按需启动，应用不会安装或加载驱动。

- （2026-12-05 历史状态）WFP 使用四个 ALE callout，动态 BFE 会话只管理自己的 provider、
  sublayer 和 filter；PID 取自 ALE 元数据。非分页规则表在写入端整表校验，读侧通过 rundown
  引用持有整表。当时的网络面板防火墙回退策略已在 0.37.1 迁移中废止。尚未验证 BFE 重启、
  卸载失败与最大规则量下的网络稳定性。
- DreamAVWfp 1.2.0 的面板规则按网络策略标志及保留 ID 段区分 Guard 行；默认拒绝和 ANY 规则限制 TCP/UDP。应用保存规则指纹及数量，CAS 更新保留其他行。WFP 规则表在内存中，启动 reconcile 只在策略记录有效且面板规则全部消失时重下发；BFE 重启即时恢复尚未实测。
- Guard 使用独立的 `DreamAVGuardStatus` 和 `DreamAVGuardControl` 端口，控制连接断开即复位策略。文件保护限系统盘本地 NTFS 的 `ProgramData\DreamAVGuard\Protected`；注册表限 `HKLM\Software\DreamAVGuard` 在 64 位和 32 位视图下的子树。进程回调按路径匹配、只拒绝创建，不结束进程。SHA256 和签名是用户态预检查，不是内核按次验证。映射写、路径解析失败等情况不能视为已覆盖。
- 回滚只针对 broker 显式操作，备份位于同级 `Journal` 目录。目录 ACL 只授予 SYSTEM 和管理员；上限为单文件 16 MiB、SQLite 数据库 128 MiB 和 512 条记录。中断后核对事务前后哈希，不自动重做；状态冲突时保留备份，不覆盖文件。系统、启动及任务目录的透明回滚不在当前实现范围，不能按 §3 和 §4 判为通过。

使用 `driver/build-wfp.ps1` 分别传入 `-Driver DreamAVWfp` 和 `-Driver DreamAVGuard`，构建独立的包。隔离 VM 测试包可分别通过 `-TestCertificateThumbprint` 指定显式测试证书；正式签名另行办理。应用验证包通过 `packaging/build.ps1 -IncludeValidationDrivers -OutputRoot <应用输出目录> -DriverOutputRoot <包含两套 Release 包的驱动输出根目录>` 构建，两个清单分别位于 `validation-drivers` 下各自的包目录。

隔离 VM 的驱动装卸、压力、Driver Verifier、双栈阻断和崩溃恢复尚未取得证据。2026-12-06 的补充工作仅改源码夹具和说明，未运行探针、重建或加载驱动；上表是 2026-12-05 的历史静态构建证据。2026-12-19 测试签名构建记录见第 9 节。

## 9. 0.37.1 WFP 接入补充（2026-12-19）

- 聚焦回归 `tests/test_network_control.py tests/test_onboarding.py tests/test_access_network_api.py tests/test_wfp.py`：54 passed。
- 在 `C:\DreamAV-0371-final` 使用 WDK 10.0.26100.0 Release 重建 Kernel 0.13.15、Filter 0.15.3 与 WFP 1.2.0 / ABI 2；三者 SYS/CAT 均用本机测试证书签名并通过签名检查。Kernel、Filter INF 的 InfVerif 与 Inf2Cat 均成功；WFP 完成静态分析、InfVerif、Inf2Cat。
- 构建完成时还没有在这台机器安装/启动新版驱动或应用网络限制。随后在用户明确授权下安装/启动的主机检查记录见第 10 节；这不替代 VM 双栈流量、BFE 重启及安全卸载测试。测试证书并非生产签名。
- Kernel SYS SHA-256：`043B09D5FE324C35722C814B1140B34F114C4B4A4A906995A92EE8048A7F3006`；Filter SYS：`C4741FC121CC131B658EA43D32F97F5BB2AB9436C9FAD4437B834F5DA603F163`；WFP SYS：`38DACCDD7FC8ECDCA53A037D8F906C4B64380A6479C9E0DCFD150FEE351440F2`。各 package `build-info.json` 是 INF/CAT/SYS 文件校验清单。

## 10. 0.37.1 主机加载验证（2026-12-19）

- 用户明确授权后，将本机已运行的 DreamAVWfp 1.1.0 更新至 1.2.0。更新前规则表为空，网络控制状态 `active=false`，没有旧防火墙状态迁移；先正常停止旧服务，再以 `pnputil` 安装新版目录 `oem196.inf` 并启动 `DreamAVWfp` 服务。旧版 `oem195.inf` 留在 Driver Store，未删除。
- 系统预先处于 `testsigning Yes`、`nointegritychecks Yes`、Secure Boot 关闭状态；本次没有修改 BCD、Secure Boot 或测试签名配置。新服务 `RUNNING`，映像来自新 Driver Store 包；加载映像 SHA-256 与构建清单相同：`38DACCDD7FC8ECDCA53A037D8F906C4B64380A6479C9E0DCFD150FEE351440F2`，Authenticode 状态 `Valid`，签名者为本机 DreamAV 测试证书 `312BB916573AEF42FDF1995CB96EDB8B13E3B8BD`。
- `wfp-driver status` 报告 `loaded=true`、`ready=true`、ABI 2、版本 1.2.0、`default_deny=true`、`cidr=true`；`stats` 报告 `rule_count=0`。`network-control status` 报告 `active=false`、无孤儿规则。没有应用限制策略或实际测试阻断流量；Windows 防火墙配置文件与规则未改。

## 11. 运行时测试授权记录（2026-12-19）

- 用户随后明确允许在本机测试。当前主机识别为 Lenovo `21LD` 物理笔记本（`HypervisorPresent=False`、`PCSystemType=2`）；此前非管理员会话无法启动服务，随后通过 UAC 提升的 PowerShell 执行测试。没有修改服务 ACL、BCD、Secure Boot、测试签名设置或 Windows 防火墙。
- 提升脚本先确认 `DreamAVWfp` 1.2.0 已就绪且测试前 `rule_count=0`，再运行 `wfp-driver stress --isolated-vm --iterations 200`。结果：`updates=200`、`connections=5`、`classifications=12`、`seconds=0.125`、退出码 0；测试结束 `stats` 报告 `generation=201`、`rule_count=0`、`blocked=0`，服务仍为 `Running`。完整机器可读证据保存在 `artifacts/wfp-local-test-elevated.json`。
- 该 stress 命令只创建并清理诊断规则，同时使用 `127.0.0.1` TCP 回环；未调用 `network-control apply`，未下发持久化默认拒绝策略，也未验证公网或局域网真实阻断。此前离线聚焦回归仍为 `54 passed in 6.48s`。
- 随后再次用提升 PowerShell 复核：驱动 `loaded=true`、`ready=true`、版本 `1.2.0`，`rule_count=0`；`network-control` 的 `active=false`、`wfp_enforced=false`，Windows 防火墙规则列表为空，服务保持 `Running`。复核证据保存在 `artifacts/wfp-local-final-elevated-check.json`。
- 在用户进一步明确要求“直接本机测试”后，又针对 WLAN 非回环地址 `192.168.0.13` 的临时 TCP 端口 `29057` 做了真实 ALE 连接授权验证：基线连接成功；临时出站 BLOCK 规则命中 1 次、连接失败（`blocked=1`）；清理后临时 PERMIT 规则命中 1 次、连接成功。最终清理把 `rule_count` 恢复为 0，`network_active=false`，DreamAVWfp 服务仍为 `Running`。完整证据为 `artifacts/wfp-local-real-rule-test.json`，脚本为 `artifacts/wfp-local-real-rule-test-elevated.ps1`。
- 仍需隔离 VM 完成真实的非回环 ALE TCP/UDP 新连接允许/阻止、双栈/CIDR、filter/sublayer 仲裁、BFE 重启恢复和 Driver Verifier/崩溃恢复测试。测试签名和 `nointegritychecks` 仅适用于隔离测试环境。
