# DreamAV Windows 驱动

## 2027-01-01 离线稳定性修订（未部署）

**仅替换了项目发布目录内的 ARP 候选包，没有替换 Windows 中的驱动。** 本轮未加载、安装、停止或签名任何驱动，未更改 Driver Store、服务、启动设置、证书或权限。磁盘过滤器未绑定，真实防护未启用。以下是隔离编译和离线模拟结果，不是无蓝屏证明；后文其他日期的加载记录只适用于对应旧版。

### ARP 与蓝屏证据

- 2027-01-01 的 [异常上下文](../evidence/cdb_cxr.txt#L64-L92) 显示 `ndis!ndisOidRequestComplete+0x273` 在 `rcx=0` 时访问 `[rcx+0x20]`。该次[模块列表](../evidence/cdb_mods.txt#L350-L355)包含 DreamAVArp，[加载日志](../evidence/driver_audit_load_all.log#L57)在 ARP 标记后中断。2026-12-26 的小转储在 NDIS 内有相同的空指针读指令，但符号不完整。两次 `0x1E` 与旧版 OID 转发高度相关，不能据此断定全部蓝屏都是同一原因。
- **DreamAVArp 1.1.0.0，ABI 1**：沿用先前提交 `b1d296b` 的修复，不注册 OID / Direct OID 回调，由 NDIS 默认转发；构建检查导入表，防止旧转发路径回归。`RESOURCES` 收包仅同步上送并恢复原链，不显式归还；普通收包只归还被丢弃的部分。发送完成和接收归还分别映射标志。暂停时拒绝新发送，允许已有请求完成；运行中的接口与仅挂接的接口分开统计。
- `bin/x64/Release` 中的 8 个文件均已保留旧版副本，旧副本和新文件的 SHA-256 均与[替换与回退清单](../build/driver-next-20270101/arp-replacement.json)一致。项目旧包内 SYS（`81EB0C70…`）、旧根目录副本（`71925BAC…`）及新包（`9B403C74…`）均无旧 OID 请求导入。**Windows 缓存是另一份镜像（`0C557397…`），只读核对仍有旧 OID 请求导入，系统风险未消除。** 缓存存在本身不能证明当前加载的是哪个版本。
- 72 字节状态结构复用保留字段返回版本，非 OFF 配置需在同一句柄上验证 ABI 和版本。[包校验](arp-package.ps1#L50-L118)检查 INF 身份、清单、SYS/INF/CAT 哈希和签名要求。离线校验接受新候选包；发布检查拒绝未签名包，缓存检查拒绝不同镜像。未执行安装脚本或绑定网卡。

### 内核控制设备、磁盘和电源

- **DreamAVKernel 0.20.1**：[统一分派](DreamAVKernel/Driver.c#L1411-L1431)按设备对象分流，控制设备只接收打开、清理、关闭和控制请求。存储路径使用原 IRP 和缓冲区，[复制下层栈参数并注册完成例程](DreamAVKernel/BootGuard.c#L658-L686)，不为转发额外分配内存。成功、失败、取消均在下层完成后释放移除锁，保留挂起状态、结果及部分传输字节数。
- [PnP 生命周期](DreamAVKernel/BootGuard.c#L688-L808)：按设备串行处理状态转换。启动与取消移除以下层成功为准；查询移除期间拒绝新打开，失败时回滚。没有跨停机排队机制，因此拒绝 `QUERY_STOP`。意外移除时不拆栈；最终移除先下发，再等待在途请求释放移除锁，最后分离并删除设备。
- [特殊文件通知](DreamAVKernel/BootGuard.c#L605-L655)分别维护分页、休眠、转储计数，检查上下界、失败回滚及下层电源标志。实际[电源请求](DreamAVKernel/BootGuard.c#L840-L869)直接转发，不等待 `WAIT_WAKE`、休眠或恢复完成；分页和内核态 I/O 不走普通用户写策略。原始写检查使用请求者身份，PID 0 不自动放行，SCSI 命令检查声明范围。
- **BootGuard 仅供离线验证**：移除按磁盘名晚挂接和批量拆栈。保留 [AddDevice 候选入口](DreamAVKernel/BootGuard.c#L533-L587)，但未注册、无 INF 存储绑定，[非 OFF 配置返回不支持](DreamAVKernel/BootGuard.c#L953-L974)。真实磁盘编号尚未映射；策略只覆盖磁盘前缀与部分控制请求，PID 可能复用，不能当作全盘防护。

### 主动防御的生效条件

- 客户端区分设备可见、可写且兼容、策略实际生效。写入前核对同一句柄上的协议与版本，关闭时清除缓存；分开报告对象、进程、映像、线程回调。界面还需确认运行中的 Guard 使用了该连接。已加载映像的事后命中只报审计，不算事前阻断。
- 文件探测只连接状态端口，不占用独占策略端口。文件策略检查控制端、代次和规则数，WFP 检查实际执行状态、策略指纹和规则数；注册表同步失败、失联或策略漂移不再沿用上次的成功状态。ApiGuard 检查版本、容量、回调位、租户和模式；PID 锚点及全局规则代次不能提供跨进程原子归属保证。
- 守护进程句柄保护不是 PPL。旧私有进程结构写入、依赖它的实验性 ETW-TI 采集均停用；普通 ETW 进程监控保留。运行时不改写驱动卸载入口。
- 其他驱动：Filter 修复规则数组释放、计数回绕和卷拆除竞态；Guard 在注册表名称查询失败时丢弃无效输出；ApiGuard 减少嵌套回调栈占用并检查句柄来源、IRQL 和重入；WFP 修正数据起点、流上下文引用与回滚顺序。若 WFP 长期不归还流或注销失败，卸载仍可能等待，避免释放仍由回调使用的内存。

### 离线验证范围

- [构建与校验汇总](../build/driver-next-20270101/verification.json)：六个 Release x64 Native 映像在隔离目录编译，未嵌入签名。项目 ARP 候选先前通过 InfVerif、Inf2Cat 和导入检查；与本轮隔离复编的完整哈希不同，三个可执行节逐字节相同。内核源 INF 通过 InfVerif `/h`。
- 对照六个工程当前编入的 17 个 C 编译单元核对 17 份新分析报告：项目源码诊断 0，WDK 头文件诊断 1469 条（含跨编译单元重复）。四处 C6320 改为只处理预期的缓冲区访问异常。存在 C6386 和共享缓冲区风险的旧文件粉碎模块已[移出编译列表](DreamAVKernel/DreamAVKernel.vcxproj#L114-L125)，对应 [IOCTL 返回不支持](DreamAVKernel/Driver.c#L2038-L2041)；这是隔离，**并未修复或验证原实现**。
- [最终离线选集](../build/driver-next-20270101/final-results.xml)：277 项测试及 5 个子测试通过，14 项未选入，不是全仓库测试。[ARP 模拟](../tests/arp_ndis_offline.c)和[存储模拟](../tests/boot_io_offline.c#L474-L550)把实际 C 逻辑编入用户态桩，覆盖 384 组收发、63 组分派完成、18 组内存读写往返及逆序完成；另测[通知回滚、电源转换、移除与异常输入](../tests/boot_io_offline.c#L366-L473)。没有对真实磁盘或网卡执行测试。
- 未验收：另获授权后，仍需在可回退的隔离系统验证签名与旧缓存迁移、真实 PnP 枚举和移除、分页/转储/休眠恢复、并发取消和低资源、数据完整性、网络绑定及收发压力、Driver Verifier 和各防护策略的实际效果。离线模拟无法排除内核竞态、数据损坏或蓝屏。
- 参考：[NDIS 接收所有权](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_receive_net_buffer_lists)、[FilterPause](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_pause)、[存储分页](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/handling-pnp-paging-requests)、[设备使用通知](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/irp-mn-device-usage-notification)、[电源请求](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/passing-power-irps)、[移除锁](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreleaseremovelockandwait)、[查询停止](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/handling-an-irp-mn-query-stop-device-request--windows-2000-and-later-)。

## 独立验证驱动：DreamAVWfp 与 DreamAVGuard

| 驱动 | 版本 / ABI | 范围 |
| --- | --- | --- |
| DreamAVWfp | 1.2.0.0 / 2 | IPv4/IPv6 TCP/UDP 的 ALE 新连接授权、面板默认拒绝与 CIDR；不逐包过滤，不覆盖其他 IP 协议，不主动切断既有连接。网络面板不会回退到 Windows 防火墙规则。 |
| DreamAVGuard | 0.1.0.0 / 1 | 专用本地 NTFS 目录、专用注册表子树及按路径拒绝创建进程。仅对 broker 事务提供文件内容回滚。 |

`build-wfp.ps1` 的 `-Driver` 分别取 `DreamAVWfp` 和 `DreamAVGuard`，在同一 `-OutputRoot` 下生成两个独立的 `bin\x64\Release\<驱动名>Package`。每包有自己的 SYS、INF、CAT 和 `build-info.json`。默认未签名；隔离 VM 测试包需在各自的构建中显式传入 `-TestCertificateThumbprint`，分别签署对应 SYS 和 CAT，不将私钥写入项目。

应用验证包使用 `packaging/build.ps1 -IncludeValidationDrivers -OutputRoot <应用输出目录> -DriverOutputRoot <驱动输出根目录>`。打包核对两个清单和文件哈希，不会安装或加载驱动，也不能和旧驱动打包选项 `-IncludeDrivers` 共用。使用 `wfp-driver` 和 `guard-driver` 查询时，以实际设备/端口可用性为准，不把包存在当作保护已启用。

[驱动需求与证据](../docs/DRIVER_REQUIREMENTS.md)含 2026-12-05 历史包、0.37.1 新构建清单和本机加载/测试记录。2026-12-19 的 Kernel 0.13.15、Filter 0.15.3、WFP 1.2.0 Release 已签名并通过 INF/目录构建检查；经用户授权后，WFP 1.2.0 已在测试签名主机启动，完成 200 次自动清理的环回 stress，并对 WLAN 非回环地址执行了一次临时 TCP BLOCK/PERMIT 真实连接验证，结束时规则表为空。该结果不替代双栈、BFE 重启或压力恢复验证。2026-12-12 的旧版驱动加载记录见 [ELEVATED_VALIDATION_20261212.md](../docs/ELEVATED_VALIDATION_20261212.md)。

## 旧版 R0：DreamAVKernel 与 DreamAVFilter

旧版 R0 有控制驱动 `DreamAVKernel` 和文件微过滤器 `DreamAVFilter`，负责注册表/进程策略和 broker 文件执行门控。门控默认关闭，驱动未加载时不能视为已提供保护。

### 构建

```powershell
.\driver\build.ps1 -Configuration Debug
.\driver\build.ps1 -Configuration Release
.\driver\build-filter.ps1 -Configuration Debug
.\driver\build-filter.ps1 -Configuration Release
```

`build-filter.ps1` 生成 `bin\x64\<Configuration>\DreamAVFilterPackage`，其中包含 `.sys`、架构装饰的 primitive-driver INF 和 catalog。`build.ps1` 生成控制驱动与 `DreamAVKernelPackage`（INF、SYS、CAT），并检查 PE 子系统、完整性标志、InfVerif 和 Inf2Cat。两个脚本都接受 `-OutputRoot <独立目录>`，不会把隔离构建写入旧的 `bin`/发布目录。需要把构建产物放入 DreamAV 包时，可在完成 Release 构建后运行 `packaging\build.ps1 -OutputRoot <独立包目录> -IncludeDrivers -DriverOutputRoot <驱动输出目录>`；省略 `-IncludeDrivers` 时仍只包含可审计源码，不包含二进制。

## 测试签名与安装

仅在可回滚的隔离测试机操作。测试签名配置需要重启，并且可能受 Secure Boot 限制；不要在日常或生产系统尝试加载开发驱动。

控制驱动构建、应用打包和安装前检查共用 [kernel-package.ps1](kernel-package.ps1)。根清单要求版本、配置、x64 平台、SYS 大小和 SYS/INF/CAT 三个 SHA-256；包内 SYS、INF 还必须与同级发布目录中的副本一致。缺字段的旧清单不可复用。清单只检查文件一致性，不能替代签名验证。

`install-test.ps1` 不再接受安装时原地重签（旧 `-Sign` 参数会明确报错）。现有服务的版本、类型、启动方式、镜像路径或哈希不匹配，或存在无对应服务的遗留镜像时，脚本会拒绝继续。它不再自动停服升级、接管文件所有权、改权限或强行覆盖旧版。构建和应用打包不会安装或启动驱动。

## broker 与门控

GUI 的 R0 文件门控区和 CLI broker 均默认关闭门控。命令行事件扫描：

```powershell
python -m dreamav.r0 filter-probe
python -m dreamav.r0 file-broker --duration 10
```

仅在隔离测试机、确认过滤器已加载并连接 broker 后，才显式测试门控：

```powershell
python -m dreamav.r0 file-broker --gate --duration 10
```

默认异常策略为 fail-open。`--fail-closed` 会让引擎或端口异常时拒绝执行，只能在明确理解影响并可恢复的测试环境使用。门控打开前应先验证无害文件、恶意判定、超时和 broker 断开路径。

## 卸载

```powershell
.\driver\uninstall.ps1
```

脚本先检查过滤器实例 altitude，再用 `fltmc filters` 判断挂载并尝试卸载；随后根据服务镜像定位 Driver Store INF，通过 `DiUninstallDriver` 删除过滤器包。若 Windows 报告需要重启，会输出提示。控制驱动只在服务类型、INF 标记、系统镜像路径和所选配置包哈希匹配时，才停止服务并执行 `DefaultUninstall.NTamd64` INF 节；包缺失或哈希不匹配会在停止服务前中止，不手工删除驱动文件。Debug 包卸载使用 `-Configuration Debug`；默认使用 Release。可加 `-RemoveTestCertificate` 移除 DreamAV 测试证书；该选项不会关闭 test signing。隔离输出构建需给安装和卸载脚本传相同的 `-OutputRoot`。

## 句柄防护与映像审计

控制驱动提供显式登记的进程/线程对象句柄权限削减，初始名单为空、模式关闭；可用 `python -m dreamav.r0 protection-status`、`add-protected-process <PID>`、`protection-mode enabled|disabled` 管理。回调只能移除 Windows 允许修改的敏感权限，不能阻止查询、所有内存访问、同进程行为或任意内核攻击者。

内核映像加载只做审计，使用独立的 64 项队列并报告注册失败、队列积压和丢弃数；不阻止映像加载。使用 `image-audit-status` 和 `image-events` 读取。GUI/CLI 不会自动启动驱动。

## 2026-12-12 本机加载验证（测试签名，已回滚）

> 条件：Windows 11、Secure Boot=Off、`testsigning=Yes`、管理员 UAC 逐次确认。
> 这不是生产签名，也不是 WHQL/Driver Verifier 验收。完整日志见
> [ELEVATED_VALIDATION_20261212.md](../docs/ELEVATED_VALIDATION_20261212.md)。

- **DreamAVKernel 0.13.7**：`install-test.ps1 -Configuration Release -Start` 成功，
  `sc query` = RUNNING；`r0 status` 返回 protocol 1、driver 0.13.7；
  `protect-system-processes --action enable --names lsass.exe` 注册 PID 1852，
  `protected_processes=1`；`--action disable --clear` 后回到 0；随后 `sc stop`。
- **DreamAVFilter**：`fltmc load DreamAVFilter` 成功，`r0 filter-status` 返回
  version 9、`gate_enabled=0`、`connected=0`；`fltmc unload` 成功。未打开文件门控、
  未连接 broker，因此没有做阻止/超时测试。
- **旧版历史记录：DreamAVWfp 1.1.0 / ABI 2**：`pnputil /add-driver ... /install` 创建服务并指向
  DriverStore 镜像；`sc start` = RUNNING；`wfp-driver status` 返回
  `loaded=true, ready=true, abi=2, version=1.1.0`；空策略下
  `stats` 显示 `classified=71, continued=71, blocked=0`；`clear` 返回 generation 1；
  随后停止、`sc delete`、`pnputil /delete-driver oem195.inf`。
- **发现**：`rundll32 setupapi.dll,InstallHinfSection` 对 WFP 非 PnP 包返回 0 但没有
  创建服务/复制镜像；`pnputil /add-driver ... /install` 成功。WFP INF 没有
  `DefaultUninstall` 段，卸载需要 `sc delete` + `pnputil /delete-driver`，不能只靠
  INF 卸载节。
- **回滚后状态**：三个服务均已删除，`fltmc filters` 无 DreamAV 过滤器，WFP
  DriverStore 包已删除，Filter 镜像已删除。`C:\Windows\System32\drivers\DreamAVKernel.sys`
  仍在（服务已删、未加载，文件 ACL 拒绝删除）；早期 staged 测试包
  `oem192/193/194` 与 AMSI 的 ProgramData DLL 副本也仍在，均不注册/不加载。

### 脚本修复

- `install-test.ps1` / `uninstall.ps1` 的 `rundll32` 调用改为
  `Start-Process -Wait -PassThru`，不再依赖 GUI 进程可能为空的 `$LASTEXITCODE`。
- `driver` 下 PowerShell 脚本补 UTF-8 BOM：PowerShell 5.1 会把无 BOM 的 UTF-8
  中文按 ANSI 解析，中文句号的尾字节可能吃掉后面的引号，导致
  `uninstall.ps1` 在第 20 行报语法错误。

## 状态边界

- 门控开关由用户显式操作；启动 broker 不会自动打开门控。
- 无 broker 时，过滤器不会收到用户态判定；策略复位行为不能等同于保护。
- 隔离 Release 构建：控制驱动 InfVerif `/h`、过滤器 InfVerif `/w` 与两者 Inf2Cat 均通过；完整哈希和边界见 `docs/R0_KERNEL.md`。
- 2026-12-12 已做一次本机安装/加载/状态/停止/删除验证（见上）；仍未做端口门控阻止、超时/断连、死锁、蓝屏、Driver Verifier、压力/并发和 WHQL。
- 正式分发仍需适用的 Microsoft 驱动签名与发布验证。

## 旧版 R0 自动测试签名

以下仅适用于旧版的 `build.ps1` 和 `build-filter.ps1`，不适用于 `build-wfp.ps1`。旧脚本在找到有效的 PFX 和密码后自动签名：

```powershell
.\driver\build.ps1 -Configuration Release
.\driver\build-filter.ps1 -Configuration Release
```

PFX 默认取项目根目录的 `dreamav.pfx`。脚本优先使用环境变量 `DREAMAV_PFX_PASSWORD`，否则读取 `dreamav.pfx.password`。缺少 PFX 时默认跳过签名；找到 PFX 但缺少密码时构建失败。

可选参数：

```powershell
-SkipSign    # 明确不签名
-RequireSign # 缺少 PFX 时让构建失败（CI 用）
-PfxPath <path>
-PfxPasswordFile <path>
-SignToolPath <signtool.exe>
-TimestampUrl <url>  # 可选 RFC3161 时间戳
```

构建脚本会自动：

1. 先签名 `.sys`
2. 再生成 catalog
3. 签名 catalog
4. 用 signtool verify /pa /all 验证
5. 把签名状态写进 build-info.json

这是测试签名，不是 EV/WHQL/生产签名。PFX 私钥和密码不要提交到公开仓库。
