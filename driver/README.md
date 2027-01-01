# DreamAV Windows 驱动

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

```powershell
.\driver\install-filter-test.ps1 -Configuration Debug -Sign -TrustTestCertificate
.\driver\install-test.ps1 -Configuration Debug -Sign -TrustTestCertificate
```

过滤器脚本创建或复用本机测试证书、签署 catalog、显式信任证书，并通过 `DiInstallDriver` 把 primitive-driver 包放入 Driver Store；它不会自动加载过滤器，只有显式追加 `-Load` 才调用 `fltmc load`。控制驱动脚本为无 PnP 控制服务执行架构修饰的 `DefaultInstall.NTamd64` INF 节，将镜像复制到系统驱动目录并注册为 demand-start；`-Start` 才会启动服务。两者都不会自动开启 test signing；要配置启动策略时必须单独显式使用 `-EnableTestSigning`，并重启。

脚本会核对服务镜像哈希、路径、服务类型和 INF 标记；同名服务若身份不匹配就中止，不覆盖其他驱动。构建和 DreamAV 打包都不会安装或启动驱动。

0.37.1 起推荐使用 `python -m dreamav onboard status` / `onboard apply` 统一检查、安装并加载
DreamAVKernel 0.13.15、DreamAVWfp 1.2.0（`driver/install-wfp.ps1`，pnputil /add-driver /install + `sc start`）
与 DreamAVFilter 0.15.3（`driver/install-filter-test.ps1 -Load`）。`install-test.ps1 -Start`
对 DreamAV 自己管理的旧 `DreamAVKernel-0.13.*` 服务（Type=1、Start=3、镜像路径必须为
`%SystemRoot%\System32\drivers\DreamAVKernel.sys`）会先停止旧服务、取得文件写权限、覆盖并校验新包哈希，
再启动新驱动；其他同名服务一律拒绝。旧版同版本号 DreamAVFilter 开发包若无法被 Driver Store
原地替换，需先用 `driver/uninstall.ps1`（或确认后删除旧包/服务）清理再安装新包。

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
