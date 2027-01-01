# 2026-12-12 管理员权限加载验证

> 范围：Windows 11 本机，用户明确授权管理员 UAC；`testsigning=Yes`、
> `nointegritychecks=Yes`、Secure Boot=Off（测试前已存在，本轮未改 boot 配置）。
> 所有驱动/Provider 均为测试签名，不是 WHQL/微软反恶意软件签名。
> 测试完成后已删除服务并回滚；残留项见 §6。
>
> 0.13.8 内核内存扫描的独立验证见
> [`KERNEL_MEMORY_PROTECTION.md`](KERNEL_MEMORY_PROTECTION.md)（2026-12-12 23:26）。

这不是生产部署验收，也不是第三方评测。它回答的是：

1. 测试签名的 AMSI Provider 能否被 PowerShell 5.1 实际加载并阻断；
2. R0 控制驱动/文件过滤器能否加载并返回真实状态；
3. WFP callout 能否加载、进入分类路径并安全卸载。

## 1. 结果摘要

| 能力 | 实测结果 | 当前状态 |
|---|---|---|
| AMSI Provider + broker | Provider 注册成功；PowerShell 5.1 恶意探针退出 1、`ScriptContainedMaliciousContent`；良性脚本退出 0 | 已卸载；Provider/CLSID 键删除 |
| AMSI 编码 | PowerShell 送来 282 字节 UTF-16LE；修复后 broker 归一化为 UTF-8，YARA 命中 `DreamAV_Credential_Dump_Toolkit` | 代码已修复，7 项编码测试 |
| DreamAVKernel 0.13.7 | `sc start` = RUNNING；`r0 status` 可用；LSASS 登记后 `protected_processes=1`，清除后 0 | 服务已删除；镜像残留（未加载） |
| DreamAVFilter v9 | `fltmc load` 成功；`filter-status` = v9、`gate_enabled=0`；`fltmc unload` 成功 | 服务/镜像已删除 |
| DreamAVWfp 1.1.0 / ABI 2 | `pnputil` 安装、`sc start` = RUNNING；`status` = `loaded=true, ready=true, abi=2`；空策略 `stats` = 71 classified / 71 continued / 0 blocked；`clear` = generation 1 | 服务/驱动包已删除 |

## 2. AMSI 实测

- 安装：`amsi\install-amsi.ps1` 复制 DLL 到 `%ProgramData%\DreamAV\AMSI\`，
  写 `HKLM\SOFTWARE\Microsoft\AMSI\Providers\{7D3E5C2A-...}` 和 CLSID。
- broker 直连：`dreamav amsi scan probe_malicious.ps1` 返回
  `status=1`、`DreamAV_Credential_Dump_Toolkit`（UTF-8 文件 141 字节）。
- 宿主：PowerShell 5.1 加载同一 Provider 后运行探针，退出码 1，错误
  `ScriptContainedMaliciousContent`；良性探针退出码 0。
- **关键 bug**：宿主送来的同一脚本是 282 字节 UTF-16LE，broker 直接按原始字节
  交给 YARA，ASCII 规则不命中，返回 clean。修复为
  `normalise_script_bytes()`：BOM/字节分布检测 → UTF-8，再扫描；二进制内容保持
  原样。修复后宿主路径也返回 `status=1`，日志带 `utf-16-le→UTF-8`。
- 测试后 `install-amsi.ps1 -Unregister`：AMSI Provider 键与 CLSID 均删除。
  `%ProgramData%\DreamAV\AMSI\DreamAVAmsiProvider.dll` 仍存在（当前 PowerShell
  进程已加载该 DLL，文件被占用），但已不注册。

未验证：PowerShell 7（本机未安装）、WSH、Office VBA、PPL 宿主、持久化 broker 服务。

## 3. R0 控制驱动

- 安装/启动：`driver\install-test.ps1 -Configuration Release -Start`；
  `sc query` = RUNNING；无蓝屏。
- `r0 status`：`available=true`、`protocol_version=1`、
  `driver_version=3335`（0.13.7）、`mode=monitor`。
- `r0 version`：`max_keys=128`、`max_process_rules=64`、`max_events=512`。
- LSASS 保护：`protect-system-processes --action enable --names lsass.exe`
  登记 PID 1852、`protected_processes=1`；`--action disable --clear` 后
  `protected_processes=0`、`enabled=false`。
- 句柄访问：本轮没有从非管理员进程尝试终止 LSASS，因此
  `handle_access_reduced=0` 只说明“没有发生被削减的句柄请求”，**不能**据此
  宣称已经阻止了真实凭据窃取。
- 停止：`sc stop` = STOPPED；随后通过 INF 卸载脚本删除服务。

## 4. R0 文件过滤器

- 服务原本是 legacy 安装：`System32\drivers\DreamAVFilter.sys`，altitude 328800。
- `fltmc load DreamAVFilter` 成功；`r0 filter-status` 返回
  `available=true, version=9, gate_enabled=0, connected=0`。
- 未连接 broker、未打开门控；`event_calls_open=12304` 全部因无 broker 跳过，
  没有做允许/阻止/超时/断连测试。
- `fltmc unload` 成功，列表恢复；随后按哈希核对删除服务与镜像。

## 5. WFP callout

- INF 是 non-PnP `DefaultInstall.NTamd64`，没有 `DefaultUninstall` 段。
- `rundll32 setupapi.dll,InstallHinfSection` 返回 0 但没有创建服务/复制镜像；
  `pnputil /add-driver ... /install` 成功，注册了 `oem195.inf`，服务
  `DreamAVWfp` 指向 DriverStore 镜像。
- `sc start` = RUNNING；`dreamav wfp-driver status`：
  `loaded=true, ready=true, abi=2, version=1.1.0, engine_status=0`。
- 空策略 `stats`：`classified=71, continued=71, blocked=0, rule_count=0`；
  说明 callout 已进入分类路径，但没有设置任何规则，也没有验证阻断。
- `wfp-driver clear` 返回 generation 1；`sc stop`/`sc delete`/
  `pnputil /delete-driver oem195.inf /uninstall` 均成功，DriverStore 目录消失。

## 6. 回滚后状态与残留

已确认：

- `DreamAVKernel`、`DreamAVFilter`、`DreamAVWfp` 三个服务均不存在；
- `fltmc filters` 中没有 `DreamAVFilter`；
- `System32\drivers\DreamAVFilter.sys`、`DreamAVWfp.sys` 不存在；
- WFP DriverStore 包与 Filter 的 legacy 镜像已删除；
- AMSI Provider 键、CLSID 已删除。

仍存在但不注册/不加载：

- `C:\Windows\System32\drivers\DreamAVKernel.sys`：服务删除后文件仍在，
  ACL 拒绝删除；哈希与当前 Release 包一致，**未加载**；
- 早期 staged Driver Store 包：`oem192.inf`（Kernel 0.13.6）、
  `oem193.inf`（Filter 0.15.2）、`oem194.inf`（Kernel 0.13.7），均非活动服务；
- `%ProgramData%\DreamAV\AMSI\DreamAVAmsiProvider.dll`：Provider 已卸载，
  文件因当前进程加载未删。

这些残留不影响“服务/驱动未加载”的结论；如果要求完全清空，应在重启后删除
AMSI 副本，并用 `pnputil /delete-driver <oem>.inf /uninstall` 删除 staged 包，
再核对 `DreamAVKernel.sys` 的 ACL/占用。

## 7. 本轮同时修复

- `dreamav/amsi.py`：AMSI 文本内容 UTF-16LE/BE → UTF-8 归一化，新增
  `tests/test_amsi_encoding.py`；避免 PowerShell 真实宿主路径漏检。
- `amsi/install-amsi.ps1`：`regsvr32` 改用 `Start-Process -Wait -PassThru`；
  原先 GUI 进程的 `$LASTEXITCODE` 为空会被误判为失败。
- `driver/install-test.ps1`、`driver/uninstall.ps1`：`rundll32` 同样改为
  `Start-Process`；`uninstall.ps1` 补 UTF-8 BOM，修复 PowerShell 5.1 把
  无 BOM UTF-8 中文按 ANSI 解析导致的语法错误。
- WFP 卸载路径：INF 没有 `DefaultUninstall`，文档明确改为
  `sc delete` + `pnputil /delete-driver`，不再假装 INF 能卸载。

## 8. 证据

原始日志与状态在
[`evidence/elevated_validation_20261212/`](../evidence/elevated_validation_20261212/)：

- `amsi_install.log` / `amsi_uninstall.log` / `amsi_broker.stderr.log`
- `amsi_host_test.summary.json`、`probe_benign.host.log`、`probe_malicious.host.log`
- `r0_kernel.log` / `r0_kernel.status.json`
- `r0_filter.log` / `r0_filter.status.json`
- `wfp_install_probe.log` / `wfp_run.log` / `wfp_run.status.json`
- `cleanup2.log` / `cleanup3.log` / 服务键备份

## 9. 不能宣称的事

- 不能宣称获得 PPL、ELAM、ETW-TI 或 WHQL；测试签名不授予这些级别。
- 不能宣称 AMSI 已持久部署：broker 仍是前台进程，测试后 Provider 已卸载。
- 不能宣称 WFP 已能阻断：只验证了加载/状态/空策略分类，没有提交规则或做压力。
- 不能宣称 R0 已能防住真实凭据窃取：只验证了 LSASS 登记/清除，未做非管理员
  终止/读取复测，也未做 Driver Verifier、死锁、蓝屏或性能验收。
- 不能把“驱动加载成功”等同于“和卡巴斯基同级”。
