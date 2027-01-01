# R0 首次真机加载验证（2026-12-11，test signing）

> 2026-12-12 复测：控制驱动 0.13.7、过滤器 v9、WFP 1.1.0/ABI 2 均完成一次加载验证，
> 测试后已删除服务；当前 `DreamAVKernel.sys` 镜像残留但未加载，Filter/WFP 镜像与包已删。
> 以 [`ELEVATED_VALIDATION_20261212.md`](ELEVATED_VALIDATION_20261212.md) 为准。
> 0.13.8 的内核内存扫描已于 2026-12-12 23:26 另做一次加载验证，见
> [`KERNEL_MEMORY_PROTECTION.md`](KERNEL_MEMORY_PROTECTION.md)。

> 本机 Secure Boot=Off、`testsigning=Yes`（用户确认当前是测试模式，分发不重要）。
> 目标：把「源码里有驱动」变成「真机加载并验证过」。全程可回滚：只注册 demand-start
> 服务，验证后已 `sc stop` 两个驱动；没有改 boot 配置。

## 1. 构建与签名

```text
driver\build.ps1 -Configuration Release        → bin\x64\Release\DreamAVKernel.sys (37,832 B)
driver\build-filter.ps1 -Configuration Release → bin\x64\Release\DreamAVFilter.sys (23,496 B)
```

- 两个 `.sys` 与 `.cat` 均由仓库 `dreamav.pfx` 签名，`Get-AuthenticodeSignature` = **Valid**；
  证书（thumbprint `312BB916…E3B8BD`）导入 `LocalMachine\My` 并信任到 `Root` + `TrustedPublisher`。
- 修复：`driver/*.ps1` 有 3 个文件缺 UTF-8 BOM，PowerShell 5.1 按 ANSI 解析中文会报语法错误
  （`install-filter-test.ps1` 首次执行直接失败）。已给 `driver` 下所有 `.ps1` 补 BOM。

## 2. 内核控制驱动（DreamAVKernel）

| 项目 | 实测结果 |
|---|---|
| 服务 | 已注册 demand-start；`sc start` → **RUNNING**（exit 0，无蓝屏） |
| 控制设备 | `\\.\DreamAVKernel` 可打开；status 返回 `protocol_version=1, driver_version=3334, mode=monitor` |
| 订阅 | 注册表/进程规则 0 条；事件队列 58 条；image audit **callback_registered=true**；thread audit **callback_registered=true** |
| 句柄防护 | `protection-mode enabled` → `object_callbacks_registered=true`；`add-protected-process <pid>` → `protected_processes=1`、`handle_access_reduced` 计数递增（2→4） |
| 设备权限 | **非管理员打开设备 = 拒绝访问**；R0 CLI 必须在管理员上下文下用（GUI 直连会失败） |

### 已发现的问题（下一步修）

1. **映像/线程审计队列太小**：`max_events=64`，实测 `queued=64, dropped=444`。真机全局
   映像/线程事件量远超 64，必须扩容或改成聚合计数，否则审计几乎全是丢弃。
2. **句柄防护是否真的拒绝终止，还没被证明**：本次从**管理员**进程 `OpenProcess(PROCESS_TERMINATE)`
   仍拿到句柄（两次 handle 非 0），但 `handle_access_reduced` 在递增，说明回调被触发；
   需要用**非管理员**调用方复测，并明确"削减哪些 access bits / 是否豁免同用户"。
3. **控制设备仅管理员可打开**：R3 GUI/服务若要用 R0，需要一个以 SYSTEM 运行的小 broker
   （或调整设备 ACL + 能力校验），不能指望普通用户进程直连。

## 3. 文件微过滤器（DreamAVFilter）

| 项目 | 实测结果 |
|---|---|
| 安装 | INF + catalog 安装成功（DriverStore），服务 dreamavfilter 注册 |
| 挂载 | `fltmc filters` 出现 `DreamAVFilter`，高度 **328800**（WdFilter 328010 / wesp 329500 之间） |
| 事件 | FilterManager 事件 ID 6「已成功加载并注册到筛选器管理器」 |
| 端口 | `\DreamAVFilterPort` 可连接：`r0 filter-probe → {"available": true}` |
| 告警 | ID 11「不支持绕过 IO」（feature flags 0x7，属正常提示） |

### 已发现的问题

**`r0 file-events` 在真机上阻塞不返回**（测试脚本等 90s 未输出，最后被清理脚本杀掉）。
下一步要查：过滤器的同步/缓冲读取协议是否需要 broker 先连接、或 CLI 的读取循环缺少
超时/结束条件；这直接影响 `file-broker` 与门控功能是否可用。

## 4. 收尾状态

- 两个驱动都已 **STOPPED**（服务保留为 demand-start，不随开机启动），证书信任保留。
- 重新加载：

```powershell
# 管理员
sc.exe start DreamAVKernel
fltmc load DreamAVFilter            # 或 sc start DreamAVFilter
python -m dreamav r0 status
python -m dreamav r0 filter-probe
# 停止
sc.exe stop DreamAVKernel
sc.exe stop DreamAVFilter
```

- 日志：`artifacts/packtest/driver_install2.log`、`driver_start_kernel.log`、
  `driver_functional.log`、`driver_cleanup.log`。

## 5. 结论

**内核层第一次真机跑通**：控制驱动能加载、设备可读写、四类回调（注册表/进程/映像/线程）
注册成功、Ob 回调在句柄打开时被触发（计数可见）；minifilter 能挂载并有端口。距离
"能拦截"还差三件事：非管理员调用方复测句柄防护、修 `file-events` 阻塞、控制设备
的权限/broker 设计。这些现在都有了可复现的真机环境，不再是静态推断。
