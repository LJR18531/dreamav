# DreamAV 0.37.1（2026-12-18）

主题：内核驱动 Win10 兼容与安全收敛（0.13.15）、Anvil-SAMS 适配加固、进程注入防御
与误报收敛、告警处置与审计日志完善；网络控制接入 DreamAVWfp 1.2.0。

版本：DreamAV **0.37.1**；DreamAVKernel **0.13.15**（`0x00000D0F`，协议版本 1）。

## 1. 内核驱动 Win10 兼容与安全

### 1.1 移除仅 Win10 2004+ 导出的 `ExAllocatePool2`

- `ExAllocatePool2` 自 Windows 10 2004（build 19041）才导出；驱动若导入它，在
  Win10 1507/1607/1809/1909 上会因缺少导入而无法加载。
- 四个驱动（`DreamAVKernel` 7 处、`DreamAVFilter` 2 处、`DreamAVGuard` 2 处、
  `DreamAVWfp` 2 处）全部改用 `ExAllocatePoolWithTag(NonPagedPoolNx / PagedPool, ...)`，
  并按 `ExAllocatePool2` 的零初始化语义在需要处显式 `RtlZeroMemory`；
  源文件顶部用注释说明为何保留旧池 API 并局部抑制 C4996 弃用警告。
- 重新构建后 `dumpbin /imports DreamAVKernel.sys` 已无 `ExAllocatePool2`；导入的
  `PsGetProcessCreateTimeQuadPart`、`KeQuerySystemTimePrecise`、`ExAcquirePushLockExclusiveEx`、
  `CmCallbackGetKeyObjectIDEx`、`BCrypt*` 等均为 Win10 RTM 起存在的内核接口。

### 1.2 停止修改 EPROCESS 私有字段 / 调用未公开内核例程

`SelfProtection.c`（self-PPL 0x31/7/7）与 `Thread.c`（内核线程终止）改为**保留 ABI 的
安全桩**：

- 两个 IOCTL 的输入/输出结构、长度与编号保持不变；`DREAMAV_IOCTL_SET_SELF_PROTECTION`、
  `GET_SELF_PROTECTION`、`TERMINATE_THREAD` 均返回 `Output->NtStatus = STATUS_NOT_SUPPORTED
  (0xC00000BB)`，`applied=false` / `terminated=false`，不再解析 `ntoskrnl` 私有符号、不再
  定位/改写 `EPROCESS.Protection`、`SignatureLevel`、`SectionSignatureLevel`。
- 原因：这些字段偏移随 Win10 版本/补丁变化，直接写入会被 PatchGuard 判为内核篡改而
  BSOD；未公开例程也不保证跨版本存在。0.13.14 的这套实现在“驱动 Win10 兼容与安全”
  目标下不可接受。
- `DriverEntry` 中 `DreamAVObjectInitialize()` 失败由“忽略并继续加载”改为**失败回滚**
  （`goto exit` → `DreamAVUnload`），避免对象回调未注册却对外显示驱动正常。
- `DreamAVHashFile` 的 `InitializeObjectAttributes` 显式转换为 `PUNICODE_STRING`，消除
  C4090 编译告警；Release 构建 0 警告、0 错误。
- 版本同步：`Protocol.h` `0x00000D0F`、`DreamAVKernel.inf` `DriverVer=12/18/2026,0.13.15.0`
  与 `DreamAVPackageId=DreamAVKernel-0.13.15`、`driver/build.ps1`、`driver/install-test.ps1`、
  `dreamav/r0/client.py`（`DRIVER_VERSION = 0x00000D0F`）。

### 1.3 用户态客户端与 Guard 的显式降级

- `R0Client.version()` 能力位：
  - `self_protection = bool(0x00000D0A <= v < 0x00000D0F)`（0.13.15 起为 `false`）；
  - `thread_terminate = bool(0x00000D09 <= v < 0x00000D0F)`（0.13.15 起为 `false`）；
  - 新增 `self_protection_ioctl = bool(v >= 0x00000D0A)`，表示 IOCTL 编号/结构仍在
    （旧调用方能拿到明确的 `STATUS_NOT_SUPPORTED`，不是 `ERROR_INVALID_FUNCTION`）。
  - ≤ 0.13.14 的能力语义保持不变。
- `Guard`：
  - `_self_ppl_driver_support()` 先看 `client.version()`；驱动返回 `STATUS_NOT_SUPPORTED`
    时同样判定为不支持；
  - `self_ppl` 状态变为 `requested=true / supported=false / applied=false / active=false`，
    `error` 写明“0.13.15 已移除对 EPROCESS 私有字段的修改”，启动 `warnings` 增加一条
    “self-PPL 未启用：…”；
  - watchdog `_verify_r0_self_protection()` 不再复核/重试/报错 self_ppl；关键进程句柄
    保护、漏洞驱动策略、R0 block 模式、注册表写前规则等其余 R0 自保护照常复核；
  - `stop()` 不再对不支持的驱动调用 `set_self_protection(False)`。
- **影响**：ETW-TI sidecar 依赖 self-PPL 才能启用 VmLogging 并接收事件；0.13.15 下
  sidecar 会以 `self-PPL enable failed` 退出（`etw_ti=on` 时 Guard 明确告警不可用），
  不会伪装成已启用。内核线程终止同样不可用，内存防护仍走内核扫描 + R3 用户态终止回退。

### 1.4 驱动真机验证（Windows 11 26200，测试签名）

- 构建：`driver/build.ps1 -Configuration Release`
  - `DreamAVKernel.sys` 版本 `0.13.15`，大小 48,584 字节，
    SHA-256 `D004E28394D137A785EDC6A4D7BAD611170DBB719658C823D481C4722AA457DB`，
    `integrity_check=true`、`signed=Valid`（与 INF 目录一起签名）。
- 安装：`driver/install-test.ps1 -Configuration Release -Start`
  - 服务 `DreamAVKernel` **Running**，`ImagePath=\SystemRoot\system32\DRIVERS\DreamAVKernel.sys`，
    `DreamAVPackageId=DreamAVKernel-0.13.15`；已安装 `.sys` 与构建输出 SHA-256 一致。
- `tools/kernel_compat_probe.py`（管理员真机，`evidence/guard_driver/kernel_compat_20261218.json`，
  `ok=true`）：
  - `driver_version_text=0.13.15`、`self_protection=false`、`thread_terminate=false`、
    `self_protection_ioctl=true`、`driver_hash_unlimited=true`；
  - `set_self_protection(true)` / `self_protection_status()` / `terminate_thread(...)` 均
    `ntstatus=0xC00000BB (3221225659)`，`applied=false` / `terminated=false`；
  - 对象回调已注册（`object_callbacks_registered=true`、`callback_status=0`）；
    受保护进程 `add → protected_processes=1`、`clear → 0` 正常。
- `tools/kernel_compat_guard_probe.py`（管理员真机，配置 `self_ppl=true` +
  `key_process_protection=true`，`evidence/guard_driver/kernel_compat_guard_20261218.json`，
  `ok=true`）：
  - Guard 正常启动；`status().self_ppl = {requested:true, supported:false, applied:false,
    active:false, error:"…0.13.15…"}`；`warnings` 含“self-PPL 未启用”；
  - 2 轮 watchdog 后：`r0_self_guard.checks=2`、`components.key_process.checks=2`、
    `components.self_ppl.checks=0`、`last_error=""`、`last_reapplied=[]`；
    无 `system/self_ppl` 或 `system/failed` 事件；`key_process_protection.active=true`；
  - `stop()` 正常返回。
- 其余三个驱动：`DreamAVFilter` 完整构建 + 签名 + catalog 通过
  （SHA-256 `A27E62F91585D4384473DF6F7F45F7D42BA6EF7CAD324670AE905BE63923C719`）；
  `DreamAVGuard`、`DreamAVWfp` 的 `.sys` 编译通过（`build-wfp.ps1` 在两者上的 INF/打包
  阶段仍会报既有脚本错误，本轮未改该脚本链路；WFP 驱动注册逻辑由网络任务单独更新）。
- **未在 Win10 主机实测**：本机是 Windows 11 26200；Win10 1507–22H2 的兼容性依据
  “导入表无 2004+ 符号 + 只用 Win10 RTM 起存在的 API”得出，建议在目标 Win10 版本做一次
  加载冒烟。驱动仍为测试签名，只能在开启 test signing 的隔离机加载。

## 2. Anvil-SAMS 适配加固

`dreamav/scan/sams.py`：

- 输入边界：`pattern_id` 必须是唯一 `uint32`；空 pattern、非 `bytes`、values/masks
  长度不一致、pattern 数 >100,000、token 数 >8,000,000 均拒绝；`search(capacity)` 上限
  1,000,000，避免超大 `ctypes` 数组分配。
- 掩码位图：任意 8 位 mask 都按“只枚举 don't-care 位”生成 256 位允许集合（此前只对
  0xFF/0x00/半字节正确），并缓存 `(value&mask, mask)` 结果。
- 句柄生命周期：`search`/`close` 使用锁互斥，避免 `AnvilSamsDestroy` 与并发查询的
  释放后使用；`__del__` 安全兜底。
- 返回值校验：`AnvilSamsSearch` 负值抛错；命中 `length==0`、负起点或 `position>=len(data)`
  视为 DLL 返回非法数据并抛错（调用方 `peid._scan_sams` 捕获后自动退回 Aho-Corasick）。
- `_load()` 同时捕获 `OSError` 与 `AttributeError`：缺少新导出符号的旧 DLL/异架构 DLL
  也必须降级到锚点实现，不向首次调用抛异常；AVX2 探测缓存一次。
- `tools/anvil-sams/build.cmd`：用 `vswhere` 定位 VS（不再写死路径）、校验 DLL 导出。

验证：

- `tests/test_sams_backend.py`：**9 passed**（字面量/半字节/任意掩码/全通配/空输入/
  capacity 截断/非法输入/容量硬上限）。
- `tools/test_peid_parity.py --quick`：**PASS**，68 个 ≥4096 字节真实文件、230 项逐字段
  比对 0 差异（28 个命中文件、138 条命中），含合成边界用例；旧/新实现耗时保持
  843×–1309× 加速。

## 3. 进程注入防御、误报收敛、告警处置与日志

### 3.1 关联引擎（`dreamav/guard/correlator.py`）

- **PID 复用防护**：ETW-TI 关联会话键从 `(caller_pid, target_pid)` 改为
  `(caller_pid, calling_create_time, target_pid, target_create_time)`，会话内步骤按时间
  顺序输出；同一 PID 的不同进程实例不会拼接证据。
- **自访问排除**：`calling_pid == target_pid` 的 ETW-TI 事件直接忽略，不再把进程访问
  自身当作跨进程注入/凭据访问。
- **误报收敛**：
  - `lsass.exe` 只有 `read` 阶段命中 `corr.lsass_access`（critical 96，T1003.001）；
    其他阶段改走各自的行为证据判断；
  - 单独的远程 APC（`corr.apc_injection`）与远程线程上下文修改（`corr.thread_hijack`）
    从 high/84 下调为 **medium/65**（T1055.004 / T1055.003），减少线程池/调试器等正常
    跨进程操作的误报；仍然保留事件与 T1055 技术标注；
  - 写入/映射 + APC/上下文 的 `corr.injection_chain`（critical 94）与
    alloc+write 的 `corr.injection_stage`（high 86）保持不变；
  - 去重键包含双方创建时间，PID 复用后的新进程不会被旧进程的去重窗口吞掉。

### 3.2 Guard 处置前身份核对（`dreamav/guard/core.py`）

- 新增 `_correlation_identity_matches(hit)`：用 `psutil.Process(pid).create_time()` 与
  ETW-TI 上报的 ISO 创建时间（`_parse_ti_time`）比对（±1 ms）；任一进程已退出、缺少
  创建时间或身份不符都返回 false。
- `corr.injection_chain` 的自动处置（`_act_on_correlation` 的挂起/结束）与
  `_maybe_r0_block` 的 R0 阻止，只有在身份核对通过后才执行；核对失败时发
  `threat/cancelled`（info）说明“无法核对注入关联的源进程与目标进程身份，未自动处置”，
  不再对可能已复用的 PID 执行处置。
- 非注入链的 LSASS 读取告警仍按原策略处置；`_act_on_correlation` 保留其 2 s 容差 PID
  复用检查。
- ETW-TI 单项事件补齐 `calling_process / target_process / calling_create_time /
  target_create_time / confidence="observed-operation"` 字段；全局 60 条/分钟限流从
  静默丢弃改为首次和第 25 条倍数发 `threat/overflow` 摘要（带 `suppressed_total`）。

### 3.3 审计日志（`dreamav/guard/audit.py`）

- 写线程空闲 0.5 s 也会 `flush`，异常退出前已入队事件不再滞留在用户态缓冲区。
- `_written` 只在写入+flush 成功后递增；写入发生 `OSError`/`UnicodeError` 时
  `_write_errors += 1`、`_dropped += len(lines)`，并关闭失效句柄，后续写入可重新打开，
  不再对坏句柄无限重试。
- 轮转不再先删除 `.1` 备份（`os.replace` 原子覆盖），轮转失败计入 `_write_errors` 且
  不清零 `_size`；`close()` 的句柄关闭失败计入 `_write_errors`。
- `reopen()`/`close()` 用 `_lifecycle_lock` 串行化；旧写线程仍存活时拒绝 reopen，
  避免双写线程同时写同一文件。
- `important` 过滤把 `kind=threat` 与 `kind=memory` 纳入必留盘类型：ETW-TI 单项事件与
  注入关联告警即使处置动作为 `observed`/`cancelled` 也不会被过滤。

### 3.4 测试

- `tests/test_correlator.py`（+14 行）：注入证据不跨目标/PID 实例合并、PID 复用开启新会话。
- `tests/test_guard_audit.py`（+39 行）：`important` 模式保留 threat 事件、
  `reopen()` 在旧写线程仍存活时被拒绝且收尾后可重新打开继续写。
- `tests/test_guard_r0_block.py`、`tests/test_guard_r0_self_guard.py`、
  `tests/test_r0_client.py`：注入链身份不符/缺少创建时间不触发 R0 阻止；
  0.13.15 不支持 self-PPL 时 Guard 跳过且不报错；`version()` 能力位 0.13.14 → 0.13.15
  的变化（含新增 `self_protection_ioctl`）。
- 写失败计数/句柄重建、轮转失败、空闲 flush 等审计日志路径经代码走查与
  `test_guard_audit.py` 原有用例覆盖，未单独为每个分支补新用例。
- 聚焦 `pytest tests/test_correlator.py tests/test_guard_audit.py
  tests/test_guard_r0_block.py tests/test_threat_intel.py tests/test_guard_memory.py
  tests/test_guard_kernel_memory.py tests/test_memory_scan.py tests/test_rules_audit.py
  tests/test_guard_self_protection.py`：**60 passed**。
- 驱动/Guard 聚焦 `tests/test_guard_r0_self_guard.py tests/test_r0_client.py
  tests/test_guard_key_process.py`：除并发任务改动中的 `test_onboarding.py` 外全部通过
  （`test_onboarding.py::test_probe_setup_combines_kernel_wfp_and_filter` 的失败来自
  并行进行的网络控制 WFP capabilities 变更，与本轮无关，最终以全量结果为准）。

## 4. 边界

- 0.13.15 起 self-PPL 与内核线程终止**不再是可用能力**（仅保留 ABI 兼容桩）；
  `docs/R0_KERNEL.md`、`docs/ACTIVE_DEFENSE.md`、`docs/TOP_TIER_DEFENSE.md` 中 0.13.10 /
  0.36.0 关于 self-PPL `0x31/7/7` 真机生效的描述均为历史记录，以本文件为准。
- 注入关联自动处置依赖 ETW-TI；ETW-TI sidecar 需要 self-PPL 才可接收 VmLogging 事件，
  0.13.15 下该事件源不可用（Guard 明确告警、不影响进程创建/文件/注册表/内存扫描）。
- 审计日志新增 flush/轮转行为仅在单元测试与常规写路径验证，未做断电/磁盘满注入演练。
- SAMS 一致性与驱动兼容性验证均在开发机完成；未在真实 Win10 主机加载 0.13.15。

## 5. 网络控制接入 DreamAVWfp 1.2.0

- 面板策略通过 WFP ALE connect / recv-accept 层处理 TCP/UDP 新连接；不逐包过滤、不覆盖
  其他 IP 协议，也不主动撤销既有连接。回环跳过面板策略；本机管理员仍可停用驱动/BFE。
- 默认拒绝用 TCP、UDP 两条 `MATCH_ALL BLOCK` 规则实现；无指定协议的面板规则也展开为
  TCP 与 UDP。CIDR 包括 `/0` 与 IPv4-mapped IPv6 地址匹配。旧版 firewall-only 状态须显式
  恢复；规则更新用 generation CAS 保留 Guard 行并核验保存指纹。
- 正常退出 DreamAV 不会撤销 WFP 策略；规则表易失，BFE 重启后的策略恢复尚未验证。
  其他 WFP provider 仍可否决 DreamAV PERMIT。驱动测试签名不是正式签名。
- 聚焦回归：`tests/test_network_control.py tests/test_onboarding.py tests/test_access_network_api.py
  tests/test_wfp.py`：54 passed。DreamAVWfp Release 构建、InfVerif、Inf2Cat、测试签名成功；
  2026-12-19 经用户授权已在本机启动 1.2.0，并核验签名映像及状态；未切换 Windows 防火墙
  或下发限制策略。详见 `docs/DRIVER_REQUIREMENTS.md` 第 10 节。
- IPv4 字节序及双栈默认拒绝连接、filter/sublayer 仲裁、安全卸载、BFE 重启恢复仍需隔离 VM 验证。
