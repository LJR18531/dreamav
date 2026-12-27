# DreamAVApiGuard 1.7.0 内核态 Hook（注册表打开 / 元数据 / 安全描述符）

> **1.8.1 补丁（2026-12-27，当前）**：wire layout 与 1.8.0 相同；`ApigSetRules`/`ApigClearRules` 的租户压缩重叠拷贝由 `RtlCopyMemory` 改为 `RtlMoveMemory`（kernel-safe overlap）。`DREAMAV_APIG_DRIVER_VERSION=0x00010801u`，客户端 `1.8.1` / `MAX_RULES=512` / `MAX_OWNER_RULES=480` / `RESERVED_RULES=32`；系统内置规则 319 条（233 block / 86 monitor），系统常驻时合作租户最多可用 193 槽。已签名构建：`DreamAVApiGuard.sys` 41,416 字节、SHA-256 `33E1A453ED8F135426D60728A5A01389BE43B11DBA7A9A3ECD103B22D9283FAD`；cat 2,946 字节、SHA-256 `45570EEB5D5034F1A0776DFBA190D0DBCB3E26D425A13E8319170D28AD026436`，未在本机安装加载。规则新增详见 `docs/KERNEL_RULES_APIGUARD_224.md` 第 22 节。

> **1.8.0 补丁（2026-12-27）**：共享规则池 256 → **512**，单租户上限 **480** 条、至少为另一租户硬保留 **32** 槽；系统内置规则 271 条（197 block / 74 monitor），系统常驻时合作租户最多可用 241 槽。`SET_RULES`/`GET_RULES` wire 尺寸扩为 **675,848 字节**（8 + 512×1320），`DREAMAV_APIG_DRIVER_VERSION=0x00010800`，客户端 `1.8.0`/`MAX_RULES=512`/`MAX_OWNER_RULES=480`/`RESERVED_RULES=32`；客户端 `set_rules` 改按实际规则数发送前缀（`8+N×1320`），旧 256 槽驱动在客户端/合作网关被版本冲突拒绝。驱动签名构建成功（SHA-256 `576D3AFCF7AF709821AB7DD071A83445F6E3406E63E7BDEE8ED4FA5629F4B1E2`，41,416 字节；cat 2,946 字节），未在本机安装加载。规则新增详见 `docs/KERNEL_RULES_APIGUARD_224.md` 第 21 节。

> **1.7.3 补丁（2026-12-27）**：`ApigCharEqual`（`ApigWildcardMatch` 的字符比较函数）增加单向路径分隔符匹配：规则中的反斜杠 `\` 同时匹配文本中的 `/`，修复 Win32 命令行/image 路径用正斜杠书写（如 `mshta C:/Users/Public/evil.hta`、`regsvr32 //server/share/x.dll`）绕过反斜杠路径规则的缺陷；规则中的 `/` 不匹配 `\`，所以 `auditpol.exe */clear*` 等开关规则不会误命中 `C:\clear-backup.csv`。规则包新增 regsvr32/rundll32 远程 UNC 阻断，并将 kernel_image Public/Downloads 的 kernel+user 成对规则融合为 `value=""` 单条，释放 2 槽。`DREAMAV_APIG_DRIVER_VERSION=0x00010703`，客户端 `1.7.3`，INF `DriverVer=12/27/2026,1.7.3.0` / 包标记 `DreamAVApiGuard-1.7.3`，已重新签名构建（SHA-256 `9A74BE406E4FB0F4D4DFE19C2A6BB3F99493F9CB620141C85F411F3E6CBEEA3F`，41,416 字节；cat 2,946 字节），未在本机安装加载。详见 `docs/KERNEL_RULES_APIGUARD_224.md` 第 20 节。

> **1.7.2 补丁（2026-12-27）**：`ApigFindProcessCreateRule` 原先只把 `CreateInfo->CommandLine` 拷贝进 260 字符缓冲区再匹配，命令行超过 260 字符时恶意参数（如长填充后的 `-enc`）会被截断绕过。现改为直接接收 `PCUNICODE_STRING CommandLine`，匹配 `CommandLine->Buffer` 与 `CommandLine->Length / sizeof(WCHAR)` 的完整长度；事件输出仍只截断拷贝 260 字符，并延后到 `matchCount > 0` 才拷贝以降低未命中热路径开销。`DREAMAV_APIG_DRIVER_VERSION=0x00010702`，客户端 `1.7.2`，INF `DriverVer=12/27/2026,1.7.2.0` / 包标记 `DreamAVApiGuard-1.7.2`，已重新签名构建（SHA-256 `B68C271F84EF805D94B9EB82EFC4FDCD98489692AB10F2AC0B021AFFEF41FA70`，41,416 字节），未在本机安装加载。详见 `docs/KERNEL_RULES_APIGUARD_224.md` 第 19 节。

> **1.7.1 补丁（2026-12-26）**：`ApigFindProcessRule` 新增 `DesiredAccess` 入参，匹配时跳过与请求访问权限无交集的规则并继续扫描同租户后续规则，消除零交集规则遮蔽；ABI 1 / wire layout / 6 类回调不变。`DREAMAV_APIG_DRIVER_VERSION=0x00010701`，客户端 `1.7.1`，INF `DriverVer=12/26/2026,1.7.1.0` / 包标记 `DreamAVApiGuard-1.7.1`，已重新签名构建（SHA-256 `62F7C50CFBA7E81648B13284CBDECC541F22BE4B965F42D1A08A85715F05D79B`），未在本机安装加载。详见 `docs/KERNEL_RULES_APIGUARD_224.md` 第 14 节。

> 适用版本：`DreamAVApiGuard.sys` `1.7.0`（ABI 1，wire layout 与 1.4.0/1.5.0/1.6.0 完全一致）、Python 客户端 `dreamav/r0/api_guard_client.py`、主程序规则包与行为链、合作加载器事件归一化。
> 本轮“内核 Hook”仍全部基于 Windows 公开文档化的内核通知回调（`CmRegisterCallbackEx`），**不使用** SSDT/KiServiceTable/ntoskrnl 热补丁，不绕过 PatchGuard/HVCI。

## 1. 设计目标与边界

- 在既有 `CmRegisterCallbackEx` 注册表回调内新增 3 个通知处理，让主程序与合作方可以用自定义规则对注册表打开、键元数据修改、安全描述符查询做 monitor 或 block：
  - `RegNtPreOpenKey` / `RegNtPreOpenKeyEx` → `open_key`（`0x8000`），事件 `OriginalAccess/AppliedAccess` 记录 `DesiredAccess` 与最终访问权限；
  - `RegNtPreSetInformationKey` → `set_information_key`（`0x10000`）；
  - `RegNtPreQueryKeySecurity` → `query_security`（`0x20000`）。
- **严格 opt-in**：`REG_OP_ALL=0x7FF` 仍只表示 1.5.0 的写入/生命周期操作，`operations="all"` / 缺省不会打开 1.7.0 元数据写入与安全描述符读取钩子，也不会捕获 `open_key`；必须显式写 `open_key` / `set_information_key` / `query_security`（或 `read_all` / `access_all` / `audits` 别名）。
- **默认规则零只读审计位**：`g_ApigRegistryQueryRuleCount` 的语义从“查询规则数”扩展为“所有只读审计规则数”（统计操作位与 `REG_OP_READ_AUDIT_MASK=0x2F800` 有交集的 registry 规则）。没有任何只读审计规则时，`open_key`、`query_key/query_value/enumerate_*`、`query_security` 在路径解析与规则扫描前直接返回 `STATUS_SUCCESS`，避免系统读热路径开销；默认内置规则下该计数为 0。
- **默认内置规则仍 224 条**（block 57 / monitor 167），没有默认打开 `open_key` 或 `query_security`：
  - block 57：`process_access 2` + `registry 18` + `process_create 37`；
  - monitor 167：`process_access 24` + `registry 92` + `process_create 43` + `kernel_image 4` + `thread_create 4`；
  - 新增 3 条 `_REGISTRY_METADATA_BLOCK` block 规则（`HKLM\SAM*`、`HKLM\SECURITY*`、`HKLM\SYSTEM*`，`operations=["set_information_key"]`，`value="*"`），移除 3 条低价值 Office 16 安全策略 monitor（`HKCU\Software\Microsoft\Office\16.0\Excel|Word|PowerPoint\Security`）。
- 不新增规则类型槽（仍 5 个：`process_access / registry / process_create / kernel_image / thread_create`），不改变 ABI、wire layout、6 类回调或 256 条共享规则池。

## 2. 驱动协议与新增操作（1.7.0）

| 项目 | 值 |
| --- | --- |
| `DREAMAV_APIG_DRIVER_VERSION` | `0x00010700`（`1.7.0`） |
| ABI / wire layout | `1`；所有结构体大小与 1.4.0/1.5.0/1.6.0 一致（`RULE=1320`、`SET_RULES=337928`、`GET_RULES=337928`、`EVENT=1608`、`EVENTS_OUTPUT=25736`、`VERSION=32`、`STATUS=88`） |
| 回调位 | 6 类不变：`process_handle=1`、`thread_handle=2`、`registry=4`、`process_create=8`、`image_load=0x10`、`thread_create=0x20`；`CB_ALL=0x3F` |
| 1.5.0 写入/生命周期操作位 | `set_value=0x1`、`delete_value=0x2`、`create_key=0x4`、`delete_key=0x8`、`rename_key=0x10`、`set_security=0x20`、`restore=0x40`、`load_key=0x80`、`unload_key=0x100`、`replace_key=0x200`、`save_key=0x400`；`REG_OP_ALL=0x7FF` |
| 1.6.0 只读查询/枚举位 | `query_key=0x800`、`query_value=0x1000`、`enumerate_key=0x2000`、`enumerate_value=0x4000`；`REG_OP_QUERY_MASK=0x7800` |
| 1.7.0 新增操作位 | `open_key=0x8000`、`set_information_key=0x10000`、`query_security=0x20000` |
| 掩码常量 | `REG_OP_READ_AUDIT_MASK=0x2F800`（查询/枚举 + open_key + query_security）、`REG_OP_VALID_MASK=0x3FFFF`、`REG_OP_ALL=0x7FF`（不变） |
| 规则类型槽 | 仍为 5 个；新操作复用 `registry` 类型与同一规则池 |
| 规则池/事件环 | 仍为 256 条共享池、2 租户、每租户 64 条事件 |

### 2.1 注册表通知映射

`ApigRegistryCallback` 在同一 `CmRegisterCallbackEx` 回调中新增：

| 通知 | 操作位 | `target` | `original_access` / `applied_access` | `extra` | 可阻断 |
| --- | --- | --- | --- | --- | --- |
| `RegNtPreOpenKey` / `RegNtPreOpenKeyEx` | `OPEN_KEY`（0x8000） | 打开目标键完整路径 | `DesiredAccess` / monitor 或 would-block 时等于 `DesiredAccess`，实际 block 时为 `0` | 空 | 是（pre-notify 返回 `STATUS_ACCESS_DENIED`） |
| `RegNtPreSetInformationKey` | `SET_INFORMATION_KEY`（0x10000） | `info->Object` 键路径 | 0 / 0（既有语义不变） | 空 | 是 |
| `RegNtPreQueryKeySecurity` | `QUERY_SECURITY`（0x20000） | `info->Object` 键路径 | 0 / 0（既有语义不变） | 空 | 是 |

- 与 1.4.0~1.6.0 相同：`info == NULL` 或对象为空时直接返回 `STATUS_SUCCESS`；路径与调用方解析仍走 `ApigRegistryObjectPath` / `ApigGetProcessImagePath` 等既有逻辑。
- 快速返回条件改为 `(operationBit & DREAMAV_APIG_REG_OP_READ_AUDIT_MASK) != 0 && g_ApigRegistryQueryRuleCount == 0`；`ApigRecalcRuleCountsLocked` 以 `READ_AUDIT_MASK` 统计。默认规则不包含任何只读审计位，因此系统全局 `RegOpenKeyExW`/`NtQueryKeySecurity` 等读路径只多一次全局变量判断。
- 规则校验继续使用 `REG_OP_VALID_MASK=0x3FFFF`；未知操作名或超过该掩码的位被客户端与驱动拒绝。

### 2.2 `open_key` 相对路径修复（实机关键点）

- 实机发现：`RegOpenKeyW/RegOpenKeyExW`、Python `winreg.OpenKey` 在通过根键句柄打开子键时，向 `RegNtPreOpenKeyEx` 传入的 `CompleteName` 是**相对路径**（例如 `Software\DreamAVApiGuardMeta_<pid>`），不是以 `\` 开头的绝对路径；而此前实现仅设置 `rawKeyName = info->CompleteName`、`keyObject = NULL`，相对名直接作为键路径参与规则匹配，无法命中 `HKU\S-1-5-...\*`/`\Registry\User\...\*` 规则，因此表现为“`open_key` 没有事件”。
- 1.7.0 修复：`RegNtPreOpenKeyEx` 设置 `keyObject = info->RootObject`，通用路径拼装逻辑先通过 `CmCallbackGetKeyObjectIDEx` 取得 `RootObject` 的完整原生路径（例如 `\REGISTRY\USER\S-1-5-...`），再拼接相对 `CompleteName`，得到完整原生键路径用于规则匹配与事件展示；绝对路径 `CompleteName`（如直接调用 `NtOpenKey`）仍按原逻辑直接复制，不会被错误拼接。
- 验证：修复后 `RegOpenKeyW`、`RegOpenKeyExW`、`winreg.OpenKey` 以及直接 `NtOpenKey/NtOpenKeyEx` 均能产生 `open_key` 事件，`target` 为 `HKU\S-1-5-21-...\Software\DreamAVApiGuardMeta_<pid>`，`target_native` 为对应 `\Registry\User\...` 路径。

## 3. 客户端、规则包、行为链与合作加载器接入

- `dreamav/r0/api_guard_client.py`：`DRIVER_VERSION=0x00010700` / `DRIVER_VERSION_TEXT="1.7.0"`；新增 `REG_OP_OPEN_KEY=0x8000`、`REG_OP_SET_INFORMATION_KEY=0x10000`、`REG_OP_QUERY_SECURITY=0x20000`、`REG_OP_READ_AUDIT_MASK=0x2F800`、`REG_OP_VALID_MASK=0x3FFFF`；`REG_OP_NAMES` 与 `REG_OP_VALUES` 新增 `open_key/set_information_key/query_security`，并增加 `read_all` / `access_all` / `audits` 别名指向 `0x2F800`；`REG_OP_ALL` 保持 `0x7FF`。
- `dreamav/guard/apiguard_rulepack.py`：内置 224 条（block 57 = process_access 2 + registry 18 + process_create 37；monitor 167 = process_access 24 + registry 92 + process_create 43 + kernel_image 4 + thread_create 4）；新增 `_REGISTRY_METADATA_BLOCK` 3 条 `set_information_key` block 规则（`HKLM\SAM*`、`HKLM\SECURITY*`、`HKLM\SYSTEM*`）；移除 3 条低价值 Office 16 安全策略 monitor；新增导出 `REGISTRY_ACCESS_AUDIT_MONITOR_RULES`（2 条显式 opt-in monitor 预设：`HKLM\SAM\SAM\Domains\Account*` 与 `HKLM\SECURITY\Policy\Secrets*`，`operations=["open_key","query_security"]`）；既有 `REGISTRY_QUERY_MONITOR_RULES` 仍为 4 条（1.6.0 预设不变）。
- `dreamav/guard/kernel_api_guard.py`：注册表操作映射新增 `open_key→NtOpenKey`、`set_information_key→NtSetInformationKey`、`query_security→NtQuerySecurityObject`；`open_key` 事件的 `original_access`/`applied_access` 原样进入 API 调用对象，其他注册表操作仍为 0。
- `dreamav/api_guard.py` 与 Rust `rust/dreamav-core/src/apiguard.rs`：
  - API 归一化新增别名：`ntopenkey`/`zwopenkey`/`ntopenkeyex`/`zwopenkeyex`/`ntquerysecurityobject`/`zwquerysecurityobject`/`reggetkeysecurity`/`regopenkeya`/`regopenkeyw`/`regopenkeyexa`/`regopenkeyexw` 归为 `registry_query`（只读 benign，不触发写入类行为链）；`ntsetinformationkey`/`zwsetinformationkey` 归为 `registry_set`。
  - Python 与 Rust 的 `SUPPORTED_API_NAMES` / `API_OPERATIONS` 同步上述规范名与别名；Rust 行为链对 `registry_query` 与 Python 一致按只读放行。
- `dreamav/partner/backend.py`：`_API_GUARD_REG_OPS` 增加 `0x8000 open_key`、`0x10000 set_information_key`、`0x20000 query_security`，归一化对象 `operation_names` / `operation_name` 正确解码，混合位顺序与既有位保持稳定。
- `dreamav/partner/drivers.py`、`templates.py`：API Guard 版本能力、规则 operations 说明与事件说明更新为 1.7.0（注册表打开/元数据/安全描述符 Hook）。

## 4. 构建、实机升级与验证（2026-12-26）

- 签名构建：`driver\build-api-guard.ps1 -Configuration Release`（WDK 17.0；InfVerif/Inf2Cat 通过；`.sys` / `.cat` 签名 `Valid`）。
  - `bin\x64\Release\DreamAVApiGuardPackage\DreamAVApiGuard.sys`  
    SHA-256：`CE5B32E3C54140E0E6A3E26C109CBD3B5E39CF5349B4E21379295C68731F2975`（40,904 字节）
  - INF：`DriverVer=12/26/2026,1.7.0.0`，包标记 `DreamAVApiGuard-1.7.0`。
- 本机 UAC 提权升级安装：`driver\install-api-guard.ps1 -Configuration Release -Start` 将 `DreamAVApiGuard-1.7.0` 原地升级；服务 `DreamAVApiGuard` 状态 `RUNNING`（StartType Manual）；`C:\Windows\System32\drivers\DreamAVApiGuard.sys` SHA-256 与包一致。
- 设备只读探针：`available=True`、`driver_version=1.7.0`、`driver_version_code=67328 (0x10700)`、`callback_mask=63 (0x3F)`，6 项回调 `['process_handle', 'thread_handle', 'registry', 'process_create', 'image_load', 'thread_create']` 不变。
- 实机测试（管理员，`DREAMAV_LIVE_API_GUARD=1 pytest tests/test_kernel_api_guard_live.py -q`）：**16 passed in 3.12s**：
  - 既有 15 项（1.1.0~1.6.0：版本/回调、注册表 monitor/block、查询/枚举、Hive 保存/加载/卸载/替换/重命名/恢复、进程/线程句柄、复制句柄、进程创建、路径、锚点、合作网关、多租户、真实 DLL 加载与远程线程）全部通过；
  - 新增 `test_live_registry_170_open_metadata_security_monitor_and_block`：
    - 仅写 `operations=["all"]` 的 monitor 规则不会捕获 `open_key`、`set_information_key`、`query_security`；
    - `RegOpenKeyW`（legacy 路由）与 `RegOpenKeyExW`（`KEY_ALL_ACCESS`）均产生 `open_key` 事件，`original_access=applied_access=KEY_ALL_ACCESS(0xF003F)`、`blocked=false`；
    - 真实 `NtSetInformationKey` 与 `RegGetKeySecurity` 分别产生 `set_information_key`、`query_security` 事件（`monitor` 模式无 `would_block`，`original_access/applied_access=0`，`caller_pid` 为本进程，`extra=""`）；
    - block 模式下：`RegOpenKeyExW(KEY_READ)` 返回 `ERROR_ACCESS_DENIED(5)`，事件 `original_access=KEY_READ(0x20019)`、`applied_access=0`、`result_status_hex="0xC0000022"`；单独阻断 `set_information_key` 时 `NtSetInformationKey` 返回 `STATUS_ACCESS_DENIED`；单独阻断 `query_security` 时 `RegGetKeySecurity` 返回 `ERROR_ACCESS_DENIED`；
    - 测试只使用 PID 隔离的临时 HKCU 键，结束 `RegDeleteTreeW` 清理，未触碰系统键。
- 定向单元/联合回归：**197 passed in 13.71s**：
  `tests/test_kernel_api_guard.py`、`tests/test_guard_kernel_api.py`、`tests/test_partner_api_guard_150.py`、`tests/test_partner_api_guard_160.py`、`tests/test_partner_api_guard_170.py`、`tests/test_partner_active_defense.py`、`tests/test_partner_drivers.py`、`tests/test_partner_loader.py`、`tests/test_partner_rulecraft.py`、`tests/test_partner_features.py`、`tests/test_api_guard.py`、`tests/test_api_guard_context_042.py`。
  新增覆盖：1.7.0 版本/常量/掩码断言（`0x2F800`、`0x3FFFF`、`read_all`）；`open_key/set_information_key/query_security` 归一化；非法位 `0x40000` 拒绝；fake 规则计数（block 57、registry block 18、registry monitor 92、hive_rules 9、metadata_rules 3）；`NtOpenKey` desired/applied access、`NtSetInformationKey`、`NtQuerySecurityObject` 事件映射；合作伙伴 1.7.0 位解码与混合位；Python/Rust 双后端 `registry_query` 只读 benign 与 `registry_set` 映射。
- Rust：`cargo test --offline` **29 passed**；此前 `cargo clippy --offline --all-targets -- -D warnings` 无警告；release `dreamav_core.dll` SHA-256 `AA72EFACF5E5A80DC452A15A0B29A982CF8B3BD4BB8C518DE7A50742EA809B54`（1,234,944 字节）。

## 5. 边界与升级要求

- 1.7.0 不改变 wire layout/ABI/回调数，但新增了操作位；需要 `DreamAVApiGuard.sys 1.7.0` 才能识别 `open_key/set_information_key/query_security`（1.6.0 旧驱动规则校验只接受到 `0x7FFF`，会拒绝含 0x8000~0x20000 的 registry 规则，对应 Hook 也不存在）。
- 1.7.0 的 `block` 仅在全局 `block` 模式且规则动作为 `block` 时真正拒绝；`monitor` 模式只记录 `would_block`。`open_key` 的 `applied_access` 在 monitor/would-block 时等于期望访问权限，只有真正阻断时才为 0，调用方可据此区分“观察到打开”与“实际被拒绝”。
- 默认内置规则不包含 `open_key` / `query_security` 规则；只有显式下发含这些操作位的规则时 `g_ApigRegistryQueryRuleCount` 才非 0，相关读路径才会进入规则匹配。默认包含 3 条 `set_information_key` block 规则（SAM/SECURITY/SYSTEM），在 `block` 模式下会阻断对这三棵子树的键元数据修改（包括 `NtSetInformationKey` 支持的键元数据设置），`monitor` 模式下仅记录 `would_block`。
- 可选的 `REGISTRY_ACCESS_AUDIT_MONITOR_RULES` 只提供 2 条高敏感键 monitor 预设（SAM Account / SECURITY Policy Secrets 的 `open_key` + `query_security`），主程序不自动启用；需要时由调用方与自定义规则合并后显式下发（注意总规则池仍受 256 条/系统 224 槽限制）。
- `open_key` 只记录调用方、目标键完整路径与 `DesiredAccess`，不读取/记录键值内容；`query_security` 不记录安全描述符内容；`set_information_key` 不记录具体写入的元数据值。本 Hook 用于访问审计与策略阻断，不是注册表内容检查器。
- 仍不修改 SSDT/KiServiceTable/ntoskrnl/IDT，不绕过 PatchGuard/HVCI；未使用未公开内核技巧。
- 主程序发布包仍不自动携带 `.sys`，驱动包需通过 `driver\build-api-guard.ps1` + `driver\install-api-guard.ps1` 单独安装/升级；ARM64 与其他非 x64 平台未验证。