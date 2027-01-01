# DreamAVApiGuard 1.6.0 内核态 Hook（可选注册表只读查询 / 枚举审计）

> 适用版本：`DreamAVApiGuard.sys` `1.6.0`（ABI 1，wire layout 与 1.4.0/1.5.0 完全一致）、Python 客户端 `dreamav/r0/api_guard_client.py`、主程序规则包与行为链、合作加载器事件归一化。
> 本轮“内核 Hook”仍全部基于 Windows 公开文档化的内核通知回调（`CmRegisterCallbackEx`），**不使用** SSDT/KiServiceTable/ntoskrnl 热补丁，不绕过 PatchGuard/HVCI。

## 1. 设计目标与边界

- 在既有 `CmRegisterCallbackEx` 注册表回调内新增 4 个**只读**通知：`RegNtPreQueryKey`、`RegNtPreQueryValueKey`、`RegNtPreEnumerateKey`、`RegNtPreEnumerateValueKey`，让主程序与合作方可以用自定义规则对敏感键读取/枚举做 monitor 或 block。
- **查询规则严格 opt-in**：`REG_OP_ALL=0x7FF` 仍只表示 1.5.0 的写入/生命周期操作（`set_value` 到 `save_key`），**不隐式包含**查询位；`operations="all"`、缺省或空 operations 不会打开读热路径。查询操作必须显式写 `query_key` / `query_value` / `enumerate_key` / `enumerate_value`（或 `queries` / `query_all` 别名）。
- **无查询规则时零额外读热路径开销**：驱动新增 `g_ApigRegistryQueryRuleCount`，在规则下发/重算时统计“包含查询位（`REG_OP_QUERY_MASK=0x7800`）的 registry 规则数”。当通知属于查询类且该计数为 0 时，回调在路径解析、规则扫描之前直接返回 `STATUS_SUCCESS`。
- **默认内置规则不变**：仍 224 条（block 54 / monitor 170），没有加入默认查询规则；`dreamav/guard/apiguard_rulepack.py` 额外导出 `REGISTRY_QUERY_MONITOR_RULES`（4 条可选 monitor 预设，属于显式 opt-in，不并入 `BUILTIN_SYSTEM_RULES`）。
- 不新增规则类型槽（仍 5 个：`process_access / registry / process_create / kernel_image / thread_create`），不改变 ABI、wire layout、6 类回调或 256 条共享规则池。

## 2. 驱动协议与新增操作（1.6.0）

| 项目 | 值 |
| --- | --- |
| `DREAMAV_APIG_DRIVER_VERSION` | `0x00010600`（`1.6.0`） |
| ABI / wire layout | `1`；所有结构体大小与 1.4.0/1.5.0 一致（`RULE=1320`、`SET_RULES=337928`、`GET_RULES=337928`、`EVENT=1608`、`EVENTS_OUTPUT=25736`、`VERSION=32`、`STATUS=88`） |
| 回调位 | 6 类不变：`process_handle=1`、`thread_handle=2`、`registry=4`、`process_create=8`、`image_load=0x10`、`thread_create=0x20`；`CB_ALL=0x3F` |
| 1.5.0 写入/生命周期操作位 | `set_value=0x1`、`delete_value=0x2`、`create_key=0x4`、`delete_key=0x8`、`rename_key=0x10`、`set_security=0x20`、`restore=0x40`、`load_key=0x80`、`unload_key=0x100`、`replace_key=0x200`、`save_key=0x400`；`REG_OP_ALL=0x7FF` |
| 1.6.0 新增只读操作位 | `query_key=0x800`、`query_value=0x1000`、`enumerate_key=0x2000`、`enumerate_value=0x4000` |
| 掩码常量 | `REG_OP_QUERY_MASK=0x7800`、`REG_OP_VALID_MASK=REG_OP_ALL|REG_OP_QUERY_MASK=0x7FFF` |
| 规则类型槽 | 仍为 5 个；查询/枚举复用 `registry` 类型与同一规则池 |
| 规则池/事件环 | 仍为 256 条共享池、2 租户、每租户 64 条事件 |

### 2.1 注册表查询/枚举通知映射

`ApigRegistryCallback` 在同一 `CmRegisterCallbackEx` 回调中新增：

| 通知 | 操作位 | `target` | `extra` | 可阻断 |
| --- | --- | --- | --- | --- |
| `RegNtPreQueryKey` | `QUERY_KEY`（0x800） | `info->Object` 键路径 | 空（不编码 `KeyInformationClass`） | 是（pre-notify 返回 `STATUS_ACCESS_DENIED`） |
| `RegNtPreQueryValueKey` | `QUERY_VALUE`（0x1000） | `info->Object` 键路径 | `info->ValueName` 值名（为空则空串） | 是 |
| `RegNtPreEnumerateKey` | `ENUMERATE_KEY`（0x2000） | `info->Object` 键路径 | 空（不编码枚举 `Index`） | 是 |
| `RegNtPreEnumerateValueKey` | `ENUMERATE_VALUE`（0x4000） | `info->Object` 键路径 | 空（不编码枚举 `Index`） | 是 |

- 与 1.4.0/1.5.0 相同：`info == NULL` 或对象为空时直接返回 `STATUS_SUCCESS`；路径与调用方解析仍走 `ApigRegistryObjectPath` / `ApigProcessImagePath` 等既有逻辑。
- 查询类通知在 `operationBit` 计算完成后、进入路径解析之前检查：
  `(operationBit & DREAMAV_APIG_REG_OP_QUERY_MASK) != 0 && g_ApigRegistryQueryRuleCount == 0` → 直接返回 `STATUS_SUCCESS`。
- 有查询规则时才进入通用的路径解析、调用方解析、规则匹配、事件记录/阻断逻辑；`g_ApigRegistryQueryRuleCount` 由 `ApigRecalcRuleCountsLocked` 在规则变更时用 `InterlockedExchange` 更新，凡 registry 规则包含任意查询位均计数。
- 规则校验从 `(ops & ~REG_OP_ALL) == 0` 改为 `(ops & ~REG_OP_VALID_MASK) == 0`；1.5.0 的 `REG_OP_ALL` 默认值和写/生命周期语义不变。
- **只读审计边界**：查询/枚举 Hook 只记录访问目标键、值名、调用方与操作类型，不采集返回值数据、不读取键值内容；`enumerate_key` / `enumerate_value` 不记录枚举索引（`Index`）；`query_key` 不记录 `KeyInformationClass`。因此它用于“谁在访问/枚举敏感键”的访问审计与策略阻断，不是注册表内容检查器。

### 2.2 规则包与可选查询预设

- `dreamav/guard/apiguard_rulepack.py` 的 `BUILTIN_SYSTEM_RULES` 保持 224 条不变：block 54（process_access 2、registry 15、process_create 37）、monitor 170（process_access 24、registry 95、process_create 43、kernel_image 4、thread_create 4）。
- 新增导出 `REGISTRY_QUERY_MONITOR_RULES`（4 条显式 opt-in monitor 预设，不属于内置规则、不会自动上传）：
  - `HKLM\SECURITY\Policy\Secrets*`：`query_value`（`value=*`）与 `enumerate_key`（`value=""`）；
  - `HKLM\SAM\SAM\Domains\Account*`：`query_value` + `enumerate_value`（`value=*`）；
  - `HKLM\SAM\SAM\Domains\Account\Users*`：`query_key` + `enumerate_key`（`value=""`）。
- 兼容旧 `all` 语义：`operations="all"`、`write_all`、缺省/空 operations 都归一化为 `0x7FF`（仅写入/生命周期）；`queries` / `query_all` 归一化为 `0x7800`；未知操作名或超过 `REG_OP_VALID_MASK` 的位被拒绝。
- 因默认规则中没有任何查询位，`g_ApigRegistryQueryRuleCount` 在主程序默认配置下为 0，系统全局读路径只多一次全局变量判断。

## 3. 客户端、行为链与合作加载器接入

- `dreamav/r0/api_guard_client.py`：`DRIVER_VERSION=0x00010600` / `DRIVER_VERSION_TEXT="1.6.0"`；新增 `REG_OP_QUERY_KEY/QUERY_VALUE/ENUMERATE_KEY/ENUMERATE_VALUE`、`REG_OP_QUERY_MASK=0x7800`、`REG_OP_VALID_MASK=0x7FFF`；`REG_OP_NAMES` 新增 `query_key/query_value/enumerate_key/enumerate_value`；`REG_OP_VALUES` 增加 `all/write_all→0x7FF`、`queries/query_all→0x7800`；`_operation_mask` 支持独立 `valid_bits`，registry 规则校验使用 `REG_OP_VALID_MASK`，缺省仍返回 `REG_OP_ALL`。
- `dreamav/guard/kernel_api_guard.py`：
  - `_REGISTRY_OP_API` 新增 `query_key→NtQueryKey`、`query_value→NtQueryValueKey`、`enumerate_key→NtEnumerateKey`、`enumerate_value→NtEnumerateValueKey`（原有 1.4.0/1.5.0 映射保持）。
  - `_REGISTRY_VALUE_OPS` 增加 `query_value`：`value_name=extra`，`kernel_event_to_api_call` 返回的 `registry_path` / `value_name` / `object.value_name` 均正确；`query_key`/`enumerate_*` 的 `value_name` 为空。`hive_file`/`new_name` 逻辑不变，查询事件不会填充这两个字段。
  - `kernel_event_audit` 对 `query_value` 生成 `target_display = target\value_name`；其他查询/枚举显示原始 `target`。
- `dreamav/api_guard.py` 与 Rust `rust/dreamav-core/src/apiguard.rs`：
  - `API_OPERATIONS` 新增 `registry_query`（Python 与 Rust 同步）；查询 API 归一化为 `registry_query`、family `registry`，行为链将其视为正常只读访问，不触发写入类检测器（新增 Python/Rust 双后端 benign 回归）。
  - 新增别名（大小写不敏感）：`ntquerykey/zwquerykey→NtQueryKey`、`ntqueryvaluekey/zwqueryvaluekey→NtQueryValueKey`、`ntenumeratekey/zwenumeratekey→NtEnumerateKey`、`ntenumeratevaluekey/zwenumeratevaluekey→NtEnumerateValueKey`、`regqueryvaluea/w→RegQueryValueA/W`、`regqueryvalueexa/w→RegQueryValueExA/W`、`regenumkeyexa/w→RegEnumKeyExA/W`、`regenumvaluea/w→RegEnumValueA/W`、`regqueryinfokeya/regqueryinfokeyw→RegQueryInfoKeyA/W`（注意 lower 名包含 `key`）。
  - Rust `SUPPORTED_API_NAMES` 同步加入上述 14 个规范 API 名。
- `dreamav/partner/backend.py`：`_API_GUARD_REG_OPS` 增加 `0x800 query_key`、`0x1000 query_value`、`0x2000 enumerate_key`、`0x4000 enumerate_value`；归一化对象 `operation_names` / `operation_name` 正确解码，`query_value` 的 `value_name` 为 `extra`，查询/枚举事件不写 `hive_file`/`new_name`。
- `dreamav/partner/drivers.py`、`templates.py`：API Guard 版本能力、规则 operations 说明与事件说明更新为 1.6.0 可选注册表查询/枚举只读 Hook。

## 4. 构建、实机升级与验证（2026-12-26）

- 签名构建：`driver\build-api-guard.ps1 -Configuration Release`（WDK 17.0；InfVerif/Inf2Cat 通过；`.sys` / `.cat` 签名 `Valid`）。
  - `bin\x64\Release\DreamAVApiGuardPackage\DreamAVApiGuard.sys`  
    SHA-256：`3C549C30083A6D0F7A7171B1E6D8756D794B78C951D686292CBCE26D22EC0C30`
  - INF：`DriverVer=12/26/2026,1.6.0.0`，包标记 `DreamAVApiGuard-1.6.0`；`driver\install-api-guard.ps1` 预期包标记与 `driver\build-api-guard.ps1` 版本参数同步 1.6.0。
- 本机 UAC 提权升级安装：`driver\install-api-guard.ps1 -Configuration Release -Start` 将 `DreamAVApiGuard-1.5.0` 原地升级为 `1.6.0`；服务 `RUNNING`，`C:\Windows\System32\drivers\DreamAVApiGuard.sys` SHA-256 与包一致。
- 设备只读探针：`available=True`、`driver_version=1.6.0`、`driver_version_code=67072 (0x10600)`、`callback_mask=63 (0x3F)`，6 项回调不变。
- 实机测试（管理员，`DREAMAV_LIVE_API_GUARD=1 pytest tests/test_kernel_api_guard_live.py -q`）：**15 passed in 8.19s**：
  - 既有 14 项（1.1.0~1.5.0：版本/回调、注册表 monitor/block、Hive 保存/加载/卸载/替换/重命名/恢复、进程/线程句柄、复制句柄、进程创建、路径、锚点、合作网关、多租户、真实 DLL 加载与远程线程）全部通过；
  - 新增 `test_live_registry_query_enumerate_monitor_and_block`：临时 HKCU 键（`QueryValue`/`OtherValue` + `ChildKey`）上验证：仅写 `operations=["all"]` 的 monitor 规则不会捕获 `QueryValueEx`/`QueryInfoKey`/`EnumKey`/`EnumValue`；显式 4 个查询操作 monitor 规则分别收到真实 `query_key`/`query_value`/`enumerate_key`/`enumerate_value` 事件（`query_value` 的 `extra=QueryValue`，其余 `extra=""`，`caller_pid` 为本进程，`monitor` 模式无 `would_block`）；`block` 模式下逐项隔离规则，真实 `RegQueryInfoKey`、`RegQueryValueEx`、`RegEnumKeyEx`、`RegEnumValue` 均返回 `ERROR_ACCESS_DENIED(5)` 并记录对应 `blocked=true` 事件（`0xC0000022`），非匹配值 `OtherValue` 仍可读。
  - 实机注意：Python `winreg.EnumValue` 内部会先调用 `RegQueryInfoKey`，因此 block 测试必须隔离单项规则，否则 `query_key` 规则会先拒绝辅助调用而到不了 `RegEnumValue`；驱动本身对 `RegEnumValue` 的 Hook 由独立规则验证。
  - 测试只使用临时 HKCU 键与 PID 隔离路径，结束 `RegDeleteTreeW` 清理；未触碰系统键。
- 定向单元/联合回归：**177 passed in 3.77s**：
  `tests/test_kernel_api_guard.py`、`tests/test_guard_kernel_api.py`、`tests/test_partner_api_guard_150.py`、`tests/test_partner_api_guard_160.py`、`tests/test_partner_active_defense.py`、`tests/test_partner_drivers.py`、`tests/test_partner_loader.py`、`tests/test_partner_rulecraft.py`、`tests/test_partner_features.py`、`tests/test_api_guard.py`、`tests/test_api_guard_context_042.py`。
  新增覆盖：1.6.0 版本/常量/掩码断言；查询操作归一化与 `all`/`queries` 别名；未知操作/未知位拒绝；`kernel_event_to_api_call` / 审计对 4 种查询事件的映射；合作伙伴 1.6.0 位解码与混合位顺序；Python/Rust 双后端 `registry_query` 只读 benign；Rust 查询别名与 supported 名称。
- Rust：`cargo test --offline` **29 passed**（新增 `lookup_registry_query_aliases`）；`cargo clippy --offline --all-targets -- -D warnings` 无警告；release `dreamav_core.dll` SHA-256 `D59B3B594379155807F9633E4BBF129AB8AC5351368FEA9F7A99DA9690327696`（1,233,408 字节）。

## 5. 边界与升级要求

- 1.6.0 不改变 wire layout/ABI/回调数，但新增了操作位；需要 `DreamAVApiGuard.sys 1.6.0` 才能识别查询/枚举操作位（1.5.0 旧驱动的规则校验会拒绝含 0x800~0x4000 的 registry 规则，查询 Hook 也不存在）。
- 1.6.0 的 `block` 仅在全局 `block` 模式且规则动作为 `block` 时真正拒绝；`monitor` 模式只记录 `would_block`。查询/枚举规则不影响未被匹配的键与值（实机已验证 `OtherValue` 在 `query_value` block 下仍可读）。
- 默认内置规则不包含任何查询规则；若不显式上传查询规则，查询/枚举回调在全局计数为 0 时快速放行，事件环不会产生查询事件。
- 可选的 `REGISTRY_QUERY_MONITOR_RULES` 只提供 4 条高敏感键 monitor 预设，主程序不自动启用；需要时由调用方与自定义规则合并后显式下发（注意总规则池仍受 256 条/系统 224 槽限制）。
- 仍不修改 SSDT/KiServiceTable/ntoskrnl/IDT，不绕过 PatchGuard/HVCI；未使用未公开内核技巧。
- 主程序发布包仍不自动携带 `.sys`，驱动包需通过 `driver\build-api-guard.ps1` + `driver\install-api-guard.ps1` 单独安装/升级；ARM64 与其他非 x64 平台未验证。