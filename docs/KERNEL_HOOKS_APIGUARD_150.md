# DreamAVApiGuard 1.5.0 内核态 Hook（注册表 Hive 生命周期 / RenameKey / RestoreKey 字段补齐）

> 适用版本：`DreamAVApiGuard.sys` `1.5.0`（ABI 1，wire layout 与 1.4.0 完全一致）、Python 客户端 `dreamav/r0/api_guard_client.py`、主程序规则包与行为链、合作加载器事件归一化。
> 本轮“内核 Hook”仍全部基于 Windows 公开文档化的内核通知回调（`CmRegisterCallbackEx` 注册表通知扩展），**不使用** SSDT/KiServiceTable/ntoskrnl 热补丁，不绕过 PatchGuard/HVCI。

## 1. 为什么是在 Cm 回调上扩展，而不是 SSDT Hook

- `CmRegisterCallbackEx` 是公开注册表通知机制，同一回调内可返回 `STATUS_ACCESS_DENIED` 在操作生效前阻断，并支持在注销时正确等待回调退出。
- 注册表 Hive 生命周期操作（加载/卸载/替换/保存）以及重命名、恢复均由 `RegNtPre*` 通知提供；无需修改内核代码页。
- 与 1.4.0 保持一致：不注册未公开回调，不修改 `IoFileObjectType` 等不支持的 `ObRegisterCallbacks` 对象类型；`callback_mask` 仍为 6 类回调 `0x3F`。

## 2. 驱动协议与新增操作（1.5.0）

| 项目 | 值 |
| --- | --- |
| `DREAMAV_APIG_DRIVER_VERSION` | `0x00010500`（`1.5.0`） |
| ABI / wire layout | `1`；所有结构体大小与 1.4.0 一致（`RULE=1320`、`SET_RULES=337928`、`EVENT=1608`、`EVENTS_OUTPUT=25736`、`VERSION=32`、`STATUS=88`） |
| 回调位 | 6 类不变：`process_handle=1`、`thread_handle=2`、`registry=4`、`process_create=8`、`image_load=0x10`、`thread_create=0x20`；`CB_ALL=0x3F` |
| 新注册表操作位 | `DREAMAV_APIG_REG_OP_LOAD_KEY=0x80`、`UNLOAD_KEY=0x100`、`REPLACE_KEY=0x200`、`SAVE_KEY=0x400`；`REG_OP_ALL=0x7FF` |
| 规则类型槽 | 仍为 5 个（`process_access / registry / process_create / kernel_image / thread_create`） |
| 规则池/事件环 | 仍为 256 条共享池、2 租户、每租户 64 条事件 |

### 2.1 注册表通知映射

`ApigRegistryCallback` 在同一 `CmRegisterCallbackEx` 回调中新增/增强：

| 通知 | 操作位 | 名称/路径字段 | 可阻断 |
| --- | --- | --- | --- |
| `RegNtPreLoadKey` | `LOAD_KEY` | `target` = 根键对象路径 + `KeyName`（加载后的挂载键）；`extra` = `SourceFile`（Hive 文件路径） | 是（pre-notify 返回 `STATUS_ACCESS_DENIED`） |
| `RegNtPreUnLoadKey` | `UNLOAD_KEY` | `target` = `info->Object` 键路径（卸载的 Hive 根键） | 是 |
| `RegNtPreReplaceKey` | `REPLACE_KEY` | `target` = `info->Object` 键路径；`extra` = `NewFileName`（缺失时回退 `OldFileName`） | 是 |
| `RegNtPreSaveKey` | `SAVE_KEY` | `target` = `info->Object` 键路径；`extra` = 通过 `FileHandle` 解析的 Hive 文件路径 | 是 |
| `RegNtPreRenameKey`（增强） | `RENAME_KEY` | `target` = 旧键路径；`extra` = `info->NewName`（新键名） | 是（与 1.4.0 一致） |
| `RegNtPreRestoreKey`（增强） | `RESTORE` | `target` = `info->Object` 键路径；`extra` = 通过 `FileHandle` 解析的 Hive 文件路径 | 是（与 1.4.0 一致） |

- 文件路径解析：新增 `ApigGetFileHandlePath`，在 PASSIVE_LEVEL 下 `ObReferenceObjectByHandle(FileHandle, 0, *IoFileObjectType, KernelMode, ...)`，优先用 `FileObject->Vpb->DeviceObject` / `DeviceObject` + `IoVolumeDeviceToDosName` 与 `FileObject->FileName` 组合路径，再经 `ApigNormalizeImagePath` 规范化；解析失败时回退 `FileObject->FileName`。取得引用后正确 `ObDereferenceObject` 并释放 `dosName.Buffer`。
- `RegLoadKey` 的 `KeyName` 是相对根键的名称，驱动先取根键对象路径再拼接；`RegSaveKey`/`RegRestoreKey` 的 `extra` 优先使用 `rawValueName`，否则使用 `FileHandle` 解析结果。
- **实机观察**：`NtSaveKey` 在进入 pre-notify 前已打开目标文件句柄，因此被阻断的 `RegSaveKey` 可能留下一个 0 字节占位文件，但不会写入任何 Hive 数据；测试按“返回 `ERROR_ACCESS_DENIED` + 事件 `blocked=true` + 目标文件不存在或为 0 字节”验证。

### 2.2 规则包（仍 224 条，block 数由 45 变为 54）

- 新增 9 条高置信 Hive block：
  - `HKLM\SAM*`、`HKLM\SECURITY*`、`HKLM\SYSTEM*` 各 1 条 `save_key` block；
  - 同样三个目标各 1 条 `replace_key` block；
  - `\Registry\*` 下 `load_key` block：`value` 分别匹配 `*\Temp\*`、`*\Users\Public\*`、`*\Downloads\*`。
- 为保持共享 256 池“系统 224 + 合作 32”不变，移除 9 条低价值 registry monitor：`CurrentVersion\Policies\Attachments`（HKLM/HKCU 各 1）、`Shell Extensions\Approved`、`Classes\Protocols\Handler*`、`Explorer\Browser Helper Objects*`、`CurrentVersion\App Paths\*`、`Print\Providers*`、`Control\Print\Monitors*`、`CurrentVersion\WINEVT\Channels\*`。
- 最终计数：总 224；block 54（process_access 2、registry 15、process_create 37）；monitor 170（process_access 24、registry 95、process_create 43、kernel_image 4、thread_create 4）。
- `operations="all"` 归一化为 `REG_OP_ALL=0x7FF`（有意覆盖新增 Hive 位）；精确规则使用单操作名（`load_key` / `unload_key` / `replace_key` / `save_key` / `restore`）。

## 3. 客户端、行为链与合作加载器接入

- `dreamav/r0/api_guard_client.py`：`DRIVER_VERSION=0x00010500` / `DRIVER_VERSION_TEXT="1.5.0"`；新增 `REG_OP_LOAD_KEY/UNLOAD_KEY/REPLACE_KEY/SAVE_KEY`、`REG_OP_ALL=0x7FF` 与名称映射；`normalize_rule` 支持新操作名并拒绝未知操作。
- `dreamav/guard/kernel_api_guard.py`：
  - registry 事件按 `operation_names[0]` 映射 API：`set_value→NtSetValueKey`、`delete_value→NtDeleteValueKey`、`create_key→NtCreateKey`、`delete_key→NtDeleteKey`、`rename_key→NtRenameKey`、`set_security→NtSetKeySecurity`、`restore→NtRestoreKey`、`load_key→NtLoadKey`、`unload_key→NtUnloadKey`、`replace_key→NtReplaceKey`、`save_key→NtSaveKey`；未知/缺失操作名回退 `set_value` 兼容旧事件。
  - `kernel_event_to_api_call`：`value_name` 仅用于 `set_value`/`delete_value`；Hive 类操作写入 `hive_file`，`rename_key` 写入 `new_name`，均同步到 `object`。
  - `kernel_event_audit`：Hive 操作 `target_display` 显示 `target (hive_file)`，重命名显示 `target -> new_name`，`object` 增加 `hive_file` / `new_name` 字段（保留 `extra` 兼容）。
- `dreamav/api_guard.py` 与 Rust `rust/dreamav-core/src/apiguard.rs`：新增 `NtLoadKey/NtUnloadKey/NtReplaceKey/NtSaveKey/NtSetKeySecurity` 及 `RegLoadKeyA/W`、`RegUnLoadKeyA/W`、`RegReplaceKeyA/W`、`RegSaveKeyA/W` 别名归一化（load/replace/save/set_security→`registry_set`，unload→`registry_delete`）；Rust `SUPPORTED_API_NAMES` 同步包含 5 个 Nt 名称。
- `dreamav/partner/backend.py`：`_API_GUARD_REG_OPS` 增加 `0x80 load_key`、`0x100 unload_key`、`0x200 replace_key`、`0x400 save_key`；归一化对象增加 `hive_file`（load/unload/replace/restore/save）与 `new_name`（rename），保留 `value_name=extra` 兼容。
- `dreamav/partner/drivers.py`、`templates.py`：能力描述与事件说明更新为 1.5.0 Hive Hook，操作列表包含 `load_key|unload_key|replace_key|save_key`。

## 4. 构建、实机升级与验证（2026-12-26）

- 签名构建：`driver\build-api-guard.ps1 -Configuration Release`（WDK 17.0；InfVerif/Inf2Cat 通过；`.sys` / `.cat` 签名 `Valid`）。
  - `bin\x64\Release\DreamAVApiGuardPackage\DreamAVApiGuard.sys`  
    SHA-256：`1183AF330DFDF23E3251FC08BDE0CE1AC29983394AE989202B38268B07DE2567`
  - INF：`DriverVer=12/26/2026,1.5.0.0`，包标记 `DreamAVApiGuard-1.5.0`；`driver\install-api-guard.ps1` 预期包标记同步 1.5.0。
- 本机 UAC 提权升级安装：`driver\install-api-guard.ps1 -Configuration Release -Start` 将 `DreamAVApiGuard-1.4.0` 原地升级为 `1.5.0`；服务 `RUNNING`，`C:\Windows\System32\drivers\DreamAVApiGuard.sys` 哈希与包一致。
- 设备只读探针：`driver_version=1.5.0`、`driver_version_code=66816`、`callback_mask=63 (0x3F)`，6 项回调不变。
- 实机测试（管理员，`DREAMAV_LIVE_API_GUARD=1 pytest tests/test_kernel_api_guard_live.py -q`）：**14 passed in 8.41s**，包含：
  - 原有 11 项（版本/回调、注册表 monitor/block、进程句柄/线程句柄/复制句柄、进程创建、路径、锚点、合作网关、多租户、真实 DLL 加载与远程线程）全部通过；
  - 新增 Hive 保存/加载/卸载 monitor 与 block：真实 `RegSaveKeyW`→`save_key` 事件（extra 为 Hive 路径）、`RegLoadKeyW`→`load_key`、`RegUnLoadKeyW`→`unload_key`；block 模式下 `RegSaveKeyW`/`RegLoadKeyW` 均返回 `ERROR_ACCESS_DENIED(5)` 并记录 `blocked=true`、`0xC0000022`；
  - 新增 Hive 替换 monitor 与 block：在自建临时挂载 Hive 上真实 `RegReplaceKeyW`，monitor 事件 `replace_key` 的 extra 为 `NewFileName` 且备份文件生成；block 模式返回 `ERROR_ACCESS_DENIED` 并记录事件；
  - 新增重命名/恢复字段：真实 `RegRenameKey` 事件 `extra=NewName`；真实 `RegRestoreKeyW` 事件 `extra` 解析为 Hive 文件完整路径。
  - 测试仅使用临时 HKCU 键、`%TEMP%` 下临时 Hive 文件与 `HKLM\DreamAVApiGuard*` 临时挂载点，结束清理；未触碰系统 Hive。
- 定向单元/回归：
  - `tests/test_kernel_api_guard.py tests/test_guard_kernel_api.py` **28 passed**（含新增 1.5.0 操作归一化、Hive 规则计数与精确 9 条断言、Hive 事件映射/审计断言）。
  - `tests/test_partner_api_guard_150.py` **5 passed**；合作伙伴 4 个既有测试文件 **46 passed**；`tests/test_api_guard.py tests/test_api_guard_context_042.py` **62 passed**。
  - Rust：`cargo test --offline` **28 passed**（新增 Hive 别名与 supported 名称测试）；`cargo clippy --offline --all-targets -- -D warnings` 无警告；release `dreamav_core.dll` SHA-256 `314281EE193BEAA664EFE79921EA1A15199D4DAF4ADA495C09DD7A960D2E0B47`。

## 5. 边界与升级要求

- 1.5.0 不改变 wire layout，但新增了操作位与 Hive block 规则；需要 `DreamAVApiGuard.sys 1.5.0` 才能正确解析新操作（1.4.0 旧驱动会以未知操作拒绝或无法命中）。
- 1.5.0 的 `block` 仅在全局 `block` 模式且规则动作为 `block` 时真正拒绝；`monitor` 模式只记录 `would_block`。
- 仍不修改 SSDT/KiServiceTable/ntoskrnl/IDT，不绕过 PatchGuard/HVCI；未使用未公开内核技巧。
- 主程序发布包仍不自动携带 `.sys`，驱动包需通过 `driver\build-api-guard.ps1` + `driver\install-api-guard.ps1` 单独安装/升级；ARM64 与其他非 x64 平台未验证。