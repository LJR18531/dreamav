# DreamAVApiGuard 1.4.0 内核态 Hook（映像加载 / 跨进程线程创建）

> 适用版本：`DreamAVApiGuard.sys` `1.4.0`（ABI 1，wire layout 与 1.3.0 完全一致）、Python 客户端与规则包 `dreamav/r0/api_guard_client.py`；本轮主程序内核保护接入与原生 API Hook 全覆盖同批交付。  
> 本轮“内核 Hook”指 Windows 公开文档化的内核通知回调扩展（`PsSetLoadImageNotifyRoutine` + `PsSetCreateThreadNotifyRoutine`，叠加原有 `ObRegisterCallbacks` / `CmRegisterCallbackEx` / `PsSetCreateProcessNotifyRoutineEx`），**不是** SSDT/KiServiceTable/ntoskrnl 代码页热补丁，不绕过 PatchGuard/HVCI。

## 1. 为什么用通知回调而不是 SSDT inline Hook

- Windows x64 上修改 SSDT、`KiServiceTable` 或 `ntoskrnl` 代码页会被 PatchGuard 判定为篡改，蓝屏且不可控，不适合在用户真实桌面长期运行。
- 公开通知回调由内核在关键事件点主动调用：可观测、可注册/注销、无补丁恢复问题，并且部分回调（`ObRegisterCallbacks`、`CmRegisterCallbackEx`）本身支持在操作生效前同步裁决。
- 新增的两类回调属于“观测/遥测型”通知：**只记录、不可拒绝**。驱动与客户端均显式拒绝这两类的 `block` 动作，不会把观测事件伪称为阻断成功。

## 2. 驱动协议与规则（1.4.0）

| 项目 | 值 |
| --- | --- |
| `DREAMAV_APIG_DRIVER_VERSION` | `0x00010400`（`1.4.0`） |
| ABI | `1`（全部既有结构体大小/偏移与 1.3.0 一致） |
| 回调位 | `CB_IMAGE_LOAD=0x10`、`CB_THREAD_CREATE=0x20`，全量 `CB_ALL=0x3F`（6 类） |
| 新规则类型 | `kernel_image=4`、`thread_create=5` |
| 新操作位 | `image.load=1`、`thread.create=1` |
| 动作限制 | 仅 `monitor`；客户端 `normalize_rule` 与驱动 `ApigValidateRule` 双重拒绝 `block` |
| 规则池/事件环 | 仍为 256 条共享池、2 租户、每租户 64 条事件；`SET_RULES`/`GET_RULES` 仍为 337928 字节 |

### 2.1 `kernel_image`（系统级/用户态映像加载）

- 回调：`PsSetLoadImageNotifyRoutine(ApigImageNotify)`；注销：`PsRemoveLoadImageNotifyRoutine`。
- 判定：`ImageInfo->SystemModeImage` 或 `ProcessId == NULL` 归为 `kernel`，否则 `user`；规则 `value` 可填 `''`（任意）、`kernel`、`user`。
- 字段：`caller` 取当前装载上下文进程的映像路径，`target` 为被加载映像路径（驱动内规范化为磁盘路径）；匹配当前租户的 `kernel_image` 规则后按规则顺序第一条命中写入事件：`type=kernel_image`、`operation=load`、`action=monitor`、`result_status=0`、`extra=user|kernel`。
- 边界：通知在映射阶段触发，仅用于观测与后续行为链/审计；不会阻止 DLL 或驱动加载。

### 2.2 `thread_create`（跨进程远程线程创建）

- 回调：`PsSetCreateThreadNotifyRoutine(ApigThreadNotify)`；注销：`PsRemoveCreateThreadNotifyRoutine`。
- 判定：仅在 `Create=TRUE`、存在 `thread_create` 规则、目标 PID 非空/非调用方自身/非 PID 4 时处理；同进程线程与系统空闲线程直接跳过，避免噪声。
- 字段：`caller` 为创建方进程映像，`target` 为目标进程映像（PASSIVE 下 `PsLookupProcessByProcessId` 查询并释放引用），`extra` 为线程 ID 十进制字符串；`type=thread_create`、`operation=create`、`action=monitor`、`result_status=0`。
- 边界：不能否决线程创建；对远程进程句柄的打开/复制权限剥离仍由既有 `ObRegisterCallbacks` 规则负责，两者可组合使用。

### 2.3 注册顺序与状态

- 启动注册：`ObRegisterCallbacks` → `CmRegisterCallbackEx` → `PsSetCreateProcessNotifyRoutineEx` → `PsSetLoadImageNotifyRoutine` → `PsSetCreateThreadNotifyRoutine`；成功项累计到 `callback_mask`（1.4.0 全量 `0x3F`）。
- 卸载严格逆序：线程 → 映像 → 进程 → 注册表 → 对象；任一注册失败按已注册项回滚。
- 规则计数：`g_ApigKernelImageRuleCount` / `g_ApigThreadCreateRuleCount` 纳入热路径快速返回；租户级 `RuleCount` 为 5 类规则之和。

## 3. 主程序与规则包接入

- `dreamav/r0/api_guard_client.py`：版本常量 `1.4.0`；新增 `RULE_KERNEL_IMAGE=4` / `RULE_THREAD_CREATE=5` 与别名（`image` / `image_load` / `remote_thread` / `thread` 等）；`IMAGE_OP_NAMES`/`THREAD_OP_NAMES`；`CB_IMAGE_LOAD` / `CB_THREAD_CREATE` / `CB_ALL`；`normalize_rule` 对两类新规则做路径/值/操作/动作校验。
- `dreamav/guard/apiguard_rulepack.py`（总量仍 224 条、45 条 block）：

| 类型 | block | monitor | 本轮变化 |
| --- | ---: | ---: | --- |
| `process_access` | 2 | 24 | 不变 |
| `registry` | 6 | 104 | 移除 4 条低价值 monitor（Explorer Shell Folders / User Shell Folders / ShellServiceObjectDelayLoad / SharedTaskScheduler） |
| `process_create` | 37 | 43 | 移除 4 条低价值 monitor（`wmic process get commandline`、`msiexec http://`、`msiexec https://`、`wget http`） |
| `kernel_image` | 0 | 4 | 新增，`value=kernel`，目标 `*\Temp\*`、`*\Users\Public\*`、`*\AppData\*`、`*\Downloads\*` |
| `thread_create` | 0 | 4 | 新增，caller `*\Temp\*`/`*\Users\Public\*`/`*\AppData\*` → target `*`，以及 target `*lsass.exe` → caller `*` |

- `dreamav/guard/kernel_api_guard.py`：
  - `kernel_image` → `api="NtLoadDriver"`（`extra=kernel`）或 `"LdrLoadDll"`（`user`），写入 `driver_path`/`module`/`image_kind`，可进入既有 `driver_load_abuse` / `dll_side_load_abuse` 检测器；审计 `category=driver`。
  - `thread_create` → `api="NtCreateThreadEx"`、`thread_id=int(extra)`、`remote=(caller_pid!=target_pid)`，与写内存事件等可在行为链闭合 `remote_injection`；审计 `category=process`。
  - 仅观测审计的 verdict 修正为协议合法值 `info`（原 `observed` 非法）。
- 合作加载器：`dreamav/partner/backend.py` 归一化新事件类型及 `driver_path/image_kind/thread_id`；`drivers.py` 规则视图与 `MockGateway` callback mask 更新为 `CB_ALL`；`templates.py` 的 `kernel_api_guard` 模板 `types` 支持 `kernel_image`/`thread_create`；`service.py` 的 `features.kernel_api_guard_callbacks` 返回 6 项（新增 `image_load`、`thread_create`）。

## 4. 构建、实机加载与验证（2026-12-26）

- 签名构建：`driver\build-api-guard.ps1 -Configuration Release`（WDK 17.0，InfVerif/Inf2Cat 无错误无警告，`.sys`/`.cat` 均 `Valid`）。
  - `bin\x64\Release\DreamAVApiGuardPackage\DreamAVApiGuard.sys`  
    SHA-256：`4C7D2A79BA3C406C98705EA688146B26D17A6133A5CE1D81EA99AD124559E40E`
  - INF：`DriverVer=12/26/2026,1.4.0.0`，包标记 `DreamAVApiGuard-1.4.0`；`driver\install-api-guard.ps1` 预期包标记同步为 `1.4.0`。
- 本机升级安装（UAC 提权运行 `driver\install-api-guard.ps1 -Configuration Release -Start`）：由 `DreamAVApiGuard-1.3.0` 原地升级到 `1.4.0`；服务 `RUNNING`，`C:\Windows\System32\drivers\DreamAVApiGuard.sys` 哈希与包一致，`DreamAVPackageId=DreamAVApiGuard-1.4.0`。
- 设备查询（非管理员只读）：`driver_version=1.4.0`、`driver_version_code=66560`、`callback_mask=63 (0x3F)`、`callback_names=[process_handle, thread_handle, registry, process_create, image_load, thread_create]`、`max_owners=2`、`events_per_owner=64`。
- 实机测试：`$env:DREAMAV_LIVE_API_GUARD='1'; .\.venv\Scripts\python.exe -m pytest tests/test_kernel_api_guard_live.py -q` → **11 passed in 7.81s**（管理员真实设备）：
  - 原有 9 项（版本/回调、注册表 monitor/block、进程句柄 monitor/block、DuplicateHandle、进程创建 monitor/block、完整系统路径、锚点、合作网关、多租户隔离）全部通过；
  - 新增 `kernel_image` 真实加载临时目录 DLL：事件 `type=kernel_image`、`operation_names=["load"]`、`extra=user`、`blocked=false`、caller/target 正确；`block` 规则被客户端拒绝；
  - 新增 `thread_create` 真实 `CreateRemoteThread`（`kernel32!Sleep`，目标私有 `cmd.exe` 子进程）：事件 `type=thread_create`、`operation_names=["create"]`、`extra=<线程ID>`、`blocked=false`、caller PID/目标 PID/target 正确；`block` 规则被客户端拒绝。
- 定向回归：`tests/test_kernel_api_guard.py tests/test_guard_kernel_api.py tests/test_kernel_api_guard_live.py` 25 passed/1 skipped；加入合作伙伴 5 个测试文件后 **90 passed, 1 skipped in 3.75s**（跳过项为需管理员实机测试，已单独以管理员身份 11 passed）。

## 5. 明确边界与升级要求

- 两类新 Hook 为通知回调：**只观测、不可阻断**；规则与客户端拒绝 `block` 动作。已有阻断能力仍来自 Ob/Cm/Ps 回调与全局 `block` 模式。
- 不修改 SSDT/KiServiceTable/ntoskrnl/IDT，不绕过 PatchGuard/HVCI；未使用未公开内核技巧。
- 需要 `DreamAVApiGuard.sys 1.4.0` 才能上传含 5 类规则的内置规则包；1.3.0 旧驱动会拒绝类型 4/5，升级主程序前需同步升级并加载 1.4.0 驱动。
- 未附加驱动 payload 的主程序包仍不包含 `.sys`；驱动需按 `driver\build-api-guard.ps1` + `driver\install-api-guard.ps1` 单独安装/升级。
- ARM64 及其他非 x64 平台未验证。