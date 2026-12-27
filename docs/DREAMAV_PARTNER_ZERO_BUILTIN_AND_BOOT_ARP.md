# 合作加载器 2026-12-25 修订：零内置规则 + BootGuard + DreamAVArp

> 本文档是 `DREAMAV_INTERNAL_PROTOCOL.md` 与 `DREAMAV_PARTNER_LOADER.md` 的**现行补充**；
> 与旧文档冲突处（尤其是旧版 33 条 `builtin.*` 规则、`builtin_policy.json`、
> `catalog_version=6`、五驱动列表）以本文档和 `drivers.catalog` 的实时返回为准。
>
> **2026-12-27 更新（DreamAVApiGuard 1.8.1，当前）**：共享规则池 **512** 条、单租户上限 **480** 条并至少为另一租户保留 **32** 槽；DreamAV 主程序上传 **319 条**原创系统规则（233 block / 86 monitor，常驻时合作租户最多 193 槽），合作加载器固定 owner 1 且零内置规则。1.8.1 保持 wire layout 不变，租户规则压缩改为 overlap-safe `RtlMoveMemory`；旧 256 槽驱动在合作网关返回 `ERR_CONFLICT(driver_version_conflict)`；`SET_RULES`/`GET_RULES` wire 尺寸 675,848 字节；详见 `docs/KERNEL_RULES_APIGUARD_224.md` 第 22 节。
>
> **2026-12-26 更新**：`drivers.catalog` 已升级 `catalog_version=8`，
> `driver_order=["kernel","filter","wfp","arp","guard","wesp","api_guard"]`；
> 在本文档基础上新增 DreamAVApiGuard 1.3.0 多租户内核态 API 拦截驱动，合作加载器固定使用合作租户 owner 1（DreamAV 主程序直接使用系统租户 owner 0，上传 224 条原创内置系统规则），两租户规则/模式/锚点/事件环隔离、共享 256 条规则总池（合作租户保留 32 槽）；`drivers.invoke(api_guard, ...)`
> 全动作与启动/退出约定见 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 第 13 节与
> `docs/DREAMAV_PARTNER_LOADER.md` 第 11 节；1.1.0 起 `GET_RULES` 仅管理员读写句柄可读、锚点 PID 同时约束事件读取/清空，驱动事件经 `normalize_api_guard_event` 归一化为 `api_guard_event` 并由加载器后台轮询/`events.poll` 自动送入合作方规则引擎（可用 `kernel_api_guard` 模板）；`load-driver` 默认组件更新为
> `kernel,filter,wfp,arp,api_guard`。本文档其余内容继续适用于零内置规则、BootGuard 与 DreamAVArp。

## 1. 变更摘要

1. **合作加载器不再内置任何规则或策略层**：`dreamav/partner/builtins.py` 只保留
   `BUILTIN_PREFIX` 兼容常量，`builtin_rules()` 恒返回 `[]`；`LoaderService`
   不再加载 `builtin_policy.json`，也不再接受 `builtin_policy` /
   `builtin_policy_path` 非空参数（传非空值直接 `ValueError`）；命令行移除
   `--builtin-policy`。
2. **`builtin.` 仍是保留命名空间**：合作方不得创建/更新/删除/启停 `builtin.*`
   规则；`rules.builtins` 仅兼容保留，返回
   `{"source":"builtin","immutable":true,"count":0,"rules":[],"deprecated":true,...}`，
   且不再出现在 `system.capabilities.methods`。
3. **`include_builtin` 参数保留为无操作兼容项**：`rules.evaluate` 仍校验其为布尔值，
   但不会注入任何规则；`rules.simulate(rule_id="builtin.*")` 返回 `ERR_NOT_FOUND`。
4. **DreamAVKernel 0.16.0 新增 BootGuard**：MBR/GPT/启动扇区写保护。
5. **新增 DreamAVArp 1.0.0**：NDIS 6.30 轻量过滤驱动（LWF），检测并可阻断 ARP
   欺骗/网关冒充/静态 IP-MAC 冲突；与 DreamAVWfp 的 WFP ALE 层互补且独立。
6. **驱动目录升级为 `catalog_version=8`**（2026-12-26 续增 `api_guard`）：
   `driver_order=["kernel","filter","wfp","arp","guard","wesp","api_guard"]`。
7. **许可证边界**：`driver/` 为闭源专有（`driver/LICENSE`，发布包不携带驱动源码）；
   `dreamav/partner/` 采用 **MIT + NO CLAUDE（MITNC-1.1，正式名 MIT + No Capture License，SPDX `LicenseRef-MITNC-1.1`，源码可用、非 OSI 开源）**（`dreamav/partner/LICENSE`）。
8. **驱动事件接入规则引擎**：`drivers.invoke(kernel,"boot_guard_events",...)` 与
   `drivers.invoke(arp,"events",...)` 在返回原始事件前会自动把每条事件规范化并交给
   规则引擎评估（不依赖内置规则）；返回结果新增 `evaluated` 条数，命中合作方规则时
   按既有告警队列/执行强度处理，告警 `object.event_data` 保留经过裁剪的事件详情。
   新增规则字段（`dreamav.rule.v1` 允许列表）：
   `object.disk_index/operation/operation_name/offset/length/data_length/blocked`；
   `subject.ip/mac/interface_index`，`object.interface_index/direction/reasons/reason_names/sender_mac/sender_ip/target_mac/target_ip/gateway_mismatch/static_mismatch/duplicate_claim/invalid_sender`。
   `boot_guard_events` 规范化为 `boot_raw_write`(1)/`boot_partition_table`(2)/
   `boot_scsi_passthrough`(3)/`boot_guard_event`（category=`volume`）；`events`
   规范化为 `arp_guard_event`（category=`network`，`object.<reason>=true` 表示对应原因命中）。

## 2. 合作加载器启动与退出（零内置规则版）

启动顺序：

1. 管理员在 `peers.json` 为合作方登记 `peer_id`、密钥、权限；**规则由合作方自己
   用 `rules.create` 写入**，加载器启动时只加载已有合作方规则，不加载任何内置规则。
2. 加载器打开/绑定所需驱动与端口；若启用自保护，则登记加载器的
   `owner="loader"` 保护声明（`--self-protect-ppl` 时附带 PPL）。可选 `--load-driver`
   默认安装并加载 `kernel,filter,wfp,arp,api_guard` 全部组件（ARP 走 `driver/install-arp.ps1`，API 内核拦截驱动走 `driver/install-api-guard.ps1`）。
3. `protection.restore()` 校验并恢复合作方声明；`file_protect.reapply()` 与
   `network.reapply()` 只合并**合作方层**。
4. BootGuard 与 DreamAVArp 默认 `OFF`，**加载器启动时不会自动启用**；由合作方
   按需通过 `drivers.invoke("kernel","set_boot_guard",...)` /
   `drivers.invoke("arp","set_config",...)` 显式开启，避免影响其他安全软件或主程序。

退出顺序：

1. 如有需要，合作方主动关闭自己启用的 BootGuard/ARP（`confirm=true`），或由加载器
   保持现有配置不做隐式修改。
2. 停止 WESP 订阅/异步评估线程与驱动事件轮询。
3. 保存规则/feature 层状态并释放设备句柄；加载器自身保护声明由下次启动按镜像/
   PID/创建时间校验清理。

## 3. 零内置规则后的执行语义

- 事件命中集合 = **该合作方自己启用的规则**；多合作方之间规则隔离，事件队列按
  `peer_id` 隔离。
- 执行强度取该合作方命中规则中的最高级：
  `terminate > block > alert > record`；无命中则无事件告警。
- 若合作方缺少 `response.request`，其 `block/terminate` 降级为 `alert`，并在审计
  中保留原因；`rules.evaluate` / `rules.simulate` 同样使用降级后的执行语义。
- 文件保护：`file_protect.status.builtin` 恒为 `{"enabled":false,"items":[]}`；
  `effective_rule_count` 仅来自合作方层；路径与授权按 `peer_id` 隔离，同一路径
  多合作方命中时授予位取并集。
- 网络控制：`network.status.builtin` 恒为 `{"enabled":false,"policy":null}`；
  不同 `whitelist`/`blocked` 模式冲突返回 `ERR_CONFLICT`；`normal` 层可叠加
  `block_*`，`allow_*` 不削弱 `whitelist`；`block_*` 始终优先于 `allow_*`。
- 自保护/PPL：只有合作方 `protection.protect_process`、`protection.set_ppl` 与
  加载器自身 `owner="loader"` 声明；不存在 `owner="builtin"` 声明。

## 4. Kernel BootGuard（`drivers.invoke`，driver=`kernel`）

驱动版本要求：DreamAVKernel `0.16.0`（`driver_version >= 0x00001000`）。
设备 IOCTL 由 `R0Client` 封装；合作方不直接打开设备。

| 动作 | 权限 | 参数 | 返回要点 |
| --- | --- | --- | --- |
| `boot_guard_status` | `driver.read` | `{}` | 同 `set_boot_guard` 的状态结构 |
| `set_boot_guard` | `driver.write` | `mode` 必填 `off|monitor|block`；`protected_bytes` 可选 int（`0`=默认 1 MiB，否则 `512..16777216`）；`allow_pids` 可选 int 数组（最多 8 个）；`mode="off"` 必须 `confirm=true` | `mode/active/protected_bytes/attached_disks/max_disks/allow_count/queued_events/dropped_events/observed/blocked/last_error/enable_pid/allow_pids` |
| `clear_boot_guard` | `driver.write` | `confirm=true` 必填 | 状态结构（恢复默认配置） |
| `boot_guard_events` | `events.read` | `limit` 可选 `1..128`，默认 128 | `{"events":[...],"count":N,"evaluated":M}`（**读取并移除**事件；`evaluated` 为交给规则引擎的条数） |
| `clear_boot_guard_events` | `driver.write` | `confirm=true` 必填 | `{"ok":true,...}` |

事件字段：`time, disk_index, operation, operation_name(raw_write|partition_table|scsi_passthrough), process_id, blocked, data_length, offset, length`。
`data_length` 为触发写入的传输/提交长度；`blocked=true` 时该次写入已被驱动阻断或返回错误。

保护语义：

- 对每块磁盘 FDO 上层动态挂载过滤设备；挂载前初始化 `IO_REMOVE_LOCK`，卸载时先
  acquire 再 `IoReleaseRemoveLockAndWait` 排空在途 IRP，避免卸载竞态。启用进程
  PID 与 PID≤4 自动受信任，`allow_pids` 额外放行最多 8 个 PID。**注意**：PID 信任
  按数字 PID 匹配，PID 复用后可能继承信任（当前仅在源码注释中说明，未绑定
  `PEPROCESS`/创建时间）；高安全环境请限制 `allow_pids` 使用。
- 拦截范围：与前 `protected_bytes`（默认磁盘最前 1 MiB）重叠的原始
  `IRP_MJ_WRITE`（负偏移视为与保护范围重叠，正偏移做 64 位溢出检查）；分区表/
  布局控制 IOCTL（`IOCTL_DISK_SET_DRIVE_LAYOUT(_EX)`、`IOCTL_DISK_SET_PARTITION_INFO(_EX)`、
  `IOCTL_DISK_CREATE_DISK`、`IOCTL_DISK_DELETE_DRIVE_LAYOUT`）；SCSI/ATA/MPIO
  pass-through（`IOCTL_SCSI_PASS_THROUGH(_DIRECT)(_EX)`、`IOCTL_ATA_PASS_THROUGH(_DIRECT)`、
  `IOCTL_MPIO_PASS_THROUGH_PATH(_DIRECT)(_EX)`）。SCSI CDB 按写/格式化 opcode 判定，
  `0xA1/0x85` ATA PASS-THROUGH 解析内嵌 ATA 命令（12 字节 CDB 在 byte 9，16 字节
  在 byte 14）；ATA 命令按只读/非媒体白名单放行，未知或写/格式化/安全擦除/下载
  微码命令一律按写处理，CDB 长度不足时保守判为写。
- `set_boot_guard`/`clear_boot_guard` 在非 PASSIVE_LEVEL 调用返回
  `STATUS_INVALID_DEVICE_STATE`；`mode="off"`、`clear_boot_guard` 与
  `clear_boot_guard_events` 会重置保护范围/允许 PID/事件计数等状态。
- `monitor` 只记录事件不阻断；`block` 同时记录并阻断。没有挂载任何磁盘时
  `set_boot_guard` 返回 `ERR_BACKEND_UNAVAILABLE`，`details.reason="driver_unavailable"`。
- **合作加载器已自动后台轮询**：启动后台轮询（默认 `--poll-interval 0.05`，未加
  `--no-background-poll`）时，`_poll_backend_locked` 每轮同时读取 BootGuard 与 ARP 事件环
  并送入合作方规则引擎；`events.poll` 也会触发本轮读取（返回新增 `guard_poll`，
  `driver.status` 新增 `last_guard_poll`/`background_poll.last_guard_poll`，
  某驱动不可用只在该字段报错，不影响既有内核事件轮询）。手工调用 `boot_guard_events`
  仍会立即规范化并评估规则，返回 `evaluated` 与 `object.event_data` 详情；
  `events.poll` 返回的 `backend_poll` 保持原有 `{ok,processed,error}` 结构不变。

示例：

```json
{"method":"drivers.invoke","params":{
  "driver":"kernel","action":"set_boot_guard",
  "params":{"mode":"block","protected_bytes":1048576,"allow_pids":[]}}}
```

## 5. DreamAVArp（`drivers.invoke`，driver=`arp`）

驱动：独立 NDIS 6.30 LWF，版本 `1.0.0`；设备 `\\.\DreamAVArp`；INF 安装需按 NDIS
轻量过滤方式（`netcfg -l DreamAVArp.inf -c p -i DreamAVArp`，或合作加载器
`load-driver --components arp` / `serve --load-driver` 调用 `driver/install-arp.ps1`），
不能只 `sc create`。控制设备 ACL 仅允许 SYSTEM/Administrators；合作方经加载器调用。

| 动作 | 权限 | 参数 | 返回要点 |
| --- | --- | --- | --- |
| `status` | `driver.read` | `{}` | `version/mode/active/flags/flag_names/block_reasons/block_reason_names/window_seconds/attached_interfaces/binding_count/queued_events/dropped_events/observed/blocked/last_error/gateway_ip/gateway_mac/effective_gateway_mac` |
| `set_config` | `driver.write` | `mode` 可选 `off|monitor|block`（默认 `monitor`；`off` 需 `confirm=true`）；`flags` 可选 `learn_gateway` / `allow_unicast_only`（名称数组、逗号分隔或位掩码）；`block_reasons` 可选原因名数组/位掩码；`window_seconds` 可选（`0`=300，否则 `5..3600`）；`gateway_ip`、`gateway_mac` 可选；`bindings` 可选 `[{ip,mac,flags:0}]` 最多 16 条 | 最新状态结构（整份配置快照替换旧配置） |
| `clear` | `driver.write` | `confirm=true` 必填 | 关闭并清空配置后的状态 |
| `events` | `events.read` | `limit` 可选 `1..128`，默认 128 | `{"events":[...],"count":N,"evaluated":M}`（**读取并移除**；`evaluated` 为交给规则引擎的条数） |
| `clear_events` | `driver.write` | `confirm=true` 必填 | 清空事件环后的状态 |

`block_reasons` 位值：`gateway_mismatch=1`、`static_mismatch=2`、
`duplicate_claim=4`、`invalid_sender=8`；**默认 `BlockReasons=3`**（仅网关/静态绑定
不匹配阻断）。`duplicate_claim`/`invalid_sender` 默认只检测上报，合作方显式加入
`block_reasons` 后才阻断，以压低误报。`window_seconds` 用于重复 IP-MAC 声明的
去抖窗口。

配置交叉校验（驱动与 Python 客户端/合作加载器一致，失败返回
`ERR_INVALID_PARAMS` 或不改变旧状态）：

- `gateway_mac` 非零时必须是单播 MAC 且要求 `gateway_ip` 非零；`gateway_mac` 为零时
  只有设置 `learn_gateway` 才允许 `gateway_ip` 非零，且 `learn_gateway` 要求
  `gateway_ip` 非零；`gateway_mac` 与 `gateway_ip` 不得只配一半。
- `bindings` 每条 IP 必须非零且互不重复、不得等于 `gateway_ip`；MAC 必须非零且为
  单播；`flags` 保留必须为 `0`；最多 16 条。
- 配置为整份快照，校验失败不会修改正在生效的旧配置；客户端先本地校验再发 IOCTL。

事件字段：`time, interface_index, direction(inbound|outbound), direction_code,
operation(request|reply), operation_code, reasons, reason_names, blocked,
sender_mac, sender_ip, target_mac, target_ip`。

保护语义（Ethernet ARP，含最多 4 层 802.1Q/802.1ad/QinQ 标签，TPID 覆盖
`0x8100/0x88A8/0x9100/0x9200`）：

- `gateway_ip`/`gateway_mac` 静态绑定生效后，不匹配该网关 MAC 的 ARP 声明命中
  `gateway_mismatch`（任意方向）；`flags=["learn_gateway"]` 只在本机有效网关 MAC
  为空时从**入站** ARP 请求/应答（opcode 1/2，发送方 MAC 非零且单播）学习首个网关
  MAC，本机出站声明、零/组播/广播发送方不参与学习（存在被首包投毒风险，仅建议
  受控网络使用）。静态 MAC 始终优先于学习结果。
- `bindings` 静态 IP-MAC 表不匹配命中 `static_mismatch`；同一接口同一 IP 出现
  不同 MAC 声明命中 `duplicate_claim`（零/组播/广播发送方不写入重复声明表）。
- `flags=["allow_unicast_only"]` 拒绝零、多播或广播发送方 MAC，命中 `invalid_sender`。
- 仅当命中原因位包含于 `BlockReasons` 且模式为 `block` 时丢弃该帧；`monitor`
  模式全部只记录不丢弃。一次发送/接收可能包含多个 `NET_BUFFER`，任一 `NET_BUFFER`
  命中即丢弃整条 NBL 并逐个以 `NDIS_STATUS_SUCCESS` 完成发送；接收丢弃路径仅映射
  `NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL -> NDIS_RETURN_FLAGS_DISPATCH_LEVEL`，避免把
  `RESOURCES` 位误当 `SINGLE_QUEUE` 返回。
- 读取 `events` 时每条事件按 `arp_guard_event`（category=`network`）送入合作方规则
  引擎；告警中的 `object.event_data` 携带 `sender_ip/sender_mac/target_ip/target_mac/
  direction/operation/reasons/reason_names/blocked/gateway_mismatch/static_mismatch/
  duplicate_claim/invalid_sender`。**加载器后台轮询会自动消费该事件环**（默认
  0.05s 间隔；`events.poll` 也会立即消费并返回 `guard_poll` 状态），无需合作方手工
  周期调用；手工调用 `events` 仍可用于即时排空并返回原始事件。

示例：

```json
{"method":"drivers.invoke","params":{
  "driver":"arp","action":"set_config",
  "params":{"mode":"block",
            "flags":["learn_gateway"],
            "block_reasons":["gateway_mismatch"],
            "gateway_ip":"192.168.1.1",
            "gateway_mac":"aa:bb:cc:dd:ee:ff",
            "bindings":[{"ip":"192.168.1.10","mac":"12:22:33:44:55:66"}]}}}
```

## 6. 错误、权限与确认约定

- 所有新动作统一通过 `drivers.invoke`，请求/响应仍遵循内部协议 v1.1 信封与帧格式。
- `confirm=true` 缺失或非 `true` 一律返回 `ERR_INVALID_PARAMS (-32602)`，不会修改
  驱动状态。
- 驱动不存在、未安装、旧版本不支持对应 IOCTL 时返回 `ERR_BACKEND_UNAVAILABLE`
  (`details.driver` + `details.action` + `details.reason`)；加载器不会在 Mock 后端
  伪造真实驱动状态。
- 幂等与事务：`set_boot_guard` / `set_config` 以整份配置覆盖，校验失败不改变旧状态；
  事件读取 `boot_guard_events` / `events` 会消耗队列，需要审计留存时先保存返回事件。

## 7. 合作方 AI 接入提示词（可直接粘贴）

```text
你正在接入 DreamAV 合作加载器（内部协议 v1.1，Partner Loader 零内置规则）。
1. 通过命名管道完成 session.hello/authenticate/ready 握手；不要直接打开 \\.\DreamAV* 设备或 WESP 句柄。
2. 先调用 system.capabilities 与 drivers.catalog（catalog_version=8，driver_order=[kernel,filter,wfp,arp,guard,wesp,api_guard]），以实时返回为准，不要硬编码动作。
3. 所有事件规则由本合作方用 dreamav.rule.v1 自行创建：rules.validate -> rules.simulate -> rules.create/update/delete/set_enabled。
4. 加载器没有内置规则；rules.builtins 仅返回 count=0 且 deprecated，不得使用 builtin. 前缀创建规则，rules.evaluate 的 include_builtin 不产生任何规则。
5. 事件字段可用 subject.parent_image、object.thread_id 等；BootGuard/DreamAVArp 事件字段见下条；拦截/终止需 rules.write + response.request，否则降级为 alert。
6. MBR/GPT 启动区保护：drivers.invoke(kernel, boot_guard_status/set_boot_guard/boot_guard_events/clear_boot_guard/clear_boot_guard_events)；set_boot_guard 参数 mode/protected_bytes(0 或 512..16777216)/allow_pids(≤8)，mode=off、clear、clear_* 必须 confirm=true。boot_guard_events 会把事件规范化为 boot_raw_write/boot_partition_table/boot_scsi_passthrough 并自动评估本合作方规则，返回 evaluated 条数；PID 信任按数字 PID，存在 PID 复用风险。
7. ARP 防欺骗：drivers.invoke(arp, status/set_config/clear/events/clear_events)；默认仅阻断 gateway_mismatch|static_mismatch；mode=off、clear、clear_events 必须 confirm=true；set_config 整份覆盖，最多 16 条静态绑定（MAC 必须非零单播、flags=0、IP 唯一且不得等于 gateway_ip）；存在 gateway_mac 时必须同时给 gateway_ip，给 gateway_ip 时必须同时给 gateway_mac 或 learn_gateway，learn_gateway 必须有 gateway_ip。events 会把事件规范化为 arp_guard_event（category=network）并自动评估本合作方规则，返回 evaluated 条数；告警 object.event_data 携带完整裁剪详情，规则可用 object.gateway_mismatch 等布尔字段。
8. 文件保护/网络控制只通过 file_protect.* / network.* 操作本合作方层；builtin 层恒关闭；不同 whitelist/blocked 模式冲突返回 ERR_CONFLICT。
9. 遇到 ERR_INVALID_PARAMS 修正参数后重试；ERR_BACKEND_UNAVAILABLE 表示驱动未安装/版本旧，不要重试循环；确认类动作必须显式传 confirm=true。
```

## 8. 许可证与分发边界

| 目录/产物 | 许可 | 分发要求 |
| --- | --- | --- |
| `dreamav/partner/` | MIT + NO CLAUDE（MITNC-1.1，`LicenseRef-MITNC-1.1`，`dreamav/partner/LICENSE`） | 源码可用（非 OSI 开源）；可随发布包提供源码；源码/二进制再分发必须完整附带 `LICENSE` 与 NO CAPTURE 排除条款及声明，不得移除版权/许可/权利管理标识 |
| `driver/` 源码 | 专有（`driver/LICENSE`） | **不得**进入公开/合作方源码包；仓库构建脚本不再把 `driver/` 源码复制进发布包 |
| 编译后的 `.sys/.inf/.cat` 驱动包 | 专有二进制许可 | 可随签名发布包/合作包分发，附带 `driver/LICENSE` 与协议文档 |

> 注：许可证边界变更对后续分发立即生效，但无法改写既有 git 历史；若历史提交中已
> 含驱动源码，应改用私有仓库承载驱动，公开仓库只保留合作加载器与协议/接口文档。