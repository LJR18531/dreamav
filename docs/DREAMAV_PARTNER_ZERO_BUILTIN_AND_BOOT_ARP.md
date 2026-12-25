# 合作加载器 2026-12-25 修订：零内置规则 + BootGuard + DreamAVArp

> 本文档是 `DREAMAV_INTERNAL_PROTOCOL.md` 与 `DREAMAV_PARTNER_LOADER.md` 的**现行补充**；
> 与旧文档冲突处（尤其是旧版 33 条 `builtin.*` 规则、`builtin_policy.json`、
> `catalog_version=6`、五驱动列表）以本文档和 `drivers.catalog` 的实时返回为准。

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
6. **驱动目录升级为 `catalog_version=7`**：
   `driver_order=["kernel","filter","wfp","arp","guard","wesp"]`。
7. **许可证边界**：`driver/` 为闭源专有（`driver/LICENSE`，发布包不携带驱动源码）；
   `dreamav/partner/` 为 MIT 开源（`dreamav/partner/LICENSE`）。

## 2. 合作加载器启动与退出（零内置规则版）

启动顺序：

1. 管理员在 `peers.json` 为合作方登记 `peer_id`、密钥、权限；**规则由合作方自己
   用 `rules.create` 写入**，加载器启动时只加载已有合作方规则，不加载任何内置规则。
2. 加载器打开/绑定所需驱动与端口；若启用自保护，则登记加载器的
   `owner="loader"` 保护声明（`--self-protect-ppl` 时附带 PPL）。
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
| `boot_guard_events` | `events.read` | `limit` 可选 `1..128`，默认 128 | `{"events":[...],"count":N}`（**读取并移除**事件） |
| `clear_boot_guard_events` | `driver.write` | `confirm=true` 必填 | `{"ok":true,...}` |

事件字段：`time, disk_index, operation, operation_name(raw_write|partition_table|scsi_passthrough), process_id, blocked, data_length, offset, length`。

保护语义：

- 对每块磁盘 FDO 上层动态挂载过滤设备；仅在 `monitor`/`block` 模式生效；启用进程
  PID 与 PID≤4 自动受信任，`allow_pids` 额外放行最多 8 个 PID。
- 拦截范围：与前 `protected_bytes`（默认磁盘最前 1 MiB）重叠的原始
  `IRP_MJ_WRITE`；分区表/布局控制 IOCTL（`IOCTL_DISK_SET_DRIVE_LAYOUT(_EX)`、
  `IOCTL_DISK_SET_PARTITION_INFO(_EX)`）；带写/格式化 CDB 的 SCSI pass-through。
- `monitor` 只记录事件不阻断；`block` 同时记录并阻断。没有挂载任何磁盘时
  `set_boot_guard` 返回 `ERR_BACKEND_UNAVAILABLE`，`details.reason="driver_unavailable"`。

示例：

```json
{"method":"drivers.invoke","params":{
  "driver":"kernel","action":"set_boot_guard",
  "params":{"mode":"block","protected_bytes":1048576,"allow_pids":[]}}}
```

## 5. DreamAVArp（`drivers.invoke`，driver=`arp`）

驱动：独立 NDIS 6.30 LWF，版本 `1.0.0`；设备 `\\.\DreamAVArp`；INF 安装需按 NDIS
轻量过滤方式（`netcfg -l DreamAVArp.inf -c p -i DreamAVArp` 或等价方式），不能只
`sc create`。控制设备 ACL 仅允许 SYSTEM/Administrators；合作方经加载器调用。

| 动作 | 权限 | 参数 | 返回要点 |
| --- | --- | --- | --- |
| `status` | `driver.read` | `{}` | `version/mode/active/flags/flag_names/block_reasons/block_reason_names/window_seconds/attached_interfaces/binding_count/queued_events/dropped_events/observed/blocked/last_error/gateway_ip/gateway_mac/effective_gateway_mac` |
| `set_config` | `driver.write` | `mode` 可选 `off|monitor|block`（默认 `monitor`；`off` 需 `confirm=true`）；`flags` 可选 `learn_gateway` / `allow_unicast_only`（名称数组、逗号分隔或位掩码）；`block_reasons` 可选原因名数组/位掩码；`window_seconds` 可选（`0`=300，否则 `5..3600`）；`gateway_ip`、`gateway_mac` 可选；`bindings` 可选 `[{ip,mac}]` 最多 16 条 | 最新状态结构（整份配置快照替换旧配置） |
| `clear` | `driver.write` | `confirm=true` 必填 | 关闭并清空配置后的状态 |
| `events` | `events.read` | `limit` 可选 `1..128`，默认 128 | `{"events":[...],"count":N}`（**读取并移除**） |
| `clear_events` | `driver.write` | `confirm=true` 必填 | 清空事件环后的状态 |

`block_reasons` 位值：`gateway_mismatch=1`、`static_mismatch=2`、
`duplicate_claim=4`、`invalid_sender=8`；**默认 `BlockReasons=3`**（仅网关/静态绑定
不匹配阻断）。`duplicate_claim`/`invalid_sender` 默认只检测上报，合作方显式加入
`block_reasons` 后才阻断，以压低误报。`window_seconds` 用于重复 IP-MAC 声明的
去抖窗口。

事件字段：`time, interface_index, direction(inbound|outbound), direction_code,
operation(request|reply), operation_code, reasons, reason_names, blocked,
sender_mac, sender_ip, target_mac, target_ip`。

保护语义（Ethernet ARP，含 802.1Q/S-VLAN 标签）：

- `gateway_ip`/`gateway_mac` 静态绑定生效后，不匹配该网关 MAC 的 ARP 声明命中
  `gateway_mismatch`；`flags=["learn_gateway"]` 允许从首个观测到的网关应答学习
  有效网关 MAC（存在被首包投毒风险，仅建议受控网络使用）。
- `bindings` 静态 IP-MAC 表不匹配命中 `static_mismatch`；同一接口同一 IP 出现
  不同 MAC 声明命中 `duplicate_claim`。
- `flags=["allow_unicast_only"]` 拒绝多播/广播发送方 MAC，命中 `invalid_sender`。
- 仅当命中原因位包含于 `BlockReasons` 且模式为 `block` 时丢弃该帧；`monitor`
  模式全部只记录不丢弃。

示例：

```json
{"method":"drivers.invoke","params":{
  "driver":"arp","action":"set_config",
  "params":{"mode":"block",
            "flags":["learn_gateway"],
            "block_reasons":["gateway_mismatch"],
            "gateway_ip":"192.168.1.1",
            "gateway_mac":"aa:bb:cc:dd:ee:ff",
            "bindings":[{"ip":"192.168.1.10","mac":"11:22:33:44:55:66"}]}}}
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
2. 先调用 system.capabilities 与 drivers.catalog（catalog_version=7，driver_order=[kernel,filter,wfp,arp,guard,wesp]），以实时返回为准，不要硬编码动作。
3. 所有事件规则由本合作方用 dreamav.rule.v1 自行创建：rules.validate -> rules.simulate -> rules.create/update/delete/set_enabled。
4. 加载器没有内置规则；rules.builtins 仅返回 count=0 且 deprecated，不得使用 builtin. 前缀创建规则，rules.evaluate 的 include_builtin 不产生任何规则。
5. 事件字段可用 subject.parent_image、object.thread_id 等；拦截/终止需 rules.write + response.request，否则降级为 alert。
6. MBR/GPT 启动区保护：drivers.invoke(kernel, boot_guard_status/set_boot_guard/boot_guard_events/clear_boot_guard/clear_boot_guard_events)；set_boot_guard 参数 mode/protected_bytes(0 或 512..16777216)/allow_pids(≤8)，mode=off、clear、clear_* 必须 confirm=true。
7. ARP 防欺骗：drivers.invoke(arp, status/set_config/clear/events/clear_events)；默认仅阻断 gateway_mismatch|static_mismatch；mode=off、clear、clear_events 必须 confirm=true；set_config 整份覆盖，最多 16 条静态绑定。
8. 文件保护/网络控制只通过 file_protect.* / network.* 操作本合作方层；builtin 层恒关闭；不同 whitelist/blocked 模式冲突返回 ERR_CONFLICT。
9. 遇到 ERR_INVALID_PARAMS 修正参数后重试；ERR_BACKEND_UNAVAILABLE 表示驱动未安装/版本旧，不要重试循环；确认类动作必须显式传 confirm=true。
```

## 8. 许可证与分发边界

| 目录/产物 | 许可 | 分发要求 |
| --- | --- | --- |
| `dreamav/partner/` | MIT（`dreamav/partner/LICENSE`） | 开源；可随发布包提供源码 |
| `driver/` 源码 | 专有（`driver/LICENSE`） | **不得**进入公开/合作方源码包；仓库构建脚本不再把 `driver/` 源码复制进发布包 |
| 编译后的 `.sys/.inf/.cat` 驱动包 | 专有二进制许可 | 可随签名发布包/合作包分发，附带 `driver/LICENSE` 与协议文档 |

> 注：许可证边界变更对后续分发立即生效，但无法改写既有 git 历史；若历史提交中已
> 含驱动源码，应改用私有仓库承载驱动，公开仓库只保留合作加载器与协议/接口文档。