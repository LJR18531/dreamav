# DreamAVWfp 深度主动防御（2026-12-19）

本轮把自研 WFP callout 驱动 `DreamAVWfp` 从“只做规则表裁决”推进到：

1. **内核阻断事件遥测**：所有最终 `BLOCK` 命中的新连接授权都记录到非分页内存环形缓冲（256 条），用户态可按序列号游标读取，用于 Guard 审计、场景关联与误报聚合。
2. **进程级网络隔离**：`contain_process()` 在一个原子 WFP 规则表更新中按 PID 和/或程序 AppId 添加高优先级出/入站 BLOCK 规则；失败不会半写入，`unblock(key)` 可逐条解除。
3. **Guard 闭环**：Guard 后台轮询 WFP 阻断事件，默认拒绝/防火墙规则与 Guard 主动封禁区分信号；出站非网络控制阻断与恶意落地/AMSI 命中组成 `scenario.network_c2_chain`，同源 IP 的入站阻断与暴力破解组成横向移动链。高频重复阻断按 15 秒窗口聚合，避免写爆审计日志。
4. **CLI 可操作性**：`python -m dreamav.network.wfp_cli` 新增 `events`、`clear-events`、`contain` 子命令。

> 边界保持不变：驱动工作于 WFP **ALE 连接授权层**（TCP/UDP 新连接），不是逐包内容检测；不会强制重新授权已经建立的连接；规则表与事件环都是易失的，驱动/BFE 重启后需由 Guard/网络控制重新下发策略。事件环不是持久化日志，被覆盖会由 Guard 记录 `wfp_events_lost`。

## 1. 驱动 ABI 增量（ABI 2 兼容）

- `DREAMAV_WFP_DRIVER_VERSION = 0x00010201`（1.2.1）。
- `GET_VERSION.Flags` 新增 `DREAMAV_WFP_CAP_EVENTS (4)`；旧驱动不置位时，用户态 `wfp_backend.events()` 返回 `unsupported=true` 并提示升级到 1.2.1+，不会误读事件结构。
- ABI 2 的规则结构 `DREAMAV_WFP_RULE` 与既有控制码 `0x800..0x804` 完全不变。
- 新增控制码：

| 控制码 | IOCTL | 访问 | 作用 |
| --- | --- | --- | --- |
| `0x805` | `DREAMAV_WFP_GET_EVENTS` | `FILE_READ_DATA` | 按 `AfterSequence` 读取 BLOCK 事件环形队列 |
| `0x806` | `DREAMAV_WFP_CLEAR_EVENTS` | `FILE_WRITE_DATA` | 清空事件环（不重置序列号，避免混淆客户端游标） |

### 事件结构

- 查询输入 `DREAMAV_WFP_EVENT_QUERY`（24 字节）：`Size=24, Version=2, AfterSequence, MaxCount(0..256, 0=按缓冲区容量), Reserved=0`。
- 响应头 `DREAMAV_WFP_EVENT_HEADER`（48 字节）：`Size, Version, Count, Capacity, FirstSequence, NextSequence, OldestSequence, Dropped`。
- 事件 `DREAMAV_WFP_EVENT`（216 字节）：规则 ID、事件/规则标志、方向、动作、地址族、协议、序列号、FILETIME、PID、16 字节本/远端地址、端口、AppId 内联前缀（128 字节）与原长度、完整规则标志。
- 序列号在单次驱动加载内从 1 递增、不复用；`AfterSequence` 为独占下界（0 表示从最旧可用事件开始）。若 `OldestSequence > cursor+1` 或 `NextSequence` 推进但无事件返回，说明环形缓冲已覆盖旧事件，Guard 会记录丢失数量。
- 内核对 BLOCK 事件只做定长结构拷贝与自旋锁入队，不分配内存、不阻塞等待；不会记录 PERMIT 命中，避免正常流量刷屏。

## 2. 用户态接口

- `dreamav.network.wfp_client`：
  - `WfpClient.events(after_sequence=0, max_count=0)` 返回规范化事件：`sequence/rule_id/action/direction/family/protocol/local_address/local_port/remote_address/remote_port/process_id/app_id/rule_flags/rule_network_policy/time` 等；IPv4/IPv6 自动格式化，AppId 前缀尝试 UTF-16LE 解码，否则十六进制。
  - `WfpClient.clear_events()` 清空事件环。
  - `version()` 的 capabilities 增加 `events` 与 `event_capacity`。
- `dreamav.network.wfp_backend`：
  - `events(after_sequence, max_count)` / `clear_events()`：返回统一 `ok/error` 字典。
  - `contain_process(process_id=0, program="", direction="both", name="", priority=0x7FFFFFFF)`：PID 与程序至少提供一项；`both` 同时下发入站/出站 BLOCK；支持 CAS 重试并保留网络控制/其他规则；驱动未就绪时明确失败，不静默回退到仅按 IP 的 Windows 防火墙。
  - 返回 `keys`（形如 `callout:<id>`），用 `unblock(key)` 逐个释放；网络控制保留编号段规则仍受保护不可误删。
- Guard 配置：`wfp_telemetry` 默认 `true`，`wfp_poll_s` 默认 `0.5` 秒（范围 0.2–30）；驱动不可用时自动退避到 1–5 秒重试，不刷错误日志。
- CLI：

```powershell
python -m dreamav.network.wfp_cli status
python -m dreamav.network.wfp_cli events --after 0 --max-count 256
python -m dreamav.network.wfp_cli clear-events
python -m dreamav.network.wfp_cli contain --pid 4321 --direction both --name Contain-PID-4321
python -m dreamav.network.wfp_cli contain --program "C:\Temp\bad.exe" --direction outbound
```

## 3. 主动防御规则与场景联动

- 事件适配器 `dreamav/guard/wfp_events.py` 的 `WfpEventTracker`：
  - 游标推进、驱动重载（序列号回落）自动复位、首次启动不把历史序列误报为丢失。
  - 按 `(rule_id, direction, pid, family, protocol, 五元组)` 在 15 秒窗口内聚合重复阻断，下一次上报附带 `occurrences`。
  - 网络控制策略规则（`rule_network_policy=true`）：入站判 `info`，出站判 `suspicious`；Guard/手工/合作方非网络控制阻断判 `high`。
  - 输出信号：`network.wfp_outbound_blocked`、`network.wfp_inbound_blocked`、`network.wfp_policy_outbound_blocked`、`network.wfp_policy_inbound_blocked`。
- Guard 场景：
  - `scenario.network_c2_chain`（high，T1071）：非网络控制出站阻断 + 300 秒内恶意文件/AMSI/高危脚本落地证据。
  - `scenario.lateral_movement_chain` 扩展：同源 IP 暴力破解后出现 WFP 入站阻断（策略或 Guard 规则）也可完成横向移动链。
- `wfp_events_lost` Guard 审计事件记录被环形缓冲覆盖的事件数，用于发现轮询阻塞或事件风暴。

## 4. 验证

- `dreamav/guard/wfp_events.py` 与 WFP 客户端/后端/CLI 单元测试覆盖：结构布局、IPv4/IPv6/AppId 解码、损坏响应拒绝、游标/丢失/驱动重载、窗口聚合、场景触发、进程隔离原子规则与权限边界、旧驱动 capability 提示。
- `driver/build-wfp.ps1 -Driver DreamAVWfp`（WDK 10.0.26100.0 Release + MSVC `/analyze`）通过：`Driver.c` 无新增源码级诊断，InfVerif/Inf2Cat 成功。
- 注意：构建产物为测试/未签名构建时需按 `docs/DRIVER_SIGNING.md` 在隔离 VM 测试签名后验证；本机驱动更新前请先停止运行中的 `DreamAVWfp` 服务。