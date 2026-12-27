# DreamAV 内部协作通信协议 v1.1（2026-12-26 修订）

> **2026-12-26 修订（Partner Loader Profile 现行语义）**：合作加载器**不再内置任何事件规则/策略层**；`rules.builtins` 仅兼容保留并恒返回 `count=0`、`deprecated=true`；`include_builtin` 仍接受布尔值但不注入任何规则；`builtin.` 仍是保留前缀（合作方不得创建/修改）。`drivers.catalog` 升级为 `catalog_version=8`、`driver_order=["kernel","filter","wfp","arp","guard","wesp","api_guard"]`，在 DreamAVKernel 0.16.0 `boot_guard_*` 与 DreamAVArp 1.0.0 基础上新增内核态 API 拦截驱动 DreamAVApiGuard 1.3.0（`api_guard` 动作，见第 13 节；事件经 `normalize_api_guard_event` 进入合作方规则引擎并由后台轮询/`events.poll` 自动排空）。详见 `docs/DREAMAV_PARTNER_ZERO_BUILTIN_AND_BOOT_ARP.md` 与 `docs/ACTIVE_DEFENSE_DRIVER_STACK.md` 第 12 节；下文旧的内置规则/五驱动描述如与本文冲突，以新文档和 `drivers.catalog` 实时返回为准。
>
> **DreamAVApiGuard 1.8.1 多租户与 512 规则池（当前，2026-12-27）**：合作加载器固定使用合作租户 `owner_id=1`（DreamAV 主程序直接使用系统租户 `owner_id=0`）；两租户各自拥有规则子集、模式、锚点与 64 条事件环，共享 **512** 条规则总池、单租户上限 **480** 条并至少为另一租户硬保留 **32** 槽（系统内置 319 条：233 block / 86 monitor，系统常驻时合作租户最多可用 193 槽），池满不驱逐；驱动按租户/类型索引规则匹配。1.8.1 保持 wire layout 不变，租户规则压缩改用 overlap-safe `RtlMoveMemory`。对旧单租户或 256 槽驱动（`max_owners<2` 或 `max_rules<512`）返回 `ERR_CONFLICT`（`details.reason="driver_version_conflict"`）；`set_rules` 池满返回 `ERR_CONFLICT`（`details.reason="rule_capacity_exhausted"`）；`events` 返回 `owner_id/owner` 且 limit 上限 64。`SET_RULES`/`GET_RULES` wire 尺寸为 **675848 字节**（8+512×1320），客户端 `set_rules` 仅发送 `8+N×1320` 前缀；`version` 返回 `driver_version="1.8.1"`、`max_rules=512`。详见 `docs/DREAMAV_APIGUARD_1.2_MULTI_TENANT.md` 与 `docs/KERNEL_RULES_APIGUARD_224.md` 第 22 节。

状态：规范定稿（2026-12-19，v1.1 会话层与安全加固）；参考编解码实现：`dreamav/ipc/protocol.py`（本文件与代码保持逐字节一致）。
适用对象：DreamAV 主程序、DreamAV 自研驱动/Guard 适配层，以及需要与 DreamAV 协作的**其他自制杀毒软件/EDR**（下称“合作方”）。合作方通常会让 AI 根据本规范直接生成接入代码，因此本文给出完整线格式、握手、鉴权、会话状态、方法、事件/规则模式、错误码、测试向量与接入检查表。

> 设计目标：本机可信进程间协作，低耦合、可版本协商、可重放检测、可审计、默认最小权限。协议不提供远程网络监听，不传输可执行代码。
>
> **v1.1 相对 v1.0 的改进（帧格式与 v1.0 完全兼容）**：
> 1. `session.hello` 显式协商 `1.1/1.0`（服务端用 `negotiate_version`，客户端可用 `make_hello`；`hello` 帧用 `pack_hello_frame` 生成全零 MAC/seq=0），服务端优先选择双方共同支持的最高版本；v1.0 合作方无需改动即可继续连接。
> 2. v1.1 会话密钥绑定 `nonce_c` + `nonce_s`（`derive_session_keys`），并增加服务端证明 `server_proof` 实现双向认证；v1.0 的 `preauth_key`/`auth_proof`/`derive_keys`/帧 MAC 向量保持不变。
> 3. 新增 `Session` 会话状态机参考实现：严格/滑动窗口序列防重放（`ReplayWindow`）、在途请求超时表（`PendingTable`）、幂等缓存（`IdempotencyCache`）、每方向限流桶（`TokenBucket`）。
> 4. 新增严格 JSON 解码（`decode_message`：拒绝 BOM、非法 UTF-8、重复键、NaN/Infinity、嵌套 > 32、超限 payload）与更严格的信封/规则校验。
> 5. 新增错误码 `ERR_SESSION_EXPIRED`、`ERR_HANDSHAKE_REQUIRED`、`ERR_TIMEOUT`、`ERR_CANCELLED`、`ERR_BUSY`，错误对象支持可选 `retry_after_ms`；请求信封支持可选 `deadline_ms`/`idempotency_key`/`trace_id`。

---

## 1. 信任模型与传输

### 1.1 传输

| 项 | 规定 |
| --- | --- |
| 端点 | Windows 命名管道 `\\.\pipe\DreamAV.Internal.v1`（`protocol.PIPE_NAME`） |
| 管道模式 | 字节流（`PIPE_TYPE_BYTE`）；由本协议自行分帧 |
| 网络暴露 | 无。不监听 TCP/UDP，不接受远程命名管道连接 |
| 服务端 | 仅 DreamAV 服务端（SYSTEM/Administrator）创建管道实例 |
| 客户端 | 合作方进程，需具备管理员令牌；通过 `GetNamedPipeClientProcessId` 校验 PID 与可执行文件 SHA-256（如配置） |
| 管道 ACL | SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`：仅 SYSTEM 与 Administrators 完全访问 |
| 并发 | 每合作方最多 4 条连接；每条连接独立握手、独立序列号 |
| 空闲超时 | 无心跳 45 秒服务器主动断开；`ping` 建议 15 秒一次 |
| 协议版本 | `SUPPORTED_VERSIONS = ("1.1", "1.0")`；默认 v1.1，v1.0 向后兼容 |

边界：合作方不是 DreamAV 的“远程控制端”。所有请求只能在本机命名管道上由已登记合作方发起，受权限位和本地安全策略约束；DreamAV 不会接受合作方关闭自保护、清空规则、修改安全配置等请求。

### 1.2 角色与权限位

| 权限 | 含义 | 默认是否授予 |
| --- | --- | --- |
| `system.read` | 查询版本、状态、能力 | 是 |
| `system.shutdown` | 请求合作加载器优雅退出（必须 `confirm=true`；先回响应再停管道/撤销自保护/关闭锚点；仅授予可信管理调用方） | 否 |
| `events.read` | 订阅 DreamAV 事件流 | 是 |
| `events.publish` | 向 DreamAV 投递合作方观测事件 | 是 |
| `intel.write` | 提交 IOC 情报 | 是 |
| `scan.request` | 请求文件/进程内存扫描 | 否 |
| `rules.read` | 读取规则目录/规则说明 | 是 |
| `rules.simulate` | 在给定事件上干跑规则匹配 | 是 |
| `rules.write` | 修改**本合作方自己的**规则（仅合作加载器模式开放） | 否 |
| `response.request` | 请求终止进程/隔离文件等处置（可能触发本地确认） | 否 |
| `protection.read` | 查询自保护声明与驱动保护状态（仅可见自己的及内置/加载器声明） | 否 |
| `protection.write` | 声明/撤销需要内核自保护的合作方进程（受镜像/创建时间绑定与归属隔离约束） | 否 |
| `ppl.read` | 查询实验性 PPL-like 进程保护声明与驱动实时状态（仅可见自己的及内置/加载器声明） | 否 |
| `ppl.write` | 声明/撤销合作方自己的实验性 PPL-like 进程保护（仅 `antimalware` 等级，需驱动 0.13.18+，不是 Microsoft 官方 PPL/ELAM） | 否 |
| `file_protect.read` | 查询高级文件保护的内置层/合作方层与生效摘要 | 否 |
| `file_protect.write` | 管理合作方自己的文件保护路径、进程授权与层启停（不能修改内置层） | 否 |
| `network.read` | 查询/预演网络控制合并策略（不泄露其他合作方的原始层） | 否 |
| `network.write` | 设置/清除合作方自己的网络控制层并应用到 DreamAVWfp 过滤器 | 否 |
| `driver.read` | 经合作加载器 `drivers.catalog/status/invoke` 查询全部驱动/平台目录与状态并调用只读动作（Kernel 只读/扫描/审计/PPL 查询、Filter/WFP/Guard 状态、WFP 统计/规则/版本、WESP 探测/导出/调试标记/50 条防御规则目录与离线评估/12 条原生 BLOCK 规则目录/`schema` 能力发现/事件缓冲与过滤/指标/异步队列统计），另用于 `filter.access_status` | 否 |
| `driver.write` | 经 `drivers.invoke` 调用有状态的驱动/平台控制动作（Kernel 事件清理、内核终止、块/放行名单、模式/保护模式、自保护锚点启用、旧版自保护兼容入口、驱动策略/哈希、`clear_events`；WFP 合作方保留段 `rule_add/rule_delete/rules_apply/rules_clear/clear_rules`；Guard `set_policy`/`reset`；WESP `start`/`stop`/`clear_events`）；内核保护/PPL 声明分别需要 `protection.write`/`ppl.read`/`ppl.write`，Filter 访问控制重应用/清理需要 `file_protect.write` | 否 |

在旧版 DreamAV 主服务端中，`rules.write`、`policy.write`、自保护/驱动策略修改不通过本协议开放；只能由 DreamAV 管理员在本机管理界面或专用管理 CLI 操作。**新增 `system.shutdown` 权限位（默认不授予）是合作加载器的管理扩展**：具备该权限的已认证合作方发送 `{"confirm":true,"reason":"可选 ≤256 字符"}` 后，加载器先返回成功响应、再按“停管道/关流 → 撤销 loader 保护声明 → 关闭内核锚点 → 释放驱动”顺序优雅退出；`session.bye` 仍只关闭当前连接，不会停止加载器。加载器在 `serve` 启动时注册 `SetConsoleCtrlHandler` 忽略 Windows 控制台控制事件（Ctrl+C/Ctrl+Break/Close/Logoff/Shutdown），模拟 Ctrl+C 不能使主动防御掉线。**合作加载器模式**（见 `docs/DREAMAV_PARTNER_LOADER.md`）中，DreamAV 合作加载器是合作方调用自研驱动的唯一入口，`rules.write` 只授予该合作方自己的规则文件，不能读取或修改其他合作方及 DreamAV 内置规则；`block`/`terminate` 主动执行还要求同时具备 `response.request`。自保护、高级文件保护与网络控制同样采用“内置层不可变 + 合作方独立层按规则合并”的方式开放：合作方只能声明/修改自己的条目，内置层由管理员配置的 `builtin_policy.json` 提供且不能通过协议修改；冲突按本文/合作加载器文档规定的确定性规则处理或返回 `ERR_CONFLICT (4090)`。PPL-like 进程保护是自保护声明的可选扩展：它通过 `protection.set_ppl/clear_ppl/ppl_status` 经合作加载器调用 DreamAVKernel `0x823/0x824`，受 `ppl.read/ppl.write` 权限约束，采用引用计数合并，内置层可在 `protected_processes[].ppl` 中声明且不可被合作方撤销；它只是实验性 EPROCESS 近似（`0x31/7/7`），**不是微软官方 PPL/ELAM 授权**。全驱动调用由加载器独占所有设备与单连接端口，并通过 `drivers.catalog/status/invoke` 暴露 `DreamAVKernel`、`DreamAVFilter`、`DreamAVWfp`、`DreamAVGuard` 四个自研驱动以及 Windows 平台 **WESP（Windows Endpoint Security Platform）** 的**全部运行时动作**（`catalog_version=6`，`driver_order=["kernel","filter","wfp","guard","wesp"]`；`driver.read/driver.write` 默认不授予；Kernel 写/控制与事件排空（含 0.14.0+ 句柄剥离审计 `handle_audit_status/drain_handle_events/clear_handle_events` 与远程线程防护 `thread_guard_status/set_thread_guard`，0.15.0+ 线程防护 2.0 额外剥离跨进程线程句柄控制写权限）、WFP 合作方专属保留段 `0x4E440000..0x4E440FFF` 规则读写、1.5.0+ 内核应急网络锁定 `lockdown_status/lockdown_enable/lockdown_release`（`lockdown_release` 需 `confirm=true`）与 1.6.0+ 内核出口速度守卫 `egress_guard_status/egress_guard_enable/egress_guard_clear`（`egress_guard_clear` 需 `confirm=true`）与 1.7.0+ 内核入站扫描守卫 `sweep_guard_status/sweep_guard_enable/sweep_guard_clear`（`sweep_guard_clear` 需 `confirm=true`，按来源 IP 固定 64 桶）与 1.8.0+ 内核出站端口扫描守卫 `port_scan_guard_status/port_scan_guard_enable/port_scan_guard_clear`（`port_scan_guard_clear` 需 `confirm=true`，按 PID 固定 64 桶）、Filter 受控 `access_status/access_reapply/access_clear`、Guard 策略、WESP 50 条防御规则目录与离线评估/12 条原生 BLOCK 规则目录/`schema` 能力发现/托管监控 `start/stop`/事件缓冲过滤 `events/clear_events`/指标均可用；内核保护/PPL 动作委托给同一保护声明管理器；WESP 由加载器持有唯一 `WespMonitor`，事件经有界异步队列归一化后进入内置+合作方规则引擎；不包含驱动安装/加载，WESP 随 Windows 11 25H2/26H2 预览版提供，无需也无法由 DreamAV 安装；**低于 Windows 11（NT build < 22000，如 Windows 10）时 `wesp.probe/status` 返回 `os_supported=false, os_below_windows_11=true, requires_windows_11=true, loadable=false, reason="wesp_requires_windows_11"` 及明确不可用错误，`wesp.start` 返回不可重试的 `ERR_BACKEND_UNAVAILABLE(reason="wesp_requires_windows_11")` 且不拉起 worker；Windows 11 正式版/缺运行时分别返回 `wesp_preview_build_required`/`wesp_runtime_missing`**）。所有动作的权限表、参数、冲突原因与错误语义见 `docs/DREAMAV_PARTNER_LOADER.md` 5.8，合作方 AI 应以 `drivers.catalog` 动态读取为准。启动/退出顺序与加载器默认自保护（内核锚点 → loader 自身声明，失败 fail-closed；退出先停管道/关活跃流 → 撤销 loader 声明 → 关闭锚点 → 释放各驱动连接）见该文档 2.1.1。`drivers.*` 的边界：永远拒绝 `set_kernel_self_protection(false)`，受保护声明/自保护下拒绝 `set_protection_mode("disabled")`，受管块名单存在时拒绝 `clear_processes/clear_keys`，存在外部/网络控制规则时拒绝 `clear_rules`，存在有效文件保护规则时拒绝 `access_clear`；WFP 原始写使用 generation CAS 并自动重试。

### 1.3 合作方登记文件

路径：`%ProgramData%\DreamAV\peers\peers.json`（ACL 仅 SYSTEM/Administrators 可读写；DreamAV 启动时及收到 `SIGHUP`/管理命令时重载）。示例：

```json
{
  "schema": "dreamav.peers.v1",
  "peers": [
    {
      "peer_id": "partner.vendor.av",
      "name": "Example Partner AV",
      "enabled": true,
      "secret_hex": "64位十六进制密钥（32字节随机数，至少32字节）",
      "permissions": ["system.read", "events.read", "events.publish", "intel.write", "scan.request", "rules.read", "rules.simulate"],
      "binary_sha256": ["可选：合作方主程序 SHA-256，小写十六进制"],
      "allowed_categories": ["process", "registry", "handle", "thread"],
      "notes": "合作方描述"
    }
  ]
}
```

- `secret_hex` 推荐 32 字节随机数（64 个十六进制字符）；`protocol._secret_bytes()` 对合法十六进制优先按 hex 解码，否则按 UTF-8 口令字节处理。不得使用低熵短口令。
- `peer_id` 规则：`[A-Za-z0-9._:-]{1,80}`；同一时间一个 `peer_id` 只能由一个合作方使用。
- 鉴权失败连续 5 次锁定该 `peer_id` 60 秒；失败原因对外只返回 `ERR_UNAUTHENTICATED`，不区分“未知 peer”与“密钥错误”；日志不记录密钥/认证证明。

---

## 2. 分帧与密码学

### 2.1 帧格式（网络字节序）

```
+----------------+----------------+--------------------------------+--------------------------+
| length: uint32 | seq: uint32    | mac: byte[32]                  | payload: length bytes    |
| big-endian     | big-endian     | HMAC-SHA256                    | UTF-8 JSON（单对象）      |
+----------------+----------------+--------------------------------+--------------------------+
偏移 0             偏移 4            偏移 8                          偏移 40
```

- `length`：`payload` 的字节数，不含 40 字节头。上限 `MAX_FRAME_BYTES = 1,048,576`（1 MiB）；握手帧另有限制 `MAX_HANDSHAKE_BYTES = 65,536`。超限直接返回 `ERR_PAYLOAD_TOO_LARGE` 并关闭连接。
- `payload`：UTF-8 JSON 对象，不允许 BOM、NaN、Infinity、重复键；单帧只含一个 JSON 对象；嵌套深度 ≤ 32（`MAX_JSON_DEPTH`）。推荐用 `decode_message(payload, expected_version=...)` 严格解析。
- `seq`：每个方向独立计数，32 位无符号回绕；认证完成后每个方向从 `0` 开始，每发送一帧 `+1`。接收方必须严格校验 `seq == expected_seq`（流模式默认严格有序；如启用 `ReplayWindow(window=N)` 最多容忍 N 帧窗口内失序），重复/倒退/窗口外跳号视为 `ERR_REPLAY_DETECTED` 并断开。参考实现：`Session.encode/decode`。
- `mac`：`HMAC-SHA256(key, uint32_be(seq) || uint32_be(length) || payload)`。这避免 JSON 规范化歧义：MAC 覆盖原始 payload 字节。
- 读帧优化：`read_frame` 使用精确分块读取（`_read_exact`），在读取 payload 前先校验长度，避免超大长度声明导致的内存放大与二次拷贝。

### 2.2 握手阶段的密钥

- 握手前 4 帧使用预共享密钥派生：`preauth_key = HMAC-SHA256(secret_bytes, "dreamav-pre-v1")`。
- 认证完成后的两个方向密钥：
  - **v1.1（推荐）**：先绑定双方 nonce 派生根密钥，再按方向扩展（`derive_session_keys()`）：
    ```
    root_v11 = HMAC-SHA256(secret_bytes, "dreamav-v11-kdf\n" + session_id + "\n" + nonce_c + "\n" + nonce_s)
    k_c2s    = HMAC-SHA256(root_v11, "dreamav-c2s-v1-v11\n" + session_id)
    k_s2c    = HMAC-SHA256(root_v11, "dreamav-s2c-v1-v11\n" + session_id)
    ```
  - **v1.0（兼容）**：
    - `k_c2s = HMAC-SHA256(secret_bytes, "dreamav-c2s-v1\n" + session_id)`
    - `k_s2c = HMAC-SHA256(secret_bytes, "dreamav-s2c-v1\n" + session_id)`
    - 详见 `derive_keys()`；v1.1 会话若 `nonce_c`/`nonce_s` 为空时也回退到该函数。
  - `session_id` 为服务端生成的 UUID 字符串（小写标准格式）。详见 `derive_keys()` / `derive_session_keys()`。
- 握手时序与 `seq`：

| 步骤 | 方向 | key | seq | 方法 | 说明 |
| --- | --- | --- | --- | --- | --- |
| 1 | C→S | 无（`mac` 置 32 字节 0） | 0 | `session.hello` | 声明 `peer_id`、协议范围（`min/max`，v1.1 推荐 `1.0..1.1`）、客户端随机数 `nonce_c`（32 hex）、能力；可用 `make_hello()` 生成 |
| 2 | S→C | `preauth_key` | 0 | `session.challenge` | 返回 `session_id`、`nonce_s`（32 hex）、选中的 `protocol`、服务器时间/版本 |
| 3 | C→S | `preauth_key` | 1 | `session.authenticate` | 返回 `proof`（见下） |
| 4 | S→C | `preauth_key` | 1 | `session.ready` | 返回授予权限、限额、订阅上限；v1.1 必须含 `server_proof`；此后双方重置 `seq=0` 并切换方向密钥 |
| 失败 | S→C | `preauth_key` | 0/1 | `error` | 返回 `ERR_VERSION_UNSUPPORTED`/`ERR_UNAUTHENTICATED`/`ERR_FORBIDDEN`，随后断开 |

客户端认证证明（hex 小写，v1.0/v1.1 相同）：

```
proof = HMAC-SHA256(secret_bytes,
    "dreamav-auth-v1\n" + peer_id + "\n" + nonce_c + "\n" + nonce_s + "\n" + session_id).hex()
```

v1.1 服务端证明（hex 小写，`server_auth_proof()`；客户端必须用 `verify_proof()` 常量时间比较，不等则断开）：

```
server_proof = HMAC-SHA256(secret_bytes,
    "dreamav-auth-s2c-v1\n" + peer_id + "\n" + nonce_c + "\n" + nonce_s + "\n" + session_id).hex()
```

版本协商：客户端 `session.hello.params.protocol = {"min": "1.0", "max": "1.1"}`；服务端用 `negotiate_version()` 选择双方共同支持的最高版本并在 `session.challenge`/`session.ready` 的 `protocol` 字段返回。若没有交集返回 `ERR_VERSION_UNSUPPORTED (4201)`，`details.supported` 为 `["1.1","1.0"]`。v1.0 客户端可继续发送 `{"min":"1.0","max":"1.0"}`，服务端选中 `1.0` 后沿用旧 KDF 且不强制校验 `server_proof`。

服务端收到 `authenticate` 后必须用常量时间比较；成功后发送 `session.ready`。握手步骤 1–4 的请求 `id` 也必须唯一；步骤 1 因尚未选定密钥不验 MAC，但解析前必须检查 `length <= 65536` 且只提取握手字段。服务端应使用 `nonce_c` 与自身生成的 16 字节随机 `nonce_s` 防止重放；握手失败/超时/重复 nonce 都应关闭连接并审计。

### 2.3 会话内消息信封

所有 payload JSON 的公共字段：

```json
{
  "v": "1.0",
  "id": "uuid-v4",
  "type": "request | response | event | error",
  "method": "session.ping",
  "params": {},
  "ts": "2026-12-19T00:00:00Z"
}
```

- `v`：协议版本字符串，必须为 JSON 字符串，接受 `"1.1"` 与 `"1.0"`（v1.1 实现默认生成 `"1.1"`；数值 `1.1` 等非字符串一律拒绝）；其他版本不兼容返回 `ERR_VERSION_UNSUPPORTED (4201)`，`details.supported=["1.1","1.0"]`。
- `id`：本条消息唯一 UUID/字符串（1–64 字符，禁止控制字符）；响应/错误通过 `reply_to` 指回请求 `id`。
- `type`：
  - `request`：必须含 `method`（1–128 字符，禁止控制字符）、`params`（对象，不能省略）；v1.1 可选 `deadline_ms`（1–600000 正整数，不得为布尔值）、`idempotency_key`（1–128 字符，禁止控制字符）、`trace_id`（1–64 字符，禁止控制字符）；
  - `response`：`ok: true`，必须含 `reply_to`、`result`（对象，不能省略）；v1.1 可选 `trace_id`；
  - `error`：`ok: false`，必须含 `reply_to`、`error: {code:int, message:str, retryable:bool, details:object}`（`retryable`/`details` 可缺省）；可选 `retry_after_ms:int >= 0`（不得为布尔值）；
  - `event`：服务端推送，`method` 为 `"event.notify"` 或 `"events.gap"`，`params` 含 `subscription_id`、`event_seq`、`event`（或合成 `events.gap`）；
  - v1.1 信封可选 `meta`（对象）；`deadline_ms`/`idempotency_key` 仅允许出现在 `request`；`ts` 如出现必须为 ≤64 字符的字符串（UTC ISO-8601 秒精度，用于日志关联及请求时效 ±300 秒，不作为防重放唯一依据，由 `seq` 负责）。
  - **版本隔离**：`v="1.0"` 的信封不得携带 `deadline_ms`/`idempotency_key`/`trace_id`/`meta`（返回 `ERR_INVALID_REQUEST`），避免降级协商时被旧实现忽略或误解。
- 严格解析：`decode_message()` 拒绝 UTF-8 BOM、非法 UTF-8、重复 JSON 键、`NaN/Infinity`、嵌套深度 > 32、非对象 payload、`> 1 MiB`、孤立代理字符；`validate_envelope()` 对缺失/非法 `id`、`reply_to`、`ok`、`method`、`error` 结构、`deadline_ms`/`trace_id`/`meta` 越界及版本不匹配返回 `ERR_INVALID_REQUEST`/`ERR_VERSION_UNSUPPORTED`。
- 构造器与校验器一致：`make_request`/`make_response`/`make_error`/`make_event`/`make_hello` 均先做参数校验并调用 `validate_envelope`（`make_event` 还会调用 `validate_event`），非法参数直接抛 `ProtocolError`；`make_request`/`make_response` 在 v1.0 下传入 1.1 专属字段返回 `ERR_VERSION_UNSUPPORTED`。`validate_event` 的事件序列化后 ≤64 KiB，`subject`/`object` 仅接受对象（空列表、空字符串等假值不再被当作缺省），`event_id`/`ts`/`source`/`action` 强制字符串类型与长度限制。
- 幂等：接收方对同一方向最近 10 分钟内相同 `id` 的 `request` 应返回缓存结果而不重复执行有副作用操作（`response.request` 强制要求 `idempotency_key`）；参考实现 `IdempotencyCache(ttl=600, max_entries=4096)` 采用 LRU 淘汰，键优先取 `idempotency_key`，缺省取请求 `id`。

### 2.4 v1.1 会话状态机参考实现

`dreamav/ipc/protocol.py` 提供可直接复用的会话辅助类，AI 生成接入代码时应优先使用它们而不是自行重写状态判断：

| 类/函数 | 作用 | 关键行为 |
| --- | --- | --- |
| `Session(session_id, peer_id, secret, role, version, nonce_c, nonce_s, ...)` | 已认证会话状态 | 按角色选择收发密钥（client: 发 c2s / 收 s2c；server 相反）；`encode(msg)` 校验信封与版本、自动递增 `send_seq` 并封帧；`decode(frame)` 验 MAC → 序列防重放 → 严格 JSON → 版本一致；`track_request`/`accept_response`/`expire_pending` 管理在途请求；`is_expired(idle_timeout=45)` 检测空闲超时；`close()` 后所有操作返回 `ERR_SESSION_EXPIRED`。v1.1 会话必须提供 32 hex 的 `nonce_c` 与 `nonce_s`（缺省或非法直接拒绝，绝不静默回退 v1.0 密钥）；`encode` 对不可序列化消息返回 `ERR_INVALID_REQUEST`；收到 MAC 失败、帧格式错误、重放/乱序、版本不匹配、畸形 JSON 或 EOF 时置 `closed=true`（fail-closed），后续调用统一返回 `ERR_SESSION_EXPIRED`，必须重新握手 |
| `ReplayWindow(window=0)` | 每方向序列校验 | `window=0` 严格 `seq == expected`；`window=N` 允许 N 帧窗口内乱序，仍拒绝重复、过期与超窗跳号；失败统一 `ERR_REPLAY_DETECTED (5105)` |
| `PendingTable(max_pending=64)` | 在途请求超时表 | `add(id, timeout)` 受 `max_pending` 限制（满返回 `ERR_BUSY (4291)`, `retryable=true`）；`resolve(reply_to)` 匹配响应；`expire()` 返回超时请求 ID，调用方应回 `ERR_TIMEOUT (4080)`；请求 `deadline_ms` 会收紧超时（默认 10 秒） |
| `IdempotencyCache(ttl=600, max_entries=4096)` | 幂等缓存 | `get(key) -> (hit, value)`、`put(key, value)`，过期清理 + LRU 淘汰 |
| `TokenBucket(rate, burst)` | 每连接/每合作方限流 | `allow(tokens)`；`retry_after_ms(tokens)` 用于 `ERR_RATE_LIMITED (4290)` 的 `retry_after_ms` 退避提示 |
| `make_hello(...)` / `new_nonce()` | 握手辅助 | 生成 16 字节随机 hex nonce 与标准 `session.hello` 请求；校验 `peer_id`（`[A-Za-z0-9._:-]{1,80}`）、`nonce_c`（32 hex）、`pid`（非负整数）、版本范围 `min<=max` 与 `capabilities` 字符串列表 |
| `negotiate_version(offered)` / `verify_proof(expected, provided)` | 版本/证明校验 | 选择共同最高版本；常量时间比较 hex 证明 |

发送/接收推荐流程（单连接内所有帧都经过 `Session`，不要手工维护 `seq`）：

```python
session = p.Session(session_id=sid, peer_id=peer_id, secret=secret, role="client",
                    version="1.1", nonce_c=nonce_c, nonce_s=nonce_s)
session.send(stream, p.make_request("session.ping", {"nonce": "n1"}))
msg = session.receive(stream)          # 读一帧 + 验 MAC/序列/严格 JSON/版本
assert msg["type"] == "response" and msg["reply_to"] == request_id
```

> `Session.send()` 自动封帧并递增 `send_seq`；`Session.receive(stream)` 使用该会话的接收密钥读取一帧并完成全部校验，无需访问私有字段。任何协议违规都会让该 `Session` 自动 fail-closed，调用方必须关闭连接并重新执行完整握手，不能复用旧 `session_id`/密钥继续收发。帧上限、事件/规则上限、`TokenBucket` 参数必须是有限正数（拒绝 `NaN`/`Infinity`/布尔值）。

---

## 3. 方法总览

| 分组 | 方法 | 方向 | 所需权限 | 说明 |
| --- | --- | --- | --- | --- |
| 会话 | `session.ping` | C→S req / S→C resp | 已认证 | 心跳，返回服务器时间 `ts` |
| | `session.bye` | C→S req / S→C resp | 已认证 | 优雅关闭 |
| | `system.info` | C→S | `system.read` | 版本、后端状态摘要、协议版本 |
| | `system.capabilities` | C→S | `system.read` | 规则数、事件类别、限额、后端（wesp/r0/guard）状态、`warnings`（Windows 10 或更早系统含 `wesp_requires_windows_11` 告警；`system.info` 同步返回 `wesp` 摘要与 `warnings`） |
| | `system.shutdown` | C→S req / S→C resp | `system.shutdown` | 合作加载器优雅退出：要求 `confirm=true`，响应发出后停管道并释放自保护；`session.bye` 只关闭当前连接 |
| 规则 | `rules.list` | C→S | `rules.read` | 列出内置/导入规则元数据（过滤 by severity/event/source） |
| | `rules.validate` | C→S | `rules.simulate` | 校验 `dreamav.rule.v1`，不落盘 |
| | `rules.simulate` | C→S | `rules.simulate` | 对给定事件干跑规则并返回命中与解释 |
| | `rules.get` | C→S | `rules.read` | 按 `rule_id` 返回规则详情（非可执行） |
| 事件 | `events.subscribe` | C→S | `events.read` | 创建订阅、返回 `subscription_id` 与起始序号 |
| | `events.ack` | C→S | `events.read` | 确认已处理到的 `event_seq` |
| | `events.unsubscribe` | C→S | `events.read` | 取消订阅并释放队列 |
| | `event.notify` | S→C push | — | 推送规范事件（`dreamav.event.v1`） |
| | `events.gap` | S→C push | — | 队列溢出/重连丢事件通知 |
| | `events.publish` | C→S req / resp | `events.publish` | 合作方投递自身观测事件，服务器校验、去重、规则匹配、关联 |
| 情报 | `intel.put` | C→S | `intel.write` | 提交 IOC（hash/domain/ip/url/mutex），带 TTL 与置信度 |
| | `intel.query` | C→S | `events.read` | 查询 IOC 是否存在及来源/过期时间 |
| 扫描 | `scan.request` | C→S | `scan.request` | 请求文件/内存/进程扫描，返回 `scan_id` |
| | `scan.cancel` | C→S | `scan.request` | 取消排队/运行中的扫描 |
| 处置 | `response.request` | C→S | `response.request` | 请求终止进程/隔离文件/阻断哈希；可能返回需本地确认 |
| 告警 | `alerts.list` | C→S | `events.read` | 查询近期告警/事件摘要（分页） |
| | `alerts.ack` | C→S | `events.read` | 确认告警（仅影响通知游标，不删除审计） |

### 3.1 合作加载器扩展方法（Partner Loader Profile）

合作方进程不再直接打开 `\\.\DreamAVKernel`，而是连接独立的 DreamAV 合作加载器，通过同一套内部协议调用以下扩展方法（详见 `docs/DREAMAV_PARTNER_LOADER.md`，服务端参考实现 `dreamav/partner/`）：

| 方法 | 所需权限 | 说明 |
| --- | --- | --- |
| `rules.builtins` | `rules.read` | **已废弃兼容方法**：加载器零内置规则，恒返回 `source:"builtin"`、`immutable:true`、`count:0`、`rules:[]`、`deprecated:true`、`reserved_prefix:"builtin."`；合作方不得在 `builtin.` 命名空间创建规则（`ERR_RULE_INVALID`），`rules.create/validate` 使用该前缀返回 `ERR_RULE_INVALID`，`get/update/delete/set_enabled` 返回 `ERR_FORBIDDEN` |
| `rules.create` / `rules.update` / `rules.delete` / `rules.set_enabled` | `rules.write`；`enforcement=block/terminate` 还需 `response.request` | 管理本合作方自己的规则；自动持久化并同步可确定的内核阻断原语。合作加载器零内置规则，只评估合作方规则 |
| `rules.evaluate` | `rules.simulate` | 用当前已启用规则批量评估事件；可选 `include_builtin`（默认 `false`，仅布尔兼容项，不注入任何内置规则） |
| `events.poll` / `alerts.list` | `events.read` | 拉取本合作方的告警事件（`since_seq` 续传）。`events.poll` 同时排空内核通用事件与 BootGuard/DreamAVArp/DreamAVApiGuard 事件环，逐条规范化并评估合作方规则，返回 `backend_poll{ok,processed,error}` 与 `guard_poll{ok,processed,error,boot_guard,arp,api_guard}`（api_guard 不可用时 `{ok:true,processed:0,available:false}`）；`alerts.list` 只读本合作方已入队事件 |
| `driver.status` | `system.read` | 查看加载器后端驱动连接/版本/模式/自保护状态，并返回 `last_guard_poll` 与 `background_poll.last_guard_poll`（含 `api_guard` 排空状态） |
| `events.ack` | `events.read` | 记录本合作方已处理事件序号（不删审计） |
| `events.publish` | `events.publish` | 提交规范事件，按 `event_id` 去重 |
| `response.request` | `response.request` | 当前支持 `action:"terminate_process"`，经加载器调用驱动终止进程 |
| `protection.status` / `protection.list` | `protection.read` | 查看自保护模式摘要及声明列表；合作方只能看到自己的条目及 `builtin`/`loader` 声明，`status` 不返回完整受保护 PID 列表 |
| `protection.protect_process` | `protection.write` | 声明保护一个进程（`process_id`，可选 `image`/`create_time`/`label`）；驱动会阻止结束该进程及写入其内存等危险访问；拒绝 PID 4 与加载器自身 PID |
| `protection.unprotect_process` | `protection.write` | 撤销本合作方对该 PID 的声明；同一 PID 被多合作方/内置层共享时，只有最后一个声明移除才会真正调用驱动移除保护；若撤销者持有最后一个 PPL 声明，会一并清理驱动 PPL-like 状态并返回 `ppl_cleared` |
| `protection.ppl_status` | `ppl.read` | 查看驱动是否支持实验性 PPL-like（需 0.13.18+）、可见声明的 `ppl` 归属及驱动实时字节/应用状态（`ppl_applied`/`ppl_tracked`/`protection_hex`/`signature_level`/`section_signature_level`），不泄露其他合作方声明；`note` 明确非官方 Microsoft PPL/ELAM |
| `protection.set_ppl` | `ppl.write` | 为 `process_id` 声明 PPL-like（`level` 只能 `"antimalware"`，默认值；可选 `image`/`create_time`/`label`）；先建立/复用普通自保护声明再经驱动 `0x823` 写 `Protection=0x31 / Signature=7 / Section=7`，多所有者共享、最多 16 个唯一 PID；仅接受非系统关键且当前未受保护的进程；不支持/拒绝/已保护/配额错误分别映射为 `ERR_BACKEND_UNAVAILABLE(retryable=false)/ERR_FORBIDDEN/ERR_CONFLICT/ERR_PAYLOAD_TOO_LARGE`，新普通声明在失败时回滚 |
| `protection.clear_ppl` | `ppl.write` | 仅撤销本合作方对该 PID 的 PPL 声明（保留普通自保护声明）；仍有其他所有者声明 PPL 时驱动保持不变，最后一个 PPL 声明撤销才经驱动 `0x823(Enable=0)` 恢复原三字节；无声明返回 `ERR_NOT_FOUND`，内置/加载器 PPL 声明返回 `ERR_FORBIDDEN` |
| `file_protect.status` | `file_protect.read` | 查看内置层、本人层与生效/应用摘要（不暴露其他合作方原始层） |
| `file_protect.add_path` / `remove_path` / `grant` / `revoke` / `set_enabled` / `reapply` | `file_protect.write` | 管理本合作方的文件保护层：路径项（`file`/`directory`，禁止系统关键路径、符号链接、ADS）、进程授权权限 `read/write/delete/rename`；与内置层按路径合并，同一路径不得与内置项重复（`ERR_CONFLICT`） |
| `network.status` / `network.preview` | `network.read` | 查看内置层/本人层/合并生效摘要，或对候选策略干跑（无副作用） |
| `network.set_policy` / `network.set_enabled` / `network.clear` / `network.reapply` | `network.write` | 设置本合作方网络层（模式、地址/端口/程序 allow/block、`allow_dns`/`allow_dhcp`）并应用到 DreamAVWfp；非 `normal` 模式与其他层不同则 `ERR_CONFLICT`，`block` 永远覆盖 `allow` |
| `drivers.catalog` | `driver.read` | 返回全驱动调用目录 `catalog_version=8`、`driver_order=[kernel,filter,wfp,arp,guard,wesp,api_guard]`、每个驱动/平台的名称/设备或端口/全部动作及参数说明、`related_methods`、`permissions`；只读不访问驱动 |
| `drivers.status` | `driver.read` | 并行聚合查询七个驱动/平台可用性：返回 `drivers{kernel,filter,wfp,arp,guard,wesp,api_guard}`、`available[]`、`all_available`、`checked_at`；单个不可用仅该条目 `available:false`/`error`/`reason`，不使请求失败（WESP 的 `available` 取 `loadable`）；不写审计 |
| `drivers.invoke` | 按动作：`driver.read` / `driver.write` / `events.read` / `protection.write` / `ppl.read` / `ppl.write` / `file_protect.write` | 经加载器调用指定驱动/平台动作：`params={"driver","action","params"?}` → `{"driver","action","permission","ok","result"}`。目录版本 8 开放全部运行时动作：`kernel` 全部只读/扫描/审计（含 0.14.0+ `handle_audit_status/thread_guard_status`）、`drain_events/drain_image_events/drain_thread_events/drain_handle_events`（`events.read`，消费队列）、BootGuard `boot_guard_status/set_boot_guard/clear_boot_guard/boot_guard_events/clear_boot_guard_events`（事件读取消费队列）、`clear_events/clear_handle_events/set_thread_guard/terminate_process/terminate_thread/add_process/clear_processes/add_key/clear_keys/add_allow_process/clear_allow_processes/set_mode/set_protection_mode/set_kernel_self_protection/set_self_protection/set_driver_policy/set_driver_hashes/clear_driver_hashes`（`driver.write`，`clear_*`/`mode=off` 需 `confirm=true`），`protect_process/unprotect_process/set_ppl/clear_ppl/ppl_status`（分别 `protection.write`/`ppl.write`/`ppl.read`，与 `protection.*` 共用管理器）；`filter` 为 `status/access_status`（`driver.read`）与 `access_reapply/access_clear`（`file_protect.write`）；`arp` 为 `status/set_config/clear/events/clear_events`（`set_config` 整份快照替换并校验网关/绑定关系，`clear`/`clear_events`/`mode=off` 需 `confirm=true`，`events` 读取并移除事件）；`wfp` 为 `status/version/stats/rules`、1.5.0+ `lockdown_status`、1.6.0+ `egress_guard_status`、1.7.0+ `sweep_guard_status` 与 1.8.0+ `port_scan_guard_status`（`driver.read`），合作方保留段 `rule_add/rule_delete/rules_apply/rules_clear/clear_rules`（`driver.write`，`clear_rules` 需 `confirm=true`），`lockdown_enable`（`driver.write`，参数 `ttl_seconds/allow_process_ids/name`）与 `lockdown_release`（`driver.write`，需 `confirm=true`），`egress_guard_enable`（`driver.write`，参数 `mode/window_seconds/connection_threshold/target_threshold/cooldown_seconds/allow_process_ids/evict/name`）与 `egress_guard_clear`（`driver.write`，需 `confirm=true`），以及 `sweep_guard_enable`（`driver.write`，参数 `mode/window_seconds/connection_threshold/port_threshold/cooldown_seconds/allow_sources/evict/name`）与 `sweep_guard_clear`（`driver.write`，需 `confirm=true`；旧驱动返回 `unsupported_driver`），以及 `port_scan_guard_enable`（`driver.write`，参数 `mode/window_seconds/host_threshold/port_threshold/cooldown_seconds/allow_process_ids/evict/name`）与 `port_scan_guard_clear`（`driver.write`，需 `confirm=true`；旧驱动返回 `unsupported_driver`）；`guard` 为 `status`（`driver.read`）与 `set_policy/reset`（`driver.write`）；`api_guard` 为 `status/version/get_rules/rules`（`driver.read`；1.1.0 起 `get_rules/rules` 的驱动 IOCTL 需管理员读写权限）与 `set_mode/set_rules/clear_rules/set_anchor`（`driver.write`，`clear_rules` 需 `confirm=true`）及 `events`（`events.read`）、`clear_events`（`driver.write`，需 `confirm=true`；1.1.0 起锚点非 0 时非锚点 PID 连 `events/clear_events` 也被驱动拒绝）；`wesp` 为 `status/probe/exports/tagging_status/rules/native_rules/rules_evaluate/schema/events/metrics`（`driver.read`）与 `start/stop/clear_events`（`driver.write`，`clear_events` 需 `confirm=true`；`events` 支持 `limit/drain/since_seq/event/category/matched_only` 且 `drain` 仅消费匹配项；`start` 选项相同时 `already_running:true`、不同时先停后启并返回 `restarted:true`；WESP 事件经 4096 有界异步队列归一化进入合作方规则引擎，命中告警 `labels` 含 `source:wesp`）。`boot_guard_events` 与 `arp events` 返回前自动规范化并评估合作方规则、返回 `evaluated`，加载器后台轮询与 `events.poll` 均自动排空这两个事件环；DreamAVApiGuard 1.1.0 事件也由后台轮询与 `events.poll` 自动排空，经 `normalize_api_guard_event` 归一化为 `api_guard_event` 后进入合作方规则引擎（可用 `kernel_api_guard` 模板），驱动未加载时 `guard_poll.api_guard={ok:true,processed:0,available:false}`，不影响其它 poll 结果。销毁性动作需 `confirm=true`；完整动作表/参数/冲突与错误语义见 `docs/DREAMAV_PARTNER_LOADER.md` 5.8。加载器关闭期间新请求返回 `ERR_BACKEND_UNAVAILABLE` |

`rules.validate`、`rules.simulate`、`rules.list`、`rules.get`、`system.info`、`system.capabilities` 与主协议同名语义一致，但在合作加载器中只读写本合作方的规则。加载器模式的事件拉取优先使用 `events.poll`，不要求实现 `events.subscribe` 推送。合作加载器零内置规则（`rules.builtins` 只读废弃，`builtin.` 为保留前缀），只评估合作方规则；自保护进程声明、PPL-like 进程保护（权限 `ppl.read/ppl.write`，驱动 `0.13.18+` 的 IOCTL `0x823/0x824`，独立的 `DREAMAV_PROCESS_PPL_INPUT`/`DREAMAV_PROCESS_PPL_OUTPUT` 结构，详见 `docs/DREAMAV_PARTNER_LOADER.md` 5.4.1 与 `Protocol.h`）、文件保护、网络控制与全驱动网关（`drivers.catalog/status/invoke`，权限 `driver.read/driver.write` 及动作所需的 `events.read/protection.write/ppl.read/ppl.write/file_protect.write`，目录 `catalog_version=8`，加载器独占六个自研驱动设备/端口（kernel/filter/wfp/arp/guard/api_guard）和唯一 WESP 监控 worker 并开放全部运行时动作：Kernel 全部只读/扫描/事件/终止/名单/策略/保护声明/PPL 与 BootGuard（MBR/GPT/启动区写保护），Filter status 与 `access_status/access_reapply/access_clear`，DreamAVArp status/set_config/clear/events/clear_events（ARP 防欺骗），DreamAVApiGuard status/version/set_mode/set_rules/get_rules/rules/clear_rules/events/clear_events/set_anchor（内核态进程/线程句柄、注册表与进程创建拦截，共享 512 条规则池，DreamAV 主程序占用 319 条原创内置规则、合作租户单租户上限 480 且至少保留 32 槽（系统常驻时最多 193 槽），驱动本身零内置规则），WFP 查询及合作方保留段 `0x4E440000..0x4E440FFF` 原始规则读写、内核应急网络锁定 `lockdown_status/lockdown_enable/lockdown_release`、内核出口速度守卫 `egress_guard_status/egress_guard_enable/egress_guard_clear` 与内核入站扫描守卫 `sweep_guard_status/sweep_guard_enable/sweep_guard_clear` 与内核出站端口扫描守卫 `port_scan_guard_status/port_scan_guard_enable/port_scan_guard_clear`（clear 类均需 `confirm=true`，旧驱动 `unsupported_driver`），Guard 策略随加载器连接自动恢复 allow，WESP（Windows 11 25H2/26H2 预览版的微软平台，非自研驱动）`status/probe/exports/tagging_status/rules/native_rules/rules_evaluate/schema/events/metrics` 与 `start/stop/clear_events`（WESP 事件经有界异步队列归一化后进入合作方规则引擎，告警 `labels` 含 `source:wesp`；`events` 支持过滤）；文件保护规则写仍走 `file_protect.*`，网络控制语义仍走 `network.*`，不提供驱动安装/加载，完整参数与边界见 `docs/DREAMAV_PARTNER_LOADER.md` 5.8）以及 `builtin_policy.json`（schema `dreamav.partner.builtin.v1`）示例见 `docs/DREAMAV_PARTNER_LOADER.md` 第 4–5 节。以上均为 v1.1 会话上的新增方法与权限位，不改动帧格式、握手、KDF 或已有方法的线格式，旧合作方无需修改即可继续工作。

所有请求 10 秒内必须收到 `response` 或 `error`（长任务以 `accepted` 立即返回并通过事件推送结果）。请求可通过 `deadline_ms`（1–600000）声明更短/更长的截止时间，服务端与 `PendingTable` 取其与默认超时的较小值；超时返回 `ERR_TIMEOUT (4080)` 并释放待决槽位。未识别方法返回 `ERR_METHOD_NOT_FOUND (-32601)`；同一连接并发请求上限 64，超过返回 `ERR_BUSY (4291)` 且 `retryable=true`。

### 3.1 请求/响应与事件示例

请求：

```json
{
  "v": "1.0",
  "id": "6f5e2f0e-8a1e-4a8f-9d4e-1c7b2f6d8a01",
  "type": "request",
  "method": "events.subscribe",
  "params": {
    "sources": ["wesp", "r0", "partner"],
    "categories": ["process", "registry", "handle", "driver"],
    "min_severity": "medium",
    "rule_ids": [],
    "include_info": false,
    "ack_mode": "client",
    "max_queue": 4096
  },
  "ts": "2026-12-19T00:00:00Z"
}
```

成功响应：

```json
{
  "v": "1.0",
  "id": "a1b2c3d4-0000-4000-8000-000000000001",
  "type": "response",
  "reply_to": "6f5e2f0e-8a1e-4a8f-9d4e-1c7b2f6d8a01",
  "ok": true,
  "result": {
    "subscription_id": "sub-01JABCDEF",
    "granted": {"sources": ["wesp", "r0", "partner"], "categories": ["process", "registry", "handle", "driver"], "max_queue": 4096},
    "start_seq": 0
  },
  "ts": "2026-12-19T00:00:00Z"
}
```

事件推送：

```json
{
  "v": "1.0",
  "id": "evt-frame-0001",
  "type": "event",
  "method": "event.notify",
  "params": {
    "subscription_id": "sub-01JABCDEF",
    "event_seq": 17,
    "event": {
      "schema": "dreamav.event.v1",
      "event_id": "wesp:9ef74208:0000017",
      "ts": "2026-12-19T00:00:01Z",
      "source": "wesp",
      "category": "handle",
      "action": "blocked",
      "severity": "critical",
      "verdict": "malicious",
      "subject": {"pid": 4321, "image": "C:\\Users\\Public\\drop.exe", "user": "S-1-5-21-...", "integrity_level": "medium"},
      "object": {"type": "process", "target_pid": 648, "target_image": "C:\\Windows\\System32\\lsass.exe", "desired_access": 4112},
      "rule": {"id": "wesp.handle.lsass_dangerous_access", "label": "WESP LSASS 危险句柄访问", "version": "2026-12-19", "mitre": ["T1003.001", "T1055"], "action_hint": "block_candidate"},
      "risk": {"score": 0.95, "reason": "对 LSASS 请求读取/写入权限"},
      "raw_ref": {"backend": "wesp", "event_type": 8000, "rule_action": "block"},
      "correlation_id": "corr-7f...",
      "labels": ["credential-access"]
    }
  },
  "ts": "2026-12-19T00:00:01Z"
}
```

错误响应：

```json
{
  "v": "1.0",
  "id": "b2c3d4e5-0000-4000-8000-000000000002",
  "type": "error",
  "reply_to": "6f5e2f0e-8a1e-4a8f-9d4e-1c7b2f6d8a01",
  "ok": false,
  "error": {"code": 4003, "message": "permission denied: events.read", "retryable": false, "details": {"required": "events.read"}},
  "ts": "2026-12-19T00:00:00Z"
}
```

---

## 4. 规范事件 `dreamav.event.v1`

### 4.1 字段

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `schema` | string | 是 | 固定 `"dreamav.event.v1"` |
| `event_id` | string | 是 | 来源内唯一 ID（建议 `<source>:<session/rule>:<递增序号/事件ID>`），服务器 24 小时内按 `event_id` 去重 |
| `ts` | string | 是 | 事件发生时间 UTC ISO-8601（秒或毫秒精度） |
| `source` | string | 是 | `wesp` / `r0` / `guard` / `partner:<peer_id>` / `scan` |
| `category` | enum | 是 | `process/thread/image/file/filesystem/registry/handle/driver/pipe/mailslot/volume/ktm/network/memory/scan/partner_alert/system` |
| `action` | string | 是 | 规范动作：`observed`、`blocked`、`alerted`、`quarantined`、`terminated`、`allowed`、`created`、`written`、`deleted`、`mounted`、`loaded` 等，或 `wesp_*`/`r0_*` 细分动作 |
| `severity` | enum | 是 | `info/low/medium/high/critical` |
| `verdict` | enum | 是 | `benign/info/suspicious/malicious/unknown` |
| `subject` | object | 否 | 发起者：`pid`、`parent_pid`、`image`、`command_line`、`user`（SID 或 `DOMAIN\\user`）、`sha256`、`signer`、`integrity_level`、`session_id` |
| `object` | object | 否 | 操作对象：`type`、`path`、`registry_path`、`value_name`、`target_pid`、`target_image`、`desired_access`、`remote`、`flags`、`pipe_name`、`mailslot_name`、`service_name`、`device_type`、`control_code`、`url`、`ip`、`domain`、`mutex` |
| `rule` | object | 否 | `id`、`label`、`version`、`description`、`mitre`（字符串数组）、`action_hint`（`record/alert/block_candidate`） |
| `risk` | object | 否 | `score`（0.0–1.0）、`reason`、`confidence`（合作方上报置信度） |
| `raw_ref` | object | 否 | 仅存引用/元数据（如 `backend`、`event_type`、`field_states`），不放大对象；原始回调内存不得放入 |
| `correlation_id` | string | 否 | 同一攻击链/调查关联 ID |
| `labels` | string[] | 否 | 标签，≤32 项，每项 ≤64 字符 |

约束：单事件 JSON 序列化后 ≤ 64 KiB；字符串长度 ≤ 4096（命令行 ≤ 8192）；不允许包含二进制大块、内存转储、令牌/密钥；路径使用 Windows 反斜杠形式并保持原样大小写，匹配时由规则引擎自行归一化。

### 4.2 后端事件到规范事件的映射

| 来源事件 | category | 关键映射字段 |
| --- | --- | --- |
| WESP `process_create` | `process` | `subject.pid/image/command_line` |
| WESP `process_terminate` / `process_load_image` | `process` / `image` | `subject.pid`、`object.path` 或 `subject.image` |
| WESP `thread_create` | `thread` | `subject.pid`、`object.target_pid` + `object.remote`/`flags` |
| WESP `file_*` / `fs_*` | `file` / `filesystem` | `object.path`、`subject.pid` |
| WESP `reg_*` | `registry` | `object.registry_path`、`object.value_name` |
| WESP `ob_create_handle` / `ob_duplicate_handle` | `handle` | `subject.pid`、`object.target_pid/target_image/desired_access/kernel_handle` |
| WESP `pipe_create` / `mailslot_create` | `pipe` / `mailslot` | `object.pipe_name` 或 `object.path` |
| WESP `boot_load_driver` | `driver` | `object.path`、`subject.signer`（发布者/颁发者） |
| R0 process/registry/thread/image | 对应 category | `subject.pid/image` 或 `object.registry_path/value_name` 或 `object.path` |
| Guard/扫描器 | `scan`/`partner_alert` | 由 Guard 事件转换 |

DreamAV 侧统一用 `dreamav/wesp/defense.py::evaluate_event()` 对归一化事件做规则匹配；规则目录通过 `rules.list` 暴露。

---

## 5. 规则交换格式 `dreamav.rule.v1`

合作方可以提交规则用于 `rules.simulate`，或在管理策略允许后作为“仅告警/阻断候选”规则导入。规则是**声明式谓词树**，禁止任何脚本/代码字段。

```json
{
  "schema": "dreamav.rule.v1",
  "id": "partner.vendor.encoded_ps",
  "title": "合作方规则：编码 PowerShell",
  "description": "PowerShell 使用 -EncodedCommand 启动",
  "version": "2026.12.19",
  "author": "partner.vendor",
  "severity": "high",
  "verdict_hint": "suspicious",
  "action_hint": "alert",
  "mitre": ["T1059.001", "T1027"],
  "events": ["process_create"],
  "tags": ["powershell", "execution"],
  "condition": {
    "all": [
      {"field": "subject.command_line", "op": "iregex", "value": "(?:^|\\s)(?:powershell|pwsh)(?:\\.exe)?\\b.*-enc(?:odedcommand)?\\b"},
      {"field": "subject.image", "op": "exists"}
    ]
  }
}
```

- `id`：`[A-Za-z0-9._:-]{1,128}`，建议以 `<vendor>.<product>.` 前缀；不可覆盖内置规则 ID（`wesp.*`、`r0.*`、`guard.*` 前缀保留）。
- `title`：非空字符串 ≤ 256 字符；可选 `description` ≤ 2048 字符；可选 `verdict_hint` 必须属于 `benign/info/suspicious/malicious/unknown`；可选 `mitre` 为 ≤ 32 个字符串；整条规则 canonical JSON ≤ 64 KiB。
- `severity`：`info/low/medium/high/critical`；`action_hint`：`record/alert/block_candidate`（`action_hint` 只是提示，不直接要求 `block`）。合作加载器模式额外支持可选顶层字段 `enforcement`：`record/alert/block/terminate`（缺省按 `action_hint` 推导为 `record/alert`，`block_candidate` 仍只推导为 `alert`）和可选 `enabled` 布尔值（缺省 `true`）；只有显式 `enforcement` 为 `block/terminate` 且已授予 `response.request` 才会执行主动拦截/终止。
- 可选顶层扩展（2026-12-19 新增，向后兼容旧规则）：`priority` 为 `-100000..100000` 整数（越大越优先，用于命中结果排序、告警 top rule 抉择与事件索引排序）；`velocity` 为 DreamAV 原创的双窗频率/目标基数子句（见下）；`template` 为模板实例化元数据（`rules.instantiate` 生成，只读记录模板 ID 与解析后的参数）。
- `velocity` 子句（只在用户态规则引擎评估，不能同步为驱动静态块名单）：对象键仅允许 `window_s`、`threshold`、`mode`、`target_field`、`actor_fields`、`sustain_window_s`、`sustain_threshold`、`cooldown_s`。
  - `window_s` 必填，`0.05..3600` 秒；`threshold` 必填，`1..1000000`；
  - `mode` 为 `distinct_targets`（默认，按目标去重计数）或 `count`（按事件次数）；
  - `target_field` 默认 `object.path`；`actor_fields` 默认 `["subject.pid","subject.image"]`，1–4 个字段，按主体分桶；
  - 可选长窗低慢检测：`sustain_window_s`（需 `>= window_s`）与 `sustain_threshold`（需 `>= threshold`）必须同时提供；两窗任一达到阈值即触发；
  - `cooldown_s` 默认等于 `window_s`，触发后进入冷却锁存（冷却期内同桶事件继续命中并返回 `reason:"cooldown"`，不重复累计），冷却结束后重新开始新周期；所有规则/主体桶状态有界（总桶与单桶事件上限），规则更新/删除、合作方规则重置或加载器重启时清空，属易失状态。
- `events`：触发事件名或规范 category 列表；1–128 项，每项 1–128 字符。
- `condition`：递归深度 ≤ 16，总节点数 ≤ 256；节点只能是 `{"all":[...]}`、`{"any":[...]}`、`{"not":{...}}`（这三种组合节点不得混入其他键）或叶子 `{"field","op","value"}`。
- 允许字段（`RULE_FIELD_PATHS`）：`event`、`source`、`category`、`action`、`subject.pid/parent_pid/image/parent_image/command_line/user/sha256/signer/integrity_level`、`object.type/path/value_name/registry_path/target_pid/target_image/desired_access/remote/flags/device_type/pipe_name/service_name/thread_id`、`partner.confidence`、`labels`。其中 `subject.parent_image`（可选）在事件源提供父进程映像时出现（WESP 归一化上下文的 `parent_image`、R0/合作方事件中的 `parent_image`/`parent_path`）；`object.thread_id` 来自 `thread_create` 等线程事件的线程 ID（R0 归一化事件与 WESP `thread_create` 事件都会填充）。两者均可直接用于 `dreamav.rule.v1` 条件叶子。
  - BootGuard / DreamAVArp 事件扩展字段：`object.disk_index/operation/operation_name/offset/length/data_length/blocked`；`subject.ip/mac/interface_index`，`object.interface_index/direction/reasons/reason_names/sender_mac/sender_ip/target_mac/target_ip/gateway_mismatch/static_mismatch/duplicate_claim/invalid_sender`。`object.operation` 在 BootGuard 事件中为整数操作码，在 ARP 事件（`event="arp_guard_event"`）中为 `request|reply` 字符串；规则应按 `events` 区分事件类型。`boot_guard_events` 规范化事件为 `boot_raw_write/boot_partition_table/boot_scsi_passthrough/boot_guard_event`（category=`volume`），`arp.events` 规范化事件为 `arp_guard_event`（category=`network`）；命中告警的 `object.event_data` 保留裁剪后的事件字段。
- 允许操作符（`RULE_OPS`）：`equals/not_equals/contains/icontains/startswith/endswith/glob/path_match/regex/iregex/in/not_in/exists/gt/gte/lt/lte/bitmask_any/bitmask_all`。
  - `regex/iregex` 采用 RE2 兼容子集，模式长度 ≤ 512，禁止回溯引用、环视（`(?=`/`(?!`/`(?<=`/`(?<!`）、命名分组/条件分组；服务器端先校验并用 Python `re` 编译检查语法再执行。
  - `glob` 大小写不敏感（`*`/`?`），其余字符串比较默认区分大小写（`i*` 前缀表示忽略大小写，例如 `icontains`、`iequals`）。
  - `path_match` 为 Windows 路径扩展通配（大小写不敏感、`/` 与 `\\` 归一化、忽略末尾分隔符）：`*` 跨分隔符匹配任意字符、`?` 匹配单字符、`<` 匹配单个路径分量（不跨 `\\`）、位于模式末尾的 `>` 匹配该目录本身或任意后代目录（例如 `C:\\Docs>` 命中 `C:\\Docs` 与 `C:\\Docs\\a\\b.docx`，不命中 `C:\\Docs2`）。模式可用允许列表内的目录变量 `$(SystemRoot)`、`$(SystemDrive)`、`$(ProgramData)`、`$(ProgramFiles)`、`$(ProgramFiles(x86))`（未知或未闭合变量返回 `ERR_RULE_INVALID`）；事件字段值不会被展开变量。模式长度 ≤ 512 且禁止控制字符；编译结果缓存以降低热路径开销。
  - 数值字段支持 `gt/gte/lt/lte`（value 必须是有限数字，不接受布尔值）；位掩码字段支持 `bitmask_any/bitmask_all`（value 必须是非负整数）；`in/not_in` 的 value 必须为非空标量列表（≤ 256 项）；`exists` 若带 value 必须为布尔值。
  - `rules.validate` 在 v1.1 中执行上述全部结构、长度、节点数与类型校验，失败统一返回 `ERR_RULE_INVALID (5101)`。
- `rules.validate` 与 `rules.simulate` 不产生副作用；`rules.simulate` 返回：

```json
{
  "rule_ids": ["wesp.handle.lsass_dangerous_access"],
  "matches": [
    {"rule_id": "wesp.handle.lsass_dangerous_access", "severity": "critical", "verdict": "malicious", "action_hint": "block_candidate", "mitre": ["T1003.001", "T1055"]}
  ]
}
```

AI 生成规则时的硬约束：先用 `rules.validate`，再对至少 3 条良性事件（正常系统进程、普通注册表查询、普通文件读取）和 1 条命中事件调用 `rules.simulate`，确认无误报后才建议导入；任何要求执行命令、读取内存、联网、修改系统设置或绕过确认的“规则”都会被拒绝。

---

## 6. 方法详细定义

### 6.1 `session.hello`（握手）

请求 `params`（v1.1 推荐用 `make_hello(peer_id, nonce_c=..., offered_max="1.1", ...)` 生成）：

```json
{
  "client": {"peer_id": "partner.demo", "name": "Demo Partner", "version": "1.1.0", "pid": 12345, "nonce_c": "11111111111111111111111111111111"},
  "protocol": {"min": "1.0", "max": "1.1"},
  "capabilities": ["events.subscribe", "events.publish", "rules.simulate"]
}
```

服务端用 `negotiate_version(params["protocol"])` 选择交集最高版本；无交集返回 `ERR_VERSION_UNSUPPORTED`。`session.challenge`：

```json
{"session_id": "33333333-3333-3333-3333-333333333333", "nonce_s": "22222222222222222222222222222222", "server_time": "2026-12-19T00:00:00Z", "auth": "HMAC-SHA256", "protocol": "1.1"}
```

`session.authenticate`：`{"session_id": "...", "proof": "<64 hex>"}`。`session.ready`（v1.1 必须带 `server_proof` 与协商后的 `protocol`）：

```json
{"session_id": "...", "peer_id": "partner.demo", "protocol": "1.1", "server_proof": "<64 hex>", "permissions": ["system.read", "events.read"], "limits": {"max_frame_bytes": 1048576, "max_inflight": 64, "max_subscriptions": 8, "rate_per_second": 100, "event_queue": 4096}, "heartbeat_seconds": 15, "idle_timeout_seconds": 45}
```

客户端收到 `session.ready` 后：若 `protocol == "1.1"`，必须用 `verify_proof(server_auth_proof(secret, peer_id, nonce_c, nonce_s, session_id), ready["server_proof"])` 校验服务端身份，不匹配则立即断开且不发送任何会话消息；随后用 `derive_session_keys(secret, session_id, nonce_c, nonce_s, version="1.1")` 派生方向密钥并创建 `Session(version="1.1", ...)`；若协商为 `1.0` 则使用 `derive_keys()`/`Session(version="1.0")`。

### 6.2 `session.ping` / `session.bye`

- `session.ping`：`params: {"nonce": "可选回显"}` → `result: {"pong": true, "nonce": "...", "server_time": "..."}`。
- `session.bye`：`result: {"closing": true}` 后服务端完成响应并关闭连接；在途订阅自动清理。

### 6.3 `system.info` / `system.capabilities`

- `system.info` 返回：
  - `protocol_versions: ["1.0"]`、`server: {"product":"DreamAV","version":"...","host_id":"sha256(machine_guid)前16位"}`；
  - `backends: {"wesp": {"installed": true, "state": "monitoring|degraded|stopped|error", "all_events": true, "defense_rules": true, "active_block": false}, "r0": {"available": true, "version": "..."}, "guard": {"running": true}}`；不返回令牌/密钥/内部路径。
- `system.capabilities` 返回 `categories`（事件类别列表）、`severities`、`rule_count`、`rules_by_severity`、`native_block_rules`（数量与 id 列表，不含可绕过细节）、`limits`、`supports`: `["events.resume","rules.simulate","intel.put","scan.request","response.request"]` 等。
- `system.shutdown`（合作加载器 Profile 扩展，权限 `system.shutdown`，默认不授予）：
  - 请求：`{"confirm": true, "reason": "可选，≤256 字符"}`；缺少 `confirm=true` 或类型错误返回 `ERR_INVALID_PARAMS (-32602)`，无权限返回 `ERR_FORBIDDEN (4003)`。
  - 成功：`{"accepted": true, "shutting_down": true, "already_requested": false, "loader_version": "1.2.0", "request": {"peer_id": "...", "reason": "...", "requested_at": "..."}}`。服务端先发送该响应，再停止监听、关闭连接、撤销 loader 自保护声明、关闭内核锚点并释放驱动。
  - 重复请求返回 `already_requested: true`；加载器已进入关闭流程后其它请求返回 `ERR_BACKEND_UNAVAILABLE (5104, message="loader is shutting down", retryable=true)`。
  - 语义边界：这是“停止整个加载器进程”的唯一优雅协议入口；`session.bye` 仅关闭当前连接。调用方应确保 `system.shutdown` 只授予可信管理进程；缺少该权限或恶意软件模拟 Ctrl+C/Ctrl+Break 均不能停止加载器。

### 6.4 事件订阅、确认与背压

`events.subscribe` 参数：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `sources` | string[] | 缺省 `["wesp","r0","guard"]`；`partner` 指其他合作方发布事件 |
| `categories` | string[] | 缺省全部允许类别（受登记 `allowed_categories` 限制） |
| `min_severity` | enum | 缺省 `low`；`info` 需要 `include_info: true` |
| `rule_ids` | string[] | 非空时仅推送命中这些规则的事件 |
| `include_info` | bool | 缺省 `false` |
| `ack_mode` | `"client"` \| `"auto"` | `client` 时服务端每订阅最多缓存 `max_queue`（默认 4096）未确认事件 |
| `max_queue` | int | 1–4096；超过登记上限会被降至上限 |
| `resume_from` | int | 可选：重连后从 `event_seq > resume_from` 续传（服务端保留最近 4096 个已确认事件或最近 5 分钟窗口，超出返回 `events.gap`） |

响应 `result`：`{"subscription_id","granted":{...},"start_seq"}`。

- 每个订阅 `event_seq` 从 1 单调递增（或续传起点+1）；事件帧 `params.event_seq` 用于 `events.ack`。
- `events.ack`：`{"subscription_id":"sub-...","up_to_seq":128}` → `{"acked":128}`；确认后服务端可释放该序号及之前的未确认缓存。
- 背压：客户端连续未确认超过 `max_queue` 或发送过慢时，服务端丢弃最旧事件并推送 `type:"event", method:"events.gap", params:{"subscription_id","from_seq","to_seq","dropped":N}`，要求客户端执行全量/重点重新查询（如 `alerts.list`）。
- `events.unsubscribe`：`{"subscription_id":"..."}` → `{"unsubscribed":true}`；重复取消返回 `ERR_NOT_FOUND`。
- 授权：请求的 `categories`/`sources` 超出登记范围时，服务端裁剪并在 `granted` 返回实际值（不静默越权）；全部不允许则 `ERR_FORBIDDEN`。

### 6.5 `events.publish`

合作方把自身引擎观察到的事件交给 DreamAV 关联/匹配：

`params: {"event": { ...dreamav.event.v1... }}`（`source` 必须是 `partner:<peer_id>` 或由服务端改写；服务端强制覆盖 `subject.partner` 信息）。

响应 `result`：`{"accepted": true, "event_id": "...", "duplicate": false, "rule_matches": [{...}], "correlation_id": "corr-..."}`。校验失败返回 `ERR_INVALID_PARAMS`/`ERR_UNSUPPORTED_EVENT`；事件经安全过滤后进入 Guard 审计，不自动执行处置。速率限制：每连接 200 事件/秒；重复 `event_id` 返回 `duplicate: true` 且不重复广播。

### 6.6 `intel.put` / `intel.query`

`intel.put` 参数：

```json
{
  "batch_id": "partner-20261219-0001",
  "indicators": [
    {"type": "sha256", "value": "64位小写十六进制", "confidence": 0.9, "ttl_seconds": 86400, "labels": ["trojan"], "description": "..."},
    {"type": "domain", "value": "example.invalid", "confidence": 0.7, "ttl_seconds": 3600},
    {"type": "ipv4", "value": "203.0.113.5", "confidence": 0.6, "ttl_seconds": 3600},
    {"type": "url", "value": "https://example.invalid/a", "confidence": 0.6, "ttl_seconds": 3600},
    {"type": "mutex", "value": "Global\\ExampleMutex", "confidence": 0.8, "ttl_seconds": 86400}
  ]
}
```

- 每批 1–1000 条；总大小 ≤ 512 KiB；`ttl_seconds` 60–2,592,000；`confidence` 0–1；格式不合法整批拒绝并定位 `index`。
- 响应：`{"batch_id","accepted":N,"rejected":[{"index":2,"reason":"invalid sha256"}],"expires_at":"..."}`。
- 情报仅用于检测与评分；不提供删除 DreamAV 内置情报/规则的能力。
- `intel.query`：`{"type":"sha256","values":["..."]}` → `{"results":[{"value":"...","known":true,"confidence":0.9,"source":"partner.x","expires_at":"..."}]}`。

### 6.7 `scan.request` / `scan.cancel`

`scan.request`：

```json
{"target": {"type": "file", "path": "C:\\Users\\Public\\sample.exe"}, "reason": "partner suspicion", "priority": "normal", "options": {"deep": true}}
```

- `target.type`：`file`（`path` 或 `sha256`）、`memory`（`pid`，建议 `create_time` 防 PID 复用）、`process`（`pid`，静态特征/模块检查）；不允许任意驱动器全盘扫描（防止资源滥用；需要时走管理员本机任务）。
- 响应：`{"scan_id":"scan-...","status":"accepted"}`；完成后推送事件 `category:"scan"`, `action:"completed"`, `object.type:"scan"`, `labels:["scan_result"]`，`raw_ref` 或 `risk` 包含结果摘要；不通过本协议返回完整文件内容/内存转储。
- `scan.cancel`：`{"scan_id":"..."}` → `{"cancelled":true|false}`。

### 6.8 `response.request`

请求体：

```json
{
  "action": "terminate_process",
  "target": {"pid": 4321, "create_time": 133800000000000000},
  "reason": "LSASS credential access (rule wesp.handle.lsass_dangerous_access)",
  "incident_id": "corr-7f...",
  "idempotency_key": "uuid-v4",
  "confirm_token": null
}
```

- 允许的 `action`：`terminate_process`、`quarantine_file`、`block_sha256`、`cancel_scan`（映射 `scan.cancel`）。
- 响应 `result.status`：
  - `accepted`：已执行/已排队；返回 `operation_id`；
  - `approval_required`：需要本地用户/管理员在 DreamAV 界面确认；返回 `approval_id`、`expires_at`；合作方只能等待结果事件或稍后用同一 `idempotency_key` 查询，不得绕过；
  - `denied`：策略禁止（如目标为受保护进程/系统关键进程/自保护进程，或权限不足）；附 `reason`；
  - `failed`：执行失败，`retryable` 可能为 true。
- 结果通过 `event.notify`（`category:"process"|"file"|"system"`, `action:"terminated"|"quarantined"|"allowed"|"failed"`, `correlation_id`）通知。
- 审计：所有处置请求（含被拒绝者）写入 Guard 审计，记录 `peer_id`、`action`、`target`、`reason`、`incident_id`、`status`、时间、结果。

### 6.9 `alerts.list` / `alerts.ack`

- `alerts.list`：`{"since":"ISO-8601","limit":100,"cursor":"...","min_severity":"medium"}` → `{"items":[规范事件摘要...],"next_cursor":null}`；只返回最近 1000 条 Guard 审计事件摘要（无原始内存/完整命令行时可脱敏）。
- `alerts.ack`：`{"alert_ids":["..."],"up_to_ts":"..."}` → `{"acked":N}`；仅影响订阅游标/未读计数，不删除审计记录。

---

## 7. 错误模型

错误对象：`{"code": int, "message": str, "retryable": bool, "details": object}`，可选 `"retry_after_ms": int`（限流/暂时不可用时退避毫秒数）。以下常量与 `dreamav/ipc/protocol.py` 一致：

| 常量 | code | 含义 | 可重试 |
| --- | --- | --- | --- |
| `ERR_PARSE` | -32700 | 帧/JSON 解析失败（含 BOM、重复键、NaN、嵌套超深） | 否 |
| `ERR_INVALID_REQUEST` | -32600 | 信封字段缺失/类型错误 | 否 |
| `ERR_METHOD_NOT_FOUND` | -32601 | 未识别方法 | 否 |
| `ERR_INVALID_PARAMS` | -32602 | 参数校验失败（details 给出字段） | 否 |
| `ERR_INTERNAL` | -32603 | 服务端内部错误 | 视情况 |
| `ERR_UNAUTHENTICATED` | 4001 | 未认证/认证失败/MAC 不匹配 | 否（重连） |
| `ERR_SESSION_EXPIRED` | 4002 | 会话已关闭/超时/被服务端终止 | 否（重新握手） |
| `ERR_FORBIDDEN` | 4003 | 权限不足或策略禁止 | 否 |
| `ERR_HANDSHAKE_REQUIRED` | 4004 | 未完成 4 帧握手即发送会话消息 | 否（先握手） |
| `ERR_TIMEOUT` | 4080 | 请求在时限内未完成（`PendingTable` 超时） | 是 |
| `ERR_CONFLICT` | 4090 | 同幂等键操作冲突/状态竞争 | 是 |
| `ERR_CANCELLED` | 4091 | 请求/扫描被取消 | 否 |
| `ERR_NOT_FOUND` | 4104 | 订阅/扫描/规则/告警不存在 | 否 |
| `ERR_PAYLOAD_TOO_LARGE` | 4130 | 帧或字段超过大小限制 | 否 |
| `ERR_VERSION_UNSUPPORTED` | 4201 | 协议版本无交集/不匹配 | 否 |
| `ERR_RATE_LIMITED` | 4290 | 超过请求/事件速率或未确认队列满（附 `retry_after_ms`） | 是（退避） |
| `ERR_BUSY` | 4291 | 在途请求达 `max_pending`/资源繁忙 | 是（退避） |
| `ERR_RULE_INVALID` | 5101 | 规则模式/字段/操作符/长度/类型非法 | 否 |
| `ERR_UNSUPPORTED_EVENT` | 5102 | 事件 schema/category 不支持 | 否 |
| `ERR_APPROVAL_REQUIRED` | 5103 | 处置需本地批准（也可作为 `result.status`） | 否 |
| `ERR_BACKEND_UNAVAILABLE` | 5104 | 对应后端（wesp/r0/guard）不可用 | 是 |
| `ERR_REPLAY_DETECTED` | 5105 | 序列号重复/倒退/重放/超窗跳号 | 否（断开） |

服务端不得在错误消息中回显密钥、令牌、内部完整路径或堆栈；调试细节写入服务端本地日志。

合作加载器 `drivers.invoke` 的错误映射补充：未知 driver/action、`params` 非对象或动作参数非法返回 `ERR_INVALID_PARAMS (-32602)`（权限检查先于参数形状校验，无权限返回 `ERR_FORBIDDEN (4003)`）；驱动未加载/不可用/后端失败映射为 `ERR_BACKEND_UNAVAILABLE (5104)`，`details={"driver","action","reason":"driver_unavailable"}`；DreamAVGuard 控制端口被他人占用返回 `ERR_CONFLICT (4090)`，`details.reason="driver_busy"`；冲突保护原因包括 `managed_kernel_blocks`、`protected_processes_active`、`loader_self_protection_active`、`external_wfp_rules_active`、`file_protect_rules_active`（均为 `ERR_CONFLICT`）；禁止关闭内核自保护锚点返回 `ERR_FORBIDDEN`、`details.reason="loader_self_protection_immutable"`；拒绝终止已声明保护进程返回 `ERR_FORBIDDEN`、`details.reason="protected_process"`；WFP 合作方分区 CAS 重试 3 次仍冲突返回 `ERR_CONFLICT`、`details.reason="revision_mismatch"`、`retryable=true`；加载器退出中收到请求返回 `ERR_BACKEND_UNAVAILABLE`（`retryable=true`）；WESP 动作：缺管理员调用 `start` 返回 `ERR_FORBIDDEN`、`details={"driver":"wesp","action":"start","reason":"wesp_requires_admin"}`（不要重试），WESP 未安装/预览版不支持/启动失败返回 `ERR_BACKEND_UNAVAILABLE`、`details.reason="wesp_unavailable"`、`retryable=true`（`exports`/`tagging_status` 底层失败同样 `ERR_BACKEND_UNAVAILABLE`/`wesp_unavailable`），切换启动选项时停止旧实例失败返回 `ERR_BACKEND_UNAVAILABLE`、`details.reason="wesp_stop_incomplete"`、`retryable=true`，`rules_evaluate` 事件非法或超过 64 KiB 返回 `ERR_INVALID_PARAMS`，`clear_events` 缺少 `confirm=true` 返回 `ERR_INVALID_PARAMS`，`events` 过滤参数（`limit/drain/since_seq/event/category/matched_only`）非法返回 `ERR_INVALID_PARAMS`；`wesp.events` 默认只读快照、`drain=true` 仅消费匹配项；`wesp.start` 新启动/重启会清空加载器侧缓冲并归零 `seq`/递增事件代次，选项相同时返回 `already_running:true`、不同时返回 `restarted:true`；WESP 事件评估异步队列满时丢弃评估并计入 `ingest_dropped`，评估异常计入 `ingest_errors`/`ingest_last_error`。`kernel.scan_memory`、`get_process_ppl`、`terminate_process/terminate_thread` 的内核拒绝/不支持/后端失败不抛错，而以 `result.ok:false`（含 `denied`/`error`/`ntstatus`）返回，参数错误仍为 `ERR_INVALID_PARAMS`；`terminate_thread` 在 0.13.15+ 返回 `ntstatus=0xC00000BB`（`STATUS_NOT_SUPPORTED`）；`drain_events/drain_image_events` 需 `events.read` 且会消费事件并经过规则引擎评估。

---

## 8. 安全、限流与隐私要求

1. **本地管理员边界**：命名管道 ACL 只允许 SYSTEM/Administrators；任何非管理员进程即使拿到合作方密钥也应在连接/握手阶段被拒。合作方以服务运行且使用独立低权限服务账户不在 v1.1 范围。
2. **最小权限**：默认权限不含 `scan.request`/`response.request`/`rules.write`/`driver.read`/`driver.write` 等；登记文件显式授予后生效。方法每次请求校验权限位，不仅依赖握手返回。
3. **防重放**：每方向 `seq` 严格递增（`ReplayWindow`）+ 随机 nonce 握手 + `id`/`idempotency_key` 幂等缓存；不得关闭校验。v1.1 会话密钥绑定 `nonce_c`/`nonce_s` 且启用 `server_proof` 双向认证；`session.ready.server_proof` 校验失败必须断开。
4. **资源限制**：单帧 1 MiB、握手帧 64 KiB、JSON 嵌套 ≤ 32；每连接最多 8 订阅、64 个在途请求（`PendingTable` 满返回 `ERR_BUSY`）、100 req/s（突发 200，`TokenBucket`）；事件发布 200/s；超限 `ERR_RATE_LIMITED` 并附 `retry_after_ms`，持续滥用可断开连接。
5. **内容边界**：不传输可执行文件、脚本、shellcode、内存转储、凭据/令牌、完整注册表 hive 或未脱敏个人数据；路径/命令行按字段上限截断并在 `raw_ref` 标注 `truncated: true`。
6. **处置确认与权限隔离**：`terminate_process`/`quarantine_file` 等敏感动作遵循 DreamAV 现有本地安全确认和自保护策略；合作方无法通过任何协议方法禁用自保护、修改 DreamAV 内置规则、清空审计或修改 WESP/R0 全局配置。合作加载器模式下，`rules.write` 只能管理本合作方规则；`block/terminate` 需同时具备 `response.request`，且内核驱动块名单是加载器管理的附加条目，不能删除其他来源的条目。`drivers.*` 开放全部运行时动作但仍由加载器独占所有设备与单连接端口：强制禁止关闭内核自保护锚点（`set_kernel_self_protection(false)` → `ERR_FORBIDDEN`），存在保护声明/自保护时禁止停用保护模式，受管块名单/外部 WFP 规则/有效文件保护规则存在时分别拒绝清空（`ERR_CONFLICT`），WFP 原始写仅限合作方专属保留编号段且不触碰网络控制/Guard 规则，Filter broker 不开放，内核保护/PPL 动作与 `protection.*` 共用管理器（不绕过引用计数与不可撤销声明）；WESP 由加载器单实例托管，多合作方共享同一 worker 与 5000 条事件缓冲（`start` 选项相同时不重复订阅返回 `already_running:true`，选项不同时先停后启返回 `restarted:true`；`clear_events` 仅清加载器侧缓冲且需 `confirm=true`），事件通过容量 4096 的有界异步队列交给规则引擎（reader 不阻塞、不反压 WESP，`ingest_dropped` 记录溢出），不提供修改 WESP 原生规则或安装/加载平台的接口，WESP 原始事件通过 `wesp.events` 读取（支持 `event/category/matched_only/since_seq` 过滤，`matched` 仅指 WESP 内置规则/阻止标注）、按规则评估后的告警通过 `events.poll` 读取，WESP 平台仅 Windows 11 25H2/26H2 预览版可用，Mock 后端仅供离线联调；不包含驱动安装/加载/卸载。加载器默认自保护且启动失败 fail-closed，退出按固定顺序释放连接并清理 loader 声明与锚点；合作方应正确处理 `ERR_BACKEND_UNAVAILABLE`（加载器正在关闭）并重连。
7. **审计**：连接/认证成功失败、版本协商、`server_proof` 校验失败、订阅创建/删除、`events.publish`、`intel.put`、`scan.request`、`response.request` 均写入本地持久审计（建议字段：`ts, peer_id, remote_pid, method, request_id, protocol, result/error_code, duration_ms`）；不记录密钥/MAC/proof。日志轮转与保留遵循 DreamAV 现有审计策略。
8. **威胁模型**：
   - 本地非管理员恶意进程：被管道 ACL + 管理员校验阻断；
   - 被攻陷的合作方进程或伪造服务端：v1.1 双向证明 + 方向密钥阻止冒充，只能在其权限内提交事件/IOC/扫描请求；无法直接执行处置或修改规则；所有动作可审计并受审批/速率限制；
   - 重放/篡改网络帧：MAC + 序列窗口 + 帧长度校验 + 严格 JSON 解码阻断；
   - 畸形/超大/嵌套 JSON 资源耗尽：长度预检、嵌套深度上限、节点数上限阻断；
   - 恶意规则：JSON 谓词白名单 + 禁止脚本/正则回溯特性 + 规则大小/节点数限制 + 合作方规则隔离；显式 `block/terminate` 还必须具备 `response.request`，复合条件不会被内核过度近似，所有命中/拒绝写入加载器审计。

---

## 9. 测试向量（与 `dreamav/ipc/protocol.py` 一致）

演示输入：

- `secret = "demo-secret"`（生产必须用 32 字节随机数；此值仅为测试向量）
- `peer_id = "partner.demo"`
- `nonce_c = "11111111111111111111111111111111"`
- `nonce_s = "22222222222222222222222222222222"`
- `session_id = "33333333-3333-3333-3333-333333333333"`

推导值（v1.0 兼容向量，`derive_keys()`/`preauth_key`/`auth_proof`/帧格式保持不变）：

```
preauth_key = d872c4b7160891196eef2b119c5eb52ab33ccc06aa2118004a0830fb7f488169
proof       = b1f784b834d6e21757daf9dcb071b6ee6dce250b6ae655807af3706125981625
k_c2s(v1.0) = 09f634962a04da974345bb14046dfdf77c194bfc3cc578050e0eddc1bb4afe3b
k_s2c(v1.0) = 134536a9432d551def58d75ea17b0d18c2e7fff152d956aa9e8d4a59de669317
```

v1.1 新增向量（`derive_session_keys(secret, session_id, nonce_c, nonce_s, version="1.1")` 与 `server_auth_proof`）：

```
server_proof          = 34792f1a6f795a7a566d6ad5a9fa91e76970f82c14613f14499fcc627570d390
k_c2s(v1.1)           = c23eb63f3b937e99280a0b0297663035f784f03c033c6adb603bf862cfb9d15a
k_s2c(v1.1)           = ac09512dd350e1fe51840e64977e3322c647e40d4c7def4de73a9e3f1aaa596f
derive_session_keys(..., version="1.0") == derive_keys(...)  # 向下兼容
```

帧测试（`seq=0`，`preauth_key`，v1.0/v1.1 帧格式相同）：

- payload JSON（canonical：按键排序、无空格、UTF-8）：
  `{"id":"req-0001","method":"session.ping","params":{},"ts":"2026-12-19T00:00:00Z","type":"request","v":"1.0"}`
- 整帧长度：148 字节（40 字节头 + 108 字节 payload）。
- `mac = bb33fe1ea487ae25b9ab21aa2222366f4a093cbf3886c3e21000c679b9364eca`。
- 校验方法：`parse_frame(pack_frame(payload, 0, preauth_key), preauth_key) == (0, payload)`。
- v1.1 测试补充：`negotiate_version(["1.0","1.1"]) == "1.1"`；`Session` 客户端/服务端用上述 v1.1 密钥收发（`encode/decode` 或 `send/receive`），重放同一帧必须抛 `ERR_REPLAY_DETECTED`；`decode_message` 对 BOM/重复键/NaN/深层嵌套返回 `ERR_PARSE`。

---

## 10. AI / 合作方接入步骤

1. 阅读第 1–2 节，确认合作方登记项（`peer_id`、32 字节密钥、权限、允许类别）已由 DreamAV 管理员写入 `peers.json`。
2. 复制 `dreamav/ipc/protocol.py` 或按第 2 节实现帧编解码与握手；不要自行更改长度/MAC 输入顺序、KDF 上下文或 v1.1 证明公式。
3. 连接 `\\.\pipe\DreamAV.Internal.v1`，按 2.2 节完成 4 帧握手（推荐 `offered_max="1.1"`）；用 `negotiate_version` 核对 `session.challenge.protocol`；v1.1 必须校验 `session.ready.server_proof`，再创建 `Session` 并用 `derive_session_keys` 派生方向密钥；保存 `session_id`、权限与限额。
4. 发送 `system.info`、`system.capabilities` 确认后端状态和能力；若 `wesp.state` 非 `monitoring` 仅降级使用，不要假设事件一定到达。请求使用 `PendingTable`/`Session.track_request` 跟踪，默认 10 秒超时；`deadline_ms` 可收紧超时。
5. 调用 `events.subscribe` 建立订阅并启动读取循环：按 `event_seq` 处理事件，周期性 `events.ack`，处理 `events.gap`；每 15 秒 `session.ping`；空闲超 45 秒视为断线并重新握手。
6. 合作方检测到可疑对象时，用 `events.publish` 投递规范事件（不自行终止/删除系统对象）；用 `rules.validate` + `rules.simulate` 验证新规则后再通过管理流程导入。
7. 需要扫描/处置时调用 `scan.request` / `response.request`，正确处理 `approval_required`、`denied`、`ERR_APPROVAL_REQUIRED`、`ERR_RATE_LIMITED`（按 `retry_after_ms` 退避）、`ERR_BUSY`、`ERR_TIMEOUT` 与幂等重试（`IdempotencyCache` 记录已执行结果）。
8. 退出前发送 `session.bye`，关闭连接；断线重连后重新握手并用 `events.subscribe(resume_from=last_seq)` 续传。

最小 Python 客户端骨架（伪代码，实际可直接复用 `dreamav.ipc.protocol`；省略异常处理细节）：

```python
from dreamav.ipc import protocol as p

# 1) 打开命名管道二进制流 stream（Windows: open(r"\\.\pipe\DreamAV.Internal.v1", "r+b", buffering=0)）
# 2) 握手（hello 帧使用全零 MAC、seq=0；challenge seq=0、authenticate/ready 使用 preauth_key seq=1）
pre_key = p.preauth_key(secret)
nonce_c = p.new_nonce()
hello = p.make_hello(peer_id, name="Partner", version="1.0.0", pid=pid, nonce_c=nonce_c,
                     offered_min="1.0", offered_max="1.1")
stream.write(p.pack_hello_frame(p.canonical_json(hello)))  # seq=0 + 32 字节零 MAC
_, payload = p.read_frame(stream, pre_key)
challenge = p.decode_message(payload)["result"]
version = p.negotiate_version(challenge["protocol"])  # 服务端已确认版本
auth = p.make_request("session.authenticate", {
    "session_id": challenge["session_id"],
    "proof": p.auth_proof(secret, peer_id, nonce_c, challenge["nonce_s"], challenge["session_id"]),
    "protocol": {"min": "1.0", "max": "1.1"},
})
p.write_frame(stream, p.canonical_json(auth), 1, pre_key)
_, payload = p.read_frame(stream, pre_key)
ready = p.decode_message(payload)["result"]
if version == "1.1":
    expected = p.server_auth_proof(secret, peer_id, nonce_c, challenge["nonce_s"],
                                   challenge["session_id"])
    assert p.verify_proof(expected, ready["server_proof"]), "server authentication failed"
session = p.Session(session_id=challenge["session_id"], peer_id=peer_id, secret=secret,
                    role="client", version=version, nonce_c=nonce_c,
                    nonce_s=challenge["nonce_s"])
# 3) 会话内收发：自动维护 seq、验 MAC/防重放/严格 JSON
req = p.make_request("events.subscribe", {"sources": ["wesp"]}, request_id="sub-req",
                     deadline_ms=5000)
session.track_request(req)
session.send(stream, req)
while True:
    msg = session.receive(stream)
    if msg.get("type") in ("response", "error") and session.accept_response(msg):
        break  # 按 msg["reply_to"] / msg["error"] 处理
    if msg.get("type") == "event":
        ...  # 事件处理 + events.ack
```

> 说明：`pack_hello_frame(payload)` 生成 `length || seq=0 || 32字节0 || payload`，不计算 HMAC；服务端用 `parse_hello_frame(frame)` 校验长度 ≤ 65536、seq=0、MAC 全零后返回 payload。其余握手帧使用 `pack_frame(payload, seq, preauth_key)`。`session.hello` 服务端收到后只按受控握手解析并回 `session.challenge`；若合作方先读取到服务端 `error` 帧，则使用 `preauth_key` 解析并按错误码处理。

### 10.1 AI 接入提示词模板（可直接交给代码生成模型）

```text
你在为 DreamAV 编写内部协作协议 v1.1 客户端（需兼容 v1.0 服务端）。
硬性要求：
1. 严格按 docs/DREAMAV_INTERNAL_PROTOCOL.md 的帧格式实现：uint32 BE length + uint32 BE seq + HMAC-SHA256(32) + UTF-8 JSON；MAC=HMAC(key, seq_be||length_be||payload)；payload 为严格 JSON（禁止 BOM、重复键、NaN/Infinity，嵌套<=32，帧长<=1048576）。
2. 握手 4 帧使用 preauth_key=HMAC(secret_bytes,"dreamav-pre-v1")，hello 帧 mac=32字节0、seq=0；challenge seq=0，authenticate seq=1，ready seq=1；认证成功后 c2s/s2c seq 各自从 0 开始。
3. session.hello 使用 protocol={"min":"1.0","max":"1.1"}；用 negotiate_version() 选择版本。v1.1 会话密钥必须用 derive_session_keys(secret, session_id, nonce_c, nonce_s, version="1.1")，并校验 session.ready.server_proof == server_auth_proof(secret, peer_id, nonce_c, nonce_s, session_id)，不等立即断开；v1.0 才回退 derive_keys()。
4. 认证证明和方向密钥公式不得改写；seq 重复/倒退/跳号/超窗必须断开（推荐直接使用 Session/ReplayWindow）；帧长 > 1048576 必须拒绝；用 decode_message() 严格解析。
5. 不要实现任何关闭自保护、修改规则文件、绕过本地确认、远程网络监听或执行下发代码的功能。
6. 只实现以下方法：session.hello/challenge/authenticate/ready/ping/bye、system.info、system.capabilities、events.subscribe/ack/unsubscribe/event.notify、events.publish、rules.validate、rules.simulate、scan.request。
7. 连接端点固定为 \\.\pipe\DreamAV.Internal.v1；日志不得打印密钥、proof、MAC。
8. 使用 PendingTable/IdempotencyCache/TokenBucket 处理 10 秒超时（或 deadline_ms）、幂等重试、ERR_RATE_LIMITED 的 retry_after_ms 退避；提供 replay/重连（resume_from）与 events.gap 处理；使用 tests 中 v1.0/v1.1 向量自测 preauth_key/proof/server_proof/k_c2s/k_s2c/帧 MAC。
输出：单一文件可运行的 Python 客户端（标准库，不依赖第三方库）+ 自测命令。
```

### 10.2 一致性检查表

- [ ] 帧头长度、seq、mac 顺序与偏移完全一致；MAC 输入为 `seq||length||payload` 的原始字节。
- [ ] `hello` 使用 32 字节零 MAC 且 seq=0；后续握手帧使用 `preauth_key` 且 seq 按 0/1 递进。
- [ ] 握手协商使用 `min/max` 范围并选择最高共同版本；v1.1 校验 `server_proof`；认证成功后重置各方向 seq=0。
- [ ] v1.1 使用 `derive_session_keys()`（绑定双方 nonce）；v1.0 使用 `derive_keys()`；绝不混用。v1.1 `Session` 缺少/非 32 hex 的 nonce 必须直接拒绝；v1.0 信封不得携带 v1.1 专属字段。
- [ ] 会话收发通过 `Session`/`ReplayWindow`（严格递增或经批准的窗口），重放/跳号返回/抛出 `ERR_REPLAY_DETECTED` 并断开；帧头长度超限在读取 payload 前拒绝；任何帧认证/解析/版本/序列失败后会话 fail-closed（后续调用返回 `ERR_SESSION_EXPIRED`），必须重新握手。
- [ ] JSON 严格解码：拒绝 BOM、重复键、NaN/Infinity、嵌套 > 32、非对象、孤立代理字符；信封校验 `id/reply_to/ok/error/deadline_ms/trace_id/meta` 类型与版本隔离；对 `subject`/`object` 等字段不接受假值绕过类型检查。
- [ ] 所有响应/错误按 `reply_to` 匹配请求 `id`；10 秒超时或 `deadline_ms`；同一 `idempotency_key` 幂等复用缓存结果；在途请求 ≤64，满则处理 `ERR_BUSY`。
- [ ] 事件校验 `dreamav.event.v1` 必填字段；`events.ack` 按 `event_seq` 单调推进；正确处理 `events.gap`。
- [ ] 规则只使用允许字段/操作符/action_hint；满足节点数 ≤256、深度 ≤16、大小 ≤64 KiB、正则 ≤512 且无回溯引用/环视；`rules.validate` 通过后再 `rules.simulate`，含良性误报验证。
- [ ] 处置请求处理 `approval_required`/`denied`；不重试 `ERR_FORBIDDEN`/`ERR_UNAUTHENTICATED`；对 `ERR_RATE_LIMITED`/`ERR_BUSY`/`ERR_TIMEOUT` 按 `retry_after_ms` 或指数退避重试。
- [ ] 日志脱敏；连接仅限本地命名管道；v1.0 与 v1.1 测试向量逐项通过。
- [ ] 已用 `tests/test_ipc_protocol.py` 等参考测试验证编解码、握手向量、会话防重放、严格解析、事件/规则校验与篡改拒绝。

## 11. 合作加载器 API 级主动防御网关（2026-12-26 更新）

- `api_guard.status`（权限 `protection.read`）：返回 `enabled`、`mode`（`monitor|protect`）、`schema="dreamav.api_call.v1"`、`event="api_call"`、`builtin_rules=false`、`operations`、`supported_api_count`、`stats` 与 `recent`（最近 64 条有界记录）。加载器不内置 API 规则。
- `api_guard.set_policy`（权限 `protection.write`）：参数 `mode`/`enabled` 至少一项；切到 `protect` 必须 `confirm=true`，否则 `ERR_APPROVAL_REQUIRED`。返回最新 status。
- `api_guard.evaluate`（权限 `events.publish`）：参数 `{"event": <API 事件>, "synchronous"?: bool}`。输入事件由 `normalize_api_call` 归一化为 `event="api_call"` 上下文，并评估所有已启用合作方的 `event="api_call"` 规则；非法 API 事件返回 `ERR_INVALID_PARAMS`。返回 `enabled/mode/synchronous/event/matched/rules/alerts_queued/matched_rule_sets/decision`。
- 决策 `decision={action,block,terminate,enforcement,matched_rules,action_result,reason}`：`action ∈ allow|record|alert|block|terminate`；多合作方命中按 `record < alert < block < terminate` 取最强有效动作；`matched_rules` 只含调用方自己的规则 ID，告警只入队给规则所属合作方。若同时命中其他合作方的同步 `block` 规则与 `terminate` 规则（含终止被受保护进程策略拒绝），在 `terminate=true` 时仍返回 `decision.block=true`、`action_result.block=true`、`block_enforced_by="api_guard_caller"`，调用方钩子仍须在调用前拒绝。
- 主动执行约束：仅 `mode="protect"` 且规则所属合作方具备 `response.request` 时保留 `block/terminate`；`block` 只在 `synchronous=true` 时返回 `decision.block=true` 由调用前 API 钩子拒绝，异步事件返回 `reason="post_call_event_cannot_block"`；`terminate` 终止调用方 `subject.pid`（携带 `subject.create_time` 校验），拒绝 PID≤4、加载器自身/锚点 PID 与已声明受保护进程。
- 规则字段：`RULE_FIELD_PATHS` 已新增 `subject.create_time/kernel_caller/ppid`、`object.target_pid/target_image/target_create_time/desired_access/remote/protection/size/address/synchronous/blocked/command_line/hook_id/thread_id/module/registry_path/registry_target/value_name/value_data/service_name/service_binary/service_action/service_control/creation_flags/parent_pid/pipe_name/driver_path/driver_service/file_path/file_target/ioctl_code/information_class/information_value/url/network_host/network_port/user_name/privilege_mask/privilege_count/disable_all/token_information_class`、`api.name/operation/family/remote/protection/protection_executable/protection_writable/size/address`。模板 `api_call_guard` 参数：`apis`、`operations`（含 `token_use/process_create/section/registry_set/registry_delete/service/pipe_open/pipe_create/process_terminate/driver_load/file_delete/file_move/device_open/device_control/network_download/network_connect/module_load/defense_evasion/driver_unload/dpapi_decrypt`）、`pipes`（可选命名管道通配列表，≤256，按 `object.pipe_name` 使用 `path_match`；不含反斜杠自动补全 `\\.\pipe\`）、`drivers`（可选驱动路径通配列表，≤256，按 `object.driver_path` 使用 `path_match`；不含反斜杠自动补全 `*\<pattern>`）、`remote_only`（默认 true；设置 `pipes` 或 `drivers` 时默认 false；评估本地 `hook/process_create/registry_set/registry_delete/service/token_use/pipe_open/pipe_create/driver_load/driver_unload/file_delete/file_move/device_open/device_control/network_download/network_connect/module_load/defense_evasion/dpapi_decrypt/section` 事件时必须为 false）、`trusted`、`targets`（可选，`object.target_image` 路径通配列表，生成 `path_match` 条件）。
- 加载器版本 `1.6.0`；`system.capabilities.methods` 包含上述三方法，features 含 `api_guard/api_guard_rules/api_guard_synchronous_block/api_guard_terminate`。完整事件字段、22 个检测器、策略与 Rust 后端说明见 `docs/API_ACTIVE_DEFENSE_20261225.md`。

## 12. 原生 API Hook 客户端接入（2026-12-26 补充）

DreamAV 提供 x64 原生 DLL `DreamAVApiHook.dll`（源码 `native/api_hook/`，配置模板 `native/api_hook/DreamAVApiHook.ini.example`），供业务进程进程内加载后按 v1.1 协议自动完成握手并同步调用 `api_guard.evaluate`：

1. 在加载器侧以合作方身份登记 `peers.json`（授予 `events.publish`；规则需要 `block` 时还需 `response.request`），编写 `events=["api_call"]` 规则（可用 `api_call_guard` 模板，`operations`、`apis`、`pipes`、`drivers`、`targets`、`remote_only=false` 视场景选择），通过 `api_guard.set_policy` `{"mode":"protect","confirm":true}` 开启强制模式。
2. 将 `DreamAVApiHook.dll` 与 `DreamAVApiHook.ini` 放到目标进程可读目录，INI 配置 `pipe`、`peer_id`、`secret_hex`（64 hex，对应 `peers.json` 共享密钥）、`timeout_ms`、`connect_timeout_ms`、重连间隔与 `fail_mode=open|closed`。DLL 加载时自动安装最多 111 个原生 Hook（102 个常驻核心钩子 + `MiniDumpWriteDump`（仅宿主已加载 `dbghelp.dll` 时安装）+ 8 个可选模块钩子：`ShellExecuteExW/A`、`URLDownloadToFileW/A`、`InternetOpenUrlW/A`、`WinHttpConnect`、`CryptUnprotectData`，仅在宿主已加载对应模块时安装；`NtSetValueKey` 本地写入也会评估 `registry_set`；令牌来源链追踪会把来源进程写入 `target_pid/target_image`，令牌特权修改审计事件还携带 `privilege_mask/privilege_count/disable_all/token_information_class/token_information_length`；命名管道钩子对 `CreateFileW/A`/`NtCreateFile` 产生 `pipe_open`、对 `CreateNamedPipeW/A` 产生 `pipe_create`，携带规范化 `pipe_name`；注册表删除钩子产生本地 `registry_delete`；`NtLoadDriver` 产生本地 `driver_load` 并携带 `driver_service`/`driver_path`；`TerminateProcess`/`NtTerminateProcess` 对远程目标产生 `process_terminate`；子进程事件携带父 PID `ppid`）并连接管道；也可由宿主显式调用 `DreamAVApiHookStart(L"<config>")`。
   - 23 个基线 ntdll 钩子：`NtAllocateVirtualMemory/NtProtectVirtualMemory/NtWriteVirtualMemory/NtReadVirtualMemory/NtOpenProcess/NtCreateThreadEx/NtQueueApcThread/NtSetContextThread/NtSuspendThread/NtResumeThread/NtOpenProcessToken/NtOpenProcessTokenEx/NtOpenThreadToken/NtAdjustPrivilegesToken/NtSetInformationToken/NtCreateFile/NtSetValueKey/NtDeleteValueKey/NtDeleteKey/NtLoadDriver/NtTerminateProcess/NtMapViewOfSection/NtUnmapViewOfSection`。绕过 Win32 直接调用 `ntdll!Nt*` 时仍使用同名 `api` 与对应 `operation` 进入合作方规则判定（如 `NtWriteVirtualMemory` → `write`、`NtCreateFile` 打开命名管道 → `pipe_open`、`NtDeleteValueKey` → `registry_delete`、`NtLoadDriver` → `driver_load`、`NtTerminateProcess` → `process_terminate`），`api_call_guard` 可直接按 `apis=["NtWriteVirtualMemory"]`、`pipes=["lsarpc"]` 或 `drivers=["evil.sys"]` 匹配。
   - v1.6.0 扩展 48 个同步钩子（最多 111 个调用点 = 102 个常驻核心 + `MiniDumpWriteDump` 条件钩子 + 可选 shell32/urlmon/wininet/winhttp/crypt32 共 8 个，仅在宿主已加载对应模块时挂钩）：进程/线程执行 `CreateProcessAsUserW/A`、`CreateProcessWithLogonW`、`ShellExecuteExW/A`、`NtCreateUserProcess`、`RtlCreateUserThread`；内存/规避 `NtCreateSection`、`NtSetInformationThread(17/29)`、`NtSetInformationProcess(29/40)`；服务 `OpenServiceW/A`、`CloseServiceHandle`、`StartServiceW/A`、`ChangeServiceConfigW/A`、`ChangeServiceConfig2W/A`、`DeleteService`、`ControlService`；注册表 `RegCreateKeyExW/A`、`RegSetKeyValueW/A`、`RegRenameKey`、`RegRestoreKeyW/A`、`NtCreateKey`、`NtRenameKey`、`NtRestoreKey`；文件/磁盘 `NtOpenFile`、`DeleteFileW/A`、`MoveFileExW/A`、`SetFileInformationByHandle`、`NtSetInformationFile`、`DeviceIoControl`、`NtDeviceIoControlFile`；驱动 `NtUnloadDriver`；网络/模块/凭据 `URLDownloadToFileW/A`、`InternetOpenUrlW/A`、`WinHttpConnect`、`LdrLoadDll`、`CryptUnprotectData`。新操作族：`file_delete/file_move/device_open/device_control/network_download/network_connect/module_load/defense_evasion/driver_unload/dpapi_decrypt`；新事件字段见上文规则字段列表，合作方规则可按这些字段与 `operations` 同步阻断。
   - 运行时：102 个常驻核心钩子全部尝试安装；宿主已加载 `dbghelp.dll` 时再安装 `MiniDumpWriteDump`（探针环境即如此，实测 `hooks=103, failed=0`）；宿主已加载 shell32/urlmon/wininet/winhttp/crypt32 时安装对应可选模块钩子（各模块通常 1–2 个），未加载则跳过且不计失败，合计最多 111 个；`hooks_failed` 记录失败项。安装采用“未冻结预解析 + 单次批量冻结补丁”，卸载单次冻结批量恢复；加载器离线时按 `reconnect_interval_ms` 节流失败重连，避免连续 API 调用重复等待 `connect_timeout_ms`。
3. 拦截同步请求示例（帧序列见第 2 节，`method="api_guard.evaluate"`，`params` 内 `event` 为 `dreamav.api_call.v1` 字段）：

```json
{"method":"api_guard.evaluate","params":{"event":{"api":"WriteProcessMemory","pid":1234,"image":"C:\\work\\sample.exe","target_pid":5678,"target_image":"C:\\Windows\\System32\\cmd.exe","desired_access":31,"size":4096,"address":"0x1F0000","synchronous":true},"synchronous":true}}
```

响应 `result.decision.block=true` 时，DLL 在调用原 API 前返回失败（`ERROR_ACCESS_DENIED`）；`action="allow"` 或 `block=false` 时放行原调用。非同步事件（`synchronous=false`，如 ETW-TI 事后遥测）不会返回可阻断结果。
4. `api_guard.evaluate` 未启用、加载器正在关闭或握手失败时：`fail_mode=open` 放行原 API 并递增 `fail_open_allows`/`ipc_errors`；`fail_mode=closed` 拒绝原 API 并递增 `fail_closed_blocks`。排障时可设 `DREAMAV_API_HOOK_DEBUG=1` 查看 stderr 日志。`DreamAVApiHookGetStatus` 返回 `hooks_installed/hooks_failed/connected/calls_intercepted/ipc_allows/ipc_blocks/ipc_errors/fail_open_allows/fail_closed_blocks`。

## 13. 内核态 API 拦截驱动网关：`drivers.invoke(driver="api_guard")`（2026-12-26，驱动 1.3.0 多租户；1.1.0/1.2.0 历史说明见本节末尾）

> **1.8.1 多租户与 512 池要点（当前）**：合作加载器固定使用合作租户 owner 1，DreamAV 主程序直接使用系统租户 owner 0；每租户独立规则子集/模式/锚点/64 条事件环，共享 512 条规则总池、单租户上限 480 且至少保留 32 槽，池满不驱逐。`version` 返回 `max_owners=2/events_per_owner=64/max_rules=512` 与 `driver_version="1.8.1"`（客户端附加 `max_owner_rules=480`/`reserved_rules=32`），网关新增 `tenant_ready` 与 `tenant/owner_id` 标记；旧单租户或 256 槽驱动返回 `ERR_CONFLICT(driver_version_conflict)`，池满返回 `ERR_CONFLICT(rule_capacity_exhausted)`；`events` limit 上限 64 且返回 `owner_id/owner`。`SET_RULES`/`GET_RULES` wire 尺寸为 **675848** 字节（512×1320+8），客户端按实际规则数发送 `8+N×1320` 前缀。完整 ABI/语义/主程序 319 条原创内置规则与验证结果见 `docs/DREAMAV_APIGUARD_1.2_MULTI_TENANT.md` 与 `docs/KERNEL_RULES_APIGUARD_224.md` 第 22 节；驱动仍不内置规则，系统租户规则由主程序上传，每租户 64 条事件，总池 128。

- **与第 11/12 节的区别**：第 11 节 `api_guard.status/set_policy/evaluate` 是**用户态** API 行为规则评估网关（供 `DreamAVApiHook.dll` 或 ETW-TI 上报调用）；本节 `drivers.invoke(driver="api_guard", ...)` 调用**内核驱动** `DreamAVApiGuard.sys`（设备 `\\.\DreamAVApiGuard`，ABI 1，版本 1.3.0）。二者名称同属 `api_guard` 命名空间，但动作集、权限和底层完全不同，互不替代。驱动零内置规则，只保存合作方上传的内核拦截规则；规则匹配由驱动在回调内完成，并按租户/类型索引降低匹配开销。
- **动作表**（`drivers.catalog.drivers.api_guard` 实时返回）：

| 动作 | 权限 | 参数 | 返回/说明 |
| --- | --- | --- | --- |
| `status` | `driver.read` | 无 | 驱动版本/ABI、模式、规则数、锚点 PID、回调启用掩码、事件计数/丢弃数、最后错误；未加载时 `available:false` |
| `version` | `driver.read` | 无 | 版本/ABI/最大规则/事件/模式与回调掩码 |
| `get_rules` / `rules` | `driver.read` | 无 | 规则数组、generation、count（`rules` 为 `get_rules` 兼容别名，结果附归一化视图）。驱动 1.1.0 起 `GET_RULES` IOCTL（`0x22E210`）要求读写访问权限：仅管理员读写句柄可读取，Users 只读句柄返回 `ERROR_ACCESS_DENIED`；锚点不限制管理员诊断读取 |
| `set_rules` | `driver.write` | `rules:[...]`（全量快照替换，`[]` 等价清空；共享池 512 条、单租户上限 480 且至少保留 32 槽；系统常驻 319 条时合作租户最多 193 槽，以 `status.shared_rule_capacity/max_rules/max_owner_rules` 为准） | 仅替换本租户规则快照并递增 generation；规则校验在 Python 客户端先执行，再交驱动校验；1.1.0 起受锚点 PID 约束；1.8.0 起客户端单次最多 480 条、wire 675848 字节且仅发送实际前缀（1.8.1 保持 wire 不变） |
| `clear_rules` | `driver.write` | `confirm=true` | 清空全部规则；未确认返回 `ERR_APPROVAL_REQUIRED`；受锚点 PID 约束 |
| `set_mode` | `driver.write` | `mode:"monitor"|"block"` | 切全局模式；`monitor` 全部只记录，`block` 执行规则约定剥离/拒绝；受锚点 PID 约束 |
| `events` | `events.read` | `limit?`（1–128，默认 16） | 分批读取并消费最多 `limit` 条事件（每批 ≤16，自动循环）；返回 `events[]`、`count`、`dropped`；事件含 `unix_ms/timestamp/type/type_code/action/action_code/operation/operation_names/rule_index/caller_pid/target_pid/original_access/applied_access/result_status/result_status_hex/blocked/flags/flag_names/caller/target/extra/caller_native/target_native`；1.1.0 起锚点非 0 时仅锚点 PID 可调用（非锚点返回 `ERR_FORBIDDEN`） |
| `clear_events` | `driver.write` | `confirm=true` | 清空事件环；未确认返回 `ERR_APPROVAL_REQUIRED`；1.1.0 起受锚点 PID 约束 |
| `set_anchor` | `driver.write` | `process_id?`（省略或 `"loader"` 取当前加载器 PID；整数 `0` 清除） | 设置后仅锚点 PID 可执行 `set_mode/set_rules/clear_rules/set_anchor/get_events/clear_events`（防止合作方进程被恶意代码利用/撤销保护或窃取事件）；非锚点 PID 的请求由驱动拒绝（`STATUS_ACCESS_DENIED`，网关映射为 `ERR_FORBIDDEN`）；`status/version/get_rules` 诊断不受锚点限制（`get_rules` 仍需管理员读写句柄）；只有重载驱动/服务重启可清除指向非加载器 PID 的锚点 |

- **规则字段**（`set_rules` 每条）：
  - `name` 不是驱动规则字段；每条规则由数组顺序决定 `index`（0 起），首条匹配生效。`type`：`process_access` | `registry` | `process_create`、`action`：`monitor` | `block`（默认 `block`）、`caller` / `target`（长度 ≤260 的路径通配符，`*` 与 `?` 支持；`caller` 缺省为 `*`）、`value`（≤128，注册表值名通配符，空=任意值；进程创建时为命令行通配符，空=任意）、`operations`、`access_mask`。
  - `process_access`：`operations` 可含 `create`/`duplicate`/`all` 或其位掩码（`1/2/3`）；`access_mask` 为危险访问位，缺省按驱动默认（进程 `0x00001FFB`、线程 `0x000007B3`），允许收窄；命中 `block` 时剥离相应访问位而不直接失败。`type` 由事件 `thread_target` 标志区分进程/线程。
  - `registry`：`operations` 位掩码 `set_value=0x1`、`delete_value=0x2`、`create_key=0x4`、`delete_key=0x8`、`rename_key=0x10`、`set_security=0x20`、`restore=0x40`（`0x7F` 全部）；`access_mask` 必须 0。Win32 调用会命中内核回调，无需用户态钩子；`NtCreateKey` 仅在已存在键的打开路径（`RegNtPreCreateKeyEx`）处理。
  - `process_create`：`operations=0`、`access_mask=0`；`target` 匹配新进程镜像路径，`value` 匹配命令行；`block` 时驱动写 `CreationStatus=STATUS_ACCESS_DENIED` 使创建失败。
- **返回值示例**（`drivers.invoke` 外层）：

```json
{"driver":"api_guard","action":"status","permission":"driver.read","ok":true,"result":{"backend":"dreamav-api-guard","available":true,"abi_version":1,"driver_version":"1.3.0","driver_version_code":66304,"max_rules":256,"enabled":true,"mode":"monitor","rule_count":0,"rule_generation":0,"event_count":0,"event_dropped":0,"callback_mask":15,"anchor_pid":0,"last_error":0}}
```

- **事件进入规则引擎（1.1.0 新增）**：驱动事件由 `dreamav/partner/backend.py` 的 `normalize_api_guard_event(raw)` 归一化为规则上下文：`event="api_guard_event"`、`source="dreamav-api-guard-kernel"`、`category="registry"`（注册表）或 `"process"`（句柄/进程创建）、`action="blocked"|"would_block"|"observed"`、`subject={pid: caller_pid, image: caller}`、`time=unix_ms`、`labels` 含 `source:dreamav-api-guard-kernel`、`guard:api_guard`、`api_guard_type:<type>`、`api_guard_op:<op>`。`object` 字段：`type/path/target_path/target_pid/target_image/operation/operation_name/operation_names/rule_index/rule_action/original_access/applied_access/result_status/result_status_hex/blocked/would_block/thread_target/duplicate/flags/flag_names/caller_native/target_native`；注册表事件另有 `registry_path/value_name`（`path`/`registry_path` 为显示路径，`HKCU` 显示为 `HKU\<SID>\...`，精确 native 路径在 `target_native`），进程创建事件另有 `command_line`；`caller_native/target_native` 保留内核原始路径。`dreamav/ipc/protocol.py` 的 `RULE_FIELD_PATHS` 已允许规则使用上述字段（`object.registry_path/value_name/command_line`、`object.blocked` 等）。
- **后台轮询与模板**：加载器后台轮询和 `events.poll` 每轮自动排空 BootGuard、ARP 与 api_guard 三个事件环并送入所有已启用合作方的规则引擎；`guard_poll.api_guard` 返回 `{ok, processed, available, error}`，驱动未加载/不可用时为 `{ok:true, processed:0, available:false, error:""}` 且不使整次 poll 失败。`system.capabilities.features` 新增 `kernel_api_guard_events_in_rules:true`、`kernel_api_guard_background_poll:true`。`rules.templates` 新增 `kernel_api_guard`（名称“内核 API 拦截守卫”，参数 `types`∈`process_access|registry|process_create`、`callers`、`targets`、`only_blocked`，默认 `severity=high`、`enforcement=alert`，MITRE T1055/T1112/T1106；驱动已完成同步阻断，规则侧默认告警/审计，可按合作方策略配置更强动作）。
- **错误映射**：驱动未安装/未启动/设备打开或 IOCTL 失败 → 顶层 `ERR_BACKEND_UNAVAILABLE`（`details.driver="api_guard"`；查询类失败 `retryable=false`，运行中调用异常 `retryable=true`）；锚点不匹配或只读/权限不足（`ERROR_ACCESS_DENIED`）→ `ERR_FORBIDDEN`（`details.reason="anchor_or_access_denied"`，`details.winerror=5`）；参数或规则非法/超过 480 条或单租户上限 → `ERR_INVALID_PARAMS`；池满 → `ERR_CONFLICT(rule_capacity_exhausted)`；未确认清空 → `ERR_APPROVAL_REQUIRED`。
- **启动与退出**：驱动需管理员在测试/生产环境按 `driver/install-api-guard.ps1 -Configuration Release -Start` 安装并启动（默认 monitor、0 条规则、无锚点；驱动自身不会自动阻断；脚本支持从 DreamAV 管理的旧版 `DreamAVApiGuard-x.y.z` 服务原地升级，须显式 `-Start` 以停服、替换镜像并更新 `DreamAVPackageId` 标记）；合作加载器启动后通过 `drivers.status` 探测；需强制时先 `set_rules` 上传规则、再 `set_anchor`（`process_id:"loader"`）锁定修改权与事件读取权、最后 `set_mode(block)`。退出/卸载前先 `set_mode(monitor)`、`clear_rules`（需 `confirm=true`）、`clear_events`，再停止服务；合作加载器正常关闭不会隐式改变驱动模式或清空规则，需在关闭前自行完成策略回滚（见 `docs/DREAMAV_PARTNER_LOADER.md` 生命周期章节）。锚点设为非当前进程 PID 后无法由非锚点清除，只能重载驱动/服务重启恢复。
- **Win10 兼容**：仅使用 `ObRegisterCallbacks`、`CmRegisterCallbackEx`、`PsSetCreateProcessNotifyRoutineEx` 等 Win7+ 公开接口和 `ExAllocatePoolWithTag` 等传统内核 API，不依赖 Win11 特性，Windows 10 x64 设计兼容；1.3.0 完成 Release 签名构建（InfVerif/Inf2Cat 无错误），本轮未做实机加载，1.1.0/1.2.0 实机验证在 Windows 11 专业版 10.0.26200（testsigning=Yes、Secure Boot=Off）完成，未在实体 Windows 10 主机重复验证。详细内核实现与验证边界见 `docs/ACTIVE_DEFENSE_DRIVER_STACK.md` 第 12 节。