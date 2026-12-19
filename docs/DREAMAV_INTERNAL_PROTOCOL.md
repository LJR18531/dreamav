# DreamAV 内部协作通信协议 v1.0

状态：规范定稿（2026-12-19）；参考编解码实现：`dreamav/ipc/protocol.py`（本文件与代码保持逐字节一致）。
适用对象：DreamAV 主程序、DreamAV 自研驱动/Guard 适配层，以及需要与 DreamAV 协作的**其他自制杀毒软件/EDR**（下称“合作方”）。合作方通常会让 AI 根据本规范直接生成接入代码，因此本文给出完整线格式、握手、鉴权、方法、事件/规则模式、错误码、测试向量与接入检查表。

> 设计目标：本机可信进程间协作，低耦合、可版本协商、可重放检测、可审计、默认最小权限。协议不提供远程网络监听，不传输可执行代码。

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

边界：合作方不是 DreamAV 的“远程控制端”。所有请求只能在本机命名管道上由已登记合作方发起，受权限位和本地安全策略约束；DreamAV 不会接受合作方关闭自保护、清空规则、修改安全配置等请求。

### 1.2 角色与权限位

| 权限 | 含义 | 默认是否授予 |
| --- | --- | --- |
| `system.read` | 查询版本、状态、能力 | 是 |
| `events.read` | 订阅 DreamAV 事件流 | 是 |
| `events.publish` | 向 DreamAV 投递合作方观测事件 | 是 |
| `intel.write` | 提交 IOC 情报 | 是 |
| `scan.request` | 请求文件/进程内存扫描 | 否 |
| `rules.read` | 读取规则目录/规则说明 | 是 |
| `rules.simulate` | 在给定事件上干跑规则匹配 | 是 |
| `response.request` | 请求终止进程/隔离文件等处置（可能触发本地确认） | 否 |

`rules.write`、`policy.write`、自保护/驱动策略修改不通过本协议开放；只能由 DreamAV 管理员在本机管理界面或专用管理 CLI 操作。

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

- `length`：`payload` 的字节数，不含 40 字节头。上限 `MAX_FRAME_BYTES = 1,048,576`（1 MiB）。超限直接返回 `ERR_PAYLOAD_TOO_LARGE` 并关闭连接。
- `payload`：UTF-8 JSON 对象，不允许 BOM、NaN、Infinity；单帧只含一个 JSON 对象。
- `seq`：每个方向独立计数，32 位无符号回绕；认证完成后每个方向从 `0` 开始，每发送一帧 `+1`。接收方必须严格校验 `seq == expected_seq`（或允许 1 帧失序重传缓冲），重复/倒退/跳号视为 `ERR_REPLAY_DETECTED` 并断开。
- `mac`：`HMAC-SHA256(key, uint32_be(seq) || uint32_be(length) || payload)`。这避免 JSON 规范化歧义：MAC 覆盖原始 payload 字节。

### 2.2 握手阶段的密钥

- 握手前 4 帧使用预共享密钥派生：`preauth_key = HMAC-SHA256(secret_bytes, "dreamav-pre-v1")`。
- 认证完成后的两个方向密钥：
  - `k_c2s = HMAC-SHA256(secret_bytes, "dreamav-c2s-v1\n" + session_id)`
  - `k_s2c = HMAC-SHA256(secret_bytes, "dreamav-s2c-v1\n" + session_id)`
  - `session_id` 为服务端生成的 UUID 字符串（小写标准格式）。详见 `derive_keys()`。
- 握手时序与 `seq`：

| 步骤 | 方向 | key | seq | 方法 | 说明 |
| --- | --- | --- | --- | --- | --- |
| 1 | C→S | 无（`mac` 置 32 字节 0） | 0 | `session.hello` | 声明 `peer_id`、协议范围、客户端随机数 `nonce_c`（32 hex）、能力 |
| 2 | S→C | `preauth_key` | 0 | `session.challenge` | 返回 `session_id`、`nonce_s`（32 hex）、服务器时间/版本 |
| 3 | C→S | `preauth_key` | 1 | `session.authenticate` | 返回 `proof`（见下） |
| 4 | S→C | `preauth_key` | 1 | `session.ready` | 返回授予权限、限额、订阅上限；此后双方重置 `seq=0` 并切换方向密钥 |
| 失败 | S→C | `preauth_key` | 0/1 | `error` | 返回 `ERR_VERSION_UNSUPPORTED`/`ERR_UNAUTHENTICATED`/`ERR_FORBIDDEN`，随后断开 |

客户端认证证明（hex 小写）：

```
proof = HMAC-SHA256(secret_bytes,
    "dreamav-auth-v1\n" + peer_id + "\n" + nonce_c + "\n" + nonce_s + "\n" + session_id).hex()
```

服务端收到 `authenticate` 后必须用常量时间比较；成功后发送 `session.ready`。握手步骤 1–4 的请求 `id` 也必须唯一；步骤 1 因尚未选定密钥不验 MAC，但解析前必须检查 `length <= 65536` 且只提取握手字段。服务端应使用 `nonce_c` 与自身生成的 16 字节随机 `nonce_s` 防止重放。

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

- `v`：主版本字符串，当前只接受 `"1.0"`；不兼容返回 `ERR_VERSION_UNSUPPORTED (4201)`。
- `id`：本条消息唯一 UUID/字符串（≤64 字符）；响应/错误通过 `reply_to` 指回请求 `id`。
- `type`：
  - `request`：必须含 `method`、`params`；
  - `response`：`ok: true`，含 `reply_to`、`result`；
  - `error`：`ok: false`，含 `reply_to`、`error: {code,message,retryable,details}`；
  - `event`：服务端推送，固定 `method: "event.notify"`，`params` 含 `subscription_id`、`event_seq`、`event`（或合成 `events.gap`）。
- `ts`：UTC ISO-8601 秒精度；日志关联及请求时效（±300 秒）使用；不作为防重放唯一依据（由 `seq` 负责）。
- 幂等：接收方对同一方向最近 10 分钟内相同 `id` 的 `request` 应返回缓存结果而不重复执行有副作用操作（`response.request` 强制要求 `idempotency_key`）。

---

## 3. 方法总览

| 分组 | 方法 | 方向 | 所需权限 | 说明 |
| --- | --- | --- | --- | --- |
| 会话 | `session.ping` | C→S req / S→C resp | 已认证 | 心跳，返回服务器时间 `ts` |
| | `session.bye` | C→S req / S→C resp | 已认证 | 优雅关闭 |
| | `system.info` | C→S | `system.read` | 版本、后端状态摘要、协议版本 |
| | `system.capabilities` | C→S | `system.read` | 规则数、事件类别、限额、后端（wesp/r0/guard）状态 |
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

所有请求 10 秒内必须收到 `response` 或 `error`（长任务以 `accepted` 立即返回并通过事件推送结果）。未识别方法返回 `ERR_METHOD_NOT_FOUND (-32601)`。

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
- `severity`：`info/low/medium/high/critical`；`action_hint`：`record/alert/block_candidate`（合作方规则不得直接要求 `block`；是否阻断由 DreamAV 本地策略/管理员决定）。
- `events`：触发事件名或规范 category 列表；最多 128 项。
- `condition`：递归深度 ≤ 16，节点只能是 `{"all":[...]}`、`{"any":[...]}`、`{"not":{...}}` 或叶子 `{"field","op","value"}`。
- 允许字段（`RULE_FIELD_PATHS`）：`event`、`source`、`category`、`action`、`subject.pid/parent_pid/image/command_line/user/sha256/signer/integrity_level`、`object.type/path/value_name/registry_path/target_pid/target_image/desired_access/remote/flags/device_type/pipe_name/service_name`、`partner.confidence`、`labels`。
- 允许操作符（`RULE_OPS`）：`equals/not_equals/contains/icontains/startswith/endswith/glob/regex/iregex/in/not_in/exists/gt/gte/lt/lte/bitmask_any/bitmask_all`。
  - `regex/iregex` 采用 RE2 兼容子集，模式长度 ≤ 512，禁止回溯引用/环视；服务器端先校验再编译。
  - `glob` 大小写不敏感（`*`/`?`），其余字符串比较默认区分大小写（`i*` 前缀表示忽略大小写，例如 `icontains`、`iequals`）。
  - 数值字段支持 `gt/gte/lt/lte`；位掩码字段支持 `bitmask_any/bitmask_all`。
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

请求 `params`：

```json
{
  "client": {"peer_id": "partner.demo", "name": "Demo Partner", "version": "1.0.0", "pid": 12345, "nonce_c": "11111111111111111111111111111111"},
  "protocol": {"min": "1.0", "max": "1.0"},
  "capabilities": ["events.subscribe", "events.publish", "rules.simulate"]
}
```

服务端选择交集版本；无交集返回 `ERR_VERSION_UNSUPPORTED`。`session.challenge`：

```json
{"session_id": "33333333-3333-3333-3333-333333333333", "nonce_s": "22222222222222222222222222222222", "server_time": "2026-12-19T00:00:00Z", "auth": "HMAC-SHA256", "protocol": "1.0"}
```

`session.authenticate`：`{"session_id": "...", "proof": "<64 hex>"}`。`session.ready`：

```json
{"session_id": "...", "peer_id": "partner.demo", "permissions": ["system.read", "events.read"], "limits": {"max_frame_bytes": 1048576, "max_inflight": 64, "max_subscriptions": 8, "rate_per_second": 100, "event_queue": 4096}, "heartbeat_seconds": 15, "idle_timeout_seconds": 45}
```

### 6.2 `session.ping` / `session.bye`

- `session.ping`：`params: {"nonce": "可选回显"}` → `result: {"pong": true, "nonce": "...", "server_time": "..."}`。
- `session.bye`：`result: {"closing": true}` 后服务端完成响应并关闭连接；在途订阅自动清理。

### 6.3 `system.info` / `system.capabilities`

- `system.info` 返回：
  - `protocol_versions: ["1.0"]`、`server: {"product":"DreamAV","version":"...","host_id":"sha256(machine_guid)前16位"}`；
  - `backends: {"wesp": {"installed": true, "state": "monitoring|degraded|stopped|error", "all_events": true, "defense_rules": true, "active_block": false}, "r0": {"available": true, "version": "..."}, "guard": {"running": true}}`；不返回令牌/密钥/内部路径。
- `system.capabilities` 返回 `categories`（事件类别列表）、`severities`、`rule_count`、`rules_by_severity`、`native_block_rules`（数量与 id 列表，不含可绕过细节）、`limits`、`supports`: `["events.resume","rules.simulate","intel.put","scan.request","response.request"]` 等。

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

错误对象：`{"code": int, "message": str, "retryable": bool, "details": object}`。以下常量与 `dreamav/ipc/protocol.py` 一致：

| 常量 | code | 含义 | 可重试 |
| --- | --- | --- | --- |
| `ERR_PARSE` | -32700 | 帧/JSON 解析失败 | 否 |
| `ERR_INVALID_REQUEST` | -32600 | 信封字段缺失/类型错误 | 否 |
| `ERR_METHOD_NOT_FOUND` | -32601 | 未识别方法 | 否 |
| `ERR_INVALID_PARAMS` | -32602 | 参数校验失败（details 给出字段） | 否 |
| `ERR_INTERNAL` | -32603 | 服务端内部错误 | 视情况 |
| `ERR_UNAUTHENTICATED` | 4001 | 未认证/认证失败/MAC 不匹配 | 否（重连） |
| `ERR_FORBIDDEN` | 4003 | 权限不足或策略禁止 | 否 |
| `ERR_CONFLICT` | 4090 | 同幂等键操作冲突/状态竞争 | 是 |
| `ERR_NOT_FOUND` | 4104 | 订阅/扫描/规则/告警不存在 | 否 |
| `ERR_PAYLOAD_TOO_LARGE` | 4130 | 帧或字段超过大小限制 | 否 |
| `ERR_VERSION_UNSUPPORTED` | 4201 | 协议版本无交集/不匹配 | 否 |
| `ERR_RATE_LIMITED` | 4290 | 超过请求/事件速率或未确认队列满 | 是（退避） |
| `ERR_RULE_INVALID` | 5101 | 规则模式/字段/操作符非法 | 否 |
| `ERR_UNSUPPORTED_EVENT` | 5102 | 事件 schema/category 不支持 | 否 |
| `ERR_APPROVAL_REQUIRED` | 5103 | 处置需本地批准（也可作为 `result.status`） | 否 |
| `ERR_BACKEND_UNAVAILABLE` | 5104 | 对应后端（wesp/r0/guard）不可用 | 是 |
| `ERR_REPLAY_DETECTED` | 5105 | 序列号重复/倒退/重放 | 否（断开） |

服务端不得在错误消息中回显密钥、令牌、内部完整路径或堆栈；调试细节写入服务端本地日志。

---

## 8. 安全、限流与隐私要求

1. **本地管理员边界**：命名管道 ACL 只允许 SYSTEM/Administrators；任何非管理员进程即使拿到合作方密钥也应在连接/握手阶段被拒。合作方以服务运行且使用独立低权限服务账户不在 v1.0 范围。
2. **最小权限**：默认权限不含 `scan.request`/`response.request`；登记文件显式授予后生效。方法每次请求校验权限位，不仅依赖握手返回。
3. **防重放**：每方向 `seq` 严格递增 + 随机 nonce 握手 + `id` 幂等；不得关闭校验。
4. **资源限制**：单帧 1 MiB；每连接最多 8 订阅、64 个在途请求、100 req/s（突发 200）；事件发布 200/s；超限 `ERR_RATE_LIMITED` 并可能断开滥用连接。
5. **内容边界**：不传输可执行文件、脚本、shellcode、内存转储、凭据/令牌、完整注册表 hive 或未脱敏个人数据；路径/命令行按字段上限截断并在 `raw_ref` 标注 `truncated: true`。
6. **处置确认**：`terminate_process`/`quarantine_file` 等敏感动作遵循 DreamAV 现有本地安全确认和自保护策略；合作方无法通过任何协议方法禁用自保护、修改防护规则、清空审计或修改 WESP/R0 配置。
7. **审计**：连接/认证成功失败、订阅创建/删除、`events.publish`、`intel.put`、`scan.request`、`response.request` 均写入本地持久审计（建议字段：`ts, peer_id, remote_pid, method, request_id, result/error_code, duration_ms`）；不记录密钥/MAC。日志轮转与保留遵循 DreamAV 现有审计策略。
8. **威胁模型**：
   - 本地非管理员恶意进程：被管道 ACL + 管理员校验阻断；
   - 被攻陷的合作方进程：只能在其权限内提交事件/IOC/扫描请求；无法直接执行处置或修改规则；所有动作可审计并受审批/速率限制；
   - 重放/篡改网络帧：MAC + seq + 帧长度校验阻断；
   - 恶意规则：JSON 谓词白名单 + 禁止脚本/正则回溯特性 + 仅 `rules.simulate` 或告警候选，不直接阻断。

---

## 9. 测试向量（与 `dreamav/ipc/protocol.py` 一致）

演示输入：

- `secret = "demo-secret"`（生产必须用 32 字节随机数；此值仅为测试向量）
- `peer_id = "partner.demo"`
- `nonce_c = "11111111111111111111111111111111"`
- `nonce_s = "22222222222222222222222222222222"`
- `session_id = "33333333-3333-3333-3333-333333333333"`

推导值：

```
preauth_key = d872c4b7160891196eef2b119c5eb52ab33ccc06aa2118004a0830fb7f488169
proof       = b1f784b834d6e21757daf9dcb071b6ee6dce250b6ae655807af3706125981625
k_c2s       = 09f634962a04da974345bb14046dfdf77c194bfc3cc578050e0eddc1bb4afe3b
k_s2c       = 134536a9432d551def58d75ea17b0d18c2e7fff152d956aa9e8d4a59de669317
```

帧测试（`seq=0`，`preauth_key`）：

- payload JSON（canonical：按键排序、无空格、UTF-8）：
  `{"id":"req-0001","method":"session.ping","params":{},"ts":"2026-12-19T00:00:00Z","type":"request","v":"1.0"}`
- 整帧长度：148 字节（40 字节头 + 108 字节 payload）。
- `mac = bb33fe1ea487ae25b9ab21aa2222366f4a093cbf3886c3e21000c679b9364eca`。
- 校验方法：`parse_frame(pack_frame(payload, 0, preauth_key), preauth_key) == (0, payload)`。

---

## 10. AI / 合作方接入步骤

1. 阅读第 1–2 节，确认合作方登记项（`peer_id`、32 字节密钥、权限、允许类别）已由 DreamAV 管理员写入 `peers.json`。
2. 复制 `dreamav/ipc/protocol.py` 或按第 2 节实现帧编解码与握手；不要自行更改长度/MAC 输入顺序。
3. 连接 `\\.\pipe\DreamAV.Internal.v1`，按 2.2 节完成 4 帧握手；保存 `session_id`、权限与限额。
4. 发送 `system.info`、`system.capabilities` 确认后端状态和能力；若 `wesp.state` 非 `monitoring` 仅降级使用，不要假设事件一定到达。
5. 调用 `events.subscribe` 建立订阅并启动读取循环：按 `event_seq` 处理事件，周期性 `events.ack`，处理 `events.gap`；每 15 秒 `session.ping`。
6. 合作方检测到可疑对象时，用 `events.publish` 投递规范事件（不自行终止/删除系统对象）；用 `rules.simulate` 验证新规则后再通过管理流程导入。
7. 需要扫描/处置时调用 `scan.request` / `response.request`，正确处理 `approval_required`、`denied`、`ERR_APPROVAL_REQUIRED`、`ERR_RATE_LIMITED` 与幂等重试。
8. 退出前发送 `session.bye`，关闭连接；断线重连后重新握手并用 `events.subscribe(resume_from=last_seq)` 续传。

最小 Python 客户端骨架（伪代码，省略异常细节；实际可直接复用 `dreamav.ipc.protocol`）：

```python
from dreamav.ipc import protocol as p

# 1) 打开命名管道二进制流 stream（Windows: open(r"\\.\pipe\DreamAV.Internal.v1", "r+b", buffering=0)）
# 2) 握手
hello = p.make_request("session.hello", {
    "client": {"peer_id": peer_id, "name": "Partner", "version": "1.0.0", "pid": pid, "nonce_c": nonce_c},
    "protocol": {"min": "1.0", "max": "1.0"},
    "capabilities": ["events.subscribe", "events.publish", "rules.simulate"],
})
p.write_frame(stream, p.canonical_json(hello), 0, b"\x00" * 32)  # hello 使用全零 MAC
seq, payload = p.read_frame(stream, pre_key := p.preauth_key(secret))
challenge = json.loads(payload)["result"]
auth = p.make_request("session.authenticate", {
    "session_id": challenge["session_id"],
    "proof": p.auth_proof(secret, peer_id, nonce_c, challenge["nonce_s"], challenge["session_id"]),
})
p.write_frame(stream, p.canonical_json(auth), 1, pre_key)
_, payload = p.read_frame(stream, pre_key)
# 之后：keys = p.derive_keys(secret, session_id)；c2s_seq=0, s2c_seq=0
# 每个请求 p.write_frame(stream, p.canonical_json(req), c2s_seq, keys["c2s"]) 后 c2s_seq += 1
# 每个响应 p.read_frame(stream, keys["s2c"]) 并校验 seq == s2c_seq 后 s2c_seq += 1
```

> 注意：`session.hello` 帧的 `mac` 为 32 字节零；服务端收到后只按受控握手解析并回 `session.challenge`。若合作方先读取到服务端 `error` 帧，则使用 `preauth_key` 解析并按错误码处理。

### 10.1 AI 接入提示词模板（可直接交给代码生成模型）

```text
你在为 DreamAV 编写内部协作协议 v1.0 客户端。
硬性要求：
1. 严格按 docs/DREAMAV_INTERNAL_PROTOCOL.md 的帧格式实现：uint32 BE length + uint32 BE seq + HMAC-SHA256(32) + UTF-8 JSON；MAC=HMAC(key, seq_be||length_be||payload)。
2. 握手 4 帧使用 preauth_key=HMAC(secret_bytes,"dreamav-pre-v1")，hello 帧 mac=32字节0、seq=0；challenge seq=0，authenticate seq=1，ready seq=1；认证成功后 c2s/s2c seq 各自从 0 开始。
3. 认证证明和方向密钥公式不得改写；seq 重复/跳号必须断开；帧长 > 1048576 必须拒绝。
4. 不要实现任何关闭自保护、修改规则文件、绕过本地确认、远程网络监听或执行下发代码的功能。
5. 只实现以下方法：session.hello/challenge/authenticate/ready/ping/bye、system.info、system.capabilities、events.subscribe/ack/unsubscribe/event.notify、events.publish、rules.simulate、scan.request。
6. 连接端点固定为 \\.\pipe\DreamAV.Internal.v1；日志不得打印密钥、proof 或 MAC。
7. 提供 replay/重连（resume_from）与 events.gap 处理；使用 tests 中向量自测 preauth_key/proof/k_c2s/k_s2c/帧 MAC。
输出：单一文件可运行的 Python 客户端（标准库，不依赖第三方库）+ 自测命令。
```

### 10.2 一致性检查表

- [ ] 帧头长度、seq、mac 顺序与偏移完全一致；MAC 输入为 `seq||length||payload` 的原始字节。
- [ ] `hello` 使用 32 字节零 MAC 且 seq=0；后续握手帧使用 `preauth_key` 且 seq 按 0/1 递进。
- [ ] 认证成功后重置各方向 seq=0 并使用 `derive_keys()` 的两把方向密钥。
- [ ] 所有响应/错误按 `reply_to` 匹配请求 `id`；10 秒超时；`id` 幂等。
- [ ] 事件校验 `dreamav.event.v1` 必填字段；`events.ack` 按 `event_seq` 单调推进；正确处理 `events.gap`。
- [ ] 规则只使用允许字段/操作符/action_hint；先 `rules.validate` 再 `rules.simulate`，含良性误报验证。
- [ ] 处置请求处理 `approval_required`/`denied`；不重试 `ERR_FORBIDDEN`/`ERR_UNAUTHENTICATED`。
- [ ] 日志脱敏；连接仅限本地命名管道；测试向量逐项通过。
- [ ] 已用 `tests/test_ipc_protocol.py` 等参考测试验证编解码、握手向量、事件/规则校验与篡改拒绝。