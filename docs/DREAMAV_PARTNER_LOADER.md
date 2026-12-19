# DreamAV 合作加载器（Partner Loader）接入规范 v1.0

状态：实现版（2026-12-19）；参考实现：`dreamav/partner/`、`dreamav/ipc/protocol.py`。  
适用对象：需要接入 DreamAV 主动防御的合作方杀毒/EDR 产品及其 AI 编码助手。

> 结论先说：**合作方进程不直接打开 `\\.\DreamAVKernel`，也不需要使用旧内核设备 ABI。** 合作方只连接 DreamAV 合作加载器（`dreamav.partner.loader`）的命名管道，用 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 的 v1.1 协议完成认证，然后通过本文件规定的方法完成：
>
> - 信息获取：`system.info`、`driver.status`、`events.poll`、`alerts.list`；
> - 规则判断：`rules.validate`、`rules.simulate`、`rules.evaluate`；
> - 拦截/处置：`response.request` + 规则 `enforcement=block/terminate`（经加载器调用 DreamAVKernel）；
> - 规则自管理：`rules.create/update/delete/set_enabled`（每个合作方只能改自己的规则）。
>
> 合作方规则、事件和审计按 `peer_id` 隔离；合作方无法关闭 DreamAV 自保护、清空审计或覆盖 DreamAV 内置规则。

---

## 1. 架构与信任边界

```
+-------------------+   命名管道 \\.\pipe\DreamAV.Internal.v1    +-------------------------+
| 合作方进程         |  v1.1 帧 / HMAC / 双向证明 / 序列防重放   | DreamAV Partner Loader  |
| ( PartnerClient ) | <======================================> | (管理员/SYSTEM 运行)    |
+-------------------+                                          |  - peers.json 认证       |
                                                               |  - 规则隔离存储          |
                                                               |  - 规则引擎/事件队列     |
                                                               |  - 审计日志              |
                                                               +------------+------------+
                                                                            | 唯一持有
                                                                            v
                                                               +-------------------------+
                                                               | DreamAVKernel 驱动       |
                                                               | 阻止/事件/终止/自保护    |
                                                               +-------------------------+
```

- **加载器 = 特权边界**：只有加载器进程打开 `\\.\DreamAVKernel`。合作方不需要、也不应直接操作驱动设备。
- **传输协议**：完全复用 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 的帧格式、4 帧握手、`Session`、防重放、错误码；本文件只补充“合作加载器 Profile”的方法和规则语义。
- **加载器管道**：默认 `\\.\pipe\DreamAV.Internal.v1`（`protocol.PIPE_NAME`，可用 `--pipe` 修改）；SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`，只允许 SYSTEM 与 Administrators 连接。
- **合作方认证**：`peers.json` 中的 `secret_hex`（至少 16 字节，推荐 32 字节随机数）+ 可选 `binary_sha256`（按连接客户端 PID 查询可执行文件哈希）。认证失败连续 5 次锁定 60 秒，对外只返回 `ERR_UNAUTHENTICATED (4001)`。
- **不传代码**：规则是声明式 `dreamav.rule.v1` JSON 谓词树；不传脚本、正则扩展语法、DLL、驱动或内存转储。

---

## 2. 启动加载器

### 2.1 命令行

```powershell
# 生产/真实驱动模式（需以管理员或 SYSTEM 运行）
python -m dreamav.partner.loader serve `
  --config "C:\ProgramData\DreamAV\peers\peers.json" `
  --rules-dir "C:\ProgramData\DreamAV\peers\rules" `
  --audit-log "C:\ProgramData\DreamAV\peers\logs\loader-audit.jsonl" `
  --self-protect

# 可选：启动前显式安装并加载 DreamAVKernel（需要管理员、有效签名包；
# 测试签名要求 testsigning=Yes 且 Secure Boot=Off）
python -m dreamav.partner.loader serve --load-driver --config ...

# 非真实驱动阶段可用离线演示/单元测试后端
python -m dreamav.partner.loader serve --backend mock --config .\peers.json
# 等价简写：python -m dreamav.partner serve ...

# 单独安装/启动驱动
python -m dreamav.partner.loader load-driver
```

| 参数 | 说明 |
| --- | --- |
| `--config` | `peers.json` 路径；默认 `%ProgramData%\DreamAV\peers\peers.json` |
| `--rules-dir` | 每合作方规则 JSON 目录；默认 `%ProgramData%\DreamAV\peers\rules` |
| `--audit-log` | 审计 JSONL 路径；缺省为 `rules-dir` 同级的 `logs\loader-audit.jsonl` |
| `--pipe` | 命名管道名；默认 `\\.\pipe\DreamAV.Internal.v1` |
| `--backend r0\|mock` | `r0`（默认，真实 `R0Backend`）或 `mock`（内存后端） |
| `--load-driver` | 显式调用 `dreamav.onboarding.install_drivers(("kernel",))` 安装并启动 `DreamAVKernel` |
| `--self-protect` | 让加载器进程调用 `SET_KERNEL_SELF_PROTECTION(confirmed=true)` 成为内核自保护锚点；若已有其他锚点会返回失败并在启动日志打印 |
| `--project-root` | 可选，配合 `--load-driver` |

> 启动日志只打印加载器版本、管道名、合作方数量、后端摘要（不打印任何密钥/proof/MAC）。
> 真实驱动模式要求加载器进程以管理员权限运行；否则默认管道 ACL 下合作方无法连接，后端也可能拒绝写入 IOCTL。

### 2.2 `peers.json` 与权限

```json
{
  "schema": "dreamav.peers.v1",
  "peers": [
    {
      "peer_id": "partner.acme.av",
      "name": "ACME AV",
      "secret_hex": "64位十六进制（32字节随机数，至少16字节）",
      "enabled": true,
      "permissions": [
        "system.read",
        "events.read",
        "events.publish",
        "rules.read",
        "rules.simulate",
        "rules.write",
        "response.request"
      ],
      "binary_sha256": [],
      "max_rules": 256,
      "notes": "合作方主程序"
    }
  ]
}
```

- `peer_id`：`[A-Za-z0-9._:-]{1,80}`，同时决定规则文件 `rules/<peer_id>.json`；不得重复。
- 省略 `permissions` 时默认仅：`system.read`、`events.read`、`events.publish`、`rules.read`、`rules.simulate`。
- `rules.write` 和 `response.request` 必须显式授予：
  - `rules.write`：允许创建/更新/删除/启停**本合作方自己的**规则；
  - `response.request`：允许 `response.request` 方法，并且是规则 `enforcement=block/terminate` 主动拦截/终止的必要条件（两者缺一不可）；
  - 权限被撤销后立即生效：正在排空事件时若已无 `response.request`，原 `block/terminate` 规则降级为告警（`action=alerted`）。
- `binary_sha256`（可选）：非空时加载器按管道客户端 PID 读取可执行文件 SHA-256，必须命中列表才允许认证。
- 文件按 mtime 自动重载；损坏的编辑保留上一次有效登记。轮换密钥/禁用合作方不需要重启监听。

---

## 3. 会话与握手

与 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 第 2 节完全一致，不再另造帧格式。合作方可直接使用 `dreamav/partner/client.py` 的 `PartnerClient`：

```python
from dreamav.partner.client import PartnerClient

client = PartnerClient.connect_pipe(
    r"\\.\pipe\DreamAV.Internal.v1",
    "partner.acme.av",
    "64位十六进制密钥或原始密钥字节",
)
ready = client.handshake()
print(ready["protocol"], ready["permissions"], ready["limits"])

info = client.request("system.info", {})
print(info["backend"])          # 驱动是否可用、版本、模式等

client.request("rules.create", {"rule": {...}})
events = client.request("events.poll", {"since_seq": 0, "max_events": 128})
client.bye()
```

握手要点：

1. `session.hello` 的 `client.peer_id` 必须在 `peers.json` 中存在且 `enabled=true`；v1.1 必须提供 32 hex `nonce_c`。
2. 推荐 `protocol={"min":"1.0","max":"1.1"}`；加载器选择共同最高版本。
3. `session.ready` 返回 `session_id`、`protocol`、`peer_id`、`permissions`、`limits`、`loader_version`；v1.1 必含 `server_proof`，客户端必须用 `verify_proof(server_auth_proof(...), ready["server_proof"])` 校验。
4. 认证成功后双方 `seq` 从 0 开始，方向密钥按 v1.1 nonce 绑定 KDF 派生；任何 MAC/序列/解析错误 fail-closed，必须重连重握手。
5. 未知 `peer_id`、被禁用、密钥错误、哈希不匹配、锁定中均只得到 `ERR_UNAUTHENTICATED`（未知 peer 直接断开，不泄露是否存在）。
6. 幂等方法：`rules.create/update/delete/set_enabled` 和 `response.request` 支持 `idempotency_key`（缺省用请求 `id`），加载器缓存 10 分钟结果，相同键不会重复执行。

---

## 4. 规则规范：`dreamav.rule.v1` + Partner 扩展

合作方规则就是内部协议第 5 节的 `dreamav.rule.v1`，额外支持两个可选顶层字段：

| 字段 | 取值 | 默认 | 说明 |
| --- | --- | --- | --- |
| `enforcement` | `record` \| `alert` \| `block` \| `terminate` | 按 `action_hint` 推导 | 实际执行级别；`block_candidate` 只推导为 `alert`，不会隐式拦截 |
| `enabled` | `true` \| `false` | `true` | 是否启用；`rules.set_enabled` 等价修改 |

示例：拦截指定进程：

```json
{
  "schema": "dreamav.rule.v1",
  "id": "partner.acme.block_dropper",
  "title": "ACME: 拦截投放器",
  "description": "阻止 C:\\Users\\Public\\drop.exe 启动",
  "severity": "high",
  "action_hint": "alert",
  "enforcement": "block",
  "enabled": true,
  "events": ["process_create"],
  "condition": {"field": "subject.image", "op": "iequals", "value": "C:\\Users\\Public\\drop.exe"}
}
```

示例：注册表持久化阻止（复合条件只在用户态评估并告警；简单单叶可同步到内核）：

```json
{
  "schema": "dreamav.rule.v1",
  "id": "partner.acme.run_key",
  "title": "ACME: Run 键持久化",
  "severity": "medium",
  "enforcement": "alert",
  "events": ["reg_set_value"],
  "condition": {"all": [
    {"field": "object.registry_path", "op": "icontains", "value": "\\software\\microsoft\\windows\\currentversion\\run"},
    {"field": "subject.pid", "op": "gte", "value": 4}
  ]}
}
```

### 4.1 字段与事件

加载器把 DreamAVKernel 原始事件归一化为规则上下文（字段名与 `RULE_FIELD_PATHS` 一致）：

| 归一化 `event` | `category` | 主要字段 |
| --- | --- | --- |
| `process_create` | `process` | `subject.pid/parent_pid/image`、`action`（`observed`/`blocked`） |
| `process_terminate` | `process` | `subject.pid/parent_pid/image` |
| `reg_set_value` / `reg_create_key` | `registry` | `object.registry_path/path`、`object.value_name`、`subject.pid/image` |
| `thread_create` | `thread` | `subject.pid/image`、`object.thread_id` |
| `process_load_image`（映像审计） | `image` | `subject.image`、`object.path` |

可用字段与操作符完全遵循内部协议 `RULE_FIELD_PATHS` / `RULE_OPS`：`equals/not_equals/iequals/contains/icontains/startswith/endswith/glob/regex/iregex/in/not_in/exists/gt/gte/lt/lte/bitmask_any/bitmask_all`；组合节点仅 `all`/`any`/`not`。禁止脚本、代码字段和危险正则（回溯引用/环视/命名分组）。

### 4.2 执行语义

1. 规则命中后生成一条 `dreamav.event.v1` 告警事件进入**该合作方自己的事件队列**（最多 512 条，按序号递增，溢出丢最旧；审计不删）。
2. 告警事件字段：
   - `source = "dreamav-partner-loader/<peer_id>"`，`category` 取自原事件；
   - `action`：`recorded` / `alerted` / `terminated` / `blocked` / `block_requested` / `action_failed`；
   - `object.matched_rules`、`object.enforcement`、`object.action_result`、`object.source_event`；
   - `labels` 包含 `partner:<peer_id>`、`rule:<最高优先级规则 id>`、`enforcement:<级别>`、`dreamav-partner-loader`。
3. `enforcement` 强弱：`terminate > block > alert > record`；多规则同时命中时取最强，并记录全部命中规则 ID。
4. 主动响应：
   - 原事件 `action="blocked"`（驱动已阻断）：记为 `blocked`，不再重复终止；
   - `process_create` 命中 `block/terminate` 且具备 `response.request`：加载器调用驱动终止该 PID（可带 `create_time` 绑定进程身份），成功记 `terminated`，失败记 `action_failed`；
   - `registry` 事件命中 `block/terminate`：记 `block_requested`（加载器无法回滚已经发生的写入，只能依赖驱动块名单阻止后续写入）；
   - 其他事件无对应主动原语时记 `alerted` 并在 `action_result` 说明；不会虚报已拦截。
5. **内核块名单同步是“加法且保守”的**：
   - 仅当规则启用、`enforcement` 为 `block/terminate`，且条件为**单叶子**：
     - `events` 含 `process_create` + `subject.image` 的 `equals/iequals`（无通配符）→ `R0Client.add_process(绝对路径)`；
     - `events` 含 `reg_set_value/reg_create_key` + `object.registry_path/object.path` 的 `equals/iequals`（subtree=false）或 `startswith`（subtree=true）→ `R0Client.add_key(path, subtree=...)`。
   - 复合条件、通配符、正则等不会在内核被过度近似，运行在用户态规则评估（`sync.skipped` 会给出原因）；用户态命中 `process_create` 再调用终止。
   - 驱动块名单是共享/附加的：`rules.delete` 或禁用规则**不会**删除之前已写入驱动的条目，`sync.note` 会明确提示；需要清空时由 DreamAV 管理员重启驱动或使用既有管理 CLI 清理。
   - 加载器不修改驱动的全局 monitor/block 模式；只有驱动已处于 `block` 模式时，进程/注册表块名单才会在执行前拦截。`driver.status` 会返回当前模式。

---

## 5. 方法定义（Partner Loader Profile）

所有方法都需先完成握手；权限在每次请求时重新校验（不仅依赖握手返回值）。成功返回 `type:"response", ok:true, result:{...}`；失败返回 `type:"error"`，错误码见内部协议第 7 节。

| 方法 | 权限 | 请求 `params` | 成功 `result` 摘要 |
| --- | --- | --- | --- |
| `session.ping` | 已认证 | `{}` 或 `{"nonce":"..."}` | `{"pong":true,"ts","peer_id"}` |
| `session.bye` | 已认证 | `{}` | `{"pong":true,...}` 后服务端关闭连接 |
| `system.info` | `system.read` | `{}` | `{"name":"DreamAV Partner Loader","loader_version","protocol_version","protocol_supported","peer":{...},"backend":{...}}` |
| `system.capabilities` | `system.read` | `{}` | `methods`、`rule_schema`、`rule_enforcements`、`rule_limits`、`event_categories`、`permissions`、`kernel_sync`、`backend` |
| `driver.status` | `system.read` | `{}` | `{"backend":{...},"last_poll":{...}}` |
| `rules.list` | `rules.read` | `{"enabled"?: bool}` | `{"peer_id","count","rules":[...],"quota":{"used","max"}}` |
| `rules.get` | `rules.read` | `{"rule_id":"..."}` | `{"rule":{...}}` |
| `rules.validate` | `rules.simulate` | `{"rule":{...}}` | `{"valid":true,"rule":{...},"enforcement":"..."}` |
| `rules.simulate` | `rules.simulate` | `{"rule"\|"rule_id", "event":{...}}` | `{"matched":bool,"matches":[{"rule_id","enforcement","severity"}],"enforcement":...}` |
| `rules.evaluate` | `rules.simulate` | `{"event"\|"events":[...], "rule"?,"rule_id"?}` | `{"results":[{"event","matched","matches","enforcement"}]}`；不带 rule 时用本合作方全部启用规则 |
| `rules.create` | `rules.write`；active 还需 `response.request` | `{"rule":{...}}` | `{"rule":{...},"sync":{...}}` |
| `rules.update` | 同上 | `{"rule_id":"...","rule":{...}}` | `{"rule":{...},"sync":{...}}`；`rule.id` 必须等于 `rule_id` |
| `rules.delete` | `rules.write` | `{"rule_id":"..."}` | `{"deleted":true,"rule_id","remaining","sync":{...}}` |
| `rules.set_enabled` | `rules.write`；启用 active 规则还需 `response.request` | `{"rule_id":"...","enabled":bool}` | `{"rule":{...},"sync":{...}}` |
| `events.poll` | `events.read` | `{"since_seq"?: int≥0, "max_events"?: 1..512}` | `{"peer_id","events":[{"seq","event"}],"next_seq","latest_seq","acked_seq","backend_poll":{"ok","processed","error"}}` |
| `alerts.list` | `events.read` | 同 `events.poll` | 同结构但**不排空驱动事件**（只读本合作方已入队事件） |
| `events.ack` | `events.read` | `{"event_seq": int≥0}` | `{"acked_seq": n}`（仅推进游标） |
| `events.publish` | `events.publish` | `{"event": dreamav.event.v1}` | `{"accepted":true,"duplicate":bool,"event_id","peer_id"}`（2048 条 ID 去重） |
| `response.request` | `response.request` | `{"action":"terminate_process","process_id":int,"create_time"?:int≥0,"reason"?:str≤512}` | `{"action","process_id","status":"completed"\|"failed","result":{...},"reason"}` |

### 5.1 `sync` 报告格式

```json
{
  "applied": [
    {"peer_id": "partner.acme.av", "rule_id": "partner.acme.block_dropper",
     "type": "process", "path": "C:\\Users\\Public\\drop.exe"}
  ],
  "already_applied": [],
  "skipped": [
    {"peer_id": "partner.acme.av", "rule_id": "partner.acme.run_key",
     "reason": "no deterministic kernel primitive; rule runs in user mode"}
  ],
  "errors": [],
  "note": "kernel block lists are additive; deleting a rule does not remove earlier driver entries (...)"
}
```

- `already_applied` 是加载器进程内去重（避免每次写规则重复 IOCTL）；不表示全局驱动状态可回滚。
- 后端不可用时 `applied` 为空、`errors` 含后端错误；规则本身仍已保存并通过校验，后续后端恢复后重新启用/更新规则可再次同步。

### 5.2 事件拉取流程

```json
// 请求
{"v":"1.1","id":"req-1","type":"request","method":"events.poll",
 "params":{"since_seq":0,"max_events":128},"ts":"2026-12-19T00:00:00Z"}

// 成功响应 result（节选）
{
  "peer_id": "partner.acme.av",
  "events": [
    {"seq": 1, "event": {
      "schema": "dreamav.event.v1",
      "event_id": "loader:...",
      "source": "dreamav-partner-loader/partner.acme.av",
      "category": "process", "action": "terminated",
      "severity": "high", "verdict": "suspicious",
      "subject": {"pid": 1234, "image": "C:\\Users\\Public\\drop.exe"},
      "object": {"matched_rules": ["partner.acme.block_dropper"],
                 "enforcement": "block", "action_result": {"ok": true, "terminated": true}},
      "labels": ["partner:partner.acme.av", "rule:partner.acme.block_dropper",
                 "enforcement:block", "dreamav-partner-loader"]
    }}
  ],
  "next_seq": 1,
  "latest_seq": 1,
  "acked_seq": 0,
  "backend_poll": {"ok": true, "processed": 1, "error": ""}
}
```

- `events.poll` 先调用后端 `drain_events(max_events)` 拉取驱动事件并逐条用**所有已启用合作方的规则**评估（只把命中事件放进各自队列），再返回 `seq > since_seq` 的记录。
- 建议客户端保存 `next_seq`，下次传 `since_seq=next_seq`；每批处理后可发 `events.ack(event_seq=next_seq)`。
- 后端不可用：`backend_poll.ok=false`、`error` 给出原因；本次已入队事件仍会返回。不要假设驱动事件一定到达。
- 队列上限 512 条/合作方；被覆盖的最旧事件不会通过后续 `events.poll` 返回（审计 JSONL 仍保留命中记录）。

### 5.3 `response.request`

仅支持 `terminate_process`；拒绝 PID 4、PID 0 及加载器自身 PID。`create_time` 为 0 表示不绑定创建时间（存在 PID 复用风险，建议合作方尽量提供 `subject.create_time` 或由规则引擎带入）。返回 `status:"completed"` 仅表示驱动调用返回成功终止，不代表目标已确认退出。

---

## 6. 持久化与审计

- 规则文件：`<rules-dir>/<peer_id>.json`，格式：

  ```json
  {"schema":"dreamav.partner.rules.v1","peer_id":"partner.acme.av","updated":1766083200,"rules":[ ... ]}
  ```

  原子写入；`peer_id` 与文件不匹配、schema 不符或规则被篡改都会拒绝加载。
- 每个合作方最多 `max_rules`（默认 256，可配 1..4096）条；超限返回 `ERR_PAYLOAD_TOO_LARGE (4130)`；重复 ID 返回 `ERR_CONFLICT (4090)`。
- 审计文件默认 `%ProgramData%\DreamAV\peers\logs\loader-audit.jsonl`（或 `--audit-log`），记录：`ts, peer_id, method, outcome, rule_ids/action/enforcement` 等；不记录密钥、proof、MAC。规则写入、删除、启停、`event.matched`、错误均写入审计。
- 加载器不暴露删除/清空审计的协议方法。

---

## 7. 安全边界与已知限制

1. **管理员边界**：加载器必须以管理员/SYSTEM 运行；合作方连接进程也需通过默认管道 ACL（SYSTEM/Administrators）。非管理员进程即使持有密钥也无法连接。
2. **合作方隔离**：规则文件按 `peer_id` 隔离；`rules.get/update/delete/set_enabled` 只能操作自己的规则。一个合作方的规则命中不会写入另一个合作方的事件队列。
3. **权限不可绕过**：`rules.write` 与 `response.request` 均在每次请求时校验；配置撤销后立即生效（已启用规则降级为告警）。
4. **规则安全**：只接受 `dreamav.rule.v1` 声明式谓词；节点数 ≤256、深度 ≤16、规则 ≤64 KiB、正则长度 ≤512 且禁止回溯引用/环视/命名分组；`rules.validate`/`simulate` 无副作用。
5. **驱动边界**：加载器只调用 `R0Client` 的 `add_process`、`add_key`、`terminate_process`、事件/状态读取与显式 `--self-protect`；不关闭自保护、不修改全局模式、不删除 DreamAV 内置规则。内核块名单是附加的，删除合作方规则不会移除已写入驱动的条目。
6. **自保护**：`--self-protect` 仅作用于加载器进程自身（驱动单锚点）；若启动时已有其他锚点会失败并在日志中体现，不影响加载器继续运行。
7. **未覆盖/如实说明**：当前内核同步只支持简单单叶进程/注册表原语；其他规则在用户态评估，无法对 `file_*`/网络/句柄事件执行主动阻断（仅会产生告警/评估结果）；`quarantine_file`、`block_sha256` 等 `response.request` 动作尚未在加载器中实现，会返回 `ERR_INVALID_PARAMS`。

---

## 8. 合作方 AI 接入提示词模板

```text
你在为 DreamAV 合作加载器编写合作方接入代码。
硬性要求：
1. 不要直接打开 \\.\DreamAVKernel，也不要调用驱动 IOCTL；只连接 DreamAV Partner Loader 管道（默认 \\.\pipe\DreamAV.Internal.v1）。
2. 使用 docs/DREAMAV_INTERNAL_PROTOCOL.md 的 v1.1 帧格式/握手/Session（推荐直接复用 dreamav/ipc/protocol.py）；校验 session.ready.server_proof，任何 MAC/序列/解析错误断开重连。
3. 规则格式必须是 dreamav.rule.v1，只使用文档列出的字段和操作符；主动拦截规则必须显式设置 enforcement=block/terminate，且确认 peers.json 已授予 rules.write 和 response.request。
4. 规则方法：rules.validate -> rules.simulate（至少 3 条良性事件 + 1 条命中事件）-> rules.create/update/delete/set_enabled；只操作自己的规则。
5. 事件读取使用 events.poll（保存 next_seq，传 since_seq），处理 backend_poll.ok=false 的情况；events.ack 只推进游标。
6. 不要实现关闭自保护、清空驱动块名单、修改其他合作方/内置规则、远程网络监听或下发代码。
7. 所有日志不得打印密钥、proof、MAC；退出时 session.bye。
输出：单一 Python 文件客户端（可依赖标准库 + 项目内 dreamav.partner.client/dreamav.ipc.protocol）+ 自测说明。
```

### 8.1 接入检查表

- [ ] 加载器以管理员运行，`peers.json` 中已登记 `peer_id`、密钥、`enabled=true` 与所需权限。
- [ ] 合作方使用 `PartnerClient`（或严格按内部协议实现的客户端）连接管道；v1.1 校验 `server_proof`。
- [ ] 所有规则先 `rules.validate`，再对良性/命中事件 `rules.simulate`，再 `rules.create`。
- [ ] 主动规则同时具备 `rules.write` + `response.request`；理解内核块名单是加法、不会随删除回滚。
- [ ] 已处理 `events.poll` 的 `backend_poll.ok=false`、`ERR_BACKEND_UNAVAILABLE`、`ERR_FORBIDDEN`、`ERR_RULE_INVALID`、`ERR_NOT_FOUND`、`ERR_CONFLICT`。
- [ ] 日志无密钥/proof/MAC；退出发送 `session.bye` 并关闭连接。

---

## 9. 参考文件与测试

| 文件 | 内容 |
| --- | --- |
| `dreamav/partner/config.py` | `peers.json` 加载、权限校验、认证锁定 |
| `dreamav/partner/engine.py` | `dreamav.rule.v1` 扩展校验、条件求值、内核原语提取 |
| `dreamav/partner/rules.py` | 每合作方独立规则持久化存储 |
| `dreamav/partner/backend.py` | `R0Backend`（真实驱动）与 `MockBackend` |
| `dreamav/partner/service.py` | 加载器请求处理、事件队列、拦截、审计 |
| `dreamav/partner/server.py` | 握手与会话服务循环 |
| `dreamav/partner/client.py` | 合作方参考客户端 `PartnerClient` |
| `dreamav/partner/pipe_server.py` | Windows 命名管道 ACL/监听 |
| `dreamav/partner/loader.py` | `python -m dreamav.partner.loader` CLI |
| `tests/test_partner_loader.py` | 规则/服务/握手/隔离/真实管道测试 |

验证命令：

```powershell
.venv\Scripts\python.exe -m pytest tests\test_ipc_protocol.py tests\test_partner_loader.py tests\test_r0_client.py -q
```