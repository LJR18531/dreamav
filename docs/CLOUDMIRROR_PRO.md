# 云镜 Pro：DreamAV → VM 内 SandboxCatch 沙箱分析

> 目标：DreamAV 发现的样本可以一键送进 VM 里的 SandboxCatch 做静态/动态分析，
> 报告回到 DreamAV 展示；**样本不在本机执行**。

## 1. 架构

```text
DreamAV (本机)
  └─ dreamav cloudmirror scan <file>
       ├─ 原生 SCL/1（默认）：hello/challenge/auth/ready（HMAC-SHA256）
       │    └─ AES-256-GCM 帧：sample.put → job.start → job.status
       │         → job.report.* → job.artifact.*（报告 + 衍生物字节）
       └─ 回退：sandboxcatch_agent.exe scan --host <VM> ...
             └─ VM 内 sandboxcatch_agent.exe serve
                  └─ sandbox.exe --static / --dynamic（VM 内部执行）
```

DreamAV 默认自己实现 SCL/1 的客户端一半：不改 SandboxCatch 的协议，也不在
本机执行样本；原生握手/命令失败时自动回退到 agent CLI（`transport=auto`）。
发现走原生 SCL-D/2（兼容 SCL-D/1）：UDP 47101 probe + 带 HMAC 的公告，
校验令牌后才把 agent 列为 `verified`。

## 2. 配置

在项目 `config.json` 里加：

```json
"cloudmirror": {
  "enabled": false,
  "agent_exe": "E:/sandboxcatch/dist/vm-agent/sandboxcatch_agent.exe",
  "host": "192.168.56.101",
  "port": 47100,
  "token_file": "E:/sandboxcatch/dist/vm-agent/data/token.txt",
  "out_dir": "data/cloudmirror",
  "mode": "static",
  "duration_s": 60,
  "allow_dynamic": false,
  "allow_malicious": false,
  "timeout_s": 300,
  "discovery": false,
  "derivative_scan": true,
  "derivative_max_files": 10,
  "derivative_max_bytes": 134217728,
  "derivative_engines": ["tree", "hashes", "yara", "modern", "scripts"],
  "native_scl": true,
  "transport": "auto",
  "discovery_port": 47101,
  "download_derivatives": true,
  "artifact_max_files": 20,
  "artifact_max_bytes": 134217728
}
```

- `native_scl`：默认原生 SCL/1；设 false 可强制走旧 CLI 路径。
- `transport`：`auto`（原生失败回退 CLI）/ `scl`（只用原生）/ `cli`（只用 CLI）。
- `discovery_port`：SCL-D 发现端口，默认 47101。
- `download_derivatives`：通过 SCL `job.artifact.*` 把 VM 内衍生物字节拉回本机复核。
- `artifact_max_files` / `artifact_max_bytes`：单次最多拉回多少个衍生物、总字节上限。
- `derivative_scan`：是否把报告里的衍生物（落地文件）交给 DreamAV 引擎复核；
  只读分析，不执行文件。
- `derivative_max_files` / `derivative_max_bytes`：单次沙箱结果最多复核多少个、
  单文件最大多少字节；超出只保留元数据与哈希情报。
- `derivative_engines`：复核用的 DreamAV 引擎组合；默认不含拆包/视觉/行为模拟，
  需要更深的复核时再显式加 `cnn`、`packers`、`enzyme`。
- `agent_exe` 留空时依次尝试 `SANDBOXCATCH_AGENT` 环境变量和 PATH。
- `token_file` 留空时尝试 agent 同目录 `data/token.txt`；也可以用
  `SANDBOXCATCH_TOKEN_FILE`。令牌只从文件读取，不写日志、不打印。
- `enabled` 只影响将来的自动引擎接入；手动 CLI 和 GUI 按钮不受它限制。
- `allow_dynamic` 是 DreamAV 侧的第一道开关；agent 端还必须用
  `--allow-dynamic` 启动，两道都开才会真正执行样本。
- `allow_malicious=false` 时，沙箱结论最高只到 `suspicious`。

## 3. VM 侧启动

静态（默认，安全）：

```powershell
sandboxcatch_agent.exe serve --data .\data --bind 0.0.0.0 --port 47100 --no-discovery
```

动态（先做一次性 VM 快照，并明确知道会执行样本）：

```powershell
sandboxcatch_agent.exe serve --data .\data --bind 0.0.0.0 --port 47100 --no-discovery --allow-dynamic
```

把 `data\token.txt` 放到 DreamAV 能读到的位置（不要放进共享目录长期暴露）。

> 衍生物字节下载依赖 agent 侧 `job.artifact.*` 清单包含报告里的
> `fileSnapshots` / `ioc.files`。SandboxCatch 1.31/1.32 的
> `link_storage.cpp` 已补上这两个键；旧 agent 仍可分析，但只能看到 VM 路径的
> 元数据/哈希情报，无法把衍生物字节拉回本机。

## 4. 使用

一键连接（推荐，先发现再保存地址）：

```powershell
python -m dreamav cloudmirror discover          # 原生 SCL-D/2 发现（UDP 47101）
python -m dreamav cloudmirror connect           # 发现 + 令牌校验 + 写回 config.json
python -m dreamav cloudmirror connect --name VM1
python -m dreamav cloudmirror connect --host 192.168.56.101 --port 47100
python -m dreamav cloudmirror connect --no-save # 只验证，不写配置
```

GUI：SandboxCatch 面板 →「云镜 Pro（VM 沙箱）」→「一键连接」/「仅发现」；
扫描结果详情面板的「云镜 Pro 分析」直接分析当前文件。

分析/报告：

```powershell
python -m dreamav cloudmirror status
python -m dreamav cloudmirror scan C:\samples\a.exe --out data\cloudmirror
python -m dreamav cloudmirror scan C:\samples\a.exe --transport cli   # 强制旧路径
python -m dreamav cloudmirror report <job_id> --format html --out data\cloudmirror
```

`connect` 的行为：`discover` 只接受 `verified=true` 的候选；验证优先用原生
SCL/1 `info`（失败回退 CLI），成功后把 `host/port` 写回 `cloudmirror` 配置
（`--no-save` 不写）。如果显式 endpoint 不可达，会自动回退到原生发现/CLI `--auto`
并写 `discovery=true`。`discover` 失败通常是 VM 没运行、UDP 47101 被防火墙/
VM NAT 拦截，或 token 不匹配。

## 5. 结果映射（诚实口径）

- `total_risk`：SandboxCatch 的 0–100 风险分（越高越危险，未校准的启发式）。
- `risk_score`：初始为 `total_risk / 100`，供 DreamAV 展示/排序，不当作概率；
  衍生物证据（哈希黑名单/本地复核）可能把它抬高，抬高值另记在
  `derivative_risk_score`，`total_risk` 仍保留沙箱原始分。
- `verdict`：
  - `CRITICAL` 或 ≥80：动态且 `sampleExecuted=true` 且 `allow_malicious=true` → `malicious`；
    否则 `suspicious`；
  - `HIGH` 或 ≥50 → `suspicious`；
  - `MEDIUM` 或 ≥25 → `unknown`；
  - 低风险且报告完整 → `clean`（只代表本次静态/动态没看到证据，不能反推安全）。
- `capture.complete/outcome/sampleExecuted/retainedEventCount/droppedEvents` 原样暴露；
  不完整 → `status=incomplete`、`verdict=unknown`，绝不返回 clean。
- `transport` 记录实际通道（`scl` / `cli`）；`note` 记录 SCL 回退、衍生物拉回等说明；
  `cloud_risk_score` 是沙箱原始分基线，`risk_score` 可能被衍生物证据抬高。
- `behaviors` 来自 risk factors、events、YARA/Sigma 标签；`iocs` 是**保留的原始值**，
  其中 domains/urls 可能是字符串噪声，不代表已确认的 IOC。

## 6. 衍生物也纳入分析

SandboxCatch 报告里的落地文件（`fileSnapshots`，旧报告为 `fileDrops`/`artifacts`，
以及 `ioc.files` 里的路径）现在会一起进入 DreamAV 的结果：

- **结构化清单**：`artifacts[]` 保留名称、路径、类型、大小、MD5/SHA-256、哈希状态、
  是否可执行后缀、是否与进程路径相关、owner/evidenceClass 等原始字段；
  `processes[]` 从 `process` 事件整理出 PID/PPID/标题。
- **哈希情报**：每个完整 SHA-256 都与 DreamAV 本地哈希黑/白名单比对
  （`intel.status = blacklisted / whitelisted / unknown / unhashed`）。
- **原生协议**：`transport=scl` 时上传、`job.start`、轮询、报告/衍生物下载都在
  一条 AES-256-GCM 连接里完成；`transport=auto` 在原生握手/命令失败时回退 CLI。
- **本地复核**：报告路径在本机可读、大小与报告一致、整文件 SHA-256 与报告一致时，
  交给 DreamAV 引擎只读扫描；VM 内路径会先通过 SCL `job.artifact.*` 拉回本机
  （按 SHA-256 校验），再复核。UNC、大小/哈希不符的文件**不会**被扫描，只保留
  `local.reason`，不会伪造结论。
- **父样本结论**：`artifact_summary` 汇总数量/类型/可执行数/进程关联数/本地复核结果
  （含 `downloaded`）；`derivative_risk_score` 与 `risk_level` 单独记录。黑名单命中或
  本地复核为恶意时，默认只把父样本抬到 `suspicious`；只有
  `cloudmirror.allow_malicious=true` 才抬到 `malicious`。单个衍生物的
  `recommended_action` 独立给出 block/review。
- **不完整采集**：`capture.outcome != complete` 时不做本地复核，结论保持 `unknown`。

CLI 默认开启衍生物复核，可用 `--no-derivatives` 关闭：

```powershell
python -m dreamav cloudmirror scan C:\samples\a.exe --no-derivatives
```

GUI 的「云镜 Pro 分析」结果卡会显示衍生物清单、哈希情报、本地复核结论和进程事件。

## 7. 已做真机验证（2026-12-12）

- 原生 SCL/1：本机 agent 1.32.0 上完成 hello → challenge → auth → ready，
  `info` 返回 `agent=SandboxCatch VM Agent (LAPTOP-42RL5KL9)`、`protocol=1`、
  `chunkSize=524288`，`ping` 正常；令牌未出现在明文里。
- 原生扫描（notepad 副本，静态）：`transport=scl`、`status=completed`、
  `job=3c6166579cd0`、`elapsed≈1.36s`，JSON 报告由 `job.report.*` 拉回。
- 原生发现（默认 UDP 47101，agent 同机运行）：SCL-D/2 返回 1 个
  `verified=true` 的 agent（host=`26.232.210.35`, port=47100,
  version=1.32.0）；`connect --no-save` 返回 `ok=true`、`saved=false`。
- 衍生物下载：给 agent job 的报告注入 `fileSnapshots` 后，
  `job.artifact.list` 出现 `derivative drop_benign.exe`；`job.artifact.*`
  拉回的字节 SHA-256 与清单一致；`CloudMirrorClient` 自动下载并本地复核，
  `artifact_summary` 为 `downloaded=1 / analyzed=1`，`local.downloaded=true`。
- 衍生物本地复核（同机路径）：报告路径直接指向本机 notepad 副本时，
  大小/整文件 SHA-256 校验通过后调用 DreamAV 引擎，约 4.19s 返回 `clean`；
  哈希情报为 `whitelisted`，`processes[]` 解析出 1 条 PID/PPID 记录。
- 离线测试：`tests/test_cloudmirror.py` 22 个用例 + `tests/test_cloudmirror_scl.py`
  7 个用例（SCL 握手/上传/报告/衍生物下载、native info/scan/report、
  发现公告签名校验、旧 CLI 路径、大小/哈希不符、旧字段兼容）。

## 8. 限制

1. 目前是**手动/按钮触发**，尚未接入自动扫描管线（`enabled` 预留给后续引擎层）。
2. 依赖 token 文件路径；VM 网络需要能访问 TCP 47100；SCL-D 发现还需要 UDP 47101
   未被防火墙/VM NAT 拦截（否则用 `connect --host/--port` 手动指定）。
   原生发现会同时尝试多播、各网卡广播和 127.0.0.1，多播被禁时仍可能通过广播发现。
3. 静态扫描不执行样本，动态执行需要 VM 快照与 agent `--allow-dynamic` 双开。
4. SandboxCatch 的 `totalRisk` 是未校准证据分，不能当作恶意概率；报告缺失/采集不完整
   一律按 `incomplete` 处理。
5. 动态运行会真实执行样本，必须在一次性 VM/快照里做，不要在宿主或长期使用的 VM 里开。
6. 真 VM 的衍生物字节下载依赖 agent 侧 `job.artifact.*` 清单包含
   `fileSnapshots` / `ioc.files`：SandboxCatch 1.31/1.32 的 `link_storage.cpp`
   已补上；旧 agent 只能拿到元数据/哈希情报。CLI 回退路径仍需要
   `cloudmirror.agent_exe` 指向可用的 `sandboxcatch_agent.exe`。
7. 从 VM 拉回的衍生物是**原始不可信字节**，保存在 `out_dir/<job_id>_artifacts/`，
   只用于只读扫描；不要直接运行或双击。

自动送检、闭环响应（隔离/拉黑/日志）和任务中心见
[`CLOUDMIRROR_AUTOPILOT.md`](CLOUDMIRROR_AUTOPILOT.md)。
