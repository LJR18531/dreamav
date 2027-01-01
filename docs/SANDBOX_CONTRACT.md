# 沙箱接入契约（DreamAV ↔ 沙箱/SandboxCatch）

> 给沙箱开发同学：DreamAV 是**静态**扫描引擎，不执行样本。我们要把沙箱当**动态证据源**接进来。
> 下面是最小可用协议（v1），按这个实现就能直接对接；有问题先改协议再写代码，避免两边返工。

---

## 1. 边界与安全（硬性）

1. **样本绝不在 DreamAV 侧执行**：DreamAV 只把本地绝对路径 + sha256 交给沙箱。
2. 沙箱必须在**隔离 VM/快照**里跑；每次任务前恢复快照，任务后回滚；默认断网或 **sinkhole**。
3. 只监听 `127.0.0.1`（或命名管道），不对外网开放；支持 Bearer token。
4. 沙箱不得修改原样本文件；执行前校验 `sha256(path) == 请求里的 sha256`，不匹配直接 400。
5. 释放文件/内存 dump 必须写到沙箱可读、DreamAV 可读的临时目录，且**保留 ≥1 小时**，
   方便 DreamAV 递归静态复扫（我们只读，不会执行）。
6. 沙箱自身崩溃/超时/被杀，一律返回 `status="incomplete"`，**绝不能返回 clean**。

---

## 2. 部署形态

- 首选：本机 HTTP JSON 服务（默认 `http://127.0.0.1:8765`）。
- 备选：命名管道 / `sandboxctl submit --json` 子进程（只要能拿到同样的 JSON）。
- 无第三方云依赖；版本信息必须可从 `/v1/health` 读到。

---

## 3. API v1

### 3.1 健康检查

```http
GET /v1/health
→ 200 {"ok": true, "name": "SandboxCatch", "version": "1.12.22",
        "image": "win10_22h2_x64", "ruleset": "2026-11-20",
        "max_concurrent": 2, "queue_depth": 0}
```

### 3.2 提交

```http
POST /v1/submit
{"path": "C:\\samples\\abc.exe", "sha256": "<64hex>", "timeout_s": 90,
 "network": "sinkhole", "profile": "win10_x64"}

→ 202 {"job_id": "3f2c...", "queue_position": 0, "eta_s": 12}
```

- 幂等：同一 `sha256` 在结果保留期内重复提交，返回**同一个 job_id**（或缓存结果）。
- 错误码：`400` 路径/哈希不合法、`404` 文件不存在、`413` 超过大小上限、`429` 队列满。
- 并发：至少 2 个并行任务；队列深度要能在 health 里看到。

### 3.3 取结果（轮询）

```http
GET /v1/result/{job_id}
→ 200 {"status": "running"}                     # 继续轮询
→ 200 {"status": "completed", ...完整字段...}    # 见 §4
→ 200 {"status": "incomplete", "error": "timeout after 90s"}
```

- 建议轮询间隔 1s；`timeout_s` 到点必须返回 `incomplete`，不要一直 running。
- 结果保留 ≥1h；服务重启后未完成的任务要能查到 `incomplete`，不能 404 当没发生。

### 3.4 取消（可选）

```http
DELETE /v1/job/{job_id} → 204
```

---

## 4. 结果字段（`completed` 时必需）

```json
{
  "status": "completed",
  "score": 0.87,
  "verdict": "malicious",
  "behaviors": [
    {"category": "injection", "api": "WriteProcessMemory", "pid": 2312,
     "detail": "写入 explorer.exe 并 CreateRemoteThread", "severity": "high", "ts_ms": 1320}
  ],
  "dropped_files": [
    {"sha256": "<64hex>", "path": "C:\\Users\\...\\Temp\\x.dll", "size": 82312,
     "content_path": "C:\\sandbox_share\\job_3f2c\\x.dll"}
  ],
  "network": [
    {"type": "dns", "value": "evil.example.com"},
    {"type": "https", "value": "evil.example.com", "method": "POST", "path": "/gate.php", "status": 200}
  ],
  "registry": [{"key": "HKCU\\...\\Run\\x", "value": "C:\\...\\x.exe", "operation": "set"}],
  "mutexes": ["Global\\abc"],
  "processes": [{"pid": 2312, "ppid": 1200, "name": "x.exe", "path": "...", "cmdline": "...", "sha256": "<64hex>"}],
  "mitre": ["T1055", "T1547.001"],
  "sandbox": {"name": "SandboxCatch", "version": "1.12.22", "image": "win10_22h2_x64",
              "ruleset": "2026-11-20", "network_mode": "sinkhole",
              "started_at": "2026-11-20T10:00:00Z", "ended_at": "2026-11-20T10:00:47Z"},
  "elapsed_ms": 47000,
  "error": ""
}
```

### 4.1 行为类别（固定枚举，和 DreamAV Receptor 对齐）

`injection` 进程注入 / `persistence` 持久化 / `download_network` 下载联网 /
`crypto_ransom` 加密勒索 / `anti_analysis` 反分析反调试 / `privilege_lateral` 提权横向 /
`dropper` 释放载荷 / `packing_evasion` 动态加载解包 / `execution` 进程执行。
每个行为尽量带 `api`、`detail` 可读说明；DreamAV 会把这些写进扫描理由。

### 4.2 分数与结论

- `score ∈ [0,1]`：沙箱自己的恶意置信度，**要写清怎么算的**（规则加权/模型/行为组合）。
- `verdict ∈ malicious|suspicious|clean|unknown`。
- DreamAV 的采信规则（我方实现，供你了解）：
  - 沙箱`completed`且 score ≥ 恶意阈值 → 默认只抬到「**可疑**」，除非配置 `sandbox.allow_malicious=true`；
  - 沙箱**单独不能把样本判干净**（只升不降），也不能覆盖 YARA 硬阻断；
  - `incomplete/error` → 只记证据，不当干净。
- 所以你的 `score` 不需要和 DreamAV 的阈值完全对齐，但**排序要对**（越恶意越高）。

### 4.3 释放文件特别要求

`dropped_files[].content_path` 必须是**真实落盘文件**（不是内存 blob），路径对 DreamAV 可读；
没有 content_path 时至少给 sha256+size，我们会标记「无法复扫」。这是动态分析最有价值的部分。

---

## 5. 性能/容量（验收线）

| 项 | 目标 |
|---|---|
| 单样本 p95 | ≤ 90s（可配 `timeout_s`，到点必须 incomplete） |
| 并发 | ≥ 2 |
| 队列可见 | health 里 `queue_depth` |
| 样本大小 | 默认 ≤ 200MB，超过返回 413 或明确 `incomplete` |
| 结果保留 | ≥ 1h |
| 幂等 | 同 sha256 重复提交不重复跑 |
| 启动 | 服务冷启动 ≤ 10s，DreamAV 不阻塞等待 |

---

## 6. DreamAV 侧已就绪的部分

- `dreamav/scan/sandbox.py`：HTTP JSON 客户端（submit + 轮询 + fail-closed），
  配置项 `sandbox.{enabled,endpoint,submit_path,result_path,timeout_s,poll_interval_s,network,profile,api_token}`。
- 引擎开关：`--engines sandbox` / GUI 复选框 / `config.engines.enabled`；默认关。
- 结果字段写进 `ScanResult.sandbox`，并进缓存命名空间（沙箱版本变了旧缓存自动失效）。
- 采信策略：`sandbox.run_on=clean`（默认只对静态判 clean 的样本跑）、
  `sandbox.lift_suspicious=true`、`sandbox.allow_malicious=false`。

**DreamAV 调用伪代码：**

```
POST /v1/submit  {"path": <absolute>, "sha256": <hash>, "timeout_s": 90,
                  "network": "sinkhole", "profile": "win10_x64"}
→ job_id
轮询 GET /v1/result/{job_id}，直到 completed/incomplete 或 timeout_s
→ 写 ScanResult.sandbox，必要时把 clean 抬到 suspicious
```

---

## 7. 必须一起过的验收用例

1. **10 个已知恶意**（可先用 DreamAV 语料里的样本）：`completed`、`behaviors` 非空、
   `dropped_files` 的 hash 能被 DreamAV 复扫到恶意。
2. **10 个干净安装器**（Chrome/WPS/微信安装包等）：`completed`、score < 0.35、不崩溃。
3. **超时样本**：在 `timeout_s + 5s` 内返回 `incomplete`，不能一直 running。
4. **服务不可达**：DreamAV 静态扫描仍正常返回，`sandbox.status=incomplete`。
5. **幂等**：同一 sha256 连提两次，第二次不重复执行 / 返回同 job。
6. **确定性**：同一样本跑两次，行为类别集合重合 ≥ 80%（允许时间戳差异）。
7. **大文件**：200MB 样本按约定返回 413 或 `incomplete`，不能 OOM。
8. **路径/哈希校验**：sha256 对不上时返回 400，且不执行。

---

## 8. 需要你确认的问题

1. 断网模式下 `network` 字段是否还能拿到 DNS/HTTP 记录（sinkhole 模式）？
2. 是否提供 pcap / 内存 dump / 截图？路径字段怎么给？
3. 释放文件目录的保留时长和清理策略？
4. 最大样本大小、VM 镜像（Win10/Win11/x64）、是否支持 x86 样本？
5. 反 VM 样本怎么处理（继续跑并记 `anti_analysis`，还是直接 incomplete）？
6. 鉴权方式（Bearer token / 本地命名管道 ACL）和端口冲突回退方案？
7. 你的 `score` 怎么算（规则权重/行为组合/模型）——DreamAV 需要在结果里原样保留，便于解释。
