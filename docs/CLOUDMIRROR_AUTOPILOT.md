# 云镜 Pro 自动送检、闭环响应与任务中心

> 目标：把「本地扫描/文件事件发现可疑 → 云镜复核 → 处置 → 记录」串成可配置的闭环，
> 所有动作都真实执行并留痕；默认只记录，不删除用户文件。

## 1. 功能

1. **自动送检**：本地扫描、计划/可移动盘扫描、R0 文件事件命中
   `suspicious`/`malicious` 且分数达阈值时，自动加入云镜队列。
2. **闭环响应**：
   - `auto_quarantine`：云镜结论命中配置的 verdict 时，把原文件写入隔离区
     （混淆存储），成功后再删除原文件；受保护路径拒绝隔离。
   - `auto_block_hash`：把云镜样本哈希写入 DreamAV 本地黑名单并热加载引擎。
   - `block_derivative_hashes`：把云镜报告里「哈希黑名单」或「本地复核 malicious」
     的衍生物哈希一并拉黑。
   - `auto_block_network`：**仅动态沙箱且样本实际执行**、结论达到阈值的任务，
     把报告里明确的公网 C2 IP 写入 Windows 防火墙出站 Block 规则；静态报告、
     域名和未执行的样本不自动封禁。默认关闭。
   - `notify`：写一条火绒格式安全日志（`logging.security_log`），GUI 同时弹提示。
3. **任务中心**：JSONL 持久化任务（`data/cloudmirror/jobs.jsonl`），API 支持
   列表、详情、取消、重试、清空；GUI 沙箱面板可查看/操作，支持「送检当前威胁」
   和「选择文件…」批量送检。
4. **健康监控**（额外防护）：后台每 `keepalive_interval_s` 检查 agent；可配置
   `auto_reconnect` 在掉线时执行一次原生发现/连接。状态显示在任务中心。

## 2. 配置

```json
"cloudmirror": {
  "auto_submit": false,
  "auto_submit_verdicts": ["suspicious"],
  "auto_submit_min_score": 0.35,
  "auto_submit_sources": ["scan", "manual", "schedule", "removable", "r0"],
  "auto_submit_max_per_minute": 6,
  "auto_submit_cooldown_s": 600,
  "auto_submit_max_queue": 32,

  "auto_quarantine": false,
  "auto_quarantine_verdicts": ["malicious"],
  "auto_block_hash": false,
  "auto_block_verdicts": ["malicious"],
  "auto_block_network": false,
  "auto_block_network_verdicts": ["malicious"],
  "block_derivative_hashes": true,
  "notify": true,

  "keepalive": true,
  "keepalive_interval_s": 120,
  "auto_reconnect": false,
  "max_quarantine_bytes": 268435456
}
```

- `auto_submit`、`auto_quarantine`、`auto_block_hash`、`auto_block_network`
  默认 **false**；需要用户在 GUI「云镜任务中心」或配置里显式打开。
- `auto_submit_min_score` 比较的是 DreamAV 本地引擎分数，不是云镜 `totalRisk`。
- `auto_submit_cooldown_s` 内同一 SHA256 只送一次；`auto_submit_max_queue` 限制
  队列长度；超出直接拒绝并计入 `rejected`。
- 自动送检只送**原始样本**；云镜衍生物不会递归送检，避免无限循环。
- `allow_malicious=false`（默认）时云镜最高只到 `suspicious`，所以
  `auto_quarantine_verdicts=["malicious"]` 默认不会触发；这是有意保守。

## 3. 响应安全边界

| 动作 | 触发条件 | 安全限制 |
| --- | --- | --- |
| 隔离原文件 | 云镜 verdict 在 `auto_quarantine_verdicts` | 只处理普通文件；拒绝项目根目录、隔离区、`%SystemRoot%`；大小上限；先复制进隔离区，删除失败会记录 `removed=false` |
| 拉黑样本哈希 | verdict 在 `auto_block_verdicts` | 白名单哈希跳过；写 `data/models/hash_blacklist.txt`；热加载 GUI 引擎 |
| 拉黑衍生物哈希 | 报告衍生物 `blacklisted` 或本地复核 `malicious` | 最多 20 个/任务；白名单跳过 |
| 封禁 C2 IP | 动态沙箱、样本实际执行、verdict 在 `auto_block_network_verdicts` | 只封公网 IP，跳过私网/回环/保留地址/公共 DNS；写 Windows 防火墙出站 Block 规则；记录可撤销 |
| 写安全日志 | `notify=true` | 写 `logging.security_log`；不记录令牌 |
| 取消云镜任务 | GUI/API | 尽力发送 `job.cancel`；若任务已排队则本地标记 cancelled |

隔离默认使用后量子混合加密（X25519 + ML-KEM-768 → HKDF-SHA256 →
AES-256-GCM，私钥 DPAPI 保护）；PQ/DPAPI 不可用时显式降级为旧 XOR 混淆，
并在元数据记录，不冒充已加密。详见 [`PQC_AND_RULES.md`](PQC_AND_RULES.md)。

## 4. API

```text
cloudmirror_autopilot_status()                 队列/计数/健康/设置
cloudmirror_set_autopilot({...})               只允许切换布尔开关
cloudmirror_network_blocks()                   已记录的 C2 IP 封禁
cloudmirror_block_network([...], reason)       手动封禁公网 IP
cloudmirror_unblock_network(address)           解封单个 IP
cloudmirror_clear_network_blocks()             解封全部记录
cloudmirror_jobs(limit=50)                     任务列表（最新在前）
cloudmirror_job(job_id)                        单任务详情
cloudmirror_job_cancel(job_id)                 取消（云镜 job id 或本地 id）
cloudmirror_job_retry(job_id)                  重新入队
cloudmirror_jobs_clear()                       清空历史
cloudmirror_batch(paths)                       批量送检
cloudmirror_batch_current()                    送检当前扫描结果里的威胁
poll_cloudmirror_events()                      任务中心事件（送检/完成/处置）
```

任务记录字段包括：`source`（manual/scan/r0/schedule/batch/retry）、
`scan_verdict`/`scan_score`、`status`、`verdict`/`risk_level`/`total_risk`、
`transport`、`job_id`、`elapsed_ms`、`report_json`/`report_html`、
`artifact_summary`、`actions`、`error`/`note`。

## 5. 文件事件接入

- **R0**：`WebApi.r0_file_start` 给 `FileScanBroker` 传入 `on_result` 回调；
  broker 扫描结果 `suspicious`/`malicious` 且未信任时进入自动送检队列。
- **扫描**：`_run_scan.record()` 在发出威胁结果后调用自动送检；来源保留
  `manual/schedule/removable`，由 `auto_submit_sources` 过滤。
- 自动送检失败不会影响扫描/文件事件本身；错误只写任务记录和云镜事件。

## 6. 限制

1. 自动送检和自动处置都需要显式开启；默认关闭。
2. 任务队列是进程内单工作线程，GUI 退出后不再继续；历史保留。
3. 取消是尽力而为：已进入 VM 执行的任务可能已经完成，最终记录以 agent 状态为准。
4. 拉黑哈希写的是 DreamAV 本地名单，不会修改 SandboxCatch 的规则库。
5. 自动隔离只对云镜返回的原始路径生效；若原文件已被其他安全软件/用户删除，
   任务仍会记录结论，但隔离动作会失败。
6. 衍生物哈希默认拉黑（`block_derivative_hashes=true`），但只针对报告明确
   `blacklisted` 或本地复核 `malicious` 的条目，不会把普通落地文件一律拉黑。
7. 拉黑哈希会热加载 GUI 当前引擎；R0 broker 已缓存的引擎不会自动重载，重启 broker
   后生效（文件监控的实时判定仍可能按旧的名单运行到重启为止）。
8. C2 IP 封禁需要管理员权限；只封 IP，不解析域名。自动封禁只对动态且实际执行的
   恶意任务生效，默认关闭。详见 [`NETWORK_CONTAINMENT.md`](NETWORK_CONTAINMENT.md)。
9. 防火墙规则在应用退出后仍保留，解封要通过 GUI/CLI/API 或手动删除
   `DreamAV-WFP-NET-*` 规则。

## 7. 测试

- `tests/test_cloudmirror_autopilot.py`：任务历史 JSONL、自动送检队列/去重、
  关闭/低分拒绝、隔离 + 样本/衍生物拉黑、动态 C2 IP 封禁、安全日志、健康监控、
  设置持久化。
- `tests/test_cloudmirror_netblock.py`：公网 IP 解析/过滤、去重持久化、解封、
  部分失败与非法输入；全部用假防火墙，不改真实规则。
- `tests/test_cloudmirror_api.py`：任务中心 API、手动分析入历史、自动送检配置门控、
  R0 回调只送威胁、网络封禁 API。
- 真机：本地 suspicious 样本自动送检 → 云镜 `transport=scl` completed（约 1.49s）；
  手动分析写入 `data/cloudmirror/jobs.jsonl` 并返回 `task_id`。
- 全量：见 `CHANGELOG.md` 当前版本条目。
