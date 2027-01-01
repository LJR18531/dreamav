# 持久化统一巡检与独立 AI 推理 Worker

## 1. 持久化统一巡检（`dreamav/scan/persistence_audit.py`）

- 入口：`audit_persistence(live=False, tasks=None, wmi=None, services=None, path_env=None,
  task_root=None, limit=200, include_clean=False, sources=None)`。
- 来源：`tasks`（计划任务）、`wmi`（WMI 永久事件订阅）、`services`（服务）、
  `path_env`（PATH/环境变量劫持）。
- 每个来源统一输出 `{source, source_label, kind, name, severity, score, risky, reasons, detail}`，
  按 `score` 降序排列；汇总字段包括 `sources_run`、`sources`、`finding_count`、
  `by_severity`、`by_source`、`max_score`、`severity`、`truncated`、`errors`。
- 离线且无输入记录时标记为 `skipped`；开启 `live=True` 或显式传入记录才实际调用各审计器；
  单个来源异常写入 `errors`，不影响其他来源继续执行。
- CLI：`python -m dreamav.scan.persistence_audit [--sources tasks,wmi,services,path_env] [--all] [--limit 200] [--json]`。
- 测试：`tests/test_persistence_audit.py`（6 passed，含 CLI JSON 与未知来源校验）。

## 2. 独立 AI 推理 worker（`dreamav/models/inference_worker.py`）

- 启用方式：设置 `DREAMAV_AI_WORKER=1`；`acceleration.create_session()` 自动返回
  `WorkerSession` 代理，保留 `(session, providers)` 返回契约，现有 CNN/ECSA/OpenSet 调用方零改动。
- 协议：逐行 JSON，支持 `load` / `run` / `ping` / `shutdown`；numpy 数组按
  `dtype + shape + data` 无损序列化，`bytes` 使用 base64。
- 容错：请求超时/worker 退出自动终止旧进程并重试一次；仍失败时 `WorkerSession` 回退本机
  CPU 会话并写入 `acceleration._record_fallback`，不阻塞主进程/UI。
- worker 进程内部以 `allow_worker=False` 创建 ONNX Runtime 会话，避免递归拉起。
- 测试：`tests/test_inference_worker.py`（6 passed，含真实子进程协议、超时回收、CPU 回退与环境开关）。

## 3. AMSI 缓存/超时快速放行（既有能力复核）

- `dreamav/amsi.py` 已有 `CACHE_MAX_ENTRIES=1024`、`CACHE_TTL_S=300.0`、
  `SCAN_TIMEOUT_S=1.5`、`CLIENT_READ_TIMEOUT_S=4.0`，命中缓存直接返回且扫描超时快速放行。
- 本次回归 `tests/test_amsi_broker.py`、`test_amsi_encoding.py`、`test_amsi_api.py`：
  27 项通过；其中半包客户端测试单跑通过（并行运行时曾出现一次管道竞争，非本次改动引入）。
