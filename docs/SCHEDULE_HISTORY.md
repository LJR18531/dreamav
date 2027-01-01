# 计划扫描与扫描历史

> 2026-11-27 新增；对应代码：`dreamav/scan/schedule.py`、`dreamav/scan/history.py`、
> `dreamav/gui_web/api.py`、`dreamav/gui_web/webui/{index.html,app.js,style.css}`。

## 1. 它解决什么问题

火绒等安全软件常见「定时快速扫描 / 全盘扫描」和「历史记录」；DreamAV 之前只有
手动扫描，关掉界面就什么都不会发生，用户也看不到「上次扫了多少、有没有威胁」。
这次补上的是**应用内计划**和**摘要历史**，不冒充 Windows 计划任务或系统服务。

## 2. 计划扫描

- 支持 **每天 / 每周**，时间精确到分钟；每周可多选周一至周日。
- 三种模式：
  - `快速`：复用 GUI 的快速目标（启动项、临时目录、下载、桌面等），扫描配置为 `fast`；
  - `全盘深度`：枚举本地盘符，扫描配置为 `deep`（含拆包/壳识别）；
  - `指定目录`：用户在计划里填一个或多个路径（`targets`），扫描配置为 `deep`；
    路径不存在时启动会报“没有可扫描的目标”，不会偷偷退化成全盘。
- 计划保存在 `data/schedules.json`（原子写入，最多 32 条）。
- 下一次运行时间按**本机本地时间**计算，不依赖 cron。
- 触发时复用 `WebApi.start_scan`，因此和手动扫描共用引擎、事件流、隔离/日志逻辑。
- 到点时若已有扫描在跑，本次记为 `error` 并顺延到下一个时间点，不会并发启动两个扫描。
- 应用退出后计划停止；重新打开时，`normalize_stale()` 会把超过 1 小时的过期计划
  推到下一次，1 小时内错过的保留一次补跑机会。
- 启动后等待 15 秒再检查，避免开机瞬间和界面/引擎抢磁盘。

数据字段（节选）：

```json
{
  "id": "a1b2c3d4e5",
  "name": "每天下班前快扫",
  "kind": "daily",
  "time": "18:30",
  "weekdays": [0, 1, 2, 3, 4],
  "mode": "quick",
  "targets": [],
  "enabled": true,
  "next_run": "2026-11-28 18:30:00",
  "next_run_ts": 1795852200.0,
  "last_run": "",
  "last_result": "",
  "runs": 0
}
```

## 3. 扫描历史

- 每次扫描结束写一条摘要到 `data/history/scan_history.json`，最多保留 **200 条**。
- 只写摘要，不复制文件内容：开始/结束时间、耗时、模式、扫描文件数、恶意/可疑/错误/
  缓存数、前 8 个威胁（路径、判定、分数、前两条原因）、可选分类（启动项/服务等）。
- 详细到每个文件的记录仍在 `data/logs/gui_scan_*.jsonl`，两套数据互不替代。
- 写入是临时文件 + `os.replace` 原子替换；失败只写日志，不影响扫描结果。
- GUI「计划与历史」面板展示：下一次运行、启用计划数、历史扫描次数、历史威胁数，
  以及最近扫描的耗时条和威胁计数。

## 4. API

| 方法 | 参数 | 说明 |
|---|---|---|
| `scan_schedules` | — | 计划 + 最近 30 条历史 + 汇总 + 运行状态 |
| `schedule_add` | `{name,kind,time,mode,weekdays,targets}` | 新建；`mode=quick/full/custom` |
| `schedule_toggle` | `id, enabled` | 暂停/启用并重算下一次 |
| `schedule_remove` | `id` | 删除计划 |
| `schedule_run_now` | `id` | 立即按该计划参数发起扫描 |
| `scan_history` | `limit` | 最近历史（按结束时间倒序） |
| `scan_history_clear` | — | 清空摘要，不删扫描日志文件 |
| `removable_drives` | — | 当前可移动盘列表 + 监测状态 + auto_scan |
| `scan_running` | — | 后台扫描是否在跑（自动扫描接入 GUI） |
| `removable_eject` | `drive` | 请求 Windows 安全弹出（不强制卸载） |
| `removable_auto` | `enabled` | 开启/关闭插入后自动快速扫描 |

## 4.1 可移动盘接入提醒

- Windows 上每 5 秒枚举 `DRIVE_REMOVABLE` 盘符（`GetDriveTypeW`、卷标、剩余/总空间）；
- 新盘插入/移除通过 `removable` 事件推给 GUI；默认只提示，不自动读盘。
- 可选「插入后自动快速扫描」默认关闭；开启后新盘插入会以 fast 配置自动扫描，
  若已有扫描则排队，当前扫描结束后启动；自动扫描不自动弹出。
- 「计划与历史」面板列出盘符，可点「扫描」直接查杀，或点「安全弹出」走
  Windows Shell 的 Eject 流程（不强制卸载；有占用时由系统拒绝，DreamAV 不结束占用进程）；
- 启动时已有盘建立基线，不会把启动前插着的盘重复当作“刚插入”；
- 该功能只监控盘符，不监控盘内文件变化，也不防止 autorun；autorun 防护需额外策略。

## 5. 限制（必须知道）

1. 计划只在 DreamAV 主程序（含托盘）运行时有效；**不是 Windows 计划任务**，退出应用
   不会在后台偷偷扫描。
2. 「全盘深度」会遍历所有本地盘符并按 `deep` 配置扫描，耗时可能是几十分钟到数小时；
   建议先用手动快速扫描确认范围。
3. 应用启动后错过的计划只补跑 1 小时内最近的一次，不会补跑多天历史。
4. 历史是摘要，不是完整审计日志；需要逐文件证据请读 `gui_scan_*.jsonl`。
5. 时间使用本机时区；跨时区/手动改系统时间后下一次时间会按新时间重算。

## 6. 验证

- `tests/test_scan_schedule_history.py`：每日/每周下一次、到点触发、暂停/删除、
  历史倒序/汇总/清空。
- `tests/test_schedule_history_api.py`：WebApi 计划增删改查/历史读取/清空。
- 界面冒烟 `tools/ui_smoke.py` 检查「计划与历史」面板、统计卡和新建计划控件。

![计划与历史界面](gui_schedule.png)

