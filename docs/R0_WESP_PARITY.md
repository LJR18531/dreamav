# DreamAVKernel 与 WESP 能力对齐（2026-12-19）

自研驱动 `DreamAVKernel`（0.13.16）与 `dreamav/r0/defense.py` 共享 `dreamav/wesp/defense.py` 的主动防御规则目录，把驱动事件归一化为 `dreamav.event.v1` 语义后统一评估；原生内核机制补齐 WESP 关注面的对应能力，未覆盖部分在能力矩阵中明确标注而不是假装支持。

## 已有原生能力

| 能力面 | DreamAVKernel 机制 | 与 WESP 的差异 |
| --- | --- | --- |
| 进程创建/退出 | `PsSetCreateProcessNotifyRoutineEx`，可阻断/事件队列 | 无完整命令行；仅有映像路径和父 PID |
| 映像加载 | `PsSetLoadImageNotifyRoutine` + 映像审计环形队列 | 无签名者/发布者字段 |
| 线程创建 | `PsSetCreateThreadNotifyRoutine` + 线程审计 | 无 `REMOTE_CREATE` 标志，远程线程规则需 WESP 或用户态补充 |
| 句柄访问 | `ObRegisterCallbacks` 对受保护进程/自保护剥离写/终止权限 | 保护目标定向剥离，不是全量句柄遥测 |
| 注册表写入 | `CmRegisterCallbackEx`，Guard 将 `REG_TARGETS` 同步到 R0，另有驱动服务策略 | 仅覆盖配置键和驱动服务路径 |
| 驱动加载/服务策略 | 驱动服务 `ImagePath` 策略 + SHA-256 黑名单（0x81A..0x81F） | 启动早期加载由 WESP/ELAM 负责 |
| 文件操作 | `dreamav/r0/filter_client.py` / `file_broker.py` 用户态过滤 | 内核驱动本体不含 minifilter 文件回调 |
| 内存扫描 | 内核枚举私有可执行区域并识别 MZ/PE/shellcode/sled | WESP 预览版无对应内存扫描 API |
| 自保护 | 对象回调剥离 + sticky self-protected anchor + 驱动卸载指针锁 + 控制 IOCTL 锁 | 与 WESP 客户端隔离无关 |
| 管道/邮槽、KTM | 未实现 | 明确标记 `not_supported` |

## 规则评估接入

```python
from dreamav.r0.defense import evaluate_driver_event, normalize_image_event

matches = evaluate_driver_event({
    "type": "registry", "action": "observed",
    "key_path": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
    "value_name": "Updater", "process_id": 4321,
})
```

- 归一化事件名与 WESP 相同：`process_create`、`process_load_image`、`thread_create`、`reg_set_value`/`reg_create_key`。
- **运行时接入**：`Guard._start_r0()` 打开控制设备后启动 `DreamAV-R0-Telemetry` 后台线程（0.5 秒轮询），调用 `evaluate_client_batch()` 读取并清空驱动进程/注册表事件队列、映像审计队列与线程审计队列，经共享 `evaluate_event()` 评估后通过 `Guard._emit()` 写入审计（动作 `r0_process_rule` / `r0_registry_rule` / `r0_image_rule` / `r0_terminate` / `r0_thread` / `r0_rule`）；驱动原生 `blocked` 事件即使未命中共享规则也会以 `r0_blocked` 记录。`Guard._shutdown()` 先停止并等待轮询线程退出，再关闭驱动句柄，避免轮询访问已关闭句柄。无规则命中且非阻断的驱动事件会被丢弃以保证审计可读性；线程/终止事件在驱动队列中会被消费（不会溢出），但当前没有匹配规则。
- 受驱动事件字段限制的规则（LOLBin/编码 PowerShell/文件落地等）不会误命中；仅评估存在字段的谓词。
- 原生阻断仍由 R0 自身策略（`wesp.active_block` 无关）控制：注册表键保护、驱动服务策略、自保护和 `r0_block` 开关；WESP 的 BLOCK 规则是独立可选开关。

## 后续缺口（保持诚实）

- 远程线程：若要让 R0 区分 `REMOTE_CREATE`，需要在驱动 `DreamAVThreadNotify` 回调中关联创建线程与目标进程（`PsGetCurrentThreadId` / 目标进程判断），属于内核改动，需管理员加载重新构建的驱动后验证。
- 命令行：驱动回调需额外安全读取目标进程 PEB，风险与兼容性成本高，当前由用户态事件（WESP 或 Guard 轮询）补充。
- 文件与管道：需扩展 `DreamAVFilter` minifilter 或用户态过滤客户端，不在本次无管理员会话内核改动范围内。