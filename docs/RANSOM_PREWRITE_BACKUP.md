# 勒索写前备份 Minifilter 与用户态 Broker

## 驱动（`driver/DreamAVFilter/Filter.c` + `FilterProtocol.h`）

- 新增 `\DreamAVFilterBackupPort` 通信端口（`DREAMAV_FILTER_BACKUP_PORT`，最大 1 个连接），
  连接仅用于接收驱动写前请求与回复，`DreamAVMessage` 对备份端口拒绝控制命令。
- 新增 `DREAMAV_MESSAGE_BACKUP_REQUEST=3`、`DREAMAV_FILE_OP_WRITE=3`、`DREAMAV_BACKUP_TIMEOUT_MS=3000`。
- `DreamAVPreWrite` 在既有保护/访问控制均放行后，对普通用户态写入调用
  `DreamAVSendBackupRequest`：
  - 通过 `FltGetFileNameInformation` 取规范化路径，构造原 `DREAMAV_FILE_MESSAGE`（不改变 4136 字节布局）；
  - 同路径 2 秒内节流；向备份端口发送消息并等待回复；
  - 仅当 broker 回复 `DREAMAV_DECISION_BLOCK` 且 size/version/requestId 校验通过时返回
    `STATUS_ACCESS_DENIED`；超时、端口断开、非法响应一律快速放行；
  - 对 broker 进程自身写入跳过，防止备份复制递归。
- 协议版本仍为 11，`DREAMAV_FILTER_STATUS` 等既有 ABI 布局未变。

## 用户态（`dreamav/guard/ransom_backup.py` + `dreamav/r0/filter_client.py`）

- `filter_client.py` 新增 `BACKUP_PORT`、`MESSAGE_BACKUP_REQUEST`、`OP_WRITE`，消息解码为
  `message_type="backup"`, `operation="write"`。
- `PreWriteBackupBroker` 收到请求后，在写入落地前把原文件复制到备份目录（临时文件 +
  `os.replace` 原子替换），计算 SHA-256 并追加 `manifest.jsonl`，然后回复 ALLOW。
- 默认限制单文件 16 MiB；同路径 300 秒去重保留第一次原始版本；缺失/空文件/超限文件跳过；
  备份目录内路径跳过；备份失败默认 fail-open 放行，`block_on_failure=True` 时可回复 BLOCK。
- `start_backup_broker()` 可启动后台线程连接备份端口；驱动未加载时线程安全退出。
- CLI：`python -m dreamav.r0 backup-broker [--backup-dir DIR] [--block-on-failure] [--max-file-mb 16] [--duration 秒]`，
  需要管理员权限加载 DreamAVFilter 后运行。

## 验证

- 测试：`tests/test_ransom_backup.py` 与 `test_file_access.py`、`test_r0_filter.py` 合计 26 passed。
- 驱动编译：`./driver/build-filter.ps1 -Configuration Release -OutputRoot .build-filter -SkipSign -Clean`
  通过（MSBuild + InfVerif + Inf2Cat，未签名）。
- 当前环境不是管理员，未加载驱动做端到端写前备份实机验证；需在隔离测试 VM 加载并验证。

## 当前限制

- 仅覆盖 `IRP_MJ_WRITE` 写入前备份，不覆盖删除/重命名（由既有访问保护/事件链路负责）。
- 仅对已连接备份 broker 生效；未连接时零开销不干预写入。
- 备份副本不自动合并回原文件，恢复由用户/应急流程手动处理。
