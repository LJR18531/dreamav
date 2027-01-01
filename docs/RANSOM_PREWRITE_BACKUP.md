# 勒索写前备份 Minifilter 与用户态 Broker

## 驱动（`driver/DreamAVFilter/Filter.c` + `FilterProtocol.h`）

- 新增 `\DreamAVFilterBackupPort` 通信端口（`DREAMAV_FILTER_BACKUP_PORT`，最大 1 个连接），
  连接仅用于接收驱动写前请求与回复，`DreamAVMessage` 对备份端口拒绝控制命令。
- 新增 `DREAMAV_MESSAGE_BACKUP_REQUEST=3`、`DREAMAV_FILE_OP_WRITE=3`、
  `DREAMAV_FILE_OP_DELETE=4`、`DREAMAV_FILE_OP_RENAME=5`、`DREAMAV_FILE_OP_TRUNCATE=6`、
  `DREAMAV_BACKUP_TIMEOUT_MS=3000`。
- 触发范围：**仅高级文件保护规则覆盖的受保护路径**。未配置受保护路径（`g_AccessEnabled == 0`）
  时，驱动不发送任何备份请求；普通用户写入/删除不会经过备份端口的跨内核请求。
- `DreamAVPreCreate` 对 `FILE_SUPERSEDE` / `FILE_OVERWRITE` / `FILE_OVERWRITE_IF`
  先请求备份原文件，避免打开即截断导致原内容丢失；`DreamAVPreWrite` 在既有保护/访问控制均放行后
  对普通用户态写入调用 `DreamAVSendBackupRequest(..., DREAMAV_FILE_OP_WRITE)`；
  `DreamAVPreSetInformation` 在删除（Disposition/DispositionEx）、重命名
  （Rename/RenameEx，不含硬链接创建）以及截断/大小变更（Allocation/EndOfFile/
  ValidDataLength）落地前分别以 DELETE/RENAME/TRUNCATE 请求备份原文件：
  - 通过 `FltGetFileNameInformation` 取规范化路径，构造原 `DREAMAV_FILE_MESSAGE`（不改变 4136 字节布局）；
  - 同路径 2 秒内节流；向备份端口发送消息并等待回复；
  - 仅当 broker 回复 `DREAMAV_DECISION_BLOCK` 且 size/version/requestId 校验通过时返回
    `STATUS_ACCESS_DENIED`；超时、端口断开、非法响应一律快速放行；
  - 对 broker 进程自身写入跳过，防止备份复制递归。
- 协议版本仍为 11，`DREAMAV_FILTER_STATUS` 等既有 ABI 布局未变。

## 用户态（`dreamav/guard/ransom_backup.py` + `dreamav/r0/filter_client.py`）

- `filter_client.py` 新增 `BACKUP_PORT`、`MESSAGE_BACKUP_REQUEST`、`OP_WRITE/OP_DELETE/OP_RENAME/OP_TRUNCATE`，
  消息解码为 `message_type="backup"`, `operation` 为 `write/delete/rename/truncate`。
- `PreWriteBackupBroker` 收到请求后，在变更落地前把原文件复制到备份目录（临时文件 +
  `os.replace` 原子替换），计算 SHA-256 并追加 `manifest.jsonl`（记录 `operation`），
  然后回复 ALLOW。
- 默认只备份 **覆盖写入与截断**，普通删除和重命名直接跳过（不复制、不占空间）；
  需要时用 `backup_operations` 或 CLI `--backup-deletes` / `--backup-renames` 显式开启。
- 空间边界：单文件默认 16 MiB，备份目录总额默认 512 MiB（`--max-total-mb`），
  默认保留 7 天（`--retention-days`）；超限/过期自动删除最旧或过期备份并压缩 `manifest.jsonl`，
  清理后同步移除对应的去重记录。单文件大于总配额时直接跳过。
- 同路径 300 秒去重保留第一次原始版本；缺失/空文件/超限文件跳过；
  备份目录内路径跳过；备份失败默认 fail-open 放行，`block_on_failure=True` 时可回复 BLOCK。
- `start_backup_broker()` 可启动后台线程连接备份端口；驱动未加载时线程安全退出。
- CLI：`python -m dreamav.r0 backup-broker [--backup-dir DIR] [--block-on-failure]
  [--max-file-mb 16] [--max-total-mb 512] [--retention-days 7]
  [--backup-deletes] [--backup-renames] [--duration 秒]`，
  需要管理员权限加载 DreamAVFilter 后运行。

## 验证

- `tests/test_ransom_backup.py` 13 passed（含默认跳过删除/重命名、总配额淘汰最旧、
  过期清理、清单压缩、超大文件跳过）；与驱动相关回归合计 45 passed。
- 驱动编译：`driver/build-filter.ps1 -Configuration Release -Clean` 通过（MSBuild + InfVerif + Inf2Cat + 签名有效）；
  MSVC Code Analysis 通过（仅剩 3 条有意为之的 SEH C6320 提示）。
- 实机验证：以管理员加载新版签名驱动，`tools/verify_filter_access.py` 29/29 通过；
  `tools/verify_backup_scope_e2e.py` 6/6 通过：未配置受保护路径时零备份；受保护路径下
  覆盖写入（含 Create overwrite 前备份）与截断生成原文件副本，删除/重命名默认不生成副本；
  清空规则后不再触发备份。测试后驱动保持运行，无蓝屏或异常。

## 当前限制

- 覆盖写入、删除、重命名、截断/大小变更前的原文件备份；不覆盖目录递归删除、
  属性/时间戳修改（FileBasicInformation）以及句柄关闭时自动延迟删除的二次通知。
- 仅对已连接备份 broker 生效；未连接或未配置受保护路径时零开销不干预写入。
- 备份副本不自动合并回原文件，恢复由用户/应急流程手动处理。
