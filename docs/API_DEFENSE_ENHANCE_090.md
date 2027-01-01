# DreamAV API 级主动防御 0.90.0：补齐 Shell 扩展/IME/WSH、启动目录写入与剪贴板读取检测面

0.89.0 文档第 2.2 节曾把三类方向列为“暂不纳入”：剪贴板读取、Shell 扩展/IME/WSH 注册表项、启动目录 `.lnk` 文件落地。本轮把这三类缺口全部补齐，并同步扩展 Python/Rust 双后端与原生 API Hook。

## 1. 新增操作族与归一化（Python / Rust / 原生 Hook）

| 项目 | 补齐内容 |
| --- | --- |
| `file_write` 操作 | `API_OPERATIONS` 新增 `file_write`；`CreateFileA/W`、`NtCreateFile/NtOpenFile` 的多操作族允许显式 `operation="file_write"`；加入 Python/Rust 本地评估白名单与 `api_defense._RULE_EVALUABLE_OPERATIONS` |
| `clipboard_read` 操作 | `API_OPERATIONS` 新增 `clipboard_read`；新增 API 别名 `GetClipboardData → (GetClipboardData, clipboard_read, other)`（Rust `supported_api_names` 同步）；加入本地评估与规则评估白名单 |
| 原生 Hook 文件写入事件 | `DreamAVApiHook.cpp`：`CreateFileW`/`CreateFileA` 在存在写意图（`GENERIC_WRITE`/`FILE_WRITE_DATA`/`FILE_APPEND_DATA`）且路径位于 `\Start Menu\Programs\Startup\`、`\Windows\System32\Tasks\`、`\Windows\SysWOW64\Tasks\` 时发出 `operation="file_write"` 事件（含 `file_path`、`desired_access`），并可由规则/引擎同步阻断 |
| 原生 Hook 剪贴板事件 | 新增 `GetClipboardData`（user32.dll）钩子，发出 `operation="clipboard_read"` 事件（含 `format`），可被同步阻断 |
| 本地操作评估白名单 | 原生 `OperationIsEvaluatedLocally`、Python `_ingest_context`、Rust `ingest_context` 同步加入 `file_write` 与 `clipboard_read` |

## 2. 新增 5 个行为链检测器（59 → 64，Python/Rust 逐字段对等）

| 检测器 | 触发条件 | 评分 | 低误报边界 |
| --- | --- | --- | --- |
| `shell_extension_abuse` | `registry_set` 写入 `\Explorer\ShellExecuteHooks`、`\Explorer\ShellServiceObjectDelayLoad`（含子键），或 `\Explorer\ShellIconOverlayIdentifiers`、`\Explorer\Browser Helper Objects` 且值像可执行/脚本路径、UNC/URL、可疑路径或可疑调用方 | critical 94 / high 86 | `ShellExecuteHooks`/`ShellServiceObjectDelayLoad` 任何非空写入 high，可疑数据/调用方 critical；图标覆盖/BHO 正常写 CLSID（如同步盘覆盖图标）放行，仅可疑数据或可疑调用方触发 |
| `ime_hijack_abuse` | `registry_set` 在 `\Control\Keyboard Layouts\<布局>` 写入 `Ime File` / `Layout File`，值为非 Windows 拥有路径、UNC/URL、可疑路径，或可疑调用方写可执行/模块后缀 | critical 94 / high 86 | System32/Program Files 内正常 IME 文件、纯文件名（如 `msctfime.ime`）、其他值名均不报 |
| `wsh_policy_abuse` | `registry_set` 将 `\Windows Script Host\Settings\Enabled` 设为 `0`/`false`/`0x0` | critical 93 / high 85 | 仅该路径 + `Enabled` + 关闭值；设为 1、其他值名不报；可疑调用方 critical，否则 high |
| `startup_folder_abuse` | `file_write` 写入或 `file_move` 移入 `\Start Menu\Programs\Startup\`（用户/公共）或 `\Windows\System32\Tasks\` / `SysWOW64\Tasks\` | critical 94 / high 86 | 启动目录：仅可疑调用方或可执行/脚本后缀（`.cmd/.bat/.ps1/.vbs/.exe/.dll/...`）触发，正常安装器写 `.lnk`（Windows/Program Files 调用方）放行；Tasks 目录：系统任务服务（`svchost/taskhostw/taskeng/services`）写入放行，其余 high，可疑调用方 critical |
| `clipboard_access_abuse` | `clipboard_read`（`GetClipboardData`）且调用方为可疑/未知路径 | critical 93 | 仅可疑/未知路径触发；Windows 与 Program Files 正常应用读取剪贴板不报 |

## 3. 构建与产物

- Rust 核心：`rust/dreamav-core/dreamav_core.dll` 已重建部署（与 `target/release` 一致），**2,888,192 字节**，SHA-256 `43b46edf3ca9fd374925876d6cee72065127124e14f034ae7f1ab35b94924c8c`，`DETECTORS`/`Stats.detector_counts` 为 64。
- 原生 Hook：`bin/api_hook/Release/DreamAVApiHook.dll` 已重建，**423,424 字节**，SHA-256 `23635d2b823ed736158cb79a8e16b8a46fa972addad63207d301f42e40a52230`（本机 PowerShell 沙箱阻止 `vcvars64.bat` 调用 `reg.exe`，改为手工设置 MSVC 14.44 + Windows SDK 10.0.26100 环境后用相同参数编译；`tests/test_native_api_hook.py` 16 项通过）。

## 4. 验证

- 新增 `tests/test_api_guard_enhance_090.py`：**9 passed** —— 注册与计数、可单独禁用、30 条正/负用例矩阵双后端、标题与分值、Python/Rust findings 与 decision 全等、6 条良性活动 0 误报、`block_detectors` 集成、原生 Hook 源码接线断言。
- Python/Rust 32 组正负例逐字段对等脚本：**0 差异**。
- 相关 22 个测试文件联合回归（API 防护 077/080/082/083/088/089/090、规则包、内核 API、原生 Hook、合作方网关、弹窗交互 085/086、Rust 主动防御 084、自保护证明、预设/策略编排/审计）：**1073 passed, 1 warning in 83.53s**。
- 未启动 GUI/常驻 Guard/驱动，`dist/` 未重新打包。

## 5. 后续边界

- 剪贴板与启动目录写入依赖进程内原生 API Hook（`DreamAVApiHook.dll`），需要 DreamAVApiGuard/加载器启用对应租户后生效；无驱动权限时仍可通过 `ApiDefenseManager` 接收外部喂入的同格式事件。
- 原生 Hook 仅在 `CreateFileW/A` 且“写意图 + 启动/任务目录路径”时发出 `file_write`，不覆盖 `NtCreateFile` 直接调用与写句柄复用场景；后续可在 `NtCreateFile` 分支补充同构逻辑。
