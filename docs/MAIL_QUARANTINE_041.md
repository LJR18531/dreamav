# DreamAV 0.41.0：邮件附件递归检测、自动加密隔离与恢复

## 1. 交付概览

0.41.0 在 0.40.0 的 `.eml` / `.msg` 扫描、目录监听与 Outlook COM 实时事件基础上继续补齐邮件防护链路：

- **附件递归检测**：压缩包（ZIP / TAR / `.tar.gz`）、伪装为普通 Office 的 OOXML 文档会递归检查内部条目，识别可执行文件、PE 文件头、双扩展名、VBA 宏工程、越界路径、加密条目、压缩炸弹与无法解析的压缩格式。
- **恶意/可疑附件自动隔离**：扫描邮件时（手动扫描、目录监听、Outlook 实时事件统一复用）自动把裁决为 `malicious` / `suspicious` 的附件写入 DreamAV 隔离区，密文落盘，清单记录原邮件主题、发件人、来源路径、附件名、风险原因与重复出现次数。
- **隔离区管理**：支持列表、恢复副本到指定目录、删除单条、清空全部；恢复文件名做跨平台净化、禁止路径穿越、同名自动追加序号。
- **配置与界面**：默认开启自动隔离，可在安全中心邮件卡片关闭；新增隔离区状态、条目列表与恢复/删除/清空交互，前端显示加密方式（后量子加密/混淆存储）。

## 2. 递归附件检测

实现位置：`dreamav/guard/experience.py`。

### 2.1 支持的容器

| 容器 | 处理方式 |
| --- | --- |
| ZIP（含改名的 ZIP） | `zipfile` 递归检查条目，深度上限 2 层 |
| Office 文档（`.docx/.xlsx/.pptx/.docm/...`） | 按 ZIP 递归检查，识别 `vbaProject.bin` 与内嵌可执行文件 |
| TAR / `.tar.gz` / `.tgz` | `tarfile` 递归检查，符号链接/硬链接标记可疑 |
| RAR / 7z / CAB 或损坏压缩包 | 无法用 Python 标准库安全解析，标记 `suspicious`（`archive_unreadable`），不再静默视为清洁 |

### 2.2 检查项与标记

- 高危扩展名 / PE `MZ` 文件头 / 双扩展名伪装：`malicious`，标记 `archive_contains_executable`、`pe_binary`、`double_extension`。
- `vbaProject.bin`（含改名为 `.docx` 的含宏文档）：`suspicious`，标记 `vba_project`、`macro_enabled`。
- 加密 ZIP 条目：`suspicious`（`archive_encrypted`），无法读取内容。
- 压缩包条目越界路径（绝对路径、盘符、`..`、控制字符）：跳过读取并标记 `archive_path_traversal`。
- 条目数超过 200：仅检查前 200 项并标记 `archive_entry_limit`。
- 单条目超过 32 MB、累计读取超过 128 MB、声明解压总大小超过 128 MB：标记 `archive_entry_too_large` / `archive_bomb_guard`，防止压缩炸弹拖垮主流程。
- 内层条目可调用传入的扫描回调做有限次内容扫描（最多 40 次、单条 ≤ 4 MB），结果合并到父压缩包裁决。
- 返回结果新增 `nested_findings`（最多 20 条），每条包含 `path`、`verdict`、`risk_score`、`reasons`、`flags`，路径形如 `inner.zip!payload.exe`。

## 3. 邮件附件隔离区

实现位置：`dreamav/guard/mail_quarantine.py`。

- 存储目录：与 `experience.json` 同级的 `mail_quarantine/`，其中 `store/` 复用现有 `Quarantine` 加密存储（优先后量子混合加密，环境不具备时沿用既有隔离区约定降级为混淆并在条目的 `encryption` 字段如实标记），`manifest.json` 记录邮件维度清单。
- 去重：按附件 SHA-256 去重；同内容再次出现时累计 `ref_count`、更新 `last_seen_at` 与更严重裁决，不重复占用空间。
- 上限：默认最多 **500 条 / 512 MB**，达到上限时拒绝新增并保留原扫描裁决，同时给附件条目返回 `quarantine_error`，不中断邮件扫描。
- 安全细节：只接受 `malicious` / `suspicious` 且非空附件；清单保存前做原子替换；清单损坏时改名备份后重建；存储失败时回滚清单并清理密文。
- 文件名净化：剥离路径、替换非法与控制字符、处理 Windows 保留设备名（`CON/NUL/COM1...`）、限制长度；恢复目标必须为已存在目录、双保险校验目标位于目标目录内、同名生成 `名称 (2).扩展名`。
- 清空/删除只移除隔离副本，不改动原邮件与邮箱。

### 3.1 ExperienceCenter 方法

- `configure_mail_quarantine({"enabled": bool})`：开关自动隔离（默认开启）。
- `mail_quarantine_status(limit=100)`：返回 `enabled/count/total_bytes/max_entries/max_total_bytes/store_bytes/entries/note`。
- `mail_quarantine_restore(entry_id, dest_dir)`：解密恢复到指定目录，返回实际路径。
- `mail_quarantine_delete(entry_id)`、`mail_quarantine_clear()`。
- `mail_status()` 配置与统计新增 `mail_quarantined`；扫描结果新增 `quarantined_count`、`quarantine_enabled`，附件新增 `quarantined`、`quarantine_id`、`quarantine_duplicate`；`mail_history` 新增 `quarantined`。

### 3.2 Web API 与前端

- 读接口：`mail_guard_quarantine_status`。
- 写接口（已登记 `server.py::_SECURITY_WRITES` 与 `_ALLOWED`）：`mail_guard_quarantine_configure`、`mail_guard_quarantine_restore`、`mail_guard_quarantine_delete`、`mail_guard_quarantine_clear`。
- 安全中心邮件卡片新增：`#suite-mail-quarantine-enabled` 开关、`#suite-mail-quarantine-clear` 清空按钮、`#suite-mail-quarantine-info` 状态、`#suite-mail-quarantine-dest` 恢复目录输入、`#suite-mail-quarantine-list` 条目列表（每条含恢复副本/删除按钮与加密方式标签）。
- 手动扫描与监控扫描结果展示“已隔离 N 个”、附件“已隔离”徽章与 `内嵌发现` 路径摘要。

## 4. 边界与诚实说明

- 隔离区保存的是**邮件附件副本**，不修改、不删除原邮件、不解析 PST/OST 邮箱数据库。
- 仅对 ZIP / TAR / OOXML 做递归解析；RAR/7z/CAB 或加密/损坏压缩包无法检查内部，一律按 `suspicious` 提示用户，不冒充已扫描。
- 递归检查设置了条目数、单条大小、累计大小、深度与回调扫描次数上限，超限会给出对应可疑标记；无法保证发现刻意规避这些上限的极端构造。
- 隔离区是用户态加密存储，不是内核强制加密文件系统；管理员权限用户仍可删除隔离目录。
- 恢复操作需要用户在安全确认弹窗确认并填写已存在的目标目录；恢复的附件可能仍含风险，界面会明确提示不要直接打开。

## 5. 测试

- 新增 `tests/test_platform_closure_041.py`：**9 passed**（4.68s），覆盖：
  - 嵌套 ZIP / TAR / 真假 OOXML 宏 / RAR 不可解析；
  - 路径穿越、条目数上限、单条过大；
  - `.eml` 恶意附件自动隔离、密文非明文落盘、缺失目录拒绝、恢复同名序号、删除；
  - 同 SHA 去重与引用计数、关闭开关不隔离、清空；
  - 隔离区条目/容量上限、文件名净化与保留名；
  - `.msg` 与 Outlook 实时回调隔离、来源标记；
  - 目录监听扫描摘要含隔离计数；
  - Web API、`SecuritySuite.status`、`_SECURITY_WRITES`/`_SECURITY_READS`/`_ALLOWED` 白名单与前端静态标记。
- 平台回归集合（含 041/040/039、`test_security_suite`、政策编排、增强、情报、启动项、URL、扩展桥、高级安全等）：**101 passed**（44.37s）。
- `node --check dreamav/gui_web/webui/security_suite.js` 通过。

## 6. 0.41.0 打包验收

- **主发布包** `dist\DreamAV`（`packaging\build.ps1 -NoZip`）：**607 文件 / 330.92 MB**；`DreamAV.exe --version` 返回 `DreamAV 0.41.0`（exit 0），`status` exit 0，`scan C:\Windows\System32\notepad.exe --json` exit 0；`DreamAV.exe` SHA-256 `82806A358315E0216517DE19E10A2BF9DA858210E9D504B1EA8C4532CD6E76C0`。PyInstaller `PYZ-00.toc` 已确认包含 `dreamav.guard.mail_quarantine`；包内 `security_suite.js`（SHA-256 `E236D4296C5C8B1B6F881DFF10ACB5732C9081C7EBBE4A52EF6AF870746C1694`）与 `index.html`（SHA-256 `BA0C8C2F7D5BF01BB3CBC829E0D80FF5CA2BFAF0A747EDE78D2C32F7D390CB37`）与源码一致且包含 `suite-mail-quarantine-list` 等新增标记；包内 `docs\MAIL_QUARANTINE_041.md` 与源码文档一致。本轮未加 `-IncludeDrivers`，包内不含驱动安装包。
- **BrewTotal 纯扫描包** `D:\brewtotal_scanonly_0410\final`（脚本 `D:\brewtotal_scanonly_0410\build_0410.ps1`，使用 PowerShell 7 运行）：**383 文件 / 279.61 MB**；`tools\brewtotal_protocol_smoke.py` **14/14 passed**（14.4s，含版本与 NDJSON 协议检查），`tools\brewtotal_always_deep_probe.py` **12/12 passed**；`DreamAV.BrewTotal.exe` SHA-256 `F0019051F5A44DF2E387BAC74EEB8D92E1922993972AD5D6DC546A8C47E2E246`。
- 两包验收产生的 `data\logs`、`data\cache`、`data\tmp` 已清理；驱动服务未在本次改动范围内，`DreamAVApiGuard 1.3.0` 等四驱动保持 0.40.0 验收时的运行状态。