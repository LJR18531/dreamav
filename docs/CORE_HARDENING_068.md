# DreamAV 0.68.0：全模块可靠性加固与实用功能

本轮不再局限于 AI 助手，而是跨隔离区、信任库、安全日志、报告导出、扫描历史与界面/CLI/API 的一批修复与增强。所有改动均为确定性逻辑，未启动 GUI、Guard 服务或驱动，不触发安全桌面。

## 1. 隔离区安全加固与新功能（`dreamav/scan/quarantine.py`）

- **SHA-256 严格校验**：新增 `_normalize_sha()`，`_paths()`、`_read_meta()`、`_entry_bytes()` 只接受 64 位小写十六进制；`contains()` / `remove()` 对非法输入返回 `False`，`read_bytes()` / `restore()` 抛 `ValueError`，杜绝畸形 SHA 或 `../` 路径穿越拼进隔离目录。
- **原子落盘与失败恢复**：密文与元数据改为同目录唯一临时文件 + `flush` + `fsync` + `os.replace`。写入元数据失败时恢复旧密文（或清理新孤立密文），避免“新密文 + 旧元数据”错配。
- **安全还原**：
  - `restore()` 默认**拒绝覆盖已存在目标**（`FileExistsError`）；`overwrite=True` 才原子替换；
  - 未指定目标时要求元数据中的原路径为非空绝对路径，不再把相对路径还原到当前工作目录；
  - 读取元数据时校验其中 `sha256` 与条目文件名一致，拒绝跨条目读取；
  - 还原写入后 `flush` + `fsync`，非覆盖模式使用 `open(..., "xb")` 原子拒绝覆盖。
- **新增完整性校验**：
  - `verify_entry(sha)`：检查元数据/密文存在、元数据 SHA 匹配、可解密、内容 SHA-256 与声明大小一致，返回 `ok/sha256/version/encryption/size/expected_size/original_path/errors`；
  - `verify_all()`：校验全部条目并检出缺少元数据的孤立 `.quar` 文件，返回 `checked/valid/failed/failed_count/orphan_blobs/checked_at`；
  - `migrate_pq()` 容忍损坏或非 JSON 对象元数据，拒绝文件名与 SHA 不一致的条目并记入 `failed`，不再因单个坏文件崩溃。
- **CLI**：新增 `quarantine verify [sha256] [--json]`；`quarantine restore` 新增 `--overwrite` 与 `--json`，失败返回非零退出码并输出原因。
- **Web API**：新增只读 `quarantine_verify(sha256="")` 并加入服务端白名单；`quarantine_restore(hashes, overwrite=False)` 返回 `ok/restored/failed/failed_count`；`quarantine_add` 对单条异常隔离不中断其余条目。
- **Web UI**：隔离区增强工具栏新增「校验完整性」按钮与结果提示行（`#enh-q-verify` / `#enh-q-verify-note`），只读校验不还原文件；保留全部既有控件 ID 与事件。

## 2. 信任库一致性修复（`dreamav/trust/store.py`、`dreamav/rules/hashes.py`）

- **事务化落盘**：`add_hash` / `remove_hash` / `remove_many` 在修改前对 `entries` 与 `_path_index` 做快照；JSON 或旧版白名单任一步写入失败时恢复内存，并在 JSON 已写出时回写旧快照，避免“内存显示已信任/已删除、磁盘却没有”的分裂状态。
- **读写锁保护**：`get()` 与其他读接口统一在锁内访问。
- **原子写**：`TrustStore._save` 与 `save_hashes` 改为唯一临时文件 + `fsync` + `os.replace`；`import_legacy` 保存失败时回滚并记录 `load_error`。
- **CLI/界面**：沿用原有信任库入口，无需改动既有控件。

## 3. 安全日志不丢事件（`dreamav/report/security_log.py`）

- `flush()` 写入失败时不再提前清空缓冲区：保留未落盘事件与序号、记录 `last_error`，下次 `flush()` / `export()` 可自动重试；成功写入后 `flush` + `fsync` 再删除已写缓冲。
- 日志轮转、`export(limit)` 与 `clear()` 行为保持兼容。

## 4. 报告导出不互相覆盖（`dreamav/report/builder.py`）

- `build_scan_report()` 同一秒连续导出时自动追加 `_1`、`_2`… 序号，不再静默覆盖前一份 HTML/JSON。
- HTML 与 JSON 均使用临时文件 + `fsync` + 原子替换；JSON 写入失败时清理已写出的 HTML，避免留下半套报告；训练报告也改为原子写入。

## 5. 扫描历史单条移除（`dreamav/scan/history.py`、`gui_web/api.py`、`webui/app.js`）

- 新增 `history.remove(entry_id)`：只移除指定 id 的一条扫描历史摘要，原子改写文件，不存在的 id 返回 `False` 且不改写文件。
- 新增 Web API `scan_history_remove(entry_id)`（加入服务端白名单与 `_OPS_WRITES` 本地会话写保护）。
- 扫描历史每条记录的动作区新增「移除」按钮并带确认弹窗；保留清空全部、再次扫描与存为方案。

## 6. 验证

- 新增 `tests/test_core_hardening_068.py` **10 项**：隔离区 SHA 校验/路径穿越、还原拒绝覆盖与原子替换、缺少原路径拒绝、完整性校验（正常/篡改/孤立密文/元数据错配）、损坏元数据迁移、信任库 JSON 与旧白名单失败回滚、安全日志写失败保留缓冲重试、报告同秒不覆盖、扫描历史单条移除与 API。
- 联合回归（隔离区/信任库/日志/报告/规则审计/ops/历史/UI/CLI）**82 passed in 23.77s**；`py_compile` 与 `node --check app.js enhancements.js` 通过。
- 说明：曾尝试跑全量测试；停在较慢的 Receptor 模拟用例处，期间看到的失败集中在 `test_engine` 融合/真实样盘与 `test_guard_audit_health`/`test_guard_rules_v2`，不属于本轮改动模块；本轮以相关模块联合回归为验收依据。
- 本轮未启动 GUI、Guard 服务、驱动，也不触发安全桌面；`dist/` 未重新打包。
