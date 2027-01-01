# BrewTotal scan-only 临时目录改到安装目录版（2026-12-19，0.37.1 未发布 r3）

本轮要求：**BrewTotal 里扫描时提取出来的东西必须放在安装目录下，不要放其它地方（会被平台拦截）**；
同时保持上一轮约束：**不用任何扫描缓存**（无 `data/cache`、无 `verdicts.jsonl/signature_cache.json`、无内存 LRU）。
该包取代同日 r2（无缓存但把解包临时目录放到了 `%TEMP%`）。r2 的功能基线（去 Receptor + 补 Anvil-SAMS）不变。

## 1. 改动

- **`dreamav/config.py`**
  - 新增配置 `scan.temp_dir`（默认空串 = 沿用系统临时目录）；新增
    `resolve_scan_temp_dir(config)`：相对路径按 `PROJECT_ROOT`（冻结包=安装目录）解析并 `mkdir`。
    `scan.temp_dir` 是临时工作区，不是缓存（`cache.enabled=false` 时仍不读写任何缓存）。
- **`dreamav/protocol/brewtotal.py`**
  - `_apply_deep_config()` / `initialize()` / `_basic_engine()` 固定
    `config.set("scan.temp_dir", "<安装目录>/data/tmp")`（deep 与 basic 档都生效）。
  - 压缩包路径：`_read_rar()` / `_read_7z()` 的 `TemporaryDirectory` 改到 `data/tmp`（新增 `_temp_root()`），
    7z 子进程的 `TEMP/TMP` 也指向该临时目录。
- **`dreamav/scan/engine.py`**
  - 新增 `_scan_temp_root()`；`_enzyme_temp_dir()` 优先级改为：
    `scan.temp_dir/enzyme`（BrewTotal 固定）= `data/tmp/enzyme` → 缓存开启时 `data/cache/enzyme`
    → `%TEMP%/dreamav-enzyme`。
  - `_emu_isolated()` / `_receptor_isolated()` 的 `mkstemp` 显式 `dir=self._scan_temp_root()`；
    `_cleanup_stale_receptor_temp()` 同时清理 `scan.temp_dir` 下的残留。
  - emu worker 选项里的 `temp_dir` 继续来自 `_enzyme_temp_dir()`，安装包解包（`unpack_installer_bytes_tree`）随之落安装目录。
- **`dreamav/packers/installer.py`**
  - `_temp_root()`：显式 `temp_dir` / `DREAMAV_INSTALLER_TEMP` 时只在该目录创建，**绝不回落 `%TEMP%`**；
    仅未指定且默认目录也不可写时才用 `%TEMP%/dreamav-installers`（普通开发环境兜底）。
  - `_run_tool()` 新增 `temp_dir` 参数，子进程（msiexec / 7z / innoextract / expand）的 `TEMP/TMP`
    指向工作目录；4 个调用点传 `out.parent`（工作目录在 `data/tmp/...` 下）。
- **`dreamav/packers/enzyme.py`**
  - `unpack_installer_bytes(..., temp_dir=self.temp_dir)`（以前漏传，会落到 `data/cache/installers` 或 `%TEMP%`）。
  - 7z / expand.exe / upx 子进程 `TEMP/TMP` 指向工作目录（`_child_temp_env`）。
- **`packaging/config.brewtotal.json` / `config.brewtotal-scanonly.json`**
  - `scan.temp_dir = "data/tmp"`；同步上一节的融合默认键 `fusion.tree_protect_threshold=0.95`、`tree_protect_margin=0.02`。

## 2. 验证（r3）

| 项 | 结果 |
|---|---|
| 相关回归 | `test_p0_hard_fp_regressions`(6) + `test_brewtotal_no_cache` + `test_brewtotal_scanonly_config` + `test_brewtotal_deep` + `test_brewtotal_protocol` + `test_installer_shell_fp` + `test_installer_msi_fallback` **22 passed / 1 skipped**；`test_p0_hard_fp_regressions` 含 `test_brewtotal_temp_dir_is_under_install_dir` |
| 包结构 | 892 文件 / 320,739,355 字节（305.88 MiB）；ZIP 139,367,231 字节，SHA-256 `D86C6569BF3132F19834274940729B3E1ECD71EB330AB702B6D0B8312E2D53F5` |
| ZIP 内 `data/tmp`、`data/cache` | 均 0 条（临时目录运行时才创建） |
| 官方协议自检 `test-engine-protocol.ps1` | **17/17 PASS**（exit 0）— `data/reports/brewtotal_official_selftest_final_0371_r3.txt` |
| 协议冒烟 `tools/brewtotal_protocol_smoke.py` | **14/14 PASS**（7.1s）— `data/reports/brewtotal_protocol_smoke_final_0371_r3.json` |
| 扫描期临时文件落点 | 复跑 smoke 前后对比 `%TEMP%`：新增 `dreamav-emu-*` / `dreamav-receptor-*` **0 个**；包内出现 `data/tmp/enzyme/`（扫描结束自动清空），无 `data/cache`、无 `verdicts.jsonl`/`signature_cache.json` |
| 引擎日志 | `磁盘缓存: 已关闭`；deep=True；notepad Benign / applogrs.dll Malware / adoc.exe Undetected（与 r2 一致） |