# BrewTotal scan-only 永久极深最强档（2026-12-19，0.37.1 未发布 r4）

本轮纠正：**`enable_heuristics=false` 不是降级依据——BrewTotal 无论平台下发什么参数，都必须走最深最强的扫描模式**
（tree / CNN / 视觉 + 全部规则引擎，极深档配置）。同时延续此前约束：
无 Receptor、保留 Anvil-SAMS（PEiD 后端）、**完全不用扫描缓存**、扫描期提取物只放 `<安装目录>/data/tmp`、可用无 bug。
该包取代同日 r3；r2 的无缓存、r3 的安装目录临时目录、Anvil-SAMS 等基线全部保留。

## 1. 改动

- **`dreamav/protocol/brewtotal.py`**
  - 删除 `self.engine_basic` 与 `_basic_engine()`；`BrewTotalEngine.__init__` 固定 `self.deep = True`
    （`deep` 参数仅为兼容旧调用保留，不再影响行为）。
  - `initialize()` **无条件**套 `_apply_deep_config(config)`（12 个本地引擎：tree / cnn / yara /
    hashes / packers / enzyme / knn / openset / modern / scripts / fpguard / vision；
    `receptor.enabled=false`、`scan.use_index=false`、`unpack.max_depth=4`、`vision.enabled=true`、
    `fusion.vision_weight=0.25`、`scan.temp_dir=<安装目录>/data/tmp`、`cache.enabled=false`），
    随后 `set_disk_cache_enabled(False)` 并构造唯一引擎 `ScanEngine(config)`。
  - `_effective_limits()` 强制 `heuristics = True`（忽略平台 `enable_heuristics`）；
    `deep` 仅做资源上限钳制：`max_file_size_mb = min(..., 512)`、`max_archive_depth = min(..., 4)`。
  - `_scan_blob()` 恒用 `self.engine`，不再按 `heuristics` 切换引擎。
  - `run_server()` / `main()` 忽略 `deep` / `--no-deep`（`--no-deep` 保留为废弃 no-op，仅兼容旧命令行）。
- **测试 `tests/test_brewtotal_deep.py`**
  - `test_platform_enable_heuristics_false_still_forced_true` 断言平台 `enable_heuristics=false` 时仍为 `True`；
  - 新增 `test_always_deep_even_if_constructed_with_deep_false_and_platform_false`（构造 `deep=False` +
    平台 `enable_heuristics=false` 仍是极深全引擎配置）；
  - 新增 `test_scan_blob_with_heuristics_false_still_uses_deep_engine`（`_scan_blob` 走极深引擎而非降级档）。
- **新增验证工具 `tools/brewtotal_always_deep_probe.py`**：向打包 exe 发送 `enable_heuristics=false/true`
  的协议请求，校验判定与日志里的 `[deep] ... heuristics=True`。
- **文档更正**：`docs/BREWTOTAL_SCANONLY_0.37.1_NOCACHE_20261219.md` 中「basic 档剔除 tree/cnn/vision」
  的旧描述与 `CHANGELOG.md` 旧 basic 引擎条目已加注：已被 r4 纠正。

## 2. 验证（r4）

| 项 | 结果 |
|---|---|
| 源码测试 | `test_brewtotal_deep` + `test_brewtotal_no_cache` + `test_brewtotal_scanonly_config` + `test_brewtotal_archive_sniff` + `test_p0_hard_fp_regressions` + `test_installer_shell_fp` + `test_installer_msi_fallback` **28 passed / 1 skipped**；`test_brewtotal_protocol` **5 passed**；`py_compile` 通过 |
| 包结构 | 892 文件 / 320,763,164 字节；ZIP `D:\brewtotal_scanonly_0371_r4\final\DreamAV.zip` 139,393,089 字节，SHA-256 `CC49A7B832282F9D362E14D2944DD5BA4021BAE56A1B44628DBB80CC43CDED3F` |
| ZIP 内容检查 | 1086 条目、`testzip()` 无损坏；`data/tmp` 0 条、`data/cache` 0 条、`data/logs` 0 条、`receptor` 0 条；`tools/anvil-sams/*.dll` 与 `anvil-sams` 许可文件在包内 |
| 官方协议自检 `test-engine-protocol.ps1` | **17/17 PASS**（exit 0）— `data/reports/brewtotal_official_selftest_final_0371_r4.txt` |
| 协议冒烟 `tools/brewtotal_protocol_smoke.py` | **14/14 PASS**（4.2s）— `data/reports/brewtotal_protocol_smoke_final_0371_r4.json`；notepad Benign / applogrs.dll Malware / adoc.exe Undetected |
| 扫描期临时文件落点 | smoke 前后 `%TEMP%` 中 `dreamav*` 条目 259 → 259（新增 0）；包内仅生成 `data/tmp`（运行时临时目录）；**无 `data/cache`**、无 `verdicts.jsonl`/`signature_cache.json` |
| `enable_heuristics=false` 打包实测（`tools/brewtotal_always_deep_probe.py`） | **12/12 PASS** — `data/reports/brewtotal_always_deep_probe_r4.json`：notepad.exe `false→Benign` / `true→Benign`；applogrs.dll `false→Malware` / `true→Malware`；引擎日志两条 `false` 请求均为 `[deep] task=... max_mb=512 depth=4 heuristics=True cloudmirror=off`；无 `data/cache`、stderr 空、exit 0；`engine_version=0.37.2` |

说明：验证在 `final\DreamAV` 目录运行后，该目录会留下 `data/logs` 与 `data/tmp`；
交付只交 ZIP（ZIP 在验证前打包，内容干净）。