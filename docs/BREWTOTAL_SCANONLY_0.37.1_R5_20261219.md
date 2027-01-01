# BrewTotal scan-only r5（2026-12-19，永久极深最强档 + 生产切换最新代码）

本次 r5 以 2026-12-19 最新代码重打，包含候选 A 生产切换同批修复：
- `outer_rule_downgraded` 条件回抬：`inner_majority_malicious = multi_malicious and scored_n>=4 and malicious_n>=2 and mal_n/scored_n >= 0.50`；
- 非 fast 内层 Platt 参数（`a=0.28561776077091305, b=-1.0213201227786766`），并带 fast 参数回滚备份 `installer_inner_platt_fast.json`；
- Cobra 第七引擎默认关闭；Receptor 禁用；Anvil-SAMS 保留；扫描缓存禁用；提取物只落安装目录 `data/tmp`。

永久极深档不变：12 引擎 `tree/cnn/yara/hashes/packers/enzyme/knn/openset/modern/scripts/fpguard/vision` + stack + vision；`enable_heuristics=false`、`--no-deep` 等平台选项均不会降级。已删除 basic 档，`initialize()` / `_scan_blob()` 恒走极深引擎。

## 产物

| 项 | 值 |
|---|---|
| 最终目录 | `D:\brewtotal_scanonly_0371_r5\final`（306.03 MB / 894 文件） |
| ZIP | `D:\brewtotal_scanonly_0371_r5\final.zip`（139,436,923 字节） |
| SHA-256 | `7dbdaec2547a096db12921f0632e19da2aee949540ca474bafe865891f66b351` |
| 版本 | `engine_version=0.37.4`（`dreamav.__version__`） |

## 验证结果

| 检查 | 结果 |
|---|---|
| 相关源码测试 | `test_brewtotal_deep + test_brewtotal_no_cache + test_brewtotal_scanonly_config + test_brewtotal_archive_sniff + test_brewtotal_protocol + test_engine_selection + test_engine_status + test_p0_inner_joint` → **39 passed**；生产切换相关 7 文件 → **51 passed, 1 skipped** |
| 官方协议自检 `test-engine-protocol.ps1` | **17/17 PASS**（exit 0）— `data/reports/brewtotal_official_selftest_final_0371_r5.txt` |
| 协议冒烟 `tools/brewtotal_protocol_smoke.py` | **14/14 PASS**（6.1s）— `data/reports/brewtotal_protocol_smoke_final_0371_r5.json`；notepad Benign、applogrs.dll Malware、adoc.exe Undetected |
| `enable_heuristics=false` 打包实测 `brewtotal_always_deep_probe.py` | **12/12 PASS**（3.3s）— `data/reports/brewtotal_always_deep_probe_r5.json`；h0/h1 请求 `heuristics=false` 仍为 `[deep] max_mb=512 depth=4 heuristics=True`，结果 notepad Benign ×2 / applogrs.dll Malware ×2；无 `data/cache`、stderr 空、exit 0 |
| ZIP 内容检查 | 1088 条目，`testzip()` 无损坏；`data/tmp` 0、`data/cache` 0、`data/logs` 0、`receptor` 0；`anvil-sams` 9 条目；`config.json` 存在且为 12 引擎/无 Receptor/cobra=false/cache=false/temp_dir=data/tmp/回抬保护键 0.50 与 4；`installer_inner_platt.json` 与仓库非 fast 参数逐字节一致，`installer_inner_platt_fast.json` 回滚备份在包内 |

说明：验证是在 `final\DreamAV.BrewTotal.exe` 上运行，目录中会留下运行时 `data/logs`、`data/tmp`；交付 ZIP 是在验证前制作并检查无这些目录的干净包（r4 包以本 r5 为准）。