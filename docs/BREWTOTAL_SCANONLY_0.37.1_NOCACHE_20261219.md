# BrewTotal scan-only 无扫描缓存版（2026-12-19，0.37.1 未发布 r2）

本轮要求：**BrewTotal 版不要有扫描缓存、也不要用扫描缓存**，并确保 BrewTotal 版可用、无 bug。
该包取代同日早些时候的 0.37.1 首次构建（`D:\brewtotal_scanonly_0371`，已含 Receptor 去除 +
Anvil-SAMS，但运行时会生成 `data/cache`）。

## 1. 问题（旧包运行时会造出 data/cache）

- `EnzymeEngine(temp_dir=CACHE_DIR / "enzyme")` 在 `ScanEngine` 构造时就 `mkdir`，直接造出
  `data/cache/enzyme/`；
- `trusted_signers` 的签名校验磁盘缓存 `data/cache/signature_cache.json` 不受
  `cache.enabled` 管，扫到签名文件后（atexit flush）就会落盘；
- 内存结果 LRU `ScanEngine._cache` 无视 `cache.enabled`，同进程重复扫同一文件会直接
  返回缓存结果（`cached=True`）。

## 2. 改动

- **`dreamav/scan/engine.py`**
  - 新增 `self._cache_enabled = bool(self.config.get("cache.enabled", True))`；
    `scan_bytes` 的内存 LRU 查表 / `_finish` 的写表只在 `_cache_enabled` 时执行；
    `cache.enabled=false` 时 `cached` 恒 False、`engine._cache` 恒空、`stats["cached"]` 恒 0。
  - 新增 `_enzyme_temp_dir()`：用缓存时 `data/cache/enzyme`；`cache.enabled=false`
    时改 `%TEMP%/dreamav-enzyme`（`_load_packers` 与 emu worker 选项两处统一用它），
    不再在包内 `mkdir data/cache`。
  - 签名磁盘缓存的进程级开关**不在** `ScanEngine.__init__` 里改（避免同进程不同配置的
    引擎互相影响全局状态——回归中已实测到这个泄漏并回退），改由 BrewTotal 入口显式关闭。
- **`dreamav/scan/trusted_signers.py`**
  - 新增 `_DISK_ENABLED`（默认 True）与 `set_disk_cache_enabled(enabled)`：
    关掉后 `_disk_get` 恒 None、`_disk_put` 不记录、`_flush_disk_cache` 不落盘、
    `_load_disk_cache` 不读盘；关闭时清空未落盘条目。`cache_stats()` 增加
    `disk_cache_enabled` 字段。
- **`dreamav/protocol/brewtotal.py`**
  - `BrewTotalEngine.initialize()`：无论如何 `config.set("cache.enabled", False)`，
    并 `set_disk_cache_enabled(False)`（BrewTotal 进程专用）。
  - ~~顺带修一个 bug：`_basic_engine()`（`enable_heuristics=false` 档）……显式剔除 tree/cnn/vision~~
    **【已作废，见 r4 纠正】** 用户确认 `enable_heuristics=false` 不是降级依据：BrewTotal 无论何时
    都必须走极深最强全引擎（tree/cnn/vision + 全部规则引擎）。r4 已删除 `_basic_engine()` 与
    `engine_basic`，`initialize()` 无条件套 `_apply_deep_config`，`_effective_limits()` 强制
    `heuristics=True`，`_scan_blob()` 恒用极深引擎；详见
    `docs/BREWTOTAL_SCANONLY_0.37.1_ALWAYS_DEEP_20261219.md`。
- **`packaging/dreamav_brewtotal_scanonly.spec`**
  - excludes 增加 `dreamav.scan.cache`（包内不带缓存模块）。
- **测试**：新增 `tests/test_brewtotal_no_cache.py`（5 项）：极深档 `cache.enabled=false`；
  cache 关闭时内存 LRU 不用、verdict 缓存不初始化、不留 data/cache；反向对照
  cache.enabled=true 内存缓存照常命中；`set_disk_cache_enabled(False)` 不读不写不落盘；
  `BrewTotalEngine.initialize()` 关掉 cache.enabled + 签名磁盘缓存（fake ScanEngine）。

## 3. 验证

| 项 | 结果 |
|---|---|
| 相关回归（18 个测试文件，含 brewtotal/engine/trusted_signers/fpguard/parallel/stack） | **106 passed** |
| 包结构 | 892 文件 / 320,734,062 字节（305.88 MiB）；ZIP 139,363,618 字节，SHA-256 `971308C07E88C24D57A8BB2B55B2110DB8DBAC67EBA3B02481D56ACDA2357B2A` |
| ZIP 内 `data/cache`、`data/logs`、`verdicts.jsonl`、`signature_cache` | 0 条 |
| PYZ 反查（3314 个模块） | `receptor` / `dreamav.scan.cache` / `.deep` 均 0 命中；`dreamav.scan.engine` / `dreamav.scan.sams` / `dreamav.packers.peid` 在 |
| 官方协议自检 `test-engine-protocol.ps1` | **17/17 PASS**（exit 0）—`data/reports/brewtotal_official_selftest_final_0371_r2.txt` |
| 协议冒烟 `tools/brewtotal_protocol_smoke.py` | **14/14 PASS**（4.1s）—`data/reports/brewtotal_protocol_smoke_final_0371_r2.json` |
| 跑完 selftest + smoke 后包内 `data/` | 只有 `external logs models rules rules_external`；**无 `data/cache`**、无 `verdicts.jsonl` / `signature_cache.json` / `*.sqlite` |
| 引擎日志 | `磁盘缓存: 已关闭`；重复扫同一个 notepad.exe 5 次各 239/162/145/149/126 ms（内存缓存未命中，真的重算） |
| ~~基本档（`enable_heuristics=false`）引擎~~ **（已作废，r4 纠正）** | r2/r3 曾实测 9 引擎不含 tree/cnn/vision；r4 起 `enable_heuristics=false` 仍走极深最强全引擎（tree/cnn/vision + 全部规则引擎），无降级档。r4 实测见 `docs/BREWTOTAL_SCANONLY_0.37.1_ALWAYS_DEEP_20261219.md` |
| ~~基本档打包实测（协议请求 `enable_heuristics=false` 扫 notepad.exe）~~ **（已作废）** | r2 测得 `Benign`；r4 打包实测 `enable_heuristics=false` 下 notepad.exe→Benign、applogrs.dll→Malware，日志 `heuristics=True`（`data/reports/brewtotal_always_deep_probe_r4.json`） |

说明：包仍会写运行日志 `data/logs/brewtotal-engine.log`（普通日志，不是缓存）；交付前已删掉
验证产生的日志目录，与 ZIP 内容一致（892 文件）。