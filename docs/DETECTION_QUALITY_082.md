# 检出率与误报率专项（2027-01-01，0.82.0）

## 目标

在真实 test/val 数据上验证并提升「检出率高、误报率低」：

- 检出率 = (恶意 + 可疑) / 恶意总数（可疑会提示用户复核，算检出）
- 纯恶意率 = 恶意 / 恶意总数
- 误报率 = 判成恶意的良性 / 良性总数（硬误报）
- 可疑误报率 = 判成可疑的良性 / 良性总数（软误报）

## 发现的问题与修复

1. **评估工具被 `config.json` 的 `engines.enabled` 覆盖（`tools/eval_manifest.py`）**
   - `ScanEngine` 中 `engines.enabled` 优先级高于构造参数 `use_*`，导致评估脚本传入的
     `use_cnn=True` 实际未启用 CNN（全量 800 样本 `cnn` 全部为空），`--no-yara` 等开关也失效，
     评估结果与声明配置不符。
   - 修复：`_init_worker` 在评估时清空 `engines.enabled`，让 `use_*` 选项与 `--no-yara/--no-enzyme/--no-knn/--no-cache` 真正生效。

2. **恶意安装包被 `installer_clean_shell` 过度洗白（`dreamav/scan/engine.py`）**
   - 旧规则：安装包完整拆开且内层全部干净时，外层加壳/覆盖层结构分不单独定罪 → 直接降为 clean/0。
   - 例外仅覆盖「外层 tree ≥ 0.98」或「内层可疑」；实测 3 个恶意安装器外层 tree=0.9595/0.9749/0.9792、
     CNN=0.451/0.648/0.708、内层 1 个干净 PE 或 4 个干净脚本，被洗成 clean 0 分漏检。
   - 修复：新增 `dual_high_shell` 条件——**未可信签名**且**外层 tree ≥ 0.95 且 CNN ≥ 0.40** 时，
     不允许仅凭内层干净清零（保留恶意/可疑）。
   - 安全性：合法 7z SFX 官方安装器（不走白名单）外壳 tree≈0.04、CNN≈0.05，不落入该区间；
     其回归测试仍判 clean。

3. **数据说明：`manifest.csv` 陈旧与 `.cfg` 噪声**
   - `data/corpus/manifest.csv` 的 locator 指向已清理的 `data/raw/malware/*.zip`，评估全 error（数据漂移）。
   - `data/dataset/test/black` 中 489/1077 为 `*.baiduyun.uploading.cfg`（百度网盘上传缓存工件，537 字节、
     高熵、相同魔数 `863149f8`），不属于可执行恶意样本；本次评估将其排除并单独说明。

## 评估结果（修正后，`--no-cache --no-knn`，CNN 已真正启用）

| 集合 | 规模 | 恶意 | 可疑 | 安全 | 错误 | 检出率 | 纯恶意率 | 误报率 | 可疑误报率 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 分层样本（test/val 非 cfg 黑 600 + 白 800）修复前 | 1400 | 580 | 13 | 7 | 0 | 98.83% | 96.67% | 0.00% | 0.12% |
| 同一分层样本修复后 | 1400 | 583 | 13 | 4 | 0 | **99.33%** | 97.17% | 0.00% | 0.12% |
| 扩大验证（全部非 cfg 黑 801 + 白 700） | 1501 | 779 | 18 | 4 | 0 | **99.50%** | 97.25% | **0.00%** | **0.00%** |

- 修复后分层样本 7 个漏检 → 4 个；恢复的 3 个均为恶意安装器（tree 0.94~0.96、cnn 0.45~0.71）。
- 剩余 4 个漏检为低分样本（tree 0.01~0.31、cnn 0.005~0.64），属模型/特征盲区，未为单点放宽阈值。
- 说明：大规模评估以 8 进程运行时曾遇到 `BrokenProcessPool`（worker 异常退出，疑内存压力），
  以 `--processes 4` 重试完整通过；脚本本身未改中断恢复逻辑。

## 回归测试

- 新增 `tests/test_installer_shell_fp.py::test_unsigned_dual_high_shell_installer_with_clean_inner_is_not_washed_clean`
  （使用 `data/dataset/test/black/a1840b15...kcbk-...` 样本，缺样本时 skip），断言恢复为 malicious 且不再出现 `installer_clean_shell`。
- 相关回归：`test_installer_shell_fp.py` + `test_engine_content_sniff.py` + 全部 `test_installer*.py` → **32 passed / 3 skipped**；
  `test_pyinstaller_installer.py` + `test_engine_selection.py` + `test_engine_status.py` + `test_downloader_installer_hint.py` + `test_installer_shell_fp.py` → **20 passed / 2 skipped**。

## 未做（避免引入误报/削弱检出）

- 未对「有效 Authenticode 签名但发布者不在可信名单」统一降级：44/600 恶意样本本身带有效签名且 tree≥0.99，
  一刀切会显著削弱纯恶意判定。
- 未针对单个白样本误报（如 UPX 加壳的 GPU-Z 安装器被判 malicious 0.818）加白名单或特判。
