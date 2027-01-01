# 白样本 30000 条全量误报抽检与优化（2027-01-01，0.87.0）

## 抽检数据
- 来源：`data/corpus/manifest_white_30k.csv`（30000 条唯一 SHA-256 白样本；7 条路径已不存在，实际评估 29993 条）。
- 配置：`tools/eval_manifest.py --no-cache --no-knn --processes 4`（CNN/树/YARA/酶解均启用，kNN 与缓存关闭避免自命中）。
- 另附 1400 混合样本（非 cfg 黑 600 + 白 800）复测召回。

## 优化前基线（29993 白）
- 硬误报 **19 / 29993 = 0.06%**，可疑 **148 = 0.49%**，正常 29661，错误 165。
- 错误 165 条集中在 `C:\Windows\System32\config\systemprofile\AppData\...`（系统配置单元目录不可读/被占用），属环境权限问题，非判定错误。
- 19 个硬误报构成：
  - Python 扩展模块 `.pyd` **10 个**（但错误：Py2 `init<name>`/Py3 `PyInit_<name>` 导出，导入 `python27.dll`/`python314.dll`/`libpython*.dll`；同类可疑 23 个，共 33 个）
  - Go 工具链自带工具 **5 个**（`Go\pkg\tool\windows_amd64\{cgo,cover,preprofile,asm}.exe`、`Go\bin\gofmt.exe`，无签名、带 Go buildinf，被误识别为 `@tElock` 壳）+ 1 个可疑（`fix.exe`）
  - Themida 加壳的 Kakao 签名 PotPlayer 屏保 `PotScreenSaver64.scr` 1 个
  - 其余：微信附件目录里的 `svchost.exe`、Metasploit 的 `lib_postgresqludf_sys.dll`（hacktool）、WinSxS 下未签名 Armadillo `setup.exe` 各 1 个

## 本轮改动（`dreamav/scan/engine.py`）
1. **6.9 签名 + 加壳封顶推广到任意壳、统一 `tree < 0.95`**
   - 条件：MALICIOUS、非 detached、无 YARA 硬阻断/黑哈希/现代层确定性证据、非可疑路径、`is_signed`、`packer_info` 存在、Authenticode `status=ok`、外层 `tree < 0.95`。
   - UPX 用 `signed_upx_shell`，其他壳用 `signed_packed_shell`，均封顶 suspicious（`malicious_threshold - 0.01`）。
   - 阈值依据：600 恶意中有签名 + 加壳的样本 tree 为 0.959~0.999，统一 `tree<0.95` 不会误降它们。
   - 注：如果放宽到 `tree<0.99` 会把 6 个有签名加壳恶意（tree 0.959~0.989）误降为可疑，已实测并回退到 0.95。
2. **6.10 Python 扩展模块（.pyd）豁免 → clean**
   - 条件：MALICIOUS/SUSPICIOUS、有效 PE、无 YARA 任何命中、无黑哈希、无现代层确定性证据、非可疑路径，且
     (`文件扩展名 .pyd` 且 (`导入 python*/libpython*.dll` 或 `导出名以 PyInit_/init 开头`)) 或 (`python DLL 导入` 且 `PyInit_/init 导出`)。
   - 写入 `counter_evidence(stage=python_extension, action=downgrade_clean)`。
   - 依据：30k 白中 428 个 `.pyd` 有 33 个被误报；600 恶意中 0 个 `.pyd`。
3. **6.10 Go 工具链工具豁免 → clean**
   - 条件：在 Python 豁免相同前置条件之上，路径含 `\Go\pkg\tool\` 或 `\Go\bin\`、文件含 `Go buildinf:`/`Go build ID:`、且无 high/critical YARA 命中。
   - 写入 `counter_evidence(stage=go_toolchain_tool, action=downgrade_clean)`。
   - 依据：Go 恶意样本 tree 可达 0.99+（600 恶意中 8 个 Go 二进制全部仍按恶意处理），因此不允许普通 Go 二进制豁免，必须同时满足工具链路径 + Go buildinfo。
   - 注：Go 工具链样本因触发低/中危通用 YARA（`HVM_Privilege_Elevation`、`HVM_Obfuscated_Strings`）被 `not yara_hits` 挡住，Go 分支改为仅排除 high/critical YARA 命中。

## 优化后结果

| 指标 | 优化前 | 优化后 |
|---|---:|---:|
| 30k 白硬误报 | 19/29993 (0.06%) | **4/29993 (0.013%)** |
| 30k 白可疑 | 148/29993 (0.49%) | **127/29993 (0.42%)** |
| 1400 混合检出率 | 99.33% (596/600) | **99.33% (596/600)** |
| 1400 纯恶意率 | 97.17% | **97.17%** |
| 1400 硬误报 | 0/800 | **0/800** |

- 剩余 4 个硬误报：微信附件 `svchost.exe`、Metasploit `lib_postgresqludf_sys.dll`、PotPlayer `PotScreenSaver64.scr`（Kakao 签名 + Themida，tree 0.979）、WinSxS 未签名 Armadillo `setup.exe`——均为边界个案，未做单点特判。
- 未做「有效签名即可疑→clean」：白可疑中 50 个有效签名 tree 最高 0.803，但恶意可疑中 6 个有效签名 tree 0.48~0.87，二者重叠，一刀切会损失 6 个检出。

## 回归测试
- `tests/test_detection_quality_087.py` 新增：
  - `test_python_extension_module_exempt_from_model_score`（`_XOR.pyd`、`_ctypes.pyd` 参数化，断言 clean + `python_extension`）
  - `test_go_toolchain_tool_exempt_from_model_score`（`gofmt.exe`、`cgo.exe` 参数化，断言 clean + `go_toolchain_tool`）
  - `test_go_malware_binary_stays_malicious`（Go 恶意样本 `ead0b411…`，断言仍 malicious 且无 `go_toolchain_tool`）
- 联合回归：`test_detection_quality_087.py` + `test_installer_shell_fp.py` + `test_engine_content_sniff.py` → **17 passed / 2 skipped**。
- 评估工具提示：30k 评估在 6 进程时偶发 `BrokenProcessPool`（worker 异常退出，疑内存压力），`--processes 4` 完整通过；评估中未改动该重试逻辑。
