# DreamAV BrewTotal 全本地引擎扫描版 0.37.5（R7，2026-12-19）

## 1. 交付物

| 项目 | 值 |
|---|---|
| 版本 | `0.37.5` |
| 目录 | `D:\brewtotal_scanonly_0375_r7\final\`（374.24 MB / 898 文件，干净版） |
| 压缩包 | `D:\brewtotal_scanonly_0375_r7\final.zip`（152.97 MB，160,404,591 字节） |
| SHA-256 | `B7DDCA2752B4978BD8A43B8008C0D2A08C4D4311C1AD7D81AB617E17FCF0ADE2` |
| 可执行文件 | `DreamAV.BrewTotal.exe` |

ZIP 中不含 `data/logs`、`data/tmp`、`data/cache`、Receptor、CloudMirror、Guard/WESP、R0 驱动或 URL 订阅模块。

## 2. 引擎开关：除云镜/云镜 Pro 外本地全开（13 个）

`engines.enabled`（顺序即运行期顺序）：

`tree, cnn, yara, hashes, packers, enzyme, knn, openset, modern, scripts, fpguard, cobra, vision`

| 引擎 | 展示名 | 本轮状态 | 说明 |
|---|---|---|---|
| `tree` | 树模型/二级融合 | 启用 | 1653 维 300 棵树 + stack_v2 |
| `cnn` | 卷积神经网络 | 启用 | 强制 ONNX `malconv.onnx`，不依赖 torch |
| `yara` | 天眼 YARA | 启用 | 10 个规则文件 |
| `hashes` | **烛鉴** 哈希/指纹 | 启用 | DreamAV HashPack v1 + Intel SQLite；SHA 黑白名单、白/黑指纹 217,032/165,525、恶意域名 62,265 |
| `packers` | PEiD 壳识别 | 启用 | 2904 条签名 → 45 壳家族 |
| `enzyme` | Enzyme/HVM 拆解 | 启用 | 拆解深度 4，UPX 去壳、虚拟脱壳 |
| `knn` | 检索增强 | 启用 | 8433 样本 / PCA 128 维 |
| `openset` | 开集门控 | 启用 | ONNX 推理，230 原型 / 99 类 |
| `modern` | 现代样本层 | 启用 | 证书/签名/熵等 |
| `scripts` | 脚本检测 | 启用 | 脚本/宏证据链 |
| `fpguard` | 误报守护 | 启用 | — |
| `cobra` | **烛龙** 综合引擎 | **本轮加入并启用** | 对象识别 / 调度 / DNA / HVM / 宏 / 脚本 / 格式 / PE 感染修复；`cobra.enabled=true` |
| `vision` | 视觉分支 Bitremal | 启用 | 强制 ONNX `vision/bitremal.onnx`；ready 前同步预热（约 0.2s） |

**明确不包含**：`receptor`（云镜行为模拟）、`cloudmirror`（云镜 Pro / VM 目标机）与外部 `sandbox`（云端/沙箱外联）；`sandbox.enabled=false`、`cloudmirror.enabled=false`、`cloudmirror.auto_submit=false`、`receptor.enabled=false`。按现有产品口径，外部 `sandbox` 属于云镜 Pro 外联链路，同样关闭。URL 订阅关闭，URL 目标请求继续拒绝。

## 3. 接入逻辑（避免“列表有、实际没跑”）

- `dreamav/protocol/brewtotal.py::DEEP_ENGINES` 更新为上述 13 个本地引擎；平台请求中的低档位参数仍不能降级。
- `_apply_deep_config()`：
  - 启用 `vision`（权重 0.25）与 `cobra.enabled=true`；
  - 只要包内存在 ONNX 资产，就强制 `models.cnn=malconv.onnx`、`vision.model=vision/bitremal.onnx`、`vision.meta=vision/bitremal.meta.json`，即便调用方传入根目录默认 `*.pt` 配置也可在无 torch 环境运行；
  - 继续关闭 `receptor/cloudmirror/sandbox` 和 URL 自动更新。
- **启动期强校验 `_required_engine_problems()`**：初始化 `ScanEngine` 后，同步预热视觉分支，然后逐项核对：
  - 实际启用集合必须严格等于 13 引擎（缺一个或混入 `receptor/sandbox` 都报错）；
  - `tree / cnn / yara / hashes / intel / packers / enzyme / knn / openset / cobra / vision` 对应运行对象必须真实就绪（`intel` 必须可读 SQLite；视觉必须是已加载的 detector，而不仅是开关开启）。
  - 任一失败都返回 `ERR_INITIALIZATION`，不会在缺引擎状态下伪装 ready。
- ready 日志新增一行可验收信息：`[ready] ... engines=... registry=[hashes:ready ... cobra:ready ... receptor:unavailable ...]`；`[engine]` 行记录情报库、烛龙、视觉加载明细。
- 打包：
  - `packaging/config.brewtotal-scanonly.json`（以及 `config.brewtotal.json`）引擎列表加入 `cobra` 且 `cobra.enabled=true`；
  - `packaging/dreamav_brewtotal_scanonly.spec` 新增 `dreamav.cobra.*`、`dreamav.intel.store` 隐藏导入，并打入运行期 `data/intel/dreamav_intel.sqlite3` 与 manifest；不带 TSV 导出，避免个人路径；
  - 冻结包 PYZ 实查包含 `dreamav.cobra.*`、`dreamav.intel.store`、`dreamav.vision.onnx_detector`，不包含 `dreamav.scan.receptor` / `dreamav.scan.sandbox` / `dreamav.cloudmirror`。

## 4. 判定逻辑

- 平台档保持强制极深：`heuristics` 请求值被忽略为 `True`，`cloudmirror=off`，最大文件 512MB、拆解深度 4；缓存关闭，不创建 `data/cache`。
- 判定映射：`MALICIOUS→Malware`、`SUSPICIOUS→Suspicious`、`CLEAN→Undetected`；仅当原因含 白名单/签名有效/受信任/系统文件 等可信依据时 `CLEAN→Benign`。
- 置信度：Malware 为 `max(score*100, 75)` 取整；Suspicious 为 `max(score*100, 50)`；容器汇总时 Malware 100 / Suspicious 50 / 其余 0；Undetected 固定 100。
- 全引擎开启后的回归判定（冻结 exe 实测）：
  - `notepad.exe` → `Benign`（白名单短路，秒扫）
  - `applogrs.dll` → `Malware` / `Motif:Backdoor.Generic`（YARA 高精度规则 + 二级融合 + 烛龙参与）
  - `adoc.exe` → `Undetected`（98.6；不被 YARA 低精度字符串规则/烛龙误抬）
  - EICAR 文本 → `Suspicious` 74.0 / `Zhulong:Trojan.Generic`（YARA 命中 + 烛龙 DNA，只抬到可疑，不误判 Malware）
  - EICAR ZIP → `Suspicious` 50.0 / `Zhulong:Trojan.Generic`（容器内命中，未误判 Benign）
  - 纯文本 `hello world` → `Undetected` 100.0
  - 最新感染 PE `VC_redist.x64.exe`（隔离区样本）→ `Malware` 97.3 / `Neuron:Trojan.Generic`
- 已知边界：本平台版是**扫描引擎**，只读目标文件，不执行 PE 修复写回；引擎结果中保留烛龙 `repair` 信息供平台处置。

## 5. 测试与验收

| 验收项 | 结果 |
|---|---|
| `pytest` BrewTotal 7 个测试文件（含新增 `test_brewtotal_all_engines.py`） | **36 passed** |
| BrewTotal + 引擎/烛龙/主动防御联合回归（11 文件） | **59 passed** |
| `tools/brewtotal_protocol_smoke.py`（冻结 exe） | **14/14 passed**，7.7s |
| 官方 `test-engine-protocol.ps1`（冻结 exe） | **17/17 PASS**，ready 2.72s，退出码 0 |
| `tools/brewtotal_always_deep_probe.py`（冻结 exe） | **12/12 passed**，无缓存目录、stderr 空、退出码 0 |
| ZIP 检查 | `zipfile.testzip()` 无坏条目；含 `data/intel/dreamav_intel.sqlite3`、manifest、全部 13 引擎配置；无 logs/tmp/cache/receptor/cloudmirror |
| 冻结日志 | `14 notes`，`engines=cnn,cobra,enzyme,fpguard,hashes,knn,modern,openset,packers,scripts,tree,vision,yara`；`hashes:ready`、`cobra:ready`、`receptor:unavailable`；视觉分支已加载；情报库 217,032/165,525 |

验收产物：`smoke_r7.json/.txt`、`official_r7.txt`、`always_deep_r7.json/.txt`、`probe_extra/`（均位于 `D:\brewtotal_scanonly_0375_r7\`）。