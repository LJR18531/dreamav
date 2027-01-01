# BrewTotal 扫描专用包（2026-12-12，0.29.1）

> 厂商：**DreamAV** · 核心架构：**LJR&YJH Center**

这是一个**独立于完整 DreamAV 发布包**的 headless 扫描引擎，只保留扫描链路。

## 包含

- 最新引擎 **0.29.1**（扫描链路；不含 0.30.0 的内核内存防护）
- 本地 13 引擎：tree / cnn / yara / hashes / packers / enzyme / knn /
  openset / modern / scripts / fpguard / receptor / vision
- **二级 stack 融合（9 分数）**：生产树 `0.9*v20+0.1*v28` + 169k
  GBDT/Extra/deep/DART + 3 个 ECSA ONNX + 191k 树 + logistic meta
  （`stack_v2.json`），PE-only、失败自动回退生产树
- **ECSA v2/v2-4x64/v3-4x64 的 ONNX 版本**，不再依赖 torch；`tripleprism.dll`
  与 MINT 许可证随包
- MalConv ONNX、Bitremal ONNX、KNN、开集门控、PEiD
- YARA 规则（含 `apt_aha_doctor_dns.yar` 和 `dreamav_modern.yar`）
- hash 黑白名单（文件哈希，不是网址拦截）
- 7z/innoextract/UPX 拆包工具
- deep 档：全本地引擎 + 视觉；扫描预算遵守平台下发的 depth/大小/启发式开关，
  引擎只设 depth 4、512MB 的绝对上限；无索引、无缓存

## 不包含

- 主动防御：**没有** guard/WESP/R0/driver，`security.backend=none`，
  `wesp.enabled=false`
- 恶意网址拦截：**没有** URL feed、URL 黑名单、浏览器扩展
- 云镜/云镜 Pro：`cloudmirror.enabled=false`、`auto_submit=false`，
  sandbox 关闭；不向任何外部沙箱提交样本
- GUI/WebView2、webhost、docs、驱动、浏览器扩展
- **torch / torchvision / torchaudio**

本地 `receptor` 是 Unicorn 指令级行为模拟，不联网；它不是 CloudMirror。

## 构建

- 专用入口：`packaging/brewtotal_launcher.py`（直接 `run_server()`，不经过 GUI/CLI）
- 专用 spec：`packaging/dreamav_brewtotal_scanonly.spec`
- 专用配置：`packaging/config.brewtotal-scanonly.json`
- 收尾/压缩：`packaging/prepare_brewtotal_scanonly.ps1`

## 产物

| 项目 | 值 |
|---|---|
| 目录 | `D:\brewtotal_scanonly\DreamAV` |
| 目录大小 | **320,444,261 B（≈305.60 MiB）/ 885 文件** |
| ZIP | `D:\brewtotal_scanonly\DreamAV-BrewTotal-scanonly-0.29.1.zip` |
| ZIP 大小 | **139,218,998 B（≈132.77 MiB）** |
| ZIP SHA256 | `D4E8A04F01326F6CDBF610C4D9FC1A5D53F06BC32A3125F0274A073E1B1A4D93` |
| 引擎 | DreamAV 0.29.1，`DreamAV.BrewTotal.exe`（26,710,689 B） |
| 旧版归档 | `archive-0.21.0/`、`archive-0.26.0/`、`archive-0.27.0/`，以及提交目录里的 0.27.1 ZIP |

## 验证（2026-12-12 21:20）

- 官方自检：**17/17 PASS**（`test-engine-protocol.ps1`，完整输出
  `data/reports/brewtotal_official_selftest_0291.txt`）
- 协议冒烟：**14/14 PASS**
  （`data/reports/brewtotal_protocol_smoke_0291.json`，脚本
  `tools/brewtotal_protocol_smoke.py`）
  - 启动 `engine_status=SUCCESS`，`version=0.29.1`
  - `notepad.exe` → Benign / confidence 100
  - `applogrs.dll` → Malware / Motif:Backdoor.Generic
  - `adoc.exe` → Undetected
  - 缺失文件 → `ERR_FILE_ACCESS`；URL target → `ERR_UNSUPPORTED`；
    坏 JSON / 未知 command → `ERR_INTERNAL`；EXIT → 正常退出 0
- ECSA ONNX 数值对齐：1,024 条真实 val token 上 max abs diff < **4.2e-7**，
  判定一致率 **100%**（`data/reports/ecsa_onnx_export_20261212.json`）
- 启动日志：树 300 棵、辅助树 294 棵、
  **二级融合 stack_v2.json（5 棵基树 + 3 个 ECSA ONNX，blend=0.50）**，
  启动 **1.13–1.22s**；扫描预算按平台请求：deep 绝对上限 512MB / 4 层，
  平台传 50MB / 2 层 / heuristics=false 时日志为
  `max_mb=50 depth=2 heuristics=False`，不再强制抬到 512/4。
- 包内不存在：`webhost`、`docs`、`driver`、`browser-extension`、
  `data/rules/url_blacklist*`、`_internal/guard|wesp|r0|network|cloudmirror`。

## 扫描速度（本机实测，0.29.1 包）

测试条件：18 逻辑核、deep 档、cache 关闭、单进程顺序请求、同一台机器。

| 项目 | 0.29.1 包实测 |
|---|---|
| 官方自检首次启动 | **2.2s** |
| notepad.exe 扫描 | **0.14s**（自检）；后续连续扫描 0.13–0.19s |
| applogrs.dll | Malware（协议冒烟） |
| adoc.exe | Undetected（协议冒烟） |

- 官方自检首次启动：**2.2s**（新包冷启动；扫描请求 0.13–0.19s）。
- ECSA tokenizer 不再走 `pefile.close() -> gc.collect()`；源码 A/B 单文件
  tokenizer p50 **186.3ms → 34.6ms**，12/12 分数相同。
- 树/stack 单行推理改 `num_threads=1`，ECSA ONNX `intra_op=1` 且关闭
  CPU arena；CPU/线程占用下降。
- 第一次遇到需要 CNN/视觉的文件仍会额外付惰性加载；之后同一引擎内恢复热态。
- 顺序吞吐（热态）：约 **5–6 个小 PE/秒**；大安装包/递归拆包另计。

## 边界

- 未实际上传 BrewTotal；只生成独立包。
- 平台绝对超时仍由平台控制；超时返回 `ERR_TIMEOUT`，不会当成安全。
- 包内已移除 `malconv.pt` / `vision/bitremal.pt` 兼容资产；配置显式使用
  ONNX，不依赖 torch。
- stack 的 clean 结论仍是外部集（fixed_test 866 条不是全新盲集）；详见
  `docs/STACK_FUSION_20261212.md`。
- TriplePrism 使用 MINT 许可证，需保留 `LICENSE-MINT*` 与来源说明；包内已带。

