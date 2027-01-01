# BrewTotal 极深档上传包（2026-12-12）

> 厂商：**DreamAV** · 核心架构：**LJR&YJH Center**

## 1. 用户要求

1. 减小上传 BrewTotal 的 DreamAV 引擎包体积。
2. 上传到 BrewTotal 的 DreamAV 对所有文件采用**极深扫描**。
3. **不使用云镜/沙箱**（不把样本发送到 `http://frp-add.com:53747/arena` 或任何
   外部沙箱）；只在本机跑本地引擎。

## 2. 实现

- `dreamav/protocol/brewtotal.py`
  - BrewTotal 常驻引擎默认 `deep=True`；平台下发的
    `max_archive_depth`、`max_file_size_mb`、`enable_heuristics`
    **只能提高、不能降低**：强制 **depth=4、512MB、heuristics=true**。
  - 引擎列表固定为本地 13 引擎：tree/cnn/yara/hashes/packers/enzyme/knn/
    openset/modern/scripts/fpguard/receptor/vision；**不含 sandbox**。
  - `cloudmirror.enabled=false`、`cloudmirror.auto_submit=false`、`url_feeds.auto_update=false`。
  - `scan.use_index=false`、`cache.enabled=false`、`scan.skip_over_bytes=0`。
  - **不用云镜**；本地 Receptor 行为模拟仍在引擎列表内（它不是外发沙箱）。
- `dreamav/scan/engine.py`
  - 新增规则级 opt-in：`dreamav_bypass_model_agreement=true` 的**本地**高置信
    campaign 规则可以绕过模型共识；其他 high 规则仍要求模型共识。
- `data/rules/apt_aha_doctor_dns.yar`
  - `BackDoor.Farfli.256` / Aha Doctor 侧载 DoH 后门规则；已显式 opt-in。
- `packaging/config.brewtotal.json`
  - 生产模型 v20 + v28、vision 权重 0.25、depth 4、512MB、全本地引擎、
    云镜/沙箱关闭。
- `packaging/prepare_brewtotal_deep.ps1`
  - 从 PyInstaller onedir 生成上传副本：替换 deep config、补 v28/malconv.pt/
    bitremal.pt、补 hash 名单、删除无用 GUI/文档/旧模型/旧树、压缩。

## 3. 体积

| 阶段 | 体积 | 文件数 | 说明 |
|---|---:|---:|---|
| PyInstaller 原始产物 | 441.37 MB | 1,149 | 未压缩，保留全部 |
| 瘦身上传目录 | **273.39 MB** | 907 | 去掉重复 exe、GUI、旧模型、URL 黑名单、静态库等 |
| 上传 ZIP | **120.90 MB**（126,776,747 B） | 907 | `-tzip -mx=9`，根目录即引擎文件 |
| 相对原始产物 | **-72.6%** | — | 以 441.37 MB 为基准 |

上传 ZIP：

`D:\brewtotal_upload_final\DreamAV-BrewTotal-deep.zip`

SHA256：`277C96D1527951C2CE8A2A209BF7FE41820F460CE67502039ACEED18CB86C5F4`

**注意**：ZIP 是根目录布局（`DreamAV.BrewTotal.exe`、`_internal/`、`data/`、
`config.json` 直接在压缩包根），不是多套一层 `DreamAV/`。若平台要求一层目录，
解压后重新包一层即可；引擎目录本身也在
`D:\brewtotal_upload_final\DreamAV`。

## 4. 保留/删除

保留：生产树 v20/v28、CNN ONNX/PT、vision ONNX/PT、KNN、开集门控、PEiD、
YARA 规则（含新 campaign 规则）、hash 黑白名单、Unicorn/Capstone、Py7zr、
LightGBM、ONNX Runtime、scipy（LightGBM 运行依赖）。

删除：重复 `DreamAV.exe`、`unicorn.lib`（静态库）、`webhost`、浏览器扩展、
驱动目录、docs、`url_blacklist.*`（约 84 MB）、guard 备份、旧调参树、
`bitremal_old/v4`、PIL/gevent/webview/sklearn/pythonnet（headless 不需要）。

## 5. 验证

- 官方 `test-engine-protocol.ps1`：**17/17 PASS**（报告
  `data/reports/brewtotal_final_protocol_17.txt`）。
- 真实样本 `applogrs.dll`：`Malware` / `Motif:Backdoor.Generic` / 100.0，
  由新 campaign YARA 强制；日志明确 `deep=True ... cloudmirror=off`。
- `notepad.exe`：`Benign`；`adoc.exe`（签名宿主）：`Undetected`，未误报恶意。
- 引擎加载日志：Enzyme depth 4、hash 7/174261、vision 已加载、磁盘缓存关闭；
  每次请求 `max_mb=512 depth=4 heuristics=True cloudmirror=off`。
- ZIP `7z t`：Everything is Ok。

## 6. 边界

- 未实际上传 BrewTotal（未使用/未索取平台账号）；上传包已就绪。
- 平台侧绝对超时仍然由平台控制；本引擎不会把超时当“安全”，超时返回
  `ERR_TIMEOUT`。
- 本地 Receptor 行为模拟仍在跑（不联网、不外发）；如果“云镜”指连本地
  Receptor 也要关闭，需要再从 `engines.enabled` 去掉 `receptor`，会牺牲
  行为模拟证据。
