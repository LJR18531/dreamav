# BrewTotal 平台接入说明（DreamAV 常驻引擎）

> 厂商：**DreamAV** · 核心架构：**LJR&YJH Center**

本文对应工作区根目录的《BrewTotal 引擎与平台交互规范.md》，记录 DreamAV 的实现方式、
验证结果和运维口径。协议实现代码：`dreamav/protocol/brewtotal.py`。

## 1. 两种启动方式

| 场景 | 入口 | 说明 |
| :--- | :--- | :--- |
| 发布包 / 平台 | `DreamAV.BrewTotal.exe` | 与 `DreamAV.exe` 同一份二进制，按 exe 名自动进入协议模式，无窗口、无参数 |
| 源码 / 联调 | `python -m dreamav brewtotal` | 等价入口，日志默认写 `data/logs/brewtotal-engine.log` |
| 调试自定义 | `python -m dreamav brewtotal --log-file X` | 指定内部日志路径 |

平台只需把 `DreamAV.BrewTotal.exe` 当作普通引擎可执行文件拉起，**不要传参数**。
启动时 `multiprocessing.freeze_support()` 已处理，目录扫描不会递归拉起自身。

## 2. 规范落实对照

| 规范条款 | 实现 |
| :--- | :--- |
| 1.1 UTF-8 / `/` 路径 | stdin 按 UTF-8 解码；`/` 在 Windows 内转 `\`；响应为纯 ASCII JSON（`ensure_ascii`），任何解码方式都不会破坏 JSON 结构 |
| 2.1 正常响应 | `target_info` + `engine_status` + `scan_result` + `engine_metadata` |
| 2.2 错误响应 | 始终带 `target_info`（解析不了就填 `null`），不省略节点 |
| 2.3 状态码 | `SUCCESS` / `ERR_PARTIAL` / `ERR_INITIALIZATION` / `ERR_FILE_ACCESS` / `ERR_TIMEOUT` / `ERR_EXTRACTION` / `ERR_INTERNAL` 等按规范使用 |
| 2.3 判定枚举 | `Malware` / `Suspicious` / `Benign` / `Undetected`，压缩包按最高水位汇总 |
| 3.1 NDJSON | 一行一帧，`\n` 结尾；stdout 只写协议帧 |
| 3.1 stderr 静默 | **启动即把 fd 1/2 重定向到日志文件**；引擎/库的任何 print、warning、崩溃堆栈都进文件，不污染 stderr |
| 3.2 就绪握手 | 引擎加载完成后输出 `{"engine_status":{"code":"SUCCESS","message":"Engine initialized and ready."}}`，实测约 0.9s |
| 3.3 一问一答 | 单线程阻塞循环；内部用 daemon 线程做软超时，`timeout_ms` 到点返回 `ERR_TIMEOUT`，不会卡死退出 |
| 3.3 平台强杀 | 扫描线程是 daemon，进程被 SIGKILL 不会留下无法回收的线程 |
| 3.4 EOF | stdin 关闭即退出码 0 |
| 3.4 EXIT | `{"command":"EXIT"}` → 输出确认帧、退出码 0 |
| 3.5 冗余字段 | 全部忽略未知字段 |
| 3.5 畸形输入 | 非 JSON 行 / 缺 `task_id` / 缺 `file_path` 都返回错误帧并继续服务，进程不退出 |

## 3. 判定映射（DreamAV → BrewTotal）

| DreamAV 内部 | BrewTotal `verdict` | `confidence` |
| :--- | :--- | :--- |
| malicious | `Malware` | `score × 100` |
| suspicious | `Suspicious` | `score × 100` |
| clean + 白名单/有效签名/系统文件 | `Benign` | `(1-score) × 100` |
| clean 且无安全凭证 | `Undetected` | `(1-score) × 100` |

`threat_name` 优先用引擎的命名（如 `Neuron:Trojan.Generic`），无命名时回退
`Malware.AI.Generic` / `Heur.Generic`；`threat_category` 从命中文本推断
（Ransomware / Trojan / Backdoor / Stealer / RAT / CoinMiner …）；
`matched_rules` 放引擎原因与 YARA 规则名。

## 4. 压缩包与体积防护

- 支持 `.zip`（含 ZipCrypto/AES，密码按仓库约定 `infected`）与 `.7z`；
- `max_archive_depth` 控制递归层数，`max_file_size_mb` 同时限制单文件与容器成员；
- 单条目上限 = `max_file_size_mb`，容器总展开量超过上限 8 倍时停止；条目数上限 256；
- `details` 最多返回 64 条内层检出，路径形如 `sample.zip/payload/inner.exe`；
- 解包异常但有检出 → `ERR_PARTIAL`；无检出 → `ERR_EXTRACTION`（简化错误帧）。

## 5. 安全与运维

- **不落盘明文恶意样本**：压缩包在内存中拆解，复用现有 `read_sample` 安全约束；
- 内部日志：`data/logs/brewtotal-engine.log`（追加写），记录每次任务的
  `task_id / path / code / verdict / ms` 与引擎加载 notes；
- `engine_metadata.signature_version` 取 `data/models/tree_*.txt` 最新修改日期，
  平台可直接据此判断模型是否需要重推；
- 引擎版本 `engine_version` 取 `dreamav.__version__`；
- 单次扫描空载约 0.12–0.18s（notepad.exe，含读盘、双树、CNN 预热后）。

## 6. 验证结果（2026-11-21）

- 官方一致性脚本 `test-engine-protocol.ps1` 对 `dist/DreamAV/DreamAV.BrewTotal.exe`：
  **17/17 PASS**（就绪、标准扫描、结构校验、stderr 静默、畸形输入、恢复扫描、
  连续 3 次扫描、EXIT、退出码 0）。
- 仓库回归测试 `tests/test_brewtotal_protocol.py`：5/5 PASS（含压缩包、缺文件、
  EOF 退出）。
- 恶意样本实测：2026-10 njrat 样本 → `Malware` / `Neuron:Trojan.Generic` / Trojan；
  同名样本打进 zip → 顶层 `Malware`，`details` 返回内层路径。

## 7. 已知边界

- 只支持 `LOCAL_PATH`；HTTP/共享流式目标需要平台先落盘（或后续扩展 `target.type`）；
- `.rar` 未接入（没有纯 Python 解包库），遇到时按普通字节扫描，返回 `Undetected`；
- 扫描超时是“软超时 + 立即回帧”，平台到点仍会强杀（符合规范 3.3 的判定主体约定）；
- 大文件按 `max_file_size_mb` 截断分析，`sha256` 仍是整文件真实值（与 CLI 口径一致）。

## 8. 2026-12-12 极深档（默认）

平台常驻引擎现在默认 `deep=True`，不再允许平台请求把档位降下来：

- `max_archive_depth` 强制至少 **4**；
- `max_file_size_mb` 强制至少 **512**；
- `enable_heuristics` 强制 **true**；
- 引擎固定为本地 13 引擎（tree/cnn/yara/hashes/packers/enzyme/knn/openset/
  modern/scripts/fpguard/receptor/vision），**不含 sandbox**；
- `cloudmirror.enabled=false`、`cloudmirror.auto_submit=false`、
  `url_feeds.auto_update=false`；不向 `frp-add.com` 或其他外部沙箱发送样本；
- 磁盘缓存关闭、扫描索引关闭、`skip_over_bytes=0`；
- 每次请求日志记录 `max_mb=512 depth=4 heuristics=True cloudmirror=off`。

恢复旧行为（仅供联调）：`python -m dreamav brewtotal --no-deep`。

## 9. 上传包（2026-12-12）

- 上传 ZIP：`D:\brewtotal_upload_final\DreamAV-BrewTotal-deep.zip`
- 大小：**126,776,747 B（120.90 MB）**；瘦身目录 273.39 MB / 907 文件；
- SHA256：`277C96D1527951C2CE8A2A209BF7FE41820F460CE67502039ACEED18CB86C5F4`
- 官方协议：**17/17 PASS**；真实样本 applogrs.dll → `Malware` 100.0；
- 详见 `docs/BREWTOTAL_DEEP_PACKAGE_20261212.md` 与
  `data/reports/brewtotal_deep_package_20261212.json`。

本地 Receptor 是 Unicorn 指令级模拟（不联网）；这里关闭的是 CloudMirror/沙箱
外发，不是把行为模拟一并关掉。若连本地 Receptor 也要关闭，从
`packaging/config.brewtotal.json` 的 `engines.enabled` 去掉 `receptor` 即可。

## 10. 独立扫描专用包（2026-12-12）

另有一个**只含扫描链路**的独立 BrewTotal 包，不含主动防御和恶意网址拦截：

- 入口：`packaging/brewtotal_launcher.py`
- spec：`packaging/dreamav_brewtotal_scanonly.spec`
- 配置：`packaging/config.brewtotal-scanonly.json`
- 收尾/压缩：`packaging/prepare_brewtotal_scanonly.ps1`
- 产物：`D:\brewtotal_scanonly\DreamAV-BrewTotal-scanonly.zip`
  （**135.80 MiB / 142,396,982 B**，SHA256
  `FF6E4BE6848A25A0F75D8932568538DCBEEB8ACA8B50794FCFF0CB13076FFFA1`）
- 不包含：guard/WESP/R0/driver、webhost/GUI、browser-extension、
  URL feed/url_blacklist、CloudMirror/CloudMirror Pro、sandbox、torch。
- 包含：最新引擎 0.27.1、13 个本地扫描引擎、v20+v28、9 分数二级 stack 融合
  （169k GBDT/Extra/deep/DART + 3 个 ECSA ONNX + 191k）、YARA、PEiD、
  hash 名单、7z/UPX 拆包工具。
- 协议冒烟 14/14 PASS；applogrs.dll → Malware，notepad → Benign。
- 详见 `docs/BREWTOTAL_SCANONLY_20261212.md`。

