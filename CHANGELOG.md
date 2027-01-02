# 升级日志

## 未发布（2027-01-02：设置页与界面交互重构、脚本意图规则补全、主动防御 / 信任区 / 引擎设置增强）

- 补全脚本查杀规则，增强静态查杀能力。（由muyuer提供）
- 修复合并残留的 `if intent_detection:NameError` （原先被 `except Exception` 吞掉导致检测名为空）。

- 追加新版扫描页样式，新增：暂停（继续）、断点续扫、当前文件、四种格式导出报告、误报反馈包等本地能力。
- 设置页分组分类、重构，优化操作动线。
- 信任区优化，支持统一管理单文件或目录。
- 搜索面板项目按设置页 DOM 动态生成。

## 2027-01-02（扫描准备再提速：规则树并行遍历、PEiD 解析缓存与索引键复用）

- `dreamav/rules/tree_scan.py`：规则树遍历改为有界线程队列（最多 16 个 worker，`queue.join` 等待子目录发现完成），保持重解析点跳过、manifest/摘要排序语义不变；本机完整规则树（202 目录 / 631 个规则文件）单次扫描约 0.16–0.20s→0.05s。
- `dreamav/packers/peid.py` / `dreamav/scan/engine.py`：解析后的 PEiD 签名表按 db 身份（路径/mtime_ns/size）、名称过滤器和结构版本写入定长二进制派生缓存（非 pickle，表头魔数/长度/CRC 校验、限制条数与字段长度，损坏/截断/尾随自动回退重解析并原子重写）；缓存开启时引擎传入 `data/cache/peid`，关闭缓存时不落盘；同时用 `bytes.find` 跳过精确段优化 `_build_plan`。新进程冷读 userdb 约 0.13s→0.05s（2904 条签名，含重建索引），完整初始化仍受磁盘负载影响。
- `dreamav/scan/engine.py` / `dreamav/gui_web/api.py`：修复增量索引命名空间未绑定规则与模型的问题——引擎首次计算并缓存完整规则/模型/阈值基础命名空间（复用 YARA 已扫描的规则摘要），API 的 `_scan_index_namespace()` 复用它再追加引擎选择与深度；规则/模型更新后旧 clean 索引不再被错误复用，同时避免每次扫描重复读取代码摘要。
- `dreamav/scan/index.py` / `dreamav/gui_web/api.py`：`lookup_batch(..., keys=...)` 支持传入已归一化路径键，缓存命中扫描在 feed 阶段归一化一次并在 record 复用，避免同一路径重复 `abspath/normcase`；20k 合成路径归一化约 28ms，属热路径小优化。
- 新增 `tests/test_scan_rules_namespace_key.py`（6 项）与 `tests/test_peid_disk_cache.py`（3 项）：规则树并行结果与串行逐项一致、索引键参数与异常、命名空间复用/回退/规则摘要传递、PEiD 磁盘缓存跨进程命中/损坏自愈/过滤器与 db 变化失效、缓存扫描每文件仅归一化一次。
验证：相关回归 104 passed（`test_scan*`、`test_peid_disk_cache.py`、`test_hvm_packer_fingerprints.py`、`test_desktop_unicode_assets.py`）；规则树本机基准约 0.16–0.20s→0.05s；PEiD 2904 条签名冷启动约 0.13s→0.05s；未运行恶意样本、驱动、动态沙箱或完整 GUI。

## 2027-01-02（扫描热路径：缓存命中免 Path 往返、明细日志批量缓冲写入）

- `_cached_result` 接受 `str | Path`，增量索引命中时直接把 walker 的 `entry.path` 传入，不再为每个缓存命中构造 `Path` 再 `str()` 转回；热扫描时仍完整保留日志与结果对象。
- 扫描明细日志改为批量缓冲写入：默认攒满 64 行或 64KB 再一次性写入，去掉逐行 `TextIOWrapper.tell()` 引起的刷新/定位开销；固定字段行改用 C 级 `encode_basestring` 转义直接拼接 JSON，字段名、类型与每行一条 JSON 的格式保持不变。扫描启动时重置缓冲，结束/停止时在关闭前 flush；256MB 上限按 UTF-8 字节统计，超限或写入异常只停写日志，不影响扫描。
- 安全结果列表达到 `MAX_SAFE_RESULTS` 后不再为每条 clean 结果反复获取锁；缓存索引查询与 `seen` 归一化路径保持原语义。
- 新增 `tests/test_scan_log_buffer.py`（6 项）：字符串缓存结果路径、日志延迟到关闭才落盘、64 行自动 flush、超限停写、写失败只停日志、端到端扫描日志内容。
验证：新增测试与扫描界面/日志中心/扫描流/准备速度相关回归 68 passed；2 万文件合成热扫描本机基准（机器负载有波动）日志关闭约 0.57s→0.33–0.43s，日志开启约 1.11s→0.52–0.70s，日志仍逐行完整落盘 20,001 条。

## 2027-01-02（扫描索引：借鉴本机火绒紧凑扫描缓存，定长二进制快照加速热索引）

- 本机火绒 6.0.13.5 的 `scancc5.dat` 采用 16 字节头 + 16,687 条×32 字节定长记录（534,000 字节，无完整路径字符串）；只借鉴其「紧凑定长、整块加载」思路，未复制任何代码、规则或数据。DreamAV 的 `ScanIndex` 在 SQLite 旁生成派生快照 `scan_index.sqlite.bin`：64 字节头（魔数/版本/条数/generation/命名空间摘要/CRC32）+ 每条 100 字节（16 字节 BLAKE2b 路径摘要 + 大小 + mtime + 分数 + SHA256），不保存完整路径。
- 热扫描 `open()` 直接校验并整块载入有效快照，不再打开 SQLite；命中查询走内存字典，无需再次执行逐条 SQL 查询。新增 clean 结果时才延迟打开 SQLite，flush 递增 generation 并在关闭时原子重写快照；快照损坏、截断、generation/命名空间不匹配或超过 120,000 条内存上限时自动回退 SQLite 查询，写失败不影响扫描。`describe()` 增加 `memory_index` / `memory_entries` / `snapshot_valid` 诊断字段。
- 新增 `tests/test_scan_index_snapshot.py` 回归：有效快照不触碰 SQLite、损坏/截断回退并自愈、延迟打开 SQLite 与 generation 更新、命名空间切换失效、内存上限回退。
验证：`tests/test_scan_index_snapshot.py` 5 passed；`test_scan_prepare_speed.py` / `test_scan_streaming.py` 31 passed；本机 20,001 条合成索引 `open+lookup_batch` 中位耗时由 0.127s 降至 0.068s（约 -47%），快照 2.0MB 对比 SQLite 6.3MB；索引查询外开销另计，未复制火绒代码或规则。

## 2027-01-02（扫描准备：借鉴火绒按需/分层初始化思路，削减引擎启动隐性开销）

- 情报库启动改为只读构建清单的轻量计数 `IntelStore.scan_counts()`：扫描引擎不再在初始化时调用两次 `status()`（其中一次只是抄 counts，另一次在注册「烛鉴」引擎时重复调用）；`status(include_summary=False)` 可跳过风险软件/行为/启动画像/HIPS 摘要；启动项画像的通配正则改到首次 `lookup_autorun()` 才编译（原 `status()` 仅统计行数也会顺带编译 2600+ 条正则，本机实测单次约 0.36s，已在状态摘要和引擎启动两处白白付出）。
- 引擎按对象类型按需加载：kNN 检索索引（8433 条样本 PCA）改为首次访问 `engine.knn` 时才加载，非 PE 路径条件提前到访问之前，不触发加载；`trusted_signers`（导入含 WinDLL 约 80ms）与 `pefile`（约 30ms）改为真正用到时再导入，`trusted_signers` 的 kernel32/wintrust DLL 与 API 原型声明延迟到首次 catalog 校验；`HashFilter.from_files()` 直接复用 `load_hashes()` 已规范化的集合，不再对 17 万条白名单二次 strip/lower（约 80ms/进程）。
- 新增 `tests/test_scan_startup_lazy.py` 回归：启动画像统计不编译正则、`scan_counts()` 不调用 `status()`、引擎启动不加载 kNN、首次访问才加载且只加载一次、`HashFilter.from_files()` 规范化语义不变、可选后端与 WinDLL 不在导入期加载。
验证：`tests/test_scan_startup_lazy.py` 5 passed；引擎/情报库/签名校验/特征/扫描准备相关回归 58 passed（`test_scan_plans.py` 为既有失败，与本次无关）。

## 2027-01-02（全盘扫描准备再提速：规则树单次扫描与 worker 预载）

- YARA 规则发现、包策略与缓存指纹合并为单次规则树扫描；worker 复用主引擎的规则发现与 PEiD 签名预载，预载数据经临时文件传递，避免 Windows 进程池因大参数串行启动。
- OpenSet 的 ONNX 会话改为首次推理时按需创建；安全日志启动时从尾部回读序号，worker 不再整读历史日志；PEiD 按名称先过滤再解析；安装包工具路径优先查 System32。
- 目录枚举支持排除项即时剪枝，并把跳过的符号链接/NTFS junction 计入扫描完成事件的 walk_stats（reparse_skipped/reparse_dirs/reparse_files）。
验证：tests/test_scan_prepare_speed.py 17 passed；隔离特性树回归 142 passed、15 skipped；cargo test --offline --lib 152 passed；worker 预载扫描流端到端通过且无临时文件残留。

## 2027-01-02（扫描界面：正在扫描的文件与扫描项目面板）

- 扫描时进入聚焦布局：展示「正在进行快速/全盘/自定义扫描…」、已用时间、停止按钮、当前扫描文件、细进度条与已扫描/威胁统计；完成或出错后自动恢复原扫描配置界面。
- 扫描项目网格按真实目标分组：快速扫描为启动项、计划任务、服务与驱动、系统临时目录、临时文件、下载与桌面；全盘为本地磁盘；自定义为所选系统项目与自定义位置；实时显示等待扫描/正在扫描/安全/发现风险/已跳过等状态，支持深色模式与窄屏两列。
- 界面精修：进度条改为 4px 单色滑块（不再整条填满）；项目卡片右侧显示已检查项数，扫描中/风险分别跟随品牌蓝/危险红；字号、图标与间距略放大，窄屏仍保持两列且无截断。
- 深入美化：扫描结果空态/无威胁态改为左侧对齐的紧凑状态卡，消除大块居中留白；项目卡片统一状态圆点（安全绿/扫描蓝/风险红/等待灰），提高数量对比度并加重阶段与计时文本。
- 后端 `WebApi` 新增扫描面板状态与当前文件统计，`poll_events` / `scan_running` 的 `progress` 增量返回 `current` 与 `items`，不改既有 `spec` 与事件契约；`stop_scan` 同步写入“正在停止…”。
验证：`tests/test_scan_board_056.py` 与 8 个 UI 契约测试共 45 passed；`node --check` 与 `py_compile` 通过；Edge headless 1440/760/520 浅深色、威胁/停止/完成状态与精修后截图验证无渐变、投影、毛玻璃、填充块、胶囊或截断/横向溢出。

## 2027-01-02（威胁溯源导出加固、时间线元数据修复与 SSH 隧道防护）

威胁溯源 CSV 导出增加公式注入防护，单案件导出改为唯一文件名与原子替换并返回校验值；时间线 meta 超限时保持合法 JSON，保留关联键并截短最长字段；远程访问巡检新增 sshd PermitTunnel 与 PermitUserEnvironment 风险规则，覆盖全局和 Match 块。
验证：pytest tests/test_timeline.py tests/test_threat_trace.py tests/test_remote_access_guard_081.py 30 passed。

## 2027-01-02（日志中心全来源 Rust 化与安全日志加固）

日志中心 app/security 文本日志改由 Rust 原生解析、筛选，六类日志统一走原生快路径；补齐守卫字段标签、分类映射与 persist 过滤，并修复运行日志分类多出前导点的问题。全局日志搜索覆盖全部六类来源并按时间倒序；安全日志导出对 0/负数/非数字条数安全处理，容忍损坏字节。
验证：cargo test logs:: 4 passed；pytest tests/test_log_center.py 21 passed；安全日志关联回归 54 passed。

## 2027-01-02（日志批量导出与日志中心实用扩展）

- `dreamav/report/log_center.py`：新增 `export_batch()`，可一次选择多个日志来源，沿用关键词/级别/分类/时间/扫描批次筛选；默认生成 ZIP（每源独立 TXT/JSON/CSV 文件 + `manifest.json` 记录条数、字节数与各文件 SHA-256），也可合并为单文件（CSV/JSON 带来源列，TXT 按来源分节）；写入采用临时文件原子替换，空结果/未知来源直接拒绝。
- 导出校验与记录：单条与批量导出结果均新增 `sha256`、`bytes`、`generated_at`；导出目录维护最近 30 条 `export_history.json`，`export_history()` 仅返回仍位于导出目录内的文件记录，损坏或被外部篡改时安全降级为空。
- `dreamav/gui_web/api.py`、`dreamav/gui_web/server.py`：新增 `log_export_batch` 与 `log_export_history` 接口并加入白名单。
- 日志中心 WebUI：新增“批量导出”弹窗（多选来源、全选/清空、TXT/JSON/CSV、ZIP 或合并单文件、最近导出列表与路径复制）；单条导出新增 TXT/JSON/CSV 格式选择和 SHA-256 校验值展示/复制；新增日志显示顺序切换（最新在前/最早在前，复制同步当前顺序，导出保持时间升序）。
验证：`tests/test_log_center.py` 新增批量 ZIP/manifest/合并导出、导出记录与校验值、WebUI 接线用例；`pytest tests/test_log_center.py tests/test_system_events_lifecycle.py -q` 28 passed；`node --check log_center.js` 通过；`packaging/bundle_webui.py` 构建验证通过。

## 2027-01-02（Anvil-SAMS 第三轮：脚本预筛、ELF/下载器信号与 PEiD 快解析）

- `dreamav/scan/sams.py`：新增 `cached_literal_matcher()` 共享按后端代数/字面量表缓存的 `LiteralMatcher`，统一各扫描入口的懒加载与线程安全；非法输入/后端不可用返回 `None`。
- `dreamav/scan/script_intent.py`：`_prefilter_hit` 对 ≥32KB 文本改 SAMS 一次扫描 130+ 预筛词（保留 `^` 去转义与额外词检查，编码用 `surrogatepass` 防代理项拼接假命中），不可用回退旧循环；512KB 无命中文本 24.8→1.25ms（约 20×），结果与旧实现逐项一致。
- `dreamav/scan/formats.py`：ELF 强特征与 loader 特征合并一次 SAMS 扫描（截断重搜/超限回退旧循环）；4MB ELF 特征扫描 41.3→6.8ms（约 6×），命中列表顺序不变。
- `dreamav/scan/downloader.py`：下载 API/执行链/落地路径/白域名合并 SAMS 扫描；`_strings_lower` 无 NUL 数据跳过 UTF-16 正则，4MB ASCII 文本 78.2→7.1ms（约 11×），`evaluate_downloader` 与回退路径结果一致。
- `dreamav/scan/pyscan.py`：`_strings` 无 NUL 数据跳过 UTF-16 正则，输出与旧实现一致。
- `dreamav/packers/peid.py`：userdb 逐行三键改字符串切分解析（非 ASCII `ep_only` 回退原正则），5591 条签名重解析 68→37ms（约 1.8×），输出逐项一致。
验证：`tests/test_sams_deep_integration.py` 新增 7 项共 14 passed；SAMS/脚本/格式/特征/引擎/模型关联回归 424 passed；`compileall` 通过。

## 2027-01-02（Anvil-SAMS 深度接入：PEiD 懒加载、PE 关键字与脚本信号）

- `dreamav/scan/sams.py`：新增 `LiteralMatcher` 精确字面量多模式封装与 `backend_generation()` 缓存代数；`LiteralMatcher` 异常构造安全析构。
- `dreamav/packers/peid.py`：SAMS 与 AC 自动机改首次 `scan()` 懒加载（`match_at` 不再构建）；SAMS 命中截断时按 total 精确重搜，超过 65536 回退 AC，修复截断排序漏命中；`_parse_tokens` 改 token 校验 + `bytes.fromhex`，签名解析 232.5→55.6ms；缓存清理时关闭 SAMS 句柄。
- `dreamav/features/pe_features.py`：48 个 PE 关键字优先走 SAMS `LiteralMatcher`，命中超容量/异常/禁用自动回退 numpy/AC；4MB 样本 20.70→8.17ms（2.53×），`notepad.exe` 2.33→1.20ms（1.95×），3.7MB `ntfs.sys` 19.62→14.48ms（1.35×），集合与旧实现逐项一致。
- `dreamav/scan/pyscan.py`：`HIGH_STRINGS`/`JS_HIGH_STRINGS` 改 SAMS 一次扫描 + 字节边界校验，回退旧正则；860KB 文本 319→16.2ms（19.7×）/199→26.3ms（7.6×），`scan_script_blob` 结果一致。
- `dreamav/models/ecsa_onnx.py`、`stack_fusion.py`：新增 `predict_tokens_batch`/`predict_batch` 并接入 StackFusion 批量；实测 CPU 原生 batch 更慢（16 条 185.1ms vs 逐条 113.6ms），CPU 自动逐条、仅 GPU/NPU 合并 batch，CPU 批量接口 162.3 vs 169.4ms、最大差 0。
- 质量：未改生产融合权重，不宣称真实检出/误报变化；`tools/test_peid_parity.py` 可比对 510/510 PASS（文件数 258<300 仅触发工具旧门槛提示）。
验证：`tests/test_sams_deep_integration.py` 新增 7 项，模型/PEiD/SAMS/脚本/特征/引擎关联测试 159 passed；`PeidMatcher` 冷构建 436.8→147.8ms，131KB 预热 `scan` 2.15ms；SAMS 构建 32.4ms 懒加载。

## 2027-01-02（模型推理热路径、批量融合与 Anvil-SAMS 自检）

- `dreamav/models/inference_worker.py`：大 ndarray 改紧凑 base64 协议并兼容旧列表/旧客户端；客户端缓存已加载模型，重启后自动重载重试一次。
- `dreamav/models/cnn.py`：`encode_bytes` 对齐 stride 时直接从原字节首尾取样；`MalConvOnnx` 分段稳定 sigmoid 并记录 provider。`tree.py` 复用线程局部特征提取器、连续 float32 输入零拷贝。`ecsa_onnx.py` 缓存输入名、新增 `predict_tokens`、默认 CPU provider（`DREAMAV_ECSA_PROVIDER` 可覆盖）。
- `dreamav/models/stack_fusion.py`：向量化 `_postprocess` 并新增 `predict_batch`，整批每个 booster 只推理一次；`stage2.py` 缺失内容特征时置 `content/error`、内容与 PE 均缺失返回 `None`，批量推理统一单线程 LightGBM。
- `dreamav/models/fusion.py`：非有限分数按缺失清洗并裁剪到 [0,1]，新增 `calibrate_probability` 与可选 `cnn_temperature/cnn_bias`（默认不变）。`metrics.py`：NumPy 混淆矩阵、低 FPR 阈值、ECE/Brier/bootstrap 与空输入/单类安全处理。`ecsa_v2.py`/`ecsa_v3.py`/`seq_attn.py`/`seq_attn_v2.py` 新增 `pos_ids` buffer、向量化统计与 `predict_proba`；`acceleration.py` 缓存磁盘 provider 偏好并复用 OpenVINO 探测。
- `dreamav/scan/sams.py`：新增带半字节通配的 ABI `selftest()`；显式 `DREAMAV_SAMS_DLL` 指向缺失路径时不再回退内置 DLL，禁用值直接关闭，环境变量变化自动重探。
- 质量复核：离线 30,532 行（阈值 0.75）当前 0.8×tree+0.2×cnn TPR 0.980256/FP 35，单树 TPR 0.987157/FP 54；CNN 温度/偏置网格仅边际变化（如 TPR 0.98044/FP 34），未改生产融合权重。
验证：`pytest tests/test_models_quality_round.py` 21 passed，模型/引擎/SAMS 关联测试 98 passed；Worker 50 次 run 0.1706ms/次、51 次请求（基线 0.234ms/101 次）；metrics evaluate 30k 样本 30.6ms（基线 47.6ms）；StackFusion 真实 booster 64 行批量 20.89ms vs 逐条 82.79ms（3.96×，最大差 2.8e-16）；Stage2 64/512/2048 行加速 6.05×/8.12×/6.86×（最大差 1.1e-16）；SAMS selftest ok、禁用/缺失路径语义通过；`compileall` 通过。

## 2027-01-02（脚本意图引擎重度混淆还原与 HTML 内联脚本扩面）

- `dreamav/scan/script_intent.py`：新增 VBScript/JScript 整数表达式求值（`&H`/`0x`、算术与位运算）、JS 模板字面量、`[...s]`/`Array.from(s)` 字符数组、`.map(c => String.fromCharCode(c.charCodeAt(0)^k))` 字符变换、`Buffer.from(...,'base64').toString()`、`new Function(...)`、`setTimeout/setInterval` 字符串载荷与 Node.js `child_process` 执行还原；动态求值 `CreateObject/ActiveXObject` 的 ProgID 拼接（`"WScript"+".Shell"` 等），补 VBS `Execute(...)` 括号形式与 `Chr(算术)`；PowerShell 新增 `.ToCharArray() | ForEach-Object/% { [char]($_ -bxor k) }`、`.ForEach({...})` 字符流 XOR 还原、`MemoryStream/GZipStream/DeflateStream/StreamReader` 别名链与 `.ReadToEnd()` 静态跟踪，并修复 `[ScriptBlock]::Create` 外层括号/命名空间前缀与括号内管道的语句误拆。
- `dreamav/scan/formats.py`：HTML/HTA 内嵌脚本提取新增 `on*` 事件属性（含 HTML 实体解码）和 `javascript:`/`vbscript:` 链接，交脚本意图引擎判定；普通表单事件、`javascript:void(0)` 等良性页面保持不报。
- `tests/test_script_intent.py`：新增模板/spread/map/Buffer/Function/settimeout/动态 ProgID/Node、PS XOR 字符流与 gzip 压缩流、HTML 事件属性与脚本链接等回归及良性对照。
验证：`pytest tests/test_script_intent.py -q` 181 passed；脚本/格式/分类 11 个测试文件 350 passed、2 skipped；`compileall -q dreamav\scan` 通过；`D:\CMD.bat.infected` 保持 malicious 0.8245；系统 PowerShell 目录 79 个脚本 0 非 clean。

## 2027-01-02（烛龙 DNA 家族库 第 22 轮）

- `tools/import_online_yara_dna.py`：评估近期许可兼容的 YARA 仓库，新增 DetectionLab（MIT，mustafaemre-re/detection-lab）、Raimurokko（CC0-1.0 检测规则，raimurokko/macos-threat-tracking）、PackClient（MIT，ivanimmanuel-dev/PackClient）、AndroidYara（DRL 1.1，tajapps/android-yara-rules）四个来源映射；DetectionLab 按 `yara/` 单文件家族聚合（BLOATDROP、FAKEHELLO、SALAT、VSSGIT、XORTOR、POLYDROP，短字面量规则由门槛过滤）；Raimurokko 只取 2026-08 Cloudflare ClickFix 活动规则并跳过 yarahub 副本；PackClient 将 Core 与 Launcher 标记聚合为 ModularRAT；AndroidYara 仅取 `rules/` 下具名 Android 家族目录、跳过 `packs/` 合并包与未映射目录；Foundry KeyDis 因背景过滤后仅 3 片段未入库，Webspec 通用 JS/DOM API 规则、EarthLamia 通用 .NET 类名字符串、Pushpendra 的 Malpedia 快照及无明确许可仓库不纳入。
- `data/cobra/dna.json`：从 857 家族 / 160409 片段扩至 **880 家族 / 160558 片段**；新增 23 个种子家族 / 149 片段：`AndroidYara.AccWatcher`、`AndroidYara.AryanAppStore`、`AndroidYara.BasBanke`、`AndroidYara.FoxRemote`、`AndroidYara.GhostBat`、`AndroidYara.GigaBud`、`AndroidYara.KIODropper`、`AndroidYara.NetAxiom`、`AndroidYara.NFCRelay`、`AndroidYara.Octo`、`AndroidYara.RatHat`、`AndroidYara.Remo`、`AndroidYara.RootRemote`、`AndroidYara.ShellVPNInstaller`、`AndroidYara.SpyNote`、`AndroidYara.TwinGuard`、`AndroidYara.UltraMob`、`AndroidYara.Ykauyu`、`DetectionLab.BLOATDROP`、`DetectionLab.FAKEHELLO`、`DetectionLab.SALAT`、`PackClient.ModularRAT`、`Raimurokko.ClickFixCloudflare2026`。
- 许可与来源：`data/cobra/licenses/` 新增 4 份许可全文（MIT-DetectionLab、MIT-PackClient、CC0-1.0-Raimurokko、DRL-1.1-AndroidYara），`data/cobra/THIRD_PARTY_NOTICES.md` 追加 4 个入库来源的署名、筛选范围与修改说明。
- `tests/test_import_online_yara_dna.py`：新增第 22 轮来源映射、按家族聚合、跳过未映射/合并包/副本规则及来源元数据完整性测试。
验证：`pytest tests/test_import_online_yara_dna.py -q` 7 passed；`test_cobra_engine.py test_cobra_stream.py` 关联回归 23 passed；`DNADatabase` 成功加载 881 个家族（含内置 EICAR）且新增 23 个家族全部可索引；`data/dataset/test/white` 全量 14,907 个白样本 DNA 扫描 0 命中（102.64s）。

## 2027-01-02（相对 RootDirectory 打开原始设备路径解析与拦截）

- 修复 `NtCreateFile` / `NtOpenFile` 使用相对 `ObjectName` + `RootDirectory` 打开原始磁盘/卷时漏跟踪的问题：`ExtractRawDeviceFromObjectAttributes` 在没有绝对前缀时查询根目录对象名并拼接解析；识别 `\??` 实际返回的 `\Sessions\<n>\DosDevices\<luid>` 形态并归一化为 `\??`，同时覆盖 `\GLOBAL??` / `\DosDevices` 根句柄；打开成功后若带 RootDirectory 仍无法得到路径，再按新句柄对象名补充识别。
- `ExtractFilePathFromObjectAttributes` 同步解析相对路径的根目录，使通过目录句柄 + 相对文件名写入启动项、计划任务或 EFI 引导目录时仍能得到完整路径并进入敏感启动写入判定；绝对路径保持原有快速路径。
- 新增可选的根对象名解析辅助函数与 `\Global??\` 前缀识别；把 `__try` 访问拆到无 C++ 析构对象的辅助函数，避免 MSVC C2712。
- 原生探针新增 `reldevicewrite`：打开 `\??` 目录句柄，以 `RootDirectory` + 相对 `HarddiskDreamAVProbe*` 对象名调用 `ntdll!NtCreateFile` 指向临时文件别名，验证相对打开被 `device_open` 规则阻断；不触碰真实磁盘。
验证：原生 Release 重建成功（DLL 451,072 字节，SHA-256 `1FC2DC4AE32A527701082DEF8FB9D0CAC7262F2A962955D434722DD07435F5C1`；probe 213,504 字节，SHA-256 `BC78D245F8F5B0830122E4A77B2D7D21C47B76BA8B6A2397431CC302FAF34E30`）；25 个主动防御相关回归文件 `1150 passed, 3 subtests passed`。

## 2027-01-02（界面美化：Aesthetic 11.2 第五十一轮）

- 弹窗与浮层统一去重投影：命令面板、通用弹窗、确认框、日志存储、Toast、窗口 / 侧栏浮层、规则编辑弹窗、首次向导壳体和当前步骤按钮全部 `box-shadow:none`，直接浮在页面上的 Toast / 浮层改用更清晰的 1px 细线边框。
- 确认框去掉 36px 图标底块与灰底正文盒，改 22px 纯图标 + 透明正文；日志存储弹窗去掉灰底用量卡、图标方块与预设浅蓝填充，预设选中改白底蓝框，并修复 520px 窄窗下弹窗左侧被导航栏遮挡的问题（打开时抬升侧栏层叠上下文）。
- 命令面板选中项由整行浅蓝填充改为左侧 2px 品牌蓝指示线 + 品牌蓝标题，页脚与 Esc 键帽去灰底；首次向导第 1 步特性灰底大块改透明两栏细线列表、第 2 步清单与密码区去灰盒、方法与模式卡图标去底块、选中卡去掉双层轮廓；预案动作选中项改白底语义边框。
- `dreamav/gui_web/webui/beauty.css` 末尾追加 Aesthetic 11.2（51.1–51.6，文件 29096 → 29373 行）；未改 HTML / JS / 后端 / 版本号，保留全部控件 ID / 事件 / 文案 / 悬停提示，无安全评分、无“防护体检”。
验证：弹窗 / 浮层探针（1440 浅 / 深、760、520 浅 / 深共 36 组状态）渐变 / 投影 / 毛玻璃 / 透明描边圆角块 / outline 叠层 / 灰底圆角块均 0，非白填色仅为主操作按钮；全部 `docW == vw`；520px 日志弹窗居中无裁切；主视图 22 视图复扫渐变 / 投影 / 描边块仍 0；9 个 UI 回归测试 `42 passed in 6.90s`；截图归档 `data/reports/ui_round51_polish/`。

## 2027-01-02（复制原始设备句柄跟踪与 NtDuplicateObject 钩子）

- 修复复制原始磁盘/卷句柄绕过跟踪的问题：新增 `NtDuplicateObject` 可选钩子（同时覆盖经其实现的 `DuplicateHandle`），在源句柄属于当前进程且为已跟踪原始设备时，把规范化设备路径继承到同进程目标句柄；`DUPLICATE_CLOSE_SOURCE` 成功时同步移除源句柄记录，非当前进程或普通句柄保持直通。
- 通过复制句柄后再调用 `WriteFile`、`NtWriteFile`、`NtWriteFileGather`、`NtCreateSection` 或 `NtCreateSectionEx` 的路径不再绕过原始设备写入/可写映射拦截；无跟踪原始设备时钩子直接快速放行，避免给常规句柄复制增加额外查询开销。
- 原生探针新增 `dupdevicewrite`：对临时 `Harddisk*` 别名映射的 4KB 临时文件打开原始句柄，经 `DuplicateHandle` 复制后仅对复制句柄执行 `WriteFile`，验证复制句柄仍被跟踪并阻断，不触碰真实磁盘。
- 补充原生端到端回归用例，断言 `WriteFile` 命中 `device_write` 阻断规则、事件保留 `file_path` 与写入大小。
验证：原生 Release 重建成功（DLL 448,000 字节，SHA-256 `D73E09E749AFEF855E3ED94B76D2F0819B7AD52E30F4476B1210AC53598FB10F`；probe 212,480 字节，SHA-256 `4CB0EE4E59AED68C078942DD8E4A874AC94B7C666C034C93B70E7AE1B11267EB`）；25 个主动防御相关回归文件 `1148 passed, 3 subtests passed`。

## 2027-01-02（NtCreateSectionEx 拦截与 Rust 路径匹配 ASCII 快路径）

- 原生把 `NtCreateSection` 的原始磁盘/卷可写映射检测抽为共享判定，并新增 `NtCreateSectionEx` 可选钩子；通过 `NtCreateSectionEx`（含经其进入的 `CreateFileMapping2` 路径）对已跟踪原始设备句柄建立可写映射时同样上报 `section` 事件并阻断，普通映射保持直通。
- Python `api_guard.py` 与 Rust `apiguard.rs` 同步新增 `NtCreateSectionEx` / `ZwCreateSectionEx` 别名（`section` / `memory`）及 `supported_api_names` 注册，确保原生事件不被归一化成通用 `call` 而漏匹配 `section_rawdisk_write`。
- Rust API 规则路径匹配新增 ASCII 字节快路径：规则与输入均为 ASCII 时直接在字节切片上做大小写不敏感通配匹配，不再为每条候选规则每次分配 `Vec<char>`；非 ASCII 路径回退原 Unicode 匹配，新增快慢路径等价单测。
- 原生探针新增 `ntsectionex`：使用临时 `Harddisk*` 别名映射到 4KB 临时文件并直调 `ntdll!NtCreateSectionEx` 验证拦截，不触碰真实磁盘；补充原生端到端、规则包与 Python/Rust parity 用例。
验证：原生 Release 重建成功（DLL 446,976 字节，SHA-256 `1ED35222F0CE4D938E00D9610C8C6E725E8A593A81FCB75509C8BC72091C9EA6`；probe 211,968 字节，SHA-256 `283BBBD411D93C9D07A43221E5915092FC46D63EB94975D69C3B86C1992969C7`）；25 个主动防御相关回归文件 `1147 passed, 3 subtests passed`（含原生 Hook 25 passed）；`cargo test --offline --lib` 147 passed，Release 构建并部署 `dreamav_core.dll`（4,791,296 字节，SHA-256 `ECE7D50F95F1AFE38326F342E10D8D581129F2F35D398E41D5BCF577E20481F8`）。

## 2027-01-02（卷锁定/卸载 FSCTL 拦截与 NtFsControlFile 钩子）

- 原生新增 `NtFsControlFile` 可选钩子，拦截 `FSCTL_LOCK_VOLUME`（0x00090018）与 `FSCTL_DISMOUNT_VOLUME`（0x00090020），同时把这两个卷控制码加入 `DeviceIoControl` / `NtDeviceIoControlFile` 的破坏性控制码判定；常量按 Windows SDK `winioctl.h` 核实。
- 内置 API 规则新增 `ioctl_lock_volume_untrusted` 与 `ioctl_dismount_volume_untrusted`（critical / block），仅阻断 Windows/Program Files 之外进程的强制锁卷/卸载卷行为，并纳入 `ioctl_` 同步硬阻断前缀，monitor 模式同样强制阻断。
- Python `api_guard.py` 与 Rust `apiguard.rs` 的破坏性控制码集合同步扩展，`file_tamper_abuse` 检测与中文告警说明保持一致；补充 Python/Rust parity、规则包与启动链硬阻断回归用例。
- 探针新增 `ntfslock` / `ntfsdismount`（使用无效句柄调用 `NtFsControlFile`，仅在钩子阻断时返回访问拒绝，不会操作真实卷）。
验证：原生 Release 重建成功（DLL 446,464 字节，probe 211,456 字节）；25 个主动防御相关回归文件 `1145 passed, 3 subtests passed`（含原生 Hook 24 passed）；Rust `cargo test --offline --lib` 146 passed（apiguard 13），Release 构建并部署 `dreamav_core.dll`。

## 2027-01-02（NT 嵌套原始设备路径与 NtWriteFileGather 写盘拦截）

- 修复原生原始设备路径提取拒绝含反斜杠路径的绕过：现在识别并规范化 `\Device\Harddisk0\DR0`、`\??\Harddisk0\DR0`、`\\.\GLOBALROOT\Device\Harddisk0\Partition1` 等 NT 原始磁盘/分区设备，纳入打开与写入跟踪；普通 `\Device\HarddiskVolume3\Windows\...` 文件命名空间路径仍走快速放行；Python/Rust 原始设备识别同步支持 `PartitionN` 虚拟分区设备。
- 原生新增 `NtWriteFileGather` 可选钩子：对已跟踪原始磁盘/卷句柄的分散/聚集写入在调用前评估 `device_write`（携带写入字节数），规则阻断返回访问拒绝；普通文件与未打开原始设备的进程保持快速直通。
- 探针新增 `rawntopen` / `rawntpart`（不存在的 `Harddisk9999\DR9999`、`Harddisk9999\Partition9999` 合成路径，验证打开拦截且不解析真实磁盘）与 `ntwritegather`（临时 `Harddisk*` 别名安全验证分散写入拦截）。
- 补充 Python/Rust 检测 parity、内置规则与原生端到端回归用例，覆盖 `HarddiskN\DRn`、`HarddiskN\PartitionN` 与 `NtWriteFileGather`。
验证：原生 Release 重建成功（DLL 445,440 字节，probe 210,944 字节）；24 个主动防御相关回归文件 `1081 passed, 3 subtests passed`（含原生 Hook 24 passed）；Rust `cargo test --offline --lib` 146 passed（apiguard 13），Release 构建并部署 `dreamav_core.dll`。

## 2027-01-02（界面美化：Aesthetic 11.1 第五十轮）

- 主动防御 › 病毒防御的「定向阻断检测器」折叠条去掉描边圆角框，改透明行 + 品牌蓝文字与 1px 细下划线，展开时复选框列表与卡片标签左对齐；文件保护自保护提醒去掉描边圆角框，改透明底 + 左侧 2px 警示细线。
- 网络控制两条整行描边条改为透明文字控件：「展开 IP / 域名 / 端口规则」为居中品牌蓝文字操作，「查看 WFP 规则」为顶部 1px 细线的透明折叠行，展开预览区去框去白底；选中模式卡去浅蓝填充改白底 + 品牌蓝细框。
- 主动防御 › 网络 / ETW 清掉工具条与搜索框微阴影，「当前连接」统计格去浅蓝填充与其余 4 格统一为细线框 + 品牌蓝数字；设置与关于当前选中项去浅蓝填充改白底 + 1px 品牌蓝边框 + 蓝点。
- `dreamav/gui_web/webui/beauty.css` 末尾追加 Aesthetic 11.1（50.1–50.6，文件 28918 → 29096 行）；未改 `index.html`、`app.js`、后端与版本号，保留全部控件 ID/事件/文案/悬停提示，无安全评分、无“防护体检”。
验证：22 视图浅色扫描渐变 / 投影 / 描边透明圆角条均 0，剩余胶囊全为开关轨道、非白填色全为 suite 主操作按钮；定向探针（1440 浅/深、1120、760、520 共 35 组状态）`docW == vw`、横向溢出 0、安全评分 / 防护体检 0；22 视图 × 浅/深色 44 次巡检异常 0；第四十八轮概览 / AI 布局重跑未回退；9 个 UI 回归测试 42 passed in 9.64s；截图归档 `data/reports/ui_round50_polish/`。

## 2027-01-02（原始磁盘可写内存映射拦截与 Rust 规则热路径优化）

- 原生 `NtCreateSection` 钩子新增原始磁盘/卷可写映射拦截：对已跟踪的原始设备句柄且 `SectionPageProtection` 为可写/写时复制保护时上报 `section` 事件（携带 `file_path`），规则阻断返回访问拒绝；普通匿名/可执行节映射保持原快速路径。
- 内置规则新增 `section_rawdisk_write`（critical / block）并纳入同步硬阻断前缀，覆盖 `\\.\PhysicalDriveN`、`\Device\Harddisk*`、`*Volume*` 与 `\\.\C:` 盘符原始卷的可写内存映射，绕开 `WriteFile` 写盘钩子的路径同样被阻断。
- 修复 Python/Rust 原始设备路径识别：支持 `\\.\C:` 盘符卷及 `\\?\` / `\??\` / `GlobalRoot\Device\` 前缀，识别 `HarddiskN\DRn`，同时不再把 `\Device\HarddiskVolumeN\Windows\...` 普通文件命名空间路径误报为原始设备；API 守卫同步新增“原始磁盘设备内存映射写入”检测说明。
- Rust API 规则热路径优化：`evaluate` 候选规则去重从 `O(n²)` 的 `Vec::contains` 改为 `sort_unstable + dedup`；路径规则归一化去掉中间 `Vec<char>` 分配；新增重叠 API/操作索引去重单测。
- 原生探针新增 `devmapwrite`：将临时 `Harddisk*` 设备别名映射到 4KB 临时文件并调用 `CreateFileMappingW(PAGE_READWRITE)` 验证映射拦截，不触碰真实磁盘；同步更新内核规则包扩容后的 441 条预算断言。
验证：原生 Release 重建成功；24 个主动防御相关回归文件 `1077 passed, 3 subtests passed`（含原生 Hook 21 passed）；`cargo test --offline --lib` 146 passed（apiguard 13、apirules 5），Rust Release 构建并部署 `dreamav_core.dll`。

## 2027-01-02（原生 API Hook 原始磁盘/卷直接写入拦截）

- 原生 Hook 新增 `WriteFile` / `NtWriteFile` 同步钩子，对已打开的原始磁盘/卷句柄在写入前复核对象身份并上报 `device_write`（携带写入字节数），阻断时返回访问拒绝；普通文件写入不拦截，句柄复用不误报；同时识别 `\\.\C:` 这类盘符原始卷设备。
- API 守卫新增 `device_write` 操作族，以及原始磁盘、原始卷（含盘符原始卷的写入打开、可疑读取、直接写入）、卷影副本内置阻断规则，并补充“原始磁盘设备直接写入”等中文告警说明；系统/Program Files 进程不受原始磁盘/卷规则影响；Rust 核心同步归一化、本地操作放行与 `file_tamper_abuse` 描述，重建并部署 `dreamav_core.dll`。
- 修复主程序内置 API 防御两处遗漏：`device_write` 补入可评估操作集合；硬阻断前缀改为覆盖 `device_rawdisk_write`、`device_rawvolume_drive_write`、`device_volume_write`、`device_harddiskvolume_write`、`device_vss_write` 等规则，monitor 模式下同步命中也可强制阻断。
- 探针新增 `devicewrite` / `ntdevicewrite`（将临时 `Harddisk*` 设备别名映射到只读临时文件验证 Win32 与 ntdll 直调写入拦截）及 `rawdriveopen`（仅在阻断规则下以 0 访问权限验证 `\\.\C:` 打不开），不触碰真实磁盘。
验证：原生 Release 重建成功；`pytest tests/test_native_api_hook.py -q` 20 passed；主动防御 11 个相关回归文件 718 passed、3 subtests；Rust `cargo test --offline --lib` 145 passed（apiguard 13 passed），Release 构建并部署成功。

## 2027-01-02（烛龙 DNA 库扩容：钱包窃取、窃密木马、AI/安卓 TV 盒子与后门）

- `tools/import_online_yara_dna.py`：评估 11 个许可兼容的近期 YARA 仓库，新增 DrainerKits（MIT）、BunRunner（MIT）、CrispWorkerRig（CC BY 4.0）、ClickFixWP（MIT）、SilentNet（MIT）、IT5101（MIT）、ThreatFlux（MIT）、BitAutopsy（CC0-1.0）、C3rb（Unlicense）等来源映射；FACFatura 与 PuttyPatrol 经背景过滤后不足 4 片段未入库。钱包窃取套件按规则前缀合并多规则（通用行为/狩猎/关联诈骗规则跳过）；CrispWorkerRig、SilentNet、BunRunner、IT5101 等多组件规则按家族聚合；ClickFixWP 只取 WMIscpu 二阶段投递链，跳过仅含正则/base64 的加载器规则；FACFatura 跳过通用 ScreenConnect 规则以免误报合法远控；ThreatFlux 只取 DDE Token Stealer，跳过依赖标准 Inno Setup 字符串的伪装规则；BitAutopsy 导入前剔除 `$generic_*` 通用 API/注册表键，仅保留 RAT 专有字面量。
- `data/cobra/dna.json`：从 843 家族 / 160181 片段扩至 **857 家族 / 160409 片段**；新增 14 个种子家族 / 228 片段：`DrainerKits.AngelDrainer`、`DrainerKits.InfernoReloaded`、`DrainerKits.MSDrainer`、`DrainerKits.TronAmlCheck`、`C3rb.RisePro`、`BitAutopsy.PythonNetRAT`、`BunRunner.RunnerStealer`、`CrispWorkerRig.WPBackdoor`、`ClickFixWP.WMIscpu`、`SilentNet.Trojan`、`IT5101.DomainBackup`、`IT5101.NetService`、`IT5101.WsyDev`、`ThreatFlux.DDE`。
- 许可与来源：`data/cobra/licenses/` 新增 9 份许可全文，`data/cobra/THIRD_PARTY_NOTICES.md` 追加 9 个入库来源的署名、筛选范围与修改说明。
- `tests/test_import_online_yara_dna.py`：新增第 21 轮来源映射、跳过低质量规则、BitAutopsy `$generic_*` 剔除及来源元数据完整性测试。
验证：`pytest tests/test_import_online_yara_dna.py -q` 6 passed；`test_cobra_engine.py test_cobra_stream.py` 关联回归 29 passed；`DNADatabase` 成功加载 858 个家族（含内置 EICAR）且新增 14 个家族全部可索引。

## 2027-01-02（界面美化：Aesthetic 11.0 第四十九轮）

- 主动防御所有子页（病毒防御 / 驱动后端 / 网络 · ETW / 规则中心）：待处理事件与事件都为空时，961px 及以上与概览一致并排为两张 584×48px（1120px 为 493×48px）卡片，事件空卡「暂无事件 / 清空事件」右对齐，待处理计数去灰底胶囊改为普通数字；≤960px 仍保持原 flex 单列。
- 驱动后端 `#backend-hint` 与 `#guard-decoy-root` 去灰底圆角盒（改透明 + 左侧 2px 细线 / 普通文本）；规则中心「新增 / 测试规则」折叠块与 14 个规则分组标题去灰底圆角条，改为品牌蓝文字与 1px 细线分隔清单；AI 配置助手初始引导文字去掉描边圆角框，有真实对话时自动恢复。
- `dreamav/gui_web/webui/beauty.css` 末尾追加 Aesthetic 11.0（49.1–49.4，文件 28760 → 28918 行）；未改 `index.html`、`app.js`、后端与版本号，保留全部控件 ID/事件/文案/悬停提示，无安全评分、无“防护体检”。
验证：22 视图 × 浅/深色 44 次全量巡检异常 0、无横向溢出 / 安全评分 / 防护体检；定向探针（1440 浅/深、1120、760、520 共 42 组状态）全部通过，概览与 AI 顶部重跑第四十八轮验证未回退；规则编辑块展开态与 520px 展开无溢出；9 个 UI 回归测试 42 passed in 8.70s；截图归档 `data/reports/ui_round49_polish/`。

## 2027-01-02（界面美化：Aesthetic 10.9 第四十八轮）

- 主动防御概览：待处理事件与事件都为空时，在 961px 及以上并排为两张 584×48px 卡片（左卡标题 / 计数、右卡筛选 / 暂无事件 / 清空事件左右对齐），不再纵向堆叠两条细长空栏；任一卡片有内容或窄窗（≤960px）时自动回到原单列布局，“更多状态与访问保护”展开态与其余标签不受影响。
- AI 配置助手：≥1120px 把两个开关与温度 / 最大输出 / 超时收进同一行 5 栏（1440 列宽 352/352/126/126/126px），AI 卡片高度 992 → 954px；≤560px 连接状态与可配置范围改为标签在上、内容在下，值区 290 → 368px。
- `dreamav/gui_web/webui/beauty.css` 末尾追加 Aesthetic 10.9（48.1–48.5，文件 28641 → 28760 行）；未改 `index.html`、`app.js`、后端与版本号，保留全部控件 ID/事件/文案/悬停提示，无安全评分、无“防护体检”。
验证：22 视图 × 760/520px 44 张窄窗巡检无横向溢出；22 视图 × 浅/深色 44 次全量巡检异常 0、无安全评分 / 防护体检文本；定向探针（1440 浅/深、1120、760、520）与展开态 / 标签切换 / 有内容回退全部通过；9 个 UI 回归测试 42 passed in 7.46s；截图归档 `data/reports/ui_round48_polish/`。

## 2027-01-02（界面美化：Aesthetic 10.8 第四十七轮）

- 信任区与隔离区：五张独立统计卡合并为一条 1px 细线分段带；信任清单改连续细线白卡（行高 53px、哈希标题等宽、隐藏重复“仅哈希”副行、加载更多去灰底）；隔离清单同款连续行与空态圆角统一；窄窗统计带 3 / 2 列补满、信任筛选条分组与行内不换行。
- 文件指纹校验页版心 1040px → 1180px 与其他页面统一；复核命令面板、日志存储弹窗、添加信任弹窗与首次向导前两步无破版。
- `dreamav/gui_web/webui/beauty.css` 末尾追加 Aesthetic 10.8（47.1–47.7，文件 28315 → 28641 行）；未改 `index.html`、`app.js`、后端与版本号，保留全部控件 ID/事件/文案/悬停提示，无安全评分、无“防护体检”。
验证：22 视图 × 浅/深色共 44 张巡检 grayBoxes/grads/shadows 全 0、无横向溢出；12 张定向探针（1440 浅/深、760/520）灰底 0、`hasScoreText=False`；9 个 UI 回归测试 42 passed in 7.29s；截图归档 `data/reports/ui_round47_polish/`。

## 2027-01-01（脚本意图引擎扩面与 scan 包清理）

- `dreamav/scan/script_intent.py`：路径归一化（环境变量/长路径/通配符）与关键系统目录、安全目录、事件日志、注册表蜂群及敏感持久化键判定；新增删除类证据统一记账。批处理补齐 `net`、`for /f` 递归、`wmic process/service`、`taskkill /fi`、防火墙关闭、事件日志清除、BitLocker、`fsutil`、计划任务安全项删除与载荷解析、`certutil/curl/msiexec` 下载、`icacls/takeown` 关键路径 ACL/所有权篡改；PowerShell 重写 here-string、分号多语句、静态字符串/字符/拼接/Base64 变量求值、IEX 与 `[ScriptBlock]::Create` 载荷还原、隐藏窗口、下载执行组合、卷影/事件日志/Defender/防火墙/BitLocker/LSASS 行为；VBS/JS 支持 `Chr`/`fromCharCode`/拼接、续行、Shell 对象变量追踪、FSO 关键目录删除、`Execute/ExecuteGlobal/eval` 还原，HTA/WSF 仅分析 `<script>` 区域。
- 误报治理：裸 PowerShell 变量输出不再当命令执行；普通下载、查询类 `Get-MpPreference`/`schtasks`/`reg query`、JS 自定义 `run()`、WMI `ExecQuery`、普通 HTA、`certutil -hashfile`、普通应用目录 `icacls` 均保持 clean。`D:\CMD.bat.infected` 维持 malicious 0.8245 / `KillWin,Ransom`。
- `scripts.py` / `scripts_fallback.py` 修正类型导入与导出清理；scan 包 21 个模块清理未用导入/变量和 f-string 占位，不改变功能。
验证：`pytest tests/test_script_intent.py -q` 119 passed；关联脚本回归 243 passed；清理模块回归 114 passed；`compileall -q dreamav/scan` 与 109 个模块导入通过。

## 2027-01-01（数据完整性、审计日志与动态网络边界全面加固）

- 隔离区（`dreamav/scan/quarantine.py`）：增加可重入锁串行化写入/还原/删除/校验/PQ 迁移；还原失败时清理本次创建的半截目标文件；显式拒绝 v2 元数据缺少 `envelope`、AAD header SHA256 不匹配及未知版本条目，避免静默按旧 XOR 路径误读。
- 安全日志（`dreamav/report/security_log.py`）：对主体、动作、结果、详情与进程路径做单行净化，阻断文件名/证据内换行伪造日志条目；启动加载同时参考 `.1` 轮转备份的最大序号，轮转后重启不再从 `【1】` 重排。
- 信任库（`dreamav/trust/store.py`）：损坏的 `trust.json` 会保留现场并记录 `load_error`，不再自动导入旧白名单后覆盖；路径统一经 NUL/长度校验；`add_file` 以 stat-哈希-stat 双比对检测哈希期间文件被替换；备注/来源长度限制，异常大小不再抛未捕获异常。
- 证据包（`dreamav/gui_web/trace.py`）：ZIP 先写同目录临时文件再原子替换，失败清理临时文件，避免留下损坏包；新增 `manifest.sha256` 校验清单并在返回值给出 `manifest_sha256`。
- 内核网址拦截同步（`dreamav/network/wfp_url_guard.py`）：修复临时域名列表下发后，下一次完整网址库同步被“库未变化/数量一致”错误跳过的问题；后台循环先清唤醒标记再同步，避免同步期间通知丢失。
- WFP 局域网动态边界（`dreamav/network/wfp_policy.py`）：`_subnets_from_interfaces` 同时支持 IPv4 与 IPv6 网段并过滤回环/未指定/组播/IPv4 映射；Windows psutil IPv6 缺少 netmask 时按当前 IPv6 地址集合缓存查询 PowerShell 前缀结果，使“仅局域网”在 IPv6 下也跟随已连接接口网段。
- 新增回归 `tests/test_data_integrity_hardening.py`（11 项）。
验证：`pytest` 新增测试与隔离区/信任库/安全日志/报告/威胁溯源/WFP 网址与网络边界测试 81 passed；追加信任/日志中心/安全报告/签名回归 56 passed；本机 `system_local_subnets()` 实测同时返回 IPv4 与 `fe80::/64`、`2409:...::/64` 等 IPv6 局域网网段。

## 2027-01-01（界面美化：Aesthetic 10.7 第四十六轮）

- 工具箱常用区合并为细线五栏、两个分组改细线手风琴；关于页路径/诊断/键值改透明分栏；设置快捷键行透明细线；高级防护改全宽下划线页签与透明开关；时间线改连续细线列表，展开态与窄窗动作顺序收口；文件保护、指纹、网络、日志、启动项、信任区、烛龙与 AI 设置残留灰底/轻阴影清零。
- `dreamav/gui_web/webui/beauty.css` 末尾追加 Aesthetic 10.7（46.1–46.9，文件 28315 行）；未改 `index.html`、`app.js`、后端与版本号，保留全部控件 ID/事件/文案/悬停提示，无安全评分、无“防护体检”。
验证：22 个 1440 浅色视图巡检 grayBoxes/grads/shadows 全 0；25 张探针（1440 浅/深、760/520 窄窗）全 0 且无横向溢出；9 个 UI 回归测试 42 passed in 14.69s；截图归档 `data/reports/ui_round46_polish/`。

## 2027-01-01（脚本破坏行为意图图谱与 `CMD.bat.infected` 漏检修复）

- 新增自研脚本破坏行为分析引擎 `dreamav/scan/script_intent.py`（Script Intent Graph）：内容优先解码并解析 BAT/CMD/PowerShell/VBS/JS 语法，区分真实执行与 echo/rem/注释/查询，支持 `^` 转义、`set` 静态变量、`%v:~a,b%` 子串、变量展开 `&` 命令、PowerShell `-EncodedCommand`/`FromBase64String`（含 gzip/deflate）解码和 VBS `Run/Exec`/`wmic process call create`/`cmd /c` 递归；按引导破坏、卷影/备份销毁、注册表关键蜂群删除、系统目录/磁盘清空、安全软件解除、账户后门与下载执行链进行证据组合，单个严重原语判可疑，两类及以上独立严重原语或达到组合分判恶意。
- 修复 `D:\CMD.bat.infected` 漏检：识别 `bcdedit /delete {current} /f`、`reg delete "HKLM\SYSTEM" /f`、`vssadmin delete shadows /all /quiet`，完整扫描由 clean 0.0 改为 malicious，检测名 `Motif:Ransom.Generic`，意图证据分 0.8245。
- 意图层对称叠加到 `scripts.analyze` 的 Rust 字节直通、Rust 文本与 Python 回退路径（`scripts.py` / `scripts_fallback.py`），保留 `ScriptResult` 0.74 封顶与双后端同信号同分；引擎 `engine.py` 在意图判定 malicious 时抬为恶意并把 families 纳入威胁分类，检测名归 `Motif`。
- 自研 CLI：`python -m dreamav.scan.script_intent <file|dir> [-v] [--json]`，支持目录递归、人类可读与 JSON 输出。
验证：真实样本 `D:\CMD.bat.infected` 独立引擎 malicious 0.8245，DreamAV 引擎 malicious 0.9 / `Motif:Ransom.Generic`；新增回归 `pytest tests/test_script_intent.py -q` 77 passed（恶意语料 34/34 检出、良性语料 33/33 无误报，含 `CMD.bat.infected` 与编码/去混淆/引擎集成用例）；关联回归 241 passed。

## 2027-01-01（检测命名归因与扫描误报修复）

- 修复扫描结果全部署名 `Neuron:*`：融合模型在附加证据前的原始判定单独记录为 `model_verdict`，只有 tree/CNN/vision 自身给出可疑或恶意（或 PE 结构模型有效）才归 `Neuron`；YARA、结构启发式、kNN、脚本/宏/格式链归 `Motif`，烛龙仅在自有 DNA/HVM/overlay/感染修复等原生核心驱动时归 `Zhulong`，其余回退 `Genome`。
- 烛龙（`dreamav/cobra/dispatcher.py`）新增 `native_verdict` / `native_score` 独立记账：复用主扫描器已计算的宏、脚本、格式结论时不再视为烛龙独立告警，只有对应核心独立运行及自有 DNA、感染修复等证据才计入原生判定。
- 降低误报：仅含 `Root Entry` 的空 CFB/OLE 占位容器（`~DF*.TMP`）不再报 `ole_gibberish_streams`；可信签名或 Windows catalog 签名的系统目录组件不再因模型分与单条结构启发式被抬为可疑；有效签名链的内核驱动（含本机测试签名驱动）在无确定性恶意证据且 tree<0.95、cnn<0.8 时按安全处理；Bun/ripgrep 运行时（`ripgrep.pdb` + `.buildid` 节）的结构启发式不再抬到可疑。
验证：用空 whitelist 重扫 `gui_scan_20270101_224727_734.jsonl` 中原 80 个非 clean 项，77 clean / 3 suspicious；剩余 `666.dmp` 与含恶意命令/EICAR 的 `CHANGELOG_before_reformat.md`、`yara_cache_test.bin` 属真实可疑证据。`pytest tests/test_cobra_engine.py tests/test_static_intel.py tests/test_nonpe_formats.py tests/test_realtime_scan.py -q` → 58 passed。

## 2027-01-01（烛龙 DNA 家族库 第 20 轮）

- 烛龙 DNA 库新增 christian-michoal/yara-rules、kirkderp/yara、z0mb13w4r/yara-rules、eSentire/yara-rules、cgsec-labs/nemesiis-kuaigominer-2026、meese-enterprises/yara-rules、struttonpigeon/cobaltstrike-yara、Wortexz/ClickFix-NodeRAT、boredchilada/cyfar-detections、RustyNoob-619/YARA 十个许可兼容来源（MIT / CC0-1.0 / MIT / MIT / DRL 1.1 / BSD-3-Clause / MIT / DRL 1.1 / Apache-2.0 / CC0-1.0），新增 56 个种子家族、450 个片段。
- 导入器为上述来源新增规则元数据、目录/规则名适配与按家族聚合逻辑，仅收具名恶意家族规则，跳过通用工具、Webshell/漏洞利用与行为模板，并继续经过严格字面量过滤与背景过滤；导入器单测新增第 20 轮映射覆盖。
- DNA 库达到 68 个许可来源、843 个家族 / 160,181 个片段（767 个种子家族 / 8,775 个种子片段）；运行时含 EICAR 共 844 个家族 / 160,187 个片段，同步更新第三方声明与 65 份许可文本。
验证：50,000 条白样本 DNA 扫描 0 命中（80.24s，6 进程）；导入器回归 5 passed；DNA/Cobra 回归 37 passed, 1 skipped；运行时 DNADatabase 统计 844 家族 / 160,187 片段。

## 2027-01-01（构建：0.0.0.108 最新完整发布包）

- 使用当前源树与最新打包脚本重新构建并发布 `dist\DreamAV` 与 `dist\DreamAV-0.0.0.108-win64.zip`（171,568,311 字节，约 163.6 MB，1818 个条目）；发布包含 Aesthetic 10.6 第四十五轮主界面重做与主动防御概览移除“防护体检”，并包含最新 `desktop.html.gz` 内嵌 WebUI、Rust 核心三件套（`dreamav_core.dll` / `dreamav-realtime.exe` / `dreamav-core-cli.exe`）与已签名驱动包。
- 本次构建前重新构建并签名 DreamAVKernel 0.20.1 与 DreamAVApiGuard 驱动包；DreamAVWfp / DreamAVFilter / DreamAVArp 随现有已签名包打包。旧 `dist` 内容与旧构建输出已清理，保留其他任务目录。
验证：`DreamAV.exe --version` 输出 `DreamAV 0.0.0.108`；zip `testzip()` 无损坏条目（1818 条）；包内 `beauty.css` / `index.html` / `app.js` 与源树 SHA-256 一致；`desktop.html.gz` 解压 3,583,360 字符，含 Aesthetic 10.6 且不存在 `id="guard-health-card"`；Rust 三件套与 `target\release` 哈希一致；驱动包哈希与 `bin\x64\Release` 一致。

## 2027-01-01（许可协议修正：统一 DreamAV 私有许可）

- 按“全仓统一 DreamAV 私有协议、不使用外部宽松许可”的要求修正：`dreamav/partner/LICENSE` 移除宽松开源式授权，重写为独立的 **DreamAV Partner Loader Source-Available Proprietary License 1.1**（SPDX `LicenseRef-DreamAV-Partner-Proprietary-1.1`），与根许可统一为源码可见私有协议；公开分发、发布修改版、商业使用、SaaS/托管、销售、捆绑须事先取得书面许可；仅排除 Anthropic Claude，其他 AI 系统仍明确允许。
- 根 `LICENSE` 第十一节改为独立 DreamAV 私有许可条款并移除外部许可引用；`rust/dreamav-core/Cargo.toml` 与 `rust/dreamav-etw/Cargo.toml` 的 crate 许可元数据改为 `LicenseRef-DreamAV-Proprietary-1.1` 并设置 `publish = false`；同步更新 `README.md`、`dreamav/partner/README.md`、`driver/LICENSE`、`packaging/partner_loader.spec`、`docs/LICENSE_BOUNDARY.md`、`docs/DREAMAV_PARTNER_LOADER.md` 与 `docs/DREAMAV_PARTNER_ZERO_BUILTIN_AND_BOOT_ARP.md`。
验证：许可文本断言、Cargo 元数据解析、Issue 模板 YAML 解析、全仓库残留旧许可文案检查通过。

## 2027-01-01（许可口径澄清：仅排除 Claude，其他 AI 允许）

- 按“只有 Claude 不可以，其余 AI 允许”修正根 `LICENSE` 与合作加载器 `dreamav/partner/LICENSE`：排除对象收窄为 Anthropic PBC、其关联主体及基于/代理 Claude 的服务与中介；OpenAI ChatGPT/GPT、Google Gemini、DeepSeek、通义千问、豆包、Kimi、Grok、Llama、Mistral 等其他 AI 系统明确允许访问、读取、分析、摄入、训练或复用，无需事先书面许可。
- 同步更新 `README.md`、`docs/LICENSE_BOUNDARY.md`、`dreamav/partner/README.md`、`docs/DREAMAV_PARTNER_LOADER.md`、`docs/DREAMAV_PARTNER_ZERO_BUILTIN_AND_BOOT_ARP.md`、`.github/ISSUE_TEMPLATE/license-request.yml`、`driver/LICENSE` 与 `packaging/partner_loader.spec` 中的许可表述。
验证：许可证关键条款与全仓库残留旧文案检索通过。

## 2027-01-01（烛龙 DNA 家族库 第 19 轮）

- 烛龙 DNA 库新增 deadbits/yara-rules、tjnel/yara_repo、w33ts/yara-rules、pxlsecurity/threat-intelligence、cristianzsh/malware-research、ArtfulDodger10/lumma-stealer-campaign、BlueTeamCoolTeam/detections 七个许可兼容来源（Unlicense / MIT / BSD-2-Clause / CC BY 4.0 / MIT / MIT / MIT），新增 28 个种子家族、205 个片段。
- 导入器新增上述 7 个来源适配与 `--merge-seeds` 增量合并开关，可在只下载新来源规则时保留既有种子家族、本地家族并替换当前来源旧种子。
- DNA 库达到 58 个许可来源、787 个家族 / 159,731 个片段（711 个种子家族 / 8,325 个种子片段）；运行时含 EICAR 共 788 个家族 / 159,737 个片段，同步更新第三方声明与 55 份许可文本。
验证：50,000 条白样本 DNA 扫描 0 命中（165.81s，6 进程）；导入器回归 4 passed；DNA/Cobra 回归 36 passed, 1 skipped。

## 2027-01-01（许可 1.1 与仓库设置）

- 根 `LICENSE` 升级为 DreamAV Source-Available Proprietary License 1.1：新增第十一节，明确仅禁止 Anthropic Claude 系统未经书面许可读取、抓取、克隆、索引、摄入、训练、评测、蒸馏或复用仓库内容，其他 AI 系统允许；同步 README、许可申请模板、合作加载器许可与文档。后续按“只有 Claude 不可以、其余 AI 允许”进一步收紧定义（详见下方许可修订条目）。
- GitHub 公开仓库启用 secret scanning 与 push protection、Dependabot alerts 与自动安全修复、私密漏洞报告；为 `main` 启用禁止强推/删除保护（允许直接推送，管理员同样受约束）；启用自动合并、合并后删除分支、分支自动更新，并补充 12 个 topics。
验证：许可证/模板文本检查通过；GitHub API 回读设置与 `main` 保护分支 200。

## 2027-01-01（烛龙 DNA 家族库 第 18 轮）

- 烛龙 DNA 库新增 Taogoldi/YARA、Aradbase-yara、medTrigui/yara-rules、dubfib/yara 四个许可兼容来源（MIT / MIT / MIT / CC BY 4.0），新增 29 个种子家族、243 个片段。
- DNA 库达到 51 个许可来源、759 个家族 / 159,526 个片段（683 个种子家族 / 8,120 个种子片段）；运行时含 EICAR 共 760 个家族 / 159,532 个片段，同步更新第三方声明与 48 份许可文本。
- BrewTotal API 报告的 3 个候选样本下载均返回 `FILE_MISSING`，本轮未引入样本衍生片段，继续只使用许可兼容 YARA 规则字面量。
验证：50,000 条白样本 DNA 扫描 0 命中；DNA/Cobra 回归 34 passed, 1 skipped。

## 2027-01-01（BrewTotal 误报与检测命名修复）

- BrewTotal 深度扫描固定 `heuristics.lift_verdict=false`、`knn.lift_verdict=false`、`yara.low_precision_lift=false`；辅助证据仍记录，但不再单独把白样本抬成可疑或恶意。
- 检测命名仅在模型自身已判可疑/恶意时使用 `Neuron`；YARA/结构启发式/kNN/脚本链/格式链使用 `Motif`，烛龙命中使用 `Zhulong`，其余回退 `Genome`。
- 重建 BrewTotal 扫描包 0.0.0.107（282.98 MB）；旧配置 150 条白样本 2 条可疑，修复后 150/150 clean；System32 抽样 60/60 clean。
验证：BrewTotal 配置测试 9 passed；DNA/YARA/Cobra/BrewTotal 联合回归 47 passed；打包协议冒烟 14/14 passed。

## 2027-01-01（烛龙 DNA 家族库 第 17 轮）

- 新增 InfoSecTR、Maracuya、Pushpendra 三个许可兼容来源，新增 21 个家族、200 个片段；随后移除在 50,000 条白样本中误报的 Pushpendra 规则，白样本扫描恢复 0 命中。
- DNA 库达到 47 个许可来源、730 个家族 / 159,283 个片段；同步更新第三方声明与 44 份许可文本。
验证：50,000 条白样本 DNA 扫描 0 命中；DNA/YARA/Cobra/BrewTotal 联合回归 47 passed。

## 0.0.0.103（2027-01-01）

- 烛龙 DNA 库新增 ShaiHulud 2026、gemesa、ItsMalware、Synacktiv、Threatray、100DaysYARA 2026 六个许可兼容来源，新增 27 个家族、195 个片段。
- DNA 库达到 44 个许可来源、710 个家族 / 159,087 个片段；运行时含 EICAR 共 711 个家族 / 159,093 个片段，同步更新第三方声明与 41 份许可文本。
- 重建 BrewTotal 扫描包并同步最新 DNA 库、第三方声明与许可文件。
验证：50,000 条白样本 0 命中；val 黑 60/216、test 黑 64/1077 与上轮一致；DNA/YARA/BrewTotal 联合回归 46 passed。

## 0.0.0.102（2027-01-01）

- 烛龙 DNA 库新增 Google Threat、Zscaler ThreatLabz、JPCERT/CC、HoneypotFind、BlueHammer、HyperHives 六个许可兼容来源，修复 YARA 连续 hex 字面量解析。
- PE 节区特征与紧凑导出摘要直通 Rust，新增只读 BITS 持久化巡检。
- 重建 BrewTotal 扫描包并同步 DNA 库、第三方声明与许可文件。
验证：50,000 条白样本 0 命中；val 黑 60/216、test 黑 64/1077；DNA/YARA/BrewTotal 联合回归 46 passed。

## 0.0.0.101（2027-01-01）

- PE 元数据解析下沉 Rust，跳过 pefile 对象图；PE 校验和改为 SSE2 向量化，畸形 PE 保守回退 pefile 解析。
- 系统 PE 差分 130 个、确定性变异差分 1,500 组与 Python 参考路径零差异。
验证：Rust 单测 104 passed；相关联合回归 520 passed。

## 2027-01-01（烛龙 DNA 家族库）

- 烛龙 DNA 家族库完成第 7–13 轮来源扩展：新增 Mandiant、Airbnb、100DaysYARA 2025、Marjoriefort、jeFF0Falltrades、Ditekshen、f0wl、jipegit、Volexity、Rapid7、CyberDefenses、EpicFury、Saluca、k3rnelcallz、Dragon ThreatResearchHQ、Blade、albertzsigovits/malware-yara 等许可兼容来源。
- 白样本评估集扩至 50,000 条，并补充 YARA 编译缓存、通用 PE 存根过滤与弱种子覆盖收紧。
验证：50,000 条白样本 0 命中；val 黑 60/216、test 黑 64/1077 与上轮一致；1,000 条白样本抽验 0 误报。

## 0.92.0（2027-01-01）

- PE 共享特征热路径提速与降占用。
- 关键字前缀直查表、宽字符串块扫描。

## 0.91.0（2027-01-01）

- PE 导入/导出表与导入特征摘要 Rust 化 + 主动防御摄入/规则合并 C ABI。

## 0.90.0（2027-01-01）

- API 主动防御补齐 Shell 扩展/IME/WSH、启动目录写入与剪贴板读取。
- PE 特征提取共享尾部 Rust 化 + 区间熵 C ABI + 关键字大小写修复。
- Firefox 策略与配置文件劫持只读巡检。
- 待重启文件操作 PendingFileRenameOperations 只读巡检。
验证：新增 tests/test_api_guard_enhance_090.py 9 passed；Python/Rust 32 组正负例对等 0 差异。

## 0.89.0（2027-01-01）

- 非 PE 特征提取下沉 Rust + 主动防御热路径直通 C ABI。
- API 主动防御实机试跑 + 5 个注册表持久化/策略检测器 + 自保护证明修复。
验证：tests/test_api_guard_enhance_089.py 8 passed、tests/test_guard_self_attest_089.py 2 passed；相关 22 个测试文件联合回归 1064 passed, 1 warning in 72.74s。

## 0.88.0（2027-01-01）

- API 级主动防御补充 6 个高置信行为链检测器；绿豆 TTS 改为本地内置默认加载，Rust 规则包直通加载并降低内存占用。
- 主动防御推荐配置与 5 项自检加强状态展示。
- 新增 svchost 托管服务、应用兼容性垫片、登录阶段自动执行点只读巡检。
验证：主动防御双后端对等回归通过；TTS/Rust 相关测试 20 passed。

## 0.87.0（2027-01-01）

- 可选接入绿豆 TTS 本地语音朗读，新增 Rust 内置 API 规则评估器与主动防御一键自检。
- 30,000 条白样本误报抽检：为 Python 扩展和 Go 工具链加入路径/结构限定的豁免，签名加壳判定封顶为可疑，硬误报由 19 条降至 4 条。
- 新增 PowerShell 配置文件恶意指标、日志策略与执行策略只读巡检。
验证：tests/test_detection_quality_087.py 等联合回归 17 passed / 2 skipped。

## 2027-01-01（界面：Aesthetic 10.6 第四十五轮——主界面重做 / 移除防护体检）

- 默认安全扫描首页重做为连续扫描工作台：概览改透明 3 栏基线 + 底部细线（1240×79px）；模式 / 目标 / 位置 / 方案合并为白色细线工作台（1240×63 / 62 / 69 / 44px，底部 14px 圆角）；3 个扫描模式去图标色块，改透明标签 + 2px 品牌蓝底线，`推荐` 改纯蓝文字；目标条和路径行去胶囊边框（8 个路径仅保留 12px 线图标 + 10.7px 文字）；“引擎/深度”按钮与激活态透明无灰底；扫描强度去灰底分段控件改下划线式；扫描结果空态收紧为 110px 高；`.scan / .results / .page-foot / .overview` 统一 1240px 居中；760 / 520px 概览保持 3 列紧凑、标题左对齐且无横向溢出。
- 主动防御概览移除“防护体检”卡片（删除 `index.html` 的 `#guard-health-card`，`GUARD_SECTIONS.overview` 不再包含它）；页签改 40px 透明下划线式，8 个防护组件与“显示高级选项”去边框灰底改透明细线列表；保留 `#defense-posture-card` 与其他既有控件、ID、事件、文案与悬停提示，不引入安全评分。
- 变更文件：`dreamav/gui_web/webui/beauty.css`（追加 805 行，共 27549 行）、`index.html`（删 16 行）、`app.js`；`packaging/build.ps1` 版本正则兼容四段版本号（0.0.0.108）；不改后端与版本号。
验证：9 个 UI 回归测试文件 42 passed in 15.26s；8 个探针画面全部 grayBoxes 0 / grads 0 / shadows 0，首页 1440 浅 / 深色与 760 / 520px 均无横向溢出，主动防御 hasHealthCard = False / hasHealthText = False；界面说明见 `docs/UI_AESTHETIC_106.md`。

## 2027-01-01（界面：Aesthetic 10.5 第四十四轮——计划与历史 / 报告）

- 工作区顶部页签 `.ws-tabs` 去灰底胶囊改下划线式（44px 高、透明底、底部 1px 细线，激活项品牌蓝 + 2px 下划线）；日志中心、计划与历史、报告与设置工作区共用生效。
- 计划与历史：4 张统计卡合并为 1180×69px 单条分段条（4 等分、竖线、20px 数字）；6 张卡片统一 14px 圆角 / 16×18px 内边距；标题状态徽标与计划 / 排除计数去胶囊；可移动盘 / 加固巡检 / 我的计划 / 扫描排除空态与更多只读巡检全部去灰底改透明细线；表单输入统一 32px / 8px 圆角。最近扫描 30 条由独立灰底圆角卡改为 2 栏透明细线行（每行 59px，操作按钮 26px，保留内部滚动 452×2273px）；灰底圆角块 38→0。
- 报告：5 张卡片统一 14px 圆角（1180×146 / 109 / 299 / 167 / 132px）；计数 / 未启用状态去灰胶囊改纯文字与语义点；3 个导出按钮统一 32px / 8px 圆角（禁用主按钮白底细边灰字）；路径框 32px；定时报告频率 / 时间统一 168×32px、8px 圆角，保存 / 立即生成 30px；备份输入 32px、导出 / 刷新 30px、审计刷新 28px；3 处空态改透明 39px；灰底圆角块 8→0，整页 scrollHeight 1144→1001px。
- 760 / 520px 窄窗全部无横向溢出（760/760、520/520）；全部控件、ID、事件、文案与悬停提示保留，不引入安全评分；仅追加 `dreamav/gui_web/webui/beauty.css`（1705 行），不改 JS / HTML / 后端 / 版本号 / `dist/`。
验证：9 个 UI 回归测试文件 42 passed in 17.47s；12 个计划 / 报告探针画面全部 grayBoxes 0 / grads 0 / shadows 0；界面说明见 `docs/UI_AESTHETIC_105.md`。

## 2027-01-01（界面：Aesthetic 10.4 第四十三轮——威胁溯源 / 安全体验中心 / SandboxCatch）

- 威胁溯源：概览改为 1180×97px 细线容器 + 3 格统计框；趋势与 ATT&CK 热点去独立灰底；筛选工具栏去外盒统一 32px 控件；100 条案件由 343 个灰底圆角块改为单容器 2 列细线表（每行 589×80px，保留内部滚动）；详情外层去投影，头部状态 / IOC 类型去胶囊，时间线步骤、攻击链视口与节点详情改白底细线，520px 下统计条不再推出屏外。
- 安全体验中心：页签改下划线式；21 张效率卡片与 5 张隐私卡片统一 14px 细线卡片（1180px 宽，padding 16/18px）；场景 pill、工具栏按钮、`.enh-chip`、muted 行复选、空态虚线盒全部去灰底；通知列表保留独立滚动（354×1617px）并改透明细线行。
- SandboxCatch：6 张卡片统一 14px 细线（padding 15/18/16px）；状态 chip 改 5px 圆点纯文字；操作勾选行去灰底改透明上下细线；输入框统一 32px / 8px 圆角，时长锁定 72×32px，样本路径 779px 弹性铺满，开始 / 停止 30px 白底细边；运行错误改透明说明行。
- 全部控件、ID、事件与文案保留；仅追加 `dreamav/gui_web/webui/beauty.css`，不改 JS/HTML/后端/版本号/`dist/`。
验证：9 个 UI 回归测试文件 42 passed in 15.15s；19 个探针画面全部 grayBoxes 0 / grads 0 / shadows 0；界面说明见 `docs/UI_AESTHETIC_104.md`。

## 2027-01-01（界面：Aesthetic 10.3 第四十二轮——启动项管理 / 引擎详情 / 烛龙引擎）

- 启动项管理：5 张统计卡合并为单条分段统计条（1180×81px、细分隔线、20px 数字），状态快照去灰底改透明行，筛选栏与批量栏统一 8px 圆角；25 条启动项由独立灰底圆角卡改为单层白卡 + 透明细线列表，禁用 / 悬停仅改行底色，去掉 3px 风险色条；窄窗保存全部条目操作。≤760px 搜索框独占一行、筛选下拉同行；≤520px 批量栏改两行网格（全选 + 计数、四个按钮整行），条目行操作落到路径下方左对齐。
- 引擎详情：8 个引擎由独立白卡改为单容器 2 列细线表格（1180×307px、14px 圆角），状态图标去圆角方块改语义勾号，状态胶囊去底改 5px 圆点纯文本；判定阈值 3 个灰盒改开放细线分段条（≤560px 改三行键值对齐）；45 个壳家族去胶囊改带蓝点的行内索引；加载备注去灰底外盒；整页 1440 高度压到 901px 一屏可读。
- 烛龙引擎：顶部 4 项能力卡合并为 1180×80px 分段条；DNA 卡内 3 个统计盒改开放细线分段条；三张内容卡统一 14px 细线与 16/18px 内边距；标题右侧状态胶囊改纯文本 + 语义点；输入框 / 按钮统一 34px、8px 圆角；731 条 DNA 家族由灰底独立卡改为卡内透明细线行，标签改纯文本 + 绿点，删除改透明红字；≤760px 能力条 2×2、表单自然换行，≤520px DNA 统计改竖排、表单单列。
- 全部控件、ID、事件与文案保留；仅追加 `dreamav/gui_web/webui/beauty.css`，不改 JS/HTML/后端/版本号/`dist/`。
验证：9 个 UI 回归测试文件 42 passed in 13.07s；界面说明见 `docs/UI_AESTHETIC_103.md`。

## 2027-01-01（界面：Aesthetic 10.2 第四十一轮——高级文件保护 / 网络控制 / 恶意网址库）

- 高级文件保护：5 张独立统计卡并为单条分段统计条（1180×82px、细分隔线、20px 数字），hero 收紧至 1180×126px，告警改 warn 软底细边，手动路径条与空态三步去灰底外壳改透明细线；补全真实受保护条目 `.fp-item` 平面样式（12px 圆角、绿 / 琥珀状态细边、语义 chip、透明授权程序行），移除旧左侧色条与渐变高光环。
- 网络控制：状态行与标题徽标改纯文本，6 张模式卡改 3 列平面细边卡片（选中态 1px 品牌蓝边 + 软蓝底，不再双层 outline），文本框、程序选择、展开条与动作按钮统一 8px 圆角；危险动作透明红字保持右对齐，端口巡检禁用按钮改中性灰，巡检结果去灰盒。
- 恶意网址库：计数去胶囊，2×2 元信息盒 / 自动更新 / 公开源 / 样例全部去灰底改透明细线网格；操作栏只留“导入本地清单”主按钮，其余改透明文字工具栏，“清空”透明红字右对齐；公开源 2 列 57px 行、样例 2 列 33px 行。
- 三页卡片统一 14px 圆角 + 1px 细边、零渐变零投影，标题清零旧 11px 左缩进与内容对齐；≤1100 / ≤860px 统计条末项跨列补齐，760px 网络模式 2 列，520px 手动添加与授权程序行正确换行；全部控件、ID、事件与文案保留；仅追加 `dreamav/gui_web/webui/beauty.css`，不改 JS/HTML/后端/版本号/`dist/`。
验证：9 个 UI 回归测试文件 42 passed in 14.54s；界面说明见 `docs/UI_AESTHETIC_102.md`。

## 2027-01-01（界面：Aesthetic 10.1 第四十轮——命令面板 / 通用弹窗 / 确认框 / 通知）

- 全局命令面板：宽度 720→640px、高度 623→530px、14px 圆角细边轻投影；输入行 65→54px、列表行 54→46px；左侧“跳转”胶囊改为透明列标签，右侧关键词 kbd 去框去底变纯文本，激活行仅品牌软底，底部键帽 17px。
- 通用弹窗：“添加信任”由 640×419→560×392px，20→14px 圆角，去掉灰底页脚带改为全宽白底 + 1px 顶线；输入/下拉统一 34px / 8px 圆角，深色主按钮改浅蓝底深色字，应急剧本勾选卡去渐变。
- 确认框：480×208→440×179px、14px 圆角，移除顶部渐变条与光晕/灰底 footer，图标 36px、按钮 31px，深色危险按钮改浅红底深字；≤520px 隐藏键位提示后按钮右对齐。
- Toast：浅色由深色渐变厚重气泡改为白底细边平面卡片（328×49→302×45px、12px 圆角），图标 22px 语义软底，4 种 tone 统一 2px 语义进度线，深色卡片改表面色 + 细边；窗口菜单 / 侧栏更多浮层同步为 12px 圆角细边轻投影。
- 520px 窄窗弹窗改垂直居中，面板/弹窗/确认框/Toast 全部在视口内且无横向越界；保留全部控件、ID、事件与文案；仅追加 `dreamav/gui_web/webui/beauty.css`，不改 JS/HTML/后端/版本号/`dist/`。
验证：9 个 UI 回归测试文件 42 passed in 18.80s；界面说明见 `docs/UI_AESTHETIC_101.md`。

## 2027-01-01（界面：Aesthetic 10.0 第三十九轮——安全扫描首页与工具箱）

- 首页概览合并为单条状态卡（3 项等宽 413px、细分隔线、裸语义图标），模式卡收紧为 66px 单圈选中态，空态卡由旧规则撑高的 270px 收敛到 143px；“引擎/深度”改为文档流内联展开（1214×320px）不再覆盖内容，引擎复选去描边胶囊改透明平铺行，自定义空标签去胶囊。
- 结果区改两行页头与左对齐工具栏，进度条与表格平面化（表头 36px、行高约 48px）；工具箱常用 5 卡等高 55px、末卡说明单行，折叠分组卡片化（折叠 56px / 展开 132px）并去掉蓝色图标底、阴影与上浮；760/520px 窄窗常用工具改 2 列（末卡跨列）/ 1 列，强度分段修复窄窗 240px 异常高度，越界元素 0。
- 保留全部控件、ID、事件与文案；仅追加 `dreamav/gui_web/webui/beauty.css`，不改 JS/HTML/后端/版本号/`dist/`。
验证：9 个 UI 回归测试文件 42 passed in 14.07s；界面说明见 `docs/UI_AESTHETIC_100.md`。

## 2027-01-01（界面：Aesthetic 9.9 第三十八轮——高级防护中心）

- 高级防护中心四页签统一为平面细线卡片：20 张工具卡去灰底开关条、去描边胶囊、去空态灰盒，状态改 5px 语义圆点 + 文字，安装/规则/日志/告警/内存历史等长列表局部滚动（日志列表限高 400px、告警 336px、待处理安装项 300px），页面内容高度常用 2690→1742px、系统 28196→3811px、网络 2829→2212px；表单控件 34px 并恢复卡片下拉 SVG 箭头，规则编辑弹窗改 500px 平面轻投影、去毛玻璃。
- 保留全部控件、ID、事件与文案；仅追加 `dreamav/gui_web/webui/beauty.css`，不改 JS/HTML/后端/版本号/`dist/`。
验证：9 个 UI 回归测试文件 42 passed；界面审计见 `docs/UI_AESTHETIC_99.md`。

## 2027-01-01（界面）

- WebUI 完成 Aesthetic 8.2–9.8 多轮收口：首页、主动防御、工具箱、日志/报告、隔离区、时间线、设置与关于等页面统一为低饱和平面卡片、细边与状态点，移除安全评分，保留既有控件、ID 与事件。
验证：应用审计 total unique 0；多状态审计 states 3 total unique 0；9 个 UI 回归测试文件 42 passed in 10.89s。

## 0.86.0（2027-01-01）

- API 主动防御弹窗交互补强。
- 处置记忆可管理/可撤销、重复弹窗抑制、审计增强。
- 实时文件调度提速与抢时间优先级。
验证：新增 tests/test_active_defense_prompt_086.py 13 passed（记忆 meta 持久化/清洗/旧格式兼容、API 记忆列表/撤销/清空/未运行态、静默窗口与过期/关闭、记忆回放审计、详情与 prompt_id、规则标题标签、队列满提示、Web AP等。

## 0.85.0（2027-01-01）

- 实时监控稳定候选直通、内核规则摘要缓存与状态轮询减负。
- 主动防御交互增强。
- 打开主动防御默认启用 API 级主动防御，高危 API 行为弹窗真实拦截/放行。
验证：cargo test --offline --lib 84 passed（executable_candidates_debounce_stabilize_and_emit 断言 stabilized == Some(true)）。

## 2027-01-01（YARA 规则包）

- YARA：开源规则包第二轮扩展。
- 新增 7 个许可兼容来源 / 230 条规则，全量白样本 0 命中，加载提速。
验证：真实 YaraEngine 全量扫描 val+test 白样本 30,157 条 0 命中（1 个 575MB 文件在 10s 超时下记录 1 次 timeout，120s 超时复扫 5.0s / 0 命中）。

## 0.82.0（2027-01-01）

- 检出率与误报率专项。
- 评估工具开关修复、恶意安装包降级收紧。
- 凭据暴露面只读巡检（Winlogon 自动登录明文口令、WDigest 明文缓存、无人值守安装残留凭据）。
- API 级主动防御第三轮增强。
- 6 个新行为链检测器、凭据/调试新操作族与定向阻断 block_detectors。
- Office 宏安全设置 / 受信任位置 / 加载项只读巡检（office_guard）。
- 网络协议栈与网络提供程序只读巡检（network_stack_guard）。
验证：新增 tests/test_installer_shell_fp.py::test_unsigned_dual_high_shell_installer_with_clean_inner_is_not_washed_clean。

## 0.84.0（2027-01-01）

- 实时文件防护 Rust 规则预过滤、API 主动防御策略界面与热路径优化、自定义文件规则监控修复。
验证：新增 tests/test_active_defense_rust_084.py 7 passed（Rust 规则预过滤策略/根目录解析/sidecar 精确规则删除事件与 rule_matched_events、策略缓存热路径禁用 _guard.policy()、Guard/Web AP等。

## 0.83.0（2027-01-01）

- API 级主动防御第四轮增强。
- 6 个低误报持久化/劫持检测器与良性系统活动回归矩阵。
验证：新增 tests/test_api_guard_enhance_083.py 88 passed（6 检测器双后端正负例、良性系统活动回归矩阵、字段对等、block_detectors 与 shell_folder_abuse 集成）。

## 0.81.0（2027-01-01）

- 补充：内核 API 规则扩至 329 条 + 驱动进程事件环覆盖最旧 + 阻断进程桥接修复。
- 远程访问面（RDP/远程协助/远程服务）与 OpenSSH 配置/授权公钥只读巡检。
- 缺陷修复。
- 驱动漏洞哈希名单摘要在下发时被丢弃、Rust 实时快扫统计舍入归零、内容嗅探回归夹具与 config engines.enabled 优先级漂移。
- API 主动防御 AMSI/ETW 绕过检测、攻击链熔断修复、进程命令队列 IRQL 修复与 Rust fat LTO。
- 浏览器本机消息宿主 NativeMessagingHosts 只读巡检。
- DNS DoH 模板 IPv6/畸形 URL 解析修复。
- UAC 提权面与辅助功能程序只读巡检（uac_guard）。
验证：py_compile 通过；内核规则/桥接/合作租户 9 文件回归 520 passed（test_guard_kernel_api.py 17 passed、新增阻断修复测试 1 passed）。

## 0.80.0（2027-01-01）

- 受信任根证书信任库只读巡检（MITM 根证书检测，cert_guard）。
- API 级主动防御第二轮增强。
- 6 个新行为链检测器、lsa_query 操作族与多阶段攻击链关联。
验证：新增 tests/test_cert_guard_078.py 15 项通过；与并行新增防护/UI 静态回归联合 63 passed。

## 0.79.0（2027-01-01）

- COM 服务器注册劫持、Windows 防火墙入站规则与 PortProxy 端口转发只读巡检。
- 网络/浏览器/启动项巡检容错加固。
- 内核/文件系统/识别器驱动服务只读巡检。
验证：新增 tests/test_com_firewall_078.py 13 项通过；既有相关 5 个测试文件 test_startup_browser_077.py/test_assoc_netcfg_072.py/test_dns_route_076.py/test_wmi_path_07等。

## 0.78.0（2027-01-01）

- Shell 扩展/BHO 劫持巡检、SMB 共享暴露巡检。
- Winsock 命名空间提供程序（NSP）审计与变更留痕。
验证：新增 tests/test_shellex_smb_nsp_078.py 8 项；25 个测试文件联合回归 196 passed in 59.83s；py_compile（改动 Python 文件）与 node --check app.js 通过。

## 2026-12-31（界面）

- WebUI 完成 Aesthetic 6.0–8.1 收口：统一简洁配色与平面弹窗，移除安全评分并精简首页、主动防御与工具箱布局。
验证：样式审计覆盖 62 个浅/深色界面状态，渐变/毛玻璃/过重阴影命中 0；UI 回归 9 个文件 42 passed。

## 0.77.0（2026-12-31）

- API 级主动防御增强。
- 7 个新行为链检测器、敏感注册表查询评估与 critical 高危熔断。
- 启动项风险巡检、浏览器策略/扩展劫持巡检。
- 网络配置新增代理环境变量审计与网关 ARP 变更留痕。
验证：新增 tests/test_api_guard_enhance_077.py 100 项（7 检测器双后端正负例、策略默认与校验、阈值/窗口/可信调用方、自定义浏览器目标、Python/Rust 逐字段一致性、熔断默认/TTL/进程隔离/monitor 不熔断/关闭与 reset/同步 c等。

## 0.76.0（2026-12-31）

- 网络劫持处理增强。
- DNS/NRPT/浏览器 DoH 巡检、IPv4 默认路由/ARP 网关巡检、WinHTTP 代理审计与 NRPT/默认路由变更留痕。
验证：新增 tests/test_dns_route_076.py 11 项；联合后端+UI 回归 23 个文件 178 passed in 44.25s；py_compile 与 node --check app.js 通过。

## 0.75.0（2026-12-31）

- WMI 事件订阅持久化巡检、PATH/环境变量/App Paths 劫持巡检。
- 安全基线新增 Defender 排除项巡检。
验证：新增 tests/test_wmi_path_075.py 8 项；联合后端+UI 回归 22 个文件 167 passed in 25.17s；py_compile 与 node --check app.js 通过。

## 0.74.0（2026-12-31）

- 代理/PAC/Winsock LSP/WinHTTP/DNS/hosts 配置变更留痕与变更者归因。
验证：新增 tests/test_network_change_074.py 7 项；联合回归 125 passed in 37.55s；UI 静态回归 7 个文件 34 passed in 8.85s；py_compile 与 node --check app.js 通过。

## 0.73.0（2026-12-31）

- LSA/凭据提供程序/打印驱动持久化只读巡检、系统安全基线只读巡检。
- 真实扫描误报修复。
验证：新增 tests/test_persistence_baseline_073.py 6 项；联合回归 118 passed in 17.24s；UI 静态回归 7 个文件 34 passed in 9.02s；py_compile 与 node --check app.js 通过。

## 0.72.0（2026-12-31）

- 文件关联劫持只读巡检、代理/PAC 与 Winsock LSP 只读巡检。
- 任务风险等级合并修复。
验证：新增 tests/test_assoc_netcfg_072.py 6 项；联合回归 112 passed in 12.56s；UI 静态回归 7 个文件 34 passed in 8.64s；py_compile 与 node --check app.js 通过。

## 0.71.0（2026-12-31）

- 计划任务只读巡检、注册表启动劫持只读巡检。
- hosts 路径劫持缺失文件漏报修复。
验证：新增 tests/test_task_hijack_071.py 7 项；与 0.70/0.69/0.68 联合回归 106 passed in 14.61s；UI 静态回归 7 个文件 34 passed in 8.85s。

## 0.70.0（2026-12-31）

- 服务/驱动配置巡检、hosts 劫持巡检。
- 排除项系统关键目录防护。
验证：新增 tests/test_service_hosts_070.py 7 项；与 test_exclusions.py、0.69.0 及 WFP/netmon/removable/network_control/ops/0.68.0 联合回归 99 passed in 12.22s。

## 0.69.0（2026-12-31）

- 监听端口暴露巡检/入站本机端口阻断、可移动盘 autorun.inf 巡检。
验证：新增 tests/test_network_port_guard_069.py 11 项；与既有 WFP/netmon/removable/network_control/ops/0.68.0 联合回归 90 passed in 23.10s。

## 2026-12-31（更新）

- BrewTotal 扫描加速与病毒库更新。
验证：BrewTotal 相关 7 个测试文件 43 passed；tests/test_engine.py 17 passed / 2 failed（notepad 命中哈希白名单导致 factors={} 与缓存关闭，既有环境数据问题，与本轮无关）。

## 0.68.0（2026-12-31）

- 全模块可靠性与实用功能。
- 隔离区完整性校验/安全还原、信任库事务回滚、安全日志不丢事件、报告不覆盖、扫描历史单条移除。
验证：新增 tests/test_core_hardening_068.py 10 项；本轮相关联合回归（隔离区/信任库/日志/报告/规则审计/ops/历史/UI/CLI）82 passed in 23.77s；py_compile 与 node --check 通过。

## 0.67.0（2026-12-31）

- 内置 AI 增强。
- 规则草稿校验/自测工具、网络重试、Token 统计与 bug 修复。
验证：新增 tests/test_guard_ai_067.py 4 项；与 066 工具测试、原 AI 助手测试、界面回归联合 25 passed；py_compile 与 node --check app.js 通过；未启动 GUI/Guard 服务/驱动。

## 0.66.0（2026-12-31）

- 内置 AI 能力增强。
- 只读诊断工具调用与计划结果记忆。
验证：新增 tests/test_guard_ai_tools_066.py 5 项；与 tests/test_guard_ai_assistant.py、tests/test_ui_clarity_049.py 联合回归 21 passed。

## 0.65.0（2026-12-31）

- 实时文件防护全链路优化。
- Rust 直通 C ABI、watcher 有序调度、有界统计。
验证：Rust cargo test --offline 65 lib + 3 bin passed，cargo build --release --offline 成功。

## 0.64.1（2026-12-31）

- 界面继续减法。
- 浅色表面减灰、主动防御概览/网络/文件保护收拢。

## 0.64.0（2026-12-31）

- 真机驱动加载验证与实时防护 bug 修复。
验证：Rust 沿用 0.63 release（60 lib + 3 bin passed，0.64 未改 Rust 源码）；Python 联合回归 058–064 + realtime + r0_file_broker + rust_pq 62 passed in 30.19s。

## 0.63.0（2026-12-31）

- 实时防护减分配与大文件快扫校验收口。

## 0.62.0（2026-12-31）

- 实时防护继续 Rust 化。
- Rust 句柄精确读取、Guard 单次验证打开与 sidecar 减分配。

## 0.61.0（2026-12-31）

- 实时防护批处理与已验证句柄。
- R0/Guard 全面优先 Rust 句柄快扫。

## 0.60.0（2026-12-31）

- 实时防护句柄级 Rust 快扫。
- 单次打开、消除路径重开窗口。

## 0.59.0（2026-12-31）

- 实时防护热路径继续 Rust 化。
- 单次读取、哈希下沉与 sidecar/判定修复。

## 0.58.0（2026-12-27）

- 实时文件防护事件热路径与大文件快扫 Rust 化。
- 425MB 门控 18.95s → 427ms。

## 0.57.0（2026-12-27）

- 本机 Intel NPU 真实推理加速。
- OpenVINO EP 接入、CPU 占用优化与冻结包自检。

## 0.56.1（2026-12-27）

- 主动防御网络/驱动提示与高级内存卡片细化。
- 第十三轮界面收口。

## 0.56.0（2026-12-27）

- 自适应内存优化与捆绑安装拓扑。
- 补齐超长需求清单剩余缺口。

## 0.55.3（2026-12-27）

- 全站界面细节收口。
- 时间线工具栏 / 诊断 / AI 设置 / 首次引导。

## 0.55.2（2026-12-27）

- 0.55 第二轮代码审查与残余缺陷修复。

## 0.55.1（2026-12-27）

- 0.55 代码审查与缺陷修复。

## 0.55.0（2026-12-27）

- 运行诊断 / 扫描摘要 / 时间线导出 CSV / 报告复制导出 + 沙箱加载异常修复。

## 0.54.0（2026-12-27）

- 跨模块实用新功能。
- 文件指纹校验 / 启动项状态快照 / 日志筛选预设 / 一键复制。

## 0.53.0（2026-12-27）

- 定时计划绑定扫描方案。
- 整套复用位置/系统项目/引擎/深度。

## 0.52.0（2026-12-27）

- 实用新功能。
- 我的扫描方案与历史扫描复用。

## 0.51.0（2026-12-26）

- 连续性与反馈体验层。
- 最近路径、慢请求进度、回顶焦点与断线守护。

## 0.50.0（2026-12-26）

- 全局体验层 UX。
- Toast 2.0、合并确认、最近使用与焦点恢复。

## 0.49.0（2026-12-26）

- 界面减法 Clarity。
- 5 个一级入口、标准/专家模式与页内导航。

## 0.48.2（2026-12-26）

- 修复切换侧栏面板后沿用上一页底部滚动位置。

## 0.48.1（2026-12-26）

- 修复驱动安装提示“未知错误”并随包携带驱动组件。
验证：tests/test_onboarding.py 新增组件就绪但脚本失败聚合错误、缺包明确报错、WebApi.onboarding_apply UAC 前预检三项，test_onboarding.py 19 passed。

## 0.48.0（2026-12-26）

- PE 感染 D/E 变种 .rsrc 载荷检测与清毒修复。

## 0.47.0（2026-12-26）

- PE 感染三变种 A/B/C 重定位节载荷检测与清毒修复。

## 0.46.0（2026-12-26）

- R3 主程序 API 行为规则包 1.4.0 第五轮扩展。

## 0.45.0（2026-12-26）

- / DreamAVApiGuard 1.7.0：注册表打开 / 元数据 / 安全描述符内核 Hook。

## 0.44.0（2026-12-26）

- / DreamAVApiGuard 1.6.0：可选注册表查询 / 枚举只读内核 Hook。

## DreamAVApiGuard 1.5.0（2026-12-26）

- 注册表 Hive 生命周期内核 Hook / RenameKey 与 RestoreKey 字段补齐。

## 0.42.0（2026-12-26）

- 子进程行为上下文传播 / 原生 API Hook 1.6.0 父 PID 上报。

## DreamAVApiGuard 1.4.0（2026-12-26）

- 内核态 Hook 映像加载 / 跨进程线程创建。

## 0.41.0（2026-12-26）

- 邮件附件递归检测 / 自动加密隔离与恢复。

## 0.40.0（2026-12-26）

- Outlook .msg 解析与 COM 实时事件监听 / 保险库只读虚拟盘 / DreamAVApiGuard 1.3.0 实机加载。

## 0.39.0（2026-12-26）

- 启动项损坏≠风险 / 启动目录项启停 / 场景配置界面补齐 / 邮件目录实时监听。

## 0.38.0（2026-12-26）

- 场景识别升级与防抖 / 启动项误报治理 / 驱动控制规则内核同步 / 浏览器网址桥接 / 零信任文件联动。

## 0.37.9（2026-12-26）

- 用户态安装拦截与驱动首次加载闭环 / 通知与场景自动识别联动 / 日志持久化补齐。

## 0.37.8（2026-12-26）

- 系统事件生命周期日志 / 日志详情换行复制与取消自动拦截 / 自动处理规则编辑弹窗 / 设置重播引导 / 通知与文件选择器体验。

## 0.37.7（2026-12-26）

- 日志中心体验增强 / 日志大小与清空管理 / 按时间筛选 / 发布包瘦身。

## 2026-12-26（更新）

- 第五批：结构化日志中心 / 日志生命周期修复 / 时间线体验 / 全局搜索联动。

## 2026-12-25（更新）

- 第四批：高启发/ TLS 解密 / 系统回调桥 / Rust 扩展 / NPU 与 OEM / 原生 Toast / 内核驱动 0.17.0 真实落地。
- 第三批：Rust 核心 dreamav-core + 真实后量子密码/证书 + 扫描加速。
- 高级防护中心第二批：安装/驱动/执行控制、日志、流量抓包、隐私工具、NPU 与多语言。
- 安全体验中心：防勒索保险库、文件解除占用、场景免打扰、通知/网址/隐私/邮件/右键管理。
- AI 修改强制人工确认。
- 火绒本地库只读重提取：病毒指纹、恶意域名与 IP 黑名单更新。

## 2026-12-20（更新）

- 行为规则工作台新功能：原创场景规则包与规则自测回归。
- 行为规则工作台稳定加固：决策缓存持久化、信任刷新、策略摘要稳定与缓存优化。
- 原创行为规则工作台升级：性能索引、修订回滚、导入预检与冲突体检。
- AI 配置助手：接入 OpenAI 兼容接口，自然语言配置规则与防护设置。

## 2026-12-19（更新）

- 原创行为规则工作台：模板化条件树、作用域信任与回放审计。
- 主动防御原创增强：HVM 双视图复核、证据治理与可逆处置。
- 云镜第十二轮 r12f–r12g：纯行为模拟误报收口、API 批量桩与检出校准。
- BrewTotal 0.37.5 全本地引擎版：除云镜/云镜 Pro 外 13 引擎全开。
- 主动防御扩展情报 + 烛鉴哈希引擎注册 + 原创态势矩阵。
- 火绒库只读提取 → DreamAV 自有情报库并接入。
- 云镜第十一轮：纯指令级行为模拟，移除静态评分。
- 实时文件扫描：落地查杀 + 烛龙 HVM + 感染 PE 自动清毒修复。
- 云镜第十轮：去掉树模型，改纯轻量静态分析 + 线性证据评分。
- 反病毒综合引擎对外更名「烛龙」。
- 深夜，直接切生产：候选 A 普通版 + BrewTotal r5。
- PE 感染型病毒清除与宿主修复 / 网络连接安全性低误报评分 v2。
- 跨模块实用功能增强：隔离区手动自动清理 / 启动项 / 信任区 / 命令面板 / 应急剧本 / 规则误报 / 外联评分 / 时间线标记 / 定时报告 / 配置备份 / 扫描误报。
- 威胁溯源：排序筛选 / 案件处置状态 / 批量管理 / ZIP 证据包 / 完整性校验 / 规则中心跳转。
- 威胁溯源全量增强：IOC / 同源 / 趋势 / 误报 / 一键演练 / 回放 / 多格式导出。
- 威胁溯源：操作时间线 / 攻击链 / 节点详情 / 导出。
- 高级文件保护协议 11：权限细分 / 动态不限容量 / 驱动签名实机验证 / 独立安全桌面。
- DreamAV 自有品牌视觉统一：图标 / 托盘菜单 / 通知。
- 高级文件保护：按路径与按程序授权，内核级拒绝访问。
- BrewTotal 永久极深最强档：enable_heuristics=false 不降级。
- 云镜指令级模拟升级：CRT 启动链 / 150+ API 桩 / 行为链与时间线 / 评分校准 / 证据展示。
- 云镜只作证据 + BrewTotal 扫描版去 Receptor/补 Anvil-SAMS + 禁用扫描缓存。
验证：pytest tests/test_receptor_upgrade.py tests/test_engine_status.py tests/test_receptor_evidence_only.py tests/test_emu_warm_worker.py -q → 51 pass等。

## 2026-12-19（YARA 规则包）

- 晚，候选 A 非 fast 复核 / 内层校准重拟合 / YARA 降级防回抬。
- P0 误报/融合修复：高树分保护 + YARA 硬阻断收紧 + modern 封顶 + 非 x86 ELF 降级 + BrewTotal 扫描临时目录落安装目录。

## 2026-12-19（烛龙 DNA 家族库）

- 反病毒综合引擎对外更名「烛龙」，新增 Cobra 对象识别、核心调度、HVM 虚拟脱壳、自适应病毒 DNA 与宏/感染型清除能力。
- 实时文件扫描落地查杀与感染 PE 自动清毒修复。

## 0.37.1（2026-12-18）

- 网络控制接入 DreamAVWfp 1.2.0（ABI 2）：默认拒绝、CIDR 与面板规则改由 WFP ALE 新连接授权层执行；未指定协议和默认阻止规则限定 TCP/UDP，不回退 Windows 防火墙规则。
- DreamAVKernel 0.13.15（0x00000D0F）：Win10 兼容与安全 统一改 ExAllocatePoolWithTag + 按需 RtlZeroMemory；导入表不再含 2004+ 才有的 符号，Win10 1507–22H2 / Win11 可加载。
- Anvil-SAMS 适配加固（dreamav/scan/sams.py、tools/anvil-sams/build.cmd） 硬上限；任意 8 位掩码按 don't-care 位生成允许集合并缓存；句柄锁保护并发 search/close；校验 DLL 返回的命中字段。
- 进程注入防御、误报收敛、告警处置与日志 忽略 calling_pid==target_pid 自访问；仅 lsass.exe 读取触发 corr.lsass_access critical，其他阶段按各自证据。

## 0.37.0（2026-12-18）

- 网络控制（dreamav/network_control.py、dreamav/network/control_cli.py、GUI 面板） 完全断网。
- 访问保护（dreamav/access_control.py、dreamav/access_cli.py、C# AccessGate.cs） （CREDUIWIN_SECURE_PROMPT）+ LogonUserW。
- 首次使用向导与文案（index.html / app.js / style.css / onboarding.py） 完成汇总；data/guard/onboarding.json 记录 completed/skipped，不再每次启动重复弹； 关于页可重新打开。
- 测试与构建 tests/test_access_network_api.py，扩展 tests/test_onboarding.py；聚焦 49 passed。 node --check dreamav/gui_web/webui/app.js 通过。

## 0.36.1（2026-12-18）

- Guard 隐藏 PowerShell 智能判断 v2（dreamav/guard/smart.py/core.py/rules.py/trust.py） 规则。
- 非 PE 检测规则补强（dreamav/scan/formats.py/scripts.py） bin 的 VBA 宏工程）、attachedTemplate/subDocument/aFChunk 外部主动关系与内嵌 恶意/乱码 OLE。

## 0.36.0（2026-12-18）

- 自保护完整性升级：SHA-256 内容基线（v2） 大小、mtime 与 SHA-256（分块读取，≤64 MiB。
- R0 自保护与策略状态复核/自动恢复（Guard watchdog） self_guard_interval（默认 5s，范围 1–300s。
- 主动防御规则继续增强：122 条命令规则 / 33 条敏感动作 删除恢复口令/TPM 等保护器（critical）； net stop eventlog、Stop-Service/Set-Service eventlog（high）。
- 版本与测试：dreamav.__version__ = "0.36.0"；新增 tests/test_guard_r0_self_guard.py 与自保护 SHA-256/默认关键文件/hash_files=false 测试、敏感规则正反例。

## 0.35.0（2026-12-18）

- 多源漏洞驱动哈希（真实抓取）：dreamav/guard/driver_blocklist.py 同时聚合 微软 WDAC 官方名单（https://aka.ms/VulnerableDriverBlockList）与 LOLDrivers。
- DreamAVKernel 0.13.14（0x00000D0E）无固定上限哈希表： 内部无固定总容量；活跃表与暂存表分离。
- 主动防御推进实用层： 挂载点与卷卸载、账户口令与策略篡改、WinRE/系统还原禁用等 13 条；其中 21 条敏感动作（卷影/备份删除、bcdedit、安全模式、恢复禁用、磁盘/口令等）。
- 首次运行安装引导（CLI/GUI/API）： guard 首次运行自动询问；同意后请求 UAC，在管理员进程依次安装/加载三组件，成功后 自动进入实用预设（漏洞驱动哈希拦截、r0_block、关键进程句柄保护、横向/暴破防护； 敏感动作仍默认只告警，不回滚注册表阻断）。

## 0.34.0（2026-12-13）

- DreamAVKernel 0.13.12（0x00000D0C）新增 0x81C SET_DRIVER_HASHES：注册表 ImagePath 写入时，若策略启用则用 BCrypt 计算 .sys 的 SHA-256（64 KiB 分块，PASSIVE_LEVEL）。
- 在线名单：新增 dreamav/guard/driver_blocklist.py， 从微软官方 https://aka.ms/VulnerableDriverBlockList 下载 WDAC 策略 ZIP。
- 更新入口： `powershell python -m dreamav driver-blocklist update # 下载并原子更新缓存 python -m dreamav driver-blocklist status # 查看数量/来源/更新时间 Guard 启动时自动等。
- UI/CLI：--vulnerable-driver 原有开关不变，现在同时下发 SHA-256； 驱动状态显示 hash_count。

## 2026-12-13

- 新增 dreamav/guard/smart.py：针对 cmd.ps_hidden，按“进程路径/父进程信誉/ 命令安全性”综合评分（0–10），低于阈值放行；编码、下载、IEX、Defender 排除、 持久化、用户目录脚本等强证据仍告警。
- guard.smart_hidden 默认开启；放行仍写 process/allowed 审计事件（带 smart 字段和理由），不是静默丢弃。
- 参考火绒论坛“系统加固误报/智能判断”讨论；只覆盖隐藏 PowerShell 一条规则， cmd.powershell_encoded 等强规则不降级。

## 2026-12-13

- 新增 dreamav/scan/formats.py：LNK / RTF / HTML-HTA / OLE 容器 / Base64-PE / Linux ELF 的独立证据链，接入 engine 6.9c 层；解析失败不影响主判定。
- 脚本链支持伪造后缀（.gen-<hash> 等）内容闸门；新增 VBS GetObject(...).Run、 CreateObject(Replace(...))、PowerShell Add-Type+下载、Marshal shellcode、 javascript-obfu等。
- 压缩包按魔数拆：ZIP/7z/RAR/GZIP；排除 OOXML/JAR/APK/MSIX；超大成员只解压 64MB 前缀；双扩展名直接 Suspicious。
- 偏移/垫片 PE 恢复：find_embedded_pe() 找到合法 PE 头后按内嵌 PE 分析。

## 0.33.1（2026-12-13）

- r0_registry_block：Guard 启动时把内置注册表目标的 hardening 子集 （76 条，含 CurrentControlSet 与实际 ControlSetNNN 双路径）同步到 DreamAVKernel，并切 block 模式。
- ControlSet 别名修复：注册表回调看到的是 \REGISTRY\MACHINE\SYSTEM\ControlSet001\...，而规则历史写法是 CurrentControlSet。
- Guard 停止时 clear_keys() 并切回 monitor，避免离开后继续锁死系统加固键； 当前 Guard 进程加入驱动 allow-list，保证自身回滚/清理不被拦截。
- 真机证据：tools/r0_registry_block_probe.py 在 SafeBoot 上写测试值： 策略前 OK（值存在）→ 策略后 DENIED（值不存在）→ Guard 停止后 OK； 76 条规则、0 跳过、服务/文件清理。

## 0.33.0（2026-12-13）

- 漏洞驱动拦截（BYOVD）：DreamAVKernel 0.13.11（驱动版本 0x00000D0B）新增 SET/GET_DRIVER_POLICY（0x81A/0x81B）。
- 暴破攻击防护：新增 dreamav/guard/bruteforce.py，解析 Security 4625 失败登录，按 (IP, 协议) 在 300 秒窗口计数，超过阈值（默认 5 次）告警。
- 横向渗透防护：新增 dreamav/guard/lateral.py，读取 5140/5145/7045/ 4698/4697： modules.lateral。
- 高置信判定联动 R0：Guard 配置 r0_block，把关联判定/冒牌系统程序中 判定为不可信的调用方通过 add_process 加入 R0 精确阻止名单，并切到 driver block 模式。

## 0.32.1（2026-12-13）

- 安全缺陷：Guard._act_on_correlation 原来对 %SystemRoot% 下所有调用方 无条件「只告警」，包括 C:\Windows\Temp 和改名复制进 System32 的 cmd.exe。
- 修复：新增 dreamav/guard/trust.py，按文件 身份而不是目录判定调用方： Microsoft 嵌入式签名 = 系统映像，只告警； 等可写目录 = 不可信，protect + 显式 suspend/terminate 时处置。
- 进程启动即判定：系统目录映像交给独立线程做信任判定（ (路径,大小,mtime) 缓存，不拖慢进程订阅），命中输出 behavior.system_dir_impostor（critical）并计入 impostor_events； 处置前校验 PID 未复用。
- 真机证据：tools/guard_trust_probe.py 把 cmd.exe 改名复制为 System32\dreamav_renamed_probe.exe 并启动，Guard（protect + terminate） 先记 observed 再 terminated。

## 0.32.0（2026-12-13）

- 新增行为关联引擎：dreamav/guard/correlator.py 把短窗口内的多步证据 合并成一个高置信判定，而不是每步单独告警： 远程分配 + 写入 = 注入准备；远程 RWX/可执行分配/保护；远程 APC； 远程线程上下文劫持。
- 规则扩充： forfiles/pcalua/installutil/msbuild/regasm/regsvcs 等 LOLBin。
- Guard 状态：新增 correlation（判定数/抑制数/TI 会话/跟踪进程）与 modules.correlation；GUI 运行状态显示“行为关联 N 条判定”。
- 真机验证：受控探针在子进程执行“远程分配 + 写入 4 字节（不执行）”， Guard 输出 corr.injection_stage（python.exe → python.exe，steps alloc,write，target_pid 与探针目标一致）。

## 0.31.0（2026-12-13）

- ETW-TI 实时访问（实验性）：Rust sidecar 新增 --provider etw-ti / --self-ppl。
- 每进程 VmLogging：--enable-vm-logging 由自保护 sidecar 周期枚举进程并 设置 ProcessEnableReadWriteVmLogging（class 87，Win11 需 PPL-AM），实测 375 个进程成功。
- Guard ETW-TI 行为源：新增 dreamav/guard/threat_intel.py，把跨进程 AllocVM/ProtectVM/MapView/QueueApc/SetContext/ReadVM/WriteVM 事件映射为 威胁告警（同进程、本人操作不告警。
- Rust 构建：修复 edition 2024 unsafe extern；构建产物 rust/dreamav-etw/target/release/dreamav-etw.exe（约 360 KB）。

## 0.30.1（2026-12-12）

- DreamAVKernel 0.13.10：新增 0x817 GET_SELF_PROTECTION / 0x818 SET_SELF_PROTECTION，只对调用方进程生效。
- 真机验证：0.13.10 加载后自保护探针 ok=true，保护字节 0x31、签名 7/7， 非 PPL 辅助进程 OpenProcess(PROCESS_TERMINATE) 返回 WinError=5；关闭后恢复 0x00/0/0，无蓝屏；服务已删除。
- 线程终止：0.13.9 的 0x816 TERMINATE_THREAD 已加入客户端/测试；独立线程 探针仍未执行（UAC 取消），不能宣称线程终止已验证。
- PPL 调研：KSword 的 PPL 设置是直接改 EPROCESS.Protection / SignatureLevel / SectionSignatureLevel（PPLcontrol 式），不是官方 PPL/ELAM。

## 0.30.0（2026-12-12）

- 内存防护改为内核后端：DreamAVKernel 0.13.8 新增内存扫描/结束 IOCTL （0x813/0x814/0x815）。
- 有界与安全校验：单区 64 KiB、单进程 16 MiB、最多 8192 区/16 条命中； 结束进程前用创建时间拒绝 PID 复用，结束码 0xE0000D01；SEH 处理卸载竞态； 设备 DACL 仍为管理员可写、交互用户只读。
- 显式回退：驱动未安装/版本过旧/非管理员时回退 R3 只读扫描，状态 backend=user、fallback_reason 说明原因，UI 显示「用户态回退」；不会冒充内核保护。
- 真机验证：测试签名驱动（SHA256 8B788B0778ECE9661F8B653825848F322CE376C6EFF3BE69445FA2ECE00C567E）加载后， 跨进程扫描命中 8 KiB RWX 私有 MZ/PE（high 95）。

## 0.29.1（2026-12-12）

- 首页精简：移除右侧「安全评分」环、评分详情弹层和对应前端逻辑/CSS； 扫描头部只保留本地引擎状态，减少装饰性信息。
- 更新 tools/ui_smoke.py：改为断言评分环已移除，避免继续依赖已删除节点。
- 0.29.0 的病毒防御/内存防护功能不变。

## 0.29.0（2026-12-12）

- 病毒防御 · 内存防护（主动防御页新增「病毒防御」分区）： 低/中/高灵敏度分别调整扫描深度、进程数和周期。 命中进程，并可勾选把进程映像备份到隔离区（不删除原件）。 提示模式走 PromptManager，超时默认忽略，避免静默误杀。 线索只记录，降低误伤。
- 完整包：0.29.1 onedir 构建成功（1,163 文件 / 463,558,951 B）， DreamAV.exe --version 为 0.29.1；包内 sidecar SHA256 与 0.28.0 final-candidate 一致。

## 0.28.0（2026-12-12）

- Rust ETW sidecar 接入 R3 进程监控： Guard 停止不会留下 DreamAV-ETW-* 会话。 不把“没有事件”伪装成实时 ETW 成功。
- 验收：final-candidate 30 分钟 soak 8,177 事件、exit 0、句柄 108 全程不变、 RSS 7.54–8.04 MiB、CPU 0.75s、无残留 session/进程。
- 边界：仍只消费普通 Kernel-Process；ETW-TI 仍是受保护 provider，sidecar 明确拒绝。不是 PPL/ELAM，也不是内核进程回调。

## 0.27.1（2026-12-12）

- BrewTotal 规范对齐（官方《引擎与平台交互规范》）： 平台传 3 层 / 50MB 就按 3/50MB 扫，enable_heuristics=false 也遵守。 deep 仍保留全本地引擎 + 视觉，并只设 4 层 / 512MB 的绝对上限。
- 新增 _effective_limits() 便于测试；新增 deep 限值/超限测试。
- 协议测试 8 项通过（含压缩包 confidence 类型、deep 平台限值）。

## 0.27.0（2026-12-12）

- ECSA 导出 ONNX（不再依赖 torch）：v2/v2-4x64/v3-4x64 三个检查点导出为 data/models/ecsa_*.onnx，温度烘焙进 sigmoid(logits/T) 输出。
- 9 分数 stack 回归：stack_v2.json 重新接入 3 个 ECSA 分数，val OOF pAUC@FPR1% 0.992623，融合阈值 0.731276。
- 字节级 tokenizer：extract_tokens_bytes() 直接吃 PE 内存字节，不落临时 文件；按需只解码前 256 个 mnemonic，单文件中位 2–5ms。TriplePrism 解码 DLL 与 MINT 许可证随包携带。
- 引擎：ECSAOnnx 延迟加载；StackFusion.predict(..., data) 在 PE 上追加 ECSA 分数，ONNX/DLL 异常时按 missing 中位数回退，不阻断扫描。

## 0.26.0（2026-12-12）

- 二级 stack 融合（生产可用版）：新增 dreamav/models/stack_fusion.py，用 生产树 0.9*v20 + 0.1*v28、169k GBDT/Extra/deep/DART 和 191k 树共 6 个基分数。
- 调校结果：val OOF pAUC@FPR1% 0.992659，白 FPR=0.4% 对应融合阈值 0.73163。
- 部署边界：这不是新的盲测结论；21,450 条来源/时间 holdout 仍因基模型训练 泄漏而无效，fixed_test 866 条 clean 也不是全新盲集。
- 缓存：stack.model 进入 verdict cache namespace；安装包内层复扫透传 stack.enabled/stack.model。

## 0.25.0（2026-12-12）

- ETF 信号策略层：新增 dreamav/etf/signal.py，把 20/26 周期、分数上下界参数化， 默认输出与上游快照逐字段一致；新增有状态的 hysteresis（分数在前一名附近时不换仓） 与 min_hold（最短持有）。
- ETF 回测：新增 dreamav/etf/backtest.py 与 dreamav etf-backtest。
- 研究边界：仅有 41 行合成样本与默认参数，没有真实数据、walk-forward 或参数敏感性验证，不宣称策略有效。
- Rust 评估：评估结论为混合实现而非重写：Rust 仅用于实时 ETW 消费者，保留 Python 引擎、C# 宿主和 WDM 驱动；Rust 不能绕过 PPL/ELAM/ETW-TI/WHQL 的微软签名要求。

## 0.24.0（2026-12-12）

- AMSI Provider（原生 COM DLL）：新增 amsi/DreamAVAmsiProvider/，实现 IAntimalwareProvider / IAntimalwareProvider2。
- AMSI 用户态 broker：新增 dreamav/amsi.py（管道协议/长度上限/3s 超时/ 扫描计数），CLI dreamav amsi serve|scan，API amsi_start|amsi_stop|amsi_status。
- WFP callout 构建验证：重新构建 driver/DreamAVWfp，InfVerif/Inf2Cat 通过。
- PPL/ELAM/ETW-TI 边界：testsigning 可加载测试签名普通驱动，但自签名二进制不能获得 PPL、ELAM 或 ETW-TI 的 Microsoft 签名级别。

## 0.23.0（2026-12-12）

- R3 父子链行为规则：新增 dreamav/guard/behavior.py 的 7 条攻击链规则 （Office/浏览器/压缩工具/脚本宿主/系统宿主/LSASS/Winlogon 拉起 shell/LOLBin）。
- R3 命令规则 78 条（本轮 +10）：certutil 解码、rundll32/regsvr32/mshta 从 Temp/AppData/Public 加载、forfiles、pcalua、InstallUtil 用户目录、MpCmdRun 删除定义、PowerShell等。
- R0 关键进程句柄保护（opt-in）：新增 dreamav/r0/system_protection.py， 只登记真实 %SystemRoot%\System32 下的进程（默认 lsass.exe），复用 DreamAVKernel 的对象回调削减句柄权限。
- 规则扩充/审计：新增 WMI 永久事件订阅、UAC auto-elevate 劫持两条 YARA 规则； 全量 10 个文件 / 55 条规则，审计 0 错误 / 1 警告（外部规则开放上界正则）， MZ 门控文件 7 个。

## 0.22.0（2026-12-12）

- 云镜 C2 IP 网络遏制（新增能力）：云镜动态沙箱完成且样本确实执行、结论达到 auto_block_network_verdicts 时，把报告中明确的公网 IP 写入 Windows 防火墙 出站 Block 规则（DreamAV-WFP-NET-*）。
- 规则扩充：data/rules/dreamav_modern.yar 新增 9 条现代规则（LSASS 转储、 PowerShell 下载 cradle、Defender 排除项篡改、卷影/备份删除、BITS/certutil 下载、Telegram 外传、浏览器/钱包凭据路径、等。
- 规则审计增强：dreamav rules audit 新增「定义了但条件未引用字符串」检查， 正确跳过 N of them/any of ($prefix*) 等合法通配。
- 同步更新云镜自动响应、规则与 README 说明。

## 0.21.0（2026-12-12）

- 后量子隔离区：隔离区默认升级为 X25519 + ML-KEM-768 混合 KEM → HKDF-SHA256 → AES-256-GCM；私钥用 Windows DPAPI 包裹，AAD 绑定元数据， 读取校验 content_sha256。
- 规则审计：新增 dreamav/rules/audit.py 与 dreamav rules audit， 检查编译失败、跨文件重名、缺失/非法 severity、开放上界正则、过宽条件、MZ 门控； 现有 44 条规则审计 0 错误/1 性能警告。
- 规则签名：新增 ML-DSA-65 规则清单签名/校验（dreamav rules sign|verify）， 清单含每个规则文件 SHA256/大小，私钥 DPAPI 包裹；新增文件/改动/删除可检出。
- 规则扩充：新增 data/rules/dreamav_modern.yar（EICAR、凭据导出工具、 WebShell、勒索说明标记），并做良性 PE/文本误报回归；YARA 引擎 compiled_rules 改为真实规则数并补充 rule_file_count。

## 0.20.0（2026-12-12）

- 云镜自动送检：本地扫描/计划/可移动盘/R0 文件事件命中 suspicious 且达分数阈值时， 自动进入云镜队列；SHA256+路径冷却去重、队列上限、来源过滤。默认关闭，GUI 任务中心可开启。
- 闭环响应：可配置云镜结论自动隔离原文件（先入隔离区再删除，受保护路径拒绝）、 拉黑样本哈希、拉黑衍生物哈希、写火绒格式安全日志；默认只记录，不删除文件。
- 云镜任务中心：data/cloudmirror/jobs.jsonl 持久化任务；API 支持列表/详情/ 取消/重试/清空/批量送检；GUI 沙箱面板显示队列、计数、健康状态与任务列表， 支持「送检当前威胁」「选择文件…」。
- 额外防护：后台 agent 健康监控（keepalive/keepalive_interval_s），可配置 auto_reconnect 在掉线时尝试原生发现/连接；事件走独立 poll_cloudmirror_events， 不干扰扫描事件流。

## 0.19.0（2026-12-12）

- 云镜 Pro 通信协议升级：DreamAV 直接实现 SandboxCatch SCL/1 客户端 （HMAC-SHA256 challenge/response + AES-256-GCM 帧 + 方向/计数器防重放）。
- 原生 SCL-D/2 发现：UDP 47101 probe + 签名公告校验，兼容 SCL-D/1； 公告带 boot/seq/state，丢弃重复/旧公告；令牌只参与 HMAC，不上线。
- 衍生物字节下载：通过 job.artifact.list/begin/chunk 把 VM 内 fileSnapshots 落地文件拉回本机（SHA-256 校验），再交给 DreamAV 引擎复核。
- SandboxCatch 侧 link_storage.cpp 补充从 fileSnapshots / ioc.files 生成 artifact 清单；DreamAV 侧已按 1.31/1.32 agent 真机验证。

## 0.18.2（2026-12-12）

- 云镜 Pro：衍生物纳入分析：解析 SandboxCatch 报告里的 fileSnapshots （兼容旧 fileDrops/artifacts/ioc.files），生成结构化 artifacts[] 与 processes[]（PID/PPID/标题）。
- 每个完整 SHA-256 与 DreamAV 本地黑/白名单比对；本机可读且大小、整文件 SHA-256 与报告一致的落地文件交给 DreamAV 引擎只读复核（默认 tree/hashes/yara/modern/scripts， 上限 10 个、单文件 128 MB。
- 黑名单命中或衍生物本地复核为恶意时，父样本默认只抬到 suspicious； allow_malicious=true 才抬到 malicious；单个衍生物独立给出 block/review。 采集不完整时不做本地复核，保持 unknown。
- CLI cloudmirror scan 新增 --no-derivatives；GUI「云镜 Pro 分析」结果卡显示 衍生物清单、哈希情报、本地结论与进程事件。

## 0.18.1（2026-12-12）

- 云镜 Pro 一键连接：新增 SCL-D/1 发现与连接（UDP 47101 公告、令牌校验）， cloudmirror discover 列出同网段 agent。

## 0.18.0（2026-12-12）

- 新增「云镜 Pro」：DreamAV 通过 sandboxcatch_agent.exe 的 SCL/1 客户端把样本送进 VM 内 SandboxCatch。

## 0.17.0（2026-12-12）

- 修复 R0 文件事件全链路：FLT_FILE_NAME_INFORMATION.Extension 在本机返回不带前导点的字符串（exe），旧代码按 .exe 比较导致所有打开事件被静默丢弃；现同时接受两种形式。
- 停止生成 CLOSE 事件：post-cleanup 里的 FltGetFileNameInformation 按文档必然返回 STATUS_FLT_INVALID_NAME_REQUEST，旧实现每次测试累积上万条构建错误；扫描与审计只需要 OPEN。
- FltSendMessage 从零超时改为相对等待 20 ms，客户端短暂忙时不再整批丢事件；过滤器新增事件构建/发送/跳过原因计数与最近扩展名诊断，协议升到 v8。
- r0 file-events 增加 --duration/--timeout/--json，空闲超时立即返回，不再无限阻塞；r0 filter-status 可直接查看过滤器计数。

## 0.16.3（2026-12-11）

- 从上游固定提交接入 ETF 双动量纯信号策略，新增仅源码版提供的 etf-signal 命令，读取本地价格 CSV 和带评估日期的报价 JSON；不接行情、不下单、不进入冻结版依赖。
- 更新 CSV 和报价 JSON 示例，补充历史日期、报价覆盖、缺失收盘价与输入错误的回归用例。本次验证限于静态检查。

## 0.16.2（2026-12-06）

- 补充 WESP 回归夹具，分别检查订阅失败、字段降级、通知收件和清理确认，保留 FS 3001 路径回归断言。
- 补充明文 HTTP/1、DNS、TLS SNI 的离线解析与换代夹具，以及 Guard 规则更新、隔离授权、Web 启停和失败状态的回归夹具。
- 同步两套驱动的独立构建、签名和回退说明。仅审阅源码，未运行测试或探针，未重建、签名或加载驱动；Volume/Boot 真实收件和隔离 VM 验收仍未完成。

## 0.16.1（2026-12-06）

- 修复主动防御分页签无样式：.subtab 引用了 :root 从未定义的 --border / --text / --text-dim，导致四个页签边框、底色、文字色全部落空，选中态与未选中态在界面上完全无法区分 （实测两者计算样式一致）。
- 首页概览卡补图标与层次：四张统计卡改为「图标 + 标题/数值/副标」结构，图标底色随状态 （正常/危险/强调/未启用）变化；新增 --shadow-lift 悬浮阴影，卡片可点击性更明确。 未启用态数值降一档字色，不再与有数据的卡片抢同一视觉权重。
- 主按钮与模式卡层次：主按钮改渐变 + 主题色投影；模式卡悬浮态使用 --shadow-lift； 选中模式卡补 1px 强调描边。
- 面板条目与表格排版：启动项/信任区等条目标题加粗、长命令与哈希降档等宽显示， 与标题拉开层次；结果表表头加字距、行高加大；空态补径向光晕与图标投影， 深色下改用极淡光晕避免发紫。
验证：真实 HTTP 服务 + 浏览器逐面板验收（12 个面板全部可见、无横向溢出、无未加 title 的截断文本）；浅色/深色两套主题、1440×900 与 1100×820 两种窗口均已实测； node --check app.js 通过。

## 0.16.0（2026-12-05）

- 新增独立的 DreamAVWfp ALE callout 源码、ABI 2 和 wfp-driver 命令；未就绪时网络界面明确显示回退到 Windows 防火墙。
- 新增独立的 DreamAVGuard minifilter 源码和 guard-driver 命令；专用目录内的受控文件操作先提交写前内容和 SHA256，支持核对中断事务和按哈希回滚。
- 两套驱动均不随应用自动安装或加载。Guard 仅支持路径级进程策略和受控文件内容事务，不是系统目录保护或透明回滚。
- 两套 x64 驱动的 Release 构建均通过 MSVC 静态分析（项目源码零诊断）、InfVerif /w 和 Inf2Cat；两套包共 6 个 SYS、INF、CAT 的 SHA256 已独立复核。包未签名，未进行 VM 运行验收。

## 0.14.3（2026-11-28）

- R0 新增有界线程创建/退出审计及 CLI 状态、事件读取入口；进程退出纳入观察事件。
- 受保护目标句柄削减增加 PROCESS_VM_READ 与部分查询权限；仍不是任意内核攻击者防护。
- 控制驱动新增 INF/CAT 包构建、显式签名安装、demand-start 默认服务及身份核验卸载；默认发布仍不带驱动二进制、不安装、不启动。
- 隔离 Release 构建：控制驱动 PE、InfVerif /h、Inf2Cat 均通过，SHA256 52EFF2EC887C45459C4EA144F0DFB54DE57C957378248AF155AFC8A9707C3FD2。

## 0.14.2（2026-11-28）

- 白签名库扩到 6228 条匹配项（基础主体 475，规范化唯一 5579），新增常见法律后缀别名。
- R3 命令行规则 41→45：netsh portproxy、Winlogon 隐藏账户、加入管理员组、 WMIC 远程创建进程；仍只告警。
- 恶意网址库：本地上限 5,000,000 条；接入 URLhaus 镜像、钓鱼镜像、Phishing Army、 BlocklistProject（钓鱼/诈骗/勒索）等公开源，按仿冒/远控/勒索/诈骗标注；应用运行时 默认 6 小时后台更新，支持手动/全量更新。
- 内存注入检查：只读扫描私有可执行内存中的 MZ/PE 头，并用 MalConv CNN 对区首部 打分；不是完整内存扫描，不结束进程。
验证：核心 pytest 568 passed / 1 个 WESP 生命周期环境失败（R0 3 个测试文件因外部协议头/模块不匹配自动跳过）；ui_smoke 全部 PASS； dotnet build 0 错误 1 warning。

## 0.14.1（2026-11-28）

- 统一 R0 保护进程名单锁与 push-lock 临界区，未处理的 IRP major 请求显式回绝。
- 修正文档中的 R0 能力边界；发布构建提供显式可选驱动二进制打包，默认不安装、不加载。
- DreamAV 包版本对齐到 0.14.1，旧发布目录保持不变。

## 0.14.0（2026-11-28）

- 安装包内层全量喂模型：PE 走树+CNN，脚本/文本/二进制/压缩包也按批送入同一字节 CNN； 默认 installer_all_files_model=true，不再只扫 PE/脚本。
- 拆包提速：内层并行线程 4→8；非 PE 改为 32 条/批推理；大文件只读 CNN 首尾窗口。 合成 96 个内层条目热态实测：1 线程 2.501s、4 线程 1.621s、8 线程 1.162s。
- 常驻拆解 worker：连续扫描多个壳/安装包时复用同一子进程，合成样本后续请求 0.158s（一次性 spawn 约 4.0s）；首次仍付启动成本，原生崩溃自动回退一次性进程。
- 白签名库扩到 6228 条匹配项（基础主体 475 个；规范化唯一 5579 条）。新增 88 个 来自 42,896 个白样本签名审计的公司/机构主体；仍是 O/CN 整串等值 + 链校验。
验证：pytest（见交付说明）、UI smoke、dotnet build；R0 未改。

## 0.13.4（2026-11-28）

- 增加显式开启的 R0 进程和线程句柄防护。按运行中的进程对象登记目标，只削减 Windows 支持修改的敏感访问权限；默认不启用。
- 增加内核映像加载审计和独立队列。两套 R0 命令行均可查看回调状态和统计，读取审计事件；不自动安装或加载驱动。
- 修正 R0 路径和值名的 UTF-16 长度计算；新增独立构建输出选项，保留现有发布包。

## 0.13.3（2026-11-22）

- 移除进程退出事件：现有回调只能观察退出，不能阻止退出；额外退出事件只会增加有限内核事件队列的压力。
- 对齐浏览器扩展的子域权限申请与说明；移除规则不会擅自撤销浏览器站点授权，并声明 DNR 重定向所需的本地告警页资源。
- 补充 R0 进程、内存、注册表、文件/磁盘和网络能力边界，并修正宿主异常退出时本地服务行为的说明。
验证：静态源码与文档检查；未运行浏览器、测试、构建或驱动。

## 0.13.2（2026-11-22）

- 增加浏览器本地域名拦截扩展：用户维护域名规则，匹配时阻止顶层导航并显示扩展内告警页；不宣称为系统级网络过滤或远程威胁情报。
- 发布包纳入 browser-extension 源码，部署时替换扩展目录。
验证：静态检查；未运行浏览器、扩展、测试、构建或驱动。
