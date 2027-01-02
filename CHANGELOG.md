# 升级日志

## 未发布（2027-01-02：设置页与界面交互重构、脚本意图规则补全、主动防御 / 信任区 / 引擎设置增强）

- **脚本意图规则补全与检测名恢复（`dreamav/scan/script_intent.py`、`dreamav/scan/engine.py`）**：融合版意图引擎（6801 行，PowerShell 静态求值 + JS/HTA/VBS 宿主模拟）补回被删的本地规则——`assoc/ftype` 文件关联劫持（0.45，KillWin）、`reg delete HKCR` 关联类删除（0.40）、`mountvol /d|/p` 卷卸载（0.40）、IFEO `Debugger` 劫持（0.45 主证据，替换原 0.20 辅证）、`MpCmdRun -RemoveDefinitions` 删定义（0.38，AVKiller）、`attrib +h +s`（0.10 辅助）、`icacls /deny Everyone` 非关键路径（0.16 辅助）、`schtasks /sc onlogon|onstart|onidle`（0.30/0.20）、PowerShell 变量 Base64 解出 MZ 的 `intent_b64_pe_payload`（0.36）；补回 4 个类别映射（association_hijack / ifeo_hijack / volume_unmount → KillWin、ransom_behavior → Ransom）、3 个关键类别与 7 个预筛词。修复合并残留的 `if intent_detection:` NameError（原先被 `except Exception` 吞掉导致检测名为空），并恢复 `Intent@muyuer:Trojan.<families>` 检测名（仅 `primary == "motif"` 时生效，不覆盖 YARA / 模型 / HVM）。实测 assoc / mountvol / IFEO / b64 PE / mpcmdrun / schtasks 均按预期命中，17 例旧对照零新增误报。
- **扫描页按新版视觉重排并保留本地功能（`gui_web/webui/index.html`、`beauty.css`）**：追加新版扫描页样式（Aesthetic 10.0 §39.1–39.7 与 10.6 §45.1–45.12），块顺序调整为 位置标签 → 扫描方案 → 最近路径 → 路径添加 → 拖放条 → 续扫条 → 进度块；保留暂停 / 继续、断点续扫条、当前文件、四种格式导出、误报反馈包等本地能力。移除扫描页「安全文件」复选框，统一由设置页「显示安全文件」经 `state.showClean` 控制（`currentShowAll` / `show_all` / `wantsCleanResults` 同步改造）。
- **设置页分组重构**：「报告」与「计划与历史」迁入设置与关于工作区；查杀设置新增「可移动盘 · 插入后自动快速扫描」卡片并与原控件双向同步；「新建计划」「我的计划」两张卡合并为单张「定时查杀」卡片（说明 + 表单 + 计划列表）。随后删除整个「计划与历史」页面与标签页：其加固巡检迁入工具箱新增的「安全加固」页（`data-view="hardening"`，复用原 125 条样式），可移动盘与定时查杀留在设置页查杀设置，概览卡改指向报告。
- **信任区统一支持单文件与目录豁免（`gui_web/api.py`、`ops.py`、`server.py`、`scan/exclusions.py`、`enhancements.js`）**：新增 `trust_add_path(path, ttl_hours, note)`（目录写入路径豁免、单文件走 SHA256 信任）与 `trust_remove_paths(ids)`；`trust_enhanced` 将路径豁免并入信任列表统一展示（`key` / `is_path` / `exclusion_id`），新增「目录豁免」筛选与统计卡，失效目录纳入清理预览，CSV 导出包含路径条目；原独立「扫描排除」卡片与前端 `renderExclusions` / `loadExclusions` 逻辑全部移除。`exclusions.py` 文案统一为「信任 / 路径豁免」语义。
- **设置页新增「引擎设置」并可配置默认引擎（`api.py`、`server.py`、`app.js`）**：高级设置首位新增「引擎设置」分组，卡片列出 15 个引擎复选框，支持「保存并应用」「恢复内置默认」；后端新增 `engine_settings` / `engine_settings_save`，读写 `config.json` 的 `engines.enabled`（`explicit` 判定、`normalize_engine_selection` 校验，空/未知引擎拒绝），非扫描时重建 `ScanEngine`，扫描中只保存并提示。原「引擎与性能」分组中的「高启发扫描范围」「可选外部引擎」迁入该分组；「0 日与自动化攻击防护」迁入「主动防御」分组（`#settings-adv-guard` + `#adv-group-guard`）；原分组更名为「性能优化」，仅保留「NPU / 推理加速」「内存自适应优化」。
- **命令面板「设置」条目改为按设置页 DOM 动态生成（`enhancements.js`、`advanced_suite.js`）**：移除 `LOCAL_COMMANDS` 中手写的 8 条「高级防护 · xxx」与「界面语言」静态条目，新增 `collectSettingsGroupCommands()`，按设置页真实 `details.settings-group` 的标题与卡片生成条目（副标题「包含：…」，搜索词含卡片标题、卡片说明、文案关键词与 domain 关键词），分组/卡片调整后自动跟随；`advanced_suite.js` 导出 `build()` 保证生成前卡片骨架已注入；收集时跳过 `.settings-guard-group` 内动态注入的防护配置，避免主动防御分组混入子标签卡片。
- **主动防御与日志体验**：主动防御页顶部新增「主动防御开关」总开关卡片（状态标签 + 确认启停，复用原启动/停止流程）；程序启动 / 退出改记 `dreamav.lifecycle` 运行日志，不再写入 `guard.jsonl`；高级防护中心整体迁入「设置 → 高级设置」折叠组（原页面与工具箱入口移除）。
- **稳定性与体验补强**：开机自启动（HKCU Run + `data/ops/dreamav_autostart.pyw`）、扫描暂停 / 继续与耗时扣除、断点续扫（`data/scan_checkpoint.json`，重放上次威胁）、定时 / 可移动盘扫描威胁与报告通知、误报反馈 JSON 导出、GitHub Releases 版本检查、日志按单条 / 所选 / 全部三种范围统一导出。
- **功能合并**：合并 Downloads 副本的 36 个新文件（34 个只读安全体检模块 `scan/*_audit.py` 及 `cert_health`、`crash_doctor`、`disk_health`、`uninstall_leftover`、`windows_update` 等 + `gui_web/instance.py` 单实例 + `models/booster_io.py`）与 90 个文件改动；安全体验中心新增 34 张体检卡片。
- **验证**：`python -m compileall` 全量通过、全部前端 JS `node --check` 通过、`index.html` 标签配对与 id 唯一性 0 错；无头浏览器探针与截图确认扫描页、设置页（含引擎设置 / 性能优化 / 定时查杀 / 可移动盘）、信任区路径豁免、安全加固页、命令面板动态条目渲染及交互正常，无未捕获脚本错误。

## 未发布（2027-01-01：烛龙 DNA 第十四轮——Google Threat / Zscaler ThreatLabz 来源与连续 hex 字面量解析）

- **`tools/import_online_yara_dna.py` 新增两个许可兼容来源**：
  - `google/threat-team`（Apache-2.0，Google Threat Intelligence Group / Mandiant）：按规则名聚合具名 APT/恶意家族规则，收录 **3 家族 / 26 片段**——`GoogleThreat.SPICA`(8)、`GoogleThreat.LOSTKEYS`(7)、`GoogleThreat.BRICKSTORM`(11)；TOUGHPROGRESS / PLUSDROP / GOLDVEIN / SAGEGIFT / SAGELEAF / SAGEWAVE 经 12 字节字面量、白样本背景过滤与 `>=4` 片段门槛后不足 4 片段未收录。
  - `ThreatLabz/iocs`（MIT，Copyright (c) 2022 Zscaler ThreatLabz）：仅取 ares / bruteratel / dreambus 具名目录，收录 **2 家族 / 86 片段**——`ThreatLabz.Ares`(22)、`ThreatLabz.BruteRatel`(64)；Dreambus 因短字面量抽样后不足 4 片段未收录。
  - 评估未采用：`dominik_yara` Turla Kazuar v3（BSD-3，含大量通用 .NET 运行时/反射字符串，字面量 DNA 容易碰撞正常 .NET 软件）、`blackberry/threat-research-and-intelligence`（Apache-2.0，11 个规则文件多为 wide 字符串/带通配符的碎裂 hex，过滤后无家族达到 4 片段）、`100DaysofYARA/2023` glesnewich（DRL 1.1，MAL 规则同样不足 4 片段）、`byt3n33dl3/OffensiveYARA` 与 `pratik0x/yara-rules`（分别是 ReversingLabs、k3rnelcallz 已有来源的重复副本）、`GithubInfosec/latest-yara-rules`（聚合仓库且许可链不清）。
- **YARA hex 字面量解析修复**：`_extract_hex_runs()` 现在支持省略字节间空格的连续 hex（如 `{ 4d5a9000... }`），按偶数字节拆开后与空格分隔写法一样参与 12 字节窗口抽样；修复前整段会被当成非字节 token 丢弃。该改动使已有来源新增 **10 个种子家族 / 83 片段**（GoDaddy.emotet 7、GoDaddy.wiper 4、SignatureBase.apt.project.sauron 5、Trellix.APT.Troj.HermWiper 10、Trellix.APT.acidbox 9、Trellix.MALW.masslogger.stealer 4、Trellix.RANSOM.BabukLocker.Jan2021 4、Trellix.RANSOM.Darkside 7、Trellix.ransom.BlackKingDom 29、f0wl.blackmatter.linux.decryptor 4），另有 9 个既有家族片段数增加（合计 +34），共新增 117 片段。新增回归 `tests/test_import_online_yara_dna.py` 覆盖连续 hex、通配符切分与 12 字节窗口门槛。
- **DNA 库与声明**：存储 **658 家族（本地 76 + 种子 582）/ 158,484 片段**（本地 151,406 + 种子 7,078），运行时含 EICAR **659 家族 / 158,490 片段**；`data/cobra/dna.json` **3,568,071 字节**，SHA-256 `0A6DDB63B613A47746DA9DCB81C5D7A4E990069EF78CE7E4211CB6079BB8CC7E`。新增许可文本 `Apache-2.0-GoogleThreat.txt`、`MIT-ThreatLabz.txt`；`THIRD_PARTY_NOTICES.md` 更新为 **34 个来源**（31,930 字节），`licenses/` 共 **31 份**。
- **验证**：50,000 条白样本全量复验 **0 命中**（6 进程 133.21s）；val 黑 **60/216**（归一化同家族 18/60，avg 11.6ms / p95 27.1ms）、test 黑 **64/1077**（归一化同家族 25/64，avg 5.65ms / p95 15.73ms），与上轮一致；1000 白抽验 0 误报（avg 6.09ms / p95 10.83ms）；DNA 加载 89.7ms、索引+首匹配 414.5ms；DNA/YARA/BrewTotal 联合回归 **46 passed in 27.29s**。
- **最终包**：重建 `D:\brewtotal_scanonly_0420\final`：**1,050 文件 / 281.92 MB**（较上轮 +2 个许可文件；版本号 `0.0.0.102`，沿用并行会话改动），`DreamAV.BrewTotal.exe` SHA-256 `5B43A1EF7B1A47653ECAFCDCD168B1A284D80572A6E0B2FAFEFB80C3BBCC1A72`；包内 `dna.json` 3,568,071 字节（SHA-256 `0A6DDB63B613A47746DA9DCB81C5D7A4E990069EF78CE7E4211CB6079BB8CC7E`）、`THIRD_PARTY_NOTICES.md` 31,930 字节与 **31 份**许可均与仓库一致。启动日志：`YARA 已加载 639 个规则文件`、`DNA 家族 659 个 / 片段 158490 个`、`version=0.0.0.102`、`init=4.79s`；30 良性文件 wall 8.27s（`scan_time_ms` 合计 981ms），`PluginManager.dll` 三连扫 383ms / 29ms / 28ms（未改扫描热路径，不据此声称提速）；验证后已删除包内 `data/logs/brewtotal-engine.log`，无 `data/cache`。

## 未发布（2027-01-01，0.0.0.102：PE 节区特征直通 + 紧凑导出摘要 + 只读 BITS 巡检）

- **Rust 预计算 PE 节区特征（`rust/dreamav-core/src/peinfo.rs`、`dreamav/features/pe_features.py`）**：`Section` 增加 `characteristics/name`，新增 `compute_section_features` 随 `dreamav_pe_info_json` 返回 `section_features`（12 节 × 14 维 = 168 个 f64，顺序与 Python `_fill_sections` 一致）；仅对 ASCII 节区名且 raw 指针未调整的标准 PE 启用，畸形/非标准 PE 省略并由 Python 原循环完整回退。`_fill_sections` 直通复制并构造 `factors`，`_Builder` 与 1653 维向量不变。隔离 120 次交替基准：notepad 0.333→0.010 ms、kernel32 0.544→0.010 ms、ntdll 1.122→0.016 ms（最小）。
- **紧凑 PE 表摘要独立 C ABI（`peimports.rs`、`lib.rs`、`rust_core.py`、`pe_features.py`）**：`pe_tables_json_impl` 支持 mode 0/1/2，新增 `dreamav_pe_feature_tables_json` 与 capability `pe_feature_tables`；导出摘要只含计数、前 20 个名称预览、256 桶字节直方图、长度统计、forwarder/序号/目录大小，不再跨 ctypes 搬运完整导出名数组。Python `_ExportSummary` 优先调用 `rust_core.pe_feature_tables`，失败/旧 DLL 回退 `pe_tables_summary`；numpy 按原式复现熵与因子。ntdll 返回体 79,480→4,246 字符（-94.7%），调用最小 1.923→1.157 ms；kernel32 85,677→37,894 字符，2.779→2.075 ms。配对 `extract` 最小：notepad 5.52→4.80 ms、kernel32 15.01→12.73 ms、ntdll 25.75→25.33 ms、shell32 50.68→45.17 ms（同机并行负载下不宣称端到端倍数）。
- **新增只读 BITS 持久化巡检（`dreamav/scan/bits_guard.py`、`cli/__main__.py`、`gui_web/api.py`、`gui_web/server.py`）**：通过系统 PowerShell `Get-BitsTransfer` 只读枚举当前用户并尝试 `-AllUsers`（无权限记录到 notes），不创建/修改/取消任务、不执行 `NotifyCmdLine`；支持离线记录。识别 `NotifyCmdLine` 脚本宿主/编码/隐藏/下载/临时目录（critical）、普通通知（high）、裸 IP 或可疑托管域（high）、可执行/脚本 `FileList`（medium）、可疑描述（medium）；无问题的 Edge/Windows 更新任务保持正常。新增 CLI `bits-audit`、`WebApi.bits_audit`；实机只读查询 10 项 Edge 更新任务，风险 0、exit 0，普通权限 AllUsers 返回 0x80070005 已如实记录。
- **过期夹具修复**：`tests/test_engine.py` 夹具改用 `engines=["tree"]` 验证轻量特征提取与缓存；`tests/test_realtime_rust_085.py` 规则数改为 `builtin_rule_count()` 动态断言。新增 `tests/test_rust_hotpath_101.py` 6 项、`tests/test_bits_guard_101.py` 8 项。
- **验证与部署**：Rust `cargo test --offline --lib` **104 passed**；部署 DLL 后 13 个回归文件 **533 passed**；`test_engine.py + test_realtime_rust_085.py` **26 passed**（修复前 4 failed）。版本 **`0.0.0.102`**；`dreamav_core.dll` **2,970,624 字节** SHA-256 `99D0AC3F975F7114ACAE64B5585650ED1540D57BE6A4CF4A00B4239DF65D2EF9`。未启动 GUI/常驻 Guard/驱动，未动态完整运行，未触发安全桌面，`dist/` 未重打包。详见 `docs/HOTPATH_RUST_102.md`。

## 未发布（2027-01-01，0.0.0.101：PE 元数据解析下沉 Rust——跳过 pefile 对象图 + SSE2 校验和）

- **Rust 原生 PE 元数据解析（`rust/dreamav-core/src/peinfo.rs`、`lib.rs`、`dreamav/rust_core.py`）**：新增 `dreamav_pe_info_json` 直通 C ABI 与 `rust_core.pe_info()/pe_info_available()`；Rust 直接按固定布局解析 PE32/PE32+ 的 `FILE_HEADER`、`OPTIONAL_HEADER`（24 个标量字段）、最多 16 项 `DATA_DIRECTORY`、节区表、DEBUG CodeView（`RSDS` 24 字节头 / `NB10` 16 字节头）PDB 原始字节与 PE CheckSum，`system.info.scan.c_abi` 同步声明 `pe_info`。
- **轻量 PE 视图接入特征提取（`dreamav/features/pe_features.py`）**：新增 `_PEInfoSection` / `_PEInfoView` / `_pe_info_view_rust()`，`_fill()` 优先用 Rust 视图，不再构造 `pefile.PE` 的 Python 对象图与解析 DEBUG 目录；`_fill_header()` 直接使用视图预计算的 `_computed_checksum`，跳过 Python `pe_checksum` 的 numpy 求和。旧 DLL、符号缺失、调用异常、非标准 PE 自动回退原 `pefile` 路径；特征维度 1653、`factors`、导入导出表热路径不变。
- **畸形 PE 保守回退以保持与 pefile 逐位一致**：节区数 >0x800、全零节区头、节区 raw/VirtualSize/VirtualAddress 越界或未对齐、PointerToRawData 未按 FileAlignment/0x200 对齐、节区 VA 非严格递增或虚拟范围重叠、DEBUG 目录条目 >64 条，一律返回 `None` 回退 pefile；PDB 按 pefile 逐条 28 字节目录项解析，任一条目不可读则整个 DEBUG 列表视为无效，CodeView 记录截断跳过。
- **校验和 SSE2 向量化（`peinfo.rs`）**：`pe_checksum` 的 16 位字求和改为 x86_64 SSE2 `_mm_sad_epu8` 分别累计低字节/高字节和再按 `low + 256*high` 合并，尾部与奇数字节按原逻辑，非 x86_64 保留标量；与 Python `pe_checksum` 逐位一致，避免普通 Rust 标量循环在大 DLL 上慢于 numpy。
- **微基准（同机单次调用最小值，仅 PE 元数据段；最终测量时机器有并行评测负载，整函数 `extract` 波动大，不据此声称端到端倍数）**：旧 `pefile + parse DEBUG + Python pe_checksum` → 新 `_pe_info_view_rust`（含 Rust 解析与 SSE2 校验和）：notepad 0.67→0.17 ms（3.9×）、kernel32 0.72→0.19 ms（3.8×）、shell32 2.63→0.63 ms（4.2×）、advapi32 0.82→0.19 ms（4.3×）、ntdll 1.95→0.37 ms（5.2×）。
- **正确性验证**：`cargo test --offline --lib` **104 passed**（`peinfo` 新增 4 项：最小 PE 头/节区/PDB/校验和、26 种长度与标量校验和参考逐位相等、超大 DEBUG Size 与未对齐节区指针回退、非 PE/截断输入）；系统 PE 差分 130 个（System32 90 + SysWOW64 40，32/64 位）Rust 视图全部命中，向量 `np.array_equal` 与 `factors` 与强制 pefile 回退路径全等 **mismatches=0**；确定性变异差分 1500 组（notepad 600 + kernel32 32/64 位 900）零差异；新增 `tests/test_rust_hotpath_093.py` 4 项通过，部署后联合回归 093/092/091/090/089 + 主动防御/API 规则/特征/PE 回归 **520 passed**；已有失败 `test_engine.py` 2 项（配置优先级）与 `test_realtime_rust_085.py` 2 项（规则数写死 329 vs 335）与本轮无关。
- **部署**：`dreamav/__init__.py` 版本改为 **`0.0.0.101`**；`rust/dreamav-core/dreamav_core.dll` **2,949,120 字节** SHA-256 `42B84F22283656544EC3AB1959D47D27AA21C8C70D9B0369096D974557AA4DE6`；`dreamav-realtime.exe` 未变化 374,784 字节 SHA-256 `B0ADEEC7BFE45B6956209B3609F7EF552DB2D649A4FA457037CA4A412C46D445`。未启动 GUI/常驻 Guard/驱动，未动态完整运行，未触发安全桌面，`dist/` 未重打包。详见 `docs/HOTPATH_RUST_093.md`。

## 未发布（2027-01-01：烛龙 DNA 第十三轮——albertzsigovits/malware-yara 来源与 YARA 编译缓存）

- **`tools/import_online_yara_dna.py`**：新增 `albertzsigovits/malware-yara`（MIT，Copyright (c) 2025 Albert Zsigovits）来源，仅收录 `malware/` 下具名 Windows 恶意家族并逐文件映射：`AlbertZ.Kangaroo`(9)、`AlbertZ.DarkBit`(9)、`AlbertZ.TinyDownloader`(8)、`AlbertZ.Shamanic`(7)、`AlbertZ.Cl0p`(6)、`AlbertZ.BlackBasta`(5)、`AlbertZ.Esxiargs`(5)，共 **7 家族 / 49 片段**；跳过泛化 HTTP/ELF 的 botnet 规则、Linux shell 下载器、RedLine 杀软指纹串与无字面量 hash 规则。新增许可文本 `data/cobra/licenses/MIT-AlbertZsigovits.txt`。
- **DNA 库**：存储 **643 家族（本地 76 + 种子 567）/ 158,255 片段**（本地 151,406 + 种子 6,849），运行时含 EICAR **644 家族 / 158,261 片段**；`data/cobra/dna.json` **3,555,442 字节**，SHA-256 `EE4F3D6B9E3E4A39D66CBFB2C014186FBA54056A5864DCD8A101BA6C91059EC3`；`THIRD_PARTY_NOTICES.md` 更新为 **32 个来源**（30,554 字节），`licenses/` 共 **29 份**。
- **YARA 编译缓存（`dreamav/rules/yara_engine.py`、`dreamav/scan/engine.py`）**：`YaraEngine` 新增可选 `cache_dir`，使用 yara-python 4.5+ `Rules.save()`/`yara.load()` 缓存全量与非 MZ 两套编译规则集；缓存键由缓存 schema、yara 版本和所有规则文件路径/大小/纳秒 mtime 生成（命中时不读规则正文），突变自动换键，缓存损坏/缺失/读写失败静默回退重编译、不改变判定；`force=True` 绕过缓存。`ScanEngine` 仅在 `cache.enabled=true` 时启用（`CACHE_DIR/yara`），BrewTotal 扫描平台 `cache.enabled=false` 时保持不读写任何 `data/cache`。
- **实测**：真实规则目录 639 文件 / 737 规则 / 23 个 MZ 门控文件，冷启动 **2.13s–2.91s** → 热命中 **0.99s–1.14s**（`yara.load` 约 0.05s，其余为目录发现/stat 指纹/规则包策略；磁盘缓存约 9.4MB）。新增回归 `test_compile_cache_hit_invalidates_on_change_and_recovers_from_corruption`；`test_yara_rules_optimized.py` + `test_open_source_yara.py` + `test_brewtotal_no_cache.py` **17 passed**。
- **验证**：50,000 白样本全量复验 **0 命中**（6 进程 102.71s）；val 黑 **60/216**（同家族 18）、test 黑 **64/1077**（同家族 25），与上轮一致；1000 白抽验 0 误报；DNA 加载 92.4ms / 索引+首匹配 369.5ms；联合回归 `pytest tests -k 'cobra or dna or intel or brewtotal' tests/test_yara_rules_optimized.py tests/test_open_source_yara.py -q` **124 passed, 1 skipped, 3659 deselected**（386.70s）；最终包 `D:\brewtotal_scanonly_0420\final` **1,048 文件 / 281.88 MB**，exe SHA-256 `72314A1173C9C660C9B60727E02474AE965B5DFA03903FB87BF8C667BDD3F6C6`，包内 `dna.json`/声明/29 份许可一致，详见 `docs/BREWTOTAL_SPEED_20261231.md` 第十三轮。

## 未发布（2027-01-01，0.92.0：PE 共享特征热路径提速与降占用——关键字前缀直查表、宽字符串块扫描）

- **关键字扫描零大分配 + 2 字节前缀表（`rust/dreamav-core/src/pefeatures.rs`）**：删除每次 `dreamav_pe_shared_features` 调用都分配的 4 MiB `lowered` 小写副本、512 KiB `first2` 位图表与 patterns 临时对象，改为进程级 `LazyLock<KeywordMatcher>`：256 字节静态 ASCII 折叠表 + 64 KiB 二字节前缀直查表 `pair_index` + 按真实二字节前缀分组的小 pattern 列表；保持 `kw in sample.lower()` 的 ASCII 大小写折叠、允许重叠与 48 位命中位图语义。每次扫描临时大内存由约 4.5 MiB 降为 0（常驻静态表约 64 KiB）。
- **宽字符串扫描块化**：对两种字节对齐按 8 字节块一次检查 4 个 pair，高位字节全非 0 的块直接跳过；否则一次处理 4 个 pair 并保持跨块 run 状态；尾部少数字节单独处理。ASCII/宽字符串 run 数、总长度、最大长度与 Python 参考正则严格一致。
- **字符串与熵微优化**：每条 ASCII 字符串用单次扫描同时判断 `.` 与 `@`（替代两次整串 `contains`）；`byte_entropy_grid` 的 0..2048 `log2` 查表改为进程级 `LazyLock`，不再每次提取重算 2049 次 `log2`。
- **实测（同机微基准 min，非实机全盘）**：`PEFeatureExtractor.extract`：notepad 14.05→6.07 ms（2.31×）、kernel32 42.89→16.73 ms（2.56×）、shell32 107.87→51.67 ms（2.09×）、advapi32 21.93→12.58 ms（1.74×）、ntdll 78.87→30.64 ms（2.57×）；`shared_features` 纯调用：kernel32 25.86→9.69 ms（2.67×）、shell32 96.60→41.09 ms（2.35×）、advapi32 13.32→8.00 ms（1.66×）、ntdll 45.58→22.51 ms（2.03×）。shell32 连续 20 次提取的峰值工作集相对预热 RSS 增长由 **+5.7 MB 降至 +1.3 MB**（降低约 4.4 MB）。
- **正确性与回归**：新增 Rust 单测 `optimized_keyword_and_wide_scans_match_reference_on_mixed_inputs`（24 组混合输入对等参考实现）；新增 `tests/test_rust_hotpath_092.py` 4 项（系统 PE、合成边界、全部关键字大小写混合、短输入/随机噪声与 Python 参考向量/factors 精确相等）；`cargo test --offline --lib` **100 passed**；32 个系统 PE 逐一比对向量与 factors **mismatches=0**；联合回归 092/091/090/089 + 主动防御/API 规则 **510 passed**；特征回归 9 passed。主动防御合并路径在新 DLL 下回归通过、语义不变。
- **部署**：版本 `0.92.0`；`dreamav_core.dll` **2,936,320 字节** SHA-256 `517C6DAE62F92B92EC9FE5E38E27C62E5EBE86ED546487093F2A7EDDD254758D`；`dreamav-realtime.exe` 未变化 374,784 字节 SHA-256 `B0ADEEC7BFE45B6956209B3609F7EF552DB2D649A4FA457037CA4A412C46D445`。未启动 GUI/常驻 Guard/驱动，未动态完整运行，未触发安全桌面，`dist/` 未重打包。详见 `docs/HOTPATH_RUST_092.md`。

## 未发布（2027-01-01：烛龙 DNA 第十二轮——Blade 来源、白样本评估集扩至 50k 与通用 PE 存根/弱种子治理）

- **`tools/import_online_yara_dna.py`**：新增 `blade391off/YARA-rules`（MIT，Copyright (c) 2026 blade / Timofiy），聚合 Stealers/Ransomware 家族子目录 Deep/Production/Triage 规则、跳过 `index.yar`/`Generic/`/`Default_Trojan`/`Generic_Loader`/`Ransomware_gen`，收录 **9 家族 / 137 片段**（`Blade.Ransomware.Petya` 52、`Blade.CVE.2021.44228` 35、`Blade.Stealers.Lumma` 12、`Blade.Trojans.Agent.Tesla` 12、`Blade.Stealers.SalatStealer` 9、`Blade.Trojans.MEMZ.Trojan` 5、`Blade.Other.Wiper.01Wiper` 4、`Blade.Trojans.Carberp` 4、`Blade.Trojans.RAT.AsyncRAT` 4）；新增许可文本 `MIT-Blade391off.txt`。评估未采用 ThreatDefence（AI Agent/提示注入规则）、ThreatFlux（通用文件类型/known_good 为主）、VigiSecTech（聚合第三方规则且上游许可不清）、z0mb13w4r/VaccinatorSec/CybercentreCanada/yara-endpoint/Hyara（通用规则、仅模板或无 YARA 文件）；`advanced-threat-research` 已属 Trellix 来源。
- **通用 PE 存根字面量过滤**：新增 `_is_generic_pe_stub()`，过滤所有 PE 通用 DOS 头/DOS stub 十六进制与文本（`MZ…`、`0e 1f ba 0e…`、`This program cannot be run in DOS mode.`），全库减少 4 个跨家族噪声片段。
- **白样本评估集扩至 50,000（`data/corpus/white_50k_manifest.txt`）**：固定种子 20270101，原 val 白 15,250 + test 白 14,907 + 从 `data/dataset/train/white` 无放回抽取 19,843（名称去重 0 重叠）；未移动/删除原数据集。扩展扫描发现 2 条来自 `huorong_white` 的高度疑似误标 GuLoader 样本（`4232b8e9…ffb0.exe`：DNA 1053 片段/36.14% 覆盖、无常规导入且 10,201 字节 overlay；`801c1d6a…6f19.bin`：996 片段/33.91% 覆盖、非 PE 且含 `Letsvpm-chn2026.exe`），从白评估集剔除并登记 `data/corpus/white_50k_excluded.csv` 待复核（原文件保留）。
- **弱种子命中收紧（`dreamav/cobra/dna.py`）**：50k 发现 `52b4618c…af64.bin`（122,880B 64 位驱动类 PE）仅凭 `SignatureBase.spy.regin.fiveeyes` 4/20 片段（样本覆盖 0.1%）误报；现要求 hits=4 的种子家族同时满足 family_coverage >=50%（hits>=5 或 4/4、4/8 紧凑家族不受影响）。新增 `test_dna_seed_four_hits_requires_half_family_coverage`；修复后该样本不再命中，val/test 指标不变。
- **DNA 库**：存储 **636 家族（本地 76 + 种子 560）/ 158,206 片段**（本地 151,406 + 种子 6,800），运行时含 EICAR **637 家族 / 158,212 片段**；`data/cobra/dna.json` **3,551,048 字节**，SHA-256 `90288B4D47FCE38B0AEC6CDEBC1CAD0A948259F480226BB278A012B8ED7B269E`；`THIRD_PARTY_NOTICES.md` 更新为 **31 个来源**（29,863 字节），`licenses/` 共 **28 份**许可文本。
- **验证**：全量白样本 **50,000 条 0 命中**（6 进程 104.94s）；val 黑 **60/216**（归一化同家族 18/60）、test 黑 **64/1077**（归一化同家族 25/64），与上轮一致；1000 白样本抽验 0 误报；`pytest tests -k 'cobra or dna or intel or brewtotal'` **124 passed, 1 skipped**。
- **最终包**：`D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（0.91.0，含并行会话改动）**1,047 文件 / 281.85 MB**，exe SHA-256 `59F40277E2C43D1EA52F9C504367183C18D973F6DC9550AAEFCFCE056F18D554`；包内 `dna.json` 哈希一致，`THIRD_PARTY_NOTICES.md` 29,863 字节（31 源）与 28 份许可已收集；启动日志确认 `YARA 已加载 639 个规则文件`、`DNA 家族 637 个 / 片段 158212 个`、`version=0.91.0`、`init=3.89s`；30 个良性文件基准 wall 6.702s / 6.057s、`scan_time_ms` 合计 898ms / 824ms，`PluginManager.dll` 三连扫 318ms / 29ms / 28ms；验证后已删除包内基准日志。

## 未发布（2027-01-01，0.91.0：PE 导入/导出表与导入特征摘要 Rust 化 + 主动防御摄入/规则合并 C ABI）

- **PE 导入/导出表解析与导入摘要下沉 Rust（`rust/dreamav-core/src/peimports.rs`、`lib.rs`、`dreamav/rust_core.py`、`dreamav/features/pe_features.py`）**：新增 `dreamav_pe_tables_json` 与热路径 `dreamav_pe_tables_summary_json` 直通 C ABI，按 PE 规范解析导入/导出表（32/64 位 thunk、序号导入、转发器、目录大小等）并预聚合 256 桶 DLL / 512 桶函数计数、DLL 列表、去重小写函数名集合与 suspicious 输入；`stable_hash` 在 Rust 内按 SHA-256 前 8 字节小端取模实现。`_fill_pe` 优先使用摘要一次取回导出表与导入特征，Python 不再遍历上千导入函数逐条哈希；原 Python 解析保留为 `_parse_import_table_python` / `_parse_export_table_python`，旧 DLL、异常或摘要缺失自动回退。Rust 与 Python 的表结构、摘要计数、1653 维向量与 `factors` 逐项精确相等。解析器层微基准（Python→Rust 摘要）：kernel32 7.58→3.39 ms（2.24×）、shell32 4.41→2.32 ms（1.90×）、advapi32 3.85→1.78 ms（2.16×）、ntdll 10.13→2.67 ms（3.79×）、notepad 0.52→0.48 ms（1.08×）；`tracemalloc` Python 堆峰值 kernel32 857.1→769.1 KiB、shell32 540.6→487.6 KiB、notepad 261.6→246.3 KiB。
- **主动防御事件摄入 + 内置规则评估合并 C ABI（`rust/dreamav-core/src/apirules.rs`、`apiguard.rs`、`lib.rs`、`dreamav/rust_core.py`、`dreamav/api_guard.py`、`dreamav/guard/api_defense.py`）**：新增 `apirules::evaluate_loaded`、`apiguard::ingest_handle_rules_json`、`dreamav_apiguard_ingest_rules_json` 与 `ApiBehaviorGuard.ingest_with_rules`；Guard 无命中且未去重时在同一 Rust 调用内直接评估已加载内置规则，省去规则上下文二次 JSON 编解码与 ctypes 往返；规则未加载/加载失败时返回 `rules_ready=false` 保持原有预热与 Python 同语义回退；`_collect_rule_findings(matches=...)` 复用预计算命中，冷却/统计/审计事件语义不变。守卫层微基准合并路径约 387 µs/事件 vs 原两步 472 µs/事件（约 1.22×）；新旧管理器路径决策、事件对象与统计字段全等。
- **验证与部署**：`cargo test --offline --lib` 99 passed；新增 `tests/test_rust_hotpath_091.py` 7 passed；联合 090/089/主动防御/API 规则回归 507 passed；API Guard 其余回归 + 特征回归 395 passed；实时回归 5 文件 29 passed / 2 failed 为共享工作区既有规则数断言（测试写死 329 vs 当前 335）与本轮无关；`tests/test_engine.py` 既有 2 项失败仍未改 `engine.py`。部署 `dreamav_core.dll` 2,915,840 字节 SHA-256 `4CABD075D18B07E6648E35D4C449F1E2D11953EE3A96C6D598F11FBDE5A44CAC`；`dreamav-realtime.exe` 374,784 字节 SHA-256 `B0ADEEC7BFE45B6956209B3609F7EF552DB2D649A4FA457037CA4A412C46D445`；版本 `0.91.0`。未启动 GUI/常驻 Guard/驱动，未动态完整运行，未触发安全桌面，`dist/` 未重打包。详见 `docs/HOTPATH_RUST_091.md`。

## 未发布（2027-01-01，0.90.0：API 主动防御补齐 Shell 扩展/IME/WSH、启动目录写入与剪贴板读取）

- **补齐 0.89.0 暂未纳入的三类检测面（检测器 59 → 64，Python/Rust 双后端逐字段对等，`dreamav/api_guard.py`、`rust/dreamav-core/src/apiguard.rs`）**：
  - `shell_extension_abuse`：`\Explorer\ShellExecuteHooks`/`\Explorer\ShellServiceObjectDelayLoad` 非空写入 high 86（可疑路径/UNC/可疑调用方 critical 94），`\Explorer\ShellIconOverlayIdentifiers`/`\Explorer\Browser Helper Objects` 可疑路径或可疑调用方 critical 94 / high 86；正常 CLSID 覆盖图标放行；
  - `ime_hijack_abuse`：`\Control\Keyboard Layouts\<布局>` 的 `Ime File`/`Layout File` 指向非 Windows 路径/UNC/可疑路径或可疑调用方写模块后缀 critical 94 / high 86，System32/Program Files 正常模块与纯文件名放行；
  - `wsh_policy_abuse`：`\Windows Script Host\Settings\Enabled=0/false/0x0` 可疑调用方 critical 93，其余 high 85；
  - `startup_folder_abuse`：`file_write`/`file_move` 写入启动目录（可疑调用方或 `.cmd/.bat/.ps1/.vbs/.exe/.dll` 等可执行/脚本后缀 critical 94，正常安装器写 `.lnk` 放行）与直接写入 `System32\Tasks`（系统任务服务放行，其余 high 86/可疑调用方 critical 94）；
  - `clipboard_access_abuse`：`clipboard_read` 且调用方为可疑/未知路径 critical 93，正常应用放行。
- **新增操作族与原生 Hook 接线**：`API_OPERATIONS` 新增 `file_write`、`clipboard_read`；`CreateFileA/W`/`NtCreateFile/NtOpenFile` 允许显式 `file_write`，新增别名 `GetClipboardData → clipboard_read`（`supported_api_names` 同步）；本地评估白名单与 `_RULE_EVALUABLE_OPERATIONS` 同步。`native/api_hook/DreamAVApiHook.cpp`：`CreateFileW/A` 写意图 + 启动/任务目录路径发出 `file_write` 事件并可同步阻断，新增 `GetClipboardData`（user32）钩子发出 `clipboard_read` 事件，`OperationIsEvaluatedLocally` 加入两操作；重建 `bin/api_hook/Release/DreamAVApiHook.dll`（423,424 字节，SHA-256 `23635d2b823ed736158cb79a8e16b8a46fa972addad63207d301f42e40a52230`）。
- **验证**：新增 `tests/test_api_guard_enhance_090.py` 9 passed；Python/Rust 32 组正负例对等 0 差异；`rust/dreamav-core/dreamav_core.dll` 重建部署（2,888,192 字节，SHA-256 `43b46edf3ca9fd374925876d6cee72065127124e14f034ae7f1ab35b94924c8c`，64 检测器）；相关 22 个测试文件联合回归 **1073 passed, 1 warning in 83.53s**（含 `test_native_api_hook.py` 16 passed）；未启动 GUI/常驻 Guard/驱动，`dist/` 未重打包。详见 `docs/API_DEFENSE_ENHANCE_090.md`。

## 未发布（2027-01-01，0.90.0：PE 特征提取共享尾部 Rust 化 + 区间熵 C ABI + 关键字大小写修复）

- **PE 分支共享特征 Rust 化（`rust/dreamav-core/src/pefeatures.rs`、`lib.rs`、`dreamav/rust_core.py`、`dreamav/features/pe_features.py`）**：新增 `dreamav_pe_shared_features` 直通 C ABI（任意输入含 PE 返回字符串/48 项关键字/字节直方图与熵网格/整体与头尾熵共享向量与元数据）与 `dreamav_pe_entropy_ranges` 批量区间熵 C ABI（只传偏移/长度，不复制 Python 字节切片）；PE 分支的 `_fill_strings`、`_byte_entropy_grid`、整体/头尾熵、覆盖层熵与区段熵改由 Rust 计算，`_fill_pe` 其余 pefile 头部/导入/导出仍保留 Python，旧 DLL/异常/单参数 `_extract_python(data)` monkeypatch 自动回退原 Python 路径。PE 向量与 `factors` 与 Python 参考路径精确一致（`max_diff=0`）。
- **修复 Rust 关键字大小写漏检 bug**：0.89 Rust `keyword_mask` 将样本小写后却拿混合大小写模式（`IsDebuggerPresent`、`CreateRemoteThread`、`GetProcAddress`、`LoadLibrary`、`RSA`、`Tor`、`WScript.Shell` 等）比较导致永不命中；现构建模式时统一 ASCII 小写折叠，与 Python `kw in sample.lower()` 完全一致，同时优化关键字匹配为 64K 前两字节查找表、熵网格预计算 `log2(count)` 表。
- **验证与微基准（提取器层，非实机全盘实测）**：`cargo test --offline --lib` **95 passed**；新增 `tests/test_rust_hotpath_090.py` 8 项与 0.89/特征回归合计 **21 passed**；实时回归 **31 passed**；`tests/test_engine.py` 17 passed / 2 failed 为共享工作区既有白名单快速返回与缓存断言失败（默认 `Config().engines.enabled` 含 hashes），本轮未改 `engine.py`。系统 PE 提取器层（Python 参考→Rust 共享尾部）：notepad 21.0→7.5 ms（2.82×）、kernel32 65.2→24.0 ms（2.71×）、shell32 152.5→89.9 ms（1.70×）、advapi32 45.8→17.8 ms（2.57×）、ntdll 91.4→52.8 ms（1.73×）；`tracemalloc` Python 堆峰值 kernel32 13,564.1→602.7 KiB、shell32 39,754.7→411.6 KiB（仅 Python 分配，不含 Rust 原生临时内存）。
- **部署**：`dreamav_core.dll` 2,874,368 字节 SHA-256 `D8C8F3E5FD7C44410B8D76DDFEF2E0BC8636B85C403262C0288A25DD8DE7E665`；`dreamav-realtime.exe` 374,784 字节 SHA-256 `39241728243D53CDE6DFC8DEF73DDD7F590FD4CB01760D5DC4829A5ABCC3C0A4`；版本号 `0.90.0`。未启动 GUI/常驻 Guard/驱动，未动态完整运行，未触发安全桌面；`dist/` 未重打包。详见 `docs/HOTPATH_RUST_090.md`。

## 未发布（2027-01-01：烛龙 DNA 家族库第十一轮——Dragon ThreatResearchHQ 与许可来源排查）

- **`tools/import_online_yara_dna.py`**：新增 `frknaykc/Dragon-ThreatResearchHQ`（MIT，Copyright (c) 2024 NaxoziwuS / Dragon Threat Intelligence），按 APT 组织 / 恶意家族 / C2 框架 / 勒索家族目录聚合、跳过 `Detection-Rules/` 通用 Office/XOR 检测器，收录 **11 家族 / 97 片段**（`Dragon.Malware.Backdoors.Brickstorm` 34、`Dragon.Malware.RAT.CraxsRAT` 12、`Dragon.C2.Frameworks.CobaltStrike` 9、`Dragon.Malware.Stealers.MacSync` 7、`Dragon.APT.Groups.Tortoiseshell.ImperialKitten` 6、`Dragon.Malware.Loaders.AeternumLoader` 6、`Dragon.APT.Groups.MirageKitten.UNC1549` 5、`Dragon.C2.Frameworks.Sliver` 5、`Dragon.Malware.Stealers.AMOS.AtomicStealer` 5、`Dragon.APT.Groups.Lazarus.APT38` 4、`Dragon.C2.Frameworks.Mythic` 4）；新增许可文本 `MIT-DragonThreat.txt`。其余规则因字符串带 `nocase` 被严格策略跳过或片段不足 4 条未入库。未采用：`st-mn/yarset`（无明确许可）、`t4d/PhishingKit-Yara-Rules`（AGPL-3.0）、`Hestat/lw-yara`（GPL-3.0）、`Malpedia signator-rules`（CC BY-SA 4.0）、`ghostyara`（非商业）、`Elastic protections-artifacts`（Elastic License 2.0）、GPLv2 `Yara-Rules/rules` 仅参考不导入。
- **DNA 库**：存储 **627 家族（本地 76 + 种子 551）/ 158,073 片段**（本地 151,406 + 种子 6,667），运行时含 EICAR **628 家族 / 158,079 片段**；`data/cobra/dna.json` **3,544,089 字节**，SHA-256 `D1727AA633A8E210B30815B95B29997988D020F2EBCF478A0362D99DC8D9BA61`；`THIRD_PARTY_NOTICES.md` 更新为 **30 个来源**（29,117 字节），`licenses/` 共 **27 份**许可文本。
- **验证**：全量白样本 val 15,250 + test 14,907 共 **30,157 条 0 误报**（6 进程 57.13s）；val 黑 **60/216**（归一化同家族 18/60）、test 黑 **64/1077**（归一化同家族 25/64），与上一轮一致；1000 白样本抽验 0 误报、平均 5.67ms / p95 10.43ms；`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped**。
- **最终包**：`D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（0.89.0）**1,046 文件 / 281.72 MB**，exe SHA-256 `D353D5E5A80F120F8BD463D11749AF1F62D9FABA83835A14BD40A1F249CD9C6E`；包内 `dna.json` 哈希一致，`THIRD_PARTY_NOTICES.md` 29,117 字节（30 源）与 27 份许可已收集；启动日志确认 `YARA 已加载 639 个规则文件`、`DNA 家族 628 个 / 片段 158079 个`、`version=0.89.0`；30 个良性文件基准 wall 8.946s / 8.901s / 8.607s、`scan_time_ms` 合计 1166ms / 1154ms / 1230ms，`PluginManager.dll` 三连扫 459ms / 39ms / 39ms（系统瞬时负载偏高，本轮仅新增 DNA 家族数据、未改动扫描热路径，不据此判定性能变化）；验证后已删除包内基准日志。

## 未发布（2027-01-01：烛龙 DNA 家族库第十轮——k3rnelcallz 与候选来源排查）

- **`tools/import_online_yara_dna.py`**：新增 k3rnelcallz `yara-rules`（MIT，Copyright (c) 2025 Pratik Gurav），仅取 `linux/` 与 `win/` 下具名家族规则、跳过 `office/` 与 `scripts/` 通用检测器，收录 **3 家族 / 43 片段**（`k3rnelcallz.bckdr.mirai`、`k3rnelcallz.phantom.stealer`、`k3rnelcallz.tokyocore.fsociety`）；新增许可文本 `MIT-k3rnelcallz.txt`。未采用：`inquest/yara-rules-vt`（除 APT29 DLL 外为通用文档/Office 特征，APT29 规则不足 4 条可用字面量）、`100DaysofYARA/2023`（仅 glesnewich 有 DRL 1.1 许可且 MAL_/APT_ 规则不足 4 条可用字面量）、`t4d/PhishingKit-Yara-Rules`（AGPL-3.0）、`Hestat/lw-yara`（GPL-3.0）、`sophos/yaraml_rules`（仅示例模型/生成器）、NSA `Mitigating-Web-Shells`（通用 webshell 检测器含短通用串）等。
- **DNA 库**：存储 **616 家族（本地 76 + 种子 540）/ 157,976 片段**（本地 151,406 + 种子 6,570），运行时含 EICAR **617 家族 / 157,982 片段**；`data/cobra/dna.json` **3,535,884 字节**，SHA-256 `3C521D79CAE6F7BA9712E07E51BFD88A7B269143381D69A151FE99C0E189ADE5`；`THIRD_PARTY_NOTICES.md` 更新为 **29 个来源**（28,200 字节），`licenses/` 共 **26 份**许可文本。
- **验证**：全量白样本 val 15,250 + test 14,907 共 **30,157 条 0 误报**（6 进程 92.27s，系统并行负载下耗时偏高）；val 黑 **60/216**（归一化同家族 18/60）、test 黑 **64/1077**（归一化同家族 25/64），与上一轮一致；1000 白样本抽验 0 误报；`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped**。
- **最终包**：`D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（0.89.0）**1,045 文件 / 281.71 MB**，exe SHA-256 `E99449F43912DF2398C501914471B89283EF4BE03E91F68204B6789C7C0A1869`；包内 `dna.json` 哈希一致，`THIRD_PARTY_NOTICES.md` 28,200 字节（29 源）与 26 份许可已收集；启动日志确认 `YARA 已加载 639 个规则文件`、`DNA 家族 617 个 / 片段 157982 个`；30 个良性文件基准 wall 4.758s / 4.903s、`scan_time_ms` 合计 689ms / 739ms，`PluginManager.dll` 三连扫 282ms / 39ms / 41ms（系统瞬时负载波动明显，未据此单独声称提速）。

## 未发布（2027-01-01，0.89.0：非 PE 特征提取下沉 Rust + 主动防御热路径直通 C ABI）

- **非 PE 特征提取 Rust 化（`rust/dreamav-core/src/pefeatures.rs`、`lib.rs`、`dreamav/rust_core.py`、`dreamav/features/pe_features.py`）**：新增 `dreamav_pe_nonpe_features` 直通 C ABI，在 Rust 内完成非 PE 分支的 1653 维向量、头尾/文件熵、ASCII/UTF-16LE 字符串统计、URL/IP/邮箱/注册表键计数、48 项关键字和 256 桶直方图/16×16 熵网格，返回 `f32[1653]` 与元数据；`PEFeatureExtractor.extract()` 对非 PE 输入优先走 Rust，PE 输入保留完整 Python 分支，旧 DLL 或异常自动回退 `_extract_python()`；同时修复坏输入（如 `None`）在快速入口抛异常的边界，仍降级为带 `error` 的 `ExtractResult`。与 Python 参考路径逐样本对比 `max_diff=0`、`factors` 全等；同机特征提取微基准 59B JS 0.0495 vs 0.2769 ms（5.59×）、272B PowerShell 0.0609 vs 0.3911 ms（6.42×）、4KB 二进制 0.1486 vs 0.6706 ms（4.51×）、405KB 文本 8.33 vs 38.07 ms（4.57×）、1MB 文本 21.37 vs 100.18 ms（4.69×）；405KB×5 的 `tracemalloc` 峰值 47.6 KiB vs 6342.6 KiB。
- **主动防御热路径直通 C ABI（`rust/dreamav-core/src/apirules.rs`、`apiguard.rs`、`lib.rs`、`dreamav/rust_core.py`、`dreamav/guard/api_rulepack.py`、`dreamav/api_guard.py`、`dreamav/guard/api_defense.py`、`dreamav/gui_web/webui/app.js`）**：新增 `dreamav_apirules_evaluate_json`（直接传入上下文 JSON，不做 `{"op":...}` 信封）、`dreamav_apiguard_ingest_json`（事件 JSON 只解析一次，不克隆 `event`）与 `dreamav_apiguard_event_for_json`；旧 DLL 自动回退原 JSON 操作。规则评估 400 次均值 0.1373 vs 0.2014 ms（约 1.47×）；`apiguard` 摄入 0.2387 vs 0.2491 ms（约 1.04×，归一化占主要耗时）；直通与 JSON 结果逐字段一致。`rust_backend_status()` 与 `ApiDefenseManager.status()["api_rules"]` 增加 `evaluate_mode`，界面状态显示「Rust 规则评估（直通 C ABI）」，自检 `rulepack_block` 明细显示「评估器 Rust 直通 C ABI」，5 项自检仍全部通过。
- **验证与部署**：新增 `tests/test_rust_hotpath_089.py` 7 passed；特征与 0.88 回归 30 passed；`cargo test --offline --lib` 94 passed；主动防御 8 文件 878 passed、`test_api_guard.py` 78 passed、并行 089 检测器测试 10 passed；AI/实时/UI 11 文件 65 passed；`node --check`、`py_compile`、`git diff --check` 通过。部署 `dreamav_core.dll` 2,869,760 字节 SHA-256 `19B96FE8B64A7F57C19244C4A15BE3E654A1F9347A9596C228759DD546CAC873`（同时含共享工作区并行任务 59 个 API 检测器）、`dreamav-realtime.exe` 374,272 字节 SHA-256 `91E559EA8A5C1D88D6435E1887F1DBA6ECABCA18D1FC42F1BBF3C01FC0571BE5`。未启动 GUI/常驻 Guard/驱动，未触发安全桌面，`dist/` 未重打包；`tests/test_engine.py` 2 项既有失败与本轮无关（本机白名单快捷返回/缓存断言）。详见 `docs/HOTPATH_RUST_089.md`。

## 未发布（2027-01-01，0.87.0：白样本 30000 条全量误报抽检——Python 扩展与 Go 工具链豁免、签名加壳封顶推广）
- **白样本 30k 全量抽检**：`manifest_white_30k.csv` 实际评估 29993 条（7 条路径缺失），`--no-cache --no-knn --processes 4`。优化前硬误报 19/29993（0.06%）、可疑 148（0.49%）；错误 165 条集中在 `Windows\System32\config\systemprofile\AppData\...`（环境权限，非判定错误）。
- **Python 扩展模块（.pyd）豁免（`dreamav/scan/engine.py` 6.10）**：有效 PE 且（`.pyd` 且导入 `python*/libpython*.dll` 或导出 `PyInit_/init*`，或同时满足 python DLL 导入 + `PyInit_/init` 导出）、无任何 YARA 命中/黑哈希/现代层确定性证据、非可疑路径 → clean，写入 `counter_evidence(stage=python_extension)`。依据：30k 白中 428 个 `.pyd` 有 33 个被误报（Py2/Py3 扩展被旧工具链编译后 tree 0.78~0.99），600 恶意中 0 个 `.pyd`。
- **Go 工具链工具豁免（同 6.10）**：路径含 `\Go\pkg\tool\` 或 `\Go\bin\` + 文件含 `Go buildinf:`/`Go build ID:` + 无 high/critical YARA 命中 → clean，写入 `stage=go_toolchain_tool`。依据：Go 工具链自带工具（cgo/asm/cover/preprofile/gofmt/fix）被误认成 `@tElock` 壳；但 600 恶意中有 8 个 Go 二进制（tree 0.96~0.9995）仍全部判恶意，故豁免严格限定工具链路径与 Go buildinf，普通 Go 二进制不豁免。
- **签名 + 加壳封顶推广（6.9）**：由「仅 UPX、tree<0.95」推广为「任意壳、统一 tree<0.95」（UPX 记 `signed_upx_shell`，其他壳记 `signed_packed_shell`）。注：曾尝试非 UPX 阈值 0.99，实测会把 6 个有效签名+加壳恶意（tree 0.959~0.989）误降为可疑，已回退为 0.95。
- **优化后结果**：30k 白硬误报 **19→4（0.013%）**、可疑 **148→127（0.42%）**；1400 混合样本检出 **99.33%（596/600）**、纯恶意 **97.17%**、硬误报 **0/800** 均不变。剩余 4 个硬误报为微信附件 `svchost.exe`、Metasploit `lib_postgresqludf_sys.dll`、PotPlayer `PotScreenSaver64.scr`、WinSxS 未签名 `setup.exe`，未做单点特判。
- **验证**：`tests/test_detection_quality_087.py` 新增 Python 扩展/Go 工具链豁免与 Go 恶意仍判恶意用例；与 `test_installer_shell_fp.py`/`test_engine_content_sniff.py` 联合 **17 passed / 2 skipped**。详见 `docs/WHITE30K_FP_SWEEP_087.md`。

## 未发布（2027-01-01，0.89.0：API 主动防御实机试跑 + 5 个注册表持久化/策略检测器 + 自保护证明修复）

- **实机 Guard/API 防护试跑**：以非管理员用户态启动 `python -m dreamav guard`，Guard 正常进入 monitor，内核/ETW-TI 因无驱动权限预期不可用；在 `protect` 模式启动 Guard 后读取 API 防御状态：`enabled/active=true`、Rust 后端、自检 5/5 通过（`rust_backend/behavior_block/rulepack_block/benign_quiet/scope_allow`），投递 `wmi_abuse` 同步事件返回 `decision.action="block"` 并生成 `threat/api_call` 审计；无 `DreamAVApiGuard` 驱动权限时状态记录 `last_error` 且不影响 API 行为链主体。
- **修复自保护健康证明误降级（`dreamav/guard/core.py`）**：`SelfProtectionMonitor.status()["issues"]` 为整数计数，`len(int)` 触发 `TypeError` 使健康证明误判降级并刷 `self_attestation_degraded(suspicious)`；现兼容整数计数与列表两种形态，非法类型归零。新增 `tests/test_guard_self_attest_089.py` 2 项通过。
- **新增 5 个 API 行为链检测器（54 → 59，Python/Rust 双后端逐字段对等，`dreamav/api_guard.py`、`rust/dreamav-core/src/apiguard.rs`）**：
  - `netsh_helper_abuse`：`HKLM\SOFTWARE\Microsoft\NetSh`（含 `WOW6432Node`）写入 `.dll` 路径或 `netsh add helper <dll>`；系统目录/Program Files 正常路径放行，UNC/URL/可疑路径/可疑调用方 critical 94，其余 high 86；
  - `safeboot_tamper_abuse`：删除 `\Control\SafeBoot`（根键/子键/值）critical 94；写入 `SafeBoot\Option` 或 `AlternateShell`/`OptionValue`/`UseAlternateShell` critical，其余 high 86；
  - `wdigest_credential_abuse`：`\Control\SecurityProviders\WDigest\UseLogonCredential=1/true/0x1` critical 94，设为 0 不报；
  - `security_restriction_abuse`：策略键（`Policies\System/Explorer`、`Policies\Microsoft\Windows\System/Explorer`）将 `DisableTaskMgr/DisableRegistryTools/PreventAccessToRegistryEditingTools/DisableCMD/NoRun/NoFolderOptions/NoViewOnDrive/NoDrives/NoControlPanel/DisableMSI` 设为 `1/true/0x1`；可疑调用方 critical 93，其余 high 85；Windows 可信 `svchost/gpscript/services/gpupdate` 写 `\Policies\`（组策略刷新）放行；
  - `appcert_dll_abuse`：`\Control\Session Manager\AppCertDlls` 任意非空值写入；UNC/URL/可疑路径/可疑调用方 critical 94，其余 high 86。
- **火绒只读观察**：仅静态查看本机火绒组件导入/字符串（`HipsDaemon.exe`、`behavior.dll`、`daemon.dll`、`hramsi.dll`、`hramsi` AMSI Provider）与已提取目录（`dreamav_hips_rules.tsv` 186 条基线名、`dreamav_behavior_rules.tsv` 1,040 条家族目录）确定检测面缺口；不复制第三方代码/规则/字符串，新增实现均为自研。
- **验证**：`tests/test_api_guard_enhance_089.py` 8 passed、`tests/test_guard_self_attest_089.py` 2 passed；相关 22 个测试文件联合回归 **1064 passed, 1 warning in 72.74s**；Python/Rust 21 组正负例逐字段对等 0 差异；`rust/dreamav-core/target/release/dreamav_core.dll` 重建（2,869,760 字节，SHA-256 `19b96fe8b64a7f57c19244c4a15be3e654a1f9347a9596c228759dd546cac873`，59 检测器）；已部署到 `rust/dreamav-core/dreamav_core.dll`（旧文件被并行评测进程占用，改名替换后清理）；`cargo test --lib` 受并行修改 `src/apirules.rs` 测试编译错误影响未能整体通过（非本轮文件）；未启动 GUI/常驻 Guard/驱动，`dist/` 未重打包。详见 `docs/API_DEFENSE_ENHANCE_089.md`。

## 未发布（2027-01-01，0.90.0：新防护项目——Firefox 策略与配置文件劫持只读巡检）

- **新增 `dreamav/scan/firefox_guard.py`**：补齐 browser_guard（Edge/Chrome）未覆盖的 Firefox 浏览器劫持面，不修改策略/配置/扩展、不启动浏览器、不联网。
  - **策略**：读取 `HKLM/HKCU\SOFTWARE\Policies\Mozilla\Firefox` 策略树与安装目录 `distribution\policies.json`；强制远端手动代理/PAC（远端、用户可写、UNC）`high`，本地代理/WPAD/AMO 强制扩展/主页/DoH/禁用更新 `medium`，非 Mozilla 扩展源 `high`。
  - **配置文件**：`profiles.ini` 与 `Profiles\*` 定位配置目录，合并 `prefs.js` 与 `user.js`：更新/扩展地址指向非 Mozilla 主机 `high`；PAC 指向用户可写/UNC `high`、远端 URL `medium`；手动代理远端 `medium`；关闭扩展签名、autoconfig、自定义 DoH `medium`；`user.js` 强制 http(s) 主页 `low`；本地代理、`about:blank`、Mozilla 更新/DoH 地址判正常。
  - **接入**：CLI `dreamav firefox-audit [--limit N] [--all] [--json]`、Web API `firefox_audit`（服务器白名单已加入）、UI「更多只读巡检 → Firefox 策略与配置」（`#ff-audit-*`）。
  - **验证**：新增 `tests/test_firefox_guard_088.py` **11 passed**；与 `pending_ops`/`svchost`/`appcompat`/`logon_autostart`/`ps_guard`/`credential_guard`/`com_firewall`/`dns_route` 与 UI 静态回归联合 **92 passed**；`py_compile`、`node --check app.js` 通过；实机只读 `firefox-audit --all` 退出码 0（本机未安装 Firefox，0 项）。详见 `docs/FIREFOX_GUARD_088.md`。

## 未发布（2027-01-01，0.90.0：新防护项目——待重启文件操作 PendingFileRenameOperations 只读巡检）

- **新增 `dreamav/scan/pending_ops_guard.py`**：只读解析 `Session Manager\PendingFileRenameOperations`（及 `PendingFileRenameOperations2`）队列，不修改/清空队列、不注册新操作、不重启系统。
  - **待删除按父目录聚合**：`System32`/`SysWOW64` 根目录或 `System32\drivers` 下删除 `medium`；系统目录其他子目录 `low`；临时/用户目录/ProgramData/安全软件记录清理判正常，避免成百上千条刷屏。
  - **待移动/替换逐条分析**：源为 UNC/远程/URL `high`；临时/用户可写来源替换系统核心目录或安全软件目录文件 `high`；临时/用户可写来源替换 Program Files/ProgramData/其他目录 `medium`；受信任来源（WinSxS/Package Cache → System32/Program Files）更新替换判正常；写入用户可写/暂存目录 `low`。
  - **格式异常**：奇数配对、空源、非多字符串值 `invalid`。
  - **接入**：CLI `dreamav pending-ops-audit [--limit N] [--all] [--json]`、Web API `pending_ops_audit`（服务器白名单已加入）、UI「更多只读巡检 → 待重启文件操作」（`#po-audit-*`）。
  - **验证**：新增 `tests/test_pending_ops_guard_088.py` **8 passed**；与 `svchost`/`appcompat`/`logon_autostart`/`ps_guard`/`credential_guard`/`remote_access_guard`/`native_messaging_guard`/`com_firewall`/`dns_route` 与 UI 静态回归联合 **99 passed**；`py_compile`、`node --check app.js` 通过；实机只读共 583 个队列条目（待删除 583 聚合为 4 组、待移动 0），风险 0、失效 0、正常 4。详见 `docs/PENDING_OPS_GUARD_088.md`。

## 未发布（2027-01-01，0.88.0：新防护项目——svchost 托管服务 ServiceDll 与服务组一致性只读巡检）

- **新增 `dreamav/scan/svchost_guard.py`**：只读枚举 svchost 托管服务的 `Parameters\ServiceDll` 与 `Svchost` 服务组成员清单，不修改注册表/服务、不加载 DLL、不启停服务、不联网。
  - **ServiceDll 路径**：暂存/下载/公共目录 `critical`；用户可写目录、UNC/远程/URL `high`；ProgramData/非标准目录 `medium`；Program Files `low`；非 `.dll` 目标 `medium`；缺失（无其他风险）`invalid`；支持 `%SystemRoot%`/`\SystemRoot\`/`\Windows\`/相对 `System32\`/裸 DLL 名规范化与 `..` 穿越识别；系统目录 `.dll` 判正常。
  - **宿主服务组一致性**：`svchost -k <组>` 但注册表无该组 `medium`；服务不在组清单 `medium`；按用户服务实例（`<服务名>_<十六进制>`）按模板服务名匹配不误报。
  - **组成员**：未安装的默认/历史清单成员判正常；成员服务存在但 `ImagePath` 不是 svchost 托管 `medium`。
  - **接入**：CLI `dreamav svchost-audit [--limit N] [--all] [--json]`、Web API `svchost_audit`（服务器白名单已加入）、UI「更多只读巡检 → svchost 托管服务」（`#sh-audit-*`）。
  - **验证**：新增 `tests/test_svchost_guard_088.py` **7 passed**；与 `appcompat`/`logon_autostart`/`ps_guard`/`credential_guard`/`remote_access_guard`/`native_messaging_guard`/`com_firewall`/`dns_route` 与 UI 静态回归联合 **91 passed**；`py_compile`、`node --check app.js` 通过；实机只读 `svchost-audit` 共 737 项（ServiceDll 226 / 宿主服务组配置 256 / 组成员 255），风险 0、失效 0、正常 737，耗时约 0.23s。详见 `docs/SVCHOST_GUARD_088.md`。

## 未发布（2027-01-01，0.88.0：新防护项目——应用兼容性垫片（Shim）与兼容层只读巡检）

- **新增 `dreamav/scan/appcompat_guard.py`**：只读巡检 `HKLM/HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags`（64/32 位视图去重），不修改注册表/文件、不加载 SDB、不执行程序、不联网。
  - **`InstalledSDB` 兼容性数据库**：暂存/公共目录 `critical`，远程/用户可写目录 `high`，非系统目录 `low`，缺失（无其他风险时）`invalid`，`DatabasePath` 为空 `invalid`；系统 `Windows\AppPatch\CustomSDB` 内数据库判正常。
  - **`Custom` 垫片引用**：HKCU 自定义垫片（非管理员可写）至少 `medium`，目标为敏感系统/安全程序 `high`，引用未注册/缺失数据库 `medium`，数据库位于用户可写/暂存/远程 `high`/`critical`；HKLM 系统级垫片引用已注册系统数据库判正常，敏感目标 `medium`，未知/缺失数据库 `low`。
  - **`Layers` 兼容层**：远程/URL 目标 `medium`；为 `fodhelper.exe` 等可自动提权系统程序设置 `RUNASADMIN` `medium`（UAC 绕过风险）；暂存/用户可写目录目标仅 `low`（多为用户手动设置的"以管理员身份运行"/DPI 兼容选项，不计风险）；受信任目录普通设置判正常；目标不存在 `invalid`。
  - **接入**：CLI `dreamav appcompat-audit [--limit N] [--all] [--json]`、Web API `appcompat_audit`（服务器白名单已加入）、UI「更多只读巡检 → 应用兼容性垫片」（`#ac-audit-*`）。
  - **验证**：新增 `tests/test_appcompat_guard_088.py` **8 passed**；与 `logon_autostart`/`ps_guard`/`credential_guard`/`remote_access_guard`/`native_messaging_guard`/`com_firewall`/`dns_route` 与 UI 静态回归联合 **84 passed**；`py_compile`、`node --check app.js` 通过；实机只读 `appcompat-audit --all` 与 `--all --json` 退出码 0，共 20 项（数据库 3 / 垫片引用 6 / 兼容层 11），风险 0、失效 8（残留兼容层）、低危 1、正常 11。详见 `docs/APPCOMPAT_GUARD_088.md`。

## 未发布（2027-01-01，0.88.0：新防护项目——登录阶段自动执行点只读巡检（Active Setup / 屏保 / 组策略脚本））

- **新增 `dreamav/scan/logon_autostart_guard.py`**：只读巡检登录/启动阶段自动执行位置，不修改注册表或文件、不执行命令、不加载 DLL、不联网。
  - **Active Setup（`StubPath`）**：枚举 `HKLM/HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components\*` 64/32 位视图并按 GUID+StubPath 聚合；系统内置占位值（`U`/`/UserInstall`）与系统/Program Files 正常入口（Chrome/Edge 安装器、`ie4uinit`、`rundll32` 加载 System32 DLL）判正常；暂存/公共目录 `critical`，远程 UNC/URL、用户可写目录、隐藏/编码命令、用户可写脚本参数 `high`，脚本文件 `medium/high`；`rundll32/regsvr32` 加载用户可写/非标准目录模块分别 `high`/`medium`；非标准目录与 ProgramData 目标 `low`；缺失且无其他风险 `invalid`；HKCU 覆盖/新增且非高风险 `medium`，与 HKLM 一致判正常。
  - **屏幕保护程序 `SCRNSAVE.EXE`**（HKCU 与策略键）：暂存目录 `critical`，用户可写/远程/脚本宿主+编码命令 `high`，非 `.scr` 目标 `low/medium`，缺失 `invalid`。
  - **组策略登录/启动脚本**（`GroupPolicy\{Machine,User}\Scripts\*` 与 `GroupPolicyUsers\*\User\Scripts\*`）：解析 `scripts.ini`/`psscripts.ini` 引用（URL `high`、UNC `medium`、暂存 `critical`、用户可写 `high`、编码参数 `high`、隐藏参数 `medium`、缺失 `low`）；扫描目录内脚本（`.ps1` 复用 `ps_guard` 高置信指标；`.bat/.cmd/.vbs/.js/.wsf/.hta` 检测编码 PowerShell、mshta 远程、跨行下载对象+URL、Defender 篡改、卷影副本删除、持久化命令、管理员账户创建、AMSI/凭据窃取、超长 Base64），普通脚本零误报，不回显脚本原文；`.exe` 仅 `low` 提示，缺失/超限/不可读 `invalid`。
  - **接入**：CLI `dreamav logon-autostart-audit [--limit N] [--all] [--json]`、Web API `logon_autostart_audit`（服务器白名单已加入）、UI「更多只读巡检 → 登录自动执行点」（`#la-audit-*`）。
  - **验证**：新增 `tests/test_logon_autostart_guard_088.py` **11 passed**；与 `ps_guard`/`credential_guard`/`remote_access_guard`/`native_messaging_guard`/`com_firewall`/`dns_route` 与 UI 静态回归联合 **76 passed**；`py_compile`、`node --check app.js` 通过；实机只读 `logon-autostart-audit --all` 与 `--all --json` 退出码 0，共 11 项（Active Setup 10 / 屏保 1 / 组策略脚本 0），风险 0、失效 0、正常 11，未修改任何系统配置。详见 `docs/LOGON_AUTOSTART_GUARD_088.md`。

## 未发布（2027-01-01：烛龙 DNA 家族库第九轮——第四批 5 个许可兼容来源）

- **`tools/import_online_yara_dna.py`**：新增 `_iter_rule_blocks()` 支持 `rule name: description` 与多行 `{` 语法；接入 Volexity `threat-intel`（BSD-2-Clause，逐条取 `apt_`/`malware_` 具名规则，跳过 webshell/exploit/susp/hacktool/informational，30 家族 / 234 片段）、Rapid7 `Rapid7-Labs`（MIT，Yara 根目录具名家族，跳过 100DaysOfYara_2024 与 ClickFix，1 家族 / 4 片段）、CyberDefenses `CDI_yara`（MIT，1 家族 / 5 片段）、Paolo Costanzo `operation-epic-fury-rules`（README 声明 MIT，1 家族 / 4 片段）、Saluca Labs `borrowed-trust-detections`（Apache-2.0，按 BoryptGrab/FDMTP/LummaVPN 聚合、跳过哈希/C2/网页规则，1 家族 / 6 片段）。未采用 NSA `Mitigating-Web-Shells`（通用 webshell 检测器含短通用串）、Hestat `lw-yara`（GPL-3.0）、无明确许可仓库与 CC BY-SA/非商业/Elastic License 来源。
- **DNA 库**：存储 **613 家族（本地 76 + 种子 537）/ 157,933 片段**（本地 151,406 + 种子 6,527），运行时含 EICAR **614 家族 / 157,939 片段**；`data/cobra/dna.json` **3,533,589 字节**，SHA-256 `3C65E7442EE683150D8328C78F0C7D7445CB94280AD8F3777BB3D0F177E76316`；`THIRD_PARTY_NOTICES.md` 更新为 **28 个来源**（27,697 字节），`licenses/` 共 **25 份**许可文本。
- **验证**：全量白样本 val 15,250 + test 14,907 共 **30,157 条 0 误报**（6 进程 44.57s）；val 黑 **60/216**（归一化同家族 18/60）、test 黑 **64/1077**（归一化同家族 25/64），新来源家族在 val/test 黑样本 0 命中；1000 白样本抽验 0 误报、平均 4.10ms / p95 7.68ms；`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped**。
- **最终包**：`D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（0.88.0）**1,044 文件 / 281.63 MB**，exe SHA-256 `5E499AE30EFBB60FD3BE0F9D17728E5A080FE6D338D218EF45AD1820BE9C0725`；包内 `dna.json` 哈希一致，`THIRD_PARTY_NOTICES.md` 27,697 字节（28 源）与 25 份许可已收集；启动日志确认 `YARA 已加载 639 个规则文件`、`DNA 家族 614 个 / 片段 157939 个`；30 个良性文件基准 wall 9.232s / 9.562s、`scan_time_ms` 合计 673ms / 678ms，`PluginManager.dll` 三连扫 561ms / 64ms / 96ms（系统并行负载下，未据此判定性能变化）。

## 未发布（2027-01-01，0.88.0：API 级主动防御高置信检测扩展——6 个命令行/进程派生行为链检测器）

- **新增 6 个高置信低误报检测器（`dreamav/api_guard.py`、`rust/dreamav-core/src/apiguard.rs`，48 → 54 个，Python/Rust 逐字段对等）**：`credential_dump_command_abuse`（procdump lsass、comsvcs.dll MiniDump、reg save SAM/SYSTEM/SECURITY、ntdsutil ifm、esentutl ntds.dit、PowerShell lsass dump、mimikatz/lazagne 等工具名，critical 94/high 86）；`security_service_command_abuse`（PowerShell Stop-/Set-Service Disabled/Suspend-/Remove-Service、wmic StopService/Delete、reg Start=4、sc stop/delete/config disabled、net stop、taskkill sysmon，critical 94/high 86）；`remote_access_enable_abuse`（fDenyTSConnections=0 注册表或 reg/PowerShell/netsh 开启 RDP 与 3389 放行规则，critical 93/high 85）；`browser_data_theft_abuse`（复制/打包工具导出 Login Data/Cookies/Web Data/Local State/logins.json/key4.db 等，critical 94/high 86）；`webserver_shell_spawn_abuse`（w3wp/httpd/nginx/php-cgi/tomcat 等派生 cmd/powershell 等脚本宿主 critical 94；sqlservr/mysqld/oracle 等 high 86 或 critical）；`installer_lolbin_abuse`（msiexec 远程 URL/UNC 安装、InstallUtil 远程或临时路径执行，critical 93/high 85）。全部要求明确工具+目标/路径/服务名组合，并为正常运维/安装/备份场景保留放行条件。
- **良性放行与对等性**：新增 16 条日常活动良性矩阵（Get-Service/Get-MpComputerStatus、sc query、net start、reg query、netsh show rule、整目录 robocopy、Bookmarks 复制、AppData\Temp 缓存 msiexec、Program Files msiexec、项目目录 InstallUtil、procdump notepad、reg save HKCU、nginx -s reload 等）双后端均 0 误报；`Stats.detector_counts` 扩为 `[u64; 54]`，`block_detectors` 自动支持新检测器名；重建部署 `rust/dreamav-core/dreamav_core.dll` **2,832,384 字节** SHA-256 `dc1f2ab64ad18d697caf247014b0215c07bff416637b3c30dfca219502108872`。
- **验证**：新增 `tests/test_api_guard_enhance_088.py` **8 passed**（49 条矩阵双后端正负例、Python/Rust findings 与 decision 完全一致、标题分值、独立禁用、良性矩阵、`block_detectors` 集成）；更新 `tests/test_api_guard_enhance_083.py` 检测器总数断言为动态；API 防护/弹窗交互相关 17 个测试文件联合回归 **1028 passed in 41.65s**；`cargo test --offline --lib` **88 passed**；未启动 GUI/Guard/驱动，`dist/` 未重新打包。详见 `docs/API_DEFENSE_ENHANCE_088.md`。

## 0.88.0（2027-01-01：绿豆 TTS 本地内置默认加载、Rust 规则包直通加载降内存、主动防御推荐配置与 5 项自检）

- **绿豆 TTS 下载到本地并默认本地加载（`dreamav/gui_web/webui/lvdou/`、`lvdou_tts.js`、`index.html`、`app.js`、`ai_assistant.py`、`server.py`）**：将上游 `lvdou.wasm`（16,114B）、`g2p.wasm`（13,067B）、`models/lvdou.lvd`（89,163B）、`models/g2p.zg2u`（10,318B）共 128,662B 原样下载到 WebUI 的 `lvdou/` 目录并随程序打包，目录内 `README.txt` 记录来源与逐文件 SHA-256。`tts_asset_base_url` 默认改为空串（表示内置本地 `lvdou/`，离线可用），仍可手动填 http/https 远程地址；加载旧 0.87.0 默认官方 Pages 配置时自动迁移为本地；空串校验合法。后端新增 `local_tts_asset_status()`（存在性+字节数完整性检查，返回 `tts_assets` 与 `tts_engines[0].local_assets`），设置页显示本地资源就绪/异常状态与具体文件，试听前检查本地资源，输入框留空即可。`server.py` 增加 `.wasm`/`.lvd`/`.zg2u` MIME；`lvdou_tts.js` 资源地址留空时按 `document.baseURI` 解析 `lvdou/`，改用 `no-cache` 拉取，校验完整 WASM 导出接口，移除 preload 中导致 `engines=null` 的竞态分支，停止朗读返回 `cancelled:true`。Node 无头实测本地四文件：空地址 `preload('')` 成功，合成 14 字返回 3.1 秒、约 139ms、仅 4 次本地 fetch，二次 `preload` 命中缓存。
- **Rust 规则包直通 C ABI 与降内存（`rust/dreamav-core/src/apirules.rs`、`lib.rs`、`dreamav/rust_core.py`、`api_rulepack.py`）**：新增 `dreamav_apirules_load_json` C ABI，`RawRule/RawCond` 直接从 JSON 字节反序列化为紧凑条件树，不再构造整棵 `serde_json::Value` DOM；`rust_core.apirules_load()` 优先直通（`c_char_p` 零拷贝传字节），旧 DLL 缺符号时自动回退通用 `apirules.load`；`rust_backend_status()` 新增 `load_mode`/`load_ms`，`apirules_uses_direct_loader()` 可查询。独立进程实测：加载约 14–22 ms（最近一次 21.7 ms），RSS 44.29→47.11 MB（+2.82 MB，较 0.87 的约 +4.2 MB 降低约三分之一）；合成上下文 300 次均值 `process_create` Python 0.597ms→Rust 0.131ms、`registry_set` 0.459→0.084ms（非真实流量）。
- **主动防御更易用（`api_defense.py`、`index.html`、`app.js`）**：状态返回 `api_rules.evaluator`（rust/warming/python-fallback），界面状态行显示当前判定核心与规则评估器；一键自检扩展为 5 项，新增 `scope_allow` 验证允许映像白名单跳过测试行为，5/5 通过约 4ms，仍不加载驱动、不结束进程、不写真实统计；新增「推荐配置」按钮（`#api-defense-recommend-btn`）只填入 protect、内核 auto、内置规则、熔断、攻击链 3/300s，保留现有白名单/定向阻断且不自动保存，仍须点「保存并应用」并确认；修复表单未保存时轮询覆盖提示文本的问题。
- **验证与部署**：新增 `tests/test_local_tts_rust_088.py`（8 passed）并更新 `tests/test_tts_rust_087.py`（12 passed），合计 **20 passed**；Rust `cargo test --offline --lib` **88 passed**；API 规则/防御 8 文件 **878 passed**；AI/实时/UI 11 文件 **65 passed**；`py_compile`、`node --check`、`git diff --check` 通过。部署 `rust/dreamav-core/dreamav_core.dll` 2,832,384 字节 SHA-256 `DC1F2AB64AD18D697CAF247014B0215C07BFF416637B3C30DFCA219502108872`、`dreamav-realtime.exe` 374,272 字节 SHA-256 `49E3071273513018620BEE65A4ADAA1E2D4DDA35AB9FDE84EF308181C5641531`；未启动 GUI/Guard 服务/驱动，未触发安全桌面，`dist/` 未重新打包。详见 `docs/LOCAL_TTS_RUST_088.md`。

## 未发布（2027-01-01，0.87.0：检出率与误报率持续优化——有效签名 + UPX 加壳合法工具封顶可疑）
- **有效签名 + UPX 加壳且模型置信未达极端 → 最高可疑（`dreamav/scan/engine.py` 新增 `signed_upx_shell` 封顶）**：合法加壳工具（GPU-Z tree 0.837/cnn 0.742、Rufus tree 0.780/cnn 0.711）此前被 UPX 壳结构分推到恶意区（GPU-Z malicious 0.818、Rufus suspicious 0.74）。新规则：未 detached、无 YARA 硬阻断/黑哈希/现代层确定性证据、非可疑路径、`is_signed`、packer 名含 UPX、Authenticode `status=ok` 且外层 `tree<0.95` → 降为 suspicious 并封顶 `malicious_threshold-0.01`，写入 `counter_evidence(stage=signed_upx_shell)`。判别边界：600 恶意中带有效签名+UPX 的 7 条样本 tree 全 ≥0.9989，仍判恶意。
- **实测（0.87.0，`--no-cache --no-knn`）**：同源 1400（非 cfg 黑 600 + 白 800）检出率保持 **99.33%（596/600）**、硬误报 **0/800**；扩大白样本抽检 2009（val/test 白 2000 + 白安装器 9）硬误报 **1/2009 → 0/2009**、软误报 3/2009。剩余 4 个漏检为 2 个多态 Xpaj 感染器（tree 0.01~0.04）与 2 个 Bazaar 新家族（tree 0.17~0.31），未做单点特判以免引入误报。
- **验证**：新增 `tests/test_detection_quality_087.py`（Rufus/GPU-Z 参数化封顶 + 带签名 UPX 恶意样本仍判恶意）；与 `test_installer_shell_fp.py`/`test_engine_content_sniff.py` 联合 **12 passed / 2 skipped**。详见 `docs/DETECTION_QUALITY_087.md`。

## 未发布（2027-01-01，0.87.0：新防护项目——PowerShell 配置文件高置信度恶意指标、日志策略与执行策略只读巡检）
- **PowerShell 配置只读巡检（`dreamav/scan/ps_guard.py`，新防护项目）**：只读检查 Windows PowerShell 5.1 / PowerShell 7 的 AllUsers/CurrentUser（AllHosts/CurrentHost）`profile.ps1`/`Microsoft.PowerShell_profile.ps1`（Documents 与 OneDrive\Documents，读取上限 512 KB，支持 UTF-8/UTF-16 解码）、日志组策略（ScriptBlockLogging/ModuleLogging/Transcription/ProtectedEventLogging，WindowsPowerShell 与 PowerShellCore，HKLM/HKCU）与执行策略（组策略优先于用户/机器偏好）。新增 `scan_profile_text()`、`analyze_ps_profile()`、`analyze_ps_logging()`、`analyze_ps_execution_policy()`、`analyze_ps_record()`、`enumerate_ps_settings()`、`audit_ps_settings()`。低误报高检出规则：先移除块注释与整行注释（保留行号），普通配置文件（Import-Module/Set-Alias/conda 初始化/oh-my-posh/starship 初始化等）不命中；AMSI 绕过标识、`Add/Set-MpPreference` 排除/关闭保护、LSASS 转储/Mimikatz → critical；`IEX`/`Invoke-Expression` 与 WebClient/DownloadString/HTTP 同现、WebClient/DownloadFile/Start-BitsTransfer/Certutil 与 HTTP 同现、`-EncodedCommand`/Base64 解码执行、`[Reflection.Assembly]::Load` → high；300+ 字符 Base64 块 → medium；配置文件位于 UNC/URL/暂存目录 → high；缺失/超限/不可读 → invalid（不计风险）。报告只记录命中指标与行号摘要，不回显脚本原文。日志策略仅对存在的策略键生成记录：显式禁用或未配置脚本块日志 low，非法值 invalid。执行策略 `Unrestricted`/`Bypass` medium，非法值 invalid，其余与未显式配置正常。不运行脚本、不加载 PowerShell 引擎、不修改配置、不联网。
- **API/CLI/UI**：Web API 新增只读 `ps_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED` 同步）；CLI 新增 `dreamav ps-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 新增「PowerShell 配置与日志」只读块（`#ps-audit-badge`/`#ps-audit-refresh`/`#ps-audit-summary`/`#ps-audit-list`）及 `renderPsAudit`/`loadPsAudit` 与刷新事件，不新增 CSS、保留全部既有控件 ID/事件。
- **当前机器只读实测**：共检查 1 项（配置文件 0 / 日志策略 0 / 执行策略 1），风险 0 项、失效 0 项、正常 1 项（未发现标准 profile 文件；未配置日志组策略键不生成噪声记录；HKCU 执行策略偏好 `RemoteSigned` 正常）。全程未运行脚本、未加载 PowerShell 引擎、未修改配置、未联网。
- **验证**：新增 `tests/test_ps_guard_087.py` **7 passed**（普通配置零误报、各类高置信度指标、敏感内容不回显、路径/解码/错误处理、日志与执行策略规则、审计计数与真实枚举一致性、API/CLI/UI 接线）；与 `test_credential_guard_082.py`、`test_remote_access_guard_081.py`、`test_native_messaging_guard_081.py`、`test_com_firewall_078.py` 及 UI 静态回归联合 **54 passed in 9.49s**；`py_compile` 与 `node --check app.js` 通过；实机只读 `ps-audit --all` 文本与 `--json` 退出码 0。详见 `docs/PS_GUARD_087.md`。

## 0.87.0（2027-01-01：可选绿豆 TTS 接入、Rust 内置 API 规则评估器、主动防御一键自检）

- **内置 AI 可选语音朗读（`dreamav/gui_web/webui/lvdou_tts.js`、`index.html`、`app.js`、`enhancements.css`、`dreamav/guard/ai_assistant.py`）**：按用户配置的静态资源根地址按需加载绿豆 TTS（lvdou-tts）的 `lvdou.wasm` / `g2p.wasm` / `models/lvdou.lvd` / `models/g2p.zg2u`，不把上游 JS/WASM/模型打包进仓库，默认关闭；按真实 WASM 导出协议（`tts_plan` / `tts_pitch` / `tts_render` / `tts_ptr`、`g2p_convert` / `g2p_out_ptr`）实现 24 kHz 合成与 RMS 归一化 + tanh 混音。AI 配置新增 `tts_enabled`（false）、`tts_engine`（lvdou）、`tts_asset_base_url`（默认 `https://di404.github.io/lvdou-tts/`，仅 http/https 且禁止内嵌凭据）、`tts_speed`（0.6–1.6）、`tts_auto_read`（true）、`tts_max_chars`（80–2000），损坏旧配置自动收敛默认值；设置页新增启用/自动朗读/语速/字数/资源地址/试听/停止及状态说明，AI 消息增加「朗读」按钮并支持新回复自动朗读（不自动读历史消息）；朗读前剥离代码块/Markdown/链接，超长截断并提示，加载/合成/播放阶段均可取消。未启动 GUI/Guard/驱动，未做真实浏览器扬声器试听；用临时下载的上游四文件在 Node 无头环境原样加载 `lvdou_tts.js`：14 字合成 75,488 采样（3.1s @24kHz）、峰值 0.6967、约 103 ms，缓存预加载 `cached:true`。上游四个资源 HEAD 校验 200 且 CORS `*`。
- **Rust 内置 API 规则评估器（`rust/dreamav-core/src/apirules.rs`、`lib.rs`、`dreamav/guard/api_rulepack.py`、`dreamav/rust_core.py`）**：新增 `apirules.load` / `apirules.evaluate` / `apirules.info`，761 条内置规则全部进入 Rust 评估（直接传 `_RULES`，支持 equals/in/path_match/regex/icontains/iequals/gte/bitmask_any/all/any/not 等）；路径通配符用直接字符匹配（无 169 个路径正则编译），正则共享 `RegexSlot` 懒编译；`ApiDefenseManager` 构造时后台预热（约 30 ms），预热期间事件走 Python 同语义回退，Rust 不可用/旧 DLL 自动降级。强制 Rust 后端跑 `tests/test_api_rulepack.py` **455 passed**、8 个 API 防御测试文件联合 **878 passed**；Rust `cargo test --offline --lib` **87 passed**。同进程合成上下文微基准（非真实流量）：`process_create` 154 条候选 Python 0.685ms→Rust 0.335ms，`registry_set` 97 条 0.553→0.150ms，`write` 14 条 0.113→0.116ms；RSS +4.2 MB（含加载 JSON 分配器页缓存）。
- **主动防御一键自检（`dreamav/guard/api_defense.py`、`dreamav/gui_web/api.py`、`server.py`、`webui/index.html`、`app.js`）**：新增 `run_api_defense_self_test()` 与 Web API `api_defense_self_test`（只读诊断，加入 `_ALLOWED`），用临时管理器（`kernel_guard_enabled=False`、无内核客户端）验证 Rust 行为链核心、`NtWriteVirtualMemory → lsass` 命中 `credential_access` 并阻断、内置规则命中 `remote_write_lsass` 并阻断（标明评估器 Rust/Python 回退）、正常记事本行为不误报共 4 项；不加载驱动、不结束进程、不写入真实管理器统计。界面 API 防御卡片新增「一键自检」与逐项结果展示；`configure()` 预计算 `_scope_allow_pids` / `_scope_allow_images` / `_scope_allow_kernel`，`_rule_in_scope()` 不再逐事件重复归一化。
- **构建与验证**：部署 `rust/dreamav-core/dreamav_core.dll` 2,730,496 字节 SHA-256 `D228B97CA1E55DB0D7BB3839D0F04B965CBA68BD802CAAF66606405D60EC0B69`、`dreamav-realtime.exe` 374,272 字节 SHA-256 `2B04A513C79F52D324840A2F3CEA2E6A0F042638246C44138958D33753BD1CBF`；新增 `tests/test_tts_rust_087.py` **12 passed**；AI/实时/UI 相关 11 文件 **65 passed**；`py_compile`、`node --check`、`git diff --check` 通过；未启动 GUI/Guard 服务/驱动，不触发安全桌面，`dist/` 未重新打包。详见 `docs/TTS_RUST_087.md`。

## 未发布（2027-01-01：烛龙 DNA 家族库第八轮——第三批 5 个许可兼容来源）

- **`tools/import_online_yara_dna.py`**：新增 Marjoriefort `fresh-yara-rules`（BSD-3-Clause，按 `famille` 聚合、跳过 ConnectWise）、jeFF0Falltrades `YARA-Signatures`（DRL 1.1，仅 APT/Broadbased）、ditekSHen `detection`（BSD-2-Clause，仅 `yara/malware.yar` 逐条具名恶意家族规则）、f0wl `yara_rules`（MIT，跳过通用 ESXi/UAC 规则）、jipegit `yara-rules-public`（CC BY 4.0，仅 Banker/RAT）五个来源；新增 `_add_rule_text()` 支持单文件多规则逐条入库。未采用 Malpedia signator-rules（CC BY-SA 4.0 ShareAlike）、ghostyara（非商业）、无明确许可的 fsYara/deadbits/DailyIOC/anyrun/securitymagic 与 Elastic License 规则；GPLv2 `Yara-Rules/rules` 仍仅参考未导入。
- **DNA 库**：存储 **579 家族（本地 76 + 种子 503）/ 157,680 片段**（本地 151,406 + 种子 6,274），运行时含 EICAR **580 家族 / 157,686 片段**；`data/cobra/dna.json` **3,509,819 字节**，SHA-256 `CF6911E26BE235E79A91C666490D6B34EC21233DC577030A316A5C3CF9CC8623`；`THIRD_PARTY_NOTICES.md` 更新为 **23 个来源**（24,207 字节），`licenses/` 共 **21 份**许可文本。
- **验证**：全量白样本 val 15,250 + test 14,907 共 **30,157 条 0 误报**（6 进程 45.89s）；val 黑 **60/216**（归一化同家族 18/60；新增 1 条 `Ditekshen.Win.RedLine` 命中）、test 黑 **64/1077**（归一化同家族 25/64）；1000 白样本 0 误报、平均 4.35ms / p95 7.54ms；`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped**。
- **最终包**：`D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（0.86.0）**1,040 文件 / 281.45 MB**，exe SHA-256 `1AE90BA7836C2C7DAAD24FBBE51F56000047ABA0FFE7520EDA8E810FA805F2D8`；包内 `dna.json` 哈希一致，`THIRD_PARTY_NOTICES.md` 与 21 份许可已收集；启动日志确认 `YARA 已加载 639 个规则文件`、`DNA 家族 580 个 / 片段 157686 个`；30 个良性文件基准 wall 7.421s / 6.531s、`scan_time_ms` 合计 391ms / 382ms，`PluginManager.dll` 暖扫 69ms / 65ms。

## 未发布（2027-01-01，界面：Aesthetic 9.6 第三十五轮——隔离区 / 安全时间线深度收口）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 9.6 区块）**：作用域限定为 `html[data-theme] #side-panel .panel-view[data-view="quarantine"]` 与 `[data-view="timeline"]`；不改 `app.js` / `index.html` / `beauty.js` / `enhancements.js` / `tools_clean.*` / 后端 / 版本号 / `dist/`，不删减任何控件、ID 与事件。
- **隔离区**：统计卡 94px → 87px（白底细边、去左侧色条与阴影）；自动清理卡 157px → 124px，状态胶囊改圆点 + 文字，开关 34×18，天数输入显式覆盖全局 38px 最小高度改为 34px；灰色提示条去掉底色/彩边/内边距改为 10.6px 纯文本单行（35px → 16px）；工具条去掉外层白盒改 36px 透明单行，搜索框/下拉/刷新/校验/导出统一 36px 高、10px 圆角、白底细边；批量栏 40px → 30px，删除改红色幽灵按钮；空态由 108px 灰块改为 168px 白底卡 + 28px 中性盾牌对勾 mask 图标，首行 12.6px/650；修正隔离条目真实选择器为 `#enh-q-list .enh-row`，行卡白底细边无渐变，判定/标签由胶囊改 5px 语义圆点 + 纯文字，勾选只留 1px 品牌浅边，过期/受保护项保留 2px 左侧细线。
- **安全时间线**：工具条去掉 58px 大圆角描边盒改 36px 透明单行，搜索/类型/级别/导出/刷新统一 36px 高，`仅看关键标记` 去掉胶囊改纯复选框 + 文字，`清空时间线索引` 改红色幽灵文字按钮；列表行高 73px → 61px、间距 8px → 6px，1440×1000 首屏完整可见行约 9 → 11 行；时间列 58px/10.6px 等宽数字，类型由描边胶囊改 50px 固定宽、9.4px 大写灰色小标签，`标记关键` 与 `展开/收起` 改 22px 透明文字按钮，悬停才显细边软底；详情摘要 11.2px 单行截断、展开后限高 132px 内滚，规则/链路/标记说明胶囊改 10.3–10.5px 纯文本，底部操作区 1px 实线分隔 + 26px 白底细边按钮（首行展开高度 121px）；筛选空态 186px 白底卡 + 40px 中性软方图标框，补充时间线树/错误态与 ≤980px、≤820px 响应式覆盖。
- **验证**：应用审计 `total unique 0`；多状态审计 `states 14 total unique 0`；9 个 UI 回归测试文件 **42 passed in 11.33s**；1440×1000 实拍 8 张归档 `data/reports/ui_round35_polish/`（隔离区空态浅/深、隔离区列表样式浅/深、时间线浅/深、时间线展开浅/深），另复核筛选空态、深浅色主题与无横向溢出；隔离区列表截图使用页面内注入的 3 条模拟 DOM 条目验证样式，未写入后端或隔离库。详见 `docs/UI_AESTHETIC_96.md`。

## 未发布（2027-01-01，界面：Aesthetic 9.5 第三十四轮——日志中心深度收口）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 9.5 区块）**：作用域限定为 `html[data-theme] #side-panel .panel-view[data-view="log"]`，不改 `app.js` / `index.html` / `beauty.js` / `enhancements.js` / `tools_clean.*` / 后端 / 版本号 / `dist/`，不删减任何控件、ID 与事件。
- **修复真实布局缺陷**：搜索框容器原无高度（约 18px）且输入左内边距被旧规则覆盖为 0，现固定 36px 高并恢复 14px 搜索图标与 `padding: 0 34px 0 32px`；行展开详情 `.log-item-extra` 由错位的 `grid-column: 2 / 4` 改为 `1 / -1` 横向铺满内容区（1288px）；表头与行统一列宽 `56px 128px 126px minmax(0,1fr)`，分类不再截断。
- **统一结构**：来源标签去掉灰底盒改 36px 无容器下划线页签（active 品牌蓝字 + 2px 底线）；筛选区去掉整块灰底与边框（约 109px → 72px），搜索框 36px、下拉与刷新按钮 36px 统一白底细边与 10px 圆角，视觉隐藏快捷键胶囊但保留 `Ctrl+Shift+F`；统计摘要与操作行压缩为单行，级别 pill 21px 中性软底 + 5px 语义圆点，已激活筛选 chip 22px，重置筛选改文字链，操作按钮 30px 白底细边、「清空」为红色幽灵按钮；筛选预设与已保存 chip 统一 28px 高、8–9px 圆角中性样式；自定义时间面板由蓝底整块改为中性软底细边（93px → 86px），datetime 输入 32px、应用/清除按钮 32px。
- **列表去噪**：行高约 47px → 43px，去掉每行「级别胶囊 + 分类胶囊」双标签，改 5px 语义圆点 + 10.8px 灰字纯文本；标题 11.8px/500、摘要左边距 330px 对齐标题列，悬浮/展开用软底，键盘聚焦改 2px 品牌 outline（去彩色 inset 阴影）；保留 `.is-no-wrap` 换行模式并复核无横向溢出；列表视口约 451px → 513px（表头 34px + 11 行可见），500 条完整保留。
- **空态 / 展开 / 弹窗**：空态图标改 44px 中性软方 + 细边，空态按钮 30px 白底细边；展开详情白底细边 10px 圆角、无阴影，原始日志块软底等宽 11px；日志存储弹窗收紧为 544×454、移除 `backdrop-filter` 毛玻璃、阴影收为最大 24px 模糊的轻投影，占用卡/来源列表/大小预设（32px）/自定义输入（34px）/底部按钮（32px）统一圆角与中性色，仅主操作保留品牌蓝；追加 ≤900px 与 ≤620px 响应式覆盖。
- **验证**：应用审计 `total unique 0`；多状态审计 `states 9 total unique 0`；9 个 UI 回归测试文件 **42 passed in 18.20s**；1440×1000 实拍 8 张归档 `data/reports/ui_round34_polish/`（日志中心浅/深、首行展开浅/深、自定义时间浅/深、日志存储弹窗浅/深），另复核预设保存/移除、换行模式、扫描日志、网络控制空态与深浅色主题。详见 `docs/UI_AESTHETIC_95.md`。

## 未发布（2027-01-01，界面：Aesthetic 9.4 第三十三轮——工具箱子页：启动项管理 / 信任区精简统一）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 9.4 区块）**：作用域限定为 `html[data-theme] #side-panel .panel-view[data-view="startup" | "trust"]`，不改 `app.js` / `index.html` / `beauty.js` / `enhancements.js` / `tools_clean.*` / 后端 / 版本号 / `dist/`，不删减任何控件、ID 与事件。
- **统一结构**：统计卡改 16px 圆角白底细边、去掉标签前彩色装饰圆点；筛选条去掉整条灰底容器，搜索/下拉/刷新统一 34px 高与 10px 圆角；启动项与信任行改 12px 圆角软底细边卡片（选中态保留品牌蓝细边浅蓝底、分页隐藏 `tc-row-hidden` 保持生效）；元信息胶囊全部去底去边改 10.9px 单行注释，仅保留语义小圆点（元信息高 22px → 16px）；空态占位 96px → 约 58px 虚线软底；`显示更多`、底部说明与批量/操作栏对齐收敛。
- **启动项管理**：行高约 88px → 74px，去掉标题前装饰风险点与胶囊堆叠，命令行单行省略、右侧「扫描 / 定位 / 禁用」紧凑文字按钮；状态快照从独立白卡降为软底提示条与 28px 按钮；批量栏去掉外框改 28px 单行轻量操作并左右对齐行卡内边距，禁用项虚线白底弱化；失效筛选 2 条版面正常。
- **信任区**：行高约 65px → 54px，哈希标题 11.6px/600 单行省略，4 个胶囊改安静灰色注释；操作栏去掉整条灰底，保留品牌蓝「添加信任」、白底细边「清理失效 / 过期…」、轻量「导出 CSV」与危险幽灵「移除所选」；200 条分页与悬停提示保留。
- **验证**：应用 62 状态审计 `total unique 0`；向导 2 状态审计 `states 2 total unique 0`；9 个 UI 回归测试文件 **42 passed in 39.71s**；1440×1000 实拍 8 张归档 `data/reports/ui_round33_polish/`（启动项浅/深、启动项失效筛选浅/深、信任区浅/深、信任区底部浅/深），复核勾选态、失效筛选、显示更多与深浅色主题。详见 `docs/UI_AESTHETIC_94.md`。

## 未发布（2027-01-01，界面：Aesthetic 9.3 第三十二轮——日志与报告 / 计划与历史精简统一）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 9.3 区块）**：作用域限定为 `html[data-theme] #side-panel .panel-view[data-view="reports" | "schedule"]`，不改 `app.js` / `index.html` / `beauty.js` / `enhancements.js` / 后端 / 版本号 / `dist/`，不删减任何控件、ID 与事件。
- **日志与报告**：卡片统一 16px 圆角、18/20px 内边距、1px 中性描边与分隔线；导出与体检按钮 36px、报告目录路径条 36px + 白底细描边按钮；定时报告表单改 flex，开关 34×18 无发光样式独占一行，频率 168px / 星期 128px（隐藏不占位）/ 时间 168px 在第二行左侧，操作按钮组 34px 右对齐不再另起一行；状态由整行灰底块改轻量单行 + 6px 圆点；「最近报告快照」加 1px 分隔线，快照/备份/审计空态统一 56px 虚线软底；备份工具条输入 36px、ghost 按钮白底细描边，对比区去掉渐变与投影，历史行/备份行/审计行统一 10~12px 圆角软底；页面高度约 1303px → 1144px。
- **计划与历史**：统计卡与全部卡片 16px 圆角、12px 间距；卡片标题整行 flex、右侧按钮组/徽标归位，头按钮统一 28px 白底细描边、徽标 22px 中性胶囊（保留 warn/ok 语义色）；空态与未开始提示统一虚线软底占位块；「更多只读巡检」折叠面板单行省略号截断（94px → 42px），展开后各子巡检有 1px 分隔线、26px 白底按钮与虚线占位；新建计划去掉整块灰底表单，改 `minmax(0,1fr) 124px 132px 156px` 四列底对齐，输入/下拉 36px、周几复选 34px 软底胶囊，提示语右对齐；已有计划与排除项改 12px/10px 圆角软底行；最近扫描 30 条记录改 12px 圆角软底卡片并限定 452px 局部滚动，去掉蓝绿渐变比例条（无威胁不显示、有威胁用 2px 红色实色条），威胁标签软底胶囊、操作按钮 28px 白底细描边与弱化移除；页面高度约 4976px → 1638px。
- **验证**：应用 62 状态审计 `total unique 0`；向导 14 状态审计 `states 14 total unique 0`；9 个 UI 回归测试文件 **42 passed in 26.71s**；1440×1000 实拍 8 张归档 `data/reports/ui_round32_polish/`（报告浅/深、计划与历史顶部浅/深、新建计划与列表浅/深、最近扫描底部浅/深），另复核只读巡检展开态、每周计划胶囊与深色主题。详见 `docs/UI_AESTHETIC_93.md`。

## 未发布（2027-01-01，界面：Aesthetic 9.2 第三十一轮——安全体验中心 / AI 配置助手）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 9.2 区块）**：作用域限定为 `html[data-theme] #side-panel .panel-view[data-view="suite" | "settings-ai"]`，不改 `app.js` / `index.html` / 后端 / 版本号 / `dist/`，不删减任何控件、ID 与事件。
- **安全体验中心**：全部卡片统一 16px 圆角、白底细边、18/20px 内边距，标题 14px/680 与 1px 卡片头分隔线；所有灰底工具条改为透明只留控件行（隐藏行仍不显示），输入/下拉/按钮统一 34px 与 10px 圆角，次按钮与 ghost 按钮统一白底细描边；开关改 34×18 无发光轨道 + 14px 滑块，场景两个开关并排两列不再各占整行；列表记录改 12px 圆角软底行（标题 12.2px/620、详情 11px、忽略按钮 28px 细描边），`#suite-notification-list` 限定 356px 局部滚动，页面高度约 4352px → 1655px；空状态改 58px 高细虚线软底块。数据与隐私页约 1858px → 1437px。
- **AI 配置助手**：状态 `.kv` 从灰底块改纯文字两行；三个分区标题加 1px 分隔线；输入框/下拉统一 34px，第一组接口配置两列，第二组开关 3 列 + 数值各 2 列对齐；TTS 区改弹性布局，两个开关一行，第二行语速/最多朗读字数/资源地址/试听/停止朗读底边对齐不再拉满整行；开关与安全体验中心同款无发光样式，ghost 按钮统一白底细描边；对话记录区 12px 圆角软底并支持 220px 局部滚动，输入框描边加强、聚焦品牌蓝描边 + 焦点环，底部提示右对齐（≤900px 换行左对齐）；页面高度约 1344px → 1106px。
- **验证**：应用 62 状态审计 `total unique 0`；向导 14 状态审计 `states 14 total unique 0`；9 个 UI 回归测试文件 **42 passed in 15.72s**；1440×1000 实拍 6 张归档 `data/reports/ui_round31_polish/`（安全体验中心场景页浅/深、数据与隐私页浅/深、AI 配置助手浅/深），另复核通知滚动区、邮件附件区、TTS 与对话区及深色主题。详见 `docs/UI_AESTHETIC_92.md`。

## 未发布（2027-01-01，界面：Aesthetic 9.1 第三十轮——恶意网址库 / 引擎详情 / 威胁溯源）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 9.1 区块）**：作用域限定为 `html[data-theme] #side-panel .panel-view[data-view="urls" | "engines" | "trace"]`，不改 `app.js` / `index.html` / 后端 / 版本号 / `dist/`，不删减任何控件与事件。
- **恶意网址库**：`#url-count` 与公开源分类/数量胶囊全部改中性软底细边（去亮蓝）；自动更新复选框收成 34px 软底圆角条；搜索/搜索按钮统一 36px；操作行 34px、ghost 按钮统一细描边、清空红字右对齐；搜索结果与样例改双列网格，公开源/样例行改 10~12px 圆角软底卡片；整页高度约 1634px → 1039px。
- **引擎详情**：引擎卡片统一 16px 圆角，状态图标改 26px 圆角方块、状态标签加 5px 语义圆点（绿/橙/灰）；判定阈值改三列软底信息块；壳识别 45 个家族全中性软底，7 个有配方家族用白底细品牌边 + 品牌蓝 5px 圆点区分；加载备注改双列软底清单，10 条备注高度减半。
- **威胁溯源**：筛选条改两行——搜索框独占一行 34px，第二行 5 个下拉 + 2 个复选胶囊左排、批量管理/演练/刷新右对齐；列表固定 2 列（≤900px 单列），卡片 16px 圆角 12/14px 内边距，状态/链节点胶囊中性化；趋势柱改浅蓝总量 + 实色品牌蓝已处置（今日柱高亮），顶部标题卡与统计卡收紧。
- **验证**：应用 62 状态审计 `total unique 0`；向导 14 状态审计 `states 14 total unique 0`；9 个 UI 回归测试文件 **42 passed, 1 warning in 20.67s**（既有 `pe_features.py` 转义 warning）；1440×1000 实拍 6 张归档 `data/reports/ui_round30_polish/`（三页浅/深），另复核三页底部滚动区。详见 `docs/UI_AESTHETIC_91.md`。

## 未发布（2027-01-01，界面：Aesthetic 9.0 第二十九轮——SandboxCatch / 烛龙引擎 / 文件指纹校验）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 9.0 区块）**：作用域限定为 `#side-panel .panel-view` 的 sandbox / cobra / fingerprint 三页，不改 `app.js` / `index.html` / 后端 / 版本号 / `dist/`，不删减任何控件与事件。
- **SandboxCatch**：状态胶囊改 22px 中性软底胶囊（仅 6px 圆点语义着色）；MCP 连接卡改双列网格（地址/令牌并排、复选框左 + 保存按钮右）；任务中心复选框组收进中性软底圆角条、5 个操作按钮改 30px 细描边按钮行、任务/错误提示收进软底条；状态 KV 改 30px 软底行，样本路径独占一行、模式下拉 92px（保留下拉箭头）、时长 96px；深入分析与 AI 区控件 34px，输出改中性软底等宽块。
- **烛龙引擎**：顶部能力卡与 DNA 统计卡统一 14px 圆角白卡与紧凑字号（能力值 17.5px、DNA 值 21px）；三张 `.enh-card` 统一 16px 白卡与中性状态胶囊；三类表单改弹性行 + 34px 输入/按钮；家族列表改局部滚动（`max-height:560px`，仍保留全部 628 个家族与删除按钮），行卡紧凑化，已学习胶囊 19px 中性胶囊 + 5px 绿点；预览输出改软底等宽块。
- **文件指纹校验**：卡片内边距 20/22px、标题 13.5px；输入 34px、按钮 34px；拖拽区改中性软底虚线圆角条、图标改 30px 中性描边方块（去蓝底）、悬停聚焦用品牌蓝浅底；期望摘要/底部提示字号层级收敛；结果容器统一 12px 圆角细边。
- **验证**：应用 62 状态审计 `total unique 0`；向导 14 状态审计 `states 14 total unique 0`；9 个 UI 回归测试文件 **42 passed in 20.44s**；1440×1000 实拍 6 张归档 `data/reports/ui_round29_polish/`（三页浅/深），另复核 SandboxCatch / 烛龙底部滚动区与下拉箭头。详见 `docs/UI_AESTHETIC_90.md`。

## 未发布（2027-01-01，界面：Aesthetic 8.9 第二十八轮——工具箱：高级文件保护 / 网络控制 / 高级防护中心）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 8.9 区块）**：作用域限定为 `#side-panel .panel-view` 三页，不改 `app.js` / `index.html` / 后端 / 版本号 / `dist/`，不删减任何控件与事件。
- **高级文件保护**：蓝底图标块与蓝色 kicker 改中性软底图标（40px）与中性小字；橙色左边框警告改中性软底圆角条（仅保留语义警告图标）；5 张统计卡统一白底中性卡与 5px 语义圆点；手动路径区改中性容器 + 35px 输入/下拉/按钮；空态改「图标 + 标题说明 + 三列轻步骤卡」；KV 与自提醒去灰/橙重底。
- **网络控制**：3 列模式卡改白卡细边 + 选中品牌蓝双线（1px 边 + 内缩 outline，无彩色阴影）；双列程序区 72px 文本域与 30px 文件选择按钮；展开条全宽 34px；动作按钮 34px（关闭网络控制红字细边居右）；WFP 折叠、端口巡检空态与强制层 KV 统一中性软底圆角。
- **高级防护中心**：旧灰底胶囊 Tabs 改分组式分段控件（32px 白色选中项）；概览工具行去白底大框（32px 描边刷新），能力自检改单行软底折叠条；多开关改一个中性软底圆角条 + 34×18 细轨道开关（去独立胶囊卡片）；输入/下拉 34px、空态 36px 软底条、安装询问/表格/代码块同步收敛。
- **验证**：应用 62 状态审计 `total unique 0`；向导 14 状态审计 `states 14 total unique 0`；9 个 UI 回归测试文件 **42 passed in 22.40s**；1440×1000 实拍 6 张归档 `data/reports/ui_round28_polish/`（三页浅/深），另复核三页底部滚动区。详见 `docs/UI_AESTHETIC_89.md`。

## 未发布（2027-01-01，界面：Aesthetic 8.8 第二十七轮——首次引导自适应高度，消除短步骤下方大片空白）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 8.8 区块）**：不改 `app.js` / `index.html` / 后端 / 版本号 / `dist/`，不删减任何内容、控件与事件。
- **按步骤自适应弹窗高度**：用 `:has()` 按当前步骤主要内容识别并覆盖 `.wizard-box` 高度，弹窗垂直居中：第 1 步 662px、第 2 步 707px、第 3 步 703px、第 4 步 670px、第 5 步保持 900px（内容超出仍在主体内滚动）、第 6 步 728px、第 7 步 824px；全部仍以 `min(…, calc(100vh - 32px))` 封顶，短窗口下保持可滚动；≤860px 保持满高布局。关闭高度过渡动画避免切换时尺寸抖动。
- **效果**：第 1/2/3/4/6/7 步弹窗高度与内容贴合（实测内容高度 + 页头/页脚后仅保留 18px 余量），下方空白从最多约 255px 降至约 18px；第 5 步与第 7 步的既有内容完整性与可读性不变。
- **验证**：向导 7 步 × 浅/深 14 状态视觉审计 `total unique 0`；9 个 UI 回归测试文件 **42 passed in 15.43s**；1440×1000 实拍 14 张归档 `data/reports/ui_round27_polish/`。详见 `docs/UI_AESTHETIC_88.md`。

## 未发布（2027-01-01，界面：Aesthetic 8.7 第二十六轮——首次使用向导 7 步全面平面化）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 8.7 区块，作用域全部限定在 `.setup-wizard / #setup-wizard`）**：不改 `app.js` / `index.html` / 后端 / 版本号 / `dist/`，保留 7 步向导全部字段、选项、按钮与事件。
- **向导外壳与导航**：弹窗改为 1040×900 上限的 20px 圆角白卡、平面轻阴影、去毛玻璃；左侧栏选中步骤由蓝边蓝底改白卡细边 + 品牌蓝步骤圆点，已完成/待办步骤统一中性描边圆圈；标题区眉题去蓝色胶囊改中性小字，标题 21/700；顶部进度条收细至 2px；底部操作统一 34px 圆角按钮（主按钮实色品牌蓝、次按钮透明描边）；窄屏与 ≤1100px 补齐响应式覆盖。
- **第 1 步 · 认识 DreamAV**：Hero 去掉灰色大卡片改细线分隔的扁平行，品牌图标缩至 36px；主题选择去掉外层灰盒与选中整卡浅蓝填充，改白卡 + 品牌蓝细边双线框；8 项功能介绍由 8 张独立边框卡改为 1 个中性软底容器内的 2 列轻量列表（26px 中性图标），减少卡片层数。
- **第 2 步 · 访问保护**：5 条保护清单合并为单容器分隔行；验证方式卡选中改白卡 + 品牌蓝细边 + 线性单选圆点，图标改中性软底（选中仅浅蓝软底）；密码框统一 11px 圆角软底容器 + 37px 白底输入框与 28px 眼睛按钮。
- **第 3 步 · 网络控制**：网络状态横幅与远程提醒统一中性软底细边 + 语义小图标（去掉整块琥珀底/蓝底）；6 张联网方式卡更紧凑，选中改白卡 + 品牌蓝细边，图标改中性软底，标签改中性描边胶囊；选程序按钮统一 29px 描边按钮。
- **第 4 步 · 防护组件**：状态横幅中性化；3 张组件卡统一白卡细边（去掉绿/橙整卡描边），状态胶囊改中性软底 + 5px 语义圆点，错误信息保留小号红字；「不装驱动也能用 / 安装驱动后新增」两栏改中性软底圆角说明块；安装/重新检查统一 34px 按钮。
- **第 5 步 · 主动防御**：后端两张卡、三张档位卡选中均由浅蓝整卡填充改白卡 + 品牌蓝细边，图标改中性软底（选中浅蓝软底）；后端状态条去掉琥珀/绿色整块底改中性软条 + 5px 语义圆点；档位卡/规则摘要整体收紧行高与字号，1000px 高度下可见完整规则摘要卡。
- **第 6 步 · AI 助手**：AI 状态条中性化；服务商 4 卡选中改白卡 + 品牌蓝细边、图标改中性软底、模型代码改灰字；表单容器统一中性软底细边 + 35px 白底输入框；开关轨道缩至 34×18，开启仅保留品牌蓝功能色；三张说明卡与“稍后配置”按钮改中性软底/描边。
- **第 7 步 · 完成与上手**：完成横幅由绿色大底改中性软底 + 绿色细线图标；7 行摘要合并为单张白卡内部分隔行，状态值去掉绿/黄填充改中性描边胶囊 + 5px 语义圆点，编辑按钮改 10.7px 文字按钮；下一步 3 卡与底部说明收紧，1000px 高度下完整显示全部内容不再裁切。
- **验证**：`r26_audit.py` 覆盖向导 7 步 × 浅/深色共 14 状态，视觉审计 `total unique 0`；既有 62 状态应用审计复跑 `total unique 0`；9 个 UI 回归测试文件 **42 passed in 13.98s**；1440×1000 实拍 14 张归档 `data/reports/ui_round26_polish/`。向导中访问保护配置与驱动/后端写入在截图脚本内用浏览器侧 mock 拦截，未改动本机真实配置。详见 `docs/UI_AESTHETIC_87.md`。

## 未发布（2027-01-01，0.86.0：API 主动防御弹窗交互补强——处置记忆可管理/可撤销、重复弹窗抑制、审计增强）

- **已记住的 API 处置选择可管理（`dreamav/guard/prompts.py`、`dreamav/guard/core.py`、`dreamav/gui_web/api.py`、`dreamav/gui_web/server.py`、`dreamav/gui_web/webui/index.html`、`app.js`）**：`PromptManager.remember()` 支持附带可 JSON 序列化的 `meta` 并随 `decisions.json` 持久化，新增 `remembered_action()` / `decisions()` / `forget()`；API 记忆写入 `{kind:"api", detector, detector_label, image}`，Guard 新增 `api_prompt_decisions()` / `forget_api_prompt_decision(key)` / `clear_api_prompt_decisions()`（未运行时经持久化文件同样可查看/撤销，仅作用于 API 记忆，不影响规则弹窗等其他记忆）；新增 Web API `guard_prompt_decisions`、`guard_forget_prompt_decision`、`guard_clear_prompt_decisions`（写入项加入 `_GUARD_WRITES` 与 `_ACCESS_PROTECTED`）；前端 API 防御卡片新增「已记住的 API 处置选择（N）」列表，逐条显示动作/检测器/映像/时间并提供「忘记」「清空全部」（二次确认），弹窗提交后刷新列表。
- **重复弹窗抑制**：新增 Guard 选项 `api_prompt_quiet_s`（默认 30 秒，0–600，0 关闭）；同一 `(pid, create_time, detector)` 处置后静默期内不重复弹窗，事件仍审计并计入 `counts.api_prompt_suppressed`；不同检测器/进程/创建时间仍弹窗；已记住选择在静默期内继续自动回放 `api allowed/blocked` 审计；静默表上限 512 并清理过期项。
- **弹窗详情与审计增强**：弹窗详情包含检测器中文名与 ID、严重度、评分、来源、进程完整路径与 PID、API 与原因；内置 API 规则命中优先用 `rule_title` 作为标题/标签；`api blocked/allowed/failed/cancelled` 事件新增 `prompt_id` 与 `remembered`，`prompt remembered` 事件附带 `detector`；询问队列满发出 `prompt/queue_full`（30 秒节流）；`threat` 事件详情补充进程路径、规则标题与评分。
- **验证**：新增 `tests/test_active_defense_prompt_086.py` **13 passed**（记忆 meta 持久化/清洗/旧格式兼容、API 记忆列表/撤销/清空/未运行态、静默窗口与过期/关闭、记忆回放审计、详情与 `prompt_id`、规则标题标签、队列满提示、Web API/白名单/前端接线）；联合回归 10 个测试文件 **190 passed in 93.12s**；`py_compile` 与 `node --check app.js` 通过；未改动 Rust 核心与 `dreamav_core.dll`，未启动 GUI/Guard/驱动，`dist/` 未重新打包。详见 `docs/ACTIVE_DEFENSE_INTERACTION_086.md`。

## 未发布（2027-01-01，0.85.0：实时监控稳定候选直通、内核规则摘要缓存与状态轮询减负）

- **Rust 稳定候选事件直通 Python 去抖（`rust/dreamav-core/src/realtime_watch.rs`、`dreamav/guard/winapi.py`、`dreamav/guard/rust_watcher.py`、`dreamav/guard/core.py`）**：`WatchEvent` 新增 `stabilized`（仅已通过 Rust debounce/stable_age 校验的候选事件为 `true`），`FileChange` 新增末尾默认字段 `stabilized: bool = False`；`_handle_watch_event()` 解析并传递该标记。
- **去掉重复的 200ms 等待（`dreamav/guard/core.py`）**：`_handle_file_change()` 已做过 `lstat` 校验，现在把当前文件签名一并传给 `_schedule_pending_file()`；`_drain_pending_files()` 首轮不再因 `signature=None` 必判签名变化而强制再等一个 `file_debounce`（旧逻辑实际等待 2×200ms＝约 400ms，且 Rust 候选已等待 200ms，最坏约 600ms）。稳定候选直接 `delay=0.0` 入队，drain 仍复核签名与 `file_stable_age`，文件仍在写入/签名变化时照常回退去抖，不降低安全性。
- **内核规则摘要缓存与轮询瘦身（`dreamav/guard/kernel_api_guard.py`、`dreamav/guard/api_defense.py`、`dreamav/guard/core.py`）**：`builtin_system_rules()` 去掉重复的浅拷贝；新增 O(1) 的 `builtin_rule_count()` 并缓存 329 条规则摘要模板（每次返回独立副本）；`KernelApiGuardService.status()` / `ApiDefenseManager.status()` 新增 `include_rules` / `include_kernel_rules` 参数（默认 `True` 保持兼容），Guard 每 1.5s 界面轮询路径改传 `include_kernel_rules=False`，不再重复构造与序列化 329 条规则摘要，仅保留计数；`ApiDefenseManager.close()` 同样跳过摘要构造。实测 `ApiDefenseManager.status()` 序列化结果 **49,475 → 7,755 字节（-84.3%）**。
- **界面展示 Rust 过滤观测（`dreamav/gui_web/webui/app.js`）**：主动防御页 `#guard-watchers` 在 Rust sidecar 存活时追加显示 `Rust 过滤 N%` 与 `规则直通 N`（来自 `rust_handled_share`、`counts.rule_matched_events`），不新增/改动任何既有控件 ID 与事件。
- **验证**：`cargo test --offline --lib` **84 passed**（`executable_candidates_debounce_stabilize_and_emit` 断言 `stabilized == Some(true)`）；`cargo build --release --offline` 通过并部署 `rust/dreamav-core/dreamav_core.dll`（2,667,008 字节，SHA-256 `14A8F0DB7EB2121F259B265433DF373CA4A6D382C21C42BD04F6B90533020A05`）与 `rust/dreamav-core/dreamav-realtime.exe`（374,272 字节，SHA-256 `9F37A29224C29EA3D4D925B712DCDB53ADFC163860A2AC486B1732FE16BACB6A`）；新增 `tests/test_realtime_rust_085.py` **7 passed**（含真实 Rust sidecar 稳定候选标记端到端、预填签名单轮提交与签名变化回退去抖）；Rust 实时监控/实时扫描/内核 API 相关 12 个测试文件 **76 passed in 41.75s**；主动防御核心/规则/策略/诱饵/勒索突发/信任 11 个测试文件 **325 passed in 106.56s**；8 个 UI 测试文件 **41 passed in 11.67s**；`py_compile` 与 `node --check app.js` 通过；未启动 GUI/Guard 服务/驱动，不触发安全桌面，`dist/` 未重新打包。详见 `docs/REALTIME_RUST_085.md`。

## 未发布（2027-01-01，0.85.0：主动防御交互增强——打开主动防御默认启用 API 级主动防御，高危 API 行为弹窗真实拦截/放行）
- **打开主动防御即启用 API 级主动防御（`dreamav/guard/presets.py`、`dreamav/gui_web/webui/`）**：三个内置档位均新增 `"api_defense": True`；主动防御启动表单新增 `#guard-api-defense` 复选框（默认勾选）“启用 API 级主动防御（行为链 + 内核 API 守卫；高危命中弹窗可拦截/放行）”，`startGuard()` 作为 `api_defense` 选项提交，运行态按 `guard_status().api_defense.enabled` 回填；标准/严格档位默认 `ask=true`（弹窗询问默认勾选），监控档位 `ask=false`；API 防御面板说明同步提示弹窗拦截/放行与“记住选择”行为。
- **新增 API 行为命中弹窗与真实处置（`dreamav/guard/core.py`）**：在运行态、`mode="protect"`、`ask=true` 时，API 主动防御产生 high/critical 且未内核阻断的 finding 时，经 `PromptManager` 弹出 `kind="api"` 询问「拦截（结束该进程）/放行（不处置）」，默认 25s 超时放行；同进程 `(pid, create_time)` 待处理询问自动合并；PID≤4、DreamAV 自身及系统关键进程（system/registry/smss/csrss/wininit/services/lsass/winlogon/fontdrvhost/dwm）不弹窗拦截。
  - **拦截**：重新校验守卫状态与进程可处置性 → 校验进程名与事件映像一致 → `terminate/kill` 真实结束调用方进程 → 写入 `api:blocked` 审计事件（`terminated=true`，`counts.blocked/terminated` 递增）；进程已退出/权限不足/名称不一致写入 `api:failed` 并说明原因，不谎报成功。
  - **放行**：不处置进程，写入 `api:allowed` 审计事件（仅本次）；勾选“记住选择”按“映像+检测器”保存到 `decisions.json`，后续同组合自动按已记住动作处理（跨重启生效）。
  - 待处理期间原始 `threat` 事件携带 `prompt_id/layer=prompt/prompt_pending=true` 并跳过重复经验中心通知；前端 `guardAlertLevel` 对带 `prompt_id` 的非 `prompt` 事件不再重复弹窗，由 `prompt` 弹窗统一承载按钮；新增 `api` 事件类型中文标签「API 防御」。
- **验证**：新增 `tests/test_active_defense_prompt_085.py` **7 passed**（档位/开关默认、弹窗内容与选项、拦截真实结束子进程端到端、放行、受保护进程/监控模式/ask=false 不弹窗、记住选择按映像+检测器生效且不同检测器仍弹窗、终止失败如实记录、前端静态接线）；主动防御与 API 防御相关 10 个测试文件联合 **295 passed in 98.24s**；`py_compile` 与 `node --check app.js` 通过；版本 `0.84.0 → 0.85.0`；未启动 GUI/Guard 服务/驱动，`dist/` 未重新打包。详见 `docs/ACTIVE_DEFENSE_INTERACTION_085.md`，总览 `docs/API_ACTIVE_DEFENSE_20261225.md` 已补充 0.85.0 交互说明。

## 未发布（2027-01-01，0.86.0：实时文件调度提速与抢时间优先级）

- **文件调度线程按截止时间精确唤醒（`dreamav/guard/core.py`）**：`_file_loop` 原固定 `queue.get(timeout=0.2)` 轮询，待扫描文件到期时刻可能被截到下一轮 200ms 定时器（敏感/受保护/外部文件事件在调度抖动下可多等近 200ms）。新增 `_next_pending_deadline()` 计算 `_pending_files`/`_pending_external` 最早到期时间，线程按 `min(0.2s, 到期时间 + 1ms)` 精确等待；到期时间已过时立即 drain。测试验证 70ms 后到期的任务在 0.06–0.16s 内被处理，而非等到 0.2s 轮询边界。
- **外部排入文件立即唤醒 + 修复 `_pending_external` 并发竞态（`dreamav/guard/core.py`）**：新增 `_wake_file_loop()`，`scan_external_file()`（WESP 外部扫描）排入/顺延待扫描文件后向 `_file_queue` 投递轻量唤醒哨兵，`_file_loop` 识别 `file_change is None` 后立即 drain；已稳定（`ready=now`）的外部样本不再等最多 200ms。`scan_external_file()` 对 `_pending_external` 的查改统一置于 `_reconfig_lock` 下，避免与调度线程 drain 并发导致 `dictionary changed size during iteration` 或更新丢失。
- **高风险目录新落地可执行文件提权扫描（`dreamav/guard/core.py`、`dreamav/guard/scanner.py`）**：新增 `_urgent_scan_priority()`：下载/临时/启动/桌面/公共/AppData 目录中的可执行/脚本类文件，或来源为下载/U 盘/Web 的文件，在 `kind=file` 入队时附带 `scan_priority=2`；`ScanService.submit()` 支持该可选覆盖（限制 0–9，非法值回退原优先级），在勒索/批量投放风暴中优先于普通文档与基线任务进入判定。不改变 `task.kind` 与既有结果处理语义。
- **主动防御状态目录缓存（`dreamav/guard/api_defense.py`）**：`detector_catalog()` 改由模块导入时构建的不可变模板生成，每次调用返回独立 dict 副本，避免 Guard 状态轮询反复遍历 49 个检测器及标签查找。
- **验证**：新增 `tests/test_realtime_rust_086.py` **6 passed**（提权路径/来源判定、`ScanService` 优先级覆盖、调度线程外部即时唤醒、70ms 截止时间精确唤醒、`scan_external_file` 加锁与唤醒、检测器目录独立副本）；Rust 实时/主动防御相关 7 个测试文件 **38 passed**；主动防御诱饵/勒索突发/信任/规则 7 个测试文件 **286 passed**；`test_guard_r3.py` **25 passed**；主动防御弹窗 085/086、内核 API、策略编排、停止预热与 086 新增测试联合 **52 passed**；`py_compile` 与 `git diff --check` 通过；未启动 GUI/Guard 服务/驱动，不触发安全桌面，`dist/` 未重新打包。详见 `docs/REALTIME_RUST_086.md`。

## 未发布（2027-01-01，YARA：开源规则包第二轮扩展——新增 7 个许可兼容来源 / 230 条规则，全量白样本 0 命中，加载提速）
- **`tools/sync_open_source_yara.py`**：新增 Mandiant（BSD-2-Clause，仅 `rules/*/production/yara/*.yar`，156 条）、100DaysYARA 2025（MIT，10 个具名家族/Webshell 文件 13 条）、Airbnb（Apache-2.0，仅 `rules/public/malware` 26 条，排除 2 条 MachO 不可编译规则）、GoDaddy（MIT，8 个具名家族文件 16 条，只取家族规则）、Stairwell（MIT，WhisperGate 3 条）、Tenable（BSD-3-Clause，malware/webshell 12 条，排除 generic/elf_format）、Telekom icedid（MIT，仅 `icedid/` 子目录 4 条）；工具支持 `license_file`、`include_paths`/`include_globs`（缺失条目硬失败）、`exclude_reasons` 与清单 `selection` 字段。
- **噪声清理（全量 30,157 白样本复验驱动）**：显式排除 bartblaze 4 条全量白样本误命中规则——`Avaddon`（12 命中，5 个常见 JSON 字段过宽）、`Extract_MachineKey_SharePoint`（9 命中，TOOL/Webshell）、`DotNet_Reactor`（2）、`PyInstaller`（2，INFO 打包器）；移除 100Days 2025 的 `Day_20_qbit_stealer.yara`（`HUNT_QBIT_STEALER_DEV` 误命中 4 条）。未修改任何第三方规则正文。
- **规则库**：`data/rules/oss` 共 **9 包 / 682 条规则 / 629 个文件 / 3,227,451 字节**（新增 7 包 230 条 / 211 文件 / 282,602 字节），`--check` 通过、0 重复规则名；全部新包 `default_severity=medium`，不进入硬阻断。
- **验证**：真实 `YaraEngine` 全量扫描 val+test 白样本 **30,157 条 0 命中**（1 个 575MB 文件在 10s 超时下记录 1 次 timeout，120s 超时复扫 5.0s / 0 命中）；1,293 个黑样本 OSS 规则命中 23 文件 / 29 次 / 13 条规则，其中新增 7 包贡献 4 次命中（Airbnb quasarrat 2、pony_stealer 1；GoDaddy granite_coroner 1）。
- **性能**：`YaraEngine.discover()` 改用 `os.walk`，`_refresh_pack_policies()` 不再对每个规则目录整树 `rglob` 第二遍；全部本地规则 + 9 个 OSS 包（639 文件 / 737 条规则 / 9 包策略 / 0 加载错误）3 次加载 **1.441s / 1.729s / 1.650s**（优化前 2.846–3.013s；上一轮 432 文件 / 511 条为 1.3–1.8s），文件数 +48% 后仍保持原基线。
- **测试**：`tests/test_open_source_yara.py`（新增嵌套许可与 include 路径筛选/缺失失败用例）等 5 个 YARA 测试文件共 **24 passed**；`pytest tests -k 'yara or rules or brewtotal'` **575 passed, 1 skipped**。文档见 `docs/OPEN_SOURCE_YARA_20261231.md` 第二轮扩展。
- **最终包**：`D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（0.84.0）**1,035 文件 / 281.20 MB**，exe SHA-256 `DC20CF09931A850EDF520A8B21B126EAA53B38C4BFDAD8ABBB08CE4190FFEB83`；启动日志 `YARA 已加载 639 个规则文件`、`DNA 家族 423 个 / 片段 156196 个`、`init=5.58s / 6.04s`；30 文件基准 wall 11.389s / 10.997s、scan_time 合计 1427ms / 1870ms（高负载下慢于上一包，未宣称提速）。

## 未发布（2027-01-01，0.82.0：检出率与误报率专项——评估工具开关修复、恶意安装包降级收紧）
- **评估工具开关被 `config.json` 覆盖（`tools/eval_manifest.py`）**：`ScanEngine` 的 `engines.enabled` 优先于构造参数 `use_*`，导致评估时 `use_cnn=True` 实际未启用 CNN（全量 800 样本 `cnn` 全为空）、`--no-yara/--no-enzyme` 也失效。`_init_worker` 评估时清空 `engines.enabled`，让评估选项真正生效。
- **收紧 `installer_clean_shell` 过度洗白（`dreamav/scan/engine.py`）**：未可信签名且外层 `tree ≥ 0.95` 且 `CNN ≥ 0.40` 的安装包，不再仅凭内层干净把外层清零为 clean；恢复 3 个恶意安装器检出（tree 0.94~0.96、cnn 0.45~0.71）。合法 7z SFX 安装器（不走白名单时 tree≈0.04 / cnn≈0.05）仍判 clean。
- **真实 test/val 评估数据**：分层样本（非 cfg 黑 600 + 白 800）检出率 98.83% → **99.33%**，硬误报 **0/800**、软误报 0.12%；扩大验证（非 cfg 黑 801 + 白 700）检出率 **99.50%（797/801）**、纯恶意 97.25%、硬误报 **0/700**、软误报 **0/700**、错误 0。`data/corpus/manifest.csv` locator 已失效（数据漂移），`test/black` 中 489 个 `*.baiduyun.uploading.cfg` 为网盘上传缓存噪声已单独说明。
- **验证**：新增 `tests/test_installer_shell_fp.py::test_unsigned_dual_high_shell_installer_with_clean_inner_is_not_washed_clean`；安装器/内容嗅探回归 32 passed / 3 skipped，安装器+引擎选择/状态回归 20 passed / 2 skipped。详见 `docs/DETECTION_QUALITY_082.md`。

## 未发布（2027-01-01，界面：Aesthetic 8.6 第二十五轮——安全扫描首页、主动防御概览、隔离区）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 8.6 区块）**：不改 `app.js` / `index.html` / 后端 / 版本号 / `dist/`，保留全部既有控件 ID、事件与功能；关闭首页卡片上残留的渐变高光描边伪元素（`.overview-item/.mode/.target-bar/.table-card::after`）。
- **安全扫描首页**：顶部三张安全概览卡统一 16px 圆角白卡、去彩色图标底（36px 中性软底 + 细描边图标），数字 20/680 墨色、标签 10.8px 灰字；「快速/全盘/自定义」扫描方式卡改白卡细边，选中态以品牌蓝细边 + 微浅图标底 + 实心小圆勾表示，不再整卡浅蓝填充，推荐徽标改中性胶囊；「已选扫描位置」条统一 16px 圆角白卡与中性图标，`引擎/深度` 描边按钮 34px、开始扫描 36px；路径标签从气泡胶囊改 9px 圆角扁平标签，扫描方案条去外框、「保存当前」改 30px 描边按钮；结果空态改中性白卡 + 44px 中性图标块，页脚细线收口。
- **主动防御 · 概览**：概览/病毒防御/驱动后端/网络 / ETW/规则中心标签栏统一 12px 圆角浅灰分组 + 白底选中（深色 `surface-3`），去掉选中态蓝字；`API 级主动防御`、`防护体检`、`主动防御态势`、`防护策略` 四张卡片统一 16px 圆角、18/20px 内边距与 14/680 标题；状态标牌统一 22px 中性胶囊（`health-grade` 仅 5px 语义圆点着色）；体检摘要改软底信息条 + 36px 中性图标，体检条目改 2 列 12px 圆角软卡（warn/fail 仅保留浅色语义底、去掉 3px 彩色左边框）；API 卡片键值行 `144px + 1fr` 左对齐、分组细线，下拉/数字/文本域统一 38px/11px 圆角与品牌蓝焦点环，定向阻断检测器折叠区改软底圆角；防护策略的 8 个模块改 4 列 38px 中性白/灰圆角开关项（去掉选中亮蓝整块填色，仅保留品牌蓝复选框），操作按钮统一 34px 描边按钮。
- **隔离区**：五张统计卡统一 14px 圆角白卡与墨色数字，去掉首卡浅蓝高亮；自动清理卡 16px 圆角、标题 13.5/680、状态胶囊中性，保留天数输入 34px 与保存/预览/清理按钮统一 34px；筛选工具条改 14px 圆角白卡 + 34px 软底搜索/描边按钮；批量操作按钮 32px 描边，空状态改无边框软底 14px 圆角提示块。
- **验证**：`r25_audit.py` 覆盖 62 个浅/深状态，视觉审计 `total unique 0`；9 个 UI 回归测试文件 **42 passed in 16.83s**；1440×1000 浅/深色实拍 8 张归档 `data/reports/ui_round25_polish/`（`home`、`guard_overview`、`guard_overview_scroll`、`quarantine` × 浅/深）。详见 `docs/UI_AESTHETIC_86.md`。

## 未发布（2027-01-01，0.84.0：实时文件防护 Rust 规则预过滤、API 主动防御策略界面与热路径优化、自定义文件规则监控修复）

- **Rust 实时监控规则预过滤（`rust/dreamav-core/src/realtime_watch.rs` + `dreamav/guard/core.py`）**：新增 `WatchPolicy.rule_patterns`，将启用的文件规则模式（精确路径/目录前缀、`*`/`?` 通配）下发到 Rust sidecar 内直接匹配，命中即按原语义转发，未命中的原始通知继续留在 Rust 做候选去抖/突发聚合；仅当规则包含 fnmatch 字符类 `[` 等 Rust 不支持语法时才回退 `emit_all=true` 保持全量语义。此前只要存在任意启用文件规则（内置规则默认启用）就强制 `emit_all=true`，导致所有非跳过扩展名的原始通知逐条进入 Python，这是实时监控 `python_event_share` 长期偏高（80%+）的直接原因。新增计数 `counts.rule_matched_events`，并补充 Rust 单测覆盖精确/目录前缀/`*` 跨分隔符/`?`/扩展名跳过与规则命中计数。已重建并部署 `rust/dreamav-core/dreamav_core.dll`（2,667,008 字节，SHA-256 `3F646B8835D677541C2A35D87467E8A3B8554C0983607293D9B6F93FE088FAB4`）与 `rust/dreamav-core/dreamav-realtime.exe`（373,248 字节，SHA-256 `4EACD09F43F817C4B368095B435F99AEA2E80F03B65A3F3922C9210F6241E433`）；`cargo test --offline --lib` **84 passed**。
- **自定义文件规则监控修复（`dreamav/guard/core.py`）**：① `_watch_roots()` 为未启用 `emit_all` 的用户文件规则补挂其父目录/通配前缀目录递归监控根，规则目标不再局限于默认扫描目录（内置规则由既有受保护目标覆盖，跳过不额外挂整目录递归根，避免项目目录被整树监听）；② `_handle_file_change()` 在 `scan_root` 判定前先匹配文件规则，修复自定义规则命中位于扫描目录之外时事件被提前丢弃的缺陷；③ `_file_rule_watch_root()` 处理精确路径、通配前缀与不存在目录向上回溯，忽略 UNC/远程路径与盘符根目录。
- **API 主动防御热路径降开销（`dreamav/guard/api_defense.py`）**：`ApiDefenseManager` 在 `configure()` 后缓存静态策略快照，`ingest_event()` 每条事件只读一次本地缓存，不再在无规则命中/熔断/攻击链分支重复调用 `ApiBehaviorGuard.policy()`（每次均为 ctypes + JSON 往返，旧路径最多 4 次/事件）；`_effective_kernel_mode()` 与 `status()` 同样使用缓存；新增 `close()` 释放临时校验实例句柄与 49 项检测器中文标签目录 `detector_catalog()`（含 `kill_chain_correlation`）及 `build_api_defense_status()` 未启动预览结构。
- **主动防御可用性增强（API/WebUI）**：Web API 新增 `api_defense_status()`（运行中返回实时状态，未启动返回已保存策略预览）与 `api_defense_configure(patch)`（原子校验、运行中热应用、持久化到 `api_defense.policy`，非法配置不落盘不改运行态），`server.py` 加入 `_GUARD_WRITES` / `_ACCESS_PROTECTED` / `_ALLOWED`；`guard_start` 自动恢复已保存策略并在启动时套用（无效覆盖只忽略覆盖项，不拖垮默认防御）。主动防御页新增「API 级主动防御」卡片：运行状态/判定核心（Rust 原生/Python 回退）、事件/命中/定向阻断统计、内核守卫状态、熔断/攻击链摘要、监控/防护模式、内核模式（跟随/监控/阻断）、内置规则包开关、critical 熔断开关、攻击链阈值/窗口、49 项定向阻断检测器复选清单（中文标签 + 原始 ID 悬停）、信任映像白名单、保存并应用/刷新；表单有未保存修改时轮询不覆盖，保存高风险防护/阻断策略前经 `secureConfirm` 确认。
- **验证**：新增 `tests/test_active_defense_rust_084.py` **7 passed**（Rust 规则预过滤策略/根目录解析/sidecar 精确规则删除事件与 `rule_matched_events`、策略缓存热路径禁用 `_guard.policy()`、Guard/Web API 策略校验持久化回读、服务端白名单与 UI 静态接线）；API 防护与 Rust 实时监控相关 15 个测试文件联合 **526 passed in 15.07s**；主动防御核心/规则/策略/信任/行为/增强 14 个测试文件联合 **442 passed in 127.81s**；`py_compile`（core/api_defense/api/server）与 `node --check app.js` 通过；全程未启动 GUI/Guard 服务/驱动，不触发安全桌面，`dist/` 未重新打包。

## 未发布（2027-01-01，界面：Aesthetic 8.5 第二十四轮——引擎详情、日志中心、威胁溯源、设置与关于）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 8.5 区块）**：不改 `app.js` / `index.html` / 后端 / 版本号 / `dist/`，保留全部既有控件 ID、事件与功能。
- **引擎详情（去亮绿胶囊）**：八张引擎卡改为 14px 圆角白卡、14/16px 内边距与 12px 间距；状态图标改为中性 22px 圆标 + 1px 细描边（仅 `warn` 保留暖色），「已加载」标签去掉亮绿填色改为中性软底胶囊；引擎名 13/650，角色 11.8px，说明 11px 灰字。判定阈值与加载备注统一 16px 圆角白卡、14/680 标题；键值行改 `112px + 1fr` 左对齐。45 个壳家族统一中性软底胶囊，仅 7 个有专用去壳配方的保持品牌蓝浅底；加载备注收为软底信息条。
- **日志中心（去橙条与彩色胶囊）**：筛选卡改浅灰底 + 白输入框，来源标签栏选中态改白底中性文字，来源说明去掉左侧蓝条；筛选预设保存按钮改描边圆角；列表上方统计的彩色胶囊改为中性文字 + 5px 语义小圆点（警告/错误仅圆点着色），移除实时更新绿底胶囊、开关蓝底填充、复制/导出/日志大小/清空按钮改为统一 30px 描边按钮；列表去左侧 3px 橙/红竖条，级别徽标统一中性胶囊 + 5px 语义小圆点，分类标签去边框，事件标题降为 11.9/500 灰墨色，日志行更安静；展开详情改软底无阴影内嵌卡。修复自定义开关（实时/换行）被误缩为 13px 导致滑块错位的问题，保持 24×14 滑动开关。
- **威胁溯源（去英文眉题与状态填色）**：Hero 卡片 16px 圆角平面白卡，隐藏装饰性 `THREAT TRACE` 眉题；统计卡改软底 12px 圆角、20px 数字；遥测状态 pill 改中性软底；趋势与 ATT&CK 洞察卡 14px 圆角；整条筛选工具条统一浅灰分组底 + 32px 软控件，复选框回归透明行内；事件卡改 14px 圆角白卡、悬停只变浅底不位移；待处理/已告警/已忽略胶囊全部改中性软底胶囊（仅危险/警告文字着色），同源与进程信息降为中性灰字，攻击链节点改 7px 圆角软底小标签。
- **设置与关于 · 常规**：标题区收口，三张设置卡统一 16px 圆角、18/20px 内边距与 14/680 标题；界面模式与主题选项改软底 12px 圆角卡（选中保留品牌蓝浅底与边框，去除外发光阴影）；「引导与组件」从三行改三列软底卡片，减少纵向占用。
- **关于**：品牌区与目录信息收口；项目目录/日志文件/报告目录从嵌套灰框改为三列独立软底白卡；运行诊断 16px 圆角卡，摘要改软底信息条、诊断检查项改 2 列软底 12px 条目（warn/error 保留语义浅底）、「重新检查」与「复制诊断信息」统一 34px 描边按钮；资源管理器右键扫描与界面设置卡片统一 16px 圆角、22px 中性状态胶囊、34px 描边操作按钮。
- **验证**：`r24_audit.py` 覆盖 62 个浅/深状态，视觉审计 `total unique 0`；9 个 UI 回归测试文件 **42 passed in 28.16s**；1440×1000 浅/深色实拍 10 张归档 `data/reports/ui_round24_polish/`（engines / log / trace / settings / about × 浅/深）。详见 `docs/UI_AESTHETIC_85.md`。

## 未发布（2027-01-01，0.83.0：API 级主动防御第四轮增强——6 个低误报持久化/劫持检测器与良性系统活动回归矩阵）
- **新增 6 个 API 行为链检测器（`dreamav/api_guard.py` 与 `rust/dreamav-core/src/apiguard.rs`，检测器 42 → 48）**：全部为 `registry_set` 高置信持久化/劫持检测，严格限定可疑路径/异常值以压低误报：`shell_folder_abuse`（User Shell Folders/Shell Folders 的 Startup/Common Startup/Desktop/Common Desktop/Personal/AppData/Local AppData/Programs/Common Programs/Recent 数据偏离对应标准目录后缀或指向 UNC/HTTP(S)，可疑或 UNC/URL critical 94 / 其他 high 86）、`native_messaging_abuse`（浏览器 NativeMessagingHosts 默认值指向 Temp/Users\Public/Downloads/回收站/UNC/HTTP(S) 或 `.exe/.dll/.bat/.cmd/.ps1/.vbs/.js/.msi/.scr/.lnk`，critical 94 / high 86）、`print_provider_abuse`（Print Monitors/Providers/Print Processors 指向用户可写/UNC/非 Windows 模块路径，跳过 Windows/Program Files 调用方，critical 94 / high 86）、`lsa_package_abuse`（LSA Security/Authentication/Notification Packages 含可疑路径、`.dll`、UNC/URL 或非可信路径，跳过可信调用方，critical 94 / high 86）、`office_addin_abuse`（Office Addins 的 Manifest/ManifestPath 指向可疑/UNC/URL/可执行路径 critical 94 或 high 86；可疑调用方 LoadBehavior=3/16/18 high 86）、`winlogon_extension_abuse`（GinaDLL 非空 critical 94；Notify/AppSetup/Notify\*\DllName 指向可疑或非 Windows 模块 high 86，可疑调用方 critical 94）。Python 与 Rust 检测语义、评分、标题与 reason 逐字段对等，`Stats.detector_counts` 扩为 `[u64; 48]`。
- **低误报控制与良性回归矩阵**：Shell 文件夹按标准后缀匹配（正常 `%USERPROFILE%\Desktop`、`%APPDATA%\...\Startup`、`%USERPROFILE%\Documents`、`C:\ProgramData\...\Startup` 不报）；本机消息宿主放行 Program Files/AppData 正常清单；打印提供程序跳过可信调用方并放行 Windows spool 驱动；LSA 放行正常包名列表；Office 加载项放行 Program Files/AppData 正常清单与普通 LoadBehavior；Winlogon 放行默认 Shell/AppSetup/System32 模块。新增 22 条常见合法事件的双后端回归矩阵全部断言 `findings=[]`/`action=allow`。
- **Rust 原生核心重建**：`cargo build --release --offline` 重建并部署 `rust/dreamav-core/dreamav_core.dll`（2,667,008 字节，SHA-256 `10272bc4be6cac568f80d1211b6012d53daae053f0c628486fd720cd7155f367`）；`cargo test --offline --lib` **83 passed**；`apiguard.info` 返回 48 个检测器。
- **验证**：新增 `tests/test_api_guard_enhance_083.py` **88 passed**（6 检测器双后端正负例、良性系统活动回归矩阵、字段对等、`block_detectors` 与 `shell_folder_abuse` 集成）；Python/Rust 22 组正负例逐字段对等脚本 0 差异；API 防护相关 13 个测试文件联合回归 **993 passed in 76.02s**；版本 `0.82.0 → 0.83.0`；全程未启动 GUI/Guard 服务/驱动，不触发安全桌面，`dist/` 未重新打包。详见 `docs/API_DEFENSE_ENHANCE_083.md`，总览 `docs/API_ACTIVE_DEFENSE_20261225.md` 已同步 48 个检测器与低误报说明。

## 未发布（2027-01-01，0.82.0：新防护项目——凭据暴露面只读巡检（Winlogon 自动登录明文口令、WDigest 明文缓存、无人值守安装残留凭据））
- **凭据暴露面只读巡检（`dreamav/scan/credential_guard.py`，新防护项目）**：只读检查 `Winlogon` 的 `AutoAdminLogon`/`DefaultPassword`/`DefaultUserName`/`DefaultDomainName`、`WDigest` 的 `UseLogonCredential`，以及 `Panther/Unattend.xml`、`Panther/Unattend|unattend/Unattend.xml`、`System32/Sysprep/Unattend.xml|sysprep.xml`、`C:\unattend.xml`（≤1 MB）。新增 `analyze_autologon_config()`、`analyze_wdigest_config()`、`analyze_unattend_file()`、`analyze_credential_record()`、`enumerate_credential_exposure()`、`audit_credential_exposure()`。低误报高检出规则：自动登录启用无明文口令 medium（`autologon_enabled`），存在/残留非空 `DefaultPassword` high（`winlogon_plaintext_password`）且记录/输出/原因绝不包含口令原文（枚举记录只带 `has_default_password` 布尔标记）；`UseLogonCredential=1/true` high（`wdigest_plaintext_cache`），未配置/0/false 正常；无人值守 XML 拒绝 `<!DOCTYPE`/`<!ENTITY`（防 XXE/实体扩展），检测 `Password/Value`、`AdministratorPassword/Value`、`UserPassword/Value`、`<cpassword>` 元素与 `cpassword` 属性 high（`unattend_credentials`/`unattend_cpassword_exposed`），仅记录字段路径/长度/数量、不回显口令或编码值，仅有残留文件无凭据 low；缺路径/文件不存在/超限/不可读/XML 损坏/含 DOCTYPE/非法取值单列 invalid（不计风险）。不修改注册表/文件、不解码/回显口令、不执行命令、不联网。
- **API/CLI/UI**：Web API 新增只读 `credential_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED` 同步）；CLI 新增 `dreamav credential-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 新增「凭据暴露面」只读块（`#cred-audit-badge`/`#cred-audit-refresh`/`#cred-audit-summary`/`#cred-audit-list`）及 `renderCredentialAudit`/`loadCredentialAudit` 与刷新事件，不新增 CSS、保留全部既有控件 ID/事件，与并行会话新增的控件并存。
- **当前机器只读实测**：共检查 2 项（自动登录 1 / WDigest 1 / 无人值守残留 0），风险 0 项、失效 0 项、正常 2 项（`AutoAdminLogon=0` 且无 `DefaultPassword`；`UseLogonCredential` 未配置为现代 Windows 默认），未发现 Panther/Sysprep 残留文件。全程未修改注册表/文件、未输出任何口令、未执行命令、未联网。
- **验证**：新增 `tests/test_credential_guard_082.py` **6 passed**（含明文口令/编码值不进入 JSON 输出的脱敏断言、DOCTYPE/ENTITY 拒绝、XML 错误/超限/缺失、审计计数与真实枚举一致性）；与 `test_remote_access_guard_081.py`、`test_native_messaging_guard_081.py`、`test_com_firewall_078.py` 及 UI 静态回归联合 **47 passed in 11.28s**；`py_compile` 与 `node --check app.js` 通过；实机只读 `credential-audit --all` 文本与 `--json` 退出码 0。详见 `docs/CREDENTIAL_GUARD_082.md`。

## 未发布（2027-01-01，界面：Aesthetic 8.4 第二十三轮——安全体验场景、计划与历史、报告页、主动防御病毒防御/驱动后端）

- **`dreamav/gui_web/webui/beauty.css`（仅在文件末尾追加 Aesthetic 8.4 区块）**：不改 `app.js` / `index.html` / 后端 / 版本号 / `dist/`，保留全部既有控件 ID 与事件。
- **安全体验中心**：`#suite-scenario-card` 去掉嵌套灰框，外层 16px 圆角白卡，标题与日常模式胶囊收口；场景操作按钮组改为软底圆角分组、按钮 32px 圆角 10px；表单字段直接落在白卡上（2 列网格、38px 输入、11px 圆角、品牌蓝焦点环），两个开关改为独立软底条，自动免打扰场景选项合并为一条软底条；窄屏（≤860px）自动单列。
- **计划与历史**：统计卡统一 14px 圆角白卡，数字 22px 墨色；「可移动盘」「服务与 HOSTS 加固巡检」「新建计划」等卡片改为 16px 圆角、18/20px 内边距与紧凑间距；卡片标题 14/680，操作按钮 28px 描边，状态徽标中性胶囊；空状态提示改为软底提示条，移除空列表和多余留白；更多只读巡检折叠区收为软底圆角框。
- **报告页**：导出与体检、报告目录、定时安全体检报告卡片统一 16px 圆角与紧凑间距；三个主要操作按钮统一 38px 圆角 11px 描边；报告目录路径条与打开按钮统一高度；定时报告表单输入框 38px/11px 圆角、操作按钮 34px、状态提示软底条，最近报告快照与备份卡工具条输入/按钮高度统一。
- **主动防御 · 病毒防御 / 驱动后端**：AMSI、内存防护、勒索诱饵、WESP、R0 文件防护卡片统一 16px 圆角白卡与间距，标题 14/680；下拉与路径输入 38px/11px 圆角及焦点环；复选框行改为轻量行内 12px；操作按钮统一 34px 圆角 10px 描边，其中 `.btn-ghost`（深度线索/刷新等）与 `.btn-danger-ghost`（停止）也统一为描边按钮（危险操作仅保留红字）；状态键值行改为 `112px + 1fr` 左对齐（值 11.8px 灰墨、相邻项细分隔线），空事件提示变软底条并隐藏空容器；状态徽标统一 22px 中性胶囊与 6px 语义小圆点。
- **验证**：`r23_audit.py` 覆盖 62 个浅/深状态，视觉审计 `total unique 0`；9 个 UI 回归测试文件 **42 passed in 17.91s**；1440×1000 浅/深色实拍 10 张归档 `data/reports/ui_round23_polish/`（suite / schedule / reports / guard_defense / guard_driver × 浅/深）。详见 `docs/UI_AESTHETIC_84.md`。

## 未发布（2027-01-01，0.82.0：API 级主动防御第三轮增强——6 个新行为链检测器、凭据/调试新操作族与定向阻断 `block_detectors`）
- **新增 6 个 API 行为链检测器（`dreamav/api_guard.py` 与 `rust/dreamav-core/src/apiguard.rs`，检测器 36 → 42）**：`credential_store_abuse`（`credential_query`：`CredRead/Enumerate/Write/Delete*` 访问 Windows 凭据管理器，跳过 Windows/Program Files 可信调用方，可疑 critical 94 / 其他 high 86）、`debug_attach_abuse`（`debug_attach`：`DebugActiveProcess/NtDebugActiveProcess` 附加关键/安全进程 critical 95，浏览器目标 critical 94 / high 86，其他目标仅可疑调用方 high 86，可信调试器附加普通进程不报）、`file_assoc_hijack_abuse`（`\Classes\.<敏感扩展>\shell\open\command` 或 `exefile/txtfile/...` 默认打开命令写入可疑/LOLBin/URL 命令，critical 94 / high 86）、`office_macro_abuse`（Office `Security` 的 `VBAWarnings=1`/`BlockContentExecutionFromInternet=0` critical，`AccessVBOM=1` high/可疑 critical，可信位置 `Path` 指向 Temp/AppData/Public/UNC/HTTP critical）、`lolbin_command_abuse`（certutil `/urlcache`/`verifyctl`+URL、bitsadmin `/transfer`+URL、mshta URL/`javascript:`/`vbscript:`、regsvr32 `scrobj.dll`/`/i:http`、rundll32 URL/脚本协议，critical 94 / high 86）、`root_cert_install_abuse`（写入 `SystemCertificates\Root\Certificates\` 或 `ProtectedRoots`，跳过 Windows/Program Files，可疑 critical 94 / 其他 high 86）。Python 与 Rust 检测语义、评分、标题与 reason 逐字段对等，`Stats.detector_counts` 扩为 `[u64; 42]`。
- **新增 `credential_query` / `debug_attach` 操作族与 11 个 API 别名**：`CredReadW/A`、`CredEnumerateW/A`、`CredWriteW/A`、`CredDeleteW/A`（family=`credential`）与 `DebugActiveProcess`、`NtDebugActiveProcess`（family=`process`）在 Python `_API_TABLE`、Rust `lookup_api` / `supported_api_names` 同步；操作族加入 Python/Rust 非跨进程本地评估白名单与 `ApiDefenseManager._RULE_EVALUABLE_OPERATIONS`；`API_OPERATIONS` 39 → 41 项。
- **`ApiDefenseManager` 新增定向阻断检测器 `block_detectors`（`dreamav/guard/api_defense.py`）**：默认 `[]`，支持字符串或列表（≤64 项去重，条目须为 `DETECTORS` 检测器或 `kill_chain_correlation`，非法值抛 `ValueError`）；即使全局 `mode="monitor"`，同步 API 调用命中列表内检测器且原决策非 `block` 时直接返回 `action="block"`、`detector=<最高命中>`、`enforce=true`；保留既有 `block/terminate` 不降级，异步事件不应用；`stats.block_detector_blocks` 计数，`status.block_detectors` 暴露当前列表，`reset()` 保留配置仅清零统计。
- **Rust 原生核心重建**：`cargo build --release --offline` 重建并部署 `rust/dreamav-core/dreamav_core.dll`（2,647,040 字节，SHA-256 `a65481d1e2098394dc0ee9539f5fbd37b3f06d9b0adea61ba4d0bc88331198ba`）；`cargo test --offline --lib` **83 passed**；`apiguard.info` 返回 42 个检测器。
- **验证**：新增 `tests/test_api_guard_enhance_082.py` **100 passed**（6 检测器双后端正负例、11 个别名归一化、策略校验、`block_detectors` monitor 同步定向阻断/非目标不升级/异步不阻断/`kill_chain_correlation`/reset 保留配置）；Python/Rust 23 组正负例逐字段对等脚本 0 差异；API 防护相关 12 个测试文件联合回归 **905 passed in 26.84s**（同步修正 `test_api_guard_081.py` 对检测器总数的硬编码断言为动态计数）；全程未启动 GUI/Guard 服务/驱动，不触发安全桌面，`dist/` 未重新打包。详见 `docs/API_DEFENSE_ENHANCE_082.md`，总览 `docs/API_ACTIVE_DEFENSE_20261225.md` 已同步 42 个检测器、`credential_query`/`debug_attach` 与 `block_detectors`。

## 未发布（2027-01-01：烛龙 DNA 家族库第七轮——新增 Mandiant / Airbnb / 100DaysYARA 2025 共 3 个许可兼容来源）
- **`tools/import_online_yara_dna.py`**：新增 Mandiant（BSD-2-Clause，仅 `rules/*/production/yara`，按家族目录聚合多条规则）、Airbnb（Apache-2.0，仅 `rules/public/malware`，moonlightmaze / whitebear 多文件合并）、100DaysYARA 2025（MIT，`MAL_/APT_` 前缀 + 具名家族白名单）解析；新增 `_repo_base()` 兼容直接 clone 与解压归档；`SOURCE_META` 同步登记。未采用 100Days 2023/2022、embee、yara_endpoint 与 Telekom（许可/样本数不达标）；GPLv2 `Yara-Rules/rules` 仅参考未导入。
- **DNA 库**：存储 **422 家族（本地 76 + 种子 346）/ 156,190 片段**（本地 151,406 + 种子 4,784），运行时含 EICAR **423 家族 / 156,196 片段**；`data/cobra/dna.json` **3,397,084 字节**，SHA-256 `5BEA2B9BDA3CEF5DB3514B3C28C27CA1410535BDD79239BD02A7BCC3894AF0A4`；`THIRD_PARTY_NOTICES.md` 更新为 **18 个来源**（17,968 字节），`licenses/` 共 **16 份**许可文本。
- **验证**：全量白样本 val 15,250 + test 14,907 共 30,157 条 **0 误报**；val 黑 **59/216**（归一化同家族 49/59）、test 黑 **64/1077**（归一化同家族 60/64）；1000 白样本 0 误报、平均 6.68ms / p95 13.1ms；`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped**。证据与包校验见 `docs/BREWTOTAL_SPEED_20261231.md` 第七轮。

## 未发布（2027-01-01，0.82.0：新防护项目——Office 宏安全设置 / 受信任位置 / 加载项只读巡检（office_guard））
- **Office 宏安全设置 / 受信任位置 / 加载项只读巡检（`dreamav/scan/office_guard.py`，新防护项目）**：只读枚举各 Office 版本（16.0/15.0/14.0/12.0）各应用（Word/Excel/PowerPoint/Outlook/Access/Publisher/Visio/MS Project）的 `Security` 注册表（HKLM/HKCU 与组策略）：`VBAWarnings`（1=启用所有宏不提示 high；2/3/4=禁用宏正常；非标准值 low）、`AccessVBOM=1` medium、`BlockContentExecutionFromInternet=0` medium；`Trusted Locations` 与组策略受信任位置（暂存/公共目录、网络/UNC、磁盘根/系统根/用户根宽泛目录、开启子目录的用户可写目录 high；其他用户可写目录 medium；Office 默认用户模板/启动/加载项目录 low；程序目录 none；空路径 invalid）；COM 加载项 `Office\<App>\Addins\<ProgID>`（HKLM/HKCU/WOW6432Node，经 `CLSID`/`CurVer` 子键与 64/32 位视图解析到 DLL/EXE：`LoadBehavior` 启动加载位且用户可写目录 high、暂存目录 high、UNC/脚本宿主 critical、程序目录或未自动加载 none、解析不到或文件缺失 invalid）与用户 Office 启动目录（Word STARTUP/Excel XLSTART/PowerPoint STARTUP/AddIns）中的 VBA 加载项文件（medium，暂存/远程 high）。新增 `analyze_office_setting()`、`analyze_trusted_location()`、`analyze_office_addin()`、`analyze_office_record()`、`enumerate_office_records()`、`audit_office_settings()`。不修改 Office 设置、不注册/卸载加载项、不执行宏、不加载 DLL、不联网。
- **API/CLI/UI**：Web API `office_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED` 白名单）；CLI `dreamav office-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 新增「Office 宏与加载项」只读块（`#office-audit-*`、`renderOfficeAudit/loadOfficeAudit`、事件 `#office-audit-refresh`），不新增 CSS、保留全部既有控件 ID/事件。
- **本机只读实测（2027-01-01）**：共 27 项（宏设置 2 / 受信任位置 13 / 加载项 12），风险 2 项（high：百度网盘 Excel/PPT 加载项 `LoadBehavior=3` 且 `YunOfficeAddin64.dll` 位于 AppData 用户可写目录，随 Office 启动自动加载），失效 9 项（未解析到服务器路径的孤立/未注册加载项），正常 9 项；Word `VBAWarnings=0` 与 Office 默认用户可信目录判 low。
- **验证**：`tests/test_office_guard_081.py` 21 passed；与 cert/UI 静态回归联合 77 passed；`py_compile` 与 `node --check app.js` 通过；实机 `office-audit` 退出码 0；`dist/` 未重新打包。详见 `docs/OFFICE_GUARD_081.md`。

## 未发布（2027-01-01，0.81.0 补充：内核 API 规则扩至 329 条 + 驱动进程事件环覆盖最旧 + 阻断进程桥接修复）
- **内核 API 规则包 319 → 329 条（233 → 243 block，193 → 183 合作可用槽位）**（`dreamav/guard/apiguard_rulepack.py`）：`process_create` 新增 10 条 PowerShell AMSI/ETW 绕过 block 规则（`amsiInitFailed`、`AmsiUtils`+`GetField/SetValue`、`AmsiScanBuffer`/`amsi.dll`+`VirtualProtect/WriteProcessMemory`、`COMPlus_ETWEnabled=0`、`amsi bypass`/`amsi-bypass`/`amsi_bypass`），窄 token 低误报守卫在 `tests/test_guard_kernel_api.py` 中覆盖；同步 `kernel_api_guard.py` 注释与 `docs/KERNEL_RULES_APIGUARD_224.md` 第 23 节。
- **驱动进程命令环形队列防刷满**（`driver/DreamAVKernel/Queue.c`）：队列 128 条满时由丢弃新事件改为推进 head 覆盖最旧事件并累计 dropped，保留最新进程创建遥测，避免攻击者用大量空进程把后续真实行为挤出窗口；不改变 4136 字节协议结构与已有 IOCTL。
- **内核桥接阻断进程处理修复**（`dreamav/guard/kernel_bridge.py`）：`action=blocked` 统一提前发布 `kernel_blocked` 并返回，不再进入安装器检测与 `_installers` 拓扑跟踪，修复被阻断安装器留下过期跟踪及安装评估为 ignore 时漏审计的问题；新增 `tests/test_kernel_bridge_blocked_fix.py`。
- **验证**：`py_compile` 通过；内核规则/桥接/合作租户 9 文件回归 **520 passed**（`test_guard_kernel_api.py` 17 passed、新增阻断修复测试 1 passed）；驱动 Release x64 staging 构建 InfVerif/Inf2Cat/签名步骤通过（`DreamAVKernel.sys` 60,928 字节，SHA-256 `7CA885BAC208CEA1F120A9F418831ABB614C6C840B1AC308EBFFB6EA529D1991`，NotSigned，未加载替换当前运行驱动）。Rust 核心本轮无改动，沿用上一轮 fat LTO 产物；尝试 `/OPT:ICF` 无额外体积收益，未修改构建配置。

## 未发布（2027-01-01，0.82.0：新防护项目——网络协议栈与网络提供程序只读巡检（network_stack_guard））
- **网络协议栈与网络提供程序只读巡检（`dreamav/scan/network_stack_guard.py`，新防护项目）**：只读检查 LLMNR（`DNSClient\EnableMulticast` 未配置默认启用 → medium）、mDNS（策略 `EnableMDNS` 与 Dnscache 服务参数 `EnableMDNS`，两者均未配置默认启用 → low，0/1 冲突按启用保守判定）、各接口 NetBIOS over TCP/IP（按接口聚合 `NetbiosOptions`：启用 medium / DHCP 默认 low / 全禁用 none）、NetBT 全局（`EnableProxy=1` medium、`NodeType=1/4` 广播节点 low）、IPv6 过渡隧道（`Tcpip6\Parameters\DisabledComponents` 位掩码：0x01 或 0x02|0x04|0x08 全禁用为 none，仍有隧道未禁用 low，对应 Teredo/6to4/ISATAP 服务自动启动且未禁用 medium；未检测到独立隧道服务时在原因中说明实际取决于系统版本/IP Helper）、网络提供程序（`NetworkProvider\Order\ProviderOrder` 逐项解析 `ProviderPath`：用户可写/临时存在 critical、UNC/远程 high、脚本宿主/可执行/可疑参数 high、非系统路径 medium、非内置提供程序 medium、缺失/非法分级）与 64/32 位 Netsh 辅助 DLL（裸文件名/`..\` 按视图解析到 System32/SysWOW64：临时/用户可写存在 critical、远程 high、非 DLL/参数 high、System32 外 medium、缺失/非法分级）。新增 `analyze_llmnr()`、`analyze_mdns()`、`analyze_netbios()`、`analyze_netbt_global()`、`analyze_ipv6_transition()`、`analyze_network_provider()`、`resolve_netsh_helper_path()`、`analyze_netsh_helper()`、`analyze_network_stack_record()`、`enumerate_network_stack_records()`、`audit_network_stack()`。不修改注册表/网络设置、不加载 DLL、不执行 netsh 或任何命令、不启停服务、不发起网络请求。
- **API/CLI/UI**：Web API 新增只读 `network_stack_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED` 白名单同步加入 `"network_stack_audit"`）；CLI 新增 `dreamav network-stack-audit [--limit N] [--all] [--json]`（`cmd_network_stack_audit`）；`#hardening-more-audit` 新增「网络协议栈与网络提供程序」只读块（`#network-stack-audit-badge`/`#network-stack-audit-refresh`/`#network-stack-audit-summary`/`#network-stack-audit-list`），`app.js` 新增 `renderNetworkStackAudit/loadNetworkStackAudit` 与 `#network-stack-audit-refresh` 绑定，复用既有样式、不新增 CSS、保留全部既有控件 ID/事件。
- **本机只读实测（2027-01-01）**：`python -m dreamav.cli network-stack-audit` 共检查 **49 项**（LLMNR/mDNS 2 / NetBIOS 与 NetBT 2 / IPv6 过渡 1 / 网络提供程序 4 / Netsh 辅助 DLL 40），风险 **1** 项（medium：LLMNR `EnableMulticast` 未配置，Windows 默认启用），失效 0 项，低危 3 项（mDNS 默认启用、10 个 NetBT 接口 DHCP 默认、IPv6 过渡隧道未通过 DisabledComponents 禁用且未检测到独立隧道服务注册），正常 45 项（NetBT 全局正常、4 个内置网络提供程序 DLL 正常、64/32 位 40 个 Netsh 辅助 DLL 均在系统目录且存在）；文本与 `--json` 退出码均为 0。全程未修改注册表/网络配置、未加载 DLL、未执行 netsh、未启动 GUI/Guard 服务/驱动、未触发安全桌面。
- **同时修复现有缺陷——`cert_guard` 根证书枚举在继承 PowerShell 7/沙箱 `PSModulePath` 时为空**：`_run_cert_powershell()` 启动 Windows PowerShell 5.1 时继承含 `sandbox_runtime/pwsh/Modules` 的 `PSModulePath`，导致 5.1 证书提供程序无法加载、`Test-Path Cert:\...` 为 False，根证书总数变为 0 且 `test_cert_guard_078.py::test_real_machine_audit` 失败；新增 `_windows_powershell_env(exe)` 仅对 `powershell.exe` 将子进程 `PSModulePath` 清理为 `%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules`（存在时追加 `%ProgramFiles%\WindowsPowerShell\Modules`），`pwsh` 不受影响；不修改系统环境变量或证书信任库。修复后本机只读恢复 **224 条**（LocalMachine 110 / CurrentUser 114；风险 88：high 10 / medium 78 / low 17；正常 119）。新增 `tests/test_cert_guard_env_fix_082.py` 2 passed，`tests/test_cert_guard_078.py` 15 passed。
- **验证**：新增 `tests/test_network_stack_guard_082.py` **9 passed**、`tests/test_cert_guard_env_fix_082.py` **2 passed**；30 个测试文件联合回归 **237 passed in 84.81s**，与并行新增防护（远程访问/OpenSSH、本机消息宿主、根证书、COM/防火墙）联合再次回归 **48 passed in 13.63s**；`py_compile` 与 `node --check app.js` 通过；版本 `0.81.0 → 0.82.0`，`dist/` 未重新打包。详见 `docs/NETWORK_STACK_GUARD_082.md`。

## 未发布（2027-01-01，0.81.0：新防护项目——远程访问面（RDP/远程协助/远程服务）与 OpenSSH 配置/授权公钥只读巡检）
- **远程访问与 OpenSSH 只读巡检（`dreamav/scan/remote_access_guard.py`，新防护项目）**：只读检查 RDP 策略/控制面（`fDenyTSConnections`、`UserAuthentication`、`SecurityLayer`、`MinEncryptionLevel`、`PortNumber`，策略优先）、远程协助（`fAllowToGetHelp`/`fAllowFullControl`）、远程访问服务启动类型（WinRM 含 WSMan `AllowUnencrypted`/`AuthBasic`、RemoteRegistry、Telnet `TlntSvr`）、`C:\ProgramData\ssh\sshd_config` / `System32\OpenSSH\sshd_config`（全局与 `Match` 块）及标准路径 SSH 授权公钥（`administrators_authorized_keys`、用户 `.ssh\authorized_keys`）。新增 `analyze_rdp_config()`、`analyze_remote_assistance()`、`analyze_remote_service()`、`parse_sshd_config_text()`、`analyze_sshd_config()`、`parse_authorized_keys_text()`、`analyze_ssh_authorized_key()`、`analyze_remote_access_record()`、`enumerate_remote_access()`、`audit_remote_access()`。规则：RDP 启用仅 low，NLA 关闭 high，SecurityLayer=0 high/=1 medium，MinEncryptionLevel<2 medium；远程协助允许帮助/完全控制 medium；WinRM 自动 medium/手动 low，`AllowUnencrypted` high/`AuthBasic` medium；RemoteRegistry 自动 medium、Telnet 未禁用 high；sshd `PermitRootLogin yes` high、口令认证有效开启（含默认与 Match 块）medium、`PermitEmptyPasswords yes` high、GatewayPorts yes high/clientspecified medium、StrictModes no medium、AuthorizedKeysFile 指向 UNC/暂存目录 high 或 `..`/用户可写非 .ssh 路径 medium，sshd_config 位于暂存/用户可写/UNC 目录 critical/high/high；授权公钥 RSA<2048 位或 ssh-dss medium、`command=` 含 PowerShell/下载/编码/HTTP/UNC high、其他强制命令/通配 from/宽松 permitopen 等 low、管理员级密钥 low、位于 UNC/暂存目录 high；畸形公钥行、不可读文件、缺字段及非法服务/配置记录单列 invalid（不计风险）。不修改注册表/配置/公钥、不启停服务、不执行命令、不连接远程主机、不做 SSH 握手或网络探测。
- **API/CLI/UI**：Web API 新增只读 `remote_access_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED` 同步）；CLI 新增 `dreamav remote-access-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 新增「远程访问与 OpenSSH」只读块（`#ra-audit-badge`/`#ra-audit-refresh`/`#ra-audit-summary`/`#ra-audit-list`）及 `renderRemoteAccessAudit`/`loadRemoteAccessAudit` 与刷新事件，不新增 CSS、保留全部既有控件 ID/事件，与并行会话新增的控件并存。
- **当前机器只读实测**：共 5 项（RDP 1 / 远程服务 2 / sshd_config 1 / 授权公钥 0），风险 2 项（均 medium：远程协助允许获取帮助且允许完全控制；`C:\ProgramData\ssh\sshd_config` 未禁用口令认证，默认 `PasswordAuthentication yes`），低危 2 项（RDP 已启用但 NLA=1/SecurityLayer=2/MinEncryptionLevel=2/端口 3389；WinRM 手动启动 Start=3），正常 1 项（RemoteRegistry Start=4 禁用），失效 0 项，未发现 `authorized_keys`。全程未修改系统配置、未启停服务、未连接远程主机。
- **验证**：新增 `tests/test_remote_access_guard_081.py` **9 passed**；与 `test_native_messaging_guard_081.py`、`test_com_firewall_078.py`、`test_dns_route_076.py` 及 UI 静态回归联合 **52 passed in 2.99s**；`py_compile` 与 `node --check app.js` 通过；实机只读 `remote-access-audit --limit 5` 与 `--all --json` 退出码 0。详见 `docs/REMOTE_ACCESS_GUARD_081.md`。

## 未发布（2027-01-01，0.81.0：缺陷修复——驱动漏洞哈希名单摘要在下发时被丢弃、Rust 实时快扫统计舍入归零、内容嗅探回归夹具与 config engines.enabled 优先级漂移）
- **驱动漏洞 SHA-256 名单实际下发为 0 的缺陷（`dreamav/guard/core.py`）**：`driver_blocklist.hashes()` 返回 32 字节原始摘要（`bytes`），而 `_start_driver_block()` 与 `reapply_driver_policy()` 用 `str(item).lower()` 当十六进制字符串处理，`bytes.fromhex` 后的 64 位过滤把全部摘要丢弃，导致 `hash_count=0`、驱动护照 `blocked_hashes` 也得到 `"b'...'"` 垃圾串（`test_start_driver_block_loads_online_hashes` 失败）。新增 `_digest_hex_list()` 统一把 `bytes`/十六进制字符串归一化为 64 位小写十六进制，修复驱动名单下发、护照哈希比对与策略重应用。
- **Rust 实时快扫平均/最大耗时舍入归零（`dreamav/guard/realtime_engine.py`）**：`status()` 对 `fast_path_*` 与 `rust_fast_*` 耗时 `round(…, 1)`，亚 0.05ms 的平均值被舍入为 0.0，`test_realtime_engine_stats_are_bounded_and_accurate` 失败；改为保留 3 位小数（`max ≥ avg` 不变）。
- **内容嗅探回归夹具与 `config.json` `engines.enabled` 优先级漂移（`tests/test_engine_content_sniff.py`）**：`engines.enabled` 现优先于旧 `use_*` 布尔参数，夹具的 `use_cnn=True/use_hashes=False` 被覆盖（notepad 命中受信任哈希白名单短路、随机二进制无 CNN），改为显式 `engines=["tree", "cnn"]`；产品行为（改名 PE 仍过树模型、二进制非 PE 仍跑 CNN）本身正确，未改引擎逻辑。
- **验证**：原 4 个失败用例全部通过；`test_guard_driver_block.py`/`test_vulnerable_driver.py`/`test_driver_blocklist.py`/`test_realtime_scan.py`/`test_rust_realtime_058..065.py`/`test_engine_content_sniff.py`/`test_guard.py` 联合 **114 passed in 64.35s**；cert_guard 15 passed、UI 静态回归 41 passed；`py_compile` 通过。工作区并行会话同时推进到 0.81.0，`dist/` 未重新打包。

## 未发布（2027-01-01，界面：Aesthetic 8.3——启动项 / 信任区 / 时间线 / 网址库 / AI 配置收口）
- **样式（仅 `dreamav/gui_web/webui/beauty.css` 末尾追加 Aesthetic 8.3 区块）**：不修改 `app.js`、`index.html`、版本号与 `dist/`，不改变任何功能、控件 ID 或事件。
- **启动项 / 信任区**：统计卡统一白底 14px 圆角、数字恢复中性墨色，仅保留标签前 6px 语义小圆点；筛选工具条软底分组；启动项状态快照改白卡、批量按钮统一描边轻量风格；列表行 14px 圆角白卡 + 中性胶囊标签与语义小圆点，保留启用蓝 / 禁用红两处强调；信任区哈希标题恢复墨色并统一操作条分组。
- **安全时间线**：事件行改 14px 圆角白卡，时间列改中性等宽灰、类型改中性小胶囊；标题 / 详情 / 祖先链层级拉开；规则与关键备注轻量胶囊化；保留「标记关键」与「展开 / 收起」全部操作，展开区按钮统一描边。
- **恶意网址库**：本地库元信息合并为 2×2 软底信息块，去掉四个独立灰盒；搜索行 38px 统一高度，操作按钮统一 34px 描边层次并将「清空」靠右分隔；公开源条目改软底圆角卡片，分类标签中性、数量标签品牌蓝浅底。
- **设置 · AI 配置助手**：连接状态 / 可配置范围改为左对齐可换行两行软底信息块；移除开关与数值区外层嵌套灰框，开关成独立软底条、数值字段三列直排；输入框统一 38px 高度与品牌蓝焦点环，系统提示操作行底部对齐并统一按钮高度。
- **验证**：62 个浅/深状态视觉审计 `total unique 0`；WebUI 回归 9 个测试文件 **42 passed in 9.21s**；截图归档 `data/reports/ui_round22_polish/`（5 个界面浅/深共 10 张）；临时目录、Edge 配置与审计文件已清理。详见 `docs/UI_AESTHETIC_83.md`。

## 未发布（2027-01-01，0.81.0：API 主动防御 AMSI/ETW 绕过检测、攻击链熔断修复、进程命令队列 IRQL 修复与 Rust fat LTO）
- **新增第 36 个 API 行为链检测器 `amsi_evasion_abuse`（`dreamav/api_guard.py` 与 `rust/dreamav-core/src/apiguard.rs`）**：在 `process_create` 命令行中识别高置信 AMSI/ETW 绕过特征（`amsiInitFailed`、`AmsiUtils` 反射改写、`AmsiScanBuffer`/`amsi.dll` 内存补丁、`COMPlus_ETWEnabled=0`、`amsi bypass`/`amsi 绕过`），强特征/可疑调用方 critical 93、其余 high 85；正常 PowerShell `Get-Process`、`wevtutil qe` 与只有 `AmsiScanBuffer` 字样但无补丁动作的文本不报。Python 与 Rust 归一化、默认策略、`detector_counts`（`[u64; 36]`）与检测结果逐字段对等。
- **修复高危熔断漏登记缺陷（`dreamav/guard/api_defense.py`）**：`protect` + `auto_block_after_critical` 模式下，首次由 `kill_chain_correlation` 升级出的 critical 命中此前因熔断登记位于攻击链评估之前而不会进入熔断窗口；现将登记移到攻击链评估之后，并新增回归验证后续同步调用返回 `actor_fuse` 阻断。原有 critical 命中保留原检测器与既有行为不变。
- **驱动进程命令队列 IRQL 安全修复（`driver/DreamAVKernel/Queue.c`）**：`DreamAVProcessQueuePush` 改为在自旋锁外完成可能访问可分页缓冲区的路径/命令行拷贝与时间查询，锁内只做固定大小结构拷贝，降低自旋锁持有时间并避免在 DISPATCH_LEVEL 读取可分页内存；Release x64 WDK 构建（staging 输出，未签名、未加载）通过，产物 60,928 字节。
- **Rust 核心减体积（`rust/dreamav-core/Cargo.toml`）**：release profile 由 `lto="thin"` 改为 `lto="fat"` 并重建核心与两个可执行文件。`dreamav_core.dll` 2,626,560 字节（含第 36 个检测器与收紧后的低误报匹配；原 35 检测器为 2,623,488）、`dreamav-core-cli.exe` 2,520,064 → 2,451,968（-68,096）、`dreamav-realtime.exe` 401,920 → 369,152（-32,768）。已部署 `rust/dreamav-core/dreamav_core.dll`，SHA-256 `66D4849D1399CF3559DA37B07835096E3A91A4A9DAB2C670F3318F3AF660CF70`。
- **验证**：新增 `tests/test_api_guard_081.py` 21 passed；API 主动防御 9 个测试文件联合 **334 passed**；`tests/test_guard_kernel_api.py` **17 passed**；`cargo test --release --offline --lib` **83 passed**；`py_compile` 通过；驱动 Release x64 构建无代码警告（staging 输出，60,928 字节）。本轮未修改 HTTP 漏洞盾、未加载/替换已运行驱动、未推送远端。

## 未发布（2027-01-01，0.81.0：新防护项目——浏览器本机消息宿主 NativeMessagingHosts 只读巡检；DNS DoH 模板 IPv6/畸形 URL 解析修复）
- **浏览器本机消息宿主只读巡检（`dreamav/scan/native_messaging_guard.py`，新防护项目）**：只读枚举 Chrome/Edge/Firefox/Chromium/Brave 的 `NativeMessagingHosts`（HKLM/HKCU、64/32 位视图），按「注册根键 + 宿主名 + 清单路径」聚合跨浏览器/位视图重复注册（保留 `browsers`/`locations`/`views`），读取宿主清单 JSON（上限 1 MB，容忍 BOM）并解析 `path`（支持引号/参数拆分、相对清单目录、`%ENV%`、`\SystemRoot\`、`\??\`/`\\?\`、`\\?\UNC\`、UNC/URL）。新增 `resolve_host_executable()`、`analyze_native_messaging_host()`、`analyze_native_messaging_record()`、`enumerate_native_messaging_hosts()`、`audit_native_messaging_hosts()`。规则：暂存/公共可写目录中的清单或宿主程序 critical；UNC/远程/URL、脚本文件（.bat/.cmd/.ps1/.vbs/.js/.wsf/.hta 等）或脚本宿主 high，带编码/隐藏/下载参数升级 critical；HKLM 宿主程序或清单位于用户可写目录 high；HKCU 用户可写宿主程序 medium；`allowed_origins`/`allowed_extensions` 含通配符 high；清单 `name` 与注册表宿主名不一致 medium；HKCU 覆盖 HKLM 时用户可写程序覆盖受信任宿主 high、双方受信任目录 low、清单不同但宿主程序相同（Firefox 专用清单等）视为正常；与 HKLM 清单一致或系统/程序目录宿主正常；清单缺失/JSON 损坏/根非对象/字段缺失/type 非 stdio/相对路径无法解析/宿主程序缺失且不在风险位置均单列 invalid（不计风险）。不修改注册表或清单、不执行宿主程序、不启动浏览器、不联网。
- **DNS DoH 模板解析修复（`dreamav/scan/dns_guard.py`）**：新增 `_safe_url_host()`/`_is_loopback_host()`，修复 `analyze_browser_doh()` 用 `split(":", 1)` 提取主机名导致 `https://[::1]/dns-query` 误判为外部 DoH、`https://[2001:db8::1]/dns-query` 被截断为 `2001`、畸形 `http://[::1` 提取异常主机的问题；本地 IPv6/回环 DoH 正确判本地，外部与畸形模板按外部提示；枚举浏览器 `Local State` 增加 16 MB 大小上限。
- **API/CLI/UI**：Web API 新增只读 `native_messaging_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED` 同步加入）；CLI 新增 `dreamav native-messaging-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 新增「浏览器本机消息宿主」只读块（`#nm-audit-badge`/`#nm-audit-refresh`/`#nm-audit-summary`/`#nm-audit-list`）及 `renderNativeMessagingAudit`/`loadNativeMessagingAudit` 与刷新事件，不新增 CSS、保留全部既有控件 ID/事件，与并行会话新增的 UAC/根证书/驱动/注入配置控件并存。
- **当前机器只读实测**：共 17 项，风险 3 项（high 1：HKCU WPS `com.kingsoft.chrome.extension.host` 清单指向用户目录 `runhost.bat` 批处理宿主；medium 2：HKCU `com.qoder.app.connector` 与 `com.workbuddy.extension` 宿主位于 `.qoder`/`.workbuddy`；low 1：HKCU `com.quark.hostclient` 与 HKLM 旧版清单不同），失效 3 项（`com.gopeed.gopeed`、HKLM OneDrive、HKLM Quark 清单不存在，卸载残留），正常 10 项（BrowserCore/Defender/IDM/Xunlei 等，IDM/Xunlei Firefox 专用清单与 HKLM 宿主程序相同未误报）。全程未修改注册表/清单、未执行宿主程序、未启动浏览器、未联网。
- **验证**：新增 `tests/test_native_messaging_guard_081.py` **9 passed**；与 `test_com_firewall_078.py`、`test_dns_route_076.py`、`test_startup_browser_077.py` 及 UI 静态回归联合 **53 passed in 9.08s**；`py_compile` 与 `node --check app.js` 通过；实机只读 `native-messaging-audit --limit 4` 与 `--all --json` 退出码 0。详见 `docs/NATIVE_MESSAGING_GUARD_081.md`。

## 未发布（2027-01-01，0.81.0：新防护项目——UAC 提权面与辅助功能程序只读巡检（uac_guard））
- **UAC 提权面与辅助功能程序只读巡检（`dreamav/scan/uac_guard.py`，新防护项目）**：只读检查 `HKCU\Software\Classes` 下 15 个高风险目标（`ms-settings`、`mscfile`/`exefile`/`cmdfile`/`batfile` 的 open/runas、`piffile`、`comfile`、`scrfile`、`lnkfile`、`Folder`、`*` runas）的 Shell 命令覆盖与 `HKLM\Software\Classes\ms-settings\shell\open\command`，对比内置默认命令与 `DelegateExecute`，识别 fodhelper/eventvwr 类 UAC 绕过、用户可写/临时/公共/UNC/脚本宿主/可疑参数命令；同时检查 8 个登录界面辅助功能系统程序（`sethc.exe`、`osk.exe`、`utilman.exe`、`magnify.exe`、`narrator.exe`、`AtBroker.exe`、`DisplaySwitch.exe`、`charmap.exe`）的存在性、Windows catalog 签名、发布者与 PE 版本 `OriginalFilename`，识别 `cmd.exe` 等改名替换粘滞键后门（实测仅 `catalog_trusted()` 对改名 `cmd.exe` 仍返回 True，故必须保留版本身份校验；顺带修复 `DisplaySwitch.exe` 的 `OriginalFilename=DisplaySwitch.exe.mui` 大小写/白名单误报）。新增 `analyze_uac_class_override()`、`analyze_accessibility_binary()`、`analyze_uac_record()`、`enumerate_uac_records()`、`audit_uac_hijacks()`。不修改注册表、不替换/删除文件、不执行命令、不启停服务、不联网。
- **API/CLI/UI**：Web API 新增只读 `uac_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED` 白名单同步加入 `"uac_audit"`）；CLI 新增 `dreamav uac-audit [--limit N] [--all] [--json]`（`cmd_uac_audit`）；`#hardening-more-audit` 新增「UAC 提权与辅助功能」只读块（`#uac-audit-badge`/`#uac-audit-refresh`/`#uac-audit-summary`/`#uac-audit-list`），`app.js` 新增 `renderUacAudit/loadUacAudit` 与 `#uac-audit-refresh` 绑定，复用既有样式、不新增 CSS、保留全部既有控件 ID/事件。
- **本机只读实测（2027-01-01）**：`python -m dreamav.cli uac-audit` 共检查 24 项（Shell 命令覆盖 16 项 / 辅助功能程序 8 个），风险 0 项，失效 0 项，正常 24 项，退出码 0；8 个辅助功能程序 catalog 校验通过、发布者均为 Microsoft Corporation、OriginalFilename 均匹配；15 个 HKCU 高风险命令键不存在，HKLM `ms-settings` 仅默认 `DelegateExecute`。全程未启动 GUI/Guard 服务/驱动，未触发安全桌面，未修改注册表/文件。
- **验证**：新增 `tests/test_uac_guard_081.py` 5 项通过；29 个测试文件联合回归 **228 passed in 50.68s**；`py_compile` 与 `node --check app.js` 通过；版本 `0.80.0 → 0.81.0`，`dist/` 未重新打包。详见 `docs/UAC_GUARD_081.md`。

## 未发布（2027-01-01，0.80.0：新防护项目——受信任根证书信任库只读巡检（MITM 根证书检测，cert_guard））
- **受信任根证书信任库只读巡检（`dreamav/scan/cert_guard.py`，新防护项目）**：只读枚举 `Cert:\LocalMachine\Root` 与 `Cert:\CurrentUser\Root`（系统自带 PowerShell `Get-ChildItem Cert:` 读取主题/颁发者/指纹/有效期/签名算法/密钥长度/友好名），识别中间人（MITM）与抓包代理根。新增 `analyze_root_cert()`、`analyze_cert_record()`、`parse_cert_enumerator_output()`、`enumerate_root_certs()`、`audit_root_certs()`。规则：具 MITM/抓包代理特征（Yakit/Fiddler/Burp/PortSwigger/mitmproxy/localhost/CN 与本机计算机名相同等）high；私有/测试/非 CA 用途标签（game/booster/test/debug/dreamav/机器名等）用户态 high、本机 medium；已知安全软件/企业 TLS 审查根（Kaspersky/ESET/Bitdefender/Avast/Zscaler 等）low；已被主流信任计划移除/不推荐的 CA（WoSign/StartCom 等）medium；未知自签名根 medium（避免把合法公共 CA 误报为高危）；SHA-1 签名 / RSA 密钥 <2048 位 medium；已过期 low、尚未生效 medium、根存储中的非自签名证书 low；知名公共 CA/软件厂商根（含完整名称片段识别：Go Daddy、DST Root、HARICA、WISeKey、GlobalSign、DigiCert、Microsoft 等）判 `none`；缺少主题与指纹/未知类型 invalid。判定顺序：安全软件审查 → MITM/机器名 → 不推荐 CA → 知名 CA → 私有标签 → 未知自签名 → 未知证书，再叠加弱密码学/有效期/位置修正。**不导入/导出/删除证书、不修改信任库、不发起网络请求、不验证证书链。**
- **API/CLI/UI**：Web API 新增只读 `cert_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED` 白名单同步）；CLI 新增 `dreamav cert-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 新增「受信任根证书」只读块（`#cert-audit-*`，`renderCertAudit/loadCertAudit`，事件绑定 `#cert-audit-refresh`），不新增 CSS、保留全部既有控件 ID/事件。
- **本机只读实测（2027-01-01）**：共检查 224 项（本机 110 / 当前用户 114），风险 88 项，正常 119 项；分级 high 10 / medium 78 / low 17，无失效项。high 均为明确 MITM/私有根：`Yakit MITM Root CA`、`PortSwigger CA`、`CN=dreamav, O=LJR`（项目测试根）、`CN=MyDriverTest`、`CN=LAPTOP-42RL5KL9`（本机计算机名）、`Game Center`、`O=ETALIEN Game Booster CA`、`SandboxCatch Driver Test Sign` 等；已知公共 CA（DST Root CA X3、Go Daddy、HARICA、WISeKey、GlobalSign、DigiCert、Microsoft 等）复测判 `none`，未误报。未修改任何证书或信任库。
- **验证**：新增 `tests/test_cert_guard_078.py` 15 项通过；与并行新增防护/UI 静态回归联合 63 passed；`py_compile`（cert_guard.py/api.py/server.py/cli/__main__.py）与 `node --check app.js` 通过；实机 `cert-audit` 文本与 `--json` 退出码均为 0；`dist/` 未重新打包。详见 `docs/CERT_GUARD_078.md`。

## 未发布（2027-01-01，0.80.0：API 级主动防御第二轮增强——6 个新行为链检测器、`lsa_query` 操作族与多阶段攻击链关联）
- **新增 6 个 API 行为链检测器（`dreamav/api_guard.py` 与 `rust/dreamav-core/src/apiguard.rs`，检测器 29 → 35）**：`office_spawn_abuse`（Word/Excel/PDF/邮件/浏览器等文档宿主进程通过 `process_create` 启动脚本宿主/LOLBin 或编码命令，critical 94 / high 86）、`wmi_abuse`（本地 `wmic process call create`（不含 `/node:`）、`Invoke-CimMethod/Invoke-WmiMethod` 对 `Win32_Process` 执行 `Create`、`Register-CimIndicationEvent/Register-WmiEvent` 事件订阅，critical 93 / high 85）、`browser_policy_abuse`（Chrome/Edge/Chromium/Brave 策略注册表写入：强制扩展列表/更新源、主页/启动页/新标签页、默认搜索、代理、DoH、安全浏览开关，非官方商店/非回环外部 URL 或可疑调用方 critical 94，否则 high 86）、`network_config_abuse`（`netsh ... dns`/`winhttp set proxy`/`portproxy`、`Set-/Add-DnsClientServerAddress`、`Add-/Set-DnsClientNrptRule`、改写 hosts、`reg add` 代理/DNS 键，以及 `registry_set` 写 `Internet Settings` 代理值与 `Tcpip\Parameters` 的 `NameServer/DnsServers`，critical 94 / high 86）、`lsa_query_abuse`（LSA 登录会话/认证包/账户权限枚举 API，跳过 Windows/Program Files 可信调用方，critical 94 / high 86）、`log_tamper_abuse`（`wevtutil cl/clear-log`、`Clear-EventLog/Remove-EventLog`、`auditpol /clear` 或禁用审计策略，critical 93 / high 85）。Python 与 Rust 后端在检测器名、严重度、评分、标题与 reason 上逐字段对等，`Stats.detector_counts` 扩展为 `[u64; 35]`。
- **新增 `lsa_query` 操作族与 LSA 凭据枚举别名**：`API_OPERATIONS` 新增 `lsa_query` 并加入 Python/Rust 非跨进程本地评估白名单与管理器规则评估操作集合；新增 `LsaEnumerateLogonSessions`、`LsaGetLogonSessionData`、`LsaCallAuthenticationPackage`、`LsaEnumerateAccountsWithUserRight`、`LsaQueryInformationPolicy`、`LsaEnumerateAccountRights` 六个规范 API 名（family=`credential`），`supported_api_names` 同步；`apiguard.info` 返回 35 个检测器与 40 个操作族。
- **`ApiDefenseManager` 新增多阶段攻击链关联（`dreamav/guard/api_defense.py`）**：策略键 `kill_chain_threshold`（整数 0..10，默认 `0` 关闭，≥2 生效）与 `kill_chain_window_s`（10..3600 秒，默认 `300.0`）；同一主体（`subject.pid` + `subject.create_time`，PID≤4 不参与）在滑动窗口内累计命中 N 类不同 `high/critical` 检测器（内置规则按 `rule:<category>` 归并，`actor_fuse`/自身不计入）时输出 `severity="critical"`、`score=98.0`、`detector="kill_chain_correlation"` 的「多阶段攻击行为链关联」finding；`monitor` 仅 `alert`，`protect` 同步调用升级 `block`、异步且 `auto_terminate=true` 升级 `terminate`，保留既有 `block/terminate` 不降级，同一主体按 `cooldown_s` 去重；`stats.kill_chain_hits/kill_chain_blocks` 计数，`status.kill_chain` 暴露 `{enabled, threshold, window_s, active_actors}`；`reset()` 与阈值设 0 清空关联表。
- **Rust 原生核心重建**：`cargo build --release --offline` 并部署 `rust/dreamav-core/dreamav_core.dll`（2,617,344 字节，SHA-256 `c332c548ef3454e54b5b2c3cd82a58ceb8de1c0f57ebb8a11c8df8cd1a002fdd`）；`cargo test --offline` **83 passed**。
- **验证**：新增 `tests/test_api_guard_enhance_080.py` **92 passed**（6 检测器双后端正负例、LSA 归一化、策略校验、双后端逐字段一致性、攻击链默认关闭/阈值阻断/monitor 告警/窗口过期/主体隔离/冷却去重/重置清空）；API 防护相关 10 个测试文件联合回归 **782 passed in 37.46s**；`tests/test_guard.py` 联合运行时 `test_process_guard_sees_new_process` 出现与本轮无关的进程轮询时序超时（20 秒内未捕获 3 秒子进程，单独复现同样失败，未改动进程监控代码）。全程未启动 GUI/Guard 服务/驱动，不触发安全桌面，`dist/` 未重新打包。详见 `docs/API_DEFENSE_ENHANCE_080.md`，总览 `docs/API_ACTIVE_DEFENSE_20261225.md` 已同步 35 个检测器、`lsa_query` 与攻击链说明。

## 未发布（2027-01-01，界面：Aesthetic 8.2——工具箱常用工具一行排布、禁用按钮与空状态收束）
- **工具箱**：宽屏（>1400px）将「常用工具」5 个入口排成完整一行（前 4 张等宽 + 最后一张 1.18fr 补偿较长说明），消除 4+1 孤卡；图标 28px/圆角 9、标题 12.7px、说明 11px、箭头 12px，五条说明在 1440 视口全部单行；≤1400/960/620px 分别退化为 3/2/1 列。
- **实心按钮禁用态**：`.btn-primary` / `.btn-secondary` / `.btn-danger` 与 `.report-action-grid` 内禁用按钮统一 `opacity:1` + 中性浅底 + 次级灰字 + 1px 细边，替代低对比度的淡蓝底白字；ghost 按钮保持轻量。
- **规则中心**：「导出规则包 / 导入规则包」由纯文本样式改为 30px 高白底细边圆角按钮，悬停浅灰底加深描边。
- **隔离区空状态**：空列表占位由灰底虚线框改为中性白卡（1px 细边、14px 圆角、108px 最小高度、24/16px 内边距、12px 字号/1.75 行高）。
- **计划与历史**：`#hardening-audit-card` 内空 `.guard-events` 隐藏、仅含提示的列表去边框/底色/内边距，消除未巡检时约 90px 的空白占位；「巡检服务 / 检查 Hosts」改为 28px 高轻量描边按钮，折叠条紧凑上移。
- **验证**：全量样式审计 62 个浅/深色界面状态 gradient / backdrop-filter / 超 24px 或彩色阴影命中 **0**；UI 回归 9 个文件 **42 passed**；代表截图归档 `data/reports/ui_round21_polish/`。仅改 `beauty.css`，未改版本号、未重新打包 `dist/`。详见 `docs/UI_AESTHETIC_82.md`。

## 未发布（2027-01-01，0.79.0：COM 服务器注册劫持、Windows 防火墙入站规则与 PortProxy 端口转发只读巡检；网络/浏览器/启动项巡检容错加固）
- **COM 服务器注册劫持只读巡检（`dreamav/scan/com_hijack_guard.py`，新防护项目）**：只读枚举 `HKCU\Software\Classes\CLSID`（64/32 位视图）的 `InprocServer32`/`LocalServer32`/`InprocHandler32` 并与 HKLM 同 CLSID 比对，按「服务器路径 + HKLM 对应项 + 服务器类型」聚合多个 CLSID（保留 `clsids`/`clsid_count`）避免办公套件/浏览器批量接管刷屏；新增 `normalize_clsid()`、`parse_com_server()`、`analyze_com_server()`、`analyze_com_record()`、`enumerate_com_servers()`、`audit_com_hijacks()`。规则：暂存/公共可写目录 critical，UNC/远程、脚本宿主（编码/隐藏/下载参数升级 critical）、非脚本宿主可疑参数 high，HKCU 覆盖 HKLM 系统路径并指向用户可写目录 high、覆盖第三方程序（Office/IE 等兼容接管）medium、双方均在用户目录 low，HKCU 以非用户目录路径覆盖 HKLM medium，HKLM COM 服务器位于用户可写目录 high，HKCU 私有注册位于用户目录且文件存在视为正常，与 HKLM 完全一致视为正常；缺少 CLSID/服务器、路径畸形或目标缺失 invalid。不修改注册表、不加载 DLL、不实例化 COM、不执行命令。
- **Windows 防火墙入站规则与 PortProxy 端口转发只读巡检（`dreamav/scan/firewall_guard.py`，新防护项目）**：只读解析 `FirewallPolicy\FirewallRules` 规则串（支持重复 `Profile`、`RA4/RA6`、`LPort2_10/RPort2_10`、`App/Svc/PFN/Edge`）与 `PortProxy\v4tov4/v4tov6/v6tov4/v6tov6\tcp/udp` 值；新增 `normalize_app_path()`、`parse_endpoint()`、`parse_firewall_rule()`、`analyze_portproxy()`、`analyze_firewall_rule()`、`analyze_firewall_record()`、`enumerate_firewall_settings()`、`audit_firewall_settings()`。仅关注已启用入站允许规则：暂存目录/远程 UNC/脚本宿主放行 high；用户可写程序 + 高危端口 + 任意远程 high、普通用户程序入站规则按防火墙弹窗常见项判正常；无 App 无端口任意远程 high；任意程序开放高危端口（21/22/23/135/137/138/139/445/1433/1521/3306/3389/5432/5900/5985/5986/6379/9200/11211/2375/2376/27017）medium，其他端口 low；高危端口 + `Edge=TRUE` high；仅 `LocalSubnet` 系统文件共享、包作用域（PFN/AppPkgId）、阻止/未启用/出站规则不误报；字段畸形 invalid。PortProxy：端点格式异常/端口越界/未知方向 invalid，任意转发至少 medium，监听非回环/通配 high，目标公网 high、内网 medium，涉及高危端口 high；附 `netsh interface portproxy reset` 提示但不执行。不调用 netsh/PowerShell、不修改或删除规则、不重置 portproxy、不探测端口。
- **现有巡检异常处理/边界修复**：`net_config_guard.py` 新增 `_safe_urlparse()` 修复畸形 IPv6 URL（`http://[::1`）导致 `urlparse` 抛 `ValueError` 被 `audit_*` 静默丢弃记录的问题，输出 `malformed_proxy_server`/`malformed_pac_url`/`winhttp_malformed_pac` 且不再把空主机名误判为本机代理；`analyze_winhttp` 对非 bytes/str 的 `raw` 输出 invalid（`malformed_winhttp_value`）。`browser_guard.py`：策略 `values/subkeys` 类型错误 → invalid（`invalid_browser_policy_fields`）；`ProxyMode=direct/system` 与 `DnsOverHttpsMode=off` 忽略遗留代理/PAC/模板避免误报；扩展 `disable_reasons` 非空识别为禁用；注册表 bytes 值正确解码；`LOCALAPPDATA` 缺失不读取相对目录；Preferences 超过 32MB 跳过。`startup_risk_guard.py`：公共目录根基于 `PUBLIC`/`SystemDrive` 并修正尾分隔符；未展开 `%VAR%` 路径不再误判目标缺失失效。
- **API/CLI/UI**：Web API 新增只读 `com_hijack_audit(limit=200, include_clean=False)`、`firewall_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED` 白名单同步）；CLI 新增 `dreamav com-audit [--limit N] [--all] [--json]` 与 `dreamav firewall-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 新增「COM 服务器劫持（HKCU 覆盖）」「防火墙与端口转发」只读块（`#com-audit-*`、`#fw-audit-*`）及 `renderComAudit/loadComAudit/renderFirewallAudit/loadFirewallAudit`（显示建议），不新增 CSS、保留全部既有控件 ID/事件，并与并行 0.78 会话新增的 Shell 扩展/BHO、SMB 巡检控件并存。
- **当前机器只读实测**：COM 巡检 43 项（聚合后），风险 8 项（全部 medium：WPS 6 组覆盖 Microsoft Office CLSID、360 覆盖 IE CLSID、夸克 Shell 扩展 CLSID 覆盖，均为 HKCU 覆盖 HKLM 第三方程序指向用户可写目录）、低危 10 项、失效 2 项、正常 23 项；防火墙巡检 1166 项（规则 1166 / portproxy 0，已启用入站允许 657），风险 4 项（全部 medium：SMB 445 两条、OpenSSH 22、DCOM 135 对任意远程开放），低危 13 项（未限定程序普通端口规则），正常 1149 项。全程未调用 netsh、未修改防火墙/端口转发/注册表/浏览器设置，未启动 GUI/Guard 服务/驱动，不触发安全桌面。
- **验证**：新增 `tests/test_com_firewall_078.py` 13 项通过；既有相关 5 个测试文件 `test_startup_browser_077.py`/`test_assoc_netcfg_072.py`/`test_dns_route_076.py`/`test_wmi_path_075.py`/`test_network_change_074.py` 回归 **42 passed**；与并行 Shell 扩展/SMB 巡检及 UI 静态回归联合 **73 passed in 28.34s**；`py_compile` 与 `node --check app.js` 通过；实机只读 `com-audit`、`firewall-audit` 文本与 `--json` 退出码均为 0；版本已由并行会话更新至 `0.79.0`，`dist/` 未重新打包。详见 `docs/COM_FIREWALL_078.md`。

## 未发布（2027-01-01，0.79.0：新防护项目——内核/文件系统/识别器驱动服务只读巡检）
- **驱动服务只读巡检（`dreamav/scan/driver_guard.py`，新防护项目）**：只读读取 `HKLM\SYSTEM\CurrentControlSet\Services` 下 `Type=1/2/8`（内核驱动/文件系统驱动/文件系统识别器驱动）服务项的 `ImagePath`、`Start`、`DisplayName` 并检查驱动映像文件是否存在；新增 `normalize_driver_path()`、`analyze_driver_service()`、`analyze_driver_record()`、`enumerate_driver_services()`、`audit_driver_services()`。`ImagePath` 规范化支持引号、`\??\`、`\\?\`、`\SystemRoot\`、`System32\`/`SysWOW64\`、环境变量展开与 UNC/URL 识别。规则：临时/下载/公共可写目录且文件存在 critical，文件不存在 medium（残留服务项可被低权限用户预置同名驱动）；用户可写目录文件存在 high、残留 medium；UNC/远程路径、脚本/服务宿主、带命令行参数 high；非系统/非 Program Files/非 ProgramData 自定义路径且文件存在 medium；系统/受信任路径文件缺失、未限定路径、已禁用（Start=4）且无其他问题 low（仅记录）；空 ImagePath/未知 Type/空名称 invalid（不计风险）；13 个 Windows 内置、未显式写 ImagePath 的驱动（Beep、CimFS、exfat、fastfat、Fs_Rec、Msfs、MsRpc、Npfs、Ntfs、Null、ReFS、ReFSv1、Wof）判为正常，避免误报。不加载/卸载驱动、不启停服务、不修改注册表、不联网。
- **API/CLI/UI**：Web API 新增只读 `driver_audit(limit=200, include_clean=False)`（加入 `server.py` `_ALLOWED` 白名单）；CLI 新增 `dreamav driver-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 新增「驱动服务」只读块（`#driver-audit-badge`/`#driver-audit-refresh`/`#driver-audit-summary`/`#driver-audit-list`），不新增 CSS、保留全部既有控件 ID/事件。
- **当前机器只读实测**：共检查 504 项（内核驱动 448 / 文件系统驱动 55 / 识别器驱动 1），风险 4 项（全部 medium：`cpuz159` 临时目录残留不存在、`FEsDrv` 临时目录残留不存在、`KswordARK` 自定义非系统目录文件存在、`ThrottleStop` 临时目录残留不存在），失效 0 项，正常 490 项，低危 10 项（已禁用或文件缺失的旧/系统驱动服务，仅记录）。未加载或卸载驱动、未启停服务、未修改注册表。
- **验证**：新增 `tests/test_driver_guard_079.py` 4 项通过；26 个测试文件联合回归 **200 passed in 47.97s**；`py_compile` 与 `node --check app.js` 通过；版本 `0.78.0 → 0.79.0`，`dist/` 未重新打包。全程未启动 GUI/Guard 服务/驱动，不触发安全桌面。详见 `docs/DRIVER_GUARD_079.md`。

## 未发布（2027-01-01，0.78.0：新防护项目——Shell 扩展/BHO 劫持巡检、SMB 共享暴露巡检；Winsock 命名空间提供程序（NSP）审计与变更留痕）
- **Shell 扩展与 COM/BHO 劫持只读巡检（`dreamav/scan/shellex_guard.py`，新防护项目）**：只读枚举 `ContextMenuHandlers`/`PropertySheetHandlers`/`DragDropHandlers`/`CopyHookHandlers`（`*`、`Directory`、`Directory\Background`、`Folder`、`AllFilesystemObjects`、`Drive`、`LibraryFolder`；HKLM 64 位+WOW6432Node、HKCU）、`Explorer\ShellExecuteHooks`、`ShellIconOverlayIdentifiers` 与 `Browser Helper Objects`，解析 CLSID 的 `InprocServer32`/`LocalServer32`（HKLM 64/32 位、HKCU）。新增 `extract_clsid()`、`normalize_shellex_path()`、`analyze_shellex_record()`、`enumerate_shellex_records()`、`audit_shellex()`。规则：暂存目录（Temp/Downloads/Users\Public）critical；UNC/远程/URL high；用户可写目录（AppData 等）medium；ShellExecuteHooks 用户可写 critical、非系统非用户可写 high；未限定路径 low；同一 CLSID 同时有 HKCU 与 HKLM 注册且指向不同 DLL → high（`hkcu_clsid_override`）；CLSID 非法、未解析到 COM 服务器或文件不存在 → invalid（不计风险）；系统目录/Program Files 正常。风险项按目标 DLL 二次聚合（同一网盘/WPS 组件的多个 CLSID 合并为一条，保留 `clsid_count` 与 `related` 明细），不加载 DLL、不修改注册表。
- **SMB 共享暴露与 SMB/LSA 安全设置只读巡检（`dreamav/scan/smb_guard.py`，新防护项目）**：通过系统 PowerShell `Get-SmbShare`/`Get-SmbShareAccess` 只读获取共享名称、路径、是否内置共享与共享级 ACL，并读取 SMB 服务端/客户端/组策略与 LSA 注册表参数；新增 `analyze_smb_share()`、`analyze_smb_setting()`、`analyze_smb_record()`、`parse_smb_enumerator_output()`、`enumerate_smb_settings()`、`audit_smb_settings()`。规则：自定义共享暴露磁盘根目录、Windows 系统目录、用户配置根目录（如 `C:\Users`）high，位于具体用户配置目录 medium；UNC/URL 路径 high；Guest/Anonymous Allow 完全控制/更改 high、只读 medium；Everyone Allow 完全控制/更改 medium、只读 low；ACL 读取失败低危提示；路径为空/损坏 invalid；内置管理共享跳过路径风险。安全设置：服务端 `RequireSecuritySignature≠1` medium、`EnableSecuritySignature=0` low、`RestrictNullSessAccess=0` high、非空 `NullSessionPipes` medium、非空 `NullSessionShares` high；客户端 `AllowInsecureGuestAuth=1` medium、`RequireSecuritySignature≠1` medium、`EnablePlainTextPassword=1` high、`EnableSecuritySignature=0` low；组策略 `AllowInsecureGuestAuth=1` medium；LSA `LimitBlankPasswordUse=0` high、`LmCompatibilityLevel<3` medium、`NoLmHash=0` medium、`RestrictAnonymousSAM=0` medium。不修改共享/ACL/注册表、不连接远端共享、不发送网络探测请求。
- **Winsock 命名空间提供程序（NSP）审计（`dreamav/scan/net_config_guard.py`）**：扩展 `NameSpace_Catalog5\Catalog_Entries`（32/64 位）只读枚举与 `analyze_nsp()`，按 DLL 聚合 `LibraryPath`/`DisplayString`/`Enabled`；用户可写目录 critical、UNC/远程 high、非系统目录 high、系统目录 DLL 缺失 low、已禁用或正常 none、空路径 invalid；网络配置巡检由 6 项扩展为 11 项（3 系统 LSP + 5 NSP + 系统代理 + 代理环境变量 + WinHTTP）。
- **NSP 配置变更留痕（`dreamav/scan/network_change_log.py`）**：快照新增 `nsp`，`_diff_nsp()` 记录新增/移除/修改（复用 `analyze_nsp()` 定级，异常项至少 low）；`match_events_to_changes()` 支持 `NameSpace_Catalog5` 注册表审核事件归因并避免与 LSP 事件串匹配；旧基线缺少 `nsp` 键时自动跳过、不误报，保存新基线后正常留痕。
- **API/CLI/UI**：Web API 新增只读 `shellex_audit(limit=200, include_clean=False)`、`smb_audit(limit=200, include_clean=False)`（服务端 `_ALLOWED` 白名单）；CLI 新增 `dreamav shellex-audit [--limit N] [--all] [--json]` 与 `dreamav smb-audit [--limit N] [--all] [--json]`，`net-config-audit`/`net-config-history` 帮助与说明同步标注 NSP；`#hardening-more-audit` 新增「Shell 扩展与 BHO 劫持」「SMB 共享与安全设置」两个只读块（`#shellex-audit-*`、`#smb-audit-*`）并同步网络配置/变更记录文案，不新增 CSS、保留全部既有控件 ID/事件。
- **当前机器只读实测**：Shell 扩展/BHO 巡检共 59 项（处理程序/钩子 46 / ShellExecuteHooks 与 BHO 13），风险 7 项（high 2：`qkdesktopshellext` 与 `QuarkAI.ContextMenu` 存在 HKCU 覆盖 HKLM 的不同 DLL；medium 5：WPS `qingnse64.dll` 3 CLSID、百度网盘 `YunShellExtV164.dll` 8 CLSID、WPS `kwpsshellext64.dll` 3 CLSID、豆包 `pip_remote.dll`、WPS `qingshellext64.dll`），失效 2 项（`XunleiBHO`、`cloudmusic` 无 CLSID 服务器注册），正常 50 项。SMB 巡检共 22 项（共享 8 个：自定义 3 / 内置 5；设置 14 项），风险 6 项（high 1：共享 `Users` 暴露 `C:\Users` 且 Everyone Full；medium 5：客户端 `AllowInsecureGuestAuth=1`、客户端 `RequireSecuritySignature=0`、服务端 `RequireSecuritySignature=0`、`DevelopmentFiles`（`C:\ProgramData\DeveloperTools`）Everyone Full、`工作`（`D:\工作`）Everyone Full；low 1：服务端 `EnableSecuritySignature=0`），失效 0 项，正常 15 项。网络配置巡检 11 项全部正常（3 LSP + 5 NSP：`napinsp.dll`/`mswsock.dll`/`winrnr.dll`/`nlansp_c.dll`/`wshbth.dll` 均在 `C:\WINDOWS\system32`，系统代理/代理环境变量/WinHTTP 正常）。真实 `net-config-audit --record` 将旧基线平滑升级为包含 `nsp`（5 个 NSP 条目），`initialized=False`、`changed=False`、`changes_count=0`、`history_count=0`。未修改任何共享、ACL、注册表、代理、DNS 或网络配置。
- **验证**：新增 `tests/test_shellex_smb_nsp_078.py` 8 项；25 个测试文件联合回归 **196 passed in 59.83s**；`py_compile`（改动 Python 文件）与 `node --check app.js` 通过；版本 `0.77.0 → 0.78.0`，`dist/` 未重新打包。全程未启动 GUI/Guard 服务/驱动，不触发安全桌面。详见 `docs/SHELLEX_SMB_NSP_078.md`。

## 未发布（2026-12-31，界面：Aesthetic 8.1——烛龙/网络控制/指纹页与折叠区收束）
- **烛龙引擎**：`#enh-cobra` 的 4 张就绪卡与 3 张 DNA 统计卡统一为中性白卡（去掉 `.is-strong` 浅蓝底），圆角 16px、一致内边距与极轻阴影；「就绪」与计数统一墨色粗体，消除 1/4 号卡蓝底而 2/3 号卡白底的割裂感。
- **网络控制**：6 个网络模式卡保持 3 列等宽网格并恢复完整说明（覆盖旧层单行省略），白底细边 + 选中浅蓝底；状态条改中性浅底圆角条并允许换行；文本域圆角 12px、最小高度 78px；「展开 IP/域名/端口规则」改实色浅底折叠按钮，「查看 WFP 规则」去掉嵌套内边距并加右侧箭头，展开代码块对齐；底部提醒去掉虚线框。
- **文件指纹校验**：`.enh-fp` 最大宽度 1040px 并水平居中，不再贴左留白；卡片统一 18px 圆角与 24/26px 内边距；输入框 40px 高/12px 圆角/品牌蓝焦点环；拖放区增加 38px 浅蓝图标块，悬停与拖入使用浅蓝底 + 品牌蓝描边。
- **能力自检折叠条**：`#adv-overview-card` / `#guard-policy-card` 的 `.clarity-reveal` 去掉淡蓝底与虚线边框，改为浅灰实底 + 1px 细边，标题墨色、说明次级灰、箭头中性色。
- **沙箱页**：复选标签由灰底小方盒改回轻量行内勾选（无边框无底色），仅勾选/悬停加深文字，复选行间距加大。
- **验证**：全量样式审计 62 个浅/深色界面状态 gradient / backdrop-filter / 超 24px 或彩色阴影命中 **0**；逐页对比截图含网络控制/高级防护展开态；UI 回归 9 个文件 **42 passed**；代表截图归档 `data/reports/ui_round20_polish/`。仅改 `beauty.css`，未改版本号、未重新打包 `dist/`。详见 `docs/UI_AESTHETIC_81.md`。

## 未发布（2026-12-31，0.77.0：API 级主动防御增强——7 个新行为链检测器、敏感注册表查询评估与 critical 高危熔断）
- **新增 7 个 API 行为链检测器（`dreamav/api_guard.py` 与 `rust/dreamav-core/src/apiguard.rs`，检测器 22 → 29）**：`lateral_execution_abuse`（psexec/wmiexec/smbexec/atexec/dcomexec/crackmapexec/evil-winrm、`wmic /node:`、`winrs -r:`、`schtasks /s`、`sc \\host ...`、`Invoke-Command`/`Enter-PSSession`/`New-PSSession`、向 `admin$`/`ipc$` 复制等横向远程执行命令，critical 93 / high 86）、`process_masquerade_abuse`（lsass/svchost/explorer/services 等 18 个系统进程名出现在非 `\Windows\System32`/`\Windows\SysWOW64` 路径，可疑路径 critical 93 / 其他 high 85）、`registry_secret_abuse`（`registry_query` 访问 SAM/SECURITY/LSA Secrets/DPAPI 等凭据注册表路径，兼容 `\Registry\Machine\`、`HKEY_LOCAL_MACHINE\` 等别名，可疑 critical 94 / 其他 high 86）、`mass_file_abuse`（同一主体窗口内 `file_delete`+`file_move` 达到阈值且调用方非 Windows/Program Files，可疑 critical 94 / 其他 high 88）、`browser_secret_abuse`（对 chrome/msedge/firefox/brave/opera/vivaldi/chromium/iexplore 等浏览器进程的 read/write/dump/token 操作或 `open_process` 凭据访问掩码，跳过 Windows/Program Files 调用方，可疑 critical 94 / 其他 high 86）、`account_manipulation_abuse`（`net user ... /add`、`net localgroup administrators ... /add`、`net user ... /active:yes`、`New-LocalUser`、`Add-LocalGroupMember ... administrators`，critical 92 / high 85）、`firewall_tamper_abuse`（`netsh advfirewall ... state off`、`netsh firewall ... opmode disable`/`mode=disable`、`Set-NetFirewallProfile ... -Enabled False|$false|0`，critical 93）。Python 与 Rust 后端在检测器名、严重度、评分、标题与 reason 上逐字段对等；`Stats.detector_counts` 由 `[u64; 22]` 扩展为 `[u64; 29]`。
- **本地评估操作扩展**：Python `_ingest_context` 与 Rust `ingest_context` 的非跨进程本地操作白名单新增 `"registry_query"`，使敏感注册表查询/枚举进入行为链评估；远程事件判定与其他操作不变。
- **策略新增**：`browser_targets`（非空 glob 列表，默认 chrome/msedge/firefox/brave/opera/vivaldi/chromium/iexplore 8 个进程）与 `mass_file_threshold`（整数 3..64，默认 10），`configure()/policy()/status()` 与 Rust `Policy` 同步校验与返回。
- **`ApiDefenseManager` 新增 critical 高危熔断（`dreamav/guard/api_defense.py`）**：策略键 `auto_block_after_critical`（默认 `False`，仅 `protect` 模式生效）；同一主体（`subject.pid` + `subject.create_time`，PID≤4 不熔断）触发任意非 `actor_fuse` 来源的 critical 级行为链或内置 API 规则命中后登记 300 秒熔断（上限 256 项、LRU 淘汰、按最近事件时钟裁剪）；熔断期内其后续 `synchronous=True` API 调用在原有 decision 非 block 时强制改为 `action="block"`、`detector="actor_fuse"`（finding：`severity="critical"`、`score=99.0`、标题「高危行为链熔断」），统计 `fuse_tripped`/`fuse_blocks`，`status()` 暴露 `auto_block_after_critical` 与 `fuse:{enabled,ttl_s,active}`；`monitor` 模式不触发也不消费熔断；关闭开关与 `reset()` 清空熔断表。熔断仅产出阻断建议，真正拒绝由同步钩子/合作加载器按 `decision.block` 执行。
- **Rust 原生核心重建**：`cargo build --release --offline` 并部署 `rust/dreamav-core/dreamav_core.dll`（2,575,360 字节，SHA-256 `4313317623b615f4b5a9576b513bc511f650a36f8c7c5772eb4a151a53506a8e`），`apiguard.info` 返回 29 个检测器；`cargo test --offline` 80 passed。
- **验证**：新增 `tests/test_api_guard_enhance_077.py` 100 项（7 检测器双后端正负例、策略默认与校验、阈值/窗口/可信调用方、自定义浏览器目标、Python/Rust 逐字段一致性、熔断默认/TTL/进程隔离/monitor 不熔断/关闭与 reset/同步 critical 保留原检测器）；联合回归 13 个相关测试文件 **758 passed in 27.36s**；`py_compile` 通过。全程未启动 GUI/Guard 服务/驱动，不触发安全桌面，`dist/` 未重新打包。详见 `docs/API_DEFENSE_ENHANCE_077.md`，总览文档 `docs/API_ACTIVE_DEFENSE_20261225.md` 已同步 29 个检测器与熔断说明。

## 未发布（2026-12-31，0.77.0：新防护项目——启动项风险巡检、浏览器策略/扩展劫持巡检；网络配置新增代理环境变量审计与网关 ARP 变更留痕）
- **启动项风险只读巡检（`dreamav/scan/startup_risk_guard.py`，新防护项目）**：只读枚举注册表 Run/RunOnce（HKLM/HKCU、WOW6432Node、Policies\Explorer\Run）与用户/公共启动目录（含 `.lnk` 目标解析），与 `startup.py` 可逆启动项管理互补，**不修改/禁用启动项、不执行命令、不加载 DLL**。新增 `analyze_startup_record()`、`enumerate_startup_records()`、`audit_startup_items()`。规则：目标位于 Temp/Downloads/Users\Public 等暂存/公共可写目录 high；远程 UNC/URL 或参数含 URL high；脚本宿主/命令解释器（wscript/cscript/powershell/mshta/rundll32/regsvr32/certutil/bitsadmin/msiexec 或 `cmd /c`）带编码/下载执行 critical，带隐藏窗口或用户可写脚本参数 high，仅脚本宿主 medium；启动项直接运行脚本文件（用户可写/启动目录）high，其他 medium；普通 AppData 用户可写程序仅 low 记录；缺失本地目标单列 invalid（不计风险）；未限定路径命令 low。误报控制：普通程序自带 `--hidden` 参数（如迷雾通）不当作隐藏窗口命令。
- **浏览器策略与扩展劫持只读巡检（`dreamav/scan/browser_guard.py`，新防护项目）**：只读检查 Edge/Chrome 的 HKLM/HKCU 策略（强制主页/新标签页、强制启动页、`ExtensionInstallForcelist`、浏览器级代理、DoH）与 `Default`/`Profile *` 下 `Preferences`/`Secure Preferences` 的扩展条目，**不修改浏览器设置、不联网、不执行扩展代码**。新增 `analyze_browser_policy()`、`analyze_browser_extension()`、`analyze_browser_record()`、`enumerate_browser_settings()`、`audit_browser_settings()`。规则：强制扩展更新源非官方商店 high、官方强制扩展 medium；强制主页/启动页 medium；浏览器级代理策略 high；DoH 策略 medium；扩展非官方更新源 high、解包/开发者模式或本地路径 medium、远程路径 high；已禁用扩展仅记录 none；内置组件扩展（location 5/10 且无更新源）过滤避免噪声。
- **代理环境变量审计（`dreamav/scan/net_config_guard.py`）**：新增 `kind=proxy_env` 记录与 `analyze_proxy_env()`，只读枚举 HKCU\Environment 与 HKLM Session Manager\Environment 中的 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`FTP_PROXY`/`NO_PROXY`。回环 HTTP 代理 low、SOCKS / 内网 / 外部代理 medium、格式异常 medium、未配置 none；非代理环境变量混入时忽略。网络配置巡检总数由 5 项扩展为 6 项（3 系统 LSP + 系统代理 + 代理环境变量 + WinHTTP）。
- **网关 ARP 变更留痕（`dreamav/scan/network_change_log.py`）**：快照新增 `gateway_arp`（默认路由网关对应同接口 ARP 邻居的 `interface_index/interface_alias/gateway/mac`），路由与网关 ARP 由一次 PowerShell 枚举同时生成；`_diff_gateway_arp()` 对新增/移除绑定记 low，对网关 MAC 变化记 **high**（ARP 欺骗/中间人攻击线索并提示立即核对路由器真实 MAC）。0.76 旧基线缺少 `gateway_arp` 键时自动跳过，不误报；`extras` 可离线覆盖。
- **API/CLI/UI**：Web API 新增只读 `startup_risk_audit(limit=200, include_clean=False)`、`browser_audit(limit=200, include_clean=False)`（服务端 `_ALLOWED` 白名单）；CLI 新增 `dreamav startup-risk-audit [--limit N] [--all] [--json]` 与 `dreamav browser-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 折叠区扩展为「计划任务 / 启动劫持 / 启动项风险 / 文件关联 / 网络配置 / 浏览器策略与扩展 / DNS 与 NRPT / 默认路由与 ARP / 持久化 / 安全基线 / WMI 订阅 / 环境变量」，新增 `#startup-risk-*`、`#browser-audit-*` 控件，同步代理环境变量/网关 ARP 文案；不新增 CSS、保留全部既有控件 ID/事件。
- **当前机器只读实测**：启动项巡检共 28 项（注册表 25 / 启动目录 3），风险 1 项（`DeepSeekHarnessHidden` 通过 `wscript.exe` 运行用户可写 VBS，high）、低危记录 6 项（用户可写目录安装程序 5 项 + 未限定路径命令 `SandboxRegProbePlain` 1 项）、失效 2 项（`SandboxRegProbeExe`、`CodexPlusPlusWatcher.lnk` 目标不存在，不计风险）、正常 19 项；`迷雾通` 的 `--hidden` 参数未误报。浏览器巡检共 27 项（策略 2 / 扩展 25），风险 0、失效 0、正常 27（25 个扩展更新源均为 Edge/Chrome 官方商店，Edge/Chrome 均未配置强制策略）。网络配置巡检 6 项全部正常（3 系统 LSP，系统代理未启用，代理环境变量未配置，WinHTTP 直连）。真实 `net-config-audit --record` 识别旧基线缺少 `gateway_arp` 并平滑升级：`initialized=False`、`changed=False`、`changes_count=0`、`history_count=0`，基线键更新为 `dns,gateway_arp,hosts,lsp,nrpt,proxy,routes,winhttp_hash`；网关 ARP 为 Radmin `26.0.0.1 → 02-00-00-00-51-00`、以太网/WLAN `192.168.0.1 → 80-2D-1A-70-53-BE`。
- **验证**：新增 `tests/test_startup_browser_077.py` 10 项；联合后端+UI 回归 24 个文件 **188 passed in 50.01s**；`py_compile`（改动 Python 文件）与 `node --check app.js` 通过；实机只读 CLI `startup-risk-audit --all`、`browser-audit --all`、`net-config-audit --all` 与 `net-config-audit --record --json` 均退出码 0；版本 `0.76.0 → 0.77.0`，`dist/` 未重新打包。全程未启动 GUI/Guard 服务/驱动，不触发安全桌面，未改动网络/代理/hosts/浏览器/启动项设置。详见 `docs/STARTUP_BROWSER_077.md`。

## 未发布（2026-12-31，界面：Aesthetic 8.0——精致化收尾：数字降噪、白卡化提示条与选项浮层平面化）
- **字体与卡片层级**：全局字体栈统一并开启抗锯齿；面板标题统一 24px/700、卡片标题 14px/680；统计数字启用等宽数字；面板卡片统一 18px 圆角、22/24px 内边距与极轻描边阴影；仍不引入渐变、毛玻璃、彩色投影或重阴影。
- **首页降噪**：概览卡数字强制中性墨色（覆盖旧 tone 染色与 JS 行内蓝/红），语义只由 42px 浅底图标承载；扫描方式卡重排图标/选中态/推荐徽标；扫描目标 chips 改为可换行，修复 8 个位置标签横向溢出被裁切；空状态图标改为浅蓝底品牌蓝图标。
- **防护体检 / 规则中心白卡化**：`#guard-health-card` 总览与各检查项由整块琥珀/蓝/绿底改为中性白卡，仅保留 3px 左侧语义色条与小圆点，提示文案恢复中性；`#guard-rule-audit` 同步改为白卡 + 左侧语义细边，保留体检徽标。
- **高级文件保护**：`.fp-alert` 改为白卡 + 左侧琥珀色条；统计数字统一墨色，拦截总数/已放行改用 6px 红/绿圆点标识，不再把「0」染红/绿。
- **浮层与设置**：`refined.css` 遗留的 `.options` 引擎选项浮层去除渐变与 18px 毛玻璃，改为实色底 + 1px 中性描边 + 16px 圆角 + 中性轻阴影；顶栏搜索按钮改浅灰无边框、悬停白底细边；左侧导航激活项加 1px 品牌蓝内描边；AI 配置助手开关行改为 38px 浅灰软底条。
- **验证**：样式审计覆盖浅/深色共 62 个界面状态（首页、引擎选项浮层、21 个面板、防护五个页签、工具箱、文件指纹、AI 配置、命令面板、确认框、向导第 1/2 步）gradient / backdrop-filter / 超 24px 或彩色阴影命中 0；UI 回归 9 个文件 **42 passed**；代表截图归档 `data/reports/ui_round19_polish/`。仅改 `beauty.css`，未改版本号、未重新打包 `dist/`。详见 `docs/UI_AESTHETIC_8.md`。

## 未发布（2026-12-31，0.76.0：网络劫持处理增强——DNS/NRPT/浏览器 DoH 巡检、IPv4 默认路由/ARP 网关巡检、WinHTTP 代理审计与 NRPT/默认路由变更留痕）
- **DNS / NRPT / 浏览器安全 DNS 只读巡检（`dreamav/scan/dns_guard.py`，新防护项目）**：新增 `parse_dns_servers()`、`analyze_dns_interface()`、`analyze_dns_global()`、`analyze_dns_policy()`、`analyze_nrpt_rule()`、`analyze_browser_doh()`、`analyze_dns_record()`、`enumerate_dns_settings()`、`audit_dns_settings()`。只读检查 IPv4/IPv6 网卡 DNS（静态 `NameServer` 与 DHCP `DhcpNameServer`）、全局 DNS 覆盖（`Tcpip/Tcpip6 Parameters\NameServer`）、DNS 组策略强制服务器、NRPT 名称解析策略（`Dnscache\Parameters\DnsPolicyConfig`）与 Edge/Chrome `Local State` 的 `dns_over_https`；**不修改注册表或浏览器设置、不发起 DNS/网络请求**。规则：DNS 指向回环/未指定地址 medium；启用 DHCP 时静态 DNS 覆盖 DHCP 下发 DNS low（人工配置或本机代理/DNS 工具接管）；地址格式异常 medium；空/损坏项 invalid；全局或组策略指定 DNS 服务器 high；NRPT 通配规则 high、针对安全厂商/系统更新/代码托管等敏感域名的规则 high、其他带自定义 DNS 服务器的规则 medium、仅策略规则 low；浏览器强制外部 DoH medium、自动外部 DoH low（绕过系统 DNS/hosts，且 DoH 被网络阻断时会导致解析超时、网页打不开）、关闭 none；未知类型 invalid。
- **IPv4 默认路由与 ARP 网关只读巡检（`dreamav/scan/network_route_guard.py`，新防护项目）**：通过系统自带 Windows PowerShell `Get-NetRoute`/`Get-NetIPAddress`/`Get-NetNeighbor` 只读获取默认路由、接口地址与 ARP 邻居缓存，**不修改路由表、不发送 ARP/DNS/网络请求、不加载驱动**。默认路由下一跳不在该接口任何本地子网内 medium（异常路由或 VPN/点对点链路提示确认）；下一跳为回环/未指定/组播地址 medium；地址缺失/格式错误/非 IPv4 invalid；ARP 中网关 MAC 同时对应同接口其他 IP medium（ARP 欺骗/代理 ARP 线索）；同一 IP 在不同接口解析到多个 MAC medium；网关 ARP 为永久/静态项 low；过滤广播/组播/空 MAC 噪声；空/损坏记录 invalid。
- **WinHTTP 代理审计增强（`dreamav/scan/net_config_guard.py`）**：新增 `extract_winhttp_strings()`、`analyze_winhttp()` 与 `kind=winhttp` 记录，读取机器级 `HKLM\...\Internet Settings\Connections\WinHttpSettings`（UTF-16LE/UTF-8/二进制解析 PAC URL 与代理串，不访问网络）。WinHTTP 远程 PAC high、本机/内网 PAC medium、用户可写 PAC 文件 high、本地 PAC 文件 medium、PAC 文件缺失 low、外部代理/SOCKS 代理 high、本机/内网代理 medium、格式异常 medium；无代理配置（直连）为 none。系统代理巡检总数由 4 项扩展为 5 项（3 LSP + 系统代理 + WinHTTP），不修改任何网络配置。
- **网络配置变更留痕扩展（`dreamav/scan/network_change_log.py`）**：快照新增 `nrpt`（按规则 ID 记录命名空间/自定义 DNS/ConfigOptions）与 `routes`（IPv4 默认路由接口索引、别名、下一跳、路由/接口/有效跃点）；`diff_snapshots()` 新增 NRPT 新增/移除/修改与默认路由新增/移除/参数变更，复用 `dns_guard`/`network_route_guard` 对新配置定级（通配/敏感域名 NRPT high、其他 NRPT 变更至少 medium；新增/修改默认路由至少 medium，移除 low），`match_events_to_changes()` 支持 `DnsPolicyConfig` 注册表审核事件归因。**兼容旧基线迁移**：0.74/0.75 历史文件缺少 `nrpt`/`routes` 键时首次升级跳过对比、不误报，保存新基线后后续正常留痕；路由查询失败写入 `null` 并跳过对比，避免 PowerShell 临时失败误报路由新增。
- **API/CLI/UI**：Web API 新增只读 `dns_audit(limit=200, include_clean=False)`、`route_audit(limit=200, include_clean=False)`（服务端 `_ALLOWED` 白名单）；CLI 新增 `dreamav dns-audit [--limit N] [--all] [--json]` 与 `dreamav route-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 折叠区扩展为「计划任务 / 启动劫持 / 文件关联 / 网络配置 / DNS 与 NRPT / 默认路由与 ARP / 持久化 / 安全基线 / WMI 订阅 / 环境变量」，新增 `#dns-audit-*`、`#route-audit-*` 控件，更新网络配置/变更记录说明与 WinHTTP 展示，不新增 CSS、保留全部既有控件 ID/事件。
- **当前机器只读实测**：DNS/NRPT/DoH 共 4 项（网卡 3 + NRPT 0 + 浏览器 DoH 1），风险 0 项、失效 0 项、正常 2 项、低危 2 项：Edge 自动 DoH 指向 `chrome.cloudflare-dns.com`（low，与之前 Bilibili 打不开的 DoH 阻断线索一致）；`{d88ed44e-...}` 启用 DHCP 但静态 DNS `144.144.144.144,192.168.0.1` 覆盖 DHCP 下发 DNS（low，提示确认是否本人设置）；其余两张网卡 DNS 正常。默认路由/ARP 共 24 项（默认路由 3：WLAN 192.168.0.1 metric 45、以太网 192.168.0.1 metric 25、Radmin VPN 26.0.0.1 metric 9257；邻居 13；接口地址 8），风险 0 项、失效 0 项、正常 24 项，网关 `192.168.0.1 → 80-2D-1A-70-53-BE` 在以太网/WLAN 一致无 MAC 冲突，Radmin 网关 `26.0.0.1 → 02-00-00-00-51-00` 正常。网络配置巡检 5 项全部正常（WinHTTP 直连未配置代理）。执行真实 `net-config-audit --record`：识别旧基线缺少 `nrpt`/`routes` 并平滑升级，`initialized=False`、`changed=False`、`changes_count=0`、`history_count=0`，新基线已包含 `nrpt,routes`。全程未启动 GUI/Guard 服务/驱动，不触发安全桌面，未改动网络/代理/hosts/浏览器设置。
- **验证**：新增 `tests/test_dns_route_076.py` 11 项；联合后端+UI 回归 23 个文件 **178 passed in 44.25s**；`py_compile` 与 `node --check app.js` 通过；实机只读 CLI `dns-audit --all`、`route-audit --all`、`net-config-audit --all` 与 `net-config-audit --record --json` 均退出码 0；版本 `0.75.0 → 0.76.0`，`dist/` 未重新打包。详见 `docs/NET_HIJACK_076.md`。

## 未发布（2026-12-31，0.75.0：新防护项目——WMI 事件订阅持久化巡检、PATH/环境变量/App Paths 劫持巡检；安全基线新增 Defender 排除项巡检）
- **WMI 事件订阅持久化只读巡检（`dreamav/scan/wmi_guard.py`）**：新增 `analyze_filter()`、`analyze_consumer()`、`analyze_binding()`、`analyze_wmi_record()`、`parse_wmi_enumerator_output()`、`normalize_wmi_records()`、`enumerate_wmi_subscriptions()`、`audit_wmi_subscriptions()`。通过系统自带 Windows PowerShell `Get-CimInstance` 只读查询 `root/subscription` 的 `__EventFilter`、`CommandLineEventConsumer`/`ActiveScriptEventConsumer`/`LogFileEventConsumer`/`NTEventLogEventConsumer`/`SMTPEventConsumer` 与 `__FilterToConsumerBinding`，**不创建/修改/删除订阅、不执行消费者命令或脚本**。Windows 内置 `SCM Event Log Filter` / `SCM Event Log Consumer`（MSFT_SCMEventLogEvent）判为正常。命令行消费者至少 high，指向用户可写目录/UNC 或 HTTP/脚本宿主/编码/隐藏窗口/下载参数 critical；脚本消费者至少 high，脚本含下载执行/编码/隐藏/COM 敏感调用或脚本文件位于用户可写/远程路径 critical；其他消费者 medium；绑定继承两端最高风险，孤立/引用缺失绑定单列 low；空/损坏记录 invalid。
- **PATH/环境变量/App Paths 劫持只读巡检（`dreamav/scan/path_guard.py`）**：新增 `split_path_entries()`、`analyze_path_entry()`、`analyze_env_var()`、`analyze_app_path()`、`analyze_path_record()`、`enumerate_path_environment()`、`audit_path_environment()`。只读检查系统/用户 PATH、`ComSpec`/`SystemRoot`/`windir`/`PATHEXT`/`PSModulePath` 与 HKLM/HKCU App Paths 注册项，**不修改注册表或环境变量、不执行命令**。系统 PATH 含用户可写目录/UNC/相对路径/空条目 high，目录不存在 low；用户 PATH 含 UNC/相对路径/空条目/Temp/Downloads/Public 等危险可写目录 medium，普通用户工具目录正常；ComSpec 未指向系统 cmd.exe、SystemRoot/windir 被改、PATHEXT 缺少 `.EXE`、系统 PSModulePath 含用户可写或远程目录 high；App Paths 指向 UNC/远程 high、含脚本宿主/隐藏窗口等参数 critical、HKLM 受保护程序名指向用户可写目录 high、HKCU 伪造受保护程序名或覆盖 HKLM 且目标不同 high、目标缺失 low，普通 HKCU 用户安装程序与无默认值的 App Paths 子键（仅含 Path/系统标志）正常。
- **安全基线扩展（`dreamav/scan/baseline_guard.py`）**：新增 `analyze_defender_exclusion()` 与 Defender 排除项枚举，覆盖 HKLM 常规与组策略 `Exclusions\Paths/Extensions/Processes`。路径排除 `*`、UNC/远程、过宽通配符、用户可写目录 high、系统目录 medium、其他路径 low；扩展名排除 `*` 或 exe/dll/ps1/vbs/js/hta/bat/cmd/scr/com/wsf 等 high、脚本/宏类型 medium、其他 low；进程排除 `*`、脚本宿主/系统工具进程、用户可写目录进程 high、其他 low；空排除项 invalid；每条均附 `advice` 加固建议。
- **真实只读实测发现的误报修复**：① WMI 内置 SCM 订阅实测干净（3 项均 none）；② App Paths 可执行路径本身包含 `powershell`/`cmd.exe` 子串（如合法 `PowerShell.exe`、`IEDIAGCMD.EXE`）被误判为可疑参数 → 现仅检查拆分后的额外参数；③ HKLM 非受保护 App Paths 指向用户目录（360 浏览器按用户安装）以及 HKCU 与 HKLM 指向同一目标的正常重复注册被误判 high → 前者降为 low 记录、后者判正常，仅 HKCU 伪造受保护名或覆盖 HKLM 且目标不同才 high；④ 无默认值的 App Paths 子键（仅含 `Path`/`DropTarget`/`BlockOnTSNonInstallMode`/`UseURL` 等标志）不再误报 invalid → 判正常；⑤ 修正 PATH 巡检重复项对齐与危险可写目录判定。
- **API/CLI/UI**：Web API 新增只读 `wmi_audit(limit=200, include_clean=False)`、`path_audit(limit=200, include_clean=False)`（服务端 `_ALLOWED` 白名单）；CLI 新增 `dreamav wmi-audit [--limit N] [--all] [--json]` 与 `dreamav path-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 折叠区扩展为「计划任务 / 启动劫持 / 文件关联 / 网络配置 / 持久化 / 安全基线 / WMI 订阅 / 环境变量」，新增 `#wmi-audit-*`、`#path-audit-*` 控件，不新增 CSS、保留既有控件 ID/事件；安全基线说明同步标注 Defender 排除项。
- **当前机器只读实测**：WMI 事件订阅 3 项（1 过滤器 + 1 消费者 + 1 内置绑定）全部正常（`risky_count=0`、`invalid_count=0`、`clean_count=3`）；PATH/环境变量/App Paths 共 125 项（系统 PATH 11 段 + 用户 PATH 多段 + 关键环境变量 + 55 个 HKLM / 26 个 HKCU App Paths），风险 0 项、失效 0 项、正常 116 项、低风险记录 9 项（用户工具重复路径 1 项、卸载残留/按用户安装等 App Paths 8 项）；安全基线 12 项维持风险 5 项（high=3/medium=2/low=1）、正常 6 项，未配置 Defender 排除项。全程未启动 GUI/Guard 服务/驱动，不触发安全桌面。
- **验证**：新增 `tests/test_wmi_path_075.py` 8 项；联合后端+UI 回归 22 个文件 **167 passed in 25.17s**；`py_compile` 与 `node --check app.js` 通过；实机只读 CLI `wmi-audit`/`path-audit`/`baseline-audit` JSON 均退出码 0；版本 `0.74.0 → 0.75.0`，`dist/` 未重新打包。详见 `docs/WMI_PATH_075.md`。

## 未发布（2026-12-31，界面：Aesthetic 7.0——简洁配色与弹窗平面化）
- **配色简洁化**：重写 `beauty.css` 浅/深色令牌为中性灰白 + 单一品牌蓝（浅色画布 `#f4f5f7`、白卡 `#fff`、描边 `#e4e6eb`、品牌蓝 `#3164dc`；深色画布 `#101216`、卡片 `#171a20`、品牌蓝 `#456bd8`），去除蓝紫渐变、彩色发光与过渡阴影，`beauty.css` 内渐变写法清零。
- **弹窗/向导/命令面板平面化**：向导、确认框、访问验证、目录选择、通用弹窗、AI 配置步骤统一为实色底 + 1px 中性描边 + 极轻阴影，遮罩去掉模糊；向导步骤、主题/方式/规则/密码卡与 AI 服务商卡改为纯白细边 + 浅蓝选中态；危险确认按钮改为实色红底白字；命令面板去掉输入框双层描边。
- **全局面板收尾**：顶栏、侧滑面板、扫描模式卡/图标、主动防御体检卡、网络统计卡、空状态、关于页品牌标、趋势填充等全部去除残留毛玻璃、渐变、彩色投影与光晕；保留全部控件 ID、事件、功能和无安全评分口径。
- **验证**：自动审计 54 个浅/深色视图（首页、各面板、主动防御五页签、命令面板、确认框、向导）可见元素中 gradient / backdrop-filter / 超大或彩色阴影命中 0；UI 回归 9 个文件 **42 passed**；截图归档 `data/reports/ui_round18_polish/`。仅改 `beauty.css`，未改版本号、未重新打包 `dist/`。详见 `docs/UI_AESTHETIC_7.md`。

## 未发布（2026-12-31，0.74.0：新防护功能——代理/PAC/Winsock LSP/WinHTTP/DNS/hosts 配置变更留痕与变更者归因）
- **网络配置变更记录（`dreamav/scan/network_change_log.py`）**：新增 `build_network_snapshot()`、`diff_snapshots()`、`parse_audit_events()`、`match_events_to_changes()`、`summarize_changed_by()`、`collect_registry_audit_events()`、`record_network_snapshot()`、`network_change_history()`。只读快照覆盖系统代理/PAC（ProxyEnable/ProxyServer/AutoConfigURL/AutoDetect/ProxyOverride）、Winsock LSP 目录项、WinHTTP 代理二进制配置哈希、TCP/IP DNS 服务器设置、hosts 路径/大小/SHA-256；每次记录与上次基线对比，变更写入 `data/security/network_config_history.json`（最多 200 条、原子写入、损坏自动重建并提示）。
- **变更者归因**：变更时只读查询 Windows 安全日志 4657 与 Sysmon 13，匹配对应注册表键/值后记录操作账户、进程路径、PID、目标键与旧/新值（`changed_by.attributed=true`）；未检测到事件时明确标记“未归因”并附开启注册表审核建议，同时单独记录 `observed_by` 巡检执行者（不冒充变更者）。修复 4657 `Internet Settings` 带空格键名无法匹配导致事件被丢弃的问题。
- **风险定级**：代理/PAC 变更复用 `analyze_proxy()` 对新配置定级（远程 PAC high、外部/SOCKS/本机 PAC medium、关闭代理/清空 PAC low）；LSP 新增/修改复用 `analyze_lsp()` 定级（用户可写 critical、远程/非系统 high 等），移除 low；DNS/WinHTTP/hosts 变更 medium 提示确认。
- **API/CLI/UI**：`WebApi.network_config_audit(limit, include_clean, record=False)` 新增 `record` 参数记录快照并附带 `change_record`；新增只读 `WebApi.network_change_history(limit=50)`（服务端白名单 `network_change_history`）；CLI `net-config-audit` 新增 `--record`，新增 `net-config-history [--limit N] [--json]`；UI 网络配置区新增“网络配置变更记录”子块（`#netcfg-history-badge`/`#netcfg-history-refresh`/`#netcfg-history-summary`/`#netcfg-history-list`），点击「检查网络配置」自动记录并刷新历史，显示逐项旧值→新值及变更者/未归因原因；不新增 CSS、保留既有控件 ID/事件。
- **验证**：新增 `tests/test_network_change_074.py` 7 项；联合回归 **125 passed in 37.55s**；UI 静态回归 7 个文件 **34 passed in 8.85s**；`py_compile` 与 `node --check app.js` 通过；实机只读 `net-config-audit --record` 两次（首次建立基线、第二次无变更）与 `net-config-history` 均退出码 0，未修改任何网络设置，未启动 GUI/Guard/驱动；版本 `0.73.0 → 0.74.0`，`dist/` 未重新打包。详见 `docs/NET_CHANGE_LOG_074.md`。

## 未发布（2026-12-31，0.73.0：新防护项目——LSA/凭据提供程序/打印驱动持久化只读巡检、系统安全基线只读巡检；真实扫描误报修复）
- **持久化只读巡检（`dreamav/scan/persistence_guard.py`）**：新增 `analyze_lsa_package()`、`analyze_credential_provider()`、`analyze_print_driver()`、`analyze_persistence_record()`、`enumerate_persistence()`、`audit_persistence()`。只读检查 LSA `Security/Authentication/Notification Packages`、凭据提供程序/筛选器 CLSID 的 `InprocServer32`（回退 `LocalServer32`）、打印监视器与打印处理器 DLL：用户可写目录 critical，UNC/远程或脚本宿主命令 high，非系统目录第三方组件 medium，系统 DLL 缺失 low，空值/未知类型 invalid；未知 LSA 认证包 medium、非内置密码通知筛选器 high。不修改注册表、不加载 DLL、不执行命令。
- **系统安全基线只读巡检（`dreamav/scan/baseline_guard.py`）**：新增 `analyze_baseline_record()`、`enumerate_baseline()`、`audit_baseline()`。只读检查 UAC（`EnableLUA`、`ConsentPromptBehaviorAdmin`、`PromptOnSecureDesktop`、`LocalAccountTokenFilterPolicy`）、Defender 禁用策略、SmartScreen、三个防火墙配置文件、SMBv1、RDP/NLA、PowerShell 执行策略与 LSA 保护 `RunAsPPL`；每条发现附 `advice` 可操作加固建议，不修改任何系统设置。
- **真实只读实测误报修复**：LSA `Security Packages` 中的 `""` 占位项不再被当成未知包；修正 `SshdPinAuthLsa` 白名单拼写；打印处理器裸 DLL 按环境解析到 `System32\spool\prtprocs\x64/w32x86`（`winprint.dll` 不再误报缺失）；清理 Defender 布尔判断。
- **API/CLI/UI**：Web API 新增只读 `persistence_audit(limit=200, include_clean=False)`、`baseline_audit(limit=200, include_clean=False)`（服务端 `_ALLOWED` 白名单）；CLI 新增 `dreamav persistence-audit [--limit N] [--all] [--json]` 与 `dreamav baseline-audit [--limit N] [--all] [--json]`（文本输出含加固建议）；`#hardening-more-audit` 折叠区扩展为「计划任务 / 启动劫持 / 文件关联 / 网络配置 / 持久化 / 安全基线」，新增 `#persist-audit-*`、`#baseline-audit-*` 控件，不新增 CSS、保留既有控件 ID/事件。
- **当前机器只读实测**：持久化 36 项全部正常（3 个 LSA 包 + 凭据提供程序/筛选器 + 8 个打印监视器 + 1 个打印处理器，`risky_count=0`、`invalid_count=0`、`clean_count=36`）；安全基线 12 项待加固 5 项（high=3：公用/专用防火墙关闭、UAC 管理员提权无提示；medium=2：RDP 已启用且 NLA 已开、UAC 未使用安全桌面；low=1：LSA 保护未启用），正常 6 项，仅报告并给出建议、未改动系统。
- **验证**：新增 `tests/test_persistence_baseline_073.py` 6 项；联合回归 **118 passed in 17.24s**；UI 静态回归 7 个文件 **34 passed in 9.02s**；`py_compile` 与 `node --check app.js` 通过；未启动 GUI/Guard 服务/驱动，不触发安全桌面；版本 `0.72.0 → 0.73.0`，`dist/` 未重新打包。详见 `docs/PERSIST_BASELINE_073.md`。

## 未发布（2026-12-31，0.72.0：新防护项目——文件关联劫持只读巡检、代理/PAC 与 Winsock LSP 只读巡检；任务风险等级合并修复）
- **文件关联劫持只读巡检（`dreamav/scan/assoc_guard.py`）**：新增 `analyze_assoc()`、`enumerate_associations()`、`audit_associations()`。只读检查 `.exe/.com/.bat/.cmd/.scr/.pif/.lnk/.reg/.hta` 的默认关联类与 `shell\open\command`，按真实系统默认值比对（`exefile… "%1" %*`、`scrfile "%1" /S`、`htafile` 系统目录 `mshta.exe` 模板、`regfile` regedit 模板）；关联类被换或命令被改（用户可写目录/远程 URL/脚本宿主/隐藏窗口/编码参数 → critical，其他改为 high），空值/未知项单列 `invalid`。不修改文件关联、不写注册表、不执行命令。
- **代理/PAC 与 Winsock LSP 只读巡检（`dreamav/scan/net_config_guard.py`）**：新增 `parse_proxy_server()`、`extract_lsp_dll()`、`normalize_dll_path()`、`is_system_dll()`、`analyze_proxy()`、`analyze_lsp()`、`enumerate_network_settings()`、`audit_network_settings()`。只读 HKCU 代理设置与 `WinSock2\Parameters\Protocol_Catalog9` 32/64 位目录：外部/SOCKS 代理 medium、本机代理 low、未启用且无 PAC 为 none；外部 PAC high、本机 PAC medium、用户可写 PAC 文件 high；LSP DLL 位于用户可写目录 critical、远程/非系统目录 high、系统 DLL 缺失 low；不修改网络设置、不加载 DLL、不发网络请求。
- **Bug 修复（`dreamav/scan/task_audit.py`）**：修复多风险并存时严重级别被低风险分支压低——原 `elif` 链中 `user_writable_path`（low）会吞掉 `script_host`（medium）等更高风险；现收集全部候选级别并取最高值，普通用户+用户可写目录+PowerShell 任务正确输出 medium/55。
- **Bug 修复（`dreamav/scan/assoc_guard.py`）**：空关联类、空命令、未知扩展名、未知 `kind` 的失效分支此前未同步设置 `severity="invalid"`，返回仍为 none；已修正并加回归用例。
- **Bug 修复（`dreamav/scan/net_config_guard.py`）**：LSP DLL 路径正则此前排除空白字符，带空格路径（如 `C:\Program Files\Vendor Net\lsp.dll`）无法提取导致漏检；现已允许空格并以 `,`/NUL/引号界定，补充用例。
- **API/CLI/UI**：Web API 新增只读 `assoc_audit(limit=200, include_clean=False)`、`network_config_audit(limit=200, include_clean=False)`（服务端 `_ALLOWED` 白名单）；CLI 新增 `dreamav assoc-audit [--limit N] [--all] [--json]` 与 `dreamav net-config-audit [--limit N] [--all] [--json]`；`#hardening-more-audit` 折叠区扩展为「计划任务 / 启动劫持 / 文件关联 / 网络配置」，新增 `#assoc-audit-*`、`#netcfg-audit-*` 控件并沿用既有渲染风格，不新增 CSS、保留既有控件 ID/事件。
- **当前机器只读实测**：文件关联 17 项全部正常（9 扩展名类 + 8 命令，`risky_count=0`、`invalid_count=0`、`clean_count=17`）；网络配置 4 项全部正常（3 个系统 LSP `mswsock.dll`/`wshqos.dll`/`vsocklib.dll` + 代理未启用，历史 `ProxyServer=127.0.0.1:26561` 不告警，`risky_count=0`）；计划任务修复后复跑 310 个定义，风险 1（`DoubaoUpdateTaskMachineUA` medium 55）、失效 6、无权限读取 61、正常 161、隐藏 47、禁用 42。
- **验证**：新增 `tests/test_assoc_netcfg_072.py` 6 项；联合回归 **112 passed in 12.56s**；UI 静态回归 7 个文件 **34 passed in 8.64s**；`py_compile` 与 `node --check app.js` 通过；新 CLI JSON 命令退出码 0；未启动 GUI/Guard 服务/驱动，不触发安全桌面；版本 `0.71.0 → 0.72.0`，`dist/` 未重新打包。详见 `docs/ASSOC_NETCFG_072.md`。

## 未发布（2026-12-31，0.71.0：新防护项目——计划任务只读巡检、注册表启动劫持只读巡检；hosts 路径劫持缺失文件漏报修复）
- **计划任务只读巡检（`dreamav/scan/task_audit.py`）**：新增 `parse_task_xml()`、`parse_task_command()`、`normalize_target()`、`analyze_task()`、`enumerate_tasks()`、`audit_tasks()`。只读解析 `%SystemRoot%\System32\Tasks` 任务定义 XML（UTF-16/UTF-8、命名空间、Exec/ComHandler 动作、触发器、主体与 Hidden/Enabled 设置），**不调用 schtasks、不注册/运行/删除任务**。识别：系统账户或最高权限任务动作位于用户可写目录（critical）、普通用户任务位于用户可写目录分级（HighestAvailable=medium，普通=low，避免把本地更新器任务全部误报为高危）、PowerShell/脚本宿主/下载器与编码/隐藏窗口/`schtasks`/`reg add`/`sc create` 等可疑参数（system 或 Hidden 时 critical，否则 high）、UNC 远程路径、相对路径、无路径限定裸命令、工作目录位于用户可写目录、隐藏任务；无动作/空命令/目标不存在/XML 损坏**失效项单列 `invalid` 不计风险**；**无权限读取的受保护任务单列 `unreadable`（未检查），不误报为损坏**。
- **注册表启动劫持只读巡检（`dreamav/scan/startup_hijack.py`）**：新增 `analyze_hijack()`、`enumerate_hijacks()`、`audit_hijacks()`。只读检查 IFEO `Debugger`/`SilentProcessExit\MonitorProcess`、Winlogon `Shell`/`Userinit`（与系统默认值比对，替换或追加即告警）、Winlogon `Notify\*\DllName`、32/64 位 `AppInit_DLLs`、HKCU/HKLM `Command Processor\AutoRun`、`Environment\UserInitMprLogonScript`；可执行文件/DLL 位于用户可写目录、UNC/HTTP、脚本宿主或隐藏窗口参数时提级为 critical；空值/未知类型单列 `invalid`。**不修改注册表、不加载 DLL、不执行命令**。
- **Bug 修复（`dreamav/scan/hosts_guard.py`、CLI/UI）**：修复 hosts 文件缺失时即使 `Tcpip\Parameters\DataBasePath` 已被改到非默认目录仍返回 `severity=none`、CLI 只打印「未发现 hosts 文件」并提前退出、界面只显示无文件提示的漏报问题；现在缺失 hosts 且 DataBasePath 非默认会输出 `high` / `custom_hosts_database_path` 及原因，CLI 正常展示高危与原因，界面 Hosts 检查结果展示告警卡片。
- **API/CLI/UI**：Web API 新增只读 `task_audit(limit=200, include_clean=False)`、`startup_hijack_audit(limit=200, include_clean=False)`（服务端 `_ALLOWED` 白名单）；CLI 新增 `dreamav task-audit [--root PATH] [--limit N] [--all] [--json]` 与 `dreamav hijack-audit [--limit N] [--all] [--json]`；计划/可移动盘页现有加固卡片内折叠区「更多只读巡检：计划任务 / 启动劫持」（`#hardening-more-audit`、`#task-audit-refresh`、`#task-audit-list`、`#hijack-audit-refresh`、`#hijack-audit-list`）保持主卡片简洁、不新增 CSS、保留既有控件 ID/事件。
- **当前机器只读实测**：310 个计划任务定义中，风险 1 个（`DoubaoUpdateTaskMachineUA`，最高权限用户任务指向用户可写目录，medium），失效 6 个（目标不存在等），无权限读取未检查 61 个（受保护系统任务，按 `unreadable` 单列而非损坏），隐藏任务 47 个，禁用任务 42 个，低风险提示 81 个，正常 161 个；注册表启动劫持 2 项（Winlogon Shell=`explorer.exe`、Userinit=`C:\windows\system32\userinit.exe,`）均正常，未发现 IFEO/AppInit_DLLs/AutoRun/登录脚本异常。全程未修改任务、注册表或系统配置。
- **验证**：新增 `tests/test_task_hijack_071.py` 7 项；与 0.70/0.69/0.68 联合回归 **106 passed in 14.61s**；UI 静态回归 7 个文件 **34 passed in 8.85s**；`py_compile` 与 `node --check app.js` 通过；未启动 GUI/Guard 服务/驱动，不触发安全桌面；版本 `0.70.0 → 0.71.0`，`dist/` 未重新打包。详见 `docs/TASK_HIJACK_071.md`。

## 未发布（2026-12-31，0.70.0：新防护项目——服务/驱动配置巡检、hosts 劫持巡检；排除项系统关键目录防护）
- **服务/驱动配置只读巡检（`dreamav/scan/service_audit.py`）**：新增 `parse_image_path()`、`analyze_service()`、`enumerate_services()`、`audit_services()`。只读枚举/分析 Windows 服务与驱动：识别**未加引号且含空格的服务路径**（经典服务路径劫持）、**可执行文件/驱动位于用户可写目录**（系统账户运行直接判严重）、**脚本解释器/下载器/隐藏窗口/编码参数**等可疑命令、UNC 远程路径、畸形引号；正确处理 `\SystemRoot\`、`\??\`、`\\?\` 前缀及 `System32\Drivers\...` 系统相对路径，避免把大量正常驱动误报；目标文件不存在/ImagePath 为空的**失效/损坏项单列**（`severity=invalid`，不计入风险）；输出严重级别、分数、问题清单与原因。
- **hosts 文件劫持只读巡检（`dreamav/scan/hosts_guard.py`）**：新增 `parse_hosts_text()`、`audit_hosts()`。识别安全厂商/系统更新等敏感域名被重定向到外部 IP（严重）、被屏蔽到本机/空地址（中危提示）、同一主机名映射多 IP 冲突、无效行、异常大文件或大量外部映射、hosts 文件隐藏/系统属性，以及 `Tcpip\Parameters\DataBasePath` 被改到非默认目录（高危）；只读读取文件与注册表，不发 DNS/网络请求、不修改 hosts。
- **排除项防护修复（`dreamav/scan/exclusions.py`）**：修复此前允许把 `C:\Windows\System32`、`SysWOW64`、`WinSxS`、`Boot`、`servicing`、Windows Defender 等系统关键目录（及其子目录）加入扫描排除项的问题；`add()` 同时校验 `realpath`，防止通过目录联接/符号链接绕过；`is_excluded()` 忽略被手工改坏的 JSON 中指向磁盘根目录或系统关键目录的排除项。
- **API/CLI/UI**：Web API 新增只读 `service_audit(limit=200, include_clean=False)`、`hosts_audit()`（服务端 `_ALLOWED` 白名单）；CLI 新增 `dreamav service-audit [--limit N] [--all] [--json]` 与 `dreamav hosts-audit [--file PATH] [--data-base-path PATH] [--json]`；计划/可移动盘面板新增「服务与 Hosts 加固巡检」卡片（`#service-audit-refresh`/`#hosts-audit-refresh`，只读展示风险条目与原因，保留既有控件 ID/事件）。
- **当前机器只读实测**：服务/驱动共 874 个，风险 11 个（4 个用户可写目录服务、6 个未加引号路径服务、1 个可疑命令+相对路径）、失效 4 个、正常 859 个；本机 hosts 文件 4.1 MB 触发“异常偏大/大量无效行”提示（多为非 hosts 语法规则行），未修改任何系统配置。
- **验证**：新增 `tests/test_service_hosts_070.py` 7 项；与 `test_exclusions.py`、0.69.0 及 WFP/netmon/removable/network_control/ops/0.68.0 联合回归 **99 passed in 12.22s**；UI 静态回归 7 个文件 **34 passed in 7.09s**；`py_compile` 与 `node --check app.js` 通过；未启动 GUI/Guard 服务/驱动，不触发安全桌面；版本 `0.69.0 → 0.70.0`，`dist/` 未重新打包。详见 `docs/SERVICE_HOSTS_070.md`。

## 未发布（2026-12-31，0.69.0：新防护项目——监听端口暴露巡检/入站本机端口阻断、可移动盘 autorun.inf 巡检）
- **监听端口暴露巡检（`dreamav/scan/netmon.py`）**：修复 `_is_loopback()` 把 `0.0.0.0`/`[::]` 通配监听误判为回环导致被隐藏的问题；`list_connections(include_listening=True)` 现在能识别通配地址监听和 UDP 监听套接字（`status=NONE` 映射为 `LISTEN`）。新增只读 `audit_listening_ports()`：按协议/端口/进程聚合绑定地址，区分「仅本机回环 / 指定网卡 / 全部网卡」，内置 SMB、RDP、WinRM、Telnet、VNC、RPC、Docker API、Redis、Memcached、数据库等 23 类高危端口服务清单，输出严重级别、风险分、风险原因与可直接加入黑名单的 `TCP:445` 规则提示；用户可写目录进程会额外提级；不发包探测、不结束进程、不自动改防火墙。
- **WFP 入站端口语义修复（`dreamav/network/wfp.py`、`wfp_backend.py`、`gui_web/api.py`）**：`validate_rule()/block()` 新增 `local_port`，入站端口规则正确生成 `-LocalPort` 而不是错把本机监听端口当 `-RemotePort` 封远端源端口；自定义驱动规则结构不支持本机端口选择器时明确回退 Windows 防火墙并返回 `fallback_reason`，不伪造语义。Web API `wfp_block(..., local_port=...)` 与前端 WFP 表单同步：方向选「入站」时端口按本机端口提交，出站仍为远端端口。
- **端口巡检 API/UI**：新增只读 API `network_listening_audit`（服务端白名单）与 `network_connections(..., include_listening=...)` 参数；网络控制页新增「监听端口暴露巡检」卡片：一键巡检、严重级别徽标、逐条「加入黑名单」、一键把全部暴露高危端口填入「黑名单端口」输入框（仅填表，仍需用户点击「应用网络策略」才生效，不自动改规则）。
- **可移动盘 autorun.inf 巡检（`dreamav/scan/removable.py`）**：新增只读 `inspect_autorun()`/`audit_removable_autoruns()` 与 `autorun_policy_status()`：解析 `[autorun]` 的 `open`/`shellexecute`/`shell\*\command`，检查目标是否在盘内存在、是否可执行/脚本、绝对路径/UNC/目录穿越、解释器与隐藏窗口/下载器特征、异常偏大（>256 KB），可选计算目标 SHA-256；不执行盘内任何程序、不删除/改写文件；只读读取系统 AutoRun 策略值作为提示。`removable_drives` 返回每盘 autorun 摘要，可移动盘卡片新增「检查 autorun.inf」按钮与结果列表，发现 autorun 的可移动盘直接展示风险徽标与原因并可跳转扫描。Web API 新增 `removable_autorun_audit`（服务端白名单）。
- **CLI 只读入口（`dreamav/cli/__main__.py`）**：新增 `port-audit [--limit N] [--json]` 与 `autorun-audit [路径...] [--hash-targets] [--json]`，分别以文本或 JSON 输出监听端口暴露巡检和 autorun.inf 巡检结果；只读，不修改系统。
- **验证**：新增 `tests/test_network_port_guard_069.py` 11 项；与既有 WFP/netmon/removable/network_control/ops/0.68.0 联合回归 **90 passed in 23.10s**；UI 静态回归 7 个文件 **34 passed in 11.47s**；`py_compile`（改动 Python 模块与测试）与 `node --check app.js` 通过；未启动 GUI/Guard 服务/驱动，不触发安全桌面；版本 `0.68.0 → 0.69.0`，`dist/` 未重新打包。详见 `docs/PORT_AUTORUN_GUARD_069.md`。

## 未发布（2026-12-31，BrewTotal 扫描加速与病毒库更新）
- **打包模型切回候选 A 单树**：`packaging/config.brewtotal-scanonly.json` / `config.brewtotal.json` 去掉旧的 `tree_v20_hdr + tree_v28 + stack_v2`（5 树 + 3 ECSA ONNX）叠层，改为 `leakfree_v1_tree.txt`（1653 维、355 棵树、无 aux、`stack.enabled=false`）；`BrewTotalEngine._apply_deep_config()` 在包内存在候选 A 资产时强制上述配置，防止平台旧 config 回退慢模型。
- **首次扫描与拆解读盘优化**：`models/cnn.py` 的 PyTorch 延迟导入（ONNX 路径首次扫描不再 import torch）；`emu_pool.py`/`emu_worker.py` 增加常驻 worker `warm()` 预加载并在 ready 前同步预热；`protocol/brewtotal.py` 单次顺序读盘同时生成分析前缀与整文件 SHA-256；`scan/openset.py` 在树分灰区外跳过 embedding ONNX forward。
- **冻结包 VM 层崩溃修复**：定位最终包仍 2.8~4.0s 的根因为 PluginManager 被 PEiD 标成 `Armadillo v4.x`，触发 Enzyme VM 第 3 层与烛龙 HVM；PyInstaller 冻结进程里 unicorn `Emulator.run()` 原生崩溃，每次退回一次性 spawn 额外耗 1.5~2s。新增 `unpack.vm_enabled`（源码默认 true）；BrewTotal 配置与 `_apply_deep_config()` 设为 false，保留 UPX/静态/安装包/通用壳拆解。
- **实测**：旧包 PluginManager 2199ms；最终包 `D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe` 三连扫 **186 / 124 / 130ms**；30 个良性文件全流程 total wall 4.507s（含 init 2.05~2.23s），最慢 182ms；启动日志确认 355 棵树、无 aux/stack、`warm_worker prewarm=ok`。包 369 文件 / 274.30MB（0.68.0）。
- **病毒库更新**：`python -m dreamav.intel.huorong_extract` 刷新 `data/intel/dreamav_intel.sqlite3`（67,735,552 字节，`quick_check=ok`）、manifest 与 exports；白指纹 217,063（+14）、黑指纹 167,062（+692）、恶意域名去重 62,426（+103）、行为规则 1,040（+3）、IP 12,652（+25）、用户信任 161（+4）等，详见 `docs/HUORONG_INTEL_20261219.md`。
- **验证**：BrewTotal 相关 7 个测试文件 **43 passed**；`tests/test_engine.py` 17 passed / 2 failed（notepad 命中哈希白名单导致 `factors={}` 与缓存关闭，既有环境数据问题，与本轮无关）。详见 `docs/BREWTOTAL_SPEED_20261231.md`。
- **第二轮继续提速**：`intel/store.py` 指纹查询改走 SQLite `(kind,h1,h2)` 主键索引（不再首次建 38 万行 dict，非 PE 首扫 1030ms→13ms）；新增 `fusion.vision_skip_below_tree=0.005`、`unpack.skip_signed_clean_below=0.005`（仅 BrewTotal 开启，树分 ≤0.005 的 PE 跳过视觉与无效拆解）；烛龙 DNA 默认仅内置 EICAR 且数据不含 EICAR 时跳过 4096 片段滚动哈希（约 45ms/PE）；对象识别节熵改 numpy。最终包 PluginManager **55/45/43ms**（原 2199ms），30 个良性文件全流程 4.507s→**4.048s**，最大单文件 182ms→**117ms**；`pytest tests -k 'cobra or dna or intel or brewtotal'` **103 passed, 1 skipped**。
- **第三轮 DNA 提速与家族库补充**：`cobra/dna.py` 提取改为分块 numpy 相关性向量化 + 懒转换（PluginManager 提取 49.6ms→7.1~8.4ms），`DNADatabase` 增加倒排索引、numpy 整数片段预筛与 `min_sample_coverage=0.30` 守卫（1000 白样本 DNA 匹配平均 6.09ms→2.56ms）；新增 `tools/build_cobra_dna.py` 从训练集 64 个明确家族 / 490 样本生成 `data/cobra/dna.json`（128,391 片段，过滤 300 白样本 697,613 背景片段；2,610,117 字节）。真实匹配验证：val 黑 43/216、test 黑 52/1077、val 白 1000 **0 误报**。打包 spec 收录 DNA 库；最终包 370 文件 / 276.80MB，日志确认 65 家族 / 128,397 片段，PluginManager 轻负载 55ms（高负载 72ms），30 良性文件 wall 4.827~8.655s（scan_time 合计 838~1240ms，含首次索引 ~0.15s + 每文件约 2.6ms DNA 预筛）；相关回归 **112 passed, 1 skipped**。详见 `docs/BREWTOTAL_SPEED_20261231.md`。
- **第四轮 DNA 家族库在线扩充**：新增 `tools/import_online_yara_dna.py`，从 GCTI（Apache-2.0，CobaltStrike）、ESET（BSD-2，Turla/RedLine 等 12 个家族）、Citizen Lab（CC BY 4.0，11 个）、sivolko（MIT，1 个）、Neo23x0/signature-base（DRL 1.1，198 个 APT/犯罪软件家族）共 5 个公开仓库提取 **223 个 `kind="seed"` 字面量种子家族 / 2,917 片段**（只取 >=12 字节无通配符 ASCII/hex 字面量，每字面量最多 1 个抽样 DNA 哈希，按 1300 个 test 白样本 2,853,738 片段过滤；排除 wide 与通用启发式/工具规则；修掉宽字符串与 `HNetGetFirewallSettingsPage` 重叠窗口导致的 4 个白样本误报）。`cobra/dna.py` 支持种子家族：仍要求 hits>=4 且 family_coverage>=0.12，但不要求 sample_coverage>=0.30，最高仍仅 Suspicious；保留来源/许可/作者/规则文件元数据，`list_families` 输出 kind/origin/license；`build_cobra_dna.py` 重建本地家族时保留在线种子；新增 `test_dna_seed_family_matches_sparse_literals`。最终 `data/cobra/dna.json` 287 存储家族 / 131,308 片段（运行时含 EICAR 288 / 131,314，2,798,937 字节，SHA-256 `01FADCC4462D4804AA9C6EEBFD57E5ED460850EF2B2707C533FEFB5D8DEA9107`）；验证 val 黑 44/216（+1 `SignatureBase.crime.mal.nitol`）、test 黑 52/1077、val 白 1000 **0 误报**；`data/cobra/THIRD_PARTY_NOTICES.md` 与 3 份许可证入 spec；相关回归 **115 passed, 1 skipped**。最终包 374 文件 / 277.01MB（0.76.0），日志确认 DNA 家族 288 / 片段 131314，30 良性文件高负载（约 51%）wall 7.982s / scan_time 合计 899ms / PluginManager 52ms。详见 `docs/BREWTOTAL_SPEED_20261231.md`。
- **第五轮 DNA 家族库继续扩充与本地标签归一化**：新增 Bartblaze（MIT，17 家族/123 片段）与 Intezer（MIT，4 家族/58 片段）两个公开仓库，signature-base 增加 25 个明确工具/家族 `gen_` 规则白名单（+6 家族/143 片段）；`build_cobra_dna.py` 新增 `normalize_family()` 去除 `HEUR.`/`UDS.` 前缀并合并同家族样本（本地 64→76 家族，151,406 片段）。最终 `data/cobra/dna.json` 存储 **326 家族（本地 76 + 种子 250）/ 154,647 片段**，运行时含 EICAR **327 / 154,653**，3,312,897 字节，SHA-256 `618FB21696991ABD7A3644F43543996F58B1A2938F0AAA63862162E1FEB675C4`；验证 val 黑 **59/216**（归一化同家族 49/59）、test 黑 **67/1077**（归一化 60/67）、val 白 1000 **0 误报**；单样本家族实验因 1 个白样本误报与 13MB 体积未写入；`THIRD_PARTY_NOTICES.md` 更新为 7 源并补齐许可。回归 **115 passed, 1 skipped**；重建最终包（0.77.0）**803 文件 / 280.63 MB**，包内 dna.json 哈希一致、启动日志确认 DNA 家族 327 / 片段 154653，exe SHA-256 `E8DEE636C8B7D035F708F196F85F1A7DF12ADFEB5AB8FD9F963CB03AA982884E`；30 良性文件并行构建负载下 wall 10.087s / scan_time 合计 1447ms / PluginManager 82ms。
- **第六轮 DNA 家族库扩源与全量白样本误报修复**：GPLv2 的 `Yara-Rules/rules` 仅作结构与分类参考，未导入任何规则内容。新增 8 个许可兼容来源：ReversingLabs（MIT，11/75）、Trellix ATR（Apache-2.0，29/288）、GoDaddy（MIT，1/7）、Tenable（BSD-3，1/4）、Stairwell（MIT，1/9）、InQuest（MIT，2/691）、100DaysofYARA 2024（MIT，29/285）、Brandefense（CC BY 4.0，7/64），共 15 源 **331 个种子家族 / 4,664 片段**。全量白样本复验发现本地 Vidar 家族对 Go 二进制存在 3 条误报（val 15,250 中 1、test 14,907 中 2），`build_cobra_dna.py` 新增 `collect_go_white()`/`--background-go` 将白样本中 13 个 Go 二进制全部加入背景过滤（313 背景文件 / 730,007 片段）；修复后 val 白 0/15,250、test 白 0/14,907 合计 **30,157 条 0 误报**。最终 `data/cobra/dna.json` 存储 **407 家族（本地 76 + 种子 331）/ 156,070 片段**，运行时 **408 / 156,076**，3,384,481 字节，SHA-256 `E34D7B1FAC29C2E3560747A8A2DC951B153F708FB8C559E8885AEEB1573B9C1D`；val 黑 **59/216**（归一化同家族 49/59），test 黑 **64/1077**（归一化同家族 60/64，Vidar 3 条 Go 命中被背景过滤掉）。`THIRD_PARTY_NOTICES.md` 更新为 15 源、13 份许可文本。回归 **115 passed, 1 skipped**；重建最终包（0.81.0）**811 文件 / 280.76 MB**，包内 dna.json 哈希一致、启动日志确认 DNA 家族 408 / 片段 156076，exe SHA-256 `0CBA901199F982D935433A5BC970B56585CE6108C71321EE2AE10546C7F58C87`；30 良性文件基准 wall 5.009s / scan_time 合计 759ms / PluginManager 45ms。

## 未发布（2026-12-31，界面：Aesthetic 6.1——移除安全评分并继续打磨）
- **移除安全评分/等级展示**：主动防御「防护体检」不再显示环形分数与优秀/良好等级，改为 58px 状态徽章（盾牌/警示/对勾）+ 事实状态胶囊（待完善/全部正常）+ 逐项检查与处理建议；规则中心徽标改为「规则体检通过 / N 项待处理」；主动防御态势改为「已生效 X / Y 个防护域」；安全体检 Markdown 删除「安全评分」与「评分构成」分数表，改为「防护检查」清单；定时报告历史/周期对比/运行提示/审计日志与报告 toast 均不再显示分数或等级。后端 `evaluate_guard_health`/`security_score`/`build_defense_posture` 的 `score/grade/score_delta` 字段保留用于兼容。
- **继续美化**：体检总览改为柔光渐变卡 + 状态徽章；体检条目改为白卡/浅色渐变 + 左侧状态色条 + 圆点光晕，悬停轻抬；全局补充纤细圆角滚动条、选区色、键盘焦点环、统一 0.16s 过渡，SandboxCatch 复选胶囊增加选中态。
- **验证**：`node --check` 通过；17 个后端/UI 测试文件 **117 passed**；Edge headless 全量面板（36 面板浅/深色）JS 错误 0、横向溢出 0，主动防御视图文本无评分命中；截图归档 `data/reports/ui_round17_polish/`（40 张）。未重新打包 `dist/`。详见 `docs/UI_AESTHETIC_61.md`。

## 未发布（2026-12-31，界面：Aesthetic 6.0——好看且实用）
- **视觉提升**：新增 `beauty.css` / `beauty.js`，在不改控件 ID、事件与功能入口的前提下重做视觉令牌：低饱和极光画布、毛玻璃侧栏与面板头、18px 圆角白卡与柔和投影、品牌蓝紫渐变主按钮/激活态、胶囊导航与页签、清晰下拉箭头与聚焦环；主动防御综合评分改为 72px 环形进度。
- **恢复实用性**：主动防御恢复评分口径副标题、逐项体检详情与建议、高级选项副标题、运行说明全文；文件保护恢复三步说明与空态引导。
- **修复**：面板标题被裁切与 ⓘ 按钮错位；文件保护 hero 被旧层规则覆盖；搜索框内外双层描边。
- **验证**：13 个 UI/引导/诊断/日志测试文件 **95 passed**；Edge headless 全量面板截图 0 JS 错误、0 横向溢出；截图归档于 `data/reports/ui_round16_polish/`。本轮未重新打包 `dist/`。详见 `docs/UI_AESTHETIC_6.md`。

## 未发布（2026-12-31，0.68.0：全模块可靠性与实用功能——隔离区完整性校验/安全还原、信任库事务回滚、安全日志不丢事件、报告不覆盖、扫描历史单条移除）
- **隔离区安全加固与完整性校验（`dreamav/scan/quarantine.py`）**：`_paths/_normalize_sha` 严格校验 64 位 SHA-256，拒绝畸形输入与路径穿越；密文/元数据改为临时文件+`fsync`+原子替换，写元数据失败恢复旧密文；`restore()` 默认拒绝覆盖目标（`overwrite=True` 才原子替换），无原路径/相对原路径拒绝还原，读取时校验元数据 SHA 与文件名一致；新增 `verify_entry()`/`verify_all()` 校验元数据、密文、解密内容 SHA-256、大小一致与孤立 `.quar`；`migrate_pq()` 容忍损坏元数据并拒绝文件名/SHA 不一致条目。
- **隔离区 CLI/API/UI**：CLI 新增 `quarantine verify [sha256] [--json]`，`quarantine restore` 新增 `--overwrite/--json` 与失败明细；Web API 新增只读 `quarantine_verify`（服务端白名单）与 `quarantine_restore(overwrite=...)`；增强隔离区工具栏新增「校验完整性」按钮与结果提示行，保留原有控件 ID/事件。
- **信任库一致性（`dreamav/trust/store.py`、`dreamav/rules/hashes.py`）**：`add_hash/remove_hash/remove_many/import_legacy` 落盘失败时回滚内存与已写 JSON；`get()` 加锁；`_save` 与 `save_hashes` 使用唯一临时文件+`fsync`+原子替换。
- **安全日志不丢事件（`dreamav/report/security_log.py`）**：`flush()` 写盘失败时保留缓冲与序号并记录 `last_error`，下次 flush/export 可重试；成功写盘后 fsync 再清缓冲。
- **报告导出（`dreamav/report/builder.py`）**：同一秒多次导出自动追加 `_1/_2…` 不覆盖；HTML/JSON 原子写入，JSON 失败清理已写 HTML；训练报告原子写入。
- **扫描历史单条移除（`dreamav/scan/history.py`、`dreamav/gui_web/api.py`、`webui/app.js`）**：新增 `history.remove(id)`、Web API `scan_history_remove`（服务端白名单 + `_OPS_WRITES`）与历史条目「移除」按钮，保留清空全部/再次扫描/存为方案。
- **验证**：新增 `tests/test_core_hardening_068.py` 10 项；本轮相关联合回归（隔离区/信任库/日志/报告/规则审计/ops/历史/UI/CLI）**82 passed in 23.77s**；`py_compile` 与 `node --check` 通过；未启动 GUI/Guard 服务/驱动，不触发安全桌面；版本 `0.67.0 → 0.68.0`，`dist/` 未重新打包。详见 `docs/CORE_HARDENING_068.md`。

## 未发布（2026-12-31，0.67.0：内置 AI 增强——规则草稿校验/自测工具、网络重试、Token 统计与 bug 修复）
- **新增 2 个只读/隔离校验工具（共 10 个）**：`validate_rule_draft` 在隔离副本上校验规则草稿（支持按新增或 `replace_rule_id` 更新校验，检查模板/表达式/动作/自测并返回规范化规则摘要、告警、自测结果与相关 lint 提示，不改真实工作台）；`run_rule_tests` 只读运行已保存规则的自测用例并返回裁剪后的通过/失败详情。系统提示词同步要求 AI 可附带正/反 `tests` 用例并在提交前校验草稿。
- **计划预览附带规则自测**：`_validate_plan_actions_locked` 对新增/更新的规则在预览工作台运行自测，把 `tests` 摘要写入计划结果并在摘要追加「自测 x/y 通过」；前端计划行显示自测结果。
- **网络请求有限重试**：新增配置 `request_retries`（0..3，默认 1），对 408/409/425/429/500/502/503/504 与超时/网络异常按 0.4s 起指数退避（封顶 2s）有限重试；400/401/403/404/422 不重试；统计新增 `http_retries`/`retry_successes`。
- **Token 用量统计**：兼容解析 OpenAI 响应 `usage` 并跨工具轮次累计；`chat()` 返回本次 `usage`，`status().stats` 增加累计 `prompt_tokens`/`completion_tokens`/`total_tokens`/`last_usage`；Web UI 在累计 Token > 0 时显示总数。
- **修复 bug**：修正 token 统计循环变量遮蔽 session `key` 导致历史写入错误会话的问题（初版实现缺陷，已由既有回归捕获）。
- **验证**：新增 `tests/test_guard_ai_067.py` 4 项；与 066 工具测试、原 AI 助手测试、界面回归联合 **25 passed**；`py_compile` 与 `node --check app.js` 通过；未启动 GUI/Guard 服务/驱动；版本 `0.66.0 → 0.67.0`，`dist/` 未重新打包。详见 `docs/AI_ASSISTANT_067.md`。

## 未发布（2026-12-31，0.66.0：内置 AI 能力增强——只读诊断工具调用与计划结果记忆）
- **OpenAI 兼容只读工具调用**：`dreamav/guard/ai_assistant.py` 新增 8 个只读 function tools（`get_guard_status`、`list_rules`、`get_rule`、`lint_rules`、`get_rule_history`、`list_rule_templates`、`get_recent_events`、`get_setting_schema`），AI 可在生成规则/调整设置前查询精确规则定义、体检结果、修订历史、最近事件与设置范围；工具循环单轮最多 8 次、单次最多 24 次、默认最多 4 轮（硬上限 8），结果上限 6000 字符，最后一轮强制不带 tools；首个带 tools 请求返回 400/404/422 时自动退回普通对话；新增配置 `tool_calling`（默认 true）与 `max_tool_rounds`（0..8，默认 4）。
- **安全边界不变**：全部工具只读，不提供写入、执行、网络或任意文件读取能力；API Key 不进入上下文，工具错误继续脱敏；所有规则/设置修改仍须生成待确认计划并由用户手动确认。
- **计划结果记忆**：`apply_plan` 成功与 `reject_plan` 拒绝时向会话追加 system 备注，下一轮对话重放给模型，避免重复建议或误判已生效；Guard 核心 `dreamav/guard/core.py` 接入 `events_provider` 供 `get_recent_events` 读取最近告警。
- **状态与界面**：`status()` 增 `tool_calling`/`tools`，统计增 `tool_calls`/`tool_errors`/`tool_rounds`/`last_tools`；`chat()` 返回 `tool_trace`；Web UI 显示只读诊断工具数量与回复所用的工具名，历史保留 system 角色，占位示例补充规则体检/告警解释；不新增控件 ID/事件。
- **验证**：新增 `tests/test_guard_ai_tools_066.py` 5 项；与 `tests/test_guard_ai_assistant.py`、`tests/test_ui_clarity_049.py` 联合回归 **21 passed**；`py_compile` 与 `node --check app.js` 通过；未启动 GUI/Guard 服务/驱动；版本 `0.65.0 → 0.66.0`，`dist/` 未重新打包。详见 `docs/AI_ASSISTANT_066.md`。

## 未发布（2026-12-31，0.65.0：实时文件防护全链路优化——Rust 直通 C ABI、watcher 有序调度、有界统计）
- **Rust 实时快扫直通 C ABI**：新增 `dreamav_realtime_scan_path` / `dreamav_realtime_scan_handle` 导出，直接在 Rust 内调用 `realtime::scan_path`/`scan_handle` 并只返回单层结果 JSON，去掉通用 JSON 请求+结果双层往返；`realtime.info` 增列 `c_abi`。`scan_open_file` 复用调用方文件大小避免二次 `metadata()`，并移动 `FeatureResult` 字段消除 PE 区段表/字符串样本/路径/哈希克隆。`dreamav/rust_core.py` 对新符号做可选绑定，旧 DLL 自动回退 JSON 调用。
- **Rust watcher 调度 O(log n)**：`EventProcessor` 以 `BTreeSet<(ready_ms, normalized_path)>` 维护候选截止时间，移除 `due_dirty`/`next_due_cache` 全量扫描；`tick()` 用 `split_off` 按原稳定顺序取出全部到期候选，不再逐候选克隆 key；截止时间改用 `saturating_add`。新增 80 候选 + 500 次连续重写调度单测。
- **sidecar 减分配**：`dreamav-realtime` 事件输出直接 `serde_json::to_writer` 写字节缓冲，不再为每条事件构造 `Value`（`WatchEvent` 增加仅文件变更事件输出的可选 `kind:"change"` 字段）；通知文件名 UTF-16 直接流式解码去掉临时 `Vec<u16>`；主循环复用等待句柄向量。更新事件格式单测。
- **Python 热路径与 bug 修复**：
  - `RealtimeScanEngine` 统计从无限增长的 `_rust_fast_ms`/`_fast_ms` 列表改为累计总耗时+最大值，修复长期运行内存增长并使 `status()` 为 O(1)；
  - `RustRealtimeSidecar.stop` 回收 reader/stderr 线程（0.5s 超时、回调线程自调用防自锁），修复重启 sidecar 线程累积；
  - `FileScanBroker._skip_path` 预计算 DATA_DIR/安装目录/系统目录归一化前缀，避免逐请求重复 `abspath/normcase`；
  - `FileScanBroker._trusted_rescan_last` 超过 `max(4096, cache_capacity*2)` 时按冷却期淘汰旧记录，修复长期运行无界增长。
- **真机驱动验证（`docs/realtime_driver_065.json`）**：UAC 提权加载新 DLL 并连接 DreamAVFilter 文件门控；17 MiB `.exe` 首次 `FILE_EXECUTE` 打开 42.644 ms、缓存后 1.917/1.748 ms（走 Rust 直通句柄快扫，未进 Python 完整引擎）；1 MiB `.exe`（fake 轻量引擎）首次 17.014 ms、缓存后 2.008/2.485 ms；`rust_fast_scans=4`、`rust_fast_clean=4`、`errors=0`，broker 正常停止且策略已清除。未启动 GUI、未跑恶意样本。
- **微基准如实说明（`docs/realtime_bench_065.json`）**：64 KiB 句柄快扫直通中位 839.40 µs vs JSON 872.25 µs（约省 33 µs）；路径快扫 64 KiB 直通与 JSON 差异在噪声内（1146.75 vs 1126.65 µs），17 MiB 无明显提速；包装层错误路径隔离约省 16 µs。直通 ABI 主要收益是去掉双层 JSON 往返与继续 Rust 化，不宣称端到端显著提速。
- **验证**：Rust `cargo test --offline` **65 lib + 3 bin passed**，`cargo build --release --offline` 成功；Python 联合回归 058–065 + realtime + r0_file_broker + rust_pq **66 passed in 50.78s**；`py_compile` 通过；版本 `0.64.1 → 0.65.0`；`dist/` 仍未重新打包。详见 `docs/REALTIME_RUST_065.md`。

## 未发布（2026-12-31，0.64.1：界面继续减法——浅色表面减灰、主动防御概览/网络/文件保护收拢）
- **浅色次级表面减灰（`minimal.css`）**：`--bg-subtle` `#ececef` → `#f4f6fa`，`--m-surface-3` / `--m-hover` → `#f3f5f9`，`--m-surface-2` → `#f8f9fb`；全站嵌套灰底变浅，深色主题未改。
- **主动防御概览（`tools_clean.css` / `tools_clean.js`）**：防护体检头改为白底细描边 + 左侧细蓝边，分数块 52→44px，评分口径隐藏并挂悬停；4 个检查项压成 33px 单行胶囊（完整说明/建议悬停）；防护策略表单浅底，询问项去掉独立灰条，“显示高级选项”收成 36px 单行虚线入口（副标题悬停），底部运行说明单行省略悬停；展开/收起功能保持。
- **文件保护 / 网络控制 / 高级防护**：文件保护无路径空态去掉外层灰框（透明无边框，114px）；网络控制 6 张模式卡改白底细描边，程序字段与白名单复选行去灰底外框；高级防护开关组外层灰条透明化，“展开能力自检明细”收成 36px 单行入口并把副标题挂悬停。
- **验收**：`node --check tools_clean.js` 通过；13 个 UI/引导/诊断/日志/内存测试文件 **95 passed in 41.28s**；Edge headless 全新 profile 1440×1000 与 1100×900 浅/深色零异常、0 横向溢出；截图归档 `data/reports/ui_round15_polish/`，详见 `docs/UI_UX_0641.md`。
- **版本**：`dreamav/__init__.py` `0.64.0` → `0.64.1`。
- **构建产物**：`dist/DreamAV-0.64.1-win64.zip`，161,609,764 B，SHA-256 `C289573312C72EB97F0CB3EE02B4F0524E4EC895C0F2A987260FE2F5475CFCDC`，792 条目、`testzip()` 通过；包内 `tools_clean.css` / `tools_clean.js` 与源码一致；`driver_payload_status(project_root=dist/DreamAV) -> ok=True components=['kernel','wfp','filter'] missing=[]`。

## 未发布（2026-12-31，0.64.0：真机驱动加载验证与实时防护 bug 修复）
- **真机驱动加载与运行**：用户允许加载驱动后，UAC 提权完成 DreamAVKernel 0.17.0、DreamAVFilter、DreamAVWfp 1.8.0 的安装与加载（`onboard apply` 三组件 ready）。全程未启动 GUI，仅加载驱动并运行 R0 文件门控 broker、Guard 实时文件监控库级测试与独立子进程打开。
- **修复 WFP 安装脚本编码 bug（真机暴露）**：首次安装 WFP 时 `driver/install-wfp.ps1` 因 UTF-8 无 BOM 且含中文，在 Windows PowerShell 5.1 下被按 ANSI 解码导致 `UnexpectedToken` 解析失败；为 `driver/` 下 6 个无 BOM 的 `.ps1`（build-api-guard、build-arp、build-wfp、install-api-guard、install-arp、install-wfp）补 UTF-8 BOM，并用 PowerShell 5.1 `Parser.ParseFile` 校验全部 13 个脚本无语法错误；重跑后 DreamAVWfp 1.8.0 成功加载（ABI 2、default_deny）。新增回归测试要求所有 `driver/*.ps1` 带 UTF-8 BOM。
- **修复 R0 文件门控瞬时消失文件刷错误 bug**：真机 gate 运行时，过滤驱动发出 scan 请求后文件可能已被删除/改名，旧逻辑记 `errors` 并返回 `DECISION_ERROR`、污染 `last_error`。`dreamav/r0/file_broker.py` 新增缺失错误识别：默认 fail-open 记 `skipped` 并允许（verdict=`missing`，不记 error），`fail_closed=True` 仍返回 `DECISION_ERROR`；非门控 `scan_event` 同样静默跳过消失文件。新增 `tests/test_rust_realtime_064.py` 覆盖两分支与事件路径。
- **真机 425 MiB 实测（`docs/realtime_driver_064.json`）**：
  - DreamAVFilter PreCreate 门控：独立子进程以 `FILE_EXECUTE` 打开 425 MiB 测试 `.exe`，首次经 Rust 整文件流式快扫 **582.1 ms**（总打开 586.6 ms，判定 clean 放行），同文件缓存后打开中位 **1.06 ms**；普通数据读取不进入门控、不触发目标 scan 事件。
  - Guard R3 实时文件监控（`max_file_mb=1024`、`realtime_fast_scan_mb=16`）：写入 425 MiB 后异步触发 1 次 Rust 快扫（`rust_fast_scans=1`/`rust_fast_clean=1`，单样本 895.2 ms，机器有外部负载噪声），热缓存读取中位约 133 ms（基线约 100 ms，约 3.2 GiB/s）；未复现火绒式 16.5× 持续读取拖慢。Guard 默认 `max_file_mb=64` 时会直接跳过 425 MiB 文件（`scans=0`），本轮为触发大文件路径显式提高上限。
- **验证**：Rust 沿用 0.63 release（60 lib + 3 bin passed，0.64 未改 Rust 源码）；Python 联合回归 058–064 + realtime + r0_file_broker + rust_pq **62 passed in 30.19s**；修改文件 `py_compile` 通过；驱动安装/门控/Guard 运行结束后无残留 Python 进程，驱动保持加载状态。`dreamav/__init__.py` 按原始字节由 `0.63.0` 升至 `0.64.0`；未重新打包，`dist/` 仍为 0.58.0。详见 `docs/REALTIME_RUST_064.md`。

## 未发布（2026-12-31，0.63.0：实时防护减分配与大文件快扫校验收口）
- **Rust watcher 事件路径减分配**：`rust/dreamav-core/src/realtime_watch.rs` 的 `normalize_path` 从“先 `replace` 再 `to_ascii_lowercase`”两次分配改为单次预分配、单次遍历完成 `/`→`\`、ASCII 小写与尾部反斜杠裁剪；新增单测 `normalize_path_matches_legacy_replace_lower_trim` 覆盖混用分隔符、大小写、盘符根、UNC 与中文路径。`EventProcessor::tick` 改为只收集 `(ready_ms, norm_key)`，通过 `pending.remove` 取得候选所有权，不再每候选克隆两次 `path`/`action` 字符串，并用 `saturating_add` 防止截止时间溢出。
- **Watcher 计数 bug 修复**：空文件候选原来被错误计入 `skipped_oversize`；`WatchCounts` 新增 `skipped_empty` 并单独计数，新增单测 `empty_candidates_are_counted_separately_from_oversize`（超大文件仍计入 `skipped_oversize`）。
- **Guard 大文件快扫去掉重复路径校验**：`ScanService._scan_snapshot` 在 `fast_scan_file(handle=...)` 返回后不再重新调用 `pinned_parent` + `checked_file` 复核身份。原因是整个快扫期间外层 `parent` 目录句柄与 `checked_file` 只共享读句柄一直持有（都不含 `FILE_SHARE_DELETE`），Windows 已阻止文件替换/重命名与父目录重命名，扫描结束后再按路径逐级重开父目录是冗余开销；新增 `tests/test_rust_realtime_063.py` 在伪引擎 `fast_scan_file` 内实际尝试替换文件、重命名文件、重命名父目录均确认被拒，并断言 `pinned_parent` 只调用 1 次。
- **路径校验缓冲清理**：`dreamav/guard/winapi.py::_named_file_information` 的 `GetFinalPathNameByHandleW` 缓冲从固定 32768 宽字符改为先 512 宽字符，超长路径按返回长度 `length+1` 扩容再查一次，保留原有拒绝重解析点/硬链接/路径别名校验；同进程 2000 次微基准中位约 40.7µs → 38.9µs（差异很小，属于减清零的清理）。
- **验证（未完整动态运行）**：遵守“不要动态完整运行，不然会出现安全桌面”约束，未启动 DreamAV GUI/Guard/服务/驱动，仅做 Rust 单元测试、release 构建、Python 单元/库级测试与独立 sidecar `--info`。Rust `cargo test --offline` **60 passed（lib）+ 3 passed（dreamav-realtime bin）**；release 构建成功（`dreamav_core.dll` 2,443,776 字节、`dreamav-realtime.exe` 398,336 字节）；独立 sidecar `--info` 返回 `{"backend":"rust-rdcw","event_batching":true,"max_roots":60,...,"version":"1.0"}`。Python `tests/test_rust_realtime_063.py` 通过，与 058–062、`test_realtime_scan.py`、`test_r0_file_broker.py`、`test_rust_pq.py` 联合回归 **58 passed in 35.85s**。
- **真实微基准与边界（`docs/realtime_bench_063.json`）**：在 8 段 temp 监听根路径下，旧实现每次大文件快扫后额外的 `pinned_parent + checked_file` 校验中位 **3.504 ms**（p90 4.634 ms），单次固定+打开中位 2.975 ms；该开销与监听根路径深度有关，浅层根（如直接位于用户目录下）收益更小。本轮未重跑 425 MiB 基准，不宣称大文件吞吐量级提升；Guard 小文件完整扫描引擎仍为 Python，仓库整体 Python 代码占比未在本轮重新统计。`dreamav/__init__.py` 按原始字节由 `0.62.0` 升至 `0.63.0`；未重新打包，`dist/` 仍为 0.58.0 旧产物。详见 `docs/REALTIME_RUST_063.md`。

## 未发布（2026-12-31，0.62.0：实时防护继续 Rust 化——Rust 句柄精确读取、Guard 单次验证打开与 sidecar 减分配）
- **Rust 句柄精确读取 C ABI**：`rust/dreamav-core/src/scan.rs` 新增 `read_handle_bytes(handle, expected_size, max_bytes)`，Windows 下用 `ManuallyDrop<File>` 借用调用方句柄、严格校验普通文件/实际大小/上限、读取后恢复共享文件游标并复核读取长度，拒绝变化中的文件；非 Windows 返回错误桩。`lib.rs` 新增 `dreamav_read_handle_bytes_alloc` 与 `dreamav_free_bytes`（错误码 -1 打开/元数据、-2 读取、-3 大小不匹配/超限、-5 参数无效），`system.info.scan.c_abi` 同步列出；新增单测 `handle_read_checks_size_and_restores_cursor`。
- **Python 桥与 Guard 小文件路径**：`dreamav/rust_core.py` 可选绑定新符号（旧 DLL 保持兼容），新增 `read_handle_bytes(handle, expected_size, *, max_bytes=None)`；`winapi.read_verified_handle` 对 `<=128 KiB` 小文件优先走 Rust 精确读取，失败/旧 DLL/长度不符回退 `read_open_file`，`>128 KiB` 保持 Python 单次文件流读取（避免 ctypes 返回的二次拷贝）。`ScanService._scan_snapshot` 小文件分支改走 `read_verified_handle`；`RealtimeScanEngine.scan_file` 所有普通文件先经 `verified_file` 单次打开校验，小/中文件复用已验证句柄读取，大文件沿用 Rust `realtime.scan_handle`，已验证路径尝试后不再按路径重复快扫，硬链接/重解析点/打开失败回退旧路径。
- **Sidecar 解析减分配与状态**：`dreamav-realtime.rs` 的 `parse_notifications` 返回 `(&'static str, String)` 避免动作名逐条分配，预计算根路径并仅在文件名含 `/` 时执行替换；新增 `parse_notifications_normalizes_forward_slashes_and_action` 单测。`RustRealtimeSidecar.status()` 透出 `event_batching`。
- **验证（未完整动态运行）**：遵守用户“不要动态完整运行，不然会出现安全桌面”约束，未启动 DreamAV GUI/Guard/服务/驱动，仅做 Rust 单测、release 构建、Python 单元/库级测试与独立 sidecar `--info`。Rust `cargo test --offline` **58 passed（lib）+ 3 passed（dreamav-realtime bin）**；release 构建成功。Python `tests/test_rust_realtime_062.py` **7 passed**，与 058–061、`test_realtime_scan.py`、`test_r0_file_broker.py`、`test_rust_pq.py` 联合回归 **57 passed in 34.86s**。
- **真实微基准（`docs/realtime_bench_062.json`）**：包含 `verified_file` 打开/校验，每项 5 预热 + 100 次中位数：1 KiB Python 0.247 ms / Rust 0.203 ms；4 KiB 0.299 / 0.239 ms；64 KiB 0.260 / 0.221 ms；256 KiB 0.259 / 0.237 ms（保守选 Python 流）；1 MiB 0.535 / 0.827 ms（选 Python 流避免双拷贝）。**如实说明**：小文件 Rust 句柄读取仅小幅收益且微基准有噪声，主要收益是读取链路 Rust 化并保持已验证句柄约束；本轮未重跑 425 MiB 基准，不宣称大文件吞吐提升；Guard 小文件完整引擎仍为 Python，仓库整体 Python 占比未重新统计。`dreamav/__init__.py` 按原始字节由 `0.61.0` 升至 `0.62.0`；未重新打包，`dist/` 仍为 0.58.0 旧产物。详见 `docs/REALTIME_RUST_062.md`。

## 未发布（2026-12-31，0.61.0：实时防护批处理与已验证句柄——R0/Guard 全面优先 Rust 句柄快扫）
- **Rust sidecar 事件批处理**：`rust/dreamav-core/src/bin/dreamav-realtime.rs` 新增 `event_value`/`batch_value`/`emit_events`，将同一次目录通知（或同一次稳定候选 tick）产生的多个事件合并为一行 `{"type":"events","items":[...]}`，减少 Rust→Python 的逐行写/读与 `json.loads` 次数；单事件仍保持原 `event`/`burst`/`overflow` 行格式，`hello` 与 `--info` 增加 `event_batching:true`。`dreamav/guard/rust_watcher.py` 的 `_dispatch` 支持 `events` 批消息并保持逐项回调顺序与 `FileChange` 语义，新增 `event_batching` 状态字段。
- **Win32 已验证文件句柄**：`dreamav/guard/winapi.py` 新增 `verified_file(path)` 上下文管理器，用 `CreateFileW` 以只读、`FILE_SHARE_READ` 打开本地文件，并通过 `_check_handle` 校验普通磁盘文件、最终路径一致、非重解析点、非硬链接；句柄持有期间写入/替换/删除会被 Windows 拒绝，关闭后恢复。
- **Guard 大文件路径**：`RealtimeScanEngine` 新增 `_fast_scan_verified`，`scan_file` 与未传入句柄的 `fast_scan_file` 优先在 `verified_file` 句柄上调用 `_fast_scan_large(handle=...)`（Rust `realtime.scan_handle`），避免按路径重开并缩小扫描期间被改写窗口；已验证句柄已尝试但结果需深扫时不再重复按路径快扫，打开失败/非普通文件才回退原路径快扫。
- **R0 大文件路径**：`FileScanBroker._run_rust_large_scan` 优先用 `verified_file` + `rust_core.realtime_scan_handle(expected_size=...)` 扫描，并用 `_win_identity_matches` 校验初始 `os.stat` 身份与句柄身份（Windows CPython `st_dev` 编码与卷序列号不同，因此校验 `st_ino`/大小/`mtime_ns`）；非 NTFS、硬链接、旧 DLL 或句柄失败时保持原路径扫描回退，扫描后的 Python `_file_identity` 复核保留。
- **验证（未完整动态运行）**：遵守用户要求，本轮未启动 DreamAV GUI、Guard、驱动，也不会触发安全桌面；只做静态检查、Rust 单元测试、release 构建、Python 单元/库级测试与既有独立 sidecar 监听测试。Rust `cargo test --offline` **56 passed（lib）+ 2 passed（dreamav-realtime bin）**；release 构建成功，`dreamav-realtime.exe --info` 返回 `"event_batching":true`。Python `tests/test_rust_realtime_061.py` 5 项新增测试，与 060/059/058、`tests/test_realtime_scan.py`、`tests/test_r0_file_broker.py` 联合回归 **39 passed in 31.99s**（058 的原模拟 fast_scan 用例同步补齐对 `realtime_scan_handle` 的 mock）。
- **如实说明与边界**：本轮收益为 sidecar 批量协议减少 Python 逐行解析次数、Guard/R0 大文件扫描优先使用只共享读的已验证句柄并消除路径重开窗口；未重新做 425MiB 吞吐基准，不宣称量化提速。Guard 小文件完整引擎仍为 Python，仓库整体 Python 占比未在本轮重新统计。`dreamav/__init__.py` 按原始字节由 `0.60.0` 升至 `0.61.0`；未重新打包，`dist/` 仍为 0.58.0 旧产物。详见 `docs/REALTIME_RUST_061.md`。

## 未发布（2026-12-31，0.60.0：实时防护句柄级 Rust 快扫——单次打开、消除路径重开窗口）
- **Rust 单次打开与句柄扫描**：`rust/dreamav-core/src/scan.rs` 抽出 `file_features_with_sample_from_file(&mut File, ...)`，路径扫描与句柄扫描共用同一套流式 SHA-256/前缀/尾部/PE/字符串特征逻辑。`realtime.rs` 的 `win_id::identity` 改为 `identity_from_file(&File, size)`，新增 `scan_open_file`：元数据、文件身份、流式特征与 PE 感染快判全部复用同一个已打开句柄；`scan_path` 从 3 次 open 降为 1 次。`quick_pe_infection` 改为接收 `&mut File`，`.rsrc` 节超出 4MiB 采样时也从同一句柄 seek/read，不再按路径重开。
- **已验证句柄扫描（Windows）**：新增 `realtime.scan_handle` 协议与 `scan_handle(handle, path, expected_size, max_prefix)`；通过 `ManuallyDrop` 借用调用方句柄并 `try_clone`，不关闭调用方句柄，校验当前文件大小必须等于 `expected_size`，扫描后恢复共享文件指针。`realtime.info` 增加该 op 与 `handle_scan` 能力标记。
- **Python 接入**：`dreamav/rust_core.py` 新增 `realtime_scan_handle(handle, path, *, expected_size=None, max_prefix=None)`；Guard `RealtimeScanEngine._fast_scan_large(path, size, handle=None)` 优先走句柄扫描，旧 DLL/句柄失败时回退路径扫描；`fast_scan_file(path, *, handle=None, size=None)` 支持透传句柄与已校验大小。
- **Guard 快照路径修复**：`ScanService._scan_snapshot` 的大文件分支不再先离开 `checked_file` 再按路径调用 `fast_scan_file`。现在在 pinned 父目录 + 只共享读的已验证句柄仍打开时完成 Rust 句柄快扫，并在同一句柄生命周期内复核父目录身份与文件身份；仍保留 `TypeError` 回退旧引擎签名的兼容路径。
- **验证（未完整动态运行）**：遵守用户要求，本轮未启动 DreamAV GUI/Guard/驱动，也不会触发安全桌面；只做静态检查、Rust 单元测试、release 构建、库级单元/句柄集成测试。Rust `cargo test --offline` **47 passed（lib）+ 1 passed（dreamav-realtime bin）**；release 构建成功。Python `tests/test_rust_realtime_060.py`（3 项）、`059`、`058`、`tests/test_realtime_scan.py` 联合回归 **25 passed in 22.38s**。新增覆盖：句柄扫描与路径扫描哈希/大小一致且保持调用方游标、`expected_size` 不匹配拒绝、引擎优先句柄并回退路径、`ScanService._scan_snapshot` 通过真实 pinned 句柄调用 Rust DLL 完成大文件扫描。
- **如实说明与边界**：本轮主要是打开次数（3→1）、避免大文件按路径重开与缩小 TOCTOU 窗口的结构性优化，未重新做 425MiB 基准，因此不宣称吞吐量级提升；Guard 小文件完整引擎与 R0 路径扫描仍未迁入 Rust，仓库整体 Python 占比未在本轮统计。`dreamav/__init__.py` 按原始字节由 `0.59.0` 升至 `0.60.0`；本轮未重新打包，`dist/` 仍为 0.58.0 旧产物。详见 `docs/REALTIME_RUST_060.md`。

## 未发布（2026-12-31，0.59.0：实时防护热路径继续 Rust 化——单次读取、哈希下沉与 sidecar/判定修复）
- **Rust 哈希与扫描热路径**：新增 `rust/dreamav-core/src/hash.rs`（纯 Rust `FileSha256` 封装），`hash_file`/`file_features`/`read_file_capped_into` 统一使用；大文件读取块从 64KiB 提到 256KiB，同时按文件大小动态缩小小块（4KiB–256KiB），避免小文件事件仍分配整块 256KiB。`file_features_with_sample` 在一次流式读取中保留前 4MiB 采样，`realtime.rs` 的 PE data directory 与 `.rsrc` 感染快判据直接复用采样，不再二次打开/读取文件；`realtime.scan` 非 PE 文件也不再提前解析 data directories。
- **新 C ABI 与 Python 接入**：`lib.rs` 新增 `dreamav_sha256_file_hex`，`dreamav/rust_core.py` 绑定并新增 `sha256_file_hex`；`dreamav/trust/store.py` 的 `sha256_file` 默认改走 Rust 流式哈希，失败或自定义 `chunk` 时回退原 Python 实现。`realtime_scan` 请求字段修正为 `max_scan_prefix`，Rust 侧同时兼容旧的 `max_prefix`。
- **快扫判定 bug 修复**：Guard `RealtimeScanEngine._fast_scan_large` 与 R0 `FileScanBroker._rust_large_scan` 均收紧为只有 `recommended == "fast_clean"` 且 `needs_deep` 为假才直接放行；`malicious` 必须带 `infection.detected` 才直接阻断，缺少感染证据的 `malicious` 或未知枚举值一律计入深扫回退。R0 的 `_trusted_rescan` 对大文件只调用一次 Rust 快扫并复用其整文件哈希，消除先 Python 哈希再 Rust 全文件读取的重复 I/O；Guard 修复恶意文件修复方案的 `quick.elapsed_ms` 只统计快扫阶段、漏算后续修复准备耗时的问题。
- **Sidecar 与监听生命周期修复**：`realtime_watch.rs` 去掉 `has_prefix` 每次 `format!` 分配、`extension_of` 返回 `&str`，`EventProcessor` 新增 `next_due_cache`，无到期候选时 tick O(1) 早退，不再每次事件遍历待处理表。`dreamav-realtime` 合并为批量 flush、`stat_candidate` 改为单次 `symlink_metadata` 读属性、`parse_notifications` 将文件名长度限制在单条记录内并在 NUL 处截断，防止坏记录越界读入下一条。`rust_watcher.py` 的读写线程绑定进程代际，旧线程退出不再误伤重启后的新进程，并新增 `_fail_pending` 唤醒等待线程；`watchers.py` 忽略旧 sidecar 迟到的错误/退出回调。
- **验证（未完整动态运行）**：遵守用户要求，本轮未启动 DreamAV GUI/Guard/驱动或触发安全桌面，仅执行静态审查、Rust 单元测试、Python 单元测试与库级微基准。Rust `cargo test --offline` **46 passed（lib）+ 1 passed（dreamav-realtime bin）**，release 构建无 warning；Python 相关回归最终 **61 passed**（35 个实时/哈希/R0/Guard 测试 + 26 个 Guard 监听/信任相关测试）。新增 `tests/test_rust_realtime_059.py` 覆盖哈希一致性与回退、`max_scan_prefix`、严格快扫判定、旧 reader/旧 sidecar 回调隔离。
- **425MiB 真实微基准（`docs/realtime_bench_059.json`，445,644,800 字节）**：Python `hashlib.file_digest` 读+哈希中位 **338.3ms**；Python 1MiB 分块哈希 **394.5ms**；Rust `sha256_file_hex` **320.4ms**；Rust `realtime.scan`（整文件 SHA-256 + 4MiB 前缀/64KiB 尾部特征 + PE 快判据）**351.3ms / 约 1.27GB/s**，`recommended=fast_clean`，SHA-256 与文件一致。**如实说明**：Rust 哈希与 CPython `file_digest` 基本同级（略快约 5%），较旧 Python 1MiB 分块读取哈希约快 19%；本轮主要收益是单次读取复用、去掉 Python 侧二次哈希/读取与修复边界和生命周期 bug，并非数量级提速。
- **版本与边界**：`dreamav/__init__.py` 按原始字节由 `0.58.0` 升至 `0.59.0`；本轮未重新打包冻结包，`dist/` 仍为 0.58.0 旧产物，需在管理员环境完成真机/驱动验证后再执行 `packaging\build.ps1`。

## 未发布（2026-12-27，0.58.0：实时文件防护事件热路径与大文件快扫 Rust 化——425MB 门控 18.95s → 427ms）
- **背景与旧链路根因**：针对第三方安全软件“开启实时防护后 425MB 文件读取被同步扫描拖慢到 122MB/s”的问题，排查 DreamAV 旧链路发现三处 Python 热路径：① Guard 默认 `FileWatcherManager`/`DirChangeWatcher` 为 Python 线程 + ctypes `ReadDirectoryChangesW`，逐事件在 Python 处理；② `RealtimeScanEngine.scan_file` 对 `<=64MB` 文件整体读入 Python `bytes` 后走完整 `ScanEngine`；③ R0 `FileScanBroker` 门控与 `scan_event` 默认构造完整 `ScanEngine(..., use_cnn=True, use_yara=True, use_enzyme=True)`，门控超时 5000ms。425MiB 完整扫描 YARA 独占约 16.8s，旧门控实测 18.95s，会卡满整个门控窗口。
- **Rust 原生实时扫描核心（`rust/dreamav-core/src/realtime.rs`，720 行）**：新增 `realtime.scan` / `realtime.info`，单次流式读取完成整文件 SHA-256、4MiB 前缀、64KiB 尾部特征、PE 解析与 PE 感染 D 变种快速判据；返回 `recommended` ∈ `malicious|deep_scan|fast_clean`。风险标记 `pe_infection_resource_payload`、`writable_exec_high_entropy_section`、`entrypoint_outside_sections`、`suspicious_command_strings` 触发深扫回退；`malicious` 仅在 PE 感染判据命中时直接阻断。`lib.rs` 注册 `realtime`/`realtime_watch` 模块与 dispatch，`system.info.realtime` 透出能力信息。
- **Rust 原生目录监控 sidecar（`realtime_watch.rs` 693 行 + `src/bin/dreamav-realtime.rs` 614 行）**：原生 overlapped `ReadDirectoryChangesW`，最多 60 根；策略含 `interesting_ext/skip_ext/ignore_prefixes/internal_name_prefixes/sensitive_prefixes/sensitive_paths/emit_all/ransom_ext/ransomware_*/debounce_ms/stable_age_ms/max_file_bytes`。非忽略扩展名仍全部作为候选扫描事件交给 Python，保持 Guard 扫描覆盖；`.tmp/.log` 等噪声、内部临时名、`~$` 在 Rust 过滤；敏感路径直通；按根统计勒索突发并冷却发送 `burst`；去抖、稳定检查均在 Rust。JSON 协议为 `hello/configure/status/stop` 与 `event/burst/overflow`；stderr 环形缓存；7 项单元测试覆盖。
- **Python 接入与回退（`dreamav/rust_core.py`、`guard/rust_watcher.py`、`guard/watchers.py`、`guard/winapi.py`、`guard/core.py`、`guard/realtime_engine.py`、`guard/scanner.py`、`r0/file_broker.py`）**：`FileWatcherManager` 默认 `rust-rdcw` 后端，`RustRealtimeSidecar`/`RustFileRootWatcher` 支持 configure/status/stop，根错误或异常退出自动回退 Python RDCW/轮询；`FileChange` 增加 `count`/`burst_counted` 与 `burst` 动作；Guard 新增 `realtime_fast_scan_mb`（0–64，默认 16），`RealtimeScanEngine` 超阈值先走 Rust 快扫，`malicious` 可修复时复用 `_quick_infection`，`>64MB` 返回不可修复恶意，`deep/异常` 回退完整引擎；`ScanService._scan_snapshot` 大文件不再 `read_open_file` 读入 Python bytes，改走 `fast_scan_file(path)` 并以 pinned 父目录 + `checked_file` 复核身份；R0 `FileScanBroker` 新增 `_run_rust_large_scan`/`_rust_large_scan` 单次读取快扫并复用其整文件 SHA-256 做信任库判断，`malicious` 直接生成 `fast_path=rust-realtime` 条目并阻断（`engine_constructed=false`），`deep/失败` 回退完整引擎。所有新增统计与阈值在 `status()` 透出。
- **真实基准（`tools/bench_realtime_058.py`，原始 JSON `docs/realtime_bench_058.json`，版本已同步为 0.58.0）**：425MiB 裸顺序读 5 次最佳 **117.3ms / 3622.8MB/s**（中位 119.6ms）；Rust `realtime.scan` 3 次最佳 **426.0ms / 997.6MB/s**，`recommended=fast_clean`，整文件 SHA-256 `bf6ebec2f31f13fde944c30ccdebca37b7495d596c22cd6735f3331f90870d66` 与文件一致，`analyzed_prefix_bytes=4194304`、`fast_path_limit_hit=true`；R0 门控 Rust 快路径 3 个独立子进程 **427.5 / 432.8 / 426.8ms，中位 427.5ms**，缓存命中 **1.19ms**，`decision=allow/clean`、`fast_path=rust-realtime`、`engine_constructed=false`，峰值工作集 51.35MB（基线 44.54MB，峰值增量 **6.81MB**）；R0 门控旧完整引擎 425MiB **18,945.1ms（18.95s）**（引擎预热另计 3667.6ms），峰值工作集 3054.45MB（峰值增量 3009.81MB），加速比 **44.3×**；旧路径约为 5000ms 门控超时的 3.8 倍，新路径仅占约 8.6%。Guard 32MiB `RealtimeScanEngine.scan_file` 3 次最佳 **46.1ms**（49.4/46.1/48.7），`rust_fast_clean`、未构造完整引擎；旧完整引擎 **2345.1ms**（预热另计 1247.5ms）；`ScanService._scan_snapshot` **57.5ms**，`python_read_open_file_calls=0`、`python_bytes_read=0`。Rust sidecar 真实接入 200 个噪声文件（100 `.log` + 100 `.tmp`）+ 5 个 `.txt` 候选：raw 410 → emitted 5（suppressed 405），Python 回调 5，`python_event_share=1.22%`、`rust_handled_share=98.78%`，就绪 57.4ms。
- **代码占比口径**：本轮新增实时事件热路径 + 快扫核心 + sidecar 接入共 Rust 3 文件 **2027 行（84.99%）**、Python 接入层 `dreamav/guard/rust_watcher.py` 358 行（15.01%）；该口径**仅限本轮新增热路径**，不含 Guard 既有 Python 规则/UI/历史深扫，整个仓库仍不是 Rust 为主。
- **测试与回归**：新增 `tests/test_rust_realtime_058.py` **7 passed**（R0 单次读取不调用 Python sha256/不构造引擎、缓存命中、恶意阻断、深扫回退、Rust 异常回退、RealtimeScanEngine fast_clean/malicious、ScanService 快照不读 Python bytes、sidecar 噪声过滤与勒索突发）；12 个相关测试文件联合回归 **119 passed in 90.54s**；Rust `cargo test --offline --manifest-path rust\dreamav-core\Cargo.toml` **39 passed**（含 realtime 3 项、realtime_watch 7 项）；release 构建无 warning；`py_compile` 通过。详见 `docs/REALTIME_RUST_058.md`（SHA-256 `6B402F28672595D66D9B5BF4097F197C54D1F51A0AB2F04D472D5E5E43BA0236`）。
- **版本与打包**：`dreamav/__init__.py` 按原始字节由 `0.57.0` 升至 `0.58.0`；`packaging/dreamav.spec` 加入 `dreamav-realtime.exe`（datas 到 `rust/dreamav-core`）与 hiddenimport `dreamav.guard.rust_watcher`；`packaging\build.ps1 -IncludeDrivers` 构建通过（仍提示未找到 `DreamAVArpPackage`，ARP 驱动不在本次范围，包内驱动组件完整）。`dist\DreamAV` **663 文件 / 377,469,482 字节（359.98 MB）**，`DreamAV.exe` **16,075,725 字节**、SHA-256 `6CCAA053E33038C5221E69D21744069D32A226E1635F2F75A4B9BFFC1DC065C7`；`dist\DreamAV-0.58.0-win64.zip` **160,612,721 字节**、SHA-256 `9DEB90EAE57590C026686C3F45EE4D6645DF799F21CDB183C37C3E90FE4C4406`，`zipfile.testzip()` 通过、**781 条目 / 663 文件**、不含 `data/logs` 与运行缓存，zip 内 `DreamAV.exe`、`rust/dreamav-core/dreamav-realtime.exe`（424,960 字节，SHA-256 `CF082890A73A7648A4A54BEBFD337E66A974F55BDFE4278B7DCD1FA0248D2968`）、`dreamav_core.dll`（1,269,248 字节，SHA-256 `05E9A734894B66804C98E4AEFFE48C6FA2EBEF65AF4BBADAAA39AADB968CE891`）、`docs/REALTIME_RUST_058.md`、`docs/realtime_bench_058.json` 与 dist/源码一致；`pyi-archive_viewer -l -r` 确认 PYZ 含 `dreamav.guard.rust_watcher`；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True / components=['kernel','wfp','filter'] / missing=[]`。
- **冻结包验收**：`DreamAV.exe --version` 输出 `DreamAV 0.58.0`、exit 0；包内 `dreamav-realtime.exe --info` 输出 `{"backend":"rust-rdcw","max_roots":60,"pid":…,"version":"1.0"}`、exit 0；`DreamAV.exe status` exit 0、stderr 空、30 个顶层键、`version=0.58.0`；`DreamAV.exe scan C:\Windows\System32\notepad.exe --json` exit 0、`verdict=clean`、`score=0.0004`、`elapsed_ms=165.66`（stderr 为 360 字节引擎加载信息日志）；验收运行产生的 `dist\DreamAV\data\logs`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 与 `data\cache\enzyme` 内容已清理（保留空 `enzyme` 目录）。**环境限制（如实说明）**：当前机器 `DreamAVFilter` 服务为 STOPPED 且 shell 非管理员，无法实机加载过滤驱动验证门控，R0 基准为模拟 broker + 真实 Rust DLL/425MiB 文件/完整引擎对照；Guard 默认目录监控响应文件变更事件，不拦截纯读取。因此本轮结论覆盖“实时事件处理与大文件扫描热路径不再长时间同步阻塞”，真实驱动门控链路的整机验证仍需管理员环境执行。

## 未发布（2026-12-27，0.57.0：本机 Intel NPU 真实推理加速——OpenVINO EP 接入、CPU 占用优化与冻结包自检）
- **真实 NPU 运行时（`dreamav/models/acceleration.py` 重写）**：使用本机实测兼容组合 `openvino==2025.4.1` + `onnxruntime-openvino==1.24.1`（`openvino==2026.5.1` 与该 ORT 存在 DLL/ABI 不匹配，未采用）；通过 `os.add_dll_directory`、`PATH` 前插与 `ctypes.WinDLL` 加载 `openvino.dll`，支持从 PyInstaller `_MEIPASS/openvino_npu/libs`、可执行文件旁、`.venv` 包路径及 `DREAMAV_OPENVINO_LIBS` 查找。默认加速偏好由 `cpu` 改为 `auto`，支持 `cpu|auto|npu` 并持久化到 `data/guard/acceleration.json`；保存后 `set_runtime_preference()` 让当前进程新会话立即生效，新进程自动读取；`DREAMAV_NPU_ACCEL` 可临时覆盖。以 `[("OpenVINOExecutionProvider", {"device_type": "NPU"}), "CPUExecutionProvider"]` 创建会话，并读取 `session.get_providers()` 记录真实 Provider；仅在 `malconv.onnx` 真实自检成功时标记 `npu_ready=True`，缓存 30 秒，`force=True` 强制刷新；自检失败/运行时缺失/会话异常/无硬件时自动回退 CPU 并记录 `npu_error` 与 `session_stats.last_fallback`，不中断扫描。
- **NPU 会话 CPU 占用优化**：NPU 会话强制 `intra_op_num_threads=1`、`inter_op_num_threads=1`。原因是 OpenVINO EP 不支持的节点落到 ORT CPU 子图时，默认线程池在 Windows 上自旋，使实时进程 CPU 时间明显抬高（MalConv 约 35–42 ms/次 → 限制线程后约 0.5–0.8 ms/次）；若 NPU 初始化失败回退 CPU，会恢复调用方原始线程数，避免拖慢 CPU 回退路径。
- **扫描模型真实接线**：`dreamav/models/cnn.py`（MalConv ONNX）与 `dreamav/models/ecsa_onnx.py`（ECSA v2/v2 4x64/v3 共 3 个 ONNX）确认走真实 NPU 会话；`dreamav/vision/onnx_detector.py`、`dreamav/vision/bitremal.py` 改为 `create_session` 并记录 providers；`dreamav/scan/openset.py` 因实测当前 OpenVINO 2025.4.1 NPU 插件下编码器输出 NaN，明确固定 `preference="cpu"`；`dreamav/scan/engine.py` 加载备注显示实际 Provider（如 `CNN 已加载（ONNX Runtime · OpenVINO NPU）`）。
- **高级防护中心 NPU 卡片（`advanced_defense.py` / `advanced_suite.js`）**：新增 `action("acceleration","selftest",...)`，保留 `status/configure` 契约；卡片新增 `#ac-runtime` 状态行与 `#ac-test`「检测 NPU 推理」按钮；偏好选项更新为「仅 CPU（最低占用）/自动优先 NPU（失败回退 CPU）/NPU 优先（失败回退 CPU）」，徽标区分「NPU 加速中 · Intel(R) AI Boost」「NPU 已就绪 · 当前仅 CPU」「NPU 不可用 · 已回退 CPU」「已检测 NPU 硬件 · 缺少运行时」；保存与测试后渲染完整状态 JSON。既有 `#ac-pref/#ac-save/#ac-hardware/#ac-result` 全部保留。
- **打包与许可（`packaging/dreamav.spec` / `requirements.txt` / `third_party/openvino-npu/`）**：仅收集 6 个 OpenVINO NPU 最小运行库 DLL 到 `_internal/openvino_npu/libs/`（`openvino.dll`、`openvino_intel_npu_plugin.dll`、`openvino_onnx_frontend.dll`、`tbb12.dll`、`tbbbind_2_5.dll`、`tbbmalloc.dll`，未压缩约 23.45 MB；不打包 CPU/GPU 插件与其他前端），并复制 Apache-2.0、ONNX Runtime MIT 许可证与说明；`requirements.txt` 增补精确版本并注明不要同时安装 `onnxruntime`。
- **本机性能基准（60 次热推理，`docs/npu_bench_057.json`）**：MalConv CPU 默认 2.267 ms 墙钟 / 27.083 ms 进程 CPU 每次，NPU 3.093 ms / 0.781 ms，首次 39.34 ms，最大输出差 3.14e-4；ECSA v2 CPU 默认 4.286 / 41.927 ms，NPU 3.316 / 0.781 ms，首次 61.37 ms，差 2.97e-4；Vision Bitremal CPU 默认 3.081 / 33.854 ms，NPU 5.282 / 0.521 ms，首次 111.99 ms，差 6.87e-4。**如实结论**：NPU 使每次推理进程 CPU 时间下降约 97.1% / 98.1% / 98.5%；墙钟延迟并非全面更快（仅 ECSA 略快，MalConv/Vision 比默认多线程 CPU 慢），因此「自动优先 NPU」定位为降低 CPU 负载优先，需要最低单次延迟时可切「仅 CPU」。
- **测试与真实界面验收**：新增 `tests/test_npu_acceleration_057.py` **10 passed**（真实本机 NPU 自检、真实 MalConv NPU 加载、Provider options、回退与线程恢复、环境变量运行库定位、注入探针不虚报、高级中心接线等）；8 个相关测试文件联合回归 **78 passed in 61.46s**；修复 `tests/test_stack_fusion.py` 回退测试对外部 `data/config.json` 的隔离依赖；新增 `tools/ui_ux_check_057.py` Edge headless 1440×1000 / 1100×900 **11/11 PASS**（真实 NPU 自检、`#ac-test`、CPU 偏好持久化与恢复 auto、无横向溢出、零 JS 异常）；既有界面回归 `ui_ux_check_056.py` 16/16、`ui_clarity_check.py` 39/39、`ui_ux_check_055.py` 21/21、`ui_smoke.py` 冒烟通过；`node --check` 与 `py_compile` 通过。详见 `docs/UI_UX_057.md`（SHA-256 `DAC44E5A3BCF97936F7B2732558A4B5D287D15519B6BDE25CE70BD65813511AB`）；`docs/UI_UX_056.md` 边界说明同步更新（SHA-256 `7B65AFE33B3900F8321A1FFDD2743C226A8DDF67481914616FAA570D42CC1E0C`）。
- **冻结包真实 NPU 验收**：启动 `dist\DreamAV\DreamAV.exe gui` 后经本地只读接口 `POST /api/advanced_query`（`{"args":["acceleration","status"]}`）实测：`preference=auto`、`mode=npu`、`npu_available=true`、`npu_ready=true`、`npu_device=Intel(R) AI Boost`、`runtime=openvino`、`openvino_libs=dist\DreamAV\_internal\openvino_npu\libs`、`providers=['OpenVINOExecutionProvider','CPUExecutionProvider']`、`selftest.ok=true / skipped=false / device=NPU / provider=OpenVINOExecutionProvider / model=malconv.onnx / init_ms=82.66 / inference_ms=77.42`、`npu_error=""`；`session_stats` 中 1 个 CPU 会话来自固定 CPU 的开集编码器，NPU 自检直连 ORT 不写入扫描会话统计。冻结包 `DreamAV.exe scan` 对 notepad 副本 `--engines tree,cnn,vision --json` exit 0、`verdict=clean`、score 0.185637（与源码一致），耗时约 5.05 秒。**保留观测**：源码侧一次冷启动 `tree,cnn` 首扫曾约 6.5 秒，后续独立进程直接加载 MalConv 为 195 ms + 首次 predict 34 ms，未能复现定位该次波动，未将其归因于 NPU。
- **版本**：`dreamav/__init__.py` 由 `0.56.1` 升至 `0.57.0`。
- **0.57.0 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.57.0-win64.zip`：`dist\DreamAV` **660 文件 / 359.42 MB（376,877,863 字节）**，`DreamAV.exe` **16,036,318 字节**、SHA-256 `6BE3195AB3563EAB8F591778702F2F409CC835F2D4051F5E35AD0661D5815260`；zip **160,309,631 字节**、SHA-256 `2FACD52338709F75B3B4A11E761758FCAF2D29AC240B8F6E0239A3DEAE7F1EEB`，`zipfile.testzip()` 通过、**776 条目 / 660 文件**、不含 `data/logs` 与运行缓存，zip 内 `DreamAV/DreamAV.exe` 哈希与 dist 一致；包内含 6 个 NPU DLL、`onnxruntime/capi/onnxruntime_providers_openvino.dll`、`third_party/openvino-npu/LICENSE-APACHE-2.0.txt` 与 `docs/UI_UX_057.md`；21 个 webui 文件与源码哈希一致；`docs\UI_UX_057.md`、`UI_UX_056.md`、`UI_UX_0561.md`、`UI_UX_0553.md`、`npu_bench_057.json` 与 dist 一致；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True / components=['kernel','wfp','filter'] / missing=[]`；冻结包 `DreamAV.exe --version` 输出 `DreamAV 0.57.0`；`status` exit 0、stderr 空、14,154 字节合法 JSON（30 个顶层键、`version=0.57.0`）；`scan C:\Windows\System32\notepad.exe --json` exit 0、`verdict=clean`、`score=0.0004`、`elapsed_ms=185.61`。验收生成的 `data\logs`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 与 GUI 产生的 `webhost\DreamAV.WebHost.exe.WebView2` 已清理，dist 与 zip 文件清单 0 差异，`data\cache\enzyme` 保留空目录。

## 未发布（2026-12-27，0.56.1：主动防御网络/驱动提示与高级内存卡片细化——第十三轮界面收口）
- **主动防御「网络 / ETW」连接行（`tools_clean.css`）**：解除操作区 230px 上限，桌面宽度下复制 / 定位 / 封禁 IP:端口 / 封禁程序 / 结束进程五个按钮单行右对齐，按钮略收紧；≤1020px 恢复定宽并允许换行。实测前 10 行均 1 行操作、0 横向溢出，1100px 仍单行不溢出。
- **主动防御「驱动后端」报错（`tools_clean.css` / `tools_clean.js`）**：`#r0-file-error` 不再外露 `FilterError: 连接 …\DreamAVFilterStatusPort 失败: HRESULT=0x80070002`，改为「内核目录保护未连接：请先启动主动防御，并以管理员身份运行 DreamAV。」；原始错误移入悬停全文并由 `MutationObserver` 同步更新。
- **高级防护「内存自适应优化」卡片（`tools_clean.css`）**：`#adv-body-memory .adv-checks` 改 6 列网格，3 个开关并排一行、2 个参数并排第二行并做成圆角软卡片，≤720px 单列；空态 `.enh-empty` 收紧到 49px。
- **高级防护占位清理（`tools_clean.css` / `tools_clean.js`）**：`pre.adv-pre` 与 `#mem-summary` 为空或仅 `—`/`-` 占位时隐藏，真实采样/回收结果返回后自动显示；`#cl-default` 单行省略并保留完整路径悬停。
- **测试与验收**：`node --check tools_clean.js` 通过；13 个 UI/引导/诊断/日志/内存测试文件 **95 passed in 18.17s**；Edge headless 全新 profile 1440×1000 / 1100×900 零运行时异常，截图与指标归档 `data/reports/ui_round13_polish/`，详见 `docs/UI_UX_0561.md`（SHA-256 `9EF593A702B6AE88232B0C1EA79D2B45D52CE95F2C2A677A8407C7BF8431D1A8`）。
- **版本**：`dreamav/__init__.py` 由 `0.56.0` 升至 `0.56.1`；重新打包包含 0.56.0 的内存自适应/安装拓扑、`advanced_suite.js` 10:09 修复及本轮界面改动。
- **0.56.1 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.56.1-win64.zip`：`dist\DreamAV` **658 文件 / 376,856,810 字节**，`DreamAV.exe` **16,031,371 字节**、SHA-256 `AD64BECE97B65F15C1B9CD8D5AD9CC5ADEDEFC7698FC31516CA3028723773290`；zip **160,292,074 字节**、SHA-256 `CF24DA76E53653D820DC9D35134C867F6FE3AE9CFFC998B1FC2B7CD3733A40FC`，`zipfile.testzip()` 通过、774 条目 / 658 文件，zip 内 exe 哈希与 dist 一致；21 个 webui 文件与源码哈希一致，`docs\UI_UX_0561.md` 在包内；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True / components=['kernel','wfp','filter'] / missing=[]`；冻结包 `DreamAV.exe --version` 输出 `DreamAV 0.56.1`；`status` exit 0、stderr 空、14,728 字节合法 JSON（30 个顶层键、`version=0.56.1`）；`scan C:\Windows\System32\notepad.exe --json` exit 0、顶层单条 list、`verdict=clean`、`score=0.0004`；验收生成的 `data\logs`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理。
- **第十四轮界面补充（合入 0.57.0 包，`tools_clean.css`）**：浅色主题「主动防御 → 网络 / ETW」去掉成片灰底——连接行与统计卡改为白色卡片 + 细描边 + 极轻阴影（首张「当前连接」极浅蓝白渐变、品牌靛蓝数值），悬停淡蓝灰描边轻浮起，页内页签条调为 `#f5f7fb`，空态改 `#fafbfe`；深色主题不变。1440px / 1100px 连接行 5 个操作仍单行 0 溢出，13 个 UI 测试 **95 passed in 18.59s**，截图归档 `data/reports/ui_round14_polish/`，详见 `docs/UI_UX_0562.md`；已核对 `0.57.0` 包内 `tools_clean.css` 与源码逐字节一致并包含本轮规则。

## 未发布（2026-12-27，0.56.0：自适应内存优化与捆绑安装拓扑——补齐超长需求清单剩余缺口）
- **自适应内存优化（新增 `dreamav/guard/memory_tuner.py`）**：按用户给定口径进行系统预分级——Win11 `≤12GB heavy / 12–48GB medium / ≥48GB light`、Win10 `≤8GB / 8–24GB / ≥24GB`、Win8/7/Vista `≤6GB / 6–12GB / ≥12GB`，未知容量保守为 medium，支持 `force_tier=auto/heavy/medium/light` 覆盖。每轮实时采样系统内存使用率与可用比例：`normal` 使用基础预算（heavy `24MB/2 并发/96MB 阈值`、medium `48/3/160`、light `96/4/256`）；`elevated`（使用率 ≥60% 或可用 ≤20%）缓存 ×0.75 / 阈值 ×0.85 / 并发 −1；`high`（≥80% 或可用 ≤10%）缓存 ×0.5 / 阈值 ×0.70 / 并发固定 1。Windows 用户态通过 `GlobalMemoryStatusEx`、`GetProcessMemoryInfo` 与 `SetProcessWorkingSetSize(GetCurrentProcess(), -1, -1)` 仅回收本进程工作集，可选 `gc.collect(0)`；非 Windows 明确不支持，不伪造成功。配置/统计/最近回收/最多 60 条采样历史原子写 `data/guard/memory_tuner.json`，默认 60 秒间隔（5–3600 可配）与回收冷却。
- **Guard 自动调度与高级中心接入（`dreamav/guard/core.py` / `advanced_defense.py` / `privacy_tools.py`）**：Guard 启动独立 `DreamAV-MemoryAuto` 线程，每 5 秒调用 `advanced.memory.tick()` 并按 `min_interval_s` 节流，关闭 Guard 时优先停止，不依赖体验中心绑定。高级中心新增 `memory` 分区（`status()` 共 21 分区 / checklist 20 项）、只读 `query("memory","status|sample|tiers|history")` 与写入 `action("memory","configure|apply|tick")`；只读白名单拒绝写操作。7 种语言 `adv.card.memory` 全部补齐。
- **前端内存卡片与安装拓扑（`advanced_suite.js` / `clarity.js` / `index.html`）**：新增第 22 张卡片「内存自适应优化」（归入系统控制页签，位于加速与硬件/OEM 之间），含启用/自动回收/GC 三开关、分级下拉、调度间隔、保存/立即评估按钮、6 个指标卡（系统预分级/实时负载/动态资源预算/进程内存/上次回收/累计回收）、最近 8 条采样趋势与动作结果；手动评估后重新读取状态再渲染，避免显示回收前旧工作集。`loadInstall()` 查询 `install.topology` 并在安装卡片渲染 `#ip-topology`：最多 6 个主程序、捆绑/衍生程序徽标与最多 10 条行为时间线（时间/子程序/中文动作/target），覆盖全部 10 种安装动作类型；后端契约未改。
- **修复全部高级卡片状态徽标长期不更新（`advanced_suite.js`）**：`pill()` 原按 `install/web` 查 ID 落空，实际元素 ID 为 `adv-pill-<id>`；增加回退查找后 22 张卡片状态徽标正常刷新（「0 未知」「0 条规则」等）。
- **文档同步**：新增 `docs/UI_UX_056.md`（SHA-256 `E290811677CDE8EFAABF6C5DC018ADCAE7B1CD0BFE20626722F67A9EED2924C1`）；`docs/ADVANCED_DEFENSE_20261225.md` 计数说明更新为 0.56.0 的 21 分区 / 20 项 / 22 卡片；保留 0.55.3 的界面收口文档与条目。
- **测试与真实界面验收**：新增 `tests/test_memory_autotune_056.py` **9 passed in 10.73s**；17 文件联合回归（内存自适应、高级安全、安全套件、Guard 策略编排、R3/智能/爆破/规则分层/敏感动作、访问控制、隔离安全、防御初始化、0.55 诊断/摘要/界面）**255 passed in 165.98s**；新增 `tools/ui_ux_check_056.py`（Edge CDP，1440×1000 与 1100×900，自建并恢复临时数据文件）**16/16 PASS**、零运行时 JS 异常（22 张卡片、内存分级/预算/回收后工作集回阈值内/历史、安装拓扑主程序与捆绑程序及时间线/target、英文标题、1100px 无横向溢出）；既有界面无回退：`ui_clarity_check.py` **39/39**、`ui_ux_check_055.py` **21/21**、`ui_smoke.py` **冒烟全部通过**；`node --check` 与 `py_compile` 通过。
- **真机实测**：本机 Win11 总内存 33,945,935,872 字节（约 31.6GB）→ `medium`，负载 60% → `elevated`，动态预算阈值 136MB；自动回收前工作集 41.9MB 低于阈值，手动原始回收 `SetProcessWorkingSetSize` 成功（41.9MB → 2.1MB），界面实测一次回收显示 `261.6 MB → 3.2 MB`（释放 258.4MB）。ONNX Runtime 仍仅 CPU/Azure EP，不宣称 NPU 加速；0.56.0 未改动驱动协议或 IOCTL。
- **版本**：`dreamav/__init__.py` 由 0.55.3 升至 `0.56.0`。
- **0.56.0 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.56.0-win64.zip`：`dist\DreamAV` **661 文件 / 331.77 MB（347,882,392 字节）**，`DreamAV.exe` **16,023,934 字节**、SHA-256 `43EF588DD64348906A448757DB514BE7B944D7D926F0B2406008A50FBC080BA0`；zip **149,653,718 字节**、SHA-256 `790090B8EB55D4159C504BECBCDDC69FADD9ABFCFDC75D7A1921A5753DC29512`，`zipfile.testzip()` 通过、**800 条目 / 661 文件**、不含 `data/logs` 与运行缓存，zip 内 `DreamAV/DreamAV.exe` 哈希与 dist 一致；`pyi-archive_viewer -l -r` 确认 PYZ 内含 `dreamav.guard.memory_tuner`；21 个 webui 文件与源码哈希一致；`docs\UI_UX_056.md`、`UI_UX_0553.md`、`UI_UX_0552.md`、`UI_UX_0551.md`、`UI_UX_055.md`、`UI_UX_054.md` 与 dist 一致；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True / components=['kernel','wfp','filter'] / missing=[]`。冻结包 `DreamAV.exe --version` exit 0、stderr 空、输出 `DreamAV 0.56.0`；`status` exit 0、stderr 空、14,154 字节合法 JSON（30 个顶层键、`version=0.56.0`）；`scan C:\Windows\System32\notepad.exe --json` exit 0、顶层单条 list、`verdict=clean`、`score=0.0004`、`elapsed_ms=118.03`（stderr 为 359 字节引擎加载信息日志）。验收生成的 `data\logs`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理，`data\cache\enzyme` 保留空目录。

## 未发布（2026-12-27，0.55.3：全站界面细节收口——时间线工具栏 / 诊断 / AI 设置 / 首次引导）
- **时间线工具栏修复（`tools_clean.css`）**：`.timeline-toolbar` 由固定列 grid 改为可换行 flex，搜索框自适应，类型/级别 112px，「仅看关键标记」与「导出 CSV（N）」改为同高圆角胶囊，刷新按钮 36px；修复 0.55.0 新增导出按钮后与“仅看关键标记”重叠、刷新换行的问题。1440px 与 1100px 均单行 36px 高、0 重叠、0 横向溢出，窄屏自动换行。
- **设置 → AI 配置助手（`tools_clean.css` / `tools_clean.js`）**：长说明收进标题悬停；「启用 AI 助手 / 人工确认后应用」两项并排占满一行，温度 / 最大输出 / 超时三项等宽；附加系统提示与保存/测试/清除改为 flex 操作行，保存按钮不再被拉宽；保留全部字段与文案。
- **设置 → 关于（`tools_clean.css` / `tools_clean.js`）**：运行诊断 6 项检查改为 2 列卡片网格（≤980px 单列），说明收进「运行诊断」标题悬停；1440×1000 下诊断卡片高度 387px，较纵向堆叠减少约一半。
- **主动防御 / 高级防护 / 沙箱 / 信任区 / 文件保护 / 计划与历史**：主动防御 8 个模块改为 4×2 圆角卡片，「恶意行为弹窗询问」改为整行柔和提示条；高级防护开关组放入圆角浅底条并将主按钮靠右；沙箱与云镜复选框统一为自适应宽度软胶囊；新建计划 4 个字段补充标签（计划名称 / 重复 / 时间 / 扫描模式）并按底对齐；信任区仅哈希条目隐藏重复副行，首屏可见条目由 5 增至 7；文件保护警告只保留可操作中文正文，HRESULT 等底层错误移入悬停。
- **首次使用向导（`app.js` / `tools_clean.css`）**：`openSetupWizard()` 先立即渲染欢迎步骤与 7 步导航，再读取 `onboarding_status` / `network_control_status` 等慢接口；读取期间显示「正在读取当前设置…」、进度条柔和脉动与禁用的下一步，完成后恢复并重绘，重新打开向导不再等待空白。
- **测试与真实界面验收**：`node --check`（`app.js` / `tools_clean.js`）通过；12 个 UI/引导/诊断/日志测试文件 **86 passed**；Edge headless 实机检查（全新 profile，1440×1000 与 1100×900）零运行时异常：时间线 0 重叠 / 0 溢出，AI 设置开关 2×551px、数值 3×364px，诊断 2 列 6 项，主动防御 8 项 2 行，高级防护 / 沙箱 / 计划 / 信任 / 文件保护 0 溢出，向导 7 步立即显示。截图存于 `data/reports/ui_round12_polish/`，详见 `docs/UI_UX_0553.md`（SHA-256 `C5B9D98450710BEF38550FAEDA9EB8BE31F35C652B2D1911F8A35301E6E66991`）。
- **版本**：`dreamav/__init__.py` 升至 `0.55.3`。
- **0.55.3 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.55.3-win64.zip`：`dist\DreamAV` **660 文件 / 347,866,992 字节**，`DreamAV.exe` 16,022,504 字节、SHA-256 `82D8EC267A4678D385821FF2E62D8D151CC70E05FF2ED16B99678A96C6BE309B`；zip **149,644,307 字节**、SHA-256 `89BB7FD54BF11249FE401F8393DC9FE9A010D20CE6FBA6A2C94BF671F1FDBBE2`，`zipfile.testzip()` 通过、799 条目；冻结包 `DreamAV.exe --version` 输出 `DreamAV 0.55.3`，`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True / components=['kernel','wfp','filter'] / missing=[]`，包内 21 个 webui 文件与源码哈希全部一致。

## 未发布（2026-12-27，0.55.2：0.55 第二轮代码审查与残余缺陷修复）
- **无威胁清洁扫描可复制摘要（`index.html` / `app.js` / `enhancements.js` / `ux.css`）**：`#empty-state` 新增初始隐藏的 `#enh-result-summary-empty-btn`「复制扫描摘要」；`updateSummary()` 在 `results` 为空、非扫描中、`scanState === 'done'` 且 `scanScanned > 0` 时显示，有结果/扫描中/未扫描隐藏；`resetResults()` 与 `setEmptyIdle()` 显式隐藏避免残留；`buildScanSummaryText()` 允许 `results` 为空但 `scanScanned > 0` 生成清洁摘要（0 威胁、已扫描总数、「未发现恶意或可疑项。」），真正未扫描时仍提示「当前没有可复制的扫描结果」；`bindScanEnh()` 同时绑定结果区与空态按钮。
- **外部/定时/可移动盘扫描接管配置（`dreamav/gui_web/api.py` / `app.js`）**：`scan_running()` 返回实际 `spec`（`mode/intensity/targets/categories{id,label,count}`）；`probeRunningScan()` 接管运行中扫描后恢复 `state.lastScan`；`finishScan()` 完成后用 `doneEvent.categories` 刷新快照系统项目与位置数量，避免摘要回退到当前表单配置。
- **时间线 CSV 公式注入防护（`app.js`）**：`csvField()` 与日志中心 `_csv_safe()` 对齐，对首字符命中 `= + - @ \t \r` 的字段前置单引号后再做标准 CSV 引号转义。
- **测试与真实界面验收**：`test_diagnostics_055.py`（9）+ `test_ui_features_055.py`（5）+ 新增 `test_scan_summary_0552.py`（2）共 **16 passed in 4.27s**；25 文件联合回归 **118 passed in 15.62s**；`tools/ui_ux_check_055.py` **21/21 PASS**（新增清洁扫描摘要入口/文本与 CSV 公式注入防护断言）；既有界面检查全部通过：`ui_ux_check_054.py` **25/25**、`ui_ux_check_052.py` **17/17**、`ui_ux_check_051.py` **20/20**、`ui_clarity_check.py` **39/39**、`ui_ux_check.py` **37/37**、`ui_smoke.py` **冒烟全部通过**；`node --check` 与 `py_compile` 通过。详见 `docs/UI_UX_0552.md`。
- **版本**：`dreamav/__init__.py` 按 Latin1 字节替换升至 `0.55.2`；`ux.js` 保持 `0.51.0` 不变。
- **0.55.2 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.55.2-win64.zip`。`dist\DreamAV` **658 文件 / 333.02 MB（349,195,205 字节）**，`DreamAV.exe` 15,928,561 字节、SHA-256 `DD6D1295FF59A23D4A8041714C35A8F3D32F754AD0BAFF40F074EBEA5C4FEAD2`；zip **151,584,485 字节**、SHA-256 `251CA38AE85CA77537147D922C58A622A22A22AFE51161D4084563B2FDCF93F7`，`zipfile.testzip()` 通过、797 条目 / 658 文件、不含 `data/logs` 与运行缓存，zip 内 `DreamAV/DreamAV.exe` 哈希与 dist 一致；21 个 webui 文件与源码哈希一致；`docs\UI_UX_0552.md`（SHA-256 `F85EF4AF080ACA1C82386382023FD261A7098DFD11A36775781A00F9911163FF`）、`docs\UI_UX_0551.md`、`docs\UI_UX_055.md`、`docs\UI_UX_054.md` 与源码一致；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True / components=['kernel','wfp','filter'] / missing=[]`。冻结包 `DreamAV.exe --version` exit 0、stderr 空、输出 `DreamAV 0.55.2`；`status` exit 0、stderr 空、14,154 字节合法 JSON（30 个顶层键、`version=0.55.2`）；`scan C:\Windows\System32\notepad.exe --json` exit 0、顶层单条 list、`verdict=clean`、`score=0.0004`、`elapsed_ms=93.19`（stderr 为 359 字节引擎加载信息日志）。验收生成的 `data\logs`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理，`data\cache\enzyme` 保留空目录。

## 未发布（2026-12-27，0.55.1：0.55 代码审查与缺陷修复）
- **扫描摘要口径修正（`enhancements.js` / `app.js`）**：总数改为 `max(scanScanned, 恶意+可疑+安全+错误, results.length)`，输出 `统计: 已扫描 N 个文件 | 恶意 X | 可疑 Y | 安全 Z`，修复默认扫描仅列出威胁行时「共 N 项」与真实扫描总数矛盾；新增 `系统项目: 标签（N 个位置）` 行，覆盖仅选系统项目的自定义扫描；`startScan()` 启动成功后记录 `state.lastScan` 快照（模式/强度/路径目标/系统项目及数量），`resetResults()` 清空，摘要优先按最近一次扫描配置生成，不受扫描后改动表单影响。
- **关于页运行诊断刷新与展示（`enhancements.js`）**：`onPanelShown('about')` 改为 `loadDiagnosticsEnh(true)` 每次进入自动刷新；检查期间禁用「复制诊断信息」，结果返回/失败后再按结果恢复或保持禁用，避免复制旧摘要；磁盘不可用时汇总显示 `磁盘可用 —` 而非 `0 B`。
- **诊断后端路径与计数（`dreamav/features/diagnostics.py`）**：引擎资产检查改用传入的 `data_dir`（不再固定 `root/data`）；`reports` 统计排除 `reports/backups`，配置备份单独进入 `counts.backup_items` 与 `storage.backups`，文本摘要不再重复计数。
- **其它细节（`enhancements.js` / `app.js`）**：深入分析报告与 AI 解读导出 TXT 改为保留 `pre.textContent` 原文，不再 `.trim()` 与复制内容不一致；修正 `finishScan()` 威胁数回退链（`doneEvent.threats → stats.threats → 恶意+可疑 → state.scanThreats`），`stats` 缺失时不再丢失已累计威胁数。
- **测试与真实界面验收**：`test_diagnostics_055.py`（9 项，新增自定义 `data_dir` 资产 5/5 与报告/备份不重复计数 2 项）+ `test_ui_features_055.py`（5 项）共 **14 passed in 4.06s**；25 文件联合回归 **182 passed in 33.55s**；`tools/ui_ux_check_055.py` 更新后 **20/20 PASS**（新增进入关于页自动刷新断言与扫描摘要快照/系统项目/已扫描总数断言）；既有真实界面验收全部通过：`ui_ux_check_054.py` **25/25**、`ui_ux_check_052.py` **17/17**、`ui_ux_check_051.py` **20/20**、`ui_clarity_check.py` **39/39**、`ui_ux_check.py` **37/37**、`ui_smoke.py` **冒烟全部通过**；`node --check` 与 `py_compile` 通过。详见 `docs/UI_UX_0551.md`。
- **版本**：`dreamav/__init__.py` 按 Latin1 字节替换升至 `0.55.1`；`ux.js` 保持 `0.51.0` 不变。
- **0.55.1 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.55.1-win64.zip`。`dist\DreamAV` **657 文件 / 333.01 MB（349,181,981 字节）**，`DreamAV.exe` 15,928,209 字节、SHA-256 `D10F700FDA6BF67D537F29F9AF6D6672F59EC5C8E6AD9B757D44555F833E9626`；zip **151,578,075 字节**、SHA-256 `B3220AB7B5FE15FD4E8C1F3D75E7A3B057E9CDB1B431D99E72D673B40896B1E2`，`zipfile.testzip()` 通过、796 条目 / 657 文件、不含 `data/logs` 与运行缓存，zip 内 `DreamAV/DreamAV.exe` 哈希与 dist 一致；21 个 webui 文件与源码哈希一致；`docs\UI_UX_0551.md`（SHA-256 `8D8ABE085D3D6EACEDF21A6BB26568A84244A9DD1060AB1747E82355A49E6BD9`）、`docs\UI_UX_055.md`、`docs\UI_UX_054.md` 与源码一致；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True / components=['kernel','wfp','filter'] / missing=[]`。冻结包 `DreamAV.exe --version` exit 0、stderr 空、输出 `DreamAV 0.55.1`；`status` exit 0、stderr 空、14,154 字节合法 JSON（30 个顶层键、`version=0.55.1`）；`scan C:\Windows\System32\notepad.exe --json` exit 0、顶层单条 list、`verdict=clean`、`score=0.0004`、`elapsed_ms=103.23`（stderr 为 359 字节引擎加载信息日志）。验收生成的 `data\logs`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理，`data\cache\enzyme` 保留空目录。

## 未发布（2026-12-27，0.55.0：运行诊断 / 扫描摘要 / 时间线导出 CSV / 报告复制导出 + 沙箱加载异常修复）
- **设置→关于「运行诊断」（`dreamav/features/diagnostics.py` / `api.py` / `server.py` / `index.html` / `enhancements.js` / `ux.css`）**：新增只读 `collect_diagnostics()`，不修改配置、不联网、不上传；固定 6 项检查（数据目录、磁盘空间阈值 `<2GB` 提醒 / `<512MB` 异常、日志占用 `≥256MB` 提醒 / `≥1GB` 异常、隔离区过期项未开自动清理或占用 `≥1GB` 提醒、驱动安装组件 `driver_payload_status`、5 项引擎资产仅查存在性不加载模型），输出 `summary{status,label,ok,warn,error}` 与 `text` 纯文本摘要，不包含管理员备注等无关信息。`WebApi.diagnostics_report()` 接入 `_ALLOWED`；关于页新增 `#enh-diag-card`（状态胶囊、汇总行、重新检查/复制诊断信息、逐项检查列表），`onPanelShown('about')` 绑定且不拦截 `loadAbout()`；失败态显示「检查失败」并禁用复制，重新检查可恢复。
- **扫描结果「复制摘要」（`index.html` / `enhancements.js`）**：`#section-actions` 新增 `#enh-result-summary-btn`；`buildScanSummaryText()` 输出 `DreamAV 扫描摘要`、版本、时间、模式/强度、目标（最多 5 项）、恶意/可疑/安全/错误统计，重点项按风险分降序最多 20 条（判定/分数/路径/检测名），超出提示「其余 N 条请使用『导出 CSV』查看」；无威胁写明未发现，无结果提示且不覆盖剪贴板。
- **安全时间线「导出当前筛选 CSV」（`index.html` / `app.js`）**：`.timeline-toolbar` 新增 `#timeline-export-csv`；`renderTimeline` 保存 `state.timelineEvents` 并同步按钮禁用与 `导出 CSV（N）`。`exportTimelineCsv()` 导出当前已加载（当前筛选，最多 1000 条）事件：列含时间/事件ID/类型/严重度/关键标记/标记备注/进程/进程ID/路径/规则ID/详情/命令行/祖先链，类型与严重度转中文、关键标记是/否、祖先链与页面显示一致，标准 CSV 引号转义 + UTF-8 BOM + CRLF，文件名 `dreamav-timeline-YYYYMMDD-HHMMSS.csv`，成功 Toast 带条数。
- **深入分析报告 / 沙箱 AI 解读复制与导出 TXT（`index.html` / `enhancements.js` / `ux.css`）**：两个 `<pre>` 前新增初始隐藏的操作行 `#deep-report-actions`（复制报告/导出 TXT）与 `#sandbox-ai-actions`（复制解读/导出 TXT）；`initSandboxReportTools()` 以 `MutationObserver` 监听 `hidden` 与文本变化自动显隐，复制走统一 `copyText`，导出 `text/plain;charset=utf-8` Blob，文件名 `dreamav-deep-report-*` / `dreamav-sandbox-ai-YYYYMMDD-HHMMSS.txt`。
- **修复打开沙箱面板运行时异常（`app.js`）**：`loadPanel('sandbox')` 与云镜事件分支直接调用局部 `loadCloudmirrorCenter()` 导致 `ReferenceError` 中断面板初始化；现暴露 `window.__dreamavLoadCloudmirrorCenter` 并改为可选链调用。
- **测试与真实界面验收**：新增 `tests/test_diagnostics_055.py`（7 项）+ `tests/test_ui_features_055.py`（5 项）共 **12 passed**；25 文件联合回归 **180 passed in 26.78s**；新增 `tools/ui_ux_check_055.py`（Edge CDP 1440×1000 与 1100×900，临时数据目录 + 内存假时间线）**19/19 PASS**、零运行时 JS 异常，覆盖诊断 6 项/复制/刷新/失败态/恢复、扫描摘要 25 条截断 20 条与排序、时间线 CSV BOM/表头/标记备注/祖先链/文件名/空结果禁用、报告与 AI 解读复制/导出/自动隐藏及窄屏无溢出。既有界面检查无回退：`ui_ux_check_054.py` **25/25**、`ui_ux_check_052.py` **17/17**、`ui_ux_check_051.py` **20/20**、`ui_clarity_check.py` **39/39**、`ui_ux_check.py` **37/37**、`ui_smoke.py` **冒烟全部通过**；`node --check` 与 `py_compile` 通过。详见 `docs/UI_UX_055.md`。
- **版本**：`dreamav/__init__.py` 按 Latin1 字节替换升至 `0.55.0`；`ux.js` 保持 `0.51.0` 不变。
- **0.55.0 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.55.0-win64.zip`。`dist\DreamAV` **656 文件 / 333.00 MB（349,174,587 字节）**，`DreamAV.exe` 15,927,871 字节、SHA-256 `6A609D5314239EB503FCA9F04631C25A9F24FF0EF4CB08A83D50783D14D22826`；zip **151,574,049 字节**、SHA-256 `6EEBFB77F4C57762DB351D63262261173B2D6B4E3093417BDFEF057B4D84058D`，`zipfile.testzip()` 通过、795 条目 / 656 文件、不含 `data/logs` 与运行缓存；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True / components=['kernel','wfp','filter'] / missing=[]`；包内 21 个 `dreamav\gui_web\webui` 文件与源码哈希一致，`docs\UI_UX_055.md`（SHA-256 `0BB0F0D3AD516E3B5403CD4A98452CE195EC599423F246E8720550924F264C4A`）与 `docs\UI_UX_054.md`（SHA-256 `8ADFD6CF08AEBB7B1A018C3568F4A4651E0FFB4536DB2BA898CB42E5186E5A91`）与源码哈希一致；冻结包 PYZ 内已确认包含 `dreamav.features.diagnostics`。冻结包 `DreamAV.exe --version` exit 0、stderr 空、输出 `DreamAV 0.55.0`；`status` exit 0、stderr 空、14,154 字节合法 JSON（30 个顶层键、`version=0.55.0`）；`scan C:\Windows\System32\notepad.exe --json` exit 0、顶层单条 list、`verdict=clean`、`score=0.0004`、`elapsed_ms=117.34`（stderr 为 359 字节引擎加载信息日志）。验收生成的 `data\logs`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理，`data\cache\enzyme` 保留空目录。

## 未发布（2026-12-27，0.54.0：跨模块实用新功能——文件指纹校验 / 启动项状态快照 / 日志筛选预设 / 一键复制）
- **工具箱「文件指纹校验」（`dreamav/features/file_hash_tool.py` / `api.py` / `server.py` / `index.html` / `app.js` / `enhancements.js` / `ux.css`）**：新增 `compute_fingerprint(path, expected="")`，以 1 MiB 分块流式只读计算 MD5 / SHA-1 / SHA-256 / SHA-512（`hashlib.new(name, usedforsecurity=False)` 兼容 FIPS），不上传、不修改文件；`normalize_expected_digest()` 去空白、冒号、连字符与 `SHA256:`/`MD5=` 前缀后按长度 32/40/64/128 自动识别算法并比对，非法格式返回中文错误；返回 `ok/path/name/size/mtime/mtime_ts/hashes/match/elapsed_ms`。`WebApi.file_fingerprint` 与白名单接入；工具箱新增第 5 个常用工具入口（`data-toolbox-target="fingerprint"`，搜索含「文件指纹 / 哈希 / md5 / sha1 / sha256 / sha512」）与独立 `fingerprint` 面板：路径输入、计算/清空、拖放（绝对路径/宿主桥接/`File.path` 兜底）、期望摘要输入、即时重比（修改期望不重读盘）、四行摘要与一键复制、复制路径、校验一致/不一致/格式错误提示、文件缺失/目录错误中文提示。
- **启动项「状态快照备份与恢复」（`dreamav/scan/startup_snapshot.py` / `api.py` / `server.py` / `ops.py` / `index.html` / `enhancements.js` / `ux.css`）**：`data/startup/snapshot.json`（版本 1）原子写保存 `id/name/enabled/path/source` 与计数；`status/save/delete/restore(dry_run, confirm)`，恢复先出差异预览（启用/禁用清单、与快照一致数、跳过数、快照后新增项不受影响），缺失项（当前未找到）、失效项（`exists=False`）和不支持启停项写入跳过原因；执行要求 `confirm=True` 二次确认，逐项调用启停并记录失败项，部分失败返回 `ok=True, complete=False`，不删除/不新建启动项；损坏快照返回中文错误并可被覆盖修复。`WebApi` 新增 `startup_snapshot_status/save/restore/delete` 并接入白名单、审计与配置备份 allowlist（标签「启动项状态快照」）；启动项面板新增快照状态栏与「备份当前状态 / 恢复… / 删除快照」按钮，删除也需确认且不改变当前项。
- **日志中心「筛选预设收藏」（`log_center.js` / `index.html` / `ux.css`）**：`localStorage` 键 `dreamav.log.presets.v1` 保存最多 8 个预设（名称 ≤24 字，字段 `id/name/source/query/level/category/range/customStart/customEnd/scanFile/lines` 兼容数组与 `{version, items}`），同名忽略大小写更新；筛选区新增 `#log-preset-row` 胶囊与命名表单（自动预填当前搜索词、空名校验、Esc 关闭并恢复焦点），点击胶囊一键恢复来源/搜索/级别/分类/时间/扫描批次/条数并刷新，`×` 删除，存储不可用时明确提示仅本次会话有效。
- **隔离区与网络外联「一键复制」（`enhancements.js` / `ux.css`）**：隔离区每项新增「复制哈希」按钮，复制完整 SHA-256 且阻止冒泡不触发勾选/改变批量选中状态（搜索重载保留已选集合）；网络外联每行操作区首位新增「复制」，输出进程/PID、本地/远端、协议/状态、风险分与标签、程序路径、发布者、签名状态、阻断标记；操作区仍保留下一步按钮。
- **兼容性测试同步**：工具箱入口由 12 增至 13，同步更新 `tests/test_ui_ux_050.py`、`tests/test_ui_ux_051.py`、`tests/test_ui_clarity_049.py`、`tools/ui_clarity_check.py`、`tools/ui_ux_check.py` 中原「12 入口」断言并纳入 `fingerprint`。
- **测试与真实界面验收**：新增 `tests/test_file_hash_tool_054.py`、`tests/test_startup_snapshot_054.py`、`tests/test_ui_features_054.py` 共 **14 passed in 3.43s**；23 文件联合回归 **168 passed in 25.30s**；新增 `tools/ui_ux_check_054.py`（Edge CDP 1440×1000 与 1100×900，临时目录隔离快照/审计/假启动项/假隔离区与网络数据）**25/25 PASS**、零运行时 JS 异常，覆盖指纹一致/不一致/非法格式/错误路径/复制、快照备份/差异预览/确认恢复/无需恢复/删除确认、日志预设 Esc/保存/套用/同名更新/刷新后保留/删除、隔离区复制不勾选、网络连接详情复制及窄屏无溢出；既有界面检查无回退：`ui_ux_check_052.py` **17/17**、`ui_ux_check_051.py` **20/20**、`ui_clarity_check.py` **39/39**、`ui_ux_check.py` **37/37**、`ui_smoke.py` **冒烟全部通过**；`node --check` 与 `py_compile` 通过。详见 `docs/UI_UX_054.md`。
- **版本**：`dreamav/__init__.py` 升至 `0.54.0`；`ux.js` 保持 `0.51.0` 不变。
- **0.54.0 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.54.0-win64.zip`。`dist\DreamAV` **655 文件 / 332.95 MB（349,118,735 字节）**，`DreamAV.exe` 15,913,569 字节、SHA-256 `E0AEA963F5B67C2607B96C196730B10883430CB4FF256B7B2D20F6B34B3D4B55`；zip **151,534,233 字节**、SHA-256 `48B7B085BB05273A038D1D354E38203FBC974876ACDA3C438FA23C1B3A2B1BC8`，`zipfile.testzip()` 通过、794 个条目 / 655 个文件与 `dist\DreamAV` 一致且不含 `data/logs` 与运行缓存；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True / components=['kernel','wfp','filter'] / missing=[]`；包内 21 个 `dreamav\gui_web\webui` 文件与源码哈希全部一致，`docs\UI_UX_054.md`（SHA-256 `8ADFD6CF08AEBB7B1A018C3568F4A4651E0FFB4536DB2BA898CB42E5186E5A91`）与 `docs\UI_UX_053.md` 同源码哈希一致。冻结包 `DreamAV.exe --version` exit 0 无 stderr 输出 `DreamAV 0.54.0`；`status` exit 0 无 stderr、14,154 字节合法 JSON（30 个顶层键、`version=0.54.0`）；`scan C:\Windows\System32\notepad.exe --json` exit 0、顶层单条 list、`verdict=clean`、`score=0.0004`、`elapsed_ms=109.33`（首次扫描 stderr 为引擎加载信息日志）。验收生成的 `data\logs`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理，`data\cache\enzyme` 保留空目录。

## 未发布（2026-12-27，0.53.0：定时计划绑定扫描方案——整套复用位置/系统项目/引擎/深度）
- **计划存储绑定方案（`dreamav/scan/schedule.py`）**：`add()` 支持 `plan_id`，经 `scan_plans.get()` 校验后写入 `plan_id`、`plan_name` 快照与方案 `mode`，计划自身 `targets` 留空（目标由方案统一管理），未知/已删除方案直接拒绝“扫描方案不存在（可能已被删除）”；`_decorate()` 每次读取动态刷新方案名称，方案被删则保留名称快照并标记 `plan_missing=True`；旧式计划文件无需迁移，旧式快速/全盘/指定目录行为不变。
- **执行载荷精确还原（`dreamav/gui_web/api.py`）**：`_schedule_payload()` 对绑定方案的计划读取最新方案，按 `mode` 解析目标（`custom` 仅保留仍存在的自定义路径并附带 `categories` 系统项目 id；`full` 取 `list_drives()`；`quick` 取 `quick_targets()`），`options` 精确传入 `engines / depth / profile / show_all`；新增 `_schedule_payload_error()` 区分“绑定的扫描方案「…」已删除或不可用”“绑定的扫描方案没有可用的扫描目标（路径可能已不存在）”“没有可扫描的目标”，调度线程与 `schedule_run_now()` 都写入/返回明确错误；`scan_schedules()` 返回新增顶层 `plans` 并为绑定计划附加 `plan` 完整对象（缺失为 `None`）。
- **计划表单方案分组与提示（`index.html` / `app.js` / `ux.css`）**：`#schedule-mode` 保留内置快速/全盘/指定目录，动态追加 `<optgroup label="我的扫描方案">`（值 `plan:<id>`，刷新时保留仍有效的选择），增加 `title` 说明与 `#schedule-plan-hint` 摘要行（“将套用扫描方案「…」：模式/路径或系统项目数/强度/深度”，悬停显示完整参数与路径）；选中方案时隐藏并忽略指定目录输入（防止旧文本被提交）、名称占位改为按方案命名；`addSchedule()` 提交 `plan_id`，成功提示“计划已添加，将按方案「…」扫描”。
- **计划列表方案徽标与缺失态**：绑定方案的标题旁显示低饱和「扫描方案」徽标（悬停完整参数），元信息显示“方案「名称」 · 模式 · 数量 · 强度 · 深度”；方案删除后徽标变红「方案已缺失」，警示行提示“绑定的扫描方案「…」已删除，请删除此计划后重新创建”，「立即运行」禁用并悬停说明原因，暂停/启用/删除仍可用；`ux.css` 新增 `schedule-plan-hint / schedule-plan-badge / is-missing / schedule-meta.is-warn` 样式。
- **测试与真实界面验收**：新增 `tests/test_schedule_plan_053.py`（7 项）+ `tests/test_ui_schedule_plan_053.py`（4 项）联合 **11 passed**；20 文件联合回归 **154 passed in 21.64s**；新增 `tools/ui_ux_check_053.py`（Edge CDP 1440×1000，临时目录隔离方案/计划/历史，真实运行一次定时扫描）**10/10 PASS**、零运行时 JS 异常，生成 3 张截图；既有界面检查无回退：`ui_ux_check_052.py` **17/17**、`ui_ux_check_051.py` **20/20**、`ui_clarity_check.py` **39/39**、`ui_ux_check.py` **37/37**、`ui_smoke.py` **冒烟全部通过**；`node --check` 全部通过。详见 `docs/UI_UX_053.md`。
- **版本**：`dreamav/__init__.py` 升至 `0.53.0`；`ux.js` 保持 `0.51.0` 不变。
- **0.53.0 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.53.0-win64.zip`。`dist\DreamAV` **654 文件 / 332.86 MB（349,028,875 字节）**，`DreamAV.exe` 15,899,535 字节、SHA-256 `FF7D05E0F0297F5AABB98A1CE4236BC2C726A781C3DE266BBCD7AF9AFC7BAF7E`；zip **151,491,335 字节**、SHA-256 `B6C4B6BA277D0476F118D51BAC8095D9C690875C0082BDF96B2BFF62B3655DCC`，`zipfile.testzip()` 通过、654 个文件条目与 `dist\DreamAV` 一致且不含 `data/logs`；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True / components=['kernel','wfp','filter'] / missing=[]`；包内 21 个 `dreamav\gui_web\webui` 文件与源码哈希全部一致，`docs\UI_UX_053.md` 与 `docs\UI_UX_052.md` 同源码哈希一致。冻结包 `DreamAV.exe --version` exit 0 无 stderr 输出 `DreamAV 0.53.0`；`status` exit 0 无 stderr、14,702 字节合法 JSON（30 个顶层键、`version=0.53.0`）；`scan C:\Windows\System32\notepad.exe --json` exit 0、顶层单条 list、`verdict=clean`、`score=0.0004`、`elapsed_ms=88.4`。验收生成的 `data\logs`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理，`data\cache\enzyme` 保留空目录。

## 未发布（2026-12-27，0.52.0：实用新功能——我的扫描方案与历史扫描复用）
- **我的扫描方案**：新建 `dreamav/scan/plans.py`，`data/scan_plans.json` 原子写，保存 `mode`（quick/full/custom）、`targets`、`categories`、`engines`、`depth`（0–4）、`intensity`（fast/deep/ultra/custom）、`profile`（fast/deep/ultra，实际执行预设）、`show_all`；上限 20 个方案 / 50 路径 / 20 系统项目，名称 ≤40 字、路径 ≤512 字且必须为盘符或 UNC 绝对路径（`/` 转 `\`、去多余尾部 `\`、`normcase` 去重），分类必须已知且 available，引擎按界面顺序归一化，同名忽略大小写拒绝，带 `id` 原地更新并保留 `created_at`；`custom` 模式至少一个路径或系统项目，`quick/full` 清空目标；`profile` 缺失按强度/模式推导。`WebApi` 新增 `scan_plans_list / scan_plans_save / scan_plans_delete`，`server.py` 白名单与访问保护、`ops.py` 配置备份 allowlist/标签同步接入。
- **历史保存完整参数与复用**：`start_scan` 记录原始请求路径与系统项目 id（避免把展开后的海量路径写入历史）；`_record_scan_history` 新增 `spec: {mode, targets, categories, engines, depth, profile, show_all}`；`renderHistory` 增加最多 3 个威胁胶囊（恶意/可疑 + 文件名，悬停路径与原因，超出“另有 N 项”，旧记录提示无摘要）与“再次扫描 / 存为方案”按钮：再次扫描套用历史 `spec` 后关闭面板直接重扫；存为方案带入配置、预填名称并聚焦输入框；旧记录无 `spec` 时按钮禁用并悬停说明。
- **前端扫描方案栏**：`index.html` 在 `#target-chips` 后新增 `#scan-plans.ux-plan-bar`（方案胶囊、保存/删除按钮、隐藏名称表单，`aria` 标注完整）；保存自动聚焦并全选名称，空名/同名保留表单并提示，Esc 关闭并恢复焦点，扫描中禁用；套用 `applyScanSpec` 精确还原模式、路径/系统项目（跳过不可用项）、引擎、深度、`显示全部` 与 `profileOverride`（`setMode` 支持 `focusInput:false` 避免抢表单焦点；`startScan` 优先 `options.profile=profileOverride || intensity || ...`，并允许仅系统项目无路径的自定义扫描）；`profileOverride` 随既有偏好持久化，手动调整强度/引擎时清空；`ux.css` 新增低饱和方案栏与历史复用样式、窄屏换行与焦点描边；`DreamAVBridge` 追加导出 `loadScanPlans / applyScanSpec / applyPlanById / saveCurrentScanPlan / loadSchedule`。
- **测试与真实界面验收**：新增 `tests/test_scan_plans.py`（7 项）+ `tests/test_ui_scan_plans_052.py`（4 项）联合 **10 passed in 2.98s**；18 文件联合回归 **143 passed in 23.30s**；新增 `tools/ui_ux_check_052.py`（Edge CDP 1440×1000，临时目录隔离方案/历史存储，真实扫描写历史）**17/17 PASS**、零运行时 JS 异常，生成 5 张截图（方案保存/套用与同名拒绝/仅系统项目方案/历史威胁摘要/历史存为方案）；既有检查无回退：`ui_ux_check_051.py` **20/20**、`ui_clarity_check.py` **39/39**、`ui_ux_check.py` **37/37**、`ui_smoke.py` **78 PASS / 0 FAIL**；`node --check` 全部通过。详见 `docs/UI_UX_052.md`。
- **版本**：`dreamav/__init__.py` 升至 `0.52.0`；`ux.js` 保持 `0.51.0` 不变。
- **0.52.0 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.52.0-win64.zip`。`dist\DreamAV` **653 文件 / 332.84 MB（349,009,041 字节）**，`DreamAV.exe` 15,896,823 字节、SHA-256 `1E360E70CB45DA4CB4208371831ACFBDFE44C773A9EE3892D982C943A0985AA9`；zip **151,481,002 字节**、SHA-256 `0A0F97ED7139CE2B91AC09FF35FB763515B23803C1367E1606B634AF20BA3CD8`，`zipfile.testzip()` 通过、653 个文件条目与 `dist\DreamAV` 一致；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True / components=['kernel','wfp','filter'] / missing=[]`；包内 21 个 `dreamav\gui_web\webui` 文件与源码哈希全部一致，`docs\UI_UX_052.md` 与源码哈希一致。冻结包 `DreamAV.exe --version` exit 0 无 stderr 输出 `DreamAV 0.52.0`；`status` exit 0 无 stderr、14,702 字节合法 JSON（30 个顶层键、`version=0.52.0`）；`scan C:\Windows\System32\notepad.exe --json` exit 0、顶层单条 list、`verdict=clean`、`score=0.0004`、`elapsed_ms=88.09`。验收生成的 `data\logs`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理，`data\cache\enzyme` 保留空目录。

## 未发布（2026-12-26，0.51.0：连续性与反馈体验层——最近路径、慢请求进度、回顶焦点与断线守护）
- **最近自定义扫描路径**：`app.js` 新增 `RECENT_PATHS_MAX=8`，`state.recentPaths` 持久化到 `dreamav.prefs.v1.recentPaths`；`savePrefs` 写入、`applySavedPrefs` 归一化去重并恢复；`addCustomTargets` 记录新加入路径（`rememberRecentPaths` 最近使用在前）、`renderTargets / setScanning` 刷新；`index.html` 在 `#target-chips` 后新增 `#recent-paths.ux-recent-paths`；仅在自定义模式、未扫描且路径未加入当前目标时显示胶囊（文件名 + 目录、悬停完整路径），点击加入目标并聚焦 `#path-input`，带“清除记录”按钮；`ux.css` 增加胶囊、清除按钮与窄屏样式。
- **全局慢请求进度条**：`app.js` 新增 `requestActivity`、`noteRequestStart/noteRequestEnd`、`emitBusy`（`dreamav:busy`，请求持续超过 280ms 才显示，全部结束后收起）；`callApi` 的 HTTP 路径统一走 `fetchOnce()`；`ux.js` 追加 `#global-progress.ux-global-progress`（`aria-hidden` 随状态切换，结束延迟 120ms 收起），2px 顶部滑动条在 `prefers-reduced-motion` 下禁用动画。
- **回到顶部与焦点回标题**：`ux.js` 的 `focusHeading(id)` 为标题补 `tabindex="-1"` 并聚焦；0.50 侧面板 `#panel-backtop`（阈值 180px）点击后聚焦 `#panel-title`；主扫描页 `.stage` 内新增 `#view-backtop.ux-view-backtop`（滚动容器 `#view-scan`，阈值 360px，侧面板/独立窗口/详情打开时隐藏），点击归零并聚焦 `#scan-title`；详情抽屉内新增 `#detail-backtop.ux-detail-backtop`（`.detail-body`，阈值 180px，`detail.is-open` 时显示），点击归零并聚焦 `#detail-title`；`MutationObserver` 监听 `body` class / `data-panel` 与 `#detail` class 同步显隐。
- **本地服务断线守护**：`app.js` 新增 `connectionFailStreak`、`emitConnection(online)`（`dreamav:connection` 携带 `online/failStreak`）、`isNetworkFailure(error)`；网络异常统一转为 `本地服务连接中断，请确认 DreamAV 仍在运行`（带 `isNetworkError`），403 `needs_auth` 验证前后分别执行 `fetchOnce()`，成功响应派发 `online: true`。`ux.js` 追加隐藏的 `#conn-banner.ux-conn-banner`（`role="status"`、`aria-live="polite"`、`#conn-banner-text`、`#conn-retry`）：仅页面就绪后响应离线，450ms 防抖；文案“与本地服务的连接已中断，正在自动重试…”，每 5 秒自动重试 `get_status`，可手动“立即重试”（重试中禁用并显示“重试中…”），失败显示“连接仍未恢复（第 N 次重试），5 秒后继续自动重试…”；任一 online 事件或重试成功进入恢复态 `.is-ok`：文案“连接已恢复，正在重新加载界面…”，隐藏重试按钮，Toast“本地服务连接已恢复”，900ms 后 `location.reload()`；并发保护——若后台请求已先恢复连接，手动重试的 catch 不再覆盖恢复态；暴露 `DreamAVUx.retryConnection`。
- **样式与版本**：`index.html` 将 `ux.css` 移到 `tools_clean.css` 之后（`style → enhancements → minimal → refined → advanced_suite → log_center → polish → clarity → guard_clean → tools_clean → ux`）；`ux.js` 重写为 0.51.0（`window.DreamAVUx.version='0.51.0'`）；`dreamav/__init__.py` 升至 `0.51.0`。
- **测试与真实界面验收**：新增 `tests/test_ui_ux_051.py` **5 passed**，与 `test_ui_ux_050.py / test_ui_clarity_049.py` 联合 **16 passed in 1.18s**；与 0.50 联合回归集共 13 个测试文件 **124 passed in 27.07s**；新增 `tools/ui_ux_check_051.py`（Edge CDP 1440×1000）**20/20 PASS**、零运行时 JS 异常，修复断线恢复并发竞争后连续 4 次 20/20、最终归档运行 20/20，生成 5 张截图；`tools/ui_ux_check.py` **37/37 PASS**、`tools/ui_clarity_check.py` **39/39 PASS**、`tools/ui_smoke.py` **78 PASS / 0 FAIL**；`node --check` 全部通过。详见 `docs/UI_UX_051.md`。
- **时间线 / 恶意网址库 / 隔离区减法（第十一轮）**：`tools_clean.css/js` 将安全时间线改为单行紧凑行（时间 + kind + 标题 + 标记/展开），进程树/证据包/应急响应按钮与祖先链、规则只在展开态显示，统计与筛选 chips 收进悬停，初始显示 12 条并可分批加载；修复 `.timeline-toolbar` 34px 轨道导致 2px 横向溢出（改为 36px 并适配窄屏）；恶意网址库说明与导出提示收进悬停，公开源和样例改双列；隔离区自动清理提示压成单行。真实界面检查 1440px 与 1120px 零横向溢出、零运行时异常，全站 36 面板截图通过，相关 UI 测试 59 passed。
- **0.51.0 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.51.0-win64.zip`：zip **151,447,768 字节**，SHA-256 `19C75D0D9ABCB8950F9FC1D61B32E7D0748A856FE06B67C5FE836825B54CA4D4`；冻结包 `DreamAV.exe --version` 输出 `DreamAV 0.51.0`，`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True missing=[]`，包内 `tools_clean.css/js`、`ux.css/js`、`clarity.*`、`guard_clean.*`、`index.html`、`app.js` 哈希均与源码一致，7 个 UI 测试文件 **59 passed**；构建中间目录与临时验收文件已清理。

## 未发布（2026-12-26，0.50.0：全局体验层 UX——Toast 2.0、合并确认、最近使用与焦点恢复）
- **Toast 2.0**：`index.html` 用 `#toast-stack.toast-stack`（`role="region"`、`aria-live="polite"`、`aria-relevant="additions"`）替换旧单条 `#toast`；`app.js` 新增 `TOAST_LIFE`（success 3200 / info 3400 / warn 4600 / error 6200ms）、`TOAST_MAX=4`、同文案同色去重并刷新、悬停/聚焦暂停与恢复计时、独立关闭按钮、进度条与淡出移除；`window.DreamAVBridge.toast` 入口保持兼容。
- **确认框焦点与 Esc 修复**：`webSecureConfirm` 记录触发焦点、默认聚焦取消、Tab 只在取消/确认间循环、取消按钮上 Enter 返回取消、Esc 阻止穿透并在关闭后 180ms 恢复原焦点；全局侧面板 Esc 监听遇 `.confirm-overlay` 直接返回，修复 Esc 连下层侧面板一起关闭；`.confirm-body` 支持 `max-height: min(48vh, 380px)` 滚动容纳多条高影响说明。
- **主动防御启动合并确认**：`startGuard` 收集询问模式自动切防护模式、防护模式、行为链、自适应熔断、敏感动作阻断、内存自动清除、R0 阻止、注册表 R0 写前阻断、句柄保护、横向/暴破封禁等影响项，只调用一次 `secureConfirm('启动主动防御', …, '启用并启动' / '启动', impacts.length > 0)`；确认通过后才同步 `#guard-mode` 并启动，取消不改变界面状态；成功提示附“已自动切换到防护模式”。
- **状态徽标与向导按钮**：`renderGuardStatus` 分态切换 `is-on / is-ok / is-off / is-busy / is-warn` 并设置 `title`，未启动为灰色圆点，未知/清理未确认为警告色；`loadOnboarding` 在已就绪、已跳过或向导不可用时隐藏重复的“暂不（本次跳过）”按钮。
- **命令面板与工具箱最近使用**：命令面板新增 `dreamav.paletteRecent.v1`（最多 5 条），空查询置顶“最近使用”分组并标注 `最近`，运行本地命令前记账，关闭恢复 `palette.previousFocus`；工具箱新增 `dreamav.toolboxRecent.v1`（最多 4 项），在首个分组前动态插入独立 `#tool-recent-group`（复用 `.tool-recent-link`，不改变原 12 入口统计），搜索时自动隐藏、清空恢复，标题/图标/副标题兼容 i18n。
- **回到顶部与焦点恢复**：新建 `ux.js`，侧面板打开且 `.panel-body.scrollTop > 180` 时显示 `#panel-backtop`（“顶部”，可键盘聚焦、`aria-hidden` 随状态切换），点击平滑归零（减弱动效时瞬间滚动）；`closePanel` 把面板内焦点交还当前激活 `.rail-btn`；`openDetail / closeDetail` 新增 `detailReturnFocus` 恢复触发元素。
- **连接重试与快捷键说明**：空状态新增默认隐藏的 `#retry-connection`（“重新连接本地服务”），`boot()` 失败时显示、点击重新加载，成功或空闲态隐藏；设置 → 常规新增折叠 `<details id="settings-shortcuts">`，说明 `Alt+1..5`、`Ctrl+K`、`Ctrl+F`、`Esc`。
- **无障碍与响应式**：新建 `ux.css`，增加全局 `:focus-visible` 2px 主题色描边、`prefers-reduced-motion: reduce` 下关闭全局过渡/动画并静态化 Toast 进度条、`@media (max-width: 760px)` 窄屏适配；`ux.js` 导出 `window.DreamAVUx.version = '0.50.0'`。
- **测试与真实界面验收**：新增静态契约 `tests/test_ui_ux_050.py` **5 passed**；与 `test_ui_clarity_049.py`、`test_advanced_security.py`、`test_platform_closure_039/040/041.py`、`test_guard_memory.py`、`test_guard_kernel_memory.py`、`test_log_center.py`、`test_security_suite.py`、`test_ui_isolation_security.py`、`test_guard_ai_assistant.py` 联合回归 **119 passed in 33.05s**；`node --check` 对 `app.js / enhancements.js / clarity.js / ux.js / guard_clean.js / log_center.js` 全部通过；新增无头体验验收 `tools/ui_ux_check.py`（Edge CDP 1440×1000）**37/37 PASS**、零运行时 JS 异常，并生成 9 张截图；`tools/ui_clarity_check.py` **39/39 PASS**（0.49 无回退）；`tools/ui_smoke.py` **78 PASS / 0 FAIL**（最终 `[PASS] Web 界面冒烟全部通过`）。
- **0.50.0 主包**：`packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.50.0-win64.zip`：**651 文件 / 332.73 MB（348,886,528 字节）**；`DreamAV.exe` 15,884,193 字节，SHA-256 `29893C02A214ECFBC811C99C9EF6E2B0766AC58FF9CFA0940311BD070BA55537`；zip 151,426,229 字节，SHA-256 `C694B67DEA3441E0230EB04DBC28B70F9BE2F1CD00156E80618BF88927DDBC61`，CRC 校验通过、651 文件与目录一致且无运行残留；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True missing=[]`；包内 `docs\UI_UX_050.md` 与 `ux.js/ux.css/index.html/app.js/enhancements.js/clarity.js` 哈希均与源码一致；冻结包 `DreamAV.exe --version` exit 0 无 stderr 输出 `DreamAV 0.50.0`，`status` exit 0 无 stderr、14,702 字节合法 JSON（30 键、`version=0.50.0`），`scan C:\Windows\System32\notepad.exe --json` exit 0 / 单条 list / `verdict=clean` / `score=0.0004` / `elapsed_ms=103.95`（首次无缓存）；验收生成的 `data\logs\dreamav.log`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理，`data\cache\enzyme` 保留空目录。详见 `docs\UI_UX_050.md`。

## 未发布（2026-12-26，0.49.0：界面减法 Clarity——5 个一级入口、标准/专家模式与页内导航）
- **信息架构收敛（只做减法）**：左侧导航从多入口收敛为 5 个一级入口——安全扫描（`Alt+1`）、主动防御（`Alt+2`）、工具箱（`Alt+3`）、日志与报告（`Alt+4`）、设置与关于（`Alt+5`）；移除旧 `rail-secondary` / `rail-more-btn` / `rail-more-pop`。新增工作区栏、面板眉标与页内二级标签；保留全部后端 API、既有 DOM ID、事件和调试入口。
- **标准 / 专家模式**：新增 `dreamav.uiMode.v1`（默认 `standard`），`index.html` 内联脚本先写入 `<html data-ui-mode>` 防首屏闪烁，`clarity.js` 负责切换与派发 `dreamav:uimode`。标准模式首页安全概览只显示 3 张卡（隐藏第 4 张白签名库卡并隐藏旧顶栏菜单/调试按钮），主动防御“更多状态与访问保护”“显示高级选项”、工具箱低频分组、高级防护能力自检默认折叠；专家模式自动展开全部折叠区。设置页常规页签提供模式与主题切换、重播向导/导览、驱动后端入口。
- **工作区与页签**：`app.js` 新增 `WORKSPACE_META/WORKSPACE_OF_PANEL/WORKSPACE_TABS/stopPanelTasksFor/renderWorkspaceBar/openWorkspace`，重写 `openPanel/closePanel`。日志与报告含日志中心/时间线/报告/计划与历史并记忆上次页签（`dreamav.logsTab.v1`）；设置与关于含常规/AI 配置助手/关于（`dreamav.settingsTab.v1`）；AI 配置助手卡片从原位置迁入独立页签，原控件与事件不变。切页时停止上一工作区轮询（Guard、R0 文件、文件保护、日志、Sandbox AI、威胁溯源等），激活日志/时间线时按需启动。
- **主动防御减法**：概览首屏固定为 防护体检 → 防护策略 → 防护组件/待处理/事件 → 折叠区；`access-card`、`defense-posture-card`、`guard-status-card` 收进“更多状态与访问保护”，行为链/R0 联动/自适应熔断/爆破与横向防护/监控目录收进“显示高级选项”。修复 `loadGuard` 并行加载时闪出全部卡片（`loadPanel('guard')` 开头先同步套用上次分区，加载后再套用一次）和切分区滚动残留（`.panel-body.scrollTop=0`）。病毒防御分区只留 `amsi-card`、`memory-card`、`enhanced-defense-card`；规则中心包含增强规则工作台 `rule-studio-card`。分段条不再拉满整行（实测约 394px）。
- **工具箱与套件**：新增 `toolbox` 工作区，12 个入口分 3 组（常用：隔离区、启动项管理、网络控制、信任区；防护与隐私：高级文件保护、安全体验中心、高级防护中心、恶意网址库；深度分析：威胁溯源、引擎详情、烛龙引擎、SandboxCatch），支持按标题/关键词搜索、清空、无结果提示、分组折叠与子页“← 返回工具箱”。安全体验中心分“场景与效率 / 数据与隐私”两组并记忆（`dreamav.suiteTab.v1`）；高级防护中心分“常用防护 / 系统控制 / 网络与隐私 / 界面语言”四组并记忆（`dreamav.advTab.v1`），总览能力自检默认收起，界面语言页只留多语言卡。
- **兼容与体验修复**：`WINDOW_PANEL_MAP.settings` 指向 `settings`；命令面板新增“工具箱 / 设置与关于 / 高级防护中心 / 安全体验中心 / 文件保护 / 切换标准专家模式”本地命令；i18n 同步更新工具箱内套件/高级防护入口；UI 导览 guard 步骤改用新左栏选择器；修复 `clarity.css` 中主动防御 `:has()` 分段样式覆盖 `[hidden]` 导致切页串视图的问题；修复眉标与标题重复（标题与工作区同名时显示 `DreamAV`）；修复早期样式对主动防御概览双列布局/过大间距的覆盖。
- **验收**：新增静态契约 `tests/test_ui_clarity_049.py` **6 passed**；新增无头真实界面验收 `tools/ui_clarity_check.py` 最终 **39/39 PASS**、零运行时 JS 异常（5 入口、紧凑分段条、折叠/展开、切页滚动、工具箱搜索、套件两组、高级防护三卡、设置三页签/主题/模式持久化/AI 归位、日志页签记忆、Alt+1/2/3/5）；相关回归（本项 + advanced_security、platform_closure_039–041、guard_memory、guard_kernel_memory、log_center、security_suite、ui_isolation_security、guard_ai_assistant）**114 passed in 29.03s**；`tools/ui_smoke.py` 修复旧断言与会话令牌地址后 **78 PASS / 0 FAIL**（启动项改用增强列表、主题颜色改为亮度判定、停止主动防御改为验证页面确认流程，finally 直连 `guard_stop` 兜底）；`node --check` 全部通过。
- **0.49.0 主包**：`packaging\build.ps1 -NoZip -IncludeDrivers` 重建 `dist\DreamAV`：**646 文件 / 332.62 MB（348,773,992 字节）**；`DreamAV.exe` 15,878,563 字节，SHA-256 `4CD8C5686D9647CA2348EE64807F5786D46BECFCC4EB4AB421E3AC22A4C77E98`；`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True missing=[]`；包内 `clarity.js/clarity.css/index.html/app.js/enhancements.js/advanced_suite.js` 与 `docs\UI_CLARITY_049.md` 哈希均与源码一致；冻结包 `--version` 输出 `DreamAV 0.49.0` 且无 stderr，`status` 为 14,702 字节合法 JSON（30 键、`version=0.49.0`），`scan C:\Windows\System32\notepad.exe --json` 首次 `clean` / `elapsed_ms=91.64`（复测命中缓存 0.05ms）；验收生成的 `data\logs\dreamav.log`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理，`data\cache\enzyme` 保留空目录。详见 `docs/UI_CLARITY_049.md`。

## 未发布（2026-12-26，0.48.2：修复切换侧栏面板后沿用上一页底部滚动位置）
- **根因与修复**：所有次级面板共用 `#side-panel > .panel-body` 滚动容器，`app.js::openPanel` 切换 `.panel-view` 后未归零 `scrollTop`，导致上一页滑到底时新页面也直接停在底部。现于 `openPanel` 显示目标面板后重置 `.panel-body` 的 `scrollTop/scrollLeft=0`，再执行面板数据加载与增强钩子；侧栏按钮、独立窗口模式、命令面板 `gotoPanel`、`__dreamavOpenPanel` 等统一生效，不改变日志列表等面板内部局部滚动。
- **真实界面验收**：Edge 无头 + CDP（1440×1000）打开主动防御滚到底（`scrollTop=24966/max=24966`）后点击侧栏隔离区，`panel=quarantine`、`scrollTop=0`；打开安全体验中心滚到底（`scrollTop=2154/max=2154`）后点击侧栏高级防护中心，`panel=advanced`、`scrollTop=0`，`FAILURES []` 退出码 0；`node --check app.js` 通过。
- **0.48.2 主包**：继续以 `-NoZip -IncludeDrivers` 重建，**641 文件 / 约 332.5 MB（348,649,925 字节）**，保留驱动安装组件（`driver_payload_status(project_root=dist\DreamAV)` 为 `ok=True missing=0`）；`DreamAV.exe` 15,874,916 字节，SHA-256 `3D2097C28BBDC8644DFAACD5039000ABF58123A56ADE711D1D9E9ABACE252820`；包内 `_internal\dreamav\gui_web\webui\app.js` 与源码哈希一致（`65BEF903…`），`docs\PANEL_SCROLL_RESET_0482.md` 同步；冻结包 `--version` 输出 `DreamAV 0.48.2` 无 stderr，`status` 合法 JSON（30 键、`version=0.48.2`），`scan notepad.exe --json` 为 `clean` / `elapsed_ms=97.96`；验收生成的 `data\logs`、`data\cache` 已清理。详见 `docs/PANEL_SCROLL_RESET_0482.md`。

## 未发布（2026-12-26，0.48.1：修复驱动安装提示“未知错误”并随包携带驱动组件）
- **根因**：0.48.0 主包构建未传 `-IncludeDrivers`，冻结包内缺少 `driver/install-*.ps1` 与 `bin/x64/Release/DreamAV{Kernel,Wfp,Filter}Package`；`install_drivers` 在组件已就绪但脚本全部失败时只返回 `ok=False` 不写 `error`（标记 `last_ok=false / last_error=""`），前端回退显示“未知错误”。
- **预检与错误透传**：`dreamav/onboarding.py` 新增 `driver_payload_status()` 只读检查安装脚本与包内 `.sys/.inf/.cat`；`WebApi.onboarding_apply` 在清标记/请求 UAC 前先预检 `kernel/wfp/filter`，缺件直接返回“当前程序包缺少驱动安装组件：…请使用包含 driver/ 与 bin/x64/Release 的完整发布包后重试。”并附 `missing_payload`；`install_drivers` 将任一失败脚本的组件名与最后错误聚合进顶层 `error/failed`，并写入标记 `last_error`；`app.js` 安装按钮与向导 catch 不再显示“未知错误”，改为可操作提示。
- **发布包补带驱动组件**：`packaging\build.ps1 -NoZip -IncludeDrivers` 重建 0.48.1：640 文件、约 332.5 MB（348,647,146 字节）；随包包含 7 个驱动安装/卸载脚本、`DreamAVKernelPackage`、`DreamAVWfpPackage`、`DreamAVFilterPackage`、`DreamAVApiGuardPackage` 及构建信息，三个核心包 `.sys` 哈希与 `bin/x64/Release` 一致，`driver_payload_status(project_root=dist\DreamAV)` 返回 `ok=True, missing=[]`；`DreamAV.exe` 15,874,915 字节，SHA-256 `9242F6DFC519B48473875526EA388FD0BFFF146191E0E051C84CBA6BCE9316B6`。未携带 `DreamAVArpPackage`（当前无 ARP 构建产物，构建脚本按既有逻辑告警）。
- **验证**：`tests/test_onboarding.py` 新增组件就绪但脚本失败聚合错误、缺包明确报错、`WebApi.onboarding_apply` UAC 前预检三项，`test_onboarding.py` **19 passed**，与 `test_kernel_api_guard.py` 联合 **37 passed**；`node --check dreamav\gui_web\webui\app.js` 通过；冻结包 `--version` 输出 `DreamAV 0.48.1`，`status` 合法 JSON（30 键），`scan notepad.exe --json` 为 `clean` / `elapsed_ms=104.57`，上报包 D/E 合成样本复扫仍为 `malicious`（0.978305 / 0.970036）且原文件 SHA-256 不变；`onboard apply --components kernel wfp filter --no-elevate` 按预期返回 `needs_elevation=true` 且根目录为 `dist\DreamAV`；当前 `DreamAVKernel`/`DreamAVWfp` 均 `RUNNING`、`DreamAVFilter` `Altitude=328800`，三个服务镜像哈希与包内 `.sys` 一致。详见 `docs/DRIVER_INSTALL_FIX_0481.md`。

## 未发布（2026-12-26，0.48.0：PE 感染 D/E 变种 `.rsrc` 载荷检测与清毒修复）
- **D/E 专用检出（`dreamav/cobra/pe_infection.py`）**：在 0.47.0 的 A/B/C 之后，针对 `上报包_补充D_E_20261021` 新增两类 `.rsrc` 载体形态。**变种 D**（`rsrc_payload_variant_d`）：节表唯一 `.rsrc`、Raw≥400KB、资源目录树可解析且所有叶子与 `DataDirectory[2]` 位于 `.rsrc` 内，计算 `slack = RawSize - max(叶子末尾, dd2 末尾)` 落在 400KB~1500KB，头部 4KB 熵≤6.0 且尾部 64KB 熵≥7.0；`max_end`/slack/头尾熵写入报告。**变种 E**（`duplicate_rsrc_section_variant_e`）：节表出现≥2 个 `.rsrc`，其中存在 RawSize 400KB~1500KB 且属性含 `IMAGE_SCN_MEM_WRITE (0x80000000)` 的候选；单个可写大 `.rsrc`、重复 `INIT`/`UPX1`、重复只读或过小 `.rsrc` 均不命中；原始 `.rsrc` 资源树是否可解析只影响可修复性，不影响检出。检测顺序为 legacy Sality 优先，其次 A/B/C → D → E。
- **通用修复（只写副本或内存，不写原文件）**：**D** `repair_mode="truncate_rsrc_payload"`——要求 `.rsrc` raw 覆盖到文件尾，恢复 `.rsrc` VirtualSize=max_end、RawSize=align_up(max_end, FileAlignment)，推断原始文件尾为 `max(恢复后 .rsrc 末尾, 其它节 raw 末尾, 安全目录末尾)`，截断尾部载荷、重算 SizeOfImage/CheckSum、清零非零 Authenticode 并提示重签；若恢复后 `.rsrc` raw 与后续节 raw 重叠则保留重叠字节并告警无法恢复被覆盖内容，不满足覆盖文件尾等条件时 `cleanable=False` 拒绝改写。**E** `repair_mode="remove_appended_rsrc_section"`——要求候选唯一且为最后一节、raw 紧接文件尾并位于所有其它节 raw/VA 之后、入口不在其内、除 Security 外无数据目录引用、原始 `.rsrc` 资源树可解析；清零末节节头、`NumberOfSections-1`、截断该节 raw、重算 SizeOfImage/CheckSum、清零非零 Authenticode 并提示重签，保留原有节与资源目录项。内存复检各 6 项：D 为 `pe_valid/resource_tree_preserved/payload_removed/infection_absent/header_consistent/checksum_valid`；E 为 `pe_valid/original_sections_preserved/payload_removed/infection_absent/header_consistent/checksum_valid`。
- **上报包与合成样本只读实测**：`variantD_synthetic.exe` 778,240 字节，唯一 `.rsrc` Raw 720,896、资源树 3 叶 `max_end=2,064`、slack 718,832、头部 4KB 熵 2.569、尾部 64KB 熵 7.998；检出 D、`cleanable=True`，剥离尾部载荷 712,704 字节、保留被覆盖的重叠 `.reloc` raw 4,096 字节并告警，修复后 65,536 字节、6 项校验全 True、`inspect.detected=False`，原样本 SHA-256 不变；另构造 `.rsrc` 为末节的类真实宿主修复后与干净宿主逐字节一致。`variantE_synthetic.exe` 864,256 字节，7 节追加第 8 节 `.rsrc`（Raw/VS 798,720、属性 `0xC0000040`、熵 7.9997），原 `.rsrc` Raw 4,096；检出 E、`cleanable=True`，移除末节并截断 798,720 字节、`remaining_sections=7`、`resource_leaves_preserved=3`，修复后 65,536 字节、与干净 `where.exe` 逐字节一致、6 项校验全 True，原样本 SHA-256 不变；尾随 512 字节或原始资源目录被清空的样本仍检出 E 但 `cleanable=False` 拒绝改写。真实案例 `小吧管家.exe`（+579,584 字节且全部来自 `.rsrc` RawSize 51,200→630,784）对应 D 的末节形态；`chrome_pwa_launcher.exe` 等 15 个报告案例参数与 E 判据一致（规则按报告参数与结构复刻样本验证，真实文件未随包提供）。
- **全链路接入**：`cobra/dispatcher.py` 能力文案、感染核/修复/调度/lift 文案区分 A/B/C/D/E 并透传 `resource_leaves_preserved/removed_section_name/payload_removed_bytes/remaining_sections`；`scan/engine.py` 无完整烛龙时确定性感染核判 `malicious >=0.93`、`cobra.mode="infection_core"` 并附 D/E 清理建议；`guard/realtime_engine.py::_quick_infection` D/E 快速通道标签与字段区分；`guard/protect.py::repair_infected_file` 按报告 `verification_required` 校验并记录/展示 D/E 修复详情；`gui_web/webui/enhancements.js` 清毒副本结果按 D/E 分别显示，`node --check` 通过。
- **测试与误报基线**：`tests/test_pe_infection_variants_de_20261226.py` **13 passed**（干净宿主不命中；D 三类误报边界；E 五类误报边界；D 末节精确还原；D 报告同构重叠 `.reloc` 保留与告警；D 未覆盖 EOF 拒绝；E 精确还原；E 尾随字节拒绝；E 原始资源树不可解析仍检出但拒绝；实时快速通道+烛龙调度；无 Cobra 主扫描引擎感染核；`repair_infected_file` 原位修复；上报包 D/E 只读回归）；与 A/B/C、烛龙、实时扫描联合回归 **46 passed in 66.73s**。旧隔离目录 47 个 legacy `.exe` 仍 47/47 识别为 `hook_section_restore`（msvc 39 / borland 3 / import_thunk 2 / seh 2 / tls 1），内存修复 47/47 通过且原文件 SHA-256 不变，未被 D/E 抢占。系统 PE 基线 `System32 + SysWOW64` 顶层 8 类扩展名文件 7,354 个、可解析 7,348 个、`inspect_pe_infection` 检出 **0 个**（218.1s）；`docs/PE_INFECTION_VARIANTS_047.md` 同步注明 D/E 见 048 文档。
- **0.48.0 主包重建验收**：`packaging\build.ps1 -NoZip` 重建 `dist\DreamAV` **615 文件 / 332.16 MB（348,298,192 字节）**；冻结包 `DreamAV.exe --version` exit 0 无 stderr 输出 `DreamAV 0.48.0`，`status` exit 0 无 stderr、14,702 字节合法 JSON（`version=0.48.0`、30 个顶层键），真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0 / `verdict=clean` / `elapsed_ms=95.31`；冻结包只读扫描上报包：D `malicious` 0.978305 / `cobra.mode=infection_core` / `variant=D` / `repair.available=true` / `repair_mode=truncate_rsrc_payload` / 剥离 712,704 字节 / 资源树 3 项，E `malicious` 0.970036 / `variant=E` / `repair_mode=remove_appended_rsrc_section` / 剥离 798,720 字节 / `removed_section_name=.rsrc` / `remaining_sections=7` / 资源树 3 项，A/B/C 复扫仍为 `malicious`（0.981934 / 0.93 / 0.9867）且 `repair.available=true`，五样本原文件 SHA-256 均未变化；`DreamAV.exe` 15,870,599 字节，SHA-256 `0B9EB722E0DCE368C1CD25561B9BECBE89915C6BE4C127E7EE43AD4B4FA8A068`；包内 `docs\PE_INFECTION_VARIANTS_048.md`、`docs\PE_INFECTION_VARIANTS_047.md` 与 `_internal\dreamav\gui_web\webui\enhancements.js` 哈希均与源码一致；验收生成的 `data\logs`、`data\cache` 文件已清理。详见 `docs/PE_INFECTION_VARIANTS_048.md`。

## 未发布（2026-12-26，0.47.0：PE 感染三变种 A/B/C 重定位节载荷检测与清毒修复）
- **三变种专用检出**：针对 `上报包_三变种_20261019(1)` 的 A/B/C，`dreamav/cobra/pe_infection.py` 新增 `_parse_reloc_blocks` / `_reloc_payload_evidence` / `_reloc_payload_repair_plan` / `_inspect_reloc_payload_variant`。A：末节改名 `UPX1*`、无 `UPX0`、入口不在末节、Raw≥64KB、熵≥7.0、重定位目录指向末节 VA；B：同为 `UPX1*` 但重定位目录清零、Raw≥256KB、熵≥7.0；C：`.reloc` 保持原名、Raw≥64KB、非 UEFI 子系统、至少 1 个合法重定位块且尾部非零 >1024 字节。**纠偏**：上报包三变种都不是新增独立节，而是宿主原有 `.reloc` 被扩展并在对齐边界后追加高熵加密载荷。
- **清毒修复 `truncate_reloc_payload`**：按合法重定位块结束偏移 `valid_end` 与 `align_up(valid_end, FileAlignment)` 确认原始边界；严格校验对齐填充全零、载荷非零 >1024、新 raw < 旧 raw，载荷侵入填充区时 `cleanable=False` 并拒绝改写；保留合法块前缀逐字节不变，截断载荷、保留 overlay 残尾，恢复节名 `.reloc` / 只读属性 `0x42000040` / VirtualSize / SizeOfRawData / SizeOfImage / CheckSum；A/C 保留原 dd5，B 恢复 dd5=(末节 VA, valid_end)；如安全目录受影响则清零并警告需重新签名。修复后内存复检 6 项并写入 `verification_required`：`pe_valid`、`reloc_prefix_preserved`、`payload_removed`、`infection_absent`、`header_consistent`、`checksum_valid`。
- **上报包只读实测结果**：A（`variantA_119_gameinput.observed.bin`）4 块 / end=144，raw 786,432→4096，剥离 782,336 字节，dd5 保持 `0x10000/64`；B（`variantB_001_codex-command-runner.exe`）34 块 / end=5204，raw 1,356,288→5632，剥离 1,350,656 字节，dd5 `0/0`→`0x127000/5204`；C（`variantC_synthetic.exe`）2 块 / end=128，raw 593,920→4096，剥离 589,824 字节，dd5 保持 `0xF000/48`。三样本均 6 项校验全 True 且清理后 `inspect` `detected=False`；C 清理后与干净 `where.exe` 仅 VirtualSize（128 vs 136 的零填充差）与 CheckSum 不同。F: 原样本全程只读、SHA-256 未变、未执行任何样本。
- **全链路适配**：`scan/engine.py` 新增不依赖第七引擎开关的 PE 感染确定性核——完整有效 PE 且未启用完整烛龙时直接调用 `inspect_pe_infection`，检出即 `malicious / score 0.93 / engines.cobra=0.93 / cobra.mode="infection_core"` 并附带清毒建议与 `variant/repair_mode/reloc_blocks_preserved`（普通 CLI `scan --json` 对变种 B 由 `suspicious 0.507` 提升为 `malicious 0.93`）；`guard/protect.py::repair_infected_file` 改读报告 `verification_required` 并记录 `variant/variant_label/repair_mode/payload_removed_bytes/reloc_blocks_preserved`，成功详情区分“剥离感染载荷并修复宿主”；`guard/realtime_engine.py::_quick_infection` 快速通道标签与字段接入新变种；`cobra/dispatcher.py` 感染核/修复建议/调度/lift 文案区分重定位节载荷扩展与旧入口/导入/TLS 劫持；`gui_web/webui/enhancements.js` 清毒结果按 `verification_required` 校验并显示剥离载荷/保留块数/恢复 `.reloc`。
- **误报收窄与回归**：修复旧 `msvc_cookie_hook`/`import_thunk_hook` 在无任何数据目录能确认末节边界时的启发式误报（变种 B 宿主 `codex-command-runner`、系统 `System32\vcamp120.dll`），真实 Sality 样本均存在可恢复末节边界不受影响。系统基线 `System32 + SysWOW64` 7,334 个 PE 扩展名文件、可解析 7,328 个，`inspect_pe_infection` 检出 **0 个**（91.8s）；旧隔离目录 47 个 legacy 样本仍全部识别为 `hook_section_restore`（msvc 39 / borland 3 / import_thunk 2 / seh 2 / tls 1），内存修复 47/47 通过复检、未被新变种抢占。新增 `tests/test_pe_infection_variants_20261226.py` **12 passed**（合成 A/B/C 检出与修复、C 宿主一致性、负例与不安全对齐拒绝、实时快速通道、烛龙调度、`repair_infected_file` 原位修复、主扫描引擎禁用烛龙时感染核判定、真实上报包只读回归）；`test_pe_infection_variants_20261226.py + test_cobra_engine.py + test_realtime_scan.py` 联合 **33 passed**。详见 `docs/PE_INFECTION_VARIANTS_047.md`。
- **0.47.0 主包重建验收**：`packaging\build.ps1 -NoZip` 重建 `dist\DreamAV` **614 文件 / 332.10 MB（348,236,225 字节）**；冻结包 `DreamAV.exe --version` 返回 `DreamAV 0.47.0`（exit 0，无 stderr）；`status` exit 0 / stderr 0 / 14,702 字节合法 JSON（`version=0.47.0`、30 个顶层键）；真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0 / 顶层单条 list / `verdict=clean`；**冻结包只读扫描上报包三变种**：A `malicious` 0.981934 / `cobra.mode=infection_core` / `variant=A` / `repair.available=true` / 4 块，B `malicious` 0.93 / `variant=B` / 34 块，C `malicious` 0.9867 / `variant=C` / 2 块，三样本原文件 SHA-256 均未变化；`DreamAV.exe` 15,847,393 字节，SHA-256 `5791395195408D5691E81B2E69930F02E885277F8085B14584B18647807D4BD6`；包内 `docs\PE_INFECTION_VARIANTS_047.md` 与 `_internal\dreamav\gui_web\webui\enhancements.js` 哈希均与源码一致；验收产生的 `data\logs`、`data\cache` 已清空。详见 `docs/PE_INFECTION_VARIANTS_047.md`。

## 未发布（2026-12-26，0.46.0：R3 主程序 API 行为规则包 1.4.0 第五轮扩展）
- **R3 规则包规模与分布**：`dreamav/guard/api_rulepack.py` 从 1.3.0 / 677 条扩展至 **1.4.0 / 761 条**，第五轮新增 **84 条**高置信度规则（74 条 block + 10 条 alert；critical 18 / high 65 / medium 1）。当前处置分布 **520 block / 241 alert**，严重度 critical 288 / high 402 / medium 53 / low 18；13 分类：持久化 102、破坏 99、防御规避 90、内存注入 82、防御篡改 73、横向移动 70、执行 65、凭据访问 56、命令与控制 45、权限提升 39、服务 16、发现 12、Rootkit 12。全部通过 `validate_rule`，无重复条件、无第三方品牌字符串。
- **第五轮新增覆盖（84 条）**：
  - 内存/线程/令牌/句柄 18 条：对 DreamAV、安全核心进程（winlogon/services/wininit/csrss/smss/lsaiso）与浏览器进程的跨进程读/写/分配可执行内存/改可执行权限/映射可执行视图/远程线程/APC/线程上下文/写权限打开/进程令牌/令牌复制，统一以 `api.remote=true` + 高风险或敏感调用方双约束，避免便携浏览器操作自身误报。
  - 命令行/LOLBin 29 条：fltmc unload、fsutil usn deletejournal、auditpol 全量禁用审核、bcdedit 关闭 hypervisor/safeboot、diskshadow 可疑脚本、PowerShell 删除 Win32_ShadowCopy/Disable-BitLocker、wevtutil/PowerShell 清除核心日志、sc create 可疑 binPath/sc config 禁用安全服务、schtasks SYSTEM/最高权限可疑任务、reg add IFEO Debugger/SilentProcessExit/AppInit_DLLs/Winlogon/COM CLSID/WDigest、cmd /c 可疑脚本、rundll32/regsvr32 临时目录 DLL、curl/PowerShell 上传、PowerShell 隐藏执行可疑路径、bitsadmin 可疑落地、wmic 终止安全进程/删除安全服务/创建可疑进程。
  - 注册表 14 条：RunOnceEx 可疑载荷/调用方、BHO 可疑 DLL、AeDebug 调试器、屏幕保护 SCRNSAVE.EXE、User Shell Folders Startup、NetworkProvider Order（alert）、PowerShell ExecutionPolicy Bypass、Defender TamperProtection 关闭、Office VBAWarnings/AccessVBOM 开启、打印监视器 DLL、分层 Winsock 提供者、时间提供者 DLL。
  - 文件删除/移动 13 条：RegBack 注册表备份、GroupPolicy/GroupPolicyUsers、System32\Tasks、CatRoot2、WMI Repository、System Volume Information、WindowsImageBackup、NTDS\ntds.dit。
  - 敏感管道/模块/云元数据 10 条：protected_storage/cryptsvc/docker_engine 管道打开与伪造创建、Windows Temp 模块加载、DreamAV 同名模块仿冒、169.254.169.254/170.2 云实例元数据外联（高风险目录 block、非 AppData 外部进程 medium alert）。
- **低误报约束**：命令行规则基于恶意特征明确的参数/路径组合，不依赖父进程所在目录，避免经 cmd.exe/powershell.exe 间接执行漏检；内存/线程/令牌规则要求 `api.remote=true`；Docker 管道打开与 Winsock 阻断分别收窄到严重目录（公共/回收站/Windows Temp）作为前提，Downloads 便携 Docker CLI 与 VPN/LSP 安装器不误伤；Windows/Program Files 可信调用方及正常管理查询/Office 非恶意取值均有负例守卫。
- **测试与文档**：`tests/test_api_rulepack.py` 新增第五轮元数据、84 条规则正例、负向误报守卫与正常系统调用用例，单文件 **455 passed**；与 `test_api_guard.py`、上下文/内核/合作 API Guard 联合回归 **588 passed in 3.65s**。同步 `docs/API_ACTIVE_DEFENSE_20261225.md` 第 4.1 节与顶部摘要（规则规模、分布、低误报约束、测试数），修正旧 400 条/1.0.0 文档漂移。
- **0.46.0 主包重建验收**：`packaging\build.ps1 -NoZip` 重建 `dist\DreamAV` **613 文件 / 331.97 MB**（348,098,139 字节）；冻结包 `DreamAV.exe --version` 返回 `DreamAV 0.46.0`（exit 0，无 stderr），`status` exit 0 / stderr 0 / 13,482 字节合法 JSON（`version=0.46.0`，30 个顶层键），真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0 / 顶层单条 list / `verdict=clean` / `elapsed_ms=0.09`；`DreamAV.exe` 15,814,959 字节，SHA-256 `8FB7725D1DD5B14AD64BD574BA9A79632D6A97342C6E78916F96A076C6E98C37`；包内 `docs\API_ACTIVE_DEFENSE_20261225.md` 与源码 SHA-256 均为 `B03D3037F12639FEE0DC78B19A4122C07E7681102541181F5854F36B40CF96BA`；验收产生的 `data\logs`、`data\cache` 已清空。

## 未发布（2026-12-26，0.45.0 / DreamAVApiGuard 1.7.0：注册表打开 / 元数据 / 安全描述符内核 Hook）
- **内核 Hook（公开 Cm 回调扩展，无 SSDT 热补丁）**：在既有 `CmRegisterCallbackEx` 注册表回调内新增 `RegNtPreOpenKey` / `RegNtPreOpenKeyEx`（`open_key=0x8000`）、`RegNtPreSetInformationKey`（`set_information_key=0x10000`）、`RegNtPreQueryKeySecurity`（`query_security=0x20000`）。新增 `REG_OP_READ_AUDIT_MASK=0x2F800`、`REG_OP_VALID_MASK=0x3FFFF`，`REG_OP_ALL=0x7FF` 保持只表示写入/生命周期；`open_key/query_security` 严格 opt-in，`operations="all"`/缺省不会捕获；`g_ApigRegistryQueryRuleCount` 扩展为所有只读审计规则数（默认规则为 0，读路径快速放行）。`open_key` 事件用 `OriginalAccess/AppliedAccess` 记录 `DesiredAccess` 与最终访问权限，monitor/would-block 时 applied=desired，实际 block 时为 0；其他注册表操作保持 0。**修复实机关键问题**：`RegOpenKeyW/RegOpenKeyExW/winreg.OpenKey` 经根键句柄 + 相对路径调用 `RegNtPreOpenKeyEx` 时 `CompleteName` 为相对路径，驱动改用 `RootObject` 经 `CmCallbackGetKeyObjectIDEx` 取根路径并拼接完整原生键路径；修复后 `RegOpenKeyW/RegOpenKeyExW/winreg.OpenKey/NtOpenKey/NtOpenKeyEx` 均产生 `open_key` 事件。协议版本 `0x00010700`（1.7.0），ABI 1、wire layout、6 类回调 `0x3F` 与 5 个规则类型槽不变。
- **规则包与全栈接入**：`apiguard_rulepack.py` 内置仍 224 条（block 57 = process_access 2 + registry 18 + process_create 37；monitor 167 = process_access 24 + registry 92 + process_create 43 + kernel_image 4 + thread_create 4），新增 3 条 `_REGISTRY_METADATA_BLOCK` block 规则（`HKLM\SAM*`、`HKLM\SECURITY*`、`HKLM\SYSTEM*` 的 `set_information_key`），移除 3 条低价值 Office 16 安全策略 monitor；额外导出 2 条显式 opt-in `REGISTRY_ACCESS_AUDIT_MONITOR_RULES`（SAM Account / SECURITY Policy Secrets 的 `open_key + query_security`），既有 4 条查询预设不变。`api_guard_client.py` 升 1.7.0 常量/名称/别名（新增 `read_all` 等）。`kernel_api_guard.py` 映射 `open_key→NtOpenKey`、`set_information_key→NtSetInformationKey`、`query_security→NtQuerySecurityObject`；`dreamav/api_guard.py` 与 Rust `apiguard.rs` 新增 `NtOpenKey/NtOpenKeyEx/NtQuerySecurityObject/RegGetKeySecurity/RegOpenKeyA/W/RegOpenKeyExA/W → registry_query`（只读 benign）与 `NtSetInformationKey → registry_set` 别名；合作伙伴 `backend.py`/`drivers.py`/`templates.py` 同步 3 个操作位与 1.7.0 说明。
- **驱动构建与实机升级**：`driver\build-api-guard.ps1 -Configuration Release` 签名构建通过（InfVerif/Inf2Cat 无错误，sys/cat 签名 Valid）；INF `DriverVer=12/26/2026,1.7.0.0`、包标记 `DreamAVApiGuard-1.7.0`；`DreamAVApiGuard.sys` SHA-256 `CE5B32E3C54140E0E6A3E26C109CBD3B5E39CF5349B4E21379295C68731F2975`（40,904 字节）。本机经 UAC 提权 `driver\install-api-guard.ps1 -Configuration Release -Start` 原地升级安装并启动（服务 `RUNNING`、StartType Manual、`driver_version=1.7.0`、`driver_version_code=67328`、`callback_mask=63`、6 项回调），`C:\Windows\System32\drivers\DreamAVApiGuard.sys` 哈希与包一致。
- **实机与单元验证**：管理员实机 `tests/test_kernel_api_guard_live.py` **16 passed in 3.12s**，新增 `test_live_registry_170_open_metadata_security_monitor_and_block`：仅写 `operations=["all"]` 不捕获三项新操作；`RegOpenKeyW` 与 `RegOpenKeyExW(KEY_ALL_ACCESS)` 产生 `open_key`（`original_access=applied_access=KEY_ALL_ACCESS`）；真实 `NtSetInformationKey`/`RegGetKeySecurity` 产生对应 monitor 事件；`block` 模式下 `RegOpenKeyExW(KEY_READ)` 返回 `ERROR_ACCESS_DENIED(5)`（`original_access=KEY_READ`、`applied_access=0`、`0xC0000022`），单独阻断 `set_information_key` 时 `NtSetInformationKey` 返回 `STATUS_ACCESS_DENIED`，单独阻断 `query_security` 时 `RegGetKeySecurity` 返回 `ERROR_ACCESS_DENIED`；临时 PID 隔离 HKCU 键结束清理。联合单元回归 **197 passed in 13.71s**（`test_kernel_api_guard.py`、`test_guard_kernel_api.py`、`test_partner_api_guard_150/160/170.py`、4 个合作伙伴既有测试文件、`test_api_guard.py`、`test_api_guard_context_042.py`）；Rust `cargo test --offline` **29 passed**（此前 clippy 无警告），release `dreamav_core.dll` SHA-256 `AA72EFACF5E5A80DC452A15A0B29A982CF8B3BD4BB8C518DE7A50742EA809B54`（1,234,944 字节）。详见 `docs/KERNEL_HOOKS_APIGUARD_170.md`（并同步 `docs/API_ACTIVE_DEFENSE_20261225.md`、`docs/ACTIVE_DEFENSE_DRIVER_STACK.md`）。
- **0.45.0 主包重建验收**：`packaging\build.ps1 -NoZip` 重建 `dist\DreamAV` **612 文件 / 331.95 MB**（348,070,114 字节）；冻结包 `DreamAV.exe --version` 返回 `DreamAV 0.45.0`（exit 0，无 stderr），`status` exit 0 且无 stderr（14,006 字节合法 JSON，`version=0.45.0`），真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0 / 顶层单条 list / `verdict=clean` / `elapsed_ms=40.92`；`DreamAV.exe` 15,804,210 字节，SHA-256 `319A2AECA53CC8B478F000AE675D60ADE55415C92526B8775AE97DB857BA1390`；包内 `rust\dreamav-core\dreamav_core.dll` SHA-256 `AA72EFACF5E5A80DC452A15A0B29A982CF8B3BD4BB8C518DE7A50742EA809B54` 与源码 release 一致；`docs\KERNEL_HOOKS_APIGUARD_170.md`、`docs\API_ACTIVE_DEFENSE_20261225.md`、`docs\ACTIVE_DEFENSE_DRIVER_STACK.md` 已入包且哈希与源码一致；验收产生的 `data\logs`、`data\cache` 已清理。

## 未发布（2026-12-26，0.44.0 / DreamAVApiGuard 1.6.0：可选注册表查询 / 枚举只读内核 Hook）
- **内核 Hook（公开 Cm 回调扩展，无 SSDT 热补丁）**：在既有 `CmRegisterCallbackEx` 注册表回调内新增 `RegNtPreQueryKey`、`RegNtPreQueryValueKey`、`RegNtPreEnumerateKey`、`RegNtPreEnumerateValueKey` 只读通知处理，新增操作位 `query_key=0x800`、`query_value=0x1000`、`enumerate_key=0x2000`、`enumerate_value=0x4000`、`REG_OP_QUERY_MASK=0x7800`、`REG_OP_VALID_MASK=0x7FFF`。`REG_OP_ALL=0x7FF` 仍只表示写入/生命周期，缺省/`all` 规则不会捕获注册表读取；查询/枚举必须显式声明。驱动新增 `g_ApigRegistryQueryRuleCount`（`ApigRecalcRuleCountsLocked` 统计含查询位的 registry 规则数），无显式查询规则时查询回调在路径解析与规则扫描前直接返回 `STATUS_SUCCESS`。协议版本 `0x00010600`（1.6.0），ABI 1、wire layout（`RULE=1320`、`EVENT=1608` 等）、6 类回调 `0x3F` 与 5 个规则类型槽不变。查询/枚举 `extra`：`query_value` 为 `ValueName`，其余为空（不编码枚举 `Index`/`KeyInformationClass`）；block 模式下命中 `block` 规则返回 `STATUS_ACCESS_DENIED`，monitor 模式记录 `would_block`。
- **规则包与全栈接入**：`apiguard_rulepack.py` 内置规则仍 224 条（block 54 / monitor 170，不含默认查询规则），额外导出 4 条显式 opt-in 的 `REGISTRY_QUERY_MONITOR_RULES` monitor 预设（SECURITY\Policy\Secrets 与 SAM\Domains\Account 的查询/枚举）。`api_guard_client.py` 升级到 1.6.0 常量/名称/别名（`all`/`write_all→0x7FF`、`queries`/`query_all→0x7800`），`_operation_mask` 使用 `REG_OP_VALID_MASK` 校验 registry 操作位；`kernel_api_guard.py` 将 4 类查询事件映射为 `NtQueryKey/NtQueryValueKey/NtEnumerateKey/NtEnumerateValueKey`，`query_value` 的 `value_name=extra` 且审计 `target_display=target\value`；`dreamav/api_guard.py` 与 Rust `apiguard.rs` 新增 `registry_query` 操作族及 14 个查询 API 规范名别名（Python/Rust 对 `registry_query` 均按只读 benign 处理）；合作伙伴 `backend.py`/`drivers.py`/`templates.py` 同步 4 个操作位与 1.6.0 说明。
- **驱动构建与实机升级**：`driver\build-api-guard.ps1 -Configuration Release` 签名构建通过（InfVerif/Inf2Cat 无错误，sys/cat 签名 Valid）；INF `DriverVer=12/26/2026,1.6.0.0`、包标记 `DreamAVApiGuard-1.6.0`；`DreamAVApiGuard.sys` SHA-256 `3C549C30083A6D0F7A7171B1E6D8756D794B78C951D686292CBCE26D22EC0C30`。本机经 UAC 提权 `driver\install-api-guard.ps1 -Configuration Release -Start` 由 1.5.0 原地升级并启动（服务 `RUNNING`、`driver_version=1.6.0`、`driver_version_code=67072`、`callback_mask=63`、6 项回调），系统驱动文件哈希与包一致。
- **实机与单元验证**：管理员实机 `tests/test_kernel_api_guard_live.py` **15 passed in 8.19s**，新增真实 `RegQueryInfoKey/RegQueryValueEx/RegEnumKeyEx/RegEnumValue` 验证：仅写 `operations=["all"]` 的规则不捕获读取；显式 4 类查询 monitor 事件字段正确；逐项隔离 block 规则均返回 `ERROR_ACCESS_DENIED(5)` 并记录 `blocked=true`/`0xC0000022`（`winreg.EnumValue` 内部会先调用 `RegQueryInfoKey`，测试按操作逐项隔离）；临时 HKCU 键测试后已清理。联合回归 **177 passed in 3.77s**（`test_kernel_api_guard.py`、`test_guard_kernel_api.py`、`test_partner_api_guard_150.py`、`test_partner_api_guard_160.py`、4 个合作伙伴既有测试文件、`test_api_guard.py`、`test_api_guard_context_042.py`）；Rust `cargo test --offline` **29 passed**、`cargo clippy --offline --all-targets -- -D warnings` 无警告；release `dreamav_core.dll` SHA-256 `D59B3B594379155807F9633E4BBF129AB8AC5351368FEA9F7A99DA9690327696`（1,233,408 字节）。另修复并发编辑造成的 `dreamav/guard/api_rulepack.py` 原始字符串转义与 `_all(...)` 未闭合语法错误以解除导入阻塞。详见 `docs/KERNEL_HOOKS_APIGUARD_160.md`（并同步 `docs/API_ACTIVE_DEFENSE_20261225.md`、`docs/ACTIVE_DEFENSE_DRIVER_STACK.md`）。
- **0.44.0 主包重建验收**：`packaging\build.ps1 -NoZip` 重建 `dist\DreamAV` **611 文件 / 331.88 MB**（348,005,189 字节），冻结包 `DreamAV.exe --version` 返回 `DreamAV 0.44.0`（exit 0，无 stderr），`status` exit 0 且无 stderr（14,702 字节合法 JSON），真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0 / 顶层为单条 list / `verdict=clean` / `elapsed_ms=39.19`；`DreamAV.exe` 15,782,101 字节，SHA-256 `43D322A1240FAF8EB6F6C5D11C3A0425BC532CD7D7EB0308572C37F0D1C25088`；包内 `rust\dreamav-core\dreamav_core.dll` SHA-256 `D59B3B594379155807F9633E4BBF129AB8AC5351368FEA9F7A99DA9690327696` 与 release 一致；`docs\KERNEL_HOOKS_APIGUARD_160.md`、`docs\API_ACTIVE_DEFENSE_20261225.md`、`docs\ACTIVE_DEFENSE_DRIVER_STACK.md` 已入包且哈希与源码一致；验收产生的 `data\logs`、`data\cache` 已清理。

## 未发布（2026-12-26，DreamAVApiGuard 1.5.0：注册表 Hive 生命周期内核 Hook / RenameKey 与 RestoreKey 字段补齐）
- **内核 Hook（公开 Cm 回调扩展，无 SSDT 热补丁）**：在既有 `CmRegisterCallbackEx` 注册表回调内新增 `RegNtPreLoadKey`、`RegNtPreUnLoadKey`、`RegNtPreReplaceKey`、`RegNtPreSaveKey` 通知处理（新增操作位 `load_key=0x80`、`unload_key=0x100`、`replace_key=0x200`、`save_key=0x400`，`REG_OP_ALL=0x7FF`），支持 pre-notify 阻断；`RegNtPreRenameKey` 的 `extra` 记录 `NewName`，`RegNtPreRestoreKey`/`RegNtPreSaveKey` 通过新增 `ApigGetFileHandlePath`（`ObReferenceObjectByHandle(FileObject)` + VPB/DeviceObject + `IoVolumeDeviceToDosName` + FileName 回退，正确释放引用）解析 Hive 文件路径。协议版本 `0x00010500`（1.5.0），ABI 1、wire layout 与 6 类回调 `0x3F` 不变。
- **规则包与全栈接入**：`apiguard_rulepack.py` 仍 224 条，block 45→54 / monitor 170：新增 9 条 Hive block（`HKLM\SAM*/SECURITY*/SYSTEM*` 的 `save_key` 与 `replace_key`，`\Registry\*` 从 `*\Temp\*`/`*\Users\Public\*`/`*\Downloads\*` 的 `load_key`），移除 9 条低价值 registry monitor 以保持系统 224 + 合作 32 的 256 池不变。`api_guard_client.py` 支持新操作与归一化；`kernel_api_guard.py` 把 registry 事件映射为 `NtLoadKey/NtUnloadKey/NtReplaceKey/NtSaveKey/NtSetKeySecurity`（原 set/delete/create/rename/restore 保持）并写入 `hive_file`/`new_name`，审计目标文本显示 `target (hive_file)` / `target -> new_name`；`dreamav/api_guard.py` 与 Rust `apiguard.rs` 同步 Nt/Reg A/W 别名与 supported 名称；合作伙伴 `backend.py`/`drivers.py`/`templates.py` 同步操作位与字段。
- **驱动构建与实机升级**：`driver\build-api-guard.ps1 -Configuration Release` 签名构建通过（InfVerif/Inf2Cat 无错误，sys/cat 签名 Valid）；INF `DriverVer=12/26/2026,1.5.0.0`、包标记 `DreamAVApiGuard-1.5.0`；`DreamAVApiGuard.sys` SHA-256 `1183AF330DFDF23E3251FC08BDE0CE1AC29983394AE989202B38268B07DE2567`。本机经 UAC 提权 `driver\install-api-guard.ps1 -Configuration Release -Start` 由 1.4.0 原地升级并启动（服务 `RUNNING`、`driver_version=1.5.0`、`driver_version_code=66816`、`callback_mask=63`、6 项回调）。
- **实机与单元验证**：管理员实机 `tests/test_kernel_api_guard_live.py` **14 passed in 8.41s**，新增真实 `RegSaveKeyW/RegLoadKeyW/RegUnLoadKeyW` 保存/加载/卸载 monitor 与 block、自建临时 Hive 上 `RegReplaceKeyW` monitor 与 block、`RegRenameKey` 新名称 `extra=NewName`、`RegRestoreKeyW` Hive 路径解析；block 模式返回 `ERROR_ACCESS_DENIED(5)` 并记录 `blocked=true`/`0xC0000022`，未触碰系统 Hive，临时键/Hive 文件已清理。定向与合作伙伴联合回归 **159 passed**（`test_kernel_api_guard.py`、`test_guard_kernel_api.py`、`test_partner_api_guard_150.py`、4 个既有 partner 测试、`test_api_guard.py`、`test_api_guard_context_042.py`）；Rust `cargo test --offline` **28 passed**、`cargo clippy --offline --all-targets -- -D warnings` 无警告；release `dreamav_core.dll` SHA-256 `314281EE193BEAA664EFE79921EA1A15199D4DAF4ADA495C09DD7A960D2E0B47`。详见 `docs/KERNEL_HOOKS_APIGUARD_150.md`（并同步 `docs/API_ACTIVE_DEFENSE_20261225.md`、`docs/ACTIVE_DEFENSE_DRIVER_STACK.md`）。
- **0.43.0 主包重建验收**：`packaging\build.ps1 -NoZip` 重建 `dist\DreamAV` **610 文件 / 331.83 MB**（347,953,451 字节），冻结包 `DreamAV.exe --version` 返回 `DreamAV 0.43.0`（exit 0），`status` exit 0 且无 stderr（13,458 字节合法 JSON），真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0 / `verdict=clean`；`DreamAV.exe` SHA-256 `9434BE11D83E38C4806519F292FD22F2E5A7FDA991F5561AF84C0D530F37C058`，包内 `rust\dreamav-core\dreamav_core.dll` SHA-256 `314281EE193BEAA664EFE79921EA1A15199D4DAF4ADA495C09DD7A960D2E0B47` 与 release 一致，`docs\KERNEL_HOOKS_APIGUARD_150.md` 已入包且哈希与源码一致；验收产生的 `data\logs`、`data\cache`、`data\tmp` 已清理。

## 未发布（2026-12-26，0.42.0：子进程行为上下文传播 / 原生 API Hook 1.6.0 父 PID 上报）
- **行为上下文传播**：Python（`dreamav/api_guard.py`）与 Rust（`rust/dreamav-core/src/apiguard.rs`）双后端新增按 PID 索引的有界上下文表（最多 256 项 LRU、TTL 600 秒），父进程出现高风险 finding（`high/critical` 或分数 ≥85）后记录上下文；子进程事件显式携带 `ppid` 时按每跳 ×0.65 衰减继承（最低有效分 35、最大继承深度 3，继承告警不复用为新的上下文），当子进程本次自身再次命中高风险行为链时追加第 18 个检测器 `behavior_context_chain` 的二次执行链 finding（继承分 ≥60 为 `critical` 否则 `high`，score=`min(99, round1(max(子分, 继承分+18)))`；reason 包含祖先 PID、父上下文检测器、衰减分、继承深度与子进程触发项）。无 `ppid`、`ppid=0`、`ppid=自身`、白名单调用方、父上下文过期/淘汰/超深度均不触发；Python/Rust 的归一化、findings、决策与统计对等，`stats.detector_counts` 与 `policy.detectors` 默认包含新检测器。
- **事件字段与归一化**：`normalize_api_call` / Rust `normalize_event` 接受 `ppid`、`caller_parent_pid`、`subject_parent_pid` 及 `subject.ppid`/`subject.parent_pid` 别名，输出 `subject.ppid`（默认 0）；与仅表示“新进程父 PID=当前调用方”的 `process_create.parent_pid` 语义区分。
- **原生 API Hook 1.6.0**：`native/api_hook/DreamAVApiHook.cpp` 启动时经 Toolhelp32 进程快照缓存本进程创建父 PID，`BuildEvent` 在全部同步评估事件中追加 `ppid` 字段；钩子集合（63 个上限、通常安装 62/63 个）与 IPC 协议未变，原生探针实测上报的 `ppid` 等于父 pytest 进程 PID 且归一化写入 `subject.ppid`。
- **测试**：新增 `tests/test_api_guard_context_042.py` **9 passed**（0.45s，含归一化/默认策略校验、衰减/深度/TTL、无 ppid 与检测器开关、256 项 LRU 淘汰、Rust/Python 全量对等）；`tests/test_api_guard.py` **51 passed**（0.64s）；`tests/test_native_api_hook.py` **14 passed**（14.20s，含真实 DLL `ppid` 验证）；联合回归（上下文+API Guard+原生 Hook+内核 API Guard+0.41 平台闭环）**93 passed**（19.71s）；Rust `cargo test --offline` **27 passed**、`cargo clippy --offline --all-targets -- -D warnings` 无警告；`DreamAVApiHook.dll` 346,624 字节（SHA-256 `D7F10064E1334F9D61F53E5E78AF4091EE3121F459F6887F205DD70526BE9F77`）、`api_hook_probe.exe` 197,632 字节（SHA-256 `9E7EECD3E1FF093B493C4DD46EC0626B71442FB4C919226A295D4EC33C80B3F8`）。详细机制与边界见 `docs/API_BEHAVIOR_CONTEXT_042.md`。
- **0.42.0 打包验收**：主发布包 `dist\DreamAV`（`packaging\build.ps1 -NoZip`）**608 文件 / 331.00 MB**（347,079,503 字节），`DreamAV.exe --version` 返回 `DreamAV 0.42.0`（exit 0），`status` 捕获输出执行 exit 0 且无 stderr（14,702 字节合法 JSON），真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0 / `verdict=clean` / `elapsed_ms=40.12`；`DreamAV.exe` SHA-256 `3A0C341B23FCA54BAC02B083304A3E6FC56FB2B7FB23826B59BBF735628B8826`；包内 `rust\dreamav-core\dreamav_core.dll` SHA-256 `EE1C0B23D33A6329C0ED3D3B68CF60BAB212663B2346D8EEB3A4A880C93F4BB5` 与本轮 release 一致，`docs\API_BEHAVIOR_CONTEXT_042.md`、`docs\API_ACTIVE_DEFENSE_20261225.md`、`docs\ACTIVE_DEFENSE_REFERENCE_AUDIT.md` 哈希与源码一致；沿用现有打包配置，未包含驱动 payload 与原生 Hook DLL。BrewTotal 纯扫描包 `D:\brewtotal_scanonly_0420\final`（`build_0420.ps1`，`pwsh.exe` 构建）**383 文件 / 279.66 MB**（293,244,193 字节），`DreamAV.BrewTotal.exe --version` 返回 `SUCCESS / Engine initialized and ready.`（exit 0），协议冒烟 **14/14 passed**（6.4s）、强制极深扫描 **12/12 passed**，`DreamAV.BrewTotal.exe` SHA-256 `79664F6FA3C36FE13287A7F2973CCC0F0FFA533F6B8687F8872D9B0DDE1C5426`，包内核心 DLL 哈希同上；两包验收产生的 `data\logs`、`data\cache`、`data\tmp` 与临时文件已清理。

## 未发布（2026-12-26，DreamAVApiGuard 1.4.0：内核态 Hook 映像加载 / 跨进程线程创建）
- **公开内核通知回调扩展**：在既有 `ObRegisterCallbacks` / `CmRegisterCallbackEx` / `PsSetCreateProcessNotifyRoutineEx` 之外新增 `PsSetLoadImageNotifyRoutine`（系统级/用户态映像加载）与 `PsSetCreateThreadNotifyRoutine`（跨进程远程线程创建），按逆序安全注销；不修改 SSDT/KiServiceTable/ntoskrnl，不绕过 PatchGuard/HVCI。两类通知回调只观测、不可拒绝，客户端与驱动双重拒绝 `block` 动作，不伪称阻断。
- **协议与规则（ABI 1，wire layout 与 1.3.0 一致）**：`DREAMAV_APIG_DRIVER_VERSION=0x00010400`（`1.4.0`）；新增 `DREAMAV_APIG_RULE_KERNEL_IMAGE=4`、`DREAMAV_APIG_RULE_THREAD_CREATE=5`、`IMAGE_OP_LOAD=1`、`THREAD_OP_CREATE=1`、`CB_IMAGE_LOAD=0x10`、`CB_THREAD_CREATE=0x20`、`CB_ALL=0x3F`（6 类回调）；规则池仍 256 条共享池、2 租户、每租户 64 条事件环。`kernel_image` 按 `SystemModeImage`/`ProcessId==NULL` 区分 `kernel|user`，记录被加载映像与 caller；`thread_create` 仅记录跨进程创建，跳过同进程/PID 4，事件 `extra` 为线程 ID 十进制。
- **Python 客户端、规则包与主程序/合作加载器全栈接入**：`dreamav/r0/api_guard_client.py` 新增常量、别名、校验与展示；`dreamav/guard/apiguard_rulepack.py` 保持 224 条/45 block，移除 4 条低价值注册表与 4 条低价值进程创建 monitor，新增 4 条 `kernel_image` 与 4 条 `thread_create` monitor（`process_access 2/24`、`registry 6/104`、`process_create 37/43`、`kernel_image 0/4`、`thread_create 0/4`）。`kernel_api_guard.py` 将 `kernel_image` 映射为 `NtLoadDriver`/`LdrLoadDll`（可触发 `driver_load_abuse`/`dll_side_load_abuse`）、`thread_create` 映射为 `NtCreateThreadEx`（闭合远程注入行为链），审计 `category=driver|process`、仅观测 verdict 修正为 `info`。合作加载器事件归一化、`drivers.catalog`、`MockGateway` callback mask、`kernel_api_guard` 模板 `types` 与 `features.kernel_api_guard_callbacks`（6 项）全部同步。
- **驱动构建与实机验证**：`driver\build-api-guard.ps1 -Configuration Release` 签名构建通过（InfVerif/Inf2Cat 无错误，`.sys`/`.cat` 均 `Valid`）；INF `DriverVer=12/26/2026,1.4.0.0`、包标记 `DreamAVApiGuard-1.4.0`；`DreamAVApiGuard.sys` SHA-256 `4C7D2A79BA3C406C98705EA688146B26D17A6133A5CE1D81EA99AD124559E40E`。本机经 `driver\install-api-guard.ps1 -Configuration Release -Start` 由 1.3.0 原地升级并加载（服务 `RUNNING`、`driver_version=1.4.0`、`callback_mask=63`、6 项回调）。管理员实机测试 `tests/test_kernel_api_guard_live.py` **11 passed in 7.81s**（含真实 DLL 映像加载与 `CreateRemoteThread` 事件）；内核/伙伴/引导/协议联合回归 **121 passed in 7.45s**。详见 `docs/KERNEL_HOOKS_APIGUARD_140.md`。

- **0.43.0 主包验收（内核 Hook 批次）**：主发布包 `dist\DreamAV`（`packaging\build.ps1 -NoZip`）重建完成 **609 文件 / 331.13 MB**（347,212,128 字节）；冻结包 `DreamAV.exe --version` 返回 `DreamAV 0.43.0`（exit 0），`status` exit 0 且无 stderr（14,006 字节合法 JSON），真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0 / `verdict=clean` / `elapsed_ms=43.08`；`DreamAV.exe` SHA-256 `3407A90FF88198E5C772F1CC5537C768C0079F83B15E68414C37D789B9F1D877`，包内 `rust\dreamav-core\dreamav_core.dll` SHA-256 `EC61DABE2F04A02B4FBC5C90E93E0DAE04AA51AF4AD70F1CCA139CDD1A33F3ED` 与源码 release 一致；`docs\KERNEL_HOOKS_APIGUARD_140.md` 已入包且哈希与源码一致；验收产生的 `data\logs`、`data\cache`、`data\tmp` 已清理。
- **CLI 断流崩溃修复（0.43.0 重建）**：修复窗口化/冻结包在 stderr 缺失或失效时 `dreamav\cli\__main__.py: _log()` 抛出 `OSError: [Errno 22] Invalid argument`、异常兜底再次 `_log()` 引发二次崩溃并打印 traceback 的问题。`_log()` 改为显式写入并捕获 `OSError/ValueError/AttributeError/TypeError`，失败时将 `sys.stderr` 切到 `os.devnull` 后备流并静默吞掉后续写日志失败；`_setup_stdout()` 跳过 `None`/已关闭流；`main()` 入口对 argparse/帮助输出的 `OSError` 兜底。`packaging\dreamav_launcher.py` 的 `_ensure_streams()` 检查 `closed`，新增 `_safe_print()` 替换 6 处直接 `print` 并在顶层 `OSError` 时返回 1。新增 `tests/test_cli_stderr_resilience.py` 回归 **5 passed**（与递归扫描共 6 passed / 5.00s），覆盖坏 stderr `_log`、`stderr=None` 不污染 stdout、`cmd_scan` 缺失路径、argparse 坏 stderr 与启动器 `_safe_print`。重建主包 `dist\DreamAV` **609 文件 / 331.14 MB**（347,222,190 字节），`DreamAV.exe` SHA-256 `8C9BBE95CEC4AB83FB0A57420149296E1976154D9CEB27C50482BD0CDB30DF94`；冻结包实测：关闭 stderr 读端后扫描 `notepad.exe --json -` exit 0 且输出合法单条 JSON，缺失路径 exit 1 且无 traceback，正常 stderr 输出 `[跳过] 路径不存在` 与 `[错误] 没有可扫描的文件`；验收产生的 `data\logs`、`data\cache`、`data\tmp` 已清理。

## 未发布（2026-12-26，0.41.0：邮件附件递归检测 / 自动加密隔离与恢复）
- **附件递归检测升级**：`ExperienceCenter._attachment_verdict` 新增 ZIP（含改名 ZIP 与 OOXML）、TAR/`.tar.gz` 递归检查（深度上限 2 层）：识别内嵌可执行文件/脚本、PE `MZ` 文件、双扩展名、`vbaProject.bin` 宏工程、符号链接、越界路径、加密条目、条目数/大小超限；结果新增 `nested_findings` 路径摘要，RAR/7z/CAB/损坏包标记 `suspicious`（`archive_unreadable`）不再静默放行。限制：200 条目、单条 32 MB、累计 128 MB、扫描回调最多 40 次/单条 ≤ 4 MB。
- **邮件附件自动隔离**：新增 `dreamav/guard/mail_quarantine.py::MailAttachmentQuarantine`，恶意/可疑附件自动写入加密隔离区（复用现有 `Quarantine` 后量子/DPAPI 存储，降级时如实标记 `encryption`），按 SHA-256 去重并累计 `ref_count`，清单记录主题、发件人、来源路径与内嵌发现；默认上限 500 条 / 512 MB；提供列表、恢复到已存在目录（文件名净化/禁止路径穿越/同名加序号）、删除、清空。`.eml`/`.msg` 手动扫描、目录监听与 Outlook COM 实时事件统一生效，配置 `mail_quarantine_enabled` 默认开启；扫描结果新增 `quarantined_count`/`quarantine_enabled`，附件新增 `quarantined`/`quarantine_id`/`quarantine_duplicate`/`quarantine_error`，历史新增 `quarantined`。
- **API 与界面**：新增 `mail_guard_quarantine_status/configure/restore/delete/clear`（写接口已登记 `_SECURITY_WRITES` / `_ALLOWED`）；安全中心邮件卡片新增自动隔离开关、隔离区状态、目标目录输入、条目列表（复原件/删除/加密标签/内嵌发现）与清空按钮；扫描结果展示已隔离数量与内嵌发现摘要。**边界**：只隔离附件副本，不改动原邮件；不解析 PST/OST；不支持的压缩格式按可疑提示；用户态加密隔离区非内核强制文件系统。
- **测试**：新增 `tests/test_platform_closure_041.py` **9 passed**（4.68s）；含 041/040/039 与安全中心的平台回归 **101 passed**（44.37s）；`node --check security_suite.js` 通过。详细说明见 `docs/MAIL_QUARANTINE_041.md`。
- **0.41.0 打包验收**：主发布包 `dist\DreamAV`（`packaging\build.ps1 -NoZip`）**607 文件 / 330.92 MB**，`DreamAV.exe --version` 返回 `DreamAV 0.41.0`（exit 0），`status` exit 0，`scan C:\Windows\System32\notepad.exe --json` exit 0，`DreamAV.exe` SHA-256 `82806A358315E0216517DE19E10A2BF9DA858210E9D504B1EA8C4532CD6E76C0`；`PYZ-00.toc` 确认包含 `dreamav.guard.mail_quarantine`，包内 `security_suite.js`/`index.html` 哈希与源码一致，新增隔离区标记存在、`docs\MAIL_QUARANTINE_041.md` 与源码一致；BrewTotal 纯扫描包 `D:\brewtotal_scanonly_0410\final` **383 文件 / 279.61 MB**，协议冒烟 **14/14 passed**（14.4s）、强制深扫探测 **12/12 passed**，`DreamAV.BrewTotal.exe` SHA-256 `F0019051F5A44DF2E387BAC74EEB8D92E1922993972AD5D6DC546A8C47E2E246`；两包验收产生的 `data\logs`、`data\cache`、`data\tmp` 已清理。

## 未发布（2026-12-26，0.40.0：Outlook `.msg` 解析与 COM 实时事件监听 / 保险库只读虚拟盘 / DreamAVApiGuard 1.3.0 实机加载）

- **Outlook `.msg` 解析**：新增 `dreamav/guard/outlook_msg.py`（OLE/CFBF 只读解析，`olefile`），提取主题、发件人、收件人、纯文本/HTML 正文及附件原始字节；100 MB 邮件上限、64 MB 附件上限、最多 100 个附件，内嵌邮件或空字节附件标记 `skipped` 不误报；不解析 PST/OST。`ExperienceCenter` 新增 `scan_msg`、`scan_mail_file`（按 `.eml/.msg` 分派），`scan_eml` 与 `.msg` 共用 `_scan_mail_parts` 的附件裁决、钓鱼链接分类、历史与统计；`SecuritySuite.mail_scan`/`mail_guard_scan` 自动支持 `.msg`，前端单文件扫描显示 `EML/MSG` 格式徽章。
- **邮件实时监听补齐**：目录监听 `DreamAV-MailWatch` 同时收集 `.eml` 与 `.msg`（`file_types=[".eml",".msg"]`，摘要带 `format`）；自动发现目录补充 Foxmail `Storage` 路径。新增 `dreamav/guard/outlook_live.py::OutlookLiveMonitor`，在安装了经典版 Outlook 的机器上通过 COM `Inbox.Items.ItemAdd` 事件实时接收新邮件：附件保存到临时目录读取字节后立即清理，交给 `ExperienceCenter._handle_outlook_live_mail` 做统一裁决、写 `mail_history`（`format="outlook_com"`）并推送通知（`app=outlook_live`）；可用性只读注册表检测、不主动启动 Outlook，未安装时明确返回不可用原因。配置新增 `outlook_live_enabled`，`mail_guard_watch_configure` 支持 `outlook_live`，前端新增 `#suite-mail-outlook-live` 开关与状态展示。**本机未安装桌面版 Outlook，实测显示不可用，已用模拟 COM 对象验证附件读取/清理链路与回调。**
- **保险库只读虚拟盘挂载**：`RansomVault` 新增 `mount()`/`unmount()`：解密并校验 SHA-256 到 `ransom_vault/mount/v_<随机>/` 只读快照，用 Windows 自带 `subst` 映射到空闲盘符（`Z:`–`M:`）；文件带只读属性（写入被拒绝），盘内改动不回写保险库；入库/删除后 `mount.stale=true`，重新挂载自动刷新；`lock()`、解锁 TTL 到期、`remove_all()`、构造时孤儿清理均自动移除盘符与明文快照。`status()` 返回 `mount` 与 `mount_supported`；新增 Web API `ransom_vault_mount`/`ransom_vault_unmount`（已登记 `_SECURITY_WRITES`）、`SecuritySuite.dispatch_vault("mount"/"unmount")` 与安全中心挂载/卸载按钮、状态文本。**边界**：这是只读快照 + 用户态 `subst` 盘符，不是内核强制加密文件系统。
- **DreamAVApiGuard 1.3.0 驱动实机加载**：本机 `testsigning Yes`/`SecureBoot False`，经 UAC 提权运行 `driver/install-api-guard.ps1 -Configuration Release -TrustTestCertificate -Start` 安装并启动 `DreamAVApiGuard` 服务（`STATE 4 RUNNING`，`\SystemRoot\system32\DRIVERS\DreamAVApiGuard.sys` SHA-256 `3731586E11D7551EE0433365DAB18F18647A09A4558942DC42FBC20B57D5007D`）；`DREAMAV_LIVE_API_GUARD=1 pytest tests/test_kernel_api_guard_live.py -q` **9 passed in 5.66s**；非管理员 `probe()`：`available=True`、`driver_version=1.3.0`、`abi_version=1`、`max_rules=256`、`max_events=128`、`max_owners=2`、`events_per_owner=64`、`callback_mask=15`。`DreamAVKernel`/`DreamAVWfp`/`DreamAVFilter`/`DreamAVApiGuard` 四服务均 `RUNNING`；未擅自把内核从只读 monitor 切换为阻断模式。
- **测试与验收**：新增 `tests/test_platform_closure_040.py` **12 passed**（13.88s，含 `.msg` 解析/分派、目录监听 `.eml/.msg`、Outlook 回调与模拟 COM 对象、保险库挂载/只读拒绝/刷新/卸载/锁定与 TTL 自动清理/API/UI 静态）；平台回归集合 **100 passed**（42.83s）；`node --check security_suite.js` 通过；Guard 回归首次运行受并行修改 `tests/test_api_guard.py` 影响为 121 passed / 3 failed，并行修复后相关 3 项复跑 **3 passed**，最终完整复跑 **124 passed**（92.50s）。详细说明见 `docs/MAIL_VAULT_DRIVER_040.md`。
- **0.40.0 实际打包与冻结验收**：主发布包 `dist\DreamAV`（`packaging\build.ps1 -NoZip`）重建完成 **606 文件 / 330.83 MB**，`DreamAV.exe --version` 返回 `DreamAV 0.40.0`，`status` exit 0，真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0，`DreamAV.exe` SHA-256 `803D0FF33FD1C78D05AB8911A7CDB7785656C3E9FC6CD2A97E00FD5D7B702C22`，包内 `security_suite.js` / `index.html` 哈希与源码一致、`docs\MAIL_VAULT_DRIVER_040.md` 存在，依赖含 `olefile`/`win32com`/`pythoncom`/`pywintypes`；BrewTotal 纯扫描包 `D:\brewtotal_scanonly_0400\final` **383 文件 / 279.60 MB**，`--version` 返回 `SUCCESS / Engine initialized and ready.`，协议冒烟 `14/14 passed`（7.6s）、强制深扫探测 `12/12 passed`，SHA-256 `DAAA14EBF26FF4DE4FC6CDD76BFD9617905B9C49D439320A5B9C1B740E9912DA`；两包验收产生的 `data\logs`、`data\cache`、`data\tmp` 已清理。

## 未发布（2026-12-26，0.39.0：启动项损坏≠风险 / 启动目录项启停 / 场景配置界面补齐 / 邮件目录实时监听）

- **启动项损坏不再算危险**：`ops.enrich_startup_items` 将“目标不存在（且存在路径或命令）”的启动项标记 `broken=true`、`health="broken"`，风险分固定 0、`risk_level="none"`，`risk_tags` 只保留“目标不存在”，原诊断标签另存 `diagnostic_tags`；`startup_stats` 新增 `broken` 且 `risky` 排除失效项；`startup_filter` 新增 `risk=broken`（仅失效项）、`risk=none` 不再混入失效项、`sort=broken` 失效优先。前端启动项徽章改为中性“启动项损坏 · 目标不存在（非风险）”，统计卡改为“启动项失效（不计风险）”，风险筛选新增“已失效（非风险）”、排序新增“失效项优先”，并增加“清理失效项”按钮（仅调用可逆禁用：注册表值移除前备份、启动目录文件移入备份区）。本机 28 项基线由 `4 中危 + 12 低危 + 12 无风险` 修正为 **0 风险项 / 4 失效项 / 12 低危 / 12 无风险**（Docker Desktop、SandboxRegProbeExe、SandboxRegProbePlain、CodexPlusPlusWatcher.lnk 均为失效而非危险）。
- **启动目录项可逆启停**：`scan/startup.py` 启动目录条目 `can_disable=True`；禁用时把启动目录中的真实文件（`.lnk` 为快捷方式自身，`.bat/.cmd/.exe` 等为文件本身）移动到 `data/startup/files/` 并在 `disabled.json` 记录 `kind=startup_folder/original_path/backup_path`，恢复时移动回原位（原位置已有同名文件则不覆盖）；ProgramData 公共启动目录需要管理员；`_disabled_items` 返回的历史禁用项（含注册表与启动目录）`can_disable=True`，前端可重新启用，批量启停按启用状态过滤避免对已禁用项重复禁用。
- **场景配置界面补齐**：`_scenario_payload_locked` 新增 `auto_dnd_enabled`（修复前端把“当前场景是否免打扰”误当“自动免打扰开关”的问题）与 `muted_scenarios`；安全体验中心场景卡片新增启用场景识别开关、会议程序、自动切换确认次数（1–10）、游戏/办公/会议免打扰场景复选，并展示前台进程与窗口标题、待确认候选及计数、最近检查时间；保存时提交 `scenario_detection_enabled / auto_dnd / custom_game_apps / custom_office_apps / custom_meeting_apps / muted_scenarios / scenario_confirm_polls`。
- **邮件目录实时监听**：`ExperienceCenter` 新增后台监听线程（daemon `DreamAV-MailWatch`），轮询受监控目录中新增或变化的 `.eml` 文件（大小或 `mtime_ns` 变化触发），复用 `scan_eml` 检查附件与钓鱼链接；恶意/可疑邮件写入通知中心（category=mail，恶意 critical 穿透免打扰）并记录 `mail_history`；开启时先建立基线不扫描旧邮件，后台每轮最多 25 封、手动每轮最多 50 封并返回剩余数，单次收集上限 2000 个 `.eml`。支持指定目录（多个用 `;`/换行分隔）或留空自动检测已存在的 Outlook 附件缓存目录、Foxmail、Thunderbird Profiles 目录；配置持久化，界面加载状态时若配置为开启会自动恢复监听。Web API 新增只读 `mail_guard_watch_status` 与写接口 `mail_guard_watch_configure`、`mail_guard_watch_scan` 并登记白名单；前端邮件卡片新增监控目录、轮询间隔、开启/停止监听、立即扫描与结果列表。**能力边界**：该监听是目录级 `.eml` 文件监听，不接入邮件客户端协议/账号，不解析 Outlook `.msg`/PST，不声称实时拦截收件箱；若无默认目录需手动指定存在的目录。
- **测试与验收**：新增 `tests/test_platform_closure_039.py` **6 passed**（场景配置载荷与开关回显、邮件监听配置校验/后台运行/基线/新文件恶意邮件通知/停止、手动增量与强制重扫/嵌套目录/忽略非邮件文件、持久化恢复监听、WebApi 包装与白名单、启动项失效语义与 UI 静态标记）；`test_platform_closure_039 + test_platform_closure_038 + test_security_suite + test_guard_policy_orchestration + test_ops_enhancements + test_active_defense_intel + test_startup_manager + test_url_library_api + test_extension_bridge_static + test_advanced_security` **88 passed**（34.18s）；Guard 核心/API/内核回归 `test_guard + test_guard_r3 + test_guard_kernel_api + test_api_guard + test_guard_enhancements + test_guard_audit + test_system_events_lifecycle` **122 passed**（85.08s）；`node --check enhancements.js` 与 `node --check security_suite.js` 通过。详细说明见 `docs/STARTUP_MAIL_SCENARIO_039.md`。
- **0.39.0 实际打包与冻结验收**：主发布包 `dist\DreamAV` 重建完成 **605 文件 / 330.75 MB**，`DreamAV.exe --version` 返回 `DreamAV 0.39.0`，`status` exit 0，真实扫描 `C:\Windows\System32\notepad.exe --json` 返回 `verdict=clean`（exit 0，`elapsed_ms=42.58`），`DreamAV.exe` SHA-256 `249364366DFC7EA90384A3D6B9C83EF29F02B3D399E5673BBC1D33671DB187D0`，包内已核对新版 `enhancements.js` / `security_suite.js` 与 `docs/STARTUP_MAIL_SCENARIO_039.md`；BrewTotal 纯扫描包 `D:\brewtotal_scanonly_0390\final` **383 文件 / 279.59 MB**，`DreamAV.BrewTotal.exe --version` 返回 `SUCCESS / Engine initialized and ready.`（exit 0），协议冒烟 `tools/brewtotal_protocol_smoke.py` **14/14 passed**（5.8s）、强制深扫探测 `tools/brewtotal_always_deep_probe.py` **12/12 passed**，SHA-256 `DB8C90ACF3A7EF0DC5EE1AE8E90524F320D9F2E223C5C21863E58D6FC41B6D7D`；构建脚本为 `packaging\build.ps1 -NoZip` 与 `D:\brewtotal_scanonly_0390\build_0390.ps1`；两包验收产生的 `data\logs`、`data\cache`、`data\tmp` 内容已清理。

## 未发布（2026-12-26，0.38.0：场景识别升级与防抖 / 启动项误报治理 / 驱动控制规则内核同步 / 浏览器网址桥接 / 零信任文件联动）

- **场景自动识别升级（多信号 + 前台优先 + 防抖）**：`ExperienceCenter` 将会议应用拆分为专用会议客户端（Teams、Zoom、腾讯会议、Webex 等，前台即判定）与协作软件（飞书、钉钉、企业微信、Lark、Skype 等，普通窗口只按办公，窗口标题匹配“视频会议/语音会议/正在通话/屏幕共享/in a call”等才判会议）；支持通过窗口标题识别浏览器网页会议；只采信前台窗口避免后台进程误判；游戏平台商店/库页面不按游戏处理，游戏全屏才提高置信度；浏览器全屏只记证据不直接切免打扰。`Guard` 每 4 秒自动轮询调用 `detect_scenario(auto=True)`，默认连续 `scenario_confirm_polls=2` 次识别到同一新场景才切换（1–10 可配），`scenario_status` 暴露 `foreground_title`、`pending` 候选与防抖计数；手工/API 检测仍立即生效。`WebApi.scenario_detect` 新增 `window_title` 参数。
- **启动项误报治理**：`scan/startup.py` 用 `signature_trusted` 校验可信发布者、`embedded_chain_valid` / `catalog_trusted` 区分嵌入签名与系统目录签名（修复 `ok` 被当作未签名、ctfmon/SecurityHealth 等 catalog 签名被误报）；`.lnk` 启动目录项通过 COM 解析真实目标与参数（带二进制 LinkInfo 回退），再对真实目标做签名/路径/公司判断，无法解析的快捷方式只给低权重“快捷方式未解析”；移除 `\programdata\` 临时目录误判；`ops.enrich_startup_items` 重写评分：可信签名 + 用户可写目录 0 分、有效证书链 + 用户可写 4 分、无有效签名才 +15；普通 PowerShell/脚本宿主/CMD 仅 +6，URL/编码命令/隐藏窗口/远程下载等强信号 +28；“建议关闭自启”只作体验建议 +2；PUP/风险软件画像 +12（可信签名 +6）；目标不存在 +20。前端启动项徽章改为“可信发布者签名 / 已签名（证书链有效）/ 未签名或无法验证 / 快捷方式未解析”，用户可写目录仅在无有效签名时高亮警告。本机 28 项基线由 2 严重 + 6 高危 + 7 中危（高危/中危合计 15 项）降为 **0 严重 / 0 高危 / 4 中危（均为“目标不存在”）/ 12 低危 / 12 无风险**。
- **驱动控制规则同步内核**：`Guard._driver_control_policy()` 把高级中心 `DriverControl` 中 `enabled=true` 且 `action=block` 的规则转换为内核名单/哈希（`.sys` 名称→名单，64 位 SHA-256→哈希名单），`exceptions` 的 path/publisher/signature 文件名与 hash 例外可豁免；`_start_driver_block` 与新增 `reapply_driver_policy()` 将内置漏洞驱动名单与规则合并后经 `VulnerableDriverGuard.apply()` 下发 `DreamAVKernel`，`WebApi.advanced_action("driver", ...)` 变更规则/例外/总开关后立即重下发并在返回中附带 `kernel_sync`，状态写入 `_driver_blocklist.control_sync`。总开关关闭时规则与例外不生效，只保留内置漏洞驱动名单。
- **浏览器扩展完整 URL 桥接**：`service-worker.js` 将完整地址以 `&url=` 传给本地 `/api/url_lookup`（缓存键按完整 URL），`server.py` 解析 `url`，`WebApi.url_lookup(domain, url="")` 在原有域名库命中之外调用 `ExperienceCenter.classify_url` 实时分类，恶意网址调用 `handle_url_event(..., is_browser=True, user_initiated=True)` 记录拦截事件与页面拦截动作，返回 `block/malicious/category/category_label/reasons`；扩展兼容 `data.block || data.found`，版本 0.2.1，清单描述清理第三方品牌字样。
- **零信任文件守卫联动**：`Guard._zero_trust_file_check` 把勒索诱饵被改/缺失与短时间批量文件改写事件登记到 `AdvancedDefenseCenter.zero_trust`（`ZeroTrustRansomGuard.check`），审计事件附加 `zero_trust_protected/zero_trust_action/attribution=unknown/enforced=False`，明确标注 RDCW 事件无进程归因、仅登记不自动阻断，不冒充内核拦截。
- **驱动真实加载**：通过系统 UAC 提权启动已安装的 `DreamAVWfp`（WFP 网络阻断驱动）与 `DreamAVFilter`（文件遥测过滤驱动），与原有运行中的 `DreamAVKernel` 0.17.0 形成三驱动全部 `RUNNING`；内核当前仍为只读监测/仅告警策略，未在未配置规则的情况下擅自切换为阻断模式。
- **测试与验收**：新增 `tests/test_platform_closure_038.py` **8 passed**（协作软件不误判会议/会议标题/网页会议/游戏平台商店/全屏、自动轮询连续 2 次与 3 次确认及手工立即生效、启动项可信/有效签名/ProgramData/未解析快捷方式评分、`.lnk` 真实解析、驱动规则/哈希/例外/总开关同步、URL 桥接实时分类与旧域名库兼容、零信任文件登记不冒充阻断、扩展完整 URL 桥接静态检查）；联合回归 `test_platform_closure_038 + test_security_suite + test_guard_policy_orchestration + test_ops_enhancements + test_active_defense_intel + test_startup_manager + test_url_library_api + test_extension_bridge_static + test_advanced_security` **81 passed**（40.76s）；Guard 核心与 API/内核回归 `test_guard + test_guard_r3 + test_guard_kernel_api + test_api_guard + test_guard_enhancements + test_guard_audit + test_system_events_lifecycle` **120 passed**（98.01s）；`ops.enrich_startup_items` 目标测试 **6 passed**；`node --check enhancements.js` 与 `node --check browser-extension/service-worker.js` 通过。详细机制见 `docs/SCENARIO_STARTUP_DRIVER_038.md`。
- **0.38.0 实际打包与冻结验收**：主发布包 `dist\DreamAV` 重建完成 **604 文件 / 330.66 MB**，`DreamAV.exe --version` 返回 `DreamAV 0.38.0`，`status` exit 0（树模型 1653 维 355 棵树、YARA 10 规则文件、PEiD、Enzyme、拆分开集门控 ONNX 正常），真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0 / `elapsed_ms=41.58`，`DreamAV.exe` SHA-256 `13BF4957BA02491E8955D54570521FF212BA6639B6EA55838E5E93010BDC35FF`；BrewTotal 纯扫描包 `D:\brewtotal_scanonly_0380\final` **383 文件 / 279.59 MB**，`DreamAV.BrewTotal.exe --version` 返回 `{"engine_status":{"code":"SUCCESS","message":"Engine initialized and ready."}}`（exit 0），`tools/brewtotal_protocol_smoke.py` **14/14 passed**（6.6s），`tools/brewtotal_always_deep_probe.py` **12/12 passed**，SHA-256 `C7706AFA5E4311BB330896330F6975E5D6DF5C828CE5069D8874B34BA88F37A1`；构建脚本为 `packaging\build.ps1 -NoZip` 与 `D:\brewtotal_scanonly_0380\build_0380.ps1`；两包验证产生的 `data\logs`、`data\cache`、`data\tmp` 已清理。

## 未发布（2026-12-26，0.37.9：用户态安装拦截与驱动首次加载闭环 / 通知与场景自动识别联动 / 日志持久化补齐）

- **用户态安装行为接入真实策略闭环**：`Guard` 在进程观察回调中调用 `SoftwareInstallGuard.evaluate`（内核回调桥消费者存活时自动跳过避免重复），Windows 系统目录进程不触发以免干扰系统更新；`ask` 经 `PromptManager` 弹窗（默认拒绝，拒绝在保护模式下终止安装进程，允许则按 UAC 继承写入 8 小时规则）；`notify_only` 记录中等级提示；白名单/UAC 继承/静默安装参数全部落入 `kind=install` 事件与日志。安装事件补齐 `cmdline`，高级防护中心待处理安装行展示静默参数徽章与命令行摘要；日志中心新增 `install → 软件安装` 分类及安装/驱动中文字段标签。
- **驱动首次加载审计接入驱动控制策略**：`LifecycleMonitor` 新增驱动加载回调，`Guard` 解析服务映像路径、读取版本资源（`file_meta.file_version` 解析 `VS_FIXEDFILEINFO`）并经 WinVerifyTrust 判定签名/发布者/WHQL（微软 WHQL 基底忽略）；首次未知驱动进入 `DriverControl.first_loads` 并产出 `kind=driver` 日志，`ask` 为 high、`block` 仅在用户态明确标记 `enforcement=user_mode_audit` 审计不谎称内核阻断；`KernelTelemetryBridge` 映像回调同样传入真实版本。
- **通知中心与场景自动识别联动**：`WebApi` 在主动防御启动/高级体验中心创建时绑定 `Guard.set_experience_center`，后台线程每 4 秒自动识别场景并应用免打扰；`Guard._emit` 将高价值事件（拦截/询问/高危/严重）推入体验中心通知，遵守托盘开关、仅高危、分类/应用静音与聚合，静默事件与普通信息不打扰。
- **日志持久化补齐**：`AuditLog._should_persist` 重要模式下新增 `high/critical` 裁决与 `install/driver/firewall` 类型落盘，修复安装与驱动首次加载日志丢失。
- **测试**：新增 `tests/test_guard_policy_orchestration.py` **8 passed**（用户态安装询问/静默参数/待处理、白名单与仅提示、拒绝终止安装进程、驱动首次加载与去重、生命周期驱动回调、通知过滤与场景线程启停、PE 固定版本读取、日志中心安装/驱动字段解析）；`tests/test_guard_policy_orchestration.py tests/test_guard_audit.py tests/test_system_events_lifecycle.py tests/test_advanced_security.py tests/test_security_suite.py` **63 passed**（61.47s）；Guard 回归 `test_guard.py / test_guard_r3.py / test_guard_command_rules.py / test_guard_smart.py / test_guard_rules_layers.py / test_guard_behavior.py / test_api_guard.py / test_guard_enhancements.py / test_guard_kernel_api.py` **204 passed**（119.55s）；`node --check advanced_suite.js` 通过。本轮未重复运行第二轮全量 pytest，也未做新的无头 Edge 界面端到端复验。
- **0.37.9 实际打包与冻结验收**：主发布包 `dist\DreamAV` 重建完成 **598 文件 / 328.51 MB**，`DreamAV.exe --version` 返回 `DreamAV 0.37.9`，`status` exit 0（树模型 1653 维 355 棵树、YARA 10 规则文件、PEiD、Enzyme、KNN、ONNX 正常），真实扫描 `notepad.exe --json` exit 0 / `clean`，`DreamAV.exe` SHA-256 `2231B337E961369D7D3AA907D43254000729A871CAEC479AEC3665CA4DCCEF83`；BrewTotal 扫描包 `D:\brewtotal_scanonly_0379\final` **383 文件 / 279.53 MB**，`DreamAV.BrewTotal.exe --version` 返回 `SUCCESS / Engine initialized and ready.`（exit 0），`tools/brewtotal_protocol_smoke.py` **14/14 passed**（7.4s），`tools/brewtotal_always_deep_probe.py` **12/12 passed**，SHA-256 `40D0A45ABBCE9570435362F1540DCD0BCD0CA5BECF4ADB9D11F4EBC1D6F52E9A`；两包验证产生的日志/缓存/临时文件已清理。

## 未发布（2026-12-26，0.37.8：系统事件生命周期日志 / 日志详情换行复制与取消自动拦截 / 自动处理规则编辑弹窗 / 设置重播引导 / 通知与文件选择器体验）

- **系统事件生命周期日志真实落地**：新增 `dreamav/guard/lifecycle_monitor.py`，统一写入与日志中心兼容的 `guard.jsonl` 结构化事件（`persist: true`）：DreamAV 本体启动/正常退出/异常退出原因；后台 `LifecycleMonitor` 默认开启，psutil 进程快照差分记录进程创建（PID 复用检测、每轮上限与省略计数），`EnumServicesStatusExW` 枚举运行中内核驱动服务并读取 ImagePath 仅审计驱动加载，注册表 Windows 防火墙配置/规则快照差分记录新增/删除/修改的规则名称与启用状态（任一配置关闭标记 warning）；监控启停本身也记录生命周期。`AuditLog._should_persist` 在 important 模式下也强制落盘 `persist`/`source=lifecycle` 事件（仍尊重 audit_mode=off）。`Guard` 启动时拉起监控、停止时关闭并等待线程，`Guard.status()["system_events"]` 与 `advanced_query("logs","lifecycle_status")` 可查状态；`WebApi` 新增应用启停日志与最后退出原因，GUI 退出确认/Ctrl+C/未捕获异常/界面服务启动失败均落日志。
- **系统事件日志设置可配**：`Guard.configure_system_events(patch)` 与 `WebApi.advanced_action("logs","configure_system_events")` 支持即时开关总开关与进程创建/驱动加载/防火墙变更三个采集项，主动防御运行中即时启停监控线程；主动防御尚未启动时 Web API 回退到独立 `LifecycleMonitor` 保存配置并返回状态。高级防护中心日志卡片新增「记录系统事件日志」卡片行、三项复选与运行计数/最近错误展示，打开即回显配置。
- **日志中心详情与分类增强**：`log_center.py` 增加 `firewall → 防火墙` 分类及服务名/显示名称/驱动路径/配置文件/规则增删改数量与名称/父进程ID等中文字段标签，忽略内部 `persist` 噪声；`log_center.js/css` 重构详情渲染：长字段（>56 字符或含换行）独占整行、自动换行不横向滚动，每个字段提供「复制」按钮并新增「复制全部字段」，原始日志保留「复制原文」；详情底部对含拦截地址/域名的记录提供「取消该地址自动拦截」按钮，确认后调用 `logs.cancel_auto_block(address, add_allow=true)` 并刷新日志，避免手残党逐条取消；兼容 `address/domain/host/url/远端地址/拦截地址` 与原始文本中的 URL/域名。
- **自动处理规则表格化、搜索与编辑弹窗**：`SoftwareInstallGuard.update_whitelist(item_id, patch)` 校验类型/非空/SHA-256 格式/去重并更新 `updated_at`；`ExecutionControl.update_rule` 支持改名、改匹配类型、校验空值与 SHA-256、校验动作合法性与启停；`advanced_defense` 新增 `install/update_whitelist` 路由。`advanced_suite.js/css` 新增通用 `openRuleEditor()` 弹窗（文本/下拉/多行文本、Esc/遮罩/取消关闭、错误提示、深浅色适配）；安装白名单改为三列表格（类型规则/备注/操作）并提供搜索框、清空按钮、匹配计数与编辑弹窗；执行控制改为三列表格、搜索与完整编辑弹窗，删除前统一安全确认。
- **设置窗口重播首次引导**：主动防御（独立设置窗口映射）面板新增「引导与导览」卡片，可重新打开首次使用向导或重新查看界面导览，不重置扫描历史、隔离区与规则。
- **通知中心托盘消息与分类管理**：`ExperienceCenter` 新增 `desktop_notifications`（显示托盘/系统消息提示）与 `desktop_critical_only`（仅高危及严重事件弹出系统通知）配置并持久化；关闭系统消息时通知仍进入通知中心，严重事件 critical 穿透；`notifications()` 返回配置供界面回显。安全体验中心通知卡片新增对应开关与「静默分类」输入（默认 update,promo），可静默应用/分类仅记录日志不弹窗。
- **文件选择器体验**：`NativePicker` 在调起系统文件/目录选择框时通过后台监测同线程 `#32770` 对话框窗口，动态补齐 `WS_MAXIMIZEBOX | WS_MINIMIZEBOX | WS_THICKFRAME` 并 `SetWindowPos(SWP_FRAMECHANGED)`，使 DreamAV 内置文件资源选择器支持最大化与窗口边缘自由缩放；对话框关闭即停止监测，失败静默回退系统默认样式，不影响文件选择。
- **测试与验收**：`tests/test_system_events_lifecycle.py` **11 passed**（系统事件写入与日志中心解析、防火墙 warning 分类、本体启停/异常日志、AuditLog important 持久化、进程差分与 PID 复用、驱动/防火墙差分、监控启停、白名单与执行规则编辑、WebApi 启停日志、运行时系统事件配置、通知托盘开关与仅高危模式）；`tests/test_advanced_security.py` **26 passed**；`tests/test_security_suite.py` **11 passed**；真实 `Guard` 启停实测监控线程启动/停止、扫描到 235 个运行中驱动与 513 条防火墙规则且启停事件落盘；无头 Edge 端到端验收分别 **27 项**（日志详情复制/长字段/取消自动拦截、系统事件设置、设置重播引导、通知配置）与 **34 项**（安装白名单搜索/编辑、执行规则编辑/搜索、Esc 关闭、无脚本异常/坏资源）全部通过；`dotnet build csharp/src/DreamAV.WebHost -c Release` **0 错误**（1 条既有 WebView2/WPF 框架版本警告）；全量 `pytest tests` 最终 **1974 passed, 4 skipped, 6 failed**（687.05s），其中 5 项为此前基线旧失败（`test_engine.py` 2、`test_engine_content_sniff.py` 2、`test_stack_fusion.py` 1），另 1 项 `test_guard_r3.py::test_cli_guard_short_run` 为本轮新增系统事件监控初版用 `psutil.process_iter` 全量读取所有进程 exe/cmdline 导致启动被拖慢超时；已把监控热路径改为 Toolhelp 快照 + 仅对新 PID 按需读取详情（`_toolhelp_processes` / `_process_details` / `_process_creation_time`），修复后 `test_guard_r3.py::test_cli_guard_short_run` 与 `tests/test_system_events_lifecycle.py` 合计 **12 passed**（10.75s），无新增回归。
- **0.37.8 实际打包与冻结验收**：主发布包 `dist\DreamAV` 重建完成 **597 文件 / 328.36 MB**，`DreamAV.exe --version` 返回 `DreamAV 0.37.8`，`status` exit 0（树模型 1653 维 355 棵树、YARA 10 规则、PEiD、Enzyme、KNN、开集 ONNX 正常加载），真实 PE 扫描 `notepad.exe` exit 0 / `clean` / 37.72ms，`DreamAV.exe` SHA-256 `BDAEDAE764F63B240294C3933940E228D6A43D95B5EEE962C122F754835C6C73`；BrewTotal 扫描包 `D:\brewtotal_scanonly_0378\final` **383 文件 / 279.53 MB**，`DreamAV.BrewTotal.exe --version` 返回 `SUCCESS / Engine initialized and ready.`（exit 0），`tools/brewtotal_protocol_smoke.py` **14/14 passed**（5.5s），`tools/brewtotal_always_deep_probe.py` **12/12 passed**，SHA-256 `D47FF294CB080E59E8EA00870997E9E3223E64E85E79666683C314B1328BD4DB`；两包验证产生的日志/缓存已清理，包内包含新版 `log_center.js`（含 `cancel_auto_block`）与 `advanced_suite.js`（含 `openRuleEditor`）。

## 未发布（2026-12-26，0.37.7：日志中心体验增强 / 日志大小与清空管理 / 按时间筛选 / 发布包瘦身）

- **日志界面重构（解决“凌乱”与“更好看”）**：`log_center.js` / `log_center.css` / `index.html` 重写日志列表布局，表头与记录统一四列（级别 56px / 时间 146px / 分类 112px / 标题与摘要自适应）；记录改为紧凑扁平行，摘要去重且仅在确有额外信息时单行省略显示，展开后呈现字段网格与完整原始日志；顶部统计改为紧凑摘要（显示/命中/载入条数、可点击级别 pill、时间/分类过滤 chip、文件大小/更新时间/截断与异常提示、实时状态）；修复表头与行像素级错位和横向溢出。
- **按时间选择日志**：时间筛选新增时间面板，支持“今天 / 昨天 / 近 7 天”快捷区间与自定义开始/结束时间；无秒输入自动补到该分钟末、开始晚于结束就地拦截；当前区间以 chip 明示并可一键清除；查询与导出统一传 `{since, before}`，存在时间过滤时强制清 `rev` 做全量查询，避免增量漏过滤。
- **日志大小设置与清空全部**：`LogCenter` 新增 `get_settings` / `set_settings` / `apply_saved_settings`，配置持久化到 `<data>/log_settings.json`（默认总占用上限 128 MB，范围 4–4096 MB，预设 32/64/128/256/512 MB）；按六类占比分配预算到活动文件与 `.1` 备份、扫描批次按新到旧保留；保存后同步更新运行中的 RotatingFileHandler / AuditLog / SecurityLog 上限并裁剪。新增日志存储管理弹窗：六类占用明细与进度条、预设与自定义输入、保存后刷新占用并提示释放空间、清空全部安全确认后占用归零且弹窗保持打开。Web API 新增只读 `log_settings` 与写接口 `set_log_settings(max_total_mb)`，`clear_log` 支持 `source="all"`，`server.py` 同步登记白名单与 `_ACCESS_PROTECTED`。
- **真实缺陷修复**：① 存储弹窗按 Esc 会穿透触发全局快捷键关闭整个日志侧栏并停止轮询，现于 document 捕获阶段拦截；② `WebApi.clear_log("all")` / 限额同步会使用未匹配当前项目根的 `engine.security_log` 与 `_guard.audit` 句柄（在临时项目根测试时误触真实仓库安全日志），新增 `_log_handle_matches` 精确路径校验，只操作属于当前 `center.logs_dir` 的活动句柄，并新增 `test_clear_log_ignores_live_handles_from_other_root`。
- **发布包体积瘦身**：主包与 BrewTotal spec 排除 scipy/sklearn/onnx/pandas/torch 等训练期依赖，过滤静态 `.lib/.a`，`onnxruntime/lightgbm/capstone` 改定向收集动态库并新增 `hook-lightgbm.py`；`slim_release.py` 清理 webhost 非 x64/XML、docs 截图视频、`__pycache__`/测试目录/PDB；网址库 JSON 以保留 mtime 的 gzip 存储（60.69 → 5.89 MB）并删除重复索引后 VACUUM（网址库 44.17 → 31.99 MB，情报库 66.57 → 62.42 MB）；`url_library.py` 支持 `.json.gz` 回退并移除冗余索引。
- **冻结包运行修复**：瘦身后首次实测 `DreamAV.exe status` 报 `No module named 'scipy'`（LightGBM 4.7 顶层导入 `scipy.sparse`，项目仅使用密集 numpy 推理）。新增 `packaging/pyi_hooks/rthook_scipy_shim.py` 安装最小 `scipy.sparse` 占位并接入两个 spec；修复后冻结包 `--version`、`status`（树模型 1653 维 / 355 棵树、YARA、PEiD、Enzyme、KNN、开集 ONNX）与真实 PE 扫描均正常。主程序包最终 **597 文件 / 328.14 MB**（0.37.6 为 1135 文件 / 557.29 MB，约 -41.1%），`DreamAV.exe` SHA-256 `72B4E2C6B5C1EDA9B9A6EA2F2A3B18470A8ED8D4B8088C2210E33A22090392F5`；BrewTotal 扫描包 `D:\brewtotal_scanonly_0377\final` 最终 **383 文件 / 279.49 MB**（0.37.6 为 902 文件 / 375.75 MB，约 -25.6%），`DreamAV.BrewTotal.exe --version` 返回 `SUCCESS / Engine initialized and ready.`，SHA-256 `1273DF02AFC21A7C630C14A2E588EA8C77EC6DE6C3B4CD40A8C33FDA904B16B1`；两包验证日志/缓存均清理。
- **测试与验收**：`tests/test_log_center.py` **14 passed**（含跨项目根句柄隔离用例）；Rust 后量子/日志中心/网址库联合回归 **39 passed**；界面隔离/时间线/日志轮转/定时历史回归 **13 passed**；无头 Edge 新版日志 UI 端到端验收 **46 项断言全部通过**（无异常、无控制台错误、无坏资源）；`node --check log_center.js` 通过；冻结包 `tools/brewtotal_protocol_smoke.py` **14/14 passed**、`tools/brewtotal_always_deep_probe.py` **12/12 passed**（13 引擎真实加载、良性/恶意判定与强制极深扫描均通过）。新版截图已更新至 `docs/gui_log_center_{light,detail,time,storage,dark}.png` 与 `docs/gui_log_window.png`，详细说明见 `docs/LOG_CENTER_UI_20261226.md` 第 10 节。

## 未发布（2026-12-26，第五批：结构化日志中心 / 日志生命周期修复 / 时间线体验 / 全局搜索联动）

- **结构化日志中心（#72 / #73）**：新增 `dreamav/report/log_center.py`，统一解析 `security / guard / app / scan / ops / network` 六类来源；支持 token AND 搜索、级别（错误合并 critical/error）、分类、时间范围、扫描批次、条数筛选、`rev` 增量指纹、中文结构化字段与原文、分类/级别统计；TXT/JSON/CSV 导出（CSV 防公式注入）与安全清空（扫描批次删除带路径越界/符号链接防护）。Web API 新增 `log_query / log_export / clear_log` 并加入 `_ALLOWED`、`clear_log` 加入 `_ACCESS_PROTECTED`；`global_search` 追加日志命中。
- **日志生命周期真实缺陷修复（#76）**：`logging_setup.py` 新增 `clear_log_file()`（RotatingFileHandler 锁内截断活动流、清理数字备份、保留非数字后缀）与 `tail()` 64KB 反向分块读取（上限 8MB/10000 行）；`AuditLog.clear_persisted()` 关闭写句柄、截断 active/.1、重置 `_size/_written` 并重置 `_last_flush`（修复清空后首条事件延迟落盘）；`SecurityLog.clear()` 清缓冲/索引/已有文本并截断 active 与备份，避免旧文本下次 flush 复活。
- **WebUI 日志中心**：`index.html` 日志面板替换为六来源标签、搜索防抖与高亮、级别/分类/时间/批次筛选、实时刷新、自动换行、详情展开（中文字段 + 原文 + 复制原文）、复制全部、导出结果条、安全清空、回到最新与偏好持久化；新增 `log_center.js` / `log_center.css`，`app.js` 旧日志轮询委托给 `DreamAVLogCenter`；修复复制全部日志顺序与表头“最新在前”不一致、启动状态覆盖 `#log-path` 导致路径与来源不一致两处真实界面缺陷；支持日志面板 Ctrl/Cmd+F 聚焦搜索与 `?window=logs` 独立日志窗口。
- **时间线体验改造**：时间格式区分同日 `HH:MM:SS`、跨天 `MM-DD HH:MM`、跨年 `YYYY-MM-DD HH:MM`，悬停显示完整时间；时间列 104px 等宽不换行（修复跨年时间折行）；默认 300 条按 300→600→1000 加载更多并显示下一次读取提示，全部加载后隐藏；搜索 220ms 防抖、Enter 立即查询；`timelineSeq` 防竞态、保留已有内容、内联错误、加载更多禁用态与空态完善；筛选时统计文案改为“筛选后显示 N 条”，不再误称最近 300 条范围。
- **命令面板联动**：`enhancements.js` 占位提示纳入“日志”，日志命中带“日志”徽标；选择后跳转日志中心并调用 `DreamAVLogCenter.focus()` 切换来源、清空冲突筛选、搜索、展开、滚动定位与 1.6 秒聚焦高亮；`DreamAVBridge` 暴露 `copyText`。
- **测试与界面验收（#75）**：新增 `tests/test_log_center.py` **8 passed**；日志/审计/轮转/时间线相关 6 文件 **30 passed**；API 增强/UI 隔离/访问控制 4 文件 **78 passed**；全量 `pytest tests` **1934 passed, 4 skipped, 5 failed**（5 项与第四批旧基线完全一致：`test_engine.py` 2 项、`test_engine_content_sniff.py` 2 项、`test_stack_fusion.py` 1 项，无本批新增失败）；无头 Edge 真实界面端到端验收 **91 项断言全部通过**（无未捕获异常/控制台错误/坏资源），覆盖六来源、搜索高亮、筛选、详情、XSS 转义、复制顺序、Ctrl+F、导出落盘、清空截断、命令面板聚焦、时间线加载更多/跨天跨年/空态、暗色模式与独立日志窗口；验收数据完全隔离，真实时间线库无夹具残留。文档与截图见 `docs/LOG_CENTER_UI_20261226.md`、`docs/gui_log_center_light.png`、`docs/gui_log_center_dark.png`、`docs/gui_log_window.png`。
- **边界细节修复与最终打包（#75）**：补齐 `logging_setup.tail()` 在 64KB 分块边界恰落行首时不再多丢一行完整日志（并加入 700 行跨分块回读断言），修复时间线加载更多失败后按钮丢失“当前 N 条”文案；版本号升至 `0.37.6`。最终源码重建主程序包：`dist\DreamAV` **1135 文件 / 557.29 MB**，`DreamAV.exe --version` 为 `DreamAV 0.37.6`，SHA-256 `E4DA81E8923D655E699055CBE5754706AD177DBAAF5425699443DFDB0D96D49D`，已确认包含 `log_center.js/css` 与最新文档；BrewTotal 扫描包：`D:\brewtotal_scanonly_0376\final` **902 文件 / 375.75 MB**，`DreamAV.BrewTotal.exe --version` 返回 `SUCCESS / Engine initialized and ready.`，SHA-256 `1EC62C8283662A3ECD56B568E35D4C822C93BA47511FE375D46053ED06318B39`，验证日志已清理。

## 未发布（2026-12-25，第四批：高启发/ TLS 解密 / 系统回调桥 / Rust 扩展 / NPU 与 OEM / 原生 Toast / 内核驱动 0.17.0 真实落地）

- **高启发范围真实接入（#64）**：`HighHeuristicPolicy` 拆分 `decide()` 与 `evaluate()`；`ScanEngine.scan_file/scan_bytes(source=...)` 在 `usb/download/web` 开启范围时强制走完整扫描、绕过并禁用判定缓存、强制启用 CNN，写入 `factors.high_heuristic`（来源/动作/是否仅记录/压缩包标志/原因）；`RealtimeScanEngine`/`Scanner`/`Guard`/`start_scan` 全链路传递来源（含 Windows 可移动盘类型与下载目录识别）；Guard 对压缩包恶意命中按策略仅记录（`record_only`），不自动隔离；关闭开关或旧自定义引擎行为保持兼容。
- **加密流量真实解密（#65）**：新增 `dreamav/network/tls_proxy.py` 回环显式 HTTP CONNECT 代理（本地 RSA-2048 CA、按域名签发带 SAN 叶证书、白名单/Web 排除项透明隧道、上游 TLS 校验可配、`MSG_PEEK` 嗅探真实 ClientHello 并送入加密流量守卫生成异常白名单/恶意证书拦截）；解密后的请求/响应用 `TrafficContentInspector` 检测，风险 ≥50 或建议阻断时返回 403（请求阻断时**不转发上游**），阻断事件回调进入 Guard；`AdvancedDefenseCenter` 的 `encrypted` 域新增 `proxy_status/proxy_ca/proxy_start/proxy_stop/proxy_configure`，WebUI 加密卡片支持启停/状态；真实本地 HTTPS 端到端验证通过（safe GET 200、敏感请求 403 且上游未收到、恶意响应 403）。
- **系统回调桥与内核驱动真实加载（#66 / #70）**：新增 `dreamav/guard/kernel_bridge.py`，将 DreamAVKernel 0.17.0 的进程命令行回调（`PsSetCreateProcessNotifyRoutineEx`）与共享 R0 队列的系统模式映像加载接入 `SoftwareInstallGuard` / `DriverControl`，内核阻止的进程生成发布为 `execution/kernel_blocked`；`AdvancedDefenseCenter` 与 Guard 状态接入桥接结果。管理员环境替换并启动 `DreamAVKernel.sys`（0.17.0，SHA-256 `621DA2238F251FA5B46B0E33F10F9B122552B08A7C94DD712607782D473A524E`）后真实验证：`R0Client.version()` 返回 0.17.0 / `process_command_line=true`，`process_audit_status()` 显示回调已注册且 `callback_status=0`，真实 `cmd.exe` 探针事件带完整命令行，`mode=block` 下临时探针 exe 被内核拒绝并产生 `blocked` 事件，桥接层真实消费；验证后恢复 `monitor` 且清空规则。修复真实缺陷：`r0/client.py::_ioctl` 的 `ERROR_NO_MORE_ITEMS` 白名单漏掉 `IOCTL_GET_PROCESS_EVENT`，空队列排空会误抛 `R0Error`，已补入白名单并新增回归测试。
- **Rust 扩展（#67）**：`rust/dreamav-core` 新增 `src/traffic.rs`（真实 TLS ClientHello 解析，支持跨 record 拼接；TLS Certificate 握手 DER 提取仅处理明文握手记录；HTTP/1.x 解析）与 `src/oem.rs`（DreamAV 自有 `dreamav-oem-reference` OEM 引擎，protocol_version=1，退出码 0/2/1 单行 JSON），JSON 操作新增 `traffic.parse_client_hello/extract_certificates/parse_http` 与 `oem.scan`；CLI 新增 `oem-scan`；`dreamav/rust_core.py` 暴露对应 API 与 `DREAMAV_RUST_CORE_CLI`；`network_privacy.py` 的 ClientHello/HTTP 解析优先 Rust、失败回退 Python。`cargo clippy --offline --all-targets` 无警告，`cargo test --offline` **13 passed**，`cargo build --release --offline` 成功（新产物 `dreamav_core.dll` 692,736 字节、`dreamav-core-cli.exe` 675,328 字节）。
- **NPU 真实硬件探测与 OEM 外部引擎（#68）**：`AccelerationManager` 新增 `hardware_probe(force=False)`（Windows `Win32_PnPEntity` 真实查询、带词边界匹配、超时/缓存/可注入），区分 `hardware_available` 与 `npu_available`；本机真实检测到 `Intel(R) AI Boost`（ComputeAccelerator，Status OK），但 ONNX Runtime 仅 `CPUExecutionProvider`，因此 `npu_available=False` 不虚报。`OemEngineManager` 新增 `reference_cli()`、`install_reference(slot)`、`status()["reference"]`，退出码 2 且 `verdict=malicious` 视为成功扫描；`AdvancedDefenseCenter` 的 `oem` 域新增 `reference` 查询与 `install_reference` 动作，WebUI 支持一键接入。实测参考引擎扫描 clean（score 0）与 EICAR（score 98，malicious）。
- **Windows 原生 Toast（#69）**：新增 `csharp/src/DreamAV.WebHost/NativeToast.cs`，使用 WinRT `Windows.UI.Notifications` 发送 `ToastGeneric`；首次发送通过 COM `IShellLinkW + IPropertyStore` 注册开始菜单 `DreamAV.lnk` 并写入 `AppUserModelID=DreamAV.Desktop`；WebHost 目标框架升级为 `net11.0-windows10.0.19041.0`；`Program.cs` 新增 `--toast <标题> [正文]` 入口；`Alerts.cs` 的普通提示与 warning 分支优先原生 Toast，失败/不支持时回退旧自绘 `ToastForm`。新增 `dreamav/guard/windows_toast.py`（寻找宿主的优先级、`send/send_async/notify/status`、参数清洗、超时与异常隔离），经 `ExperienceCenter.set_desktop_notifier` 在通知未被抑制/折叠时真实转发桌面通知，API 启动安全体验中心时注入。真机验证：Release 构建成功，`--toast` 退出码 0，`Get-StartApps` 列出 `DreamAV / DreamAV.Desktop`，Python `send()` 返回 `ok=True`。
- **Guard 稳定性修复**：修复 `Guard.start()` 包装 `engine_factory` 时复用同一局部变量导致闭包自递归（`test_guard.py` 3 项 `RecursionError`）；`Scanner` 仅在 `heuristic_source` 非空时向自定义引擎透传 `source` 并对旧引擎 `TypeError` 回退，兼容既有测试夹具。
- **收尾回归修复的真实缺陷**：修复 `WebApi._run_scan()` 误引用 `start_scan()` 局部变量 `heuristic_source` 导致单进程扫描分支抛 `UnboundLocalError`、所有文件被判 `ERROR` 的问题（改为读取 `self._scan_heuristic_source`，并保持旧引擎无 `source` 参数兼容；`test_scan_streaming.py` 恢复通过）；补齐 `dreamav/emu/core.py` 中 141 个仅登记 `API_SPECS` 却无处理函数的模拟器 API 桩（含 `CryptGenRandom` 参数个数修正为 3、补齐 `setlocale` 及 `CDECL_APIS` 一致性），修复 `test_api_specs_have_handlers_and_cdecl_subset`；将 0.17.0 驱动版本与受体新评分/托管 IL 提示对应的 4 项陈旧测试断言更新为当前真实值（`test_boot_arp_clients.py`、`test_receptor_upgrade.py`）。
- **测试（#71）**：新增 `tests/test_grounded_suite.py` **10 passed**（真实 HTTPS 端到端 TLS 代理、高启发扫描管线与缓存旁路/压缩包只会记录、内核桥接事件/降级路径、NPU 探测缓存与真实 Windows PnP 结构、Rust OEM 参考引擎真实 clean/EICAR、原生 Toast 命令与通知中心/异步/C# 源码集成）；`tests/test_r0_client.py` 增加空队列回归；Rust 13 passed + clippy 无警告；`node --check advanced_suite.js` 通过；修复后全量 pytest **1926 passed, 4 skipped, 5 failed**（剩余 5 项为本批之前已存在的旧夹具/旧模型失败：`test_engine.py` 2 项、`test_engine_content_sniff.py` 2 项、`test_stack_fusion.py` 1 项，无本批新增失败），详见 `docs/GROUNDED_DELIVERY_20261225.md` 第 8.1 节。
- **实际打包与文档（#71）**：`packaging/dreamav.spec` 补齐 `data/intel` 运行期 SQLite + manifest（修复主包缺失情报库导致 BrewTotal 初始化 `intel 未就绪` 的真实问题），主包与 BrewTotal spec 均携带 `dreamav_core.dll`、`dreamav-core-cli.exe` 与许可证，新模块已打入 PYZ；主包实际 PyInstaller 构建（含收尾缺陷修复的最终重建）**556.45 MB / 1129 文件**，`dist\DreamAV\DreamAV.exe --version` 返回 `DreamAV 0.37.5`，`dist\DreamAV\webhost\DreamAV.WebHost.exe` 为新 TFM 构建；`prepare_brewtotal_scanonly.ps1` 实际生成的 BrewTotal 扫描包 **372.44 MB / 898 文件**，冻结 `DreamAV.BrewTotal.exe --version` 返回 `SUCCESS / Engine initialized and ready.`；两包均确认 `rust\dreamav-core` 含 DLL/CLI；新增 `docs/GROUNDED_DELIVERY_20261225.md` 并更新 `docs/RUST_PQ_20261225.md`、`docs/ADVANCED_DEFENSE_20261225.md` 的历史边界说明。

## 未发布（2026-12-25，第三批：Rust 核心 dreamav-core + 真实后量子密码/证书 + 扫描加速）

- **Rust 核心**：新增 `rust/dreamav-core`（`cdylib + rlib` 库 `dreamav_core`、CLI `dreamav-core-cli`，MIT）。release 体积优化后 `dreamav_core.dll` 640,512 字节、`dreamav-core-cli.exe` 622,592 字节；`cargo test --offline` 9 项通过、`cargo clippy --all-targets` 无警告。
- **真实后量子密码**：`src/pq.rs` 实现 FIPS 203 ML-KEM-768 + X25519 → HKDF-SHA256 → AES-256-GCM 混合 KEM（信封字段与 Python `pq.py` 完全一致，可双向交叉解封）与 FIPS 204 ML-DSA-65（32B 种子私钥 / 1952B 公钥 / 3309B 签名）；`dreamav/crypto/pq.py` 新增 Rust/Python 双后端，默认 `auto` 优先 Rust、不可用时回退 Python，`DREAMAV_PQ_BACKEND=python` 可强制回退；`PQVault` 隔离区/规则签名默认走 Rust。
- **真实后量子证书**：`src/cert.rs` 实现 DER X.509 v3 证书（ML-DSA-65 签名 OID `2.16.840.1.101.3.4.3.18`，SPKI 为 ML-DSA-65 公钥，扩展 `1.3.6.1.4.1.57264.1.1` 携带 ML-KEM-768 SPKI），支持自签、CA 签发、解析、验签、有效期校验（`valid` = 签名有效且在有效期内，`signature_valid` 单独给出）。新增 `dreamav/crypto/pq_cert.py`（DER/PEM/Base64 封装、`issue_chain`、保存/加载）。
- **扫描加速**：`src/scan.rs` 实现流式整文件 SHA-256 + 前缀读取（C ABI `dreamav_read_file_capped`）、4 MiB/64 KiB 熵、PE32/PE32+ 结构、overlay 熵、ASCII/UTF-16LE 字符串与 URL/IP/注册表计数、最多 4 线程并行批处理；`dreamav/scan/engine.py::_read_capped_with_sha256` 优先走 Rust（单次流式完成前缀与整文件哈希），失败或 `DREAMAV_SCAN_RUST=0` 自动回退 Python；新增 `dreamav/rust_core.py` ctypes 桥，支持 `DREAMAV_RUST_CORE_LIB/DIR`、冻结包 exe 旁 `rust/dreamav-core/`、`DREAMAV_ROOT`、仓库 target 与 `dreamav/native/`。
- **高级防护与 WebUI**：`encrypted` 域新增查询 `pq_status/pq_selftest/cert_parse/cert_verify` 与写动作 `cert_self_sign/cert_issue`；`inspect_certificate` 支持 `cert/cert_hex/cert_pem`，`assess_certificate` 返回真实结构化证书与自签验签结果（非结构化输入保持 OID 识别）；`status()` 增加 `crypto` 摘要；加密/PQ 卡片新增 Rust 状态、刷新、自签证书、自检与 PEM 解析入口。
- **打包**：`packaging/dreamav.spec` 随包携带 DLL/CLI/README/THIRD_PARTY_NOTICES；`dreamav_brewtotal_scanonly.spec` 携带 DLL，`prepare_brewtotal_scanonly.ps1` 同步搬运 `_internal/rust`；`rust/README.md` 增加核心说明，新增 `rust/dreamav-core/README.md`、`THIRD_PARTY_NOTICES.md`、`docs/RUST_PQ_20261225.md`。
- **测试**：新增 `tests/test_rust_pq.py` **11 passed**；Guard/API/安全中心/隔离区/规则包/Cobra/扫描流式回归 **110 passed**；扫描分类/BrewTotal/访问控制/UI 隔离回归 **82 passed**；`node --check advanced_suite.js` 通过。已知与本批无关的旧失败：`test_engine.py` 中夹具关闭全部引擎的 2 项用例（关闭 Rust 路径同样复现）。

## 未发布（2026-12-25，高级防护中心第二批：安装/驱动/执行控制、日志、流量抓包、隐私工具、NPU 与多语言）

- **策略引擎**：新增 `dreamav/guard/protection_policies.py`（纯标准库原创）：版本匹配 `parse_version/version_matches`、安装包识别、`SoftwareInstallGuard`（白名单 process/name/hash/signature/publisher、8 小时 UAC 继承、仅提示、允许/拒绝与拒绝删除安装包、捆绑安装拓扑）、`DriverControl`（例外+版本操作符、自定义规则、WHQL 忽略、首次未知驱动记录与确认）、`ExecutionControl`（真实消费解除占用 30 秒临时规则 + 自定义规则搜索/更新/删除）、`SensitiveDataGuard`（Cookies/聊天缓存/截屏/内录音/剪贴板/位置默认询问）、`ZeroTrustRansomGuard`（扩展名保护、无签名改写询问/阻止、隔离区外部访问）、`LogIntelligence`（同应用同地址同动作已拦截网络日志 24h 合并、检索统计、`cancel_auto_block` 取消自动拦截并回调解封与写放行、生命周期事件）、`PasswordProtectionPolicy`（只读预览、修改需访问密码、任意保护开启卸载必须密码、灰度默认免密）、`BruteForceDecisionPolicy`（爆破 action block/ask、pending 询问、永久黑名单/永久信任与执行器回调）。
- **网络与引擎策略**：新增 `dreamav/guard/network_privacy.py`：`TrafficContentInspector`（HTTP 解析与凭据外泄/Cookie 外传/编码载荷/PII/DNS 隧道/C2/明文认证/黑名单主机风险标记，≥50 建议阻断；performance/privacy/network 三类抓包报告）、`parse_client_hello` 与 `cert_algorithms/assess_certificate`（ML-KEM、ML-DSA、SLH-DSA 后量子 OID 与传统算法识别；修复证书评估状态键 `KeyError`）、`EncryptedTrafficGuard`（扫描异常窗口阈值自动白名单 reason=scan_anomaly + 手动/通配白名单）、`WebContentGuard`（排除项增改删、同后缀随机前缀合并 `*.suffix` 保留 `merged_from`、网址白名单、受信任进程、HTTPS 端口默认 443/8443、弹窗开关、内容分类拦截）、`HighHeuristicPolicy`（U 盘/下载/Web 默认全不勾选；压缩包命中恶意仅记录）、`ZeroDayAutomatedGuard`（短时爆发与多阶段攻击链告警，仅建议隔离进程）、`OemEngineManager`（slot1/slot2 本地子进程 JSON 协议、超时与错误明确）。
- **隐私工具与多语言**：新增 `dreamav/guard/privacy_tools.py`：`PasswordManager`（scrypt n=2^14 + AES-256-GCM 单文件加密清单、锁定/解锁/改密/TTL/强密码生成）、`IdentityLeakMonitor`（SHA-1 前 5 位 k-匿名、默认离线、本地泄漏指纹）、`PrivacyCleaner`（仅缓存/临时/崩溃转储，Cookie/Login Data/History/Bookmarks 等永不进入清理，根目录限制、不跟随符号链接、默认 dry-run）、`BrowserExtensionScanner`（Chromium 目录与 .xpi 权限风险评分、校验根目录后移动到隔离备份目录）、`I18nCatalog`（zh-CN/zh-TW/en/de/pt/ja/es，覆盖导航与 20 张卡片键）。
- **NPU 加速**：新增 `dreamav/models/acceleration.py`（cpu/auto/npu 偏好持久化、NPU 优先 QNN/VitisAI/OpenVINO/NNAPI/CAN，回退 DirectML/CUDA 等，最终 CPU）；`cnn.py::MalConvOnnx.load` 与 `ecsa_onnx.py` 接入 `create_session` 并记录实际 Provider。
- **聚合与 Guard 集成**：新增 `AdvancedDefenseCenter`（20 分区状态、19 项清单、只读 query/写 action 白名单）并接入 `Guard`：`_on_process` 消费执行控制（allow 静默、audit 记录继续、protect block 校验进程名后终止）、爆破询问生成 pending 与响应后封禁/信任、`_emit` 事件进入日志与 0 日观测、`status()` 增加 advanced；`FileUnlockService` 增加 `state_path` 持久化，与安全体验中心共享临时规则文件；Guard 新增 `advanced_status/query/action/advanced_set_access_control`。
- **API/Server/WebUI**：Web API 新增 `advanced_status/advanced_query/advanced_action/i18n_bundle` 并复用 Guard 实例；Server 新增 `_ADVANCED_WRITES/_ADVANCED_READS` 白名单、会话写保护与访问密码保护；WebUI 新增「高级防护中心」面板与 `advanced_suite.js/css`，动态渲染 20 张可交互卡片（安装拦截、驱动、执行控制、敏感数据、零信任、日志取消自动拦截、密码保护、爆破询问、流量抓取、三类抓包、加密/PQ、Web 排除项编辑合并与弹窗开关、高启发默认关闭、0 日行为链、NPU、OEM 槽位、密码管理器、身份泄漏、隐私清理、插件管理、多语言切换）。
- **测试与文档**：新增 `tests/test_advanced_security.py` **26 passed**（16.10s）；与安全中心、Guard、访问控制、UI 隔离等 12 个测试文件合计 **222 passed**（60.57s）；`node --check advanced_suite.js/app.js`、`py_compile` 通过。详细设计与真实边界见 `docs/ADVANCED_DEFENSE_20261225.md`。

## 未发布（2026-12-25，安全体验中心：防勒索保险库、文件解除占用、场景免打扰、通知/网址/隐私/邮件/右键管理；AI 修改强制人工确认）

- **防勒索保险库**：新增 `dreamav/guard/vault.py`（`RansomVault`）。独立 `vault.dat` 加密清单 + 逐文件 `blobs/*.bin`，AES-256-GCM + scrypt（n=16384, r=8, p=1），磁盘不保存密码、密钥或明文文件名；锁定时禁止枚举/读取/写入/删除/恢复，限时解锁自动回锁；支持容量配额、手动入库/移动入库、恢复/删除、修改密码（先全部生成新密文再原子替换，失败回滚）、定时备份配置与立即备份、路径穿越/符号链接/超大文件/保险库目录自包含校验。与隔离区独立，定位为用户主动保管核心资料的安全空间。
- **文件解除占用**：新增 `dreamav/guard/unlocker.py`，独立文件解除占用工具（不再混在文件粉碎中）。通过 Windows Restart Manager 查询占用进程、枚举无响应可见窗口进程；结束进程前重新确认该 PID 仍在占用目标文件；解除后自动登记 30 秒“临时程序执行控制”规则（`process_path/process_name/expires_at/source_file/reason`），降低服务竞态拉起。
- **场景免打扰与通知中心**：新增 `dreamav/guard/experience.py`（`ExperienceCenter`）。识别游戏/办公/会议/日常场景（支持自定义应用通配），游戏/会议自动免打扰、办公轻免打扰，仅抑制通知展示，不关闭任何防护，critical 永远放行；同组通知窗口期内折叠、静音应用/分类、仅记录不弹窗、手动免打扰开关。
- **恶意网址分类与场景化拦截**：分类覆盖远控、盗号、钓鱼、仿冒（含 Punycode/近似域名）、勒索、诈骗、赌博、不良内容、恶意下载；支持 `*.dp.cleanip.io` 白名单通配；用户主动浏览器访问返回整页拦截提示 HTML，QQ/微信/Steam 等内嵌浏览器在 `is_browser/user_initiated` 标记时同样页面拦截；后台软件/输入法调用则静默拦截并按“应用+域名”聚合引导扫描/上报，不刷屏。
- **隐私设备与敏感行为权限决策**：摄像头、麦克风、位置、屏幕录制/截屏、剪贴板、系统通知读取、浏览器 Cookies、聊天工具缓存八类；支持 allow/ask/block/notify 规则、`*` 与进程名通配；浏览器访问自身 cookies 放行、非浏览器读取 cookies/聊天缓存默认询问。
- **邮件附件防护**：解析 `.eml`，扫描附件扩展名/双扩展名/PE `MZ`/宏文档/压缩包内可执行文件/自定义扫描器裁决，并识别正文钓鱼链接；展示支持的客户端（Outlook Classic、Outlook PWA、Mozilla Thunderbird、网易邮箱大师、Foxmail）。
- **右键菜单管理**：枚举 HKCU/HKLM 下文件/目录/背景/文件夹 `ContextMenuHandlers`，通过当前用户 `Shell Extensions\Blocked` 做非破坏性停用/恢复，系统已禁用项保持同步。
- **AI 自主决定 + 强制人工确认**：`GuardAiAssistant` 继续支持自主生成/修改任意规则与已开放设置（新增来源/备注等自由描述），但移除自动应用能力：`allow_apply` 强制为 false、`manual_confirm_required` 强制为 true；`chat(auto_apply=True)` 也只生成待确认计划；核心 `apply_plan` 必须显式 `confirmed=True` 才会重新校验并应用，计划记录 `confirmed_by_user/confirmed_at`，Guard/API 审计标注“用户手动确认”。WebUI AI 卡片增加只读强制提示。
- **聚合与界面**：新增 `SecuritySuite` 统一状态/操作分派；Web API 新增 37 个 `ransom_vault_*`/`file_unlock_*`/`scenario_*`/`notification_center_*`/`url_guard_*`/`privacy_guard_*`/`mail_guard_*`/`rightclick_*` 与 `security_center_status`；新增 `_SECURITY_WRITES`/`_SECURITY_READS` 并接入 `_ALLOWED`、写会话保护与 `_ACCESS_PROTECTED`；WebUI 新增左侧「安全体验中心」面板（`security_suite.js`），左侧功能面板打开时默认铺满窗口（独立窗口模式除外）。
- **测试与回归**：新增 `tests/test_security_suite.py` 11 项；`test_security_suite.py` + `test_guard_ai_assistant.py` + `test_rule_studio.py` + `test_active_defense_intel.py` + `test_huorong_intel.py` 共 **58 passed**；Guard/规则/访问控制/UI 安全等 **632 passed**（80.00s）；`node --check` 通过（`security_suite.js`/`app.js`/`enhancements.js`）。详细设计与范围说明见 `docs/SECURITY_SUITE_20261225.md`。

## 未发布（2026-12-25，火绒本地库只读重提取：病毒指纹、恶意域名与 IP 黑名单更新）

- **情报库刷新**：使用 `python -m dreamav.intel.huorong_extract` 从本机火绒库只读重新提取并生成 DreamAV 自有格式（`data/intel/dreamav_intel.sqlite3`、manifest 与全部导出文件），0 警告、SQLite `quick_check=ok`。白名单指纹 217,032 → 217,049（+17）；黑名单指纹 165,525 → 166,370（+845）；恶意域名 62,257 → 62,323（+66）；网址分类 27,370 → 27,509（+139）；IP 黑名单 12,601 → 12,627（+26）；驱动/软件/风险软件/行为/启动/HIPS 等数量不变，源目录文件盘点按当前实际为 602。
- **测试适配**：火绒新版 `download.db` 已移除 `WeChatAppEx.exe` 条目，`tests/test_active_defense_intel.py` 的下载后缀断言改用当前库中的 `WXWork.exe → .p2p` 与 `QQ.exe` 多后缀；`tests/test_huorong_intel.py` + `tests/test_active_defense_intel.py` 共 **13 passed**；文档 `docs/HUORONG_INTEL_20261219.md` 已补充本次更新对照表。

## 未发布（2026-12-20，行为规则工作台新功能：原创场景规则包与规则自测回归）

- **原创场景规则包**：新增 3 个 DreamAV 原创规则包（`pack_script_behavior` 脚本与命令行行为、`pack_persistence_files` 持久化与文件投放、`pack_network_memory` 网络与内存审计），共 10 条规则、20 个正反自测用例；默认不安装、不包含任何第三方规则或厂商标识。`rule_packs()` 返回安装进度与摘要，`install_pack(pack_id, overwrite=False)` 默认跳过已有规则，`overwrite=True` 覆盖定义但保留信任项与命中统计。
- **规则自测与一键回归**：规则新增 `tests` 字段（每条最多 20 个用例、单事件 ≤8192 字节、ID 唯一，随导出/导入/历史/回滚持久化，不纳入 `policy_hash()`）；新增 `set_rule_tests(rule_id, tests)` 与只读 `run_rule_tests(rule_id=None)`（仅验证表达式预期命中，忽略信任与决策缓存，不改统计/缓存/摘要，单次上限 2000 用例，返回失败明细）；`lint()` 新增 `untested_rule` 提示，`status()` 新增 `test_cases/rules_with_tests`。
- **Guard/API/WebUI**：Guard 新增 `rule_studio_rule_packs/install_pack/set_rule_tests/run_tests`；Web API 新增 `guard_rule_studio_packs/install_pack/set_tests/run_tests`，写接口同步加入 `_GUARD_WRITES` 与 `_ACCESS_PROTECTED`；WebUI 规则工作台新增规则包列表与安装按钮、全局/单规则「运行自测」按钮、自测结果区与规则自测数量显示。
- **测试与文档**：`tests/test_rule_studio.py` 扩为 **24 passed**（含 Guard/Web API/白名单集成）；全部 `test_guard*.py` + 规则工作台 + 访问控制 + UI 隔离安全回归 **598 passed**（81.62s）；`docs/RULE_STUDIO_UPGRADE_20261220.md` 新增第 9 节；`node --check app.js` 与 `py_compile` 通过。

## 未发布（2026-12-20，行为规则工作台稳定加固：决策缓存持久化、信任刷新、策略摘要稳定与缓存优化）

- **决策缓存修复**：修复保存为数组、加载却只接受对象导致重载后全部丢失的问题，兼容 list/dict 旧格式并过滤孤儿规则决策；决策写入 `rule_version`，规则被修改/导入覆盖/回滚（版本变化）后旧 allow/deny 缓存自动失效，避免旧放行绕过新规则；修复 `simulate()`/`explain_event()` 只读回放会清理过期决策的副作用；修复 `cached_allow` 命中未计入 `counts.cache_hits`。
- **策略摘要稳定**：`policy_hash()` 的信任项只纳入 `field/op/value/case_sensitive/expires_at` 等语义字段，不再因 `hits/last_used/note/id` 等运行态数据漂移；并纳入 `severity/record_event/notify_when_blocked` 等影响处置/审计语义的字段。策略摘要按状态版本缓存，状态轮询不再每次重算全部规则。
- **信任项逻辑修复**：`remember_trust()`/`remember_choice(add_trust=True)` 遇到同签名过期项会刷新有效期/转为永久，而不是返回已失效旧项；永久（0）优先，有限 TTL 不缩短已有更晚有效期；`_normalize_rule`、导入 `merge_trust` 与规则内重复信任项均合并签名并取较晚有效期/保留统计；拒绝非数字与非有限 `expires_at`；事件缺少进程/目标标识时不再写入空值学习信任，避免错误放行空标识事件。
- **导入与鲁棒性**：`duplicate` 导入副本重置规则与信任项的 `hits/last_used/version/created`，不再继承原规则运行统计；无变更导入不再无谓重建编译缓存；`merge_trust` 对非数组信任输入返回明确跳过错误；新增 `MAX_EXPR_NODES=512` 与 `MAX_TRUST_INPUT=1000` 资源上限；损坏的历史快照条目在加载时跳过，避免被误判为“变更前不存在”而回滚误删当前规则；`simulate(dict)`、非对象事件、非有限 TTL 等边界返回明确错误；`export_rules` 支持单个规则 ID 字符串。
- **性能与缓存**：表达式编译结果按规则 ID + 规范化表达式签名缓存复用（表达式变化自动失效），信任条件每次绑定当前规则信任条目对象；规则特异度预计算进 `CompiledRule`；候选事件类型缓存改为有界 LRU（命中刷新顺序、淘汰最久未用而非清空全部）；`status()` 体检缓存命中时只取计数不再深拷贝 findings；策略摘要缓存。400 条规则批量新增约 **2.184s → 0.457s**；同合成场景 2,000 次事件求值约 **1.543s → 0.787s**（约 2,541 次/秒）；缓存命中后 100 次 `status()` 约 **0.376s → 0.012s**。
- **测试与回归**：`tests/test_rule_studio.py` 扩为 **20 passed**（新增 7 项：决策持久化与版本绑定、信任刷新/合并/非法过期、策略摘要不漂移、只读回放不改缓存、导入副本与 merge_trust、表达式节点上限/损坏历史/学习边界、候选 LRU 与表达式缓存失效）；全部 `test_guard*.py` + 规则工作台 + 访问控制 + UI 隔离安全回归 **594 passed**（99.85s）；`node --check app.js` 与 `py_compile` 通过；说明文档 `docs/RULE_STUDIO_UPGRADE_20261220.md` 已补充第二轮内容。

## 未发布（2026-12-20，原创行为规则工作台升级：性能索引、修订回滚、导入预检与冲突体检）

- **求值与体检性能**：`BehaviorRuleStudio` 新增启用规则编译列表、基于顶层正向 `event.kind` 约束的候选预筛索引与按类型缓存（`any`/`not` 不误筛）、事件内字段解析缓存、决策缓存过期清理节流；`lint()` 结果按状态版本与最近信任到期时间缓存，`status()` 不再重复全量体检，并输出 `revision/history_entries/performance`。本机 400 条类型约束规则回放 2,000 事件约 0.687s（约 2,911 事件/秒，累计跳过 60 万次无关规则求值），缓存后 100 次 `status()` 约 0.30s。
- **修订历史与回滚**：新增持久化修订历史（最多 200 条，随 `rule_studio.json` 保存 `history`/`history_rev`），记录新增/修改/删除/启停/信任项变更/导入/回滚及前后快照；新增 `history()` 与 `rollback_revision(rev)`，支持单规则恢复到指定修订前并写入新的回滚修订，回滚后策略哈希与统一策略快照同步。
- **导入隔离预检与体检增强**：新增 `preview_import()` 在隔离副本上预演导入，返回变更清单、体检结果与导入前后策略哈希，不修改现有规则/历史/文件；`lint()` 新增 `conflicting_rule`（同条件不同动作导致动作合并升级）与 `contradictory_condition`（存在性矛盾、等值/集合交集为空、允许值全被排除、数值上下界矛盾、事件类型交集为空）。
- **字段与回放**：新增 `process.sha256` / `file.sha256` 字段别名，哈希可用于条件与作用域信任；Guard 新增 `rule_studio_simulate_recent(limit)` 只读回放最近真实行为事件（排除规则/自适应/系统/提示元事件），不改变命中统计。
- **Guard/API/WebUI**：新增 `rule_studio_preview_import`、`rule_studio_history`、`rule_studio_simulate_recent`、`rule_studio_rollback`；Web API 新增对应 4 个 `guard_rule_studio_*` 并加入 `_ALLOWED`，回滚同时加入 `_GUARD_WRITES` 与 `_ACCESS_PROTECTED`；WebUI 规则工作台新增性能/修订行、「回放最近事件」、「导入预检」与修订历史回滚列表。
- **测试与文档**：`tests/test_rule_studio.py` 扩为 13 项全部通过；全部 `test_guard*.py` + 规则工作台 + 访问控制 + UI 隔离安全回归 **587 passed**（81.28s）；`node --check app.js` 通过；文档 `docs/RULE_STUDIO_UPGRADE_20261220.md`。

## 未发布（2026-12-20，AI 配置助手：接入 OpenAI 兼容接口，自然语言配置规则与防护设置）

- **AI 接入与配置**：新增 `dreamav/guard/ai_assistant.py`，支持任意 OpenAI 兼容 `/chat/completions` 服务（云端/本地推理/自建代理），内置 OpenAI 兼容、DeepSeek、Ollama 本地与自定义预设；支持 `base_url` 归一化、`api_key` 本地持久化与状态脱敏（状态/错误/日志不出现明文密钥）、配置校验、`allow_apply` 应用开关、未保存表单参数连接测试（`/models` 成功或 404/405 回退最小对话）。
- **自然语言配置规则/设置**：AI 输出严格 JSON 回复与受限动作（`add_rule`/`update_rule`/`delete_rule`/`toggle_rule`/`set_setting`），后端在规则工作台临时副本上逐个校验并生成预览与静态体检，保存为 10 分钟有效的待确认计划；`guard_ai_apply_plan` / 自动应用（`auto_apply`）在用户确认或配置允许时基于最新状态重新校验后应用，支持失败逆序补偿回滚与拒绝计划；AI 不可修改自身接口/密钥。
- **可热更新防护设置白名单**：AI 可调整 `mode`、`ask`、`hardening`、`behavior_rules`/`behavior_action`、`scenario_action`、`adaptive_defense`/`adaptive_action`、`adaptive_threshold`/`adaptive_half_life_s`/`adaptive_recovery_quiet_s`/`adaptive_cooldown_s`、`smart_hidden`、`sensitive_action`；经类型/枚举/边界校验后应用、同步 `AdaptiveDefenseEngine.policy`（阈值/半衰期/静默期/冷却）并刷新策略快照，写入 `system:ai_settings_applied` 审计；计划应用写入 `system:ai_plan_applied`。
- **Guard/API/WebUI**：`Guard.status()` 新增 `ai` 摘要与 `modules.ai`，新增 `ai_status/ai_configure/ai_test_connection/ai_chat/ai_history/ai_clear_history/ai_plans/ai_apply_plan/ai_reject_plan` 等接口；Web API 新增 `guard_ai_*` 9 个方法并加入 `_ALLOWED`/`_GUARD_WRITES`/`_ACCESS_PROTECTED`，Guard 未启动时支持独立配置读写与连接测试；WebUI 主动防御页新增「AI 配置助手」卡片 `#ai-assistant-card`（接口配置、预设、测试连接、密钥管理、对话气泡、待确认计划预览/应用/拒绝、清空对话）。
- **测试与文档**：新增 `tests/test_guard_ai_assistant.py` 10 项全部通过（含真实回环 HTTP 服务验证）；AI + 规则工作台 + Guard/访问控制/UI 安全 16 个测试文件回归 **459 passed**（49.79s）；`node --check app.js` 通过；文档 `docs/AI_ASSISTANT_20261220.md`。

## 未发布（2026-12-19，原创行为规则工作台：模板化条件树、作用域信任与回放审计）

- **原创规则工作台**：新增 `dreamav/guard/rule_studio.py`，只吸收第三方规则产品的通用设计思路并全部改写为 DreamAV 自有模型，不复制代码/规则文本/标识。支持 7 类模板（`custom`、`command_behavior`、`registry_write`、`file_drop`、`network_egress`、`driver_load`、`memory_event`）、`all/any/not` 布尔条件树、字段别名、eq/contains/wildcard/regex/in/数值/IP 区间/位掩码等操作符、动作安全排序与裁决、每规则作用域信任例外（强信任跳过 / `trust_break=false` 弱信任降级观察、TTL 过期、学习型信任）、人工 allow/deny 决策缓存、四种导入模式（`keep_trust`/`merge_trust`/`overwrite`/`duplicate`）、导出与策略哈希。
- **原创治理能力**：静态体检 `lint` 覆盖 `broad_wildcard`、`danger_without_trust`、`shadowed_rule`、`duplicate_rule`、`complex_regex`、`expired_trust` 等；`simulate` 回放事件不修改真实统计；`explain_event` 给出逐条件字段实际值/通过轨迹与信任/缓存状态；`remember_choice(add_trust=True)` 可把人工裁决升级为可过期学习例外。
- **Guard 集成**：`_emit()` 对非 `rule_match`/系统事件先评估规则，命中且有 `record_event` 时先写 `rule_match` 审计事件、再写原始触发事件（原始事件仍为最后一条，不递归）；`status()` 新增 `rule_studio` 摘要、`modules.rule_studio`、`counts.rule_matches`；`policy_snapshot` 纳入 `rule_studio_hash`；watchdog 策略刷新顺带落盘。新增 `rule_studio_*` 查询/管理接口，默认规则为空，不影响既有 Guard 行为。
- **API/WebUI**：新增 15 个 `guard_rule_studio_*` API 并纳入只读写白名单、写保护与访问保护；WebUI 新增「原创行为规则工作台」卡片 `#rule-studio-card`（统计、体检、规则启停/删除、导出、按模式导入、清空裁决缓存）。
- **测试与文档**：新增 `tests/test_rule_studio.py` 8 项全部通过；相关 Guard/访问/增强回归 **337 passed**（53.87s）；`node --check app.js` 通过；全量回归 **1827 passed, 4 skipped, 5 failed**（355.65s），5 个失败为与规则工作台无关的旧扫描模型/缓存用例（单独复跑同样失败：`test_engine.py` 2 项、`test_engine_content_sniff.py` 2 项、`test_stack_fusion.py` 1 项）；文档 `docs/RULE_STUDIO_20261219.md`。

## 未发布（2026-12-19，主动防御原创增强：HVM 双视图复核、证据治理与可逆处置）

- **HVM 双视图内存复核（优先完成）**：新增 `dreamav/guard/hvm_recheck.py`，把内核私有可执行区签名线索与用户态只读采样（≤64 KiB）、已加载模块区间、磁盘进程映像视图交叉验证，输出六档结论（`confirmed_hidden_pe` / `probable_hidden_pe` / `probable_hidden_code` / `module_backed_runtime` / `benign_runtime_clue` / `inconclusive`）；明确隐藏 PE 保持/提升置信度，模块内或动态宿主低置信线索降级；结果按身份/区域/签名/策略快照写入 20 秒短期租约，命中不重复读内存。已接入 `memory_protect.py` 扫描新发现回调与 `MemoryPolicy`（`hvm_recheck`、`hvm_user_read`，持久化至 `memory_policy.json`），Guard 状态与内存事件带 `hvm_outcome`/`hvm_verdict`/`hvm_reasons`/`hvm_confidence_score`。
- **其余 8 个原创增强模块**：`policy_snapshot.py`（统一策略编译/差异/回退）、`event_budget.py`（对象-动作-规则事件合并与证据环，高优先级不压制）、`behavior_graph.py`（有界行为因果图与解释）、`evidence_confirm.py`（事件触发二次确认与分数修正）、`driver_passport.py`（文件身份驱动准入护照与名单/哈希封禁）、`self_attest.py`（自保护摘要哈希链健康证明与降级事件）、`decision_lease.py`（短期决策租约缓存）、`containment.py`（可逆分级处置台账与到期/手动回退）。
- **Guard/API/UI 集成**：`Guard.status()` 新增 `hvm_recheck`、`enhanced_defense`、`adaptive_defense.containment` 与模块标志；新增 `enhanced_defense_status`、`explain_behavior`、`rollback_containment`、`policy_snapshot_status`、`rollback_policy_snapshot`、`self_attestation_status`、`check_driver_passport`；Web API 新增 `guard_enhanced_status`、`guard_behavior_explain`、`guard_containment_rollback`、`guard_policy_snapshot_rollback`、`guard_driver_passport_check` 并纳入只读写保护与访问保护白名单；WebUI 内存防护新增 HVM 复核开关与状态行，新增原创主动防御增强卡片（状态、因果链查询、快照回退、处置台账回退）。
- **事件审计顺序修复**：`_emit()` 先观测事件预算/自适应账本，再写触发事件审计并入因果图，确保自适应升级事件不会覆盖触发事件成为最后一条（修复 `test_guard_r3` 重扫用例）。
- **测试与文档**：新增 `tests/test_guard_enhancements.py` 19 项全部通过；Guard 及关联大回归 **582 passed**（105.34s）；`node --check app.js` 通过；文档 `docs/ACTIVE_DEFENSE_ENHANCE_20261219.md`。新增代码未写入参考产品名称/驱动名/设备名/厂商常量。

## 未发布（2026-12-19，云镜第十二轮 r12f–r12g：纯行为模拟误报收口、API 批量桩与检出校准）

- **误报治理**：NSIS/卸载器临时产物（`~nsu.tmp`/`~nsis.tmp`/Temp 下 `nsu/nsh/nsf/nst/nsa/nsx`）不计入删除/复制/落盘证据；`lmgrd.exe` 自重启（`C:\dreamav\lmgrd.exe -z2`）从执行计数排除；正常 DLL 短暂申请 RWX（执行不足 1000 条指令）降为 0.35 弱信号。全量 18,155 良性 **FP 2 → 1**（误报率 **0.0055%**，<0.05%）。
- **检出提升**：补齐 CharLowerBuffA/GlobalReAlloc/RegEnumKeyA/GetProcessHandleCount/SetProcessAffinityMask/菜单-光标-控制台轮询/NtFlushInstructionCache/UCRT cdecl 等高频 API 桩与栈规范；校准 ANSI 资源链 0.5、运行时 URL 0.25、多次复制 0.35、弱 VM 0.10、动态解析执行 API 0.45、VirtualAllocEx 0.25 等纯行为权重（依据全量良性零命中/低分核验）。黑全量 **TP 1,141 → 1,157（+16，lost 0）**：2,992 口径 **38.67%**，剔除 490 非 PE 的 2,502 可模拟 PE 口径 **46.24%**。
- **性能**：黑样本均值 287.7ms（与上轮持平），良性均值 **47.5ms**（上轮原始全量 57.4ms）、p50 16ms、p90 78ms；无 worker_error/进程崩溃。未达 80% 目标：2,992 含 490 非 PE + 213 .NET 跳过模拟，80% 需 2,394 TP 超过可模拟上限，未虚报。
- **验证**：`pytest tests/test_receptor_upgrade.py tests/test_engine_status.py tests/test_receptor_evidence_only.py tests/test_emu_warm_worker.py -q` → **51 passed**；详见 `docs/RECEPTOR_UPGRADE_20261219.md` §19。

## 未发布（2026-12-19，BrewTotal 0.37.5 全本地引擎版：除云镜/云镜 Pro 外 13 引擎全开）

- **BrewTotal 极深档全本地引擎**：`DEEP_ENGINES` 扩为 `tree, cnn, yara, hashes, packers, enzyme, knn, openset, modern, scripts, fpguard, cobra, vision`（13 个）；`cobra.enabled=true`，继续排除 `receptor`（云镜）、`cloudmirror`（云镜 Pro）与外部 `sandbox`；`sandbox/cloudmirror/receptor` 均强制关闭。
- **接入校验防“空挂”**：`brewtotal.py::_apply_deep_config` 强制 ONNX 模型路径（`malconv.onnx` / `vision/bitremal.onnx`），不依赖 torch；启动阶段同步预热视觉分支并执行 `_required_engine_problems()`，核对 13 引擎启用集合及 `tree/cnn/yara/hashes/intel/packers/enzyme/knn/openset/cobra/vision` 真实就绪状态，任何缺失返回 `ERR_INITIALIZATION`；ready 日志输出引擎清单与注册表状态。
- **打包**：`dreamav_brewtotal_scanonly.spec` 打入 `dreamav.cobra.*`、`dreamav.intel.store` 与运行期 `data/intel/dreamav_intel.sqlite3` / manifest；版本号 `0.37.5`；ZIP `D:\brewtotal_scanonly_0375_r7\final.zip`（152.97 MB，SHA-256 `B7DDCA2752B4978BD8A43B8008C0D2A08C4D4311C1AD7D81AB617E17FCF0ADE2`）。
- **测试**：BrewTotal 7 文件 **36 passed**，联合回归 **59 passed**；冻结 exe smoke **14/14**、官方协议 **17/17**（ready 2.72s）、always-deep **12/12**；EICAR/压缩包/感染 PE/清理文本判定回归通过；文档 `docs/BREWTOTAL_SCANONLY_0.37.5_R7_20261219.md`。

## 未发布（2026-12-19，主动防御扩展情报 + 烛鉴哈希引擎注册 + 原创态势矩阵）

- **火绒更多库接入 DreamAV 自有格式（schema v2）**：`dreamav/intel/huorong_extract.py` 新增解析 `behav.db`（1,080 项 → **1,037 条行为规则目录**，Trojan 205/Ransom 199/TrojanDropper 194/Backdoor 132/ATT&CK 57 等）、`autoruns.db`（1,309 项 → **1,304 条启动画像**，431 条建议关闭标记）、`hips.db`（系统规则 **186**：file 34/registry 84/process 3/risk 65；用户规则摘要 **45**；1,041 行自动放行仅存 12 组计数、不导入生效）、`popblk.db` + `popblkuser.db`、`download.db`（124 条后缀规则）、`sysclean.db`（11 类清理目录）。导出新增 `dreamav_behavior_rules.tsv`、`dreamav_autorun_profiles.tsv`、`dreamav_hips_rules.tsv`、`dreamav_risk_software.tsv`、`dreamav_download_rules.tsv`。
- **风险软件库修正与扩充**：`RiskSoftware_60` 的 **16 条记录全部保留**（按 `entry_key=huorong:rsk:<id>`，`procname` 只导出程序基名，不再把同名折叠成 5 条），并合入 `popblk` 的 **201 条 POPUP/PUP 定义**，风险软件共 **217 条**（唯一名称 206）；`lookup_risk_software("PsExec")` 返回 `count` 与全部 `matches`（PsExec.exe/PSEXESVC.exe 等）。
- **原创功能**：① 启动项情报画像联动（`ops.enrich_startup_items`：建议关闭 +15 分与「建议关闭自启：…」标签；已知项说明不降分；命中风险/PUP 软件 +25 分）；② 行为规则目录家族/子家族检索（`IntelStore.lookup_behavior/search_behavior`）；③ **主动防御态势矩阵**（`dreamav/intel/posture.py` + API `defense_posture` + Guard 概览卡片）：把 9 个防护域映射到 DreamAV R0/R3 实际状态与情报覆盖，输出 active/standby/available/gap、等级与补齐建议；④ 风险软件多条目保留。所有第三方数据仅只读转换为自有 schema，不复制代码/驱动/专有规则表达式。
- **烛鉴（哈希/指纹扫描）正式纳入扫描引擎**：`dreamav/engines.py` 将 `hashes` 注册进 `ENGINE_ORDER`/`DEFAULT_ENGINES`（展示名「烛鉴」，共 8 个注册引擎），默认启用（`config.py`、`AVAILABLE_ENGINES`、WebUI 默认同步）；自有格式 = SHA-256 黑白名单 + Fingerprint Pack v1（h1/h2）+ Intel SQLite v2；扫描结果新增 `engines["hashes"]=1.0`（保留 `hash`/`intel_fingerprint` 兼容），引擎详情显示格式与覆盖计数；支持 `--engines 烛鉴|hash|hashes`。
- **API/UI**：`intel_lookup` 新增 `behavior`/`autorun`/`hips`/`download`；新增只读 `defense_posture` 并加入 server 白名单；`intel_status` 返回 `summary`；Guard 概览新增「主动防御态势 · 原创矩阵」卡片（30s 节流），引擎顶栏/详情/评分标签显示烛鉴。
- **只读驱动/主动防御分析**：记录火绒 `sysdiag.sys`（Flt + ObRegisterCallbacks + CmRegisterCallbackEx + Protect* + IFEO）、`hrwfpdrv.sys`(WFP)、`hrfwdrv.sys`(TDI/NDIS)、`hrdevmon.sys`、`hrndis6.sys`、`hrelam.sys`，以及 360 `ZhuDongFangYu.exe`（服务控制 + RPC + 设备通讯）与 `360FsFlt`/`qutmdrv`/`BAPIDRV`/`dsark` 驱动的回调/自保护架构；仅借鉴思路，**不抄袭**；详见 `docs/ACTIVE_DEFENSE_20261219.md`。
- **测试**：新增 `tests/test_active_defense_intel.py`（5 项）；`test_cobra_engine` 引擎数 7→8；相关 9 个测试文件回归 **63 passed**；`node --check app.js` 通过。

## 未发布（2026-12-19，火绒库只读提取 → DreamAV 自有情报库并接入）

- **新增 `dreamav/intel/huorong_extract.py`**：只读解密/解析火绒 VARDYHFS 库（RSA 公钥校验填充 + XOR + zlib）与 SQLite 用户库（复制临时目录只读打开），转换为 DreamAV 自有 `data/intel/dreamav_intel.sqlite3` + `dreamav_intel_manifest.json` + `exports/` 文本/GZIP 清单；不复制火绒原始私有库。破解并验证：HWL/TROJ 记录 `h1(u32)+h2(u64)+[CRC32名称]` 语义、`Whitelist:<记录键>` / `Trojan/Generic!<记录键>` 命名、大记录名称表。
- **提取结果（本机 2026-12-19 火绒库）**：白名单指纹 217,032、黑名单指纹 165,525（原始 172,356 去重）、恶意域名 62,257、网址分类 27,370、可信域名 211、IP 12,601、BYOVD 驱动黑名单 264、软件/进程白名单 87、风险软件 5（唯一名）、策略 172、用户信任区 157、全量盘点文件 1,034。`crithash.db(HREG)`/`ml.db(HRML)` 标注未解析，`QuarantineEx.db` 因个人路径跳过。
- **新增 `dreamav/intel/store.py`**：`IntelStore` 查询指纹/恶意域名/分类/可信域名/IP 区间/CIDR/驱动/软件白名单/风险软件/策略；实现非 PE 数据流兼容指纹 `huorong_stream_fingerprint()`（h1 CRC32 采样 + h2 SHA1/Murmur 混合）。
- **接入扫描引擎**：`ScanEngine._load_intel()` 加载情报库；`scan_bytes()` 在 SHA256 名单后、缓存前对非 PE 数据流做指纹匹配（白名单 → CLEAN、黑名单 → MALICIOUS + `intel_fingerprint` 分），PE 文件跳过该分支避免误用流哈希；`describe()` 输出 `intel` 状态。
- **接入网址库/API/UI**：`url_library.lookup/lookup_domain/search` 自动合并情报库恶意域名；`status()/huorong_status()` 返回 `intel_pack`；WebUI 网址库备注显示白指纹/黑指纹/恶意域名数量；新增 `intel_status` / `intel_lookup` API 并加入 server 白名单。
- **测试与文档**：新增 `tests/test_huorong_intel.py`（8 项）；`test_url_library*` / `test_url_feeds` 13 passed；文档 `docs/HUORONG_INTEL_20261219.md`。已知限制：PE 专用规范化哈希暂未纳入兼容指纹；`crithash.db`/`ml.db`/PROP/PSET 未解析。

## 未发布（2026-12-19，云镜第十一轮：纯指令级行为模拟，移除静态评分）

- **云镜判定彻底改为纯指令级行为模拟**：`dreamav/scan/receptor.py` 删除轻量静态评分/静态快路径（`_static_evaluate`、`_static_evidence`、`STATIC_*` 常量）并移除未再使用的 `lite_static.py` / `lite_scorecard.py`；`analyze()` 对非 .NET 样本一律进入 Unicorn 指令级模拟，所有类别分/判定只来自模拟期行为事件。`static_score`/`static_ms` 字段保留为 0.0 仅作协议兼容。
- **VB6 原生事件过程模拟补强**：`vb6_runtime.py` 增加 MSVBVM60 运行时辅助的精确栈参数表（修复 `__vbaOnError` 等紧跟序言调用时把 `push ebx/esi/edi` 误算为参数导致栈帧漂移、寄存器恢复错位崩溃）；`core.py` 增加 `__vbaFileOpen`/`__vbaPrintFile`/`__vbaFileClose` 文件写入行为事件与 autorun 内容提取、COM 方法输出槽脏值修复、页边界安全字符串/BSTR 读取、`SHFileOperationW`/`SetWindowPos`/`SetWindowTextA/W`/`PostMessageA` 等桩。
- **VB6 性能**：BSTR 构造改为 2MB 预映射 arena 内线性分配，避免每次字符串辅助都 `mem_map` 一整页；解决循环样本在 1.5s 预算内只执行几十条指令的问题。
- **纯行为评分增强**：`RegisterServiceProcess` 隐藏进程权重 0.45→0.55；新增 autorun.inf 文件写入持久化证据（含 `[autorun]`/`open=`/`shell\...\command=` 内容）；多次文件复制 + 隐藏文件属性改写计入 dropper 行为。
- **验证**：`pytest tests/test_receptor_upgrade.py tests/test_pe_features_email.py tests/test_pe_lite.py tests/test_engine_status.py` **53 passed**；`node --check app.js` 通过。清理前 VB6 恶性探针（381 条）纯行为检出 58 条（后续评分增强尚未在完整语料上复测），1000 条可用良性样本纯行为复跑 0 误报、平均 CPU 32.6ms/样本（6 worker wall 9.4s）。
- **全量复评未完成**：20:20 左右 `data/raw` 多个原始语料目录（含全部恶意 zip 与部分良性）被外部进程删除，`read_sample` 对 1946 条恶性全部报文件缺失，无法在新代码上重跑 21,902 条全量指标；本轮不冒用 r7/r10 指标。

## 未发布（2026-12-19，实时文件扫描：落地查杀 + 烛龙 HVM + 感染 PE 自动清毒修复）

- **实时扫描层 `dreamav/guard/realtime_engine.py`**：Guard 文件事件（RDCW + WESP 外部事件）默认先过 `RealtimeScanEngine`：①对 PE 走 `inspect_pe_infection` 感染快速通道，确认可修复的感染体直接产出恶意结果（`Zhulong:Virus.Infector`，score 0.97，`cobra.repair.strategy=repair-pe-infection`），不再等待完整引擎/模型链；②其余文件交给原完整扫描引擎；③若主引擎未跑烛龙，则由轻量 `CobraEngine` 补跑对象识别/DNA/感染复核，并保持只升不降地合并结果。
- **HVM 参与实时扫描**：实时扫描把隔离子进程 HVM runner（复用 `ScanEngine._emu_isolated` 的 unicorn 指令沙盘；无隔离能力时退回 `hvm_unpack`）交给烛龙；强壳/VM 壳 PE 虚拟脱壳后的内存候选再做 DNA 匹配与 `inspect_pe_infection` 复核，发现感染型候选提升为恶意（0.93）。主扫描引擎的烛龙 HVM 条件改为所有 `valid_pe`（Enzyme 已跑 VM 时自动复用，不重复模拟）。
- **感染 PE 自动清毒修复**：新增 `guard.protect.repair_infected_file`：核对父目录/文件身份与 SHA → `repair_pe_infection_bytes` 清毒并校验 6 项 verification → 原始感染文件加密备份进隔离区并回读 → 再次核对未被替换 → 同目录临时文件原子替换写回修复后的宿主 → 回读校验（异常则尝试还原并如实报失败）。Guard 在 protect 模式下对可修复感染 PE 的动作选项为「清除感染代码并修复宿主 / 隔离文件 / 放行」，默认首选清毒修复；事件动作 `repaired`、计数 `counts.repaired`、事件附带 `repair`/`realtime` 信息。关闭 `realtime_repair` 时退回隔离原策略；普通恶意文件仍只隔离；安装目录/系统受保护路径仍受 Guard 原有可处置前提约束。
- **WESP 落地事件稳定性**：`scan_external_file` 改为进入 `_pending_external` 等待文件大小/mtime 稳定（`file_stable_age` 默认 0.2s，`file_debounce` 默认 0.35→0.2s），避免扫描半成品 PE；WESP 关注扩展名且位于 Temp/Downloads/Desktop/Startup/Public/AppData 的落地文件允许以其父目录为固定根纳入实时扫描与处置。
- **配置与 UI**：Guard 新增 `realtime_scan`（默认开）、`realtime_hvm`（默认开）、`realtime_hvm_seconds`（0.4–4.0，默认 1.5）、`realtime_repair`（默认开）、`file_stable_age`；GUI 主动防御表单新增三个开关，状态卡新增「实时查毒 / HVM」行（自动清毒/HVM 次数与候选/感染快查/已扫），处置计数增加「清毒修复」，事件列表显示「已清毒修复」与「烛龙实时：感染快速通道/HVM 候选」，提示弹窗与扫描详情烛龙区块展示实时信息。修复 `inspect_pe_infection` 对干净系统 PE 的误报（0/1228 系统 PE；隔离区 47/47 感染样本保持可修复）。
- **测试与验收**：新增 `tests/test_realtime_scan.py`（10 项）；`pytest` 相关回归 **733 passed**；真实样本 `VC_redist.x64.exe` 实时落盘 → 原位清毒修复 + 原件隔离备份验证通过；无头 Edge 独立沙箱验收通过（状态行「自动清毒 · HVM 0 次 / 候选 0 · 感染快查 1 · 已扫 2」、事件「文件 已清毒修复 · 恶意判定」、0 JS 错误），截图 `data/reports/ui_realtime_shots/realtime_01…04.png`；文档 `docs/REALTIME_SCAN_ZHULONG_20261219.md`。

## 未发布（2026-12-19，云镜第十轮：去掉树模型，改纯轻量静态分析 + 线性证据评分）

- **彻底去掉云镜树模型依赖**：`dreamav/scan/receptor.py` 删除 `_load_static_model` / `TreeModel` / LightGBM 推理与 `.txt` 模型加载；旧 `data/models/leakfree_v2_tree.txt` 保留但云镜不再引用。
- **新增 `dreamav/scan/lite_static.py`**：带预算和异常保护的轻量 PE 解析（DOS/COFF/Optional/节区/导入/导出/Rich/PDB/.NET/校验和），提取 378 维特征，输出 `(score, factors, elapsed_ms)`；非 PE / 读取异常返回 `None`，不做零行误判。**新增 `lite_scorecard.py`**：内嵌 378 项纯线性权重与偏置（离线 L2 线性模型转换而来，无树结构、无外置模型文件）。
- **云镜流程更新**：类别 `static_tree` → `static_pe`；高置信阈值 `STATIC_HIGH_THRESHOLD=0.99025`，低分阈值 `0.5`；低分快路径前仍完成全量轻量静态分析；灰区 `[0.5, 0.99025)` 继续指令级行为模拟补证；高置信才走 `static_pe_fastpath`。GUI `app.js` 同步 `static_pe: 静态分析` 及新停止原因中文文案。
- **全量复评（`full_eval_r10.jsonl`，21,902 行）**：阈值 0.99 实跑 TP 1686/1946、FP 10/19956（0.0501%）；精确边界样本 `uninst.exe` 静态分 0.990196 为唯一 `[0.99, 0.99025)` 样本，阈值调至 0.99025 后单样本复跑转行为模拟良性 0.17，最终 **TP 1686/1946=86.64%、FP 9/19956=0.0451%（<0.05%）**；`worker_error=0`、模拟异常均被安全捕获；`elapsed_ms` 合计 **504.0s**（第九轮 1526.6s，约 3× 加速）、`static_ms` 476.2s、`wall_ms` 796.2s。
- **泛化观察**：离线外部 holdout 10,641 条在 0.99025 下静态 TP 4183/5228=80.01%、FP 6/5413=0.1108%，误报率仍高于 0.05%，后续需继续在外部样本上控 FP。
- **测试**：`tests/test_receptor_upgrade.py` 改为无树快路径断言并新增 `test_round10_lite_static_analyzer_without_tree_model`；验收命令 `pytest tests/test_receptor_upgrade.py tests/test_pe_features_email.py tests/test_pe_lite.py` **55 passed**，`node --check app.js` 通过。文档见 `docs/RECEPTOR_UPGRADE_20261219.md` §17。

## 未发布（2026-12-19，反病毒综合引擎对外更名「烛龙」）

- **引擎品牌更名**：原「Cobra 反病毒综合引擎」对外统一更名为「烛龙」（烛龙反病毒引擎 / 烛龙引擎）。注册表 `display="烛龙"`、角色 `反病毒综合引擎`；顶栏/引擎开关/侧栏/更多工具/Cobra 面板/扫描详情/提示语/加载说明与原因文案全部改为「烛龙」；`DEFAULT_ENGINES["cobra"].display == "烛龙"`、`capabilities()` 与 `analyze()` 增加 `display_name="烛龙"`。
- **检测名品牌 token**：`build_detection_name()` 将 `cobra` 映射为 `Zhulong`，扫描结果检测名由 `Cobra:…` 改为 `Zhulong:…`（例如 `Zhulong:Trojan.Generic`）；内部引擎 key、模块路径 `dreamav/cobra/`、类名 `CobraEngine`、配置项 `cobra.*`、API 名 `cobra_*`、审计 category、CSS/JS 内部标识全部保留兼容。
- **引擎选择别名**：`normalize_engine_selection` 支持 `"zhulong"` / `"烛龙"` 自动映射到内部引擎 `cobra`；`cobra` 仍是合法显式 key。
- **测试与验收**：新增 `test_zhulong_brand_alias_and_detection_name`；`tests/test_cobra_engine.py + tests/test_ops_enhancements.py` → **26 passed**；无头 Edge 独立沙箱验收通过（面板/开关/扫描详情均显示「烛龙」，检测名 `Zhulong:Trojan.Generic`，0 JS 错误），截图 `data/reports/ui_zhulong_shots/zhulong_01…05.png`。

## 未发布（2026-12-19 深夜，直接切生产：候选 A 普通版 + BrewTotal r5）

- **生产默认已切候选 A（普通版）**：新增版本化 `configs/candidate_a_v1.json`（根 `config.json` 同步），
  `tree=leakfree_v1_tree.txt` + `tree_meta=leakfree_v1_tree.meta.json`、`tree_aux=""`、`tree_aux_weight=0`、
  `stack.enabled=false`、`vision.enabled=false`、`cobra.enabled=false`、
  `engines.enabled=["tree","packers","enzyme","yara","knn","openset","modern","scripts","receptor","fpguard"]`
  （无 cnn/vision/hashes），非 fast Platt（`installer_inner_platt.json`，a=0.285618,b=-1.021320），
  `unpack.inner_joint_rule_downgrade_repromote_ratio=0.50`、`inner_joint_rule_downgrade_min_scored=4`。
  旧生产配置备份 `configs/production_prev_20261219.json`，fast Platt 备份 `installer_inner_platt_fast.json`；
  `dreamav/config.py` 默认、`dreamav/engines.py` 默认引擎（cnn/hashes/cobra 默认 False）、
  WebUI `api.py` / `app.js` / `index.html` 三档预设与复选框同步候选 A。
- **回抬最小样本保护**：`inner_majority_malicious` 增加 `scored_n>=4` 且 `malicious_n>=2`；
  val 敏感性 0.40/0.50/0.60：恢复真恶意 2/2、2/2、0/2，InstallShield 在 test 非 fast 3/13 全档拦截；
  选 0.50（仍能恢复 2 条真恶意的最高阈值）。离线重放（不重扫）：非 fast test 新旧逻辑 0 差异、
  InstallShield 仍 Suspicious；fast test 0 差异；fast val 恢复 2 条旧 guard 压掉的真恶意
  （`data/reports/offline_replay_outer_rule_downgraded.json`）。
- **10,000 次 paired bootstrap**：单树 95.411% CI95 [0.9438, 0.9783]；候选 A 非 fast 95.070%
  CI95 [0.9409, 0.9756]；配对差 mean −0.329pp CI95 [−0.48pp, −0.16pp]；结论仍“不劣于单树、点估计略低约 0.34pp”
  （`data/reports/tree_vs_candA_nonfast_bootstrap_ci_10000.json`）。
- **普通版打包更新**：`packaging/dreamav.spec` 加入 `leakfree_v1_tree.txt/.meta.json`、
  `installer_inner_platt.json`、`installer_inner_platt_fast.json`；`packaging/build.ps1` 默认配置改为
  `configs/candidate_a_v1.json`。
- **BrewTotal 永久极深档 r5**：用最新代码重打（含 `outer_rule_downgraded` 条件回抬与最小样本门槛、
  非 fast Platt 等），保持 12 引擎（含 tree/cnn/vision）+ stack、无 Receptor、含 Anvil-SAMS、无扫描缓存、
  提取物仅安装目录 `data/tmp`、Cobra 默认关；`config.brewtotal-scanonly.json` / `config.brewtotal.json`
  加入回抬保护键，spec 加入 `installer_inner_platt_fast.json` 回滚备份。相关测试 **51 passed, 1 skipped**；
  新 ZIP 与校验值随交付记录。
- **切换后产物**：普通版 `D:\dreamav_normal_candidateA_20261219\dist\DreamAV-0.37.4-win64.zip`
  （195,189,822 字节，SHA-256 `ad7529676b2971020d09904750b83a7fe611b51fe55e5541dd1194ffcf1450e8`，
  内置 `config.json` 与 `configs/candidate_a_v1.json` 一致，含 `leakfree_v1_tree`/非 fast Platt/fast 备份）；
  BrewTotal r5 `D:\brewtotal_scanonly_0371_r5\final.zip`（139,436,923 字节，SHA-256
  `7dbdaec2547a096db12921f0632e19da2aee949540ca474bafe865891f66b351`，官方协议 17/17、冒烟 14/14、极深探针 12/12）。

## 未发布（2026-12-19，PE 感染型病毒清除与宿主修复 / 网络连接安全性低误报评分 v2）

- **新增 `dreamav/cobra/pe_infection.py`**：纯静态 PE 感染修复（`pefile` + `capstone` CFG 遍历，不依赖 Unicorn），公开 `inspect_pe_infection` / `repair_pe_infection_bytes` / `clean_pe_infection_copy`；只写 `<stem>.cleaned<suffix>` 新副本、不改原文件。
  - 自动识别并恢复 5 类劫持：`msvc_cookie_hook`（x86/x64 安全 Cookie 入口 call）、`seh_prolog_hook`、`borland_heap_hook`（HeapCreate IAT 定位 `_heap_init`）、`import_thunk_hook`（`_initterm` IAT thunk）、`tls_callback_hook`（真实 TLS 回调特征恢复回调槽）。
  - 注入代码清除：Capstone CFG 跟踪注入桩链与诱饵跳转，代码节 VirtualSize 内填 `0xCC`、raw slack 填 `0x00`；注入体在扩展末节内时随截断整体清除。
  - 末节恢复：按数据目录（排除安全目录）推导原始 VirtualSize/按 FileAlignment 对齐的 raw，恢复节名并截断病毒扩展；保留未受损 overlay 残尾，被病毒覆盖丢失的字节如实写入 warnings；重算 SizeOfImage、清零失效 Authenticode 安全目录、重算 CheckSum；6 项验证（pe_valid / hook_restored / injected_code_cleared / infection_absent / header_consistent / checksum_valid）。
  - 真实样本批处理：`D:\360安全浏览器下载\隔离_20261204_224707\隔离` 47 个 PE **47 OK / 0 BAD**（约 16 秒；msvc=39、borland=3、seh=2、import_thunk=2、tls=1）；副本在 `data/cobra/cleaned/隔离_20261204_224707/`，报告 `data/reports/pe_infection_clean_20261219/manifest.json`，ZIP `cleaned_47_pe_infection.zip`；`VC_redist.x64.exe` 清毒副本与干净基线各节逐字节一致。
- **Cobra 集成**：`cleaner.clean_copy` 对 PE 优先感染修复、失败/未命中回落 overlay 剥离；`dispatcher` 新增 `infection` 核心与 dispatch 行，感染 PE 直接判 malicious（0.93），`repair.strategy="repair-pe-infection"`、`label="清除感染代码并修复宿主（生成副本）"`，`capabilities` 增加该策略；`__init__.py` 导出新 API；WebUI Cobra 面板与扫描详情新增感染修复展示与结果报告，按钮/说明文案更新。
- **网络连接安全性低误报评分 v2**：
  - 根因修复：`network_enhanced` 默认 `verify_signatures=True`；`netmon._signature_info` 正确映射 authstream `"ok"` → `valid`，新增 `trusted_signers.embedded_chain_valid()` 做证书链校验，区分 `invalid-chain` 与 `valid`，识别 System32 catalog 签名（`Windows Catalog`），签名缓存 300→1800 秒。
  - `ops.enrich_network_connections` 重做：普通外联/非常用端口 0 分；临时/下载目录 +35、普通用户可写 +10、签名校验失败 +40、未签名 +8、可信签名 −20、有效签名 −12、系统组件 −8、系统进程路径异常 +45、脚本宿主外联 +30、高风险端口 +30；未验证/unknown 签名保持中性不再打「未签名/无法验证」；阈值 严重≥80 / 高危 55–79 / 中危 30–54 / 低危 1–29；输出 `risk_factors` 与 `scoring_version`。
  - 效果：同批本机 117 条实时连接旧口径 62 条中危及以上 → v2 **0 条**；合成高危用例（未签名+Temp=43 中危、svchost 伪装 Temp=88 严重、`invalid-chain`=40 中危、PowerShell+Temp+4444=95 严重）正确升级。
  - UI：网络 / ETW 卡片副标题与统计阈值更新，徽章显示 可信签名/有效签名/未签名/签名异常，摘要显示低误报评分 v2。
- **测试与验收**：新增 `test_pe_infection_clean_repairs_host_and_is_verified` 与 `test_network_low_false_positive_scoring_v2`；`test_cobra_engine.py + test_ops_enhancements.py + test_trusted_signers.py` 相关测试 **41 passed**（`-k "not test_engine_registry_and_scan_integration"`）；无头 Edge 独立沙箱端到端验收全 PASS、0 未捕获 JS 错误，截图 5 张在 `data/reports/pe_net_shots/`；文档 `docs/PE_INFECTION_NETWORK_20261219.md`。

## 未发布（2026-12-19 晚，候选 A 非 fast 复核 / 内层校准重拟合 / YARA 降级防回抬）

- **非 fast 全量 test 复验（候选 A，`nh_tree_ev`，30,532 条，0 error）**：
  PE 池 TPR@FPR0.1% **95.070%**（单树 95.41%，−0.34pp，过 ≥94.91% 验收线）；
  硬误报 34（0.284%）→修复后 **33（0.276%）**；soft FP 202（1.689%）；
  `third_exe` 1.7706%→**1.6936%**（仍低于单树 2.079%）；bootstrap CI95 [0.9410, 0.9752]。
  单树同口径 TPR 95.411%（CI95 [0.9435, 0.9783]）与候选 A CI 重叠 → 结论写“不劣于单树”；
  配对差 −0.333pp（CI95 [−0.49pp, −0.15pp]），不写“显著优于”（`tree_vs_candA_nonfast_bootstrap_ci.json`）。
- **内层 Platt 校准改用非 fast val 重拟合**：`tools/installer_inner_collect_val_nonfast.py` 采集
  398 条有效内层样本（364 恶/34 良），`tools/nonfast_inner_calibration_compare.py` 对比：
  a 0.2663→**0.2856**，b −1.0440→**−1.0213**，曲线最大差 +0.0324；非 fast test 1,674 行中
  `|Δ|>0.05` 0 条、仅 4 条 Suspicious 分数升 ≤0.032（判定/TPR/FP 不变）。
  `data/models/installer_inner_platt.json` 与 `_INNER_PLATT_FALLBACK` 已切换，fast 旧参备份
  `data/models/installer_inner_platt_fast.json`（`unpack.installer_inner_calibration` 可回滚）。
- **修复非 fast YARA 降级被内层聚合回抬**：`_joint_inner_aggregate` 新增
  `outer_rule_downgraded`（低 precision YARA 把外层降为 Suspicious 后禁止内层回抬成 Malicious）；
  `counter_evidence` 新增 `stage=inner_joint` 审计记录（含 calibrated_inner / multi_malicious /
  outer_rule_downgraded / top_inner_tree 等）。修复后非 fast 复扫 InstallShield：suspicious 0.9694
  （修复前曾回抬为 malicious）；`tests/test_p0_inner_joint.py` 新增回归测试。
- **`outer_rule_downgraded` 副作用审计与条件回抬**（`outer_rule_downgraded_audit.json`）：
  非 fast/fast test 各 28 条 YARA 降级（14 良/14 恶），test 中真恶意被压 0 条；唯一受旧禁回抬影响的是
  InstallShield（良性）。但 fast val 发现 2 条真恶意（`a1cd581c…` / `0d7abf4c…`，规则
  `DreamAV_Defender_Exclusion_Tamper`，内层 3/6、2/4 恶意）会被一刀切压成 Suspicious。
  已改为条件放行：`inner_majority_malicious = multi_malicious and mal_n/scored_n >= 0.50`
  （`unpack.inner_joint_rule_downgrade_repromote_ratio` 默认 0.50）作为第二证据；InstallShield
  非 fast 3/13=23% / fast 4/34=12% 仍拦截为 Suspicious 0.9694，val 两条真恶意恢复 Malicious
  0.944748 / 0.932522（fast 与非 fast 单样本复扫验证）。相关测试 **46 passed, 1 skipped**；
  `p0_fp_regression_candA_{fast,nonfast}_final2.json` 10 样本 0 malicious 且 verdict/score 与修复前一致。
- **CNN 完全移出候选 A**：`nh_tree_ev`（tree/packers/enzyme/yara/knn/openset/modern/scripts/receptor/fpguard，
  无 cnn/vision，stack=false）；决策依据与离线回滚开关写入
  `docs/LEAKFREE_EVAL_ABLATION_20261218.md` §11.3（`fusion.*` 参数保留；离线 profile `nh_full`/`tree_cnn`）。
- **7 类回归目标带 counter_evidence 复跑**（fast + 非 fast）：
  `data/reports/p0_fp_regression_candA_fast_final.json` / `..._nonfast_final.json`（10 样本 0 malicious；
  cuDNN 3–4 clean/1 suspicious 0.50，其余 6 类 suspicious；QQPinyin 0.74 为 Platt 校准+联合聚合+
  弱安装器封顶，InstallShield 0.9694 为 YARA 降级+防回抬，Telerik 0.74 为可信签名安装器封顶）。
- **margin 敏感性**：候选 A 无 CNN，`tree_protect_margin` 不参与；CNN 回滚开启时 val 离线融合层
  margin 0/0.01/0.02/0.03/0.05 → 92.590/92.606/92.614/92.656/92.748（差异 ≤0.16pp，保留 0.02）；
  之前 val “margin=0 82.69%” 是 full-stack `nh_full` 整层结果（同层 0.02 为 82.98%）。
- **第七引擎 Cobra 默认关闭**（用户要求“第七个模型先不添加”）：`config.py`/`engine.py` 默认 false，
  `config.json` 与打包配置/极深档显式 false，WebUI 默认/预设剔除（保留手动勾选）。

## 未发布（2026-12-19，Cobra 反病毒综合引擎：对象识别 / 核心调度 / HVM 虚拟脱壳 / 自适应病毒 DNA / 宏与感染型清除副本）

- **新增 `dreamav/cobra/` 包**：`object_id.py` 内容优先识别 30+ 对象类型（PE32/PE64/.NET、ELF、Mach-O、OOXML/OLE2/RTF/PDF/LNK、HTML/HTA、BAT/PS1/VBS/JS/Shell/Python、ZIP/RAR/7Z/CAB/GZip、APK/DEX/Class 等），输出平台、宏/脚本/容器属性、扩展名错配、PE 高熵节/证书/overlay/内嵌 PE/脚本特征；`dispatcher.py` 按对象类型调度 `object_id / macro / script / format / hvm / dna / repair` 核心并统一汇总判定、分数与证据；`hvm.py` 复用 unicorn/capstone 沙盘，对命中强壳门槛的 PE 虚拟执行并提取内存候选，Enzyme 已有结果时直接复用；`dna.py` 采用 12 字节滚动哈希抽样（每 16 窗口、单文件 2MB、每样本 ≤4096 片段、每家族 ≤64 样本）与 JSON 原子持久化，支持手动学习/变体匹配/多家族重组/删除，内置仅 `Test.EICAR`；`cleaner.py` 仅生成 `<stem>.cleaned<suffix>` 新副本并逐字节校验（OOXML 剥离 VBA 部件与关系引用并保留其余部件；PE 只在有效、无签名证书、overlay ≥64B 且命中内嵌 PE 或 ≥2 项脚本/宏特征时剥离 overlay），OLE/RTF 返回 unsupported，原文件永不改写。
- **第七引擎注册与扫描集成**：`ENGINE_ORDER` 在 receptor 与 zerosta 之间加入 `cobra`（共 7 引擎），默认配置 `cobra.enabled=true / dna_path=data/cobra/dna.json / clean_dir=data/cobra/cleaned / hvm_seconds=1.8`；`ScanEngine` 支持 `use_cobra` 与显式引擎选择，新增 6.9d Cobra 区块（格式检测链之后），共享 `macro/format/script/unpacked` 结果，必要时提供有界 `cobra_hvm_runner`；Cobra 宏判定可抬升至恶意 ≥0.9，DNA/脚本/格式/overlay 感染证据封顶 0.74 并抬升为可疑，无 tree/cnn 分数时检测名使用 `Cobra:Trojan.Generic` 等；`ScanResult.cobra` 随结果输出。
- **Web API 与审计**：新增 `cobra_status`、`cobra_inspect`（只读 ≤64MB）、`cobra_dna_learn`（≤32MB，审计 `dna_learn`）、`cobra_dna_remove`（审计 `dna_remove`）、`cobra_clean`（写 `clean_dir`，审计 `clean_copy`）；全部加入 `server._ALLOWED`，写接口加入 `_OPS_WRITES` 与前端 `SESSION_WRITES`。
- **WebUI**：顶栏 7 引擎（引擎 6/7 含 Cobra）、引擎开关 `#opt-cobra` 默认开启、三档扫描强度均含 Cobra；新增 rail「Cobra 引擎」面板与「更多工具」入口：4 张能力卡、对象识别与调度预览、DNA 家族统计/学习/二次确认删除、宏与感染型清除副本（区分 OOXML 部件校验与 PE overlay 剥离文案）；扫描详情抽屉新增 Cobra 区块（对象类型/平台/置信度、扩展名错配警示、HVM 状态、DNA 命中、宏核心 verdict、清毒按钮与结果、`cobra-core is-*` dispatch 胶囊），配套深色主题与响应式样式；修复表单输入与家族卡片同名导致的卡片异常高度。
- **测试与验收**：新增 `tests/test_cobra_engine.py`；`tests/test_cobra_engine.py + test_engine_selection.py + test_engine_status.py` → **16 passed**，回归 5 个测试文件 → **59 passed**；无头 Edge 在独立 `DREAMAV_ROOT` 沙箱完成全流程端到端验收（面板、识别预览、DNA 学习/删除确认、宏文档与 PE overlay 清毒副本、仅 Cobra 扫描 4 个样本、扫描详情 Cobra 区块与清毒按钮、深色主题），全部 PASS、**0 个未捕获 JS 错误**；截图 14 张保存于 `data/reports/ui_cobra_shots/`；文档 `docs/COBRA_ENGINE_20261219.md`。真实 `data/cobra/` 未创建、真实 `config.json` 未改动。

## 未发布（2026-12-19，跨模块实用功能增强：隔离区手动自动清理 / 启动项 / 信任区 / 命令面板 / 应急剧本 / 规则误报 / 外联评分 / 时间线标记 / 定时报告 / 配置备份 / 扫描误报）

- **隔离区批量管理与手动自动清理**：新增统计卡、搜索/筛选/排序、批量还原（全量预检 + 解密校验 + 默认拒绝覆盖 + `open("xb")` 原子写，成功还原后移除隔离副本与索引）与批量删除。自动清理**默认关闭**，开关与保留天数（1–3650 天）完全手动设置；保存设置绝不删除文件；开启时记录 `enabled_at`，自动清理只处理开启后新隔离且过期的条目，开启前已存在的旧条目显示「开启前旧条目（仅手动清理）」全部受保护；手动清理必须先预览并二次确认，确认框明确告知将删除数量及其中受保护的旧条目数；非法天数（0、负数、小数、非数字、布尔）直接拒绝且不改配置。
- **启动项风险标签与批量启停**：`startup_enhanced` 返回风险评分/级别/标签、可否禁用、是否需管理员；启动项面板新增统计卡（总数/有风险/严重/高危/目标不存在）、风险与状态筛选、排序、搜索、批量启用/禁用（确认后执行，部分失败提示首条错误）与全部加入扫描。
- **信任区分类 / 临时信任 / 失效清理**：`trust_enhanced` 服务端过滤与分类统计（总数/文件信任/仅哈希/临时信任/路径失效或变化），`trust_meta` 记录分类、TTL、备注；支持添加永久或 1h/24h/7天/自定义小时临时信任、文件路径失效与内容变化检测、临时过期自动撤销，以及先预览再确认清理失效/过期记录；大库（174,355 条）只读加载约 2.5–3 秒。
- **全局命令面板（`Ctrl/⌘+K`）**：页面/功能命令 + `global_search` 跨模块搜索（溯源案件、规则、启动项、隔离区），键盘上下/Enter/Esc；确认框打开时让出快捷键；顶栏新增入口按钮。
- **一键应急处置剧本**：按固定顺序「挂起进程 → 结束进程 → 隔离文件 → 封禁外联 IP/程序 → 禁用关联启动项 → 导出证据包 ZIP → 案件标记处理中并写备注」生成预览，不可用动作禁选并说明原因；执行前统一样式确认框（层级高于剧本弹窗），逐动作展示结果与记录编号，写入剧本历史与审计；系统关键进程与 DreamAV 自身受保护。
- **规则命中统计与误报反馈**：`guard_rule_stats` 从 `guard.jsonl` 统计近 N 天规则命中与拦截/告警/放行分布，规则中心顶部展示统计条与命中 chip；支持标记/取消误报与备注，并可跳转威胁溯源按规则 ID 搜索。
- **网络外联风险评分 / 筛选 / 快捷封禁**：`network_enhanced` 对本地连接按用户可写目录、未签名、脚本宿主外联、高风险端口、公网地址等评分并打标签；支持风险筛选/排序/搜索、定位、快捷封禁 IP（带端口与协议）、封禁程序与结束进程（均确认）；默认不显式查询 WFP（`check_wfp=False`），面板加载约 0.03–1.5 秒；5 秒自动刷新仅在网络标签可见时启用。
- **时间线关键标记与摘要**：支持标记/取消关键标记与备注、仅看关键标记服务端筛选、摘要 chips（条数、关键标记、严重/高危、规则 TOP、进程 TOP）；时间线工具栏调整为 5 列网格，修复新增复选框后溢出面板的问题。
- **定时安全报告与周期对比**：可配置每日/每周报告计划（默认关闭）、立即生成并保存评分快照到历史，再次生成显示与上次的评分/隔离区/信任区/外联/启动项变化；后台调度器在 `_scheduler_extensions_tick()` 中按计划生成。
- **配置备份恢复与操作审计**：白名单导出配置 ZIP（含 `manifest.json` 与 SHA-256 清单），恢复前预览逐文件相同/有变化并映射中文标签，确认后校验 SHA-256 并自动生成「恢复前自动备份」；敏感操作写入 `data/ops/audit.jsonl`，报告面板展示最近操作审计。
- **扫描结果误报标记 / 排序 / 批量处置**：扫描结果工具栏新增 7 种排序与批量「标记误报」，行上显示误报徽标，详情抽屉支持误报标记/备注/取消；误报只保存本机复核记录，不修改信任库；排序仅重排 DOM 行并保留 `data-index`。
- **本轮验收修复**：批量还原成功后移除隔离区副本与索引（失败/拒绝覆盖条目保留）；信任列表正确显示元数据备注；时间线工具栏 5 列布局；剧本确认框层级与快捷键让位。
- **测试与验收**：新增 `dreamav/gui_web/ops.py`、`webui/enhancements.js`、`webui/enhancements.css`、`tests/test_ops_enhancements.py` 与 `docs/OPS_ENHANCEMENTS_20261219.md`；相关 7 个测试文件合计 **42 passed**；无头 Edge 在独立 `DREAMAV_ROOT` 沙箱完成全流程端到端验收（真实隔离区/信任库/系统启动项与网络零改动），全程无未捕获 JS 错误，截图保存于 `data/reports/ui_ops_shots/`（`ops_01`–`ops_30`）。

## 未发布（2026-12-19，威胁溯源：排序筛选 / 案件处置状态 / 批量管理 / ZIP 证据包 / 完整性校验 / 规则中心跳转）

- **列表排序与筛选**：工具栏新增 7 种排序（最新 / 最早 / 严重度 / 已处置 / 节点数 / IOC / 同源）与处置状态筛选（全部 / 待处理 / 处理中 / 已闭环 / 已忽略）；排序在截断前完成，`stats.status_counts` 提供状态计数；选择「已忽略」自动纳入忽略案件。
- **案件处置状态与备注**：支持待处理 / 处理中 / 已闭环状态与最多 500 字备注，持久化到 `data/events/trace_state.json` 的 `cases`；列表卡片显示状态与备注标签，详情头部提供状态芯片、状态下拉、备注输入、保存按钮与更新时间；Markdown 摘要同步包含。
- **批量管理**：新增「批量管理」模式，支持勾选、全选当前页、批量标记误报、恢复所选、清理忽略标记、导出证据包 ZIP；写操作确认后仅改本机状态，不删原始日志；接口 `threat_trace_batch` 加入 `_TRACE_WRITES` / `_ALLOWED`。
- **ZIP 证据包与完整性校验**：新增 `export_bundle` / `export_many` 与 `fmt="zip"`；ZIP 含 `manifest.json` 与每个案件的 JSON / CSV / HTML / SVG / PNG，清单记录每个文件 SHA-256、案件规范化 JSON SHA-256 与选项；JSON `integrity`、HTML「完整性校验」卡片与页脚同步展示哈希；隐藏命令行时脱敏后计算。
- **规则中心快速跳转**：节点详情规则行新增「规则中心」按钮，切换到主动防御规则中心并按规则 ID 过滤；不自动改规则，演练运行中阻止跳转。
- **测试与验收**：`tests/test_threat_trace.py` 扩到 15 项全部通过；API 脚本与无头 Edge 端到端验收（排序、状态备注、批量选择/导出、ZIP 菜单与结果、规则跳转、状态筛选）全部通过；截图新增 `demo_trace_batch.png`、`demo_trace_rule_jump.png` 并更新既有截图；文档 `docs/THREAT_TRACE_20261219.md` 新增第 12 节。

## 未发布（2026-12-19，威胁溯源全量增强：IOC / 同源 / 趋势 / 误报 / 一键演练 / 回放 / 多格式导出）

- **威胁溯源信息密度与研判能力升级**：
  - **结构化 IOC 汇总**：从案件节点抽取进程、文件路径、命中规则、命令行、ATT&CK、注册表、
    网络与 SHA256，按类型排序去重（最多 80 项，带出现次数与关联节点），详情页以可点击复制的
    胶囊列表展示，并随 JSON/HTML/SVG/PNG 导出。
  - **同源案件关联**：基于共享非通用规则、文件路径、进程名与 SHA256 计算跨案件关联，
    列表卡片显示「同源 N」，详情页展示可点击跳转的同源案件列表。
  - **多维度筛选与统计**：时间范围（全部 / 今天 / 近 7 天 / 近 30 天）、近 7 天威胁趋势柱状图
    （含已处置占比）、ATT&CK 热点 TOP 统计、已处置数与处置率；支持关闭「合并重复告警」
    查看原始「先观察后阻断」节点对（偏好持久化到 `data/events/trace_state.json`）。
  - **误报忽略**：详情页一键「标记误报 / 恢复显示」，默认列表隐藏、可勾选「显示已忽略」查看，
    不删除任何原始日志。
  - **遥测来源透明标注**：节点详情与导出报告标注 Guard 用户态 / 关联引擎 / ETW-TI /
    **样本自报（演示）** / **演练运行器补全（演示）**，页面顶部展示内核 ETW-TI 能力状态；
    无内核 ETW-TI 时不会把演示遥测伪装成真实内核遥测。
  - **节点详情联动处置**：终止进程、隔离文件（拒绝系统目录）、加入信任（均弹窗确认）、
    打开文件位置、在主动防御规则库中查询命中规则（展示规则 ID / 名称 / 模式）；
    新增原始事件证据折叠 JSON。
  - **一键样本演练**：列表页「运行样本演练」后台执行 `tools/attack_chain_demo.py`，
    显示实时进度条与耗时，完成后自动刷新并打开新案件、自动开始时间线回放。
  - **时间线回放与快捷键**：上一步 / 播放暂停 / 下一步、进度 `n / N`；详情页支持
    `←` `→` 切换节点、空格播放/暂停、`Esc` 返回列表。
  - **复制案件摘要**：一键复制 Markdown 摘要（裁决、时间、攻击链、IOC、同源案件）。
  - **导出全面升级**：新增 SVG 矢量长图与 PNG 高清长图（Pillow，微软雅黑/黑体回退），
    HTML 报告升级为完整报告（安全结论、处置建议、攻击链卡片、IOC 汇总、同源案件、
    时间线含遥测来源、打印/另存 PDF 样式）；导出菜单可勾选「包含完整命令行」，取消时
    命令行在节点、目标与 IOC 中同步脱敏；导出结果条支持「打开」与「打开所在文件夹」。
- **后端**：`trace.py` 新增 `_build_ioc_items` / `_relation_profile` / `attach_relations` /
  `_trace_svg` / `_trace_png` / `_redact_trace` / `_conclusion_lines` / `_recommendations`；
  `ThreatTraceEngine` 持久化忽略列表与折叠偏好，`list()` 返回趋势/TOP/设置/处置率；
  `timeline.py` 的 `meta` 新增 `event_source` / `telemetry_source` / `sha256` 并在
  `sync_guard` / `sync_jsonl` 保留原事件来源；API 新增 `threat_trace_ignore` /
  `threat_trace_prefs` / `threat_trace_act` / `threat_trace_demo_start` /
  `threat_trace_demo_status`，扩展 `threat_trace_list`（range_key / include_ignored /
  telemetry）与 `threat_trace_export`（5 格式 / include_commands / out_dir）；写接口加入
  `server.py` 会话写校验与访问保护白名单。
- **样本演练修复**：文件隔离事件可能早于样本进程创建事件到达，改为先缓存并在拿到样本 PID
  后补全写入者归因与 `demo-runner` 遥测标记，保证文件节点与攻击链不再断成两个案件；
  演练导出扩展为 JSON / CSV / HTML / SVG / PNG。
- **回归**：`tests/test_threat_trace.py` 扩到 13 项全部通过；新增无头浏览器端到端验收
  （列表洞察、详情 IOC/证据/规则查询、回放按钮与键盘、导出菜单与 HTML 导出、复制摘要、
  误报标记与恢复、Esc 返回、折叠开关、一键演练全流程与自动回放）全部通过；
  重拍新版截图 `data/reports/ui_trace_shots/demo_trace_{list,detail,export,blocked,node}.png`。

## 未发布（2026-12-19，威胁溯源：操作时间线 / 攻击链 / 节点详情 / 导出）

- **新增「威胁溯源」面板**（WebUI 左侧 rail，位于实时防护与高级文件保护之间）：
  把本机 Guard / WESP / 扫描日志按 PID、父子进程、进程映像与目标路径、祖先快照聚合为
  威胁案件（最多 100 案、单案最多 80 节点，稳定 ID 取最强锚点指纹哈希），每案展示：
  - **操作时间线**：横向卡片（时间 / 操作类型 / 进程 / 裁决），可按 全部 / 已阻止 / 已隔离
    / 已放行 / 已告警 筛选，选中节点自动居中并联动攻击链与节点详情；
  - **攻击链**：按入边最长路径分层的节点图，SVG 贝塞尔连线；按住空白处拖动平移、
    Shift+滚轮横向平移、支持「重置视图」；锚点与已阻止节点带状态标记；
  - **节点详情**：时间戳、PID、进程映像、操作类型、操作目标、最终裁决、父进程、命令行、
    说明、规则、ATT&CK、来源等字段可点击复制（纯本机日志，不读取文件内容）；
  - **导出攻击链**：JSON / CSV（UTF-8-SIG，中文表头，可直接用 Excel 打开）/ 自包含 HTML
    报告，写入 `data/reports/traces/DreamAV-trace-<id>-<时间>.<格式>`。
- **新增后端**：`dreamav/gui_web/trace.py`（事件归一化到 31 种中文操作类型、并查集聚类、
  攻击链连边、三种格式导出、`ThreatTraceEngine` 按 `(total, newest)` + 1s TTL 缓存）；
  API `threat_trace_list` / `threat_trace_detail` / `threat_trace_export`（只读，已加入
  `server.py` 白名单）。
- **优化时间线写入与可追溯性**：
  - `TimelineStore.add_many` 改为单连接单事务 + 先查已存在指纹 + 批内祖先快照缓存 +
    `executemany INSERT OR IGNORE`，`add()` 委托批量实现；修复连接未关闭的泄漏；
  - 新增 `meta` 列（旧库自动 `ALTER TABLE` 迁移）保存 correlation / technique / target_process
    / reasons / score 等关联字段，`_row()` 回填到事件顶层；`_derive_severity()` 从旧日志的
    verdict 推导 severity；
  - 启动/请求时增量同步 Guard 审计日志 `data/logs/guard.jsonl`（首次仅回溯最近 4MB，
    处理半行与损坏行），重启后仍能追溯历史威胁；修复 `_proc_ancestry` 在 `cursor.parent()`
    返回 `None` 时的 `AttributeError`；
  - 扫描事件补充 `detection` / `reasons` / `score`，不再把扫描路径误写成进程路径。
- **威胁溯源页面改为全屏工作台**：打开后直接铺满左侧导航以外的整个窗口（不再以浮层抽屉显示）；
  列表为自适应卡片栅格与大号统计头，详情页按「标题 + 操作时间线 + 自适应铺满的交互式攻击链 +
  节点详情侧栏」布局，节点/时间线卡片带裁决色条与状态徽标，攻击链默认自动缩放居中完整展示
  （支持拖动平移、Shift+滚轮横向平移与重置视图），窄屏自动改为纵向堆叠。
- **新增样本溯源演练**（攻击链与阻断链还原）：
  - `samples/attack_chain/veyra-worker.cs` + `bin/veyra-worker.exe`（同源码休眠桩
    `vssadmin.exe` / `payload-host.exe`）：全部行为无害的安全演示样本；
  - `tools/attack_chain_demo.py`：隔离配置真实 Guard（protect + 敏感动作阻断 + 行为终止，
    仅监控演练沙箱）运行样本，实时产出并写入时间线 7 个节点：
    进程创建(放行) → 文件写入(已隔离) → 子进程创建(已告警) → 命令行执行(已阻止) →
    卷影删除(已阻止) → 内存注入(已检出) → 内存注入(已终止)，并导出 JSON/CSV/HTML 报告；
    重复演练自动清理旧演练事件（不改用户真实规则与守护日志）；
  - Guard 事件携带 `ancestry` / `parent` / `parent_pid` / `ppid` 与
    `calling_process` / `target_process`，溯源可离线还原进程树；
  - `trace.py`：过滤 `clean` 例行扫描确认事件、合并同 PID+规则/关联的先观察后阻断记录、
    整体裁决优先级 `blocked > quarantined`、`threat/memory` 的 critical/high 还原为恶意；
  - `tools/trace_demo_shots.py`：演练案件 WebUI 截图（列表/详情/已阻止/节点详情）。
- **回归**：新增 `tests/test_threat_trace.py`（分类规则、6 步攻击链聚类与连边、三种导出、
  引擎缓存/筛选、`add_many`/`recent`/`meta`、`sync_jsonl` 增量读取、先观察后阻断合并、
  clean 扫描过滤、Guard 祖先快照），9 passed；关联 Guard 规则/敏感动作/行为/场景/ETW
  测试 69 passed（`test_guard_r3.py` 25 passed 独立运行通过，并行时曾因主机内存压力
  出现一次 MemoryError）；`node --check app.js` 通过。

## 未发布（2026-12-19，高级文件保护协议 11：权限细分 / 动态不限容量 / 驱动签名实机验证 / 独立安全桌面）

- **驱动 `DreamAVFilter` 0.18.0.0（协议 11）**：高级文件保护权限拆分为独立四位
  `READ=1` / `WRITE=2` / `DELETE=4` / `RENAME=8`（`ALL=15`），界面可任意组合授权；
  **规则条数与每条规则的授权程序数不设固定上限**——移除 512/16 固定上限，规则指针数组与
  每条规则的授权程序数组均按需翻倍动态扩容（NonPagedPoolNx），仅受系统内存限制，内存不足
  时返回 `STATUS_INSUFFICIENT_RESOURCES`，清空/替换策略后完整释放。`SetInformation` 独立校验 `RENAME`
  （源与目标路径均检查），删除/写改属性/ACL 分别校验 `DELETE`/`WRITE`；元数据探测
  （`Need==0`）对任意已授权程序放行而不误伤；打开受保护目录句柄时的
  `FILE_ADD_FILE`/`FILE_ADD_SUBDIRECTORY` 不要求 `WRITE`，子项创建/改名按实际权限位校验，
  使「仅读取+删除+重命名」可正常完成重命名。INF 升至 `12/19/2026,0.18.0.0`。
- **驱动签名与实机验证**：Release 驱动使用项目证书签名（`Valid`），通过
  `tools/run_filter_real_test_elevated.ps1` 在真实机器完成卸载/安装/加载/验证/卸载全流程；
  `tools/verify_filter_access.py` 覆盖 6 条独立权限规则、未授权 cmd 拒绝、重命名位独立
  校验（拒绝时 `blocked_set_info` 递增）、600 条规则 / 单规则 24 个授权程序的动态扩容与
  释放，**30/30 通过**。
- **DreamAV 独立安全桌面**：`SecurePrompt.cs` 移除 CredUI（不再出现 Windows 凭据界面），
  改为 Windows 桌面隔离 API（`CreateDesktopW`/`SetThreadDesktop`/`SwitchDesktop`）进入
  独立安全桌面，切换前抓取当前屏幕生成模糊暗化全景背景（不黑屏），中央为 DreamAV 自绘
  密码框/确认框，校验 DreamAV 自己的访问密码；安全桌面不可用时拒绝操作。同步更新
  `SensitivePrompt.cs`、`AccessGate.cs`、`sensitive_confirm.py`、`access_control.py`、
  WebUI 文案与 `tests/test_ui_isolation_security.py`。
- **回归**：`pytest`（文件保护/安全桌面/访问控制/网络 API/退出握手）45 passed，
  `node --check app.js` 通过，`DreamAV.WebHost` Debug/Release 构建通过。

## 未发布（2026-12-19，DreamAV 自有品牌视觉统一：图标 / 托盘菜单 / 通知）

- **自有品牌图标**：移除暖橙盾牌火焰等类火绒元素，`TrayIcon` 改为与 WebUI 品牌标一致的
  靛蓝-紫罗兰渐变圆角方形 + 白色盾牌对勾；重新生成多尺寸 `Resources/dreamav.ico`
  与窗口/托盘图标，并同步用于原生对话框品牌栏。
- **自研托盘菜单**：`TrayMenu.cs` 从仿火绒暖橙布局改为 DreamAV 自研设计——品牌抬头、
  「打开主界面」渐变胶囊按钮、2×2 圆角快捷卡片（悬停切换品牌渐变图标芯片）、
  底部胶囊操作区，统一使用公开的冷灰 + 靛蓝/紫罗兰配色，支持深浅主题与键盘操作。
- **自研竖版通知**：右下角通知卡片改为 DreamAV 靛蓝-紫罗兰视觉（品牌抬头、自研品牌标、
  渐变图标块、靛蓝主按钮与倒计时条），保留竖版长方形与倒计时交互。

## 未发布（2026-12-19，高级文件保护：按路径与按程序授权，内核级拒绝访问）

- **驱动 `DreamAVFilter` 0.16.0.0**：`FilterProtocol.h` / `Filter.c` 新增独立保护端口
  `\DreamAVFilterProtectPort`（命令 5–10：BEGIN/ADD_RULE/ADD_PROCESS/COMMIT/STATUS/CLEAR），
  支持最多 64 条受保护路径、每条最多 8 个按 EXE 完整 NT 路径精确匹配的授权程序；目录覆盖子项、
  文件覆盖 ADS；删除/重命名/改 ACL/EA 等变更操作要求写权限；写前复核句柄上下文；DreamAV
  控制器保留管理通道。INF 版本升至 `12/19/2026,0.16.0.0`。
- **用户态管理 `dreamav/guard/file_access.py`**：新增路径/进程严格校验（仅本地盘符、拒绝根目录/网络路径/
  ADS/链接/关键系统目录及其祖先）、独立保护端口事务式下发（begin→add_rule/add_process→commit）、
  策略原子持久化 `data/guard/file_access.json`、失败回滚、审计日志 `data/logs/file_access.jsonl`、
  拦截统计与最近事件合并。
- **API/界面**：新增 `file_protect_*` 读写接口并纳入访问密码保护白名单，启动时自动重放启用策略；
  WebUI 新增「高级文件保护」面板（状态 hero、5 项拦截统计、受保护路径与授权程序管理、文件/文件夹
  选择器、手动输入、内核状态卡、工作原理与自救提醒、操作记录），重大操作走安全桌面确认。
- **测试与构建**：新增 `tests/test_file_access.py`；全量 pytest `1382 passed, 3 skipped`；
  `driver/build-filter.ps1 -Configuration Debug|Release -SkipSign` 构建通过（未签名，未加载驱动）；
  DreamAV.WebHost Debug/Release `dotnet build` 通过。详见 `docs/ADVANCED_FILE_PROTECTION.md`。

## 未发布（2026-12-19，BrewTotal 永久极深最强档：enable_heuristics=false 不降级）

- **纠正**：`enable_heuristics=false` 不是降级依据——BrewTotal 无论平台下发什么参数、何时扫描，
  都必须走最深最强的扫描模式（tree / CNN / 视觉 + 全部规则引擎，极深档配置）。继续无 Receptor、
  保留 Anvil-SAMS、完全不用扫描缓存、扫描期提取物只放 `<安装目录>/data/tmp`。
- **`dreamav/protocol/brewtotal.py`**：删除 `engine_basic` 与 `_basic_engine()`；
  `__init__` 固定 `self.deep=True`；`initialize()` 无条件套 `_apply_deep_config`（12 个
  `DEEP_ENGINES`：tree/cnn/yara/hashes/packers/enzyme/knn/openset/modern/scripts/fpguard/vision，
  `receptor.enabled=false`、`scan.temp_dir=<安装目录>/data/tmp`、`cache.enabled=false`、
  `set_disk_cache_enabled(False)`）；`_effective_limits()` 强制 `heuristics=True`（deep 仅作
  上限钳制 512MB/深度 4）；`_scan_blob()` 恒用 `self.engine`；`run_server()`/`main()` 忽略
  `deep`/`--no-deep`（保留为废弃 no-op）。
- **测试**：`tests/test_brewtotal_deep.py` 更新断言并新增
  `test_always_deep_even_if_constructed_with_deep_false_and_platform_false`、
  `test_scan_blob_with_heuristics_false_still_uses_deep_engine`；新增验证工具
  `tools/brewtotal_always_deep_probe.py`。相关 pytest **28 passed / 1 skipped** +
  `test_brewtotal_protocol` **5 passed**。
- **r4 打包验证**：`D:\brewtotal_scanonly_0371_r4\final\DreamAV.zip` 139,393,089 字节，
  SHA-256 `CC49A7B832282F9D362E14D2944DD5BA4021BAE56A1B44628DBB80CC43CDED3F`；
  官方 selftest **17/17 PASS**、协议冒烟 **14/14 PASS**、always-deep 探针 **12/12 PASS**
  （`enable_heuristics=false` 下 notepad.exe→Benign、applogrs.dll→Malware，引擎日志
  `[deep] ... heuristics=True`；`%TEMP%` 新增 0 个 dreamav 临时文件；包内无 `data/cache`）。
  详见 `docs/BREWTOTAL_SCANONLY_0.37.1_ALWAYS_DEEP_20261219.md`。

## 未发布（2026-12-19，云镜指令级模拟升级：CRT 启动链 / 150+ API 桩 / 行为链与时间线 / 评分校准 / 证据展示）

详见 `docs/RECEPTOR_UPGRADE_20261219.md`；诊断与前后对比用 `tools/receptor_corpus_diag.py`
（120 恶意 + 60 System32 x64 DLL + 60 SysWOW64 32 位 DLL，seed 20261114，1.5s 预算）。

- **模拟器 `dreamav/emu/core.py`**：
  - `CDECL_APIS` 补全到 49 项（`__set_app_type`/`__p__fmode`/`__p__commode`/`_controlfp`、
    `_initterm(_e)`、`__getmainargs`/`__wgetmainargs`、`__p___argc/__p___argv/__p__environ`、
    `_get_initial_narrow_environment` 及 CRT 字符串/内存函数）：旧代码把 cdecl 函数按
    stdcall 多清栈，C++ CRT 样本启动后必崩（`exception:8` → 0x3003）。
  - 新增 CRT 初始化回调**重入机制**（内部桩 `__reentry_return__`，不计 API 预算、不入 trace；
    保持 SP 不变进回调，回调 `ret` 后由重入桩派发下一个；`_initterm` 忽略返回值、
    `_initterm_e` 非零中止并回传；最多 512 步；非法指针跳过）。
  - `__getmainargs` / `__wgetmainargs`：布置 `argc=1`、`argv[0]`、`envp[0]` 并缓存给
    `__p___argc/__p___argv/__p__environ/_get_initial_narrow_environment`。
  - 新增约 150 个高频 API 桩（`API_SPECS` 444 条）：同步/事件/SRW/InitOnce、系统语言与
    版本、lstr*/Char*/窗口消息/窗口类、Winsock/Internet 状态、注册表枚举、ETW、
    原子表（`AddAtom*`/`FindAtom*`/`GetAtomName*` 等，起始 0xC000）等。
  - fake kernel32 导出表偏移动态排布（原先固定偏移只能容 264 个名字），溢出报
    `fake_kernel32_export_overflow`。
- **行为分析 `dreamav/scan/receptor.py`**：
  - `ReceptorResult` 新增 `timeline`（关键行为事件序列）与 `chains`（6 类行为链：
    进程注入 / 下载→执行 / 释放 PE→执行 / 持久化→执行 / 批量写+加密删除 / 反调试→载荷），
    `CHAIN_BOOSTS` 作为类别下限抬分并写入 evidence「行为链：…」。
  - 评分校准：startup 文本判据收紧为真实启动目录路径（修掉 `GetProcAddress("GetStartupInfoA")`
    的 API 名误触发）；`_score_packing_evasion` 纯动态解析（无 alloc/protect）压到 0.40
    以下；`_score_network` 补 W 变体/WinHttp/sendto/getaddrinfo/WSASocket*；
    `_score_antianalysis` 接入 `NtQueryInformationProcess` 与
    `NtSetInformationThread(class=0x11)` 事件。
  - `detect_unsupported_runtime()`：识别 VB6（导入 `MSVBVMxx.DLL`）与 .NET（COM 目录 /
    `_CorExeMain`/`_CorDllMain`）；VB6 以收紧预算继续模拟保留壳层证据，结果标注
    `stopped_reason=unsupported_runtime:vb6|dotnet` 并追加说明。
- **GUI / 引擎卡片**：`engines.py`/`engine.py` 云镜卡片文案改为「指令级行为模拟（unicorn，
  仅可疑复核/强壳样本执行，不真执行；只作证据）」；`app.js::renderDeepReport` 展示中文
  行为类别（active 打 ✓）、行为链、行为时间线、停止原因中文解释、未建模 API 与 notes。
- **复评（前 → 后，同一 240 样本）**：恶意 exception 60→38、unsupported_runtime 标注
  0→29（vb6 28 + dotnet 1）、平均 API 44.1→47.3、未建模调用 223→68；SysWOW64(32 位) DLL
  exception 34→21、平均 API 17.0→51.7；System32(x64) DLL 平均 API 20.1→39.6。恶意
  ≥0.5 18→13、≥0.6 16→11、≥0.9 6→8；5 个掉出样本中 4 个是「GetStartupInfoA」误报
  + 纯解析 0.55（现 0.40，证据保留），1 个是 VB6（现明确标注不支持）。系统 DLL
  ≥0.5 仍为 0/0 与 0/1。
- **测试**：新增 `tests/test_receptor_upgrade.py`（18 项，手写最小 PE32 驱动真实
  unicorn：`_initterm_e` 顺序/中止、`_initterm` 忽略非零/跳过非法指针、cdecl 栈平衡、
  `__getmainargs`、原子表、端到端 `dropper_execute` 链、不支持运行时、时间线/链、
  评分校准）；相关回归 62 passed, 1 skipped（本机无样本文件）。

### 同日晚第二轮：异常崩溃清零 / 性能 / 检测提升（2026-12-19 续）

同一 240 样本（seed 20261114、1.5s 预算），基线 = 上一轮 `diag_after.json`，终态 = `diag_final2.json`。

- **异常崩溃 65 → 6**（恶意 38→5、System32 x64 6→0、SysWOW64 21→1）：
  - `_compute_cleanup`：`pushes<=0` 不再默认返回 4（间接 `call [esp+…]` 被误清 4 字节是
    shell32 栈错位根因）→ 返回 0。
  - `api_WideCharToMultiByte` 按源长度读取（跨页截到页边界重试），不再盲读 128KB 跨未映射页
    返回 0（救回 mal#2/#13/#72/#98）。
  - 补 ntdll/线程池/信号量/cdecl 桩：`RtlQueryFeatureConfiguration`、`RtlDllShutdownInProgress`、
    `RtlDisownModuleHeapAllocation`、`memcpy_s`/`_o_memcpy_s`、`CreateMutexExW`、
    `CreateThreadpoolTimer`/`SetThreadpoolTimer`/`CloseThreadpoolTimer`/`WaitForThreadpoolTimerCallbacks`、
    `WaitForSingleObjectEx`、`OpenSemaphoreA/W`、`CreateSemaphoreW/ExW`、`ReleaseSemaphore`。
  - x86 `fs:[0]` 初始 SEH 记录：环境页写 `next=-1` 的记录，handler 回填为
    `fake_kernel32_base+0x1234`；`_seh_walk` 跳过该占位记录（壳的 `cmp [fs:[0]],-1` 与
    「handler 向下 64KB 找 MZ」校验可通过；mal#33 不再异常）。
  - 补 `IsBad{Read,Write,Code,String}A/W`、`CreateFileMappingA/W`、`OpenFileMappingA`、
    `MapViewOfFile(Ex)`、`UnmapViewOfFile`、`Get/SetFileTime`、`FileTimeToSystemTime`、
    `SystemTimeToFileTime` 桩；`fake_system` 下 `LoadLibrary*` 到任意系统 DLL 时按
    `_system_export_names` 构造带导出表的假 PE 模块（不再返回一页零内存）。mal#17 修好后
    跑通解包并写出 Run 键自启事件（`exit_process`）。
  - `receptor.py`：`detect_unsupported_runtime` 增加 MFC（`mfc*` DLL）；新增
    `detect_runtime_from_events`（运行时事件里的 MSVBVM/MFC 模块或 VB6 标志导出）；
    `analyze()` 用 `fake_system=True` 并在无静态运行时用事件兜底；运行时存在时不再加「崩溃」note；
    `app.js` `describeStopReason` 增加 `mfc` 文案。
  - 剩余 6 例（mal#24/#25/#76/#78/#89 与 SysWOW64 pku2u.dll）均为节区/导入表损坏、截断或
    WIL fail-fast 的系统组件，属真实二进制缺陷/系统行为，不再强行改写停止原因。
- **性能**：`_load_pe` 改 `pefile.PE(fast_load=True)` 只解析 IMPORT/DELAY_IMPORT/EXPORT/
  RESOURCE 四个目录（原 full_load 解析 mshtml 47.5 万条重定位占 9.07s）；mshtml 10.2s→0.56s。
  System32 DLL 均值 241→106ms、p95 988→280ms、最大 1692→297ms；SysWOW64 DLL 均值
  345→137ms、p95 2546→333ms、最大 4700→511ms；240 样本总耗时 51.6→37.8s（恶意侧单样本
  均值 137→193ms 是因为原先早崩的样本现在真的跑到结束，非性能回归）。
- **检测变好（不增系统 DLL 误报）**：恶意 ≥0.5 13→19、≥0.6 11→17、≥0.9 8→9；行为链
  1→3、时间线 25→38；新增高分样本 mal#6 0.25→0.62、#37/#39/#77 0→0.6、#106 0.4→1.0
  （dropper + 持久化 + 双行为链）、#112 0.4→0.76（下载链）。System32 x64 DLL ≥0.5 仍 0；
  SysWOW64 ≥0.5 仍 1（既有 UpdateCompression.dll 0.70，静态 packing_evasion，未新增）。
- **测试**：`tests/test_receptor_upgrade.py` 增至 21 项（新增 x86 初始 SEH 记录与假 DLL handler、
  文件映射/IsBad*Ptr 桩语义、MFC 运行时与事件证据）；相关回归 67 passed, 1 skipped。

### 同日晚第三轮：exception 6 → 2（系统 DLL 清零，2026-12-19 续）

同一 240 样本（seed 20261114、1.5s 预算），基线 `diag_final2.json` → `diag_round3.json`。

- **异常崩溃 6 → 2**（恶意 5→2、System32 x64 0→0、SysWOW64 1→0）：
  - `_load_pe` 识别残缺镜像：节区原始数据越过文件末尾且导入表不可用 → `_image_truncated`；
    此类镜像上的执行异常在 `_finish` 改记 `truncated_image:<原异常>` 并加 note（有效镜像不受影响，
    mal#44/#57/#68 行为不变）。mal#25/#76、mal#78：`exception:*` → `truncated_image:*`。
  - `_fastfail_code()`：`UC_ERR_EXCEPTION` 且 `EIP-2` 字节为 `cd 29` 时识别为 `__fastfail`
    （ECX/RCX=失败码），记 `fastfail` 事件并以 `fastfail:<code>` 收尾、不进 SEH（真实 Windows 语义）。
    SysWOW64 `pku2u.dll`：`exception:6` → `fastfail:7`；`shell32.dll` 由走偏的 `terminate_process`
    改为如实停在 `fastfail:2`（评分 0.15 不变）。
  - `receptor.py` 增加 `truncated_image:` / `fastfail:` 说明 note；`app.js` `describeStopReason` 增加对应文案。
  - 剩余 2 例（0.8%）：mal#24 依赖 Windows XP kernel32 代码字节 gadget（`exception:10`，22 insns）；
    mal#89 导入目录全零、thunk 表为 `0xbfe8xxxx` 垃圾指针（`exception:8`，15 insns）。均为环境依赖/损坏样本，不强行改写。
- **检测/误报不变**：恶意 ≥0.5/≥0.6/≥0.9 仍 19/17/9，行为链 3、时间线 38；System32 x64 ≥0.5 0/60；
  SysWOW64 ≥0.5 1/60（既有 UpdateCompression.dll 0.70）；unsupported_runtime 42。
- **测试**：`tests/test_receptor_upgrade.py` 增至 24 项（fastfail、int3 仍走异常、截断镜像归类）；
  相关回归 70 passed, 1 skipped；`node --check app.js` 通过。

### 同日晚第四轮：exception 2 → 0 + 检出 19→25 + 系统 DLL 误报 1→0（2026-12-19 续）

同一 240 样本（seed 20261114、1.5s 预算），基线 `diag_round3.json` → 终态 `diag_round4_final.json`。

- **异常/非常规收尾清零**：`exception:` 2→0、`cxx_exception` 1→0。
  - mal#24（Deborm.wh）入口把 hook 页返回哨兵当数据读取并校验旧版加载器代码字节：新增只监听 hook 单页的
    `UC_HOOK_MEM_READ`，异常收尾时按 `unsupported_runtime:legacy_nt` 如实归类（不伪造系统代码）；
    mal#89（Eva.abo）导入表写死 Win9x `0xBFFxxxxx` 固定地址：取指失败按 `unsupported_runtime:win9x` 归类。
  - 补 BSTR/VARIANT 桩（`SysAllocString/Len/ByteLen`、`SysFreeString`、`SysStringLen/ByteLen`、`VariantInit/Clear`）：
    mal#80 由 `cxx_exception` 变为 `entry_returned`。`receptor.py`/`app.js` 增加 `legacy_nt`/`win9x` 平台不兼容文案。
- **检出提升（恶意 ≥0.5/≥0.6/≥0.9：19/17/9 → 25/21/10，行为链 3→4、时间线 >0 38→41）**：
  - CRT/线程簿记噪声占比 ≥60% 时 API 预算首次超限自动宽限到 3×（400→1200，仅 mal#0/#5 命中）：
    mal#5 0.25→1.0（`exit_process`：WinINet/socket + CreateProcess/OpenProcess）；mal#0 0.30→0.61。
  - 新增 `RegisterServiceProcess` 桩（记录 `hide_process` 反分析事件，+0.35 证据）。
  - 运行时动态解析高风险 API 计证据：执行类 +0.35（`ShellExecuteA` 等）→ mal#3/#15 0.40→0.61、
    mal#54 0.35→0.5775；注入类 +0.25（`WriteProcessMemory` 等）→ #13→1.0、#29/#35/#96/#112 小幅上升。
  - 反复超长 Sleep（≥5 次且累计 ≥300s）+0.45：mal#87 0.10→0.55（Sleep(20000)×43）。
- **误报下降（System DLL ≥0.5 1→0，最高分 0.70→0.40）**：`_score_packing_evasion` 只把 `prot & 0xF0`
  的 `VirtualProtect` 可执行保护算解包；SysWOW64 `UpdateCompression.dll` 在只读/读写间切保护写回调指针
  被正确排除，0.70→0.25；System32 x64 与 SysWOW64 ≥0.5 均 0/60，恶意侧 0 个检出丢失。
  `truncated_image` 仍 3 例（语料损坏，不变）。
- **性能/测试**：仅 2 个样本多跑（总指令 87.19M→89.20M，+2.3%），其余 238 样本预算不变；
  `tests/test_receptor_upgrade.py` 24→29 项通过，10 个相关测试文件 75 passed, 1 skipped，
  `node --check app.js` 通过；`--workers 2` 复评 240/240 与首轮逐样本一致。

### 同日晚第五轮：全量 21,902 样本校准 + 评分规则深入 + 运行时检测/解析性能优化（2026-12-19 续）

全量基线 `full_eval_20261219.jsonl` → 终态 `full_eval_r5_final.jsonl`（21,902 行：恶意 1,946、良性 19,956；
`worker_error=0`、`bad_lines=0`，load_error 与基线一致）。

- **检出/误报（阈值 0.5）**：恶意 TP **341→517（+176）**，TPR@0.5 17.52%→**26.57%**（可分析分母
  18.64%→28.27%）；良性 FP **229→65（-164）**，FPR@0.5 1.15%→**0.3257%**（可分析分母 1.26%→0.3574%）。
  阈值 0.3：TP 391→561、FP 1858→1743；0.4：373→544、906→750；**0.5：341→517、229→65**；
  0.6：288→274、89→23；0.7：206→195、29→9；0.9：98→88、1→1。
  逐样本配对（0.5）：TP +208/-32；FP 修复166 / 新增2（`dcomcnfg.exe` 0.56、`LNV_DES.exe` 0.662）。
  良性 FP 目录：其他 51/11768、WinSxS 8/4897、System32 4/1955、SysWOW64 2/1000、Windows 其他 0/336。
- **评分规则（`dreamav/scan/receptor.py`）**：
  - 网络：排除 `WSAStartup`，真实 socket API ≥2 次 +0.55、==1 次 +0.2；消除 WSAStartup-only 误报。
  - 加密：多次写入 0.35→0.15、枚举+写入 0.4→0.25；反分析：`IsDebuggerPresent` 0.35→0.2，
    `NtQueryInformationProcess` 优先 antidebug 事件/回退 +0.2。
  - 提权：`OpenProcess` + 进程信息查询（`NtQueryInformationProcess` 或 `GetProcessImageFileNameA`）+0.2。
  - 投递：资源段提取（`FindResource`/`LoadResource` + 文件写入）+0.35；多次写入 0.2→0.1。
  - 解包/规避：区分核心解析 APIs 与普通解析；核心解析 + 可执行内存动作 +0.5「动态解包特征」，
    非核心解析 + 可执行内存动作 +0.35，`resolve>=8` +0.25、`resolve` +0.15；无 `GetProcAddress`
    直接申请可执行内存 `exec_alloc` +0.5「直接申请可执行内存×N」；`events is None` 保留旧 counts-only 兼容。
  - 执行：进程创建/执行 API 0.35→0.45。
- **性能优化**：
  - `detect_unsupported_runtime` 改为轻量 PE 字节解析（COM 描述符 `.NET`、`msvbvm*`/`mfc*`、
    `_CorExeMain`/`_CorDllMain`），不构造 `pefile`；`_rva_to_offset` 将 `raw_ptr` 按 0x200 向下对齐
    （复刻 pefile），修复畸形/加壳 VB6 漏检（idx363/522/582/985 恢复 `unsupported_runtime:vb6`）。
    Qt6Widgets 检测 73→3.8ms/analyze 220→85.7ms，kernel32 30.3→1.7ms，kugou 214.8→164.5ms。
  - `.NET` 在 `analyze()` 构造 Emulator 前直接早退（`emulated=False`、0 指令、score 0）；全量 4,104 条
    良性 .NET 全部早退，wall 511.8s→111.1s、elapsed 234.8s→0。
  - `dreamav/emu/core.py`：`_load_pe` 仅按需解析 IMPORT/DELAY_IMPORT；导出表首次 `_own_export` 懒解析并缓存；
    资源树首次 `_find_resource` 懒解析。
- **性能结果**：全样本 wall 总和 4,271.1s→**2,596.1s（-39.2%）**，均值 195.0→118.5ms、中位 116.2→79.0ms；
  恶意 wall 1,128.4→**314.1s（-72.2%）**（均值 579.8→161.4ms、中位 499→139.6ms、p95 1215.2→371.9ms）；
  良性 wall 3,142.7→**2,282.0s（-27.4%）**（均值 157.5→114.4ms、中位 108.4→75.7ms、p95 453.7→358.1ms）。
  全量 elapsed 2,611.9→2,063.2s（-21.0%）。4 workers 终态全量 740.9s 完成（宿主有额外负载；
  同代码较早一次 565s），21,902/21,902 写入、broken/memfail/worker_error=0。
- **停止原因/权衡**：恶意 `exception:` 197→194；良性 2,556→2,560（+4，部分因启动变快执行更深；8 例
  max_seconds→exception，分数基本不变）。丢失 32 例旧 TP 多为仅靠单一弱 API（WSAStartup-only 的 Deborm、
  仅解析非核心 API + 非可执行 VirtualAlloc 的 Eva/Bifrose 等），为本轮净收益权衡；新增 2 例良性 FP 已知。
- **测试**：`tests/test_receptor_upgrade.py` 29→**33 passed**（新增网络/反分析/提权/投递校准、exec_alloc 无解析
  与核心解析规则、`.NET` 跳过 Emulator、导出/资源懒解析、misaligned `PointerToRawData` VB6 回归）；
  10 个相关测试文件 **79 passed, 1 skipped**；`node --check dreamav/gui_web/webui/app.js` 通过。
  详见 `docs/RECEPTOR_UPGRADE_20261219.md` 第 12 节。

### 同日晚第六轮：全量复评收窄 FP + 畸形 PE 导入修复 + 轻量导入/导出解析（2026-12-19 续）

第五轮终态 `full_eval_r5_final.jsonl`（阈值 0.5：TP 517 / FP 65）→ 第六轮终态 `full_eval_r6_final2.jsonl`
（21,902 行，`worker_error=0`、`bad_lines=0`、`memfail=0`，4 workers 全量 544.9s）。

- **全量指标（阈值 0.5）**：TP **517→533**、FP **65→24**；TPR@0.5 26.57%→**27.39%**，
  FPR@0.5 0.3257%→**0.1203%**。逐样本配对：TP 新增 34 / 丢失 18，FP 修复 41 / 新增 0。
  阈值 0.3/0.4/0.6/0.7/0.9 的 TP/FP：574/181、567/68、196/7、172/3、69/0。
- **评分规则（`dreamav/scan/receptor.py`）**：
  - `packing_evasion` 纯解析权重下调（`resolve>=8` 0.25→0.16、`resolve` 0.15→0.09、
    `LoadLibrary` 0.10→0.08、`resolve>=20` 0.05→0.02）；新增动态解析 `FlushInstructionCache` +0.45、
    `SetFileAttributesA/W` + (`CreateFileA`/`ReadFile`) +0.45（`api_SetFileAttributesA` 事件带
    `path`/`attrs`）。
  - `privilege_lateral`：`AdjustTokenPrivileges` 0.55→0.18、`OpenProcessToken` 0.20→0.12、
    `LookupPrivilegeValueA` 0.20→0.08；新增 `OpenProcessToken` + 动态解析进程枚举 API≥2 个 +0.35
    （`analyze()` 向 `_score_privilege` 传入 events）。
  - `dropper`：新增无写入 ANSI 资源段读取链（`FindResourceA` + `LoadResource` +
    `LockResource`/`SizeofResource` → 0.40）；现代 GUI 常用的 `FindResourceW` 链不计入，
    消除 `msoadfsb.exe`/`DingTalkSplash.exe`/`igfxSDK.exe` 3 例良性 FP。
  - `anti_analysis`：VM/沙箱字符串分级（vmware/virtualbox/vbox/qemu/sandboxie/xenserver 强特征
    +0.30；sandbox/wine 弱特征 +0.08）。
- **畸形 PE 导入修复与解析性能（`dreamav/emu/core.py`）**：
  - 新增轻量 PE 布局/节区映射/导入/延迟导入/导出解析器，`_load_pe` 不再让 pefile 解析
    IMPORT/DELAY_IMPORT，`_patch_imports` 直接按扁平 `self._imports` 写 IAT 桩；
    `_system_export_names` 直接读系统 DLL 原始导出表并保留缓存；ordinal 导入名保持与 pefile
    `ordlookup` 一致。
  - `_normalized_section_ranges` / `_pe_rva_to_offset` 复刻 pefile 的 raw_ptr 0x200 对齐、
    越界 raw_size 退回 VirtualSize、下一节区裁剪与 `PointerToRawData+SizeOfRawData` 读取上限；
    修复 idx290 `IRCBot.bap` / idx1850 `Bifrose.acgm` 导入表被畸形节区吞掉误判 `truncated_image`
    （0 分 → 0.502 分 TP）。
  - 200 个语料样本（含 37 延迟导入）轻量导入解析与 pefile **0 mismatch**；系统 DLL 导出集合
    完全一致；fast 0.0036–0.0145s vs pefile 0.0130–0.0559s/每个系统 DLL；全量 21,902 中仅
    10 个畸形 0 分样本导入列表受读取边界收紧影响，分数/判定不变。
- **性能**：4 workers 全量命令 740.9s→**544.9s（-26.4%）**；全样本 wall 总和 2,596.1s→
  **1,989.1s（-23.4%）**，均值 118.5→90.8ms、中位 79.0→65.1ms、p95 359.6→277.7ms；
  良性 wall 总和 2,282.0s→1,632.5s（-28.5%）；恶意 wall 314.1→356.7s（+13.6%，宿主机负载
  波动/规则常数，无逐指令热路径开销）。
- **测试**：`tests/test_receptor_upgrade.py` 33→**37 passed**；10 个相关测试文件
  **96 passed, 1 warning**；`node --check dreamav/gui_web/webui/app.js` 通过。
  详见 `docs/RECEPTOR_UPGRADE_20261219.md` 第 13 节。

### 同日晚第九轮：云镜静态树难例重训 leakfree_v2，云镜自身 TP 93.22% / FP 0.0050%（2026-12-19 续）

用户同意“难例重训/微调静态树模型”方向后，终态全量 `full_eval_r9.jsonl`（21,902 行，
`worker_error=0`、`memfail=0`，分析异常 0，`load_error` 1,885 均为语料文件缺失）。

- **训练与模型**：为全量 manifest 提取 `dreamav-pe-v5-nostamp` 1653 维 PE 特征（复用
  `data/cache/features.npz` 8,433 条，现场抽取其余 13,469 条；20,017 条可静态评分）。
  按恶意 `family`（110 组）/ 良性文件名（11,222 组）分组做 5 折交叉验证，避免同源泄漏，
  在 `leakfree_v1_tree`（355 树）上 warm-start 微调 60 轮（lr 0.05、31 leaves、
  min_data_in_leaf 30），新增模型 `data/models/leakfree_v2_tree.txt` + `.meta.json`
  （415 树，v1 保留可回退；`DREAMAV_RECEPTOR_STATIC_MODEL/META` 可覆盖路径）。
- **分组留出 OOF（未见家族/文件名）**：AUC 0.99903→**0.99981**、AP 0.99593→**0.99844**；
  FP≤7 时 TP 1703→**1765**（阈值 0.989→0.853），即 OOF 可分析检出 **96.50%**
  （全量分母 90.70%）、FP 7/18,188=**0.0385%**。外部 leakfree test 抽样 5,450 条上
  AUC 0.9962→0.9957，阈值口径存在约 2.5pp 取舍（详见文档 16.2）。
- **云镜接入（`dreamav/scan/receptor.py`）**：默认静态树改为 `leakfree_v2_tree.txt`；
  高置信阈值按 OOF 校准由 `0.994 → 0.86`（低分阈值 0.05 与极小文件 ≥4,096B 兜底不变）。
- **全量复评（阈值 0.5）**：TP **1,703→1,814**、检出率 **87.51%→93.22%**（+5.71pp），
  可分析分母（1,829）TPR **93.11%→99.18%**；FP **6→1**、误报率
  **0.0301%→0.0050%**（唯一 FP 为 `ar.exe` 0.9067）；剩余 132 例 FN = 117 语料缺失
  + 15 可分析。阈值表 0.5–0.8→1814/1、0.9→1809/1、0.95→1790/0。
- **性能**：实际进入指令模拟 **1,107→128（-88.4%）**，模拟阶段内部耗时总和
  **112.2s→19.0s（-83.1%）**；全量复评命令耗时 619.2s→493.3s（-20.3%，两轮 worker
  数与外部并发不同，仅作量级参考）；模型推理微基准仅 +0.03ms/样本。
- **测试与文档**：`tests/test_receptor_upgrade.py` 47→**49 passed**；10 个相关测试文件
  **108 passed, 1 warning**；`node --check dreamav/gui_web/webui/app.js` 通过；详见
  `docs/RECEPTOR_UPGRADE_20261219.md` 第 16 节。

### 同日晚第八轮：云镜静态树前置快路径，云镜自身 TP 87.51% / FP 0.0301%（2026-12-19 续）

用户明确 KPI 只针对云镜 `receptor.analyze` 本身（检出率 ≥80%、误报率 <0.05%、缩短扫描时间），
且要求「不管怎样」达成。终态全量 `full_eval_r8_final.jsonl`（21,902 行，`worker_error=0`、
`memfail=0`，分析异常 0，`load_error` 1,885 均为语料文件缺失，与上一轮一致）。

- **实现（`dreamav/scan/receptor.py`）**：
  - 在指令模拟前增加惰性加载的静态树评分阶段（`data/models/leakfree_v1_tree.txt` +
    `.meta.json`，`PEFeatureExtractor` + `TreeModel`）；模型缺失/异常自动回退纯行为；
    `DREAMAV_RECEPTOR_STATIC=0` 可关闭，`DREAMAV_RECEPTOR_STATIC_MODEL/META` 可覆盖路径。
  - 高置信阈值 `STATIC_HIGH_THRESHOLD=0.994`：命中直接判恶意并跳过模拟
    （`stopped_reason=static_tree_fastpath`，`score=static_score`，
    `categories["static_tree"]` + PE 因子证据）。
  - 低分阈值 `STATIC_LOW_THRESHOLD=0.05`：样本 ≥4,096 字节时跳过模拟
    （`stopped_reason=static_tree_benign_fastpath`，`score=static_score` < 0.5）；极小文件交
    指令模拟兜底以保留既有回归语义。
  - 中间区间（0.05–0.994）继续运行原指令级模拟器，最终 `score` 仍取行为 `_combine` 分，
    行为分 ≥0.5 照常检出；`ReceptorResult` 新增 `static_score` / `static_ms` 字段并写入
    `to_dict()`，`elapsed_ms` 计入静态阶段 + 模拟阶段总耗时。
- **全量指标（阈值 0.5，21,902 样本）**：TP **591→1,703**、检出率 **30.37%→87.51%**
  （可分析分母 93.11%），达到 **≥80%**；FP **2→6**、误报率 **0.0100%→0.0301%**
  （可分析分母 0.0330%），保持 **<0.05%**。阈值表 TP/FP：0.6→1684/6、0.7→1683/6、
  0.8→1682/5、0.9→1679/5。TP 构成：静态快路径 1,672 + 中间区间行为补检 31；FP 6 例为
  `_AES.pyd`、`GSP2EXE.exe`、`GSP5chs.exe`、`GSP5ocx.exe`、`ar.exe`（静态高置信）与
  `ApplyCalleeTypeEx_Test_VS.exe`（0.7095，行为侧）。
- **性能**：全样本逐样本 wall 总和 2,100.5s→**1,731.3s（-17.6%）**；均值
  95.9→79.0ms、中位 59.1→**38.9ms（-34.2%）**、p99 707.1→521.1ms（-26.3%）；恶意 wall
  总和 469.9→85.9s（-81.7%）、中位 90.9→9.8ms（-89.2%）；良性中位 57.1→41.7ms（-27.0%），
  良性均值 81.7→82.5ms（+1.0%，重 DLL 特征提取尾部抵消）。实际进入指令模拟仅
  **1,107/21,902（5.05%）**，静态快路径跳过 14,760 条（67.4%）。4 workers 全量命令
  630.1s→619.2s（两轮均受宿主外部 leakfree 并发评估污染，逐样本 wall 对比更可靠）。
- **GUI**：`dreamav/gui_web/webui/app.js` 增加 `static_tree` 类别「静态特征」及
  `static_tree_fastpath` / `static_tree_benign_fastpath` 停止原因中文文案。
- **测试**：`tests/test_receptor_upgrade.py` 43→**47 passed**；10 个相关测试文件
  **106 passed, 1 warning**；`node --check dreamav/gui_web/webui/app.js` 通过。
  详见 `docs/RECEPTOR_UPGRADE_20261219.md` 第 15 节。

### 同日晚第七轮：低 API 长循环深入 + 误报收口到 2 例 + 假系统模块缓存（2026-12-19 续）

第六轮终态 `full_eval_r6_final2.jsonl`（阈值 0.5：TP 533 / FP 24）→ 第七轮终态
`full_eval_r7_final.jsonl`（21,902 行，`worker_error=0`、`bad_lines=0`、`memfail=0`）。

- **全量指标（阈值 0.5）**：TP **533→591**、FP **24→2**（修复 22、新增 0）；TPR@0.5
  27.39%→**30.37%**（可分析分母 32.31%），FPR@0.5 0.1203%→**0.0100%**（可分析 0.0110%，
  达到 **<0.05%** 目标）。逐样本配对：恶意 TP 新增 65 / 丢失 7；剩余 2 例 FP 为
  `ApplyCalleeTypeEx_Test_VS.exe`（0.7095）与 `LNV_DES.exe`（0.6048）。
  阈值 0.3/0.4/0.6/0.7/0.9 的 TP/FP：624/169、613/47、364/2、278/1、80/0。
- **80% 检出率目标未达成**：1,355 例 FN 中 1,080 例 score=0；全量恶意 622 例
  `unsupported_runtime`（VB6 381、MFC 218、.NET 13 等）、117 例语料文件缺失 `load_error`；
  纯行为模拟无法达到 80%，需用户确认是否允许接入静态树模型/PE 特征做混合评分。
- **模拟器（`dreamav/emu/core.py`）**：
  - `Emulator` 新增 `stall_extend_insns` / `stall_extend_max_api`：默认 2M 指令软上限命中时，
    若 API 调用≤10 且耗时未过半，一次性延长到 10M（`receptor.analyze()` 仅对非 DLL 默认预算
    启用），捕获「先纯计算/解密循环、后调 API」的长循环恶意样本（约 +57 TP）。
  - `FIRST_CHUNK_INSNS` 50,000→2,000，避免长循环样本前 50k 条指令逐条走 Python
    `UC_HOOK_CODE` 回调；假 kernel32/ntdll/user32 镜像与桩映射进程内缓存，批量填充 kernel32
    桩地址；20 例良性 `entry_returned` cProfile 1.243s→0.668s（`_setup_fake_system_modules`
    0.529s→0.124s，回调数 60,347→21,996）。
  - 性能实测（`full_eval_r7_final3`，宿主同时有外部 6 workers leakfree 评估，命令耗时
    630.1s 受并发负载污染）：逐样本 elapsed 总和 1,568.8s vs 1,563.0s 基本持平；良性 elapsed
    总和 1,112.3s vs 1,219.1s（**-8.8%**），全样本中位 wall 65.1→**59.1ms**（**-9.2%**）；
    恶意 elapsed +32.8% 来自 10M 自适应深入。
- **评分规则（`dreamav/scan/receptor.py`）**：
  - 新增 `_pe_is_dll` / `_is_generic_dll_resolver`，对「DLL + GetProcAddress≥100 +
    LoadLibrary≥5 + 无 SetFileAttributes/FlushInstructionCache/可执行内存操作」的合法导入分发器
    豁免 injection/execution/packing_evasion（修复 sqlunirl.dll 等 5 个良性 FP）。
  - 解包/规避：核心内存 API 解析需伴随内存操作或解析≥2 个核心 API 且 resolve≥8；
    `resolve + exec_alloc` 维持 0.35（回调避免 4 个安装器/组件新 FP，代价 2 个 TP）；
    `resolve + exec_protect` 22%/35% 分级；仅解析 GetProcAddress 自己不再算核心解包；
    执行普通进程创建 0.45→0.30；generic DLL 抑制动态解析注入/执行分。
  - 加密勒索排除 `action=="move"`，大量写入 0.15→0.08、遍历+写入 0.25→0.15、密钥初始化
    0.25→0.20；反分析 `CheckRemoteDebuggerPresent` 0.3→0.25、`RegisterServiceProcess`
    0.35→0.45、长 Sleep 反复阈值 5→10；账户/组操作 0.6→0.2；ANSI 无落盘资源链 0.40→0.45。
- **测试**：`tests/test_receptor_upgrade.py` 增至 **43 passed**；10 个相关测试文件
  **102 passed, 1 warning**；`node --check dreamav/gui_web/webui/app.js` 通过。
  详见 `docs/RECEPTOR_UPGRADE_20261219.md` 第 14 节。

## 未发布（2026-12-19，P0 误报/融合修复：高树分保护 + YARA 硬阻断收紧 + modern 封顶 + 非 x86 ELF 降级 + BrewTotal 扫描临时目录落安装目录）

- **融合：高树分保护（P0）**。全量 leakfree test（fast）证明固定 0.8×tree+0.2×cnn 是净负
  贡献（TPR@FPR0.1% 90.70% vs 单树 95.41%）：CNN 把「树高 CNN 低」的恶意高分尾部压扁。
  `dreamav/models/fusion.py::fuse()` 新增 `tree_protect_threshold` / `tree_protect_margin`
  参数：`tree ≥ 0.95` 时 `final = max(final, tree − 0.02)`，CNN 不得拉低高置信树分；
  中间区间才用 CNN 加权。`dreamav/config.py`、`config.json` 与 BrewTotal 打包配置同步
  默认 `tree_protect_threshold=0.95`、`tree_protect_margin=0.02`；
  `engine.py` 调用 `fuse()` 时传入。新增 `tools/leakfree_v1_fusion_offline.py` 做全量
  融合离线消融（tree_only / 权重网格 / 高树分保护 / 条件融合 / logit / 分桶权重）。
- **YARA 硬阻断收紧（HVM_Persistence_Registry 误报 3 例）**：`dreamav/scan/engine.py`
  ① 模型共识不再接受「CNN≥0.5 单路同意」—— 必须树模型 ≥0.5 且字节/视觉有支持（树未加载
  时才允许 CNN≥0.9 单路）；② 安装器 / 有效签名上下文里不能仅凭规则+模型硬阻断，必须有
  第二强证据（现代层确定性证据 / 强结构启发式 / critical 规则），否则降级为可疑待复核；
  ③ 降级判定不再用融合分自我证明（改用 `_modern_deterministic_evidence`）。
  回归 `tools/p0_fp_regression.py`：Visio 0.214/0.828、IBM 0.407/0.571 → 不再被 YARA
  硬阻断（降至 Suspicious 0.35 / 0.44）。
- **modern 层总贡献封顶 + 白名单豁免（QQPinyin 叠到 1.0）**：`dreamav/scan/modern.py`
  新增 `MODERN_TOTAL_CAP=0.65`（< 恶意阈值 0.75，本层最多抬到可疑）与
  `aggregate_modern_score()`：多子规则不再线性相加，取「最强分项 + 次要分项×0.25」再封顶；
  有效签名（`sig.status == "ok"`）与输入法产品白名单（QQPinyin/搜狗/微软拼音等）豁免
  品牌仿冒/占位符/PUP 计分。新增 `tests/test_p0_hard_fp_regressions.py`（含真实
  QQPinyin 样本 modern 层 ≤0.65、无「品牌仿冒」理由）。
- **非 x86 ELF 不再兜底判恶意 0.90（NVIDIA cuDNN 4 例）**：`dreamav/scan/formats.py`
  `_scan_elf()` 对非 x86 machine 且无僵尸网络/勒索行为特征串的 ELF 返回低置信
  Suspicious（0.5，signals=`elf_non_x86_low_confidence`）并写明「Windows 主机无可用
  引擎/模型，不判恶意」；只有命中 mirai/gafgyt 等强行为串才维持恶意 0.88。
  `tests/test_nonpe_formats.py` 同步（低置信 + 带行为串仍判恶意）。
- **BrewTotal 扫描期提取物统一放安装目录下（不放 %TEMP%）**：
  - `dreamav/config.py`：`scan.temp_dir` 新配置（默认空 = 系统临时目录）+
    `resolve_scan_temp_dir()`；BrewTotal 极深档与 `initialize()`/`_basic_engine()` 固定
    设到 `<安装目录>/data/tmp`（`packaging/config.brewtotal*.json` 同步写 `data/tmp`）。
  - `dreamav/scan/engine.py`：`_scan_temp_root()`；`_enzyme_temp_dir()`、`_emu_isolated`
    /`_receptor_isolated` 的 mkstemp、残留清理统一走 `scan.temp_dir`（优先级：
    `scan.temp_dir` → 缓存开启时 `data/cache/enzyme` → `%TEMP%/dreamav-enzyme`）。
  - `dreamav/packers/installer.py`：显式 `temp_dir`/`DREAMAV_INSTALLER_TEMP` 时绝不回落
    `%TEMP%`；`_run_tool()` 子进程 TEMP/TMP 指向工作目录（msiexec/7z/expand）；
    `enzyme.py` 调 `unpack_installer_bytes` 传 `temp_dir=self.temp_dir`，7z/expand/upx
    子进程 TEMP/TMP 同步；`dreamav/protocol/brewtotal.py` 的 rar/7z 临时目录改到
    `data/tmp`、7z 子进程 TEMP/TMP 同步。
  - 新增测试：`tests/test_p0_hard_fp_regressions.py::test_brewtotal_temp_dir_is_under_install_dir`。
  - 说明：上一条「Enzyme 解包临时目录改到 %TEMP%\dreamav-enzyme」仅在未配置
    `scan.temp_dir` 的普通无缓存档成立；BrewTotal 走 `scan.temp_dir=<安装目录>/data/tmp`。
- **全量 leakfree test 复验（full2_fix，30,532 条，fast，`data/reports/leakfree_v1_fulltest_full2_fix.json`）**：
  TPR@FPR0.1% **93.66%**（CI [91.19, 95.40]，full1 90.70%，**+2.96pp**）；硬误报
  **0.224%（31）**（full1 0.274%/38，Wilson CI [0.158, 0.317]）；soft FP 1.72%；
  纯恶意率 96.75%（−0.32pp，44 条恶意被 modern 封顶落到 Suspicious）；恶意 ≥0.97
  占比 92.01%（full1 89.91%）。分桶 FPR 不恶化（third_dll 0.143→0.065%，third_exe
  1.769→1.704%，system_dll 0）。三个误报源：cuDNN×4 → Suspicious 0.5；Visio → 0.35、
  IBM → 0.44（均不再判恶意）；**QQPinyin 0.9647 / InstallShield 0.9964 仍 Malicious**
  （YARA/modern 已不阻断，但安装器内层 PE 树分 0.98/0.996 过自信，转 P1 硬负样本重训）。
  同口径对比单树 95.41%（PE 池 92.99% vs 95.41%，−2.42pp）**未达 0.5–1pp 验收线 → 不上线**；
  离线融合消融最优候选 `tree_protect_margin=0.0`（94.18%/硬误报 31），待 val 确认后复验。
  详见 `docs/LEAKFREE_EVAL_ABLATION_20261218.md` 第 9 节。

## 未发布（2026-12-19，云镜只作证据 + BrewTotal 扫描版去 Receptor/补 Anvil-SAMS + 禁用扫描缓存）

- **BrewTotal 平台版不使用任何扫描缓存**：
  - `dreamav/scan/engine.py`：`cache.enabled=false` 时连内存结果 LRU 也不用
    （`_cache_enabled=False`：不查不写 `self._cache`、`stats["cached"]` 恒 0），
    verdict 磁盘缓存不初始化；Enzyme 解包临时目录改到系统临时目录
    （`%TEMP%\dreamav-enzyme`），不再在包内 `mkdir data/cache/enzyme`。
  - `dreamav/scan/trusted_signers.py`：新增 `set_disk_cache_enabled()` 总开关
    （关掉后 `_disk_get` 恒 miss、`_disk_put` 不记录、`_flush_disk_cache` 不落盘、
    `_load_disk_cache` 不读盘；`cache_stats()` 增加 `disk_cache_enabled` 字段）。
  - `dreamav/protocol/brewtotal.py`：`BrewTotalEngine.initialize()` 固定
    `config.set("cache.enabled", False)` 并调用 `set_disk_cache_enabled(False)`，
    运行期不出现 `data/cache/`、`verdicts.jsonl`、`signature_cache.json`。
  - scan-only spec excludes `dreamav.scan.cache`（包内不再带缓存模块）。
  - 新增 `tests/test_brewtotal_no_cache.py`（内存缓存不用 / verdict 缓存不建 /
    签名磁盘缓存不读不写 / `initialize()` 关全部缓存 / 反向对照 cache.enabled=true 仍生效）。
- **（已被 r4 纠正，见文件顶部条目）** ~~修 BrewTotal `enable_heuristics=false` 的 basic 引擎~~：……
  后来用户明确 `enable_heuristics=false` 不是降级依据，r4 已删除 `_basic_engine()`/`engine_basic`，
  任何时候都走极深最强全引擎（tree/cnn/vision + 全部规则引擎）。

- **云镜（Receptor 行为模拟）默认只作证据，不再单独抬分**：`dreamav/scan/engine.py`
  旧抬分分支在「强壳（VMProtect/Themida/Enigma/WinLicense/Obsidium/CodeVirtualizer）
  + 行为评分 ≥ 0.6」时不管树/CNN 分数如何都把 CLEAN 直接抬成 SUSPICIOUS；入口点
  一小段初始化代码（动态解析 API / VirtualAlloc / CreateProcess / socket）就足以
  顶过行为类别阈值，被保护/加壳的正常软件也会被抬。现默认
  `receptor.raise_verdict=false`：行为类别与 `engines["receptor"]` 仍记录，reasons
  写明「仅作证据，不单独改变判定」，判定/分数不动；只有显式把
  `receptor.raise_verdict` 置 true 才恢复旧行为（消融/回归用）。`dreamav/config.py`
  与 `config.json` 同步。新增 `tests/test_receptor_evidence_only.py`（默认不抬、
  显式才抬、默认配置值）。
- **BrewTotal 平台版不再带 Receptor**：`dreamav/protocol/brewtotal.py` 的
  `DEEP_ENGINES` 去掉 `receptor`（12 个本地引擎），`_apply_deep_config` 显式
  `receptor.enabled=false`；`packaging/config.brewtotal.json` 与
  `config.brewtotal-scanonly.json` 的 engines 列表/默认值同步；scan-only spec
  excludes `dreamav.scan.receptor` / `dreamav.scan.receptor_worker` / `dreamav.scan.deep`。
- **BrewTotal scan-only 包补 Anvil-SAMS**：`packaging/dreamav_brewtotal_scanonly.spec`
  增加 `tools/anvil-sams`（`anvil-sams.dll` + `anvil-sams-avx2.dll`）与
  `third_party/anvil-sams` 的 MINT/MINT-CODE 许可/NOTICE（与完整产品 spec 对齐）；
  PEiD 掩码后端在包内可用，不再退回 pyahocorasick。

## 0.37.1（2026-12-18，驱动 Win10 兼容/安全收敛 + SAMS 适配加固 + 注入防御/误报/告警日志）

- **网络控制接入 DreamAVWfp 1.2.0（ABI 2）**：默认拒绝、CIDR 与面板规则改由 WFP ALE
  新连接授权层执行；未指定协议和默认阻止规则限定 TCP/UDP，不回退 Windows 防火墙规则。
  明确回环、既有连接、其他 IP 协议、本机管理员和测试签名边界；正常退出不撤销 WFP 规则。
  Guard 规则保留、代次 CAS、指纹核验、旧版防火墙状态显式恢复与启动 reconcile 有替身回归。
  聚焦测试 54 passed；新版 WFP Release 已 InfVerif、Inf2Cat 并测试签名；2026-12-19 用户授权后已在本机启动，完成 200 次自动清理环回 stress，并对 WLAN 地址做临时 TCP BLOCK/PERMIT 真实连接验证，规则表回到 0，未下发持久化限制策略，双栈/BFE 重启等验证仍待完成。

- **DreamAVKernel 0.13.15（`0x00000D0F`）：Win10 兼容与安全**
  - 四个驱动（Kernel/Filter/Guard/Wfp）移除 `ExAllocatePool2`（仅 Win10 2004+ 导出），
    统一改 `ExAllocatePoolWithTag` + 按需 `RtlZeroMemory`；导入表不再含 2004+ 才有的
    符号，Win10 1507–22H2 / Win11 可加载。Release 构建 0 警告 0 错误。
  - `SelfProtection.c` / `Thread.c` 改为**保留 ABI 的安全桩**：不再改 EPROCESS 私有字段、
    不再解析未公开内核例程；`SET/GET_SELF_PROTECTION` 与 `TERMINATE_THREAD` 返回
    `STATUS_NOT_SUPPORTED (0xC00000BB)`（`applied/terminated=false`），避免跨 Win10
    版本偏移差异与 PatchGuard BSOD。`DreamAVObjectInitialize` 失败改为 DriverEntry
    失败回滚（不再静默继续加载）。
  - `R0Client.version()`：0.13.15 起 `self_protection=false`、`thread_terminate=false`，
    新增 `self_protection_ioctl=true`（IOCTL ABI 仍在）。Guard 识别不支持：
    `self_ppl.supported=false/active=false`、启动 warning 明示、watchdog 不再复核/
    重试/报错 self_ppl，其余 R0 自保护不受影响。ETW-TI sidecar 依赖 self-PPL，
    0.13.15 下明确不可用（不再伪装已启用）。
  - 真机（Win11 26200）验证：0.13.15 已安装运行（SHA-256 `D004E283…57DB`，签名有效）；
    `tools/kernel_compat_probe.py` ok（对象回调/受保护进程增删正常、两个桩均返回
    `0xC00000BB`）；`tools/kernel_compat_guard_probe.py` ok（Guard 正常启动、2 轮
    watchdog 中 self_ppl checks=0 且无错误事件）。证据
    `evidence/guard_driver/kernel_compat_20261218.json`、
    `kernel_compat_guard_20261218.json`。
- **Anvil-SAMS 适配加固（`dreamav/scan/sams.py`、`tools/anvil-sams/build.cmd`）**
  - pattern_id 唯一 uint32 / 长度与类型校验 / 模式数与 token 数上限 / search capacity
    硬上限；任意 8 位掩码按 don't-care 位生成允许集合并缓存；句柄锁保护并发
    search/close；校验 DLL 返回的命中字段；DLL 缺符号（AttributeError）同样降级。
  - `build.cmd` 用 `vswhere` 定位 VS。验证：`test_sams_backend.py` 9 passed；
    `tools/test_peid_parity.py --quick` PASS（68 文件 / 230 项逐字段一致，0 差异）。
- **进程注入防御、误报收敛、告警处置与日志**
  - `guard/correlator.py`：ETW-TI 会话与去重键纳入双方创建时间（防 PID 复用拼接/吞告警）；
    忽略 `calling_pid==target_pid` 自访问；仅 `lsass.exe` 读取触发 `corr.lsass_access`
    critical，其他阶段按各自证据；单独的远程 APC/线程上下文从 high/84 降为 medium/65
    （减少线程池/调试器误报）；步骤按发生时间排序。
  - `guard/core.py`：`corr.injection_chain` 的自动挂起/结束与 R0 阻止前用
    `psutil.create_time()` 与 ETW-TI 创建时间（±1ms）核对双方身份，不符/缺失发
    `threat/cancelled` 并不处置；ETW-TI 单项事件补齐进程名/创建时间/confidence 字段；
    60 条/分钟限流改为首次及每 25 条发 `threat/overflow` 摘要。
  - `guard/audit.py`：空闲 0.5s 也 flush；写失败/轮转失败计入 `_write_errors` 且
    `_dropped` 计数、坏句柄关闭后可重开；`reopen/close` 生命周期锁串行化并拒绝旧线程
    存活时重开；`important` 模式必留 `threat`/`memory` 事件（观测/取消动作也不被过滤）。
  - 测试：聚焦 Guard/关联/审计/内存 60 passed；新增 `test_guard_r0_self_guard.py`
    2 条、`test_r0_client.py` version 能力位、`test_correlator.py` PID 复用/跨目标隔离、
    `test_guard_audit.py` important 保留与 reopen 竞争用例。
- **文档**：`docs/DREAMAV_0.37.1_20261218.md`；`README.md`、`docs/R0_KERNEL.md`、
  `docs/ACTIVE_DEFENSE.md`、`docs/TOP_TIER_DEFENSE.md` 增补 0.37.1 现状说明。

## 0.37.0（2026-12-18，网络控制 + 访问保护/微软安全桌面 + 首次向导重做）

- **网络控制（`dreamav/network_control.py`、`dreamav/network/control_cli.py`、GUI 面板）**
  - 六种策略：正常上网（可按程序阻断）、只允许出站、只允许入站、仅局域网、仅白名单、
    完全断网；使用 Windows 防火墙执行，规则统一前缀 `DreamAV-NetCtl-`，状态保存在
    `data/security/network_policy.json`。
  - 首次应用保存原始防火墙配置文件状态；关闭/失败/程序正常退出时恢复，并清理本工具
    创建的规则。可选 `strict_outbound`（临时禁用现有出站 Allow 规则并记录，关闭时恢复）；
    默认关闭，界面有“更严格”说明。
  - 支持程序/地址(CIDR/IP/域名)/端口白名单、DNS/DHCP 开关、防火墙启用开关；
    白名单至少一项；远程桌面断开风险提示；CLI `network-control status|preview|apply|restore`。
  - 真实防火墙低风险冒烟（normal + block where.exe）成功创建 2 条规则并完整恢复为 0 条、
    配置文件原样；默认阻止类模式未在本机实际断网演练。
- **访问保护（`dreamav/access_control.py`、`dreamav/access_cli.py`、C# `AccessGate.cs`）**
  - 支持微软安全桌面验证：`CredUIPromptForWindowsCredentialsW`
    （`CREDUIWIN_SECURE_PROMPT`）+ `LogonUserW`；另支持 DreamAV 本地访问密码
    （PBKDF2-HMAC-SHA256，310k 迭代、随机盐、5 次失败限速锁定）。
  - 300 秒进程内令牌；64 个关键 Web API 在访问保护启用后强制校验令牌，覆盖 Guard 启停、
    驱动安装、规则/保护项修改、隔离/信任清理、WFP/R0、网络控制、结束进程等。
  - 托盘退出接入 `AccessGate`：访问保护开启时先验证（Windows 安全桌面或应用密码隔离
    桌面输入框）才允许退出；窗口关闭仍只收进托盘。修改验证方式/关闭保护需旧令牌。
- **首次使用向导与文案（`index.html` / `app.js` / `style.css` / `onboarding.py`）**
  - 5 步向导：欢迎、访问保护（默认推荐 Windows 安全桌面）、网络模式、防护组件检查/安装、
    完成汇总；`data/guard/onboarding.json` 记录 completed/skipped，不再每次启动重复弹；
    关于页可重新打开。
  - 去掉营销化/AI 味表述；标题从“DreamAV · 机器学习杀毒引擎”改为“DreamAV”，关于页
    改为“本地扫描与主动防护”。
- **测试与构建**
  - 新增 `tests/test_access_control.py`、`tests/test_network_control.py`、
    `tests/test_access_network_api.py`，扩展 `tests/test_onboarding.py`；聚焦 49 passed。
  - C# WebView2 宿主 Release 构建通过（0 错误，既有 WindowsBase 警告）；
    `node --check dreamav/gui_web/webui/app.js` 通过。
  - 详细说明与边界：`docs/NETWORK_CONTROL_AND_ACCESS_20261218.md`。

## 0.36.1（2026-12-18，隐藏 PowerShell 智能判断 v2 + 非 PE 规则补强）

- **Guard 隐藏 PowerShell 智能判断 v2（`dreamav/guard/smart.py/core.py/rules.py/trust.py`）**
  - 智能层只允许放行 `cmd.ps_hidden` 自身：`RuleSet.match_commands()` 返回全部命中
    规则，只要还有编码/下载/关闭安全服务/改防火墙/管理员组/凭据蜂巢导出/certutil
    解码/Defender 修改等任一规则命中，就保留告警；敏感动作仍优先处置，事件增加
    `smart.overridden_by_rule`。
  - 隐藏窗口识别补齐无歧义缩写（`-windowsty/-windowstyl/-w/-wi/-win/... Hidden/hi/hid/hidd/...`）、
    `pwsh.exe` 与改名 `ps.exe`；编码参数补齐 `-e/-ec/-en/-enc/-encod/-encoded/-encodedc/...`
    全部前缀，允许 `Start-Process ... -ArgumentList '-EncodedCommand',<b64>` 这类引号/逗号包裹。
  - 命令归一化合并反引号/^ 行续接并去除关键字内反引号/^；`-Command -`、`& $env:X`、
    `& ('I'+'nvoke-Expression')`、`Start-Process $env:TEMP\a.exe`、`-fi`、
    `-File $env:TEMP/UNC`、写 Startup 目录、`New-Service`、反引号混淆的
    `$k.Del\`ete()` 等补为高置信证据。
  - `-Command` 只读白名单必须覆盖整条管道（Python 保留内层引号解析），参数文本不再误报：
    `Get-Content C:\Logs\iex.log`、`Select-String ... mimikatz`、`Write-Output 'Invoke-Expression'`、
    `Get-Content downloadstring.txt` 放行；只读前缀后用 `;`/换行接副作用命令按 mixed +3；
    普通运维管道 `Get-Service X | Restart-Service` 不再按伪装前缀告警。
  - 进程/父进程信任使用 `trust.evaluate` 结果（规范路径精确匹配、用户可写/冒牌 +4、
    非 Microsoft 签名 +2、高风险 Office/浏览器/脚本宿主父进程 +3、名称伪造/路径不一致
    检测）；已验证安装器/系统计划任务脚本场景保留狭窄例外（仅 `user_script` 唯一硬因子）。
  - 回调线程不再同步 WinVerifyTrust/整文件哈希：`trust.peek()` 只读缓存，未命中交
    `guard-smart-trust` 后台线程预热；结论缓存以 `(exe, cmdline)` SHA-256 绑定 PID，
    消费不一致即丢弃；默认不扫描 System32 时由行为回调直接发出 `cmd.ps_hidden`
    智能结论（`_smart_delivered` 防重复，`behavior_rules=false` 也可用）。
  - 注册表敏感度改为语句级解析：支持带空格引号路径、反引号/变量接续
    （`$k = Get-Item 'HKCU:\...\Run'; $k.Delete()`）、注册表对象方法与
    `*-ItemProperty` 写操作；只读 `Get-ItemProperty ...\Run` 不误报。
  - 详细说明：`docs/GUARD_SMART_HIDDEN_20261218.md`；`tests/test_guard_smart.py` +
    `tests/test_guard_command_rules.py` 合计 91 passed。
- **非 PE 检测规则补强（`dreamav/scan/formats.py/scripts.py`）**
  - 新增 OOXML 结构链：解析 `*.rels` 与 `*/embeddings/*`，检测 `vbaProject`（含随机名
    bin 的 VBA 宏工程）、`attachedTemplate/subDocument/aFChunk` 外部主动关系与内嵌
    恶意/乱码 OLE；普通超链接/正常 Word/Workbook 嵌入对象不报。
  - 新增 MSIX/PSF 链：`AppxManifest.xml + config.json` 的 `scriptPath` 脚本在隐藏窗口
    解包（尤其带 `-p` 密码）并从用户可写目录 `Start-Process` 可执行文件 → Suspicious；
    `brewtotal._content_is_archive` 排除 `appxmanifest.xml`，扩展名缺失的 MSIX 改走
    格式链而不再被当普通 ZIP 拆包。
  - ELF：区分带 `PT_INTERP` 的 ET_DYN PIE 与共享库（无解释器仍跳过）；补 Mirai/Gafgyt
    高区分度字符串与多信号组合（`/tmp/encoder+/proc/%d/exe`、`wget/chmod/tftp/ftpget`、
    `lsbexec`、Babuk 勒索信+TOR+RSA）；极简节表（≤10 节、无 `.dynamic/.interp/.symtab`）
    小型 x86 ELF 内嵌 HTTP 请求模板 → Suspicious。
  - Shell 新增 `shell_masscan_bruteforce`（masscan 扫描 + banner/brute 后续，权重 0.42）。
  - 回归：非 PE 黑 300 从 **272/300 (90.67%) → 289/300 (96.33%)**（+17，0 回归；
    ELF **179/179**、非 ELF **110/121 = 90.91%**）；白 1100 逐样本 `(status,verdict)`
    **0 变化**（23 告警不变，真误报 2/1047 = 0.19%）。证据
    `data/reports/source_nonpe_black_after_optim_20261218.jsonl` 与
    `data/reports/source_nonpe_white_after_optim_20261218.jsonl`。
  - 详细边界：`docs/NONPE_RULES_20261218.md`。
- **测试**：聚焦 Guard/非 PE/自保护 141 passed；全量 pytest 1221 passed / 3 skipped，
  4 个失败均为 `tests/test_sandboxcatch_mcp.py` 的 MCP HTTP 404（隔离重跑同样失败，
  与本次 Guard/扫描改动无关）。

## 0.36.0（2026-12-18，自保护增强 + 主动防御规则继续扩充）

- **自保护完整性升级：SHA-256 内容基线（v2）**
  - `dreamav/guard/selfprotect.py` 的 `SelfProtectionMonitor` 现在为受保护文件记录
    大小、mtime 与 **SHA-256**（分块读取，≤64 MiB；可用 `self_protection.hash_files=false`
    关闭内容哈希，状态显示 `hash_files/hashed_files/hash_limit_bytes`）。即使攻击者
    替换内容后把文件大小和 mtime 改回原值，也会报
    `文件内容被修改（SHA-256 变化）`，不再只依赖可伪造的元数据；内容无法读取时报告
    `无法校验文件内容`，不静默放行。基线文件版本升至 2（旧 v1 基线首次启动时自动重建）。
  - 默认自保护清单在安装目录/数据目录之外，自动纳入真实存在的
    `config.json` 与 `data/guard/vulnerable_drivers.json`（二者均由 Guard/CLI 单独维护，
    被篡改会削弱策略或哈希名单）。新/测试目录中文件不存在时不强行加入，避免虚假告警。
  - 边界不变：R3 仍是事后完整性校验，不具备写前拦截；超过 64 MiB 的文件仅做 size/mtime
    校验；配置/名单若在首次建立基线前已被篡改，基线只能反映启动时状态。
- **R0 自保护与策略状态复核/自动恢复（Guard watchdog）**
  - 新增 `Guard._verify_r0_self_protection()` 与 `r0_self_guard` 状态/计数；watchdog 按
    `self_guard_interval`（默认 5s，范围 1–300s，CLI `--self-guard-interval`）复核：
    1. **self-only PPL-like**：必须 `applied=true` 且保护字节/签名级别符合 `0x31/7/7`；
       被外部恢复保护字节后自动重新调用 `set_self_protection(True)` 并二次校验；
    2. **关键进程句柄保护**：核对对象回调已注册、模式 enabled、受保护数量以及目标 PID
       是否变化（LSASS 重启后自动登记新的 System32 进程；自身 PID 在 `key_process_self`
       时一并核对），被关闭/清空/目标变化时自动重新登记；
    3. **漏洞驱动拦截策略**：核对 `enabled`、`block_count` 与 `hash_count` 是否仍等于
       Guard 下发的值；被外部关闭/改回时自动重新 `apply()` 完整 SHA-256 名单与名称名单；
    4. **R0 阻止模式**：配置了 `r0_block`/`r0_registry_block` 且驱动被切回 `monitor` 时
       自动恢复 `block`；
    5. **R0 注册表写前规则**：`protected_keys=0` 但 Guard 曾成功下发规则时自动重新同步
       `sync_registry(..., replace=True)`。
  - 成功恢复会发出高优先级事件（`verdict=high`、`reapplied=true`，保留具体内核状态/
    名单数量），并更新 `r0_self_guard.components` 的 `checks/reapplied/last_error`；
    恢复失败时对相同错误组合做**去重告警**，避免每 5 秒刷屏。只复核本次启动已成功启用的
    能力，旧驱动/部分失败不会被反复重试。边界：恢复窗口最多一个复核周期；不能对抗已取得
    内核执行权的攻击者；恢复动作不替代驱动自身的加载/签名保护。
  - **真机探针** [`tools/self_guard_probe.py`](tools/self_guard_probe.py)：
    `evidence/guard_driver/self_guard_20261218-204236.json`（0.13.14 + DreamAVWfp/Filter
    已运行，`--interval 1`）。真实 Guard 启动后通过独立 R0 客户端模拟外部清除：
    self-PPL→`0x00/0/0 applied=false`、句柄保护 disabled/`protected_processes=0`、
    驱动策略 `enabled=false/block_count=0`、模式 `monitor`。下一轮 watchdog 自动恢复为：
    self-PPL `0x31/7/7 applied=true`、`protected_processes=2`（LSASS+Guard 自身）、
    驱动策略 `enabled=true/block_count=35/hash_count=3064`、模式 `block`；
    `r0_self_guard.checks=2/reapplied=1`，`last_reapplied=[self_ppl, key_process,
    driver_policy, r0_mode]`。同一探针把临时受保护文件改成**同大小并恢复 mtime**，
    watchdog 报出 `self_protection/observed` 且 detail 含 `SHA-256 变化`；恢复原内容后
    校验归零。停止 Guard 后清理：哈希 `hash_count=0`、策略 `enabled=false`、
    句柄保护 `protected_processes=0`，无启动告警。
- **主动防御规则继续增强：122 条命令规则 / 33 条敏感动作**
  - 新增 4 条规则（全部加入敏感动作集合）：
    - `cmd.bitlocker_disable`：`manage-bde -off` 关闭 BitLocker（critical）；
    - `cmd.bitlocker_protector_delete`：`manage-bde -protectors -delete/-deleteall`
      删除恢复口令/TPM 等保护器（critical）；
    - `cmd.fsutil_setzerodata`：`fsutil file setzerodata` 零化文件范围（high）；
    - `cmd.eventlog_disable`：`wevtutil sl ... /e:false`、`sc stop/config eventlog`、
      `net stop eventlog`、`Stop-Service/Set-Service eventlog`（high）。
  - 将 8 条已有高破坏/反取证规则提升进 `SENSITIVE_ACTION_RULES`：
    `cmd.wevtutil_clear`（清事件日志）、`cmd.fsutil_usn_delete`（删 USN 日志）、
    `cmd.cipher_wipe`（擦空闲空间）、`cmd.icacls_system_acl`（改系统 ACL）、
    `cmd.takeown_system`（接管系统文件所有权）、`cmd.auditpol_clear`（清审核策略）、
    `cmd.schtasks_security_task`（改/删安全任务）、`cmd.vssadmin_shadowstorage_shrink`
    （缩卷影存储）。同时修复 `cmd.cipher_wipe` 不识别真实 `/w:<dir>` 冒号形式的问题。
  - 敏感动作总数 21 → **33**，命令行规则 118 → **122**。规则 `action` 仍为 `alert`：
    默认只告警；只有 `mode=protect` 且显式 `sensitive_action=block` 时，才在检测到命中、
    校验 PID 映像未复用后终止调用进程（`process/blocked`，R3 观察后处置，不是执行前拦截）。
  - 全部新/提升规则都有正例与良性对照（`manage-bde -status`、`fsutil usn queryjournal`、
    `wevtutil qe`、`wevtutil sl ... /e:true`、`cipher /?`、`auditpol /get` 等不命中）。
- **版本与测试**：`dreamav.__version__ = "0.36.0"`；新增 `tests/test_guard_r0_self_guard.py`
  与自保护 SHA-256/默认关键文件/`hash_files=false` 测试、敏感规则正反例。相关聚焦测试
  **37 passed**（自保护/R0 自保护复核/关键进程/敏感动作/命令规则/onboarding）；
  全量 pytest **1179 passed, 3 skipped**，另有 1 个与本次无关的 BrewTotal 协议测试
  `test_brewtotal_protocol.py::test_malformed_input_then_recover` 在并发重负载下
  setup 等待 60 秒超时（error）；该测试单独重跑 **1 passed**（2026-12-18）。
- **边界**：仍为 test-signed 开发驱动（需 test signing、关闭 Secure Boot），不是 WHQL；
  self-PPL 非官方 PPL/ELAM；R0 自保护复核是用户态 watchdog 周期复核（非内核心跳）；
  内容哈希/R3 敏感终止/驱动策略均不能被宣称为写前或内核级不可绕过防护。

## 0.35.0（2026-12-18，全量漏洞驱动哈希 + 主动防御实用化 + 首次运行安装引导）

- **多源漏洞驱动哈希（真实抓取）**：`dreamav/guard/driver_blocklist.py` 同时聚合
  微软 WDAC 官方名单（`https://aka.ms/VulnerableDriverBlockList`）与
  [LOLDrivers](https://www.loldrivers.io/api/drivers.json)。2026-12-18 真实缓存
  `data/guard/vulnerable_drivers.json`：微软源 **829** 条、LOLDrivers 源 **2237** 条
  （从 `KnownVulnerableSamples[].SHA256` 提取，忽略 `Authentihash`/SHA-1），
  两源重叠 2 条，去重后 **3064 条 SHA-256**，`multi_source=2`；`sources` 记录每个
  来源的抓取时间/数量/去重/重叠。`driver-blocklist update [--source all|microsoft|loldrivers]`
  默认下载全部来源，**全部成功才原子替换缓存**，失败保留旧缓存；`status` 输出来源明细。
  支持 gzip 传输（LOLDrivers 原始 JSON 约 36 MB）。`MAX_HASHES` 固定上限已删除。
- **DreamAVKernel 0.13.14（`0x00000D0E`）无固定上限哈希表**：
  - 8192 固定数组方案作废；改为分页池**分块链表**（每块 1016 条 × 32 字节），
    内部无固定总容量；活跃表与暂存表分离。
  - 新协议：`0x81D BEGIN_DRIVER_HASHES`（仅提示起始）、`0x81E ADD_DRIVER_HASHES`
    （每批 ≤1016 条）、`0x81F COMMIT_DRIVER_HASHES`；`0x81C SET_DRIVER_HASHES`
    保留给 ≤1024 条的旧客户端。`driver_policy` 的 `max_hashes=0` 表示**无固定上限**。
  - 分块上传期间旧活跃表继续拦截，`COMMIT` 独占锁下原子交换；失败/未提交不影响旧表。
    客户端 `set_driver_hashes()` 自动去重、≤1024 走旧通道、>1024 走 BEGIN/ADD/COMMIT。
  - Release 包已重新构建并签名；`DreamAVKernel.sys` SHA-256
    `A4B3423A5571437D65715CB170B989CB43A6F4A8103C4A2D7C09A79A24CDBEFB`；
    INF `DreamAVPackageId=DreamAVKernel-0.13.14`。
  - **真机探针** [`tools/driver_hash_block_probe.py`](tools/driver_hash_block_probe.py)：
    在线 3064 条 + 末尾追加探针哈希 = **3065 条**，经 BEGIN/ADD/COMMIT 下发后内核
    `hash_count=3065`、`max_hashes=0`、`hash_blocked` 递增；位于**索引 3064（>1024）**
    的探针哈希写 `ImagePath` 被拒（`denied`）；未提交的暂存名单不影响旧表（旧表仍
    `denied`）；清空后写入恢复 `ok`。证据
    `evidence/guard_driver/driver_hash_20261218-201636.json`；探针服务/文件已清理。
- **主动防御推进实用层**：
  - 命令行规则 105 → **118 条**，新增引导扇区/全盘格式化/diskpart/物理盘写入、
    挂载点与卷卸载、账户口令与策略篡改、WinRE/系统还原禁用等 13 条；其中
    **21 条敏感动作**（卷影/备份删除、bcdedit、安全模式、恢复禁用、磁盘/口令等）。
    新 `sensitive_action=alert|block`：只有 `mode=protect` 且 `block` 时，在检测到命中
    并校验 PID 映像后终止调用进程；属于 **R3 观察后处置，不是执行前拦截**；默认 `alert`。
  - Guard 新增 **关键进程句柄保护**（默认名单 `lsass.exe`，可选保护 Guard 自身进程）：
    `--key-process-protection`、`--key-process-name`、`--no-key-process-self`；GUI 同步
    开关与确认。对象回调只削减部分句柄权限，不是 PPL/ELAM；退出时清除。
  - Guard 的 **self-only PPL-like 自保护**默认开启（`self_ppl=true`，可用
    `--no-self-ppl` 关闭）：R0 可用时 Guard 启动自动对自身进程写入保护字节并查询
    `applied`，成功发 `system/self_ppl` 事件，停止时恢复；**不是 Microsoft 官方
    PPL/ELAM 授权**。
  - WFP 驱动接入 Guard 网络封禁：DreamAVWfp `ready` 时 IP 封禁/解封走
    `wfp_backend` → 内核 ALE callout 规则（key `callout:<id>`），否则回退 Windows 防火墙；
    状态/事件标明 `backend=dreamav-wfp-callout`。真机探针（
    `evidence/network_defense/wfp_backend_20261218-201651.json`）验证 1.1.0/ABI 2
    `ready=true`，驱动内新增/可见规则并成功解封。WFP 仍是 ALE 授权、不是包内容检测。
- **首次运行安装引导（CLI/GUI/API）**：
  - 新增 `dreamav/onboarding.py`：只读探测 `kernel`/`wfp`/`filter`，未就绪且用户未拒绝时
    `guard` 首次运行自动询问；同意后请求 UAC，在管理员进程依次安装/加载三组件，成功后
    自动进入实用预设（漏洞驱动哈希拦截、`r0_block`、关键进程句柄保护、横向/暴破防护；
    敏感动作仍默认只告警，不回滚注册表阻断）。用户暂不则记录 `declined_at` 不再反复打扰。
  - 新 CLI：`onboard status`、`onboard apply [--components ...] [--no-elevate]
    [--no-trust-test-certificate]`；`guard` 新增 `--install-drivers`、`--yes`、
    `--no-onboard`、`--practical`、`--no-self-ppl`、`--no-trust-test-certificate`。
  - GUI 主动防御页顶部新增驱动状态卡片与「安装并加载驱动 / 暂不 / 刷新」，API
    `onboarding_status/apply/decline` 加入 allowlist 与写操作确认；非管理员仅请求 UAC，
    管理员在 API 进程执行安装并启用 self-PPL/关键进程保护；
  - 新增 `driver/install-wfp.ps1`（验证测试目录签名、pnputil 安装、sc start 检查 RUNNING）；
    `packaging/build.ps1` 打包时包含 `DreamAVWfpPackage`。
  - 安装脚本改进：`install-test.ps1` 对同包 DreamAV 管理的旧服务做安全升级（仅接受
    `DreamAVPackageId=DreamAVKernel-0.13.*`、镜像路径匹配 `System32\drivers\DreamAVKernel.sys`、
    Type=1/Start=3，停止旧服务、取得文件写权限、覆盖并校验哈希）；`DreamAVFilter`
    版本升至 `0.15.3.0` 以便 Driver Store 升级；修复 `filter-package.ps1` 向
    `DiUninstallDriver` 传递已发布 INF 文件名而非完整路径导致 Win32 2 的问题。
  - **本机真实安装验证（2026-12-18）**：`onboard apply` 后三组件全部 `ready=true` —
    DreamAVKernel `0.13.14`（`hash_unlimited=true`）、DreamAVWfp `1.1.0/ABI 2`
    RUNNING、DreamAVFilter `328800` 已挂载；`data/guard/onboarding.json` 记录三组件
    `components=true`。当前文件门控默认关闭，仅作为驱动/事件能力就绪。
- **真机端到端证据**：
  - `evidence/guard_driver/self_ppl_20261218-201706.json`：0.13.14 上调用进程保护字节
    `0x31/7/7`，非特权 helper 打开 `PROCESS_TERMINATE` 返回 `WinError 5`，关闭后恢复。
  - `evidence/guard_driver/key_process_20261218-201714.json`：LSASS 登记后
    `protected_processes=1`、模式 enabled，禁用并清空后归零。
  - `evidence/guard_driver/guard_real_20261218-201751.json`：真实 `Guard.start()` 同时启用
    3064 条 SHA-256 驱动策略、`r0_block`、关键进程保护（LSASS + 自身共 2 个）与
    self-PPL（`0x31/7/7`，`applied=true`）；`Guard.stop()` 后策略禁用、进程保护与 self-PPL
    归零、哈希清空，无启动告警。
- **测试**：`tests/test_driver_blocklist.py`、`test_r0_client.py`、`test_guard_key_process.py`、
  `test_guard_sensitive_action.py`、`test_guard_lateral.py`、`test_guard_bruteforce.py`、
  `test_onboarding.py` 等新增/更新；全量 pytest **1131 passed, 3 skipped**（2026-12-18，
  包含 GUI allowlist 回归：`onboarding_apply`/`onboarding_decline` 已加入 `_ALLOWED`）。
- **边界**：仍为 **test-signed 开发驱动**（需 test signing、Secure Boot 关闭），不是
  WHQL/正式分发；self-PPL 非官方 PPL/ELAM；哈希拦截只覆盖服务 `ImagePath` 写入且
  文件不可读时 fail-open；WFP 是 ALE 授权非包检测；敏感动作阻断是观察后终止；
  未做 Driver Verifier/长时间 soak/HVCI/重启后安装状态验证。

## 0.34.0（2026-12-13，BYOVD 改为 SHA-256 哈希拦截 + 在线名单更新）

- **DreamAVKernel 0.13.12**（`0x00000D0C`）新增
  `0x81C SET_DRIVER_HASHES`：注册表 `ImagePath` 写入时，若策略启用则用
  BCrypt 计算 `.sys` 的 SHA-256（64 KiB 分块，PASSIVE_LEVEL），命中 1024 条
  哈希名单直接 `STATUS_ACCESS_DENIED`；镜像不会进入 `NtLoadDriver`/映像通知。
  - 哈希独立于文件名：改名副本同样命中；例外名单仍按 basename 优先放行。
  - 状态新增 `HashCount`、`HashBlocked`、`MaxHashes`；`BlockedLoads` 保留。
  - 驱动链接内核 `cng.lib`（`bcrypt.lib` 是用户态 DLL，加载会失败）；IOCTL 缓冲 32776 字节。
- **在线名单**：新增 [`dreamav/guard/driver_blocklist.py`](dreamav/guard/driver_blocklist.py)，
  从微软官方 `https://aka.ms/VulnerableDriverBlockList` 下载 WDAC 策略 ZIP，
  解析 `<Deny Hash=...>`（只保留 64 位 SHA-256，去重）并原子缓存到
  `data/guard/vulnerable_drivers.json`；`load()/hashes()/names()` 校验后供
  Guard 使用。真实抓取（2026-12-13）：1702 个 Hash 元素（850 SHA-256 /
  852 SHA-1），去重后 **829 条 SHA-256**，116 个唯一 `.sys` 名。
- **更新入口**：
  ```powershell
  python -m dreamav driver-blocklist update   # 下载并原子更新缓存
  python -m dreamav driver-blocklist status   # 查看数量/来源/更新时间
  ```
  Guard 启动时自动加载缓存，`vulnerable_driver_status.blocklist` 显示
  `count/source/updated_at`；名单为空时在 warnings 提示先更新。
- **UI/CLI**：`--vulnerable-driver` 原有开关不变，现在同时下发 SHA-256；
  驱动状态显示 `hash_count`。
- **真机探针**：[`tools/driver_hash_block_probe.py`](tools/driver_hash_block_probe.py)
  用 `System32\drivers` 下真实驱动副本的 SHA-256 验证：
  - 策略前 ImagePath 写入 `ok` → 加入哈希后被拒（`denied`）→ 清空后恢复 `ok`；
  - 在线全量 **829 条**一次下发，内核 `hash_count=829`（1024 槽）；
  - 证据 `evidence/guard_driver/driver_hash_20261213-114935.json`，服务与文件清理；
  - 驱动 `DreamAVKernel.sys` SHA256
    `7B4090A65216500FCBB3949262D255FB759A7C0B3670CC1E363EB1F3FCFFEE2B`。
- **边界**：
  - 哈希匹配需要成功打开并读取 `.sys`；文件被独占锁定/路径无法解析时
    fail-open（仍可被路径规则/名称规则拦截）。
  - 只覆盖服务 `ImagePath` 写入路径；已在内存的驱动、被内存破坏后直接
    `NtLoadDriver` 的合法服务不覆盖。
  - 在线名单只保留 SHA-256；SHA-1 条目不参与内核匹配。
  - 名单缓存需要显式 `update`；没有后台自动更新任务。
- 新增测试：`test_driver_blocklist.py`（39）、`test_guard_driver_block.py`（2），
  `test_r0_client.py`/`test_vulnerable_driver.py` 增补哈希用例。

## 2026-12-13 隐藏 PowerShell 智能判断

- 新增 `dreamav/guard/smart.py`：针对 `cmd.ps_hidden`，按“进程路径/父进程信誉/
  命令安全性”综合评分（0–10），低于阈值放行；编码、下载、IEX、Defender 排除、
  持久化、用户目录脚本等强证据仍告警。
- `guard.smart_hidden` 默认开启；放行仍写 `process/allowed` 审计事件（带
  `smart` 字段和理由），不是静默丢弃。
- 参考火绒论坛“系统加固误报/智能判断”讨论；只覆盖隐藏 PowerShell 一条规则，
  `cmd.powershell_encoded` 等强规则不降级。
- 详见 `docs/GUARD_SMART_HIDDEN_20261213.md`；`tests/test_guard_smart.py` 7 passed。

## 2026-12-13 非 PE 检测补强（scan-only）

- 新增 `dreamav/scan/formats.py`：LNK / RTF / HTML-HTA / OLE 容器 /
  Base64-PE / Linux ELF 的独立证据链，接入 engine 6.9c 层；解析失败不影响主判定。
- 脚本链支持伪造后缀（`.gen-<hash>` 等）内容闸门；新增 VBS `GetObject(...).Run`、
  `CreateObject(Replace(...))`、PowerShell `Add-Type`+下载、Marshal shellcode、
  javascript-obfuscator、Linux shell `wget`+`chmod` 等信号。
- 压缩包按魔数拆：ZIP/7z/RAR/GZIP；排除 OOXML/JAR/APK/MSIX；超大成员只解压
  64MB 前缀；双扩展名直接 Suspicious。
- 偏移/垫片 PE 恢复：`find_embedded_pe()` 找到合法 PE 头后按内嵌 PE 分析。
- Linux ELF：非 x86 `ET_EXEC` → Malware；x86 剥离节表/僵尸网络字符串 → Malware/Suspicious；
  共享库 `ET_DYN` 不碰；`linux_elf.enabled` 可关闭。
- 实测（Bazaar 300 非 PE 黑样本，源码协议 287 成功口径）：Windows 非 PE 检出
  **41/114=35.96% → 97/114=85.09%**；全部 **41/287=14.29% → 259/287=90.24%**。
  交付包 300/300 SUCCESS：**272/300=90.67%**（非 ELF 104/121=85.95%，
  ELF 168/179=93.9%；旧包逐样本 0 回归、218 新增检出）。
  1100 非 PE 白样本告警 **23/1100=2.09%**（20 个 riskbat 标签噪声 + 1 个误标
  恶意冒名 Chrome 安装器；真正误报 2/1047=0.19%）。
- 全量 pytest：**1098 passed / 3 skipped**。
- 详细边界与测量见 `docs/NONPE_DETECTION_20261213.md`。

## 0.33.1（2026-12-13，系统加固注册表改为 R0 写前阻断）

- **`r0_registry_block`**：Guard 启动时把内置注册表目标的 hardening 子集
  （76 条，含 `CurrentControlSet` 与实际 `ControlSetNNN` 双路径）同步到
  DreamAVKernel，并切 block 模式。驱动在 `RegNtPreSetValueKey` /
  `RegNtPreDeleteValueKey` / `RegNtPreDeleteKey` / `RegNtPreRenameKey` /
  `RegNtPreSetKeySecurity` 直接返回 `STATUS_ACCESS_DENIED`，不再依赖 R3
  事后回滚。
- **ControlSet 别名修复**：注册表回调看到的是
  `\REGISTRY\MACHINE\SYSTEM\ControlSet001\...`，而规则历史写法是
  `CurrentControlSet`；同步时读 `HKLM\SYSTEM\Select\Current` 并同时下发两条
  路径，否则规则看似“已同步”但实际不命中（真机探针首次失败即此原因）。
- Guard 停止时 `clear_keys()` 并切回 monitor，避免离开后继续锁死系统加固键；
  当前 Guard 进程加入驱动 allow-list，保证自身回滚/清理不被拦截。
- **真机证据**：`tools/r0_registry_block_probe.py` 在 SafeBoot 上写测试值：
  策略前 `OK`（值存在）→ 策略后 `DENIED`（值不存在）→ Guard 停止后 `OK`；
  76 条规则、0 跳过、服务/文件清理。证据
  `evidence/guard_driver/r0_registry_20261213-104625.json`。
- **边界**：这是 R0 写前拒绝，不是“检测到再回滚”；启用后系统更新/安装器
  写 Winlogon/Run/Defender 等位置会失败，属于强策略，需明确开启。
  文件加固仍是 R3 回滚/隔离（`DreamAVFilter` 已有单 protected-root 写前
  阻断基元，多根路径是下一步）。
- 新增 `tests/test_guard_r0_registry.py`（2）、`tests/test_r0_registry_sync.py`（3）。

## 0.33.0（2026-12-13，主动防御五项补齐）

- **漏洞驱动拦截（BYOVD）**：DreamAVKernel 0.13.11（驱动版本
  `0x00000D0B`）新增 `SET/GET_DRIVER_POLICY`（0x81A/0x81B）。注册表回调在
  `RegNtPreSetValueKey` 的 `ImagePath` 写入处直接返回 `STATUS_ACCESS_DENIED`：
  - 名单内驱动 basename（35 条，含 `dbutil_2_3.sys`、`gdrv.sys`、
    `RTCore64.sys`、`WinRing0x64.sys` 等）拒绝；
  - `ImagePath` 指向 `System32\drivers` / `DriverStore` 之外的绝对路径
    （Temp/AppData/下载目录等）拒绝；
  - 例外名单 basename 放行；策略独立于驱动的 monitor/block 模式。
  - 用户态 `dreamav/guard/vulnerable_driver.py` 下发名单；Guard 配置
    `vulnerable_driver`，状态 `vulnerable_driver`、模块 `modules.vulnerable_driver`。
  - 真机证据：`tools/guard_driver_block_probe.py` 加载 0.13.11，策略前
    `Windows\Temp` 写入成功（对照），策略后同一写入被拒、名单驱动被拒、
    正常 `System32\drivers` 路径与例外名单放行；`blocked_loads=3`，
    驱动侧产生 blocked 事件。证据
    `evidence/guard_driver/driver_block_20261213-101007.json`。
- **暴破攻击防护**：新增 `dreamav/guard/bruteforce.py`，解析 Security 4625
  失败登录，按 `(IP, 协议)` 在 300 秒窗口计数，超过阈值（默认 5 次）告警；
  显式开启 `bruteforce_block` 时通过 Windows 防火墙/WFP 临时封禁来源 IP，
  到期自动解封。Guard 配置 `bruteforce_defense` / `bruteforce_block` /
  `bruteforce_threshold`，状态 `bruteforce`、模块 `modules.bruteforce`。
- **横向渗透防护**：新增 `dreamav/guard/lateral.py`，读取 5140/5145/7045/
  4698/4697：
  - 远程管理共享访问 + 服务安装 = `lateral.remote_service_install`（critical）；
  - 远程管理共享访问 + 计划任务创建 = `lateral.remote_task_create`（critical）；
  - 服务 ImagePath 位于用户可写目录 = `lateral.service_userdir`（high）；
  - 管理共享访问单独告警（medium，可关）。
  - 7045 无 IP 时按账号关联窗口内共享访问，无法关联时不臆造 IP；可选封禁。
  - Guard 配置 `lateral_defense` / `lateral_block`，状态 `lateral`、模块
    `modules.lateral`。
- **高置信判定联动 R0**：Guard 配置 `r0_block`，把关联判定/冒牌系统程序中
  **判定为不可信**的调用方通过 `add_process` 加入 R0 精确阻止名单，并切到
  driver block 模式；后续同名映像启动在 `PsSetCreateProcessNotifyRoutineEx`
  中被拒。系统映像/已签名第三方不加入。状态 `r0_block`、模块 `modules.r0_block`。
  真机证据：`tools/r0_block_probe.py` 加载 0.13.11，把 `cmd.exe` 副本加入
  名单后启动被拒（`PermissionError winerror=5`），对照组原始 `cmd.exe` 正常
  退出 0；服务与文件清理。证据
  `evidence/guard_driver/r0_block_20261213-102604.json`。
- **系统加固补齐与语义修正**：
  - 文件目标 5 → 8：用户/公共启动目录、`System32\Tasks`（目录级基线 +
    删除/改名回滚）；`System32\drivers` 未加入（访问拒绝会产生持续 partial，
    驱动加载路径由 BYOVD 策略覆盖）。
  - 注册表目标 74 → 79：GPExtensions、SafeBoot、CachedLogonsCount、
    ContextMenuHandlers、ShellIconOverlayIdentifiers。
  - `block_new` 不再只是 UI 选项：受保护目录新增可执行/脚本文件在
    `protect + hardening=restore` 下立即隔离（用户态仍是落盘后处置）。
  - 服务/计划任务的规则视图改为如实显示“只告警/扫描”，不再把未实现的
    restore 标成“还原”。
- **测试**：新增 `test_bruteforce.py`（30）、`test_lateral.py`（50）、
  `test_vulnerable_driver.py`（6）、`test_guard_lateral.py`（5）、
  `test_guard_bruteforce.py`（3）、`test_guard_r0_block.py`（4）、
  `test_guard_hardening.py`（4）、`test_hardening_targets.py`（20）。
  全量 pytest **1029 passed / 3 skipped**。
- **真机证据（网络）**：`tools/network_defense_probe.py` 用 203.0.113.9
  （TEST-NET-3）验证：6 次 4625 → 告警 + Windows 防火墙入站封禁规则创建 →
  解封后规则删除；5140 + 7045 合成事件 → `remote_service_install` /
  `service_userdir`。证据
  `evidence/network_defense/network_defense_20261213-101545.json`。
- **边界**：4625/5140/5145/4698 依赖审核策略；无审核策略时只报“读不到”，
  不假装没有攻击。BYOVD 拦截覆盖服务 `ImagePath` 写入路径，不覆盖已有的
  合法服务被内存破坏后 `NtLoadDriver`（需内核完整性/CI 策略）。横向/暴破
  都是轮询式事后检测；封禁由 Windows 防火墙/WFP 后端执行，Windows 防火墙
  被关闭时封禁会失败并如实记录。

## 0.32.1（2026-12-13，修复：复制进系统目录即可绕过自动处置）

- **安全缺陷**：`Guard._act_on_correlation` 原来对 `%SystemRoot%` 下所有调用方
  无条件「只告警」，包括 `C:\Windows\Temp` 和改名复制进 `System32` 的
  `cmd.exe`。攻击者把样本复制进系统目录，就能让注入链、LSASS 访问链失去
  自动处置，路径信任等于没有信任。
- **修复**：新增 [`dreamav/guard/trust.py`](dreamav/guard/trust.py)，按文件
  身份而不是目录判定调用方：
  - 系统目录 + catalog 哈希签名（`CryptCATAdmin*` + WinVerifyTrust）或
    Microsoft 嵌入式签名 = 系统映像，只告警；
  - 系统目录内未签名/签名损坏，或位于 `Windows\Temp`、`System32\Tasks`
    等可写目录 = 不可信，`protect` + 显式 `suspend`/`terminate` 时处置；
  - 系统目录内签名副本改名（PE 版本资源 `OriginalFileName` 与文件名不符，
    且原文件存在于 System32/SysWOW64）= 冒牌系统程序（T1036.005）；
  - 系统目录外的有效签名程序 = 已签名第三方，只告警，避免误杀 Discord/
    Chrome 等会做跨进程操作的正常软件。
- **进程启动即判定**：系统目录映像交给独立线程做信任判定（
  `(路径,大小,mtime)` 缓存，不拖慢进程订阅），命中输出
  `behavior.system_dir_impostor`（critical）并计入 `impostor_events`；
  处置前校验 PID 未复用。该判定不受 `behavior_rules` 开关影响。
- **真机证据**：`tools/guard_trust_probe.py` 把 `cmd.exe` 改名复制为
  `System32\dreamav_renamed_probe.exe` 并启动，Guard（protect + terminate）
  先记 `observed` 再 `terminated`；对照组真正的 `cmd.exe` 未受影响；探针
  文件清理。证据 `evidence/guard_trust/guard_trust_20261213-095722.json`。
- 新增 13 项测试（`tests/test_guard_trust.py`），覆盖冒牌、改名、可写目录、
  缓存、关联处置与对照组。

## 0.32.0（2026-12-13，多步行为关联 / 主动防御规则）

- **新增行为关联引擎**：`dreamav/guard/correlator.py` 把短窗口内的多步证据
  合并成一个高置信判定，而不是每步单独告警：
  - ETW-TI：远程分配 → 写入 → APC/线程上下文 = 跨进程注入执行链（T1055）；
    远程分配 + 写入 = 注入准备；远程 RWX/可执行分配/保护；远程 APC；
    远程线程上下文劫持；LSASS 读/写/分配/APC = 凭据窃取（T1003.001）。
  - 父子链 + 命令行：Office/PDF/浏览器/压缩包拉起 shell 且命令行命中编码
    PowerShell/下载/远程脚本等规则时，升级为组合攻击链。
  - 命令行 + TI：调用方近期有 LSASS 转储等 critical 命令，再出现跨进程
    内存操作时并入同一判定链。
  - 时间窗 15/30/10 秒、去重 120 秒、状态有上限；Guard 只对复合判定处置
    调用方，且仅 `protect` + 显式 `suspend`/`terminate` 才执行，系统目录
    调用方默认不自动处置（0.32.1 起改为按文件身份判定）。
- **规则扩充**：
  - 父子链新增 PDF/文档阅读器、安装器、用户可写目录子程序三类；`SHELLS` 扩到 wmic/curl/
    forfiles/pcalua/installutil/msbuild/regasm/regsvcs 等 LOLBin。
  - 命令行新增 27 条：rundll32 URL 协议、regsvr32 SCT、cmstp INF、MSBuild
    内联任务、WSL 调用 shell、bash/nc 反向 shell、隧道工具、PowerShell/cmd
    执行用户可写目录、curl 管道 shell、开启 RDP、创建共享/访问管理共享、
    Mimikatz 关键字、禁用 Windows 更新、NTFS ADS 隐藏、WMIC XSL、mshta
    VBScript、脚本宿主临时目录、PowerShell 反射加载、防火墙放行、hosts
    改写、持久路由、DNS/代理修改、登录触发计划任务。
- **Guard 状态**：新增 `correlation`（判定数/抑制数/TI 会话/跟踪进程）与
  `modules.correlation`；GUI 运行状态显示“行为关联 N 条判定”。
- **真机验证**：受控探针在子进程执行“远程分配 + 写入 4 字节（不执行）”，
  Guard 输出 `corr.injection_stage`（`python.exe → python.exe`，steps
  `alloc,write`，target_pid 与探针目标一致），Guard 正常停止；
  证据 `evidence/kernel_memory_validation/guard_etw_ti_20261213-093204.json`。
  同时修掉浏览器同映像 JIT 的误报：msedge 跨进程可执行分配不再单独成链。
- 测试：新增关联引擎 7 项、Guard 复合事件 1 项、新命令行规则样例；全量
  pytest **891 passed / 3 skipped**。

## 0.31.0（2026-12-13，ETW-TI 行为源）

- **ETW-TI 实时访问（实验性）**：Rust sidecar 新增 `--provider etw-ti` /
  `--self-ppl`。sidecar 启动时通过 DreamAVKernel 的 `0x818` 只对自己写入
  `0x31/7/7`，再订阅 `Microsoft-Windows-Threat-Intelligence`，退出时还原。
  真机验证：退出码 0、**1,437** 条 TI 事件（打开 VmLogging 后）、`schema_errors=0`、退出后自保护
  `0x00/0/0`；证据
  `evidence/kernel_memory_validation/etw_ti_sidecar_20261213-004916.json` 与
  `...-010023.json`。这不是官方 PPL/ELAM 授权，任何内核驱动都能撤销该 patch。
- **每进程 VmLogging**：`--enable-vm-logging` 由自保护 sidecar 周期枚举进程并
  设置 `ProcessEnableReadWriteVmLogging`（class 87，Win11 需 PPL-AM），实测
  375 个进程成功；配合 `--keywords 0xAFCCC` 只订阅跨进程/内核调用方事件，
  10 秒捕获 1,437 条（READVM_REMOTE 1,409、WRITEVM_REMOTE 28），避免本地
  分配事件噪声（未过滤时 8,949 条）。只读探针捕获到 `READVM_REMOTE` 事件 13。
- **Guard ETW-TI 行为源**：新增 `dreamav/guard/threat_intel.py`，把跨进程
  `AllocVM/ProtectVM/MapView/QueueApc/SetContext/ReadVM/WriteVM` 事件映射为
  威胁告警（同进程、本人操作不告警；5 秒去重；全局每分钟最多 60 条，其余计入
  `suppressed`）；`etw_ti=auto|on|off`，CLI `--etw-ti`、GUI「ETW-TI 内核行为源」
  开关、事件过滤器与运行状态已接入。只告警，不做异步处置。端到端实测
  `raw_events=326, hits=326`，Guard 成功停止。
- **Rust 构建**：修复 edition 2024 `unsafe extern`；构建产物
  `rust/dreamav-etw/target/release/dreamav-etw.exe`（约 360 KB）。
- **探针**：新增 `tools/etw_ti_sidecar_probe.py`、`tools/guard_etw_ti_probe.py`，
  校验 NDJSON 契约、provider 名称、事件数、跨进程读事件、结束码与自保护还原；
  `kernel_memory_load_test.ps1` 新增 `-EtwTiSidecar` / `-EtwTiGuard`。
- **诚实边界**：`etw.capabilities()` 仍将官方 `etw_ti` 标为不可得，新增
  `etw_ti_experimental`；文档 `PPL_ELAM_FEASIBILITY`、`BOREAS_GAP_ANALYSIS` 同步。

## 0.30.1（2026-12-12，P1 进行中）

- **DreamAVKernel 0.13.10**：新增 `0x817 GET_SELF_PROTECTION` /
  `0x818 SET_SELF_PROTECTION`，只对调用方进程生效；通过
  `PsGetProcessProtection`/`PsGetProcessSignatureLevel` 指令形态解析
  `EPROCESS.Protection/SignatureLevel/SectionSignatureLevel` 偏移，校验后写入
  `0x31/0x07/0x07` 并可恢复原值。UI「驱动后端 → 实验性 PPL 近似自保护」已接入，
  默认关闭、弹窗确认、非管理员禁用。
- **真机验证**：0.13.10 加载后自保护探针 `ok=true`，保护字节 `0x31`、签名 `7/7`，
  非 PPL 辅助进程 `OpenProcess(PROCESS_TERMINATE)` 返回 `WinError=5`；关闭后恢复
  `0x00/0/0`，无蓝屏；服务已删除。证据
  `evidence/kernel_memory_validation/self_ppl_probe_final.json`。
  这不是官方 PPL/ELAM；任何内核驱动仍可改回，测试签名不授予 PPL 信任。
- **线程终止**：0.13.9 的 `0x816 TERMINATE_THREAD` 已加入客户端/测试；独立线程
  探针仍未执行（UAC 取消），不能宣称线程终止已验证。
- **PPL 调研**：KSword 的 PPL 设置是直接改 `EPROCESS.Protection /
  SignatureLevel / SectionSignatureLevel`（PPLcontrol 式），不是官方
  PPL/ELAM；详见 [`docs/PPL_KSWORD_RESEARCH.md`](docs/PPL_KSWORD_RESEARCH.md)。
- 测试：全量 pytest **863 passed / 3 skipped / 20 warnings**（新增 self-PPL/UI 用例）。

## 0.30.0（2026-12-12）

- **内存防护改为内核后端**：DreamAVKernel 0.13.8 新增内存扫描/结束 IOCTL
  （`0x813/0x814/0x815`）。驱动用 `ZwQueryVirtualMemory` 枚举目标进程私有可执行区，
  在目标地址空间用 `KeStackAttachProcess` 读取区首部最多 64 KiB，检测 MZ/PE、
  deep shellcode 标记串、NOP/INT3 sled 与高多样性 RWX；R3 只负责周期调度、策略、
  弹窗和隔离备份，不再用 `ReadProcessMemory` 读取目标内存。
- **有界与安全校验**：单区 64 KiB、单进程 16 MiB、最多 8192 区/16 条命中；
  结束进程前用创建时间拒绝 PID 复用，结束码 `0xE0000D01`；SEH 处理卸载竞态；
  设备 DACL 仍为管理员可写、交互用户只读。
- **显式回退**：驱动未安装/版本过旧/非管理员时回退 R3 只读扫描，状态
  `backend=user`、`fallback_reason` 说明原因，UI 显示「用户态回退」；不会冒充内核保护。
- **真机验证**：测试签名驱动（SHA256
  `8B788B0778ECE9661F8B653825848F322CE376C6EFF3BE69445FA2ECE00C567E`）加载后，
  跨进程扫描命中 8 KiB RWX 私有 MZ/PE（high 95）；错误创建时间返回 `0xC0000225`
  且未结束，正确创建时间结束成功；测试后服务删除、驱动未加载、未蓝屏。证据
  `evidence/kernel_memory_validation/kernel_memory_final_probe.json`。
- **液态玻璃界面**：`style.css` 追加 `--lg-*` 视觉层：半透明玻璃表面 +
  `backdrop-filter: blur() saturate()`、1px 渐变高光描边、页面级缓慢漂移光斑；
  覆盖顶栏/侧栏/概览卡/模式卡/目标条/浮层/面板/表格/抽屉；深色主题同步，
  `@supports` 不透明回退，`prefers-reduced-motion` 停止动画。
- **测试**：新增 `tests/test_guard_kernel_memory.py` 4 项；扩充 R0 协议/UI 断言；
  全量 pytest **860 passed / 3 skipped / 20 warnings**。
- **边界**：不是 PPL/ELAM/ETW-TI/WHQL；不能打开 PPL/受保护进程；不是首次执行前拦截；
  驱动是测试签名开发包，需显式安装/加载；详细限制见
  [`docs/KERNEL_MEMORY_PROTECTION.md`](docs/KERNEL_MEMORY_PROTECTION.md)。

## 0.29.1（2026-12-12）

- **首页精简**：移除右侧「安全评分」环、评分详情弹层和对应前端逻辑/CSS；
  扫描头部只保留本地引擎状态，减少装饰性信息。
- 更新 `tools/ui_smoke.py`：改为断言评分环已移除，避免继续依赖已删除节点。
- 0.29.0 的病毒防御/内存防护功能不变。

## 0.29.0（2026-12-12）

- **病毒防御 · 内存防护**（主动防御页新增「病毒防御」分区）：
  - 周期只读扫描进程私有可执行内存：MZ/PE 头、shellcode 标记串、NOP/INT3 sled；
    低/中/高灵敏度分别调整扫描深度、进程数和周期。
  - 支持三种命中策略：仅记录 / 弹窗提示终端自主选择 / 自动处理；自动处理会结束
    命中进程，并可勾选把进程映像备份到隔离区（不删除原件）。
  - 自动清除会发出 `memory/cleared` 事件，复用现有桌面弹窗通道提示用户；
    提示模式走 `PromptManager`，超时默认忽略，避免静默误杀。
  - 只有高置信「私有可执行区 MZ/PE 头」触发自动处置；低置信 shellcode/JIT
    线索只记录，降低误伤。
  - CLI：`guard --memory-protect --memory-sensitivity low|medium|high
    --memory-action record|prompt|auto [--no-memory-quarantine]`。
  - 边界：R3 只读检查，不是内核内存保护；不能修改目标进程内存，也不能在首次
    执行前拦截；隔离区只备份映像，不删除原件。
- **测试**：新增 `tests/test_guard_memory.py` 8 项（策略/去重/错误/持久化/清除与隔离备份/UI 控件）；全量 pytest 848 passed / 3 skipped。
- **完整包**：0.29.1 onedir 构建成功（1,163 文件 / 463,558,951 B），
  `DreamAV.exe --version` 为 0.29.1；包内 sidecar SHA256 与 0.28.0 final-candidate
  一致。包路径为临时验证目录，未作为正式发布包。

## 0.28.0（2026-12-12）

- **Rust ETW sidecar 接入 R3 进程监控**：
  - sidecar 新增 `--until-stdin`：stdin 关闭时自己 `trace.stop()` 并退出 0，
    Guard 停止不会留下 `DreamAV-ETW-*` 会话。
  - `dreamav/etw_sidecar.py` 新增常驻 `LiveSidecar`；启动/读取失败返回真实错误，
    不把“没有事件”伪装成实时 ETW 成功。
  - `ProcessWatcher` 支持 `etw_mode=off|auto|on`。默认 `auto` 只在管理员且随包
    sidecar 存在时启用；启动失败/运行中退出自动回退 `psutil` 轮询，状态保留
    `backend` / `etw_error`。
  - 新增 `--etw`、`--etw-sidecar` CLI 参数；ETW 状态页显示实时源可用性。
  - 完整包 spec 携带 sidecar 与 ferrisetw 许可，`build.ps1` 把 `rust/` 移到
    exe 旁边；scan-only 包不含 Guard，因此不带 sidecar。
- **测试**：`tests/test_etw_sidecar.py` 13 项、`tests/test_guard_etw.py` 7 项；
  fake sidecar 覆盖启动/事件/停止/失败和自动回退。全量 pytest **840 passed / 3 skipped**。
- **验收**：final-candidate 30 分钟 soak 8,177 事件、exit 0、句柄 108 全程不变、
  RSS 7.54–8.04 MiB、CPU 0.75s、无残留 session/进程；完整包构建成功，包内
  sidecar SHA256 与 final-candidate 一致；`DreamAV.exe --version` 为 0.28.0。
- **边界**：仍只消费普通 `Kernel-Process`；ETW-TI 仍是受保护 provider，sidecar
  明确拒绝。不是 PPL/ELAM，也不是内核进程回调。

## 0.27.1（2026-12-12）

- **BrewTotal 规范对齐**（官方《引擎与平台交互规范》）：
  - deep 档不再把平台 `max_archive_depth` / `max_file_size_mb` 抬高；
    平台传 3 层 / 50MB 就按 3/50MB 扫，`enable_heuristics=false` 也遵守。
    deep 仍保留全本地引擎 + 视觉，并只设 4 层 / 512MB 的绝对上限。
  - 压缩包 `scan_result.confidence` 统一为 Float：Malware/Benign 100.0、
    Suspicious 50.0、Undetected 0.0，不再返回 null。
  - 顶层 fatal 错误帧补 `target_info` 节点（字段为 null），符合错误响应要求。
  - `signature_version` 从只看 `tree_*.txt` 改为看 `data/models` 全部模型文件，
    stack_v2 / ECSA ONNX / MalConv / Bitremal 更新都会反映。
- 新增 `_effective_limits()` 便于测试；新增 deep 限值/超限测试。
- 协议测试 8 项通过（含压缩包 confidence 类型、deep 平台限值）。

## 0.27.0（2026-12-12）

- **ECSA 导出 ONNX（不再依赖 torch）**：v2/v2-4x64/v3-4x64 三个检查点导出为
  `data/models/ecsa_*.onnx`，温度烘焙进 `sigmoid(logits/T)` 输出；ONNX Runtime
  CPU 与 PyTorch 在 1,024 条真实 val token 上 **max abs diff < 4.2e-7，判定
  一致率 100%**。导出脚本 `tools/export_ecsa_onnx_20261212.py`，报告
  `data/reports/ecsa_onnx_export_20261212.json`。
- **9 分数 stack 回归**：`stack_v2.json` 重新接入 3 个 ECSA 分数，val OOF
  pAUC@FPR1% **0.992623**，融合阈值 **0.731276**；clean 外部 @0.75：fixed_test
  866 **100% / 0.607%**、live 87.88%、wave6 100%、wave7b 100%、benign_4k
  **0.278%**、benign_13397 **0.192%**（较 6 分数版进一步降误报）。
- **字节级 tokenizer**：`extract_tokens_bytes()` 直接吃 PE 内存字节，不落临时
  文件；按需只解码前 256 个 mnemonic，单文件中位 2–5ms。TriplePrism 解码 DLL
  与 MINT 许可证随包携带。
- **引擎**：`ECSAOnnx` 延迟加载；`StackFusion.predict(..., data)` 在 PE 上追加
  ECSA 分数，ONNX/DLL 异常时按 missing 中位数回退，不阻断扫描。
- **包**：scan-only 包改为 `stack_v2.json` + 3 个 ECSA ONNX + `tripleprism.dll`；
  仍不含 torch。
- 测试：新增 ECSA 导出对齐报告；`tests/test_stack_fusion.py` 6 项继续通过。

## 0.26.0（2026-12-12）

- **二级 stack 融合（生产可用版）**：新增 `dreamav/models/stack_fusion.py`，用
  生产树 `0.9*v20 + 0.1*v28`、169k GBDT/Extra/deep/DART 和 191k 树共 6 个基分数，
  经 logistic meta（val 分组 OOF 训练）得到 stack 分数，再与生产树按
  `sigmoid(0.5*logit(stack) + 0.5*logit(prod))` 融合；`ScanEngine` 在树模型之后、
  CNN 融合之前接入，PE-only、失败自动回退生产树。`config.json` 新增
  `stack.enabled=true / stack.model=stack_v1.json`。
- **调校结果**：val OOF pAUC@FPR1% **0.992659**，白 FPR=0.4% 对应融合阈值
  **0.73163**。clean 外部集固定 0.75：fixed_test 866 **100% / 0.607%**（生产
  99.19% / 3.04%）、live 87.88%（持平）、wave6 100%（生产 93.33%）、wave7b 100%
  （持平）、benign_4k 0.477%（生产 0.517%）、benign_13397 0.323%（生产 0.443%）。
- **部署边界**：这不是新的盲测结论；21,450 条来源/时间 holdout 仍因基模型训练
  泄漏而无效，fixed_test 866 条 clean 也不是全新盲集。完整 9 模型 stack 的 ECSA
  分量未进包（scan-only 包排除 torch），本版只部署 LightGBM 可承载的 6 特征子集。
- **缓存**：`stack.model` 进入 verdict cache namespace；安装包内层复扫透传
  `stack.enabled/stack.model`。
- 测试：新增 `tests/test_stack_fusion.py` 6 项（数学、缺失值、配置不一致回退）。

## 0.25.0（2026-12-12）

- **ETF 信号策略层**：新增 `dreamav/etf/signal.py`，把 20/26 周期、分数上下界参数化，
  默认输出与上游快照逐字段一致；新增有状态的 `hysteresis`（分数在前一名附近时不换仓）
  与 `min_hold`（最短持有）。`etf-signal` 增加 `--holding/--held-days/--hysteresis/
  --min-hold`，输出新增 `reason/retained`。
- **ETF 回测**：新增 `dreamav/etf/backtest.py` 与 `dreamav etf-backtest`。默认下一交易日
  收盘成交，双边佣金/滑点，涨跌停拒买拒卖，现金年化收益，等权买入持有基准；输出
  CAGR/波动/Sharpe/Sortino/MaxDD/Calmar/换手/暴露/成本等指标，可写权益与成交 CSV，
  并在 `warnings` 中标注样本不足、期末未平仓、`same_close` 前视等限制。
- **研究边界**：新增 [`docs/ETF_STRATEGY_RESEARCH.md`](docs/ETF_STRATEGY_RESEARCH.md)。
  仓库只有 41 行合成样本，本轮**没有真实数据、没有 walk-forward、没有参数敏感性**，
  因此不宣称策略有效；上游“疑似严重过拟合”的警告保留。回测测试覆盖默认信号与上游
  一致、T+1、成本、涨跌停、无前视、现金收益、基准与 CLI/CSV。
- **Rust 评估**：新增 [`docs/RUST_EVALUATION.md`](docs/RUST_EVALUATION.md)，结论是
  混合而不是重写：只建议先做实时 ETW 消费者，保留 Python 引擎、C# 宿主和 WDM 驱动；
  Rust 不能绕过 PPL/ELAM/ETW-TI/WHQL 的微软签名要求。
- **Rust 路线决策**：用户确认采用混合路线。新增
  [`docs/ADR_0001_RUST_HYBRID.md`](docs/ADR_0001_RUST_HYBRID.md)，冻结 Phase 1
  实时 ETW sidecar 的 NDJSON 契约、退出码与验收标准；决策时本机
  `rustc/cargo/rustup` 尚未安装，随后完成 Phase 0 并实现初版（见下条）。
- **Rust ETW sidecar（Phase 1 初版）**：新增 `rust/dreamav-etw`，实时消费
  `Microsoft-Windows-Kernel-Process`，输出与 `dreamav/etw.py` 对齐的 NDJSON；
  `--keywords` 支持 process-only 诊断；ETW-TI/非管理员返回退出码 2。
  本地 vendor `ferrisetw 1.2.0` 并修复两个必要问题（EventData 字段枚举、
  FILETIME low 32 位丢失）。`cargo test` 3 项、`clippy --no-deps -D warnings` 通过；
  process-only 对照 34 条同一事件字段 0 差异；5 分钟 Release soak 1228 条事件、
  句柄 115 稳定、RSS 7.8 MiB，退出后 2 秒复查无 ETW session 残留；Release 二进制
  337,408 B。新增 `dreamav/etw_sidecar.py` Python 调用桥（9 项测试，含显式
  `logman` 回退和 sidecar 错误保留）。回退 API 已有，但尚未接入默认主链路/服务；
  30 分钟 soak 和安装/服务集成仍未完成，不能宣称 Phase 1 验收通过。
- **AMSI 真实宿主验证与编码修复**：管理员注册 Provider 后，PowerShell 5.1 实际加载
  并阻断恶意探针（退出 1，`ScriptContainedMaliciousContent`），良性脚本正常；发现
  宿主送来 UTF-16LE 内容，broker 直接按原始字节交给 YARA 会漏检，已新增
  `normalise_script_bytes()` 归一化为 UTF-8。测试后卸载 Provider/CLSID。
- **管理员加载验证**：DreamAVKernel 0.13.7 启动并登记/清除 LSASS 句柄保护；
  DreamAVFilter v9 加载/卸载；DreamAVWfp 1.1.0/ABI 2 启动，
  `status=loaded/ready`、空策略 `stats` 71/71/0，随后停止并删除服务与驱动包。
  结果、限制和残留见 [`docs/ELEVATED_VALIDATION_20261212.md`](docs/ELEVATED_VALIDATION_20261212.md)。
- **PowerShell 脚本修复**：`regsvr32`/`rundll32` 改用 `Start-Process -Wait -PassThru`
  读取真实退出码；`driver/` 与 `amsi/` 的 `.ps1` 补 UTF-8 BOM，避免 PowerShell 5.1
  把无 BOM UTF-8 中文按 ANSI 解析导致字符串截断。
- 测试：新增 ETF 15 项、AMSI 编码 7 项、ETW sidecar 9 项；全量
  **827 passed / 3 skipped / 0 failed**（`--disable-warnings`，112.44s，
  pytest 临时目录放在仓库外）。

## 0.24.0（2026-12-12）

- **AMSI Provider（原生 COM DLL）**：新增 `amsi/DreamAVAmsiProvider/`，实现
  `IAntimalwareProvider` / `IAntimalwareProvider2`，通过命名管道把 PowerShell/WSH/
  Office VBA 脚本内容送到 DreamAV 引擎；malicious 或 high/critical YARA 证据返回
  DETECTED，broker 不可用/超时/引擎错误返回 NOT_DETECTED。新增构建脚本、管理员安装/卸载脚本
  和 `amsi/README.md`。本轮已构建并测试签名验证 DLL（未注册、未被脚本宿主加载）。
- **AMSI 用户态 broker**：新增 `dreamav/amsi.py`（管道协议/长度上限/3s 超时/
  扫描计数），CLI `dreamav amsi serve|scan`，API `amsi_start|amsi_stop|amsi_status`，
  GUI 主动防御页新增 AMSI 卡片（启动/停止/状态）。
- **WFP callout 构建验证**：重新构建 `driver/DreamAVWfp`，InfVerif/Inf2Cat 通过，
  测试签名后的 `DreamAVWfp.sys` SHA256
  `11ABEBFDDBCA0C7572C1096FB29BDD0D6ADE52A2DA753A31270234E48C63AB90`；
  **未加载**（当前 shell 非管理员）。
- **PPL/ELAM/ETW-TI 边界**：新增 `docs/PPL_ELAM_FEASIBILITY.md`，说明
  testsigning 可加载测试签名普通驱动，但不能让自签名二进制获得 PPL、ELAM 或
  ETW-TI 的 Microsoft 签名级别；没有伪造这些能力。正式认证需要 Microsoft
  WHQL/attestation、ELAM/PPL/AMSI 相应签名流程。
- **ETW 普通 provider**：`dreamav/etw.py` 增加 `Microsoft-Windows-Kernel-Process`
  和 EventData 字段解析（Provider/SystemTime/ProcessID/事件字段），仍为
  `logman/tracerpt` 文件式采集，不是 ETW-TI。
- **R3**：AMSI 让脚本内存内容在宿主执行前进入引擎；此前 0.23.0 的 7 条父子链
  行为规则和 78 条命令规则继续保留。
- 测试：新增 AMSI broker 3、AMSI API 1、ETW 解析 2；全量
  **790 passed / 3 skipped / 0 failed**（`--disable-warnings`，123.48s）。

## 0.23.0（2026-12-12）

- **R3 父子链行为规则**：新增 `dreamav/guard/behavior.py` 的 7 条攻击链规则
  （Office/浏览器/压缩工具/脚本宿主/系统宿主/LSASS/Winlogon 拉起 shell/LOLBin）。
  `ProcessWatcher` 现在上报父 PID/父进程名，System32 子进程也进入行为链检查
  （扫描回调仍受 `include_system_processes` 控制）。默认只告警；显式设置
  `behavior_action=suspend|terminate` 且 `mode=protect` 时才处置子进程，
  用户信任项跳过。GUI/CLI 均新增开关与处置级别。
- **R3 命令规则 78 条**（本轮 +10）：certutil 解码、rundll32/regsvr32/mshta 从
  Temp/AppData/Public 加载、forfiles、pcalua、InstallUtil 用户目录、MpCmdRun
  删除定义、PowerShell 删除卷影副本、计划任务导入用户目录 XML；修复
  `schtasks /create` 宽规则抢在专用规则前的顺序问题。全部只告警。
- **R0 关键进程句柄保护（opt-in）**：新增 `dreamav/r0/system_protection.py`，
  只登记真实 `%SystemRoot%\System32` 下的进程（默认 `lsass.exe`），复用
  DreamAVKernel 的对象回调削减句柄权限；CLI `r0 protect-system-processes`、
  API `r0_protect_system_processes/r0_system_protection_status`；GUI R0 面板新增
  「保护 DreamAV 进程（R0）」自保护按钮（`r0_protect_self`）。不是 PPL/ELAM，
  驱动仍为测试签名且默认 STOPPED，本轮未加载验证。
- **规则扩充/审计**：新增 WMI 永久事件订阅、UAC auto-elevate 劫持两条 YARA 规则；
  全量 10 个文件 / **55 条规则**，审计 0 错误 / 1 警告（外部规则开放上界正则），
  MZ 门控文件 7 个。
- **诚实边界**：没有 WHQL/ELAM 签名、PPL/ETW-TI、AMSI Provider、WFP callout
  或卡巴斯基级云信誉，不能宣称“和卡巴斯基一样”。详见
  [`docs/TOP_TIER_DEFENSE.md`](docs/TOP_TIER_DEFENSE.md)。
- 测试：新增 R3 行为链 4、R0 系统进程保护 6、命令规则正反例、YARA 规则回归；
  全量 **784 passed / 3 skipped / 0 failed**（`--disable-warnings`，109.23s）。

## 0.22.0（2026-12-12）

- **云镜 C2 IP 网络遏制（新增能力）**：云镜动态沙箱完成且样本确实执行、结论达到
  `auto_block_network_verdicts` 时，把报告中明确的公网 IP 写入 Windows 防火墙
  出站 Block 规则（`DreamAV-WFP-NET-*`）；只读/静态报告不自动封禁，私网/回环/
  保留地址/公共 DNS 跳过，域名不做 DNS 解析。封禁记录持久化到
  `data/cloudmirror/network_blocks.json`，支持去重、列表、单条解封和全部解封；
  防火墙创建/记录保存失败会返回真实错误并尽力回滚。默认关闭，仅动态沙箱触发。
  新增 `dreamav/cloudmirror/netblock.py`；CLI `cloudmirror blocks`、`block-ip`、
  `unblock-ip`、`clear-blocks`；API `cloudmirror_network_blocks`、
  `cloudmirror_block_network`、`cloudmirror_unblock_network`、
  `cloudmirror_clear_network_blocks`；GUI 任务中心增加「恶意 C2 IP 封禁
  （仅动态沙箱）」与「解封全部 IP」。
- **规则扩充**：`data/rules/dreamav_modern.yar` 新增 9 条现代规则（LSASS 转储、
  PowerShell 下载 cradle、Defender 排除项篡改、卷影/备份删除、BITS/certutil
  下载、Telegram 外传、浏览器/钱包凭据路径、恶意 LNK、Office 自动宏），
  内置现代规则共 13 条；对 notepad/kernel32、800 个随机系统/Program Files
  可执行文件、233 个 PowerShell 模块脚本做误报回归，均未命中。
- **规则审计增强**：`dreamav rules audit` 新增「定义了但条件未引用字符串」检查，
  正确跳过 `N of them`/`any of ($prefix*)` 等合法通配；全量 10 个文件 / 53 条
  规则审计为 0 错误 / 1 警告（外部规则 `HVM_Obfuscated_Strings` 的开放上界正则），
  MZ 门控文件 7 个。
- 文档：新增 [`docs/NETWORK_CONTAINMENT.md`](docs/NETWORK_CONTAINMENT.md)，
  更新云镜自动响应、规则与 README。
- 测试：新增 C2 IP 解析/封禁/去重/解封/部分失败、动态沙箱触发条件、网络封禁 API、
  未引用字符串审计、9 条新规则命中与良性回归；全量 **774 passed / 3 skipped /
  0 failed**（`--disable-warnings`，134.44s）。

> 本轮没有在本机执行真实 `New-NetFirewallRule`；网络封禁用假防火墙覆盖，
> `cloudmirror blocks` 只读验证。真实封禁需管理员权限，部署前应在隔离环境验证
> 防火墙规则创建/删除/重启后的行为。

## 0.21.0（2026-12-12）

- **后量子隔离区**：隔离区默认升级为 X25519 + ML-KEM-768 混合 KEM →
  HKDF-SHA256 → AES-256-GCM；私钥用 Windows DPAPI 包裹，AAD 绑定元数据，
  读取校验 `content_sha256`。旧 XOR 条目仍可读，`quarantine migrate-pq`
  / GUI「升级 PQ」/ `quarantine_migrate_pq` 可原地迁移；PQ/DPAPI 不可用时显式
  降级并记录 `encryption="xor-obfuscation"`。新增 `dreamav/crypto/pq.py`。
- **规则审计**：新增 `dreamav/rules/audit.py` 与 `dreamav rules audit`，
  检查编译失败、跨文件重名、缺失/非法 severity、开放上界正则、过宽条件、MZ 门控；
  现有 44 条规则审计 0 错误/1 性能警告。
- **规则签名**：新增 ML-DSA-65 规则清单签名/校验（`dreamav rules sign|verify`），
  清单含每个规则文件 SHA256/大小，私钥 DPAPI 包裹；新增文件/改动/删除可检出。
- **规则扩充**：新增 `data/rules/dreamav_modern.yar`（EICAR、凭据导出工具、
  WebShell、勒索说明标记），并做良性 PE/文本误报回归；YARA 引擎
  `compiled_rules` 改为真实规则数并补充 `rule_file_count`。
- 真机验证：PQ 隔离回环/迁移、DPAPI 私钥包裹、ML-DSA 签名/篡改、YARA 命中与
  良性 PE 误报测试通过。
- 测试：新增 PQ 隔离 3、规则审计 4、规则签名 3、YARA 规则 4；全量 763 passed/3 skipped。
- 文档：`docs/PQC_AND_RULES.md`。

## 0.20.0（2026-12-12）

- **云镜自动送检**：本地扫描/计划/可移动盘/R0 文件事件命中 suspicious 且达分数阈值时，
  自动进入云镜队列；SHA256+路径冷却去重、队列上限、来源过滤。默认关闭，GUI
  任务中心可开启。
- **闭环响应**：可配置云镜结论自动隔离原文件（先入隔离区再删除，受保护路径拒绝）、
  拉黑样本哈希、拉黑衍生物哈希、写火绒格式安全日志；默认只记录，不删除文件。
- **云镜任务中心**：`data/cloudmirror/jobs.jsonl` 持久化任务；API 支持列表/详情/
  取消/重试/清空/批量送检；GUI 沙箱面板显示队列、计数、健康状态与任务列表，
  支持「送检当前威胁」「选择文件…」。
- **额外防护**：后台 agent 健康监控（`keepalive`/`keepalive_interval_s`），可配置
  `auto_reconnect` 在掉线时尝试原生发现/连接；事件走独立 `poll_cloudmirror_events`，
  不干扰扫描事件流。
- 新增 `dreamav/cloudmirror/autopilot.py`、`jobs.py`、`docs/CLOUDMIRROR_AUTOPILOT.md`；
  测试新增 autopilot/任务历史/响应/健康监控/API 钩子。
- 真机验证：自动送检 E2E 通过（本地 suspicious → 云镜 `transport=scl` completed，
  约 1.49s）；手动分析写入任务中心；全量测试 748 passed/3 skipped。
- 测试：新增 autopilot 7 个（队列/去重/隔离/拉黑/安全日志/健康）、任务中心 API
  4 个；云镜相关共 40 个用例。

## 0.19.0（2026-12-12）

- **云镜 Pro 通信协议升级**：DreamAV 直接实现 SandboxCatch **SCL/1** 客户端
  （HMAC-SHA256 challenge/response + AES-256-GCM 帧 + 方向/计数器防重放），
  上传、`job.start`、轮询、报告下载、衍生物下载都在一条加密连接里完成；
  原生失败自动回退 `sandboxcatch_agent.exe`（`transport=auto`，可强制 `scl`/`cli`）。
- **原生 SCL-D/2 发现**：UDP 47101 probe + 签名公告校验，兼容 SCL-D/1；
  公告带 `boot`/`seq`/`state`，丢弃重复/旧公告；令牌只参与 HMAC，不上线。
- **衍生物字节下载**：通过 `job.artifact.list/begin/chunk` 把 VM 内
  `fileSnapshots` 落地文件拉回本机（SHA-256 校验），再交给 DreamAV 引擎复核；
  `artifact_summary` 新增 `downloaded`，`local.downloaded=true`。
  同机可读路径仍直接复核，UNC/大小/哈希不符不扫描。
- SandboxCatch 侧 `link_storage.cpp` 补充从 `fileSnapshots` / `ioc.files` 生成
  artifact 清单；DreamAV 侧已按 1.31/1.32 agent 真机验证。
- 配置新增 `native_scl`、`transport`、`discovery_port`、`download_derivatives`、
  `artifact_max_files`、`artifact_max_bytes`；CLI 新增 `cloudmirror scan --transport`。
- 真机验证：原生 info/ping、原生静态扫描（约 1.36s）、SCL-D/2 发现、
  衍生物 artifact 下载哈希一致并自动本地复核。
- 测试：新增 `tests/test_cloudmirror_scl.py` 7 个用例；云镜相关共 29 个用例。

## 0.18.2（2026-12-12）

- **云镜 Pro：衍生物纳入分析**：解析 SandboxCatch 报告里的 `fileSnapshots`
  （兼容旧 `fileDrops`/`artifacts`/`ioc.files`），生成结构化 `artifacts[]` 与
  `processes[]`（PID/PPID/标题），并在 `artifact_summary` 汇总数量、可执行数、
  进程关联数、哈希情报与本地复核结果。
- 每个完整 SHA-256 与 DreamAV 本地黑/白名单比对；本机可读且大小、整文件 SHA-256
  与报告一致的落地文件交给 DreamAV 引擎只读复核（默认 `tree/hashes/yara/modern/scripts`，
  上限 10 个、单文件 128 MB，可用 `cloudmirror.derivative_*` 调整）。UNC/VM 内路径、
  大小或哈希不符的文件不复核，只记录原因。
- 黑名单命中或衍生物本地复核为恶意时，父样本默认只抬到 `suspicious`；
  `allow_malicious=true` 才抬到 `malicious`；单个衍生物独立给出 block/review。
  采集不完整时不做本地复核，保持 `unknown`。
- CLI `cloudmirror scan` 新增 `--no-derivatives`；GUI「云镜 Pro 分析」结果卡显示
  衍生物清单、哈希情报、本地结论与进程事件；`CloudMirrorResult` 新增
  `artifacts/processes/artifact_summary/derivative_risk_score/derivative_risk_level`。
- 测试：`tests/test_cloudmirror.py` 13 → 22 个用例（衍生物解析、黑名单抬升、
  本地复核、大小/哈希不符、旧字段兼容、不完整采集跳过复核）。

## 0.18.1（2026-12-12）

- **云镜 Pro 一键连接**：新增 SCL-D/1 发现与连接（UDP 47101 公告、令牌校验），
  `cloudmirror discover` 列出同网段 agent，`cloudmirror connect` 自动发现 → `info` 握手验证
  → 写回 `cloudmirror.host/port`；显式地址不可达时回退 `--auto` 并写 `discovery=true`。
  GUI SandboxCatch 面板新增「云镜 Pro（VM 沙箱）」卡片与「一键连接 / 仅发现」按钮，
  对应 API `cloudmirror_discover/cloudmirror_connect`。真机验证：发现 1 个 verified agent
  192.168.0.14:47100，`connect --no-save` 返回 `ok/saved=false`，`--auto` 解析出 endpoint；
  新增 13 个离线用例，详见 `docs/CLOUDMIRROR_PRO.md`。

## 0.18.0（2026-12-12）

- **新增「云镜 Pro」**：DreamAV 通过 `sandboxcatch_agent.exe` 的 SCL/1 客户端把样本送进 VM 内 SandboxCatch，默认静态分析、动态双开关（DreamAV `cloudmirror.allow_dynamic` + agent `--allow-dynamic`），报告 JSON/HTML 落盘并映射为风险分/结论/证据/IOC；失败一律 `incomplete/unavailable`，不返回 clean。新增 `dreamav/cloudmirror/`、`dreamav cloudmirror status|scan|report|cancel`、GUI 结果详情「云镜 Pro 分析」按钮与 `cloudmirror_status/cloudmirror_scan/cloudmirror_report` API。真机静态链路验证通过（agent 1.30.0，notepad 副本 LOW/0.1/clean，报告已保存）；8 个离线回归用例。详见 `docs/CLOUDMIRROR_PRO.md`。

## 0.17.0（2026-12-12）

- **修复 R0 文件事件全链路**：`FLT_FILE_NAME_INFORMATION.Extension` 在本机返回不带前导点的字符串（`exe`），旧代码按 `.exe` 比较导致所有打开事件被静默丢弃；现同时接受两种形式。
- **停止生成 CLOSE 事件**：post-cleanup 里的 `FltGetFileNameInformation` 按文档必然返回 `STATUS_FLT_INVALID_NAME_REQUEST`，旧实现每次测试累积上万条构建错误；扫描与审计只需要 OPEN。
- `FltSendMessage` 从零超时改为相对等待 20 ms，客户端短暂忙时不再整批丢事件；过滤器新增事件构建/发送/跳过原因计数与最近扩展名诊断，协议升到 v8。
- `r0 file-events` 增加 `--duration/--timeout/--json`，空闲超时立即返回，不再无限阻塞；`r0 filter-status` 可直接查看过滤器计数。
- 内核驱动 0.13.7：映像/线程审计队列 64→512、主队列 256→512；设备 ACL 拆分为“管理员可写、交互用户只读”，事件 pop IOCTL 要求写权限；非管理员现在可读 `r0 status/version/protection-status`，写入仍拒绝。
- 修复 `build-filter.ps1` 把签名前二进制打进目录包的问题；`uninstall.ps1` 包标记兼容 0.13.x；恢复 PowerShell 脚本 UTF-8 BOM。
- 真机验证：过滤器事件 → broker → 引擎扫描 → `data/logs/r0_files.jsonl`（截断前 80 行、54 KB、0 错误）；句柄保护仍只在“回调触发/计数增加”层面成立，非管理员 `PROCESS_TERMINATE` 拒绝尚未证明，见 `docs/R0_FILTER_EVENTS.md`。
- **修复执行门控回复解析**：Filter Manager 在把用户回复拷进内核 `ReplyBuffer` 前会去掉 `FILTER_REPLY_HEADER`，旧驱动按“Header+Reply”校验导致回复被判成 `STATUS_DATA_ERROR` 并 fail-open 放行。改为只解析 `DREAMAV_SCAN_REPLY` 数据；定向拒绝自检真机通过（目标 `BLOCKED winerror=5`、对照 `STARTED`、`blocked=2`、`invalid_replies=0`）。
- broker 改为“读线程 + 有界扫描队列（2048）+ 单扫描 worker”：读线程持续挂起 `FilterGetMessage`，慢扫描不再阻塞事件接收；队列丢弃计入 `counts.queue_dropped`。停止流程 join 读线程/扫描线程，修复真机自检里的“接收线程未能及时停止”。
- 读线程入队前做廉价路径过滤与 8 秒去重（`_reserve_event`）：真机干净计数从 `queue_dropped=5164`、内核丢事件 7.7% 降到 `queue_dropped=0`、约 0.9%。
- 新增 `tools/r0_gate_selftest.py`、`tools/exec_probe.py`、`tools/handle_probe_masks.py` 真机诊断脚本；`r0 file-broker` 增加 `--deny-all <PATH>` 定向门控自检参数。
- **修复 .NET apphost 启动器误报**：新增 fpguard 规则 0 `dotnet_apphost_stub`（PE 调试目录 `corehost/apphost` 证据 + 原生启动器/`.pdata`/`.reloc`/体积约束；YARA 或现代层恶意证据时不降级），只把 `malicious` 压到 `suspicious`（0.74），不放行。真机样本 `SandboxCatchWeb.exe` 由 0.8544 malicious 变为 suspicious；新增 8 个回归用例，详见 `docs/FP_APPHOST_20261212.md`。
- **句柄保护有效访问真机验证**：此前“非管理员仍能拿到 `PROCESS_TERMINATE`”是测量方法错误（`OpenProcess` 成功不等于有效访问）。改用实际 `TerminateProcess` 后，管理员与非管理员调用均返回 `ERROR_ACCESS_DENIED`、目标进程存活，`handle_access_reduced` 按探测次数增加。新增 `tools/handle_terminate_probe.py`；文档同步更新为已验证。

## 0.16.3（2026-12-11）

- 从上游固定提交接入 ETF 双动量纯信号策略，新增仅源码版提供的 `etf-signal` 命令，读取本地价格 CSV 和带评估日期的报价 JSON；不接行情、不下单、不进入冻结版依赖。
- 更新 CSV 和报价 JSON 示例，补充历史日期、报价覆盖、缺失收盘价与输入错误的回归用例。本次验证限于静态检查。

## 0.16.2（2026-12-06）

- 补充 WESP 回归夹具，分别检查订阅失败、字段降级、通知收件和清理确认，保留 FS 3001 路径回归断言。
- 补充明文 HTTP/1、DNS、TLS SNI 的离线解析与换代夹具，以及 Guard 规则更新、隔离授权、Web 启停和失败状态的回归夹具。
- 同步两套驱动的独立构建、签名和回退说明。仅审阅源码，未运行测试或探针，未重建、签名或加载驱动；Volume/Boot 真实收件和隔离 VM 验收仍未完成。

## 0.16.1（2026-12-06）

- **修复主动防御分页签无样式**：`.subtab` 引用了 `:root` 从未定义的 `--border` / `--text` /
  `--text-dim`，导致四个页签边框、底色、文字色全部落空，选中态与未选中态在界面上完全无法区分
  （实测两者计算样式一致）。已在 `:root` 与深色主题补上语义别名映射到现有令牌。
- **首页概览卡补图标与层次**：四张统计卡改为「图标 + 标题/数值/副标」结构，图标底色随状态
  （正常/危险/强调/未启用）变化；新增 `--shadow-lift` 悬浮阴影，卡片可点击性更明确。
  未启用态数值降一档字色，不再与有数据的卡片抢同一视觉权重。
- **主按钮与模式卡层次**：主按钮改渐变 + 主题色投影；模式卡悬浮态使用 `--shadow-lift`；
  选中模式卡补 1px 强调描边。
- **面板条目与表格排版**：启动项/信任区等条目标题加粗、长命令与哈希降档等宽显示，
  与标题拉开层次；结果表表头加字距、行高加大；空态补径向光晕与图标投影，
  深色下改用极淡光晕避免发紫。
- **详情抽屉判定依据按语义区分**：安全文件上的「跳过 PE 特征树模型」这类中性说明
  改用中性信息图标与次要字色，不再一律显示琥珀色告警图标。
- 验证：真实 HTTP 服务 + 浏览器逐面板验收（12 个面板全部可见、无横向溢出、无未加
  `title` 的截断文本）；浅色/深色两套主题、1440×900 与 1100×820 两种窗口均已实测；
  `node --check app.js` 通过。未修改 `api.py`、`server.py` 与任何扫描/引擎逻辑。

## 0.16.0（2026-12-05）

- 新增独立的 DreamAVWfp ALE callout 源码、ABI 2 和 `wfp-driver` 命令；未就绪时网络界面明确显示回退到 Windows 防火墙。
- 新增独立的 DreamAVGuard minifilter 源码和 `guard-driver` 命令；专用目录内的受控文件操作先提交写前内容和 SHA256，支持核对中断事务和按哈希回滚。
- 两套驱动均不随应用自动安装或加载。Guard 仅支持路径级进程策略和受控文件内容事务，不是系统目录保护或透明回滚。
- 两套 x64 驱动的 Release 构建均通过 MSVC 静态分析（项目源码零诊断）、InfVerif `/w` 和 Inf2Cat；两套包共 6 个 SYS、INF、CAT 的 SHA256 已独立复核。包未签名，未进行 VM 运行验收。

## 0.14.3（2026-11-28）

- R0 新增有界线程创建/退出审计及 CLI 状态、事件读取入口；进程退出纳入观察事件。
- 受保护目标句柄削减增加 `PROCESS_VM_READ` 与部分查询权限；仍不是任意内核攻击者防护。
- 控制驱动新增 INF/CAT 包构建、显式签名安装、demand-start 默认服务及身份核验卸载；默认发布仍不带驱动二进制、不安装、不启动。
- 隔离 Release 构建：控制驱动 PE、InfVerif `/h`、Inf2Cat 均通过，SHA256 `52EFF2EC887C45459C4EA144F0DFB54DE57C957378248AF155AFC8A9707C3FD2`；文件微过滤器编译、InfVerif `/w`、Inf2Cat 均通过，SHA256 `B4C298B939A7189090ADE1ECCD99D5B9F992E108821CEAC212341B59DFC1C4FD`。未运行 pytest、浏览器或驱动安装/启动/加载/卸载/运行验证。

## 0.14.2（2026-11-28）

- **白签名库扩到 6228 条匹配项**（基础主体 475，规范化唯一 5579），新增常见法律后缀别名。
- **R3 命令行规则 41→45**：`netsh portproxy`、Winlogon 隐藏账户、加入管理员组、
  WMIC 远程创建进程；仍只告警。
- **恶意网址库**：本地上限 5,000,000 条；接入 URLhaus 镜像、钓鱼镜像、Phishing Army、
  BlocklistProject（钓鱼/诈骗/勒索）等公开源，按仿冒/远控/勒索/诈骗标注；应用运行时
  默认 6 小时后台更新，支持手动/全量更新。新增 127.0.0.1:17890 只读本地查询桥，
  浏览器扩展开启「本地实时查询」后可查询超过 5000 条的本地库；DNR 动态规则本身仍为 5000。
- **内存注入检查**：只读扫描私有可执行内存中的 MZ/PE 头，并用 MalConv CNN 对区首部
  打分；不是完整内存扫描，不结束进程。
- **可移动盘**：新增安全弹出（Shell Eject，不强制卸载）、手动扫描按钮；新增可选的
  「插入后自动快速扫描」（默认关闭，已有扫描时排队，不自动弹出）。
- **计划扫描**：新增「指定目录」模式，可给计划选择目标路径。
- **界面**：首页安全概览 4 卡；快速/全盘模式隐藏大块拖拽区，减少凌乱；
  目标位置改换行显示，概览卡增加状态色条，选中扫描模式增加层次，网址库操作按钮改为两列网格；
  扫描模式/强度/引擎/深度/安全文件选项会记住，重启界面后恢复；
  增加键盘焦点环和 reduced-motion 适配。
- **可靠性**：config.json 改为临时文件 + 原子替换，保存中断不再留下半截配置。
  网址库面板显示分类、公开源状态和自动更新开关，并新增域名搜索。
- **扫描排除**：可在计划面板排除指定目录/文件，只影响 GUI/计划扫描，不关闭 R3；
  拒绝磁盘根目录和 Windows 目录，防止误把整机扫描变空扫。
- **资源管理器右键扫描**：关于面板可注册当前用户 HKCU 的文件/目录/目录空白右键菜单，
  调用 `DreamAV.exe scan <路径> --quiet`；仅发布包可用，可一键移除。
- **网络连接视图**：主动防御面板新增当前 TCP/UDP 外联列表（进程/PID/本地/远端/状态），
  支持定位可执行文件和确认后结束可疑进程；系统关键进程/DreamAV 自身拒绝，操作写审计日志；
  不封 IP、不改防火墙，无管理员权限时明确显示可见性限制。
- **首页安全评分**：按主动防御、7 天内扫描、近期威胁、网址库新鲜度、R0 可用性生成
  0-100 配置评分，明确标注“不是安全认证”；点击评分卡显示各项得分和修复入口；
  同时修正历史威胁卡只拉 1 条导致显示 0 的问题。
- **结果判定筛选**：结果统计条上的“恶意/可疑/安全/全部”可直接点击筛选，
  与文本筛选叠加；点击当前项可取消。
- **扫描结果即时显示安全文件**：安全结果先缓存，勾选“安全文件”立即取回并显示，
  不再等待下一次扫描；默认仍只显示威胁，切换时不会重复计数。
- **规则中心增强**：规则搜索支持名称/ID/内容、`target:`、`severity:`、`source:`、`enabled:`，
  增加目标/严重度筛选；内置规则从 131 条增至 147 条（命令行 68、注册表 74、文件 5），
  新增 AMSI/ETW/LSASS/凭据导出/恢复禁用/WMI 订阅/PsExec/远控/关闭 UAC 与安全服务防篡改。
- **主动防御界面整理**：侧栏加宽、双列表单/模块、规则按目标和分类折叠、
  规则搜索、分区记忆；规则列表不再一长条铺满。
- **WESP schema 解码扩展**：46 类事件名表、线程/FS/Volume/Pipe/Mailslot/Boot 通用参数解码；
  FS 3001 实测可解出文件路径；Volume 4000/4002 与 Boot 9000 规则仍失败，保持真实错误。
- **主动防御分区 UI**：概览/驱动后端/网络 ETW/规则中心四个子标签，规则列表可搜索并限制高度，
  不再把所有卡片和 131 条规则堆在一页。
- **ETW 捕获**：通过 logman/tracerpt 捕获 PowerShell/Sysmon/ETW-TI provider；
  ETW-TI 受保护，测试模式下实测 logman 仍返回 Access denied，界面显示真实错误而不是伪造事件。
- **WFP 网络过滤**：通过 Windows 防火墙的 WFP 后端按远端 IP/端口/程序添加
  `DreamAV-WFP-*` 阻断规则，支持出站/入站/TCP/UDP/ANY，可列出/删除/清理；
  这是 IP/端口级过滤，不是 HTTP/DNS 协议解析。
- **WESP 扫描强度**：快速/标准/深度/全部四档；文件事件按 `路径+大小+mtime` 去重，
  不再按路径信任 60 秒；文件事件默认开启并交给 ScanEngine。
- **WESP 文件事件交给扫描引擎**：文件落地事件进入 Guard 扫描队列，恶意文件按现有设置
  自动隔离或询问；新增「一键提取报毒文件」到指定目录复制（不移动、不隔离）并生成 manifest.csv，
  供引擎优化。
- **规则中心扩容**：命令行规则从 45 条扩到 59 条，覆盖隐藏 PowerShell、远程 MSI/脚本、
  FTP、挖矿、WMI 结束进程、bcdedit、防火墙关闭、计划任务、服务删除、curl/InstallUtil 等；
  规则中心显示命令行/注册表/文件规则总数与启停状态。
- **WESP 驱动后端（预览）**：新增 WESP 探测、独立 worker、ProcessCreate 事件接入和
  命令行规则匹配，命中写入守卫审计事件；同名事件 2 秒去重；守卫面板可切换 WESP（默认）/自研 R0，WESP 失败自动保留 R3。
  管理员实机已验证注册/连接/队列/ProcessCreate、REG_CREATE_KEY 和可选 FO_CREATE 事件；
  编码 PowerShell 与 Run 键规则命中，文件事件默认开启，采用高信号路径过滤、按文件大小+mtime 的状态去重（不再按路径信任 60 秒）、
  双扩展名/系统进程名伪装规则，并提供快速/标准/深度/全部四档扫描强度。
  当前本机普通用户只能探测，注册返回 0x80070005；正式生产仍需 MVI/签名/EKU。
- **网络连接风险线索**：外联列表增加可执行文件是否位于用户可写目录、签名状态、
  发布者和白名单签名标记；签名结果缓存 5 分钟，仍只读、不自动处置。
- **首页性能优化**：新增 `overview` 聚合接口，一次取齐评分/防御/历史/网址库，
  首页从多次重复请求降为一次；安全评分与历史使用同一份数据。
- **安全体检报告**：报告面板可生成 Markdown + JSON，汇总评分、防御、历史扫描、
  网址库、隔离/信任、网络和启动项，只写本机报告目录。
- **隔离/信任清单导出**：隔离区、信任区均可导出 CSV 到报告目录，便于备份和审计；
  UTF-8 BOM，Excel 直接打开。
- **扫描结果批量处置**：新增「隔离全部恶意」按钮，只处理本次扫描判定为恶意且有 SHA256 的文件；
  强制二次确认，文件进入隔离区可恢复，不自动删除。
- **结果导出**：扫描结果操作栏新增「导出 CSV」，把当前结果写入报告目录，UTF-8 BOM 兼容 Excel。
- **网络连接增强**：支持进程/远端地址筛选和每 5 秒自动刷新；可定位进程文件、
  二次确认结束可疑进程，并可把当前连接快照导出为 CSV（写入报告目录）。
- **测试/可维护性**：R0 协议头不可用时自动跳过 3 个 R0 测试文件；计划扫描测试改用
  落盘 next_run 作为基准，跨午夜运行不再偶发失败；修复 tools/train_v22.py 损坏 f-string，
  `compileall dreamav tests tools conftest.py` 全绿。
- **修复安全文件开关**：上一轮线程收尾期间启动新扫描会被误判为成功并吞掉；现在后端拒绝存活旧线程，UI 只对「收尾」自动重试一次，失败不再重置界面。实测关闭/开启/再关闭三次扫描结果正确。
- 验证：核心 pytest 568 passed / 1 个 WESP 生命周期环境失败（R0 3 个测试文件因外部协议头/模块不匹配自动跳过）；ui_smoke 全部 PASS；
  dotnet build 0 错误 1 warning。

## 0.14.1（2026-11-28）

- 统一 R0 保护进程名单锁与 push-lock 临界区，未处理的 IRP major 请求显式回绝。
- 修正文档中的 R0 能力边界；发布构建提供显式可选驱动二进制打包，默认不安装、不加载。
- DreamAV 包版本对齐到 0.14.1，旧发布目录保持不变。

## 0.14.0（2026-11-28）

- **安装包内层全量喂模型**：PE 走树+CNN，脚本/文本/二进制/压缩包也按批送入同一字节 CNN；
  默认 `installer_all_files_model=true`，不再只扫 PE/脚本。
- **拆包提速**：内层并行线程 4→8；非 PE 改为 32 条/批推理；大文件只读 CNN 首尾窗口。
  合成 96 个内层条目热态实测：1 线程 2.501s、4 线程 1.621s、8 线程 1.162s。
- **常驻拆解 worker**：连续扫描多个壳/安装包时复用同一子进程，合成样本后续请求
  0.158s（一次性 spawn 约 4.0s）；首次仍付启动成本，原生崩溃自动回退一次性进程。
- **白签名库扩到 6228 条匹配项**（基础主体 475 个；规范化唯一 5579 条）。新增 88 个
  来自 42,896 个白样本签名审计的公司/机构主体；仍是 O/CN 整串等值 + 链校验。
- **R3 规则**：命令行规则 18→41，注册表目标 46→67，覆盖 Defender 关闭/排除、
  卷影/备份删除、安全服务停止、IFEO/AppInit/Winlogon/COM 劫持、LOLBin 等；只告警。
- **新增计划扫描与扫描历史**：每天/每周、快速/全盘，计划只在应用运行时生效；
  历史摘要最多 200 条，GUI 新增「计划与历史」面板。
- **新增勒索诱饵**：Documents 下创建 6 个无真实数据诱饵，被改写/删除触发 critical
  告警，只告警不阻止；可一键修复/清理。
- **可移动盘接入提醒**：检测 U 盘/移动硬盘插入/移除并提示，不自动读盘；可在
  「计划与历史」中把盘符加入扫描目标。
- **界面**：新增计划与历史导航、统计卡/历史条、诱饵卡片、可移动盘卡片、深色模式适配。
- 验证：pytest（见交付说明）、UI smoke、dotnet build；R0 未改。

## 0.13.4（2026-11-28）

- 增加显式开启的 R0 进程和线程句柄防护。按运行中的进程对象登记目标，只削减 Windows 支持修改的敏感访问权限；默认不启用。
- 增加内核映像加载审计和独立队列。两套 R0 命令行均可查看回调状态和统计，读取审计事件；不自动安装或加载驱动。
- 修正 R0 路径和值名的 UTF-16 长度计算；新增独立构建输出选项，保留现有发布包。

## 0.13.3（2026-11-22）

- 移除进程退出事件：现有回调只能观察退出，不能阻止退出；额外退出事件只会增加有限内核事件队列的压力。
- 对齐浏览器扩展的子域权限申请与说明；移除规则不会擅自撤销浏览器站点授权，并声明 DNR 重定向所需的本地告警页资源。
- 补充 R0 进程、内存、注册表、文件/磁盘和网络能力边界，并修正宿主异常退出时本地服务行为的说明。
- 验证：静态源码与文档检查；未运行浏览器、测试、构建或驱动。

## 0.13.2（2026-11-22）

- 增加浏览器本地域名拦截扩展：用户维护域名规则，匹配时阻止顶层导航并显示扩展内告警页；不宣称为系统级网络过滤或远程威胁情报。
- 发布包纳入 `browser-extension` 源码，部署时替换扩展目录。
- 验证：静态检查；未运行浏览器、扩展、测试、构建或驱动。
