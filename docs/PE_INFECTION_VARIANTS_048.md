# PE 感染型 D/E 变种（.rsrc 尾部载荷 / 追加同名可写 .rsrc 节）检测与清毒修复（0.48.0）

2026-12-26 落地。针对 `F:\病毒！！！别手欠！！！\感染\代码及说明\上报包_补充D_E_20261021` 中两个 PE 感染变种，补齐专用检出、宿主修复、实时/主动防御/烛龙/WebUI 全链路接入、误报基线与回归测试。全部纯静态实现，**不执行样本、不写原文件**；F: 上报包目录与旧隔离目录始终只读。

## 1. 上报结构（只读实测与报告参数）

报包目录包含 `火绒补充上报_D与E.md`、`variantD_synthetic.exe`、`variantE_synthetic.exe`，直接可读，无需解压。

| 变种 | 真实案例（报告参数） | 合成样本只读实测 |
| --- | --- | --- |
| D：撑大唯一 `.rsrc` 资源节尾部植入载荷 | `小吧管家.exe`：干净 12,432,384 字节 → 感染 13,011,968 字节（+579,584）；`.rsrc` RawSize 51,200 → 630,784（+579,584）；节数量、节名、节属性均不变，载荷全在资源节 | `variantD_synthetic.exe` 778,240 字节（宿主 `where.exe` 65,536 字节）；7 节，唯一 `.rsrc` #6 VA `0xE000`、Raw 720,896；资源树 3 个叶子，声明最大结束偏移 `max_end=2,064`，slack `718,832`；头部 4KB 熵 2.569，尾部 64KB 熵 7.998；文件尾即 `.rsrc` 末尾，推断原始结束 65,536、可剥离 712,704 字节；原 `.reloc` raw 4,096 字节与撑大后的 `.rsrc` 重叠且已被随机载荷覆盖 |
| E：节表追加同名可写 `.rsrc` 节 | `chrome_pwa_launcher.exe`（CentBrowser 5.2.1168.83，11 节）：#10 `.rsrc` VA `0x135000`、Raw 272,384、属性 `0x40000040`（只读合法）；#11 `.rsrc` VA `0x178000`、Raw 780,288、属性 `0xC0000040`（可写载荷）、内容熵 7.984；同批报告检出 15 个 E 文件（chrome_proxy / new_chrome / centbrowserupdater / notification_helper / elevation_service / Installer\setup / DT-DIM / 7z / CleanupTool 等） | `variantE_synthetic.exe` 864,256 字节；由 7 节变 8 节，追加第 8 节名 `.rsrc`、VA `0x10000`、Raw/VirtualSize 798,720、属性 `0xC0000040`、熵 7.9997；原 `.rsrc` #5 仍为 Raw 4,096；移除追加节并截断后 65,536 字节，与干净 `where.exe` 逐字节一致 |

说明：真实案例文件未随包提供（报告称已按流程清除），规则按报告结构参数设计，并以合成样本、自构造边界样本和系统误报基线验证。报告另提到感染文件被打进 WIM 装机镜像，属危害范围信息；本轮不新增 WIM 镜像直接解包扫描，WIM 展开/挂载后的 PE 仍由文件扫描与实时防护按同一规则检出。

## 2. 专用检出规则（`dreamav/cobra/pe_infection.py`）

### 变种 D（`rsrc_payload_variant_d`）

新增 `_rsrc_tree_metrics`、`_inspect_resource_payload_variant`、`_rsrc_payload_repair_plan`：

1. 节表中唯一的 `.rsrc` 节（大小写不敏感），`RawSize >= 400 KB` 且 raw 落在文件范围内。
2. 解析 `.rsrc` 资源目录树，要求存在资源叶子，全部叶子 `[RVA, RVA+Size)` 位于 `.rsrc` raw 范围内，且资源数据目录（`DataDirectory[2]`）有效并位于 `.rsrc` 内；计算 `max_end = max(各叶子末尾, dd2 末尾)` 相对节起点偏移。解析失败返回未命中。
3. 计算 `slack = RawSize - max_end`，要求 `400 KB <= slack <= 1500 KB`。
4. 要求 `.rsrc` raw 头部 4KB 熵 `<= 6.0`（正常资源目录是低熵结构化数据），尾部 64KB 熵 `>= 7.0`（加密载荷）。

误报边界与排除方式：

- 大安装包资源（如 `vcredist10.x64.exe` 的 `.rsrc` 内嵌整套安装包，slack 可达 5.5 MB）：被 1500 KB 上限排除。
- 加壳程序（如 MPRESS 整节高熵，头部 7.9）：被头部熵 `<= 6.0` 排除。
- 对齐填充（尾部全零、熵接近 0）：被尾部熵 `>= 7.0` 排除。
- 资源树不可解析、叶子越界或无 `.rsrc`：直接不命中，不做启发式猜测。

### 变种 E（`duplicate_rsrc_section_variant_e`）

新增 `_rsrc_section_indices`、`_inspect_duplicate_rsrc_section_variant`、`_appended_rsrc_section_plan`：

1. 节表出现 2 个及以上名为 `.rsrc` 的节。
2. 在这些 `.rsrc` 中找到 RawSize 处于 `[400 KB, 1500 KB]` 且属性含 `IMAGE_SCN_MEM_WRITE (0x80000000)`、raw 位于文件范围内的候选；存在至少一个候选即判命中，取最后一个候选作为载荷节。
3. 检测阶段不要求可修复；原始 `.rsrc` 资源树是否可解析、是否文件尾独立追加只决定 `cleanable`，不影响检出。

误报边界与排除方式：

- 单个可写大 `.rsrc`（`openal-1.1.exe` 1.2 MB 可写、`HWMonitorPro.exe` 479 KB 可写）：无重复 `.rsrc`，不命中。
- 重复其他节名（`revoflt.sys` 重复 `INIT`、`DiskGenius.exe` 重复 `UPX1`）：节名不是 `.rsrc`，不命中。
- 重复 `.rsrc` 但都不满足尺寸/可写条件（只读、`<400 KB` 或 `>1500 KB`）：不命中。

## 3. 清毒修复

### 变种 D：`repair_mode="truncate_rsrc_payload"`

策略是**剥离 `.rsrc` 尾部载荷、恢复资源节大小**：

1. 修复计划前提：唯一 `.rsrc`、资源树有效、`.rsrc` raw 一直覆盖到文件尾（`ptr + RawSize == file_size`）；恢复后 raw `align_up(max_end, FileAlignment)` 严格小于当前 RawSize；恢复后的 `.rsrc` raw 不与其他节 raw 重叠；若存在 Authenticode 安全目录则其覆盖区必须位于 `.rsrc` raw 内且保留。
2. 推断原始文件尾 `inferred_file_end = max(恢复后的 .rsrc raw 末尾, 其它节 raw 末尾, 安全目录末尾)`，剥离 `payload_removed_bytes = 文件大小 - inferred_file_end`；若 `.rsrc` 后面原本还有保留区，按原字节拼回并记录 `preserved_after_rsrc_bytes`。
3. 重写 `.rsrc`：`VirtualSize=max_end`、`SizeOfRawData=align_up(max_end, FileAlignment)`，重算 `SizeOfImage` 与 `CheckSum`，非零 Authenticode 安全目录清零并在 `warnings` 中提示需重新签名。
4. 若 `.rsrc` 恢复后的 raw 范围与后续节 raw 重叠（如上报合成样本 `.reloc` 落在被撑大区域内且内容已被随机载荷覆盖），保留重叠区域现有字节并明确告警“重叠节原始内容无法恢复”；真实“`.rsrc` 为末节”形态（如 `小吧管家.exe` 的布局）可完整还原到干净大小。
5. 无法确认覆盖到文件尾、资源树不可解析、重叠冲突、别名/证书异常时 `cleanable=False`，拒绝改写。
6. 内存复检 6 项并写入 `verification_required`：`pe_valid`、`resource_tree_preserved`、`payload_removed`、`infection_absent`、`header_consistent`、`checksum_valid`；全 True 才 `ok=True`。

实测：上报包 `variantD_synthetic.exe` 检出 D、`cleanable=True`，section_index=5，raw 720,896→4,096，VirtualSize→2,064，`truncated_bytes=716,800`、`payload_removed_bytes=712,704`、`preserved_after_rsrc_bytes=4,096`，修复后 65,536 字节、6 项校验全 True、`inspect.detected=False`、原样本 SHA-256 不变；另构造“`.rsrc` 为末节”的类真实宿主，修复后与干净宿主逐字节一致。

### 变种 E：`repair_mode="remove_appended_rsrc_section"`

策略是**移除文件尾追加的同名 `.rsrc` 节并修复宿主**：

1. 修复计划前提：唯一候选且位于节表最后一节；其 raw 结束恰好等于文件尾；位于所有其他节 raw 末尾与 VA 末尾之后；入口点不在该节内；除 Security 外没有任何数据目录指向/重叠该节；节表位于头部范围内且可改写；**原始 `.rsrc` 资源树必须可解析**。
2. 清零末节 40 字节节头，`NumberOfSections` 减 1，`remaining_sections` 与 `duplicate_rsrc_count_before/after` 写入报告。
3. 截断载荷节 raw 到 `PointerToRawData`，重算 `SizeOfImage` 与 `CheckSum`，非零 Authenticode 安全目录清零并警告需重新签名；保留原始 `.rsrc` 及全部原有节、资源目录项（`resource_leaves_preserved=3`）。
4. 若末节后还有尾随数据、候选不唯一、原始 `.rsrc` 资源树不可解析、有目录引用、入口落在载荷节内：`cleanable=False`，只检出并拒绝自动清毒。
5. 内存复检 6 项并写入 `verification_required`：`pe_valid`、`original_sections_preserved`、`payload_removed`、`infection_absent`、`header_consistent`、`checksum_valid`；全 True 才 `ok=True`。

实测：上报包 `variantE_synthetic.exe` 检出 E、`cleanable=True`，section_index=7，移除 798,720 字节，`remaining_sections=7`、`duplicate_rsrc_count_before=2`、`resource_leaves_preserved=3`，修复后 65,536 字节、与干净 `where.exe` 逐字节一致、6 项校验全 True、`inspect.detected=False`、原样本 SHA-256 不变；尾随 512 字节或原始 `.rsrc` 资源目录被清空的样本仍被检出 E，但 `cleanable=False` 且拒绝改写。

## 4. 全链路接入

- **烛龙感染核 / 调度** `dreamav/cobra/dispatcher.py`：capabilities、感染核文案、repair 与 dispatch/lift 文案区分 A/B/C/D/E；D/E 标签与修复模式、`resource_leaves_preserved/removed_section_name/payload_removed_bytes/remaining_sections` 字段透传。
- **主扫描引擎 / CLI 感染核** `dreamav/scan/engine.py`：未启用完整烛龙时仍执行确定性 `inspect_pe_infection`；D/E 命中即 `verdict=malicious`、`score>=0.93`、`engines.cobra=0.93`、`cobra.mode="infection_core"`，并附完整清毒建议与 D/E 字段。
- **实时文件快速通道** `dreamav/guard/realtime_engine.py::_quick_infection`：D/E 可修复时走 `fast_path="pe_infection"`，不调用慢速主引擎；标签与字段按 D/E 区分（D 剥离载荷，E 移除追加同名 `.rsrc` 节）。
- **主动防御原位修复** `dreamav/guard/protect.py::repair_infected_file`：读取报告 `verification_required`（D/E 各 6 键），记录 `variant/variant_label/repair_mode/payload_removed_bytes/resource_leaves_preserved/removed_section_name/remaining_sections`，成功详情按 D（`.rsrc` 尾部载荷/保留资源目录/恢复 `.rsrc`）与 E（移除同名 `.rsrc` 节/保留原节与资源目录）展示。
- **WebUI** `dreamav/gui_web/webui/enhancements.js`：清毒副本结果按 D/E 分别展示，优先使用返回的 `verification_required` 校验键。

## 5. 验证结果

- **新增回归** `tests/test_pe_infection_variants_de_20261226.py`：**13 passed**。覆盖干净宿主不命中；D 三类误报边界（slack 超上限、头部高熵、尾部全零）；E 误报边界（单个可写大 `.rsrc`、重复 `INIT`、重复 `UPX1`、重复只读 `.rsrc`、重复小 `.rsrc`）；D 末节 `.rsrc` 精确还原；D 报告同构形态保留重叠 `.reloc` raw 并告警；D 不满足覆盖文件尾拒绝；E 精确还原；E 尾随字节拒绝；E 原始资源树不可解析仍检出但拒绝；D/E 实时快速通道 + 烛龙调度；无 Cobra 主扫描引擎感染核；`repair_infected_file` 原位修复；上报包 D/E 只读回归。
- **联合回归**：`test_pe_infection_variants_de_20261226.py + test_pe_infection_variants_20261226.py + test_cobra_engine.py + test_realtime_scan.py` **46 passed in 66.73s**；`node --check dreamav\gui_web\webui\enhancements.js` 通过。
- **旧样本回归**：`D:\360安全浏览器下载\隔离_20261204_224707\隔离` 47 个 legacy `.exe` 仍全部识别为 `hook_section_restore`（msvc 39 / borland 3 / import_thunk 2 / seh 2 / tls 1），`variant=""`，内存修复 47/47 通过复检且原文件 SHA-256 不变，未被 D/E 抢占。
- **系统 PE 误报基线**：`C:\Windows\System32` + `C:\Windows\SysWOW64` 顶层 8 类扩展名（`.exe/.dll/.sys/.ocx/.cpl/.scr/.drv/.efi`）文件 **7,354** 个，PE 可解析 **7,348** 个（0 读取/解析异常），`inspect_pe_infection` 检出 **0 个**，耗时 218.1s。

## 6. 0.48.0 冻结包验收

- `packaging\build.ps1 -NoZip` 重建 `dist\DreamAV`：**615 文件 / 332.16 MB**；`DreamAV.exe` 15,870,599 字节，SHA-256 `0B9EB722E0DCE368C1CD25561B9BECBE89915C6BE4C127E7EE43AD4B4FA8A068`。
- `DreamAV.exe --version`：exit 0、无 stderr、输出 `DreamAV 0.48.0`；`status`：exit 0、无 stderr、14,702 字节合法 JSON（`version=0.48.0`、30 个顶层键）。
- 真实扫描 `C:\Windows\System32\notepad.exe --json`：exit 0、顶层单条 JSON、`verdict=clean`、`elapsed_ms=95.31`。
- 冻结包只读扫描上报包合成样本（原文件 SHA-256 全程不变）：
  - D：`malicious` 0.978305、`cobra.mode=infection_core`、`variant=D`、`repair.available=true`、`repair_mode=truncate_rsrc_payload`、`payload_removed_bytes=712704`、`resource_leaves_preserved=3`。
  - E：`malicious` 0.970036、`cobra.mode=infection_core`、`variant=E`、`repair.available=true`、`repair_mode=remove_appended_rsrc_section`、`payload_removed_bytes=798720`、`resource_leaves_preserved=3`、`removed_section_name=.rsrc`、`remaining_sections=7`。
  - A/B/C 回归：A `malicious` 0.981934 / variant A / 剥离 782,336 字节，B `malicious` 0.93 / variant B / 剥离 1,350,656 字节，C `malicious` 0.9867 / variant C / 剥离 589,824 字节，三者 `repair.available=true`。
- 包内 `docs\PE_INFECTION_VARIANTS_048.md`、`docs\PE_INFECTION_VARIANTS_047.md` 与 `_internal\dreamav\gui_web\webui\enhancements.js` 均与源码哈希一致；验收生成的 `data\logs`、`data\cache` 文件已清理。

## 7. 边界与限制

- 仅静态解析与剥离，不解密/不执行加密载荷；若原始节内容已被载荷覆盖（如上报合成 D 样本的 `.reloc`），无法凭空恢复，只保留现有字节并给出告警。
- D 修复要求 `.rsrc` raw 覆盖到文件尾且恢复后不与其它节重叠；E 修复要求载荷节是文件尾独立追加的最后一节、无目录/入口引用、原始 `.rsrc` 资源树可解析；不满足时只检出并拒绝自动改写。
- 修复后不伪造签名：若原文件带非零 Authenticode 安全目录，会清零并明确提示需要重新签名。
- 只覆盖唯一 `.rsrc` 尾部载荷（D）和重复 `.rsrc` 追加节（E）两类载体；其它节/overlay 载体由既有 A/B/C 与 legacy Sality 链路处理；畸形到无法解析的 PE 按未检出处理。
- 不直接扫描 WIM 镜像内部；WIM 展开/挂载出的文件由普通文件扫描/实时防护使用同一 D/E 规则检出。