# PE 感染型三变种（A/B/C）重定位节载荷检测与清毒修复（0.47.0）

2026-12-26 落地。针对 `F:\病毒！！！别手欠！！！\感染\代码及说明\上报包_三变种_20261019(1)` 中三个 Windows PE 感染器变种，补齐专用检出、宿主修复、实时/主动防御/烛龙/WebUI 全链路接入与回归测试。全部纯静态实现，**不加载驱动、不执行样本、不写原文件**；F: 上报包目录始终只读。

## 1. 三变种实际结构（只读实测）

三个变种均不是新增独立末节，而是扩展宿主原有末节 `.reloc`：保留合法重定位块前缀，在 `FileAlignment` 对齐边界后追加密文载荷，入口点仍指向宿主原始入口。

| 变种 | 上报样本 | 末节实际结构 | 修复后边界 | 剥离载荷 |
| --- | --- | --- | --- | --- |
| A | `variantA_119_gameinput.observed.bin` | 8 节，末节 `.reloc` 改名 `UPX1\x00c`；VA `0x10000`，Raw/VS 786,432，属性 `0xE0000040`，熵 7.98；dd5=`0x10000/64` 指向末节；合法重定位块 4 个、结束偏移 144 | raw→4096，VS→144，节名 `.reloc`，属性 `0x42000040`；dd5 保持 `0x10000/64` | 782,336 字节 |
| B | `variantB_001_codex-command-runner.exe` | 6 节，末节改名 `UPX1\x00c`；VA `0x127000`，Raw 1,356,288 / VS 1,359,872，属性 `0xE0000040`，熵 7.98；dd5 被清零；合法重定位块 34 个、结束偏移 5204 | raw→5632，VS→5204，节名 `.reloc`，属性 `0x42000040`；dd5 恢复 `0x127000/5204` | 1,350,656 字节 |
| C | `variantC_synthetic.exe`（合成验证样本） | 7 节，末节保持 `.reloc`；VA `0xF000`，Raw/VS 593,920，属性 `0xE2000040`，熵 7.99；dd5=`0xF000/48`；合法重定位块 2 个、结束偏移 128 | raw→4096，VS→128，节名 `.reloc`，属性 `0x42000040`；dd5 保持 `0xF000/48` | 589,824 字节 |

说明：A 宿主为 `C:\Windows\System32\GameInputSvc.exe` 同类程序（本机版本重定位前缀结束偏移为 168，规则按实际块解析，不写死 144）；C 由 `where.exe` 合成，清理后与干净 `where.exe` 对比仅 VirtualSize（128 vs 原 136，尾部 8 字节全零无法从内容反推）和 CheckSum 两处不同，其余字节完全一致。

## 2. 专用检出规则（`dreamav/cobra/pe_infection.py`）

新增 `_inspect_reloc_payload_variant`、`_parse_reloc_blocks`、`_reloc_payload_evidence`、`_reloc_payload_repair_plan`：

- **变种 A**：末节名（去 NUL）大小写不敏感以 `UPX1` 开头；不存在 `UPX0` 节；入口点不在末节 `[VA, VA+max(VS,Raw))` 内；`RawSize >= 64 KB`；末节熵 `>= 7.0`；`DataDirectory[5].VirtualAddress == 末节 VA` 且 Size `> 0`。
- **变种 B**：同 A 的 `UPX1`/无 `UPX0`/入口不在末节/熵 `>= 7.0` 约束；`RawSize >= 256 KB`；`DataDirectory[5]` RVA 与 Size 均为 0。
- **变种 C**：末节名恰好 `.reloc`；`RawSize >= 64 KB`；`Subsystem` 不在 UEFI 集合 `{10,11,12,13}`（UEFI 重定位语义不同）；顺序解析出至少 1 个合法 `IMAGE_BASE_RELOCATION` 块且尾部非零字节 `> 1024`。合法大 `.reloc` 例（`aitstatic.exe`、`edgehtml.dll`、`yak.exe`、`HPScanTEDrv_x64.dll` 等）块可连续解析到末尾、尾部全零，不命中。

**与旧 Sality 规则共存与防误报**：
- 先计算 legacy `_detect_hook(pe)` 和 `_section_repair_plan(pe)`。
- 存在可恢复末节边界的 legacy hook（旧 47 个隔离样本全部属于此类）优先走原修复链路；新变种仅在 `hook is None` 或 `plan is None` 时尝试。
- 若 `hook` 为 `msvc_cookie_hook` 或 `import_thunk_hook` 且无任何数据目录能确认末节边界（`plan is None`）且未命中 A/B/C，则不判感染。该收窄消除两类误报：变种 B 宿主 `codex-command-runner` 的入口误报、系统普通 MSVC 运行库 `C:\Windows\System32\vcamp120.dll` 的 `_initterm` 导入启发式误报；真实 47 个 legacy 样本均保留可修复末节边界，检出与修复不受影响。

## 3. 清毒修复（`repair_mode="truncate_reloc_payload"`）

策略是**截断重定位节尾部载荷并还原宿主**，不是删除末节：

1. 顺序解析 `[PageRVA(4)][BlockSize(4)]`：`8 <= BlockSize <= 0x100000` 且为偶数、不越过 raw 末尾；得到合法块数 `blocks` 与 `valid_end`。
2. 新 raw = `align_up(valid_end, FileAlignment)`。安全前提：`blocks >= 1`；`0 < new_raw < old_raw`；`raw[valid_end:new_raw]` 必须全零；对齐边界后非零载荷 `> 1024` 字节。若载荷侵入对齐填充区（`padding_zero == false`），`cleanable=False` 且拒绝任何改写。
3. 保留 `raw[0:valid_end]` 逐字节不变；截断 `raw[new_raw:]`；若末节后还有 overlay 尾则按原样拼回并记录；不修改覆盖区域外的宿主字节。
4. 重写 PE 头：节名 `.reloc`、`VirtualSize=valid_end`、`SizeOfRawData=new_raw`、`Characteristics=0x42000040`、`PointerToRawData` 不变；按 SectionAlignment 重算 `SizeOfImage`。
5. 数据目录：A/C 保持原 `dd5`（不强行把 Size 改为 `valid_end`，保留原目录语义：A 64、C 48）；B 恢复 `dd5=(末节 VA, valid_end)`；若 `DataDirectory[4]`（Authenticode）非零则清零并给出“需重新签名”警告。
6. 重算 CheckSum。
7. 内存复检 6 项并写入 `verification_required`：`pe_valid`、`reloc_prefix_preserved`、`payload_removed`、`infection_absent`、`header_consistent`、`checksum_valid`。只有 6 项全 True 才 `ok=True`。

`inspect_pe_infection` / 修复报告新增字段：`variant`（`A`/`B`/`C`）、`variant_label`、`repair_mode`、`section_repair`（`variant`、`reloc_blocks`、`reloc_valid_end`、`payload_nonzero_bytes`、`reloc_dir_before/action/after`、`characteristics_before/after` 等）、`payload_removed_bytes`、`reloc_blocks_preserved`、`verification_required`。旧 5 类 hook 报告也补充 `variant=""`、`repair_mode="hook_section_restore"`、`verification_required`（兼容键不变）。

## 4. 全链路接入

- **原位修复** `dreamav/guard/protect.py::repair_infected_file`：校验键优先读取报告 `verification_required`（回退旧 6 键）；报告写入 `variant/variant_label/repair_mode/payload_removed_bytes/reloc_blocks_preserved`；成功详情区分“剥离感染载荷并修复宿主”与旧“清除感染代码”；隔离区仍先备份原始感染文件并回读校验。
- **实时文件快速通道** `dreamav/guard/realtime_engine.py::_quick_infection`：检测到 A/B/C 且可修复即走 `fast_path="pe_infection"`，不等待慢速主链；`repair.label` 为“剥离感染载荷并修复宿主”，携带 `variant/repair_mode/reloc_blocks_preserved`。
- **主扫描引擎 / CLI 感染核** `dreamav/scan/engine.py`：对完整有效 PE，即使第七引擎 `cobra.enabled=false`，也执行 `dreamav.cobra.pe_infection.inspect_pe_infection` 确定性核；检出即 `verdict=malicious`、`score>=0.93`、`engines["cobra"]=0.93`，并填充轻量 `cobra` 结构（`mode="infection_core"`、感染核/修复建议、`variant/variant_label/repair_mode/reloc_blocks_preserved`），`factors.pe_infection_hook/variant` 同步写入；这样普通 CLI `scan --json` 不再只把变种 B 当作 `suspicious 0.507`（开发环境 CLI 实测已为 `malicious 0.93 / variant B / repair available / 34 blocks`）。启用完整烛龙时仍走 `CobraEngine.analyze`，不重复判定。
- **烛龙调度** `dreamav/cobra/dispatcher.py`：感染核与 repair 建议写入 `variant/variant_label/repair_mode`，调度详情与 lift 文案区分“重定位节尾部载荷扩展，保留合法重定位块前缀”和旧入口/导入/TLS 劫持。
- **WebUI** `dreamav/gui_web/webui/enhancements.js`：清毒副本结果校验键优先用 `res.verification_required`；新形态显示“剥离感染载荷 X 字节 / 保留合法重定位块 N 个 / 末节恢复为 .reloc”。
- **清毒副本** `clean_pe_infection_copy` 无需额外分叉：`inspect_pe_infection` 检出即走 `clean_pe_infection_copy → repair_pe_infection_bytes` 新分支，只写新副本、原文件不变。

## 5. 验证结果

- **新增回归** `tests/test_pe_infection_variants_20261226.py`：**12 passed**（自包含用系统干净 PE 合成 A/B/C 正例、修复后头/重定位/校验和、C 清理后与干净宿主差异仅 VirtualSize+CheckSum、UPX0/入口落末节/UEFI/合法大 `.reloc` 负例、载荷侵入填充区拒绝改写、实时快速通道+Cobra 调度、`repair_infected_file` 三种变体原位修复、主扫描引擎禁用烛龙时的感染核判定、真实上报包只读回归）。真实上报包只读回归中三样本均 `detected=True / cleanable=True`、修复后 6 项校验全 True、`inspect` 复检 `detected=False`，原文件 SHA-256 不变。
- **相关回归**：`test_pe_infection_variants_20261226.py + test_cobra_engine.py + test_realtime_scan.py` 联合 **33 passed**。另验证开发环境普通 CLI `scan --json` 对变种 B 返回 `malicious` 0.93、`cobra.mode=infection_core`、`repair.available=true`、`variant=B`、34 块。
- **旧样本回归**：`D:\360安全浏览器下载\隔离_20261204_224707\隔离` 47 个样本仍全部识别为旧 `hook_section_restore`（msvc 39、borland 3、import_thunk 2、seh 2、tls 1），内存修复 47/47 通过复检，未被新变种抢占。
- **系统 PE 误报基线**：`C:\Windows\System32` + `SysWOW64` 共 7,334 个 `.exe/.dll/.sys/.ocx/.cpl`，PE 可解析 7,328 个，`inspect_pe_infection` 检出 **0 个**（新增 A/B/C 命中 0；旧 `vcamp120.dll` import_thunk 误报已收窄消除）。
- **0.47.0 冻结包验收**：`dist\DreamAV` 614 文件 / 332.10 MB，`DreamAV.exe --version` 返回 `DreamAV 0.47.0`（exit 0），`status` 合法 JSON 30 键；冻结包只读扫描上报包 A/B/C 均 `malicious`、`cobra.mode=infection_core`、`variant=A/B/C`、`repair.available=true`（块数 4/34/2），三样本原文件 SHA-256 未变化；notepad 扫描 `clean` exit 0。主包验收后已清空 `data\logs`、`data\cache` 测试产物。

## 6. 边界与限制

- 仅静态解析与剥离未执行/未解码加密载荷，不运行样本、不尝试还原被覆盖的宿主原始内容；C 修复后原 `VirtualSize` 额外零填充字节不可反推（128 vs 干净宿主 136），不影响 PE 加载与重定位。
- B 被清零的重定位目录按解析出的合法重定位块范围恢复；A/C 保留原 `dd5` Size（合法块结束偏移可能大于目录 Size，PE 加载器按目录 Size 使用，仍为合法子集）。
- 篡改区域若覆盖 Authenticode 证书/安全目录，会清零安全目录并警告需重新签名；不伪造签名。
- 0.47.0 仅覆盖 A/B/C 三类 `.reloc` 载体形态；后续补充的 `.rsrc` 载体 D/E 变种见 `docs/PE_INFECTION_VARIANTS_048.md`。不处理任意其他附加节植入；遇到无法确认对齐边界的形态只检出并拒绝自动改写。
- 识别依赖 `pefile` + Capstone；极端畸形 PE 解析失败按未检出处理，不影响主扫描引擎继续判定。