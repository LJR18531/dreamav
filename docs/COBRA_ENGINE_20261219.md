# 烛龙 反病毒综合引擎（DreamAV 第七引擎）

2026-12-19

> **更名说明**：对外品牌名已由「Cobra 反病毒综合引擎」更名为「烛龙」（烛龙反病毒引擎 / 烛龙引擎），检测名品牌 token 为 `Zhulong`（如 `Zhulong:Trojan.Generic`）；为保持机器协议与历史数据兼容，内部包名 `dreamav/cobra/`、类名 `CobraEngine`、引擎 key `cobra`、配置 `cobra.*` 与 API `cobra_*` 保持不变。本文档文件名与历史记录中的 Cobra 名称保留原貌，涉及本引擎处均指烛龙。

## 1. 背景与目标

参考火绒「Cobra 杀毒引擎」的公开设计，在 DreamAV 中加入同等定位的综合反病毒引擎能力，而不是只增加一条规则：

1. **对象类型识别引擎**：内容优先识别 30+ 种对象，输出平台、可执行/脚本/宏/容器属性与静态风险特征；
2. **核心调度器**：按对象类型调度宏、脚本、结构化格式、壳/HVM、自适应 DNA 与清理建议核心；
3. **HVM 虚拟脱壳**：复用 unicorn/capstone 指令沙盘，对强壳 PE 做有界的虚拟执行与内存候选提取；
4. **自适应病毒 DNA 数据库**：细粒度片段提取、家族聚合、手动学习、变体匹配与多家族片段重组；
5. **宏 / 感染型病毒清除副本**：OOXML 宏文档与带可疑 overlay 的 PE 只生成干净**副本**，绝不改原文件。

## 2. 代码结构

| 路径 | 职责 |
| --- | --- |
| `dreamav/cobra/object_id.py` | `identify_object()`：内容优先识别 30+ 类型；PE 布局/overlay/证书/内嵌 PE/脚本特征；OOXML VBA 部件；扩展名错配；输出 `ObjectIdentity` |
| `dreamav/cobra/dispatcher.py` | `CobraEngine` 门面：`analyze()`、`analyze_clean()`、`capabilities()`、`stats()`、`learn_bytes/learn_file()`、`remove_family()`、`clean_bytes()` |
| `dreamav/cobra/hvm.py` | `hvm_capabilities()`、`hvm_suspicion()`、`hvm_unpack()`、`summarize_vm_unpack()`；复用 `packers/vmunpack.py` 的 unicorn 沙盘 |
| `dreamav/cobra/dna.py` | `DNADatabase`：12 字节滚动哈希 + 每 16 窗口抽样；JSON 原子持久化（默认 `data/cobra/dna.json`）；内置 `Test.EICAR` 种子 |
| `dreamav/cobra/cleaner.py` | `clean_ooxml_macro_copy()`、`clean_pe_overlay_copy()`、`clean_copy()`、`clean_file()`；写新副本并逐字节校验 |
| `dreamav/cobra/__init__.py` | 包导出 |
| `dreamav/engines.py` | `ENGINE_ORDER` 加入 `cobra`（7 引擎，位于 receptor 与 zerosta 之间）；默认启用 |
| `dreamav/config.py` | 默认配置 `cobra.enabled=true`、`cobra.dna_path=data/cobra/dna.json`、`cobra.clean_dir=data/cobra/cleaned`、`cobra.hvm_seconds=1.8` |
| `dreamav/scan/engine.py` | ScanEngine 加载 Cobra、6.9d 区块调用、分数/判定抬升、检测名 `Cobra:<type>`、`ScanResult.cobra` |
| `dreamav/scan/verdict.py` | `ScanResult.cobra: dict \| None`，`to_dict()` 输出 `cobra` |
| `dreamav/gui_web/api.py` / `server.py` | Cobra 状态/预览/学习/删除/清毒 API 与写接口白名单 |
| `dreamav/gui_web/webui/{app.js,index.html,enhancements.js,enhancements.css}` | 引擎开关/徽标、Cobra 面板、扫描详情 Cobra 区块与清毒按钮 |
| `tests/test_cobra_engine.py` | 单元/集成测试 |

## 3. 对象类型识别（`object_id.py`）

- **内容优先**：先识别魔数与结构（PE32/PE64/.NET、ELF、Mach-O、OOXML/OOXML 宏文档、OLE2、RTF、PDF、LNK、HTML/HTA、BAT/PS1/VBS/JS/Shell/Python 脚本、ZIP/RAR/7Z/CAB/GZip、APK/DEX/Class、文本/二进制），再结合扩展名换算声明类型，扩展名与内容家族不一致时输出 `extension_mismatch`。
- **PE 静态属性**：机器架构、节区数与最高熵、高熵节区数、overlay 偏移/大小、Authenticode 证书目录、内嵌 PE。
- **感染型证据**：检查 PE overlay 区域（最多 512KB），命中内嵌 PE 时标记 `overlay_embedded_pe`；命中 ≥2 项脚本/宏 marker（`<script`、`powershell`、`wscript`、`createobject`、`autoopen`、`document_open`、`eval(`、`cmd.exe`）时标记 `overlay_script_markers`。
- **OOXML 宏属性**：列出 `vbaProject.bin` / `vbaData.xml` 等 VBA 部件，`macro_capable=true`。
- 输出 `dispatch` 计划（将运行哪些核心）与 `reasons` 证据列表。

## 4. 核心调度与判定口径（`dispatcher.py`）

`CobraEngine.analyze(data, name, macro_info=None, format_info=None, script_info=None, unpacked_info=None, hint="", hvm_runner=None)` 按对象类型调度并汇总：

| 核心 | 触发对象 | 数据来源 | 判定权重 |
| --- | --- | --- | --- |
| `object_id` | 全部 | 本地识别 | 扩展名错配、PE overlay 感染特征（内嵌 PE 或 ≥2 脚本/宏 marker）→ suspicious（0.62） |
| `macro` | 宏容器（OOXML/OLE/RTF） | 复用主扫描 `macro_info`，否则独立调用 `scan/macro.py` | 可抬升至 malicious（≥0.9）；suspicious 取宏分数 |
| `script` | 脚本 / HTA | 复用 `script_info`，否则调用 `scan/scripts.py`（带内容闸门） | 最高 suspicious（≤0.74） |
| `format` | 结构化格式（PDF/LNK/压缩包/APK/DEX/Class 等） | 复用 `format_info`，否则调用 `scan/formats.py` | malicious 抬升至 0.9；suspicious 取格式分数 |
| `hvm` | 仅 PE | 优先复用 Enzyme 的 `unpacked_info.vm_unpack`；否则在存在 `hvm_runner` 且命中强壳门槛时调用 | 候选进入 DNA 二次匹配 |
| `dna` | 全部 | 主文件与 HVM 内存候选分别匹配 | 最高 suspicious（≤0.74），不直接判 malicious |
| `repair` | OOXML 宏 / 感染 overlay PE | 只给建议，`auto_applied` 恒为 `false` | 扫描过程绝不自动应用 |

- 调度结果记录在 `dispatch`（`core/status/detail`），UI 中显示为 `object_id · 已执行`、`macro · 跳过`、`hvm · 共享` 等胶囊。
- 每个核心摘要放在 `cores`，总结果为 `{engine, version, object, dispatch, cores, verdict, score, reasons, repair}`。
- **分数口径**：宏核心 malicious ≥0.9；DNA / 脚本 / 格式与对象感染证据封顶 0.74；`clean` 时分数归零。
- `analyze_clean()` 为预览接口，不写文件。

## 5. HVM 虚拟脱壳（`hvm.py`）

- 复用 `dreamav/packers/vmunpack.py` 的 unicorn/capstone 指令级沙盘，提供 `hvm_capabilities()` 声明可用性，不改变原 Enzyme 流程。
- 强壳门槛由 `hvm_suspicion(data, hint)` 判断（壳类型/高熵节/可疑入口等）。
- ScanEngine 仅在 `self.enzyme is None` 且对象为有效 PE 时，向 Cobra 提供 `cobra_hvm_runner` 闭包：调用 `_emu_isolated(blob, "vm", ..., seconds+7.0)`，模拟时长读取 `cobra.hvm_seconds` 并限制在 0.4–4.0 秒。
- 若 Enzyme 已运行并产出 `unpacked_info.vm_unpack`，Cobra 直接复用并在摘要中标记 `reused=true`，不重复耗时模拟。
- 候选内存块归一化为可 JSON 摘要（大小/SHA-256/预览信息，不含大二进制），并交由 DNA 核心匹配。

## 6. 自适应病毒 DNA 数据库（`dna.py`）

- **片段化**：12 字节滚动哈希，每 16 个窗口抽样一次（`WINDOW=12`、`SAMPLE_MASK=0x0F`），单文件最多处理 2MB，单样本最多 4096 片段；家族保留最多 64 个样本记录。
- **聚合与复用**：家族维护片段集合与样本来源（文件名/备注/时间），支持 `learn()` 合并样本与片段、`match()` 小样本自适应 `required_hits`、`recombine()` 从多家族片段重组新家族、`remove()` 删除学习或内置家族。
- **匹配输出**：`hits`、`sample_coverage`、`family_coverage`、`jaccard`、`confidence`、`score`；分数封顶 0.74，`verdict` 最高 suspicious。
- **持久化**：默认 `data/cobra/dna.json`（相对 `PROJECT_ROOT` 解析），原子替换写；内置种子仅 `Test.EICAR`（标准 EICAR 测试串，6 片段），其余家族完全由用户手动学习。
- **API**：学习样本上限 32MB；删除家族需前端二次确认并写审计；`cobra_status()` 返回家族/片段/样本统计与 HVM/清理能力。

## 7. 宏 / 感染型病毒清除副本（`cleaner.py`）

**唯一安全不变量：所有清理只写新文件 `<stem>.cleaned<suffix>`（冲突自动加序号），原文件逐字节保持不变。**

> 2026-12-19 增补：新增纯静态 PE 感染修复（`pe_infection.py`，`repair-pe-infection` 策略），优先于 overlay 剥离；支持 5 类劫持恢复 + 毒代码清除 + 末节还原 + 6 项验证，47 个真实样本全部通过。详见 `docs/PE_INFECTION_NETWORK_20261219.md`。

- **OOXML 宏文档（`strip-ooxml-vba`）**：
  - 删除 `word/vbaProject.bin`、`word/vbaData.xml`、`word/vbaProjectSignature.bin` 等 VBA 部件；
  - 正则清理 `[Content_Types].xml` 中对应 Override 与 `*.rels` 中对应 Relationship 引用；
  - 写出后校验 ZIP 可读、宏部件消失、其余未改动部件逐字节一致；
  - 输出字段含 `preserved_entries`（保留的文档部件数）。
- **PE 感染型 overlay（`strip-overlay-copy`）**：
  - 仅当 PE 结构有效、无 Authenticode 证书目录、overlay ≥64 字节且命中「内嵌 PE」或「≥2 项脚本/宏 marker」时允许；
  - 仅写入 PE 本体（`overlay_offset` 之前字节），输出校验剥离后字节与本体 SHA-256 一致；
  - 输出字段含 `removed_bytes`（剥离的 overlay 大小）。
- **不支持**：OLE2 / RTF 等老式容器暂不冒险改写，返回 `unsupported` 原因；未命中门槛的良性 overlay 直接拒绝。
- **API**：`cobra_clean(path)` 输出到 `cobra.clean_dir`（默认 `data/cobra/cleaned`），写审计 `category="cobra", action="clean_copy"`。

## 8. 引擎注册与扫描集成

- `ENGINE_ORDER = [..., "receptor", "cobra", "zerosta"]`（7 引擎）；`DEFAULT_ENGINES` 中 `cobra` 默认启用，`role="反病毒综合引擎"`；`AVAILABLE_ENGINES` 暴露 `Cobra 反病毒引擎` 说明。
- `config.py` 默认值（未改真实 `config.json`，靠默认值合并）：

```json
"cobra": {
  "enabled": true,
  "dna_path": "data/cobra/dna.json",
  "clean_dir": "data/cobra/cleaned",
  "hvm_seconds": 1.8
}
```

- `ScanEngine`：
  - 新增 `use_cobra` 参数；显式 `engines=[...]` 时以 `"cobra" in selection` 为准；否则读 `config cobra.enabled`（默认开）；
  - `EngineRegistry.mark("cobra", ...)` 记录 version / dna_families / dna_fragments / hvm_available / cleaner_ready；未启用时 status=disabled；
  - `scan_bytes` 的 **6.9d Cobra 区块**位于格式检测链之后、截断降级之前，传入已算好的 `macro_info/format_info/script_info/unpacked_info` 与 `hint=packer_info.name`；
  - 判定抬升：Cobra malicious → 恶意 ≥0.9；suspicious 且当前 clean → 可疑，分数封顶 0.74 且不低于 suspicious_threshold；追加最多 4 条 Cobra reasons；
  - 检测命名：当 yara 未阻断且无 tree/cnn 分数、`engines["cobra"] > 0` 时，primary engine 使用 `cobra`，`build_detection_name()` 生成 `Cobra:Trojan.Generic` 等名称；
  - `ScanResult.cobra` 与 `to_dict()["cobra"]` 输出完整分析。

## 9. Web API 与写接口白名单

| API | 说明 | 写接口 |
| --- | --- | --- |
| `cobra_status()` | 引擎能力、HVM 可用性、DNA 家族/片段/样本统计、清理目录、是否接入扫描 | 否 |
| `cobra_inspect(path)` | 只读预览（≤64MB）：对象识别、调度计划、DNA 匹配、清毒是否可用 | 否 |
| `cobra_dna_learn(path, family, note)` | 手动学习样本到 DNA 家族（≤32MB），写 ops 审计 `dna_learn` | 是 |
| `cobra_dna_remove(family)` | 删除学习/内置家族，写 ops 审计 `dna_remove` | 是 |
| `cobra_clean(path)` | 生成清毒副本到 `clean_dir`，写 ops 审计 `clean_copy` | 是 |

- `server.py`：`_ALLOWED` 加入 5 个方法；`_OPS_WRITES` 加入 3 个写方法；`app.js` 的 `SESSION_WRITES` 同步加入，确保写接口会话校验一致。
- 错误路径统一返回 `{ok: False, error: "..."}`，不抛栈到前端。

## 10. WebUI

- **顶栏与引擎选择**：
  - 顶部引擎状态 pill 显示「引擎 6/7」及包含 Cobra 的标题（`#engine-pills` aria-label 改为「引擎状态」）；
  - 引擎开关 grid 新增 `#opt-cobra`（默认勾选，文案「Cobra 反病毒引擎」），三档扫描强度 `fast/deep/ultra` 均默认包含 `cobra`；
  - 引擎详情面板文案更新为七引擎并含 Cobra 说明。
- **Cobra 面板（rail 图标 + 「更多工具」入口）**：
  - 4 张能力卡：对象类型识别、HVM 虚拟脱壳、核心调度器、清除副本（就绪/状态）；
  - **对象识别与调度预览**：输入本机文件路径 → 显示对象类型/平台/置信度、判定与分数、dispatch 胶囊、HVM/DNA/清毒建议；
  - **自适应病毒 DNA 数据库**：家族/片段/样本统计、样本路径 + 家族名 + 备注学习、家族列表（含内置/已学习标签、来源样本数与备注）与二次确认删除；
  - **宏 / 感染型清除副本**：输入宏文档或可疑 overlay PE 路径 → 生成清毒副本；结果区分 OOXML（「保留 N 个文档部件并逐字节校验」）与 PE（「剥离 X 可疑 overlay · PE 本体校验通过」），均提示「原文件未改动」。
- **扫描详情抽屉 Cobra 区块**：
  - 对象类型 / 平台 / 置信度、扩展名错配警示、HVM 状态、DNA 命中家族与片段数/覆盖率、宏核心 verdict、清理建议与「生成清毒副本」按钮（`data-cobra-clean`）及状态行；
  - dispatch 胶囊 `cobra-core is-*`（已执行 / 共享 / 跳过 / 命中 / 可用 / 错误等配色）；
  - 深色主题与窄屏响应式样式（`.cobra-detail*`、`.enh-cobra*`、`.cobra-core is-*`），修复了表单输入与家族卡片同名样式冲突导致的卡片异常高度。

## 11. 测试与验收

### 11.1 自动化测试

新增 `tests/test_cobra_engine.py` 覆盖：

- 对象识别与扩展名错配、PE overlay/内嵌 PE/脚本特征、OOXML VBA 部件；
- DNA 学习/变体匹配/无关样本不匹配/内置 EICAR/持久化/删除/参数校验、多家族 `recombine`；
- dispatcher 宏判定 + repair 提示（不自动应用）+ DNA 最高 suspicious；HVM 复用 Enzyme 与 runner 候选二次 DNA 匹配；
- OOXML 清毒保留正文/样式/媒体逐字节一致，清理后再次清理失败；PE overlay 清毒、良性 overlay 拒绝、RTF unsupported；
- 引擎注册 7 引擎、`ScanEngine(engines=["cobra"])` 扫描 EICAR → suspicious 且检测名 `Cobra:`、PowerShell 下载执行 → suspicious、感染 overlay PE → suspicious、纯文本 clean；关闭 Cobra 时 registry=disabled 且 `result.cobra is None`；
- `WebApi` 沙箱内 status / learn / inspect / clean / remove 与错误路径；测试不写真实 `data/cobra`。

执行结果（2026-12-19）：

- `pytest tests/test_cobra_engine.py tests/test_engine_selection.py tests/test_engine_status.py -q` → **16 passed in 18.86s**
- 回归：`tests/test_engine.py tests/test_nonpe_formats.py tests/test_scripts_nonpe_guard.py tests/test_receptor_evidence_only.py tests/test_ops_enhancements.py` → **59 passed in 16.43s**（仅 oletools/pyparsing 的弃用警告）
- 语法检查：`node --check app.js`、`node --check enhancements.js`、`python -m compileall` 通过。

### 11.2 无头 Edge 端到端验收（独立沙箱）

验收脚本在隔离 `DREAMAV_ROOT`（`%LOCALAPPDATA%\Temp\dreamav_ui_ops_root2`）中运行，未触碰真实隔离区/信任库/系统启动项/Cobra 数据，流程全部 PASS、**0 个未捕获 JS 错误**：

1. 顶栏 7 引擎、Cobra 已加载且 `#opt-cobra` 默认勾选；
2. 打开 Cobra 面板：4 能力卡、内置 `Test.EICAR` 家族与统计正确；
3. 对象识别预览：`report.docm` 识别为 OOXML 宏文档，显示清毒可用；`family_sample.bin` 命中已学习 DNA 家族；
4. DNA 学习 `Trojan.UI.Demo` → 家族列表与统计更新 → 删除需确认弹窗 → 删除后列表刷新；
5. 面板生成 `report.cleaned.docm`：ZIP 可读、`vbaProject.bin` 消失、`word/document.xml` 保留，原文件未改动；
6. 仅勾选 Cobra 扫描 4 个样本（EICAR / docm / PowerShell 下载执行脚本 / 感染 overlay .NET PE）：
   - EICAR → **可疑 0.74**，检测名 `Cobra:Trojan.Generic`，DNA 命中 `Test.EICAR`；
   - PowerShell dropper → **可疑 0.4686**，脚本核心命中 `ps_download / ps_iex / hidden_execution / ps_hidden`；
   - 感染 overlay .NET PE → **可疑 0.62**，对象识别命中 5 项脚本/宏特征，提供「剥离感染 overlay 并生成干净副本」；
   - 宏文档（无效 VBA 占位）→ 安全 0，但对象类型识别与清毒副本仍可用；
7. 扫描详情抽屉：EICAR / PS / 感染 PE 均显示 Cobra 区块；在 PE 详情点击「生成清毒副本」→ 生成 `infected.cleaned.exe`，字节等同于原 PE 本体（overlay 已剥离），源文件未变；
8. 深色主题面板截图、全流程 JS 错误为 `[]`。

验收截图（`data/reports/ui_cobra_shots/`，14 张）：

- `cobra_00_topbar_engines.png`：顶栏 7 引擎与 Cobra 状态
- `cobra_01_panel.png`：Cobra 面板总览（能力卡 / DNA / 清除副本）
- `cobra_02_inspect_macro.png`：OOXML 宏文档识别预览与调度胶囊
- `cobra_03_dna_learn.png`：DNA 学习成功与家族列表
- `cobra_04_inspect_dna.png`：样本命中已学习 DNA 家族
- `cobra_05_clean_macro.png`：生成宏文档清毒副本（Toast 提示原文件未改动）
- `cobra_06_delete_confirm.png`：删除 DNA 家族二次确认
- `cobra_07_family_removed.png`：删除后家族列表刷新
- `cobra_08_scan_results.png`：仅 Cobra 引擎扫描结果（3 可疑 / 1 安全）
- `cobra_09_detail_eicar.png`：EICAR 详情 Cobra 区块（DNA 命中 `Test.EICAR`）
- `cobra_10_detail_ps.png`：PowerShell 脚本详情（对象识别 + 脚本核心）
- `cobra_11_detail_infected_pe.png`：感染 overlay PE 详情（修复建议 + 清毒按钮）
- `cobra_12_detail_pe_cleaned.png`：PE 详情生成清毒副本完成
- `cobra_13_panel_dark.png`：深色主题 Cobra 面板

## 12. 限制与安全说明

- **清理只产出副本**：不提供、也不会自动执行原文件改写；OLE2 / RTF 老式容器清毒返回 unsupported；非门槛 overlay 拒绝清理。
- **HVM 有界、非全量**：仅对命中强壳门槛的 PE 且在无 Enzyme 结果时由 Cobra 独立调用；默认时长 1.8 秒（限制 0.4–4.0 秒）；Enzyme 已启用时复用其结果，避免重复模拟。
- **DNA 判定保守**：DNA 匹配最高 `suspicious`（分数封顶 0.74），不会单独把样本判为 malicious；内置种子仅 EICAR 测试串，其余家族由用户手动学习并写审计。
- **无真实数据副作用**：自动化测试与 UI 验收均在独立沙箱目录执行；真实 `data/cobra/` 目录未创建，真实 `config.json` 未改动（默认配置由代码合并）。
- **引擎选择**：未显式选择引擎时由 `cobra.enabled`（默认 true）决定；显式 `engines=[...]` 时仅当包含 `"cobra"` 才启用。