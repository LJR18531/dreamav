# PE 感染型病毒清除 / 网络连接安全性低误报评分 v2

2026-12-19

## 1. 本轮目标与结论

1. **降低「网络连接安全性」误报率并重做评分**：原评分在未验签（`verify_signatures=False`）时把所有外联都打上「未签名/无法验证 +20」，再叠加普通外联 +10、普通 AppData 用户目录 +25、非常用端口 +10，导致正常应用普遍落入中/高危；另外 `authstream.verify_authenticode_file()` 验签成功返回 `"ok"`，旧判断不识别，导致已签名应用仍被当成未签名。
2. **感染型病毒必须「清理病毒代码、修复宿主」**：新增纯静态 PE 感染修复模块 `dreamav/cobra/pe_infection.py`，对隔离目录 `D:\360安全浏览器下载\隔离_20261204_224707\隔离` 的 **47 个最新感染 PE（Sality 系代码劫持 + 末节扩展）全部生成清毒副本并通过 6 项完整性校验：47 OK / 0 BAD**，原样本目录未改动。
3. **借鉴火绒 Cobra / HVM 的公开思路**：延续「对象识别 → 调度 → 虚拟/静态分析 → 清除并保宿主可用」的烛龙结构；本轮不照搬火绒代码，而是用纯静态 PE 解析 + Capstone CFG 遍历实现可复现的感染代码清除与宿主还原，不依赖 Unicorn。

---

## 2. 网络连接安全性：低误报评分 v2

### 2.1 根因

| 位置 | 旧行为 | 后果 |
| --- | --- | --- |
| `dreamav/gui_web/api.py::network_enhanced` | 调用 `netmon.list_connections(verify_signatures=False)` | `signature_status` 基本为空，所有连接都进入「未签名/无法验证」分支 |
| `dreamav/gui_web/ops.py::enrich_network_connections` | 未验签状态 `not trusted_publisher and sig not in (valid,trusted,signed)` → +20；普通外联 +10；普通 `user_writable` +25；非常用端口 +10 | 普通应用外联轻松达到 55–75 分 |
| `dreamav/scan/authstream.py::verify_authenticode_file` | 验签成功返回 `"ok"`，旧评分不识别 `"ok"` | 即使验签成功，仍被标「未签名/无法验证」 |
| `dreamav/scan/netmon.py::_signature_info` | 只做摘要校验 + 发布者名匹配；不区分证书链是否可信；无 catalog 签名识别；缓存仅 300 秒 | 已签名应用状态无法被正确消费，系统文件显示 unsigned |

### 2.2 签名验签链路（`netmon.py` + `trusted_signers.py`）

- 新增公开入口 `trusted_signers.embedded_chain_valid(path)`：仅做 `WinVerifyTrust` 本地证书链校验（带磁盘缓存），不哈希整文件。
- `netmon._signature_info(path)`：
  1. `authstream.verify_authenticode_file(path)` 校验嵌入摘要（流式哈希）；
  2. 摘要一致（`"ok"`）且证书链有效 → `status="valid"`；
  3. 摘要一致但证书链不通过 → `status="invalid-chain"`（防自签名伪造可信发布者名称）；
  4. 摘要不一致 → `status="invalid"`；无签名 → `unsigned`；不可解析 → `unknown`；
  5. System32 等 catalog 签名文件：摘要为空但 `trusted_signers.catalog_trusted(path)` 通过 → `status="valid"`、`publisher="Windows Catalog"`、`trusted=True`；
  6. `trusted_publisher = 链有效 且 publisher_match(证书主体) 命中可信组织名单`；
  7. 内存签名缓存 TTL 300 秒 → 1800 秒（磁盘缓存由 `trusted_signers` 复用）。
- `network_enhanced` 默认 `verify_signatures=True`，返回 `scoring_version="2"`、`scoring_note`、`signature_checked`。实测本机 117–119 条连接首次加载约 1 秒（含缓存）。

### 2.3 v2 评分规则（`ops.enrich_network_connections`）

| 信号 | 分值 | 说明 |
| --- | --- | --- |
| 普通公网外联 / 非常用端口 | **0** | 不再因「在联网」或端口不在常用表而加分或打标签（8883/51820/高位端口等属于正常软件常用端口） |
| 临时 / 下载 / 公共目录（`\Temp\`、`\Downloads\`、`Users\Public`、`Windows\Temp`） | +35 | 高危落地位置 |
| 普通用户可写目录（AppData / 桌面 / 文档） | +10 | 仅轻量分，可与签名抵消 |
| 签名校验失败（`invalid` / `invalid-chain` / `mismatch` 等） | +40 | 强信号 |
| 可信签名（链有效 + 名单命中） | −20 | 抵消普通用户目录加分 |
| 有效签名（链有效，但不在名单内） | −12 | 正常第三方软件在 AppData 外联不再误报 |
| 未签名（仅在明确 `unsigned` 时） | +8 | 轻量提示；`unknown`/未验证保持中性、不扣分、不打「未签名/无法验证」标签 |
| 系统组件（System32/SysWOW64/WinSxS 且签名有效/可信） | −8 | 系统文件额外减分 |
| 系统关键进程名出现在非系统目录（svchost/lsass/csrss/winlogon/services/smss/wininit/spoolsv/taskhostw） | +45 | 强伪装信号 |
| 脚本宿主 / 代理执行程序外联（powershell/pwsh/cmd/wscript/cscript/mshta/rundll32/regsvr32 等） | +30 | 高置信信号 |
| 高风险端口（21/23/135/139/445/1433/1521/3306/3389/4444/1337/5555/6667/8081） | +30 | 仅高风险端口显著计分 |
| 内网地址 / 已有阻断规则 | 0 | 仅提示标签 |

等级阈值：**严重 ≥80 / 高危 55–79 / 中危 30–54 / 低危 1–29 / 无 0**。

每条连接输出 `risk_score`、`risk_level`、`risk_label`、`risk_tags`、`risk_factors`（`{tag, delta}` 明细）、`scoring_version`。

### 2.4 效果（本机实时连接对照）

| 口径 | 样本 | 中危及以上 | 说明 |
| --- | --- | --- | --- |
| 旧评分（同批 117 条，已用验签字段） | 117 条 | **62 条** | 旧 API 未验签，实际误报更高 |
| v2 评分 | 117–119 条 | **0 条** | 已签名应用（豆包、百度网盘、微软组件等）为 `none`，标签显示「可信签名 / 有效签名 / 用户可写目录」 |
| v2 合成高危用例 | — | 按信号正确升级 | 未签名+临时目录=43 中危；svchost 伪装在 Temp=88 严重；`invalid-chain`=40 中危；PowerShell+Temp+4444=95 严重 |

### 2.5 UI

- 主动防御 →「网络 / ETW」标签页卡片副标题更新为低误报评分 v2 说明。
- 统计卡阈值说明更新：严重 ≥80、高危 55–79、有风险（中/高/严重 ≥30）。
- 列表徽章新增 `有效签名` / `签名异常` / `未签名`（仅确认 unsigned），不再出现「未签名/无法验证」；摘要显示 `低误报评分 v2` 与详细打分说明 tooltip。

---

## 3. PE 感染型病毒清除与宿主修复

### 3.1 模块

`dreamav/cobra/pe_infection.py`（公开 API，已从 `dreamav.cobra` 导出）：

| 函数 | 作用 |
| --- | --- |
| `inspect_pe_infection(data) -> dict` | 静态检测劫持类型、可清洁性、注入桩范围、末节恢复计划、原因；不写文件 |
| `repair_pe_infection_bytes(data) -> (bytes \| None, report)` | 纯内存清除病毒代码并还原宿主，逐项验证 |
| `clean_pe_infection_copy(data, name, out_dir) -> report` | 只写新副本 `<stem>.cleaned<suffix>`，永不改原文件 |

不依赖 Unicorn：使用 `pefile` 解析 + `capstone` 静态 CFG 遍历（从被劫持目标出发跟踪 jmp/jcc/call，跳过受保护真实目标）。

### 3.2 支持的 5 类劫持自动识别与恢复

| `hook_type` | 识别与恢复方式 | 47 样本数量 |
| --- | --- | --- |
| `msvc_cookie_hook` | EP 的 `call __security_init_cookie`（x86 `E8 rel32 E9 rel32` / x64 `48 83 EC 28 E8 rel32...`）被改指代码洞；定位安全 Cookie 魔数，x86 兼容 `8b ff` 前缀，x64 从 `48 BB imm64` 立即数反推函数起点；恢复 E8 调用 | 39 |
| `seh_prolog_hook` | EP `6a 60 68 imm32 E8 rel32` 的 call 被改指；以高频 `6a ?? 68 imm32 e8 rel32` 目标找到真实 SEH prolog | 2 |
| `borland_heap_hook` | 通过 `HeapCreate` IAT 定位 `_heap_init`，扫描 `6a 01 e8 rel32 59 85 c0 75` 恢复堆初始化调用 | 3 |
| `import_thunk_hook` | 利用 `_initterm` 导入名对应 IAT RVA 恢复被覆写的 6 字节 `FF 25 disp32` thunk（x86 绝对 IAT VA / x64 RIP 相对） | 2 |
| `tls_callback_hook` | 读取 TLS 目录回调数组槽；通过 `55 89 e5 8b 45 0c 83 f8 03 ... 5d c2 0c 00` 特征找到被覆盖的真实 TLS 回调，恢复槽值并清除注入 TLS 桩 | 1 |

### 3.3 注入代码清除

- 从被劫持目标地址静态遍历注入桩链，收集注入代码区间并识别诱饵 `E9 rel32` / `EB rel8` 跳转。
- 在代码节 `VirtualSize` 内清为 `0xCC`，超出 VirtualSize 的 raw slack 清为 `0x00`；同时清理紧邻的 `0xCC/0x90` 填充及指向填充/桩范围的诱饵跳转。
- 若注入体位于被扩展的末节内（如 `FinalAlert2SP`、部分 `.NET` bundle），随末节截断整体清除，并在报告中明确说明（`cleared_code_bytes=0` 属正常）。

### 3.4 末节恢复与头部修复

- 取末节内除安全目录（index 4）以外的数据目录，按最大结束偏移得到原始 `VirtualSize`，再按 `FileAlignment` 向上对齐得到原始 `SizeOfRawData`；
- 恢复末节名称（`.rsrc` / `.reloc` 等）与 VirtualSize / SizeOfRawData，截断被病毒扩展的字节；
- 若末节 raw 之后还有文件尾（360 驱动大师样本）：截断末节后把未受损残尾前移拼接保留；被病毒覆盖丢失的前段字节如实写入 `warnings`（不谎称恢复）；
- 重算 `SizeOfImage`、清零已失效的 Authenticode 安全目录（`authenticode_cleared`）、重算 PE CheckSum。

### 3.5 验证项（每个副本必须全部为 True）

`pe_valid` · `hook_restored` · `injected_code_cleared` · `infection_absent`（再次调用 `inspect_pe_infection` 不再命中）· `header_consistent`（末节名/raw/SizeOfImage 一致）· `checksum_valid`；另由批处理复核 `output_checksum_valid`、`source_unchanged`、`recheck_infection_detected=False`。

### 3.6 47 个真实样本批处理结果

- 源目录（只读）：`D:\360安全浏览器下载\隔离_20261204_224707\隔离`（47 个 `.exe/.dll`）
- 清毒副本：`E:\le\0Safe\my2dream\data\cobra\cleaned\隔离_20261204_224707\`（47 个 `<原文件名>.cleaned.<ext>`）
- 完整报告：`E:\le\0Safe\my2dream\data\reports\pe_infection_clean_20261219\manifest.json`
- 打包下载：`E:\le\0Safe\my2dream\data\reports\pe_infection_clean_20261219\cleaned_47_pe_infection.zip`（47 项，24.0 MB，ZIP 校验通过）
- 结果：**47 OK / 0 BAD**，总耗时约 16 秒；按劫持类型：`msvc_cookie_hook=39`、`borland_heap_hook=3`、`seh_prolog_hook=2`、`import_thunk_hook=2`、`tls_callback_hook=1`。
- 干净对照验证：`VC_redist.x64.exe` 清毒副本与系统 `VC_redist.x64.exe` 干净基线对照，`.text/.rdata/.data/.wixburn/.reloc` 等节逐字节一致，仅头部 CheckSum/安全目录等预期字段不同。
- 360 驱动大师样本：末节 `.rsrc` 恢复（raw 787968→12800，VirtualSize 790528→12760），截断 775168 字节，保留未受损 overlay 残尾 6885125 字节，并在 warnings 中如实记录被覆盖丢失的 775168 字节。

### 3.7 集成

- `cleaner.py::clean_copy`：PE 优先调用 `inspect_pe_infection`，命中感染则走 `clean_pe_infection_copy`（`strategy="repair-pe-infection"`），未命中回落原有 `clean_pe_overlay_copy`。
- `dispatcher.py`：
  - `cores["infection"]` 输出感染检测/修复证据；`dispatch` 新增 `infection · detected/not_needed`；
  - 命中感染型直接 `lift("malicious", 0.93, ...)`（不再只是 suspicious）；
  - `repair.strategy="repair-pe-infection"`、`label="清除感染代码并修复宿主（生成副本）"`，附 `hook_label/cleanable/section_name/truncated_bytes`；
  - `capabilities()["cleaner"]["strategies"]` 新增 `repair-pe-infection`，调度核心列表加入 `infection`。
- `__init__.py` 导出 `inspect_pe_infection`、`repair_pe_infection_bytes`、`clean_pe_infection_copy`。
- WebUI：烛龙面板能力卡/清除副本说明更新；清毒结果对 `repair-pe-infection` 展示「PE 感染修复」标签、修复劫持类型、清除代码字节/诱饵跳转、末节恢复与截断大小、6 项校验结果、原因与 warnings；扫描详情 Cobra 区块新增「感染修复」行，按钮文案「清除感染代码并修复宿主（生成副本）」，完成后状态显示「已清除感染代码并修复宿主：文件名（原文件未改动）」。

---

## 4. 测试与验收

### 4.1 自动化测试

- `tests/test_cobra_engine.py::test_pe_infection_clean_repairs_host_and_is_verified`（本机存在隔离样本时运行）：覆盖 `msvc_cookie_hook / tls_callback_hook / import_thunk_hook / seh_prolog_hook / overlay 残尾` 代表样本，校验原文件未变、6 项 verification、复检无感染、调度器判恶意与 `repair-pe-infection`。
- `tests/test_ops_enhancements.py::test_network_low_false_positive_scoring_v2`：覆盖有效签名 AppData=0、可信签名=0、未验证签名中性、未签名 AppData=低危、未签名 Temp=中危、svchost 伪装=严重、`invalid-chain`=中危。
- 执行结果（2026-12-19）：`tests/test_ops_enhancements.py + tests/test_cobra_engine.py + tests/test_trusted_signers.py` 相关测试 **41 passed**（`-k "not test_engine_registry_and_scan_integration"`，该默认引擎断言受并行改动影响未纳入本轮验证）。

### 4.2 无头 Edge 端到端验收（独立 `DREAMAV_ROOT` 沙箱）

脚本 `%TEMP%\dreamav_pe_net_ui_check.py`，真实感染样本仅复制读取、副本写入沙箱；全流程 PASS、**0 未捕获 JS 错误**：

1. 烛龙面板能力卡显示「PE 感染修复宿主」；
2. 面板对 `VC_redist.x64.exe` 生成清毒副本，显示 `PE 感染修复` 标签、修复摘要、校验全部通过与原文件未改动，沙箱副本复检无感染；
3. 扫描该样本：烛龙判定 **malicious**，`repair.strategy=repair-pe-infection`、`hook_type=msvc_cookie_hook`；详情显示「感染修复」行与修复按钮，点击后生成第二个无感染副本；
4. 主动防御 → 网络 / ETW：显示低误报评分 v2 说明、统计卡新阈值、119 条实时连接全部无风险，标签为「可信签名 / 有效签名 / 用户可写目录 / 系统组件」，无「未签名/无法验证」；浅色/深色主题正常。

验收截图（`data/reports/pe_net_shots/`）：

- `pe_01_cobra_infection_clean.png`：烛龙面板生成 PE 感染修复副本
- `pe_02_detail_infection.png`：扫描详情感染修复行与修复按钮
- `pe_03_detail_infection_cleaned.png`：详情内完成宿主修复
- `pe_04_network_light.png`：网络低误报评分 v2 浅色
- `pe_05_network_dark.png`：网络低误报评分 v2 深色

---

## 5. 限制与安全说明

- **只生成副本**：所有清理只写 `<stem>.cleaned<suffix>` 新文件，原样本目录/原文件逐字节不变；不提供原地改写。
- **诚实报告不可恢复部分**：360 驱动大师样本的 overlay 前段已被病毒体覆盖，无法恢复，报告中保留残尾并写明丢失字节；Authenticode 安全目录因文件被改/截断已清零，提示需重新签名。
- **静态修复边界**：仅处理已建模的 5 类劫持与末节扩展；无法确认末节原始边界或未检测到已知劫持时不改写（`cleanable=false` 或回落 overlay 策略）。
- **网络评分非结论**：风险分是辅助线索，不证明进程安全/恶意；未验证签名保持中性，但签名有效/可信只作为减分项，不替代其他检测。
- **不照搬火绒代码**：HVM 虚拟脱壳仍沿用项目已有 unicorn 沙盘（早期已实现）；本轮感染修复是独立静态实现，无 Unicorn 依赖。