# 开源 YARA 规则接入（2026-12-31）

## 结论

已从 GitHub 筛选并接入 **2 个 MIT 许可、可再分发、可编译通过** 的开源 YARA 规则包到 DreamAV 现有 `YaraEngine` 扫描链路：

| 规则包 | 上游仓库 | 固定 commit | 许可证 | 严重度策略 | 规则/文件 | 体积 |
|---|---|---|---|---|---|---|
| `mit_reversinglabs` | https://github.com/reversinglabs/reversinglabs-yara-rules | `e0a0be54aa1e11ccfd6854e4f19e9476f328fd84` | MIT | 默认 `high`；`Win32_PUA_Domaiq` 覆盖为 `medium` | 309 / 309 | 2,781,080 B |
| `mit_bartblaze` | https://github.com/bartblaze/Yara-rules | `f7ef33949d1dba0c35bbf52ca45aa9ce3ddb6f72` | MIT | 默认 `medium`（证据，不单独硬阻断） | 147 / 113 | 174,760 B |
| **合计** | — | — | — | — | **456 / 422** | **2,955,840 B（约 2.89 MB）** |

规则文件与清单落地在 `data/rules/oss/`（仓库 `.gitignore` 忽略 `/data/`，属于随打包脚本进入发布包的第三方规则资产）。每个包目录都保留上游 `LICENSE` 原始副本，并带侧车清单 `dreamav_pack.json`；`data/rules/oss/index.json` 汇总来源、commit、许可证 SHA256、逐文件 SHA256、排除原因与缺省严重度。

## 许可证与候选筛选

| 候选仓库 | 许可证 / 活跃度 | 处理 | 原因 |
|---|---|---|---|
| `reversinglabs/reversinglabs-yara-rules` | MIT；962 stars；2025-11 更新 | **接入** | 厂商声明面向海量二进制测试、目标零误报；309 条恶意规则（勒索/后门/木马/窃密/病毒/漏洞利用等）逐个与合并编译通过 |
| `bartblaze/Yara-rules` | MIT；396 stars；2026-12-27 更新 | **接入（medium）** | 活跃维护、147 条覆盖 APT/犯罪软件/勒索/通用/黑客工具；含少量宽泛启发式与 TOOL 规则，因此只作 medium 证据，不参加硬阻断 |
| `intezer/yara-rules` | MIT；131 stars；2026-11 更新 | 不默认接入 | `RussianAPT.yar`（794KB/117 条）单文件编译约 8s、合并约 13s；移除后剩余 32 条仍使引擎启动额外增加约 3.5s，性价比不足；规则仍可由用户自行放入 `data/rules_external` |
| `airbnb/binaryalert` | Apache-2.0；1453 stars | 不接入 | 81 个规则文件中有 5 个在 `yara-python 4.5.4` 下因 `MachO` 模块不可用/未定义规则编译失败；hacktools 规则误报风险偏高 |
| `Yara-Rules/rules` | GPL-2.0 | 不接入 | Copyleft，不并入宽松许可产品 |
| `Neo23x0/signature-base` | Detection Rule License 1.1（非 OSI） | 不接入 | 许可限制不适合默认随产品分发 |
| `elastic/protections-artifacts` | Elastic License 2.0（source-available） | 不接入 | 非 OSI 开源许可 |
| `StrangerealIntel/DailyIOC`、`anyrun/YARA` | 无许可证 | 不接入 | 缺少明确再分发授权 |

### 关键降噪决策

- **排除 `certificate/blocklist.yara`**：ReversingLabs 该文件包含 931 条 `category=INFO` 的证书黑名单规则（注释明确说明 YARA 不做完整证书链校验，可能命中合法签名文件/证书），不是恶意文件规则，不接入默认文件扫描。
- **PUA / INFO / TOOL 降级**：同步工具按上游 meta 自动把 `tc_detection_type=PUA` 或 `category in (INFO, TOOL)` 的规则写入 `rule_severity = medium` 覆盖（当前实际命中 `Win32_PUA_Domaiq: medium`），即使原规则带 `malicious` 标签也不会硬阻断。
- **外部规则仍走模型共识**：`ScanEngine` 的 YARA 硬阻断默认要求 `require_model_agreement=true` 且模型共识，`high_precision_rules` 未加入任何第三方规则；因此即使 ReversingLabs 标为 `high`，也只有在模型同意且满足有效 PE/签名/安装器上下文规则时才硬阻断，避免仅凭第三方规则单点误报。

## 接入实现

### 1. 同步/校验工具 `tools/sync_open_source_yara.py`

白名单只包含经过验证的 MIT / BSD-2-Clause / BSD-3-Clause / Apache-2.0 来源；支持按路径白名单（`include_paths` / `include_globs`）只取具名规则或子目录，许可证文件可位于子目录（`license_file`），并在清单记录选择范围与排除原因；每次同步执行：

1. 按 `PACK_SPECS` 固定 commit 拉取（`git clone --no-checkout --depth 1` + checkout 固定 commit，不跟随分支漂移）；
2. 校验上游 `LICENSE` 含 MIT 授权条款标记，并原样复制 `LICENSE` 到规则包目录；
3. 对每个文件编译校验 + 包内合并编译校验，失败直接抛错，不安装半成品；
4. 检查规则文件 stem 与 `data/rules`、`data/rules_external`、`E:\le\rules` 冲突（`YaraEngine` 用文件 stem 作为 namespace，重名会静默覆盖，因此硬失败）；
5. 规则正文**原样复制**，不改第三方规则内容；生成 `dreamav_pack.json` 清单（来源 URL、commit、许可证 SHA256、逐文件大小/SHA256/规则数、排除列表、`default_severity`、`rule_severity` 覆盖）；
6. 所有包先在同一临时目录构建并跨包合并编译，通过后逐包原子替换；任一环节失败不会破坏已有安装；
7. `--prune` 仅清理不在当前白名单中的旧包目录；`--check` 只读核对清单、许可证、文件哈希、规则文件集合、跨包合并编译。

常用命令（项目根目录）：

```powershell
.venv\Scripts\python.exe tools\sync_open_source_yara.py --sync
.venv\Scripts\python.exe tools\sync_open_source_yara.py --sync --prune
.venv\Scripts\python.exe tools\sync_open_source_yara.py --check
# 离线或复用本地克隆：
.venv\Scripts\python.exe tools\sync_open_source_yara.py --sync --prune --source-dir mit_reversinglabs=D:\cache\reversinglabs-yara-rules --source-dir mit_bartblaze=D:\cache\bartblaze-Yara-rules
```

### 2. `YaraEngine` 侧车策略（`dreamav/rules/yara_engine.py`）

- 新增 `dreamav_pack.json` 读取：自动发现规则目录内的包清单，按文件 stem namespace 应用 `default_severity` 与 `rule_severity`；
- 严重度优先级：规则显式 `meta.severity` > 规则包 `rule_severity` 覆盖 > 既有标签映射（`malware/ransomware/backdoor` → high）> 规则包 `default_severity` > `medium`；
- 坏清单只记录 `load_errors` 并忽略该包策略，不影响规则编译与普通扫描；`describe()["pack_policies"]` 可查看加载的包策略；
- 规则计数正则支持 `rule NAME : tag1 tag2 {` 写法（修复杂带标签第三方规则计数偏少；MZ 门控分型仍对带标签文件 fail-open，不改变既有判定）。

### 3. 打包与部署

- `packaging/dreamav.spec` 原本已整目录复制 `data/rules`，`data/rules/oss` 自动随主包进入发布包；
- `packaging/dreamav_brewtotal_scanonly.spec` 新增显式复制 `data/rules/oss`；
- `packaging/deploy.ps1` 部署前清理目标机托管的 `data\rules\oss` 再覆盖，确保旧规则不残留；用户自定义规则仍在 `data\rules_external`，部署时继续保留。

## 实测验证

- `tools/sync_open_source_yara.py --check`：2 个包 / 422 个文件校验通过（MIT 许可证原件、逐文件 SHA256、跨包合并编译全部通过）。
- `YaraEngine` 加载全部规则目录（本地规则 + `data/rules/oss`）：
  - 规则文件 432 个、规则 511 条、`load_errors=[]`；
  - 加载耗时约 1.3–1.8s（接入前本地规则约 0.06–0.09s，属于一次性编译开销）；
  - 包策略：`mit_reversinglabs` 309 文件 / default high / `Win32_PUA_Domaiq: medium`；`mit_bartblaze` 113 文件 / default medium。
- 良性冒烟（仅 OSS 命中统计）：
  - `C:\Windows\System32` 前 50 个 exe/dll：OSS 规则 **0 命中**；
  - `data/dataset/test/white` 前 100 个白样本（实际扫描 99 个，≤20MB）：OSS 规则 **0 命中**、0 异常。
- 测试：`tests/test_open_source_yara.py`、`tests/test_yara_rules_optimized.py`、`tests/test_dreamav_yara_rules.py`、`tests/test_rules_packs.py`、`tests/test_rules_audit.py` 共 **23 passed**。

## 更新与清理流程

1. 上游更新时：确认候选仓库许可证/条款未变化，修改 `tools/sync_open_source_yara.py` 中 `PACK_SPECS` 的 `commit`（以及必要的 `exclude_paths` / 降级规则），运行 `--sync --prune`；
2. 运行 `--check` 确认哈希/许可证/编译；再跑 YARA 相关 pytest 与良性冒烟；
3. 同步工具默认失败即不落盘；旧包目录仅在显式 `--prune` 时清理；单包内不再存在的旧文件通过整目录原子替换自动清除；
4. `data/rules/oss` 与 `data/` 不进入 git 提交；构建发布包前必须执行一次 `--sync` 生成规则目录，打包脚本会带入 `data/rules/oss`。

---

## 第二轮扩展（2027-01-01）：7 个新来源 / 230 条新规则 / 全量白样本 0 命中

### 1. 新增开源规则包（全部固定 commit，许可原件随包保存）

| 包名 | 来源 | 许可 | commit | 规则 / 文件 | 体积 |
|---|---|---|---|---:|---:|
| `bsd2_mandiant` | [mandiant/red_team_tool_countermeasures](https://github.com/mandiant/red_team_tool_countermeasures) | BSD-2-Clause | `3561b71724db` | 156 / 156 | 216.8 KB |
| `mit_100days2025` | [100DaysofYARA/2025](https://github.com/100DaysofYARA/2025) | MIT | `85e4334287f0` | 13 / 10 | 19.3 KB |
| `apache2_airbnb` | [airbnb/binaryalert](https://github.com/airbnb/binaryalert) | Apache-2.0 | `f979bcfc295a` | 26 / 26 | 19.4 KB |
| `mit_godaddy` | [godaddy/yara-rules](https://github.com/godaddy/yara-rules) | MIT | `08995c96ae01` | 16 / 8 | 8.8 KB |
| `mit_stairwell` | [stairwell-inc/threat-research](https://github.com/stairwell-inc/threat-research) | MIT | `e5d0aa858575` | 3 / 1 | 2.3 KB |
| `bsd3_tenable` | [tenable/yara-rules](https://github.com/tenable/yara-rules) | BSD-3-Clause | `e7e0a8947c3a` | 12 / 9 | 6.6 KB |
| `mit_telekom_icedid` | [telekom-security/malware_analysis](https://github.com/telekom-security/malware_analysis)（仅 `icedid/`） | MIT | `755efb66586f` | 4 / 1 | 2.7 KB |

- 新增 **7 包 / 230 条规则 / 211 个文件 / 282,602 字节**；全部 `default_severity=medium`，不进入硬阻断，原规则正文未修改。
- 累计 `data/rules/oss`：**9 包 / 682 条规则 / 629 个文件 / 3,227,451 字节**（`index.json` 合并编译通过、0 重复规则名）。
- 许可文本落盘：`data/rules/oss/<pack>/LICENSE`（Mandiant 原件为 `LICENSE.txt`，GoDaddy/Tenable 为 `LICENSE.md`，Telekom 为 `icedid/LICENSE`），清单记录源文件相对路径与 SHA-256。

### 2. 选择与排除策略（不引入噪声规则）

- **Mandiant**：只取 `rules/*/production/yara/*.yar`（156 条），不取 `supplemental` 实验/狩猎规则；90 条 APT、Loader、CredTheft、Trojan、Dropper 等家族规则 + HackTool/Builder 规则（medium，不硬阻断）。
- **100DaysYARA 2025**：24 个原始文件只选 10 个（13 条），只取明确具名家族/Webshell；排除 `ProgramLanguage_*`、`INFO_*`、`SUSP_*`、TTP 与损坏文件。`intelcorgi/Day_20_qbit_stealer.yara` 虽可编译，但其中 `HUNT_QBIT_STEALER_DEV` 用 `any of` 匹配 4 个短 dev 标识，全量白样本误命中 4 条，故整文件不纳入。
- **Airbnb**：只取 `rules/public/malware`（26 条，不取 `hacktool`）；两条 macOS 规则依赖当前 yara-python 4.5.4 未启用的 MachO 模块，无法编译，显式排除。
- **GoDaddy**：只取 8 个具名家族文件（16 条）；不取 `packers/`（正常加壳软件会命中）、`features/`、`utility/`、`example`/`template`，其余文件依赖旧版 YARA 宏/外部 include 无法单独编译。
- **Stairwell**：只取 `whispergate/WhiteBlackCrypt.yara`（3 条）；`cerebro-string-mutations/Methodology_*` 是方法演示通用样本规则，不纳入默认扫描。
- **Tenable**：不取 `generic/elf_format.yar`（任意 ELF 结构异常/通用特征噪声大），接入 malware + webshell 共 12 条。
- **Telekom**：仅 `icedid/` 子目录带明确 MIT LICENSE，其余家族许可不明不纳入；`icedid_20210507.yar` 4 条。
- **未采用候选**：`100days2024`（294 文件 1,449 条原始规则，仅合并编译约 2s，含大量 hunting/TTP/INFO，启动成本与噪声不划算）；`Intezer/yara-rules`（此前已因约 3.5s 启动开销排除）；GPLv2 `Yara-Rules/rules` 仍只作结构参考，未导入任何规则。
- **同步工具增强**：`license_file`（子目录许可）、`include_paths` / `include_globs`（路径白名单，缺失条目硬失败）、`exclude_reasons`（逐条排除原因写入清单）、清单 `selection` 字段；新增单测覆盖。

### 3. 全量白样本误报复验与清理（30,157 条）

用真实 `YaraEngine` 对 `val/white` 15,250 + `test/white` 14,907 共 **30,157** 条做 OSS 全量扫描：

- 初次扫描（新包刚接入、尚未排除噪声）：29 条白样本命中 5 条规则：
  - 旧 bartblaze 包 4 条：`Avaddon` 命中 12 条（5 个常见 JSON 字段名即可命中普通 PE）、`Extract_MachineKey_SharePoint` 命中 9 条（TOOL/Webshell 规则）、`DotNet_Reactor` 命中 2 条、`PyInstaller` 命中 2 条（后两条为 INFO 打包器识别）；
  - 新 100Days 2025 包 1 条：`HUNT_QBIT_STEALER_DEV` 命中 4 条。
- 处理：在 `PACK_SPECS` 中显式排除 bartblaze 这 4 个规则文件（143 条规则 / 109 文件，附逐条原因），并从 100Days 2025 白名单移除 `Day_20_qbit_stealer.yara`；未修改任何第三方规则正文。
- 复验结果：**30,157 条白样本 0 命中 / 0 规则命中**。其中 1 个 575 MB 白样本在 6 进程全量扫描的 10s 超时下记录 1 次 `scanning timed out`（非命中，非规则 ReDoS）；单独用 120s 超时复扫耗时 5.0s、0 命中。其余 30,156 条扫描 0 异常。
- 全量基准（6 进程）：约 155–216s 扫完 30,157 条（含进程启动与大型文件冷读）。

### 4. 黑样本检出（val 216 + test 1,077 = 1,293 条）

- OSS 规则包合计命中 **23 个黑样本 / 29 次规则命中 / 13 条不同规则**（0 扫描异常）；其中旧 ReversingLabs / bartblaze 包贡献 25 次规则命中，新增 7 包贡献 **4 次命中**：
  - Airbnb `malware_windows_xrat_quasarrat` 2 次；
  - Airbnb `malware_windows_pony_stealer` 1 次；
  - GoDaddy `granite_coroner` 1 次。
- Mandiant / Tenable / Stairwell / Telekom / 100Days 2025 规则面向 APT、Webshell、特定家族与区域恶意软件，在当前 1,293 条测试黑样本上 0 命中；属于 CTI 覆盖补充，未据此宣称测试集指标提升。

### 5. 加载性能优化（`dreamav/rules/yara_engine.py`）

- `discover()` 改用 `os.walk` 收集 `.yar/.yara`，替代每个目录 `Path.rglob` 的 Path 对象递归；
- `_refresh_pack_policies()` 改为只对实际规则文件所在目录及其祖先检查 `dreamav_pack.json`，不再对每个规则目录整树 `rglob` 第二遍；保持原有清单语义（含规则目录位于包内、清单在上级的兼容分支）。
- 优化后加载全部规则目录（本地规则 + 9 个 OSS 包）：**639 个规则文件 / 737 条规则 / `load_errors=[]` / 9 个包策略**，3 次实测加载耗时 **1.441s / 1.729s / 1.650s**；优化前同规则集为 2.846–3.013s，上一轮 432 文件 / 511 条时为 1.3–1.8s。即规则数 +44%、文件数 +48% 后，加载耗时仍保持上一轮基线区间。
- 回归：`tests/test_open_source_yara.py`（含新增筛选/嵌套许可测试）、`tests/test_yara_rules_optimized.py`、`tests/test_dreamav_yara_rules.py`、`tests/test_rules_packs.py`、`tests/test_rules_audit.py` 共 **24 passed**；扩大范围 `pytest tests -k 'yara or rules or brewtotal'` **575 passed, 1 skipped**。

### 6. BrewTotal 最终包实测

- 重建 `D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`：当前仓库版本 **0.84.0**，**1,035 文件 / 281.20 MB**，`data/rules/oss` 9 包 / 629 文件通过 `--check`；包内 `data/cobra/dna.json` 仍为 3,397,084 字节、SHA-256 `5BEA2B9BDA3CEF5DB3514B3C28C27CA1410535BDD79239BD02A7BCC3894AF0A4`；exe SHA-256 `DC20CF09931A850EDF520A8B21B126EAA53B38C4BFDAD8ABBB08CE4190FFEB83`。
- 启动日志确认：`YARA 已加载 639 个规则文件`、`烛龙引擎: 就绪（DNA 家族 423 个 / 片段 156196 个）`、`version=0.84.0`、`init=5.58s / 6.04s`（上一包 0.82.0 为 4.97s；期间有并行会话加入 0.84.0 的其它引擎改动且系统负载较高，不把启动差异归因于 YARA）。
- 30 个良性文件基准两次：wall **11.389s / 10.997s**、`scan_time_ms` 合计 **1427ms / 1870ms**、最慢 `_yaml.pyd` 544ms / 919ms、`msvcp140.dll` 293ms / 310ms。两次均比上一包（9.254s / 7.442s，合计 1201ms / 1119ms）慢，属于当前高负载与 0.84.0 其它改动叠加；同规则集 `YaraEngine.load()` 的 3 次直接测量已从优化前 2.85–3.01s 降到 1.44–1.73s，但最终包端到端扫描未显示提速，如实记录、不宣称性能提升。
