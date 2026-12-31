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

白名单只包含经过验证的 MIT 来源；每次同步执行：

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
