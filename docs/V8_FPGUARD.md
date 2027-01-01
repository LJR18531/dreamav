# V8-FPGUARD：证据型误报降级器（只降级、不放行）

> **一句话结论**：在 13,397 条模型没见过的干净良性上，**硬误报（自动判恶意）20 → 13（−35%）**；
> 7 条按规则降为可疑。**1,946 条语料恶意 + 132 条 wave6 恶意 PE 逐条验证：被降级 0 条、召回损失 0。**
> 总告警（恶意+可疑）73 → 73 不变——这是「最高只能压到可疑」的必然结果；fpguard 降低的是
> **自动判恶意的误伤**，不是告警总量。所有抑制都有可验证证据（Authenticode 摘要状态、
> DER 解析的签名主体、已知可再分发文件名、PE 节区/版本信息结构），没有拿测试集分数分布调参。

- 代码：`dreamav/scan/fpguard.py`（唯一 owner 范围）、`tools/eval_fp.py`（一键复现）
- 数据：`data/reports/fpguard_benign.json`、`fpguard_mal.json`、`fpguard_wave6.json`（deep 另有 `_deep` 后缀）
- 引擎接线：lead 已在 `dreamav/scan/engine.py` §7.5 调用（本次实测用 no-op 反接线取「加规则前」基线）
- 口径：生产配置（tree 0.8 / cnn 0.2，恶意 0.75 / 可疑 0.35），`--no-knn --no-cache`，4 进程

---

## 1. 口径（先定义清楚，避免自我美化）

| 指标 | 定义 | 说明 |
|---|---|---|
| 硬误报 | 良性被自动判 `malicious` | 会拦截/隔离，是真正伤用户的误报 |
| 可疑误报 | 良性被判 `suspicious` | 只进复核队列，不自动处理 |
| 总告警 | `malicious + suspicious` | **fpguard 的设计约束决定它不会下降** |
| 召回 | `(malicious + suspicious) / 恶意总数` | 与 `tools/eval_manifest.py` 口径一致 |
| 纯恶意率 | `malicious / 恶意总数` | 更严格口径；fpguard 会把一部分恶意降到可疑，所以纯恶意率可能下降 |

**fpguard 的单调性**：只可能 `malicious → suspicious`，永不产出 `clean`，不改 `suspicious/clean/error`。
因此：硬误报可以降，可疑必然升，总告警不变。本文不会把「总告警不变」包装成改进。

数据集：

| 集合 | 条数 | 来源 | 用途 |
|---|---:|---|---|
| 干净良性 | 13,397 | `data/reports/manifest_scores_unseen_benign.csv`（V8 审计，模型没见过） | 硬/软误报 |
| 语料恶意 | 1,946 | `data/corpus/manifest.csv` label=1 | 召回零损失 |
| wave6 恶意 PE | 132 | `data/corpus/manifest_wave6.csv`（label=1 且 kind=exe/dll） | 外部召回零损失 |
| wave6 脚本 | 12 | 同上（kind=script） | 说明非 PE 路径不由 fpguard 处理 |
| wave6 大型良性 | 2 | 同上（label=0，Chrome MSI 171MB / WeChatSetup 283MB） | 验证 lead 引擎变更收益 |

良性组默认只复扫 73 条非 clean 行：fpguard 只可能改 `malicious` 行，clean 行不可能因它变化；
73 条复扫结果与 V8 CSV **逐条核对 73/73 一致**（见 `fpguard_benign.json` 的 `baseline_agreement`）。

---

## 2. 复核：73 条误报的成因（先查根因，再设计规则）

### 2.1 分数来源

| 分数来源 | 硬误报 | 可疑误报 | 说明 |
|---|---:|---:|---|
| tree 主导（tree ≥ cnn） | 10 | 18 | 结构模型直接给出 0.78~1.00 |
| 拆包/去壳后内层（Enzyme） | 7 | 25 | 最终分来自拆出的内层载荷/容器，不是外层文件 |
| CNN 主导（cnn > tree） | 1 | 9 | 字节模型对安装器字节分布打高分 |
| modern 层（HashMismatch） | 1 | 0 | Qt5Core：签名摘要不匹配 0.90 |
| YARA 硬阻断 | 1 | 0 | 7-Zip 卸载器命中 `HVM_Ransomware_NoteNames`（high） |
| modern 层（品牌/PUP） | 0 | 1 | 迅雷 Chrome 扩展 `PUA.FakeBrowser` 0.36（只是可疑） |

关键发现：**32/73 条的最终判定来自「拆包后的内层」**。WDF 联装器会被拆成 MSI/CAB 容器，
卸载器会被拆出 `embedded-pe`，内层同样是安装器结构 → 模型继续给高分。这解释了为什么
「文件名/签名看起来完全正常」的驱动联装器和卸载器仍会被判恶意。

### 2.2 类型分布

| 复核类型 | 硬误报 | 可疑误报 | 典型例子 |
|---|---:|---:|---|
| 自解压/安装器 | 8 | 4 | `GSP2EXE/GSP5ocx/GSP5chs`、`7z2602-x64.7z.exe`、`setup.exe`、`_setup.dll`、`wininst-6.0.exe` |
| WDF 驱动联装器 | 4 | 7 | `WdfCoinstaller01009.dll`、`WUDFUpdate_01009/01007.dll`、`winusbcoinstaller2.dll` |
| DLL/库类 | 3 | 6 | `huawei_secure_c.dll`、`IJPLMCOM.dll`、`scintilla.dll`、`libeay32.dll` |
| 第三方卸载器 | 2 | 15 | `unins000.exe`、`uninst.exe`、`Uninstall.exe`、`Uninstall X.exe` |
| 插件/开发工具/运行库 | 2 | 7 | `GScript.dll`、`freeframe.dll`、`gdb.exe`、`sigmake.exe` |
| 安全软件/驱动类 | 0 | 4 | `360Safe.exe`、`apimonitor-drv-x86.sys`、`tap0901.sys`、`Slave.dll` |
| 签名摘要不匹配 | 1 | 0 | `EasyShare\Qt5Core.dll` |
| 其他 | 0 | 10 | `Steam++.exe`、`WUCSProxyService.exe`、`svchost.exe`（微信收到的文件） |

根因归纳：

1. **结构相似**：安装器/卸载器/驱动联装器天然带「自解压、写系统目录、结束进程、自删除」
   结构，与恶意软件的行为特征重叠；树模型对这些结构给 0.78~1.00。
2. **拆包内层**：Enzyme 拆出内层后以内部结果为准（见 2.1），放大了第 1 条。
3. **签名失效 ≠ 恶意**：`Qt5Core.dll` 是 EasyShare 重打包的 Qt 库，签名块与文件内容不一致
   （HashMismatch 0.90），但 tree 只有 0.0014、CNN 因树模型极低分被短路——模型没有任何恶意证据。
4. **YARA 噪音**：规则库里存在只看字符串/API 名的高危规则（`HVM_Ransomware_NoteNames` 命中
   7-Zip 官方卸载器），模型同意 ≥0.5 时会被硬阻断成 1.0。
5. **无信任锚的合法软件**：安全软件/开发工具/开源库的自保护、反调试、注入 API 与恶意重叠，
   但这些文件大多**没有有效 Authenticode 签名**，无法用密码学证据证明「合法」。

---

## 3. fpguard 规则表

接口（engine.py §7.5 已按此接线）：

```python
from .fpguard import evaluate as fp_evaluate
fg = fp_evaluate(factors, modern_info, engines, verdict, score, str(label))
# FpGuardResult(applied: bool, cap: "suspicious"|None, rule: str|None, reason: str)
```

纯函数、无 I/O、无状态、幂等；只读入参，不读文件/模型/网络。实测平均 **0.009 ms/次**
（73 条真实引擎结果输入重复 20,000 次）远低于 1ms 目标。

与任务建议的对应关系：规则 1 = 建议 b（已知 WDF 联装器 + 已签名）；规则 2 = 建议 a
（已签名 + 知名厂商 + 安装器/卸载器结构）；规则 3 = 建议 c（HashMismatch 但模型无证据）；
规则 4 = 建议 d（卸载器正则覆盖 `uninst.exe`/`Uninstall.exe` 等变体，且要求结构证据）。

| 规则 ID | 触发条件（全部满足） | 证据性质 | 对 73 条误报的覆盖* | 实际降级 | 恶意误伤 |
|---|---|---|---:|---:|---:|
| `wdf_coinstaller` | 文件名命中 `WdfCoInstaller*` / `WUDFUpdate_*` / `winusbcoinstaller*` + Authenticode `status=ok` + （DER 签名主体命中厂商白名单 或 版本信息声明 Microsoft Windows 组件） | 有效摘要 + 已知微软可再分发组件名 | 11 | **4** | 0 |
| `signed_trusted_installer` | Authenticode `status=ok` + DER 解析签名主体命中 40+ 厂商白名单 + 安装器/卸载器语义（文件名 / 版本信息 / `\Package Cache\` 路径 / 现代层 installer_context）+ 现代层无品牌仿冒/伪装证据 | 有效签名 + 厂商信任 + 结构 | 7 | **1** | 0 |
| `signature_mismatch_no_model_evidence` | `status=mismatch` + 现代层评分成分只有 `signature_mismatch`（无品牌/PUP） + tree/cnn/vision 均 < 0.05 + 无 YARA 硬阻断 | 签名失效 + 模型无恶意证据 | 1 | **1** | 0 |
| `uninstaller_structure` | 文件名命中卸载器正则（`unins*` / `uninst*` / `uninstall*` / `Uninstall X.exe`）+ （`.ndata` 节区 或 版本信息含安装/卸载语义）+ 非 mismatch + 无现代层恶意证据 + 无 YARA 硬阻断 | 命名 + Inno Setup 卸载器结构 | 11 | **1** | 0 |

\* 覆盖 = 假设这 73 条都是 `malicious` 时规则的命中数（用于看规则能覆盖多少已知误报类）；
实际只有 7 条是 `malicious`，所以实际降级 7 条。规则按上表顺序匹配，命中第一条即返回
（例如已签名的卸载器会记为 `signed_trusted_installer` 而不是 `uninstaller_structure`）。

规则与 YARA 的关系：**规则 1/2 允许覆盖 YARA 硬阻断**（信任锚是有效签名 + 已知可再分发
组件名，比只看 API/字符串的高危规则更强）；**规则 3/4 不允许**（结构/签名失效证据不足以
推翻规则层）。7-Zip 卸载器的残留就是这么来的。

接线建议（engine.py；lead 当前实现位置正确）：

- **位置**：放在所有可能改变 `verdict` 的步骤之后（YARA 硬阻断、Enzyme 重扫、非 PE 上限、
  已签名卸载器规则），`detection` 命名与 `_finish` 之前。否则后面的步骤可能把 fpguard 压下来
  的可疑重新抬回恶意。
- **调用**：`fp_evaluate(factors, modern_info, engines, verdict, score, str(label))`；`factors`
  传原始未过滤 dict 也可以（规则只读 `valid_pe/is_signed/sections/packer_hint_sections/overlay_size`）。
  `label` 必须是完整路径（规则 2 的 `\Package Cache\` 证据依赖路径）。
- **返回**：`applied=True` 时 `verdict = SUSPICIOUS`、`score = min(score, malicious_threshold-0.01)`、
  `reasons.append(f"误报降级[{rule}]: {reason}")`。**不要**改 `detection` 命名（保持威胁命名语义），
  engines 不需要新增键（规则编号已写进 reasons）。
- **单调性**：函数只在 `malicious` 上作用、幂等；engine 里先 YARA/Enzyme 再调用、且没有把
  suspicious 再抬回 malicious 的路径，所以重复调用/并发安全。
- **可选配置**：建议加 `fpguard.enabled`（默认 true），便于回退与灰度；模块本身无副作用。

设计约束（与任务要求逐条对应）：

- **只降级、不放行**：`cap` 固定 `"suspicious"`；`clean/suspicious/error` 输入直接 no-op。
- **证据不足不作用**：缺签名/缺结构/现代层有仿冒证据/YARA 高危阻断时一律不降级。
- **不降低召回**：malicious→suspicious 仍计入检出；实测 1,946 + 132 恶意 PE 降级 0 条。
- **机制而非拟合**：唯一阈值是 `0.05`（lead 建议的「模型无证据」判据），其余全是签名状态、
  DER 签名主体白名单、文件名正则、节区/版本信息结构。没有用 13,397 条的分数分布调参。
- **可解释**：每条规则返回中文 `reason`，直接写进 `ScanResult.reasons`，含具体证据（签名主体、
  命中文件名、节区名、tree/cnn 分数）。

---

## 4. 实测：干净良性误报下降

### 4.1 主结果（prod 配置，13,397 条）

| 指标 | 加规则前 | 加规则后 | 变化 |
|---|---:|---:|---|
| 硬误报（`malicious`） | 20（0.149%） | **13（0.097%）** | **−7** |
| 可疑误报（`suspicious`） | 53（0.396%） | 60（0.448%） | +7（降级转入） |
| 总告警 | 73（0.545%） | 73（0.545%） | 0 |
| 误报率（硬，%） | 0.1493 | 0.0970 | −0.052pp |

规则命中（实际降级 7 条）：

| 规则 | 命中 |
|---|---:|
| `wdf_coinstaller` | 4 |
| `signature_mismatch_no_model_evidence` | 1 |
| `uninstaller_structure` | 1 |
| `signed_trusted_installer` | 1 |

> 复扫口径：73 条非 clean 文件在**当前引擎**下复扫，与 V8 CSV 基线逐条一致（73/73）；
> 所以「加规则前 20/53」不是从旧报告抄的，是当前引擎真实复现的。

### 4.2 召回零损失（语料恶意 + wave6）

| 集合 | n | 加规则前检出 | 加规则后检出 | 召回 | 被降级 | 规则命中 | 丢失 |
|---|---:|---:|---:|---|---:|---:|---:|
| 语料恶意 `manifest.csv` | 1,946 | 1,930 | **1,930** | 99.18% → 99.18% | **0** | 0 | **0** |
| wave6 恶意合计 | 144 | 131 | **131** | 90.97% → 90.97% | **0** | 0 | **0** |
| └ wave6 恶意 PE（exe/dll） | 132 | 119 | **119** | 90.15% → 90.15% | **0** | 0 | **0** |
| └ wave6 脚本（非 PE） | 12 | 12 | **12** | 100% → 100% | **0** | 0 | **0** |

- 纯恶意率：语料 1,872 → 1,872；wave6 107 → 107（**没有任何一条恶意被降级**）。
- 逐条核对：`fpguard_mal.json` / `fpguard_wave6.json` 的 `downgraded_rows` 均为空、
  `lost_rows` 均为空；1,946 + 144 条里 fpguard 规则命中数为 **0**。
- 为什么是 0：恶意语料里没有「有效签名 + 知名厂商 + 安装器/卸载器结构」的组合，也没有
  「WDF 联装器文件名」「卸载器命名 + `.ndata`」；8 条签名 mismatch 的恶意样本中，7 条被
  模型挡住（tree 或 cnn ≥ 0.05），仅 1 条（`SG.Setupbiyi...`）模型分低，但它同时命中现代层
  品牌仿冒（QQ）与 PUP 字符串，不满足规则 3 的「现代层只有签名失效这一项成分」条件，因此不降级。

### 4.3 由 lead 引擎变更解决、不是 fpguard 的误报

按 lead 要求单独标注，避免把别人的修复合计到 fpguard 头上：

| 现象 | 解决者 | 证据 |
|---|---|---|
| >256MiB 文件只分析前 256MiB 时，恶意自动降为可疑；截断不再触发 kNN 抬分 | **lead 引擎变更** | 本次 73 条 FP 全部 ≤7.5MB，不涉及；wave6 的 283MB WeChatSetup 被截断但仍 clean |
| 非 PE 容器（.msi/.cab/.7z/.rar/...）跳过 CNN，YARA 只当证据 | **lead 引擎变更** | wave6 的 Chrome Enterprise MSI（171MB）与 WeChatSetup（283MB）复扫均 `clean 0.0`；fpguard 未参与（它们本来就没被判恶意） |
| 大文件流式 Authenticode（`authstream.py`） | **另一 agent** | wave6 的 WeChatSetup 复扫 `signature.status=ok`（Tencent）；fpguard 规则写成「status 为 ok 时生效」，不假设大文件一定 skipped |
| 本组 73 条 FP 是否因上述变更消失？ | **没有** | 当前引擎复扫 73/73 与 V8 CSV 一致，仍是 20 硬 + 53 可疑；所以本节数字是 fpguard 的净收益，不是引擎变更的功劳 |

四类重点误报在「新引擎策略 + fpguard」下的残余：

| 类别 | 73 条中总数 | 其中硬误报 | fpguard 降级 | 残余硬误报 | 备注 |
|---|---:|---:|---:|---:|---|
| WDF 驱动联装器 | 11 | 4 | 4 | **0** | 全部因规则 1 降级 |
| 第三方卸载器 | 17 | 2 | 1 | **1** | 残余是 7-Zip `Uninstall.exe`（YARA 高危硬阻断，规则 4 不越权） |
| 自解压/SFX 安装器 | 12（8 硬 + 4 软） | 8 | 1 | **7** | 仅 EasiUpdate3Setup（有效签名 + 希沃白名单）可降；其余无签名、无信任锚 |
| 签名摘要不匹配 | 1 | 1 | 1 | **0** | Qt5Core：HashMismatch 但模型无证据 |

四类合计：硬误报 **15** 条，降级 **7** 条，残余 **8** 条；另外 5 条不在四类里的硬误报
（DLL/插件类，均无签名）未处理。合计 **20 硬 → 7 降级 / 13 残余**。
**没有哪一类因为 lead 的截断/容器/authstream 变更而消失**（73 条全部 ≤7.5MB、全部是 PE）。


---

## 5. 逐条解释

### 5.1 20 条硬误报逐条

| # | 文件 | 复核类型 | 分数 | 分数来源 | 签名状态 | 处置 |
|---|---|---|---:|---|---|---|
| 1 | `GSP2EXE.exe` | 自解压/安装器 | 0.9997 | tree 主导 | unsigned | 保留恶意（无信任锚） |
| 2 | `GSP5chs.exe` | 自解压/安装器 | 0.9995 | tree 主导 | unsigned | 保留恶意（无信任锚） |
| 3 | `GSP5ocx.exe` | 自解压/安装器 | 0.9993 | tree 主导 | unsigned | 保留恶意（无信任锚） |
| 4 | `wininst-6.0.exe` | 自解压/安装器 | 0.9982 | tree 主导 | unsigned | 保留恶意（无信任锚） |
| 5 | `setup.exe`（InstallShield launcher） | 自解压/安装器 | 0.9972 | tree 主导 | unsigned | 保留恶意（无信任锚） |
| 6 | `_setup.dll` | 自解压/安装器 | 0.8943 | 拆包内层 | unsigned | 保留恶意（无信任锚） |
| 7 | `7z2602-x64.7z.exe` | 自解压/安装器 | 0.8796 | tree 主导 | unsigned | 保留恶意（无信任锚） |
| 8 | `Uninstall.exe`（7-Zip 卸载器） | 第三方卸载器 | 1.0000 | YARA 硬阻断 | unsigned | 保留恶意（规则层问题） |
| 9 | `unins000.exe` | 第三方卸载器 | 0.9097 | 拆包内层 | unsigned | **→可疑**（`uninstaller_structure`） |
| 10 | `IJPLMCOM.dll` | DLL/库类 | 0.9666 | tree 主导 | unsigned | 保留恶意（无信任锚） |
| 11 | `scintilla.dll` | DLL/库类 | 0.8468 | tree 主导 | unsigned | 保留恶意（无信任锚） |
| 12 | `huawei_secure_c.dll` | DLL/库类 | 0.7809 | tree 主导 | unsigned | 保留恶意（无信任锚） |
| 13 | `freeframe.dll` | 插件/开发工具 | 0.8291 | CNN 主导 | unsigned | 保留恶意（无信任锚） |
| 14 | `GScript.dll` | 插件/开发工具 | 0.7876 | tree 主导 | unsigned | 保留恶意（无信任锚） |
| 15 | `WUDFUpdate_01009.dll`（DaVinci） | WDF 驱动联装器 | 0.8720 | 拆包内层 | ok（Microsoft Windows Component Publisher） | **→可疑**（`wdf_coinstaller`） |
| 16 | `winusbcoinstaller2.dll`（EasyShare amd64） | WDF 驱动联装器 | 0.8589 | 拆包内层 | ok（vivo） | **→可疑**（`wdf_coinstaller`） |
| 17 | `WUDFUpdate_01009.dll`（EasyShare i386） | WDF 驱动联装器 | 0.8492 | 拆包内层 | ok（vivo） | **→可疑**（`wdf_coinstaller`） |
| 18 | `winusbcoinstaller2.dll`（EasyShare i386） | WDF 驱动联装器 | 0.8419 | 拆包内层 | ok（vivo） | **→可疑**（`wdf_coinstaller`） |
| 19 | `EasiUpdate3Setup.exe`（希沃） | 自解压/安装器 | 0.8830 | 拆包内层 | ok（Guangzhou Shirui Electronics） | **→可疑**（`signed_trusted_installer`） |
| 20 | `Qt5Core.dll`（EasyShare） | 签名摘要不匹配 | 0.9000 | modern HashMismatch | mismatch（The Qt Company） | **→可疑**（`signature_mismatch_no_model_evidence`） |

### 5.2 7 条降级的证据链（为什么可以降）

1. **Qt5Core.dll**：Authenticode 摘要与按 PE 规范重算的内容不一致（0.90），但现代层评分成分
   只有 `signature_mismatch`，tree=0.0014（CNN 被树模型低分短路），无品牌仿冒/PUP/YARA。
   → 签名失效但模型无恶意证据；这是 EasyShare 重打包 Qt 的典型形态。
2. **unins000.exe**：文件名 `unins000.exe` + 版本信息 `Setup/Uninstall`（Inno 卸载器）；
   Enzyme 拆出的 `embedded-pe` 内层把分数抬到 0.91。→ 已知卸载器结构。
3/4/5/6. **四个 WDF 联装器**：文件名命中 `WdfCoInstaller*` / `WUDFUpdate_*` / `winusbcoinstaller*`；
   签名摘要校验通过（Microsoft 或 vivo）；版本信息声明 Microsoft Windows 组件；拆包后内层
   MSI/CAB 把分数抬到 0.84~0.87。→ Microsoft 驱动包可再分发组件，多个软件共用同名文件。
7. **EasiUpdate3Setup.exe**：Authenticode ok，签名主体 Guangzhou Shirui Electronics（希沃，白名单）；
   文件名 `Setup` + 版本信息安装器上下文；NSIS 拆包内层抬高分数。→ 已签名可信厂商安装器。

13 条保留恶意的共同原因（按类）：

| 类别 | 条数 | 为什么 fpguard 不动 |
|---|---:|---|
| 无有效签名的安装器/自解压 | 7 | 只有结构/版本信息，没有可验证信任锚。**实测**：若加「unsigned + 安装/打包语义 + SFX 结构」规则，会命中 **25 条恶意语料**（假 Chrome/WPS 安装器、SdBot 等）→ 主动放弃该规则 |
| 无有效签名的 DLL/库 | 3 | `huawei_secure_c.dll`（VMProtect 安全 DLL）、`IJPLMCOM.dll`（Canon）、`scintilla.dll`；无签名、无安装器/卸载器结构 |
| 无有效签名的插件 | 2 | `GScript.dll` / `freeframe.dll`（AviSynth 插件）；无签名、无结构证据 |
| 卸载器 + YARA 高危 | 1 | 7-Zip 官方 `Uninstall.exe` 被 `HVM_Ransomware_NoteNames`（high）硬阻断；规则 4 明确不推翻 YARA 硬阻断。**建议在规则层给该规则加白名单/降级为 medium**，而不是让 fpguard 越权 |

> 这 13 条是「证据不足则不作用」的直接体现：fpguard 的目标不是把 20 条全部压掉，而是
> **只压有证据的那些**。宁可少降 13 条，也不引入「结构像安装器就放行」的通用后门。

### 5.3 53 条可疑误报（fpguard 不触碰）

fpguard 对 `suspicious` 是 no-op（不能降到 clean）。这 53 条按类型：

| 类型 | 条数 | 说明 |
|---|---:|---|
| 第三方卸载器 | 15 | 与硬误报同类；现有引擎已把「已签名卸载器」降为可疑，其余（unparsable/unsigned）仍在复核队列 |
| 其他 | 10 | 开发工具/微信收到的文件/Steam++ 等 |
| WDF 驱动联装器 | 7 | 与 4 条硬误报同源；签名校验通过 + 版本信息 Microsoft，若它们被判恶意也会被规则 1 降级 |
| 插件/开发工具/运行库 | 7 | AviSynth 插件、NDK bin、sigmake 等 |
| DLL/库类 | 6 | sfextra/openldap/libeay32/ir50/ir41/pthreadVC2 等 |
| 自解压/安装器 | 4 | Epic LauncherPrereq、dotnet-sdk、Chatbox Uninstall、NVIDIA driver setup |
| 安全软件/驱动类 | 4 | 360Safe、API Monitor 驱动、Seewo 驱动、阿里 Slave |

---

## 6. deep 场景（KNN + 视觉权重 0.25）

> 口径：`--deep` = `fusion.vision_weight=0.25`（即 CLI `scan --deep`）+ kNN 检索证据；
> 其余配置同 prod。deep 全量 13,397 良性复扫约需 60~90 分钟（视觉分支单文件 +0.3~0.6s），
> 本轮先测「73 条已知误报 + 全部恶意」；全量命令见 §8。

**deep 结果（73 条已知 FP + 1,946 语料恶意 + 144 wave6，4 进程，引擎 be4f6b5d）：**

| 集合 | 指标 | 加规则前 | 加规则后 |
|---|---|---|---|
| 73 条已知 FP | 硬误报 | 20 | **14**（6 条降级：WDF×4、卸载器×1、签名安装器×1） |
| | 可疑 | 52 | 58 |
| | clean | 1 | 1 |
| | 总告警 | 72 | 72 |
| 1,946 语料恶意 | 检出 | 1,930（99.18%） | **1,930（99.18%）** |
| | 纯恶意 | 1,877 | **1,877** |
| | 被降级 / 丢失 | — | **0 / 0** |
| 132 条 wave6 恶意 PE | 检出 | 121（91.67%） | **121（91.67%）** |
| | 被降级 / 丢失 | — | **0 / 0** |
| 144 条 wave6 恶意（含 12 脚本） | 检出 | 133（92.36%） | **133（92.36%）** |
| | 被降级 / 丢失 | — | **0 / 0** |

deep 下的两点差异（都是**保守方向**，不是漏降）：

1. **Qt5Core 在 deep 下不被降级**：deep 打开视觉分支后 `vision=0.0739 ≥ 0.05`，规则 3 要求
   「所有已参与模型都 < 0.05」，因此 abstain（保留恶意）。prod 下视觉分支不参与，tree=0.0014
   且 CNN 被短路，故可降。**这是有意的更严判据**：deep 下视觉也是判定链的一部分，宁可少降
   一条也不把「模型有方向性证据」的文件压成可疑。
2. **deep 会改变部分样本的基线判定**（视觉权重对分数做加权平均，视觉分低时可能稀释 tree/cnn）：
   73 条已知 FP 里 `huawei_secure_c.dll`、`GScript.dll` 从恶意降到可疑，`wininst-9.0.exe`、
   `tap0901.sys` 从可疑升到恶意，`show_args.exe` 从可疑降到 clean；这些是引擎 deep 行为，
   不是 fpguard（fpguard 只在 `malicious` 上作用，且永远不产出 clean）。deep 前后对比在同一
   deep 基线内计算，所以 20→14 的口径仍然可比。

deep 全量 13,397 良性没有复扫（视觉分支单文件 +0.3~0.6s，4 进程约 60~90 分钟）；因此
**deep 下「新增的未知误报有多少能被 fpguard 覆盖」没有测**，本文不声称。复现命令见 §8。

口径注意：deep 打开了 kNN 检索证据，而 kNN 索引里包含语料样本本身（评测时会「自己命中自己」），
所以 deep 的恶意检出/纯恶意率可能虚高；本节只用于验证 **fpguard 在 deep 下仍然只降级、不放行、
不误伤**，不作为泛化召回口径。客观口径仍以上一节的 prod 「干净子集」为准。


---

## 7. 风险、限制与回退

### 7.1 风险（诚实清单）

1. **签名主体可被冒充**：`modern.verify_authenticode` 只校验「摘要与嵌入证书一致」，
   **不校验证书链/信任根**。理论上攻击者可以自签一张 subject 写 `Microsoft Corporation`
   的证书并通过规则 1/2。缓解：① 规则只压到可疑，不 clean；② 规则 1 还要求安装器/卸载器
   结构 + 现代层无品牌仿冒/伪装证据；③ 真正修复是加 `WinVerifyTrust`/证书链校验（单文件
   成本 >1ms，且离线环境可能不可用，不在本模块范围）。**建议后续在 modern 层增加链校验，
   再把该证据升级为「可放行」级别——本模块不宣称做到这一点。**
2. **安装器/卸载器结构可伪造**：恶意安装器天然满足结构条件；规则 4 只用命名 + `.ndata`/
   版本信息，理论上可被模仿。缓解：只压到可疑；规则 4 不推翻 YARA 硬阻断与现代层恶意证据。
   实测 1,946 + 132 恶意 PE 0 降级。
3. **规则 3 的 0.05 是「模型无证据」判据**，不是从测试集拟合的工作点；deep 下视觉分支参与，
   若视觉分数 ≥0.05 则不降级（保守方向，见 §6）。
4. **规则 1/2 依赖调用方传完整路径**：`\Package Cache\` 等安装缓存证据来自路径；若只传
   basename，会少降级（安全方向，不会多降级）。engine.py 已传 `str(label)`（完整路径）。
5. **不适用范围**：脚本/文档等非 PE 由引擎非 PE 分支处理，fpguard 不参与；截断大文件由
   lead 引擎变更处理（>256MiB 恶意→可疑），fpguard 不重复处理。
6. **样本口径**：13,397 干净良性按 V8 审计与训练集同源（39% 近重复），fpguard 的收益在
   「真正陌生」的良性上可能不同；wave6 只有 2 条大型良性，样本不足以下结论。

### 7.2 回退方案

- **代码回退**：删除 `engine.py` §7.5（约 10 行）的 `fp_*` 调用即可；`fpguard.py` 是纯函数
  模块，不写文件/不写缓存/不改数据，删除调用后无残留状态、无需迁移。
- **配置回退**（建议 lead 加）：`fpguard.enabled` 默认 true；关掉后引擎行为与 V8 完全一致。
- **观测**：`ScanResult.reasons` 里会写 `误报降级[<rule>]: <reason>`，可按 rule 统计；
  `tools/eval_fp.py` 可随时复现「加规则前/后」并检查恶意侧 0 降级。

---

## 8. 复现

```powershell
# 主结果：13,397 干净良性（只复扫 73 条非 clean）+ 1,946 语料恶意 + 144 wave6
.venv\Scripts\python.exe tools\eval_fp.py --set all --processes 4

# deep 场景（视觉权重 0.25 + kNN；本轮只覆盖 73 条已知 FP + 全部恶意 + wave6）
.venv\Scripts\python.exe tools\eval_fp.py --set all --deep --processes 4

# deep 全量良性（≈60~90 分钟，未在本轮执行）
.venv\Scripts\python.exe tools\eval_fp.py --set benign --deep --benign-all --processes 4

# 只跑恶意召回安全侧
.venv\Scripts\python.exe tools\eval_fp.py --set mal --processes 4
```

说明：

- engine.py 已接线 fpguard 时，脚本会在 worker 内把 `fpguard.evaluate` 临时替换为 no-op，
  先拿「未降级基线」，再对同一结果调用真实规则——不需要改动 engine.py，前后严格可比。
  报告 `meta.options.baseline_mode` 会写明这一点。
- 报告里记录了 `engine_sha256` / `fpguard_sha256` / `modern_sha256` / Python 版本 / 生成时间，
  引擎再次变更后旧数字不可直接比较。
- 每份报告包含 `summary`（汇总）和 `rows`（逐条：before/after verdict、engines、签名状态、
  签名主体、版本信息、节区、packer、YARA、reasons、guard）。全量良性 scan 只落非 clean 行。

### 本轮产物

| 文件 | 内容 |
|---|---|
| `dreamav/scan/fpguard.py` | 规则实现（4 条规则 + API） |
| `tools/eval_fp.py` | 一键实测脚本 |
| `data/reports/fpguard_benign.json` | 13,397 良性上的前后对比（73 条逐条） |
| `data/reports/fpguard_mal.json` | 1,946 语料恶意逐条验证（0 降级） |
| `data/reports/fpguard_wave6.json` | wave6 144 恶意 + 2 大型良性逐条验证 |
| `data/reports/fpguard_benign_deep.json` 等 | deep 场景（见 §6） |

---

## 9. 追加规则 0：.NET apphost 启动器（2026-12-12）

真机 R0 监控里，未签名的 .NET 开发构建（`SandboxCatchWeb.exe`）被树模型的“构建指纹”
（checksum=0、GUI 子系统、linker 版本、资源节）推到 0.8544 malicious；YARA/启发式/现代层
均无恶意证据。文件本体是微软官方 apphost 模板（`.text/.rdata/.pdata/.reloc` 与 SDK 的
`apphost.exe` 逐字节一致），只定制了 `.rsrc` 与版本信息。

新增规则 0 `dotnet_apphost_stub`：

- 证据：PE 调试目录残留 `corehost` + `apphost` 构建路径；
- 约束：`is_dotnet=False`、存在 `.pdata`/`.reloc`、文件 ≤ 1.5 MB；
- 否决：YARA 命中或 modern 层有恶意/品牌仿冒证据时不降级；
- 效果：malicious → suspicious（0.74），不放行；真机复扫确认。

详见 `docs/FP_APPHOST_20261212.md`；回归用例 `tests/test_fpguard_dotnet_apphost.py`。
“分歧抬分不得越过恶意阈值”的建议本次未做：该样本即使不抬分仍然过阈值，且该改动会影响
检测策略，需要留出集/shadow 验证，不与本条规则混在一起上线。
