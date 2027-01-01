# DreamAV V7：VM 脱壳、行为引擎、现代样本层、火绒格式日志

> 全部数字来自 2026-11-14 本机真实运行。这一轮补的是**能力**（不是调参）：
> Enzyme 第 3 层、Receptor 行为引擎、现代样本层、以及对齐火绒的安全日志。

---

## 1. 一句话看结果

| 能力 | 状态 | 真实证据 |
|---|---|---|
| **Enzyme 第 3 层（VM 内存脱壳）** | ✅ 部分实现（有边界） | UPX 5/5 解出，解出的 `.text` 与官方 `upx -d` **100% 一致**（118–185ms/个）；VMProtect 类 **0/5**，如实报 |
| **Receptor（行为引擎）** | ✅ 已实现并接入 | 200 恶意 vs 200 良性：AUC **0.6517**、召回@0.5 **14.0%**、FPR **1.5%**；模拟成功率恶意 98% |
| **现代样本层** | ✅ 已接入引擎 | 24 条 2025-2026 假安装器/篡改样本：检出 **83.3%→100%**，纯恶意 **41.7%→83.3%**；6,000 良性 **0 新增误报** |
| **火绒格式安全日志** | ✅ 已实现 | 文本格式逐字段对齐，19 条格式契约测试全过 |
| **黑样本再扩** | ✅ +98 条 | 66 恶意（8 个新家族）+ 32 良性；语料 21,902（1,946 恶意 / 110 家族） |

---

## 2. 火绒格式安全日志

严格照抄你给的样例排版（`【N】时间,类别,功能,主体+动作，结果` + `键：值` 详情 + `进程ID`/`操作进程` + 80 个 `>` 分隔线）。
真实产出（自上次扫描直接导出）：

```
【1】2026-11-14 21:46:10,病毒防护,扫描任务,0321c43a6ff7b9bf_Chrome.exe触犯恶意文件防护规则，已发现（待处置）

检测名：Neuron:Packed.Generic
风险分：1.0000
判定来源：扫描
引擎分数：cnn=0.0690，knn=0.8000，modern=1.0000，tree=0.0537
文件SHA256：cb96c12e…d2ac63
文件大小：33554432 字节
相似样本：PUA.FakeInstaller.Chrome、benign（恶意占比 80%）
现代威胁：PUA.FakeBrowser（签名状态 unsigned）

进程ID：80332
操作进程：E:\le\0Safe\my2dream\.venv\Scripts\python.exe
>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
```

- 命令：`python -m dreamav.cli log --limit 50`（导出）、`--clear`（清除）
- 事件来源：扫描判定（病毒防护/扫描任务）、可疑复核（待复核）、隔离（已隔离）
- **没有虚构的类别**：我们没有网络过滤驱动，就不会输出「联网控制」事件；只写真实观测到的
  「病毒防护 / 扫描任务」「病毒防护 / 文件监控」「行为防护 / 进程行为」
- 19 条格式契约测试：`tools/test_security_log.py`（头部正则、全角冒号、序号连续、重启后递增、导出重编号、安全文件不刷日志）

---

## 3. Enzyme 第 3 层：VM 内存脱壳

`dreamav/emu/core.py`：unicorn 2.1.4 上自写的最小 PE 模拟器（**不是真机执行**，没有系统调用/写盘/联网）：

- x86 + x86_64 映射，TEB/PEB 最小实现，**262 个 Win32 API 桩**（VirtualAlloc/VirtualProtect/GetProcAddress/
  LoadLibrary/RtlMoveMemory/RegSetValueEx/CreateProcess/WriteProcessMemory/CreateRemoteThread/
  URLDownloadToFile…）
- IAT 钩子（哨兵页 + 按 API 表读栈参数、写返回值、模拟 ret）
- `UC_HOOK_MEM_WRITE` 写钩子 + **write→execute** OEP 判定（带写入门槛，避免 VMProtect 那种只改 1–2KB
  就跳进 .data 的假 OEP 误判）
- dump 去重/限额，内存镜像重排成文件布局

真实测试：

| 样本 | 结果 | 指令数 | 耗时 | `.text` vs `upx -d` |
|---|---|---|---:|---|
| 5 个现场 UPX 压的 SysWOW64 程序 | **5/5 到 OEP 并 dump** | 50k（下界） | 118–185ms | **100% 一致** |
| `PYArkClient.vmp.exe`（VMProtect，13.8MB） | 0 候选 | 12,000,000 | 1666ms | — |
| 语料里 4 个 VMProtect 样本 | 0/4（3 个异常、1 个超时） | 39k–3.05M | ≤3012ms | — |

**诚实边界**：UPX 是「内存解包」类，能解；VMProtect 的 VM 循环需要数十倍预算和完整 Win32 环境，
现在**解不出**。`.idata` 只还原 30–52%（不重建 IAT），`.rsrc/.reloc` 因 UPX 搬家不一致，
所以报告只说「代码载荷一致」，不说「字节一致」。

接线：引擎在 Enzyme 阶段对**强壳或已判可疑/恶意**的样本调用 `vm_unpack`，候选继续递归扫描；
`unpacked.vm_unpack` 里有 attempted/candidates/error，**失败不会被吞掉**。

---

## 4. Receptor 行为引擎

`dreamav/scan/receptor.py`：用同一套模拟器跑 API 序列，映射到 9 类行为（注入/持久化/联网/下载/
加密/反分析/提权/投放/加壳规避），给出行为评分与类别。

真实指标（200 恶意 vs 200 良性）：

| 指标 | System32 主评测 | SysWOW64 架构对齐 |
|---|---:|---:|
| AUC | **0.6517** | 0.6479 |
| 召回@0.5 | 14.0% | 14.0% |
| FPR@0.5 | 1.5% | 1.0% |
| 模拟成功率 | 恶意 98% / 良性 86% | 同 |
| 平均耗时 | 恶意 120ms / 良性 136ms | — |

50 个恶意样本行为轨迹：Top API `GetProcAddress×884`、`LoadLibraryA×39`；
类别 `packing_evasion 16%`、`persistence 8%`、`download 4%`；28/50 在初始化阶段崩溃
（缺完整 PEB 模块链/TLS/SEH）。

**诚实的结论**：这是个**弱判别器**（AUC 0.65），价值在「给已判可疑的样本补行为证据」，
不是主判据。默认门控：只对**已判可疑**或**强壳**样本运行；早先"灰区就跑"让 2,000 个良性里
24 个多花 100–3600ms、可疑打扰涨到 1.2%，收紧后回到 0.45%。

---

## 5. 现代样本层：让 2025-2026 的样本也能被抓

`dreamav/scan/modern.py`（纯 Python，未用 cryptography，自行解析 PKCS#7/X.509/VS_VERSIONINFO）：

1. **Authenticode 摘要验证**：按规范重算（排除 checksum/证书表目录项/证书表本身，头部→证书表连续哈希），
   与签名内 digest 比对 → `ok / mismatch / unsigned / unparsable`。
   - 6,000 个良性签名文件：**3,872 ok / 2,122 unsigned / 6 unparsable / 0 mismatch**（没有把正常签名误算）
   - 现代样本 54 条里 **8 条 HashMismatch**（含 4 条 Windows `Get-AuthenticodeSignature` 报 NotSigned 的）
2. **品牌仿冒**：Chrome/Google/DingTalk/WPS/LetsVPN/QQ + 中文别名 + 拼写距离 1–2 的变体
   （`Chorme`/`Choorme`/`Chone`/`Chrorne`/`chrcmoec`）、伪造 Microsoft 组件名、`Microsoft Corpora` 假公司名。
   命中 34/54。
3. **PUP 组合规则**：未签名 + 品牌仿冒 + 静默安装/自启字符串。

真实效果：

| 组 | 引擎 before | 引擎 + modern after |
|---|---|---|
| 任务清单 39 条现代样本 | 56.41% 检出 / 38.46% 纯恶意 | **82.05% / 71.79%** |
| wave5 新增 15 条 | 73.33% / 66.67% | **100% / 100%** |
| 合计 54 条 | 61.11% / 46.30% | **87.04% / 79.63%** |
| **本引擎接线复核（24 条）** | 83.3% / 41.7% | **100% / 83.3%** |

成本 **mean 2.58ms / p95 5.43ms**；6,000 良性 **0 新增误报**（modern 单独 0 恶意 0 可疑）；
AUC modern 单独 0.8608、组合后 **0.9984**。

**精度护栏**（第一版曾误报 1,661/6,000 后加）：Microsoft/Windows/Edge 品牌声明不计分（catalog 签名系统组件
无法用嵌入证书验证）、库/驱动只对近似拼写计分（Chromium/CEF 合法内嵌）、文件名只有安装器/产品语义才算强声明。

仍未检出 7 条：4 个 WifiCrackTool、Activator64.dll、代码混淆器、GbrowserSetup.exe（有效第三方签名且无品牌声明）。

---

## 6. 黑样本 +98（含 8 条 2024–2026）

第五波（`tools/harvest_samples.py wave5`）：

| 家族 | 条数 |
|---|---:|
| Trojan.Script.ServiceRestart | 40（随机名 BAT 看门狗，轮询 PID 后 `sc start "rllaOUvDOR"`） |
| PUA.FakeInstaller.Chrome | 9 |
| PUA.FakeInstaller.WPS | 5 |
| PUA.FakeVPN.LetsVPN | 4 |
| PUA.FakeInstaller.DingTalk | 2 |
| Trojan.TamperedBinary.Chrome / DingTalk / Generic | 2 / 1 / 1（Authenticode HashMismatch） |
| Trojan.Dropper.MSI / Trojan.VBS.Loader | 1 / 1 |
| 良性（Mass.WinUI 内有签名的 DLL） | 32 |

新增 **8 个家族**；2024–2026 样本 **8 条**（bf-chrome-03-12-01.exe 2026-03、dingtalk_x64.exe 2026-03、
letsvpn.world-2026.exe 2026-01、Letsvpm-chn2026.exe 2025-03、WpsSetup_office.exe 2025-01、
SG.Setupbiyi… 2025-11 等）。
语料最终：**21,902 条 = 恶意 1,946 / 110 家族，良性 19,956**；`manifest_extra.csv` 与主清单 **零 sha 重叠**。

---

## 7. 性能与门控（这轮最容易被做坏的地方）

新增三层能力如果不门控，全盘扫描会被拖垮。实测调过两轮：

| 层 | 门控 | 良性 2,000 实测 |
|---|---|---|
| 现代样本层 | 所有 PE（2.58ms） | 平均 +2.6ms |
| Enzyme VM | 强壳 **或** 已判可疑/恶意 | 良性加壳 DLL 不再白跑 1–4 秒 |
| Receptor | **已判可疑** 或强壳（VMProtect/Themida…） | 早先"灰区就跑"→可疑 1.2%、最慢 3.6s；收紧后 **0.45%**、平均 158ms |
| kNN 抬分 | 邻居全部恶意且最相似 ≥0.7 | 早先 0.8/0.6 让 15/2000 良性变可疑，收紧后 9/2000 |

最终良性 2,000 条：**恶意 1（0.05%）/ 可疑 9（0.45%）/ 平均 158ms**；
现代样本 24 条保持 **100% 检出 / 83.3% 纯恶意**。

---

## 8. 仍然欠着的（不装做过）

1. **VMProtect/Themida 解不开**（0/5）：VM 循环需要数十倍预算和更完整的 Win32 环境；`.idata/.rsrc/.reloc` 不重建。
2. **Receptor 是弱判别器**（AUC 0.65，召回 14%），28/50 恶意在初始化崩溃；只能当辅助证据。
3. 现代层不验证证书链/吊销；catalog 签名看不见；.msi 无版本信息。
4. 40 个 BAT 看门狗近似重复，评估时可子采样。
5. CDN/网络样本通道仍被封（VirusShare Cloudflare 1010、SOREL 1.6KB/s、MB 401）。
6. 大文件 >32MB 时若被截断，Authenticode 无法验证（签名摘要是对完整文件算的）——生产 `scan_file` 上限 256MB，测试里我用 32MB 截断导致一条显示 unparsable。

---

## 9. 复现

```powershell
# 安全日志
python -m dreamav.cli log --limit 50
python tools/test_security_log.py            # 19/19

# 模拟器 / 行为引擎
python tools/test_emulator.py                # UPX 5/5、VMProtect 0/5、Receptor AUC
python tools/eval_modern.py                  # 现代样本 before/after + 6,000 良性

# 黑样本
python tools/harvest_samples.py wave5
python tools/merge_manifest.py
```
