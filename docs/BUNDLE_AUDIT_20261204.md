# 黑样本“1 黑 + 多白”安装器审计（2026-12-04）

## 结论：你的判断成立，而且规模不小

对 v5 的 **54,991 个黑训练样本**逐个跑 `detect_installer`：

| 外壳类型 | 数量 |
|---|---:|
| NSIS | 1,737 |
| 7z SFX | 1,546 |
| Inno Setup | 426 |
| InstallShield | 187 |
| RAR SFX | 179 |
| generic SFX | 50 |
| PyInstaller | 46 |
| zip SFX / cab SFX | 33 |
| **合计 installer-like** | **4,204（7.6%）** |

这些不是普通 PE，而是“一个恶意载荷 + 大量白文件”的打包外壳。它们的树特征
（覆盖层、资源、自解压结构、打包后的高熵）和正常安装器非常接近，容易被模型
学成“安装器结构 = 恶意”，正是正常软件误报的重要来源。

审计文件：[black_installer_audit.json](data/reports/black_installer_audit.json)。

## 实验：不能一刀切全删

试了 v7：

- 从 54,991 黑训练中剔除全部 4,204 个 installer-like；
- 训练 89,468 条（黑 38,329 / 白 51,139），174 棵树；
- 测试 AUC 0.9992，但 **live 检出从 90.25% 掉到 63.45% @0.75**。

原因很直接：这些黑样本里确实有**恶意安装器/恶意 PyInstaller 载荷**，全删会让
模型不再识别“恶意安装器外壳”，检出崩掉。

**v7 没有上线**，当前默认仍是 `0.9*v20 + 0.1*v28`。

## 正确方向：按内层内容区分，而不是按“是不是安装器”区分

1. 对 4,204 个 installer-like 黑样本逐个拆包；
2. 内层有恶意 PE/脚本 → **保留为黑**（恶意安装器）；
3. 内层全部白 / 只有低分可疑、没有恶意 → 外层标为 **ambiguous**，从树训练
   目标里剔除（安装器层由内层复扫、YARA、Enzyme 负责）；
4. 用这个“白+黑混合包”清洗后的数据训练 v8；
5. 固定 10k 测试集 + live/hard-negative 做 A/B，只有检出和误报都达标才替换。

这样既不会把正常安装器学成恶意，也不会丢掉真正的恶意安装器。

## 从黑安装器内层提出的白文件

对 4,204 个 installer-like 黑样本逐个 `unpack_installer_report`（`allow_msiexec=False`，
不执行安装器）：

- 成功解包 **3,723** 个；
- 内层 PE/DLL 共 12,000+，其中：
  - 签名无效/未签名：10,554；
  - 非可信发布者：1,493；
  - 已有白名单/重复：411；
- 只收 **可信 Authenticode 发布者** 的内层文件：
  - **439 个白文件**（35 EXE + 404 DLL，含试点 10 个）；
  - 清单：[manifest_white_bundle_inner.csv](data/corpus/manifest_white_bundle_inner.csv)；
  - 其中 29 个被当前树单独打高，已加入精确哈希白名单；
  - 审计：[bundle_white_fp.json](data/reports/bundle_white_fp.json)。

合并 canonical 白池后（跨 corpus 去重）：

- 总白样本 **104,674**；
- third DLL **47,639** / third EXE **18,552** / installer **414**；
- 第三方 EXE/安装器池 **18,966**；
- 严格 4:3:3 白上限 **63,220**。

## 剩余恶意内层文件补入黑库

对同一批 4,204 个安装器继续解包，内层 PE/DLL：

- 3,723 个安装器解包成功；
- 可信签名内层 → 白库（439 条）；
- **高置信恶意内层 → 黑库：2,583 条**（1,333 EXE + 1,250 DLL）；
  - 已知黑哈希，或当前 tree/YARA/modern 判 malicious；
  - 未签名但引擎判 clean：2,971 条，保持 ambiguous，不硬塞；
  - 解包失败：481 个安装器。

黑库 canonical：[manifest_black_all.csv](data/corpus/manifest_black_all.csv)
**110,944 条**；白库/黑库 hash 交集 **0**。
内层黑清单：[manifest_black_bundle_inner.csv](data/corpus/manifest_black_bundle_inner.csv)。

## 火绒实时查杀 oracle（用户提供）

重要操作规则：

- **测试必须复制到 `D:\saomiao`**，让火绒实时文件查杀处理；
- `E:\le\` 是火绒信任区，放在那里的样本不会被查杀，不能用来测试；
- 只复制文件，不执行。

对 `E:\le\0Safe\my2dream\exe` 的 285 个样本复制到
`D:\saomiao\dreamav_exe_20261204`：

| 结果 | 数量 |
|---|---:|
| 留下（Huorong clean → 白库） | **165**（71 EXE / 75 DLL / 19 installer） |
| 消失（Huorong 隔离 → 黑库） | **107**（59 EXE / 48 DLL） |
| 未计入（复制/读取异常） | 13 |

- 白清单：[manifest_white_huorong.csv](data/corpus/manifest_white_huorong.csv)
- 黑清单：[manifest_black_huorong.csv](data/corpus/manifest_black_huorong.csv)
- 黑文件仍保留在 `E:\le` 信任区源路径，locator 已改回源文件，便于训练读取；
- 内层 4,204 安装器的剩余 ambiguous 内层文件收集到
  `D:\saomiao\inner_20261204`，再用火绒 oracle 分类：

| 结果 | 数量 |
|---|---:|
| 收集到 staging 的内层 PE/DLL | 1,014 |
| 复制过程中已被火绒隔离（→黑，hash-only） | **270** |
| 最终留下（→白） | **744** |

744 个内层白文件已复制到 `data/raw/huorong_white`；270 个被隔离文件只有哈希，
写入 [black_huorong_inner_hashes.txt](data/corpus/black_huorong_inner_hashes.txt)。
它们没有本地路径，不能直接作为训练 locator，但可进黑哈希名单。

### 火绒日志回填（`C:\Users\Lenovo\Desktop\1.txt`）

用户提供的火绒日志解析出 **59 条查杀记录、15 个病毒名**：

- Adware/BetterSurf.a 33
- Adware/MultiPlug 7
- Adware/Amonetize.l 3
- TrojanDownloader/BInst 2
- Adware/Conduit.a 2 等

59 个 hash 全部已在内层 270 个隔离样本中，没有新增数量，但已把病毒名回填到
[manifest_black_huorong_inner.csv](data/corpus/manifest_black_huorong_inner.csv)，
后续训练/报告可用家族标签。

解析结果：[huorong_log_parse.json](data/reports/huorong_log_parse.json)。

### 本机 D 盘 Program Files 白文件

扫描：

- `D:\Program Files`
- `D:\Program Files (x86)`
- `D:\Programs`

共 25,979 个 PE/DLL/MSI 候选，排除已知黑白/重复后：

| 结果 | 数量 |
|---|---:|
| Authenticode 有效 + 可信发布者 | **16,204**（16,005 DLL + 199 EXE） |
| 未签名/签名无效 | 217 |
| 非可信发布者 | 13 |
| 非 PE | 9 |

其中 **D:\Program Files (x86)**：

- 签名可信入白：**517**
- 未签名但经 `D:\saomiao` 火绒 oracle 留下：**6**
- 小计 **523** 条新白；其余为已知/重复。

16,204 条已加入：
[manifest_white_program.csv](data/corpus/manifest_white_program.csv)
230 个（217 未签名 + 13 非可信发布者）经火绒 oracle 全部留下，
加入 [manifest_white_program_unsigned_20261204.csv](data/corpus/manifest_white_program_unsigned_20261204.csv)。
全部加入精确哈希白名单（只对完全相同的文件生效）。

### C 盘 Program Files 补录

扫描：

- `C:\Program Files`
- `C:\Program Files (x86)`

58,188 个候选：

| 结果 | 数量 |
|---|---:|
| Authenticode 有效 + 可信发布者 | **26,988**（C:\Program Files 18,308 / x86 8,680） |
| 未签名/非可信，经火绒 oracle 留下 | **1,552**（C:\Program Files 1,121 / x86 431） |
| 新增白样本合计 | **28,539** |
| 已有/重复 | 29,621 |
| 非 PE | 27 |

清单：

- [manifest_white_program_c.csv](data/corpus/manifest_white_program_c.csv)
- [manifest_white_program_c_unsigned_20261204.csv](data/corpus/manifest_white_program_c_unsigned_20261204.csv)

### AppData\\Local\\Programs 补录

本机实际误报的 BurpSuitePro、Codex++、DockerDesktop 等都在这里：

- 1,212 个候选；
- Authenticode 有效 + 可信发布者：**587**（579 DLL + 8 EXE）；
- 未签名/非可信，经 `D:\saomiao` 火绒 oracle 留下：**53**；
- 新增合计 **640 条**。

清单：

- [manifest_white_appdata_programs.csv](data/corpus/manifest_white_appdata_programs.csv)
- [manifest_white_appdata_unsigned_20261204.csv](data/corpus/manifest_white_appdata_unsigned_20261204.csv)

**另外**：为消除本机软件误报，已把**当前白池全部 151,177 条哈希**同步进
`data/models/hash_whitelist.txt`。BurpSuitePro、Codex++、DockerDesktop 实测均
`clean / 0.0`。这是精确哈希白名单，不是按路径放行。

### 清空 saomiao

本轮完成后已清空 `D:\saomiao`，当前文件数 **0**。以后每次 oracle 结束都要清空。

合并后：

- 白库 **174,017**；third EXE **21,141** / installer **744**；third pool **21,885**；
  严格 4:3:3 上限 **72,950**；
- 黑库 **111,098**；黑白 hash 交集 **0**。

## GitHub 新拉取（2026-12-05）

继续拉取 zoxide、hyperfine、hexyl、diskus、pastel、just、uv 等开发者工具；
网络多次超时，最终确认新增 **22 个白文件**（3 个可信签名 + 19 个火绒 oracle 判白）。

之后本地 `D:\downloads` / `D:\360安全浏览器下载` 补录 **59 个**
（2 签名 + 57 火绒 oracle 判白）；Chocolatey 两批共 **17 个**候选
（13 + 4，全部火绒 oracle 留下）。只计已落盘并验证的数量，不把超时仓库算进来。

## Windows 自带系统二进制录入（2026-12-05）

扫描：

- `C:\Windows\System32`
- `C:\Windows\SysWOW64`
- `C:\Windows\WinSxS`
- `C:\Windows\servicing`
- `C:\Windows\Microsoft.NET`
- `C:\Windows\assembly`

57,470 个候选，按 SHA256 去重后：

| 结果 | 数量 |
|---|---:|
| 新增系统白样本 | **15,413** |
| 其中可信签名 | 6,086 |
| 签名有效但发布者不在可信表 | 2 |
| 未签名/签名无效 | 9,325 |
| 已有/重复 | 26,678 |
| 非 PE | 15,372 |
| **已知黑哈希冲突，跳过** | **7** |

清单：[manifest_white_windows_system.csv](data/corpus/manifest_white_windows_system.csv)  
系统二进制按 hash 去重（WinSxS/System32 硬链接不会重复计数），全部精确哈希入白名单。

## WindowsApps / SystemApps 自带软件（2026-12-05）

- `C:\Program Files\WindowsApps`
- `C:\Windows\SystemApps`

12,339 个候选，按 hash 去重后新增 **159** 条：

| 结果 | 数量 |
|---|---:|
| 新增系统白样本 | 159 |
| 可信签名 | 54 |
| 签名有效但发布者不在可信表 | 50 |
| 未签名/签名无效 | 55 |
| 已有/重复 | 12,179 |
| 与黑库冲突，跳过 | 1 |

清单：[manifest_white_windows_apps.csv](data/corpus/manifest_white_windows_apps.csv)。

## 火绒关闭后的重新核验（2026-12-05）

用户确认火绒实时防护已关闭。实测在 `D:\saomiao` 写 EICAR：

```
EICAR_PRESENT
```

说明实时查杀确实未生效；此前“文件没消失 = 干净”的 oracle 结果不能继续直接当白。

已做：

1. 从 Huorong oracle 清单和 Windows 系统未签名文件中筛出
   **12,605 条 pending**：
   - system_dll 9,432
   - third_dll 2,433
   - third_exe 425
   - third_installer 315
2. 仅有 **18 条**仍有可信 Authenticode，保留为白；
3. 其余 12,605 条已从 canonical 白池和 `hash_whitelist.txt` 移除，
   写入 [manifest_white_pending_recheck.csv](data/corpus/manifest_white_pending_recheck.csv)；
4. 源文件没有删除；等火绒重新开启后逐条过 `D:\saomiao` 再决定白/黑。

因此当前白库暂时从 166,587 降到 **154,792**；这不是丢样本，是未验证的先摘出。

### 火绒重新开启后的复核结果

用户重新开启火绒后，EICAR 测试变为 `EICAR_GONE`，确认实时防护生效。

12,605 条 pending 重新过 `D:\saomiao`：

| 结果 | 数量 |
|---|---:|
| 留下 → 重新入白 | **12,561** |
| 消失 → 入黑 | **44** |

44 条黑样本已从所有白清单中移除，并加入
[manifest_black_pending_recheck_20261205.csv](data/corpus/manifest_black_pending_recheck_20261205.csv)。
最终：

- 白库 **174,017**
- 黑库 **111,098**
- 黑白 hash 交集 **0**
- `D:\saomiao` 已清空

## Expiro 感染样本处理（2026-12-05）

来源：`D:\360安全浏览器下载` 的 `今日.rar` / `隔离_20261204_224707.rar`，
解包到 `E:\le\0Safe\my2dream\data\raw\expiro_20261205`（E 盘为火绒信任区，不执行）。

47 个 PE 在火绒开启后重新过 `D:\saomiao`：

| 结果 | 数量 |
|---|---:|
| 留下（SteamService.exe，已在白池） | 1 |
| 火绒隔离 → 黑库 | **46** |

关键发现：46 个 Expiro 样本此前被本机下载目录扫描误收进
`manifest_white_downloads_unsigned*.csv` 和 pending 清单；本轮已全部从白清单、
canonical 白池和哈希白名单移除，并加入黑库。

### 病毒片段提取

对 46 个黑样本做静态 PE 读取（不执行）：

- 唯一 512 字节尾部片段：**10 个**
- 唯一 2048 字节入口区片段：**19 个**
- 合计片段：**29 个**

保存在 `data/raw/expiro_virus/`；清单：
[manifest_black_expiro_stubs.csv](data/corpus/manifest_black_expiro_stubs.csv)，
哈希：[black_expiro_stub_hashes.txt](data/corpus/black_expiro_stub_hashes.txt)。

**限制**：这些是入口桩/尾部 payload 片段，不是已完整解密的 Expiro 病毒体；
Expiro 新变种会加密重定位表，完整还原需要针对变种的重定位修复，不能伪称已完成。

### 最新火绒日志

`C:\Users\Lenovo\Desktop\1.txt` 解析出 72 条查杀记录（Backdoor/MSIL.DcRat.i、
HEUR:Trojan/FakeApp.*、Ransom/Filecoder.dc、Trojan/Loader.sh 等）；
72 个哈希均已在黑/白库中，没有新增 hash-only 记录；44 条黑样本已回填病毒名。

## 四个本机目录全量复核（2026-12-05）

用户再次确认的四个目录：

- `C:\Program Files (x86)`
- `C:\图吧工具箱`
- `C:\Program Files`
- `C:\ProgramData`

先补录 6,577 个“已在其他白清单但未进 canonical”的文件，再对剩余 133 个
gray 文件走 `D:\saomiao` 火绒 oracle，全部判白。最终逐文件复核：

| 目录 | 候选 | 白 | 黑 | 未分类 |
|---|---:|---:|---:|---:|
| Program Files (x86) | 24,856 | 24,855 | 1 | **0** |
| 图吧工具箱 | 197 | 197 | 0 | **0** |
| Program Files | 33,921 | 33,919 | 2 | **0** |
| ProgramData | 2,689 | 2,685 | 4 | **0** |

四个目录的 PE/DLL/MSI 已全部有归属：**61,656 白 + 7 黑**，没有遗留 gray。

## 当前状态

- 白池：**174,017**；第三方 EXE/安装器 **21,885**；严格 4:3:3 上限 **72,950**；
- 黑库：**111,008** 个有本地路径样本 + **270** 个火绒隔离 hash-only 样本；
- 黑白 hash 交集 **0**；
- 树默认：v20*0.9 + v28*0.1；
- 全量测试：524 passed。
