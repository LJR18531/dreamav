# DreamAV v5 · Stage-2 级联纠错层（真实实现与诚实评估）

> 本项目所有数字均来自 2026-11-14 本机真实运行；模型、特征缓存、逐样本分数、
> 评估 JSON 与日志全部保留在 `data/models/stage2/`。
> 结论先写：**在这份语料与家族隔离切分上，Stage-2 没有改善泛化**——它把基座在
> 固定阈值 0.75 的漏检找回了 13 个，但同时新增 9 个误报；而把基座阈值降到 0.35
> 比它更好。Stage-2 相对「同样在验证集上选阈值的基座」在测试集上 F1 −0.0028、
> AUC −0.0071。根因是内容特征在这个任务上几乎是冗余的：496 维模型里
> **99.985% 的增益来自基座分数派生特征**，325 维 PE 子集增益为 0，138 维新增
> 内容特征只有 1 维被用到（0.015%）。下面给出全部证据与失败分析。

---

## 0. 一句话结论

| 问题 | 回答 |
|---|---|
| 特征设计完成了吗 | 是，**496 维** = 基座派生 33 + PE 可解释子集 325 + 新增内容 138，清单见 [`feature_list.json`](data/models/stage2/feature_list.json) |
| 测试集（家族隔离，n=1668/恶意 367）基座 vs Stage-2 | 基座 @0.75：召回 88.56%、FP 0、F1 0.9393、AUC 0.98649<br>Stage-2 @0.0917：召回 92.10%、FP 9、F1 0.9468、AUC **0.97939** |
| 公平对照（两者都只在 val 上选阈值） | 基座 @0.399：召回 92.37%、FP 8、F1 **0.9496**、AUC **0.98649**<br>Stage-2：召回 92.10%、FP 9、F1 0.9468、AUC 0.97939 → **Stage-2 更差** |
| 留出家族表现 | 见 §6：Stage-2 val→test F1 掉 4.81pp（基座 4.03pp），AUC 掉 2.05pp（基座 1.32pp）；泛化没有变好 |
| 单样本推理耗时 | 特征就绪时 **0.101 ms**（3×LightGBM 均值）；模型加载 45.9 ms；内容特征提取中位 25.4 ms（均值 97.1 ms，含 64MB 大文件） |
| 是否过拟合 | 有明确迹象，见 §7：val 上 Stage-2 略胜基座，test 上全面落后；样本内 fit 上 Stage-2 F1 0.9940 也低于基座 0.9981 |
| 主引擎怎么接 | **默认不要启用**；若保留实验开关，调用点放在 `fuse()` 之后、`decide()` 之前，只对可疑灰区跑，模型缺失/返回 None 时回退基座分数（§9）。当前证据不支持让它替代/修正生产阈值 |

---

## 1. 交付物

| 路径 | 内容 |
|---|---|
| `dreamav/models/stage2.py` | 特征定义/提取、Authenticode 校验、`Stage2Corrector.load()/predict()`、批量推理 |
| `tools/train_stage2.py` | 多进程内容特征提取 + 家族隔离切分 + 3-seed LightGBM + 消融 + `meta.json` |
| `tools/eval_stage2.py` | 唯一测试集入口：基座 vs Stage-2 对照、切片、Top FP/FN、消融、耗时 |
| `data/models/stage2/stage2_seed*.txt` | 主模型（3 seed，22~32 棵树/个，LightGBM 文本格式） |
| `data/models/stage2/stage2_ablation_{base_only,content_only}_seed*.txt` | 两组消融模型 |
| `data/models/stage2/meta.json` | 496 维特征名、阈值、验证集指标、切分、逐种子、特征重要性 |
| `data/models/stage2/features_stage2.npz` | 8337×496 特征、标签/家族/路径、fit/val/test/seen 索引、指纹 |
| `data/models/stage2/train.log`、`eval_console.log` | 训练与最终评估日志 |
| `data/models/stage2/eval_stage2.json` | 全部评估数字（本文所有表格的来源） |

复现命令：

```powershell
# 训练（首次会多进程提取 8337 条内容特征，约 125s；之后命中缓存约 4s）
.venv\Scripts\python.exe tools\train_stage2.py --workers 12

# 评估（会跑一次测试集；--skip-test 只调试 val/seen/fit）
.venv\Scripts\python.exe tools\eval_stage2.py --timing-samples 40
```

重跑更大清单：`--manifest data\corpus\manifest.csv`（默认值），以及
`--scores data\reports\manifest_scores_v5.csv`、`--force-features`、`--seeds`、
`--out-dir` 等参数。特征缓存按 sha 列表 + 内容特征版本生成指纹，换清单会自动失效。

---

## 2. 为什么是 LightGBM（而不是 HistGradientBoosting）

参考工程用 HistGradientBoosting 是因为它的生态里只有 sklearn。本工程基座
（`dreamav/models/tree.py`）已经是 LightGBM 4.7：训练/保存/特征名/增益重要性
全部现成，不引入新依赖；在 4.8k×496 的表格上单模型训练 < 0.3s，早停稳定。
两者同属 GBDT 家族，比较的是「基座 vs 基座+内容纠错」，不是模型库差异。

训练配置（`meta.json.params`）：

```
objective=binary, metric=[auc, binary_logloss], learning_rate=0.04,
num_leaves=31, min_data_in_leaf=30, feature_fraction=0.8,
bagging_fraction=0.8/freq5, lambda_l2=5.0, max_bin=255, num_threads=6
num_boost_round=1500, early_stopping=80（监控第一个指标 AUC）
```

3 个随机种子 `20261114 / 20261115 / 20261116`，概率取均值；
实际早停轮数 **30 / 32 / 22**（AUC 在验证集上很快饱和，这一点后来成了问题，见 §7）。

---

## 3. 特征设计：496 维

### 3.1 基座分数派生：33 维（`base/*`）

对 `tree / cnn / fused` 三个分数各取 6 个变换：`p`、`logit(p)`、`|p−0.5|`、
`log p`、`log(1−p)`、`p²`（18 维），再加 15 个交互/缺失/阈值指示：
`tree−cnn`、`max/min/spread`、`tree_missing`、`cnn_missing`、`tree≥0.5`、
`cnn≥0.5`、`both≥0.5`、`either≥0.9`、`tree≥0.99`、`cnn≥0.99`、
`fused−tree`、`tree×cnn`、`fused−avg_votes`。
缺失引擎填 0.5 并置 missing 标志（本数据集 tree 缺失 28 条，均为良性解析失败样本）。

### 3.2 复用 1653 维基座特征的可解释子集：325 维（`pe/*`）

只保留能向用户解释的组，**明确排除**不可解释的哈希桶与字节空间直方图：

| 组 | 维度 | 说明 |
|---|---:|---|
| general | 16 | 文件大小/全局熵/节区熵/overlay 大小与熵/时间戳/代码比例 |
| header | 32 | PE32/64、节区数、ASLR/CFG、签名目录、.NET、PDB、链接器版本、校验和 |
| sections | 120 | 12 个节区 × 10 个字段：present/entropy/raw_size/raw_to_virtual/characteristics/is_writable/is_executable/is_code/pad_ratio/**packer_hint** |
| imports_agg | 20 | DLL/函数数量、序号导入、13 个关键 DLL 是否出现（kernel32/ntdll/wininet/ws2_32/crypt32/…） |
| suspicious_api | 64 | 人工精选高危 API（注入/进程/提权/服务/注册表/下载执行）是否出现 |
| exports | 16 | 导出数量/名字熵/序号跨度/混淆标志 |
| strings | 9 | ASCII/UTF-16 字符串数量、长度、每 KB 密度、URL/IP/邮箱/注册表粗计数 |
| keyword | 48 | `cmd.exe`/`powershell`/`URLDownloadToFile`/`AppInit_DLLs`/`base64`/`ransom` 等 |

被排除（保留在基座树模型里，不重复喂给 Stage-2）：
`imports_funcs` 512、`imports_libs` 256、`byte_hist` 256、`byte_entropy` 256。

### 3.3 新增内容特征：138 维（`content/*`）

全部在 `dreamav/models/stage2.py` 内部实现，不改公共特征模块。逐字节/字符串提取：

| 组 | 维度 | 具体特征 |
|---|---:|---|
| URL/域名 | 16 | url_count/unique/https_ratio/http_ratio/max_len/mean_len/with_ip/with_port/shortener/suspicious_tld/onion、domain_count/unique/dynamic_dns/punycode/suspicious_tld |
| IPv4 | 5 | count/unique/public_ratio/private/with_port |
| 注册表/路径 | 11 | reg_key_count、Run 键、CurrentVersion、Winlogon、AppInit_DLLs、services、shell\\open\\command、环境变量数、%appdata%、temp、startup |
| 命令行 | 16 | cmd.exe、powershell、-EncodedCommand、隐藏窗口、IEX/DownloadString、WScript.Shell、Shell.Application、mshta、rundll32/regsvr32、bitsadmin/certutil、schtasks、wmic/net、taskkill/vssadmin、bcdedit、net user/group、sc create |
| 凭据 | 5 | `-p` 密码参数、password 词频、参数形态、硬编码凭据、钱包字符串 |
| 编码/混淆 | 4 | Base64 长串数量/最大长度/base64 标记、64+ 长十六进制串 |
| 节区/壳 | 9 | 可疑节区名、壳节区数、非常规节区数、W+X 节区数、高熵节区数、最大节区熵、入口节区熵、零 raw 节区、overlay 内 MZ |
| 熵/overlay | 8 | 4KB 高熵块比例(>7.0/>7.5)、最长高熵游程、块熵均值/标准差、内嵌 PE 数、overlay 比例/大小 |
| 数字签名 | 12 | signed、**signed_digest_ok**、**signed_digest_bad**、cert_count、page_hash_present/records、signer_microsoft/google/valve/known_ca、timestamp、unsigned_claims_microsoft |
| 版本信息伪造 | 16 | 版本信息存在/字符串数/公司名长度、公司名含 **LCC**/TODO/数字/随机串、冒充 Microsoft/Google-Chrome、安装器措辞、原始文件名与 PE 类型不一致、FileVersion TODO、**版本声称微软但签名无效**、版本串含中文、版本串最大熵、公司名为空 |
| 敏感语义 14 类 | 28 | exec / persistence / privesc / evasion / cred / network / crypto / injection / discovery / lateral / exfil / dropper / keylogger / vm_evasion，每类 count+present |
| 杂项/标志 | 5 | 中文诱导词（UTF-16/UTF-8 双编码搜索）、安装器标记、telegram/tor、%comspec%/%systemroot%、setup 命名 |

**签名 HashMismatch 是真算的**：按 Authenticode 规范对「整个文件去掉 checksum 4B、
证书目录项 8B、证书表」重新做 SHA1/SHA256/SHA384/SHA512，并解析 PKCS#7 里**所有**
SpcIndirectDataContent（含嵌套双签名）逐一比对；`signed_digest_bad=1` 表示证书表存在
但文件已被改过。实测校验（与 Windows `Get-AuthenticodeSignature` 对照 79 个真实文件）：

| Windows 状态 | 本模块判定 | 数量 | 说明 |
|---|---|---:|---|
| Valid | signed=1, digest_ok=1 | 33 | 嵌入签名有效 |
| Valid | signed=0 | 26 | 仅目录签名（catalog），文件内无证书表——不伪造结论 |
| NotSigned | signed=0 | 19 | 一致 |
| NotSigned | signed=1, digest_bad=1 | 1 | 证书表存在但摘要对不上（Windows 视为未签名） |

同时验证了页面哈希存在性（kernel32 202 页、git 0 页、msedge 0 页；页面哈希未逐页验证，
只把它作为计数特征）；并用 2 个真实篡改样本验证摘要判定：
`ChromeSetup_1.1.exe`（Valve 证书 + HashMismatch）与 `Chrome.exe`（Google 证书 +
HashMismatch）都得到 `signed=1, digest_bad=1`。

### 3.4 特征生成耗时（真实）

```
8337 条 / 138 维 / 12 进程 / 125.27 s = 66.6 条/秒
PE 解析成功 99.93%（5 条失败降级为零向量 + content/error=1）
```

单条内容特征：中位 **25.4 ms**、均值 97.1 ms（长尾来自 16~64MB 的安装包/大 DLL），
另需读盘中位 19.0 ms。内容特征不计入 0.101ms 的模型推理耗时，见 §8。

---

## 4. 切分与阈值纪律

```
总样本 8337（恶意 1833 / 良性 6504）   ← 与 v5 评估同一批样本
  test   1668（恶意 367）  40 个整族留出，seed=20261114（复现 v5 的测试集）
  pool   6669
    val   979（恶意 199）  从剩余家族再整族留出 32 族，seed=20261115
    fit  4836（恶意 1076）
    seen  854（恶意 191）  fit 的每个家族内部再抽 15%（族内留出）
```

- **阈值只在 val 上选**：Stage-2 阈值 = val 上 F1 最大的阈值（显式扫描；
  不复用 `metrics.best_threshold` 的 Youden J——它会把阈值选到 0.007，不适合误报敏感的杀毒场景）。
- 基座的两条基线：生产阈值 **0.75**（v5 现行），以及**同样在 val 上按 F1 选的 0.399**
  （公平对照：给基座同样的调阈值机会）。
- 测试集只在 `tools/eval_stage2.py` 里跑一次；训练脚本不计算任何测试指标。
- 诚实备注：第一次评估运行时，逐种子表格误把集成阈值套到单种子上（seed 3 F1 显示 0.36
  是阈值错配，不是模型坏），修好后重算了一次**同一批模型、同一阈值**的逐种子报表；
  原始 JSON 保留为 `eval_stage2_run1.json`，模型/阈值未因看测试集而改动。

---

## 5. 主结果：同一测试集上的基座 vs Stage-2

测试集：家族隔离留出，n=1668（恶意 367 / 良性 1301），模型完全没见过这 40 个家族。

| 方法 | 阈值 | TP | FP | FN | TN | 召回 | 误报数 | 精确率 | F1 | AUC | AP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **基座 @0.75（生产）** | 0.750 | 325 | 0 | 42 | 1301 | 88.56% | 0 | 1.0000 | 0.9393 | **0.98649** | 0.97908 |
| **基座 @val-F1（公平）** | 0.399 | 339 | 8 | 28 | 1293 | 92.37% | 8 | 0.9769 | **0.9496** | **0.98649** | 0.97908 |
| 基座 @0.35（可疑档当恶意） | 0.350 | 343 | 11 | 24 | 1290 | 93.46% | 11 | 0.9689 | **0.9515** | **0.98649** | 0.97908 |
| **Stage-2 @val-F1** | 0.0917 | 338 | 9 | 29 | 1292 | 92.10% | 9 | 0.9741 | 0.9468 | 0.97939 | 0.96671 |
| Stage-2 @0.75（直接套基座阈值） | 0.750 | 0 | 0 | 367 | 1301 | 0% | 0 | 0 | 0 | 0.97939 | 0.96671 |
| Stage-2 @同误报（val 上基座 FP=0） | 0.0917 | 338 | 9 | 29 | 1292 | 92.10% | 9 | 0.9741 | 0.9468 | 0.97939 | 0.96671 |
| 消融：只用基座分数（33 维） | 0.0292 | 343 | 13 | 24 | 1288 | 93.46% | 13 | 0.9635 | 0.9488 | 0.97940 | 0.96726 |
| 消融：不用基座分数（PE+内容 463 维） | 0.0936 | 336 | 13 | 31 | 1288 | 91.55% | 13 | 0.9628 | 0.9385 | 0.98203 | 0.97245 |

**怎么读这张表**

1. 对**生产阈值 0.75**：Stage-2 确实挽回 13 个漏检、往回丢 0 个已检出，召回
   88.56%→92.10%，F1 +0.0075。代价是新增 9 个误报（0→9）。
2. 对**同样在 val 上选阈值的基座**：Stage-2 召回低 0.27pp、F1 低 0.0028、AUC 低 0.0071。
   **公平比较下没有改善。**
3. 把基座阈值直接降到 0.35（现有「可疑」档）在测试集上召回 93.46%、FP 11、F1 0.9515，
   比 Stage-2 **又好又简单**——这是最关键的对照。
4. Stage-2 不能套用 0.75：它的概率被压缩在 0.07~0.76（AUC 早停只长到 22~32 棵树），
   0.75 以上没有任何样本。阈值必须用 `meta.json` 的 val 阈值，不能沿用基座阈值。
5. AUC 0.97939 < 基座 0.98649 是**排序能力本身变差**，不是阈值问题。

### 5.1 逐种子稳定性（测试集，每种子各自在 val 上选阈值）

| seed | val 阈值 | 测试 AUC | 测试 F1 | 测试召回 | 测试 FP |
|---:|---:|---:|---:|---:|---:|
| 20261114 | 0.0847 | 0.97948 | 0.94266 | 91.83% | 11 |
| 20261115 | 0.0871 | 0.96653 | 0.94854 | 92.92% | 11 |
| 20261116 | 0.1032 | 0.96895 | 0.94722 | 92.92% | 12 |
| 3-seed 均值 | 0.0917 | 0.97939 | 0.9468 | 92.10% | 9 |

三个种子的测试 AUC 都比基座 0.98649 低 0.7~2.0pp；没有哪个种子在留出家族上
达到基座的排序水平。集成均值把 AUC 拉回到 0.97939，但仍低于基座。

### 5.2 检出交叉表（测试集）

```
基座检出 325 / Stage-2 检出 338 / 恶意 367
Stage-2 找回的基座漏检：13
被 Stage-2 弄丢的基座检出：0
两边都漏：29
基座误报 0 → Stage-2 误报 9（9 个都是新增）
```

找回的 13 个漏检集中在：dataset10（+2，大族）、Poweliks（+2）、
Trojan-Dropper.Win32.Eva（+1）、Win32.FamousSparrow（+1），以及 Cerber、Cryptowall、
EquationLaser、GermanParliament、Nitlove、Duqu/Stuxnet、W32.Duni.A 各 +1。
分家族没有任何家族出现「命中数下降」。

### 5.3 误报 / 漏检具体样本（测试集）

**基座误报 Top10**：无（FP=0）。

**Stage-2 误报（全部 9 个）**：

```
0.5366 base=0.7400 benign C:\Program Files (x86)\EasyShare\uninst.exe
0.4149 base=0.6994 benign C:\Program Files\Tencent\Weixin\Uninstall.exe
0.3963 base=0.6505 benign C:\Program Files (x86)\EasyShare\drivers\usb_driver\amd64\winusbcoinstaller2.dll
0.1790 base=0.6162 benign C:\Program Files (x86)\EasyShare\drivers\usb_driver\i386\WUDFUpdate_01009.dll
0.1772 base=0.6132 benign C:\Program Files (x86)\EasyShare\drivers\usb_driver\amd64\WUDFUpdate_01009.dll
0.1483 base=0.6409 benign C:\Program Files (x86)\Sketchpad5\GSP2EXE.exe
0.1020 base=0.5025 benign C:\Program Files (x86)\Sketchpad5\Control\GSP5ocx.exe
0.0938 base=0.3214 benign C:\Program Files (x86)\Steam\WriteMiniDump.exe
0.0930 base=0.7400 benign C:\Program Files\Huawei\Personal Center\uninstall.exe
```

误报全部是老问题：**已签名卸载器/驱动安装器**（EasyShare、Tencent、Huawei、
Sketchpad、Steam）。基座在 0.75 恰好压住它们（0.32~0.74），Stage-2 的树把
0.5~0.74 的基座分重新映射到阈值以上。

**基座漏检 Top10（Stage-2 只找回了其中一部分）**：

```
0.0040 tree=0.0050 cnn=0.0002 Wiper.BEEP.E            ...\Wiper.BEEP.E__Wiper.BEEP.E.zip::Wiper.BEEP.A.bin
0.0048 tree=0.0060 cnn=0.0000 Wiper.SAPP.IC           ...\Wiper.SAPP.IC__Wiper.SAPP.IC.zip::Wiper.SAPP.A.bin
0.0049 tree=0.0056 cnn=0.0020 SilerFox.NetSupport     ...\6562585009f15155_HTCTL32.DLL
0.0104 tree=0.0061 cnn=0.0279 SilerFox.NetSupport     ...\56ebaf8922749b9a_sysinfo.exe
0.0118 tree=0.0143 cnn=0.0017 Ransomware.Thanos       ...\Ransomware.Thanos.zip::5d406157…
0.0119 tree=0.0056 cnn=0.0367 SilerFox.NetSupport     ...\6ffe12cdfe0a36de_TCCTL32.DLL
0.0150 tree=0.0183 cnn=0.0022 Ransomware.Thanos       ...\Ransomware.Thanos.zip::ae66e009…
0.0194 tree=0.0067 cnn=0.0703 SilerFox.NetSupport     ...\0cff893b1e7716d0_PCICHEK.DLL
0.0230 tree=0.0146 cnn=0.0568 Win32.StrongPity        ...\Win32.StrongPity.zip::b06ab1f3…
0.0303 tree=0.0352 cnn=0.0109 SilerFox.NetSupport     ...\2cc8ebea55c06981_AudioCapture.dll
```

**Stage-2 漏检 Top10**（阈值 0.0917）：

```
0.074721 base=0.284006 Waski.Upatre            ...\Waski.Upatre.zip::1b893ca3…
0.074721 base=0.061575 Win32.FamousSparrow     ...\Win32.FamousSparrow.zip::222d68c0…
0.074721 base=0.179083 Win32.SofacyCarberp     ...\Win32.SofacyCarberp.zip::Win32.SofacyCarberp.bin
0.074721 base=0.118945 SilerFox.NetSupport     ...\b11380f81b0a704e_remcmdstub.exe
0.074721 base=0.257325 Ransomware.Satana       ...\Ransomware.Satana.zip::683a09da…
0.074721 base=0.010449 SilerFox.NetSupport     ...\56ebaf8922749b9a_sysinfo.exe
0.074721 base=0.206417 Win32.FamousSparrow     ...\Win32.FamousSparrow.zip::8dfaa1f5…
0.074721 base=0.230751 Poweliks                ...\Poweliks.zip::dropper.ex_
0.074721 base=0.072553 Win32.StrongPity        ...\Win32.StrongPity.zip::bac8489d…
0.074721 base=0.019425 SilerFox.NetSupport     ...\0cff893b1e7716d0_PCICHEK.DLL
```

注意这 10 条 Stage-2 分数**完全相同（0.074721）**——它们掉进了同一个叶子，
而 val 选出的阈值 0.0917 恰好比这个叶子高一点点。这是「22~32 棵树 + 概率高度
离散」的直接后果，也是阈值迁移脆弱性的证据（见 §7）。

---

## 6. 按切片：留出家族 vs 训练家族

| 切片 | n（恶意） | 方法 | 阈值 | 召回 | FP | F1 | AUC |
|---|---:|---|---:|---:|---:|---:|---:|
| 训练族内留出 `seen` | 854（191） | 基座 @0.75 | 0.750 | 100% | 0 | **1.0000** | 1.00000 |
| | | 基座 @val-F1 | 0.399 | 100% | 4 | 0.9896 | 1.00000 |
| | | Stage-2 @val-F1 | 0.0917 | 100% | 6 | 0.9845 | 1.00000 |
| 留出家族 `test` | 1668（367） | 基座 @0.75 | 0.750 | 88.56% | 0 | 0.9393 | 0.98649 |
| | | 基座 @val-F1 | 0.399 | 92.37% | 8 | 0.9496 | 0.98649 |
| | | Stage-2 @val-F1 | 0.0917 | 92.10% | 9 | 0.9468 | 0.97939 |
| 验证（选阈值）`val` | 979（199） | 基座 @0.75 | 0.750 | 89.45% | 0 | 0.9443 | 0.99968 |
| | | 基座 @val-F1 | 0.399 | 98.49% | 1 | 0.9899 | 0.99968 |
| | | Stage-2 @val-F1 | 0.0917 | 98.99% | 0 | **0.9949** | **0.99984** |
| 样本内 `fit` | 4836（1076） | 基座 @0.75 | 0.750 | 99.72% | 1 | **0.9981** | 0.99999 |
| | | Stage-2 @val-F1 | 0.0917 | 100% | 13 | 0.9940 | 0.99999 |

读法：

- **Stage-2 在 val 上赢，在 test 上输**——val 选阈值/早停的收益没有迁移到真正的
  留出家族；这是最典型的「验证集过拟合」形态。
- 在**训练族内留出**上，基座 @0.75 已经 100% 召回、0 误报，Stage-2 反而因为
  val 阈值更松而新增 6 个 FP（F1 1.0000→0.9845）。也就是说它连「训练分布」都没赢。
- Stage-2 的 val→test 退化幅度大于基座：F1 4.81pp vs 4.03pp；AUC 2.05pp vs 1.32pp。
- 样本内 fit 上 Stage-2 也低于基座 @0.75（0.9940 vs 0.9981）：不是「过拟合到训练集」，
  而是**整个模型的排序能力弱于基座**。

---

## 7. 它是真的提升泛化，还是只在训练分布上拟合？

这是本任务最重要的一问。证据全部指向后者之外的第三种情况：**它连训练分布也没赢，
只是重标定了基座分数，而且在留出家族上重标定反而变差。**

### 7.1 消融：增益来自哪里

| 模型 | 维度 | 测试 F1 | 测试 AUC | 相对基座 @0.75 F1 | 结论 |
|---|---:|---:|---:|---:|---|
| 全特征 | 496 | 0.9468 | 0.97939 | +0.0075 | 生产阈值上看着有提升 |
| 只用基座分数 | 33 | **0.9488** | 0.97940 | +0.0095 | **和全特征一样甚至更好** |
| 不用基座分数（PE+内容） | 463 | 0.9385 | 0.98203 | −0.0008 | 单独用打不过基座 |
| 基座 @val-F1（无模型） | — | **0.9496** | **0.98649** | +0.0103 | 简单调阈值最好 |

- 全特征比 base-only 低 0.0020 F1 → **325 维 PE 子集 + 138 维内容特征没有带来正收益**。
- 内容单独 AUC 0.98203 看似不差（接近基座 0.98649），但它的阈值迁移更差
  （测试 F1 0.9385），且 FP 13 / FN 31，不能作为替代品。

### 7.2 特征重要性：内容特征几乎没被用

用 seed 20261114 模型（30 棵树）的增益统计：

| 特征组 | 维度 | 增益占比 |
|---|---:|---:|
| 基座分数派生 `base/*` | 33 | **99.9848%**（seed 20261114） |
| PE 可解释子集 `pe/*` | 325 | **0.0000%**（0 次分裂） |
| 新增内容 `content/*` | 138 | **0.0152%**（138 维里只有 1 维被用过：`content/vm_evasion_count_log`） |

三个种子分别统计：base 组增益占比 99.9848% / 99.9964% / 99.9958%，PE 子集均为
0.0000%，content 组 0.0152% / 0.0036% / 0.0042%，每个种子也都只用到了 1 维内容
特征（seed2 用的是 `content/max_section_entropy`）。Top 8 全部是基座分数的
`log(1-p)` / `logit` 变换；第 9 名才是内容特征，增益占比 0.00015%。
这意味着：**Stage-2 实际学到的只是一个基座分数的非线性重标定**，内容特征在贪心
分裂里永远排不到前面，因为基座分数已经把 1653 维特征的信息压缩过了。

### 7.3 为什么概率被压缩、阈值迁移脆弱

- AUC 早停让模型只长到 **30 / 32 / 22 棵树**（学习率 0.04），验证 AUC 几乎饱和，
  但概率没校准：整个测试集的 Stage-2 分数只有几十个不同取值，最高 ~0.76。
- 因此 val 阈值 0.0917 落在两个叶子取值之间；测试集有一大批恶意样本恰好落在
  0.074721 这个叶子上（被漏掉），而一批良性卸载器落在 0.09~0.54（成为新增 FP）。
- 我们**没有**在测试集上重新调阈值（那会变成在测试集上调参）。这个现象本身是
  「验证集阈值不可迁移」的证据，而不是可以靠调数字掩盖的问题。

### 7.4 训练/验证/测试三段的对比

```
基座： fit F1 0.9981 / val F1 0.9443(@0.75) / test F1 0.9393(@0.75)
       fit→test AUC 差 1.35pp
Stage2：fit F1 0.9940 / val F1 0.9949 / test F1 0.9468
       fit→test AUC 差 2.06pp；val→test F1 差 4.81pp
```

Stage-2 的训练集与测试集差距（AUC 2.06pp）大于基座（1.35pp），且在训练族内留出
上打不过基座。**没有「改善泛化」的证据；相反，它把训练分布的细节拟合成了概率尺度，
在换家族后失效。**

---

## 8. 推理接口与耗时

```python
from dreamav.models.stage2 import Stage2Corrector, content_features

corrector = Stage2Corrector.load()          # 默认 data/models/stage2；加载 45.9 ms
content = content_features(data)            # 138 维；中位 25.4 ms，均值 97.1 ms
score = corrector.predict(
    {"tree": tree_score, "cnn": cnn_score, "fused": fused_score},
    content,
    full_pe_vector=feature_vector_1653,     # 可选：主引擎已有，直接复用
)
# score 为 None 表示无法计算（维度/特征错误）→ 调用方必须回退基座分数
```

也可 `corrector.predict(base, raw_bytes=data)` 现抽内容特征，代价多 25~100ms。
`predict_batch()` 用于离线评估（8337 条 0.006 ms/条）。

| 指标 | 实测 |
|---|---:|
| 模型加载（3×LightGBM） | 45.9 ms |
| **单样本推理（特征已就绪，3 seed 均值）** | **0.101 ms**（< 5 ms 要求，约 50× 余量） |
| 批量推理 | 0.006 ms/条 |
| 内容特征提取（含读盘，40 个测试样本） | 中位 25.4 ms / 均值 97.1 ms |
| 内容特征批量提取（12 进程） | 8337 条 125.3 s = 66.6 条/秒 |

接口一致性已实测：同一批特征下 `predict()` 单条与 `predict_batch()` 的分数差
最大 1.4e-17；用 zip 内恶意样本走「读盘 → 内容特征 → predict」端到端也返回
有限分数（不依赖离线缓存）。`predict()` 返回 `None` 的唯一路径是特征维度不合法
（由调用方回退）；内容提取异常会由调用方捕获后回退。

---

## 9. 主引擎怎么接（建议的调用点与回退策略）

**结论先说：当前证据不支持默认启用。** 如果保留为实验开关，建议如下——

1. **调用点**：`dreamav/scan/engine.py` 第 6 步 `fuse()` 返回 `outcome.score` 之后、
   `decide()` 之前（约 441~447 行附近）。此时 `feature_vec`（1653 维）与 `data` 都在手。
2. **只在灰区跑**：`0.05 ≤ score ≤ 0.995` 且 `factors.get("valid_pe")`。明显恶意/明显清白的
   文件不付 25~100ms 的内容特征代价。也可以只在 `verdict == SUSPICIOUS` 时跑。
3. **回退策略**：模型文件缺失、`Stage2Corrector.load()` 失败、`content_features()` 异常、
   `predict()` 返回 `None`、`predict()` 抛异常——一律保留基座 `score`，绝不把失败当 0.5 分。
4. **阈值语义**：Stage-2 输出不是与基座同一尺度的概率（最高 ~0.76），**不能**复用
   `malicious_threshold=0.75` / `suspicious_threshold=0.35`。只能使用
   `meta.json` 里 val 选出的 `threshold`（当前 0.0917）和 `threshold_matched_fp`；
   若还要「可疑」档，必须另外在 val 上校准，本版没有做。
5. **不要用它替代基座**：本次测试 AUC 0.98649→0.97939、公平 F1 −0.0028。若产品目标是
   「少漏检」，测试集上更优且零新增代码的选择是把恶意阈值 0.75 降到 0.35（或把
   0.35 以上一律送人工复核）：召回 93.46%、FP 11、F1 0.9515，优于 Stage-2 的
   92.10%/FP 9/F1 0.9468。
6. 若一定要接，建议权重只作为「复核提示」而不是改判：`reasons.append("Stage-2 重标定
   分 0.93（阈值 0.0917）")`，并把 `engines["stage2"]` 写进结果用于后续分析。

代码骨架（不修改扫描模块，接入时按此实现）：

```python
# after outcome = fuse(...); score = outcome.score
corrected: float | None = None
if self.stage2 is not None and factors.get("valid_pe") and 0.05 <= score <= 0.995:
    try:
        content = stage2_content_features(data)
        corrected = self.stage2.predict(
            {"tree": tree_score, "cnn": cnn_score, "fused": score},
            content,
            full_pe_vector=feature_vec,
        )
    except Exception as exc:
        reasons.append(f"Stage-2 跳过: {exc}")
if corrected is not None:
    engines["stage2"] = corrected
    score = corrected
```

---

## 10. 失败分析：为什么参考工程的收益没有复现

1. **基座已经接近天花板，没有 FP 可降。** 参考工程假阳性 3072→778；我们测试集
   基座 FP=0（全量 6504 良性只有 1 个误报）。Stage-2 想降误报没有对象，只能把
   灰区分数往上推，于是产生 9 个新误报。
2. **良性语料没有「难负样本」。** 6504 条良性是 Windows/Program Files 的真实文件，
   0~1 个 FP；参考工程降 FP 的主战场是 UPX 加壳白文件。我们的语料里没有成规模的
   加壳/破解/PUP 白文件，模型学不到「什么内容像恶意但其实是合法软件」。
3. **漏检类型不适合内容特征。** 测试集 42 个基座漏检集中在：SilerFox.NetSupport
   合法签名 RAT（内容上与正常 NetSupport 组件几乎一致）、Wiper.BEEP/SAPP（古老
   16 位/畸形 PE，几乎没有字符串和导入表）、Sofacy/StrongPity/Thanos（小而干净）。
   这些不是「URL/注册表/版本信息/签名」能分的样本；基座分数 + 家族先验更重要。
4. **内容特征与基座高度冗余。** 基座树模型用的 1653 维已经覆盖节区/导入/字符串/熵/
   签名/壳；Stage-2 再喂一遍 325 维子集，在贪心分裂里永远抢不过基座分数——
   0 次分裂。真正新增的 138 维（URL/命令/版本伪造/签名）在全部 8337 条上只贡献
   0.015% 增益，说明它们与基座分高度相关，或者在这批样本上区分度低。
5. **早停 + 小树导致概率压缩。** 验证 AUC 在 22~32 棵树就饱和，早停把模型停在
   概率未校准的位置；阈值在 val 上选在叶子间隙，换家族后大量样本跨过边界。
   这不是不能修（固定轮数/概率校准/更大模型），但**修完必须在新的留出家族切分上
   重评**，不能在这一轮测试集上再调。
6. **测试集只有 367 个恶意、1301 个良性。** 1 个样本 = 0.27pp 召回 / 0.077pp 假阳性；
   观测到的 0.3~0.8pp 差异在 1~3 个样本量级，任何「提升」都需要重复切分验证。
7. **36 条恶意样本没有基座分数被排除**（wave3 的 18 条假安装包/白加黑 + 另外 18 条），
   正好是签名/版本特征最该发挥作用的样本：其中 `PUA.FakeInstaller.Chrome` 9 条、
   `Trojan.TamperedBinary` 2 条、`PUA.Lure.FakeMicrosoft`、`Trojan.Masquerade.MDEServer`
   等。没有基座分数就无法与 v5 做同口径对照，因此本轮不纳入；下一轮应先补这 36 条
   的基座分数，再重跑（这属于新数据，不是本轮测试集）。

---

## 11. 已知限制

- **良性域偏差**：良性只有 Windows 系统文件 + Program Files，没有第三方灰产/PUP
  白样本。版本信息/签名/公司名特征可能学到「像不像微软/大厂文件」，而不是恶意行为；
  家族隔离切分只能隔离恶意家族，隔离不了良性域偏差。上生产前必须用真实第三方
  软件（加壳安装器、破解补丁、PUP）补测。
- **签名只验证摘要，不验证证书链**：能识别 hash 篡改/伪造证书表，但无法判断
  「证书有效但已吊销/不受信任」；页面哈希只计特征、不逐页验签。
- **内容特征提取较慢**：中位 25ms、均值 97ms；接入生产必须放在灰区或异步，
  否则会明显拖慢全盘扫描（现引擎单文件基准 ~143ms）。
- **36 条恶意样本未评估**（无基座分数），wave3 新型样本的盲区仍在。
- **单次切分**：本轮只有一个 family-disjoint 切分（seed 20261114），
  367 个恶意样本的置信区间约 ±2.6pp（95%）；下一轮应做 5 折家族隔离 CV。

---

## 12. 下一步（按优先级）

1. **补 36 条无基座分数样本的分数**，再按同一流程重训/重评——这是最可能让
   签名/版本特征发挥作用的增量数据。
2. **建「难良性」评测集**：UPX/Themida 加壳的合法软件、安装器、破解工具、PUP 白文件，
   至少几百条；没有 FP 空间，Stage-2 的价值无法证明。
3. **把「重标定」当基线**：isotonic/Platt 校准基座分数 + val 阈值，作为 Stage-2 的
   baseline；如果 Stage-2 打不过它（本轮就是打不过），就不该保留这个复杂度。
4. **修概率尺度**：固定轮数或 logloss 早停 + isotonic 校准；用 5 折家族隔离 CV
   而不是单次切分；避免 1 个叶子值卡住 10 个样本的阈值伪影。
5. **如果只是要少漏检**：先评估把恶意阈值降到 0.35 的产品代价（测试集 FP 0→11），
   这比一个 496 维灰度模型简单、可解释、可回退。
6. 内容特征本身可以保留：`content/signed_digest_bad`、`ver_company_signer_mismatch`、
   `company_has_lcc`、`ps_encoded`、`url_*` 这些是有明确取证价值的信号，适合做
   **规则/证据**而不是 ML 特征——尤其对假 Chrome/银狐语言包这类样本。

---

## 13. 复现与产物校验

```powershell
# 1. 训练（含内容特征提取；日志 data/models/stage2/train.log）
.venv\Scripts\python.exe tools\train_stage2.py --workers 12

# 2. 唯一一次测试集评估（日志 data/models/stage2/eval_console.log）
.venv\Scripts\python.exe tools\eval_stage2.py --timing-samples 40

# 3. 推理接口自检
.venv\Scripts\python.exe -c "from dreamav.models.stage2 import Stage2Corrector, content_features, STAGE2_DIM; c=Stage2Corrector.load(); print('dim', c.meta.feature_dim, 'threshold', c.meta.threshold)"
```

产物：`data/models/stage2/meta.json`、`feature_list.json`、`features_stage2.npz`、
9 个模型文件、`eval_stage2.json`、`train.log`、`eval_console.log`。
关键对照原始 JSON 未手工修改；`eval_stage2_run1.json` 是逐种子报表修正前的
第一次运行（模型与阈值相同，只有逐种子阈值口径不同）。
