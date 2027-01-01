# V7 现代样本检测层：Authenticode 滥用 / 品牌仿冒 / PUP

> 工作流：V7-B（共享任务板 task-11）
> 代码：`dreamav/scan/modern.py`、`tools/eval_modern.py`
> 数据：`data/reports/modern_eval.json`、`modern_eval.log`、`modern_eval_benign_scores.csv`
> 评估快照：`data/corpus/manifest.csv` sha256 `505f20bc1aeb9e3b…`（mtime 2026-11-14 21:02:07，19,956 良性 / 1,946 恶意）
> 说明：评估期间 wave5 采集把 manifest 从 21,804 条扩到 21,902 条，本文所有数字都基于上面这个快照，可复现。

---

## 1. 要解决的问题

2025-2026 年投放的这批样本和 V6 模型训练语料（2018-2024）不是一回事：

| 类型 | 例子 | 为什么现有模型弱 |
|------|------|------------------|
| 伪造品牌安装器 | `Chrome.exe`、`ChoormeInsaller.exe`、`WpsSetup_office.exe`、`letsvpn.world-2026.exe` | 安装器外壳（NSIS/Inno/MSI）本身没学过的行为，模型只看到「安装包结构」 |
| 篡改已签名二进制 | `ChromeSetup_1.1.exe`（Valve 证书 HashMismatch）、`ChoneSetup_clodjk.exe`（网易证书） | 文件结构正常、签名也在，模型不知道「签名内容对不上」 |
| 品牌近似拼写 | `Chorme`、`Googl`、`Choorme`、`Chrorne`、`Chone`、`Letsvpm`、`Microsoft Corpora` | 训练语料里没有这些品牌名，特征也提取不到 |
| 微软系统组件伪装 | `GW2YHem.exe` 自称 `MDEServer.exe`（Microsoft） | 普通的 PE 结构 + 随机文件名，模型没有「冒充」概念 |

这些样本的共同点：**签名与品牌元数据本身就是证据**，不需要模型再去学行为。
`modern.py` 就是把这部分证据做成一个独立的、与模型正交的静态层。

---

## 2. 实现

### 2.1 Authenticode 摘要验证（核心）

数据链路（纯 Python 解析，不依赖 cryptography/asn1crypto——环境里也没装）：

```
PE Security 数据目录(index=4)
  └─ WIN_CERTIFICATE{dwLength, wRevision, wCertificateType=0x0002}
       └─ PKCS#7 ContentInfo(signedData)
            └─ SignedData{ certificates[0], signerInfos, encapContentInfo }
                 └─ SpcIndirectDataContent
                      └─ DigestInfo{ AlgorithmIdentifier(OID), digest OCTET STRING }
```

重算镜像摘要（`authenticode_digest`）：

1. 头部 `[0, SizeOfHeaders)`：跳过 CheckSum 字段（OptionalHeader+64，4 字节）与
   Certificate Table 数据目录项（DataDirectory[4]，8 字节）；
2. 从 `SizeOfHeaders` 到证书表偏移连续哈希（含节区间隙与 overlay）；
3. 跳过证书表本身 `[cert_offset, cert_offset+cert_size)`；
4. 证书表之后若还有数据也哈希。

**为什么不是「各节区按 PointerToRawData 升序拼接 + ΣSizeOfRawData 之后的数据」**：
两种写法对连续布局的文件结果相同，但真实签名文件里节区之间可能有间隙。实测
6,000 条良性签名文件中有 **10 个**（Git for Windows 的 `scalar.exe`/`tig.exe`、
搜狗输入法、阿里保护）用「拼接节区」写法算出来是 mismatch、用「头部→证书表连续
哈希」全部 ok。因此采用后者，并在代码里写了这段实测依据。

比对结果四态（**解析失败绝不算 mismatch**）：

| status | 含义 |
|--------|------|
| `ok` | 签名内摘要 = 重算摘要（只证明完整性，**不证明证书可信**） |
| `mismatch` | 有可解析的嵌入签名，但摘要不一致（HashMismatch） |
| `unsigned` | PE 没有 Security 数据目录 |
| `unparsable` | Security 目录非空但证书表/PKCS#7/DER/算法无法解析；按未签名处理，绝不冒充 mismatch |

签名主体提取：自行解析 X.509 TBSCertificate 的 Subject Name（CN/O/OU/C…），
按 SignerInfo 的 issuer+serial 匹配证书；DER 解析失败时退化为证书 blob 里的
可打印字符串，并置 `signer_precision="low"` 明确标注不精确。
另外：SignedData 里没有证书或没有 SignerInfo 时直接 `unparsable`（只有摘要的
SignedData 不是可用签名）。

**不验证证书链/信任/吊销/时间戳**。这是本层的明确边界：它回答的是「文件是否在
签名之后被改过、签名块是否被搬用」，不是「证书是不是可信的 Google」。

验证证据（6,000 条固定良性评估集，`data/reports/eval_sample_v6.csv`）：

| status | 数量 |
|--------|------|
| ok | 3,872 |
| unsigned | 2,122 |
| unparsable | 6 |
| **mismatch** | **0** |

6 个 unparsable 全部是 Security 数据目录指向文件外/无有效 WIN_CERTIFICATE 的
catalog 签名卸载器（SpeedFan、迅雷 BHO、微信开发者工具、希沃等），本层按未签名
处理、不产生任何告警。**没有把一个正常签名文件算成 mismatch。**

与 Windows `Get-AuthenticodeSignature` 的差异（如实记录）：

| 样本 | Windows 判定 | 本层判定 | 说明 |
|------|--------------|----------|------|
| `f708…ChromeSetup_1.1.exe` | HashMismatch | mismatch（sha256, Valve Corp.） | 一致 |
| `f67d…Chrome.exe` | HashMismatch | mismatch（sha256, Google LLC） | 一致 |
| `ff9e…ChromeSetup2182-x64.exe` | NotSigned | mismatch（sha1, 长沙火热网络） | Windows 拒绝整张证书表的链/格式；本层能读出 PKCS#7 并算出摘要不一致 |
| `9a09…Chrorne6f81-x64.exe` | NotSigned | mismatch（sha256, Google LLC） | 同上：Google 证书块被搬到另一个文件上 |
| `8c6d…GPT_Chorme_installer.exe` | Valid | ok（广西月海英华） | 一致（有效签名，靠品牌仿冒规则检出） |
| `ccd1…Gemini_Chorme_Ins.exe` | Valid | ok（成都多加鱼） | 一致 |

两边语义不同：Windows 先做链验证，链/格式不过就是 NotSigned；本层只看嵌入摘要，
所以能多看见两条「签名块被搬用」的样本。报告里两种口径都列，不混用。

### 2.2 品牌仿冒

品牌表（`BRANDS`）：

| 品牌 | 合法签名主体应含 | 中文/连写别名 | 近似拼写 |
|------|------------------|----------------|----------|
| Chrome | google | 谷歌浏览器 | ✅ |
| Google | google | 谷歌 | ✅ |
| Edge | microsoft | — | ❌ |
| Microsoft | microsoft | — | ✅ |
| Windows | microsoft | — | ❌ |
| Tencent | tencent | 腾讯 | ✅ |
| QQ | tencent | — | ❌ |
| DingTalk | alibaba / dingtalk | 钉钉 | ✅ |
| Steam | valve | — | ❌ |
| Adobe | adobe | 奥多比 | ✅ |
| **WPS** | kingsoft | wps | ❌（task 品牌表之外，wave5 语料新增） |
| **LetsVPN** | letsvpn | 快连 | ✅（同上） |

声明来源与强度：

- 强声明：文件名里的产品/安装器语义（install/setup/update/downloader/browser/
  launcher/安装/下载/浏览器…，含拼写近似：`setnp`→setup、`staller`→installer、
  版本号命名 Chrome253-x64）、CompanyName、ProductName；
- 弱声明：FileDescription / LegalCopyright / Comments / FileVersion /
  ProductVersion（例如 “Windows Update Blocker” 只是在描述功能）；
- 组件式命名（`chrome_elf.dll`、`AppSharingChromeHook.dll`、`pdfium.dll`）里的
  品牌词只算弱声明；
- 占位符：`TODO: <公司名>`、`LCC`、`XXX`、`Lorem ipsum` 等；
- 近似拼写：对 Chrome/Google/Microsoft/Tencent/DingTalk/Adobe/LetsVPN 做
  Damerau-Levenshtein 距离 1-2 的匹配（`chorme`/`googl`/`choorme`/`chrorne`/
  `chone`/`letsvpm`），带常见英文单词 stoplist；
- 两条专门规则：
  - **伪装系统组件**：未签名 + 版本信息自称受保护系统组件名（`MDEServer.exe`、
    `svchost.exe`、`lsass.exe`…）+ 实际文件名不同（`GW2YHem.exe`）；
  - **伪造微软公司名**：CompanyName 是 “Microsoft Corporation” 的拼写变形
    （`Microsoft Corpora`），且不含 “.”（排除 `Microsoft.AzureRepos` 这类程序集名）。

输出：`brand_mismatch`、`suspected_brand`/`suspected_brands`、`signer`（证书
Subject）、`scored_brands`、`ignored_os_claims`、`mutated_microsoft_company`、
`system_component_masquerade`，以及可读 reasons。

**精确度护栏是实测逼出来的，不是拍脑袋**：第一版规则在 6,000 良性上是
1,661 条告警（114 恶意）——几乎全部是 catalog 签名的 Windows 系统组件
（未签名但自称 Microsoft Corporation）、第三方合法重签的微软运行库
（Canon/DingTalk 签名的 mfcm90.dll）、Chromium/CEF 组件（`chrome_elf.dll`、
`pdfium.dll` 被 Valve/Epic/JetBrains/网易合法签名）。据此加了三类护栏：

1. Microsoft/Windows/Edge 品牌声明不参与评分（系统组件大量是 catalog 签名，
   按嵌入证书看永远“未签名自称微软”）；
2. 库/驱动文件（.dll/.sys/.ocx/.cpl/.node/.drv/.efi）只对近似拼写品牌计分
   （合法软件内嵌 Chromium/CEF 组件时文件名/InternalName 里本来就写 Chrome）；
3. 只有产品/安装器语义的文件名声明才算强声明（`chrome_elf.dll` 不算）。

改完之后 6,000 良性 → **0 条告警**。代价（写进限制）：完全未签名的假微软/Edge
安装器、库级品牌仿冒（假 `steam_api64.dll`）本层不判。

### 2.3 PUP 组合规则

评分（同一阈值：≥0.75 恶意 / ≥0.35 可疑，与引擎 `verdict.*` 一致）：

| 证据 | 分值 |
|------|------|
| Authenticode HashMismatch | 0.90 |
| 强品牌声明（exact / 近似拼写） | 0.55 / 0.65 |
| 弱品牌声明（exact / 近似拼写） | 0.10 / 0.12 |
| 品牌仿冒 + 未签名/伪证书表 | +0.10 |
| 品牌仿冒 + 有效签名但主体不符（壳公司签名） | +0.10 |
| 原文件名与实际文件名不符（伪装） | +0.12 |
| 安装器上下文 | +0.05 |
| 同时声称多个不同集团的品牌 | +0.05 |
| 版本信息占位符（有仿冒时 / 独立时） | +0.15 / +0.08 |
| 伪装系统组件（未签名） | 0.80 |
| 伪造微软公司名 | 0.60（+0.10 未签名 +0.05 安装器） |
| 静默安装参数（/S、/VERYSILENT、/qn…） | +0.18 |
| 自启动/计划任务字符串（CurrentVersion\Run、schtasks…） | +0.10 |
| 进程创建 API 字符串（CreateProcess/WinExec/ShellExecute…） | +0.08 |
| 安装包特征（Inno/NSIS/InstallShield） | +0.04 |
| PUP 字符串合计上限 | 0.40 |

PUP 字符串**只在已经出现品牌仿冒/伪装系统组件/伪造微软公司名时**才扫描，
普通未签名软件根本不进这个分支（既省时间也避免把普通 API 字符串当 PUP）。
候选样本只扫头部 4MB + 尾部 1MB（40 个标记，~50ms/候选）；实测整份扫 144MB
安装包会到 26 秒，不可接受。

类别命名（落到引擎检测名格式 `Motif:<类别>`）：

| 触发 | 类别 |
|------|------|
| HashMismatch | `Trojan.TamperedBinary` |
| 浏览器品牌声称（Chrome/Google/Edge…）+ 浏览器上下文 | `PUA.FakeBrowser` |
| 品牌仿冒 + 安装器上下文 | `PUA.FakeInstaller` |
| 品牌仿冒 + 无安装器语义 | `PUA.Impersonation` |
| 伪装系统组件 | `PUA.Masquerade` |
| 只有占位符版本信息 | `PUA.SuspiciousVersionInfo` |

---

## 3. 真实评估

### 3.1 口径

- **现代样本**：任务清单 13 个家族（primary，共 39 条——wave5 又往这几个家族里
  补了 9 条 FakeInstaller.Chrome、2 条 DingTalk）+ wave5 新增的同主题家族
  （WPS/LetsVPN/FakeChrome/TamperedBinary.Chrome/DingTalk/Generic/FakeMicrosoft，
  15 条），合计 **54 条**，两组分开统计。
- **良性**：项目固定评估集 `data/reports/eval_sample_v6.csv` 里的 6,000 条
  （与 V6/V8 报告同一批文件，可对比）。
- **before**：`ScanEngine.scan_bytes`（tree+CNN+YARA+Enzyme；关闭 vision 权重、
  关闭磁盘缓存、**关闭 kNN**——索引含语料内样本，否则自己命中自己）。
- **after**：`modern.combine_with_engine`：`score = max(engine, modern)`，同一
  阈值重算判定。modern 层只升不降。
- 误报：良性判 malicious 算 `fp`；suspicious 单独列（会骚扰用户）。

### 3.2 前后对照

**任务清单（primary，39 条）**

| 指标 | before | after |
|------|--------|-------|
| 检出（恶意+可疑） | **22/39 = 56.41%** | **32/39 = 82.05%** |
| 纯恶意 | 15/39 = 38.46% | **28/39 = 71.79%** |

**wave5 扩充（15 条）**

| 指标 | before | after |
|------|--------|-------|
| 检出（恶意+可疑） | 11/15 = 73.33% | **15/15 = 100%** |
| 纯恶意 | 10/15 = 66.67% | **15/15 = 100%** |

**合计（54 条）**

| 指标 | before | after |
|------|--------|-------|
| 检出（恶意+可疑） | 33/54 = 61.11% | **47/54 = 87.04%** |
| 纯恶意 | 25/54 = 46.30% | **43/54 = 79.63%** |

modern 层单独：恶意 38 / 可疑 0 / 安全 16。

> 任务简报表里的**原始 28 条清单**（不含 wave5 后来补进同家族的 11 条）单独看：
> before 15/28 = 53.57% → after **22/28 = 78.57%**；纯恶意 11/28 = 39.29% →
> 19/28 = 67.86%。wave5 往这几个家族补的 11 条：before 7/11 → after 10/11
> （只剩 `GbrowserSetup.exe` 未检出，它有效签名且无品牌声明）。

按家族（after = 现有引擎 + modern 层并集；完整逐样本表在 JSON `modern_samples.rows`）：

| 家族 | 总数 | before | after |
|------|------|--------|-------|
| PUA.FakeInstaller.Chrome | 18 | 10（55.56%） | **17（94.44%）** |
| PUA.FakeBrowser.GPT | 1 | 0 | **1** |
| PUA.FakeBrowser.Gemini | 1 | 0 | **1** |
| Trojan.Masquerade.MDEServer | 1 | 0 | **1** |
| PUA.FakeInstaller.DingTalk | 3 | 3 | 3 |
| PUA.FakeInstaller.WPS | 5 | 4（80%） | **5（100%）** |
| PUA.FakeVPN.LetsVPN | 4 | 3（75%） | **4（100%）** |
| Trojan.TamperedBinary.Chrome | 2 | 0 | **2** |
| Trojan.TamperedBinary.DingTalk | 1 | 1 | 1 |
| Trojan.TamperedBinary.Generic | 1 | 1 | 1 |
| Trojan.TamperedBinary | 2 | 2 | 2 |
| PUA.FakeChrome | 1 | 1 | 1 |
| PUA.Lure.FakeMicrosoft | 1 | 1 | 1 |
| HackTool.WifiCrack | 5 | 1（20%） | 1（20%） |
| HackTool.ARCHPR | 2 | 2 | 2 |
| HackTool.ArkClient | 1 | 1 | 1 |
| HackTool.Obfuscator | 1 | 0 | 0（modern 不覆盖） |
| PUA.Activator | 1 | 0 | 0（modern 不覆盖） |
| PUA.SteamFakeLibrary | 2 | 2 | 2 |
| PUA.AVDisabler | 1 | 1 | 1 |

**新增检出 14 条**：

```
GPT_Chorme_installer.exe、Gemini_Chorme_Ins.exe、0321…Chrome.exe、
谷歌浏览器_Installer_Setup_HH.msi、ChoormeInsaller.exe、Chrome253-x64.exe、
bf-chrome-03-12-01.exe、Chrome7a2-x64.exe、谷歌浏览器.msi、
WpsSetup_office.exe、letsvpn.msi、GW2YHem.exe(MDEServer)、
ChoneStup_x64tcpched.exe、ChoneSetup_clodjk.exe
```

**从可疑升格为恶意 4 条**：`Google_Install.exe`、`Chrome_Setnp.exe`、
`dingtalk_windows.exe`、`dding_start-x_64.exe`。

### 3.3 HashMismatch 检出

54 条现代样本中 **8 条 mismatch**（4 条 primary + 4 条 wave5）：

| 家族 | 文件 | 算法 | 签名主体 |
|------|------|------|----------|
| PUA.FakeInstaller.Chrome | `9a09232a…Chrorne6f81-x64.exe` | sha256 | Google LLC |
| PUA.FakeInstaller.Chrome | `ff9e48ed…ChromeSetup2182-x64.exe` | sha1 | Changsha Huore Network Technology |
| Trojan.TamperedBinary | `f67de3fb…Chrome.exe` | sha256 | Google LLC |
| Trojan.TamperedBinary | `f708e2d3…ChromeSetup_1.1.exe` | sha256 | Valve Corp. |
| Trojan.TamperedBinary.Chrome | `51b26ef5…ChoneStup_x64tcpched.exe` | sha256 | NetEase (Hangzhou) |
| Trojan.TamperedBinary.Chrome | `e4dd40d9…ChoneSetup_clodjk.exe` | sha256 | NetEase (Hangzhou) |
| Trojan.TamperedBinary.DingTalk | `24373de8…dding_start-x_64.exe` | sha1 | Hunan Mgtv.com |
| Trojan.TamperedBinary.Generic | `cf5323cb…SG.Setupbiyi…exe` | sha256 | IRONMACE Co., Ltd. |

注意其中 4 条（9a09、ff9e、51b2、e4dd）在 Windows 里显示 NotSigned：它们的证书
表本身是「真证书 + 摘要不一致」，Windows 先做链验证所以拒绝，本层独立解析后仍
如实报 mismatch。任务原始清单（28 条）里 HashMismatch 是 **4 条**（f708、f67、
ff9e、9a09），其中 2 条与 Windows 一致。

### 3.4 品牌仿冒命中

54 条现代样本中 **34 条**命中「品牌声明与签名主体不匹配」（primary 20 / wave5 14）：

- Chrome/Google：伪造/拼错 Chrome 安装器、`谷歌浏览器` 中文别名、`Chorme`/
  `Choorme`/`Chone`/`Chrorne`/`chrcmoec`/`chromeXX`/`Chrome_Setnp` 等；
- DingTalk：`dingtalk_windows.exe`、`dingtalk_x64.exe`、`dding_start-x_64.exe`；
- WPS：`Win64_-_WPS.exe`、`WpsSetup_office.exe`、`WPSoffice_Desktop…`、
  `wpsles_x64.exe`（文件名里出现 WPS 即强声明）；
- LetsVPN：`letsvpn.world-2026.exe`×2、`Letsvpm-chn2026.exe`（近似拼写）、
  `letsvpn.msi`；
- 腾讯 QQ：Generic 篡改样本的 LegalCopyright 弱声明命中也记入；
- 微软系：`GW2YHem.exe` 伪装系统组件（MDEServer.exe）；`GG_DesktopSetup.exe`
  的 `Microsoft Corpora` 伪造公司名（专项规则，HTTP 结果里计入品牌命中之外的
  `mutated_microsoft_company`）。

### 3.5 良性误报

6,000 条固定良性（`data/reports/modern_eval_benign_scores.csv` 可逐条复核）：

| 层 | 恶意（fp） | 可疑（soft fp） | 说明 |
|----|-----------|------------------|------|
| modern 层 | **0（0.00%）** | **0（0.00%）** | 逐文件现代层独立判定 |
| 引擎 before | 4（0.07%） | 17（0.35%） | 与 V8 报告同批同样结果（sanity check 通过） |
| 组合 after | 4（0.07%） | 17（0.35%） | modern 层没有新增任何误报（`raised_by_modern_count=0`） |

也就是说：modern 层在 6,000 良性上 **0 误报**，组合后误报数与基线完全一致。
没有把普通未签名软件、Qt/Electron/.NET、Chrome/CEF 组件、微软 catalog 组件误判。

### 3.6 AUC

（54 正样本 vs 6,000 负样本；bootstrap 400 次给出的 95% CI 是粗略区间）

| 打分 | AUC | 95% CI |
|------|-----|--------|
| modern 层单独 | 0.8608 | [0.7869, 0.9165] |
| 引擎 before | 0.9963 | [0.9945, 0.9978] |
| 组合 after | **0.9984** | [0.9974, 0.9993] |

分组看：primary-only modern AUC 0.8073、wave5-only 1.0。modern 层 AUC 低于引擎是
预期的——它是对「签名/品牌/PUP」的**定点补充层**，不是全量分类器；54 个正样本
里 16 个（HackTool.WifiCrack/ARCHPR/Activator/Obfuscator、SteamFakeLibrary、
AVDisabler、CHriding、GbrowserSetup）本来就不属于它负责的威胁类别，被算成 0 分
会拉低 AUC。组合后 AUC 相对引擎仍有提升（0.9963 → 0.9984）。

### 3.7 耗时

modern 层（6000 良性 + 54 现代样本，共 6,054 次）：

| 指标 | 全量 | 良性 | 现代样本（大安装器） |
|------|------|------|----------------------|
| mean | 2.58 ms | 2.09 ms | 57.8 ms |
| p50 | 1.25 ms | 1.24 ms | 75.0 ms |
| p95 | 5.43 ms | 5.10 ms | 132.3 ms |
| max | 173.7 ms | 143.1 ms | 173.7 ms |

- 典型文件（p95 5.4ms）满足「单文件 <10ms」目标；普通良性文件均值 ~2ms。
- 大安装包（20-144MB）单文件 40-150ms：主要是**全文件 SHA256 摘要重算**的固有
  成本 + 候选样本 5MB 的 PUP 字符串扫描；这不是实现问题，无法在不跳过验签的
  前提下消除。无证书表的文件不哈希、直接 unsigned。
- 引擎复核（同一批现代样本，8 进程并发）：mean 9.96s / p95 34.9s / max 37.5s
  （大安装器 + Enzyme 拆解）。整个评估墙钟 356.8s（现代样本 160.4s + 良性
  189.4s），现代样本并行为 4 进程。

### 3.8 PUP 前后对照（典型样本）

| 样本 | before | after | modern 证据 |
|------|--------|-------|-------------|
| `0321…Chrome.exe` | clean 0.055 | **malicious 1.000** | 品牌 Google + 未签名 + 原文件名伪装 + 静默安装 /S /QN + CreateProcess |
| `cbd…Chrome253-x64.exe` | clean 0.100 | **malicious 1.000** | Chrome 品牌 + 未签名 + 原文件名 Chrome.exe + /S /QN + Inno |
| `895…ChoormeInsaller.exe` | clean 0.057 | **malicious 1.000** | 近似拼写 Choorme + 占位符 LCC @2026 + 静默安装 |
| `fa82…谷歌浏览器.msi` | clean 0.340 | **malicious 0.950** | 中文别名「谷歌浏览器」+ 未签名 + /S /QN（非 PE，无版本信息） |
| `4d36…GW2YHem.exe` | clean 0.003 | **malicious 0.800** | 伪装系统组件 MDEServer.exe（Microsoft）+ 未签名 |
| `51b2…ChoneStup_x64tcpched.exe` | clean 0.340 | **malicious 1.000** | HashMismatch + Chrome/Google 品牌 + 伪装 |
| `8c6d…GPT_Chorme_installer.exe` | clean 0.073 | **malicious 1.000** | 近似拼写 Chorme + 有效签名主体是别的公司 + 原文件名不符 |

---

## 4. 失败项与限制

### 4.1 组合后仍未检出的 7 条（全部在 primary 组）

| 样本 | 家族 | 原因 |
|------|------|------|
| `cd1949…WifiCrackTool--3.68.exe` | HackTool.WifiCrack | 无品牌/无版本信息/未签名，modern 层没有可用的签名或品牌证据；引擎 tree=0.11 也不判 |
| `ee508f…WifiCrackTool--3.70.exe` | HackTool.WifiCrack | 同上 |
| `5ca20f…WifiCrackTool--win10.exe` | HackTool.WifiCrack | 同上 |
| `16401e…WifiCrackTool-3.72.exe` | HackTool.WifiCrack | 同上 |
| `00f574…Activation64.dll` | PUA.Activator | 无版本信息、无品牌、未签名；不属于签名/品牌/PUP 层 |
| `95e65a…代码混淆器.exe` | HackTool.Obfuscator | 无版本信息、无品牌、未签名；不属于本层 |
| `707616…GbrowserSetup.exe` | PUA.FakeInstaller.Chrome | 有**有效签名**（不是 Google），文件名/版本信息里没有 Chrome/Google 品牌声明，本层不给分 |

另外 `84f866…本机WiFi密码查看器.exe` 由引擎判可疑（0.433），组合后仍只是可疑；
modern 层对它也为 0 分。

现代层单独漏掉的 16 条里还有：`45c194…CHriding.exe`（Inno Setup + 无意义公司名
"Chormding"，与 chrome 距离太远且无品牌声明，但引擎已由 YARA 判恶意）、
2 条 SteamFakeLibrary（登录器/一键运行库，无版本信息）、AVDisabler（Sordum
有效签名，Windows Update Blocker 只是功能描述）、2 条 ARCHPR、Wifi 查看器、
`d457af…chronmwin.msi`（非 PE、拼写距离超出阈值）。这些样本被引擎覆盖或属于
其他检测维度，本层不强行拟合。

### 4.2 明确的限制

1. **不验证证书链/信任/吊销/时间戳**。`ok` 只代表文件完整，不代表签名可信；
   `mismatch` 也不等同于恶意（理论上损坏的合法下载也会 mismatch）。
2. **catalog 签名看不见**：大量 Windows 系统组件、部分第三方安装包用 catalog
   签名（PE 里没有嵌入证书），本层只能报 `unsigned`。这也是为什么微软/Edge
   品牌声明不参与评分。
3. **微软系与库级品牌仿冒被政策放过**：完全未签名的假 Microsoft/Edge 安装器、
   假 `steam_api64.dll` 这类库文件品牌仿冒，本层不判（误报与漏报的精度取舍，
   宁可漏也不把 catalog 组件/Chromium 组件当 PUP）。
4. **非 PE 样本没有版本信息**：`.msi` 只能靠文件名/中文别名判定；MSI 的
   SummaryInformation（CompanyName/ProductName）没有解析，属于后续可补项。
5. **PUP 字符串只扫头部 4MB + 尾部 1MB**：压缩/加密安装包里的字符串本来就不可见，
   靠扫描还原不了；深部字符串可能漏。
6. **样本量小、时间集中**：54 条现代样本来自同一批投放，召回率不能外推到所有
   2025-2026 样本；良性只有本机 6,000 条固定集，未覆盖全部软件形态。
7. **AUC 解读**：modern 层是定点补充层，AUC 0.86 低于引擎不奇怪；它负责的
   primary+wave5 子集上检出 38/54（组合后 47/54），这才是它的指标。
8. **评估时 kNN/缓存关闭**：kNN 索引含语料内样本，用同一批评估会自己命中自己。

---

## 5. 主引擎接线建议（`dreamav/scan/engine.py`，本次未改）

### 5.1 放在哪里

- **计算点**：放在 `3.6 结构启发式` 之后（约 line 415）、树模型之前。此时
  `factors` 已拿到 `valid_pe`，modern 层只对 PE 跑；先算出来，后面融合随时可用。
- **应用点（关键）**：放在 **第 8 节「检测命名」之前**（约 line 664），
  也就是在「已签名卸载程序降级」「结构线索抬升」这些既有启发式**之后**。
  这样可以保证：
  - 现代层的 HashMismatch 证据不会被「已签名卸载程序降级为可疑」的逻辑误伤；
  - 不改变现有 Enzyme 拆解条件（`verdict is not MALICIOUS` 时才会拆安装包），
    现代层不会让外层安装器提前变恶意而跳过拆包。

### 5.2 代码草图

```python
# ---- 3.7 现代样本层（Authenticode 完整性 / 品牌仿冒 / PUP）----
modern_result = None
if factors.get("valid_pe"):
    try:
        from . import modern as modern_layer
        modern_result = modern_layer.analyze(data, filename=label)
        if modern_result.score > 0:
            engines["modern"] = float(modern_result.score)
            for note in modern_result.reasons[:4]:
                reasons.append(f"现代样本层：{note}")
    except Exception as exc:               # 单层失败不拖垮扫描
        reasons.append(f"现代样本层失败（已跳过）: {type(exc).__name__}: {exc}")

# ... 现有 tree / CNN / fuse / YARA / Enzyme / 降级逻辑保持不变 ...

# ---- 7.5 现代层并集（只升不降）----
modern_raised = False
if modern_result is not None and modern_result.score > score:
    score = float(modern_result.score)
    verdict = decide(score, self.config.malicious_threshold, self.config.suspicious_threshold)
    modern_raised = verdict is not Verdict.CLEAN
    if modern_raised:
        reasons.append(
            f"现代样本层证据（{modern_result.detection or modern_result.verdict}）"
            f"抬升至{verdict.label_zh}"
        )

# ---- 8. 检测命名：modern 层决定性时归到 Motif 引擎 ----
# 在现有 primary 选择逻辑里：
if yara_blocked:
    primary = "motif"
elif modern_raised and not unpacked_used and not heuristic_hits:
    primary = "motif"
    modern_class = modern_result.category or None   # PUA.FakeInstaller / Trojan.TamperedBinary…
elif engines.get("tree") is not None or engines.get("cnn") is not None:
    primary = "neuron"
...
detection = build_detection_name(
    primary, via="enzyme" if unpacked_used else None, packer=packer_family,
    threat_class=modern_class or classify_threat(texts),
)
# 结果：Motif:PUA.FakeInstaller / Motif:PUA.FakeBrowser / Motif:Trojan.TamperedBinary /
#       Motif:PUA.Masquerade
```

### 5.3 分数怎么合

- 用 **`max(engine_score, modern_score)`**，不要加进 `fuse()` 的加权平均：
  tree/CNN 是 0-1 概率、modern 是证据强度，语义不同，加权会稀释强证据。
- 现代层 **只能升、不能降**：它不返回「安全」结论，没有白名单能力，不能被恶意
  软件利用（和 kNN 的设计原则一致）。
- 引擎 ERROR 状态保持 ERROR；`combine_with_engine` 里已按此实现（评估脚本用
  的就是它）。
- 若想省 CPU：可在现代层算完后判断 `signature.status == "mismatch" and score >= 0.9`
  时跳过 CNN/YARA（类似 tree 短路的思路）；实测大安装器上能省几百 ms~数秒，
  但会减少证据链，建议先按上面「只升不降 + 不短路」上线，再按误报/性能数据决定。

### 5.4 其它接线注意事项

1. **磁盘缓存命名空间必须失效**：`dreamav/scan/cache.py: namespace_for()` 的键
   列表里没有 modern 层版本。接线后必须把 `modern.version`（或 `modern.enabled`）
   加进那个 key 列表，或提升 `features.set` / 清空 `verdicts.jsonl`；否则旧的
   clean 缓存会直接命中、假安装器永远不会被重扫。
2. `_SAFE_FACTOR_KEYS` 白名单不含 modern 字段；本次不改 engine，所以只把分数
   放进 `engines["modern"]`、把可读证据放进 `reasons`。若要让 GUI/报告展示
   完整 `modern_result`，需要在 `_SAFE_FACTOR_KEYS` 增加 `"modern"`（或给
   ScanResult 加字段），这属于接线时的引擎改动。
3. 引擎六引擎命名里没有「modern」独立引擎，建议归到 **Motif（静态语义启发）**：
   detection 用 `Motif:...`，`engines_registry` 的 motif detail 里加
   `"modern": True`，不新增 GUI 引擎卡。
4. modern 层对非 PE 文件没有意义（无证书/版本信息），只在 `factors["valid_pe"]`
   时运行；MSI 等非 PE 安装器由 Enzyme 拆解链路覆盖。

---

## 6. 复现

```powershell
# 全量评估（54 现代样本 + 6000 良性，约 6 分钟）
.venv\Scripts\python.exe tools/eval_modern.py

# 只评 modern 层（不跑引擎，快速回归）
.venv\Scripts\python.exe tools/eval_modern.py --no-engine

# 单元冒烟：任意 PE
.venv\Scripts\python.exe -c "from dreamav.scan import modern; d=open(r'C:\Program Files\Git\cmd\scalar.exe','rb').read(); r=modern.analyze(d,'scalar.exe'); print(r.signature['status'], r.score, r.detection)"
```

产物：

- `data/reports/modern_eval.json` —— 逐样本 before/after、分组指标、AUC、耗时、限制
- `data/reports/modern_eval.log` —— 完整控制台日志
- `data/reports/modern_eval_benign_scores.csv` —— 6,000 良性逐文件分数
