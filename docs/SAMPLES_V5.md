# DreamAV 语料扩充 V5 报告（几万级 / 黑白平衡）

> 生成：2026-11-14T19:33+08:00　工具：`data/raw/v5_work/harvest_v5_benign.py`、`tools/fetch_public_samples.py`、
> `data/raw/v5_work/build_extra_v5.py`、`data/raw/v5_work/verify_extra_v5.py`
> 本报告所有数字来自本机真实文件枚举 / 网络实测，**没有执行任何样本**。

## 1. 结论速览

| 指标 | V4 现状 | V5 目标 | V5 实际 | 达成 |
|---|---:|---:|---:|:--:|
| 恶意样本 | 1,869 | ≥ 8,000 | **1,874**（+5） | ❌ |
| 良性样本 | 6,504 | ≥ 20,000 | **19,924**（+13,420） | ⚠️ 差 76 条（99.6%） |
| 总计 | 8,373 | 几万级 | **21,798** | ✅ |
| 恶意:良性 | 1:3.48 | ≈1:2.5 | **1:10.63** | ❌ 更失衡 |
| 恶意家族 | 97 | 更多 | **98**（+1） | — |

- 新增条目全部写入 `data/corpus/manifest_extra.csv`（13,425 条 = 恶意 5 / 良性 13,420），
  与 `manifest.csv` **sha256 零重叠**、内部零重复、**locator 13,425 条全部可读**（校验结果 PASS）。
- `manifest.csv` 本轮**只读未改**（当前 8,373 条，mtime 18:59:08，早于本会话所有写盘操作）。
- 恶意侧只拿到 5 条，是**真实缺口**，不是筛选掉的结果：MalwareBazaar 需要 Auth-Key（401），
  GitHub raw 被网络重置，能用的镜像只有 ~0.2 MB/s，1.4 GB 的公开样本库下载不完（见 §5）。

## 2. 各来源真实条数

### 2.1 恶意侧

| 来源 | 候选/扫描 | 新增入库 | 说明 |
|---|---:|---:|---|
| `data/raw/malware/dataset{1..10}.zip` 重扫 | 949 个可读 PE | **0** | 全部已与 manifest 重复；dataset2 有 808 个条目头损坏（7z 报 Headers Error） |
| 截断包 `dataset1/3/5/6/7` 抢救包（V4 已做） | 760 | 0 | 已并入 manifest |
| `data/raw/thezoo/*.zip` 本地重扫（144 包） | 393 条目 / 112 PE | **0** | 112 个 PE 全覆盖于 manifest |
| `Pyran1/MalwareDatabase`（GitHub，冒烟验证） | 1,702 个样本包 / 1,440 MB | **5** | 只下载了 6 个包做链验证；AES-256 加密包用本机 7z 内存解密成功 |
| D:\LJR\20260419 + 20260712 | 255 个压缩包 / 25.6 GB；Programs.zip 35 条 | **0** | 按 lead 指示收尾，未开新解包轮次（V4 已从中取 53 条证据样本 + 760 条抢救样本） |
| MalwareBazaar | API 探测 | 0 | HTTP 401，缺 Auth-Key |
| 合计 | — | **5** | 家族 `Pyran1.NET`（仓库目录名，非 AV 家族名） |

- 5 条新增均为真实 .NET PE（16,896~196,608 字节），存储在 `data/raw/public/Pyran1__MalwareDatabase.zip`，
  用 `dreamav.data.corpus.read_sample` 逐条回读校验：sha256 一致、PE 头有效。
- 没有把任何普通安装包/系统文件标成恶意；拿不到就记 0。

### 2.2 良性侧（13,420 条新增）

| 根目录 | 新增 | 根目录 | 新增 |
|---|---:|---|---:|
| C:\Windows\WinSxS（多版本组件） | 4,897 | C:\Windows\Microsoft.NET | 336 |
| C:\Program Files (x86) | 2,721 | D:\Program Files (x86) | 233 |
| C:\Program Files | 1,839 | C:\ProgramData | 197 |
| D:\Program Files | 1,956 | E:\Drivers | 181 |
| C:\Windows\System32\DriverStore | 908 | E:\Program Files / vcpkg / SteamLibrary / metasploit | 105 |
| C:\Windows\System32 | 47 | 合计 | **13,420** |

多样性（统计自 `data/reports/harvest_v5_build.json` 与 `harvest_v5_benign.json`）：

- 厂商/组件目录桶：**5,519 个**；`.NET` 程序集 **3,175 条（23.7%）**；Qt（Qt5/Qt6 导入）**117 条**
- 后缀分布：`.dll` 6,311 / `.exe` 1,074 / `.sys` 544 / `.pyd` 465 / `.node` 104 / 其它 32
- 覆盖到 Python 扩展（`.pyd`）、Node 原生插件（`.node`）、内核驱动（`.sys`，DriverStore）、
  DirectShow 滤镜（`.ax`）、控制面板（`.cpl`）、.NET Framework 多版本、WinSxS 多组件版本
- 采集规则：单文件 ≤ 20 MB（超大安装包/游戏资源跳过并计数）、同 `(文件名,大小)` 预去重避免硬链接重复读盘、
  全局 sha256 去重、逐条 PE 头校验（有 5,000+ 后缀像 PE 但实际不是的文件被剔除）

> 注意：良性新增里 WinSxS 占 36%（4,897/13,420），因为 WinSxS 有 11,360 个组件桶、
> 数量上天然占优。第二轮已改为按根目录配额补 `Program Files`/`D:Program Files`/驱动等第三方厂商样本
> （第二轮 8,500 条里 6,509 条来自第三方程序目录）。

## 3. 黑白比例：为什么变成 1:10.6，以及可选方案

V4 是 1:3.48；V5 良性 +13,420 而恶意只 +5，比例被拉到 **1:10.63**。这不是采集失败在良性侧，
而是恶意侧**没有任何可用的新增来源**（见 §5）。给重训方的三个选项：

| 方案 | 做法 | 最终规模 | 比例 | 代价 |
|---|---|---|---|---|
| A（本次交付） | 全部良性入库 | 21,798 | 1:10.63 | 需类别权重 ≈10x benign 或训练时对良性下采样 |
| B（保比例） | 良性只取 55 条 | 8,428 | 1:3.50 | 基本没扩量，违背“几万级” |
| C（折中） | 良性取 2,866 条 | 11,239 | 1:5.00 | 比 V4 失衡，但规模仍小 |
| D（补齐恶意后） | 再把 Pyran1 1,700 包 / cryptware 255 / Da2dalus 163 下完 | 约 23,900+ | 约 1:2.4 | 需要 ~2 小时连续带宽（0.2 MB/s） |

**建议**：先用方案 A 的数据 + 类别权重重训（良性多样性对降 FP 有直接收益）；
如果指标显示良性淹没恶意，再用 `manifest_extra.csv` 里 `label=0` 子集下采样到方案 C 即可，不需要重新采集。

## 4. 多样性 / 去重 / 上限执行情况

- 恶意单家族上限 **500**：本次没有触发（新增仅 1 个目录类家族 5 条）。
- sha256 去重：良性候选 13,739 条，去重丢弃 319 条（同内容不同路径，多来自 WinSxS 硬链接组件）；
  与 `manifest.csv` 零重叠。恶意候选 5 条，零重叠。
- locator 校验：文件类必须存在且大小一致；`zip::entry` 必须 zip 存在且条目存在 —— **13,425/13,425 通过**。
- `manifest_extra.csv` 列与 `manifest.csv` 完全一致：`sha256,label,size,family,kind,locator`。

## 5. 网络源可用性（本机实测，2026-11-14）

| 源 | 结果 | 细节 |
|---|---|---|
| MalwareBazaar `mb-api.abuse.ch/api/v1/` | ❌ HTTP 401 | 自 2024 起强制 `Auth-Key`；本机无 `MB_AUTH_KEY`，未伪造任何样本 |
| bazaar.abuse.ch CSV 导出 | ❌ 405 | 同样需要认证 |
| urlhaus CSV 导出 | ❌ 410 Gone | 接口已下线 |
| raw.githubusercontent.com | ❌ 连接重置 | `WinError 10054`，3 次重试全失败 |
| github.com / jsdelivr / kkgithub / gitmirror | ❌ | 超时 / 连接关闭 / 证书过期 / DNS 失败 |
| **gh-proxy.com（镜像）** | ✅ 可用 | 实测 **204 KB/s**（2,092,956 B / 10.24 s） |
| ghproxy.net（镜像） | ⚠️ 可用但慢 | 45 s 只传 1.33 MB（≈29 KB/s） |
| codeload.github.com（整仓 zipball） | ✅ 可用但慢 | 4.84 MB / 45 s ≈ 107 KB/s |
| vx-underground / zenodo | ❌ 403 | |
| archive.org | ❌ 超时 | |
| hf-mirror.com（HuggingFace 镜像） | ✅ 可达 | 检索到的 malware 数据集是特征 CSV / parquet / HTML，没有 PE 二进制，不可用 |

**结论**：网络不是完全断的，但“不要 Auth-Key 的公开 PE 样本库”在本机带宽下拿 1.4 GB 需要约 2 小时。
已经量化的可下载库存（未下载）：Pyran1 1,658 包/1,440 MB、cryptwareapps 255 PE/287 MB、
Da2dalus 163 PE/137 MB、jstrosch 122 包/794 MB、Endermanch 176 条/266 MB、theZoo 剩余 116 包/298 MB。
这些合计约 **2,500~3,000 条**（其中跨仓库有重复，去重后估计 1,500~2,000 条），
全部下完也只能到 **约 3,400~3,900 条恶意**，仍达不到 8,000 —— 除非能拿到 MalwareBazaar/SOREL 这类需要注册的源。

## 6. 缺口与原因（如实记录）

1. **恶意 ≥8,000 未达成（实际 +5）**：本地 dataset/theZoo 已全部挖尽（重扫 0 新增）；
   D:\LJR 按指示未开新解包轮次；MalwareBazaar 缺 Auth-Key；GitHub raw 被墙、镜像带宽不足。
2. **良性 ≥20,000 差 76 条（19,924）**：两轮采集去重后比目标少 76 条；按 lead 指示不再开第三轮采集，
   若需要补齐，重跑 `harvest_v5_benign.py --target 500` 即可（约 1 分钟，会补进新的良性）。
3. **比例 1:10.6 比 V4 更失衡**：恶意没有增量，良性扩量必然导致比例恶化；缓解方案见 §3。
4. **恶意家族多样性没有实质提升**：只多了 1 个仓库目录类（`Pyran1.NET`），不是真实 AV 家族。
5. **D:\LJR 剩余 255 个安装包/压缩包未拆**：这是本地增量最大的一块（V4 曾从中挖到伪造签名/冒名安装器），
   但需要逐包解包+签名/版本信息研判，本轮时间不够，不写估计值充当统计。

## 7. 复现命令

```powershell
# 良性（第一轮：含 WinSxS；第二轮：按根目录配额补厂商）
.venv\Scripts\python.exe data\raw\v5_work\harvest_v5_benign.py --target 8500
$env:V5_ROOT_PLAN_JSON='E:\le\0Safe\my2dream\data\raw\v5_work\plan_run2.json'
.venv\Scripts\python.exe data\raw\v5_work\harvest_v5_benign.py --target 8500

# 公开源（theZoo 剩余 / GitHub 仓库 / MalwareBazaar）
.venv\Scripts\python.exe tools\fetch_public_samples.py --source thezoo --limit 300 --dry-run
.venv\Scripts\python.exe tools\fetch_public_samples.py --source github --repo Pyran1/MalwareDatabase --limit 1700
.venv\Scripts\python.exe tools\fetch_public_samples.py --source mb --limit 100 --dry-run   # 无 key 会明确报 401

# 汇总 + 校验
.venv\Scripts\python.exe data\raw\v5_work\build_extra_v5.py
.venv\Scripts\python.exe data\raw\v5_work\verify_extra_v5.py
```

## 8. 安全与限制

- 只做静态读取 / 解包 / 哈希 / 存储；未执行任何样本。
- 恶意样本一律保持 zip 形式落盘（下载到的 AES 加密包用本机 `tools/unpack_tools/7z/7z.exe -so` 解到内存，
  重新打包进 `data/raw/public/*.zip`），不落明文 exe。
- 写入范围严格遵守：`data/raw/**`、`data/corpus/manifest_extra.csv`、`tools/fetch_public_samples.py`、
  `docs/SAMPLES_V5.md`、`data/reports/harvest_v5_*`；未改 `manifest.csv` / `dreamav/**` / 其它 tools。
- 统计口径：`label=1` 只给有内容证据的样本；公开仓库样本按仓库目录分类（family 带 `Pyran1.` 前缀，
  避免与 AV 家族名混淆）。

## 9. 产物清单

| 文件 | 内容 |
|---|---|
| `data/corpus/manifest_extra.csv` | 13,425 条新增（恶意 5 / 良性 13,420），列同 manifest.csv |
| `tools/fetch_public_samples.py` | 公开源采集器：`--source mb/thezoo/github`、`--limit`、`--dry-run`、镜像回退、重试、AES 解包、来源 URL+sha256 记录 |
| `data/reports/harvest_v5_build.json` | 合并统计、家族分布、locator 拒绝明细、比例 |
| `data/reports/harvest_v5_benign.json` | 良性第二轮 8,500 条明细统计 |
| `data/reports/harvest_v5_benign_rows.jsonl` | 良性逐条明细（可审计） |
| `data/reports/harvest_v5_public_github_Pyran1_MalwareDatabase.json` | 5 条恶意样本来源 URL + sha256 |
| `data/reports/harvest_v5_dataset_scan.json` | 10 个 dataset zip 重扫（0 新增，808 条损坏） |
| `data/reports/harvest_v5_thezoo_local.json` | 本地 theZoo 重扫（0 新增） |
| `data/reports/harvest_v5_network.json` | 网络源可用性与带宽实测 |
| `data/reports/harvest_v5_ljr.json` | D:\LJR 库存与未开采原因 |
| `data/raw/v5_work/*.py` | 良性采集 / dataset 重扫 / theZoo 重扫 / 汇总 / 校验脚本 |
