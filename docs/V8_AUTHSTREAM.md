# DreamAV V8：大文件流式 Authenticode 校验（>256MB 不再 skipped）

> 全部数字来自 2026-11-14 本机真实运行（`.venv\Scripts\python.exe`，Windows 11 26200，Python 3.12.4）。
> 本模块**不动** 256MB 的分析上限，只把「Authenticode 签名校验」从「必须整份文件在内存里」
> 改成「按需 seek 的流式摘要」，让 283MB 的官方 WeChatSetup.exe 能拿到 `ok / CN=Tencent`，
> 而不是被截断成 `skipped` 后由模型在 256MB 前缀上误判。

---

## 1. 一句话看结果

| 项 | 状态 | 真实证据 |
|---|---|---|
| 流式 API | ✅ | `verify_authenticode_file(path, *, layout_bytes=65536)` → `modern.SignatureInfo`（字段完全同构） |
| 与内存版一致性 | ✅ | **200/200** 个真实 PE 逐字段完全一致（status/signer/算法/摘要/证书计数/error），覆盖 sha256 95 / sha1 14 / md5 7 / sha512 2 个已签名样本 |
| 283MB 官方 WeChat | ✅ | `ok`，`CN=Tencent Technology (Shenzhen) Company Limited`，sha256，**263.0ms / RSSΔ 16.2MB**（整文件读入：259.9ms / RSSΔ 270.1MB） |
| 117MB 篡改 DingTalk | ✅ | `mismatch`，sha1，`签名摘要 24bee590…` vs `重算 be679277…`（与 V8_OVERSIZE 实测一致），**105.3ms / RSSΔ 16.2MB**（整文件读入：104.7ms / RSSΔ 117.4MB） |
| 171MB Chrome MSI | ✅ | 非 PE → `unparsable`，如实报；流式只读文件头，**0.5ms / RSSΔ 0.1MB**（整文件读入：62.8ms / RSSΔ 163.8MB） |
| 256MB 截断路径实证 | ✅ | 按 `_read_capped_with_sha256` 只读前 256MB 时：内存版 `skipped`，流式版 `ok / CN=Tencent` |
| 小文件开销 | ✅ | 20 个 100KB~2MB 真实 PE 交错 A/B：流式 mean 0.54ms，整文件读入 mean 0.49ms（差 0.05ms，阈值 2.74ms） |
| 测试 | ✅ | `tools/test_authstream.py`：**PASS 62 / FAIL 0 / SKIP 0**，7.3s |
| 残留限制 | ⚠️ | 不验证书链/吊销/时间戳、不支持 catalog 签名；只验证第一条非空 PKCS#7 记录 |

---

## 2. 问题：大文件签名为什么会被跳过

`modern.verify_authenticode(data, layout)` 是基于内存字节的实现：Authenticode 摘要必须覆盖
整个 PE 镜像（跳过 CheckSum 字段、Certificate Table 数据目录项与证书表本身），所以调用方
必须把整份文件读进内存。

生产路径 `scan.max_file_bytes` = 256MB，超过上限的文件只把前 256MB 送进分析
（`engine._read_capped_with_sha256`），此时 `verify_authenticode(..., truncated=True)`
只能返回：

```python
# dreamav/scan/modern.py（verify_authenticode）
if truncated:
    if not info.has_cert_table:
        info.status = "unsigned"   # 证书表在头部目录里，截断也能确认未签名
        return info
    info.status = "skipped"        # 摘要必须覆盖整文件 → 无法校验
```

后果是最致命的一类误报：**283MB 的官方 WeChatSetup.exe 明明是有效签名（CN=Tencent），
签名校验却被跳过**，模型只能看截断前缀，于是大体积正版安装包被判恶意。

T5 把这条生产路径原样跑了一遍（不执行样本，只静态读取）：

| 步骤 | 真实输出 |
|---|---|
| `_read_capped_with_sha256(WeChat, 256MB)` | `truncated=True`、`analyzed_bytes=268435456`、整文件 sha256 `c29fc056…d8990`，读取 + 整文件流式哈希 289.4ms |
| `modern.verify_authenticode(prefix, truncated=True)` | `status=skipped`，error「Authenticode 摘要必须覆盖整文件，无法校验 → skipped」 |
| `authstream.verify_authenticode_file(WeChat)` | `status=ok`、`sha256`、`CN=Tencent Technology (Shenzhen) Company Limited`，283.8ms |

---

## 3. 算法

### 3.1 五步流程

1. **解析 PE 头 → Security 数据目录**
   - 预读文件头 `layout_bytes`（默认 64KB），复用 `modern.parse_pe_layout`；
   - 若头部超过预读窗口（或 `SizeOfOptionalHeader` 异常大），退化为
     `_parse_pe_layout_stream`：只 seek 读 0x40 字节 DOS 头、24 字节 NT 头、
     magic 起 240 字节定长字段、`num_sections × 40`（上限 96 项）节区表。
     所有边界判定都以 **file_size** 为界，与 `parse_pe_layout` 以 `len(data)` 为界逐条等价；
   - 从数据目录第 4 项（Security）拿到证书表 `cert_offset / cert_size`。
2. **只读证书表里的 WIN_CERTIFICATE 记录**
   - 与 `modern._win_certificate_blobs` 同一套枚举规则：最多 8 条、长度 <8 或越界即停止、
     4 字节对齐；但**惰性读取**——非 PKCS#7 记录只读 8 字节头，找到第一条
     `type=0x0002` 且非空的记录就只读它自己的 blob（真实签名 1KB~1MB）；
   - 单条记录 blob 上限 `CERT_RECORD_MAX_BYTES = 32MB`（本机 manifest 抽样中
     最大 951KB，见 §7），超过则报 `unparsable` + 「证书表损坏」。
3. **复用 `modern._parse_pkcs7` 解析 PKCS#7**
   - ContentInfo → SignedData → encapContentInfo（SpcIndirectDataContent）→
     DigestInfo，得到摘要算法（sha1/sha256/sha384/sha512/md5）与签名内摘要；
   - 证书/签名者（含多个 SignerInfo 的 issuer+serial 匹配）由同一函数处理，
     本模块不假设只有 1 个 SignerInfo。
4. **流式重算摘要**（核心）
   - `hashlib` 增量喂 `_digest_ranges` 给出的区间，每块默认 8MB；已预读的文件头直接从
     内存切片喂入，不重复读同一段；
   - 峰值内存 ≈ 1~2 个分块（实测 16MB），与文件大小无关。
5. **比对**
   - `hmac.compare_digest(computed, embedded)` → `ok` / `mismatch`；
   - 任何结构问题一律 `unsigned` / `unparsable` + error，**绝不把解析失败当 mismatch**。

### 3.2 摘要区间（与 `modern.authenticode_digest` 等价）

| 顺序 | 区间 | 说明 |
|---|---|---|
| 1 | `[0, CheckSum)` | DOS 头 + PE 头前段 |
| 2 | `(CheckSum+4, CertificateTable目录项)` | 跳过 4 字节 CheckSum |
| 3 | `(CertificateTable目录项+8, SizeOfHeaders)` | 跳过 8 字节 Security 目录项 |
| 4 | `[SizeOfHeaders, cert_offset)` | 节区数据 + 节区间隙/对齐填充 |
| 5 | 跳过 `[cert_offset, min(cert_offset+cert_size, file_size))` | 证书表本身 |
| 6 | `[cert_end, file_size)` | 证书表之后的 overlay 数据同样参与哈希 |

`modern.authenticode_digest` 的实现是 `hash([0,checksum)) + hash((checksum+4,certdir)) +
hash((certdir+8,header_end)) + hash([header_end,cert_offset)) + skip 证书表 + hash(尾部)`，
与本表逐字节同序。文件版与内存版的唯一输入差异是 `file_size = stat().st_size` 代替
`len(data)`；对未截断文件两者恒等。`SizeOfHeaders` 非法、排除区间越界、证书表偏移非法等
校验条件与错误文案也逐条对齐（失败时 status=`unparsable`，error 以「摘要重算失败: 」开头）。

### 3.3 线程安全与副作用

- 无全局可变状态，只用局部 `hashlib` 对象与只读文件句柄，可并发调用；
- 只读、不执行样本、不写文件、不修改 `data`；
- 文件在返回前关闭；`OSError`（不存在/无权限/目录/扫描期间读到 EOF 不够）原样抛给调用方。

---

## 4. API 与返回字段

```python
from dreamav.scan.authstream import verify_authenticode_file

sig = verify_authenticode_file(path, layout_bytes=65536)   # chunk_bytes 可选，默认 8MB
sig.status            # ok / mismatch / unsigned / unparsable（本函数不返回 skipped）
sig.signer_subject    # "C=CN, O=Tencent Technology (Shenzhen) Company Limited, CN=Tencent ..."
sig.algorithm         # sha1 / sha256 / sha384 / sha512 / md5
sig.computed_digest   # 按 PE 规范重算的十六进制摘要
sig.embedded_digest   # PKCS#7 SpcIndirectDataContent 里签名时记录的摘要
sig.has_cert_table / certificate_count / signer_count / error / signer / signer_org
```

- 返回类型就是 `modern.SignatureInfo`，engine 侧可直接替换；`truncated` 恒为 `False`
  （验证的是磁盘上的完整文件，即便调用方只把前 256MB 送进分析）；
- `status` 语义与 modern 层完全一致：`ok` 摘要一致、`mismatch` 签名后被改、
  `unsigned` 头部目录里没有证书表、`unparsable` 证书表存在但结构不可解析；
- 文件读不了 → `OSError`，由调用方决定记 ERROR/保持 skipped。

---

## 5. 一致性实测：200 个真实 PE，逐字段完全一致

抽样规则（确定性、可复现）：

- **恶意侧全量**：`data/corpus/manifest.csv` 里 `label=1` 且 ≤64MB 的全部 PE —— 58 个；
- **良性侧分层**：`label=0` 按大小三档等距抽样（0~2MB / 2~16MB / 16~64MB）——
  102 / 29 / 11 个，共 142 个；
- 合计 200 个，文件大小从 5,120 字节到 58,241,291 字节（55.5MiB，一个安装器）。

比较字段（13 个）：`status / has_cert_table / algorithm / embedded_digest / computed_digest /
signer / signer_org / signer_subject / signer_precision / certificate_count / signer_count /
error / truncated`。

| 指标 | 结果 |
|---|---|
| 逐字段一致 | **200 / 200**（字段级 mismatch 计数：0） |
| 状态分布 | `ok 114 / unsigned 82 / mismatch 4` |
| 标签分布 | 恶意 `1`: 58，良性 `0`: 142 |
| 摘要算法分布（已签名 118 个） | sha256 95、sha1 14、md5 7、sha512 2 |
| 数据量 / 耗时 | 1,192,015,592 字节（1136.8MiB）/ **1.511s**（内存版 + 流式版各读一遍） |

结论：在小文件上，流式实现与 `modern.verify_authenticode(整文件字节)` 的**结论与全部
展示字段完全一致**；流式与内存版各自的 `computed_digest` / `embedded_digest` 也逐字节相同
（ok 样本两边摘要相等、mismatch 样本两边摘要不等但两边彼此一致）。
原始逐样本数据：`data/reports/authstream_consistency.json`。

---

## 6. 大文件实测：耗时、峰值 RSS、tracemalloc

测量方法：每个（文件 × 模式）在**独立子进程**里跑，避免同一进程分配器残留污染；
`psutil` 10ms 采样 RSS，同时单独跑一遍 `tracemalloc` 取 Python 分配峰值。
「整文件读入内存」= `path.read_bytes()` + `modern.verify_authenticode(data)`。
耗时受 OS 缓存/机器负载影响（同一台机实测可差 ±10~20%），**RSS/tracemalloc 才是稳定对比量**。

| 文件 | 字节数 | 流式 status / signer | 流式耗时 | 流式 RSSΔ | 流式 tm | 整文件耗时 | 整文件 RSSΔ | 整文件 tm |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| WeChatSetup.exe | 283,125,176（270.0MiB） | **ok** / CN=Tencent | **263.0ms** | **16.2MB** | 16.1MB | 259.9ms | 270.1MB | 270.0MB |
| DingTalk 篡改样本 | 122,919,460（117.2MiB） | **mismatch** / Hunan Mgtv | **105.3ms** | **16.2MB** | 16.1MB | 104.7ms | 117.4MB | 117.3MB |
| Chrome Enterprise MSI | 171,634,688（163.7MiB） | **unparsable**（非 PE） | **0.5ms** | **0.1MB** | 0.1MB | 62.8ms | 163.8MB | 163.7MB |

- 已签名大文件：流式与整文件版耗时基本相同（都要读全文件 + 算一遍摘要），**峰值内存从
  文件大小降到 16MB 量级**（8MB 分块 × 2）；
- 非 PE 大文件：流式只读文件头（约 4KB），**0.5ms / 0.1MB**，完全不读 163.7MiB 正文；
- 吞吐：WeChat 0.97ms/MiB、DingTalk 0.90ms/MiB，距任务要求的 50ms/MB 上限约 50 倍余量；
- DingTalk 的 `computed_digest` 前缀 `be679277…` 与 `docs/V8_OVERSIZE.md` 里内存版的实测
  完全一致（本次还逐字段比对了 signer/算法/error）。

原始数据（含两版摘要、worker 墙钟、tracemalloc）：`data/reports/authstream_bigfiles.json`。

---

## 7. 边界行为（真实合成用例；除 OSError 两项外全部与内存版逐字段一致）

| 用例 | 流式结果 | 说明 |
|---|---|---|
| 已签名 PE（kernel32.dll 副本） | `ok` | 正常路径 |
| 未签名 PE（notepad.exe 副本） | `unsigned` | 头部目录没有证书表 |
| 空文件 | `unparsable` | 「不是有效 PE」，与内存版一致 |
| 5000 字节随机数据 | `unparsable` | 同上 |
| 签名 PE 截断一半 | `unparsable` | 证书表落在文件外 → 「Security 目录非空，但没有 PKCS#7 WIN_CERTIFICATE」；内存版 `truncated=True` 时是 `skipped`，两者语义不同且都如实 |
| 证书表之后追加 4KB 尾巴 | `mismatch` | 证明 overlay 参与摘要（两边一致） |
| WIN_CERTIFICATE 长度字段改成 7（<8） | `unparsable` | 枚举立即停止 → 没有可用 PKCS#7 |
| Security 目录偏移改成越过 EOF | `unparsable` | 证书表不可读 |
| PKCS#7 内部 DER 翻错 1 字节 | `unparsable` | 「PKCS#7 解析失败: …」 |
| `layout_bytes` = 0 / 512 / 65536 | 结论相同 | 0/512 会强制走 seek 版 PE 头解析 |
| `chunk_bytes` = 4096 / 100000 / 8MB | 结论相同 | 分块大小只影响 I/O 粒度 |
| 路径不存在 / 传入目录 | **`OSError`** | 由调用方处理，不吞读错误 |

补充数据：对 manifest 等距抽样的 3,347 个 ≤16MB 文件（3,328 个 PE、2,138 个带证书表）里，
PKCS#7 全部只有 1 个 SignerInfo（sha256 1,822 / sha1 297 / sha512 18 / md5 1）；
另一轮不限大小的抽样中，最大证书表 / 最大 WIN_CERTIFICATE 记录为 **973,896 字节**
（`ElevocDNSEngine.dll`），无损坏记录。因此 32MB 的记录上限有约 34 倍余量。

---

## 8. 已知限制（不粉饰）

1. **不验证书链/信任/吊销/时间戳**：本模块只回答「文件是否在签名后被改过」。`ok` 只说明
   重算摘要与签名内摘要一致，**不代表签发者可信**，也不判断证书是否过期/被吊销/是否带
   RFC3161 时间戳（与 `modern.verify_authenticode` 同一范围）。
2. **不支持 catalog 签名**：大量 Windows 系统文件（含 Edge/WebView2 组件）是 catalog 签名，
   PE 里没有嵌入证书表，本模块只能报 `unsigned`。这与 modern 层一致，业务上不能把
   「系统组件的 unsigned」当恶意证据。
3. **只验证第一条非空 PKCS#7 WIN_CERTIFICATE 记录**：与 modern 层一致（`next(type==2 and blob)`）。
   多记录并存（同一 PE 里放两个 PKCS#7）的少见情况不做聚合；PKCS#7 内部多个 SignerInfo 由
   `modern._parse_pkcs7` 解析，但 Authenticode 的镜像摘要只有 SpcIndirectDataContent 里那一个，
   所以不会对每个 SignerInfo 各算一遍镜像摘要。语料抽样里没有真实双签名样本，这条路
   只有代码复用、没有真实样本实证（诚实标注）。
4. **单条 WIN_CERTIFICATE 记录 32MB 上限**：超过则 `unparsable` + 「证书表损坏」。
   真实签名最大不到 1MB；上限用于防止畸形/恶意证书表把内存打爆。
5. **需要可 seek 的普通文件**：不支持管道/不可 seek 的流；并发修改文件时可能 `mismatch`
   或抛 `OSError`（读取过程中用同一句柄，但不做写锁/快照）。
6. **不改变 256MB 的分析上限**：本模块只修正「签名结论」。模型/品牌仿冒/PUP/解包等层
   仍然只看前 256MB；截断文件里证书主体/版本信息可能在后半段，是否在接线时用流式
   签名结果参与品牌评分由接线方决定（建议保守：只采用签名完整性结论）。
7. **非 PE 返回 `unparsable` 而不是 `unsigned`**：MSI/压缩包等本来就没有 PE 签名，
   调用方要按文件类型区分（引擎的容器扩展名逻辑已存在）。
8. **md5 签名仍会计算**（1 个真实恶意样本命中）：与 Windows 对老签名块的行为一致，
   但 md5 不是可信度指标。

---

## 9. 与 engine 接线建议（本轮不改 engine，由 lead 做）

最小改动：`scan_file` 里当 `truncated=True` 且 modern 层给出 `skipped` 时，调用
`verify_authenticode_file(path)`，把签名结论替换进 `modern.signature`：

| 流式结果 | 建议处置 |
|---|---|
| `ok` | 强良性证据：不要把截断前缀上的树模型高分直接判恶意；理由里写明流式签名主体 |
| `mismatch` | 确定性恶意证据（HashMismatch），沿用 V8_OVERSIZE 的「确定性证据守卫」 |
| `unsigned` | 中性；大文件里 catalog 签名/无签名都常见，不能单独定罪 |
| `unparsable` | 中性；记录 error，不冒充 mismatch |
| `OSError` | 保持原 `skipped` 或记 ERROR，不改变判定 |

注意额外 I/O：流式校验会从磁盘再读一遍整文件（283MB ≈ 0.3s），建议只在
「确实被截断 + 头部声称有证书表」时调用；不需要对每个小文件都改走这条路径。

---

## 10. 测试与复现

```powershell
cd E:\le\0Safe\my2dream

# 全量：T1 一致性 200 个 + T2/T3 三个大文件 + T4 边界 + T5 256MB 实证 + T6 小文件开销（实测 7.3s）
.venv\Scripts\python.exe tools\test_authstream.py

# 只跑一致性/边界/小文件（跳过三个大文件的真实测量，约 1s）
.venv\Scripts\python.exe tools\test_authstream.py --quick

# 小样本开发模式
.venv\Scripts\python.exe tools\test_authstream.py --limit 50
```

退出码：`0` = 全部通过；`1` = 有失败。结果（本次）：**PASS 62 / FAIL 0 / SKIP 0**。

| 报告 | 内容 |
|---|---|
| `data/reports/authstream_consistency.json` | 200 个样本的逐字段比对明细、状态/算法分布 |
| `data/reports/authstream_bigfiles.json` | 三个大文件的 stream vs memory 耗时/RSS/tracemalloc/摘要 |
| `data/reports/authstream_test.json` | 总 PASS/FAIL/SKIP、T4 边界、T5 上限实证、T6 小文件开销 |

既有回归（本轮未改 engine/modern/config）：`.venv\Scripts\python.exe -m pytest -q tests/` → **19 passed**。

---

## 11. 产出

| 文件 | 说明 |
|---|---|
| `dreamav/scan/authstream.py` | 流式 Authenticode 实现（`verify_authenticode_file`） |
| `tools/test_authstream.py` | 独立自检工具（PASS/FAIL 表 + 退出码 + JSON 报告） |
| `docs/V8_AUTHSTREAM.md` | 本文件 |
| `data/reports/authstream_consistency.json` | 200 个 PE 一致性明细 |
| `data/reports/authstream_bigfiles.json` | 三个大文件耗时/内存/摘要 |
| `data/reports/authstream_test.json` | 总报告（边界、256MB 实证、小文件开销） |
