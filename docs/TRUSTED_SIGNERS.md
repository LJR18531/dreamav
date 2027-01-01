# 可信签名白名单：扩大名单，同时收紧豁免条件

> 2026-11-22。对应代码：`dreamav/scan/trusted_signers.py`、`dreamav/scan/engine.py`。

## 1. 这份名单影响什么

引擎里只有两处「签名豁免」会直接把结论往安全方向拉：

| 位置 | 行为 | 前置条件（旧） | 前置条件（新） |
| --- | --- | --- | --- |
| `engine.py` §7.6 | >100MB 文件，签名覆盖整份文件且发布者可信 → 判 clean | 摘要校验 ok + 发布者名字**包含**名单子串 | 摘要 ok + **完整组织名等值命中** + **链校验通过**（嵌入式，或 SystemRoot 下 catalog） |
| `engine.py` §6.7 | 安装包外壳已完整拆开、内层只有低分可疑（<0.7）→ 允许判 clean | 同上 | 同上 |

YARA 硬阻断、哈希黑名单、内层恶意结论**永远优先**于签名豁免；名单外的签名文件照常走模型。

## 2. 为什么先收紧再扩大

旧实现的风险：`status == "ok"` 只代表「文件摘要与证书里的摘要一致」，**不验证证书链**。
攻击者用自签证书把 O 写成 `Microsoft Corporation` 就能让 `"microsoft" in subject` 成立。
名单越大，这个洞被利用的面越大。

新实现分两级：

1. **等值匹配**：从证书 subject 里取 `O=` / `CN=` 的完整值，去掉大小写/空格/标点后
   与名单**整串比较**。`Evil Microsoft Fan Club`、`Not Microsoft` 都不会命中。
2. **链校验**：嵌入式签名用 `WinVerifyTrust`（离线、`WTD_CACHE_ONLY_URL_RETRIEVAL`、不查吊销）
   返回 0；System32 这类 catalog 签名文件则按「文件哈希 → 目录文件 → `WTD_CHOICE_CATALOG`」
   验证。两者都要求真实存在的文件路径——`<memory>` 之类的合成标签不享受豁免。

嵌入式走“名单命中 + 链校验”，catalog 走“SystemRoot + catalog 有效”。两条路都通过才
返回 `signature_trusted=True`。

## 3. 名单现在覆盖什么

`TRUSTED_ORGS` 目前 **6228 条组织名/法律后缀别名**（规范化去重后 5579 条；基础主体 475 个）。
基础主体在 382 个的旧基础上新增 93 个：5 个来自 2026-11-27 的本机
Program Files/D/E 审计（Guangzhou Shirui Electronics、OpenVPN Technologies、Xamarin、
优三缔科技（上海）、Thales DIS CPL USA），88 个来自 2026-11-28 对白样本清单
42,896 个文件的签名主体审计（只收公司/机构主体，跳过测试证书、个人签名和带 URL 的
异常主体；例：Arduino、IObit、Maxon、Acronis、Proton、Seagate、Kaspersky、百度、
月之暗面、美图、AOMEI、Perplexity 等）。旧名单中的 130 个基础主体（98 个来自
30,000 个白样本审计、32 个来自 D/E/Steam 审计）继续保留。其余 5753 条是同一批主体的
法律后缀/地区别名（`Inc.` / `Corporation` / `Ltd.` / `LLC` / `GmbH` / `Co., Ltd.` /
`Technologies` / `Software` / `Group` / `Systems` / `International` / `Holdings` /
`Solutions` / `Pty Ltd` / `Pte. Ltd.` / `S.A.` / `B.V.` / `S.r.l.` / `S.p.A.` /
`K.K.` 等），匹配时仍要求 O/CN **整串等值**并通过链校验，不做子串匹配。

> 计数口径必须说清楚：**6228 是“主体 + 法律后缀别名”的匹配条目数，不是 6228 家
> 独立公司**；独立基础主体是 475 个。名单扩大只影响“哪些真实、链有效的签名值得
> 走白名单快速路径”，不会放行自签名或链校验失败的冒充者。

**FpGuard 共用同一份名单**：`dreamav/scan/fpguard.py` 的 `signed_trusted_installer` /
`wdf_coinstaller` 降级规则原来用子串匹配，现在同样改成完整 O/CN 等值匹配
（`_matched_publisher` 先查 `signer_subject`，再查 `signer_org` / `signer`），
不再接受 “Evil Microsoft Fan Club” 这类主体。它只把 `malicious → suspicious`，
不会放行；名单扩大只影响“哪些签名安装器值得人工复核”。

- 系统与平台：Microsoft、Google、Apple、Canonical、Red Hat、Oracle、SAP、Mozilla、Valve、Adobe、Autodesk、JetBrains、Zoom、Slack、GitHub、GitLab、Docker、Dropbox、TeamViewer、AnyDesk、Citrix、VMware、Foxit、Python Software Foundation 等；
- 硬件与驱动：NVIDIA、Intel、AMD、Qualcomm、Broadcom、MediaTek、Realtek、Logitech、Cisco、Juniper、Fortinet、Palo Alto 等；
- 安全厂商：CrowdStrike、SentinelOne、Malwarebytes、Kaspersky、ESET、Avast、AVG、Bitdefender、Sophos、Trend Micro、McAfee、Symantec、F-Secure、火绒等；
- 国内互联网与软件：腾讯、阿里巴巴、字节跳动、华为、荣耀、小米、联想、金山/WPS、百度、360、搜狗、网易、Bilibili、贝锐、深信服、迅雷、爱奇艺、搜狐、新浪、京东、拼多多、美团、瑞星等。

**不要往这个名单里加缩写或子串**（如 `"microsoft"`、`"360"`）——判定是等值匹配，
加了也不会命中；需要匹配新厂商时写完整组织名。

## 4. 不改代码扩充：配置项

```jsonc
"scan": {
  "extra_trusted_publishers": [
    "Example Software Co., Ltd.",
    "北京示例科技有限公司"
  ]
}
```

这些值同样做等值匹配，并且仍然要求 WinVerifyTrust 链校验通过。

## 5. 实测

| 文件 | 签名状态 | 名单命中 | 链校验 | 结论 |
| --- | --- | --- | --- | --- |
| `msedge.exe`（Microsoft Edge） | 嵌入式 ok | Microsoft Corporation | 通过 | trusted |
| `notepad.exe` / `cmd.exe`（System32） | catalog（PE 无证书） | —（SystemRoot 内） | catalog 校验通过 | trusted |
| `Qoder.exe`（BRIGHT ZENITH） | 嵌入式 ok | 未命中 | — | 不 trusted（名单外） |
| 自签证书冒充 `Microsoft Corporation` | digest ok | 命中 | 链校验失败 | 不 trusted |
| 名单外路径的 catalog 文件 | catalog ok | — | — | 不 trusted（仅接受 SystemRoot） |

嵌入式签名的链校验有缓存（路径+大小+mtime），同一文件只做一次；`WinVerifyTrust`
实测约 0.2 秒/文件，只会发生在「名单命中 + 真实文件」的少数候选上。catalog 校验按
文件哈希查目录文件，同样缓存。

## 6. 持久化缓存与名单审计

**校验缓存**：`data/cache/signature_cache.json`，键是路径+大小+mtime，值是嵌入式/catalog
校验结果；7 天 TTL、OS 版本命名空间、最多 2 万条、原子写入。`WinVerifyTrust` 约
0.2 秒/文件，重复扫描同一个安装包不再重算；文件大小或 mtime 变化会自然失效，
OS 版本变化整份作废。

**名单审计**：`tools/audit_trusted_publishers.py` 只读遍历本机已安装程序，找出
「签名有效但不在名单里」的发布者：

```powershell
python tools/audit_trusted_publishers.py --limit 400
python tools/audit_trusted_publishers.py --limit 800 --json-out data/reports/publishers.json
```

本机深度样例（D/E 盘，`--limit 6000`）：5,899 个文件，签名有效 5,159，
名单命中 4,158，名单外 1,001；把审计出的主体加入后，按审计 JSON 复核 29 个名单外主体全部命中，
Blackmagic、Qt、酷狗、高途、Kakao、Eclipse.org 等已进入“已覆盖”列表。
白样本清单另做 30,000 个文件等距抽样：签名有效 14,893 个，名单外 98 个，全部加入基础主体。
更早的审计还补过 Chatbox 的 `Galaxy Edge Limited`、Oracle Java 的
`Oracle America, Inc.`、夸克的 `Alibaba (China) Network Technology Co., Ltd.`。
2026-11-28 对同一白样本清单 42,896 个文件做全量签名审计：签名有效 20,238 个，
名单外 112 个主体；剔除测试证书、个人签名和带 URL 的异常主体后，88 个公司/机构
主体加入基础名单（`data/reports/white_signers_60k.json` 可复核）。
发现名单外主体后，把**完整组织名**加入 `scan.extra_trusted_publishers`
（不改代码），或加进 `TRUSTED_ORGS`。

**单文件诊断**：`tools/check_signature_trust.py` 打印某个文件为什么（不）可信：

```powershell
python tools/check_signature_trust.py "C:\Windows\System32\cmd.exe"
python tools/check_signature_trust.py --json "D:\App\app.exe"
```

输出包含签名状态、证书主体、名单命中、嵌入式/catalog 校验、最终 trusted 和缓存统计。
GUI 的引擎面板底部也会显示「签名信任 N 个组织 · 校验缓存 M 条」。

## 7. 仍然存在的限制

1. **catalog 只认 SystemRoot**：`%SystemRoot%` 下用 `CryptCATAdmin*` + `WTD_CHOICE_CATALOG`
   验目录签名；非系统目录里的 catalog 文件不享受豁免，避免把“任意第三方目录签名”当系统信任；
2. **离线链不完整会保守失败**：干净 VM 上没有缓存中间证书时，合法安装包可能失去豁免，
   表现为“可疑”而不是“恶意”；
3. **不查吊销**（`WTD_REVOKE_NONE`）；
4. **签名 ≠ 安全**：豁免只对上述两条捷径生效，且 YARA/哈希/内层恶意优先；
5. 名单是人工维护的，肯定有遗漏；用 `extra_trusted_publishers` 补，不要放宽成子串匹配。

## 8. 验证

- `tests/test_trusted_signers.py` 16 项：扩展名单命中、中文组织名、假冒名拒绝、
  公司名等值匹配、配置追加、`<memory>` 拒绝、链校验缓存/失败、真实文件+链通过、
  catalog 有效/失败/非 SystemRoot 拒绝、磁盘缓存跨“进程重启”命中、缓存统计、trust report；
- `tests/test_fpguard_publisher_match.py` 6 项：完整主体命中、扩展厂商、假冒名拒绝、
  low 精度拒绝、`signer_org`/`signer` 回退；
- `tests/test_trusted_publisher_huorong.py` 3 项保持通过；
- `tests/test_installer_shell_fp.py` + `tests/test_installer_complete_scan.py` 7 项通过；
- 全量 pytest：**222 passed / 2 failed**；两个失败仍是 `tests/test_r0_file_broker.py`
  （并行 R0 门控把 clean 文件回成 `DECISION_ERROR`），与签名改动无关。
