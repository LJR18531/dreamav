# 后量子隔离区与规则优化

> 本轮目标：把「后量子密码」「防护能力」「规则优化」落到真实可验证的代码，
> 同时保持旧数据和旧规则可读。

## 1. 后量子隔离区（PQ 混合加密）

### 方案

```text
X25519(ephemeral) ──┐
                    ├─ HKDF-SHA256(salt, info="DreamAV-Hybrid-KEM-v1") ── AES-256-GCM
ML-KEM-768(KEM) ────┘
```

- 每个条目独立生成 X25519 临时密钥，并用 ML-KEM-768 封装共享秘密；
  两个共享秘密一起进 HKDF，任何单一算法被攻破都不会直接泄露明文。
- 隔离区公钥明文保存；X25519/ML-KEM 私钥先用 **Windows DPAPI**
  （当前用户上下文 + 固定 entropy）包裹，再写入
  `data/quarantine/pq_vault.json`。复制隔离区文件到其他账户/机器不能解密。
- 条目元数据含 `version=2`、`scheme`、`content_sha256`、`aad_header`、
  `envelope`；AAD 绑定条目 ID、原始路径、大小、判定、时间与原因。
- 读取时校验 `content_sha256`；密文被替换/截断会失败，不会返回伪造明文。

### 兼容与迁移

- 旧版 `version` 缺失的 XOR 条目仍可读取/还原/删除。
- `Quarantine(pq=True).migrate_pq()` 原地升级旧条目；已是 v2 的跳过。
- CLI：

```powershell
python -m dreamav quarantine migrate-pq
python -m dreamav quarantine list --json
```

- GUI：隔离区面板新增「升级 PQ」按钮，调用 `quarantine_migrate_pq` API。
- DPAPI/PQ 不可用时显式降级为旧 XOR 混淆，元数据写
  `encryption="xor-obfuscation"`，不冒充加密。

### 边界

1. DPAPI 保护的是「当前 Windows 用户上下文」；同一账户下运行的恶意代码仍可能
   调用 DPAPI 解封（这是本地密钥管理的固有限制，不是 PQ 能解决的）。
2. 隔离区不是 HSM/TPM 密钥；需要更强隔离时应把私钥放进 TPM/硬件令牌。
3. `pq_vault.json` 丢失后，v2 条目无法解密；旧 v1 条目不受影响。
4. 迁移不会删除原文件之外的内容；迁移前建议先备份隔离区目录。

## 2. 规则审计与优化

### 审计

```powershell
python -m dreamav rules audit
python -m dreamav rules audit --json --rules-dir data/rules --rules-dir E:\le\rules
```

检查项（只读，不改规则）：

- YARA 编译失败（坏规则会拖垮整包）；
- 跨文件重名规则；
- 缺 `severity` / `description` / 非法 severity；
- 开放上界正则 `{N,}`（大文本性能陷阱）；
- `condition: true` / `any of them` 等过宽条件提示；
- 定义了但条件完全没有引用的字符串（不含 `N of them` / `any of ($x*)` 等通配）；
- 规则文件是否全部带 MZ 门（用于现有非 MZ 快速路径）。

现有 **55 条规则（10 个文件）**审计结果：0 错误、1 警告（`HVM_Obfuscated_Strings`
的开放上界正则），MZ 门控文件 7 个。审计不会为了“好看”自动改写规则。

### 新增内置规则

`data/rules/dreamav_modern.yar`：

| 规则 | 目标 | 严重度 |
| --- | --- | --- |
| `DreamAV_EICAR_Test` | EICAR 标准测试文件 | high |
| `DreamAV_Credential_Dump_Toolkit` | Mimikatz 模块/凭据导出字符串（2 个组合） | critical |
| `DreamAV_Generic_Webshell` | PHP/JSP eval/assert 请求 sink | high |
| `DreamAV_Ransomware_Note_Marker` | 勒索说明 + 恢复抑制/.onion | high |
| `DreamAV_Lsass_MiniDump_Command` | LSASS + MiniDump/procdump/comsvcs | critical |
| `DreamAV_PowerShell_Download_Cradle` | 隐藏/编码 PowerShell + 下载 cradle + URL | high |
| `DreamAV_Defender_Exclusion_Tamper` | Add/Set-MpPreference + 排除项/关实时保护 | high |
| `DreamAV_ShadowCopy_Deletion` | 卷影/备份目录/恢复抑制命令组合 | high |
| `DreamAV_Bits_Certutil_Download` | BITS/certutil 下载命令 + URL | high |
| `DreamAV_Telegram_Exfiltration` | Telegram Bot API + sendDocument/Message | high |
| `DreamAV_Infostealer_Browser_Wallet_Paths` | 浏览器凭据库/钱包/Telegram 路径至少 2 类 | high |
| `DreamAV_LNK_Hidden_PowerShell` | 快捷方式头 + PowerShell + 隐藏/编码 + URL | high |
| `DreamAV_Office_Macro_AutoExec` | 自动执行宏 + CreateObject/WScript.Shell/URLDownloadToFile | medium |
| `DreamAV_WMI_EventConsumer_Persistence` | `__EventFilter` + `CommandLineEventConsumer` + `FilterToConsumerBinding` 至少 2 个 | high |
| `DreamAV_UAC_Bypass_Autoelevate` | fodhelper/computerdefaults/sdclt + ms-settings\shell\open\command 或 DelegateExecute | high |

已做误报回归：notepad/kernel32 等良性 PE、800 个随机系统/Program Files
可执行文件、233 个 PowerShell 模块脚本均未命中新增规则；良性文本不命中。
非 PE 文本命中仍只作为证据，不单凭字符串判恶意（避免把安全文档/脚本误杀）。

### 后量子签名清单

```powershell
python -m dreamav rules sign      # ML-DSA-65 签名清单
python -m dreamav rules verify    # 校验签名 + 每个文件 SHA256
```

- 清单 `data/rules/rules_manifest.json`，签名 `rules_manifest.sig`；
- 签名密钥在 `data/rules/pq_vault.json`，私钥 DPAPI 包裹；
- 文件新增/删除/改大小/改哈希/改签名都会被发现；
- 默认 YaraEngine 不强制要求签名（用户已有外部规则只读引用）；可在发布/验收
  流程里先 `verify` 再加载。

## 3. 防护能力提升

- 隔离区从「XOR 混淆」升级为真实 PQ 混合 AEAD；
- 规则清单可用 ML-DSA 检测篡改；
- 新增高信号凭据窃取/WebShell/勒索说明/EICAR 规则，以及 LSASS 转储、PowerShell
  下载 cradle、Defender 排除项篡改、卷影删除、BITS/certutil 下载、Telegram 外传、
  浏览器/钱包凭据路径、恶意 LNK、Office 自动宏等 9 条现代规则；
- 规则审计提前发现坏规则/重名/未引用字符串/性能陷阱，减少「规则加载失败导致
  防护降级」和无效规则长期滞留；
- 新增云镜 C2 IP 网络遏制（默认关闭，动态沙箱确认后写入 Windows 防火墙，
  可撤销），见 [`NETWORK_CONTAINMENT.md`](NETWORK_CONTAINMENT.md)。

## 4. 测试

- `tests/test_quarantine_pq.py`：PQ 回环、DPAPI 密钥包裹、旧 XOR 迁移；
- `tests/test_rules_audit.py`：编译/元数据/重名/开放正则/坏规则；
- `tests/test_rules_packs.py`：ML-DSA 签名/校验/篡改检测；
- `tests/test_dreamav_yara_rules.py`：15 条内置现代规则的命中 + 良性 PE/文本误报回归；
- `tests/test_cloudmirror_netblock.py` 与 `tests/test_cloudmirror_autopilot.py`：
  C2 IP 解析/封禁/撤销/部分失败，以及动态沙箱触发条件；
- 全量测试见 `CHANGELOG.md`。
