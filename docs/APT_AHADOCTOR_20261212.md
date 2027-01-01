# 2026-12-12 新样本：Aha Doctor / applogrs.dll DNS 后门

来源目录：`D:\downloads\GhostDownloader\Archives\adocjdahfuiheoidnfjs`
（只读、未执行；所有结论来自静态解析、YARA、Unicorn 指令级模拟和外部公开情报。）

## 结论

| 文件 | SHA256 | 角色 | 判定 |
|---|---|---|---|
| `applogrs.dll` | `0bf136920560834000c8d33cb39a73cd9b9acc1955284d6fe12988cdc208d27d` | 侧载恶意 DLL | **恶意**（`BackDoor.Farfli.256` 关联） |
| `adoc.exe` | `da713f5cc9eb9734e0dc9181491ab9a03d31b80936aa9d05be6edbff8a8549f2` | 合法签名的 Aha Doctor 宿主 | **干净宿主**（只作为白样本/误报回归） |

外部公开情报把该投递路径和 `mpf-ssd.space` 供应链投毒活动关联：
`https://dash[.]mpf-ssd[.]space/adocjdahfuiheoidnfjs`，目录名与样本一致。
Dr.Web 的 `BackDoor.Farfli.256` 描述也明确列出 `applogrs.dll`、`edge-date.exe`
和 `MicrosoftEdgeUpdate` Run 键（家族关联，不等于本文件逐字节同源）。

## 静态证据

- `adoc.exe`：Aha Doctor 1.44.0.0，Authenticode 有效（Beijing Feishu
  Technology Co.,Ltd.），导入 `applogrs.dll` 的 10 个 `AppLog_*` 函数。
- `applogrs.dll`：x64 DLL，无签名；10 个 `AppLog_*` 导出**全部指向同一个
  RVA `0x17E0`**，指令是 `mov eax, 0xff; ret`，即所有导出都是 no-op 桩，
  只为让宿主加载成功。真正的逻辑在 DLL 的静态初始化里。
- 初始化代码用自定义 base64 字母表
  `zxcvbnmasdfghjklqwertyuiopZXCVBNMASDFGHJKLQWERTYUIOP9876543210.-`
  解码出 16 字节 key、16 字节 IV 和 AES-CTR 密文；解出的字符串包括：
  - `/fjianlnieubi_x64`、`amfucfjadkf`（互斥/管道类随机标记）
  - `netsh`
  - `dns-query`、`application/dns-json`
  - `https://%s:%d%s`
  - `txt.mpf-ssd.space`（活动 C2 区域）
  - `cloudflare-dns.com`、`dns.alidns.com`、`dns.google`
  - `GET %s HTTP/1.0 ... Accept: application/dns-json`
  - `/%s?name=%s&type=TXT`
- 结论：通过 DoH（DNS over HTTPS）查询 TXT 记录取配置/指令的后门，
  不是普通日志库。`applogrs.dll` 的 `IsDebuggerPresent`、`TerminateProcess`、
  `VirtualProtect`、`LoadLibraryExW` 等导入与静态初始化解密链相互印证。

## 引擎结果

| 扫描 | 结果 |
|---|---|
| 默认引擎 | `suspicious` 0.4162（tree 0.519541，CNN 0.002739，Receptor 0.7） |
| 全引擎 + `--deep` + 新 YARA（opt-in 前） | `suspicious` 0.35；YARA `APT_AhaDoctor_AppLogRS_DNS_Backdoor` 命中 critical，但模型共识不足，按规则降级为可疑 |
| 全引擎 + `--deep` + 新 YARA（opt-in 后） | **`malicious` 1.0**，`Motif:Backdoor.Generic`；该本地规则显式 `dreamav_bypass_model_agreement=true`，其他 high 规则仍要求模型共识 |
| `dreamav deep` | behavior 0.7，49,827 条指令，196 次 API；模拟在 `UC_ERR_FETCH_UNMAPPED` 停止 |
| `adoc.exe` 全引擎 + `--deep` | `clean` 0.025002；签名有效；YARA 仅命中 HVM 反虚拟机/混淆弱信号 |
| `adoc.exe deep` | behavior 0.805（反分析/混淆），但静态与签名支持干净宿主，不列入黑样本 |

新增规则：`data/rules/apt_aha_doctor_dns.yar`。规则匹配**自定义 base64 表 +
DoH 字符串 + AppLog 导出名**，不是哈希名单；`adoc.exe` 不命中。

## 入库

严格按 `docs/INGEST_STANDARD.md`：

- `applogrs.dll`：黑 ground truth，**入库时**引擎 `suspicious` → **`val/black`**
  （保留为未见家族验证样本；不放入 test，不做哈希黑名单）。随后新增的本地
  campaign 规则已能把它判为 `malicious`，但该 val 样本仍不迁移到 test，避免
  用刚写出的规则污染测试集。
- `adoc.exe`：白 ground truth，引擎 `clean` 且签名有效 → **`test/white`**。
- 原始文件保留在 `data/raw/ingest_black/20261212_apt_adoc/` 与
  `data/raw/ingest_white/20261212_apt_adoc/`。
- 清单：`manifest_black_all.csv` / `manifest_white_all.csv` 追加；
  独立溯源清单 `manifest_ingest_20261212_apt_adoc.csv`。
- 结构化报告：`data/reports/ingest_20261212_apt_adoc.json`。

## 边界

- 这是**规则/静态确认**，不是沙箱动态执行结论；样本从未运行。
- 家族名 `BackDoor.Farfli.256` 来自 Dr.Web 的关联描述，需以厂商最终命名
  为准；本报告把它用作训练标签，不宣称逐字节同源。
- 当前生产树模型单独看该 DLL 只有 0.52 左右，说明模型仍漏；本次入库是
  `val` 难样本，后续重训必须把该家族纳入训练池才可能提升模型侧召回。
