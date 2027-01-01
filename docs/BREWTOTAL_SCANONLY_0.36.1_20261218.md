# DreamAV 0.36.1 BrewTotal scan-only 交付说明（2026-12-18）

## 1. 交付物

- 目录：`D:\brewtotal_scanonly_0361\final\DreamAV`
- 文件：885 个 / 320,487,758 字节
- ZIP：`D:\brewtotal_scanonly_0361\final\DreamAV.zip`
- ZIP 大小：139,263,120 字节（132.81 MiB）
- SHA-256：`D9F4EF0B7458E961A136E6D3C9CFEA2C4360885B1751F4C564404F180E567022`
- 引擎版本：`0.36.1`
- 包内可执行文件：`DreamAV.BrewTotal.exe`（没有 Guard/WESP/R0/驱动/GUI/URL 黑名单）

## 2. 包含的本轮改动

- 隐藏 PowerShell 智能判断 v2（Guard）：只放行 `cmd.ps_hidden` 自身；补齐参数缩写/
  行续接/动态调用/敏感注册表/只读命令字面量误报/回调签名 I/O/System32 默认不扫描
  等问题。详见 `docs/GUARD_SMART_HIDDEN_20261218.md`。**Guard 不在本 scan-only 包内**，
  本包不包含 R3 主动防御；智能判断只在完整产品/源码中生效。
- 非 PE 格式/脚本规则：
  - OOXML 宏工程、嵌入 OLE、远程主动关系（`attachedTemplate` 等）；
  - MSIX/PSF 隐藏脚本解包并从用户可写目录启动 exe，且协议层把 MSIX 路由到格式链；
  - ELF PIE/共享库区分、Mirai/Gafgyt/Linux.Agent/Babuk 家族组合、极简节表 HTTP 模板；
  - Shell `masscan`+banner/brute 信号。

## 3. 回归结果

| 语料 | 旧（0.33.1 包报告） | 0.36.1 规则回归 |
|---|---|---|
| 非 PE 黑 300 | 272 检出（90.67%），197 Malware + 75 Suspicious | **289 检出（96.33%）**，206 Malware + 83 Suspicious；0 回归 |
| 其中 ELF 179 | 168 检出（93.85%） | **179 检出（100%）** |
| 其中非 ELF 121 | 104 检出（85.95%） | **110 检出（90.91%）** |
| 非 PE 白 1100 | 1068 SUCCESS / 32 ERR_EXTRACTION；23 告警 | **逐样本 status/verdict 0 变化**；23 告警，真误报 2/1047 = 0.19% |

黑样本 17 个新增检出：11 ELF + 4 OOXML + 1 MSIX/PSF + 1 Shell。剩余 11 个漏检类型见
`docs/NONPE_RULES_20261218.md` 第 4 节（Android APK×2、Java×2、MSIL、WMA、EPS、
Mach-O、PDF 钓鱼、零前缀 stealer、高噪声 PowerShell 文本）。

回归证据：

- `data/reports/source_nonpe_black_after_optim_20261218.jsonl`
- `data/reports/source_nonpe_white_after_optim_20261218.jsonl`

## 4. 最终交付包验证

- 官方协议自检（`test-engine-protocol.ps1`）：**17/17 PASS**（完整输出
  `data/reports/brewtotal_official_selftest_final_0361.txt`）。
- 协议冒烟（`tools/brewtotal_protocol_smoke.py`）：**14/14 PASS**，engine version
  `0.36.1`（`data/reports/brewtotal_protocol_smoke_final_0361.json`）。
- 最终包对 6 个旧漏报的代表样本逐一协议探针全部检出，且 `matched_rules` 里明确出现
  本轮规则：OOXML 嵌入 OLE、OOXML 随机名 VBA、OOXML 远程 attachedTemplate、
  MSIX/PSF、ELF Babuk、Shell masscan/brute
  （`data/reports/brewtotal_optim_package_probe_0361.json`）。
- 聚焦测试（Guard+非 PE+自保护）141 passed；包含协议路由的最终聚焦 116 passed。
  全量 pytest：1221 passed / 3 skipped，4 个失败均为已有
  `tests/test_sandboxcatch_mcp.py` 的 MCP HTTP 404（隔离重跑同样失败，与本次改动无关）。

## 5. 已知边界（必须保留）

- 非 PE 白批没有 ELF、PDF、LNK/RTF/HTML/OLE、MSIX 样本，无法用该批证明这些新增规则的
  真实生产误报率；ELF 极简节表/家族组合与非 x86 自动 Malware 存在交叉编译/安全工具
  误报可能，可用 `linux_elf.enabled=false` 关闭整条 ELF 规则。
- 正常带宏 Office 文档/特定 PSF 解包脚本可能被判 Suspicious（不可/高风险活动内容需
  人工复核）；加密 OOXML/损坏包/超大成员不分析。
- Guard 智能层是**用户态事后判断**，不是执行前拦截；只在完整产品/源码中生效，本
  scan-only 包不含 Guard。签名信任缓存未命中时首个事件走保守路径；未在企业端点做误报
  A/B；`-EncodedCommand` 即使解码为只读命令仍保持告警。
- 未实际上传 BrewTotal，未做 WHQL/Driver Verifier/HVCI/重启验证（驱动侧不在本次改动）。
