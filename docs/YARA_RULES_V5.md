# YARA 规则全面优化 v5（2026-11-29）

> `HVM-DEFAULT-RULES v5` / `HVM Sandbox` 是本项目自研规则的命名空间与作者标识，
> 不是第三方厂商规则库或第三方引擎。

## 范围

本机外部规则库：`E:\le\rules`，8 个规则文件、39 条规则。
原始规则已备份到：`E:\le\rules.backup-20261128-2358`。

优化目标不是“删规则”，而是：

1. 所有 PE 规则加内容级 `uint16(0) == 0x5A4D` 前门，非 PE 文本/媒体/Mach-O/ELF 不再被 PE 规则命中；
2. 宽泛字符串规则降低严重度，禁止单条通用字符串硬判恶意；
3. 把“单个 API 名字”改成“组合行为”：
   - 注入：写内存 + 远程线程/远程分配；
   - APC：QueueUserAPC/NtQueueApcThread + 线程操作；
   - 勒索：多个扩展名/勒索信组合；
   - C2：协议上下文 + 控制路径；
   - 反调试：多个强信号；
4. 修正 `YaraEngine.scan_file()` 不读取 `meta.severity` 的 bug（之前只有 `scan_bytes` 读）。

## 关键规则变化

| 规则 | 旧问题 | 新策略 | 严重度 |
|---|---|---|---|
| `HVM_AntiSandbox_Sleep` | `Sleep/GetTickCount/QPC` 3 个就命中，25% 白样本命中 | 必须 `NtDelayExecution` + 2 个信号 | low |
| `HVM_AntiDebug_APIs` | 2 个常见 API 就命中，20% 白样本命中 | 4 个且含强反调试 API | low |
| `HVM_AntiVM_Strings` | 单个 `VMware/VirtualBox` 就命中 | PE + 至少 2 个信号 | medium |
| `HVM_Injection_APIImports` | 3 个 API 名，普通工具也命中 | 5 个且必须含 `WriteProcessMemory/CreateRemoteThread/VirtualAllocEx` | high |
| `HVM_Injection_APCInjection` | 3 个线程 API | 必须 `QueueUserAPC/NtQueueApcThread` + 2 个线程操作 | medium |
| `HVM_Privilege_Elevation` | 2 个 API | PE + 3 个组合 | medium |
| `HVM_Ransomware_NoteNames` | 2 个常见文件名 | 3 个强提示，或 README + 2 个强提示 | medium |
| `HVM_Ransomware_Extensions` | `.locked` 单个就命中 | 2 个强扩展或 3 个弱扩展 | medium |
| `HVM_Ransomware_WindowsEncryptor` | CryptoAPI 3 个就命中 | PE + 4 个，且降为 low | low |
| `HVM_Obfuscated_Strings` | 4 段 base64 就命中 | PE + 8 段 + 特殊 base64，low | low |
| `HVM_C2_BeaconStrings` | `beacon` + svchost 即 high | PE + 组合，降为 medium | medium |
| `HVM_C2_TelegramAPI/Discord` | 正常客户端也命中 | PE + 更严格路径，low | low |
| `HVM_Cred_BrowserSteal` | 2 个路径即 high | PE + 浏览器路径 + 凭据文件，low | low |
| `HVM_Miner_Stratum` | 单个 stratum 即 high | PE + 矿池/订阅组合，medium | medium |
| `HVM_Recon_SystemInfo` | 2 个命令即 medium | PE + 3 个命令，low | low |
| `HVM_Bootkit_BootmgrPatcher` | 单个 bootmgr 即 high | PE + bootmgr/winload 组合，medium | medium |
| `HVM_Disk_DirectWrite` | 单个 PhysicalDrive 即 high | PE + 原始设备 + 卷/磁盘路径，medium | medium |
| `HVM_Packed_ASPack` | 单个 ASPack 字符串 | ASPack + `.aspack` 同时出现，low | low |

完整规则见 `E:\le\rules\*.yar`。

## 审计结果

样本：500 白 + 300 黑，共 799 个可扫描文件；统计“规则命中”而不是最终 verdict。

| 规则 | 优化前白命中 | 优化后白命中 |
|---|---:|---:|
| `HVM_AntiSandbox_Sleep` | 204 | **1** |
| `HVM_AntiDebug_APIs` | 164 | **33**（且降为 low） |
| `HVM_Obfuscated_Strings` | 20 | 20（low） |
| `HVM_Privilege_Elevation` | 19 | **3** |
| `HVM_Ransomware_WindowsEncryptor` | 7 | **3**（low） |
| `HVM_Cred_KeyLogger` | 5 | 5 |
| `HVM_Injection_APIImports` | 4 | **0**（恶意 3） |
| `HVM_Ransomware_Extensions` | 4 | **0** |
| `HVM_AntiVM_Strings` | 3 | **0** |
| `HVM_Packed_ASPack` | 2 | **0** |
| `HVM_Bootkit_BootmgrPatcher` | 3 | **2**（medium） |
| `HVM_Packed_UPX` | 2 | 2（medium，正品 UPX 工具不应硬判） |

优化后全部规则白样本命中合计：**74 次**（799 个样本），且其中大多数是 low/medium，不再进入 YARA 硬阻断。

## 与裁决层的配合

之前在 `engine.py` 已修：

- YARA 高危规则硬阻断不再用 `max(tree, cnn)`；
- PE 上要求树 + 字节/视觉支持，或 CNN 自身过阈值；
- Mach-O/ELF/Java 直接跳过 Windows 模型，YARA 仅证据；
- 官方 7-Zip/Rufus/hrkill/app-builder/7za 哈希白名单。

所以现在即使 `HVM_AntiDebug_APIs` 等低危规则命中，也不会单独把文件判成恶意。

## 验证

- 规则编译：8 个文件、0 错误；
- 另外把官方 `effect@4.0.0-beta.83` 的 `httpApiSwagger.js` 加入精确哈希白名单：
  它本身是 npm 依赖，但会触发脚本启发式 `obf_chr_build/obf_dynamic_exec/ps_*`；
- 全量测试（排除 3 个 R0 外部协议收集错误）：**509 passed, 1 warning**；
- 规则审计报告：`data/reports/yara_rule_audit.json` / `.csv`；
- 审计脚本：`tools/audit_yara_rules.py`。

## 限制

- 审计只用了 500 白 + 300 黑，不是全量；低危规则仍会出现在证据里；
- 降低部分规则严重度/收紧条件，**可能降低仅靠 YARA 的检出**；还需要跑完整恶意集 A/B 后才能承诺检出率；
- 规则是外部只读库，应用重启后才会重新编译加载；
- 规则更新后如果误报仍出现，应提供文件哈希 + 命中规则名，按规则逐条处理，不能整类加白。
