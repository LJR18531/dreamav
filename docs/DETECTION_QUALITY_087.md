# 检出率与误报率持续优化（2027-01-01，0.87.0）

## 背景

在 0.82.0 修复评估工具与 `installer_clean_shell` 过度洗白后，本轮对 0.87.0 现状重测并继续优化：

- 重测基线（同源 1400 样本：非 cfg 黑 600 + 白 800）：检出 99.33%（596/600），硬误报 0/800，软误报 0.12%。
- 扩大白样本抽检（2009 白：val/test 白 2000 + 白安装器目录 9）：硬误报 **1/2009**，软误报 2/2009。
  - 硬误报：`TechPowerUp GPU-Z_2.72.0_Machine_X86_exe_zh-CN.exe`（malicious 0.818）
  - 软误报：`Rufus_4.16_X64_portable_en-US.exe`（suspicious 0.74）、`val/white/c3375b93....exe`（suspicious 0.498）
  - GPU-Z 与 Rufus 均为 **有效 Authenticode 签名 + UPX 加壳** 的合法工具，检测命名 `Neuron@UPX:Packed.Generic`。

## 剩余 4 个漏检分析（未强行优化）

| 样本 | 家族 | tree | cnn | 说明 |
|---|---|---:|---:|---|
| 76805586… | Virus.Win32.Xpaj.genc | 0.043 | 0.636 | 识别到 ASProtect v1.32 壳 |
| 8457a767… | Virus.Win32.Xpaj.genc | 0.009 | 0.588 | 多态感染器，无可复用字符串特征 |
| fc25cdad… | Bazaar.2026.11 | 0.306 | 0.005 | 低分，openset 0.826 |
| cee31284… | Bazaar.2021.11 | 0.166 | 0.005 | 低分 |

Xpaj 为多态感染器，两个样本仅共享通用 Windows API 字符串，无法据此写出高精度 YARA 规则；
强行调阈值会引入误报，故不做单点特判。

## 本轮改进：有效签名 + UPX 加壳且模型置信未达极端 → 最高可疑

`dreamav/scan/engine.py` 新增 `signed_upx_shell` 封顶（位于卸载器/安装器签名封顶之后）：

- 条件：`verdict=MALICIOUS` 且非 detached、无 YARA 硬阻断、无黑哈希、无现代层确定性证据、
  非可疑路径、`factors.is_signed`、`packer_info.name` 含 `upx`、Authenticode `status=ok`、
  且外层 `tree < 0.95`。
- 动作：降为 `suspicious`，score 封顶 `malicious_threshold - 0.01`，写入
  `counter_evidence(stage=signed_upx_shell, action=cap_suspicious)`，保留 `signer` 与 `tree`。
- 判别边界：600 恶意中带有效签名 + UPX 的 7 条样本 tree 全部 ≥ 0.9989（detection 为
  `Neuron@UPX:Trojan.Generic`），仍按恶意处理；只有 GPU-Z（tree 0.837）/ Rufus（tree 0.780）
  这类合法加壳工具落入 `tree < 0.95` 区间。

## 优化后结果

| 集合 | 指标 | 优化前 | 优化后 |
|---|---|---:|---:|
| 1400（黑 600 + 白 800） | 检出率 | 99.33% | **99.33%** |
| 1400 | 硬误报 | 0/800 | **0/800** |
| 2009 白（含白安装器） | 硬误报 | 1/2009 | **0/2009** |
| 2009 白 | 软误报 | 2/2009 | 3/2009（GPU-Z 由恶意降为可疑） |

## 回归测试

- 新增 `tests/test_detection_quality_087.py`：
  - `test_signed_upx_legit_tool_capped_not_malicious`（Rufus / GPU-Z 参数化，断言非恶意、score<0.75、含 `signed_upx_shell`）
  - `test_signed_upx_extreme_confidence_malware_stays_malicious`（带签名 UPX 恶意样本 7b4574ea…，断言仍恶意、无该 counter）
- 联合回归：`test_detection_quality_087.py` + `test_installer_shell_fp.py` + `test_engine_content_sniff.py` → **12 passed / 2 skipped**。
