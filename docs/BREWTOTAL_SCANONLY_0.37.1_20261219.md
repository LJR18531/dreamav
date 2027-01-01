# DreamAV 0.37.1 BrewTotal scan-only 交付说明（2026-12-19）

## 1. 本轮改了什么

- **只留扫描能力：去掉云镜（Receptor 行为模拟）**
  - `dreamav/protocol/brewtotal.py`：`DEEP_ENGINES` 去掉 `receptor`（剩 12 个本地引擎：
    tree / cnn / yara / hashes / packers / enzyme / knn / openset / modern / scripts /
    fpguard / vision）；`_apply_deep_config` 显式 `receptor.enabled=false`。
  - `packaging/config.brewtotal-scanonly.json`（包内 `config.json`）：`engines.enabled`
    去掉 `receptor`，`receptor.enabled=false`、`raise_verdict=false`。
  - `packaging/dreamav_brewtotal_scanonly.spec`：`excludes` 增加
    `dreamav.scan.receptor` / `dreamav.scan.receptor_worker` / `dreamav.scan.deep`，
    `hiddenimports` 去掉 receptor / receptor_worker。
  - 包内已无 receptor 模块（PyInstaller PYZ 反查：3315 个模块中 `receptor` / `.deep`
    命中 0 个；`dreamav.scan.sams`、`dreamav.packers.peid` 存在）。
  - 完整产品同样默认「云镜只作证据、不单独抬分」：`receptor.raise_verdict=false`，
    见 `docs/RECEPTOR_EVIDENCE_ONLY_20261219.md`。
- **补上 Anvil-SAMS（PEiD 原生掩码匹配后端）**
  - `packaging/dreamav_brewtotal_scanonly.spec` 增加 `tools/anvil-sams`（`anvil-sams.dll`
    167,936 字节 + `anvil-sams-avx2.dll` 170,496 字节 + `build.cmd`）到包根
    `tools/anvil-sams/`，并带 `third_party/anvil-sams` 的 `LICENSE-MINT` /
    `LICENSE-MINT-CODE` / `MINT-COMPONENTS.toml` / `README.md`（与完整产品 spec 一致）。
  - 包路径加载实测（`DREAMAV_ROOT=D:\brewtotal_scanonly_0371\final\DreamAV`）：
    `sams.available() == True`，`variant == "avx2"`，候选中 `tools/anvil-sams/anvil-sams-avx2.dll`
    优先命中，无 error。0.36.1 包缺该 DLL，PEiD 只能退回 pyahocorasick 锚点实现。
- 另：`packaging/config.brewtotal.json`（deep 包用）的 `engines.enabled` / `receptor`
  同步改成不含 receptor、`enabled=false`。

## 2. 交付物

- 目录：`D:\brewtotal_scanonly_0371\final\DreamAV`
  - 892 个文件 / 320,747,290 字节（305.89 MiB）
  - 可执行：`DreamAV.BrewTotal.exe`（0.37.1），包内 `config.json` 的 `engines.enabled` 为
    12 个引擎（无 `receptor`）
- ZIP：`D:\brewtotal_scanonly_0371\final\DreamAV.zip`
  - 139,377,207 字节（132.92 MiB）
  - SHA-256：`0301A8C37259B31CEA2E9C0EB9E24D36AC5DB63D5DE2A3128B76F3362267FC4B`
- 构建：PyInstaller 6.22.3 onedir + `packaging/prepare_brewtotal_scanonly.ps1 -Zip`
  （`D:\brewtotal_scanonly_0371\pyinstaller.log`）

## 3. 验证结果

| 项 | 结果 | 证据 |
|---|---|---|
| 官方协议自检 `test-engine-protocol.ps1` | **17/17 PASS**（exit 0） | `data/reports/brewtotal_official_selftest_final_0371.txt` |
| 协议冒烟 `tools/brewtotal_protocol_smoke.py` | **14/14 PASS**，4.4s | `data/reports/brewtotal_protocol_smoke_final_0371.json` |
| 包内无 receptor / deep 模块 | PYZ 3315 模块中 0 命中 | PyInstaller `CArchiveReader` 反查 |
| 包内 `tools/anvil-sams/*.dll` 可加载 | `available=True, variant=avx2` | `sams.describe()`（DREAMAV_ROOT 指向包目录） |
| 启动日志 | `[ready] 11 notes, init=1.12s, version=0.37.1, deep=True, cloudmirror=off`；PEiD 2817 条 / 45 壳家族 / 7 个去壳配方 | `final/DreamAV/data/logs/brewtotal-engine.log`（验证时生成，交付前已清） |
| 相关单测 | 27 passed（receptor 3 + scanonly 2 + deep 3 + engine_selection 5 + protocol/archive/stack 14）；邻接回归 34 passed / 1 skipped | pytest |

说明：selftest 用 Windows PowerShell 5.1 跑（`test-engine-protocol.ps1` 里 `$IsWindows`
在 pwsh 7 是只读自动变量，脚本会报错；这是脚本自身兼容问题，与包无关）。

## 4. 已知边界

- 去掉 Receptor 后，强壳/灰区样本失去「行为模拟」这条证据展示（`behavior` 字段会显示
  `skipped` / `not_applicable`）；判定完全由 tree/CNN/规则/enzyme/PEiD 等静态引擎决定。
- 完整产品（DreamAV 0.37.1 GUI/CLI）里 Receptor 仍可启用，但默认只作证据、不再单独抬分；
  需要旧行为须显式 `receptor.raise_verdict=true`。
- 本轮未改模型/阈值/融合权重；`stack_v2.json` 仍在包内（与 0.36.1 一致，未切换
  leakfree 树，生产配置保持原样）。