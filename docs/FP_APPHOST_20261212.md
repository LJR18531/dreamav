# .NET apphost 误报修复（2026-12-12）

## 现象

真机 R0 文件监控把 `E:\le\sandboxcatch\gui_webview\bin\Release\net11.0-windows\SandboxCatchWeb.exe`
判成 `malicious`（score 0.8544）。复现与归因由子智能体完成，报告与原始数据在
`artifacts/packtest/fp_sandboxcatch_report.md`、`fp_sandboxcatch_scan.json`。

关键事实：

- 树模型主树 `tree=0.9484`（v20 0.9640、v28 0.8081），CNN `0.0082`；YARA、结构启发式、
  modern、kNN 均无恶意证据，fpguard 当时 `applied=False`。
- 分数由“构建指纹”推动：`header/checksum_valid=0`（+1.18 logit）、GUI 子系统、linker 14.51、
  字节直方图；`.rsrc` 熵、`ShellExecuteW`、PDB 路径、`http://`、`Tor` 等反而是**负贡献**
  （展示层噪声）。
- 文件本质是微软 .NET apphost 启动器模板：`.text/.rdata/.pdata/.reloc` 与
  `Microsoft.NETCore.App.Host.win-x64\11.0.0\...\apphost.exe` 逐字节一致，只定制了
  `.rsrc`（图标/版本信息）和 GUI 子系统；业务代码在同目录托管 DLL。
- 不是单文件偶发：该工程 7 个构建全部 0.8527–0.8544 malicious，同目录微软签名 DLL 全部 clean。

## 修复（已实现）

`dreamav/scan/fpguard.py` 新增规则 0 `dotnet_apphost_stub`：

- 证据：PE 调试目录残留 `corehost` + `apphost` 构建路径（本样本为
  `...\corehost\apphost\standalone\apphost.pdb`）；
- 约束：`is_dotnet=False`、存在 `.pdata`/`.reloc`、文件 ≤ 1.5 MB；
- 否决条件：YARA 命中、modern 层有恶意/品牌仿冒证据时不降级；
- 效果：**只把 malicious 压到 suspicious（0.74），不放行**，仍可人工复核/加信任库 SHA256。

真机复扫：

```text
verdict Verdict.SUSPICIOUS score 0.74
REASON 误报降级[dotnet_apphost_stub]: 调试目录残留 .NET corehost/apphost 构建路径。...
```

新增回归：`tests/test_fpguard_dotnet_apphost.py`（8 个用例，含 YARA/现代层否决、
非恶意判定不处理、缺 PDB/托管程序集/缺节区/超大文件不降级）。

## 暂不实施：融合层“分歧抬分”钳制

分析建议的 P1（让“引擎分歧抬分”不得越过恶意阈值）本次未做：该文件即使不抬分，
`blended=0.7604` 仍高于 0.75，单靠钳制修不好；而把抬分限制在阈值以下会让该机制
**永远无法改变恶意判定**，属于检测策略变更，需要 shadow/留出集验证，不能在没有
重训与误报/漏报数据前直接改生产模型。记录为后续方向（需补未签名开发构建良性语料）。

## 复现

```powershell
.venv\Scripts\python.exe -m pytest tests\test_fpguard_dotnet_apphost.py -q
.venv\Scripts\python.exe -c "from dreamav.config import load_config; from dreamav.scan.engine import ScanEngine; print(ScanEngine(load_config(), use_cnn=False, use_yara=True, use_enzyme=False).scan_file(r'E:\le\sandboxcatch\gui_webview\bin\Release\net11.0-windows\SandboxCatchWeb.exe').verdict)"
```
