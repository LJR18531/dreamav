# 一键脱壳器（oneclick）

## 目标

把已有的拆解层串成一条可复现流水线，而不是再写一个“猜 OEP”的脚本：

1. **Enzyme 第 1 层**：ZIP/7z/CAB/安装包（MSI/NSIS/Inno/InstallShield/PyInstaller/自解压）/嵌套 PE/UPX；
2. **容器兜底**：gzip / xz / bz2 / tar（Enzyme 不覆盖的常见归档）；
3. **静态压缩流 carver**：aPLib / LZMA（alone/raw/xz，含 NSPack/MPRESS 风格头部）/ zlib，
   只收能重排成合法 PE 的解压结果；
4. **Enzyme 第 3.5/3.7 层**：FSG/NSPack/PECompact/Armadillo/ACProtect/Themida 等
   通用模拟与额外壳家族；
5. Enzyme 没产出时，单独跑 `vm_unpack_detailed`（VM 堆镜像重建）；
6. 仍未产出时，跑 `generic_unpack_detailed`（通用模拟详细层）；
7. 候选统一校验：
   - `valid_pe_blob` 判断是否可解析 PE；
   - 与原始加壳镜像做字节差异（`changed_ratio`）；
   - 可选 `ScanEngine(use_cnn=False)` 复扫；
8. 只对仍有壳证据的候选递归，限制深度/字节/时间，避免把 embedded resource 当载荷无限拆；
9. 输出 `candidates/*.bin`、`report.json`、`report.md`，候选按 confidence 排序并标
   `primary`。

## 安全边界

- 全部模拟在**进程内 unicorn**，不启动目标进程，不做真机执行；
- 不启动目标进程做内存 dump；
- 安装包解析禁止 `msiexec`（避免执行 MSI），只使用 innoextract/7z 等解析器；
- 这是**恶意性取证/脱壳分析**工具，不是授权绕过工具。

## 用法

```powershell
.venv\Scripts\python.exe tools\oneclick_unpack.py sample.exe -o out\
.venv\Scripts\python.exe tools\oneclick_unpack.py sample.exe -o out\ --depth 2 --scan
```

Python API：

```python
from dreamav.packers.oneclick import OneClickUnpacker

report = OneClickUnpacker(max_depth=2, max_seconds=30, scan=True).unpack_file(
    "sample.exe", "out/"
)
for candidate in report.candidates:
    print(candidate.kind, candidate.confidence, candidate.valid_pe, candidate.path)
```

## 真实自检

`tools/test_oneclick_unpack.py` 使用固定 UPX 样本验证：

- 产出 `upx` 候选；
- 候选是有效 PE、`primary=True`、文件落盘；
- `report.json` 可解析。

> 对完全虚拟化壳（例如 SProtect/VMProtect 3.x 无镜像写入）仍会诚实返回 0 候选；
> 本工具不把“解出 native 段”或“外置 DLL 补丁”当作成功。
