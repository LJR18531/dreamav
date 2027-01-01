# 扫描性能与启发式精度优化（2026-12-12）

> 目标：扫描更快、CPU 占用更低、高启发更准；不重训模型，不改变已训练分数。
> 范围：Python 扫描主链路（`dreamav/`），不含 C# 宿主和安装包重打包。

## 1. 改了什么

### 1.1 ECSA tokenizer 去掉 pefile 热路径

`dreamav/features/tripleprism_features.py`

- 旧路径：每个 PE 都 `pefile.PE(..., fast_load=True)`，最后 `pe.close()`；
  pefile 的 `close()` 内部会调用一次全量 `gc.collect()`，实测单文件 **100ms 以上**。
- 新路径：`extract_tokens_bytes()` 直接用 `struct` 读 DOS/PE/节区表，只取
  可执行节区前 2MB 交给 TriplePrism；不再创建 pefile 对象，也不再触发全量 GC。
- 兼容：路径输入 `extract_tokens(path)` 仍走原 pefile 路径（需要释放 mmap）；
  bytes 输入走新路径。
- 一致性：20 个 System32 DLL + notepad.exe 上，新路径与旧路径 **256 个 token 完全相同**。
  解析失败/短文件返回全零 token，不影响主判定。

### 1.2 单行推理不再开 8 个 OpenMP 线程

- `dreamav/models/tree.py::predict_proba()`：单行/两行推理 `num_threads=1`；
  批量推理仍用 LightGBM 默认线程池。
- `dreamav/models/stack_fusion.py::predict()`：5 棵基树单行推理固定 `num_threads=1`；
  对没有 `num_threads` 参数的测试/替代 booster 自动回退旧接口。
- `dreamav/models/ecsa_onnx.py`：3 个 ECSA ONNX session 的
  `intra_op_num_threads` 从 2 降到 1；关闭 `enable_cpu_mem_arena` /
  `enable_mem_pattern`，单进程测量 3 个 session 少约 10MB，单样本推理不变慢。

### 1.3 高启发：修复两条“实际没触发”的规则，并加升级门槛

`dreamav/features/pe_features.py`

- 以前只把 `exports/is_dll`、`exports/is_export_obfuscated` 写进 1653 维特征，
  没有写进 `factors`，而 `heuristics.py` 读的是 `factors["is_dll"]` /
  `factors["is_export_obfuscated"]`，所以：
  - `dll_hijack`（DLL 侧加载）实际永远不触发；
  - `suspicious_exports`（导出混淆）实际永远不触发。
- 现在两个因子同时写入 `factors`，规则真正生效。

`dreamav/scan/heuristics.py` + `dreamav/scan/engine.py`

- 每条线索带 `severity`：
  - **strong**：无签名 DLL 侧加载、导入组合（≥2 个强组合）、内嵌 ≥2 类攻击命令；
  - **weak**：带签名同名 DLL、单条节区异常、WE 节区、TLS 无导入、导出混淆（带签名时）。
- 升级门槛：**1 条 strong，或 2 条独立 weak** 才把 clean 抬到 suspicious；
  单条 weak 只进证据链，不改变判定。
- 目的：减少“一条结构特征就报可疑”的高启发误报，同时保留组合证据的召回。

## 2. 实测

### 2.1 ECSA tokenizer A/B（12 个 System32 DLL，预读字节，排除磁盘 I/O）

| 路径 | p50 | 平均 | 分数 |
|---|---:|---:|---|
| 旧 pefile + gc | **186.3 ms** | 184.2 ms | 12/12 相同 |
| 新 bytes parser | **34.6 ms** | 46.5 ms | 12/12 相同 |

计算路径约 **5.4×** 加速，判定分数逐条相同。

### 2.2 整文件扫描（40 个 System32 DLL，scan-only 配置）

| 版本 | p50 | p95 | 备注 |
|---|---:|---:|---|
| 优化前 | 333.6 ms | 437.0 ms | 同机、同文件集 |
| 优化后（首次稳定测量） | **232.0 ms** | **351.4 ms** | 约 −30% / −20% |
| 优化后（后续高负载测量） | 324.3 ms | 442.6 ms | 同机 MSBuild/Edge 在跑，绝对值波动大 |

绝对值受磁盘缓存和同机负载影响明显；稳定的结论是：
**ECSA tokenizer 单文件省约 150ms；计算路径 p50 从 186ms 降到 35ms。**
内存 RSS 没有明显下降（源码环境含 torch，不能代表 scan-only 包）；ECSA 侧
关闭 ORT arena 约少 10MB，整体仍以 CPU/线程占用下降为主。

### 2.3 高启发 A/B

| 场景 | 旧行为 | 新行为 |
|---|---:|---:|
| 5 个 app-local 带签名 `version.dll` | 5/5 suspicious | **0/5 suspicious（clean）** |
| 30 个恶意样本（≤5MB） | 29 检出 / 23 malicious | **29 检出 / 23 malicious** |
| 60 个第三方良性 PE（Adobe 等） | 0 suspicious | **0 suspicious** |

即：清掉了 5 个“带签名同名 DLL 被高启发抬成可疑”的误报，恶意样本检出不变。
原始数据：`data/reports/heur_severity_ab_20261212.json`、
`data/reports/heur_benign_ab_20261212.json`。

## 3. 验证

- 全量 pytest（`--basetemp` 用 C 盘用户 Temp）：
  **860 passed, 3 skipped**，耗时约 123s。
- 新增测试：
  - `tests/test_tripleprism_fastpath.py`：token 逐位一致、短文件补零、导出因子存在；
  - `tests/test_static_intel.py`：带签名/无签名 DLL 的 severity、升级门槛。
- 提交样本 5/5 预期不变：
  - 3 个恶意仍 malicious（0.9972 / 0.9972 / 0.9997）；
  - 2 个正常仍 clean（0.0）。

> 注意：如果把 pytest 的 `--basetemp` 指到 `E:\le\...\data\tmp2`，会有 11 个
> guard/R0/CloudMirror 测试因为“路径不在用户可写目录”而失败；这是测试路径选择问题，
> 不是本次代码回归。用 C 盘用户 Temp 时全绿。

## 4. 未做/边界

1. **没有重训模型**，树/stack/ECSA 的分数语义不变；ECSA token 逐位一致，
   树/ONNX 线程数变化不改变判定。
2. **已重打包 0.29.1 scan-only 包**：320,444,261 B / 885 文件，
   ZIP 139,218,998 B，官方自检 17/17、协议冒烟 14/14；完整 0.30.0 包
   （含内核内存防护）不在本次范围。
3. 高启发门槛只在一小批良性/恶意样本上验证（60 + 30 + 5），
   不能替代大规模 shadow；上线前应跑 clean benign 和 live/wave holdout。
4. 单条 weak 线索不再升级，可能让“只有一条弱结构异常、模型又漏检”的样本从
   suspicious 变 clean；这是精度换召回的显式取舍，需要监控。
5. 内存 RSS 未显著下降；若要更小，下一步可评估 ONNX CPU arena、视觉分支按需加载、
   或 scan-only 包移除 `.pt` 兼容资产。
6. 文件读取仍是整文件读取 + SHA256；大文件 I/O 是下一个主要瓶颈，未在本次改。

## 5. 改动文件

- `dreamav/features/tripleprism_features.py`
- `dreamav/features/pe_features.py`
- `dreamav/models/tree.py`
- `dreamav/models/stack_fusion.py`
- `dreamav/models/ecsa_onnx.py`
- `dreamav/scan/heuristics.py`
- `dreamav/scan/engine.py`
- `tests/test_tripleprism_fastpath.py`（新增）
- `tests/test_static_intel.py`（新增用例）
