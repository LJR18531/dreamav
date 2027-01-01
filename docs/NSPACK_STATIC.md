# NSPack 3.x 静态解包：从「加预算硬模拟」到「LZMA1 静态重建」（packers3 深挖）

> 结论先行：NSPack 的压缩算法是**标准 raw LZMA1**，不是 aPLib；OEP 就写在 stage1
> stub 尾部的 `popal; popfd; jmp rel32` 里。静态重建在固定 12 条样本上做到
> **12/12 解出、OEP 与 unicorn 模拟 11/11 逐位一致、12/12 复扫仍 malicious、
> 平均 78.4ms/样本**（通用模拟层是 11/12、平均 3.2s/样本，其中最大一条 8s 超时）。
> 本模块是**独立新增文件** `dreamav/packers/nspack.py`，不改 generic/enzyme/engine。

## 0. 已接线状态（2026-11-20 20:15，lead 授权窗口）

- `dreamav/packers/generic.py`「第 0.5 段」已接：hint 命中 `nspack|npack|nsp` 时先走
  `nspack.static_unpack`（≤1.5s），候选 `kind="generic-memory"`、source/metrics 标
  `static-nspack`；失败自动回落到原模拟路径。未改 core/enzyme/engine/catalog。
- 回归数字（全部真跑）：
  - `tools/test_generic_unpack.py` 72 条：**39/72 行解出（NSPack 12/12）**，
    40 个候选 **40/40 合法 PE、40/40 复扫仍 malicious**，总耗时 **41.3s**；
    NSPack 平均 546ms（接入前 3165ms）。
  - `tools/test_nspack_static.py --negative`：12/12 解出、12/12 复扫恶意、跨壳负样本 **0/16**。
  - `data/reports/_test_generic_fp.py`：300 条干净良性 generic on/off
    判定/分数变化 **0/300**（generic_attempted=2，无新增误判）。
  - `pytest -q tests/`：**24 passed**。
- 接线时额外加了一条**只作用于 static-nspack** 的证据规则：目标节可能大部分是合法零
  填充（9e576504 解出 769,836B 里 81.5% 是零，节重写比例只有 18.5%，会被原「≥50%」
  规则误杀）。规则改为「静态层已验证 OEP + 解压块 ≥64KB + OEP 节里绝对改写字节 ≥64KB」；
  证据：该样本解压结果与 8s 模拟的部分镜像**前 64KB 100% 一致**（模拟只写了 103KB 就超时）。
  该规则只在 `hint=nspack` 的静态分支生效，不影响其它壳/其它路径。
- 接线后 `generic.py` 大小 **69,095B**，sha256
  `8acf146b7e46ab40f5243917006ef4df71bd1658b64f0dbe33ec25a805252b90`
  （接线前备份：`data/reports/_generic_before_nspack.py`，58,788B）。

## 1. 问题

task-28 的通用模拟层对 NSPack 已到 11/12，唯一失败样本 146KB（image_size 0.9MB）：
8s 预算只跑 4100 万条指令、镜像写入 109KB 就超时。按输出字节数估算约需 6300 万条
指令 / 12–13s，**加预算不可行**（单样本硬上限 8s）。要突破只能换算法路径。

## 2. 逆向发现

### 2.1 stage1：装载器，不是解压器

入口 stub（`pushfd; pushal; call $+5; pop ebp; sub ebp,7`）做的事：

1. `VirtualAlloc(NULL, 0x1000, RWX)` 分配 4KB 堆页，把**stage2 解码器**搬过去；
2. `VirtualAlloc(NULL, 0x4000, RWX)` 分配 16KB 工作/窗口缓冲；
3. 从 `.nsp1` 尾部把压缩数据（以及 stage1 参数表里的 import 名/重定位数据）准备好；
4. 调 stage2 解压 → 写入 `SizeOfRawData=0` 的节（`.nsp0` / `rising0` / 壳随机名）；
5. 做 import 解析、E8/E9 重定位修补、重定位表应用；
6. `popal; popfd; jmp <原始 OEP>`。

### 2.2 stage2：标准 LZMA1 range coder

从堆里 dump 出 stage2（`data/cache/_generic_nsp/alloc_20000000.bin`）反汇编可见：

- `mov edi,0x800; sub edi,edx; sar edi,5; add edi,eax` —— 概率更新 `p += (2048-p)>>5`，
  与 LZMA 的 `kNumBitModelTotalBits=11 / kNumMoveBits=5` 完全一致；
- `shr eax,0xb; imul eax,edi` —— `range >> 11 * prob`，标准 LZMA 区间解码；
- 5 字节 40-bit 重填 + 位树（BitTree）解码。

因此直接调用 Python 标准库 `lzma`（`FORMAT_RAW` + `FILTER_LZMA1`）即可，无需自写
range coder。

### 2.3 两种压缩流布局（12/12 实测）

| 布局 | 结构 | 样本数 | 说明 |
|---|---|---:|---|
| 有头 | `props(1) \| dict_size(4) \| csize(4) \| usize(4)` + raw LZMA 流 | 6/12 | 流首字节 0x00（LZMA range coder 初始字节），一直延伸到文件末尾 |
| 无头 | raw LZMA 流直接以 0x00 开头 | 6/12 | props/dict 硬编码在 stub：`props=0x5D`(lc=3,lp=0,pb=2)、`dict=0x200000` |

两种布局都满足结构约束：`stream_offset + consumed == len(file)`（流是文件最后一块数据）。
无头变体的解压长度由流自带 end marker 决定，通常比目标节 `VirtualSize` 少几十到几百字节
（尾部按 NSPack 语义零填充）；个别样本解压块比目标节大（尾部是 stub 的 fixup/reloc 表，
不写入镜像）。

### 2.4 OEP 恢复

stage1 反汇编尾部（file offset 0x7f7，样本 ea4c…）：

```
42a3f7: popal
42a3f8: popfd
42a3f9: jmp 0x401b72      ; E9 rel32，编译期已写入绝对目标
```

通用规律：在带数据的节里找字节模式 `61 9D E9`（`popal; popfd; jmp rel32`），
则 `OEP_abs = pattern_va + 2 + 5 + rel32`（pattern 后 +2 才是 E9 指令地址），
`OEP_rva = OEP_abs - ImageBase`，并要求落在解压目标节范围内。
**固定 12 条里 11 条与 unicorn 模拟出的 OEP 完全一致**（第 12 条模拟本身超时，无法对照）。

## 3. 真实结果（固定 12 条，`tools/test_nspack_static.py`）

| # | sha12 | 大小 | 流布局 | 压缩流@ | csize | usize | 目标节 | OEP | 模拟OEP | 复扫 | 耗时 |
|---:|---|---:|---|---:|---:|---:|---|---:|---:|---|---:|
| 1 | ea4c114a | 36,219 | 有头 | 0xe9e | 32,477 | 167,936 | .nsp0 | 0x1b72 | 0x1b72 | malicious 0.9981 | 43ms |
| 2 | 15f392b3 | 23,112 | 无头 | 0x1ad5 | 16,243 | 65,536 | rising0 | 0x1002c | 0x1002c | malicious 0.9998 | 86ms |
| 3 | 0956d41a | 23,888 | 有头 | 0x1ad5 | 17,019 | 65,536 | xxkkk0 | 0x10000 | 0x10000 | malicious 0.9997 | 52ms |
| 4 | 20967c47 | 22,448 | 无头 | 0x1081 | 18,223 | 69,389 | 3afa3fa0 | 0x10005 | 0x10005 | malicious 0.9997 | 64ms |
| 5 | 7383aafe | 27,573 | 无头 | 0x1081 | 23,348 | 73,493 | D=n\x140 | 0x11034 | 0x11034 | malicious 0.9998 | 94ms |
| 6 | f1094f96 | 27,508 | 有头 | 0x1081 | 23,283 | 77,824 | æps0 | 0x12034 | 0x12034 | malicious 0.9997 | 51ms |
| 7 | 64d09d42 | 27,460 | 有头 | 0x1081 | 23,235 | 73,728 | îQ\x12\x080 | 0x11012 | 0x11012 | malicious 0.9997 | 46ms |
| 8 | 1bf4ebf3 | 28,557 | 无头 | 0x1063 | 24,362 | 77,756 | 3Ñ_0 | 0x12029 | 0x12029 | malicious 0.9996 | 71ms |
| 9 | a29254f4 | 30,511 | 无头 | 0x1367 | 25,544 | 81,920 | 8\x15ò}0 | 0x13016 | 0x13016 | malicious 0.9999 | 89ms |
| 10 | 3a7c13de | 29,272 | 有头 | 0x1ab7 | 22,433 | 69,632 | °\x18\x96(0 | 0x11017 | 0x11017 | malicious 0.9998 | 45ms |
| 11 | 7221b4cc | 23,552 | 无头 | 0x1ae7 | 16,665 | 71,730 | .nsp0 | 0x10011 | 0x10011 | malicious 0.9999 | 156ms |
| 12 | 9e576504 | 146,738 | 无头 | 0xe7c | 143,030 | 769,836 | .nsp0 | 0x1061 | （模拟 8s 超时） | malicious 0.9992 | 144ms |

汇总：**12/12 解出候选；合法 PE 12/12；复扫仍恶意 12/12（0.9981–0.9999）；
OEP 与模拟一致 11/11；平均 78.4ms/样本；跨壳负样本 0/16 有候选（PASS）**。
第 12 条正是通用模拟层 8s 超时的那条，静态 144ms 解出、复扫 0.9992 malicious。

候选与原文件映射镜像的差异 15.4%–41.1%（真正重写了目标节），与 unicorn 模拟候选的
节内容一致率 **99.3%–99.5%**（差异来自 stage1 的 import/重定位修补，静态层没做）。

## 4. 实现（`dreamav/packers/nspack.py`）

```
static_unpack(data, *, max_seconds=2.0, max_payloads=1) -> list[NspackPayload]
looks_like_nspack(data, hint=None) -> bool
```

流程：

1. `_pe_info`：解析 ImageBase/SizeOfImage/节表；
2. `_find_header_stream`：扫带数据节里的 13 字节头，按 props/dict 解压并校验长度；
3. 若没有头 → `_find_raw_streams`：扫 `data[off]==0` 的候选，用 props=0x5D/dict=2MB
   解压，强制「消费到文件末尾或节末尾」的结构约束（避免随机 offset 误命中），按输出
   长度去重取最大；
4. `_recover_oep`：`61 9D E9` → rel32 → OEP RVA，要求落在目标节范围；
5. `_build_image`：按原节表展开内存镜像 → 写入解压块（截断到目标节/SizeOfImage）→
   回填 EP → `rebuild_file_image` 重排文件布局；
6. 只返回重建成功的候选；解压块超出目标节时在 `warnings` 里如实记录。

硬超时 `max_seconds=2.0`（实际 45–156ms），纯静态、不执行样本、不联网、不依赖第三方
LZMA 库（stdlib）。

## 5. 限制（不承诺的部分）

- **LZMA 参数**：无头变体按实测固定 `props=0x5D / dict=0x200000`；若未来变体换参数，
  扫描会失败，自动回落到通用模拟层（不会误报）。
- **OEP 模式**：依赖 stage1 尾部 `popal; popfd; jmp rel32`。若壳把这段混淆/改写，
  静态层不产出候选（不猜 OEP）。
- **解压块尾部**：块比目标节大时只写目标节部分（其余是 stub 的 fixup/reloc 表）；
  与模拟候选节内容仍有 99.3–99.5% 一致，复扫恶意率不受影响，但**不是逐字节还原**。
- **导入表/重定位**：与通用层一致，只做内存镜像→文件布局重排，不重建 IAT/原始节表。
- **架构**：本轮 12 条全是 PE32/x86；PE32+ 的 NSPack 样本未在固定集里出现，不承诺。
- 12 条是固定 PEiD 抽样，不能外推成"所有 NSPack 都能解"；语料里 NSPack 共 125 条，
  建议接线后用 `--per-shell 0` 全量复测再宣布覆盖率。

## 6. 接线建议（给主引擎，需要 lead 授权改 generic.py）

在 `generic.py` 的「第 0 段」静态兜底里，与现有 FSG aPLib 并列加一个 NSPack 分支
（**不改动任何已有判定逻辑**）：

```python
# generic_unpack_detailed 内，"第 0 段" 之后
if hint and re.search(r"nspack|npack|nsp", hint, re.I):
    from . import nspack as ns
    payloads = ns.static_unpack(data, max_seconds=min(1.5, _time_left()))
    for payload in payloads:
        cand = UnpackedCandidate(
            data=payload.data, kind="generic-static-nspack",
            note=f"NSPack LZMA 静态：流@0x{payload.stream_offset:x} ...",
            source=f"static-nspack@0x{payload.stream_offset:x}",
            metrics={"dump_kind": "static-nspack", "oep_rva": hex(payload.oep_rva), ...},
        )
        result.candidates.append(cand)
    if result.candidates:
        result.stopped_reason = "static-nspack"
        return result
```

预期效果：NSPack 11/12 → **12/12**，该壳平均耗时 3165ms → ~80ms；72 条固定集总解出
38 → 39/72，总耗时进一步下降。engine 侧现有 `unpack.generic_seconds=1.5` 足够覆盖
静态路径（实测 ≤160ms）。

`catalog.py` 配方建议（依据本文 12/12 候选复扫 malicious）：
`(r"nspack|npack", "NsPack", "generic-memory+nspack-lzma")`。

## 7. 复现

```powershell
# 12 条固定样本 + 跨壳负样本（真跑，不执行样本）
.venv\Scripts\python.exe tools/test_nspack_static.py --negative

# 单测口径：报告写 data/reports/_nspack_static_eval.json
```

产物：

| 路径 | 说明 |
|---|---|
| `dreamav/packers/nspack.py` | 静态解包实现（新增，独立模块） |
| `tools/test_nspack_static.py` | 12 条固定样本 + 跨壳负样本评估（退出码 0 = PASS） |
| `data/reports/_nspack_static_eval.json` | 逐样本结果（流/OEP/复扫/耗时/warnings） |
| `data/reports/_packers3_nsp_discover.py` 等 | 逆向过程脚本（流定位/布局/预算/负样本） |
| `data/cache/_generic_nsp/alloc_20000000.bin` | 从模拟内存 dump 的 stage2 LZMA 解码器（离线分析用） |

## 8. 安全边界

- 全程纯静态：没有加载、映射或执行任何样本字节；LZMA 解码用 Python 标准库；
- 不联网、不写注册表/文件；候选只写进 reports JSON；
- 逆向依据是本机样本 + unicorn 进程内模拟（允许），没有真机运行样本。
