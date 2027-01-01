# DreamAV · C# 运行时（分层多项目）

> 厂商：**DreamAV** · 核心架构：**LJR&YJH Center**

按分层架构实现的 .NET 解决方案（Charwolf / FeatureExtractor / LogSystem / OverThink / Updater /
LJR&YJH Center(Core·Engine·Feature·Inference·Interface·Native) / Export /
Inference Service / Online Service），**不包含 Cloud**。

Python 侧继续负责训练（它是 ML 的唯一真相源），C# 侧负责运行时、引擎与原生导出。

---

## 1. 项目对照表

| 原架构 | 本项目 | 职责 |
|---|---|---|
| Charwolf（字符狼，可疑字符检测） | `DreamAV.Charwolf` | 零宽/双向控制/同形异义/控制字符；二进制文件自动跳过 |
| FeatureExtractor（开发者用） | `DreamAV.FeatureExtractor` | `dump` / `batch` / `names` / `imports`，用于排查与双端比对 |
| LogSystem | `DreamAV.LogSystem` | 分级 + 落盘 + 线程安全，无第三方依赖（AOT 友好） |
| OverThink ICeZeRoX（模型族） | `data/models/tree_model.json` + `DreamAV.Inference` | 扁平化树模型 + 纯托管求值，零原生依赖 |
| Updater（自动更新） | `DreamAV.Updater` | 模型包校验 / 热切换 / 回滚，**不联网** |
| LJR&YJH Center **Cloud** | —— | **按需求不实现** |
| LJR&YJH Center · Core（核心逻辑） | `DreamAV.Core` | 配置装配、ModelPack、`App.cs` 共享实例、`Entry.cs` 入口 |
| LJR&YJH Center · Engine（引擎逻辑） | `DreamAV.Engine` | 融合、判定、扫描编排、隔离区 |
| LJR&YJH Center · Feature（特征工程） | `DreamAV.Feature` | PE 解析 + 1653 维特征 |
| LJR&YJH Center · Inference（接口） | `DreamAV.Inference` | `IModelScorer` 实现 |
| LJR&YJH Center · Interface（接口） | `DreamAV.Interface` | DTO、公共契约、`ScanOptions` |
| LJR&YJH Center · Native（编译） | `DreamAV.Native` | NativeAOT 共享库（`PublishAot` + `NativeLib=Shared`） |
| LJR&YJH Center Export（接口导出） | `DreamAV.Export` | 把内部类收敛成纯静态函数 + 状态码（AOT 安全） |
| LJR&YJH Center Inference Service（原 C++ 端） | `DreamAV.InferenceService` | 本地 HTTP 推理服务（C# 实现） |
| LJR&YJH Center Online Service（原 C++ 端） | `DreamAV.OnlineService` | 本地 HTTP 扫描服务（C# 实现） |
| —— | `DreamAV.Cli` | 命令行入口 `dreamav.exe` |

---

## 2. 构建

```powershell
# 在仓库根目录执行
cd csharp
dotnet build DreamAV.slnx -c Debug

# 原生库（需要 MSVC；脚本会自动调用 vcvarsall.bat）
powershell -ExecutionPolicy Bypass -File .\build-native.ps1
# 产物：csharp\dist\native\dreamav.dll（约 2.9 MB）
```

> ⚠️ `PublishAot` 必须有 `cl.exe`/`link.exe`。`build-native.ps1` 会优先读取环境变量
> `DREAMAV_VS_ROOT`，其次用 `vswhere.exe` 自动定位 Visual Studio；找不到时请把
> `DREAMAV_VS_ROOT` 设为 Visual Studio 安装根目录（例如
> `C:\Program Files\Microsoft Visual Studio\2022\Community`）后再运行。

---

## 3. 原生接口（Cdecl）

头文件：`src/DreamAV.Native/dreamav.h`

```c
int  dreamav_init(const char* projectRoot);            // 0 成功
int  dreamav_scan(const char* path, char* buf, int cap); // >=0 状态码
int  dreamav_score(const char* path, double* score, char* verdictBuf, int cap);
int  dreamav_last_error(char* buf, int cap);
const char* dreamav_version(void);
```

状态码：`0` 成功 / `10` 安全 / `11` 可疑 / `12` 恶意 / `13` 无法判定；
负数：`-1` 未初始化、`-2` 参数错误、`-3` 内部错误、`-(1000+n)` 缓冲区不足（n 为所需字节数）。

实测（`tools/test_native.py`，通过 ctypes 等价于 C 调用）：

```
[版本] 0.2.0-csharp
[初始化] rc=0 (OK)
[扫描] notepad.exe   rc=10 (CLEAN)      score=0.000111
[扫描] _probe_mal    rc=12 (MALICIOUS)  score=0.999346
        · 节区名 UPX0 命中已知加壳工具特征
        · 导入高危 API: InternetOpenUrlA、ShellExecuteA
[参数校验] 传 NULL 路径 -> rc=2 (BAD_ARGUMENT)
```

---

## 4. 双端一致性（这是移植的核心质量门）

训练用 Python 抽特征，运行用 C# 抽特征。**任何一维语义不同，模型都不会报错，
只会静默给出错误分数**——比崩溃危险得多。所以做了两道校验：

```powershell
python tools\verify_parity.py 24        # 特征级：28/28 文件逐位完全一致
python tools\verify_engine_parity.py 16 # 引擎级：16/16 文件分数一致（差异 < 1e-6，仅 JSON 舍入）
```

过程中真实发现并修掉的三处语义差异：

1. **`strings/url_count` 偏大** —— C# 把 UTF-16 字符串也算进了 URL 统计，
   而 Python 只统计 ASCII 串。
2. **`imports_funcs` 桶错位** —— pefile 用内置 ordinal→名字 表把按序号导入
   "翻译"成了名字；C# 没有这张表。改成两端都只认真实具名导入。
3. **`num_import_descriptors` 6 vs 7** —— pefile 会静默丢弃它解析不了的
   描述符（UPX 样本），而自研解析器会保留。最终把 **Python 的导入表解析也改成自实现**，
   两端共用同一份规范实现，差异归零。

另外为了让两端可复现，把 Python 侧的 `generate_checksum()` / `get_overlay_data_start_offset()`
/ `export.symbols` 三处 pefile 内部语义都换成了自实现算法（`pe_checksum` / `overlay_start` /
`parse_export_table`）。

---

## 5. 本地服务（无云端）

```powershell
# 推理服务：只给分数
dreamav-inference.exe <项目根> 18081
#   GET  /v1/health
#   POST /v1/score            body=文件字节
#   POST /v1/score-path?path=...

# 在线扫描服务：完整判定 + 证据链
dreamav-online.exe <项目根> 18082
#   GET  /v1/health
#   POST /v1/scan-path?path=...
#   POST /v1/scan-bytes       body=文件字节
```

两者都只绑定 `127.0.0.1`，不对外网开放，也不访问云端。

---

## 6. 已知缺口

| 缺口 | 说明 |
|---|---|
| **C# 未接入 CNN** | 需要 ONNX Runtime 原生库；当前 C# 运行时只有树模型 + 哈希名单。Python 侧 CNN 仍然可用。 |
| **C# 未接入 YARA** | libyara 没有稳定的 Windows 托管绑定，硬接 P/Invoke 收益低于风险。规则层由哈希名单承担。 |
| **C# 无 SHAP 解释** | Python 侧有逐特征贡献；C# 侧只输出结构证据（高熵节区、高危 API、关键词等）。 |
| **隔离区是混淆不是加密** | 与 Python 版格式互通（两端可互相还原）。 |

---

## 7. 目录

```
csharp/
├─ DreamAV.slnx                14 个项目
├─ Directory.Build.props       统一 net11.0 / nullable / implicit usings
├─ build-native.ps1            NativeAOT 构建（自动 vcvarsall）
├─ dist/native/                dreamav.dll + dreamav.h
└─ src/
   ├─ DreamAV.Interface/       契约与 DTO
   ├─ DreamAV.LogSystem/       日志
   ├─ DreamAV.Feature/         PE 解析 + 1653 维特征
   ├─ DreamAV.Inference/       树模型求值
   ├─ DreamAV.Engine/          融合/判定/扫描/隔离
   ├─ DreamAV.Core/            配置、模型包、App、Entry
   ├─ DreamAV.Export/          静态函数导出层
   ├─ DreamAV.Native/          Cdecl 导出（NativeAOT）
   ├─ DreamAV.Cli/             dreamav.exe
   ├─ DreamAV.Charwolf/        可疑字符检测
   ├─ DreamAV.FeatureExtractor/ 开发者工具
   ├─ DreamAV.Updater/         模型包更新与回滚
   ├─ DreamAV.InferenceService/ 本地推理服务
   └─ DreamAV.OnlineService/   本地扫描服务
```
