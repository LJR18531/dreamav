# 内存/冷启动、大文件 I/O 与高启发 shadow（2026-12-13）

> 目标：在 0.29.1 扫描性能优化之后，继续压缩常驻内存/冷启动，验证大文件读取路径，
> 并用非白名单语料检验 strong/weak 高启发门槛。没有重训模型，不改变模型分数语义。

## 1. 改动

### 1.1 视觉分支按需加载 + ready 后后台预热

- `dreamav/scan/engine.py`
  - 初始化时不再立即 `_load_vision()`；只记录 `_vision_wanted`，首次需要视觉分数时才建
    ONNX session。
  - `_ensure_vision()` 用 `_vision_lock` 保证只加载一次；失败只尝试一次。
  - `warm_vision()` 供常驻入口在 ready 后后台预热；首个 PE 请求若先到会等锁，
    但不会把「启动慢」算进首个扫描任务。
- `dreamav/protocol/brewtotal.py`：ready 帧发出后启动 `dreamav-vision-warm` daemon 线程。
- `dreamav/scan/engine.py::describe()`：`vision` 表示「启用」，新增 `vision_loaded`
  表示「session 已建」，避免 GUI 把惰性加载误显示为未启用。

实测视觉 ONNX session 初始化约 **288ms**、进程 RSS 约 **+36MB**（含首次导入）；
ready 后后台预热则把这段时间移出启动关键路径。

### 1.2 ONNX 会话关闭 CPU arena / mem pattern

- `dreamav/models/cnn.py`
- `dreamav/vision/onnx_detector.py`
- `dreamav/scan/openset.py`

单样本推理不需要 arena 预留。逐模型微基准（子进程、跑一次推理）：

| 模型 | arena on RSS | arena off RSS | 推理时间 |
|---|---:|---:|---:|
| CNN（MalConv） | 10.8 MB | **7.4 MB** | 6–8ms，基本不变 |
| 视觉（Bitremal） | 15.4 MB | **14.8 MB** | 2–5ms，基本不变 |
| 开集 encoder | 8.0 MB | 8.1 MB | 0.4ms，基本不变 |

合计约省 **4MB**；单独看不大，但和视觉惰性加载叠加后，空闲态收益更明显。

### 1.3 修复 `.onnx` 视觉模型在装 torch 的开发机上被静默降级

`dreamav/vision/__init__.py::load_detector()` 原来先调 `bitremal.load_detector()`；
当传入 `.onnx` 路径时，`VisionDetector.load()` 仍执行 `torch.load(onnx)`，抛
`UnpicklingError`，而旧代码只捕获 `ModuleNotFoundError/FileNotFoundError/OSError/RuntimeError`，
于是视觉分支被记成「未加载」。发布包没有 torch 反而正常，导致源码/包行为不一致。

现在：`.onnx` 路径或显式 `onnx_path` 直接走 ONNX 后端；torch 分支异常也统一回退 ONNX。
新增回归测试 `tests/test_vision_onnx_dispatch.py`。

### 1.4 高启发：catalog 签名的系统 DLL 不再被「导出混淆」单独抬到可疑

`dreamav/scan/heuristics.py::suspicious_exports_check()`

- 旧逻辑：只看 `factors["is_signed"]`；Windows 大量系统 DLL 是 **catalog 签名**
  （PE 里没有证书表），`is_signed=False`，于是「导出表名字熵极高」被当成 strong，
  单条就抬到 suspicious。
- 新逻辑：该规则真正命中且 `is_signed=False` 时，补一次
  `trusted_signers._catalog_ok(path)`；catalog 校验通过则按 signed 处理，severity 降为 weak。
- catalog API 不可用时，再用 `file_meta.company_name(path)` 的 Microsoft 公司名兜底；公司名
  可伪造，所以它只把这条规则降为 weak，不改变其他证据/模型。`file_meta` 同时增加了
  pefile 纯 Python 版本资源兜底，避免冻结包内 `version.dll`/catalog API 不可用时拿不到公司名。
- 只在这条规则命中时调用，命中率低且结果有缓存；不影响普通扫描路径。

## 2. 大文件 I/O 基准

测试文件：

- 非截断：`data/dataset/test/white/9cf2...a.exe`，**413,888,448 B**
- 截断：`data/external/Dot_Net_train.zip`，**937,108,923 B**（分析上限 512MB）

| 路径 | 413MB 非截断 p50 | 937MB 截断 p50 |
|---|---:|---:|
| 当前实现（`read + hashlib.update`，8MB chunk） | **480.7 ms** | **811.0 ms** |
| `mmap` + `hashlib.sha256(mm)` | 659.8 ms | — |
| `hashlib.file_digest` | 796.7 ms | — |
| `readinto` 复用 8MB buffer | — | 938.6 ms |

结论：当前实现已经是这几条路径里最快的，**没有改代码**。瓶颈在磁盘/SHA-NI 吞吐，
不在 Python 分块方式；继续改只会增加复杂度。

## 3. 高启发 shadow

### 3.1 语料

- 先用 `data/dataset/test/white` 随机 500 个 PE：499 个命中哈希白名单，
  实际只有 1 个跑模型/启发式，不能用于误报评估。
- 改用 `data/raw/whites_v22` 中**不在白名单**的 500 个 PE（1KB–20MB，MZ）。
  这是 2022 白样本集，仍有标签噪声，但至少会真正走启发式。
- 黑样本：`data/dataset/test/black` 随机 500 个 PE（1KB–20MB，MZ）。
- 扫描配置：BrewTotal deep（512MB / 4 层 / heuristics=true），单进程顺序，
  请求 `timeout_ms=8000`。

### 3.2 白样本结果（500 个非白名单 PE）

| 项目 | 结果 |
|---|---:|
| 成功扫描 | 482 |
| `ERR_TIMEOUT`（8s） | 17 |
| 客户端错误 | 1 |
| 旧逻辑：Malware | 6 |
| 旧逻辑：Suspicious | 19 |
| catalog 修复后：Suspicious | **3** |
| 其中启发式单独导致 | **1**（0.21%） |

- 19 个 Suspicious 里 16 个是带 catalog 签名的微软系统 DLL
  （`BdeHdCfgLib.dll`、`winipsec.dll`、`UNTFS.DLL` 等）被「导出混淆」单条抬升；
  catalog 修复后 16 个全部回到 clean。
- 剩余 3 个：
  - 1 个 YARA 命中 `HVM_Cred_Mimikatz` / `HVM_AntiDebug_APIs` / `HVM_Obfuscated_Strings`；
  - 1 个 tree=0.814 / stack=0.521，模型本身高分；
  - 1 个确实无签名、导出混淆（tree=0.397），保留 suspicious 待复核。
- 6 个 Malware 都是模型高分（tree 0.93–0.99），不是强启发式导致；
  可能是 `whites_v22` 标签噪声或真实恶意，未计入启发式误报。

### 3.3 黑样本结果（500 个 PE）

| 项目 | 结果 |
|---|---:|
| 成功扫描 | 424 |
| `ERR_TIMEOUT`（8s） | 69 |
| 客户端错误 | 7 |
| 成功样本中 Malware | **424 / 424** |
| 其中命中导出混淆规则 | 2，且 tree/stack 均 ≥0.988 |

- 已完成的 424 个黑样本全部判 Malware，没有漏检。
- 69 个 8s 超时主要是强壳/安装包；BrewTotal 上线超时建议仍用 30000ms，
  不能把 shadow 的 8s 当成生产超时。
- catalog 修复只影响「导出混淆」severity；黑样本里依赖该规则的 2 个样本模型分都很高，
  修复不会造成召回下降。

## 4. 回归

- 全量 pytest（C 盘用户 Temp 作为 basetemp）：
  **880 passed, 3 skipped**，约 94s。
- 新增测试：
  - `tests/test_vision_onnx_dispatch.py`：`.onnx` / 显式 `onnx_path` 不走 torch；
  - `tests/test_static_intel.py`：catalog 签名时导出混淆降为 weak，未签名仍为 strong。

### 4.1 0.31.0 冻结包

- 构建：`D:\brewtotal_scanonly_0301c\DreamAV`（885 文件 / **320,446,765 B**）
- ZIP：`D:\brewtotal_scanonly_0301c\DreamAV.zip`（**139,223,018 B**，
  SHA256 `55A21884A22FE650374E33C010EB1538D89694C18CC0B1F232B508B51603DF7D`）
- 官方自检 **17/17 PASS**；协议冒烟 **14/14 PASS**（`engine_version=0.31.0`）
- 启动 **1.47s**（旧 0.29.1 包约 1.97s），ready 后工作集 **196.4MB**（与旧包持平）
- **注意**：在本机 0.31.0 冻结包里，三个微软 catalog 签名 DLL 仍被判 suspicious；
  同一套代码在源码环境重扫为 clean。冻结环境里的 catalog/版本 API 兜底没有生效，
  疑似被本机卡巴斯基对未签名打包 exe 的 API 访问拦截。该包只能作为测试包，
  **不能当作“catalog 误报已修复”的最终交付包**；需在无卡巴环境复测后再定版。

## 5. 边界

1. `whites_v22` 有标签噪声（6 个模型 Malware），不是干净的生产 shadow；
   0.21% 只能说明「catalog 修复后这条规则在这批样本上不再误报」，不能当全局误报率。
2. 8s 超时的 69 个黑样本没有完成判定，召回分母只算 424 个成功样本；
   生产 30s 下应会少很多。
3. 视觉后台预热会让 ready 后 RSS 逐步升到加载后的水平；节省的是**启动关键路径**
   和「还没扫 PE 前」的空闲内存，不是稳态内存。
4. 大文件读取未改代码；当前实现已是最快路径。
5. 0.31.0 冻结包的 catalog 误报修复未闭环（见 4.1）；源码修复已通过单测和 shadow，
   但还不能宣称发布包已经修好。
