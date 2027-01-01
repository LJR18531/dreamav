# 发布包 GUI/稳定性修复（2026-11-21）

对应反馈：文件夹扫描 `BrokenProcessPool`、视觉引擎“消失”、引擎选择没生效、
文件夹无法选择/点击无反应、文件“无法判定”、壳支持。

## 1. 文件夹扫描崩溃（BrokenProcessPool / 0xC0000409）

**根因（实测定位）**：`receptor` 行为模拟（unicorn 指令级）在连续扫描多个可疑
样本后触发原生层崩溃 `0xC0000409 STATUS_STACK_BUFFER_OVERRUN`，Python 的
try/except 接不住；在 GUI 多进程里表现为 worker 被杀 → `BrokenProcessPool`，
回退父进程后继续扫到同一批样本 → 整个 exe 退出。

**修复**：
- `dreamav/scan/engine.py`：新增 `_receptor_isolated()`，打包版（`sys.frozen`）
  把 Receptor 放到独立子进程（spawn + pipe + 超时 1.2s+3s）执行；子进程崩溃/
  超时只损失这一条样本的行为证据，扫描继续，原因写入 reasons。
- `dreamav/scan/receptor_worker.py`（新增）：子进程侧执行入口。
- `dreamav/scan/parallel.py`：
  - 进程池捕获 `BrokenProcessPool` 后，先回退父进程顺序续扫（已交付结果按
    path 去重，不会重复进报告）；
  - 进程池使用 `max_tasks_per_child=200`，降低长时间扫描的内存峰值；
  - GUI 并发从 12 降到 6（`api.py`），默认上限 8。
- `dreamav/scan/engine.py`：`scan_file` 的“无法访问/读取失败”改为**跳过（clean）**
  并写明原因；只有文件不存在保留 error。分析异常：有效 PE → 可疑并保留证据，
  非 PE/解析失败 → 跳过。不再把普通文件刷成“无法判定”。

**实测**（发布包 exe，60 个可疑样本单进程）：
`扫描完成：60 个文件，7.8s，恶意 60 / 错误 0`，其中一条记录
“行为模拟已隔离（本次无行为证据）: timeout”，进程不再崩溃。
220 个样本 4 进程：`18.5s，恶意 219 / 可疑 1 / 错误 0`。

## 2. 视觉引擎“去哪里了”

**根因**：
1. 发布包不带 torch（刻意省 513MB），而 `dreamav/vision/bitremal.py` 模块级
   `import torch`，导致 `视觉分支未加载: No module named 'torch'`；
2. 即使手动勾选 `vision`，引擎只把 `use_vision` 设为 True，但融合权重仍取
   `fusion.vision_weight=0`，加载了也不参与判定 → “勾了没反应”。

**修复**：
- 新增 `dreamav/vision/onnx_detector.py`：纯 numpy+onnxruntime 的 Bitremal
  推理（同一 ONNX 模型），并提供 `load_detector/score_vision` 回退；
  `dreamav/vision/__init__.py` 在 torch 不可用/`.pt` 不存在时自动走 ONNX。
  本机逐样本对比：notepad 分数 torch=0.0006145656225271523，
  ONNX=0.0006145656225271523（完全一致）。
- `dreamav/scan/engine.py`：显式勾选 `vision` 时给融合权重 0.2（可配
  `vision.explicit_weight`），视觉分数真正进入 `fuse()`。
- 发布包实测：`scan notepad.exe --engines tree,vision` →
  `{"tree":0.000205,"vision":0.0605,"vision_raw":0.000615}`。

## 3. 引擎选择没生效

**根因**：GUI 大目录（≥200 文件）走 `scan_files_parallel`，但 `api.py` 构造的
worker options 里只有 cnn/yara/enzyme/tree，**没有传用户勾选的 engines**；
worker 于是用默认引擎组合，勾选等于没用。

**修复**：
- `dreamav/gui_web/api.py`：把 `engines`、`depth` 传进 worker options；
- `dreamav/scan/parallel.py`：`_init_worker` 接收 `engines/depth/vision`，
  并按选择构造 `ScanEngine`、设置 `enzyme.max_depth`。

## 4. 文件夹选择 / 点击无反应

**根因**：发布版桌面壳是独立 C# WebView2（`DreamAV.WebHost.exe`），没有
pywebview 的 `window` 对象；`pick_folders()` 发现 `self.window is None`
直接返回 `[]`，前端只弹一句 toast，看起来就是“点了没反应”。

**修复**：`dreamav/gui_web/api.py` 增加 Win32 `SHBrowseForFolderW` 原生文件夹
对话框（ctypes，HTTP 线程里可用，`CoInitialize`/`CoTaskMemFree` 成对）；
pywebview 可用时仍优先用它。

## 5. 引擎开关更显眼

- 扫描选项面板默认展开（以前要点右上角滑块才出现，容易以为“引擎选择没了”）；
- 按钮从纯图标改成“引擎/深度”文字；14 个引擎（含视觉/沙箱）和拆解深度都在
  同一面板；
- 面板文案说明“只跑勾选的；勾选视觉/沙箱会启用对应慢分支”。

## 6. 壳支持

- `dreamav/packers/enzyme.py` 新增第 3.7 层：对 ACProtect/Petite/Safeguard/
  MEW/MPRESS/Crinkler/ASProtect/Themida/EXECryptor 这些 PEiD 家族，在通用层
  没有产出时调用 `packer_expand.extra_unpack`（strict-OEP/结构校验后才算候选），
  单样本上限 2s；`unpack.extra` / `unpack.extra_seconds` 可配。
- `dreamav/packers/catalog.py`：ACProtect 配方改为 `extra-memory`（其它家族仍
  未验证，不虚报）。
- 实测：ACProtect 三条真实样本强制走扩展层，0.64–0.84s 各出 1 个候选
  （`extra-memory`，`oep_reached`）；72 样本固定集回归仍 39/72（不倒退）。

## 7. 回归

- `pytest tests -q` → 31 passed。
- 72 样本通用脱壳固定集 → 39/72，与改造前一致。
- 发布包 exe：文件夹 60/220 样本、视觉选择、引擎并行、ONNX 视觉均实测通过。
