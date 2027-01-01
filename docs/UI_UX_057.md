# DreamAV 0.57.0 · Intel NPU 真实推理加速与 CPU 占用优化

0.57.0 将本机 `Intel(R) AI Boost` NPU 从“硬件探测 + 配置占位”推进为真实可用的推理加速链路：
ONNX Runtime 通过 OpenVINO Execution Provider 在 NPU 上执行扫描模型，启动自检成功才标记为可用，
失败自动回退 CPU；同时限制 NPU 会话的 CPU 回退线程，使单次推理进程 CPU 时间下降约 97%–98%。

## 1. 运行时与 Provider 路由

- **运行时组合（本机实测）**：`openvino==2025.4.1` + `onnxruntime-openvino==1.24.1`。
  `openvino==2026.5.1` 与 `onnxruntime-openvino==1.24.1` 存在 DLL/ABI 不匹配，不使用。
- **最小内置运行库**：发布包仅内置 6 个 OpenVINO DLL（未压缩约 23.5 MB）到
  `_internal/openvino_npu/libs/`：`openvino.dll`、`openvino_intel_npu_plugin.dll`、
  `openvino_onnx_frontend.dll`、`tbb12.dll`、`tbbbind_2_5.dll`、`tbbmalloc.dll`；
  不打包 39.7 MB CPU 插件、30.9 MB GPU 插件和其他前端。
  运行期通过 `os.add_dll_directory` + `PATH` 前插定位并 `ctypes.WinDLL` 验证加载。
- **Provider 选项**：OpenVINO 以 `[("OpenVINOExecutionProvider", {"device_type": "NPU"}), "CPUExecutionProvider"]`
  创建会话；`session.get_providers()` 才会写入真实 Provider 统计，不把“已注册 Provider”当成“已用 NPU”。
- **线程策略**：NPU 会话强制 `intra_op_num_threads=1`、`inter_op_num_threads=1`。
  OpenVINO EP 不支持的节点会落到 ORT CPU 子图，默认线程池自旋会抬高 CPU 时间；
  实测 MalConv 每次热推理进程 CPU 时间从约 35 ms 降至 0.5–0.8 ms。若 NPU 初始化失败回退 CPU，
  会恢复调用方原始线程配置，避免 CPU 回退被单线程拖慢。
- **覆盖模型**：
  - `dreamav/models/cnn.py`（MalConv ONNX）：走 `create_session`，记录 `providers`；
  - `dreamav/models/ecsa_onnx.py`（ECSA v2/v2 4x64/v3 3 个 ONNX）：走 `create_session`；
  - `dreamav/vision/onnx_detector.py` 与 `dreamav/vision/bitremal.py`（视觉 ONNX）：走 `create_session`；
  - `dreamav/scan/openset.py`：当前 OpenVINO 2025.4.1 NPU 插件下编码器输出 NaN（已复现），固定 CPU；
  - `dreamav/scan/engine.py`：加载备注显示实际 Provider（例如 `CNN 已加载（ONNX Runtime · OpenVINO NPU）`）。
- **配置生效**：`data/guard/acceleration.json` 的 `preference` 默认 `auto`；保存后
  `set_runtime_preference()` 让当前进程新加载的模型会话立即采用，新进程也会读取该文件。
  `DREAMAV_NPU_ACCEL=cpu|auto|npu` 可作临时覆盖；`DREAMAV_OPENVINO_LIBS` 可指定运行库目录。
- **自动回退**：NPU 自检失败、运行时缺失、会话初始化异常或无 NPU 硬件时回退 `CPUExecutionProvider`，
  并将最近失败原因写入 `session_stats.last_fallback` 与状态字段 `npu_error`，扫描不中断。

## 2. 真实自检与界面

- `AccelerationManager.status()` 新增/更新字段：`npu_ready`、`npu_device`、`npu_error`、
  `selftest`（`ok/init_ms/inference_ms/model/hardware`）、`runtime`、`openvino_libs`、
  `runtime_prepared`、`session_stats`、`runtime_info`。
- 自检使用真实 `malconv.onnx` 创建 NPU 会话并推理一次，检查输出有限值；30 秒缓存，
  手动“检测 NPU 推理”强制刷新。
- 高级防护中心 → 系统控制 → **NPU / 推理加速** 卡片：
  - 偏好下拉：`仅 CPU（最低占用）`、`自动优先 NPU（失败回退 CPU）`、`NPU 优先（失败回退 CPU）`；
  - 新增 `#ac-runtime` 状态行与 `#ac-test`「检测 NPU 推理」按钮；
  - 状态徽标真实区分 `NPU 加速中 · Intel(R) AI Boost`、`NPU 已就绪 · 当前仅 CPU`、
    `NPU 不可用 · 已回退 CPU`、`已检测 NPU 硬件 · 缺少运行时`；
  - JSON 结果区展示 `selftest`、`session_stats` 等可核对字段。
- 既有控件 ID（`#ac-pref`、`#ac-save`、`#ac-hardware`、`#ac-result`）与 `acceleration/status`、
  `acceleration/configure` 契约保持不变；新增 `acceleration/selftest` 动作。

## 3. 本机真实基准（60 次热推理，`docs/npu_bench_057.json`）

测试环境：Intel Core Ultra 5 125H / Intel Arc iGPU / Intel(R) AI Boost NPU，Windows 11，31.6 GB 内存。
`cpu` 为默认 ORT CPU 线程池；`cpu_1thread` 为把 CPU 线程限制为 1 的对照；`npu` 即 DreamAV 实际使用的配置。

| 模型 | CPU 默认 墙钟均值 / 进程CPU每次 | CPU 1线程 墙钟 / CPU每次 | NPU 墙钟均值 / 进程CPU每次 | NPU 首次推理 | 最大输出差 |
|---|---|---|---|---|---|
| MalConv | 2.267 ms / 27.083 ms | 6.382 ms / 6.250 ms | 3.093 ms / 0.781 ms | 39.34 ms | 3.14e-4 |
| ECSA v2 | 4.286 ms / 41.927 ms | 2.274 ms / 2.344 ms | 3.316 ms / 0.781 ms | 61.37 ms | 2.97e-4 |
| Vision Bitremal | 3.081 ms / 33.854 ms | 2.556 ms / 2.344 ms | 5.282 ms / 0.521 ms | 111.99 ms | 6.87e-4 |

结论（如实报告）：

1. **CPU 占用显著下降**：与默认多线程 CPU 相比，NPU 路径每次推理进程 CPU 时间分别下降约
   97.1%（MalConv）、98.1%（ECSA v2）、98.5%（Vision）。这对用户侧“节约 CPU 占用”目标有实际意义。
2. **墙钟延迟并非全面更快**：这些模型很小，NPU 的 ECSA v2 墙钟略快（3.32 vs 4.29 ms），
   MalConv 和 Vision 墙钟比默认多线程 CPU 慢（3.09 vs 2.27 ms、5.28 vs 3.08 ms）。
   因此“自动优先 NPU”定位为**降低 CPU 负载优先**；需要最低单次延迟时可切换 `仅 CPU`。
3. **数值可用**：三个模型 NPU 与 CPU 输出最大绝对差均 < 1e-3，不使用开集编码器（NPU 下 NaN，固定 CPU）。
4. **本机隔离最小运行库验证**：仅复制 6 个 DLL 到空目录并通过 `DREAMAV_OPENVINO_LIBS` 指向后，
   `AccelerationManager.status()` 自检通过，`MalConvOnnx.load()` 得到
   `providers=['OpenVINOExecutionProvider','CPUExecutionProvider']`、score 0.004497009144830459。

## 4. 测试与验收

- `tests/test_npu_acceleration_057.py`：10 项，覆盖偏好持久化、OpenVINO NPU Provider options、
  NPU 模拟失败回退 CPU 与线程恢复、实际 Provider 统计、环境变量运行库定位、注入探针不虚报、
  高级中心 `selftest` 接线、本机真实 NPU 自检、真实 MalConv NPU 加载。
- `python -m pytest -q tests/test_npu_acceleration_057.py`：10 passed。
- 相关 8 文件联合回归（NPU、内存自适应、高级安全、Grounded/PNP、二级融合、视觉 ONNX、扫描流式、CLI 递归）：
  78 passed。
- `tools/ui_ux_check_057.py`（Edge headless 1440×1000 / 1100×900，测试前备份、结束后恢复
  `data/guard/acceleration.json`）：11/11 PASS，包括真实 NPU 自检结果展示、`#ac-test` 返回
  `npu_ready/mode=npu`、CPU 偏好持久化与恢复 auto、1100px 无横向溢出、零运行时 JS 异常。
- 改动 `tests/test_stack_fusion.py` 的 `test_engine_falls_back_when_stack_model_missing`：
  显式配置存在的辅助树模型文件，避免依赖外部 `data/config.json`（与本轮 NPU 无关的测试隔离修复）。

## 5. 打包与许可

- `packaging/dreamav.spec` 新增 OpenVINO 最小 NPU 运行库与 `third_party/openvino-npu` 通知文件收集；
- `third_party/openvino-npu/`：`LICENSE-APACHE-2.0.txt`（OpenVINO）、
  `LICENSE-ONNXRUNTIME-MIT.txt`（ONNX Runtime）、`README.md`（版本/组件/回退说明）；
- `requirements.txt` 增补 `openvino==2025.4.1`、`onnxruntime-openvino==1.24.1`，并注明不要与
  `onnxruntime` 同时安装；
- 未改动内核驱动协议、IOCTL 与 0.56.0 的自适应内存/安装拓扑功能；既有功能、数据格式与控件保持兼容。