# DreamAV NPU 推理运行时（第三方组件）

DreamAV 的 ONNX 推理加速通过 ONNX Runtime 的 OpenVINO Execution Provider 调用
Intel NPU（`Intel(R) AI Boost` 等）。发布包只内置创建 NPU 会话与加载 ONNX
模型所需的 6 个 OpenVINO DLL（未压缩约 23.5 MB）：

- `openvino.dll`
- `openvino_intel_npu_plugin.dll`
- `openvino_onnx_frontend.dll`
- `tbb12.dll`
- `tbbbind_2_5.dll`
- `tbbmalloc.dll`

不包含 CPU/GPU 插件、其他前端和 Python OpenVINO 包。

## 版本与来源

- OpenVINO Runtime 2025.4.1（PyPI `openvino==2025.4.1`，`openvino/libs/`）
  - 许可证：Apache License 2.0，全文见 `LICENSE-APACHE-2.0.txt`
  - 项目：https://github.com/openvinotoolkit/openvino
- ONNX Runtime OpenVINO 1.24.1（PyPI `onnxruntime-openvino==1.24.1`）
  - 许可证：MIT，全文见 `LICENSE-ONNXRUNTIME-MIT.txt`
  - 项目：https://github.com/microsoft/onnxruntime
- Intel NPU 驱动由用户系统提供（Windows PnP 设备 `Intel(R) AI Boost` 等），
  DreamAV 不随包分发驱动。

## 运行条件

- 仅 Windows x64；系统需有可用 NPU 设备与驱动。
- 若未检测到 NPU 硬件、运行时缺失或 NPU 自检失败，DreamAV 自动回退
  `CPUExecutionProvider`，不阻断扫描。
- `openset` 编码器在当前 OpenVINO 2025.4.1 NPU 插件上实测输出 NaN，暂固定 CPU。