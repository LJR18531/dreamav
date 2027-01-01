# 云镜（Receptor）现状与改进（2026-12-05）

## 结论

当前“云镜”不是云端沙箱，而是本地 **unicorn + capstone 指令级行为模拟**。
它只在以下情况运行：

- PE 有效；
- 深度为 0；
- 判定为可疑待复核，或识别到强壳家族。

大多数文件（明确恶意/明确干净）会跳过，因此用户看到“云镜没反应/不好用”是正常现象，
不是云镜坏了。

## 已修复的可用性问题

之前行为跳过时 `behavior=None`，界面只显示 `emulated=undefined`，没有任何原因。
现在 `ScanResult.behavior` 始终带状态：

- `status=skipped` + `reason` + `tree_score` + `verdict`
- `status=not_applicable`（非 PE/嵌套/未启用）
- `status=error` + `error`
- `status=emulated`（实际跑成功）

GUI 静态报告现在显示：

```
行为模拟: 未运行 — 非灰区且非强壳；Receptor 只在可疑复核/强壳样本上运行
```

## 仍需做的真正改进

1. **按需深度分析**：用户点“深度分析”时强制跑 Receptor，不受灰区门控；
2. **行为序列模型**：API 序列 → 类别/家族，而不是只给 0-1 分；
3. **覆盖率指标**：emulated/timeout/skipped 比例，P95 预算；
4. **云端适配器**：如果接入云沙箱，必须显式标注“云端结果”，不能冒充本地
   Receptor；失败/超时要显示 incomplete；
5. **UI 证据卡**：API、类别、停止原因、覆盖不足提示。

## 限制

- 不能执行真机样本；
- .NET、驱动、VMProtect/Themida 等覆盖有限；
- 行为模拟 0 分不能当清白证据；
- 云镜 ≠ 云沙箱。
