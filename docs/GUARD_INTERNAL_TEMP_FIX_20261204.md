# DreamAV 扫描自身临时文件的误报修复（2026-12-04）

## 现象

实时监控在 `%TEMP%` 扫描到：

```
C:\Users\Lenovo\AppData\Local\Temp\dreamav-emu-1jk4fmdf.bin
引擎分歧 0.98 (tree=0.9781, cnn=0.5445)
```

这是 DreamAV 自己做 Enzyme/Receptor 模拟时生成的临时 PE 片段，不是用户样本。
半成品 PE 会被树模型打高、CNN 打低，形成“引擎分歧”告警，表现为 DreamAV 报自己。

## 修复

`dreamav/guard/core.py` 的 `_is_scan_ignored()` 增加：

- 文件名前缀：
  - `dreamav-emu-`
  - `dreamav-receptor-`
  - `dreamav-enzyme`
  - `dreamav-installer-`
  - `dreamav-installers`
- 目录路径：
  - `\dreamav-enzyme\`
  - `\dreamav-installers\`
  - `\dreamav-installer-*`

实时监控、溢出补扫、启动扫描都走同一个 `_is_scan_ignored()`，不会再把内部
临时文件当用户样本提交。

## 测试

`tests/test_guard.py` 新增：

- `dreamav-emu-*.bin` 必须忽略
- `dreamav-receptor-*` 必须忽略
- `dreamav-enzyme\inner.bin` 必须忽略
- 普通 `payload.bin` 仍必须扫描

全量：531 passed, 1 warning。

## 注意

已经运行的 GUI/实时监控进程仍在使用旧代码；要生效需要**重启 DreamAV**。
