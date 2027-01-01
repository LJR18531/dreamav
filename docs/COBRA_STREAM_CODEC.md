# 烛龙流式扫描与插件式 codec 链

日期：2027-01-01
模块：`dreamav/cobra/stream.py`、`dreamav/cobra/dispatcher.py`、`dreamav/cobra/__init__.py`

对应“1-10”第 6 项（COBRA/XSSE 插件式流扫描与 codec 链）的流式扫描与解码链落地。

## 1. 能力

- **`StreamScanSession(engine, name=..., max_buffer_bytes=8MiB, ...)`**
  - `feed(chunk)` 分块接收；总接收字节与缓冲字节分别统计；超过缓冲上限时只保留前 `max_buffer_bytes` 并标记 `truncated=true`，不会耗尽内存。
  - `finish()` 触发 codec 展开与引擎裁决，重复调用返回同一结果，结束后再 `feed` 报 `StreamScanError`。
  - 返回 `verdict / score / reasons / best_chain / candidate_count / results / errors / truncated`。
- **`scan_stream(chunks, engine, ...)`**：一次性驱动分块迭代器并返回同样报告。
- **`CobraEngine.scan_stream(chunks, name=..., **kwargs)`**：烛龙门面接入；`capabilities()["stream"]` 声明能力与内置 codec。
- **插件式 codec**
  - 内置 `gzip`、`zlib`、`base64`、`hex`。
  - `register_codec(name, decoder)` / `unregister_codec(name)` / `list_codecs()`；插件触发异常会被记录到 `errors`，不影响其他插件。
  - 递归深度默认最多 3 层、候选对象默认最多 8 个；相同 SHA-256 的候选去重；输出有界，zlib/gzip 解压超过 `max_output_bytes`（默认 8 MiB）报“疑似压缩炸弹”并丢弃该候选。
  - base64/hex 解码仅在结果含 `MZ`、`PK\x03\x04`、`%PDF`、gzip/zlib 魔数、脚本/命令特征时保留，避免把普通文本误当编码层。

## 2. 低误报与安全边界

- 只读字节内存，不写磁盘、不执行样本、不联网。
- 单层解压有硬上限，防压缩炸弹；会话总缓冲有硬上限，防大流内存耗尽。
- 引擎对原始数据与每个解码候选分别裁决，取最高 verdict/score；引擎异常只标注该候选 `verdict=error`，不会丢弃其他候选或抛出到调用方。
- 插件注册是进程内全局表，测试/调用方使用后应 `unregister_codec`。

## 3. 测试

- `tests/test_cobra_stream.py`：base64→gzip 嵌套链、zlib/hex 展开、压缩炸弹拒绝、普通 base64 负例、深度/候选上限、流式分块与截断、`finish` 幂等与结束后 `feed` 拒绝、插件注册与注销、真实 `CobraEngine.scan_stream` 与 `capabilities`。
- 与 `tests/test_cobra_engine.py` 一起回归：**21 passed**。
