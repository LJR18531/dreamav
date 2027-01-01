# SandboxCatch × DreamAV 联动

除已有的目录监控（方式 A）和 C++ 子进程草案（方式 B）外，新增 **MCP 双向联动**：

- DreamAV 的 WebView2 界面新增「SandboxCatch」面板；
- 通过 `dreamav/sandboxcatch_mcp.py` 连接 SandboxCatch GUI 内的 MCP 服务器；
- 可读取沙箱状态、启动/停止分析、调用沙箱侧共享 AI；
- DreamAV 不保存第二份 AI key；控制需要 SandboxCatch 和 DreamAV 两边都显式允许。

配置（项目根 `config.json`）：

```json
{
  "sandbox": {
    "mcp_endpoint": "http://127.0.0.1:18765/mcp",
    "mcp_token": "从 SandboxCatch MCP 设置复制",
    "mcp_allow_control": true
  }
}
```

也可用 `SANDBOXCATCH_MCP_TOKEN` 覆盖 token。启动 SandboxCatch 后，在
`AI → MCP 沙箱服务器` 中允许启动/控制，然后打开 DreamAV 的 SandboxCatch 面板保存连接。

注意：token 以明文保存在项目 `config.json`（本机秘密）；不要提交或分享。
DreamAV 只调用沙箱的 MCP 工具，不保存第二份 AI API key。测试：
`tests/test_sandboxcatch_mcp.py`（7 项，含 fake MCP HTTP 与 WebApi 共享 AI/控制路径）。

---

## 方式 A：目录监控（零改动，已实测）

## 方式 A：目录监控（零改动，已实测）

SandboxCatch 动态运行样本后会把样本/释放文件落到工作目录。DreamAV 监听该目录，
文件一出现就扫描，结果以 JSON Lines 流式输出。

```bat
:: 在 SandboxCatch 运行样本之前启动，另开一个窗口
E:\le\0Safe\my2dream\integrations\sandboxcatch\dreamav_watch.cmd "D:\sandbox_work\artifacts"
```

- 每个文件一行 JSON（字段见 `av_verdict_schema.json`）
- `--quarantine` 时对判恶文件自动隔离（隔离区在 `data/quarantine`，可还原）
- 结果同时追加到 `data/reports/sandbox_watch.jsonl`

**验证过的命令**（本机实测）：

```bat
E:\le\0Safe\my2dream\.venv\Scripts\python.exe -m dreamav watch "D:\some\dir" --jsonl out.jsonl --scan-existing
```

---

## 方式 B：GUI 内嵌调用（需改 C++ 并重新编译）

### 挂接点（来自对 sandboxcatch 源码的只读侦察）

| 位置 | 作用 |
|---|---|
| `gui/detectionengine.cpp:402` `recordDerivative()` | 释放/启动文件的唯一收口 |
| 同文件 `:437` | 已算出 SHA256 —— **在它之后入队扫描最省事** |
| 同文件 `:409-483` `dataMutex_` 保护区 | **不要**在锁内跑外部进程，会阻塞采集线程 |
| `gui/detection_data.h:134-155` `DerivativeRecord` | 直接加 av 子对象即可 |
| `gui/mainwindow.cpp:981` | 已有 QProcess 调用外部程序的先例，照此写 |

### 为什么用「子进程 + JSON」而不是嵌入 Python 或本地 HTTP

- `dist/` 里没有 Python 运行时，嵌入 CPython 要额外带解释器，且工程是 MSVC + MinGW 双构建；
- 本地 HTTP 需要常驻进程、端口与鉴权，还会污染它自己的网络监控；
- QProcess 是既有模式，超时/kill/限流都容易控制。

### 改动清单（草案）

1. 新增 `gui/av_scanner.h` / `gui/av_scanner.cpp`（QProcess 封装，见同目录 `sbx_av_scanner.cpp.txt`）；
2. `SandboxCatch.pro` 的 `SOURCES` / `HEADERS` 各加一行；
3. `gui/detection_data.h` 的 `DerivativeRecord` 增加：
   ```cpp
   struct AvVerdict {
       QString verdict;     // clean / suspicious / malicious / error / unavailable
       double  score = 0.0;
       QStringList reasons;
       QString engineInfo;
   } av;
   ```
4. `detectionengine.cpp` 在 SHA256 计算完成、**离开 dataMutex_ 之后**调用 `AvScanner::scan(path, sha256)`，
   把结果写回 `record.av`；
5. 报告渲染 `html_report_builder.cpp` 增加一节「机器学习判定」；
6. 引擎缺失时把 `verdict` 记为 `unavailable`，**不要记成 clean**（否则等于谎报安全）。

> ⚠️ 本机没有可用的 `cl.exe` / `qmake`（VS 目录存在但工具链未在 PATH，Qt 开发环境不全），
> 因此**这份 C++ 改动没有经过编译验证**，只是按源码结构写的落地草案。
> 方式 A 的命令已在本机实测通过。

---

## 调用约定

```
dreamav scan <文件或目录> --json - --quiet --no-cnn
```

- stdout：纯 JSON 数组（`--quiet` 保证没有别的输出混进来）
- stderr：日志
- 退出码：`0` 完成 / `3` 发现恶意 / `4` 发现可疑 / `1` 内部错误

单文件判定示例：

```json
[{
  "path": "D:\\work\\dropped.exe",
  "sha256": "…",
  "verdict": "malicious",
  "verdict_label": "恶意",
  "score": 0.9973,
  "engines": {"tree": 0.9981, "yara": null},
  "reasons": ["导入高危 API: VirtualAllocEx、WriteProcessMemory", "节区 .text 熵值极高（疑似加壳或加密）"],
  "error": null,
  "elapsed_ms": 12.4
}]
```

字段定义见 `av_verdict_schema.json`。
