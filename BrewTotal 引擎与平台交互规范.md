BrewTotal 引擎与平台交互规范

平台需要同时与数十个底层查杀引擎协同工作。为了降低对接成本、消除解析歧义，并保证平台数据的高可用性与强一致性，特制定本规范。

本规范定义了平台与各安全引擎之间进行任务下发（Request）与结果回收（Response）的**标准 JSON 数据契约**，并对基于 `stdin/stdout` 的常驻进程交互模式进行了行为约束。

---

## 第一部分：数据标准与扫描请求 (Request)

**使用场景**：平台向引擎下发扫描任务时（通过标准输入 `stdin` 或 HTTP POST 等方式传递）。

### 1.1 数据基本约束
*   **字符编码**：所有交互数据必须强制使用 **UTF-8** 编码。
*   **路径格式**：路径中的目录分割符统一采用正斜杠 `/`（例如 `D:/mal_sample/sample.zip`）。若必须使用反斜杠 `\`，在 JSON 字符串中必须进行转义，写作 `\\`。

### 1.2 请求 JSON 数据结构示例

```json
{
  "task_info": {
    "task_id": "req_8839201a-fb42",
    "priority": "HIGH",
    "timeout_ms": 30000
  },
  "target": {
    "type": "LOCAL_PATH",
    "file_path": "D:/mal_sample/sample_invoice.zip",
    "file_name": "sample_invoice.zip",
    "sha256": "44d88612fea8a8f36de82e1278abb02f1b1a457492c3"
  },
  "scan_options": {
    "enable_heuristics": true,
    "max_archive_depth": 3,
    "max_file_size_mb": 500
  }
}
```

### 1.3 请求字段字典说明

#### 1.3.1 任务信息 (`task_info`)
| 字段名 | 类型 | 必填 | 描述 |
| :--- | :--- | :---: | :--- |
| `task_id` | `String` | ✅ | 全局唯一的任务流水号（引擎需在响应结果的 `target_info` 中原样返回）。 |
| `priority`| `Enum` | ❌ | 优先级（`HIGH`, `NORMAL`, `LOW`），用于引擎内部的队列调度。 |
| `timeout_ms`| `Integer`| ✅ | 平台允许引擎执行的最大耗时（毫秒）。超时判定主体为平台，详见 3.3 节。 |

#### 1.3.2 扫描目标 (`target`)
| 字段名 | 类型 | 必填 | 描述 |
| :--- | :--- | :---: | :--- |
| `type` | `Enum` | ✅ | 获取文件的方式。枚举值：<br>`LOCAL_PATH` (共享目录挂载路径) |
| `file_path`| `String` | ✅ | 结合 `type` 使用。文件的绝对路径。 |
| `file_name`| `String` | ❌ | 文件的原始名称。某些引擎依赖文件后缀名进行启发式判定。 |
| `sha256` | `String` | ❌ | 文件的 SHA256。用于引擎本地校验文件完整性，或直接查询本地缓存。 |

#### 1.3.3 扫描配置选项 (`scan_options`)
| 字段名 | 类型 | 必填 | 描述 |
| :--- | :--- | :---: | :--- |
| `enable_heuristics`| `Boolean`| ❌ | 是否开启启发式/机器学习扫描（默认 `true`）。 |
| `max_archive_depth`| `Integer`| ❌ | 压缩包的最大解压层级（防止 zip 炸弹，默认 `3`）。 |
| `max_file_size_mb` | `Integer`| ❌ | 允许解压或扫描的最大文件体积。 |

---

## 第二部分：扫描结果标准 (Response)

**使用场景**：引擎完成扫描后，向平台返回的结果。

### 2.1 正常响应 JSON 数据结构示例

```json
{
  "target_info": {
    "task_id": "req_8839201a-fb42",
    "file_path": "D:/mal_sample/sample_invoice.zip",
    "file_name": "sample_invoice.zip",
    "sha256": "44d88612fea8a8f36de82e1278abb02f1b1a457492c3"
  },
  "engine_status": {
    "code": "SUCCESS", 
    "sub_code": 0,
    "message": "Scan completed successfully."
  },
  "scan_result": {
    "verdict": "Malware",
    "confidence": 98.5,
    "threat_name": "Ransom.Win32.WannaCry!BT",
    "threat_category": "Ransomware",
    "matched_rules": ["rule_crypto_api", "rule_high_entropy"],
    "details": [
      {
        "file_path": "sample_invoice.zip/payload.exe",
        "threat_name": "Ransom.Win32.WannaCry!BT",
        "verdict": "Malware"
      }
    ]
  },
  "engine_metadata": {
    "engine_name": "BrewTotal-Core",
    "engine_version": "2.5.1",
    "signature_version": "20240512-01",
    "scan_time_ms": 850,
    "scan_timestamp": "2024-05-12T10:30:15.123Z"
  }
}
```

### 2.2 简化版错误响应 JSON 数据结构示例
适用于引擎解析错误、初始化失败、输入格式畸形或缺失主体关键字段等全局错误场景。**必须包含 `target_info` 以便平台匹配任务。**

```json
{
  "target_info": {
    "task_id": "req_8839201a-fb42", 
    "file_path": "D:/mal_sample/sample_invoice.zip"
  },
  "engine_status": {
    "code": "ERR_INTERNAL",
    "message": "Malformed JSON request received or essential fields missing."
  }
}
```
*   *注：若输入数据严重损坏导致完全无法解析出 `task_id` 或 `file_path`，则上述 `target_info` 内的对应值可填 `null`，但 `target_info` 节点本身不可省略。*

### 2.3 字段字典与严格枚举定义

#### 2.3.1 目标标识信息 (`target_info`)
| 字段名 | 类型 | 必填 | 描述 |
| :--- | :--- | :---: | :--- |
| `task_id` | `String` / `null` | ✅ | 平台下发扫描时透传的任务 ID，引擎需原样返回。 |
| `file_path` | `String` / `null` | ✅ | 目标文件的绝对路径。 |
| `file_name` | `String` / `null` | ❌ | 目标文件的文件名称。 |
| `sha256` | `String` / `null` | ❌ | 目标文件的 SHA256 哈希值。 |

#### 2.3.2 引擎执行状态 (`engine_status`)
| 字段名 | 类型 | 必填 | 描述 |
| :--- | :--- | :---: | :--- |
| `code` | `Enum` (String) | ✅ | **核心执行状态码（见下方枚举规范）** |
| `sub_code` | `Integer` | ❌ | 引擎原生的私有错误码。 |
| `message` | `String` | ✅ | 具体的运行结果或错误描述文本。 |

**`engine_status.code` 枚举值规范：**
*   **`SUCCESS`**：执行结束。引擎成功走完全部扫描流程。
*   **`ERR_PARTIAL`**：部分成功。例如扫描压缩包时发生解包异常，但已扫描的部分发现了威胁。
*   **`ERR_INITIALIZATION`**：初始化失败。缺失特征库、配置文件损坏等。
*   **`ERR_LICENSE`**：授权问题。License 过期或无效。
*   **`ERR_FILE_ACCESS`**：文件 I/O 错误。目标文件不存在或权限不足。
*   **`ERR_UNSUPPORTED`**：不支持的格式。
*   **`ERR_EXTRACTION`**：解包/解析异常（且未发现威胁）。
*   **`ERR_NETWORK`**：网络/云查异常。
*   **`ERR_TIMEOUT`**：执行超时。
*   **`ERR_RESOURCE`**：资源耗尽（如 OOM）。
*   **`ERR_INTERNAL`**：引擎内部崩溃或收到非法输入。

#### 2.3.3 安全威胁判定 (`scan_result`)
| 字段名 | 类型 | 必填 | 描述 |
| :--- | :--- | :---: | :--- |
| `verdict` | `Enum` (String) | ✅ | **核心威胁判定（见下方枚举规范）** |
| `confidence` | `Float` | ❌ | 判定的置信度/准确率 (范围：`0.0` ~ `100.0`) |
| `threat_name` | `String` / `null` | ✅ | 命中的病毒家族名称（无威胁时值可为 `null`） |
| `threat_category` | `String` / `null` | ❌ | 威胁标准化分类（如 `Ransomware`, `Trojan` 等） |
| `matched_rules`| `Array<String>` | ❌ | 命中的具体内部规则名 |
| `details`| `Array<Object>` | ❌ | 容器内部子文件的具体检出详情 |

**`scan_result.verdict` 枚举值规范：**
*   **`Malware`**：**确认为恶意**。
*   **`Suspicious`**：**可疑/高危**。
*   **`Benign`**：**确认为安全**（命中白名单或系统保护文件）。
*   **`Undetected`**：**未检测到威胁**（扫描完成，既无恶意特征也无明确安全凭证）。

> **最高水位原则**：针对压缩包，顶层 `verdict` 采用最高威胁定性：`Malware` > `Suspicious` > `Undetected` > `Benign`。

---

## 第三部分：常驻进程与流式交互规范 (Lifecycle & Stream)

为了避免频繁拉起/销毁引擎进程带来的开销，当引擎通过 `stdin/stdout` 进行流式交互时，必须严格遵守本章的生命周期与通信协议。

### 3.1 数据帧与日志分流规范
*   **单行 JSON 规范 (NDJSON)**：在流式通道中，平台发送的 Request 和引擎返回的 Response **必须压缩为单行 JSON，且必须以换行符 `\n` (LF) 或 `\r\n` (CRLF) 结束**。
*   **标准输出 (`stdout`)**：仅用于输出本规范定义的 JSON 数据帧（包括就绪宣告、扫描响应、退出确认）。
*   **标准错误 (`stderr`)**：**严禁向 `stderr` 输出任何非标准的调试信息或异常日志。**
*   **日志持久化**：引擎自身的运行日志、调试信息、内部崩溃堆栈等，必须由引擎自行实现文件型日志落盘（例如写入自身目录下的日志文件中），不得污染系统的 I/O 通道。

### 3.2 启动与就绪握手 (Startup Handshake)
1. 平台启动引擎进程。
2. 引擎执行自身初始化（加载配置、病毒特征库、初始化引擎核心）。
3. **就绪宣告**：初始化完成后，引擎必须向 `stdout` 输出一行就绪通知，格式如下：
   ```json
   {"engine_status": {"code": "SUCCESS", "message": "Engine initialized and ready."}}
   ```
4. 平台在收到该就绪通知前，不会向引擎发送任何扫描任务。

### 3.3 交互状态循环与绝对超时机制 (Execution Loop)
一旦进入工作状态，引擎与平台遵循 **单线程阻塞式“一问一答”模式**：

```
 [平台]                                     [引擎]
   |                                          |
   | --- (Request JSON + \n) --------------> | (接收并解析)
   |                                          | (读取目标文件、执行扫描)
   | <--- (Response JSON + \n) -------------- | (写回结果，重新等待输入)
   |                                          |
```

*   **状态接受标志**：引擎成功向 `stdout` 完整输出该次任务的 `Response JSON + \n`，即代表该次任务结束，引擎自动恢复为**可接受下一行输入**的就绪状态。
*   **平台绝对超时机制**：
    *   **判定主体**：超时判定的绝对控制权在平台侧。
    *   **计时起点**：平台向引擎发送请求数据帧（写入 `stdin`）完毕的一瞬开始计时。
    *   **强杀动作**：一旦耗时超过请求中指定的 `timeout_ms`，平台将不再等待引擎响应，会直接向引擎进程发送 `SIGKILL` 信号强制终止进程。
    *   *注：引擎内部仍应尽量实现基于 `timeout_ms` 的自主优雅中止机制，以减少进程被强杀重建的开销。*

### 3.4 退出指令与生命周期终止 (Exit Sequence)
为了确保进程被干净地销毁，引擎应支持以下两种退出方式：

#### 3.4.1 方式 A：标准输入流关闭 (EOF)
* 当平台关闭 `stdin` 通道时，引擎应当捕获此 EOF 信号，主动释放底层资源，并以退出码 `0` 正常退出进程。

#### 3.4.2 方式 B：显式退出命令 (Exit Command)
* 平台可向引擎发送如下特定的控制单行 JSON：
  ```json
  {"command": "EXIT"}
  ```
* 引擎收到此指令后，应向 `stdout` 输出确认信息，然后以退出码 `0` 正常关闭：
  ```json
  {"engine_status": {"code": "SUCCESS", "message": "Engine is shutting down."}}
  ```

### 3.5 异常与畸形输入处理 (Robustness)
*   **冗余字段处理**：如果平台下发了本规范未定义的扩展字段，引擎必须忽略这些冗余字段，并正常执行扫描，不得报错。
*   **缺失主体字段/格式错误**：
    *   若平台发送的输入不符合 JSON 语法，或下发的请求中缺失了执行扫描所必须的关键字段（如缺少 `task_id` 或 `file_path`），引擎**不应崩溃或退出**。
    *   引擎应捕获该解析异常，向 `stdout` 返回 **2.2 节所定义的简化版错误响应**（在 `target_info` 中尽可能填充能提取到的信息），并保持运行，等待下一行输入。