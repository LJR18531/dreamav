# R0 文件事件链路：根因与真机验证（2026-12-12）

本轮把 DreamAVFilter 的“能加载、能连端口、但收不到任何事件”从现象追到根因，并在
本机 test signing 环境完成端到端验证：过滤器事件 → Python broker → 扫描引擎 →
`data/logs/r0_files.jsonl`。以下每条结论都对应真实命令输出或日志文件。

## 1. 症状

- `python -m dreamav r0 filter-probe` → `{"available": true}`，端口可连；
- `r0 file-events` 90 秒无输出（旧 CLI 没有超时，等满 `--limit` 才打印）；
- `r0 file-broker --duration 10` 的 `counts.events = 0`，而过滤器状态
  `dropped_events` 持续增长；
- `filter_status()` 的 `last_event_status` 一度无法观察（没有诊断字段）。

## 2. 根因（按发现顺序）

### 2.1 CLI 无界等待（体验问题，不是过滤器的根因）

旧实现：

```python
items = [client.read_event() for _ in range(max(0, args.limit))]
```

`read_event()` 没有超时；没有足够事件时永久阻塞，且只在收满后打印一次。
现在：`read_event(timeout=...)`、`_collect_file_events(limit, timeout, duration)`，
CLI 支持 `--limit/--duration/--timeout/--json`，空闲超时即返回并报告
`count/timed_out`。

### 2.2 扩展名比较始终不匹配（“零事件”的直接原因）

`FLT_FILE_NAME_INFORMATION.Extension` 在本机 Windows 11 26100 上返回 **不带前导点**
的字符串（诊断字段 `last_open_ext = "exe"`），而过滤器用 `L".exe"` 比较：

```c
if (RtlEqualUnicodeString(&Info->Extension, &ext, TRUE)) { ... }   // ".exe" vs "exe"
```

结果所有打开事件都被当成“不感兴趣”静默丢弃（`open_build_errors = 0`、
`open_sent = 0`，只有 close 事件在报错）。修复：`DreamAVExtensionMatches()`
同时接受 `.exe` 与 `exe` 两种形式。

### 2.3 清理回调里的文件名查询必然失败

`FltGetFileNameInformation` 在 post-cleanup（`FO_CLEANUP_COMPLETE` 之后）按文档
不能查询文件名，返回 `STATUS_FLT_INVALID_NAME_REQUEST (0xC01C0005)`。旧实现在
`PostCleanup` 里发 CLOSE 事件，单次 12 秒测试就累积 1.2 万条 `event_build_errors`。
修复：不再生成 CLOSE 事件（扫描/审计只需要 OPEN），注册表里去掉
`IRP_MJ_CLEANUP` 的 postop；协议仍保留 CLOSE 枚举以兼容旧客户端。

### 2.4 一次性发送的零超时导致丢事件

`FltSendMessage(..., &timeout)` 的 `timeout = 0` 表示“不等待”——客户端恰好在
两次 `FilterGetMessage` 之间时事件直接失败。改为相对等待 `-20 ms`
（`timeout.QuadPart = -200000`），客户端短暂忙时不再全丢。

### 2.5 其他一并修复的问题

- `driver/build-filter.ps1` 在签名**之前**把 `.sys` 复制进包，导致目录包内是
  未签名二进制；现在签名后重新复制并校验 `Get-AuthenticodeSignature == Valid`。
- `driver/uninstall.ps1` 的包标记检查写死 `0.13.6`，改为接受 `0.13.x`；
  编辑 PowerShell 脚本时必须保留 UTF-8 BOM，否则 PowerShell 5.1 按 ANSI 解析中文。

## 3. 本轮同时完成的内核侧改进

| 项目 | 结果 |
|---|---|
| 映像/线程审计队列 | 64 → **512**；主事件队列 256 → **512** |
| 驱动版本 | `0.13.6` → **`0.13.7`**（`driver_version=3335`），INF/安装脚本/客户端常量同步 |
| 设备 ACL | `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;IU)`：交互用户只读 |
| 事件 pop IOCTL | 需要 `FILE_READ_DATA | FILE_WRITE_DATA`，只读句柄无法清空审计队列 |
| 客户端 | `R0Client(read_only=...)`、`open_control()` 自动回退；变更类调用在只读连接上给出明确错误 |

只读验证（**非管理员** shell）：

```text
python -m dreamav r0 status
{"ok": true, "available": true, "read_only": true, "driver_version": 3335,
 "mode": "monitor", "queued_events": 512, ...}

python -m dreamav r0 version
{"driver_version_text": "0.13.7", "max_events": 512, "read_only": true}
```

## 4. 端到端验证证据

过滤器（协议 v9，状态结构 252 字节）在 admin 下加载后，用独立 helper 进程打开
`.exe/.dll/.scr`（`CreateFileW` + `GENERIC_EXECUTE`），broker 侧真实收到事件：

```text
EVENT {'message_type': 'event', 'operation': 'open', 'process_id': 12808,
       'path': 'C:\\Program Files (x86)\\EasyShare\\vivoesService\\x64\\vivoesService_x64.exe',
       'desired_access': 1179785, ...}
EVENT {'path': 'C:\\Windows\\System32\\conhost.exe', ...}

filter_status: version=8 open_sent=2 dropped_events=0
               open_build_errors=0 open_send_errors=0
               open_interesting=2 open_not_interesting=13 last_open_ext='exe'
```

`r0 file-broker --duration 25 --json` 在真机上完成引擎扫描并写审计：

- `data/logs/r0_files.jsonl`：`log_lines = 80`，`log_size = 54346`，`log_errors = 0`；
- 样例：`wxfilewatcher_x64.exe`（37928 B）verdict `clean`；
  `share-sign.js`、`city.js` 等非 PE 文件也按“非 PE 证据不足”规则给出 `clean`；
- 事件带 `native_path`（`\Device\HarddiskVolumeN\...`）并正确映射到盘符路径。

## 5. 执行门控（PreCreate）真机验证

修完事件链路后，定向拒绝自检（`--gate --deny-all <精确路径>`，fail-open）在真机
通过，证明“过滤器拦截 → broker 判定 → 驱动拒绝执行”整条链可用：

```text
target: BLOCKED winerror=5 [WinError 5] 拒绝访问
control: STARTED pid=95556
filter: gate_enabled=1 test_mode=1 blocked=2 invalid_replies=0 timeouts=0
audit:  {"kind":"file","action":"blocked","source":"r0-gate",
         "path":"...\\gate_target.exe","verdict":"deny-all-test","decision":"block"}
```

这里还修了一个隐藏很久的协议错误：**Filter Manager 会把用户态
`FILTER_REPLY_HEADER` 去掉后再把自定义数据拷进内核的 `ReplyBuffer`**；旧驱动按
“Header + Reply”解析，导致回复被判成 `STATUS_DATA_ERROR` 并 fail-open 放行
（诊断字段 `last_reply_length=16, last_reply_size=0` 暴露了这一点）。现在内核只看
`DREAMAV_SCAN_REPLY` 数据（Size/Version/RequestId/Decision）。

复现命令（需要管理员）：

```powershell
sc.exe start DreamAVKernel
sc.exe start DreamAVFilter
python -m dreamav r0 filter-probe
python -m dreamav r0 file-events --duration 15 --timeout 1 --json
python -m dreamav r0 file-broker --duration 20 --json
python -m dreamav r0 filter-status
python tools\r0_gate_selftest.py --out artifacts\packtest\gate_selftest.log
```

`tools/r0_gate_selftest.py` 会复制两份 notepad.exe：目标副本必须被拒绝执行，
控制副本必须能启动，并检查 `blocked >= 1`、`invalid_replies == 0`。

## 6. 事件吞吐与停止语义

- broker 现由**读线程 + 有界扫描队列（2048）+ 单扫描 worker** 组成：读线程持续保持
  `FilterGetMessage` 待决，扫描慢时事件进入队列而不是全部丢掉；队列满时计
  `counts.queue_dropped`。
- 读线程在入队前先做**廉价的路径过滤与 8 秒去重**（`_reserve_event`），避免把
  系统目录/重复打开塞进队列。真机干净计数对比：
  修复前 `queue_dropped=5164`、内核侧丢事件 `570/7404 ≈ 7.7%`；
  修复后 `queue_dropped=0`、`skipped=6660`、内核侧丢事件 `64/6844 ≈ 0.9%`。
- 停止顺序改为：取消同步读 → 清策略 → 关端口 → join 读线程（≥10s）→ join 扫描线程
  （20s）。此前 gate 自检里出现的 `broker 接收线程未能及时停止` 已消失，
  `stop={"ok": true}`。

## 7. 句柄保护：有效访问已验证（2026-12-12）

先前“非管理员仍拿到 `PROCESS_TERMINATE`”的结论是**测量方法错误**：`OpenProcess` 返回句柄
只代表调用成功，被 Ob 回调剥离后的句柄可能只剩 0 有效访问权限。改用“真正调用
`TerminateProcess`”测有效权限后：

| 调用方 | 结果 |
|---|---|
| 管理员（同一提权会话） | `TERMINATE_DENIED err=5 拒绝访问`，目标进程存活 |
| 非管理员（中完整性 shell） | `TERMINATE_DENIED err=5 拒绝访问`，目标进程存活 |

两次测试同时满足 `protected_processes=1`、`enabled=true`，`handle_access_reduced`
随探测次数增加（14 / 20）。结论：DreamAVKernel 的 Ob 回调**确实剥离了有效访问**，
阻止了对受保护进程的结束操作。对应工具 `tools/handle_terminate_probe.py`；
`tools/handle_probe_masks.py` 只测“能否拿到句柄”，不能单独作为拦截结论。

## 8. 仍待完成

1. 过滤器服务当前指向 `System32\drivers\DreamAVFilter.sys`（开发用 ImagePath），
   不是 DriverStore 包；正式安装需要重新走 `install-filter-test.ps1`。
2. CLOSE 事件已停发；如未来需要，应在 create 时用 FILE_CONTEXT 缓存
   `FLT_FILE_NAME_INFORMATION` 引用，在 cleanup 里复用而不是重新查询。
3. 内核事件发送仍是同步的 20ms 等待；高负载下（真机自检约 1.5k 事件丢约 64，
   ≈0.9%）仍会丢事件，后续可改为内核队列 + worker 线程。
4. 分发签名（WHQL/ELAM）与 SYSTEM broker 未做；GUI 非管理员仍无法直接连接驱动/过滤器端口。
