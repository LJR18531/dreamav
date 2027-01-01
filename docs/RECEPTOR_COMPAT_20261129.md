# Receptor / 本地动态模拟兼容性修复（2026-11-29）

> 你说的“云镜模拟动态”，我按 DreamAV 现有的 **Receptor 本地指令级行为模拟**
> （unicorn + capstone，独立 worker 子进程，不真机执行）处理；真机隔离沙箱仍是
> SandboxCatch，不在这次“模拟动态”的改动范围。

## 原问题

发布包（PyInstaller 冻结）里 unicorn 曾在个别样本上原生退出
`0xC0000409 STATUS_STACK_BUFFER_OVERRUN`。旧逻辑有两个过激点：

1. `_FROZEN_BEHAVIOR_BROKEN` 置全局 True；
2. 写 `data/cache/unicorn_broken.json`，同一版本后续**所有文件都不再尝试模拟**。

结果：一个坏样本导致整批软件都失去动态证据，这不符合“适配极大部分软件”。

## 改动

### 1. 失败只影响当前文件

- 删除全局 `_FROZEN_BEHAVIOR_BROKEN` 和 `unicorn_broken.json` 持久短路；
- 某个文件 worker 崩溃/超时，只返回该文件的 `emulated=False`；
- 下一个文件仍会重新启动 worker。

### 2. 起 worker 前做 PE 预检

`_receptor_preflight()` 在父进程只读检查：

- 不是 PE / 文件 >128MB：明确返回原因；
- 非 x86/x64：明确返回“不支持的架构”；
- EntryPoint 越界 / SizeOfImage 异常：不启动 worker；
- `.NET/CLR`（COM Descriptor 非 0）：明确返回“不支持 CLI 运行时”。

这样不会把可预期的“不能模拟”变成原生崩溃。

### 3. 冻结态 safe 重试

`receptor-worker` 新增 `--safe`：

| 参数 | 正常 | safe |
|---|---:|---:|
| 时间 | 用户预算（默认 8s） | 0.6s |
| 指令 | 最高 2M/12M | 200k |
| API | 400/2000 | 64 |

冻结包第一次 worker 无 JSON/原生退出后，自动用 safe 参数再跑一次；仍失败才
返回该文件的错误。源码态继续正常预算。

### 4. 诚实报告

失败原因现在是：

- `PE 预检失败/不支持架构/.NET`：明确；
- `worker 无 JSON 输出（退出码 ...）`：明确；
- 冻结态 safe 重试仍失败：附加说明，不再说“本次会话不再重试”。

## 验证

- 源码态 `notepad.exe`：`emulated=True`，x64，766 条指令；
- 源码态 `7za.exe`：`emulated=True`，x86，41 条指令；
- 对同一文件连续调用两次 worker，不再出现“本次会话不再重试”；
- 全量测试（排除 3 个 R0 外部协议收集错误）：**515 passed, 1 warning**。

## 限制

- 这次修的是**稳定性/兼容性**，不是把 unicorn 变成完整 Win32 沙箱；
- .NET、驱动、VMProtect/Themida、服务型软件仍然成功率低，已明确报告而不是假装跑过；
- 冻结包 `0xC0000409` 的**根因**（PyInstaller + unicorn 原生层）没有完全消除；
  safe 重试是兼容兜底，不能保证 100% 软件都能模拟；
- 需要真机隔离执行时仍应使用 SandboxCatch，不应把 Receptor 的 0 分当清白证据。

## 文件

- `dreamav/scan/deep.py`
- `dreamav/cli/__main__.py`（`receptor-worker --safe`）
- `tests/test_deep.py`（按文件重试、非 PE 预检）
