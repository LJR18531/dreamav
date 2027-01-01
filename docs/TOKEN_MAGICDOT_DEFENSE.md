# Ring3 令牌盲化、LOLBin 转储 LSASS 与 MagicDot 路径伪装防护

日期：2027-01-01
涉及模块：`dreamav/magicdot.py`、`dreamav/guard/token_guard.py`、`dreamav/guard/selfprotect.py`、`dreamav/wesp/defense.py`、`dreamav/guard/apiguard_rulepack.py`

## 1. 威胁与对应能力

| 攻击手法 | DreamAV 现有/本轮防护 | 能否拦截 |
| --- | --- | --- |
| LOLBin/minidumper 等白名单工具转储 LSASS（Crash Dump 白名单绕过） | ① 内核 `process_access` 对 `lsass.exe` 的 `0x7B` 掩码剥离 `PROCESS_VM_READ(0x10)` 等权限（既有）；② 新增 6 条内核 `process_create` block 规则：`minidumper/minidump64/createdump/sqldumper/procdump + *lsass*`、`rundll32 *comsvcs*lsass*`；③ WESP `CREDENTIAL_DUMP_RE` 扩展与 4 条原生阻断规则；④ 既有内核/API 行为链 `credential_access`。 | **能**。命令行含 lsass 的调用在进程创建前阻断；仅用数字 PID 的调用在 `OpenProcess`/MiniDumpWriteDump 取可读句柄时被驱动剥离 `VM_READ`，转储失败。不依赖工具是否带签名。 |
| Ring3 令牌窃取/盲化安全软件（AdjustTokenPrivileges disable_all、SetTokenInformation IntegrityLevel 降为 Untrusted/Low） | ① DreamAVKernel 自保护对象回调对受保护 DreamAV 进程剥离 `PROCESS_QUERY_LIMITED_INFORMATION(0x1000)` 等查询权限，`OpenProcessToken` 无法取得令牌句柄（既有）；② 新增 `dreamav/guard/token_guard.py`：读取当前进程令牌完整性级别、启用特权与提升状态，建立基线并周期比对；发现完整性降级、全部启用特权被清空、关键特权被移除/关闭时产出 `critical` 告警；③ 已接入 `SelfProtectionMonitor`（低频比对，默认 30 秒）；④ WESP 新增 `wesp.handle.dreamav_token_query`：其他进程以 `0x400/0x1000` 打开 DreamAV 进程时告警（令牌盲化前兆，alert 不阻断以免影响任务管理器等查询）。 | **对 DreamAV 自身能阻断**（依赖 DreamAVKernel 自保护已启用并加载）。若驱动未加载，R3 只能事后检测到令牌被降级/清空并告警，无法在 `OpenProcessToken` 前拒绝。无法替其他安全厂商进程阻止句柄打开；WESP 句柄规则可观测对 DreamAV 进程的令牌查询。 |
| MagicDot 尾部点/空格路径伪装（`C:\Windows.\System32\svchost.exe`、`exp_dot.\mimikatz.exe`、NT 前缀 `\??\`、隐藏/删除困难） | ① 新增 `dreamav/magicdot.py`：按分量检测尾部点/空格、NT 设备前缀 `\??\`、系统进程名非标准目录伪装、命令行路径伪装的保守判定；② WESP 新增 `wesp.process.magicdot_path`（process_create，critical，block_candidate）与 `wesp.file.trailing_dot_space` 扩展到 `file_create/file_write/file_open`，检测任意目录分量（不再只看文件名）；③ 提供 `collect_process_findings()` 按需/巡检进程清单。 | **能检测并进入阻断候选**：通过 WESP 事件在进程创建或文件打开/写入阶段命中（受 WESP 能力与 `wesp.active_block` 开关约束）；内核规则包/驱动层尚未做通用 MagicDot 分量判定（无文件过滤 minifilter），因此不能声称在无 WESP 的 Win10 环境对所有路径打开前阻断。内存扫描、进程启动命令行检测可发现已运行伪装进程。 |
| Ring3 致盲 360 类安全软件（令牌降级 + 权限关闭） | 同令牌盲化：DreamAV 自身由内核对象回调保护；WESP 对 DreamAV 进程的查询句柄发告警；`token_guard` 监控自身令牌基线；内核 API 规则包保留对关键安全服务/进程的保护。 | **对 DreamAV 自身可阻断**；对其他安全软件只能通过 WESP/行为检测发现，不能修改/注入对方进程代为拦截。 |

## 2. 关键判定细节与误报控制

### 2.1 MagicDot
- 纯路径判定 `is_magicdot_path`：路径任一分量 `rstrip(" .")` 后变化即命中；保留引号/尾随空格原样，避免先 `strip()` 把目标路径的空格吃掉。
- 命令行判定更保守：最后一个分量仅尾随空格时忽略（如 `cmd /c script.bat ` 的引号/空格拼接常见，实测本机曾因此误报）；中间目录分量尾随点/空格、最后一个分量尾随点仍命中。
- WESP `process_create`、`file_create/file_write/file_open` 事件字段直接送入判定；进程伪装仅在系统进程名出现在非标准目录时命中，`C:\Windows\System32\svchost.exe`、`C:\Windows\explorer.exe` 等规范路径无误报。
- 本机全量进程摸底（559 个进程）findings=0。

### 2.2 令牌盲化基线
- 仅使用只读 WinAPI：`OpenProcessToken(TOKEN_QUERY)`、`GetTokenInformation(TokenIntegrityLevel/TokenElevation/TokenPrivileges)`、`LookupPrivilegeNameW`；不修改任何令牌。
- 判定阈值：完整性 RID 下降；全部启用特权在原本有 ≥3 项或含关键特权时被清空；关键特权被关闭/移除；令牌从提升变为非提升。单独一个非关键特权被关闭不报，降低误报。
- 周期自检以最多每 30 秒一次的频率运行，毫秒级；启动后首次仅建立基线。避免持锁做耗时枚举影响原有文件恢复路径。
- 预防层依赖 DreamAVKernel 的自保护对象回调；R0 未启用时不要把它当作阻断层。

### 2.3 LSASS 转储
- 内核规则 `*procdump*.exe *lsass*` 等 6 条全部为窄命令组合，正常 `minidumper` 崩溃上报（不含 lsass）不会命中；`createdump/sqldumper/werfault` 仅在与 lsass 组合时命中。
- WESP 规则覆盖命令行；`native.block` 仅在显式开启后发布到 wesp.sys。
- 驱动层既有 lsass `process_access` block 掩码不依赖工具白名单/签名，是纯数字 PID 调用的兜底。

## 3. 测试与限制

- 单元/回归测试：`tests/test_magicdot_token_guard.py`、`tests/test_wesp_defense.py`、`tests/test_guard_self_protection.py` 合计 153 passed；`tests/test_guard_kernel_api.py` 17 passed。
- 未运行真实恶意样本、未加载/重编译驱动；R0 对象回调对 DreamAV 自身令牌查询权限的剥离在既有 DreamAVKernel 自保护代码中，实际效果依赖驱动已加载且受保护进程已登记。
- 若攻击者取得内核权限或卸载/停用驱动，对象回调与内核规则失效；这不是 PPL/ELAM 级隔离。
- 本轮未实现真正的文件过滤 minifilter，因此 MagicDot 通用路径拦截依赖 WESP 事件；Win10 无 WESP 时只能检测进程清单/命令行与已有内核规则可覆盖的显式模式。
