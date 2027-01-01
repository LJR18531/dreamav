# DreamAVApiGuard 内核层系统规则包（335 条，2027-01-01 二十次优化）

规则唯一真源：`dreamav/guard/apiguard_rulepack.py` 的 `BUILTIN_SYSTEM_RULES`（主程序直连驱动 owner 0 时上传；驱动本体仍然零内置规则，ABI 1）。驱动 **1.8.1**（wire layout 与 1.8.0 完全一致，仅将租户规则压缩的重叠拷贝改为 overlap-safe 的 `RtlMoveMemory`；共享池仍为 **512** 条：单租户上限 480 条、至少为另一租户保留 32 槽）。系统租户当前 **335 条（249 block / 86 monitor）**，系统常驻时合作租户仍可使用最多 **177** 槽。驱动保留 1.7.3 的单向路径分隔符匹配（规则 `\` 匹配文本 `/`，`/` 不匹配 `\`）、1.7.2 的完整命令行长度匹配与 1.7.1 的 `DesiredAccess` 交集过滤。`SET_RULES`/`GET_RULES` wire 尺寸 675,848 字节，客户端上传按实际规则数发送前缀（`8 + N×1320`），未命中路径与规则索引热路径不变。

> `docs/KERNEL_HOOKS_APIGUARD_170.md` 中“block 57 / monitor 167”是更早的历史计数；该文的 1.7.0 驱动能力、ABI 与接口描述仍然有效，当前规则计数以本文与 `apiguard_rulepack.py`（**249 block / 86 monitor**）为准，驱动版本与 1.8.1 变更见第 22 节，十九次新增见第 23 节，二十次 LSASS 转储 LOLBin 阻断见第 24 节。

## 1. 计数

总计 **335** 条：**249 block + 86 monitor**（首轮优化前 57/167；首轮 78/146；次轮 93/131；三次 116/108；四次 120/104；五次 130/94；六次 134/90；七次 135/89；八次 141/83；九次 147/77；十次 149/75；十一次 152/72；十二次 153/71；十三次 154/70；十四次 160/64；十五次 162/62；十六次 164/60；十七次扩容并增至 271 条：197/74；十八次 319 条：233/86；十九次 329 条：243/86；二十次 335 条：249/86）。

| 类型 | block | monitor | 小计 |
| --- | ---: | ---: | ---: |
| `process_access` | 56 | 1 | 57 |
| `registry` | 33 | 30 | 63 |
| `process_create` | 160 | 26 | 186 |
| `kernel_image` | 0 | 8 | 8 |
| `thread_create` | 0 | 21 | 21 |
| **合计** | **249** | **86** | **335** |

## 2. 关键修复

- **`PROCESS_STRIP_MASK` 缺 `PROCESS_TERMINATE(0x1)`**：旧值 `0x7A` 注释声称包含 `TERMINATE`，实际 `0x2` 是 `PROCESS_CREATE_THREAD`。驱动 `ApigFindProcessRule` 先取规则掩码，再在 `ApigObjectPreOperation` 计算 `DesiredAccess & ruleMask`；仅申请终止权限（`0x1`）的句柄打开不会与旧掩码相交，导致 `lsass.exe`、`lsaiso.exe` 以及所有关键进程 monitor 规则对 terminate-only 打开完全静默（既不阻断也不产事件）。现改为 `0x7B`（TERMINATE|CREATE_THREAD|VM_OP|VM_READ|VM_WRITE|DUP_HANDLE），并同步 `lsaiso.exe` 使用完整 `PROCESS_STRIP_MASK`。
- **HKCU 规则只覆盖上传进程 SID 的问题**：客户端 `registry_pattern_to_native` 把 `HKCU` 展开为上传进程 `current_user_sid()`；主程序以 SYSTEM 运行时映射到服务 SID，其他登录用户或 `.DEFAULT` 的 HKCU 写入全部漏检。内置规则全部改用 `HKU\*`（规范化为 `\Registry\User\*`），首轮后共 13 条（6 block + 7 monitor，均为已加载用户 Hive 通配），覆盖所有已加载用户 Hive，并与驱动大小写不敏感通配符匹配语义一致；`tests/test_guard_kernel_api.py` 增加跨 SID 匹配断言。经九次优化融合/调整后，当前字面 `HKU\*` 规则为 11 条（7 block + 4 monitor），另有一条原生模式 `\Registry\*\*Software\Microsoft\Command Processor` 同时覆盖 HKLM 与 HKU。

## 3. 新增/升级为 block 的规则

### 3.1 进程句柄访问（`process_access`，+3）

- `MsMpEng.exe`、`MpDefenderCoreService.exe`、`SecurityHealthService.exe`：由 monitor 升级为 block，剥离 terminate / create_thread / VM_OP / VM_READ / VM_WRITE / dup_handle；正常调用方的 `PROCESS_QUERY_LIMITED_INFORMATION` 不在掩码内，不受影响。

### 3.2 注册表（`registry`，+4）

- `HKLM\SOFTWARE\*Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*\SilentProcessExit` 的 `MonitorProcess` 值写入（`set_value`）：高置信 IFEO 持久化；替换已移除的旧版非 IFEO `SilentProcessExit*` monitor。
- 每用户协议/命令处理器 UAC 劫持：`HKU\*\Software\Classes\ms-msdt\Shell\Open\Command`、`search-ms\Shell\Open\Command`、`Folder\Shell\Open\Command` 由 monitor 升级为 block。
- `ms-officecmd\Shell\Open\Command` 保留 monitor（商店版/按用户安装 Office 可能注册该协议，避免误阻断）。

### 3.3 进程创建（`process_create`，+14）

- `lsass.exe` 创建任意子进程（`caller=lsass.exe, target=*, value=*`）。
- Office/浏览器启动编码 PowerShell：`winword.exe`、`excel.exe`、`outlook.exe`、`msedge.exe`、`chrome.exe` → `powershell.exe` 且命令行含 ` -enc`。
- `winlogon.exe`、`spoolsv.exe` 启动 `mshta.exe` / `rundll32.exe`（原有 cmd / powershell / wscript 阻断基础上补齐）。
- 用户可写目录脚本宿主：`mshta.exe` 执行 `*\users\public\*`、`*\windows\temp\*`；`cscript.exe` / `wscript.exe` 执行 `*\users\public\*`（`wscript.exe` 原 monitor 升级为 block）。

### 3.4 注册表观测（`registry`，+1）

- `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs*` monitor。

## 4. 为保持 224 槽移除/合并的低价值 monitor

- `process_access`（-2）：`audiodg.exe`、`fontdrvhost.exe`。
- `registry`（净 -10）：升级为 block 的 `Folder` / `ms-msdt` / `search-ms`（-3）；移除旧非 IFEO `SilentProcessExit*`、`Policies\Explorer`（HKLM/HKCU 各一，其 `Explorer\Run*` 保留）、`Drivers32*`、`LogonUI`、`RDP-Tcp`、`Services\EventLog\*`、`Policies\...\EventLog\*`（-8）；新增 `KnownDLLs*`（+1）。
- `process_create`（净 -6）：升级为 block 的 `wscript.exe *\users\public\*`（-1）；移除与 `*-w hidden*` 子集重复的 `powershell.exe *-nop*-w hidden*`、与 `mshta.exe *` 重复的 `mshta.exe *\users\public\*`、较宽泛/低价值的 `curl.exe *-o*http*`、`bitsadmin.exe *http*`、`certutil.exe *-decode*`（-5）。

## 5. 验证

- `tests/test_guard_kernel_api.py` 更新精确计数、掩码、全用户 Hive 归一化、新增 block 目标与签名唯一性断言。
- 目标回归命令：

```powershell
.\.venv\Scripts\python.exe -m pytest tests\test_guard_kernel_api.py tests\test_kernel_api_guard.py tests\test_partner_api_guard_150.py tests\test_partner_api_guard_160.py tests\test_partner_api_guard_170.py -q
```

## 6. 二次优化：block 78 → 93（仍为 224 条）

### 6.1 进程句柄访问：核心系统进程 monitor 升级为 block（+5 block / -5 monitor，总数不变）

`winlogon.exe`、`services.exe`、`wininit.exe`、`csrss.exe`、`smss.exe` 由 monitor 升级为 block，使用完整 `PROCESS_STRIP_MASK`（`0x7B`：TERMINATE | CREATE_THREAD | VM_OP | VM_READ | VM_WRITE | DUP_HANDLE）。`PROCESS_QUERY_LIMITED_INFORMATION` 等只读查询权限不在掩码内，正常调用不受影响；终止/注入/读内存/复制句柄等危险打开被内核直接拒绝。`process_access` 变为 **10 block / 14 monitor**。

### 6.2 注册表：新增 per-user exefile Open 命令阻断（+1 block）

- `HKU\*\Software\Classes\exefile\Shell\Open\command` block（此前仅有 `Shell\Runas\command` block）：封堵按用户篡改可执行文件打开命令的劫持链，覆盖全部已加载用户 Hive。

### 6.3 进程创建：新增 9 条高置信 block

- 服务持久化落地用户可写目录（3 条）：`sc.exe` 命令行包含 `binpath` 且路径位于 `\users\public\`、`\windows\temp\`、`\downloads\`。
- 备份破坏（1 条）：`wbadmin.exe` 命令含 `delete` 与 `systemstatebackup`（与既有 `delete catalog` block 互补）。
- 服务宿主启动脚本宿主/交互 shell（5 条）：`services.exe` 创建 `cmd.exe`、`powershell.exe`、`wscript.exe`、`mshta.exe`、`rundll32.exe` 任一子进程即阻断。
- `process_create` 变为 **60 block / 33 monitor**（93 条）。

### 6.4 为保持 224 槽移除的低价值 monitor（-10）

- `process_create`（-4）：`wevtutil.exe *cl*`（保留 `*clear-log*`）、`regsvr32.exe */i:*`（精确 `/i:http(s)` block 保留）、`powershell.exe *downloadfile*`（保留 `downloadstring` / `invoke-webrequest`）、`bitsadmin.exe */transfer*`。
- `registry`（-6）：`HKLM\...\Winlogon\SpecialAccounts*`、`HKLM\...\Authentication\Credential Provider Filters*`、`HKLM\...\Authentication\PLAP Providers*`、`HKLM\SOFTWARE\Policies\Microsoft\Windows\System`、`HKLM\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers`、`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom*`。

### 6.5 二次优化后回归结果

- 规则数 224（93 block / 131 monitor），无重复签名；block 均位于各类型 monitor 之前。
- `test_guard_kernel_api.py` + 内核/合作租户 150/160/170 + 内核服务测试：**46 passed**。
- 另加 `test_api_guard.py`、`test_partner_drivers.py`、`test_partner_active_defense.py`：**102 passed**；合计 **148 passed**。
- 未修改驱动源码；本轮未重新构建/签名驱动，也未做真机加载复验。

## 7. 三次优化：进程注入专项（block 93 → 116，仍为 224 条）

### 7.1 新增掩码常量

- `INJECTION_STRIP_MASK = 0x7A`：`CREATE_THREAD | VM_OPERATION | VM_READ(THREAD_SET_CONTEXT) | VM_WRITE | DUP_HANDLE`，**不含** `PROCESS_TERMINATE`，避免影响 PowerShell 正常 `Stop-Process` 等任务管理。
- `INJECTION_TARGET_MASK = 0x6A`：`CREATE_THREAD | VM_OPERATION | VM_WRITE | DUP_HANDLE`，**不含** `PROCESS_VM_READ` 与 `PROCESS_TERMINATE`，保证 Defender / DreamAV 内存扫描与服务停止/重启不被误伤。

### 7.2 高危调用方注入阻断（+12 条 `process_access` block）

- 以下调用方以任意其他进程为目标申请注入权限时直接阻断（`0x7A`）：`powershell.exe`、`pwsh.exe`、`wscript.exe`、`cscript.exe`、`mshta.exe`、`rundll32.exe`、`regsvr32.exe`、`winword.exe`、`excel.exe`、`outlook.exe`。
- 浏览器调用方使用较窄的 `0x6A`（不拦 VM_READ）：`msedge.exe`、`chrome.exe`。
- 全部保留 `target=*`，覆盖任意目标进程（驱动自动跳过同进程目标）。

### 7.3 关键目标注入专用阻断（11 条 monitor 升级为 block，使用 `0x6A`）

`dwm.exe`、`SenseIR.exe`、`SenseCncProxy.exe`、`SgrmBroker.exe`、`sppsvc.exe`、`SppExtComObj.exe`、`taskhostw.exe`、`runtimebroker.exe`、`sihost.exe`、`SearchIndexer.exe`、`SearchProtocolHost.exe`。

- 阻断对上述目标的远程线程创建、跨进程写内存、VM 操作和句柄复制；允许只读查询与内存扫描（`PROCESS_VM_READ` 不在掩码）以及正常终止。
- 仍保留 3 条 `process_access` monitor：`spoolsv.exe`、`explorer.exe`、`svchost.exe`（避免误伤合法 UI 注入/服务调试场景，同时保留观测）。

### 7.4 驱动首匹配语义下的规则顺序

驱动 `ApigFindProcessRule` 返回首个“路径+操作”命中的规则，即使该规则掩码与 `DesiredAccess` 交集为 0 也不会继续查找下一条。因此 `process_access` block 顺序固定为：

1. **核心目标全掩码 block（`0x7B`，含 TERMINATE）**：`lsass.exe`、`lsaiso.exe`、`winlogon.exe`、`services.exe`、`wininit.exe`、`csrss.exe`、`smss.exe`、`MsMpEng.exe`、`MpDefenderCoreService.exe`、`SecurityHealthService.exe`。
2. **高危调用方注入 block（`0x7A` / `0x6A`）**：调用方规则不含 TERMINATE，不会遮蔽后续核心目标规则。
3. **关键目标注入 block（`0x6A`）**：对非高危调用方兜底；其掩码是调用方 `0x7A` 的子集，无遮蔽损失。
4. **monitor（`0x7B`）**。

### 7.5 `thread_create` 远程线程观测扩展（+3 条 monitor，monitor-only）

- 新增调用方位于下载目录的远程线程：`caller=*\Downloads\* → target=*`。
- 新增核心目标远程线程观测：`*winlogon.exe`、`*services.exe`（与既有 `*lsass.exe` 一起覆盖登录/凭据/服务核心）。

### 7.6 槽位平衡（移除 15 条低价值 monitor）

- `process_create`（-4）：`powershell.exe *invoke-webrequest*`、`netsh.exe *firewall*opmode*disable*`（旧语法，保留 advfirewall 规则）、`vssadmin.exe *delete*`（已有高置信 block 覆盖删卷影）、`wbadmin.exe *delete*`（已有 catalog/systemstatebackup block）。
- `registry`（-11）：`DOS Devices`、`Group Policy\Scripts\Startup*`、`HKU\*...\AppCompatFlags\Custom*`、`WMI\Autologger\*`、`NetworkProvider*`、`PowerShell\ScriptBlockLogging`、HKLM/HKU PowerShell `ExecutionPolicy`、HKU Chrome/Edge `ExtensionInstallForcelist*`、Firefox `Extensions` 策略。

### 7.7 三次优化后验证

- 规则数 224（116 block / 108 monitor），规范化签名 224 条唯一；block 全部位于各类型 monitor 之前。
- 内核规则 + 内核/合作租户 150/160/170 + 内核服务测试：**46 passed**。
- 另加 `test_api_guard.py`、`test_partner_drivers.py`、`test_partner_active_defense.py`：**102 passed**；合计 **148 passed**。
- 未修改驱动源码，未重建/签名驱动，未做真机加载验证。

## 8. 四次优化：DLL / 路径型注入与关键进程观测（block 116 → 120，仍为 224 条）

### 8.1 用户可写目录启动的调用方注入阻断（+4 条 `process_access` block，`process_access` 变 37 block / 3 monitor）

- `caller=*\Users\Public\* → target=*`（`0x7A`）
- `caller=*\Downloads\* → target=*`（`0x7A`）
- `caller=*\Windows\Temp\* → target=*`（`0x6A`）
- `caller=*\AppData\Local\Temp\* → target=*`（`0x6A`）

按调用方路径（而不是 exe 文件名）拦截从公共/下载/临时目录启动的任意载荷对其他进程执行远程线程创建、写内存、VM 操作、句柄复制（Public/Downloads 还包含 VM_READ/THREAD_SET_CONTEXT）；不拦终止权限。这类规则覆盖改名后的反射加载器、DLL 注入器、shellcode loader，不依赖其文件名。

### 8.2 用户态 DLL 加载观测（+3 条 `kernel_image` monitor）

- `*\Users\Public\* (kind=user)`：监控从公共目录 LoadLibrary 的 DLL。
- `*\Downloads\* (kind=user)`：监控从下载目录加载的 DLL。
- `*\Windows\Temp\* (kind=user)`：监控从 Windows 临时目录加载的 DLL。

边界：`kernel_image` 只能看到通过 Windows 映像加载器（`LoadLibrary` / `NtMapViewOfSection`+loader）加载的模块；**反射加载/手动映射不会触发 LoadLibrary 映像回调**，因此反射 DLL 不靠 `kernel_image` 识别，而是靠其前置动作：`process_access` 阻断/审计（写内存、远程线程、句柄复制、SetContext）与 `thread_create` 远程线程观测；加载后的内存异常需要用户态 hook / 内存扫描 / AMSI / ETW 层补充。

### 8.3 关键进程远程线程观测扩展（+3 条 `thread_create` monitor，变 10 条）

- 新增目标：`*wininit.exe`、`*csrss.exe`、`*MsMpEng.exe`；与既有 `*lsass.exe`、`*winlogon.exe`、`*services.exe` 一起覆盖核心系统与 Defender 进程。
- 仍为 monitor-only：`PsSetCreateThreadNotifyRoutine` 无法拒绝线程创建，拒绝发生在 OB 句柄回调（`process_access` block）。

### 8.4 槽位平衡（移除 10 条低价值 monitor）

- `registry`（-7）：`Winlogon\Notify*`（旧版）、`KnownDLLs*`、`HKU\*...\Credential Providers*`（保留 HKLM）、`Safeboot*`、`Services\WdNisSvc*`、`Services\WdNisDrv*`、`HKU Edge NativeMessagingHosts*`。
- `process_create`（-3）：`powershell.exe *frombase64string*`（与编码命令规则重叠）、`wmic.exe *process*call*create*`、`reg.exe *winlogon*`（内核注册表回调已监控 Winlogon 键）。

### 8.5 四次优化后验证

- 规则数 224（120 block / 104 monitor），规范化签名 224 条唯一。
- 内核规则 + 内核/合作租户 150/160/170 + 内核服务测试：**46 passed**。
- 另加 `test_api_guard.py`、`test_partner_drivers.py`、`test_partner_active_defense.py`：**102 passed**；合计 **148 passed**。
- 未修改驱动源码，未重建/签名驱动，未做真机加载验证。

## 9. 五次优化：扩展脚本宿主/Office/开发工具调用方注入拦截（block 120 → 130，仍为 224 条）

### 9.1 调用方注入阻断扩展（+9 条 `process_access` block，`process_access` 变 46 block / 3 monitor）

- Office 组件（`0x7A`，不拦终止）：`powerpnt.exe`、`msaccess.exe`、`onenote.exe`、`mspub.exe`，与既有 `winword.exe`、`excel.exe`、`outlook.exe` 一致。
- 开发/脚本/Web 宿主（`0x6A`，仅 CREATE_THREAD / VM_OPERATION / VM_WRITE / DUP_HANDLE，保留 VM_READ 与终止）：`python.exe`、`pythonw.exe`、`w3wp.exe`、`installutil.exe`、`msbuild.exe`。
- 这些进程正常功能不需要对其他进程写内存/创建远程线程/复制句柄；按调用方映像名拦高危注入权限可覆盖恶意宏、Python 加载器、IIS WebShell、.NET LOLBins 反射加载/注入。选择 `0x6A` 而非 `0x7A` 是为了不影响普通调试器/性能分析器对目标进程的只读内存访问和正常终止操作。

### 9.2 `process_create` 升级（+1 block / -1 monitor，总数不变）

- `rundll32.exe` 执行 `*\users\public\*` 由 monitor 升级为 block；`rundll32.exe *\windows\temp\*` 仍为 monitor，避免部分安装器从临时目录加载 DLL 造成误报。

### 9.3 槽位平衡（移除 9 条低价值 registry monitor）

移除：`HKLM\...\Policies\Explorer\Run*`、`HKU\*\...\Windows`（旧版 AppInit，HKLM/WOW 版本保留）、`Services\*\Parameters` 整键（保留 `ServiceDll`/`DllName` 精确值监控）、`HKU\*\...\Policies\System`、`Policies\...\AppLocker`、`Windows Defender Security Center*`、`HKU\*...\CLSID\*\TreatAs`、`HKU\*...\Chrome\NativeMessagingHosts*`、`HKLM\...\Edge\NativeMessagingHosts*`。保留 `HKLM\...\Chrome\NativeMessagingHosts*` 及 HKLM Chrome/Edge 扩展策略监控。

### 9.4 五次优化后验证

- 规则数 224（130 block / 94 monitor），规范化签名 224 条唯一；`HKU\*` 实际 15 条（7 block / 8 monitor）。
- 内核规则 + 内核/合作租户 150/160/170 + 内核服务测试：**46 passed**。
- 未修改驱动源码，未重建/签名驱动，未做真机加载验证。

## 10. 六次优化：规则融合 + 扩展（block 130 → 134，仍为 224 条）

### 10.1 语义等价融合（共释放 17 槽）

- **注册表 Hive 生命周期 + 元数据（-6 block）**：`HKLM\SAM*`、`HKLM\SECURITY*`、`HKLM\SYSTEM*` 各自把 `save_key`、`replace_key`、`set_information_key` 合并为 1 条多操作规则（驱动按位匹配 `Operations`，语义等价）；原 9 条（6 条 save/replace + 3 条 metadata）合并为 3 条，3 条 `\Registry\*` 的 `load_key` 保持独立。
- **注册表 monitor 双版本/双子键融合（-6 monitor）**：
  - `HKLM\SOFTWARE\*Microsoft\Windows\CurrentVersion\Run*` 合并 HKLM 与 WOW6432Node 两条；
  - `HKLM\SOFTWARE\*Microsoft\Windows NT\CurrentVersion\Windows` 合并 HKLM 与 WOW6432Node 两条（AppInit）；
  - `HKLM\SOFTWARE\Classes\*CLSID\*\*Server32` 合并普通与 WOW6432Node 两条（`*` 可匹配空串，驱动通配符支持）；
  - `HKLM\SOFTWARE\*Microsoft\Windows Defender*` 合并普通与 Policies 两条；
  - `HKLM\SOFTWARE\Policies\*\ExtensionInstallForcelist*` 合并 Chrome 与 Edge 两条；
  - `HKU\*\Software\Classes\ms*\CurVer` 合并 `ms-settings` 与 `mscfile` 两条。
- **进程句柄调用方临时路径（-1 block）**：`*\Windows\Temp\*` 与 `*\AppData\Local\Temp\*`（均 `0x6A`）融合为 `*\Temp\*`，同时覆盖任意 Temp 暂存目录；因掩码不含 VM_READ/TERMINATE，不扩大对正常只读调试与进程终止的影响。
- **进程创建值模式融合（-3 block）**：`mshta.exe` 的 `http://`/`https://` 合并为 `*http*//*`，`javascript:`/`vbscript:` 合并为 `*script:*`；`regsvr32.exe` 的 `/i:http*`/`/i:https*` 合并为 `*/i:http*`。
- **进程创建 monitor 融合（-1 monitor）**：`taskkill.exe` 的 `*senseir.exe*` 与 `*mssense.exe*` 合并为 `*sense*`。

### 10.2 用释放槽位扩展 17 条高价值规则（+14 block / +3 monitor）

- **`process_access` block（+8）**：
  - 新增 3 个调用方（`0x6A`）：`regasm.exe`、`regsvcs.exe`、`msiexec.exe`；
  - 新增 5 个关键目标（`0x6A`）：`LogonUI.exe`、`userinit.exe`、`Consent.exe`、`smartscreen.exe`、`LockApp.exe`。这些目标正常软件不需要远程写内存/创建线程/复制句柄；`0x6A` 保留终止与 VM_READ。
- **`process_create` block（+6）**：
  - `schtasks.exe` 命令行含 `*\downloads\*` 或 `*\windows\temp\*`（计划任务从用户下载/系统临时目录执行）；
  - `wscript.exe`、`cscript.exe`、`mshta.exe`、`regsvr32.exe` 命令行含 `*\downloads\*`（下载目录脚本/HTA/COM DLL 执行）。
- **`process_create` monitor（+3）**：
  - `powershell.exe` 命令行含 `*\downloads\*`（补齐 Public / Windows Temp 脚本监控）；
  - `fsutil.exe` 含 `*usn*deletejournal*`（删除 USN 日志，反取证）；
  - `auditpol.exe` 含 `*clear*`（清空审计策略，防御规避）。

### 10.3 六次优化后验证

- 规则总数 224（**134 block / 90 monitor**），规范化签名 224 条唯一；`HKU\*` 实际 14 条（7 block / 7 monitor）。
- 融合通配符已按驱动 `ApigWildcardMatch` 语义（大小写不敏感、`*` 匹配空串与跨 `\`）用测试断言覆盖：Run/Winlogon/WOW 两版本、CLSID 两版本、Defender 普通与 Policies、Chrome/Edge 扩展策略、per-user CurVer、`*\Temp\*` 两个目录。
- 驱动 `ApigValidateRule` 允许 registry `Operations` 合并位（`REG_OP_VALID_MASK` 包含 `save_key|replace_key|set_information_key`），驱动无需改动。
- 内核规则 + 内核/合作租户 150/160/170 + 内核服务测试：**46 passed**。
- 未修改驱动源码，未重建/签名驱动，未做真机加载验证。

## 11. 七次优化：基名通配符融合 + Office/服务持久化阻断（block 134 → 135，仍为 224 条）

### 11.1 融合释放 6 槽（-5 block / -1 monitor）

- **注入目标基名通配融合（-3 block）**：
  - `SenseIR.exe` + `SenseCncProxy.exe` → `Sense*.exe`（覆盖全部 Sense 辅助进程，仍 `0x6A`）
  - `sppsvc.exe` + `SppExtComObj.exe` → `Spp*.exe`（仍 `0x6A`）
  - `SearchIndexer.exe` + `SearchProtocolHost.exe` → `Search*.exe`（同时覆盖 SearchFilterHost 等索引辅助进程，仍 `0x6A`）
  - 基名模式无路径分隔符，驱动 `ApigMatchProcessPattern` 按映像基名大小写不敏感匹配；`0x6A` 不含 VM_READ / TERMINATE，不影响只读扫描与正常终止。
- **注入调用方融合（-1 block）**：`python.exe` + `pythonw.exe` → `python*.exe`（同时覆盖版本化 `python3*.exe`，仍 `0x6A`）。
- **exefile Shell 融合（-1 block）**：`HKU\*\Software\Classes\exefile\Shell\Open\command` 与 `Runas\command` 合并为 `HKU\*\Software\Classes\exefile\Shell\*\command`。
- **Defender 服务键融合（-1 monitor）**：`Services\WdBoot*` 与 `Services\WdFilter*` 合并为 `Services\Wd*`（同时监测 WdNisSvc/WdiServiceHost 等 `Wd*` 服务键，仅 monitor）。

### 11.2 新增 6 条高置信 block（+6 block）

- **服务持久化**：`sc.exe` 的 `*binpath*\appdata\*`，阻断把服务二进制指向用户可写 AppData 目录。
- **Office 子进程链**（5 条）：
  - `winword.exe` → `mshta.exe`、`wscript.exe`
  - `excel.exe` → `mshta.exe`、`wscript.exe`
  - `outlook.exe` → `mshta.exe`
  - Word/Excel/Outlook 正常功能不需要启动 HTML/WSH 宿主；覆盖利用文档、宏、RTF/邮件触发的 mshta/wscript 链，低误报。

### 11.3 七次优化后验证

- 规则总数 224（**135 block / 89 monitor**），规范化签名 224 条唯一；`HKU\*` 实际 13 条（6 block / 7 monitor）。
- 测试新增基名通配符（`Sense*.exe` / `Spp*.exe` / `Search*.exe` / `python*.exe`）、`exefile\Shell\*\command`、`Services\Wd*` 匹配断言，以及 Office→mshta/wscript 和 `sc binpath appdata` 阻断断言。
- 全部相关回归：**148 passed**；`py_compile`、`git diff --check` 通过。
- 未修改驱动源码，未重建/签名驱动，未做真机加载验证。

## 12. 八次优化：新增攻击面阻断 + monitor 升级为 block（block 135 → 141，仍为 224 条）

### 12.1 新增/升级的主动防御能力

- **Print Spooler 注入防护（monitor → block，0x6A）**：`spoolsv.exe` 由 `process_access` monitor 升级为注入专用 block；阻断远程线程、VM_OPERATION、VM_WRITE、句柄复制，保留 VM_READ/TERMINATE，覆盖 PrintNightmare 类打印后台注入链，不影响正常打印驱动加载。
- **WMI Provider Host 注入阻断（+1 block，0x6A）**：新增目标 `wmiprvse.exe`；WMI 宿主正常不需要被外部进程写入内存或创建远程线程。
- **AppCertDlls 注入持久化阻断（monitor → block）**：`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls` 由 monitor 升级为 block（write/lifecycle 掩码），阻断对 `CreateProcess` 子进程强制注入 DLL 的持久化点。
- **Winlogon Userinit 登录劫持阻断（+1 block）**：`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` 的 `Userinit` 值 `set_value` 写入阻断；整键仍保留 monitor，读取/删除及其他值变更仍可观测。
- **svchost 子进程链阻断（+2 block）**：`svchost.exe` 创建 `cmd.exe` / `powershell.exe` 直接 block；覆盖 WebShell、服务宿主逃逸和异常服务脚本链。

### 12.2 槽位平衡（净 -6 monitor，全部转为/用于 block）

- **合并**：`Services\WinDefend*` + `Services\Wd*` → `Services\W*d*`（覆盖 WinDefend、WdBoot、WdFilter 等服务键，仅 monitor）；
- **合并**：`HKLM\SOFTWARE\Microsoft\WBEM\ESS\*` + `Wbem\CIMOM` → `HKLM\SOFTWARE\Microsoft\Wbem\*`（覆盖 WMI 持久化相关子键，仅 monitor）；
- **移除低价值 monitor**：`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers*`（Shim 持久化观测）、`HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts*`（浏览器 Native Host 观测）；
- `spoolsv.exe` 与 `AppCertDlls` 由 monitor 升级为 block（各 -1 monitor / +1 block）。

### 12.3 八次优化后验证

- 规则总数 224（**141 block / 83 monitor**），规范化签名 224 条唯一；`process_access` monitor 仅保留 `explorer.exe`、`svchost.exe`；`HKU\*` 仍为 13 条（6 block / 7 monitor）。
- 测试新增 `spoolsv.exe` / `wmiprvse.exe` 注入 block、`AppCertDlls` block、Winlogon Userinit block、`svchost.exe → cmd/powershell` block、`Services\W*d*` 与 `HKLM\SOFTWARE\Microsoft\Wbem\*` 融合匹配断言。
- 全部相关回归：**148 passed**；`py_compile`、`git diff --check` 通过。
- 未修改驱动源码，未重建/签名驱动，未做真机加载验证。
- 说明：以上为规则覆盖增强，尚未与第三方产品做实测对比，不能据规则数量宣称已超过某一商业产品。

## 13. 九次优化：AppInit/COM 劫持/Explorer 注入/Defender 反篡改（block 141 → 147，仍为 224 条）

### 13.1 新增 6 条高置信 block

- **AppInit_DLLs 注入持久化阻断（+1 registry block）**：`HKLM\SOFTWARE\*Microsoft\Windows NT\CurrentVersion\Windows`（同时覆盖原生与 WOW6432Node）的值名通配 `*AppInit_DLLs*`，仅阻断 `set_value`，同时命中 `AppInit_DLLs` 与 `LoadAppInit_DLLs`；该键其他值变更仍由 monitor 观测。
- **每用户 COM TreatAs 劫持阻断（+1 registry block）**：`HKU\*\Software\Classes\CLSID\*\TreatAs`，覆盖所有已加载用户 Hive；无需管理员权限的按用户 COM 重定向持久化被阻断。
- **Explorer 外发注入阻断（+1 process_access block，0x6A）**：`explorer.exe` 作为调用方访问任意目标进程的 `INJECTION_TARGET_MASK`（CREATE_THREAD|VM_OPERATION|VM_WRITE|DUP_HANDLE，不含 VM_READ/TERMINATE）；与原有 `explorer.exe` 作为被注入目标的 monitor 互补，分别覆盖“Explorer 注入别人”和“别人注入 Explorer”。
- **Defender 扫描/网络防护组件注入阻断（+2 process_access block，0x6A）**：目标 `MpCmdRun.exe`、`NisSrv.exe`；与核心全掩码 `MsMpEng.exe`、`MpDefenderCoreService.exe` 及 `SecurityHealthService.exe` 共同保护 Defender 全链路进程。
- **Defender 注册表删除命令阻断（+1 process_create block）**：`reg.exe` 命令行同时包含 `delete` 与 `microsoft\windows defender` 即阻断，封堵通过 `reg delete` 破坏 Defender 配置键的脚本链。

### 13.2 槽位平衡（-6 monitor）

- **融合 HKU Run + Policies\Explorer\Run（-1 monitor）**：合并为 `HKU\*\Software\Microsoft\Windows\CurrentVersion\*Run*`，`*` 在驱动中可跨 `\`，同时覆盖 `CurrentVersion\Run*` 与 `Policies\Explorer\Run*`。
- **融合 HKLM/HKU Command Processor AutoRun（-1 monitor）**：合并为原生模式 `\Registry\*\*Software\Microsoft\Command Processor`（值 `AutoRun`），`\Registry\*` 匹配 Machine/User，中间 `*` 在 HKU 下匹配 SID；客户端对以 `\Registry\` 开头的模式原样保留并交由驱动大小写不敏感通配符匹配。
- **移除被覆盖的冗余 monitor（-1 monitor）**：`Services\*\Parameters` 的 `ServiceDll` 完全被既有 `Services\*` 的 `ServiceDll` 覆盖（`*` 可跨 `\`），删除冗余项；`DllName` 与 `FailureCommand` 保留。
- **移除低价值 monitor（-3 monitor）**：`HKLM\SOFTWARE\Microsoft\Windows Security Health*`（Defender 服务键与进程保护已覆盖）、`HKU\*\Software\Classes\ms-officecmd\Shell\Open\Command`（保留 Office 商店版兼容）、`powershell.exe *downloadstring*`（`-enc`、`-w hidden`、`invoke-expression` 及 spoolsv 等调用链规则保留）。

### 13.3 九次优化后验证

- 规则总数 224（**147 block / 77 monitor**）：`process_access` 54/2（56）、`registry` 20/32（52）、`process_create` 73/26（99）、`kernel_image` 0/7、`thread_create` 0/10；规范化签名 224 条唯一。
- `process_access` monitor 仍仅 `explorer.exe`、`svchost.exe`；字面 `HKU\*` 规则 11 条（7 block / 4 monitor），另有一条原生模式覆盖 HKLM/HKU Command Processor。
- 测试新增/更新：AppInit_DLLs block、COM TreatAs block、Explorer 外发注入、MpCmdRun/NisSrv 注入目标、Defender `reg delete` block；HKU `*Run*`、原生 Command Processor AutoRun、`Services\*` ServiceDll 覆盖 `Parameters` 的 `fnmatch` 匹配断言；退役 monitor 缺失断言。
- 全部相关回归：**148 passed**；`py_compile`、`git diff --check` 通过。
- 未修改驱动源码，未重建/签名驱动，未做真机加载验证。以上仍为规则覆盖增强，未与第三方产品做实测对比，不宣称已超过商业产品。

## 14. 十次优化：驱动零交集规则跳过 + svchost 注入/子进程阻断 + 通配融合与误报修正（149 block / 75 monitor，仍为 224 条）

### 14.1 驱动 1.7.1 修复（`Protocol.h` / `Driver.h` / `Driver.c` / `Intercept.c`）

- **规则遮蔽问题**：1.7.0 的 `ApigFindProcessRule` 返回第一个“路径+操作”命中的规则，即使其掩码与 `DesiredAccess` 交集为 0 也不继续找下一条；`ApigObjectPreOperation` 之后只会丢弃零交集匹配。对系统规则可用顺序规避，但合作租户自定义规则或任意后续规则仍可能被遮蔽。
- **1.7.1 修复**：`ApigFindProcessRule` 新增 `ACCESS_MASK DesiredAccess` 入参，对每条命中路径/操作规则的 `effectiveMask`（`rule->AccessMask` 或默认掩码，再与线程/进程允许掩码相与）先检查 `effectiveMask == 0 || (effectiveMask & DesiredAccess) == 0`，零交集则 `continue` 检查同租户后续规则；`Intercept.c` 调用时传入 `*desiredAccess`。ABI 1、wire layout、6 类回调与 256 槽布局不变。
- 版本与构建：`DREAMAV_APIG_DRIVER_VERSION=0x00010701`（1.7.1）；客户端 `api_guard_client.py` 同步 `DRIVER_VERSION=0x00010701` / `DRIVER_VERSION_TEXT="1.7.1"`；INF `DriverVer=12/26/2026,1.7.1.0`、包标记 `DreamAVApiGuard-1.7.1`；`build-api-guard.ps1` / `install-api-guard.ps1` 同步。Release 重新构建并签名通过（InfVerif/Inf2Cat 无错误，sys/cat 签名 Valid），产物 `bin\x64\Release\DreamAVApiGuardPackage\DreamAVApiGuard.sys`，SHA-256 `62F7C50CFBA7E81648B13284CBDECC541F22BE4B965F42D1A08A85715F05D79B`，大小 40,904 字节。**未在本机安装/加载 1.7.1 驱动**（当前机器仍为旧 1.7.0 服务时需管理员升级后才能真机验证新逻辑）。

### 14.2 新增/升级的主动防御能力

- **svchost 注入目标升级为 block（monitor → block，0x6A）**：`svchost.exe` 由 `process_access` monitor 升级为注入专用 block；`process_access` monitor 仅剩 `explorer.exe`。0x6A 不含 VM_READ/TERMINATE，不破坏内存扫描和正常终止。
- **svchost 子进程链扩展（+4 block）**：`svchost.exe` 创建 `*script.exe`（覆盖 wscript/cscript）、`mshta.exe`、`regsvr32.exe`、`rundll32.exe` 直接阻断；连同既有 `cmd.exe` / `powershell.exe`，服务宿主不再被允许拉起交互 shell 或脚本/DLL 宿主。
- **Node.js 注入调用方阻断（+1 process_access block，0x6A）**：`node.exe` 作为调用方访问其他进程的写内存/远程线程/句柄复制权限被阻断。
- **WebView2 并入 Edge 调用方（通配融合）**：`msedge.exe` → `msedge*.exe`，同时覆盖 `msedge.exe` 与 `msedgewebview2.exe`，不新增槽位。
- **rundll32 下载目录阻断（+1 process_create block）**：`rundll32.exe` 执行 `*\downloads\*` 路径被阻断；`*\windows\temp\*` 仍不阻断、不监控，避免安装器误报。
- **注册表新增观测点（+3 monitor）**：`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache*`（计划任务注册表直接持久化）、`HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors*`（打印监视器 DLL 持久化）、`HKLM\SOFTWARE\*Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects*`（BHO 加载项，覆盖 WOW6432Node）。
- **注册表 Run 键扩展**：`HKLM\SOFTWARE\*Microsoft\Windows\CurrentVersion\Run*` 扩为 `HKLM\SOFTWARE\*Microsoft\Windows\CurrentVersion\*Run*`，与 HKU 对齐，覆盖 HKLM `Explorer\Run`、`RunServices` 及 WOW6432Node 视图。

### 14.3 误报修正

- **Set-MpPreference 禁用命令只阻断显式 `$true`**：`powershell.exe` / `pwsh.exe` 的 block 由 `*set-mppreference*-disable*` 收紧为 `*set-mppreference*-disable*$true*`，不再误阻断 `-DisableRealtimeMonitoring:$false` 这类重新启用防护的合法命令；同时新增 `powershell.exe *set-mppreference*-disable*` monitor 观测所有禁用尝试（含 `$false` 与裸开关形式，不阻断）。

### 14.4 槽位平衡（通配融合与退役 monitor）

- **脚本宿主基名通配融合（-4 block）**：
  - process_access 全掩码调用方 `wscript.exe` + `cscript.exe` → `*script.exe`（-1）
  - process_create `powershell.exe * -enc*` 调用方 `wscript.exe` + `cscript.exe` → `*script.exe`（-1）
  - `cscript.exe` + `wscript.exe` 的 `*\users\public\*` block → `*script.exe`（-1）
  - `cscript.exe` + `wscript.exe` 的 `*\downloads\*` block → `*script.exe`（-1）
  - 同时将 winlogon / spoolsv / services / mshta / winword / excel 的 `wscript.exe` 子进程 block 升级为 `*script.exe`，免费覆盖 cscript（不增槽）。
- **移除无效/低价值规则（-1 block / -2 monitor）**：移除 `schtasks.exe * -enc*`（无实际语义的假阳性点）；移除 Windows 键整键 monitor（主要风险 `AppInit_DLLs` 写入已有 block）、`HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components*` monitor（日常安装器噪声）。
- **合并（-3 monitor）**：`Session Manager` 扩为 `Session Manager*` 并移除单独的 `Environment\UserInitMprLogonScript`（仍覆盖 BootExecute/KnownDLLs/Environment）；IFEO `GlobalFlag` + `VerifierDlls` 两条值规则合并为整键 IFEO monitor（两个高置信 block 仍在其前）；`HKU\*\Environment` 单独保留。
- **退役**：`rundll32.exe *\windows\temp\*` monitor 移除（Windows\Temp 安装器噪声）。

### 14.5 常见进程创建阻断/观测最终形态

- `svchost.exe` → `cmd.exe`、`powershell.exe`、`*script.exe`、`mshta.exe`、`regsvr32.exe`、`rundll32.exe` 全部 block。
- `services.exe` / `winlogon.exe` / `spoolsv.exe` / `mshta.exe` → `*script.exe` block 覆盖 wscript 与 cscript。
- `powershell.exe *set-mppreference*-disable*$true*` 为 block（`$false` 不阻断，仅 monitor 记录）。
- 全部相关回归：**148 passed**（含新增驱动 1.7.1 匹配逻辑静态回归断言）；`py_compile`、`git diff --check` 通过。驱动 Release 构建/签名通过；未做 1.7.1 真机加载测试，未与第三方产品做实测对比。

## 15. 十一次优化：PowerShell 7 全链路覆盖 + 恢复禁用补全 + Defender 防篡改升级（152 block / 72 monitor，仍为 224 条）

### 15.1 新增 block

- **bcdedit 删除恢复配置阻断（+2 process_create block）**：新增 `bcdedit.exe *deletevalue*recoveryenabled*` 与 `bcdedit.exe *deletevalue*bootstatuspolicy*`，与既有 `*recoveryenabled*no*`、`*bootstatuspolicy*ignoreallfailures*` 互补，封堵用 `/deletevalue` 绕过恢复禁用阻断的勒索软件链。
- **Defender 防篡改升级（monitor → block，3 条）**：`sc.exe *stop*wscsvc*`（停止 Windows 安全中心服务）、`sc.exe *delete*securityhealthservice*`（删除安全健康服务）、`taskkill.exe` 终止 Defender 遥测进程（十二次已收紧为 `*mssense.exe*`）由 monitor 升级为 block。
- **Startup 目录重定向监控（+1 registry monitor）**：原生模式 `\Registry\*\*Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders` 的值通配 `*Startup*`，一条规则同时覆盖 HKLM `Common Startup` 与 HKU `Startup` 的启动目录重定向持久化；替换已移除的 `certutil.exe *-decodehex*` 低价值 monitor。

### 15.2 零槽位覆盖提升

- **PowerShell Desktop + PowerShell 7 统一目标通配（融合释放 2 槽）**：
  - 目标通配 `p*w*sh*.exe` 同时匹配 `powershell.exe`、`pwsh.exe`、`powershell_ise.exe`；`powershell.exe` 与 `pwsh.exe` 两份 `*win32_shadowcopy*delete*` block 合并为 1 条，两份 `*set-mppreference*-disable*$true*` block 合并为 1 条（各释放 1 槽，用于上述 bcdedit 新增）。十二次进一步收紧了该通配（此前为 `p*sh*.exe`，会匹配 `photoshop.exe`/`publish.exe`）。
  - 所有既有目标为 `powershell.exe` 的 process_create block/monitor 规则（winlogon / spoolsv / services / svchost 子进程、脚本宿主/Office/浏览器启动 `-enc`、`w3wp` 子进程、PowerShell 观测点）统一改为收紧后的目标 `p*w*sh*.exe`，免费覆盖 `pwsh.exe` 与 ISE。
- **Edge/WebView2 调用方扩展**：Office/浏览器 `p*w*sh*.exe * -enc*` block 的调用方 `msedge.exe` 扩为 `msedge*.exe`，覆盖 `msedgewebview2.exe`。
- **线程创建观测目标通配（10 条不变）**：`*lsass.exe` → `*lsa*.exe`（覆盖 `lsaiso.exe`）；`*MsMpEng.exe` → `*Mp*.exe`（覆盖 `MsMpEng.exe`、`MpCmdRun.exe`、`MpDefenderCoreService.exe`）。仅作用于 `thread_create` monitor，用于行为链关联。
- **Slot 汇总**：释放 2 槽（PowerShell 融合）+ 移除 1 槽（certutil decodehex monitor），新增 2 条 bcdedit block + 1 条 Startup 重定向 monitor，总槽位保持 224；3 条 monitor 升级为 block，最终 **152 block / 72 monitor**。
- 全部相关回归：**148 passed**；`py_compile`、`git diff --check` 通过。本轮未修改驱动源码（仍为已构建签名的 1.7.1），未重新加载驱动，未与第三方产品做实测对比。

## 16. 十二次优化：修复通配误伤与浏览器句柄复制误报 + 提升检出（153 block / 71 monitor，仍为 224 条）

### 16.1 修复与误报治理

- **PowerShell 目标通配误伤修复**：原 `p*sh*.exe` 会把 `photoshop.exe`、`publish.exe` 等进程名也视为 PowerShell；其中 winlogon / spoolsv / services / svchost 子进程 block 的 value 为 `*`，存在误拦风险。现统一收紧为 `p*w*sh*.exe`：仍匹配 `powershell.exe`、`pwsh.exe`、`powershell_ise.exe`，但不再匹配 `photoshop.exe`、`publish.exe`（名中不含 `w` 或在 `w` 后无 `sh`）。单测已加入正反匹配断言。
- **Defender Sense 终止规则精确化**：`taskkill.exe *mssense.exe*` 只阻断终止 `MsSense.exe`，不再用宽泛的 `sense` 子串命中 `MySenseApp.exe`、`SenseHelper.exe` 等无关进程。
- **修复 `MsSense.exe` 小写拼写陷阱**：规则匹配大小写不敏感，`MsSense.exe` 的小写形式是 `mssense.exe`（双 `s`），不能写成 `msense.exe`；已在规则与单测中固化。
- **降低浏览器/运行时/Shell 句柄复制误报**：`msedge*.exe`、`chrome.exe`、`python*.exe`、`node.exe`、`w3wp.exe`、`installutil.exe`、`msbuild.exe`、`regasm.exe`、`regsvcs.exe`、`msiexec.exe`、`explorer.exe` 以及 `*\Temp\*` 路径调用方的“任意目标”规则改用新掩码 `INJECTION_WRITE_MASK = 0x2A`（CREATE_THREAD | VM_OPERATION | VM_WRITE），不再阻断 `DUP_HANDLE(0x40)`：浏览器沙箱 broker、Shell/运行时对自有子进程的句柄复制属于正常行为。18 个高价值目标的 `0x6A` 目标侧规则仍包含 `DUP_HANDLE`，高价值进程句柄复制仍被阻断。

### 16.2 检出提升与槽位

- **certutil 下载阻断补全**：`certutil.exe *-urlcache*-split*http*` 放宽为 `certutil.exe *-urlcache*http*`，覆盖不带 `-split` 或参数顺序不同的 `-urlcache` HTTP(S) 下载，同时不会命中 `certutil -hashfile` 等正常查询。
- **regsvr32 引号 URL 绕过补全**：`*/i:http*` 放宽为 `*/i:*http*`，覆盖 `regsvr32 /i:"https://..." scrobj.dll` 的带引号写法。
- **auditpol 清空审计策略升级为 block**：`auditpol.exe *clear*` 由 monitor 升级为 block；`/get`、`/set ... enable` 等正常管理命令不受影响。
- **sc 停止安全健康服务升级为 block**：新增 `sc.exe *stop*securityhealthservice*`，与既有 `stop windefend`、`stop wscsvc`、`delete securityhealthservice` 形成完整防篡改闭环。
- **PowerShell 跨进程注入调用方融合**：`process_access` 调用方 `powershell.exe` + `pwsh.exe` 两条 0x7A 规则融合为 `p*w*sh*.exe` 一条（同时覆盖 `powershell_ise.exe`），释放 1 槽用于上述 `sc stop securityhealthservice` block；槽位保持 224。
- 计数：`process_access` 54 block + 1 monitor（55）；`registry` 20 + 32（52）；`process_create` 79 + 21（100）；`kernel_image` 0 + 7；`thread_create` 0 + 10；合计 **153 block / 71 monitor = 224**。
- 全部相关回归：**148 passed**；本轮未修改驱动源码（仍为已构建签名的 1.7.1），未重新加载驱动，未与第三方产品做实测对比。

## 17. 十三次优化：补齐 PowerShell/WMIC 防御绕过 + net1 别名覆盖 + 槽位重分配（154 block / 70 monitor，仍为 224 条）

### 17.1 新增高置信 block（+3 process_create）

- **PowerShell 直接停用 Defender 服务**：新增 `p*w*sh*.exe *stop-service*windefend*`，封堵绕过 sc.exe/net.exe 的 `Stop-Service WinDefend` / `pwsh -Command Stop-Service -Name WinDefend -Force`。
- **PowerShell 修改 Defender 服务配置**：新增 `p*w*sh*.exe *set-service*windefend*`，覆盖 `Set-Service -Name WinDefend -StartupType Disabled` 等绕过；单测确认不会匹配 `Start-Service WinDefend`、`Get-Service WinDefend`。
- **WMIC 启动编码 PowerShell**：新增 `wmic.exe *process*call*create*p*w*sh* -enc*`，覆盖 `wmic process call create "powershell -enc ..."`、带 `-NoProfile -EncodedCommand`、以及 `pwsh -enc`；不会匹配 `wmic process call create notepad.exe`。

### 17.2 零槽位覆盖提升

- **net1.exe 别名覆盖**：3 条 `net.exe` 规则（`*stop*windefend*` block、`*user* /add*` monitor、`*localgroup*administrators* /add*` monitor）统一改为目标 `net*.exe`，一条规则同时覆盖 `net.exe` 与 `net1.exe`，关闭用 `net1 stop WinDefend` 或 `net1 user ... /add` 绕过 `net.exe` 的路径。规则值均为高置信子串，不会因 `net*.exe` 同时匹配 `netsh.exe`/`netstat.exe` 等名称而误报。

### 17.3 槽位回收（释放 3 槽，总槽位保持 224）

- **退役 2 条冗余 taskkill block**：移除 `taskkill.exe *msmpeng.exe*` 与 `taskkill.exe *securityhealthservice.exe*`。这两条目标已由 `process_access` 核心 0x7B block（含 `PROCESS_TERMINATE`，任意调用方）在内核句柄打开阶段阻断，taskkill 无法成功终止；保留的 `taskkill.exe *mssense.exe*` 仍必要，因为 `Sense*.exe` 目标侧 `0x6A` 掩码刻意不含 `TERMINATE`。
- **退役 certutil URL-cache monitor**：移除 `certutil.exe *-urlcache*` monitor；HTTP(S) `-urlcache` 下载已被 `certutil.exe *-urlcache*http*` block 覆盖，剩余非 HTTP 用法价值过低，不值一个槽。
- 计数：`process_access` 54 block + 1 monitor（55）；`registry` 20 + 32（52）；`process_create` 80 + 20（100）；`kernel_image` 0 + 7；`thread_create` 0 + 10；合计 **154 block / 70 monitor = 224**。
- 全部相关回归：**148 passed**；本轮未修改驱动源码（仍为已构建签名的 1.7.1），未重新加载驱动，未与第三方产品做实测对比。

## 18. 十四次优化：修复规则匹配缺陷与误报 + 补全服务篡改链路（160 block / 64 monitor，仍为 224 条）

### 18.1 修复的 bug 与误报（零槽位或替换）

- **`Set-Service` 阻断误伤合法修复**：原 `p*w*sh*.exe *set-service*windefend*` 会阻断 `Set-Service -Name WinDefend -StartupType Automatic`（修复 Defender 启动类型）及 `-Status Running`。现拆分为 3 条精确 block：`*set-service*windefend*disabled*`、`*set-service*disabled*windefend*`（覆盖参数倒序）与 `*set-service*windefend*stop*`（覆盖 `-Status Stopped`），不再阻断 Automatic/Running。
- **`vssadmin delete shadowstorage` 误报**：原 `*delete*shadows*` 会匹配 `vssadmin delete shadowstorage /for=C: /on=D:`（删除卷影存储关联，非删除卷影副本）。收紧为 `*delete*shadows *`（要求 `shadows` 后为空格），保留 `delete shadows /all|/for=...` 阻断。
- **`auditpol` 匹配面过宽**：`*clear*` 收紧为 `*/clear*`，仅匹配 `/clear` 开关，避免 `/restore /file:...clear...` 等无关参数误报。
- **`Set-NetFirewallProfile -Enabled False` 监控永远不命中**：旧模式 `*net.firewallprofile*...` 把 `.` 当作通配符，但驱动通配符仅支持 `*`/`?`，`.` 为字面字符，且真实 cmdlet 是连续的 `NetFirewallProfile`。修正为 `*netfirewallprofile*enabled*false*`，覆盖 Desktop PowerShell、pwsh 与 ISE（`p*w*sh*.exe`）。
- **`wevtutil cl` 别名漏检**：`*clear-log*` 仅覆盖 `wevtutil clear-log`，攻击者常用缩写 `wevtutil cl Security`。改为 `* cl*`，同时匹配 `cl` 与 `clear-log`，不匹配 `wevtutil qe` 查询。

### 18.2 新增高置信 block（+6 process_create）

- `winlogon.exe` / `services.exe` → `regsvr32.exe`：登录进程与 SCM 正常不会拉起 COM 注册宿主；补齐此前仅覆盖 cmd/powershell/script/mshta/rundll32 的子进程链缺口（`svchost.exe → regsvr32.exe` 已有）。
- `sc.exe *config*wscsvc*start*=*disabled*`、`sc.exe *config*securityhealthservice*start*=*disabled*`：封堵将安全中心/安全健康服务改为禁用的持久化防篡改路径（与既有 stop/delete block 互补）。
- `p*w*sh*.exe *set-service*windefend*stop*` 与倒序 disabled 规则见 18.1（其中 disabled 主规则替换旧宽泛规则）。

### 18.3 检出提升与槽位回收

- **IEX 别名监控（+1 monitor）**：新增 `p*w*sh*.exe *iex*`，补齐 `Invoke-Expression` 的 `iex` 别名下载执行链；仅 monitor 不阻断。
- **磁盘工具监控融合**：`diskshadow.exe *` 与 `diskpart.exe *clean*` 合并为 `disk*.exe *`（monitor），同时覆盖 `diskpart clean/create` 等更多磁盘操作，释放 1 槽。
- **IIS 子进程监控融合**：`w3wp.exe` → `powershell.exe` 与 `cmd.exe` 两条合并为 `w3wp.exe → *.exe *`（monitor），覆盖 mshta/regsvr32/rundll32/脚本宿主等全部子进程，释放 1 槽。
- **注册表路径融合（释放 2 槽）**：`HKU\*\Software\Classes\CLSID\*\*Server32` + `HKLM\SOFTWARE\Classes\*CLSID\*\*Server32` 合并为原生模式 `\Registry\*\*Classes\*CLSID\*\*Server32`（同时覆盖 HKLM/HKU/WOW6432Node）；两条防火墙注册表 monitor 合并为 `\Registry\Machine\*\*Firewall*`（同时覆盖 Policies\Microsoft\WindowsFirewall* 与 SharedAccess FirewallPolicy*）。
- **退役低价值 monitor（释放 3 槽）**：移除 `HKU\*\Software\Classes\ms*\CurVer`（较窄 COM 劫持视图，Server32 写入仍监控）、`HKLM\SOFTWARE\Policies\*\ExtensionInstallForcelist*`（浏览器策略部署噪声）、`reg.exe *microsoft\windows defender*`（与内核注册表 `HKLM\SOFTWARE\*Microsoft\Windows Defender*` monitor 冗余）。
- 计数：`process_access` 54 block + 1 monitor（55）；`registry` 20 + 28（48）；`process_create` 86 + 18（104）；`kernel_image` 0 + 7；`thread_create` 0 + 10；合计 **160 block / 64 monitor = 224**。
- 全部相关回归：**148 passed**；本轮未修改驱动源码（仍为已构建签名的 1.7.1），未重新加载驱动，未与第三方产品做实测对比。

## 19. 十五次优化：修复驱动命令行截断绕过 + 补全 URL/UNC 与脚本宿主规则（162 block / 62 monitor，仍为 224 条）

### 19.1 驱动 1.7.2 修复：process_create 260 字符命令行截断绕过

- **问题**：1.7.1 及更早的 `ApigProcessNotify` 先把 `CreateInfo->CommandLine` 拷贝进 `WCHAR commandLine[260]`，再由 `ApigFindProcessCreateRule` 用 `ApigMatchTextPattern` 做 `*`/`?` 通配匹配。`PsSetCreateProcessNotifyRoutineEx` 提供的命令行最长可达 32,767 字符；当攻击者在恶意参数前填充超过 259 字符的良性参数时，`-enc`、`--delete` 等位于截断点之后的关键字不会被看到，造成规则绕过。
- **修复**：
  - `Driver.h`：`ApigFindProcessCreateRule` 入参由 `PCWSTR CommandLine` 改为 `PCUNICODE_STRING CommandLine`。
  - `Driver.c`：新增 `ApigMatchTextPatternLength(Pattern, Text, TextChars)`，使用长度定界的 `ApigWildcardMatch` 对完整 `CommandLine->Buffer`（`CommandLine->Length / sizeof(WCHAR)` 个字符）匹配，不依赖 NUL 终止，也不受 260 字符上限影响；空命令行/空 Buffer 按 0 字符处理，模式为空仍匹配任意。
  - `Intercept.c`：`ApigProcessNotify` 直接把 `CreateInfo->CommandLine` 传入规则匹配；事件输出用的 260 字符 `commandLine` 缓冲区只在 `matchCount > 0` 后调用 `ApigCopyUnicode` 截断拷贝，未命中路径不再产生任何命令行拷贝；block/would-block 语义、事件字段与 ABI 不变。
- **边界**：事件 payload 中 `command_line` 仍是 260 字符上界（wire layout 未变），完整命令行只用于内核匹配；`CommandLine->Length` 为奇数时按 `sizeof(WCHAR)` 向下取整，不会越界读。
- **版本/签名**：`DREAMAV_APIG_DRIVER_VERSION=0x00010702`（1.7.2），客户端 `DRIVER_VERSION=0x00010702`，INF `DriverVer=12/27/2026,1.7.2.0` / `DreamAVPackageId=DreamAVApiGuard-1.7.2`；`driver/build-api-guard.ps1 -Configuration Release -RequireSign` 构建成功并通过 InfVerif/Inf2Cat、`dreamav.pfx` 签名验证，产物 `DreamAVApiGuard.sys` 41,416 字节、SHA-256 `B68C271F84EF805D94B9EB82EFC4FDCD98489692AB10F2AC0B021AFFEF41FA70`，`dreamavapiguard.cat` 2,946 字节；**未在本机安装加载**，需管理员权限重新安装驱动包后生效。

### 19.2 规则检出提升与误报/绕过修复

- **mshta URL 方案补全**：`mshta.exe *http*//*` 改为 `*://*`，覆盖 `https://`、`ftp://`、`file://` 等任意 scheme 的远程 HTA；不会匹配本地 `C:\...` 路径。新增 `mshta.exe *\\*` block，覆盖 `mshta \\server\share\evil.hta` 的 UNC 远程执行（普通本地路径仅单反斜杠，不会命中）。
- **regsvr32 `/i:` URL 与公共目录**：`*/i:*http*` 改为 `*/i:*://*`，同时覆盖带引号的 `regsvr32 /i:"https://..." scrobj.dll` 与 ftp/file 等 scheme；新增 `regsvr32.exe *\users\public\*` block，阻断从全用户可写公共目录注册 COM DLL 的高置信持久化/执行。`scrobj.dll` 与 `*\downloads\*` block 保留。
- **certutil URL cache**：`*-urlcache*http*` 改为 `*-urlcache*://*`，在保留 HTTP(S) 下载拦截的同时覆盖 ftp/file 等 scheme；`-hashfile` 等正常查询不匹配。
- **PowerShell 停用 Defender 显示名绕过**：`*stop-service*windefend*` 放宽为 `*stop-service*w*defend*`，覆盖 `Stop-Service -Name WinDefend`、`-DisplayName 'Windows Defender Antivirus Service'` 与 `'Windows Defender Firewall'`；不匹配 `Get-Service`、`Start-Service` 或 `Stop-Service Spooler`。
- **MpPreference 排除项家族**：`*add-mppreference*exclusion*` monitor 改为 `*mppreference*exclusion*`，统一覆盖 `Add-MpPreference`、`Set-MpPreference`、`Remove-MpPreference` 的 `-ExclusionPath/-ExclusionExtension/-ExclusionProcess` 等参数；仅 monitor，不阻断合法排除项管理。

### 19.3 槽位回收与合并（保持 224）

- **net 账户/管理员组添加监控融合**：`net*.exe *user* /add*` 与 `net*.exe *localgroup*administrators* /add*` 两条 monitor 合并为 `net*.exe * /add*`，同时覆盖 `net.exe` / `net1.exe` 的用户创建与本地管理员组添加，释放 1 槽；不会匹配 `netstat -ano` 等无 ` /add` 的命令。
- **退役旧 UserInitMprLogonScript monitor**：移除 `HKU\*\Environment\UserInitMprLogonScript`（相较 Scripts/User Shell Folders/Run 等启动点价值较低），释放 1 槽，用于新增的 `regsvr32.exe *\users\public\*` block。
- 计数：`process_access` 54 block + 1 monitor（55）；`registry` 20 + 27（47）；`process_create` 88 + 17（105）；`kernel_image` 0 + 7；`thread_create` 0 + 10；合计 **162 block / 62 monitor = 224**。

### 19.4 验证

- 规则包 `py_compile` 通过；`BUILTIN_SYSTEM_RULES` 计数断言 224（162 block / 62 monitor，类型分布与上表一致）。
- `tests/test_guard_kernel_api.py` 新增 1.7.2 驱动源码静态断言（完整 `CommandLine->Length / sizeof(WCHAR)` 长度匹配、`ApigMatchTextPatternLength(rule->Value, commandLine`、调用点传 `CreateInfo->CommandLine`）与第十五轮正反通配断言（mshta scheme/UNC、regsvr32 scheme/Public、certutil scheme、Stop-Service 显示名、MpPreference 排除项家族、net `/add` 融合、UserInit 退役）。
- 8 文件相关回归：**148 passed**；本轮已重新构建并签名 1.7.2 驱动，但未在本机加载验证，未与第三方产品做实测对比；检出率与误报率改善来自规则/匹配缺陷修复，未做端到端样本量化。

## 20. 十六次优化：修复正斜杠路径绕过 + UNC 远程执行与内核镜像监控融合（164 block / 60 monitor，仍为 224 条）

### 20.1 驱动 1.7.3 修复：正斜杠路径绕过（规则 `\` 单向匹配文本 `/`）

- **问题**：`ApigWildcardMatch` 的字符比较只做大小写折叠。内置大量路径规则的 `value` 使用反斜杠（如 `*\users\public\*`、`*\downloads\*`、`*\windows\temp\*`、`*\\*`），而 Win32 命令行与 image 路径允许用正斜杠书写（`mshta C:/Users/Public/evil.hta`、`regsvr32 //server/share/x.dll`）。此前这类写法不会命中反斜杠规则，构成规则绕过。
- **修复**：`Driver.c` 的 `ApigCharEqual`（`ApigWildcardMatch` 统一字符比较函数）新增单向等价：`Left == L'\\' && Right == L'/'` 返回 TRUE。规则中的 `\` 可匹配文本中的 `/`，因此进程路径、命令行、注册表路径等全部路径型规则同时覆盖正反斜杠写法；规则中的 `/` **不**匹配文本中的 `\`，开关与 URL 规则保持原语义。
- **误报治理**：由于等价是单向的，`auditpol.exe */clear*` 保持原样即可同时覆盖 `auditpol.exe /clear /y`、独立开关起始的 `/clear /y`，且不会命中 `auditpol /restore /file:C:\clear-backup.csv`（路径中 `clear` 前是 `\`，不是规则要求的 `/`）；`*://*`、`*?i:*://*`、`*urlcache*://*`、`net*.exe * /add*` 等带 `/` 的规则同样不会因路径反斜杠产生新误报。
- **版本/签名**：`DREAMAV_APIG_DRIVER_VERSION=0x00010703`（1.7.3），客户端 `DRIVER_VERSION=0x00010703`，INF `DriverVer=12/27/2026,1.7.3.0` / `DreamAVPackageId=DreamAVApiGuard-1.7.3`；`driver/build-api-guard.ps1 -Configuration Release -RequireSign` 构建成功并通过 InfVerif/Inf2Cat、`dreamav.pfx` 签名验证，产物 `DreamAVApiGuard.sys` 41,416 字节、SHA-256 `9A74BE406E4FB0F4D4DFE19C2A6BB3F99493F9CB620141C85F411F3E6CBEEA3F`，`dreamavapiguard.cat` 2,946 字节；**未在本机安装加载**，需管理员权限重新安装驱动包后生效。

### 20.2 新增高置信 block（+2 process_create）

- `regsvr32.exe *\\*`：远程 UNC/WebDAV COM DLL 注册（`regsvr32 \\server\share\x.dll`）；普通本地路径仅单反斜杠不受影响，1.7.3 下 `//server/share/x.dll` 同样命中。
- `rundll32.exe *\\*`：远程 UNC/WebDAV DLL 执行（`rundll32 \\server\share\x.dll,Entry`）。
- **零槽位覆盖提升**：`regsvr32 /i:` 规则由 `*/i:*://*` 改为 `*?i:*://*`，同时覆盖 `/i:` 与 `-i:` 前缀；`certutil` URL cache 规则由 `*-urlcache*://*` 改为 `*urlcache*://*`，同时覆盖 `-urlcache` 与 `/urlcache`；`net*.exe` 停用 Defender 规则由 `*stop*windefend*` 改为 `*stop*w*defend*`，同时覆盖服务名与显示名（`net stop "Windows Defender Antivirus Service"`）；`HKLM\...\CurrentVersion\Winlogon` 注册表 monitor 增加尾部 `*`，从仅监控 Winlogon 键本身扩展为同时覆盖 `Notify` 等子键（原精确目标漏掉子键写入）。

### 20.3 槽位回收：kernel_image 同路径类别融合（7 → 5，释放 2 槽）

- `*\Users\Public\*` 原有 `kernel` 与 `user` 两条同目标规则，融合为 `value=""` 单条（空值匹配任意 image kind，覆盖 kernel+user），行为不减并释放 1 槽。
- `*\Downloads\*` 同样将 `kernel`/`user` 成对规则融合为 `value=""` 单条，释放 1 槽。
- `*\Temp\*`（kernel）、`*\AppData\*`（kernel）、`*\Windows\Temp\*`（user）保持原粒度，避免 AppData/Temp 用户态 DLL 加载带来无谓事件噪声。
- 计数：`process_access` 54 block + 1 monitor（55）；`registry` 20 + 27（47）；`process_create` 90 + 17（107）；`kernel_image` 0 + 5（5）；`thread_create` 0 + 10（10）；合计 **164 block / 60 monitor = 224**。

### 20.4 验证

- 规则包计数校验：224 条，164 block / 60 monitor，类型分布与上表一致；`py_compile` 通过。
- `tests/test_guard_kernel_api.py` 新增第十六轮正反断言（正斜杠路径单向匹配、规则 `/` 不匹配路径 `\`、UNC block、auditpol `/clear` 不误伤路径中的 `clear`、`-i:`/`/urlcache`/net 显示名、Winlogon 子键、kernel_image 融合计数 5），并将 `_wc` 测试代理改为与驱动一致的动态规划通配实现。
- `tests/test_kernel_api_guard.py` 更新 1.7.3 版本断言并新增 `ApigCharEqual` 分隔符等价源码静态断言。
- 8 文件相关回归：**148 passed**；本轮已重新构建并签名 1.7.3 驱动，但未在本机加载验证，未与第三方产品做实测对比；检出率与误报率改善来自规则与匹配缺陷修复，未做端到端样本量化。
## 21. 十七次优化：规则池扩容至 512 + 新增 47 条规则（271 条：197 block / 74 monitor）

### 21.1 驱动 1.8.0 规则池扩容

- `DREAMAV_APIG_MAX_RULES` 256 → **512**，`DREAMAV_APIG_RESERVED_RULES=32`，`DREAMAV_APIG_MAX_OWNER_RULES=480`；任一租户单次 `SET_RULES` 同时受“本租户 ≤ 480”与“两租户总数 ≤ 512”约束，任一租户先写满 480 条也至少为另一租户保留 32 槽，池满仍返回 `STATUS_INSUFFICIENT_RESOURCES` 且不驱逐对方规则。
- `SET_RULES`/`GET_RULES` 结构随 512 行规则表扩为 **675,848 字节**（8 + 512×1320），驱动 `C_ASSERT` 与 Python `_STRUCT_SIZES` 同步；`DREAMAV_APIG_DRIVER_VERSION=0x00010800`（1.8.0），客户端 `DRIVER_VERSION_TEXT="1.8.0"`，`MAX_RULES=512`、`RESERVED_RULES=32`、`MAX_OWNER_RULES=480`。
- 性能：`_ioctl` 新增可选 `input_size`，`set_rules` 按实际规则数仅发送 `8 + N×1320` 字节前缀（驱动前缀校验语义原已支持），不再每次上传完整 512 行结构；内核规则仍按 owner/type 索引匹配，热路径只扫描当前租户当前类型。
- 兼容性守卫：主程序 `kernel_api_guard.start()` 与合作伙伴 `api_guard.status`/`tenant_check` 均校验 `max_owners>=2` 且 `max_rules>=512`；旧 1.7.x 256 槽驱动以 `driver_version_conflict` / `driver_version_rule_capacity_too_small` 拒绝，避免新旧 wire 尺寸错配。
- 状态/目录：`version` 返回 `max_rules=512` 与 `max_owner_rules=480`/`reserved_rules=32`；主程序 `kernel_api_guard.status()` 同步暴露 `max_rules/max_owner_rules/reserved_rules`；合作伙伴目录后端升级为 1.8.0。

### 21.2 新增规则（+33 block / +14 monitor）

- **process_access（+1 block，55 block / 1 monitor）**：新增 `MsSense.exe` 核心全掩码 block（0x7B，任何调用方终止/注入/复制句柄/读内存均被剥离；正常查询权限不受影响）。
- **registry（+6 block，26 block / 27 monitor）**：
  - HKLM 机器级协议/文件处理器劫持阻断：`HKLM\SOFTWARE\Classes\exefile\Shell\*\command`、`ms-msdt\Shell\Open\Command`、`search-ms\Shell\Open\Command`、`Folder\Shell\Open\Command`。
  - 安全基线降级阻断：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` 的 `EnableLUA` 值写入（关闭 UAC）、`HKLM\SYSTEM\CurrentControlSet\Control\Lsa` 的 `RunAsPPL*` 值写入（关闭 LSA 保护）。
- **process_create（+26 block / +7 monitor，116 block / 24 monitor）**：
  - 服务篡改 block：防火墙 `mpssvc`（`sc stop/delete/config ... disabled`、`net stop mpssvc`、PowerShell `Stop-Service` 与两种参数顺序的 `Set-Service ... Disabled`、`Stop-Service/set-service ... firewall` 显示名）、Defender for Endpoint `Sense`（`sc stop/config ... disabled`、`net stop sense`、PowerShell stop/set-service）、安全中心 `wscsvc`（`net stop wscsvc`、PowerShell stop/set-service；已有 `sc` 规则不变）。
  - 终止辅助安全进程 block：`taskkill.exe *senseir.exe*`、`taskkill.exe *nissrv.exe*`。
  - WMIC 远程/无文件执行 block：`wmic process call create` 启动 `mshta`、`rundll32`、`regsvr32`、`*script.exe`（已有编码 PowerShell block 保留）。
  - 零槽修复：3 条 PowerShell `Set-Service` Defender 规则由 `windefend` 放宽为 `w*defend*`，与 `Stop-Service` 注释一致地同时覆盖显示名 “Windows Defender / Windows Defender Firewall”。
  - monitor 新增：`wmic.exe *process*call*create*`、`schtasks.exe * /create*`、`certutil.exe *://*`、`bitsadmin.exe *transfer*`、`p*w*sh*.exe *windowstyle hidden*` / `*downloadstring*` / `*downloadfile*`。
- **kernel_image（+1 monitor，0 block / 6 monitor）**：新增 `*\ProgramData\*`、`value="kernel"`，仅监控从共享 ProgramData 目录加载的内核驱动（不监控用户 DLL，避免包管理器噪声）。
- **thread_create（+6 monitor，0 block / 16 monitor）**：新增 `*Sense*.exe`、`*SecurityHealthService.exe`、`*smartscreen.exe`、`*LogonUI.exe`、`*Consent.exe`、`*dwm.exe` 远程线程创建观测。

### 21.3 验证

- 规则计数：271 条，197 block / 74 monitor，类型分布 56/53/140/6/16；规范化 271 条签名唯一，block 仍全部位于同类型 monitor 之前；`py_compile` 通过。
- 测试：`tests/test_kernel_api_guard.py` 更新 1.8.0 版本/675,848 字节 ABI/512 容量与配额断言，并新增旧 256 槽驱动拒绝、`set_rules` 480 条上限正常化断言；`tests/test_guard_kernel_api.py` 新增 `test_service_rejects_old_256_slot_driver`、`test_round17_capacity_and_new_rules`（全部新增规则、显示名覆盖与容量计算）；`tests/test_kernel_api_guard_live.py` 容量场景改为 512 池/480 租户上限/32 保留（本轮未实机加载）。
- 8 文件相关回归：**150 passed**。
- 驱动签名构建：`driver/build-api-guard.ps1 -Configuration Release -RequireSign` 通过，InfVerif/Inf2Cat 无错误；`DreamAVApiGuard.sys` 41,416 字节、SHA-256 `576D3AFCF7AF709821AB7DD071A83445F6E3406E63E7BDEE8ED4FA5629F4B1E2`，`dreamavapiguard.cat` 2,946 字节；**未在本机安装加载**，需管理员用 1.8.0 包升级驱动后生效。未与第三方产品实测对比，未做端到端样本量化。

## 22. 十八次优化：驱动 1.8.1 重叠拷贝修复 + 新增 48 条高置信规则（319 条：233 block / 86 monitor）

### 22.1 驱动 1.8.1 修复

- `ApigSetRules` / `ApigClearRules` 在按租户压缩规则表时，`writeIndex` 可能小于 `index`，源/目标区间重叠；原实现调用语义上要求非重叠的 `RtlCopyMemory`。1.8.1 改为显式声明重叠语义的 `RtlMoveMemory`（两处），避免依赖具体 memcpy 实现的前向拷贝行为。
- `Protocol.h` 顶部注释修正：系统内置规则数 268 → 271 → 当前 319（仅注释）；`DREAMAV_APIG_DRIVER_VERSION=0x00010801u`（1.8.1），wire layout 与 1.8.0 完全一致，`MAX_RULES=512`/`MAX_OWNER_RULES=480`/`RESERVED_RULES=32` 与 675,848 字节 ABI 不变。INF `DriverVer=12/27/2026,1.8.1.0`、包标记 `DreamAVApiGuard-1.8.1`；客户端 `DRIVER_VERSION_TEXT="1.8.1"`；合作目录后端标签同步 1.8.1（最低兼容仍为满足 `max_owners>=2 && max_rules>=512` 的 1.8.0+）。

### 22.2 新增规则（+36 block / +12 monitor，共 +48 条）

- **process_access（+1 block，56 block / 1 monitor）**：新增 `Sense*.exe` 核心 `PROCESS_STRIP_MASK=0x7B` block（按 basename 匹配 `SenseIR/SenseCncProxy/SenseNdr/SenseSamples` 等助手进程；不匹配 `MsSense.exe`，后者已有独立规则）。
- **registry（+7 block / +3 monitor，33 block / 30 monitor）**：
  - block：`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` 值 `Shell` 写入（登录 Shell 劫持）；`HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest` 值 `UseLogonCredential` 写入（强制 LSASS 明文凭据）；5 个系统可执行文件类命令处理器劫持：`HKLM\SOFTWARE\Classes\{batfile,cmdfile,comfile,piffile,scrfile}\Shell\Open\command`。
  - monitor：原生融合模式 `\Registry\*\*Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`（一次覆盖机器与所有已加载用户 Hive 的组策略/恶意锁定键）；`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts*`（隐藏账户）；`HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments*`（打印机驱动持久化）。
- **process_create（+28 block / +2 monitor，144 block / 26 monitor）**：
  - 服务篡改 block：`sc.exe` 将 `windefend/wscsvc/mpssvc/sense/securityhealthservice` 设为 `start= demand`（5 条）；`sc.exe *delete*wscsvc*`、`*delete*sense*`（2 条）；PowerShell `Set-Service ... -StartupType Manual` 覆盖 `w*defend*/mpssvc/firewall/wscsvc/sense` 两种参数顺序（10 条）。
  - Defender 偏好 block：`Set-MpPreference -Disable... 1` 与 `-Disable... true`（2 条，均不匹配 `0/$false/False`）；`Add/Set-MpPreference ... Exclusion...` 指向 `Users\Public`、`Downloads`、`AppData`、`Temp` 的 4 条路径限定阻断（`Program Files` 等 IT 排除路径不匹配）。
  - 计划任务篡改 block：`schtasks.exe` 对包含 `Windows Defender` 的任务执行 `/Change ... /Disable`、`/Disable`、`/Delete`（3 条）。
  - 脚本加载 block：`rundll32.exe *vbscript:*`；`mshta.exe *\appdata\*`。
  - monitor：`netsh.exe *advfirewall*reset*`、`netsh.exe *firewall*opmode*disable*`（补齐重置与旧语法关闭防火墙）。
- **kernel_image（+2 monitor，0 block / 8 monitor）**：`*\Users\*` value `kernel`、`*\Recycle.Bin\*` value `kernel`，仅观测从任意用户配置目录或回收站加载的内核驱动，不匹配用户态 DLL。
- **thread_create（+5 monitor，0 block / 21 monitor）**：新增 `*explorer.exe`、`*spoolsv.exe`、`*wmiprvse.exe`、`*SearchIndexer.exe`、`*SgrmBroker.exe` 跨进程远程线程观测。

### 22.3 验证

- 规则计数：319 条（233 block / 86 monitor），类型分布 57/63/170/8/21；规范化签名唯一，block 均在同类型 monitor 之前；系统常驻占 319 槽，合作租户剩余 193 槽（仍高于 32 槽硬保留与 480 单租户上限约束）。`py_compile` 通过。
- 测试：`tests/test_guard_kernel_api.py` 新增 `test_round18_high_confidence_rules_and_false_positive_guards`，校验全部新增规则及 false-positive 守卫（`Set-MpPreference -Disable... $false/0/False`、`Set-Service ... Automatic`、`Program Files` 排除路径不命中）；更新精确计数与版本断言；`tests/test_kernel_api_guard.py` 检验 `DRIVER_VERSION=0x00010801` 与两处 `RtlMoveMemory` 压缩。8 文件相关回归 **151 passed**。
- 驱动签名构建：`driver/build-api-guard.ps1 -Configuration Release -RequireSign` 通过，InfVerif/Inf2Cat 无错误；`DreamAVApiGuard.sys` 41,416 字节、SHA-256 `33E1A453ED8F135426D60728A5A01389BE43B11DBA7A9A3ECD103B22D9283FAD`，`dreamavapiguard.cat` 2,946 字节、SHA-256 `45570EEB5D5034F1A0776DFBA190D0DBCB3E26D425A13E8319170D28AD026436`；**未在本机安装加载**。实机加载需管理员 + testsigning 环境；本轮未与第三方产品实测对比，未做端到端样本量化。

## 23. 十九次优化：新增 10 条 AMSI/ETW 绕过阻断规则 + 驱动进程事件环覆盖最旧（329 条：243 block / 86 monitor）

### 23.1 新增规则（+10 block）

- **process_create（PowerShell `p*w*sh*.exe`，144 → 154 block）**：`*amsiinitfailed*`、`*amsiutils*getfield*`、`*amsiutils*setvalue*`、`*amsiscanbuffer*virtualprotect*`、`*amsiscanbuffer*writeprocessmemory*`、`*amsi.dll*virtualprotect*`、`*complus_etwenabled=0*`、`*amsi bypass*`、`*amsi-bypass*`、`*amsi_bypass*`。与 API 行为链 `amsi_evasion_abuse` 同源，但在进程创建回调阶段即阻断，覆盖 fileless AMSI/ETW 绕过；规则全部为窄技术 token，`Get-Process`、`-ExecutionPolicy Bypass -File amsi_audit.ps1`、`COMPlus_ETWEnabled=1 && echo 0` 及无补丁动作的 `AmsiScanBuffer` 文本均不命中（`test_round18_high_confidence_rules_and_false_positive_guards` 已加入正反例断言）。

### 23.2 驱动队列与桥接修复

- **`driver/DreamAVKernel/Queue.c`**：`DreamAVProcessQueuePush` 在 128 条进程命令环满时由“丢弃新事件”改为“推进 head 覆盖最旧事件并累计 dropped”，避免攻击者用大量空进程刷满队列后真实恶意行为事件被静默丢弃；保持 4136 字节 wire 结构、IOCTL 与锁外字符串拷贝的 IRQL 安全修复不变。
- **`dreamav/guard/kernel_bridge.py`**：`action=blocked` 的进程现在在 `_handle_process_event` 中直接发布 `kernel_blocked` 并返回，不再进入安装器检测/拓扑跟踪。修复了被阻断的安装器可能进入 `_installers` 留下过期跟踪、以及安装决策为 ignore 时被阻断事件漏审计的问题；新增 `tests/test_kernel_bridge_blocked_fix.py` 覆盖。

### 23.3 验证

- 规则计数：329 条（243 block / 86 monitor），类型分布 57/63/180/8/21；规范化签名唯一，block 位于同类型 monitor 之前；系统常驻 329 槽，合作租户剩余 183 槽（仍高于 32 槽硬保留与 480 单租户上限）；`apiguard_rulepack.py` / `kernel_api_guard.py` 注释与测试计数同步。
- 测试：`py_compile` 通过；内核规则/桥接/合作租户 9 文件回归 **520 passed**（含 `tests/test_guard_kernel_api.py` 17 passed、新增 `tests/test_kernel_bridge_blocked_fix.py` 1 passed）。
- 驱动构建：`driver/build.ps1 -Configuration Release -SkipSign` staging 输出通过（InfVerif/Inf2Cat 无错误，`DreamAVKernel.sys` 60,928 字节，SHA-256 `7CA885BAC208CEA1F120A9F418831ABB614C6C840B1AC308EBFFB6EA529D1991`，未签名、未加载替换当前运行驱动）。
## 24. 二十次优化：新增 6 条白名单转储工具 LSASS 阻断规则（335 条：249 block / 86 monitor）

### 24.1 新增规则（+6 block，process_create 154 → 160 block）

针对博客中“用带签名的 LOLBin/minidumper 绕过白名单转储 LSASS”的链路，在 `_PROCESS_CREATE_BLOCK` 追加窄规则（均要求命令行同时出现 lsass，避免正常崩溃转储误报）：

- `*minidumper*.exe` + `*lsass*`
- `*minidump64*.exe` + `*lsass*`
- `*createdump*.exe` + `*lsass*`
- `*sqldumper*.exe` + `*lsass*`
- `*procdump*.exe` + `*lsass*`
- `*rundll32*.exe` + `*comsvcs*lsass*`

边界：当工具只用数字 PID 而不在命令行写 lsass 时，规则不会命中；此时仍由 `process_access` 对 `lsass.exe` 的 `0x7B` 掩码（含 `PROCESS_VM_READ=0x10`）在驱动对象回调中剥离读取权限，`MiniDumpWriteDump` 无法取得可读句柄而失败。两条路径互补，覆盖命令行可识别与纯 PID 调用两类情况。

### 24.2 同步的 WESP 与 R3 防护

- `dreamav/wesp/defense.py` 的 `CREDENTIAL_DUMP_RE` 扩展匹配 minidumper/minidump64/minidump/createdump/sqldumper/werfault 以及 dbgcore/dbghelp MiniDumpWriteDump；新增 `NATIVE_BLOCK_RULES` 4 条（minidumper/minidump64/createdump/sqldumper + lsass）。
- 新增 MagicDot 路径伪装检测与安全进程令牌查询句柄检测；详见 `docs/TOKEN_MAGICDOT_DEFENSE.md`。

### 24.3 验证

- 规则计数：335 条（249 block / 86 monitor），类型分布 57/63/186/8/21；系统常驻 335 槽，合作租户剩余 177 槽。
- 测试：`tests/test_guard_kernel_api.py` 17 passed；`tests/test_wesp_defense.py`、`tests/test_magicdot_token_guard.py`、`tests/test_guard_self_protection.py` 合计 153 passed。
- 未改驱动二进制、未重新加载驱动；本轮未执行真实恶意样本或真实 LSASS 转储验证。
