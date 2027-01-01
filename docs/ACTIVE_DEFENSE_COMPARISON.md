# 商业主动防御拆解：火绒 6.0 与冰盾 5.4（本机只读分析）

> 目的：看两家商业 HIPS 的**主动防御到底怎么搭**，给 DreamAV 的 R3/R0 设计做对照。
> 方法：只读静态分析 + 服务/驱动配置枚举（`tools/probe_active_defense.py`）。**没有**
> 读取或导出它们的规则库内容（`rules.dat` / `user_rules.dat` / `kernel_rules.dat` /
> iDefender.db 等一律没读），**没有**尝试绕过自保护，**没有**修改任何配置/服务/注册表。
> 未提权（当前会话非管理员），因此 `fltmc`、进程句柄探测等需要管理员的操作没有做。

---

## 1. 本机安装事实

| 产品 | 版本 | 位置 | 当前状态 |
|---|---|---|---|
| 火绒安全软件 | 6.0.13.3 | `C:\Program Files\Huorong\Sysdiag` | 运行中（HipsDaemon / HipsTray / wsctrlsvc + 4 个驱动） |
| 冰盾主动防御系统 | 5.4.1.0 | `D:\Program Files\iDefender` | **当前未运行**（文件/驱动/规则都在，无服务实例、无进程） |

两家的内核驱动都带 **Microsoft WHQL / Hardware Compatibility Publisher** 签名（正式
分发版本，不是测试签名）：

```text
sysdiag.sys        CN=Microsoft Windows Hardware Compatibility Publisher
iMonitor64.sys     CN=Microsoft Windows Hardware Compatibility Publisher
hrelam.sys         CN=Microsoft Windows Early Launch Anti-malware Publisher（ELAM 专用证书）
```

---

## 2. 火绒：内核驱动分工 + 用户态编排

### 2.1 内核组件（实测服务/导入表）

| 驱动 | 类型/启动 | 关键导入（实测） | 作用推断 |
|---|---|---|---|
| `sysdiag.sys` | 内核驱动 System(1) | `FltRegisterFilter/FltStartFiltering`、`PsSetCreateThreadNotifyRoutine`、`PsSetLoadImageNotifyRoutine`、`CmRegisterCallback`、`IoCreateDevice/DeviceIoControl` | **主动防御核心**：minifilter（注册高度 **324600**，activity monitor 段）+ 线程/映像加载回调 + 注册表回调 + 用户态控制通道 |
| `hrdevmon.sys` | System(1) **Boot(0)** | `ZwOpenKey/ZwEnumerateKey/ZwSetValueKey`、`IoCreateDevice` | 引导期设备/注册表监控，早于大多数第三方驱动加载 |
| `hrelam.sys` | 文件存在，**当前无服务注册/未加载** | 无导入（ELAM 结构） | **ELAM 驱动**（早启动反恶意软件，Microsoft ELAM 证书签名）。本次启动未见加载实例，属随包组件/可能按需启用，不能宣称“正在做引导期拦截” |
| `hrfwdrv.sys` | 文件存在，服务未枚举到 | `PsSetLoadImageNotifyRoutine`、`IoCreateDevice` | 防火墙/映像加载监控的辅助驱动（版本差异下可能未注册） |
| `hrndis6.sys` | 内核驱动 System(1) | NDIS 协议/过滤相关（54 个导入） | **NDIS 6 轻量过滤**：网络流量层拦截 |
| `hrwfpdrv.sys` | 内核驱动 Auto(2) | `FwpmEngineOpen/FwpmFilterAdd/FwpmSubLayerAdd/FwpsCalloutRegister` | **WFP callout**：Windows 过滤平台里的网络拦截与重定向 |

minifilter 高度实测：`sysdiag = 324600`（对比：Windows Defender `WdFilter = 328010`、
Microsoft WESP `wesp = 329500`、360 `360FsFlt = 382300`）。这个高度属于
“activity monitor”段：能看到大多数文件操作，但排在反病毒/加密之上。

### 2.2 用户态与服务

| 组件 | 说明 |
|---|---|
| `HipsDaemon.exe`（服务，SYSTEM） | 445 个导入、`DeviceIoControl` 与驱动通信；字符串里出现 `altitude/fltmgr/wfp/elam/amsi/ppl/etw/hips/kernel/wsc/apc/CreateRemoteThread` → **编排 + 脚本/注入/漏洞利用检测**的迹象（AMSI/PPL 相关字符串，但本机未注册 AMSI Provider COM，见 §4） |
| `HipsTray.exe` / `HipsMain.exe` | UI/托盘，弹窗询问走这里 |
| `wsctrlsvc.exe`（HRWSCCtrl） | 注册为 Windows 安全中心（WSC）安全产品，向系统上报状态 |
| `HRInstMonitor.exe` | 安装监控（安装器行为观察，独立服务） |
| `HrASDaemon.exe` | 应用商店服务（与主动防御无关） |

### 2.3 自我保护：显式保护清单

`HKLM\SYSTEM\CurrentControlSet\Services\sysdiag\config` 里直接存了：

- `ProtectKeys`：一串受保护的注册表路径（自己的软件键、卸载键、Run 键、HipsDaemon /
  hrfwdrv / hrwfpdrv / hrdevmon / hrelam 服务键）；
- `ProtectDirs`：受保护目录/文件（`Program Files\Huorong`、`ProgramData\Huorong`、
  `sysdiag.sys`、`hrwfpdrv.sys`、`hrelam.sys`、`hrndis*.sys`、`dtrampo.dll` 等）。

这是**声明式自保护清单**：驱动在文件/注册表回调里按清单拒绝写入/删除（非管理员
不可验证拒绝行为，但清单本身是硬证据），同时把“自己的服务键”列为保护对象，
避免被 `sc delete`。

### 2.4 小结

火绒 = **多层内核驱动 + 单一常驻 daemon 编排 + 声明式自保护 + WSC 注册**：
文件（minifilter 324600）、注册表（CmRegisterCallback）、进程/线程/映像（Ps* notify）、
网络（NDIS filter + WFP callout）、引导期（ELAM 组件）全覆盖；用户态负责规则、
询问、日志和升级。

---

## 3. 冰盾：一个驱动全包 + 插件化用户态 + 规则分层

### 3.1 内核组件（`iMonitor.sys` / `iMonitor64.sys`）

导入表比火绒的 sysdiag 更“全家桶”（实测）：

```text
minifilter        FltRegisterFilter / FltStartFiltering / FltCreateFile / FltClose
object_callbacks  ObRegisterCallbacks / ObUnregisterCallbacks（进程/线程句柄保护！）
                  PsSetCreateProcessNotifyRoutineEx / PsSetCreateThreadNotifyRoutine
                  PsSetLoadImageNotifyRoutine
registry          CmRegisterCallbackEx / CmSetCallback / CmUnregisterCallback
WFP               FwpsCalloutRegister / FwpmEngineOpen / FwpmFilterAdd
                  FwpmSubLayerAdd / FwpmProviderAdd
memory/self       PsLookupProcessByProcessId（跨进程操作）
```

也就是说：**文件、进程/线程、句柄、注册表、网络全部在一个内核驱动里**，通过
`IoCreateDevice` 与用户态通信。字符串里还有 `protectedprocess / pp / etwti /
sandbox / injection / apc / hook` 之类线索（推断：对受保护进程、ETW-TI、注入行为
有专门处理，但未逐函数验证）。

### 3.2 用户态：插件 + 规则分层

服务日志显示插件式加载：

```text
services\Elevation.dll     提权/提权请求处理
services\Communication.dll 通信
services\DataCenter.dll    数据面（规则/缓存）
services\Defender.dll      防御主逻辑
plugins\Updater.dll        更新
plugins\ClientInfo.dll     客户端信息
```

数据目录（**未读取内容**）：`rules.dat`、`kernel_rules.dat`（下发内核的规则）、
`user_rules.dat`、`trust_manager_rules.dat`、`user_confirm_rules.dat`、
`EnhanceDefenseIgnore.dat`、`GlobalTrustedModules.dat`、`iDefender.db`（SQLite）、
`imonitor_cache.dat`、`workspaces/`。这是典型的 **规则分层**：内核规则（快路径、
无弹窗）/ 用户规则 / 用户确认 / 信任管理分开存，便于“静默拦截 + 询问 + 信任”三种
处置并存。

### 3.3 当前状态与限制

- 本次启动**没有 iDefender 服务/进程**（`Get-CimInstance Win32_Service`、
  `HKLM\...\Services` 中都找不到 ImagePath 指向 `iDefender` 的项），因此
  minifilter 高度/实际拦截行为无法从运行态验证；驱动 PE 与规则文件仍在。
- `iMonitor.sys`/`iMonitor64.sys` 是 WHQL 签名，说明它曾经正式安装过。

---

## 4. 对照 DreamAV：有什么、缺什么

| 能力 | 火绒 | 冰盾 | DreamAV 现状 |
|---|---|---|---|
| 文件拦截（minifilter） | ✅ sysdiag 324600 | ✅ iMonitor | ❌ 无自有 minifilter；R3 用 RDCW 事后监控；WESP（微软 wesp.sys，329500）只做**部分事件消费** |
| 注册表回调 | ✅ CmRegisterCallback | ✅ CmRegisterCallbackEx | ❌ 无内核回调；R3 轮询 `RegNotifyChangeKeyValue` |
| 进程/线程/映像回调 | ✅ Ps* notify | ✅ Ps* notify + Ob callbacks | ❌ 内核回调；R3 psutil 轮询 + ETW 消费者 |
| 句柄保护/自保护 | ✅ 保护清单 + 驱动拒绝 | ✅ ObRegisterCallbacks + 自保护 | ⚠️ R3 自保护（进程/文件/注册表 ACL 检查 + 恢复），无内核级拒绝 |
| 网络拦截 | ✅ NDIS + WFP callout | ✅ WFP callout | ⚠️ WFP **规则后端**（Windows 防火墙规则），不是 callout；ETW 网络关联 |
| 引导期（ELAM） | 有 ELAM 签名驱动（本次未加载） | ❌ 未发现 | ❌ 无法做（需 Microsoft ELAM 证书） |
| 用户确认/信任 | ✅ 弹窗 + 规则 | ✅ user_confirm + trust_manager 分层 | ✅ `prompts` + 规则 + trust store + 决策记忆（我们已有同类设计） |
| 安装监控 | ✅ HRInstMonitor | ✅ Elevation 插件 | ⚠️ 有自启动/服务/任务监控，但没有“安装会话”关联视图 |
| WSC 注册 | ✅ wsctrlsvc | 未验证 | ✅（GUI 有安全中心状态集成） |

---

## 5. 对 DreamAV 的可落地改进（按可行性）

### P0（R3 就能做，不改内核）

1. **声明式自保护清单**（学火绒 `ProtectDirs/ProtectKeys`）
   在 guard 配置里加 `self_protection.protect_dirs / protect_keys` 列表，驱动
   （R3）周期性校验哈希/ACL，发现改动 → 事件 + 自动恢复（复用 `FileProtectionManager`
   vault 与 `restore`），并把我们的服务键/安装目录/Run 键写进默认清单。
2. **规则分层**（学冰盾 kernel/user/confirm/trust 四层）
   现有 rules + prompts + trust 已具备雏形：给每条规则加 `layer`（silent/prompt/
   trust）与默认处置，避免“所有命中都弹窗”；用户确认结果写回 `decisions.json`
   （我们已有 remember）。
3. **安装会话关联**（学 HRInstMonitor / Elevation）
   把 file/registry/autostart/service 事件按“父进程 + 时间窗（如 90s）”聚合成
   **一个 installation 事件**，在 GUI 时间线里作为树展示；我们已有 `timeline.py`
   的 SQLite + 进程树，主要补聚合规则与展示，不动检测逻辑。

### P1（需要和微软通道/签名配合）

4. **深挖 WESP**：`wesp.sys` 已在运行（Boot，minifilter 329500），它是微软给第三方
   安全厂商的**官方内核通道**。我们目前 `espclient` 只解析部分 schema、
   `can_subscribe=false`（缺 wesp.h/SDK 与合作伙伴签名）。拿到 SDK/签名后，
   文件/进程/网络事件可以从“轮询”升级为“订阅”，这是最接近商业 HIPS 的合法路径。
5. **ETW-TI**：官方访问需要 PPL 签名（微软的“反恶意软件保护轻量级驱动”资质），个人/小店
   拿不到。2026-12-13 已用 DreamAVKernel 的 self-PPL patch + sidecar 打通实验性
   订阅（真机 342 条 TI 事件），Guard 可选告警源；它不是官方授权，不能对外宣称
   “已获得 Microsoft ETW-TI/PPL”。正式产品仍应走微软签名或 WESP。

### P2（明确不做/做不了）

6. **自有 minifilter / Ob callbacks / WFP callout**：需要 WHQL/attestation 签名的
   内核驱动。两家都是 Microsoft Hardware Compatibility Publisher 签名；我们的测试
   签名驱动不能分发（会触发驱动签名强制/蓝屏风险）。现有方案：WFP 规则后端 +
   R3 监控，文档里继续明确标注“不是 callout”。
7. **ELAM**：需要 Microsoft ELAM 证书（火绒的 hrelam.sys 就是），无法自签。

---

## 6. 复现

```powershell
# 只读盘点：驱动能力、minifilter 高度、ELAM 签名、用户态服务（非管理员可跑）
.venv\Scripts\python.exe tools\probe_active_defense.py `
    --match "huorong|hips|idefender|imonitor" `
    --driver-file "C:\Windows\System32\drivers\hrelam.sys" `
    --driver-file "C:\Windows\System32\drivers\hrfwdrv.sys" `
    --driver-file "D:\Program Files\iDefender\iMonitor64.sys" `
    --out artifacts/packtest/hips_products.json

# 全量第三方驱动能力清单（噪声大，用于筛选）
.venv\Scripts\python.exe tools\probe_active_defense.py --out artifacts/packtest/active_defense_inventory.json
```

产物：`artifacts/packtest/hips_products.json`、`artifacts/packtest/active_defense_inventory.json`。

---

## 7. 证据与复查注意

- 驱动能力来自 **PE 导入表**（精确 API 名，含 WFP 的 `xxx0` 版本化导出）；
  字符串命中只作辅助，不当结论。
- `hrelam.sys` 有 ELAM 签名但**当前未注册服务/未加载**，所以本文不宣称火绒正在做
  引导期拦截；只在“组件存在”层面记录。
- 冰盾当前未运行：它的驱动能力是静态证据，运行态行为（弹窗、拦截）未观察。
- 没有读取任何规则库内容、没有尝试关闭/绕过两家自保护、没有修改系统配置。

---

## 8. 已落地：三项 P0 改进（R3 层，2026-12-11）

参照上面的对比，三项 P0 已实现并有测试（**仍是 R3，没有内核拦截**）：

| 改进 | 参照对象 | 实现 | 真实边界 |
|---|---|---|---|
| 声明式自保护清单 | 火绒 `ProtectKeys/ProtectDirs` | `dreamav/guard/selfprotect.py`：`self_protection` 支持布尔或 `{enabled, protect_dirs, protect_keys, interval}`；默认覆盖程序目录顶层 exe/dll、数据目录、DreamAV 服务键、HKLM/HKCU Run 值；基线持久化到 `data/guard/self_protection.json`，watchdog 周期校验（默认 30s） | 只能**周期发现 + 事后恢复**，不能删除前拦截；恢复需 `mode=protect` + `hardening=restore` + vault 备份三重条件；注册表只告警不自动回滚；目录递归上限 1024 条 |
| 规则分层 silent/prompt/trust | 冰盾 kernel/user/confirm/trust 分层 | `dreamav/guard/rules.py`：规则可选 `layer`，旧规则按内置严重度推断（high/critical→silent，其余→prompt）；rule pack 导入导出/搜索保留 layer；`core.py` 按 layer 决定是否走 PromptManager | `prompt` 只在 `ask=True` 时真正弹窗（默认旧行为）；`silent` 进程规则仍只告警（R3 不静默杀进程） |
| 安装会话关联 | 火绒 `HRInstMonitor` / 冰盾 Elevation | `dreamav/gui_web/timeline.py`：events 表加 `root_pid`（旧库自动迁移）、按启动器边界找会话根（`msiexec → setup.exe → explorer` 归到 setup.exe）；`sessions(window=90)` 聚合 file/registry/autostart/service/task/process 事件；API `timeline_sessions` 只读 | RDCW 文件/注册表事件本身不带 PID，只有带 `pid/ancestry` 的事件能归属进程树；父进程退出后 ancestry 可能为空；90s 窗口可配，安装停顿超窗会拆成两个会话 |

测试：`tests/test_guard_self_protection.py`（6）、`tests/test_guard_rules_layers.py`（8）、
`tests/test_timeline_sessions.py`（6）；全量 **687 passed / 3 skipped**。

内核层的 minifilter / Ob 回调 / ELAM 仍未做：即使本机开了测试签名（可以加载测试
驱动做本地验证），要**分发**仍需要 Microsoft WHQL/attestation 或 ELAM 证书；
WESP 订阅（微软 `wesp.sys` 已在本机运行）才是我们的合法通道。
