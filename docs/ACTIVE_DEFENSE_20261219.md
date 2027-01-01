# 主动防御借鉴、扩展情报、烛鉴哈希引擎与原创矩阵（2026-12-19）

## 1. 只读分析：火绒驱动 / 主动防御

分析对象（仅读取 PE 导入表、节表与可见字符串，**不反编译复制代码、不嵌入任何第三方驱动/二进制**）：

| 文件 | 体积 | 观察到的能力面 | 借鉴的架构思路（DreamAV 自有实现） |
|---|---:|---|---|
| `C:\Windows\System32\drivers\sysdiag.sys` | 561,840 B | `Flt*` 文件过滤、`ObRegisterCallbacks`、`CmRegisterCallbackEx`、`\FileSystem\fastfat/ntfs/exfat`、`ProtectDirs/ProtectKeys/ProtectProcs`、IFEO 与 `SOFTWARE\Huorong\Sysdiag` 注册表路径 | 「对象 + 注册表 + 文件」多回调协同 + 自我保护清单；DreamAV 使用自己的 `DreamAVKernel` 回调与协议 |
| `hrwfpdrv.sys` | 196,272 B | 导入 `fwpkclnt.sys`（WFP）与 NDIS，`\Device\HrWfpFlt` 控制设备 | 内核网络过滤 + 用户态规则协同；DreamAV 使用自己的 `DreamAVWfp` 驱动 |
| `hrfwdrv.sys` | 182,448 B | 导入 `TDI.SYS` / `NDIS.SYS`，旧式网络过滤 | 仅作分层网络过滤对照，不采用 TDI 路线 |
| `hrdevmon.sys` | 58,032 B | 只读 `Enum` 设备注册表与 `RtlQueryRegistryValues`、进程/版本查询 | 设备/驱动变更监测思路；DreamAV 以 R0 驱动拦截 + 启动/驱动基线实现 |
| `hrndis6.sys` | 49,840 B | `NdisFRegisterFilterDriver` NDIS 轻量过滤 | 仅登记为网络过滤架构参考 |
| `hrelam.sys` | 30,720 B | 早期启动 ELAM 类驱动（无可读导入） | 早期加载/自保护价值已记录；不复制其实现 |

火绒 HIPS 数据面（`hips.db`、`db/behav.db`）把防护拆成文件、注册表、进程、风险软件四类，另有 1,037 条去重行为规则（原始 1,080 项）按 Ransom/Backdoor/Trojan 等家族组织，且用户自定义 HIPS 规则与自动放行规则分表存放。DreamAV 借鉴其**分域模型与家族分类**，但只把脱敏后的标签/计数转成只读情报；自动放行规则**不会**导入为 DreamAV 生效规则，避免削弱防护。

## 2. 只读分析：360 主动防御参考

对象：`C:\Program Files (x86)\360\360safe\deepscan\ZhuDongFangYu.exe`（PE32，264,096 B，SHA-256 前缀 `1274be0f232397ba`）及同目录驱动：

- `ZhuDongFangYu.exe` 导入/可见能力：Windows 服务控制（`StartServiceCtrlDispatcherW`、`ChangeServiceConfig2W`、`QueryServiceObjectSecurity`）、RPC 服务端（`RpcServerUseProtseqEpW`、`RpcServerRegisterIfEx`、`RpcServerListen`）、进程/线程操作（`OpenProcess`、`OpenThread`、`VirtualProtect`）、设备通讯（`DeviceIoControl`）；可见导出名 `StartHook`/`StopHook`/`RemoveAllProtectedFile`，字符串含 `\\.\PhysicalDrive%d`、`ServiceName`。形态是**常驻用户态服务（策略/协调/自我保护） + 多内核驱动**。
- `360FsFlt.sys`（542,984 B）：`Flt*` 微过滤、`PsSetCreateProcessNotifyRoutineEx2`、`FltCreateCommunicationPort`，引用 `\Device\360SelfProtection` 与进程消息端口。
- `qutmdrv.sys`（406,536 B）：`Flt*`、文件/卷查询与 hook 端口。
- `BAPIDRV.sys` / `BAPIDRV64.sys`：`CmRegisterCallback`、`IoCreateFileSpecifyDeviceObjectHint`、文件/注册表旁路设备，指向 `\Device\360SelfProtection`。
- `dsark.sys` / `dsark64.sys`：`FltRegisterFilter`、`PsSetLoadImageNotifyRoutine`、`CmRegisterCallback`，用于主动防御的文件/加载/注册表事件面。

**借鉴思路**：① 用户态服务与内核驱动职责分离（事件采集/阻断在 R0，策略协调与自我保护在 R3）；② 关键拦截点前移（注册表 `ImagePath` 写入前、映像加载前）；③ 自保护通道独立命名空间；④ 行为族与主动防御事件统一呈现。  
**明确边界**：没有复制 360/火绒的代码、规则表达式或驱动二进制；DreamAV 的 R0 驱动、WFP 驱动、R3 Guard、事务化驱动 CLI 与情报库均为项目自有实现。

## 3. 火绒更多库接入 DreamAV 自有格式（schema v2）

转换入口不变：`python -m dreamav.intel.huorong_extract` → `data/intel/dreamav_intel.sqlite3`、`dreamav_intel_manifest.json`、`exports/`。本轮新增表与导出（全部不含个人路径；`RiskSoftware_60.procname` 只保留程序基名）：

| 情报 | 原始/去重数量 | 自有表 / 导出 | 说明 |
|---|---:|---|---|
| 行为规则目录 | 1,080 项 → 1,037 条去重 | `behavior_rules` / `dreamav_behavior_rules.tsv` | 家族：Trojan 205、Ransom 199、TrojanDropper 194、Backdoor 132、TrojanDownloader 59、ATT&CK 57 等；只读目录，用于解释/检索 |
| 启动项画像 | 1,309 项 → 1,304 条去重 | `autorun_profiles` / `dreamav_autorun_profiles.tsv` | services 564 / startup 441 / taskscheduler 299；`suggest=1`（建议关闭）分别 113/251/67 |
| HIPS 防护基线 | 系统 186 条（基线 149 + 自动规则 37） | `hips_rules` / `dreamav_hips_rules.tsv` | file 34 / registry 84 / process 3 / risk 65；仅标签/目标基名/开关态 |
| HIPS 用户规则摘要 | 45 条 | `hips_user_rules` | 仅规则标签、启用位、动作类型计数；不导出路径/命令行 |
| HIPS 自动放行摘要 | 1,041 行 / 12 组 | `hips_user_auto` | 只保留 `(mt, at)` 分组计数；**不导入为生效规则** |
| 风险软件库 | 16 条 + 201 条 = **217 条** | `risk_software` / `dreamav_risk_software.tsv` | RSK 16 条按 `entry_key=huorong:rsk:<id>` 全部保留（不再按名称折叠为 5 条）；另并入 `popblk` 201 条 POPUP/PUP 定义 |
| 弹窗用户分组 | 11 组 | `popup_groups` | 仅分组名、启用位、条目/窗口计数（来自 `popblkuser.db`） |
| 下载中临时后缀 | 124 条 | `download_rules` / `dreamav_download_rules.tsv` | 用于按进程查询下载临时后缀 |
| 清理目录清单 | 11 类 | `clean_catalog` | 仅分类与条目计数（browser 120、common 1225、game 68 等） |

隐私处理：`QuarantineEx.db` 继续跳过；用户信任区仅本地保留；风险软件条目把 `procname` 脱敏为 `PsExec.exe`/`frps.exe` 这类基名；HIPS 自动放行原始通配符与个人路径不写入导出。

## 4. 烛鉴：哈希与指纹扫描引擎（正式注册）

- 内部 key：`hashes`（兼容旧 `--engines hashes` 与 hash 黑白名单配置）；展示名 **烛鉴**，角色「哈希与指纹扫描引擎」；纳入 `ENGINE_ORDER`/`ENGINE_REGISTRY`（与其余引擎并列为 8 个注册引擎），默认启用（`config.py`、`AVAILABLE_ENGINES`、前端默认同步）。别名支持 `hash` / `烛鉴` / `zhujian`。
- 自有格式：
  1. SHA-256 黑白名单文本（原有 `HashFilter`）；
  2. DreamAV Fingerprint Pack v1：`exports/dreamav_white_fingerprints.tsv.gz`、`dreamav_black_fingerprints.tsv.gz`（`h1_hex\th2_hex\tkey\tdetection_name`，非 PE 流指纹）；
  3. `data/intel/dreamav_intel.sqlite3`（schema v2，指纹/域名/IP/驱动/行为/启动画像/HIPS/风险软件）。
- 扫描结果：SHA-256 命中记录 `engines["hashes"]=1.0`（保留兼容 `hash`）；情报黑指纹命中记录 `engines["hashes"]=1.0` 与 `intel_fingerprint=1.0`；引擎详情展示格式、黑白名单数量、指纹/情报覆盖计数。

## 5. 原创功能（不只是搬运）

1. **启动项情报画像联动**：`enrich_startup_items` 对每个启动项匹配 `autorun_profiles` 与风险/PUP 软件：
   - `suggest=1` → 标签「建议关闭自启：…」并 +15 风险分；
   - `suggest=0` → 标签「已知启动项：…」（不降风险分，避免替用户弱化判断）；
   - 命中 RSK/POPUP → 标签「风险软件：… / 弹窗/PUP 软件：…」并 +25 风险分；返回 `intel_autorun` 与 `intel_risk_software` 供前端/API 使用。
2. **风险软件多条目保留**：`lookup_risk_software("PsExec")` 返回 `count` 与 `matches`（PsExec.exe/PSEXESVC.exe 等全部脱敏条目），不再是单一名称覆盖；`risk_software_summary()` 给出 RSK/POPUP 分布。
3. **行为规则目录检索**：`lookup_behavior` / `search_behavior` 支持家族/子家族查询（如 `ADV:Ransom/Genalocker.A` → category=Ransom, policy_count=97, exception_count=38），供溯源/规则中心解释命中。
4. **主动防御态势矩阵（「主动防御态势 · 原创矩阵」）**：`dreamav/intel/posture.py` + API `defense_posture` + Guard 概览面板卡片：
   - 把文件/持久化/注册表/进程/驱动 BYOVD/网络 WFP/自保护/HIPS 模板/风险 PUP 共 9 个防护域映射到 DreamAV 自己的 R0/R3 实际状态与情报覆盖；
   - 输出 `active/standby/available/gap`、分数/等级、可执行补齐建议、情报支撑计数、原创点与「只借鉴不抄袭」边界声明。
5. **HTML/API 不增加额外写接口**：新增 API 均为只读查询（`intel_status`、`intel_lookup` 新 kind、`defense_posture`），已加入 server 白名单；不会自动禁用启动项、不会导入第三方自动放行规则。

## 6. API / UI 使用

- `intel_status`：返回各表计数与 `summary`（risk_software / behavior / autorun / hips）。
- `intel_lookup(kind, value)` 新增：`behavior`（含 results 列表）、`autorun`（名称或路径）、`hips`（按类别过滤）、`download`（进程后缀）、`risk`（返回 matches/count）。
- `defense_posture`：返回 9 域矩阵、score/grade、统计、original innovations/principles。
- 启动项面板：直接显示上述情报标签（沿用既有 `risk_tags` 渲染）；Guard 概览新增态势矩阵卡片，30 秒节流刷新。
- 引擎详情/顶栏：烛鉴作为第 8 个注册引擎展示，默认启用；详情显示 HashPack v1、SHA-256 与指纹/情报计数。

## 7. 测试

- 新增 `tests/test_active_defense_intel.py`（5 项）：扩展情报计数与多条目风险库、启动画像与启动项标签、烛鉴引擎注册与分值、态势矩阵、API 查询。
- 更新 `tests/test_cobra_engine.py`：引擎注册数 7 → 8 并断言 `hashes` 在列。
- 回归：`test_huorong_intel`、`test_active_defense_intel`、`test_ops_enhancements`、`test_cobra_engine`、`test_engine_selection`、`test_engine_status`、`test_url_library`、`test_url_library_api`、`test_realtime_scan` 共 **63 passed**；`node --check app.js` 通过。

## 8. 已知边界

- 行为规则只作为归一目录（名称/家族/阈值/策略数量等），未把第三方策略表达式翻译为 DreamAV 规则，避免误拦截与隐性抄袭。
- HIPS 用户自动放行规则只统计不生效；DreamAV 用户规则由「规则中心」维护。
- PE 专用规范化哈希仍未纳入流指纹分支；PE 继续由 DreamAV 特征/模型/烛龙判断。
- 驱动分析为只读 PE 导入/字符串观察，未反编译还原第三方算法，也未复制或加载其驱动。