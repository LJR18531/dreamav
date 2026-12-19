# 冰盾 / iMonitorSDK 参考学习与 DreamAV 原创扩展记录（2026-12-19）

本文件记录对**冰盾主动防御系统（iDefender）**及其开源规则/事件 SDK **iMonitorSDK** 的只读学习结论，以及 DreamAV 在此基础上落地的原创规则能力。原则同第三方审计：**只借鉴公开思想与交互方式，不复制任何代码、规则表、字符串、二进制或算法实现**；所有 DreamAV 代码与模板均为自研。

## 1. 学习范围与只读证据

1. **本机已安装的冰盾（只读）**：
   - 安装位置：`D:\Program Files\iDefender`，卸载注册表显示版本 `5.4.1.0`，发布者 `iMonitorSDK`，包含 `iDefender.exe`、`services\Defender.dll`、`services\DataCenter.dll`、`iMonitor64.dll` 等；运行时数据位于 `C:\ProgramData\iDefender`。
   - 规则数据文件：`rules.dat`、`kernel_rules.dat`、`user_rules.dat`、`user_confirm_rules.dat`、`trust_manager_rules.dat`、`templates\build\templates.dat` 等。文件头为 ASCII `1010` + 长度/时间戳的自定义封装（内容加密/混淆），**未解密、未提取、未复制**其中的模板或规则数据。
   - `iDefender.db`（SQLite 快照只读查询）包含 `event_log` / `new_event_log` 事件审计表，可观察到规则分组名与命中规则（例如“内置规则 > 持久化 > 禁止添加开机启动项/禁止创建服务”“系统优化 > 禁止系统搜索联网”等），说明冰盾采用“分组 + 模板实例化规则 + 事件审计”的实现方式；未复制任何规则内容。
   - 二进制只做字符串/结构只读检查，未运行动态样本、未注入、未修改安装目录或数据目录。

2. **公开的 iMonitorSDK 源码/头文件（只读）**：
   - 从 Gitee 镜像获取了公开的 `iMonitorSDK` 仓库快照（62 个文件），重点阅读了：
     - `inc/iMonitor.h`：事件分类、`emMSGAction`（`MONITOR`/`RECORD`/`IO_BLOCK`/`PROCESS_TERMINATE`/`PROCESS_SUSPEND`/`REG_DELETE`/`REG_BLOCK`/`SHARE_ACCESS` 等动作位）、`emMSGConfig`、自保护对象类型与字段标识。
     - `inc/iMonitorProtocol.h` / `iMonitorSDKExtension.h` / `iMonitorSDK.h`：消息/事件协议、规则与保护类型、回调与扩展接口。
     - `bin/iMonitor.rule` 示例：JSON 规则组结构为 `{"name","description","rules":[{"name","action","action_param","event","matcher":{"or":[{"match":["Path","*\\notepad.exe"]}, ...]}}]}`，条件以字段名 + 通配模式表达，`or/and` 组合，动作为位掩码。
     - `sample/*.cpp`：事件订阅、自定义事件、临时放行（pending）、动作注入等使用方式。
   - 公开教程文档（`trustsing.com/idefender/tutorial/ui.html`、`rule_normal.html`、`rule_pro.html`、`faq.html`）说明了冰盾的规则模型：模板 + 参数、参数组复用、`*`/`?`/`>`/`<` 路径通配与 `$(SystemRoot)` 等变量、动作（阻止/记录/信任/终止）、频率类“频繁操作”规则、白名单优先，以及内核层快速过滤与用户态完整字段两段式评估。

3. **重要边界**：iDefender 主程序/规则数据库未开源或已加密；本次学习止步于公开 SDK 头文件、公开文档、示例规则与本地只读元数据，未尝试逆向其私有规则格式或复制商业规则。

## 2. 学到的规则设计要点（仅思想层面）

| 设计要点 | 冰盾/iMonitorSDK 的做法（观察） | 为什么有价值 |
| --- | --- | --- |
| 模板 + 参数 | 用户不写底层规则，选择场景模板、填参数（可引用分组）后生成规则 | 降低编写门槛、减少字段写错、便于 UI/AI 生成 |
| 字段 + 模式匹配 | `match: [字段, 模式]`，`or/and` 组合，路径支持扩展通配与变量 | 规则表达直观，常用场景可短表达 |
| 动作位掩码 | 记录/监控/IO 阻止/进程终止/注册表处理等可组合 | 一个命中可对应多种处置，便于细粒度控制 |
| 两段式评估 | 内核路径做快速过滤，用户态处理完整字段/复杂条件 | 争分夺秒同时避免内核过度近似造成误杀 |
| 频率/频繁操作 | 按进程/事件/目标在时间窗内计数，超过阈值后告警或拦截并维持提示时间 | 覆盖单事件规则看不到的批量/低速行为 |
| 信任与优先级 | 白名单/信任进程可中止后续判断，规则有优先顺序 | 减少误报与规则冲突 |
| 规则分组与审计 | 规则按场景分组，事件记录命中规则与动作 | 便于运营、排查误报和处置 |

## 3. DreamAV 原创落地（本次代码改动）

| 能力 | DreamAV 原创实现 | 与参考做法的差异/创新 |
| --- | --- | --- |
| 扩展路径通配 `path_match` | `dreamav/partner/engine.py` 自行实现并编译缓存：`*` 跨分隔符、`?` 单字符、`<` 单级分量、末尾 `>` 目录或后代、`$(SystemRoot)` 等 5 个允许列表变量；事件值不展开变量防歧义；协议层校验长度/控制字符/未闭合变量 | 不照搬第三方实现；变量白名单 + 拒绝未闭合/未知变量，编译缓存 + 事件路径归一化 LRU 缓存 |
| 双窗目标基数频率 `velocity` | `VelocityEngine`：短窗突发 + 可选长窗低慢（`sustain_window_s`/`sustain_threshold`），`distinct_targets` 按目标去重计数或 `count` 计数，按 `actor_fields` 分桶，`cooldown_s` 冷却锁存，触发后重置窗口周期 | 相比单一“频繁操作计数”，同时覆盖**突发批量**与**低频慢速**两类行为；去重目标计数更贴合勒索批量改不同文件、而重复改同一文件不算突发 |
| 有界状态与热路径 | 全局最多 4096 桶（LRU）、单桶最多 2048 事件；每次观察 O(1) 摊销；`RuleStore.enabled_rules_by_event` 按事件缓存索引并按 `(priority 降序, id)` 排序；规则增删改/启停自动清理对应合作方频率状态 | 防止恶意主体用大量 PID 撑爆内存；避免每事件全量遍历规则 |
| 场景模板 + 参数组 | `dreamav/partner/templates.py` 自研 7 个模板（`doc_shield`/`privacy_shield`/`process_guard`/`autorun_lock`/`script_chain_guard`/`ransom_burst`/`velocity_guard`），支持 `{"$group":"name"}` 参数组复用、确定性规则 ID、`rules.templates` / `rules.instantiate`（预览/创建）与 `rules.velocity_stats` 诊断 | 模板展开为标准 `dreamav.rule.v1` 并强制重新走协议校验与既有存储/同步链路；不引入脚本执行面；`ransom_burst` 直接内置双窗去重能力 |
| 优先级与评估语义 | 可选 `priority` 整数；`rules.evaluate` 结果与告警 top-rule 使用优先级排序；`rules.simulate/evaluate` 批量事件使用独立临时频率状态按顺序累计，不污染线上状态；`velocity` 规则不抽入驱动静态块名单（保守不近似） | 保持原有 `enforcement` 强弱（terminate > block > alert > record）与“不虚报拦截”原则，同时提供确定性顺序与安全降级 |

### 3.1 明确没有照搬的内容

- 未复制冰盾/iMonitorSDK 的任何二进制、C/C++ 源码、规则模板文案或规则数据（包括本机加密的 `rules.dat`/`templates.dat`）。
- 未采用第三方内核驱动、消息端口号、动作位掩码数值或内部结构体布局；DreamAV 的规则仍是 JSON `dreamav.rule.v1`，速度规则/模板全部在自研 Python 引擎与协议中实现。
- 未复制其 UI 模板数量、命名、场景规则集合；DreamAV 模板与示例均按自有事件词表与安全模型原创编写。

## 4. 验证

- 新增 `tests/test_partner_rulecraft.py`：覆盖 `path_match` 边界语义、协议校验（非法变量/长度/控制字符、`velocity` 各字段边界、`priority`）、双窗去重/计数/冷却/过期/主体隔离/有界桶、7 个模板与参数组实例化、模板行为、服务层 `rules.templates`/`rules.instantiate`/`rules.evaluate`/`rules.velocity_stats` 与线上轮询频率触发。
- 回归：`tests/test_partner_rulecraft.py`（7 项）以及合作加载器/协议/Guard/WFP 回归共 161 passed。

## 5. 2026-12-20 补充：真实安装版二进制只读审计

- 核实本机没有 Deep Freeze/Faronics “冰点还原”安装；实际对应的是 **冰盾 iDefender 5.4.1.0**（`D:\Program Files\iDefender`），内核驱动为 `iMonitor64.sys`（2,004 函数 / 103,288 指令 / 286 导入）与 `iMonitor.sys`（1,246 函数 / 129,797 指令 / 290 导入）。
- 对 `iMonitor64.sys` 做了全函数静态反汇编与导入/字符串复核：确认其为 FLTMGR 微过滤 + WFP callout + Ob/Ps/Cm 回调 + 关机通知的单驱动多域结构，具备 `enable_file_monitor`/`enable_process_monitor`/`enable_wfp_monitor`/`enable_self_protect` 等独立开关、进程/线程打开与 APC/上下文/远程创建相关事件字段、以及 `FwpsRedirectHandleCreate0`/`FwpsStreamInjectAsync0`/`FwpsCloneStreamData0` 等 WFP 重定向/流注入能力；仅作架构参考，未复制其代码、结构布局、规则或字符串。
- 基于该审计产生的 DreamAV 自主原创落点：`DreamAVKernel 0.15.0` 线程防护 2.0（跨进程线程句柄控制写权限剥离，封堵 APC/上下文劫持）与 `DreamAVWfp 1.6.0` 内核出口速度守卫（固定 64 桶零分配 + monitor/brake + 可选流追断）。详见 `docs/ACTIVE_DEFENSE_REFERENCE_AUDIT.md` 第 5 节与 `docs/ACTIVE_DEFENSE_DRIVER_STACK.md`。