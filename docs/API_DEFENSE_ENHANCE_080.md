# 0.80.0 API 级主动防御增强说明（6 个新行为链检测器 + 多阶段攻击链关联）

本版本在 0.77.0 基础上继续扩展 API 级主动防御：行为链检测器由 29 个增加到 **35 个**，新增 `lsa_query` 操作族，并在 `ApiDefenseManager` 中新增「多阶段攻击链关联」能力。Python 引擎（`dreamav/api_guard.py`）与 Rust 原生核心（`rust/dreamav-core/src/apiguard.rs`）保持检测语义、评分、标题与 reason 逐字段对等。

> 能力边界不变：本模块只产出检测结论与阻断/终止**建议**（`decision.block` / `terminate`），真正的同步拒绝由 `native/api_hook` 或合作加载器按其执行；ETW-TI 属事后遥测，不能回滚已完成调用。本次未改动驱动、未新增常驻进程、未启动 GUI/Guard 服务。

## 1. 新增 6 个行为链检测器

| 检测器 | 触发场景 | 严重度 / 评分 | 标题 |
| --- | --- | --- | --- |
| `office_spawn_abuse` | `process_create`：调用方为文档/邮件/PDF/办公/浏览器宿主（winword/excel/powerpnt/outlook/onenote/msaccess/mspub/visio/wps/et/wpp/wpspdf/acrord32/acrobat/foxitreader/foxitpdfreader/sumatrapdf/thunderbird/chrome/msedge/firefox/brave/opera/vivaldi/iexplore），且子进程为脚本宿主/命令行工具/LOLBin（powershell/pwsh/cmd/wscript/cscript/mshta/rundll32/regsvr32/certutil/bitsadmin/installutil/regasm/regsvcs/msiexec/wmic/schtasks/bash/wsl/forfiles/pcalua/msbuild/curl/expand/extrac32） | 含编码/下载/隐藏标记或可疑路径 critical 94，否则 high 86 | 文档/浏览器衍生脚本宿主执行 |
| `wmi_abuse` | `process_create`：本地 `wmic process call create`（不含 `/node:` 远程形态）、`Invoke-CimMethod`/`Invoke-WmiMethod` 对 `Win32_Process` 执行 `Create`、`Register-CimIndicationEvent`/`Register-WmiEvent` 事件订阅 | 可疑调用方/编码/可疑路径 critical 93，否则 high 85 | WMI 进程创建/事件订阅滥用 |
| `browser_policy_abuse` | `registry_set` 写入 Chrome/Edge/Chromium/Brave 策略键（`\Policies\Google\Chrome`、`\Policies\Microsoft\Edge`、`\Policies\Chromium`、`\Policies\Brave`）中的强制扩展列表/更新源、主页/启动页/新标签页、默认搜索、代理、DoH、安全浏览开关等策略值 | 可疑调用方或指向非官方商店/非本机回环的外部 URL critical 94，否则 high 86 | 浏览器策略/扩展强制配置篡改 |
| `network_config_abuse` | `process_create`：`netsh interface ip/ipv4/ipv6 set/add dns`、`netsh winhttp set proxy`、`netsh interface portproxy add/set`、`Set-/Add-DnsClientServerAddress`、`Set-DnsClientGlobalSetting`、`Add-/Set-DnsClientNrptRule`、改写 `drivers\etc\hosts` 的命令、`reg add` 代理/DNS 键；或 `registry_set` 写入 `Internet Settings` 的 `ProxyServer/ProxyEnable/AutoConfigURL/ProxyOverride` 与 `Tcpip\Parameters` 的 `NameServer/DnsServers` | 可疑调用方/编码/可疑路径 critical 94，否则 high 86 | DNS/代理/主机解析配置篡改 |
| `lsa_query_abuse` | `lsa_query` 操作（`LsaEnumerateLogonSessions`、`LsaGetLogonSessionData`、`LsaCallAuthenticationPackage`、`LsaEnumerateAccountsWithUserRight`、`LsaQueryInformationPolicy`、`LsaEnumerateAccountRights`）；跳过 Windows/Program Files 可信调用方 | 可疑/未知路径 critical 94，否则 high 86 | LSA 会话/认证信息枚举访问 |
| `log_tamper_abuse` | `process_create`：`wevtutil cl`/`clear-log`、`Clear-EventLog`/`Remove-EventLog`、`auditpol /clear` 或 `/set ... disable` 禁用审计策略 | 审计策略禁用/可疑调用方 critical 93，否则 high 85 | 事件日志/审计策略被清除或禁用 |

### 误报控制

- `office_spawn_abuse` 仅在文档/浏览器宿主实际启动脚本宿主/LOLBin 时触发，正常打开文档/浏览器更新不报；
- `browser_policy_abuse` 仅匹配已知浏览器策略值，官方扩展商店域名、本机回环地址、非策略键不判 critical；
- `network_config_abuse` 放行 `netsh ... show dns`、非代理/DNS 键的 `reg add` 与只读查询；
- `lsa_query_abuse` 跳过 Windows/Program Files 可信路径调用方；
- `log_tamper_abuse` 放行 `wevtutil qe`、`auditpol /get` 等只读命令；
- 所有新检测器都会沿用既有 `allow_images`/`allow_pids`/`detectors` 过滤与冷却去重。

## 2. 操作族与归一化

- `API_OPERATIONS` 新增 `lsa_query`（Python 与 Rust 同步），并加入非跨进程本地评估白名单（与 `registry_query` 同一机制）；
- 新增 LSA 凭据枚举 API 别名（Python `_API_TABLE` / Rust `lookup_api` / `supported_api_names` 同步）：
  `LsaEnumerateLogonSessions`、`LsaGetLogonSessionData`、`LsaCallAuthenticationPackage`、`LsaEnumerateAccountsWithUserRight`、`LsaQueryInformationPolicy`、`LsaEnumerateAccountRights`，family=`credential`；
- `ApiDefenseManager._RULE_EVALUABLE_OPERATIONS` 加入 `lsa_query`，供内置 API 规则包后续扩展；
- Rust `Stats.detector_counts` 扩展为 `[u64; 35]`，`apiguard.info` 返回 35 个检测器与 40 个操作族。

## 3. 新增：多阶段攻击链关联（`ApiDefenseManager`）

实现位置：`dreamav/guard/api_defense.py`。

- **策略键**：
  - `kill_chain_threshold`：整数 0..10，默认 `0`（关闭）；≥2 时启用。非整数/布尔/越界抛 `ValueError`。
  - `kill_chain_window_s`：数字 10..3600 秒，默认 `300.0`；非数字/布尔/NaN/Inf/越界抛 `ValueError`。
- **关联规则**：同一主体（`subject.pid` + `subject.create_time`，PID≤4 不参与）的 `high`/`critical` findings 按检测器名归并；内置 API 规则命中按 `rule:<category>` 归并；`actor_fuse` 与 `kill_chain_correlation` 自身不计入。行为链窗口内累计不同标签数达到阈值时触发：
  - finding：`detector="kill_chain_correlation"`、`severity="critical"`、`score=98.0`、`title="多阶段攻击行为链关联"`、`source="kill_chain_correlation"`；
  - 决策：`monitor` 模式 `action="alert"`；`protect` 模式同步调用 `action="block"`、异步且 `auto_terminate=true` 时 `action="terminate"`；原有 `block/terminate` 决策不会被降级；
  - 同一主体在 `cooldown_s` 冷却期内不重复产生攻击链 finding 与统计；
  - 每个主体最多保留 64 条 `(时间, 标签)` 事件，最多 256 个主体（LRU）；过期条目按最近事件时钟裁剪。
- **统计与状态**：`stats.kill_chain_hits`、`stats.kill_chain_blocks`；`status.kill_chain` 返回 `{enabled, threshold, window_s, active_actors}`。
- **生命周期**：`reset()`、将 `kill_chain_threshold` 设为 0 均清空关联表与冷却表；关闭阈值不会影响熔断/规则/行为链行为。

## 4. 验证与构建

- **Rust 核心**：`cargo test --offline` **83 passed**；`cargo build --release --offline` 重新构建并部署 `rust/dreamav-core/dreamav_core.dll`（2,617,344 字节，SHA-256 `c332c548ef3454e54b5b2c3cd82a58ceb8de1c0f57ebb8a11c8df8cd1a002fdd`）；`apiguard.info` 返回 35 个检测器。
- **新增回归**：`tests/test_api_guard_enhance_080.py` **92 passed**，覆盖：
  - 6 个检测器正/负例（Python 与 Rust 双后端）、评分/严重度/标题/reason 断言与自定义策略校验；
  - LSA API 归一化（6 个规范名、`lsa_query` 操作、`credential` 族）；
  - Python/Rust 逐字段一致性与检测器/操作族默认值；
  - `kill_chain_threshold/window_s` 默认值与非法值校验、默认关闭、`protect` 下达到阈值阻断、`monitor` 仅告警、窗口过期、其他主体隔离、冷却去重、`reset()` 与关闭阈值清空。
- **联合回归**：API 防护相关 10 个测试文件（`test_api_guard.py`、`test_api_guard_context_042.py`、`test_api_guard_enhance_077.py`、`test_api_guard_enhance_080.py`、`test_api_rulepack.py`、`test_kernel_api_guard.py`、`test_native_api_hook.py`、`test_partner_api_guard_150/160/170.py`）**782 passed in 37.46s**；含 `tests/test_guard.py` 的 11 文件联跑中仅有 `test_process_guard_sees_new_process` 因本机进程轮询时序超时失败（与本轮改动无关，该用例在 20 秒内未捕获 3 秒存活子进程，属环境/时序问题）。
- **真实边界**：全程未启动 GUI/Guard 服务/驱动，不触发安全桌面，未修改系统设置；`dist/` 未重新打包。

## 5. 启用建议

- 希望识别多步骤攻击（例如“可疑文档衍生执行 + WMI 落地 + DNS 篡改”）：在 `protect` 模式设置 `configure({"kill_chain_threshold": 3, "kill_chain_window_s": 600})`，并按需保持 `auto_block_after_critical=true` 形成「关联升级 + 熔断」双保险。
- 若担心文档/浏览器衍生进程告警过多，可通过 `configure({"detectors": [...]})` 临时移除特定检测器，或用 `allow_images` 放行已知业务宿主。
- 相关文档：`docs/API_ACTIVE_DEFENSE_20261225.md`（总览，含 35 个检测器表、`lsa_query` 与攻击链说明）。
