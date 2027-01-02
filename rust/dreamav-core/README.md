# dreamav-core

DreamAV 的 Rust 进程内核心库：真实后量子密码（ML-KEM-768 / ML-DSA-65）、后量子证书、高速扫描原语、结构化 JSONL 日志查询、API 级主动防御行为链引擎，以及合作方原生 API Hook DLL 的 Rust 检测核心。
通过 `dreamav_core.dll` 由 Python `dreamav/rust_core.py` 用 ctypes 直接加载；同一份代码也构建为
诊断 CLI `dreamav-core-cli`。

## 能力

### 后量子密码（FIPS 203 / FIPS 204）

- **混合 KEM**：`x25519+mlkem768/hkdf-sha256/aes-256-gcm`
  - X25519（32 字节私钥/公钥）+ ML-KEM-768（64 字节种子私钥、1184 字节公钥、1088 字节密文）
  - HKDF-SHA256（info = `DreamAV-Hybrid-KEM-v1`）+ AES-256-GCM
  - 信封字段与 Python `dreamav/crypto/pq.py` 完全一致，可双向交叉解封
- **ML-DSA-65**：32 字节种子私钥、1952 字节公钥、3309 字节签名
- **后量子证书**（DER X.509 v3 结构，可解析/验签/签发）
  - `signatureAlgorithm` = `2.16.840.1.101.3.4.3.18`（ML-DSA-65）
  - `subjectPublicKeyInfo` = ML-DSA-65 公钥
  - 可选扩展 `1.3.6.1.4.1.57264.1.1`：OCTET STRING 包裹 ML-KEM-768 SubjectPublicKeyInfo
    （`2.16.840.1.101.3.4.4.2`，1184 字节公钥）
  - 支持自签、CA 签发、解析、验签与有效期判断（`valid` 同时要求签名有效且在有效期内，
    `signature_valid` 单独给出签名结果）

### 扫描原语

- 流式整文件 SHA-256 + 前缀读取（`read_file_capped_into`）。
- 4 MiB 前缀 / 64 KiB 尾部 Shannon 熵、PE32/PE32+ 头/区段/overlay/overlay 熵解析。
- ASCII 与 UTF-16LE 字符串提取及 URL / IP / 注册表计数；最多 4 线程并行批处理。
- C ABI：`dreamav_core_call_json`、`dreamav_script_scan`、`dreamav_script_analyze`、
  `dreamav_core_free_string`、`dreamav_read_file_capped`、`dreamav_sha256_hex`、
  `dreamav_core_version`。

### 脚本规则引擎（`scriptscan`）

- `src/scriptscan.rs`：把 PowerShell / BAT / VBS / JS / shell 脚本规则收集器迁入 Rust，
  通过 `script.scan`（JSON 入参 `text`、`kind`，文本上限 8 MiB）或直通 C ABI
  `dreamav_script_scan(text_ptr, text_len, kind_ptr, kind_len)` 返回
  `{"signals":[{"id","detail?","decoded?"}]}`；权重、评分、理由元数据仍由 Python
  `dreamav/scan/scripts_signals.py` 的 `_SIGNALS` 统一维护（`scripts.py` 按需加载），Rust 只产出已登记的信号 ID。
  Python 侧优先调用直通 ABI（直接传 UTF-8 缓冲），省去多 MB 脚本的 JSON 编解码
  峰值内存与耗时；旧版共享库缺少该符号时退回通用 JSON 调用。
- 低占用实现：根脚本文本以 `Cow::Borrowed` 零拷贝借用；`SharedStr<'a>` 在根脚本
  已是纯 ASCII 小写且无需 Base64 遮蔽、BAT/PowerShell 还原时让 `low`/`rule`/`compact`
  三份视图直接借用原文，4 MiB 小写脚本不再分配整段小写副本，需要改写时才分配并
  按 Arc 共享；遮蔽文本的 `lowercase_owned_arc` 在已分配 String 上原地转小写，
  解码载荷直接 `drain` 取走不再 clone；`Ctx.kind` 借用 `&'a str` 而非持有
  `String`；`find_base64_blobs` 用 `any` 提前短路。Python 侧信号目录
  拆至按需加载的 `scripts_signals.py`，零命中 Rust 快路径不导入该元数据模块；
  `_script_result_from_evidence` 对零证据快路径直接返回空结果，跳过去重集合、
  排序与证据组合临时列表分配。
- 字节级直通入口 `dreamav_script_analyze(data, len, suffix, suffix_len)`：二进制
  魔数识别、UTF-8/UTF-16（含 BOM 与无 BOM 探测）、4M 字符截断、无扩展名内容闸门、
  `.js` 标记拒识、类型推断与规则扫描全部在 Rust 内完成；普通 UTF-8/ASCII 直接
  借用调用方字节缓冲（`Cow::Borrowed`），纯 ASCII 截断按字节切片零拷贝完成。
  cp936/latin-1 等少量输入返回 `handled=false`，由 Python 原有解码回退链保持语义；
  旧版核心缺少该符号时也自动回退。对 5.4 MB 合成脚本实测，Python 侧 `tracemalloc`
  峰值分配由约 10.3 MiB 降到 2.2 KiB（解码后文本不再进入 Python 堆）。
- 覆盖字符串拼接合并（同一行内 `+`/`&` 连接的字符串字面量，单段上限 1024 字符，最多
  8 轮）、BAT `^` 与 PowerShell 反引号还原（反引号续行先并入同一逻辑行，便于
  行级规则判断）、长 Base64 遮蔽/提取/解码、UTF-16LE/BE 载荷识别（按 ASCII
  可读字符数选择正确字节序）、`-EncodedCommand` 全前缀简写（`-ec`/`-en`/`-enc`/
  `-encoded`/`-encodedcom` 等，含 `-EncodedCommand:<base64>` 冒号形式，最多解码 4 条命令）
  与 `FromBase64String` 多处参数解码；实参为变量时回溯 `$var = "..."` 赋值
  （同时覆盖 `powershell -enc $var`）、`[char]NN` 字符码拼接计入 `obf_chr_build`；
  行统计/Chr 混淆/WSH 标记，以及 PowerShell、下载器、持久化、计划任务、防御关闭、
  销毁/擦除、横向移动、脚本投放、shell 管道等规则组匹配；解码后的内嵌载荷会进入
  第二层分析。
- 新增/增强信号（与 Python 实现保持同语义）：`credential_dump`（`comsvcs.dll
  MiniDump`、`procdump ... lsass`、`reg save HKLM\SAM|SYSTEM|SECURITY`、`ntdsutil`
  IFM、Mimikatz）、`defense_defender_registry`（同一逻辑行内的注册表写操作 +
  Defender 路径/参数 + 危险值/排除项；关闭值写回 0 或 `$false` 不误报）、
  `obf_eval_decode`（`eval/execute/ExecuteGlobal/setTimeout/...` 包裹
  `atob/unescape/decodeURIComponent`）、`defense_firewall_disable` 补充注册表
  `EnableFirewall=0` 写入；并修复 `sc.exe`、`vssadmin.exe`、`wmic.exe`、
  `wevtutil.exe`、`net.exe`、`net1.exe`、`cipher.exe /w`、`wbadmin.exe` 等
  `.exe` 后缀绕过，补齐 `iwr`/`irm` 别名、单杀关键核心进程、`Add-LocalGroupMember`、
  `NT AUTHORITY\SYSTEM`/`$env:TEMP` 计划任务等检出。进一步补充：`.ps1` 中
  `curl`/`wget` 别名下载、`Set-MpPreference -MAPSReporting 0` /
  `-SubmitSamplesConsent 2` / `-PUAProtection 0|Disabled`、
  `Set-NetFirewallProfile -Enabled:$false`、`Stop-Process` 杀核心进程、
  `esentutl ... ntds.dit` 凭据导出、VBS `Shell.Application.ShellExecute`；
  收紧 `persist_wmi_event`：仅查询/列出 WMI 订阅类不再命中，必须出现
  `Register-WmiEvent` 或订阅类与创建动作（`SpawnInstance_`/`Put_`/`Set-WmiInstance`/
  `New-CimInstance`/`wmic ... create`/`mofcomp` 等）组合。第五轮新增
  `persist_registry_hijack`（Winlogon `Shell`/`Userinit`/`Taskman`/`Notify`、
  `AppInit_DLLs`、IFEO `Debugger` 写入劫持：要求写操作与注册表路径/值名在前后
  260~300 字符窗口内同时出现，只读查询不命中）与 `rundll32_script_host`
  （`rundll32` 后 160 字符内出现 `javascript:`/`vbscript:`/`mshtml`/
  `RunHTMLApplication`/`ShellExec_RunDLL` 等）；`persist_startup_copy` 补充
  `Set-Content`/`Out-File`/`Add-Content` 写入启动目录；动态执行识别
  `[ScriptBlock]::Create(`，`obf_eval_decode` 补充无 `new` 的 `Function(atob(...))`。
  第十一轮新增 `ps_process_injection`（3 个及以上进程注入原语组合）、
  `defense_lsa_ppl_disable`（写 `Control\Lsa` 将 RunAsPPL/RunAsPPLBoot 置 0）、
  `defense_powershell_logging_disable`（关闭 PowerShell 日志策略并置 0），
  均与 Python 回退实现同语义并覆盖阳性/阴性用例。第十二轮扩展 `credential_dump`
  识别 `MiniDumpWriteDump` + `lsass` 近邻，并新增 `credential_ssh_key_steal`
  （`.ssh` 私钥复制/打包到临时/公共/压缩/上传目标，排除 `.pub`）、
  `persist_com_hijack`（COM CLSID 服务键写入且目标可疑）与
  `bitsadmin_notify_exec`（`/SetNotifyCmdLine`），均带低误报阴性用例。第十三轮
  新增 `credential_gpp_cpassword`（cpassword 与 SYSVOL/Groups.xml/Get-GPPPassword
  近邻）、`defense_defender_definitions_remove`（MpCmdRun `-RemoveDefinitions`）
  与 `lolbin_wmic_xsl`（wmic `/format:` 指向 http(s) 或 `.xsl`）。第十四轮新增
  `uac_bypass_installutil`（InstallUtil `/LogToConsole=false` + `/U`）与
  `persist_office_startup`（Office 启动目录/Outlook VBA 路径同行存在写入动作）。
- 依赖 `regex = "1"`（Rust regex 不支持 lookahead，原本的前瞻边界改写为消费边界组）；
  无正则回溯风险，所有模式在模块加载时编译。
- Python `dreamav/rust_core.py::script_scan()` 调用；`scripts.analyze()` 优先 Rust，
  DLL 缺失/旧版本/异常时自动回退 `_analyze_python_text()`。

### API 级主动防御（`apiguard`）

- `src/apiguard.rs`：把 ETW-TI / API 钩子事件归一化为 `dreamav.api_call.v1`，用有界状态机检测 10 类行为链：`remote_injection`、`thread_hijack`、`process_hollowing`、`credential_access`、`exec_memory`、`token_abuse`、`global_hook`、`shadow_copy_abuse`、`persistence_abuse`、`defense_tamper`。
- 覆盖 22 个 API 操作族、85 个规范 API 名（含注入、令牌、进程创建、注册表与服务写入、自启动持久化与安全防护篡改），支持 `monitor/protect`、调用方白名单、凭据/敏感目标 glob、含目标创建时间的冷却去重和同步阻断/异步终止建议；非跨进程事件仅评估 `hook/process_create/registry_set/service/token_use`。
- JSON 操作：`apiguard.info / normalize / create / configure / ingest / status / reset / destroy`；全局句柄上限 128、每引擎独立互斥锁。Python `ApiBehaviorGuard(backend="auto")` 默认使用该后端，缺失/异常时回退纯 Python；`DREAMAV_API_GUARD_BACKEND=python|rust` 可覆盖。
- 严格保留 100ns FILETIME 精度（纯整数运算）；只读 `protect` 不触发 `remote_injection` 误报；数字地址归一化为 `0x...`。

### HTTP 漏洞拦截盾（`exploit`）

- `src/exploit.rs`：Rust HTTP 漏洞利用请求盾。表驱动 `static RULES: [RuleDef; 124]`
  （124 个 CVE）复用 `PatternSpec` 条件匹配与 37 个自定义匹配器；对 URL 最多两级
  百分号解码与请求体一次解码视图，纯字节/ASCII 匹配，无正则回溯、无整段小写副本，
  只分配有界解码缓冲与命中向量。JSON 操作：`traffic.inspect_exploit`、
  `traffic.exploit_rules`。
- 覆盖 124 个 CVE：最新 2025–2026 规则含 `CVE-2026-142748`（NemesIIS）、
  `CVE-2026-116606`/`CVE-2026-111560`（Barracuda ESG 预认证备份恢复命令注入链）、
  `CVE-2026-82077`（PaperCut Scan-to-Fax 路径穿越）、`CVE-2025-49113`（Roundcube
  `_from` 上传参数对象注入）、`CVE-2025-25257`（FortiWeb Fabric Connector SQL 注入）、
  `CVE-2025-64446`（FortiWeb CGIINFO 身份伪造）、
  `CVE-2026-105519`（IIS 路径等价）、`CVE-2026-145705`（IIS2Bleed 多段开放
  Range 越界读与 `web~1.con` 8.3 短名）、`CVE-2026-109618`（PHP2Shell multipart
  文件名代码/序列化载荷）、`CVE-2026-109619`（PHP2Shell 会话上传进度污染）、
  `CVE-2026-119347`（Next.js 图像优化器 SVG 绕过）、`CVE-2026-120705`（GeoServer
  WFS XML 注入与 XInclude）、`CVE-2026-129242`（GeoServer JDBC 用户服务反序列化）、
  `CVE-2026-129243`（GeoServer 带前缀 service 绕过）、`CVE-2026-50522`
  （SharePoint `/_trust` 反序列化）、`CVE-2026-63520`（SharePoint BDC 不安全类型
  实例化）、`CVE-2025-53770`（SharePoint ToolPane ToolShell）、`CVE-2025-31324`
  （SAP NetWeaver Visual Composer 未认证上传）、`CVE-2025-29927`（Next.js
  `x-middleware-subrequest` 中间件绕过）、`CVE-2025-55182`（React2Shell 原型链投毒）、
  `CVE-2025-5777`（CitrixBleed 2）、`CVE-2025-3248`/`CVE-2026-0770`（Langflow
  validate_code 代码执行）与 `CVE-2026-33017`（Langflow build_public_tmp 公共流程
  覆盖）；扩展规则含 `CVE-2024-0012`/`CVE-2024-9474`（PAN-OS）、`CVE-2024-27198`
  （TeamCity）、`CVE-2024-1709`（ScreenConnect）、`CVE-2024-50623`/`CVE-2024-55956`
  （Cleo VLSync）、`CVE-2023-27350`（PaperCut SetupCompleted）、`CVE-2022-33891`
  （Apache Spark doAs 注入）与 `CVE-2021-25646`（Apache Druid JavaScript RCE）；
  最早经典规则含 `CVE-1999-0874`（IIS 4.0 HTR/STM/IDC 旧版 ISAPI 溢出）、
  `CVE-2000-0778`（IIS `Translate: f` 源码泄露）、`CVE-2000-0884`（IIS 过长效
  UTF-8 穿越 / Nimda）、`CVE-2000-0886`（IIS 文件请求解析命令执行）、
  `CVE-2001-0333`（IIS CGI 文件名双重解码路径穿越命令执行）、`CVE-2001-0500`
  （Code Red `.ida/.idq` 溢出）、`CVE-2002-0061`（Apache Win32 `.bat` 管道注入）、
  `CVE-2002-0071`（IIS HTR 超长变量名溢出）、`CVE-2002-0079`（IIS ASP chunked
  编码溢出）、`CVE-2002-0364`（IIS HTR chunked 溢出）、`CVE-2002-0392`（Apache
  chunked 编码超大块长度溢出）、`CVE-2003-0109`（IIS 5 WebDAV SEARCH 超长路径
  溢出）、`CVE-2011-3192`（Apache Range DoS）、`CVE-2014-3704`（Drupalgeddon
  SQL 注入）、`CVE-2014-4210`（WebLogic UDDI Explorer SSRF）与 `CVE-2017-7269`
  （IIS 6.0 WebDAV PROPFIND If 头溢出）。
  其余覆盖 Log4Shell、Spring4Shell、Shellshock、Struts2、ProxyLogon、ProxyShell、
  Apache 41773、WebLogic、Spring Cloud Gateway/Function、Tomcat、Confluence、
  Citrix Bleed、F5、Fortinet、PAN-OS、MOVEit、VMware、Grafana、Ivanti、
  ProxyNotShell、IIS HTTP.sys、Pulse Secure、PHP-CGI、PHPUnit、Laravel、ThinkPHP、
  Drupalgeddon2、Fastjson、JBoss、vCenter、Solr、Kibana、Jenkins、OFBiz、Cisco、
  Zyxel、WordPress、Joomla、Rails、EJS、Exchange、Jetty、GitLab、Liferay 等。
  完整规则条件与证据见 `docs/WEB_EXPLOIT_SHIELD_20261231.md`。
- `TrafficContentInspector.ingest` 在 HTTP 请求方向调用 Rust 快路径（缺失/异常时
  自动回退 `dreamav/network/exploit_shield.py` 同语义 124 条实现），命中即打
  `web_exploit` 标记、`risk_score >= 92`、`recommended_action="block"`，并记录
  `exploit_findings`/`cves`/`exploit_action`；`exploit_block` 默认开启，
  `status()["exploit_shield"]` 可查看规则目录，`stats["exploit_blocked"]` 统计命中。
  全部 124 条规则均由 130 个正例覆盖，并以 132 个良性反例约束误报（正常 Unicode
  查询、普通管理接口与令牌、正常多段闭区间 Range、正常上传进度字段、正常插件/
  区域设置/注册/JSON/XML/文件上传、正常 Next-Action 请求、正常 Citrix 登录表单、
  Langflow 代码校验、正常 Pan-OS/PaperCut/Cleo/Barracuda/Roundcube/Druid 请求等）；
  Rust/Python 在全部正反例上逐字段一致。
  Rust `exploit` 单测 10 项、全量单测 80 项通过（另有 3 个二进制单测通过）；
  `tests/test_web_exploit_shield.py` 3 项通过；release DLL 2,550,272 字节。

### 结构化日志

- `src/logs.rs` 提供 `log.query_jsonl`：按 `app/security/guard/scan/ops/network` 六类日志格式读取并解析，支持文本、级别、类别与时间范围过滤，供主程序日志中心查询。

### 原生 LightGBM 树推理

- `src/lgbm.rs` 解析 LightGBM v3/v4 数值型文本模型（`num_class=1`、无类别/线性树、`binary`/回归目标）并直接在 Rust 中遍历树求和，概率与 LightGBM 原生 `Booster.predict` 误差在 1e-15 量级。
- C ABI：`dreamav_lgbm_load_file` / `dreamav_lgbm_info` / `dreamav_lgbm_predict` / `dreamav_lgbm_free`；CLI 与 JSON 诊断可用 `lgbm.info`。
- Python `dreamav/models/booster_io.py` 的 `RustBooster` 优先走该实现，SHAP 贡献与特征重要性仍按需懒加载原生 LightGBM；扫描 worker 不再导入 scikit-learn/SciPy/pandas，导入 `dreamav.scan.engine` 从约 6 秒降到约 0.5 秒，单 worker 常驻内存显著下降。不支持的目标/树类型自动回退原生 LightGBM。

## 构建

需要 Rust 1.100+（x64 Windows MSVC 工具链）。

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cargo test --offline --manifest-path rust\dreamav-core\Cargo.toml
cargo clippy --offline --all-targets --manifest-path rust\dreamav-core\Cargo.toml
cargo build --release --offline --manifest-path rust\dreamav-core\Cargo.toml
```

产物：`target/release/dreamav_core.dll`、`target/release/dreamav-core-cli.exe`。
release 配置启用 `opt-level="z"`、`lto="thin"`、`codegen-units=1`、`strip="symbols"`，控制体积；
当前 `dreamav_core.dll` 为 2,550,272 字节（含 124 条 HTTP 漏洞规则与 37 个自定义匹配器，
较上一轮 109 条规则版本 2,539,008 字节增加 11,264 字节，约 0.44%）。
直通 ABI 与同源 release 的 JSON 路径在 4 MB 合成脚本上基准约 143 ms 对 163 ms（约 1.14x）。

## CLI

```text
dreamav-core-cli info
dreamav-core-cli version
dreamav-core-cli call '{"op":"system.info"}'
dreamav-core-cli serve              # stdin/stdout NDJSON 常驻
dreamav-core-cli hash <file> [...]
dreamav-core-cli features <file> [...]
dreamav-core-cli self-sign <subject> [days] [--no-mlkem]
```

## JSON 协议

响应外层：`{"ok":true,"backend":"rust","result":{...}}` 或 `{"ok":false,"backend":"rust","error":"..."}`。

| op | 说明 |
|----|------|
| `system.info` | 版本、ABI、后量子与扫描能力 |
| `pq.keygen` | 生成 X25519 + ML-KEM-768 + ML-DSA-65 密钥材料（base64） |
| `pq.hybrid_seal` / `pq.hybrid_open` | 混合 KEM 封装 / 解封 |
| `pq.mldsa_keygen` / `pq.mldsa_sign` / `pq.mldsa_verify` | ML-DSA-65 密钥、签名、验签 |
| `pq.cert_issue` / `pq.cert_self_sign` / `pq.cert_parse` / `pq.cert_verify` | 后量子证书 |
| `scan.features` / `scan.batch_features` / `scan.hash` | 文件特征 / 并行批处理 / 哈希 |
| `script.scan` | 脚本/AMSI 规则扫描（Rust 规则引擎，返回信号 ID 列表） |
| `log.query_jsonl` | 全来源日志查询（app/security/guard/scan/ops/network） |
| `lgbm.info` | 原生 LightGBM 推理诊断（已加载模型数、最近错误、C ABI 列表） |
| `apiguard.*` | API 级主动防御：`info/normalize/create/configure/ingest/status/reset/destroy` |

`dreamav_read_file_capped` 返回写入字节数，错误码：`-1` 打开失败、`-2` 读失败、
`-3` 输出缓冲区不足、`-4` SHA 缓冲区不足、`-5` 参数无效。

## Python 接入与回退

- `dreamav/rust_core.py`：ctypes 加载与调用；候选路径包含 `DREAMAV_RUST_CORE_LIB`、
  `DREAMAV_RUST_CORE_DIR`、冻结包 exe 旁 `rust/dreamav-core/`、`DREAMAV_ROOT`、
  仓库 `target/release|debug` 与 `dreamav/native/`。
- `dreamav/crypto/pq.py`：默认 `auto` 优先 Rust，不可用时回退 Python
  `cryptography`；可用 `DREAMAV_PQ_BACKEND=python` 强制 Python。
- `dreamav/crypto/pq_cert.py`：PEM/DER/Base64 证书封装与 CA 链。
- `dreamav/scan/engine.py::_read_capped_with_sha256`：优先 Rust 读取+整文件哈希，
  失败或 `DREAMAV_SCAN_RUST=0` 时回退 Python。
- 高级防护中心 `encrypted` 域：查询 `pq_status`、`pq_selftest`、`cert_parse`、
  `cert_verify`；写动作 `cert_self_sign`、`cert_issue`；`inspect_certificate`
  返回结构化证书与自签验签结果。

## 边界

- 本证书是 DreamAV 自主实现、可完整签发与校验的后量子证书格式，不宣称可被主流
  TLS 栈或浏览器直接信任。
- 仅提供证书解析/验签与后量子算法能力，不终止或解密真实 TLS 流量。
- 不包含任何第三方安全厂商品牌、驱动名或规则常量。

许可证：MIT。第三方依赖声明见 `THIRD_PARTY_NOTICES.md`。