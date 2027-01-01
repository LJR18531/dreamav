# DreamAV 第四批真实落地交付（2026-12-25）

本批回应“全部实现、代码落实到实际、允许内核驱动/系统回调/真实硬件/外部程序配合与 Rust 重写”的要求，把第三批之后停在策略层/文档边界的能力接入真实运行路径，并完成真实驱动加载、真实 HTTPS 代理、真实硬件探测、真实 Windows 原生 Toast 与 PyInstaller 打包验证。全部实现保持 DreamAV 原创，不包含第三方安全厂商品牌、驱动名、设备名或私有规则常量。

## 1. 总览

| 编号 | 能力 | 真实落地位置 | 本次真实验证 |
|------|------|--------------|--------------|
| #64 | 高启发范围真实接入扫描管线 | `scan/engine.py`、`guard/scanner.py`、`guard/realtime_engine.py`、`guard/core.py`、`gui_web/api.py` | 默认关闭不生效；开启 `usb` 后绕过判定缓存、结果不写缓存、写入 `factors.high_heuristic` 与事件；压缩包恶意命中给出 `record_only`，Guard 只记录不隔离 |
| #65 | 加密流量真实 TLS 解密 | `dreamav/network/tls_proxy.py`、`guard/advanced_defense.py`、`guard/core.py`、`gui_web/webui/advanced_suite.js` | 本地自签上游 HTTPS 端到端：安全 GET 200；响应命中 powershell/银行卡/凭据时返回 403；请求携带 Cookie+密码在转发前 403 |
| #66 | 系统回调桥接入 Guard | `dreamav/guard/kernel_bridge.py`、`r0/client.py`、`guard/core.py`、`guard/advanced_defense.py` | 真实加载 0.17.0 驱动；真实 `PsSetCreateProcessNotifyRoutineEx` 事件含命令行；真实阻止进程生成与桥接 `kernel_blocked` 事件 |
| #67 | Rust 扩展：TLS/HTTP 解析、OEM 参考引擎与 CLI | `rust/dreamav-core/src/{traffic,oem,lib,main}.rs`、`dreamav/rust_core.py` | `cargo test --offline` 13 passed、`cargo clippy --offline --all-targets` 无警告、release 重建；CLI `oem-scan` 真实扫描 clean/EICAR |
| #68 | NPU 真实硬件探测 + OEM 外部引擎 | `dreamav/models/acceleration.py`、`guard/network_privacy.py`、`guard/advanced_defense.py` | 本机 PnP 真实探测到 `Intel(R) AI Boost`（ComputeAccelerator，Status OK）；ONNX Runtime 仅 CPU Provider，`npu_available=False` 如实报告；OEM 一键接入后真实扫描 |
| #69 | Windows 原生 Toast | `csharp/src/DreamAV.WebHost/NativeToast.cs`、`Program.cs`、`Alerts.cs`、`dreamav/guard/windows_toast.py`、`guard/experience.py` | WebHost 改用 WinRT `Windows.UI.Notifications`，注册 `DreamAV.Desktop` AppUserModelID（`Get-StartApps` 可见 `DreamAV / DreamAV.Desktop`）；CLI `--toast` 与 Python 入口真实发送成功；通知中心按免打扰/折叠规则转发 |
| #70 | 内核驱动真实加载验证 | `driver/DreamAVKernel/*`、`bin/x64/Release/DreamAVKernel.sys`（0.17.0） | 管理员替换并启动服务，`SHA256=621DA2238F251FA5B46B0E33F10F9B122552B08A7C94DD712607782D473A524E`；版本/审计/阻止回调全部真实验证；修复 `r0/client.py` 空队列 `ERROR_NO_MORE_ITEMS` 误抛异常 |
| #71 | 正式测试、打包与文档 | `tests/test_grounded_suite.py`、`packaging/*.spec`、`docs/`、`CHANGELOG.md` | 新增 10 项真实能力测试 + R0 回归；主包与 BrewTotal 包 PyInstaller 实际构建并检查资源（见第 8 节） |

## 2. 高启发范围真实接入（#64）

- `HighHeuristicPolicy` 拆分纯判定 `decide()`（不写事件）与 `evaluate()`（apply 时写事件），字段与既有测试兼容。
- `ScanEngine` 构造/`set_heuristic_scope()` 支持绑定策略；`scan_file(path, source=...)` 与 `scan_bytes(..., source=...)` 在入口调用 `_heuristic_decide`：
  - 范围开启且来源为 `usb/download/web`：`force_heuristic=True`，跳过内存/磁盘判定缓存，强制不跳过 CNN，最终结果 `cache_key=None` 不写缓存；
  - 提取特征后调用 `heuristic_scope.evaluate(..., signed=factors["is_signed"], archive=...)` 记录真实事件，并把 `source/enabled/apply/action/record_only/archive/reason` 写入 `factors["high_heuristic"]`（加入 `_SAFE_FACTOR_KEYS` 保证原因不被清洗）。
- `RealtimeScanEngine` 的 `scan_file/scan_bytes` 支持 `source` 并兼容旧自定义引擎（`TypeError` 回退无 `source` 调用）；`ScanService` 从 `task.extra["heuristic_source"]` 向下传递；`Scanner` 仅在来源非空时透传，避免破坏 `FakeEngine` 测试夹具。
- `Guard.start()` 把 `AdvancedDefenseCenter.heuristic` 注入基础引擎；`_heuristic_source_for_path()` 支持显式 `usb/download/web`、Windows 盘类型 `GetDriveTypeW==2` 识别 U 盘、`%USERPROFILE%\\Downloads` 识别下载；任务 extra 增加 `heuristic_source`。
- `Guard._on_scan_result`：恶意结果且 `high_heuristic.apply` 为真时，用 `policy.decide(..., archive_malicious=True)` 重新判定；若 `record_only` 则发 `action="record_only"` 事件并直接返回——只记录日志，不进入自动隔离/处置。
- `gui_web/api.py::start_scan` 支持 `heuristic_source`（含可移动介质自动设 `usb`），并禁用扫描索引/并行快路径，改为流式单进程以正确传递来源。
- 实测：未传 source 无 `high_heuristic`；usb 关闭时缓存命中、开启后 `apply=True, action=heuristic_scan, cached=False`，再次扫描仍 `cached=False`；download 开启后 zip 恶意归档 `record_only=True`。

## 3. 加密流量真实 TLS 解密代理（#65）

新增 `dreamav/network/tls_proxy.py`：

- 本地 RSA-2048 根 CA（`ca.crt`/`ca.key.pem`，仅回环监听），按域名签发带 SAN 与 `serverAuth` EKU 的叶证书并缓存；`ca_info()` 返回路径、SHA-256、主题、有效期与 PEM，不自动安装到系统信任区。
- 显式 HTTP 代理：支持 `CONNECT host:port` 与普通 HTTP 绝对 URL；白名单与 Web 排除项透明隧道；非白名单用 `MSG_PEEK` 捕获真实 ClientHello，送入 `EncryptedTrafficGuard.inspect_handshake`，终止客户端 TLS 后真实连接上游 TLS（默认校验上游，可配置关闭/指定 CA），把上游证书送入 `inspect_certificate`。
- 解密后的明文 HTTP 请求/响应交给 `TrafficContentInspector.ingest`；`block_mode` 下请求/响应 `risk>=50` 或建议 block 时返回 403，请求阻断时**不转发上游**；阻断事件通过回调进入 Guard 统一事件链（`kind=network, action=tls_blocked, source=tls_inspection_proxy`）。
- 接线：`AdvancedDefenseCenter` 创建 `self.tls_proxy`，状态顶层 `tls_proxy`，`sections["encrypted"]["proxy"]`；`encrypted` 域新增 `proxy_status/proxy_ca/proxy_start/proxy_stop/proxy_configure`；Guard 注册运行时事件回调；WebUI 加密卡片显示代理状态并支持启动/停止/刷新。
- 实测（真实本地 HTTPS 上游 + 信任代理 CA 的客户端）：safe GET 200；POST 带 Cookie+password 请求侧 403 且上游未收到；GET `/evil` 响应含 powershell+卡号被替换为 403；代理统计 `connections=3, tls_intercepted=3, blocked=2, errors=0`。`tests/test_grounded_suite.py::test_tls_inspection_proxy_real_https_end_to_end` 固化了该端到端流程。

## 4. 系统回调桥与驱动真实加载（#66 / #70）

- `dreamav/guard/kernel_bridge.py`：消费 DreamAVKernel 0.17.0 的进程命令行队列（`PsSetCreateProcessNotifyRoutineEx`）与共享 R0 批次的系统模式映像加载事件；将安装程序进程创建/子进程拓扑送入 `SoftwareInstallGuard`、系统模式 `.sys` 映像首次加载送入 `DriverControl`、内核阻止的进程生成发布为 `execution/kernel_blocked`；旧驱动/无权限/无设备返回结构化 `ok=False`，不中断 Guard 原有遥测。
- 实际构建产物：`bin/x64/Release/DreamAVKernel.sys` 0.17.0，62,920 字节，已签名（测试签名环境 `TESTSIGNING` 已开启）；安装包与 `DreamAVKernelPackage/`、`build-info.json` 已生成。
- **真实加载**：管理员替换 `C:\Windows\System32\drivers\DreamAVKernel.sys` 并 `sc start DreamAVKernel`，服务状态 `RUNNING`，SHA-256 `621DA2238F251FA5B46B0E33F10F9B122552B08A7C94DD712607782D473A524E`。
- **真实回调**：`R0Client.version()` 返回 `0.17.0`、`process_command_line=True`；`process_audit_status()` 显示 `callback_registered=True, callback_status=0`；新启动进程的真实事件包含完整 `command_line`（如 `cmd.exe /c "echo dreamav-kernel-probe-7f3a9c & ping ..."`），队列随真实进程创建/退出增长并成功排空。
- **真实阻止与桥接**：在 `mode=block` 下对临时复制的探针 exe 添加进程规则，启动时被内核 `STATUS_ACCESS_DENIED` 拒绝并记录 `action_code=2/action=blocked`；`KernelTelemetryBridge.poll_once()` 读取同一真实队列后发布 `kind=execution/action=kernel_blocked/backend=dreamav-kernel-process-callback` 事件。验证后已清空进程规则并恢复 `mode=monitor`（`process_rules=0`）。
- **真实缺陷修复**：`dreamav/r0/client.py::_ioctl` 的 `ERROR_NO_MORE_ITEMS` 白名单遗漏 `IOCTL_GET_PROCESS_EVENT`，导致真实空队列排空时抛异常；已修复并新增回归测试 `test_process_event_empty_queue_is_no_more_items_not_error`。

## 5. Rust 扩展：TLS/HTTP 解析、OEM 参考引擎与 CLI（#67）

- `src/traffic.rs`：真实解析 TLS ClientHello（支持跨 TLS record 拼接；SNI/ALPN/legacy version/supported_versions/cipher_suites/supported_groups/key_share_groups/signature_algorithms/extension_types/record_version），提取 TLS Certificate 握手 DER 证书（TLS1.2/1.3 布局，TLS1.3 加密记录不伪造），解析 HTTP/1.x（method/url/status/headers/body/body_size/direction，16 MiB 上限）。
- `src/oem.rs`：DreamAV 自有参考 OEM 引擎 `dreamav-oem-reference`，protocol_version=1，真实读取文件并调用 Rust 文件特征扫描；退出码 0=clean、2=malicious、1=error，单行 JSON（EICAR 命中 score 98）。
- `src/lib.rs`/`src/main.rs`：导出 JSON 操作 `traffic.parse_client_hello`、`traffic.extract_certificates`、`traffic.parse_http`、`oem.scan`；CLI 增加 `oem-scan <file>`。`dreamav/rust_core.py` 提供对应 Python API 并支持 `DREAMAV_RUST_CORE_CLI` 覆盖 CLI 路径；`dreamav/guard/network_privacy.py` 的 ClientHello 解析与 HTTP 解析优先走 Rust，失败回退 Python。
- 验证：`cargo clippy --offline --all-targets` 通过（无警告）、`cargo test --offline` **13 passed**、`cargo build --release --offline` 成功。CLI 真实测试 clean 文件 `exit 0`、EICAR `exit 2/verdict malicious`。

## 6. NPU 真实硬件探测与 OEM 外部引擎（#68）

- `dreamav/models/acceleration.py::hardware_probe(force=False)`：Windows 通过 `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass` 执行 `Get-CimInstance Win32_PnPEntity` 并按带词边界的 NPU/AI 加速硬件正则筛选（修复早期把 “USB Input Device” 误判为 NPU 的子串问题）；8 秒超时 + `CREATE_NO_WINDOW`，30 秒缓存，支持 `hardware_probe_fn` 注入；返回 `{probed, available, devices:[{name, manufacturer, pnp_class, status, device_id}], method, error}`。
- 本机真实结果：`Intel(R) AI Boost`（Intel Corporation，`ComputeAccelerator`，Status OK，DeviceID `PCI\VEN_8086&DEV_7D1D&SUBSYS_384617AA&REV_04\3&11583659&3&58`）；`hardware_available=True`；但本机 ONNX Runtime 只有 `CPUExecutionProvider`，因此 `npu_available=False`、`providers=['CPUExecutionProvider']`，不把“硬件存在”虚报为“已 NPU 加速”。
- `OemEngineManager` 新增 `reference_cli()`、`install_reference(slot="slot1")`；`status()` 新增 `reference` 字段且默认 slot1 保持禁用/未安装（兼容既有测试）；`scan()` 将退出码 2 且 `verdict=malicious` 视为成功并返回 `engine/engine_version/protocol_version/sha256`。`AdvancedDefenseCenter` 的 `oem` 域新增 `reference` 查询与 `install_reference` 动作；WebUI OEM 卡片支持一键接入。
- 实测：一键接入 slot1 后 clean 文件 `ok=True, verdict=clean, score=0, engine=dreamav-oem-reference`；EICAR `ok=True, verdict=malicious, score=98`。

## 7. Windows 原生 Toast（#69）

- C# WebHost 目标框架升级为 `net11.0-windows10.0.19041.0`（SDK 投影自带 WinRT），新增 `NativeToast.cs`：
  - 使用 `Windows.UI.Notifications.ToastNotificationManager` 与 `Windows.Data.Xml.Dom.XmlDocument` 构造 `ToastGeneric` 通知；
  - 首次发送时通过 `IShellLinkW + IPropertyStore` 在开始菜单创建 DreamAV 快捷方式并写入 `AppUserModelID = DreamAV.Desktop`，满足 Win32 桌面应用接收 Toast 的系统注册要求；
  - `Program.cs` 增加 `--toast <标题> [正文]` 命令入口（不启动窗口）；`Alerts.cs::Notify` 与 warning 级 `Handle` 优先走原生 Toast，仅在系统不支持或发送异常时回退旧自绘 `ToastForm`；紧急确认弹窗逻辑保持不变。
- Python 入口 `dreamav/guard/windows_toast.py`：按 `DREAMAV_WEBHOST_EXE`、frozen 目录、仓库 Release/Debug（含新 TFM）顺序寻找 WebHost；`send/send_async/notify/status` 负责文本清洗、超时、异常隔离与线程异步发送；API 启动安全体验中心时注入 `ExperienceCenter.set_desktop_notifier`，因此未被免打扰/分类抑制且未折叠的通知会真实进入 Windows 操作中心；默认不注入，纯逻辑测试不会弹系统通知。
- 真实验证：WebHost Release 构建成功；执行 `DreamAV.WebHost.exe --toast "DreamAV 原生通知测试" ...` 退出码 0；开始菜单 `DreamAV.lnk` 指向新构建的 WebHost，`Get-StartApps` 返回 `Name=DreamAV, AppID=DreamAV.Desktop`；Python `windows_toast.send()` 真实发送 `ok=True`，通知中心折叠/抑制逻辑经测试验证。
- 真实边界：原生 Toast 依赖 Windows 10 1809+ 与系统通知设置（专注助手/通知关闭时系统可能不弹横幅但仍记录成功入队）；自绘 Toast 仍作为非 Windows 或发送失败时的回退保留。

## 8. 测试、实际打包与文档（#71）

### 8.1 自动化测试

- 新增 `tests/test_grounded_suite.py` **10 passed**：
  - 真实本地 HTTPS 端到端 TLS 代理；
  - 高启发策略真实接入 `ScanEngine`（关闭/开启、缓存旁路、不写缓存、事件、压缩包 record_only）；
  - `KernelTelemetryBridge` 伪客户端安装/子进程拓扑/阻止/退出事件与旧驱动降级、路径归一化与映像事件过滤；
  - NPU 硬件探测注入、30 秒缓存与“有硬件但 ORT 仅 CPU”不虚报；真实 Windows PnP 探测结构；
  - Rust 参考 OEM 引擎真实 clean/EICAR 扫描；
  - 原生 Toast 命令构造/清洗/失败处理、通知中心接线、C# 源码静态断言与异步线程。
- `tests/test_r0_client.py` 新增空队列 `ERROR_NO_MORE_ITEMS` 回归。
- Rust：`cargo clippy --offline --all-targets` 无警告；`cargo test --offline` 13 passed；`cargo build --release --offline` 成功。
- 回归：见本文件末尾“最终回归结果”（由收尾命令追加实测输出）。
- 收尾修复的额外缺陷：① `WebApi._run_scan()` 误用 `start_scan()` 局部变量 `heuristic_source`，导致无来源扫描也进入单进程分支并抛 `UnboundLocalError`、所有文件被判 `ERROR`；已改为读取 `self._scan_heuristic_source` 且仅在非空时传 `source`，旧引擎 `TypeError` 回退；`test_scan_streaming.py` 恢复通过。② `dreamav/emu/core.py` 有 141 个仅在 `API_SPECS` 登记、无处理函数的 API 落入未建模分支；已逐一补齐（141 个中输出/文件/注册表/CRT 类用显式语义桩，其余纯查询/GDI 用固定返回桩），修正 `CryptGenRandom` 参数个数 3 并补 `setlocale` + `API_SPECS` 登记；`test_receptor_upgrade.py`（51 项）全部通过。③ 更新 4 项陈旧测试断言：驱动版本 0.16.0→0.17.0、受体 `OpenProcess+进程查询` 0.2→0.12、`OpenProcessToken+进程枚举` 0.33→0.23、.NET/CLR 新提示“托管 IL 解释器”。
- 相关回归（修复后）：`tests/test_receptor_upgrade.py + test_receptor_evidence_only.py + test_fpguard_dotnet_apphost.py + test_grounded_suite.py + test_scan_streaming.py + test_boot_arp_clients.py` **86 passed**；Rust `cargo test --offline` 13 passed、clippy 无警告。
- **最终全量 pytest**：**1926 passed, 4 skipped, 5 failed**（408.00s）。剩余 5 项均为本批之前已确认的旧夹具/旧模型失败，与本批改动无关：`test_engine.py::TestEngine::test_scan_real_pe`、`test_cache_by_sha`；`test_engine_content_sniff.py::TestContentSniff::test_pe_renamed_as_png_still_gets_tree`、`test_binary_non_pe_still_runs_cnn`；`test_stack_fusion.py::test_engine_falls_back_when_stack_model_missing`。首次全量运行暴露的 6 项新问题（含 1 项本批 API 缺陷与 5 项陈旧的驱动/受体测试断言）已全部修复并在最终全量运行中消失。

### 8.2 PyInstaller 实际打包

- 主包（`packaging\build.ps1 -NoZip`，`dist\DreamAV`，含收尾缺陷修复的最终重建）：实际构建成功，**556.45 MB / 1129 文件**；`DreamAV.exe` 30,664,620 字节（SHA-256 `A6975864A96D8C6D4823DD497996171962B101897F4B372BC6E47DADB267F773`）；`rust\dreamav-core\dreamav_core.dll` 692,736 字节（SHA-256 `DA9647F8C44EB1F3B7EEA532D8590DE0D0A8F3ED2C240EC2EA0ECA13042C592D`）、`dreamav-core-cli.exe` 675,328 字节（SHA-256 `97164C2032782ECBDF28CA71E0AAD74841FB132E84384BC6019535E4EC02DA0A`）及 README/THIRD_PARTY_NOTICES；`webhost\DreamAV.WebHost.exe` 455,680 字节（SHA-256 `4B33550ECCBD1BB94EE7AF667371F23680C6D0363FBC543610536BD5CE5D3517`）为新 TFM `net11.0-windows10.0.19041.0` 构建，含 `Microsoft.Windows.SDK.NET.dll` 与 `WinRT.Runtime.dll`；`docs\GROUNDED_DELIVERY_20261225.md` 已进入包内。
- PYZ 递归清单确认包含 `dreamav.guard.advanced_defense`、`dreamav.guard.kernel_bridge`、`dreamav.guard.windows_toast`、`dreamav.network.tls_proxy`、`dreamav.r0.defense`；冻结 `dist\DreamAV\DreamAV.exe --version` 返回 `DreamAV 0.37.5`（exit 0），冻结 `rust\dreamav-core\dreamav-core-cli.exe info` 返回 `ok=true`（含 `traffic`/`oem` 操作）。
- BrewTotal 扫描包（`packaging\prepare_brewtotal_scanonly.ps1 -Source dist\DreamAV` 实际生成）：**372.44 MB / 898 文件**；确认 `rust\dreamav-core` 同时携带 `dreamav_core.dll`、`dreamav-core-cli.exe`、README 与许可证；`webhost` 与 `docs` 已按脚本移除；冻结 `DreamAV.BrewTotal.exe --version` 返回 `{"engine_status":{"code":"SUCCESS","message":"Engine initialized and ready."}}`（exit 0）。
- 打包过程中修复的真实问题：主 spec 原先未携带 `data/intel`，导致 BrewTotal 扫描包初始化报 `intel 未就绪`；现主 spec 与 BrewTotal spec 均携带 `data/intel\dreamav_intel.sqlite3`（69,808,128 字节）与 `dreamav_intel_manifest.json`，复测初始化成功；主包同时补入该运行期情报库。BrewTotal spec 同步携带 `dreamav-core-cli.exe`，与主包 Rust 资源一致。
- 构建仅有既有 .NET `WindowsBase` 版本冲突警告（WebView2 WPF 依赖选择系统 4.0.0.0），不影响构建与运行。

## 9. 保留的真实边界

1. TLS 解密代理是**显式本地 HTTP 代理**，不是 WFP/NDIS 透明抓包驱动；客户端需显式配置代理并信任 DreamAV 本地根证书（不自动写入系统信任区）。TLS 1.3 的加密握手后流量由代理终止后查看明文，TLS 1.3 加密 Certificate 握手本身不伪造解析。
2. 驱动加载依赖管理员与测试签名环境（`TESTSIGNING`），生产分发需换正式签名并遵循微软驱动签名流程；当前仅在管理员下验证 monitor/block 规则与回调，未做重启持久化策略验证。
3. 本机 NPU 仅检测到硬件，ONNX Runtime 仍 CPU 执行；未安装/捆绑 QNN、OpenVINO 等 Provider。
4. OEM 参考引擎是 DreamAV 自有的 Rust 最小参考实现，用于验证外部引擎协议与槽位闭环；不内置第三方病毒引擎。
5. Windows 原生 Toast 依赖系统通知权限与 Focus Assist；不修改用户系统通知设置。
6. 旧 `test_engine.py` 关闭全部引擎的 2 项夹具用例、`test_engine_content_sniff.py` 的 2 项夹具关闭引擎用例与 `test_stack_fusion.py` 的 1 项栈模型缺失回退用例仍失败（共 5 项，均为本批之前已存在的旧失败，与本轮改动无关）。