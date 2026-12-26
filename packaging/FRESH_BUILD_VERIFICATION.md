# 冻结构建体积与冒烟验证（2026-12-26）

## 范围

- 源码基线：`7daf4bf`（本轮仅修改 `packaging/dreamav.spec`、scan-only spec、静态构建测试与本记录）。
- 环境：Windows 11 10.0.26200、Python 3.12.4、PyInstaller 6.22.3。
- 工作树缺少 `data/models` 与 `tools`，在临时 staging 目录以只读 junction 挂载
  主工程 `E:\le\0Safe\my2dream\data`、`tools\anvil-sams`、`tools\unpack_tools`、`tools\upx`，
  并复制当前工作树的 `dreamav/`、`packaging/` 与 Rust release 二进制后执行完整 PyInstaller
  Analysis/COLLECT。模型/工具资产未提交到仓库。
- 这是**实际 PyInstaller 冻结目录**，不是最终发布 ZIP：未执行 `build.ps1` 中复制
  `使用说明.txt`、browser-extension、docs 与签名/压缩步骤；未在 Win10 虚拟机验证。

## 实测体积（同一 staging、同一数据/工具资产）

| 版本 | 文件数 | 字节数 | MiB |
|---|---:|---:|---:|
| 本轮优化前 full spec | 844 | 334,671,542 | 319.17 |
| 本轮优化后 full spec | 450 | 307,017,204 | 292.80 |
| 差值 | -394 | -27,654,338（-7.97%） | -26.37 |

本轮优化内容：

1. full spec 排除当前 C# WebView2 宿主不使用的 `webview`、`gevent`、`pythonnet`、
   `clr_loader`、`clr`，以及非运行时 `PIL`、`pytest`、`_pytest`。
2. full 与 scan-only spec 过滤 `collect_all("onnxruntime")` 带入的纯 Python
   量化/转换/工具/训练辅助目录与 hiddenimports，只保留 `capi` 与顶层 API；
   同时正确处理 `collect_all` 对目录内直接文件使用无尾斜杠目标路径的情况。
3. 构建后确认 `_internal/PIL`、`webview`、`gevent`、`pythonnet`、`pytest`、`_pytest`
   均不存在，`_internal/onnxruntime` 仅保留 `capi` 目录。

## 冻结产物冒烟

最终解压目录中 `data/`、`tools/`、`rust/` 已按 `build.ps1` 的位置移到 `DreamAV.exe` 旁。
所有扫描通过 `Start-Process -Wait -RedirectStandardOutput/-RedirectStandardError` 执行，
避免 PowerShell 在窗口化 exe + 管道下提前返回。

| 检查 | 结果 |
|---|---|
| `DreamAV.exe scan C:\Windows\System32\notepad.exe --engines tree --quiet --json-out ...` | 退出码 0，verdict=clean，score=0.002672，tree 得分存在 |
| 同上 `--engines cnn` | 退出码 0，verdict=clean，score=0.004491，cnn 得分存在，无 error |
| 同上 `--engines yara` | 退出码 0，verdict=clean，score=0.0，无 error |
| 打包的 Rust vaultctl | 存在，193,024 B，SHA-256 `EEBCDD50DBA65DD2002296AD1BDD65A00DF4E6580A9FFC8C369CAAE7A0DA6486` |
| 打包的 Rust ETW sidecar | 存在，295,936 B，SHA-256 `FA7D2BDF1F4C320BEB8121DFC8D8EC7CE453FC8CF5A4EB0560E08ADC70291A7E` |
| PYZ / Analysis TOC | 包含 `dreamav.scan.mail`、`dreamav.user_vault`、`dreamav.vault_backup`、`dreamav.guard.ai_rules` |
| webui 资源 | 包含 `mail_scan.js`、`vault_backups.js`、`url_allowlist.js`、`ai_rules.js` |

## 仍未验证 / 边界

- 未在最终冻结包内实际点击 WebView2 GUI、触发保险库加密/解密或执行 `.eml` 扫描；
  以上仅验证模块已打包、冻结 CLI 的 tree/CNN/YARA 扫描真实运行成功。
- `status` 显示辅助树 `tree_v28.txt` 不存在，主树模型已加载；这是当前数据资产/配置状态，
  不是本轮裁剪造成。
- 未执行管理员 ETW soak/内存测量、驱动加载、蓝屏、Win10 兼容验证，也未生成签名发布 ZIP。

## 最新源码复验（2026-12-26，源码 `c78b76a`）

在新增隐私只读审计、通知免打扰、加密保险库快照、邮件附件、TLS 协商解析与通知治理后，
以同一临时 staging（主工程 `data/tools` 只读挂载）重新执行完整 PyInstaller 构建：

| 项目 | 本轮优化前基线 | 首轮优化后 | 最新源码复验 |
|---|---:|---:|---:|
| 文件数 | 844 | 450 | 453 |
| 字节数 | 334,671,542 | 307,017,204 | 307,079,716 |
| MiB | 319.17 | 292.80 | 292.85 |

- 相对最初基线：文件数 -391，字节数 -27,591,826（-8.24%）；文件数比首轮优化后多 3 个，
  来自新增 webui 资源与打包内容，体积仅增加 62,512 字节。
- PYZ/Analysis TOC 确认包含：`dreamav.privacy`、`dreamav.notify_quiet`、
  `dreamav.vault_snapshot`、`dreamav.user_vault`、`dreamav.vault_backup`、
  `dreamav.scan.mail`、`dreamav.network.app_protocol`、`dreamav.guard.ai_rules`、
  `dreamav.guard.core`。
- webui 资源确认包含：`privacy.js`、`privacy.css`、`vault_snapshot.js`、`mail_scan.js`、
  `vault_backups.js`、`url_allowlist.js`、`ai_rules.js`。
- `_internal/PIL`、`webview`、`gevent`、`pythonnet`、`pytest`、`_pytest` 仍不存在；
  `_internal/onnxruntime` 仅含 `capi`；Rust vaultctl/ETW 二进制大小与 SHA-256 与上表一致。
- 最新冻结 CLI 实测：tree（exit 0，clean，0.002672）、CNN（exit 0，clean，0.004491）、
  YARA（exit 0，clean，无 error）全部通过。
- 本次复验仍是解压目录，不是最终发布 ZIP；新增隐私/免打扰/保险库快照/邮件扫描仅验证
  “模块已打包”与相关源码测试，未在冻结产物的真实 WebView2 界面逐项点击或在冻结进程内
  调用这些 Web API。

## 最终功能集复验（2026-12-26，源码 `5a1a1a0`）

在最新功能集（临时 IP 封禁手动解除、邮件正文链接本地 URL 防护比对）之后再次完整构建：

| 项目 | 最初基线 | 上一轮 `c78b76a` | 最新 `5a1a1a0` |
|---|---:|---:|---:|
| 文件数 | 844 | 453 | 453 |
| 字节数 | 334,671,542 | 307,079,716 | 307,106,780 |
| MiB | 319.17 | 292.85 | 292.88 |

- 相对最初基线：-391 文件、-27,564,762 字节（-8.24%）；比上一轮仅 +27,064 字节，来自
  最新安全/邮件代码与 webui 更新，未引入新的第三方运行时。
- PYZ TOC 确认新增/既有模块均在包内：`dreamav.privacy`、`dreamav.notify_quiet`、
  `dreamav.vault_snapshot`、`dreamav.user_vault`、`dreamav.vault_backup`、`dreamav.scan.mail`、
  `dreamav.network.app_protocol`、`dreamav.guard.core`、`dreamav.guard.bruteforce`、
  `dreamav.guard.lateral`。
- webui：`privacy.js`、`privacy.css`、`vault_snapshot.js`、`mail_scan.js`、`vault_backups.js`、
  `url_allowlist.js`、`ai_rules.js` 均在包内；`_internal/onnxruntime` 仍仅含 `capi`；
  `PIL/webview/gevent/pythonnet/pytest/_pytest` 均未带入；Rust vaultctl/ETW 大小与
  SHA-256 与上表一致。
- 最新冻结 CLI 实测：tree（exit 0，clean，0.002672）、CNN（exit 0，clean，0.004491）、
  YARA（exit 0，clean，无 error）；构建后源目录为 453 文件 / 307,106,780 字节，冒烟运行
  生成的日志/缓存文件不计入包体。
- 同轮相关源码回归 127 passed（Guard 临时解封、暴破/横向、通知/免打扰、隐私、保险库快照/
  备份/核心、邮件附件与正文链接、URL 白名单/库、TLS 协商、网络控制、AI 规则与构建静态）。
- 仍不是最终发布 ZIP，也未在冻结产物真实 WebView2 界面逐项点击或调用新增 Web API。

## 内部验证 ZIP 组装与解压冒烟（2026-12-26，源码 `5a1a1a0`）

为验证 `build.ps1` 的发布布局，在独立临时目录复制 `out5` 冻结应用并按构建脚本补齐：
`使用说明.txt`、`browser-extension/`、`docs/`、`driver/` 源码、`config.json`（高召回辅助树
配置）、`DreamAV.BrewTotal.exe`（与主 exe 同 SHA-256）以及 `webhost/`（主工程已有框架依赖版
WebView2 宿主，排除 .pdb）。说明、文档与宿主来自主工程检出，扩展/驱动源码来自当前工作树。

- 清理冒烟日志/缓存后、压缩前的布局：**910 个文件，366,219,760 字节（349.26 MiB）**。
- 验证 ZIP：`DreamAV-0.37.1-verification-win64.zip`
  - 大小：**129,257,157 字节（约 123.26 MiB）**
  - 条目：910；`ZipFile.testzip()` 返回 `None`（全部 CRC 通过）
  - SHA-256：`C2686BF7E985FD4363ECB4F617F6A675AEBEDF9534067D56A290128971EDB45C`
  - 临时路径：`C:\Users\Lenovo\AppData\Local\Temp\dreamav-release-verify-ac3bfe04c751438d872f91f1d2589cc9\DreamAV-0.37.1-verification-win64.zip`
- 组装后冻结 CLI 实测（高召回 `config.json` 生效）：
  - tree：exit 0，clean，score 0.002672，engines 包含 `tree_aux` 与 `tree`
  - CNN：exit 0，clean，score 0.004491，无 error
  - YARA：exit 0，clean，无 error
  - `status`：主树已加载；辅助树已加载（300 棵，阈值 0.85）；无 `tree_v28` 缺失提示。
- 将 ZIP 解压到全新临时目录后再次运行冻结 tree 扫描：exit 0、clean、score 0.002672，
  `tree_aux`/`tree` 均参与；解压后首次运行日志/缓存由 910 增至 913 个文件，不计入 ZIP。

边界：这是**内部可复现验证 ZIP**，未做代码签名/时间戳/安装器，不是正式对外发布；宿主与文档
来自主工程已有产出，未重新发布 C# 宿主；未在验证 ZIP 中实际点击 WebView2 窗口或调用新增
Web API；驱动仅随源码、不附带或加载任何未签名 `.sys`。ZIP 仅存于临时目录，不提交进仓库。

## Outlook MSG 与脚本化自签名验证包（2026-12-26，源码 HEAD `62e6e50`）

在 `0ef3115`（Outlook `.msg` 基础解析）与 `134147b`（真实 HTTP 冒烟）之后重新冻结：
`out6` 源目录 **453 文件 / 307,115,230 字节（292.89 MiB）**；PYZ 确认包含
`dreamav.scan.outlook_msg`、`olefile`、`dreamav.scan.mail`、`dreamav.guard.core`、
`dreamav.vault_snapshot`。`.msg` 测试使用 Windows Structured Storage COM 实时生成的
真实 CFB/OLE 文件验证主题/发件人/正文链接/附件流、超限、嵌入/引用附件与畸形文件均按预期处理。

发布布局由仓库内 `packaging/verify_release.py` 可重复组装（`2383bb2`、`62e6e50`）：
- 输入 `out6`、当前工作树（浏览器扩展/驱动源码/高召回 config）与主工程 companions
  （使用说明/docs/WebView2 宿主）；输出目录由脚本独占创建，拒绝覆盖非空目录。
- 清理运行态日志/缓存后布局：**910 文件 / 366,248,985 字节**；布局树 SHA-256
  `356ea855d9b9a39d70eed78a58188881bc83c0ea3cc0108764f448cb00bc0eff`。
- 使用本机证书库中存在私钥、Code Signing EKU、已加入本机受信任根的**本地自签名证书**
  `CN=dreamav, O=LJR, OU=DreamAV, S=Local, C=CN`（SHA-1 指纹
  `312BB916573AEF42FDF1995CB96EDB8B13E3B8BD`）执行 `signtool sign /fd SHA256`。
- 签名文件（本机 `Get-AuthenticodeSignature` 均为 `Valid`）：`DreamAV.exe`、
  `DreamAV.BrewTotal.exe`、`webhost/DreamAV.WebHost.exe`、`webhost/DreamAV.WebHost.dll`、
  `rust/dreamav-vaultctl/dreamav-vaultctl.exe`、`rust/dreamav-etw/dreamav-etw.exe`。
- 生成 `DreamAV-0.37.1-verification-win64.zip`：**129,284,907 字节**、910 条目、CRC 全通过；
  SHA-256 `12e084b3991cfcb65e1971ac2a77107692deaf9adabadfacd730c34b2d25d86a`。
- `verification-manifest.json` 记录源码提交、companions 来源、布局哈希、ZIP 哈希、
  签名指纹/文件哈希及未公共信任提示；ZIP 与清单位于
  `C:\Users\Lenovo\AppData\Local\Temp\dreamav-signed-verify-66007fccdea24cd0955a7e1e304e9c41\`。
- 将签名 ZIP 解压到全新目录后 CRC 全部通过；6 个文件签名在本机再次验证为 `Valid`；
  高召回 config 下 tree（`tree_aux`+`tree`，score 0.002672）、CNN（0.004491）、YARA
  （score 0）扫描 `notepad.exe` 均 exit 0、clean、无 error。

边界：该签名使用**本地自签名证书**，只在本机当前用户/机器信任库中验证为 Valid；没有公共
CA/时间戳，其他机器默认不会信任，不能替代正式发布签名。未生成 MSI/NSIS 安装器；未实际
点击 WebView2 界面（启动会触发 UAC，未越过系统权限提示）；未在冻结包内调用新 Web API，
仅通过源码真实本地 HTTP 服务测试与冻结 CLI 扫描验证。签名为纯用户态 Authenticode，未对
任何驱动 `.sys` 签名或加载。

## 本环境外部阻断（记录）

- 驱动 runtime/蓝屏验证：没有可用的隔离 Win10 虚拟机/测试签名启动环境；当前实体 Win11
  不加载未签名候选驱动，因此该验证保持未完成。
- 公共信任正式签名：证书库只有自签名/测试证书；可做本机有效签名（见上），但无公共 CA
  代码签名证书、时间戳服务与正式安装器工具（未找到 ISCC/NSIS），不能宣称正式对外发布。
- 独立密码学审计：没有外部独立审计方出具报告；内部只能做单元/篡改测试与代码边界说明，
  不能替代独立审计结论。
- 真正 WORM/离机自动备份：当前只有第二位置快照导出+只读属性+校验，硬件/受控存储未提供，
  不能把只读属性或哈希清单说成防恶意重写。
- 真实 WebView2/Chrome 界面逐项点击：桌面可用但当前会话非管理员，启动 GUI 会触发 UAC；
  按规则未操作系统权限提示，静态 UI/HTTP/冻结 CLI 已测，完整 GUI 点击保持未验证。
