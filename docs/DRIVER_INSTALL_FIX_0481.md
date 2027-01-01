# 驱动安装提示“未知错误”修复（0.48.1）

2026-12-26。用户在冻结包 `dist\DreamAV` 的主动防御页面点击“安装并加载驱动”时提示 `安装未完成：未知错误`。

## 1. 根因

1. **0.48.0 发布包未携带驱动安装组件**：上次用 `packaging\build.ps1 -NoZip` 构建，未传 `-IncludeDrivers`。包内没有 `driver\install-*.ps1`、`driver\filter-package.ps1` 与 `bin\x64\Release\DreamAV{Kernel,Wfp,Filter}Package`。`onboarding.install_drivers` 逐个组件找不到安装脚本，全部记为 `找不到安装脚本`。
2. **组件已就绪时失败详情被吞掉**：本机三套驱动服务此前已由开发目录安装并全部 `RUNNING`，`probe_setup` 探测 `kernel/wfp/filter` 全为 `ready`。`install_drivers` 仅在 `requested_ready` 为 False 时写入顶层 `error/failed`，脚本全部失败但组件就绪时返回 `ok=False` 且没有 `error`，标记文件记录 `last_ok=false / last_error=""`。
3. **前端回退文案**：`app.js` 在结果没有 `error/message` 时回退到“未知错误”，最终表现为 `安装未完成：未知错误`。

现场标记 `dist\DreamAV\data\guard\onboarding.json`：`last_attempt_at=1798292747`、`last_components=["kernel","wfp","filter"]`、`last_ok=false`、`last_error=""`、`components` 全 `true`，与上述链路一致。

## 2. 修复

- **发布包补带驱动组件**：使用 `packaging\build.ps1 -NoZip -IncludeDrivers` 重建 0.48.1 主包，随包携带：
  - `driver/install-test.ps1`、`install-wfp.ps1`、`install-filter-test.ps1`、`filter-package.ps1`、`install-arp.ps1`、`install-api-guard.ps1`、`uninstall.ps1`；
  - `bin/x64/Release/DreamAVKernelPackage`（sys/inf/cat）、`DreamAVWfpPackage`（sys/inf/cat）、`DreamAVFilterPackage`（sys/inf/cat），以及已有的 `DreamAVApiGuardPackage` 与构建信息文件；
  - 不携带驱动源码与 PDB。
- **新增安装包预检** `dreamav/onboarding.py::driver_payload_status(project_root, components)`：只读检查每个组件所需安装脚本与包目录内 `.sys/.inf/.cat` 是否齐全，返回 `ok/root/components/missing`。
- **提权前预检** `dreamav/gui_web/api.py::WebApi.onboarding_apply`：在清标记、请求 UAC 之前先检查 `kernel/wfp/filter` 安装包；缺件时直接返回 `当前程序包缺少驱动安装组件：… 请使用包含 driver/ 与 bin/x64/Release 的完整发布包后重试。`，并附 `missing_payload` 列表，不再静默进入提权子进程。
- **脚本失败详情聚合** `install_drivers`：无论探测状态是否全部就绪，只要任一安装脚本非零退出，就把组件名与脚本最后一行错误写入顶层 `error`（`驱动安装脚本执行失败：kernel（…）；wfp（…）`）与 `failed`，并写入标记 `last_error`；组件未就绪与脚本失败同时存在时两段都保留。
- **前端回退文案**：`app.js` 安装按钮兜底改为 `请查看组件状态或安装日志`，首次向导 catch 兜底改为 `请求未收到响应，请检查 DreamAV 主进程是否仍在运行`，不再直接显示“未知错误”。
- 版本号升到 **0.48.1**。

## 3. 验证

- `tests/test_onboarding.py` 新增 3 项：组件就绪但脚本失败时返回非空聚合错误并写入标记 `last_error`；缺安装脚本时不调用 runner 且错误包含 `找不到安装脚本` 与脚本名；`driver_payload_status` 检出缺失项；`WebApi.onboarding_apply` 缺包预检在 UAC 前直接返回明确错误且不写标记。`test_onboarding.py` **19 passed**；与 `test_kernel_api_guard.py` 联合回归 **37 passed**。
- `node --check dreamav\gui_web\webui\app.js` 通过。
- 冻结包验收见下节。

## 4. 0.48.1 冻结包验收

- 构建：`packaging\build.ps1 -NoZip -IncludeDrivers`，产物 `dist\DreamAV` **640 文件，约 332.5 MB**（比 0.48.0 的 615 文件增加 25 个驱动安装相关文件）；`DreamAV.exe` 15,874,915 字节，SHA-256 `9242F6DFC519B48473875526EA388FD0BFFF146191E0E051C84CBA6BCE9316B6`。
- 驱动组件：`driver_payload_status(project_root=dist\DreamAV, components=("kernel","wfp","filter"))` 返回 `ok=True, missing=[]`；包内 `driver/install-test.ps1`、`install-wfp.ps1`、`install-filter-test.ps1`、`filter-package.ps1`、`install-api-guard.ps1`、`uninstall.ps1` 及 `bin/x64/Release/build-info.json`、`filter-build-info.json` 与源码哈希一致；`DreamAVKernelPackage`、`DreamAVWfpPackage`、`DreamAVFilterPackage` 的 `.sys` 与 `bin/x64/Release` 构建产物哈希一致（`621DA223…`、`613CA95F…`、`41E9AF3E…`）；同时携带 `DreamAVApiGuardPackage`。未携带 `DreamAVArpPackage`（当前无 ARP 驱动构建产物，构建脚本按既有逻辑给出警告，不属于本次引导安装组件）。
- 冻结包命令：`--version` exit 0 / 无 stderr / `DreamAV 0.48.1`；`status` exit 0 / 无 stderr / 14,702 字节合法 JSON（`version=0.48.1`、30 个顶层键）；`scan C:\Windows\System32\notepad.exe --json` exit 0 / `clean` / `elapsed_ms=104.57`。
- 回归扫描：上报包 D/E 合成样本仍为 `malicious`（0.978305 / 0.970036）、`variant` D/E、`infection_core`、`repair.available=true` 且修复模式正确，原文件 SHA-256 未变。
- 非管理员探针：`DreamAV.exe onboard apply --components kernel wfp filter --no-elevate` 按预期返回 `needs_elevation=true`、`root=dist\DreamAV`，内核组件探测 `ready=true`、`driver_version_text=0.17.0`；本轮未触发 UAC 弹窗执行最终提权安装，避免打断当前桌面，实际安装由用户启动 0.48.1 后点击完成。当前已安装的 `DreamAVKernel`、`DreamAVWfp` 服务均为 `RUNNING`，`DreamAVFilter` 实例 `Altitude=328800`，三者镜像哈希与随包包内 `.sys` 完全一致，安装脚本将走“相同二进制已安装/保持运行”的成功路径。
- 验收生成的 `data\logs`、`data\cache` 启动产物在交付前清理。