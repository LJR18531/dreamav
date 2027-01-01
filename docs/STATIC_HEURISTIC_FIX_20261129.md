# 静态启发式修复（2026-11-29）

## 1. 浏览器 JS 不再被当成 WSH/PowerShell

### 问题

`effect` 的 `httpApiSwagger.js` 是 npm 依赖里的 Swagger UI 资源，但：

- 里面有一个 `new ActiveXObject("htmlfile")` 的**浏览器兼容 polyfill**；
- 还嵌入了大量 CSS/JS 字符串，含 `powershell`、`fromCharCode` 等文本。

`scripts.py` 和 `pyscan.py` 把 `new ActiveXObject(...)` 一律当 WSH 标记，
于是走了完整 PowerShell/持久化/混淆规则，得到 0.66，被引擎判“可疑”。

### 修复

`dreamav/scan/scripts.py`：

- `_WSH_LOCAL_RES` 的 `activexobject/createobject` 只认危险 ProgID：
  `WScript.Shell`、`WScript.Network`、`Scripting.FileSystemObject`、
  `Shell.Application`、`ADODB.Stream`、`MSXML2.XMLHTTP`；
- `new ActiveXObject("htmlfile")` 不再算 WSH；
- 新增 `_looks_like_markup()`：`.js` 内容实际是 CSS/HTML/SVG 时直接
  `applicable=False`，不按脚本判。

`dreamav/scan/pyscan.py`：

- `JS_HIGH_STRINGS` 去掉裸 `activexobject`，只保留危险 ProgID；
- 新增浏览器 JS 判定：没有 WSH 危险 ProgID、也没有 `child_process/spawn(`
  等 Node 执行能力时，标记为 `browser_js`，清空 PowerShell/混淆证据，判 clean；
- 真 WSH/HTA 仍保留 `WScript.Shell + MSXML2.XMLHTTP + ADODB.Stream` 的恶意组合。

### 实测

- `httpApiSwagger.js`：`scripts.analyze_file` 从 **0.6599 / suspicious** 变为
  **0.0 / clean**，无信号；
- 新增回归测试：`new ActiveXObject('htmlfile')` + `eval` + `fromCharCode`
  + `powershell -enc` 的浏览器 polyfill 判 clean；HTA/WSH 仍判恶意。

## 2. checksum/PDB/debug 不再作为“恶意证据”展示

`dreamav/scan/explain.py` 新增 `_WEAK_MALICIOUS_FEATURES`：

- `header/checksum_valid`
- `header/pdb_present`
- `header/has_debug`
- `header/rich_header`
- `general/headers_ratio`
- `header/is_dotnet`
- `header/is_signed`

这些在正常开发工具/安装器里很常见。即使 SHAP 方向是 malicious，也不再
在 reasons 里显示为恶意证据，避免出现“PE 校验和有效 → 偏向恶意”这种误导。

注意：这是**解释层**修复，模型分数本身未变；树模型仍需要用 v5b 剪枝版
（checksum/PDB/linker/image_base 清零）替换生产权重，才能从根上减少依赖。

## 3. 后台白文件拉取

新增官方 winget 包到 `data/config/white_pkgs_w30.txt`：

- .NET SDK 8、Windows SDK、IntelliJ/PyCharm Community、Blender、FreeCAD、
  QGIS、KiCad、OpenSCAD、DBeaver、PostgreSQL、MySQL、VirtualBox、WireGuard、
  OpenVPN、AWS CLI、Google Cloud SDK、Azure CLI。

后台任务：`tools/fetch_white_installers_w30.ps1`，只下载官方安装包，不执行。
日志：`data/logs/white_installers_w30.log`。
下载完成后用 `tools/extract_white_installers_w30.py` 解包入库。

## 验证

- `pytest tests/test_js_script_scan.py`：**7 passed**；
- `pytest tests/test_explain_weak_features.py`：**1 passed**；
- 全量测试（排除 3 个 R0 外部协议收集错误）：**513 passed, 1 warning**；
- 规则编译 8 文件 0 错误。

## 限制

- 浏览器 JS 只看静态内容；恶意浏览器扩展的下载/执行链仍需行为/沙箱；
- 树模型仍未替换为剪枝版，score 仍可能被 checksum/PDB 影响；
- winget 下载是后台长任务，结束前不要重复跑同一批；超时/失败会写日志。
