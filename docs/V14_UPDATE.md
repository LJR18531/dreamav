# DreamAV V14：软件层修复（2026-11-21 晚）

本轮只改**引擎之外**的软件面：CLI 行为、打包内容、冻结包路径、报告组件、多进程一致性。
模型/语料/训练没有动，判定口径（阈值、融合、模型文件）保持原样。

所有结论都有真跑证据；命令与产物路径列在文末。

---

## 0. 一句话结论

| 问题 | 修复前（真跑） | 修复后（真跑） |
|---|---|---|
| CLI 扫目录不递归 | `scan data\raw\wave7` → 退出码 1，「没有可扫描的文件」（3.5s） | 137 个文件、退出码 0，98 恶意 / 39 安全（14.6s） |
| 发布包扫 Inno 安装包 | `unpacked.failed=True`，原因「未找到 innoextract.exe」 | `failed=False`，解出 1 个条目 / 1 个内层 PE，单文件 856ms |
| 发布包导出 HTML 报告 | 报「此发布包未包含 HTML 报告组件（matplotlib）」 | 生成 `scan_*.html`（4,912 B）+ `scan_*.json`（21,491 B） |
| 冻结包解包工具路径 | 指向 `_internal\tools\unpack_tools`（不存在，`available=false`） | 指向 `<exe目录>\tools\unpack_tools`（`available=true`） |
| `--no-hashes` 多进程 | worker 忽略该开关，与单进程结果不一致 | worker 按开关加载；新增回归测试 |

发布包：`dist/DreamAV-0.11-win64.zip`（含 `tools/unpack_tools/` 解包器与 `docs/`）。
交付时以 `dist/SHA256SUMS.txt` 记录的大小/哈希为准（zip 重新压缩会改变哈希，
不在随包文档里写死）。BrewTotal 官方协议脚本 **17/17 PASS**；仓库测试 **40 passed**。

---

## 1. CLI 目录扫描默认不递归（真实用户可见）

`dreamav scan <目录>` 的帮助写着「默认递归」，代码却是：

```python
targets.extend(engine.walk(p, recursive=None if args.recursive else False))
```

不传 `--recursive` 就把 `False` 硬塞给引擎，只扫顶层。wave7 这类
「顶层全是分类子目录」的样本包会直接得到「没有可扫描的文件」——用户会以为目录是空的。

修复：不传时传 `None`，交给 `config scan.recursive=true` 决定；空结果时补目录提示。
回归测试 `tests/test_cli_scan_recursive.py` 用真实子进程验证子目录文件被扫到。

> 引擎的 `walk()` 本身没有错，GUI 也一直按 `_is_quick_shallow` 传 `recursive`；
> 只有 CLI 这一处 wiring 错了。

---

## 2. 发布包缺解包工具（能力缺口 + 耗时）

`packaging/dreamav.spec` 只带了 UPX，没有带 `tools/unpack_tools/{innoextract,7z}`。
于是发布包扫到 Inno 安装包时：

```json
"installers": [{"format": "inno", "attempted": true, "failed": true,
                "entries": 0, "pe_entries": 0,
                "reason": "未找到 innoextract.exe（先运行 tools/fetch_unpack_tools.py）"}]
```

安装包是恶意软件最大的传播渠道之一，等于把这渠道降级成「只看外壳」。

修复：spec 把 `tools/unpack_tools/{innoextract,7z}` 与 `manifest.json` 打进包；
build.ps1 既有的 `_internal/tools → tools` 移动逻辑会把它们放到 exe 旁边。
实测同一安装包（FFProInstall.exe，466 KB）：

| | 解包结果 | 单文件扫描耗时 |
|---|---|---|
| 修复前 | failed=True，0 个条目 | 2,163ms（失败路径 + 行为模拟） |
| 修复后 | failed=False，1 个条目 / 1 个内层 PE | 856ms |

> 解包器版本：innoextract 1.9、7z 26.06；两者都只读解包，不执行安装逻辑。

---

## 3. 冻结包里的根目录有两套来源（隐性能力丢失）

`dreamav/packers/installer.py` 自己按文件位置算根目录：

```python
PROJECT_ROOT = Path(__file__).resolve().parents[2]
```

源码运行时没问题；冻结包里 `__file__` 在 `_internal/` 下，算出来是
`dist\DreamAV\_internal`，而 build.ps1 已把 `tools/` 移到 exe 旁边。结果就是
**包里明明带了 innoextract，引擎还是报「未找到」**——第一版补工具的构建实测就是这样：

```json
"unpack_tools": {"dir": "...\\dist\\DreamAV\\_internal\\tools\\unpack_tools",
                 "7z": {"available": false}, "innoextract": {"available": false}}
```

修复：改为从 `dreamav.config` 取 `PROJECT_ROOT`（唯一来源，受 `DREAMAV_ROOT` 控制）。
同类隐患一并修掉：`scan/engine.py` 的本地 YARA 规则目录改用 `config.RULES_DIR`。
回归测试 `tests/test_frozen_root.py` 在子进程里设置 `DREAMAV_ROOT`，断言
`installer.PROJECT_ROOT / DEFAULT_TOOLS_DIR / DEFAULT_TEMP_ROOT` 全部跟着走。

---

## 4. HTML 报告被训练侧依赖拖死

`dreamav/report/builder.py` 顶层 `import matplotlib` + `from sklearn.metrics import ...`，
而扫描报告（HTML+JSON）根本不需要图表。发布包为体积排除了 matplotlib，于是：

- GUI「导出报告」直接返回「此发布包未包含 HTML 报告组件（matplotlib）」；
- CLI `--html` 在 import 阶段就抛 ImportError。

修复：
1. matplotlib / sklearn 改为**惰性加载**（`_pyplot()`，只服务训练报告的图表）；
2. 画不出图时返回文字占位，**不再把占位 HTML 塞进 `<img src>`**（顺手修掉一个潜在坏图）；
3. `WebApi.export_report` 不再把 ImportError 当「发布包没有报告组件」，真实异常如实返回。

实测发布包：

```powershell
DreamAV.exe scan <两个样本> --html data\tmp\html_out --quiet
# 报告: ...\scan_20261121_192429.html（4,912 B）
# 原始: ...\scan_20261121_192429.json（21,491 B）
```

单元侧用 `_PLT_FAILED=True` 模拟无 matplotlib，验证扫描报告照常生成、训练报告降级为占位。

---

## 5. 多进程与单进程的开关不一致

CLI 的 `--no-hashes` 只在单进程构造引擎时生效；多进程路径的 `options` 没传 `hashes`，
`_init_worker` 也没有这个参数——同一批文件单/多进程会给出不同判定。

同一处还有两个隐患：
- 进程池崩溃后在**父进程**里续扫，仍走 `_init_worker`，把 `_cache_write` 设成 False，
  之后整个进程都不再写磁盘缓存；
- 小批量（<16 文件）也在父进程里跑，同样被当成 worker。

修复：`hashes` 传进 worker；用 `options["parent"]` 区分「父进程续扫」与真正的 worker。
回归测试 `tests/test_parallel_engine_options.py` 用桩引擎断言参数与缓存写权限。

---

## 6. 变更清单

| 文件 | 改动 |
|---|---|
| `dreamav/cli/__main__.py` | 递归默认值、空结果提示、多进程传 `hashes` |
| `dreamav/scan/parallel.py` | worker 接收 `hashes`；父进程路径允许写缓存 |
| `dreamav/scan/engine.py` | `unpack_tools` 能力探测 + 加载说明 + `describe()` 暴露；YARA 本地规则用 `RULES_DIR` |
| `dreamav/packers/installer.py` | 根目录改用 `config.PROJECT_ROOT`；新增 `tools_available()`（只 stat，不起子进程） |
| `dreamav/report/builder.py` | matplotlib/sklearn 惰性化、图表占位与 `_chart_html` |
| `dreamav/gui_web/api.py` | `export_report` 恢复正常路径与真实错误 |
| `packaging/dreamav.spec` | 打入 `tools/unpack_tools/{innoextract,7z}` |
| `packaging/build.ps1` | 随包复制 `docs/` 到 exe 旁边（PyInstaller datas 会落到 `_internal`，用户翻不到） |
| `tests/test_cli_scan_recursive.py`、`tests/test_parallel_engine_options.py`、`tests/test_frozen_root.py` | 新增回归测试 |

验证命令（本轮真实执行）：

```powershell
.\.venv\Scripts\python.exe -m pytest tests -q                  # 40 passed
powershell -File packaging\build.ps1                          # 产物 940 文件 / 338 MB
powershell -File test-engine-protocol.ps1 -ExePath dist\DreamAV\DreamAV.BrewTotal.exe  # 17/17
dist\DreamAV\DreamAV.exe scan data\raw\wave7 --processes 4 --json-out ...   # 137 文件，98/39
dist\DreamAV\DreamAV.exe status                               # unpack_tools 均在 exe 目录下 available=true
```

---

## 7. 已知限制与下一轮候选（非机学）

1. **扫描报告只列告警明细**：安全文件只进计数，不逐条列出（4.9KB 报告就是这个原因）。
   若用户需要「全量清单」，应加一个开关，而不是默认把几万行塞进 HTML。
2. **安装包扫描变慢是能力换来的**：真实解包 + 内层 PE 扫描，单文件约 0.9~2s；
   后续可做「已解包内容按 SHA256 复用」减少重复解包。
3. **大文本非 PE 的双正则**：900KB 可打印 JSON 上 `_fill_strings` 的 IP/邮箱正则各 ~84ms
   （整段可打印字节被当成一个字符串）。这属于特征侧改动，需要与机学侧一起评估后才动。
4. **版本号不一致**：`--version` 仍是 `0.1.0`，包名是 `0.11`。下轮统一。
5. **判定缓存命名空间随引擎配置变化**：升级后首扫是冷缓存，属预期行为。

---

# V14.1（软件层第二批，2026-11-21 晚）

承接上面的候选 1、4，外加一条 CLI 冷启动优化。模型/阈值/语料仍未动。

## 1. CLI 轻命令不再拉起整条机学栈

`dreamav/cli/__main__.py` 顶层 `from ..scan.engine import ScanEngine`，而
`scan.engine` → `models.tree` → `lightgbm`（importtime 实测 2.34s）一路拉起来。
结果是 `--version`、`log`、`quarantine list` 这类根本不用引擎的命令也要等全栈导入。

修复：`ScanEngine` 改为在 `cmd_scan` / `cmd_status` / `cmd_watch` 内部导入。
源码实测 `python -m dreamav --version`：

| | 进程墙钟 |
|---|---|
| 修复前（importtime 记录 engine 栈 2.34s） | ≈2.6s |
| 修复后 | **0.45s** |

> 扫描/状态命令仍会按需导入引擎，行为不变。

## 2. 版本号单一来源

`dreamav.__version__ = "0.11.0"`（原来 `0.1.0`，与包名 `0.11` 两套数字）；
`build.ps1` 改为从 `dreamav.__version__` 派生 zip 名（取 major.minor），
输出仍是 `DreamAV-0.11-win64.zip`，只是以后不会再漂移。

## 3. 报告可选「全部文件（含安全）」

默认报告仍只列告警（全盘扫描几万行不可读），新增开关：

```powershell
DreamAV.exe scan <路径> --html <目录> --html-all
```

- API：`build_scan_report(..., include_clean=True)` / `build_html(..., include_clean=True)`；
- HTML 里多一个 `<details>` 折叠表（判定/文件/分数/耗时），上限 5,000 行并标注截断；
- 默认不传时输出与之前逐字节同构（回归测试断言安全文件名不出现在默认报告里）。

实测：`filter.dll`（安全）+ 1 个恶意样本，`--html-all` 报告 3,648 B，
含「全部文件（含安全）」与 `filter.dll` 条目；不带开关时同一批输出不含安全文件。

## 4. 验证

- `pytest tests -q` → **42 passed**（新增 `tests/test_report_include_clean.py`）；
- `--version` → `DreamAV 0.11.0`；
- 发布包重建后 BrewTotal 协议仍 17/17（见交付说明）。

---

# V14.2（软件层第三批：功能 / Bug / 体验，2026-11-21 晚）

这一轮动的是**界面与状态展示**，判定口径、模型、阈值一律没动。
验证方式升级成真实浏览器驱动：新增 `tools/ui_smoke.py`（Edge headless + CDP，
零第三方依赖），本次 9 项检查全部 PASS。

## 1. Receptor 不再是「未实现」（界面说了两年假话）

`dreamav/engines.py` 的 `DEFAULT_ENGINES` 把 Receptor 写死成
`unavailable / 需要驱动级 Hook`，引擎注册表也从不更新它。于是：

- 顶栏 Receptor 永远画成禁用；
- 页脚长期显示「**4 / 6** 引擎可用」；
- 而选项面板里 Receptor 默认是**勾上的**，实际也确实在跑。

实测证据（`d8c5b92350db_hosts.exe`，可疑 0.469 分）：
`engines["receptor"] = 0.48`，`behavior.emulated = True`、
`stopped_reason = exit_process`，即 unicorn 指令级模拟真的产出了行为证据。

修复：
- `EngineRegistry.mark()` 支持显式 `status=`；
- `ScanEngine.__init__` 按真实依赖（`unicorn`/`capstone`）+ 配置判断 Receptor，
  写成 `ready` 并附真实说明；缺依赖时写明缺哪个包。
- 界面页脚现在显示 **5 / 6 引擎可用**，顶栏 Receptor 显示 ✓，面板里写
  「指令级行为模拟（unicorn，仅灰区/强壳样本执行，不真执行）」。

## 2. GUI 引擎复选框跟随服务端配置

`get_status` 以前不返回 `describe()["engine_selection"]`，前端只能用 JS 里
写死的一份默认列表；`config.json` 的 `engines.enabled` 在界面上被无视。

- API 返回真实 `engine_selection`（enabled / available / default / explicit）；
- 前端首次拿到状态时同步复选框（只同步一次，不覆盖用户手动改动）。
- 回归测试 `tests/test_engine_status.py` 断言 `enabled` 必须包含**惰性加载**的
  `cnn`——否则界面会被同步成「只用树模型」，样本直接被判安全（真实踩过的坑）。

## 3. 键盘与详情体验

| 改动 | 之前 | 现在 |
|---|---|---|
| Esc 键 | 无任何处理，只能点 × 或遮罩 | Esc 先关详情抽屉、再关侧边面板 |
| 详情里的路径 | 只能看，不能复制 | 新增「复制路径」按钮（复制 SHA256 的提示也不再串成同一句话） |

## 4. 误导文案

融合层只有单个模型参与时写的是「**仅 tree 引擎可用**」——实际绝大多数情况是
树模型高度确信安全后按短路规则跳过了 CNN，安装完全正常。改为
「本次只有 tree 参与融合（其余模型未参与：短路跳过或未启用）」。

## 5. 新增可复跑工具：界面冒烟 `tools/ui_smoke.py`

```powershell
.\.venv\Scripts\python.exe tools\ui_smoke.py --shots data\tmp\ui_shots
# PASS 页面就绪 / 引擎状态条 / 目标加入 / 扫描产生结果 / 详情打开 /
#      复制路径按钮 / Esc 关闭详情 / 六引擎面板 / Esc 关闭侧栏
```

它自己起 `ApiServer`（随机端口）+ Edge headless，用 CDP 真点按钮，不依赖
Playwright/Selenium；退出码非 0 表示界面回归。以后改前端可以先跑它。

## 6. 验证

- `tools/ui_smoke.py` → **9/9 PASS**（截图为 `data/tmp/ui_shots/*.png`）；
- `pytest tests -q --ignore=tests/test_seq_attn.py` → **44 passed**；
  （`tests/test_seq_attn.py` 是机学侧同一时段在写的时序注意力测试，其中一条
  `bytes.ljust(8, b"\x00")` 是测试自身的类型错误，不属于本轮改动范围，未代改。）
- 引擎状态回归：`tests/test_engine_status.py` 2/2；
- `--version` → `DreamAV 0.11.1`。

---

# V14.3（手动「放入沙箱」深入分析，2026-11-21 晚）

需求原话：「加入一个用户可以手动将此文件放入沙箱，深入研究」。

## 0. 边界先说清楚（不虚构能力）

DreamAV 自己**从不执行样本**。这里的「放入沙箱」分两条真实可用的路径：

| 路径 | 状态 | 说明 |
|---|---|---|
| SandboxCatch 真机沙箱（MCP） | 已有通道，本机未配置 token | 详情页「深入分析」会把样本路径一并填进沙箱面板；真正启动需要在沙箱里填令牌并勾选「允许控制（会真实执行样本）」 |
| **本地「沙箱式」深入分析（本轮新增）** | **可用、已实测** | 静态画像 + unicorn 指令级行为模拟，在独立子进程里跑；不执行、不联网，结论带限制说明 |
| CLI 等价入口 `dreamav deep` | 本轮新增 | 与界面同一份报告，便于脚本/批处理 |

本地模拟不能替代真机沙箱：没有完整 Win32 环境，.NET/VMProtect/驱动类样本成功率低，
「没跑出行为」绝不等于「干净」。报告里逐条写明了这些限制。

## 1. 新增 `dreamav/scan/deep.py`

- **静态画像**：文件熵、PE 头字段、节区（名字/熵/大小/可执行/可写）、导入 DLL 与函数数、
  高危导入命中、overlay 大小、URL/IP 候选（抽样前 4MB，且标注「可能包含版本号/文档文本」）。
- **行为分析**：复用 Receptor，但预算放大到 8 秒 / 1200 万指令 / 2000 API 调用，
  并跑在独立子进程（`receptor_worker`，新增可选 `extra_budget` 参数，向后兼容）——
  unicorn 原生崩溃只损失这一条分析，不会带走界面。
- 返回结构固定：`static` / `behavior` / `limitations` / `elapsed_ms`，并合并本次会话已有的扫描判定。

实测（`a482811f54e5_q.exe`，.NET 样本）：684ms 完成，PE 3 个节区、1 个导入 DLL、
URL 3 个、IP 9 个；行为 `emulated=True` 但 `stopped_reason=entry_returned`（只跑了 1 条指令），
报告如实标注「本次行为模拟未成功，只能依据静态证据」——这正是 .NET 样本的预期表现。

## 2. 界面

- 结果详情新增 **「深入分析」** 按钮：打开沙箱面板 → 自动填样本路径 → 启动本地深入分析，
  报告在面板里展示（行为类别、高频 API、停止原因、限制说明），完成后自动滚动到报告。
- 沙箱面板新增「本地深入分析（沙箱式）」卡片，可手动填路径再点「开始深入分析」。
- 面板同时保留 SandboxCatch 的 MCP 连接/启动/停止/AI 解读，真机隔离仍走那条通道。

## 3. 命令行

```powershell
DreamAV.exe deep <文件> [--seconds 8] [--insns 12000000] [--json]
```

输出与界面同一份报告（人类可读或 JSON）。

## 4. 顺带修掉发布包里「行为模拟隔离」失效（真实缺陷）

做本地深入分析时发现：**发布包里的 Receptor 隔离从来没成功过**。

- 引擎的 `_receptor_isolated` 用 `multiprocessing` spawn + Pipe；
- 源码态正常，但 PyInstaller 冻结包里子进程不回包，引擎只能记
  「行为模拟已隔离（本次无行为证据）: timeout」，每个可疑样本还白等 ~5s；
- 复现：发布包 + 临时把恶意阈值调到 1.0 强制判可疑 →
  `engines.receptor = None`、`behavior = None`、原因 `timeout`。

修复：新增内部子命令 `dreamav receptor-worker`（stdout 一行 JSON），
`deep.py` 与引擎的隔离层都改成**起一个独立子进程跑同一个 exe**：

- 源码：`python -m dreamav receptor-worker ...`
- 冻结包：`DreamAV.exe receptor-worker ...`
- unicorn 原生崩溃仍然只损失这一条行为证据；超时由父进程 `subprocess` 强杀。

实测（同一可疑样本）：源码态隔离层 `behavior.emulated=True`、`stopped_reason=exit_process`、
`receptor=0.48`（修复前是 timeout + None）。

### 4.1 发布包里的 unicorn 仍会原生崩溃（限制，不是本轮引入）

用新 worker 在发布包里直接跑 `receptor-worker`：连 `notepad.exe` 也会以
**0xC0000409 STATUS_STACK_BUFFER_OVERRUN** 退出（源码态同一份代码正常）。
这是打包运行时的 unicorn 原生崩溃，本轮不改动引擎二进制，处理方式是：

- 子进程隔离保证崩溃只损失这一条行为证据，扫描/界面不受影响；
- 本机发布包首次尝试约 9s 后记录失败，**本次会话内不再重试**（后续立即返回）；
- 发布包的「深入分析」仍给完整静态画像（PE/节区/导入/IOC），并在限制里明确写：
  动态行为请用 SandboxCatch 真机沙箱或在源码环境运行。

## 5. 验证

- `tools/ui_smoke.py` → **11/11 PASS**（新增两项：报告生成、报告含行为模拟与限制），
  截图 `data/tmp/ui_shots_v143/05_deep.png`；
- `pytest tests/test_deep.py` → **2 passed**（真实跑一次模拟 + 缺文件报错）；
- `pytest tests -q --ignore=tests/test_seq_attn.py` → 全绿（见交付说明的最终数字）；
- 发布包重建后 `DreamAV.exe deep` 在同一台机器实测（含冻结包 spawn 子进程路径）。

---

# V14.4（主动防御 R3，2026-11-21 晚）

需求原话：「我们来加入主动防御吧，先搞 R3 态的」。

## 0. 调研结论（R3 的真实边界）

查了 Microsoft 官方文档与真实产品/开源实现，R3 能做的只有「监视 + 事后处置」：

- 文件：`ReadDirectoryChangesW`（实时，但事件缓冲溢出要整目录重扫）或快照轮询；
- 自启动：`RegNotifyChangeKeyValue`（可异步）或轮询 Run/RunOnce；
- 进程：ETW `Microsoft-Windows-Kernel-Process`（毫秒级、需管理员）/ WMI（需管理员）/
  `psutil` 轮询（免管理员、秒级）；
- AMSI 是用户态 provider，但只覆盖走 AMSI 的宿主，且要注册 COM；
- 「打开前拦截」属于 minifilter + 内核进程回调（R0），R3 做不到。

完整调研与出处见 [ACTIVE_DEFENSE.md](ACTIVE_DEFENSE.md)（含 Microsoft 文档、火绒单步
动作防御、pyetwkit/WMI/AMSI 资料链接）。

## 1. 实现：三路监控 + 可选处置

| 监控 | 机制 | 默认范围 |
|---|---|---|
| 文件落地 | 快照轮询 0.8s，文件稳定后扫描 | 桌面、下载、%TEMP%、Startup 目录 |
| 自启动 | Run/RunOnce（HKCU/HKLM/WOW6432）+ Startup 目录差量 | 全部上述键/目录 |
| 进程启动 | `psutil` 轮询新 PID/映像路径，默认跳过 System32 | 用户目录（下载/U盘等） |

两种模式：

- `monitor`（默认）：只产生事件，不动文件/进程/注册表；
- `protect`：恶意文件**先入隔离区再删原件**、恶意新进程**挂起**、恶意 **HKCU** 自启动值删除
  （HKLM 需管理员，只告警）。所有事件进 `data/logs/guard.jsonl`。

安全细节：删除原件失败会记 `failed` 而不是谎报「已隔离」；挂起不终止；protect 模式在
界面里二次确认。

> 顺带发现：现有 `Quarantine.add()` 只加密保存、**不删原文件**，GUI/CLI 的「已隔离」
> 其实原件还在。本轮只在主动防御里补了「入隔离区后删除原件」；历史语义要不要整体改成
> 移动，需要单独决定（会影响依赖原文件继续分析的流程）。

## 2. 入口

- GUI：左侧盾牌「主动防御」面板（模式/三路开关/监控目录/启动停止/事件流）。
- CLI：`DreamAV.exe guard [--mode protect] [--dirs ...] [--no-file/--no-autostart/--no-process] [--duration 600] [--json]`。
- Web API：`guard_start/guard_stop/guard_status/guard_events/guard_clear_events`。

## 3. 验证

- `tests/test_guard.py` 4/4：命令解析、文件事件、protect 隔离+删原件、真实子进程被进程监控看到；
- 真实引擎：把 wave7 样本丢进临时监控目录，约 2s 内产生 `verdict=malicious, score=0.83` 事件；
- `tools/ui_smoke.py` 增加 4 项（面板可见、启动、停止、状态刷新），共 **15 项**；
- 发布包重建后 CLI `guard` 与协议脚本回归（见交付说明）。

## 4. R3 已知限制

1. 轮询延迟：文件 0.8s、自启动 1.6s、进程 0.8s；不是「打开前拦截」。
2. 自启动 HKLM 删除需要管理员；默认只告警。
3. 进程挂起可能被其它进程恢复；不做终止以免误杀关键进程。
4. AMSI/脚本内容实时扫描未接入（需要 COM provider 与宿主支持）。
5. R0 驱动路线在 ACTIVE_DEFENSE.md 第 5 节，未实现。

---

# V14.5（启动时自动申请管理员，2026-11-21 晚）

需求原话：「顺便启动时自动申请管理员」。

## 实现

新增 `dreamav/elevation.py`（`is_admin` / `request_elevation` / `self_invocation` /
`should_request_elevation` / `elevation_status`），按入口区分策略：

| 入口 | 行为 |
|---|---|
| GUI（双击 exe / 无参数） | 若当前非管理员，`ShellExecuteW("runas")` 重启自己；UAC 通过后新窗口继续，旧窗口退出 |
| 用户取消 UAC | **降级运行**，界面「主动防御 → 管理员」显示「否（HKLM 自启动/高完整性进程受限）」 |
| CLI（scan/status/deep/guard…） | 默认不弹窗；`guard` 非管理员会打印提示 |
| `guard --elevate` | 以管理员重启后继续跑 guard |
| `DreamAV.exe --elevate <命令>` | launcher 在分发前先提权，再跑原命令 |
| BrewTotal 常驻引擎 | 不提权（平台服务/非交互启动，UAC 会直接失败） |

关键取舍：**没有**给 exe 写 `requireAdministrator` 清单。否则 `DreamAV.exe scan ...`
和 `DreamAV.BrewTotal.exe` 在服务/CI/非交互会话里会因错误 740 启动失败；
「GUI 自动提权、CLI 按需」更符合实际使用。

防重复弹窗：提权尝试前置 `DREAMAV_ELEVATION_TRIED=1`，子进程继承；即使策略导致仍未
提权，也不会再次弹。

## 验证

- `tests/test_elevation.py` 5 条：`is_admin` 类型、源码态命令行拼接、`ELEVATION_TRIED`
  去重、状态结构、`request_elevation` 用假 `ShellExecuteW` 验证 `runas` 参数与失败码；
- `pytest tests -q --ignore=tests/test_seq_attn.py` → **55 passed**；
- 发布包 `--version` / `guard --duration 1`（非管理员）实测：不弹 UAC、guard 打印
  非管理员提示并正常启停；
- GUI 的 UAC 弹窗需要交互桌面，本轮无法在自动化里截图验证，按代码路径与单元测试记录。





