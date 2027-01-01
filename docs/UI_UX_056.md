# DreamAV 0.56.0 · 内存自适应优化与捆绑安装拓扑

0.56.0 补齐用户超长需求清单中“按系统版本/内存容量分级与实时负载动态优化内存占用”和“软件安装监控显示捆绑软件拓扑图”两个缺口，并修复高级防护中心卡片状态徽标长期不更新的界面问题。不改变既有配置入口、控件 ID 与后端契约。

## 新增内容

### 1. 自适应内存优化（`dreamav/guard/memory_tuner.py`）

- **系统预分级**（按用户给定口径）：
  - Windows 11：`≤12 GB` 重度依赖 swap（heavy）；`12–48 GB` 中度（medium）；`≥48 GB` 轻度（light）。
  - Windows 10：`≤8 GB` heavy；`8–24 GB` medium；`≥24 GB` light。
  - Windows 8 / 7 / Vista：`≤6 GB` heavy；`6–12 GB` medium；`≥12 GB` light。
  - 未知系统或内存容量（查询失败/为 0）保守归为 medium；支持 `force_tier=auto/heavy/medium/light` 手动覆盖。
- **实时负载动态调节**（并非固定死值）：每轮采样包含系统内存使用率与可用内存比例：
  - `normal`：基础预算（heavy `24 MB / 2 并发 / 96 MB 工作集阈值`；medium `48 / 3 / 160`；light `96 / 4 / 256`）。
  - `elevated`（使用率 ≥60% 或可用 ≤20%）：缓存预算 ×0.75、工作集阈值 ×0.85、并发数 −1（不低于 1）。
  - `high`（使用率 ≥80% 或可用 ≤10%）：缓存预算 ×0.5、工作集阈值 ×0.70、并发固定 1。
- **真实回收实现（仅 Windows 用户态）**：`GlobalMemoryStatusEx` 读取系统内存，`GetProcessMemoryInfo` 读取 DreamAV 进程工作集/提交内存；仅在进程工作集超过动态阈值时调用 `SetProcessWorkingSetSize(GetCurrentProcess(), -1, -1)` 回收本进程工作集（不触碰其他进程），可选 `gc.collect(0)`。非 Windows 返回明确“不支持”，不伪造成功。
- **节流与持久化**：默认 `enabled=True / auto_trim=True / gc_on_trim=True / force_tier=auto / min_interval_s=60`（可配 5–3600 秒），同一间隔/冷却内不重复回收；配置、统计、最近一次回收与最多 60 条采样历史原子写 `data/guard/memory_tuner.json`。
- **自动调度**：`Guard` 启动独立 `DreamAV-MemoryAuto` 线程，每 5 秒调用 `advanced.memory.tick()`，内部按 `min_interval_s` 与冷却窗口节流；关闭 Guard 时优先停止该线程。自动线程不依赖体验中心的绑定状态。
- **高级中心接入**：`AdvancedDefenseCenter` 的 `status()` 新增第 21 个 `sections.memory` 与第 20 项 checklist；`query("memory", "status|sample|tiers|history")`；`action("memory", "configure|apply|tick")`。手动 `apply` 立即评估并领取 `ignore_cooldown=True`，`tick` 遵循完整调度间隔与冷却；只读 query 拒绝写操作。

### 2. 捆绑安装拓扑前端渲染（`advanced_suite.js`）

- `loadInstall()` 额外查询 `install.topology`，在安装拦截卡片底部渲染 `#ip-topology`：
  - 最近最多 6 个主程序及其衍生/捆绑程序徽标（含关联动作项数）；
  - 最近最多 10 条行为时间线：时间、子程序名、中文动作名、目标路径；
  - 动作映射覆盖 `registry_write / disk_write / file_modify / dll_inject / scheduled_task / startup_create / service_create / process_create / network / other`。
- 后端既有 `SoftwareInstallGuard.topology()` 契约保持不变。

### 3. 高级中心全部卡片状态徽标修复（`advanced_suite.js`）

- 原 `pill()` 使用 `getElementById(id)` 查找 `install`、`web` 等 ID，但真实元素 ID 为 `adv-pill-install`、`adv-pill-web`，导致 22 张卡片的状态徽标全部停留在 `—`。
- 现回退查找 `adv-pill-${id}` 后，全部卡片徽标正常刷新（如「0 未知」「0 条规则」）。

### 4. 前端内存卡片

- 高级防护中心新增第 22 张卡片「内存自适应优化」，位于「加速与硬件」之后、「外部引擎」之前，归入「系统控制」页签：
  - 开关：启用自适应优化、自动回收工作集、回收后轻量 GC；下拉：预分级（自动/重度/中度/轻度）；间隔输入（5–3600 秒）；「保存」「立即评估并优化」。
  - 6 个指标卡：系统预分级、实时内存负载、动态资源预算、DreamAV 进程内存、上次回收、累计回收。
  - 最近 8 条采样趋势与原始动作结果 `<pre>`。
  - 点击「立即评估并优化」后重新读取 `memory.status` 再渲染结果，避免用回收前的旧指标误导用户。
- 7 语言翻译全部补齐（简中、繁中、英、德、葡、日、西）；`index.html` 高级中心描述加入「内存自适应优化」；`clarity.js` 的 `system` 分组纳入 `memory`。

## 涉及文件

- 新增：`dreamav/guard/memory_tuner.py`、`tests/test_memory_autotune_056.py`、`tools/ui_ux_check_056.py`、`docs/UI_UX_056.md`。
- 修改：`dreamav/guard/advanced_defense.py`、`dreamav/guard/core.py`、`dreamav/guard/privacy_tools.py`、`dreamav/gui_web/webui/advanced_suite.js`、`dreamav/gui_web/webui/clarity.js`、`dreamav/gui_web/webui/index.html`、`tests/test_advanced_security.py`、`dreamav/__init__.py`、`CHANGELOG.md`。

## 测试与真实验收

- 新增 `tests/test_memory_autotune_056.py`：**9 passed in 10.73s**，覆盖系统分级、负载动态预算、阈值/冷却/GC、开关与失败处理、tick 节流与历史持久化上限、默认真实系统探针、高级中心 7 语言与读写分离、Guard 线程生命周期、静态前端契约。
- 17 文件联合回归（内存自适应、高级安全、安全套件、Guard 策略编排、R3/智能/爆破/规则分层/敏感动作、访问控制、隔离安全、防御初始化、0.55 诊断/摘要/界面）：**255 passed in 165.98s**。
- 真实界面验收 `tools/ui_ux_check_056.py`（Edge CDP，1440×1000 与 1100×900 窄屏，自建并恢复 `memory_tuner.json` 与 `install_guard.json`）：**16/16 PASS**，零运行时 JS 异常。覆盖 22 张卡片、系统页签显示内存卡、分级与动态预算、全部徽标刷新、立即评估回收后当前工作集回到阈值内、采样历史、安装拓扑主程序/捆绑程序/行为时间线/target、英文标题、1100px 无横向溢出。
- 既有界面回归无回退：`tools/ui_clarity_check.py` **39/39**、`tools/ui_ux_check_055.py` **21/21**、`tools/ui_smoke.py` **冒烟全部通过**。
- `node --check advanced_suite.js`、`py_compile` 通过。
- 本机实测（真实探针，非合成）：Windows 11，总内存 33,945,935,872 字节（约 31.6 GB）→ `medium`；负载 60% → `elevated`；自动回收前工作集 41.9 MB 低于阈值 136 MB；手动触发原始回收 `SetProcessWorkingSetSize` 成功，工作集 41.9 MB → 2.1 MB；界面实测一次回收 `261.6 MB → 3.2 MB`（释放 258.4 MB）。
- 边界说明：0.56.0 发布时的 ONNX Runtime 仅有 CPU/Azure 执行提供程序，当时未接入 NPU 加速；该边界已由 0.57.0 的 OpenVINO NPU 运行时与真实自检打破（见 `docs/UI_UX_057.md`）。内核 OB 回调与进程/注册表回调早已由 DreamAVApiGuard 与 DreamAVKernel 原生实现，0.56.0 未改动驱动协议或 IOCTL。