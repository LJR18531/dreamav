# 0.87.0：绿豆 TTS 可选接入、Rust 内置 API 规则评估器与主动防御自检

日期：2027-01-01

## 1. 内置 AI 助手可选语音朗读：绿豆 TTS（lvdou-tts）

- **不打包上游资源、默认关闭、按需加载**：新增 `dreamav/gui_web/webui/lvdou_tts.js` 作为独立接入层，按用户配置的静态资源根地址加载 `lvdou.wasm`、`g2p.wasm`、`models/lvdou.lvd`、`models/g2p.zg2u`（合计 128,662 字节）。未把上游 JS/WASM/模型复制进仓库或 `dist/`；仅在用户勾选启用后由浏览器按需拉取并缓存。默认资源地址 `https://di404.github.io/lvdou-tts/`（四个文件经 HEAD 校验均为 `200 OK` 且带 `Access-Control-Allow-Origin: *`），可改成本机静态服务器（如 `http://127.0.0.1:8137/`）。
- **按真实 WASM 导出协议实现**：`lvdou_tts.js` 调用 `wasm_reset_all` / `wasm_alloc` / `tts_load` / `tts_plan` / `tts_pitch` / `tts_render` / `tts_ptr` 与 `g2p_load` / `g2p_convert` / `g2p_out_ptr`；拼音逐句转换、24 kHz 单声道合成、干声 + 气声按帧 RMS 归一化（0.17 / rms）后 `tanh` 软限幅，句间 180 ms 停顿，支持取消令牌（加载/合成/播放阶段点停止都能中止）、Web Audio 解锁与缓存复用。
- **AI 配置字段（向后兼容，均有默认值）**：`tts_enabled`（默认 `false`）、`tts_engine`（仅 `lvdou`）、`tts_asset_base_url`（默认官方 Pages，校验仅 http/https、禁止内嵌凭据/空白，自动补末尾 `/`）、`tts_speed`（0.6–1.6，默认 1.0）、`tts_auto_read`（默认 `true`）、`tts_max_chars`（80–2000，默认 600）。旧配置缺字段时自动补齐，损坏值按默认值收敛；保存失败不覆盖当前配置。`GuardAiAssistant.status()` 返回 `tts_engines` 目录（主页、默认地址、资源文件清单、说明）。TTS 配置不涉及 API Key，不改变 AI“只能生成待确认计划、必须手动确认”的安全边界；AI 仍不能修改自身接口地址/密钥。
- **设置页与对话交互（`index.html` / `app.js` / `enhancements.css`）**：AI 设置卡新增「语音朗读 · 可选接入绿豆 TTS」区块：`#ai-tts-enabled`、`#ai-tts-auto-read`、`#ai-tts-speed`、`#ai-tts-max-chars`、`#ai-tts-asset-base`、`#ai-tts-test`（试听）、`#ai-tts-stop`（停止朗读）、`#ai-tts-note`（状态/资源说明），保留既有控件 ID 与事件。启用并保存后，AI 回复消息顶部出现「朗读」按钮（`data-ai-speak`，手动点击）；`tts_auto_read` 开启时新回复自动朗读（发送时提前解锁音频上下文），历史消息不自动朗读。朗读前剥离代码块、Markdown 装饰与链接地址，超长按 `tts_max_chars` 截断并在状态行提示；失败在状态行与 toast 中显示具体原因（如网络/自动播放被拦截），不静默失败。
- **验证**：使用临时下载到 `%TEMP%` 的上游四个文件，在 Node 无头环境中以本项目的 `lvdou_tts.js` 原样加载并合成「你好，世界。安全防护已就绪。」：输出 75,488 个采样点（3.1 秒 @ 24 kHz），峰值 0.6967，合成约 103 ms，缓存预加载返回 `cached:true`。未启动 DreamAV GUI/Guard 服务/驱动，未进行真实浏览器扬声器试听；浏览器端音量与自动播放策略仍需在打开界面后人工确认。

## 2. Rust 内置 API 规则评估器（`apirules`）

- **新增 `rust/dreamav-core/src/apirules.rs`**：`apirules.load` 接收内置规则包（Python 直接传静态 `_RULES`，不再复制 761 条规则字典），`apirules.evaluate` 在 Rust 内完成候选索引、条件求值、排序与条数截断；`apirules.info` 查询加载状态。支持内置规则用到的全部操作：`equals` / `not_equals` / `in` / `not_in` / `path_match` / `regex` / `iregex` / `icontains` / `iequals` / `contains` / `startswith` / `endswith` / `glob` / `gt` / `gte` / `lt` / `lte` / `bitmask_any` / `bitmask_all` / `exists`，以及 `all` / `any` / `not` 组合。
- **低启动开销与低内存策略**：路径通配符用直接字符匹配（`*`、`?`、`<`、末尾 `>`，无 169 个路径正则编译；普通无 `<` 模式走贪心快速路径），正则用共享 `RegexSlot` 首次遇到才编译（`OnceLock`，共享同一模式），避免 761 条规则启动时一次性编译全部 243 条正则。`system.info` / `rust_core.status()` 增加 `apirules` 能力声明。
- **热路径不阻塞、可降级**：`ApiDefenseManager.__init__` 调 `api_rulepack.warmup_async()` 后台加载（实测约 30 ms），加载完成前事件继续走同语义 Python 回退；Rust 规则包不可用/旧 DLL 返回未知操作时自动禁用并保持 Python 回退，不影响检测结果。`warmup(wait=True)` 供自检与测试显式等待加载；`rust_backend_status()` 返回加载状态/规则数/错误。
- **等价性验证**：强制 Rust 加载完成后运行 `tests/test_api_rulepack.py` **455 passed in 1.85s**；连同 `test_api_guard_081.py`、`test_api_guard_enhance_077/080/082/083.py`、`test_active_defense_rust_084.py`、`test_active_defense_prompt_086.py` 共 **878 passed in 13.78s**，覆盖 761 条规则、路径/正则/位掩码/严重度排序和低误报负例，全部与 Python 回退同结果。`cargo test --offline --lib` **87 passed**（新增 3 个 `apirules` 单测）。
- **微基准（同进程、预热后、合成上下文，非真实流量实测）**：`process_create` 154 条候选规则 Python 0.685 ms/次 → Rust 0.335 ms/次（约 2.0×）；`registry_set` 97 条 0.553 ms → 0.150 ms（约 3.7×）；`write` 14 条 0.113 ms → 0.116 ms（基本持平，ctypes/JSON 固定开销占主导）。内存：在已加载 `dreamav_core.dll` 的 Python 进程中后台加载规则包后 RSS 43.67 → 47.90 MB（+4.2 MB，含加载 JSON 的分配器页缓存）；以少量常驻内存换取重规则族热路径提速，后续可继续压缩条件树内存。

## 3. 主动防御更好用：无副作用「一键自检」

- **`dreamav/guard/api_defense.py` 新增 `run_api_defense_self_test(policy=None)`**：用临时 `ApiDefenseManager`（`kernel_guard_enabled=False`、`kernel_client_factory=lambda: None`、protect 模式）验证 4 项：① `apiguard` 后端为 Rust；② 合成 `NtWriteVirtualMemory → lsass.exe` 行为链命中 `credential_access` 且 protect 决策 `action=block`；③ 内置规则评估器命中 `dreamav.api.memory_injection.remote_write_lsass` 等 3 条规则且 protect 决策阻断（报告显示评估器是 Rust 还是 Python 回退）；④ 正常打开记事本行为零规则命中。临时管理器结束即 `close()`，不加载驱动、不结束任何进程、不写入真实管理器统计或事件；自检期间调用 `api_rulepack.warmup(wait=True)` 等待规则评估器就绪（预热后整轮约 7 ms，含首次预热约 42 ms）。
- **Web API 与界面闭环**：`WebApi.api_defense_self_test()` 加入 `server._ALLOWED`（只读诊断，不进入 `_GUARD_WRITES` / `_ACCESS_PROTECTED`）；API 防御卡片新增「一键自检」按钮 `#api-defense-selftest-btn` 与结果区 `#api-defense-selftest-result`，逐项展示通过/失败、后端、耗时与说明，不影响当前表单和防护状态。
- **策略热路径减负**：`ApiDefenseManager.configure()` 预计算 `_scope_allow_pids`（frozenset）、`_scope_allow_images`（小写归一化元组）与 `_scope_allow_kernel`，`_rule_in_scope()` 不再为每条 API 事件重复解析允许列表与 `lower()` 归一化，并兼容外部直接构造的策略字典回退。
- **验证**：新增 `tests/test_tts_rust_087.py` **12 passed in 9.06s**（TTS 默认值/校验/持久化/损坏配置收敛/前端接线、Rust 规则评估器加载与 Python 回退逐例等价、路径大小写与斜杠归一化/排序/limit、自检 4 项通过且真实管理器统计不变、Web API 与白名单）；AI/实时/UI 相关 11 个测试文件 **65 passed in 27.72s**。

## 4. 构建与部署

- Rust：`cargo test --offline --lib` **87 passed**；`cargo build --release --offline` 通过。
- 部署到 `rust/dreamav-core/`：`dreamav_core.dll` **2,730,496 字节**，SHA-256 `D228B97CA1E55DB0D7BB3839D0F04B965CBA68BD802CAAF66606405D60EC0B69`；`dreamav-realtime.exe` **374,272 字节**，SHA-256 `2B04A513C79F52D324840A2F3CEA2E6A0F042638246C44138958D33753BD1CBF`（重编 core 同步重建）。版本 `0.86.0 → 0.87.0`。
- 校验：`py_compile`（`ai_assistant.py` / `api_rulepack.py` / `api_defense.py` / `api.py` / `server.py`）、`node --check`（`lvdou_tts.js` / `app.js`）、`git diff --check` 通过；未启动 GUI/Guard 服务/驱动，不触发安全桌面；`dist/` 未重新打包。
