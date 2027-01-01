# 0.88.0：绿豆 TTS 本地内置默认加载、Rust 规则包直通加载与主动防御易用性

日期：2027-01-01

## 1. 绿豆 TTS 资源下载到本地并默认本地加载

- **内置本地资源**：将上游 `lvdou-tts` 的四个运行时文件原样下载到 `dreamav/gui_web/webui/lvdou/`（未修改，合计 **128,662 字节**），随 WebUI 一起分发：
  - `lvdou.wasm` 16,114 字节，SHA-256 `3DA94D0723A08AEB4FA9CB026F9C6D62A7B48EF4D90D1ACA4026A8AE74461C09`
  - `g2p.wasm` 13,067 字节，SHA-256 `BC6378F6FFCF4235557E7277F86EC79E8EAE0169C06F4D73864E826B57C2C62A`
  - `models/lvdou.lvd` 89,163 字节，SHA-256 `B7D9B5D5DAD1D80B877DC22A794DA64B4A0D1B809B554A6D5DFD866049E1A018`
  - `models/g2p.zg2u` 10,318 字节，SHA-256 `59E8220039D0D700EECD64B282F7C0DD949EFDB1FF514EE8667D17DFCC5A1CBB`
  - 目录内 `README.txt` 记录上游项目地址、资源来源与逐文件 SHA-256；运行时仅在用户启用语音朗读后按需加载，不向第三方发送对话内容。
- **默认本地、可手动改远程**：`DEFAULT_TTS_ASSET_BASE_URL` 改为 `""`，空字符串表示随程序内置的 `lvdou/` 资源（离线可用）。`_validate_tts_asset_base_url` 接受空串；非空仍只允许 `http://` 或 `https://`，禁止内嵌凭据、空白、控制字符，最长 500 字符。加载旧配置时，`0.87.0` 的默认官方 Pages 地址 `https://di404.github.io/lvdou-tts/` 自动迁移为空串（本地资源）；用户手动填写其它 http/https 地址仍保留。设置页资源地址输入框默认留空，placeholder 与说明改为「留空使用内置本地资源 lvdou/」，试听/保存读取表单不再注入旧远程默认值。
- **本地资源完整性状态**：`ai_assistant.local_tts_asset_status()` 只读检查四个内置文件的存在性与字节数（预期大小校验），返回 `available / file_count / expected_count / total_bytes / files / missing / invalid / source`；`GuardAiAssistant.status()` 增加顶层 `tts_assets`，并在 `tts_engines[0].local_assets` 中同步返回。设置页根据该状态显示「内置本地资源就绪（4/4，126 KB）」或具体缺失/异常文件；本地资源不可用且未配置远程地址时，点击「试听」直接给出明确提示，不发无效请求。
- **WebUI 静态服务**：`server.py` 的 `_MIME` 增加 `.wasm → application/wasm`、`.lvd` / `.zg2u → application/octet-stream`；现有静态路由无需额外配置即可从 `/lvdou/...` 读取内置资源（`packaging/dreamav.spec` 的 `webui` 目录整目录打包包含子目录）。
- **浏览器接入层修复与加固（`lvdou_tts.js`）**：
  - `normalizeBase('')` 通过 `localBase()` 按 `document.baseURI` 解析出 `lvdou/` 的绝对地址，不再抛「未配置资源地址」；
  - 资源 `fetch` 从 `force-cache` 改为 `no-cache`，避免版本升级后沿用旧缓存；
  - WASM 实例化后校验完整导出接口（`wasm_reset_all`、`wasm_reset`、`wasm_alloc`、`tts_load`、`tts_plan`、`tts_pitch`、`tts_render`、`tts_ptr`；g2p 对应导出与 `g2p_out_ptr`），不兼容时提前报明确错误；
  - 移除 `preload` 中「正在加载时立即返回 `ready:false`」的分支，避免紧随其后的 `speak` 拿不到 `engines` 的竞态；
  - 播放阶段被「停止朗读」打断时返回 `cancelled:true`，不再误报为朗读完成；失败的 Promise 仍从 `enginePromises` 清除，网络恢复后可重试。
- **验证**：用本地 `webui/lvdou/` 四文件在 Node 无头环境原样加载 `lvdou_tts.js`（`document.baseURI=http://127.0.0.1:8123/index.html`，空资源地址）：`localBase()` 解析为 `http://127.0.0.1:8123/lvdou/`，`preload('')` 成功，合成「你好，世界。安全防护已就绪。」返回 `{ok:true, chars:14, truncated:false, seconds:3.1, synthesis_ms:139}`（首次仅 4 次本地 fetch，约 128 KB），再次 `preload('')` 返回 `cached:true`。未启动 DreamAV GUI/Guard/驱动，未做真实浏览器扬声器试听。

## 2. Rust 化与降低占用：规则包直通 C ABI 反序列化

- **新增 C ABI**：`dreamav_apirules_load_json(input_ptr, input_len)`（`rust/dreamav-core/src/lib.rs`），直接接收 UTF-8 `{"rules":[...]}` 字节流；`system.info` 的 `apirules` 能力声明增加 `c_abi` 与 `direct_load:true`。异常/panic 仍由 `catch_unwind` 包成 JSON 错误信封。
- **直接反序列化，去除整棵 `serde_json::Value` DOM**：`apirules.rs` 新增 `RawRule / RawMeta / RawIndex / RawCond` 及 `RawCond` 的 `MapAccess` 访问器，规则条件在反序列化时直接进入紧凑条件树，随后编译为 `Cond` 与 `Leaf`，不再先构造通用 JSON DOM 再解析；`CompiledPack::finish` 统一完成按 API/操作索引与严重度排序。旧 `apirules.load` JSON 操作与 `CompiledPack::from_rules` 保留，用于兼容旧调用与 Rust 单元测试对照。
- **Python 侧直通桥接**：`dreamav/rust_core.py` 绑定 `dreamav_apirules_load_json`，新增 `apirules_load(rules)`（用 `ctypes.c_char_p(payload)` 直接传字节视图，避免再复制整份 payload）与 `apirules_uses_direct_loader()`；旧 DLL 缺少该符号时自动退回通用 `apirules.load`。`api_rulepack._rust_ensure_loaded()` 优先直通并记录 `load_mode` / `load_ms`，`rust_backend_status()` 增加这两个观测字段；对外语义、规则数量（761 条）与匹配结果保持不变。
- **实测（同一台机器、独立 Python 进程，已先加载 `dreamav_core.dll` 后测增量，非真实流量实测）**：
  - Rust 规则包加载：`direct-c-abi` 模式实测 **14–22 ms**（最近一次 **21.7 ms**，上一版 0.87 约 30 ms），`rule_count=761`；
  - 进程 RSS：预热前 **44.29 MB** → 预热后 **47.11 MB**，增量 **+2.82 MB**（上一版约 +4.2 MB，下降约三分之一；前一次测量为 44.95→47.38 MB 即 +2.43 MB，存在正常波动）；节省来自去掉整棵 `Value` DOM 及通用 dispatch 的请求包装；
  - 合成上下文 300 次均值：`process_create` Python 回退 0.597 ms/次 → Rust 0.131 ms/次；`registry_set` 0.459 ms/次 → 0.084 ms/次（非真实流量，仅验证热路径）；
  - 规则匹配语义由 455 条规则包等价性用例与 878 项 API 防御测试联合验证（见第 5 节最终测试结果）。
- 仍保留 Python 同语义回退：Rust 不可用、规则包加载失败或旧 DLL 缺符号时自动降级；后台预热期间事件不阻塞。

## 3. 主动防御更好用与体验修复

- **规则评估器可视化**：`ApiDefenseManager.status()` 与默认策略快照的 `api_rules` 增加 `evaluator` 字段（`rust` / `warming` / `python-fallback`）；API 防御状态行显示「运行中 · 判定核心 Rust 原生核心 · Rust 规则评估」，预热期间明确显示「Python 规则回退（Rust 预热中）」，无需猜测规则是否已切到 Rust。
- **一键自检扩展为 5 项（仍无副作用）**：在原 4 项（Rust 原生行为链核心、高危 API 行为链阻断、内置 API 规则命中阻断、正常行为不误报）基础上新增 `scope_allow`「允许映像白名单生效」：用带 `allow_images` 的临时管理器验证 `LdrLoadDll` 公共目录加载测试事件被白名单跳过、不产生事件且不阻断。自检使用临时 `ApiDefenseManager`（`kernel_guard_enabled=False`、`kernel_client_factory=lambda: None`），不加载驱动、不结束进程、不写入真实管理器统计；实测 5/5 通过，耗时约 4 ms。
- **「推荐配置」一键填入**：API 防御卡片新增 `#api-defense-recommend-btn`（位于保存/刷新/自检按钮行）。点击后仅把表单填入推荐基线：防护模式 `protect`、内核 `auto`、内置 API 规则开、熔断开、攻击链阈值 `3` / `300` 秒；**保留现有白名单与定向阻断列表，不自动保存、不修改规则**，仍需用户点击「保存并应用」并完成原有安全确认后才会生效。按钮悬停提示明确说明范围。
- **修复轮询覆盖提示的 bug**：`renderApiDefenseStatus()` 现在在表单处于未保存修改状态（`options.populate === false`）且非错误状态时不覆盖 `#api-defense-note`，避免用户刚填入推荐配置或修改字段后，1.5 秒轮询把提示与说明冲掉；只有保存/刷新或出现错误时才恢复默认提示。

## 4. 涉及文件

- 新增：`dreamav/gui_web/webui/lvdou/lvdou.wasm`、`g2p.wasm`、`models/lvdou.lvd`、`models/g2p.zg2u`、`lvdou/README.txt`、`tests/test_local_tts_rust_088.py`、`docs/LOCAL_TTS_RUST_088.md`
- 修改：`dreamav/gui_web/webui/lvdou_tts.js`、`index.html`、`app.js`、`dreamav/gui_web/server.py`、`dreamav/guard/ai_assistant.py`、`dreamav/rust_core.py`、`dreamav/guard/api_rulepack.py`、`dreamav/guard/api_defense.py`、`rust/dreamav-core/src/apirules.rs`、`rust/dreamav-core/src/lib.rs`、`tests/test_tts_rust_087.py`

## 5. 验证与部署

- 新增 `tests/test_local_tts_rust_088.py` **8 passed**（本地资源哈希/完整性、旧默认迁移、空串配置、静态服务 `/lvdou/...` MIME 与内容、Rust 直通加载路径、旧 DLL 回退、评估器状态与白名单自检、推荐配置界面接线）；更新 `tests/test_tts_rust_087.py` **12 passed**；合计 **20 passed**（最终重跑 4.78s）。
- API 规则/主动防御 8 个测试文件（`test_api_rulepack.py`、`test_api_guard_081.py`、`test_api_guard_enhance_077/080/082/083.py`、`test_active_defense_rust_084.py`、`test_active_defense_prompt_086.py`）联合 **878 passed in 8.10s**（强制 Rust 规则评估器就绪后运行，覆盖 761 条规则与 Python 同语义回退对照）。
- AI/实时/UI 11 个测试文件（`test_guard_ai_assistant.py`、`test_guard_ai_067.py`、`test_guard_ai_tools_066.py`、`test_realtime_rust_085.py`、`test_realtime_rust_086.py`、`test_ui_clarity_049.py`、`test_ui_features_054/055.py`、`test_ui_isolation_security.py`、`test_ui_ux_050/051.py`）联合 **65 passed in 12.96s**。
- Rust：`cargo test --offline --lib` **88 passed**（含新增 `direct_json_deserialization_matches_value_pack`）；`cargo build --release --offline` 通过并部署。
- 部署：`rust/dreamav-core/dreamav_core.dll` **2,832,384 字节**，SHA-256 `DC1F2AB64AD18D697CAF247014B0215C07BFF416637B3C30DFCA219502108872`；`rust/dreamav-core/dreamav-realtime.exe` **374,272 字节**，SHA-256 `49E3071273513018620BEE65A4ADAA1E2D4DDA35AB9FDE84EF308181C5641531`。版本 `0.87.0 → 0.88.0`。
- 校验：`py_compile`（`ai_assistant.py` / `api_rulepack.py` / `api_defense.py` / `server.py` / `rust_core.py` / `api.py`）、`node --check`（`lvdou_tts.js` / `app.js`）、`git diff --check` 通过。
- 限制：未启动 DreamAV GUI/Guard 服务/驱动，未进行真实浏览器扬声器试听，未触发安全桌面；`dist/` 未重新打包；本地资源为上游公开文件，使用与分发请遵循上游授权，必要时可在设置中改为自建静态服务器地址。
- 说明：同一共享工作区中并行任务还新增了 API Guard 检测器与 PowerShell 只读巡检等改动（各自见其变更记录），本文件仅记录本轮 0.88.0 改动；最终 DLL 由包含双方 Rust 源码的工作区编译。
