# tools/ 脚本索引

`tools/` 保存开发、评测、规则导入、真机探针与界面巡检用的辅助脚本，**不是产品运行的必需入口**。日常使用请直接运行 `python -m dreamav ...`（见根目录 README）。

约定：

- 脚本默认以仓库根目录为基准定位文件，不依赖固定盘符或本机用户名；
- 部分脚本需要本地 `data/`（模型、样本、规则导入产物）或 Windows 管理员 / 测试签名驱动环境，缺失时会跳过或报错，属于预期行为；
- 真机探针可能加载驱动或运行无害测试程序，请只在测试机或已授权环境使用；不要用本目录脚本执行恶意样本；
- 仅保留当前维护的构建、验证、探针、基准和界面巡检入口，历史轮次脚本可从 Git 历史中查找。

## 目录布局与未跟踪的本地工具

以下目录/二进制由本机按需生成或下载，已被 `.gitignore` 排除，不随仓库提交，但运行时和打包会用到，清理仓库时不要误删：

- `tools/unpack_tools/`：`fetch_unpack_tools.py` 下载的 7z / innoextract 解包器；
- `tools/upx/`：UPX 可执行文件，供一键解包与相关评测使用；
- `tools/anvil-sams/*.dll`：PEiD/SAMS 原生库，由仓库内 `anvil-sams/build.cmd` 编译生成。

## 规则、数据与解包工具构建

| 脚本 | 用途 |
|---|---|
| `build_cobra_dna.py` | 构建烛龙（Cobra）自适应 DNA 家族库 |
| `import_online_yara_dna.py` / `sync_open_source_yara.py` | 从许可兼容的开源 YARA 仓库同步/导入 DNA 片段 |
| `build_knn_index.py` | 构建检索增强（KNN）索引 |
| `gen_wfp_http_rules.py` | 生成 WFP HTTP 漏洞利用拦截规则 |
| `fetch_unpack_tools.py` / `oneclick_unpack.py` | 获取本地解包器 / 一键解包辅助 |
| `anvil-sams/build.cmd` | 编译 SAMS 便携版与 AVX2 原生库 |

## 模型导出与训练/评估

| 脚本 | 用途 |
|---|---|
| `export_tree_json.py` / `export_cnn_onnx.py` / `export_ecsa_onnx_20261212.py` / `export_openset_onnx.py` | 导出树模型 / CNN / ECSA / OpenSet 模型产物 |
| `holdout_stack_blind_20261212.py` / `tune_stack_20261212.py` | ECSA 导出脚本依赖的加载与校准模块 |
| `train_stage2.py` / `eval_stage2.py` | Stage-2 训练与家族隔离测试集评估 |
| `train_seq_attn_v2.py` | 序列注意力模型训练 |
| `train_vision.py` / `eval_vision.py` | 视觉特征缓存构建、训练与评估 |
| `eval_manifest.py` / `eval_fingerprint.py` / `eval_temporal.py` | 全量引擎、指纹与时间特征评估 |
| `exp_knn_evidence.py` | KNN 检索增强证据实验 |
| `p0_fp_regression.py` | P0 硬误报回归复扫 |
| `receptor_corpus_diag.py` | 云镜（Receptor）语料诊断与前后对比 |
| `installer_inner_collect_val_nonfast.py` / `nonfast_inner_calibration_compare.py` | 安装器内层 Platt 校准样本收集与对比（对应引擎内校准参数） |

## 特征、引擎一致性与样本验证

| 脚本 | 用途 |
|---|---|
| `check_feature_golden.py` | 特征黄金向量校验 |
| `verify_parity.py` | Python 训练端与 C# 运行端逐维特征比对 |
| `verify_engine_parity.py` | C# 引擎与 Python 引擎分数/判定一致性 |
| `verify_scan.py` / `verify_strings.py` | 端到端样本判定与字符串提取验证 |
| `test_peid_parity.py` / `audit_import_combos.py` | PEID 匹配与导入组合行为标签审计 |
| `test_native.py` / `test_webapi.py` | 原生接口与 Web API 验证 |
| `test_authstream.py` / `test_cache.py` | 流式 Authenticode 与扫描缓存安全属性验证 |
| `test_oversize.py` | 超大文件扫描边界验证 |

## 解包、容器与模拟执行验证

| 脚本 | 用途 |
|---|---|
| `test_containers.py` / `test_packers.py` / `test_extra_packers.py` | 容器解析、常见壳与额外壳家族验证 |
| `test_installers.py` / `test_oneclick_unpack.py` | 安装包解包与一键解包验证 |
| `test_generic_unpack.py` / `pick_packed_samples.py` | 通用内存脱壳评估与按壳名挑选本地语料样本 |
| `test_molebox_unpack.py` / `test_nspack_static.py` | MoleBox 专项与 NSPack 静态验证 |
| `test_emulator.py` | 模拟执行与脱壳全链路验证 |

## 性能基准

| 脚本 | 用途 |
|---|---|
| `bench_inner_scan.py` / `bench_parallel.py` | 内层扫描与并行扫描基准 |
| `bench_peid_match.py` / `bench_profile.py` | PEID 匹配与全流程性能剖析 |
| `bench_realtime_065.py` | 实时快扫直通 C ABI 微基准 |
| `guard_bench.py` | Guard 空闲与真实文件处理开销基准 |
| `brewtotal_protocol_smoke.py` / `brewtotal_always_deep_probe.py` | BrewTotal 协议冒烟与深度扫描探针 |

## 主动防御、驱动与 ETW 探针

| 脚本 | 用途 |
|---|---|
| `self_guard_probe.py` / `self_ppl_probe.py` | R3 自保护与 PPL 探测 |
| `kernel_compat_probe.py` / `kernel_compat_guard_probe.py` | 内核兼容性探测 |
| `kernel_memory_probe.py` / `kernel_memory_load_test.ps1` / `thread_terminate_probe.py` | 内核内存、负载与线程终止测试 |
| `r0_block_probe.py` / `r0_registry_block_probe.py` / `r0_gate_selftest.py` | R0 拦截与门控自检 |
| `guard_driver_block_probe.py` / `guard_etw_ti_probe.py` / `guard_start_probe.py` / `guard_trust_probe.py` | Guard 驱动 / ETW-TI / 启动与信任探针 |
| `etw_ti_sidecar_probe.py` / `etw_ti_ppl_probe.py` | ETW-TI sidecar 与 PPL 探针 |
| `verify_filter_access.py` / `verify_backup_scope_e2e.py` | 文件过滤驱动访问控制与写前备份范围验证 |
| `network_defense_probe.py` / `driver_hash_block_probe.py` | 网络防护与驱动哈希拦截探测 |
| `run_filter_real_test_elevated.ps1` | 提权运行过滤驱动真机测试 |

## 界面巡检与演示

| 脚本 | 用途 |
|---|---|
| `ui_smoke.py` | Web 界面端到端冒烟（含截图） |
| `ui_ux_check.py` | 全局交互、焦点、响应式与无运行时 JS 异常验收 |
| `ui_all_panels_review.py` / `ui_log_review.py` | 全量面板与日志中心浅色/深色巡检 |
| `trace_demo_shots.py` | 威胁溯源页面截图 |
| `glass_probe.py` / `memory_ui_probe.py` | 玻璃视觉层与内存防护面板专项探针 |
| `attack_chain_demo.py` | GUI「安全演示样本演练」调用的演示执行器 |

## 维护约定

- 新增脚本请在文件头写清用途、输入输出和是否需要管理员权限；
- 不要在脚本中提交固定盘符、个人用户名、真实样本、API 密钥或第三方产品名称；
- 一次性脚本完成验证后优先删除，并在提交说明或对应文档中记录结论；不要长期堆积版本化副本（如 `*_051.py`、`*_058.py`）；
- 新脚本请按上面的分类补充到本索引；删除脚本时同步移除本索引条目。
