# tools/ 脚本索引

`tools/` 保存开发、评测、规则导入、真机探针与 UI 巡检用的辅助脚本，**不是产品运行的必需入口**。日常使用请直接运行 `python -m dreamav ...`（见根目录 README）。

约定：

- 脚本默认以仓库根目录为基准定位文件，不依赖固定盘符或本机用户名；
- 部分脚本需要本地 `data/`（模型、样本、规则导入产物）或 Windows 管理员 / 测试签名驱动环境，缺失时会跳过或报错，属于预期行为；
- 脚本主要用于复现对应轮次的结果，不建议在生产机器上直接运行会加载驱动或执行样本的探针。

## 规则、数据与模型构建

| 脚本 | 用途 |
|---|---|
| `build_cobra_dna.py` | 构建烛龙（Cobra）自适应 DNA 家族库 |
| `import_online_yara_dna.py` / `sync_open_source_yara.py` | 从许可兼容的开源 YARA 仓库同步/导入 DNA 片段 |
| `build_knn_index.py` | 构建检索增强（KNN）索引 |
| `export_tree_json.py` / `export_cnn_onnx.py` / `export_ecsa_onnx_20261212.py` / `export_openset_onnx.py` | 导出树模型 / CNN / ECSA / OpenSet 模型产物 |
| `gen_wfp_http_rules.py` | 生成 WFP HTTP 漏洞利用拦截规则 |
| `fetch_unpack_tools.py` | 按需下载解包工具（不随仓库提交） |
| `extract_installer.py` / `oneclick_unpack.py` | 安装器拆包与一键解包辅助 |

## 特征与引擎一致性验证

| 脚本 | 用途 |
|---|---|
| `check_feature_golden.py` | 特征黄金向量校验 |
| `verify_parity.py` | Python 训练端与 C# 运行端 1653 维特征逐维比对 |
| `verify_engine_parity.py` | C# 引擎与 Python 引擎分数/判定一致性 |
| `verify_scan.py` / `verify_strings.py` | 端到端样本判定与字符串提取验证 |
| `test_peid_parity.py` / `audit_import_combos.py` | PEID 匹配与导入组合行为标签审计 |
| `eval_manifest.py` / `eval_fp.py` / `eval_fingerprint.py` / `p0_fp_regression.py` | 评估集与误报回归 |

## 性能基准

`bench_inner_scan.py`、`bench_parallel.py`、`bench_peid_match.py`、`bench_profile.py`、`bench_realtime_058.py`、`bench_realtime_065.py`、`guard_bench.py`、`brewtotal_protocol_smoke.py`、`brewtotal_always_deep_probe.py`。

## 主动防御、驱动与 ETW 探针

| 脚本 | 用途 |
|---|---|
| `self_guard_probe.py` / `self_ppl_probe.py` | R3 自保护与 PPL 探测 |
| `kernel_compat_probe.py` / `kernel_compat_guard_probe.py` | 内核兼容性探测 |
| `kernel_memory_probe.py` / `kernel_memory_load_test.ps1` | 内核内存与负载测试 |
| `r0_block_probe.py` / `r0_registry_block_probe.py` / `r0_gate_selftest.py` | R0 拦截与门控自检 |
| `guard_driver_block_probe.py` / `guard_etw_ti_probe.py` / `guard_start_probe.py` / `guard_trust_probe.py` | Guard 驱动 / ETW-TI / 启动与信任探针 |
| `etw_ti_sidecar_probe.py` / `etw_ti_ppl_probe.py` | ETW-TI sidecar 与 PPL 探针 |
| `verify_filter_access.py` / `verify_backup_scope_e2e.py` | 文件过滤驱动访问控制与写前备份范围验证 |
| `network_defense_probe.py` / `driver_hash_block_probe.py` | 网络防护与驱动哈希拦截探测 |
| `run_filter_real_test_elevated.ps1` | 提权运行过滤驱动真机测试 |

## 解包、容器与原生接口

`test_containers.py`、`test_packers.py`、`test_extra_packers.py`、`test_installers.py`、`test_oneclick_unpack.py`、`test_generic_unpack.py`、`test_molebox_unpack.py`、`test_nspack_static.py`、`test_native.py`、`test_webapi.py`、`test_authstream.py`、`test_cache.py`、`test_emulator.py`、`test_oversize.py`、`test_security_log.py`、`test_walk_quick.py`、`compare_imports.py`、`dump_imports.py`、`inspect_rva.py`。

## UI 巡检与评审

`gui_screenshot.py`、`ui_smoke.py`、`ui_clarity_check.py`、`ui_ux_check.py`、`ui_ux_check_051.py`–`ui_ux_check_057.py`、`ui_all_panels_review.py`、`ui_log_review.py`、`ui_review_round.py`、`ui_shots.py`、`glass_probe.py`、`memory_ui_probe.py`、`trace_demo_shots.py`。

> 历史轮次的 UI 截图保留在 `docs/gui_*.png`，仅作对应版本的评审留档，不代表最新界面。

## 模型实验与一次性评估

`train_cnn_only.py`、`train_stage2.py`、`train_vision.py`、`train_seq_attn_v2.py`、`holdout_stack_blind_20261212.py`、`tune_stack_20261212.py`、`tree_vs_candA_bootstrap_10000.py`、`leakfree_v1_*.py`、`installer_inner_collect_val*.py`、`nonfast_inner_calibration_compare.py`、`fit_installer_inner_calibration.py`、`pick_packed_samples.py`、`receptor_corpus_diag.py`、`p0_rule_downgrade_replay.py`。

这些脚本依赖当时的本地数据集与实验目录；未在仓库中的数据会跳过或报错，不影响主程序运行。

其余未列出的脚本为历史轮次的一次性实验 / 诊断脚本，保留用于复现，接口可能随版本变化；新脚本请按上面的分类补充到本索引。

## 维护约定

- 新增脚本请在文件头写清用途、输入输出和是否需要管理员权限；
- 不要在脚本中提交固定盘符、个人用户名、真实样本或 API 密钥；
- 一次性探针完成验证后，优先归档到对应 `docs/` 记录，避免长期留在 `tools/`。
