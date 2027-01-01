# 0.0.0.103 迭代：PE 字符串扫描与导入组合 Rust 化 + 主动防御规则合并修复 + 私有许可协议

本轮继续围绕 **Rust 化、降低占用、优化现有功能、修复 bug、主动防御可用性与性能** 推进，并把仓库许可切换为源码可见的私有协议。版本号升为 **`0.0.0.103`**。**未启动 GUI、常驻 Guard 或内核驱动，未动态完整运行，未触发安全桌面，未重打包 `dist/`。**

## 1. Rust 化与性能

### 1.1 PE 导入行为标签下沉 Rust（`rust/dreamav-core/src/peimports.rs`、`dreamav/scan/static_intel.py`、`dreamav/features/pe_features.py`）

- `ImportSummary` 新增 `combos: [{id, evidence}]` 与 `combo_schema: 1`。Rust 在 `summarize_imports` 完成导入名收集后，按与 `static_intel.IMPORT_COMBOS` 相同的 8 个组合（injection / keylogger / downloader / ransomware / reflective_load / anti_debug / priv_esc / service_install）、相同能力组顺序和证据规则（每组命中项字典序排序后取前 3 个）预计算组合命中；规范化与 Python `_normalize_name` 一致（`trim` + 最多去掉一个 `_` 前导下划线）。
- `_fill_imports` 在紧凑摘要（`pe_feature_tables`）或旧摘要（`pe_tables_summary`）带有匹配版本 `combo_schema` 的 `combos` 时直接消费结果，不再对全部导入名执行 Python `frozenset` 规范化与组合集合运算；旧 DLL、摘要缺字段、schema 不匹配或结构异常时回退 `analyze_import_names`，语义保持一致。
- 快路径的 suspicious API 位图直接遍历 Rust 已去重的 `import_names` 列表，不再为全部导入函数创建额外 Python `set`；只有需要旧 DLL 回退时才按需构建集合，降低单文件临时分配与内存占用。
- 隔离 profile（3 次 `extract(kernel32.dll)` 合计，含 profiler 开销）：`_fill_imports` 从 **9 ms → 2 ms**（约 -78%），`analyze_import_names` 不再出现在热点列表。`tests/test_rust_hotpath_103.py` 覆盖 8 个组合全命中、schema 不匹配/字段缺失回退、畸形结构拒绝以及与完整 Python 路径的逐项对照。

### 1.2 Rust 共享特征字符串扫描优化（`rust/dreamav-core/src/pefeatures.rs`）

- `analyze_strings` ASCII 扫描：8 字节全零块快速跳过，8 字节全可打印块通过 SWAR 直接前进，`is_printable` 内联；字符串 `.`/`@` 预扫描合并为一次遍历。
- 宽字符串扫描：每个 8 字节字（4 个 16 位宽字符对）用带顶位保护位的 16 位 SWAR 范围判断（`0x20..=0x7E` 且显式排除高字节非零/`>=0x80` 的字节）一次得到 4 位有效掩码，全 0/全 1 走快路径，混合时才逐字符结算 run。
- `contains_subslice` 改为按机器字过滤首字节的搜索；补充 `bytes_all_printable`、宽字符边界（`0x1F/0x20/0x7E/0x7F/0x80/0xFF`）和 `contains_subslice` 对拍用例，随机混合样本继续与 `reference_string_stats` 逐字段一致。
- 同机隔离分段计时（`analyze_strings`，修改前 → 修改后）：
  - `shell32.dll`（4 MB 采样）：**40.19 ms → 18.78 ms**（-53.3%）
  - `ntdll.dll`（2.5 MB）：**18.18 ms → 8.92 ms**（-51.0%）
  - `kernel32.dll`（841 KB）：**6.92 ms → 3.51 ms**（-49.3%）
  - 上述为同一台机器上隔离函数计时、存在并行负载波动，不等同于端到端扫描耗时承诺。
- 开发过程中曾发现 16 位 SWAR 宽字符范围判断会把高字节 `>=0x80` 的输入误判为可打印（`ntdll` `wide_count` 从 3829 变 3835）；已通过 `& !word` 清除高字节语义修复，最终 `wide_count/ascii_count` 与参考实现完全一致，并保留边界回归用例。

## 2. 主动防御：修复行为链命中时跳过 API 规则 + 热路径减锁

### 2.1 规则评估不再因已有行为链 findings 被跳过

- 修复前：`NtWriteVirtualMemory` 远程写 `lsass.exe` 同时触发行为链 `credential_access` 与多条高置信 API 规则，但 Rust 合并 C ABI（`ingest_handle_rules_json`）与 Python 回退路径都只在 `findings` 为空时评估规则，导致规则 ID、规则统计以及仅按规则配置的阻断被静默跳过。
- 修复后：Rust 仅在 `deduplicated` 时跳过规则评估；Python `ApiDefenseManager.ingest_event` 同样去掉 `not findings` 限制，并新增 `_prefer_stronger_decision` 合并决策——已有 block/terminate 不会被较弱规则决策降级，规则决策更强时采用规则决策。
- 实测同一事件在 Rust 合并路径与旧路径结果一致：`credential_access` + 3 条规则（`remote_write_lsass`、`remote_write_suspicious_caller`、`remote_write_any`）共 4 个 findings，决策保持 `block` / `credential_access`，`rule_matches=3`、`rule_findings=3`，规则事件正常生成并携带 `rule_id`。`run_api_defense_self_test()` 仍为 **5/5 passed**（Rust 后端）。

### 2.2 热路径策略快照与锁次数精简

- `configure` 生成 `MappingProxyType` 只读策略视图并原子替换，`_policy_snapshot()` 不再每事件加锁复制整份策略 dict。
- `ingest_event` 在入口一次性快照 `enabled/builtin_rules/auto_block_after_critical/kill_chain_threshold/kill_chain_window_s/block_detectors`，去掉 fuse 与攻击链检查前的额外加锁读取；`block_detectors` 仅在真有 findings 时才转成 set。
- 说明：该部分主要减少 Python 侧锁与临时对象开销；当前单条良性事件耗时仍主要花在 Rust C ABI 内的规范化、规则评估与 JSON 往返，本轮未声称端到端倍数提升。

## 3. 仓库私有许可协议

- 根目录 `LICENSE` 从 MIT 替换为原创的 **DreamAV Source-Available Proprietary License 1.0（DreamAV 源码可见私有许可协议 1.0）**，SPDX：`LicenseRef-DreamAV-Proprietary-1.0`。
  - 无需另行申请：通过公开仓库查看、克隆，个人非商业学习/研究/评估，在自有或合法授权环境本地构建、运行、私有修改（保留版权声明与许可全文）。
  - 需事先书面许可：公开 fork / 镜像 / 再分发、发布修改版（源码或二进制）、商业使用、SaaS / 托管、销售 / 捆绑、使用 DreamAV 名称或标识宣传；经许可发布修改版须保留许可、标明非官方并提供对应源码。
  - 授权申请入口：GitHub Issues；新增 `.github/ISSUE_TEMPLATE/license-request.yml`（用途、范围/修改、分发渠道、商业用途、期限、确认项），仅提交 Issue 不视为授权。
  - 明确此前已按 MIT 发布的版本不追溯变更；第三方组件继续适用各自许可；包含无担保、责任限制、终止与 PRC 法律适用条款。
- `README.md` 许可章节与顶部版本号同步更新（`0.0.0.103`）。

## 4. 验证与交付

- Rust 单元/回归：`cargo test --offline --lib` **107 passed**。
- Python 回归（部署 DLL 后）：`test_rust_hotpath_103.py`（8 项）、`test_rust_hotpath_101/093/092/091/090/089.py`、`test_features.py`、`test_pe_features_email.py`、`test_pe_lite.py`、`test_bits_guard_101.py`、`test_active_defense_rust_084.py`、`test_api_guard_081.py`、`test_api_rulepack.py`、`test_tts_rust_087.py` 共 15 个文件 **553 passed**。
- 版本：`0.0.0.103`（`dreamav/__init__.py` 二进制替换版本行，未重写乱码 docstring）。
- 部署 DLL：`rust/dreamav-core/dreamav_core.dll` **2,979,840 字节**，SHA-256 `D91D78B71BD4DD42FA5FEF58D4C2ACD6153B77B31A6CF43A23C851DCE6681F16`（与 `target/release/dreamav_core.dll` 一致）。
- 未执行：GUI 启动、常驻 Guard、内核驱动加载、完整动态运行、样本执行或 `dist/` 重打包。
