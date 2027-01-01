# DreamAV 文档索引

`docs/` 目录同时保存设计文档、每轮迭代记录与真机验证报告。文件较多时建议从下面精选入口开始阅读；文件名带日期或版本号的多为对应轮次的迭代记录。

## 总览与架构

- [ADR_0001_RUST_HYBRID.md](ADR_0001_RUST_HYBRID.md)：Python + Rust 混合架构决策
- [RUST_EVALUATION.md](RUST_EVALUATION.md)：Rust 化评估
- [HOTPATH_RUST_104.md](HOTPATH_RUST_104.md)：BIOS/引导区只读巡检 Rust 化（MBR/GPT/VBR + 启动链/基线）与 R0 BootGuard 控制面（最新）
- [HOTPATH_RUST_103.md](HOTPATH_RUST_103.md)：字符串/导入组合 Rust 化、主动防御规则合并修复与私有许可协议
- [HOTPATH_RUST_102.md](HOTPATH_RUST_102.md)：PE 节区特征直通、紧凑导出摘要与 BITS 巡检
- [HOTPATH_RUST_093.md](HOTPATH_RUST_093.md)：PE 元数据解析下沉 Rust
- [REALTIME_RUST_085.md](REALTIME_RUST_085.md)：实时防护 Rust sidecar 与事件链路
- [SCAN_STRATEGY.md](SCAN_STRATEGY.md)：扫描策略与引擎选择
- [ENGINE_SELECTION.md](ENGINE_SELECTION.md)：引擎选择
- [CACHE.md](CACHE.md)：缓存策略
- [EXCLUSIONS.md](EXCLUSIONS.md)：排除项规则

## 主动防御与文件 / 网络保护

- [ACTIVE_DEFENSE.md](ACTIVE_DEFENSE.md)：主动防御总览
- [TOP_TIER_DEFENSE.md](TOP_TIER_DEFENSE.md)：R3/R0 分层防御能力与边界
- [API_DEFENSE_ENHANCE_090.md](API_DEFENSE_ENHANCE_090.md)：API 行为链主动防御
- [ACTIVE_DEFENSE_RUST_084.md](ACTIVE_DEFENSE_RUST_084.md)：主动防御 Rust 化
- [ADVANCED_FILE_PROTECTION.md](ADVANCED_FILE_PROTECTION.md)：高级文件保护（按路径 + 按程序授权）
- [R0_KERNEL.md](R0_KERNEL.md)：R0 内核组件与控制协议
- [DRIVER_REQUIREMENTS.md](DRIVER_REQUIREMENTS.md)：驱动需求与验证记录
- [DRIVER_SIGNING.md](DRIVER_SIGNING.md)：驱动签名说明
- [NETWORK_CONTAINMENT.md](NETWORK_CONTAINMENT.md)：网络遏制、C2 封禁与 WFP
- [NETWORK_CONTROL_AND_ACCESS_20261218.md](NETWORK_CONTROL_AND_ACCESS_20261218.md)：网络控制与访问控制
- [NET_HIJACK_076.md](NET_HIJACK_076.md)：网络劫持检测
- [NETWORK_STACK_GUARD_082.md](NETWORK_STACK_GUARD_082.md)：网络栈防护
- [PERSISTENCE_AUDIT_AND_AI_WORKER.md](PERSISTENCE_AUDIT_AND_AI_WORKER.md)：持久化巡检与独立 AI 推理 worker

## 规则、数据与密码学

- [PQC_AND_RULES.md](PQC_AND_RULES.md)：后量子隔离区、规则审计与签名
- [RUST_PQ_20261225.md](RUST_PQ_20261225.md)：Rust 后量子密码实现
- [TRUSTED_SIGNERS.md](TRUSTED_SIGNERS.md)：受信任签名者与系统文件校验
- [BREWTOTAL.md](BREWTOTAL.md)：BrewTotal 扫描平台
- [BREWTOTAL_SPEED_20261231.md](BREWTOTAL_SPEED_20261231.md)：BrewTotal 扫描性能与 DNA 库
- [OPEN_SOURCE_YARA_20261231.md](OPEN_SOURCE_YARA_20261231.md)：开源 YARA 规则来源与许可

## 界面、沙箱与集成

- [CLOUDMIRROR_PRO.md](CLOUDMIRROR_PRO.md)：云镜 Pro 沙箱联动
- [CLOUDMIRROR_AUTOPILOT.md](CLOUDMIRROR_AUTOPILOT.md)：自动送检与闭环响应
- [LOCAL_TTS_RUST_088.md](LOCAL_TTS_RUST_088.md)：本地 TTS 接入
- `docs/gui_*.png`：界面截图与评审留档（历史轮次）
- `../browser-extension/README.md`：浏览器扩展
- `../csharp/README.md`：C# WebHost 与 .NET 组件
- `../driver/README.md`：Windows 驱动构建与安装
- `../integrations/sandboxcatch/README.md`：SandboxCatch 接入

## 说明

- 带日期或版本号后缀的文档保留当时的实测数据与限制说明，可能不代表最新版本状态；最新变更请以根目录 [CHANGELOG.md](../CHANGELOG.md) 为准。
- 文档中出现的本机路径、截图和样本名仅用于复现实验，不属于仓库运行依赖；仓库不包含真实恶意样本、模型权重、证书私钥或运行日志。
- 研究与验证脚本分类见 [tools/README.md](../tools/README.md)；安全边界与反馈方式见根目录 [SECURITY.md](../SECURITY.md)。
