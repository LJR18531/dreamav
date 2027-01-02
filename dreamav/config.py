"""全局配置：目录布局、扫描参数、判定阈值、融合权重。

设计原则：
1. 所有可调参数集中在此，模型训练与扫描共用同一份阈值定义，避免训练/推理漂移。
2. 配置可用 JSON 文件覆盖（用户级 config.json），默认值即安全值。
3. 路径全部基于项目根目录推导，便于整体搬移。
"""

from __future__ import annotations

import copy
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------- 项目根目录
# 冻结包的 __file__ 位于 PyInstaller 内部目录；继承的 DREAMAV_ROOT 也可能指向另一副本。
_FROZEN = bool(getattr(sys, "frozen", False))
if _FROZEN:
    PROJECT_ROOT: Path = Path(sys.executable).resolve().parent
else:
    _ROOT_OVERRIDE = os.environ.get("DREAMAV_ROOT")
    PROJECT_ROOT = Path(_ROOT_OVERRIDE).resolve() if _ROOT_OVERRIDE else Path(__file__).resolve().parent.parent

DATA_DIR: Path = PROJECT_ROOT / "data"
RAW_DIR: Path = DATA_DIR / "raw"
CORPUS_DIR: Path = DATA_DIR / "corpus"
CACHE_DIR: Path = DATA_DIR / "cache"
MODELS_DIR: Path = DATA_DIR / "models"
REPORTS_DIR: Path = DATA_DIR / "reports"
RULES_DIR: Path = DATA_DIR / "rules"
QUARANTINE_DIR: Path = DATA_DIR / "quarantine"

# 本工程默认读取的外部 YARA 规则（用户已有规则库，只读引用，不复制）。
# 发布包会把规则随包带上，放在 <root>/data/rules_external；开发机上仍读 E:\le\rules。
EXTERNAL_RULE_DIRS: list[Path] = [DATA_DIR / "rules_external"]
if not _FROZEN:
    EXTERNAL_RULE_DIRS.append(Path(r"E:\le\rules"))

DEFAULT_CONFIG_NAME = "config.json"

# 单文件「分析」读取上限的全局口径（字节）。
# 所有为「分析一个文件」而读取字节的路径（引擎、特征集、体检工具）都应使用这个值
# 或同一份配置 scan.max_file_bytes，不再各自写 32MB / 64MB 的静默截断：
# 上限只决定「送进分析的前 N 字节」，而报告里的 SHA256 必须始终是整文件真实哈希。
ANALYSIS_MAX_BYTES: int = 256 * 1024 * 1024


def _default_config() -> dict[str, Any]:
    return {
        "scan": {
            # 并发扫描线程数；0 表示自动（CPU 逻辑核数的一半）
            "workers": 0,
            # 单个文件最大读取字节数，超过则截断分析（避免内存爆炸）。
            # 口径：只影响「送进分析的前 N 字节」；超过上限的文件仍会用流式哈希算出
            # 整文件真实 SHA256，并在结果里标 truncated=True（见 dreamav/scan/engine.py）。
            "max_file_bytes": ANALYSIS_MAX_BYTES,
            # 单个文件分析超时（秒）
            "timeout_seconds": 30.0,
            # 旧版枚举上限：**已废弃**（GUI 改成流式扫描，边发现边扫，不再有上限）。
            # 仍保留这个键避免旧配置报错，代码不再读取它。
            "max_walk_files": 200000,
            # 是否递归子目录
            "recursive": True,
            # 跳过超过该大小的文件（字节），None 表示不跳过
            "skip_over_bytes": 512 * 1024 * 1024,
            # 增量索引：快速扫描时按「路径+大小+修改时间」跳过上次判定为干净、
            # 之后没变过的文件（火绒式增量）。深度/极深不使用索引；正式包可关。
            "use_index": True,
            # 扫描明细日志（每个文件一行 JSONL），调试用；正式包在
            # packaging/config.highrecall.json 里关掉。
            "debug_log": True,
            # 额外可信发布者（证书 O/CN 的完整组织名），不改代码扩充签名白名单；
            # 仍然要求 WinVerifyTrust 链校验通过，详见 dreamav/scan/trusted_signers.py。
            "extra_trusted_publishers": [],
            # 扫描期临时工作目录（解包/模拟/安装器拆出来的文件放这里）。
            # 空串 = 沿用系统临时目录（%TEMP%）；BrewTotal 平台版固定设到安装目录下
            # （<安装目录>/data/tmp）—— 扫描期提取物不放系统临时目录，避免被平台拦截。
            # 注意：这是临时工作区，不是扫描缓存（cache.enabled=false 时不读写）。
            "temp_dir": "",
        },
        "security": {
            # wesp：微软平台；r0：DreamAV 自研驱动。WESP 不可用时 UI 会明确回退。
            "backend": "wesp",
        },
        "wesp": {
            "enabled": True,
            "client_guid": "",
            "altitude": "",
            "file_events": True,
            "scan_strength": "deep",
            "all_events": True,
            "dedupe_seconds": 2,
            # 用户态主动防御规则（WESP 46 类事件的行为检测）；默认开启，只告警不阻断。
            "defense_rules": True,
            # 原生 WESP BLOCK 规则：仅在事件 capability 含 BLOCK 时发布；默认关闭，按需启用。
            "active_block": False,
        },
        "removable": {
            # 插入可移动盘后自动启动一次快速扫描；默认关闭，避免突然全盘读 U 盘。
            "auto_scan": False,
        },
        "url_feeds": {
            # 恶意网址公开源：应用运行时后台更新；不打包源数据。
            "auto_update": True,
            "interval_hours": 6,
        },
        "verdict": {
            # 融合分数 >= 该值判为恶意
            # 0.75：在 5060 条真实样本上校准（检出 99.25% / 纯恶意 98.40% / 良性命中 0）
            "malicious_threshold": 0.75,
            # 融合分数 >= 该值但 < malicious 判为可疑
            # 0.35：同一次校准选出的工作点；跨家族留出验证 98.61% ± 0.30 检出
            "suspicious_threshold": 0.35,
        },
        "fusion": {
            # 多引擎融合权重（未启用某引擎时自动重新归一化）
            # 树模型 0.8 / CNN 0.2：实测 4000 个良性里 CNN 有 124 个 ≥0.5、17 个 ≥0.9，
            # 而树模型几乎不给良性高分，所以结构模型必须占主导。
            "tree_weight": 0.8,
            "cnn_weight": 0.2,
            # 视觉/多模态分支**默认开启**（加载 + 推理 + 提供证据），但权重 0：
            # 实测在 8373 条上加权反而 +3 个良性误报、检出零增益
            # （良性里有 102 个被视觉打到 ≥0.9，它在这批语料上不是好的判别器）。
            # 所以它作为「可解释证据」参与（scan 结果里有 engines.vision 与
            # neighbors），不参与最终分数。需要时用 cli scan --deep 打开权重。
            "vision_weight": 0.0,
            # 树模型分数超过该值直接判恶意，跳过其他引擎（省算力）
            "tree_short_circuit": 0.995,
            # CNN 分数超过该值直接判恶意。**默认关闭（1.01）**：良性系统 DLL 会被
            # CNN 打到 0.99 以上，短路是误报的直接来源（实测 iyuv_32.dll）。
            "cnn_short_circuit": 1.01,
            # "引擎分歧抬分"要求树模型至少到这个分，否则以结构模型为准
            "escalation_min_tree": 0.3,
            # 引擎分歧抬分（旧行为，默认关闭）：tree 0.92 / cnn 0.07 这种「树高 CNN 低」
            # 是安装器、带壳正常软件的常见形态（WinRAR、Progress 组件），无条件抬到
            # 0.5*top+0.5*blended 会制造误报。默认只按加权，并提示人工复核。
            "disagreement_lift": False,
            # 高树分保护（P0）：树模型 ≥ 该阈值时 final = max(加权分, tree - margin)，
            # CNN 不得把高置信树分拉低（实测固定融合把恶意高分尾部压扁，TPR@FPR0.1%
            # 比单树低 4.73pp）。0 = 关闭（保留旧行为）。
            "tree_protect_threshold": 0.95,
            "tree_protect_margin": 0.02,
        },
        "models": {
            # 树模型文件名（相对 MODELS_DIR）
            # 2026-12-19 生产切换：候选 A（无泄漏重训单树 leakfree_v1_tree + 证据层）。
            # 无 CNN / vision / hashes，stack 关闭；详见 configs/candidate_a_v1.json。
            "tree": "leakfree_v1_tree.txt",
            "tree_meta": "leakfree_v1_tree.meta.json",
            "tree_aux": "",
            "tree_aux_meta": "",
            # >0 时 tree_aux 按 (1-w)*主树 + w*辅树 加权；=0 时保留旧的 max 行为。
            "tree_aux_weight": 0.0,
            "tree_aux_threshold": 0.85,
            # CNN 权重文件名
            "cnn": "malconv.pt",
            "cnn_meta": "malconv.meta.json",
        },
        "stack": {
            # 二级融合：生产树 + 169k GBDT/Extra/deep/DART + ECSA ONNX +
            # 191k 树的 logit stack，再与生产树 0.5 logit 等权融合。
            "enabled": False,
            "model": "stack_v2.json",
        },
        "engines": {
            # 用户可见的引擎开关（CLI --engines / GUI 复选框 / 本配置共用）。
            # 2026-12-19 默认切候选 A（生产）+ 烛鉴哈希/指纹扫描（hashes 正式纳入引擎注册表并默认启用）。
            # 需要旧默认或自定义组合时，改这里或用 --engines / 版本化配置。
            # 例：["tree","cnn","yara","modern"] 只开这四个；
            #     ["-vision","-sandbox"] 在默认基础上排除。
            "enabled": [
                "hashes", "tree", "packers", "enzyme", "yara", "knn",
                "openset", "modern", "scripts", "receptor", "fpguard",
            ],
        },
        "sandbox": {
            # 沙箱动态分析（外部服务，默认关闭）
            "enabled": False,
            "endpoint": "http://127.0.0.1:8765",
            # SandboxCatch GUI 内的 MCP 工具服务。默认关闭；token 必须与
            # SandboxCatch 的 MCP 设置一致。控制工具还需要在沙箱侧显式允许。
            "mcp_endpoint": "http://127.0.0.1:18765/mcp",
            "mcp_token": "",
            "mcp_allow_control": False,
            "submit_path": "/v1/submit",
            "result_path": "/v1/result/{job_id}",
            "timeout_s": 90,
            "poll_interval_s": 1.0,
            "network": "sinkhole",
            "profile": "win10_x64",
            "api_token": "",
            # 只对静态判 clean 的文件跑沙箱（避免给已判恶的样本浪费 90s）
            "run_on": "clean",
            # 沙箱分数抬分策略：默认只抬到「可疑」，不给「恶意」（需人工/其它引擎确认）
            "lift_suspicious": True,
            "allow_malicious": False,
        },
        "cloudmirror": {
            # 云镜 Pro：把样本送进 VM 里的 SandboxCatch agent 做沙箱分析。
            # 默认关闭；手动命令 `dreamav cloudmirror scan <file>` 不受 enabled 限制。
            "enabled": False,
            # sandboxcatch_agent.exe 的路径；留空则用 PATH 或 SANDBOXCATCH_AGENT。
            "agent_exe": "",
            "host": "127.0.0.1",
            "port": 47100,
            # vm-agent\data\token.txt 的路径；留空则尝试 agent 同目录/data/token.txt。
            "token_file": "",
            "out_dir": "",
            "mode": "static",
            "duration_s": 60,
            # 动态执行必须显式开启；agent 端还必须用 --allow-dynamic 启动。
            "allow_dynamic": False,
            # 动态且 complete 时是否允许沙箱结论达到 malicious（默认只到 suspicious）。
            "allow_malicious": False,
            "timeout_s": 300,
            # 走 SCL-D/1 自动发现（仅 host/port 不可达时使用）。
            "discovery": False,
            # 报告里的衍生物（落地文件/子进程）也纳入分析：能读到的本地文件
            # 交给 DreamAV 引擎复核，读不到（真 VM 路径）只做哈希情报比对。
            "derivative_scan": True,
            "derivative_max_files": 10,
            "derivative_max_bytes": 134217728,
            "derivative_engines": ["tree", "hashes", "yara", "modern", "scripts"],
            # 直接说 SCL/1，不再每次拉起 sandboxcatch_agent.exe 子进程；
            # 失败时自动回退 CLI（transport="cli" 可强制旧路径）。
            "native_scl": True,
            "transport": "auto",
            # 原生发现端口（SCL-D/2）；默认 47101。
            "discovery_port": 47101,
            # 通过 SCL job.artifact.* 把 VM 内的衍生物字节拉回本机再复核。
            "download_derivatives": True,
            "artifact_max_files": 20,
            "artifact_max_bytes": 134217728,
            # 自动送检/闭环响应：默认只记录，不删除用户文件；需要显式打开。
            "auto_submit": False,
            "auto_submit_verdicts": ["suspicious"],
            "auto_submit_min_score": 0.35,
            "auto_submit_sources": ["scan", "manual", "schedule", "removable", "r0"],
            "auto_submit_max_per_minute": 6,
            "auto_submit_cooldown_s": 600,
            "auto_submit_max_queue": 32,
            "auto_quarantine": False,
            "auto_quarantine_verdicts": ["malicious"],
            "auto_block_hash": False,
            "auto_block_verdicts": ["malicious"],
            # 动态沙箱确认恶意且样本确实执行时，把报告里明确的公网 IP 写入
            # Windows 防火墙封禁；静态报告/域名不做自动封禁。默认关闭。
            "auto_block_network": False,
            "auto_block_network_verdicts": ["malicious"],
            "block_derivative_hashes": True,
            "notify": True,
            "keepalive": True,
            "keepalive_interval_s": 120,
            "auto_reconnect": False,
            "max_quarantine_bytes": 268435456,
        },
        "yara": {
            "enabled": True,
            # 命中 YARA 规则是否直接判恶意（仅对下面阈值以上的严重度生效）
            "hard_block": True,
            # 硬阻断所需的最低严重度：critical / high / medium / low
            "hard_block_min_severity": "high",
            # 规则命中但模型强烈判安全时，是否降级为「可疑」而不是直接判恶意。
            # 本机规则库里 medium/high 规则命中率极高（60 个系统 DLL 有 50 个命中），
            # 关闭此项会把误报率推到 100%。
            "require_model_agreement": True,
            # 允许规则硬阻断所需的最低模型分（取树/CNN 的最大值）。
            # 0.5 的含义：模型至少要「倾向可疑」，单凭一条 API 名规则不足以判死。
            "block_min_model_score": 0.5,
            # P0：树分达到该值视为「模型高置信恶意」，低 precision YARA 规则也需要它才可硬阻断
            "tree_override_score": 0.9,
            # P0：高 precision 硬阻断规则的前缀/规则名单（不满足模型共识也允许直接判恶意）
            "high_precision_prefixes": ["APT_AhaDoctor_"],
            # 经 val 审计为高 precision 的 DreamAV 定向规则（泛匹配的 DreamAV_Office_Macro_AutoExec
            # 曾误中 2 个良性第三方便携工具，不再按前缀放行，仍要求模型共识）
            "high_precision_rules": [
                "DreamAV_PowerShell_Download_Cradle",
                "DreamAV_Infostealer_Browser_Wallet_Paths",
                "DreamAV_Telegram_Exfiltration",
                "DreamAV_UAC_Bypass_Autoelevate",
                "DreamAV_ShadowCopy_Deletion",
                "DreamAV_Ransomware_Note_Marker",
            ],
            # 单文件 YARA 扫描超时（秒）
            "timeout_seconds": 60,
        },
        "packers": {
            # 壳识别：PEiD 签名 + 节区/熵启发式
            "enabled": True,
            "peid_db": "data/rules/peid/userdb.txt",
            # 非入口点签名只在前 N 字节内搜索（控制耗时）
            "scan_limit_bytes": 131072,
        },
        "unpack": {
            # 「Enzyme」拆解引擎：识别到壳后尝试拆出内层载荷再扫一遍
            "enabled": True,
            # 拆解深度（0 = 关闭，等价于只用原始文件判定）
            "max_depth": 2,
            # 单文件最多产出多少个拆解结果
            "max_candidates": 4,
            # 去壳结果距恶意阈值不足该 margin 时按可疑处理（需第二证据才判恶意）
            "malicious_margin": 0.05,
            # UPX 官方可执行文件（用于真实去壳）
            "upx_path": "tools/upx/upx-5.3.0-win64/upx.exe",
            "timeout_seconds": 60,
            # 复用常驻拆解子进程：连续扫描多个加壳/安装包样本时省去 Python
            # spawn + 模型 import 成本；原生崩溃仍会回退一次性进程。
            "warm_worker": True,
            # 通用模拟脱壳（第 3.5 层，经典非 VM 壳）：默认开，单样本墙钟上限 3s
            "generic": True,
            "generic_seconds": 1.5,
            # 额外壳家族（第 3.7 层：ACProtect/Petite/MPRESS/ASProtect/Themida...）
            # 只确认过 ACProtect 的 strict-OEP 候选；其它家族尝试但可能无候选。
            "extra": True,
            "extra_seconds": 2.0,
            # 安装包内层扫描（火绒式「看进安装包」）：默认最多 300 个候选，
            # 超大安装包仍会解出全部路径，只限制喂模型的条数。
            "installer_model_scan": True,
            # 非 PE 内层（PYZ/pyc/脚本）做高信号静态检查（凭据/钱包/注入/加固等）
            "installer_script_scan": True,
            # 安装包内层 PE 是否也加载 aux 辅助树（打包版默认开了高召回 aux 树）。
            # 实测 aux 树对「安装包内层正常程序」误报率高（NEWclock 内层 197 个 PE 有
            # 6 个被 aux 打到 0.88~1.00），所以内层默认只用主树 + CNN + kNN/开集；
            # 外层照常使用 aux，检测召回不受影响。
            "installer_inner_use_aux": False,
            # P0：内层证据联合聚合（不再用内层原始分直接替换外层分/判定）
            # 安装器桶内层树分的 Platt 校准文件（相对 MODELS_DIR 或 PROJECT_ROOT）
            "installer_inner_calibration": "installer_inner_platt.json",
            # 单个内层 Malicious 需要 CNN >= 该值且外层可信签名（非安装器上下文）才允许判恶意
            "inner_joint_cnn_support": 0.5,
            # 多个内层 Malicious 才允许判恶意：至少 N 个且占已扫内层比例 >= ratio
            "inner_joint_min_mal_count": 2,
            "inner_joint_mal_ratio": 0.20,
            # outer_rule_downgraded 后仅当内层多数恶意才允许回抬为 Malicious；
            # 且要求 scored_n >= 4、malicious_n >= 2，避免 1/2 小样本误放。
            "inner_joint_rule_downgrade_repromote_ratio": 0.50,
            "inner_joint_rule_downgrade_min_scored": 4,
            # 单个内层 PE 超过该字节数才跳过喂模型；0 = 不限
            "installer_model_scan_max_bytes": 0,
            # 安装包内层扫描：默认全部喂模型（0=不限）；用并行 worker 提速。
            "installer_scan_candidates": 0,
            "installer_inner_workers": 8,
            "installer_inner_dedupe": False,
            # 安装包内层「所有文件」都过一遍字节模型（PE 走完整树+CNN，
            # 文本/图片/配置走批量 CNN；模型分只作证据，不单凭它判恶意）。
            "installer_all_files_model": True,
            "installer_model_batch": 32,
            "installer_candidate_max_bytes": 0,
            "installer_candidate_total_bytes": 0,
            "installer_max_entries": 0,
            "installer_max_bytes": 0,
            # 安装包完整拆包 + 全量内层扫描的子进程墙钟预算（秒）
            "installer_timeout_seconds": 600.0,
            "installer_allow_msiexec": True,
        },
        "hashes": {
            "enabled": True,
            # 黑白名单文件（相对 MODELS_DIR）
            "blacklist": "hash_blacklist.txt",
            "whitelist": "hash_whitelist.txt",
        },
        "cnn": {
            # 输入长度（字节）；超过则取头部 + 尾部拼接
            "max_input_bytes": 262144,
            # 下采样步长，1 表示不降采样
            "stride": 8,
            # 批大小
            "batch_size": 32,
        },
        "cache": {
            # 扫描结果磁盘缓存：内容寻址（SHA256）+ 命名空间（模型/规则/阈值哈希）
            # + HMAC 链。改一个字节必 miss，换模型整份自动失效，篡改即作废。
            "enabled": True,
            "path": "verdicts.jsonl",
            "max_entries": 200000,
            # 干净结果 7 天、恶意结果 30 天；可疑与错误不缓存
            "clean_ttl_hours": 168,
            "malicious_ttl_hours": 720,
            # 只有「决定性判定」才落盘，低置信度区间是恶意软件最想钻的空子
            "decisive_clean": 0.05,
            "decisive_malicious": 0.95,
        },
        "knn": {
            # 检索增强判定：找最像的 K 个已知样本当证据（索引 data/models/knn/）
            # 只能把「安全」抬到「可疑」，不能反向，所以不能被当成白名单利用。
            # 门槛从 0.8/0.6 收紧到 1.0/0.7：2,000 个良性里 15 个被抬到可疑（0.75%），
            # 收紧后只接受「邻居全是恶意且最相似 ≥0.7」的高置信检索。
            "enabled": True,
            "k": 5,
            "min_ratio": 1.0,
            "min_similarity": 0.7,
        },
        "scripts": {
            # 脚本检测链（.bat/.cmd/.ps1/.vbs/.js/.wsf/.hta）：证据组合，只抬到可疑
            "enabled": True,
        },
        "fpguard": {
            # 误报降级（自解压安装器 / WDF 联装器 / 卸载器 / 签名失效但模型无证据）
            # 只降级不放行：最高把恶意压成可疑；enabled=False 可整体回退
            "enabled": True,
        },
        "openset": {
            # 两阶段的第二级：树模型处理已知，度量学习判断「像不像已知家族之外」。
            # 单调性在 openset.shadow() 里写死：只把安全抬到可疑，不越过恶意阈值。
            # escalate=False 时只产出证据（result.openset），不改判定。
            "enabled": True,
            "model_dir": "data/models/openset/prod",
            "escalate": False,
            # 只有树分数落在灰区 [gray_low, gray_high) 才可能抬分
            "gray_low": 0.05,
            "gray_high": 0.75,
        },
        "logging": {
            # 安全事件日志：文本格式对齐火绒（【N】时间,类别,功能,主体+动作，结果 + 详情 + 进程）
            "security_log_enabled": True,
            "security_log": "data/logs/security.log",
        },
        "modern": {
            # 现代样本层：Authenticode 摘要完整性 / 品牌仿冒 / PUP 组合规则
            # 只升不降（与引擎分数取 max），单文件目标 <10ms
            "enabled": True,
        },
        "cobra": {
            # 烛龙反病毒综合引擎（第七引擎，内部 key 兼容 cobra）：对象类型识别 + 核心调度 + HVM 虚拟脱壳 + DNA + 清除副本。
            # 按用户要求「第七个模型先不添加」：默认关闭，不参与默认扫描/融合；需要时显式开启。
            "enabled": False,
            "dna_path": "data/cobra/dna.json",
            "clean_dir": "data/cobra/cleaned",
            # 仅当 Enzyme 未启用且烛龙独立遇到强壳 PE 时使用的 HVM 预算上限
            "hvm_seconds": 1.8,
        },
        "receptor": {
            # Receptor 行为模拟（unicorn 指令级模拟，不真执行）。
            # 门控很严：只对 PE 且「灰区分数」或「强壳」的样本跑，单样本预算 1.2s。
            "enabled": True,
            "gray_low": 0.03,
            "budget_seconds": 1.2,
            "raise_threshold": 0.6,
            # 行为模拟默认只作证据、不单独改变判定：入口点一小段初始化代码（动态解析 API、
            # 分配可执行内存、CreateProcess、socket…）就足以顶过行为类别阈值，强壳/保护器/
            # 安装器几乎必然命中，旧的「评分≥raise_threshold 且 CLEAN → 可疑」等于扫什么都抬。
            # 置 true 才恢复旧的抬分行为（消融/回归用）。
            "raise_verdict": False,
        },
        "hvm": {
            # HVM 行为沙盒模式识别（dreamav/scan/hvm_behavior.py）：把 Receptor 的有序行为
            # 事件归一化成行为 token 序列，按声明式行为特征做**有序阶段匹配**，输出
            # HVM:<TYPE>/<Name>.gen 检测名与同源骨架相似度。与受体「类别连续评分」独立：
            # 只有完整行为链（模式级证据）才允许改变判定。
            "enabled": True,
            # 树分数落在灰区 [receptor.gray_low, gray_high) 时也跑一次行为模拟（供 HVM 模式
            # 匹配）；仍不按受体连续评分抬分，只有高置信 HVM 行为链才改判定。
            "gray_emulate": True,
            "gray_high": 0.75,
            # HVM 命中的恶意行为链是否允许直接把判定抬为恶意；置信门槛默认 0.85。
            "raise_verdict": True,
            "raise_confidence": 0.85,
        },
        "vision": {
            # Bitremal 多模态视觉分支（原始字节灰度图 / 汇编序列 / 熵图 / 导入表）
            # 候选 A 生产默认关闭（引擎列表也不含 vision）；BrewTotal 极深档会强制打开。
            "enabled": False,
            # 运行范围：off=不跑；pe=只对 PE 跑（默认，非 PE 没有代码节）；
            # always=所有文件都跑
            "mode": "pe",
            # 深度扫描模式下的融合权重（归一化后等效 vision 约 20%）
            "deep_weight": 0.25,
            "model": "vision/bitremal.pt",
            "meta": "vision/bitremal.meta.json",
        },
        "quarantine": {
            # 隔离区是否用 ZIP 加密存储（密码固定，防误双击）
            "encrypt": True,
            "password": "infected",
            # 默认 X25519+ML-KEM-768 混合 KEM + AES-256-GCM；私钥由 DPAPI 保护。
            # DPAPI/PQ 不可用时降级旧 XOR 混淆，并在元数据记录 encryption。
            "pq": True,
        },
    }


@dataclass
class Config:
    """配置对象。属性访问 + dict 访问并存，方便内部使用。"""

    data: dict[str, Any] = field(default_factory=_default_config)
    source: Path | None = None

    # ---- 便捷访问 ----
    def section(self, name: str) -> dict[str, Any]:
        return self.data.setdefault(name, {})

    def get(self, dotted: str, default: Any = None) -> Any:
        """支持 "verdict.malicious_threshold" 形式的点号访问。"""
        node: Any = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def set(self, dotted: str, value: Any) -> None:
        parts = dotted.split(".")
        node = self.data
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value

    # ---- 派生属性 ----
    @property
    def workers(self) -> int:
        configured = int(self.get("scan.workers", 0) or 0)
        if configured > 0:
            return configured
        return max(1, (os.cpu_count() or 4) // 2)

    @property
    def malicious_threshold(self) -> float:
        return float(self.get("verdict.malicious_threshold", 0.85))

    @property
    def suspicious_threshold(self) -> float:
        return float(self.get("verdict.suspicious_threshold", 0.55))

    @property
    def tree_model_path(self) -> Path:
        return MODELS_DIR / str(self.get("models.tree", "tree_lgbm.txt"))

    @property
    def tree_meta_path(self) -> Path:
        return MODELS_DIR / str(self.get("models.tree_meta", "tree_lgbm.meta.json"))

    @property
    def models_dir(self) -> Path:
        return MODELS_DIR

    @property
    def tree_aux_model_path(self) -> Path | None:
        name = str(self.get("models.tree_aux", "") or "").strip()
        return MODELS_DIR / name if name else None

    @property
    def tree_aux_meta_path(self) -> Path | None:
        name = str(self.get("models.tree_aux_meta", "") or "").strip()
        return MODELS_DIR / name if name else None

    @property
    def cnn_model_path(self) -> Path:
        return MODELS_DIR / str(self.get("models.cnn", "malconv.pt"))

    @property
    def cnn_meta_path(self) -> Path:
        return MODELS_DIR / str(self.get("models.cnn_meta", "malconv.meta.json"))

    @property
    def blacklist_path(self) -> Path:
        return MODELS_DIR / str(self.get("hashes.blacklist", "hash_blacklist.txt"))

    @property
    def whitelist_path(self) -> Path:
        return MODELS_DIR / str(self.get("hashes.whitelist", "hash_whitelist.txt"))

    # ---- 序列化 ----
    def to_json(self) -> str:
        return json.dumps(self.data, indent=2, ensure_ascii=False)

    def save(self, path: Path | None = None) -> Path:
        target = Path(path) if path else (PROJECT_ROOT / DEFAULT_CONFIG_NAME)
        target.parent.mkdir(parents=True, exist_ok=True)
        # 原子写：设置保存过程中退出，不留下半截 config.json。
        tmp = target.with_name(target.name + ".tmp")
        try:
            tmp.write_text(self.to_json() + "\n", encoding="utf-8")
            tmp.replace(target)
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
        return target


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: Path | str | None = None) -> Config:
    """加载配置：默认值 <- config.json 覆盖。文件不存在时使用默认值。"""
    cfg = Config()
    candidates: list[Path] = []
    if path:
        candidates.append(Path(path))
    else:
        candidates.append(PROJECT_ROOT / DEFAULT_CONFIG_NAME)
        if not _FROZEN:
            candidates.append(Path.cwd() / DEFAULT_CONFIG_NAME)
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            try:
                # utf-8-sig：记事本/PowerShell 写出的 config.json 常带 BOM，
                # 用 utf-8 会直接抛「Unexpected UTF-8 BOM」把启动过程打断。
                override = json.loads(Path(candidate).read_text(encoding="utf-8-sig"))
            except (OSError, json.JSONDecodeError) as exc:  # pragma: no cover
                raise RuntimeError(f"配置文件解析失败: {candidate}: {exc}") from exc
            cfg.data = _deep_merge(cfg.data, override)
            cfg.source = Path(candidate)
            break
    return cfg


def ensure_dirs() -> None:
    """确保运行时目录存在。"""
    for d in (DATA_DIR, RAW_DIR, CORPUS_DIR, CACHE_DIR, MODELS_DIR, REPORTS_DIR, RULES_DIR, QUARANTINE_DIR):
        d.mkdir(parents=True, exist_ok=True)


def resolve_scan_temp_dir(config: Any = None) -> Path | None:
    """解析 ``scan.temp_dir``：扫描期临时/解包工作目录。

    返回 ``None`` 表示未配置（调用方沿用系统临时目录）；配置了相对路径时按
    ``PROJECT_ROOT`` 解析（冻结包即安装目录）。目录不存在时尝试创建，创建失败
    仍返回路径，由调用方决定是否降级。
    """
    raw = ""
    try:
        if config is not None:
            raw = str(config.get("scan.temp_dir", "") or "").strip()
    except Exception:  # noqa: BLE001 - 配置读取异常不应影响扫描
        raw = ""
    if not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return path
