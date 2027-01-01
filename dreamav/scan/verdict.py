"""判定模型：扫描结果的统一数据结构与等级判定。"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    ERROR = "error"

    @property
    def label_zh(self) -> str:
        return {
            "clean": "安全",
            "suspicious": "可疑",
            "malicious": "恶意",
            "error": "无法判定",
        }[self.value]

    @property
    def rank(self) -> int:
        return {"clean": 0, "suspicious": 1, "malicious": 2, "error": 3}[self.value]


def decide(score: float, malicious_threshold: float, suspicious_threshold: float) -> Verdict:
    if score >= malicious_threshold:
        return Verdict.MALICIOUS
    if score >= suspicious_threshold:
        return Verdict.SUSPICIOUS
    return Verdict.CLEAN


@dataclass
class ScanResult:
    path: str
    sha256: str
    size: int
    verdict: Verdict
    score: float
    # 各引擎原始分数；None 表示该引擎未参与
    engines: dict[str, float | None] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    yara_hits: list[dict[str, Any]] = field(default_factory=list)
    factors: dict[str, Any] = field(default_factory=dict)
    # 壳识别结果（PEiD 签名 / 启发式）
    packer: dict[str, Any] | None = None
    # Enzyme 拆解报告（尝试了哪些拆解、拆出了什么、是否失败）
    unpacked: dict[str, Any] | None = None
    # 行为/结构启发式（如 DLL 劫持、可疑导出）
    heuristics: list[dict[str, Any]] = field(default_factory=list)
    # 检测命名，格式与 Lossta Sentry 一致：Neuron!Enzyme@UPX:Trojan.Generic
    detection: str = ""
    # 检索增强证据：最相似的 K 个已知样本（家族 / 恶意比例 / 相似度）
    neighbors: dict[str, Any] | None = None
    # 现代样本层：Authenticode 完整性 / 品牌仿冒 / PUP
    modern: dict[str, Any] | None = None
    # 行为模拟（Receptor）：API 序列 → 行为类别与评分
    behavior: dict[str, Any] | None = None
    # 开集门控（两阶段）：距离已知原型的距离、最近家族、是否新奇
    openset: dict[str, Any] | None = None
    # 脚本检测链（非 PE 的 bat/cmd/ps1/vbs/js/wsf/hta）：命中信号与评分
    script: dict[str, Any] | None = None
    # 沙箱动态分析（外部服务，可选）：status/score/behaviors/dropped_files/...
    sandbox: dict[str, Any] | None = None
    # 烛龙引擎（内部 key 兼容 cobra）：对象类型识别 / 核心调度 / HVM / DNA / 清除副本建议
    cobra: dict[str, Any] | None = None
    error: str | None = None
    elapsed_ms: float = 0.0
    cached: bool = False
    # 只分析了文件前 N 字节（文件 > scan.max_file_bytes）。
    # 注意：sha256/size 仍然是**整文件**的真实值，只有分析覆盖范围被截断。
    truncated: bool = False
    # 实际送进分析的字节数（未截断时等于 size）
    analyzed_bytes: int = 0
    # 降级/封顶反证审计：记录每条「本可判恶意但被压低」的规则与依据
    counter_evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
            "truncated": bool(self.truncated),
            "analyzed_bytes": int(self.analyzed_bytes),
            "verdict": self.verdict.value,
            "verdict_label": self.verdict.label_zh,
            "score": round(float(self.score), 6),
            "engines": {k: (round(v, 6) if isinstance(v, float) else v) for k, v in self.engines.items()},
            "reasons": self.reasons,
            "yara_hits": self.yara_hits,
            "packer": self.packer,
            "unpacked": self.unpacked,
            "heuristics": self.heuristics,
            "detection": self.detection,
            "neighbors": self.neighbors,
            "modern": self.modern,
            "behavior": self.behavior,
            "openset": self.openset,
            "script": self.script,
            "sandbox": self.sandbox,
            "cobra": self.cobra,
            "error": self.error,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "cached": self.cached,
            "counter_evidence": self.counter_evidence,
        }

    def brief(self) -> str:
        mark = "  [truncated]" if self.truncated else ""
        return f"[{self.verdict.value.upper():10s}] {self.score:.4f}  {self.path}{mark}"


def now_ms(started: float) -> float:
    return (time.perf_counter() - started) * 1000.0
