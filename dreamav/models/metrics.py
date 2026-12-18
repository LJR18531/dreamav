"""评估指标。

安全产品的评价重点与普通分类任务不同：
1. **FPR 必须极低**——误杀一个系统文件比漏检更伤用户。所以要看 ``TPR@FPR=1%``。
2. 只报 accuracy 没有意义——恶意样本占比失配时 accuracy 会被良性样本刷高。
3. 阈值要在验证集上选，而不是在测试集上调参（否则指标虚高）。
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)


@dataclass
class EvalSummary:
    n: int
    positives: int
    negatives: int
    threshold: float
    accuracy: float
    precision: float
    recall: float
    f1: float
    auc: float
    average_precision: float
    fpr: float
    fnr: float
    tn: int
    fp: int
    fn: int
    tp: int
    tpr_at_fpr_001: float
    tpr_at_fpr_01: float
    threshold_at_fpr_001: float

    def to_dict(self) -> dict:
        return asdict(self)

    def pretty(self) -> str:
        return (
            f"样本 {self.n}（恶意 {self.positives} / 良性 {self.negatives}）阈值 {self.threshold:.4f}\n"
            f"  AUC {self.auc:.4f}  AP {self.average_precision:.4f}  "
            f"Acc {self.accuracy:.4f}  F1 {self.f1:.4f}\n"
            f"  精确率 {self.precision:.4f}  召回率 {self.recall:.4f}  "
            f"FPR {self.fpr:.4f}  FNR {self.fnr:.4f}\n"
            f"  混淆矩阵 TP={self.tp} FP={self.fp} FN={self.fn} TN={self.tn}\n"
            f"  TPR@FPR=0.1% {self.tpr_at_fpr_001:.4f}  TPR@FPR=1% {self.tpr_at_fpr_01:.4f}"
        )


def _tpr_at_fpr(y_true: np.ndarray, scores: np.ndarray, target_fpr: float) -> tuple[float, float]:
    """返回 (该 FPR 下能达到的最大 TPR, 对应阈值)。"""
    fpr, tpr, thresholds = roc_curve(y_true, scores)
    # roc_curve 的 fpr 单调不减；找到不超过目标 FPR 的最后一个点
    valid = np.where(fpr <= target_fpr)[0]
    if len(valid) == 0:
        return 0.0, 1.0
    idx = valid[-1]
    thr = thresholds[idx] if idx < len(thresholds) else 1.0
    if not np.isfinite(thr):
        thr = 1.0
    return float(tpr[idx]), float(thr)


def best_threshold(y_true: np.ndarray, scores: np.ndarray) -> float:
    """Youden J 统计量最大化选阈值（在验证集上用）。"""
    fpr, tpr, thresholds = roc_curve(y_true, scores)
    j = tpr - fpr
    idx = int(np.argmax(j))
    thr = thresholds[idx]
    if not np.isfinite(thr):
        thr = 1.0
    return float(min(max(thr, 1e-6), 1 - 1e-6))


def evaluate(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> EvalSummary:
    y_true = np.asarray(y_true).astype(int)
    scores = np.asarray(scores, dtype=np.float64)
    pred = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    tpr_001, thr_001 = _tpr_at_fpr(y_true, scores, 0.001)
    tpr_01, _ = _tpr_at_fpr(y_true, scores, 0.01)
    return EvalSummary(
        n=int(len(y_true)),
        positives=int(y_true.sum()),
        negatives=int(len(y_true) - y_true.sum()),
        threshold=float(threshold),
        accuracy=float((tp + tn) / max(1, len(y_true))),
        precision=float(precision_score(y_true, pred, zero_division=0)),
        recall=float(recall_score(y_true, pred, zero_division=0)),
        f1=float(f1_score(y_true, pred, zero_division=0)),
        auc=float(roc_auc_score(y_true, scores)) if 0 < y_true.sum() < len(y_true) else 0.5,
        average_precision=float(average_precision_score(y_true, scores)) if y_true.sum() else 0.0,
        fpr=float(fp / max(1, fp + tn)),
        fnr=float(fn / max(1, fn + tp)),
        tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp),
        tpr_at_fpr_001=float(tpr_001),
        tpr_at_fpr_01=float(tpr_01),
        threshold_at_fpr_001=float(thr_001),
    )


def calibration_curve_data(y_true: np.ndarray, scores: np.ndarray, bins: int = 10) -> dict:
    """可靠性曲线数据：每个概率区间的预测均值 vs 实际恶意率。"""
    y_true = np.asarray(y_true).astype(int)
    scores = np.asarray(scores, dtype=np.float64)
    edges = np.linspace(0.0, 1.0, bins + 1)
    idx = np.clip(np.digitize(scores, edges) - 1, 0, bins - 1)
    out = {"bin_center": [], "mean_pred": [], "frac_pos": [], "count": []}
    for b in range(bins):
        mask = idx == b
        if not mask.any():
            continue
        out["bin_center"].append(float((edges[b] + edges[b + 1]) / 2))
        out["mean_pred"].append(float(scores[mask].mean()))
        out["frac_pos"].append(float(y_true[mask].mean()))
        out["count"].append(int(mask.sum()))
    return out


def pr_curve_data(y_true: np.ndarray, scores: np.ndarray) -> dict:
    precision, recall, _ = precision_recall_curve(y_true, scores)
    return {"precision": precision.tolist(), "recall": recall.tolist()}
