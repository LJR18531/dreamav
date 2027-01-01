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
    precision_recall_curve,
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


def _tpr_at_fpr_curve(fpr: np.ndarray, tpr: np.ndarray,
                      thresholds: np.ndarray, target_fpr: float) -> tuple[float, float]:
    valid = np.where(fpr <= target_fpr)[0]
    if len(valid) == 0:
        return 0.0, 1.0
    idx = int(valid[-1])
    thr = float(thresholds[idx]) if idx < len(thresholds) else 1.0
    if not np.isfinite(thr):
        thr = 1.0
    return float(tpr[idx]), thr


def _tpr_at_fpr(y_true: np.ndarray, scores: np.ndarray, target_fpr: float) -> tuple[float, float]:
    """返回 (该 FPR 下能达到的最大 TPR, 对应阈值)。"""
    fpr, tpr, thresholds = roc_curve(y_true, scores, drop_intermediate=False)
    return _tpr_at_fpr_curve(fpr, tpr, thresholds, target_fpr)


def threshold_at_fpr(y_true: np.ndarray, scores: np.ndarray, max_fpr: float,
                     default: float = 1.0) -> float:
    """在验证集上选「FPR 不超过 ``max_fpr``」的最高召回阈值。

    这是低误报场景的标准做法：先由业务限定可接受的误报率，再在同一误报预算下
    最大化召回；直接拿测试集调阈值会造成指标虚高。无可行点（如全为负样本）时
    返回 ``default``。
    """
    y_true = np.asarray(y_true).astype(int)
    scores = np.asarray(scores, dtype=np.float64)
    if y_true.size == 0 or y_true.min() == y_true.max():
        return float(default)
    fpr, tpr, thresholds = roc_curve(y_true, scores, drop_intermediate=False)
    valid = np.where(fpr <= max(0.0, float(max_fpr)))[0]
    if len(valid) == 0:
        return float(default)
    # 在同一 FPR 预算内取 TPR 最大的点；并列时取更高的阈值（更严格、更少误报）。
    best = valid[np.lexsort((-thresholds[valid], -tpr[valid]))[0]]
    thr = float(thresholds[best]) if best < len(thresholds) else float(default)
    if not np.isfinite(thr):
        thr = float(default)
    return float(min(max(thr, 1e-6), 1.0 - 1e-6))


def max_recall_at_fpr(y_true: np.ndarray, scores: np.ndarray, max_fpr: float) -> tuple[float, float]:
    """返回 ``(TPR, 阈值)``，只消耗一次 ROC 计算。"""
    y_true = np.asarray(y_true).astype(int)
    scores = np.asarray(scores, dtype=np.float64)
    if y_true.size == 0 or y_true.min() == y_true.max():
        return 0.0, 1.0
    fpr, tpr, thresholds = roc_curve(y_true, scores, drop_intermediate=False)
    return _tpr_at_fpr_curve(fpr, tpr, thresholds, max(0.0, float(max_fpr)))


def best_threshold(y_true: np.ndarray, scores: np.ndarray) -> float:
    """Youden J 统计量最大化选阈值（在验证集上用）。"""
    fpr, tpr, thresholds = roc_curve(y_true, scores, drop_intermediate=False)
    j = tpr - fpr
    idx = int(np.argmax(j))
    thr = thresholds[idx]
    if not np.isfinite(thr):
        thr = 1.0
    return float(min(max(thr, 1e-6), 1 - 1e-6))


def evaluate(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> EvalSummary:
    y_true = np.asarray(y_true).astype(int).ravel()
    scores = np.asarray(scores, dtype=np.float64).ravel()
    if y_true.shape != scores.shape:
        raise ValueError(f"y_true/scores 长度不一致: {y_true.shape} vs {scores.shape}")
    pred = scores >= threshold
    positive = y_true == 1
    tp = int(np.count_nonzero(pred & positive))
    fp = int(np.count_nonzero(pred & ~positive))
    fn = int(np.count_nonzero(~pred & positive))
    tn = int(len(y_true) - tp - fp - fn)
    positives = tp + fn
    negatives = fp + tn
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / positives if positives else 0.0
    f1 = 2.0 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    multiple_classes = positives > 0 and negatives > 0
    if multiple_classes:
        fpr, tpr, thresholds = roc_curve(y_true, scores, drop_intermediate=False)
        tpr_001, thr_001 = _tpr_at_fpr_curve(fpr, tpr, thresholds, 0.001)
        tpr_01, _ = _tpr_at_fpr_curve(fpr, tpr, thresholds, 0.01)
        auc = float(roc_auc_score(y_true, scores))
    else:
        tpr_001, thr_001, tpr_01, auc = 0.0, 1.0, 0.0, 0.5
    average_precision = float(average_precision_score(y_true, scores)) if positives else 0.0
    return EvalSummary(
        n=int(len(y_true)),
        positives=int(positives),
        negatives=int(negatives),
        threshold=float(threshold),
        accuracy=float((tp + tn) / max(1, len(y_true))),
        precision=float(precision),
        recall=float(recall),
        f1=float(f1),
        auc=auc,
        average_precision=average_precision,
        fpr=float(fp / max(1, fp + tn)),
        fnr=float(fn / max(1, fn + tp)),
        tn=tn, fp=fp, fn=fn, tp=tp,
        tpr_at_fpr_001=float(tpr_001),
        tpr_at_fpr_01=float(tpr_01),
        threshold_at_fpr_001=float(thr_001),
    )


def expected_calibration_error(y_true: np.ndarray, scores: np.ndarray, bins: int = 15) -> float:
    """加权 ECE：各概率桶 |预测均值 - 实际恶意率| 按样本数加权。"""
    curve = calibration_curve_data(y_true, scores, bins=bins)
    total = sum(curve["count"])
    if total <= 0:
        return 0.0
    return float(sum(abs(mp - fp) * count for mp, fp, count in
                     zip(curve["mean_pred"], curve["frac_pos"], curve["count"])) / total)


def brier_score(y_true: np.ndarray, scores: np.ndarray) -> float:
    """Brier 分数（越小越好）；与 ECE 一起用于检查概率是否可当置信度用。"""
    y_true = np.asarray(y_true, dtype=np.float64).ravel()
    scores = np.asarray(scores, dtype=np.float64).ravel()
    if y_true.size == 0:
        return 0.0
    return float(np.mean((scores - y_true) ** 2))


def bootstrap_metric_ci(
    y_true: np.ndarray,
    scores: np.ndarray,
    threshold: float,
    *,
    metric: str = "recall",
    n_boot: int = 200,
    seed: int = 0,
) -> dict[str, float]:
    """对固定阈值指标做配对 bootstrap 置信区间，避免小测试集上过度解读单点提升。"""
    y_true = np.asarray(y_true).astype(int).ravel()
    scores = np.asarray(scores, dtype=np.float64).ravel()
    if y_true.size == 0:
        return {"mean": 0.0, "low": 0.0, "high": 0.0}
    rng = np.random.default_rng(int(seed))
    n = len(y_true)
    values: list[float] = []
    boots = max(1, int(n_boot))
    for _ in range(boots):
        idx = rng.integers(0, n, size=n)
        yb = y_true[idx]
        pred = scores[idx] >= threshold
        tp = int(np.count_nonzero(pred & (yb == 1)))
        fp = int(np.count_nonzero(pred & (yb == 0)))
        fn = int(np.count_nonzero(~pred & (yb == 1)))
        tn = int(n - tp - fp - fn)
        if metric == "recall":
            value = tp / max(1, tp + fn) if (tp + fn) else 0.0
        elif metric == "precision":
            value = tp / max(1, tp + fp) if (tp + fp) else 0.0
        elif metric == "fpr":
            value = fp / max(1, fp + tn) if (fp + tn) else 0.0
        elif metric == "f1":
            pr = tp / max(1, tp + fp) if (tp + fp) else 0.0
            rc = tp / max(1, tp + fn) if (tp + fn) else 0.0
            value = 2 * pr * rc / (pr + rc) if (pr + rc) else 0.0
        elif metric == "accuracy":
            value = (tp + tn) / n
        else:
            raise ValueError(f"未知 metric: {metric}")
        values.append(float(value))
    arr = np.asarray(values, dtype=np.float64)
    return {"mean": float(arr.mean()), "low": float(np.quantile(arr, 0.025)),
            "high": float(np.quantile(arr, 0.975))}


def calibration_curve_data(y_true: np.ndarray, scores: np.ndarray, bins: int = 10) -> dict:
    """可靠性曲线数据：每个概率区间的预测均值 vs 实际恶意率。"""
    y_true = np.asarray(y_true).astype(int).ravel()
    scores = np.asarray(scores, dtype=np.float64).ravel()
    out = {"bin_center": [], "mean_pred": [], "frac_pos": [], "count": []}
    if y_true.size == 0:
        return out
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
    y_true = np.asarray(y_true).astype(int).ravel()
    scores = np.asarray(scores, dtype=np.float64).ravel()
    precision, recall, _ = precision_recall_curve(y_true, scores)
    return {"precision": precision.tolist(), "recall": recall.tolist()}
