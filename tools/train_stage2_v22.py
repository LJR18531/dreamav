"""Stage-2 级联纠错层 v22 重训 + 消融 + 测试集评估（HGB / fold 对齐 stacking）。

背景
----
旧 Stage-2（496 维 LightGBM，v5 语料 / 8337 条）在家族隔离测试集上被证伪：
F1 0.9468 vs 基座 0.9515、AUC -0.0071。本轮换 v22 **clean** 语料重新判定。

输入契约（全部只读）
--------------------
* ``data/corpus/manifest_v22_clean.csv``：23,741 行，11,305:12,436；
* ``data/cache/v10/v22_clean/features.npz``：23,734 行 × 1653 维 PE 特征（nostamp），
  标签与家族以缓存里的 ``y`` / ``families`` 为准；
* 评估集 ``data/cache/v10_eval/{live_heldout,live_oct_heldout,benign_13397,benign_4k}``
  ——**绝不进训练**；clean 语料与四个评估集的 SHA 交集实测为 0，本脚本仍保留
  防御性 SHA 排除；
* 基座：``data/models/tree_v22.txt`` 不存在，因此按任务规则用
  ``dreamav.models.tree.DEFAULT_PARAMS``、300 轮、不调参，在 clean 语料上
  现训 LightGBM；5 折 OOF 用于 stacking，全量重训用于测试集打分。

数据口径说明
------------
旧的 ``manifest_v22_train_1to11.csv`` / ``cache/v10/v22`` 已确认混入
live_heldout 1,015 条与 live_oct_heldout 141 条，**本脚本不再读取**；
此前基于污染 v22 的训练结果全部作废。本脚本默认只读 v22_clean。

协议
----
1. 5 折 **家族隔离**：恶意按整族分折（贪心均衡），良性只有一个 ``benign`` 家族，
   按随机均衡分折——与 ``split_indices_grouped`` 的良性处理一致；
2. 基座 5 折 OOF（每折在其余 4 折上训练 300 轮）→ 训练集每个样本一个 OOF 分数；
   另训一个全量基座用于测试集；
3. 纠错特征（旧脚本契约的可用部分）：
   * 基座派生 33 维：``dreamav.models.stage2.base_features``；
   * PE 可解释子集 325 维：``dreamav.models.stage2.pe_subset``；
   * 旧脚本的 138 维内容特征需要重新读原始字节，不在本轮给定输入里（评估集
     缓存也没有 locator），故本轮不启用；消融严格按任务要求只分
     “基座分数” vs “基座分数 + 手工/PE 特征”两组；
4. 纠错器 = sklearn ``HistGradientBoostingClassifier``（任务命名的 HGB）：
   每个外层折在其余 4 折上训练，内层再按家族隔离留 10% 做早停，预测外层折；
   CV 阈值用嵌套折选择（不用被评估折），测试阈值只在 OOF 上选；
5. 消融：``base_only``（33 维，对基座分数的单调重标定）vs
   ``base_plus_pe``（358 维）；两者共用同一套折、同一份 OOF 基座分数。

用法::

    .venv\\Scripts\\python.exe tools\\train_stage2_v22.py --smoke
    .venv\\Scripts\\python.exe tools\\train_stage2_v22.py

产物
----
* ``data/models/stage2_v22/corrector.joblib`` 主纠错器（base+PE）
* ``data/models/stage2_v22/corrector_base_only.joblib`` 消融对照
* ``data/models/stage2_v22/base_v22_lgbm.txt`` 全量基座（仅本实验）
* ``data/models/stage2_v22/{meta.json,metrics.json,oof.npz,train.log}``
* ``data/reports/stage2_v22.json``
* ``docs/STAGE2_V22.md``（人工撰写，数据来自 metrics.json）
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import joblib  # noqa: E402
import lightgbm as lgb  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier  # noqa: E402
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve  # noqa: E402

from dreamav.models.stage2 import (  # noqa: E402
    BASE_FEATURE_NAMES,
    PE_SUBSET_INDEX,
    PE_SUBSET_NAMES,
    base_features,
)
from dreamav.models.tree import DEFAULT_PARAMS  # noqa: E402

ROOT = PROJECT_ROOT
CORPUS = ROOT / "data" / "corpus"
DEFAULT_MANIFEST = CORPUS / "manifest_v22_clean.csv"
DEFAULT_CACHE = ROOT / "data" / "cache" / "v10" / "v22_clean"
EVAL_CACHE = ROOT / "data" / "cache" / "v10_eval"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
DOCS = ROOT / "docs"
OUT_DIR = MODELS / "stage2_v22"

N_FOLDS = 5
BASE_ROUNDS = 300
BASE_THRESHOLD = 0.75
SUSPICIOUS_THRESHOLD = 0.35
FOLD_SEED = 20261122
INNER_FOLD_SEED = 20261123
HGB_SEED = 20261122

# 与旧脚本同样“只在验证/OOF 上选阈值”的纪律；HGB 使用旧脚本的容量参数。
HGB_PARAMS: dict[str, Any] = {
    "loss": "log_loss",
    "learning_rate": 0.04,
    "max_leaf_nodes": 31,
    "min_samples_leaf": 30,
    "l2_regularization": 5.0,
    "max_bins": 255,
    "max_iter": 1000,
    "early_stopping": True,
    "n_iter_no_change": 40,
    "scoring": "loss",
    "random_state": HGB_SEED,
    "verbose": 0,
}

SUITE_NAMES = ("live_heldout", "live_oct_heldout", "benign_13397", "benign_4k")


# ------------------------------------------------------------------ 基础工具
class Tee:
    def __init__(self, *streams):
        self.streams = streams

    def write(self, text: str) -> int:
        for stream in self.streams:
            try:
                stream.write(text)
                stream.flush()
            except Exception:  # noqa: BLE001
                pass
        return len(text)

    def flush(self) -> None:
        for stream in self.streams:
            try:
                stream.flush()
            except Exception:  # noqa: BLE001
                pass


def setup_logger(log_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handle = log_path.open("w", encoding="utf-8")
    sys.stdout = Tee(sys.stdout, handle)  # type: ignore[assignment]
    sys.stderr = Tee(sys.stderr, handle)  # type: ignore[assignment]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_npz(path: Path) -> dict[str, np.ndarray]:
    z = np.load(path, allow_pickle=False)
    return {k: z[k] for k in z.files}


def jsonable(obj: Any) -> Any:
    """递归把 numpy 类型转成标准 JSON 类型。"""
    if isinstance(obj, dict):
        return {str(k): jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [jsonable(v) for v in obj]
    if isinstance(obj, (np.bool_,)):
        return bool(obj)
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating,)):
        value = float(obj)
        return value if np.isfinite(value) else None
    if isinstance(obj, np.ndarray):
        return jsonable(obj.tolist())
    return obj


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(jsonable(data), indent=2, ensure_ascii=False), encoding="utf-8"
    )


def load_manifest(path: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    with path.open("r", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            out[str(row["sha256"]).lower()] = {
                "label": int(row["label"]),
                "family": str(row.get("family", "")),
                "locator": str(row.get("locator", "")),
            }
    return out


# ------------------------------------------------------------------ 指标
def set_metrics(y: np.ndarray, scores: np.ndarray, threshold: float) -> dict[str, Any]:
    """单组指标；单类集合的 AUC/F1/TPR@FPR 置 None，避免伪造 0.5/0。"""
    y = np.asarray(y).astype(int)
    scores = np.asarray(scores, dtype=np.float64)
    pred = (scores >= threshold).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    n = int(len(y))
    positives = int(y.sum())
    negatives = n - positives
    both = positives > 0 and negatives > 0

    def _auc() -> float | None:
        if not both:
            return None
        value = float(roc_auc_score(y, scores))
        return value if np.isfinite(value) else None

    def _tpr_at_fpr(target: float) -> float | None:
        if not both:
            return None
        fpr, tpr, _ = roc_curve(y, scores)
        valid = np.flatnonzero(fpr <= target)
        if len(valid) == 0:
            return 0.0
        return float(tpr[valid[-1]])

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / positives if positives else None
    f1 = (2.0 * tp / (2 * tp + fp + fn)) if both and (2 * tp + fp + fn) else None
    return {
        "n": n,
        "positives": positives,
        "negatives": negatives,
        "threshold": float(threshold),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision if both else None,
        "recall": recall,
        "f1": f1,
        "fpr": (fp / negatives) if negatives else None,
        "fnr": (fn / positives) if positives else None,
        "accuracy": (tp + tn) / n if n else None,
        "auc": _auc(),
        "average_precision": (
            float(average_precision_score(y, scores)) if positives and both else None
        ),
        "tpr_at_fpr_001": _tpr_at_fpr(0.001),
        "tpr_at_fpr_01": _tpr_at_fpr(0.01),
    }


def choose_f1_threshold(y: np.ndarray, probs: np.ndarray) -> float:
    """在给定分数上按 F1 选阈值（>= 语义，正确处理并列分数）。"""
    y = np.asarray(y).astype(int)
    probs = np.asarray(probs, dtype=np.float64)
    positives = int(y.sum())
    if positives == 0 or positives == len(y):
        return 0.5
    order = np.argsort(-probs, kind="mergesort")
    sorted_probs = probs[order]
    sorted_y = y[order]
    tp_cum = np.cumsum(sorted_y == 1)
    fp_cum = np.cumsum(sorted_y == 0)
    last = np.r_[np.flatnonzero(sorted_probs[1:] != sorted_probs[:-1]), len(sorted_probs) - 1]
    tp = tp_cum[last].astype(np.float64)
    fp = fp_cum[last].astype(np.float64)
    fn = positives - tp
    denom = 2.0 * tp + fp + fn
    with np.errstate(divide="ignore", invalid="ignore"):
        f1 = np.where(denom > 0, 2.0 * tp / denom, 0.0)
    best = int(np.argmax(f1))
    return float(sorted_probs[last[best]])


def choose_matched_fp_threshold(
    y: np.ndarray,
    probs: np.ndarray,
    base_probs: np.ndarray,
    base_threshold: float = BASE_THRESHOLD,
) -> tuple[float, dict[str, Any]]:
    """在 OOF 上选一个“误报数不超过基座”的纠错器阈值，尽量保召回。

    按唯一分数从高到低累计，保证并列分数要么全进要么全不进；
    若没有任何阈值能同时满足 FP 上限，回退到 1.0（全判良性）。
    """
    y = np.asarray(y).astype(int)
    probs = np.asarray(probs, dtype=np.float64)
    base_probs = np.asarray(base_probs, dtype=np.float64)
    base_fp = int(((base_probs >= base_threshold) & (y == 0)).sum())
    positives = int(y.sum())
    order = np.argsort(-probs, kind="mergesort")
    sp = probs[order]
    sy = y[order]
    last = np.r_[np.flatnonzero(sp[1:] != sp[:-1]), len(sp) - 1]
    tp_cum = np.cumsum(sy == 1)[last]
    fp_cum = np.cumsum(sy == 0)[last]
    recall_cum = tp_cum.astype(np.float64) / max(1, positives)
    ok = fp_cum <= base_fp
    if not ok.any():
        return 1.0, {"base_val_fp": base_fp, "stage2_val_fp": 0, "stage2_val_recall": 0.0}
    # 先按召回最大，再按阈值更高（更保守）打破并列
    score = np.where(ok, recall_cum, -1.0)
    best_recall = float(score.max())
    candidates = np.flatnonzero(score >= best_recall - 1e-12)
    best = int(candidates[0])
    return float(sp[last[best]]), {
        "base_val_fp": base_fp,
        "stage2_val_fp": int(fp_cum[best]),
        "stage2_val_recall": float(recall_cum[best]),
    }


def nested_cv_metrics(
    y: np.ndarray, probs: np.ndarray, folds: np.ndarray
) -> dict[str, Any]:
    """嵌套折 CV：阈值只用其它折选，被评估折不参与选择。"""
    y = np.asarray(y).astype(int)
    probs = np.asarray(probs, dtype=np.float64)
    folds = np.asarray(folds).astype(int)
    tp = fp = fn = 0
    fold_f1: list[float] = []
    fold_recall_fpr1: list[float] = []
    fold_thresholds: list[float] = []
    for k in range(N_FOLDS):
        train_mask = folds != k
        test_mask = folds == k
        thr = choose_f1_threshold(y[train_mask], probs[train_mask])
        pred = probs[test_mask] >= thr
        yt = y[test_mask]
        ftp = int(((pred == 1) & (yt == 1)).sum())
        ffp = int(((pred == 1) & (yt == 0)).sum())
        ffn = int(((pred == 0) & (yt == 1)).sum())
        tp += ftp
        fp += ffp
        fn += ffn
        denom = 2 * ftp + ffp + ffn
        fold_f1.append((2.0 * ftp / denom) if denom else 0.0)
        fold_thresholds.append(thr)
        neg = probs[train_mask & (y == 0)]
        pos = probs[test_mask & (y == 1)]
        if len(neg) and len(pos):
            fpr1_thr = float(np.quantile(neg, 0.99, method="higher"))
            fold_recall_fpr1.append(float((pos >= fpr1_thr).mean()))
    pooled_f1 = (2.0 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) else None
    return {
        "pooled_f1": pooled_f1,
        "mean_fold_f1": float(np.mean(fold_f1)) if fold_f1 else None,
        "fold_f1": fold_f1,
        "fold_thresholds": fold_thresholds,
        "mean_recall_at_fpr1": (
            float(np.mean(fold_recall_fpr1)) if fold_recall_fpr1 else None
        ),
        "fold_recall_at_fpr1": fold_recall_fpr1,
        "tp": tp,
        "fp": fp,
        "fn": fn,
    }


# ------------------------------------------------------------------ 切分
def make_grouped_folds(
    y: np.ndarray,
    families: np.ndarray,
    k: int,
    seed: int,
) -> tuple[np.ndarray, dict[str, Any]]:
    """家族隔离 K 折：恶意整族贪心均衡，良性单族随机均衡。

    与 ``split_indices_grouped`` 的良性处理保持一致：良性只有一个 family，
    若整族进一折会让某折几乎全是良性；因此按样本随机分折。
    """
    y = np.asarray(y).astype(int)
    families = np.asarray(families)
    rng = np.random.default_rng(seed)
    fold = np.full(len(y), -1, dtype=int)
    counts = np.zeros(k, dtype=np.int64)

    mal_idx = np.flatnonzero(y == 1)
    mal_fams = families[mal_idx]
    uniq = sorted(set(map(str, mal_fams)))
    sizes = {f: int((mal_fams == f).sum()) for f in uniq}
    order = sorted(uniq, key=lambda f: (-sizes[f], f))
    for fam in order:
        idx = mal_idx[mal_fams == fam]
        j = int(np.argmin(counts))
        fold[idx] = j
        counts[j] += len(idx)

    neg_idx = np.flatnonzero(y == 0)
    rng.shuffle(neg_idx)
    for idx in neg_idx:
        j = int(np.argmin(counts))
        fold[idx] = j
        counts[j] += 1

    if (fold < 0).any():
        raise RuntimeError("存在未分配折的样本")
    stats = {
        "fold_sizes": [int((fold == j).sum()) for j in range(k)],
        "fold_malicious": [int((y[fold == j] == 1).sum()) for j in range(k)],
        "fold_benign": [int((y[fold == j] == 0).sum()) for j in range(k)],
        "n_malicious_families": len(uniq),
    }
    return fold, stats


# ------------------------------------------------------------------ 特征
def base_feature_matrix(scores: np.ndarray) -> np.ndarray:
    """按旧脚本 ``base_features`` 契约把基座分数变成 33 维。

    本轮只有一个基座树：tree=fused=score，cnn 缺失（与旧脚本缺引擎时一致），
    因此 ``base/cnn_missing=1``。33 维都是分数的单调变换，只用于重标定对照。
    """
    rows = [
        base_features({"tree": float(s), "cnn": None, "fused": float(s)})
        for s in np.asarray(scores, dtype=np.float64)
    ]
    mat = np.stack(rows).astype(np.float32)
    if mat.shape != (len(rows), len(BASE_FEATURE_NAMES)):
        raise RuntimeError(f"基座特征维度异常 {mat.shape}")
    return mat


def pe_subset_matrix(X: np.ndarray) -> np.ndarray:
    arr = np.asarray(X, dtype=np.float32)
    if arr.shape[1] != 1653:
        raise ValueError(f"PE 特征维度 {arr.shape[1]} != 1653")
    return arr[:, PE_SUBSET_INDEX].copy()


# ------------------------------------------------------------------ 数据
def load_training_data(
    manifest_path: Path, cache_dir: Path, limit: int = 0
) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    train = load_npz(cache_dir / "features.npz")
    X = np.asarray(train["X"], dtype=np.float32)
    y = np.asarray(train["y"], dtype=np.int8)
    sha = np.asarray([str(s).lower() for s in train["sha"]])
    families = np.asarray([str(s) for s in train["families"]])
    ok = np.asarray(train["ok"], dtype=bool)
    if X.shape[1] != 1653:
        raise ValueError(f"clean 特征维度 {X.shape[1]} != 1653")
    if not (len(X) == len(y) == len(sha) == len(families)):
        raise RuntimeError("v22 缓存行数不一致")

    eval_sets: dict[str, dict[str, Any]] = {}
    eval_union: set[str] = set()
    for name in SUITE_NAMES:
        z = load_npz(EVAL_CACHE / name / "features.npz")
        Xe = np.asarray(z["X"], dtype=np.float32)
        ye = np.asarray(z["y"], dtype=np.int8)
        shae = np.asarray([str(s).lower() for s in z["sha"]])
        if Xe.shape[1] != 1653:
            raise ValueError(f"{name} 特征维度 {Xe.shape[1]} != 1653")
        eval_sets[name] = {"X": Xe, "y": ye, "sha": shae}
        eval_union |= set(map(str, shae))

    keep = np.asarray([s not in eval_union for s in sha], dtype=bool)
    excluded = int((~keep).sum())
    X, y, sha, families, ok = X[keep], y[keep], sha[keep], families[keep], ok[keep]
    if limit and len(y) > limit:
        # 冒烟/限流：分层抽样，避免按文件顺序只拿到单一类别
        rng = np.random.default_rng(20261122)
        take_pos = min(int(y.sum()), max(1, limit // 2))
        take_neg = min(int((y == 0).sum()), max(1, limit - take_pos))
        pos_idx = rng.choice(np.flatnonzero(y == 1), size=take_pos, replace=False)
        neg_idx = rng.choice(np.flatnonzero(y == 0), size=take_neg, replace=False)
        pick = np.sort(np.concatenate([pos_idx, neg_idx]))
        X, y, sha, families, ok = X[pick], y[pick], sha[pick], families[pick], ok[pick]

    # 清单与缓存一致性检查（标签/家族）——发现不一致立即报，不静默改标签
    mismatch_label = mismatch_family = missing_manifest = 0
    for i, s in enumerate(sha):
        row = manifest.get(str(s))
        if row is None:
            missing_manifest += 1
            continue
        if int(row["label"]) != int(y[i]):
            mismatch_label += 1
        if str(row["family"]) != str(families[i]):
            mismatch_family += 1
    cache_shas = set(map(str, train["sha"]))
    manifest_missing = len(set(manifest) - cache_shas)
    families_by_sha = {
        str(s): str(manifest[str(s)]["family"])
        for s in eval_union
        if str(s) in manifest
    }
    # clean manifest 已排除评估集；评估样本的家族从 live_* 原始清单补齐，
    # 仅用于“家族层面是否仍有重叠”的泄漏检查，不参与训练。
    for extra_name in ("manifest_live_heldout.csv", "manifest_live_oct_heldout.csv"):
        extra = CORPUS / extra_name
        if not extra.exists():
            continue
        with extra.open("r", newline="", encoding="utf-8", errors="replace") as fh:
            for row in csv.DictReader(fh):
                families_by_sha.setdefault(
                    str(row["sha256"]).lower(), str(row.get("family", ""))
                )
    return {
        "X": X,
        "y": y,
        "sha": sha,
        "families": families,
        "ok": ok,
        "eval_sets": eval_sets,
        "eval_union": eval_union,
        "families_by_sha": families_by_sha,
        "excluded_eval_samples": excluded,
        "manifest_rows": len(manifest),
        "manifest_missing_from_cache": manifest_missing,
        "cache_rows_full": len(cache_shas),
        "mismatch_label": mismatch_label,
        "mismatch_family": mismatch_family,
        "missing_manifest_in_cache": missing_manifest,
    }


def filter_benign_hn(eval_sets: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """从 benign_13397 里筛出 manifest_benign_hn_eval.csv 的 6,775 条纯白。"""
    hn: set[str] = set()
    path = CORPUS / "manifest_benign_hn_eval.csv"
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            hn.add(str(row["sha256"]).lower())
    z = eval_sets["benign_13397"]
    mask = np.asarray([str(s) in hn for s in z["sha"]], dtype=bool)
    return {
        "X": z["X"][mask],
        "y": z["y"][mask],
        "sha": z["sha"][mask],
        "source": "benign_13397 ∩ manifest_benign_hn_eval.csv",
    }


# ------------------------------------------------------------------ 主流程
def main() -> int:
    parser = argparse.ArgumentParser(description="Stage-2 v22-clean 重训与评估（HGB + fold 对齐 stacking）")
    parser.add_argument("--smoke", action="store_true", help="冒烟：分层取 4,000 条，输出到 _smoke 目录")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--cache", default=str(DEFAULT_CACHE))
    parser.add_argument("--out-dir", default="")
    parser.add_argument("--skip-test", action="store_true")
    args = parser.parse_args()

    out_dir = Path(args.out_dir) if args.out_dir else OUT_DIR
    if args.smoke:
        out_dir = MODELS / "stage2_v22_smoke"
    out_dir.mkdir(parents=True, exist_ok=True)
    setup_logger(out_dir / "train.log")
    started = time.perf_counter()
    started_at = time.strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 82)
    print(f"[stage2-v22] 开始 {started_at}")
    print(f"[stage2-v22] 输出目录 {out_dir}")
    print(f"[stage2-v22] 清单 {args.manifest}")
    print(f"[stage2-v22] 特征 {args.cache}")

    limit = 4000 if args.smoke else args.limit
    manifest_path = Path(args.manifest)
    cache_dir = Path(args.cache)
    data = load_training_data(manifest_path, cache_dir, limit=limit)
    X, y, sha, families = data["X"], data["y"], data["sha"], data["families"]
    n = len(y)
    n_pos, n_neg = int(y.sum()), int(len(y) - y.sum())
    print(
        f"[data] 训练样本 {n}（恶意 {n_pos} / 良性 {n_neg}）；"
        f"按 SHA 排除评估集 {data['excluded_eval_samples']} 条"
    )
    print(
        f"[data] v22 清单 {data['manifest_rows']} 行；缓存 {data['cache_rows_full']} 行；"
        f"清单缺缓存 {data['manifest_missing_from_cache']} 行；标签/家族不一致 "
        f"{data['mismatch_label']}/{data['mismatch_family']}"
    )
    print(f"[data] PE 解析失败 ok=False {int((~data['ok']).sum())} 条（保留，与基座训练口径一致）")
    if n < 1000:
        raise RuntimeError("样本太少，拒绝训练")

    # ---- 折 ----
    folds, fold_stats = make_grouped_folds(y, families, N_FOLDS, FOLD_SEED)
    print(
        "[folds] 家族隔离 5 折："
        + " | ".join(
            f"F{j} n={fold_stats['fold_sizes'][j]} mal={fold_stats['fold_malicious'][j]}"
            for j in range(N_FOLDS)
        )
    )
    print(
        f"[folds] 恶意家族 {fold_stats['n_malicious_families']} 个整族分配；"
        f"良性 {n_neg} 条随机均衡（单 family='benign'，按 split_indices_grouped 惯例）"
    )

    # ---- 基座 5 折 OOF + 全量 ----
    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=8, verbose=-1, seed=20261114)
    print(f"[base] LightGBM {BASE_ROUNDS} 轮，DEFAULT_PARAMS，不调参；5 折 OOF + 全量重训")
    oof_base = np.zeros(n, dtype=np.float64)
    base_fold_models: list[lgb.Booster] = []
    base_best_iters: list[int] = []
    for k in range(N_FOLDS):
        train_mask = folds != k
        valid_mask = folds == k
        t0 = time.perf_counter()
        train_set = lgb.Dataset(X[train_mask], label=y[train_mask], free_raw_data=False)
        booster = lgb.train(params, train_set, num_boost_round=BASE_ROUNDS)
        oof_base[valid_mask] = booster.predict(X[valid_mask])
        base_fold_models.append(booster)
        base_best_iters.append(BASE_ROUNDS)
        print(
            f"  [base] fold {k}: train={int(train_mask.sum())} valid={int(valid_mask.sum())} "
            f"OOF AUC={_auc_text(y[valid_mask], oof_base[valid_mask])} "
            f"({time.perf_counter() - t0:.1f}s)"
        )
    base_oof_auc = float(roc_auc_score(y, oof_base))
    print(f"[base] OOF AUC={base_oof_auc:.6f}")

    t0 = time.perf_counter()
    full_set = lgb.Dataset(X, label=y, free_raw_data=False)
    base_full = lgb.train(params, full_set, num_boost_round=BASE_ROUNDS)
    base_full_path = out_dir / "base_v22_lgbm.txt"
    base_full.save_model(str(base_full_path))
    base_train_seconds = time.perf_counter() - t0
    print(f"[base] 全量基座训练完成 {base_train_seconds:.1f}s -> {base_full_path.name}")

    # ---- 特征 ----
    base_oof_feat = base_feature_matrix(oof_base)
    pe_train = pe_subset_matrix(X)
    X_base_only = base_oof_feat
    X_base_plus_pe = np.concatenate([base_oof_feat, pe_train], axis=1)
    print(
        f"[features] base_only={X_base_only.shape} base_plus_pe={X_base_plus_pe.shape} "
        f"（旧脚本 496 维里的 33+325；138 维内容特征本轮输入不含原始字节，未启用）"
    )

    # ---- 纠错器：外层折 + 内层早停 ----
    arms = {
        "base_only": X_base_only,
        "base_plus_pe": X_base_plus_pe,
    }
    arm_models: dict[str, list[HistGradientBoostingClassifier]] = {}
    arm_best_iters: dict[str, list[int]] = {}
    arm_oof: dict[str, np.ndarray] = {}
    arm_final: dict[str, HistGradientBoostingClassifier] = {}

    for arm, Xa in arms.items():
        print(f"\n[stage2] 训练 {arm}（{Xa.shape[1]} 维，HGB）")
        oof = np.zeros(n, dtype=np.float64)
        models: list[HistGradientBoostingClassifier] = []
        best_iters: list[int] = []
        for k in range(N_FOLDS):
            train_idx = np.flatnonzero(folds != k)
            valid_idx = np.flatnonzero(folds == k)
            inner_fold, _ = make_grouped_folds(
                y[train_idx], families[train_idx], 10, INNER_FOLD_SEED + k
            )
            inner_val = inner_fold == 0
            inner_fit = inner_fold != 0
            if inner_val.sum() == 0 or int(y[train_idx][inner_val].sum()) == 0:
                inner_val[:] = False
                inner_val[: max(1, len(inner_val) // 10)] = True
                inner_fit = ~inner_val
            fit_pos = train_idx[inner_fit]
            val_pos = train_idx[inner_val]
            t0 = time.perf_counter()
            model = HistGradientBoostingClassifier(**HGB_PARAMS)
            model.fit(
                Xa[fit_pos],
                y[fit_pos],
                X_val=Xa[val_pos],
                y_val=y[val_pos],
            )
            best_iter = int(getattr(model, "n_iter_", 0))
            best_iters.append(best_iter)
            oof[valid_idx] = model.predict_proba(Xa[valid_idx])[:, 1]
            models.append(model)
            print(
                f"  [{arm}] fold {k}: fit={len(fit_pos)} inner_val={len(val_pos)} "
                f"best_iter={best_iter} "
                f"fold AUC={_auc_text(y[valid_idx], oof[valid_idx])} "
                f"({time.perf_counter() - t0:.1f}s)"
            )
        arm_models[arm] = models
        arm_best_iters[arm] = best_iters
        arm_oof[arm] = oof
        print(f"[stage2] {arm} OOF AUC={roc_auc_score(y, oof):.6f}")

        # 全量重训：用各折 best_iter 的中位数（不再早停，避免再切掉训练数据）
        final_iters = max(1, int(round(float(np.median(best_iters)))))
        print(f"[stage2] {arm} 全量重训 max_iter={final_iters}（5 折 best_iter 中位数）")
        t0 = time.perf_counter()
        final_model = HistGradientBoostingClassifier(
            **{**HGB_PARAMS, "early_stopping": False, "max_iter": final_iters}
        )
        final_model.fit(Xa, y)
        arm_final[arm] = final_model
        print(f"[stage2] {arm} 全量完成 {time.perf_counter() - t0:.1f}s")

    # ---- 阈值（只在 OOF 上选）----
    base_oof_f1_thr = choose_f1_threshold(y, oof_base)
    thresholds: dict[str, Any] = {
        "base_production": BASE_THRESHOLD,
        "suspicious": SUSPICIOUS_THRESHOLD,
        "base_oof_f1": base_oof_f1_thr,
    }
    for arm in arms:
        oof = arm_oof[arm]
        f1_thr = choose_f1_threshold(y, oof)
        matched_thr, matched_info = choose_matched_fp_threshold(
            y, oof, oof_base, BASE_THRESHOLD
        )
        thresholds[arm] = {
            "oof_f1": f1_thr,
            "matched_fp_vs_base075": matched_thr,
            "matched_info": matched_info,
        }
    print("\n[thresholds] " + json.dumps(jsonable(thresholds), ensure_ascii=False))

    # ---- CV 指标 ----
    cv: dict[str, Any] = {
        "base": {
            "oof_auc": base_oof_auc,
            "at_production_075": set_metrics(y, oof_base, BASE_THRESHOLD),
            "at_oof_f1": set_metrics(y, oof_base, base_oof_f1_thr),
            "nested": nested_cv_metrics(y, oof_base, folds),
        },
        "base_only": {
            "oof_auc": float(roc_auc_score(y, arm_oof["base_only"])),
            "at_oof_f1": set_metrics(
                y, arm_oof["base_only"], thresholds["base_only"]["oof_f1"]
            ),
            "at_matched_fp": set_metrics(
                y, arm_oof["base_only"], thresholds["base_only"]["matched_fp_vs_base075"]
            ),
            "nested": nested_cv_metrics(y, arm_oof["base_only"], folds),
        },
        "base_plus_pe": {
            "oof_auc": float(roc_auc_score(y, arm_oof["base_plus_pe"])),
            "at_oof_f1": set_metrics(
                y, arm_oof["base_plus_pe"], thresholds["base_plus_pe"]["oof_f1"]
            ),
            "at_matched_fp": set_metrics(
                y, arm_oof["base_plus_pe"], thresholds["base_plus_pe"]["matched_fp_vs_base075"]
            ),
            "nested": nested_cv_metrics(y, arm_oof["base_plus_pe"], folds),
        },
        "folds": fold_stats,
        "base_best_iters": base_best_iters,
        "stage2_best_iters": arm_best_iters,
    }
    cv["delta"] = {}
    for arm in arms:
        b = cv["base"]["at_oof_f1"]
        a = cv[arm]["at_oof_f1"]
        cv["delta"][arm] = {
            "auc": (cv[arm]["oof_auc"] - cv["base"]["oof_auc"]),
            "f1_at_oof_f1": _delta(a["f1"], b["f1"]),
            "recall_at_oof_f1": _delta(a["recall"], b["recall"]),
            "fp_at_oof_f1": int(a["fp"] - b["fp"]),
            "fn_at_oof_f1": int(a["fn"] - b["fn"]),
            "nested_f1": _delta(
                cv[arm]["nested"]["pooled_f1"], cv["base"]["nested"]["pooled_f1"]
            ),
            "nested_recall_at_fpr1": _delta(
                cv[arm]["nested"]["mean_recall_at_fpr1"],
                cv["base"]["nested"]["mean_recall_at_fpr1"],
            ),
        }

    print("\n[CV] 基座 OOF: " + _brief(cv["base"]["at_oof_f1"]))
    for arm in arms:
        print(f"[CV] {arm}: " + _brief(cv[arm]["at_oof_f1"]))

    # ---- 测试集 ----
    test: dict[str, Any] | None = None
    if not args.skip_test:
        test = evaluate_test_sets(
            data=data,
            base_full=base_full,
            arm_final=arm_final,
            thresholds=thresholds,
            y_train=y,
            families_train=families,
        )
        print("\n[test] 汇总：")
        for set_name in ("combined_specified", "combined_unique"):
            block = test[set_name]
            for method in (
                "base_at_075",
                "base_at_oof_f1",
                "base_only_at_oof_f1",
                "base_plus_pe_at_oof_f1",
                "base_only_at_matched_fp",
                "base_plus_pe_at_matched_fp",
            ):
                print(f"  {set_name}/{method}: " + _brief(block[method]))

    # ---- 保存模型 ----
    corrector_payload = {
        "version": "stage2-v22",
        "arm": "base_plus_pe",
        "model": arm_final["base_plus_pe"],
        "feature_names": list(BASE_FEATURE_NAMES) + list(PE_SUBSET_NAMES),
        "feature_dim": int(X_base_plus_pe.shape[1]),
        "threshold": thresholds["base_plus_pe"]["oof_f1"],
        "threshold_matched_fp": thresholds["base_plus_pe"]["matched_fp_vs_base075"],
        "base_threshold": BASE_THRESHOLD,
        "base_model": str(base_full_path),
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    joblib.dump(corrector_payload, out_dir / "corrector.joblib")
    joblib.dump(
        {
            **corrector_payload,
            "arm": "base_only",
            "model": arm_final["base_only"],
            "feature_names": list(BASE_FEATURE_NAMES),
            "feature_dim": int(X_base_only.shape[1]),
            "threshold": thresholds["base_only"]["oof_f1"],
            "threshold_matched_fp": thresholds["base_only"]["matched_fp_vs_base075"],
        },
        out_dir / "corrector_base_only.joblib",
    )
    print(f"\n[save] corrector.joblib / corrector_base_only.joblib -> {out_dir}")

    # ---- 元数据 ----
    meta = {
        "version": "stage2-v22",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "purpose": "在新语料 v22 上重训 Stage-2 级联纠错层并做 base-only vs base+PE 消融",
        "feature_contract": {
            "source": "dreamav.models.stage2.base_features + pe_subset",
            "base_features": list(BASE_FEATURE_NAMES),
            "pe_features": list(PE_SUBSET_NAMES),
            "base_dim": len(BASE_FEATURE_NAMES),
            "pe_dim": len(PE_SUBSET_NAMES),
            "total_dim": int(X_base_plus_pe.shape[1]),
            "content_features_used": False,
            "content_features_reason": (
                "旧脚本 138 维内容特征需要读原始字节；本轮给定输入只有 1653 维 PE 缓存，"
                "且评估集缓存没有 locator，无法在不让评估集进训练的前提下重抽；"
                "任务要求的消融是“基座分数 vs 基座分数+手工/PE 特征”，故只启用 PE 子集。"
            ),
        },
        "model": {
            "type": "sklearn.ensemble.HistGradientBoostingClassifier",
            "params": HGB_PARAMS,
            "final_iters": {arm: int(arm_final[arm].n_iter_) for arm in arms},
            "thresholds": thresholds,
        },
        "base": {
            "type": "LightGBM",
            "params": params,
            "num_boost_round": BASE_ROUNDS,
            "tuned": False,
            "source": "trained_in_this_run",
            "reason": "data/models/tree_v22.txt 不存在；按任务规则用 DEFAULT_PARAMS/300 轮现训",
            "fold_oof_auc": base_oof_auc,
            "full_model": str(base_full_path),
            "full_model_sha256": sha256_file(base_full_path),
            "train_seconds_full": round(base_train_seconds, 1),
        },
        "data": {
            "manifest": str(manifest_path),
            "manifest_rows": data["manifest_rows"],
            "manifest_sha256": sha256_file(manifest_path),
            "cache": str(cache_dir / "features.npz"),
            "cache_sha256": sha256_file(cache_dir / "features.npz"),
            "cache_rows": data["cache_rows_full"],
            "cache_dim": 1653,
            "feature_note": "nostamp 变体：general/timestamp_raw 等时间戳列已在缓存中归零",
            "train_rows": n,
            "train_malicious": n_pos,
            "train_benign": n_neg,
            "excluded_eval_samples": data["excluded_eval_samples"],
            "excluded_eval_note": (
                "clean 语料与四个评估集的 SHA 交集实测为 0；脚本仍保留防御性剔除，"
                "结果 excluded_eval_samples=0 即未删任何训练样本。"
            ),
            "corpus_provenance": (
                "v22_clean：由 lead 重新构建，排除了污染批里的 live_heldout 1,015 条与 "
                "live_oct_heldout 141 条；旧的 manifest_v22_train_1to11 / cache/v10/v22 "
                "已确认污染，本实验不读取，其历史结果作废。"
            ),
            "pe_parse_failed_rows": int((~data["ok"]).sum()),
        },
        "split": {
            "n_folds": N_FOLDS,
            "seed": FOLD_SEED,
            "family_isolated_malicious": True,
            "benign_random_balanced": True,
            "folds": fold_stats,
            "per_fold_counts": [
                {
                    "fold": k,
                    "n": int((folds == k).sum()),
                    "malicious": int((y[folds == k] == 1).sum()),
                }
                for k in range(N_FOLDS)
            ],
        },
        "leakage_check": test["leakage_check"] if test else None,
        "runtime_seconds": round(time.perf_counter() - started, 1),
    }
    write_json(out_dir / "meta.json", meta)

    metrics = {
        "version": "stage2-v22",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "data": meta["data"],
        "thresholds": thresholds,
        "cv": cv,
        "test": test,
        "verdict_rule": {
            "note": (
                "结论写在 docs/STAGE2_V22.md；判定以 CV（家族隔离、未见家族）AUC/F1 与"
                " test（外部 held-out）AUC/F1/recall@FPR1 为准，不以单点阈值涨跌代替。"
            )
        },
    }
    write_json(out_dir / "metrics.json", metrics)
    np.savez_compressed(
        out_dir / "oof.npz",
        sha=sha,
        y=y,
        family=families,
        fold=folds,
        base_oof=oof_base,
        base_only_oof=arm_oof["base_only"],
        base_plus_pe_oof=arm_oof["base_plus_pe"],
    )
    report = {
        "experiment": "stage2_v22",
        "generated_at": metrics["generated_at"],
        "runtime_seconds": meta["runtime_seconds"],
        "meta": meta,
        "cv": cv,
        "test": test,
    }
    write_json(REPORTS / "stage2_v22.json", report)
    print(f"[save] meta.json / metrics.json / oof.npz；报告 {REPORTS / 'stage2_v22.json'}")
    print(f"[done] 总耗时 {meta['runtime_seconds']}s")
    print("=" * 82)
    return 0


def _delta(a: float | None, b: float | None) -> float | None:
    if a is None or b is None:
        return None
    return float(a - b)


def _auc_text(y: np.ndarray, scores: np.ndarray) -> str:
    value = set_metrics(y, scores, 0.5)["auc"]
    return "None" if value is None else f"{value:.5f}"


def _brief(d: dict[str, Any]) -> str:
    def fmt(key: str, spec: str = ".5f") -> str:
        value = d.get(key)
        return "None" if value is None else format(value, spec)

    return (
        f"thr={fmt('threshold', '.4f')} AUC={fmt('auc')} F1={fmt('f1', '.4f')} "
        f"recall={fmt('recall', '.4f')} prec={fmt('precision', '.4f')} "
        f"FP={d.get('fp')} FN={d.get('fn')} FPR={fmt('fpr', '.4f')} "
        f"TPR@FPR1%={fmt('tpr_at_fpr_01', '.4f')}"
    )


# ------------------------------------------------------------------ 测试集评估
def evaluate_test_sets(
    *,
    data: dict[str, Any],
    base_full: lgb.Booster,
    arm_final: dict[str, HistGradientBoostingClassifier],
    thresholds: dict[str, Any],
    y_train: np.ndarray,
    families_train: np.ndarray,
) -> dict[str, Any]:
    eval_sets = data["eval_sets"]
    suites: dict[str, dict[str, Any]] = {
        "live_heldout": eval_sets["live_heldout"],
        "live_oct_heldout": eval_sets["live_oct_heldout"],
        "benign_hn": filter_benign_hn(eval_sets),
        "benign_4k": eval_sets["benign_4k"],
    }

    def score_all(X: np.ndarray) -> dict[str, np.ndarray]:
        base_s = np.asarray(base_full.predict(X), dtype=np.float64)
        base_feat = base_feature_matrix(base_s)
        pe = pe_subset_matrix(X)
        out = {"base": base_s}
        out["base_only"] = np.asarray(
            arm_final["base_only"].predict_proba(base_feat)[:, 1], dtype=np.float64
        )
        out["base_plus_pe"] = np.asarray(
            arm_final["base_plus_pe"].predict_proba(
                np.concatenate([base_feat, pe], axis=1)
            )[:, 1],
            dtype=np.float64,
        )
        return out

    scored: dict[str, dict[str, Any]] = {}
    for name, suite in suites.items():
        scores = score_all(suite["X"])
        scored[name] = {"y": suite["y"], "sha": suite["sha"], **scores}
        print(
            f"[test] {name}: n={len(suite['y'])} mal={int(np.asarray(suite['y']).sum())} "
            f"base_auc={set_metrics(suite['y'], scores['base'], 0.5)['auc']}"
        )

    def assemble(names: Iterable[str], dedupe: bool = False) -> dict[str, np.ndarray]:
        ys, bases, bos, bps, shas = [], [], [], [], []
        seen: set[str] = set()
        for name in names:
            block = scored[name]
            for i in range(len(block["y"])):
                s = str(block["sha"][i])
                if dedupe and s in seen:
                    continue
                seen.add(s)
                ys.append(int(block["y"][i]))
                shas.append(s)
                bases.append(float(block["base"][i]))
                bos.append(float(block["base_only"][i]))
                bps.append(float(block["base_plus_pe"][i]))
        return {
            "y": np.asarray(ys, dtype=np.int64),
            "sha": np.asarray(shas),
            "base": np.asarray(bases, dtype=np.float64),
            "base_only": np.asarray(bos, dtype=np.float64),
            "base_plus_pe": np.asarray(bps, dtype=np.float64),
        }

    combined_specified = assemble(
        ("live_heldout", "live_oct_heldout", "benign_hn", "benign_4k"), dedupe=False
    )
    combined_unique = assemble(
        ("live_heldout", "live_oct_heldout", "benign_hn", "benign_4k"), dedupe=True
    )
    fresh_vs_untouched = assemble(("live_heldout", "benign_hn"), dedupe=True)

    method_specs = [
        ("base_at_075", "base", BASE_THRESHOLD),
        ("base_at_oof_f1", "base", thresholds["base_oof_f1"]),
        ("base_only_at_oof_f1", "base_only", thresholds["base_only"]["oof_f1"]),
        (
            "base_plus_pe_at_oof_f1",
            "base_plus_pe",
            thresholds["base_plus_pe"]["oof_f1"],
        ),
        (
            "base_only_at_matched_fp",
            "base_only",
            thresholds["base_only"]["matched_fp_vs_base075"],
        ),
        (
            "base_plus_pe_at_matched_fp",
            "base_plus_pe",
            thresholds["base_plus_pe"]["matched_fp_vs_base075"],
        ),
    ]

    def eval_block(block: dict[str, np.ndarray]) -> dict[str, Any]:
        out = {}
        for label, method, thr in method_specs:
            out[label] = set_metrics(block["y"], block[method], float(thr))
        return out

    suite_sources = {
        "live_heldout": str(EVAL_CACHE / "live_heldout" / "features.npz"),
        "live_oct_heldout": str(EVAL_CACHE / "live_oct_heldout" / "features.npz"),
        "benign_hn": "benign_13397 ∩ manifest_benign_hn_eval.csv (6,775)",
        "benign_4k": str(EVAL_CACHE / "benign_4k" / "features.npz"),
    }
    test: dict[str, Any] = {
        "suites_raw": {
            name: {
                "n": int(len(scored[name]["y"])),
                "malicious": int(np.asarray(scored[name]["y"]).sum()),
                "source": suite_sources[name],
            }
            for name in suites
        },
        "combined_specified": eval_block(combined_specified),
        "combined_unique": eval_block(combined_unique),
        "fresh_vs_untouched": eval_block(fresh_vs_untouched),
        "combined_specified_n": int(len(combined_specified["y"])),
        "combined_unique_n": int(len(combined_unique["y"])),
        "fresh_vs_untouched_n": int(len(fresh_vs_untouched["y"])),
        "per_suite": {},
        "deltas": {},
        "leakage_check": {},
    }

    # 测试集 oracle F1：阈值在测试集上直接选，**不可部署**，只用于区分
    # “排序能力变差”与“OOF→全量基座的分数分布漂移导致阈值失配”。
    for set_name, block in (
        ("combined_specified", combined_specified),
        ("combined_unique", combined_unique),
        ("fresh_vs_untouched", fresh_vs_untouched),
    ):
        for method in ("base", "base_only", "base_plus_pe"):
            thr = choose_f1_threshold(block["y"], block[method])
            test[set_name][f"{method}_at_test_oracle_f1"] = set_metrics(
                block["y"], block[method], thr
            )

    for name in suites:
        block = scored[name]
        y = np.asarray(block["y"])
        block_metrics = eval_block({"y": y, **{m: block[m] for m in ("base", "base_only", "base_plus_pe")}})
        test["per_suite"][name] = block_metrics

    # 与基座对照：统一在 OOF-F1 与 matched-FP 两个操作点上报 FP/FN/召回变化
    for set_name in ("combined_specified", "combined_unique", "fresh_vs_untouched"):
        block = test[set_name]
        base_f1 = block["base_at_oof_f1"]
        base_prod = block["base_at_075"]
        for arm in ("base_only", "base_plus_pe"):
            key = f"{arm}_at_oof_f1"
            test["deltas"].setdefault(set_name, {})[arm] = {
                "vs_base_at_oof_f1": {
                    "auc": _delta(block[key]["auc"], base_f1["auc"]),
                    "f1": _delta(block[key]["f1"], base_f1["f1"]),
                    "recall": _delta(block[key]["recall"], base_f1["recall"]),
                    "precision": _delta(block[key]["precision"], base_f1["precision"]),
                    "fp": int(block[key]["fp"] - base_f1["fp"]),
                    "fn": int(block[key]["fn"] - base_f1["fn"]),
                    "tpr_at_fpr_01": _delta(
                        block[key]["tpr_at_fpr_01"], base_f1["tpr_at_fpr_01"]
                    ),
                },
                "vs_base_at_075_matched_fp": {
                    "fp": int(block[f"{arm}_at_matched_fp"]["fp"] - base_prod["fp"]),
                    "fn": int(block[f"{arm}_at_matched_fp"]["fn"] - base_prod["fn"]),
                    "recall": _delta(
                        block[f"{arm}_at_matched_fp"]["recall"], base_prod["recall"]
                    ),
                    "f1": _delta(block[f"{arm}_at_matched_fp"]["f1"], base_prod["f1"]),
                },
                "vs_base_at_test_oracle_f1": {
                    "auc": _delta(
                        block[f"{arm}_at_test_oracle_f1"]["auc"],
                        block["base_at_test_oracle_f1"]["auc"],
                    ),
                    "f1": _delta(
                        block[f"{arm}_at_test_oracle_f1"]["f1"],
                        block["base_at_test_oracle_f1"]["f1"],
                    ),
                    "recall": _delta(
                        block[f"{arm}_at_test_oracle_f1"]["recall"],
                        block["base_at_test_oracle_f1"]["recall"],
                    ),
                    "fp": int(
                        block[f"{arm}_at_test_oracle_f1"]["fp"]
                        - block["base_at_test_oracle_f1"]["fp"]
                    ),
                    "fn": int(
                        block[f"{arm}_at_test_oracle_f1"]["fn"]
                        - block["base_at_test_oracle_f1"]["fn"]
                    ),
                },
            }

    # 泄漏检查：评估集恶意家族有多少也出现在训练集
    train_fams = set(map(str, families_train))
    for name in ("live_heldout", "live_oct_heldout"):
        fams = set()
        for i, s in enumerate(scored[name]["y"]):
            fams.add(str(data["families_by_sha"].get(str(scored[name]["sha"][i]), "")))
        fams.discard("")
        test["leakage_check"][name] = {
            "exact_sha_in_v22_manifest": "excluded_from_training",
            "families": len(fams),
            "families_also_in_train": len(fams & train_fams),
            "family_overlap_ratio": (
                len(fams & train_fams) / len(fams) if fams else None
            ),
            "note": "按 SHA 精确排除；家族层面仍有重叠，因此外部 test 不是家族隔离的。",
        }
    return test


if __name__ == "__main__":
    raise SystemExit(main())
