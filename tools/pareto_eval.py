"""Pareto / ROC / PR evaluation on the 2026-10 held-out set.

X axis = false positive rate on benign corpora (13,397 hard benign, 4,000 held-out benign)
Y axis = recall (TPR) on the 2026-10 held-out PE samples (141, never used by v12b/v13 training).

This is a curve-level comparison, not a single operating point. It also reports the exact
TPR at fixed FPR budgets (0.1%, 0.5%, 1%, 2%, 3.5%) so "dominates" is checkable.

Usage:
  python tools/pareto_eval.py
Outputs:
  data/reports/pareto_2026_10.png/.svg
  data/reports/pareto_metrics.json
  data/reports/pareto_points.csv
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import lightgbm as lgb
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest  # noqa: E402
from dreamav.data.featureset import extract_feature_matrix  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
MODELS = ROOT / "data" / "models"
EVAL_CACHE = ROOT / "data" / "cache" / "v10_eval"
REPORTS = ROOT / "data" / "reports"
TARGETS = (0.001, 0.005, 0.01, 0.02, 0.035)
MODEL_FILES = {
    "prod": "tree_lgbm.txt",
    "v11_12b": "tree_v11_12b.txt",
    "v12b_1to1": "tree_v12b_1to1.txt",
    "v13_1to1": "tree_v13_1to1.txt",
}


def load_cached(name: str) -> tuple[np.ndarray, np.ndarray]:
    z = np.load(EVAL_CACHE / name / "features.npz")
    return z["X"], z["y"]


def build_oct_holdout() -> tuple[np.ndarray, np.ndarray]:
    rows = [s for s in load_manifest(CORPUS / "manifest_live_heldout.csv") if "2026-10" in s.locator.lower()]
    if not rows:
        raise SystemExit("no 2026-10 samples in manifest_live_heldout.csv")
    out_manifest = CORPUS / "manifest_live_oct_heldout.csv"
    with out_manifest.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["sha256", "label", "size", "family", "kind", "locator"])
        writer.writeheader()
        for s in rows:
            writer.writerow({"sha256": s.sha256, "label": s.label, "size": s.size,
                             "family": s.family, "kind": s.kind, "locator": s.locator})
    X, y, _sha, _meta = extract_feature_matrix(
        rows, cache_dir=EVAL_CACHE / "live_oct_heldout", workers=8
    )
    print(f"[集] live_oct_heldout: n={len(y)} mal={int(y.sum())}")
    return X, y


def curve(y: np.ndarray, scores: np.ndarray) -> dict:
    order = np.argsort(-scores, kind="mergesort")
    s = scores[order]
    yy = y[order]
    tps = np.cumsum(yy == 1)
    fps = np.cumsum(yy == 0)
    n_pos = int((yy == 1).sum())
    n_neg = int((yy == 0).sum())
    tpr = tps / max(1, n_pos)
    fpr = fps / max(1, n_neg)
    # unique thresholds (keep first occurrence)
    keep = np.r_[True, s[1:] != s[:-1]]
    return {"scores": s[keep], "tpr": tpr[keep], "fpr": fpr[keep],
            "n_pos": n_pos, "n_neg": n_neg}


def tpr_at_fpr(cur: dict, target: float) -> tuple[float, float]:
    """Largest TPR with FPR <= target (operational threshold)."""
    mask = cur["fpr"] <= target + 1e-12
    if not mask.any():
        return 0.0, float(cur["scores"][0])
    idx = int(np.flatnonzero(mask)[-1])
    return float(cur["tpr"][idx]), float(cur["scores"][idx])


def main() -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    oct_X, oct_y = build_oct_holdout()
    ben13_X, ben13_y = load_cached("benign_13397")
    ben4_X, ben4_y = load_cached("benign_4k")
    models = {name: lgb.Booster(model_file=str(MODELS / fname)) for name, fname in MODEL_FILES.items() if (MODELS / fname).exists()}
    print("models:", {k: v.num_trees() for k, v in models.items()})

    metrics: dict[str, dict] = {}
    rows: list[dict] = []
    fig, axes = plt.subplots(1, 2, figsize=(13, 5.6))
    colors = {"prod": "#d62728", "v11_12b": "#1f77b4", "v12b_1to1": "#2ca02c", "v13_1to1": "#9467bd"}
    for name, booster in models.items():
        mal_scores = booster.predict(oct_X)
        neg_scores = booster.predict(ben13_X)
        pos_scores = np.asarray(mal_scores)
        # curves on 13k benign + 141 Oct positives
        scores = np.concatenate([pos_scores, neg_scores])
        labels = np.concatenate([np.ones(len(pos_scores)), np.zeros(len(neg_scores))])
        cur = curve(labels, scores)
        # also 4k FP curve for reference
        neg4_scores = booster.predict(ben4_X)
        scores4 = np.concatenate([pos_scores, neg4_scores])
        labels4 = np.concatenate([np.ones(len(pos_scores)), np.zeros(len(neg4_scores))])
        cur4 = curve(labels4, scores4)
        entry = {
            "trees": int(booster.num_trees()),
            "oct_n": int(len(pos_scores)),
            "oct_mean": float(np.mean(pos_scores)),
            "oct_recall_at_0.75": float((pos_scores >= 0.75).mean()),
            "points": {},
            "fp13k": {},
            "fp4k": {},
        }
        for target in TARGETS:
            tpr13, thr13 = tpr_at_fpr(cur, target)
            tpr4, thr4 = tpr_at_fpr(cur4, target)
            entry["points"][f"fpr_{target}"] = {"tpr_13k": tpr13, "thr_13k": thr13,
                                               "tpr_4k": tpr4, "thr_4k": thr4}
            entry["fp13k"][str(target)] = float((neg_scores >= thr13).mean())
            entry["fp4k"][str(target)] = float((neg4_scores >= thr4).mean())
            rows.append({"model": name, "target_fpr": target, "tpr_13k": tpr13, "thr_13k": thr13,
                         "tpr_4k": tpr4, "thr_4k": thr4})
        metrics[name] = entry

        # ROC curve on 13k benign
        fpr_plot = np.concatenate([[0], cur["fpr"], [1]])
        tpr_plot = np.concatenate([[0], cur["tpr"], [1]])
        axes[0].plot(fpr_plot, tpr_plot, label=f"{name} ({entry['trees']} trees)", color=colors.get(name), lw=1.8)
        # PR curve: precision vs recall (same score sweep)
        tp = cur["tpr"] * cur["n_pos"]
        fp = cur["fpr"] * cur["n_neg"]
        precision = tp / np.maximum(1.0, tp + fp)
        axes[1].plot(cur["tpr"], precision, label=name, color=colors.get(name), lw=1.8)

    axes[0].set_xscale("log")
    axes[0].set_xlim(1e-4, 1.0)
    axes[0].set_ylim(0, 1.02)
    axes[0].set_xlabel("False Positive Rate (13,397 hard benign)")
    axes[0].set_ylabel("Recall / TPR (2026-10 held-out, n=141)")
    axes[0].set_title("ROC — 2026-10 held-out vs hard benign")
    axes[0].grid(alpha=0.3, which="both")
    axes[0].legend(loc="lower right", fontsize=8)
    for target in (0.005, 0.01, 0.035):
        axes[0].axvline(target, color="gray", ls=":", lw=0.8)
    axes[1].set_xlim(0, 1.02)
    axes[1].set_ylim(0, 1.02)
    axes[1].set_xlabel("Recall / TPR (2026-10 held-out)")
    axes[1].set_ylabel("Precision")
    axes[1].set_title("Precision-Recall — 2026-10 held-out")
    axes[1].grid(alpha=0.3)
    axes[1].legend(loc="lower left", fontsize=8)
    fig.tight_layout()
    fig.savefig(REPORTS / "pareto_2026_10.png", dpi=180)
    fig.savefig(REPORTS / "pareto_2026_10.svg")
    plt.close(fig)

    with (REPORTS / "pareto_points.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["model", "target_fpr", "tpr_13k", "thr_13k", "tpr_4k", "thr_4k"])
        writer.writeheader()
        writer.writerows(rows)
    (REPORTS / "pareto_metrics.json").write_text(json.dumps(metrics, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(metrics, ensure_ascii=False, indent=1))
    print("[输出] data/reports/pareto_2026_10.png / .svg")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
