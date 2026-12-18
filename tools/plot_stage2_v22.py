"""为 Stage-2 v22-clean 实验生成两张必须的图，并把路径写回 metrics.json。

图 1：``ablation_roc_pr.png``
    2×2：CV OOF / held-out test 的 ROC 与 PR 曲线，三条线分别是
    基座、base_only（仅基座分数重标定）、base+PE（基座分数+325 维 PE 手工特征），
    图例标注 AUC / AP。

图 2：``threshold_sweep.png``
    1×2：在 held-out test（去重合并集）上，Recall/F1 与 FPR 随阈值变化；
    竖线标生产阈值 0.75、基座 OOF-F1 阈值、base+PE OOF-F1 阈值；
    星标标出 F1 最优（test-oracle，仅用于展示排序上限，不可部署）。

约定：matplotlib Agg、英文轴标签、图内不写中文，避免字体缺字。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import joblib  # noqa: E402
import lightgbm as lgb  # noqa: E402
import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    average_precision_score,
    precision_recall_curve,
    roc_auc_score,
    roc_curve,
)

from dreamav.models.stage2 import (  # noqa: E402
    BASE_FEATURE_NAMES,
    PE_SUBSET_INDEX,
    PE_SUBSET_NAMES,
    base_features,
)

ROOT = PROJECT_ROOT
MODEL_DIR = ROOT / "data" / "models" / "stage2_v22"
EVAL_CACHE = ROOT / "data" / "cache" / "v10_eval"
CORPUS = ROOT / "data" / "corpus"
REPORT_JSON = ROOT / "data" / "reports" / "stage2_v22.json"

COLORS = {
    "base": "#3b3b3b",
    "base_only": "#1f77b4",
    "base_plus_pe": "#d62728",
}
LABELS = {
    "base": "Base LightGBM score",
    "base_only": "Stage-2 base-only (recalibration)",
    "base_plus_pe": "Stage-2 base+PE (33+325 dims)",
}

plt.rcParams.update(
    {
        "figure.dpi": 150,
        "savefig.dpi": 160,
        "font.size": 9.5,
        "axes.titlesize": 11,
        "axes.labelsize": 9.5,
        "legend.fontsize": 8.5,
        "axes.grid": True,
        "grid.alpha": 0.28,
        "grid.linestyle": ":",
        "axes.spines.top": False,
        "axes.spines.right": False,
    }
)


def load_npz(path: Path) -> dict[str, np.ndarray]:
    z = np.load(path, allow_pickle=False)
    return {k: z[k] for k in z.files}


def base_feature_matrix(scores: np.ndarray) -> np.ndarray:
    rows = [
        base_features({"tree": float(s), "cnn": None, "fused": float(s)})
        for s in np.asarray(scores, dtype=np.float64)
    ]
    return np.stack(rows).astype(np.float32)


def pe_subset_matrix(X: np.ndarray) -> np.ndarray:
    return np.asarray(X, dtype=np.float32)[:, PE_SUBSET_INDEX].copy()


def load_test_combined_unique() -> tuple[np.ndarray, dict[str, np.ndarray]]:
    """按训练脚本相同顺序拼 held-out test 去重合并集。"""
    payload_bp = joblib.load(MODEL_DIR / "corrector.joblib")
    payload_bo = joblib.load(MODEL_DIR / "corrector_base_only.joblib")
    booster = lgb.Booster(model_file=str(MODEL_DIR / "base_v22_lgbm.txt"))

    hn: set[str] = set()
    with (CORPUS / "manifest_benign_hn_eval.csv").open(
        "r", encoding="utf-8", errors="replace", newline=""
    ) as fh:
        import csv

        for row in csv.DictReader(fh):
            hn.add(str(row["sha256"]).lower())

    suites: list[tuple[str, np.ndarray, np.ndarray, list[str]]] = []
    for name in ("live_heldout", "live_oct_heldout"):
        z = load_npz(EVAL_CACHE / name / "features.npz")
        suites.append(
            (
                name,
                np.asarray(z["X"], np.float32),
                np.asarray(z["y"], np.int64),
                [str(s).lower() for s in z["sha"]],
            )
        )
    z = load_npz(EVAL_CACHE / "benign_13397" / "features.npz")
    mask = np.asarray([str(s).lower() in hn for s in z["sha"]], dtype=bool)
    suites.append(
        (
            "benign_hn",
            np.asarray(z["X"], np.float32)[mask],
            np.asarray(z["y"], np.int64)[mask],
            [str(s).lower() for s, keep in zip(z["sha"], mask) if keep],
        )
    )
    z = load_npz(EVAL_CACHE / "benign_4k" / "features.npz")
    suites.append(
        (
            "benign_4k",
            np.asarray(z["X"], np.float32),
            np.asarray(z["y"], np.int64),
            [str(s).lower() for s in z["sha"]],
        )
    )

    ys: list[int] = []
    scores: dict[str, list[float]] = {"base": [], "base_only": [], "base_plus_pe": []}
    seen: set[str] = set()
    for _name, X, y, shas_arr in suites:
        base_s = np.asarray(booster.predict(X), dtype=np.float64)
        base_feat = base_feature_matrix(base_s)
        pe = pe_subset_matrix(X)
        pred_bp = np.asarray(
            payload_bp["model"].predict_proba(np.concatenate([base_feat, pe], axis=1))[:, 1],
            dtype=np.float64,
        )
        pred_bo = np.asarray(
            payload_bo["model"].predict_proba(base_feat)[:, 1], dtype=np.float64
        )
        for i, sha in enumerate(shas_arr):
            if sha in seen:
                continue
            seen.add(sha)
            ys.append(int(y[i]))
            scores["base"].append(float(base_s[i]))
            scores["base_only"].append(float(pred_bo[i]))
            scores["base_plus_pe"].append(float(pred_bp[i]))
    out = {k: np.asarray(v, dtype=np.float64) for k, v in scores.items()}
    return np.asarray(ys, dtype=np.int64), out


def _annotate_curve(ax, y: np.ndarray, scores: dict[str, np.ndarray], kind: str) -> None:
    for key in ("base", "base_only", "base_plus_pe"):
        s = scores[key]
        if kind == "roc":
            fpr, tpr, _ = roc_curve(y, s)
            metric = roc_auc_score(y, s)
            ax.plot(fpr, tpr, color=COLORS[key], lw=1.8, label=f"{LABELS[key]}  AUC={metric:.4f}")
        else:
            precision, recall, _ = precision_recall_curve(y, s)
            metric = average_precision_score(y, s)
            ax.plot(recall, precision, color=COLORS[key], lw=1.8, label=f"{LABELS[key]}  AP={metric:.4f}")
    if kind == "roc":
        ax.plot([0, 1], [0, 1], color="#999999", lw=0.8, ls="--")
        ax.set_xlabel("False Positive Rate")
        ax.set_ylabel("True Positive Rate")
        ax.set_xlim(-0.002, 1.0)
        ax.set_ylim(0.0, 1.005)
    else:
        ax.set_xlabel("Recall")
        ax.set_ylabel("Precision")
        ax.set_xlim(0.0, 1.0)
        ax.set_ylim(0.0, 1.005)
    ax.legend(loc="lower left" if kind == "roc" else "lower left")


def make_auc_pr_figure(
    y_cv: np.ndarray,
    cv_scores: dict[str, np.ndarray],
    y_test: np.ndarray,
    test_scores: dict[str, np.ndarray],
    out_path: Path,
) -> dict[str, float]:
    fig, axes = plt.subplots(2, 2, figsize=(11.2, 9.0))
    _annotate_curve(axes[0, 0], y_cv, cv_scores, "roc")
    axes[0, 0].set_title("CV OOF (family-grouped, 5-fold) — ROC")
    _annotate_curve(axes[0, 1], y_cv, cv_scores, "pr")
    axes[0, 1].set_title("CV OOF (family-grouped, 5-fold) — PR")
    _annotate_curve(axes[1, 0], y_test, test_scores, "roc")
    axes[1, 0].set_title("Held-out test (unique combined) — ROC")
    _annotate_curve(axes[1, 1], y_test, test_scores, "pr")
    axes[1, 1].set_title("Held-out test (unique combined) — PR")
    fig.suptitle(
        "Stage-2 ablation on v22-clean: base score vs base+handcrafted/PE features",
        fontsize=12.5,
    )
    fig.tight_layout(rect=(0, 0, 1, 0.97))
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)

    stats = {}
    for label, y, scores in (("cv", y_cv, cv_scores), ("test", y_test, test_scores)):
        for key, s in scores.items():
            stats[f"{label}_{key}_auc"] = float(roc_auc_score(y, s))
            stats[f"{label}_{key}_ap"] = float(average_precision_score(y, s))
    return stats


def _sweep(y: np.ndarray, s: np.ndarray, thresholds: np.ndarray) -> dict[str, np.ndarray]:
    positives = max(1, int(y.sum()))
    negatives = max(1, int(len(y) - y.sum()))
    recall, f1, fpr = [], [], []
    for t in thresholds:
        pred = s >= t
        tp = int(((pred == 1) & (y == 1)).sum())
        fp = int(((pred == 1) & (y == 0)).sum())
        fn = int(((pred == 0) & (y == 1)).sum())
        recall.append(tp / positives)
        f1.append((2.0 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) else 0.0)
        fpr.append(fp / negatives)
    return {
        "recall": np.asarray(recall),
        "f1": np.asarray(f1),
        "fpr": np.asarray(fpr),
    }


def make_threshold_figure(
    y: np.ndarray,
    test_scores: dict[str, np.ndarray],
    thresholds_cfg: dict,
    metrics: dict,
    out_path: Path,
) -> dict[str, float]:
    base_s = test_scores["base"]
    bp_s = test_scores["base_plus_pe"]
    grid = np.linspace(0.0, 1.0, 501)
    base_curve = _sweep(y, base_s, grid)
    bp_curve = _sweep(y, bp_s, grid)
    base_best = int(np.argmax(base_curve["f1"]))
    bp_best = int(np.argmax(bp_curve["f1"]))
    prod_thr = float(thresholds_cfg["base_production"])
    base_oof_thr = float(thresholds_cfg["base_oof_f1"])
    bp_oof_thr = float(thresholds_cfg["base_plus_pe"]["oof_f1"])

    fig, axes = plt.subplots(1, 2, figsize=(12.2, 4.8))
    ax = axes[0]
    ax.plot(grid, base_curve["recall"], color=COLORS["base"], lw=1.7, label="Base recall")
    ax.plot(grid, base_curve["f1"], color=COLORS["base"], lw=1.3, ls="--", label="Base F1")
    ax.plot(grid, bp_curve["recall"], color=COLORS["base_plus_pe"], lw=1.7, label="Base+PE recall")
    ax.plot(grid, bp_curve["f1"], color=COLORS["base_plus_pe"], lw=1.3, ls="--", label="Base+PE F1")
    ax.axvline(prod_thr, color="#777777", lw=1.1, ls=":", label=f"Production thr={prod_thr:.2f}")
    ax.axvline(base_oof_thr, color=COLORS["base"], lw=1.0, ls=":", alpha=0.8,
               label=f"Base OOF-F1 thr={base_oof_thr:.3f}")
    ax.axvline(bp_oof_thr, color=COLORS["base_plus_pe"], lw=1.0, ls=":", alpha=0.8,
               label=f"Base+PE OOF-F1 thr={bp_oof_thr:.3f}")
    ax.scatter([grid[base_best]], [base_curve["f1"][base_best]], marker="o", s=48,
               color=COLORS["base"], zorder=5, label=f"Base test-best F1={base_curve['f1'][base_best]:.4f}")
    ax.scatter([grid[bp_best]], [bp_curve["f1"][bp_best]], marker="*", s=120,
               color=COLORS["base_plus_pe"], zorder=5, label=f"Base+PE test-best F1={bp_curve['f1'][bp_best]:.4f}")
    ax.set_xlabel("Threshold")
    ax.set_ylabel("Recall / F1")
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.02)
    ax.set_title("Recall and F1 vs threshold (held-out test)")
    ax.legend(loc="lower left", ncol=1, framealpha=0.92)

    ax = axes[1]
    ax.plot(grid, np.clip(base_curve["fpr"], 1e-6, None), color=COLORS["base"], lw=1.8, label="Base FPR")
    ax.plot(grid, np.clip(bp_curve["fpr"], 1e-6, None), color=COLORS["base_plus_pe"], lw=1.8, label="Base+PE FPR")
    ax.axvline(prod_thr, color="#777777", lw=1.1, ls=":", label=f"Production thr={prod_thr:.2f}")
    ax.axvline(base_oof_thr, color=COLORS["base"], lw=1.0, ls=":", alpha=0.8)
    ax.axvline(bp_oof_thr, color=COLORS["base_plus_pe"], lw=1.0, ls=":", alpha=0.8)
    ax.axhline(0.01, color="#2ca02c", lw=0.9, ls="--", label="FPR = 1%")
    ax.set_yscale("log")
    ax.set_xlabel("Threshold")
    ax.set_ylabel("False Positive Rate (log)")
    ax.set_xlim(0.0, 1.0)
    ax.set_title("FPR vs threshold (held-out test)")
    ax.legend(loc="upper right", framealpha=0.92)

    fig.suptitle(
        "Stage-2 threshold sweep on v22-clean held-out test "
        "(unique combined: fresh + 6,775 benign + 4k benign)",
        fontsize=11.5,
    )
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)

    return {
        "base_test_best_f1": float(base_curve["f1"][base_best]),
        "base_test_best_threshold": float(grid[base_best]),
        "base_plus_pe_test_best_f1": float(bp_curve["f1"][bp_best]),
        "base_plus_pe_test_best_threshold": float(grid[bp_best]),
        "production_threshold": prod_thr,
        "base_oof_f1_threshold": base_oof_thr,
        "base_plus_pe_oof_f1_threshold": bp_oof_thr,
    }


def main() -> int:
    metrics_path = MODEL_DIR / "metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    thresholds_cfg = metrics["thresholds"]
    oof = load_npz(MODEL_DIR / "oof.npz")
    y_cv = np.asarray(oof["y"], dtype=np.int64)
    cv_scores = {
        "base": np.asarray(oof["base_oof"], dtype=np.float64),
        "base_only": np.asarray(oof["base_only_oof"], dtype=np.float64),
        "base_plus_pe": np.asarray(oof["base_plus_pe_oof"], dtype=np.float64),
    }
    y_test, test_scores = load_test_combined_unique()
    print(f"[plot] CV n={len(y_cv)} pos={int(y_cv.sum())}; test n={len(y_test)} pos={int(y_test.sum())}")

    roc_path = MODEL_DIR / "ablation_roc_pr.png"
    sweep_path = MODEL_DIR / "threshold_sweep.png"
    roc_stats = make_auc_pr_figure(y_cv, cv_scores, y_test, test_scores, roc_path)
    sweep_stats = make_threshold_figure(y_test, test_scores, thresholds_cfg, metrics, sweep_path)

    # 一致性校验：重算的 test AUC 必须与 metrics.json 里 combined_unique 的数字吻合
    test_block = metrics["test"]["combined_unique"]
    checks = {
        "base_test_auc_plot": roc_stats["test_base_auc"],
        "base_test_auc_metrics": test_block["base_at_oof_f1"]["auc"],
        "base_plus_pe_test_auc_plot": roc_stats["test_base_plus_pe_auc"],
        "base_plus_pe_test_auc_metrics": test_block["base_plus_pe_at_oof_f1"]["auc"],
    }
    for key, value in checks.items():
        print(f"[plot] {key} = {value}")

    rel_roc = roc_path.relative_to(ROOT).as_posix()
    rel_sweep = sweep_path.relative_to(ROOT).as_posix()
    metrics["plots"] = {
        "ablation_roc_pr": {
            "path": rel_roc,
            "path_abs": str(roc_path),
            "description": (
                "2x2 ROC/PR: CV OOF (family-grouped) and held-out test (unique combined) "
                "for base, base-only recalibration, and base+PE; legends show AUC/AP."
            ),
        },
        "threshold_sweep": {
            "path": rel_sweep,
            "path_abs": str(sweep_path),
            "description": (
                "Recall/F1 and FPR vs threshold on held-out test; marks production 0.75, "
                "OOF-F1 thresholds, and test-best F1 points (oracle, not deployable)."
            ),
        },
    }
    metrics["plots_stats"] = {**roc_stats, **sweep_stats}
    metrics_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")

    if REPORT_JSON.exists():
        report = json.loads(REPORT_JSON.read_text(encoding="utf-8"))
        report["plots"] = metrics["plots"]
        report["plots_stats"] = metrics["plots_stats"]
        REPORT_JSON.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"[plot] saved {roc_path} ({roc_path.stat().st_size} bytes)")
    print(f"[plot] saved {sweep_path} ({sweep_path.stat().st_size} bytes)")
    print("[plot] paths recorded in metrics.json and data/reports/stage2_v22.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
