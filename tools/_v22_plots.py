"""V22 三个引擎的报告图（matplotlib Agg，全英文轴标签，避免中文字体缺失）。

所有图都落在 ``data/reports/figs/``，路径写回各自的 ``*_v22.json``（figures 键）。
本文件只读报告/eval 产物，不参与训练，也不改任何引擎代码。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

import numpy as np

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FIG_DIR = ROOT / "data" / "reports" / "figs"

COLORS = {"old": "#8c8c8c", "new": "#1f77b4", "aug": "#d62728", "base": "#7f7f7f"}


def _rel(path: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(ROOT))
    except ValueError:
        return str(Path(path).resolve())


def _save(fig, name: str) -> dict[str, Any]:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    path = FIG_DIR / name
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return {"path": _rel(path), "abs_path": str(path.resolve()),
            "size_kb": round(path.stat().st_size / 1024.0, 1)}


# --------------------------------------------------------------------- 指纹
def fingerprint_training(meta: dict, name: str = "fingerprint_v22_training.png") -> dict:
    """训练曲线：loss / 验证检索与 few-shot 准确率 vs epoch。"""
    hist = meta.get("history") or []
    if not hist:
        return {}
    ep = np.asarray([int(h["epoch"]) for h in hist])
    train_loss = np.asarray([float(h["train_loss"]) for h in hist])
    val_loss = np.asarray([float(h["val_loss"]) for h in hist])
    val_ret = np.asarray([float(h["val_retrieval@1"]) for h in hist])
    val_5s = np.asarray([float(h["val_5way5shot"]) for h in hist])
    best = int(meta.get("train", {}).get("best_epoch", -1))
    sel_ep = [int(h["epoch"]) for h in hist if "select" in h]
    sel_ret = [float(h["select"]["select_retrieval@1"]) for h in hist if "select" in h]
    sel_auc = [float(h["select"]["select_auroc"]) for h in hist if "select" in h]

    fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.2))
    ax = axes[0]
    ax.plot(ep, train_loss, label="train loss", color="#1f77b4")
    ax.plot(ep, val_loss, label="val loss", color="#d62728")
    ax.set_yscale("log")
    ax.set_xlabel("epoch")
    ax.set_ylabel("loss (log scale)")
    ax.set_title("Fingerprint v22: training / validation loss")
    ax.legend()
    ax.grid(alpha=0.25)

    ax = axes[1]
    ax.plot(ep, val_ret * 100, label="val retrieval@1", color="#2ca02c")
    ax.plot(ep, val_5s * 100, label="val 5-way 5-shot", color="#9467bd")
    if sel_ep:
        ax.plot(sel_ep, np.asarray(sel_ret) * 100, "o--", label="select retrieval@1",
                color="#2ca02c", markersize=4)
        ax.plot(sel_ep, np.asarray(sel_auc) * 100, "s--", label="select AUROC (x100)",
                color="#ff7f0e", markersize=4)
    ax.set_xlabel("epoch")
    ax.set_ylabel("accuracy (%)")
    ax.set_title("Fingerprint v22: validation generalisation")
    ax.legend(fontsize=8)
    ax.grid(alpha=0.25)
    if best >= 0:
        for a in axes:
            a.axvline(best, color="black", linestyle=":", linewidth=1)
    fig.suptitle(f"Fingerprint v22 training (best epoch = {best})", fontsize=11)
    return _save(fig, name)


def fingerprint_recall_fpr(cross: dict, own: dict | None = None,
                           name: str = "fingerprint_v22_recall_at_fpr1.png",
                           subset_label: str = "1,015 fresh malicious") -> dict:
    """新旧模型在 recall@FPR1% 上的对比柱状图（同一批 v22 评估集）。"""
    old = cross.get("old") or {}
    new = cross.get("new") or {}
    labels = ["recall@1%FPR", "recall@0.1%FPR"]

    def pick(d, *keys):
        for k in keys:
            v = d.get(k)
            if v is not None:
                return float(v)
        return 0.0

    vals_old = [pick(old, "recall@FPR1%_fresh", "recall@FPR1%") * 100,
                pick(old, "recall@FPR0.1%_fresh", "recall@FPR0.1%") * 100]
    vals_new = [pick(new, "recall@FPR1%_fresh", "recall@FPR1%") * 100,
                pick(new, "recall@FPR0.1%_fresh", "recall@FPR0.1%") * 100]
    fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.2))
    ax = axes[0]
    x = np.arange(len(labels))
    w = 0.36
    b1 = ax.bar(x - w / 2, vals_old, w, label="old (v6)", color=COLORS["old"])
    b2 = ax.bar(x + w / 2, vals_new, w, label="new (v22)", color=COLORS["new"])
    ax.bar_label(b1, fmt="%.1f", fontsize=8)
    ax.bar_label(b2, fmt="%.1f", fontsize=8)
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("recall (%)")
    ax.set_title(f"Novel-family recall at fixed benign FPR\n({subset_label}; benign = 13,397 held-out)", fontsize=9)
    ax.legend()
    ax.grid(alpha=0.25, axis="y")

    ax = axes[1]
    auc_old = pick(old, "auroc_fresh_vs_benign", "auroc")
    auc_new = pick(new, "auroc_fresh_vs_benign", "auroc")
    b = ax.bar(["old (v6)", "new (v22)"], [auc_old, auc_new],
               color=[COLORS["old"], COLORS["new"]], width=0.55)
    ax.bar_label(b, fmt="%.4f", fontsize=9)
    ax.set_ylim(0.0, 1.0)
    ax.set_ylabel("AUROC (fresh vs benign)")
    ax.set_title("Open-set AUROC on the same v22 eval sets")
    ax.grid(alpha=0.25, axis="y")
    return _save(fig, name)


# --------------------------------------------------------------------- 开集
def _roc_curve(pos: np.ndarray, neg: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """TPR vs FPR（分数越大越未知）。"""
    pos = np.sort(np.asarray(pos, dtype=np.float64))
    neg = np.sort(np.asarray(neg, dtype=np.float64))
    grid = np.unique(np.r_[neg, pos])
    if len(grid) > 1200:
        grid = np.quantile(grid, np.linspace(0.0, 1.0, 1200))
    tpr = np.asarray([np.mean(pos >= t) for t in grid])
    fpr = np.asarray([np.mean(neg >= t) for t in grid])
    order = np.argsort(fpr)
    return fpr[order], tpr[order]


def openset_roc_and_scatter(curves: dict[str, dict], points: Sequence[dict],
                            name: str = "openset_v22_rejection_vs_auc.png") -> dict:
    """左：新旧开集 ROC（拒识率 vs 新鲜恶意召回）；右：拒识率 vs 闭集 AUC 散点。"""
    fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.4))
    ax = axes[0]
    palette = {"old eval": "#8c8c8c", "old prod": "#bdbdbd",
               "new eval": "#1f77b4", "new prod": "#d62728"}
    for label, entry in curves.items():
        if not entry:
            continue
        fpr, tpr = _roc_curve(entry["pos"], entry["neg"])
        ax.plot(fpr * 100, tpr * 100, label=f"{label} (AUC={entry['auc']:.3f})",
                color=palette.get(label, None))
        ax.plot([1.0], [entry["tpr_at_fpr1"] * 100], "o", color=palette.get(label, None), markersize=5)
    ax.set_xscale("log")
    ax.set_xlim(0.02, 100)
    ax.set_ylim(0, 100)
    ax.set_xlabel("benign rejection rate / FPR (%)")
    ax.set_ylabel("novel recall on 1,015 fresh malicious (%)")
    ax.set_title("Open-set gate: fresh malicious vs held-out benign ROC\n(dots = 1% FPR operating point)")
    ax.legend(fontsize=8, loc="upper left")
    ax.grid(alpha=0.25)

    ax = axes[1]
    for p in points:
        ax.scatter(p["rejection_pct"], p["closed_auc"], s=90,
                   color=palette.get(p["label"], "#333333"), edgecolor="black", zorder=3)
        ax.annotate(p["label"], (p["rejection_pct"], p["closed_auc"]),
                    textcoords="offset points", xytext=(6, 6), fontsize=8)
    ax.set_xlabel("rejection rate on 11,397 held-out benign (%)  [lower is better]")
    ax.set_ylabel("known-family closed-set AUROC  [higher is better]")
    ax.set_title("Rejection rate vs closed-set AUROC (old vs new)")
    ax.grid(alpha=0.25)
    return _save(fig, name)


def openset_separation_bars(rows: Sequence[dict],
                            name: str = "openset_v22_eval_vs_prod.png",
                            fresh_label: str = "1,015 fresh") -> dict:
    """新旧 eval/prod 的：已知家族闭集 AUC、新家族开放集 AUC、1,015 新鲜召回。"""
    labels = [r["label"] for r in rows]
    fig, axes = plt.subplots(1, 3, figsize=(13.5, 4.0))
    specs = [("closed_auc", "known-family closed-set AUROC", (0.0, 1.0)),
             ("open_auc", "open-set AUROC: novel vs known-eval mal", (0.0, 1.0)),
             ("fresh_recall", f"novel recall on {fresh_label} (%)", None)]
    colors = [COLORS["old"] if l.startswith("old") else COLORS["new"] for l in labels]
    for ax, (key, title, ylim) in zip(axes, specs):
        vals = [float(r.get(key) or 0.0) for r in rows]
        bars = ax.bar(labels, vals, color=colors, width=0.55)
        ax.bar_label(bars, fmt="%.3f" if key != "fresh_recall" else "%.1f", fontsize=8)
        ax.set_title(title, fontsize=9)
        if ylim:
            ax.set_ylim(*ylim)
        ax.tick_params(axis="x", labelrotation=15, labelsize=8)
        ax.grid(alpha=0.25, axis="y")
    fig.suptitle("Open-set gate v22: old (v8/v6 weights) vs new (v22 weights)", fontsize=11)
    return _save(fig, name)


# --------------------------------------------------------------------- kNN
def knn_size_latency(points: Sequence[dict], name: str = "knn_v22_size_latency.png") -> dict:
    """索引规模 vs 单条查询延迟（真实测量，同一套 PCA/距离代码）。"""
    n = np.asarray([p["count"] for p in points], dtype=np.float64)
    med = np.asarray([p["median_ms"] for p in points], dtype=np.float64)
    p95 = np.asarray([p["p95_ms"] for p in points], dtype=np.float64)
    fig, ax = plt.subplots(figsize=(7.4, 4.4))
    ax.plot(n, med, "o-", color="#1f77b4", label="median query time")
    ax.plot(n, p95, "s--", color="#d62728", label="p95 query time")
    for x, y in zip(n, med):
        ax.annotate(f"{y:.3f} ms", (x, y), textcoords="offset points", xytext=(4, 6), fontsize=7)
    ax.set_xlabel("index size (vectors)")
    ax.set_ylabel("single-query latency (ms)")
    ax.set_title("kNN index: size vs single-query latency (PCA-128, CPU)")
    ax.legend()
    ax.grid(alpha=0.25)
    return _save(fig, name)


def knn_increment_bars(new_rule: dict, old_rule: dict | None, base: dict,
                       benign: dict, old_benign: dict | None,
                       name: str = "knn_v22_increment.png") -> dict:
    """检索增强前后（安全→可疑）的检出增量：新鲜召回 vs 硬负例误报。"""
    fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.2))
    ax = axes[0]
    labels = ["base only", "base + new index", "base + old index"]
    vals = [float(base.get("base_suspicious_rate") or 0.0) * 100,
            float(new_rule.get("after_suspicious_rate") or 0.0) * 100]
    colors = [COLORS["base"], COLORS["new"]]
    if old_rule is not None:
        vals.append(float(old_rule.get("after_suspicious_rate") or 0.0) * 100)
        colors.append(COLORS["old"])
    bars = ax.bar(labels, vals, color=colors, width=0.55)
    ax.bar_label(bars, fmt="%.2f", fontsize=9)
    ax.set_ylabel("detected as suspicious or worse (%)")
    ax.set_title("1,015 fresh malicious: detection before/after retrieval lift\n"
                 "(base = tree score >= 0.35; lift capped at 0.35)")
    ax.tick_params(axis="x", labelsize=8)
    ax.grid(alpha=0.25, axis="y")

    ax = axes[1]
    labels = ["base only", "base + new index", "base + old index"]
    vals = [float(benign.get("base_suspicious_rate") or 0.0) * 100,
            float(benign.get("after_suspicious_rate") or 0.0) * 100]
    colors = [COLORS["base"], COLORS["new"]]
    if old_benign is not None:
        vals.append(float(old_benign.get("after_suspicious_rate") or 0.0) * 100)
        colors.append(COLORS["old"])
    bars = ax.bar(labels, vals, color=colors, width=0.55)
    ax.bar_label(bars, fmt="%.2f", fontsize=9)
    ax.set_ylabel("false positives on 6,775 hard negatives (%)")
    ax.set_title("6,775 held-out hard-negative benign: FP cost of the lift")
    ax.tick_params(axis="x", labelsize=8)
    ax.grid(alpha=0.25, axis="y")
    return _save(fig, name)


def write_figures(path: Path, figures: dict) -> None:
    """把 figures 键合并进已有报告（保留其它字段）。"""
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    data["figures"] = figures
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
