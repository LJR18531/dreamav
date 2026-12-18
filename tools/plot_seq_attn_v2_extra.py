"""补充图表：训练曲线双面板、shortcut 变体、最差家族、时间/白测试。"""
from __future__ import annotations

import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.models.seq_attn_v2 import load_model  # noqa: E402
from tools.train_seq_attn_v2 import load_cache, predict, read_manifest, sigmoid  # noqa: E402

MODEL = ROOT / "data/models/seq_attn_v2/v30_clean"
CACHE = ROOT / "data/cache/seq_attn_v30_clean"
MANIFEST = ROOT / "data/corpus/manifest_v30_attention.csv"
OUT = ROOT / "data/reports/seq_attn_v2"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    metrics = json.loads((MODEL / "metrics.json").read_text(encoding="utf-8"))
    history = json.loads((MODEL / "history.json").read_text(encoding="utf-8"))
    temp = float(metrics["temperature"])
    val_thr = float(metrics["val_threshold_at_fpr1"])

    # 1) 训练曲线：loss + val AUC 放大
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.5))
    ep = [h["epoch"] for h in history]
    ax1.plot(ep, [h["train_loss"] for h in history], "o-", label="train loss", color="#2b6cb0")
    ax1.plot(ep, [h["val_loss"] for h in history], "o-", label="val loss", color="#c53030")
    ax1.set_xlabel("epoch"); ax1.set_ylabel("loss"); ax1.set_title("Loss"); ax1.legend()
    ax1.grid(alpha=0.25)
    ax2.plot(ep, [h["val_auc"] for h in history], "o-", color="#2f855a")
    ax2.set_xlabel("epoch"); ax2.set_ylabel("val AUC"); ax2.set_title("Val AUC (zoom)")
    lo = min(h["val_auc"] for h in history)
    ax2.set_ylim(max(0.0, lo - 0.002), 1.0005)
    for x, y in zip(ep, [h["val_auc"] for h in history]):
        ax2.annotate(f"{y:.5f}", (x, y), textcoords="offset points", xytext=(0, 7), ha="center", fontsize=8)
    ax2.grid(alpha=0.25)
    fig.tight_layout(); fig.savefig(OUT / "training_curves.png", dpi=160); plt.close(fig)

    # 2) shortcut 变体
    variants = json.loads((MODEL / "probe_variants.json").read_text(encoding="utf-8"))
    names = ["clean", "checksum+debug", "summary_flags", "all_cells"]
    labels = ["clean", "checksum+debug", "summary flags", "all 9 cells"]
    aucs = [variants[n]["auc"] for n in names]
    recs = [variants[n]["recall_at_fpr_1pct"] for n in names]
    x = np.arange(len(names)); w = 0.36
    fig, ax = plt.subplots(figsize=(9, 4.8))
    b1 = ax.bar(x - w / 2, aucs, w, label="AUC", color="#2b6cb0")
    b2 = ax.bar(x + w / 2, recs, w, label="recall@1%FPR", color="#dd6b20")
    for bars in (b1, b2):
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.01, f"{b.get_height():.3f}",
                    ha="center", fontsize=8)
    ax.set_xticks(x); ax.set_xticklabels(labels, rotation=12)
    ax.set_ylim(0, 1.06); ax.set_title("Shortcut probe variants (fixed test)")
    ax.legend(); ax.grid(axis="y", alpha=0.25)
    fig.tight_layout(); fig.savefig(OUT / "shortcut_probe.png", dpi=160); plt.close(fig)

    # 3) 最差家族（n>=10）
    X, order = load_cache(CACHE)
    rows = read_manifest(MANIFEST)
    by_sha = {r["sha256"].lower(): r for r in rows}
    fixed = [(i, by_sha[s]) for i, s in enumerate(order) if by_sha.get(s, {}).get("split") == "fixed_test"]
    fixed = [(i, r) for i, r in fixed if float(X[i, :, 32].sum()) >= 1]
    model = load_model(MODEL / "model.pt")
    logits = predict(model, X[np.asarray([i for i, _ in fixed])].astype(np.float32)) / temp
    probs = sigmoid(logits)
    fam = defaultdict(list)
    for (_, r), p in zip(fixed, probs):
        if int(r["label"]) == 1:
            fam[r.get("family", "Unknown")].append(float(p >= val_thr))
    items = [(k, float(np.mean(v)), len(v)) for k, v in fam.items() if len(v) >= 10]
    items.sort(key=lambda x: (x[1], x[0]))
    items = items[:15]
    fig, ax = plt.subplots(figsize=(10, 5.2))
    if items:
        names = [k[:30] for k, _, _ in items]
        vals = [v for _, v, _ in items]
        ns = [n for _, _, n in items]
        ax.barh(range(len(items)), vals, color="#c53030")
        ax.set_yticks(range(len(items))); ax.set_yticklabels(names, fontsize=7)
        for i, (v, n) in enumerate(zip(vals, ns)):
            ax.text(min(v + 0.01, 0.99), i, f"{v:.2f} (n={n})", va="center", fontsize=7)
        ax.set_xlim(0, 1.05)
    ax.set_xlabel("recall @ val 1%FPR threshold")
    ax.set_title("Worst families with n>=10 (fixed test)")
    ax.invert_yaxis()
    fig.tight_layout(); fig.savefig(OUT / "worst_families.png", dpi=160); plt.close(fig)

    # 4) 时间/白/源偏移：双面板
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.2))
    t = metrics["temporal_test"]
    vals = [t["recall_at_0.5"], t["recall_at_val_threshold"]]
    ax1.bar(["@0.5", "@val 1%FPR"], vals, color=["#2b6cb0", "#2f855a"])
    for i, v in enumerate(vals):
        ax1.text(i, v + 0.01, f"{v:.3f}", ha="center")
    ax1.set_ylim(0, 1.05); ax1.set_title("Temporal test recall (n=448)")
    w = metrics["white_vendor_test"]
    vals2 = [w["fpr_at_0.5"], w["fpr_at_val_threshold"]]
    ax2.bar(["@0.5", "@val 1%FPR"], vals2, color=["#dd6b20", "#c53030"])
    for i, v in enumerate(vals2):
        ax2.text(i, v + 0.001, f"{v:.4f}", ha="center")
    ax2.set_title("White vendor FPR (n=367)")
    ax2.set_ylim(0, max(0.01, max(vals2) * 1.5))
    fig.tight_layout(); fig.savefig(OUT / "temporal_white.png", dpi=160); plt.close(fig)

    print("wrote extra charts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
