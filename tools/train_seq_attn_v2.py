"""训练 seq_attn v2（段感知双向 Transformer），并在同一 v29 fixed test 上对比。

核心协议：
* fixed_test 复用 v29_clean split 的 test sha，保证与 v29 同口径；
* temporal_test（新 MalwareBazaar/Bazaar/incoming 的时间隔离）只看召回；
* white_vendor_test（VLC/PuTTY 等整供应商留出）只看误报；
* 训练侧做 token/特征/整段 dropout、shortcut 反事实增广、一致性损失；
* 额外跑 shortcut probe（清零 checksum/debug/时间戳等）衡量捷径依赖。

用法::

    .venv\\Scripts\\python.exe tools\\train_seq_attn_v2.py --epochs 8 --threads 8
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn.functional as F
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.features.seq_tokenizer_v2 import FEATURE_DIM, SEQ_LEN, TRAILER_START  # noqa: E402
from dreamav.models.seq_attn_v2 import (  # noqa: E402
    SeqAttnV2Classifier,
    SeqAttnV2Config,
    export_onnx,
    save_model,
)
from dreamav.pipeline import split_indices_grouped  # noqa: E402

DEFAULT_CACHE = ROOT / "data/cache/seq_attn_v30"
DEFAULT_MANIFEST = ROOT / "data/corpus/manifest_v30_attention.csv"
DEFAULT_OUT = ROOT / "data/models/seq_attn_v2/v30"
OLD_CACHE = ROOT / "data/cache/seq_attn_v29_clean"
OLD_MODEL = ROOT / "data/models/seq_attn/v29_clean/model.pt"

# shortcut 位置：checksum(150,f0)、debug dir(158,f0)、timestamp(148,f0)、
# .NET(151,f0)、summary 的 cert/debug/checksum/is_dll/rich(168,f4/f5/f11/f13/f3)
SHORTCUT_CELLS = ((150, 0), (148, 0), (151, 0), (158, 0), (168, 3), (168, 4), (168, 5), (168, 11), (168, 13))
DROP_SEGMENTS = ((0, 16), (16, 48), (48, 80), (80, 144))  # section/dll/func/window


LOG_PATH = ROOT / "data/reports/seq_attn_v2_train.log"


def log(msg: str) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception:
        pass


def read_manifest(path: Path) -> list[dict]:
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def load_cache(path: Path) -> tuple[np.ndarray, list[str]]:
    z = np.load(path / "features.npz", allow_pickle=False)
    order = [k for k in z.files if not k.startswith("__")]
    X = np.empty((len(order), SEQ_LEN, FEATURE_DIM + 1), dtype=np.float16)
    for i, sha in enumerate(order):
        X[i] = z[sha]
    z.close()
    return X, order


def sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.asarray(x, dtype=np.float64)))


def threshold_for_fpr(benign: np.ndarray, target: float = 0.01) -> tuple[float, int]:
    b = np.sort(np.asarray(benign, dtype=np.float64))[::-1]
    allowed = int(math.floor(target * len(b)))
    if allowed <= 0:
        return float(np.nextafter(b[0], np.inf)) if len(b) else 0.5, 0
    return float(np.nextafter(b[allowed - 1], np.inf)), allowed


def threshold_for_recall(mal: np.ndarray, target: float = 0.95) -> float:
    m = np.sort(np.asarray(mal, dtype=np.float64))[::-1]
    need = int(math.ceil(target * len(m)))
    return float(m[need - 1])


def ece(y: np.ndarray, prob: np.ndarray, bins: int = 10) -> float:
    y = np.asarray(y, dtype=np.float64)
    prob = np.asarray(prob, dtype=np.float64)
    edges = np.linspace(0.0, 1.0, bins + 1)
    total = 0.0
    for i in range(bins):
        mask = (prob >= edges[i]) & (prob < edges[i + 1] if i + 1 < bins else prob <= edges[i + 1])
        if not mask.any():
            continue
        total += abs(prob[mask].mean() - y[mask].mean()) * mask.mean()
    return float(total)


def binary_metrics(y: np.ndarray, logits: np.ndarray) -> dict[str, Any]:
    prob = sigmoid(logits)
    pos, neg = prob[y == 1], prob[y == 0]
    auc = float(roc_auc_score(y, prob)) if 0 < y.sum() < len(y) else 0.5
    thr_fpr, allowed = threshold_for_fpr(neg, 0.01)
    thr_rec = threshold_for_recall(pos, 0.95)
    return {
        "n": int(len(y)), "positives": int(y.sum()), "negatives": int(len(y) - y.sum()),
        "auc": auc, "average_precision": float(average_precision_score(y, prob)),
        "recall_at_fpr_1pct": float((pos >= thr_fpr).mean()),
        "threshold_at_fpr_1pct": thr_fpr,
        "fpr_at_threshold_1pct": float((neg >= thr_fpr).mean()),
        "allowed_benign_fp": allowed,
        "fpr_at_recall_95pct": float((neg >= thr_rec).mean()),
        "threshold_at_recall_95pct": thr_rec,
        "ece": ece(y, prob),
        "prob_mean": float(prob.mean()), "prob_std": float(prob.std()),
    }


def at_threshold(y: np.ndarray, logits: np.ndarray, thr: float) -> dict[str, float]:
    prob = sigmoid(logits)
    pos, neg = prob[y == 1], prob[y == 0]
    return {
        "threshold": float(thr),
        "recall": float((pos >= thr).mean()) if len(pos) else 0.0,
        "fpr": float((neg >= thr).mean()) if len(neg) else 0.0,
        "n": int(len(y)),
    }


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> list[float]:
    if n <= 0:
        return [0.0, 0.0]
    p = k / n
    den = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(max(0.0, p * (1 - p) / n + z * z / (4 * n * n))) / den
    return [max(0.0, centre - half), min(1.0, centre + half)]


def bootstrap_ci(y: np.ndarray, logits: np.ndarray, n: int = 500, seed: int = 0) -> dict[str, Any]:
    rng = np.random.default_rng(seed)
    pos, neg = np.where(y == 1)[0], np.where(y == 0)[0]
    aucs, recs = [], []
    for _ in range(n):
        pi = rng.choice(pos, size=len(pos), replace=True)
        ni = rng.choice(neg, size=len(neg), replace=True)
        idx = np.concatenate([pi, ni])
        yy = y[idx]
        ll = logits[idx]
        try:
            aucs.append(roc_auc_score(yy, sigmoid(ll)))
            thr, _ = threshold_for_fpr(sigmoid(ll[yy == 0]), 0.01)
            recs.append(float((sigmoid(ll[yy == 1]) >= thr).mean()))
        except Exception:
            continue
    def ci(v):
        return [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] if v else [0.0, 0.0]
    return {"auc_ci95": ci(aucs), "recall_at_fpr1_ci95": ci(recs), "bootstrap": n}


def masked_accuracy(y: np.ndarray, logits: np.ndarray) -> float:
    return float(((sigmoid(logits) >= 0.5) == y).mean())


def augment(x: torch.Tensor, rng: random.Random, shortcut_only: bool = False) -> torch.Tensor:
    """训练增广：特征/ token / 段 dropout + shortcut 反事实。"""
    out = x.clone()
    b = out.shape[0]
    if not shortcut_only:
        # 特征 dropout（8%）
        feat_keep = (torch.rand(b, SEQ_LEN, FEATURE_DIM, device=out.device) > 0.08).float()
        out[..., :FEATURE_DIM] *= feat_keep
        # 段内 token dropout（只动 section/dll/func/window）
        for start, end in DROP_SEGMENTS:
            drop = (torch.rand(b, end - start, device=out.device) < 0.06).float()
            out[:, start:end, FEATURE_DIM] *= (1.0 - drop)
        # 整段 dropout（2%）
        if rng.random() < 0.35:
            start, end = rng.choice(DROP_SEGMENTS)
            if rng.random() < 0.5:
                out[:, start:end, FEATURE_DIM] = 0.0
    # shortcut 反事实（35% 样本，逐 cell 随机 0/1）
    if rng.random() < 0.35:
        choose = torch.rand(b, device=out.device) < 0.35
        for pos, dim in SHORTCUT_CELLS:
            vals = torch.randint(0, 2, (b,), device=out.device, dtype=out.dtype)
            out[choose, pos, dim] = vals[choose]
    # 额外的 summary 布尔位整组 dropout：强迫模型保留非 shortcut 证据
    if not shortcut_only and rng.random() < 0.50:
        for dim in (3, 4, 5, 11, 13):
            out[:, 168, dim] = 0.0
    return out


def probe(x: torch.Tensor) -> torch.Tensor:
    """推理期 shortcut probe：把可疑捷径位清零。"""
    out = x.clone()
    for pos, dim in SHORTCUT_CELLS:
        out[:, pos, dim] = 0.0
    return out


def predict(model: SeqAttnV2Classifier, X: np.ndarray | torch.Tensor, batch: int = 256) -> np.ndarray:
    model.eval()
    if isinstance(X, np.ndarray):
        X = torch.from_numpy(X.astype(np.float32, copy=False))
    out = np.empty(len(X), dtype=np.float32)
    with torch.no_grad():
        for start in range(0, len(X), batch):
            out[start : start + batch] = model(X[start : start + batch]).numpy()
    return out


def fit_temperature(logits: np.ndarray, y: np.ndarray) -> float:
    best_t, best_loss = 1.0, float("inf")
    # 0.05–10 对数网格：旧 0.5–3 在 smoke 上触下界，会掩盖校准失败
    for t in np.geomspace(0.05, 10.0, 121):
        loss = float(F.binary_cross_entropy_with_logits(
            torch.from_numpy((logits / t).astype(np.float32)),
            torch.from_numpy(y.astype(np.float32)),
        ).item())
        if loss < best_loss:
            best_loss, best_t = loss, float(t)
    return best_t


def balance_train(rows: list[dict], rng: random.Random, ratio_white_per_black: float = 1.1) -> list[dict]:
    mal = [r for r in rows if int(r["label"]) == 1]
    ben = [r for r in rows if int(r["label"]) == 0]
    target_mal = int(round(len(ben) / max(1e-6, ratio_white_per_black)))
    if len(mal) > target_mal:
        rng.shuffle(mal)
        per = Counter()
        keep = []
        for r in mal:
            fam = (r.get("family") or "_unknown").lower()
            if per[fam] >= 10000:
                continue
            per[fam] += 1
            keep.append(r)
            if len(keep) >= target_mal:
                break
        mal = keep
    out = mal + ben
    rng.shuffle(out)
    return out


def plot_all(out_dir: Path, history: list[dict], fixed: dict, baseline: dict, temporal: dict,
             white: dict, probe_m: dict, families: dict, gates: dict, threshold_data: dict) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out_dir.mkdir(parents=True, exist_ok=True)
    # 1 training curves
    fig, ax1 = plt.subplots(figsize=(8, 4.5))
    ep = [h["epoch"] for h in history]
    ax1.plot(ep, [h["train_loss"] for h in history], label="train loss", color="#2b6cb0")
    ax1.plot(ep, [h["val_loss"] for h in history], label="val loss", color="#c53030")
    ax1.set_xlabel("epoch"); ax1.set_ylabel("loss"); ax1.legend(loc="upper right")
    ax2 = ax1.twinx()
    ax2.plot(ep, [h["val_auc"] for h in history], label="val AUC", color="#2f855a", linestyle="--")
    ax2.set_ylabel("val AUC"); ax2.set_ylim(0.8, 1.0)
    fig.tight_layout(); fig.savefig(out_dir / "training_curves.png", dpi=160); plt.close(fig)

    # 2 ROC/PR
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))
    for name, d, color in (("v2 fixed", fixed, "#2b6cb0"), ("v29 fixed", baseline, "#c53030")):
        if d.get("fpr") and d.get("tpr"):
            ax1.plot(d["fpr"], d["tpr"], label=f"{name} AUC={d['auc']:.4f}", color=color)
    ax1.plot([0, 1], [0, 1], "--", color="#999", linewidth=1)
    ax1.set_xlabel("FPR"); ax1.set_ylabel("TPR"); ax1.set_title("ROC (fixed test)"); ax1.legend(loc="lower right")
    if fixed.get("pr_recall") and fixed.get("pr_precision"):
        ax2.plot(fixed["pr_recall"], fixed["pr_precision"], color="#2b6cb0", label=f"v2 AP={fixed['average_precision']:.4f}")
    if baseline.get("pr_recall") and baseline.get("pr_precision"):
        ax2.plot(baseline["pr_recall"], baseline["pr_precision"], color="#c53030", label=f"v29 AP={baseline['average_precision']:.4f}")
    ax2.set_xlabel("Recall"); ax2.set_ylabel("Precision"); ax2.set_title("PR (fixed test)"); ax2.legend(loc="lower left")
    fig.tight_layout(); fig.savefig(out_dir / "roc_pr.png", dpi=160); plt.close(fig)

    # 3 threshold sweep
    fig, ax1 = plt.subplots(figsize=(8, 4.5))
    ax1.plot(threshold_data["thresholds"], threshold_data["recall"], label="recall (mal)", color="#2b6cb0")
    ax1.plot(threshold_data["thresholds"], threshold_data["fpr"], label="FPR (benign)", color="#c53030")
    ax1.set_xlabel("threshold"); ax1.set_ylabel("rate"); ax1.set_title("Threshold sweep (fixed test)"); ax1.legend()
    fig.tight_layout(); fig.savefig(out_dir / "threshold_sweep.png", dpi=160); plt.close(fig)

    # 4 shortcut probe
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    labels = ["AUC", "recall@1%FPR"]
    clean_vals = [fixed["auc"], fixed["recall_at_fpr_1pct"]]
    probe_vals = [probe_m["auc"], probe_m["recall_at_fpr_1pct"]]
    x = np.arange(len(labels)); w = 0.35
    ax.bar(x - w / 2, clean_vals, w, label="clean", color="#2b6cb0")
    ax.bar(x + w / 2, probe_vals, w, label="shortcut probe", color="#dd6b20")
    ax.set_xticks(x); ax.set_xticklabels(labels); ax.set_ylim(0, 1.05)
    for i, (a, b) in enumerate(zip(clean_vals, probe_vals)):
        ax.text(i - w / 2, a + 0.01, f"{a:.3f}", ha="center", fontsize=8)
        ax.text(i + w / 2, b + 0.01, f"{b:.3f}", ha="center", fontsize=8)
    ax.set_title("Shortcut probe: zero checksum/debug/timestamp/.NET/summary flags")
    ax.legend(); fig.tight_layout(); fig.savefig(out_dir / "shortcut_probe.png", dpi=160); plt.close(fig)

    # 5 family recall
    fam_items = sorted(families.items(), key=lambda kv: kv[1][0], reverse=True)[:15]
    if fam_items:
        fig, ax = plt.subplots(figsize=(9, 5))
        names = [k[:28] for k, _ in fam_items]
        vals = [v[0] for _, v in fam_items]
        ns = [v[1] for _, v in fam_items]
        ax.barh(range(len(names)), vals, color="#2f855a")
        ax.set_yticks(range(len(names))); ax.set_yticklabels(names, fontsize=7)
        ax.set_xlim(0, 1.05); ax.set_xlabel("recall @ fixed threshold")
        for i, (v, n) in enumerate(zip(vals, ns)):
            ax.text(v + 0.01, i, f"{v:.2f} (n={n})", va="center", fontsize=7)
        ax.invert_yaxis(); ax.set_title("Per-family recall (fixed test, top 15)")
        fig.tight_layout(); fig.savefig(out_dir / "per_family_recall.png", dpi=160); plt.close(fig)

    # 6 segment gates
    fig, ax = plt.subplots(figsize=(8, 4.2))
    seg_names = ["section", "dll", "func", "window", "header", "dir", "summary"]
    mal_g = np.asarray(gates.get("mal", [0] * 7), dtype=float)
    ben_g = np.asarray(gates.get("benign", [0] * 7), dtype=float)
    x = np.arange(len(seg_names)); w = 0.38
    ax.bar(x - w / 2, mal_g, w, label="malware", color="#c53030")
    ax.bar(x + w / 2, ben_g, w, label="benign", color="#2b6cb0")
    ax.set_xticks(x); ax.set_xticklabels(seg_names, rotation=20)
    ax.set_ylabel("mean sigmoid gate"); ax.set_title("Segment gates (v2)"); ax.legend()
    fig.tight_layout(); fig.savefig(out_dir / "segment_gates.png", dpi=160); plt.close(fig)

    # 7 temporal / white summary
    fig, ax = plt.subplots(figsize=(7, 4))
    names = ["temporal\nrecall", "white vendor\nFPR"]
    vals = [temporal.get("recall_at_fixed_threshold", 0.0), white.get("fpr_at_fixed_threshold", 0.0)]
    colors = ["#2f855a", "#c53030"]
    ax.bar(names, vals, color=colors)
    for i, v in enumerate(vals):
        ax.text(i, v + 0.01, f"{v:.3f}", ha="center")
    ax.set_ylim(0, 1.05); ax.set_title("Temporal / vendor-isolated checks")
    fig.tight_layout(); fig.savefig(out_dir / "temporal_white.png", dpi=160); plt.close(fig)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=str(DEFAULT_CACHE))
    ap.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--epochs", type=int, default=8)
    ap.add_argument("--batch", type=int, default=128)
    ap.add_argument("--lr", type=float, default=8e-4)
    ap.add_argument("--weight-decay", type=float, default=1e-4)
    ap.add_argument("--label-smoothing", type=float, default=0.02)
    ap.add_argument("--grad-clip", type=float, default=1.0)
    ap.add_argument("--d-model", type=int, default=96)
    ap.add_argument("--layers", type=int, default=3)
    ap.add_argument("--heads", type=int, default=6)
    ap.add_argument("--ffn-mult", type=int, default=3)
    ap.add_argument("--dropout", type=float, default=0.1)
    ap.add_argument("--drop-path", type=float, default=0.1)
    ap.add_argument("--pma-queries", type=int, default=4)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--seed", type=int, default=20261127)
    ap.add_argument("--patience", type=int, default=3)
    ap.add_argument("--min-epochs", type=int, default=3)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--max-train", type=int, default=0, help="仅 smoke：限制训练样本数")
    ap.add_argument("--init", default="", help="从已有 v2 checkpoint 微调（state_dict）")
    ap.add_argument("--no-consistency", action="store_true")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    torch.manual_seed(args.seed)
    np.random.seed(args.seed)
    random.seed(args.seed)
    if args.threads > 0:
        torch.set_num_threads(args.threads)
    rng = random.Random(args.seed)

    log(f"loading cache {args.cache}")
    X, order = load_cache(Path(args.cache))
    manifest = read_manifest(Path(args.manifest))
    by_sha = {r["sha256"].lower(): r for r in manifest}
    log(f"cache {len(order)} / manifest {len(manifest)}")

    def subset(split_name: str):
        rows, xs = [], []
        for i, sha in enumerate(order):
            r = by_sha.get(sha)
            if r is None or r["split"] != split_name:
                continue
            if float(X[i, :, FEATURE_DIM].sum()) < 1.0:
                continue
            rows.append(r); xs.append(i)
        return rows, np.asarray(xs, dtype=np.int64)

    train_rows, train_idx = subset("train_pool")
    fixed_rows, fixed_idx = subset("fixed_test")
    temp_rows, temp_idx = subset("temporal_test")
    white_rows, white_idx = subset("white_vendor_test")
    log(f"usable: train_pool {len(train_idx)} fixed {len(fixed_idx)} temporal {len(temp_idx)} white_vendor {len(white_idx)}")
    if len(train_idx) < 1000 or len(fixed_idx) < 200:
        raise SystemExit("可用样本不足")

    # 训练/验证切分（家族隔离 val；fixed/temporal/white 不参与）
    y_train_all = np.asarray([int(r["label"]) for r in train_rows], dtype=np.int64)
    fam_train_all = np.asarray([r.get("family", "Unknown") for r in train_rows])
    tr2, va2, held = split_indices_grouped(y_train_all, fam_train_all, test_ratio=0.08, seed=args.seed + 1)
    val_rows = [train_rows[i] for i in va2]
    train_rows = [train_rows[i] for i in tr2]
    train_rows = balance_train(train_rows, rng, 1.1)
    if args.max_train and len(train_rows) > args.max_train:
        train_rows = train_rows[: args.max_train]
    idx_map = {sha: i for i, sha in enumerate(order)}
    train_idx = np.asarray([idx_map[r["sha256"].lower()] for r in train_rows], dtype=np.int64)
    val_idx = np.asarray([idx_map[r["sha256"].lower()] for r in val_rows], dtype=np.int64)
    log(f"split: train {len(train_idx)} val {len(val_idx)} held_families {len(held)}")
    log(f"train labels {dict(Counter(int(r['label']) for r in train_rows))} val labels {dict(Counter(int(r['label']) for r in val_rows))}")

    X_train = torch.from_numpy(np.ascontiguousarray(X[train_idx], dtype=np.float32))
    y_train = torch.from_numpy(np.asarray([int(r["label"]) for r in train_rows], dtype=np.float32))
    X_val = X[val_idx].astype(np.float32)
    y_val = np.asarray([int(r["label"]) for r in val_rows], dtype=np.int64)
    X_fixed = X[fixed_idx].astype(np.float32)
    y_fixed = np.asarray([int(r["label"]) for r in fixed_rows], dtype=np.int64)
    X_temp = X[temp_idx].astype(np.float32)
    X_white = X[white_idx].astype(np.float32)
    # v5 有 10 万条；X(float16) + X_train(float32) 同时驻留会 OOM。
    del X
    import gc
    gc.collect()

    cfg = SeqAttnV2Config(
        d_model=args.d_model, layers=args.layers, heads=args.heads,
        ffn_mult=args.ffn_mult, dropout=args.dropout, drop_path=args.drop_path,
        pma_queries=args.pma_queries,
    )
    model = SeqAttnV2Classifier(cfg)
    if args.init:
        payload = torch.load(args.init, map_location="cpu", weights_only=True)
        state = payload.get("state_dict", payload) if isinstance(payload, dict) else payload
        model.load_state_dict(state)
        log(f"init from {args.init}")
    n_params = sum(p.numel() for p in model.parameters())
    log(f"model params {n_params:,} cfg {cfg.to_dict()}")

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=args.weight_decay)
    steps_per_epoch = math.ceil(len(train_idx) / args.batch)
    total_steps = steps_per_epoch * args.epochs
    warmup = max(1, int(total_steps * 0.05))

    def lr_lambda(step: int) -> float:
        if step < warmup:
            return step / warmup
        progress = (step - warmup) / max(1, total_steps - warmup)
        return 0.05 + 0.95 * 0.5 * (1.0 + math.cos(math.pi * progress))

    scheduler = torch.optim.lr_scheduler.LambdaLR(optimizer, lr_lambda)
    best_state = None
    best_val_auc = -1.0
    best_epoch = 0
    stale = 0
    history: list[dict] = []
    started = time.time()

    for epoch in range(1, args.epochs + 1):
        model.train()
        perm = np.random.permutation(len(train_idx))
        epoch_loss, n_seen = 0.0, 0
        t0 = time.time()
        for start in range(0, len(perm), args.batch):
            batch = perm[start : start + args.batch]
            xb = X_train[batch]
            yb = y_train[batch]
            target = yb * (1.0 - args.label_smoothing) + 0.5 * args.label_smoothing
            optimizer.zero_grad(set_to_none=True)
            logits = model(xb)
            loss = F.binary_cross_entropy_with_logits(logits, target)
            # 一致性 / shortcut 不变性：增广视图只做 no_grad 教师，不建第二张
            # 反向图（CPU 内存有限；之前 4 个视图同时反传导致 job runner 崩溃）。
            if not args.no_consistency and rng.random() < 0.30:
                with torch.no_grad():
                    xa = augment(xb, rng)
                    la = model(xa)
                loss = loss + 0.10 * F.mse_loss(torch.sigmoid(logits), torch.sigmoid(la))
            if not args.no_consistency and rng.random() < 0.20:
                with torch.no_grad():
                    xs = augment(xb, rng, shortcut_only=True)
                    ls = model(xs)
                loss = loss + 0.20 * F.mse_loss(torch.sigmoid(logits), torch.sigmoid(ls))
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), args.grad_clip)
            optimizer.step()
            scheduler.step()
            epoch_loss += float(loss.item()) * len(batch)
            n_seen += len(batch)
        train_loss = epoch_loss / max(1, n_seen)
        val_logits = predict(model, X_val)
        val_auc = float(roc_auc_score(y_val, sigmoid(val_logits))) if 0 < y_val.sum() < len(y_val) else 0.5
        val_loss = float(F.binary_cross_entropy_with_logits(
            torch.from_numpy(val_logits.astype(np.float32)), torch.from_numpy(y_val.astype(np.float32))
        ).item())
        secs = time.time() - t0
        history.append({"epoch": epoch, "train_loss": round(train_loss, 5), "val_loss": round(val_loss, 5),
                        "val_auc": round(val_auc, 5), "seconds": round(secs, 1)})
        improved = val_auc > best_val_auc + 1e-6
        if improved:
            best_val_auc, best_epoch = val_auc, epoch
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
            stale = 0
            # 每个 epoch 落盘，防止会话/进程中断后全部重训
            save_model(model, out / "model.best.pt", meta={"epoch": epoch, "val_auc": val_auc})
        else:
            stale += 1
        (out / "history.json").write_text(json.dumps(history, indent=2, ensure_ascii=False), encoding="utf-8")
        log(f"epoch {epoch:02d}/{args.epochs} loss {train_loss:.4f} val_loss {val_loss:.4f} "
            f"val_auc {val_auc:.4f} {secs:.0f}s{' *best*' if improved else ''}")
        if stale >= args.patience and epoch >= args.min_epochs:
            log(f"early stop at epoch {epoch}, best {best_epoch}")
            break
    train_seconds = time.time() - started
    if best_state is not None:
        model.load_state_dict(best_state)
    model.eval()

    # 评估
    fixed_logits = predict(model, X_fixed)
    temp_logits = predict(model, X_temp)
    white_logits = predict(model, X_white)
    fixed_m = binary_metrics(y_fixed, fixed_logits)
    temp_m = {
        "n": int(len(X_temp)),
        "recall_at_0.5": float((sigmoid(temp_logits) >= 0.5).mean()) if len(temp_logits) else 0.0,
    }
    white_m = {
        "n": int(len(X_white)),
        "fpr_at_0.5": float((sigmoid(white_logits) >= 0.5).mean()) if len(white_logits) else 0.0,
    }

    # 温度校准（val）；阈值只用 val 良性定，fixed/temporal/white 都用这个阈值，
    # 避免「在 fixed test 上挑 1%FPR 阈值再评其它集」的跨集泄漏。
    val_logits2 = predict(model, X_val)
    temp = fit_temperature(val_logits2, y_val)
    fixed_cal = fixed_logits / temp
    fixed_m_cal = binary_metrics(y_fixed, fixed_cal)  # 仅作固定协议对照（test 自身阈值）
    val_prob = sigmoid(val_logits2 / temp)
    val_thr, _ = threshold_for_fpr(val_prob[y_val == 0], 0.01)
    fixed_at_val = at_threshold(y_fixed, fixed_cal, val_thr)
    temp_at_val = at_threshold(np.ones(len(temp_logits), dtype=np.int64), temp_logits / temp, val_thr)
    white_at_val = at_threshold(np.zeros(len(white_logits), dtype=np.int64), white_logits / temp, val_thr)
    temp_m["recall_at_val_threshold"] = temp_at_val["recall"]
    white_m["fpr_at_val_threshold"] = white_at_val["fpr"]
    temp_m["recall_at_fixed_threshold"] = temp_at_val["recall"]  # 兼容旧图字段
    white_m["fpr_at_fixed_threshold"] = white_at_val["fpr"]
    temp_m["recall_wilson95"] = wilson_ci(int(round(temp_at_val["recall"] * temp_at_val["n"])), temp_at_val["n"])
    white_m["fpr_wilson95"] = wilson_ci(int(round(white_at_val["fpr"] * white_at_val["n"])), white_at_val["n"])
    white_m["fpr_0_wilson_upper"] = white_m["fpr_wilson95"][1]

    # shortcut probe（test 协议 + val 阈值两套）
    probe_logits = predict(model, probe(torch.from_numpy(X_fixed)))
    probe_m = binary_metrics(y_fixed, probe_logits / temp)
    probe_m["at_val_threshold"] = at_threshold(y_fixed, probe_logits / temp, val_thr)
    probe_m["note"] = "checksum/debug/timestamp/.NET/summary flags zeroed at inference"

    # per-family recall
    fam_stats: dict[str, list] = defaultdict(list)
    for r, lg in zip(fixed_rows, fixed_logits):
        if int(r["label"]) == 1:
            fam_stats[r.get("family", "Unknown")].append(float(sigmoid(lg / temp) >= val_thr))
    families = {k: [float(np.mean(v)), len(v)] for k, v in fam_stats.items()}

    # segment gates
    gates = {"mal": [], "benign": []}
    with torch.no_grad():
        for name, mask in (("mal", y_fixed == 1), ("benign", y_fixed == 0)):
            idx = np.where(mask)[0][:256]
            if len(idx) == 0:
                continue
            _, aux = model(torch.from_numpy(X_fixed[idx]), return_aux=True)
            g = aux["seg_gate"].mean(dim=0).numpy().tolist()
            gates[name] = g
    gates["names"] = ["section", "dll", "func", "window", "header", "dir", "summary"]

    # 家族干净 fixed 子集：fixed 的恶意家族不得在训练集出现
    train_fams = {r.get("family", "Unknown") for r in train_rows if int(r["label"]) == 1}
    clean_pos = [i for i, r in enumerate(fixed_rows) if int(r["label"]) == 0 or r.get("family", "Unknown") not in train_fams]
    clean_idx = fixed_idx[np.asarray(clean_pos, dtype=np.int64)]
    clean_y = y_fixed[np.asarray(clean_pos, dtype=np.int64)]
    clean_logits = predict(model, X[clean_idx].astype(np.float32)) / temp
    fixed_clean_m = binary_metrics(clean_y, clean_logits)
    fixed_clean_m["at_val_threshold"] = at_threshold(clean_y, clean_logits, val_thr)

    # threshold sweep / ROC / PR
    thresholds = np.linspace(0.02, 0.98, 97)
    probs_f = sigmoid(fixed_logits / temp)
    recall_curve = [float((probs_f[y_fixed == 1] >= t).mean()) for t in thresholds]
    fpr_curve = [float((probs_f[y_fixed == 0] >= t).mean()) for t in thresholds]
    fpr, tpr = [], []
    for t in np.linspace(0, 1, 201):
        fpr.append(float((probs_f[y_fixed == 0] >= t).mean()))
        tpr.append(float((probs_f[y_fixed == 1] >= t).mean()))
    order_pr = np.argsort(-probs_f)
    y_sorted = y_fixed[order_pr]
    tp = np.cumsum(y_sorted)
    precision = tp / np.arange(1, len(y_sorted) + 1)
    recall = tp / max(1, y_sorted.sum())
    fixed_plot = dict(fixed_m_cal)
    fixed_plot.update({"fpr": fpr, "tpr": tpr, "pr_precision": precision.tolist(), "pr_recall": recall.tolist()})

    # v29 基线（同一 fixed test sha，如果旧缓存存在）
    baseline: dict[str, Any] = {}
    try:
        from dreamav.models.seq_attn import SeqAttnClassifier, load_model as load_v1

        old_model = load_v1(OLD_MODEL)
        z = np.load(OLD_CACHE / "features.npz", allow_pickle=False)
        old_keys = {k for k in z.files if not k.startswith("__")}
        keep_rows = [r for r in fixed_rows if r["sha256"].lower() in old_keys]
        old_X = np.stack([z[r["sha256"].lower()] for r in keep_rows])
        z.close()
        if len(old_X) > 100:
            old_logits = predict(old_model, old_X)
            ym = np.asarray([int(r["label"]) for r in keep_rows], dtype=np.int64)
            bm = binary_metrics(ym, old_logits)
            old_prob = sigmoid(old_logits)
            bf, bt = [], []
            for t in np.linspace(0, 1, 201):
                bf.append(float((old_prob[ym == 0] >= t).mean()))
                bt.append(float((old_prob[ym == 1] >= t).mean()))
            # 同一批 sha 上重算 v2，避免 v2 3,582 vs v29 3,584 的口径差
            keep_pos = [i for i, r in enumerate(fixed_rows) if r["sha256"].lower() in old_keys]
            v2_same = fixed_logits[np.asarray(keep_pos, dtype=np.int64)] / temp
            baseline = bm
            baseline.update({
                "fpr": bf, "tpr": bt, "n_eval": int(len(ym)), "model": str(OLD_MODEL),
                "v2_same_subset": binary_metrics(ym, v2_same),
                "same_subset_n": int(len(ym)),
            })
            log(f"baseline v29 on same fixed test: AUC {bm['auc']:.4f} recall@1%FPR {bm['recall_at_fpr_1pct']:.4f}")
        else:
            raise RuntimeError(f"v29 baseline 可用交集过少: {len(old_X)}")
    except Exception as exc:
        raise RuntimeError(f"v29 baseline 评估失败，不能静默出对比图: {type(exc).__name__}: {exc}") from exc

    # 保存
    save_model(model, out / "model.pt", meta={"tag": "v30", "params": n_params, "val_auc": best_val_auc})
    onnx_info = {}
    try:
        onnx_info = export_onnx(model, out / "model.onnx")
        import onnxruntime as ort

        sess = ort.InferenceSession(str(out / "model.onnx"), providers=["CPUExecutionProvider"])
        real = X_fixed[:8].astype(np.float32)
        real_out = sess.run(None, {"tokens": real})[0].reshape(-1)
        with torch.no_grad():
            real_ref = model(torch.from_numpy(real)).detach().numpy().reshape(-1)
        onnx_info["real_max_abs_diff"] = float(np.max(np.abs(real_out - real_ref)))
        onnx_info["real_verified"] = bool(np.allclose(real_out, real_ref, atol=1e-4, rtol=0.0))
        log(f"ONNX {onnx_info.get('size_mb')}MB diff {onnx_info.get('max_abs_diff')} "
            f"real diff {onnx_info['real_max_abs_diff']}")
    except Exception as exc:
        raise RuntimeError(f"ONNX 导出/真实数据复验失败: {type(exc).__name__}: {exc}") from exc

    metrics = {
        "tag": "v30", "params": n_params, "config": cfg.to_dict(),
        "fixed_test": fixed_m, "fixed_test_calibrated": fixed_m_cal,
        "fixed_at_val_threshold": fixed_at_val,
        "fixed_family_clean": fixed_clean_m,
        "temporal_test": temp_m, "white_vendor_test": white_m,
        "shortcut_probe": probe_m,
        "temperature": temp, "val_threshold_at_fpr1": float(val_thr),
        "bootstrap": bootstrap_ci(y_fixed, fixed_cal),
        "baseline_v29": baseline,
        "segments": gates,
        "train_seconds": round(train_seconds, 1),
        "epochs_run": len(history), "best_epoch": best_epoch, "best_val_auc": best_val_auc,
        "history": history, "onnx": onnx_info,
        "data": {
            "train": len(train_idx), "val": len(val_idx),
            "fixed_test": int(len(fixed_idx)), "temporal_test": int(len(temp_idx)),
            "white_vendor_test": int(len(white_idx)),
            "train_labels": dict(Counter(int(r["label"]) for r in train_rows)),
            "val_labels": dict(Counter(int(r["label"]) for r in val_rows)),
        },
    }
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    split_payload = {
        "seed": args.seed,
        "fixed_test_sha": [r["sha256"] for r in fixed_rows],
        "temporal_test_sha": [r["sha256"] for r in temp_rows],
        "white_vendor_test_sha": [r["sha256"] for r in white_rows],
        "train_sha": [r["sha256"] for r in train_rows],
        "val_sha": [r["sha256"] for r in val_rows],
        "n": {"train": len(train_rows), "val": len(val_rows), "fixed": len(fixed_rows),
              "temporal": len(temp_rows), "white_vendor": len(white_rows)},
    }
    (out / "split.json").write_text(json.dumps(split_payload, ensure_ascii=False), encoding="utf-8")
    (out / "meta.json").write_text(json.dumps({
        "tool": "tools/train_seq_attn_v2.py",
        "manifest": str(Path(args.manifest)),
        "cache": str(Path(args.cache)),
        "config": cfg.to_dict(),
        "args": vars(args),
        "data": metrics["data"],
        "note": "fixed_test 复用 v29_clean test sha；v29 基线在同一批 sha 上重跑",
    }, indent=2, ensure_ascii=False), encoding="utf-8")

    plot_all(
        ROOT / "data/reports/seq_attn_v2",
        history, fixed_plot, baseline, temp_m, white_m, probe_m, families, gates,
        {"thresholds": thresholds.tolist(), "recall": recall_curve, "fpr": fpr_curve},
    )
    log(f"fixed AUC {fixed_m_cal['auc']:.4f} recall@1%FPR {fixed_m_cal['recall_at_fpr_1pct']:.4f} "
        f"ECE {fixed_m_cal['ece']:.4f} temp {temp:.2f}")
    log(f"temporal recall@valThr {temp_m['recall_at_val_threshold']:.4f} "
        f"white vendor FPR@valThr {white_m['fpr_at_val_threshold']:.4f} "
        f"(Wilson95 {white_m['fpr_wilson95']})")
    log(f"family-clean fixed n={fixed_clean_m['n']} AUC {fixed_clean_m['auc']:.4f} "
        f"recall@1%FPR {fixed_clean_m['recall_at_fpr_1pct']:.4f}")
    log(f"probe AUC {probe_m['auc']:.4f} recall@1%FPR {probe_m['recall_at_fpr_1pct']:.4f}")
    log(f"done -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
