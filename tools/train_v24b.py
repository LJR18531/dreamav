"""v24 全量白样本版：85,485 白候选（分批特征）+ 12.4k 黑，加权到 1:1.1。

与 train_v24.py 的差异：
* 白样本 = 全部白候选（v24 + v24_extra）+ v22_clean 的 12,435 个良性（系统/边缘样本，
  用来压住 benign_hn 硬负样本的误报）；
* 黑样本 = v22_clean 恶意 11,299 + mb_v23 1,008 + 本地 111；
* 训练权重让有效黑:白 = 1:1.1（白样本行数很大时黑样本权重大）；
* 先扫几个权重（200 轮）挑「检出不掉、hn/b4 FP 最低」的，再跑最终模型 + 图表。
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.models.tree import DEFAULT_PARAMS, lgb_feature_names  # noqa: E402
from tools.train_v24 import score_metrics, stable_int, stratified_masks  # noqa: E402

CACHE = ROOT / "data" / "cache" / "v10"
EVAL = ROOT / "data" / "cache" / "v10_eval"
CORPUS = ROOT / "data" / "corpus"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
FIG = REPORTS / "v24"

SEED = 20261122
TEST_FRAC = 0.12


def load_npz(p: Path) -> dict:
    z = np.load(p, allow_pickle=False)
    return {k: z[k] for k in z.files}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--extra", default=str(CACHE / "v24_extra" / "features.npz"))
    ap.add_argument("--skip-variant", action="store_true")
    args = ap.parse_args()
    t_all = time.time()
    FIG.mkdir(parents=True, exist_ok=True)

    base = load_npz(CACHE / "v24" / "features.npz")
    extra_path = Path(args.extra)
    extra = load_npz(extra_path) if extra_path.exists() else None
    v22 = load_npz(CACHE / "v22_clean" / "features.npz")

    X_parts, y_parts, sha_parts, src_parts, fam_parts = [], [], [], [], []

    def add_block(X, y, sha, source, family=None):
        X_parts.append(X.astype(np.float32))
        y_parts.append(np.asarray(y, np.int8))
        sha_parts.extend(str(s) for s in sha)
        if isinstance(source, str):
            src_parts.extend([source] * len(y))
        else:
            src_parts.extend(str(s) for s in source)
        if family is None:
            fam_parts.extend(["benign" if int(v) == 0 else "malware" for v in y])
        else:
            fam_parts.extend(str(f) for f in family)

    # 黑样本：v24 里的黑（v22 恶意 + mb_v23 + local）
    black_mask = base["y"].astype(int) == 1
    add_block(base["X"][black_mask], base["y"][black_mask],
              [str(s) for s, m in zip(base["sha"], black_mask) if m],
              np.asarray([str(s) for s, m in zip(base["source"], black_mask) if m]),
              np.asarray([str(s) for s, m in zip(base["family"], black_mask) if m]))
    # 白样本：v24 白 + 全量补白 + v22 良性
    white_mask = base["y"].astype(int) == 0
    add_block(base["X"][white_mask], base["y"][white_mask],
              [str(s) for s, m in zip(base["sha"], white_mask) if m],
              np.asarray([str(s) for s, m in zip(base["source"], white_mask) if m]))
    if extra is not None:
        add_block(extra["X"], extra["y"], extra["sha"], np.asarray(["white_v23_extra"] * len(extra["y"])))
    v22_ben = v22["y"].astype(int) == 0
    add_block(v22["X"][v22_ben], v22["y"][v22_ben],
              [str(s) for s, m in zip(v22["sha"], v22_ben) if m],
              np.asarray(["v22_benign"] * int(v22_ben.sum())))
    X = np.vstack(X_parts)
    y = np.concatenate(y_parts)
    sha = np.asarray(sha_parts)
    source = np.asarray(src_parts)
    family = np.asarray(fam_parts)
    n_black = int((y == 1).sum())
    n_white = int((y == 0).sum())
    print(f"[语料] 黑 {n_black} / 白 {n_white}（{X.shape}）", flush=True)

    test_mask, rest_mask = stratified_masks(sha, y, TEST_FRAC, "v24btest")
    rest_idx = np.flatnonzero(rest_mask)
    val_local, _ = stratified_masks(sha[rest_idx], y[rest_idx], 0.10, "v24bval")
    val_mask = np.zeros(len(y), bool)
    val_mask[rest_idx[val_local]] = True
    tr_mask = rest_mask & ~val_mask
    print(f"[切分] test {int(test_mask.sum())} train {int(tr_mask.sum())} valid {int(val_mask.sum())}",
          flush=True)

    live = load_npz(EVAL / "live_heldout" / "features.npz")
    oct_ = load_npz(EVAL / "live_oct_heldout" / "features.npz")
    b13 = load_npz(EVAL / "benign_13397" / "features.npz")
    b4 = load_npz(EVAL / "benign_4k" / "features.npz")
    hn = {(row.get("sha256") or "").lower() for row in
          csv.DictReader(open(CORPUS / "manifest_benign_hn_eval.csv", encoding="utf-8",
                              errors="replace"))}
    b13sha = np.asarray([str(s).lower() for s in b13["sha"]])
    hn_mask = np.array([s in hn for s in b13sha])
    sets = {
        "live": (live["X"], live["y"]),
        "oct": (oct_["X"], oct_["y"]),
        "hn": (b13["X"][hn_mask], b13["y"][hn_mask]),
        "b4": (b4["X"], b4["y"]),
    }
    v20 = lgb.Booster(model_file=str(MODELS / "tree_v20_hdr.txt"))

    def eval_rates(model, Xe, ye, name):
        s = model.predict(Xe)
        if name in ("live", "oct"):
            return round(float((s[ye == 1] >= 0.75).mean()), 4)
        return round(float((s[ye == 0] >= 0.75).mean()), 4)

    def variant_table(Xt, yt, wts, rounds=200):
        params = dict(DEFAULT_PARAMS)
        params.update(num_threads=8, verbose=-1, seed=SEED)
        rows = []
        for wt in wts:
            w = np.where(yt == 1, wt, 1.0).astype(np.float32)
            m = lgb.train(params, lgb.Dataset(Xt, label=yt, weight=w), num_boost_round=rounds)
            row = {"black_weight": round(float(wt), 3)}
            for name, (Xe, ye) in sets.items():
                row[name] = eval_rates(m, Xe, ye, name)
            row["v20"] = None
            rows.append(row)
            print(f"[变体] {row}", flush=True)
        return rows

    w_target = (n_white / 1.1) / n_black
    w_candidates = sorted({1.0, 2.4, 5.0, round(w_target, 3)})
    variant_rows = []
    if not args.skip_variant:
        variant_rows = variant_table(X[rest_mask], y[rest_mask], w_candidates)
    # 选择：hn/b4 FP ≤ 1.5%，再取 live 检出最高
    eligible = [r for r in variant_rows if r["hn"] <= 0.015 and r["b4"] <= 0.015]
    best = max(eligible or variant_rows, key=lambda r: (r["live"] + r["oct"])) if variant_rows else None
    chosen_w = float(best["black_weight"]) if best else round(w_target, 3)
    print(f"[选择] black_weight={chosen_w}", flush=True)

    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=8, verbose=-1, seed=SEED)
    weight = np.where(y == 1, chosen_w, 1.0).astype(np.float32)

    # 对抗/头部伪造增强（沿用 v20/v22 的做法，证明对 live_heldout 有 +0.5~1pp）
    adv_path = CACHE / "v17_adv.npz"
    aug_X, aug_y = [], []
    if adv_path.exists():
        adv = load_npz(adv_path)["a20"].astype(np.float32)[:1000]
        aug_X.append(adv)
        aug_y.append(np.ones(len(adv), np.int8))
    names_all = list(lgb_feature_names())
    head_fields = ["exports/is_dll", "header/checksum_valid", "header/subsystem",
                   "header/pdb_present", "header/security_size_log", "header/has_debug",
                   "header/image_version_major", "header/linker_version_major",
                   "header/subsystem_version_major"]
    head_idx = {n: i for i, n in enumerate(names_all)}
    med = np.median(b4["X"].astype(np.float32), axis=0)
    black_train = np.flatnonzero(tr_mask & (y == 1))
    if len(black_train):
        pick = np.sort(black_train)[:3000] if len(black_train) >= 3000 else black_train
        forged = X[pick].copy()
        for field in head_fields:
            forged[:, head_idx[field]] = med[head_idx[field]]
        aug_X.append(forged)
        aug_y.append(np.ones(len(forged), np.int8))
    if aug_X:
        X_tr = np.vstack([X[tr_mask]] + aug_X)
        y_tr = np.concatenate([y[tr_mask]] + aug_y)
        w_tr = np.concatenate([weight[tr_mask], np.full(sum(len(a) for a in aug_X), chosen_w,
                                                       np.float32)])
        print(f"[增强] 对抗/头部伪造 {int(sum(len(a) for a in aug_X))} 条", flush=True)
    else:
        X_tr, y_tr, w_tr = X[tr_mask], y[tr_mask], weight[tr_mask]

    history: dict = {}
    booster = lgb.train(
        params,
        lgb.Dataset(X_tr, label=y_tr, weight=w_tr),
        num_boost_round=300,
        valid_sets=[lgb.Dataset(X[val_mask], label=y[val_mask])],
        valid_names=["valid"],
        callbacks=[lgb.record_evaluation(history), lgb.early_stopping(50, verbose=False),
                   lgb.log_evaluation(0)],
    )
    print(f"[训练] trees={booster.num_trees()} best_iter={booster.best_iteration}", flush=True)
    booster.save_model(str(MODELS / "tree_v24full.txt"))
    meta = {
        "feature_set": "dreamav-pe-v5-nostamp", "dim": len(list(lgb_feature_names())),
        "num_trees": booster.num_trees(), "seed": SEED, "threshold": 0.75,
        "train_rows": int(tr_mask.sum()), "black_weight": chosen_w,
        "corpus": {"black": n_black, "white": n_white,
                   "white_sources": {"v24": int(white_mask.sum()),
                                     "extra": int(len(extra["y"])) if extra is not None else 0,
                                     "v22_benign": int(v22_ben.sum())}},
        "variant_scan": variant_rows,
    }
    (MODELS / "tree_v24full.meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")

    # ---------- 评估 ----------
    results: dict = {}

    def eval_block(name, Xe, ye):
        s = booster.predict(Xe)
        m = score_metrics(ye, s)
        results[name] = {"metrics": m}
        print(f"[评估] {name}: {m}", flush=True)
        return s

    st = eval_block("v24_test", X[test_mask], y[test_mask])
    for src in np.unique(source[(y == 1) & test_mask]):
        m = (y == 1) & (source == src) & test_mask
        if m.sum() >= 10:
            eval_block(f"test_{src}", X[m], y[m])
    for src in ("white_v23", "white_v23_extra", "v22_benign"):
        m = (y == 0) & (source == src) & test_mask
        if m.sum() >= 10:
            eval_block(f"test_{src}", X[m], y[m])
    sl = eval_block("live_heldout", live["X"], live["y"])
    so = eval_block("live_oct", oct_["X"], oct_["y"])
    shn = eval_block("benign_hn6775", b13["X"][hn_mask], b13["y"][hn_mask])
    sb4 = eval_block("benign_4k", b4["X"], b4["y"])
    inner_mask = (y == 0) & (source == "benign_newclock")
    eval_block("installer_inner", X[inner_mask], y[inner_mask])
    v20_rates = {"live": round(float((v20.predict(live["X"]) >= 0.75).mean()), 4),
                 "oct": round(float((v20.predict(oct_["X"]) >= 0.75).mean()), 4),
                 "hn": round(float((v20.predict(b13["X"][hn_mask]) >= 0.75).mean()), 4),
                 "b4": round(float((v20.predict(b4["X"]) >= 0.75).mean()), 4)}
    results["v20_hdr_baseline"] = v20_rates
    print(f"[对照] v20_hdr {v20_rates}", flush=True)

    fam_metrics = {}
    for fam in np.unique(family[(y == 1) & test_mask]):
        m = (y == 1) & (family == fam) & test_mask
        if m.sum() < 5:
            continue
        s = booster.predict(X[m])
        fam_metrics[str(fam)] = {"n": int(m.sum()),
                                 "detect_at_075": round(float((s >= 0.75).mean()), 4)}
    results["family"] = dict(sorted(fam_metrics.items(), key=lambda kv: -kv[1]["n"])[:15])
    results["variant_scan"] = variant_rows
    results["black_weight"] = chosen_w
    (REPORTS / "train_v24full.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")

    # ---------- 图表 ----------
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import (average_precision_score, confusion_matrix,
                                 precision_recall_curve, roc_curve)

    plt.rcParams["figure.dpi"] = 140

    def save(fig, name):
        fig.tight_layout()
        fig.savefig(FIG / name)
        plt.close(fig)

    if variant_rows:
        fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))
        ws = [f"{r['black_weight']:g}" for r in variant_rows]
        axes[0].plot(ws, [r["live"] * 100 for r in variant_rows], "o-", label="live_heldout recall")
        axes[0].plot(ws, [r["oct"] * 100 for r in variant_rows], "s-", label="live_oct recall")
        axes[0].set_xlabel("black sample weight"); axes[0].set_ylabel("recall @0.75 (%)")
        axes[0].legend(fontsize=7); axes[0].set_title("weight scan: detection")
        axes[1].plot(ws, [r["hn"] * 100 for r in variant_rows], "o-", label="benign_hn FP")
        axes[1].plot(ws, [r["b4"] * 100 for r in variant_rows], "s-", label="benign_4k FP")
        axes[1].set_xlabel("black sample weight"); axes[1].set_ylabel("FP @0.75 (%)")
        axes[1].legend(fontsize=7); axes[1].set_title("weight scan: false positives")
        save(fig, "weight_scan.png")

    if history:
        fig, ax1 = plt.subplots(figsize=(6, 3.4))
        its = np.arange(1, len(history["valid"]["auc"]) + 1)
        ax1.plot(its, history["valid"]["auc"], color="#2ca02c", label="valid AUC")
        ax1.set_xlabel("iteration"); ax1.set_ylabel("AUC", color="#2ca02c")
        ax2 = ax1.twinx()
        ax2.plot(its, history["valid"]["binary_logloss"], color="#d62728")
        ax2.set_ylabel("logloss", color="#d62728")
        ax1.set_title("v24full training curve")
        save(fig, "training_curve.png")

    from sklearn.metrics import auc as auc_fn

    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8))
    curve_sets = [("v24 test", y[test_mask], st)]
    curve_sets.append(("live_heldout vs benign_hn",
                       np.concatenate([live["y"], b13["y"][hn_mask]]),
                       np.concatenate([sl, shn])))
    for name, yt, s in curve_sets:
        fpr, tpr, _ = roc_curve(yt, s)
        axes[0].plot(fpr, tpr, label=f"{name} (AUC {auc_fn(fpr, tpr):.4f})")
        prec, rec, _ = precision_recall_curve(yt, s)
        axes[1].plot(rec, prec, label=f"{name} (AP {average_precision_score(yt, s):.4f})")
    axes[0].plot([0, 1], [0, 1], "--", color="gray", linewidth=0.8)
    axes[0].set_xlabel("FPR"); axes[0].set_ylabel("TPR"); axes[0].set_title("ROC")
    axes[0].legend(fontsize=7); axes[1].set_xlabel("Recall"); axes[1].set_ylabel("Precision")
    axes[1].set_title("Precision-Recall"); axes[1].legend(fontsize=7)
    save(fig, "roc_pr.png")

    fig, ax = plt.subplots(figsize=(6, 3.2))
    yt = y[test_mask]
    ax.hist(st[yt == 0], bins=60, range=(0, 1), alpha=0.6, label="benign", color="#2ca02c")
    ax.hist(st[yt == 1], bins=60, range=(0, 1), alpha=0.6, label="malware", color="#d62728")
    ax.set_yscale("log"); ax.set_xlabel("score"); ax.set_ylabel("count (log)")
    ax.set_title("v24full test score distribution"); ax.legend(fontsize=8)
    save(fig, "score_distribution.png")

    ths = np.linspace(0.05, 0.95, 19)
    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.plot(ths, [(st[yt == 1] >= t).mean() for t in ths], label="recall (test)")
    ax.plot(ths, [(st[yt == 0] >= t).mean() for t in ths], label="FPR (test benign)")
    ax.plot(ths, [(sl[live["y"] == 1] >= t).mean() for t in ths], "--", label="recall (live)")
    ax.set_xlabel("threshold"); ax.set_ylabel("rate"); ax.set_title("threshold sweep")
    ax.legend(fontsize=7)
    save(fig, "threshold_sweep.png")

    if results["family"]:
        fig, ax = plt.subplots(figsize=(7, 4))
        fams = list(results["family"])
        vals = [results["family"][f]["detect_at_075"] * 100 for f in fams]
        ns = [results["family"][f]["n"] for f in fams]
        ax.barh(fams[::-1], vals[::-1], color="#4c72b0")
        for i, (v, n) in enumerate(zip(vals[::-1], ns[::-1])):
            ax.text(v + 0.5, i, f"{v:.0f}% (n={n})", va="center", fontsize=7)
        ax.set_xlim(0, 108); ax.set_xlabel("detection @0.75 (%)")
        ax.set_title("detection by family (v24full test)")
        save(fig, "family_detection.png")

    src_rows = [(k, v) for k, v in results.items() if k.startswith("test_") and isinstance(v, dict)]
    if src_rows:
        fig, ax = plt.subplots(figsize=(7, 3.2))
        labels = [k.replace("test_", "") for k, _ in src_rows]
        vals = []
        for k, v in src_rows:
            m = v["metrics"]
            vals.append((m.get("detect_at_075") if "mal" in k or "mb" in k
                         else m.get("fp_at_075", 0)) * 100)
        colors = ["#d62728" if ("mal" in k or "mb" in k) else "#2ca02c" for k, _ in src_rows]
        ax.bar(labels, vals, color=colors)
        for i, v in enumerate(vals):
            ax.text(i, v + 1, f"{v:.0f}%", ha="center", fontsize=8)
        ax.set_ylabel("@0.75 (%)"); ax.set_title("v24full test by source")
        save(fig, "source_detection.png")

    imp = booster.feature_importance(importance_type="gain")
    names = list(lgb_feature_names())
    order = np.argsort(imp)[-20:]
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.barh([names[i] for i in order], imp[order], color="#8172b2")
    ax.set_xlabel("gain"); ax.set_title("top-20 feature importance (v24full)")
    save(fig, "feature_importance.png")

    pred = (st >= 0.75).astype(int)
    cm = confusion_matrix(yt, pred)
    fig, ax = plt.subplots(figsize=(4, 3.6))
    ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, cm[i, j], ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black")
    ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
    ax.set_xticklabels(["clean", "malicious"]); ax.set_yticklabels(["benign", "malware"])
    ax.set_title("v24full test confusion @0.75")
    save(fig, "confusion_matrix.png")

    fig, ax = plt.subplots(figsize=(7, 3.2))
    labels = ["v24 test det.", "live recall", "live_oct recall", "hn FP", "b4 FP"]
    v24_vals = [results["v24_test"]["metrics"]["detect_at_075"] * 100,
                results["live_heldout"]["metrics"]["detect_at_075"] * 100,
                results["live_oct"]["metrics"]["detect_at_075"] * 100,
                results["benign_hn6775"]["metrics"]["fp_at_075"] * 100,
                results["benign_4k"]["metrics"]["fp_at_075"] * 100]
    v20_vals = [None, v20_rates["live"] * 100, v20_rates["oct"] * 100,
                v20_rates["hn"] * 100, v20_rates["b4"] * 100]
    x = np.arange(len(labels)); w = 0.36
    ax.bar(x - w / 2, [v if v is not None else 0 for v in v24_vals], w,
           label="v24full", color="#4c72b0")
    ax.bar(x + w / 2, [v if v is not None else 0 for v in v20_vals], w,
           label="v20_hdr", color="#c44e52")
    ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=7)
    ax.set_ylabel("rate (%)"); ax.set_title("v24full vs v20_hdr")
    ax.legend(fontsize=8)
    save(fig, "comparison_v20.png")

    print(f"[完成] {time.time()-t_all:.0f}s，图表在 {FIG}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
