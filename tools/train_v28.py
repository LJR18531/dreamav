"""v28：黑 80,000 训练（余下测试）+ 白 88,000 训练（余下测试），行级 1:1.1。

黑池 = Malware.2024.12 89,917 + Bazaar.2026.09 Windows PE 4,872（去重后按特征可用）
白池 = 白候选 85,484 + v22 良性 12,436 + 安装包内层/用户新增（全部可用特征）
测试：黑剩余 + 白剩余；另用 live_heldout/live_oct/benign_hn/benign_4k 做独立评估。
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.models.tree import DEFAULT_PARAMS, lgb_feature_names  # noqa: E402

CACHE = ROOT / "data" / "cache" / "v10"
EVAL = ROOT / "data" / "cache" / "v10_eval"
CORPUS = ROOT / "data" / "corpus"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
FIG = REPORTS / "v28"
SEED = 20261126
N_BLACK_TRAIN = 80_000
N_WHITE_TRAIN = int(round(N_BLACK_TRAIN * 1.1))


def load(p: Path) -> dict:
    z = np.load(p, allow_pickle=False)
    return {k: z[k] for k in z.files}


def stable(sha: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()


def metrics(yt, s):
    from sklearn.metrics import roc_auc_score, average_precision_score
    out = {"n": int(len(yt))}
    if len(np.unique(yt)) == 2:
        out["auc"] = round(float(roc_auc_score(yt, s)), 6)
        out["ap"] = round(float(average_precision_score(yt, s)), 6)
        out["recall_at_fpr1pct"] = round(float((s[yt == 1] >= np.quantile(s[yt == 0], 0.99)).mean()), 4)
    if (yt == 0).any():
        out["fp_at_075"] = round(float((s[yt == 0] >= 0.75).mean()), 4)
    if (yt == 1).any():
        out["detect_at_075"] = round(float((s[yt == 1] >= 0.75).mean()), 4)
    return out


def main() -> int:
    t0 = time.time()
    FIG.mkdir(parents=True, exist_ok=True)
    names = list(lgb_feature_names())
    v25 = load(CACHE / "v25" / "features.npz")
    v22 = load(CACHE / "v22_clean" / "features.npz")
    bp = CACHE / "v27" / "blacks.npz"
    if not bp.exists():
        bp = CACHE / "v27" / "blacks.partial.npz"
    black_old = load(bp)
    # 用 v25 旧黑样本补齐到 8 万（部分大文件未提取完）
    v25b = np.flatnonzero(v25["y"] == 1)
    black_old = {"X": np.vstack([black_old["X"], v25["X"][v25b]]),
                 "sha": np.concatenate([black_old["sha"], v25["sha"][v25b]]),
                 "family": np.concatenate([black_old["family"], np.asarray(["v25_old"] * len(v25b))])}
    bazaar = load(CACHE / "v27" / "bazaar_windows.npz")
    print("loaded", flush=True)

    # 白池
    z25_w = np.flatnonzero(v25["y"] == 0)
    Xw = np.vstack([v25["X"][z25_w], v22["X"][v22["y"].astype(int) == 0]]).astype(np.float32)
    sha_w = np.concatenate([v25["sha"][z25_w], v22["sha"][v22["y"].astype(int) == 0]])
    order_w = np.argsort([stable(str(s), "v28white") for s in sha_w])
    Xw, sha_w = Xw[order_w], sha_w[order_w]
    print("white pool", Xw.shape, flush=True)

    # 黑池
    Xb = np.vstack([black_old["X"], bazaar["X"]]).astype(np.float32)
    sha_b = np.concatenate([black_old["sha"], bazaar["sha"]])
    fam_b = np.concatenate([black_old["family"], bazaar["family"]])
    seen = set()
    keep = []
    for i, s in enumerate(sha_b):
        s = str(s)
        if s in seen:
            continue
        seen.add(s); keep.append(i)
    Xb, sha_b, fam_b = Xb[keep], sha_b[keep], fam_b[keep]
    order_b = np.argsort([stable(str(s), "v28black") for s in sha_b])
    Xb, sha_b, fam_b = Xb[order_b], sha_b[order_b], fam_b[order_b]
    print("black pool", Xb.shape, flush=True)

    n_btrain = min(N_BLACK_TRAIN, len(sha_b))
    n_wtrain = min(N_WHITE_TRAIN, len(sha_w))
    if n_wtrain < int(round(n_btrain * 1.1)):
        n_wtrain = min(len(sha_w), int(round(n_btrain * 1.1)))
    X_train = np.vstack([Xb[:n_btrain], Xw[:n_wtrain]]).astype(np.float32)
    y_train = np.concatenate([np.ones(n_btrain, np.int8), np.zeros(n_wtrain, np.int8)])
    X_test = np.vstack([Xb[n_btrain:], Xw[n_wtrain:]]).astype(np.float32)
    y_test = np.concatenate([np.ones(len(Xb) - n_btrain, np.int8), np.zeros(len(Xw) - n_wtrain, np.int8)])
    print(f"train black={n_btrain} white={n_wtrain} test black={len(Xb)-n_btrain} white={len(Xw)-n_wtrain}",
          flush=True)

    rng = np.random.default_rng(SEED)
    idx = np.arange(len(X_train)); rng.shuffle(idx)
    val_n = max(2000, int(len(idx) * 0.04))
    val_idx, tr_idx = idx[:val_n], idx[val_n:]
    params = dict(DEFAULT_PARAMS); params.update(num_threads=8, verbose=-1, seed=SEED)
    history: dict = {}
    booster = lgb.train(params, lgb.Dataset(X_train[tr_idx], label=y_train[tr_idx]),
                        num_boost_round=300,
                        valid_sets=[lgb.Dataset(X_train[val_idx], label=y_train[val_idx])],
                        valid_names=["valid"],
                        callbacks=[lgb.record_evaluation(history), lgb.early_stopping(50, verbose=False),
                                   lgb.log_evaluation(0)])
    print("trees", booster.num_trees(), "best", booster.best_iteration, f"{time.time()-t0:.0f}s", flush=True)
    booster.save_model(str(MODELS / "tree_v28.txt"))

    s_test = booster.predict(X_test)
    live = load(EVAL / "live_heldout" / "features.npz")
    oct_ = load(EVAL / "live_oct_heldout" / "features.npz")
    b13 = load(EVAL / "benign_13397" / "features.npz")
    b4 = load(EVAL / "benign_4k" / "features.npz")
    hn = {(r.get("sha256") or "").lower() for r in
          csv.DictReader(open(CORPUS / "manifest_benign_hn_eval.csv", encoding="utf-8", errors="replace"))}
    b13sha = np.asarray([str(s).lower() for s in b13["sha"]])
    hnm = np.array([s in hn for s in b13sha])
    res = {
        "v28_test": metrics(y_test, s_test),
        "live_heldout": metrics(live["y"], booster.predict(live["X"])),
        "live_oct": metrics(oct_["y"], booster.predict(oct_["X"])),
        "benign_hn6775": metrics(b13["y"][hnm], booster.predict(b13["X"][hnm])),
        "benign_4k": metrics(b4["y"], booster.predict(b4["X"])),
    }
    all_s = booster.predict(Xb)
    fam_stats = {}
    for f in np.unique(fam_b):
        m = fam_b == f
        if int(m.sum()) < 30: continue
        fam_stats[str(f)] = {"n": int(m.sum()), "detect_at_075": round(float((all_s[m] >= 0.75).mean()), 4)}
    res["family_all_black"] = dict(sorted(fam_stats.items(), key=lambda kv: -kv[1]["n"])[:20])
    res["corpus"] = {"black_train": int(n_btrain), "white_train": int(n_wtrain),
                     "black_test": int(len(Xb) - n_btrain), "white_test": int(len(Xw) - n_wtrain),
                     "ratio": round(n_wtrain / n_btrain, 4)}
    print({k: v for k, v in res.items() if k != "family_all_black"}, flush=True)
    (REPORTS / "train_v28.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import (average_precision_score, confusion_matrix, precision_recall_curve,
                                 roc_curve, auc as auc_fn)
    plt.rcParams["figure.dpi"] = 140

    def save(fig, name):
        fig.tight_layout(); fig.savefig(FIG / name); plt.close(fig)

    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.bar(["black train", "white train"], [n_btrain, n_wtrain], color=["#d62728", "#2ca02c"])
    for i, v in enumerate([n_btrain, n_wtrain]):
        ax.text(i, v + 1000, f"{v:,}", ha="center", fontsize=8)
    ax.set_title("v28 training corpus (target 1:1.1)")
    save(fig, "corpus_ratio.png")

    fig, ax1 = plt.subplots(figsize=(6, 3.4))
    its = np.arange(1, len(history["valid"]["auc"]) + 1)
    ax1.plot(its, history["valid"]["auc"], color="#2ca02c")
    ax1.set_xlabel("iteration"); ax1.set_ylabel("valid AUC", color="#2ca02c")
    ax2 = ax1.twinx(); ax2.plot(its, history["valid"]["binary_logloss"], color="#d62728")
    ax2.set_ylabel("valid logloss", color="#d62728"); ax1.set_title("v28 training curve")
    save(fig, "training_curve.png")

    y_mix = np.concatenate([live["y"], b13["y"][hnm]])
    s_mix = np.concatenate([booster.predict(live["X"]), booster.predict(b13["X"][hnm])])
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8))
    for name, yy, ss in (("v28 test", y_test, s_test), ("live vs benign_hn", y_mix, s_mix)):
        fpr, tpr, _ = roc_curve(yy, ss)
        axes[0].plot(fpr, tpr, label=f"{name} (AUC {auc_fn(fpr, tpr):.4f})")
        prec, rec, _ = precision_recall_curve(yy, ss)
        axes[1].plot(rec, prec, label=f"{name} (AP {average_precision_score(yy, ss):.4f})")
    axes[0].set_xlabel("FPR"); axes[0].set_ylabel("TPR"); axes[0].set_title("ROC"); axes[0].legend(fontsize=7)
    axes[1].set_xlabel("Recall"); axes[1].set_ylabel("Precision"); axes[1].set_title("PR"); axes[1].legend(fontsize=7)
    save(fig, "roc_pr.png")

    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.hist(s_test[y_test == 0], bins=60, range=(0, 1), alpha=0.6, label="benign", color="#2ca02c")
    ax.hist(s_test[y_test == 1], bins=60, range=(0, 1), alpha=0.6, label="malware", color="#d62728")
    ax.set_yscale("log"); ax.set_xlabel("score"); ax.set_ylabel("count (log)")
    ax.set_title("v28 test score distribution"); ax.legend(fontsize=8)
    save(fig, "score_distribution.png")

    ths = np.linspace(0.05, 0.95, 19)
    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.plot(ths, [(s_test[y_test == 1] >= t).mean() for t in ths], label="recall (test)")
    ax.plot(ths, [(s_test[y_test == 0] >= t).mean() for t in ths], label="FPR (test benign)")
    sl = booster.predict(live["X"])
    ax.plot(ths, [(sl >= t).mean() for t in ths], "--", label="recall (live)")
    ax.set_xlabel("threshold"); ax.set_ylabel("rate"); ax.set_title("threshold sweep"); ax.legend(fontsize=7)
    save(fig, "threshold_sweep.png")

    if res["family_all_black"]:
        fig, ax = plt.subplots(figsize=(8, 4.5))
        fams = list(res["family_all_black"])
        vals = [res["family_all_black"][f]["detect_at_075"] * 100 for f in fams]
        ns = [res["family_all_black"][f]["n"] for f in fams]
        ax.barh(fams[::-1], vals[::-1], color="#4c72b0")
        for i, (v, n) in enumerate(zip(vals[::-1], ns[::-1])):
            ax.text(v + 0.5, i, f"{v:.0f}% (n={n})", va="center", fontsize=6)
        ax.set_xlim(0, 108); ax.set_xlabel("detection @0.75 (%)")
        ax.set_title("v28 detection by family")
        save(fig, "family_detection.png")

    imp = booster.feature_importance(importance_type="gain")
    order = np.argsort(imp)[-20:]
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.barh([names[i] for i in order], imp[order], color="#8172b2")
    ax.set_xlabel("gain"); ax.set_title("top-20 feature importance (v28)")
    save(fig, "feature_importance.png")

    pred = (s_test >= 0.75).astype(int)
    cm = confusion_matrix(y_test, pred)
    fig, ax = plt.subplots(figsize=(4, 3.6))
    ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, cm[i, j], ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black")
    ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
    ax.set_xticklabels(["clean", "malicious"]); ax.set_yticklabels(["benign", "malware"])
    ax.set_title("v28 test confusion @0.75")
    save(fig, "confusion_matrix.png")

    v20 = lgb.Booster(model_file=str(MODELS / "tree_v20_hdr.txt"))
    v20_rates = {"live": round(float((v20.predict(live["X"]) >= 0.75).mean()), 4),
                 "oct": round(float((v20.predict(oct_["X"]) >= 0.75).mean()), 4),
                 "hn": round(float((v20.predict(b13["X"][hnm]) >= 0.75).mean()), 4),
                 "b4": round(float((v20.predict(b4["X"]) >= 0.75).mean()), 4)}
    res["v20_hdr"] = v20_rates
    (REPORTS / "train_v28.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    fig, ax = plt.subplots(figsize=(7, 3.2))
    labels = ["v28 test det.", "live recall", "live_oct", "hn FP", "b4 FP"]
    v28v = [res["v28_test"].get("detect_at_075", 0) * 100,
            res["live_heldout"].get("detect_at_075", 0) * 100,
            res["live_oct"].get("detect_at_075", 0) * 100,
            res["benign_hn6775"].get("fp_at_075", 0) * 100,
            res["benign_4k"].get("fp_at_075", 0) * 100]
    v20v = [0, v20_rates["live"] * 100, v20_rates["oct"] * 100, v20_rates["hn"] * 100, v20_rates["b4"] * 100]
    x = np.arange(len(labels)); w = 0.36
    ax.bar(x - w / 2, v28v, w, label="v28", color="#4c72b0")
    ax.bar(x + w / 2, v20v, w, label="v20_hdr", color="#c44e52")
    ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=7)
    ax.set_ylabel("rate (%)"); ax.set_title("v28 vs v20_hdr"); ax.legend(fontsize=8)
    save(fig, "comparison_v20.png")

    meta = {"feature_set": "dreamav-pe-v5-nostamp", "dim": len(names), "num_trees": booster.num_trees(),
            "seed": SEED, "threshold": 0.75, "black_train": int(n_btrain), "white_train": int(n_wtrain),
            "ratio": 1.1, "corpus": res["corpus"]}
    (MODELS / "tree_v28.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"done {time.time()-t0:.0f}s {FIG}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
