"""v26：用户提供的 Malware.2024.12 黑样本 + 8 万白样本，行级黑:白 = 1:1.1。

黑：data/cache/v10/v26/blacks.npz（2024-12 每日样本包，排除 not-a-virus，PE 去重）
白：v25 特征里的白候选 + v22 良性；训练白固定 80,000 行
   = 67,565 新白候选 + 12,435 v22 良性（硬负样本，否则 hn 误报会明显升高）
训练黑固定 = round(80,000 / 1.1) = 72,727；剩余黑做 test（约 1.3k），
白 test = 剩余候选白 + NEWclock 内层 + 用户新增白（约 18k）。
所有图表输出 data/reports/v26/。
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.models.tree import DEFAULT_PARAMS, lgb_feature_names  # noqa: E402

CACHE = ROOT / "data" / "cache" / "v10"
EVAL = ROOT / "data" / "cache" / "v10_eval"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
FIG = REPORTS / "v26"
SEED = 20261124
N_WHITE_TRAIN = 80_000


def load(p: Path) -> dict:
    z = np.load(p, allow_pickle=False)
    return {k: z[k] for k in z.files}


def stable(sha: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()


def metrics(yt: np.ndarray, s: np.ndarray) -> dict:
    from sklearn.metrics import roc_auc_score, average_precision_score
    out = {"n": int(len(yt))}
    if len(np.unique(yt)) == 2:
        out["auc"] = round(float(roc_auc_score(yt, s)), 6)
        out["ap"] = round(float(average_precision_score(yt, s)), 6)
        neg = np.sort(s[yt == 0])
        out["recall_at_fpr1pct"] = round(float((s[yt == 1] >= np.quantile(neg, 0.99)).mean()), 4)
    if (yt == 0).any():
        out["fp_at_075"] = round(float((s[yt == 0] >= 0.75).mean()), 4)
    if (yt == 1).any():
        out["detect_at_075"] = round(float((s[yt == 1] >= 0.75).mean()), 4)
    return out


def main() -> int:
    t0 = time.time()
    FIG.mkdir(parents=True, exist_ok=True)
    v25 = load(CACHE / "v25" / "features.npz")
    v26b = load(CACHE / "v26" / "blacks.npz")
    v22 = load(CACHE / "v22_clean" / "features.npz")
    names = list(lgb_feature_names())

    # ---- 白 ----
    src = np.asarray([str(x) for x in v25["source"]])
    sha25 = np.asarray([str(x) for x in v25["sha"]])
    white_pool = np.flatnonzero((v25["y"] == 0) & np.isin(src, ["white_v23", "white_v23_extra"]))
    order = np.argsort([stable(str(sha25[i]), "v26white") for i in white_pool])
    white_pool = white_pool[order]
    v22_ben = np.flatnonzero(v22["y"].astype(int) == 0)
    n_new_white_train = N_WHITE_TRAIN - len(v22_ben)
    assert n_new_white_train > 0
    train_white_idx = white_pool[:n_new_white_train]
    test_white_idx = white_pool[n_new_white_train:]
    other_white = np.flatnonzero((v25["y"] == 0) & ~np.isin(src, ["white_v23", "white_v23_extra"]))
    test_white_idx = np.concatenate([test_white_idx, other_white])

    # ---- 黑 ----
    black_X = v26b["X"].astype(np.float32)
    black_sha = np.asarray([str(s) for s in v26b["sha"]])
    black_fam = np.asarray([str(s) for s in v26b["family"]])
    border = np.argsort([stable(str(s), "v26black") for s in black_sha])
    black_X, black_sha, black_fam = black_X[border], black_sha[border], black_fam[border]
    n_black_train = min(len(black_sha) - 1000, int(round(N_WHITE_TRAIN / 1.1)))
    n_white_train = N_WHITE_TRAIN
    if n_black_train < int(round(N_WHITE_TRAIN / 1.1)):
        n_white_train = int(round(n_black_train * 1.1))
    train_black_X, test_black_X = black_X[:n_black_train], black_X[n_black_train:]
    train_black_sha, test_black_sha = black_sha[:n_black_train], black_sha[n_black_train:]
    test_black_fam = black_fam[n_black_train:]
    if n_white_train != N_WHITE_TRAIN:
        train_white_idx = train_white_idx[: n_white_train - len(v22_ben)]

    X_train = np.vstack([train_black_X, v25["X"][train_white_idx], v22["X"][v22_ben]]).astype(np.float32)
    y_train = np.concatenate([np.ones(len(train_black_X), np.int8),
                              np.zeros(len(train_white_idx) + len(v22_ben), np.int8)])
    print(f"[v26] 训练 白={len(train_white_idx)+len(v22_ben)} 黑={len(train_black_X)} "
          f"比例 1:{len(train_white_idx)+len(v22_ben)/max(1,len(train_black_X)):.2f} "
          f"test 白={len(test_white_idx)} 黑={len(test_black_X)}", flush=True)

    # 内部 5% valid 早停（不改变训练比例）
    rng = np.random.default_rng(SEED)
    idx = np.arange(len(X_train))
    rng.shuffle(idx)
    val_n = max(1000, int(len(idx) * 0.05))
    val_idx, tr_idx = idx[:val_n], idx[val_n:]
    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=8, verbose=-1, seed=SEED)
    history: dict = {}
    booster = lgb.train(
        params, lgb.Dataset(X_train[tr_idx], label=y_train[tr_idx]),
        num_boost_round=300,
        valid_sets=[lgb.Dataset(X_train[val_idx], label=y_train[val_idx])],
        valid_names=["valid"],
        callbacks=[lgb.record_evaluation(history), lgb.early_stopping(50, verbose=False),
                   lgb.log_evaluation(0)],
    )
    print(f"[训练] trees={booster.num_trees()} best_iter={booster.best_iteration} "
          f"{time.time()-t0:.0f}s", flush=True)
    booster.save_model(str(MODELS / "tree_v26.txt"))

    # ---- 评估 ----
    X_test_white = v25["X"][test_white_idx]
    X_test = np.vstack([test_black_X, X_test_white])
    y_test = np.concatenate([np.ones(len(test_black_X), np.int8),
                             np.zeros(len(test_white_idx), np.int8)])
    s_test = booster.predict(X_test)

    live = load(EVAL / "live_heldout" / "features.npz")
    oct_ = load(EVAL / "live_oct_heldout" / "features.npz")
    b13 = load(EVAL / "benign_13397" / "features.npz")
    b4 = load(EVAL / "benign_4k" / "features.npz")
    hn = {(r.get("sha256") or "").lower() for r in
          csv.DictReader(open(ROOT / "data" / "corpus" / "manifest_benign_hn_eval.csv",
                              encoding="utf-8", errors="replace"))}
    b13sha = np.asarray([str(s).lower() for s in b13["sha"]])
    hn_mask = np.array([s in hn for s in b13sha])
    res = {
        "v26_test": metrics(y_test, s_test),
        "live_heldout": metrics(live["y"], booster.predict(live["X"])),
        "live_oct": metrics(oct_["y"], booster.predict(oct_["X"])),
        "benign_hn6775": metrics(b13["y"][hn_mask], booster.predict(b13["X"][hn_mask])),
        "benign_4k": metrics(b4["y"], booster.predict(b4["X"])),
    }
    # 分家族（黑 test 只覆盖被留出的尾部；同时给全部黑池的检出）
    all_black_s = booster.predict(black_X)
    fam_stats = {}
    for f in np.unique(black_fam):
        m = black_fam == f
        if int(m.sum()) < 20:
            continue
        fam_stats[str(f)] = {"n": int(m.sum()),
                             "detect_at_075": round(float((all_black_s[m] >= 0.75).mean()), 4)}
    res["family_all_black"] = dict(sorted(fam_stats.items(), key=lambda kv: -kv[1]["n"])[:20])
    res["corpus"] = {
        "black_pool": int(len(black_sha)), "black_train": int(len(train_black_X)),
        "white_train": int(len(train_white_idx) + len(v22_ben)),
        "white_train_new": int(len(train_white_idx)), "v22_benign": int(len(v22_ben)),
        "white_test": int(len(test_white_idx)), "black_test": int(len(test_black_X)),
        "ratio_black_train_to_white": round(len(train_black_X) / max(1, len(train_white_idx) + len(v22_ben)), 4),
    }
    print({k: v for k, v in res.items() if k != "family_all_black"}, flush=True)
    (REPORTS / "train_v26.json").write_text(json.dumps(res, ensure_ascii=False, indent=1),
                                            encoding="utf-8")

    # ---- 图表 ----
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import (average_precision_score, confusion_matrix,
                                 precision_recall_curve, roc_curve, auc as auc_fn)
    plt.rcParams["figure.dpi"] = 140

    def save(fig, name):
        fig.tight_layout(); fig.savefig(FIG / name); plt.close(fig)

    # 1 语料比例（行级）
    fig, ax = plt.subplots(figsize=(5.5, 3.2))
    ax.bar(["white train", "black train"], [len(train_white_idx) + len(v22_ben), len(train_black_X)],
           color=["#2ca02c", "#d62728"])
    for i, v in enumerate([len(train_white_idx) + len(v22_ben), len(train_black_X)]):
        ax.text(i, v + 500, f"{v:,}", ha="center", fontsize=8)
    ax.set_title("v26 row-level corpus (target 1:1.1)")
    save(fig, "corpus_ratio.png")

    # 2 训练曲线
    fig, ax1 = plt.subplots(figsize=(6, 3.4))
    its = np.arange(1, len(history["valid"]["auc"]) + 1)
    ax1.plot(its, history["valid"]["auc"], color="#2ca02c")
    ax1.set_xlabel("iteration"); ax1.set_ylabel("valid AUC", color="#2ca02c")
    ax2 = ax1.twinx(); ax2.plot(its, history["valid"]["binary_logloss"], color="#d62728")
    ax2.set_ylabel("valid logloss", color="#d62728"); ax1.set_title("v26 training curve")
    save(fig, "training_curve.png")

    # 3 ROC/PR
    y_mix = np.concatenate([live["y"], b13["y"][hn_mask]])
    s_mix = np.concatenate([booster.predict(live["X"]), booster.predict(b13["X"][hn_mask])])
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8))
    for name, yy, ss in (("v26 test", y_test, s_test), ("live vs benign_hn", y_mix, s_mix)):
        fpr, tpr, _ = roc_curve(yy, ss)
        axes[0].plot(fpr, tpr, label=f"{name} (AUC {auc_fn(fpr, tpr):.4f})")
        prec, rec, _ = precision_recall_curve(yy, ss)
        axes[1].plot(rec, prec, label=f"{name} (AP {average_precision_score(yy, ss):.4f})")
    axes[0].set_xlabel("FPR"); axes[0].set_ylabel("TPR"); axes[0].set_title("ROC"); axes[0].legend(fontsize=7)
    axes[1].set_xlabel("Recall"); axes[1].set_ylabel("Precision"); axes[1].set_title("PR"); axes[1].legend(fontsize=7)
    save(fig, "roc_pr.png")

    # 4 分数分布
    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.hist(s_test[y_test == 0], bins=60, range=(0, 1), alpha=0.6, label="benign", color="#2ca02c")
    ax.hist(s_test[y_test == 1], bins=60, range=(0, 1), alpha=0.6, label="malware", color="#d62728")
    ax.set_yscale("log"); ax.set_xlabel("score"); ax.set_ylabel("count (log)")
    ax.set_title("v26 test score distribution"); ax.legend(fontsize=8)
    save(fig, "score_distribution.png")

    # 5 阈值扫描
    ths = np.linspace(0.05, 0.95, 19)
    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.plot(ths, [(s_test[y_test == 1] >= t).mean() for t in ths], label="recall (test)")
    ax.plot(ths, [(s_test[y_test == 0] >= t).mean() for t in ths], label="FPR (test benign)")
    sl = booster.predict(live["X"])
    ax.plot(ths, [(sl >= t).mean() for t in ths], "--", label="recall (live)")
    ax.set_xlabel("threshold"); ax.set_ylabel("rate"); ax.set_title("threshold sweep"); ax.legend(fontsize=7)
    save(fig, "threshold_sweep.png")

    # 6 家族检出
    if res["family_all_black"]:
        fig, ax = plt.subplots(figsize=(8, 4.5))
        fams = list(res["family_all_black"])
        vals = [res["family_all_black"][f]["detect_at_075"] * 100 for f in fams]
        ns = [res["family_all_black"][f]["n"] for f in fams]
        ax.barh(fams[::-1], vals[::-1], color="#4c72b0")
        for i, (v, n) in enumerate(zip(vals[::-1], ns[::-1])):
            ax.text(v + 0.5, i, f"{v:.0f}% (n={n})", va="center", fontsize=6)
        ax.set_xlim(0, 108); ax.set_xlabel("detection @0.75 (%)")
        ax.set_title("v26 detection by family (all new blacks)")
        save(fig, "family_detection.png")

    # 7 特征重要性
    imp = booster.feature_importance(importance_type="gain")
    order = np.argsort(imp)[-20:]
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.barh([names[i] for i in order], imp[order], color="#8172b2")
    ax.set_xlabel("gain"); ax.set_title("top-20 feature importance (v26)")
    save(fig, "feature_importance.png")

    # 8 混淆矩阵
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
    ax.set_title("v26 test confusion @0.75")
    save(fig, "confusion_matrix.png")

    # 9 v20 对照
    v20 = lgb.Booster(model_file=str(MODELS / "tree_v20_hdr.txt"))
    v20_rates = {
        "live": round(float((v20.predict(live["X"]) >= 0.75).mean()), 4),
        "oct": round(float((v20.predict(oct_["X"]) >= 0.75).mean()), 4),
        "hn": round(float((v20.predict(b13["X"][hn_mask]) >= 0.75).mean()), 4),
        "b4": round(float((v20.predict(b4["X"]) >= 0.75).mean()), 4),
    }
    res["v20_hdr"] = v20_rates
    (REPORTS / "train_v26.json").write_text(json.dumps(res, ensure_ascii=False, indent=1),
                                            encoding="utf-8")
    fig, ax = plt.subplots(figsize=(7, 3.2))
    labels = ["v26 test det.", "live recall", "live_oct", "hn FP", "b4 FP"]
    v26v = [res["v26_test"].get("detect_at_075", 0) * 100,
            res["live_heldout"].get("detect_at_075", 0) * 100,
            res["live_oct"].get("detect_at_075", 0) * 100,
            res["benign_hn6775"].get("fp_at_075", 0) * 100,
            res["benign_4k"].get("fp_at_075", 0) * 100]
    v20v = [0, v20_rates["live"] * 100, v20_rates["oct"] * 100,
            v20_rates["hn"] * 100, v20_rates["b4"] * 100]
    x = np.arange(len(labels)); w = 0.36
    ax.bar(x - w / 2, v26v, w, label="v26", color="#4c72b0")
    ax.bar(x + w / 2, v20v, w, label="v20_hdr", color="#c44e52")
    ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=7)
    ax.set_ylabel("rate (%)"); ax.set_title("v26 vs v20_hdr"); ax.legend(fontsize=8)
    save(fig, "comparison_v20.png")

    meta = {"feature_set": "dreamav-pe-v5-nostamp", "dim": len(names),
            "num_trees": booster.num_trees(), "seed": SEED, "threshold": 0.75,
            "train_white": int(len(train_white_idx) + len(v22_ben)),
            "train_black": int(len(train_black_X)), "corpus": res["corpus"]}
    (MODELS / "tree_v26.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1),
                                               encoding="utf-8")
    print(f"[完成] {time.time()-t0:.0f}s 图表 {FIG}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
