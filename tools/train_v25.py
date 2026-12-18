"""v25：按用户要求「8 万白样本训练 + 其余白做测试集」，黑样本加权到 1:1.1。

语料（data/cache/v10/v25/features.npz，98,177 行）：
* 黑 12,544：v22_clean 11,299 + MalwareBazaar mb_v23 1,008 + 本地新 111 + zenodo 新 126；
* 白 85,633：白候选 85,484 + NEWclock 内层 146 + 用户新增 3（DumpDump/sha256_check/NEWclock）；
* 训练白 = 从候选（不含用户新增）里按 sha 稳定取 **80,000**，余下候选 + 用户新增 3 条
  只做 test；另加 v22 良性 12,435 条压硬负样本误报（说明见报告）；
* 黑样本加权：白权重总量/1.1/黑训练数，使**有效权重**黑:白 = 1:1.1。行级 1:1.1 需要
  约 72k 黑样本，MalwareBazaar 每日下载额度 ~1k，本轮达不到，如实记录。

图表全部重新生成到 data/reports/v25/。
"""
from __future__ import annotations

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
FIG = REPORTS / "v25"
SEED = 20261123
N_TRAIN_WHITE = 80_000


def load(p: Path) -> dict:
    z = np.load(p, allow_pickle=False)
    return {k: z[k] for k in z.files}


def stable(sha: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()


def main() -> int:
    t0 = time.time()
    FIG.mkdir(parents=True, exist_ok=True)
    data = load(CACHE / "v25" / "features.npz")
    X = data["X"].astype(np.float32)
    y = data["y"].astype(np.int8)
    sha = np.asarray([str(s) for s in data["sha"]])
    src = np.asarray([str(s) for s in data["source"]])
    fam = np.asarray([str(s) for s in data["family"]])
    print(f"[v25] {X.shape} 黑 {int((y==1).sum())} 白 {int((y==0).sum())}", flush=True)

    # ---- 划分 ----
    black_idx = np.flatnonzero(y == 1)
    rng = np.random.default_rng(SEED)
    rng.shuffle(black_idx)
    n_black_test = int(round(len(black_idx) * 0.12))
    black_test = black_idx[:n_black_test]
    black_train = black_idx[n_black_test:]

    white_idx = np.flatnonzero((y == 0) & ~np.isin(src, ["user_added_white"]))
    user_white = np.flatnonzero(src == "user_added_white")
    order = np.argsort([stable(str(sha[i]), "v25white") for i in white_idx])
    white_idx = white_idx[order]
    white_train = white_idx[:N_TRAIN_WHITE]
    white_test = np.concatenate([white_idx[N_TRAIN_WHITE:], user_white])

    # v22 良性并入训练（硬负样本）
    v22 = load(CACHE / "v22_clean" / "features.npz")
    v22_ben = np.flatnonzero(v22["y"].astype(int) == 0)
    X_extra = v22["X"][v22_ben].astype(np.float32)

    white_train_X = X[white_train]
    X_train = np.vstack([X[black_train], white_train_X, X_extra])
    y_train = np.concatenate([np.ones(len(black_train), np.int8),
                              np.zeros(len(white_train) + len(v22_ben), np.int8)])
    n_white_train = len(white_train) + len(v22_ben)
    n_black_train = len(black_train)
    black_weight = (n_white_train / 1.1) / n_black_train
    print(f"[训练] 白 {n_white_train}（候选 {len(white_train)} + v22 良性 {len(v22_ben)}）"
          f" / 黑 {n_black_train}，黑权重 {black_weight:.3f} "
          f"(有效 1:{n_white_train/(n_black_train*black_weight):.2f})", flush=True)
    print(f"[测试] 白 {len(white_test)} / 黑 {len(black_test)}", flush=True)

    # 训练集内部再切 10% valid 做早停
    idx = np.arange(len(X_train))
    rng2 = np.random.default_rng(SEED + 1)
    rng2.shuffle(idx)
    val_n = int(len(idx) * 0.10)
    val_idx, tr_idx = idx[:val_n], idx[val_n:]

    # 对抗 / 头部伪造增强（只进 train）
    names_all = list(lgb_feature_names())
    head_fields = ["exports/is_dll", "header/checksum_valid", "header/subsystem",
                   "header/pdb_present", "header/security_size_log", "header/has_debug",
                   "header/image_version_major", "header/linker_version_major",
                   "header/subsystem_version_major"]
    hi = {n: i for i, n in enumerate(names_all)}
    b4 = load(EVAL / "benign_4k" / "features.npz")
    med = np.median(b4["X"].astype(np.float32), axis=0)
    adv = load(CACHE / "v17_adv.npz")["a20"].astype(np.float32)[:1000]
    mal_tr = tr_idx[y_train[tr_idx] == 1]
    pick = np.sort(mal_tr)[:min(3000, len(mal_tr))]
    forged = X_train[pick].copy()
    for f in head_fields:
        forged[:, hi[f]] = med[hi[f]]
    X_tr = np.vstack([X_train[tr_idx], adv, forged]).astype(np.float32)
    y_tr = np.concatenate([y_train[tr_idx], np.ones(len(adv) + len(forged), np.int8)])
    w_tr = np.concatenate([np.where(y_train[tr_idx] == 1, black_weight, 1.0),
                           np.full(len(adv) + len(forged), black_weight)])
    print(f"[增强] adv {len(adv)} + header {len(forged)}", flush=True)

    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=8, verbose=-1, seed=SEED)
    history: dict = {}
    booster = lgb.train(
        params, lgb.Dataset(X_tr, label=y_tr, weight=w_tr),
        num_boost_round=300,
        valid_sets=[lgb.Dataset(X_train[val_idx], label=y_train[val_idx])],
        valid_names=["valid"],
        callbacks=[lgb.record_evaluation(history), lgb.early_stopping(50, verbose=False),
                   lgb.log_evaluation(0)],
    )
    print(f"[训练] trees={booster.num_trees()} best_iter={booster.best_iteration}", flush=True)
    booster.save_model(str(MODELS / "tree_v25.txt"))

    def metrics(yt: np.ndarray, s: np.ndarray) -> dict:
        from sklearn.metrics import roc_auc_score, average_precision_score
        out = {"n": int(len(yt))}
        if len(np.unique(yt)) == 2:
            out["auc"] = round(float(roc_auc_score(yt, s)), 6)
            out["ap"] = round(float(average_precision_score(yt, s)), 6)
            neg = np.sort(s[yt == 0])
            thr1 = float(np.quantile(neg, 0.99))
            out["recall_at_fpr1pct"] = round(float((s[yt == 1] >= thr1).mean()), 4)
        if (yt == 0).any():
            out["fp_at_075"] = round(float((s[yt == 0] >= 0.75).mean()), 4)
        if (yt == 1).any():
            out["detect_at_075"] = round(float((s[yt == 1] >= 0.75).mean()), 4)
        return out

    mt = (y == 1) & np.isin(np.arange(len(y)), black_test)
    mw = np.isin(np.arange(len(y)), white_test)
    s_test = booster.predict(X[mw | mt])
    res: dict = {"v25_test": metrics(y[mw | mt], s_test)}
    # 分来源
    for source in ("v22_mal", "mb_v23", "zenodo_new", "white_v23", "white_v23_extra",
                   "user_added_white", "benign_newclock"):
        m = np.zeros(len(y), bool)
        if source in ("v22_mal", "mb_v23", "zenodo_new"):
            m = (y == 1) & (src == source) & np.isin(np.arange(len(y)), black_test)
        else:
            m = (y == 0) & (src == source) & np.isin(np.arange(len(y)), white_test)
        if m.sum() >= 5:
            res[f"test_{source}"] = metrics(y[m], booster.predict(X[m]))
            print(f"[来源] {source} {res[f'test_{source}']}", flush=True)

    live = load(EVAL / "live_heldout" / "features.npz")
    oct_ = load(EVAL / "live_oct_heldout" / "features.npz")
    b13 = load(EVAL / "benign_13397" / "features.npz")
    import csv
    hn = {(r.get("sha256") or "").lower() for r in
          csv.DictReader(open(ROOT / "data" / "corpus" / "manifest_benign_hn_eval.csv",
                              encoding="utf-8", errors="replace"))}
    b13sha = np.asarray([str(s).lower() for s in b13["sha"]])
    hn_mask = np.array([s in hn for s in b13sha])
    res["live_heldout"] = metrics(live["y"], booster.predict(live["X"]))
    res["live_oct"] = metrics(oct_["y"], booster.predict(oct_["X"]))
    res["benign_hn6775"] = metrics(b13["y"][hn_mask], booster.predict(b13["X"][hn_mask]))
    res["benign_4k"] = metrics(b4["y"], booster.predict(b4["X"]))
    print({k: v for k, v in res.items() if k != "test"}, flush=True)

    # 家族检出
    fam_stats = {}
    for f in np.unique(fam[(y == 1) & np.isin(np.arange(len(y)), black_test)]):
        m = (y == 1) & (fam == f) & np.isin(np.arange(len(y)), black_test)
        if m.sum() < 5:
            continue
        s = booster.predict(X[m])
        fam_stats[str(f)] = {"n": int(m.sum()),
                             "detect_at_075": round(float((s >= 0.75).mean()), 4)}
    res["family"] = dict(sorted(fam_stats.items(), key=lambda kv: -kv[1]["n"])[:15])
    res["corpus"] = {"black": int((y == 1).sum()), "white": int((y == 0).sum()),
                     "train_white": n_white_train, "train_black": n_black_train,
                     "black_weight": round(float(black_weight), 4),
                     "effective_ratio": round(n_white_train / (n_black_train * black_weight), 3)}
    (REPORTS / "train_v25.json").write_text(json.dumps(res, ensure_ascii=False, indent=1),
                                            encoding="utf-8")

    # ---------- 图表 ----------
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import (average_precision_score, confusion_matrix,
                                 precision_recall_curve, roc_curve, auc as auc_fn)
    plt.rcParams["figure.dpi"] = 140

    def save(fig, name):
        fig.tight_layout()
        fig.savefig(FIG / name)
        plt.close(fig)

    # 1) 语料比例（行级 vs 有效权重）
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.2))
    axes[0].bar(["white rows", "black rows"], [n_white_train, n_black_train],
                color=["#2ca02c", "#d62728"])
    axes[0].set_title("v25 training rows (80k whites + v22 benign)")
    axes[1].bar(["white weight", "black weight"],
                [n_white_train, n_black_train * black_weight], color=["#2ca02c", "#d62728"])
    axes[1].set_title("effective class weight (=> 1:1.1)")
    save(fig, "corpus_ratio.png")

    # 2) 训练曲线
    fig, ax1 = plt.subplots(figsize=(6, 3.4))
    its = np.arange(1, len(history["valid"]["auc"]) + 1)
    ax1.plot(its, history["valid"]["auc"], color="#2ca02c")
    ax1.set_xlabel("iteration"); ax1.set_ylabel("valid AUC", color="#2ca02c")
    ax2 = ax1.twinx()
    ax2.plot(its, history["valid"]["binary_logloss"], color="#d62728")
    ax2.set_ylabel("valid logloss", color="#d62728")
    ax1.set_title("v25 training curve")
    save(fig, "training_curve.png")

    # 3) ROC/PR
    yt = y[mw | mt]
    st = s_test
    y_mix = np.concatenate([live["y"], b13["y"][hn_mask]])
    s_mix = np.concatenate([booster.predict(live["X"]), booster.predict(b13["X"][hn_mask])])
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8))
    for name, yy, ss in (("v25 test", yt, st), ("live vs benign_hn", y_mix, s_mix)):
        fpr, tpr, _ = roc_curve(yy, ss)
        axes[0].plot(fpr, tpr, label=f"{name} (AUC {auc_fn(fpr, tpr):.4f})")
        prec, rec, _ = precision_recall_curve(yy, ss)
        axes[1].plot(rec, prec, label=f"{name} (AP {average_precision_score(yy, ss):.4f})")
    axes[0].set_xlabel("FPR"); axes[0].set_ylabel("TPR"); axes[0].set_title("ROC")
    axes[0].legend(fontsize=7); axes[1].set_xlabel("Recall"); axes[1].set_ylabel("Precision")
    axes[1].set_title("PR"); axes[1].legend(fontsize=7)
    save(fig, "roc_pr.png")

    # 4) 分数分布
    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.hist(st[yt == 0], bins=60, range=(0, 1), alpha=0.6, label="benign", color="#2ca02c")
    ax.hist(st[yt == 1], bins=60, range=(0, 1), alpha=0.6, label="malware", color="#d62728")
    ax.set_yscale("log"); ax.set_xlabel("score"); ax.set_ylabel("count (log)")
    ax.set_title("v25 test score distribution"); ax.legend(fontsize=8)
    save(fig, "score_distribution.png")

    # 5) 阈值扫描
    ths = np.linspace(0.05, 0.95, 19)
    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.plot(ths, [(st[yt == 1] >= t).mean() for t in ths], label="recall (test)")
    ax.plot(ths, [(st[yt == 0] >= t).mean() for t in ths], label="FPR (test benign)")
    sl = booster.predict(live["X"])
    ax.plot(ths, [(sl >= t).mean() for t in ths], "--", label="recall (live)")
    ax.set_xlabel("threshold"); ax.set_ylabel("rate"); ax.set_title("threshold sweep")
    ax.legend(fontsize=7)
    save(fig, "threshold_sweep.png")

    # 6) 家族检出
    if res["family"]:
        fig, ax = plt.subplots(figsize=(7, 4))
        fams = list(res["family"])
        vals = [res["family"][f]["detect_at_075"] * 100 for f in fams]
        ns = [res["family"][f]["n"] for f in fams]
        ax.barh(fams[::-1], vals[::-1], color="#4c72b0")
        for i, (v, n) in enumerate(zip(vals[::-1], ns[::-1])):
            ax.text(v + 0.5, i, f"{v:.0f}% (n={n})", va="center", fontsize=7)
        ax.set_xlim(0, 108); ax.set_xlabel("detection @0.75 (%)")
        ax.set_title("v25 detection by family")
        save(fig, "family_detection.png")

    # 7) 特征重要性
    imp = booster.feature_importance(importance_type="gain")
    order = np.argsort(imp)[-20:]
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.barh([names_all[i] for i in order], imp[order], color="#8172b2")
    ax.set_xlabel("gain"); ax.set_title("top-20 feature importance (v25)")
    save(fig, "feature_importance.png")

    # 8) 混淆矩阵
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
    ax.set_title("v25 test confusion @0.75")
    save(fig, "confusion_matrix.png")

    # 9) v20 对照
    v20 = lgb.Booster(model_file=str(MODELS / "tree_v20_hdr.txt"))
    v20_rates = {"live": round(float((v20.predict(live["X"]) >= 0.75).mean()), 4),
                 "oct": round(float((v20.predict(oct_["X"]) >= 0.75).mean()), 4),
                 "hn": round(float((v20.predict(b13["X"][hn_mask]) >= 0.75).mean()), 4),
                 "b4": round(float((v20.predict(b4["X"]) >= 0.75).mean()), 4)}
    res["v20_hdr"] = v20_rates
    (REPORTS / "train_v25.json").write_text(json.dumps(res, ensure_ascii=False, indent=1),
                                            encoding="utf-8")
    fig, ax = plt.subplots(figsize=(7, 3.2))
    labels = ["v25 test det.", "live recall", "live_oct", "hn FP", "b4 FP"]
    v25_vals = [res["v25_test"]["detect_at_075"] * 100,
                res["live_heldout"]["detect_at_075"] * 100,
                res["live_oct"]["detect_at_075"] * 100,
                res["benign_hn6775"]["fp_at_075"] * 100,
                res["benign_4k"]["fp_at_075"] * 100]
    v20_vals = [0, v20_rates["live"] * 100, v20_rates["oct"] * 100,
                v20_rates["hn"] * 100, v20_rates["b4"] * 100]
    x = np.arange(len(labels)); w = 0.36
    ax.bar(x - w / 2, v25_vals, w, label="v25", color="#4c72b0")
    ax.bar(x + w / 2, v20_vals, w, label="v20_hdr", color="#c44e52")
    ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=7)
    ax.set_ylabel("rate (%)"); ax.set_title("v25 vs v20_hdr")
    ax.legend(fontsize=8)
    save(fig, "comparison_v20.png")

    meta = {"feature_set": "dreamav-pe-v5-nostamp", "dim": len(names_all),
            "num_trees": booster.num_trees(), "seed": SEED, "threshold": 0.75,
            "n_train_white": n_white_train, "n_train_black": n_black_train,
            "black_weight": round(float(black_weight), 4), "corpus": res["corpus"]}
    (MODELS / "tree_v25.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1),
                                               encoding="utf-8")
    print(f"[完成] {time.time()-t0:.0f}s，图表在 {FIG}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
