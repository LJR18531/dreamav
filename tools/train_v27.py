"""v27：白样本按 系统 DLL : 第三方 DLL : 第三方 EXE/安装器 = 4:3:3 重采样，
黑样本用 Malware.2024.12 全量（留小测试集），训练树 + 评估 + 图表。

白：data/corpus/manifest_white_v27_train.csv（43,000：17,200/12,900/12,900）
黑：data/cache/v10/v26/blacks_all.npz（89,917，抽出 5% 测试）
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
CORPUS = ROOT / "data" / "corpus"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
FIG = REPORTS / "v27"
SEED = 20261125
TEST_FRAC = 0.05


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
        out["recall_at_fpr1pct"] = round(float((s[yt == 1] >= np.quantile(s[yt == 0], 0.99)).mean()), 4)
    if (yt == 0).any():
        out["fp_at_075"] = round(float((s[yt == 0] >= 0.75).mean()), 4)
    if (yt == 1).any():
        out["detect_at_075"] = round(float((s[yt == 1] >= 0.75).mean()), 4)
    return out


def main() -> int:
    t0 = time.time()
    FIG.mkdir(parents=True, exist_ok=True)
    v25 = load(CACHE / "v25" / "features.npz")
    v22 = load(CACHE / "v22_clean" / "features.npz")
    black = load(CACHE / "v26" / "blacks_all.npz")
    names = list(lgb_feature_names())
    print(f"black {black['X'].shape} white train manifest", flush=True)

    white_rows = list(csv.DictReader(open(CORPUS / "manifest_white_v27_train.csv", encoding="utf-8")))
    test_rows = list(csv.DictReader(open(CORPUS / "manifest_white_v27_test.csv", encoding="utf-8")))
    idx25 = {str(s): i for i, s in enumerate(v25["sha"])}
    idx22 = {str(s): i for i, s in enumerate(v22["sha"])}

    def collect(rows):
        Xs, shas = [], []
        for r in rows:
            s = r["sha256"]
            if s in idx25:
                Xs.append(v25["X"][idx25[s]])
            elif s in idx22:
                Xs.append(v22["X"][idx22[s]])
            else:
                continue
            shas.append(s)
        return np.stack(Xs).astype(np.float32), np.asarray(shas)

    Xw, sha_w = collect(white_rows)
    Xwt, sha_wt = collect(test_rows)
    print(f"white features {Xw.shape} test {Xwt.shape}", flush=True)

    bX = black["X"].astype(np.float32)
    bsha = np.asarray([str(s) for s in black["sha"]])
    bfam = np.asarray([str(s) for s in black["family"]])
    order = np.argsort([stable(str(s), "v27black") for s in bsha])
    bX, bsha, bfam = bX[order], bsha[order], bfam[order]
    n_btest = max(1000, int(len(bsha) * TEST_FRAC))
    Xbt, Xbtr = bX[:n_btest], bX[n_btest:]
    bftest, bftr = bfam[:n_btest], bfam[n_btest:]
    print(f"black train {Xbtr.shape} test {Xbt.shape}", flush=True)

    X_train = np.vstack([Xbtr, Xw]).astype(np.float32)
    y_train = np.concatenate([np.ones(len(Xbtr), np.int8), np.zeros(len(Xw), np.int8)])
    rng = np.random.default_rng(SEED)
    idx = np.arange(len(X_train))
    rng.shuffle(idx)
    val_n = int(len(idx) * 0.05)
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
    print(f"trees {booster.num_trees()} best {booster.best_iteration} {time.time()-t0:.0f}s", flush=True)
    booster.save_model(str(MODELS / "tree_v27.txt"))

    X_test = np.vstack([Xbt, Xwt]).astype(np.float32)
    y_test = np.concatenate([np.ones(len(Xbt), np.int8), np.zeros(len(Xwt), np.int8)])
    s_test = booster.predict(X_test)
    live = load(EVAL / "live_heldout" / "features.npz")
    oct_ = load(EVAL / "live_oct_heldout" / "features.npz")
    b13 = load(EVAL / "benign_13397" / "features.npz")
    b4 = load(EVAL / "benign_4k" / "features.npz")
    hn = {(r.get("sha256") or "").lower() for r in
          csv.DictReader(open(CORPUS / "manifest_benign_hn_eval.csv", encoding="utf-8", errors="replace"))}
    b13sha = np.asarray([str(s).lower() for s in b13["sha"]])
    hn_mask = np.array([s in hn for s in b13sha])
    res = {
        "v27_test": metrics(y_test, s_test),
        "live_heldout": metrics(live["y"], booster.predict(live["X"])),
        "live_oct": metrics(oct_["y"], booster.predict(oct_["X"])),
        "benign_hn6775": metrics(b13["y"][hn_mask], booster.predict(b13["X"][hn_mask])),
        "benign_4k": metrics(b4["y"], booster.predict(b4["X"])),
    }
    # 家族检出（合成黑 test 只有 5%，用小样本；用全部黑池也报告）
    all_s = booster.predict(bX)
    fam_stats = {}
    for f in np.unique(bfam):
        m = bfam == f
        if int(m.sum()) < 30:
            continue
        fam_stats[str(f)] = {"n": int(m.sum()),
                             "detect_at_075": round(float((all_s[m] >= 0.75).mean()), 4)}
    res["family_all_black"] = dict(sorted(fam_stats.items(), key=lambda kv: -kv[1]["n"])[:20])
    res["corpus"] = {"white_train": int(len(Xw)), "black_train": int(len(Xbtr)),
                     "white_test": int(len(Xwt)), "black_test": int(len(Xbt)),
                     "white_buckets": dict(__import__("collections").Counter(r["bucket"] for r in white_rows))}
    print({k: v for k, v in res.items() if k != "family_all_black"}, flush=True)
    (REPORTS / "train_v27.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import (average_precision_score, confusion_matrix, precision_recall_curve,
                                 roc_curve, auc as auc_fn)
    plt.rcParams["figure.dpi"] = 140

    def save(fig, name):
        fig.tight_layout(); fig.savefig(FIG / name); plt.close(fig)

    # 1 白样本 4:3:3
    fig, ax = plt.subplots(figsize=(6, 3.2))
    buckets = ["system_dll", "third_dll", "third_exe"]
    vals = [sum(1 for r in white_rows if r["bucket"] == b) for b in buckets]
    ax.bar(["system DLL", "third-party DLL", "third-party EXE/installer"], vals,
           color=["#4c72b0", "#2ca02c", "#dd8452"])
    for i, v in enumerate(vals):
        ax.text(i, v + 200, f"{v:,}", ha="center", fontsize=8)
    ax.set_title("v27 white sampling 4:3:3")
    save(fig, "white_ratio.png")

    # 2 训练曲线
    fig, ax1 = plt.subplots(figsize=(6, 3.4))
    its = np.arange(1, len(history["valid"]["auc"]) + 1)
    ax1.plot(its, history["valid"]["auc"], color="#2ca02c")
    ax1.set_xlabel("iteration"); ax1.set_ylabel("valid AUC", color="#2ca02c")
    ax2 = ax1.twinx(); ax2.plot(its, history["valid"]["binary_logloss"], color="#d62728")
    ax2.set_ylabel("valid logloss", color="#d62728"); ax1.set_title("v27 training curve")
    save(fig, "training_curve.png")

    # 3 ROC/PR
    y_mix = np.concatenate([live["y"], b13["y"][hn_mask]])
    s_mix = np.concatenate([booster.predict(live["X"]), booster.predict(b13["X"][hn_mask])])
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8))
    for name, yy, ss in (("v27 test", y_test, s_test), ("live vs benign_hn", y_mix, s_mix)):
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
    ax.set_title("v27 test score distribution"); ax.legend(fontsize=8)
    save(fig, "score_distribution.png")

    # 5 阈值
    ths = np.linspace(0.05, 0.95, 19)
    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.plot(ths, [(s_test[y_test == 1] >= t).mean() for t in ths], label="recall (test)")
    ax.plot(ths, [(s_test[y_test == 0] >= t).mean() for t in ths], label="FPR (test benign)")
    sl = booster.predict(live["X"])
    ax.plot(ths, [(sl >= t).mean() for t in ths], "--", label="recall (live)")
    ax.set_xlabel("threshold"); ax.set_ylabel("rate"); ax.set_title("threshold sweep"); ax.legend(fontsize=7)
    save(fig, "threshold_sweep.png")

    # 6 家族
    if res["family_all_black"]:
        fig, ax = plt.subplots(figsize=(8, 4.5))
        fams = list(res["family_all_black"])
        vals = [res["family_all_black"][f]["detect_at_075"] * 100 for f in fams]
        ns = [res["family_all_black"][f]["n"] for f in fams]
        ax.barh(fams[::-1], vals[::-1], color="#4c72b0")
        for i, (v, n) in enumerate(zip(vals[::-1], ns[::-1])):
            ax.text(v + 0.5, i, f"{v:.0f}% (n={n})", va="center", fontsize=6)
        ax.set_xlim(0, 108); ax.set_xlabel("detection @0.75 (%)")
        ax.set_title("v27 detection by family (all blacks)")
        save(fig, "family_detection.png")

    # 7 重要性
    imp = booster.feature_importance(importance_type="gain")
    order2 = np.argsort(imp)[-20:]
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.barh([names[i] for i in order2], imp[order2], color="#8172b2")
    ax.set_xlabel("gain"); ax.set_title("top-20 feature importance (v27)")
    save(fig, "feature_importance.png")

    # 8 混淆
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
    ax.set_title("v27 test confusion @0.75")
    save(fig, "confusion_matrix.png")

    # 9 v20 对照
    v20 = lgb.Booster(model_file=str(MODELS / "tree_v20_hdr.txt"))
    v20_rates = {"live": round(float((v20.predict(live["X"]) >= 0.75).mean()), 4),
                 "oct": round(float((v20.predict(oct_["X"]) >= 0.75).mean()), 4),
                 "hn": round(float((v20.predict(b13["X"][hn_mask]) >= 0.75).mean()), 4),
                 "b4": round(float((v20.predict(b4["X"]) >= 0.75).mean()), 4)}
    res["v20_hdr"] = v20_rates
    (REPORTS / "train_v27.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    fig, ax = plt.subplots(figsize=(7, 3.2))
    labels = ["v27 test det.", "live recall", "live_oct", "hn FP", "b4 FP"]
    v27v = [res["v27_test"].get("detect_at_075", 0) * 100,
            res["live_heldout"].get("detect_at_075", 0) * 100,
            res["live_oct"].get("detect_at_075", 0) * 100,
            res["benign_hn6775"].get("fp_at_075", 0) * 100,
            res["benign_4k"].get("fp_at_075", 0) * 100]
    v20v = [0, v20_rates["live"] * 100, v20_rates["oct"] * 100,
            v20_rates["hn"] * 100, v20_rates["b4"] * 100]
    x = np.arange(len(labels)); w = 0.36
    ax.bar(x - w / 2, v27v, w, label="v27", color="#4c72b0")
    ax.bar(x + w / 2, v20v, w, label="v20_hdr", color="#c44e52")
    ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=7)
    ax.set_ylabel("rate (%)"); ax.set_title("v27 vs v20_hdr"); ax.legend(fontsize=8)
    save(fig, "comparison_v20.png")

    meta = {"feature_set": "dreamav-pe-v5-nostamp", "dim": len(names),
            "num_trees": booster.num_trees(), "seed": SEED, "threshold": 0.75,
            "white_train": int(len(Xw)), "black_train": int(len(Xbtr)),
            "white_ratio": "system_dll:third_dll:third_exe=4:3:3",
            "corpus": res["corpus"]}
    (MODELS / "tree_v27.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"done {time.time()-t0:.0f}s {FIG}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
