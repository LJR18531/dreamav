"""v24 训练：20k 新白样本 + 12.4k 黑样本（加权到 1:1.1），交叉验证 + 留出测试 + 图表。

数据：data/cache/v10/v24/features.npz（32,564 行 = 12,418 恶意 : 20,146 良性）
口径：
* 留出 12% 作为 test（按 sha 稳定哈希、分层），训练/验证用其余 88%；
* 类别比例：白样本 20,146 / 黑 12,418。为了在「大部分白样本都参与训练」的同时
  保持黑:白 = 1:1.1（有效权重），黑样本训练权重 = (白 / 1.1) / 黑 ≈ 1.474；
* 交叉验证：3 折（按 sha 稳定分折），报告 AUC 均值±标准差；
* 对照：v22_clean（旧 1:1.1 语料）同参数训练，在 v24 test / live_heldout 上对比；
* 图表输出 data/reports/v24/*.png。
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
FIG = REPORTS / "v24"

SEED = 20261122
TEST_FRAC = 0.12
FOLDS = 3


def stable_int(sha: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()[:16], 16)


def stratified_masks(sha: np.ndarray, y: np.ndarray, frac: float, salt: str
                     ) -> tuple[np.ndarray, np.ndarray]:
    """按类内 sha 哈希排序切 frac 比例，返回 (test_mask, rest_mask)。"""
    test = np.zeros(len(y), bool)
    for cls in (0, 1):
        idx = np.flatnonzero(y == cls)
        idx = idx[np.argsort([stable_int(str(sha[i]), salt) for i in idx])]
        k = max(1, int(round(len(idx) * frac)))
        test[idx[:k]] = True
    return test, ~test


def load_npz(path: Path) -> dict:
    z = np.load(path, allow_pickle=False)
    return {k: z[k] for k in z.files}


def score_metrics(y: np.ndarray, s: np.ndarray, threshold: float = 0.75) -> dict:
    from sklearn.metrics import roc_auc_score, average_precision_score

    out: dict = {"n": int(len(y)), "positives": int((y == 1).sum()),
                 "negatives": int((y == 0).sum())}
    if len(np.unique(y)) < 2:
        # 单类评估集：恶意集报检出率、良性集报误报率
        out.update(auc=None, ap=None)
        if int((y == 1).sum()):
            out["detect_at_075"] = round(float((s[y == 1] >= threshold).mean()), 6)
            out["mean_score_pos"] = round(float(s[y == 1].mean()), 6)
        if int((y == 0).sum()):
            out["fp_at_075"] = round(float((s[y == 0] >= threshold).mean()), 6)
            out["mean_score_neg"] = round(float(s[y == 0].mean()), 6)
        return out
    auc = float(roc_auc_score(y, s))
    ap = float(average_precision_score(y, s))
    out["auc"] = round(auc, 6)
    out["ap"] = round(ap, 6)
    # recall@FPR<=1%
    neg = np.sort(s[y == 0])
    thr1 = float(np.quantile(neg, 0.99)) if len(neg) else 1.0
    out["recall_at_fpr1pct"] = round(float((s[y == 1] >= thr1).mean()), 6)
    # FPR@recall>=95%
    pos = np.sort(s[y == 1])
    thr95 = float(np.quantile(pos, 0.05)) if len(pos) else 0.0
    out["fpr_at_recall95pct"] = round(float((s[y == 0] >= thr95).mean()), 6)
    out["detect_at_075"] = round(float((s[y == 1] >= threshold).mean()), 6)
    out["fp_at_075"] = round(float((s[y == 0] >= threshold).mean()), 6)
    return out


def main() -> int:
    t_all = time.time()
    FIG.mkdir(parents=True, exist_ok=True)
    data = load_npz(CACHE / "v24" / "features.npz")
    X = data["X"].astype(np.float32)
    y = data["y"].astype(np.int8)
    sha = np.asarray([str(s) for s in data["sha"]])
    source = np.asarray([str(s) for s in data["source"]])
    family = np.asarray([str(s) for s in data["family"]])
    names = list(lgb_feature_names())
    assert X.shape[1] == len(names), (X.shape, len(names))
    n_black = int((y == 1).sum())
    n_white = int((y == 0).sum())
    print(f"[语料] v24 {X.shape} 恶意 {n_black} 良性 {n_white}", flush=True)

    # 权重：让有效类比例回到 1:1.1（黑:白），同时所有白样本都参与训练
    black_weight = (n_white / 1.1) / max(1, n_black)
    sample_w = np.where(y == 1, black_weight, 1.0).astype(np.float32)
    print(f"[权重] 黑样本权重 {black_weight:.4f}（有效黑:白 = 1:{n_white/(n_black*black_weight):.2f}）",
          flush=True)

    test_mask, rest_mask = stratified_masks(sha, y, TEST_FRAC, "v24test")
    print(f"[切分] test {int(test_mask.sum())} / 训练池 {int(rest_mask.sum())}", flush=True)

    # 训练池内再分 10% 做早停监控
    rest_idx = np.flatnonzero(rest_mask)
    val_local, _ = stratified_masks(sha[rest_idx], y[rest_idx], 0.10, "v24val")
    val_mask = np.zeros(len(y), bool)
    val_mask[rest_idx[val_local]] = True
    tr_mask = rest_mask & ~val_mask
    print(f"[切分] train {int(tr_mask.sum())} / valid {int(val_mask.sum())}", flush=True)

    configs = {
        "v24_std": dict(rounds=300, update={}),
        "v24_big": dict(rounds=600, update={"num_leaves": 127, "learning_rate": 0.04,
                                            "min_data_in_leaf": 30, "feature_fraction": 0.8,
                                            "bagging_fraction": 0.8, "lambda_l2": 2.0}),
    }

    # ---------- 3 折交叉验证（只看 AUC，决定配置）----------
    def fold_ids(sub_sha: np.ndarray, sub_y: np.ndarray) -> list[tuple[np.ndarray, np.ndarray]]:
        folds = []
        for cls in (0, 1):
            idx = np.flatnonzero(sub_y == cls)
            idx = idx[np.argsort([stable_int(str(sub_sha[i]), "v24cv") for i in idx])]
            for fidx, part in enumerate(np.array_split(idx, FOLDS)):
                if len(folds) <= fidx:
                    folds.append(([], []))
                folds[fidx][0 if cls == 0 else 1].extend(part.tolist())
        out = []
        all_idx = np.arange(len(sub_y))
        for neg, pos in folds:
            held = np.array(sorted(neg + pos), dtype=int)
            train = np.setdiff1d(all_idx, held)
            out.append((train, held))
        return out

    cv_results = {}
    for tag, cfg in configs.items():
        params = dict(DEFAULT_PARAMS)
        params.update(num_threads=8, verbose=-1, seed=SEED)
        params.update(cfg["update"])
        aucs = []
        for fold, (tr, te) in enumerate(fold_ids(sha[rest_idx], y[rest_idx])):
            tr_g, te_g = rest_idx[tr], rest_idx[te]
            dtrain = lgb.Dataset(X[tr_g], label=y[tr_g], weight=sample_w[tr_g])
            dtest = lgb.Dataset(X[te_g], label=y[te_g], reference=dtrain)
            booster = lgb.train(params, dtrain, num_boost_round=min(cfg["rounds"], 300),
                                valid_sets=[dtest], callbacks=[lgb.log_evaluation(0)])
            from sklearn.metrics import roc_auc_score

            aucs.append(float(roc_auc_score(y[te_g], booster.predict(X[te_g]))))
            print(f"[CV] {tag} fold{fold} AUC {aucs[-1]:.4f}", flush=True)
        cv_results[tag] = {"folds": [round(a, 6) for a in aucs],
                           "mean": round(float(np.mean(aucs)), 6),
                           "std": round(float(np.std(aucs)), 6)}
        print(f"[CV] {tag} {cv_results[tag]}", flush=True)
    best_tag = max(cv_results, key=lambda k: cv_results[k]["mean"])
    best_cfg = configs[best_tag]
    print(f"[模型] 选择 {best_tag}", flush=True)

    # ---------- 最终模型（train，valid 早停）----------
    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=8, verbose=-1, seed=SEED)
    params.update(best_cfg["update"])
    dtrain = lgb.Dataset(X[tr_mask], label=y[tr_mask], weight=sample_w[tr_mask])
    dvalid = lgb.Dataset(X[val_mask], label=y[val_mask], reference=dtrain)
    history: dict = {}
    booster = lgb.train(params, dtrain, num_boost_round=best_cfg["rounds"], valid_sets=[dvalid],
                        valid_names=["valid"], callbacks=[
                            lgb.record_evaluation(history),
                            lgb.early_stopping(50, verbose=False),
                            lgb.log_evaluation(0)])
    print(f"[训练] best_iter={booster.best_iteration} trees={booster.num_trees()}", flush=True)
    MODELS.mkdir(parents=True, exist_ok=True)
    booster.save_model(str(MODELS / "tree_v24.txt"))
    meta = {
        "feature_set": "dreamav-pe-v5-nostamp", "dim": len(names),
        "num_trees": booster.num_trees(), "method": "v24 20k new whites + 12.4k blacks, weighted 1:1.1",
        "seed": SEED, "threshold": 0.75, "cv": cv_results, "chosen": best_tag,
        "train_rows": int(tr_mask.sum()), "black_weight": round(black_weight, 6),
    }
    (MODELS / "tree_v24.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1),
                                               encoding="utf-8")

    # ---------- 评估：test + 独立 held-out ----------
    def eval_set(name: str, Xe: np.ndarray, ye: np.ndarray) -> dict:
        s = booster.predict(Xe)
        m = score_metrics(ye, s)
        print(f"[评估] {name}: {m}", flush=True)
        return {"metrics": m, "scores": s}

    results: dict = {}
    results["test"] = eval_set("v24_test", X[test_mask], y[test_mask])

    # 分来源（黑样本）
    for src in ("v22_mal", "mb_v23"):
        m = (y == 1) & (source == src) & test_mask
        if m.sum() >= 10:
            results[f"test_{src}"] = eval_set(f"test_{src}", X[m], y[m])

    # 白样本来源 FP
    for src in ("white_v23", "benign_newclock"):
        m = (y == 0) & (source == src) & test_mask
        if m.sum() >= 5:
            results[f"test_{src}"] = eval_set(f"test_{src}", X[m], y[m])

    live = load_npz(EVAL / "live_heldout" / "features.npz")
    oct_ = load_npz(EVAL / "live_oct_heldout" / "features.npz")
    b13 = load_npz(EVAL / "benign_13397" / "features.npz")
    b4 = load_npz(EVAL / "benign_4k" / "features.npz")
    hn = set()
    with (CORPUS / "manifest_benign_hn_eval.csv").open(encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            hn.add((row.get("sha256") or "").lower())
    b13_sha = np.asarray([str(s).lower() for s in b13["sha"]])
    hn_mask = np.array([s in hn for s in b13_sha])
    results["live_heldout"] = eval_set("live_heldout", live["X"], live["y"])
    results["live_oct"] = eval_set("live_oct", oct_["X"], oct_["y"])
    results["benign_hn6775"] = eval_set("benign_hn6775", b13["X"][hn_mask], b13["y"][hn_mask])
    results["benign_4k"] = eval_set("benign_4k", b4["X"], b4["y"])

    # 安装包内层白样本（v24 里 source=benign_newclock）
    inner = (y == 0) & (source == "benign_newclock")
    results["installer_inner"] = eval_set("installer_inner", X[inner], y[inner])

    # 分家族（test 黑样本，取样本量前 15）
    fam_metrics = {}
    for fam in np.unique(family[(y == 1) & test_mask]):
        m = (y == 1) & (family == fam) & test_mask
        if m.sum() < 5:
            continue
        s = booster.predict(X[m])
        fam_metrics[fam] = {"n": int(m.sum()),
                            "detect_at_075": round(float((s >= 0.75).mean()), 4),
                            "mean_score": round(float(s.mean()), 4)}
    top_fams = dict(sorted(fam_metrics.items(), key=lambda kv: -kv[1]["n"])[:15])
    results["family"] = top_fams

    # ---------- 对照：v22 语料 + 同参数 ----------
    v22 = load_npz(CACHE / "v22_clean" / "features.npz")
    ctrl_params = dict(DEFAULT_PARAMS)
    ctrl_params.update(num_threads=8, verbose=-1, seed=SEED)
    ctrl_params.update(best_cfg["update"])
    ctrl = lgb.train(ctrl_params, lgb.Dataset(v22["X"], label=v22["y"]),
                     num_boost_round=min(best_cfg["rounds"], 300))
    ctrl_res = {}
    for name, Xe, ye in (
        ("v24_test", X[test_mask], y[test_mask]),
        ("live_heldout", live["X"], live["y"]),
        ("benign_hn6775", b13["X"][hn_mask], b13["y"][hn_mask]),
        ("benign_4k", b4["X"], b4["y"]),
    ):
        s = ctrl.predict(Xe)
        ctrl_res[name] = score_metrics(ye, s)
    results["control_v22_corpus"] = ctrl_res
    serializable = {}
    for key, value in results.items():
        if isinstance(value, dict) and "metrics" in value:
            serializable[key] = {"metrics": value["metrics"]}
        else:
            serializable[key] = value
    (REPORTS / "train_v24.json").write_text(
        json.dumps(serializable, ensure_ascii=False, indent=1), encoding="utf-8")

    # ---------- 图表 ----------
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import roc_curve, precision_recall_curve, auc as auc_fn, confusion_matrix

    plt.rcParams["figure.dpi"] = 140

    def save(fig, name):
        fig.tight_layout()
        fig.savefig(FIG / name)
        plt.close(fig)

    # 1) CV AUC
    fig, ax = plt.subplots(figsize=(5, 3.2))
    tags = list(cv_results)
    means = [cv_results[t]["mean"] for t in tags]
    stds = [cv_results[t]["std"] for t in tags]
    ax.bar(tags, means, yerr=stds, capsize=4, color=["#4c72b0", "#dd8452"])
    ax.set_ylim(min(means) - 0.01, 1.0)
    ax.set_ylabel("CV AUC")
    ax.set_title(f"{FOLDS}-fold CV AUC")
    for i, v in enumerate(means):
        ax.text(i, v + 0.002, f"{v:.4f}", ha="center", fontsize=8)
    save(fig, "cv_auc.png")

    # 2) 训练曲线
    if history:
        fig, ax1 = plt.subplots(figsize=(6, 3.4))
        its = np.arange(1, len(history["valid"]["auc"]) + 1)
        ax1.plot(its, history["valid"]["auc"], color="#2ca02c", label="valid AUC")
        ax1.set_xlabel("iteration")
        ax1.set_ylabel("AUC", color="#2ca02c")
        ax2 = ax1.twinx()
        ax2.plot(its, history["valid"]["binary_logloss"], color="#d62728", label="valid logloss")
        ax2.set_ylabel("logloss", color="#d62728")
        ax1.set_title("v24 training curve (validation)")
        save(fig, "training_curve.png")

    # 3) ROC / PR（v24 test；外加 live_heldout+benign_hn 的泛化混合集）
    from sklearn.metrics import average_precision_score

    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8))
    curve_sets = [("v24 test", y[test_mask], results["test"]["scores"])]
    if len(live["y"]) and int(hn_mask.sum()):
        curve_sets.append((
            "live_heldout vs benign_hn",
            np.concatenate([live["y"], b13["y"][hn_mask]]),
            np.concatenate([results["live_heldout"]["scores"], results["benign_hn6775"]["scores"]]),
        ))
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

    # 4) 分数分布（test）
    fig, ax = plt.subplots(figsize=(6, 3.2))
    st = results["test"]["scores"]
    ax.hist(st[y[test_mask] == 0], bins=60, range=(0, 1), alpha=0.6, label="benign", color="#2ca02c")
    ax.hist(st[y[test_mask] == 1], bins=60, range=(0, 1), alpha=0.6, label="malware", color="#d62728")
    ax.set_yscale("log"); ax.set_xlabel("score"); ax.set_ylabel("count (log)")
    ax.set_title("v24 test score distribution"); ax.legend(fontsize=8)
    save(fig, "score_distribution.png")

    # 5) 阈值扫描
    fig, ax = plt.subplots(figsize=(6, 3.2))
    ths = np.linspace(0.05, 0.95, 19)
    st = results["test"]["scores"]
    yt = y[test_mask]
    ax.plot(ths, [(st[yt == 1] >= t).mean() for t in ths], label="recall (test malware)")
    ax.plot(ths, [(st[yt == 0] >= t).mean() for t in ths], label="FPR (test benign)")
    sl = results["live_heldout"]["scores"]
    ax.plot(ths, [(sl[live["y"] == 1] >= t).mean() for t in ths], "--", label="recall (live_heldout)")
    ax.set_xlabel("threshold"); ax.set_ylabel("rate"); ax.set_title("threshold sweep")
    ax.legend(fontsize=7)
    save(fig, "threshold_sweep.png")

    # 6) 家族检出
    if top_fams:
        fig, ax = plt.subplots(figsize=(7, 4))
        fams = list(top_fams)
        vals = [top_fams[f]["detect_at_075"] * 100 for f in fams]
        ns = [top_fams[f]["n"] for f in fams]
        ax.barh(fams[::-1], vals[::-1], color="#4c72b0")
        for i, (v, n) in enumerate(zip(vals[::-1], ns[::-1])):
            ax.text(v + 0.5, i, f"{v:.0f}% (n={n})", va="center", fontsize=7)
        ax.set_xlim(0, 108); ax.set_xlabel("detection @0.75 (%)")
        ax.set_title("detection by family (v24 test)")
        save(fig, "family_detection.png")

    # 7) 来源对比
    src_rows = [(k, v) for k, v in results.items() if k.startswith("test_")]
    if src_rows:
        fig, ax = plt.subplots(figsize=(6, 3.2))
        labels = [k.replace("test_", "") for k, _ in src_rows]
        vals = [v["metrics"].get("detect_at_075", v["metrics"].get("fp_at_075", 0)) * 100
                for _, v in src_rows]
        colors = ["#d62728" if "mal" in k or "mb" in k else "#2ca02c" for k, _ in src_rows]
        ax.bar(labels, vals, color=colors)
        for i, v in enumerate(vals):
            ax.text(i, v + 1, f"{v:.0f}%", ha="center", fontsize=8)
        ax.set_ylabel("@0.75 (%)"); ax.set_title("v24 test by source")
        save(fig, "source_detection.png")

    # 8) 特征重要性
    imp = booster.feature_importance(importance_type="gain")
    order = np.argsort(imp)[-20:]
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.barh([names[i] for i in order], imp[order], color="#8172b2")
    ax.set_xlabel("gain"); ax.set_title("top-20 feature importance (v24)")
    save(fig, "feature_importance.png")

    # 9) 混淆矩阵（test @0.75）
    yt = y[test_mask]
    pred = (results["test"]["scores"] >= 0.75).astype(int)
    cm = confusion_matrix(yt, pred)
    fig, ax = plt.subplots(figsize=(4, 3.6))
    im = ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, cm[i, j], ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black")
    ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
    ax.set_xticklabels(["clean", "malicious"]); ax.set_yticklabels(["benign", "malware"])
    ax.set_title("v24 test confusion @0.75")
    fig.colorbar(im, ax=ax, fraction=0.046)
    save(fig, "confusion_matrix.png")

    # 10) v24 vs v22 语料对照
    fig, ax = plt.subplots(figsize=(7, 3.2))
    keys = ["v24_test", "live_heldout", "benign_hn6775", "benign_4k"]
    labels = ["v24 test", "live_heldout", "benign_hn", "benign_4k"]
    v24_vals = []
    ctrl_vals = []
    for k in keys:
        if k == "v24_test":
            v24_vals.append(results["test"]["metrics"]["detect_at_075"] * 100)
            ctrl_vals.append(ctrl_res["v24_test"]["detect_at_075"] * 100)
        elif k == "live_heldout":
            v24_vals.append(results["live_heldout"]["metrics"]["detect_at_075"] * 100)
            ctrl_vals.append(ctrl_res["live_heldout"]["detect_at_075"] * 100)
        elif k == "benign_hn6775":
            v24_vals.append(results["benign_hn6775"]["metrics"]["fp_at_075"] * 100)
            ctrl_vals.append(ctrl_res["benign_hn6775"]["fp_at_075"] * 100)
        else:
            v24_vals.append(results["benign_4k"]["metrics"]["fp_at_075"] * 100)
            ctrl_vals.append(ctrl_res["benign_4k"]["fp_at_075"] * 100)
    x = np.arange(len(labels)); w = 0.36
    ax.bar(x - w / 2, v24_vals, w, label="v24 corpus", color="#4c72b0")
    ax.bar(x + w / 2, ctrl_vals, w, label="v22 corpus", color="#c44e52")
    ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=8)
    ax.set_ylabel("rate (%)"); ax.set_title("v24 vs v22 corpus (same params)")
    ax.legend(fontsize=8)
    save(fig, "corpus_comparison.png")

    print(f"[完成] {time.time()-t_all:.0f}s，图表在 {FIG}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
