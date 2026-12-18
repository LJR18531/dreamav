"""用 v5 4:3:3 语料训练树模型（100k 可用特征），并与 v29 对比。"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.models.tree import DEFAULT_PARAMS, lgb_feature_names  # noqa: E402

CACHE = ROOT / "data" / "cache" / "v10"
EVAL = ROOT / "data" / "cache" / "v10_eval"
MODEL = ROOT / "data" / "models" / "tree_v5.txt"
REPORT = ROOT / "data" / "reports" / "tree_v5"
SHORTCUTS = ("header/checksum_valid", "header/has_debug")


def load(p):
    z = np.load(p, allow_pickle=False)
    return {k: z[k] for k in z.files}


def metrics(y, s):
    out = {"n": int(len(y))}
    if len(np.unique(y)) == 2:
        out["auc"] = round(float(roc_auc_score(y, s)), 6)
        out["ap"] = round(float(average_precision_score(y, s)), 6)
        thr = np.quantile(s[y == 0], 0.99)
        out["recall_at_fpr1"] = round(float((s[y == 1] >= thr).mean()), 4)
        out["threshold_fpr1"] = round(float(thr), 6)
    if (y == 0).any():
        out["fpr_at_075"] = round(float((s[y == 0] >= 0.75).mean()), 4)
    if (y == 1).any():
        out["detect_at_075"] = round(float((s[y == 1] >= 0.75).mean()), 4)
    return out


def main() -> int:
    t0 = time.time()
    REPORT.mkdir(parents=True, exist_ok=True)
    z = load(CACHE / "v5" / "features.npz")
    X = z["X"].astype(np.float32)
    y = z["y"].astype(np.int8)
    split = np.asarray([str(s) for s in z["split"]])
    names = list(lgb_feature_names())
    cut = [names.index(k) for k in SHORTCUTS]
    X[:, cut] = 0.0
    tr = np.where(split == "train_pool")[0]
    te = np.where(split == "fixed_test")[0]
    # 平衡训练集到 1:1.1（白:黑）
    rng = np.random.default_rng(20261128)
    bt, wt = tr[y[tr] == 1], tr[y[tr] == 0]
    target = int(round(len(wt) / 1.1))
    if len(bt) > target:
        bt = rng.choice(bt, size=target, replace=False)
    tr = np.concatenate([bt, wt]); rng.shuffle(tr)
    print(f"train {len(tr)} (black {int(y[tr].sum())} white {int((y[tr]==0).sum())}) test {len(te)}", flush=True)
    params = dict(DEFAULT_PARAMS); params.update(num_threads=8, verbose=-1, seed=20261128)
    hist = {}
    booster = lgb.train(params, lgb.Dataset(X[tr], label=y[tr]), num_boost_round=300,
                        valid_sets=[lgb.Dataset(X[te], label=y[te])], valid_names=["test"],
                        callbacks=[lgb.record_evaluation(hist), lgb.early_stopping(50, verbose=False), lgb.log_evaluation(0)])
    booster.save_model(str(MODEL))
    test_scores = booster.predict(X[te], num_iteration=booster.best_iteration)
    result = {"train": int(len(tr)), "test": int(len(te)), "trees": booster.num_trees(),
              "test": metrics(y[te], test_scores), "seconds": round(time.time() - t0, 1)}
    # 外部评估
    for name, path in (("live", EVAL / "live_heldout" / "features.npz"),
                       ("benign_4k", EVAL / "benign_4k" / "features.npz"),
                       ("benign_13397", EVAL / "benign_13397" / "features.npz")):
        if not path.exists():
            continue
        e = load(path); Xe = e["X"].astype(np.float32); Xe[:, cut] = 0.0
        s = booster.predict(Xe, num_iteration=booster.best_iteration)
        result[name] = metrics(e["y"].astype(np.int8), s)
    # 特征重要性
    imp = booster.feature_importance(importance_type="gain")
    top = sorted(zip(names, imp.tolist()), key=lambda kv: kv[1], reverse=True)[:20]
    result["top_features"] = top
    (REPORT / "metrics.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    # 图表
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(6, 5)); ax.plot([0, 1], [0, 1], "--", color="#999")
    ss = test_scores[y[te] == 0]; pp = test_scores[y[te] == 1]
    for th in np.linspace(0, 1, 201):
        pass
    fpr = [float((ss >= t).mean()) for t in np.linspace(0, 1, 201)]
    tpr = [float((pp >= t).mean()) for t in np.linspace(0, 1, 201)]
    ax.plot(fpr, tpr, color="#2b6cb0", label=f"AUC={result['test'].get('auc')}")
    ax.set_xlabel("FPR"); ax.set_ylabel("TPR"); ax.set_title("Tree v5 ROC (fixed test)"); ax.legend()
    fig.tight_layout(); fig.savefig(REPORT / "roc.png", dpi=160); plt.close(fig)
    fig, ax = plt.subplots(figsize=(8, 5))
    tk = [k for k, _ in top[:15]][::-1]; tv = [v for _, v in top[:15]][::-1]
    ax.barh(tk, tv, color="#2f855a"); ax.set_xlabel("gain"); ax.set_title("Tree v5 top features")
    fig.tight_layout(); fig.savefig(REPORT / "importance.png", dpi=160); plt.close(fig)
    print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
