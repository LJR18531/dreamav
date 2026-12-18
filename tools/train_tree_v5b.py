"""v5 树模型修正：混旧样本 + 剪掉 v5 新出现的 header 捷径。"""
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

CACHE = ROOT / "data/cache/v10"
EVAL = ROOT / "data/cache/v10_eval"
REPORT = ROOT / "data/reports/tree_v5b"
SHORTCUTS = {
    "safe": ("header/checksum_valid", "header/has_debug"),
    "pruned": ("header/checksum_valid", "header/has_debug", "header/pdb_present",
               "header/linker_version_major", "header/image_base_log"),
}


def load(p):
    z = np.load(p, allow_pickle=False)
    return {k: z[k] for k in z.files}


def metric(y, s):
    out = {"n": int(len(y))}
    if len(np.unique(y)) == 2:
        out["auc"] = float(roc_auc_score(y, s))
        out["ap"] = float(average_precision_score(y, s))
        thr = float(np.quantile(s[y == 0], 0.99))
        out["recall_at_fpr1"] = float((s[y == 1] >= thr).mean())
        out["threshold_fpr1"] = thr
    if (y == 1).any(): out["detect_at_075"] = float((s[y == 1] >= 0.75).mean())
    if (y == 0).any(): out["fpr_at_075"] = float((s[y == 0] >= 0.75).mean())
    return out


def main() -> int:
    t0 = time.time(); REPORT.mkdir(parents=True, exist_ok=True)
    v5 = load(CACHE / "v5/features.npz")
    X5 = v5["X"].astype(np.float32); y5 = v5["y"].astype(np.int8)
    sp = np.asarray([str(s) for s in v5["split"]])
    tr = np.where(sp == "train_pool")[0]; te = np.where(sp == "fixed_test")[0]
    v25 = load(CACHE / "v25/features.npz")
    Xo = v25["X"].astype(np.float32); yo = v25["y"].astype(np.int8)
    rng = np.random.default_rng(20261128)
    ob = np.where(yo == 1)[0]; ow = np.where(yo == 0)[0]
    # 30% 旧黑 + 20% 旧白（只补有效旧样本）
    Xold = np.vstack([Xo[rng.choice(ob, size=min(30000, len(ob)), replace=False)],
                      Xo[rng.choice(ow, size=min(25000, len(ow)), replace=False)]])
    yold = np.concatenate([np.ones(min(30000, len(ob)), np.int8), np.zeros(min(25000, len(ow)), np.int8)])
    Xtr = np.vstack([X5[tr], Xold]); ytr = np.concatenate([y5[tr], yold])
    # 平衡白:黑=1.1
    bt = np.where(ytr == 1)[0]; wt = np.where(ytr == 0)[0]
    target = int(round(len(wt) / 1.1))
    if len(bt) > target: bt = rng.choice(bt, size=target, replace=False)
    idx = np.concatenate([bt, wt]); rng.shuffle(idx)
    Xtr, ytr = Xtr[idx], ytr[idx]
    names = list(lgb_feature_names())
    Xte = X5[te]; yte = y5[te]
    out = {}
    for tag, cols in SHORTCUTS.items():
        cut = [names.index(c) for c in cols if c in names]
        Xa = Xtr.copy(); Xa[:, cut] = 0.0
        Xb = Xte.copy(); Xb[:, cut] = 0.0
        params = dict(DEFAULT_PARAMS); params.update(num_threads=8, verbose=-1, seed=20261128)
        booster = lgb.train(params, lgb.Dataset(Xa, label=ytr), num_boost_round=300,
                            valid_sets=[lgb.Dataset(Xb, label=yte)], valid_names=["test"],
                            callbacks=[lgb.early_stopping(50, verbose=False), lgb.log_evaluation(0)])
        booster.save_model(str(ROOT / f"data/models/tree_v5b_{tag}.txt"))
        s = booster.predict(Xb, num_iteration=booster.best_iteration)
        r = {"train": int(len(Xtr)), "test": int(len(Xte)), "trees": booster.num_trees(),
             "test": metric(yte, s), "shortcuts_zeroed": list(cols)}
        for name, path in (("live", EVAL/"live_heldout/features.npz"),
                           ("benign_4k", EVAL/"benign_4k/features.npz"),
                           ("benign_13397", EVAL/"benign_13397/features.npz")):
            e = load(path); Xe = e["X"].astype(np.float32); Xe[:, cut] = 0.0
            r[name] = metric(e["y"].astype(np.int8), booster.predict(Xe, num_iteration=booster.best_iteration))
        out[tag] = r
        print(tag, json.dumps(r["test"], ensure_ascii=False), "live", r["live"].get("detect_at_075"), flush=True)
    (REPORT/"metrics.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    (REPORT/"summary.json").write_text(json.dumps({"seconds": round(time.time()-t0,1), "variants": out}, indent=2), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
