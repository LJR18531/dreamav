"""Phase 1：用 v28 大缓存做严格 1:1、更大训练集，并保留分组/独立校准。

- 白：5k 本机 hard negative + v28 白样本补足
- 黑：v28 全量黑样本
- 训练集严格 black == white
- fixed_test/live/benign 的 SHA 全部从训练中剔除
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import xgboost as xgb
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "data/cache/v10"
EVAL = ROOT / "data/cache/v10_eval"
OUT = ROOT / "data/reports/phase1_1to1.json"
SEED = 20261205


def load(p: Path) -> dict:
    z = np.load(p, allow_pickle=False); return {k: z[k] for k in z.files}


def eval_hashes() -> set[str]:
    out = set()
    for rel in ("live_heldout/features.npz", "benign_4k/features.npz", "benign_13397/features.npz"):
        z = np.load(EVAL / rel, allow_pickle=False); out.update(str(s).lower() for s in z["sha"])
    v5 = load(CACHE / "v5/features.npz")
    out.update(str(s).lower() for s, sp in zip(v5["sha"], v5["split"]) if str(sp) == "fixed_test")
    return out


def th_at(y, s, fpr):
    return float(np.nextafter(np.quantile(np.sort(s[y == 0]), 1 - fpr), 1))


def met(y, s, th):
    d = {"n": int(len(y))}
    if len(set(y.tolist())) > 1: d["auc"] = round(float(roc_auc_score(y, s)), 6)
    if (y == 1).any(): d["recall"] = round(float((s[y == 1] >= th).mean()), 4)
    if (y == 0).any(): d["fpr"] = round(float((s[y == 0] >= th).mean()), 5)
    return d


def main() -> int:
    z = load(CACHE / "v28/features.npz"); X = z["X"].astype(np.float32); y = z["y"].astype(np.int8)
    sha = np.asarray([str(s).lower() for s in z["sha"]]); fam = np.asarray([str(s) for s in z["families"]])
    banned = eval_hashes()
    keep = np.array([s not in banned for s in sha]); X, y, sha, fam = X[keep], y[keep], sha[keep], fam[keep]
    # 去重
    seen = set(); keep = []
    for i, s in enumerate(sha):
        if s in seen: continue
        seen.add(s); keep.append(i)
    keep = np.asarray(keep); X, y, sha, fam = X[keep], y[keep], sha[keep], fam[keep]
    hn = load(CACHE / "hardneg_phase1/features.npz"); Xh = hn["X"].astype(np.float32); yh = hn["y"].astype(np.int8)
    sh = np.asarray([str(s).lower() for s in hn["sha"]])
    hkeep = np.array([s not in banned and s not in set(sha.tolist()) for s in sh])
    Xh, yh, sh = Xh[hkeep], yh[hkeep], sh[hkeep]
    black = np.where(y == 1)[0]; white = np.where(y == 0)[0]
    # hardneg 优先占白预算；不足用 v28 白补足
    target = min(len(black), len(white) + len(Xh))
    rng = np.random.default_rng(SEED)
    take_black = black if len(black) <= target else rng.choice(black, target, replace=False)
    need_white = target - len(Xh)
    take_white = rng.choice(white, need_white, replace=False) if need_white > 0 else np.array([], dtype=int)
    Xw = np.vstack([X[take_white], Xh]) if len(take_white) else Xh
    yw = np.concatenate([y[take_white], yh])
    X = np.vstack([X[take_black], Xw]); y = np.concatenate([y[take_black], yw])
    fam_all = np.concatenate([fam[take_black], np.asarray(["benign"] * len(yw))])
    # 分组 70/15/15：黑按家族，白随机
    rng = np.random.default_rng(SEED + 1)
    bidx = np.where(y == 1)[0]; widx = np.where(y == 0)[0]
    groups = {}
    for i in bidx:
        g = str(fam_all[i]) or f"h:{i}"; g = f"h:{i}" if g == "unknown" else g
        groups.setdefault(g, []).append(int(i))
    keys = list(groups); rng.shuffle(keys); k1, k2 = int(len(keys) * .7), int(len(keys) * .85)
    fit = [i for g in keys[:k1] for i in groups[g]] + widx[: int(len(widx) * .7)].tolist()
    cal = [i for g in keys[k1:k2] for i in groups[g]] + widx[int(len(widx) * .7): int(len(widx) * .85)].tolist()
    val = [i for g in keys[k2:] for i in groups[g]] + widx[int(len(widx) * .85):].tolist()
    fit, cal, val = np.asarray(fit), np.asarray(cal), np.asarray(val)
    # 严格 1:1：以 fit 的黑样本数为准，从 cal/val 的白样本补足（或把多余白移回 cal）
    nb = int((y[fit] == 1).sum()); nw = int((y[fit] == 0).sum())
    if nw < nb:
        pool = np.concatenate([cal[y[cal] == 0], val[y[val] == 0]])
        add = rng.choice(pool, min(nb - nw, len(pool)), replace=False)
        fit = np.concatenate([fit, add])
        cal = np.setdiff1d(cal, add); val = np.setdiff1d(val, add)
    elif nw > nb:
        extra = rng.choice(fit[y[fit] == 0], nw - nb, replace=False)
        fit = np.setdiff1d(fit, extra)
        cal = np.concatenate([cal, extra])
    v5 = load(CACHE / "v5/features.npz"); test = np.where(np.asarray([str(s) for s in v5["split"]]) == "fixed_test")[0]
    Xt = v5["X"].astype(np.float32)[test]; yt = v5["y"].astype(np.int8)[test]
    out = {"source": "v28+hardneg", "fit": len(fit), "fit_black": int(y[fit].sum()), "fit_white": int((y[fit] == 0).sum()),
           "cal": len(cal), "val": len(val), "test": len(test), "ratio": round(float((y[fit] == 1).sum() / max(1, (y[fit] == 0).sum())), 4), "models": {}}
    lg = lgb.train({"objective": "binary", "boosting_type": "dart", "num_leaves": 63,
                    "learning_rate": .05, "feature_fraction": .7, "bagging_fraction": .8,
                    "bagging_freq": 1, "num_threads": 8, "verbose": -1, "seed": SEED},
                   lgb.Dataset(X[fit], label=y[fit]), num_boost_round=180)
    pc = lg.predict(X[cal]); th = th_at(y[cal], pc, .001)
    out["models"]["lgbm_dart"] = {"threshold": round(th, 6), "cal": met(y[cal], pc, th), "test": met(yt, lg.predict(Xt), th)}
    xm = xgb.XGBClassifier(n_estimators=300, max_depth=7, learning_rate=.05, subsample=.8,
                           colsample_bytree=.7, tree_method="hist", n_jobs=8,
                           random_state=SEED, eval_metric="auc", verbosity=0)
    xm.fit(X[fit], y[fit], verbose=False)
    px = xm.predict_proba(X[cal])[:, 1]; thx = th_at(y[cal], px, .001)
    out["models"]["xgboost"] = {"threshold": round(thx, 6), "cal": met(y[cal], px, thx), "test": met(yt, xm.predict_proba(Xt)[:, 1], thx)}
    base = lgb.Booster(model_file=str(ROOT / "data/models/tree_v20_hdr.txt"))
    p0 = base.predict(X[cal]); th0 = th_at(y[cal], p0, .001)
    out["models"]["tree_v20"] = {"threshold": round(th0, 6), "cal": met(y[cal], p0, th0), "test": met(yt, base.predict(Xt), th0)}
    out["external"] = {}
    for name, rel in (("live", "live_heldout/features.npz"), ("benign_4k", "benign_4k/features.npz"),
                      ("benign_13397", "benign_13397/features.npz")):
        e = load(EVAL / rel); Xe = e["X"].astype(np.float32); ye = e["y"].astype(np.int8)
        out["external"][name] = {"lgbm_dart": met(ye, lg.predict(Xe), th),
                                  "xgboost": met(ye, xm.predict_proba(Xe)[:, 1], thx),
                                  "tree_v20": met(ye, base.predict(Xe), th0)}
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
