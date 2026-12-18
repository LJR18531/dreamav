"""严格 80k 黑 + 80k 白训练。校准只用未参与训练的剩余白样本设定 FPR 阈值。"""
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
OUT = ROOT / "data/reports/phase1_80k.json"
MODELS = ROOT / "data/models"
SEED = 20261205
N_BLACK = 80_000
N_WHITE = 80_000


def load(p: Path) -> dict:
    z = np.load(p, allow_pickle=False); return {k: z[k] for k in z.files}


def banned_hashes() -> set[str]:
    out = set()
    for f in ("live_heldout", "benign_4k", "benign_13397"):
        z = np.load(EVAL / f / "features.npz", allow_pickle=False); out.update(str(s).lower() for s in z["sha"])
    v5 = load(CACHE / "v5/features.npz")
    out.update(str(s).lower() for s, sp in zip(v5["sha"], v5["split"]) if str(sp) == "fixed_test")
    return out


def th_at_fpr(neg: np.ndarray, fpr: float) -> float:
    return float(np.nextafter(np.quantile(np.sort(neg), 1 - fpr), 1.0))


def met(y, s, th):
    d = {"n": int(len(y))}
    if len(set(y.tolist())) > 1: d["auc"] = round(float(roc_auc_score(y, s)), 6)
    if (y == 1).any(): d["recall"] = round(float((s[y == 1] >= th).mean()), 4)
    if (y == 0).any(): d["fpr"] = round(float((s[y == 0] >= th).mean()), 5)
    return d


def main() -> int:
    banned = banned_hashes()
    z = load(CACHE / "v28/features.npz")
    X = z["X"].astype(np.float32); y = z["y"].astype(np.int8); sha = np.asarray([str(s).lower() for s in z["sha"]])
    keep = np.array([s not in banned for s in sha]); X, y, sha = X[keep], y[keep], sha[keep]
    # dedupe
    seen = set(); idx = []
    for i, s in enumerate(sha):
        if s in seen: continue
        seen.add(s); idx.append(i)
    idx = np.asarray(idx); X, y, sha = X[idx], y[idx], sha[idx]
    ex = load(CACHE / "black_extra_80k/features.npz")
    Xe = ex["X"].astype(np.float32); ye = ex["y"].astype(np.int8); se = np.asarray([str(s).lower() for s in ex["sha"]])
    ek = np.array([s not in banned and s not in seen for s in se]); Xe, ye = Xe[ek], ye[ek]
    hn = load(CACHE / "hardneg_phase1/features.npz")
    Xh = hn["X"].astype(np.float32); yh = hn["y"].astype(np.int8); sh = np.asarray([str(s).lower() for s in hn["sha"]])
    hk = np.array([s not in banned and s not in seen for s in sh]); Xh, yh = Xh[hk], yh[hk]
    rng = np.random.default_rng(SEED)
    black_idx = np.where(y == 1)[0]; white_idx = np.where(y == 0)[0]
    extra_idx = np.arange(len(Xe))
    # 黑 80k：v28 黑 + 额外黑
    if len(black_idx) + len(extra_idx) < N_BLACK:
        raise SystemExit(f"not enough black: {len(black_idx)}+{len(extra_idx)}")
    all_black = np.concatenate([black_idx, len(X) + extra_idx])
    take_black = rng.choice(all_black, N_BLACK, replace=False)
    Xall = np.vstack([X, Xe]); yall = np.concatenate([y, ye])
    # 白 80k：5k hardneg + v28 白补足
    hn_count = min(len(Xh), N_WHITE)
    choose_hn = rng.choice(np.arange(len(Xh)), hn_count, replace=False)
    need_v28_white = N_WHITE - hn_count
    choose_white = rng.choice(white_idx, need_v28_white, replace=False)
    # 剩余白做 FPR 校准，绝不使用 fixed/live/benign
    calib_white = np.setdiff1d(white_idx, choose_white)
    Xfit = np.vstack([Xall[take_black], X[choose_white], Xh[choose_hn]])
    yfit = np.concatenate([yall[take_black], y[choose_white], yh[choose_hn]])
    calib_X = X[calib_white]
    out = {"black_fit": int((yfit == 1).sum()), "white_fit": int((yfit == 0).sum()),
           "ratio": round(float((yfit == 1).sum() / max(1, (yfit == 0).sum())), 6),
           "v28_black": int(len(black_idx)), "extra_black": int(len(extra_idx)),
           "hardneg_used": int(hn_count), "calib_white": int(len(calib_white)),
           "banned_removed": int((~keep).sum()), "models": {}}
    # DART
    t0 = time.time()
    lg = lgb.train({"objective": "binary", "boosting_type": "dart", "num_leaves": 63,
                    "learning_rate": .05, "feature_fraction": .7, "bagging_fraction": .8,
                    "bagging_freq": 1, "num_threads": 8, "verbose": -1, "seed": SEED},
                   lgb.Dataset(Xfit, label=yfit), num_boost_round=180)
    pcal = lg.predict(calib_X); th = th_at_fpr(pcal, .001)
    lg.save_model(str(MODELS / "phase1_80k_lgbm_dart.txt"))
    out["models"]["lgbm_dart"] = {"train_s": round(time.time() - t0, 1), "threshold": round(th, 6),
                                   "calib_fpr": round(float((pcal >= th).mean()), 5)}
    # XGB
    t0 = time.time()
    xm = xgb.XGBClassifier(n_estimators=300, max_depth=7, learning_rate=.05, subsample=.8,
                           colsample_bytree=.7, tree_method="hist", n_jobs=8,
                           random_state=SEED, eval_metric="auc", verbosity=0)
    xm.fit(Xfit, yfit, verbose=False)
    pcalx = xm.predict_proba(calib_X)[:, 1]; thx = th_at_fpr(pcalx, .001)
    xm.save_model(str(MODELS / "phase1_80k_xgb.json"))
    out["models"]["xgboost"] = {"train_s": round(time.time() - t0, 1), "threshold": round(thx, 6),
                                 "calib_fpr": round(float((pcalx >= thx).mean()), 5)}
    base = lgb.Booster(model_file=str(MODELS / "tree_v20_hdr.txt"))
    p0 = base.predict(calib_X); th0 = th_at_fpr(p0, .001)
    out["models"]["tree_v20"] = {"threshold": round(th0, 6), "calib_fpr": round(float((p0 >= th0).mean()), 5)}
    # 外部评测
    v5 = load(CACHE / "v5/features.npz"); test = np.where(np.asarray([str(s) for s in v5["split"]]) == "fixed_test")[0]
    Xt = v5["X"].astype(np.float32)[test]; yt = v5["y"].astype(np.int8)[test]
    out["fixed_test"] = {"lgbm_dart": met(yt, lg.predict(Xt), th), "xgboost": met(yt, xm.predict_proba(Xt)[:, 1], thx),
                         "tree_v20": met(yt, base.predict(Xt), th0)}
    out["external"] = {}
    for name in ("live_heldout", "benign_4k", "benign_13397"):
        e = load(EVAL / name / "features.npz"); Xee = e["X"].astype(np.float32); yee = e["y"].astype(np.int8)
        out["external"][name] = {"lgbm_dart": met(yee, lg.predict(Xee), th),
                                  "xgboost": met(yee, xm.predict_proba(Xee)[:, 1], thx),
                                  "tree_v20": met(yee, base.predict(Xee), th0)}
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
