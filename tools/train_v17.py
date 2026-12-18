"""V17 全量模型：所有恶意数据（除 1,015 + 141 测试集）+ 1:1 白样本
+ 硬负样本加权 + SHAP 贪心特征空间对抗增强（20/50 预算）。

与 v16 的区别：
  * 训练数据从 21,110 扩到 22,286（wave6/wave8/clean/wave10_heldout 全部入库）；
  * 硬负样本在**训练白样本内部**加权，不再消耗 benign_13397 池子里的样本；
  * 对抗增强 3,000 行（2,000@20 + 1,000@50），比 v16 的 1,000 行更强；
  * 先留 5% 内部验证找 best_iteration，再用全部数据按该轮数重训（不浪费数据）。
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
from dreamav.models.tree import DEFAULT_PARAMS  # noqa: E402

CACHE = ROOT / "data" / "cache" / "v10"
EVAL = ROOT / "data" / "cache" / "v10_eval"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
THRESHOLD = 0.75


def stable(key: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{key}".encode()).hexdigest()[:16], 16)


def attack(booster: lgb.Booster, X: np.ndarray, target: np.ndarray, budget: int) -> np.ndarray:
    Xa = X.copy()
    for i in range(len(X)):
        if booster.predict(Xa[i:i + 1])[0] < THRESHOLD:
            continue
        for _ in range(budget):
            contrib = np.asarray(booster.predict(Xa[i:i + 1], pred_contrib=True))[0, :-1]
            applied = False
            for j in np.argsort(-contrib)[:10]:
                if contrib[j] <= 1e-6:
                    break
                cand = min(float(Xa[i, j]), float(target[j]))
                if cand >= Xa[i, j] - 1e-9:
                    cand = 0.0
                if cand < Xa[i, j] - 1e-9:
                    Xa[i, j] = cand
                    applied = True
                    break
            if not applied:
                break
            if booster.predict(Xa[i:i + 1])[0] < THRESHOLD:
                break
    return Xa


def load_eval(name: str) -> tuple[np.ndarray, np.ndarray]:
    z = np.load(EVAL / name / "features.npz")
    return z["X"].astype(np.float32), z["y"].astype(np.int8)


def metrics(booster: lgb.Booster, thr: float = THRESHOLD) -> dict:
    out = {}
    for name in ("live_heldout", "live_oct_heldout", "benign_13397", "benign_4k"):
        X, y = load_eval(name)
        s = booster.predict(X)
        if int(y.sum()) > 0:
            out[name] = {"n": int(len(y)), "recall": float((s >= thr).mean()),
                         "median": float(np.median(s))}
        else:
            out[name] = {"n": int(len(y)), "fp_rate": float((s >= thr).mean()),
                         "fp_count": int((s >= thr).sum())}
    return out


def main() -> int:
    t_all = time.time()
    z = np.load(CACHE / "v17_all" / "features.npz")
    X = z["X"].astype(np.float32)
    y = z["y"].astype(np.int8)
    ok = z["ok"].astype(bool)
    sha = [str(s).lower() for s in z["sha"]]
    X, y = X[ok], y[ok]
    sha = [s for s, good in zip(sha, ok) if good]
    print(f"[数据] {len(y)} 条（mal={(y == 1).sum()} ben={(y == 0).sum()}），skip={int((~ok).sum())}", flush=True)

    v16 = lgb.Booster(model_file=str(MODELS / "tree_v16_adv.txt"))
    ben_idx = np.flatnonzero(y == 0)
    mal_idx = np.flatnonzero(y == 1)

    # 1) 硬负样本加权：训练白样本里 v16 打高分的样本提权（不碰测试集）
    ben_scores = v16.predict(X[ben_idx])
    weight = np.ones(len(y), dtype=np.float32)
    hard = ben_scores >= 0.5
    mid = (ben_scores >= 0.3) & ~hard
    weight[ben_idx[hard]] = 5.0
    weight[ben_idx[mid]] = 2.0
    print(f"[硬负样本] 训练白样本 score>=0.5: {int(hard.sum())}（5x），0.3~0.5: {int(mid.sum())}（2x）", flush=True)

    # 2) 对抗增强：2,000 行 20 预算 + 1,000 行 50 预算（特征空间，不生成 PE）
    ben4, _ = load_eval("benign_4k")
    target = np.median(ben4, axis=0)
    valid = np.array([stable(s, "v17valid") % 100 < 5 for s in sha], dtype=bool)
    pick = sorted([int(i) for i in mal_idx if not valid[i]], key=lambda i: stable(sha[i], "adv17"))
    p20 = pick[:2000]
    p50 = pick[2000:3000]
    adv_path = CACHE / "v17_adv.npz"
    if adv_path.exists():
        za = np.load(adv_path)
        Xa20, Xa50 = za["a20"].astype(np.float32), za["a50"].astype(np.float32)
        print(f"[对抗增强] 复用缓存 {Xa20.shape} + {Xa50.shape}", flush=True)
    else:
        t0 = time.time()
        Xa20 = attack(v16, X[p20], target, 20)
        Xa50 = attack(v16, X[p50], target, 50)
        np.savez_compressed(adv_path, a20=Xa20, a50=Xa50,
                            p20=np.asarray(p20), p50=np.asarray(p50))
        print(f"[对抗增强] 20x{len(p20)} + 50x{len(p50)} 完成 {time.time() - t0:.0f}s", flush=True)

    # 3) 内部 5% 验证找 best_iteration
    Xb = np.vstack([X, Xa20, Xa50]).astype(np.float32)
    yb = np.concatenate([y, np.ones(len(Xa20) + len(Xa50), dtype=np.int8)])
    wb = np.concatenate([weight, np.ones(len(Xa20) + len(Xa50), dtype=np.float32)])
    # 对抗副本一律视为训练数据（其源行已排除在验证集之外）
    vb = np.concatenate([valid, np.zeros(len(Xa20) + len(Xa50), dtype=bool)])

    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=8, verbose=-1, seed=20261122, metric="auc")
    dtrain = lgb.Dataset(Xb[~vb], label=yb[~vb], weight=wb[~vb], free_raw_data=False)
    dvalid = lgb.Dataset(Xb[vb], label=yb[vb], weight=wb[vb], reference=dtrain)
    probe = lgb.train(params, dtrain, num_boost_round=700, valid_sets=[dvalid],
                      callbacks=[lgb.early_stopping(40, verbose=False), lgb.log_evaluation(100)])
    best_iter = max(50, int(probe.best_iteration or 400))
    print(f"[调参] best_iteration={best_iter} valid_auc={probe.best_score['valid_0']['auc']:.5f}", flush=True)

    # 4) 全量按 best_iteration 重训
    dtrain_full = lgb.Dataset(Xb, label=yb, weight=wb, free_raw_data=False)
    booster = lgb.train(params, dtrain_full, num_boost_round=best_iter)
    booster.save_model(str(MODELS / "tree_v17_all.txt"))
    dur = time.time() - t_all
    m = metrics(booster)
    (MODELS / "tree_v17_all.meta.json").write_text(json.dumps({
        "feature_set": "dreamav-pe-v5-nostamp", "dim": int(X.shape[1]),
        "num_trees": best_iter, "n_train": int(len(yb)),
        "n_mal": int((yb == 1).sum()), "n_ben": int((yb == 0).sum()),
        "method": "全量数据 1:1 + 硬负样本加权 + SHAP 对抗增强(20x2000/50x1000)",
        "best_iteration": best_iter, "threshold": THRESHOLD, "seed": 20261122,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "train_seconds": round(dur, 1),
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    (REPORTS / "train_v17_all.json").write_text(json.dumps(m, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(m, ensure_ascii=False, indent=1))
    print(f"[完成] {dur:.0f}s -> tree_v17_all.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
