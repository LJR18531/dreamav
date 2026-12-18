"""对抗增强：用 v15 的 SHAP 贪心攻击生成 20 特征扰动训练样本，再训 v16_adv。

注意：攻击在特征空间，不生成可执行 PE；评估用 v15/v14 都没见过的 1,015 条新鲜留出。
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
from dreamav.data.corpus import load_manifest  # noqa: E402
from dreamav.models.tree import DEFAULT_PARAMS  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
CACHE = ROOT / "data" / "cache" / "v10"
EVAL = ROOT / "data" / "cache" / "v10_eval"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
THRESHOLD = 0.75
BUDGET = 20


def stable(key: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{key}".encode()).hexdigest()[:16], 16)


def attack(booster: lgb.Booster, X: np.ndarray, target: np.ndarray, budget: int = BUDGET) -> np.ndarray:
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


def load_cache(path: Path) -> tuple[np.ndarray, np.ndarray, list[str]]:
    z = np.load(path)
    return z["X"].astype(np.float32), z["y"].astype(np.int8), [str(s).lower() for s in z["sha"]]


def main() -> int:
    X, y, sha = load_cache(CACHE / "v15_hn" / "features.npz")
    v15 = lgb.Booster(model_file=str(MODELS / "tree_v15_hn.txt"))
    ben = np.load(EVAL / "benign_4k" / "features.npz")["X"].astype(np.float32)
    target = np.median(ben, axis=0)

    mal_idx = np.flatnonzero(y == 1)
    pick = sorted(mal_idx, key=lambda i: stable(sha[i], "advpick"))[:1000]
    print(f"[adv] augment {len(pick)} malicious rows")
    t = time.time()
    Xa = attack(v15, X[pick], target)
    print(f"[adv] attack done {time.time()-t:.1f}s")
    X_train = np.vstack([X, Xa]).astype(np.float32)
    y_train = np.concatenate([y, np.ones(len(Xa), dtype=np.int8)])

    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=8, verbose=-1, seed=20261121)
    booster = lgb.train(params, lgb.Dataset(X_train, label=y_train), num_boost_round=300)
    booster.save_model(str(MODELS / "tree_v16_adv.txt"))
    (MODELS / "tree_v16_adv.meta.json").write_text(json.dumps({
        "feature_set": "dreamav-pe-v5-nostamp", "dim": int(X.shape[1]), "num_trees": 300,
        "method": "SHAP greedy feature-space adversarial augmentation (20 features)",
        "augmented_rows": int(len(Xa)), "threshold": THRESHOLD, "seed": 20261121,
    }, indent=2), encoding="utf-8")

    Xtest, ytest, _ = load_cache(EVAL / "live_heldout" / "features.npz")
    results = {}
    for name, model in (("v15_hn", v15), ("v16_adv", booster)):
        before = model.predict(Xtest)
        Xtest_att = attack(model, Xtest, target)
        after = model.predict(Xtest_att)
        results[name] = {
            "clean_recall": float((before >= THRESHOLD).mean()),
            "attacked_recall": float((after >= THRESHOLD).mean()),
            "detected": int((before >= THRESHOLD).sum()),
            "evaded": int(((before >= THRESHOLD) & (after < THRESHOLD)).sum()),
            "evasion_rate_on_detected": float(((before >= THRESHOLD) & (after < THRESHOLD)).sum() / max(1, (before >= THRESHOLD).sum())),
        }
        print(name, results[name])
    (REPORTS / "adv_train_metrics.json").write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
