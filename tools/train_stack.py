"""Stacking：用 prod / v11_12b / v15 的分数 + 元特征训一个 3 棵树的二级模型。

严谨性说明：
- v15 的 OOF 分数用 5 折重新训练得到，避免二级模型直接看到 v15 在训练行上的
  过拟合分数；
- prod/v11_12b 是旧模型（没在 2026 新鲜样本上训练），对新鲜样本天然是 OOF；
  对旧训练行它们在样本内，这部分会在报告里标注为已知乐观偏差；
- 硬负样本的测试集 `manifest_benign_hn_eval.csv` 与 benign_4k 完全不参与训练。
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.data.corpus import load_manifest  # noqa: E402
from dreamav.models.tree import DEFAULT_PARAMS  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
MODELS = ROOT / "data" / "models"
CACHE = ROOT / "data" / "cache" / "v10"
EVAL = ROOT / "data" / "cache" / "v10_eval"
REPORTS = ROOT / "data" / "reports"


def stable(key: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{key}".encode()).hexdigest()[:16], 16)


def align(manifest: Path, features: Path) -> tuple[np.ndarray, np.ndarray, list[str], np.ndarray]:
    rows = load_manifest(manifest)
    z = np.load(features)
    Xall = z["X"].astype(np.float32)
    idx = {str(h).lower(): i for i, h in enumerate(z["sha"])}
    keep = [s for s in rows if s.sha256.lower() in idx]
    X = np.stack([Xall[idx[s.sha256.lower()]] for s in keep]).astype(np.float32)
    y = np.array([s.label for s in keep], dtype=np.int8)
    sha = [s.sha256.lower() for s in keep]
    size = np.array([s.size for s in keep], dtype=np.float32)
    return X, y, sha, size


def fit_fold(X: np.ndarray, y: np.ndarray, train_mask: np.ndarray) -> lgb.Booster:
    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=8, verbose=-1, seed=20261121)
    ds = lgb.Dataset(X[train_mask], label=y[train_mask], free_raw_data=False)
    return lgb.train(params, ds, num_boost_round=300)


def oof_scores(X: np.ndarray, y: np.ndarray, sha: list[str]) -> np.ndarray:
    folds = np.array([stable(h, "stackfold") % 5 for h in sha])
    out = np.zeros(len(y), dtype=np.float64)
    for fold in range(5):
        tr = folds != fold
        va = ~tr
        booster = fit_fold(X, y, tr)
        out[va] = booster.predict(X[va])
        print(f"[OOF] fold {fold}: train {int(tr.sum())}, valid {int(va.sum())}")
    return out


def make_meta(prod: np.ndarray, v11: np.ndarray, v15: np.ndarray, X: np.ndarray) -> np.ndarray:
    return np.column_stack(
        [
            prod,
            v11,
            v15,
            prod - v15,
            prod * v15,
            X[:, 0],    # general/file_size_log
            X[:, 4],    # general/num_sections
            X[:, 984],  # imports_agg/num_dlls_log
            X[:, 985],  # imports_agg/num_funcs_log
        ]
    ).astype(np.float32)


def eval_set(name: str, path: Path, prod, v11, v15, meta_model) -> dict:
    z = np.load(path)
    X = z["X"].astype(np.float32)
    f = make_meta(prod.predict(X), v11.predict(X), v15.predict(X), X)
    s = meta_model.predict(f)
    y = z["y"]
    if int(y.sum()) == 0:
        return {"n": len(y), "fp@0.75": float((s >= 0.75).mean()), "fp@0.5": float((s >= 0.5).mean())}
    return {"n": len(y), "recall@0.75": float((s >= 0.75).mean())}


def main() -> int:
    X, y, sha, size = align(CORPUS / "manifest_v15_hn_train.csv", CACHE / "v15_hn" / "features.npz")
    print(f"[meta] train {len(y)}（恶意 {int(y.sum())} / 良性 {int((y==0).sum())}）")
    prod = lgb.Booster(model_file=str(MODELS / "tree_lgbm.txt"))
    v11 = lgb.Booster(model_file=str(MODELS / "tree_v11_12b.txt"))
    v15 = lgb.Booster(model_file=str(MODELS / "tree_v15_hn.txt"))

    oof = oof_scores(X, y, sha)
    meta_X = make_meta(prod.predict(X), v11.predict(X), oof, X)
    params = {"objective": "binary", "metric": "auc", "num_leaves": 4, "max_depth": 2,
              "learning_rate": 0.05, "verbose": -1, "num_threads": 8,
              "min_data_in_leaf": 50, "feature_fraction": 1.0, "seed": 20261121}
    meta = lgb.train(params, lgb.Dataset(meta_X, label=y), num_boost_round=3)
    meta.save_model(str(MODELS / "meta_stack.txt"))
    (MODELS / "meta_stack.meta.json").write_text(json.dumps({"features": [
        "prod", "v11_12b", "v15_hn", "prod-v15", "prod*v15",
        "file_size_log", "num_sections", "num_dlls_log", "num_funcs_log"], "trees": 3}, indent=2), encoding="utf-8")

    results = {
        "benign_hn_eval": eval_set("benign_hn_eval", EVAL / "benign_13397" / "features.npz", prod, v11, v15, meta),
        "benign_4k": eval_set("benign_4k", EVAL / "benign_4k" / "features.npz", prod, v11, v15, meta),
        "fresh_all": eval_set("fresh_all", EVAL / "live_heldout" / "features.npz", prod, v11, v15, meta),
        "wave8": eval_set("wave8", EVAL / "wave8_heldout" / "features.npz", prod, v11, v15, meta),
        "clean72": eval_set("clean72", EVAL / "clean_mal" / "features.npz", prod, v11, v15, meta),
    }
    # benign_hn_eval path uses full 13k cache; here we report the full 13k FP for the meta,
    # and separately the untouched 6,775 subset below.
    rows = list(csv.DictReader(open(CORPUS / "manifest_benign_hn_eval.csv", encoding="utf-8")))
    z13 = np.load(EVAL / "benign_13397" / "features.npz")
    idx13 = {str(h).lower(): i for i, h in enumerate(z13["sha"])}
    keep = [r["sha256"].lower() for r in rows if r["sha256"].lower() in idx13]
    Xeval = z13["X"][[idx13[h] for h in keep]].astype(np.float32)
    s_eval = meta.predict(make_meta(prod.predict(Xeval), v11.predict(Xeval), v15.predict(Xeval), Xeval))
    results["benign_hn_eval_untouched"] = {"n": len(keep), "fp@0.75": float((s_eval >= 0.75).mean()),
                                          "fp@0.5": float((s_eval >= 0.5).mean())}
    (REPORTS / "stack_metrics.json").write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(results, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
