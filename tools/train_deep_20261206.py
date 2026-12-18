"""深度改进：当前 train/val 可用特征池上训练更大 1:1 集成模型。

不把 test 拉回训练；不做 300k 假数据。报告实际训练规模、FPR 和 live recall。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "data/cache/v10"
EVAL = ROOT / "data/cache/v10_eval"
OUT = ROOT / "data/reports/deep_model_20261206.json"
MODELS = ROOT / "data/models"
SEED = 20261206


def load(p: Path) -> dict:
    z = np.load(p, allow_pickle=False); return {k: z[k] for k in z.files}


def banned() -> set[str]:
    out = set()
    for f in ("live_heldout", "live_oct_heldout", "wave6", "wave7b", "wave8_heldout",
              "wave10_heldout", "benign_4k", "benign_13397", "clean_mal"):
        z = np.load(EVAL / f / "features.npz", allow_pickle=True)
        out.update(str(s).lower() for s in z["sha"])
    v5 = load(CACHE / "v5/features.npz")
    out.update(str(s).lower() for s, sp in zip(v5["sha"], v5["split"]) if str(sp) == "fixed_test")
    return out


def met(y: np.ndarray, s: np.ndarray, th: float) -> dict:
    d = {"n": int(len(y))}
    if len(set(y.tolist())) > 1:
        d["auc"] = round(float(roc_auc_score(y, s)), 6)
    if (y == 1).any(): d["recall"] = round(float((s[y == 1] >= th).mean()), 4)
    if (y == 0).any(): d["fpr"] = round(float((s[y == 0] >= th).mean()), 5)
    return d


def th_at_fpr(neg: np.ndarray, fpr: float) -> float:
    return float(np.nextafter(np.quantile(np.sort(neg), 1 - fpr), 1.0))


def main() -> int:
    split_rows = {}
    import csv
    for r in csv.DictReader((ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8")):
        if r["split"] in ("train", "val"):
            split_rows[r["sha256"].lower()] = (r["split"], 1 if r["label"] == "black" else 0)
    bad = banned()
    pools = {("train", 1): [], ("train", 0): [], ("val", 1): [], ("val", 0): []}
    seen = set()

    def add(z: dict) -> None:
        X = z["X"].astype(np.float32); y = z["y"].astype(np.int8)
        for i, s in enumerate(z["sha"]):
            s = str(s).lower()
            if s in seen or s in bad or s not in split_rows: continue
            sp, lab = split_rows[s]
            if int(y[i]) != lab: continue
            pools[(sp, lab)].append(i); seen.add(s)

    z28 = load(CACHE / "v28/features.npz"); add(z28)
    # 额外黑/硬负样本：先写入独立缓存，再追加索引（保持同一 1653 维）
    arrays = [z28["X"]]; labels = [z28["y"]]
    base_n = len(z28["X"])
    for f, label in (("black_extra_80k", 1), ("hardneg_phase1", 0)):
        z = load(CACHE / f / "features.npz")
        start = sum(len(x) for x in arrays)
        X = z["X"].astype(np.float32); y = np.full(len(X), label, dtype=np.int8)
        arrays.append(X); labels.append(y)
        for i, s in enumerate(z["sha"]):
            s = str(s).lower()
            if s in seen or s in bad or s not in split_rows: continue
            sp, lab = split_rows[s]
            if lab != label: continue
            pools[(sp, lab)].append(start + i); seen.add(s)
    Xall = np.vstack(arrays); yall = np.concatenate(labels)
    # 每个 split 严格 1:1
    rng = np.random.default_rng(SEED); data = {}
    for sp in ("train", "val"):
        b = np.asarray(pools[(sp, 1)]); w = np.asarray(pools[(sp, 0)])
        n = min(len(b), len(w)); take_b = rng.choice(b, n, replace=False) if len(b) > n else b
        take_w = rng.choice(w, n, replace=False) if len(w) > n else w
        data[sp] = (Xall[take_b], np.ones(len(take_b), np.int8), Xall[take_w], np.zeros(len(take_w), np.int8),
                    len(b), len(w))
    Xt = np.vstack([data["train"][0], data["train"][2]]); yt = np.concatenate([data["train"][1], data["train"][3]])
    Xv = np.vstack([data["val"][0], data["val"][2]]); yv = np.concatenate([data["val"][1], data["val"][3]])
    # 校准使用全部 val 白
    Xvw = data["val"][2]
    out = {"seed": SEED, "v28": len(z28["sha"]), "pools": {str(k): len(v) for k, v in pools.items()},
           "fit": {"n": int(len(yt)), "black": int((yt == 1).sum()), "white": int((yt == 0).sum())},
           "val": {"n": int(len(yv)), "black": int((yv == 1).sum()), "white": int((yv == 0).sum())},
           "models": {}}
    # LightGBM GBDT
    t0 = time.time()
    lg = lgb.train({"objective": "binary", "boosting_type": "gbdt", "num_leaves": 63,
                    "learning_rate": .035, "feature_fraction": .8, "bagging_fraction": .85,
                    "bagging_freq": 1, "min_data_in_leaf": 40, "num_threads": 8,
                    "verbose": -1, "seed": SEED},
                   lgb.Dataset(Xt, label=yt), num_boost_round=650)
    pvl = lg.predict(Xvw); thl = th_at_fpr(pvl, .001)
    lg.save_model(str(MODELS / "deep_20261206_lgbm.txt"))
    out["models"]["lgbm_gbdt"] = {"train_s": round(time.time() - t0, 1), "threshold": round(thl, 6),
                                  "calib_fpr": round(float((pvl >= thl).mean()), 5)}
    # LightGBM DART（多样性）
    t0 = time.time()
    ld = lgb.train({"objective": "binary", "boosting_type": "dart", "num_leaves": 63,
                    "learning_rate": .045, "feature_fraction": .75, "bagging_fraction": .8,
                    "bagging_freq": 1, "min_data_in_leaf": 40, "num_threads": 8,
                    "verbose": -1, "seed": SEED + 1},
                   lgb.Dataset(Xt, label=yt), num_boost_round=240)
    pvd = ld.predict(Xvw); thd = th_at_fpr(pvd, .001)
    ld.save_model(str(MODELS / "deep_20261206_lgbm_dart.txt"))
    out["models"]["lgbm_dart"] = {"train_s": round(time.time() - t0, 1), "threshold": round(thd, 6),
                                  "calib_fpr": round(float((pvd >= thd).mean()), 5)}
    # 简单平均集成
    pve = (pvl + pvd) / 2
    the = th_at_fpr(pve, .001)
    # 外部评测
    v5 = load(CACHE / "v5/features.npz"); ti = np.where(np.asarray([str(s) for s in v5["split"]]) == "fixed_test")[0]
    Xfixed, yfixed = v5["X"].astype(np.float32)[ti], v5["y"].astype(np.int8)[ti]
    ev = {}
    names = ("fixed_test", "live_heldout", "wave6", "wave7b", "wave8_heldout", "wave10_heldout",
             "benign_4k", "benign_13397")
    for name in names:
        if name == "fixed_test": Xe, ye = Xfixed, yfixed
        else:
            z = np.load(EVAL / name / "features.npz", allow_pickle=True); Xe, ye = z["X"].astype(np.float32), z["y"].astype(np.int8)
        pl = lg.predict(Xe); pd = ld.predict(Xe); pe = (pl + pd) / 2
        ev[name] = {"lgbm_gbdt": met(ye, pl, thl), "lgbm_dart": met(ye, pd, thd), "ensemble": met(ye, pe, the)}
    out["external"] = ev
    # baseline tree_v20
    try:
        base = lgb.Booster(model_file=str(MODELS / "tree_v20_hdr.txt"))
        ev0 = {}
        for name in names:
            Xe, ye = (Xfixed, yfixed) if name == "fixed_test" else (
                np.load(EVAL / name / "features.npz", allow_pickle=True)["X"].astype(np.float32),
                np.load(EVAL / name / "features.npz", allow_pickle=True)["y"].astype(np.int8))
            ev0[name] = met(ye, base.predict(Xe), .75)
        out["external_tree_v20"] = ev0
    except Exception as exc:
        out["external_tree_v20"] = {"error": str(exc)}
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
