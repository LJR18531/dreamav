"""快速 v6 树：特征选择 + 新/旧混样 + 官方安装器 hard negative。"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.features.pe_features import PEFeatureExtractor  # noqa: E402
from dreamav.models.tree import DEFAULT_PARAMS, lgb_feature_names  # noqa: E402

CACHE = ROOT / "data/cache/v10"; MODELS = ROOT / "data/models"; EVAL = ROOT / "data/cache/v10_eval"
REPORT = ROOT / "data/reports/tree_v6_fast"; SEED = 20261129
WEAK = ("header/checksum_valid", "header/has_debug", "header/pdb_present",
        "header/linker_version_major", "header/image_base_log", "general/headers_ratio")
HARD_NEG = [
    ROOT / "tools/unpack_tools/_downloads/7z2606-x64.exe",
    Path(r"E:\le\biancheng\fixgame\shell\node_modules\7zip-bin\win\ia32\7za.exe"),
    Path(r"E:\le\biancheng\fixgame\shell\node_modules\app-builder-bin\win\x64\app-builder.exe"),
    Path(r"E:\le\biancheng\fixgame\shell\node_modules\app-builder-bin\win\ia32\app-builder.exe"),
    Path(r"E:\le\biancheng\fixgame\shell\node_modules\app-builder-bin\win\arm64\app-builder.exe"),
    Path(r"D:\downloads\GhostDownloader\Programs\7z2501.exe"),
    Path(r"D:\downloads\GhostDownloader\Programs\rufus-4.11.exe"),
    Path(r"D:\downloads\GhostDownloader\Programs\hrkill-1.0.0.204.exe"),
]


def load(p):
    z = np.load(p, allow_pickle=False)
    return {k: z[k] for k in z.files}


def metric(y, s):
    out = {"n": int(len(y)), "auc": round(float(roc_auc_score(y, s)), 6)}
    for th in (0.5, 0.75):
        if (y == 1).any(): out[f"recall@{th}"] = round(float((s[y == 1] >= th).mean()), 4)
        if (y == 0).any(): out[f"fpr@{th}"] = round(float((s[y == 0] >= th).mean()), 4)
    return out


def main() -> int:
    t0 = time.time(); REPORT.mkdir(parents=True, exist_ok=True)
    names = list(lgb_feature_names())
    # 用 v20/v28 的 gain 取并集，保留 600 个特征
    imp = np.zeros(len(names), dtype=np.float64)
    for m in ("tree_v20_hdr.txt", "tree_v28.txt"):
        b = lgb.Booster(model_file=str(MODELS / m))
        imp += np.asarray(b.feature_importance(importance_type="gain"), dtype=np.float64)
    keep = np.argsort(imp)[-600:]
    keep = np.unique(keep)
    cut = [names.index(c) for c in WEAK if c in names]
    print(f"[features] {len(keep)}/{len(names)} weak={len(cut)}", flush=True)

    v5 = load(CACHE / "v5/features.npz")
    X5 = v5["X"][:, keep].astype(np.float32); y5 = v5["y"].astype(np.int8)
    sp = np.asarray([str(s) for s in v5["split"]])
    tr = np.where(sp == "train_pool")[0]; te = np.where(sp == "fixed_test")[0]
    v25 = load(CACHE / "v25/features.npz")
    Xo = v25["X"][:, keep].astype(np.float32); yo = v25["y"].astype(np.int8)
    rng = np.random.default_rng(SEED)
    ob, ow = np.where(yo == 1)[0], np.where(yo == 0)[0]; rng.shuffle(ob); rng.shuffle(ow)
    old_b, old_w = ob[:20000], ow[:22000]
    ex = PEFeatureExtractor(); hard = []
    for p in HARD_NEG:
        if p.is_file():
            r = ex.extract_file(str(p), max_bytes=64 * 1024 * 1024)
            if r.ok:
                hard.append(r.vector.astype(np.float32)[keep])
    Xh = np.stack(hard) if hard else np.zeros((0, len(keep)), dtype=np.float32)
    Xtr = np.vstack([X5[tr], Xo[old_b], Xo[old_w], *([Xh] * 4)])
    ytr = np.concatenate([y5[tr], np.ones(len(old_b), np.int8),
                          np.zeros(len(old_w) + len(Xh) * 4, np.int8)])
    # 只保留 feature keep 对应的 cut 下标
    keep_pos = {int(c): i for i, c in enumerate(keep)}
    for c in cut:
        if c in keep_pos:
            Xtr[:, keep_pos[c]] = 0.0
    Xte = X5[te].copy()
    for c in cut:
        if c in keep_pos:
            Xte[:, keep_pos[c]] = 0.0
    yte = y5[te]
    print(f"[data] train={Xtr.shape} black={int(ytr.sum())} white={int((ytr==0).sum())} test={Xte.shape} hard={len(Xh)}", flush=True)
    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=8, num_leaves=31, feature_fraction=0.7, bagging_fraction=1.0,
                  verbose=-1, seed=SEED)
    booster = lgb.train(params, lgb.Dataset(Xtr, label=ytr), num_boost_round=220,
                        valid_sets=[lgb.Dataset(Xte, label=yte)], valid_names=["test"],
                        callbacks=[lgb.early_stopping(40, verbose=False), lgb.log_evaluation(0)])
    booster.save_model(str(MODELS / "tree_v6_fast.txt"))
    out = {"features": len(keep), "train": int(len(ytr)), "test": int(len(yte)),
           "trees": booster.num_trees(), "test": metric(yte, booster.predict(Xte, num_iteration=booster.best_iteration))}
    for name, rel in (("live", "live_heldout/features.npz"), ("benign_4k", "benign_4k/features.npz"),
                      ("benign_13397", "benign_13397/features.npz")):
        e = load(EVAL / rel); Xe = e["X"][:, keep].astype(np.float32)
        for c in cut:
            if c in keep_pos:
                Xe[:, keep_pos[c]] = 0.0
        out[name] = metric(e["y"].astype(np.int8), booster.predict(Xe, num_iteration=booster.best_iteration))
    # 集成评估
    def sc(model, X):
        b = lgb.Booster(model_file=str(MODELS / model)); return b.predict(X)
    live = load(EVAL / "live_heldout/features.npz"); Xl = live["X"].astype(np.float32); yl = live["y"].astype(int)
    hn = load(EVAL / "benign_13397/features.npz"); Xh2 = hn["X"].astype(np.float32)
    b4 = load(EVAL / "benign_4k/features.npz"); Xb = b4["X"].astype(np.float32)
    s20a, s28a = sc("tree_v20_hdr.txt", Xl), sc("tree_v28.txt", Xl)
    s20h, s28h = sc("tree_v20_hdr.txt", Xh2), sc("tree_v28.txt", Xh2)
    s20b, s28b = sc("tree_v20_hdr.txt", Xb), sc("tree_v28.txt", Xb)
    s6a = booster.predict(Xl[:, keep], num_iteration=booster.best_iteration)
    s6h = booster.predict(Xh2[:, keep], num_iteration=booster.best_iteration)
    s6b = booster.predict(Xb[:, keep], num_iteration=booster.best_iteration)
    best = []
    for w20 in np.arange(0, 1.01, .1):
        for w28 in np.arange(0, 1.01 - w20 + .01, .1):
            w6 = 1 - w20 - w28
            if w6 < 0: continue
            for th in (.75,):
                l = float(((s20a * w20 + s28a * w28 + s6a * w6)[yl == 1] >= th).mean())
                h = float((s20h * w20 + s28h * w28 + s6h * w6 >= th).mean())
                b = float((s20b * w20 + s28b * w28 + s6b * w6 >= th).mean())
                if h <= .005 and b <= .005:
                    best.append({"w20": round(w20, 2), "w28": round(w28, 2), "w6": round(w6, 2),
                                 "live": round(l, 4), "hn_fpr": round(h, 4), "b4_fpr": round(b, 4)})
    best.sort(key=lambda x: -x["live"])
    out["ensembles"] = best[:10]
    (REPORT / "metrics.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
