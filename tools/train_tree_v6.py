"""v6 树模型：v5 新语料 + 旧样本时间衰减 + 官方安装器 hard negative，剪掉弱 header 捷径。"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.features.pe_features import PEFeatureExtractor  # noqa: E402
from dreamav.models.tree import DEFAULT_PARAMS, lgb_feature_names  # noqa: E402

MODELS = ROOT / "data/models"
CACHE = ROOT / "data/cache/v10"
EVAL = ROOT / "data/cache/v10_eval"
REPORT = ROOT / "data/reports/tree_v6"
WEAK = (
    "header/checksum_valid", "header/has_debug", "header/pdb_present",
    "header/linker_version_major", "header/image_base_log", "general/headers_ratio",
)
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
SEED = 20261129


def load(p):
    z = np.load(p, allow_pickle=False)
    return {k: z[k] for k in z.files}


def metric(y, s):
    out = {"n": int(len(y))}
    if len(np.unique(y)) == 2:
        out["auc"] = float(roc_auc_score(y, s))
        out["ap"] = float(average_precision_score(y, s))
    for th in (0.3, 0.5, 0.6, 0.75):
        if (y == 1).any(): out[f"recall@{th}"] = round(float((s[y == 1] >= th).mean()), 4)
        if (y == 0).any(): out[f"fpr@{th}"] = round(float((s[y == 0] >= th).mean()), 4)
    return out


def main() -> int:
    t0 = time.time(); REPORT.mkdir(parents=True, exist_ok=True)
    v5 = load(CACHE / "v5/features.npz")
    X5 = v5["X"].astype(np.float32); y5 = v5["y"].astype(np.int8)
    sp = np.asarray([str(s) for s in v5["split"]])
    sha5 = np.asarray([str(s).lower() for s in v5["sha"]])
    tr = np.where(sp == "train_pool")[0]; te = np.where(sp == "fixed_test")[0]
    # 旧样本：只补不在 v5 的 sha，避免重复
    v25 = load(CACHE / "v25/features.npz")
    old_sha = np.asarray([str(s).lower() for s in v25["sha"]])
    keep_old = np.array([s not in set(sha5) for s in old_sha])
    Xo, yo = v25["X"].astype(np.float32)[keep_old], v25["y"].astype(np.int8)[keep_old]
    rng = np.random.default_rng(SEED)
    ob, ow = np.where(yo == 1)[0], np.where(yo == 0)[0]
    rng.shuffle(ob); rng.shuffle(ow)
    old_b = ob[:30000]; old_w = ow[:35000]
    # hard negative：官方安装器/构建工具，重复 4 次提高权重
    ex = PEFeatureExtractor()
    hard_X, hard_sha = [], []
    for p in HARD_NEG:
        if not p.is_file():
            continue
        print(f"[hard-neg] {p.name}", flush=True)
        r = ex.extract_file(str(p), max_bytes=64 * 1024 * 1024)
        if r.ok:
            hard_X.append(r.vector.astype(np.float32)); hard_sha.append(hashlib.sha256(p.read_bytes()).hexdigest())
    Xh = np.stack(hard_X) if hard_X else np.zeros((0, len(lgb_feature_names())), dtype=np.float32)
    Xtr = np.vstack([X5[tr], Xo[old_b], Xo[old_w], *([Xh] * 4)])
    ytr = np.concatenate([y5[tr], np.ones(len(old_b), np.int8), np.zeros(len(old_w) + len(Xh) * 4, np.int8)])
    names = list(lgb_feature_names()); cut = [names.index(c) for c in WEAK if c in names]
    Xtr[:, cut] = 0.0
    Xte = X5[te].copy(); Xte[:, cut] = 0.0
    yte = y5[te]
    print(f"train {Xtr.shape} black={int(ytr.sum())} white={int((ytr==0).sum())} test={Xte.shape} hard_neg={len(Xh)}", flush=True)
    params = dict(DEFAULT_PARAMS); params.update(num_threads=8, verbose=-1, seed=SEED)
    booster = lgb.train(params, lgb.Dataset(Xtr, label=ytr), num_boost_round=300,
                        valid_sets=[lgb.Dataset(Xte, label=yte)], valid_names=["test"],
                        callbacks=[lgb.early_stopping(60, verbose=False), lgb.log_evaluation(0)])
    booster.save_model(str(MODELS / "tree_v6.txt"))
    out = {"train": int(len(ytr)), "test": int(len(yte)), "trees": booster.num_trees(),
           "weak_zeroed": list(WEAK), "hard_neg": len(Xh), "test": metric(yte, booster.predict(Xte, num_iteration=booster.best_iteration))}
    for name, rel in (("live", "live_heldout/features.npz"), ("benign_4k", "benign_4k/features.npz"),
                      ("benign_13397", "benign_13397/features.npz")):
        e = load(EVAL / rel); Xe = e["X"].astype(np.float32); Xe[:, cut] = 0.0
        out[name] = metric(e["y"].astype(np.int8), booster.predict(Xe, num_iteration=booster.best_iteration))
    (REPORT / "metrics.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    # 与 v20/v28 的简单加权对比
    ens = {}
    for m in ("tree_v20_hdr.txt", "tree_v28.txt", "tree_v5b_safe.txt"):
        p = MODELS / m
        if p.exists():
            b = lgb.Booster(model_file=str(p))
            ens[m] = {"live": b.predict(load(EVAL / "live_heldout/features.npz")["X"].astype(np.float32)),
                      "hn": b.predict(np.load(EVAL / "benign_13397/features.npz")["X"].astype(np.float32)),
                      "b4": b.predict(np.load(EVAL / "benign_4k/features.npz")["X"].astype(np.float32))}
    yl = load(EVAL / "live_heldout/features.npz")["y"].astype(int)
    out["compare"] = {}
    for m, d in ens.items():
        out["compare"][m] = {"live@.75": round(float((d["live"][yl == 1] >= .75).mean()), 4),
                             "hn@.75": round(float((d["hn"] >= .75).mean()), 4),
                             "b4@.75": round(float((d["b4"] >= .75).mean()), 4)}
    (REPORT / "metrics.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
