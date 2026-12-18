"""v7 树：剔除“黑外壳”安装器/PyInstaller 包，避免模型把打包结构学成恶意。

背景：54,991 个黑训练样本里 4,204 个被 detect_installer 识别为
NSIS/Inno/7z-SFX/RAR-SFX/PyInstaller 等外壳（1 黑 + 大量白文件的典型）。
这些外壳的树高分会让正常安装器误报；本轮从树训练集中剔除，安装器检测仍由
内层复扫/YARA/Enzyme 负责。
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.models.tree import DEFAULT_PARAMS, lgb_feature_names  # noqa: E402

CACHE = ROOT / "data/cache/v10"
MODELS = ROOT / "data/models"
EVAL = ROOT / "data/cache/v10_eval"
REPORT = ROOT / "data/reports/tree_v7"
WEAK = ("header/checksum_valid", "header/has_debug", "header/pdb_present",
        "header/linker_version_major", "header/image_base_log", "general/headers_ratio")
SEED = 20261204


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
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=260)
    args = ap.parse_args()
    t0 = time.time(); REPORT.mkdir(parents=True, exist_ok=True)
    audit = json.loads((ROOT / "data/reports/black_installer_audit.json").read_text(encoding="utf-8"))
    installer_shas = {r["sha256"].lower() for r in audit.get("rows", [])}
    print(f"[audit] installer black {len(installer_shas)}", flush=True)
    z = load(CACHE / "v5/features.npz")
    X = z["X"].astype(np.float32); y = z["y"].astype(np.int8)
    sp = np.asarray([str(s) for s in z["split"]])
    sha = np.asarray([str(s).lower() for s in z["sha"]])
    tr = np.where(sp == "train_pool")[0]
    # 去掉黑外壳；白样本全部保留
    keep = np.array([not (y[i] == 1 and sha[i] in installer_shas) for i in tr])
    tr = tr[keep]
    names = list(lgb_feature_names()); cut = [names.index(c) for c in WEAK if c in names]
    Xtr = X[tr].copy(); Xtr[:, cut] = 0.0; ytr = y[tr]
    te = np.where(sp == "fixed_test")[0]
    Xte = X[te].copy(); Xte[:, cut] = 0.0; yte = y[te]
    # 平衡白:黑 = 1.1
    rng = np.random.default_rng(SEED)
    wt = np.where(ytr == 0)[0]; bt = np.where(ytr == 1)[0]
    target = int(round(len(wt) / 1.1))
    if len(bt) > target: bt = rng.choice(bt, size=target, replace=False)
    idx = np.concatenate([wt, bt]); rng.shuffle(idx)
    Xtr, ytr = Xtr[idx], ytr[idx]
    print(f"[data] train={Xtr.shape} black={int(ytr.sum())} white={int((ytr==0).sum())} test={Xte.shape}", flush=True)
    params = dict(DEFAULT_PARAMS); params.update(num_threads=8, verbose=-1, seed=SEED)
    booster = lgb.train(params, lgb.Dataset(Xtr, label=ytr), num_boost_round=args.rounds,
                        valid_sets=[lgb.Dataset(Xte, label=yte)], valid_names=["test"],
                        callbacks=[lgb.early_stopping(50, verbose=False), lgb.log_evaluation(0)])
    booster.save_model(str(MODELS / "tree_v7_clean_bundles.txt"))
    out = {"removed_installer_black": len(installer_shas), "train": int(len(ytr)),
           "test": metric(yte, booster.predict(Xte, num_iteration=booster.best_iteration)),
           "trees": booster.num_trees(), "weak_zeroed": list(WEAK)}
    for name, rel in (("live", "live_heldout/features.npz"), ("benign_4k", "benign_4k/features.npz"),
                      ("benign_13397", "benign_13397/features.npz")):
        e = load(EVAL / rel); Xe = e["X"].astype(np.float32); Xe[:, cut] = 0.0
        out[name] = metric(e["y"].astype(np.int8), booster.predict(Xe, num_iteration=booster.best_iteration))
    (REPORT / "metrics.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
