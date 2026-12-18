"""深层调校：用 val 分组 OOF 训练 stacking 融合所有新版模型。

* base：生产树、169k GBDT/deep/Extra/DART、191k OOF、ECSA 2/48、4/64、v3
* meta：标准化 + 逻辑回归；GroupKFold 按 black family / white bucket 分组
* 阈值：仅用 OOF val 白 FPR 0.4%
* 外部 clean 集只评测
"""
from __future__ import annotations

import csv
import json
import math
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
TREE = np.load(ROOT / "data/reports/retrain_tree_20261211_scores.npz", allow_pickle=True)
B191 = np.load(ROOT / "data/reports/retrain_tree_full191k_20261211_scores.npz", allow_pickle=True)
POOL = np.load(ROOT / "data/cache/v10/retrain_20261211/pool.npz", allow_pickle=False)
META = {r["sha256"].lower(): r["split"] for r in csv.DictReader(
    (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8"))}
DATASETS = ("fixed_test", "live_heldout", "wave6", "wave7b", "wave10_heldout",
            "benign_4k", "benign_13397")
ECSA_TAGS = ("ecsa_v2_20261211", "ecsa_v2_4x64_20261211", "ecsa_v3_4x64_20261212")
OUT = ROOT / "data/reports/stack_tuning_20261212.json"


def logit(p):
    p = np.clip(np.asarray(p, dtype=np.float64), 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


def sig(z):
    z = np.asarray(z, dtype=np.float64)
    return np.where(z >= 0, 1 / (1 + np.exp(-z)), np.exp(z) / (1 + np.exp(z)))


def th_at(neg, fpr):
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    a = int(math.floor(float(fpr) * len(b)))
    return (float(np.nextafter(b[0], np.inf)) if a <= 0 else
            float(np.nextafter(b[a - 1], np.inf)))


def met(y, p, th):
    y = np.asarray(y)
    d = {"n": int(len(y)), "positives": int((y == 1).sum()),
         "negatives": int((y == 0).sum()), "threshold": round(float(th), 6)}
    if len(set(y.tolist())) > 1:
        d["auc"] = round(float(roc_auc_score(y, p)), 6)
    if (y == 1).any():
        d["recall"] = round(float((p[y == 1] >= th).mean()), 4)
    if (y == 0).any():
        d["fpr"] = round(float((p[y == 0] >= th).mean()), 5)
    return d


def group_key(label, fam, bucket, i):
    # 黑按 family 分组；白 bucket 只有 3 个，再按序号分 5 组，保证每折有白样本。
    return (f"b:{fam}") if int(label) == 1 else (f"w:{bucket}:{i % 5}")


def build_val():
    sp = np.asarray([str(s) for s in POOL["split"]])
    y = POOL["y"].astype(np.int8)
    fam = np.asarray([str(s) for s in POOL["family"]])
    bucket = np.asarray([str(s) for s in POOL["bucket"]])
    sha = np.asarray([str(s).lower() for s in POOL["sha"]])
    idx = np.where(sp == "val")[0]
    print("[val] loading features", flush=True)
    X = POOL["X"][idx]
    yy = y[idx]
    ss = sha[idx]
    print("[val] features", X.shape, flush=True)
    fam_v = fam[idx]
    bucket_v = bucket[idx]
    groups = np.asarray([group_key(yy[i], fam_v[i], bucket_v[i], i)
                         for i in range(len(yy))], dtype=object)
    feats = {}
    # tree models
    names = {"prod": ("tree_v20_hdr.txt", "tree_v28.txt"),
             "gbdt": ("retrain_20261211_gbdt.txt",),
             "extra": ("retrain_20261211_extra.txt",),
             "deep": ("retrain_20261211_gbdt_deep.txt",),
             "dart": ("retrain_20261211_dart.txt",)}
    for name, files in names.items():
        preds = []
        for f in files:
            print("[val] predict", name, f, flush=True)
            b = lgb.Booster(model_file=str(ROOT / "data/models" / f))
            preds.append(np.asarray(b.predict(X), dtype=np.float64))
        feats[name] = 0.9 * preds[0] + 0.1 * preds[1] if name == "prod" else preds[0]
    return yy, ss, groups, feats


def ecsa_val_map(tag):
    p = ROOT / f"data/reports/{tag}_scores.npz"
    z = np.load(p, allow_pickle=True)
    out = {}
    for k in ("val_prob", "val_white_prob"):
        if k not in z.files:
            continue
        shas = z["val_sha"] if k == "val_prob" else z["val_white_sha"]
        for s, v in zip(shas, z[k]):
            out[str(s).lower()] = float(v)
    return out


def ecsa_ext_map(tag, ds):
    z = np.load(ROOT / f"data/reports/{tag}_scores.npz", allow_pickle=True)
    return {str(s).lower(): float(p) for s, p in zip(z[f"sha__{ds}"], z[f"prob__{ds}"])}


def main():
    t0 = time.time()
    yy, ss, groups, feats = build_val()
    print("[val] tree done", flush=True)
    # 191k OOF
    bsha = [str(s).lower() for s in B191["sha"]]
    b_oof = B191["oof"]
    print("[val] build 191 map", flush=True)
    bmap = {s: float(b_oof[i]) for i, s in enumerate(bsha)}
    feats["full191"] = np.asarray([bmap.get(s, np.nan) for s in ss])
    # ECSA val maps
    for tag in ECSA_TAGS:
        print("[val] ecsa map", tag, flush=True)
        m = ecsa_val_map(tag)
        feats[tag] = np.asarray([m.get(s, np.nan) for s in ss])
    # feature matrix
    names = ["prod", "gbdt", "extra", "deep", "dart",
             "ecsa_v2_20261211", "ecsa_v2_4x64_20261211",
             "ecsa_v3_4x64_20261212", "full191"]
    print("[val] build F", flush=True)
    F = np.column_stack([logit(feats[n]) if i < 5 else
                         np.log(np.clip(feats[n], 1e-6, 1 - 1e-6) /
                                (1 - np.clip(feats[n], 1e-6, 1 - 1e-6)))
                         for i, n in enumerate(names)])
    print("[val] impute", flush=True)
    # 统一 impute：树/Ecsa 缺失用中位数；额外 missing 指示
    med = np.nanmedian(F, axis=0)
    miss = np.isnan(F)
    F = np.where(miss, med, F)
    F = np.column_stack([F, miss.sum(1), miss[:, -1].astype(np.float64)])
    print("val", F.shape, "pos", int((yy == 1).sum()), "neg", int((yy == 0).sum()),
          "groups", len(set(groups)), flush=True)

    # 分组 OOF + 选 C
    best = None
    for C in (0.01, 0.05, 0.1, 0.3, 1.0):
        oof = np.full(len(yy), np.nan)
        gkf = GroupKFold(n_splits=5)
        for tr, va in gkf.split(F, yy, groups):
            clf = make_pipeline(StandardScaler(),
                                LogisticRegression(C=C, max_iter=2000,
                                                   class_weight="balanced"))
            clf.fit(F[tr], yy[tr])
            oof[va] = clf.predict_proba(F[va])[:, 1]
        p = oof
        pauc = float(roc_auc_score(yy, p, max_fpr=0.01))
        th = th_at(p[yy == 0], 0.004)
        rec = float((p[yy == 1] >= th).mean())
        print(f"[C={C}] oof_auc={roc_auc_score(yy,p):.6f} pAUC1={pauc:.6f} "
              f"rec@0.4={rec:.4f}", flush=True)
        if best is None or pauc > best["pauc"]:
            best = {"C": C, "pauc": pauc, "oof": p, "th": th, "rec": rec}
    clf = make_pipeline(StandardScaler(),
                        LogisticRegression(C=best["C"], max_iter=2000,
                                           class_weight="balanced"))
    clf.fit(F, yy)
    th = best["th"]
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "features": names + ["missing_count", "full191_missing"],
        "C": best["C"],
        "oof": {"auc": round(float(roc_auc_score(yy, best["oof"])), 6),
                "pauc_fpr1": round(best["pauc"], 6),
                "recall_at_fpr_0.4": round(best["rec"], 5),
                "threshold": round(th, 6)},
        "coef": dict(zip(names + ["missing_count", "full191_missing"],
                         [round(float(x), 5) for x in clf[-1].coef_[0]])),
        "external": {},
    }
    # 外部
    stack_scores = {}
    for ds in DATASETS:
        tsha = [str(s).lower() for s in TREE[f"sha__{ds}"]]
        ty = np.asarray(TREE[f"y__{ds}"]).astype(np.int8)
        # tree features in tree order
        tree_feats = {
            "prod": np.asarray(TREE[f"production_blend__{ds}"], dtype=np.float64),
            "gbdt": np.asarray(TREE[f"retrain_20261211_gbdt__{ds}"], dtype=np.float64),
            "extra": np.asarray(TREE[f"retrain_20261211_extra__{ds}"], dtype=np.float64),
            "deep": np.asarray(TREE[f"retrain_20261211_gbdt_deep__{ds}"], dtype=np.float64),
            "dart": np.asarray(TREE[f"retrain_20261211_dart__{ds}"], dtype=np.float64),
        }
        # 191k
        bsha_ds = [str(s).lower() for s in B191[f"sha__{ds}"]]
        bprob_ds = B191[f"prob__{ds}"]
        bmap_ds = {s: float(bprob_ds[i]) for i, s in enumerate(bsha_ds)}
        # ECSA
        ecsa_maps = {tag: ecsa_ext_map(tag, ds) for tag in ECSA_TAGS}
        rows = []
        for i, s in enumerate(tsha):
            vals = [tree_feats["prod"][i], tree_feats["gbdt"][i],
                    tree_feats["extra"][i], tree_feats["deep"][i],
                    tree_feats["dart"][i]]
            vals += [ecsa_maps[tag].get(s, np.nan) for tag in ECSA_TAGS]
            vals.append(bmap_ds.get(s, np.nan))
            rows.append(vals)
        A = np.asarray(rows, dtype=np.float64)
        A = np.column_stack([logit(A[:, j]) for j in range(5)] +
                            [np.log(np.clip(A[:, j], 1e-6, 1 - 1e-6) /
                                    (1 - np.clip(A[:, j], 1e-6, 1 - 1e-6)))
                             for j in range(5, 9)])
        miss = np.isnan(A)
        A = np.where(miss, med, A)
        A = np.column_stack([A, miss.sum(1), miss[:, -1].astype(np.float64)])
        p = clf.predict_proba(A)[:, 1]
        m = np.asarray([META.get(s) not in ("train", "val") for s in tsha])
        stack_scores[ds] = (ty, p, np.asarray(tsha), m)
        report["external"][ds] = {
            "legacy": met(ty, p, th),
            "clean": met(ty[m], p[m], th) if m.any() else None,
        }
        # production baseline same rows
        report["external"][ds]["production_0.75"] = {
            "legacy": met(ty, tree_feats["prod"], 0.75),
            "clean": met(ty[m], tree_feats["prod"][m], 0.75) if m.any() else None,
        }
    # 多阈值：同一 meta 分数，不同 val 白 FPR 预算
    report["thresholds"] = {}
    for target in (0.004, 0.006, 0.008, 0.01, 0.015):
        th2 = th_at(best["oof"][yy == 0], target)
        report["thresholds"][f"{target:.4g}"] = {
            "threshold": round(th2, 6),
            "external": {
                ds: {"legacy": met(ty, p, th2),
                     "clean": met(ty[m], p[m], th2) if m.any() else None}
                for ds, (ty, p, _, m) in stack_scores.items()
            },
        }
    np.savez_compressed(
        ROOT / "data/reports/stack_tuning_20261212_scores.npz",
        val_oof=best["oof"], val_y=yy, val_sha=np.asarray(ss),
        **{f"{ds}__prob": p for ds, (_, p, _, _) in stack_scores.items()},
        **{f"{ds}__y": ty for ds, (ty, _, _, _) in stack_scores.items()},
        **{f"{ds}__sha": sha for ds, (_, _, sha, _) in stack_scores.items()},
    )
    # 汇总
    print(json.dumps({k: report[k] for k in ("C", "oof", "coef", "external",
                                             "thresholds")},
                     indent=2, ensure_ascii=False)[:16000], flush=True)
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[done] {OUT} {round(time.time()-t0,1)}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
