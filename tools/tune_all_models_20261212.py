"""统一调校：树、191k、ECSA 2/48、4/64、v3、混合。

* 所有阈值只在 val 白上选；
* 外部 clean 只评测；
* 输出每个候选在 0.2/0.4/0.6/1.0% val FPR 下的 clean 指标；
* 明确“支配生产”的判定，避免只看单个点。
"""
from __future__ import annotations

import csv
import json
import math
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
TREE = np.load(ROOT / "data/reports/retrain_tree_20261211_scores.npz", allow_pickle=True)
B191 = np.load(ROOT / "data/reports/retrain_tree_full191k_20261211_scores.npz", allow_pickle=True)
POOL = np.load(ROOT / "data/cache/v10/retrain_20261211/pool.npz", allow_pickle=False)
SEL = np.load(ROOT / "data/cache/v10/retrain_20261211/selection.npz", allow_pickle=True)
META = {r["sha256"].lower(): r["split"] for r in csv.DictReader(
    (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8"))}
DATASETS = ("fixed_test", "live_heldout", "wave6", "wave7b", "wave10_heldout",
            "benign_4k", "benign_13397")
TARGETS = (0.002, 0.004, 0.006, 0.01)
ECSA_TAGS = ("ecsa_v2_20261211", "ecsa_v2_4x64_20261211",
             "ecsa_v3_4x64_20261212")
OUT = ROOT / "data/reports/model_tuning_20261212.json"


def sig(z):
    z = np.asarray(z, dtype=np.float64)
    return np.where(z >= 0, 1 / (1 + np.exp(-z)), np.exp(z) / (1 + np.exp(z)))


def logit(p):
    p = np.clip(np.asarray(p, dtype=np.float64), 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


def th_at(neg, fpr):
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    a = int(math.floor(float(fpr) * len(b)))
    return (float(np.nextafter(b[0], np.inf)) if a <= 0 else
            float(np.nextafter(b[a - 1], np.inf)))


def met(y, p, th):
    y = np.asarray(y, dtype=np.int8)
    p = np.asarray(p, dtype=np.float64)
    tp = int(((p >= th) & (y == 1)).sum())
    fp = int(((p >= th) & (y == 0)).sum())
    pos = int((y == 1).sum())
    neg = int((y == 0).sum())
    d = {"n": int(len(y)), "positives": pos, "negatives": neg,
         "threshold": round(float(th), 6)}
    if pos:
        d["recall"] = round(tp / pos, 4)
    if neg:
        d["fpr"] = round(fp / neg, 5)
    d["precision"] = round(tp / max(1, tp + fp), 4)
    return d


def clean_mask(sha):
    return np.asarray([META.get(str(s).lower()) not in ("train", "val") for s in sha])


def align(a, sa, b, sb, ya, yb):
    am = {str(s).lower(): (float(x), int(y)) for s, x, y in zip(sa, a, ya)}
    bm = {str(s).lower(): (float(x), int(y)) for s, x, y in zip(sb, b, yb)}
    keys = [s for s in bm if s in am]
    return (np.asarray([am[s][1] for s in keys]),
            np.asarray([am[s][0] for s in keys]),
            np.asarray([bm[s][0] for s in keys]),
            keys)


def main():
    # ---------- val white ----------
    val_sha = [str(s).lower() for s in SEL["val_white_sha"]]
    val = {
        "production_blend": np.asarray(TREE["production_blend__val_white"]),
        "retrain_20261211_gbdt": np.asarray(TREE["retrain_20261211_gbdt__val_white"]),
        "retrain_20261211_gbdt_deep": np.asarray(TREE["retrain_20261211_gbdt_deep__val_white"]),
        "retrain_20261211_extra": np.asarray(TREE["retrain_20261211_extra__val_white"]),
        "retrain_20261211_dart": np.asarray(TREE["retrain_20261211_dart__val_white"]),
        "retrain_ensemble_gbdt_extra": np.asarray(TREE["retrain_ensemble_gbdt_extra__val_white"]),
        "retrain_gbdt_prod_0.7": np.asarray(TREE["retrain_gbdt_prod_0.7__val_white"]),
    }
    # 191k 的 val 白 OOF
    bsha = [str(s).lower() for s in B191["sha"]]
    bidx = {s: i for i, s in enumerate(bsha)}
    vw191 = [s for s, sp, yy in zip(
        [str(x).lower() for x in POOL["sha"]],
        [str(x) for x in POOL["split"]], POOL["y"])
        if sp == "val" and int(yy) == 0 and s in bidx]
    val["full191k"] = np.asarray([B191["oof"][bidx[s]] for s in vw191])
    val_sha_191 = vw191

    ecsa = {}
    for tag in ECSA_TAGS:
        p = ROOT / f"data/reports/{tag}_scores.npz"
        if not p.exists():
            continue
        z = np.load(p, allow_pickle=True)
        ecsa[tag] = {
            "val": np.asarray(z["val_white_prob"]),
            "val_sha": [str(s).lower() for s in z["val_white_sha"]],
            "ext": {ds: np.asarray(z[f"prob__{ds}"]) for ds in DATASETS},
            "ext_sha": {ds: [str(s).lower() for s in z[f"sha__{ds}"]] for ds in DATASETS},
            "ext_y": {ds: np.asarray(z[f"y__{ds}"]) for ds in DATASETS},
        }

    # ---------- candidate builders ----------
    candidates = {}

    def add_tree(name, ext_name=None):
        ext_name = ext_name or name
        candidates[name] = {
            "val": val[name],
            "ext": {ds: np.asarray(TREE[f"{ext_name}__{ds}"]) for ds in DATASETS},
            "ext_sha": {ds: [str(s).lower() for s in TREE[f"sha__{ds}"]] for ds in DATASETS},
            "ext_y": {ds: np.asarray(TREE[f"y__{ds}"]) for ds in DATASETS},
        }

    for name in ("retrain_20261211_gbdt", "retrain_20261211_gbdt_deep",
                 "retrain_20261211_extra", "retrain_20261211_dart",
                 "retrain_ensemble_gbdt_extra", "retrain_gbdt_prod_0.7"):
        add_tree(name)
    # production has no clean val sha? selection val_white is tree val; same
    candidates["production_blend"] = {
        "val": val["production_blend"],
        "ext": {ds: np.asarray(TREE[f"production_blend__{ds}"]) for ds in DATASETS},
        "ext_sha": {ds: [str(s).lower() for s in TREE[f"sha__{ds}"]] for ds in DATASETS},
        "ext_y": {ds: np.asarray(TREE[f"y__{ds}"]) for ds in DATASETS},
    }
    # full191k
    candidates["full191k"] = {
        "val": val["full191k"],
        "val_sha": val_sha_191,
        "ext": {ds: np.asarray(B191[f"prob__{ds}"]) for ds in DATASETS},
        "ext_sha": {ds: [str(s).lower() for s in B191[f"sha__{ds}"]] for ds in DATASETS},
        "ext_y": {ds: np.asarray(B191[f"y__{ds}"]) for ds in DATASETS},
    }
    # ECSA standalone
    for tag, e in ecsa.items():
        candidates[tag] = {
            "val": e["val"], "val_sha": e["val_sha"],
            "ext": e["ext"], "ext_sha": e["ext_sha"], "ext_y": e["ext_y"],
        }
    # tree + ECSA blends (val aligned; ext aligned by sha)
    for tag, e in ecsa.items():
        for w in (0.8, 0.9, 0.95):
            name = f"{tag}+tree169_w{w:g}"
            # val align
            ya, pt, pe, _ = align(val["retrain_20261211_gbdt"], val_sha,
                                  e["val"], e["val_sha"],
                                  np.zeros(len(val_sha), dtype=np.int8),
                                  np.zeros(len(e["val_sha"]), dtype=np.int8))
            pv = sig(w * logit(pt) + (1 - w) * logit(pe))
            ext = {}
            for ds in DATASETS:
                yy, pt2, pe2, _ = align(
                    np.asarray(TREE[f"retrain_20261211_gbdt__{ds}"]),
                    [str(s).lower() for s in TREE[f"sha__{ds}"]],
                    e["ext"][ds], e["ext_sha"][ds],
                    np.asarray(TREE[f"y__{ds}"]), e["ext_y"][ds])
                ext[ds] = sig(w * logit(pt2) + (1 - w) * logit(pe2))
            # use GBDT tree ext alignment as candidate ext
            val_set = set(val_sha)
            ext_sha = {}
            for ds in DATASETS:
                tree_set = set(str(q).lower() for q in TREE[f"sha__{ds}"])
                ext_sha[ds] = [s for s in e["ext_sha"][ds] if s in tree_set]
            candidates[name] = {
                "val": pv, "val_sha": [s for s in e["val_sha"] if s in val_set],
                "ext": ext,
                "ext_sha": ext_sha,
                "ext_y": {ds: e["ext_y"][ds] for ds in DATASETS},
                "aligned_ext": True,
            }

    # ---------- evaluate ----------
    report = {"generated_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
              "targets": list(TARGETS), "candidates": {}}
    for name, c in candidates.items():
        rows = {}
        for target in TARGETS:
            th = th_at(c["val"], target)
            clean = {}
            for ds in DATASETS:
                if c.get("aligned_ext"):
                    # ext arrays are ECSA-order; use ECSA sha/y
                    shas = c["ext_sha"][ds]
                    yy = c["ext_y"][ds]
                    mask = clean_mask(shas)
                else:
                    shas = c["ext_sha"][ds]
                    yy = c["ext_y"][ds]
                    mask = clean_mask(shas)
                if mask.any():
                    clean[ds] = met(yy[mask], c["ext"][ds][mask], th)
            rows[f"{target:.4g}"] = {"threshold": round(th, 6),
                                     "clean": clean}
        report["candidates"][name] = rows
    # production actual 0.75
    th = 0.75
    prod_clean = {}
    for ds in DATASETS:
        m = clean_mask(candidates["production_blend"]["ext_sha"][ds])
        prod_clean[ds] = met(candidates["production_blend"]["ext_y"][ds][m],
                             candidates["production_blend"]["ext"][ds][m], th)
    report["production_at_0.75"] = prod_clean
    # Pareto/dominance at val 0.4
    base = production_at = report["candidates"]["production_blend"]["0.004"]["clean"]
    summary = {}
    for name, c in candidates.items():
        row = report["candidates"][name]["0.004"]["clean"]
        summary[name] = {ds: row.get(ds, {}) for ds in DATASETS}
        # compare to production at 0.75 (deployment point)
        if name != "production_blend":
            ok = True
            for ds in ("live_heldout", "wave7b"):
                if row.get(ds, {}).get("recall", 0) < prod_clean[ds].get("recall", 0) - 1e-9:
                    ok = False
            for ds in ("fixed_test", "benign_4k", "benign_13397"):
                if row.get(ds, {}).get("fpr", 1) > prod_clean[ds].get("fpr", 1) + 1e-9:
                    ok = False
            summary[name]["dominates_production_0.75"] = ok
    report["production_at_0.4"] = base
    report["summary_at_val_0.4"] = summary
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    for name, row in summary.items():
        print(f"\n### {name}")
        for ds in ("fixed_test", "live_heldout", "wave6", "wave7b",
                   "benign_4k", "benign_13397"):
            d = row.get(ds, {})
            print(f" {ds}: n={d.get('n')} rec={d.get('recall')} fpr={d.get('fpr')}")
        print(" dominates", row.get("dominates_production_0.75"))
    print(f"[done] {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
