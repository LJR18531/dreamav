"""Leak-free 子集评测。

背景：canonical dataset_split 的 train/val 与 fixed/live/wave/benign 存在大量
精确 sha 重叠。树训练已经把外部评测 sha 全部 ban；但生产模型是更早训练的，
无法保证没见过这些样本。因此同时报告：

* legacy：完整外部集（对候选是未见过的，但对生产可能偏乐观）
* clean ：排除一切出现在 canonical train/val 的外部样本

clean 的 wave 子集很小，结论必须带样本量和 bootstrap CI，不能只看百分比。
"""
from __future__ import annotations

import csv
import json
import math
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
TREE = ROOT / "data/reports/retrain_tree_20261211_scores.npz"
ECSA = ROOT / "data/reports/ecsa_v2_20261211_scores.npz"
TREE_REP = ROOT / "data/reports/retrain_tree_20261211.json"
ECSA_REP = ROOT / "data/reports/ecsa_v2_20261211.json"
OUT = ROOT / "data/reports/clean_eval_20261211.json"
SEED = 20261211
DATASETS = ("fixed_test", "live_heldout", "live_oct_heldout", "wave6", "wave7b",
            "wave8_heldout", "wave10_heldout", "benign_4k", "benign_13397",
            "clean_mal")
PRIMARY = 0.004


def th_at_fpr(neg: np.ndarray, fpr: float) -> tuple[float, int]:
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    allowed = int(math.floor(float(fpr) * len(b)))
    if allowed <= 0:
        return (float(np.nextafter(b[0], np.inf)) if len(b) else 0.5), 0
    return float(np.nextafter(b[allowed - 1], np.inf)), allowed


def sigmoid(z: np.ndarray) -> np.ndarray:
    z = np.asarray(z, dtype=np.float64)
    out = np.empty_like(z)
    pos = z >= 0
    out[pos] = 1.0 / (1.0 + np.exp(-z[pos]))
    ez = np.exp(z[~pos])
    out[~pos] = ez / (1.0 + ez)
    return out


def logit(p: np.ndarray) -> np.ndarray:
    p = np.clip(np.asarray(p, dtype=np.float64), 1e-6, 1 - 1e-6)
    return np.log(p / (1.0 - p))


def met(y: np.ndarray, s: np.ndarray, th: float) -> dict:
    y = np.asarray(y, dtype=np.int8)
    d = {"n": int(len(y)), "positives": int((y == 1).sum()),
         "negatives": int((y == 0).sum()), "threshold": round(float(th), 8)}
    if len(set(y.tolist())) > 1:
        d["auc"] = round(float(roc_auc_score(y, s)), 6)
    if (y == 1).any():
        d["recall"] = round(float((s[y == 1] >= th).mean()), 5)
    if (y == 0).any():
        d["fpr"] = round(float((s[y == 0] >= th).mean()), 6)
    return d


def main() -> int:
    meta = {}
    with (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            meta[str(r["sha256"]).lower()] = r["split"]
    tz = np.load(TREE, allow_pickle=True)
    ez = np.load(ECSA, allow_pickle=True)
    trep = json.loads(TREE_REP.read_text(encoding="utf-8"))
    erep = json.loads(ECSA_REP.read_text(encoding="utf-8"))
    # 数据集 sha / y（优先用 ECSA 的，缺失时用树）
    ds_sha = {ds: np.asarray([str(s).lower() for s in ez[f"sha__{ds}"]]) for ds in DATASETS}
    ds_y = {ds: np.asarray(ez[f"y__{ds}"], dtype=np.int8) for ds in DATASETS}
    clean = {ds: np.asarray([meta.get(s) not in ("train", "val") for s in ds_sha[ds]])
             for ds in DATASETS}
    audit = {}
    for ds in DATASETS:
        splits = [meta.get(s, "external") for s in ds_sha[ds]]
        audit[ds] = {
            "n": int(len(splits)),
            "canonical": {k: int(sum(1 for x in splits if x == k))
                          for k in ("train", "val", "test", "external")},
            "clean_n": int(clean[ds].sum()),
            "clean_pos": int((ds_y[ds][clean[ds]] == 1).sum()),
            "clean_neg": int((ds_y[ds][clean[ds]] == 0).sum()),
        }
    # 模型 / 阈值
    models: dict[str, dict] = {}
    tree_models = ("retrain_20261211_gbdt", "retrain_20261211_gbdt_deep",
                   "retrain_20261211_extra", "retrain_ensemble_gbdt_extra",
                   "retrain_gbdt_prod_0.7", "production_blend")
    for m in tree_models:
        if f"{m}__{DATASETS[0]}" not in tz.files:
            continue
        op = trep["operating_points"][m]["0.004"]
        models[m] = {"threshold": op["threshold"], "kind": "tree"}
    # 生产实际部署阈值 0.75 也要单独看，不能只拿它被重新校准后的 0.4% 点。
    if "production_blend__fixed_test" in tz.files:
        models["production_at_0.75"] = {"threshold": 0.75, "kind": "tree",
                                        "source": "production_blend"}
    # ECSA
    if "0.004" in erep.get("thresholds", {}):
        models["ecsa_v2"] = {"threshold": erep["thresholds"]["0.004"]["threshold"],
                             "kind": "ecsa"}
    # hybrid 0.9/0.1：用 val white 对齐后校准
    sel = np.load(ROOT / "data/cache/v10/retrain_20261211/selection.npz", allow_pickle=True)
    vsha = np.asarray([str(s).lower() for s in sel["val_white_sha"]])
    esha = np.asarray([str(s).lower() for s in ez["val_white_sha"]])
    etree = {m: np.asarray(tz[f"{m}__val_white"], dtype=np.float64) for m in tree_models
             if f"{m}__val_white" in tz.files}
    ev = np.asarray(ez["val_white_prob"], dtype=np.float64)
    em = {s: i for i, s in enumerate(esha)}
    tmap = {m: {s: v for s, v in zip(vsha, arr)} for m, arr in etree.items()}
    for m, tm in tmap.items():
        keys = [s for s in esha if s in tm]
        if not keys:
            continue
        vt = np.asarray([tm[s] for s in keys])
        ve = np.asarray([ev[em[s]] for s in keys])
        pv = sigmoid(0.9 * logit(vt) + 0.1 * logit(ve))
        th, _ = th_at_fpr(pv, PRIMARY)
        models[f"hybrid_{m}_w0.9"] = {"threshold": th, "kind": "hybrid",
                                      "tree": m, "weight": 0.9,
                                      "val_n": len(keys)}

    out: dict = {"generated_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
                 "note": "clean 排除 canonical train/val 中的精确 sha；不排除同家族变体",
                 "audit": audit, "models": {}}
    for m, info in models.items():
        rows = {"threshold": info["threshold"], "kind": info["kind"],
                "legacy": {}, "clean": {}}
        for ds in DATASETS:
            y = ds_y[ds]
            if info["kind"] == "tree":
                src = info.get("source", m)
                s = np.asarray(tz[f"{src}__{ds}"], dtype=np.float64)
            elif info["kind"] == "ecsa":
                s = np.asarray(ez[f"prob__{ds}"], dtype=np.float64)
            else:
                tree_s = np.asarray(tz[f"{info['tree']}__{ds}"], dtype=np.float64)
                tsha = np.asarray([str(x).lower() for x in tz[f"sha__{ds}"]])
                esha_ds = np.asarray([str(x).lower() for x in ez[f"sha__{ds}"]])
                tmap_ds = {x: v for x, v in zip(tsha, tree_s)}
                emap_ds = {x: i for i, x in enumerate(esha_ds)}
                keys = [x for x in esha_ds if x in tmap_ds]
                s = np.full(len(y), np.nan)
                for x in keys:
                    i = emap_ds[x]
                    s[i] = float(sigmoid(0.9 * logit(np.asarray([tmap_ds[x]])) +
                                         0.1 * logit(np.asarray([ez[f"prob__{ds}"][i]])))[0])
                # y 顺序与 ECSA 对齐；上面 s 也是 ECSA 顺序
            if info["kind"] == "hybrid":
                valid = np.isfinite(s)
                yy, ss = y[valid], s[valid]
                cc = clean[ds][valid]
            else:
                # tree 与 ECSA 的 sha/y 顺序可能不同；tree 用自身顺序
                if info["kind"] == "tree":
                    yy = np.asarray(tz[f"y__{ds}"], dtype=np.int8)
                    ss = s
                    cc = np.asarray([meta.get(x) not in ("train", "val")
                                     for x in [str(q).lower() for q in tz[f"sha__{ds}"]]])
                else:
                    yy = y
                    ss = s
                    cc = clean[ds]
            rows["legacy"][ds] = met(yy, ss, info["threshold"])
            if cc.any():
                rows["clean"][ds] = met(yy[cc], ss[cc], info["threshold"])
        out["models"][m] = rows
    # 简洁主表
    summary = {}
    for m, rows in out["models"].items():
        summary[m] = {"threshold": rows["threshold"], "legacy": {}, "clean": {}}
        for space in ("legacy", "clean"):
            for ds in ("fixed_test", "live_heldout", "wave6", "wave7b",
                       "benign_4k", "benign_13397"):
                d = rows[space].get(ds, {})
                summary[m][space][ds] = {k: d.get(k) for k in ("n", "recall", "fpr")}
    out["summary"] = summary
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"[done] {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
