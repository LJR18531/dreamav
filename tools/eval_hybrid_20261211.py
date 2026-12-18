"""树候选 + ECSA v2 的混合评测。

* 阈值只在 val 白上选，外部集只评测；
* 树与 ECSA 的样本按 sha256 对齐，不用行号猜；
* 主工作点：val 白 FPR=0.4%（与 ECSA/树报告一致）；
* 同时给出 0.1%/0.25%/1% 和配对 bootstrap。
"""
from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
TREE_SCORES = ROOT / "data/reports/retrain_tree_20261211_scores.npz"
ECSA_SCORES = ROOT / "data/reports/ecsa_v2_20261211_scores.npz"
SELECTION = ROOT / "data/cache/v10/retrain_20261211/selection.npz"
OUT = ROOT / "data/reports/hybrid_20261211.json"
SEED = 20261211
TARGET_FPRS = (0.001, 0.0025, 0.004, 0.01)
PRIMARY_FPR = 0.004
TREE_MODELS = ("retrain_20261211_gbdt", "retrain_20261211_gbdt_deep",
               "retrain_20261211_extra", "retrain_ensemble_gbdt_extra",
               "retrain_gbdt_prod_0.7", "production_blend")
WEIGHTS = (0.5, 0.7, 0.8, 0.9, 0.95, 0.98)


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


def th_at_fpr(neg: np.ndarray, fpr: float) -> tuple[float, int]:
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    allowed = int(math.floor(float(fpr) * len(b)))
    if allowed <= 0:
        return (float(np.nextafter(b[0], np.inf)) if len(b) else 0.5), 0
    return float(np.nextafter(b[allowed - 1], np.inf)), allowed


def met(y: np.ndarray, p: np.ndarray, th: float) -> dict:
    y = np.asarray(y, dtype=np.int8)
    d = {"n": int(len(y)), "positives": int((y == 1).sum()),
         "negatives": int((y == 0).sum()), "threshold": round(float(th), 8)}
    if len(set(y.tolist())) > 1:
        d["auc"] = round(float(roc_auc_score(y, p)), 6)
    if (y == 1).any():
        d["recall"] = round(float((p[y == 1] >= th).mean()), 5)
    if (y == 0).any():
        d["fpr"] = round(float((p[y == 0] >= th).mean()), 6)
    return d


def align(tree_scores: np.ndarray, tree_sha: np.ndarray,
          ecsa_scores: np.ndarray, ecsa_sha: np.ndarray,
          y_tree: np.ndarray, y_ecsa: np.ndarray) -> dict:
    tm = {str(s).lower(): float(v) for s, v in zip(tree_sha, tree_scores)}
    em = {str(s).lower(): float(v) for s, v in zip(ecsa_sha, ecsa_scores)}
    ym = {str(s).lower(): int(v) for s, v in zip(ecsa_sha, y_ecsa)}
    keys = [k for k in em if k in tm]
    # 保持 ecsa 顺序；标签以两边一致为准。
    t = np.asarray([tm[k] for k in keys], dtype=np.float64)
    e = np.asarray([em[k] for k in keys], dtype=np.float64)
    y = np.asarray([ym[k] for k in keys], dtype=np.int8)
    # 检查树侧标签；如果长度一致且标签不同，直接报错。
    ty = {str(s).lower(): int(v) for s, v in zip(tree_sha, y_tree)}
    bad = sum(1 for k in keys if k in ty and ty[k] != ym[k])
    return {"tree": t, "ecsa": e, "y": y, "n": len(keys),
            "missing_tree": len(em) - len(keys), "label_conflicts": bad}


def bootstrap(y: np.ndarray, p_new: np.ndarray, p_old: np.ndarray,
              th_new: float, th_old: float, n_boot: int = 2000,
              seed: int = SEED) -> dict:
    rng = np.random.default_rng(seed)
    pos = np.where(np.asarray(y) == 1)[0]
    if not len(pos):
        return {}
    hn = (np.asarray(p_new) >= th_new).astype(np.float64)
    ho = (np.asarray(p_old) >= th_old).astype(np.float64)
    diffs = np.empty(n_boot, dtype=np.float64)
    for i in range(n_boot):
        take = rng.choice(pos, size=len(pos), replace=True)
        diffs[i] = hn[take].mean() - ho[take].mean()
    return {"n_pos": int(len(pos)),
            "delta": round(float(hn[pos].mean() - ho[pos].mean()), 5),
            "ci95": [round(float(np.percentile(diffs, 2.5)), 5),
                     round(float(np.percentile(diffs, 97.5)), 5)],
            "p_delta_gt0": round(float((diffs > 0).mean()), 4),
            "bootstrap": n_boot}


def main() -> int:
    tz = np.load(TREE_SCORES, allow_pickle=True)
    ez = np.load(ECSA_SCORES, allow_pickle=True)
    sel = np.load(SELECTION, allow_pickle=True)
    val_white_sha = np.asarray([str(s) for s in sel["val_white_sha"]])
    # ECSA 的 val white 与 tree 的 val white 都是全部 val 白；用 sha 对齐。
    val_tree = {m: np.asarray(tz[f"{m}__val_white"], dtype=np.float64)
                for m in TREE_MODELS if f"{m}__val_white" in tz.files}
    val_ecsa = np.asarray(ez["val_white_prob"], dtype=np.float64)
    ecsa_vw_sha = np.asarray([str(s) for s in ez["val_white_sha"]])
    val_align = {}
    for m, ts in val_tree.items():
        a = align(ts, val_white_sha, val_ecsa, ecsa_vw_sha,
                  np.zeros(len(val_white_sha), dtype=np.int8),
                  np.zeros(len(ecsa_vw_sha), dtype=np.int8))
        val_align[m] = a
    # 数据集名从 ECSA 分数里取，排除 val_white_prob/val_y/val_sha 等。
    datasets = []
    for k in ez.files:
        if k.startswith("prob__"):
            datasets.append(k[len("prob__"):])
    datasets = sorted(datasets)
    report: dict = {"generated_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
                    "datasets": datasets, "weights": list(WEIGHTS),
                    "target_fprs": list(TARGET_FPRS), "primary_fpr": PRIMARY_FPR,
                    "val_alignment": {m: {"n": a["n"], "missing_tree": a["missing_tree"],
                                          "label_conflicts": a["label_conflicts"]}
                                      for m, a in val_align.items()},
                    "models": {}}
    for m, a in val_align.items():
        if a["label_conflicts"]:
            raise RuntimeError(f"val 标签冲突 {m}: {a['label_conflicts']}")
        vtree = a["tree"]
        vecsa = a["ecsa"]
        # 单独树 / 单独 ECSA / 各权重混合
        rows = {}
        # 单独树
        for target in TARGET_FPRS:
            th, _ = th_at_fpr(vtree, target)
            rows[f"tree_fpr{target:.4g}"] = {"threshold": th, "metrics": {}}
        for target in TARGET_FPRS:
            th, _ = th_at_fpr(vecsa, target)
            rows[f"ecsa_fpr{target:.4g}"] = {"threshold": th, "metrics": {}}
        for w in WEIGHTS:
            pv = sigmoid(w * logit(vtree) + (1.0 - w) * logit(vecsa))
            for target in TARGET_FPRS:
                th, _ = th_at_fpr(pv, target)
                rows[f"hybrid_w{w:g}_fpr{target:.4g}"] = {
                    "threshold": th, "tree_weight": w, "metrics": {}}
        # 外部评测
        for ds in datasets:
            tsha = np.asarray([str(s) for s in tz[f"sha__{ds}"]])
            ty = np.asarray(tz[f"y__{ds}"], dtype=np.int8)
            esha = np.asarray([str(s) for s in ez[f"sha__{ds}"]])
            ey = np.asarray(ez[f"y__{ds}"], dtype=np.int8)
            a = align(np.asarray(tz[f"{m}__{ds}"], dtype=np.float64), tsha,
                      np.asarray(ez[f"prob__{ds}"], dtype=np.float64), esha,
                      ty, ey)
            if a["label_conflicts"]:
                raise RuntimeError(f"{ds} 标签冲突: {a['label_conflicts']}")
            y = a["y"]
            t = a["tree"]
            e = a["ecsa"]
            # tree / ecsa
            for target in TARGET_FPRS:
                th = rows[f"tree_fpr{target:.4g}"]["threshold"]
                rows[f"tree_fpr{target:.4g}"]["metrics"][ds] = met(y, t, th)
                th2 = rows[f"ecsa_fpr{target:.4g}"]["threshold"]
                rows[f"ecsa_fpr{target:.4g}"]["metrics"][ds] = met(y, e, th2)
            for w in WEIGHTS:
                p = sigmoid(w * logit(t) + (1.0 - w) * logit(e))
                for target in TARGET_FPRS:
                    key = f"hybrid_w{w:g}_fpr{target:.4g}"
                    th = rows[key]["threshold"]
                    rows[key]["metrics"][ds] = met(y, p, th)
        report["models"][m] = rows

    # 主工作点摘要 + 配对 bootstrap（混合 vs 单树）
    primary = {}
    boot = {}
    for m, rows in report["models"].items():
        key = f"hybrid_w0.9_fpr{PRIMARY_FPR:.4g}"
        key_tree = f"tree_fpr{PRIMARY_FPR:.4g}"
        if key not in rows or key_tree not in rows:
            continue
        primary[m] = {"tree": rows[key_tree], "hybrid_w0.9": rows[key]}
        # 需要外部集上的分数；重算混合（阈值来自 val）
        for ds in datasets:
            tsha = np.asarray([str(s) for s in tz[f"sha__{ds}"]])
            ty = np.asarray(tz[f"y__{ds}"], dtype=np.int8)
            esha = np.asarray([str(s) for s in ez[f"sha__{ds}"]])
            ey = np.asarray(ez[f"y__{ds}"], dtype=np.int8)
            a = align(np.asarray(tz[f"{m}__{ds}"], dtype=np.float64), tsha,
                      np.asarray(ez[f"prob__{ds}"], dtype=np.float64), esha,
                      ty, ey)
            if not a["n"]:
                continue
            p = sigmoid(0.9 * logit(a["tree"]) + 0.1 * logit(a["ecsa"]))
            boot.setdefault(m, {})[ds] = bootstrap(
                a["y"], p, a["tree"], rows[key]["threshold"],
                rows[key_tree]["threshold"])
    report["primary"] = primary
    report["bootstrap_hybrid_w0.9_vs_tree"] = boot
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    # 打印紧凑摘要
    for m, item in primary.items():
        print(f"\n### {m}")
        for name in ("tree", "hybrid_w0.9"):
            r = item[name]
            print(name, "th", r["threshold"])
            for ds in ("fixed_test", "live_heldout", "wave6", "wave7b",
                       "benign_4k", "benign_13397"):
                d = r["metrics"].get(ds, {})
                print(" ", ds, {k: d.get(k) for k in ("recall", "fpr", "auc")})
        for ds, b in boot.get(m, {}).items():
            if ds in ("live_heldout", "wave6", "wave7b", "fixed_test"):
                print(" boot", ds, b)
    print(f"\n[done] {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
