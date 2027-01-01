"""全量 leakfree test 的引擎级结果汇总 + bootstrap（读 ablation_<tag>_<profile>.csv）。

用法：python tools/leakfree_v1_fulltest_report.py --csv data/reports/ablation_full1_nh_full.csv --tag full1
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "data/reports"


def tpr_at_fpr(y: np.ndarray, s: np.ndarray, target: float) -> float:
    from sklearn.metrics import roc_curve

    fpr, tpr, _ = roc_curve(y, s)
    v = np.where(fpr <= target)[0]
    return float(tpr[v[-1]]) if len(v) else 0.0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--tag", default="full1")
    ap.add_argument("--n-boot", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=20261218)
    args = ap.parse_args()

    d = pd.read_csv(args.csv, dtype={"company": str, "product": str})
    d = d[d["verdict"] != "error"].copy()
    y = d["label"].to_numpy()
    s = d["score"].astype(float).to_numpy()
    v = d["verdict"].astype(str).to_numpy()
    mal, ben = y == 1, y == 0
    n_mal, n_ben = int(mal.sum()), int(ben.sum())

    report: dict = {
        "csv": str(args.csv), "n": int(len(d)), "malicious": n_mal, "benign": n_ben,
        "errors": int(len(pd.read_csv(args.csv)) - len(d)),
    }
    from sklearn.metrics import average_precision_score, roc_auc_score

    report["score"] = {
        "roc_auc": round(float(roc_auc_score(y, s)), 6),
        "pr_auc": round(float(average_precision_score(y, s)), 6),
        "tpr_at_fpr_1pct": round(tpr_at_fpr(y, s, 0.01), 5),
        "tpr_at_fpr_0.1pct": round(tpr_at_fpr(y, s, 0.001), 5),
        "tpr_at_fpr_0.01pct": round(tpr_at_fpr(y, s, 0.0001), 5),
    }
    detected = v[mal] != "clean"
    pure = v[mal] == "malicious"
    hard = v[ben] == "malicious"
    soft = v[ben] == "suspicious"
    report["verdict"] = {
        "detected_pct": round(float(detected.mean() * 100), 3),
        "pure_malicious_pct": round(float(pure.mean() * 100), 3),
        "false_negative": int((~detected).sum()),
        "hard_fp_pct": round(float(hard.mean() * 100), 4),
        "hard_fp_count": int(hard.sum()),
        "soft_fp_pct": round(float((hard | soft).mean() * 100), 4),
        "soft_fp_count": int((hard | soft).sum()),
    }

    # 分桶（布尔列仅在行内有效：mal 行填 det/pure，ben 行填 hard/soft）
    by_bucket: dict[str, dict] = {}
    d2 = d.assign(_hard=False, _soft=False, _det=False, _pure=False)
    d2.loc[ben, "_hard"] = hard
    d2.loc[ben, "_soft"] = hard | soft
    d2.loc[mal, "_det"] = detected
    d2.loc[mal, "_pure"] = pure
    for (lab, bkt), g in d2.groupby(["label", "bucket"]):
        row = {"n": int(len(g))}
        if int(lab) == 1:
            row["tpr"] = round(float(g["_det"].mean()), 5)
            row["pure_malicious"] = round(float(g["_pure"].mean()), 5)
            row["clean"] = int((~g["_det"]).sum())
        else:
            row["hard_fp_pct"] = round(float(g["_hard"].mean() * 100), 4)
            row["hard_fp"] = int(g["_hard"].sum())
            row["soft_fp_pct"] = round(float(g["_soft"].mean() * 100), 4)
            row["soft_fp"] = int(g["_soft"].sum())
        by_bucket[f"{'mal' if int(lab) == 1 else 'ben'}|{bkt}"] = row
    report["by_bucket"] = by_bucket

    # 硬误报簇
    fp = d[ben & (v == "malicious")]
    clusters = Counter(
        f"{r.bucket}|{str(r.company)[:28] or '-'}|{str(r.product)[:40] or '-'}"
        for r in fp.itertuples()
    )
    report["fp_clusters"] = [{"key": k, "n": n} for k, n in clusters.most_common(30)]
    report["fp_samples"] = [
        {"sha256": r.sha256, "bucket": r.bucket, "company": getattr(r, "company", ""),
         "product": getattr(r, "product", ""), "score": float(r.score),
         "tree": (None if pd.isna(r.tree) else float(r.tree)),
         "cnn": (None if pd.isna(r.cnn) else float(r.cnn))}
        for r in fp.head(30).itertuples()
    ]

    # bootstrap
    rng = np.random.default_rng(args.seed)
    pos, neg = np.where(mal)[0], np.where(ben)[0]
    B = args.n_boot
    m_det, m_pure, m_hard, m_soft, m_tpr = (np.empty(B) for _ in range(5))
    for i in range(B):
        pi = rng.integers(0, len(pos), len(pos))
        ni = rng.integers(0, len(neg), len(neg))
        m_det[i] = detected[pi].mean()
        m_pure[i] = pure[pi].mean()
        m_hard[i] = hard[ni].mean()
        m_soft[i] = (hard | soft)[ni].mean()
        yy = np.r_[np.ones(len(pi)), np.zeros(len(ni))]
        ss = np.r_[s[pos[pi]], s[neg[ni]]]
        m_tpr[i] = tpr_at_fpr(yy, ss, 0.001)

    def ci(a: np.ndarray, pct: bool = True) -> list[float]:
        k = 100.0 if pct else 1.0
        return [round(float(np.percentile(a, 2.5) * k), 4), round(float(np.percentile(a, 97.5) * k), 4)]

    report["bootstrap"] = {
        "n_boot": B,
        "detected_pct_ci95": ci(m_det),
        "pure_malicious_pct_ci95": ci(m_pure),
        "hard_fp_pct_ci95": ci(m_hard),
        "soft_fp_pct_ci95": ci(m_soft),
        "tpr_at_fpr_0.1pct_ci95": [round(float(x), 4) for x in ci(m_tpr, pct=False)],
    }
    out = OUT_DIR / f"leakfree_v1_fulltest_{args.tag}.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("n", "score", "verdict", "bootstrap")}, ensure_ascii=False, indent=1))
    print("[分桶]")
    for k, r in by_bucket.items():
        print(f"  {k:24s} {r}")
    print("[硬误报簇 top10]")
    for c in report["fp_clusters"][:10]:
        print(f"  {c['n']:3d}  {c['key']}")
    print(f"[输出] {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())