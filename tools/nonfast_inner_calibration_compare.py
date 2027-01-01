# -*- coding: utf-8 -*-
"""对比「非 fast 内层样本重拟合 Platt」vs「复用 fast Platt」的校准漂移与 test 影响。

训练/拟合数据：val 安装器固定子集（同 fast 拟合的 421 条候选，不碰 test）：
  - fast:    val_installer_benign_inner_scan.csv + val_installer_inner_scan.csv
  - nonfast: val_installer_benign_inner_scan_nonfast.csv + val_installer_inner_scan_nonfast.csv
评估数据（只读，不改判定）：
  - data/reports/ablation_test_p0_candA_nonfast3_nh_tree_ev.csv
输出：data/reports/nonfast_inner_calibration_compare.json
"""
from __future__ import annotations

import csv
import json
import math
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

FAST_FILES = [ROOT / "data/reports/val_installer_benign_inner_scan.csv",
              ROOT / "data/reports/val_installer_inner_scan.csv"]
NF_FILES = [ROOT / "data/reports/val_installer_benign_inner_scan_nonfast.csv",
            ROOT / "data/reports/val_installer_inner_scan_nonfast.csv"]
TEST_CSV = ROOT / "data/reports/ablation_test_p0_candA_nonfast3_nh_tree_ev.csv"
OUT = ROOT / "data/reports/nonfast_inner_calibration_compare.json"


def logit(p: float) -> float:
    p = min(max(float(p), 1e-5), 1 - 1e-5)
    return math.log(p / (1 - p))


def sigmoid(z: float) -> float:
    z = min(max(z, -60.0), 60.0)
    return 1.0 / (1.0 + math.exp(-z))


def collect(files: list[Path]) -> list[dict]:
    rows = []
    for path in files:
        for r in csv.DictReader(path.open(encoding="utf-8")):
            if not r.get("inner_agg"):
                continue
            try:
                agg = json.loads(r["inner_agg"])
            except Exception:
                continue
            if agg.get("mode") not in ("candidates", "inner_scan"):
                continue
            top = agg.get("top") or {}
            if top.get("tree") is None:
                continue
            rows.append({
                "label": int(r["label"]),
                "tree": float(top["tree"]),
                "top_score": float(top.get("score") or 0.0),
                "mal_n": int(agg.get("malicious_n") or 0),
                "scored_n": int(agg.get("scored_n") or 0),
                "sha256": r["sha256"],
                "bucket": r.get("bucket", ""),
            })
    return rows


def fit_platt(rows: list[dict]) -> tuple[float, float, int, int]:
    from sklearn.linear_model import LogisticRegression

    y = np.asarray([r["label"] for r in rows])
    x = np.asarray([[logit(r["tree"])] for r in rows])
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    w_neg = n_pos / max(1, n_neg)
    w = np.where(y == 1, 1.0, w_neg)
    clf = LogisticRegression(C=1.0, solver="lbfgs").fit(x, y, sample_weight=w)
    return float(clf.coef_[0][0]), float(clf.intercept_[0]), n_pos, n_neg


def curve(a: float, b: float) -> dict[str, float]:
    pts = (0.5, 0.75, 0.85, 0.9, 0.95, 0.98, 0.9875, 0.995, 0.999, 0.9999)
    return {f"{p:.4f}": round(sigmoid(a * logit(p) + b), 4) for p in pts}


def main() -> int:
    fast_rows = collect(FAST_FILES)
    nf_rows = collect(NF_FILES)
    a_f, b_f, pos_f, neg_f = fit_platt(fast_rows)
    a_n, b_n, pos_n, neg_n = fit_platt(nf_rows)

    tf = np.asarray([r["tree"] for r in fast_rows])
    tn = np.asarray([r["tree"] for r in nf_rows])
    ln = np.asarray([r["tree"] for r in nf_rows if r["label"] == 0])
    lm = np.asarray([r["tree"] for r in nf_rows if r["label"] == 1])
    lf = np.asarray([r["tree"] for r in fast_rows if r["label"] == 0])
    mm = np.asarray([r["tree"] for r in fast_rows if r["label"] == 1])

    def q(x: np.ndarray) -> dict[str, float]:
        return {k: round(float(v), 4) for k, v in
                zip(("p10", "p50", "p90", "p99", "max"), np.percentile(x, [10, 50, 90, 99, 100]))
                if len(x)} if len(x) else {}

    out: dict = {
        "fast_fit": {"a": a_f, "b": b_f, "n": len(fast_rows), "pos": pos_f, "neg": neg_f,
                     "curve": curve(a_f, b_f),
                     "benign_tree_q": q(lf), "malicious_tree_q": q(mm)},
        "nonfast_fit": {"a": a_n, "b": b_n, "n": len(nf_rows), "pos": pos_n, "neg": neg_n,
                        "curve": curve(a_n, b_n),
                        "benign_tree_q": q(ln), "malicious_tree_q": q(lm)},
        "calibration_curve_diff": {
            k: round(curve(a_n, b_n)[k] - curve(a_f, b_f)[k], 4) for k in curve(a_f, b_f)
        },
    }

    # 在非 fast test CSV 上评估校准替换影响（只统计内层有校准值的行）
    d = pd.read_csv(TEST_CSV)
    has_cal = d["inner_cal"].notna() & d["inner_tree"].notna()
    x = d[has_cal].copy()
    x["it"] = x["inner_tree"].astype(float)
    x["cal_fast"] = x["inner_cal"].astype(float)
    x["cal_nf"] = [sigmoid(a_n * logit(v) + b_n) for v in x["it"]]
    x["diff"] = x["cal_nf"] - x["cal_fast"]
    x["treef"] = pd.to_numeric(x["tree"], errors="coerce")
    out["nonfast_test_inner_rows"] = {
        "rows_with_cal": int(len(x)),
        "by_label": {str(k): int(v) for k, v in x["label"].value_counts().items()},
        "by_action": {str(k): int(v) for k, v in x["inner_action"].value_counts(dropna=False).items()},
        "abs_diff_gt_0.05": int((x["diff"].abs() > 0.05).sum()),
        "abs_diff_gt_0.10": int((x["diff"].abs() > 0.10).sum()),
        "max_abs_diff": round(float(x["diff"].abs().max()), 4),
        "mean_diff": round(float(x["diff"].mean()), 4),
        "cross_mal_thr_0.75": int(((x["cal_fast"] >= 0.75) != (x["cal_nf"] >= 0.75)).sum()),
        "cross_susp_thr_0.35": int(((x["cal_fast"] >= 0.35) != (x["cal_nf"] >= 0.35)).sum()),
        "allow_malicious_rows_where_cal_nf_changes_score":
            int(((x["inner_action"] == "allow_malicious") &
                 (x["diff"].abs() > 0.01) & (x["cal_nf"] > x["treef"])).sum()),
        "by_label_abs_diff_gt_0.05": {
            str(k): int(v) for k, v in x[x["diff"].abs() > 0.05]["label"].value_counts().items()
        },
        "by_action_abs_diff_gt_0.05": {
            str(k): int(v) for k, v in x[x["diff"].abs() > 0.05]["inner_action"].value_counts().items()
        },
    }
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())