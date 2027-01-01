# -*- coding: utf-8 -*-
"""在 val 安装器桶上拟合「内层树分 → 恶意概率」Platt 校准。

数据来源（均来自 leakfree_v1 val 划分，不碰 test）：
- data/reports/val_installer_inner_scan.csv：val 安装器恶意抽样（有 inner_agg 的候选扫描）
- data/reports/val_installer_benign_inner_scan.csv：val 安装器良性全量（use_hashes=False，
  绕过白名单短路以拿到内层证据）

特征：logit(inner_top_tree)；类别不平衡用 balanced 样本权重（val 安装器桶恶意占 96%，
不做平衡会把几乎全部高分都映射成 >0.9 的恶意概率，校准失去意义）。
输出：data/models/installer_inner_platt.json 与 data/reports/installer_inner_calibration_val.json
"""
from __future__ import annotations

import csv
import json
import math
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

BEN_CSV = ROOT / "data/reports/val_installer_benign_inner_scan.csv"
MAL_CSV = ROOT / "data/reports/val_installer_inner_scan.csv"
OUT_MODEL = ROOT / "data/models/installer_inner_platt.json"
OUT_REPORT = ROOT / "data/reports/installer_inner_calibration_val.json"


def logit(p: float) -> float:
    p = min(max(float(p), 1e-5), 1 - 1e-5)
    return math.log(p / (1 - p))


def collect_rows() -> list[dict]:
    rows = []
    for path in (BEN_CSV, MAL_CSV):
        for r in csv.DictReader(path.open(encoding="utf-8")):
            if not r.get("inner_agg"):
                continue
            agg = json.loads(r["inner_agg"])
            if agg.get("mode") not in ("candidates", "inner_scan"):
                continue
            top = agg.get("top") or {}
            if top.get("tree") is None:
                continue
            rows.append({
                "label": int(r["label"]),
                "tree": float(top["tree"]),
                "cnn": float(top.get("cnn") or 0.0),
                "top_score": float(top.get("score") or 0.0),
                "mal_n": int(agg.get("malicious_n") or 0),
                "scored_n": int(agg.get("scored_n") or 0),
                "outer_score": float(agg.get("outer_score") or 0.0),
                "outer_tree": float(agg.get("outer_tree") or 0.0),
                "installer_hit": bool(agg.get("installer_hit")),
                "sha256": r["sha256"],
                "verdict_before": r.get("verdict", ""),
            })
    return rows


def main() -> int:
    from sklearn.linear_model import LogisticRegression

    rows = collect_rows()
    y = np.asarray([r["label"] for r in rows])
    x = np.asarray([[logit(r["tree"])] for r in rows])
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    weight_neg = n_pos / max(1, n_neg)
    weights = np.where(y == 1, 1.0, weight_neg)
    clf = LogisticRegression(C=1.0, solver="lbfgs").fit(x, y, sample_weight=weights)
    a = float(clf.coef_[0][0])
    b = float(clf.intercept_[0])

    def cal(tree: float) -> float:
        return 1.0 / (1.0 + math.exp(-(a * logit(tree) + b)))

    # 在 val 安装器子集上回放联合聚合口径（仅校验校准方向，不用于调阈值）
    min_mal = 2
    ratio_thr = 0.20
    before_hard = sum(1 for r in rows if r["label"] == 0 and r["verdict_before"] == "malicious")
    after_hard = 0
    inner_lift_before = 0
    inner_lift_after = 0
    mal_inner_rec_before = 0
    mal_inner_rec_after = 0
    for r in rows:
        c = cal(r["tree"])
        outer_mal = r["outer_score"] >= 0.75
        ratio = r["mal_n"] / max(1, r["scored_n"])
        allowed = r["mal_n"] >= min_mal and ratio >= ratio_thr
        joint = max(r["outer_score"], c) if allowed else r["outer_score"]
        if r["label"] == 0:
            if r["verdict_before"] == "malicious" and not outer_mal:
                inner_lift_before += 1
            if joint >= 0.75 and not outer_mal:
                inner_lift_after += 1
                after_hard += 1
            elif outer_mal or r["verdict_before"] == "malicious" and not outer_mal:
                if outer_mal:
                    after_hard += 1
        else:
            if r["verdict_before"] == "malicious" and not outer_mal:
                mal_inner_rec_before += 1
                if joint >= 0.75:
                    mal_inner_rec_after += 1
    report = {
        "model": "platt",
        "feature": "logit(clip(inner_top_tree, 1e-5, 1-1e-5))",
        "a": a,
        "b": b,
        "class_weight": "balanced",
        "weight_negative": round(weight_neg, 4),
        "n": len(rows),
        "positives": n_pos,
        "negatives": n_neg,
        "cal_curve": {
            f"{p:.4f}": round(cal(p), 4)
            for p in (0.5, 0.75, 0.85, 0.9, 0.95, 0.98, 0.9875, 0.995, 0.999, 0.9999)
        },
        "val_subset_check": {
            "benign_installers": n_neg,
            "benign_hard_fp_before": before_hard,
            "benign_hard_fp_after_sim": after_hard,
            "benign_inner_lift_before": inner_lift_before,
            "benign_inner_lift_after_sim": inner_lift_after,
            "malicious_inner_rec_before": mal_inner_rec_before,
            "malicious_inner_rec_after_sim": mal_inner_rec_after,
            "note": "仅 380 条 val 安装器候选扫描子集（恶意为固定抽样），不是完整 val/test。",
        },
        "sources": [str(BEN_CSV.relative_to(ROOT)), str(MAL_CSV.relative_to(ROOT))],
        "created_at": "2026-12-19",
    }
    OUT_MODEL.parent.mkdir(parents=True, exist_ok=True)
    OUT_MODEL.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    OUT_REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())