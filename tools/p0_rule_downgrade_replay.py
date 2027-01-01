# -*- coding: utf-8 -*-
"""out_rule_downgraded 离线重放 + 回抬阈值敏感性（不重扫，仅用已有 CSV/审计计数）。

目的：
1) 用已有全量 test / val CSV 离线重放「旧 blanket guard（禁止一切回抬）」与
   「新条件回抬（内层多数恶意 >=50% 且 scored_n>=4 且 malicious_n>=2）」，
   确认非 fast test 上两者 0 差异、InstallShield 仍被拦截；
2) 在 val 上扫描 repromote_ratio 0.40 / 0.50 / 0.60，确认 0.50 的取舍。

内层计数来自 `outer_rule_downgraded_audit.json` 的单样本复扫（CSV 本身不落
malicious_n/scored_n）：a1cd581c=3/6，0d7abf4c=2/4(fast) 或 2/3(nonfast)，
InstallShield=4/34(fast) 或 3/13(nonfast)。
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

KNOWN_COUNTS = {
    "a1cd581c687e1f8d9995d50b4200b6db4010c2c7d76b5b48642ae4ed0a55019e": {"fast": (3, 6), "nonfast": (3, 6)},
    "0d7abf4cfeabb9378134799d455bc6cd6b1ecf8182eaebdb2f265c31deb4d616": {"fast": (2, 4), "nonfast": (2, 3)},
    "6468ee673db13e88d6c198186078e960f9720f0031c19ba2327dfd0fee6f47f3": {"fast": (4, 34), "nonfast": (3, 13)},
}


def _yara_down(raw: str) -> bool:
    try:
        ev = json.loads(raw) if isinstance(raw, str) else []
    except Exception:
        return False
    return any(
        isinstance(e, dict) and e.get("stage") == "yara" and e.get("action") == "downgrade"
        for e in ev
    )


def _evaluate(csv_path: Path, mode: str, ratio_thr: float) -> dict:
    df = pd.read_csv(csv_path, usecols=["sha256", "label", "verdict", "score", "inner_action", "counter_evidence"])
    df["yara_down"] = df["counter_evidence"].fillna("").map(_yara_down)
    rows = []
    for _, r in df[df["yara_down"]].iterrows():
        sha = str(r["sha256"])
        if not isinstance(r["inner_action"], str) or r["inner_action"] != "allow_malicious":
            continue
        mal_n, scored_n = KNOWN_COUNTS.get(sha, {}).get(mode, (0, 0))
        ratio = mal_n / max(1, scored_n)
        repromote = bool(mal_n >= 2 and scored_n >= 4 and ratio >= ratio_thr)
        old_guard_verdict = "suspicious"
        new_verdict = "malicious" if repromote else "suspicious"
        rows.append({
            "sha256": sha, "label": int(r["label"]), "raw_verdict": str(r["verdict"]),
            "raw_score": float(r["score"]), "malicious_n": mal_n, "scored_n": scored_n,
            "ratio": round(ratio, 4), "repromote": repromote,
            "old_blanket_guard_verdict": old_guard_verdict,
            "new_conditional_verdict": new_verdict,
            "old_vs_raw_changed": old_guard_verdict != str(r["verdict"]),
            "new_vs_raw_changed": new_verdict != str(r["verdict"]),
            "new_vs_old_changed": new_verdict != old_guard_verdict,
        })
    return {
        "csv": str(csv_path),
        "mode": mode,
        "ratio_threshold": ratio_thr,
        "yara_downgraded_rows": int(df["yara_down"].sum()),
        "affected_allow_malicious_rows": len(rows),
        "details": rows,
        "summary": {
            "old_vs_raw_changed": sum(1 for x in rows if x["old_vs_raw_changed"]),
            "new_vs_raw_changed": sum(1 for x in rows if x["new_vs_raw_changed"]),
            "new_vs_old_changed": sum(1 for x in rows if x["new_vs_old_changed"]),
            "restored_true_malicious": sum(1 for x in rows if x["label"] == 1 and x["repromote"]),
            "blocked_benign": sum(1 for x in rows if x["label"] == 0 and not x["repromote"]),
            "allowed_benign": sum(1 for x in rows if x["label"] == 0 and x["repromote"]),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data/reports/offline_replay_outer_rule_downgraded.json"))
    args = ap.parse_args()
    csvs = {
        "nonfast_test": (ROOT / "data/reports/ablation_test_p0_candA_nonfast3_nh_tree_ev.csv", "nonfast"),
        "fast_test": (ROOT / "data/reports/ablation_test_p0_candA_final_nh_tree_ev.csv", "fast"),
        "fast_val": (ROOT / "data/reports/ablation_val_p0_candA_final_nh_tree_ev.csv", "fast"),
    }
    out = {"purpose": "离线重放 outer_rule_downgraded 条件回抬（不重扫）", "datasets": {}, "val_sensitivity": {}}
    for name, (path, mode) in csvs.items():
        out["datasets"][name] = _evaluate(path, mode, 0.50)
    val_path, val_mode = csvs["fast_val"]
    for thr in (0.40, 0.50, 0.60):
        r = _evaluate(val_path, val_mode, thr)
        out["val_sensitivity"][f"{thr:.2f}"] = {"summary": r["summary"], "details": r["details"]}
    # 测试集：新条件回抬 vs 旧 blanket guard 应 0 差异；fast/nonfast 均确认
    checks = {
        "nonfast_test_new_vs_old_zero_diff": out["datasets"]["nonfast_test"]["summary"]["new_vs_old_changed"] == 0,
        "fast_test_new_vs_old_zero_diff": out["datasets"]["fast_test"]["summary"]["new_vs_old_changed"] == 0,
        "nonfast_test_installshield_blocked": out["datasets"]["nonfast_test"]["summary"]["blocked_benign"] == 1,
        "val_true_malicious_restored_at_0.50": out["val_sensitivity"]["0.50"]["summary"]["restored_true_malicious"] == 2,
        "val_true_malicious_lost_at_0.60": out["val_sensitivity"]["0.60"]["summary"]["restored_true_malicious"] == 0,
    }
    out["checks"] = checks
    out["chosen_ratio"] = 0.50
    out["chosen_min_scored"] = 4
    out["chosen_min_malicious"] = 2
    out["rationale"] = (
        "0.40 与 0.50 都能恢复 val 两条真恶意（3/6、2/4 均为 50%）且都拦截 InstallShield（23.1%/11.8%）；"
        "0.60 会把两条 val 真恶意也压掉。0.50 是仍能恢复两条真恶意的最高阈值，且语义清晰（多数恶意），"
        "配合 scored_n>=4、malicious_n>=2 防止 1/2 小样本误放，故选 0.50。"
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())