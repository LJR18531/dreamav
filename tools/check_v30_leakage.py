"""v30 切分泄漏审计：家族、供应商、时间、评估缓存交叉检查。"""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data" / "corpus"
CACHE = ROOT / "data" / "cache"


def rows(name: str) -> list[dict]:
    p = CORPUS / name
    with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def npz_keys(path: Path) -> set[str]:
    if not path.exists():
        return set()
    z = np.load(path, allow_pickle=False)
    out = {str(k).lower() for k in z.files if not k.startswith("__")}
    if "sha" in z.files:
        out |= {str(s).lower() for s in z["sha"]}
    z.close()
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="manifest_v30_attention.csv")
    ap.add_argument("--out", default=str(ROOT / "data/reports/v30_leakage_check.json"))
    args = ap.parse_args()
    manifest = rows(args.manifest)
    by_split = {}
    for r in manifest:
        by_split.setdefault(r["split"], set()).add(r["sha256"].lower())
    fixed = [r for r in manifest if r["split"] == "fixed_test"]
    train = [r for r in manifest if r["split"] == "train_pool"]
    fixed_fams = {r["family"].lower() for r in fixed if r["label"] == "1"}
    train_fams = {r["family"].lower() for r in train if r["label"] == "1"}

    def vendor(r: dict) -> bool:
        blob = " ".join(str(r.get(k) or "") for k in ("locator", "source", "source_installer", "company", "product")).lower()
        return any(x in blob for x in ("videolan", "vlc", "putty"))

    mb = {r["sha256"].lower(): r for r in rows("manifest_mb_w30.csv")}
    temporal_oct = [r for r in train if r["origin"] == "incoming_mal" and re.search(r"2026-10", r["locator"], re.I)]
    temporal_nov = [r for r in train if r["origin"] == "mb_w30" and (mb.get(r["sha256"].lower(), {}).get("first_seen") or "").startswith("2026-11")]

    evals = {}
    for name in ("live_heldout", "live_oct_heldout", "benign_4k", "benign_13397"):
        evals[name] = npz_keys(CACHE / "v10_eval" / name / "features.npz")

    report = {
        "splits": {k: len(v) for k, v in by_split.items()},
        "split_overlap": {
            "train_fixed": len(by_split.get("train_pool", set()) & by_split.get("fixed_test", set())),
            "train_temporal": len(by_split.get("train_pool", set()) & by_split.get("temporal_test", set())),
            "train_white_vendor": len(by_split.get("train_pool", set()) & by_split.get("white_vendor_test", set())),
        },
        "family": {
            "fixed_mal_families": len(fixed_fams),
            "train_mal_rows_in_fixed_family": sum(1 for r in train if r["label"] == "1" and r["family"].lower() in fixed_fams),
            "fixed_mal_rows_in_train_family": sum(1 for r in fixed if r["label"] == "1" and r["family"].lower() in train_fams),
        },
        "vendor": {
            "train_vlc_putty_rows": sum(1 for r in train if vendor(r)),
            "white_vendor_rows": sum(1 for r in manifest if r["split"] == "white_vendor_test"),
        },
        "temporal": {
            "train_incoming_oct_rows": len(temporal_oct),
            "train_mb_nov_rows": len(temporal_nov),
            "temporal_rows": len(by_split.get("temporal_test", set())),
        },
        "eval_cache_overlap": {
            k: len(by_split.get("train_pool", set()) & v) for k, v in evals.items()
        },
        "notes": [
            "fixed_test 复用 v29_clean test sha；family 交集为 0 才算严格家族隔离",
            "temporal 是时间隔离，不要求 family 隔离（真实部署会遇到同家族新样本）",
            "white_vendor 是供应商隔离，train 不得出现 VLC/PuTTY 路径",
        ],
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
