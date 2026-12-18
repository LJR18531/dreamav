"""从 manifest_v30_attention.csv 派生 v30 的黑/白增量与训练/评估清单。"""
from __future__ import annotations

import csv
import json
import random
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data" / "corpus"
SRC = CORPUS / "manifest_v30_attention.csv"
FIELDS = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin", "split"]


def read_rows() -> list[dict]:
    with SRC.open("r", newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def write(path: Path, rows: list[dict], extra: list[str] | None = None) -> None:
    fields = FIELDS + (extra or [])
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(f"[write] {path} {len(rows)}")


def balance(rows: list[dict], ratio: float = 1.1, seed: int = 20261127) -> list[dict]:
    rng = random.Random(seed)
    mal = [r for r in rows if int(r["label"]) == 1]
    ben = [r for r in rows if int(r["label"]) == 0]
    target = int(round(len(ben) / ratio))
    if len(mal) > target:
        rng.shuffle(mal)
        per: Counter = Counter()
        keep = []
        for r in mal:
            fam = (r.get("family") or "_unknown").lower()
            if per[fam] >= 1000:
                continue
            per[fam] += 1
            keep.append(r)
            if len(keep) >= target:
                break
        mal = keep
    out = mal + ben
    rng.shuffle(out)
    return out


def main() -> int:
    rows = read_rows()
    new = [r for r in rows if r["origin"] != "v29_clean"]
    black = [r for r in new if int(r["label"]) == 1]
    white = [r for r in new if int(r["label"]) == 0]
    train_pool = [r for r in rows if r["split"] == "train_pool"]
    fixed = [r for r in rows if r["split"] == "fixed_test"]
    temporal = [r for r in rows if r["split"] == "temporal_test"]
    white_test = [r for r in rows if r["split"] == "white_vendor_test"]

    write(CORPUS / "manifest_black_v30_add.csv", black)
    write(CORPUS / "manifest_white_v30_add.csv", white)
    balanced = balance(train_pool, 1.1)
    write(CORPUS / "manifest_v30_train_1to11.csv", balanced)
    write(CORPUS / "manifest_v30_eval_fixed.csv", fixed)
    write(CORPUS / "manifest_v30_eval_temporal.csv", temporal)
    write(CORPUS / "manifest_v30_eval_white_vendor.csv", white_test)

    report = {
        "source": str(SRC),
        "total": len(rows),
        "new_black": len(black),
        "new_white": len(white),
        "train_pool": len(train_pool),
        "train_balanced": len(balanced),
        "train_balance_labels": dict(Counter(int(r["label"]) for r in balanced)),
        "fixed": len(fixed),
        "temporal": len(temporal),
        "white_vendor": len(white_test),
        "new_black_origins": dict(Counter(r["origin"] for r in black)),
        "new_white_origins": dict(Counter(r["origin"] for r in white)),
        "new_white_buckets": dict(Counter(r["bucket"] for r in white)),
    }
    out = ROOT / "data/reports/v30_add_manifests.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
