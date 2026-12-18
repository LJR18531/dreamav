"""把每天新增的 MalwareBazaar 清单合并进主清单，按 SHA256 去重，保留全部历史。"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path

FIELDS = ["sha256", "label", "size", "family", "kind", "locator"]


def read(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8", errors="replace", newline="") as fh:
        return [row for row in csv.DictReader(fh) if (row.get("sha256") or "").strip()]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/corpus/manifest_mb_daily_all.csv")
    ap.add_argument("--inputs", nargs="+", required=True)
    args = ap.parse_args()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    rows: dict[str, dict] = {}
    for p in [out] + [Path(x) for x in args.inputs]:
        for row in read(p):
            sha = row["sha256"].strip().lower()
            if sha and sha not in rows:
                row["sha256"] = sha
                row.setdefault("label", "1")
                rows[sha] = row
    with out.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        for sha in sorted(rows):
            w.writerow({k: rows[sha].get(k, "") for k in FIELDS})
    print(f"[merge] {len(rows)} unique rows -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
