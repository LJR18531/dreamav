"""临时：汇总语料清单与目录，不修改数据。"""
from __future__ import annotations

import csv
import collections
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def summarize(p: Path, top: int = 8) -> None:
    if not p.exists():
        print(f"\n[missing] {p}")
        return
    with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        rows = list(csv.DictReader(fh))
    print(f"\n{p}: {len(rows)} rows")
    if not rows:
        return
    print(" cols:", list(rows[0].keys())[:14])
    for key in ("label", "source", "family", "file_type", "first_seen", "bucket"):
        vals = [r.get(key, "") for r in rows]
        if not any(vals):
            continue
        if key == "first_seen":
            months = collections.Counter((v or "?")[:7] for v in vals)
            print(f" {key} months:", months.most_common(top))
        else:
            print(f" {key} top:", collections.Counter(vals).most_common(top))


def dir_stats(p: Path) -> None:
    if not p.exists():
        print(f"\n[missing dir] {p}")
        return
    total_files = 0
    total_bytes = 0
    for root, _dirs, files in os.walk(p):
        for name in files:
            total_files += 1
            try:
                total_bytes += (Path(root) / name).stat().st_size
            except OSError:
                pass
    print(f"\n{p}: {total_files} files, {total_bytes/1e9:.2f} GB")
    print(" children:", [c.name for c in list(p.iterdir())[:12]])


if __name__ == "__main__":
    for name in (
        "manifest_incoming_mal.csv",
        "manifest_incoming_benign.csv",
        "manifest_mb_daily_all.csv",
        "manifest_bazaar_windows_pe.csv",
        "manifest_malware_2024_12_new.csv",
        "manifest_v22_train_1to11.csv",
        "manifest_vision_v29.csv",
        "manifest_white_v27_train.csv",
        "manifest_white_v27_test.csv",
        "white_composition.csv",
        "manifest_live_heldout.csv",
        "manifest_live_oct_heldout.csv",
    ):
        summarize(ROOT / "data" / "corpus" / name)
    for name in (
        "incoming_mal",
        "incoming_benign",
        "mb_daily",
        "bazaar_windows_pe",
        "whites_v22",
        "_wave8_staging",
    ):
        dir_stats(ROOT / "data" / "raw" / name)
