"""把 canonical 白/黑合并为统一数据集，按 80/10/10 分层切分。

输出：
  data/dataset/{train,val,test}/{white,black}/
同盘 E 用硬链接（不占额外空间、源删了仍在）；C/D 跨盘用符号链接。
"""
from __future__ import annotations

import csv
import json
import os
import random
import shutil
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WHITE = ROOT / "data/corpus/manifest_white_all.csv"
BLACK = ROOT / "data/corpus/manifest_black_all.csv"
OUT = ROOT / "data/dataset"
MANIFEST = ROOT / "data/reports/dataset_split.csv"
REPORT = ROOT / "data/reports/dataset_split.json"
SEED = 20261205


def load() -> list[dict]:
    rows = []
    seen = set()
    for path, label in ((WHITE, 0), (BLACK, 1)):
        for r in csv.DictReader(path.open(encoding="utf-8", errors="replace")):
            sha = (r.get("sha256") or "").lower(); loc = r.get("locator") or ""
            if len(sha) != 64 or sha in seen or label != int(r.get("label", label)):
                continue
            if not Path(loc).is_file():
                continue
            seen.add(sha)
            rows.append({"sha256": sha, "label": label, "locator": str(Path(loc)),
                         "family": r.get("family") or "", "bucket": r.get("bucket") or ""})
    return rows


def split_counts(n: int) -> tuple[int, int, int]:
    train = int(n * .8); val = int(n * .1); test = n - train - val
    return train, val, test


def main() -> int:
    rows = load()
    rng = random.Random(SEED)
    by_label = {0: [r for r in rows if r["label"] == 0], 1: [r for r in rows if r["label"] == 1]}
    for v in by_label.values(): rng.shuffle(v)
    for d in ("train/white", "train/black", "val/white", "val/black", "test/white", "test/black"):
        (OUT / d).mkdir(parents=True, exist_ok=True)
    manifest = []; stats = Counter(); links = Counter()
    for label, items in by_label.items():
        n = len(items); nt, nv, _ = split_counts(n)
        split_map = ([("train", i) for i in items[:nt]] +
                     [("val", i) for i in items[nt:nt + nv]] +
                     [("test", i) for i in items[nt + nv:]])
        for split, r in split_map:
            name = "white" if label == 0 else "black"
            src = Path(r["locator"]); suffix = src.suffix.lower() or ".bin"
            dst = OUT / split / name / f"{r['sha256']}{suffix}"
            if not dst.exists():
                kind = "missing"
                try:
                    if src.drive.upper() == OUT.drive.upper():
                        os.link(src, dst); kind = "hardlink"
                    else:
                        os.symlink(str(src.resolve()), dst); kind = "symlink"
                except Exception:
                    try:
                        os.symlink(str(src.resolve()), dst); kind = "symlink"
                    except Exception:
                        try:
                            shutil.copy2(src, dst); kind = "copy"
                        except Exception:
                            kind = "failed"
                if kind == "failed":
                    stats["failed"] += 1; continue
                links[kind] += 1
            stats[f"{split}/{name}"] += 1
            manifest.append({"split": split, "label": name, "sha256": r["sha256"],
                             "family": r["family"], "bucket": r["bucket"],
                             "path": str(dst), "source": str(src)})
    with MANIFEST.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["split", "label", "sha256", "family", "bucket", "path", "source"])
        w.writeheader(); w.writerows(manifest)
    rep = {"total": len(rows), "stats": dict(stats), "links": dict(links),
           "seed": SEED, "out": str(OUT), "manifest": str(MANIFEST)}
    REPORT.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(rep, ensure_ascii=False, indent=2)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
