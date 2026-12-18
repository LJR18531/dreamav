"""按新入库标准处理 Bazaar .7z 黑样本包。

黑 ground truth：
- 引擎 malicious → test/black
- 引擎 suspicious/clean → train/val/black
密码由调用方通过 --password 提供，不硬编码。
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.scan.engine import ScanEngine  # noqa: E402

DATASET = ROOT / "data/dataset"
SPLIT = ROOT / "data/reports/dataset_split.csv"
BLACK_TRAIN = ROOT / "data/corpus/manifest_black_standard_20261205.csv"
SEVEN = ROOT / "tools/unpack_tools/7z/7z.exe"
TEMP = ROOT / "data/raw/ingest_20261205/black_extract"


def known() -> tuple[set[str], set[str]]:
    white, black = set(), set()
    for f in ("manifest_white_all.csv", "manifest_black_all.csv"):
        p = ROOT / "data/corpus" / f
        if p.exists():
            for r in csv.DictReader(p.open(encoding="utf-8", errors="replace")):
                s = (r.get("sha256") or "").lower()
                if len(s) == 64: (black if str(r.get("label")) == "1" else white).add(s)
    return white, black


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", required=True)
    ap.add_argument("--password", required=True)
    args = ap.parse_args()
    archive = Path(args.archive)
    tag = archive.stem.replace(" ", "_")
    out = TEMP / tag
    if out.exists(): shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True, exist_ok=True)
    cmd = [str(SEVEN), "x", f"-p{args.password}", str(archive), f"-o{out}", "-y"]
    print("[extract]", archive.name, flush=True)
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    print("[extract rc]", proc.returncode, flush=True)
    if proc.returncode != 0:
        print(proc.stderr[-1000:]); return 1
    white_known, black_known = known()
    seen = set(black_known) | set(white_known); engine = ScanEngine(engines=["tree", "yara", "hashes"])
    rng = random.Random(20261205)
    added = []; wrows = []; stats = {"files": 0, "pe": 0, "known": 0, "malicious_test": 0,
                                     "suspicious_train": 0, "clean_train": 0, "skipped": 0, "white_conflict": 0}
    for p in out.rglob("*"):
        if not p.is_file(): continue
        stats["files"] += 1
        try: data = p.read_bytes()
        except Exception: stats["skipped"] += 1; continue
        if not data.startswith(b"MZ"): stats["skipped"] += 1; continue
        sha = hashlib.sha256(data).hexdigest(); stats["pe"] += 1
        if sha in black_known or sha in seen:
            stats["known"] += 1; continue
        if sha in white_known:
            stats["white_conflict"] += 1; continue
        try: res = engine.scan_file(p); verdict = res.verdict.value
        except Exception: stats["skipped"] += 1; continue
        split = "test" if verdict == "malicious" else ("train" if rng.random() < .8 else "val")
        if split == "test": stats["malicious_test"] += 1
        elif verdict == "suspicious": stats["suspicious_train"] += 1
        else: stats["clean_train"] += 1
        ddir = DATASET / split / "black"; ddir.mkdir(parents=True, exist_ok=True)
        dst = ddir / f"{sha}{p.suffix.lower() or '.bin'}"
        if not dst.exists():
            try: os.link(p, dst)
            except Exception:
                try: os.symlink(str(p.resolve()), dst)
                except Exception: stats["skipped"] += 1; continue
        if stats["pe"] % 100 == 0:
            print(f"[scan] pe={stats['pe']} added={len(added)} mal_test={stats['malicious_test']} "
                  f"susp_train={stats['suspicious_train']} clean_train={stats['clean_train']}", flush=True)
        row = {"split": split, "label": "black", "sha256": sha, "family": p.parent.name,
               "bucket": "black", "path": str(dst), "source": str(p)}
        added.append(row); seen.add(sha)
        if split != "test":
            wrows.append({"sha256": sha, "label": 1, "size": len(data), "family": p.parent.name,
                          "kind": "file", "locator": str(dst), "bucket": "black",
                          "origin": "standard_black_ingest_20261205"})
    if added:
        with SPLIT.open("a", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["split","label","sha256","family","bucket","path","source"]); w.writerows(added)
    if wrows:
        with BLACK_TRAIN.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"])
            w.writeheader(); w.writerows(wrows)
    # 保留 manifest/report，删除临时解包字节；dataset 里硬链接继续持有数据
    shutil.rmtree(out, ignore_errors=True)
    rep = {**stats, "archive": str(archive), "added": len(added)}
    (ROOT / "data/reports" / f"ingest_{tag}.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(rep, ensure_ascii=False, indent=2), flush=True); return 0


if __name__ == "__main__":
    raise SystemExit(main())
