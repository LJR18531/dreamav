"""快速黑包入库：使用当前树集成（v20*0.9+v28*0.1）判恶意/非恶意。

这是为 bulk 归档做的快速分类；不是完整 CNN/YARA/行为扫描。
恶意 → test/black；可疑/安全 → train/val/black。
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

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.features.pe_features import PEFeatureExtractor  # noqa: E402

DATASET = ROOT / "data/dataset"
SPLIT = ROOT / "data/reports/dataset_split.csv"
BLACK_TRAIN = ROOT / "data/corpus/manifest_black_standard_20261205.csv"
SEVEN = ROOT / "tools/unpack_tools/7z/7z.exe"
TEMP = ROOT / "data/raw/ingest_20261205/black_extract"


def known() -> tuple[set[str], set[str]]:
    w, b = set(), set()
    for f in ("manifest_white_all.csv", "manifest_black_all.csv"):
        p = ROOT / "data/corpus" / f
        if p.exists():
            for r in csv.DictReader(p.open(encoding="utf-8", errors="replace")):
                s = (r.get("sha256") or "").lower()
                if len(s) == 64: (b if str(r.get("label")) == "1" else w).add(s)
    return w, b


def main() -> int:
    ap = argparse.ArgumentParser(); ap.add_argument("--archive", required=True); ap.add_argument("--password", required=True)
    args = ap.parse_args(); archive = Path(args.archive); tag = archive.stem.replace(" ", "_")
    out = TEMP / tag
    shutil.rmtree(out, ignore_errors=True); out.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run([str(SEVEN), "x", f"-p{args.password}", str(archive), f"-o{out}", "-y"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    print("[extract]", proc.returncode, flush=True)
    if proc.returncode != 0: print(proc.stderr[-800:]); return 1
    m1 = lgb.Booster(model_file=str(ROOT / "data/models/tree_v20_hdr.txt"))
    m2 = lgb.Booster(model_file=str(ROOT / "data/models/tree_v28.txt"))
    extractor = PEFeatureExtractor()
    white_known, black_known = known(); seen = set(white_known) | set(black_known)
    rng = random.Random(20261205); added = []; train_rows = []
    st = {"files": 0, "pe": 0, "known": 0, "malicious_test": 0, "suspicious_train": 0,
          "clean_train": 0, "skipped": 0, "white_conflict": 0}
    for p in out.rglob("*"):
        if not p.is_file(): continue
        st["files"] += 1
        try: data = p.read_bytes()
        except Exception: st["skipped"] += 1; continue
        if not data.startswith(b"MZ"): st["skipped"] += 1; continue
        sha = hashlib.sha256(data).hexdigest(); st["pe"] += 1
        if sha in seen: st["known"] += 1; continue
        if sha in white_known: st["white_conflict"] += 1; continue
        try:
            r = extractor.extract_file(p, max_bytes=64 * 1024 * 1024)
            if not r.ok: st["skipped"] += 1; continue
            s = 0.9 * float(m1.predict(np.asarray([r.vector], dtype=np.float32))[0]) + \
                0.1 * float(m2.predict(np.asarray([r.vector], dtype=np.float32))[0])
        except Exception:
            st["skipped"] += 1; continue
        verdict = "malicious" if s >= .75 else ("suspicious" if s >= .35 else "clean")
        split = "test" if verdict == "malicious" else ("train" if rng.random() < .8 else "val")
        if split == "test": st["malicious_test"] += 1
        elif verdict == "suspicious": st["suspicious_train"] += 1
        else: st["clean_train"] += 1
        ddir = DATASET / split / "black"; ddir.mkdir(parents=True, exist_ok=True)
        dst = ddir / f"{sha}{p.suffix.lower() or '.bin'}"
        if not dst.exists():
            try: os.link(p, dst)
            except Exception:
                try: os.symlink(str(p.resolve()), dst)
                except Exception: st["skipped"] += 1; continue
        row = {"split": split, "label": "black", "sha256": sha, "family": p.parent.name,
               "bucket": "black", "path": str(dst), "source": str(p)}
        added.append(row); seen.add(sha)
        if split != "test":
            train_rows.append({"sha256": sha, "label": 1, "size": len(data), "family": p.parent.name,
                               "kind": "file", "locator": str(dst), "bucket": "black",
                               "origin": "fast_tree_black_ingest_20261205"})
        if st["pe"] % 100 == 0: print("[scan]", st, "added", len(added), flush=True)
    if added:
        with SPLIT.open("a", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["split","label","sha256","family","bucket","path","source"]); w.writerows(added)
    if train_rows:
        with BLACK_TRAIN.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"]); w.writeheader(); w.writerows(train_rows)
    shutil.rmtree(out, ignore_errors=True)
    rep = {**st, "added": len(added), "classifier": "tree_v20*0.9+tree_v28*0.1", "archive": str(archive)}
    (ROOT / "data/reports" / f"ingest_{tag}.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(rep, ensure_ascii=False, indent=2)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
