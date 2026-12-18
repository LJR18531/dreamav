"""批量处理 exe/black 下所有 Bazaar .7z，按新标准入 dataset。

快速引擎路径：当前 CNN（MalConv）作为“引擎结论”；完整 tree/YARA/行为扫描之后
再对灰区补。黑 ground truth：
- 引擎 malicious → test/black
- suspicious/clean → train|val/black

样本解压到 D:\LJR\data（火绒信任区），dataset 用符号链接引用。
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.config import Config  # noqa: E402
from dreamav.models.cnn import load_cnn  # noqa: E402

BLACK_DIR = ROOT / "exe/black"
DATASET = ROOT / "data/dataset"
SPLIT = ROOT / "data/reports/dataset_split.csv"
BLACK_TRAIN = ROOT / "data/corpus/manifest_black_standard_20261205.csv"
SEVEN = ROOT / "tools/unpack_tools/7z/7z.exe"
STAGE_ROOT = Path(r"D:\LJR\data\ingest_black")
PASSWORD = "infected"
MAX_MB = 64
MIN_FREE_GB = 0.2


def known() -> tuple[set[str], set[str]]:
    w, b = set(), set()
    for f in ("manifest_white_all.csv", "manifest_black_all.csv"):
        p = ROOT / "data/corpus" / f
        if p.exists():
            for r in csv.DictReader(p.open(encoding="utf-8", errors="replace")):
                s = (r.get("sha256") or "").lower()
                if len(s) == 64: (b if str(r.get("label")) == "1" else w).add(s)
    return w, b


def append_split(rows: list[dict]) -> None:
    if not rows: return
    with SPLIT.open("a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["split","label","sha256","family","bucket","path","source"])
        w.writerows(rows)


def append_train(rows: list[dict]) -> None:
    if not rows: return
    with BLACK_TRAIN.open("a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"])
        if BLACK_TRAIN.stat().st_size == 0: w.writeheader()
        w.writerows(rows)


def main() -> int:
    if not BLACK_TRAIN.exists():
        with BLACK_TRAIN.open("w", newline="", encoding="utf-8") as fh:
            csv.DictWriter(fh, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"]).writeheader()
    cfg = Config()
    model = load_cnn(cfg.cnn_model_path, cfg.cnn_meta_path)
    white, black = known(); seen = set(white) | set(black)
    for r in csv.DictReader(open(SPLIT, encoding="utf-8")):
        seen.add(r["sha256"].lower())
    rng = random.Random(20261205); STAGE_ROOT.mkdir(parents=True, exist_ok=True)
    all_rep = {}
    for archive in [ROOT / "exe/black/Bazaar.2024.10(1).7z"]:
        free = shutil.disk_usage(str(STAGE_ROOT)).free / 1024 ** 3
        if free < MIN_FREE_GB:
            all_rep[archive.name] = {"skipped": "disk full", "free_gb": round(free, 2)}; continue
        tag = archive.stem.replace(" ", "_").replace("(", "").replace(")", "")
        stage = STAGE_ROOT / tag
        shutil.rmtree(stage, ignore_errors=True); stage.mkdir(parents=True, exist_ok=True)
        t0 = time.time()
        proc = subprocess.run([str(SEVEN), "x", f"-p{PASSWORD}", str(archive), f"-o{stage}", "-y"],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        if proc.returncode != 0:
            all_rep[archive.name] = {"error": f"extract rc={proc.returncode}"}; continue
        st = {"files": 0, "pe": 0, "known": 0, "malicious_test": 0, "suspicious_train": 0,
              "clean_train": 0, "skipped_size": 0, "skipped": 0, "added": 0}
        split_rows = []; train_rows = []
        for p in stage.rglob("*"):
            if not p.is_file(): continue
            st["files"] += 1
            try:
                size = p.stat().st_size
                if size > MAX_MB * 1024 * 1024: st["skipped_size"] += 1; continue
                with p.open("rb") as fh:
                    if fh.read(2) != b"MZ": st["skipped"] += 1; continue
                data = p.read_bytes()
            except Exception:
                st["skipped"] += 1; continue
            sha = hashlib.sha256(data).hexdigest(); st["pe"] += 1
            if sha in seen or sha in white:
                st["known"] += 1; continue
            try:
                score = float(model.predict_bytes(data))
                verdict = "malicious" if score >= 0.5 else ("suspicious" if score >= 0.3 else "clean")
            except Exception:
                st["skipped"] += 1; continue
            split = "test" if verdict == "malicious" else ("train" if rng.random() < .8 else "val")
            if split == "test": st["malicious_test"] += 1
            elif verdict == "suspicious": st["suspicious_train"] += 1
            else: st["clean_train"] += 1
            ddir = DATASET / split / "black"; ddir.mkdir(parents=True, exist_ok=True)
            dst = ddir / f"{sha}{p.suffix.lower() or '.bin'}"
            if not dst.exists():
                try: os.symlink(str(p.resolve()), dst)
                except Exception: st["skipped"] += 1; continue
            split_rows.append({"split": split, "label": "black", "sha256": sha,
                               "family": p.parent.name, "bucket": "black",
                               "path": str(dst), "source": str(p)})
            if split != "test":
                train_rows.append({"sha256": sha, "label": 1, "size": size, "family": p.parent.name,
                                   "kind": "file", "locator": str(dst), "bucket": "black",
                                   "origin": f"cnn_black_{tag}"})
            st["added"] += 1; seen.add(sha)
            if st["added"] % 500 == 0:
                append_split(split_rows); append_train(train_rows); split_rows.clear(); train_rows.clear()
                print(f"[{archive.name}] added={st['added']} test={st['malicious_test']} train={st['suspicious_train']+st['clean_train']}", flush=True)
        append_split(split_rows); append_train(train_rows)
        st["seconds"] = round(time.time() - t0, 1); st["stage"] = str(stage)
        all_rep[archive.name] = st
        (ROOT / "data/reports" / f"ingest_all_black_{tag}.json").write_text(
            json.dumps({"archive": str(archive), **st}, indent=2, ensure_ascii=False), encoding="utf-8")
        print(archive.name, json.dumps(st, ensure_ascii=False), flush=True)
    (ROOT / "data/reports" / "ingest_all_black.json").write_text(json.dumps(all_rep, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(all_rep, indent=2, ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
