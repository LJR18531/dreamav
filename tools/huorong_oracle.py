"""火绒实时查杀 oracle：把样本复制到 D:\\saomiao，消失=被隔离，留下=干净。

不执行任何样本；只做文件复制/快照。结果：
- 留下 -> data/raw/huorong_white + manifest_white_huorong.csv
- 消失 -> manifest_black_huorong.csv（记录哈希，文件通常已被隔离）

用法：
  .venv\\Scripts\\python.exe tools/huorong_oracle.py --src E:\\le\\0Safe\\my2dream\\exe --tag exe_20261204
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAGE_ROOT = Path(r"D:\saomiao")
CORPUS = ROOT / "data" / "corpus"
WHITE_RAW = ROOT / "data" / "raw" / "huorong_white"
REPORT = ROOT / "data" / "reports" / "huorong_oracle.json"
WHITE_OUT = CORPUS / "manifest_white_huorong.csv"
BLACK_OUT = CORPUS / "manifest_black_huorong.csv"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=r"E:\le\0Safe\my2dream\exe")
    ap.add_argument("--tag", default=time.strftime("%Y%m%d_%H%M%S"))
    ap.add_argument("--wait", type=float, default=90.0)
    ap.add_argument("--poll", type=float, default=5.0)
    args = ap.parse_args()
    src = Path(args.src)
    stage = STAGE_ROOT / f"dreamav_{args.tag}"
    WHITE_RAW.mkdir(parents=True, exist_ok=True)
    stage.mkdir(parents=True, exist_ok=True)
    files = [p for p in src.iterdir() if p.is_file()] if src.is_dir() else [src]
    print(f"[src] {len(files)} files -> {stage}", flush=True)
    records = []
    for i, p in enumerate(files, 1):
        try:
            h = sha256(p)
            dst = stage / p.name
            shutil.copy2(p, dst)
            records.append({"name": p.name, "sha256": h, "size": p.stat().st_size,
                            "stage": str(dst), "src": str(p)})
        except Exception as exc:
            records.append({"name": p.name, "sha256": "", "size": 0,
                            "stage": str(stage / p.name), "src": str(p), "error": str(exc)})
        if i % 25 == 0:
            print(f"[copy] {i}/{len(files)}", flush=True)
    # 等待火绒实时扫描；消失的文件就是被隔离
    started = time.time(); last = None
    while time.time() - started < args.wait:
        present = {r["name"] for r in records if Path(r["stage"]).is_file()}
        if last is not None and present == last:
            # 连续两次不变才认为稳定，但继续等多一个轮询
            time.sleep(args.poll)
            present2 = {r["name"] for r in records if Path(r["stage"]).is_file()}
            if present2 == present:
                break
        last = present
        time.sleep(args.poll)
    present = {r["name"] for r in records if Path(r["stage"]).is_file()}
    white, black = [], []
    for r in records:
        if not r["sha256"]:
            continue
        if r["name"] in present:
            dst = WHITE_RAW / f"{r['sha256']}{Path(r['name']).suffix.lower()}"
            try:
                if not dst.exists(): shutil.copy2(r["stage"], dst)
                white.append({**r, "locator": str(dst)})
            except Exception:
                pass
        else:
            black.append(r)
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin"]
    with WHITE_OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader()
        for r in white:
            ext = Path(r["name"]).suffix.lower()
            bucket = "third_installer" if ext in (".msi", ".msix", ".appx", ".msixbundle") else (
                "third_exe" if ext == ".exe" else "third_dll")
            w.writerow({"sha256": r["sha256"], "label": 0, "size": r["size"], "family": "benign",
                        "kind": "file", "locator": r["locator"], "bucket": bucket,
                        "origin": f"huorong_clean:{args.tag}"})
    with BLACK_OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader()
        for r in black:
            ext = Path(r["name"]).suffix.lower()
            bucket = "third_installer" if ext in (".msi", ".msix", ".appx", ".msixbundle") else (
                "third_exe" if ext == ".exe" else "third_dll")
            w.writerow({"sha256": r["sha256"], "label": 1, "size": r["size"], "family": "huorong_quarantine",
                        "kind": "file", "locator": r["stage"], "bucket": bucket,
                        "origin": f"huorong_quarantine:{args.tag}"})
    report = {"src": str(src), "tag": args.tag, "files": len(files),
              "present_white": len(white), "missing_black": len(black),
              "white_manifest": str(WHITE_OUT), "black_manifest": str(BLACK_OUT),
              "stage": str(stage), "elapsed": round(time.time() - started, 1)}
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
