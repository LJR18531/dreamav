"""盘点本机 D/E/C 盘可作为第三方 EXE/安装器白样本的文件，排除已知语料。

只读扫描；不复制、不执行。输出 `data/corpus/manifest_white_exe_gap.csv`
和 `data/reports/white_exe_gap.json`。

用法：
  .venv\Scripts\python.exe tools\harvest_local_exe_gap.py --roots D:\ E:\ --workers 8
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data" / "corpus"
OUT = CORPUS / "manifest_white_exe_gap.csv"
REPORT = ROOT / "data" / "reports" / "white_exe_gap.json"
EXTS = {".exe", ".msi", ".msix", ".appx", ".msixbundle", ".appxbundle"}
SKIP_PARTS = {
    "winsxs", "windows", "system32", "syswow64", "servicing", "installer",
    "$recycle.bin", "system volume information", "node_modules", ".git",
    "__pycache__", "dist", "build", ".venv", "site-packages",
    "data\\raw", "data\\cache", "data\\tmp", "data\\quarantine",
}


def known_shas() -> set[str]:
    out: set[str] = set()
    for p in CORPUS.glob("manifest*.csv"):
        try:
            with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
                for row in csv.DictReader(fh):
                    s = (row.get("sha256") or "").strip().lower()
                    if s:
                        out.add(s)
        except Exception:
            continue
    return out


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_pe(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            if fh.read(2) != b"MZ":
                return False
        pe = pefile.PE(path, fast_load=True)
        pe.close()
        return True
    except Exception:
        return False


def is_container(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
        return head.startswith(b"PK") or head == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    except Exception:
        return False


def candidate(path: str) -> bool:
    low = path.lower()
    if any(x in low for x in SKIP_PARTS):
        return False
    try:
        if os.path.getsize(path) < 1024:
            return False
    except OSError:
        return False
    ext = os.path.splitext(path)[1].lower()
    if ext not in EXTS:
        return False
    return is_pe(path) if ext == ".exe" else is_container(path)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--roots", nargs="+", default=["D:\\", "E:\\"])
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--report", default=str(REPORT))
    args = ap.parse_args()
    known = known_shas()
    print(f"[known] {len(known)} sha", flush=True)

    paths: list[str] = []
    t0 = time.time()
    for root in args.roots:
        for dirpath, dirnames, filenames in os.walk(root, topdown=True):
            low = dirpath.lower()
            dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_PARTS and "\\windows" not in (low + "\\" + d.lower())]
            for name in filenames:
                if os.path.splitext(name)[1].lower() in EXTS:
                    p = os.path.join(dirpath, name)
                    if not any(x in p.lower() for x in SKIP_PARTS):
                        paths.append(p)
            if len(paths) >= 200000:
                break
        print(f"[walk] {root} 候选 {len(paths)} {time.time()-t0:.1f}s", flush=True)
    if args.limit:
        paths = paths[: args.limit]
    print(f"[walk] 总候选 {len(paths)}", flush=True)

    rows: list[dict] = []
    stats = Counter()
    seen: set[str] = set()

    def work(p: str):
        if not candidate(p):
            return None
        try:
            sha = sha256_file(p)
        except OSError:
            return None
        return p, sha, os.path.getsize(p)

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for i, res in enumerate(pool.map(work, paths), 1):
            if res is None:
                stats["not_pe_or_container"] += 1
                continue
            p, sha, size = res
            if sha in known or sha in seen:
                stats["dup_or_known"] += 1
                continue
            seen.add(sha)
            ext = os.path.splitext(p)[1].lower()
            rows.append({
                "sha256": sha, "label": 0, "size": size, "family": "benign",
                "kind": "file", "locator": p,
                "bucket": "third_installer" if ext != ".exe" else "third_exe",
                "origin": "local_gap",
            })
            stats["new"] += 1
            if i % 1000 == 0:
                print(f"[hash] {i}/{len(paths)} new={stats['new']} {time.time()-t0:.0f}s", flush=True)
    rows.sort(key=lambda r: r["sha256"])
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin"]
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader(); w.writerows(rows)
    report = {
        "roots": args.roots, "candidates": len(paths), "new": len(rows),
        "buckets": dict(Counter(r["bucket"] for r in rows)),
        "stats": dict(stats), "seconds": round(time.time() - t0, 1),
        "out": str(out_path),
    }
    Path(args.report).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
