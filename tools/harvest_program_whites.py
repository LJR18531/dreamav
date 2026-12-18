"""从本机 D:\\Program Files / D:\\Programs 收集白文件。

只收不重复、PE/容器有效、且 Authenticode 有效+发布者在可信名单的文件；
未签名/非可信的只统计，不直接入库（可后续用 D:\\saomiao 火绒 oracle 分类）。
不执行任何文件。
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.scan.modern import verify_authenticode  # noqa: E402
from dreamav.scan.trusted_signers import publisher_match  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
OUT = CORPUS / "manifest_white_program.csv"
REPORT = ROOT / "data" / "reports" / "program_white_harvest.json"
DEFAULT_ROOTS = [Path(r"D:\Program Files"), Path(r"D:\Program Files (x86)"), Path(r"D:\Programs")]
EXTS = {".exe", ".dll", ".sys", ".msi", ".ocx", ".cpl"}
SKIP = ("\\windows\\", "\\winsxs\\", "\\$recycle.bin\\", "\\system volume information\\")


def known() -> tuple[set[str], set[str]]:
    black, white = set(), set()
    for p in CORPUS.glob("manifest*.csv"):
        try:
            with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
                for r in csv.DictReader(fh):
                    s = (r.get("sha256") or "").lower()
                    if len(s) != 64: continue
                    (black if str(r.get("label")) == "1" else white).add(s)
        except Exception:
            pass
    return black, white


def work(path: str):
    p = Path(path)
    try:
        with p.open("rb") as fh:
            head = fh.read(2)
        if head != b"MZ" and p.suffix.lower() not in (".msi", ".msix", ".appx"):
            return None
        data = p.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        return p, data, sha
    except Exception:
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--roots", nargs="+", default=[str(p) for p in DEFAULT_ROOTS])
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--rejected-out", default=str(CORPUS / "manifest_white_program_unsigned.csv"))
    ap.add_argument("--report", default=str(REPORT))
    args = ap.parse_args()
    roots = [Path(x) for x in args.roots]
    black, white = known()
    print(f"[known] black={len(black)} white={len(white)}", flush=True)
    paths = []
    for root in roots:
        if not root.is_dir(): continue
        for dp, dn, fn in os.walk(root):
            low = dp.lower()
            if any(x in low + "\\" for x in SKIP):
                dn[:] = []; continue
            for n in fn:
                if Path(n).suffix.lower() in EXTS:
                    paths.append(os.path.join(dp, n))
    print(f"[walk] {len(paths)}", flush=True)
    rows = []; rejected = []; seen = set(); stats = Counter(); t0 = __import__("time").time()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for i, res in enumerate(pool.map(work, paths), 1):
            if res is None:
                stats["not_pe"] += 1; continue
            p, data, sha = res
            if sha in black or sha in white or sha in seen:
                stats["known_or_dup"] += 1; continue
            seen.add(sha)
            try:
                sig = verify_authenticode(data)
            except Exception:
                sig = None
            if sig is None or str(getattr(sig, "status", "")) != "ok":
                stats["unsigned_or_bad"] += 1
                rejected.append({"sha256": sha, "locator": str(p), "size": len(data),
                                 "status": "unsigned_or_bad"})
                continue
            subject = str(getattr(sig, "signer_subject", "") or "")
            org = str(getattr(sig, "signer_org", "") or "")
            if not publisher_match(subject) and not publisher_match(f"O={org}"):
                stats["unknown_publisher"] += 1
                rejected.append({"sha256": sha, "locator": str(p), "size": len(data),
                                 "status": "unknown_publisher"})
                continue
            ext = p.suffix.lower()
            bucket = "third_installer" if ext in (".msi", ".msix", ".appx") else (
                "third_exe" if ext == ".exe" else "third_dll")
            rows.append({"sha256": sha, "label": 0, "size": len(data), "family": "benign",
                         "kind": "file", "locator": str(p), "bucket": bucket,
                         "origin": "program_signed"})
            stats["new_signed_white"] += 1
            if i % 2000 == 0:
                print(f"[scan] {i}/{len(paths)} new={len(rows)} {time.time()-t0:.0f}s", flush=True)
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin"]
    out_path = Path(args.out); out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader(); w.writerows(rows)
    rej_path = Path(args.rejected_out)
    rej_path.parent.mkdir(parents=True, exist_ok=True)
    with rej_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["sha256", "locator", "size", "status"])
        w.writeheader(); w.writerows(rejected)
    report = {"roots": [str(r) for r in roots], "files": len(paths), "new": len(rows),
              "rejected": len(rejected), "rejected_manifest": str(rej_path),
              "buckets": dict(Counter(r["bucket"] for r in rows)), "stats": dict(stats),
              "seconds": round(time.time() - t0, 1), "out": str(out_path)}
    report_path = Path(args.report); report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
