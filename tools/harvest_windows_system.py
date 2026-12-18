"""把 Windows 自带系统二进制全部录入白库（不复制，只登记原路径）。

范围仅限系统目录：System32 / SysWOW64 / WinSxS / servicing / Microsoft.NET /
assembly。跳过 Temp/Logs/SoftwareDistribution/Prefetch/Installer 等非系统源。
先按 hash 去重，排除已知黑；记录签名状态用于审计。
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
OUT = CORPUS / "manifest_white_windows_system.csv"
REPORT = ROOT / "data" / "reports" / "windows_system_whites.json"
DEFAULT_ROOTS = [
    Path(r"C:\Windows\System32"),
    Path(r"C:\Windows\SysWOW64"),
    Path(r"C:\Windows\WinSxS"),
    Path(r"C:\Windows\servicing"),
    Path(r"C:\Windows\Microsoft.NET"),
    Path(r"C:\Windows\assembly"),
]
EXTS = {".exe", ".dll", ".sys", ".ocx", ".cpl"}
SKIP_PARTS = ("\\temp\\", "\\logs\\", "\\softwaredistribution\\", "\\prefetch\\",
              "\\installer\\", "\\winsxs\\temp\\", "\\driverstore\\temp\\")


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
    try:
        p = Path(path)
        with p.open("rb") as fh:
            if fh.read(2) != b"MZ": return None
        data = p.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        sig = verify_authenticode(data)
        status = str(getattr(sig, "status", ""))
        subject = str(getattr(sig, "signer_subject", "") or "")
        org = str(getattr(sig, "signer_org", "") or "")
        trusted = bool(publisher_match(subject) or publisher_match(f"O={org}"))
        return p, sha, len(data), status, trusted
    except Exception:
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--roots", nargs="+", default=[str(p) for p in DEFAULT_ROOTS])
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--report", default=str(REPORT))
    args = ap.parse_args()
    roots = [Path(x) for x in args.roots]
    black, white = known()
    print(f"[known] black={len(black)} white={len(white)}", flush=True)
    paths = []
    for root in roots:
        if not root.is_dir(): continue
        for dp, dn, fn in os.walk(root):
            low = (dp + "\\").lower()
            if any(part in low for part in SKIP_PARTS):
                dn[:] = []; continue
            for n in fn:
                if Path(n).suffix.lower() in EXTS:
                    paths.append(os.path.join(dp, n))
    # 优先 System32/SysWOW64；WinSxS 放最后，去重时保留更直观的路径
    paths.sort(key=lambda x: (0 if "\\winsxs\\" not in x.lower() else 1, x.lower()))
    print(f"[walk] {len(paths)}", flush=True)
    rows = []; seen = set(); stats = Counter(); t0 = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for i, res in enumerate(pool.map(work, paths), 1):
            if res is None:
                stats["not_pe"] += 1; continue
            p, sha, size, status, trusted = res
            if sha in black:
                stats["black_overlap"] += 1; continue
            if sha in white or sha in seen:
                stats["known_or_dup"] += 1; continue
            seen.add(sha)
            stats["total"] += 1
            stats["trusted_signed" if trusted else ("signed_unknown_publisher" if status == "ok" else "unsigned_or_bad")] += 1
            rows.append({"sha256": sha, "label": 0, "size": size, "family": "benign",
                         "kind": "file", "locator": str(p), "bucket": "system_dll",
                         "origin": f"windows_system_{'trusted' if trusted else ('signed' if status == 'ok' else 'unsigned')}"})
            if i % 5000 == 0:
                print(f"[scan] {i}/{len(paths)} new={len(rows)} {time.time()-t0:.0f}s", flush=True)
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin"]
    out_path = Path(args.out); out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader(); w.writerows(rows)
    report = {"roots": [str(r) for r in roots], "candidates": len(paths), "new": len(rows),
              "stats": dict(stats), "seconds": round(time.time() - t0, 1), "out": str(out_path)}
    report_path = Path(args.report); report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
