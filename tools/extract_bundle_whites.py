"""从“1 黑 + 多白”的恶意安装器外壳里抽出可信白文件，加入白样本库。

只做静态解包，不执行安装器；只收有可信 Authenticode 发布者的内层 PE/DLL，
避免把恶意载荷误收进白库。额外命中已有白名单哈希的也会去重。

用法：
  .venv\\Scripts\\python.exe tools/extract_bundle_whites.py --limit 500
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.packers.installer import unpack_installer_report  # noqa: E402
from dreamav.scan.modern import verify_authenticode  # noqa: E402
from dreamav.scan.trusted_signers import publisher_match  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
RAW = ROOT / "data" / "raw" / "bundle_whites"
OUT = CORPUS / "manifest_white_bundle_inner.csv"
REPORT = ROOT / "data" / "reports" / "bundle_white_extract.json"
AUDIT = ROOT / "data" / "reports" / "black_installer_audit.json"
PE_EXT = {".exe", ".dll", ".sys", ".ocx", ".cpl"}


def known_shas() -> set[str]:
    out = set()
    for p in CORPUS.glob("manifest*.csv"):
        try:
            with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
                for r in csv.DictReader(fh):
                    s = (r.get("sha256") or "").strip().lower()
                    if s: out.add(s)
        except Exception:
            pass
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=500)
    args = ap.parse_args()
    RAW.mkdir(parents=True, exist_ok=True)
    known = known_shas()
    audit = json.loads(AUDIT.read_text(encoding="utf-8"))
    rows = audit.get("rows", [])
    if args.limit:
        rows = rows[: args.limit]
    print(f"[input] installer bundles {len(rows)} known={len(known)}", flush=True)
    out: list[dict] = []; seen: set[str] = set(); stats = Counter(); t0 = time.time()
    for i, r in enumerate(rows, 1):
        p = Path(r.get("locator") or "")
        if not p.is_file():
            stats["missing"] += 1; continue
        try:
            rep = unpack_installer_report(
                p, max_entries=300, max_total_bytes=512 * 1024 * 1024,
                timeout=60, allow_msiexec=False,
            )
        except Exception:
            stats["unpack_error"] += 1; continue
        if rep.failed:
            stats["unpack_failed"] += 1; continue
        stats["installer_ok"] += 1
        for e in rep.entries:
            suffix = Path(e.inner_path).suffix.lower()
            if suffix not in PE_EXT or len(e.data) < 1024 or len(e.data) > 96 * 1024 * 1024:
                continue
            if not e.data.startswith(b"MZ"):
                continue
            sha = e.sha256.lower()
            if sha in seen or sha in known:
                stats["known_or_dup"] += 1; continue
            try:
                sig = verify_authenticode(e.data)
            except Exception:
                sig = None
            if sig is None or str(getattr(sig, "status", "")) != "ok":
                stats["unsigned_or_bad_sig"] += 1; continue
            subject = str(getattr(sig, "signer_subject", "") or "")
            org = str(getattr(sig, "signer_org", "") or "")
            if not publisher_match(subject) and not publisher_match(f"O={org}"):
                stats["unknown_publisher"] += 1; continue
            keep = RAW / f"{sha}{suffix}"
            keep.write_bytes(e.data)
            seen.add(sha)
            out.append({"sha256": sha, "label": 0, "size": len(e.data), "family": "benign",
                        "kind": "file", "locator": str(keep),
                        "bucket": "third_exe" if suffix == ".exe" else "third_dll",
                        "origin": f"bundle:{r.get('family','')}"})
            stats["new_white"] += 1
        if i % 25 == 0:
            print(f"[{i}/{len(rows)}] new={len(out)} {time.time()-t0:.0f}s", flush=True)
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin"]
    with OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader(); w.writerows(out)
    report = {"input": len(rows), "new": len(out), "buckets": dict(Counter(r["bucket"] for r in out)),
              "stats": dict(stats), "seconds": round(time.time() - t0, 1), "out": str(OUT)}
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
