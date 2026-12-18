"""从“1 黑 + 多白”的恶意安装器内层提取恶意文件，补入黑库。

只收高置信恶意：已知黑哈希，或当前引擎（tree/yara/modern）判 malicious；
可信签名的内层文件不放入黑库；未签名但引擎判 clean 的保持 ambiguous，不硬塞。
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.packers.installer import unpack_installer_report  # noqa: E402
from dreamav.scan.engine import ScanEngine  # noqa: E402
from dreamav.scan.modern import verify_authenticode  # noqa: E402
from dreamav.scan.trusted_signers import publisher_match  # noqa: E402

CORPUS = ROOT / "data/corpus"
RAW = ROOT / "data" / "raw" / "black_bundle_inner"
OUT = CORPUS / "manifest_black_bundle_inner.csv"
REPORT = ROOT / "data" / "reports" / "bundle_black_extract.json"
AUDIT = ROOT / "data" / "reports" / "black_installer_audit.json"
PE_EXT = {".exe", ".dll", ".sys", ".ocx", ".cpl"}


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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()
    RAW.mkdir(parents=True, exist_ok=True)
    known_black, known_white = known()
    print(f"[known] black={len(known_black)} white={len(known_white)}", flush=True)
    audit = json.loads(AUDIT.read_text(encoding="utf-8"))
    rows = audit.get("rows", [])
    if args.limit: rows = rows[: args.limit]
    engine = ScanEngine(engines=["tree", "yara", "hashes", "modern"])
    out: list[dict] = []; seen: set[str] = set(); stats = Counter(); t0 = time.time()
    for i, r in enumerate(rows, 1):
        p = Path(r.get("locator") or "")
        if not p.is_file():
            stats["missing"] += 1; continue
        try:
            rep = unpack_installer_report(p, max_entries=300, max_total_bytes=512 * 1024 * 1024,
                                          timeout=60, allow_msiexec=False)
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
            if sha in seen or sha in known_white:
                continue
            if sha in known_black:
                high = True
            else:
                try:
                    sig = verify_authenticode(e.data)
                    if getattr(sig, "status", "") == "ok" and (
                        publisher_match(str(getattr(sig, "signer_subject", "") or ""))
                        or publisher_match(f"O={getattr(sig, 'signer_org', '')}")
                    ):
                        stats["trusted_signed"] += 1
                        continue
                except Exception:
                    pass
                try:
                    res = engine.scan_bytes(e.data, label=e.inner_path)
                    high = res.verdict.value == "malicious"
                except Exception:
                    high = False
            if not high:
                stats["not_high_confidence"] += 1
                continue
            keep = RAW / f"{sha}{suffix}"
            keep.write_bytes(e.data)
            seen.add(sha)
            out.append({"sha256": sha, "label": 1, "size": len(e.data),
                        "family": r.get("family") or "bundle-inner", "kind": "file",
                        "locator": str(keep), "bucket": "third_exe" if suffix == ".exe" else "third_dll",
                        "origin": "bundle-inner"})
            stats["new_black"] += 1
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
