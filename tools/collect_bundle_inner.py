"""把恶意安装器内层 PE/DLL 收集到 D:\\saomiao，交给火绒实时查杀 oracle。

不执行样本；只解包/复制。收集完用 huorong_oracle.py --src <staging> 运行。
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

AUDIT = ROOT / "data/reports/black_installer_audit.json"
STAGE = Path(r"D:\saomiao\inner_20261204")
REPORT = ROOT / "data/reports/bundle_inner_stage.json"
PE_EXT = {".exe", ".dll", ".sys", ".ocx", ".cpl"}


def known() -> set[str]:
    out = set()
    for p in (ROOT / "data/corpus").glob("manifest*.csv"):
        try:
            with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
                for r in csv.DictReader(fh):
                    s = (r.get("sha256") or "").lower()
                    if len(s) == 64: out.add(s)
        except Exception:
            pass
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()
    STAGE.mkdir(parents=True, exist_ok=True)
    rows = json.loads(AUDIT.read_text(encoding="utf-8")).get("rows", [])
    if args.limit: rows = rows[: args.limit]
    seen_known = known(); seen = set(); mapping = []; stats = Counter(); t0 = time.time()
    for i, r in enumerate(rows, 1):
        p = Path(r.get("locator") or "")
        if not p.is_file(): stats["missing"] += 1; continue
        try:
            rep = unpack_installer_report(p, max_entries=300, max_total_bytes=512 * 1024 * 1024,
                                          timeout=60, allow_msiexec=False)
        except Exception:
            stats["unpack_error"] += 1; continue
        if rep.failed: stats["unpack_failed"] += 1; continue
        stats["installer_ok"] += 1
        for e in rep.entries:
            suffix = Path(e.inner_path).suffix.lower()
            if suffix not in PE_EXT or len(e.data) < 1024 or len(e.data) > 96 * 1024 * 1024:
                continue
            if not e.data.startswith(b"MZ"): continue
            sha = hashlib.sha256(e.data).hexdigest().lower()
            if sha in seen_known or sha in seen: continue
            dst = STAGE / f"{sha}{suffix}"
            if not dst.exists(): dst.write_bytes(e.data)
            seen.add(sha)
            mapping.append({"sha256": sha, "size": len(e.data), "locator": str(dst),
                            "parent_family": r.get("family") or "", "inner_path": e.inner_path})
            stats["staged"] += 1
        if i % 25 == 0:
            print(f"[{i}/{len(rows)}] staged={len(mapping)} {time.time()-t0:.0f}s", flush=True)
    report = {"installers": len(rows), "staged": len(mapping), "stats": dict(stats),
              "stage": str(STAGE), "elapsed": round(time.time() - t0, 1), "rows": mapping}
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("installers", "staged", "stats", "stage")}, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
