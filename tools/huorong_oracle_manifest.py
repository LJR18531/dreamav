"""对任意 manifest 的 PE 做 D:\\saomiao 火绒 oracle，结果写独立清单，不覆盖已有白/黑。"""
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


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--wait", type=float, default=60.0)
    args = ap.parse_args()
    src_rows = list(csv.DictReader(open(args.manifest, encoding="utf-8", errors="replace")))
    stage = STAGE_ROOT / f"manifest_{args.tag}"
    stage.mkdir(parents=True, exist_ok=True)
    WHITE_RAW.mkdir(parents=True, exist_ok=True)
    recs = []
    for r in src_rows:
        p = Path(r.get("locator") or "")
        if not p.is_file(): continue
        h = (r.get("sha256") or "").lower()
        if len(h) != 64: h = sha256(p)
        dst = stage / f"{h}{p.suffix.lower()}"
        try:
            if not dst.exists(): shutil.copy2(p, dst)
            recs.append({**r, "sha256": h, "stage": str(dst), "src": str(p)})
        except Exception:
            continue
    print(f"[copy] {len(recs)}", flush=True)
    started = time.time(); last = None
    while time.time() - started < args.wait:
        present = {r["sha256"] for r in recs if Path(r["stage"]).is_file()}
        if last is not None and present == last:
            time.sleep(3)
            if {r["sha256"] for r in recs if Path(r["stage"]).is_file()} == present:
                break
        last = present
        time.sleep(3)
    present = {r["sha256"] for r in recs if Path(r["stage"]).is_file()}
    wout = CORPUS / f"manifest_white_{args.tag}.csv"
    bout = CORPUS / f"manifest_black_{args.tag}.csv"
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin"]
    with wout.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader()
        for r in recs:
            if r["sha256"] not in present: continue
            ext = Path(r["src"]).suffix.lower(); dst = WHITE_RAW / f"{r['sha256']}{ext}"
            try:
                if not dst.exists(): shutil.copy2(r["stage"], dst)
            except Exception:
                continue
            w.writerow({"sha256": r["sha256"], "label": 0, "size": int(r.get("size") or dst.stat().st_size),
                        "family": "benign", "kind": "file", "locator": str(dst),
                        "bucket": "third_installer" if ext in (".msi", ".msix", ".appx") else (
                            "third_exe" if ext == ".exe" else "third_dll"),
                        "origin": f"huorong_program:{args.tag}"})
    with bout.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader()
        for r in recs:
            if r["sha256"] in present: continue
            ext = Path(r["src"]).suffix.lower()
            w.writerow({"sha256": r["sha256"], "label": 1, "size": int(r.get("size") or 0),
                        "family": "huorong_quarantine", "kind": "file", "locator": str(r["src"]),
                        "bucket": "third_installer" if ext in (".msi", ".msix", ".appx") else (
                            "third_exe" if ext == ".exe" else "third_dll"),
                        "origin": f"huorong_program_quarantine:{args.tag}"})
    report = {"manifest": args.manifest, "tag": args.tag, "files": len(recs),
              "white": len(recs) - len([r for r in recs if r["sha256"] not in present]),
              "black": len([r for r in recs if r["sha256"] not in present]),
              "white_out": str(wout), "black_out": str(bout), "stage": str(stage)}
    (ROOT / "data/reports" / f"oracle_{args.tag}.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
