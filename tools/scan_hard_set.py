"""扫描 exe/Malware.2024.12 新黑样本，找出「引擎扫不出」的硬样本（主动学习集）。

策略（用户 2026-11-22 指定）：能扫出的毒不进训练集；只把漏报/未定恶意样本
（verdict != malicious）作为新增黑训练样本。
输出：
  data/reports/malware_2024_12_scan.csv   逐样本引擎判定
  data/corpus/manifest_hard_misses_2024_12.csv  漏报集（训练用）
"""
from __future__ import annotations

import csv
import json
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

MANIFEST = ROOT / "data" / "corpus" / "manifest_malware_2024_12_new.csv"
OUT_CSV = ROOT / "data" / "reports" / "malware_2024_12_scan.csv"
MISS_CSV = ROOT / "data" / "corpus" / "manifest_hard_misses_2024_12.csv"
SUMMARY = ROOT / "data" / "reports" / "malware_2024_12_scan_summary.json"
CONFIG = ROOT / "packaging" / "config.highrecall.json"

_ENGINE = None


def _init() -> None:
    global _ENGINE
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    _ENGINE = ScanEngine(load_config(CONFIG))


def _scan(job: dict) -> dict:
    try:
        r = _ENGINE.scan_file(job["locator"])
        eng = getattr(r, "engines", {}) or {}
        return {
            "sha256": job["sha256"], "family": job["family"], "size": job["size"],
            "verdict": str(getattr(r, "verdict", "error").value if hasattr(getattr(r, "verdict", ""), "value") else getattr(r, "verdict", "error")),
            "score": float(getattr(r, "score", 0.0) or 0.0),
            "detection": str(getattr(r, "detection", "") or ""),
            "tree": eng.get("tree"), "cnn": eng.get("cnn"), "knn": eng.get("knn"),
            "modern": eng.get("modern"), "openset": eng.get("openset"),
            "yara": eng.get("yara"), "installer_inner": eng.get("installer_inner"),
            "error": str(getattr(r, "error", "") or ""),
        }
    except Exception as exc:  # noqa: BLE001
        return {"sha256": job["sha256"], "family": job["family"], "size": job["size"],
                "verdict": "error", "score": 0.0, "detection": "",
                "error": f"{type(exc).__name__}: {exc}"}


def main() -> int:
    rows = list(csv.DictReader(open(MANIFEST, encoding="utf-8")))
    print(f"samples {len(rows)}", flush=True)
    from concurrent.futures import ProcessPoolExecutor, as_completed

    t0 = time.time()
    results: list[dict] = []
    with ProcessPoolExecutor(max_workers=6, initializer=_init) as pool:
        futures = [pool.submit(_scan, r) for r in rows]
        for done, fut in enumerate(as_completed(futures), 1):
            results.append(fut.result())
            if done % 2000 == 0:
                print(f"  {done}/{len(rows)} {time.time()-t0:.0f}s", flush=True)
    fields = ["sha256", "family", "size", "verdict", "score", "detection",
              "tree", "cnn", "knn", "modern", "openset", "yara", "installer_inner", "error"]
    with OUT_CSV.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader(); w.writerows(results)

    misses = [r for r in results if r["verdict"] != "malicious"]
    by_fam: dict[str, dict] = {}
    for r in results:
        base = r["family"].split(".")[0]
        d = by_fam.setdefault(base, {"n": 0, "malicious": 0})
        d["n"] += 1
        d["malicious"] += 1 if r["verdict"] == "malicious" else 0
    with MISS_CSV.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["sha256", "label", "size", "family", "kind", "locator"])
        w.writeheader()
        loc = {r["sha256"]: r["locator"] for r in rows}
        for r in misses:
            w.writerow({"sha256": r["sha256"], "label": 1, "size": r["size"],
                        "family": r["family"], "kind": "file", "locator": loc[r["sha256"]]})
    summary = {
        "total": len(results),
        "verdicts": dict(Counter(r["verdict"] for r in results)),
        "misses": len(misses),
        "detection_rate": round(1 - len(misses) / max(1, len(results)), 6),
        "by_family": dict(sorted(by_fam.items(), key=lambda kv: -kv[1]["n"])[:30]),
        "seconds": round(time.time() - t0, 1),
        "scan_csv": str(OUT_CSV), "miss_csv": str(MISS_CSV),
    }
    SUMMARY.write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
