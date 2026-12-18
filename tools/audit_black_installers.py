"""审计黑样本里的安装器/PyInstaller/PyArmor 外壳：这类“1 黑 + 多白”包
不能把整个外壳当普通恶意 PE 训练，否则模型会学成“安装器结构=恶意”。"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def probe(job):
    sha, loc, size, family = job
    p = Path(loc)
    try:
        if not p.is_file() or p.stat().st_size > 96 * 1024 * 1024:
            return None
        from dreamav.packers.installer import detect_installer
        d = detect_installer(p.read_bytes())
        if d is None:
            return None
        key = getattr(d, "key", None) or str(d)
        return {"sha256": sha, "locator": str(p), "size": size, "family": family, "format": key}
    except Exception:
        return None


def main() -> int:
    rows = [r for r in csv.DictReader(open(ROOT / "data/corpus/manifest_v5_attention.csv",
                                           encoding="utf-8", errors="replace")) if r.get("label") == "1"]
    jobs = [(r["sha256"].lower(), r["locator"], int(r.get("size") or 0), r.get("family") or "")
            for r in rows if r.get("locator") and Path(r["locator"]).is_file()]
    print(f"[audit] {len(jobs)} black", flush=True)
    out = []
    with ProcessPoolExecutor(max_workers=8) as pool:
        for i, r in enumerate(pool.map(probe, jobs, chunksize=64), 1):
            if r:
                out.append(r)
            if i % 5000 == 0:
                print(f"[audit] {i}/{len(jobs)} hits={len(out)}", flush=True)
    report = {
        "black": len(jobs), "installer_like": len(out),
        "formats": dict(Counter(r["format"] for r in out)),
        "families": dict(Counter(r["family"] for r in out).most_common(30)),
        "rows": out,
    }
    p = ROOT / "data/reports/black_installer_audit.json"
    p.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("black", "installer_like", "formats")}, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
