"""对候选文件做完整引擎扫描，输出 JSONL。"""
from __future__ import annotations

import json
import multiprocessing as mp
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IN = ROOT / "data/reports/candidates_2026.json"
OUT = ROOT / "data/reports/full_scan_2026.jsonl"
_ENGINE = None


def _init() -> None:
    global _ENGINE
    sys.path.insert(0, str(ROOT))
    from dreamav.scan.engine import ScanEngine
    _ENGINE = ScanEngine()


def _scan(row: dict) -> dict:
    p = Path(row["path"]); t0 = time.perf_counter()
    try:
        if p.stat().st_size > 64 * 1024 * 1024:
            return {**row, "verdict": "skipped", "score": None, "error": "size>64MB",
                    "seconds": round(time.perf_counter() - t0, 3)}
        r = _ENGINE.scan_file(p)
        return {**row, "verdict": r.verdict.value, "score": r.score, "error": r.error,
                "seconds": round(time.perf_counter() - t0, 3)}
    except Exception as exc:  # noqa: BLE001
        return {**row, "verdict": "error", "score": None, "error": str(exc),
                "seconds": round(time.perf_counter() - t0, 3)}


def main() -> int:
    rows = json.loads(IN.read_text(encoding="utf-8"))
    done = set()
    if OUT.exists():
        for line in OUT.open(encoding="utf-8", errors="replace"):
            try: done.add(json.loads(line)["sha256"])
            except Exception: pass
    work = [r for r in rows if r["sha256"] not in done]
    print(f"total={len(rows)} done={len(done)} work={len(work)}", flush=True)
    if not work: return 0
    ctx = mp.get_context("spawn"); t0 = time.time(); n = 0
    with OUT.open("a", encoding="utf-8") as out, ctx.Pool(processes=8, initializer=_init,
                                                         maxtasksperchild=40) as pool:
        for res in pool.imap_unordered(_scan, work, chunksize=8):
            out.write(json.dumps(res, ensure_ascii=False) + "\n"); out.flush(); n += 1
            if n % 200 == 0: print(f"scanned={n}/{len(work)} sec={round(time.time()-t0)}", flush=True)
    print(f"finished={n} seconds={round(time.time()-t0)}", flush=True); return 0


if __name__ == "__main__":
    raise SystemExit(main())
