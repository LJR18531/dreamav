"""审计本机 YARA 规则在良性/恶意样本上的命中，输出每规则 FP/检出。"""
from __future__ import annotations

import csv
import json
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.config import EXTERNAL_RULE_DIRS, RULES_DIR  # noqa: E402
from dreamav.rules.yara_engine import YaraEngine  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
OUT = ROOT / "data" / "reports" / "yara_rule_audit.json"
CSV = ROOT / "data" / "reports" / "yara_rule_audit.csv"
SEED = 20261128
MAX_BYTES = 64 * 1024 * 1024


def read(name):
    with (CORPUS / name).open("r", newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def main() -> int:
    n_white = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    n_black = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
    rng = random.Random(SEED)
    rows = read("manifest_v5_attention.csv")
    white = [r for r in rows if int(r["label"]) == 0 and r["split"] == "train_pool"]
    black = [r for r in rows if int(r["label"]) == 1 and r["split"] == "fixed_test"]
    rng.shuffle(white); rng.shuffle(black)
    samples = [(r, 0) for r in white[:n_white]] + [(r, 1) for r in black[:n_black]]
    engine = YaraEngine(EXTERNAL_RULE_DIRS, enabled=True)
    engine.load()
    print("rules", engine.rule_count, "errors", len(engine.load_errors), flush=True)
    stats: dict[str, Counter] = defaultdict(Counter)
    t0 = time.time()
    scanned = 0
    for i, (r, label) in enumerate(samples, 1):
        p = Path(r.get("locator") or r.get("path") or "")
        try:
            if not p.is_file() or p.stat().st_size > MAX_BYTES:
                continue
            hits = engine.scan_file(p, timeout=20)
        except Exception:
            continue
        scanned += 1
        # 一条样本只记规则一次
        for name in {h.rule for h in hits}:
            stats[name]["benign" if label == 0 else "malicious"] += 1
        if i % 1000 == 0:
            print(f"[scan] {i}/{len(samples)} {time.time()-t0:.0f}s", flush=True)
    out = []
    for rule, c in sorted(stats.items()):
        b, m = c["benign"], c["malicious"]
        out.append({"rule": rule, "benign": b, "malicious": m,
                    "precision": round(m / max(1, b + m), 4),
                    "benign_rate": round(b / max(1, scanned), 4)})
    out.sort(key=lambda x: (x["benign"], -x["malicious"]), reverse=True)
    OUT.write_text(json.dumps({"samples": scanned, "white": n_white, "black": n_black,
                               "rules": out, "seconds": round(time.time()-t0, 1)},
                              indent=2, ensure_ascii=False), encoding="utf-8")
    with CSV.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["rule", "benign", "malicious", "precision", "benign_rate"])
        w.writeheader(); w.writerows(out)
    print(json.dumps({"samples": scanned, "top_fp": out[:15], "seconds": round(time.time()-t0, 1)},
                     ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
