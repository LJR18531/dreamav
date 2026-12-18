"""从 Expiro 感染样本中提取入口桩/尾部病毒片段，供黑库和后续特征使用。

不执行样本。只做静态 PE 读取；提取的是病毒入口桩/尾部 payload 片段，
不声称已经还原完整加密病毒体。
"""
from __future__ import annotations

import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pefile  # noqa: E402

BLACK = ROOT / "data/corpus/manifest_black_expiro_20261205.csv"
RAW = ROOT / "data/raw/expiro_virus"
REPORT = ROOT / "data/reports/expiro_virus_extract.json"
OUT = ROOT / "data/corpus/manifest_black_expiro_stubs.csv"


def main() -> int:
    RAW.mkdir(parents=True, exist_ok=True)
    rows = list(csv.DictReader(BLACK.open(encoding="utf-8")))
    out = []; seen_tail = set(); seen_entry = set(); meta = []
    for r in rows:
        p = Path(r.get("locator") or "")
        if not p.is_file(): continue
        data = p.read_bytes()
        tail = data[-512:]
        th = hashlib.sha256(tail).hexdigest()
        if th not in seen_tail:
            seen_tail.add(th); (RAW / f"tail_{th}.bin").write_bytes(tail)
            out.append({"sha256": th, "label": 1, "size": len(tail), "family": "Expiro",
                        "kind": "fragment", "locator": str(RAW / f"tail_{th}.bin"),
                        "bucket": "black", "origin": "expiro_tail512"})
        info = {"file": p.name, "sha256": r["sha256"], "size": len(data), "tail512": th,
                "entry_call": None, "entry_jmp": None}
        try:
            pe = pefile.PE(str(p), fast_load=True)
            ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            raw = pe.get_offset_from_rva(ep)
            d = data[raw:raw+10]
            if d[0] == 0xE8:
                call = struct.unpack_from("<i", d, 1)[0]
                jmp = struct.unpack_from("<i", d, 6)[0]
                ct = (ep + 5 + call) & 0xFFFFFFFF
                jt = (ep + 10 + jmp) & 0xFFFFFFFF
                info["entry_call"] = hex(ct); info["entry_jmp"] = hex(jt)
                try:
                    off = pe.get_offset_from_rva(ct)
                    region = data[off:off+2048]
                    rh = hashlib.sha256(region).hexdigest()
                    if rh not in seen_entry:
                        seen_entry.add(rh); (RAW / f"entry_{rh}.bin").write_bytes(region)
                        out.append({"sha256": rh, "label": 1, "size": len(region),
                                    "family": "Expiro", "kind": "fragment",
                                    "locator": str(RAW / f"entry_{rh}.bin"),
                                    "bucket": "black", "origin": "expiro_entry"})
                except Exception:
                    pass
            pe.close()
        except Exception:
            pass
        meta.append(info)
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin"]
    with OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader(); w.writerows(out)
    report = {"samples": len(rows), "fragments": len(out),
              "unique_tails": len(seen_tail), "unique_entries": len(seen_entry),
              "meta": meta, "out": str(OUT)}
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("samples", "fragments", "unique_tails", "unique_entries")}, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
