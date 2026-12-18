"""临时：统计 v30 可补充的黑/白候选与重叠，不写数据。"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def load_sha(path: Path, key: str = "sha256") -> set[str]:
    out = set()
    if not path.exists():
        return out
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            s = (row.get(key) or "").strip().lower()
            if s:
                out.add(s)
    return out


def npz_shas(path: Path) -> set[str]:
    if not path.exists():
        return set()
    z = np.load(path, allow_pickle=False)
    if "sha" in z.files:
        out = {str(s).lower() for s in z["sha"]}
    elif "__shas__" in z.files:
        out = {str(s).lower() for s in z["__shas__"]}
    else:
        out = {str(k).lower() for k in z.files if not k.startswith("__")}
    z.close()
    return out


def main() -> None:
    v29_cache = npz_shas(ROOT / "data/cache/seq_attn_v29_clean/features.npz")
    live = load_sha(ROOT / "data/corpus/manifest_live_heldout.csv")
    oct_ = load_sha(ROOT / "data/corpus/manifest_live_oct_heldout.csv")
    eval_shas = live | oct_
    print("v29 cache", len(v29_cache), "eval", len(eval_shas))

    sources = [
        ("mb_w30", ROOT / "data/corpus/manifest_mb_w30.csv"),
        ("incoming_mal", ROOT / "data/corpus/manifest_incoming_mal.csv"),
        ("bazaar_win", ROOT / "data/corpus/manifest_bazaar_windows_pe.csv"),
        ("mal2024", ROOT / "data/corpus/manifest_malware_2024_12_new.csv"),
        ("mb_daily", ROOT / "data/corpus/manifest_mb_daily_all.csv"),
    ]
    for name, path in sources:
        rows = list(csv.DictReader(path.open("r", newline="", encoding="utf-8", errors="replace"))) if path.exists() else []
        shas = [(r.get("sha256") or "").lower() for r in rows]
        print(
            f"{name}: rows={len(rows)} unique={len(set(shas))} "
            f"in_v29={len(set(shas)&v29_cache)} leak_eval={len(set(shas)&eval_shas)} "
            f"fresh={len(set(shas)-v29_cache-eval_shas)}"
        )
        months = Counter((r.get("first_seen") or "?")[:7] for r in rows)
        print("  months", sorted(months.items(), reverse=True)[:8])

    # 白候选
    wc = list(csv.DictReader((ROOT / "data/corpus/white_composition.csv").open("r", newline="", encoding="utf-8", errors="replace")))
    wc_shas = {(r.get("sha256") or "").lower() for r in wc}
    print("white composition", len(wc), "unique", len(wc_shas), "in_v29", len(wc_shas & v29_cache))
    buckets = Counter(r.get("bucket") for r in wc)
    print(" buckets", buckets)
    # 未进 v29 的第三方 EXE/DLL/installer
    reserve = [r for r in wc if r.get("bucket") in ("third_exe", "third_dll", "third_installer") and (r.get("sha256") or "").lower() not in v29_cache]
    print("reserve third", len(reserve), Counter(r.get("bucket") for r in reserve))
    # 是否被 v27 训练/测试用过
    used_white = load_sha(ROOT / "data/corpus/manifest_white_v27_train.csv") | load_sha(ROOT / "data/corpus/manifest_white_v27_test.csv")
    print("reserve not in v27 white", sum(1 for r in reserve if (r.get("sha256") or "").lower() not in used_white))


if __name__ == "__main__":
    main()
