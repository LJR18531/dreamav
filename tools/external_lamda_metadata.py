"""LAMDA（Android 概念漂移数据集）元数据分析：只读 metadata.csv.gz，不碰 APK。

LAMDA 的 APK 本体在 HuggingFace（本机不可达，且百万级 APK 体积不可行）；
但仓库里带 metadata.csv.gz（约 47MB），含全量样本的年份/家族/标签，可用于：
1) 真实的时间跨度与家族数；
2) 年际家族分布漂移（Jensen-Shannon 散度）；
3) 作为「Windows 上时间对比学习失效」的跨平台标签级对照。

用法：python tools/external_lamda_metadata.py --path D:\\datasets\\lamda\\metadata.csv.gz
产物：data/reports/external_lamda_metadata.json
"""
from __future__ import annotations

import argparse
import collections
import csv
import gzip
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def js_divergence(p: dict[str, float], q: dict[str, float]) -> float:
    keys = set(p) | set(q)
    m = {k: (p.get(k, 0.0) + q.get(k, 0.0)) / 2 for k in keys}

    def kl(a, b):
        total = 0.0
        for k in keys:
            av = a.get(k, 0.0)
            if av <= 0:
                continue
            bv = b.get(k, 1e-12)
            total += av * math.log2(av / bv)
        return total

    return 0.5 * kl(p, m) + 0.5 * kl(q, m)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", default=r"D:\datasets\lamda\metadata.csv.gz")
    ap.add_argument("--max-rows", type=int, default=0)
    args = ap.parse_args()
    path = Path(args.path)
    if not path.exists():
        print(f"[错误] 不存在: {path}")
        return 2

    opener = gzip.open if path.suffix == ".gz" else open
    rows = 0
    years: collections.Counter = collections.Counter()
    families: collections.Counter = collections.Counter()
    labels: collections.Counter = collections.Counter()
    by_year_family: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    columns: list[str] = []
    with opener(path, "rt", encoding="utf-8-sig", newline="", errors="replace") as fh:
        reader = csv.DictReader(fh)
        columns = list(reader.fieldnames or [])
        for row in reader:
            rows += 1
            if args.max_rows and rows > args.max_rows:
                break
            # 兼容不同列名
            year = str(row.get("year") or row.get("first_seen_year") or row.get("date") or "")[:4]
            fam = str(row.get("family") or row.get("malware_family") or "").strip()
            label = str(row.get("label") or row.get("class") or "").strip()
            years[year or "unknown"] += 1
            if fam:
                families[fam] += 1
                by_year_family[year or "unknown"][fam] += 1
            labels[label] += 1

    # 年际 JS 散度（相邻年份）
    year_keys = sorted(y for y in by_year_family if y.isdigit())
    js = []
    for a, b in zip(year_keys, year_keys[1:]):
        ca, cb = by_year_family[a], by_year_family[b]
        ta, tb = sum(ca.values()), sum(cb.values())
        if not ta or not tb:
            continue
        pa = {k: v / ta for k, v in ca.items()}
        pb = {k: v / tb for k, v in cb.items()}
        js.append({"from": a, "to": b, "js_divergence": round(js_divergence(pa, pb), 6),
                   "families_from": len(ca), "families_to": len(cb)})
    report = {
        "dataset": "LAMDA (Android, ICLR 2026) metadata only",
        "path": str(path), "columns": columns, "rows_scanned": rows,
        "years": dict(sorted(years.items())),
        "year_count": len([y for y in years if y.isdigit()]),
        "families": len(families), "top_families": families.most_common(20),
        "label_distribution_top20": labels.most_common(20),
        "family_js_by_year": js,
        "notes": "APK 本体在 HuggingFace（本机不可达/体积不可行），此处只做标签级时间漂移分析。",
    }
    out = ROOT / "data" / "reports" / "external_lamda_metadata.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=1)[:4000])
    print(f"[输出] {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
