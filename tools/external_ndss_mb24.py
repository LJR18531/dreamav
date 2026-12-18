"""NDSS 2025（Revisiting Concept Drift in Windows Malware Detection）MB-24 哈希清单解析。

重要事实：论文/仓库**不提供原始二进制**（版权原因），只提供按月的 SHA-256 + 家族 + 标签；
原始样本需从 MalwareBazaar / VirusShare 按哈希获取。本机这两个源此前均不可达，
所以这里做的是「把外部漂移集的哈希/家族/时间结构真实下载下来」，
并与 DreamAV 现有语料做哈希交集，作为外部验证的索引。

用法：
  python tools/external_ndss_mb24.py --dir D:\\datasets\\ndss_mb24
产物：
  data/corpus/external_ndss_mb24_hashes.csv   逐条哈希（sha256,month,family,label）
  data/reports/external_ndss_mb24.json        统计 + 与现有语料交集
"""
from __future__ import annotations

import argparse
import collections
import csv
import glob
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def corpus_hashes() -> set[str]:
    seen: set[str] = set()
    for path in (ROOT / "data" / "corpus").glob("manifest*.csv"):
        try:
            with path.open("r", encoding="utf-8-sig", newline="") as fh:
                for row in csv.DictReader(fh):
                    h = (row.get("sha256") or "").strip().lower()
                    if len(h) == 64:
                        seen.add(h)
        except OSError:
            continue
    return seen


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=r"D:\datasets\ndss_mb24")
    args = ap.parse_args()
    files = sorted(glob.glob(str(Path(args.dir) / "*_malware.csv")))
    if not files:
        print(f"[错误] {args.dir} 下没有 *_malware.csv")
        return 2

    rows: list[dict] = []
    per_month = collections.Counter()
    families = collections.Counter()
    labels = collections.Counter()
    for path in files:
        month = Path(path).name.split("_")[0]
        with open(path, "r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                sha = (row.get("malware SHA-256") or row.get("sha256") or "").strip().lower()
                if len(sha) != 64:
                    continue
                fam = (row.get("malware_family") or "").strip()
                label = (row.get("Label") or row.get("label") or "").strip()
                rows.append({"sha256": sha, "month": month, "family": fam, "label": label})
                per_month[month] += 1
                if fam:
                    families[fam] += 1
                labels[label] += 1

    unique = {r["sha256"] for r in rows}
    known = corpus_hashes()
    overlap = unique & known
    out_csv = ROOT / "data" / "corpus" / "external_ndss_mb24_hashes.csv"
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with out_csv.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["sha256", "month", "family", "label"])
        writer.writeheader()
        writer.writerows(rows)

    report = {
        "dataset": "NDSS 2025 extended / MB-24 hash lists",
        "source": "github.com/gloryer/malware-detection-concept-drift (Datasets/mb24)",
        "note": "仓库不提供原始二进制；原始样本需按 SHA-256 从 MalwareBazaar/VirusShare 获取。",
        "files": [Path(p).name for p in files],
        "rows": len(rows),
        "unique_sha256": len(unique),
        "per_month": dict(sorted(per_month.items())),
        "family_count": len(families),
        "top_families": families.most_common(30),
        "label_distribution": labels.most_common(20),
        "overlap_with_dreamav_corpus": len(overlap),
        "overlap_samples": sorted(overlap)[:20],
    }
    out_json = ROOT / "data" / "reports" / "external_ndss_mb24.json"
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=1))
    print(f"[输出] {out_csv}\n[输出] {out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
