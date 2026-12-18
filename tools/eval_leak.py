"""过拟合审计的泄漏侧：干净样本与训练集到底有多"像"。

不扫描引擎，只做两件事：
1) 精确重叠：sha256 层面（已在上游统计）；
2) 近重复：把样本过生产特征集，投影到 kNN 索引空间，看 top-1 相似度。
   top-1 相似度 >= 0.98 基本等于"训练集里有个几乎一样的样本"，检出不能算泛化。
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import Sample, load_manifest, read_sample  # noqa: E402
from dreamav.features.pe_features import PEFeatureExtractor  # noqa: E402
from dreamav.scan.neighbors import load_index  # noqa: E402


def analyze(manifest: str, tag: str, limit: int | None = None) -> dict:
    samples = load_manifest(ROOT / "data" / "corpus" / manifest)
    if limit:
        samples = samples[:limit]
    index = load_index()
    extractor = PEFeatureExtractor()
    rows = []
    for i, s in enumerate(samples):
        try:
            data = read_sample(s, max_bytes=64 * 1024 * 1024)
        except Exception as exc:
            rows.append({"sha256": s.sha256, "label": s.label, "family": s.family,
                         "error": f"{type(exc).__name__}: {exc}"})
            continue
        res = extractor.extract(data)
        item = {
            "sha256": s.sha256, "label": s.label, "family": s.family,
            "size": len(data), "valid_pe": bool(res.factors.get("valid_pe")),
        }
        if res.factors.get("valid_pe"):
            ev = index.query(res.vector, k=5)
            item.update({
                "top_similarity": round(float(ev.top_similarity), 4),
                "neighbor_families": list(ev.neighbor_families),
                "mal_ratio": round(float(ev.mal_ratio), 3),
                "family_match": bool(ev.neighbor_families) and ev.neighbor_families[0] == s.family,
            })
        rows.append(item)
        if (i + 1) % 500 == 0:
            print(f"  {i+1}/{len(samples)}", flush=True)

    pe = [r for r in rows if r.get("valid_pe")]
    summary = {
        "manifest": manifest,
        "tag": tag,
        "total": len(rows),
        "pe": len(pe),
        "non_pe": len(rows) - len(pe),
        "errors": sum(1 for r in rows if "error" in r),
        "near_duplicate_098": sum(1 for r in pe if r.get("top_similarity", 0) >= 0.98),
        "near_duplicate_095": sum(1 for r in pe if r.get("top_similarity", 0) >= 0.95),
        "near_duplicate_090": sum(1 for r in pe if r.get("top_similarity", 0) >= 0.90),
        "family_match_top1": sum(1 for r in pe if r.get("family_match")),
        "top1_similarity_median": (
            sorted(r["top_similarity"] for r in pe)[len(pe) // 2] if pe else None
        ),
    }
    return {"summary": summary, "rows": rows}


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data" / "reports" / "overfit_leak.json"))
    ap.add_argument("--max-benign", type=int, default=3000,
                    help="良性抽样条数（0 = 全量）")
    ap.add_argument("--only", choices=["both", "mal", "benign"], default="both")
    args = ap.parse_args()

    out = {}
    if args.only in ("both", "mal"):
        print("[unseen malicious] 72 条（训练集完全没见过）", flush=True)
        out["unseen_mal"] = analyze("manifest_unseen_mal.csv", "unseen_mal")
    if args.only in ("both", "benign"):
        lim = args.max_benign if args.max_benign > 0 else None
        print(f"[unseen benign] 13,397 条中抽取 {lim or '全部'} 条查近重复", flush=True)
        out["unseen_benign_sample"] = analyze(
            "manifest_unseen_benign.csv", "unseen_benign", limit=lim)

    Path(args.out).write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    for key in ("unseen_mal", "unseen_benign_sample"):
        s = out[key]["summary"]
        print(json.dumps({k: s[k] for k in (
            "tag", "total", "pe", "non_pe", "errors", "near_duplicate_098",
            "near_duplicate_095", "near_duplicate_090", "family_match_top1",
            "top1_similarity_median")}, ensure_ascii=False), flush=True)
    print(f"JSON -> {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
