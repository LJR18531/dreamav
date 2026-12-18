"""在 MalwareBazaar 新采集样本上评估生产引擎（整引擎路径）。

与 tools/eval_engine_aux.py 用同一套选项：主树 + aux 辅助树(max) + CNN 融合，
aux 默认生产档 tree_v20_hdr@0.85。样本按 first_seen 月份分组输出检出率，
并按 MB signature（家族）给出分家族检出，便于定位「新东西」漏在哪。

用法：
  python tools/eval_mb_fresh.py --manifest data/corpus/manifest_mb_v23.csv \
      --tag mb2026_11 --processes 10
  # 只评 2026-11 之后首次出现的样本（真正的 post-training 新鲜集）：
  python tools/eval_mb_fresh.py --since 2026-11-01 --tag mb2026_11_fresh
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.scan.parallel import scan_files_parallel  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"


def read_manifest_meta(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            if not row.get("sha256"):
                continue
            rows.append({k: (v or "") for k, v in row.items()})
    return rows


def pct(a: int, b: int) -> float:
    return round(a / max(1, b) * 100, 2)


def summarize_group(rs: list) -> dict:
    c = Counter(r.verdict.value for r in rs)
    hard, susp = c["malicious"], c["suspicious"]
    return {
        "total": len(rs), "malicious": hard, "suspicious": susp,
        "clean": c["clean"], "error": c["error"],
        "detected": hard + susp, "detect_pct": pct(hard + susp, len(rs)),
        "pure_pct": pct(hard, len(rs)),
        "scores_p50": round(sorted(r.score for r in rs)[len(rs) // 2], 4) if rs else 0.0,
        "scores_mean": round(sum(r.score for r in rs) / max(1, len(rs)), 4),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=str(CORPUS / "manifest_mb_v23.csv"))
    ap.add_argument("--tag", default="mb_v23")
    ap.add_argument("--since", default="", help="只评 first_seen >= 该日期的样本（YYYY-MM-DD）")
    ap.add_argument("--until", default="")
    ap.add_argument("--processes", type=int, default=10)
    ap.add_argument("--aux", default="tree_v20_hdr")
    ap.add_argument("--threshold", type=float, default=0.85)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--out", default="")
    # A/B：强制不复用生产短路 / 打开视觉分支
    ap.add_argument("--cnn-skip-below", type=float, default=None,
                    help="覆盖 fusion.cnn_skip_below_tree；0 表示永不因树分跳过 CNN")
    ap.add_argument("--vision-weight", type=float, default=None,
                    help="打开视觉分支并设置融合权重（默认生产为 0）")
    ap.add_argument("--vision-dir", default="",
                    help="视觉模型目录（相对 data/models），如 vision_v21")
    ap.add_argument("--tree-model", default="")
    ap.add_argument("--tree-meta", default="")
    args = ap.parse_args()

    aux_name = args.aux if args.aux.endswith(".txt") else f"{args.aux}.txt"
    aux_meta = f"{Path(aux_name).stem}.meta.json"
    if not (MODELS / aux_name).exists():
        raise SystemExit(f"找不到辅助树模型: {MODELS / aux_name}")

    meta = read_manifest_meta(Path(args.manifest))
    if args.since:
        meta = [m for m in meta if m.get("first_seen", "") >= args.since]
    if args.until:
        meta = [m for m in meta if m.get("first_seen", "") < args.until]
    if not meta:
        raise SystemExit("没有符合条件的样本")
    if args.limit:
        meta.sort(key=lambda m: m.get("first_seen", ""), reverse=True)
        meta = meta[: args.limit]
    by_sha = {m["sha256"]: m for m in meta}
    files = [m["locator"] for m in meta if Path(m["locator"]).exists()]
    missing = len(meta) - len(files)
    print(f"[集合] {len(meta)} 条（文件存在 {len(files)}，缺失 {missing}）", flush=True)
    print(f"[模型] 主树 + aux={aux_name}@{args.threshold} + CNN", flush=True)

    opts = {
        "cache": False, "cnn": True, "tree": True, "yara": False, "enzyme": False,
        "vision": False, "tree_aux": aux_name, "tree_aux_meta": aux_meta,
        "tree_aux_threshold": float(args.threshold),
    }
    cfg_over: dict = {}
    if args.cnn_skip_below is not None:
        cfg_over["fusion.cnn_skip_below_tree"] = float(args.cnn_skip_below)
    if args.vision_weight is not None:
        cfg_over["fusion.vision_weight"] = float(args.vision_weight)
        opts["vision"] = float(args.vision_weight) > 0
    if args.vision_dir:
        cfg_over["vision.model"] = f"{args.vision_dir}/bitremal.pt"
        cfg_over["vision.meta"] = f"{args.vision_dir}/bitremal.meta.json"
    if cfg_over:
        opts["config"] = cfg_over
    if args.tree_model:
        opts["tree_model"] = args.tree_model
        if args.tree_meta:
            opts["tree_meta"] = args.tree_meta
    print(f"[选项] {opts}", flush=True)
    t0 = time.perf_counter()
    results = scan_files_parallel(files, project_root=str(ROOT), processes=args.processes, options=opts)
    wall = time.perf_counter() - t0
    print(f"[扫描] {len(results)} 条，{wall:.0f}s（{wall / max(1, len(results)) * 1000:.0f} ms/条）", flush=True)

    rows = []
    for r in results:
        sha = getattr(r, "sha256", "") or ""
        m = by_sha.get(sha)
        if m is None:
            # 无法从结果拿 sha 时按路径反查
            for mm in meta:
                if mm["locator"] == str(r.path):
                    m = mm
                    break
        m = m or {}
        rows.append({
            "sha256": sha or m.get("sha256", ""),
            "first_seen": m.get("first_seen", ""),
            "file_type": m.get("file_type", ""),
            "signature": m.get("signature", ""),
            "tags": m.get("tags", ""),
            "size": getattr(r, "size", 0),
            "verdict": r.verdict.value,
            "score": round(float(getattr(r, "score", 0.0) or 0.0), 4),
            "engines": json.dumps(getattr(r, "engines", {}) or {}, ensure_ascii=False),
            "reasons": " | ".join(getattr(r, "reasons", []) or [])[:300],
        })

    overall = summarize_group([x for x in results])
    skipped = [x for x in rows if "跳过 CNN" in x["reasons"]]
    skip_info = {
        "total": len(skipped),
        "detected": sum(1 for x in skipped if x["verdict"] in ("malicious", "suspicious")),
        "clean": sum(1 for x in skipped if x["verdict"] == "clean"),
        "error": sum(1 for x in skipped if x["verdict"] == "error"),
    }
    months = defaultdict(list)
    for r, row in zip(results, rows):
        months[row["first_seen"][:7] or "_unknown"].append(r)
    fams = defaultdict(list)
    for r, row in zip(results, rows):
        fams[row["signature"] or "_nosig"].append(r)

    report = {
        "tag": args.tag, "manifest": str(args.manifest), "since": args.since, "until": args.until,
        "aux": aux_name, "threshold": args.threshold, "wall_seconds": round(wall, 1),
        "n": len(results), "missing_files": missing, "options": opts,
        "overall": overall,
        "cnn_skipped": skip_info,
        "by_month": {k: summarize_group(v) for k, v in sorted(months.items(), reverse=True)},
        "top_families": {k: summarize_group(v) for k, v in
                         sorted(fams.items(), key=lambda kv: -len(kv[1]))[:30]},
    }
    out = Path(args.out) if args.out else REPORTS / f"manifest_eval_engine_{args.tag}.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    csv_out = out.with_suffix(".csv")
    with csv_out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else ["sha256"])
        w.writeheader()
        w.writerows(rows)

    print(f"[总体] n={overall['total']} 检出 {overall['detected']} ({overall['detect_pct']}%) "
          f"纯恶意 {overall['malicious']} ({overall['pure_pct']}%) 漏检 {overall['clean']} "
          f"错误 {overall['error']}", flush=True)
    print(f"[CNN 短路] {skip_info['total']} 条跳过 CNN：检出 {skip_info['detected']} / "
          f"漏检 {skip_info['clean']} / 错误 {skip_info['error']}", flush=True)
    for mth, s in sorted(months.items(), reverse=True):
        g = summarize_group(s)
        print(f"  {mth:<8} n={g['total']:<5} 检出 {g['detect_pct']:>6}%  纯恶意 {g['pure_pct']:>6}%", flush=True)
    print("[分家族] 样本数前 12:", flush=True)
    for fam, s in sorted(fams.items(), key=lambda kv: -len(kv[1]))[:12]:
        g = summarize_group(s)
        print(f"  {fam[:28]:<28} n={g['total']:<5} 检出 {g['detect_pct']:>6}%", flush=True)
    print(f"[输出] {out} / {csv_out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
