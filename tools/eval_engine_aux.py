"""整引擎评估：辅助树（aux tree）在真实文件上的检出率 / 硬误报率。

与 tools/eval_engine_ab.py 的区别：那边换的是**主树**，这边换的是 **aux 辅助树**，
走完整 ScanEngine（主树 + aux 阈值取 max + CNN 融合），也就是生产上实际生效的路径。

数据集（全部未参与训练）：
  fresh   = live_heldout(2026 新鲜 1,015) + live_oct_heldout(141) = 1,156 条恶意
  benign4k = manifest_unseen_benign_4k.csv（4,000 条）
  benign6775 = manifest_benign_hn_eval.csv（6,775 条纯净白）

用法：
  python tools/eval_engine_aux.py --aux tree_v20_hdr --threshold 0.85 --tag v20_085
  python tools/eval_engine_aux.py --aux tree_v21_11  --threshold 0.85 --tag v21_085
  # 只跑 1,000 条良性、2 进程快速验证：
  python tools/eval_engine_aux.py --aux tree_v21_11 --threshold 0.85 --benign-limit 1000 --processes 4
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest, read_sample  # noqa: E402
from dreamav.scan.parallel import scan_files_parallel  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
CACHE = ROOT / "data" / "cache" / "v10_eval"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
ZCACHE = ROOT / "data" / "cache" / "ab_zip"


def stable(sha: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()[:16], 16)


def sha_index() -> dict[str, object]:
    """所有 manifest 的 sha → Sample 索引（同 sha 取第一个）。"""
    index: dict[str, object] = {}
    for p in sorted(CORPUS.glob("manifest*.csv")):
        try:
            for s in load_manifest(p):
                index.setdefault(s.sha256.lower(), s)
        except Exception:  # noqa: BLE001 - 坏清单不应拖垮评估
            continue
    return index


def materialize(samples: list, groups: dict[str, str]) -> list[Path]:
    ZCACHE.mkdir(parents=True, exist_ok=True)
    files = []
    for s in samples:
        if getattr(s, "kind", "file") == "file":
            p = Path(s.locator)
        else:
            p = ZCACHE / f"{s.sha256[:16]}.bin"
            if not p.exists():
                p.write_bytes(read_sample(s))
        files.append(p)
        groups[str(p)] = groups.get("_cur", "")
    return files


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--aux", default="tree_v21_11")
    ap.add_argument("--aux-meta", default="")
    ap.add_argument("--threshold", type=float, default=0.85)
    ap.add_argument("--tag", default="")
    ap.add_argument("--mal-limit", type=int, default=0)
    ap.add_argument("--benign-limit", type=int, default=0)
    ap.add_argument("--processes", type=int, default=10)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    tag = args.tag or f"{Path(args.aux).stem}_{args.threshold:.2f}".replace(".", "")
    # 归一化模型文件名：引擎按 data/models/<name> 找文件，缺 .txt 会静默加载失败
    aux_name = args.aux if args.aux.endswith(".txt") else f"{args.aux}.txt"
    aux_meta = args.aux_meta or f"{Path(aux_name).stem}.meta.json"
    if not (MODELS / aux_name).exists():
        raise SystemExit(f"找不到辅助树模型: {MODELS / aux_name}")
    if not (MODELS / aux_meta).exists():
        raise SystemExit(f"找不到辅助树元数据: {MODELS / aux_meta}")
    print(f"[模型] {aux_name}  阈值 {args.threshold}", flush=True)
    index = sha_index()
    print(f"[索引] {len(index)} 个样本（来自 data/corpus/manifest*.csv）", flush=True)

    groups: dict[str, list] = {}
    for name, cache_name in [("fresh", "live_heldout"), ("fresh_oct", "live_oct_heldout")]:
        z = __import__("numpy").load(CACHE / cache_name / "features.npz")
        shas = [str(s).lower() for s in z["sha"]]
        rows = [index[s] for s in shas if s in index]
        if len(rows) != len(shas):
            print(f"[警告] {name}: {len(shas) - len(rows)} 条在 manifest 里找不到，已跳过")
        groups[name] = rows

    b4_manifest = CORPUS / "manifest_unseen_benign_4k.csv"
    if not b4_manifest.exists():
        b4_manifest = CORPUS / "manifest_unseen_benign.csv"
        print(f"[警告] 缺 4k 清单，回退 {b4_manifest.name}")
    b4 = [s for s in load_manifest(b4_manifest) if s.label == 0]
    if args.benign_limit and len(b4) > args.benign_limit:
        b4 = sorted(b4, key=lambda s: stable(s.sha256, "auxbenign"))[: args.benign_limit]
    groups["benign_4k"] = b4

    hn = [s for s in load_manifest(CORPUS / "manifest_benign_hn_eval.csv") if s.label == 0]
    if args.benign_limit:
        hn = hn[: args.benign_limit]
    groups["benign_6775"] = hn

    mal = groups.pop("fresh") + groups.pop("fresh_oct")
    if args.mal_limit:
        mal = mal[: args.mal_limit]
    print(f"[集合] 恶意 {len(mal)}  benign_4k {len(groups['benign_4k'])}  "
          f"benign_6775 {len(groups['benign_6775'])}", flush=True)

    path_group: dict[str, str] = {}
    files: list[Path] = []
    for name, rows in [("malicious", mal), ("benign_4k", groups["benign_4k"]),
                       ("benign_6775", groups["benign_6775"])]:
        ZCACHE.mkdir(parents=True, exist_ok=True)
        for s in rows:
            if getattr(s, "kind", "file") == "file":
                p = Path(s.locator)
            else:
                p = ZCACHE / f"{s.sha256[:16]}.bin"
                if not p.exists():
                    p.write_bytes(read_sample(s))
            files.append(p)
            path_group[str(p)] = name

    opts = {
        "cache": False, "cnn": True, "tree": True, "yara": False, "enzyme": False,
        "vision": False, "tree_aux": aux_name, "tree_aux_meta": aux_meta,
        "tree_aux_threshold": float(args.threshold),
    }
    t0 = time.perf_counter()
    results = scan_files_parallel([str(p) for p in files], project_root=str(ROOT),
                                  processes=args.processes, options=opts)
    wall = time.perf_counter() - t0

    by: dict[str, list] = {}
    for r in results:
        g = path_group.get(str(r.path))
        if g:
            by.setdefault(g, []).append(r)

    report = {"aux": args.aux, "threshold": args.threshold, "tag": tag,
              "wall_seconds": round(wall, 1), "options": opts, "groups": {}}
    for name in ("malicious", "benign_4k", "benign_6775"):
        rs = by.get(name, [])
        hard = sum(1 for r in rs if r.verdict.value == "malicious")
        susp = sum(1 for r in rs if r.verdict.value == "suspicious")
        clean = sum(1 for r in rs if r.verdict.value == "clean")
        err = sum(1 for r in rs if r.verdict.value == "error")
        aux_hit = sum(1 for r in rs if (r.engines or {}).get("tree_aux") is not None)
        entry = {"total": len(rs), "malicious": hard, "suspicious": susp, "clean": clean,
                 "error": err, "aux_raised": aux_hit,
                 "detected": hard + susp, "detect_pct": round((hard + susp) / max(1, len(rs)) * 100, 2),
                 "pure_pct": round(hard / max(1, len(rs)) * 100, 2),
                 "fp_pct": round(hard / max(1, len(rs)) * 100, 2),
                 "soft_fp_pct": round((hard + susp) / max(1, len(rs)) * 100, 2)}
        report["groups"][name] = entry
        print(f"[{name}] n={len(rs)} 检出={entry['detected']} ({entry['detect_pct']}%) "
              f"纯恶意={hard} ({entry['pure_pct']}%) FP={entry['fp_pct']}% "
              f"soft={entry['soft_fp_pct']}% aux生效={aux_hit}", flush=True)

    out = Path(args.out) if args.out else REPORTS / f"manifest_eval_engine_{tag}.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[输出] {out}  {wall:.0f}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
