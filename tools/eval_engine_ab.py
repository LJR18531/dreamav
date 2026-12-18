"""整引擎 A/B：同一批真实文件分别用「生产树模型」和「候选树模型」跑完整引擎，
比较恶意召回与干净良性硬误报（FP = 良性被判 malicious）。

与 tools/eval_v10.py（只算树分）不同：这里走 ScanEngine 的完整链路——融合、
FPGuard、现代层、开集等，用来回答「换模型会不会把硬误报抬上去」。

用法：
  python tools/eval_engine_ab.py --candidate tree_v11_12 --baseline tree_lgbm
  python tools/eval_engine_ab.py --candidate tree_v11_12 --benign-n 3000 --processes 6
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

from dreamav.data.corpus import load_manifest  # noqa: E402
from dreamav.scan.parallel import scan_files_parallel  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
REPORTS = ROOT / "data" / "reports"


def stable(sha: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()[:16], 16)


def load_set(fname: str, label: int, limit: int = 0, salt: str = "") -> list:
    path = CORPUS / fname
    if not path.exists():
        return []
    rows = [s for s in load_manifest(path) if s.label == label]
    if limit and len(rows) > limit:
        rows = sorted(rows, key=lambda s: stable(s.sha256, salt or fname))[:limit]
    return rows


def run(model_tag: str, files: list[Path], processes: int) -> dict:
    opts = {
        "cache": False,
        "tree_model": f"{model_tag}.txt",
        "tree_meta": f"{model_tag}.meta.json",
        "cnn": True,
        "yara": True,
        "enzyme": True,
        "tree": True,
    }
    started = time.perf_counter()
    results = scan_files_parallel([str(p) for p in files], project_root=str(ROOT),
                                  processes=processes, options=opts)
    elapsed = time.perf_counter() - started
    return {"elapsed_s": round(elapsed, 2), "results": results}


def summarize(results: list) -> dict:
    mal = [r for r in results if getattr(r, "sha256", "")]
    hard_fp = [r for r in mal if r.verdict.value == "malicious" and "benign" in r.path.lower()]
    out = {"n": len(mal)}
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--baseline", default="tree_lgbm")
    ap.add_argument("--benign-n", type=int, default=3000)
    ap.add_argument("--processes", type=int, default=6)
    ap.add_argument("--out", default=str(REPORTS / "engine_ab.json"))
    args = ap.parse_args()

    wave6 = load_set("manifest_wave6.csv", 1)
    wave8 = load_set("manifest_wave8_heldout.csv", 1)
    clean72 = load_set("manifest_unseen_mal.csv", 1)
    wave10 = load_set("manifest_wave10_heldout.csv", 1)
    benign = load_set("manifest_unseen_benign.csv", 0, limit=args.benign_n, salt="abenign")
    benign4k = load_set("manifest_unseen_benign_4k.csv", 0, limit=min(1000, args.benign_n), salt="abenign4k")

    groups = {
        "wave6": wave6,
        "wave8_heldout": wave8,
        "clean_mal": clean72,
        "wave10_heldout": wave10,
        "benign_13397_subset": benign,
        "benign_4k_subset": benign4k,
    }
    files = []
    path_group: dict[str, str] = {}
    zcache = ROOT / "data" / "cache" / "ab_zip"
    zcache.mkdir(parents=True, exist_ok=True)
    from dreamav.data.corpus import read_sample

    for name, rows in groups.items():
        for s in rows:
            if s.kind == "file":
                p = Path(s.locator)
            else:
                # zip 内条目：物化到本地缓存再扫，避免把压缩包本身当成样本
                p = zcache / f"{s.sha256[:16]}.bin"
                if not p.exists():
                    p.write_bytes(read_sample(s))
            files.append(p)
            path_group[str(p)] = name
    print(f"[A/B] 共 {len(files)} 个文件；良性子集 {len(benign)}+{len(benign4k)}")

    report: dict = {"candidate": args.candidate, "baseline": args.baseline, "groups": {}}
    runs = {}
    for tag in (args.baseline, args.candidate):
        print(f"[A/B] 跑 {tag} ...")
        runs[tag] = run(tag, files, args.processes)
        print(f"     {runs[tag]['elapsed_s']}s")

    for tag in (args.baseline, args.candidate):
        by_group: dict[str, list] = {}
        for r in runs[tag]["results"]:
            group = path_group.get(str(r.path))
            if group is None:
                continue
            by_group.setdefault(group, []).append(r)
        runs[tag]["by_group"] = by_group

    for name in groups:
        entry = {}
        for tag in (args.baseline, args.candidate):
            rs = runs[tag]["by_group"].get(name, [])
            hard = sum(1 for r in rs if r.verdict.value == "malicious")
            susp = sum(1 for r in rs if r.verdict.value == "suspicious")
            scores = [float(r.score) for r in rs if r.score is not None]
            entry[tag] = {
                "n": len(rs),
                "malicious": hard,
                "suspicious": susp,
                "rate": round(hard / max(1, len(rs)), 4),
                "mean_score": round(sum(scores) / max(1, len(scores)), 4),
            }
        report["groups"][name] = entry
        base = entry[args.baseline]
        cand = entry[args.candidate]
        print(f"[{name}] n={cand['n']:>5}  {args.baseline}: mal={base['malicious']} ({base['rate']*100:.2f}%)  "
              f"{args.candidate}: mal={cand['malicious']} ({cand['rate']*100:.2f}%)  "
              f"susp {base['suspicious']}→{cand['suspicious']}")

    out = Path(args.out)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[输出] {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
