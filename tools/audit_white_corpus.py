"""审查外来白样本语料：去重、有效性、质量分布，产出可训练的候选清单。

用法：
  python tools/audit_white_corpus.py --files-dir data/raw/whites_v22/files \
      --manifest-out data/corpus/manifest_benign_v23_candidates.csv

排除集（按 sha256）：
  * data/corpus 下所有 manifest*.csv —— 已用过的样本
  * 评估集与旧训练缓存：live_heldout / live_oct_heldout / benign_13397 /
    benign_4k / v17_all / v21_11 / v22_clean
任何与评估集同 sha 的文件都会被拒绝入候选（防泄漏）。

质量口径：
  * valid_pe：pefile 能解析出 PE 头
  * has_signature：security 目录非空（只判“有无签名”，不跑 WinVerifyTrust）
  * is_dotnet：COM descriptor 目录非空
  * entropy：前 1MB 香农熵（>7.2 记为疑似加壳/加密）
  * 与排除集/批内重复的数量单独统计
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data" / "corpus"
EVAL = ROOT / "data" / "cache" / "v10_eval"
CACHE = ROOT / "data" / "cache" / "v10"
REPORTS = ROOT / "data" / "reports"
EXE_EXTS = {".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".drv", ".efi", ".mun"}


def load_excluded_shas() -> dict[str, set[str]]:
    sets: dict[str, set[str]] = defaultdict(set)
    for p in sorted(CORPUS.glob("manifest*.csv")):
        try:
            with p.open(encoding="utf-8", errors="replace", newline="") as fh:
                for row in csv.DictReader(fh):
                    s = (row.get("sha256") or "").strip().lower()
                    if s:
                        sets["corpus_manifest"].add(s)
        except Exception:  # noqa: BLE001
            continue
    for rel in ("live_heldout", "live_oct_heldout", "benign_13397", "benign_4k"):
        p = EVAL / rel / "features.npz"
        if p.exists():
            try:
                import numpy as np
                z = np.load(p, allow_pickle=True)
                sets[f"eval:{rel}"].update(str(x).lower() for x in z["sha"])
            except Exception:  # noqa: BLE001
                pass
    for rel in ("v17_all", "v21_11", "v22_clean"):
        p = CACHE / rel / "features.npz"
        if p.exists():
            try:
                import numpy as np
                z = np.load(p, allow_pickle=True)
                sets[f"cache:{rel}"].update(str(x).lower() for x in z["sha"])
            except Exception:  # noqa: BLE001
                pass
    return sets


def shannon(data: bytes) -> float:
    if not data:
        return 0.0
    cnt = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in cnt.values())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--files-dir", default=str(ROOT / "data/raw/whites_v22/files"))
    ap.add_argument("--manifest-out", default=str(CORPUS / "manifest_benign_v23_candidates.csv"))
    ap.add_argument("--report", default=str(REPORTS / "white_corpus_audit.json"))
    ap.add_argument("--max-entropy", type=float, default=7.2)
    args = ap.parse_args()
    import pefile

    files_dir = Path(args.files_dir)
    if not files_dir.exists():
        raise SystemExit(f"目录不存在: {files_dir}")
    excluded = load_excluded_shas()
    all_excl: set[str] = set()
    for s in excluded.values():
        all_excl |= s
    print(f"[排除] {len(all_excl)} 个 sha（分属 {len(excluded)} 个来源）", flush=True)

    files = [p for p in files_dir.rglob("*") if p.is_file()]
    print(f"[扫描] {len(files)} 个文件", flush=True)
    seen: dict[str, str] = {}
    stats = Counter()
    ext_hist = Counter()
    cands: list[dict] = []
    rejects = Counter()
    suspicious: list[dict] = []
    t0 = time.time()

    for i, p in enumerate(files):
        ext = p.suffix.lower()
        ext_hist[ext] += 1
        try:
            data = p.read_bytes()
        except OSError:
            stats["read_error"] += 1
            continue
        stats["total"] += 1
        if not data:
            stats["zero_byte"] += 1
            continue
        sha = hashlib.sha256(data).hexdigest()
        if sha in all_excl:
            stats["excluded_sha"] += 1
            if sha in excluded.get("corpus_manifest", set()):
                rejects["already_in_corpus"] += 1
            else:
                rejects["eval_or_old_cache"] += 1
            continue
        if sha in seen:
            stats["duplicate_within"] += 1
            rejects["duplicate_within"] += 1
            continue
        seen[sha] = str(p)
        valid, machine, subsystem, is_dll, has_sig, dotnet, err = False, None, None, False, False, False, ""
        if ext in EXE_EXTS or data[:2] == b"MZ":
            try:
                pe = pefile.PE(data=data, fast_load=True)
                valid = True
                machine = int(pe.FILE_HEADER.Machine)
                subsystem = int(getattr(pe.OPTIONAL_HEADER, "Subsystem", 0))
                is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
                dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY
                # 直接用下标：security=4（签名表）、COM descriptor=14（.NET）
                try:
                    has_sig = len(dd) > 4 and int(dd[4].Size) > 0 and int(dd[4].VirtualAddress) > 0
                except Exception:  # noqa: BLE001
                    has_sig = False
                try:
                    dotnet = len(dd) > 14 and int(dd[14].Size) > 0 and int(dd[14].VirtualAddress) > 0
                except Exception:  # noqa: BLE001
                    dotnet = False
                pe.close()
            except Exception as exc:  # noqa: BLE001
                stats["pe_parse_error"] += 1
                err = f"{type(exc).__name__}"
        if not valid:
            if p.suffix.lower() in EXE_EXTS and p.suffix.lower() != ".mun":
                stats["non_pe_with_exe_ext"] += 1
                rejects["non_pe_exe_ext"] += 1
                if len(suspicious) < 20:
                    suspicious.append({"path": str(p), "size": len(data), "reason": "exe/dll 但非有效 PE"})
            else:
                stats["non_exe_or_bad"] += 1
            continue
        ent = shannon(data[:1048576])
        cands.append({
            "sha256": sha, "label": "0", "size": len(data), "family": "benign",
            "kind": "file", "locator": str(p),
            "signed": int(has_sig), "dotnet": int(dotnet), "entropy": round(ent, 3),
            "mtime": time.strftime("%Y-%m-%d", time.localtime(p.stat().st_mtime)),
        })
        stats["valid_pe"] += 1
        if has_sig:
            stats["signed"] += 1
        if dotnet:
            stats["dotnet"] += 1
        if ent > args.max_entropy:
            stats["high_entropy"] += 1
        if i % 5000 == 0 and i:
            print(f"  {i}/{len(files)}  {time.time() - t0:.0f}s  候选 {len(cands)}", flush=True)

    # 候选清单
    out = Path(args.manifest_out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["sha256", "label", "size", "family", "kind", "locator"])
        w.writeheader()
        for c in cands:
            w.writerow({k: c[k] for k in w.fieldnames})
    # 报告
    ent_vals = sorted(c["entropy"] for c in cands)
    sizes = sorted(c["size"] for c in cands)
    q = lambda arr, f: round(arr[int(len(arr) * f)] if arr else 0, 3)  # noqa: E731
    report = {
        "files_dir": str(files_dir),
        "n_files_scanned": len(files),
        "candidates": len(cands),
        "stats": dict(stats),
        "rejects": dict(rejects),
        "ext_hist_top": ext_hist.most_common(15),
        "signed_ratio": round(stats["signed"] / max(1, stats["valid_pe"]), 4),
        "dotnet_ratio": round(stats["dotnet"] / max(1, stats["valid_pe"]), 4),
        "high_entropy_ratio": round(stats["high_entropy"] / max(1, stats["valid_pe"]), 4),
        "size_mb": {"p05": q(sizes, 0.05) / 1048576, "p50": q(sizes, 0.5) / 1048576,
                    "p95": q(sizes, 0.95) / 1048576},
        "entropy": {"p50": q(ent_vals, 0.5), "p95": q(ent_vals, 0.95)},
        "seconds": round(time.time() - t0, 1),
        "suspicious_examples": suspicious,
        "manifest": str(out),
    }
    Path(args.report).write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("n_files_scanned", "candidates", "stats",
                                           "signed_ratio", "high_entropy_ratio", "seconds")},
                     ensure_ascii=False, indent=1), flush=True)
    print(f"[输出] {out} / {args.report}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
