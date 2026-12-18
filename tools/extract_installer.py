"""把安装包拆开、过滤出可训练/可复扫的内层 PE，产出样本清单。

用途：白样本安装包（MSI/NSIS/Inno/PyInstaller/自解压）拆包后，里面真正的
EXE/DLL/PYD 才是模型该看的载荷；杂项（图标/tzdata/文档/字节码）全部丢掉。

用法：
  .venv\\Scripts\\python.exe tools/extract_installer.py exe\\NEWclock-v50.220.exe \\
      --out data/raw/newclock_unpacked \\
      --manifest data/corpus/manifest_benign_newclock.csv \\
      --report data/reports/newclock_unpack.json --scan

安全：只解包、只读字节；不执行安装包，也不执行任何解出的程序。
过滤口径：
  * 必须是可解析 PE（pefile fast_load），按内容判定，不看扩展名；
  * 去重 sha256（批内 + 现有 data/corpus/manifest*.csv + 评估集缓存）；
  * 跳过超过 --max-entry-mb 的条目（体积上限防内存/训练失衡）。
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.packers.installer import (  # noqa: E402
    _looks_like_pe,
    _safe_relative,
    detect_installer_file,
    unpack_installer_report,
)

CORPUS = ROOT / "data" / "corpus"
EVAL = ROOT / "data" / "cache" / "v10_eval"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_known_shas() -> dict[str, set[str]]:
    sets: dict[str, set[str]] = {}

    def _collect(name: str, paths) -> None:
        bag: set[str] = set()
        for p in paths:
            try:
                with Path(p).open(encoding="utf-8", errors="replace", newline="") as fh:
                    for row in csv.DictReader(fh):
                        s = (row.get("sha256") or "").strip().lower()
                        if s:
                            bag.add(s)
            except Exception:  # noqa: BLE001
                continue
        sets[name] = bag

    _collect("corpus", sorted(CORPUS.glob("manifest*.csv")))
    for rel in ("live_heldout", "live_oct_heldout", "benign_13397", "benign_4k"):
        npz = EVAL / rel / "features.npz"
        if not npz.exists():
            continue
        try:
            import numpy as np

            z = np.load(npz, allow_pickle=True)
            sets[f"eval:{rel}"] = {str(x).lower() for x in z["sha"]}
        except Exception:  # noqa: BLE001
            continue
    return sets


def pe_meta(data: bytes) -> dict | None:
    """返回 PE 元信息；解析失败返回 None（非 PE / 损坏）。"""
    if not _looks_like_pe(data):
        return None
    try:
        import pefile

        pe = pefile.PE(data=data, fast_load=True)
        dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        signed = bool(len(dd) > 4 and int(dd[4].Size) > 0 and int(dd[4].VirtualAddress) > 0)
        dotnet = bool(len(dd) > 14 and int(dd[14].Size) > 0 and int(dd[14].VirtualAddress) > 0)
        entry = {
            "machine": hex(int(pe.FILE_HEADER.Machine)),
            "subsystem": int(getattr(pe.OPTIONAL_HEADER, "Subsystem", 0)),
            "dll": bool(int(pe.FILE_HEADER.Characteristics) & 0x2000),
            "signed": int(signed),
            "dotnet": int(dotnet),
        }
        pe.close()
        return entry
    except Exception:  # noqa: BLE001
        return None


def safe_name(entry_name: str) -> Path:
    # 解包器给出的名字形如 "pyinstaller:tools/1234_x.exe"，先去掉格式前缀
    name = entry_name.split(":", 1)[1] if ":" in entry_name.split("/")[0] else entry_name
    rel = _safe_relative(name)
    if rel is None:
        rel = Path(f"entry_{hashlib.md5(name.encode('utf-8', 'replace')).hexdigest()[:12]}")
    return rel


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("installer")
    ap.add_argument("--out", default="data/raw/installer_unpacked")
    ap.add_argument("--manifest", default="data/corpus/manifest_installer_unpacked.csv")
    ap.add_argument("--report", default="data/reports/installer_unpack.json")
    ap.add_argument("--max-entries", type=int, default=20000)
    ap.add_argument("--max-total-mb", type=float, default=2048)
    ap.add_argument("--max-entry-mb", type=float, default=64)
    ap.add_argument("--min-entry-kb", type=int, default=2)
    ap.add_argument("--label", type=int, default=0, help="写入清单的标签：0=良性")
    ap.add_argument("--keep-non-pe", action="store_true", help="也把非 PE 条目落盘（只落盘，不进清单）")
    ap.add_argument("--scan", action="store_true", help="拆完用整引擎复扫留下的 PE")
    ap.add_argument("--processes", type=int, default=8)
    args = ap.parse_args()

    src = Path(args.installer)
    if not src.is_file():
        raise SystemExit(f"文件不存在: {src}")
    out_dir = ROOT / args.out if not Path(args.out).is_absolute() else Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    t0 = time.time()
    fmt = detect_installer_file(src)
    print(f"[识别] {fmt.key if fmt else '未识别'}  {fmt.evidence if fmt else ''}", flush=True)
    report = unpack_installer_report(
        src,
        max_entries=args.max_entries,
        max_total_bytes=int(args.max_total_mb * 1024 * 1024),
        timeout=600,
        format_hint=fmt.key if fmt else None,
    )
    d = report.to_dict(entry_list_limit=0)
    print(f"[解包] format={d['format']} 条目={d['entries']} PE={d['pe_entries']} "
          f"体积={d['total_bytes']:,} 用时={report.elapsed_ms}ms failed={d['failed']}", flush=True)
    if d["failed"]:
        raise SystemExit(f"解包失败: {d['reason']}")

    known = load_known_shas()
    known_all = set().union(*known.values()) if known else set()
    print(f"[排除] 本地已有 {len(known_all)} 个 sha（{len(known)} 个来源）", flush=True)

    max_entry = int(args.max_entry_mb * 1024 * 1024)
    min_entry = args.min_entry_kb * 1024
    stats = Counter()
    kept: list[dict] = []
    seen: set[str] = set()
    written = 0
    for entry in report.entries:
        size = len(entry.data)
        if size > max_entry:
            stats["skip_too_big"] += 1
            continue
        if size < min_entry:
            stats["skip_too_small"] += 1
            continue
        sha = sha256_bytes(entry.data)
        if sha in known_all:
            stats["skip_known"] += 1
            continue
        if sha in seen:
            stats["skip_dup"] += 1
            continue
        meta = pe_meta(entry.data)
        if meta is None:
            stats["skip_non_pe"] += 1
            if args.keep_non_pe:
                rel = safe_name(entry.name)
                dst = out_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(entry.data)
                written += 1
            continue
        seen.add(sha)
        rel = safe_name(entry.name)
        dst = out_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(entry.data)
        written += 1
        kept.append({
            "sha256": sha, "label": str(args.label), "size": size,
            "family": "installer_inner", "kind": "file", "locator": str(dst),
            "source_entry": entry.name, "signed": meta["signed"], "dotnet": meta["dotnet"],
            "machine": meta["machine"], "dll": int(meta["dll"]),
        })
        stats["pe_kept"] += 1
        if meta["signed"]:
            stats["pe_signed"] += 1
        if meta["dotnet"]:
            stats["pe_dotnet"] += 1

    manifest = Path(args.manifest)
    if not manifest.is_absolute():
        manifest = ROOT / manifest
    manifest.parent.mkdir(parents=True, exist_ok=True)
    fields = ["sha256", "label", "size", "family", "kind", "locator",
              "source_entry", "signed", "dotnet", "machine", "dll"]
    with manifest.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for row in kept:
            w.writerow({k: row[k] for k in fields})
    print(f"[落盘] {written} 个文件 -> {out_dir}", flush=True)
    print(f"[清单] {len(kept)} 个内层 PE -> {manifest}", flush=True)

    scan_report = None
    if args.scan and kept:
        from dreamav.scan.parallel import scan_files_parallel

        files = [row["locator"] for row in kept]
        t1 = time.time()
        opts = {"cache": False, "cnn": True, "tree": True, "yara": True,
                "enzyme": False, "vision": False, "hashes": True}
        results = scan_files_parallel(files, project_root=str(ROOT),
                                      processes=args.processes, options=opts)
        verdicts = Counter(r.verdict.value for r in results)
        flagged = [
            {"path": str(r.path), "verdict": r.verdict.value, "score": round(float(r.score), 4),
             "reasons": [x for x in (r.reasons or [])][:4]}
            for r in results if r.verdict.value in ("malicious", "suspicious")
        ]
        scan_report = {
            "n": len(results), "wall_seconds": round(time.time() - t1, 1),
            "verdicts": dict(verdicts), "flagged": flagged[:20],
        }
        print(f"[复扫] {len(results)} 个内层 PE，判定 {dict(verdicts)}，"
              f"可疑/恶意 {len(flagged)}，{scan_report['wall_seconds']}s", flush=True)
        for item in flagged[:10]:
            print(f"   {item['verdict']} {item['score']} {Path(item['path']).name} :: "
                  f"{' | '.join(item['reasons'])[:120]}", flush=True)

    rep = {
        "installer": str(src),
        "installer_size": src.stat().st_size,
        "format": d["format"],
        "unpack": {k: d[k] for k in ("entries", "pe_entries", "total_bytes", "files_on_disk",
                                      "skipped", "elapsed_ms", "failed", "reason")},
        "filtered": dict(stats),
        "files_written": written,
        "manifest": str(manifest),
        "manifest_rows": len(kept),
        "scan": scan_report,
        "seconds": round(time.time() - t0, 1),
    }
    rp = Path(args.report)
    if not rp.is_absolute():
        rp = ROOT / rp
    rp.parent.mkdir(parents=True, exist_ok=True)
    rp.write_text(json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[报告] {rp}", flush=True)
    return 0 if kept else 1


if __name__ == "__main__":
    raise SystemExit(main())
