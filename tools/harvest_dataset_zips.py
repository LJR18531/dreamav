"""从「网上现成」的恶意样本压缩包采集样本到 wave10 语料（只读源文件、只解压、不执行）。

来源（CC-BY-4.0 公开数据集，已下载到 data/raw/malware）：
  Zenodo record 3293593 "A malware dataset"：10 个家族 / 8132 个原始 EXE，
  按家族分 zip。zip 条目形如 ``Worm.Win32.Deborm/Worm.Win32.Deborm.abc``。

流程：
1. 逐条目读取（源 zip 只读），过滤 MZ + PE 头、尺寸 4KB..300MB；
2. sha256 去重（本批次 + 现有全部 manifest 的 sha256）；
3. 复制到 data/raw/wave10_mal/<家族>/<sha12>_<条目名>；
4. 写 data/corpus/manifest_wave10_mal.csv + data/reports/wave10_harvest.json。

安全纪律：绝不执行样本；只做字节读取与 PE 头校验；文件只落本机工作区。

用法：
  python tools/harvest_dataset_zips.py --zips data/raw/malware/dataset2.zip,data/raw/malware/dataset4.zip
  python tools/harvest_dataset_zips.py --all-intact
  python tools/harvest_dataset_zips.py --all-intact --dry-run
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import struct
import sys
import zipfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
CORPUS = PROJECT / "data" / "corpus"
RAW = PROJECT / "data" / "raw"
OUT_DIR = RAW / "wave10_mal"
MANIFEST = CORPUS / "manifest_wave10_mal.csv"
REPORT = PROJECT / "data" / "reports" / "wave10_harvest.json"

MIN_BYTES = 4096
MAX_BYTES = 300 * 1024 * 1024
MZ = b"MZ"
PE = b"PE\x00\x00"

MANIFEST_FILES = [
    CORPUS / "manifest.csv",
    CORPUS / "manifest_extra.csv",
    CORPUS / "manifest_wave6.csv",
    CORPUS / "manifest_wave7_mal.csv",
    CORPUS / "manifest_wave7_benign.csv",
    CORPUS / "manifest_wave7b_mal.csv",
    CORPUS / "manifest_wave8_mal.csv",
    CORPUS / "manifest_wave8_benign.csv",
    CORPUS / "manifest_wave9_mal.csv",
]


def log(msg: str) -> None:
    print(f"[{__import__('time').strftime('%H:%M:%S')}] {msg}", flush=True)


def load_known_hashes() -> dict[str, int]:
    known: dict[str, int] = {}
    for path in MANIFEST_FILES:
        if not path.exists():
            continue
        with path.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                try:
                    known[row["sha256"].lower()] = int(row["label"])
                except (KeyError, TypeError, ValueError):
                    continue
    return known


def valid_pe(blob: bytes) -> bool:
    if len(blob) < MIN_BYTES or blob[:2] != MZ:
        return False
    try:
        off = struct.unpack("<I", blob[0x3C:0x40])[0]
    except struct.error:
        return False
    if not (0x40 <= off <= 0x400 and off + 0x18 <= len(blob)):
        return False
    if blob[off : off + 4] != PE:
        return False
    magic = struct.unpack("<H", blob[off + 0x18 : off + 0x1A])[0]
    return magic in (0x10B, 0x20B)


def family_of(entry: str, zpath: Path) -> str:
    """条目路径 -> 家族名。

    该数据集有两种布局（见 tools/harvest_samples.py 的 entry_family）：
      malware dataset1/Backdoor.Win32.Bifrose.aaab   （目录只是数据集名）
      Worm.Win32.Deborm/Worm.Win32.Deborm.abc        （目录就是家族名）
    """
    parts = [p for p in entry.replace("\\", "/").split("/") if p]
    if len(parts) >= 2 and "." in parts[0]:
        return parts[0]
    tokens = parts[-1].split(".")
    if len(tokens) >= 3:
        return ".".join(tokens[:3])
    if len(tokens) == 2:
        return ".".join(tokens)
    return zpath.stem


def harvest_zip(zpath: Path, known: dict[str, int], dry_run: bool) -> dict:
    stats = {"zip": zpath.name, "entries": 0, "non_pe": 0, "dup": 0, "accepted": 0,
             "errors": 0, "families": {}, "bytes": 0}
    try:
        zf = zipfile.ZipFile(zpath)
    except zipfile.BadZipFile:
        stats["errors"] += 1
        stats["fatal"] = "坏 zip（截断/损坏）"
        log(f"!! {zpath.name} 不是有效 zip，跳过")
        return stats
    for info in zf.infolist():
        if info.is_dir():
            continue
        stats["entries"] += 1
        if info.file_size < MIN_BYTES or info.file_size > MAX_BYTES:
            stats["non_pe"] += 1
            continue
        try:
            blob = zf.read(info)
        except Exception as exc:  # noqa: BLE001 - 损坏条目跳过，继续采其他条目
            stats["errors"] += 1
            if stats["errors"] <= 5:
                log(f"   条目读取失败 {info.filename}: {type(exc).__name__}")
            continue
        if not valid_pe(blob):
            stats["non_pe"] += 1
            continue
        digest = hashlib.sha256(blob).hexdigest()
        if digest in known:
            stats["dup"] += 1
            continue
        family = family_of(info.filename, zpath)
        stats["families"][family] = stats["families"].get(family, 0) + 1
        stats["accepted"] += 1
        stats["bytes"] += len(blob)
        known[digest] = 1
        if dry_run:
            continue
        target_dir = OUT_DIR / family
        target_dir.mkdir(parents=True, exist_ok=True)
        name = info.filename.replace("\\", "/").split("/")[-1]
        target = target_dir / f"{digest[:12]}_{name}"
        target.write_bytes(blob)
    return stats


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zenodo 家族 zip -> wave10 恶意语料")
    ap.add_argument("--zips", default="", help="逗号分隔的 zip 路径")
    ap.add_argument("--all-intact", action="store_true", help="采集 data/raw/malware 下所有可读 zip")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    if args.all_intact:
        zips = sorted((RAW / "malware").glob("dataset*.zip"))
    else:
        zips = [Path(x.strip()) for x in args.zips.split(",") if x.strip()]
    if not zips:
        log("没有输入 zip")
        return 2

    known = load_known_hashes()
    log(f"已知 manifest sha256 {len(known)} 条（全库去重）")
    rows: list[dict] = []
    all_stats = []
    for zpath in zips:
        log(f"采集 {zpath.name} ({zpath.stat().st_size / 1024 / 1024:.1f}MB)")
        stats = harvest_zip(zpath, known, args.dry_run)
        all_stats.append(stats)
        log(f"  -> 条目 {stats['entries']} 接受 {stats['accepted']} 重复 {stats['dup']} "
            f"非PE {stats['non_pe']} 错误 {stats['errors']} 家族 {stats['families']}")
    if not args.dry_run:
        # 追加写：先重写本波 manifest（从目录 + 现有行整理），保持确定性
        rows = []
        for target in sorted(OUT_DIR.rglob("*")):
            if not target.is_file():
                continue
            blob = target.read_bytes()
            if blob[:2] != MZ or not valid_pe(blob):
                continue
            digest = hashlib.sha256(blob).hexdigest()
            rows.append(
                {
                    "sha256": digest,
                    "label": 1,
                    "size": len(blob),
                    "family": target.parent.name,
                    "kind": "file",
                    "locator": str(target),
                }
            )
        MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        with MANIFEST.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=["sha256", "label", "size", "family", "kind", "locator"])
            writer.writeheader()
            writer.writerows(rows)
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(
            json.dumps(
                {
                    "source": "Zenodo record 3293593 'A malware dataset' (CC-BY-4.0)",
                    "harvested_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
                    "zips": all_stats,
                    "total_in_wave10": len(rows),
                    "families": sorted({r["family"] for r in rows}),
                },
                ensure_ascii=False,
                indent=1,
            ),
            encoding="utf-8",
        )
        log(f"wave10 manifest {len(rows)} 条 -> {MANIFEST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
