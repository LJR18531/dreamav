"""从「下载未完成但已落盘的分片」里抢救 zip 条目（本地、零网络）。

背景：`tools/fetch_zenodo_dataset.py` 按 1MB Range 分片下载，分片完整才落盘。
Zenodo 在大量并行后会对本机限速/挂起，但已下载的分片仍是压缩流的**前 N MB**。
缺中央目录的 zip 用 Python zipfile 打不开，但按本地文件头顺序 deflate 解压
仍能读出截断点之前的全部条目——与 `tools/harvest_samples.py` 抢救
dataset1/3/5/6/7.zip 的做法一致。

本工具：
1. 把 `data/raw/zenodo_malware/<zip>.parts/00000.part...` 按序拼成 `<zip>.partial`；
2. 顺序解压，MZ+PE 头过滤、全库 sha256 去重；
3. 写 data/raw/wave10_mal/<family>/<sha12>_<name>，报告 JSON。

用法：
  python tools/salvage_partial_zips.py --dry-run
  python tools/salvage_partial_zips.py
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import struct
import sys
import time
import zlib
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SRC = PROJECT / "data" / "raw" / "zenodo_malware"
PARTIAL = SRC / "_partial"
OUT = PROJECT / "data" / "raw" / "wave10_mal"
CORPUS = PROJECT / "data" / "corpus"
REPORT = PROJECT / "data" / "reports" / "wave10_salvage.json"
MIN_BYTES = 4096
MAX_BYTES = 300 * 1024 * 1024
MZ = b"MZ"
PE = b"PE\x00\x00"


def iter_truncated_zip(path: Path, max_entry: int = MAX_BYTES):
    """顺序读取缺 EOCD 的 zip，产出 (name, bytes)；截断即停。"""
    data = path.read_bytes()
    off = 0
    while off + 30 <= len(data):
        if data[off : off + 4] != b"PK\x03\x04":
            idx = data.find(b"PK\x03\x04", off)
            if idx < 0:
                return
            off = idx
        try:
            (_sig, _ver, flags, method, _mt, _md, _crc, csize, _usize, nlen, elen) = struct.unpack_from(
                "<IHHHHHIIIHH", data, off
            )
        except struct.error:
            return
        name = data[off + 30 : off + 30 + nlen].decode("latin-1", "ignore")
        start = off + 30 + nlen + elen
        if name.endswith("/"):
            off = start
            continue
        if method == 8:
            dec = zlib.decompressobj(-15)
            try:
                raw = dec.decompress(data[start:], max_entry) + dec.flush()
            except zlib.error:
                return
            complete = bool(dec.unused_data)
            consumed = (len(data) - start) - len(dec.unused_data)
        elif method == 0 and csize:
            raw = data[start : start + csize]
            consumed = csize
            complete = True
        else:
            return
        if not complete:
            return
        yield name, raw
        off = start + consumed
        if flags & 0x8:
            tail = data[off : off + 24]
            off += 16 if tail[:4] == b"PK\x07\x08" else 12


def valid_pe(blob: bytes) -> bool:
    if len(blob) < MIN_BYTES or blob[:2] != MZ:
        return False
    try:
        e_lfanew = struct.unpack("<I", blob[0x3C:0x40])[0]
    except struct.error:
        return False
    if not (0x40 <= e_lfanew <= 0x400 and e_lfanew + 0x1A <= len(blob)):
        return False
    if blob[e_lfanew : e_lfanew + 4] != PE:
        return False
    return struct.unpack("<H", blob[e_lfanew + 0x18 : e_lfanew + 0x1A])[0] in (0x10B, 0x20B)


def family_of(entry: str, zpath: Path) -> str:
    parts = [p for p in entry.replace("\\", "/").split("/") if p]
    if len(parts) >= 2 and "." in parts[0]:
        return parts[0]
    tokens = parts[-1].split(".")
    if len(tokens) >= 3:
        return ".".join(tokens[:3])
    if len(tokens) == 2:
        return ".".join(tokens)
    return zpath.name.replace(".zip.partial", "")


def known_hashes() -> set[str]:
    known: set[str] = set()
    for path in CORPUS.glob("manifest*.csv"):
        try:
            with path.open(newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    sha = (row.get("sha256") or "").lower()
                    if len(sha) == 64:
                        known.add(sha)
        except Exception:  # noqa: BLE001
            continue
    return known


def concat_parts(parts_dir: Path, dest: Path) -> int:
    files = sorted(parts_dir.glob("*.part"))
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("wb") as out:
        for part in files:
            out.write(part.read_bytes())
    return dest.stat().st_size


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--min-mb", type=float, default=1.0, help="分片总量低于该值的 zip 跳过")
    args = ap.parse_args(argv)

    known = known_hashes()
    partial_dirs = sorted(p for p in SRC.glob("*.zip.parts") if p.is_dir())
    if not partial_dirs:
        print("没有 .parts 分片")
        return 1
    report = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
              "known_hashes": len(known), "archives": []}
    total_new = 0
    for parts_dir in partial_dirs:
        zipname = parts_dir.name[: -len(".parts")]
        partial = PARTIAL / f"{zipname}.partial"
        size = concat_parts(parts_dir, partial)
        if size < args.min_mb * 1024 * 1024:
            print(f"[跳过] {zipname}: 分片仅 {size / 1024 / 1024:.1f}MB")
            continue
        print(f"[抢救] {zipname}: {size / 1024 / 1024:.1f}MB（{len(list(parts_dir.glob('*.part')))} 片）")
        stats = {"zip": zipname, "partial_mb": round(size / 1024 / 1024, 1),
                 "entries": 0, "pe": 0, "dup": 0, "accepted": 0,
                 "families": {}, "bytes": 0}
        for name, blob in iter_truncated_zip(partial):
            stats["entries"] += 1
            if not valid_pe(blob):
                continue
            stats["pe"] += 1
            digest = hashlib.sha256(blob).hexdigest()
            if digest in known:
                stats["dup"] += 1
                continue
            known.add(digest)
            family = family_of(name, Path(zipname))
            stats["families"][family] = stats["families"].get(family, 0) + 1
            stats["accepted"] += 1
            stats["bytes"] += len(blob)
            if not args.dry_run:
                target_dir = OUT / family
                target_dir.mkdir(parents=True, exist_ok=True)
                (target_dir / f"{digest[:12]}_{Path(name).name}").write_bytes(blob)
        total_new += stats["accepted"]
        report["archives"].append(stats)
        print(f"   -> 条目 {stats['entries']} PE {stats['pe']} 重复 {stats['dup']} "
              f"新增 {stats['accepted']} 家族 {stats['families']}")
    report["total_new"] = total_new
    if not args.dry_run:
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"[输出] {REPORT}；本批新增 {total_new}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
