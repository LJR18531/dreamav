"""从 theZoo 样本库（GitHub ytisf/theZoo，已下载 144 个 zip）采集 PE 样本。

theZoo 的 zip 用密码 "infected" 保护；只解压、不执行；只接受 MZ+PE 头的
Windows 样本；按 zip 名（家族）落盘到 data/raw/wave10_thezoo/<家族>/。

用法：python tools/harvest_thezoo.py [--dry-run]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import struct
import sys
import time
import zipfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SRC = PROJECT / "data" / "raw" / "thezoo"
OUT = PROJECT / "data" / "raw" / "wave10_thezoo"
MANIFEST = PROJECT / "data" / "corpus" / "manifest_wave10_thezoo.csv"
REPORT = PROJECT / "data" / "reports" / "wave10_thezoo.json"
PASSWORDS = (b"infected", b"malware", b"virus")
MIN_BYTES = 1024
MZ = b"MZ"
PE = b"PE\x00\x00"


def valid_pe(blob: bytes) -> bool:
    if len(blob) < MIN_BYTES or blob[:2] != MZ:
        return False
    try:
        off = struct.unpack("<I", blob[0x3C:0x40])[0]
    except struct.error:
        return False
    return 0x40 <= off <= 0x400 and off + 0x1A <= len(blob) and blob[off : off + 4] == PE


def known_hashes() -> set[str]:
    known: set[str] = set()
    for path in (PROJECT / "data" / "corpus").glob("manifest*.csv"):
        try:
            with path.open(newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    sha = (row.get("sha256") or "").lower()
                    if sha:
                        known.add(sha)
        except Exception:  # noqa: BLE001
            continue
    return known


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    zips = sorted(SRC.glob("*.zip"))
    known = known_hashes()
    rows: list[dict] = []
    stats = {"zips": len(zips), "pe": 0, "dup": 0, "non_pe": 0, "error": 0, "families": {}}
    for zpath in zips:
        family = zpath.stem.split("__")[0]
        try:
            zf = zipfile.ZipFile(zpath)
            names = [n for n in zf.namelist() if not n.endswith("/")]
        except zipfile.BadZipFile:
            stats["error"] += 1
            continue
        for name in names:
            blob = None
            for pw in PASSWORDS:
                try:
                    blob = zf.read(name, pwd=pw)
                    break
                except Exception:  # noqa: BLE001 - 换下一个密码
                    continue
            if blob is None:
                try:
                    blob = zf.read(name)
                except Exception:  # noqa: BLE001
                    stats["error"] += 1
                    continue
            if not valid_pe(blob):
                stats["non_pe"] += 1
                continue
            digest = hashlib.sha256(blob).hexdigest()
            if digest in known:
                stats["dup"] += 1
                continue
            known.add(digest)
            stats["pe"] += 1
            stats["families"][family] = stats["families"].get(family, 0) + 1
            rows.append(
                {"sha256": digest, "label": 1, "size": len(blob), "family": family,
                 "kind": "file", "locator": str(OUT / family / f"{digest[:12]}_{Path(name).name}")}
            )
            if not args.dry_run:
                target_dir = OUT / family
                target_dir.mkdir(parents=True, exist_ok=True)
                (target_dir / f"{digest[:12]}_{Path(name).name}").write_bytes(blob)
    if not args.dry_run:
        MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        with MANIFEST.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=["sha256", "label", "size", "family", "kind", "locator"])
            writer.writeheader()
            writer.writerows(rows)
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(
            json.dumps({"source": "GitHub ytisf/theZoo", "harvested_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                        "stats": stats}, ensure_ascii=False, indent=1),
            encoding="utf-8",
        )
    print(json.dumps(stats, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
