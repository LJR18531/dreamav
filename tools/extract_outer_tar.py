"""把 Live-Malware 的 tar.gz 分卷先整体解到临时目录（2026-02/03）。

用法：python tools/extract_outer_tar.py --month 2026-02 --out data/raw/_tmp_extract/2026-02
"""
from __future__ import annotations

import argparse
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--month", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    parts = sorted((ROOT / "exe").glob(f"Samples-{args.month}.tar.gz.part*"))
    if not parts:
        raise SystemExit(f"no parts for {args.month}")
    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True, exist_ok=True)
    tmp_dir = ROOT / "data" / "raw" / "_tmp_tar"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f"{args.month}-", suffix=".tar.gz", dir=tmp_dir)
    try:
        with open(fd, "wb") as dst:
            for part in parts:
                with part.open("rb") as src:
                    for chunk in iter(lambda: src.read(1 << 20), b""):
                        dst.write(chunk)
        count = 0
        with tarfile.open(tmp_name, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                src = tf.extractfile(member)
                if src is None:
                    continue
                target = out / member.name
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("wb") as dst:
                    dst.write(src.read())
                count += 1
        print(f"{args.month}: extracted {count} files -> {out}")
    finally:
        Path(tmp_name).unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
