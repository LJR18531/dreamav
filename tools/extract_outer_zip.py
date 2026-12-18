"""把 Live-Malware 的 2GB+ zip 分卷先整体解到临时目录，再用 intake_extracted_live 处理。

原因：ConcatReader 在 2GB+ ZIP64 的随机读上偶发 OSError(22)，顺序 extract 正常。

用法：python tools/extract_outer_zip.py --month 2026-05 --out data/raw/_tmp_extract/2026-05
"""
from __future__ import annotations

import argparse
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from intake_samples import ConcatReader  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--month", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    parts = sorted((ROOT / "exe").glob(f"Samples-{args.month}.zip.part*"))
    if not parts:
        raise SystemExit(f"no parts for {args.month}")
    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True, exist_ok=True)
    reader = ConcatReader(parts)
    try:
        with zipfile.ZipFile(reader) as zf:
            count = 0
            for info in zf.infolist():
                if info.is_dir():
                    continue
                data = zf.read(info.filename)
                target = out / info.filename
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                count += 1
            print(f"{args.month}: extracted {count} files -> {out}")
    finally:
        reader.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
