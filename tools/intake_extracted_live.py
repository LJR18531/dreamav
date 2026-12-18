"""处理已经解压到本地的 Live-Malware 目录（绕过 ConcatReader 在 2GB+ ZIP64 上的
随机读 OSError）。

用法：
  python tools/intake_extracted_live.py --dir data/raw/_tmp_extract/2026-04 --source samples-2026-04_source
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from intake_samples import DirArchive, Intake, log  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--source", required=True)
    args = ap.parse_args()
    root = Path(args.dir)
    if not root.is_absolute():
        root = ROOT / root
    names = [str(p.relative_to(root)).replace("\\", "/") for p in root.rglob("*") if p.is_file()]
    log(f"{root}: {len(names)} 个文件")
    intake = Intake(dry_run=False)
    if any(n.startswith("Binaries/") and n.endswith(".json") for n in names):
        intake.ingest_live_malware(DirArchive(root, names), args.source)
    else:
        # 非标准 tar：逐文件找 PE；外层目录名当 family
        for name in names:
            path = root / name
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if data[:2] != b"MZ":
                continue
            family = path.parent.name if len(path.parts) > 1 else args.source
            intake.expand(data, label=1, source=args.source, family=family, original=name, depth=0)
    intake.write_manifests()
    log(f"完成：新增恶意 {sum(1 for r in intake.rows if r['label'] == 1)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
