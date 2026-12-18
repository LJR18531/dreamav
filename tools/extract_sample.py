"""从恶意样本包中解出指定条目到临时文件，用于排查（用完请删除）。"""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ZIP = Path(r"E:\le\0Safe\my2dream\data\raw\malware\dataset4.zip")
OUT = Path(r"E:\le\0Safe\my2dream\data\cache\_probe_mal")


def main() -> int:
    index = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP) as zf:
        entries = [i for i in zf.infolist() if not i.is_dir() and 4096 < i.file_size < 2_000_000]
        if index >= len(entries):
            print(f"只有 {len(entries)} 个候选")
            return 1
        entry = entries[index]
        OUT.write_bytes(zf.read(entry))
    print(f"{OUT}  size={OUT.stat().st_size}  <- {entry.filename}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
