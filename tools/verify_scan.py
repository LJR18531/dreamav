"""端到端验证：用真实样本检查引擎判定是否合理。

恶意样本直接从 zip 读入内存（不落盘、不执行），良性样本取系统目录里的真实
文件，统计误报率。这是交付前必须跑的一步。
"""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import load_config
from dreamav.scan.engine import ScanEngine
from dreamav.scan.verdict import Verdict

MAL_DIR = Path(r"E:\le\0Safe\my2dream\data\raw\malware")


def main() -> int:
    engine = ScanEngine(load_config(), use_cnn=False)
    for note in engine.load_notes:
        print(f"[引擎] {note}")
    print()

    # ---------- 1. 真实恶意样本（内存中读取，不落盘） ----------
    zip_path = None
    for candidate in sorted(MAL_DIR.glob("*.zip")):
        try:
            with zipfile.ZipFile(candidate) as zf:
                zf.infolist()
            zip_path = candidate
            break
        except zipfile.BadZipFile:
            continue  # 仍在下载中的包会被跳过
    if zip_path is None:
        print("[跳过] 没有完整的恶意样本包")
        return 1
    with zipfile.ZipFile(zip_path) as zf:
        entries = [i for i in zf.infolist() if not i.is_dir()]
        # 取 5 个样本，避开极端小的
        picked = [e for e in entries if 4096 < e.file_size < 4 * 1024 * 1024][:5]
        print(f"[恶意样本] 来自 {zip_path.name}，抽查 {len(picked)} 个：")
        hits = 0
        for entry in picked:
            data = zf.read(entry)
            result = engine.scan_bytes(data, label=f"{zip_path.name}::{entry.filename}")
            mark = "✓" if result.verdict is Verdict.MALICIOUS else "✗"
            if result.verdict is Verdict.MALICIOUS:
                hits += 1
            print(f"  {mark} {result.verdict.value:10s} score={result.score:.4f} "
                  f"tree={(result.engines.get('tree') or 0):.4f}  {entry.filename[-48:]}")
            for reason in result.reasons[:3]:
                print(f"       · {reason}")
        print(f"  检出 {hits}/{len(picked)}")

    # ---------- 2. 良性系统文件（误报率） ----------
    sys32 = Path(r"C:\Windows\System32")
    benign = [p for p in sorted(sys32.glob("*.dll"))][:150]
    print(f"\n[良性样本] {len(benign)} 个系统 DLL：")
    fp = 0
    suspicious = 0
    for path in benign:
        result = engine.scan_file(path)
        if result.verdict is Verdict.MALICIOUS:
            fp += 1
            print(f"  误杀 score={result.score:.4f} {path.name}")
        elif result.verdict is Verdict.SUSPICIOUS:
            suspicious += 1
    print(f"  恶意误报 {fp}/{len(benign)}（{fp / max(1, len(benign)) * 100:.2f}%）"
          f"  可疑 {suspicious}")

    print("\n[统计]", engine.stats)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
