"""CLI: 一键脱壳（进程内模拟，不执行目标进程）。

示例::

    python tools/oneclick_unpack.py D:\\samples\\a.exe -o D:\\out
    python tools/oneclick_unpack.py a.exe b.exe -o D:\\out --depth 2 --scan
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav.packers.oneclick import OneClickUnpacker, oneclick_unpack  # noqa: E402


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    parser = argparse.ArgumentParser(description="DreamAV one-click unpacker")
    parser.add_argument("inputs", nargs="+", help="PE/container files")
    parser.add_argument("-o", "--output", help="output directory")
    parser.add_argument("--depth", type=int, default=2, help="recursive unpack depth (default 2)")
    parser.add_argument("--max-seconds", type=float, default=30.0, help="wall-clock budget per input")
    parser.add_argument("--scan", action="store_true", help="run ScanEngine on valid PE candidates")
    parser.add_argument("--upx", help="path to upx.exe (auto-detected by default)")
    parser.add_argument("--json", action="store_true", help="print full JSON to stdout")
    args = parser.parse_args()

    unpacker = OneClickUnpacker(
        upx_path=args.upx,
        max_depth=args.depth,
        max_seconds=args.max_seconds,
        scan=args.scan,
    )
    all_ok = False
    for item in args.inputs:
        input_path = Path(item)
        if args.output:
            output_dir = Path(args.output)
            if len(args.inputs) > 1:
                output_dir = output_dir / input_path.stem
        else:
            output_dir = None
        print(f"\n=== {input_path}")
        report = unpacker.unpack_file(input_path, output_dir)
        print(f"unpacked={report.unpacked} candidates={len(report.candidates)} "
              f"packers={', '.join(report.packers) or '-'} elapsed={report.elapsed_ms:.0f}ms")
        for index, candidate in enumerate(report.candidates):
            print(
                f"  [{index}] {candidate.kind:22s} {len(candidate.data):>10d}B "
                f"valid_pe={candidate.valid_pe} changed={candidate.changed_ratio:.4f} "
                f"confidence={candidate.confidence:.2f} primary={candidate.primary} "
                f"sha256={candidate.sha256[:16]}"
            )
            if candidate.scan:
                print(f"       scan={candidate.scan}")
            if candidate.path:
                print(f"       path={candidate.path}")
        for stage in report.stages:
            print(f"  stage {stage.get('stage'):16s} attempted={stage.get('attempted')} "
                  f"candidates={stage.get('candidates', 0)} {stage.get('elapsed_ms', 0):.0f}ms")
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=1))
        all_ok = all_ok or report.unpacked
    return 0 if all_ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
