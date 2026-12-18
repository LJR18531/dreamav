"""固定样本自检：一键脱壳器的 UPX/报告/排序/落盘路径。

运行::

    .venv\\Scripts\\python.exe tools/test_oneclick_unpack.py

样本是 `data/cache/_emu_test/packed_notepad.exe`（upx 压过的 notepad）。缺失时
这里自己用 tools/upx 现场生成，不再依赖「先跑过 tools/test_packers.py」——
旧版直接 assert 样本存在，干净工作区里必挂。
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

from dreamav.packers.oneclick import OneClickUnpacker  # noqa: E402

UPX = ROOT / "tools" / "upx" / "upx-5.3.0-win64" / "upx.exe"
NOTEPAD = Path(r"C:\Windows\System32\notepad.exe")
SAMPLE = ROOT / "data" / "cache" / "_emu_test" / "packed_notepad.exe"


def ensure_sample() -> Path | None:
    if SAMPLE.exists() and SAMPLE.stat().st_size > 4096:
        return SAMPLE
    if not UPX.exists() or not NOTEPAD.exists():
        return None
    SAMPLE.parent.mkdir(parents=True, exist_ok=True)
    completed = subprocess.run(
        [str(UPX), "-q", "-f", "-o", str(SAMPLE), str(NOTEPAD)],
        capture_output=True, timeout=120,
    )
    if completed.returncode == 0 and SAMPLE.exists():
        return SAMPLE
    return None


def main() -> int:
    sample = ensure_sample()
    if sample is None:
        print(f"[跳过] 无法生成 UPX 样本（需要 {UPX.name} 与 notepad.exe）")
        return 0
    out = ROOT / "data" / "cache" / "_oneclick_selftest"
    shutil.rmtree(out, ignore_errors=True)
    report = OneClickUnpacker(max_depth=1, max_seconds=20.0, scan=False).unpack_file(sample, out)
    assert report.unpacked, report.to_dict()
    assert report.candidates, report.to_dict()
    top = report.candidates[0]
    assert top.valid_pe, top.to_dict()
    assert top.kind == "upx", top.to_dict()
    assert top.primary, top.to_dict()
    assert top.path and Path(top.path).exists(), top.to_dict()
    assert top.data[:2] == b"MZ", top.to_dict()
    report_json = out / "report.json"
    assert report_json.exists()
    payload = json.loads(report_json.read_text(encoding="utf-8"))
    assert payload["unpacked"] is True
    assert payload["candidates"][0]["valid_pe"] is True
    assert payload["candidates"][0]["primary"] is True
    print(
        f"PASS oneclick: {len(top.data)}B kind={top.kind} "
        f"changed={top.changed_ratio:.4f} json={report_json}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
