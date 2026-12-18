"""CLI 目录扫描必须**默认递归**（config scan.recursive=true）。

回归 2026-11-21 的缺陷：`dreamav scan <父目录>` 不传 --recursive 时，旧实现把
recursive=False 硬塞给引擎，只扫顶层；顶层只有子目录时直接报「没有可扫描的文件」，
用户会以为目录是空的。这里用真实子进程跑一次最小目录树。
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_cli_scan_recursive_by_default(tmp_path: Path) -> None:
    nested = tmp_path / "outer" / "inner"
    nested.mkdir(parents=True)
    sample = nested / "sample.bin"
    sample.write_bytes(b"MZ" + b"\x00" * 62 + b"hello")
    out = tmp_path / "out.json"

    cmd = [
        sys.executable, "-m", "dreamav", "scan", str(tmp_path / "outer"),
        "--json-out", str(out), "--quiet",
        "--no-tree", "--no-cnn", "--no-yara", "--no-hashes",
    ]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=300)
    assert proc.returncode == 0, f"exit={proc.returncode} stderr={proc.stderr[-800:]}"
    payload = json.loads(out.read_text(encoding="utf-8"))
    paths = [Path(item["path"]).resolve() for item in payload]
    assert sample.resolve() in paths, f"子目录里的文件没有被扫描: {paths}"
