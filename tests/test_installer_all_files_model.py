from __future__ import annotations

from pathlib import Path

from dreamav.packers.emu_worker import _run_installer_scan
from tests.test_pyinstaller_installer import build_archive, fake_pe


def test_every_inner_file_is_fed_to_model(tmp_path: Path) -> None:
    """安装包内 PE / 文本 / 二进制 / 脚本都要有模型结果，不能只扫 PE。"""
    data = build_archive([
        ("tools/a.exe", fake_pe(b"aaa"), True, b"b"),
        ("docs/readme.txt", b"hello world " * 200, False, b"b"),
        ("assets/data.bin", bytes(range(256)) * 60, False, b"b"),
        ("main.py", b"print('hello')\n", False, b"b"),
    ])
    report, inner = _run_installer_scan(data, {
        "installer_max_entries": 0,
        "installer_max_bytes": 0,
        "installer_timeout_seconds": 120,
        "temp_dir": str(tmp_path / "work"),
        "installer_inner_workers": 2,
        "installer_all_files_model": True,
    })
    scan = report["installer_scan"]
    assert scan["entry_total"] == 4
    assert scan["model_fed"] == 4, inner
    assert scan["model_errors"] == 0
    assert scan["data_scanned"] >= 1
    kinds = {str(item.get("kind")) for item in inner}
    assert {"pe", "script", "data"} <= kinds
    for item in inner:
        assert item.get("model_fed") is True
        assert "cnn" in item
    assert "逐文件喂模型 4 个" in " ".join(report["notes"])
