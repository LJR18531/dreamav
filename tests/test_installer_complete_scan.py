"""安装包「完整拆包 + 全量喂模型」回归：不限条数、新格式识别、内层逐文件扫。

不依赖 258MB 大样本：用合成 PyInstaller CArchive 造 60 个内层 PE，验证
``unpack_installer_bytes_tree`` 一条不落；再验证 worker 的完整扫描路径。
"""
from __future__ import annotations

from pathlib import Path

from dreamav.packers.installer import (
    cleanup_installer_workdir,
    detect_installer,
    unpack_installer_bytes_tree,
)
from tests.test_pyinstaller_installer import build_archive, fake_pe


def test_tree_api_returns_every_entry_without_count_cap(tmp_path: Path) -> None:
    entries = [(f"tools/tool{i:02d}.exe", fake_pe(f"inner-{i}".encode()), True, b"b")
               for i in range(60)]
    entries.append(("main.pyc", b"print(1)" * 50, True, b"s"))
    data = build_archive(entries)
    report, files = unpack_installer_bytes_tree(
        data, max_entries=0, max_total_bytes=0, temp_dir=tmp_path / "work",
    )
    try:
        assert report.failed is False, report.reason
        # 60 个内层 PE + 1 个 pyc，一条都不能少（旧实现默认只回报 48 条）
        assert len(files) == 61
        assert sum(1 for item in files if item.detected_type == "pe") == 60
        assert report.pe_count == 60
        assert report.skipped == 0
    finally:
        workdir = report.workdir
        cleanup_installer_workdir(report)
    assert workdir and not Path(workdir).exists()


def test_generic_installer_markers_detected() -> None:
    stub = bytearray(fake_pe(b"stub"))
    stub[0x200:0x200 + len(b"Wise Installation")] = b"Wise Installation"
    fmt = detect_installer(bytes(stub), "wise_setup.exe")
    assert fmt is not None and fmt.key == "generic-sfx"
    assert "Wise" in fmt.label


def test_appx_detected_by_suffix_and_manifest() -> None:
    blob = b"PK\x03\x04" + b"AppxManifest.xml" + b"\x00" * 256
    fmt = detect_installer(blob, "app.msix")
    assert fmt is not None and fmt.key == "appx"
    fmt2 = detect_installer(blob, "app.bin")
    assert fmt2 is not None and fmt2.key == "appx"


def test_worker_scores_every_inner_pe(tmp_path: Path) -> None:
    from dreamav.packers.emu_worker import _run_installer_scan

    data = build_archive([
        ("tools/a.exe", fake_pe(b"aaa"), True, b"b"),
        ("tools/b.exe", fake_pe(b"bbb"), True, b"b"),
        ("docs/readme.txt", b"hello" * 200, False, b"b"),
    ])
    report, inner = _run_installer_scan(data, {
        "installer_max_entries": 0,
        "installer_max_bytes": 0,
        "installer_timeout_seconds": 120,
        "temp_dir": str(tmp_path / "work"),
        "installer_inner_dedupe": True,
        "installer_inner_workers": 2,
    })
    assert report["installers"][0]["format"] == "pyinstaller"
    inner_files = report["installers"][0].get("entry_list") or []
    assert inner_files, "安装包报告必须带内层路径"
    assert any(str(item.get("inner_path") or "").endswith("_a.exe")
               for item in inner_files)
    assert report["installer_scan"]["pe_total"] == 2
    assert report["installer_scan"]["entry_total"] == 3
    pe_items = [item for item in inner if item.get("kind") == "pe"]
    assert len(pe_items) == 2, "两个内层 PE 都必须喂模型，不能只扫前 48 个"
    for item in pe_items:
        assert item["verdict"] in ("clean", "suspicious", "malicious")


def test_installer_scan_dedupes_identical_inner_files(tmp_path: Path) -> None:
    from dreamav.packers.emu_worker import _run_installer_scan

    same = fake_pe(b"duplicate-content")
    data = build_archive([
        ("tools/a.exe", same, True, b"b"),
        ("tools/b.exe", same, True, b"b"),
        ("docs/readme.txt", b"hello" * 200, False, b"b"),
    ])
    report, inner = _run_installer_scan(data, {
        "installer_max_entries": 0,
        "installer_max_bytes": 0,
        "installer_timeout_seconds": 120,
        "temp_dir": str(tmp_path / "work"),
        "installer_inner_dedupe": True,
        "installer_inner_workers": 1,
    })
    pe_items = [item for item in inner if item.get("kind") == "pe"]
    assert len(pe_items) == 2
    assert sum(1 for item in pe_items if item.get("deduped")) == 1
