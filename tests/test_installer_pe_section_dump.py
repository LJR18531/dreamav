"""「脱壳后变成 .data / .reus」的回归：7z 的 PE 格式提取不是安装树。

7z 找不到可识别归档时会对 PE 走 PE 格式解析，输出就是节区名
（``.data``/``.text``/``.reus``…）与 ``.rsrc/ICON/…`` 资源目录。旧实现把它当
「解包成功」，于是报告声称「解出 N 个条目」、引擎再拿节区/资源当内层文件扫。
"""
from __future__ import annotations

from pathlib import Path

import pytest

from dreamav.packers.installer import (
    _pe_section_names,
    _seven_pe_metadata_dump,
    detect_installer_file,
    unpack_installer_report,
)

NOTEPAD = Path(r"C:\Windows\System32\notepad.exe")


@pytest.mark.skipif(not NOTEPAD.exists(), reason="本机没有 notepad.exe")
def test_pe_section_names_reads_real_pe() -> None:
    names = _pe_section_names(NOTEPAD)
    assert {".text", ".data", ".rsrc"} <= names


@pytest.mark.skipif(not NOTEPAD.exists(), reason="本机没有 notepad.exe")
def test_dump_detector_separates_sections_from_payload(tmp_path: Path) -> None:
    source = tmp_path / "sample.exe"
    source.write_bytes(NOTEPAD.read_bytes())

    dump_dir = tmp_path / "dump"
    dump_dir.mkdir()
    (dump_dir / ".data").write_bytes(b"x")
    (dump_dir / ".text").write_bytes(b"x")
    (dump_dir / ".rsrc").mkdir()
    detected, matched = _seven_pe_metadata_dump(dump_dir, source)
    assert detected is True
    assert ".data" in matched and ".text" in matched

    payload_dir = tmp_path / "payload"
    payload_dir.mkdir()
    for name in ("app.exe", "readme.txt", "data.bin", "resources"):
        (payload_dir / name).write_bytes(b"x")
    assert _seven_pe_metadata_dump(payload_dir, source)[0] is False


@pytest.mark.skipif(not NOTEPAD.exists(), reason="本机没有 notepad.exe")
def test_fake_generic_installer_is_not_reported_as_unpacked(tmp_path: Path) -> None:
    """普通 PE + 「Wise Installation」标记会被识别成 generic-sfx，但 7z 拆不出安装树。"""
    data = bytearray(NOTEPAD.read_bytes())
    marker = b"Wise Installation"
    data[0x400 : 0x400 + len(marker)] = marker
    fake = tmp_path / "fake_wise_setup.exe"
    fake.write_bytes(bytes(data))

    fmt = detect_installer_file(fake)
    assert fmt is not None and fmt.key == "generic-sfx"

    report = unpack_installer_report(fake, temp_dir=tmp_path / "work")
    assert report.failed is True, report.to_dict()
    assert report.files_on_disk == 0
    assert not report.entries
    assert "PE 节区/资源" in report.reason or "不是安装树" in report.reason
