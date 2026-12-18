"""MSI 拆包退路与「按扩展名识别安装包」回归。

两个真实缺口：

1. 引擎在 ``should_unpack`` 判定里调用 ``detect_installer(data)`` 时没带文件名。
   Windows\\Installer 里的补丁 MSI（CFB 头但没有 MSI 标记串）因此识别不出来，
   整条拆包链路不触发（实测 45KB MSI：``unpacked=None``，报告里连"安装包"
   都不会出现）。
2. msiexec ``/a`` 管理安装失败时直接判失败、0 条目。真实样本里 1603/1619
   （没有可安装文件、缺 AdminExecuteSequence、CustomAction 条件不满足）很常见，
   此时 7z 仍能拆出 Binary 表自定义动作、内嵌 CAB 与 ``!_StringData``——
   失败不等于没证据。
"""
from __future__ import annotations

from pathlib import Path

import pytest

from dreamav.config import load_config
from dreamav.packers import installer as installer_mod
from dreamav.packers.installer import detect_installer, unpack_installer_report
from dreamav.scan.engine import ScanEngine

CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _write_msi(tmp_path: Path) -> Path:
    """最小的「CFB 头 + 填充」伪 MSI：没有 MSI 标记串，只能靠扩展名识别。"""
    path = tmp_path / "patch.msi"
    path.write_bytes(CFB_MAGIC + b"\x00" * 8192)
    return path


def test_msi_without_marker_needs_extension() -> None:
    data = CFB_MAGIC + b"\x00" * 512
    assert detect_installer(data) is None
    fmt = detect_installer(data, "patch.msi")
    assert fmt is not None and fmt.key == "msi"


def test_msiexec_failure_falls_back_to_7z_streams(tmp_path, monkeypatch) -> None:
    sample = _write_msi(tmp_path)

    def fake_msi(source, out, tools, timeout):
        return False, "msiexec", "msiexec 退出码 1603"

    def fake_7z(source, out, tools, timeout):
        out.mkdir(parents=True, exist_ok=True)
        (out / "!_StringData").write_bytes(b"CustomAction\x00" * 32)
        (out / "Binary").write_bytes(b"MZ" + b"\x00" * 128)
        return True, "7z", ""

    monkeypatch.setattr(installer_mod, "_extract_msi", fake_msi)
    monkeypatch.setattr(installer_mod, "_extract_7z", fake_7z)
    report = unpack_installer_report(sample, temp_dir=tmp_path / "work", allow_msiexec=True)
    assert report.attempted is True
    assert report.failed is False
    assert report.partial is True, "拆流不是安装树，必须标部分解包"
    assert report.tool.startswith("7z-msi-stream")
    assert len(report.entries) == 2
    assert any("1603" in note for note in report.notes), report.notes


def test_msiexec_disabled_also_marks_partial(tmp_path, monkeypatch) -> None:
    sample = _write_msi(tmp_path)

    def fake_7z(source, out, tools, timeout):
        out.mkdir(parents=True, exist_ok=True)
        (out / "!_Tables").write_bytes(b"\x00" * 64)
        return True, "7z", ""

    monkeypatch.setattr(installer_mod, "_extract_7z", fake_7z)
    report = unpack_installer_report(
        sample, temp_dir=tmp_path / "work", allow_msiexec=False
    )
    assert report.failed is False
    assert report.partial is True
    assert report.tool.startswith("7z-msi-stream")


def test_msiexec_and_7z_both_fail_reports_both(tmp_path, monkeypatch) -> None:
    sample = _write_msi(tmp_path)
    monkeypatch.setattr(
        installer_mod, "_extract_msi",
        lambda *a, **k: (False, "msiexec", "msiexec 退出码 1603"),
    )
    monkeypatch.setattr(
        installer_mod, "_extract_7z",
        lambda *a, **k: (False, "7z", "7z 退出码 2"),
    )
    report = unpack_installer_report(sample, temp_dir=tmp_path / "work", allow_msiexec=True)
    assert report.failed is True
    assert "1603" in report.reason and "7z" in report.reason, report.reason


def test_engine_passes_filename_into_installer_detection(tmp_path, monkeypatch) -> None:
    """引擎的 should_unpack 判定必须带文件名，否则真实 MSI 永远不进拆包。"""
    sample = _write_msi(tmp_path)
    seen: list[str | None] = []
    real = installer_mod.detect_installer

    def spy(data, filename=None):
        seen.append(filename)
        return real(data, filename)

    monkeypatch.setattr(installer_mod, "detect_installer", spy)
    engine = ScanEngine(
        load_config(), use_cnn=False, use_yara=False, use_hashes=False,
        use_tree=False, use_enzyme=True, use_packers=False,
    )
    engine.scan_file(sample)
    assert seen, "引擎根本没调用安装包探测"
    assert sample.name in seen, f"探测没拿到文件名: {seen}"
