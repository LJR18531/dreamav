"""实时快扫：引导链/分区表破坏字符串样本升级为深度扫描。"""
from __future__ import annotations

import pytest

from dreamav import rust_core

pytestmark = pytest.mark.skipif(
    not rust_core.available(),
    reason="deployed dreamav_core.dll is unavailable",
)


def test_boot_destruction_strings_escalate_realtime_scan(tmp_path):
    sample = tmp_path / "boot-wiper.txt"
    sample.write_text(
        "mountvol X: /S\n"
        "bcdedit /delete {current} /f\n"
        "bootrec /fixmbr\n",
        encoding="utf-8",
    )
    result = rust_core.realtime_scan(sample)
    assert "boot_chain_destruction_strings" in result["risk_flags"]
    assert result["needs_deep_scan"] is True
    assert result["recommended"] == "deep_scan"


def test_benign_disk_enumeration_does_not_escalate(tmp_path):
    sample = tmp_path / "disk-info.txt"
    sample.write_text(
        "mountvol X: /D\n"
        "diskpart list disk\n"
        "Get-Volume\n",
        encoding="utf-8",
    )
    result = rust_core.realtime_scan(sample)
    assert "boot_chain_destruction_strings" not in result["risk_flags"]
    assert result["recommended"] == "fast_clean"
