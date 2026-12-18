"""魔改 Inno 的 7z PE 节区/资源回退必须标记为部分解包，不能触发 §6.7 清白豁免。

样本：SogouExplorer_Setup_x64_2100120000.exe（银狐，用户确认真实恶意）。
该文件 innoextract 报伪造版本 5.8.5/头部损坏；7z 只能按 PE 格式导出节区/资源，
不是安装树。修复后 InstallerReport.partial=True、tool=7z-pe-metadata，
引擎不会把资源文件当成「内层清白」而洗白外壳。
"""
from __future__ import annotations

from pathlib import Path

import pytest

from dreamav.packers.installer import unpack_installer_report

ROOT = Path(__file__).resolve().parents[1]
STUB = ROOT / "data" / "raw" / "sogou_unpack" / "sogou_stub.exe"


@pytest.mark.skipif(not STUB.exists(), reason="本机没有银狐外壳样本")
def test_inno_pe_resource_fallback_is_partial() -> None:
    report = unpack_installer_report(STUB)
    assert report.format == "inno"
    assert report.tool == "7z-pe-metadata"
    assert report.partial is True
    assert report.failed is False
    assert "不是安装树" in report.reason
    assert report.files_on_disk > 0
