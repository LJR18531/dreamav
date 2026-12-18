"""多选目录对话框的 COM 接线测试（不弹 UI）。

只验证三件事：GUID 解析、IFileOpenDialog 能创建、选项位里确实设置了
``FOS_PICKFOLDERS | FOS_ALLOWMULTISELECT``。真正的多选交互需要人点，
不在自动化测试里假装覆盖。
"""
from __future__ import annotations

import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="仅 Windows COM")


def test_guid_parsing() -> None:
    from dreamav.gui_web import folder_picker as fp

    clsid = fp._guid(fp._CLSID_FILE_OPEN_DIALOG)
    assert clsid.Data1 == 0xDC1C5A9C
    assert clsid.Data2 == 0xE88A
    assert clsid.Data3 == 0x4DDE


def test_dialog_sets_multiselect_flags() -> None:
    from dreamav.gui_web import folder_picker as fp

    ole32 = fp._ole32()
    hr = ole32.CoInitialize(None)
    try:
        dialog, create_hr = fp._create_dialog(ole32)
        assert dialog, f"IFileOpenDialog 创建失败: 0x{create_hr & 0xFFFFFFFF:08X}"
        try:
            fp._configure_dialog(dialog, "测试多选")
            flags = fp._current_options(dialog)
            assert flags & fp._FOS_PICKFOLDERS
            assert flags & fp._FOS_ALLOWMULTISELECT
            assert flags & fp._FOS_FORCEFILESYSTEM
        finally:
            fp._release(dialog)
    finally:
        if hr in (0, 1):
            ole32.CoUninitialize()
