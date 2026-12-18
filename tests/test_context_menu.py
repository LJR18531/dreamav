from __future__ import annotations

from dreamav.shell import context_menu


def test_command_quotes_exe_and_target() -> None:
    command = context_menu._command(r"C:\Program Files\DreamAV\DreamAV.exe", r"D:\a b\sample.exe")
    assert command.startswith('"C:\\Program Files\\DreamAV\\DreamAV.exe"')
    assert 'scan "D:\\a b\\sample.exe" --quiet' in command


def test_status_shape_without_frozen_exe() -> None:
    status = context_menu.status()
    assert status["ok"] is True
    assert status["available"] in (True, False)
    assert "enabled" in status
