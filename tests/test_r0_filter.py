"""R0 minifilter client tests (no driver/admin required)."""
from __future__ import annotations

import ctypes
from pathlib import Path

import pytest

from dreamav.r0.client import dos_to_native_path
from dreamav.r0.filter_client import (
    _Control,
    _FileMessage,
    _FilterMessageHeader,
    _FilterStatus,
    _ReplyPacket,
    FilterClient,
    FilterError,
    _message_dict,
    native_to_dos_path,
    probe_filter,
)


def test_filter_protocol_sizes() -> None:
    assert ctypes.sizeof(_FilterMessageHeader) == 16
    assert ctypes.sizeof(_FileMessage) == 4136
    assert ctypes.sizeof(_ReplyPacket) == 32
    assert ctypes.sizeof(_Control) == 2080
    assert _Control.path.offset == 32
    assert ctypes.sizeof(_FilterStatus) == 252
    assert _FilterStatus.protected_root_enabled.offset == 32
    assert _FilterStatus.protected_name_errors.offset == 40
    assert _FilterStatus.event_build_errors.offset == 100
    assert _FilterStatus.last_event_status.offset == 108
    assert _FilterStatus.open_sent.offset == 112
    assert _FilterStatus.last_close_status.offset == 140
    assert _FilterStatus.event_calls_open.offset == 144
    assert _FilterStatus.open_skipped_broker.offset == 160
    assert _FilterStatus.broker_pid.offset == 164
    assert _FilterStatus.open_skipped_self.offset == 172
    assert _FilterStatus.open_built.offset == 176
    assert _FilterStatus.last_open_ext.offset == 190
    assert _FilterStatus.last_reply_length.offset == 224
    assert _FilterStatus.last_reply_status.offset == 248


def test_native_to_dos_roundtrip() -> None:
    native = dos_to_native_path(r"C:\Windows\System32\notepad.exe")
    assert native_to_dos_path(native).lower() == r"c:\windows\system32\notepad.exe"
    assert native_to_dos_path(r"D:\already\dos.exe").lower() == r"d:\already\dos.exe"


def test_filter_message_conversion() -> None:
    raw = _FileMessage()
    raw.message_type = 1
    raw.operation = 1
    raw.process_id = 42
    raw.desired_access = 0x20
    raw.path = r"\Device\HarddiskVolume1\Windows\x.exe"
    raw.process_path = r"\Device\HarddiskVolume1\Windows\parent.exe"
    item = _message_dict(raw)
    assert item["message_type"] == "event"
    assert item["operation"] == "open" and item["process_id"] == 42
    assert item["native_path"].endswith(r"\x.exe")
    assert item["path"].startswith("\\Device\\") or item["path"].endswith(r"\x.exe")


def test_filter_client_unavailable_and_unopened() -> None:
    with pytest.raises(FilterError):
        FilterClient().read_event()
    info = probe_filter()
    assert isinstance(info.get("available"), bool)
    if not info["available"]:
        assert info.get("error")
