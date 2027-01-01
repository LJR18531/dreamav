"""Standalone checks for 1.5.0 registry Hive operations in Partner Loader."""
from __future__ import annotations

import pytest

from dreamav.partner.backend import normalize_api_guard_event


@pytest.mark.parametrize("operation,op_name", [
    (0x80, "load_key"),
    (0x100, "unload_key"),
    (0x200, "replace_key"),
    (0x400, "save_key"),
])
def test_partner_api_guard_decodes_hive_operation_bits(operation, op_name):
    event = normalize_api_guard_event({
        "type": "registry", "type_code": 2, "caller_pid": 1234,
        "operation": operation, "action": "monitor",
        "caller": r"C:\Windows\System32\reg.exe",
        "target": r"\Registry\Machine\SAM",
        "extra": r"\??\C:\Users\Public\evil.hiv",
        "flags": 0, "flag_names": [],
    })
    assert event is not None
    obj = event["object"]
    assert obj["operation_names"] == [op_name]
    assert obj["operation_name"] == op_name
    assert obj["value_name"] == r"\??\C:\Users\Public\evil.hiv"
    assert obj["hive_file"] == r"\??\C:\Users\Public\evil.hiv"
    assert "new_name" not in obj


def test_partner_api_guard_rename_and_fallback_operation_names():
    rename = normalize_api_guard_event({
        "type": "registry", "type_code": 2, "caller_pid": 1234,
        "operation": 0x10, "action": "monitor", "flags": 0, "flag_names": [],
        "target": r"\Registry\User\S-1-5-21\Software\Old",
        "extra": "NewKey",
    })
    assert rename is not None
    assert rename["object"]["operation_names"] == ["rename_key"]
    assert rename["object"]["new_name"] == "NewKey"
    assert "hive_file" not in rename["object"]

    combined = normalize_api_guard_event({
        "type": "registry", "type_code": 2, "caller_pid": 1234,
        "operation": 0x400 | 0x200, "action": "monitor", "flags": 0,
        "flag_names": [], "target": r"\Registry\Machine\SYSTEM",
        "extra": r"\??\C:\Temp\system.hiv",
    })
    assert combined is not None
    assert combined["object"]["operation_names"] == ["replace_key", "save_key"]
    assert combined["object"]["hive_file"] == r"\??\C:\Temp\system.hiv"