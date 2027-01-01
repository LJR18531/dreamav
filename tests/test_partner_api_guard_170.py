"""Standalone checks for 1.7.0 registry open/metadata/security bits in Partner Loader."""
from __future__ import annotations

import pytest

from dreamav.partner.backend import normalize_api_guard_event


@pytest.mark.parametrize("operation,op_name", [
    (0x8000, "open_key"),
    (0x10000, "set_information_key"),
    (0x20000, "query_security"),
])
def test_partner_api_guard_decodes_170_operation_bits(operation, op_name):
    event = normalize_api_guard_event({
        "type": "registry", "type_code": 2, "caller_pid": 1234,
        "operation": operation, "action": "monitor",
        "caller": r"C:\Windows\System32\reg.exe",
        "target": r"\Registry\Machine\SAM\SAM\Domains\Account",
        "extra": "", "flags": 0, "flag_names": [],
    })
    assert event is not None
    obj = event["object"]
    assert obj["operation_names"] == [op_name]
    assert obj["operation_name"] == op_name
    assert obj["value_name"] == ""
    assert "hive_file" not in obj
    assert "new_name" not in obj


def test_partner_api_guard_mixed_170_and_legacy_bits():
    event = normalize_api_guard_event({
        "type": "registry", "type_code": 2, "caller_pid": 1234,
        "operation": 0x7FF | 0x8000 | 0x10000 | 0x20000,
        "action": "monitor", "flags": 0, "flag_names": [],
        "target": r"\Registry\Machine\SAM", "extra": "",
    })
    assert event is not None
    obj = event["object"]
    names = obj["operation_names"]
    assert names[-3:] == ["open_key", "set_information_key", "query_security"]
    assert names[0] == "set_value" and names[-4] == "save_key"
    assert obj.get("hive_file", "") == ""
    assert obj.get("new_name", "") == ""