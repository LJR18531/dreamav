"""Standalone checks for 1.6.0 registry query/enumerate bits in Partner Loader."""
from __future__ import annotations

import pytest

from dreamav.partner.backend import normalize_api_guard_event


@pytest.mark.parametrize("operation,op_name", [
    (0x800, "query_key"),
    (0x1000, "query_value"),
    (0x2000, "enumerate_key"),
    (0x4000, "enumerate_value"),
])
def test_partner_api_guard_decodes_query_operation_bits(operation, op_name):
    event = normalize_api_guard_event({
        "type": "registry", "type_code": 2, "caller_pid": 1234,
        "operation": operation, "action": "monitor",
        "caller": r"C:\Windows\System32\reg.exe",
        "target": r"\Registry\Machine\SECURITY\Policy\Secrets",
        "extra": "Default" if op_name == "query_value" else "",
        "flags": 0, "flag_names": [],
    })
    assert event is not None
    obj = event["object"]
    assert obj["operation_names"] == [op_name]
    assert obj["operation_name"] == op_name
    assert obj["value_name"] == ("Default" if op_name == "query_value" else "")
    assert "hive_file" not in obj
    assert "new_name" not in obj


def test_partner_api_guard_mixed_query_and_lifecycle_bits():
    event = normalize_api_guard_event({
        "type": "registry", "type_code": 2, "caller_pid": 1234,
        "operation": 0x400 | 0x800 | 0x2000, "action": "monitor", "flags": 0,
        "flag_names": [], "target": r"\Registry\Machine\SAM",
        "extra": "",
    })
    assert event is not None
    assert event["object"]["operation_names"] == [
        "save_key", "query_key", "enumerate_key"]
    assert event["object"]["hive_file"] == ""