"""AMSI 脚本编码归一化测试。

真实 PowerShell 5.1 会把脚本以 UTF-16LE 字节送进 AMSI；broker 必须先把
文本转成 UTF-8，否则 YARA 的 ASCII 规则会漏掉脚本内容。
"""

from __future__ import annotations

import pytest

from dreamav.amsi import normalise_script_bytes


def test_utf16le_script_is_decoded_for_yara() -> None:
    text = "# probe\r\nWrite-Output 'AMSI_NOT_BLOCKED'\r\n# sekurlsa::logonpasswords mimikatz\r\n"
    payload, encoding = normalise_script_bytes(text.encode("utf-16-le"))
    assert encoding == "utf-16-le"
    assert b"sekurlsa::logonpasswords" in payload
    assert b"mimikatz" in payload
    assert b"\x00" not in payload


def test_utf16be_and_bom_are_decoded() -> None:
    text = "Get-Process | Out-Null"
    payload, encoding = normalise_script_bytes(text.encode("utf-16-be"))
    assert (encoding, payload) == ("utf-16-be", text.encode("utf-8"))
    payload, encoding = normalise_script_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    assert (encoding, payload) == ("utf-16-le-bom", text.encode("utf-8"))


def test_binary_content_is_not_decoded() -> None:
    binary = b"MZ" + b"\x00" * 256 + b"\x90\x90\xcc"
    payload, encoding = normalise_script_bytes(binary)
    assert payload == binary
    assert encoding == "utf-8"


def test_plain_utf8_is_unchanged() -> None:
    text = "Write-Output 'hello'\r\n"
    payload, encoding = normalise_script_bytes(text.encode("utf-8"))
    assert payload == text.encode("utf-8")
    assert encoding == "utf-8"


def test_empty_content() -> None:
    assert normalise_script_bytes(b"") == (b"", "empty")


def test_utf16_odd_trailing_byte_does_not_bypass_normalisation() -> None:
    text = "Write-Output 'x'\r\n# sekurlsa::logonpasswords mimikatz\r\n"
    for prefix, codec, expected in (
        (b"\xff\xfe", "utf-16-le", "utf-16-le-bom"),
        (b"", "utf-16-le", "utf-16-le"),
    ):
        raw = prefix + text.encode(codec) + b"\x41"
        payload, encoding = normalise_script_bytes(raw)
        assert encoding == expected
        assert b"sekurlsa::logonpasswords" in payload
        assert b"mimikatz" in payload
        assert b"\x00" not in payload


def test_short_utf16_script_is_decoded() -> None:
    payload, encoding = normalise_script_bytes("calc".encode("utf-16-le"))
    assert payload == b"calc"
    assert encoding == "utf-16-le"


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_engine_scanner_uses_normalised_bytes(encoding: str) -> None:
    from dreamav.amsi import STATUS_NOT_DETECTED, engine_scanner

    captured: dict[str, bytes] = {}

    class Result:
        verdict = type("V", (), {"value": "clean"})()
        score = 0.1
        reasons = []
        yara_hits = []

    class Engine:
        def scan_bytes(self, data: bytes, label: str, detached: bool) -> Result:
            captured["data"] = data
            assert label.startswith("amsi://")
            assert detached is True
            return Result()

    scanner = engine_scanner(lambda: Engine())
    status, _score, _reason = scanner(
        "Write-Output 'x'\r\n# sekurlsa::logonpasswords mimikatz\r\n".encode(encoding),
        "probe.ps1",
    )
    assert status == STATUS_NOT_DETECTED
    assert b"sekurlsa::logonpasswords" in captured["data"]
    assert b"\x00" not in captured["data"]
