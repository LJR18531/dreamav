"""Static NDIS contract checks for DreamAVArp (no driver load required).

The 2026-12-26 host bugcheck occurred while NDIS completed an OID request for
the freshly installed DreamAVArp filter.  The driver had registered
pass-through FilterOidRequest/FilterDirectOidRequest handlers that forwarded
the caller's original NDIS_OID_REQUEST with NdisFOidRequest/
NdisFDirectOidRequest.  NDIS filter drivers must either leave the OID
callbacks NULL or clone the request with NdisAllocateCloneOidRequest, copy
the results back, and complete the original request.  DreamAVArp only
inspects Ethernet frames, so its OID callbacks stay NULL.

These tests are deliberately static: driver loading is not authorized on this
host and runtime verification belongs in an isolated test VM.
"""
from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "driver" / "DreamAVArp" / "Driver.c"
INSTALLER = ROOT / "driver" / "install-arp.ps1"


def _code_without_comments() -> str:
    text = DRIVER.read_text(encoding="utf-8")
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def _function_body(code: str, name: str) -> str:
    match = re.search(rf"\b{re.escape(name)}\s*\([^;]*\)\s*\{{", code, re.S)
    assert match, f"{name} definition not found"
    start = match.end() - 1
    depth = 0
    for index in range(start, len(code)):
        if code[index] == "{":
            depth += 1
        elif code[index] == "}":
            depth -= 1
            if depth == 0:
                return code[start:index + 1]
    raise AssertionError(f"unterminated {name}")


def test_arp_does_not_forward_original_oid_requests():
    code = _code_without_comments()
    # A forwarder must never pass the caller's request straight down or
    # complete it without the clone/copy-back workflow.  All six OID
    # callbacks are intentionally left NULL for this frame-only filter.
    for call in (
        r"\bNdisFOidRequest\s*\(",
        r"\bNdisFOidRequestComplete\s*\(",
        r"\bNdisFCancelOidRequest\s*\(",
        r"\bNdisFDirectOidRequest\s*\(",
        r"\bNdisFDirectOidRequestComplete\s*\(",
        r"\bNdisFCancelDirectOidRequest\s*\(",
    ):
        assert not re.search(call, code), f"unexpected OID forwarding call: {call}"
    for field in (
        "OidRequestHandler",
        "OidRequestCompleteHandler",
        "CancelOidRequestHandler",
        "DirectOidRequestHandler",
        "DirectOidRequestCompleteHandler",
        "CancelDirectOidRequestHandler",
    ):
        assert not re.search(rf"\.\s*{field}\s*=", code), (
            f"{field} must remain NULL so NDIS bypasses the ARP filter for OIDs"
        )
        assert not re.search(rf"\bDreamAVArp{field}\b", code)


def test_arp_receive_never_relinks_or_returns_resources_owned_chain():
    code = _code_without_comments()
    body = _function_body(code, "DreamAVArpReceiveNetBufferLists")
    guard = re.search(
        r"if\s*\(\(ReceiveFlags\s*&\s*NDIS_RECEIVE_FLAGS_RESOURCES\)\s*!=\s*0\)\s*"
        r"\{(?P<block>.*?)\n    \}",
        body,
        re.S,
    )
    assert guard, "receive path must have an explicit RESOURCES guard"
    block = guard.group("block")
    assert "NdisFIndicateReceiveNetBufferLists" in block
    assert "NumberOfNetBufferLists" in block
    assert "DreamAVArpAppendNbl" not in block
    assert "NdisFReturnNetBufferLists" not in block
    # The guard must run before the chain is split into allowed/drop lists.
    assert body.index(guard.group(0)) < body.index("DreamAVArpAppendNbl")


def test_arp_maps_send_complete_and_receive_return_flags():
    code = _code_without_comments()
    send = _function_body(code, "DreamAVArpSendCompleteFlags")
    recv = _function_body(code, "DreamAVArpReceiveReturnFlags")
    for symbol in (
        "NDIS_SEND_FLAGS_SINGLE_QUEUE",
        "NDIS_SEND_COMPLETE_FLAGS_SINGLE_QUEUE",
        "NDIS_SEND_FLAGS_SWITCH_SINGLE_SOURCE",
        "NDIS_SEND_COMPLETE_FLAGS_SWITCH_SINGLE_SOURCE",
        "NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL",
    ):
        assert symbol in send, f"send completion flags must preserve {symbol}"
    for symbol in (
        "NDIS_RECEIVE_FLAGS_SINGLE_QUEUE",
        "NDIS_RETURN_FLAGS_SINGLE_QUEUE",
        "NDIS_RECEIVE_FLAGS_SWITCH_SINGLE_SOURCE",
        "NDIS_RETURN_FLAGS_SWITCH_SINGLE_SOURCE",
        "NDIS_RETURN_FLAGS_DISPATCH_LEVEL",
    ):
        assert symbol in recv, f"receive return flags must preserve {symbol}"
    send_body = _function_body(code, "DreamAVArpSendNetBufferLists")
    recv_body = _function_body(code, "DreamAVArpReceiveNetBufferLists")
    assert "DreamAVArpSendCompleteFlags(SendFlags)" in send_body
    assert "DreamAVArpReceiveReturnFlags(ReceiveFlags)" in recv_body


def test_arp_installer_has_utf8_bom_for_windows_powershell_5():
    # Windows PowerShell 5.1 reads BOM-less scripts as ANSI.  The Chinese
    # messages in install-arp.ps1 previously produced parser errors before
    # netcfg could run.  A UTF-8 BOM keeps the installer parseable.
    assert INSTALLER.read_bytes().startswith(b"\xef\xbb\xbf")
