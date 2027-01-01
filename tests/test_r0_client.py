"""R0 user-mode protocol/bridge tests. No driver load or admin required."""
from __future__ import annotations

import ctypes
from pathlib import Path

import pytest

from dreamav.r0 import bridge
from dreamav.r0.client import (
    DRIVER_HASH_BATCH,
    DRIVER_HASH_LEGACY_MAX,
    IOCTL_ADD_DRIVER_HASHES,
    IOCTL_BEGIN_DRIVER_HASHES,
    IOCTL_COMMIT_DRIVER_HASHES,
    IOCTL_GET_EVENT,
    IOCTL_GET_HANDLE_AUDIT_STATUS,
    IOCTL_GET_HANDLE_EVENT,
    IOCTL_CLEAR_HANDLE_EVENTS,
    IOCTL_GET_THREAD_GUARD,
    IOCTL_SET_THREAD_GUARD,
    IOCTL_GET_THREAD_EVENT,
    IOCTL_GET_THREAD_EVENT_V2,
    MAX_HANDLE_EVENTS,
    IOCTL_GET_KERNEL_SELF_PROTECTION,
    IOCTL_GET_MEMORY_STATUS,
    IOCTL_GET_PROCESS_PPL,
    IOCTL_GET_PROCESS_EVENT,
    IOCTL_GET_SELF_PROTECTION,
    IOCTL_GET_STATUS,
    IOCTL_SET_DRIVER_HASHES,
    IOCTL_SET_KERNEL_SELF_PROTECTION,
    IOCTL_SET_PROCESS_PPL,
    IOCTL_SCAN_MEMORY,
    IOCTL_TERMINATE_PROCESS,
    IOCTL_TERMINATE_THREAD,
    MEMORY_SIG_MZ,
    MEMORY_SIG_PE,
    R0Client,
    R0Error,
    _Event,
    _DriverHashInput,
    _DriverHashBatchInput,
    _DriverHashBeginInput,
    _DriverPolicyStatus,
    _ImageAuditStatus,
    _ImageEvent,
    _KernelSelfProtectionInput,
    _KernelSelfProtectionOutput,
    _KeyInput,
    _MemoryFinding,
    _MemoryScanInput,
    _MemoryScanOutput,
    _MemoryStatus,
    _MemoryTerminateInput,
    _MemoryTerminateOutput,
    _PathInput,
    _ProcessIdInput,
    _ProcessPplInput,
    _ProcessPplOutput,
    _ProtectionStatus,
    _SelfProtectionInput,
    _SelfProtectionOutput,
    _Status,
    _ThreadTerminateInput,
    _ThreadTerminateOutput,
    _ThreadEvent,
    _ThreadEventV2,
    _ThreadGuardInput,
    _ThreadGuardStatus,
    _HandleAuditStatus,
    _HandleEvent,
    _Version,
    _event_dict,
    _filetime_iso,
    dos_to_native_path,
    memory_confidence_label,
    memory_protection_label,
    memory_signature_text,
    native_registry_path,
    probe,
    split_registry_path,
)


class FakeClient:
    def __init__(self) -> None:
        self.keys: list[tuple[str, bool, str | None]] = []
        self.processes: list[str] = []
        self.allow_processes: list[str] = []
        self.mode: str | None = None
        self.cleared = False

    def clear_keys(self) -> None:
        self.cleared = True
        self.keys.clear()

    def add_key(self, key: str, subtree: bool = True,
                value: str | None = None) -> None:
        self.keys.append((key, subtree, value))

    def clear_processes(self) -> None:
        self.processes.clear()

    def add_process(self, path: str) -> None:
        self.processes.append(path)

    def add_allow_process(self, path: str) -> None:
        self.allow_processes.append(path)

    def clear_allow_processes(self) -> None:
        self.allow_processes.clear()

    def set_mode(self, mode: str) -> None:
        self.mode = mode


class FakeTarget:
    def __init__(self, key: str, kind: str = "hardening",
                 value_pattern: str | None = None, subtree: bool = True) -> None:
        self.key = key
        self.kind = kind
        self.value_pattern = value_pattern
        self.subtree = subtree


class FakeRule:
    def __init__(self, target: str, pattern: str, action: str) -> None:
        self.target = target
        self.pattern = pattern
        self.action = action
        self.enabled = True


class FakeRules:
    def __init__(self, targets=None, user_rules=None) -> None:
        self._targets = targets or []
        self.user_rules = user_rules or []

    def enabled_reg_targets(self):
        return list(self._targets)


def test_set_driver_hashes_packs_sha256() -> None:
    captured: dict[str, object] = {}

    def fake_ioctl(code, input_obj=None, output_size=0):
        captured["code"] = code
        captured["input"] = input_obj
        return bytes(32)

    client = R0Client.__new__(R0Client)
    client._require_write = lambda _action: None  # type: ignore[method-assign]
    client._ioctl = fake_ioctl  # type: ignore[method-assign]
    client.driver_policy = lambda: {}  # type: ignore[method-assign]
    digest = bytes(range(32))
    client.set_driver_hashes([digest])
    assert captured["code"] == IOCTL_SET_DRIVER_HASHES
    packed = captured["input"]
    assert isinstance(packed, _DriverHashInput)
    assert packed.count == 1
    assert bytes(packed.hashes[0]) == digest
    with pytest.raises(ValueError):
        client.set_driver_hashes([b"short"])


def test_set_driver_hashes_chunks_lists_above_legacy_limit() -> None:
    calls: list[tuple[int, object]] = []

    def fake_ioctl(code, input_obj=None, output_size=0):
        calls.append((code, input_obj))
        return b""

    client = R0Client.__new__(R0Client)
    client._require_write = lambda _action: None  # type: ignore[method-assign]
    client._ioctl = fake_ioctl  # type: ignore[method-assign]
    client.driver_policy = lambda: {"hash_count": 2050}  # type: ignore[method-assign]
    digests = [index.to_bytes(32, "little") for index in range(2050)]
    result = client.set_driver_hashes(digests)
    assert result["hash_count"] == 2050
    assert [code for code, _ in calls] == [
        IOCTL_BEGIN_DRIVER_HASHES,
        IOCTL_ADD_DRIVER_HASHES,
        IOCTL_ADD_DRIVER_HASHES,
        IOCTL_ADD_DRIVER_HASHES,
        IOCTL_COMMIT_DRIVER_HASHES,
    ]
    begin = calls[0][1]
    assert isinstance(begin, _DriverHashBeginInput) and begin.total == 2050
    batches = [obj for _, obj in calls[1:-1]]
    assert all(isinstance(batch, _DriverHashBatchInput) for batch in batches)
    assert [batch.count for batch in batches] == [1016, 1016, 18]
    assert bytes(batches[0].hashes[0]) == digests[0]
    assert bytes(batches[-1].hashes[17]) == digests[-1]
    assert DRIVER_HASH_BATCH == 1016


def test_set_driver_hashes_dedupes_and_has_no_fixed_capacity() -> None:
    calls: list[int] = []

    def fake_ioctl(code, input_obj=None, output_size=0):
        calls.append(code)
        return b""

    client = R0Client.__new__(R0Client)
    client._require_write = lambda _action: None  # type: ignore[method-assign]
    client._ioctl = fake_ioctl  # type: ignore[method-assign]
    client.driver_policy = lambda: {}  # type: ignore[method-assign]
    digest = bytes(range(32))
    client.set_driver_hashes([digest, digest])
    assert calls == [IOCTL_SET_DRIVER_HASHES]
    assert DRIVER_HASH_LEGACY_MAX == 1024
    # 超过旧 8192 槽的名单也必须能上传（无固定上限）。
    calls.clear()
    many = [index.to_bytes(32, "little") for index in range(9000)]
    client.set_driver_hashes(many)
    add_calls = [code for code in calls if code == IOCTL_ADD_DRIVER_HASHES]
    assert len(add_calls) == 9  # 8*1016 + 872
    assert calls[0] == IOCTL_BEGIN_DRIVER_HASHES
    assert calls[-1] == IOCTL_COMMIT_DRIVER_HASHES


def test_protocol_struct_sizes_match_driver() -> None:
    assert ctypes.sizeof(_Version) == 20
    assert ctypes.sizeof(_Status) == 40
    assert ctypes.sizeof(_ProtectionStatus) == 24
    assert ctypes.sizeof(_ProcessIdInput) == 4
    assert ctypes.sizeof(_ImageAuditStatus) == 20
    assert ctypes.sizeof(_ImageEvent) == 2064
    assert _ImageEvent.image_path.offset == 16
    assert ctypes.sizeof(_PathInput) == 2056
    assert ctypes.sizeof(_KeyInput) == 2572
    assert ctypes.sizeof(_Event) == 4640
    assert ctypes.sizeof(_MemoryStatus) == 48
    assert ctypes.sizeof(_MemoryScanInput) == 16
    assert ctypes.sizeof(_MemoryFinding) == 40
    assert ctypes.sizeof(_MemoryScanOutput) == 712
    assert _MemoryScanOutput.findings.offset == 72
    assert ctypes.sizeof(_MemoryTerminateInput) == 16
    assert ctypes.sizeof(_MemoryTerminateOutput) == 16
    assert ctypes.sizeof(_ThreadTerminateInput) == 32
    assert ctypes.sizeof(_ThreadTerminateOutput) == 16
    assert ctypes.sizeof(_SelfProtectionInput) == 16
    assert ctypes.sizeof(_SelfProtectionOutput) == 32
    assert ctypes.sizeof(_KernelSelfProtectionInput) == 8
    assert ctypes.sizeof(_KernelSelfProtectionOutput) == 48
    assert ctypes.sizeof(_ProcessPplInput) == 16
    assert ctypes.sizeof(_ProcessPplOutput) == 52
    assert IOCTL_SET_PROCESS_PPL != IOCTL_GET_PROCESS_PPL
    assert IOCTL_SET_PROCESS_PPL not in {
        IOCTL_SET_KERNEL_SELF_PROTECTION, IOCTL_GET_KERNEL_SELF_PROTECTION}
    assert IOCTL_GET_KERNEL_SELF_PROTECTION != IOCTL_SET_KERNEL_SELF_PROTECTION
    assert IOCTL_GET_KERNEL_SELF_PROTECTION not in {
        IOCTL_GET_SELF_PROTECTION, IOCTL_GET_STATUS, IOCTL_COMMIT_DRIVER_HASHES}
    assert ctypes.sizeof(_DriverPolicyStatus) == 32
    assert ctypes.sizeof(_DriverHashInput) == 32776
    assert _DriverHashInput.hashes.offset == 8
    assert ctypes.sizeof(_DriverHashBeginInput) == 8
    assert ctypes.sizeof(_DriverHashBatchInput) == 32520
    assert _DriverHashBatchInput.hashes.offset == 8
    assert IOCTL_SET_DRIVER_HASHES != IOCTL_GET_STATUS
    assert len({IOCTL_SET_DRIVER_HASHES, IOCTL_BEGIN_DRIVER_HASHES,
                IOCTL_ADD_DRIVER_HASHES, IOCTL_COMMIT_DRIVER_HASHES}) == 4
    assert IOCTL_GET_MEMORY_STATUS != IOCTL_SCAN_MEMORY
    assert IOCTL_SCAN_MEMORY != IOCTL_TERMINATE_PROCESS
    assert IOCTL_TERMINATE_PROCESS != IOCTL_TERMINATE_THREAD
    assert IOCTL_GET_SELF_PROTECTION != IOCTL_TERMINATE_THREAD


def test_memory_signature_labels() -> None:
    assert memory_signature_text(MEMORY_SIG_MZ | MEMORY_SIG_PE).startswith("MZ/PE")
    assert memory_confidence_label(95) == "high"
    assert memory_confidence_label(40) == "low"
    assert memory_protection_label(0x40) == "RWX"
    assert memory_protection_label(0x20) == "RX"


def test_scan_process_memory_parses_kernel_output(monkeypatch: pytest.MonkeyPatch) -> None:
    output = _MemoryScanOutput()
    output.process_id = 4321
    output.scanned_regions = 12
    output.suspicious_regions = 1
    output.count = 1
    output.create_time = 133000000000000000
    finding = output.findings[0]
    finding.base_address = 0x10000000
    finding.region_size = 4096
    finding.protect = 0x40
    finding.mem_type = 0x20000
    finding.signature = MEMORY_SIG_MZ | MEMORY_SIG_PE
    finding.confidence = 95
    raw = bytes(output)
    client = R0Client()
    client._handle = 123
    monkeypatch.setattr(client, "_ioctl", lambda *_args, **_kwargs: raw)
    result = client.scan_process_memory(4321, deep=True)
    assert result["ok"] is True
    assert result["scanned_regions"] == 12
    assert result["findings"][0]["address"] == 0x10000000
    assert result["findings"][0]["confidence"] == "high"
    assert result["findings"][0]["backend"] == "kernel"


def test_kernel_terminate_parses_output(monkeypatch: pytest.MonkeyPatch) -> None:
    output = _MemoryTerminateOutput()
    output.process_id = 4321
    output.terminated = 1
    raw = bytes(output)
    client = R0Client()
    client._handle = 123
    monkeypatch.setattr(client, "_ioctl", lambda *_args, **_kwargs: raw)
    result = client.terminate_process(4321, create_time=133000000000000000)
    assert result["ok"] is True
    assert result["terminated"] is True
    assert result["process_id"] == 4321


def test_kernel_terminate_thread_parses_output(monkeypatch: pytest.MonkeyPatch) -> None:
    output = _ThreadTerminateOutput()
    output.process_id = 4321
    output.thread_id = 8765
    output.terminated = 1
    raw = bytes(output)
    client = R0Client()
    client._handle = 123
    monkeypatch.setattr(client, "_ioctl", lambda *_args, **_kwargs: raw)
    result = client.terminate_thread(
        4321, 8765, process_create_time=133000000000000000,
        thread_create_time=133000000000000001)
    assert result["ok"] is True
    assert result["terminated"] is True
    assert result["thread_id"] == 8765


def test_self_protection_status_and_set(monkeypatch: pytest.MonkeyPatch) -> None:
    status = _SelfProtectionOutput()
    status.process_id = 4321
    status.protection = 0x31
    status.signature_level = 7
    status.section_signature_level = 7
    status.applied = 1
    raw = bytes(status)
    client = R0Client()
    client._handle = 123
    monkeypatch.setattr(client, "_ioctl", lambda *_args, **_kwargs: raw)
    state = client.self_protection_status()
    assert state["ok"] is True
    assert state["protection_hex"] == "0x31"
    assert state["applied"] is True

    result = client.set_self_protection(True)
    assert result["ok"] is True
    assert result["protection"] == 0x31


def test_kernel_self_protection_status_and_set(monkeypatch: pytest.MonkeyPatch) -> None:
    output = _KernelSelfProtectionOutput()
    output.active = 1
    output.process_id = 4321
    output.self_protected = 1
    output.protection_mode = 1
    output.control_locked = 1
    output.unload_locked = 1
    output.control_rejected = 2
    output.enable_rejected = 1
    output.handle_access_reduced = 7
    output.protected_processes = 1
    output.registry_blocked = 3
    raw = bytes(output)
    client = R0Client()
    client._handle = 123
    calls: list[tuple] = []

    def _ioctl(code, request=None, output_size=0):
        calls.append((code, bytes(request) if request is not None else b"", output_size))
        return raw

    monkeypatch.setattr(client, "_ioctl", _ioctl)
    state = client.kernel_self_protection_status()
    assert state["ok"] is True
    assert state["active"] is True and state["process_id"] == 4321
    assert state["self_protected"] is True
    assert state["control_locked"] is True and state["unload_locked"] is True
    assert state["control_rejected"] == 2 and state["enable_rejected"] == 1
    assert state["handle_access_reduced"] == 7
    assert state["registry_blocked"] == 3
    assert calls[-1][0] == IOCTL_GET_KERNEL_SELF_PROTECTION
    assert calls[-1][2] == 48

    result = client.set_kernel_self_protection(True)
    assert result["ok"] is True and result["active"] is True
    code, request, output_size = calls[-1]
    assert code == IOCTL_SET_KERNEL_SELF_PROTECTION and output_size == 48
    decoded = _KernelSelfProtectionInput.from_buffer_copy(request)
    assert decoded.enable == 1 and decoded.flags == 1


def test_version_reports_stubbed_self_protection_capability(monkeypatch: pytest.MonkeyPatch) -> None:
    client = R0Client()
    client._handle = 123

    def _version(value: int) -> bytes:
        raw = _Version()
        raw.protocol_version = 1
        raw.driver_version = value
        raw.max_keys = 128
        raw.max_process_rules = 64
        raw.max_events = 512
        return bytes(raw)

    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version(0x00000D0F))
    latest = client.version()
    assert latest["driver_version_text"] == "0.13.15"
    assert latest["self_protection"] is False
    assert latest["kernel_self_protection"] is False

    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version(0x00000D10))
    kernel = client.version()
    assert kernel["driver_version_text"] == "0.13.16"
    assert kernel["self_protection"] is False
    assert kernel["kernel_self_protection"] is True
    assert kernel["thread_terminate"] is False
    assert latest["thread_terminate"] is False
    assert latest["self_protection_ioctl"] is True
    assert latest["driver_hash_unlimited"] is True

    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version(0x00000D0E))
    legacy = client.version()
    assert legacy["self_protection"] is True
    assert legacy["thread_terminate"] is True
    assert legacy["self_protection_ioctl"] is True

    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version(0x00000D11))
    before_ppl = client.version()
    assert before_ppl["driver_version_text"] == "0.13.17"
    assert before_ppl["process_ppl"] is False

    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version(0x00000D12))
    with_ppl = client.version()
    assert with_ppl["driver_version_text"] == "0.13.18"
    assert with_ppl["process_ppl"] is False and with_ppl["process_ppl_ioctl"] is True
    assert with_ppl["registry_shield"] is False

    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version(0x00000D13))
    with_shield = client.version()
    assert with_shield["driver_version_text"] == "0.13.19"
    assert with_shield["process_ppl"] is False and with_shield["process_ppl_ioctl"] is True
    assert with_shield["registry_shield"] is True
    assert with_shield["thread_event_v2"] is False
    assert with_shield["handle_audit"] is False
    assert with_shield["remote_thread_guard"] is False
    assert with_shield["thread_guard_thread_handles"] is False

    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version(0x00000E00))
    audit = client.version()
    assert audit["driver_version_text"] == "0.14.0"
    assert audit["thread_event_v2"] is True
    assert audit["handle_audit"] is True
    assert audit["remote_thread_guard"] is True
    assert audit["thread_guard_thread_handles"] is False

    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version(0x00000F00))
    guard = client.version()
    assert guard["driver_version_text"] == "0.15.0"
    assert guard["remote_thread_guard"] is True
    assert guard["thread_guard_thread_handles"] is True


def test_process_ppl_decode_and_request_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    client = R0Client()
    seen: list[tuple[int, object]] = []

    def _output(**overrides):
        out = _ProcessPplOutput()
        out.process_id = 4321
        out.supported = 1
        out.applied = 1
        out.tracked = 1
        out.protection = 0x31
        out.signature_level = 7
        out.section_signature_level = 7
        out.original_protection = 0
        out.original_signature_level = 0
        out.original_section_signature_level = 0
        out.ntstatus = 0
        out.reason = 0
        for key, value in overrides.items():
            setattr(out, key, value)
        return bytes(out)

    def _fake_ioctl(code, request, *_args, **_kwargs):
        seen.append((code, request))
        return _output()

    monkeypatch.setattr(client, "_ioctl", _fake_ioctl)
    for confirmed in (False, True):
        with pytest.raises(R0Error, match="已停用"):
            client.set_process_ppl(4321, True, confirmed=confirmed)
    assert seen == []
    # Legacy status remains readable, without sending a request to enable it.
    result = client.get_process_ppl(4321)
    assert result["ok"] and result["applied"] and result["tracked"]
    assert result["process_id"] == 4321 and result["reason"] == "none"
    assert seen[0][0] == IOCTL_GET_PROCESS_PPL

    # Clear sends Enable=0, Level=0, Flags=0 and expects Applied=0.
    captured: list[tuple[int, object]] = []

    def _clear_ioctl(code, request, *a, **k):
        captured.append((code, request))
        return _output(applied=0, tracked=0, protection=0, signature_level=0,
                       section_signature_level=0, original_protection=0x31)

    monkeypatch.setattr(client, "_ioctl", _clear_ioctl)
    clear = client.set_process_ppl(4321, False)
    assert clear["ok"] is True and clear["applied"] is False
    assert clear["original_protection"] == 0x31
    code, request = captured[-1]
    assert code == IOCTL_SET_PROCESS_PPL
    assert request.enable == 0 and request.level == 0
    assert request.flags == 0

    # GET decodes unsupported responses without hiding the reason.
    monkeypatch.setattr(client, "_ioctl", lambda *a, **k: _output(
        supported=0, applied=0, tracked=0, protection=0, signature_level=0,
        section_signature_level=0, ntstatus=0xC00000BB, reason=1))
    status = client.get_process_ppl(4321)
    assert status["ok"] is False and status["supported"] is False
    assert status["reason"] == "unsupported"

    # A success response whose applied state disagrees with the request fails.
    monkeypatch.setattr(client, "_ioctl", lambda *a, **k: _output(applied=1, tracked=1))
    mismatch = client.set_process_ppl(4321, False)
    assert mismatch["ok"] is False and "applied=True expected=False" in mismatch["error"]

    for bad_pid in (0, -1, True, "123", None):
        with pytest.raises(ValueError):
            client.get_process_ppl(bad_pid)
    with pytest.raises(ValueError):
        client.set_process_ppl(4321, True, level="light")


def test_native_registry_path() -> None:
    sid = "S-1-5-21-1-2-3-1001"
    assert native_registry_path(r"HKLM\SOFTWARE\Demo") == r"\Registry\Machine\SOFTWARE\Demo"
    assert native_registry_path(r"HKCU\Software\Demo", sid=sid) == \
        rf"\Registry\User\{sid}\Software\Demo"
    assert native_registry_path(r"HKU\S-1-5-18\Software") == r"\Registry\User\S-1-5-18\Software"
    assert native_registry_path(r"HKCR\*\shell") == r"\Registry\Machine\Software\Classes\*\shell"
    assert native_registry_path(r"HKCU\Software\Demo|Value", sid=sid) == \
        rf"\Registry\User\{sid}\Software\Demo"
    with pytest.raises(ValueError):
        native_registry_path(r"HKEY_BOGUS\X")


def test_value_split_and_dos_native_path() -> None:
    assert split_registry_path(r"HKCU\Software\Demo|Value") == \
        (r"HKCU\Software\Demo", "Value")
    native = dos_to_native_path(r"C:\Windows\System32\notepad.exe")
    assert native.lower().startswith("\\device\\")
    assert native.endswith(r"\Windows\System32\notepad.exe")
    with pytest.raises(ValueError):
        dos_to_native_path(r"\\server\share\a.exe")


def test_path_input_rejects_nul_and_long_paths() -> None:
    from dreamav.r0.client import _key_input, _path_input

    item = _path_input(r"\Registry\Machine\X")
    assert item.path_chars == len(r"\Registry\Machine\X")
    key = _key_input(r"\Registry\Machine\X", "Value")
    assert key.path_chars == len(r"\Registry\Machine\X")
    assert key.value_chars == 5
    path_text = ctypes.wstring_at(
        ctypes.addressof(key) + _KeyInput.path.offset, key.path_chars)
    value_text = ctypes.wstring_at(
        ctypes.addressof(key) + _KeyInput.value_pattern.offset, key.value_chars)
    assert path_text == r"\Registry\Machine\X"
    assert value_text == "Value"
    with pytest.raises(ValueError):
        _path_input("a\x00b")
    with pytest.raises(ValueError):
        _path_input("x" * 1024)
    with pytest.raises(ValueError):
        _key_input(r"\Registry\Machine\X", "x" * 256)


def test_path_input_counts_utf16_code_units() -> None:
    from dreamav.r0.client import _key_input, _path_input

    non_bmp = chr(0x20000)
    path = r"\Registry\Machine\X" + non_bmp
    assert _path_input(path).path_chars == len(path) + 1
    assert _key_input(path, non_bmp).value_chars == 2
    with pytest.raises(ValueError):
        _path_input(non_bmp * 512)
    with pytest.raises(ValueError):
        _key_input(path, non_bmp * 128)


def test_event_conversion() -> None:
    raw = _Event()
    raw.type = 1
    raw.action = 2
    raw.process_id = 123
    raw.parent_process_id = 4
    raw.key_path = r"\Registry\Machine\X"
    raw.value_name = "V"
    raw.process_path = r"\Device\HarddiskVolume1\x.exe"
    raw.time = 132000000000000000
    item = _event_dict(raw)
    assert item["type"] == "registry" and item["action"] == "blocked"
    assert item["process_id"] == 123 and item["key_path"].endswith("\\X")
    assert _filetime_iso(0) == "" and _filetime_iso(132000000000000000).startswith("2019-")


def test_client_requires_open() -> None:
    with pytest.raises(R0Error):
        R0Client().status()
    with pytest.raises(ValueError):
        R0Client().add_key(r"HKCU\Software\Demo", value="Bad*Name")
    info = probe()
    assert isinstance(info.get("available"), bool)
    assert info.get("device")
    if not info["available"]:
        assert info.get("error")


def test_event_pops_require_write_access() -> None:
    # access bits live in bits 14-15 of the IOCTL code
    assert (IOCTL_GET_EVENT >> 14) & 0x3 == 0x3
    assert (IOCTL_GET_STATUS >> 14) & 0x3 == 0x1


def test_read_only_client_rejects_mutations_before_ioctl() -> None:
    client = R0Client(read_only=True)
    with pytest.raises(R0Error, match="只读连接"):
        client.add_key(r"HKCU\Software\Demo")
    with pytest.raises(R0Error, match="只读连接"):
        client.add_process(r"C:\Windows\System32\notepad.exe")
    with pytest.raises(R0Error, match="只读连接"):
        client.set_mode("block")
    with pytest.raises(R0Error, match="只读连接"):
        client.set_protection_mode("enabled")
    with pytest.raises(R0Error, match="只读连接"):
        client.add_protected_process(1234)
    with pytest.raises(R0Error, match="只读连接"):
        client.read_event()
    with pytest.raises(R0Error, match="只读连接"):
        client.drain_events(1)
    with pytest.raises(R0Error, match="只读连接"):
        client.drain_image_events(1)
    with pytest.raises(R0Error, match="只读连接"):
        client.drain_thread_events(1)
    with pytest.raises(R0Error, match="只读连接"):
        client.drain_handle_events(1)
    with pytest.raises(R0Error, match="只读连接"):
        client.clear_handle_events()
    with pytest.raises(R0Error, match="只读连接"):
        client.set_thread_guard(True)
    with pytest.raises(R0Error, match="只读连接"):
        client.clear_events()
    assert client.read_only is True


def test_bridge_status_marks_read_only() -> None:
    class Fake:
        read_only = True

        def status(self) -> dict:
            return {"mode": "monitor", "queued_events": 0}

    result = bridge.status(client=Fake())
    assert result["ok"] is True and result["read_only"] is True
    assert result["mode"] == "monitor"


def test_bridge_adds_hardening_and_value_level() -> None:
    fake = FakeClient()
    rules = FakeRules(targets=[
        FakeTarget(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
        FakeTarget(r"HKLM\SOFTWARE\Microsoft\Windows Defender", value_pattern="DisableAntiSpyware"),
        FakeTarget(r"HKCU\Software\Demo", kind="browser"),
    ], user_rules=[
        FakeRule("registry", r"HKCU\Software\Demo\*", "restore"),
        FakeRule("registry", r"HKCU\Software\Demo|Value", "restore"),
        FakeRule("registry", r"HKCU\Software\Demo|Bad*", "restore"),
        FakeRule("file", r"C:\x.exe", "alert"),
    ])
    result = bridge.sync_registry(rules, client=fake, replace=True)
    assert result["ok"] is True
    assert fake.cleared is True
    assert result["allowed"] and fake.allow_processes == result["allowed"]
    assert (r"\Registry\Machine\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            True, None) in fake.keys
    assert any(key.endswith(r"\Windows Defender") and value == "DisableAntiSpyware"
               for key, _subtree, value in fake.keys)
    assert any("只支持精确值名" in item["reason"] for item in result["skipped"])
    assert any(key.endswith(r"\Software\Demo") and value == "Value"
               for key, _subtree, value in fake.keys)
    assert not any(value == "Bad*" for _key, _subtree, value in fake.keys)


def test_bridge_process_only_exact_terminate() -> None:
    fake = FakeClient()
    exact = str(Path.cwd() / "bad.exe")
    rules = FakeRules(user_rules=[
        FakeRule("process", exact, "terminate"),
        FakeRule("process", exact, "suspend"),
        FakeRule("process", r"C:\Temp\*.exe", "terminate"),
    ])
    result = bridge.sync_processes(rules, client=fake, replace=True)
    assert result["ok"] is True
    assert fake.processes == [str(Path(exact).resolve())]
    assert len(result["skipped"]) == 2


def test_apply_mode() -> None:
    fake = FakeClient()
    assert bridge.apply_mode("block", client=fake)["ok"] is True
    assert fake.mode == "block"
    with pytest.raises(ValueError):
        R0Client().set_mode("invalid")


def test_cli_r0_probe_degrades_cleanly() -> None:
    import json
    import os
    import subprocess
    import sys

    root = Path(__file__).resolve().parent.parent
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [sys.executable, "-m", "dreamav", "r0", "probe"],
        cwd=root, env=env, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=40,
    )
    assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
    payload = json.loads(proc.stdout)
    assert isinstance(payload.get("available"), bool)
    assert payload.get("device")
    if not payload["available"]:
        assert payload.get("error")
    assert "Traceback" not in (proc.stderr or "")


def test_drain_thread_events_v2_and_legacy_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    client = R0Client()
    client._handle = 123
    v2 = _ThreadEventV2()
    v2.time = 133000000000000000
    v2.process_id = 400
    v2.thread_id = 401
    v2.creator_process_id = 4
    v2.creator_thread_id = 12
    v2.created = 1
    v2.flags = 0x3
    queue = [bytes(v2)]

    calls: list[int] = []

    def fake_v2(code: int, input_obj=None, output_size: int = 0) -> bytes:
        calls.append(code)
        if code != IOCTL_GET_THREAD_EVENT_V2:
            raise AssertionError(code)
        return queue.pop(0) if queue else b""

    monkeypatch.setattr(client, "_ioctl", fake_v2)
    items = client.drain_thread_events(4)
    assert len(items) == 1
    item = items[0]
    assert item["event_version"] == 2
    assert item["event"] == "created"
    assert (item["process_id"], item["thread_id"]) == (400, 401)
    assert (item["creator_process_id"], item["creator_thread_id"]) == (4, 12)
    assert item["remote_create"] is True and item["system_creator"] is True
    assert client._thread_v2 is True

    legacy_client = R0Client()
    legacy_client._handle = 123
    legacy = _ThreadEvent()
    legacy.time = 133000000000000001
    legacy.process_id = 500
    legacy.thread_id = 501
    legacy.created = 0
    legacy.reserved = 0
    legacy_queue = [bytes(legacy)]
    legacy_calls: list[int] = []

    def fake_legacy(code: int, input_obj=None, output_size: int = 0) -> bytes:
        legacy_calls.append(code)
        if code == IOCTL_GET_THREAD_EVENT_V2:
            raise R0Error("unsupported", 87)
        if code == IOCTL_GET_THREAD_EVENT:
            return legacy_queue.pop(0) if legacy_queue else b""
        raise AssertionError(code)

    monkeypatch.setattr(legacy_client, "_ioctl", fake_legacy)
    old_items = legacy_client.drain_thread_events(4)
    assert len(old_items) == 1
    assert old_items[0]["event_version"] == 1
    assert old_items[0]["event"] == "exited"
    assert old_items[0]["creator_process_id"] == 0
    assert old_items[0]["remote_create"] is False
    assert legacy_client._thread_v2 is False
    # The fallback is cached: subsequent polls go straight to the legacy IOCTL.
    legacy_calls.clear()
    assert legacy_client.drain_thread_events(1) == []
    assert legacy_calls == [IOCTL_GET_THREAD_EVENT]

    bad_client = R0Client()
    bad_client._handle = 123
    monkeypatch.setattr(bad_client, "_ioctl", lambda *_a, **_k: b"\x00" * 8)
    with pytest.raises(R0Error, match="长度无效"):
        bad_client.drain_thread_events(1)
    assert bad_client._thread_v2 is None


def test_handle_audit_events_clear_and_thread_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    client = R0Client()
    client._handle = 123
    status = _HandleAuditStatus()
    status.callback_registered = 1
    status.callback_status = 0
    status.queued_events = 2
    status.dropped_events = 3
    status.max_events = 256
    status.total_reduced = 9
    first = _HandleEvent()
    first.time = 133000000000000000
    first.caller_process_id = 10
    first.target_process_id = 20
    first.target_type = 1
    first.operation = 1
    first.original_access = 0x1FFFFF
    first.result_access = 0x1000
    first.flags = 0x1 | 0x4 | 0x8
    second = _HandleEvent()
    second.time = 133000000000000001
    second.caller_process_id = 11
    second.target_process_id = 21
    second.target_type = 2
    second.operation = 2
    second.original_access = 0x0002
    second.result_access = 0x0000
    second.flags = 0x2
    events = [bytes(first), bytes(second)]

    def fake_handle(code: int, input_obj=None, output_size: int = 0) -> bytes:
        if code == IOCTL_GET_HANDLE_AUDIT_STATUS:
            return bytes(status)
        if code == IOCTL_GET_HANDLE_EVENT:
            return events.pop(0) if events else b""
        if code == IOCTL_CLEAR_HANDLE_EVENTS:
            return b""
        raise AssertionError(code)

    monkeypatch.setattr(client, "_ioctl", fake_handle)
    audit_status = client.handle_audit_status()
    assert audit_status["callback_registered"] is True
    assert audit_status["queued_events"] == 2 and audit_status["dropped_events"] == 3
    assert audit_status["max_events"] == 256 and audit_status["total_reduced"] == 9
    items = client.drain_handle_events(MAX_HANDLE_EVENTS)
    assert len(items) == 2
    assert items[0]["target_type"] == "process" and items[0]["operation"] == "create"
    assert items[0]["original_access_hex"] == "0x001FFFFF"
    assert items[0]["result_access_hex"] == "0x00001000"
    assert items[0]["self_protected"] is True
    assert items[0]["protected_list"] is False
    assert items[0]["remote_thread_guard"] is True
    assert items[0]["thread_handle_guard"] is True
    assert items[1]["target_type"] == "thread" and items[1]["operation"] == "duplicate"
    assert items[1]["protected_list"] is True and items[1]["thread_handle_guard"] is False
    client.clear_handle_events()

    guard_state = {"enabled": 0, "remote": 5, "reduced": 7, "threads": 11}
    seen: list[tuple[int, object]] = []

    def fake_guard(code: int, input_obj=None, output_size: int = 0) -> bytes:
        seen.append((code, input_obj))
        if code == IOCTL_SET_THREAD_GUARD:
            assert isinstance(input_obj, _ThreadGuardInput)
            guard_state["enabled"] = 1 if input_obj.enabled else 0
            return b""
        if code == IOCTL_GET_THREAD_GUARD:
            raw = _ThreadGuardStatus()
            raw.enabled = guard_state["enabled"]
            raw.remote_threads_observed = guard_state["remote"]
            raw.cross_process_handle_reduced = guard_state["reduced"]
            raw.reserved[0] = guard_state["threads"]
            raw.callback_status = 0
            return bytes(raw)
        raise AssertionError(code)

    monkeypatch.setattr(client, "_ioctl", fake_guard)
    assert client.thread_guard_status()["enabled"] is False
    enabled = client.set_thread_guard(True)
    assert enabled["ok"] is True and enabled["enabled"] is True
    assert enabled["remote_threads_observed"] == 5
    assert enabled["cross_process_handle_reduced"] == 7
    assert enabled["thread_handles_reduced"] == 11
    assert isinstance(seen[1][1], _ThreadGuardInput) and seen[1][1].enabled == 1
    disabled = client.set_thread_guard(False)
    assert disabled["ok"] is True and disabled["enabled"] is False


def test_process_event_empty_queue_is_no_more_items_not_error(monkeypatch) -> None:
    """真实驱动 0.17.0 实测缺陷回归：进程事件队列空时 ERROR_NO_MORE_ITEMS 必须结束排空。"""
    import dreamav.r0.client as client_mod

    class _EmptyKernel32:
        @staticmethod
        def DeviceIoControl(*args, **kwargs):
            return 0

    monkeypatch.setattr(client_mod, "_kernel32", _EmptyKernel32())
    monkeypatch.setattr(client_mod.ctypes, "get_last_error", lambda: 259)
    client = R0Client()
    client._handle = 12345
    try:
        assert client._ioctl(IOCTL_GET_PROCESS_EVENT, output_size=8) == b""
        assert client.drain_process_events(8) == []
        with pytest.raises(R0Error):
            client._ioctl(IOCTL_GET_STATUS, output_size=8)
    finally:
        client._handle = None


def test_memory_guard_protocol_and_version_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    import dreamav.r0.client as client_mod

    assert client_mod.DRIVER_VERSION == 0x00001400
    assert ctypes.sizeof(client_mod._ShredInput) == 2080
    assert ctypes.sizeof(client_mod._ShredOutput) == 32
    assert client_mod.IOCTL_SHRED_FILE == client_mod._ctl_code(0x835, 2)
    assert client_mod._ShredInput.path.offset == 32
    assert client_mod._ShredOutput.file_size.offset == 16
    assert client_mod._ShredOutput.bytes_written.offset == 24
    assert ctypes.sizeof(client_mod._MemoryGuardInput) == 8
    assert ctypes.sizeof(client_mod._MemoryGuardStatus) == 32
    assert client_mod.IOCTL_SET_MEMORY_GUARD == client_mod._ctl_code(0x833, 2)
    assert client_mod.IOCTL_GET_MEMORY_GUARD == client_mod._ctl_code(0x834, 1)

    def _version_bytes(value: int) -> bytes:
        raw = client_mod._Version()
        raw.protocol_version = 1
        raw.driver_version = value
        raw.max_keys = 128
        raw.max_process_rules = 64
        raw.max_events = 512
        return bytes(raw)

    client = R0Client()
    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version_bytes(0x00001100))
    old = client.version()
    assert old["memory_guard"] is False
    assert old["memory_scanner_v3"] is False
    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version_bytes(0x00001200))
    new = client.version()
    assert new["driver_version_text"] == "0.18.0"
    assert new["memory_guard"] is True
    assert new["memory_scanner_v3"] is False
    assert new["secure_delete"] is False
    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version_bytes(0x00001300))
    latest = client.version()
    assert latest["driver_version_text"] == "0.19.0"
    assert latest["memory_guard"] is True
    assert latest["memory_scanner_v3"] is True
    assert latest["secure_delete"] is False
    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: _version_bytes(client_mod.DRIVER_VERSION))
    stable = client.version()
    assert stable["driver_version_text"] == "0.20.0"
    assert stable["secure_delete"] is True
    assert stable["boot_guard_ioctl"] and not stable["boot_guard"]
    assert stable["process_ppl_ioctl"] and not stable["process_ppl"]


def test_memory_guard_client_decode_set_and_readonly(monkeypatch: pytest.MonkeyPatch) -> None:
    import dreamav.r0.client as client_mod

    client = R0Client()
    client._handle = 123
    state = {"mode": 0}
    seen: list[tuple[int, object]] = []

    def fake_ioctl(code: int, input_obj=None, output_size: int = 0) -> bytes:
        seen.append((code, input_obj))
        if code == client_mod.IOCTL_SET_MEMORY_GUARD:
            assert isinstance(input_obj, client_mod._MemoryGuardInput)
            state["mode"] = int(input_obj.mode)
            return b""
        if code == client_mod.IOCTL_GET_MEMORY_GUARD:
            raw = client_mod._MemoryGuardStatus()
            raw.mode = state["mode"]
            raw.active = 1 if state["mode"] else 0
            raw.observed = 4 if state["mode"] else 0
            raw.reduced = 2 if state["mode"] == 2 else 0
            raw.enable_pid = 77 if state["mode"] else 0
            return bytes(raw)
        raise AssertionError(code)

    monkeypatch.setattr(client, "_ioctl", fake_ioctl)
    initial = client.memory_guard_status()
    assert initial["ok"] is True and initial["mode"] == "disabled"
    blocked = client.set_memory_guard("block")
    assert blocked["ok"] is True and blocked["mode"] == "block"
    assert blocked["observed"] == 4 and blocked["reduced"] == 2
    assert isinstance(seen[1][1], client_mod._MemoryGuardInput)
    assert seen[1][1].mode == client_mod.MEMORY_GUARD_BLOCK
    assert client.set_memory_guard("off")["mode"] == "disabled"
    with pytest.raises(ValueError):
        client.set_memory_guard("yolo")

    ro = R0Client(read_only=True)
    ro._handle = 456
    with pytest.raises(R0Error, match="只读"):
        ro.set_memory_guard("monitor")


def test_memory_finding_decode_and_guard_handle_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    import dreamav.r0.client as client_mod

    assert client_mod.MEMORY_SIG_PEB_WALK == 0x20
    assert client_mod.MEMORY_SIG_EMBEDDED_PE == 0x40
    assert client_mod.MEMORY_FINDING_FLAG_DEEP_CHUNK == 1
    assert client_mod.MEMORY_FINDING_FLAG_EMBEDDED_PE == 2
    assert client_mod.MEMORY_GUARD_MODES["block"] == client_mod.MEMORY_GUARD_BLOCK
    assert "PEB" in client_mod.memory_signature_text(client_mod.MEMORY_SIG_PEB_WALK)
    assert "低置信" in client_mod.memory_signature_note(client_mod.MEMORY_SIG_PEB_WALK)
    embedded_bits = (client_mod.MEMORY_SIG_MZ | client_mod.MEMORY_SIG_PE |
                     client_mod.MEMORY_SIG_EMBEDDED_PE)
    assert "embedded MZ/PE" in client_mod.memory_signature_text(embedded_bits)
    embedded_note = client_mod.memory_signature_note(embedded_bits)
    assert "中等置信" in embedded_note and "不自动结束" in embedded_note

    client = R0Client()
    client._handle = 123
    finding = client_mod._MemoryFinding()
    finding.base_address = 0x1000
    finding.region_size = 65536
    finding.signature = client_mod.MEMORY_SIG_SHELLCODE
    finding.confidence = 40
    finding.flags = client_mod.MEMORY_FINDING_FLAG_DEEP_CHUNK
    output = client_mod._MemoryScanOutput()
    output.count = 1
    output.findings[0] = finding
    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: bytes(output))
    scan = client.scan_process_memory(4321, deep=True)
    assert scan["ok"] is True
    assert scan["findings"][0]["deep_chunk"] is True
    assert scan["findings"][0]["embedded_pe"] is False
    assert scan["findings"][0]["flags"] == 1

    embedded = client_mod._MemoryFinding()
    embedded.base_address = 0x3000
    embedded.region_size = 0x2000
    embedded.signature = embedded_bits
    embedded.confidence = 85
    embedded.flags = (client_mod.MEMORY_FINDING_FLAG_DEEP_CHUNK |
                      client_mod.MEMORY_FINDING_FLAG_EMBEDDED_PE)
    output = client_mod._MemoryScanOutput()
    output.count = 1
    output.findings[0] = embedded
    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: bytes(output))
    scan = client.scan_process_memory(4321, deep=True)
    item = scan["findings"][0]
    assert item["embedded_pe"] is True and item["deep_chunk"] is True
    assert item["confidence"] == "medium" and item["confidence_score"] == 85
    assert "embedded MZ/PE" in item["signature"]

    event = client_mod._HandleEvent()
    event.flags = (client_mod.HANDLE_FLAG_MEMORY_GUARD |
                   client_mod.HANDLE_FLAG_MEMORY_GUARD_BLOCKED)
    monkeypatch.setattr(client, "_ioctl", lambda *_a, **_k: bytes(event))
    items = client.drain_handle_events(1)
    assert items and items[0]["memory_guard"] is True
    assert items[0]["memory_guard_blocked"] is True
