from __future__ import annotations

import json
import os
import subprocess
import threading
import time
import uuid

import pytest

from dreamav.ipc import protocol as p
from dreamav.partner.backend import MockBackend
from dreamav.partner.config import AuthLimiter, PeerRegistry
from dreamav.partner.pipe_server import WindowsPipeServer
from dreamav.partner.rules import RuleStore
from dreamav.partner.server import serve_stream
from dreamav.partner.service import LoaderService
from dreamav.partner.templates import instantiate_template
from pathlib import Path

SECRET_A = "aa" * 32
PEER_A = "partner.alpha"
ALL_PERMS = [
    "system.read", "events.read", "events.publish", "rules.read", "rules.simulate",
    "rules.write", "response.request", "protection.read", "protection.write",
    "ppl.read", "ppl.write", "driver.read", "driver.write",
    "file_protect.read", "file_protect.write", "network.read", "network.write",
]

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ROOT / "bin" / "api_hook" / "Release"
PROBE = RELEASE / "api_hook_probe.exe"
DLL = RELEASE / "DreamAVApiHook.dll"


def _require_binary() -> None:
    if not (PROBE.is_file() and DLL.is_file()):
        pytest.skip("native API hook binaries are not built")


def _service(tmp_path):
    registry_path = tmp_path / "peers.json"
    registry_path.write_text(json.dumps({
        "schema": "dreamav.peers.v1",
        "peers": [{
            "peer_id": PEER_A, "name": "Alpha", "secret_hex": SECRET_A,
            "enabled": True, "permissions": ALL_PERMS,
        }],
    }), encoding="utf-8")
    registry = PeerRegistry(registry_path)
    backend = MockBackend()
    service = LoaderService(
        registry, RuleStore(tmp_path / "rules"), backend,
        audit_path=tmp_path / "logs" / "audit.jsonl",
        feature_dir=tmp_path / "features")
    return service, registry


def _run_probe(pipe: str, operation: str = "write", timeout_ms: int = 400):
    proc = subprocess.run(
        [str(PROBE), "--pipe", pipe, "--peer", PEER_A, "--secret-hex", SECRET_A,
         "--operation", operation, "--timeout-ms", str(timeout_ms)],
        capture_output=True, text=True, timeout=20)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    return payload


def _start_loader(tmp_path):
    service, registry = _service(tmp_path)
    pipe_name = rf"\\.\pipe\DreamAV.NativeApiHook.Test.{uuid.uuid4().hex}"
    limiter = AuthLimiter()

    def handler(stream, client_pid):
        serve_stream(stream, service, registry, limiter, client_pid=client_pid)

    server = WindowsPipeServer(
        pipe_name, handler, sddl="D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.2)
    return service, registry, server, thread, pipe_name


def _stop_loader(server, thread):
    server.stop()
    thread.join(timeout=5.0)
    server.join(timeout=2.0)


def test_native_api_hook_fail_open_without_loader():
    _require_binary()
    pipe = rf"\\.\pipe\DreamAV.NoSuchPipe.{uuid.uuid4().hex}"
    payload = _run_probe(pipe)
    assert payload["start"] == 0
    assert payload["stop"] == 0
    assert payload["hooks"] >= 38
    assert payload["failed"] == 0
    assert payload["connected"] == 0
    assert payload["operation"] == "write"
    assert payload["ok"] == 1
    assert payload["blocked"] == 0
    assert payload["calls"] >= 2

    # Direct ntdll NtWriteVirtualMemory call must also pass through the native
    # hook trampoline when no loader is reachable (fail-open).
    nt_payload = _run_probe(pipe, operation="ntwrite")
    assert nt_payload["start"] == 0
    assert nt_payload["stop"] == 0
    assert nt_payload["hooks"] >= 38
    assert nt_payload["failed"] == 0
    assert nt_payload["connected"] == 0
    assert nt_payload["operation"] == "ntwrite"
    assert nt_payload["ok"] == 1
    assert nt_payload["blocked"] == 0
    assert nt_payload["calls"] >= 2


def test_native_api_hook_synchronous_block_through_loader_rule(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["write"], "apis": ["WriteProcessMemory"],
             "targets": ["*cmd.exe"]},
            enforcement="block", rule_id="partner.alpha.native_write_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        payload = _run_probe(pipe_name, operation="write")
        assert payload["start"] == 0
        assert payload["hooks"] >= 38
        assert payload["failed"] == 0
        assert payload["connected"] == 1
        assert payload["calls"] >= 2
        assert payload["blocks"] == 1
        assert payload["operation"] == "write"
        assert payload["ok"] == 0
        assert payload["last_error"] == 5  # ERROR_ACCESS_DENIED
        assert payload["blocked"] == 1

        status = service.handle_request(peer, "api_guard.status", {})
        assert status["stats"]["blocked"] == 1
        recent = status["recent"][-1]
        assert recent["api"] == "WriteProcessMemory"
        assert recent["operation"] == "write"
        assert recent["synchronous"] is True
        assert recent["block"] is True
        assert recent["rule_ids"] == ["partner.alpha.native_write_block"]
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        assert alerts and alerts[-1]["event"]["object"]["matched_rules"] == [
            "partner.alpha.native_write_block"]
    finally:
        _stop_loader(server, thread)


def test_native_api_hook_local_registry_event_can_be_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["registry_set"], "apis": ["RegSetValueExW"],
             "remote_only": False},
            enforcement="block", rule_id="partner.alpha.native_reg_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        payload = _run_probe(pipe_name, operation="regset")
        assert payload["start"] == 0
        assert payload["connected"] == 1
        assert payload["operation"] == "regset"
        assert payload["ok"] == 0
        assert payload["last_error"] == 5
        assert payload["blocked"] == 1
        recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
        assert recent["api"] == "RegSetValueExW"
        assert recent["operation"] == "registry_set"
        assert recent["block"] is True
    finally:
        _stop_loader(server, thread)


def test_native_ntdll_write_blocked_through_loader_rule(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["write"], "apis": ["NtWriteVirtualMemory"],
             "targets": ["*cmd.exe"]},
            enforcement="block", rule_id="partner.alpha.native_ntwrite_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        payload = _run_probe(pipe_name, operation="ntwrite")
        assert payload["start"] == 0
        assert payload["stop"] == 0
        assert payload["hooks"] >= 38
        assert payload["failed"] == 0
        assert payload["connected"] == 1
        assert payload["operation"] == "ntwrite"
        assert payload["ok"] == 0
        assert payload["last_error"] == 5
        assert payload["blocked"] == 1
        assert payload["blocks"] == 1

        status = service.handle_request(peer, "api_guard.status", {})
        recent = status["recent"][-1]
        assert recent["api"] == "NtWriteVirtualMemory"
        assert recent["operation"] == "write"
        assert recent["synchronous"] is True
        assert recent["block"] is True
        assert recent["rule_ids"] == ["partner.alpha.native_ntwrite_block"]
    finally:
        _stop_loader(server, thread)


def test_native_token_provenance_attaches_source_process_to_token_use(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["token_use"], "apis": ["CreateProcessWithTokenW"],
             "targets": ["*cmd.exe"]},
            enforcement="block", rule_id="partner.alpha.native_token_use_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        payload = _run_probe(pipe_name, operation="token")
        assert payload["start"] == 0
        assert payload["stop"] == 0
        assert payload["hooks"] >= 42
        assert payload["failed"] == 0
        assert payload["connected"] == 1
        assert payload["operation"] == "token"
        assert payload["ok"] == 0
        assert payload["last_error"] == 5
        assert payload["blocked"] == 1

        status = service.handle_request(peer, "api_guard.status", {})
        recent = status["recent"][-1]
        assert recent["api"] == "CreateProcessWithTokenW"
        assert recent["operation"] == "token_use"
        assert recent["remote"] is True
        assert recent["synchronous"] is True
        assert recent["block"] is True
        assert recent["target_pid"] > 0
        assert recent["target_pid"] != recent["caller_pid"]
        assert recent["rule_ids"] == ["partner.alpha.native_token_use_block"]
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        assert alerts
        obj = alerts[-1]["event"]["object"]
        assert obj["target_image"].lower().endswith("cmd.exe")
        assert obj["target_pid"] == recent["target_pid"]

        duplicate = [row for row in status["recent"]
                     if row["api"] in ("DuplicateTokenEx", "DuplicateToken")]
        assert duplicate and duplicate[0]["remote"] is True
        assert duplicate[0]["target_pid"] == recent["target_pid"]
    finally:
        _stop_loader(server, thread)


def test_native_token_privilege_adjust_audited_and_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["token"], "apis": ["AdjustTokenPrivileges"],
             "targets": ["*cmd.exe"]},
            enforcement="block", rule_id="partner.alpha.native_token_priv_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        payload = _run_probe(pipe_name, operation="tokenpriv")
        assert payload["start"] == 0
        assert payload["stop"] == 0
        assert payload["hooks"] >= 46
        assert payload["failed"] == 0
        assert payload["connected"] == 1
        assert payload["operation"] == "tokenpriv"
        assert payload["ok"] == 0
        assert payload["last_error"] == 5
        assert payload["blocked"] == 1

        status = service.handle_request(peer, "api_guard.status", {})
        recent = status["recent"][-1]
        assert recent["api"] == "AdjustTokenPrivileges"
        assert recent["operation"] == "token"
        assert recent["remote"] is True
        assert recent["synchronous"] is True
        assert recent["block"] is True
        assert recent["target_pid"] > 0
        assert recent["target_pid"] != recent["caller_pid"]
        assert recent["rule_ids"] == ["partner.alpha.native_token_priv_block"]
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        assert alerts
        obj = alerts[-1]["event"]["object"]
        assert obj["target_image"].lower().endswith("cmd.exe")
        assert obj["privilege_mask"] == 1
        assert obj["privilege_count"] == 1
        assert obj["disable_all"] is False
    finally:
        _stop_loader(server, thread)


def test_native_self_process_heap_growth_stays_reentrancy_safe(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        for _ in range(3):
            payload = _run_probe(pipe_name, operation="heapgrow")
            assert payload["start"] == 0
            assert payload["stop"] == 0
            assert payload["hooks"] >= 46
            assert payload["failed"] == 0
            assert payload["connected"] == 1
            assert payload["operation"] == "heapgrow"
            assert payload["ok"] == 1
            assert payload["last_error"] == 0
            assert payload["blocked"] == 0
    finally:
        _stop_loader(server, thread)


@pytest.mark.parametrize(("operation", "api_name", "expected_size"), [
    ("devicewrite", "WriteFile", 4),
    ("ntdevicewrite", "NtWriteFile", 4),
    ("ntwritegather", "NtWriteFileGather", 4096),
])
def test_native_raw_disk_write_data_blocked_regardless_of_api(
        tmp_path, operation, api_name, expected_size):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["device_write"],
            "apis": ["WriteFile", "NtWriteFile", "NtWriteFileGather"],
            "remote_only": False,
        }, "partner.alpha.native_device_write_block")

        payload = _run_probe(pipe_name, operation=operation)
        assert payload["start"] == 0, payload
        assert payload["stop"] == 0, payload
        assert payload["hooks"] >= 48, payload
        assert payload["failed"] == 0, payload
        assert payload["connected"] == 1, payload
        assert payload["operation"] == operation, payload
        assert payload["ok"] == 0, payload
        assert payload["last_error"] == 5, payload
        assert payload["blocked"] == 1, payload

        recent_rows = service.handle_request(peer, "api_guard.status", {})["recent"]
        write_rows = [
            row for row in recent_rows
            if row.get("operation") == "device_write" and row.get("api") == api_name
        ]
        assert write_rows, recent_rows
        recent = write_rows[-1]
        assert recent["block"] is True, recent
        assert recent["rule_ids"] == ["partner.alpha.native_device_write_block"], recent

        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        matches = [
            alert for alert in alerts
            if f"api:{api_name}" in alert["event"].get("labels", [])
        ]
        assert matches, alerts
        obj = matches[-1]["event"]["object"]
        assert "harddiskdreamavprobe" in str(obj.get("file_path", "")).lower(), obj
        assert obj.get("size") == expected_size, obj
    finally:
        _stop_loader(server, thread)


def test_native_raw_drive_letter_volume_open_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["device_open"],
            "apis": ["CreateFileW", "CreateFileA", "NtCreateFile", "NtOpenFile"],
            "remote_only": False,
        }, "partner.alpha.native_rawdrive_open_block")

        payload = _run_probe(pipe_name, operation="rawdriveopen")
        assert payload["start"] == 0, payload
        assert payload["stop"] == 0, payload
        assert payload["hooks"] >= 48, payload
        assert payload["failed"] == 0, payload
        assert payload["connected"] == 1, payload
        assert payload["operation"] == "rawdriveopen", payload
        assert payload["ok"] == 0, payload
        assert payload["last_error"] == 5, payload
        assert payload["blocked"] == 1, payload

        recent_rows = service.handle_request(peer, "api_guard.status", {})["recent"]
        matches = [
            row for row in recent_rows
            if row.get("operation") == "device_open" and row.get("api") == "CreateFileW"
        ]
        assert matches, recent_rows
        assert matches[-1]["block"] is True, matches[-1]
        assert matches[-1]["rule_ids"] == ["partner.alpha.native_rawdrive_open_block"]

        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        open_alerts = [
            alert for alert in alerts
            if "api:CreateFileW" in alert["event"].get("labels", [])
        ]
        assert open_alerts, alerts
        assert open_alerts[-1]["event"]["object"]["file_path"] == r"\\.\C:"
    finally:
        _stop_loader(server, thread)


@pytest.mark.parametrize(("operation", "expected_path"), [
    ("rawntopen", r"harddisk9999\dr9999"),
    ("rawntpart", r"harddisk9999\partition9999"),
])
def test_native_nested_nt_raw_device_open_blocked(tmp_path, operation, expected_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["device_open"],
            "apis": ["CreateFileW", "CreateFileA", "NtCreateFile", "NtOpenFile"],
            "remote_only": False,
        }, "partner.alpha.native_nt_raw_device_open_block")

        payload = _run_probe(pipe_name, operation=operation)
        assert payload["start"] == 0, payload
        assert payload["stop"] == 0, payload
        assert payload["hooks"] >= 48, payload
        assert payload["failed"] == 0, payload
        assert payload["connected"] == 1, payload
        assert payload["operation"] == operation, payload
        assert payload["ok"] == 0, payload
        assert payload["last_error"] == 5, payload
        assert payload["blocked"] == 1, payload

        recent_rows = service.handle_request(peer, "api_guard.status", {})["recent"]
        matches = [
            row for row in recent_rows
            if row.get("operation") == "device_open" and row.get("api") == "CreateFileW"
        ]
        assert matches, recent_rows
        assert matches[-1]["block"] is True, matches[-1]
        assert matches[-1]["rule_ids"] == ["partner.alpha.native_nt_raw_device_open_block"]

        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        open_alerts = [
            alert for alert in alerts
            if "api:CreateFileW" in alert["event"].get("labels", [])
            and expected_path in str(
                alert["event"]["object"].get("file_path", "")).lower()
        ]
        assert open_alerts, alerts
    finally:
        _stop_loader(server, thread)


def test_native_raw_disk_writable_mapping_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["section"],
            "apis": ["NtCreateSection"],
            "remote_only": False,
        }, "partner.alpha.native_rawdisk_section_block")

        payload = _run_probe(pipe_name, operation="devmapwrite")
        assert payload["start"] == 0, payload
        assert payload["stop"] == 0, payload
        assert payload["hooks"] >= 48, payload
        assert payload["failed"] == 0, payload
        assert payload["connected"] == 1, payload
        assert payload["operation"] == "devmapwrite", payload
        assert payload["ok"] == 0, payload
        assert payload["last_error"] == 5, payload
        assert payload["blocked"] == 1, payload

        recent_rows = service.handle_request(peer, "api_guard.status", {})["recent"]
        matches = [
            row for row in recent_rows
            if row.get("operation") == "section" and row.get("api") == "NtCreateSection"
        ]
        assert matches, recent_rows
        assert matches[-1]["block"] is True, matches[-1]
        assert matches[-1]["rule_ids"] == ["partner.alpha.native_rawdisk_section_block"]

        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        section_alerts = [
            alert for alert in alerts
            if "api:NtCreateSection" in alert["event"].get("labels", [])
        ]
        assert section_alerts, alerts
        assert "harddiskdreamavprobe" in str(
            section_alerts[-1]["event"]["object"].get("file_path", "")).lower()
    finally:
        _stop_loader(server, thread)


def test_native_raw_disk_section_ex_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["section"],
            "apis": ["NtCreateSectionEx"],
            "remote_only": False,
        }, "partner.alpha.native_rawdisk_section_ex_block")

        payload = _run_probe(pipe_name, operation="ntsectionex")
        assert payload["start"] == 0, payload
        assert payload["stop"] == 0, payload
        assert payload["hooks"] >= 48, payload
        assert payload["failed"] == 0, payload
        assert payload["connected"] == 1, payload
        assert payload["operation"] == "ntsectionex", payload
        assert payload["ok"] == 0, payload
        assert payload["last_error"] == 5, payload
        assert payload["blocked"] == 1, payload

        recent_rows = service.handle_request(peer, "api_guard.status", {})["recent"]
        matches = [
            row for row in recent_rows
            if row.get("operation") == "section" and row.get("api") == "NtCreateSectionEx"
        ]
        assert matches, recent_rows
        assert matches[-1]["block"] is True, matches[-1]
        assert matches[-1]["rule_ids"] == ["partner.alpha.native_rawdisk_section_ex_block"]

        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        section_alerts = [
            alert for alert in alerts
            if "api:NtCreateSectionEx" in alert["event"].get("labels", [])
        ]
        assert section_alerts, alerts
        assert "harddiskdreamavprobe" in str(
            section_alerts[-1]["event"]["object"].get("file_path", "")).lower()
    finally:
        _stop_loader(server, thread)


def test_native_duplicated_raw_disk_handle_write_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["device_write"],
            "apis": ["WriteFile"],
            "remote_only": False,
        }, "partner.alpha.native_duplicated_rawdisk_write_block")

        payload = _run_probe(pipe_name, operation="dupdevicewrite")
        assert payload["start"] == 0, payload
        assert payload["stop"] == 0, payload
        assert payload["hooks"] >= 49, payload
        assert payload["failed"] == 0, payload
        assert payload["connected"] == 1, payload
        assert payload["operation"] == "dupdevicewrite", payload
        assert payload["ok"] == 0, payload
        assert payload["last_error"] == 5, payload
        assert payload["blocked"] == 1, payload

        recent_rows = service.handle_request(peer, "api_guard.status", {})["recent"]
        matches = [
            row for row in recent_rows
            if row.get("operation") == "device_write" and row.get("api") == "WriteFile"
        ]
        assert matches, recent_rows
        assert matches[-1]["block"] is True, matches[-1]
        assert matches[-1]["rule_ids"] == [
            "partner.alpha.native_duplicated_rawdisk_write_block"]

        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        write_alerts = [
            alert for alert in alerts
            if "api:WriteFile" in alert["event"].get("labels", [])
        ]
        assert write_alerts, alerts
        obj = write_alerts[-1]["event"]["object"]
        assert "harddiskdreamavprobe" in str(obj.get("file_path", "")).lower(), obj
        assert obj.get("size") == 4, obj
    finally:
        _stop_loader(server, thread)


def test_native_relative_nt_raw_device_open_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["device_open"],
            "apis": ["NtCreateFile"],
            "remote_only": False,
        }, "partner.alpha.native_relative_raw_device_open_block")

        payload = _run_probe(pipe_name, operation="reldevicewrite")
        assert payload["start"] == 0, payload
        assert payload["stop"] == 0, payload
        assert payload["hooks"] >= 49, payload
        assert payload["failed"] == 0, payload
        assert payload["connected"] == 1, payload
        assert payload["operation"] == "reldevicewrite", payload
        assert payload["ok"] == 0, payload
        assert payload["last_error"] == 5, payload
        assert payload["blocked"] == 1, payload

        recent_rows = service.handle_request(peer, "api_guard.status", {})["recent"]
        matches = [
            row for row in recent_rows
            if row.get("operation") == "device_open" and row.get("api") == "NtCreateFile"
        ]
        assert matches, recent_rows
        assert matches[-1]["block"] is True, matches[-1]
        assert matches[-1]["rule_ids"] == [
            "partner.alpha.native_relative_raw_device_open_block"]

        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        open_alerts = [
            alert for alert in alerts
            if "api:NtCreateFile" in alert["event"].get("labels", [])
        ]
        assert open_alerts, alerts
        assert "harddiskdreamavprobe" in str(
            open_alerts[-1]["event"]["object"].get("file_path", "")).lower()
    finally:
        _stop_loader(server, thread)


def test_native_token_information_set_audited_and_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["token"], "apis": ["SetTokenInformation"],
             "targets": ["*cmd.exe"]},
            enforcement="block", rule_id="partner.alpha.native_token_info_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        payload = _run_probe(pipe_name, operation="tokeninfo")
        assert payload["start"] == 0
        assert payload["stop"] == 0
        assert payload["hooks"] >= 46
        assert payload["failed"] == 0
        assert payload["connected"] == 1
        assert payload["operation"] == "tokeninfo"
        assert payload["ok"] == 0
        assert payload["last_error"] == 5
        assert payload["blocked"] == 1

        status = service.handle_request(peer, "api_guard.status", {})
        recent = status["recent"][-1]
        assert recent["api"] == "SetTokenInformation"
        assert recent["operation"] == "token"
        assert recent["remote"] is True
        assert recent["synchronous"] is True
        assert recent["block"] is True
        assert recent["target_pid"] > 0
        assert recent["target_pid"] != recent["caller_pid"]
        assert recent["rule_ids"] == ["partner.alpha.native_token_info_block"]
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        assert alerts
        obj = alerts[-1]["event"]["object"]
        assert obj["target_image"].lower().endswith("cmd.exe")
        assert obj["token_information_class"] == 25
    finally:
        _stop_loader(server, thread)


def test_native_named_pipe_open_blocked_through_loader_rule(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["pipe_open"], "pipes": ["DreamAVApiHookProbePipe"],
             "apis": ["CreateFileW"]},
            enforcement="block", rule_id="partner.alpha.native_pipe_open_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        payload = _run_probe(pipe_name, operation="pipeopen")
        assert payload["start"] == 0
        assert payload["stop"] == 0
        assert payload["hooks"] >= 51
        assert payload["failed"] == 0
        assert payload["connected"] == 1
        assert payload["operation"] == "pipeopen"
        assert payload["ok"] == 0
        assert payload["last_error"] == 5
        assert payload["blocked"] == 1

        status = service.handle_request(peer, "api_guard.status", {})
        recent = status["recent"][-1]
        assert recent["api"] == "CreateFileW"
        assert recent["operation"] == "pipe_open"
        assert recent["remote"] is False
        assert recent["synchronous"] is True
        assert recent["block"] is True
        assert recent["rule_ids"] == ["partner.alpha.native_pipe_open_block"]
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        assert alerts
        obj = alerts[-1]["event"]["object"]
        assert obj["pipe_name"] == r"\\.\pipe\DreamAVApiHookProbePipe"
    finally:
        _stop_loader(server, thread)


def test_native_named_pipe_create_and_ntcreatefile_hooks_block(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["pipe_create", "pipe_open"],
             "pipes": ["*DreamAVApiHookProbeCreate", "*DreamAVApiHookProbeNtPipe"],
             "apis": ["CreateNamedPipeW", "NtCreateFile"]},
            enforcement="block", rule_id="partner.alpha.native_pipe_create_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        created = _run_probe(pipe_name, operation="pipecreate")
        assert created["hooks"] >= 51
        assert created["failed"] == 0
        assert created["connected"] == 1
        assert created["ok"] == 0
        assert created["last_error"] == 5
        assert created["blocked"] == 1
        recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
        assert recent["api"] == "CreateNamedPipeW"
        assert recent["operation"] == "pipe_create"
        assert recent["remote"] is False
        assert recent["rule_ids"] == ["partner.alpha.native_pipe_create_block"]
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        assert alerts
        assert alerts[-1]["event"]["object"]["pipe_name"] == (
            r"\\.\pipe\DreamAVApiHookProbeCreate")

        nt_payload = _run_probe(pipe_name, operation="ntpipe")
        assert nt_payload["hooks"] >= 51
        assert nt_payload["failed"] == 0
        assert nt_payload["connected"] == 1
        assert nt_payload["ok"] == 0
        assert nt_payload["last_error"] == 5
        assert nt_payload["blocked"] == 1
        recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
        assert recent["api"] == "NtCreateFile"
        assert recent["operation"] == "pipe_open"
        assert recent["remote"] is False
        assert recent["rule_ids"] == ["partner.alpha.native_pipe_create_block"]
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        assert alerts[-1]["event"]["object"]["pipe_name"] == (
            r"\\.\pipe\DreamAVApiHookProbeNtPipe")
    finally:
        _stop_loader(server, thread)


def test_native_ntdll_registry_set_blocked_locally(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["registry_set"], "apis": ["NtSetValueKey"],
             "remote_only": False},
            enforcement="block", rule_id="partner.alpha.native_ntreg_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        payload = _run_probe(pipe_name, operation="ntregset")
        assert payload["start"] == 0
        assert payload["stop"] == 0
        assert payload["hooks"] >= 38
        assert payload["failed"] == 0
        assert payload["connected"] == 1
        assert payload["operation"] == "ntregset"
        assert payload["ok"] == 0
        assert payload["last_error"] == 5
        assert payload["blocked"] == 1
        recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
        assert recent["api"] == "NtSetValueKey"
        assert recent["operation"] == "registry_set"
        assert recent["block"] is True
        assert recent["rule_ids"] == ["partner.alpha.native_ntreg_block"]
    finally:
        _stop_loader(server, thread)


def test_native_process_terminate_win32_and_ntdll_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["process_terminate"],
             "apis": ["TerminateProcess", "NtTerminateProcess"],
             "targets": ["*cmd.exe"]},
            enforcement="block", rule_id="partner.alpha.native_terminate_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        for operation, api_name in (("terminate", "TerminateProcess"),
                                    ("ntterminate", "NtTerminateProcess")):
            payload = _run_probe(pipe_name, operation=operation)
            assert payload["start"] == 0
            assert payload["stop"] == 0
            assert payload["hooks"] >= 62
            assert payload["failed"] == 0
            assert payload["connected"] == 1
            assert payload["operation"] == operation
            assert payload["ok"] == 0
            assert payload["last_error"] == 5
            assert payload["blocked"] == 1
            recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
            assert recent["api"] == api_name
            assert recent["operation"] == "process_terminate"
            assert recent["remote"] is True
            assert recent["synchronous"] is True
            assert recent["block"] is True
            assert recent["rule_ids"] == ["partner.alpha.native_terminate_block"]
            alerts = service.handle_request(peer, "alerts.list", {})["events"]
            assert alerts
            assert alerts[-1]["event"]["object"]["target_image"].lower().endswith(
                "cmd.exe")
    finally:
        _stop_loader(server, thread)


def test_native_registry_delete_win32_and_ntdll_blocked_locally(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["registry_delete"],
             "apis": ["RegDeleteValueW", "RegDeleteKeyExW",
                      "NtDeleteValueKey", "NtDeleteKey"],
             "remote_only": False},
            enforcement="block", rule_id="partner.alpha.native_regdelete_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        cases = (
            ("regdelete", "RegDeleteValueW", "DreamAVApiHookProbeDeleteValue", "ProbeValue"),
            ("regdeletekey", "RegDeleteKeyExW", "DreamAVApiHookProbeDelete\\Child", None),
            ("ntregdelete", "NtDeleteValueKey",
             "DreamAVApiHookProbeNtDeleteValue", "ProbeValue"),
            ("ntregdeletekey", "NtDeleteKey", "DreamAVApiHookProbeNtDelete\\Child", None),
        )
        for operation, api_name, suffix, value_name in cases:
            payload = _run_probe(pipe_name, operation=operation)
            assert payload["start"] == 0
            assert payload["stop"] == 0
            assert payload["hooks"] >= 62
            assert payload["failed"] == 0
            assert payload["connected"] == 1
            assert payload["operation"] == operation
            assert payload["ok"] == 0
            assert payload["last_error"] == 5
            assert payload["blocked"] == 1
            recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
            assert recent["api"] == api_name
            assert recent["operation"] == "registry_delete"
            assert recent["remote"] is False
            assert recent["block"] is True
            assert recent["rule_ids"] == ["partner.alpha.native_regdelete_block"]
            alerts = service.handle_request(peer, "alerts.list", {})["events"]
            assert alerts
            obj = alerts[-1]["event"]["object"]
            assert obj["registry_path"].lower().endswith(suffix.lower())
            if value_name is not None:
                assert obj["value_name"] == value_name
    finally:
        _stop_loader(server, thread)


def test_native_driver_load_blocked_and_reports_service(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        assert peer is not None
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["driver_load"], "apis": ["NtLoadDriver"],
             "remote_only": False},
            enforcement="block", rule_id="partner.alpha.native_driverload_block")
        service.handle_request(peer, "rules.create", {"rule": rule})
        service.handle_request(peer, "api_guard.set_policy",
                                {"mode": "protect", "confirm": True})

        payload = _run_probe(pipe_name, operation="driverload")
        assert payload["start"] == 0
        assert payload["stop"] == 0
        assert payload["hooks"] >= 62
        assert payload["failed"] == 0
        assert payload["connected"] == 1
        assert payload["operation"] == "driverload"
        assert payload["ok"] == 0
        assert payload["last_error"] == 5
        assert payload["blocked"] == 1
        recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
        assert recent["api"] == "NtLoadDriver"
        assert recent["operation"] == "driver_load"
        assert recent["remote"] is False
        assert recent["block"] is True
        assert recent["rule_ids"] == ["partner.alpha.native_driverload_block"]
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        assert alerts
        obj = alerts[-1]["event"]["object"]
        assert obj["driver_service"] == "DreamAVApiHookProbeDriver"
    finally:
        _stop_loader(server, thread)


def test_native_hook_reports_caller_ppid(tmp_path, monkeypatch):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    from dreamav.partner import service as partner_service

    captured: list[dict] = []
    original = partner_service.normalize_api_call

    def spy(raw):
        captured.append(raw)
        return original(raw)

    monkeypatch.setattr(partner_service, "normalize_api_call", spy)
    try:
        payload = _run_probe(pipe_name, operation="write")
        assert payload["start"] == 0
        assert payload["stop"] == 0
        assert payload["failed"] == 0
        assert payload["connected"] == 1
        matches = [event for event in captured
                   if event.get("api") == "WriteProcessMemory" and "ppid" in event]
        assert matches, captured
        assert all(int(event["ppid"]) == os.getpid() for event in matches)
        assert any("api_hook_probe" in str(event.get("image", "")).lower()
                   for event in matches)
        from dreamav.api_guard import normalize_api_call
        normalized = normalize_api_call(matches[0])
        assert normalized["subject"]["ppid"] == os.getpid()
        assert normalized["subject"]["pid"] == int(matches[0]["pid"])
    finally:
        _stop_loader(server, thread)


def _create_api_block_rule(service, peer, params, rule_id):
    rule = instantiate_template("api_call_guard", params, enforcement="block",
                                rule_id=rule_id)
    service.handle_request(peer, "rules.create", {"rule": rule})
    service.handle_request(peer, "api_guard.set_policy",
                           {"mode": "protect", "confirm": True})


def _alerts_by_api(alerts):
    by_api = {}
    for alert in alerts:
        event = alert["event"]
        for label in event.get("labels", []):
            if label.startswith("api:"):
                by_api.setdefault(label[4:], event["object"])
                break
    return by_api


def test_native_file_and_device_operation_hooks_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["file_delete", "file_move"],
            "apis": ["DeleteFileW", "MoveFileExW", "SetFileInformationByHandle",
                     "NtSetInformationFile"],
            "remote_only": False,
        }, "partner.alpha.native_file_ops_block")
        service.handle_request(peer, "rules.create", {"rule": instantiate_template(
            "api_call_guard", {
                "operations": ["device_open", "device_control"],
                "apis": ["CreateFileW", "DeviceIoControl", "NtDeviceIoControlFile",
                         "NtFsControlFile"],
                "remote_only": False,
            }, enforcement="block", rule_id="partner.alpha.native_device_ops_block")})
        cases = [
            ("deletefile", "DeleteFileW", "file_delete"),
            ("movefile", "MoveFileExW", "file_move"),
            ("fileinfo", "SetFileInformationByHandle", "file_delete"),
            ("ntfileinfo", "NtSetInformationFile", "file_delete"),
            ("devopen", "CreateFileW", "device_open"),
            ("deviceio", "DeviceIoControl", "device_control"),
            ("ntdeviceio", "NtDeviceIoControlFile", "device_control"),
            ("ntfslock", "NtFsControlFile", "device_control"),
            ("ntfsdismount", "NtFsControlFile", "device_control"),
        ]
        for operation, api_name, normalized_op in cases:
            payload = _run_probe(pipe_name, operation=operation)
            assert payload["start"] == 0, (operation, payload)
            assert payload["stop"] == 0, (operation, payload)
            assert payload["failed"] == 0, (operation, payload)
            assert payload["blocked"] == 1, (operation, payload)
            assert payload["ok"] == 0, (operation, payload)
            recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
            assert recent["api"] == api_name, (operation, recent)
            assert recent["operation"] == normalized_op, (operation, recent)
            assert recent["block"] is True, (operation, recent)
            assert recent["rule_ids"], (operation, recent)
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        by_api = _alerts_by_api(alerts)
        assert by_api["DeleteFileW"]["file_path"].endswith("_source.tmp")
        assert by_api["MoveFileExW"]["file_target"].endswith("_target.tmp")
        assert by_api["CreateFileW"]["file_path"] == r"\\.\PhysicalDrive0"
        assert by_api["DeviceIoControl"]["ioctl_code"] == 0x0007C100
        assert by_api["NtDeviceIoControlFile"]["ioctl_code"] == 0x0007C100
        fs_codes = {
            alert["event"]["object"].get("ioctl_code")
            for alert in alerts
            if "api:NtFsControlFile" in alert["event"].get("labels", [])
        }
        assert fs_codes == {0x00090018, 0x00090020}, fs_codes
    finally:
        _stop_loader(server, thread)


def test_native_extended_management_hooks_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["driver_unload", "defense_evasion", "section",
                           "module_load", "registry_set"],
            "apis": ["NtUnloadDriver", "NtSetInformationThread", "NtCreateSection",
                     "LdrLoadDll", "RegCreateKeyExW", "RegSetKeyValueW"],
            "remote_only": False,
        }, "partner.alpha.native_extended_ops_block")
        cases = [
            ("driverunload", "NtUnloadDriver", "driver_unload"),
            ("threadhide", "NtSetInformationThread", "defense_evasion"),
            ("section", "NtCreateSection", "section"),
            ("ldrload", "LdrLoadDll", "module_load"),
            ("regcreate", "RegCreateKeyExW", "registry_set"),
            ("regsetkey", "RegSetKeyValueW", "registry_set"),
        ]
        for operation, api_name, normalized_op in cases:
            payload = _run_probe(pipe_name, operation=operation)
            assert payload["start"] == 0, (operation, payload)
            assert payload["stop"] == 0, (operation, payload)
            assert payload["failed"] == 0, (operation, payload)
            assert payload["blocked"] == 1, (operation, payload)
            assert payload["ok"] == 0, (operation, payload)
            recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
            assert recent["api"] == api_name, (operation, recent)
            assert recent["operation"] == normalized_op, (operation, recent)
            assert recent["block"] is True, (operation, recent)
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        by_api = _alerts_by_api(alerts)
        assert by_api["NtUnloadDriver"]["driver_service"].endswith("DreamAVApiHookProbeUnloadDriver")
        assert by_api["NtSetInformationThread"]["information_class"] == 17
        assert by_api["NtCreateSection"]["protection"] & 0xF0
        assert by_api["LdrLoadDll"]["module"].lower().endswith("dreamavprobefake.dll")
        assert "DreamAVApiHookProbeRegCreate" in by_api["RegCreateKeyExW"]["registry_path"]
        assert by_api["RegSetKeyValueW"]["value_name"] == "ProbeValue"
    finally:
        _stop_loader(server, thread)


def test_native_dll_search_path_and_relative_module_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["module_load"],
            "apis": ["SetDllDirectoryW", "AddDllDirectory", "SetDefaultDllDirectories", "LdrLoadDll"],
            "remote_only": False,
        }, "partner.alpha.native_dll_search_block")
        cases = [
            ("setdlldir", "SetDllDirectoryW"),
            ("adddlldir", "AddDllDirectory"),
            ("setdefaultdlldirs", "SetDefaultDllDirectories"),
            ("ldrloadrel", "LdrLoadDll"),
            ("ldrloadcwd", "LdrLoadDll"),
            ("ldrloadpath", "LdrLoadDll"),
        ]
        for operation, api_name in cases:
            payload = _run_probe(pipe_name, operation=operation)
            assert payload["start"] == 0, (operation, payload)
            assert payload["stop"] == 0, (operation, payload)
            assert payload["failed"] == 0, (operation, payload)
            assert payload["blocked"] == 1, (operation, payload)
            assert payload["ok"] == 0, (operation, payload)
            assert payload["last_error"] == 5, (operation, payload)
            recent_list = service.handle_request(peer, "api_guard.status", {})["recent"]
            matches = [
                row for row in recent_list
                if row.get("api") == api_name and row.get("operation") == "module_load"
            ]
            assert matches, (operation, api_name, recent_list[-3:])
            recent = matches[-1]
            assert recent["api"] == api_name, (operation, recent)
            assert recent["operation"] == "module_load", (operation, recent)
            assert recent["block"] is True, (operation, recent)
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        by_api = _alerts_by_api(alerts)
        assert by_api["SetDllDirectoryW"]["module"].lower().endswith("dreamavdllprobe")
        assert by_api["AddDllDirectory"]["module"].lower().endswith("dreamavdllprobe")
        assert by_api["SetDefaultDllDirectories"]["desired_access"] == 0
        # 相对路径加载必须被解析为绝对路径后上报，而不是像旧版一样直接放过。
        assert by_api["LdrLoadDll"]["module"].lower().endswith("dreamavprobefake.dll")
        assert ":\\" in by_api["LdrLoadDll"]["module"]
        # 当前目录/PATH 中的裸模块名候选文件必须解析为完整路径并上报，防止搜索路径劫持。
        cwd_objects = [
            alert["event"]["object"] for alert in alerts
            if "api:LdrLoadDll" in alert["event"].get("labels", [])
            and str(alert["event"]["object"].get("module", "")).lower()
            .endswith("dreamavcwdprobe.dll")
        ]
        assert len(cwd_objects) >= 2, cwd_objects
        for obj in cwd_objects:
            module = str(obj["module"]).lower()
            assert ":\\" in module, module
            assert "\\temp\\" in module, module
        assert not by_api["LdrLoadDll"]["module"].startswith(".\\")
    finally:
        _stop_loader(server, thread)


def test_native_process_creation_from_section_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["process_create"],
            "apis": ["NtCreateProcessEx"],
            "remote_only": False,
        }, "partner.alpha.native_section_process_block")
        payload = _run_probe(pipe_name, operation="ntcreateprocessex")
        assert payload["start"] == 0, payload
        assert payload["stop"] == 0, payload
        assert payload["failed"] == 0, payload
        assert payload["blocked"] == 1, payload
        assert payload["ok"] == 0, payload
        assert payload["last_error"] == 5, payload
        recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
        assert recent["api"] == "NtCreateProcessEx", recent
        assert recent["operation"] == "process_create", recent
        assert recent["block"] is True, recent
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        by_api = _alerts_by_api(alerts)
        assert by_api["NtCreateProcessEx"]["section_handle"] == 0x1234
    finally:
        _stop_loader(server, thread)


def test_native_module_link_creation_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        _create_api_block_rule(service, peer, {
            "operations": ["file_write"],
            "apis": ["CreateHardLinkW", "CreateSymbolicLinkW"],
            "remote_only": False,
        }, "partner.alpha.native_module_link_block")
        cases = [
            ("hardlink", "CreateHardLinkW"),
            ("symlink", "CreateSymbolicLinkW"),
        ]
        for operation, api_name in cases:
            payload = _run_probe(pipe_name, operation=operation)
            assert payload["start"] == 0, (operation, payload)
            assert payload["stop"] == 0, (operation, payload)
            assert payload["failed"] == 0, (operation, payload)
            assert payload["blocked"] == 1, (operation, payload)
            assert payload["ok"] == 0, (operation, payload)
            assert payload["last_error"] == 5, (operation, payload)
            recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
            assert recent["api"] == api_name, (operation, recent)
            assert recent["operation"] == "file_write", (operation, recent)
            assert recent["block"] is True, (operation, recent)
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        by_api = _alerts_by_api(alerts)
        for api_name in ("CreateHardLinkW", "CreateSymbolicLinkW"):
            obj = by_api[api_name]
            assert obj["file_path"].lower().endswith("dreamavprobelink.dll")
            assert obj["file_target"].lower().endswith("dreamavprobetarget.dll")
    finally:
        _stop_loader(server, thread)


def test_native_modern_injection_api_hooks_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        cases = [
            ("apcex", "apc", "NtQueueApcThreadEx"),
            ("apcex2", "apc", "NtQueueApcThreadEx2"),
            ("queuedapc2", "apc", "QueueUserAPC2"),
            ("ntcreatethread", "thread_create", "NtCreateThread"),
            ("allocvmex", "alloc", "NtAllocateVirtualMemoryEx"),
            ("mapviewex", "mapview", "NtMapViewOfSectionEx"),
            ("unmapviewex", "unmap", "NtUnmapViewOfSectionEx"),
        ]
        for index, (operation, op_family, api_name) in enumerate(cases):
            _create_api_block_rule(service, peer, {
                "operations": [op_family],
                "apis": [api_name],
                "remote_only": True,
            }, f"partner.alpha.native_modern_block_{index}")
            payload = _run_probe(pipe_name, operation=operation)
            assert payload["start"] == 0, (operation, payload)
            assert payload["stop"] == 0, (operation, payload)
            assert payload["failed"] == 0, (operation, payload)
            assert payload["blocked"] == 1, (operation, payload)
            assert payload["ok"] == 0, (operation, payload)
            assert payload["last_error"] == 5, (operation, payload)
            recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
            assert recent["api"] == api_name, (operation, recent)
            assert recent["operation"] == op_family, (operation, recent)
            assert recent["block"] is True, (operation, recent)
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        by_api = _alerts_by_api(alerts)
        for _, _, api_name in cases:
            assert api_name in by_api, (api_name, sorted(by_api))
    finally:
        _stop_loader(server, thread)


def test_native_wow64_and_legacy_process_creation_hooks_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        cases = [
            ("wow64setctx", "set_context", "Wow64SetThreadContext", True),
            ("wow64suspend", "suspend", "Wow64SuspendThread", True),
            ("ntcreateprocess", "process_create", "NtCreateProcess", False),
        ]
        for index, (operation, op_family, api_name, remote_only) in enumerate(cases):
            _create_api_block_rule(service, peer, {
                "operations": [op_family],
                "apis": [api_name],
                "remote_only": remote_only,
            }, f"partner.alpha.native_wow64_legacy_block_{index}")
            payload = _run_probe(pipe_name, operation=operation)
            assert payload["start"] == 0, (operation, payload)
            assert payload["stop"] == 0, (operation, payload)
            assert payload["failed"] == 0, (operation, payload)
            assert payload["blocked"] == 1, (operation, payload)
            assert payload["ok"] == 0, (operation, payload)
            assert payload["last_error"] == 5, (operation, payload)
            recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
            assert recent["api"] == api_name, (operation, recent)
            assert recent["operation"] == op_family, (operation, recent)
            assert recent["block"] is True, (operation, recent)
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        by_api = _alerts_by_api(alerts)
        for _, _, api_name, _ in cases:
            assert api_name in by_api, (api_name, sorted(by_api))
        assert by_api["NtCreateProcess"]["section_handle"] == 0x1234
    finally:
        _stop_loader(server, thread)


def test_native_alert_resume_process_control_and_reflection_hooks_blocked(tmp_path):
    _require_binary()
    service, registry, server, thread, pipe_name = _start_loader(tmp_path)
    try:
        peer = registry.get(PEER_A)
        cases = [
            ("ntalertresume", "resume", "NtAlertResumeThread", True),
            ("ntsuspendproc", "suspend", "NtSuspendProcess", True),
            ("ntresumeproc", "resume", "NtResumeProcess", True),
            ("rtlreflection", "process_create", "RtlCreateProcessReflection", False),
        ]
        for index, (operation, op_family, api_name, remote_only) in enumerate(cases):
            _create_api_block_rule(service, peer, {
                "operations": [op_family],
                "apis": [api_name],
                "remote_only": remote_only,
            }, f"partner.alpha.native_resume_reflection_block_{index}")
            payload = _run_probe(pipe_name, operation=operation)
            assert payload["start"] == 0, (operation, payload)
            assert payload["stop"] == 0, (operation, payload)
            assert payload["failed"] == 0, (operation, payload)
            assert payload["blocked"] == 1, (operation, payload)
            assert payload["ok"] == 0, (operation, payload)
            assert payload["last_error"] == 5, (operation, payload)
            recent = service.handle_request(peer, "api_guard.status", {})["recent"][-1]
            assert recent["api"] == api_name, (operation, recent)
            assert recent["operation"] == op_family, (operation, recent)
            assert recent["block"] is True, (operation, recent)
        alerts = service.handle_request(peer, "alerts.list", {})["events"]
        by_api = _alerts_by_api(alerts)
        for _, _, api_name, _ in cases:
            assert api_name in by_api, (api_name, sorted(by_api))
    finally:
        _stop_loader(server, thread)