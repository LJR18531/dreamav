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
                "apis": ["CreateFileW", "DeviceIoControl", "NtDeviceIoControlFile"],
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
        assert by_api["DeviceIoControl"]["ioctl_code"] == 0x00070004
        assert by_api["NtDeviceIoControlFile"]["ioctl_code"] == 0x00070004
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