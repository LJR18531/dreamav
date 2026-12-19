from __future__ import annotations

import json
import os
import socket
import threading
import time
import uuid

import pytest

from dreamav.ipc import protocol as p
from dreamav.partner.backend import MockBackend, normalize_raw_event
from dreamav.partner.client import PartnerClient
from dreamav.partner.config import AuthLimiter, PeerRegistry
from dreamav.partner.engine import (evaluate_rule, extract_kernel_block_hints,
                                    validate_event_context, validate_rule_for_loader)
from dreamav.partner.rules import RuleStore
from dreamav.partner.server import serve_stream
from dreamav.partner.service import LoaderService

SECRET_A = "aa" * 32
SECRET_B = "bb" * 32
PEER_A = "partner.alpha"
PEER_B = "partner.beta"
EVIL = r"C:\Temp\evil.exe"


def _write_peers(path, rows):
    path.write_text(json.dumps({"schema": "dreamav.peers.v1", "peers": rows}),
                    encoding="utf-8")
    return path


def _peers(tmp_path, extra_a=None, extra_b=None):
    a = {"peer_id": PEER_A, "name": "Alpha", "secret_hex": SECRET_A, "enabled": True,
         "permissions": ["system.read", "events.read", "events.publish", "rules.read",
                         "rules.simulate", "rules.write", "response.request"]}
    b = {"peer_id": PEER_B, "name": "Beta", "secret_hex": SECRET_B, "enabled": True,
         "permissions": ["system.read", "rules.read", "rules.simulate", "rules.write"]}
    if extra_a:
        a.update(extra_a)
    if extra_b:
        b.update(extra_b)
    return _write_peers(tmp_path / "peers.json", [a, b])


def _service(tmp_path, *, backend=None, **peer_kwargs):
    config = _peers(tmp_path, **peer_kwargs)
    registry = PeerRegistry(config)
    store = RuleStore(tmp_path / "rules")
    backend = backend if backend is not None else MockBackend()
    audit = tmp_path / "logs" / "audit.jsonl"
    service = LoaderService(registry, store, backend, audit_path=audit)
    return service, registry, store, backend


def _rule(rule_id="partner.alpha.block", *, enforcement="alert", enabled=True,
          events=None, condition=None, severity="high"):
    return {
        "schema": "dreamav.rule.v1", "id": rule_id, "title": "test rule",
        "severity": severity, "action_hint": "alert",
        "events": events or ["process_create"],
        "condition": condition or {"field": "subject.image", "op": "iequals", "value": EVIL},
        "enforcement": enforcement, "enabled": enabled,
    }


def _peer(registry, peer_id):
    peer = registry.get(peer_id)
    assert peer is not None
    return peer


class _SocketStream:
    def __init__(self, sock):
        self.sock = sock

    def read(self, size):
        return self.sock.recv(size)

    def write(self, data):
        self.sock.sendall(data)

    def flush(self):
        pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def test_protocol_rule_extensions():
    assert "rules.write" in p.PERMISSIONS
    validated = p.validate_rule(_rule(enforcement="block", enabled=False))
    assert validated["enforcement"] == "block" and validated["enabled"] is False
    for bad in ("deny", "alert ", 1, True):
        with pytest.raises(p.ProtocolError) as excinfo:
            p.validate_rule(_rule(enforcement=bad))
        assert excinfo.value.code == p.ERR_RULE_INVALID
    with pytest.raises(p.ProtocolError):
        p.validate_rule(_rule(enabled="yes"))


def test_rule_engine_operators_and_kernel_hints():
    context = {
        "event": "process_create", "source": "r0", "category": "process",
        "action": "observed",
        "subject": {"pid": 123, "parent_pid": 4, "image": EVIL},
        "object": {}, "labels": ["execution"],
    }
    rule = _rule(enforcement="block", condition={"all": [
        {"field": "subject.image", "op": "iequals", "value": EVIL.lower()},
        {"field": "subject.pid", "op": "gte", "value": 100},
        {"field": "labels", "op": "contains", "value": "execution"},
        {"field": "subject.image", "op": "glob", "value": r"C:\Temp\*.exe"},
    ]})
    validate_rule_for_loader(rule)
    assert evaluate_rule(rule, context) is True
    assert evaluate_rule(rule, {**context, "subject": {"pid": 123, "image": r"C:\Temp\ok.txt"}}) is False
    compound = extract_kernel_block_hints(rule)
    assert compound == []  # compound conditions are not over-approximated in kernel
    exact = _rule("partner.alpha.hint", enforcement="terminate",
                  condition={"field": "subject.image", "op": "iequals", "value": EVIL})
    hints = extract_kernel_block_hints(exact)
    assert hints == [{"type": "process", "path": EVIL, "subtree": False,
                      "rule_id": "partner.alpha.hint"}]
    registry = _rule("partner.alpha.reg", enforcement="block",
                     events=["reg_set_value"],
                     condition={"field": "object.registry_path", "op": "startswith",
                                "value": r"HKLM\Software\Bad"})
    assert extract_kernel_block_hints(registry) == [
        {"type": "registry", "path": r"HKLM\Software\Bad", "subtree": True,
         "rule_id": "partner.alpha.reg"}]
    # Wildcards are not widened into exact kernel blocks.
    wildcard = _rule("partner.alpha.wild", enforcement="block",
                     condition={"field": "subject.image", "op": "iequals", "value": r"C:\Temp\*.exe"})
    assert extract_kernel_block_hints(wildcard) == []
    assert validate_event_context(context)["event"] == "process_create"
    with pytest.raises(p.ProtocolError):
        validate_event_context({"event": ""})


def test_loader_rule_crud_permissions_and_kernel_sync(tmp_path):
    service, registry, store, backend = _service(tmp_path)
    peer_a = _peer(registry, PEER_A)
    peer_b = _peer(registry, PEER_B)

    created = service.handle_request(peer_a, "rules.create", {
        "rule": _rule(enforcement="block")})
    expected_path = os.path.abspath(EVIL)
    assert created["rule"]["id"] == "partner.alpha.block"
    assert created["sync"]["applied"][0]["type"] == "process"
    assert backend.applied_process_blocks == [expected_path]
    assert created["sync"]["errors"] == []

    listed = service.handle_request(peer_a, "rules.list", {})
    assert listed["count"] == 1 and listed["quota"]["used"] == 1
    got = service.handle_request(peer_a, "rules.get", {"rule_id": "partner.alpha.block"})
    assert got["rule"]["enforcement"] == "block"

    # Peer isolation: beta cannot read, update or delete alpha's rule.
    assert service.handle_request(peer_b, "rules.list", {})["count"] == 0
    for method in ("rules.get", "rules.update", "rules.delete"):
        params = {"rule_id": "partner.alpha.block"}
        if method == "rules.update":
            params["rule"] = _rule("partner.alpha.block")
        with pytest.raises(p.ProtocolError) as excinfo:
            service.handle_request(peer_b, method, params)
        assert excinfo.value.code in (p.ERR_NOT_FOUND, p.ERR_FORBIDDEN)

    # Beta has rules.write but no response.request, so active rules are refused.
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "rules.create", {"rule": _rule("partner.beta.block",
                                                                      enforcement="block")})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    assert service.handle_request(peer_b, "rules.create", {
        "rule": _rule("partner.beta.alert", enforcement="alert")})["sync"]["applied"] == []

    updated_rule = _rule(enforcement="block", enabled=False,
                         condition={"field": "subject.image", "op": "iequals", "value": r"C:\Temp\evil2.exe"})
    updated = service.handle_request(peer_a, "rules.update", {
        "rule_id": "partner.alpha.block", "rule": updated_rule})
    assert updated["rule"]["enabled"] is False
    assert updated["sync"]["applied"] == []

    deleted = service.handle_request(peer_a, "rules.delete", {"rule_id": "partner.alpha.block"})
    assert deleted["deleted"] is True
    assert "additive" in deleted["sync"]["note"]
    # Deleting a rule never pretends the driver's additive entry was removed.
    assert expected_path in backend.applied_process_blocks
    assert (tmp_path / "logs" / "audit.jsonl").is_file()

    # Duplicate id is rejected, and permission denial is explicit.
    service.handle_request(peer_a, "rules.create", {"rule": _rule("partner.alpha.dup", enforcement="alert")})
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "rules.create", {"rule": _rule("partner.alpha.dup", enforcement="alert")})
    assert excinfo.value.code == p.ERR_CONFLICT
    no_read = registry.get(PEER_B)
    assert no_read is not None
    # system.info / rules.validate / simulate work without write permission
    assert service.handle_request(peer_b, "rules.validate", {"rule": _rule("x", enforcement="alert")})["valid"] is True
    sim = service.handle_request(peer_b, "rules.simulate", {
        "rule": _rule("x", enforcement="alert"),
        "event": {"event": "process_create", "subject": {"image": EVIL}}})
    assert sim["matched"] is True


def test_loader_event_poll_and_response(tmp_path):
    backend = MockBackend()
    service, registry, store, _ = _service(tmp_path, backend=backend)
    peer_a = _peer(registry, PEER_A)
    service.handle_request(peer_a, "rules.create", {
        "rule": _rule("partner.alpha.kill", enforcement="terminate")})

    backend.push_event({
        "event": "process_create", "source": "r0", "category": "process",
        "action": "observed",
        "subject": {"pid": 1234, "parent_pid": 100, "image": EVIL},
        "object": {}, "labels": ["execution"],
    })
    polled = service.handle_request(peer_a, "events.poll", {"since_seq": 0, "max_events": 16})
    assert polled["backend_poll"] == {"ok": True, "processed": 1, "error": ""}
    assert len(polled["events"]) == 1
    row = polled["events"][0]
    event = row["event"]
    assert event["schema"] == "dreamav.event.v1"
    assert event["action"] == "terminated"
    assert event["category"] == "process"
    assert "partner:partner.alpha" in event["labels"]
    assert "rule:partner.alpha.kill" in event["labels"]
    assert event["object"]["matched_rules"] == [
        "builtin.process.temp_execution", "partner.alpha.kill"]
    assert backend.terminated[-1] == {"process_id": 1234, "create_time": 0}
    assert polled["next_seq"] == row["seq"] == 1

    # Polling again yields no new alerts; backend queue is empty.
    again = service.handle_request(peer_a, "events.poll", {"since_seq": polled["next_seq"]})
    assert again["events"] == [] and again["next_seq"] == 1

    # Already-blocked driver event is reported as blocked, not terminated again.
    backend.push_event({
        "event": "process_create", "source": "r0", "category": "process",
        "action": "blocked", "subject": {"pid": 1235, "image": EVIL}, "object": {},
    })
    blocked = service.handle_request(peer_a, "events.poll", {"since_seq": 1})
    assert blocked["events"][0]["event"]["action"] == "blocked"
    assert len(backend.terminated) == 1

    # response.request wraps the driver terminate primitive.
    response = service.handle_request(peer_a, "response.request", {
        "action": "terminate_process", "process_id": 4321, "reason": "test"})
    assert response["status"] == "completed"
    assert backend.terminated[-1]["process_id"] == 4321

    # Beta does not have response.request.
    peer_b = _peer(registry, PEER_B)
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "response.request", {
            "action": "terminate_process", "process_id": 4321})
    assert excinfo.value.code == p.ERR_FORBIDDEN

    # Backend raw-event normalization keeps the fields rules depend on.
    raw_ctx = normalize_raw_event({
        "type": "registry", "action": "observed", "process_id": 9,
        "process_path": EVIL, "key_path": r"\REGISTRY\MACHINE\Software\Bad",
        "value_name": "Run", "time": 1, "time_iso": ""})
    assert raw_ctx["event"] == "reg_set_value"
    assert raw_ctx["object"]["registry_path"].endswith("Software\\Bad")


def test_revoked_response_permission_downgrades_active_rules(tmp_path):
    backend = MockBackend()
    service, registry, store, _ = _service(tmp_path, backend=backend)
    peer_a = _peer(registry, PEER_A)
    service.handle_request(peer_a, "rules.create", {
        "rule": _rule("partner.alpha.active", enforcement="terminate")})
    # Rewrite peers.json without response.request and force reload.
    _peers(tmp_path, extra_a={"permissions": [
        "system.read", "events.read", "rules.read", "rules.simulate", "rules.write"]})
    registry.reload(force=True)
    backend.push_event({
        "event": "process_create", "source": "r0", "category": "process",
        "action": "observed", "subject": {"pid": 3210, "image": EVIL}, "object": {}})
    polled = service.handle_request(_peer(registry, PEER_A), "events.poll", {"since_seq": 0})
    assert polled["events"][0]["event"]["action"] == "alerted"
    assert backend.terminated == []
    # Also refuse writing a new active rule now that permission is gone.
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(_peer(registry, PEER_A), "rules.create", {
            "rule": _rule("partner.alpha.active2", enforcement="block")})
    assert excinfo.value.code == p.ERR_FORBIDDEN


def test_handshake_rejects_binary_hash_mismatch(tmp_path):
    service, registry, store, backend = _service(
        tmp_path, extra_a={"binary_sha256": ["00" * 32]})
    server_sock, client_sock = socket.socketpair()
    out: dict = {}

    def run_server():
        out.update(serve_stream(_SocketStream(server_sock), service, registry,
                                AuthLimiter(), process_sha256="11" * 32))

    thread = threading.Thread(target=run_server, daemon=True)
    thread.start()
    client = PartnerClient(_SocketStream(client_sock), PEER_A, SECRET_A)
    with pytest.raises(p.ProtocolError) as excinfo:
        client.handshake()
    assert excinfo.value.code == p.ERR_UNAUTHENTICATED
    client.close()
    thread.join(timeout=5.0)
    assert out.get("authenticated") is False


def test_end_to_end_loader_handshake_and_methods(tmp_path):
    service, registry, store, backend = _service(tmp_path)
    server_sock, client_sock = socket.socketpair()
    server_stream = _SocketStream(server_sock)
    result: dict = {}

    def run_server():
        result.update(serve_stream(server_stream, service, registry, AuthLimiter()))

    thread = threading.Thread(target=run_server, daemon=True)
    thread.start()
    client = PartnerClient(_SocketStream(client_sock), PEER_A, SECRET_A)
    try:
        ready = client.handshake()
        assert ready["protocol"] == "1.1"
        assert "rules.write" in ready["permissions"]
        info = client.request("system.info", {})
        assert info["name"] == "DreamAV Partner Loader"
        assert info["peer"]["peer_id"] == PEER_A
        caps = client.request("system.capabilities", {})
        assert "rules.create" in caps["methods"] and "events.poll" in caps["methods"]
        created = client.request("rules.create", {
            "rule": _rule("partner.alpha.e2e", enforcement="block")})
        assert created["rule"]["id"] == "partner.alpha.e2e"
        backend.push_event({
            "event": "process_create", "source": "r0", "category": "process",
            "action": "observed", "subject": {"pid": 2222, "image": EVIL}, "object": {}})
        polled = client.request("events.poll", {"since_seq": 0})
        assert polled["events"][0]["event"]["action"] == "terminated"
        assert client.request("session.ping", {})["pong"] is True
        client.bye()
    finally:
        client.close()
    thread.join(timeout=5.0)
    assert not thread.is_alive()
    assert result.get("authenticated") is True


def test_handshake_rejects_wrong_secret_and_supports_v10(tmp_path):
    service, registry, store, backend = _service(tmp_path)
    # Wrong secret
    s1, c1 = socket.socketpair()
    out: dict = {}

    def server1():
        out.update(serve_stream(_SocketStream(s1), service, registry, AuthLimiter()))

    t1 = threading.Thread(target=server1, daemon=True)
    t1.start()
    bad = PartnerClient(_SocketStream(c1), PEER_A, "cc" * 32)
    with pytest.raises(p.ProtocolError) as excinfo:
        bad.handshake()
    assert excinfo.value.code == p.ERR_UNAUTHENTICATED
    bad.close()
    t1.join(timeout=5.0)
    assert out.get("authenticated") is False

    # Legacy v1.0 client still negotiates and works.
    s2, c2 = socket.socketpair()
    out2: dict = {}

    def server2():
        out2.update(serve_stream(_SocketStream(s2), service, registry, AuthLimiter()))

    t2 = threading.Thread(target=server2, daemon=True)
    t2.start()
    old = PartnerClient(_SocketStream(c2), PEER_A, SECRET_A, version="1.0")
    try:
        ready = old.handshake()
        assert ready["protocol"] == "1.0"
        assert "server_proof" not in ready
        assert old.request("session.ping", {})["pong"] is True
        old.bye()
    finally:
        old.close()
    t2.join(timeout=5.0)
    assert out2.get("authenticated") is True


@pytest.mark.skipif(os.name != "nt", reason="Windows named pipe transport")
def test_loader_cli_self_protection_default_and_fail_closed(tmp_path, monkeypatch, capsys):
    from dreamav.partner import loader

    args = loader.build_parser().parse_args(["serve", "--backend", "mock"])
    assert args.self_protect is True
    assert args.self_protect_ppl is False
    assert args.poll_interval == 0.05
    args_off = loader.build_parser().parse_args(
        ["serve", "--backend", "mock", "--no-self-protect"])
    assert args_off.self_protect is False

    config = tmp_path / "peers.json"
    config.write_text(json.dumps({"schema": "dreamav.peers.v1", "peers": []}),
                      encoding="utf-8")
    backend = MockBackend()
    monkeypatch.setattr(backend, "enable_self_protection",
                        lambda: {"ok": False, "active": False,
                                 "error": "kernel anchor denied"})
    monkeypatch.setattr(loader, "MockBackend", lambda: backend)
    code = loader.main([
        "serve", "--backend", "mock", "--config", str(config),
        "--rules-dir", str(tmp_path / "rules"),
        "--feature-dir", str(tmp_path / "features"),
        "--pipe", rf"\\.\pipe\DreamAV.PartnerLoader.FailClosed.{uuid.uuid4().hex}",
    ])
    assert code == 1
    error_text = capsys.readouterr().err
    assert "loader_self_protection" in error_text
    assert backend.self_protection is False
    assert backend.protected_pids == []


def test_windows_pipe_transport_round_trip(tmp_path):
    from dreamav.partner.pipe_server import WindowsPipeServer

    service, registry, store, backend = _service(tmp_path)
    pipe_name = rf"\\.\pipe\DreamAV.PartnerLoader.Test.{uuid.uuid4().hex}"
    limiter = AuthLimiter()

    def handler(stream, client_pid):
        serve_stream(stream, service, registry, limiter, client_pid=client_pid)

    # The production listener uses SYSTEM/Administrators only; this test runs
    # non-elevated, so widen the test instance to Authenticated Users while
    # still exercising the real SDDL/CreateNamedPipeW code path.
    server = WindowsPipeServer(
        pipe_name, handler,
        sddl="D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = PartnerClient.connect_pipe(pipe_name, PEER_A, SECRET_A)
        try:
            ready = client.handshake()
            assert ready["protocol"] == "1.1"
            assert client.request("system.info", {})["peer"]["peer_id"] == PEER_A
            client.bye()
        finally:
            client.close()
    finally:
        server.stop()
        thread.join(timeout=5.0)
        server.join(timeout=2.0)
    assert not thread.is_alive()


def test_wesp_os_warning_and_loader_surfaces_below_windows_11(tmp_path, monkeypatch):
    import importlib

    from dreamav.partner import wesp_runtime

    probe_module = importlib.import_module("dreamav.wesp.probe")
    below_doc = {
        "ok": True, "installed": True, "loadable": False,
        "os_supported": False, "os_below_windows_11": True,
        "requires_windows_11": True, "preview_build_supported": False,
        "admin": True, "test_mode": False,
        "windows": "Windows 10 (10.0.19045)", "build": "10.0.19045.3803",
        "reason": "wesp_requires_windows_11",
        "error": "当前系统低于 Windows 11，WESP 不可用：Windows 10 或更早版本（构建 19045）不支持 WESP",
    }
    monkeypatch.setattr(probe_module, "probe", lambda _check=False: dict(below_doc))

    summary = wesp_runtime.wesp_platform_summary(mock=False)
    assert summary["os_below_windows_11"] is True
    assert summary["os_supported"] is False
    assert summary["available"] is False
    assert summary["reason"] == "wesp_requires_windows_11"
    warning = wesp_runtime.wesp_os_warning(summary)
    assert warning is not None
    assert warning["code"] == "wesp_requires_windows_11"
    assert warning["reason"] == "wesp_requires_windows_11"
    assert "低于 Windows 11" in warning["message"]
    assert "WESP 不可用" in warning["message"]
    assert "R0" in warning["hint"]
    mock_summary = wesp_runtime.wesp_platform_summary(mock=True)
    assert mock_summary["available"] is True
    assert mock_summary["os_below_windows_11"] is True
    mock_warning = wesp_runtime.wesp_os_warning(mock_summary)
    assert mock_warning is not None and "Mock" in mock_warning["hint"]
    supported = dict(below_doc, os_supported=True, os_below_windows_11=False, reason="")
    assert wesp_runtime.wesp_os_warning(supported) is None

    service, registry, _, _ = _service(
        tmp_path, extra_a={"permissions": ["system.read", "driver.read"]})
    peer = _peer(registry, PEER_A)
    info = service.handle_request(peer, "system.info", {})
    assert info["wesp"]["os_below_windows_11"] is True
    assert info["warnings"] and info["warnings"][0]["code"] == "wesp_requires_windows_11"
    assert "低于 Windows 11" in info["warnings"][0]["message"]
    caps = service.handle_request(peer, "system.capabilities", {})
    assert caps["warnings"] and caps["warnings"][0]["code"] == "wesp_requires_windows_11"

    original_driver_status = service.drivers._driver_status

    def fake_driver_status(name):
        if name == "wesp":
            return {
                "available": False, "installed": True, "loadable": False,
                "os_supported": False, "os_below_windows_11": True,
                "requires_windows_11": True, "reason": "wesp_requires_windows_11",
                "error": "当前系统低于 Windows 11，WESP 不可用", "mock": False,
            }
        return original_driver_status(name)

    monkeypatch.setattr(service.drivers, "_driver_status", fake_driver_status)
    driver_status = service.handle_request(peer, "drivers.status", {})
    assert driver_status["warnings"] and \
        driver_status["warnings"][0]["code"] == "wesp_requires_windows_11"
    assert "低于 Windows 11" in driver_status["warnings"][0]["message"]
    service.close()


def test_loader_cli_startup_warns_below_windows_11(tmp_path, monkeypatch, capsys):
    from dreamav.partner import loader

    warning_summary = {
        "ok": True, "backend": "dreamav-wesp", "mock": False,
        "available": False, "installed": True, "loadable": False,
        "os_supported": False, "os_below_windows_11": True,
        "requires_windows_11": True, "preview_build_supported": False,
        "admin": True, "test_mode": False,
        "windows": "Windows 10 (10.0.19045)", "build": "10.0.19045.3803",
        "reason": "wesp_requires_windows_11",
        "error": "当前系统低于 Windows 11，WESP 不可用",
    }
    monkeypatch.setattr(loader, "wesp_platform_summary",
                        lambda mock=False: {**warning_summary, "mock": bool(mock)})

    class FakePipe:
        def __init__(self, *_args, **_kwargs):
            pass

        def serve_forever(self):
            return None

        def stop(self, close_clients=True):
            pass

        def join(self, timeout=None):
            pass

    monkeypatch.setattr(loader, "WindowsPipeServer", FakePipe)
    config = tmp_path / "peers.json"
    config.write_text(json.dumps({"schema": "dreamav.peers.v1", "peers": []}),
                      encoding="utf-8")
    code = loader.main([
        "serve", "--backend", "mock", "--no-self-protect",
        "--config", str(config),
        "--rules-dir", str(tmp_path / "rules"),
        "--feature-dir", str(tmp_path / "features"),
        "--pipe", rf"\\.\pipe\DreamAV.PartnerLoader.Warn.{uuid.uuid4().hex}",
    ])
    assert code == 0
    captured = capsys.readouterr()
    started = json.loads(captured.out.strip().splitlines()[-1])
    assert started["event"] == "dreamav.partner_loader.started"
    assert started["wesp"]["os_below_windows_11"] is True
    assert started["warnings"][0]["code"] == "wesp_requires_windows_11"
    assert "低于 Windows 11" in started["warnings"][0]["message"]
    stderr_lines = [json.loads(line) for line in captured.err.strip().splitlines()]
    assert any(row.get("event") == "dreamav.partner_loader.warning"
               and row.get("code") == "wesp_requires_windows_11"
               and "低于 Windows 11" in row.get("message", "")
               for row in stderr_lines)


def test_system_shutdown_requires_permission_and_explicit_confirm(tmp_path):
    service, registry, store, backend = _service(tmp_path)
    peer = _peer(registry, PEER_A)
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer, "system.shutdown", {"confirm": True})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    assert service.shutdown_requested is False

    perms = ["system.read", "system.shutdown", "events.read", "rules.read", "rules.simulate"]
    (tmp_path / "with-shutdown").mkdir()
    service2, registry2, store2, backend2 = _service(
        tmp_path / "with-shutdown", extra_a={"permissions": perms})
    peer2 = _peer(registry2, PEER_A)
    for bad in ({}, {"confirm": False}, {"confirm": "true"}, {"confirm": True, "reason": 5},
                {"confirm": True, "reason": "x" * 257}):
        with pytest.raises(p.ProtocolError) as excinfo:
            service2.handle_request(peer2, "system.shutdown", bad)
        assert excinfo.value.code == p.ERR_INVALID_PARAMS
        assert service2.shutdown_requested is False
    assert service2.shutdown_event.is_set() is False

    result = service2.handle_request(peer2, "system.shutdown",
                                     {"confirm": True, "reason": " maintenance "})
    assert result["accepted"] is True and result["shutting_down"] is True
    assert result["already_requested"] is False
    assert result["request"]["peer_id"] == PEER_A
    assert result["request"]["reason"] == "maintenance"
    assert service2.shutdown_requested is True
    assert service2.shutdown_event.is_set() is True
    again = service2.handle_request(peer2, "system.shutdown", {"confirm": True})
    assert again["already_requested"] is True
    service.close()
    service2.close()


def test_system_shutdown_response_flushed_before_session_closes(tmp_path):
    perms = ["system.read", "system.shutdown", "events.read", "rules.read", "rules.simulate"]
    service, registry, store, backend = _service(
        tmp_path, extra_a={"permissions": perms})
    server_sock, client_sock = socket.socketpair()
    server_stream = _SocketStream(server_sock)
    result: dict = {}

    def run_server():
        try:
            result.update(serve_stream(server_stream, service, registry, AuthLimiter()))
        finally:
            server_stream.close()

    thread = threading.Thread(target=run_server, daemon=True)
    thread.start()
    client = PartnerClient(_SocketStream(client_sock), PEER_A, SECRET_A)
    try:
        client.handshake()
        caps = client.request("system.capabilities", {})
        assert "system.shutdown" in caps["methods"]
        assert caps["features"]["authenticated_shutdown"] is True
        reply = client.request("system.shutdown", {"confirm": True, "reason": "test"})
        assert reply["accepted"] is True and reply["shutting_down"] is True
        # Listener closes the session right after flushing this response.
        with pytest.raises((EOFError, OSError, p.ProtocolError)):
            client.request("system.info", {})
    finally:
        client.close()
    thread.join(timeout=5.0)
    assert not thread.is_alive()
    assert result.get("authenticated") is True
    assert service.shutdown_requested is True
    assert service.wait_shutdown_response(0.1) is True
    service.close()


def test_console_control_handler_installs_and_parser_has_shutdown():
    from dreamav.partner import loader
    from dreamav.partner.console import install_ignore_console_control_events

    installed = install_ignore_console_control_events()
    assert installed == (os.name == "nt")
    assert install_ignore_console_control_events() == installed
    parsed = loader.build_parser().parse_args(
        ["shutdown", "--peer-id", PEER_A, "--reason", "maintenance"])
    assert parsed.func is loader._cmd_shutdown
    assert parsed.peer_id == PEER_A and parsed.reason == "maintenance"