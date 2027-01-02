"""Guard R0 控制路径单测：不启停 Guard，不访问设备、进程列表、服务或注册表。"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from dreamav.guard import core
from dreamav.r0 import bridge, system_protection
from dreamav.r0 import client as r0_client


@pytest.fixture(autouse=True)
def isolated_r0(monkeypatch):
    """只保留 Guard 配置解析及待测 R0 方法；其他子系统均用内存替身。"""
    for name in ("DecoyManager", "AuditLog", "Quarantine", "RuleSet", "FileProtectionManager",
                 "SelfProtectionMonitor", "RegistryWatchManager", "BehaviorRuleStudio",
                 "GuardAiAssistant"):
        monkeypatch.setattr(core, name, Mock())
    monkeypatch.setattr(core, "default_dirs", list)
    monkeypatch.setattr(core, "load_self_protection_config", Mock(
        return_value=SimpleNamespace(enabled=False, interval=1, warnings=[])))
    for name in ("_advanced_init", "_refresh_policy_snapshot", "_start_r0_telemetry",
                 "_notify_experience", "_observe_adaptive_event", "_memory_settings"):
        monkeypatch.setattr(core.Guard, name, Mock(return_value=None))
    events = []
    core.AuditLog.return_value.emit.side_effect = lambda item, **kw: events.append(item) or item
    core.AuditLog.return_value.events.side_effect = lambda limit: events[-limit:]
    monkeypatch.setattr(system_protection, "find_system_processes", Mock(return_value=[]))
    monkeypatch.setattr(bridge, "sync_registry", Mock(return_value={"ok": True}))
    monkeypatch.setattr(r0_client, "R0Client", Mock(side_effect=AssertionError("需要假客户端")))


READY = {"protocol_version": 1, "driver_version": 0x1401, "read_only": False}


def _client(monkeypatch):
    client = Mock(read_only=False)
    client.version.return_value = {**READY, "self_protection": True}
    client.status.return_value = {"mode": "block"}
    monkeypatch.setattr(r0_client, "R0Client", Mock(return_value=client))
    return client


def _assert_retired(guard, client):
    status = guard.self_ppl_status()
    assert status["requested"] and status["enabled"]  # 仅为兼容旧配置
    assert not any(status[key] for key in ("active", "applied", "supported"))
    assert not guard._module_flags()["self_ppl"]
    assert not guard._collect_self_attestation()["kernel"]["ppl_applied"]
    assert not any(e["action"] == "self_ppl" for e in guard.events())
    client.set_self_protection.assert_not_called()
    client.self_protection_status.assert_not_called()
    client.set_process_ppl.assert_not_called()


def test_same_client_checked_before_first_write_no_private_fallback(tmp_path, monkeypatch):
    client = _client(monkeypatch)
    guard = core.Guard({"self_ppl": True, "r0_block": True}, data_dir=tmp_path)
    guard._start_r0()
    r0_client.R0Client.assert_called_once_with()
    assert client.method_calls == [call.open(), call.version(), call.set_mode("block")]
    assert guard._r0_client is client
    assert guard._verify_r0_self_protection()["reapplied"] == []
    assert not guard._module_flags()["self_handle"]
    _assert_retired(guard, client)
    guard._stop_r0()
    assert client.method_calls[-3:] == [call.version(), call.set_mode("monitor"), call.close()]
    _assert_retired(guard, client)


@pytest.mark.parametrize("info", [
    {**READY, "driver_version": 0x0D0E, "self_protection": True},
    {**READY, "protocol_version": 2}, {**READY, "read_only": True},
    {**READY, "available": False}, {"protocol_version": 1, "driver_version": 0x1401},
    {}, None, OSError("version failed"),
], ids=["legacy", "protocol", "read-only", "unavailable", "unknown-access", "empty",
        "missing", "exception"])
def test_unready_never_writes_or_publishes_client(tmp_path, monkeypatch, info):
    client = _client(monkeypatch)
    client.version.side_effect = [info]
    guard = core.Guard({"r0_block": True, "r0_registry_block": True,
                        "key_process_protection": True}, data_dir=tmp_path)
    guard._start_r0()
    guard._verify_r0_self_protection()
    guard._stop_r0()
    assert client.method_calls == [call.open(), call.version(), call.close()]
    assert not guard.r0_client_ready() and guard.r0_block_status()["error"]
    assert not guard.r0_registry_status()["active"]
    guard._start_r0_telemetry.assert_not_called()
    bridge.sync_registry.assert_not_called()
    system_protection.find_system_processes.assert_not_called()
    _assert_retired(guard, client)


def test_missing_version_never_writes(tmp_path, monkeypatch):
    client = _client(monkeypatch)
    client.version = None
    guard = core.Guard({"r0_block": True}, data_dir=tmp_path)
    guard._start_r0()
    assert client.method_calls == [call.open(), call.close()]
    assert not guard.r0_client_ready()
    _assert_retired(guard, client)


def test_query_failure_after_callback_write_does_not_hide_cleanup(tmp_path, monkeypatch):
    client = _client(monkeypatch)
    client.version.return_value = {**READY, "kernel_self_protection": True}
    client.set_kernel_self_protection.return_value = {"ok": True}
    client.kernel_self_protection_status.side_effect = OSError("kernel status unavailable")
    client.protection_status.side_effect = OSError("handle status unavailable")
    guard = core.Guard({"self_ppl": True}, data_dir=tmp_path)
    guard._start_r0()
    assert not guard._module_flags()["self_handle"]
    assert guard._verify_r0_self_protection()["reapplied"] == []
    guard._stop_r0()
    assert client.set_kernel_self_protection.call_args_list == [call(True), call(False)]
    assert client.set_protection_mode.call_args_list == [call("enabled"), call("disabled")]
    client.close.assert_called_once_with()
    _assert_retired(guard, client)


@pytest.mark.parametrize("error", [None, False, "拒绝写入"])
def test_only_empty_readiness_error_allows_writes(tmp_path, monkeypatch, error):
    client = _client(monkeypatch)
    monkeypatch.setattr(r0_client, "readiness_error", Mock(return_value=error))
    guard = core.Guard({"r0_block": True}, data_dir=tmp_path)
    guard._start_r0()
    r0_client.readiness_error.assert_called_once_with(client.version.return_value)
    assert client.method_calls == [call.open(), call.version(), call.close()]
    assert not guard.r0_client_ready()


@pytest.mark.parametrize("failure", ["read-only", "legacy", "exception"])
def test_recheck_and_cleanup_skip_all_writes_if_readiness_lost(tmp_path, monkeypatch, failure):
    client = _client(monkeypatch)
    client.version.return_value = {**READY, "kernel_self_protection": False}
    client.protection_status.return_value = {
        "enabled": True, "object_callbacks_registered": True, "protected_processes": 1}
    guard = core.Guard({"r0_block": True, "r0_registry_block": True}, data_dir=tmp_path)
    guard._start_r0()
    assert guard.self_handle_status()["active"]
    client.reset_mock()
    if failure == "read-only":
        client.read_only = True
    elif failure == "legacy":
        client.version.return_value = {**READY, "driver_version": 0x0D0E}
    else:
        client.version.side_effect = OSError("driver gone")
    result = guard._verify_r0_self_protection()
    assert not result["ok"] and not result["reapplied"]
    assert not guard.r0_client_ready() and not guard.self_handle_status()["active"]
    assert not guard._module_flags()["self_handle"] and not guard.r0_block_status()["active"]
    assert not guard.r0_registry_status()["active"]
    guard._stop_r0()
    assert client.method_calls == [call.version(), call.version(), call.close()]
    assert guard._r0_client is None
    _assert_retired(guard, client)
