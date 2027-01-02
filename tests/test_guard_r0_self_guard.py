"""R0 自保护状态复核：被外部清除/切换后由 Guard 自动重新施加并留痕。"""

from __future__ import annotations

import os

from dreamav.guard.core import Guard
from dreamav.guard.vulnerable_driver import VulnerableDriverGuard
from tests.test_guard_ppl_retired import READY, isolated_r0  # noqa: F401 - autouse fixture


class FakeR0:
    instances: list["FakeR0"] = []

    def __init__(self) -> None:
        self.mode = "monitor"
        self.legacy_calls = []
        self.protection_mode = False
        self.protected: list[int] = []
        self.policy_enabled = False
        self.block_names: list[str] = []
        self.allow_names: list[str] = []
        self.hashes: list[bytes] = []
        self.opened = False
        self.closed = False
        FakeR0.instances.append(self)

    def open(self) -> "FakeR0":
        self.opened = True
        return self

    def version(self) -> dict:
        return {**READY, "kernel_self_protection": False}

    def close(self) -> None:
        self.closed = True

    def set_mode(self, mode: str) -> None:
        self.mode = mode

    def status(self) -> dict:
        return {"mode": self.mode, "protected_keys": 0, "process_rules": 0}

    def set_self_protection(self, enable: bool) -> dict:
        self.legacy_calls.append(("set", enable))
        raise AssertionError("旧接口已停用")

    def self_protection_status(self) -> dict:
        self.legacy_calls.append(("query",))
        raise AssertionError("不应再查询旧接口")

    def add_protected_process(self, pid: int) -> None:
        if int(pid) not in self.protected:
            self.protected.append(int(pid))

    def clear_protected_processes(self) -> None:
        self.protected.clear()

    def set_protection_mode(self, mode: str) -> None:
        self.protection_mode = mode == "enabled"

    def protection_status(self) -> dict:
        return {
            "available": True,
            "object_callbacks_registered": True,
            "enabled": self.protection_mode,
            "protected_processes": len(self.protected),
            "max_protected_processes": 64,
            "handle_access_reduced": 0,
            "callback_status": 0,
        }

    def set_driver_policy(self, block, allow, enabled) -> dict:
        self.block_names = list(block)
        self.allow_names = list(allow)
        self.policy_enabled = bool(enabled)
        return self.driver_policy()

    def set_driver_hashes(self, hashes) -> dict:
        self.hashes = list(hashes)
        return self.driver_policy()

    def clear_driver_hashes(self) -> dict:
        self.hashes = []
        return self.driver_policy()

    def driver_policy(self) -> dict:
        return {
            "enabled": self.policy_enabled,
            "block_count": len(self.block_names),
            "allow_count": len(self.allow_names),
            "blocked_loads": 0,
            "max_rules": 64,
            "hash_count": len(self.hashes),
            "hash_blocked": 0,
            "max_hashes": 0,
        }


def _fake_targets(pid: int = 600):
    def find(_names, *, system_root=None, process_iter=None):
        return [{"pid": pid, "name": "lsass.exe",
                 "exe": r"c:\windows\system32\lsass.exe"}]
    return find


def test_r0_self_guard_rechecks_handle_key_process_and_mode(tmp_path, monkeypatch) -> None:
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import system_protection

    FakeR0.instances.clear()
    monkeypatch.setattr(r0_client, "R0Client", FakeR0)
    monkeypatch.setattr(system_protection, "find_system_processes", _fake_targets(600))
    guard = Guard({
        "self_ppl": True, "key_process_protection": True, "r0_block": True,
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
    }, data_dir=tmp_path)
    try:
        guard._start_r0()
        r0 = FakeR0.instances[-1]
        assert r0.mode == "block"
        assert not r0.legacy_calls and r0.protection_mode is True
        assert set(r0.protected) == {600, os.getpid()}

        # 假客户端模拟关闭句柄保护、清空名单、切回 monitor。
        r0.protection_mode = False
        r0.protected.clear()
        r0.mode = "monitor"
        result = guard._verify_r0_self_protection()
        assert result["ok"] is True, result
        assert set(result["reapplied"]) == {"self_handle", "key_process", "r0_mode"}
        assert not r0.legacy_calls
        assert r0.protection_mode is True
        assert set(r0.protected) == {600, os.getpid()}
        assert r0.mode == "block"

        status = guard.r0_self_guard_status()
        assert status["enabled"] is True
        assert status["checks"] >= 1
        assert status["reapplied"] == 1
        assert set(status["last_reapplied"]) == {"self_handle", "key_process", "r0_mode"}
        assert status["components"]["self_handle"]["reapplied"] == 1
        assert status["components"]["self_ppl"]["checks"] == 0
        assert status["components"]["key_process"]["reapplied"] == 1
        assert status["components"]["r0_mode"]["reapplied"] == 1
        events = guard.events(100)
        assert not any(item.get("action") == "self_ppl" for item in events)
        assert any(item.get("action") == "self_handle" and item.get("reapplied") is True
                   and item.get("verdict") == "high" for item in events)
        assert any(item.get("action") == "key_process_protection"
                   and item.get("reapplied") is True for item in events)
        assert any(item.get("action") == "r0_block" and item.get("reapplied") is True
                   for item in events)
    finally:
        guard._stop_r0()
    assert not r0.legacy_calls


def test_r0_self_guard_reregisters_restarted_lsass(tmp_path, monkeypatch) -> None:
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import system_protection

    FakeR0.instances.clear()
    monkeypatch.setattr(r0_client, "R0Client", FakeR0)
    monkeypatch.setattr(system_protection, "find_system_processes", _fake_targets(600))
    guard = Guard({
        "self_ppl": False, "key_process_protection": True,
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
    }, data_dir=tmp_path)
    try:
        guard._start_r0()
        r0 = FakeR0.instances[-1]
        assert 600 in r0.protected
        monkeypatch.setattr(system_protection, "find_system_processes", _fake_targets(700))
        result = guard._verify_r0_self_protection()
        assert result["ok"] is True, result
        assert result["reapplied"] == ["key_process"]
        assert 700 in r0.protected
        assert 700 in {item["pid"] for item in guard.key_process_status()["registered"]}
    finally:
        guard._stop_r0()


def test_r0_self_guard_reasserts_driver_policy(tmp_path) -> None:
    fake = FakeR0()
    guard = Guard({
        "self_ppl": False, "key_process_protection": False, "r0_block": False,
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
    }, data_dir=tmp_path)
    try:
        guard.vulnerable_driver = True
        guard._r0_client = fake
        guard._driver_guard = VulnerableDriverGuard(
            enabled=True, block_names=("evil.sys",), allow_names=(),
            hashes=(b"\x01" * 32, b"\x02" * 32), client=fake)
        guard._driver_guard_ready = True
        applied = guard._driver_guard.apply()
        assert applied["hash_count"] == 2 and applied["block_count"] == 1
        fake.policy_enabled = False
        fake.hashes = []
        fake.block_names = []
        result = guard._verify_r0_self_protection()
        assert result["ok"] is True, result
        assert result["reapplied"] == ["driver_policy"]
        assert fake.policy_enabled is True
        assert len(fake.hashes) == 2 and fake.block_names == ["evil.sys"]
        status = guard.r0_self_guard_status()
        assert status["components"]["driver_policy"]["reapplied"] == 1
        assert status["last_reapplied"] == ["driver_policy"]
        event = next(item for item in guard.events(20)
                     if item.get("action") == "driver_block" and item.get("reapplied") is True)
        assert event["verdict"] == "high"
        assert "2 条 SHA-256" in event["detail"]
    finally:
        guard._stop_r0()


def test_r0_self_guard_failure_is_deduplicated(tmp_path, monkeypatch) -> None:
    from dreamav.r0 import client as r0_client

    fake = FakeR0()
    monkeypatch.setattr(r0_client, "R0Client", lambda: fake)

    def broken_status():
        raise OSError("driver gone")

    guard = Guard({
        "self_ppl": True, "key_process_protection": False, "r0_block": False,
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
    }, data_dir=tmp_path)
    try:
        guard._start_r0()
        assert guard.self_handle_status()["active"]
        monkeypatch.setattr(fake, "protection_status", broken_status)
        first = guard._verify_r0_self_protection()
        second = guard._verify_r0_self_protection()
        assert first["ok"] is False and first["errors"]
        assert second["ok"] is False and second["errors"]
        status = guard.r0_self_guard_status()
        assert "driver gone" in status["error"]
        assert status["components"]["self_handle"]["last_error"]
        assert status["components"]["self_ppl"]["checks"] == 0
        assert not guard.self_handle_status()["active"]
        assert not guard._module_flags()["self_handle"]
        failures = [item for item in guard.events(100)
                    if item.get("action") == "failed"
                    and "R0 自保护状态复核/恢复失败" in str(item.get("detail"))]
        assert len(failures) == 1, failures
    finally:
        guard._stop_r0()
    assert not fake.legacy_calls


class _UnsupportedSelfPplR0(FakeR0):
    """兼容字段不能用来判定旧 PPL 能力。"""

    def version(self) -> dict:
        return {**super().version(), "self_protection": False, "self_protection_ioctl": True}


def test_r0_self_guard_skips_self_ppl_when_driver_unsupported(tmp_path, monkeypatch) -> None:
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import system_protection

    FakeR0.instances.clear()
    monkeypatch.setattr(r0_client, "R0Client", _UnsupportedSelfPplR0)
    monkeypatch.setattr(system_protection, "find_system_processes", _fake_targets(600))
    guard = Guard({
        "self_ppl": True, "key_process_protection": True, "r0_block": True,
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
    }, data_dir=tmp_path)
    try:
        guard._start_r0()
        r0 = FakeR0.instances[-1]
        assert not r0.legacy_calls
        status = guard.self_ppl_status()
        assert status["requested"] is True
        assert status["supported"] is False
        assert status["applied"] is False and status["active"] is False
        assert "停用" in status["error"]
        before = guard.r0_self_guard_status()["components"]["self_ppl"]["checks"]
        result = guard._verify_r0_self_protection()
        assert result["ok"] is True, result
        after = guard.r0_self_guard_status()
        assert after["components"]["self_ppl"]["checks"] == before
        assert "self_ppl" not in after["last_reapplied"]
    finally:
        guard._stop_r0()
    assert not r0.legacy_calls


def test_self_ppl_unsupported_falls_back_to_r0_handle_protection(tmp_path, monkeypatch) -> None:
    """当前版本明确声明普通句柄回调，不能将此回调计为 PPL。"""
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import system_protection

    FakeR0.instances.clear()
    monkeypatch.setattr(r0_client, "R0Client", _UnsupportedSelfPplR0)
    monkeypatch.setattr(system_protection, "find_system_processes", _fake_targets(600))
    guard = Guard({
        "self_ppl": True, "key_process_protection": False, "r0_block": False,
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
    }, data_dir=tmp_path)
    try:
        guard._start_r0()
        r0 = FakeR0.instances[-1]
        assert not r0.legacy_calls
        assert os.getpid() in r0.protected and r0.protection_mode is True
        status = guard.self_ppl_status()
        assert status["applied"] is False
        assert status["handle_protected"] is True
        assert status["fallback"] == "r0_handle"
        assert guard.self_handle_status()["active"] is True

        # 模拟外部清空保护名单并关闭保护模式：watchdog 复核重新登记并开启。
        r0.protected.clear()
        r0.protection_mode = False
        result = guard._verify_r0_self_protection()
        assert result["ok"] is True, result
        assert "self_handle" in result["reapplied"]
        assert os.getpid() in r0.protected and r0.protection_mode is True
        events = guard.events(100)
        assert any(item.get("action") == "self_handle" and item.get("reapplied") is True
                   and item.get("verdict") == "high" for item in events)

        # 正常清理 Guard 时关闭句柄保护模式。
        guard._stop_r0()
        assert r0.protection_mode is False
        assert not r0.legacy_calls
    finally:
        guard._stop_r0()


class FakeKernelSelfR0(FakeR0):
    """内存中的回调状态；当前驱动不要求卸载锁。"""

    def __init__(self) -> None:
        super().__init__()
        self.kernel_active = False
        self.kernel_pid = 0
        self.kernel_control_rejected = 0
        self.kernel_enable_rejected = 0
        self.kernel_handle_reduced = 3
        self.kernel_unload_locked = False

    def version(self) -> dict:
        return {**READY, "self_protection": False, "kernel_self_protection": True}

    def kernel_self_protection_status(self) -> dict:
        active = bool(self.kernel_active)
        return {
            "ok": True,
            "active": active,
            "process_id": self.kernel_pid if active else 0,
            "self_protected": active,
            "protection_mode": 1 if self.protection_mode else 0,
            "protection_enabled": bool(self.protection_mode),
            "control_locked": active,
            "unload_locked": bool(active and self.kernel_unload_locked),
            "control_rejected": self.kernel_control_rejected,
            "enable_rejected": self.kernel_enable_rejected,
            "handle_access_reduced": self.kernel_handle_reduced,
            "callback_status": 0,
            "protected_processes": len(self.protected),
            "ntstatus": 0,
            "error": "",
        }

    def set_kernel_self_protection(self, enable: bool, *,
                                   confirmed: bool = True) -> dict:
        if enable:
            if not confirmed:
                raise RuntimeError("内核级自保护需要显式确认")
            if self.kernel_active and self.kernel_pid != os.getpid():
                self.kernel_enable_rejected += 1
                raise RuntimeError("内核级自保护已被其他进程锚定")
            self.kernel_active = True
            self.kernel_pid = os.getpid()
            self.protection_mode = True
            if os.getpid() not in self.protected:
                self.protected.append(os.getpid())
            return self.kernel_self_protection_status()
        if self.kernel_active and self.kernel_pid != os.getpid():
            self.kernel_control_rejected += 1
            raise RuntimeError("只有锚定进程可以关闭内核级自保护")
        self.kernel_active = False
        self.kernel_pid = 0
        self.kernel_unload_locked = False
        if os.getpid() in self.protected:
            self.protected.remove(os.getpid())
        if not self.protected:
            self.protection_mode = False
        return self.kernel_self_protection_status()

    def simulate_external_clear(self) -> None:
        self.kernel_active = False
        self.kernel_pid = 0
        self.kernel_unload_locked = False
        self.protected.clear()
        self.protection_mode = False


def test_kernel_self_protection_preferred_and_watchdog_reanchors(tmp_path, monkeypatch) -> None:
    from dreamav.r0 import client as r0_client

    FakeR0.instances.clear()
    monkeypatch.setattr(r0_client, "R0Client", FakeKernelSelfR0)
    guard = Guard({
        "self_ppl": True, "key_process_protection": False, "r0_block": False,
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
    }, data_dir=tmp_path)
    try:
        guard._start_r0()
        r0 = FakeR0.instances[-1]
        assert isinstance(r0, FakeKernelSelfR0)
        assert r0.kernel_active is True and r0.kernel_pid == os.getpid()
        assert r0.kernel_unload_locked is False
        assert not r0.legacy_calls
        assert guard._self_kernel_active is True
        assert guard._self_handle_active is False

        status = guard.self_ppl_status()
        assert status["applied"] is False and status["active"] is False
        assert not status["supported"] and not status["status"]
        assert status["mode"] == "kernel_r0" and status["kernel_self"] is True
        assert status["handle_protected"] is False and status["fallback"] == ""
        assert guard.self_handle_status()["status"]["control_locked"] is True
        assert guard.self_handle_status()["status"]["unload_locked"] is False
        assert not guard._module_flags()["self_ppl"]
        assert guard._module_flags()["self_handle"]
        assert not guard._collect_self_attestation()["kernel"]["ppl_applied"]
        assert any(item.get("action") == "kernel_self" and "内核级" in str(item.get("detail"))
                   for item in guard.events(100))

        healthy = guard._verify_r0_self_protection()
        assert healthy["ok"] is True and healthy["reapplied"] == [] and not healthy["errors"]
        assert r0.kernel_active is True and guard._self_handle_active is False

        # 模拟状态变化，确认仅记录实际的内核回调组件。
        r0.simulate_external_clear()
        result = guard._verify_r0_self_protection()
        assert result["ok"] is True, result
        assert result["reapplied"] == ["kernel_self"]
        components = guard.r0_self_guard_status()["components"]
        assert components["kernel_self"]["reapplied"] == 1
        assert components["self_ppl"]["checks"] == 0
        assert r0.kernel_active is True and r0.kernel_pid == os.getpid()
        assert r0.kernel_unload_locked is False
        assert guard._self_kernel_active is True and guard._self_handle_active is False
        assert not any(item.get("action") == "self_ppl" for item in guard.events())
        assert any(item.get("action") == "kernel_self" and item.get("reapplied") is True
                   and item.get("verdict") == "high"
                   and "重新锚定" in str(item.get("detail"))
                   for item in guard.events(100))

        guard._stop_r0()
        assert r0.kernel_active is False and r0.kernel_pid == 0
        assert guard._self_kernel_active is False
        assert not r0.legacy_calls
    finally:
        guard._stop_r0()


def test_kernel_self_protection_falls_back_to_handle_when_enable_fails(tmp_path, monkeypatch) -> None:
    from dreamav.r0 import client as r0_client

    class RefusingKernelR0(FakeKernelSelfR0):
        def set_kernel_self_protection(self, enable: bool, *,
                                       confirmed: bool = True) -> dict:
            if enable:
                raise RuntimeError("ACCESS_DENIED: 内核级自保护被拒绝")
            return super().set_kernel_self_protection(enable, confirmed=confirmed)

    FakeR0.instances.clear()
    monkeypatch.setattr(r0_client, "R0Client", RefusingKernelR0)
    guard = Guard({
        "self_ppl": True, "key_process_protection": False, "r0_block": False,
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
    }, data_dir=tmp_path)
    try:
        guard._start_r0()
        r0 = FakeR0.instances[-1]
        assert not r0.legacy_calls
        assert os.getpid() in r0.protected and r0.protection_mode is True
        status = guard.self_ppl_status()
        assert status["mode"] == "r0_handle"
        assert status["kernel_self"] is False and status["handle_protected"] is True
        assert status["fallback"] == "r0_handle"
        assert any("内核级自保护未启用" in item for item in guard._startup_warnings)

        guard._stop_r0()
        assert r0.protection_mode is False
        assert not r0.legacy_calls
    finally:
        guard._stop_r0()


def test_kernel_status_query_failure_never_uses_legacy_or_reports_active(tmp_path, monkeypatch) -> None:
    from dreamav.r0 import client as r0_client

    fake = FakeKernelSelfR0()
    monkeypatch.setattr(r0_client, "R0Client", lambda: fake)

    def broken_status():
        raise OSError("query failed")

    guard = Guard({"self_ppl": True}, data_dir=tmp_path)
    guard._start_r0()
    assert guard.self_handle_status()["kernel_self"]
    with monkeypatch.context() as patch:
        patch.setattr(fake, "kernel_self_protection_status", broken_status)
        result = guard._verify_r0_self_protection()
        assert not result["ok"] and not result["reapplied"]
        assert not guard._module_flags()["self_handle"]
        assert not guard.self_handle_status()["status"]
        assert not guard.self_ppl_status()["active"]
        assert not guard._collect_self_attestation()["kernel"]["kernel_active"]
    guard._stop_r0()
    assert fake.closed and not fake.kernel_active
    assert not fake.legacy_calls
