"""R0 自保护状态复核：被外部清除/切换后由 Guard 自动重新施加并留痕。"""

from __future__ import annotations

import os

from dreamav.guard.core import Guard
from dreamav.guard.vulnerable_driver import VulnerableDriverGuard


class FakeR0:
    instances: list["FakeR0"] = []

    def __init__(self) -> None:
        self.mode = "monitor"
        self.self_applied = False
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

    def close(self) -> None:
        self.closed = True

    def set_mode(self, mode: str) -> None:
        self.mode = mode

    def status(self) -> dict:
        return {"mode": self.mode, "protected_keys": 0, "process_rules": 0}

    def set_self_protection(self, enable: bool) -> dict:
        self.self_applied = bool(enable)
        return {"ok": True, "applied": self.self_applied}

    def self_protection_status(self) -> dict:
        return {
            "ok": True, "process_id": os.getpid(),
            "applied": self.self_applied,
            "protection_hex": "0x31" if self.self_applied else "0x00",
            "signature_level": 7 if self.self_applied else 0,
            "section_signature_level": 7 if self.self_applied else 0,
        }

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


def test_r0_self_guard_reasserts_self_ppl_key_process_and_mode(tmp_path, monkeypatch) -> None:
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
        assert r0.self_applied is True and r0.protection_mode is True
        assert set(r0.protected) == {600, os.getpid()}

        # 模拟外部清除 self-PPL、关闭句柄保护、清空名单并把驱动切回 monitor。
        r0.self_applied = False
        r0.protection_mode = False
        r0.protected.clear()
        r0.mode = "monitor"
        result = guard._verify_r0_self_protection()
        assert result["ok"] is True, result
        assert set(result["reapplied"]) == {"self_ppl", "key_process", "r0_mode"}
        assert r0.self_applied is True
        assert r0.protection_mode is True
        assert set(r0.protected) == {600, os.getpid()}
        assert r0.mode == "block"

        status = guard.status()["r0_self_guard"]
        assert status["enabled"] is True
        assert status["checks"] >= 1
        assert status["reapplied"] == 1
        assert set(status["last_reapplied"]) == {"self_ppl", "key_process", "r0_mode"}
        assert status["components"]["self_ppl"]["reapplied"] == 1
        assert status["components"]["key_process"]["reapplied"] == 1
        assert status["components"]["r0_mode"]["reapplied"] == 1
        events = guard.events(100)
        assert any(item.get("action") == "self_ppl" and item.get("reapplied") is True
                   and item.get("verdict") == "high" for item in events)
        assert any(item.get("action") == "key_process_protection"
                   and item.get("reapplied") is True for item in events)
        assert any(item.get("action") == "r0_block" and item.get("reapplied") is True
                   for item in events)
    finally:
        guard._r0_client = None
        guard.stop()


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
        assert 700 in {item["pid"] for item in guard.status()["key_process_protection"]["registered"]}
    finally:
        guard._r0_client = None
        guard.stop()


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
        status = guard.status()["r0_self_guard"]
        assert status["components"]["driver_policy"]["reapplied"] == 1
        assert status["last_reapplied"] == ["driver_policy"]
        event = next(item for item in guard.events(20)
                     if item.get("action") == "driver_block" and item.get("reapplied") is True)
        assert event["verdict"] == "high"
        assert "2 条 SHA-256" in event["detail"]
    finally:
        guard._r0_client = None
        guard.stop()


def test_r0_self_guard_failure_is_deduplicated(tmp_path) -> None:
    class BrokenR0:
        def self_protection_status(self) -> dict:
            raise OSError("driver gone")

        def set_self_protection(self, enable: bool) -> dict:
            raise OSError("driver gone")

    guard = Guard({
        "self_ppl": True, "key_process_protection": False, "r0_block": False,
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
    }, data_dir=tmp_path)
    try:
        guard._r0_client = BrokenR0()
        first = guard._verify_r0_self_protection()
        second = guard._verify_r0_self_protection()
        assert first["ok"] is False and first["errors"]
        assert second["ok"] is False and second["errors"]
        status = guard.status()["r0_self_guard"]
        assert "self-PPL 自检失败" in status["error"]
        assert status["components"]["self_ppl"]["last_error"]
        failures = [item for item in guard.events(100)
                    if item.get("action") == "failed"
                    and "R0 自保护状态复核/恢复失败" in str(item.get("detail"))]
        assert len(failures) == 1, failures
    finally:
        guard._r0_client = None
        guard.stop()


class _UnsupportedSelfPplR0(FakeR0):
    """0.13.15 驱动：保留 IOCTL 但 self-PPL/线程终止返回 NOT_SUPPORTED。"""

    def version(self) -> dict:
        return {"self_protection": False, "thread_terminate": False,
                "self_protection_ioctl": True, "driver_version_text": "0.13.15"}

    def set_self_protection(self, enable: bool) -> dict:
        raise AssertionError("0.13.15 驱动不应再调用 set_self_protection")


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
        assert r0.self_applied is False
        status = guard.self_ppl_status()
        assert status["requested"] is True
        assert status["supported"] is False
        assert status["applied"] is False and status["active"] is False
        assert "0.13.15" in status["error"]
        assert any("self-PPL 未启用" in item for item in guard.status()["warnings"])
        before = guard.status()["r0_self_guard"]["components"]["self_ppl"]["checks"]
        result = guard._verify_r0_self_protection()
        assert result["ok"] is True, result
        after = guard.status()["r0_self_guard"]
        assert after["components"]["self_ppl"]["checks"] == before
        assert "self_ppl" not in after["last_reapplied"]
    finally:
        guard._r0_client = None
        guard.stop()


def test_self_ppl_unsupported_falls_back_to_r0_handle_protection(tmp_path, monkeypatch) -> None:
    """0.13.15 起 self-PPL 禁用：默认档改由 R0 对象回调保护 Guard 自身进程。"""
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
        assert r0.self_applied is False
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
        guard._shutdown()
        assert r0.protection_mode is False
    finally:
        guard._r0_client = None
        guard.stop()


class FakeKernelSelfR0(FakeR0):
    """0.13.16 内核级自保护驱动状态机（锚定调用进程、粘性控制面）。"""

    def __init__(self) -> None:
        super().__init__()
        self.kernel_active = False
        self.kernel_pid = 0
        self.kernel_control_rejected = 0
        self.kernel_enable_rejected = 0
        self.kernel_handle_reduced = 3
        self.kernel_unload_locked = False

    def version(self) -> dict:
        return {
            "self_protection": False,
            "thread_terminate": False,
            "self_protection_ioctl": True,
            "kernel_self_protection": True,
            "driver_version_text": "0.13.16",
        }

    def set_self_protection(self, enable: bool) -> dict:
        raise AssertionError("0.13.16 内核级自保护不应调用旧 self-PPL IOCTL")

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
            self.kernel_unload_locked = True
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
        assert r0.kernel_unload_locked is True
        assert r0.self_applied is False
        assert guard._self_kernel_active is True
        assert guard._self_handle_active is False

        status = guard.self_ppl_status()
        assert status["applied"] is True and status["active"] is True
        assert status["mode"] == "kernel_r0" and status["kernel_self"] is True
        assert status["handle_protected"] is False and status["fallback"] == ""
        assert status["status"]["control_locked"] is True
        assert status["status"]["unload_locked"] is True
        assert any(item.get("action") == "self_ppl" and "内核级" in str(item.get("detail"))
                   for item in guard.events(100))

        healthy = guard._verify_r0_self_protection()
        assert healthy["ok"] is True and healthy["reapplied"] == [] and not healthy["errors"]
        assert r0.kernel_active is True and guard._self_handle_active is False

        # 模拟外部清除锚定/卸载锁/名单/保护模式：watchdog 重新锚定当前进程。
        r0.simulate_external_clear()
        result = guard._verify_r0_self_protection()
        assert result["ok"] is True, result
        assert result["reapplied"] == ["self_ppl"]
        assert r0.kernel_active is True and r0.kernel_pid == os.getpid()
        assert r0.kernel_unload_locked is True
        assert guard._self_kernel_active is True and guard._self_handle_active is False
        assert any(item.get("action") == "self_ppl" and item.get("reapplied") is True
                   and item.get("verdict") == "high"
                   and "重新锚定" in str(item.get("detail"))
                   for item in guard.events(100))

        guard._shutdown()
        assert r0.kernel_active is False and r0.kernel_pid == 0
        assert guard._self_kernel_active is False
    finally:
        guard._r0_client = None
        guard.stop()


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
        assert r0.self_applied is False
        assert os.getpid() in r0.protected and r0.protection_mode is True
        status = guard.self_ppl_status()
        assert status["mode"] == "r0_handle"
        assert status["kernel_self"] is False and status["handle_protected"] is True
        assert status["fallback"] == "r0_handle"
        assert any("内核级自保护未启用" in item for item in guard.status()["warnings"])

        guard._shutdown()
        assert r0.protection_mode is False
    finally:
        guard._r0_client = None
        guard.stop()


def test_r0_self_guard_treats_not_supported_as_disabled(tmp_path) -> None:
    class StubR0(FakeR0):
        def set_self_protection(self, enable: bool) -> dict:
            return {"ok": False, "applied": False, "ntstatus": 0xC00000BB,
                    "error": "自保护设置失败: NTSTATUS 0xC00000BB"}

        def self_protection_status(self) -> dict:
            raise AssertionError("STATUS_NOT_SUPPORTED 后不应再查询")

    fake = StubR0()
    guard = Guard({
        "self_ppl": True, "key_process_protection": False, "r0_block": False,
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
    }, data_dir=tmp_path)
    try:
        guard._r0_client = fake
        guard._start_self_ppl(fake)
        status = guard.self_ppl_status()
        assert status["supported"] is False and status["applied"] is False
        assert "STATUS_NOT_SUPPORTED" in status["error"]
        result = guard._verify_r0_self_protection()
        assert result["ok"] is True and not result["errors"]
    finally:
        guard._r0_client = None
        guard.stop()
