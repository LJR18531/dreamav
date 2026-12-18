"""关键进程句柄保护：Guard 通过 R0 对象回调登记 System32 目标与自身。"""

from __future__ import annotations

import os

from dreamav.guard.core import Guard


class FakeR0:
    instances: list["FakeR0"] = []

    def __init__(self) -> None:
        self.opened = False
        self.closed = False
        self.mode = ""
        self.protection_mode = False
        self.protected: list[int] = []
        self.cleared = False
        self.self_protection_applied = False
        FakeR0.instances.append(self)

    def open(self) -> "FakeR0":
        self.opened = True
        return self

    def set_mode(self, mode: str) -> None:
        self.mode = mode

    def add_protected_process(self, pid: int) -> None:
        if pid not in self.protected:
            self.protected.append(pid)

    def clear_protected_processes(self) -> None:
        self.protected.clear()
        self.cleared = True

    def set_protection_mode(self, mode: str) -> None:
        self.protection_mode = mode == "enabled"

    def protection_status(self) -> dict:
        return {
            "available": True,
            "object_callbacks_registered": True,
            "enabled": self.protection_mode,
            "protected_processes": len(self.protected),
            "max_protected_processes": 64,
            "handle_access_reduced": 3 if self.protection_mode else 0,
            "callback_status": 0,
        }

    def set_self_protection(self, enable: bool) -> dict:
        self.self_protection_applied = bool(enable)
        return {"ok": True}

    def self_protection_status(self) -> dict:
        return {"applied": self.self_protection_applied, "process_id": os.getpid(),
                "protection_hex": "0x31", "signature_level": 7}

    def close(self) -> None:
        self.closed = True


def _fake_targets(_names, *, system_root=None, process_iter=None):
    return [{"pid": 600, "name": "lsass.exe",
             "exe": r"c:\windows\system32\lsass.exe"}]


def test_key_process_protection_registers_lsass_and_self(tmp_path, monkeypatch) -> None:
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import system_protection

    FakeR0.instances.clear()
    monkeypatch.setattr(r0_client, "R0Client", FakeR0)
    monkeypatch.setattr(system_protection, "find_system_processes", _fake_targets)
    guard = Guard({"key_process_protection": True}, data_dir=tmp_path)
    try:
        guard._start_r0()
        r0 = FakeR0.instances[-1]
        assert r0.opened is True
        assert r0.mode == ""
        assert r0.self_protection_applied is True
        assert 600 in r0.protected
        assert os.getpid() in r0.protected
        assert r0.protection_mode is True
        status = guard.status()["key_process_protection"]
        assert status["enabled"] is True
        assert status["active"] is True
        assert status["object_callbacks_registered"] is True
        assert status["names"] == ["lsass.exe"]
        assert status["self_protection"] is True
        assert len(status["registered"]) == 1
        assert guard.status()["modules"]["key_process"] is True
        assert guard.status()["self_ppl"]["active"] is True
        assert guard.status()["modules"]["self_ppl"] is True
        event = next(item for item in guard.events()
                     if item.get("action") == "key_process_protection")
        assert event["self_protected"] is True

        result = guard._shutdown()
        assert result == ""
        assert r0.protection_mode is False
        assert r0.self_protection_applied is False
        assert r0.cleared is True
        assert r0.protected == []
        assert r0.mode == "monitor"
        assert r0.closed is True
        assert guard.status()["key_process_protection"]["active"] is False
    finally:
        guard._r0_client = None
        guard.stop()


def test_key_process_protection_can_skip_self(tmp_path, monkeypatch) -> None:
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import system_protection

    FakeR0.instances.clear()
    monkeypatch.setattr(r0_client, "R0Client", FakeR0)
    monkeypatch.setattr(system_protection, "find_system_processes", _fake_targets)
    guard = Guard({"key_process_protection": True, "key_process_self": False},
                  data_dir=tmp_path)
    try:
        guard._start_r0()
        r0 = FakeR0.instances[-1]
        assert r0.protected == [600]
        assert guard.status()["key_process_protection"]["self_protection"] is False
    finally:
        guard._r0_client = None
        guard.stop()


def test_key_process_protection_reports_missing_target(tmp_path, monkeypatch) -> None:
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import system_protection

    FakeR0.instances.clear()
    monkeypatch.setattr(r0_client, "R0Client", FakeR0)
    monkeypatch.setattr(system_protection, "find_system_processes",
                        lambda *args, **kwargs: [])
    guard = Guard({"key_process_protection": True}, data_dir=tmp_path)
    try:
        guard._start_r0()
        r0 = FakeR0.instances[-1]
        assert r0.protection_mode is False
        assert r0.protected == []
        status = guard.status()["key_process_protection"]
        assert status["active"] is False
        assert "没有找到" in status["error"]
        assert any("关键进程保护不完整" in item for item in guard.status()["warnings"])
        assert guard.status()["modules"]["key_process"] is False
    finally:
        guard._r0_client = None
        guard.stop()


def test_invalid_key_process_name_disables_switch(tmp_path) -> None:
    guard = Guard({"key_process_protection": True, "key_process_names": ["bad*"]},
                  data_dir=tmp_path)
    try:
        assert guard.key_process_protection is False
        assert any("关键进程保护名单无效" in item
                   for item in guard.status()["warnings"])
    finally:
        guard.stop()
