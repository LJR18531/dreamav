"""Guard 集成：漏洞驱动拦截加载在线 SHA-256 名单。"""

from __future__ import annotations

import pytest

from dreamav.guard import core as core_mod
from dreamav.guard.core import Guard


class FakeDriverGuard:
    instances: list["FakeDriverGuard"] = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.cleared = False
        FakeDriverGuard.instances.append(self)

    def apply(self):
        return {"ok": True, "enabled": True, "block_count": len(self.kwargs["block_names"]),
                "allow_count": len(self.kwargs["allow_names"]),
                "hash_count": len(self.kwargs["hashes"]), "hash_error": ""}

    def status(self):
        return {"supported": True, "enabled": True,
                "block_count": len(self.kwargs["block_names"]),
                "allow_count": 0, "hash_count": len(self.kwargs["hashes"]),
                "hash_blocked": 0, "error": ""}

    def clear(self):
        self.cleared = True


def test_start_driver_block_loads_online_hashes(tmp_path, monkeypatch) -> None:
    from dreamav.guard import driver_blocklist

    digest = bytes(range(32))
    monkeypatch.setattr(driver_blocklist, "load", lambda: {
        "count": 829, "source": driver_blocklist.DEFAULT_URL,
        "updated_at": 1797131976, "error": ""})
    monkeypatch.setattr(driver_blocklist, "hashes", lambda: [digest])
    monkeypatch.setattr(core_mod, "VulnerableDriverGuard", FakeDriverGuard)
    FakeDriverGuard.instances.clear()
    guard = Guard({"vulnerable_driver": True}, data_dir=tmp_path)
    try:
        guard._start_driver_block()
        fake = FakeDriverGuard.instances[-1]
        assert fake.kwargs["hashes"] == (digest,)
        status = guard.status()["vulnerable_driver"]
        assert status["enabled"] is True
        assert status["hash_count"] == 1
        assert status["blocklist"]["count"] == 829
        event = next(item for item in guard.events()
                     if item.get("action") == "driver_block")
        assert event["hash_count"] == 1
    finally:
        guard._driver_guard = None
        guard.stop()


def test_start_driver_block_reports_hash_error(tmp_path, monkeypatch) -> None:
    from dreamav.guard import driver_blocklist

    monkeypatch.setattr(driver_blocklist, "load", lambda: {"count": 0, "error": ""})
    monkeypatch.setattr(driver_blocklist, "hashes", lambda: [bytes(32)])

    class HashBroken(FakeDriverGuard):
        def apply(self):
            return {"ok": False, "hash_error": "OSError: unsupported",
                    "block_count": 3, "allow_count": 0, "hash_count": 0}

    monkeypatch.setattr(core_mod, "VulnerableDriverGuard", HashBroken)
    guard = Guard({"vulnerable_driver": True}, data_dir=tmp_path)
    try:
        guard._start_driver_block()
        assert any("SHA-256" in item for item in guard.status()["warnings"])
    finally:
        guard._driver_guard = None
        guard.stop()
