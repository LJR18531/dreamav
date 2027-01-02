"""R0 注册表写前阻断：hardening 目标同步与状态。"""

from __future__ import annotations

from dreamav.guard.core import Guard
from tests.test_guard_ppl_retired import READY, isolated_r0  # noqa: F401 - autouse fixture


class FakeR0:
    instances: list[FakeR0] = []

    def __init__(self) -> None:
        self.mode = ""
        self.opened = False
        self.closed = False
        self.cleared = False
        FakeR0.instances.append(self)

    def open(self) -> FakeR0:
        self.opened = True
        return self

    def version(self) -> dict:
        return dict(READY)

    def set_mode(self, mode: str) -> None:
        self.mode = mode

    def clear_keys(self) -> None:
        self.cleared = True

    def close(self) -> None:
        self.closed = True


def test_registry_block_syncs_hardening_targets(tmp_path, monkeypatch) -> None:
    from dreamav.r0 import bridge
    from dreamav.r0 import client as r0_client

    FakeR0.instances.clear()
    monkeypatch.setattr(r0_client, "R0Client", FakeR0)
    calls: list[dict] = []

    def fake_sync(rules, *, client=None, replace=False, allow_self=True):
        calls.append({"rules": rules, "client": client,
                      "replace": replace, "allow_self": allow_self})
        return {"ok": True, "added": ["a", "b"], "skipped": [{"path": "x"}],
                "errors": [], "allowed": []}

    monkeypatch.setattr(bridge, "sync_registry", fake_sync)
    guard = Guard({"r0_registry_block": True, "self_ppl": False}, data_dir=tmp_path)
    try:
        guard._start_r0()
        r0 = FakeR0.instances[-1]
        assert r0.opened is True
        assert r0.mode == "block"
        assert calls and calls[0]["replace"] is True
        assert calls[0]["client"] is r0
        assert calls[0]["allow_self"] is True
        status = guard.r0_registry_status()
        assert status["enabled"] is True
        assert status["active"] is True
        assert status["added"] == 2
        assert status["skipped"] == 1
        assert guard._module_flags()["r0_registry"] is True
        guard._r0_registry.update(ok=False, errors=["sync incomplete"])
        assert not guard.r0_registry_status()["active"] and not guard._module_flags()["r0_registry"]
    finally:
        guard._stop_r0()
    assert r0.cleared and r0.closed and r0.mode == "monitor"


def test_registry_block_not_enabled_by_default(tmp_path) -> None:
    guard = Guard({}, data_dir=tmp_path)
    status = guard.r0_registry_status()
    assert status["enabled"] is False
    assert status["active"] is False
