"""R0 注册表同步：CurrentControlSet 必须同时展开为 ControlSetNNN。"""

from __future__ import annotations

from dreamav.r0 import bridge


class FakeTarget:
    kind = "hardening"
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot"
    subtree = True
    value_pattern = None


class FakeRules:
    load_error = ""
    user_rules: list = []

    def enabled_reg_targets(self):
        return [FakeTarget()]


class FakeClient:
    def __init__(self) -> None:
        self.keys: list[tuple[str, bool]] = []
        self.allowed: list[str] = []

    def clear_keys(self) -> None:
        self.keys.clear()

    def add_key(self, path: str, subtree: bool = True, value: str | None = None) -> None:
        self.keys.append((path, subtree))

    def add_allow_process(self, path: str) -> None:
        self.allowed.append(path)


def test_aliases_expand_current_control_set(monkeypatch) -> None:
    monkeypatch.setattr(bridge, "_current_control_set", lambda: 1)
    aliases = bridge._native_aliases(
        r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot")
    assert len(aliases) == 2
    assert "CurrentControlSet" in aliases[0]
    assert "ControlSet001" in aliases[1]
    assert "SafeBoot" in aliases[1]


def test_no_aliases_for_plain_keys(monkeypatch) -> None:
    monkeypatch.setattr(bridge, "_current_control_set", lambda: 1)
    aliases = bridge._native_aliases(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon")
    assert len(aliases) == 1


def test_sync_registry_adds_both_control_set_paths(monkeypatch) -> None:
    monkeypatch.setattr(bridge, "_current_control_set", lambda: 1)
    client = FakeClient()
    report = bridge.sync_registry(FakeRules(), client=client, replace=True,
                                  allow_self=False)
    assert report["ok"] is True
    assert len(client.keys) == 2
    assert "ControlSet001" in client.keys[1][0]
    assert report["added"]
    assert not report["errors"]
