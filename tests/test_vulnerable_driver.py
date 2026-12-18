"""漏洞驱动拦截：策略同步、名单维护与驱动不可用时的行为。"""

from __future__ import annotations

from dreamav.guard.vulnerable_driver import (
    BUILTIN_BLOCKED_DRIVERS,
    DEFAULT_ALLOWED_DRIVERS,
    VulnerableDriverGuard,
)


class FakeClient:
    def __init__(self) -> None:
        self.calls: list[tuple[list[str], list[str], bool]] = []
        self.hash_calls: list[list[bytes]] = []
        self.policy = {"enabled": False, "block_count": 0, "allow_count": 0,
                       "blocked_loads": 0, "max_rules": 64,
                       "hash_count": 0, "hash_blocked": 0, "max_hashes": 256}

    def set_driver_policy(self, block, allow, enabled):
        self.calls.append((list(block), list(allow), bool(enabled)))
        self.policy = {"enabled": bool(enabled), "block_count": len(block),
                       "allow_count": len(allow), "blocked_loads": 2, "max_rules": 64,
                       "hash_count": self.policy.get("hash_count", 0),
                       "hash_blocked": 0, "max_hashes": 256}
        return dict(self.policy)

    def set_driver_hashes(self, hashes):
        self.hash_calls.append([bytes(item) for item in hashes])
        self.policy["hash_count"] = len(hashes)
        return dict(self.policy)

    def clear_driver_hashes(self):
        self.hash_calls.append([])
        self.policy["hash_count"] = 0
        return dict(self.policy)

    def driver_policy(self):
        return dict(self.policy)


class BrokenClient(FakeClient):
    def set_driver_policy(self, block, allow, enabled):
        raise OSError("device not found")

    def driver_policy(self):
        raise OSError("device not found")


def test_builtin_list_is_clean() -> None:
    assert BUILTIN_BLOCKED_DRIVERS
    assert all(item == item.lower() for item in BUILTIN_BLOCKED_DRIVERS)
    assert len(set(BUILTIN_BLOCKED_DRIVERS)) == len(BUILTIN_BLOCKED_DRIVERS)
    assert all(item.endswith(".sys") for item in BUILTIN_BLOCKED_DRIVERS)
    assert DEFAULT_ALLOWED_DRIVERS == ()


def test_apply_sends_blocklist_and_allowlist() -> None:
    client = FakeClient()
    guard = VulnerableDriverGuard(client=client, enabled=True)
    status = guard.apply()
    assert status["ok"] is True
    assert status["enabled"] is True
    block, allow, enabled = client.calls[-1]
    assert "dbutil_2_3.sys" in block
    assert allow == []
    assert enabled is True
    assert client.hash_calls[-1] == []


def test_apply_sends_sha256_hashes() -> None:
    client = FakeClient()
    digest = bytes(range(32))
    guard = VulnerableDriverGuard(client=client, enabled=True, hashes=(digest,))
    status = guard.apply()
    assert status["ok"] is True
    assert status["hash_count"] == 1
    assert client.hash_calls[-1] == [digest]
    assert guard.status()["requested_hashes"] == 1


def test_hash_error_does_not_disable_name_policy() -> None:
    class OldClient(FakeClient):
        def set_driver_hashes(self, hashes):
            raise OSError("invalid device request")

    client = OldClient()
    guard = VulnerableDriverGuard(client=client, hashes=(bytes(32),))
    status = guard.apply()
    assert status["ok"] is False
    assert "invalid device request" in status["hash_error"]
    assert "dbutil_2_3.sys" in client.calls[-1][0]


def test_set_hashes_replaces_list() -> None:
    client = FakeClient()
    guard = VulnerableDriverGuard(client=client)
    first = bytes([1]) * 32
    second = bytes([2]) * 32
    guard.set_hashes([first])
    assert guard.hashes == (first,)
    guard.set_hashes([second])
    assert guard.hashes == (second,)
    assert client.hash_calls[-1] == [second]


def test_set_allow_updates_policy_and_status() -> None:
    client = FakeClient()
    guard = VulnerableDriverGuard(client=client)
    status = guard.set_allow(["VendorLegit.sys", " "])
    assert status["ok"] is True
    assert guard.allow_names == ("vendorlegit.sys",)
    assert client.calls[-1][1] == ["vendorlegit.sys"]
    assert client.calls[-1][0]  # 黑名单保持不变

    report = guard.status()
    assert report["supported"] is True
    assert report["allow_count"] == 1
    assert report["blocked_loads"] == 2


def test_extra_lists_are_normalized() -> None:
    guard = VulnerableDriverGuard(client=FakeClient())
    guard.set_lists([" Evil.SYS ", ""], [" Good.sys "])
    assert guard.block_names == ("evil.sys",)
    assert guard.allow_names == ("good.sys",)


def test_clear_disables_policy() -> None:
    client = FakeClient()
    guard = VulnerableDriverGuard(client=client)
    guard.clear()
    assert client.calls[-1][2] is False
    assert guard.status()["enabled"] is False


def test_driver_unavailable_reports_error_without_raising() -> None:
    guard = VulnerableDriverGuard(client=BrokenClient())
    status = guard.apply()
    assert status["ok"] is False
    assert "OSError" in status["error"]
    report = guard.status()
    assert report["supported"] is False
    assert "device not found" in report["error"]
