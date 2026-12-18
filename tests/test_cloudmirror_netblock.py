"""云镜 C2 IP 封禁：IOC 解析、去重持久化、失败/撤销路径的离线测试。"""

from __future__ import annotations

from pathlib import Path

from dreamav.cloudmirror.netblock import (
    NetworkBlocker,
    extract_ip_iocs,
    normalize_public_ip,
)


class FakeFirewall:
    def __init__(self, fail: set[str] | None = None) -> None:
        self.rules: dict[str, str] = {}
        self.fail = set(fail or ())
        self.block_calls: list[str] = []
        self.unblock_calls: list[str] = []

    def block(self, remote_address: str, *, name: str = "",
              protocol: str = "ANY") -> dict:
        self.block_calls.append(remote_address)
        if remote_address in self.fail:
            return {"ok": False, "error": "access denied"}
        display = f"DreamAV-WFP-{name or remote_address}"
        self.rules[display] = remote_address
        return {"ok": True, "rule": {"DisplayName": display}}

    def unblock(self, display_name: str) -> dict:
        self.unblock_calls.append(display_name)
        if display_name not in self.rules:
            return {"ok": False, "error": "not found"}
        self.rules.pop(display_name, None)
        return {"ok": True, "removed": display_name}


def test_normalize_public_ip_rejects_private_and_dns() -> None:
    assert normalize_public_ip("1.2.3.4") == "1.2.3.4"
    assert normalize_public_ip("1.2.3.4:443") == "1.2.3.4"
    assert normalize_public_ip("https://93.184.216.34/a") == "93.184.216.34"
    assert normalize_public_ip("[2606:2800:220:1:248:1893:25c8:1946]:443") == (
        "2606:2800:220:1:248:1893:25c8:1946")
    for bad in ("10.0.0.1", "127.0.0.1", "192.0.2.10", "8.8.8.8",
                "1.1.1.1", "fe80::1", "not-an-ip", "example.com", ""):
        assert normalize_public_ip(bad) == ""


def test_extract_ip_iocs_only_explicit_ip_values() -> None:
    iocs = [
        {"type": "ip", "value": "1.2.3.4:443"},
        {"type": "domains", "value": "evil.example"},
        {"type": "urls", "value": "https://93.184.216.34/x"},
        {"type": "ip", "value": ["10.0.0.1", "8.8.8.8", "93.184.216.34"]},
        {"type": "ip", "value": {"address": "5.6.7.8"}},
    ]
    assert extract_ip_iocs(iocs) == ["1.2.3.4", "93.184.216.34", "5.6.7.8"]


def test_network_blocker_persists_dedupes_and_unblocks(tmp_path: Path) -> None:
    store = tmp_path / "network_blocks.json"
    firewall = FakeFirewall()
    blocker = NetworkBlocker(store, block_fn=firewall.block,
                             unblock_fn=firewall.unblock)
    first = blocker.block(["1.2.3.4", "5.6.7.8:443"], reason="test", job_id="j1")
    assert first["ok"] is True
    assert first["added"] == ["1.2.3.4", "5.6.7.8"]
    assert len(firewall.rules) == 2
    assert store.is_file()

    again = blocker.block(["1.2.3.4"])
    assert again["ok"] is True
    assert again["added"] == []
    assert again["skipped"] == ["1.2.3.4"]

    reopened = NetworkBlocker(store, block_fn=firewall.block,
                              unblock_fn=firewall.unblock)
    assert {item["address"] for item in reopened.active()} == {"1.2.3.4", "5.6.7.8"}

    removed = reopened.unblock("1.2.3.4")
    assert removed["ok"] is True
    assert "1.2.3.4" not in {item["address"] for item in reopened.active()}
    assert len(firewall.rules) == 1

    cleared = reopened.clear()
    assert cleared["ok"] is True
    assert cleared["count"] == 1
    assert reopened.status()["count"] == 0


def test_network_blocker_reports_partial_failures(tmp_path: Path) -> None:
    firewall = FakeFirewall(fail={"5.6.7.8"})
    blocker = NetworkBlocker(tmp_path / "blocks.json", block_fn=firewall.block,
                             unblock_fn=firewall.unblock)
    outcome = blocker.block(["1.2.3.4", "5.6.7.8"])
    assert outcome["ok"] is False
    assert outcome["added"] == ["1.2.3.4"]
    assert outcome["errors"][0]["address"] == "5.6.7.8"
    assert blocker.status()["count"] == 1


def test_network_blocker_handles_invalid_and_missing(tmp_path: Path) -> None:
    firewall = FakeFirewall()
    blocker = NetworkBlocker(tmp_path / "blocks.json", block_fn=firewall.block,
                             unblock_fn=firewall.unblock)
    outcome = blocker.block(["10.0.0.1", "8.8.8.8", "nope"])
    assert outcome["added"] == []
    assert len(outcome["invalid"]) == 3
    assert blocker.unblock("1.2.3.4")["ok"] is False
