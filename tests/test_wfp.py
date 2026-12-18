from __future__ import annotations

from dreamav.network import wfp


def test_wfp_validation_accepts_ip_port_program() -> None:
    ok = wfp.validate_rule("203.0.113.5", 443, "TCP", "Outbound", r"C:\x.exe")
    assert ok["ok"] is True
    assert ok["port"] == 443


def test_wfp_validation_rejects_bad_address_port_and_protocol() -> None:
    assert wfp.validate_rule("not-an-ip")["ok"] is False
    assert wfp.validate_rule("1.1.1.1", 70000)["ok"] is False
    assert wfp.validate_rule("1.1.1.1", 443, "ICMP")["ok"] is False
    assert wfp.validate_rule()["ok"] is False


def test_wfp_unblock_requires_prefix() -> None:
    result = wfp.unblock("Windows Defender Firewall")
    assert result["ok"] is False
