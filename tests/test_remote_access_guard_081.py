"""0.81.0 新增：远程访问面（RDP/远程协助/远程服务）与 OpenSSH 配置/授权公钥只读巡检回归。"""

from __future__ import annotations

import base64
import os
import struct
from pathlib import Path

import pytest

from dreamav.scan import remote_access_guard as g

ROOT = Path(__file__).resolve().parents[1]
SYSTEM_ROOT = os.environ.get("SystemRoot") or r"C:\Windows"
ED_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


def _profile() -> str:
    return os.environ.get("APPDATA") or os.environ.get("USERPROFILE") or r"C:\Users\Test\AppData\Roaming"


def _temp_path(name: str = "keys") -> str:
    temp = os.environ.get("TEMP") or os.path.join(SYSTEM_ROOT, "Temp")
    return os.path.join(temp, name)


def _ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _rsa_blob(bits: int) -> str:
    modulus = (1 << (bits - 1)) + 1
    raw = (_ssh_string(b"ssh-rsa") + _ssh_string(b"\x01\x00\x01")
           + _ssh_string(modulus.to_bytes((bits + 7) // 8, "big")))
    return base64.b64encode(raw).decode("ascii")


def _key_line(key_type: str, blob: str, options: str = "", comment: str = "test@host") -> str:
    prefix = f"{options} " if options else ""
    return f"{prefix}{key_type} {blob} {comment}"


def _key_record(line_text: str, path: str = r"C:\Users\Test\.ssh\authorized_keys", scope: str = "user"):
    return {"kind": "ssh_authorized_key", "path": path, "scope": scope,
            "line": 1, "line_text": line_text}


# ------------------------------------------------------------------ RDP / assistance
def test_rdp_config_rules() -> None:
    disabled = g.analyze_rdp_config({"kind": "rdp_config", "fDenyTSConnections": 1})
    assert disabled["severity"] == "none" and disabled["risky"] is False
    assert disabled["enabled"] is False

    enabled_off = g.analyze_rdp_config({"enabled": False})
    assert enabled_off["severity"] == "none"

    normal = g.analyze_rdp_config({
        "enabled": True, "nla": True, "security_layer": 2, "min_encryption_level": 2, "port": 3389,
    })
    assert normal["severity"] == "low" and normal["issues"] == ["rdp_enabled"]
    assert normal["risky"] is False

    no_nla = g.analyze_rdp_config({"enabled": True, "nla": False, "security_layer": 2})
    assert no_nla["severity"] == "high" and "rdp_nla_disabled" in no_nla["issues"]

    weak_layer = g.analyze_rdp_config({"enabled": True, "nla": True, "security_layer": 0})
    assert weak_layer["severity"] == "high" and "rdp_weak_security_layer" in weak_layer["issues"]
    negotiate = g.analyze_rdp_config({"enabled": True, "nla": True, "security_layer": 1})
    assert negotiate["severity"] == "medium" and "rdp_negotiate_security_layer" in negotiate["issues"]

    weak_enc = g.analyze_rdp_config({"enabled": True, "nla": True, "security_layer": 2,
                                     "min_encryption_level": 1, "port": 3390})
    assert weak_enc["severity"] == "medium" and "rdp_weak_encryption" in weak_enc["issues"]
    assert "非默认端口 3390" in weak_enc["risk_reason"]

    invalid = g.analyze_rdp_config({"kind": "rdp_config", "fDenyTSConnections": "maybe"})
    assert invalid["severity"] == "invalid"
    missing = g.analyze_rdp_config({"kind": "rdp_config"})
    assert missing["severity"] == "invalid" and "missing_rdp_config" in missing["issues"]
    with pytest.raises(TypeError):
        g.analyze_rdp_config([])  # type: ignore[arg-type]


def test_remote_assistance_rules() -> None:
    assert g.analyze_remote_assistance({"allow_to_get_help": False})["severity"] == "none"
    assert g.analyze_remote_assistance({"fAllowToGetHelp": 0, "fAllowFullControl": 0})["severity"] == "none"

    help_only = g.analyze_remote_assistance({"fAllowToGetHelp": 1, "fAllowFullControl": 0})
    assert help_only["severity"] == "medium" and "remote_assistance_enabled" in help_only["issues"]

    both = g.analyze_remote_assistance({"fAllowToGetHelp": 1, "fAllowFullControl": 1})
    assert both["severity"] == "medium" and "remote_assistance_full_control" in both["issues"]
    assert both["risky"] is True

    invalid = g.analyze_remote_assistance({"fAllowToGetHelp": "unknown"})
    assert invalid["severity"] == "invalid"


# ------------------------------------------------------------------ remote services
def test_remote_service_rules() -> None:
    winrm_disabled = g.analyze_remote_service({"service": "WinRM", "start": 4})
    assert winrm_disabled["severity"] == "none"
    winrm_manual = g.analyze_remote_service({"service": "WinRM", "start": 3})
    assert winrm_manual["severity"] == "low" and "remote_service_manual" in winrm_manual["issues"]
    winrm_auto = g.analyze_remote_service({"service": "WinRM", "start": 2})
    assert winrm_auto["severity"] == "medium" and "winrm_enabled" in winrm_auto["issues"]

    winrm_flags = g.analyze_remote_service({
        "service": "WinRM", "start": 2, "allow_unencrypted": 1, "basic_auth": "true",
    })
    assert winrm_flags["severity"] == "high" and "winrm_allow_unencrypted" in winrm_flags["issues"]
    assert "winrm_basic_auth" in winrm_flags["issues"]

    assert g.analyze_remote_service({"service": "RemoteRegistry", "start": 4})["severity"] == "none"
    assert g.analyze_remote_service({"service": "RemoteRegistry", "start": 3})["severity"] == "low"
    rr = g.analyze_remote_service({"service": "RemoteRegistry", "start": 2})
    assert rr["severity"] == "medium" and "remote_registry_enabled" in rr["issues"]

    telnet = g.analyze_remote_service({"service": "TlntSvr", "start": 3})
    assert telnet["severity"] == "high" and "telnet_enabled" in telnet["issues"]
    assert g.analyze_remote_service({"service": "TlntSvr", "start": 4})["severity"] == "none"

    assert g.analyze_remote_service({"service": "WinRM", "start": 9})["severity"] == "invalid"
    assert g.analyze_remote_service({"service": "WinRM", "start": None})["severity"] == "invalid"
    assert g.analyze_remote_service({"service": "Mystery", "start": 2})["severity"] == "invalid"
    assert g.analyze_remote_service({"start": 2})["severity"] == "invalid"
    unknown = g.analyze_remote_access_record({"kind": "mystery"})
    assert unknown["severity"] == "invalid"
    with pytest.raises(TypeError):
        g.analyze_remote_service("bad")  # type: ignore[arg-type]


# ------------------------------------------------------------------ sshd_config
def test_parse_sshd_config_text() -> None:
    parsed = g.parse_sshd_config_text(
        "# comment\nPort 22\nPasswordAuthentication no # inline\n"
        "Match Group administrators\n"
        "  PasswordAuthentication yes\n"
        "  PermitRootLogin no\n"
        "Match User backup\n"
        "  ForceCommand internal-sftp\n"
    )
    assert parsed["global"]["passwordauthentication"][0][1] == "no"
    assert len(parsed["matches"]) == 2
    assert parsed["matches"][0]["pattern"] == "Group administrators"
    assert parsed["matches"][0]["values"]["passwordauthentication"][0][1] == "yes"
    assert parsed["matches"][1]["pattern"] == "User backup"
    assert parsed["matches"][1]["values"]["forcecommand"][0][1] == "internal-sftp"


def test_sshd_config_rules() -> None:
    default_password = g.analyze_sshd_config({"kind": "sshd_config", "text": "Port 22\n# comments only\n"})
    assert default_password["severity"] == "medium"
    assert "sshd_password_auth_enabled" in default_password["issues"]
    assert "默认" in default_password["reasons"][0]

    safe = g.analyze_sshd_config({
        "kind": "sshd_config",
        "text": "PasswordAuthentication no\nPermitRootLogin prohibit-password\nGatewayPorts no\n",
    })
    assert safe["severity"] == "none" and safe["risky"] is False

    weak = g.analyze_sshd_config({
        "kind": "sshd_config",
        "text": ("PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords yes\n"
                 "GatewayPorts yes\nStrictModes no\nAuthorizedKeysFile ..\\evil_keys\n"),
    })
    assert weak["severity"] == "high"
    for issue in ("sshd_permit_root_login", "sshd_password_auth_enabled", "sshd_empty_password_allowed",
                  "sshd_gateway_ports", "sshd_strict_modes_disabled", "sshd_authorized_keys_traversal"):
        assert issue in weak["issues"], issue

    client_ports = g.analyze_sshd_config({
        "kind": "sshd_config",
        "text": "PasswordAuthentication no\nGatewayPorts clientspecified\n",
    })
    assert client_ports["severity"] == "medium" and "sshd_gateway_ports_clientspecified" in client_ports["issues"]

    remote_keys = g.analyze_sshd_config({
        "kind": "sshd_config",
        "text": "PasswordAuthentication no\nAuthorizedKeysFile \\\\fileserver\\share\\authorized_keys\n",
    })
    assert remote_keys["severity"] == "high" and "sshd_authorized_keys_remote" in remote_keys["issues"]

    staging_keys = g.analyze_sshd_config({
        "kind": "sshd_config",
        "text": f"PasswordAuthentication no\nAuthorizedKeysFile {_temp_path('authorized_keys')}\n",
    })
    assert staging_keys["severity"] == "high" and "sshd_authorized_keys_staging" in staging_keys["issues"]

    user_dir_keys = g.analyze_sshd_config({
        "kind": "sshd_config",
        "text": f"PasswordAuthentication no\nAuthorizedKeysFile {os.path.join(_profile(), 'keys')}\n",
    })
    assert user_dir_keys["severity"] == "medium" and "sshd_authorized_keys_user_path" in user_dir_keys["issues"]

    # 全局禁用口令但 Match 块开启 → 仍提示 Match 范围
    match_password = g.analyze_sshd_config({
        "kind": "sshd_config",
        "text": "PasswordAuthentication no\nMatch Group administrators\n  PasswordAuthentication yes\n",
    })
    assert match_password["severity"] == "medium" and "sshd_password_auth_enabled" in match_password["issues"]
    assert "Match Group administrators" in match_password["risk_reason"]

    staged = g.analyze_sshd_config({
        "kind": "sshd_config", "path": os.path.join(_temp_path(), "sshd_config"),
        "text": "PasswordAuthentication no\n",
    })
    assert staged["severity"] == "critical" and "staging_sshd_config" in staged["issues"]
    writable = g.analyze_sshd_config({
        "kind": "sshd_config", "path": os.path.join(_profile(), "sshd_config"),
        "text": "PasswordAuthentication no\n",
    })
    assert writable["severity"] == "high" and "user_writable_sshd_config" in writable["issues"]
    missing_path = g.analyze_sshd_config({"kind": "sshd_config"})
    assert missing_path["severity"] == "invalid" and "missing_sshd_config_path" in missing_path["issues"]
    with pytest.raises(TypeError):
        g.analyze_sshd_config(None)  # type: ignore[arg-type]


def test_sshd_config_file_errors(tmp_path) -> None:
    missing = g.analyze_sshd_config({"kind": "sshd_config", "path": str(tmp_path / "missing.conf")})
    assert missing["severity"] == "invalid" and "missing_sshd_config" in missing["issues"]
    valid_file = tmp_path / "sshd_config"
    valid_file.write_text("PasswordAuthentication no\n", encoding="utf-8")
    # tmp_path 位于系统 TEMP 下，按暂存目录判 critical（只读路径风险评估）
    row = g.analyze_sshd_config({"kind": "sshd_config", "path": str(valid_file)})
    assert row["severity"] == "critical" and "staging_sshd_config" in row["issues"]


def test_sshd_config_tunnel_and_user_environment_rules() -> None:
    enabled = g.analyze_sshd_config({
        "kind": "sshd_config",
        "text": "PasswordAuthentication no\nPermitTunnel yes\nPermitUserEnvironment yes\n",
    })
    assert enabled["severity"] == "high"
    assert {"sshd_permit_tunnel", "sshd_permit_user_environment"} <= set(enabled["issues"])

    p2p = g.analyze_sshd_config({
        "kind": "sshd_config",
        "text": "PasswordAuthentication no\nPermitTunnel point-to-point\n",
    })
    assert p2p["severity"] == "medium" and "sshd_permit_tunnel" in p2p["issues"]

    disabled = g.analyze_sshd_config({
        "kind": "sshd_config",
        "text": "PasswordAuthentication no\nPermitTunnel no\nPermitUserEnvironment no\n",
    })
    assert disabled["severity"] == "none" and disabled["risky"] is False

    match = g.analyze_sshd_config({
        "kind": "sshd_config",
        "text": "PasswordAuthentication no\nMatch User backup\n"
                "  PermitTunnel yes\n  PermitUserEnvironment yes\n",
    })
    assert match["severity"] == "high" and "Match User backup" in match["risk_reason"]


# ------------------------------------------------------------------ authorized keys
def test_authorized_keys_parsing_and_rules() -> None:
    ed_line = _key_line("ssh-ed25519", ED_BLOB, options='command="echo hi",from="*.example.com"', comment="me")
    entries = g.parse_authorized_keys_text("\n# comment\n" + ed_line + "\nnot-a-key\n")
    assert len(entries) == 2
    assert entries[0]["valid"] is True and entries[0]["key_type"] == "ssh-ed25519"
    assert entries[0]["options"]["command"] == "echo hi"
    assert entries[0]["options"]["from"] == "*.example.com"
    assert entries[0]["comment"] == "me"
    assert entries[1]["valid"] is False

    normal_user = g.analyze_ssh_authorized_key(_key_record(_key_line("ssh-ed25519", ED_BLOB)))
    assert normal_user["severity"] == "none" and normal_user["risky"] is False

    weak = g.analyze_ssh_authorized_key(_key_record(_key_line("ssh-rsa", _rsa_blob(1024))))
    assert weak["severity"] == "medium" and "weak_ssh_key" in weak["issues"]
    assert weak["bits"] == 1024

    strong = g.analyze_ssh_authorized_key(_key_record(_key_line("ssh-rsa", _rsa_blob(2048))))
    assert strong["severity"] == "none"

    dss = g.analyze_ssh_authorized_key(_key_record(_key_line("ssh-dss", "AAAA")))
    assert dss["severity"] == "medium" and "legacy_ssh_key_type" in dss["issues"]

    suspicious = g.analyze_ssh_authorized_key(_key_record(
        _key_line("ssh-ed25519", ED_BLOB, options='command="powershell -enc AAAA"')))
    assert suspicious["severity"] == "high" and "suspicious_authorized_key_command" in suspicious["issues"]

    forced = g.analyze_ssh_authorized_key(_key_record(
        _key_line("ssh-ed25519", ED_BLOB, options='command="echo ok"')))
    assert forced["severity"] == "low" and "forced_authorized_key_command" in forced["issues"]

    wildcard = g.analyze_ssh_authorized_key(_key_record(
        _key_line("ssh-ed25519", ED_BLOB, options='from="*.example.com"')))
    assert wildcard["severity"] == "low" and "wildcard_authorized_key_from" in wildcard["issues"]

    admin = g.analyze_ssh_authorized_key(_key_record(
        _key_line("ssh-ed25519", ED_BLOB), path=r"C:\ProgramData\ssh\administrators_authorized_keys",
        scope="administrators"))
    assert admin["severity"] == "low" and "admin_authorized_key" in admin["issues"]

    downloads_keys = os.path.join(
        os.environ.get("USERPROFILE") or r"C:\Users\Test", "Downloads", "authorized_keys")
    staged = g.analyze_ssh_authorized_key(_key_record(
        _key_line("ssh-ed25519", ED_BLOB), path=downloads_keys))
    assert staged["severity"] == "high" and "staging_authorized_keys" in staged["issues"]

    malformed = g.analyze_ssh_authorized_key(_key_record("garbage line"))
    assert malformed["severity"] == "invalid" and "malformed_authorized_key" in malformed["issues"]

    unreadable = g.analyze_ssh_authorized_key({
        "kind": "ssh_authorized_key", "path": r"C:\missing\authorized_keys", "scope": "user",
        "line": 0, "unreadable": True,
    })
    assert unreadable["severity"] == "invalid" and "unreadable_authorized_keys" in unreadable["issues"]

    no_type = g.analyze_ssh_authorized_key({"kind": "ssh_authorized_key", "key_type": ""})
    assert no_type["severity"] == "invalid" and "missing_authorized_key_type" in no_type["issues"]


def test_remote_access_audit_counts_limit_and_real_machine() -> None:
    records = [
        {"kind": "rdp_config", "enabled": False},
        {"kind": "rdp_config", "enabled": True, "nla": False},
        {"kind": "sshd_config", "text": "PasswordAuthentication no\n"},
        {"kind": "remote_service", "service": "WinRM", "start": 99},
        {"kind": "mystery"},
        "not-a-dict",
    ]
    data = g.audit_remote_access(records=records)
    assert data["ok"] is True
    assert data["total"] == 5 and data["skipped_count"] == 1
    assert data["risky_count"] == 1 and data["invalid_count"] == 2 and data["clean_count"] == 2
    assert data["rdp_count"] == 2 and data["remote_service_count"] == 1 and data["sshd_config_count"] == 1
    assert [item["severity"] for item in data["items"]][:2] == ["high", "invalid"]
    limited = g.audit_remote_access(records=records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    assert g.audit_remote_access(records=records, limit="bad")["ok"] is True  # type: ignore[arg-type]

    if os.name == "nt":
        real_records = g.enumerate_remote_access()
        assert isinstance(real_records, list)
        real = g.audit_remote_access(limit=50)
        assert real["ok"] is True
        assert real["total"] + real["skipped_count"] == len(real_records)
        assert real["total"] == real["risky_count"] + real["invalid_count"] + real["clean_count"] + \
            real["by_severity"].get("low", 0)
        assert real["rdp_count"] in (0, 1)
        assert real["sshd_config_count"] >= 0
        assert len(real["items"]) <= 50


def test_081_remote_access_wiring() -> None:
    api_text = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8", errors="replace")
    assert "def remote_access_audit(" in api_text
    server_text = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8", errors="replace")
    assert '"remote_access_audit"' in server_text
    cli_text = (ROOT / "dreamav/cli/__main__.py").read_text(encoding="utf-8", errors="replace")
    for needle in ('"remote-access-audit"', "def cmd_remote_access_audit("):
        assert needle in cli_text
    html_text = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for needle in ("ra-audit-badge", "ra-audit-refresh", "ra-audit-summary", "ra-audit-list",
                   "远程访问与 OpenSSH"):
        assert needle in html_text
    js_text = (ROOT / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    for needle in ("renderRemoteAccessAudit", "loadRemoteAccessAudit",
                   "callApi('remote_access_audit'", "#ra-audit-refresh"):
        assert needle in js_text
