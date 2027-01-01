"""0.82.0 新增：凭据暴露面只读巡检（Winlogon 自动登录明文口令、WDigest 明文缓存、无人值守文件残留凭据）。"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from dreamav.scan import credential_guard as g

ROOT = Path(__file__).resolve().parents[1]

UNATTEND_WITH_CREDS = """<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup">
      <UserAccounts>
        <AdministratorPassword>
          <Value>UABhAHMAcwB3AG8AcgBkADEAMgAzAA==</Value>
          <PlainText>false</PlainText>
        </AdministratorPassword>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Password>
              <Value>SuperSecretLocalPw</Value>
              <PlainText>true</PlainText>
            </Password>
            <Username>Admin</Username>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Password>
          <Value>AutoSecretPw</Value>
        </Password>
        <Enabled>true</Enabled>
        <Username>Admin</Username>
      </AutoLogon>
    </component>
  </settings>
</unattend>
"""


def test_autologon_rules_and_secret_redaction() -> None:
    clean = g.analyze_autologon_config({"auto_admin_logon": 0, "default_password": ""})
    assert clean["severity"] == "none" and clean["risky"] is False
    assert clean["issues"] == []

    enabled = g.analyze_autologon_config({"auto_admin_logon": 1})
    assert enabled["severity"] == "medium" and "autologon_enabled" in enabled["issues"]

    plaintext = g.analyze_autologon_config({
        "auto_admin_logon": 1, "default_password": "MyPlainSecret123",
        "default_username": "Admin", "default_domain": "PC",
    })
    assert plaintext["severity"] == "high"
    assert "winlogon_plaintext_password" in plaintext["issues"]
    assert "autologon_enabled" in plaintext["issues"]
    assert "MyPlainSecret123" not in json.dumps(plaintext, ensure_ascii=False, default=str)

    residual = g.analyze_autologon_config({"auto_admin_logon": 0, "default_password": "OldSecret"})
    assert residual["severity"] == "high" and residual["issues"] == ["winlogon_plaintext_password"]
    assert "OldSecret" not in json.dumps(residual, ensure_ascii=False, default=str)

    has_flag = g.analyze_autologon_config({"auto_admin_logon": "0", "has_default_password": True})
    assert has_flag["severity"] == "high"

    invalid = g.analyze_autologon_config({"auto_admin_logon": "maybe"})
    assert invalid["severity"] == "invalid" and "invalid_autologon_value" in invalid["issues"]
    with pytest.raises(TypeError):
        g.analyze_autologon_config("bad")  # type: ignore[arg-type]


def test_wdigest_rules() -> None:
    absent = g.analyze_wdigest_config({"use_logon_credential": None})
    assert absent["severity"] == "none" and absent["configured"] is False

    disabled = g.analyze_wdigest_config({"use_logon_credential": 0})
    assert disabled["severity"] == "none" and disabled["configured"] is True
    assert g.analyze_wdigest_config({"UseLogonCredential": "false"})["severity"] == "none"

    for raw in (1, True, "true", "1"):
        enabled = g.analyze_wdigest_config({"use_logon_credential": raw})
        assert enabled["severity"] == "high" and "wdigest_plaintext_cache" in enabled["issues"]

    invalid = g.analyze_wdigest_config({"use_logon_credential": "banana"})
    assert invalid["severity"] == "invalid" and "invalid_wdigest_value" in invalid["issues"]
    with pytest.raises(TypeError):
        g.analyze_wdigest_config(None)  # type: ignore[arg-type]


def test_unattend_credentials_detection_and_redaction() -> None:
    row = g.analyze_unattend_file({"kind": "unattend_file", "path": r"C:\Windows\Panther\Unattend.xml",
                                   "text": UNATTEND_WITH_CREDS})
    assert row["severity"] == "high"
    assert "unattend_credentials" in row["issues"]
    assert row["credential_field_count"] == 3
    assert row["has_autologon"] is True
    serialized = json.dumps(row, ensure_ascii=False, default=str)
    for secret in ("SuperSecretLocalPw", "AutoSecretPw", "UABhAHMAcwB3AG8AcgBkADEAMgAzAA=="):
        assert secret not in serialized

    cpassword = g.analyze_unattend_file({
        "kind": "unattend_file", "text": '<Groups><Group cpassword="abcDEF123"/></Groups>',
    })
    assert cpassword["severity"] == "high"
    assert "unattend_cpassword_exposed" in cpassword["issues"]
    assert cpassword["cpassword_count"] == 1

    cpassword_elem = g.analyze_unattend_file({
        "kind": "unattend_file", "text": "<root><cpassword>xyz</cpassword></root>",
    })
    assert cpassword_elem["severity"] == "high" and cpassword_elem["cpassword_count"] == 1

    leftover = g.analyze_unattend_file({"kind": "unattend_file", "text": "<unattend><settings/></unattend>"})
    assert leftover["severity"] == "low" and "unattend_leftover" in leftover["issues"]
    assert leftover["risky"] is False

    unsafe = g.analyze_unattend_file({
        "kind": "unattend_file", "text": '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///c:/windows/win.ini">]><x>&e;</x>',
    })
    assert unsafe["severity"] == "invalid" and "unsafe_unattend_xml" in unsafe["issues"]

    malformed = g.analyze_unattend_file({"kind": "unattend_file", "text": "<unattend><broken"})
    assert malformed["severity"] == "invalid" and "malformed_unattend_xml" in malformed["issues"]

    missing_path = g.analyze_unattend_file({"kind": "unattend_file"})
    assert missing_path["severity"] == "invalid" and "missing_unattend_path" in missing_path["issues"]
    with pytest.raises(TypeError):
        g.analyze_unattend_file([])  # type: ignore[arg-type]


def test_unattend_file_read_and_errors(tmp_path) -> None:
    xml_path = tmp_path / "Unattend.xml"
    xml_path.write_text(UNATTEND_WITH_CREDS, encoding="utf-8")
    row = g.analyze_unattend_file({"kind": "unattend_file", "path": str(xml_path)})
    assert row["severity"] == "high" and row["credential_field_count"] == 3

    missing = g.analyze_unattend_file({"kind": "unattend_file", "path": str(tmp_path / "missing.xml")})
    assert missing["severity"] == "invalid" and "missing_unattend_file" in missing["issues"]

    oversized = tmp_path / "big.xml"
    oversized.write_bytes(b"<x>" + b"a" * (g.MAX_UNATTEND_BYTES + 10) + b"</x>")
    big = g.analyze_unattend_file({"kind": "unattend_file", "path": str(oversized)})
    assert big["severity"] == "invalid" and "oversized_unattend_file" in big["issues"]


def test_credential_audit_counts_limit_and_real_machine() -> None:
    records = [
        {"kind": "autologon_config", "auto_admin_logon": 0},
        {"kind": "wdigest_config"},
        {"kind": "autologon_config", "auto_admin_logon": 1, "default_password": "pw"},
        {"kind": "unattend_file", "text": '<x cpassword="abc"/>'},
        {"kind": "wdigest_config", "use_logon_credential": "banana"},
        {"kind": "mystery"},
        42,
    ]
    data = g.audit_credential_exposure(records=records)
    assert data["ok"] is True
    assert data["total"] == 6 and data["skipped_count"] == 1
    assert data["risky_count"] == 2 and data["invalid_count"] == 2 and data["clean_count"] == 2
    assert data["autologon_count"] == 2 and data["wdigest_count"] == 2 and data["unattend_count"] == 1
    assert [item["severity"] for item in data["items"]][:2] == ["high", "high"]
    assert "pw" not in json.dumps(data["items"][:1], ensure_ascii=False, default=str)

    limited = g.audit_credential_exposure(records=records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    assert g.audit_credential_exposure(records=records, limit="bad")["ok"] is True  # type: ignore[arg-type]

    if os.name == "nt":
        real_records = g.enumerate_credential_exposure()
        assert isinstance(real_records, list)
        assert all("default_password" not in row for row in real_records
                   if row.get("kind") == "autologon_config")
        real = g.audit_credential_exposure(limit=50)
        assert real["ok"] is True
        assert real["total"] + real["skipped_count"] == len(real_records)
        assert real["total"] == real["risky_count"] + real["invalid_count"] + real["clean_count"] + \
            real["by_severity"].get("low", 0)
        assert real["autologon_count"] == 1 and real["wdigest_count"] == 1


def test_082_credential_audit_wiring() -> None:
    api_text = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8", errors="replace")
    assert "def credential_audit(" in api_text
    server_text = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8", errors="replace")
    assert '"credential_audit"' in server_text
    cli_text = (ROOT / "dreamav/cli/__main__.py").read_text(encoding="utf-8", errors="replace")
    for needle in ('"credential-audit"', "def cmd_credential_audit("):
        assert needle in cli_text
    html_text = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for needle in ("cred-audit-badge", "cred-audit-refresh", "cred-audit-summary", "cred-audit-list",
                   "凭据暴露面"):
        assert needle in html_text
    js_text = (ROOT / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    for needle in ("renderCredentialAudit", "loadCredentialAudit",
                   "callApi('credential_audit'", "#cred-audit-refresh"):
        assert needle in js_text
