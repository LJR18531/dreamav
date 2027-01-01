"""Firefox 策略与配置文件只读巡检（firefox_guard）测试。"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from dreamav.scan import firefox_guard as g

ROOT = Path(__file__).resolve().parent.parent
PROFILE = os.environ.get("USERPROFILE") or r"C:\Users\Test"


def _policy(policy, source="policies_json", **kw):
    record = {"kind": "firefox_policy", "source": source, "hive": "HKLM", "policy": policy,
              "location": "x"}
    record.update(kw)
    return g.analyze_firefox_policy(record)


def _profile(prefs="", user=""):
    return g.analyze_firefox_profile({"kind": "firefox_profile", "profile_path": r"C:\prof",
                                      "prefs_text": prefs, "user_js_text": user})


# ------------------------------------------------------------------ helpers
def test_host_and_path_helpers() -> None:
    assert g._host_of("http://[::1]:8080/x") == "::1"
    assert g._host_of("127.0.0.1:7890") == "127.0.0.1"
    assert g._host_of("proxy.corp.local:8080") == "proxy.corp.local"
    assert g._host_of("https://addons.mozilla.org/firefox/x.xpi") == "addons.mozilla.org"
    assert g._host_of("localhost:8080") == "localhost"
    assert g._host_of("user:pass@proxy.example:3128") == "proxy.example"
    assert g._is_local_host("127.0.0.1") and g._is_local_host("localhost") and g._is_local_host("::1")
    assert not g._is_local_host("proxy.example.com")
    assert g._is_mozilla_host("versioncheck.mozilla.org")
    assert g._is_mozilla_host("mozilla.com") and not g._is_mozilla_host("evil-mozilla.com")


# ------------------------------------------------------------------ policies
def test_policy_proxy_grading() -> None:
    assert _policy({})["severity"] == "none"
    remote = _policy({"Proxy": {"Mode": "manual", "HTTPProxy": "proxy.evil.com:8080"}})
    assert remote["severity"] == "high" and "firefox_policy_proxy" in remote["issues"]
    local = _policy({"Proxy": {"Mode": "manual", "HTTPProxy": "127.0.0.1:7890"}})
    assert local["severity"] == "medium" and "firefox_policy_proxy_local" in local["issues"]
    pac_remote = _policy({"Proxy": {"Mode": "autoConfig", "AutoConfigURL": "http://evil/pac.pac"}})
    assert pac_remote["severity"] == "high" and "firefox_pac_hijack" in pac_remote["issues"]
    pac_writable = _policy({"Proxy": {"Mode": "autoConfig",
                                      "AutoConfigURL": "file:///" + PROFILE.replace("\\", "/") + "/AppData/Local/p.pac"}})
    assert pac_writable["severity"] == "high" and "firefox_pac_hijack" in pac_writable["issues"]
    autodetect = _policy({"Proxy": {"Mode": "autoDetect"}})
    assert autodetect["severity"] == "medium"
    assert "firefox_policy_proxy_autodetect" in autodetect["issues"]
    assert _policy({"Proxy": {"Mode": "system"}})["severity"] == "none"
    assert _policy({"Proxy": {"Mode": "none"}})["severity"] == "none"


def test_policy_homepage_extensions_doh_update() -> None:
    home = _policy({"Homepage": {"URL": "http://evil.example"}})
    assert home["severity"] == "medium" and "firefox_policy_homepage" in home["issues"]
    assert _policy({"Homepage": {"URL": "about:blank"}})["severity"] == "none"
    amo = _policy({"Extensions": {"Install": ["https://addons.mozilla.org/firefox/x.xpi"]}})
    assert amo["severity"] == "medium" and "firefox_policy_force_extension" in amo["issues"]
    ext = _policy({"Extensions": {"Install": ["https://evil.example/x.xpi"]}})
    assert ext["severity"] == "high" and "firefox_policy_force_extension_external" in ext["issues"]
    ext_dict = _policy({"Extensions": {"Install": {"1": "https://evil.example/a.xpi",
                                                    "2": "https://addons.mozilla.org/b.xpi"}}})
    assert ext_dict["severity"] == "high"
    assert {"firefox_policy_force_extension_external", "firefox_policy_force_extension"} <= set(
        ext_dict["issues"])
    doh = _policy({"DNSOverHTTPS": {"Enabled": True, "ProviderURL": "https://doh.evil/q"}})
    assert doh["severity"] == "medium" and "firefox_policy_doh" in doh["issues"]
    assert _policy({"DNSOverHTTPS": {"Enabled": False}})["severity"] == "none"
    noupdate = _policy({"DisableAppUpdate": True})
    assert noupdate["severity"] == "medium" and "firefox_policy_updates_disabled" in noupdate["issues"]
    # 注册表来源的嵌套策略（键名大小写混合）
    reg = _policy({"Proxy": {"Mode": "manual", "HTTPProxy": "10.0.0.1:8080"}}, source="registry")
    assert reg["severity"] == "high" and reg["source"] == "registry"


def test_policy_invalid_and_errors() -> None:
    err = _policy({}, parse_error="JSON 解析失败：bad")
    assert err["severity"] == "invalid" and "invalid_firefox_policy" in err["issues"]
    missing = g.analyze_firefox_policy({"kind": "firefox_policy", "source": "registry"})
    assert missing["severity"] == "invalid" and "missing_firefox_policy" in missing["issues"]
    assert _policy("not-a-dict")["severity"] == "invalid"
    unknown = g.analyze_firefox_record({"kind": "unknown", "name": "x"})
    assert unknown["severity"] == "invalid" and "unknown_kind" in unknown["issues"]


# ------------------------------------------------------------------ profile prefs
def test_profile_benign_prefs_do_not_false_positive() -> None:
    benign = _profile('user_pref("browser.startup.homepage", "http://mysite.local");\n'
                      'user_pref("network.proxy.type", 5);\n', "")
    assert benign["severity"] == "none" and benign["issues"] == []
    assert benign["pref_count"] == 2 and benign["user_js_count"] == 0
    local_proxy = _profile('user_pref("network.proxy.type", 1);\n'
                           'user_pref("network.proxy.http", "127.0.0.1");\n', "")
    assert local_proxy["severity"] == "none"
    mozilla_update = _profile('user_pref("extensions.update.background.url", "https://versioncheck.mozilla.org/x");\n', "")
    assert mozilla_update["severity"] == "none"
    mozilla_doh = _profile('user_pref("network.trr.mode", 2);\n'
                           'user_pref("network.trr.uri", "https://mozilla.cloudflare-dns.com/dns-query");\n', "")
    assert mozilla_doh["severity"] == "none"
    about_blank = _profile("", 'user_pref("browser.startup.homepage", "about:blank");\n')
    assert about_blank["severity"] == "none"


def test_profile_hijack_indicators() -> None:
    home = _profile("", 'user_pref("browser.startup.homepage", "http://evil.example");\n')
    assert home["severity"] == "low" and "firefox_userjs_homepage" in home["issues"]
    assert home["hits"][0]["pref"] == "browser.startup.homepage"
    assert home["hits"][0]["source"] == "user.js"
    proxy = _profile('user_pref("network.proxy.type", 1);\n'
                     'user_pref("network.proxy.http", "proxy.evil.example");\n', "")
    assert proxy["severity"] == "medium" and "firefox_manual_proxy" in proxy["issues"]
    pac = _profile('user_pref("network.proxy.type", 2);\n'
                   'user_pref("network.proxy.autoconfig_url", '
                   '"file:///' + PROFILE.replace("\\", "/") + '/AppData/Local/p.pac");\n', "")
    assert pac["severity"] == "high" and "firefox_pac_hijack" in pac["issues"]
    pac_remote = _profile('user_pref("network.proxy.type", 2);\n'
                          'user_pref("network.proxy.autoconfig_url", "http://evil/pac.pac");\n', "")
    assert pac_remote["severity"] == "high"
    update = _profile('user_pref("app.update.url.override", "https://update.evil.example/x");\n', "")
    assert update["severity"] == "high" and "firefox_update_url_hijack" in update["issues"]
    sig = _profile('user_pref("xpinstall.signatures.required", false);\n', "")
    assert sig["severity"] == "medium" and "firefox_addon_signature_disabled" in sig["issues"]
    autoconfig = _profile('user_pref("general.config.filename", "mozilla.cfg");\n', "")
    assert autoconfig["severity"] == "medium" and "firefox_autoconfig_enabled" in autoconfig["issues"]
    doh = _profile('user_pref("network.trr.mode", 3);\n'
                   'user_pref("network.trr.uri", "https://doh.evil.example/dns-query");\n', "")
    assert doh["severity"] == "medium" and "firefox_custom_doh" in doh["issues"]
    # user.js 覆盖 prefs.js
    override = _profile('user_pref("network.proxy.type", 5);\n',
                        'user_pref("network.proxy.type", 1);\n'
                        'user_pref("network.proxy.http", "10.1.2.3");\n')
    assert override["severity"] == "medium" and override["user_js_count"] == 2


def test_profile_file_reading_and_errors(tmp_path: Path) -> None:
    prof_dir = tmp_path / "Profiles" / "test.default"
    prof_dir.mkdir(parents=True)
    (prof_dir / "prefs.js").write_text('user_pref("network.proxy.type", 5);\n', encoding="utf-8")
    (prof_dir / "user.js").write_text('user_pref("browser.startup.homepage", "http://evil.example");\n',
                                      encoding="utf-8")
    row = g.analyze_firefox_profile({"kind": "firefox_profile", "profile_path": str(prof_dir)})
    assert row["severity"] == "low" and "firefox_userjs_homepage" in row["issues"]
    assert row["pref_count"] == 2 and row["user_js_count"] == 1
    missing = g.analyze_firefox_profile({"kind": "firefox_profile",
                                         "profile_path": str(tmp_path / "no-such-dir")})
    assert missing["severity"] == "invalid" and "missing_firefox_profile" in missing["issues"]
    empty_dir = tmp_path / "EmptyProfile"
    empty_dir.mkdir()
    empty = g.analyze_firefox_profile({"kind": "firefox_profile", "profile_path": str(empty_dir)})
    assert empty["severity"] == "invalid" and "missing_firefox_prefs" in empty["issues"]
    assert g.analyze_firefox_profile({"kind": "firefox_profile"})["severity"] == "invalid"


def test_profile_discovery_from_profiles_ini(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = tmp_path / "Mozilla" / "Firefox"
    prof_dir = base / "Profiles" / "abc.default-release"
    prof_dir.mkdir(parents=True)
    (prof_dir / "prefs.js").write_text('user_pref("network.proxy.type", 5);\n', encoding="utf-8")
    (base / "profiles.ini").write_text(
        "[Install4F96D1932A9F858E]\nDefault=Profiles/abc.default-release\nLocked=1\n\n"
        "[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc.default-release\nDefault=1\n",
        encoding="utf-8")
    monkeypatch.setenv("APPDATA", str(tmp_path))
    dirs = g._profile_dirs()
    assert any(Path(d).resolve() == prof_dir.resolve() for d in dirs)
    # 目录去重：profiles.ini 与 Profiles 扫描不应重复计数
    assert sum(1 for d in dirs if Path(d).resolve() == prof_dir.resolve()) == 1


# ------------------------------------------------------------------ audit & wiring
def test_audit_counts_limit_and_unknown_kind() -> None:
    records = [
        {"kind": "firefox_policy", "source": "policies_json", "policy": {}},
        {"kind": "firefox_policy", "source": "policies_json",
         "policy": {"Proxy": {"Mode": "manual", "HTTPProxy": "10.0.0.1:8080"}}},
        {"kind": "firefox_profile", "profile_path": r"C:\p",
         "prefs_text": 'user_pref("network.proxy.type", 5);\n', "user_js_text": ""},
        {"kind": "firefox_profile", "profile_path": r"C:\p2",
         "prefs_text": "", "user_js_text": 'user_pref("browser.startup.homepage", "http://evil.example");\n'},
        {"kind": "firefox_policy", "parse_error": "JSON 解析失败：bad"},
        {"kind": "unknown", "name": "x"},
        "not-a-dict",
    ]
    data = g.audit_firefox(records=records, limit=10)
    assert data["ok"] is True
    assert data["total"] == 6 and data["skipped_count"] == 1
    assert data["policy_count"] == 3 and data["profile_count"] == 2
    assert data["risky_count"] == 1
    assert data["invalid_count"] == 2 and data["clean_count"] == 2
    assert data["by_severity"] == {"none": 2, "high": 1, "low": 1, "invalid": 2}
    limited = g.audit_firefox(records=records, limit=1)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    assert limited["items"][0]["severity"] == "high"
    all_rows = g.audit_firefox(records=records, limit=50, include_clean=True)
    assert len(all_rows["items"]) == 6
    json.dumps(data, ensure_ascii=False)


def test_enumerate_and_audit_real_machine() -> None:
    if os.name != "nt":
        pytest.skip("仅在 Windows 上枚举真实注册表/配置")
    records = g.enumerate_firefox()
    assert isinstance(records, list)
    data = g.audit_firefox(limit=200)
    assert data["ok"] is True
    assert data["total"] == len(records)
    assert data["policy_count"] + data["profile_count"] == data["total"]
    assert data["skipped_count"] == 0


def test_api_cli_ui_wiring() -> None:
    api = (ROOT / "dreamav" / "gui_web" / "api.py").read_text(encoding="utf-8")
    server = (ROOT / "dreamav" / "gui_web" / "server.py").read_text(encoding="utf-8")
    cli = (ROOT / "dreamav" / "cli" / "__main__.py").read_text(encoding="utf-8")
    html = (ROOT / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    assert "def firefox_audit(self" in api
    assert "firefox_guard.audit_firefox" in api
    assert '"firefox_audit"' in server
    assert "def cmd_firefox_audit" in cli
    assert '"firefox-audit"' in cli
    for element_id in ("ff-audit-badge", "ff-audit-refresh", "ff-audit-summary", "ff-audit-list"):
        assert html.count(f'id="{element_id}"') == 1
    assert "function renderFirefoxAudit" in js
    assert "async function loadFirefoxAudit" in js
    assert "callApi('firefox_audit'" in js
    assert "$('#ff-audit-refresh')" in js
