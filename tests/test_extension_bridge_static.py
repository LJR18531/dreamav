from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXT = ROOT / "browser-extension"


def test_extension_bridge_declares_local_permissions() -> None:
    manifest = json.loads((EXT / "manifest.json").read_text(encoding="utf-8"))
    assert "webNavigation" in manifest["permissions"]
    assert "tabs" in manifest["permissions"]
    origins = manifest.get("optional_host_permissions") or []
    assert any("127.0.0.1:17890" in item for item in origins)


def test_extension_worker_uses_lookup_bridge() -> None:
    source = (EXT / "service-worker.js").read_text(encoding="utf-8")
    assert "/api/url_lookup?domain=" in source
    assert "onBeforeNavigate" in source
    assert "bridge_config" in source


def test_extension_popup_has_bridge_controls() -> None:
    html = (EXT / "popup.html").read_text(encoding="utf-8")
    assert 'id="bridge-enabled"' in html
    assert 'id="bridge-test"' in html
    js = (EXT / "popup.js").read_text(encoding="utf-8")
    assert "bridge_status" in js
