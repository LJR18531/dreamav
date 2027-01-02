"""Regression tests: UI startup must survive missing native scan dependencies."""
from __future__ import annotations

import gzip
import http.client
import json
import os
from contextlib import closing
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from dreamav.gui_web import server


ROOT = Path(__file__).resolve().parents[1]


def test_import_and_status_survive_missing_native_engine_deps():
    """A broken numpy/lightgbm/yara/onnxruntime import must not crash the GUI server."""
    code = r"""
import json, sys
sys.path.insert(0, r'%s')
class Block:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'numpy', 'lightgbm', 'onnxruntime', 'yara', 'cv2'}:
            raise ImportError('simulated missing ' + fullname)
        return None
sys.meta_path.insert(0, Block())
from dreamav.gui_web import app, server
api = server.WebApi()
status = api.get_status()
print(json.dumps({'ok': status.get('ok'), 'error': status.get('error'),
                  'engine_error': status.get('engine_error')}, ensure_ascii=False))
""" % str(ROOT).replace("\\", "\\\\")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    proc = subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    assert data["ok"] is False
    assert "扫描引擎加载失败" in data["error"]
    assert "simulated missing" in data["engine_error"]


def _packed_page(tmp_path: Path) -> bytes:
    page = b"<!doctype html><title>DreamAV</title><div id='app'>ok</div>"
    (tmp_path / "desktop.html.gz").write_bytes(gzip.compress(page))
    return page


def test_api_server_construction_failure_returns_clear_error_page(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "WEBUI_DIR", tmp_path)
    page = _packed_page(tmp_path)

    class BrokenApi:
        def __init__(self, *args, **kwargs):
            raise RuntimeError("native dependency exploded")

    monkeypatch.setattr(server, "WebApi", BrokenApi)
    service = server.ApiServer(None, ui_check=True)
    assert service.api is None
    assert "本地服务初始化失败" in service.init_error
    assert "native dependency exploded" in service.init_error
    service.start()
    try:
        with closing(http.client.HTTPConnection(service.host, service.port, timeout=3)) as con:
            con.request("GET", "/", headers={"Accept-Encoding": "gzip"})
            response = con.getresponse()
            assert response.status == 200
            assert gzip.decompress(response.read()) == page
        with closing(http.client.HTTPConnection(service.host, service.port, timeout=3)) as con:
            con.request("POST", "/api/get_status", b'{"args":[]}',
                        {"Content-Type": "application/json"})
            response = con.getresponse()
            payload = json.loads(response.read())
            assert response.status == 503
            assert payload["ok"] is False
            assert "native dependency exploded" in payload["error"]
    finally:
        service.stop()


def test_missing_webui_assets_show_readable_error_instead_of_blank(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "WEBUI_DIR", tmp_path)
    api = SimpleNamespace(access_is_enabled=lambda: False)
    service = server.ApiServer(api, ui_check=True)
    service.start()
    try:
        with closing(http.client.HTTPConnection(service.host, service.port, timeout=3)) as con:
            con.request("GET", "/", headers={"Accept-Encoding": "identity"})
            response = con.getresponse()
            body = response.read()
            assert response.status == 503
            assert b"DreamAV" in body and "界面资源缺失".encode("utf-8") in body
    finally:
        service.stop()
