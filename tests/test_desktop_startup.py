"""Desktop-only tests. No active backend services, real web host or system probes."""
from __future__ import annotations

import gzip
import http.client
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from dreamav.gui_web import app, server
from dreamav.gui_web.instance import DesktopInstance, single_desktop


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(os.name != 'nt', reason='Windows session objects')
def test_duplicate_process_signals_primary_and_lock_releases():
    child = ('from dreamav.gui_web.instance import single_desktop\n'
             'with single_desktop(check=True) as owner:\n'
             '    raise SystemExit(int(owner is not None))')
    with single_desktop(check=True) as owner:
        assert owner is not None and not owner.activation_pending()
        subprocess.run([sys.executable, '-B', '-c', child], cwd=ROOT, check=True, timeout=25)
        assert owner.activation_pending() and not owner.activation_pending()
    with single_desktop(check=True) as again:
        assert again is not None


def test_packaged_page_has_all_assets_in_order(tmp_path):
    build = runpy.run_path(str(ROOT / 'packaging/bundle_webui.py'))['build']
    page = build(ROOT / 'dreamav/gui_web/webui')
    assert page.index(b'data-asset="style.css"') < page.index(b'data-asset="beauty.css"')
    assert page.index(b'data-asset="app.js"') < page.index(b'data-asset="enhancements.js"')
    assert b'<link rel="stylesheet"' not in page and b'<script src=' not in page
    (tmp_path / 'index.html').write_text('<link rel="stylesheet" href="style.css" />', encoding='utf-8')
    with pytest.raises(FileNotFoundError):
        build(tmp_path)


def test_ui_check_serves_both_encodings_and_rejects_other_methods(tmp_path, monkeypatch):
    monkeypatch.setattr(server, 'WEBUI_DIR', tmp_path)
    page = b'<!doctype html><title>Desktop</title>'
    (tmp_path / 'desktop.html.gz').write_bytes(gzip.compress(page))
    api = SimpleNamespace(get_status=lambda: {'ok': True})
    service = server.ApiServer(api, ui_check=True)
    assert service.lookup_port == 0 and service._lookup_server is None
    service.start()
    try:
        for encoding in ('gzip', 'identity'):
            with closing(http.client.HTTPConnection(service.host, service.port, timeout=3)) as con:
                con.request('GET', '/', headers={'Accept-Encoding': encoding})
                response = con.getresponse()
                data = response.read()
                assert response.status == 200
                assert (gzip.decompress(data) if encoding == 'gzip' else data) == page
        for name, code in [('get_status', 200), ('onboarding_apply', 403), ('start_scan', 403),
                           ('network_control_status', 403), ('backend_get', 403), ('request_exit', 403)]:
            with closing(http.client.HTTPConnection(service.host, service.port, timeout=3)) as con:
                con.request('POST', '/api/' + name, b'{"args":[]}', {'Content-Type': 'application/json'})
                response = con.getresponse()
                assert response.status == code and json.loads(response.read())['ok'] == (code == 200)
    finally:
        service.stop()


def test_normal_user_start_does_not_restore_privileged_services(monkeypatch):
    api = Mock(user_desktop=True)
    monkeypatch.setenv('DREAMAV_LOOKUP_PORT', '0')
    monkeypatch.setattr('dreamav.config.load_config', lambda: {'url_feeds.auto_update': False})
    service = server.ApiServer(api)
    restore = Mock()
    monkeypatch.setattr(service, '_restore_privileged_services', restore)
    try:
        service.start()
        api.start_scheduler.assert_called_once()
        restore.assert_not_called()
        api.start_url_auto_update.assert_not_called()
    finally:
        service._server.shutdown()
        service._server.server_close()
    stub = SimpleNamespace(user_desktop=True)
    assert app.WebApi._r0_status(stub)['probed'] is False
    monkeypatch.setattr('dreamav.onboarding.load_marker', lambda: {})
    state = app.WebApi.onboarding_status(stub)
    assert state['ok'] and not state['needs_prompt'] and not state['status']['probed']
    payload = Mock(side_effect=AssertionError('must not check driver payload'))
    monkeypatch.setattr('dreamav.onboarding.driver_payload_status', payload)
    result = app.WebApi.onboarding_apply(stub)
    assert not result['ok'] and not result['elevation_requested']
    payload.assert_not_called()


@pytest.mark.parametrize('host_code,confirmed,browsers', [(0, True, 0), (0, False, 1), (7, False, 1)])
def test_desktop_fallback_and_exit_handshake(monkeypatch, host_code, confirmed, browsers):
    api = Mock()
    api.consume_exit_request.return_value = confirmed
    service = Mock(url='http://127.0.0.1:32100/', launch_url='local-test', session_token='test')
    opened = Mock(return_value=True)
    spawn = Mock(return_value=SimpleNamespace(wait=lambda: host_code))
    monkeypatch.setattr(app, 'setup_logging', Mock())
    monkeypatch.setattr(app, 'WebApi', lambda: api)
    monkeypatch.setattr(app, 'ApiServer', Mock(return_value=service))
    monkeypatch.setattr(app, 'find_host', lambda: Path('host.exe'))
    monkeypatch.setattr(app, 'open_url_unprivileged', opened)
    monkeypatch.setattr(app, 'spawn_unprivileged', spawn)
    monkeypatch.setattr(app, 'time', SimpleNamespace(sleep=Mock(side_effect=KeyboardInterrupt)))
    assert app.run(instance=DesktopInstance()) == 0
    assert opened.call_count == browsers
    assert spawn.call_args.args[0] == ['host.exe', service.url]
    service.stop.assert_called_once()


def test_failed_browser_start_keeps_activation_live_until_confirmed(monkeypatch):
    api = Mock()
    api.consume_exit_request.side_effect = [False, True]
    service = Mock(url='http://127.0.0.1:32100/', launch_url='private-test-url')
    instance = Mock()
    instance.activation_pending.return_value = True
    opener = Mock(side_effect=[False, True])
    monkeypatch.setattr(app, 'os', SimpleNamespace(name='test'))  # no MessageBox
    monkeypatch.setattr(app, 'setup_logging', Mock())
    monkeypatch.setattr(app, 'WebApi', lambda: api)
    monkeypatch.setattr(app, 'ApiServer', Mock(return_value=service))
    monkeypatch.setattr(app, 'find_host', lambda: None)
    monkeypatch.setattr(app, 'open_url_unprivileged', opener)
    monkeypatch.setattr(app, 'time', SimpleNamespace(sleep=Mock()))
    assert app.run(instance=instance) == 0
    assert opener.call_count == 2 and api.consume_exit_request.call_count == 2
    instance.activation_pending.assert_called_once()
    service.stop.assert_called_once()


def test_failed_api_initialization_releases_desktop_without_orphan(monkeypatch):
    constructor = Mock(side_effect=OSError('test unavailable'))
    service = Mock()
    monkeypatch.setattr(app, 'setup_logging', Mock())
    monkeypatch.setattr(app, 'WebApi', constructor)
    monkeypatch.setattr(app, 'ApiServer', service)
    with pytest.raises(OSError, match='test unavailable'):
        app.run(check=True)
    with single_desktop(check=True) as again:
        assert again is not None
    constructor.assert_called_once()
    service.assert_not_called()


@pytest.mark.parametrize('value', ['not-a-port', '-1', '70000'])
def test_bad_optional_lookup_port_does_not_block_main_server(monkeypatch, value):
    monkeypatch.setenv('DREAMAV_LOOKUP_PORT', value)
    service = server.ApiServer(Mock(user_desktop=True))
    try:
        assert service.lookup_port == 0 and service._lookup_server is None and service.port > 0
    finally:
        service._server.server_close()


def test_onnx_presence_does_not_claim_loaded_session(tmp_path, monkeypatch):
    from dreamav.gui_web import api
    import threading

    tree = tmp_path / 'tree.txt'
    tree.write_text('test')
    config = SimpleNamespace(tree_model_path=tree, malicious_threshold=.9, suspicious_threshold=.5)
    engine = SimpleNamespace(load_notes=[], describe=lambda: {'tree': True, 'cnn': True, 'cnn_loaded': False})
    instance = SimpleNamespace(_engine_init_lock=threading.Lock(), engine=engine,
                               root=tmp_path, user_desktop=True, _last_scan_log='')
    monkeypatch.setattr(api, 'load_config', lambda: config)
    monkeypatch.setattr(api, 'elevation_status', lambda: {'elevated': False})
    result = app.WebApi.get_status(instance)
    assert result['ok'] and result['models'] == dict(tree=True, cnn=True, tree_loaded=True, cnn_loaded=False)


@pytest.mark.parametrize('argv', [[], ['gui']])
def test_normal_launcher_calls_same_mutex_without_elevation(monkeypatch, argv):
    from contextlib import nullcontext
    from dreamav.gui_web import instance
    from dreamav import elevation
    import multiprocessing

    namespace = runpy.run_path(str(ROOT / 'packaging/dreamav_launcher.py'))
    desktop = DesktopInstance()
    acquire = Mock(side_effect=[nullcontext(desktop), nullcontext(None)])
    launch = Mock(return_value=0)
    elevate = Mock(side_effect=AssertionError('desktop must not prompt for elevation'))
    monkeypatch.setattr(multiprocessing, 'freeze_support', Mock())
    monkeypatch.setattr(sys, 'argv', ['DreamAV.exe', *argv])
    monkeypatch.setenv('DREAMAV_ROOT', str(ROOT))
    monkeypatch.setattr(elevation, 'request_elevation', elevate)
    monkeypatch.setattr(elevation, 'is_admin', lambda: False)
    monkeypatch.setattr(instance, 'single_desktop', acquire)
    monkeypatch.setattr(app, 'run', launch)
    assert namespace['main']() == namespace['main']() == 0
    assert [c.kwargs for c in acquire.call_args_list] == [{'check': False}] * 2
    launch.assert_called_once_with(instance=desktop, check=False)
    elevate.assert_not_called()


def test_browser_exit_uses_confirmation_before_releasing_backend(monkeypatch):
    # Mock every background component. Exercise only the exit handshake over loopback.
    api = Mock(user_desktop=True)
    api.access_is_enabled.return_value = False
    api.request_exit.return_value = {'ok': True}
    confirms = Mock()
    confirms.confirm.side_effect = [{'ok': False, 'cancelled': True}, {'ok': True}]
    monkeypatch.setenv('DREAMAV_LOOKUP_PORT', '0')
    monkeypatch.setattr('dreamav.config.load_config', lambda: {'url_feeds.auto_update': False})
    service = server.ApiServer(api, confirmer=confirms)
    service.start()
    try:
        headers = {'Content-Type': 'application/json', 'Origin': service.url.rstrip('/'),
                   'X-DreamAV-R0-Session': service.session_token}
        for expected in (403, 200):
            with closing(http.client.HTTPConnection(service.host, service.port, timeout=3)) as con:
                con.request('POST', '/api/request_exit', b'{"args":[]}', headers)
                response = con.getresponse()
                assert response.status == expected
                assert json.loads(response.read())['ok'] is (expected == 200)
                assert api.request_exit.call_count == int(expected == 200)
        assert confirms.confirm.call_count == 2
    finally:
        service._server.shutdown()
        service._server.server_close()
