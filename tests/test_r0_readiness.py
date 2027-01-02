"""No Windows calls: exercise version and callback gating with a fake transport."""
import ctypes
from types import SimpleNamespace

import pytest

from dreamav.r0 import client as r0


@pytest.fixture(autouse=True)
def transport(monkeypatch):
    state = SimpleNamespace(code=r0.DRIVER_VERSION, protocol=1, calls=[], short=False, closed=0)

    def ioctl(handle, code, data, size, out, capacity, returned, reserved):
        assert handle == 123
        state.calls.append(code)
        if code == r0.IOCTL_GET_VERSION:
            ver = r0._Version(protocol_version=state.protocol, driver_version=state.code)
            assert capacity == ctypes.sizeof(ver)
            ctypes.memmove(out, ctypes.byref(ver), capacity)
            returned._obj.value = capacity - int(state.short)
        else:
            assert code == r0.IOCTL_SET_MODE
        return 1

    def close(handle):
        assert handle == 123
        state.closed += 1

    monkeypatch.setattr(r0, "_kernel32", SimpleNamespace(
        CreateFileW=lambda *args: 123, DeviceIoControl=ioctl, CloseHandle=close))
    return state


def test_version_cache_lifetime_and_reused_handle(transport):
    client = r0.R0Client().open()
    client.set_mode("monitor")
    client.set_mode("monitor")
    assert transport.calls == [r0.IOCTL_GET_VERSION, r0.IOCTL_SET_MODE, r0.IOCTL_SET_MODE]
    with pytest.raises(r0.R0Error):
        client.open(read_only=True)
    client.close()
    transport.code -= 1
    with client, pytest.raises(r0.R0Error, match="版本不匹配"):
        client.set_mode("monitor")
    assert transport.calls[-1] == r0.IOCTL_GET_VERSION and transport.closed == 2


@pytest.mark.parametrize("change", [{"protocol": 2}, {"short": True}, {"code": 0x1410}])
def test_version_mismatch_never_reaches_write(transport, change):
    vars(transport).update(change)
    with r0.R0Client() as client, pytest.raises(r0.R0Error):
        client.set_mode("monitor")
    assert transport.calls == [r0.IOCTL_GET_VERSION]


def test_no_transport_for_retired_operations_or_read_only_writes(transport):
    with r0.R0Client(read_only=True) as client:
        for code in (r0.IOCTL_SET_MODE, r0.IOCTL_GET_PROCESS_EVENT, r0.IOCTL_SET_PROCESS_PPL,
                     r0.IOCTL_SET_SELF_PROTECTION, r0.IOCTL_SHRED_FILE):
            with pytest.raises(r0.R0Error):
                client._ioctl(code)
    assert not transport.calls


def test_retired_driver_status_never_opens_a_device(transport, monkeypatch):
    from dreamav.guard.shredder import FileShredder

    monkeypatch.setattr(r0._kernel32, "CreateFileW", lambda *args: pytest.fail("no device open"))
    feature = FileShredder()
    status = feature.r0_status()
    assert not status["available"] and not status["connected"] and "已停用" in status["reason"]
    assert feature._get_r0_client() == (None, False)
    assert not transport.calls and not transport.closed


def test_probe_distinguishes_version_missing_callbacks_and_query_failure(transport, monkeypatch):
    def failure(self):
        raise OSError("unverified image callback")

    registered = lambda self: {"callback_registered": True}
    monkeypatch.setattr(r0.R0Client, "protection_status", lambda self: {"object_callbacks_registered": True})
    monkeypatch.setattr(r0.R0Client, "image_audit_status", failure)
    monkeypatch.setattr(r0.R0Client, "thread_audit_status", lambda self: {"callback_registered": False})
    monkeypatch.setattr(r0.R0Client, "process_audit_status", registered)
    state = r0.probe()
    assert state["available"] and not state["ready"] and not state["read_only"]
    assert state["callbacks"] == dict(thread=False, image=False, process=True, object=True)
    assert "unverified" in state["callback_errors"]["image"]
    for name in ("image_audit_status", "thread_audit_status"):
        monkeypatch.setattr(r0.R0Client, name, registered)
    assert r0.probe()["ready"]
    with r0.R0Client(read_only=True) as client:
        info = r0._probe_connection(client)
        assert all(info["callbacks"].values()) and not info["ready"]
    transport.code = 0x1400
    assert r0.probe()["callbacks"] == {} and transport.closed == 4


def test_post_load_audit_is_not_a_block(monkeypatch):
    from dreamav.guard.kernel_bridge import KernelTelemetryBridge
    from dreamav.scan import file_meta

    monkeypatch.setattr(file_meta, "file_version", lambda path: "mock")
    driver = SimpleNamespace(evaluate=lambda *a, **k: {"decision": "block", "detail": "old wording"})
    bridge = KernelTelemetryBridge(SimpleNamespace(driver=driver))
    monkeypatch.setattr(bridge, "normalize_path", lambda path: path)
    emitted = []
    bridge.set_event_callback(emitted.append)
    bridge._handle_image_event({"image_path": "fake.sys"}, 1)
    assert emitted[0]["action"] == "driver_load_policy_match"
    assert emitted[0]["enforced"] is False and emitted[0]["phase"] == "post_load"


def test_cli_filter_probes_never_claim_a_policy_port(monkeypatch):
    from dreamav.r0 import filter_client as flt

    ports = []

    class StatusOnly:
        def __init__(self, port):
            assert port == flt.STATUS_PORT
            ports.append(port)

        def open(self):
            pass

        def status(self):
            return {"version": 11, "connected": 0}

        def close(self):
            pass

    monkeypatch.setattr(flt, "FilterClient", StatusOnly)
    assert flt.probe_filter()["port"] == flt.STATUS_PORT
    assert flt.wait_for_filter(timeout=0, port_name=flt.FILTER_PORT)["version"] == 11
    assert not flt.probe_filter(flt.PROTECT_PORT)["available"]
    assert len(ports) == 2


def test_gui_backend_and_retired_controls_offline(transport, monkeypatch):
    # Compile just the stateless methods, not the desktop application's imports
    # or its constructor (which is allowed to access the Windows desktop).
    import ast
    from pathlib import Path

    source = Path(__file__).resolve().parents[1] / "dreamav/gui_web/api.py"
    tree = ast.parse(source.read_text(encoding="utf-8-sig"))
    api = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "WebApi")
    methods = {"_r0_ready", "_guard_uses_r0", "_defense_backend_public", "r0_self_protection_set",
               "r0_self_protection_status", "_r0_status"}
    api.body = [node for node in api.body if isinstance(node, ast.FunctionDef) and node.name in methods]
    api.decorator_list = []
    api.bases = []
    namespace = dict(__package__="dreamav.gui_web", Any=object, time=SimpleNamespace(monotonic=lambda: 20))
    exec(compile(ast.Module(body=[api], type_ignores=[]), str(source), "exec"), namespace)
    view = namespace["WebApi"]()
    # This isolated class has no __init__. Exercise both desktop modes explicitly:
    # an ordinary user must neither see a cached privileged result nor open a device.
    view.user_desktop = True
    view._r0_cache = (20, {"available": True, "ready": True, "read_only": False})
    with monkeypatch.context() as ordinary:
        ordinary.setattr(r0, "open_control", lambda: pytest.fail("unexpected kernel probe"))
        result = view._r0_status()
        assert result["probed"] is False and not result["available"] and not result["ready"]
        view._r0_cache = (0, {})
        assert view._r0_status()["probed"] is False
        assert not transport.calls and not transport.closed

    view.user_desktop = False
    for enabled in (False, True):
        result = view.r0_self_protection_set(enabled)
        assert not result["ok"] and not result["supported"] and not result["applied"]
    view._guard = SimpleNamespace(r0_client_ready=lambda: True)
    state = dict(ready=True, available=True, read_only=False)
    def backend(info):
        return view._defense_backend_public("r0", "balanced", {}, info, True)["effective"]
    assert backend(state) == "r0"
    for change in (dict(ready=False), dict(available=False), dict(read_only=True), dict(error="stale")):
        assert backend({**state, **change}) == "none"
    view._guard = SimpleNamespace(r0_client_ready=lambda: False)
    assert backend(state) == "none" and not transport.calls

    view._guard = SimpleNamespace(r0_client_ready=lambda: True)
    monkeypatch.setattr(r0.R0Client, "protection_status", lambda self: {"object_callbacks_registered": True})
    for method in ("process_audit_status", "image_audit_status", "thread_audit_status"):
        monkeypatch.setattr(r0.R0Client, method, lambda self: {"callback_registered": True})

    def missed_readback(self):
        raise OSError("status unavailable")

    snapshot = dict(protocol_version=r0.PROTOCOL_VERSION, driver_version=r0.DRIVER_VERSION)
    for read_only, status, expected in (
        (False, lambda self: snapshot, "r0"),
        (True, lambda self: snapshot, "none"),
        (False, lambda self: {**snapshot, "driver_version": 0x1400}, "none"),
        (False, missed_readback, "none"),
    ):
        view._r0_cache = (0, {})
        monkeypatch.setattr(r0, "open_control", lambda ro=read_only: r0.R0Client(read_only=ro))
        monkeypatch.setattr(r0.R0Client, "status", status)
        result = view._r0_status()
        assert result["available"] and result["read_only"] is read_only
        assert backend(result) == expected
    assert transport.calls == [r0.IOCTL_GET_VERSION] * 4 and transport.closed == 4
