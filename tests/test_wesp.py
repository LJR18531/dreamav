from __future__ import annotations

import ctypes
import importlib
import json
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from dreamav.guard.rules import RuleSet
from dreamav.gui_web.api import WebApi
from dreamav.wesp import api as esp
from dreamav.wesp import monitor as controller
from dreamav.wesp import worker
from dreamav.wesp.probe import probe

probe_module = importlib.import_module("dreamav.wesp.probe")


def test_wesp_probe_shape() -> None:
    result = probe(False)
    assert result["ok"] is True
    assert "installed" in result
    assert "admin" in result
    assert "loadable" in result


def test_wesp_status_and_backend() -> None:
    api = WebApi()
    status = api.wesp_status()
    assert status["ok"] is True
    assert "state" in status and "installed" in status
    backend = api.backend_get()
    assert backend["ok"] is True
    assert backend["backend"] in ("wesp", "r0")


def test_wesp_matched_event_goes_to_guard_audit() -> None:
    api = WebApi()
    seen: list[dict] = []

    class FakeGuard:
        running = True

        def record_external_event(self, kind, action, path="", verdict="info",
                                  score=0.0, detail="", **extra):
            seen.append({"kind": kind, "action": action, "path": path,
                         "verdict": verdict, "detail": detail, **extra})

    api._guard = FakeGuard()
    api._on_wesp_event(api._guard, {
        "pid": 123, "image": r"C:\Temp\a.exe",
        "command_line": "powershell -enc AAAA",
        "rule": "cmd.powershell_encoded", "rule_label": "PowerShell 编码命令",
        "severity": "high",
    })
    assert seen and seen[0]["kind"] == "process"
    assert seen[0]["verdict"] == "suspicious"
    assert seen[0]["backend"] == "wesp"


def test_wesp_start_declines_without_admin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    api = WebApi(project_root=tmp_path)
    api._guard_ruleset = RuleSet(None, tmp_path, tmp_path)
    spawn = Mock(side_effect=AssertionError("worker must not start"))
    monkeypatch.setattr(controller, "probe", lambda _: {"installed": True, "loadable": True})
    monkeypatch.setattr(controller, "is_admin", lambda: False)
    monkeypatch.setattr(controller.subprocess, "Popen", spawn)
    result = api.wesp_start(0)
    assert result["ok"] is False
    assert "管理员" in result["error"]
    spawn.assert_not_called()


def test_wesp_probe_below_windows_11_reports_unavailable(
        monkeypatch: pytest.MonkeyPatch) -> None:
    assert probe_module.windows_below_11({"build": 19045}) is True
    assert probe_module.windows_below_11({"build": 21999}) is True
    assert probe_module.windows_below_11({"build": 22000}) is False
    assert probe_module.windows_below_11({"build": 26200}) is False
    assert probe_module.windows_below_11({"build": 0}) is False
    monkeypatch.setattr(probe_module, "windows_build_info", lambda: {
        "major": 10, "minor": 0, "build": 19045, "ubr": 3803,
        "full": "10.0.19045.3803",
    })
    monkeypatch.setattr(probe_module, "preview_build_supported", lambda _info: False)
    result = probe(False)
    assert result["ok"] is True
    assert result["os_supported"] is False
    assert result["os_below_windows_11"] is True
    assert result["requires_windows_11"] is True
    assert result["loadable"] is False
    assert result["reason"] == "wesp_requires_windows_11"
    assert "低于 Windows 11" in result["error"]
    assert "WESP 不可用" in result["error"]


def test_wesp_monitor_start_declines_below_windows_11(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    probe_doc = {
        "installed": True, "loadable": False, "admin": True, "test_mode": False,
        "os_supported": False, "os_below_windows_11": True,
        "requires_windows_11": True, "reason": "wesp_requires_windows_11",
        "error": "当前系统低于 Windows 11，WESP 不可用",
    }
    monitor = controller.WespMonitor(RuleSet(None, tmp_path, tmp_path))
    monkeypatch.setattr(controller, "probe", lambda _: dict(probe_doc))
    monkeypatch.setattr(controller, "is_admin", lambda: True)
    spawn = Mock(side_effect=AssertionError("worker must not start on Windows 10"))
    monkeypatch.setattr(controller.subprocess, "Popen", spawn)
    result = monitor.start()
    assert result["ok"] is False
    assert result["state"] == "unsupported"
    assert result["reason"] == "wesp_requires_windows_11"
    assert "低于 Windows 11" in result["error"]
    spawn.assert_not_called()
    status = monitor.status()
    assert status["os_below_windows_11"] is True
    assert status["os_supported"] is False
    assert status["reason"] == "wesp_requires_windows_11"
    assert "低于 Windows 11" in status["error"]


def test_wesp_backend_below_windows_11(monkeypatch: pytest.MonkeyPatch) -> None:
    probe_doc = {
        "ok": True, "installed": True, "loadable": False, "admin": True,
        "test_mode": False, "windows": "Windows 10 (10.0.19045)",
        "os_supported": False, "os_below_windows_11": True,
        "requires_windows_11": True, "reason": "wesp_requires_windows_11",
        "error": "当前系统低于 Windows 11，WESP 不可用",
    }
    monkeypatch.setattr(probe_module, "probe", lambda _check=False: dict(probe_doc))
    monkeypatch.setattr(controller, "probe", lambda _check=False: dict(probe_doc))
    api = WebApi()
    status = api.wesp_status()
    assert status["os_supported"] is False
    assert status["os_below_windows_11"] is True
    assert status["reason"] == "wesp_requires_windows_11"
    backend = api.backend_get()
    assert backend["wesp"]["ready"] is False and backend["wesp"]["available"] is False
    assert backend["wesp"]["reason"] == "wesp_requires_windows_11"
    option = next(item for item in backend["options"] if item["id"] == "wesp")
    assert option["available"] is False
    assert option["os_supported"] is False
    assert option["os_below_windows_11"] is True
    assert option["requires_windows_11"] is True
    assert option["reason"] == "wesp_requires_windows_11"


def test_wesp_file_registry_noise_filters() -> None:
    from dreamav.wesp.worker import _interesting_file, _interesting_registry

    assert _interesting_file(r"C:\Users\Lenovo\AppData\Local\Temp\drop.ps1") is True
    assert _interesting_file(r"E:\le\0Safe\my2dream\.venv\Scripts\python.exe") is False
    assert _interesting_file(r"C:\Program Files\Tencent\Weixin\wx.dll") is False
    assert _interesting_registry(
        r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run") is True
    assert _interesting_registry(
        r"HKLM\System\CurrentControlSet\Services\Tcpip\Parameters") is False


def test_wesp_registry_event_goes_to_guard() -> None:
    api = WebApi()
    seen: list[dict] = []

    class FakeGuard:
        running = True

        def record_external_event(self, kind, action, path="", verdict="info",
                                  score=0.0, detail="", **extra):
            seen.append({"kind": kind, "action": action, "path": path,
                         "verdict": verdict, **extra})

    api._guard = FakeGuard()
    api._on_wesp_event(api._guard, {
        "event": "reg_create_key",
        "path": r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run",
    })
    assert seen and seen[0]["kind"] == "registry"
    assert seen[0]["action"] == "wesp_registry"


def test_wesp_schema_covers_46_event_types() -> None:
    from dreamav.wesp.api import EVENT_TYPES

    assert len(EVENT_TYPES) == 46
    assert EVENT_TYPES[3000] == "fs_create_file_section"
    assert EVENT_TYPES[9000] == "boot_load_driver"


_CLIENT_ID = "10000000-0000-0000-0000-000000000001"


class _FakeEsp:
    def __init__(self, *, capabilities=esp.EVENT_CAPABILITY_MONITOR, volume_support=None, failures=None):
        self.capabilities = capabilities
        self.volume_support = volume_support or {}
        self.failures = dict(failures or {})
        self.calls = []
        self.created = []
        self.closed = []
        self.free_notification = Mock()

    def event_capabilities(self, _client, _event_type):
        self._hresult("EspGetEventCapabilities")
        return self.capabilities

    def volume_property_supported(self, _client, prop):
        self.calls.append(("EspIsVolumePropertySupported", prop))
        result = self.volume_support[prop]
        if isinstance(result, esp.WespError):
            raise result
        return result

    def _hresult(self, name, *args):
        self.calls.append(name)
        if name in self.failures:
            raise esp.WespError(f"{name} rejected", self.failures.pop(name))
        if name == "EspCreateRule":
            desc = ctypes.cast(args[0], ctypes.POINTER(esp.RuleDescriptor)).contents
            self.created.append(bytes(desc.id))
            ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p))[0] = 100 + len(self.created)
        elif name == "EspCloseRule":
            self.closed.append(args[0].value)


@pytest.fixture
def wesp_worker(monkeypatch: pytest.MonkeyPatch):
    monitor = worker.ProcessCreateMonitor(_CLIENT_ID, "test", "385000.12345", all_events=False)
    monitor.client = ctypes.c_void_p(1)
    monitor.queue = ctypes.c_void_p(2)
    rows = []
    monkeypatch.setattr(worker, "_emit", rows.append)
    return monitor, rows


def _wesp_string(text: str):
    encoded = text.encode("utf-16-le")
    buffer = ctypes.create_string_buffer(encoded)
    return esp.UnicodeString(len(encoded), ctypes.addressof(buffer)), buffer


def _notification(event_type: int, fields, parameters=None):
    queue_id = esp.GUID.from_uuid("10000000-0000-0000-0000-000000000001")
    rule_id = esp.GUID.from_uuid("20000000-0000-0000-0000-000000000002")
    data = esp.NotificationDataV1()
    data.rule_id = rule_id
    data.rule_action = esp.RULE_ACTION_NOTIFY
    data.event_type = event_type
    data.event_parameters = ctypes.addressof(parameters) if parameters is not None else None
    header = esp.EventNotification()
    header.queue_id = queue_id
    header.version = esp.NOTIFICATION_VERSION
    header.data = ctypes.pointer(data)
    published = {bytes(rule_id): (event_type, fields)}
    return queue_id, ctypes.addressof(header), published, (header, data, parameters)


@pytest.mark.parametrize(("hresult", "expected_state"), [
    (0x80070005, "failed"), (None, "unsupported"),
])
def test_wesp_subscription_requires_monitor_capability(wesp_worker, hresult, expected_state) -> None:
    monitor, _ = wesp_worker
    monitor.api = fake = _FakeEsp(capabilities=2, failures={"EspGetEventCapabilities": hresult} if hresult else {})
    assert not monitor._subscribe(esp.BOOT_LOAD_DRIVER)
    row = monitor._subscriptions[esp.BOOT_LOAD_DRIVER]
    assert (row["state"], row["stage"], row["hresult"]) == (expected_state, "capabilities", hresult)
    assert not row["created"] and not row["published"] and not monitor._published
    assert fake.calls == ["EspGetEventCapabilities"]


def test_wesp_volume_field_error_is_unknown_and_failed_profile_is_not_published(wesp_worker) -> None:
    monitor, _ = wesp_worker
    monitor.api = fake = _FakeEsp(volume_support={1: esp.WespError("property query failed", 0x80070005), 2: True},
                                  failures={"EspUpdateRules": 0x80070057})
    assert monitor._subscribe(esp.VOLUME_FSCTL)
    row = monitor._subscriptions[esp.VOLUME_FSCTL]
    nt = row["property_support"]["volume_nt_path"]
    assert (nt["state"], nt["hresult"]) == ("unknown", 0x80070005)
    assert row["property_support"]["volume_dos_path"]["state"] == "supported"
    assert row["published"] and row["reduced_fields"] and not row["metadata_only"]
    failed, accepted = row["attempts"]
    assert failed["requested_fields"] == ("volume_nt_path", "volume_dos_path")
    assert failed["stage"] == "update" and failed["hresult"] == 0x80070057 and not failed["published"]
    assert accepted["requested_fields"] == row["requested_fields"] == ("volume_nt_path",)
    assert accepted["published"]
    assert monitor._published == {fake.created[1]: (esp.VOLUME_FSCTL, ("volume_nt_path",))}
    assert fake.closed == [101]


def test_wesp_volume_unsupported_properties_publish_metadata_only(wesp_worker) -> None:
    monitor, _ = wesp_worker
    monitor.api = fake = _FakeEsp(volume_support={1: False, 2: False})
    assert monitor._subscribe(esp.VOLUME_MOUNT)
    row = monitor._subscriptions[esp.VOLUME_MOUNT]
    assert row["property_support"] == {
        "volume_nt_path": {"state": "unsupported"}, "volume_dos_path": {"state": "unsupported"},
    }
    assert row["metadata_only"] and row["requested_fields"] == ()
    assert monitor._published == {fake.created[0]: (esp.VOLUME_MOUNT, ())}
    assert len(row["attempts"]) == 1


@pytest.mark.parametrize(("method", "stage", "created", "closed"), [
    ("EspCreateRule", "create", False, []), ("EspUpdateRules", "update", True, [101]),
])
def test_wesp_rejected_rule_is_not_registered_as_receivable(wesp_worker, method, stage, created, closed) -> None:
    monitor, _ = wesp_worker
    monitor.api = fake = _FakeEsp(failures={method: 0x80070005})
    assert not monitor._subscribe(esp.BOOT_LOAD_DRIVER)
    row = monitor._subscriptions[esp.BOOT_LOAD_DRIVER]
    assert (row["state"], row["stage"], row["hresult"]) == ("failed", stage, 0x80070005)
    assert row["created"] is created and row["published"] is False
    assert not monitor._published and not monitor._rules and fake.closed == closed
    assert fake.calls.count("EspCreateRule") == 1


def test_wesp_rule_close_failure_prevents_further_field_profiles(wesp_worker) -> None:
    monitor, _ = wesp_worker
    monitor.api = fake = _FakeEsp(failures={"EspUpdateRules": 0x80070057, "EspCloseRule": 0x80004005})
    assert not monitor._subscribe(esp.BOOT_LOAD_DRIVER)
    attempt, = monitor._subscriptions[esp.BOOT_LOAD_DRIVER]["attempts"]
    assert attempt["hresult"] == 0x80070057 and attempt["cleanup_hresult"] == 0x80004005
    assert not attempt["published"] and not monitor._published
    assert len(fake.created) == len(monitor._unconfirmed_rule_refs) == 1


def test_wesp_volume_mount_decodes_nt_path_and_device_type() -> None:
    params = esp.VolumeMountParameters()
    properties = (esp.Property * 1)()
    nt, nt_buffer = _wesp_string(r"\Device\HarddiskVolume4")
    properties[0].id = esp.VOLUME_NT_PATH
    properties[0].type = 8
    properties[0].value = ctypes.addressof(nt)
    params.volume.object_info.query.count = 1
    params.volume.object_info.query.properties = ctypes.cast(
        properties, ctypes.POINTER(esp.Property))
    params.device_type = 7
    queue_id, notification, published, refs = _notification(
        esp.VOLUME_MOUNT, ("volume_nt_path",), params)

    event = esp.decode_event(notification, queue_id, published)

    assert event["path"] == r"\Device\HarddiskVolume4"
    assert event["volume_nt_path"] == event["path"]
    assert event["device_type"] == 7
    assert event["field_states"]["volume_nt_path"] == "observed"
    assert event["field_states"]["volume_dos_path"] == "not_requested"
    assert refs and nt_buffer


def test_wesp_boot_config_requests_paths_and_signer_fields() -> None:
    config, _ = esp.monitored_event_config(esp.BOOT_LOAD_DRIVER, esp.BOOT_CAPTURE_FIELDS)
    assert config.image_path.include and config.registry_path.include
    assert config.publisher.include and config.issuer.include
    assert config.image_path.format == esp.PATH_FORMAT_NT
    assert config.registry_path.format == esp.PATH_FORMAT_NT


def test_wesp_boot_field_rejection_retries_with_only_paths(wesp_worker) -> None:
    monitor, _ = wesp_worker
    monitor.api = fake = _FakeEsp(failures={"EspUpdateRules": 0x80070032})
    assert monitor._subscribe(esp.BOOT_LOAD_DRIVER)
    row = monitor._subscriptions[esp.BOOT_LOAD_DRIVER]
    rejected, accepted = row["attempts"]
    assert rejected["requested_fields"] == esp.BOOT_CAPTURE_FIELDS
    assert rejected["hresult"] == 0x80070032 and not rejected["published"]
    paths = ("path", "registry_path")
    assert accepted["requested_fields"] == row["requested_fields"] == paths
    assert accepted["published"] and row["published"] and row["reduced_fields"]
    assert monitor._published == {fake.created[1]: (esp.BOOT_LOAD_DRIVER, paths)}
    assert fake.closed == [101]


def test_wesp_volume_fsctl_decodes_hresult_and_dos_path_independently() -> None:
    params = esp.VolumeFsctlParameters()
    properties = (esp.Property * 2)()
    properties[0].id = esp.VOLUME_NT_PATH
    properties[0].type = 0
    properties[0].value = 0x80004005
    dos, dos_buffer = _wesp_string(r"\DosDevices\D:")
    properties[1].id = esp.VOLUME_DOS_PATH
    properties[1].type = 8
    properties[1].value = ctypes.addressof(dos)
    params.volume.object_info.query.count = len(properties)
    params.volume.object_info.query.properties = ctypes.cast(
        properties, ctypes.POINTER(esp.Property))
    params.control_code = 0x90000
    queue_id, notification, published, refs = _notification(
        esp.VOLUME_FSCTL, ("volume_nt_path", "volume_dos_path"), params)

    event = esp.decode_event(notification, queue_id, published)

    assert event["path"] == r"\DosDevices\D:"
    assert event["control_code"] == 0x90000
    assert event["field_errors"] == {"volume_nt_path": 0x80004005}
    assert event["field_states"]["volume_nt_path"] == "error"
    assert event["field_states"]["volume_dos_path"] == "observed"
    assert refs and dos_buffer


def test_wesp_boot_event_keeps_partial_fields_visible() -> None:
    params = esp.BootParameters()
    image, image_buffer = _wesp_string(r"\SystemRoot\System32\drivers\demo.sys")
    publisher, publisher_buffer = _wesp_string("Example Publisher")
    params.image_path.format = esp.PATH_FORMAT_NT
    params.image_path.text = image
    params.publisher = publisher
    params.image_flags = 7
    queue_id, notification, published, refs = _notification(
        esp.BOOT_LOAD_DRIVER, esp.BOOT_CAPTURE_FIELDS, params)

    event = esp.decode_event(notification, queue_id, published)

    assert event["path"] == r"\SystemRoot\System32\drivers\demo.sys"
    assert event["publisher"] == "Example Publisher"
    assert event["image_flags"] == 7
    assert "registry_path" not in event and "issuer" not in event
    assert event["field_states"]["path"] == "observed"
    assert event["field_states"]["registry_path"] == "not_provided"
    assert event["field_states"]["publisher"] == "observed"
    assert event["field_states"]["issuer"] == "not_provided"
    assert refs and image_buffer and publisher_buffer


def test_wesp_fs_3001_path_decoding_is_preserved() -> None:
    io = esp.IoOperation()
    file_info = esp.FileObjectInfo()
    properties = (esp.Property * 1)()
    path, path_buffer = _wesp_string(r"\Device\HarddiskVolume4\Temp\sample.exe")
    properties[0].id = 2
    properties[0].type = 8
    properties[0].value = ctypes.addressof(path)
    file_info.object_info.query.count = 1
    file_info.object_info.query.properties = ctypes.cast(
        properties, ctypes.POINTER(esp.Property))
    io.file_object = ctypes.addressof(file_info)
    queue_id, notification, published, refs = _notification(3001, None, io)

    event = esp.decode_event(notification, queue_id, published)

    assert event["event"] == "fs_query_file_information"
    assert event["path"] == r"\Device\HarddiskVolume4\Temp\sample.exe"
    assert refs and path_buffer


def test_wesp_received_notification_is_counted_and_completed(monkeypatch: pytest.MonkeyPatch) -> None:
    monitor = worker.ProcessCreateMonitor(
        "10000000-0000-0000-0000-000000000001", "test", "385000.12345", all_events=False)
    params = esp.BootParameters()
    image, image_buffer = _wesp_string(r"\SystemRoot\System32\drivers\demo.sys")
    params.image_path.format = esp.PATH_FORMAT_NT
    params.image_path.text = image
    queue_id, notification, published, refs = _notification(
        esp.BOOT_LOAD_DRIVER, esp.BOOT_CAPTURE_FIELDS, params)
    monitor.api = _FakeEsp()
    monitor.queue_id = queue_id
    monitor.notification = notification
    monitor._published = published
    monitor._notification_in_use = True
    emitted = []
    monkeypatch.setattr(worker, "_emit", emitted.append)

    monitor._deliver(notification)
    event = monitor._pending.get_nowait()
    monitor._consume(event)

    assert monitor._counts[esp.BOOT_LOAD_DRIVER]["received"] == 1
    fields = monitor._field_counts[esp.BOOT_LOAD_DRIVER]
    assert fields["path"]["observed"] == 1
    assert fields["registry_path"]["not_provided"] == 1
    assert fields["publisher"]["not_provided"] == fields["issuer"]["not_provided"] == 1
    assert event["path"] == r"\SystemRoot\System32\drivers\demo.sys"
    assert monitor.api.calls == ["EspCompleteEventNotification"]
    assert not monitor._notification_in_use
    assert emitted == [{"type": "event", **event}]
    assert refs and image_buffer


@pytest.mark.parametrize(("failed_calls", "armed", "deferred"), [
    ((), False, False),
    ((), True, True),
    (("EspCloseRule",), True, True),
    (("EspDisconnectEventQueue",), False, False),
    (("EspCloseEventQueue",), False, False),
    (("EspDisconnectEventQueue", "EspCloseEventQueue"), False, True),
])
def test_wesp_stop_reports_session_and_notification_cleanup_separately(
        wesp_worker, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
        failed_calls: tuple[str, ...], armed: bool, deferred: bool) -> None:
    consumer, rows = wesp_worker
    consumer.api = fake = _FakeEsp()
    consumer.connected_queue = True
    notification = esp.EventNotification()
    consumer.notification = address = ctypes.addressof(notification)
    consumer._notification_in_use = armed
    assert consumer._subscribe(esp.BOOT_LOAD_DRIVER)
    fake.failures.update(dict.fromkeys(failed_calls, 0x80004005))
    monkeypatch.setattr(consumer, "start", Mock())
    monkeypatch.setattr(worker, "ProcessCreateMonitor", Mock(return_value=consumer))
    monkeypatch.setattr(worker, "sys", SimpleNamespace(stdout=StringIO()))
    monkeypatch.setattr(worker, "signal", SimpleNamespace(SIGINT=2, SIGTERM=15, signal=Mock()))

    result = worker.main(["--client-guid", _CLIENT_ID])

    clean = not failed_calls
    assert result == (0 if clean else 1)
    states = [row["state"] for row in rows if row["type"] == "status"]
    assert states == (["stopped"] if clean else [])
    assert fake.calls[-5:] == ["EspUpdateRules", "EspDisconnectEventQueue", "EspCloseRule",
                              "EspCloseEventQueue", "EspDisconnectClient"]
    if deferred:
        fake.free_notification.assert_not_called()
    else:
        assert fake.free_notification.call_count == 1
        freed, = fake.free_notification.call_args.args
        assert freed.value == address
    errors = [row for row in rows if row["type"] == "error"]
    assert [(row["stage"], row["hresult"]) for row in errors] == [("cleanup", 0x80004005)] * len(failed_calls)
    assert all(method in row["error"] for method, row in zip(failed_calls, errors))

    monitor = controller.WespMonitor(RuleSet(None, tmp_path, tmp_path))
    monkeypatch.setattr(controller, "probe", lambda _: {"installed": True})
    monkeypatch.setattr(controller, "is_admin", lambda: True)
    spawn = Mock(side_effect=AssertionError("unconfirmed worker must not restart"))
    monkeypatch.setattr(controller.subprocess, "Popen", spawn)
    process = SimpleNamespace(stdout=StringIO("".join(json.dumps(row) + "\n" for row in rows)),
                              stdin=StringIO(), wait=Mock(return_value=result), poll=Mock(return_value=result))
    monitor._process = process
    monitor._read_loop(process)

    status = monitor.status()
    assert status["state"] == ("stopped" if clean else "error") and not status["running"]
    subscription, = status["subscriptions"]
    assert subscription["event_type"] == esp.BOOT_LOAD_DRIVER and subscription["published"]
    assert status["metrics"]["counts"] == {} and status["metrics"]["fields"] == {}
    assert status["metrics"]["notification_release_deferred"] is deferred
    assert status["events"] == 0
    stopped = monitor.stop()
    assert stopped["ok"] is clean
    if clean:
        assert monitor._process is None and stopped["state"] == "stopped"
    else:
        assert monitor._process is process
        restarted = monitor.start()
        assert restarted == stopped == {"ok": False, "state": "error", "error": errors[-1]["error"]}
        spawn.assert_not_called()
