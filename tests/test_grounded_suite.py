"""第四批“真实落地”能力回归：TLS 解密代理、高启发管线、内核回调桥、
NPU 真实硬件探测、Rust 参考 OEM 引擎、Windows 原生 Toast 与通知中心接线。
"""
from __future__ import annotations

import datetime as dt
import http.client
import http.server
import ipaddress
import json
import os
import ssl
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from dreamav.config import load_config
from dreamav.guard.advanced_defense import AdvancedDefenseCenter
from dreamav.guard.experience import ExperienceCenter
from dreamav.guard.kernel_bridge import KernelTelemetryBridge
from dreamav.guard.network_privacy import (
    EncryptedTrafficGuard,
    HighHeuristicPolicy,
    OemEngineManager,
    TrafficContentInspector,
    WebContentGuard,
)
from dreamav.guard.windows_toast import find_webhost, notify, send, send_async, status as toast_status
from dreamav.models.acceleration import AccelerationManager
from dreamav.network.tls_proxy import TlsInspectionProxy
from dreamav.scan.engine import ScanEngine


# ------------------------------------------------------------------ 工具
def _wait(predicate, timeout: float = 10.0, interval: float = 0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


def _self_signed_upstream(tmp_path: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                       critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "upstream.crt"
    key_path = tmp_path / "upstream.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


class _UpstreamHandler(http.server.BaseHTTPRequestHandler):
    seen: list[tuple[str, str]] = []

    def log_message(self, fmt, *args):  # noqa: A003 - 静默测试上游日志
        return

    def do_GET(self):  # noqa: N802
        self.seen.append(("GET", self.path))
        if self.path == "/safe":
            body = b"safe response"
        elif self.path == "/evil":
            body = ("powershell.exe -enc SQBFAFgA; card 4111111111111111; "
                    "password=Sup3rSecret").encode("utf-8")
        else:
            body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        self.seen.append(("POST", self.path))
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        body = b"posted"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _proxy_request(proxy_port: int, upstream_port: int, cafile: str, *,
                   method: str, path: str, body: bytes | None = None,
                   headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    ctx = ssl.create_default_context(cafile=cafile)
    conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, context=ctx, timeout=15)
    conn.set_tunnel("127.0.0.1", upstream_port)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


# ------------------------------------------------------------------ 真实 TLS 解密代理
@pytest.mark.skipif(os.name != "nt", reason="本地回环 TLS 代理端到端验证在 Windows 测试环境运行")
def test_tls_inspection_proxy_real_https_end_to_end(tmp_path: Path) -> None:
    cert_path, key_path = _self_signed_upstream(tmp_path)
    _UpstreamHandler.seen = []
    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    upstream_port = upstream.server_address[1]
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(cert_path), str(key_path))
    upstream.socket = server_ctx.wrap_socket(upstream.socket, server_side=True)
    upstream_thread = threading.Thread(target=upstream.serve_forever,
                                       kwargs={"poll_interval": 0.05}, daemon=True)
    upstream_thread.start()

    traffic = TrafficContentInspector()
    encrypted = EncryptedTrafficGuard(tmp_path / "encrypted.json")
    web = WebContentGuard(tmp_path / "web.json")
    events: list[dict] = []
    proxy = TlsInspectionProxy(tmp_path / "proxy", traffic=traffic, encrypted=encrypted,
                               web=web, event_callback=events.append)
    try:
        assert proxy.configure({"host": "127.0.0.1", "port": 0, "block_mode": True,
                                "verify_upstream": False})["ok"] is True
        started = proxy.start()
        assert started["ok"] is True and started["running"] is True
        proxy_port = int(started["port"])
        cafile = str(proxy.ca_cert_path)
        assert proxy.ca_info()["ok"] is True

        status_code, body = _proxy_request(
            proxy_port, upstream_port, cafile, method="GET", path="/safe")
        assert status_code == 200 and body == b"safe response"

        # 响应侧命中 powershell + 银行卡 + 凭据 -> 403 且不外泄响应正文。
        status_code, body = _proxy_request(
            proxy_port, upstream_port, cafile, method="GET", path="/evil")
        assert status_code == 403
        assert b"4111111111111111" not in body

        # 请求侧携带 Cookie + 密码 -> 在转发上游之前被 403 拦截。
        status_code, _ = _proxy_request(
            proxy_port, upstream_port, cafile, method="POST", path="/collect",
            body=b"password=Sup3rSecret&card=4111111111111111",
            headers={"Cookie": "session=abc123", "Content-Type": "application/x-www-form-urlencoded"})
        assert status_code == 403
        assert ("POST", "/collect") not in _UpstreamHandler.seen

        st = proxy.status()
        stats = st["stats"]
        assert stats["tls_intercepted"] >= 3
        assert stats["blocked"] >= 2
        assert stats["errors"] == 0
        assert any(e.get("action") == "tls_blocked" and e.get("source") == "tls_inspection_proxy"
                   for e in events)
        traffic_status = traffic.status() if hasattr(traffic, "status") else {}
        json.dumps(traffic_status, ensure_ascii=False, default=str)
        assert isinstance(encrypted.status(), dict)
    finally:
        proxy.stop()
        upstream.shutdown()
        upstream.server_close()


# ------------------------------------------------------------------ 高启发真实接入扫描管线
def test_high_heuristic_scope_in_scan_pipeline(tmp_path: Path) -> None:
    policy = HighHeuristicPolicy(tmp_path / "hh.json")
    engine = ScanEngine(
        load_config(), use_tree=False, use_cnn=False, use_yara=False, use_hashes=False,
        use_packers=False, use_enzyme=False, use_vision=False, use_cobra=False,
        heuristic_scope=policy,
    )
    data = b"MZ" + b"\x00" * 300
    baseline = engine.scan_bytes(data, label="probe.exe")
    assert baseline.factors.get("high_heuristic") is None
    assert baseline.cached is False

    # 默认关闭：即使传入来源也不强制高启发、不写事件（换一份哈希不同、未缓存的字节）。
    off_data = b"MZ" + b"\x01" * 300
    off = engine.scan_bytes(off_data, label="probe_off.exe", source="usb")
    assert off.cached is False
    assert (off.factors.get("high_heuristic") or {}).get("apply") is False
    assert (off.factors.get("high_heuristic") or {}).get("source") == "usb"

    assert policy.configure({"usb": True})["ok"] is True
    # baseline 的默认扫描已被缓存；开启 usb 高启发后必须绕过缓存重新做全量扫描。
    first = engine.scan_bytes(data, label="probe.exe", source="usb")
    meta = first.factors.get("high_heuristic") or {}
    assert meta.get("source") == "usb" and meta.get("apply") is True
    assert meta.get("action") == "heuristic_scan" and meta.get("record_only") is False
    assert first.cached is False
    # 高启发结果不写入判定缓存：再次扫描仍不会命中缓存。
    second = engine.scan_bytes(data, label="probe.exe", source="usb")
    assert second.cached is False
    events = policy.status()["events"]
    assert len([e for e in events if e.get("source") == "usb"]) >= 2

    # 压缩包命中恶意时策略层给出 record_only 决策（Guard 不自动隔离）。
    assert policy.configure({"download": True})["ok"] is True
    archive = policy.decide("download", "payload.zip", archive=True, archive_malicious=True)
    assert archive["ok"] and archive["apply"] is True
    assert archive["record_only"] is True and archive["action"] == "record_only"


# ------------------------------------------------------------------ 内核回调桥（伪客户端单元）
class _FakeKernelClient:
    def __init__(self, events: list[dict]) -> None:
        self._events = events
        self.closed = False

    def version(self) -> dict:
        return {"protocol_version": 1, "driver_version": 0x1100,
                "driver_version_text": "0.17.0", "process_command_line": True}

    def drain_process_events(self, limit: int = 128) -> list[dict]:
        rows, self._events = self._events[:limit], self._events[limit:]
        return rows

    def close(self) -> None:
        self.closed = True


def test_kernel_telemetry_bridge_process_installer_and_blocked(tmp_path: Path) -> None:
    center = AdvancedDefenseCenter(tmp_path / "guard")
    emitted: list[dict] = []
    bridge = KernelTelemetryBridge(center, clock=lambda: 1000.0)
    bridge.set_event_callback(emitted.append)
    events = [
        {"process_id": 4100, "parent_process_id": 100, "exited": False,
         "action": "observed", "process_path": r"C:\Temp\setup_probe_setup.exe",
         "command_line": "setup_probe_setup.exe /S"},
        {"process_id": 4101, "parent_process_id": 4100, "exited": False,
         "action": "observed", "process_path": r"C:\Temp\child_payload.exe",
         "command_line": "child_payload.exe --spawn"},
        {"process_id": 4200, "parent_process_id": 100, "exited": False,
         "action": "blocked", "process_path": r"C:\Temp\blocked_probe.exe",
         "command_line": "blocked_probe.exe /c exit 0"},
        {"process_id": 4200, "parent_process_id": 100, "exited": True,
         "action": "observed", "process_path": r"C:\Temp\blocked_probe.exe",
         "command_line": ""},
    ]
    client = _FakeKernelClient(list(events))
    summary = bridge.poll_once(client, limit=128)
    assert summary["ok"] is True
    assert summary["process_events"] == 4
    assert summary["driver_version_text"] == "0.17.0"
    assert summary["command_line_supported"] is True
    assert bridge.status()["attached"] is True
    stats = bridge.status()["stats"]
    assert stats["process_events"] == 4
    assert stats["process_created"] == 3 and stats["process_exited"] == 1
    assert stats["process_blocked"] == 1
    assert stats["installer_events"] >= 1
    assert any(e["action"] == "kernel_blocked" and e["path"].lower().endswith("blocked_probe.exe")
               for e in emitted)
    assert any(e["kind"] == "install" for e in emitted)
    # 安装动作拓扑记录到安装防护状态中。
    assert center.install.status().get("ok") is not False

    # 真实驱动 0.16 或不可用时：明确 ok=False，不伪造事件。
    class _OldClient:
        def version(self):
            return {"driver_version": 0x1000, "driver_version_text": "0.16.0",
                    "process_command_line": False}

        def drain_process_events(self, limit=128):
            raise RuntimeError("unsupported")

    bad = bridge.poll_once(_OldClient())
    assert bad["ok"] is False and "error" in bad
    assert bridge.status()["attached"] is False


def test_kernel_bridge_normalize_paths_and_image_event(tmp_path: Path) -> None:
    center = AdvancedDefenseCenter(tmp_path / "guard")
    emitted: list[dict] = []
    bridge = KernelTelemetryBridge(center, clock=lambda: 2000.0)
    bridge.set_event_callback(emitted.append)
    assert bridge.normalize_path("\\??\\C:\\Windows\\System32\\drivers\\demo.sys").lower() == \
        r"c:\windows\system32\drivers\demo.sys"
    assert bridge.normalize_path("\\SystemRoot\\System32\\drivers\\demo.sys").lower() == \
        r"c:\windows\system32\drivers\demo.sys"
    client = _FakeKernelClient([])
    summary = bridge.poll_once(client, images=[
        {"image_path": "\\SystemRoot\\System32\\drivers\\dreamav_probe_demo.sys", "time": "t1"},
        {"image_path": "C:\\Windows\\System32\\ntdll.dll", "time": "t2"},
    ])
    assert summary["ok"] is True
    assert bridge.status()["stats"]["driver_images_seen"] == 1


# ------------------------------------------------------------------ NPU 真实硬件探测（注入）+ OEM 参考引擎
def test_acceleration_hardware_probe_injection_and_npu_truth(tmp_path: Path) -> None:
    calls = {"n": 0}

    def probe():
        calls["n"] += 1
        return {"available": True, "devices": [
            {"name": "Test NPU 990", "manufacturer": "TestVendor",
             "pnp_class": "ComputeAccelerator", "status": "OK", "device_id": "PCI\\VEN_0000"}
        ], "method": "injected"}

    acc = AccelerationManager(tmp_path / "accel.json",
                              provider_probe=lambda: ["CPUExecutionProvider"],
                              hardware_probe_fn=probe)
    st = acc.status()
    assert st["hardware_available"] is True
    assert st["hardware"]["devices"][0]["name"] == "Test NPU 990"
    # ORT 只有 CPU Provider：不能把“硬件存在”虚报为“NPU 已加速”。
    assert st["npu_available"] is False
    assert st["providers"] == ["CPUExecutionProvider"]
    assert calls["n"] == 1
    acc.status()
    assert calls["n"] == 1  # 30 秒缓存生效
    acc.hardware_probe(force=True)
    assert calls["n"] == 2

    # 无硬件的机器：明确 available=False，不抛异常。
    empty = AccelerationManager(tmp_path / "accel2.json",
                                provider_probe=lambda: [],
                                hardware_probe_fn=lambda: {"available": False, "devices": []})
    st2 = empty.status()
    assert st2["hardware_available"] is False and st2["npu_available"] is False


def test_real_windows_pnp_hardware_probe_shape() -> None:
    if os.name != "nt":
        pytest.skip("仅 Windows")
    acc = AccelerationManager(provider_probe=lambda: ["CPUExecutionProvider"])
    hw = acc.hardware_probe(force=True)
    assert hw["probed"] is True
    assert hw["method"] == "Win32_PnPEntity"
    assert isinstance(hw["devices"], list)
    for row in hw["devices"]:
        assert {"name", "manufacturer", "pnp_class", "status", "device_id"} <= set(row)
        assert "input device" not in row["name"].casefold()


def test_oem_reference_rust_engine_real_scan(tmp_path: Path) -> None:
    oem = OemEngineManager(tmp_path / "oem.json")
    assert oem.status()["reference"]["available"] is True
    installed = oem.install_reference("slot1")
    assert installed["ok"] is True and installed["reference"] is True
    assert oem.status()["slots"][0]["installed"] is True

    clean = tmp_path / "clean.txt"
    clean.write_text("DreamAV OEM reference clean file", encoding="utf-8")
    clean_res = oem.scan("slot1", str(clean))
    assert clean_res["ok"] is True and clean_res["verdict"] == "clean"
    assert clean_res["engine"] == "dreamav-oem-reference"
    assert clean_res["protocol_version"] == 1 and len(clean_res["sha256"]) == 64

    eicar = tmp_path / "eicar.com"
    eicar.write_bytes(
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    bad_res = oem.scan("slot1", str(eicar))
    assert bad_res["ok"] is True and bad_res["verdict"] == "malicious"
    assert bad_res["returncode"] == 2 and float(bad_res["score"]) >= 50


# ------------------------------------------------------------------ Windows 原生 Toast
def test_native_toast_helper_command_and_failure_handling(tmp_path: Path) -> None:
    fake_host = tmp_path / "DreamAV.WebHost.exe"
    fake_host.write_bytes(b"MZ")
    captured: list[list[str]] = []

    def runner_ok(cmd, **kwargs):
        captured.append(list(cmd))
        return SimpleNamespace(returncode=0, stderr=b"")

    title = "标题\x00\n" + "长" * 200
    result = send(title, "正文\r\n内容", host=fake_host, runner=runner_ok)
    assert result["ok"] is True
    assert captured and captured[0][0] == str(fake_host)
    assert captured[0][1] == "--toast"
    assert "\x00" not in captured[0][2] and len(captured[0][2]) <= 120
    assert "\r" not in captured[0][3] and len(captured[0][3]) <= 500

    def runner_fail(cmd, **kwargs):
        return SimpleNamespace(returncode=2, stderr=b"boom")

    failed = send("t", "b", host=fake_host, runner=runner_fail)
    assert failed["ok"] is False and "退出码 2" in failed["error"]
    missing = send("t", "b", host=tmp_path / "missing.exe", runner=runner_ok)
    assert missing["ok"] is False
    unsupported = send("t", "b", host=fake_host, runner=runner_ok, timeout=0.01)
    assert unsupported["ok"] is True  # 参数清洗后 runner 忽略 timeout 即可

    # 通知中心：只有显式注入桌面通知器才发送；被抑制/折叠不重复弹 Toast。
    exp = ExperienceCenter(tmp_path / "exp.json")
    notified: list[tuple[str, str, str]] = []
    exp.set_desktop_notifier(lambda t, b, s: notified.append((t, b, s)))
    first = exp.push_notification("普通提示", "正文", severity="info", group_key="g1")
    assert first["notify"] is True and len(notified) == 1
    second = exp.push_notification("普通提示", "正文2", severity="info", group_key="g1")
    assert second["collapsed"] is True and len(notified) == 1
    # update 分类默认抑制，不触发桌面通知。
    suppressed = exp.push_notification("更新提示", "命中", severity="info", group_key="g2",
                                       category="update")
    assert suppressed["notify"] is False and len(notified) == 1


def test_native_toast_host_and_source_integration() -> None:
    repo = Path(__file__).resolve().parents[1]
    csproj = (repo / "csharp" / "src" / "DreamAV.WebHost" / "DreamAV.WebHost.csproj").read_text(encoding="utf-8")
    native = (repo / "csharp" / "src" / "DreamAV.WebHost" / "NativeToast.cs").read_text(encoding="utf-8")
    program = (repo / "csharp" / "src" / "DreamAV.WebHost" / "Program.cs").read_text(encoding="utf-8")
    alerts = (repo / "csharp" / "src" / "DreamAV.WebHost" / "Alerts.cs").read_text(encoding="utf-8")
    assert "net11.0-windows10.0.19041.0" in csproj
    assert "Windows.UI.Notifications" in native and "DreamAV.Desktop" in native
    assert "ToastNotificationManager" in native and "RegisterShortcut" in native
    assert '"--toast"' in program or "--toast" in program
    assert "NativeToast.Show" in alerts
    if os.name == "nt":
        st = toast_status()
        assert st["supported"] is True and st["mode"] == "windows-native-toast"
        host = find_webhost()
        if host is not None:
            assert host.name == "DreamAV.WebHost.exe"


def test_native_toast_async_returns_thread_without_raising(monkeypatch) -> None:
    import dreamav.guard.windows_toast as wt

    monkeypatch.setattr(wt, "send", lambda title, body="": {"ok": False, "error": "stub"})
    results: list[dict] = []
    thread = send_async("后台标题", "后台正文", callback=results.append)
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert results and results[0]["ok"] is False

    called: list[tuple] = []
    monkeypatch.setattr(wt, "send_async", lambda t, b="", **kw: called.append((t, b, kw)))
    notify("标题", "正文", "high")
    assert called and called[0][0] == "标题" and "HIGH" in called[0][1]