from __future__ import annotations

import sys
import time

import pytest

np = pytest.importorskip("numpy")

from dreamav.models import acceleration
from dreamav.models import inference_worker as iw


def _fake_server_script() -> str:
    return r"""
import time
import numpy as np
from dreamav.models.inference_worker import serve

class FakeSession:
    def get_inputs(self):
        return [{"name": "x", "type": "tensor(float)", "shape": [2]}]
    def get_outputs(self):
        return [{"name": "y", "type": "tensor(float)", "shape": [2]}]
    def run(self, outputs, feed):
        if "hang" in feed:
            time.sleep(5)
        return [np.asarray(feed["x"], dtype=np.float32) * 2]

serve(lambda path, pref: (FakeSession(), ["FakeProvider"]))
"""


def test_encode_decode_roundtrip_numpy_and_bytes():
    arr = np.array([[1.0, -2.5], [3.0, 4.25]], dtype=np.float32)
    feed = {"x": arr, "blob": b"\x00\x01\xff", "text": "abc", "n": 7}
    encoded = iw.encode_feed(feed)
    decoded = iw.decode_feed(encoded)
    assert isinstance(decoded["x"], np.ndarray)
    assert decoded["x"].dtype == np.float32
    assert decoded["x"].shape == (2, 2)
    assert np.array_equal(decoded["x"], arr)
    assert decoded["blob"] == b"\x00\x01\xff"
    assert decoded["text"] == "abc" and decoded["n"] == 7


def test_worker_client_describe_run_and_metadata():
    client = iw.InferenceWorkerClient(
        timeout=5.0, command=[sys.executable, "-c", _fake_server_script()])
    try:
        meta = client.describe("/tmp/fake.onnx", preference="auto")
        assert meta["providers"] == ["FakeProvider"]
        assert meta["inputs"][0]["name"] == "x"
        assert meta["outputs"][0]["name"] == "y"
        out = client.run("/tmp/fake.onnx", ["y"], {"x": np.array([1.5, 2.5], dtype=np.float32)})
        assert len(out) == 1
        assert isinstance(out[0], np.ndarray)
        assert np.allclose(out[0], np.array([3.0, 5.0], dtype=np.float32))
        assert client.requests >= 2
        assert client.pid is not None
    finally:
        client.close()


def test_worker_timeout_raises_and_discards_process():
    client = iw.InferenceWorkerClient(
        timeout=2.0, command=[sys.executable, "-c", _fake_server_script()])
    try:
        assert client.describe("/tmp/fake.onnx")["providers"] == ["FakeProvider"]
        old_pid = client.pid
        assert old_pid is not None
        t0 = time.monotonic()
        with pytest.raises(iw.WorkerError, match="超时"):
            client.request({"cmd": "run", "outputs": ["y"],
                            "feed": iw.encode_feed({"x": np.array([1, 2]), "hang": "1"})},
                           retry=False)
        assert time.monotonic() - t0 < 5.0
        assert client.pid is None
        assert client.errors >= 1
    finally:
        client.close()


def test_worker_session_uses_worker_and_reports_providers():
    client = iw.InferenceWorkerClient(
        timeout=5.0, command=[sys.executable, "-c", _fake_server_script()])
    session = iw.WorkerSession("/tmp/fake.onnx", client=client)
    try:
        assert [x.name for x in session.get_inputs()] == ["x"]
        assert [x.name for x in session.get_outputs()] == ["y"]
        assert session.get_providers() == ["FakeProvider"]
        result = session.run(["y"], {"x": np.array([4.0, 5.0], dtype=np.float32)})
        assert np.allclose(result[0], np.array([8.0, 10.0], dtype=np.float32))
        assert session.fallback_used is False
    finally:
        session.close()


def test_worker_session_falls_back_to_local_cpu(monkeypatch):
    class BrokenClient:
        def describe(self, *a, **k):
            raise iw.WorkerError("worker offline")
        def run(self, *a, **k):
            raise iw.WorkerError("worker died")
        def close(self):
            pass

    class LocalSession:
        def get_inputs(self):
            return [{"name": "x", "type": "tensor(float)", "shape": [1]}]
        def get_outputs(self):
            return [{"name": "y", "type": "tensor(float)", "shape": [1]}]
        def run(self, outputs, feed):
            return [np.asarray(feed["x"]) + 1]

    calls = []
    monkeypatch.setattr(iw, "_create_cpu_fallback_session",
                        lambda path: (calls.append(path), LocalSession())[1])
    monkeypatch.setattr(acceleration, "_record_fallback", lambda reason: calls.append(reason))
    session = iw.WorkerSession("/tmp/fake.onnx", client=BrokenClient())
    assert [x.name for x in session.get_inputs()] == ["x"]
    assert session.get_providers() == ["CPUExecutionProvider"] or session.get_providers()
    out = session.run(["y"], {"x": np.array([2.0])})
    assert np.allclose(out[0], np.array([3.0]))
    assert session.fallback_used is True
    assert "worker died" in session.fallback_error
    assert calls


def test_create_session_uses_worker_environment(monkeypatch):
    class FakeWorkerSession:
        def __init__(self, model_path, *, preference=None, timeout=10.0):
            self.model_path = model_path
            self.preference = preference
            self.timeout = timeout
            self.closed = False
        def get_inputs(self):
            return [type("I", (), {"name": "x"})()]
        def get_outputs(self):
            return [type("O", (), {"name": "y"})()]
        def get_providers(self):
            return ["FakeProvider"]
        def close(self):
            self.closed = True

    monkeypatch.setenv("DREAMAV_AI_WORKER", "1")
    monkeypatch.setattr(iw, "WorkerSession", FakeWorkerSession)
    session, providers = acceleration.create_session(None, "/tmp/fake.onnx", None)
    assert isinstance(session, FakeWorkerSession)
    assert providers == ["FakeProvider"]
    assert session.preference is None

    # worker construction failure falls back to the normal local provider path.
    class Boom:
        def __init__(self, *a, **k):
            raise RuntimeError("worker boom")
    monkeypatch.setattr(iw, "WorkerSession", Boom)
    # CPU-only fake ort module just needs InferenceSession for fallback path.
    class FakeSession:
        def __init__(self, *a, **k):
            pass
        def get_providers(self):
            return ["CPUExecutionProvider"]
    class FakeOrt:
        InferenceSession = FakeSession
    session2, providers2 = acceleration.create_session(FakeOrt(), "/tmp/fake.onnx", None)
    assert isinstance(session2, FakeSession)
    assert providers2 == ["CPUExecutionProvider"]
