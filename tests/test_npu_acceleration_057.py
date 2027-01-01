"""0.57.0 NPU 推理加速：运行时准备、Provider 选择、回退与真实硬件自检。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dreamav.models import acceleration as acc


@pytest.fixture(autouse=True)
def _clean_runtime(monkeypatch, request):
    acc.reset_runtime_preference()
    monkeypatch.delenv("DREAMAV_NPU_ACCEL", raising=False)
    monkeypatch.delenv("DREAMAV_OPENVINO_LIBS", raising=False)
    if "live" not in request.node.name:
        monkeypatch.setattr(acc, "prepare_openvino_runtime",
                            lambda: {"prepared": True, "openvino_libs": "fake/ov",
                                     "error": "", "openvino_dll": True})
    else:
        acc._RUNTIME_STATE.update(prepared=False, openvino_libs="", error="",
                                  openvino_dll=False)
    yield
    acc.reset_runtime_preference()


def test_preference_persists_and_can_be_read_by_new_process(tmp_path, monkeypatch):
    import dreamav.config as config

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    manager = acc.AccelerationManager(tmp_path / "guard" / "acceleration.json")
    status = manager.configure({"preference": "npu"})
    assert status["preference"] == "npu"
    saved = json.loads((tmp_path / "guard" / "acceleration.json").read_text(encoding="utf-8"))
    assert saved["preference"] == "npu"
    acc.reset_runtime_preference()
    assert acc._runtime_preference() == "npu"
    assert acc.AccelerationManager(tmp_path / "guard" / "acceleration.json")._config["preference"] == "npu"
    assert manager.configure({"preference": "bad"})["ok"] is False


def test_openvino_provider_uses_npu_device_options():
    class FakeOrt:
        @staticmethod
        def get_available_providers():
            return ["OpenVINOExecutionProvider", "CPUExecutionProvider"]

    acc.set_runtime_preference("auto")
    entries = acc._select_provider_entries(FakeOrt)
    assert entries[0] == ("OpenVINOExecutionProvider", {"device_type": "NPU"})
    assert entries[-1] == acc.CPU_PROVIDER
    assert acc.select_provider_list(FakeOrt) == ["OpenVINOExecutionProvider", "CPUExecutionProvider"]
    assert acc.select_provider_list(FakeOrt, preference="cpu") == ["CPUExecutionProvider"]


def test_create_session_falls_back_to_cpu_when_npu_init_fails():
    class FakeSession:
        def __init__(self, providers):
            self._providers = providers

        def get_providers(self):
            return list(self._providers)

    class FakeOrt:
        calls = []

        @staticmethod
        def get_available_providers():
            return ["OpenVINOExecutionProvider", "CPUExecutionProvider"]

        @classmethod
        def InferenceSession(cls, path, sess_options=None, providers=None):
            cls.calls.append(providers)
            if any(isinstance(p, tuple) for p in (providers or [])):
                raise RuntimeError("NPU init failed")
            return FakeSession(["CPUExecutionProvider"])

    before = acc.session_stats()
    acc.set_runtime_preference("npu")
    session, providers = acc.create_session(FakeOrt, "model.onnx", object())
    after = acc.session_stats()
    assert providers == ["CPUExecutionProvider"]
    assert session.get_providers() == ["CPUExecutionProvider"]
    assert len(FakeOrt.calls) == 2
    assert after["fallbacks"] == before["fallbacks"] + 1
    assert "NPU init failed" in after["last_fallback"]


def test_npu_session_limits_cpu_threads_and_restores_on_fallback():
    class Opts:
        intra_op_num_threads = 8
        inter_op_num_threads = 4

    seen: list[tuple[int, int]] = []

    class FakeSession:
        def get_providers(self):
            return ["CPUExecutionProvider"]

    class FakeOrt:
        @staticmethod
        def get_available_providers():
            return ["OpenVINOExecutionProvider", "CPUExecutionProvider"]

        @classmethod
        def InferenceSession(cls, path, sess_options=None, providers=None):
            seen.append((sess_options.intra_op_num_threads, sess_options.inter_op_num_threads))
            if any(isinstance(p, tuple) for p in (providers or [])):
                raise RuntimeError("no npu")
            return FakeSession()

    acc.set_runtime_preference("npu")
    options = Opts()
    _session, providers = acc.create_session(FakeOrt, "model.onnx", options)
    assert providers == ["CPUExecutionProvider"]
    # 首次 NPU 尝试线程数被限制为 1；失败回退 CPU 前恢复调用方原始线程配置。
    assert seen == [(1, 1), (8, 4)]
    assert (options.intra_op_num_threads, options.inter_op_num_threads) == (8, 4)


def test_create_session_records_actual_accelerated_provider():
    class FakeSession:
        def get_providers(self):
            return ["OpenVINOExecutionProvider", "CPUExecutionProvider"]

    class FakeOrt:
        @staticmethod
        def get_available_providers():
            return ["OpenVINOExecutionProvider", "CPUExecutionProvider"]

        @staticmethod
        def InferenceSession(path, sess_options=None, providers=None):
            assert providers[0] == ("OpenVINOExecutionProvider", {"device_type": "NPU"})
            return FakeSession()

    before = acc.session_stats()
    acc.set_runtime_preference("auto")
    _session, providers = acc.create_session(FakeOrt, "model.onnx", object())
    after = acc.session_stats()
    assert providers == ["OpenVINOExecutionProvider", "CPUExecutionProvider"]
    assert after["accelerated"] == before["accelerated"] + 1
    assert after["by_provider"].get("OpenVINOExecutionProvider", 0) >= 1
    assert acc.session_provider_label(providers) == "OpenVINO NPU"


def test_openvino_locator_prefers_explicit_env_dir(tmp_path, monkeypatch):
    dll = tmp_path / "openvino.dll"
    dll.write_bytes(b"not-a-real-dll")
    monkeypatch.setenv("DREAMAV_OPENVINO_LIBS", str(tmp_path))
    candidates = acc._candidate_openvino_libs()
    assert candidates[0] == tmp_path.resolve()


def test_injected_probe_never_claims_npu_ready():
    manager = acc.AccelerationManager(
        provider_probe=lambda: ["CPUExecutionProvider"],
        hardware_probe_fn=lambda: {"available": True, "devices": [{"name": "Intel(R) AI Boost"}]},
    )
    status = manager.status()
    assert status["hardware_available"] is True
    assert status["npu_available"] is False
    assert status["npu_ready"] is False
    assert status["mode"] == "cpu"
    assert status["selftest"]["skipped"] is True


def test_selftest_action_in_advanced_center_is_wired():
    source = (Path(__file__).resolve().parents[1] / "dreamav" / "guard"
              / "advanced_defense.py").read_text(encoding="utf-8")
    assert 'if act == "selftest":' in source
    assert "self.acceleration.selftest(force=True)" in source


@pytest.mark.skipif(acc.os.name != "nt", reason="Windows NPU 硬件真实验收")
def test_live_npu_selftest_if_hardware_and_runtime_present(tmp_path):
    manager = acc.AccelerationManager(tmp_path / "acceleration.json")
    status = manager.status()
    if not status.get("hardware_available"):
        pytest.skip("本机未检测到 NPU 硬件")
    if "OpenVINOExecutionProvider" not in (status.get("available_providers") or []):
        pytest.skip("当前环境未安装 onnxruntime-openvino")
    assert status["npu_ready"] is True, status.get("npu_error")
    assert status["npu_device"]
    assert status["selftest"]["ok"] is True
    assert status["selftest"]["init_ms"] >= 0
    assert status["mode"] == "npu"
    assert status["providers"][0] == "OpenVINOExecutionProvider"

    cpu_status = manager.configure({"preference": "cpu"})
    assert cpu_status["mode"] == "cpu"
    assert cpu_status["npu_ready"] is True  # 偏好 CPU 时仍如实报告 NPU 就绪
    acc.reset_runtime_preference()


def test_live_malconv_uses_npu_when_ready():
    root = Path(__file__).resolve().parents[1]
    model = root / "data" / "models" / "malconv.onnx"
    meta = root / "data" / "models" / "malconv.onnx.meta.json"
    if not model.is_file() or not meta.is_file():
        pytest.skip("缺少 MalConv ONNX 模型")
    acc.reset_runtime_preference()
    acc.set_runtime_preference("auto")
    try:
        from dreamav.models.cnn import MalConvOnnx

        cnn = MalConvOnnx.load(model, meta)
        sample = (root / "tests" / "fixtures" / "hello.exe")
        data = sample.read_bytes() if sample.is_file() else b"MZ" + b"\x00" * 512
        score = cnn.predict_bytes(data)
        assert 0.0 <= score <= 1.0
        status = acc.AccelerationManager().status()
        if status.get("npu_ready"):
            assert "OpenVINOExecutionProvider" in cnn.providers
        else:
            assert cnn.providers == ["CPUExecutionProvider"]
    finally:
        acc.reset_runtime_preference()