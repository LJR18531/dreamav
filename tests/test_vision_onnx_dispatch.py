"""视觉分支加载分派：.onnx 路径不能再走 torch.load。"""

from __future__ import annotations

import dreamav.vision as vision
import dreamav.vision.bitremal as bitremal
import dreamav.vision.onnx_detector as onnx_detector


def test_onnx_path_uses_onnx_backend(monkeypatch):
    sentinel = object()

    def fake_onnx(*args, **kwargs):
        return sentinel

    def forbidden_torch(*args, **kwargs):
        raise AssertionError("onnx 路径不应走 torch 加载")

    monkeypatch.setattr(onnx_detector, "load_detector", fake_onnx)
    monkeypatch.setattr(bitremal, "load_detector", forbidden_torch)

    assert vision.load_detector("model.onnx") is sentinel


def test_explicit_onnx_path_uses_onnx_backend(monkeypatch):
    sentinel = object()

    def fake_onnx(*args, **kwargs):
        return sentinel

    def forbidden_torch(*args, **kwargs):
        raise AssertionError("显式 onnx_path 不应走 torch 加载")

    monkeypatch.setattr(onnx_detector, "load_detector", fake_onnx)
    monkeypatch.setattr(bitremal, "load_detector", forbidden_torch)

    assert vision.load_detector("model.pt", onnx_path="model.onnx") is sentinel
