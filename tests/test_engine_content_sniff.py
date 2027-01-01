"""内容嗅探 / 改名绕过防护的回归测试。

背景：2026-11-21 的误报修复一度按**扩展名**跳过 CNN（.etl/.docx/.py 等），
这等于告诉攻击者「改个后缀就能绕过」。这里把不变量固定下来：
判定只看内容/结构，不看文件名。
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav.config import Config
from dreamav.scan.engine import (
    ScanEngine,
    _looks_non_modelable,
    _pe_has_executable_section,
)

NOTEPAD = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "notepad.exe"


@pytest.fixture(scope="module")
def engine():
    # config.json 现含 engines.enabled（优先级高于旧 use_* 布尔参数），
    # 这里显式只选 tree+cnn，等价于测试原本的 use_cnn=True/use_hashes=False 意图。
    return ScanEngine(Config(), engines=["tree", "cnn"], use_yara=False,
                      use_packers=False, use_enzyme=False)


class TestContentSniff:
    def test_magic_and_text_are_non_modelable(self):
        assert _looks_non_modelable(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
        assert _looks_non_modelable(b"PK\x03\x04" + b"\x00" * 32)
        assert _looks_non_modelable(b"hello world\n" * 100)
        assert not _looks_non_modelable(os.urandom(2048))

    def test_resource_pe_gate(self):
        assert _pe_has_executable_section({}) is True          # 无信息时宁多跑
        assert _pe_has_executable_section({"sections": [{"executable": False}]}) is False
        assert _pe_has_executable_section(
            {"sections": [{"executable": False}, {"executable": True}]}
        ) is True

    @pytest.mark.skipif(not NOTEPAD.exists(), reason="需要本机 notepad.exe")
    def test_pe_renamed_as_png_still_gets_tree(self, engine):
        """核心反规避：恶意 PE 改名成 .png，仍然要被 PE 模型分析。"""
        data = NOTEPAD.read_bytes()
        result = engine.scan_bytes(data, label="totally_not_a_pe.png")
        assert "tree" in (result.engines or {}), "改名成 .png 后树模型必须仍然参与"

    def test_text_renamed_as_exe_skips_models_by_content(self, engine):
        data = b"just some plain text, not a program\n" * 200
        result = engine.scan_bytes(data, label="pretend_malware.exe")
        assert "tree" not in (result.engines or {})
        assert "cnn" not in (result.engines or {}), "纯文本不应跑字节 CNN"

    def test_binary_non_pe_still_runs_cnn(self, engine):
        data = os.urandom(4096)
        result = engine.scan_bytes(data, label="payload.txt")  # 后缀骗不了内容嗅探
        assert "cnn" in (result.engines or {}), "二进制非 PE 仍应由 CNN 给出证据"

    def test_non_pe_cnn_only_evidence_cannot_escalate(self, engine):
        """单路 CNN 证据不足以把非 PE 文件判成可疑——否则随机二进制/日志文件全是误报。"""
        class _HighCNN:
            def predict_bytes(self, _data):
                return 0.99

        class _Stub(engine.__class__):
            pass

        old_cnn, old_present = engine.cnn, engine._cnn_present
        try:
            engine.cnn = _HighCNN()
            engine._cnn_present = True
            result = engine.scan_bytes(os.urandom(4096), label="random.bin")
            assert result.verdict.value == "clean", result.verdict
            assert any("只有 CNN 单路证据" in r for r in result.reasons)
        finally:
            engine.cnn, engine._cnn_present = old_cnn, old_present
