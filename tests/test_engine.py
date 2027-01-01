"""引擎与规则层的集成测试。

运行：
    .venv\\Scripts\\python.exe -m pytest tests\\ -v
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import Config
from dreamav.models.fusion import fuse
from dreamav.rules.hashes import HashFilter
from dreamav.scan.quarantine import Quarantine
from dreamav.scan.verdict import Verdict, decide

NOTEPAD = Path(r"C:\Windows\System32\notepad.exe")
KERNEL32 = Path(r"C:\Windows\System32\kernel32.dll")


# ------------------------------------------------------------------ 融合
class TestFusion:
    def test_single_engine_renormalizes(self):
        out = fuse(0.9, None)
        assert out.score == pytest.approx(0.9)
        assert out.weights_used == {"tree": 1.0}

    def test_weighted_blend(self):
        # 用不会触发短路的分数，验证加权平均本身
        out = fuse(0.5, 0.1, tree_weight=0.6, cnn_weight=0.4, disagreement_threshold=0.95)
        assert out.score == pytest.approx(0.6 * 0.5 + 0.4 * 0.1, abs=1e-6)
        assert out.weights_used == {"tree": pytest.approx(0.6), "cnn": pytest.approx(0.4)}

    def test_extreme_score_short_circuits(self):
        out = fuse(1.0, 0.0, tree_weight=0.6, cnn_weight=0.4)
        assert out.short_circuit == "tree"  # 1.0 >= 0.995 阈值

    def test_short_circuit(self):
        out = fuse(0.999, 0.0)
        assert out.short_circuit == "tree"
        assert out.score >= 0.995

    def test_disagreement_flagged(self):
        out = fuse(0.99, 0.01, disagreement_threshold=0.5)
        assert out.disagreement > 0.9
        assert "分歧" in out.note

    def test_no_engine(self):
        out = fuse(None, None)
        assert out.score == 0.0


# ------------------------------------------------------------------ 判定
class TestVerdict:
    def test_thresholds(self):
        assert decide(0.9, 0.85, 0.55) is Verdict.MALICIOUS
        assert decide(0.6, 0.85, 0.55) is Verdict.SUSPICIOUS
        assert decide(0.1, 0.85, 0.55) is Verdict.CLEAN

    def test_error_is_not_clean(self):
        # error 等级必须与 clean 区分开，否则会把「没扫成」谎报成「安全」
        assert Verdict.ERROR is not Verdict.CLEAN
        assert Verdict.ERROR.rank > Verdict.MALICIOUS.rank


# ------------------------------------------------------------------ 哈希名单
class TestHashFilter:
    def test_lookup_case_insensitive(self, tmp_path):
        digest = "a" * 64
        f = HashFilter([digest], ["b" * 64])
        assert f.is_blacklisted(digest.upper())
        assert f.is_whitelisted("B" * 64)
        assert not f.is_blacklisted("c" * 64)

    def test_save_roundtrip(self, tmp_path):
        f = HashFilter(["a" * 64], ["b" * 64])
        b, w = f.save(tmp_path / "b.txt", tmp_path / "w.txt")
        g = HashFilter.from_files(b, w)
        assert g.is_blacklisted("a" * 64)
        assert g.is_whitelisted("b" * 64)


# ------------------------------------------------------------------ 隔离区
class TestQuarantine:
    def test_add_read_restore(self, tmp_path):
        src = tmp_path / "evil.bin"
        payload = b"MZ" + bytes(range(256)) * 4
        src.write_bytes(payload)
        q = Quarantine(tmp_path / "q")
        entry = q.add(src, "d" * 64, "malicious", 0.99, ["测试"])
        assert (tmp_path / "q" / ("d" * 64 + ".quar")).exists()
        # 隔离后磁盘上的内容必须是混淆过的，不能是明文
        raw = (tmp_path / "q" / ("d" * 64 + ".quar")).read_bytes()
        assert raw != payload
        assert q.read_bytes("d" * 64) == payload
        dest = q.restore("d" * 64, tmp_path / "restored.bin")
        assert dest.read_bytes() == payload
        assert q.remove("d" * 64)
        assert not q.contains("d" * 64)


# ------------------------------------------------------------------ 引擎
@pytest.mark.skipif(not NOTEPAD.exists(), reason="需要 Windows 系统文件")
class TestEngine:
    @pytest.fixture(scope="class")
    def engine(self):
        from dreamav.scan.engine import ScanEngine

        # 显式只启用 tree：避免默认配置里的哈希白名单把系统 notepad 直接短路，
        # 同时不加载 CNN/YARA 等重引擎，保持该夹具“轻量特征提取 + 缓存”的测试意图。
        return ScanEngine(Config(), engines=["tree"])

    def test_scan_real_pe(self, engine):
        result = engine.scan_file(NOTEPAD)
        assert result.verdict in (Verdict.CLEAN, Verdict.SUSPICIOUS)
        assert len(result.sha256) == 64
        assert result.factors.get("valid_pe") is True
        assert result.elapsed_ms >= 0

    def test_scan_empty_file(self, engine, tmp_path):
        empty = tmp_path / "empty.bin"
        empty.write_bytes(b"")
        result = engine.scan_file(empty)
        assert result.verdict is Verdict.CLEAN
        assert "空文件" in result.reasons

    def test_scan_missing_file(self, engine, tmp_path):
        result = engine.scan_file(tmp_path / "nope.exe")
        assert result.verdict is Verdict.ERROR

    def test_cache_by_sha(self, engine):
        r1 = engine.scan_file(NOTEPAD)
        r2 = engine.scan_file(NOTEPAD)
        assert r2.cached is True
        assert r2.score == r1.score

    def test_walk_directory(self, engine, tmp_path):
        (tmp_path / "a.exe").write_bytes(b"MZ" + b"\0" * 100)
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "b.dll").write_bytes(b"MZ" + b"\0" * 100)
        files = list(engine.walk(tmp_path))
        assert len(files) == 2
        assert len(list(engine.walk(tmp_path, recursive=False))) >= 1


# ------------------------------------------------------------------ YARA
class TestYara:
    def test_compile_and_match(self):
        from dreamav.rules.yara_engine import YARA_AVAILABLE, YaraEngine

        if not YARA_AVAILABLE:
            pytest.skip("yara-python 未安装")
        engine = YaraEngine(enabled=True)
        # 直接给一个内联规则集合，验证匹配通路
        engine.rules = __import__("yara").compile(source='rule t { strings: $a = "MALWARE_TEST" condition: $a }')
        engine.rule_count = 1
        hits = engine.scan_bytes(b"prefix MALWARE_TEST suffix")
        assert len(hits) == 1
        assert hits[0].rule == "t"
        assert engine.scan_bytes(b"nothing here") == []


# ------------------------------------------------------------------ 特征
class TestFeatures:
    def test_deterministic(self):
        from dreamav.features.pe_features import FEATURE_DIM, PEFeatureExtractor

        if not KERNEL32.exists():
            pytest.skip("需要系统 DLL")
        ex = PEFeatureExtractor()
        v1 = ex.extract_file(KERNEL32).vector
        v2 = ex.extract_file(KERNEL32).vector
        assert v1.shape == (FEATURE_DIM,)
        assert np.array_equal(v1, v2)
        assert np.isfinite(v1).all()

    def test_malformed_pe_does_not_raise(self):
        from dreamav.features.pe_features import PEFeatureExtractor

        ex = PEFeatureExtractor()
        for payload in (b"", b"MZ", b"MZ" + b"\xff" * 100, b"PE\0\0" * 50):
            result = ex.extract(payload)
            assert result.vector.shape == (ex.dim,)
            assert np.isfinite(result.vector).all()
