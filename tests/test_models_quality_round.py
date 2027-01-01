"""模型层速度/数值/鲁棒性回归：编码、批量推理、协议、融合与指标。"""
from __future__ import annotations

import math
import sys
import threading
from pathlib import Path

import numpy as np
import pytest

from dreamav.config import PROJECT_ROOT
from dreamav.models import inference_worker as iw
from dreamav.models import metrics
from dreamav.models.cnn import PAD_INDEX, encode_bytes
from dreamav.models.ecsa_onnx import ECSAOnnx
from dreamav.models.fusion import calibrate_probability, fuse
from dreamav.models.stack_fusion import StackFusion
from dreamav.scan import sams as sams_mod

np_ = np


# ------------------------------------------------------------ CNN 编码
def _reference_encode(data: bytes, max_input_bytes: int = 131072, stride: int = 32) -> np.ndarray:
    stride = max(1, int(stride))
    if len(data) > max_input_bytes:
        half = max_input_bytes // 2
        data = data[:half] + data[-half:]
    if stride > 1 and len(data) > 0:
        data = data[::stride]
    out = np.full(max_input_bytes // stride, PAD_INDEX, dtype=np.uint16)
    n = min(len(out), len(data))
    out[:n] = np.frombuffer(data[:n], dtype=np.uint8)
    return out


@pytest.mark.parametrize("size", [0, 1, 31, 128, 4096])
def test_encode_bytes_matches_reference_small(size: int) -> None:
    rng = np.random.default_rng(size)
    data = rng.integers(0, 256, size=size, dtype=np.uint8).tobytes()
    for max_b, stride in ((131072, 32), (128, 8)):
        np.testing.assert_array_equal(encode_bytes(data, max_b, stride),
                                      _reference_encode(data, max_b, stride))


def test_encode_bytes_matches_reference_head_tail_and_unaligned() -> None:
    rng = np.random.default_rng(7)
    data = rng.integers(0, 256, size=70000, dtype=np.uint8).tobytes()
    # 对齐快路径（131072/32 -> 实际 max=4096 用 4096/32）
    np.testing.assert_array_equal(encode_bytes(data, 4096, 32),
                                  _reference_encode(data, 4096, 32))
    # 不对齐 stride 的回退路径
    np.testing.assert_array_equal(encode_bytes(data, 4096, 6),
                                  _reference_encode(data, 4096, 6))


def test_encode_bytes_rejects_bad_max() -> None:
    with pytest.raises(ValueError):
        encode_bytes(b"abc", 0)


def test_cnn_onnx_sigmoid_is_stable_for_extreme_logits() -> None:
    from dreamav.models.cnn import MalConvOnnx

    class FakeSession:
        def get_inputs(self):
            return [type("I", (), {"name": "x"})()]

        def get_outputs(self):
            return [type("O", (), {"name": "y"})()]

        def run(self, outputs, feed):
            return [np.array([[-1000.0, 0.0, 1000.0]], dtype=np.float32)]

    cnn = MalConvOnnx(FakeSession(), {"max_input_bytes": 128, "stride": 8})
    out = cnn.predict_encoded(np.zeros((1, 16), dtype=np.int64))
    assert out.shape == (3,)
    assert np.all(np.isfinite(out))
    assert out[0] == pytest.approx(0.0, abs=1e-12)
    assert out[1] == pytest.approx(0.5)
    assert out[2] == pytest.approx(1.0)
    assert cnn.providers == []


# ------------------------------------------------------------ 树模型
def test_tree_model_accepts_noncontiguous_inputs_and_reuses_extractor() -> None:
    from dreamav.models.tree import TreeModel
    from dreamav.features.pe_features import PEFeatureExtractor

    model_path = Path(PROJECT_ROOT) / "data/models/leakfree_v1_tree.txt"
    meta_path = Path(PROJECT_ROOT) / "data/models/leakfree_v1_tree.meta.json"
    if not model_path.exists():
        pytest.skip("生产树模型不存在")
    model = TreeModel.load(model_path, meta_path)
    rng = np.random.default_rng(1)
    x = rng.random((3, model.meta.dim), dtype=np.float32)
    contiguous = model.predict_proba(x)
    noncontig = model.predict_proba(np.asfortranarray(x))
    float64 = model.predict_proba(x.astype(np.float64))
    np.testing.assert_allclose(contiguous, noncontig, rtol=0, atol=1e-12)
    np.testing.assert_allclose(contiguous, float64, rtol=0, atol=1e-12)
    assert model.predict_proba(x[0]).shape == (1,)
    assert model._extractor() is model._extractor()
    other = []

    def grab() -> None:
        other.append(model._extractor())

    t = threading.Thread(target=grab)
    t.start()
    t.join()
    assert other and other[0] is not model._extractor()

    sample = Path(r"C:\Windows\System32\notepad.exe")
    if sample.exists():
        data = sample.read_bytes()
        prob, factors = model.score_bytes(data)
        ref = PEFeatureExtractor().extract(data)
        assert 0.0 <= prob <= 1.0
        assert isinstance(factors, dict)
        assert abs(prob - float(model.predict_proba(ref.vector)[0])) < 1e-12


# ------------------------------------------------------------ 融合
def test_fusion_treats_nonfinite_scores_as_missing() -> None:
    out = fuse(float("nan"), 0.8, tree_weight=0.8, cnn_weight=0.2,
               cnn_short_circuit=1.01, disagreement_threshold=0.95)
    assert math.isfinite(out.score)
    assert out.score == pytest.approx(0.8)
    assert set(out.weights_used) == {"cnn"}
    none = fuse(float("nan"), float("inf"))
    assert none.score == 0.0
    assert math.isfinite(none.score)
    clipped = fuse(1.0, None)
    assert clipped.score == pytest.approx(1.0)


def test_fusion_calibration_option_is_monotone_and_finite() -> None:
    xs = [0.0, 0.1, 0.5, 0.9, 1.0]
    ys = [calibrate_probability(x, temperature=2.0, bias=-0.5) for x in xs]
    assert all(0.0 <= y <= 1.0 and math.isfinite(y) for y in ys)
    assert ys == sorted(ys)
    assert calibrate_probability(0.7) == pytest.approx(0.7)
    assert calibrate_probability(float("nan")) == 0.0
    assert calibrate_probability(0.7, temperature=float("nan"), bias=float("inf")) == pytest.approx(0.7)
    out = fuse(0.2, 0.9, disagreement_lift=False, cnn_temperature=2.0, cnn_bias=-0.5)
    assert 0.0 <= out.score <= 1.0


# ------------------------------------------------------------ 指标
def test_metrics_vectorized_matches_known_values_and_calibration() -> None:
    y = np.array([1, 1, 0, 0, 1, 0], dtype=int)
    s = np.array([0.9, 0.7, 0.8, 0.2, 0.6, 0.1], dtype=float)
    ev = metrics.evaluate(y, s, 0.75)
    assert (ev.tp, ev.fp, ev.fn, ev.tn) == (1, 1, 2, 2)
    assert ev.precision == pytest.approx(0.5)
    assert ev.recall == pytest.approx(1 / 3)
    assert ev.f1 == pytest.approx(0.4)
    assert ev.fpr == pytest.approx(1 / 3)
    assert 0.0 <= ev.tpr_at_fpr_001 <= 1.0
    assert metrics.brier_score(np.array([]), np.array([])) == 0.0
    ece = metrics.expected_calibration_error(np.array([1, 0]), np.array([0.9, 0.1]), bins=10)
    assert ece == pytest.approx(0.1)
    assert metrics.expected_calibration_error(np.array([]), np.array([])) == 0.0
    ci = metrics.bootstrap_metric_ci(y, s, 0.75, metric="recall", n_boot=30, seed=0)
    assert 0.0 <= ci["low"] <= ci["mean"] <= ci["high"] <= 1.0
    with pytest.raises(ValueError):
        metrics.bootstrap_metric_ci(y, s, 0.75, metric="nope")


def test_threshold_at_fpr_respects_budget() -> None:
    rng = np.random.default_rng(3)
    neg = rng.uniform(0, 0.6, size=500)
    pos = rng.uniform(0.1, 1.0, size=500)
    y = np.r_[np.zeros(500, dtype=int), np.ones(500, dtype=int)]
    s = np.r_[neg, pos]
    thr = metrics.threshold_at_fpr(y, s, 0.01)
    fp = int(((s >= thr) & (y == 0)).sum())
    assert fp / 500 <= 0.01 + 1e-12
    tpr, thr2 = metrics.max_recall_at_fpr(y, s, 0.01)
    assert 0.0 <= tpr <= 1.0 and 0.0 < thr2 <= 1.0
    assert metrics.threshold_at_fpr(np.zeros(5, int), np.zeros(5), 0.01, default=0.8) == 0.8
    # 单类输入 evaluate 不崩
    ev = metrics.evaluate(np.zeros(4, int), np.array([0.1, 0.2, 0.3, 0.4]), 0.75)
    assert ev.auc == 0.5 and ev.tpr_at_fpr_001 == 0.0


def test_metrics_evaluate_rejects_shape_mismatch() -> None:
    with pytest.raises(ValueError):
        metrics.evaluate([0, 1], [0.5], 0.5)


# ------------------------------------------------------------ worker 协议
def _fake_server_script() -> str:
    return r"""
import numpy as np
from dreamav.models.inference_worker import serve

class FakeSession:
    def get_inputs(self):
        return [{"name": "x", "type": "tensor(float)", "shape": [2]}]
    def get_outputs(self):
        return [{"name": "y", "type": "tensor(float)", "shape": [2]}]
    def run(self, outputs, feed):
        return [np.asarray(feed["x"], dtype=np.float32) * 2]

serve(lambda path, pref: (FakeSession(), ["FakeProvider"]))
"""


def test_worker_compact_array_protocol_and_legacy_decode() -> None:
    arr = np.arange(64, dtype=np.float32).reshape(8, 8)
    enc = iw.encode_feed({"x": arr})["x"]
    assert str(enc["dtype"]).startswith("ndarray_b64:")
    dec = iw.decode_feed({"x": enc})["x"]
    assert dec.dtype == np.float32 and dec.shape == (8, 8)
    np.testing.assert_array_equal(dec, arr)
    # 小数组走旧列表协议，仍可无损解码
    small = iw.encode_feed({"x": np.array([1.5, 2.5], dtype=np.float32)})["x"]
    assert isinstance(small["data"], list)
    # 旧客户端发来的纯列表数据继续兼容
    legacy = {"x": {"dtype": "float32", "shape": [2], "data": [1.0, 2.0]}}
    np.testing.assert_array_equal(iw.decode_feed(legacy)["x"], np.array([1.0, 2.0], dtype=np.float32))
    # 损坏 base64 / shape 不匹配回退原 payload，绝不抛异常
    bad = {"x": {"dtype": "ndarray_b64:float32", "shape": [2], "data": "!!!"}}
    assert iw.decode_feed(bad)["x"] is bad["x"]["data"]


def test_worker_client_caches_load_and_reloads_after_restart() -> None:
    client = iw.InferenceWorkerClient(timeout=5.0, command=[sys.executable, "-c", _fake_server_script()])
    try:
        feed = {"x": np.array([1.5, 2.5], dtype=np.float32)}
        meta = client.describe("/tmp/fake.onnx", preference="auto")
        assert meta["providers"] == ["FakeProvider"]
        for _ in range(3):
            out = client.run("/tmp/fake.onnx", ["y"], feed, preference="auto")
            np.testing.assert_allclose(out[0], np.array([3.0, 5.0], dtype=np.float32))
        # 1 次 describe/load + 3 次 run，而不是每轮都重发 load
        assert client.requests == 4
        old_pid = client.pid
        assert old_pid is not None
        client._proc.kill()
        client._proc.wait(timeout=3)
        out = client.run("/tmp/fake.onnx", ["y"], feed, preference="auto")
        np.testing.assert_allclose(out[0], np.array([3.0, 5.0], dtype=np.float32))
        assert client.pid != old_pid
        # 新 worker 重新收到 describe+run：1+3+2 = 6 次成功请求
        assert client.requests == 6
    finally:
        client.close()


# ------------------------------------------------------------ ECSA ONNX
def test_ecsa_onnx_caches_input_names_and_supports_token_batch() -> None:
    class FakeSession:
        def __init__(self, scale: float) -> None:
            self.scale = scale
            self.input_calls = 0
            self.seen: list[np.ndarray] = []

        def get_inputs(self):
            self.input_calls += 1
            return [type("I", (), {"name": f"in_{self.scale}"})()]

        def run(self, outputs, feed):
            self.seen.append(next(iter(feed.values())))
            return [np.array([[0.25 * self.scale]], dtype=np.float32)]

    sessions = {"a": FakeSession(1.0), "b": FakeSession(2.0)}
    onnx = ECSAOnnx(sessions, {"a": "a.onnx", "b": "b.onnx"}, Path("."))
    tokens = np.arange(16, dtype=np.int64).reshape(1, 16)
    out1 = onnx.predict_tokens(tokens)
    out2 = onnx.predict_tokens(tokens.reshape(-1))
    assert out1 == pytest.approx({"a": 0.25, "b": 0.5})
    assert out2 == pytest.approx(out1)
    # 输入名只查询了一次（构造时），之后不再调用 get_inputs
    assert sessions["a"].input_calls == 1 and sessions["b"].input_calls == 1
    assert sessions["a"].seen[0].dtype == np.int64 and sessions["a"].seen[0].shape == (1, 16)


# ------------------------------------------------------------ Stack 批量
class _FixedBooster:
    def __init__(self, p: float) -> None:
        self.p = p
        self.calls = 0
        self.rows = 0

    def predict(self, X, num_threads=None):  # noqa: N803
        self.calls += 1
        self.rows += len(X)
        return np.full(len(X), self.p, dtype=np.float64)


def test_stack_fusion_predict_batch_matches_single_predict() -> None:
    model = {
        "kind": "logit_stack_blend",
        "features": ["prod", "gbdt", "extra", "deep", "dart", "full191"],
        "mean": [0.0] * 8,
        "scale": [1.0] * 8,
        "coef": [1.0, 0.5, 0.2, 0.1, 0.1, 0.3, 0.0, 0.2],
        "intercept": -0.1,
        "blend_weight": 0.4,
        "feature_median": [0.0] * 6,
        "missing_count": True,
        "full191_missing": True,
    }
    boosters = {"gbdt": _FixedBooster(0.8), "extra": _FixedBooster(0.1),
                "deep": _FixedBooster(0.1), "dart": _FixedBooster(0.1),
                "full191": _FixedBooster(float("nan"))}
    fusion = StackFusion(model=model, model_path=Path("stack.json"),
                         prod_files=("a.txt", "b.txt"), boosters=boosters)
    rng = np.random.default_rng(4)
    X = rng.random((7, 12), dtype=np.float32)
    prods = rng.uniform(0.05, 0.95, size=7)
    batch = fusion.predict_batch(X, prods)
    singles = [fusion.predict(X[i], float(prods[i])) for i in range(7)]
    assert len(batch) == 7
    for a, b in zip(batch, singles):
        assert a.stack == pytest.approx(b.stack, abs=1e-10)
        assert a.blended == pytest.approx(b.blended, abs=1e-10)
        assert set(a.base) == set(b.base)
        for k in a.base:
            assert math.isnan(a.base[k]) == math.isnan(b.base[k])
            if not math.isnan(a.base[k]):
                assert a.base[k] == pytest.approx(b.base[k], abs=1e-12)
    assert boosters["gbdt"].calls == 8  # 1 次 batch + 7 次单条
    assert boosters["gbdt"].rows == 14
    with pytest.raises(ValueError):
        fusion.predict_batch(X, prods[:-1])
    with pytest.raises(ValueError):
        fusion.predict_batch(X, prods, [b""])


# ------------------------------------------------------------ Stage2
def test_stage2_missing_content_marks_error_and_batch_handles_1d() -> None:
    from dreamav.models import stage2 as s2

    class FakeBooster:
        def __init__(self) -> None:
            self.last = None

        def predict(self, X, num_threads=None):  # noqa: N803
            self.last = np.asarray(X)
            return np.full(len(X), 0.25, dtype=np.float64)

    names = list(s2.BASE_FEATURE_NAMES) + list(s2.PE_SUBSET_NAMES) + list(s2.CONTENT_FEATURE_NAMES)
    meta = s2.Stage2Meta(feature_dim=len(names), feature_names=names)
    booster = FakeBooster()
    corrector = s2.Stage2Corrector([booster], meta)
    # 无内容特征且无 PE 向量 -> 无法计算，返回 None（调用方回退基座）
    assert corrector.predict({"tree": 0.5}) is None
    # 只有 PE 向量没有内容特征 -> 置 content/error，再喂给模型
    full_pe = np.zeros(1653, dtype=np.float32)
    score = corrector.predict({"tree": 0.5}, full_pe_vector=full_pe)
    assert score == pytest.approx(0.25)
    assert booster.last is not None
    err_idx = len(s2.BASE_FEATURE_NAMES) + len(s2.PE_SUBSET_NAMES) + s2.CONTENT_FEATURE_NAMES.index("content/error")
    assert float(booster.last[0, err_idx]) == 1.0
    # predict_batch 支持 1D 单条内容特征，空批返回空数组
    out = corrector.predict_batch([{"tree": 0.5}], np.zeros(s2.CONTENT_DIM, dtype=np.float32))
    assert out.shape == (1,) and out[0] == pytest.approx(0.25)
    empty = corrector.predict_batch([], np.zeros((0, s2.CONTENT_DIM), dtype=np.float32))
    assert empty.shape == (0,)
    with pytest.raises(ValueError):
        corrector.predict_batch([{"tree": 0.5}], np.zeros((2, s2.CONTENT_DIM), dtype=np.float32))


# ------------------------------------------------------------ SAMS
def test_sams_selftest_and_env_disable_semantics(monkeypatch, tmp_path) -> None:
    if not sams_mod.available():
        pytest.skip("anvil-sams DLL 不可用")
    st = sams_mod.selftest()
    assert st["ok"] is True and st["hits"] == 2
    info = sams_mod.describe()
    assert info["available"] is True and info["selftest"]["ok"] is True
    # 指向不存在路径必须真正禁用原生后端（之前会悄悄回退到内置 DLL）
    missing = tmp_path / "missing-anvil-sams.dll"
    monkeypatch.setenv(sams_mod.SAMS_DLL_ENV, str(missing))
    assert sams_mod.available() is False
    assert "DREAMAV_SAMS_DLL" in sams_mod.describe()["error"]
    monkeypatch.setenv(sams_mod.SAMS_DLL_ENV, "0")
    assert sams_mod.available() is False
    monkeypatch.delenv(sams_mod.SAMS_DLL_ENV)
    assert sams_mod.available() is True


# ------------------------------------------------------------ 序列模型 predict_proba
def test_torch_models_predict_proba_range_and_ecsa_v3_stats_parity() -> None:
    torch = pytest.importorskip("torch")
    from dreamav.models.ecsa_v2 import ECSAv2, ECSAv2Config
    from dreamav.models.ecsa_v3 import ECSAv3
    from dreamav.models.seq_attn import SeqAttnClassifier, SeqAttnConfig
    from dreamav.models.seq_attn_v2 import SeqAttnV2Classifier, SeqAttnV2Config

    torch.manual_seed(0)
    cfg = ECSAv2Config(seq_len=32, d_model=16, layers=1, heads=2, pma_heads=2,
                       n_chunks=4, chunk_layers=0, dropout=0.0, drop_path=0.0, pma_queries=2)
    ids = torch.randint(1, 100, (2, 32))
    for model in (ECSAv2(cfg), ECSAv3(cfg)):
        model.eval()
        probs = model.predict_proba(ids)
        assert probs.shape == (2,)
        assert bool(((probs >= 0.0) & (probs <= 1.0) & torch.isfinite(probs)).all())

    # v3 _stats 一次 one-hot 统计应与逐类扫描结果一致
    v3 = ECSAv3(cfg).eval()
    mask = ids.ne(cfg.pad_id)
    got = v3._stats(ids, mask)
    cats = v3.cat_table[ids.clamp(0, cfg.vocab_size - 1)]
    m = mask.to(torch.float32)
    denom = m.sum(dim=1, keepdim=True).clamp(min=1.0)
    cols = [(((cats == c) & mask).to(torch.float32).sum(1, keepdim=True) / denom)
            for c in range(cfg.n_categories)]
    from dreamav.features.mnemonic_vocab import MASK_ID
    length = denom / float(cfg.seq_len)
    invalid = (((ids == MASK_ID) & mask).to(torch.float32).sum(1, keepdim=True) / denom)
    want = v3.stats_proj(torch.cat(cols + [length, invalid], dim=-1))
    assert torch.allclose(got, want, atol=1e-6)

    seq_cfg = SeqAttnConfig(seq_len=32, token_dim=4, d_model=16, layers=1, heads=2,
                            dropout=0.0, drop_path=0.0, chunk=32)
    seq = SeqAttnClassifier(seq_cfg).eval()
    toks = torch.randn(2, 32, 4)
    out = seq.predict_proba(toks)
    assert out.shape == (2,) and bool(((out >= 0) & (out <= 1)).all())

    v2_cfg = SeqAttnV2Config(token_dim=3, d_model=16, layers=1, heads=2,
                             dropout=0.0, drop_path=0.0, pma_queries=2, pma_heads=2)
    v2 = SeqAttnV2Classifier(v2_cfg).eval()
    x = torch.rand(2, v2_cfg.seq_len, 4)
    out2 = v2.predict_proba(x)
    assert out2.shape == (2,) and bool(((out2 >= 0) & (out2 <= 1)).all())
