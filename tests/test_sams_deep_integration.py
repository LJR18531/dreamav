"""Anvil-SAMS 深度接入回归：PEiD 懒加载/截断回退、PE 关键字、脚本信号与 ECSA 批量。"""
from __future__ import annotations

import re
from pathlib import Path

import numpy as np
import pytest

from dreamav.features import pe_features as pf
from dreamav.models.ecsa_onnx import ECSAOnnx
from dreamav.packers import peid
from dreamav.scan import pyscan
from dreamav.scan import sams


def _require_sams() -> None:
    if not sams.available():
        pytest.skip("anvil-sams DLL 不可用")


# ------------------------------------------------------------ LiteralMatcher
def test_literal_matcher_overlapping_matches_and_truncation() -> None:
    _require_sams()
    matcher = sams.LiteralMatcher([(0, b"aa"), (1, b"aaaa"), (2, b"ba")])
    try:
        assert matcher.pattern_count == 3
        data = b"aaaabaa"
        matches, total = matcher.search(data, capacity=64)
        # 所有重叠命中都要返回：aa@0,aa@1,aaaa@0,aa@2,ba@4,aa@5
        assert total == 6
        assert sorted(matches) == [(0, 0), (0, 1), (0, 2), (0, 5), (1, 0), (2, 4)]
        truncated, total2 = matcher.search(data, capacity=2)
        assert total2 == 6 and len(truncated) == 2
        assert matcher.length_of(1) == 4
    finally:
        matcher.close()
    with pytest.raises(ValueError):
        sams.LiteralMatcher([(0, b"")])


# ------------------------------------------------------------ PE 关键字
def test_keyword_hits_sams_matches_legacy_and_falls_back(monkeypatch) -> None:
    rng = np.random.default_rng(123)
    pieces: list[bytes] = []
    for i, (_kw, kb) in enumerate(pf._KEYWORD_PAIRS):
        pieces.append(rng.bytes(rng.integers(0, 17)))
        pieces.append(kb.upper() if i % 3 == 0 else kb)
    sample = b"".join(pieces) + rng.bytes(150_000)
    assert pf.keyword_hits(sample) == pf._keyword_hits_legacy(sample)
    # 小样本、空样本与无命中样本
    for small in (b"", b"hello", b"powershell", rng.bytes(3000)):
        assert pf.keyword_hits(small) == pf._keyword_hits_legacy(small)

    # 重复命中超过 4096 容量：必须回退旧路径，结果仍完整
    dense = b"http://" * 5000
    assert pf.keyword_hits(dense) == pf._keyword_hits_legacy(dense) == {"http://"}

    # 环境变量禁用原生后端后走旧路径，同样一致
    monkeypatch.setenv(sams.SAMS_DLL_ENV, "0")
    assert pf.keyword_hits(sample) == pf._keyword_hits_legacy(sample)


# ------------------------------------------------------------ 脚本信号
def _legacy_boundary_markers(markers: tuple[bytes, ...], text: bytes) -> list[str]:
    out: list[str] = []
    for marker in markers:
        pattern = rb"(?<![a-z0-9])" + re.escape(marker) + rb"(?![a-z0-9])"
        if re.search(pattern, text):
            out.append(marker.decode("latin1", "replace"))
    return out


def test_pyscan_sams_boundary_matches_legacy_regex(monkeypatch) -> None:
    _require_sams()
    text = (
        b"xamsi amsi_foo (amsi) powershell; abcspawn( spawn(1) eval(function( "
        b"wscript.shell.new wscript.shell; child_process; downloadstring\n"
    ).lower() * 20
    for markers in (pyscan.HIGH_STRINGS, pyscan.JS_HIGH_STRINGS):
        got = pyscan._sams_boundary_matches(markers, text)
        assert got is not None
        assert got == _legacy_boundary_markers(markers, text)

    blob = (
        b"import wscript.shell; amsi = 'xamsi'; powershell -EncodedCommand AAA\n"
        b"eval(function(){return 1}); CreateObject('WScript.Shell')\n"
    ) * 200
    on = pyscan.scan_script_blob(blob, "dropper.hta").to_dict()
    monkeypatch.setattr(pyscan, "_sams_boundary_matches", lambda markers, text: None)
    off = pyscan.scan_script_blob(blob, "dropper.hta").to_dict()
    assert on == off and on["verdict"] == "malicious"


# ------------------------------------------------------------ PEiD 懒加载
def test_peid_lazy_backends_and_truncation_fallback(monkeypatch) -> None:
    _require_sams()
    sigs = [
        peid.PackerSignature("EP", b"\x60\xe8\x00\x00", b"\xff\xff\x00\xff", True, 4),
        peid.PackerSignature("C", b"\x50\x51\x52\x53", b"\xff\xff\xff\xff", False, 4),
        peid.PackerSignature("W", b"\x55\x8b\xec\x00", b"\xff\xff\xff\x00", False, 4),
        peid.PackerSignature("Z", b"\x00\x00", b"\x00\x00", False, 2),
    ]
    matcher = peid.PeidMatcher(signatures=sigs)
    backend = matcher._index.backend
    assert backend._sams_built is False and backend._automaton_built is False
    # 只有入口点匹配不会构建重后端
    assert matcher.match_at(b"\x90" * 8 + b"\x60\xe8\x7f\x00", 8)
    assert backend._sams_built is False and backend._automaton_built is False

    sample = (
        b"\x90" * 16
        + b"\x60\xe8\x7f\x00"
        + b"\x90" * 8
        + b"\x50\x51\x52\x53"
        + b"\x55\x8b\xec\x00"
        + b"\x00" * (peid.MIN_SCAN_BYTES + 64)
        + b"\x00\x00\x00\x00"
    )
    hits = matcher.scan(sample, limit=len(sample))
    assert backend._sams_built is True
    assert backend._automaton_built is False
    assert [(h.name, h.offset) for h in hits] == [
        (h.name, h.offset) for h in matcher._scan_indexed(sample, len(sample), matcher._index)
    ]

    # 超过重搜上限：公共 scan 自动回退 AC/锚点路径并得到一致结果
    monkeypatch.setattr(peid, "_SAMS_RETRY_CAP", 2)
    dense = b"\x50\x51\x52\x53" * 200 + b"\x00" * (peid.MIN_SCAN_BYTES + 32)
    fallback = matcher.scan(dense, limit=4096)
    assert backend._automaton_built is True
    indexed = matcher._scan_indexed(dense, 4096, matcher._index)
    assert [(h.name, h.offset) for h in fallback] == [(h.name, h.offset) for h in indexed]


def test_peid_backend_rebuilds_on_sams_env_change(monkeypatch) -> None:
    _require_sams()
    sigs = [
        peid.PackerSignature("C", b"\x50\x51\x52\x53", b"\xff\xff\xff\xff", False, 4),
        peid.PackerSignature("W", b"\x55\x8b\xec\x00", b"\xff\xff\xff\x00", False, 4),
    ]
    matcher = peid.PeidMatcher(signatures=sigs)
    backend = matcher._index.backend
    first = backend.sams()
    assert first is not None and not first.closed
    monkeypatch.setenv("DREAMAV_SAMS_DLL", "0")
    assert backend.sams() is None
    assert first.closed
    monkeypatch.delenv("DREAMAV_SAMS_DLL", raising=False)
    second = backend.sams()
    assert second is not None and second is not first and not second.closed
    backend.close()
    assert second.closed
    assert backend.sams() is None


def test_peid_index_cache_tracks_sams_generation(tmp_path, monkeypatch) -> None:
    _require_sams()
    db = tmp_path / "userdb.txt"
    db.write_text("[TEST]\nsignature = 50 51 52 53\nep_only = false\n", encoding="utf-8")
    try:
        monkeypatch.delenv("DREAMAV_SAMS_DLL", raising=False)
        gen1 = peid._sams_backend_generation()
        idx1 = peid._cached_index(db, None)
        monkeypatch.setenv("DREAMAV_SAMS_DLL", "0")
        gen2 = peid._sams_backend_generation()
        assert gen2 != gen1
        idx2 = peid._cached_index(db, None)
        assert idx2 is not idx1
        assert idx2.sams is None
    finally:
        peid.clear_index_cache()


# ------------------------------------------------------------ ECSA 批量
class _BatchSession:
    def __init__(self, scale: float) -> None:
        self.scale = scale
        self.run_shapes: list[tuple[int, ...]] = []
        self.input_calls = 0

    def get_inputs(self):
        self.input_calls += 1
        return [type("I", (), {"name": f"in_{self.scale}"})()]

    def run(self, outputs, feed):
        arr = next(iter(feed.values()))
        self.run_shapes.append(tuple(arr.shape))
        n = arr.shape[0]
        vals = arr[:, 0].astype(np.float32) * self.scale
        return [vals.reshape(n, 1)]


def test_ecsa_onnx_batch_matches_single_and_provider_policy() -> None:
    sess = _BatchSession(0.25)
    onnx = ECSAOnnx({"f": sess}, {"f": "f.onnx"}, Path("."))
    tokens = np.array([[1] * 16, [2] * 16], dtype=np.int64)
    # CPU 默认：批量接口逐条执行，避免原生 batch 在小模型上变慢
    cpu = onnx.predict_tokens_batch(tokens)
    assert cpu == [{"f": pytest.approx(0.25)}, {"f": pytest.approx(0.5)}]
    assert sess.run_shapes == [(1, 16), (1, 16)]
    assert sess.input_calls == 1
    # 加速 provider：真正合并为一次 batch run
    onnx.providers = ["CUDAExecutionProvider"]
    sess.run_shapes.clear()
    acc = onnx.predict_tokens_batch(tokens)
    assert acc == cpu
    assert sess.run_shapes == [(2, 16)]
    assert sess.input_calls == 1

    # predict_batch：空数据/异常条目返回 None，顺序不变
    def fake_tokenize(data: bytes) -> np.ndarray:
        return np.full((1, 16), len(data), dtype=np.int64)

    onnx._tokenize = fake_tokenize  # type: ignore[method-assign]
    out = onnx.predict_batch([b"a", b"", b"abc"])
    assert out[1] is None and out[0] is not None and out[2] is not None
    assert out[0] == {"f": pytest.approx(0.25)}
    assert out[2] == {"f": pytest.approx(0.75)}


def test_ecsa_onnx_real_batch_matches_single() -> None:
    root = Path(__file__).resolve().parents[1]
    models = root / "data/models"
    import json

    stack = models / "stack_v2.json"
    if not stack.exists():
        pytest.skip("缺少 stack_v2.json")
    mapping = (json.loads(stack.read_text(encoding="utf-8")).get("ecsa_models") or {})
    if not mapping or not all((models / str(v)).exists() for v in mapping.values()):
        pytest.skip("缺少 ECSA ONNX 模型")
    try:
        ecsa = ECSAOnnx.load(models, {k: str(v) for k, v in mapping.items()})
        sample = Path(r"C:\Windows\System32\notepad.exe").read_bytes()
        single = ecsa.predict(sample)
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"ECSA 模型/tokenizer 不可用: {exc}")
    out = ecsa.predict_batch([sample, b"", sample])
    assert out[1] is None and out[0] and out[2]
    for idx in (0, 2):
        for key, value in single.items():
            assert out[idx][key] == pytest.approx(value, abs=1e-6)


# ------------------------------------------------------------ Stack 批量 ECSA
def test_stack_fusion_batch_matches_predict_with_ecsa() -> None:
    from dreamav.models.stack_fusion import StackFusion

    class StubEcsA:
        def __init__(self) -> None:
            self.single_calls = 0
            self.batch_calls = 0

        def predict(self, data: bytes):
            self.single_calls += 1
            return {"ecsa_v2": len(data) / 100.0}

        def predict_batch(self, data_list):
            self.batch_calls += 1
            return [{"ecsa_v2": len(d) / 100.0} if d else None for d in data_list]

    model = {
        "kind": "logit_stack_blend",
        "features": ["prod", "ecsa_v2"],
        "mean": [0.0, 0.0],
        "scale": [1.0, 1.0],
        "coef": [1.0, 0.5],
        "intercept": -0.1,
        "blend_weight": 0.4,
        "feature_median": [0.0, 0.0],
        "missing_count": False,
        "full191_missing": False,
    }
    ecsa = StubEcsA()
    fusion = StackFusion(model=model, model_path=Path("stack.json"),
                         prod_files=("a.txt", "b.txt"), boosters={}, ecsa=ecsa)
    X = np.zeros((3, 4), dtype=np.float32)
    prods = [0.1, 0.5, 0.9]
    datas = [b"abcd", b"", b"abcdefgh"]
    batch = fusion.predict_batch(X, prods, datas)
    assert ecsa.batch_calls == 1
    singles = [fusion.predict(X[i], prods[i], datas[i]) for i in range(3)]
    for a, b in zip(batch, singles):
        assert a.stack == pytest.approx(b.stack, abs=1e-12)
        assert a.blended == pytest.approx(b.blended, abs=1e-12)


# ------------------------------------------------------------ 通用字面量缓存与第三轮接入
def test_cached_literal_matcher_reuses_and_respects_env(monkeypatch) -> None:
    _require_sams()
    literals = (b"alpha", b"beta")
    first = sams.cached_literal_matcher(literals)
    second = sams.cached_literal_matcher(literals)
    assert first is not None and first is second
    matches, total = first.search(b"xxalpha beta alpha", capacity=16)
    assert total == 3 and sorted(matches) == [(0, 2), (0, 13), (1, 8)]

    assert sams.cached_literal_matcher([]) is None
    assert sams.cached_literal_matcher([b""]) is None
    assert sams.cached_literal_matcher(["not-bytes"]) is None  # type: ignore[list-item]

    monkeypatch.setenv(sams.SAMS_DLL_ENV, "0")
    assert sams.cached_literal_matcher(literals) is None


def test_script_intent_prefilter_sams_matches_legacy_and_fallback(monkeypatch) -> None:
    _require_sams()
    from dreamav.scan import script_intent

    padding = "Get-ChildItem C:\\Windows | Where-Object { $_.Name -ne 'x' }\n" * 700
    assert len(padding) >= script_intent._PREFILTER_SAMS_MIN_CHARS

    def legacy(text: str) -> bool:
        low = text.lower()
        if any(tok in low for tok in script_intent._PREFILTER_TOKENS):
            return True
        if "^" in low:
            plain = low.replace("^", "")
            if any(tok in plain for tok in script_intent._PREFILTER_TOKENS):
                return True
        return any(tok in low for tok in script_intent._PREFILTER_EXTRA_TOKENS)

    texts = [
        padding,
        padding + "bcdedit /set x",
        padding + "select disk 0",
        padding + "bcd^edit /set x",
        padding + "s^h^a^d^o^w^s",
        padding + "bc\ud800dedit",  # 不能因为编码丢弃代理项而拼出 bcdedit
    ]
    for text in texts:
        assert script_intent._prefilter_hit(text) == legacy(text)

    monkeypatch.setattr(script_intent, "_prefilter_sams_hit", lambda low: None)
    for text in texts:
        assert script_intent._prefilter_hit(text) == legacy(text)


def test_elf_marker_hits_sams_matches_legacy_and_falls_back() -> None:
    _require_sams()
    from dreamav.scan import formats as fmt

    markers = tuple(fmt._ELF_MARKERS)
    for idx in range(len(markers)):
        low = (
            b"noise "
            + markers[idx]
            + b" middle "
            + markers[(idx * 7 + 3) % len(markers)]
            + b" tail"
        ).lower()
        got = fmt._elf_marker_hits(low)
        assert got is not None
        expected_markers = [m.decode() for m in fmt._ELF_STRONG if m in low]
        expected_loader = sum(1 for m in fmt._ELF_LOADER if m in low)
        assert [m.decode() for m in got[0]] == expected_markers
        assert got[1] == expected_loader


def test_elf_scan_sams_and_legacy_agree(monkeypatch) -> None:
    _require_sams()
    from dreamav.scan import formats as fmt

    data = b"\x7fELF" + bytes([1, 1, 0, 0]) + b"\x00" * 8 + bytes([2, 0, 3, 0]) + b"\x00" * 28
    data += b"\x00" * (64 - len(data)) + b" hello mirai bot"
    on = fmt._scan_elf(data, "x")
    assert on is not None and on.to_dict()["verdict"] == "malicious"
    monkeypatch.setattr(fmt, "_elf_marker_hits", lambda low: None)
    off = fmt._scan_elf(data, "x")
    assert on.to_dict() == off.to_dict()


def test_downloader_sams_and_legacy_agree(monkeypatch) -> None:
    _require_sams()
    from dreamav.scan import downloader

    samples = [
        b"",
        b"http://evil.top/a.exe urldownloadtofile powershell cmd.exe /c rundll32 %appdata%",
        b"http://ok.example.com/a.exe urldownloadtofile powershell cmd.exe /c %temp%",
        b"A\x00B\x00C\x00D\x00E\x00F\x00 http://evil.xyz/a.exe powershell cmd.exe /c %temp%",
    ]
    for data in samples:
        on = downloader.evaluate_downloader(data)
        with monkeypatch.context() as patch:
            patch.setattr(sams, "cached_literal_matcher", lambda *_: None)
            off = downloader.evaluate_downloader(data)
        assert on == off


def test_pyscan_strings_utf16_skip_does_not_change_output() -> None:
    from dreamav.scan import pyscan

    def legacy(blob: bytes, limit: int = pyscan.MAX_TEXT_CHARS) -> bytes:
        parts: list[bytes] = []
        size = 0
        for match in pyscan.PRINTABLE.finditer(blob):
            parts.append(match.group().lower())
            size += len(match.group())
            if size >= limit:
                break
        if size < limit:
            for match in re.finditer(rb"(?:[ -~]\x00){6,}", blob):
                parts.append(match.group().decode("utf-16-le", "ignore").lower().encode("utf-8", "ignore"))
                size += len(match.group())
                if size >= limit:
                    break
        return b"\n".join(parts)

    for blob in (b"hello world", b"A\x00B\x00C\x00D\x00E\x00F\x00ok", b"abc\x00def ghi", b""):
        assert pyscan._strings(blob) == legacy(blob)
        assert pyscan._strings(blob, 12) == legacy(blob, 12)


def test_peid_load_signatures_fast_parser_matches_reference(tmp_path: Path) -> None:
    text = "\n".join(
        [
            "[Edge]",
            "signature = 60 E8 ?? 00",
            "ep_only = true",
            "[]",
            "[]",
            "[Next]",
            "signature = 50 51 52 53",
            "ep_only = false",
            "ep_only = true extra",
            "ep_only = TRUE",
            "[Bad]",
            "signature = 6? ?0",
            "ep_only = 1",
            "ep_only=not-valid",
            "EP_ONLY=yes",
        ]
    )
    db = tmp_path / "userdb.txt"
    db.write_text(text, encoding="utf-8")
    got = peid.load_signatures(db)

    def reference(path: Path) -> list[peid.PackerSignature]:
        out: list[peid.PackerSignature] = []
        name = sig = None
        ep_only = True

        def flush() -> None:
            nonlocal name, sig, ep_only
            if name and sig:
                parsed = peid._parse_tokens(sig)
                if parsed:
                    pattern, mask = parsed
                    out.append(peid.PackerSignature(name, pattern, mask, ep_only, len(pattern)))
            name = sig = None
            ep_only = True

        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith(";"):
                continue
            section = peid._SECTION_RE.match(line)
            if section:
                flush()
                name = section.group(1).strip()
                continue
            m = peid._SIG_RE.match(line)
            if m:
                sig = m.group(1)
                continue
            m = peid._EP_RE.match(line)
            if m:
                ep_only = m.group(1).lower() in ("true", "1", "yes")
                continue
        flush()
        return out

    assert got == reference(db)
    if peid.DEFAULT_DB.exists():
        assert peid.load_signatures() == reference(peid.DEFAULT_DB)
