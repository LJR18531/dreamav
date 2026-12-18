"""seq_attn tokenizer / 模型测试。

覆盖：
* tokenizer 形状、dtype、数值范围、全零容错（非 PE 不抛异常）；
* 节区 / 头部 / 导入 token 的真实填充（导入部分用系统 DLL，缺失则跳过）；
* 快照一致：同一 PE 的 token 字节哈希固定、两次调用完全一致；
* 模型前向/反向 shape、loss/梯度有限、全零输入不 NaN；
* 因果性：未来 token 不影响过去位置的输出；
* 分块 EMA 与朴素全局因果公式数值一致（防止向量化实现走样）；
* 保存/加载后 logits 一致；三档参数量递增。
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

import numpy as np
import pytest
import torch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.features.seq_tokenizer import (  # noqa: E402
    SEQ_LEN,
    TOKEN_DIM,
    layout,
    tokenize_pe,
)
from dreamav.models.seq_attn import (  # noqa: E402
    TIERS,
    SeqAttnClassifier,
    SeqAttnConfig,
    _chunked_tri_gate,
    load_model,
    save_model,
    self_test,
)

# 构造的最小 PE 的 token 快照（SHA256 of float16 token bytes）。
# 改动 tokenizer 语义时必须同步更新；这是刻意的「破坏性提示」。
CRAFTED_PE_TOKEN_SHA256 = "497ae1c0dfec535e02112ac4fb79da372ae483a40a1f599335fd383225845448"


def build_pe(section_names: tuple[bytes, ...] = (b".text", b".rdata"), seed: int = 0) -> bytes:
    """构造一个可被 pefile 解析的最小 PE32（2 个节区、无导入表）。"""
    file_align = 0x200
    sect_align = 0x1000
    n_sections = len(section_names)
    size_headers = 0x200
    headers = bytearray(size_headers)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x40)
    off = 0x40
    headers[off : off + 4] = b"PE\0\0"
    off += 4
    struct.pack_into("<HHIIIHH", headers, off, 0x14C, n_sections, 0, 0, 0, 0xE0, 0x0102)
    off += 20
    image_base = 0x400000
    size_image = sect_align * (n_sections + 1)
    opt = struct.pack("<HBB", 0x10B, 14, 0)
    opt += struct.pack("<IIIIII", 0x200 * n_sections, 0x200, 0, 0x1000, 0x1000, 0x2000)
    opt += struct.pack("<III", image_base, sect_align, file_align)
    opt += struct.pack("<HHHHHH", 4, 0, 0, 0, 4, 0)
    opt += struct.pack("<IIII", 0, size_image, size_headers, 0)
    opt += struct.pack("<HH", 2, 0)
    opt += struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000)
    opt += struct.pack("<II", 0, 16)
    opt += b"\x00" * (16 * 8)
    assert len(opt) == 224
    headers[off : off + 224] = opt
    off += 224
    raw_off = size_headers
    for i, name in enumerate(section_names):
        raw_size = 0x200
        payload = bytes(((j * 37 + seed + i) % 256) for j in range(raw_size))
        headers[raw_off : raw_off + raw_size] = payload
        raw_off += raw_size
        headers[off : off + 8] = name.ljust(8, b"\x00")[:8]
        off += 8
        struct.pack_into(
            "<IIIIIIHHI",
            headers,
            off,
            raw_size,
            sect_align * (i + 1),
            raw_size,
            size_headers + i * 0x200,
            0,
            0,
            0,
            0,
            0x60000020 if i == 0 else 0x40000040,
        )
        off += 32
    return bytes(headers)


# ---------------------------------------------------------------- tokenizer
def test_tokenizer_non_pe_returns_zero_without_raising() -> None:
    for bad in (b"", b"this is definitely not a PE file" * 20, b"MZ" + b"\x00" * 10):
        result = tokenize_pe(bad, len(bad))
        assert result.ok is False
        assert result.tokens.shape == (SEQ_LEN, TOKEN_DIM)
        assert result.tokens.dtype == np.float16
        assert not result.tokens.any(), "失败样本必须返回全零矩阵"
        assert result.error  # 失败原因非空


def test_tokenizer_layout_covers_sequence_once() -> None:
    spans = layout()
    assert spans[0]["start"] == 0
    assert spans[-1]["end"] == SEQ_LEN
    for prev, cur in zip(spans, spans[1:]):
        assert prev["end"] == cur["start"], "token 区间必须有空洞/重叠"
    assert sum(s["count"] for s in spans) == SEQ_LEN
    assert [s["start"] for s in spans] == [0, 16, 48, 80, 144, 152, 168]


def test_tokenizer_crafted_pe_shape_range_and_snapshot() -> None:
    data = build_pe()
    result = tokenize_pe(data, len(data))
    assert result.ok is True, result.error
    assert result.tokens.shape == (SEQ_LEN, TOKEN_DIM)
    assert result.tokens.dtype == np.float16
    assert np.isfinite(result.tokens).all()
    assert result.tokens.min() >= 0.0 and result.tokens.max() <= 1.0
    # 两个节区 token 必须被填上，且 .text 可执行、.rdata 可写位为 0
    assert result.n_sections == 2
    assert result.tokens[0].any() and result.tokens[1].any()
    assert result.tokens[2:16].sum() == 0  # 多余节区补零
    assert float(result.tokens[0, 4]) == 1.0  # 可执行
    assert float(result.tokens[1, 4]) == 0.0
    # 头部 token 144 起：PE32（非 64 位）+ 可用标志
    assert float(result.tokens[144, 0]) == 0.0
    assert float(result.tokens[144, 1]) == 1.0
    # 快照一致
    digest = hashlib.sha256(result.tokens.tobytes()).hexdigest()
    assert digest == CRAFTED_PE_TOKEN_SHA256, f"tokenizer 快照变化: {digest}"


def test_tokenizer_section_name_changes_hash_dims() -> None:
    a = tokenize_pe(build_pe((b".text", b".rdata")), 1536).tokens
    b = tokenize_pe(build_pe((b"CODE", b".rdata")), 1536).tokens
    assert not np.array_equal(a[0, 8:16], b[0, 8:16]), "节区名哈希维度没有变化"
    assert np.array_equal(a[1], b[1]), "只有改名节区的 token 应该变化"


def test_tokenizer_imports_on_system_pe() -> None:
    path = Path(r"C:\Windows\System32\kernel32.dll")
    if not path.exists():
        pytest.skip("没有可用的系统 DLL")
    data = path.read_bytes()
    result = tokenize_pe(data, len(data))
    assert result.ok is True, result.error
    assert result.n_dlls > 0, "导入 DLL token 未填充"
    assert result.n_funcs > 0, "导入函数 token 未填充"
    # DLL token 的「存在」标志位
    assert float(result.tokens[16, 10]) == 1.0
    assert float(result.tokens[48, 8]) == 1.0


# ---------------------------------------------------------------- 模型
def test_model_forward_backward_finite() -> None:
    torch.manual_seed(0)
    model = SeqAttnClassifier(SeqAttnConfig(d_model=64, layers=2, heads=4))
    x = torch.randn(3, SEQ_LEN, TOKEN_DIM)
    logits = model(x)
    assert logits.shape == (3,)
    loss = torch.nn.functional.binary_cross_entropy_with_logits(
        logits, torch.tensor([0.0, 1.0, 0.0])
    )
    assert torch.isfinite(loss)
    loss.backward()
    grads = [p.grad for p in model.parameters() if p.grad is not None]
    assert grads and all(torch.isfinite(g).all() for g in grads)
    # A 档参数预算 150k-300k
    assert 150_000 <= model.num_parameters <= 300_000


def test_model_zero_input_no_nan() -> None:
    model = SeqAttnClassifier(SeqAttnConfig(d_model=64, layers=2, heads=4)).eval()
    with torch.no_grad():
        logits = model(torch.zeros(4, SEQ_LEN, TOKEN_DIM))
    assert torch.isfinite(logits).all(), logits


def test_model_is_causal() -> None:
    torch.manual_seed(1)
    cfg = SeqAttnConfig(d_model=64, layers=2, heads=4)
    attn = model_attention(cfg)
    a = torch.randn(2, SEQ_LEN, cfg.d_model)
    b = a.clone()
    b[:, 96:, :] += torch.randn_like(b[:, 96:, :])
    with torch.no_grad():
        oa, ob = attn(a), attn(b)
    assert torch.allclose(oa[:, :96], ob[:, :96], atol=1e-6), "未来 token 影响了过去的输出"


def model_attention(cfg: SeqAttnConfig):
    model = SeqAttnClassifier(cfg)
    return model.blocks[0].attn


def test_chunked_gate_matches_naive_reference() -> None:
    torch.manual_seed(2)
    bsz, heads, seq, dhead = 2, 3, 64, 8
    q = torch.rand(bsz, heads, seq, dhead)
    k = torch.rand(bsz, heads, seq, dhead)
    v = torch.randn(bsz, heads, seq, dhead)
    f = 0.8 + 0.15 * torch.rand(bsz, heads, seq)
    m = torch.rand(bsz, heads, seq)
    hg = torch.rand(bsz, heads, seq)
    out = _chunked_tri_gate(q, k, v, f, m, hg, 32)
    qd, kd, vd = q.double(), k.double(), v.double()
    log_a = torch.cumsum(torch.log(f.double()), dim=-1)
    scores = torch.matmul(qd, kd.transpose(-1, -2))
    ratio = torch.exp(log_a.unsqueeze(-1) - log_a.unsqueeze(-2))
    mask = torch.ones(seq, seq).tril().bool()
    weights = (scores * ratio * m.double().unsqueeze(-2)).masked_fill(~mask, 0.0)
    ref = torch.matmul(weights, vd) * hg.double().unsqueeze(-1)
    assert torch.allclose(out.double(), ref, atol=1e-5)


def test_model_snapshot_save_load_roundtrip(tmp_path: Path) -> None:
    torch.manual_seed(3)
    model = SeqAttnClassifier(SeqAttnConfig(d_model=64, layers=2, heads=4)).eval()
    x = torch.randn(2, SEQ_LEN, TOKEN_DIM)
    with torch.no_grad():
        a = model(x)
        b = model(x)
    assert torch.equal(a, b), "同一模型 eval 模式下两次前向不一致"
    path = tmp_path / "m.pt"
    save_model(model, path, meta={"test": True})
    loaded = load_model(path)
    with torch.no_grad():
        c = loaded(x)
    assert torch.allclose(a, c, atol=1e-6)
    assert loaded.num_parameters == model.num_parameters


def test_self_test_runs() -> None:
    result = self_test(verbose=False)
    assert result["ok"] is True
    assert result["parameters"] > 0


def test_tier_parameter_counts_increase() -> None:
    counts = {}
    for tier, kwargs in TIERS.items():
        counts[tier] = SeqAttnClassifier(SeqAttnConfig(**kwargs)).num_parameters
    assert counts["A"] < counts["B"] < counts["C"]
    assert 150_000 <= counts["A"] <= 300_000
    assert 800_000 <= counts["B"] <= 1_100_000
