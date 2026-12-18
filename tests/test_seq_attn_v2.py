"""seq_attn v2 tokenizer/model 的基本正确性测试。"""
from __future__ import annotations

import numpy as np
import torch

from dreamav.features.seq_tokenizer_v2 import (
    FEATURE_DIM,
    SEQ_LEN,
    TOKEN_DIM,
    segment_ids,
    tokenize_pe,
    within_positions,
    zero_tokens,
)
from dreamav.models.seq_attn_v2 import SeqAttnV2Classifier, SeqAttnV2Config


def test_layout_shapes() -> None:
    assert zero_tokens().shape == (SEQ_LEN, TOKEN_DIM)
    seg = segment_ids()
    pos = within_positions()
    assert seg.shape == (SEQ_LEN,) and pos.shape == (SEQ_LEN,)
    assert seg[:16].tolist() == [0] * 16
    assert seg[16:48].tolist() == [1] * 32
    assert seg[168] == 6
    assert (seg[169:] == -1).all()
    assert pos[16] == 0 and pos[47] == 31
    assert pos[80] == 0 and pos[143] == 63


def test_tokenize_short_failure_is_zero() -> None:
    r = tokenize_pe(b"MZ" + b"\x00" * 4)
    assert not r.ok
    assert r.tokens.shape == (SEQ_LEN, TOKEN_DIM)
    assert float(r.tokens.sum()) == 0.0


def test_tokenize_real_pe_valid_bits() -> None:
    # 构造一个最小但合法的 PE 太复杂；这里用仓库里 7-Zip 安装包做真实样本，
    # 若文件不存在则跳过（测试环境不保证有语料）。
    from pathlib import Path

    p = Path(__file__).resolve().parents[1] / "data/raw/incoming_benign/7zip/b96831eec592_7z2501.exe"
    if not p.exists():
        return
    r = tokenize_pe(p.read_bytes())
    assert r.ok
    assert r.tokens.shape == (SEQ_LEN, TOKEN_DIM)
    assert 0.0 <= float(r.tokens[..., FEATURE_DIM].sum()) <= 169.0
    # 有效位只能是 0/1
    assert set(np.unique(r.tokens[..., FEATURE_DIM]).tolist()) <= {0.0, 1.0}
    # 头部/目录/摘要必须有效
    assert r.tokens[144:169, FEATURE_DIM].min() == 1.0


def test_model_forward_and_mask_invariance() -> None:
    torch.manual_seed(0)
    cfg = SeqAttnV2Config(d_model=48, layers=2, heads=4, ffn_mult=2, dropout=0.0, drop_path=0.0)
    model = SeqAttnV2Classifier(cfg).eval()
    x = torch.rand(2, SEQ_LEN, FEATURE_DIM + 1) * 0.5
    x[..., FEATURE_DIM] = (torch.rand(2, SEQ_LEN) > 0.3).float()
    # 保证至少一个有效 token
    x[:, 168, FEATURE_DIM] = 1.0
    y1 = model(x)
    assert y1.shape == (2,)
    # 改 padding 区不应影响输出
    x2 = x.clone()
    x2[:, 169:, :FEATURE_DIM] = torch.rand_like(x2[:, 169:, :FEATURE_DIM])
    y2 = model(x2)
    assert torch.allclose(y1, y2, atol=1e-6)
    # 把某个段 token 标为无效后，改它的特征不应影响输出
    # （必须两个输入都先标无效；否则 mask 变化本身会改变其它 token 的注意力）
    x_invalid = x.clone()
    x_invalid[:, 0, FEATURE_DIM] = 0.0
    x3 = x_invalid.clone()
    x3[:, 0, :FEATURE_DIM] = torch.rand_like(x3[:, 0, :FEATURE_DIM])
    y0 = model(x_invalid)
    y3 = model(x3)
    assert torch.allclose(y0, y3, atol=1e-6)


def test_all_masked_outputs_zero() -> None:
    cfg = SeqAttnV2Config(d_model=48, layers=1, heads=4, ffn_mult=2, dropout=0.0, drop_path=0.0)
    model = SeqAttnV2Classifier(cfg).eval()
    with torch.no_grad():
        out = model(torch.zeros(2, SEQ_LEN, FEATURE_DIM + 1))
    assert torch.allclose(out, torch.zeros_like(out), atol=1e-6)


def test_pma_query_count_not_hardcoded() -> None:
    cfg = SeqAttnV2Config(d_model=48, layers=1, heads=4, pma_queries=2, pma_heads=4, dropout=0.0, drop_path=0.0)
    model = SeqAttnV2Classifier(cfg).eval()
    x = torch.zeros(1, SEQ_LEN, FEATURE_DIM + 1)
    x[:, 168, FEATURE_DIM] = 1.0
    with torch.no_grad():
        out = model(x)
    assert out.shape == (1,)


def test_model_aux_shapes() -> None:
    cfg = SeqAttnV2Config(d_model=48, layers=1, heads=4, ffn_mult=2, dropout=0.0, drop_path=0.0)
    model = SeqAttnV2Classifier(cfg).eval()
    x = torch.zeros(3, SEQ_LEN, FEATURE_DIM + 1)
    x[:, 168, FEATURE_DIM] = 1.0
    logits, aux = model(x, return_aux=True)
    assert logits.shape == (3,)
    assert aux["seg_gate"].shape == (3, 7)
    assert aux["seg_cls"].shape == (3, 7, cfg.d_model)
    assert aux["valid"].shape == (3, cfg.n_real)
