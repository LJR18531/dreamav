"""PE 段感知双向 Transformer（seq_attn v2）。

相对 v1（TriGate 因果线性注意力）的核心改动
------------------------------------------------
1. **双向全注意力**：PE 的节区/导入/字节窗口/头部/目录不是时间序列，v1 的因果
   mask 让前面的 token 看不到后面的安全目录/调试目录；v2 用 key-padding mask
   做双向 self-attention（176 token，CPU 上仍是小矩阵）。
2. **段类型 + 段内位置**：不再用全局绝对位置，改为 7 类段嵌入
   （section/dll/func/window/header/dir/summary）+ 段内相对序号，减少对固定
   token 序号的过拟合；每段额外一个可学习 CLS token，参与全局注意力。
3. **有效位**：tokenizer v2 第 32 维 valid，padding 与真实零值分开；注意力/池化
   都按 key mask 屏蔽。
4. **注意力池化（PMA）+ 段门控**：用 4 个可学习 query 对真实 token 做
   multi-head attention pooling，再与 7 个段 CLS 的门控加权和、masked max
   拼接；替代 v1 的 mean+max。
5. **Q/K LayerNorm**：稳定 fp16 输入与深层的注意力 logits；ONNX 可导出。
6. 训练侧配套：token/特征/整段 dropout、校验和/调试目录等 shortcut 的反事实
   增广、一致性损失、温度校准与 shortcut probe 评估（见 tools/train_seq_attn_v2.py）。

设计边界：仍然是并列证据线，不替换树/CNN；推理接口与 v1 相同（单 logit）。
"""

from __future__ import annotations

import json
import math
import warnings
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from dreamav.features.seq_tokenizer_v2 import (
    FEATURE_DIM,
    N_SEGMENTS,
    SEQ_LEN,
    TRAILER_START,
    segment_ids,
    within_positions,
)

__all__ = [
    "SeqAttnV2Config",
    "SeqAttnV2Classifier",
    "SegmentBlock",
    "CrossAttentionPool",
    "parameter_count",
    "save_model",
    "load_model",
    "export_onnx",
    "self_test",
]


@dataclass
class SeqAttnV2Config:
    token_dim: int = FEATURE_DIM
    seq_len: int = SEQ_LEN
    n_real: int = TRAILER_START
    n_segments: int = N_SEGMENTS
    d_model: int = 128
    layers: int = 4
    heads: int = 8
    ffn_mult: int = 4
    dropout: float = 0.1
    drop_path: float = 0.1
    layer_scale: float = 1e-2
    pma_queries: int = 4
    pma_heads: int = 4
    head_dim: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "SeqAttnV2Config":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in payload.items() if k in known})

    def __post_init__(self) -> None:
        if self.head_dim <= 0:
            if self.d_model % self.heads != 0:
                raise ValueError(f"d_model={self.d_model} 不能被 heads={self.heads} 整除")
            self.head_dim = self.d_model // self.heads
        if self.head_dim * self.heads != self.d_model:
            raise ValueError("head_dim * heads 必须等于 d_model")
        if self.n_real != TRAILER_START:
            raise ValueError(f"n_real 必须等于 tokenizer v2 的 {TRAILER_START}")
        if self.d_model % self.pma_heads != 0:
            raise ValueError("d_model 必须能被 pma_heads 整除")


def parameter_count(module: nn.Module, trainable_only: bool = True) -> int:
    return sum(p.numel() for p in module.parameters() if (p.requires_grad or not trainable_only))


class DropPath(nn.Module):
    def __init__(self, drop_prob: float = 0.0) -> None:
        super().__init__()
        self.drop_prob = float(drop_prob)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        if self.drop_prob <= 0.0 or not self.training:
            return x
        keep = 1.0 - self.drop_prob
        shape = (x.shape[0],) + (1,) * (x.ndim - 1)
        mask = torch.empty(shape, device=x.device, dtype=x.dtype).bernoulli_(keep)
        return x * mask / keep


class LayerScale(nn.Module):
    def __init__(self, dim: int, init: float = 1e-2) -> None:
        super().__init__()
        self.gamma = nn.Parameter(torch.full((dim,), float(init)))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return x * self.gamma


class MultiHeadSelfAttention(nn.Module):
    """双向 MHA + key padding mask；ONNX 友好的显式 matmul/softmax。"""

    def __init__(self, d_model: int, heads: int, dropout: float = 0.0) -> None:
        super().__init__()
        if d_model % heads != 0:
            raise ValueError("d_model 不能被 heads 整除")
        self.d_model = d_model
        self.heads = heads
        self.d_head = d_model // heads
        self.qkv = nn.Linear(d_model, 3 * d_model)
        self.out = nn.Linear(d_model, d_model)
        self.q_norm = nn.LayerNorm(self.d_head)
        self.k_norm = nn.LayerNorm(self.d_head)
        self.attn_drop = nn.Dropout(dropout)
        self.proj_drop = nn.Dropout(dropout)

    def forward(self, x: torch.Tensor, key_mask: torch.Tensor) -> torch.Tensor:
        b, n, _ = x.shape
        qkv = self.qkv(x).view(b, n, 3, self.heads, self.d_head)
        q, k, v = qkv.permute(2, 0, 3, 1, 4)  # (B,H,N,Dh)
        q = self.q_norm(q)
        k = self.k_norm(k)
        attn = torch.matmul(q, k.transpose(-1, -2)) / math.sqrt(self.d_head)
        attn = attn.masked_fill(~key_mask[:, None, None, :], -1e9)
        attn = F.softmax(attn, dim=-1)
        attn = self.attn_drop(attn)
        out = torch.matmul(attn, v)  # (B,H,N,Dh)
        out = out.transpose(1, 2).reshape(b, n, self.d_model)
        return self.proj_drop(self.out(out))


class SegmentBlock(nn.Module):
    def __init__(self, cfg: SeqAttnV2Config) -> None:
        super().__init__()
        d = cfg.d_model
        self.norm1 = nn.LayerNorm(d)
        self.attn = MultiHeadSelfAttention(d, cfg.heads, cfg.dropout)
        self.scale1 = LayerScale(d, cfg.layer_scale)
        self.norm2 = nn.LayerNorm(d)
        hidden = int(d * cfg.ffn_mult)
        self.ffn = nn.Sequential(
            nn.Linear(d, hidden),
            nn.GELU(),
            nn.Dropout(cfg.dropout),
            nn.Linear(hidden, d),
        )
        self.scale2 = LayerScale(d, cfg.layer_scale)
        self.drop_path = DropPath(cfg.drop_path)

    def forward(self, x: torch.Tensor, key_mask: torch.Tensor) -> torch.Tensor:
        x = x + self.drop_path(self.scale1(self.attn(self.norm1(x), key_mask)))
        x = x + self.drop_path(self.scale2(self.ffn(self.norm2(x))))
        return x


class CrossAttentionPool(nn.Module):
    """PMA：Q 个可学习 query 对真实 token 做 multi-head attention pooling。"""

    def __init__(self, d_model: int, queries: int = 4, heads: int = 4, dropout: float = 0.0) -> None:
        super().__init__()
        if d_model % heads != 0:
            raise ValueError("d_model 不能被 heads 整除")
        self.d_model = d_model
        self.queries = queries
        self.heads = heads
        self.d_head = d_model // heads
        self.query = nn.Parameter(torch.randn(queries, d_model) * 0.02)
        self.q_proj = nn.Linear(d_model, d_model)
        self.kv_proj = nn.Linear(d_model, 2 * d_model)
        self.out = nn.Linear(d_model, d_model)
        self.norm = nn.LayerNorm(d_model)
        self.drop = nn.Dropout(dropout)

    def forward(self, x: torch.Tensor, key_mask: torch.Tensor) -> torch.Tensor:
        b = x.shape[0]
        q = self.q_proj(self.query).view(self.queries, self.heads, self.d_head)
        q = q.permute(1, 0, 2).unsqueeze(0).expand(b, -1, -1, -1)  # (B,H,Q,Dh)
        kv = self.kv_proj(x).view(b, x.shape[1], 2, self.heads, self.d_head)
        k, v = kv.permute(2, 0, 3, 1, 4)  # (B,H,N,Dh)
        attn = torch.matmul(q, k.transpose(-1, -2)) / math.sqrt(self.d_head)
        attn = attn.masked_fill(~key_mask[:, None, None, :], -1e9)
        attn = F.softmax(attn, dim=-1)
        attn = self.drop(attn)
        out = torch.matmul(attn, v)  # (B,H,Q,Dh)
        out = out.transpose(1, 2).reshape(b, self.queries, self.d_model)
        out = self.out(out)
        return self.norm(out).reshape(b, -1)


class SeqAttnV2Classifier(nn.Module):
    """192×33 token -> 1 logit；段感知双向 Transformer。"""

    def __init__(self, cfg: SeqAttnV2Config | None = None, **kwargs: Any) -> None:
        super().__init__()
        if cfg is None:
            cfg = SeqAttnV2Config(**kwargs)
        self.cfg = cfg
        d = cfg.d_model
        self.register_buffer("seg_ids", torch.from_numpy(segment_ids().astype(np.int64)), persistent=False)
        self.register_buffer("within_pos", torch.from_numpy(within_positions().astype(np.int64)), persistent=False)
        self.token_norm = nn.LayerNorm(cfg.token_dim)
        self.embed = nn.Linear(cfg.token_dim, d)
        self.type_emb = nn.Embedding(cfg.n_segments + 1, d)  # 最后一类给段 CLS
        self.pos_emb = nn.Embedding(64, d)
        nn.init.normal_(self.type_emb.weight, std=0.02)
        nn.init.normal_(self.pos_emb.weight, std=0.02)
        self.cls_tokens = nn.Parameter(torch.randn(cfg.n_segments, d) * 0.02)
        self.blocks = nn.ModuleList([SegmentBlock(cfg) for _ in range(cfg.layers)])
        self.norm = nn.LayerNorm(d)
        self.pool = CrossAttentionPool(d, cfg.pma_queries, cfg.pma_heads, cfg.dropout)
        self.seg_gate = nn.Linear(d, 1)
        self.head = nn.Sequential(
            nn.Linear((cfg.pma_queries + 2) * d, 2 * d),
            nn.GELU(),
            nn.Dropout(cfg.dropout),
            nn.Linear(2 * d, 1),
        )

    def _embed(self, tokens: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        b = tokens.shape[0]
        real = tokens[:, : self.cfg.n_real]
        feat = real[..., : self.cfg.token_dim]
        valid = real[..., self.cfg.token_dim] > 0.5  # (B, Nreal)
        seg = self.seg_ids[: self.cfg.n_real]
        pos = self.within_pos[: self.cfg.n_real]
        x = self.embed(self.token_norm(feat)) + self.type_emb(seg).unsqueeze(0) + self.pos_emb(pos).unsqueeze(0)
        cls_type = torch.full((b, self.cfg.n_segments), self.cfg.n_segments, dtype=torch.long, device=tokens.device)
        cls_pos = torch.zeros_like(cls_type)
        cls = self.cls_tokens.unsqueeze(0) + self.type_emb(cls_type) + self.pos_emb(cls_pos)
        x = torch.cat([x, cls], dim=1)
        mask = torch.cat([valid, torch.ones((b, self.cfg.n_segments), dtype=torch.bool, device=tokens.device)], dim=1)
        return x, mask

    def forward(self, tokens: torch.Tensor, return_aux: bool = False):
        if tokens.ndim != 3 or tokens.shape[1] != self.cfg.seq_len or tokens.shape[2] != self.cfg.token_dim + 1:
            raise ValueError(
                f"输入形状 {tuple(tokens.shape)} 与 ({self.cfg.seq_len}, {self.cfg.token_dim + 1}) 不符"
            )
        tokens = tokens.to(torch.float32)
        x, key_mask = self._embed(tokens)
        for block in self.blocks:
            x = block(x, key_mask)
        x = self.norm(x)
        real_out = x[:, : self.cfg.n_real]
        cls_out = x[:, self.cfg.n_real :]
        valid = key_mask[:, : self.cfg.n_real]
        pma = self.pool(real_out, valid)
        gates = torch.sigmoid(self.seg_gate(cls_out))  # (B,S,1)
        seg = (cls_out * gates).sum(dim=1) / gates.sum(dim=1).clamp_min(1e-6)
        has_valid = valid.any(dim=1, keepdim=True)  # (B,1)
        masked_max = real_out.masked_fill(~valid.unsqueeze(-1), -1e4).max(dim=1).values
        # 全无效（非 PE / 全零输入）必须输出 logit=0，绝不能把 -1e4 或段 CLS
        # 的任意表示送进分类头；ONNX 导出也会用混合 valid 的 dummy 复验。
        masked_max = masked_max * has_valid.float()
        logits = self.head(torch.cat([seg, pma, masked_max], dim=-1)).squeeze(-1)
        logits = logits * has_valid.float().squeeze(-1)
        if return_aux:
            return logits, {"seg_gate": gates.squeeze(-1), "seg_cls": cls_out, "valid": valid}
        return logits

    def predict_proba(self, tokens: torch.Tensor) -> torch.Tensor:
        """推理便捷接口：eval + inference_mode + sigmoid。"""
        was_training = self.training
        self.eval()
        try:
            with torch.inference_mode():
                return torch.sigmoid(self.forward(tokens))
        finally:
            if was_training:
                self.train()

    @property
    def num_parameters(self) -> int:
        return parameter_count(self)


# ---------------------------------------------------------------- 持久化 / 导出
def save_model(model: SeqAttnV2Classifier, path: Path | str, meta: dict[str, Any] | None = None) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    torch.save(
        {
            "state_dict": model.state_dict(),
            "config": model.cfg.to_dict(),
            "meta": meta or {},
            "format": "dreamav.seq_attn.v2",
        },
        path,
    )


def load_model(path: Path | str, map_location: str = "cpu") -> SeqAttnV2Classifier:
    payload = torch.load(path, map_location=map_location, weights_only=True)
    model = SeqAttnV2Classifier(SeqAttnV2Config.from_dict(payload["config"]))
    model.load_state_dict(payload["state_dict"])
    model.eval()
    return model


def export_onnx(
    model: SeqAttnV2Classifier,
    path: Path | str,
    seq_len: int | None = None,
    opset: int = 17,
    verify: bool = True,
) -> dict[str, Any]:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    seq_len = int(seq_len or model.cfg.seq_len)
    was_training = model.training
    model.eval()
    # 混合 valid 的真实形状 dummy：全零输入会命中 all-masked 保护，不能用来
    # 验证正常样本的 ONNX 数值一致性。
    dummy = torch.rand(2, seq_len, model.cfg.token_dim + 1, dtype=torch.float32) * 0.5
    dummy[:, :, model.cfg.token_dim] = 0.0
    dummy[:, 144:169, model.cfg.token_dim] = 1.0  # header/dir/summary 必有效
    dummy[:, 0:4, model.cfg.token_dim] = 1.0     # 少量节区 token
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            torch.onnx.export(
                model,
                dummy,
                str(path),
                input_names=["tokens"],
                output_names=["logit"],
                opset_version=opset,
                do_constant_folding=True,
                dynamic_axes={"tokens": {0: "batch"}, "logit": {0: "batch"}},
                dynamo=False,
            )
        except TypeError:
            torch.onnx.export(
                model,
                dummy,
                str(path),
                input_names=["tokens"],
                output_names=["logit"],
                opset_version=opset,
                do_constant_folding=True,
                dynamic_axes={"tokens": {0: "batch"}, "logit": {0: "batch"}},
            )
    info = {
        "path": str(path),
        "size_bytes": int(path.stat().st_size),
        "size_mb": round(path.stat().st_size / 1e6, 2),
        "size_mib": round(path.stat().st_size / (1024 * 1024), 2),
        "opset": opset,
        "seq_len": seq_len,
    }
    if verify:
        import onnxruntime as ort

        model.eval()
        sess = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
        out = sess.run(None, {"tokens": dummy.numpy()})[0].reshape(-1)
        with torch.no_grad():
            ref = model(dummy).detach().numpy().reshape(-1)
        info["max_abs_diff"] = float(np.max(np.abs(out - ref)))
        info["verified"] = bool(np.allclose(out, ref, atol=1e-4, rtol=0.0))
        # 动态 batch：1/17/64 都要过
        dyn = []
        for bs in (1, 17, 64):
            d = dummy[:1].expand(bs, -1, -1).contiguous()
            o = sess.run(None, {"tokens": d.numpy()})[0].reshape(-1)
            with torch.no_grad():
                r = model(d).detach().numpy().reshape(-1)
            dyn.append({"batch": bs, "max_abs_diff": float(np.max(np.abs(o - r))),
                        "ok": bool(np.allclose(o, r, atol=1e-4, rtol=0.0))})
        info["dynamic_batch"] = dyn
        info["verified"] = bool(info["verified"] and all(x["ok"] for x in dyn))
    if was_training:
        model.train()
    return info


def self_test(verbose: bool = True) -> dict[str, Any]:
    torch.manual_seed(0)
    cfg = SeqAttnV2Config(d_model=64, layers=2, heads=4, dropout=0.1, drop_path=0.1)
    model = SeqAttnV2Classifier(cfg)
    model.train()
    x = torch.randn(4, SEQ_LEN, FEATURE_DIM + 1)
    x[..., FEATURE_DIM] = (x[..., FEATURE_DIM] > 0).float()
    logits = model(x)
    assert logits.shape == (4,), logits.shape
    y = torch.tensor([0.0, 1.0, 0.0, 1.0])
    loss = F.binary_cross_entropy_with_logits(logits, y)
    assert torch.isfinite(loss), loss
    loss.backward()
    grad_norm = 0.0
    for name, p in model.named_parameters():
        if p.grad is not None:
            assert torch.isfinite(p.grad).all(), f"{name} 梯度非有限"
            grad_norm += float(p.grad.norm()) ** 2
    assert grad_norm > 0
    model.eval()
    with torch.no_grad():
        zero = model(torch.zeros(3, SEQ_LEN, FEATURE_DIM + 1))
    assert torch.isfinite(zero).all(), zero
    # 全无效必须严格输出 0 logit（非 PE / 解析失败的安全兜底）
    assert torch.allclose(zero, torch.zeros_like(zero), atol=1e-6), zero
    result = {
        "ok": True,
        "config": cfg.to_dict(),
        "parameters": model.num_parameters,
        "checks": ["forward/backward finite", "zero input finite", "all-masked finite"],
    }
    if verbose:
        print(f"[seq_attn_v2] self_test OK 参数量 {model.num_parameters:,}")
    return result


if __name__ == "__main__":
    self_test()
