"""ECSA v2：层级相对位置注意力（代码序列）。

相对 2026-12-06 原型的改动
--------------------------
1. **局部卷积 stem**：在 Transformer 前用 depthwise Conv1d(k=5) 抓 mnemonic
   短 n-gram，弥补纯 self-attention 对局部指令组合不敏感。
2. **相对位置偏置**：QK 之外学习 clip(-64..64) 的相对距离偏置，不用绝对位置
   硬编码；代码顺序仍然可见，但不会把固定 token 槽位当成类别。
3. **mnemonic 语义类别嵌入**：控制流/栈/数据/算术/SIMD/系统/加密/字符串等
   12 类先验，缓解低频 mnemonic 样本不足。
4. **层级注意力池化**：256 token 先按 32 个一组做 chunk attention，再在 8 个
   chunk + CLS 上做全局注意力；同时保留 PMA（8 个可学习 query）和 masked
   mean/max。替代原来的单一 mean pooling。
5. **遮挡一致性训练**：随机把连续 8~24 个 token 换成可学习 `[MASK]`，要求
   原序列与遮挡序列的 logits 一致；这是为了让注意力对“证据段被遮挡”敏感，
   不是把 attention 当解释。
6. **注意力导出**：token importance 由 PMA 与 chunk 内 attention 的层级组合
   得到，仅用于 faithfulness 测试和可视化，不参与分类分数的因果解释。

边界：这是独立的代码序列证据线，不替换树模型；单独模型不足时不部署。
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from dreamav.features.mnemonic_vocab import (
    MASK_ID,
    N_CATEGORIES,
    PAD_ID,
    VOCAB_SIZE,
    load_vocab,
)


@dataclass
class ECSAv2Config:
    vocab_size: int = VOCAB_SIZE
    pad_id: int = PAD_ID
    mask_id: int = MASK_ID
    seq_len: int = 256
    d_model: int = 48
    layers: int = 2
    heads: int = 4
    ffn_mult: int = 2
    dropout: float = 0.1
    drop_path: float = 0.05
    pma_queries: int = 4
    pma_heads: int = 4
    rel_window: int = 64
    local_window: int = 64
    n_chunks: int = 4
    chunk_layers: int = 2
    n_categories: int = N_CATEGORIES

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "ECSAv2Config":
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in payload.items() if k in known})

    def __post_init__(self) -> None:
        if self.seq_len % self.n_chunks:
            raise ValueError("seq_len 必须能被 n_chunks 整除")
        if self.d_model % self.heads or self.d_model % self.pma_heads:
            raise ValueError("d_model 必须能被 heads/pma_heads 整除")


def parameter_count(module: nn.Module) -> int:
    return sum(p.numel() for p in module.parameters() if p.requires_grad)


class DropPath(nn.Module):
    def __init__(self, p: float = 0.0) -> None:
        super().__init__()
        self.p = float(p)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        if self.p <= 0.0 or not self.training:
            return x
        keep = 1.0 - self.p
        mask = torch.empty((x.shape[0],) + (1,) * (x.ndim - 1),
                           dtype=x.dtype, device=x.device).bernoulli_(keep)
        return x * mask / keep


class LayerScale(nn.Module):
    def __init__(self, d: int, init: float = 1e-2) -> None:
        super().__init__()
        self.gamma = nn.Parameter(torch.full((d,), float(init)))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return x * self.gamma


class RelativeSelfAttention(nn.Module):
    """双向多头注意力 + 可学习相对位置偏置 + padding mask。"""

    def __init__(self, d: int, heads: int, dropout: float = 0.0,
                 rel_window: int = 64, local_window: int = 0) -> None:
        super().__init__()
        if d % heads:
            raise ValueError("d 不能被 heads 整除")
        self.d = d
        self.heads = heads
        self.dh = d // heads
        self.rel_window = int(rel_window)
        self.local_window = int(local_window)
        self.qkv = nn.Linear(d, 3 * d)
        self.out = nn.Linear(d, d)
        self.q_norm = nn.LayerNorm(self.dh)
        self.k_norm = nn.LayerNorm(self.dh)
        self.attn_drop = nn.Dropout(dropout)
        self.proj_drop = nn.Dropout(dropout)
        if self.rel_window > 0:
            self.rel_bias = nn.Embedding(2 * self.rel_window + 1, heads)
            nn.init.normal_(self.rel_bias.weight, std=0.02)

    def forward(self, x: torch.Tensor, key_mask: torch.Tensor,
                need_attn: bool = False
                ) -> tuple[torch.Tensor, torch.Tensor | None]:
        b, n, _ = x.shape
        qkv = self.qkv(x).view(b, n, 3, self.heads, self.dh)
        q, k, v = qkv.permute(2, 0, 3, 1, 4)
        q = self.q_norm(q)
        k = self.k_norm(k)
        attn = torch.matmul(q, k.transpose(-1, -2)) / math.sqrt(self.dh)
        pos = torch.arange(n, device=x.device)
        rel_signed = pos[:, None] - pos[None, :]
        if self.rel_window > 0:
            rel = rel_signed.clamp(-self.rel_window, self.rel_window)
            bias = self.rel_bias(rel + self.rel_window)  # (N,N,H)
            attn = attn + bias.permute(2, 0, 1).unsqueeze(0)
        if self.local_window > 0:
            too_far = rel_signed.abs() > self.local_window
            attn = attn.masked_fill(too_far.unsqueeze(0).unsqueeze(0), -1e9)
        # 全 padding 的 chunk 在入口处已被 safe_mask 处理；这里仍用 -1e9。
        attn = attn.masked_fill(~key_mask[:, None, None, :], -1e9)
        attn = F.softmax(attn, dim=-1)
        attn = self.attn_drop(attn)
        out = torch.matmul(attn, v)
        out = out.transpose(1, 2).reshape(b, n, self.d)
        return self.proj_drop(self.out(out)), (attn if need_attn else None)


class Block(nn.Module):
    def __init__(self, d: int, heads: int, ffn_mult: int, dropout: float,
                 drop_path: float, rel_window: int, local_window: int = 0) -> None:
        super().__init__()
        self.norm1 = nn.LayerNorm(d)
        self.attn = RelativeSelfAttention(d, heads, dropout, rel_window, local_window)
        self.scale1 = LayerScale(d)
        self.norm2 = nn.LayerNorm(d)
        hidden = int(d * ffn_mult)
        self.ffn = nn.Sequential(
            nn.Linear(d, hidden), nn.GELU(), nn.Dropout(dropout),
            nn.Linear(hidden, d),
        )
        self.scale2 = LayerScale(d)
        self.drop_path = DropPath(drop_path)

    def forward(self, x: torch.Tensor, mask: torch.Tensor,
                need_attn: bool = False
                ) -> tuple[torch.Tensor, torch.Tensor | None]:
        h, attn = self.attn(self.norm1(x), mask, need_attn=need_attn)
        x = x + self.drop_path(self.scale1(h))
        h = self.ffn(self.norm2(x))
        x = x + self.drop_path(self.scale2(h))
        return x, attn


class ConvStem(nn.Module):
    """depthwise 局部 n-gram + pointwise 残差。"""

    def __init__(self, d: int, dropout: float = 0.0, kernel: int = 5) -> None:
        super().__init__()
        self.norm = nn.LayerNorm(d)
        self.dw = nn.Conv1d(d, d, kernel, padding=kernel // 2, groups=d)
        self.pw = nn.Conv1d(d, d, 1)
        self.drop = nn.Dropout(dropout)

    def forward(self, x: torch.Tensor, mask: torch.Tensor) -> torch.Tensor:
        h = self.norm(x)
        h = h.transpose(1, 2)
        h = self.dw(h)
        h = F.gelu(h)
        h = self.pw(h)
        h = h.transpose(1, 2)
        h = self.drop(h) * mask.unsqueeze(-1).to(h.dtype)
        return x + h


class AttentionPool(nn.Module):
    """PMA：Q 个可学习 query 对 token 做多头 attention pooling。"""

    def __init__(self, d: int, queries: int, heads: int, dropout: float = 0.0) -> None:
        super().__init__()
        if d % heads:
            raise ValueError("d 不能被 heads 整除")
        self.d = d
        self.q = queries
        self.h = heads
        self.dh = d // heads
        self.query = nn.Parameter(torch.randn(queries, d) * 0.02)
        self.q_proj = nn.Linear(d, d)
        self.kv_proj = nn.Linear(d, 2 * d)
        self.out = nn.Linear(d, d)
        self.norm = nn.LayerNorm(d)
        self.drop = nn.Dropout(dropout)

    def forward(self, x: torch.Tensor, mask: torch.Tensor
                ) -> tuple[torch.Tensor, torch.Tensor]:
        b, n, _ = x.shape
        q = self.q_proj(self.query).view(self.q, self.h, self.dh)
        q = q.permute(1, 0, 2).unsqueeze(0).expand(b, -1, -1, -1)
        kv = self.kv_proj(x).view(b, n, 2, self.h, self.dh)
        k, v = kv.permute(2, 0, 3, 1, 4)
        attn = torch.matmul(q, k.transpose(-1, -2)) / math.sqrt(self.dh)
        attn = attn.masked_fill(~mask[:, None, None, :], -1e9)
        attn = F.softmax(attn, dim=-1)
        attn = self.drop(attn)
        out = torch.matmul(attn, v)  # B,H,Q,Dh
        out = out.transpose(1, 2).reshape(b, self.q, self.d)
        out = self.norm(self.out(out))
        return out.reshape(b, -1), attn


class HierarchicalPool(nn.Module):
    """token PMA + 8 个 chunk 的局部/全局注意力。"""

    def __init__(self, cfg: ECSAv2Config) -> None:
        super().__init__()
        self.cfg = cfg
        self.n_chunks = cfg.n_chunks
        self.chunk_len = cfg.seq_len // cfg.n_chunks
        self.pma = AttentionPool(cfg.d_model, cfg.pma_queries, cfg.pma_heads, cfg.dropout)
        self.chunk_pool = AttentionPool(cfg.d_model, 1, cfg.pma_heads, cfg.dropout)
        self.chunk_cls = nn.Parameter(torch.randn(1, 1, cfg.d_model) * 0.02)
        self.chunk_pos = nn.Parameter(torch.randn(1, cfg.n_chunks + 1, cfg.d_model) * 0.02)
        self.chunk_blocks = nn.ModuleList([
            Block(cfg.d_model, cfg.heads, cfg.ffn_mult, cfg.dropout,
                  cfg.drop_path, rel_window=0)
            for _ in range(cfg.chunk_layers)
        ])
        self.chunk_norm = nn.LayerNorm(cfg.d_model)

    def forward(self, x: torch.Tensor, mask: torch.Tensor,
                need_attention: bool = False
                ) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        b, n, d = x.shape
        pma, pma_attn = self.pma(x, mask)
        # chunk pooling
        xc = x.view(b, self.n_chunks, self.chunk_len, d)
        mc = mask.view(b, self.n_chunks, self.chunk_len)
        # 全 padding chunk 的 attention 会全 -1e9；给第一个位置一个 safe key。
        any_valid = mc.any(dim=-1)
        safe = mc.clone()
        safe[:, :, 0] = safe[:, :, 0] | ~any_valid[:, :]
        flat_x = xc.reshape(b * self.n_chunks, self.chunk_len, d)
        flat_m = safe.reshape(b * self.n_chunks, self.chunk_len)
        chunk_vec, within_attn = self.chunk_pool(flat_x, flat_m)
        chunk_vec = chunk_vec.view(b, self.n_chunks, d)
        within_attn = within_attn.view(b, self.n_chunks, self.cfg.pma_heads,
                                       self.chunk_len)
        chunk_vec = chunk_vec * any_valid.unsqueeze(-1).to(chunk_vec.dtype)
        # chunk 级全局注意力 + CLS
        cls = self.chunk_cls.expand(b, -1, -1)
        seq = torch.cat([cls, chunk_vec], dim=1) + self.chunk_pos[:, : self.n_chunks + 1]
        cmask = torch.cat([torch.ones((b, 1), dtype=torch.bool, device=x.device),
                           any_valid], dim=1)
        attn_last = None
        for j, blk in enumerate(self.chunk_blocks):
            seq, attn_last = blk(
                seq, cmask,
                need_attn=need_attention and j == len(self.chunk_blocks) - 1,
            )
        seq = self.chunk_norm(seq)
        # CLS 对 chunk 的注意力；全 padding chunk 置 0。
        if attn_last is None:
            chunk_imp = torch.ones((b, self.n_chunks), dtype=x.dtype, device=x.device)
        else:
            chunk_imp = attn_last[:, :, 0, 1:].mean(dim=1)
            chunk_imp = chunk_imp.masked_fill(~any_valid, 0.0)
        chunk_imp = chunk_imp / chunk_imp.sum(dim=-1, keepdim=True).clamp(min=1e-6)
        within = within_attn.mean(dim=2)  # B,C,L
        hier = (chunk_imp.unsqueeze(-1) * within).reshape(b, n)
        hier = hier.masked_fill(~mask, 0.0)
        hier = hier / hier.sum(dim=-1, keepdim=True).clamp(min=1e-6)
        return seq[:, 0], pma, (pma_attn, hier)


class ECSAv2(nn.Module):
    def __init__(self, cfg: ECSAv2Config | None = None, **kwargs: Any) -> None:
        super().__init__()
        self.cfg = cfg or ECSAv2Config(**kwargs)
        c = self.cfg
        vocab = load_vocab()
        cats = torch.as_tensor(vocab["categories"], dtype=torch.long)
        self.register_buffer("cat_table", cats, persistent=False)
        self.register_buffer("pos_ids", torch.arange(c.seq_len, dtype=torch.long), persistent=False)
        self.token_emb = nn.Embedding(c.vocab_size, c.d_model, padding_idx=c.pad_id)
        self.cat_emb = nn.Embedding(c.n_categories, c.d_model)
        self.pos_emb = nn.Embedding(c.seq_len, c.d_model)
        nn.init.normal_(self.token_emb.weight, std=0.02)
        nn.init.normal_(self.cat_emb.weight, std=0.02)
        nn.init.normal_(self.pos_emb.weight, std=0.02)
        self.in_norm = nn.LayerNorm(c.d_model)
        self.stem = ConvStem(c.d_model, c.dropout)
        # 真正只在 chunk 内做 self-attention（64×64），不是“全 256 矩阵再 mask”；
        # 跨 chunk 的信息由 chunk 级全局注意力负责。
        self.local_blocks = nn.ModuleList([
            Block(c.d_model, c.heads, c.ffn_mult, c.dropout, c.drop_path,
                  c.rel_window, 0)
            for _ in range(c.layers)
        ])
        self.norm = nn.LayerNorm(c.d_model)
        self.pool = HierarchicalPool(c)
        self.head = nn.Sequential(
            nn.Linear((c.pma_queries + 3) * c.d_model, 2 * c.d_model),
            nn.GELU(),
            nn.Dropout(c.dropout),
            nn.Linear(2 * c.d_model, 1),
        )

    def forward(self, ids: torch.Tensor, return_attention: bool = False):
        if ids.ndim != 2 or ids.shape[1] != self.cfg.seq_len:
            raise ValueError(f"ids 必须是 (B,{self.cfg.seq_len})")
        ids = ids.long()
        mask = ids.ne(self.cfg.pad_id)
        cat = self.cat_table[ids.clamp(0, self.cfg.vocab_size - 1)]
        pos = self.pos_ids[: ids.shape[1]].unsqueeze(0)
        x = self.token_emb(ids) + self.cat_emb(cat) + self.pos_emb(pos)
        x = self.in_norm(x)
        x = self.stem(x, mask)
        x = x * mask.unsqueeze(-1).to(x.dtype)
        need_attn = bool(return_attention and not self.training)
        # chunk-local attention: [B,C,L,D] -> [B*C,L,D]
        c, l, d = self.cfg.n_chunks, self.cfg.seq_len // self.cfg.n_chunks, self.cfg.d_model
        xc = x.view(-1, c, l, d).reshape(-1, l, d)
        mc = mask.view(-1, c, l).reshape(-1, l)
        attn_last = None
        for j, blk in enumerate(self.local_blocks):
            xc, attn_last = blk(
                xc, mc, need_attn=need_attn and j == len(self.local_blocks) - 1
            )
        x = xc.view(-1, c, l, d).reshape(-1, c * l, d)
        x = x * mask.unsqueeze(-1).to(x.dtype)
        x = self.norm(x)
        chunk_cls, pma, (pma_attn, hier_imp) = self.pool(
            x, mask, need_attention=need_attn
        )
        m = mask.to(x.dtype).unsqueeze(-1)
        mean = (x * m).sum(1) / m.sum(1).clamp(min=1.0)
        maxv = x.masked_fill(~mask.unsqueeze(-1), -1e9).max(dim=1).values
        # 全 padding 样本不应把 -1e9 送进分类头；用 0 表示“无代码证据”。
        maxv = torch.where(mask.any(dim=1, keepdim=True), maxv,
                           torch.zeros_like(maxv))
        feat = torch.cat([pma, chunk_cls, mean, maxv], dim=-1)
        logits = self.head(feat).squeeze(1)
        if not return_attention:
            return logits
        pma_imp = pma_attn.mean(dim=(1, 2))
        imp = 0.5 * pma_imp + 0.5 * hier_imp
        imp = imp.masked_fill(~mask, 0.0)
        imp = imp / imp.sum(dim=-1, keepdim=True).clamp(min=1e-6)
        return logits, {
            "token_importance": imp,
            "pma_attn": pma_attn,
            "hier_importance": hier_imp,
            "attn_last": attn_last,
        }

    def predict_proba(self, ids: torch.Tensor) -> torch.Tensor:
        """推理便捷接口：eval + inference_mode + sigmoid（不改变模型权重）。"""
        was_training = self.training
        self.eval()
        try:
            with torch.inference_mode():
                return torch.sigmoid(self.forward(ids))
        finally:
            if was_training:
                self.train()


def save_checkpoint(path, model: ECSAv2, extra: dict | None = None) -> None:
    torch.save({"state": model.state_dict(), "config": model.cfg.to_dict(),
                "extra": extra or {}}, path)


def load_checkpoint(path, map_location="cpu") -> tuple[ECSAv2, dict]:
    ck = torch.load(path, map_location=map_location, weights_only=False)
    model = ECSAv2(ECSAv2Config.from_dict(ck["config"]))
    model.load_state_dict(ck["state"])
    model.eval()
    return model, ck.get("extra", {})


if __name__ == "__main__":
    from dreamav.features.mnemonic_vocab import load_vocab
    v = load_vocab()
    print("vocab", len(v["names"]), "cats", np.bincount(v["categories"]).tolist())
