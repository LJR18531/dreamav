"""ECSA v3：在 v2 的 chunk-local 注意力上增加全局 CLS、token gate、序列统计和 MIL。

相对 v2 的变化
---------------
1. **全局 CLS cross-attention**：一个可学习 query 直接对全部 256 token 做注意力，
   不再只依赖 4 个 chunk 摘要；补上跨 chunk 的长程证据。
2. **token gate**：逐 token sigmoid 门控加权和，给分类头一个可学习的稀疏证据池。
3. **序列统计旁路**：长度、invalid 比例、12 类 mnemonic 比例，直接进分类头，
   缓解短序列/无 token 区域的信息损失。
4. **top-k MIL 辅助头**：token 级 logits 的 top-k 均值作为辅助分类信号，和主头
   相加（0.2 权重）；它迫使 token 表示本身可判别，改善注意力定位。
5. 保留 v2 的 chunk-local + chunk-global 主干；不复制、不加载外部权重。
"""
from __future__ import annotations

import math
from typing import Any

import torch
import torch.nn as nn
import torch.nn.functional as F

from dreamav.features.mnemonic_vocab import MASK_ID, VOCAB_SIZE
from dreamav.models.ecsa_v2 import (
    AttentionPool,
    DropPath,
    ECSAv2,
    ECSAv2Config,
    LayerScale,
    parameter_count,
)


class ECSAv3(ECSAv2):
    def __init__(self, cfg: ECSAv2Config | None = None, **kwargs: Any) -> None:
        super().__init__(cfg, **kwargs)
        c = self.cfg
        d = c.d_model
        # 全局 CLS：一个 query 直接看全部 token。
        self.global_pool = AttentionPool(d, 1, c.heads, c.dropout)
        # 逐 token gate。
        self.gate = nn.Linear(d, 1)
        # 序列统计：12 类占比 + 长度 + invalid 比例。
        self.stats_proj = nn.Linear(c.n_categories + 2, d)
        # token 级 MIL 头。
        self.token_head = nn.Linear(d, 1)
        self.mil_topk = 16
        self.mil_scale = 0.2
        # pma(q) + chunk64 + global + gate + mean + max + stats
        self.head = nn.Sequential(
            nn.Linear((c.pma_queries + 6) * d, 2 * d),
            nn.GELU(),
            nn.Dropout(c.dropout),
            nn.Linear(2 * d, 1),
        )

    def _stats(self, ids: torch.Tensor, mask: torch.Tensor) -> torch.Tensor:
        cats = self.cat_table[ids.clamp(0, self.cfg.vocab_size - 1)]
        m = mask.to(torch.float32)
        denom = m.sum(dim=1, keepdim=True).clamp(min=1.0)
        # 一次 one-hot 统计 12 类计数，替代逐类 (cats==c)&mask 扫描。
        n_cats = self.cfg.n_categories
        selected = torch.where(mask, cats, torch.full_like(cats, n_cats))
        counts = F.one_hot(selected, num_classes=n_cats + 1)[..., :n_cats].to(torch.float32)
        counts = counts.sum(dim=1)
        length = denom / float(self.cfg.seq_len)
        invalid = (((ids == MASK_ID) & mask).to(torch.float32).sum(1, keepdim=True) / denom)
        return self.stats_proj(torch.cat([counts / denom, length, invalid], dim=-1))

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

        # chunk-local 主干
        c, l, d = self.cfg.n_chunks, self.cfg.seq_len // self.cfg.n_chunks, self.cfg.d_model
        xc = x.view(-1, c, l, d).reshape(-1, l, d)
        mc = mask.view(-1, c, l).reshape(-1, l)
        need_attn = bool(return_attention and not self.training)
        attn_last = None
        for j, blk in enumerate(self.local_blocks):
            xc, attn_last = blk(
                xc, mc, need_attn=need_attn and j == len(self.local_blocks) - 1
            )
        x = xc.view(-1, c, l, d).reshape(-1, c * l, d)
        x = x * mask.unsqueeze(-1).to(x.dtype)
        x = self.norm(x)

        chunk64, pma, (pma_attn, hier_imp) = self.pool(
            x, mask, need_attention=need_attn
        )
        global_vec, global_attn = self.global_pool(x, mask)
        gate = torch.sigmoid(self.gate(x)).squeeze(-1)
        m = mask.to(x.dtype).unsqueeze(-1)
        gate_sum = (x * gate.unsqueeze(-1) * m).sum(1) / m.sum(1).clamp(min=1.0)
        mean = (x * m).sum(1) / m.sum(1).clamp(min=1.0)
        maxv = x.masked_fill(~mask.unsqueeze(-1), -1e9).max(dim=1).values
        maxv = torch.where(mask.any(dim=1, keepdim=True), maxv, torch.zeros_like(maxv))
        stats = self._stats(ids, mask)
        feat = torch.cat([pma, chunk64, global_vec, gate_sum, mean, maxv, stats], dim=-1)
        main = self.head(feat).squeeze(1)

        # top-k MIL 辅助头
        tok = self.token_head(x).squeeze(-1)
        tok = tok.masked_fill(~mask, -1e9)
        k = min(self.mil_topk, tok.shape[1])
        vals = torch.topk(tok, k, dim=1).values
        valid = vals > -1e8
        mil = (vals * valid).sum(dim=1) / valid.sum(dim=1).clamp(min=1)
        logits = main + self.mil_scale * mil

        if not return_attention:
            return logits
        pma_imp = pma_attn.mean(dim=(1, 2))
        g_imp = global_attn.mean(dim=(1, 2))
        g_imp = g_imp / g_imp.sum(dim=-1, keepdim=True).clamp(min=1e-6)
        gate_imp = gate / gate.sum(dim=-1, keepdim=True).clamp(min=1e-6)
        imp = 0.35 * pma_imp + 0.30 * hier_imp + 0.20 * g_imp + 0.15 * gate_imp
        imp = imp.masked_fill(~mask, 0.0)
        imp = imp / imp.sum(dim=-1, keepdim=True).clamp(min=1e-6)
        return logits, {
            "token_importance": imp,
            "pma_attn": pma_attn,
            "global_attn": global_attn,
            "gate": gate,
            "hier_importance": hier_imp,
            "attn_last": attn_last,
            "main_logits": main,
            "mil_logits": mil,
        }


if __name__ == "__main__":
    m = ECSAv3(ECSAv2Config(d_model=64, layers=4, dropout=0.05))
    x = torch.randint(1, 875, (4, 256))
    y = m(x)
    print("params", parameter_count(m), "logits", y.shape)
    y, aux = m(x, return_attention=True)
    print({k: (v.shape if hasattr(v, "shape") else v) for k, v in aux.items()})
