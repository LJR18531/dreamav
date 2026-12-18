"""AssemblyList 分支：512 条指令 id → Embedding → 1D 压缩卷积 → GRU → Transformer → 128 维。

参考实现 ``Bitremal/components/AssemblyList.py`` 的裁剪（均记录在 docs/V4_VISION.md，
V5 继续减宽的数据在 docs/V5_VISION_OPT.md）：

1. Embedding 96 维（V4 128，参考 192）。
2. ``DConvCompress`` stride 16（参考 4）→ 32 个时间步（参考 128），减少 GRU 的
   串行步数——CPU 上 GRU 是这条分支的主要瓶颈。
3. GRU 单层 64 隐层（V4 单层 96，参考 2 层 192）。
4. Transformer 1 层 / 4 头 / 64 维 MLP×2（V4 96 维 MLP×4），最后线性投影回 128 维。
   参考配置实测这条分支只有 37 samples/s，裁剪后约 90 samples/s。

指令 id 的语义见 ``features.py``：0=pad，1..2047 = ``mnemonic|操作数形态`` 的稳定哈希桶。
"""

from __future__ import annotations

from typing import Any

import torch
from torch import nn

from .rawbyte import TransformerEncoderBlock

# V5 配置（docs/V5_VISION_OPT.md）：嵌入 96 维、GRU 64、TF 64 维 1 层 MLP×2。
# ``mlp_ratio`` 不写进默认值：缺省按 V4 的 4.0 取，保证 V4 旧模型可加载。
DEFAULT_ASM_CFG: dict[str, Any] = {
    "vocab": 2048,
    "seq_len": 512,
    "embed_dim": 96,
    "compress_kernel": 31,
    "compress_stride": 16,
    "gru_hidden": 64,
    "gru_layers": 1,
    "tf_dim": 64,
    "tf_depth": 1,
    "tf_heads": 4,
    "dropout": 0.1,
    "pad_id": 0,
}


class DConvCompress(nn.Module):
    """深度可分离 1D 卷积降采样 + 逐点卷积。"""

    def __init__(self, channels: int, kernel_size: int = 31, stride: int = 4) -> None:
        super().__init__()
        padding = kernel_size // 2
        self.dwconv = nn.Conv1d(channels, channels, kernel_size=kernel_size, stride=stride, padding=padding, groups=channels)
        self.norm1 = nn.BatchNorm1d(channels)
        self.act = nn.GELU()
        self.pwconv = nn.Conv1d(channels, channels, kernel_size=1)
        self.norm2 = nn.BatchNorm1d(channels)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = self.act(self.norm1(self.dwconv(x)))
        x = self.act(self.norm2(self.pwconv(x)))
        return x


class AssemblyListEmbedding(nn.Module):
    def __init__(self, vocab_size: int = 2048, embed_dim: int = 192, seq_len: int = 512) -> None:
        super().__init__()
        self.vocab_size = vocab_size
        self.embed_dim = embed_dim
        self.seq_len = seq_len
        self.embedding = nn.Embedding(vocab_size, embed_dim)
        nn.init.normal_(self.embedding.weight, mean=0.0, std=0.02)

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        if input_ids.shape[-1] != self.seq_len:
            raise ValueError(f"Input length must be {self.seq_len}, got {input_ids.shape[-1]}")
        return self.embedding(input_ids).permute(0, 2, 1).contiguous()


class AssemblyListBackbone(nn.Module):
    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        super().__init__()
        cfg = {**DEFAULT_ASM_CFG, **(cfg or {})}
        self.cfg = cfg
        embed_dim = cfg["embed_dim"]
        self.compress = DConvCompress(embed_dim, kernel_size=cfg["compress_kernel"], stride=cfg["compress_stride"])
        steps = cfg["seq_len"] // cfg["compress_stride"]
        self.num_tokens = steps
        self.gru = nn.GRU(
            embed_dim,
            cfg["gru_hidden"],
            num_layers=cfg["gru_layers"],
            batch_first=True,
            dropout=cfg["dropout"] if cfg["gru_layers"] > 1 else 0.0,
        )
        self.proj = nn.Linear(cfg["gru_hidden"], cfg["tf_dim"])
        self.cls_token = nn.Parameter(torch.zeros(1, 1, cfg["tf_dim"]))
        self.pos_embed = nn.Parameter(torch.zeros(1, steps + 1, cfg["tf_dim"]))
        nn.init.trunc_normal_(self.cls_token, std=0.02)
        nn.init.trunc_normal_(self.pos_embed, std=0.02)
        self.tf_blocks = nn.Sequential(
            *[
                TransformerEncoderBlock(
                    cfg["tf_dim"],
                    cfg["tf_heads"],
                    mlp_ratio=float(cfg.get("mlp_ratio", 4.0)),
                    drop=cfg["dropout"],
                    attn_drop=cfg["dropout"],
                    drop_path=0.1 * i / max(cfg["tf_depth"] - 1, 1),
                )
                for i in range(cfg["tf_depth"])
            ]
        )
        self.norm = nn.LayerNorm(cfg["tf_dim"])
        # 分支输出恒为 128 维，保证四路 concat 的 512 维与融合头解耦
        self.out_proj = nn.Linear(cfg["tf_dim"], 128) if cfg["tf_dim"] != 128 else nn.Identity()

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = self.compress(x)
        x = x.permute(0, 2, 1)
        x, _ = self.gru(x)
        x = self.proj(x)
        cls = self.cls_token.expand(x.shape[0], -1, -1)
        x = torch.cat([cls, x], dim=1) + self.pos_embed
        x = self.tf_blocks(x)
        return self.out_proj(self.norm(x)[:, 0])


class AssemblyListModel(nn.Module):
    """汇编分支：指令 id (B,512) → 128 维特征（可选 2 类辅助头）。"""

    def __init__(self, cfg: dict[str, Any] | None = None, num_classes: int | None = None) -> None:
        super().__init__()
        self.cfg = {**DEFAULT_ASM_CFG, **(cfg or {})}
        self.embedding = AssemblyListEmbedding(self.cfg["vocab"], self.cfg["embed_dim"], self.cfg["seq_len"])
        self.backbone = AssemblyListBackbone(self.cfg)
        self.head = nn.Linear(128, num_classes) if num_classes else None

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        feat = self.backbone(self.embedding(input_ids))
        return self.head(feat) if self.head is not None else feat
