"""EntropyMap 分支：512 维滑窗熵曲线 → 1D 深度可分离卷积 → 128 维。

与参考实现 ``Bitremal/components/EntropyMap.py`` 的差异：参考 forward 接受
``(B, L, 1)`` 形状，本工程特征向量是 ``(B, L)``，所以内部做 ``unsqueeze(1)``；
参考通道 1→64→128，V4 相同，V5 压到 1→32→64（docs/V5_VISION_OPT.md）。
``channels`` 缺省仍是 V4 的 (64,128)，保证 V4 旧模型权重可原样加载。
"""

from __future__ import annotations

from collections.abc import Sequence

import torch
from torch import nn

DEFAULT_ENTROPY_DIM = 512  # V5 特征维度；编码器本身与输入长度无关（adaptive pool）


class EntropyMapEncoder(nn.Module):
    def __init__(self, output_dim: int = 128, channels: Sequence[int] | None = None) -> None:
        super().__init__()
        self.output_dim = output_dim
        mid, out = (int(x) for x in (channels if channels is not None else (64, 128)))
        self.channels = (mid, out)
        self.proj = nn.Conv1d(1, mid, kernel_size=1)
        self.conv = nn.Sequential(
            nn.Conv1d(mid, mid, kernel_size=3, padding=1, groups=mid),
            nn.BatchNorm1d(mid),
            nn.GELU(),
            nn.Conv1d(mid, out, kernel_size=1),
            nn.BatchNorm1d(out),
            nn.GELU(),
        )
        self.pool = nn.AdaptiveAvgPool1d(1)
        self.head = nn.Linear(out, output_dim)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        if x.dim() == 2:
            x = x.unsqueeze(1)  # (B, L) -> (B, 1, L)
        x = self.proj(x)
        x = self.conv(x)
        x = self.pool(x).squeeze(-1)
        return self.head(x)
