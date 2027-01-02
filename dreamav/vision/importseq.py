"""ImportTable 分支：512 维导入表哈希向量 → 1D 深度可分离卷积 → 128 维。

与参考实现 ``Bitremal/components/ImportTable.py`` 的差异：参考输入形状
``(B, L, 1)``，这里输入 ``(B, L)`` 并在内部 unsqueeze；核大小 5、通道
1→32→64（V5，参考/V4 为 64→128）。``channels`` 缺省仍是 (64,128)，保证
V4 旧模型权重可原样加载。输入向量的构造（DLL/函数名哈希 + log1p 归一化）
见 features.py。
"""

from __future__ import annotations

from collections.abc import Sequence

import torch
from torch import nn

DEFAULT_IMPORT_DIM = 512


class ImportTableEncoder(nn.Module):
    def __init__(self, output_dim: int = 128, channels: Sequence[int] | None = None) -> None:
        super().__init__()
        self.output_dim = output_dim
        mid, out = (int(x) for x in (channels if channels is not None else (64, 128)))
        self.channels = (mid, out)
        self.proj = nn.Conv1d(1, mid, kernel_size=1)
        self.conv = nn.Sequential(
            nn.Conv1d(mid, mid, kernel_size=5, padding=2, groups=mid),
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
