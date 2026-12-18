"""RawByte 分支：16384 字节 → Embedding(256,8) → 8×64×64 灰度图 → CNN+ViT → 128 维。

V5 在 V4 基础上继续压缩（docs/V5_VISION_OPT.md，全部有本机实测）：
图像 8×64×64（V4 8×128×128，卷积成本 4×↓）、通道 12/16/24/32（V4 16/24/32/48）、
ViT 1 层 96 维 MLP×2（V4 2 层 128 维 MLP×4）。raw 分支单样本前向从
6.7ms 降到 ~1.5ms（ORT，batch=1，本机实测）。

参考实现 ``Bitremal/components/RawByte.py`` 的结构（GateStage / ConvStage
(RepVGG + ConvNeXt + ECA) / TokenEmbedding / ViT）保留，但针对 CPU 训练做了
四处**明确记录**的裁剪（详见 docs/V4_VISION.md，实测数据在 _bench 记录里）：

1. ``stem_stride=4``：输入 reshape 成 8×128×128 后，第一层就直接 stride=4
   降到 32×32。参考实现在 128×128 上跑完整 stage1，实测单这一步的 fwd+bwd
   就占整个 batch 的一半以上，CPU 上不可接受。
2. 每个 level 只保留 1 个 ConvStage（参考 stage3/stage4 各 2 个）。
3. 通道宽度 12/16/24/32（V4 16/24/32/48；参考 16/24/48/96）。
4. ViT token 数 4（V5 8×64×64 经总步长 32 后的 2×2，加 cls 共 5；V4 为 16+cls）。

以上全部由 config 控制：``widths=(16,24,48,96)``、``image_size=128``、
``vit_dim=128``、``vit_depth=2``、``stages_per_level=(1,2,2,2)``、
``stem_stride=1`` 即可还原参考拓扑（代价是 CPU 上约慢一个数量级）。
"""

from __future__ import annotations

from typing import Any

import numpy as np
import torch
from torch import nn
from torch.nn import functional as F


# ------------------------------------------------------------------ 基础组件
class LayerNorm2d(nn.Module):
    """channels-first 的 LayerNorm（对每个像素位置在通道维归一化）。"""

    def __init__(self, channels: int, eps: float = 1e-6) -> None:
        super().__init__()
        self.weight = nn.Parameter(torch.ones(channels))
        self.bias = nn.Parameter(torch.zeros(channels))
        self.eps = eps

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        u = x.mean(1, keepdim=True)
        s = (x - u).pow(2).mean(1, keepdim=True)
        x = (x - u) / torch.sqrt(s + self.eps)
        return self.weight[:, None, None] * x + self.bias[:, None, None]


class ECA(nn.Module):
    """Efficient Channel Attention（1D 卷积跨通道交互）。"""

    def __init__(self, channels: int, gamma: int = 2, b: int = 1) -> None:
        super().__init__()
        kernel_size = int(abs((np.log2(channels) / gamma) + b / gamma))
        kernel_size = kernel_size if kernel_size % 2 else kernel_size + 1
        self.avg_pool = nn.AdaptiveAvgPool2d(1)
        self.conv = nn.Conv1d(1, 1, kernel_size=kernel_size, padding=(kernel_size - 1) // 2, bias=False)
        self.sigmoid = nn.Sigmoid()

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        y = self.avg_pool(x).squeeze(-1).transpose(-1, -2)
        y = self.sigmoid(self.conv(y)).transpose(-1, -2).unsqueeze(-1)
        return x * y.expand_as(x)


class GateConv(nn.Module):
    def __init__(self, in_channels: int, out_channels: int, kernel_size: int = 3, stride: int = 1, padding: int = 1, bias: bool = False) -> None:
        super().__init__()
        self.conv = nn.Conv2d(in_channels, out_channels * 2, kernel_size, stride=stride, padding=padding, bias=bias)
        self.bn = nn.BatchNorm2d(out_channels * 2)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = self.bn(self.conv(x))
        x1, x2 = torch.chunk(x, 2, dim=1)
        return x1 * torch.sigmoid(x2)


class ResidualGateConv(nn.Module):
    def __init__(self, in_channels: int, out_channels: int, stride: int = 1) -> None:
        super().__init__()
        self.gate_conv = GateConv(in_channels, out_channels, stride=stride)
        if in_channels != out_channels or stride != 1:
            self.shortcut = nn.Conv2d(in_channels, out_channels, kernel_size=1, stride=stride, bias=False)
        else:
            self.shortcut = nn.Identity()

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.gate_conv(x) + self.shortcut(x)


class DWConv(nn.Module):
    def __init__(self, channels: int, kernel_size: int, stride: int = 1, padding: int = 0, bias: bool = False) -> None:
        super().__init__()
        self.conv = nn.Conv2d(channels, channels, kernel_size, stride=stride, padding=padding, groups=channels, bias=bias)
        self.bn = nn.BatchNorm2d(channels)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.bn(self.conv(x))


class DropPath(nn.Module):
    def __init__(self, drop_prob: float = 0.0) -> None:
        super().__init__()
        self.drop_prob = drop_prob

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        if self.drop_prob == 0.0 or not self.training:
            return x
        keep = 1.0 - self.drop_prob
        shape = (x.shape[0],) + (1,) * (x.ndim - 1)
        mask = keep + torch.rand(shape, dtype=x.dtype, device=x.device)
        mask.floor_()
        return x.div(keep) * mask


class RepVGGBlock(nn.Module):
    """训练期 3×3 + 1×1 + identity 三路，推理前 ``switch_to_deploy`` 可融合。

    本工程默认不融合（ONNX 导出保留训练图），融合接口保留以对齐参考实现。
    """

    def __init__(self, in_channels: int, out_channels: int, kernel_size: int = 3, stride: int = 1, padding: int = 1, groups: int = 1, deploy: bool = False) -> None:
        super().__init__()
        self.deploy = deploy
        self.groups = groups
        self.in_channels = in_channels
        self.out_channels = out_channels
        if deploy:
            self.rbr_reparam = nn.Conv2d(in_channels, out_channels, kernel_size, stride, padding, groups=groups, bias=True)
        else:
            self.rbr_dense = nn.Sequential(
                nn.Conv2d(in_channels, out_channels, kernel_size, stride, padding, groups=groups, bias=False),
                nn.BatchNorm2d(out_channels),
            )
            self.rbr_1x1 = nn.Sequential(
                nn.Conv2d(in_channels, out_channels, 1, stride, 0, groups=groups, bias=False),
                nn.BatchNorm2d(out_channels),
            )
            self.rbr_identity = nn.BatchNorm2d(out_channels) if out_channels == in_channels and stride == 1 and groups == 1 else None

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        if self.deploy:
            return self.rbr_reparam(x)
        out = self.rbr_dense(x) + self.rbr_1x1(x)
        if self.rbr_identity is not None:
            out = out + self.rbr_identity(x)
        return out

    def _pad_1x1_to_3x3(self, kernel1x1: torch.Tensor) -> torch.Tensor:
        return F.pad(kernel1x1, [1, 1, 1, 1])

    def _fuse_bn(self, branch: nn.Module) -> tuple[torch.Tensor, torch.Tensor]:
        if isinstance(branch, nn.Sequential):
            conv, bn = branch[0], branch[1]
            kernel = conv.weight
            std = (bn.running_var + bn.eps).sqrt()
            t = (bn.weight / std).reshape(-1, 1, 1, 1)
            return kernel * t, bn.bias - bn.running_mean * bn.weight / std
        if isinstance(branch, nn.BatchNorm2d):
            input_dim = self.in_channels // self.groups
            kernel_value = torch.zeros((self.out_channels, input_dim, 3, 3), dtype=branch.weight.dtype, device=branch.weight.device)
            for i in range(self.out_channels):
                kernel_value[i, i % input_dim, 1, 1] = 1.0
            std = (branch.running_var + branch.eps).sqrt()
            t = (branch.weight / std).reshape(-1, 1, 1, 1)
            return kernel_value * t, branch.bias - branch.running_mean * branch.weight / std
        raise TypeError("Unsupported branch type")

    def _equivalent_kernel_bias(self) -> tuple[torch.Tensor, torch.Tensor]:
        k3, b3 = self._fuse_bn(self.rbr_dense)
        k1, b1 = self._fuse_bn(self.rbr_1x1)
        kernel = k3 + self._pad_1x1_to_3x3(k1)
        bias = b3 + b1
        if self.rbr_identity is not None:
            kid, bid = self._fuse_bn(self.rbr_identity)
            kernel = kernel + kid
            bias = bias + bid
        return kernel, bias

    def switch_to_deploy(self) -> None:
        if self.deploy:
            return
        kernel, bias = self._equivalent_kernel_bias()
        stride = self.rbr_dense[0].stride
        self.rbr_reparam = nn.Conv2d(self.in_channels, self.out_channels, 3, stride, 1, groups=self.groups, bias=True)
        self.rbr_reparam.weight.data = kernel
        self.rbr_reparam.bias.data = bias
        self.deploy = True
        del self.rbr_dense
        del self.rbr_1x1
        if hasattr(self, "rbr_identity"):
            del self.rbr_identity


class ConvNeXtBlock(nn.Module):
    def __init__(self, channels: int, expansion: int = 4, drop_path: float = 0.0, layer_scale_init_value: float = 1e-6) -> None:
        super().__init__()
        self.dwconv = nn.Conv2d(channels, channels, kernel_size=7, padding=3, groups=channels)
        self.norm = nn.LayerNorm(channels, eps=1e-6)
        hidden_dim = expansion * channels
        self.pwconv1 = nn.Linear(channels, hidden_dim)
        self.act = nn.GELU()
        self.pwconv2 = nn.Linear(hidden_dim, channels)
        self.gamma = nn.Parameter(layer_scale_init_value * torch.ones(channels)) if layer_scale_init_value > 0 else None
        self.drop_path = DropPath(drop_path) if drop_path > 0.0 else nn.Identity()

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        residual = x
        x = self.dwconv(x).permute(0, 2, 3, 1)
        x = self.norm(x)
        x = self.pwconv1(x)
        x = self.act(x)
        x = self.pwconv2(x)
        if self.gamma is not None:
            x = self.gamma * x
        x = x.permute(0, 3, 1, 2)
        return residual + self.drop_path(x)


class GateStage(nn.Module):
    def __init__(self, in_channels: int, out_channels: int, stride: int = 1) -> None:
        super().__init__()
        self.norm = LayerNorm2d(in_channels)
        self.act = nn.GELU()
        self.gate = ResidualGateConv(in_channels, out_channels, stride=stride)
        self.dw3 = DWConv(out_channels, kernel_size=3, stride=1, padding=1)
        self.dw5 = DWConv(out_channels, kernel_size=5, stride=1, padding=2)
        self.eca = ECA(out_channels)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = self.act(self.norm(x))
        x = self.gate(x)
        x = self.dw3(x)
        x = self.dw5(x)
        return self.eca(x)


class ConvStage(nn.Module):
    def __init__(self, in_channels: int, out_channels: int, rep_kernel: int = 3, stride: int = 1, expansion: int = 4, drop_path: float = 0.0) -> None:
        super().__init__()
        self.norm = LayerNorm2d(in_channels)
        self.act = nn.GELU()
        self.repvgg = RepVGGBlock(in_channels, out_channels, kernel_size=rep_kernel, stride=stride, padding=rep_kernel // 2)
        self.convnext1 = ConvNeXtBlock(out_channels, expansion=expansion, drop_path=drop_path)
        self.convnext2 = ConvNeXtBlock(out_channels, expansion=expansion, drop_path=drop_path)
        self.eca = ECA(out_channels)
        if stride != 1 or in_channels != out_channels:
            self.proj = nn.Conv2d(in_channels, out_channels, kernel_size=1, stride=stride, bias=False)
        else:
            self.proj = nn.Identity()

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        residual = self.proj(x)
        x = self.act(self.norm(x))
        x = self.repvgg(x)
        x = self.convnext1(x)
        x = self.convnext2(x)
        return self.eca(x) + residual


class TokenEmbedding(nn.Module):
    def __init__(self, in_channels: int, embed_dim: int) -> None:
        super().__init__()
        self.proj = nn.Conv2d(in_channels, embed_dim, kernel_size=1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.proj(x).flatten(2).transpose(1, 2)


class TransformerEncoderBlock(nn.Module):
    def __init__(self, embed_dim: int, num_heads: int, mlp_ratio: float = 4.0, drop: float = 0.0, attn_drop: float = 0.0, drop_path: float = 0.0) -> None:
        super().__init__()
        self.norm1 = nn.LayerNorm(embed_dim)
        self.attn = nn.MultiheadAttention(embed_dim, num_heads, dropout=attn_drop, batch_first=True)
        self.norm2 = nn.LayerNorm(embed_dim)
        hidden_dim = int(embed_dim * mlp_ratio)
        self.mlp = nn.Sequential(
            nn.Linear(embed_dim, hidden_dim),
            nn.GELU(),
            nn.Dropout(drop),
            nn.Linear(hidden_dim, embed_dim),
            nn.Dropout(drop),
        )
        self.drop_path1 = DropPath(drop_path) if drop_path > 0.0 else nn.Identity()
        self.drop_path2 = DropPath(drop_path) if drop_path > 0.0 else nn.Identity()

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = x + self.drop_path1(self.attn(self.norm1(x), self.norm1(x), self.norm1(x), need_weights=False)[0])
        x = self.drop_path2(self.mlp(self.norm2(x)))
        return x


# ------------------------------------------------------------------ 模型
# V5 配置（docs/V5_VISION_OPT.md）：图像保持 8×128×128（16384 字节 × 8 维嵌入
# 恰好铺满，缩小到 64×64 会丢弃 3/4 字节窗口或把嵌入压到 2 维，实测 ORT 前向
# 已经不是瓶颈，没必要为 4× 卷积再牺牲空间分辨率），通道 12/16/24/32、
# ViT 1 层 96 维 MLP×2。
# 注意：``mlp_ratio`` **不写进**这里，缺省按 V4 的 4.0 取——这样加载 V4 旧模型
# （bitremal_v4.pt 的 cfg 里没有 mlp_ratio）时结构与参数形状完全一致。
DEFAULT_RAW_CFG: dict[str, Any] = {
    "input_bytes": 16384,
    "vocab": 256,
    "embed_dim": 8,
    "image_size": 128,
    "stem_stride": 4,
    "widths": [12, 16, 24, 32],
    "stages_per_level": [1, 1, 1, 1],
    "vit_dim": 96,
    "vit_depth": 1,
    "vit_heads": 4,
    "dropout": 0.1,
}


class RawByteBackbone(nn.Module):
    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        super().__init__()
        cfg = {**DEFAULT_RAW_CFG, **(cfg or {})}
        self.cfg = cfg
        w0, w1, w2, w3 = cfg["widths"]
        sp = cfg["stages_per_level"]
        stem = int(cfg["stem_stride"])
        self.stage1 = GateStage(cfg["embed_dim"], w0, stride=stem)
        self.stage2 = GateStage(w0, w1, stride=2)
        self.stage3 = nn.Sequential(
            ConvStage(w1, w2, rep_kernel=3, stride=2),
            *[ConvStage(w2, w2, rep_kernel=3, stride=1) for _ in range(sp[2] - 1)],
        )
        self.stage4 = nn.Sequential(
            ConvStage(w2, w3, rep_kernel=5, stride=2),
            *[ConvStage(w3, w3, rep_kernel=5, stride=1) for _ in range(sp[3] - 1)],
        )
        total_stride = stem * 2 * 2 * 2
        if cfg["image_size"] % total_stride:
            raise ValueError(f"image_size {cfg['image_size']} 不能被总步长 {total_stride} 整除")
        side = cfg["image_size"] // total_stride
        self.num_tokens = side * side
        vit_dim = cfg["vit_dim"]
        self.token_embedding = TokenEmbedding(w3, vit_dim)
        self.cls_token = nn.Parameter(torch.zeros(1, 1, vit_dim))
        self.pos_embed = nn.Parameter(torch.zeros(1, self.num_tokens + 1, vit_dim))
        nn.init.trunc_normal_(self.cls_token, std=0.02)
        nn.init.trunc_normal_(self.pos_embed, std=0.02)
        depth = int(cfg["vit_depth"])
        mlp_ratio = float(cfg.get("mlp_ratio", 4.0))
        self.vit_blocks = nn.Sequential(
            *[
                TransformerEncoderBlock(
                    vit_dim,
                    cfg["vit_heads"],
                    mlp_ratio=mlp_ratio,
                    drop=cfg["dropout"],
                    attn_drop=cfg["dropout"],
                    drop_path=0.1 * i / max(depth - 1, 1),
                )
                for i in range(depth)
            ]
        )
        self.norm = nn.LayerNorm(vit_dim)
        self.proj = nn.Linear(vit_dim, 128)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = self.stage1(x)
        x = self.stage2(x)
        x = self.stage3(x)
        x = self.stage4(x)
        x = self.token_embedding(x)
        cls = self.cls_token.expand(x.shape[0], -1, -1)
        x = torch.cat([cls, x], dim=1) + self.pos_embed
        x = self.vit_blocks(x)
        x = self.norm(x)[:, 0]
        return self.proj(x)


class RawByteModel(nn.Module):
    """字节分支：整数 id (B,16384) → 128 维特征（可选 2 类辅助头）。"""

    def __init__(self, cfg: dict[str, Any] | None = None, num_classes: int | None = None) -> None:
        super().__init__()
        self.cfg = {**DEFAULT_RAW_CFG, **(cfg or {})}
        self.embedding = nn.Embedding(self.cfg["vocab"], self.cfg["embed_dim"])
        nn.init.normal_(self.embedding.weight, mean=0.0, std=0.02)
        self.backbone = RawByteBackbone(self.cfg)
        self.head = nn.Linear(128, num_classes) if num_classes else None
        self.image_dims = (self.cfg["embed_dim"], self.cfg["image_size"], self.cfg["image_size"])

    def embed_image(self, input_ids: torch.Tensor) -> torch.Tensor:
        """字节 id → (B, 8, 128, 128)。"""
        emb = self.embedding(input_ids)  # (B, L, 8)
        return emb.permute(0, 2, 1).contiguous().reshape(-1, *self.image_dims)

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        feat = self.backbone(self.embed_image(input_ids))
        return self.head(feat) if self.head is not None else feat
