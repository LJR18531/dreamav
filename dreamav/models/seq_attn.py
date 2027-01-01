"""PE 序列注意力分支：TriGate 风格线性注意力（最小移植，CPU 友好）。

为什么需要它
------------
树模型吃 1653 维手工特征，CNN 吃原始字节。两者都很难显式表达「第 3 个节区
可写且高熵」和「导入了 CreateRemoteThread」这类**跨结构片段**的组合。本模型把
PE 结构排成 192 个 token，用因果线性注意力在 token 序列上做组合，参数量
0.17M（A 档）/ 0.9M（B 档）即可。

TriGate 最小移植（不依赖、也不改动原 FML 仓库）
----------------------------------------------
1. ``(B, 192, 16)`` -> ``Linear(16, d_model)`` + 可学习位置编码；
2. 每层 pre-norm：Q/K/V 线性投影（nhead × d_head），V 额外加一个**零初始化**
   depthwise ``Conv1d(k=3)``（初始等价于恒等映射，只提供局部平滑残差）；
3. 线性注意力 ``φ = ELU(Wφ x) + 1``（保证非负），Q/K 再各乘一个 sigmoid 门；
4. **因果分块 EMA**（chunk=32）：
   ``o_t = Σ_{s≤t} (q_t·k_s) exp(Λ_t-Λ_s) m_s v_s``，Λ 为累积对数衰减；
   实现为块内因果线性注意力 + 块间状态前缀和（所有指数因子 ≤ 1，稳定）；
5. 三路 sigmoid 软门 f/m/H：f 控制 EMA 衰减，m 调制写入，H 门控输出；
6. FFN 4×、LayerScale 1e-2、DropPath 0.1；
7. 池化 mean+max -> 2 层 MLP -> 1 logit。

规模可配置：``--d-model / --layers / --heads / --seq-len``，A 档约 0.17M、
B 档约 0.90M、C 档约 4.56M 参数（C 档是实验性，见 docs/PE_SEQ_ATTN.md）。
"""

from __future__ import annotations

import json
import math
import warnings
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

__all__ = [
    "SeqAttnConfig",
    "SeqAttnClassifier",
    "TriGateAttention",
    "TriGateBlock",
    "DropPath",
    "LayerScale",
    "parameter_count",
    "save_model",
    "load_model",
    "export_onnx",
    "self_test",
    "TIERS",
]

# 三档规模（参数为实测值，见 docs/PE_SEQ_ATTN.md）
TIERS: dict[str, dict[str, int]] = {
    "A": {"d_model": 64, "layers": 2, "heads": 4},
    "B": {"d_model": 128, "layers": 3, "heads": 8},
    "C": {"d_model": 256, "layers": 4, "heads": 8},
}


@dataclass
class SeqAttnConfig:
    token_dim: int = 16
    seq_len: int = 192
    d_model: int = 64
    layers: int = 2
    heads: int = 4
    ffn_mult: int = 4
    dropout: float = 0.0
    drop_path: float = 0.1
    chunk: int = 32
    conv_kernel: int = 3
    layer_scale: float = 1e-2
    head_dim: int = 0  # 0 = d_model // heads

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "SeqAttnConfig":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in payload.items() if k in known})

    def __post_init__(self) -> None:
        if self.head_dim <= 0:
            if self.d_model % self.heads != 0:
                raise ValueError(f"d_model={self.d_model} 不能被 heads={self.heads} 整除")
            self.head_dim = self.d_model // self.heads
        if self.head_dim * self.heads != self.d_model:
            raise ValueError("head_dim * heads 必须等于 d_model")
        if self.seq_len % self.chunk != 0:
            raise ValueError(f"seq_len={self.seq_len} 必须是 chunk={self.chunk} 的整数倍")


def parameter_count(module: nn.Module, trainable_only: bool = True) -> int:
    return sum(p.numel() for p in module.parameters() if (p.requires_grad or not trainable_only))


# ---------------------------------------------------------------- 基础模块
class DropPath(nn.Module):
    """Stochastic Depth：按样本随机丢弃整个残差分支。"""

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

    def extra_repr(self) -> str:  # pragma: no cover - 仅用于打印
        return f"drop_prob={self.drop_prob}"


class LayerScale(nn.Module):
    """逐通道缩放残差分支，初始 1e-2，让深层训练更稳。"""

    def __init__(self, dim: int, init: float = 1e-2) -> None:
        super().__init__()
        self.gamma = nn.Parameter(torch.full((dim,), float(init)))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return x * self.gamma


# ---------------------------------------------------------------- TriGate 注意力
class TriGateAttention(nn.Module):
    """因果线性注意力 + 三路软门（f/m/H）+ 分块 EMA。"""

    def __init__(self, cfg: SeqAttnConfig) -> None:
        super().__init__()
        d = cfg.d_model
        self.cfg = cfg
        self.d_model = d
        self.heads = cfg.heads
        self.d_head = cfg.head_dim
        self.chunk = cfg.chunk
        # 每头一个标量门（f/m/H），再乘到每个通道上：参数少、数值稳
        self.norm = nn.LayerNorm(d)
        # 一次投影出 Q/K/V + φ 的 Q/K + Q/K 门（融合成一次 matmul，减少 CPU kernel 数）
        self.proj = nn.Linear(d, 7 * d)
        self.gates = nn.Linear(d, 3 * cfg.heads)  # f / m / H
        self.v_conv = nn.Conv1d(
            d, d, kernel_size=cfg.conv_kernel, padding=cfg.conv_kernel // 2, groups=d, bias=True
        )
        nn.init.zeros_(self.v_conv.weight)
        nn.init.zeros_(self.v_conv.bias)
        self.out = nn.Linear(d, d)
        self.scale = LayerScale(d, cfg.layer_scale)
        self.drop = nn.Dropout(cfg.dropout)
        # f 的偏置初始化为 +2：a = σ(2) ≈ 0.88，EMA 状态初始衰减温和
        with torch.no_grad():
            self.gates.bias.zero_()
            self.gates.bias[: cfg.heads].fill_(2.0)

    def _split_heads(self, x: torch.Tensor) -> torch.Tensor:
        b, c, _ = x.shape
        return x.view(b, c, self.heads, self.d_head).transpose(1, 2)  # (B,H,C,Dh)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        b, c, _ = x.shape
        if c != self.cfg.seq_len:
            raise ValueError(f"输入序列长度 {c} != 配置 seq_len={self.cfg.seq_len}")
        h = self.norm(x)
        d = self.d_model
        qkv, phi, qkg = self.proj(h).split([3 * d, 2 * d, 2 * d], dim=-1)
        q, k, v = qkv.chunk(3, dim=-1)
        # V 的零初始化 depthwise 卷积残差（初始为 0，等价恒等）
        v = v + self.v_conv(v.transpose(1, 2)).transpose(1, 2)
        qf, kf = phi.chunk(2, dim=-1)
        qf = F.elu(qf) + 1.0
        kf = F.elu(kf) + 1.0
        qg, kg = torch.sigmoid(qkg).chunk(2, dim=-1)
        qf = qf * qg
        kf = kf * kg
        qh = self._split_heads(qf)  # (B,H,C,Dh)
        kh = self._split_heads(kf)
        vh = self._split_heads(v)
        f, m, gate_h = self.gates(h).chunk(3, dim=-1)  # (B,C,H)
        f = torch.sigmoid(f).transpose(1, 2)  # (B,H,C)
        m = torch.sigmoid(m).transpose(1, 2)
        gate_h = torch.sigmoid(gate_h).transpose(1, 2)
        o = _chunked_tri_gate(qh, kh, vh, f, m, gate_h, self.chunk)
        o = o.transpose(1, 2).reshape(b, c, self.d_model)
        return self.drop(self.scale(self.out(o)))

    def extra_repr(self) -> str:  # pragma: no cover
        return f"d_model={self.d_model}, heads={self.heads}, chunk={self.chunk}"


def _chunked_tri_gate(
    q: torch.Tensor,
    k: torch.Tensor,
    v: torch.Tensor,
    f: torch.Tensor,
    m: torch.Tensor,
    h_gate: torch.Tensor,
    chunk: int,
) -> torch.Tensor:
    """因果分块 EMA + 三路门（全向量化，无 Python chunk 循环）。

    q/k/v: (B,H,C,Dh)；f/m/H: (B,H,C) 标量门。记 lc_t 为块内累积对数衰减、
    log_end 为块尾，G_i 为跨块累积。所有指数因子都 ≤ 1，避免 fp32 溢出：

        块内:  attn[t,s] = (q_t·k_s) * exp(lc_t - lc_s) * m_s ，s ≤ t
        块间:  V_j = Σ_s exp(log_end_j - lc_s) m_s k_s v_s^T
               S_i = Σ_{j<i} exp(G_{i-1} - G_j) V_j
               o_t += exp(lc_t) * q_t · S_i

    等价于全局因果公式 Σ_{s≤t} (q_t·k_s) exp(Λ_t-Λ_s) m_s v_s，
    见 tests/test_seq_attn.py::test_chunked_gate_matches_naive_reference。
    """
    bsz, heads, seq, dhead = q.shape
    c = min(chunk, seq)
    if seq % c != 0:
        raise ValueError(f"seq_len={seq} 不能被 chunk={c} 整除")
    n_chunks = seq // c
    eps = 1e-6
    log_a = torch.log(f.clamp(min=eps))  # (B,H,C)，每头标量衰减的对数（≤0）
    log_a = log_a.view(bsz, heads, n_chunks, c)
    lc = torch.cumsum(log_a, dim=-1)  # 块内 log A_t（随 t 递减）
    log_end = lc[..., -1]  # 块尾 log A_C
    # ---- 块内：attn[t,s] = (q_t·k_s) * exp(lc_t - lc_s) * m_s，t>=s，因子 ≤ 1
    # 注意上三角（s>t）的指数为正，直接 exp 会溢出成 inf；先 clamp 到 0 再 mask，
    # 否则反向里 grad * inf 会产生 NaN（曾经真实踩到）。
    dec = torch.exp((lc.unsqueeze(-1) - lc.unsqueeze(-2)).clamp(max=0.0))  # (B,H,n,c,c)，≤1
    causal = torch.ones(c, c, device=q.device, dtype=torch.bool).tril()
    attn = torch.matmul(q.view(bsz, heads, n_chunks, c, dhead), k.view(bsz, heads, n_chunks, c, dhead).transpose(-1, -2))
    attn = (attn * dec) * m.view(bsz, heads, n_chunks, 1, c)  # m 作用在 key 位置 s 上
    attn = attn.masked_fill(~causal, 0.0)
    intra = torch.matmul(attn, v.view(bsz, heads, n_chunks, c, dhead))
    # ---- 块间：V_j = Σ_s exp(logA_Cj - lc_s) m_s k_s v_s^T（因子 ≤1）
    rev = torch.exp((log_end.unsqueeze(-1) - lc).clamp(max=0.0)).unsqueeze(-1)
    ks = k.view(bsz, heads, n_chunks, c, dhead) * m.view(bsz, heads, n_chunks, c, 1) * rev
    vv = v.view(bsz, heads, n_chunks, c, dhead)
    u = torch.matmul(ks.transpose(-1, -2), vv)  # (B,H,n,Dh,Dh)
    g = torch.cumsum(log_end, dim=-1)  # G_i = Σ_{m≤i} log A_Cm
    g_prev = torch.cat([torch.zeros_like(g[..., :1]), g[..., :-1]], dim=-1)  # G_{i-1}
    strict_lower = torch.ones(n_chunks, n_chunks, device=q.device, dtype=torch.bool).tril(diagonal=-1)
    # W[i,j] = exp(G_{i-1} - G_j) <= 1（j < i）
    w = torch.exp((g_prev.unsqueeze(-1) - g.unsqueeze(-2)).clamp(max=0.0)) * strict_lower
    state = torch.matmul(w, u.reshape(bsz, heads, n_chunks, dhead * dhead)).view(
        bsz, heads, n_chunks, dhead, dhead
    )
    # 块间输出：exp(lc_t) * q_t · S_prev(i)（exp(lc_t) <= 1）
    inter = torch.exp(lc.clamp(max=0.0)).unsqueeze(-1) * torch.matmul(
        q.view(bsz, heads, n_chunks, c, dhead), state
    )
    o = (intra + inter) * h_gate.view(bsz, heads, n_chunks, c, 1)
    return o.view(bsz, heads, seq, dhead)


class TriGateBlock(nn.Module):
    def __init__(self, cfg: SeqAttnConfig) -> None:
        super().__init__()
        d = cfg.d_model
        self.norm1 = nn.LayerNorm(d)
        self.attn = TriGateAttention(cfg)
        self.norm2 = nn.LayerNorm(d)
        hidden = int(d * cfg.ffn_mult)
        self.ffn = nn.Sequential(
            nn.Linear(d, hidden),
            nn.GELU(),
            nn.Dropout(cfg.dropout),
            nn.Linear(hidden, d),
        )
        self.ffn_scale = LayerScale(d, cfg.layer_scale)
        self.ffn_drop = nn.Dropout(cfg.dropout)
        self.drop_path = DropPath(cfg.drop_path)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = x + self.drop_path(self.attn(self.norm1(x)))
        x = x + self.drop_path(self.ffn_drop(self.ffn_scale(self.ffn(self.norm2(x)))))
        return x


# ---------------------------------------------------------------- 分类器
class SeqAttnClassifier(nn.Module):
    """192 token -> 1 logit。"""

    def __init__(self, cfg: SeqAttnConfig | None = None, **kwargs: Any) -> None:
        super().__init__()
        if cfg is None:
            cfg = SeqAttnConfig(**kwargs)
        self.cfg = cfg
        d = cfg.d_model
        self.embed = nn.Linear(cfg.token_dim, d)
        self.pos = nn.Parameter(torch.zeros(cfg.seq_len, d))
        nn.init.normal_(self.pos, std=0.02)
        self.blocks = nn.ModuleList([TriGateBlock(cfg) for _ in range(cfg.layers)])
        self.norm = nn.LayerNorm(d)
        self.head = nn.Sequential(
            nn.Linear(2 * d, 2 * d),
            nn.GELU(),
            nn.Dropout(cfg.dropout),
            nn.Linear(2 * d, 1),
        )

    def forward(self, tokens: torch.Tensor) -> torch.Tensor:
        if tokens.ndim != 3 or tokens.shape[-1] != self.cfg.token_dim:
            raise ValueError(
                f"输入形状 {tuple(tokens.shape)} 与 token_dim={self.cfg.token_dim} 不符"
            )
        if tokens.shape[1] != self.cfg.seq_len:
            raise ValueError(f"输入序列长度 {tokens.shape[1]} != {self.cfg.seq_len}")
        x = self.embed(tokens.to(torch.float32)) + self.pos.unsqueeze(0)
        for block in self.blocks:
            x = block(x)
        x = self.norm(x)
        x = torch.cat([x.mean(dim=1), x.max(dim=1).values], dim=-1)
        return self.head(x).squeeze(-1)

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
def save_model(
    model: SeqAttnClassifier,
    path: Path | str,
    meta: dict[str, Any] | None = None,
) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "state_dict": model.state_dict(),
        "config": model.cfg.to_dict(),
        "meta": meta or {},
        "format": "dreamav.seq_attn.v1",
    }
    torch.save(payload, path)


def load_model(path: Path | str, map_location: str = "cpu") -> SeqAttnClassifier:
    payload = torch.load(path, map_location=map_location, weights_only=True)
    model = SeqAttnClassifier(SeqAttnConfig.from_dict(payload["config"]))
    model.load_state_dict(payload["state_dict"])
    model.eval()
    return model


def export_onnx(
    model: SeqAttnClassifier,
    path: Path | str,
    seq_len: int | None = None,
    opset: int = 17,
    verify: bool = True,
) -> dict[str, Any]:
    """导出 fp32 ONNX 并（可选）用 onnxruntime 与 PyTorch 逐值比对。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    seq_len = int(seq_len or model.cfg.seq_len)
    was_training = model.training
    model.eval()
    dummy = torch.zeros(2, seq_len, model.cfg.token_dim, dtype=torch.float32)
    with warnings.catch_warnings():
        # torch.onnx 的 TracerWarning 不影响导出（已用 onnxruntime 逐值校验），
        # 静音以免污染训练日志 / 被 PowerShell 当成 stderr 错误。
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
        except TypeError:  # 旧版本没有 dynamo 参数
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
    size_bytes = path.stat().st_size
    info: dict[str, Any] = {
        "path": str(path),
        "size_bytes": int(size_bytes),
        "size_mb": round(size_bytes / 1e6, 2),
        "size_mib": round(size_bytes / (1024 * 1024), 2),
        "opset": opset,
        "seq_len": seq_len,
    }
    if verify:
        import onnxruntime as ort

        model.eval()  # 校验必须在 eval 下做：训练态的 DropPath 是随机的
        sess = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
        out = sess.run(None, {"tokens": dummy.numpy()})[0].reshape(-1)
        with torch.no_grad():
            ref = model(dummy).detach().numpy().reshape(-1)
        info["max_abs_diff"] = float(np.max(np.abs(out - ref)))
        info["verified"] = bool(np.allclose(out, ref, atol=1e-4))
    if was_training:
        model.train()
    return info


# ---------------------------------------------------------------- 自检
def self_test(verbose: bool = True) -> dict[str, Any]:
    """前向/反向 shape、loss 有限、全零输入不 NaN、因果性。"""
    torch.manual_seed(0)
    checks: list[str] = []
    cfg = SeqAttnConfig(d_model=64, layers=2, heads=4, seq_len=192, dropout=0.1, drop_path=0.1)
    model = SeqAttnClassifier(cfg)
    model.train()
    x = torch.randn(4, 192, 16)
    logits = model(x)
    assert logits.shape == (4,), logits.shape
    checks.append(f"forward shape {tuple(logits.shape)}")
    y = torch.tensor([0.0, 1.0, 0.0, 1.0])
    loss = F.binary_cross_entropy_with_logits(logits, y)
    assert torch.isfinite(loss), loss
    checks.append(f"loss finite ({loss.item():.4f})")
    loss.backward()
    grad_norm = 0.0
    for name, p in model.named_parameters():
        if p.grad is not None:
            assert torch.isfinite(p.grad).all(), f"{name} 梯度非有限"
            grad_norm += float(p.grad.norm()) ** 2
    assert grad_norm > 0, "没有任何梯度"
    checks.append(f"backward grads finite (norm={math.sqrt(grad_norm):.3f})")

    model.eval()
    with torch.no_grad():
        zero_logits = model(torch.zeros(3, 192, 16))
    assert zero_logits.shape == (3,)
    assert torch.isfinite(zero_logits).all(), zero_logits
    checks.append("zero-input finite")

    # 因果性：改动 t>=96 的 token，前面位置的注意力输出必须不变
    torch.manual_seed(1)
    attn = TriGateAttention(cfg).eval()
    a = torch.randn(2, 192, 64)
    b = a.clone()
    b[:, 96:, :] += torch.randn_like(b[:, 96:, :])
    with torch.no_grad():
        oa, ob = attn(a), attn(b)
    diff = (oa[:, :96] - ob[:, :96]).abs().max().item()
    assert diff < 1e-5, f"因果性被破坏: {diff}"
    checks.append(f"causal mask ok (prefix diff={diff:.2e})")

    result = {
        "ok": True,
        "config": cfg.to_dict(),
        "parameters": model.num_parameters,
        "checks": checks,
    }
    if verbose:
        print(f"[seq_attn] self_test OK  参数量 {model.num_parameters:,}")
        for c in checks:
            print(f"  - {c}")
    return result


if __name__ == "__main__":  # pragma: no cover
    self_test()
