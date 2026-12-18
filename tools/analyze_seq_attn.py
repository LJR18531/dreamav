"""seq_attn 注意力深挖：token 区域显著性（gradient × embedding）分析。

token 192×16 的语义分区（dreamav/features/seq_tokenizer.py）：
  0-15 节区 / 16-47 导入 DLL / 48-79 导入函数 / 80-143 4KB 窗口 /
  144-151 头部标量 / 152-167 数据目录 / 168-191 补零

对 B 档模型在 test 集上做梯度显著性，输出：
  * data/reports/attn/saliency_by_region.png    恶意 vs 良性，各区平均占比
  * data/reports/attn/saliency_by_position.png  逐 token 位置曲线
  * data/reports/attn/saliency_entropy.png      每样本显著性熵分布
  * data/reports/attn/summary.json              数值汇总
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.models.seq_attn import load_model  # noqa: E402

CACHE = ROOT / "data" / "cache" / "seq_attn" / "features.npz"
SPLIT = ROOT / "data" / "models" / "seq_attn" / "split.json"
MODEL = ROOT / "data" / "models" / "seq_attn" / "B" / "model.pt"
LABELS = ROOT / "data" / "cache" / "v10" / "v22" / "features.npz"
OUT = ROOT / "data" / "reports" / "attn"

REGIONS = [
    ("sections", 0, 16), ("imports_dll", 16, 48), ("imports_func", 48, 80),
    ("4kb_windows", 80, 144), ("header", 144, 152), ("data_dirs", 152, 168),
    ("padding", 168, 192),
]


def region_shares(sal: np.ndarray) -> dict[str, float]:
    total = float(sal.sum()) or 1.0
    return {name: float(sal[a:b].sum()) / total for name, a, b in REGIONS}


def main() -> int:
    n_per_class = 200
    OUT.mkdir(parents=True, exist_ok=True)
    split = json.load(open(SPLIT, encoding="utf-8"))
    z_lab = np.load(LABELS, allow_pickle=False)
    labels = {str(s): int(y) for s, y in zip(z_lab["sha"], z_lab["y"])}
    test = [str(s) for s in split["test_sha"]]

    z = np.load(CACHE, allow_pickle=False)
    keys = set(z.files)

    mal: list[np.ndarray] = []
    ben: list[np.ndarray] = []
    for sha in test:
        if sha not in keys:
            continue
        y = labels.get(sha)
        if y is None:
            continue
        if y == 1 and len(mal) < n_per_class:
            mal.append(z[sha].astype(np.float32))
        elif y == 0 and len(ben) < n_per_class:
            ben.append(z[sha].astype(np.float32))
        if len(mal) >= n_per_class and len(ben) >= n_per_class:
            break
    print(f"saliency samples: mal={len(mal)} ben={len(ben)}", flush=True)

    model = load_model(MODEL)
    model.eval()

    def saliency(tokens: np.ndarray) -> np.ndarray:
        t = torch.from_numpy(tokens[None, ...])
        x = model.embed(t) + model.pos.unsqueeze(0)
        x.retain_grad()
        for block in model.blocks:
            x = block(x)
        x = model.norm(x)
        pooled = torch.cat([x.mean(dim=1), x.max(dim=1).values], dim=-1)
        logit = model.head(pooled).squeeze(-1)
        grad = torch.autograd.grad(logit.sum(), x)[0]
        return (grad * x).abs().sum(dim=-1).squeeze(0).detach().numpy()

    detail: dict[str, list[np.ndarray]] = {"malicious": [], "benign": []}
    for name, group in (("malicious", mal), ("benign", ben)):
        for tokens in group:
            detail[name].append(saliency(tokens))

    summary: dict = {"samples": {k: len(v) for k, v in detail.items()}, "regions": {}}
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams["figure.dpi"] = 140

    # 1) 区域占比
    region_stats: dict[str, dict[str, float]] = {}
    for name, rows in detail.items():
        mat = np.array([[region_shares(r)[key] for key, _a, _b in REGIONS] for r in rows])
        region_stats[name] = {key: float(val) for key, val in zip([r[0] for r in REGIONS],
                                                                  mat.mean(axis=0))}
    labels_list = [r[0] for r in REGIONS]
    x = np.arange(len(labels_list))
    fig, ax = plt.subplots(figsize=(8, 3.6))
    w = 0.38
    for i, (name, color) in enumerate((("malicious", "#d62728"), ("benign", "#2ca02c"))):
        vals = [region_stats[name][k] * 100 for k in labels_list]
        ax.bar(x + (i - 0.5) * w, vals, w, label=name, color=color)
        for xi, v in zip(x + (i - 0.5) * w, vals):
            ax.text(xi, v + 0.5, f"{v:.1f}", ha="center", fontsize=6)
    ax.set_xticks(x)
    ax.set_xticklabels(labels_list, rotation=20, fontsize=8)
    ax.set_ylabel("share of saliency (%)")
    ax.set_title("seq_attn-B gradient saliency by token region")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "saliency_by_region.png")
    plt.close(fig)

    # 2) 逐位置曲线
    fig, ax = plt.subplots(figsize=(8, 3.4))
    for name, color in (("malicious", "#d62728"), ("benign", "#2ca02c")):
        arr = np.stack(detail[name]).mean(axis=0)
        arr = arr / arr.sum()
        ax.plot(np.arange(len(arr)), arr, label=name, color=color)
    for start, end, lab in ((0, 16, "sections"), (16, 48, "dll"), (48, 80, "func"),
                            (80, 144, "windows"), (144, 152, "header"),
                            (152, 168, "dirs")):
        ax.axvspan(start, end, color="gray", alpha=0.06)
        ax.text((start + end) / 2, ax.get_ylim()[1] * 0.95, lab, ha="center",
                fontsize=6, color="gray")
    ax.set_xlabel("token position")
    ax.set_ylabel("normalized saliency")
    ax.set_title("saliency by token position")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "saliency_by_position.png")
    plt.close(fig)

    # 3) 显著性熵
    fig, ax = plt.subplots(figsize=(6, 3.2))
    for name, color in (("malicious", "#d62728"), ("benign", "#2ca02c")):
        ent = []
        for row in detail[name]:
            p = row / max(row.sum(), 1e-9)
            ent.append(float(-(p * np.log(p + 1e-12)).sum()))
        summary.setdefault("entropy", {})[name] = {
            "mean": float(np.mean(ent)), "p50": float(np.median(ent))}
        ax.hist(ent, bins=30, alpha=0.55, label=name, color=color)
    ax.set_xlabel("saliency entropy (nats)")
    ax.set_ylabel("samples")
    ax.set_title("sample-level saliency entropy")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "saliency_entropy.png")
    plt.close(fig)

    summary["regions"] = region_stats
    (OUT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1),
                                      encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
