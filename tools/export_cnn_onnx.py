"""把 MalConv（``data/models/malconv.pt``）导出成 ONNX，并逐样本校验一致性。

为什么要导出：发布包里带 torch 会多出 500MB+，而推理只需要一次前向。
ONNX Runtime 只需 ~50MB，冷启动也快得多；训练仍然用 torch。

用法::

    .venv\\Scripts\\python.exe tools\\export_cnn_onnx.py
    .venv\\Scripts\\python.exe tools\\export_cnn_onnx.py --verify 80
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.config import MODELS_DIR  # noqa: E402
from dreamav.models.cnn import MalConvModel, encode_bytes  # noqa: E402


def _adaptive_windows(length: int, out_size: int) -> list[tuple[int, int]]:
    """复刻 PyTorch ``adaptive_max_pool1d`` 的窗口：start=floor(i*L/n)，end=ceil((i+1)*L/n)。"""
    return [((i * length) // out_size, -((-(i + 1) * length) // out_size))
            for i in range(out_size)]


def build_export_wrapper(model, seq_len: int):
    """torch.onnx 不支持「输出尺寸不是输入尺寸因数」的 adaptive_max_pool1d，
    这里把它展开成等价的 Slice + ReduceMax 序列（窗口按 PyTorch 同一公式计算）。
    """
    import torch
    import torch.nn as nn
    import torch.nn.functional as F

    net = model.net
    cfg = model.cfg
    n = int(cfg["adaptive_pool"])
    k1 = int(cfg["kernel1"])
    pool1 = int(cfg["pool1"])
    k2 = int(cfg["kernel2"])
    conv1_len = seq_len - k1 + 1
    pooled_len = (conv1_len - pool1) // pool1 + 1
    conv2_len = pooled_len - k2 + 1
    windows = _adaptive_windows(conv2_len, n)
    print(f"      展开 adaptive_max_pool1d({conv2_len}->{n})："
          f"{windows[:3]} ... {windows[-1]}")

    class Wrapper(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.embed = net.embed
            self.conv_a = net.conv_a
            self.conv_g = net.conv_g
            self.pool = net.pool
            self.conv2 = net.conv2
            self.dropout = net.dropout
            self.fc1 = net.fc1
            self.fc2 = net.fc2
            self.windows = windows

        def forward(self, x):
            h = self.embed(x).transpose(1, 2)
            a = F.relu(self.conv_a(h))
            g = torch.sigmoid(self.conv_g(h))
            h = a * g
            h = self.pool(h)
            h = F.relu(self.conv2(h))
            parts = [h[:, :, s:e].amax(dim=2) for s, e in self.windows]
            h = torch.stack(parts, dim=2).flatten(1)
            h = self.dropout(h)
            h = F.relu(self.fc1(h))
            return self.fc2(h).squeeze(-1)

    return Wrapper().eval()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pt", default=str(MODELS_DIR / "malconv.pt"))
    ap.add_argument("--onnx", default=str(MODELS_DIR / "malconv.onnx"))
    ap.add_argument("--opset", type=int, default=17)
    ap.add_argument("--verify", type=int, default=40, help="抽多少条真实样本做数值一致性校验")
    args = ap.parse_args()

    import torch

    pt_path, onnx_path = Path(args.pt), Path(args.onnx)
    model = MalConvModel.load(pt_path, MODELS_DIR / "malconv.meta.json")
    cfg = model.cfg
    length = int(cfg["max_input_bytes"]) // max(1, int(cfg["stride"]))
    print(f"[1/3] 加载 {pt_path.name}：max_input_bytes={cfg['max_input_bytes']} "
          f"stride={cfg['stride']} -> 序列长度 {length}")

    dummy = torch.zeros((1, length), dtype=torch.int64)
    wrapper = build_export_wrapper(model, length)
    # 先确认包装前后输出一致，避免把导出 bug 当成"模型本来就是这分数"
    with torch.no_grad():
        base = model.net(torch.zeros((2, length), dtype=torch.int64))
        wrapped = wrapper(torch.zeros((2, length), dtype=torch.int64))
    wrap_diff = float((base - wrapped).abs().max())
    print(f"      包装前后 logits 最大差 {wrap_diff:.3e}")
    if wrap_diff > 1e-5:
        raise SystemExit(f"包装不一致: {wrap_diff}")

    torch.onnx.export(
        wrapper,
        (dummy,),
        str(onnx_path),
        input_names=["bytes"],
        output_names=["logits"],
        dynamic_axes={"bytes": {0: "batch"}, "logits": {0: "batch"}},
        opset_version=args.opset,
        do_constant_folding=True,
        dynamo=False,
    )
    print(f"[2/3] 已导出 {onnx_path}（{onnx_path.stat().st_size/1e6:.2f} MB）")
    sidecar = Path(str(onnx_path) + ".meta.json")
    sidecar.write_text(json.dumps({
        "cfg": cfg,
        "seq_len": length,
        "source_pt": pt_path.name,
        "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"      推理配置 -> {sidecar.name}")

    import onnx
    import onnxruntime as ort

    onnx.checker.check_model(onnx.load(str(onnx_path)))
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    print(f"      opset={args.opset}，输入 {[(i.name, i.shape, i.type) for i in sess.get_inputs()]}")

    # ---- 一致性校验：随机编码 + 真实样本 ----
    rng = np.random.default_rng(20261114)
    tests: list[np.ndarray] = [
        np.full((1, length), 256, dtype=np.int64),                       # 全填充
        rng.integers(0, 256, size=(1, length)).astype(np.int64),          # 随机字节
    ]

    from dreamav.data.corpus import load_manifest, read_sample
    from dreamav.config import CORPUS_DIR

    samples = load_manifest(CORPUS_DIR / "manifest.csv")
    mal = [s for s in samples if s.label == 1][: args.verify // 2]
    ben = [s for s in samples if s.label == 0][: args.verify - len(mal)]
    used = 0
    for s in mal + ben:
        try:
            data = read_sample(s, max_bytes=8 * 1024 * 1024)
        except Exception:
            continue
        tests.append(encode_bytes(data, int(cfg["max_input_bytes"]), int(cfg["stride"]))[None, :].astype(np.int64))
        used += 1

    torch_scores, onnx_scores = [], []
    for arr in tests:
        with torch.no_grad():
            t = float(torch.sigmoid(model.net(torch.from_numpy(arr)))[0])
        o = float(1.0 / (1.0 + np.exp(-sess.run(None, {"bytes": arr.astype(np.int64)})[0][0])))
        torch_scores.append(t)
        onnx_scores.append(o)

    t_arr, o_arr = np.array(torch_scores), np.array(onnx_scores)
    diff = np.abs(t_arr - o_arr)
    print(f"[3/3] 一致性：{len(tests)} 条（含 {used} 条真实样本）"
          f" 最大绝对误差 {diff.max():.3e}，平均 {diff.mean():.3e}")
    print(f"      torch 范围 [{t_arr.min():.4f}, {t_arr.max():.4f}]，"
          f"onnx 范围 [{o_arr.min():.4f}, {o_arr.max():.4f}]")

    verdict_diff = 0
    for t, o in zip(t_arr[: len(tests) - used], o_arr[: len(tests) - used]):
        pass
    # 判定阈值级一致性（0.35 / 0.75 跨阈才算不一致）
    for t, o in zip(t_arr, o_arr):
        for thr in (0.35, 0.75):
            if (t >= thr) != (o >= thr):
                verdict_diff += 1
                break
    report = {
        "onnx": str(onnx_path),
        "opset": args.opset,
        "length": length,
        "n_tests": len(tests),
        "n_real_samples": used,
        "max_abs_diff": float(diff.max()),
        "mean_abs_diff": float(diff.mean()),
        "threshold_crossings": verdict_diff,
        "torch_version": torch.__version__,
        "onnxruntime_version": ort.__version__,
        "size_mb": round(onnx_path.stat().st_size / 1e6, 3),
    }
    out = MODELS_DIR / "malconv.onnx.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))
    ok = diff.max() < 1e-4 and verdict_diff == 0
    print("结果:", "PASS" if ok else "FAIL")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
