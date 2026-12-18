"""把开集门控的编码器（``data/models/openset/<role>/encoder.pt``）导出成 ONNX。

背景：发布包不带 torch（-513MB），所以开集门控要能在只有 onnxruntime 的环境里跑。
编码器是 1653→256→128 的 MLP，导出很直接；导完把 ONNX 的 sha256 写回 meta.json，
``openset.load()`` 会优先用 ONNX、没有 torch 时只走 ONNX。

用法::

    .venv\\Scripts\\python.exe tools\\export_openset_onnx.py
    .venv\\Scripts\\python.exe tools\\export_openset_onnx.py --dir data\\models\\openset\\eval
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DEFAULT_DIR = ROOT / "data" / "models" / "openset" / "prod"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def export_one(model_dir: Path, verify_n: int = 200) -> dict:
    import torch
    from torch import nn

    from dreamav.scan.fingerprint import FingerprintEncoder

    meta_path = model_dir / "meta.json"
    pt_path = model_dir / "encoder.pt"
    onnx_path = model_dir / "encoder.onnx"
    if not (meta_path.exists() and pt_path.exists()):
        raise SystemExit(f"缺少产物: {meta_path} / {pt_path}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))

    ckpt = torch.load(pt_path, map_location="cpu", weights_only=True)
    cfg = dict(ckpt.get("config", {}))
    net = FingerprintEncoder(
        in_dim=int(cfg["in_dim"]),
        hidden=int(cfg.get("hidden", 256)),
        dim=int(cfg.get("dim", 128)),
        residual=bool(cfg.get("residual", False)),
    )
    net.load_state_dict(ckpt["state_dict"])
    net.eval()

    class Wrapper(nn.Module):
        def __init__(self, inner: nn.Module) -> None:
            super().__init__()
            self.inner = inner

        def forward(self, x):  # noqa: ANN001
            return self.inner.forward(x)  # 直接走 torch forward，返回 Tensor 才能被 trace

    wrapper = Wrapper(net).eval()
    dummy = torch.zeros((1, int(cfg["in_dim"])), dtype=torch.float32)
    torch.onnx.export(
        wrapper,
        (dummy,),
        str(onnx_path),
        input_names=["features"],
        output_names=["embedding"],
        dynamic_axes={"features": {0: "batch"}, "embedding": {0: "batch"}},
        opset_version=17,
        do_constant_folding=True,
        dynamo=False,
    )

    import onnx
    import onnxruntime as ort

    onnx.checker.check_model(onnx.load(str(onnx_path)))
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])

    # ---- 数值一致性：真实特征上比嵌入余弦相似度
    X = None
    cache = ROOT / "data" / "cache" / "features.npz"
    if cache.exists():
        arr = np.load(cache, allow_pickle=False)
        X = np.asarray(arr["X"], dtype=np.float32)[:verify_n]
    else:  # 退化成随机向量，仅验证算子一致性
        X = np.random.default_rng(20261114).normal(size=(verify_n, int(cfg["in_dim"]))).astype(np.float32)

    with torch.no_grad():
        t = wrapper(torch.from_numpy(X)).numpy()
    o = sess.run(None, {"features": X})[0]
    cos = (t * o).sum(1) / (np.linalg.norm(t, axis=1) * np.linalg.norm(o, axis=1) + 1e-12)
    max_abs = float(np.abs(t - o).max())
    report = {
        "model_dir": str(model_dir),
        "onnx": str(onnx_path),
        "onnx_sha256": sha256_file(onnx_path),
        "onnx_bytes": onnx_path.stat().st_size,
        "n_verify": int(len(X)),
        "max_abs_diff": max_abs,
        "min_cosine": float(cos.min()),
        "mean_cosine": float(cos.mean()),
        "in_dim": int(cfg["in_dim"]),
        "dim": int(cfg.get("dim", 128)),
        "torch_version": torch.__version__,
        "onnxruntime_version": ort.__version__,
    }

    meta.setdefault("artifacts", {})
    meta["artifacts"]["encoder_onnx_sha256"] = report["onnx_sha256"]
    meta["artifacts"]["encoder_onnx_dim"] = report["dim"]
    meta["artifacts"]["encoder_onnx_in_dim"] = report["in_dim"]
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    report["meta_updated"] = str(meta_path)
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", action="append", default=None,
                    help="要导出的模型目录，可重复；默认 prod 与 eval 都导")
    ap.add_argument("--verify", type=int, default=200)
    args = ap.parse_args()
    dirs = [Path(d) for d in args.dir] if args.dir else [
        ROOT / "data" / "models" / "openset" / "prod",
        ROOT / "data" / "models" / "openset" / "eval",
    ]
    ok = True
    for d in dirs:
        if not d.exists():
            print(f"[跳过] 不存在: {d}")
            continue
        rep = export_one(d, verify_n=args.verify)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        good = rep["min_cosine"] > 0.9999 and rep["max_abs_diff"] < 1e-4
        print(f"{d.name}: {'PASS' if good else 'FAIL'}（min cosine {rep['min_cosine']:.8f}）")
        ok = ok and good
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
