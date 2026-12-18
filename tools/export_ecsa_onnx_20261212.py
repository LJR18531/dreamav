"""Export the three ECSA checkpoints to ONNX and verify numerical alignment.

ECSA v2/v3 are small PyTorch models over 256 mnemonic-token ids.  The scan-only
BrewTotal package excludes torch, so the same forward pass is exported with the
temperature baked in (output = sigmoid(logits / temperature)) and compared
against PyTorch on real token batches.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort
import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from dreamav.models.ecsa_v2 import ECSAv2, ECSAv2Config  # noqa: E402
from dreamav.models.ecsa_v3 import ECSAv3  # noqa: E402
from holdout_stack_blind_20261212 import load_ecsa  # noqa: E402

TOKENS = ROOT / "data/cache/v10/ecsa_tokens_trainval.npz"
OUT = ROOT / "data/models"
REPORT = ROOT / "data/reports/ecsa_onnx_export_20261212.json"
TAGS = ("ecsa_v2_20261211", "ecsa_v2_4x64_20261211", "ecsa_v3_4x64_20261212")
OPSET = 17


class ProbWrapper(torch.nn.Module):
    """logits -> calibrated probability, so the engine needs no temperature."""

    def __init__(self, model: torch.nn.Module, temperature: float) -> None:
        super().__init__()
        self.model = model
        self.temperature = float(temperature)

    def forward(self, ids: torch.Tensor) -> torch.Tensor:
        return torch.sigmoid(self.model(ids) / self.temperature)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def main() -> int:
    torch.set_num_threads(4)
    z = np.load(TOKENS, allow_pickle=True)
    T = z["T"].astype(np.int64)
    split = np.asarray([str(s) for s in z["split"]])
    y = z["y"].astype(np.int8)
    # real validation tokens: contiguous batch avoids random padding surprises
    val_idx = np.where(split == "val")[0][:1024]
    real = T[val_idx]
    real_y = y[val_idx]
    print(f"[data] val tokens {real.shape} pos={int((real_y == 1).sum())}", flush=True)

    report = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
              "opset": OPSET, "input": "ids (B,256) int64",
              "output": "prob (B,) float32", "models": {}}
    for tag in TAGS:
        model, temp = load_ecsa(tag)
        model.eval()
        wrapper = ProbWrapper(model, temp).eval()
        onnx_path = OUT / f"{tag}.onnx"

        t0 = time.perf_counter()
        dummy = torch.zeros(1, 256, dtype=torch.long)
        torch.onnx.export(
            wrapper,
            (dummy,),
            str(onnx_path),
            input_names=["ids"],
            output_names=["prob"],
            dynamic_axes={"ids": {0: "batch"}, "prob": {0: "batch"}},
            opset_version=OPSET,
            do_constant_folding=True,
            dynamo=False,
        )
        export_s = time.perf_counter() - t0
        onnx.checker.check_model(str(onnx_path))
        onnx_size = onnx_path.stat().st_size

        with torch.no_grad():
            pt = np.concatenate([
                wrapper(torch.from_numpy(real[i:i + 256])).cpu().numpy()
                for i in range(0, len(real), 256)
            ]).astype(np.float64)

        sess = ort.InferenceSession(str(onnx_path),
                                    providers=["CPUExecutionProvider"])
        t1 = time.perf_counter()
        onx = np.concatenate([
            sess.run(None, {"ids": real[i:i + 256]})[0]
            for i in range(0, len(real), 256)
        ]).astype(np.float64)
        onnx_s = time.perf_counter() - t1

        diff = np.abs(pt - onx)
        pt_decision = (pt >= 0.5).astype(np.int8)
        onx_decision = (onx >= 0.5).astype(np.int8)
        entry = {
            "temperature": round(float(temp), 8),
            "onnx_bytes": onnx_size,
            "onnx_sha256": sha256(onnx_path),
            "export_seconds": round(export_s, 3),
            "onnx_infer_ms_per_1024": round(onnx_s * 1000, 1),
            "max_abs_diff": float(diff.max()),
            "mean_abs_diff": float(diff.mean()),
            "p99_abs_diff": float(np.percentile(diff, 99)),
            "decision_agreement": float((pt_decision == onx_decision).mean()),
            "pt_pos_rate": float((pt >= 0.5).mean()),
            "onnx_pos_rate": float((onx >= 0.5).mean()),
        }
        report["models"][tag] = entry
        print(f"[{tag}] size={onnx_size} maxdiff={entry['max_abs_diff']:.3e} "
              f"meandiff={entry['mean_abs_diff']:.3e} "
              f"agree={entry['decision_agreement']:.6f} "
              f"export={export_s:.2f}s", flush=True)

    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[done] {REPORT}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
