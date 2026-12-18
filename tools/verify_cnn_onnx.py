"""校验 ONNX 推理与 torch 推理在引擎层完全等价（同判定、同分数）。

做法：同一批样本跑两次引擎，一次用 ``malconv.onnx``，一次把 onnx 临时改名逼回 torch，
逐样本比较最终分数与判定。关闭 YARA/Enzyme/视觉/kNN，隔离出 CNN 这一项的影响。
"""

from __future__ import annotations

import csv
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.config import CORPUS_DIR, MODELS_DIR  # noqa: E402
from dreamav.data.corpus import load_manifest, read_sample  # noqa: E402
from dreamav.scan.engine import ScanEngine  # noqa: E402

ONNX = MODELS_DIR / "malconv.onnx"


def run_engine(label: str) -> dict[str, tuple[str, float, float]]:
    started = time.time()
    engine = ScanEngine(use_yara=False, use_enzyme=False, use_vision=False)
    notes = [n for n in engine.load_notes if "CNN" in n]
    out: dict[str, tuple[str, float, float]] = {}
    for s in SAMPLES:
        try:
            data = read_sample(s, max_bytes=64 * 1024 * 1024)
        except Exception:
            continue
        res = engine.scan_bytes(data, label=s.sha256)
        out[s.sha256] = (res.verdict.value, round(float(res.score), 6),
                         round(float(res.engines.get("cnn") or 0.0), 6))
    print(f"  {label}: {len(out)} 条，耗时 {time.time()-started:.1f}s，{notes}")
    return out


rows = list(csv.DictReader(open(CORPUS_DIR / "manifest.csv", encoding="utf-8")))
all_samples = load_manifest(CORPUS_DIR / "manifest.csv")
mal = [s for s in all_samples if s.label == 1][:20]
ben = [s for s in all_samples if s.label == 0][:20]
SAMPLES = mal + ben
print(f"样本：恶意 {len(mal)} / 良性 {len(ben)}")

print("[1/2] ONNX 推理")
onnx_res = run_engine("onnx")
if not ONNX.exists():
    print("没有 malconv.onnx，跳过")
    raise SystemExit(1)

backup = ONNX.with_suffix(".onnx.bak")
side = Path(str(ONNX) + ".meta.json")
side_bak = Path(str(side) + ".bak")
ONNX.rename(backup)
if side.exists():
    side.rename(side_bak)
torch_res = {}
try:
    print("[2/2] torch 推理（onnx 已临时改名）")
    torch_res = run_engine("torch")
finally:
    backup.rename(ONNX)
    if side_bak.exists():
        side_bak.rename(side)

mismatch = []
max_cnn_diff = 0.0
max_score_diff = 0.0
for sha, (v1, s1, c1) in onnx_res.items():
    if sha not in torch_res:
        continue
    v2, s2, c2 = torch_res[sha]
    max_cnn_diff = max(max_cnn_diff, abs(c1 - c2))
    max_score_diff = max(max_score_diff, abs(s1 - s2))
    if v1 != v2:
        mismatch.append({"sha256": sha, "onnx": [v1, s1], "torch": [v2, s2]})

report = {
    "n_samples": len(onnx_res),
    "verdict_mismatch": len(mismatch),
    "max_cnn_score_diff": max_cnn_diff,
    "max_final_score_diff": max_score_diff,
    "examples": mismatch[:5],
}
print(json.dumps(report, ensure_ascii=False, indent=2))
ok = len(mismatch) == 0 and max_score_diff < 1e-5
print("结果:", "PASS" if ok else "FAIL")
raise SystemExit(0 if ok else 2)
