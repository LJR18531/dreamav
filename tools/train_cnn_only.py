"""单独训练 CNN（树模型已训练好时用，省得重跑整条流水线）。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import REPORTS_DIR, ensure_dirs
from dreamav.pipeline import load_bundle, save_training_report, train_cnn_pipeline


def main() -> int:
    ensure_dirs()
    epochs = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    batch = int(sys.argv[2]) if len(sys.argv) > 2 else 32
    max_bytes = int(sys.argv[3]) if len(sys.argv) > 3 else 131072
    stride = int(sys.argv[4]) if len(sys.argv) > 4 else 32

    bundle = load_bundle(verbose=True)
    print(f"[CNN] 样本 {len(bundle)}（恶意 {int(bundle.y.sum())}），"
          f"输入 {max_bytes} 字节 / 步长 {stride} / 轮数 {epochs} / 批 {batch}")
    result = train_cnn_pipeline(
        bundle, epochs=epochs, batch_size=batch,
        max_input_bytes=max_bytes, stride=stride,
    )
    save_training_report(result, REPORTS_DIR / "train_report_cnn.json")
    print(json.dumps({k: v for k, v in result.items() if k in ("train_seconds", "threshold", "samples", "test")},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
