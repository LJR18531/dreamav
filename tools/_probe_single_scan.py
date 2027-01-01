"""扫描单个样本（与 leakfree_v1_engine_ablation 的 nh_full fast 配置一致），用于复现卡死样本。"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main() -> int:
    path = sys.argv[1]
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    cfg = load_config()
    cfg.set("fusion.disagreement_lift", False)
    cfg.set("models.tree", "leakfree_v1_tree.txt")
    cfg.set("models.tree_meta", "leakfree_v1_tree.meta.json")
    cfg.set("models.tree_aux", "")
    cfg.set("models.tree_aux_weight", 0.0)
    cfg.set("stack.enabled", False)
    cfg.set("sandbox.enabled", False)
    cfg.set("vision.enabled", False)
    cfg.set("cache.enabled", False)
    cfg.set("openset.escalate", False)
    cfg.set("unpack.generic", False)
    cfg.set("unpack.extra", False)
    cfg.set("unpack.max_depth", 1)
    cfg.set("unpack.installer_model_scan", False)
    cfg.set("unpack.installer_script_scan", False)
    cfg.set("receptor.isolate", False)
    eng = ScanEngine(cfg, engines=["tree", "cnn", "packers", "enzyme", "yara", "knn",
                                   "openset", "modern", "scripts", "receptor", "fpguard"])
    t = time.perf_counter()
    res = eng.scan_file(path)
    print(f"DONE {time.perf_counter()-t:.2f}s verdict={res.verdict.value} score={res.score}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())