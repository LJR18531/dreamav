"""视觉分支引擎级对比：v17（628k）vs v21（1.14M）在真实文件上的增量。

比单模型 AUC 更有意义的是：固定同一套引擎配置，只换 vision 模型，看
  (a) 视觉分数本身的 AUC / recall@FPR=1%（良性侧定阈值）
  (b) 引擎最终 verdict 相对「视觉关闭」基线的变化（多检出 / 新误报）

用法：
  python tools/eval_vision_engine.py --mal 200 --benign 200 --processes 4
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

from dreamav.config import load_config  # noqa: E402
from dreamav.data.corpus import load_manifest, read_sample  # noqa: E402
from dreamav.scan.engine import ScanEngine  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
CACHE = ROOT / "data" / "cache" / "v10_eval"
ZCACHE = ROOT / "data" / "cache" / "ab_zip"


def sha_index() -> dict:
    idx = {}
    for p in sorted(CORPUS.glob("manifest*.csv")):
        try:
            for s in load_manifest(p):
                idx.setdefault(s.sha256.lower(), s)
        except Exception:  # noqa: BLE001
            continue
    return idx


def to_path(s) -> Path:
    if getattr(s, "kind", "file") == "file":
        return Path(s.locator)
    ZCACHE.mkdir(parents=True, exist_ok=True)
    p = ZCACHE / f"{s.sha256[:16]}.bin"
    if not p.exists():
        p.write_bytes(read_sample(s))
    return p


def run(model: str | None, files: list[Path], labels: np.ndarray, weight: float) -> dict:
    cfg = load_config()
    cfg.set("cache.enabled", False)
    cfg.set("fusion.vision_weight", float(weight))
    cfg.set("vision.mode", "pe")
    if model:
        cfg.set("vision.model", f"{model}/bitremal.pt")
        cfg.set("vision.meta", f"{model}/bitremal.meta.json")
    eng = ScanEngine(cfg, use_cnn=True, use_yara=False, use_enzyme=False)
    scores, verdicts = [], []
    t0 = time.perf_counter()
    for p in files:
        r = eng.scan_file(str(p))
        scores.append(float((r.engines or {}).get("vision", np.nan)))
        verdicts.append(r.verdict.value)
    return {"model": model or "vision_off", "weight": weight,
            "seconds": round(time.perf_counter() - t0, 1),
            "scores": scores, "verdicts": verdicts}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mal", type=int, default=200)
    ap.add_argument("--benign", type=int, default=200)
    ap.add_argument("--weight", type=float, default=0.2)
    ap.add_argument("--out", default=str(ROOT / "data" / "reports" / "vision_engine_ab.json"))
    args = ap.parse_args()

    idx = sha_index()
    z = np.load(CACHE / "live_heldout" / "features.npz")
    mal = [idx[str(s).lower()] for s in z["sha"][: args.mal] if str(s).lower() in idx]
    ben_rows = [s for s in load_manifest(CORPUS / "manifest_unseen_benign_4k.csv") if s.label == 0][: args.benign]
    samples = mal + ben_rows
    labels = np.array([1] * len(mal) + [0] * len(ben_rows))
    files = [to_path(s) for s in samples]
    print(f"[数据] 恶意 {len(mal)} 良性 {len(ben_rows)}", flush=True)

    res = {"n_mal": len(mal), "n_ben": len(ben_rows), "runs": []}
    base = run(None, files, labels, 0.0)
    res["runs"].append({k: v for k, v in base.items() if k not in ("scores", "verdicts")})
    for model in ("vision", "vision_v21"):
        r = run(model, files, labels, args.weight)
        sc = np.array(r["scores"], dtype=float)
        ok = ~np.isnan(sc)
        auc = None
        if ok.sum() > 2 and len(np.unique(labels[ok])) == 2:
            from sklearn.metrics import roc_auc_score
            auc = float(roc_auc_score(labels[ok], sc[ok]))
        neg = np.sort(sc[(labels == 0) & ok])
        thr = float(np.nextafter(neg[int(0.99 * len(neg))], np.inf)) if len(neg) else 0.5
        rec = float((sc[(labels == 1) & ok] >= thr).mean()) if len(neg) else None
        det = sum(1 for v in r["verdicts"][: len(mal)] if v in ("malicious", "suspicious"))
        fp = sum(1 for v in r["verdicts"][len(mal):] if v == "malicious")
        res["runs"].append({"model": model, "auc": auc, f"recall@fpr1_thr{thr:.3f}": rec,
                            "engine_detected": det, "engine_hard_fp": fp,
                            "seconds": r["seconds"]})
        print(f"[{model}] vision AUC={auc} recall@1%FPR={rec} engine检出={det}/{len(mal)} "
              f"硬误报={fp}/{len(ben_rows)} {r['seconds']}s", flush=True)
    base_det = sum(1 for v in base["verdicts"][: len(mal)] if v in ("malicious", "suspicious"))
    base_fp = sum(1 for v in base["verdicts"][len(mal):] if v == "malicious")
    res["baseline"] = {"engine_detected": base_det, "engine_hard_fp": base_fp}
    print(f"[vision_off] 引擎检出={base_det}/{len(mal)} 硬误报={base_fp}/{len(ben_rows)}", flush=True)
    Path(args.out).write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[输出] {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
