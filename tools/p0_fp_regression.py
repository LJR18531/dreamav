# -*- coding: utf-8 -*-
"""P0 硬误报回归：复扫已知误报样本（YARA 硬阻断 / modern 叠分 / container 0.90）。

全量 leakfree test（fast）暴露的 3 类硬误报：
- yara:      HVM_Persistence_Registry 硬阻断（Visio 查看器 / InstallShield / IBM 组件）
- modern:    QQPinyin 安装器被 modern 子规则叠加到 1.0
- container: NVIDIA cuDNN 内层非 x86 ELF 被「非 x86 ELF」规则判恶意 0.9

用和全量消融一致的 fast + 无泄漏树配置复扫这些样本并输出 JSON；期望：
- yara:      不再判 Malicious（降到 Suspicious / clean，除非有第二强证据）
- modern:    modern 层 ≤ 0.65（Suspicious 封顶），不再独立判 Malicious
- container: 不再判 Malicious（低置信 Suspicious 或 clean）

用法：
    python tools/p0_fp_regression.py [--tree-model leakfree_v1_tree]
        [--targets data/reports/p0_regression_targets.json]
        [--out data/reports/p0_fp_regression.json]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def build_engine(tree_model: str, include_cnn: bool = True, nonfast: bool = False):
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    cfg = load_config()
    cfg.set("fusion.disagreement_lift", False)
    if tree_model:
        cfg.set("models.tree", f"{tree_model}.txt")
        cfg.set("models.tree_meta", f"{tree_model}.meta.json")
        cfg.set("models.tree_aux", "")
        cfg.set("models.tree_aux_weight", 0.0)
    cfg.set("stack.enabled", False)
    cfg.set("sandbox.enabled", False)
    cfg.set("vision.enabled", False)
    cfg.set("cache.enabled", False)
    cfg.set("openset.escalate", False)
    if not nonfast:
        # fast 模式（与全量消融一致）：只验判定逻辑，不做深度拆壳
        cfg.set("unpack.generic", False)
        cfg.set("unpack.extra", False)
        cfg.set("unpack.max_depth", 1)
        cfg.set("unpack.installer_model_scan", False)
        cfg.set("unpack.installer_script_scan", False)
        cfg.set("receptor.isolate", False)
    engines = ["tree", "cnn", "packers", "enzyme", "yara", "knn", "openset",
               "modern", "scripts", "receptor", "fpguard"]
    if not include_cnn:
        engines.remove("cnn")
    return ScanEngine(cfg, engines=engines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree-model", default="leakfree_v1_tree")
    ap.add_argument("--targets", default=str(ROOT / "data/reports/p0_regression_targets.json"))
    ap.add_argument("--no-cnn", action="store_true", help="单树候选：不加载 CNN（与生产候选 nh_tree_ev 一致）")
    ap.add_argument("--nonfast", action="store_true", help="非 fast 全量拆壳口径（与 ablation 不加 --no-fast 一致）")
    ap.add_argument("--out", default=str(ROOT / "data/reports/p0_fp_regression.json"))
    args = ap.parse_args()

    targets = json.loads(Path(args.targets).read_text(encoding="utf-8"))
    engine = build_engine(args.tree_model, include_cnn=not args.no_cnn, nonfast=bool(args.nonfast))
    out = []
    for item in targets:
        path = Path(item["path"])
        started = time.perf_counter()
        rec = {"kind": item["kind"], "name": item.get("name", ""), "sha256": item["sha256"], "path": str(path)}
        if not path.exists():
            rec["error"] = "sample missing"
            out.append(rec)
            continue
        res = engine.scan_file(str(path))
        rec.update(
            verdict=res.verdict.value,
            score=round(float(res.score), 6),
            tree=(None if res.engines.get("tree") is None else round(float(res.engines["tree"]), 6)),
            cnn=(None if res.engines.get("cnn") is None else round(float(res.engines["cnn"]), 6)),
            modern=(None if res.engines.get("modern") is None else round(float(res.engines["modern"]), 6)),
            yara_hits=[str(h.get("rule") or h) for h in (res.yara_hits or [])][:5],
            reasons=[str(x)[:220] for x in (res.reasons or [])][:12],
            counter_evidence=list(res.counter_evidence or []),
            elapsed_ms=round((time.perf_counter() - started) * 1000, 1),
        )
        _agg = (res.unpacked or {}).get("inner_agg") or {}
        if _agg:
            rec["inner_agg"] = {
                k: _agg.get(k) for k in
                ("action", "outer_verdict", "outer_score", "calibrated_inner", "effective_inner",
                 "allow_malicious", "outer_rule_downgraded", "inner_majority_malicious",
                 "multi_malicious", "malicious_n",
                 "scored_n", "top", "final_score", "final_verdict")
            }
        out.append(rec)
        print(f"[{item['kind']:9s}] {item.get('name','') or item['sha256'][:12]} verdict={rec['verdict']:10s} "
              f"score={rec['score']} tree={rec['tree']} cnn={rec['cnn']} modern={rec['modern']}")
        for reason in rec["reasons"][:6]:
            print("    -", reason)

    bad = [r for r in out if r.get("verdict") == "malicious"]
    print(f"\n[summary] total={len(out)} malicious={len(bad)}")
    Path(args.out).write_text(json.dumps({"tree_model": args.tree_model, "results": out},
                                         ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())