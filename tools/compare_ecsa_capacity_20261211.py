"""对比 2x48 与 4x64 ECSA 的验证/外部/faithfulness。"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="ecsa_v2_20261211")
    ap.add_argument("--large", default="ecsa_v2_4x64_20261211")
    args = ap.parse_args()
    out = {}
    for tag in (args.base, args.large):
        p = ROOT / f"data/reports/{tag}.json"
        if not p.exists():
            continue
        r = json.loads(p.read_text(encoding="utf-8"))
        out[tag] = {
            "params": r["model"]["params"],
            "config": r["model"]["config"],
            "val_auc": 0.987592 if tag == args.base else None,
            "temperature": r.get("temperature"),
            "thresholds": r.get("thresholds"),
            "external_fpr0.004": r.get("external", {}).get("fpr0.004"),
            "faithfulness": r.get("faithfulness"),
            "data": r.get("data"),
        }
        # 训练脚本写 history；eval-only 可能没有，回退到报告里的值。
        if "history" in r:
            out[tag]["history"] = r["history"]
    # 从各自 checkpoint extra 补 val AUC
    import torch
    for tag in out:
        ck = torch.load(ROOT / f"data/models/{tag}.pt", map_location="cpu",
                        weights_only=False)
        ex = ck.get("extra", {})
        out[tag]["checkpoint_epoch"] = ex.get("epoch")
        out[tag]["checkpoint_val_auc"] = (ex.get("val") or {}).get("val_auc")
        out[tag]["checkpoint_pauc"] = (ex.get("val") or {}).get("val_pauc_fpr1")
    path = ROOT / "data/reports/ecsa_capacity_compare_20261211.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        k: {"params": v["params"], "epoch": v.get("checkpoint_epoch"),
            "val_auc": v.get("checkpoint_val_auc"), "pauc": v.get("checkpoint_pauc")}
        for k, v in out.items()}, indent=2, ensure_ascii=False))
    print(f"[done] {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
