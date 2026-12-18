"""比较 V8（现有生产树）与 V9（扩容+平衡后重训）在固定 FPR 工作点上的检出。

数据来自 engine-level eval 的逐样本 score CSV：
- benign FPR 分布：manifest_scores_{tag}_benign4k.csv
- 恶意 TPR：manifest_scores_{tag}_wave6.csv / _cleanmal.csv
思路：引擎分数阈值是全局的（verdict.malicious_threshold）。固定良性误报率选阈值，
再比同一阈值下两组恶意样本的检出率 —— 这才是"低误报下的检出能力"。
"""

import csv
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

R = Path("data/reports")


def load(tag: str, name: str = "") -> list[dict]:
    path = R / f"manifest_scores_{tag}.csv"
    if not path.exists():
        return []
    return list(csv.DictReader(path.open(encoding="utf-8")))


def threshold_at_fpr(benign_scores: list[float], fpr: float) -> float:
    s = sorted(benign_scores)
    # 允许 (fpr*n) 个良性超过阈值
    k = int(fpr * len(s))
    if k >= len(s):
        return float(s[-1])
    return float(s[len(s) - 1 - k])


def main() -> int:
    models = {
        "V8 生产树": {"benign": "base_benign4k", "wave6": "base_wave6", "clean": "base_cleanmal"},
        "V9 新树": {"benign": "v9_benign4k", "wave6": "v9_wave6", "clean": "v9_cleanmal"},
    }
    print(f"{'模型':<12}{'FPR目标':>8}{'阈值':>8}{'良性FP':>8}{'wave6检出':>12}{'干净恶意':>10}")
    rows = []
    for name, tags in models.items():
        ben = load(tags["benign"])
        if not ben:
            print(name, "缺良性数据")
            continue
        bs = [float(r["score"]) for r in ben
              if r["label"] == "0" and str(r.get("score", "")).strip()]
        w6 = [r for r in load(tags["wave6"]) if r["label"] == "1"]
        cm = [r for r in load(tags["clean"]) if r["label"] == "1"]
        for target in (0.001, 0.003, 0.005, 0.01):
            thr = threshold_at_fpr(bs, target)
            fp = sum(1 for s in bs if s >= thr)
            t6 = sum(1 for r in w6 if str(r.get("score", "")).strip() and float(r["score"]) >= thr) / max(1, len(w6))
            tc = sum(1 for r in cm if str(r.get("score", "")).strip() and float(r["score"]) >= thr) / max(1, len(cm))
            print(f"{name:<12}{target*100:>7.1f}%{thr:>8.4f}{fp:>8d}"
                  f"{t6*100:>11.1f}%{tc*100:>9.1f}%")
            rows.append((name, target, thr, fp, t6, tc))
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
