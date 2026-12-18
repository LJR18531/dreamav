"""同口径 AUC：V8 生产树 vs V9 新树，在同一批评估样本上（wave6 恶意 + 4k 良性）。

不依赖阈值，直接看排序能力；同时报 TPR@固定 malicious 阈值 0.75。
"""

import csv
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
R = Path("data/reports")


def ups(tag: str) -> dict[str, float]:
    out = {}
    path = R / f"manifest_scores_{tag}.csv"
    if not path.exists():
        return out
    for r in csv.DictReader(path.open(encoding="utf-8")):
        s = str(r.get("score", "")).strip()
        if s:
            out[r["sha256"]] = float(s)
    return out


def labels(tag: str) -> dict[str, str]:
    out = {}
    path = R / f"manifest_scores_{tag}.csv"
    if not path.exists():
        return out
    for r in csv.DictReader(path.open(encoding="utf-8")):
        out[r["sha256"]] = r["label"]
    return out


def auc(y, s):
    import numpy as np

    y = np.asarray(y)
    s = np.asarray(s)
    pos, neg = y == 1, y == 0
    if pos.sum() == 0 or neg.sum() == 0:
        return float("nan")
    order = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s))
    ranks[order] = np.arange(1, len(s) + 1)
    ss = s[order]
    i = 0
    while i < len(ss):
        j = i + 1
        while j < len(ss) and ss[j] == ss[i]:
            j += 1
        if j - i > 1:
            ranks[order[i:j]] = (i + j + 1) / 2.0
        i = j
    n1, n0 = pos.sum(), neg.sum()
    return float((ranks[pos].sum() - n1 * (n1 + 1) / 2.0) / (n1 * n0))


def main() -> int:
    b_ben = ups("base_benign4k")
    b_w6 = ups("base_wave6")
    v_ben = ups("v9_benign4k")
    v_w6 = ups("v9_wave6")
    for name, ben, w6 in (("V8 生产树", b_ben, b_w6), ("V9 新树", v_ben, v_w6)):
        y, s = [], []
        for sha, sc in ben.items():
            y.append(0)
            s.append(sc)
        for sha, sc in w6.items():
            if labels("base_wave6").get(sha) == "1":
                y.append(1)
                s.append(sc)
        a = auc(y, s)
        tpr75 = sum(1 for sc in w6.values() if sc >= 0.75) / max(1, len(w6))
        print(f"{name}: 合并 AUC={a:.4f}（良性 {len(ben)} / wave6 恶意 {len(w6)}），"
              f"wave6 在 0.75 阈值的检出 {tpr75*100:.1f}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
